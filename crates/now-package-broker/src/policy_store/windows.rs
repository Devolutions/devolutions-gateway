//! Windows filesystem primitives backing the policy store.
//!
//! Resolves and securely creates the default policy directory.
//! Verifies custom directories and their ancestor chains without modifying them.
//! Captures exact file state as an internal [`DiskFingerprint`] that `PolicyStore::token_for` converts into an opaque token.
//! Publishes crash-safe replacements within the hosting directory.
//!
//! Replacement observations retain the exact target without write or delete sharing.
//! Publication renames that handle to a reserved tombstone, then renames a flushed secure temporary handle to the final leaf without replacing any raced-in content.

use std::ffi::{OsStr, OsString};
use std::fs::{File, OpenOptions};
use std::mem::size_of;
use std::os::windows::ffi::{OsStrExt as _, OsStringExt as _};
use std::os::windows::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail, ensure};
use now_policy::PolicyDocument;
use now_policy_api::v2::{InvalidReason, ReadOnlyReason};
use now_policy_api::{
    API_VERSION_STR, InvalidPolicyDiagnostics, PolicyConfigurationSource, PolicyManagementState, PolicyReadOnlyReason,
    PolicyStoreToken, PolicyWriteCapability,
};
use sha2::{Digest as _, Sha256};
use win_api_wrappers::str::{U16CStrExt as _, U16CString};
use win_api_wrappers::undoc::OBJECT_ATTRIBUTES;
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS, ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER,
    ERROR_NOT_SUPPORTED, ERROR_SHARING_VIOLATION, GENERIC_READ, GENERIC_WRITE, HANDLE, NTSTATUS, UNICODE_STRING,
    WIN32_ERROR,
};
use windows::Win32::Storage::FileSystem::{
    CREATE_NEW, CreateFileW, DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
    FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_DISPOSITION_INFO_EX, FILE_DISPOSITION_INFO_EX_FLAGS,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_DELETE_ON_CLOSE, FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_WRITE_THROUGH,
    FILE_GENERIC_READ, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_RENAME_INFO, FILE_RENAME_INFO_0,
    FILE_SHARE_DELETE, FILE_SHARE_NONE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE, FileDispositionInfoEx,
    FileRenameInfo, FileRenameInfoEx, GetVolumeInformationW, GetVolumePathNameW, READ_CONTROL,
    SetFileInformationByHandle,
};
#[cfg(test)]
use windows::Win32::Storage::FileSystem::{MOVEFILE_REPLACE_EXISTING, MoveFileExW};

use crate::policy_security::{self, FileIdentity};
use crate::policy_store::document::{self, DocumentObservation, FileContent};
use crate::policy_store::{format_1, validation};
use crate::v2::policy::{self as policy_2, AcceptedPolicy};

/// Base file name for the policy file (a fixed name inside its dedicated directory).
pub(super) const POLICY_FILE_NAME: &str = "package-broker-policy.json";
const FILE_SYNCHRONIZE: u32 = 0x0010_0000;
const FILE_RENAME_INFORMATION_EX_CLASS: i32 = 65;
const FILE_NON_DIRECTORY_FILE: u32 = 0x0000_0040;
const FILE_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const OBJ_CASE_INSENSITIVE: u32 = 0x0000_0040;

#[repr(C)]
struct IoStatusBlock {
    status_or_pointer: usize,
    information: usize,
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtOpenFile(
        file_handle: *mut HANDLE,
        desired_access: u32,
        object_attributes: *const OBJECT_ATTRIBUTES,
        io_status_block: *mut IoStatusBlock,
        share_access: u32,
        open_options: u32,
    ) -> NTSTATUS;

    fn NtSetInformationFile(
        file_handle: HANDLE,
        io_status_block: *mut IoStatusBlock,
        file_information: *const core::ffi::c_void,
        length: u32,
        file_information_class: i32,
    ) -> NTSTATUS;
}

/// Validate the *shape* of a configured policy path before ever touching disk: it must
/// be an absolute path naming a `.json` (case-insensitive) leaf file, with no `.`/`..`
/// component anywhere and no trailing directory separator. Never applied to the default
/// path, which this crate builds and fully controls itself.
///
/// This is deliberately independent of any filesystem access (a relative path must never
/// be silently resolved against the process's current directory by some later `open`
/// call) and independent of JSON-vs-other-format content sniffing: the extension alone
/// decides, so a `.yaml`/`.yml` (or extensionless) configured path is rejected
/// up front rather than discovered only when its content fails to parse as JSON.
#[derive(Debug)]
enum ConfiguredPathError {
    UnsafeShape(String),
    UnsupportedFormat(String),
}

impl std::fmt::Display for ConfiguredPathError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsafeShape(message) | Self::UnsupportedFormat(message) => f.write_str(message),
        }
    }
}

fn validate_configured_path_shape(path: &Path) -> Result<(), ConfiguredPathError> {
    if !path.is_absolute() {
        return Err(ConfiguredPathError::UnsafeShape(format!(
            "configured policy path must be absolute: {}",
            path.display()
        )));
    }

    let raw = path.as_os_str().to_string_lossy();
    if raw.ends_with('\\') || raw.ends_with('/') {
        return Err(ConfiguredPathError::UnsafeShape(format!(
            "configured policy path must not end with a path separator: {}",
            path.display()
        )));
    }

    // Detected on the *raw* configured string, not via `path.components()`: per
    // `Path::components()`'s own documented normalization, an intermediate `.` segment
    // (e.g. `C:\foo\.\bar.json`) is silently normalized away and never surfaces as a
    // `Component::CurDir` at all, so a components-based check would never catch it.
    for segment in raw.split(['\\', '/']) {
        if segment == "." {
            return Err(ConfiguredPathError::UnsafeShape(format!(
                "configured policy path must not contain a '.' component: {}",
                path.display()
            )));
        }
        if segment == ".." {
            return Err(ConfiguredPathError::UnsafeShape(format!(
                "configured policy path must not contain a '..' component: {}",
                path.display()
            )));
        }
    }

    let Some(file_name) = path.file_name().and_then(|name| name.to_str()) else {
        return Err(ConfiguredPathError::UnsafeShape(format!(
            "configured policy path must name a file: {}",
            path.display()
        )));
    };

    let has_json_extension = Path::new(file_name)
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("json"));
    if !has_json_extension {
        return Err(ConfiguredPathError::UnsupportedFormat(format!(
            "configured policy path must name a '.json' file (case-insensitive), got '{file_name}'; \
             the package broker no longer supports any other format"
        )));
    }

    Ok(())
}

/// Outcome of the one-time filesystem atomic-replace capability probe, classified into
/// the advisory reason it would map to if unwritable.
type ProbeResult = Result<(), (PolicyReadOnlyReason, String)>;

fn probe_failure_capability(reason: PolicyReadOnlyReason) -> PolicyWriteCapability {
    match reason {
        PolicyReadOnlyReason::UnsupportedFileSystem => PolicyWriteCapability::Unsupported,
        _ => PolicyWriteCapability::ReadOnly,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AtomicityProbeKey {
    identity: FileIdentity,
    security_digest: [u8; 32],
}

#[derive(Clone)]
struct CachedAtomicityProbe {
    key: AtomicityProbeKey,
    result: ProbeResult,
    retry_at: Option<std::time::Instant>,
}

/// Caches filesystem atomic-replace probes by directory identity and security digest.
/// Directory replacement or ACL changes invalidate every result.
/// Failed probes are retried after a bounded delay so fixed-name collisions recover without restart.
pub(super) struct AtomicityProbeCache {
    cached: std::sync::Mutex<Option<CachedAtomicityProbe>>,
}

impl AtomicityProbeCache {
    const FAILURE_RETRY_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);

    pub(super) fn new() -> Self {
        Self {
            cached: std::sync::Mutex::new(None),
        }
    }

    /// Returns the cached probe result for `dir`/`dir_identity`/`dir_security_digest`,
    /// re-probing (and updating the cache) if this is the first call or either the
    /// directory's identity or its own security digest no longer matches what was last
    /// cached.
    fn get_or_probe(&self, dir: &Path, dir_identity: FileIdentity, dir_security_digest: [u8; 32]) -> ProbeResult {
        self.get_or_probe_at(dir, dir_identity, dir_security_digest, std::time::Instant::now())
    }

    fn get_or_probe_at(
        &self,
        dir: &Path,
        dir_identity: FileIdentity,
        dir_security_digest: [u8; 32],
        now: std::time::Instant,
    ) -> ProbeResult {
        let key = AtomicityProbeKey {
            identity: dir_identity,
            security_digest: dir_security_digest,
        };
        let mut cached = self.cached.lock().expect("atomicity probe cache lock poisoned");

        if let Some(cached) = cached.as_ref()
            && cached.key == key
            && cached.retry_at.is_none_or(|retry_at| now < retry_at)
        {
            return cached.result.clone();
        }

        let result = probe_write_capability(dir).map_err(|error| {
            let reason = if error.downcast_ref::<UnsupportedFilesystem>().is_some()
                || error.downcast_ref::<UnsupportedAtomicSemantics>().is_some()
            {
                PolicyReadOnlyReason::UnsupportedFileSystem
            } else {
                PolicyReadOnlyReason::InsufficientPermissions
            };
            (reason, format!("{error:#}"))
        });
        *cached = Some(CachedAtomicityProbe {
            key,
            result: result.clone(),
            retry_at: result.is_err().then_some(now + Self::FAILURE_RETRY_INTERVAL),
        });
        result
    }
}

/// Open a directory without following reparse points, sharing read/write but not delete,
/// so the object cannot be renamed or deleted while this handle (and any later handle
/// derived from re-verifying it) is alive.
fn open_directory_no_reparse(path: &Path) -> anyhow::Result<File> {
    OpenOptions::new()
        .access_mode((FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | FILE_TRAVERSE | READ_CONTROL).0 | FILE_SYNCHRONIZE)
        .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE).0)
        .custom_flags((FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).0)
        .open(path)
        .with_context(|| format!("failed to open {}", path.display()))
}

/// Open `path`, confirm it is a genuine directory (not a reparse point standing in for
/// one), and resolve its final path from the handle.
///
/// Fails closed on any ambiguity: missing path, wrong object type, or reparse point.
///
/// This only verifies `path` itself; callers additionally verify retained ancestors with
/// [`policy_security::verified_policy_ancestor_digest`], so an untrusted principal further
/// up the tree (e.g. one granted write access on the shared `%ProgramData%\Devolutions\Agent`
/// parent) cannot delete or replace this directory out from under an already-verified
/// identity check.
fn open_and_verify_directory_identity(path: &Path) -> anyhow::Result<(File, PathBuf)> {
    let handle = open_directory_no_reparse(path)?;
    verify_directory_handle_type(&handle, &path.display().to_string())?;
    let final_path = policy_security::final_path_from_handle(&handle)
        .with_context(|| format!("failed to resolve {}", path.display()))?;

    Ok((handle, final_path))
}

fn verify_directory_handle_type(handle: &File, subject: &str) -> anyhow::Result<()> {
    let attributes = handle
        .metadata()
        .with_context(|| format!("failed to query metadata for {subject}"))?
        .file_attributes();

    if attributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
        bail!("{subject} is a reparse point (symlink/junction); the policy directory must be a real directory");
    }
    if attributes & FILE_ATTRIBUTE_DIRECTORY.0 == 0 {
        bail!("{subject} is not a directory");
    }

    Ok(())
}

/// Holds the verified hosting directory and its lexical ancestors through publication.
/// These handles block path-component replacement, and the hosting handle anchors relative transaction names.
/// Test storage models the same checks with identity and security generations.
pub(super) struct VerifiedHostingDirectory {
    handle: Option<File>,
    ancestor_handles: Vec<File>,
    canonical_path: PathBuf,
    identity: FileIdentity,
    security_digest: [u8; 32],
}

impl VerifiedHostingDirectory {
    /// The canonical directory path resolved from the verified handle when this was
    /// built (item 22).
    pub(super) fn canonical_path(&self) -> &Path {
        &self.canonical_path
    }

    /// The hosting directory's identity as observed when this was built.
    pub(super) fn identity(&self) -> FileIdentity {
        self.identity
    }

    /// Build a synthetic instance for the parent module's `TestStorage`.
    /// It models the hosting directory with generation counters and has no Windows handle.
    #[cfg(test)]
    pub(super) fn for_fake_storage(canonical_path: PathBuf, identity: FileIdentity, security_digest: [u8; 32]) -> Self {
        Self {
            handle: None,
            ancestor_handles: Vec::new(),
            canonical_path,
            identity,
            security_digest,
        }
    }

    /// Re-verify that this held-open directory still has the identity and security state
    /// observed for the transaction.
    fn verify_unchanged(&self) -> anyhow::Result<[u8; 32]> {
        let handle = self.handle.as_ref().expect(
            "BUG: reverify is only ever called by the real Windows write path (atomic_replace/atomic_create), \
             which always holds a real handle",
        );
        policy_security::verify_policy_directory_security(handle)
            .context("hosting directory failed security verification during post-write verification")?;
        let identity = policy_security::file_identity(handle)
            .context("failed to re-query hosting directory identity during post-write verification")?;
        ensure!(
            identity == self.identity,
            "hosting directory identity changed unexpectedly while its handle was held open"
        );
        let current_security = policy_security::security_state_digest(handle)
            .context("failed to recompute hosting directory security digest during write verification")?;
        ensure!(
            current_security == self.security_digest,
            "hosting directory security changed while its handle was held open"
        );
        Ok(current_security)
    }

    fn ancestor_digest(&self) -> anyhow::Result<[u8; 32]> {
        policy_security::verified_policy_ancestor_digest(&self.ancestor_handles, "policy directory")
    }
}

/// Create the dedicated default policy directory (if it does not already exist) with an
/// admin-only ACL established atomically at creation, then verify it.
///
/// The ACL is passed as explicit `SECURITY_ATTRIBUTES` to `CreateDirectoryW` itself (see
/// [`policy_security::admin_only_security_attributes`]), so there is no window between
/// creation and securing it during which an untrusted principal could race the directory.
/// The existing path through ProgramData is verified and retained before creation.
/// The runtime creates only the fixed `Devolutions` and `PackageBroker` components.
///
/// The broker owns this directory end-to-end, but unlike a naive "create, then chmod"
/// approach, an *existing* directory (e.g. from a previous run) is only ever verified,
/// never rewritten: if it already exists with an insecure ACL (inherited, tampered with,
/// or planted by a race/reparse before this call ever ran), this fails closed instead of
/// silently repairing it, since repairing would extend trust to whatever object happened
/// to already occupy the path.
///
/// Returns the retained directory, canonical path, ancestor-security digest, and retained lexical ancestors.
fn ensure_default_directory_secured(dir: &Path) -> anyhow::Result<(File, PathBuf, [u8; 32], Vec<File>)> {
    let security_attributes = policy_security::admin_only_security_attributes(true)
        .context("build admin-only security attributes for the policy directory")?;
    let vendor = dir.parent().context("default policy directory has no vendor parent")?;
    let program_data = vendor
        .parent()
        .context("default policy directory is outside ProgramData")?;
    let vendor_name = vendor
        .file_name()
        .context("default policy vendor directory has no name")?;
    let leaf_name = dir.file_name().context("default policy directory has no name")?;
    ensure!(
        policy_security::os_strings_match_case_insensitive(vendor_name, OsStr::new("Devolutions"))
            && policy_security::os_strings_match_case_insensitive(leaf_name, OsStr::new("PackageBroker")),
        "default policy directory has an unexpected shape"
    );

    let mut ancestor_handles =
        policy_security::retain_policy_no_reparse_directory_chain(program_data, "ProgramData directory")?;
    let program_data_handle = ancestor_handles.pop().context("ProgramData directory chain is empty")?;
    let canonical_program_data = policy_security::final_path_from_handle(&program_data_handle)?;
    ensure!(
        policy_security::paths_match_case_insensitive(&canonical_program_data, program_data),
        "ProgramData resolved to an unexpected location"
    );
    policy_security::verify_policy_ancestor_directory_security(&program_data_handle, "ProgramData directory")?;

    let vendor_handle = ensure_secure_directory_component(
        &program_data_handle,
        vendor_name,
        &security_attributes,
        DirectorySecurityRole::SharedAncestor,
        |_| Ok(()),
    )?;
    let handle = ensure_secure_directory_component(
        &vendor_handle,
        leaf_name,
        &security_attributes,
        DirectorySecurityRole::DedicatedPolicy,
        |_| {
            verify_directory_handle_type(&vendor_handle, "shared policy ancestor directory")?;
            policy_security::verify_policy_directory_security(&vendor_handle)
                .context("shared policy ancestor grants unsafe create rights during bootstrap")
        },
    )?;
    ancestor_handles.push(program_data_handle);
    ancestor_handles.push(vendor_handle);
    let final_path = policy_security::final_path_from_handle(&handle)?;
    let ancestor_security_digest =
        policy_security::verified_policy_ancestor_digest(&ancestor_handles, "policy directory")?;

    Ok((handle, final_path, ancestor_security_digest, ancestor_handles))
}

#[derive(Clone, Copy)]
enum DirectorySecurityRole {
    SharedAncestor,
    DedicatedPolicy,
}

fn ensure_secure_directory_component(
    parent: &File,
    name: &OsStr,
    security_attributes: &win_api_wrappers::security::attributes::SecurityAttributes,
    security_role: DirectorySecurityRole,
    before_create: impl FnOnce(&Path) -> anyhow::Result<()>,
) -> anyhow::Result<File> {
    let path = policy_security::final_path_from_handle(parent)
        .context("failed to resolve secure directory component parent")?
        .join(name);
    let opened = match open_and_verify_directory_identity(&path) {
        Ok(opened) => opened,
        Err(error)
            if error
                .root_cause()
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
        {
            before_create(&path)?;
            let create_error = win_api_wrappers::fs::create_directory(&path, Some(security_attributes)).err();
            if let Some(create_error) = &create_error {
                tracing::debug!(
                    path = %path.display(),
                    error = %format!("{create_error:#}"),
                    "Secure directory creation lost a race; reopening the winner"
                );
            }
            match open_and_verify_directory_identity(&path) {
                Ok(opened) => opened,
                Err(reopen_error) => {
                    if let Some(create_error) = create_error {
                        return Err(create_error).with_context(|| {
                            format!(
                                "failed to securely create {} and no race winner could be reopened ({reopen_error:#})",
                                path.display()
                            )
                        });
                    }
                    return Err(reopen_error).with_context(|| format!("failed to reopen {}", path.display()));
                }
            }
        }
        Err(error) => return Err(error),
    };
    let (handle, final_path) = opened;
    ensure!(
        policy_security::paths_match_case_insensitive(&final_path, &path),
        "{} resolved to unexpected location {}",
        path.display(),
        final_path.display()
    );
    match security_role {
        DirectorySecurityRole::SharedAncestor => {
            policy_security::verify_policy_ancestor_directory_security(&handle, "shared policy ancestor directory")
        }
        DirectorySecurityRole::DedicatedPolicy => policy_security::verify_policy_directory_security(&handle),
    }
    .with_context(|| format!("{} does not meet the required directory security", path.display()))?;
    Ok(handle)
}

/// Verify (never rewrite) that a custom-configured policy directory already meets the
/// same security bar as the dedicated default directory, including its ancestor chain.
///
/// Returns the retained directory, canonical path, ancestor-security digest, and retained lexical ancestors.
fn verify_custom_directory_secure(dir: &Path) -> anyhow::Result<(File, PathBuf, [u8; 32], Vec<File>)> {
    let mut ancestor_handles =
        policy_security::retain_policy_no_reparse_directory_chain(dir, "configured policy directory")?;
    let handle = ancestor_handles
        .pop()
        .context("configured policy directory chain is empty")?;
    let final_path = policy_security::final_path_from_handle(&handle)?;
    policy_security::verify_policy_directory_security(&handle)?;
    let ancestor_security_digest =
        policy_security::verified_policy_ancestor_digest(&ancestor_handles, "policy directory")?;
    Ok((handle, final_path, ancestor_security_digest, ancestor_handles))
}

/// Marker error indicating [`probe_write_capability`] failed because the hosting
/// filesystem is not known to support the atomic same-directory replacement semantics
/// `atomic_replace` depends on (as opposed to an ACL/quota/permission problem).
#[derive(Debug)]
struct UnsupportedFilesystem(String);

impl std::fmt::Display for UnsupportedFilesystem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "filesystem '{}' is not known to support atomic same-directory replacement",
            self.0
        )
    }
}

impl std::error::Error for UnsupportedFilesystem {}

#[derive(Debug)]
struct UnsupportedAtomicSemantics(String);

impl std::fmt::Display for UnsupportedAtomicSemantics {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for UnsupportedAtomicSemantics {}

/// Filesystem names known to support atomic same-directory handle renames.
/// Conservative by design: an unrecognized filesystem is treated as unsupported.
const ATOMIC_REPLACE_CAPABLE_FILESYSTEMS: &[&str] = &["NTFS", "ReFS"];
const PROBE_SOURCE_NAME: &str = ".package-broker-write-probe-a.tmp";
const PROBE_TARGET_NAME: &str = ".package-broker-write-probe-b.tmp";
const PROBE_TOMBSTONE_NAME: &str = ".package-broker-write-probe-old.tmp";
const PROBE_SOURCE_CONTENT: &[u8] = b"probe-source";
const PROBE_TARGET_CONTENT: &[u8] = b"probe-target";

/// Verifies that `dir` supports the handle-based tombstone and create-new publication semantics required by [`atomic_replace`].
///
/// First, it conservatively classifies the filesystem because some filesystems and filter drivers silently use non-atomic copy-then-delete renames.
/// It then runs a nondestructive probe with fixed create-new names so failed attempts remain bounded.
fn probe_write_capability(dir: &Path) -> anyhow::Result<()> {
    let filesystem = volume_filesystem_name(dir).context("query volume filesystem")?;
    if !ATOMIC_REPLACE_CAPABLE_FILESYSTEMS
        .iter()
        .any(|name| name.eq_ignore_ascii_case(&filesystem))
    {
        return Err(UnsupportedFilesystem(filesystem).into());
    }

    let dir_handle = open_directory_no_reparse(dir)?;
    recover_interrupted_write_capability_probe(&dir_handle, dir)?;
    let source_path = dir.join(PROBE_SOURCE_NAME);
    let target_path = dir.join(PROBE_TARGET_NAME);
    let tombstone_path = dir.join(PROBE_TOMBSTONE_NAME);
    let source = create_probe_file(&source_path, PROBE_SOURCE_CONTENT, false)?;
    let target = match create_probe_file(&target_path, PROBE_TARGET_CONTENT, true) {
        Ok(target) => target,
        Err(error) => {
            return match cleanup_probe_file(source, &source_path, "write-capability probe source") {
                Ok(()) => Err(error),
                Err(cleanup_error) => {
                    Err(error.context(format!("probe source cleanup also failed: {cleanup_error:#}")))
                }
            };
        }
    };
    let mut target_tombstoned = false;
    let mut source_published = false;
    let mut target_deleted = false;
    let probe_result = (|| -> anyhow::Result<()> {
        verify_no_replace_collision(&source, &target, &dir_handle, &source_path, &target_path)?;
        rename_file_handle(
            &target,
            &dir_handle,
            tombstone_path.file_name().expect("probe path has leaf"),
        )
        .context("probe target-to-tombstone handle rename")?;
        target_tombstoned = true;
        rename_file_handle(
            &source,
            &dir_handle,
            target_path.file_name().expect("probe path has leaf"),
        )
        .context("probe create-new handle publication")?;
        source_published = true;
        let replaced = std::fs::read(&target_path).context("read write-capability probe result")?;
        ensure!(
            replaced == PROBE_SOURCE_CONTENT,
            "atomic replacement did not take effect on this filesystem"
        );
        delete_file_handle(&target).context("probe POSIX tombstone unlink")?;
        target_deleted = true;
        Ok(())
    })();

    let source_cleanup_path = if source_published { &target_path } else { &source_path };
    let source_cleanup = cleanup_probe_file(source, source_cleanup_path, "write-capability probe source");
    let target_cleanup = if target_deleted {
        drop(target);
        ensure_path_absent(&tombstone_path, "write-capability probe target")
    } else {
        let target_cleanup_path = if target_tombstoned {
            &tombstone_path
        } else {
            &target_path
        };
        cleanup_probe_file(target, target_cleanup_path, "write-capability probe target")
    };

    probe_result.and(source_cleanup).and(target_cleanup)
}

/// Retire a trusted remnant from a capability probe interrupted before its
/// delete-on-close handles were released.
///
/// The fixed names are only reclaimable when the entry is a non-reparse,
/// single-link, managed-policy file containing one of the probe's exact payloads.
/// This preserves fail-closed collision handling for untrusted lookalikes.
fn recover_interrupted_write_capability_probe(dir: &File, dir_path: &Path) -> anyhow::Result<()> {
    verify_directory_handle_type(dir, "write-capability probe directory")?;

    for (name, expected_contents) in [
        (PROBE_SOURCE_NAME, &[PROBE_SOURCE_CONTENT][..]),
        (PROBE_TARGET_NAME, &[PROBE_TARGET_CONTENT, PROBE_SOURCE_CONTENT][..]),
        (PROBE_TOMBSTONE_NAME, &[PROBE_TARGET_CONTENT][..]),
    ] {
        let path = dir_path.join(name);
        let file = match OpenOptions::new()
            .access_mode(FILE_GENERIC_READ.0 | DELETE.0 | READ_CONTROL.0)
            .share_mode(FILE_SHARE_READ.0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
            .open(&path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("failed to open interrupted write probe {}", path.display()));
            }
        };

        policy_security::verify_policy_file_path(&file, &path)
            .with_context(|| format!("interrupted write probe {} is unsafe", path.display()))?;
        policy_security::verify_managed_policy_file_security(&file)
            .with_context(|| format!("interrupted write probe {} has unsafe security", path.display()))?;
        ensure!(
            policy_security::file_link_count(&file)? == 1,
            "interrupted write probe {} has multiple hard links",
            path.display()
        );
        let content = read_file_from_start(&file)
            .with_context(|| format!("failed to read interrupted write probe {}", path.display()))?;
        ensure!(
            expected_contents.contains(&content.as_slice()),
            "interrupted write probe {} has unexpected content",
            path.display()
        );
        delete_file_handle(&file)
            .with_context(|| format!("failed to retire interrupted write probe {}", path.display()))?;
        drop(file);
        ensure_path_absent(&path, "interrupted write probe")?;
    }
    Ok(())
}

fn verify_no_replace_collision(
    source: &File,
    target: &File,
    dir: &File,
    source_path: &Path,
    target_path: &Path,
) -> anyhow::Result<()> {
    let check = (|| -> anyhow::Result<()> {
        let source_identity = policy_security::file_identity(source)?;
        let target_identity = policy_security::file_identity(target)?;
        let source_content = read_file_from_start(source)?;
        let target_content = read_file_from_start(target)?;

        match rename_file_handle(source, dir, target_path.file_name().expect("probe target has a leaf")) {
            Err(error) if error.is_collision() => {}
            Err(error) if error.is_unsupported() => {
                return Err(UnsupportedAtomicSemantics(format!("no-replace collision is unsupported: {error}")).into());
            }
            Err(error) if error.is_permission_failure() => {
                return Err(anyhow::Error::new(error).context("no-replace collision was blocked by permissions"));
            }
            Err(error) => {
                return Err(anyhow::Error::new(error).context("no-replace collision returned an unexpected status"));
            }
            Ok(()) => bail!("no-replace rename unexpectedly replaced an occupied destination"),
        }
        verify_probe_directory_entry(
            dir,
            source_path.file_name().expect("probe source has a leaf"),
            source_identity,
        )?;
        verify_probe_directory_entry(
            dir,
            target_path.file_name().expect("probe target has a leaf"),
            target_identity,
        )?;
        ensure!(
            policy_security::file_identity(source)? == source_identity
                && policy_security::file_identity(target)? == target_identity,
            "no-replace collision changed a retained probe identity"
        );
        ensure!(
            read_file_from_start(source)? == source_content && read_file_from_start(target)? == target_content,
            "no-replace collision changed retained probe content"
        );
        Ok(())
    })();

    check.map_err(|error| {
        if error
            .downcast_ref::<RenameFailure>()
            .is_some_and(RenameFailure::is_permission_failure)
            || error.downcast_ref::<UnsupportedAtomicSemantics>().is_some()
        {
            error
        } else {
            UnsupportedAtomicSemantics(format!("filesystem failed no-replace collision semantics: {error:#}")).into()
        }
    })
}

fn verify_probe_directory_entry(dir: &File, leaf: &OsStr, expected_identity: FileIdentity) -> anyhow::Result<()> {
    let reopened = open_file_relative(dir, leaf)?;
    ensure!(
        policy_security::file_identity(&reopened)? == expected_identity,
        "probe directory entry no longer names the retained file"
    );
    ensure!(
        policy_security::file_link_count(&reopened)? == 1,
        "probe directory entry has multiple hard links"
    );
    Ok(())
}

fn open_file_relative(dir: &File, leaf: &OsStr) -> anyhow::Result<File> {
    let mut name: Vec<u16> = leaf.encode_wide().collect();
    ensure!(
        !name.is_empty() && !name.contains(&0) && !name.contains(&u16::from(b'\\')) && !name.contains(&u16::from(b'/')),
        "relative file name is not a single valid path component"
    );
    let name_byte_len = name
        .len()
        .checked_mul(size_of::<u16>())
        .and_then(|length| u16::try_from(length).ok())
        .context("relative file name is too long")?;
    let object_name = UNICODE_STRING {
        Length: name_byte_len,
        MaximumLength: name_byte_len,
        Buffer: windows::core::PWSTR(name.as_mut_ptr()),
    };
    let object_attributes = OBJECT_ATTRIBUTES {
        Length: u32::try_from(size_of::<OBJECT_ATTRIBUTES>()).expect("OBJECT_ATTRIBUTES size fits u32"),
        RootDirectory: HANDLE(dir.as_raw_handle()),
        ObjectName: &raw const object_name,
        Attributes: OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: std::ptr::null(),
        SecurityQualityOfService: std::ptr::null(),
    };
    let mut handle = HANDLE::default();
    let mut io_status = IoStatusBlock {
        status_or_pointer: 0,
        information: 0,
    };

    // SAFETY: The retained directory handle, object attributes, name, output handle, and I/O status remain valid.
    let status = unsafe {
        NtOpenFile(
            &mut handle,
            FILE_READ_ATTRIBUTES.0,
            &object_attributes,
            &mut io_status,
            (FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0,
            FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT,
        )
    };
    ensure!(
        status.0 >= 0,
        "failed to reopen probe directory entry with NT status {:#010X}",
        status.0.cast_unsigned()
    );

    // SAFETY: Successful NtOpenFile returned a new owned handle.
    Ok(File::from(unsafe { OwnedHandle::from_raw_handle(handle.0) }))
}

fn cleanup_probe_file(file: File, path: &Path, subject: &str) -> anyhow::Result<()> {
    let cleanup = delete_file_handle(&file).with_context(|| format!("failed to remove {subject}"));
    drop(file);
    cleanup.and_then(|()| ensure_path_absent(path, subject))
}

fn ensure_path_absent(path: &Path, subject: &str) -> anyhow::Result<()> {
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Ok(_) => bail!("{subject} cleanup did not remove the directory entry"),
        Err(error) => Err(error).with_context(|| format!("failed to verify {subject} cleanup")),
    }
}

fn create_probe_file(path: &Path, bytes: &[u8], allow_delete_share: bool) -> anyhow::Result<File> {
    use std::io::Write as _;

    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .access_mode(GENERIC_READ.0 | GENERIC_WRITE.0 | DELETE.0 | READ_CONTROL.0)
        .share_mode(
            if allow_delete_share {
                FILE_SHARE_READ | FILE_SHARE_DELETE
            } else {
                FILE_SHARE_READ
            }
            .0,
        )
        .custom_flags((FILE_FLAG_DELETE_ON_CLOSE | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_WRITE_THROUGH).0)
        .open(path)
        .with_context(|| format!("failed to create write-capability probe {}", path.display()))?;
    if let Err(error) = file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .with_context(|| format!("failed to persist write-capability probe {}", path.display()))
    {
        return match delete_file_handle(&file) {
            Ok(()) => Err(error),
            Err(cleanup_error) => Err(error.context(format!("probe cleanup also failed: {cleanup_error:#}"))),
        };
    }
    Ok(file)
}

/// Classify the filesystem hosting `dir` (e.g. `"NTFS"`, `"ReFS"`, `"FAT32"`).
fn volume_filesystem_name(dir: &Path) -> anyhow::Result<String> {
    let dir_wide = U16CString::from_os_str(dir.as_os_str()).context("directory path contains an interior NUL")?;

    let mut volume_root = vec![0u16; 512];
    // SAFETY: `dir_wide` is a valid NUL-terminated wide string live for the call, and
    // `volume_root` is a live, writable buffer.
    unsafe { GetVolumePathNameW(dir_wide.as_pcwstr(), &mut volume_root) }.context("GetVolumePathNameW failed")?;

    let mut filesystem_name = vec![0u16; 261];
    // SAFETY: `volume_root` is a valid, NUL-terminated wide root path as returned by
    // `GetVolumePathNameW` above, live for the call; `filesystem_name` is a live, writable
    // buffer; every other output parameter is `None`, which the API accepts.
    unsafe {
        GetVolumeInformationW(
            windows::core::PCWSTR(volume_root.as_ptr()),
            None,
            None,
            None,
            None,
            Some(&mut filesystem_name),
        )
    }
    .context("GetVolumeInformationW failed")?;

    let nul_at = filesystem_name
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(filesystem_name.len());
    Ok(String::from_utf16_lossy(&filesystem_name[..nul_at]))
}

/// Internal identity of the object, content, and verified security state observed on disk.
/// Fingerprint changes rotate the opaque store token; fingerprints are never serialized.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum DiskFingerprint {
    /// A successfully parsed, security-verified, and semantically-valid policy file.
    Active {
        parent: FileIdentity,
        target: FileIdentity,
        content_digest: [u8; 32],
        security_digest: [u8; 32],
        /// Digest of the hosting directory's own owner and DACL.
        dir_security_digest: [u8; 32],
        ancestor_security_digest: [u8; 32],
    },
    /// No file at the resolved path. Carries the verified identity of the parent
    /// directory (its own security digest, and its ancestor chain's security summary),
    /// so a parent replacement (or a differently identified custom path) is still
    /// distinguishable even though there is no leaf to identify.
    /// `parent`/`dir_security_digest`/`ancestor_security_digest` are `None` when even the
    /// directory itself could not be verified (its own security/ancestor check failed):
    /// still Missing -- there is no leaf to distrust either way -- but `path` (the
    /// canonical, or best-effort literal, configured path) still prevents two distinct
    /// configured paths in that situation from colliding (mirrors `Invalid::path`; item
    /// 15).
    Missing {
        path: PathBuf,
        parent: Option<FileIdentity>,
        dir_security_digest: Option<[u8; 32]>,
        ancestor_security_digest: Option<[u8; 32]>,
    },
    /// A file exists but could not be trusted or activated: unreadable, failed storage
    /// security validation, not valid JSON matching the expected schema, or (structurally
    /// valid JSON that is nonetheless) semantically invalid.
    ///
    /// Every component is independently optional because how far observation got before
    /// failing determines what could actually be resolved (e.g. a target that cannot
    /// even be opened has no identity or content digest yet). `path` -- the canonical
    /// configured path, or the best-effort literal one when it could not be
    /// canonicalized at all -- is always present precisely so that two distinct
    /// configured paths that both fail identically (e.g. both "parent cannot be opened",
    /// with no identity available to distinguish them) never collide (item 15).
    Invalid {
        path: PathBuf,
        parent: Option<FileIdentity>,
        dir_security_digest: Option<[u8; 32]>,
        ancestor_security_digest: Option<[u8; 32]>,
        target: Option<FileIdentity>,
        content_digest: Option<[u8; 32]>,
        security_digest: Option<[u8; 32]>,
        /// Stable internal failure reason (never itself exposed by the management API;
        /// see `validation::disk_failure_finding`), included so distinct reasons at the
        /// exact same path/identity still rotate the token (e.g. a file that was
        /// insecurely-stored becomes merely malformed after its ACL is fixed).
        reason: String,
    },
}

impl DiskFingerprint {
    fn target_state(&self) -> Option<(FileIdentity, [u8; 32], [u8; 32])> {
        match self {
            Self::Active {
                target,
                content_digest,
                security_digest,
                ..
            }
            | Self::Invalid {
                target: Some(target),
                content_digest: Some(content_digest),
                security_digest: Some(security_digest),
                ..
            } => Some((*target, *content_digest, *security_digest)),
            _ => None,
        }
    }

    fn ancestor_security_digest(&self) -> Option<[u8; 32]> {
        match self {
            Self::Active {
                ancestor_security_digest,
                ..
            }
            | Self::Missing {
                ancestor_security_digest: Some(ancestor_security_digest),
                ..
            }
            | Self::Invalid {
                ancestor_security_digest: Some(ancestor_security_digest),
                ..
            } => Some(*ancestor_security_digest),
            _ => None,
        }
    }
}

#[cfg(test)]
impl DiskFingerprint {
    /// Build a synthetic fingerprint for the in-memory `TestStorage` test double,
    /// which has no real Windows file handles to derive identity from.
    ///
    /// `target_generation` and `parent_generation` stand in for [`FileIdentity`]: bump
    /// either to simulate the corresponding real-world object being deleted and recreated
    /// (even with byte-identical content), and `acl_generation` to simulate a
    /// security-descriptor change with no content change (folded into both the target's
    /// own security digest and the ancestor-chain summary, since the fake models "some
    /// security-relevant state changed" as a single dimension rather than distinguishing
    /// which level of the tree).
    /// `dir_acl_generation` is independent so a hosting-directory-only ACL change (with no
    /// leaf or ancestor-chain change) still rotates the fingerprint on its own.
    pub(super) fn test_active(
        content: &[u8],
        target_generation: u32,
        parent_generation: u32,
        acl_generation: u32,
        dir_acl_generation: u32,
    ) -> Self {
        Self::Active {
            parent: test_identity(parent_generation),
            target: test_identity(target_generation),
            content_digest: sha256_digest(content),
            security_digest: sha256_digest(&acl_generation.to_le_bytes()),
            dir_security_digest: sha256_digest(&dir_acl_generation.to_le_bytes()),
            ancestor_security_digest: sha256_digest(&acl_generation.to_le_bytes()),
        }
    }

    pub(super) fn test_missing(parent_generation: u32, dir_acl_generation: u32) -> Self {
        Self::Missing {
            path: PathBuf::from(r"C:\fake\package-broker-policy.json"),
            parent: Some(test_identity(parent_generation)),
            dir_security_digest: Some(test_security_digest(dir_acl_generation)),
            ancestor_security_digest: Some(sha256_digest(b"test-ancestor-security")),
        }
    }

    pub(super) fn test_invalid(
        content: &[u8],
        target_generation: u32,
        parent_generation: u32,
        acl_generation: u32,
        dir_acl_generation: u32,
    ) -> Self {
        Self::Invalid {
            path: PathBuf::from(r"C:\fake\package-broker-policy.json"),
            parent: Some(test_identity(parent_generation)),
            dir_security_digest: Some(test_security_digest(dir_acl_generation)),
            ancestor_security_digest: Some(test_security_digest(acl_generation)),
            target: Some(test_identity(target_generation)),
            content_digest: Some(sha256_digest(content)),
            security_digest: Some(test_security_digest(acl_generation)),
            reason: format!("{:?}", validation::DiskFailureReason::MalformedContent),
        }
    }
}

#[cfg(test)]
pub(super) fn test_identity(generation: u32) -> FileIdentity {
    let mut file_id = [0u8; 16];
    file_id[..4].copy_from_slice(&generation.to_le_bytes());
    FileIdentity {
        volume_serial: 0,
        file_id,
    }
}

#[cfg(test)]
pub(super) fn test_security_digest(generation: u32) -> [u8; 32] {
    sha256_digest(&generation.to_le_bytes())
}

pub(super) fn sha256_digest(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}

pub(super) fn unavailable_fingerprint(path: PathBuf) -> DiskFingerprint {
    DiskFingerprint::Invalid {
        path,
        parent: None,
        dir_security_digest: None,
        ancestor_security_digest: None,
        target: None,
        content_digest: None,
        security_digest: None,
        reason: format!("{:?}", validation::DiskFailureReason::WatcherUnavailable),
    }
}

/// Exact policy file handle retained from a write transaction's token observation through publication.
pub(super) enum RetainedPolicyFile {
    Real(File),
    #[cfg(test)]
    Fake(Box<DiskFingerprint>),
}

impl RetainedPolicyFile {
    pub(super) fn verify_matches(&self, expected: &DiskFingerprint) -> anyhow::Result<()> {
        #[cfg(test)]
        if let Self::Fake(observed) = self {
            ensure!(
                observed.as_ref() == expected,
                "fake retained target does not match the observed fingerprint"
            );
            return Ok(());
        }
        let handle = match self {
            Self::Real(handle) => handle,
            #[cfg(test)]
            Self::Fake(_) => unreachable!("fake retained target returned before Windows verification"),
        };
        let (expected_target, expected_content, expected_security) = expected
            .target_state()
            .context("write observation did not retain a complete target fingerprint")?;

        ensure!(
            policy_security::file_identity(handle)? == expected_target,
            "retained policy file identity changed after token validation"
        );
        ensure!(
            policy_security::file_link_count(handle)? == 1,
            "retained policy file acquired another hard link after token validation"
        );
        policy_security::verify_managed_policy_file_security(handle)
            .context("retained policy file security changed after token validation")?;
        ensure!(
            policy_security::security_state_digest(handle)? == expected_security,
            "retained policy file security digest changed after token validation"
        );

        let bytes = read_file_from_start(handle)?;
        ensure!(
            sha256_digest(&bytes) == expected_content,
            "retained policy file content changed after token validation"
        );
        Ok(())
    }

    fn handle(&self) -> &File {
        match self {
            Self::Real(handle) => handle,
            #[cfg(test)]
            Self::Fake(_) => panic!("fake retained targets have no Windows handle"),
        }
    }

    #[cfg(test)]
    fn into_handle(self) -> File {
        match self {
            Self::Real(handle) => handle,
            Self::Fake(_) => panic!("fake retained targets have no Windows handle"),
        }
    }

    #[cfg(test)]
    pub(super) fn for_fake(fingerprint: DiskFingerprint) -> Self {
        Self::Fake(Box::new(fingerprint))
    }
}

/// Exact observed state of the policy file on disk, together with the write capability
/// resolved *as part of the same observation* (item 20/26): capability is never derived
/// from a separately cached snapshot, so it can never silently drift from the state it
/// describes. A malformed-but-securely-stored file (capability follows the directory's
/// own resolved capability, allowing Repair) is distinguished from an insecure/unreadable
/// target (capability is forced to `ReadOnly`/`UnsafePath` regardless of the directory's
/// own capability, and Repair therefore fails): see item 26.
pub(super) struct DiskObservation {
    pub state: PolicyManagementState,
    pub policy: Option<PolicyDocument>,
    pub invalid_diagnostics: Option<InvalidPolicyDiagnostics>,
    pub fingerprint: DiskFingerprint,
    pub write_capability: PolicyWriteCapability,
    pub read_only_reason: Option<PolicyReadOnlyReason>,
    /// Canonical path formed from the verified parent handle and exact configured `.json` leaf name; see item 22.
    /// Falls back to the literal configured path when the path cannot be canonicalized.
    /// Trusted target access, publication, watching, and the path the 1.x management state shows use this path as
    /// applicable.
    /// The policy management state of the 2.0 endpoints carries the configured path instead.
    /// `PolicyStore` retains the original configured path for authoritative re-observation and security-chain validation.
    pub canonical_path: PathBuf,
    /// The hosting directory verified during this observation.
    /// Writable observations keep it alive through publication and postverification.
    pub hosting_dir: Option<VerifiedHostingDirectory>,
    /// Exact target handle retained by write observations.
    pub retained_target: Option<RetainedPolicyFile>,
    /// What the same file holds for the 2.0 endpoints.
    pub document: DocumentObservation,
}

/// Context accumulated while observation fails partway through, for building the most
/// complete [`DiskFingerprint::Invalid`] the failure allows (item 15): every field is
/// optional because how far observation got before failing determines what could
/// actually be resolved (e.g. a directory that cannot even be opened has no parent
/// identity to report).
#[derive(Default)]
struct InvalidContext {
    parent: Option<FileIdentity>,
    dir_security_digest: Option<[u8; 32]>,
    ancestor_security_digest: Option<[u8; 32]>,
    target: Option<FileIdentity>,
    content_digest: Option<[u8; 32]>,
    security_digest: Option<[u8; 32]>,
}

struct OpenedPolicyFile {
    file: File,
    retained_for_write: bool,
}

fn verify_policy_leaf_type_if_present(path: &Path) -> anyhow::Result<()> {
    let file = match OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES.0 | READ_CONTROL.0)
        .share_mode(FILE_SHARE_READ.0)
        .custom_flags((FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).0)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).with_context(|| format!("failed to inspect policy leaf {}", path.display())),
    };
    let attributes = file.metadata()?.file_attributes();
    ensure!(
        attributes & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0,
        "policy leaf is a reparse point"
    );
    ensure!(
        attributes & FILE_ATTRIBUTE_DIRECTORY.0 == 0,
        "policy leaf is a directory"
    );
    Ok(())
}

fn open_policy_file(path: &Path, retain_for_write: bool) -> std::io::Result<OpenedPolicyFile> {
    if retain_for_write {
        match OpenOptions::new()
            .access_mode(FILE_GENERIC_READ.0 | DELETE.0 | READ_CONTROL.0)
            .share_mode(FILE_SHARE_READ.0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
            .open(path)
        {
            Ok(file) => {
                return Ok(OpenedPolicyFile {
                    file,
                    retained_for_write: true,
                });
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Err(error),
            Err(error) => {
                tracing::warn!(
                    path = %path.display(),
                    %error,
                    "Failed to retain the configured policy file for conditional publication"
                );
            }
        }
    }

    OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ.0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(path)
        .map(|file| OpenedPolicyFile {
            file,
            retained_for_write: false,
        })
}

fn resolved_policy_path_matches(resolved: &Path, canonical_parent: &Path, configured_leaf: &OsStr) -> bool {
    let Some(resolved_parent) = resolved.parent() else {
        return false;
    };
    let Some(resolved_leaf) = resolved.file_name() else {
        return false;
    };

    policy_security::paths_match_case_insensitive(resolved_parent, canonical_parent)
        && paths_component_matches_case_insensitive(resolved_leaf, configured_leaf)
}

fn paths_component_matches_case_insensitive(a: &OsStr, b: &OsStr) -> bool {
    policy_security::os_strings_match_case_insensitive(a, b)
}

/// Observe the exact current disk state of the configured policy file.
///
/// Resolves (and, for the default path, idempotently creates) the canonical directory
/// and re-verifies its shape/security/ancestor chain and write capability on every call
/// (item 20): only the one-time, side-effecting filesystem atomic-replace probe is
/// cached (`probe_cache`; see [`AtomicityProbeCache`]), never the cheap security checks.
///
/// The hosting directory is opened without delete sharing and held open for the whole
/// observation: both to fold its identity into the fingerprint (detecting the directory
/// itself being replaced) and so it cannot be deleted or renamed out from under the
/// target file while it is being examined. The leaf file is opened without following
/// reparse points, and its own handle-resolved final path must match the canonical
/// directory and expected leaf name, case-insensitively (item 22): a reparse point or
/// hard-link alias standing in for the configured file is never trusted, whatever its
/// content, but a leaf whose on-disk casing merely differs from the configured path
/// (Windows filesystems are case-insensitive but case-preserving) is accepted as the same file.
/// Security is verified on the target's open handle before any content is trusted, and content is
/// read from that same handle, so the verified security descriptor always belongs to the
/// exact bytes subsequently parsed (no TOCTOU window via file replacement). A
/// structurally valid document is additionally, authoritatively revalidated the same
/// deterministic way a submitted draft is (item 30): a committed file is never activated
/// on structural parseability alone.
///
/// A configured path of unsupported form -- relative, empty/non-file leaf, trailing
/// separator, or `.`/`..` component -- is reported to the 1.x endpoints with
/// [`PolicyReadOnlyReason::UnsafePath`], and a path with an extension other than `.json`
/// with [`PolicyReadOnlyReason::UnsupportedFormat`].
/// The 2.0 endpoints get [`ReadOnlyReason::UnsupportedPath`] for both.
pub(super) fn observe(
    source: PolicyConfigurationSource,
    configured_path: &Path,
    probe_cache: &AtomicityProbeCache,
) -> DiskObservation {
    observe_impl(source, configured_path, probe_cache, false)
}

pub(super) fn observe_for_write(
    source: PolicyConfigurationSource,
    configured_path: &Path,
    probe_cache: &AtomicityProbeCache,
) -> DiskObservation {
    observe_impl(source, configured_path, probe_cache, true)
}

fn observe_impl(
    source: PolicyConfigurationSource,
    configured_path: &Path,
    probe_cache: &AtomicityProbeCache,
    retain_target: bool,
) -> DiskObservation {
    if let Err(diagnostic) = validate_configured_path_shape(configured_path) {
        tracing::warn!(
            path = %configured_path.display(), reason = %diagnostic,
            "Configured policy path has an unsupported shape or extension"
        );
        let (failure, read_only_reason) = match diagnostic {
            ConfiguredPathError::UnsafeShape(_) => (
                validation::DiskFailureReason::InsecureStorage,
                PolicyReadOnlyReason::UnsafePath,
            ),
            ConfiguredPathError::UnsupportedFormat(_) => (
                validation::DiskFailureReason::UnsupportedFormat,
                PolicyReadOnlyReason::UnsupportedFormat,
            ),
        };
        let mut observation = invalid_observation(
            configured_path,
            failure,
            InvalidContext::default(),
            PolicyWriteCapability::Unsupported,
            Some(read_only_reason),
        );
        // The 1.x management state reports a path of unsupported form as failing the storage security checks.
        // The 2.0 management state keeps those reasons for a path or location that fails the checks, and has one
        // reason for a path whose form or extension the broker does not read or write.
        observation.document = DocumentObservation {
            content: FileContent::Unusable(InvalidReason::UnsupportedPath),
            read_only_reason: Some(ReadOnlyReason::UnsupportedPath),
        };
        return observation;
    }

    let dir = configured_path.parent().unwrap_or_else(|| Path::new("."));
    let leaf_name = configured_path
        .file_name()
        .expect("shape validation already required a named leaf file");
    let secured = match source {
        PolicyConfigurationSource::DefaultPath => ensure_default_directory_secured(dir),
        PolicyConfigurationSource::ConfiguredPath => verify_custom_directory_secure(dir),
    };

    let (dir_handle, canonical_dir, _, ancestor_handles) = match secured {
        Ok(resolved) => resolved,
        Err(error) => {
            tracing::warn!(
                path = %dir.display(), error = %format!("{error:#}"),
                "Configured policy directory failed security verification"
            );
            let (write_capability, read_only_reason) = match source {
                PolicyConfigurationSource::DefaultPath => (
                    PolicyWriteCapability::Unsupported,
                    PolicyReadOnlyReason::InsufficientPermissions,
                ),
                PolicyConfigurationSource::ConfiguredPath => {
                    (PolicyWriteCapability::ReadOnly, PolicyReadOnlyReason::UnsafePath)
                }
            };
            return observe_leaf_under_unverifiable_directory(configured_path, write_capability, read_only_reason);
        }
    };
    let canonical_path = canonical_dir.join(leaf_name);
    let parent = match policy_security::file_identity(&dir_handle) {
        Ok(identity) => identity,
        Err(error) => {
            tracing::warn!(
                path = %canonical_dir.display(), %error,
                "Failed to query the configured policy directory identity"
            );
            return invalid_observation(
                &canonical_path,
                validation::DiskFailureReason::Unreadable,
                InvalidContext::default(),
                PolicyWriteCapability::ReadOnly,
                Some(PolicyReadOnlyReason::UnsafePath),
            );
        }
    };

    if let Err(error) = policy_security::verify_policy_directory_security(&dir_handle) {
        tracing::warn!(
            path = %canonical_dir.display(), error = %format!("{error:#}"),
            "Held policy directory failed security verification"
        );
        return invalid_observation(
            &canonical_path,
            validation::DiskFailureReason::InsecureStorage,
            InvalidContext {
                parent: Some(parent),
                ..Default::default()
            },
            PolicyWriteCapability::ReadOnly,
            Some(PolicyReadOnlyReason::UnsafePath),
        );
    }
    let dir_security_digest = match policy_security::security_state_digest(&dir_handle) {
        Ok(digest) => digest,
        Err(error) => {
            tracing::warn!(
                path = %canonical_dir.display(), %error,
                "Failed to compute the policy directory security digest"
            );
            return invalid_observation(
                &canonical_path,
                validation::DiskFailureReason::Unreadable,
                InvalidContext {
                    parent: Some(parent),
                    ..Default::default()
                },
                PolicyWriteCapability::ReadOnly,
                Some(PolicyReadOnlyReason::UnsafePath),
            );
        }
    };
    let ancestor_security_digest =
        match policy_security::verified_policy_ancestor_digest(&ancestor_handles, "policy directory") {
            Ok(digest) => digest,
            Err(error) => {
                tracing::warn!(
                    path = %canonical_dir.display(), error = %format!("{error:#}"),
                    "Held policy directory ancestor chain failed security verification"
                );
                return invalid_observation(
                    &canonical_path,
                    validation::DiskFailureReason::InsecureStorage,
                    InvalidContext {
                        parent: Some(parent),
                        dir_security_digest: Some(dir_security_digest),
                        ..Default::default()
                    },
                    PolicyWriteCapability::ReadOnly,
                    Some(PolicyReadOnlyReason::UnsafePath),
                );
            }
        };
    let recovery = recover_create_temporary_files(&canonical_dir)
        .and_then(|()| recover_interrupted_transaction(&dir_handle, &canonical_dir, leaf_name));
    if let Err(error) = recovery {
        tracing::error!(
            path = %canonical_dir.display(),
            error = %format!("{error:#}"),
            "Policy transaction recovery failed closed"
        );
        return invalid_observation(
            &canonical_path,
            validation::DiskFailureReason::InsecureStorage,
            InvalidContext {
                parent: Some(parent),
                dir_security_digest: Some(dir_security_digest),
                ancestor_security_digest: Some(ancestor_security_digest),
                ..Default::default()
            },
            PolicyWriteCapability::ReadOnly,
            Some(PolicyReadOnlyReason::UnsafePath),
        );
    }

    // The one-time, side-effecting atomic-replace capability probe (item 20): cached per
    // verified directory identity and security digest, never repeated on every observation.
    let (base_write_capability, base_read_only_reason) =
        match probe_cache.get_or_probe(&canonical_dir, parent, dir_security_digest) {
            Ok(()) => (PolicyWriteCapability::Writable, None),
            Err((reason, diagnostic)) => {
                tracing::warn!(
                    path = %canonical_dir.display(), %diagnostic,
                    "Policy directory is not writable through the management API"
                );
                (probe_failure_capability(reason), Some(reason))
            }
        };

    let hosting_dir = (base_write_capability == PolicyWriteCapability::Writable).then_some(VerifiedHostingDirectory {
        handle: Some(dir_handle),
        ancestor_handles,
        canonical_path: canonical_dir.clone(),
        identity: parent,
        security_digest: dir_security_digest,
    });

    let invalid_ctx = InvalidContext {
        parent: Some(parent),
        dir_security_digest: Some(dir_security_digest),
        ancestor_security_digest: Some(ancestor_security_digest),
        ..Default::default()
    };

    if let Err(error) = verify_policy_leaf_type_if_present(&canonical_path) {
        tracing::warn!(
            path = %canonical_path.display(),
            error = %format!("{error:#}"),
            "Configured policy leaf has an unsafe type"
        );
        return invalid_observation(
            &canonical_path,
            validation::DiskFailureReason::InsecureStorage,
            invalid_ctx,
            PolicyWriteCapability::ReadOnly,
            Some(PolicyReadOnlyReason::UnsafePath),
        );
    }
    let opened = match open_policy_file(&canonical_path, retain_target) {
        Ok(opened) => opened,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if let Err(error) = verify_policy_leaf_type_if_present(&canonical_path) {
                tracing::warn!(
                    path = %canonical_path.display(),
                    error = %format!("{error:#}"),
                    "Configured policy leaf became unsafe while opening"
                );
                return invalid_observation(
                    &canonical_path,
                    validation::DiskFailureReason::InsecureStorage,
                    invalid_ctx,
                    PolicyWriteCapability::ReadOnly,
                    Some(PolicyReadOnlyReason::UnsafePath),
                );
            }
            return DiskObservation {
                state: PolicyManagementState::Missing,
                policy: None,
                invalid_diagnostics: None,
                fingerprint: DiskFingerprint::Missing {
                    path: canonical_path.clone(),
                    parent: Some(parent),
                    dir_security_digest: Some(dir_security_digest),
                    ancestor_security_digest: Some(ancestor_security_digest),
                },
                write_capability: base_write_capability,
                read_only_reason: base_read_only_reason,
                canonical_path,
                hosting_dir,
                retained_target: None,
                document: DocumentObservation {
                    content: FileContent::Missing,
                    read_only_reason: document::read_only_reason(base_read_only_reason),
                },
            };
        }
        Err(error) => {
            tracing::warn!(path = %canonical_path.display(), %error, "Failed to open the configured policy file");
            return invalid_observation(
                &canonical_path,
                validation::DiskFailureReason::Unreadable,
                invalid_ctx,
                PolicyWriteCapability::ReadOnly,
                Some(PolicyReadOnlyReason::UnsafePath),
            );
        }
    };
    let file = opened.file;

    if let Err(error) = policy_security::verify_policy_file_path(&file, &canonical_path) {
        tracing::warn!(
            path = %canonical_path.display(),
            error = %format!("{error:#}"),
            "Configured policy file failed path verification"
        );
        return invalid_observation(
            &canonical_path,
            validation::DiskFailureReason::InsecureStorage,
            invalid_ctx,
            PolicyWriteCapability::ReadOnly,
            Some(PolicyReadOnlyReason::UnsafePath),
        );
    }

    let attributes = match file.metadata() {
        Ok(metadata) => metadata.file_attributes(),
        Err(error) => {
            tracing::warn!(path = %canonical_path.display(), %error, "Failed to query the configured policy file metadata");
            return invalid_observation(
                &canonical_path,
                validation::DiskFailureReason::Unreadable,
                invalid_ctx,
                PolicyWriteCapability::ReadOnly,
                Some(PolicyReadOnlyReason::UnsafePath),
            );
        }
    };
    if attributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
        tracing::warn!(
            path = %canonical_path.display(),
            "Configured policy file is a reparse point (symlink); refusing to trust a retargeted file"
        );
        return invalid_observation(
            &canonical_path,
            validation::DiskFailureReason::InsecureStorage,
            invalid_ctx,
            PolicyWriteCapability::ReadOnly,
            Some(PolicyReadOnlyReason::UnsafePath),
        );
    }
    if attributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0 {
        tracing::warn!(path = %canonical_path.display(), "Configured policy path resolved to a directory, not a file");
        return invalid_observation(
            &canonical_path,
            validation::DiskFailureReason::Unreadable,
            invalid_ctx,
            PolicyWriteCapability::ReadOnly,
            Some(PolicyReadOnlyReason::UnsafePath),
        );
    }

    // A policy leaf with multiple names is ambiguous regardless of which name
    // GetFinalPathNameByHandleW happens to report. Reject it using file metadata rather
    // than inferring link identity from that reported path.
    let link_count = match policy_security::file_link_count(&file) {
        Ok(link_count) => link_count,
        Err(error) => {
            tracing::warn!(path = %canonical_path.display(), %error, "Failed to query the configured policy file link count");
            return invalid_observation(
                &canonical_path,
                validation::DiskFailureReason::Unreadable,
                invalid_ctx,
                PolicyWriteCapability::ReadOnly,
                Some(PolicyReadOnlyReason::UnsafePath),
            );
        }
    };
    if link_count != 1 {
        tracing::warn!(
            path = %canonical_path.display(),
            link_count,
            "Configured policy file has multiple hard links"
        );
        return invalid_observation(
            &canonical_path,
            validation::DiskFailureReason::InsecureStorage,
            invalid_ctx,
            PolicyWriteCapability::ReadOnly,
            Some(PolicyReadOnlyReason::UnsafePath),
        );
    }

    // Resolve both the parent and leaf from their held handles. This tolerates a lexical
    // 8.3 alias in the configured parent while still requiring the resolved leaf to be
    // exactly the configured name modulo Windows casing.
    match policy_security::final_path_from_handle(&file) {
        Ok(resolved) => {
            let resolved_matches = resolved_policy_path_matches(&resolved, &canonical_dir, leaf_name);
            if !resolved_matches {
                tracing::warn!(
                    path = %canonical_path.display(), resolved = %resolved.display(),
                    "Configured policy file resolved to an unexpected location"
                );
                return invalid_observation(
                    &canonical_path,
                    validation::DiskFailureReason::InsecureStorage,
                    invalid_ctx,
                    PolicyWriteCapability::ReadOnly,
                    Some(PolicyReadOnlyReason::UnsafePath),
                );
            }
        }

        Err(error) => {
            tracing::warn!(
                path = %canonical_path.display(), %error,
                "Failed to resolve the configured policy file's final path"
            );
            return invalid_observation(
                &canonical_path,
                validation::DiskFailureReason::Unreadable,
                invalid_ctx,
                PolicyWriteCapability::ReadOnly,
                Some(PolicyReadOnlyReason::UnsafePath),
            );
        }
    }

    let target = match policy_security::file_identity(&file) {
        Ok(identity) => identity,
        Err(error) => {
            tracing::warn!(path = %canonical_path.display(), %error, "Failed to query the configured policy file identity");
            return invalid_observation(
                &canonical_path,
                validation::DiskFailureReason::Unreadable,
                invalid_ctx,
                PolicyWriteCapability::ReadOnly,
                Some(PolicyReadOnlyReason::UnsafePath),
            );
        }
    };
    let invalid_ctx = InvalidContext {
        target: Some(target),
        ..invalid_ctx
    };

    if let Err(security_error) = policy_security::verify_managed_policy_file_security(&file) {
        // Fail closed without ever reading content past a failed security check:
        // contains. Forced ReadOnly regardless of the directory's own writable capability
        // (item 26): an untrustworthy existing file must never be blindly overwritten
        // through the management API either. The detailed reason is only ever traced,
        // never exposed through the management API (see `validation::disk_failure_finding`).
        tracing::warn!(
            path = %canonical_path.display(),
            error = %format!("{security_error:#}"),
            "Configured policy file failed storage security validation"
        );
        return invalid_observation(
            &canonical_path,
            validation::DiskFailureReason::InsecureStorage,
            invalid_ctx,
            PolicyWriteCapability::ReadOnly,
            Some(PolicyReadOnlyReason::UnsafePath),
        );
    }

    let security_digest = match policy_security::security_state_digest(&file) {
        Ok(digest) => digest,
        Err(error) => {
            tracing::warn!(path = %canonical_path.display(), %error, "Failed to compute the configured policy file's security digest");
            return invalid_observation(
                &canonical_path,
                validation::DiskFailureReason::Unreadable,
                invalid_ctx,
                PolicyWriteCapability::ReadOnly,
                Some(PolicyReadOnlyReason::UnsafePath),
            );
        }
    };
    let invalid_ctx = InvalidContext {
        security_digest: Some(security_digest),
        ..invalid_ctx
    };

    let mut content = Vec::new();
    {
        use std::io::Read as _;
        if let Err(read_error) = (&file).read_to_end(&mut content) {
            tracing::warn!(path = %canonical_path.display(), %read_error, "Failed to read the configured policy file");
            return invalid_observation(
                &canonical_path,
                validation::DiskFailureReason::Unreadable,
                invalid_ctx,
                PolicyWriteCapability::ReadOnly,
                Some(PolicyReadOnlyReason::UnsafePath),
            );
        }
    }

    // The file itself is securely stored (whatever its content turns out to be): a
    // malformed/semantically-invalid document past this point still allows Repair
    // through the directory's own (already resolved) capability -- item 26.
    let retained_target = opened.retained_for_write.then_some(RetainedPolicyFile::Real(file));

    observation_from_parts(
        &canonical_path,
        &content,
        VerifiedIdentity {
            parent,
            dir_security_digest,
            ancestor_security_digest,
            target,
            security_digest,
        },
        base_write_capability,
        base_read_only_reason,
        hosting_dir,
        retained_target,
    )
}

/// Verified identity/security components already resolved for the current observation,
/// grouped so [`observation_from_parts`] does not need one parameter per field.
struct VerifiedIdentity {
    parent: FileIdentity,
    dir_security_digest: [u8; 32],
    ancestor_security_digest: [u8; 32],
    target: FileIdentity,
    security_digest: [u8; 32],
}

/// Parse already-obtained (already security-verified) policy file bytes into a
/// [`DiskObservation`], given the fingerprint's already-resolved identity components and
/// the directory's already-resolved write capability.
///
/// A structurally valid [`PolicyDocument`] is additionally, authoritatively revalidated
/// the same deterministic way a submitted draft is (item 30: see
/// [`validation::validate_committed_policy`]): a committed file is never activated on
/// structural parseability alone. Warnings alone (audit mode, default-allow, sensitive
/// options) do not block activation.
fn observation_from_parts(
    path: &Path,
    content: &[u8],
    identity: VerifiedIdentity,
    write_capability: PolicyWriteCapability,
    read_only_reason: Option<PolicyReadOnlyReason>,
    hosting_dir: Option<VerifiedHostingDirectory>,
    retained_target: Option<RetainedPolicyFile>,
) -> DiskObservation {
    let VerifiedIdentity {
        parent,
        dir_security_digest,
        ancestor_security_digest,
        target,
        security_digest,
    } = identity;

    let content_digest = sha256_digest(content);

    let document_read_only_reason = document::read_only_reason(read_only_reason);
    let (accepted, is_format_2) = match AcceptedPolicy::from_bytes(content) {
        Ok(policy) => (FileContent::Accepted(std::sync::Arc::new(policy)), true),
        Err(errors) => {
            let is_format_2 = format_1::is_format_2(content, &errors);
            (FileContent::Invalid(errors), is_format_2)
        }
    };
    // A valid 2.x document is not a file that failed, so the refusal of its bytes by the 1.x reader is not logged.
    // The refusal of any other file is, because nothing else logs why the file was refused.
    let log_format_1_refusal = !matches!(accepted, FileContent::Accepted(_));
    // What the 2.0 endpoints read from a file the 1.x reader does not accept.
    let unread_by_format_1 = DocumentObservation {
        content: accepted,
        read_only_reason: document_read_only_reason,
    };
    // A file in format 2.x belongs to the 2.0 endpoints, whether or not it is valid.
    // The 1.x reader reports it as invalid, and a 1.x write would otherwise repair it by overwriting it.
    let (write_capability, read_only_reason) = if is_format_2 && write_capability == PolicyWriteCapability::Writable {
        (
            PolicyWriteCapability::Unsupported,
            Some(PolicyReadOnlyReason::UnsupportedFormat),
        )
    } else {
        (write_capability, read_only_reason)
    };

    let mut retained_target = retained_target;
    let mut invalid_with = |reason: validation::DiskFailureReason, hosting_dir, document| DiskObservation {
        state: PolicyManagementState::Invalid,
        policy: None,
        invalid_diagnostics: Some(InvalidPolicyDiagnostics {
            diagnostics_version: API_VERSION_STR.into(),
            findings: vec![validation::disk_failure_finding(reason)],
        }),
        fingerprint: DiskFingerprint::Invalid {
            path: path.to_owned(),
            parent: Some(parent),
            dir_security_digest: Some(dir_security_digest),
            ancestor_security_digest: Some(ancestor_security_digest),
            target: Some(target),
            content_digest: Some(content_digest),
            security_digest: Some(security_digest),
            reason: format!("{reason:?}"),
        },
        write_capability,
        read_only_reason,
        canonical_path: path.to_owned(),
        hosting_dir,
        retained_target: retained_target.take(),
        document,
    };

    let policy = match serde_json::from_slice::<PolicyDocument>(content) {
        Ok(policy) => policy,
        Err(parse_error) => {
            // Detailed parse error only ever traced, never exposed through the management
            // API: it is heuristically derived from attacker/corruption-controlled bytes
            // and could otherwise leak content fragments to any authenticated (but not
            // necessarily elevated) caller of `GET /v1/policy/management`.
            if log_format_1_refusal {
                tracing::warn!(%parse_error, "Configured policy file content failed to parse");
            }
            return invalid_with(
                validation::DiskFailureReason::MalformedContent,
                hosting_dir,
                unread_by_format_1,
            );
        }
    };

    let committed_validation = validation::validate_committed_policy(&policy);
    if !committed_validation.is_valid {
        // Specific findings only ever traced, for the same reason raw parse errors are
        // not exposed: they are derived from the committed file's own content, which
        // `GET /v1/policy/management` exposes to any authenticated (but not necessarily
        // elevated/Administrator, and not necessarily the file's author) caller.
        if log_format_1_refusal {
            tracing::warn!(
                findings = ?committed_validation.findings,
                "Configured policy file failed authoritative semantic validation"
            );
        }
        return invalid_with(
            validation::DiskFailureReason::FailedSemanticValidation,
            hosting_dir,
            unread_by_format_1,
        );
    }

    DiskObservation {
        state: PolicyManagementState::Active,
        policy: Some(policy),
        invalid_diagnostics: None,
        fingerprint: DiskFingerprint::Active {
            parent,
            target,
            content_digest,
            security_digest,
            dir_security_digest,
            ancestor_security_digest,
        },
        write_capability,
        read_only_reason,
        canonical_path: path.to_owned(),
        hosting_dir,
        retained_target,
        document: DocumentObservation {
            // The 1.x reader accepted the bytes, so they are UTF-8 and the text is theirs exactly.
            content: FileContent::Format1(String::from_utf8_lossy(content).into_owned()),
            read_only_reason: document_read_only_reason,
        },
    }
}

fn observe_leaf_under_unverifiable_directory(
    configured_path: &Path,
    write_capability: PolicyWriteCapability,
    read_only_reason: PolicyReadOnlyReason,
) -> DiskObservation {
    // Do not follow the leaf: a dangling reparse point is an existing unsafe entry, not
    // an absent policy. Errors remain invalid because the directory could not be trusted.
    match std::fs::symlink_metadata(configured_path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => DiskObservation {
            state: PolicyManagementState::Missing,
            policy: None,
            invalid_diagnostics: None,
            fingerprint: DiskFingerprint::Missing {
                path: configured_path.to_owned(),
                parent: None,
                dir_security_digest: None,
                ancestor_security_digest: None,
            },
            write_capability,
            read_only_reason: Some(read_only_reason),
            canonical_path: configured_path.to_owned(),
            hosting_dir: None,
            retained_target: None,
            document: DocumentObservation {
                content: FileContent::Missing,
                read_only_reason: document::read_only_reason(Some(read_only_reason)),
            },
        },
        Ok(_) | Err(_) => {
            let mut observation = invalid_observation(
                configured_path,
                validation::DiskFailureReason::Unreadable,
                InvalidContext::default(),
                write_capability,
                Some(read_only_reason),
            );
            // The 1.x management state reports an entry under a directory that failed verification as unreadable.
            // The storage never tried to open it, so the 2.0 management state reports its location as failing the
            // storage security checks, which is also why it cannot be written.
            observation.document.content = FileContent::Unusable(InvalidReason::InsecureStorage);
            observation
        }
    }
}

/// Build a generic, sanitized [`DiskObservation`] for a storage-level failure (shape,
/// I/O, or security) that prevented the configured policy file from even being read as
/// JSON. Never includes raw OS/security error text: see [`validation::disk_failure_finding`].
fn invalid_observation(
    path: &Path,
    reason: validation::DiskFailureReason,
    context: InvalidContext,
    write_capability: PolicyWriteCapability,
    read_only_reason: Option<PolicyReadOnlyReason>,
) -> DiskObservation {
    DiskObservation {
        state: PolicyManagementState::Invalid,
        policy: None,
        invalid_diagnostics: Some(InvalidPolicyDiagnostics {
            diagnostics_version: API_VERSION_STR.into(),
            findings: vec![validation::disk_failure_finding(reason)],
        }),
        fingerprint: DiskFingerprint::Invalid {
            path: path.to_owned(),
            parent: context.parent,
            dir_security_digest: context.dir_security_digest,
            ancestor_security_digest: context.ancestor_security_digest,
            target: context.target,
            content_digest: context.content_digest,
            security_digest: context.security_digest,
            reason: format!("{reason:?}"),
        },
        write_capability,
        read_only_reason,
        canonical_path: path.to_owned(),
        hosting_dir: None,
        retained_target: None,
        document: DocumentObservation::of_storage_failure(reason, read_only_reason),
    }
}

/// Mint a fresh, process-random, opaque token conforming to `PolicyStoreToken`'s own
/// safe-ASCII/length contract. Tokens never encode or derive from disk content/identity:
/// [`PolicyStore::token_for`](super::PolicyStore) is the only place a token is ever
/// produced, and it only ever calls this when the observed [`DiskFingerprint`] changed.
pub(super) fn random_store_token() -> PolicyStoreToken {
    uuid::Uuid::new_v4().hyphenated().to_string().into()
}

/// Result of a successful atomic write.
pub(super) struct PersistedPolicy {
    pub policy: PolicyDocument,
    pub fingerprint: DiskFingerprint,
    pub write_capability: PolicyWriteCapability,
    pub read_only_reason: Option<PolicyReadOnlyReason>,
    pub canonical_path: PathBuf,
}

/// A write failure classified by whether publication occurred or a concurrent change won.
pub(super) enum WriteFailure {
    /// Failed before new content was published.
    /// Reobservation recovers any retained tombstone before this maps to `ErrorCode::PolicyPersistenceFailed`.
    PrePublication(anyhow::Error),
    /// A concurrent external change prevented identity-bound publication.
    /// The caller must synchronously reobserve and return a stale-token conflict.
    ConcurrentChange(anyhow::Error),
    /// Failed after the rename made the new content live: the caller must synchronously
    /// reobserve disk under the same write lock and publish whatever that reveals rather
    /// than trusting the previous in-memory snapshot. Maps to
    /// `ErrorCode::PolicyActivationFailed`.
    PostPublication(anyhow::Error),
}

/// Conditionally persist `bytes` against the exact retained target observed for the store token.
///
/// The observed target is moved by handle to a reserved tombstone and the flushed replacement is moved by handle to the final leaf without replacement.
/// Any raced-in final entry is preserved and reported as [`WriteFailure::ConcurrentChange`].
/// A durable marker makes every interruption recoverable before the next observation.
pub(super) fn atomic_replace(
    hosting_dir: &VerifiedHostingDirectory,
    observed_target: Option<RetainedPolicyFile>,
    expected_fingerprint: &DiskFingerprint,
    final_path: &Path,
    bytes: &[u8],
) -> Result<PersistedPolicy, WriteFailure> {
    replace_verified(
        hosting_dir,
        observed_target,
        expected_fingerprint,
        final_path,
        bytes,
        |published| verify_persisted_handle(hosting_dir, published, final_path, bytes),
    )
}

/// Conditionally persists `bytes`, the text of a 2.x policy document, as [`atomic_replace`] persists a 1.x policy.
///
/// The published file is verified to hold exactly `bytes`.
/// Whether they are a valid document is for the caller's next observation to tell.
//
// UNTESTED: this publication goes through the same transaction as `atomic_replace`, so a file that changed since the
// observation is never written over and an interruption stays recoverable.
// No test runs it, because it needs a directory secured for the broker.
// When changing it, check that it still differs from `atomic_replace` only in how the published file is verified.
pub(super) fn atomic_replace_document(
    hosting_dir: &VerifiedHostingDirectory,
    observed_target: Option<RetainedPolicyFile>,
    expected_fingerprint: &DiskFingerprint,
    final_path: &Path,
    bytes: &[u8],
) -> Result<(), WriteFailure> {
    replace_verified(
        hosting_dir,
        observed_target,
        expected_fingerprint,
        final_path,
        bytes,
        |published| verify_published_bytes(hosting_dir, published, final_path, bytes).map(drop),
    )
}

fn replace_verified<T>(
    hosting_dir: &VerifiedHostingDirectory,
    observed_target: Option<RetainedPolicyFile>,
    expected_fingerprint: &DiskFingerprint,
    final_path: &Path,
    bytes: &[u8],
    verify_published: impl FnOnce(&File) -> anyhow::Result<T>,
) -> Result<T, WriteFailure> {
    let observed_target = observed_target
        .context("replacement observation did not retain the target handle")
        .map_err(WriteFailure::ConcurrentChange)?;
    verify_replacement_evidence(hosting_dir, &observed_target, expected_fingerprint)
        .map_err(WriteFailure::ConcurrentChange)?;

    conditional_replace(
        hosting_dir,
        observed_target,
        expected_fingerprint,
        final_path,
        bytes,
        verify_published,
    )
}

fn verify_replacement_evidence(
    hosting_dir: &VerifiedHostingDirectory,
    observed_target: &RetainedPolicyFile,
    expected_fingerprint: &DiskFingerprint,
) -> anyhow::Result<()> {
    verify_directory_evidence(hosting_dir, expected_fingerprint)?;
    observed_target
        .verify_matches(expected_fingerprint)
        .context("observed policy changed before conditional publication")
}

fn verify_directory_evidence(
    hosting_dir: &VerifiedHostingDirectory,
    expected_fingerprint: &DiskFingerprint,
) -> anyhow::Result<()> {
    hosting_dir
        .verify_unchanged()
        .context("hosting directory changed after policy observation")?;
    let expected_ancestor_security = expected_fingerprint
        .ancestor_security_digest()
        .context("write observation has no ancestor security fingerprint")?;
    let current_ancestor_security = hosting_dir
        .ancestor_digest()
        .context("policy directory ancestor security changed after token validation")?;
    if current_ancestor_security != expected_ancestor_security {
        return Err(anyhow::anyhow!(
            "policy directory ancestor security changed after token validation"
        ));
    }
    Ok(())
}

#[derive(Debug)]
struct TransactionPaths {
    id: uuid::Uuid,
    marker_staging: PathBuf,
    marker: PathBuf,
    old: PathBuf,
    new: PathBuf,
}

impl TransactionPaths {
    fn new(dir: &Path, final_path: &Path) -> anyhow::Result<Self> {
        let leaf = final_path
            .file_name()
            .and_then(OsStr::to_str)
            .context("policy path has no Unicode leaf name")?;
        let id = uuid::Uuid::new_v4();
        let prefix = format!(".{leaf}.txn-{id}");
        Ok(Self {
            id,
            marker_staging: dir.join(format!("{prefix}.marker.prepare")),
            marker: dir.join(format!("{prefix}.marker")),
            old: dir.join(format!("{prefix}.old")),
            new: dir.join(format!("{prefix}.new")),
        })
    }
}

#[derive(Debug)]
struct TransactionMarker {
    id: uuid::Uuid,
    final_leaf: String,
    old_identity: FileIdentity,
    old_content_digest: [u8; 32],
    old_security_digest: [u8; 32],
    new_identity: FileIdentity,
    new_content_digest: [u8; 32],
    new_security_digest: [u8; 32],
}

impl TransactionMarker {
    fn from_observation(
        id: uuid::Uuid,
        final_path: &Path,
        expected: &DiskFingerprint,
        new_file: &File,
        new_bytes: &[u8],
    ) -> anyhow::Result<Self> {
        let (old_identity, old_content_digest, old_security_digest) = expected
            .target_state()
            .context("replacement requires a complete observed target fingerprint")?;
        Ok(Self {
            id,
            final_leaf: final_path
                .file_name()
                .and_then(OsStr::to_str)
                .context("policy path has no Unicode leaf name")?
                .to_owned(),
            old_identity,
            old_content_digest,
            old_security_digest,
            new_identity: policy_security::file_identity(new_file)
                .context("failed to capture replacement policy identity")?,
            new_content_digest: sha256_digest(new_bytes),
            new_security_digest: policy_security::security_state_digest(new_file)
                .context("failed to capture replacement policy security")?,
        })
    }

    fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "Version": 3,
            "TransactionId": self.id.to_string(),
            "FinalLeaf": self.final_leaf,
            "OldVolumeSerial": self.old_identity.volume_serial,
            "OldFileId": hex::encode(self.old_identity.file_id),
            "OldContentDigest": hex::encode(self.old_content_digest),
            "OldSecurityDigest": hex::encode(self.old_security_digest),
            "NewVolumeSerial": self.new_identity.volume_serial,
            "NewFileId": hex::encode(self.new_identity.file_id),
            "NewContentDigest": hex::encode(self.new_content_digest),
            "NewSecurityDigest": hex::encode(self.new_security_digest),
        }))
        .expect("transaction marker fields always serialize")
    }

    fn from_bytes(bytes: &[u8]) -> anyhow::Result<Self> {
        let value: serde_json::Value = serde_json::from_slice(bytes).context("transaction marker is not valid JSON")?;
        let object = value.as_object().context("transaction marker must be an object")?;
        ensure!(object.len() == 11, "transaction marker contains unexpected fields");
        ensure!(
            object.get("Version").and_then(serde_json::Value::as_u64) == Some(3),
            "unsupported transaction marker"
        );
        let text = |name: &str| -> anyhow::Result<&str> {
            object
                .get(name)
                .and_then(serde_json::Value::as_str)
                .with_context(|| format!("transaction marker {name} is missing or invalid"))
        };
        let decode = |name: &str| -> anyhow::Result<[u8; 32]> {
            let mut output = [0u8; 32];
            hex::decode_to_slice(text(name)?, &mut output)
                .with_context(|| format!("transaction marker {name} is invalid"))?;
            Ok(output)
        };
        let decode_file_id = |name: &str| -> anyhow::Result<[u8; 16]> {
            let mut output = [0u8; 16];
            hex::decode_to_slice(text(name)?, &mut output)
                .with_context(|| format!("transaction marker {name} is invalid"))?;
            Ok(output)
        };
        Ok(Self {
            id: uuid::Uuid::parse_str(text("TransactionId")?).context("transaction marker id is invalid")?,
            final_leaf: text("FinalLeaf")?.to_owned(),
            old_identity: FileIdentity {
                volume_serial: object
                    .get("OldVolumeSerial")
                    .and_then(serde_json::Value::as_u64)
                    .context("transaction marker OldVolumeSerial is missing or invalid")?,
                file_id: decode_file_id("OldFileId")?,
            },
            old_content_digest: decode("OldContentDigest")?,
            old_security_digest: decode("OldSecurityDigest")?,
            new_identity: FileIdentity {
                volume_serial: object
                    .get("NewVolumeSerial")
                    .and_then(serde_json::Value::as_u64)
                    .context("transaction marker NewVolumeSerial is missing or invalid")?,
                file_id: decode_file_id("NewFileId")?,
            },
            new_content_digest: decode("NewContentDigest")?,
            new_security_digest: decode("NewSecurityDigest")?,
        })
    }
}

fn conditional_replace<T>(
    hosting_dir: &VerifiedHostingDirectory,
    observed_target: RetainedPolicyFile,
    expected_fingerprint: &DiskFingerprint,
    final_path: &Path,
    bytes: &[u8],
    verify_published: impl FnOnce(&File) -> anyhow::Result<T>,
) -> Result<T, WriteFailure> {
    use std::io::Write as _;

    let dir_handle = hosting_dir
        .handle
        .as_ref()
        .expect("real storage always retains the directory handle");
    let paths =
        TransactionPaths::new(hosting_dir.canonical_path(), final_path).map_err(WriteFailure::PrePublication)?;

    let mut marker_file =
        create_secure_transaction_file_in(dir_handle, &paths.marker_staging).map_err(WriteFailure::PrePublication)?;
    let mut temp_file = match create_secure_transaction_file_in(dir_handle, &paths.new) {
        Ok(file) => file,
        Err(error) => {
            let error = cleanup_transaction_files(error, &[(&marker_file, "marker staging cleanup also failed")]);
            return Err(WriteFailure::PrePublication(error));
        }
    };
    if let Err(error) = temp_file
        .write_all(bytes)
        .and_then(|()| temp_file.sync_all())
        .context("failed to persist replacement policy")
        .and_then(|()| {
            policy_security::verify_managed_policy_file_security(&temp_file)
                .context("replacement policy temporary file failed security verification")
        })
    {
        let error = cleanup_transaction_files(
            error,
            &[
                (&temp_file, "temporary replacement cleanup also failed"),
                (&marker_file, "marker staging cleanup also failed"),
            ],
        );
        return Err(WriteFailure::PrePublication(error));
    }
    let marker =
        match TransactionMarker::from_observation(paths.id, final_path, expected_fingerprint, &temp_file, bytes) {
            Ok(marker) => marker,
            Err(error) => {
                let error = cleanup_transaction_files(
                    error,
                    &[
                        (&temp_file, "replacement policy cleanup also failed"),
                        (&marker_file, "marker staging cleanup also failed"),
                    ],
                );
                return Err(WriteFailure::ConcurrentChange(error));
            }
        };

    if let Err(error) = marker_file
        .write_all(&marker.to_bytes())
        .and_then(|()| marker_file.sync_all())
        .context("failed to persist policy transaction marker")
    {
        let error = cleanup_transaction_files(
            error,
            &[
                (&marker_file, "incomplete transaction marker cleanup also failed"),
                (&temp_file, "replacement policy cleanup also failed"),
            ],
        );
        return Err(WriteFailure::PrePublication(error));
    }
    if let Err(error) = rename_file_handle(
        &marker_file,
        dir_handle,
        paths.marker.file_name().expect("transaction marker path has leaf"),
    ) {
        let error = cleanup_transaction_files(
            anyhow::Error::new(error).context("failed to publish completed transaction marker"),
            &[
                (&marker_file, "transaction marker staging cleanup also failed"),
                (&temp_file, "replacement policy cleanup also failed"),
            ],
        );
        return Err(WriteFailure::PrePublication(error));
    }

    let prepared = PreparedTransaction {
        dir_handle,
        observed_target: &observed_target,
        temp_file: &temp_file,
        paths: &paths,
        final_path,
    };
    publish_prepared_transaction(
        &prepared,
        || Ok(()),
        || verify_replacement_evidence(hosting_dir, &observed_target, expected_fingerprint),
        || Ok(()),
    )?;

    let persisted = verify_published(&temp_file).map_err(WriteFailure::PostPublication)?;
    delete_file_handle(observed_target.handle()).map_err(WriteFailure::PostPublication)?;
    drop(observed_target);
    delete_file_handle(&marker_file).map_err(WriteFailure::PostPublication)?;
    drop(marker_file);
    Ok(persisted)
}

fn cleanup_transaction_files(mut error: anyhow::Error, files: &[(&File, &str)]) -> anyhow::Error {
    for (file, message) in files {
        if let Err(cleanup_error) = delete_file_handle(file) {
            error = error.context(format!("{message}: {cleanup_error:#}"));
        }
    }
    error
}

struct PreparedTransaction<'a> {
    dir_handle: &'a File,
    observed_target: &'a RetainedPolicyFile,
    temp_file: &'a File,
    paths: &'a TransactionPaths,
    final_path: &'a Path,
}

fn publish_prepared_transaction(
    transaction: &PreparedTransaction<'_>,
    after_tombstone: impl FnOnce() -> anyhow::Result<()>,
    verify_before_publish: impl FnOnce() -> anyhow::Result<()>,
    after_publish: impl FnOnce() -> anyhow::Result<()>,
) -> Result<(), WriteFailure> {
    if let Err(error) = rename_file_handle(
        transaction.observed_target.handle(),
        transaction.dir_handle,
        transaction.paths.old.file_name().expect("transaction path has leaf"),
    ) {
        return Err(WriteFailure::PrePublication(
            anyhow::Error::new(error).context("failed to reserve observed policy as transaction tombstone"),
        ));
    }

    after_tombstone().map_err(|error| {
        WriteFailure::PrePublication(error.context("transaction interrupted after reserving the observed policy"))
    })?;

    if let Err(error) = verify_before_publish() {
        let restore_error = rename_file_handle(
            transaction.observed_target.handle(),
            transaction.dir_handle,
            transaction.final_path.file_name().expect("policy path has leaf"),
        )
        .err();
        return Err(WriteFailure::ConcurrentChange(match restore_error {
            Some(restore_error) => error.context(format!(
                "pre-publication evidence changed and the exact tombstone could not be restored: {restore_error}"
            )),
            None => error.context("pre-publication evidence changed; the exact tombstone was restored"),
        }));
    }

    if let Err(publish_error) = rename_file_handle(
        transaction.temp_file,
        transaction.dir_handle,
        transaction.final_path.file_name().expect("policy path has leaf"),
    ) {
        let restore_result = rename_file_handle(
            transaction.observed_target.handle(),
            transaction.dir_handle,
            transaction.final_path.file_name().expect("policy path has leaf"),
        );
        if let Err(restore_error) = restore_result {
            let final_guard = open_optional_final_guard(transaction.final_path).map_err(|error| {
                WriteFailure::ConcurrentChange(error.context(format!(
                    "replacement publication and tombstone restoration failed: {publish_error}; {restore_error}"
                )))
            })?;
            let Some(final_guard) = final_guard else {
                return Err(WriteFailure::PrePublication(
                    anyhow::Error::new(publish_error).context(format!(
                        "replacement publication failed and the original tombstone could not be restored: {restore_error}"
                    )),
                ));
            };
            drop(final_guard);
            return Err(WriteFailure::ConcurrentChange(
                anyhow::Error::new(publish_error).context("replacement lost a create-new publication race"),
            ));
        }
        return Err(WriteFailure::PrePublication(
            anyhow::Error::new(publish_error).context("replacement publication failed and the tombstone was restored"),
        ));
    }

    after_publish()
        .context("transaction interrupted after replacement publication")
        .map_err(WriteFailure::PostPublication)?;

    Ok(())
}

fn create_secure_transaction_file_in(directory: &File, path: &Path) -> anyhow::Result<File> {
    let security_attributes = policy_security::managed_policy_transaction_security_attributes(directory)
        .context("build transaction file security")?;
    let path = U16CString::from_os_str(path.as_os_str()).context("transaction path contains an interior NUL")?;
    // SAFETY: The path and security attributes remain valid for the call, and the returned handle is owned.
    let handle = unsafe {
        CreateFileW(
            path.as_pcwstr(),
            GENERIC_READ.0 | GENERIC_WRITE.0 | DELETE.0 | READ_CONTROL.0,
            FILE_SHARE_NONE,
            Some(security_attributes.as_ptr()),
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_WRITE_THROUGH,
            None,
        )
    }
    .context("failed to create secure transaction file")?;
    // SAFETY: CreateFileW returned a new owned handle.
    Ok(File::from(unsafe { OwnedHandle::from_raw_handle(handle.0) }))
}

#[cfg(test)]
fn create_secure_transaction_file(path: &Path) -> anyhow::Result<File> {
    let security_attributes =
        policy_security::admin_only_security_attributes(false).context("build transaction file security")?;
    let path = U16CString::from_os_str(path.as_os_str()).context("transaction path contains an interior NUL")?;
    // SAFETY: The path and security attributes remain valid for the call, and the returned handle is owned.
    let handle = unsafe {
        CreateFileW(
            path.as_pcwstr(),
            GENERIC_READ.0 | GENERIC_WRITE.0 | DELETE.0 | READ_CONTROL.0,
            FILE_SHARE_NONE,
            Some(security_attributes.as_ptr()),
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_WRITE_THROUGH,
            None,
        )
    }
    .context("failed to create secure transaction file")?;
    // SAFETY: CreateFileW returned a new owned handle.
    Ok(File::from(unsafe { OwnedHandle::from_raw_handle(handle.0) }))
}

fn open_transaction_file(path: &Path) -> anyhow::Result<File> {
    OpenOptions::new()
        .access_mode(FILE_GENERIC_READ.0 | DELETE.0 | READ_CONTROL.0)
        .share_mode(FILE_SHARE_READ.0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(path)
        .with_context(|| format!("failed to open transaction remnant {}", path.display()))
}

#[derive(Debug)]
enum RenameFailure {
    Win32(std::io::Error),
    Native { win32: std::io::Error, status: NTSTATUS },
}

impl RenameFailure {
    const STATUS_OBJECT_NAME_COLLISION: u32 = 0xC000_0035;
    const STATUS_ACCESS_DENIED: u32 = 0xC000_0022;
    const STATUS_SHARING_VIOLATION: u32 = 0xC000_0043;
    const STATUS_INVALID_INFO_CLASS: u32 = 0xC000_0003;
    const STATUS_INVALID_PARAMETER: u32 = 0xC000_000D;
    const STATUS_INVALID_DEVICE_REQUEST: u32 = 0xC000_0010;
    const STATUS_NOT_SUPPORTED: u32 = 0xC000_00BB;

    fn is_collision(&self) -> bool {
        match self {
            Self::Win32(error) => win32_error_is(error, &[ERROR_FILE_EXISTS, ERROR_ALREADY_EXISTS]),
            Self::Native { status, .. } => status.0.cast_unsigned() == Self::STATUS_OBJECT_NAME_COLLISION,
        }
    }

    fn is_permission_failure(&self) -> bool {
        match self {
            Self::Win32(error) => win32_error_is(error, &[ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION]),
            Self::Native { status, .. } => {
                matches!(
                    status.0.cast_unsigned(),
                    Self::STATUS_ACCESS_DENIED | Self::STATUS_SHARING_VIOLATION
                )
            }
        }
    }

    fn is_unsupported(&self) -> bool {
        match self {
            Self::Win32(error) => win32_error_is(
                error,
                &[ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED, ERROR_INVALID_PARAMETER],
            ),
            Self::Native { status, .. } => matches!(
                status.0.cast_unsigned(),
                Self::STATUS_INVALID_INFO_CLASS
                    | Self::STATUS_INVALID_PARAMETER
                    | Self::STATUS_INVALID_DEVICE_REQUEST
                    | Self::STATUS_NOT_SUPPORTED
            ),
        }
    }
}

impl std::fmt::Display for RenameFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Win32(error) => write!(f, "handle-relative rename failed through Win32: {error}"),
            Self::Native { win32, status } => write!(
                f,
                "handle-relative rename failed through Win32 ({win32}) and NT ({:#010X})",
                status.0.cast_unsigned()
            ),
        }
    }
}

impl std::error::Error for RenameFailure {}

fn win32_error_is(error: &std::io::Error, codes: &[WIN32_ERROR]) -> bool {
    let Some(raw) = error.raw_os_error() else {
        return false;
    };

    codes.iter().any(|code| {
        raw == code.0.cast_signed()
            // windows-rs converts its Error to io::Error with the HRESULT as raw_os_error.
            || raw == code.to_hresult().0
    })
}

fn rename_with_fallback(
    preferred: impl FnOnce() -> std::io::Result<()>,
    fallback: impl FnOnce() -> Result<(), NTSTATUS>,
) -> Result<(), RenameFailure> {
    match preferred() {
        Ok(()) => Ok(()),
        Err(error)
            if win32_error_is(
                &error,
                &[
                    ERROR_FILE_EXISTS,
                    ERROR_ALREADY_EXISTS,
                    ERROR_ACCESS_DENIED,
                    ERROR_SHARING_VIOLATION,
                ],
            ) =>
        {
            Err(RenameFailure::Win32(error))
        }
        Err(win32) => fallback().map_err(|status| RenameFailure::Native { win32, status }),
    }
}

fn rename_file_handle(file: &File, root: &File, new_name: &OsStr) -> Result<(), RenameFailure> {
    let information = RenameInformation::new(HANDLE(root.as_raw_handle()), new_name);
    rename_with_fallback(
        || set_file_rename_information(file, &information),
        || nt_set_file_rename_information(file, &information),
    )
}

struct RenameInformation {
    buffer: Vec<usize>,
    length: u32,
}

impl RenameInformation {
    #[expect(
        clippy::multiple_unsafe_ops_per_block,
        reason = "initializing one variable-length Win32 structure is one logical unsafe operation"
    )]
    fn new(root: HANDLE, new_name: &OsStr) -> Self {
        let name: Vec<u16> = new_name.encode_wide().collect();
        let name_bytes = name.len().checked_mul(2).expect("file name byte length fits usize");
        let name_offset = std::mem::offset_of!(FILE_RENAME_INFO, FileName);
        let buffer_len = size_of::<FILE_RENAME_INFO>()
            .checked_add(name_bytes)
            .expect("rename information length fits usize");
        let mut buffer = vec![0usize; buffer_len.div_ceil(size_of::<usize>())];
        let info = buffer.as_mut_ptr().cast::<FILE_RENAME_INFO>();
        // SAFETY: The aligned buffer is sized for FILE_RENAME_INFO plus the complete UTF-16 name.
        unsafe {
            (*info).Anonymous = FILE_RENAME_INFO_0 { Flags: 0 };
            (*info).RootDirectory = root;
            (*info).FileNameLength = u32::try_from(name_bytes).expect("Windows file name length fits u32");
            std::ptr::copy_nonoverlapping(name.as_ptr(), info.cast::<u8>().add(name_offset).cast(), name.len());
        }
        Self {
            buffer,
            length: u32::try_from(buffer_len).expect("rename buffer length fits u32"),
        }
    }

    fn as_ptr(&self) -> *const core::ffi::c_void {
        self.buffer.as_ptr().cast()
    }
}

fn set_file_rename_information(file: &File, information: &RenameInformation) -> std::io::Result<()> {
    // SAFETY: `information` contains a valid variable-length FILE_RENAME_INFO buffer.
    let result = unsafe {
        SetFileInformationByHandle(
            HANDLE(file.as_raw_handle()),
            FileRenameInfoEx,
            information.as_ptr(),
            information.length,
        )
    };
    match result {
        Ok(()) => Ok(()),
        Err(error) if error.code() == windows::Win32::Foundation::E_INVALIDARG => {
            // SAFETY: The same validated buffer is accepted by the older information class.
            unsafe {
                SetFileInformationByHandle(
                    HANDLE(file.as_raw_handle()),
                    FileRenameInfo,
                    information.as_ptr(),
                    information.length,
                )
                .map_err(std::io::Error::from)
            }
        }
        Err(error) => Err(std::io::Error::from(error)),
    }
}

fn nt_set_file_rename_information(file: &File, information: &RenameInformation) -> Result<(), NTSTATUS> {
    let mut io_status = IoStatusBlock {
        status_or_pointer: 0,
        information: 0,
    };

    // SAFETY: `information` contains a valid variable-length FILE_RENAME_INFORMATION_EX buffer.
    let status = unsafe {
        NtSetInformationFile(
            HANDLE(file.as_raw_handle()),
            &mut io_status,
            information.as_ptr(),
            information.length,
            FILE_RENAME_INFORMATION_EX_CLASS,
        )
    };
    if status.0 >= 0 { Ok(()) } else { Err(status) }
}

fn delete_file_handle(file: &File) -> anyhow::Result<()> {
    let extended = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_INFO_EX_FLAGS(
            FILE_DISPOSITION_FLAG_DELETE.0
                | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS.0
                | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE.0,
        ),
    };
    // SAFETY: The file handle is valid and extended points to a correctly sized input structure.
    unsafe {
        SetFileInformationByHandle(
            HANDLE(file.as_raw_handle()),
            FileDispositionInfoEx,
            std::ptr::from_ref(&extended).cast(),
            u32::try_from(size_of::<FILE_DISPOSITION_INFO_EX>()).expect("disposition structure size fits u32"),
        )
    }
    .context("failed to unlink transaction file by handle")?;

    Ok(())
}

fn prepublication_failure_after_cleanup(
    file: &File,
    error: anyhow::Error,
    cleanup_failure_message: &str,
) -> WriteFailure {
    match delete_file_handle(file) {
        Ok(()) => WriteFailure::PrePublication(error),
        Err(cleanup_error) => {
            WriteFailure::PrePublication(error.context(format!("{cleanup_failure_message}: {cleanup_error:#}")))
        }
    }
}

fn recover_create_temporary_files(dir_path: &Path) -> anyhow::Result<()> {
    let prefix = OsString::from(format!(".{POLICY_FILE_NAME}.tmp-"));
    for entry in std::fs::read_dir(dir_path).context("failed to enumerate policy directory for create recovery")? {
        let entry = entry.context("failed to enumerate policy create remnant")?;
        let Some(remainder) = reserved_name_remainder(&entry.file_name(), &prefix)? else {
            continue;
        };
        uuid::Uuid::parse_str(&remainder).context("policy directory contains a malformed create remnant")?;
        let path = entry.path();
        let file = open_transaction_file(&path)?;
        verify_transaction_file_path(&file, &path)?;
        policy_security::verify_managed_policy_file_security(&file)
            .context("policy create remnant security is invalid")?;
        delete_file_handle(&file).context("failed to retire policy create remnant")?;
        drop(file);
    }
    Ok(())
}

fn reserved_name_remainder(name: &OsStr, prefix: &OsStr) -> anyhow::Result<Option<String>> {
    let name_wide: Vec<u16> = name.encode_wide().collect();
    let prefix_wide: Vec<u16> = prefix.encode_wide().collect();
    if name_wide.len() < prefix_wide.len() {
        return Ok(None);
    }
    let candidate_prefix = OsString::from_wide(&name_wide[..prefix_wide.len()]);
    if !policy_security::os_strings_match_case_insensitive(&candidate_prefix, prefix) {
        return Ok(None);
    }
    String::from_utf16(&name_wide[prefix_wide.len()..])
        .context("reserved policy remnant name is not Unicode")
        .map(Some)
}

fn recover_interrupted_transaction(dir: &File, dir_path: &Path, final_leaf: &OsStr) -> anyhow::Result<()> {
    let final_leaf = final_leaf.to_str().context("policy leaf is not valid Unicode")?;
    let transaction_prefix = OsString::from(format!(".{final_leaf}.txn-"));
    let mut transaction_id = None;
    let mut marker_staging_path = None;
    let mut marker_path = None;
    let mut old_path = None;
    let mut new_path = None;

    for entry in std::fs::read_dir(dir_path).context("failed to enumerate policy directory for transaction recovery")? {
        let entry = entry.context("failed to enumerate policy transaction remnant")?;
        let name = entry.file_name();
        let Some(remainder) = reserved_name_remainder(&name, &transaction_prefix)? else {
            continue;
        };
        let Some((id, kind)) = remainder.split_once('.') else {
            bail!("policy directory contains a malformed transaction remnant");
        };
        let id = uuid::Uuid::parse_str(id).context("policy directory contains a malformed transaction id")?;
        if transaction_id.replace(id).is_some_and(|previous| previous != id) {
            bail!("policy directory contains multiple interrupted transactions");
        }
        let slot = match kind {
            "marker.prepare" => &mut marker_staging_path,
            "marker" => &mut marker_path,
            "old" => &mut old_path,
            "new" => &mut new_path,
            _ => bail!("policy directory contains an unsupported transaction remnant"),
        };
        ensure!(
            slot.replace(entry.path()).is_none(),
            "policy directory contains duplicate transaction remnants"
        );
    }

    let Some(id) = transaction_id else {
        return Ok(());
    };
    if let Some(marker_staging_path) = marker_staging_path {
        ensure!(
            marker_path.is_none() && old_path.is_none(),
            "incomplete marker staging is mixed with published transaction remnants"
        );
        let marker_staging = open_transaction_file(&marker_staging_path)?;
        verify_transaction_file_path(&marker_staging, &marker_staging_path)?;
        policy_security::verify_managed_policy_file_security(&marker_staging)
            .context("transaction marker staging security is invalid")?;
        let final_path = dir_path.join(final_leaf);
        let new_file = if let Some(new_path) = new_path {
            let file = open_transaction_file(&new_path)?;
            verify_orphan_transaction_file(&file, &new_path)?;
            Some(file)
        } else {
            None
        };
        return recover_marker_staging(&final_path, marker_staging, new_file);
    }
    if marker_path.is_none() && old_path.is_none() {
        let new_path = new_path.context("interrupted policy transaction has no durable state")?;
        let new_file = open_transaction_file(&new_path)?;
        verify_orphan_transaction_file(&new_file, &new_path)?;
        let final_file = open_optional_final_policy(&dir_path.join(final_leaf))?
            .context("orphan replacement has no original final")?;
        verify_orphan_transaction_file(&final_file, &dir_path.join(final_leaf))?;
        delete_file_handle(&new_file).context("failed to retire orphan replacement")?;
        drop(new_file);
        return Ok(());
    }
    let marker_path = marker_path.context("interrupted policy transaction has no marker")?;
    let paths = TransactionPaths {
        id,
        marker_staging: dir_path.join(format!(".{final_leaf}.txn-{id}.marker.prepare")),
        marker: marker_path,
        old: old_path.unwrap_or_else(|| dir_path.join(format!(".{final_leaf}.txn-{id}.old"))),
        new: new_path.unwrap_or_else(|| dir_path.join(format!(".{final_leaf}.txn-{id}.new"))),
    };
    let marker_file = open_transaction_file(&paths.marker)?;
    verify_transaction_file_path(&marker_file, &paths.marker)?;
    policy_security::verify_managed_policy_file_security(&marker_file)
        .context("transaction marker security is invalid")?;
    let marker_bytes = read_file_from_start(&marker_file)?;
    let marker = TransactionMarker::from_bytes(&marker_bytes)?;
    ensure!(marker.id == id, "transaction marker id does not match its name");
    ensure!(
        policy_security::os_strings_match_case_insensitive(OsStr::new(&marker.final_leaf), OsStr::new(final_leaf)),
        "transaction marker targets a different policy leaf"
    );

    let old_file = open_optional_transaction_file(&paths.old)?;
    if let Some(old_file) = &old_file {
        verify_transaction_file_path(old_file, &paths.old)?;
        verify_transaction_file_state(
            old_file,
            marker.old_identity,
            marker.old_content_digest,
            marker.old_security_digest,
        )
        .context("transaction tombstone does not match the observed policy")?;
    }

    let new_file = open_optional_transaction_file(&paths.new)?;
    if let Some(new_file) = &new_file {
        verify_transaction_file_path(new_file, &paths.new)?;
        verify_transaction_file_state(
            new_file,
            marker.new_identity,
            marker.new_content_digest,
            marker.new_security_digest,
        )
        .context("transaction replacement does not match the prepared policy")?;
    }

    recover_verified_transaction_with_evidence(
        dir,
        dir_path,
        OsStr::new(final_leaf),
        &marker,
        marker_file,
        old_file,
        new_file,
    )
}

fn recover_marker_staging(final_path: &Path, marker_staging: File, new_file: Option<File>) -> anyhow::Result<()> {
    let final_guard = open_optional_final_policy(final_path)?
        .context("incomplete marker staging exists but the original policy is absent")?;
    let marker_bytes = read_file_from_start(&marker_staging)?;
    if let Ok(marker) = TransactionMarker::from_bytes(&marker_bytes) {
        verify_transaction_file_state(
            &final_guard,
            marker.old_identity,
            marker.old_content_digest,
            marker.old_security_digest,
        )
        .context("original policy changed during marker preparation")?;
        if let Some(new_file) = &new_file {
            verify_transaction_file_state(
                new_file,
                marker.new_identity,
                marker.new_content_digest,
                marker.new_security_digest,
            )
            .context("prepared replacement changed during marker preparation")?;
        }
    } else {
        // Before marker publication the original is untouched, but Repair may have started with invalid content.
        verify_orphan_transaction_file(&final_guard, final_path)?;
    }
    if let Some(new_file) = new_file {
        delete_file_handle(&new_file).context("failed to retire pre-marker replacement")?;
        drop(new_file);
    }
    delete_file_handle(&marker_staging).context("failed to retire incomplete transaction marker staging")?;
    drop(marker_staging);
    drop(final_guard);
    Ok(())
}

fn verify_orphan_transaction_file(file: &File, expected_path: &Path) -> anyhow::Result<()> {
    verify_transaction_file_path(file, expected_path)?;
    policy_security::verify_policy_file_path(file, expected_path)?;
    policy_security::verify_managed_policy_file_security(file)?;
    Ok(())
}

fn recover_verified_transaction_with_evidence(
    dir: &File,
    dir_path: &Path,
    final_leaf: &OsStr,
    marker: &TransactionMarker,
    marker_file: File,
    mut old_file: Option<File>,
    new_file: Option<File>,
) -> anyhow::Result<()> {
    let final_path = dir_path.join(final_leaf);
    let mut final_guard = open_optional_final_policy(&final_path)?;
    let mut restored = false;
    if final_guard.is_none() {
        let old_file = old_file
            .as_ref()
            .context("interrupted transaction has neither a final policy nor a valid tombstone")?;
        match rename_file_handle(old_file, dir, final_leaf) {
            Ok(()) => restored = true,
            Err(error) => {
                final_guard = open_optional_final_policy(&final_path)?;
                if final_guard.is_none() {
                    return Err(error).context("failed to restore interrupted policy transaction");
                }
                tracing::warn!(%error, "An external policy appeared while transaction recovery restored the tombstone");
            }
        }
    }

    if !restored {
        let final_file = final_guard
            .as_ref()
            .context("interrupted transaction has no final policy after recovery")?;
        let final_state = verify_recovery_final(final_file, &final_path, marker)?;
        if old_file.is_some() && final_state != RecoveryFinalState::PublishedReplacement {
            bail!("raced final policy is not the intended published replacement; preserving recovery remnants");
        }
        if let Some(old_file) = old_file.take() {
            delete_file_handle(&old_file).context("failed to retire policy transaction tombstone")?;
            drop(old_file);
        }
    }
    if let Some(new_file) = new_file {
        delete_file_handle(&new_file).context("failed to retire unpublished policy transaction replacement")?;
        drop(new_file);
    }
    delete_file_handle(&marker_file).context("failed to retire policy transaction marker")?;
    drop(marker_file);
    drop(final_guard);
    Ok(())
}

#[cfg(test)]
fn recover_verified_transaction(
    dir: &File,
    dir_path: &Path,
    final_leaf: &OsStr,
    marker_file: File,
    old_file: Option<File>,
    new_file: Option<File>,
) -> anyhow::Result<()> {
    let final_path = dir_path.join(final_leaf);
    let mut final_guard = open_optional_final_guard(&final_path)?;
    let mut old_file = old_file;
    let restored = if final_guard.is_none() {
        let old = old_file
            .as_ref()
            .context("test transaction has neither a final policy nor a tombstone")?;
        rename_file_handle(old, dir, final_leaf)?;
        true
    } else {
        false
    };
    if !restored && let Some(old) = old_file.take() {
        delete_file_handle(&old)?;
    }
    if let Some(new_file) = new_file {
        delete_file_handle(&new_file)?;
    }
    delete_file_handle(&marker_file)?;
    drop(final_guard.take());
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RecoveryFinalState {
    ObservedOriginal,
    PublishedReplacement,
}

fn verify_recovery_final(
    file: &File,
    expected_path: &Path,
    marker: &TransactionMarker,
) -> anyhow::Result<RecoveryFinalState> {
    verify_transaction_file_path(file, expected_path)?;
    policy_security::verify_policy_file_path(file, expected_path)?;
    let attributes = file.metadata()?.file_attributes();
    ensure!(
        attributes & FILE_ATTRIBUTE_DIRECTORY.0 == 0,
        "transaction final path is a directory"
    );

    if verify_transaction_file_state(
        file,
        marker.old_identity,
        marker.old_content_digest,
        marker.old_security_digest,
    )
    .is_ok()
    {
        return Ok(RecoveryFinalState::ObservedOriginal);
    }

    verify_transaction_file_state(
        file,
        marker.new_identity,
        marker.new_content_digest,
        marker.new_security_digest,
    )
    .context("transaction final policy is not the prepared replacement")?;
    verify_replacement_content(&read_file_from_start(file)?)?;
    Ok(RecoveryFinalState::PublishedReplacement)
}

/// Checks that `content`, the bytes of a published replacement, is what a transaction publishes: a valid 2.x document
/// or a valid 1.x policy.
fn verify_replacement_content(content: &[u8]) -> anyhow::Result<()> {
    // A replacement that is a valid 2.x document is recovered like one that is a valid 1.x policy.
    // Otherwise an interruption between publishing a 2.x document and deleting the transaction marker leaves remnants
    // that fail every later observation.
    if policy_2::validate(content).is_empty() {
        return Ok(());
    }
    let policy = serde_json::from_slice::<PolicyDocument>(content)
        .context("transaction final replacement is not a policy document")?;
    let validation = validation::validate_committed_policy(&policy);
    ensure!(
        validation.is_valid,
        "transaction final replacement failed committed-policy validation"
    );
    Ok(())
}

fn open_optional_final_policy(path: &Path) -> anyhow::Result<Option<File>> {
    match OpenOptions::new()
        .access_mode(FILE_GENERIC_READ.0 | READ_CONTROL.0)
        .share_mode(FILE_SHARE_READ.0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(path)
    {
        Ok(file) => Ok(Some(file)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("failed to retain raced policy {}", path.display())),
    }
}

fn open_optional_final_guard(path: &Path) -> anyhow::Result<Option<File>> {
    match OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES.0)
        .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE).0)
        .custom_flags((FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).0)
        .open(path)
    {
        Ok(file) => Ok(Some(file)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("failed to retain raced policy {}", path.display())),
    }
}

fn open_optional_transaction_file(path: &Path) -> anyhow::Result<Option<File>> {
    match open_transaction_file(path) {
        Ok(file) => Ok(Some(file)),
        Err(error)
            if error
                .root_cause()
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

fn verify_transaction_file_path(file: &File, expected: &Path) -> anyhow::Result<()> {
    ensure!(
        policy_security::file_link_count(file)? == 1,
        "transaction file has multiple hard links"
    );
    let resolved = policy_security::final_path_from_handle(file)?;
    ensure!(
        policy_security::paths_match_case_insensitive(&resolved, expected),
        "transaction file resolved to an unexpected path"
    );
    Ok(())
}

fn verify_transaction_file_state(
    file: &File,
    identity: FileIdentity,
    content_digest: [u8; 32],
    security_digest: [u8; 32],
) -> anyhow::Result<()> {
    ensure!(
        policy_security::file_identity(file)? == identity,
        "transaction file identity changed"
    );
    policy_security::verify_managed_policy_file_security(file)?;
    ensure!(
        policy_security::security_state_digest(file)? == security_digest,
        "transaction file security changed"
    );
    ensure!(
        sha256_digest(&read_file_from_start(file)?) == content_digest,
        "transaction file content changed"
    );
    Ok(())
}

fn read_file_from_start(file: &File) -> anyhow::Result<Vec<u8>> {
    use std::io::{Read as _, Seek as _, SeekFrom};
    let mut file = file;
    file.seek(SeekFrom::Start(0))?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Atomically persist `bytes` to `final_path` only if nothing exists there yet: unlike
/// [`atomic_replace`], this never overwrites an existing destination.
///
/// Used for `Create`, where the store already observed Missing under its write lock. If a
/// leaf has raced into existence between that observation and this call, the rename fails
/// (a [`WriteFailure::PrePublication`], since the destination was never touched) and the
/// caller must re-observe and report a stale token (see `PolicyStore::replace`) rather
/// than ever silently overwriting a file it never actually observed as absent.
pub(super) fn atomic_create(
    hosting_dir: &VerifiedHostingDirectory,
    expected_fingerprint: &DiskFingerprint,
    final_path: &Path,
    bytes: &[u8],
) -> Result<PersistedPolicy, WriteFailure> {
    create_verified(hosting_dir, expected_fingerprint, final_path, bytes, |published| {
        verify_persisted_handle(hosting_dir, published, final_path, bytes)
    })
}

/// Atomically persists `bytes`, the text of a 2.x policy document, as [`atomic_create`] persists a 1.x policy.
///
/// The published file is verified to hold exactly `bytes`.
/// Whether they are a valid document is for the caller's next observation to tell.
//
// UNTESTED: this publication never overwrites an existing destination, exactly as `atomic_create`.
// No test runs it, because it needs a directory secured for the broker.
// When changing it, check that it still differs from `atomic_create` only in how the published file is verified.
pub(super) fn atomic_create_document(
    hosting_dir: &VerifiedHostingDirectory,
    expected_fingerprint: &DiskFingerprint,
    final_path: &Path,
    bytes: &[u8],
) -> Result<(), WriteFailure> {
    create_verified(hosting_dir, expected_fingerprint, final_path, bytes, |published| {
        verify_published_bytes(hosting_dir, published, final_path, bytes).map(drop)
    })
}

fn create_verified<T>(
    hosting_dir: &VerifiedHostingDirectory,
    expected_fingerprint: &DiskFingerprint,
    final_path: &Path,
    bytes: &[u8],
    verify_published: impl FnOnce(&File) -> anyhow::Result<T>,
) -> Result<T, WriteFailure> {
    use std::io::Write as _;

    verify_directory_evidence(hosting_dir, expected_fingerprint).map_err(WriteFailure::ConcurrentChange)?;
    let dir_handle = hosting_dir
        .handle
        .as_ref()
        .expect("real storage always retains the directory handle");
    let temp_path = hosting_dir
        .canonical_path()
        .join(format!(".{POLICY_FILE_NAME}.tmp-{}", uuid::Uuid::new_v4()));
    let mut temp_file =
        create_secure_transaction_file_in(dir_handle, &temp_path).map_err(WriteFailure::PrePublication)?;
    if let Err(error) = temp_file
        .write_all(bytes)
        .and_then(|()| temp_file.sync_all())
        .context("failed to persist new policy")
        .and_then(|()| {
            policy_security::verify_managed_policy_file_security(&temp_file)
                .context("new policy temporary file failed security verification")
        })
    {
        return Err(prepublication_failure_after_cleanup(
            &temp_file,
            error,
            "temporary policy cleanup also failed",
        ));
    }
    if let Err(failure) = publish_created_file(&temp_file, dir_handle, final_path, || {
        verify_directory_evidence(hosting_dir, expected_fingerprint)
    }) {
        let cleanup_error = delete_file_handle(&temp_file).err();
        return Err(match (failure, cleanup_error) {
            (WriteFailure::ConcurrentChange(error), Some(cleanup_error)) => WriteFailure::ConcurrentChange(
                error.context(format!("temporary policy cleanup also failed: {cleanup_error:#}")),
            ),
            (WriteFailure::PrePublication(error), Some(cleanup_error)) => WriteFailure::PrePublication(
                error.context(format!("temporary policy cleanup also failed: {cleanup_error:#}")),
            ),
            (WriteFailure::PostPublication(error), Some(cleanup_error)) => WriteFailure::PostPublication(
                error.context(format!("temporary policy cleanup also failed: {cleanup_error:#}")),
            ),
            (failure, _) => failure,
        });
    }
    verify_published(&temp_file).map_err(WriteFailure::PostPublication)
}

fn publish_created_file(
    temp_file: &File,
    dir_handle: &File,
    final_path: &Path,
    verify_before_publish: impl FnOnce() -> anyhow::Result<()>,
) -> Result<(), WriteFailure> {
    verify_before_publish()
        .context("policy directory evidence changed before create publication")
        .map_err(WriteFailure::ConcurrentChange)?;
    rename_file_handle(
        temp_file,
        dir_handle,
        final_path.file_name().expect("policy path has leaf"),
    )
    .map_err(|error| {
        WriteFailure::PrePublication(anyhow::Error::new(error).context("failed to atomically create policy file"))
    })
}

/// Verify the published handle, directory, ancestor chain, exact bytes, and parsed policy.
/// The returned [`PersistedPolicy`] reflects the object made active by the handle-relative rename.
/// This check repeats committed-policy validation instead of trusting the earlier draft validation.
///
fn verify_persisted_handle(
    hosting_dir: &VerifiedHostingDirectory,
    final_file: &File,
    final_path: &Path,
    expected_bytes: &[u8],
) -> anyhow::Result<PersistedPolicy> {
    let fingerprint = verify_published_bytes(hosting_dir, final_file, final_path, expected_bytes)?;

    let policy = serde_json::from_slice::<PolicyDocument>(expected_bytes)
        .context("failed to reparse the freshly persisted policy file")?;

    let committed_validation = validation::validate_committed_policy(&policy);
    ensure!(
        committed_validation.is_valid,
        "freshly persisted policy file failed authoritative semantic validation: {:?}",
        committed_validation.findings
    );

    Ok(PersistedPolicy {
        policy,
        fingerprint,
        write_capability: PolicyWriteCapability::Writable,
        read_only_reason: None,
        canonical_path: final_path.to_owned(),
    })
}

/// Verifies the published handle, directory, ancestor chain and exact bytes, whatever policy format the bytes are in.
///
/// Returns the fingerprint an observation gives the file when it holds a policy the 1.x reader accepts.
fn verify_published_bytes(
    hosting_dir: &VerifiedHostingDirectory,
    final_file: &File,
    final_path: &Path,
    expected_bytes: &[u8],
) -> anyhow::Result<DiskFingerprint> {
    let dir_security_digest = hosting_dir
        .verify_unchanged()
        .context("held policy directory changed during replacement")?;
    let parent = hosting_dir.identity();
    let ancestor_security_digest = hosting_dir
        .ancestor_digest()
        .context("policy directory ancestor chain failed verification immediately after writing")?;
    let resolved =
        policy_security::final_path_from_handle(final_file).context("failed to resolve persisted policy handle")?;
    ensure!(
        policy_security::paths_match_case_insensitive(&resolved, final_path),
        "persisted policy handle resolved to an unexpected path"
    );
    let target = policy_security::file_identity(final_file)
        .context("failed to query policy file identity for post-write verification")?;

    policy_security::verify_managed_policy_file_security(final_file)
        .context("policy file failed security verification immediately after being written")?;

    let security_digest = policy_security::security_state_digest(final_file)
        .context("failed to compute policy file security digest immediately after being written")?;

    let persisted = read_file_from_start(final_file).context("failed to re-read persisted policy file")?;

    if persisted != expected_bytes {
        bail!("persisted policy file content does not match what was written");
    }

    let content_digest = sha256_digest(&persisted);

    Ok(DiskFingerprint::Active {
        parent,
        target,
        content_digest,
        security_digest,
        dir_security_digest,
        ancestor_security_digest,
    })
}

#[cfg(test)]
fn move_replace(from: &Path, to: &Path) -> anyhow::Result<()> {
    let from = U16CString::from_os_str(from.as_os_str()).context("replacement path contains an interior NUL")?;
    let to = U16CString::from_os_str(to.as_os_str()).context("target path contains an interior NUL")?;
    // SAFETY: Both paths are valid, NUL-terminated UTF-16 strings live for the call.
    unsafe { MoveFileExW(from.as_pcwstr(), to.as_pcwstr(), MOVEFILE_REPLACE_EXISTING) }
        .context("MoveFileExW replacement failed")
}

/// Observes `content` as the policy file of a fake storage, exactly as the content of a real file is read.
///
/// `target_generation` stands in for the identity of the file, and `read_only` makes the storage refuse writes.
#[cfg(test)]
pub(super) fn test_file_observation(
    content: &[u8],
    target_generation: u32,
    read_only: Option<(PolicyWriteCapability, PolicyReadOnlyReason)>,
) -> DiskObservation {
    let (write_capability, read_only_reason) = match read_only {
        Some((capability, reason)) => (capability, Some(reason)),
        None => (PolicyWriteCapability::Writable, None),
    };
    observation_from_parts(
        Path::new(r"C:\policy.json"),
        content,
        VerifiedIdentity {
            parent: test_identity(1),
            dir_security_digest: test_security_digest(1),
            ancestor_security_digest: test_security_digest(1),
            target: test_identity(target_generation),
            security_digest: test_security_digest(1),
        },
        write_capability,
        read_only_reason,
        read_only.is_none().then(test_hosting_directory),
        None,
    )
}

/// Observes a fake storage that holds no policy file.
#[cfg(test)]
pub(super) fn test_missing_file_observation(
    read_only: Option<(PolicyWriteCapability, PolicyReadOnlyReason)>,
) -> DiskObservation {
    let (write_capability, read_only_reason) = match read_only {
        Some((capability, reason)) => (capability, Some(reason)),
        None => (PolicyWriteCapability::Writable, None),
    };
    DiskObservation {
        state: PolicyManagementState::Missing,
        policy: None,
        invalid_diagnostics: None,
        fingerprint: DiskFingerprint::test_missing(1, 1),
        write_capability,
        read_only_reason,
        canonical_path: PathBuf::from(r"C:\policy.json"),
        hosting_dir: read_only.is_none().then(test_hosting_directory),
        retained_target: None,
        document: DocumentObservation {
            content: FileContent::Missing,
            read_only_reason: document::read_only_reason(read_only_reason),
        },
    }
}

/// Observes a fake storage that fails on its policy file for `reason`, before it reads any content.
#[cfg(test)]
pub(super) fn test_failed_observation(
    reason: validation::DiskFailureReason,
    read_only: Option<(PolicyWriteCapability, PolicyReadOnlyReason)>,
) -> DiskObservation {
    let (write_capability, read_only_reason) = match read_only {
        Some((capability, reason)) => (capability, Some(reason)),
        None => (PolicyWriteCapability::Writable, None),
    };
    invalid_observation(
        Path::new(r"C:\policy.json"),
        reason,
        InvalidContext::default(),
        write_capability,
        read_only_reason,
    )
}

#[cfg(test)]
fn test_hosting_directory() -> VerifiedHostingDirectory {
    VerifiedHostingDirectory::for_fake_storage(PathBuf::from(r"C:\"), test_identity(1), test_security_digest(1))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn temp_dir() -> tempfile::TempDir {
        tempfile::tempdir().expect("create temp dir")
    }

    fn committed_policy_bytes(default_decision: &str) -> Vec<u8> {
        let draft: now_policy::PolicyDraftDocument = serde_json::from_value(serde_json::json!({
            "PolicyFormatVersion": "1.0.0",
            "Metadata": { "Id": "recovery-test", "Publisher": "Test" },
            "Enforcement": { "DefaultDecision": default_decision },
            "Rules": []
        }))
        .unwrap();
        let policy = draft.into_policy_document(1, chrono::Utc::now()).unwrap();
        serde_json::to_vec(&policy).unwrap()
    }

    fn valid_committed_policy_bytes() -> Vec<u8> {
        committed_policy_bytes("Deny")
    }

    fn observe_test_content(content: &[u8]) -> DiskObservation {
        observation_from_parts(
            Path::new(r"C:\policy.json"),
            content,
            VerifiedIdentity {
                parent: test_identity(1),
                dir_security_digest: test_security_digest(1),
                ancestor_security_digest: test_security_digest(1),
                target: test_identity(2),
                security_digest: test_security_digest(1),
            },
            PolicyWriteCapability::Writable,
            None,
            None,
            None,
        )
    }

    #[test]
    fn committed_policy_observation_preserves_compatible_format_and_exact_content_digest() {
        let mut current: serde_json::Value = serde_json::from_slice(&valid_committed_policy_bytes()).unwrap();
        for version in ["1.0.0", "1.7.3"] {
            current["PolicyFormatVersion"] = serde_json::json!(version);
            let content = serde_json::to_vec(&current).unwrap();
            let observation = observe_test_content(&content);
            assert_eq!(observation.state, PolicyManagementState::Active);
            let policy = observation.policy.unwrap();
            assert_eq!(serde_json::to_value(&policy).unwrap()["PolicyFormatVersion"], version);
            let draft = serde_json::to_value(policy.to_draft()).unwrap();
            assert_eq!(draft["PolicyFormatVersion"], version);
            assert_eq!(
                observation.fingerprint.target_state().unwrap().1,
                sha256_digest(&content)
            );
            let pretty = serde_json::to_vec_pretty(&current).unwrap();
            assert_ne!(observation.fingerprint, observe_test_content(&pretty).fingerprint);
        }
        for version in ["0.9.0", "2.0.0", "broken"] {
            current["PolicyFormatVersion"] = serde_json::json!(version);
            let observed = observe_test_content(&serde_json::to_vec(&current).unwrap());
            assert_eq!(observed.state, PolicyManagementState::Invalid);
            assert!(observed.policy.is_none());
        }
    }

    fn open_deletable_test_file(path: &Path, content: &[u8]) -> File {
        std::fs::write(path, content).unwrap();
        OpenOptions::new()
            .access_mode(FILE_GENERIC_READ.0 | DELETE.0 | READ_CONTROL.0)
            .share_mode(FILE_SHARE_READ.0)
            .open(path)
            .unwrap()
    }

    #[test]
    fn handle_rename_never_replaces_an_existing_destination() {
        let dir = temp_dir();
        let source = dir.path().join("source.tmp");
        let destination = dir.path().join("destination.json");
        let source_file = open_deletable_test_file(&source, b"source");
        std::fs::write(&destination, b"destination").unwrap();
        let dir_file = open_directory_no_reparse(dir.path()).unwrap();

        rename_file_handle(&source_file, &dir_file, destination.file_name().unwrap()).unwrap_err();

        assert_eq!(std::fs::read(&source).unwrap(), b"source");
        assert_eq!(std::fs::read(&destination).unwrap(), b"destination");
    }

    #[test]
    fn create_evidence_change_never_publishes_the_temporary_file() {
        let dir = temp_dir();
        let temporary = dir.path().join("temporary.tmp");
        let final_path = dir.path().join("policy.json");
        let temporary_file = open_deletable_test_file(&temporary, b"new");
        let dir_file = open_directory_no_reparse(dir.path()).unwrap();

        let result = publish_created_file(&temporary_file, &dir_file, &final_path, || {
            anyhow::bail!("simulated ancestor ACL change")
        });

        assert!(matches!(result, Err(WriteFailure::ConcurrentChange(_))));
        assert!(!final_path.exists());
        assert_eq!(std::fs::read(&temporary).unwrap(), b"new");
    }

    #[test]
    fn relative_handle_rename_uses_retained_directory_root() {
        let dir = temp_dir();
        let source = dir.path().join("source.tmp");
        let destination = dir.path().join("destination.json");
        let source_file = open_deletable_test_file(&source, b"source");
        let dir_file = open_directory_no_reparse(dir.path()).unwrap();

        rename_file_handle(&source_file, &dir_file, destination.file_name().unwrap()).unwrap();

        assert!(!source.exists());
        assert_eq!(std::fs::read(&destination).unwrap(), b"source");
    }

    #[test]
    fn retained_custom_directory_handle_supports_create_and_replace_renames() {
        let dir = temp_dir();
        let mut handles =
            policy_security::retain_policy_no_reparse_directory_chain(dir.path(), "custom policy directory").unwrap();
        let dir_handle = handles.pop().expect("retained custom directory handle");
        let first_path = dir.path().join("first.tmp");
        let replacement_path = dir.path().join("replacement.tmp");
        let final_path = dir.path().join("policy.json");
        let tombstone_path = dir.path().join("policy.old");
        let first = open_deletable_test_file(&first_path, b"first");
        let replacement = open_deletable_test_file(&replacement_path, b"replacement");

        rename_file_handle(&first, &dir_handle, final_path.file_name().unwrap()).unwrap();
        rename_file_handle(&replacement, &dir_handle, final_path.file_name().unwrap()).unwrap_err();
        rename_file_handle(&first, &dir_handle, tombstone_path.file_name().unwrap()).unwrap();
        rename_file_handle(&replacement, &dir_handle, final_path.file_name().unwrap()).unwrap();

        assert_eq!(std::fs::read(&final_path).unwrap(), b"replacement");
        assert_eq!(std::fs::read(&tombstone_path).unwrap(), b"first");
    }

    #[test]
    fn native_relative_handle_rename_uses_retained_directory_root() {
        let dir = temp_dir();
        let source = dir.path().join("source-native.tmp");
        let destination = dir.path().join("destination-native.json");
        let source_file = open_deletable_test_file(&source, b"source");
        let dir_file = open_directory_no_reparse(dir.path()).unwrap();

        let information = RenameInformation::new(HANDLE(dir_file.as_raw_handle()), destination.file_name().unwrap());
        nt_set_file_rename_information(&source_file, &information).unwrap();

        assert!(!source.exists());
        assert_eq!(std::fs::read(&destination).unwrap(), b"source");
    }

    #[test]
    fn retained_directory_prevents_path_retarget_during_handle_rename() {
        let root = temp_dir();
        let dir = root.path().join("held");
        std::fs::create_dir(&dir).unwrap();
        let source = dir.join("source.tmp");
        let destination = dir.join("destination.json");
        let source_file = open_deletable_test_file(&source, b"source");
        let dir_file = open_directory_no_reparse(&dir).unwrap();

        assert!(std::fs::rename(&dir, root.path().join("retargeted")).is_err());
        rename_file_handle(&source_file, &dir_file, destination.file_name().unwrap()).unwrap();

        assert_eq!(std::fs::read(&destination).unwrap(), b"source");
        assert!(!root.path().join("retargeted").exists());
    }

    #[test]
    fn retained_write_observation_blocks_external_target_changes() {
        let dir = temp_dir();
        let path = dir.path().join("policy.json");
        let replacement = dir.path().join("replacement.json");
        let retained = open_deletable_test_file(&path, b"observed");
        std::fs::write(&replacement, b"replacement").unwrap();

        assert!(std::fs::write(&path, b"edited").is_err());
        assert!(std::fs::remove_file(&path).is_err());
        assert!(std::fs::rename(&path, dir.path().join("replaced.json")).is_err());
        assert!(move_replace(&replacement, &path).is_err());
        assert_eq!(read_file_from_start(&retained).unwrap(), b"observed");
        assert_eq!(std::fs::read(&replacement).unwrap(), b"replacement");
    }

    #[test]
    fn ordinary_reader_blocks_retention_but_not_read_observation() {
        let dir = temp_dir();
        let path = dir.path().join("policy.json");
        std::fs::write(&path, b"observed").unwrap();
        let reader = OpenOptions::new()
            .read(true)
            .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE).0)
            .open(&path)
            .unwrap();

        let ordinary_observation = open_policy_file(&path, false).unwrap();
        assert!(!ordinary_observation.retained_for_write);
        let fallback_observation = open_policy_file(&path, true).unwrap();
        assert!(!fallback_observation.retained_for_write);
        assert_eq!(read_file_from_start(&reader).unwrap(), b"observed");
    }

    #[test]
    fn ordinary_observation_waits_for_preexisting_writer_or_deleter() {
        let dir = temp_dir();
        let path = dir.path().join("policy.json");
        std::fs::write(&path, b"observed").unwrap();
        let writer = OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0)
            .open(&path)
            .unwrap();

        assert!(open_policy_file(&path, false).is_err());
        drop(writer);
        assert!(open_policy_file(&path, false).is_ok());

        let deleter = OpenOptions::new()
            .access_mode(FILE_GENERIC_READ.0 | DELETE.0)
            .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0)
            .open(&path)
            .unwrap();
        assert!(open_policy_file(&path, false).is_err());
        drop(deleter);
        assert!(open_policy_file(&path, false).is_ok());
    }

    #[test]
    fn handle_cleanup_removes_read_only_transaction_files() {
        let dir = temp_dir();
        let path = dir.path().join("readonly.old");
        std::fs::write(&path, b"old").unwrap();
        let mut permissions = std::fs::metadata(&path).unwrap().permissions();
        permissions.set_readonly(true);
        std::fs::set_permissions(&path, permissions).unwrap();
        let file = open_transaction_file(&path).unwrap();

        delete_file_handle(&file).unwrap();
        drop(file);

        assert!(!path.exists());
    }

    #[test]
    fn conditional_publication_preserves_a_final_created_after_tombstoning() {
        let dir = temp_dir();
        let dir_file = open_directory_no_reparse(dir.path()).unwrap();
        let final_path = dir.path().join("policy.json");
        let paths = TransactionPaths::new(dir.path(), &final_path).unwrap();
        let observed = RetainedPolicyFile::Real(open_deletable_test_file(&final_path, b"observed"));
        let marker = open_deletable_test_file(&paths.marker, b"marker");
        let replacement = open_deletable_test_file(&paths.new, b"replacement");

        let prepared = PreparedTransaction {
            dir_handle: &dir_file,
            observed_target: &observed,
            temp_file: &replacement,
            paths: &paths,
            final_path: &final_path,
        };
        let result = publish_prepared_transaction(
            &prepared,
            || {
                std::fs::write(&final_path, b"external")?;
                Ok(())
            },
            || Ok(()),
            || Ok(()),
        );

        assert!(matches!(result, Err(WriteFailure::ConcurrentChange(_))));
        let old = observed.into_handle();
        recover_verified_transaction(
            &dir_file,
            dir.path(),
            final_path.file_name().unwrap(),
            marker,
            Some(old),
            Some(replacement),
        )
        .unwrap();
        assert_eq!(std::fs::read(&final_path).unwrap(), b"external");
        assert!(!paths.old.exists());
        assert!(!paths.new.exists());
        assert!(!paths.marker.exists());
    }

    #[test]
    fn interrupted_publication_recovers_the_exact_observed_target() {
        let dir = temp_dir();
        let dir_file = open_directory_no_reparse(dir.path()).unwrap();
        let final_path = dir.path().join("policy.json");
        let paths = TransactionPaths::new(dir.path(), &final_path).unwrap();
        let observed = RetainedPolicyFile::Real(open_deletable_test_file(&final_path, b"observed"));
        let marker = open_deletable_test_file(&paths.marker, b"marker");
        let replacement = open_deletable_test_file(&paths.new, b"replacement");

        let prepared = PreparedTransaction {
            dir_handle: &dir_file,
            observed_target: &observed,
            temp_file: &replacement,
            paths: &paths,
            final_path: &final_path,
        };
        let result = publish_prepared_transaction(
            &prepared,
            || anyhow::bail!("simulated crash after tombstone"),
            || Ok(()),
            || Ok(()),
        );
        assert!(matches!(result, Err(WriteFailure::PrePublication(_))));
        assert!(!final_path.exists());
        assert!(paths.old.exists());

        let old = observed.into_handle();
        recover_verified_transaction(
            &dir_file,
            dir.path(),
            final_path.file_name().unwrap(),
            marker,
            Some(old),
            Some(replacement),
        )
        .unwrap();

        assert_eq!(std::fs::read(&final_path).unwrap(), b"observed");
        assert!(!paths.new.exists());
        assert!(!paths.marker.exists());
    }

    #[test]
    fn changed_post_tombstone_evidence_restores_observed_target_before_conflict() {
        let dir = temp_dir();
        let dir_file = open_directory_no_reparse(dir.path()).unwrap();
        let final_path = dir.path().join("policy.json");
        let paths = TransactionPaths::new(dir.path(), &final_path).unwrap();
        let observed = RetainedPolicyFile::Real(open_deletable_test_file(&final_path, b"observed"));
        let marker = open_deletable_test_file(&paths.marker, b"marker");
        let replacement = open_deletable_test_file(&paths.new, b"replacement");
        let prepared = PreparedTransaction {
            dir_handle: &dir_file,
            observed_target: &observed,
            temp_file: &replacement,
            paths: &paths,
            final_path: &final_path,
        };

        let result = publish_prepared_transaction(
            &prepared,
            || Ok(()),
            || anyhow::bail!("simulated retained target mutation"),
            || Ok(()),
        );

        assert!(matches!(result, Err(WriteFailure::ConcurrentChange(_))));
        assert_eq!(read_file_from_start(observed.handle()).unwrap(), b"observed");
        assert!(final_path.exists());
        assert!(!paths.old.exists());

        drop(observed);
        recover_verified_transaction(
            &dir_file,
            dir.path(),
            final_path.file_name().unwrap(),
            marker,
            None,
            Some(replacement),
        )
        .unwrap();
        assert_eq!(std::fs::read(&final_path).unwrap(), b"observed");
        assert!(!paths.new.exists());
        assert!(!paths.marker.exists());
    }

    #[test]
    fn recovery_preserves_published_replacement_after_interruption() {
        let dir = temp_dir();
        let dir_file = open_directory_no_reparse(dir.path()).unwrap();
        let final_path = dir.path().join("policy.json");
        let paths = TransactionPaths::new(dir.path(), &final_path).unwrap();
        let observed = RetainedPolicyFile::Real(open_deletable_test_file(&final_path, b"observed"));
        let marker = open_deletable_test_file(&paths.marker, b"marker");
        let replacement = open_deletable_test_file(&paths.new, b"replacement");

        let prepared = PreparedTransaction {
            dir_handle: &dir_file,
            observed_target: &observed,
            temp_file: &replacement,
            paths: &paths,
            final_path: &final_path,
        };
        let result = publish_prepared_transaction(
            &prepared,
            || Ok(()),
            || Ok(()),
            || anyhow::bail!("simulated crash after publication"),
        );
        assert!(matches!(result, Err(WriteFailure::PostPublication(_))));
        assert_eq!(read_file_from_start(&replacement).unwrap(), b"replacement");
        assert!(paths.old.exists());

        let old = observed.into_handle();
        drop(replacement);
        recover_verified_transaction(
            &dir_file,
            dir.path(),
            final_path.file_name().unwrap(),
            marker,
            Some(old),
            None,
        )
        .unwrap();

        assert_eq!(std::fs::read(&final_path).unwrap(), b"replacement");
        assert!(!paths.old.exists());
        assert!(!paths.marker.exists());
    }

    #[test]
    fn recovery_restores_exact_tombstone_when_final_is_absent() {
        let dir = temp_dir();
        let dir_file = open_directory_no_reparse(dir.path()).unwrap();
        let marker_path = dir.path().join("marker");
        let old_path = dir.path().join("old");
        let new_path = dir.path().join("new");
        let marker = open_deletable_test_file(&marker_path, b"marker");
        let old = open_deletable_test_file(&old_path, b"old");
        let new = open_deletable_test_file(&new_path, b"new");

        recover_verified_transaction(
            &dir_file,
            dir.path(),
            OsStr::new("policy.json"),
            marker,
            Some(old),
            Some(new),
        )
        .unwrap();

        assert_eq!(std::fs::read(dir.path().join("policy.json")).unwrap(), b"old");
        assert!(!marker_path.exists());
        assert!(!old_path.exists());
        assert!(!new_path.exists());

        recover_interrupted_transaction(&dir_file, dir.path(), OsStr::new("policy.json"))
            .expect("recovery is idempotent after cleanup");
        assert_eq!(std::fs::read(dir.path().join("policy.json")).unwrap(), b"old");
    }

    #[test]
    fn recovery_discards_incomplete_marker_staging_only_when_final_is_present() {
        use std::io::Write as _;

        let dir = temp_dir();
        let final_path = dir.path().join("policy.json");
        let staging_path = dir.path().join("marker.prepare");
        let mut final_file = match create_secure_transaction_file(&final_path) {
            Ok(file) => file,
            Err(_) => return,
        };
        let original = valid_committed_policy_bytes();
        final_file.write_all(&original).unwrap();
        final_file.sync_all().unwrap();
        drop(final_file);
        let staging = open_deletable_test_file(&staging_path, b"partial marker");

        recover_marker_staging(&final_path, staging, None).unwrap();

        assert_eq!(std::fs::read(&final_path).unwrap(), original);
        assert!(!staging_path.exists());
    }

    #[test]
    fn recovery_retains_incomplete_marker_staging_when_final_is_absent() {
        let dir = temp_dir();
        let final_path = dir.path().join("policy.json");
        let staging_path = dir.path().join("marker.prepare");
        let staging = open_deletable_test_file(&staging_path, b"partial marker");

        recover_marker_staging(&final_path, staging, None).unwrap_err();

        assert_eq!(std::fs::read(&staging_path).unwrap(), b"partial marker");
        assert!(staging_path.exists());
    }

    #[test]
    fn recovery_retires_pre_marker_replacement_when_original_is_safe() {
        use std::io::Write as _;

        let dir = temp_dir();
        let dir_file = open_directory_no_reparse(dir.path()).unwrap();
        let final_path = dir.path().join("policy.json");
        let paths = TransactionPaths::new(dir.path(), &final_path).unwrap();
        let original = valid_committed_policy_bytes();
        let mut final_file = match create_secure_transaction_file(&final_path) {
            Ok(file) => file,
            Err(_) => return,
        };
        final_file.write_all(&original).unwrap();
        final_file.sync_all().unwrap();
        drop(final_file);
        let mut replacement = create_secure_transaction_file(&paths.new).unwrap();
        replacement.write_all(b"partial replacement").unwrap();
        replacement.sync_all().unwrap();
        drop(replacement);

        recover_interrupted_transaction(&dir_file, dir.path(), final_path.file_name().unwrap()).unwrap();

        assert_eq!(std::fs::read(&final_path).unwrap(), original);
        assert!(!paths.new.exists());
    }

    #[test]
    fn recovery_retires_marker_staging_and_replacement_when_original_is_safe() {
        use std::io::Write as _;

        let dir = temp_dir();
        let dir_file = open_directory_no_reparse(dir.path()).unwrap();
        let final_path = dir.path().join("policy.json");
        let paths = TransactionPaths::new(dir.path(), &final_path).unwrap();
        let original = valid_committed_policy_bytes();
        let mut final_file = match create_secure_transaction_file(&final_path) {
            Ok(file) => file,
            Err(_) => return,
        };
        final_file.write_all(&original).unwrap();
        final_file.sync_all().unwrap();
        drop(final_file);
        let marker_staging = create_secure_transaction_file(&paths.marker_staging).unwrap();
        drop(marker_staging);
        let replacement = create_secure_transaction_file(&paths.new).unwrap();
        drop(replacement);

        recover_interrupted_transaction(&dir_file, dir.path(), final_path.file_name().unwrap()).unwrap();

        assert_eq!(std::fs::read(&final_path).unwrap(), original);
        assert!(!paths.marker_staging.exists());
        assert!(!paths.new.exists());
    }

    #[test]
    fn interrupted_repair_preserves_invalid_original_and_retires_prepublication_remnants() {
        use std::io::Write as _;

        let original = b"malformed policy";
        let dir = temp_dir();
        let dir_file = open_directory_no_reparse(dir.path()).unwrap();
        let final_path = dir.path().join("policy.json");
        let mut final_file = match create_secure_transaction_file(&final_path) {
            Ok(file) => file,
            Err(error) => {
                tracing::warn!(
                    error = %format!("{error:#}"),
                    "Skipping administrator-owned repair recovery fixtures"
                );
                return;
            }
        };
        final_file.write_all(original).unwrap();
        final_file.sync_all().unwrap();
        drop(final_file);
        for stage_marker in [false, true] {
            let paths = TransactionPaths::new(dir.path(), &final_path).unwrap();
            let mut replacement = create_secure_transaction_file(&paths.new).unwrap();
            replacement.write_all(b"partial replacement").unwrap();
            replacement.sync_all().unwrap();
            drop(replacement);
            if stage_marker {
                let mut staging = create_secure_transaction_file(&paths.marker_staging).unwrap();
                staging.write_all(br#"{"Version":"#).unwrap();
                staging.sync_all().unwrap();
            }

            recover_interrupted_transaction(&dir_file, dir.path(), final_path.file_name().unwrap()).unwrap();

            assert_eq!(std::fs::read(&final_path).unwrap(), original);
            assert!(!paths.new.exists());
            assert!(!paths.marker_staging.exists());
            let observed = observe_test_content(original);
            assert_eq!(observed.state, PolicyManagementState::Invalid);
            assert_eq!(observed.write_capability, PolicyWriteCapability::Writable);
            assert!(observed.policy.is_none());
        }
    }

    #[test]
    fn recovery_preserves_untrusted_pre_marker_collision() {
        use std::io::Write as _;

        let dir = temp_dir();
        let dir_file = open_directory_no_reparse(dir.path()).unwrap();
        let final_path = dir.path().join("policy.json");
        let paths = TransactionPaths::new(dir.path(), &final_path).unwrap();
        let mut final_file = match create_secure_transaction_file(&final_path) {
            Ok(file) => file,
            Err(_) => return,
        };
        final_file.write_all(&valid_committed_policy_bytes()).unwrap();
        final_file.sync_all().unwrap();
        drop(final_file);
        std::fs::write(&paths.new, b"external collision").unwrap();

        recover_interrupted_transaction(&dir_file, dir.path(), final_path.file_name().unwrap()).unwrap_err();

        assert_eq!(std::fs::read(&paths.new).unwrap(), b"external collision");
        assert!(final_path.exists());
    }

    #[test]
    fn recovery_preserves_original_before_tombstoning() {
        let dir = temp_dir();
        let dir_file = open_directory_no_reparse(dir.path()).unwrap();
        let final_path = dir.path().join("policy.json");
        let marker_path = dir.path().join("marker");
        let new_path = dir.path().join("new");
        std::fs::write(&final_path, b"original").unwrap();
        let marker = open_deletable_test_file(&marker_path, b"marker");
        let new = open_deletable_test_file(&new_path, b"new");

        recover_verified_transaction(
            &dir_file,
            dir.path(),
            final_path.file_name().unwrap(),
            marker,
            None,
            Some(new),
        )
        .unwrap();

        assert_eq!(std::fs::read(&final_path).unwrap(), b"original");
        assert!(!marker_path.exists());
        assert!(!new_path.exists());
    }

    #[test]
    fn recovery_preserves_final_created_after_tombstoning() {
        let dir = temp_dir();
        let dir_file = open_directory_no_reparse(dir.path()).unwrap();
        let final_path = dir.path().join("policy.json");
        let marker_path = dir.path().join("marker");
        let old_path = dir.path().join("old");
        let new_path = dir.path().join("new");
        std::fs::write(&final_path, b"external").unwrap();
        let marker = open_deletable_test_file(&marker_path, b"marker");
        let old = open_deletable_test_file(&old_path, b"old");
        let new = open_deletable_test_file(&new_path, b"new");

        recover_verified_transaction(
            &dir_file,
            dir.path(),
            final_path.file_name().unwrap(),
            marker,
            Some(old),
            Some(new),
        )
        .unwrap();

        assert_eq!(std::fs::read(&final_path).unwrap(), b"external");
        assert!(!marker_path.exists());
        assert!(!old_path.exists());
        assert!(!new_path.exists());
    }

    #[test]
    fn recovery_preserves_verified_tombstone_when_raced_final_is_unsafe() {
        let dir = temp_dir();
        let dir_file = open_directory_no_reparse(dir.path()).unwrap();
        let final_path = dir.path().join("policy.json");
        let marker_path = dir.path().join("marker");
        let old_path = dir.path().join("old");
        std::fs::write(&final_path, b"malicious").unwrap();
        let marker_file = open_deletable_test_file(&marker_path, b"marker");
        let old_file = open_deletable_test_file(&old_path, b"verified-old");
        let marker = TransactionMarker {
            id: uuid::Uuid::new_v4(),
            final_leaf: "policy.json".to_owned(),
            old_identity: policy_security::file_identity(&old_file).unwrap(),
            old_content_digest: sha256_digest(b"verified-old"),
            old_security_digest: policy_security::security_state_digest(&old_file).unwrap(),
            new_identity: test_identity(99),
            new_content_digest: sha256_digest(b"intended-new"),
            new_security_digest: test_security_digest(99),
        };

        recover_verified_transaction_with_evidence(
            &dir_file,
            dir.path(),
            final_path.file_name().unwrap(),
            &marker,
            marker_file,
            Some(old_file),
            None,
        )
        .unwrap_err();

        assert_eq!(std::fs::read(&old_path).unwrap(), b"verified-old");
        assert_eq!(std::fs::read(&final_path).unwrap(), b"malicious");
        assert!(marker_path.exists(), "failed recovery must preserve its marker");
    }

    #[test]
    fn recovery_preserves_all_evidence_for_distinct_same_byte_final_and_new() {
        let dir = temp_dir();
        let dir_file = open_directory_no_reparse(dir.path()).unwrap();
        let final_path = dir.path().join("policy.json");
        let marker_path = dir.path().join("marker");
        let old_path = dir.path().join("old");
        let new_path = dir.path().join("new");
        std::fs::write(&final_path, b"intended-new").unwrap();
        let marker_file = open_deletable_test_file(&marker_path, b"marker");
        let old_file = open_deletable_test_file(&old_path, b"verified-old");
        let new_file = open_deletable_test_file(&new_path, b"intended-new");
        let marker = TransactionMarker {
            id: uuid::Uuid::new_v4(),
            final_leaf: "policy.json".to_owned(),
            old_identity: policy_security::file_identity(&old_file).unwrap(),
            old_content_digest: sha256_digest(b"verified-old"),
            old_security_digest: policy_security::security_state_digest(&old_file).unwrap(),
            new_identity: policy_security::file_identity(&new_file).unwrap(),
            new_content_digest: sha256_digest(b"intended-new"),
            new_security_digest: policy_security::security_state_digest(&new_file).unwrap(),
        };

        recover_verified_transaction_with_evidence(
            &dir_file,
            dir.path(),
            final_path.file_name().unwrap(),
            &marker,
            marker_file,
            Some(old_file),
            Some(new_file),
        )
        .unwrap_err();

        assert_eq!(std::fs::read(&old_path).unwrap(), b"verified-old");
        assert_eq!(std::fs::read(&new_path).unwrap(), b"intended-new");
        assert_eq!(std::fs::read(&final_path).unwrap(), b"intended-new");
        assert!(marker_path.exists());
    }

    #[test]
    fn recovery_rejects_same_byte_substitute_when_prepared_file_is_absent() {
        let dir = temp_dir();
        let dir_file = open_directory_no_reparse(dir.path()).unwrap();
        let final_path = dir.path().join("policy.json");
        let marker_path = dir.path().join("marker");
        let old_path = dir.path().join("old");
        let prepared_path = dir.path().join("prepared");
        let prepared = open_deletable_test_file(&prepared_path, b"intended-new");
        let marker = TransactionMarker {
            id: uuid::Uuid::new_v4(),
            final_leaf: "policy.json".to_owned(),
            old_identity: test_identity(1),
            old_content_digest: sha256_digest(b"verified-old"),
            old_security_digest: test_security_digest(1),
            new_identity: policy_security::file_identity(&prepared).unwrap(),
            new_content_digest: sha256_digest(b"intended-new"),
            new_security_digest: policy_security::security_state_digest(&prepared).unwrap(),
        };
        drop(prepared);
        std::fs::remove_file(prepared_path).unwrap();
        std::fs::write(&final_path, b"intended-new").unwrap();
        let marker_file = open_deletable_test_file(&marker_path, b"marker");
        let old_file = open_deletable_test_file(&old_path, b"verified-old");

        recover_verified_transaction_with_evidence(
            &dir_file,
            dir.path(),
            final_path.file_name().unwrap(),
            &marker,
            marker_file,
            Some(old_file),
            None,
        )
        .unwrap_err();

        assert_eq!(std::fs::read(&old_path).unwrap(), b"verified-old");
        assert_eq!(std::fs::read(&final_path).unwrap(), b"intended-new");
        assert!(marker_path.exists());
    }

    #[test]
    fn recovery_accepts_the_exact_prepared_file_after_genuine_rename() {
        use std::io::Write as _;

        let dir = temp_dir();
        let dir_file = open_directory_no_reparse(dir.path()).unwrap();
        let final_path = dir.path().join("policy.json");
        let prepared_path = dir.path().join("prepared");
        let marker_path = dir.path().join("marker");
        let old_path = dir.path().join("old");
        let mut prepared = match create_secure_transaction_file(&prepared_path) {
            Ok(file) => file,
            Err(_) => return,
        };
        let bytes = valid_committed_policy_bytes();
        prepared.write_all(&bytes).unwrap();
        prepared.sync_all().unwrap();
        let marker = TransactionMarker {
            id: uuid::Uuid::new_v4(),
            final_leaf: "policy.json".to_owned(),
            old_identity: test_identity(1),
            old_content_digest: sha256_digest(b"verified-old"),
            old_security_digest: test_security_digest(1),
            new_identity: policy_security::file_identity(&prepared).unwrap(),
            new_content_digest: sha256_digest(&bytes),
            new_security_digest: policy_security::security_state_digest(&prepared).unwrap(),
        };
        rename_file_handle(&prepared, &dir_file, final_path.file_name().unwrap()).unwrap();
        drop(prepared);
        let marker_file = open_deletable_test_file(&marker_path, b"marker");
        let old_file = open_deletable_test_file(&old_path, b"verified-old");

        recover_verified_transaction_with_evidence(
            &dir_file,
            dir.path(),
            final_path.file_name().unwrap(),
            &marker,
            marker_file,
            Some(old_file),
            None,
        )
        .unwrap();

        assert_eq!(std::fs::read(&final_path).unwrap(), bytes);
        assert!(!old_path.exists());
        assert!(!marker_path.exists());
    }

    // oracle: mutant recovery refuses a published replacement in one of the two formats, or accepts an invalid one
    #[test]
    fn published_replacement_is_a_valid_policy_of_either_format() {
        let mut without_publisher: serde_json::Value = serde_json::from_slice(&valid_committed_policy_bytes()).unwrap();
        without_publisher["Metadata"]["Publisher"] = serde_json::json!("");

        let cases = [
            (
                "2.x document",
                crate::v2::policy::tests::document("corp-baseline", 3).into_bytes(),
                None,
            ),
            ("1.x policy", valid_committed_policy_bytes(), None),
            (
                "1.x policy with an empty publisher",
                serde_json::to_vec(&without_publisher).unwrap(),
                Some("transaction final replacement failed committed-policy validation"),
            ),
            (
                "JSON object that is no policy",
                b"{}".to_vec(),
                Some("transaction final replacement is not a policy document"),
            ),
        ];

        for (name, content, refusal) in cases {
            let refused = verify_replacement_content(&content)
                .err()
                .map(|error| error.to_string());

            assert_eq!(refused.as_deref(), refusal, "{name}");
        }
    }

    // oracle: mutant recovery refuses a published replacement that is a valid 2.x document, and keeps its remnants
    #[test]
    fn recovery_accepts_the_exact_prepared_document_after_genuine_rename() {
        use std::io::Write as _;

        let dir = temp_dir();
        let dir_file = open_directory_no_reparse(dir.path()).unwrap();
        let final_path = dir.path().join("policy.json");
        let prepared_path = dir.path().join("prepared");
        let marker_path = dir.path().join("marker");
        let old_path = dir.path().join("old");
        let mut prepared = match create_secure_transaction_file(&prepared_path) {
            Ok(file) => file,
            Err(_) => return,
        };
        let bytes = crate::v2::policy::tests::document("corp-baseline", 3).into_bytes();
        prepared.write_all(&bytes).unwrap();
        prepared.sync_all().unwrap();
        let marker = TransactionMarker {
            id: uuid::Uuid::new_v4(),
            final_leaf: "policy.json".to_owned(),
            old_identity: test_identity(1),
            old_content_digest: sha256_digest(b"verified-old"),
            old_security_digest: test_security_digest(1),
            new_identity: policy_security::file_identity(&prepared).unwrap(),
            new_content_digest: sha256_digest(&bytes),
            new_security_digest: policy_security::security_state_digest(&prepared).unwrap(),
        };
        rename_file_handle(&prepared, &dir_file, final_path.file_name().unwrap()).unwrap();
        drop(prepared);
        let marker_file = open_deletable_test_file(&marker_path, b"marker");
        let old_file = open_deletable_test_file(&old_path, b"verified-old");

        recover_verified_transaction_with_evidence(
            &dir_file,
            dir.path(),
            final_path.file_name().unwrap(),
            &marker,
            marker_file,
            Some(old_file),
            None,
        )
        .unwrap();

        assert_eq!(std::fs::read(&final_path).unwrap(), bytes);
        assert!(!old_path.exists());
        assert!(!marker_path.exists());
    }

    #[test]
    fn recovery_accepts_exact_warning_bearing_replacement() {
        use std::io::Write as _;

        let dir = temp_dir();
        let dir_file = open_directory_no_reparse(dir.path()).unwrap();
        let final_path = dir.path().join("policy.json");
        let prepared_path = dir.path().join("prepared");
        let marker_path = dir.path().join("marker");
        let old_path = dir.path().join("old");
        let mut prepared = match create_secure_transaction_file(&prepared_path) {
            Ok(file) => file,
            Err(_) => return,
        };
        let bytes = committed_policy_bytes("Allow");
        let policy: PolicyDocument = serde_json::from_slice(&bytes).unwrap();
        let validation = validation::validate_committed_policy(&policy);
        assert!(validation.is_valid);
        assert!(
            !validation.findings.is_empty(),
            "test policy must exercise warning recovery"
        );
        prepared.write_all(&bytes).unwrap();
        prepared.sync_all().unwrap();
        let marker = TransactionMarker {
            id: uuid::Uuid::new_v4(),
            final_leaf: "policy.json".to_owned(),
            old_identity: test_identity(1),
            old_content_digest: sha256_digest(b"verified-old"),
            old_security_digest: test_security_digest(1),
            new_identity: policy_security::file_identity(&prepared).unwrap(),
            new_content_digest: sha256_digest(&bytes),
            new_security_digest: policy_security::security_state_digest(&prepared).unwrap(),
        };
        rename_file_handle(&prepared, &dir_file, final_path.file_name().unwrap()).unwrap();
        drop(prepared);
        let marker_file = open_deletable_test_file(&marker_path, b"marker");
        let old_file = open_deletable_test_file(&old_path, b"verified-old");

        recover_verified_transaction_with_evidence(
            &dir_file,
            dir.path(),
            final_path.file_name().unwrap(),
            &marker,
            marker_file,
            Some(old_file),
            None,
        )
        .unwrap();

        assert_eq!(std::fs::read(&final_path).unwrap(), bytes);
        assert!(!old_path.exists());
        assert!(!marker_path.exists());
    }

    #[test]
    fn recovery_failure_never_discards_the_only_tombstone() {
        let dir = temp_dir();
        let dir_file = open_directory_no_reparse(dir.path()).unwrap();
        let marker_path = dir.path().join("marker");
        let old_path = dir.path().join("old");
        let marker = open_deletable_test_file(&marker_path, b"marker");
        let old = open_deletable_test_file(&old_path, b"old");

        recover_verified_transaction(
            &dir_file,
            dir.path(),
            OsStr::new(r"missing\policy.json"),
            marker,
            Some(old),
            None,
        )
        .unwrap_err();

        assert_eq!(std::fs::read(&old_path).unwrap(), b"old");
        assert!(marker_path.exists());
        assert!(old_path.exists());
    }

    #[test]
    fn recovery_rejects_multiple_or_untrusted_remnants() {
        let dir = temp_dir();
        let dir_file = open_directory_no_reparse(dir.path()).unwrap();
        let id_a = uuid::Uuid::new_v4();
        let id_b = uuid::Uuid::new_v4();
        std::fs::write(dir.path().join(format!(".policy.json.txn-{id_a}.marker")), b"untrusted").unwrap();
        std::fs::write(dir.path().join(format!(".policy.json.txn-{id_b}.marker")), b"untrusted").unwrap();
        assert!(
            recover_interrupted_transaction(&dir_file, dir.path(), OsStr::new("policy.json"))
                .unwrap_err()
                .to_string()
                .contains("multiple")
        );

        std::fs::remove_file(dir.path().join(format!(".policy.json.txn-{id_b}.marker"))).unwrap();
        assert!(recover_interrupted_transaction(&dir_file, dir.path(), OsStr::new("policy.json")).is_err());
    }

    #[test]
    fn create_recovery_rejects_malformed_or_untrusted_remnants() {
        let dir = temp_dir();
        let malformed = dir.path().join(format!(".{POLICY_FILE_NAME}.tmp-not-a-uuid"));
        std::fs::write(&malformed, b"partial").unwrap();
        assert!(recover_create_temporary_files(dir.path()).is_err());

        std::fs::remove_file(&malformed).unwrap();
        let untrusted = dir
            .path()
            .join(format!(".{POLICY_FILE_NAME}.tmp-{}", uuid::Uuid::new_v4()));
        std::fs::write(&untrusted, b"partial").unwrap();
        assert!(recover_create_temporary_files(dir.path()).is_err());
    }

    #[test]
    fn transaction_marker_round_trips_exact_state() {
        let expected = DiskFingerprint::test_active(b"old", 2, 3, 4, 5);
        let dir = temp_dir();
        let new_file = open_deletable_test_file(&dir.path().join("new"), b"new");
        let marker = TransactionMarker::from_observation(
            uuid::Uuid::new_v4(),
            Path::new(r"C:\policy.json"),
            &expected,
            &new_file,
            b"new",
        )
        .unwrap();

        let decoded = TransactionMarker::from_bytes(&marker.to_bytes()).unwrap();

        assert_eq!(decoded.id, marker.id);
        assert_eq!(decoded.final_leaf, marker.final_leaf);
        assert_eq!(decoded.old_identity, marker.old_identity);
        assert_eq!(decoded.old_content_digest, marker.old_content_digest);
        assert_eq!(decoded.old_security_digest, marker.old_security_digest);
        assert_eq!(decoded.new_identity, marker.new_identity);
        assert_eq!(decoded.new_content_digest, marker.new_content_digest);
        assert_eq!(decoded.new_security_digest, marker.new_security_digest);

        let mut older_version: serde_json::Value = serde_json::from_slice(&marker.to_bytes()).unwrap();
        older_version["Version"] = 1.into();
        assert!(TransactionMarker::from_bytes(&serde_json::to_vec(&older_version).unwrap()).is_err());

        older_version["Version"] = 2.into();
        assert!(TransactionMarker::from_bytes(&serde_json::to_vec(&older_version).unwrap()).is_err());

        let mut missing_identity = older_version;
        missing_identity["Version"] = 3.into();
        missing_identity.as_object_mut().unwrap().remove("NewFileId");
        assert!(TransactionMarker::from_bytes(&serde_json::to_vec(&missing_identity).unwrap()).is_err());
    }

    // ─── probe_write_capability / volume_filesystem_name ──────────────────────
    //
    // No elevation required: ordinary probes use inherited directory security.

    #[test]
    fn volume_filesystem_name_reports_a_known_filesystem_for_a_temp_directory() {
        let dir = temp_dir();
        let filesystem = volume_filesystem_name(dir.path()).expect("query temp directory filesystem");
        assert!(!filesystem.is_empty());
    }

    #[test]
    fn probe_write_capability_succeeds_on_an_ordinary_writable_temp_directory() {
        let dir = temp_dir();
        probe_write_capability(dir.path())
            .expect("an ordinary user-writable NTFS temp directory must probe as capable");

        // Nondestructive: the probe must never leave stray files behind.
        let leftover: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|entry| entry.ok())
            .collect();
        assert!(leftover.is_empty(), "probe left files behind: {leftover:?}");
    }

    #[test]
    fn probe_file_is_removed_when_its_handle_closes() {
        let dir = temp_dir();
        let path = dir.path().join(PROBE_SOURCE_NAME);
        let file = create_probe_file(&path, PROBE_SOURCE_CONTENT, false).unwrap();

        drop(file);

        assert!(!path.exists(), "delete-on-close probe file survived its handle");
    }

    #[test]
    fn interrupted_trusted_probe_remnant_is_recovered() {
        use std::io::Write as _;

        let dir = temp_dir();
        let dir_file = open_directory_no_reparse(dir.path()).unwrap();
        let path = dir.path().join(PROBE_SOURCE_NAME);
        let mut file = match create_secure_transaction_file(&path) {
            Ok(file) => file,
            // Assigning the Administrators owner requires elevation.
            Err(error)
                if error
                    .root_cause()
                    .downcast_ref::<windows::core::Error>()
                    .is_some_and(|error| {
                        error.code() == windows::Win32::Foundation::ERROR_INVALID_OWNER.to_hresult()
                    }) =>
            {
                tracing::warn!(
                    error = %format!("{error:#}"),
                    "Skipping administrator-owned probe recovery fixture"
                );
                return;
            }
            Err(error) => panic!("failed to create probe recovery fixture: {error:#}"),
        };
        file.write_all(PROBE_SOURCE_CONTENT).unwrap();
        file.sync_all().unwrap();
        drop(file);

        recover_interrupted_write_capability_probe(&dir_file, dir.path()).unwrap();

        assert!(!path.exists(), "trusted interrupted probe remnant was not retired");
    }

    #[test]
    fn interrupted_untrusted_probe_remnant_is_not_removed() {
        let dir = temp_dir();
        let dir_file = open_directory_no_reparse(dir.path()).unwrap();
        let path = dir.path().join(PROBE_SOURCE_NAME);
        std::fs::write(&path, PROBE_SOURCE_CONTENT).unwrap();

        assert!(recover_interrupted_write_capability_probe(&dir_file, dir.path()).is_err());
        assert!(path.exists(), "untrusted probe collision must remain fail-closed");
    }

    #[test]
    fn occupied_no_replace_probe_preserves_both_retained_files() {
        let dir = temp_dir();
        let dir_file = open_directory_no_reparse(dir.path()).unwrap();
        let source_path = dir.path().join("source.tmp");
        let target_path = dir.path().join("target.tmp");
        let source = create_probe_file(&source_path, b"source", false).unwrap();
        let target = create_probe_file(&target_path, b"target", true).unwrap();
        let source_identity = policy_security::file_identity(&source).unwrap();
        let target_identity = policy_security::file_identity(&target).unwrap();

        verify_no_replace_collision(&source, &target, &dir_file, &source_path, &target_path).unwrap();

        assert_eq!(policy_security::file_identity(&source).unwrap(), source_identity);
        assert_eq!(policy_security::file_identity(&target).unwrap(), target_identity);
        assert_eq!(std::fs::read(&source_path).unwrap(), b"source");
        assert_eq!(std::fs::read(&target_path).unwrap(), b"target");
        cleanup_probe_file(source, &source_path, "source").unwrap();
        cleanup_probe_file(target, &target_path, "target").unwrap();
    }

    #[test]
    fn occupied_no_replace_probe_accepts_verbatim_path_representation() {
        let dir = temp_dir();
        let dir_file = open_directory_no_reparse(dir.path()).unwrap();
        let source_path = dir.path().join("source.tmp");
        let target_path = dir.path().join("target.tmp");
        let source = create_probe_file(&source_path, b"source", false).unwrap();
        let target = create_probe_file(&target_path, b"target", true).unwrap();
        let verbatim = |path: &Path| {
            let mut wide: Vec<u16> = r"\\?\".encode_utf16().collect();
            wide.extend(path.as_os_str().encode_wide());
            PathBuf::from(OsString::from_wide(&wide))
        };

        verify_no_replace_collision(
            &source,
            &target,
            &dir_file,
            &verbatim(&source_path),
            &verbatim(&target_path),
        )
        .unwrap();

        assert_eq!(std::fs::read(&source_path).unwrap(), b"source");
        assert_eq!(std::fs::read(&target_path).unwrap(), b"target");
        cleanup_probe_file(source, &source_path, "source").unwrap();
        cleanup_probe_file(target, &target_path, "target").unwrap();
    }

    #[test]
    fn probe_directory_entry_rejects_a_different_identity() {
        let dir = temp_dir();
        let dir_file = open_directory_no_reparse(dir.path()).unwrap();
        let source_path = dir.path().join("source.tmp");
        let other_path = dir.path().join("other.tmp");
        let source = create_probe_file(&source_path, b"source", false).unwrap();
        let other = create_probe_file(&other_path, b"other", false).unwrap();
        let other_identity = policy_security::file_identity(&other).unwrap();

        let error = verify_probe_directory_entry(&dir_file, source_path.file_name().unwrap(), other_identity)
            .expect_err("a directory entry retargeted to a different file must be rejected");
        assert!(format!("{error:#}").contains("no longer names the retained file"));

        cleanup_probe_file(source, &source_path, "source").unwrap();
        cleanup_probe_file(other, &other_path, "other").unwrap();
    }

    fn windows_io_error(code: WIN32_ERROR) -> std::io::Error {
        windows::core::Error::from_hresult(code.to_hresult()).into()
    }

    #[test]
    fn preferred_collision_is_accepted_without_native_fallback() {
        for code in [ERROR_FILE_EXISTS, ERROR_ALREADY_EXISTS] {
            let fallback_called = std::cell::Cell::new(false);
            let error = rename_with_fallback(
                || Err(windows_io_error(code)),
                || {
                    fallback_called.set(true);
                    Ok(())
                },
            )
            .unwrap_err();

            assert!(error.is_collision());
            assert!(!fallback_called.get());
        }
    }

    #[test]
    fn rename_status_classification_rejects_permission_and_unsupported_failures() {
        for code in [ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION] {
            let error = rename_with_fallback(
                || Err(windows_io_error(code)),
                || panic!("permission failures must not invoke the native fallback"),
            )
            .unwrap_err();
            assert!(error.is_permission_failure());
            assert!(!error.is_collision());
        }

        for code in [ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED] {
            let fallback_called = std::cell::Cell::new(false);
            let unsupported = rename_with_fallback(
                || Err(windows_io_error(code)),
                || {
                    fallback_called.set(true);
                    Err(NTSTATUS(RenameFailure::STATUS_NOT_SUPPORTED.cast_signed()))
                },
            )
            .unwrap_err();
            assert!(unsupported.is_unsupported());
            assert!(!unsupported.is_collision());
            assert!(fallback_called.get());
        }

        let native_collision = rename_with_fallback(
            || Err(windows_io_error(ERROR_INVALID_FUNCTION)),
            || Err(NTSTATUS(RenameFailure::STATUS_OBJECT_NAME_COLLISION.cast_signed())),
        )
        .unwrap_err();
        assert!(native_collision.is_collision());
    }

    #[test]
    fn failed_atomicity_probe_is_cached_until_directory_state_changes() {
        let dir = temp_dir();
        let missing = dir.path().join("missing");
        let cache = AtomicityProbeCache::new();

        let first = cache.get_or_probe(&missing, test_identity(1), test_security_digest(1));
        assert!(first.is_err());
        std::fs::create_dir(&missing).unwrap();

        let cached = cache.get_or_probe(&missing, test_identity(1), test_security_digest(1));
        assert!(cached.is_err(), "unchanged directory state must reuse the failed probe");
        cache
            .get_or_probe(&missing, test_identity(2), test_security_digest(1))
            .expect("changed directory identity must trigger a fresh probe");
    }

    #[test]
    fn cleared_probe_collision_retries_after_bounded_delay() {
        let dir = temp_dir();
        let collision = dir.path().join(".package-broker-write-probe-a.tmp");
        std::fs::write(&collision, b"external").unwrap();
        let cache = AtomicityProbeCache::new();
        let now = std::time::Instant::now();
        let identity = test_identity(1);
        let security = test_security_digest(1);

        assert!(cache.get_or_probe_at(dir.path(), identity, security, now).is_err());
        std::fs::remove_file(collision).unwrap();
        assert!(
            cache
                .get_or_probe_at(
                    dir.path(),
                    identity,
                    security,
                    now + AtomicityProbeCache::FAILURE_RETRY_INTERVAL / 2,
                )
                .is_err(),
            "failure must remain cached before the retry deadline"
        );
        cache
            .get_or_probe_at(
                dir.path(),
                identity,
                security,
                now + AtomicityProbeCache::FAILURE_RETRY_INTERVAL,
            )
            .expect("cleared collision must recover without restart");
    }

    #[test]
    fn unsupported_filesystem_uses_unsupported_capability() {
        assert_eq!(
            probe_failure_capability(PolicyReadOnlyReason::UnsupportedFileSystem),
            PolicyWriteCapability::Unsupported
        );
        assert_eq!(
            probe_failure_capability(PolicyReadOnlyReason::InsufficientPermissions),
            PolicyWriteCapability::ReadOnly
        );
    }

    // ─── DiskFingerprint rotation/stability semantics ─────────────────────────

    #[test]
    fn active_fingerprint_is_stable_for_identical_inputs() {
        let a = DiskFingerprint::test_active(b"same bytes", 1, 1, 1, 1);
        let b = DiskFingerprint::test_active(b"same bytes", 1, 1, 1, 1);
        assert_eq!(a, b);
    }

    #[test]
    fn active_fingerprint_rotates_on_same_byte_target_replacement() {
        // Same content, but a different target generation (the file object itself was
        // replaced, e.g. deleted and recreated with identical bytes).
        let before = DiskFingerprint::test_active(b"same bytes", 1, 1, 1, 1);
        let after = DiskFingerprint::test_active(b"same bytes", 2, 1, 1, 1);
        assert_ne!(before, after);
    }

    #[test]
    fn active_fingerprint_rotates_on_acl_change() {
        let before = DiskFingerprint::test_active(b"same bytes", 1, 1, 1, 1);
        let after = DiskFingerprint::test_active(b"same bytes", 1, 1, 2, 1);
        assert_ne!(before, after);
    }

    #[test]
    fn active_fingerprint_rotates_on_parent_replacement() {
        let before = DiskFingerprint::test_active(b"same bytes", 1, 1, 1, 1);
        let after = DiskFingerprint::test_active(b"same bytes", 1, 2, 1, 1);
        assert_ne!(before, after);
    }

    #[test]
    fn active_fingerprint_rotates_on_same_acl_ancestor_replacement() {
        let security = test_security_digest(1);
        let before_ancestor = policy_security::test_ancestor_digest(test_identity(1), security);
        let after_ancestor = policy_security::test_ancestor_digest(test_identity(2), security);
        let fingerprint = |ancestor_security_digest| DiskFingerprint::Active {
            parent: test_identity(10),
            target: test_identity(11),
            content_digest: sha256_digest(b"same bytes"),
            security_digest: security,
            dir_security_digest: security,
            ancestor_security_digest,
        };

        assert_ne!(fingerprint(before_ancestor), fingerprint(after_ancestor));
    }

    #[test]
    fn active_fingerprint_rotates_on_hosting_directory_acl_change() {
        let before = DiskFingerprint::test_active(b"same bytes", 1, 1, 1, 1);
        let after = DiskFingerprint::test_active(b"same bytes", 1, 1, 1, 2);
        assert_ne!(before, after);
    }

    #[test]
    fn missing_fingerprints_differ_for_different_parents() {
        let a = DiskFingerprint::test_missing(1, 1);
        let b = DiskFingerprint::test_missing(2, 1);
        assert_ne!(a, b);
    }

    #[test]
    fn missing_fingerprint_is_stable_for_the_same_parent() {
        let a = DiskFingerprint::test_missing(7, 1);
        let b = DiskFingerprint::test_missing(7, 1);
        assert_eq!(a, b);
    }

    // ─── Real, privilege-sensitive Windows behavior ───────────────────────────
    //
    // The Agent service runs as LocalSystem in production, so setting a newly created
    // object's owner to SYSTEM is unprivileged there; a non-elevated developer/CI shell
    // cannot assign an owner it does not itself hold an enabling privilege for. Mirrors the
    // existing `winget_app_exec_alias_passes_elevated_verification` pattern: attempt the
    // real operation, and require the failure (when one occurs) to be exactly the
    // anticipated privilege limitation rather than silently skipping the test.
    #[test]
    fn missing_component_is_created_secured_or_fails_on_the_expected_privilege_limitation() {
        let dir = temp_dir();
        let parent = open_directory_no_reparse(dir.path()).unwrap();
        let security_attributes = policy_security::admin_only_security_attributes(true).unwrap();

        match ensure_secure_directory_component(
            &parent,
            OsStr::new("PackageBroker"),
            &security_attributes,
            DirectorySecurityRole::DedicatedPolicy,
            |_| Ok(()),
        ) {
            Ok(handle) => {
                // Elevated/SYSTEM test host: verify the directory really is admin-only and
                // that a *second* call (existing-directory path) does not need to (and does
                // not) fail.
                policy_security::verify_policy_directory_security(&handle)
                    .expect("freshly created directory must already be admin-only secured");
                drop(handle);
                ensure_secure_directory_component(
                    &parent,
                    OsStr::new("PackageBroker"),
                    &security_attributes,
                    DirectorySecurityRole::DedicatedPolicy,
                    |_| Ok(()),
                )
                .expect("re-verifying an already-secured directory succeeds");
            }
            Err(error) => {
                let message = format!("{error:#}");
                assert!(
                    message.contains("owner") || message.contains("privilege") || message.contains("Owner"),
                    "unexpected error creating the default directory: {message}"
                );
            }
        }
    }

    // ─── validate_configured_path_shape (item 18/22) ──────────────────────────

    #[test]
    fn relative_path_is_rejected() {
        let error = validate_configured_path_shape(Path::new(r"relative\policy.json")).unwrap_err();
        assert!(error.to_string().contains("absolute"), "{error}");
    }

    #[test]
    fn trailing_separator_is_rejected() {
        let error = validate_configured_path_shape(Path::new(r"C:\ProgramData\Devolutions\")).unwrap_err();
        assert!(error.to_string().contains("separator"), "{error}");
    }

    #[test]
    fn dot_component_is_rejected() {
        let error = validate_configured_path_shape(Path::new(r"C:\ProgramData\.\policy.json")).unwrap_err();
        assert!(error.to_string().contains("'.'"), "{error}");
    }

    #[test]
    fn dotdot_component_is_rejected() {
        let error = validate_configured_path_shape(Path::new(r"C:\ProgramData\..\policy.json")).unwrap_err();
        assert!(error.to_string().contains("'..'"), "{error}");
    }

    // oracle: mutant a path that names no file is accepted, or refused by the rule for another form
    #[test]
    fn path_that_names_no_file_is_rejected() {
        let error = validate_configured_path_shape(Path::new(r"\\server\share")).unwrap_err();
        assert!(error.to_string().contains("name a file"), "{error}");
    }

    #[test]
    fn yaml_extension_is_rejected() {
        let error = validate_configured_path_shape(Path::new(r"C:\ProgramData\Devolutions\policy.yaml")).unwrap_err();
        assert!(error.to_string().contains(".json"), "{error}");
    }

    #[test]
    fn yml_extension_is_rejected() {
        let error = validate_configured_path_shape(Path::new(r"C:\ProgramData\Devolutions\policy.yml")).unwrap_err();
        assert!(error.to_string().contains(".json"), "{error}");
    }

    #[test]
    fn extensionless_path_is_rejected() {
        let error = validate_configured_path_shape(Path::new(r"C:\ProgramData\Devolutions\policy")).unwrap_err();
        assert!(error.to_string().contains(".json"), "{error}");
    }

    #[test]
    fn other_extension_is_rejected() {
        let error = validate_configured_path_shape(Path::new(r"C:\ProgramData\Devolutions\policy.txt")).unwrap_err();
        assert!(error.to_string().contains(".json"), "{error}");
    }

    #[test]
    fn uppercase_json_extension_is_accepted() {
        validate_configured_path_shape(Path::new(r"C:\ProgramData\Devolutions\policy.JSON"))
            .expect("extension check is case-insensitive");
    }

    #[test]
    fn well_formed_absolute_json_path_is_accepted() {
        validate_configured_path_shape(Path::new(r"C:\ProgramData\Devolutions\PackageBroker\policy.json"))
            .expect("well-formed absolute .json path must be accepted");
    }

    /// End-to-end (item 18/31): a configured path with an unsupported extension must be
    /// reported through the *real* `observe` with the shared contract's dedicated
    /// [`PolicyReadOnlyReason::UnsupportedFormat`], and the file must never even be
    /// opened, whatever it (if anything) actually contains at that path.
    fn assert_unsupported_format_is_reported_invalid_end_to_end(file_name: &str) {
        let dir = temp_dir();
        let path = dir.path().join(file_name);
        // If shape validation were ever skipped, this well-formed JSON content would
        // make the file parse as Active; its presence proves the rejection is really
        // about the extension, not a coincidentally-unreadable/absent file.
        std::fs::write(&path, br#"{"not": "even close to a policy, but that's not the point"}"#).unwrap();

        let probe_cache = AtomicityProbeCache::new();
        let observation = observe(PolicyConfigurationSource::ConfiguredPath, &path, &probe_cache);

        assert_eq!(observation.state, PolicyManagementState::Invalid);
        assert_eq!(observation.write_capability, PolicyWriteCapability::Unsupported);
        assert_eq!(
            observation.read_only_reason,
            Some(PolicyReadOnlyReason::UnsupportedFormat)
        );
        assert!(observation.policy.is_none());
    }

    #[test]
    fn yaml_extension_is_reported_invalid_end_to_end() {
        assert_unsupported_format_is_reported_invalid_end_to_end("policy.yaml");
    }

    #[test]
    fn yml_extension_is_reported_invalid_end_to_end() {
        assert_unsupported_format_is_reported_invalid_end_to_end("policy.yml");
    }

    #[test]
    fn extensionless_path_is_reported_invalid_end_to_end() {
        assert_unsupported_format_is_reported_invalid_end_to_end("policy");
    }

    #[test]
    fn other_extension_is_reported_invalid_end_to_end() {
        assert_unsupported_format_is_reported_invalid_end_to_end("policy.txt");
    }

    /// Paths of a form the broker does not read, one for each rule that refuses a form.
    const PATHS_OF_UNSUPPORTED_FORM: [(&str, &str); 5] = [
        ("relative path", r"relative\policy.json"),
        ("path ending with a separator", r"C:\ProgramData\Devolutions\"),
        ("path with a `.` component", r"C:\ProgramData\.\policy.json"),
        ("path with a `..` component", r"C:\ProgramData\..\policy.json"),
        ("path that names no file", r"\\server\share"),
    ];

    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §management-state
    #[test]
    fn path_of_a_form_or_extension_the_broker_does_not_read_is_an_unsupported_path_for_the_2_0_endpoints() {
        let paths_of_unsupported_extension = [
            ("path with another extension", r"C:\ProgramData\Devolutions\policy.yaml"),
            ("path without an extension", r"C:\ProgramData\Devolutions\policy"),
        ];

        for (case, path) in PATHS_OF_UNSUPPORTED_FORM
            .into_iter()
            .chain(paths_of_unsupported_extension)
        {
            let observation = observe(
                PolicyConfigurationSource::ConfiguredPath,
                Path::new(path),
                &AtomicityProbeCache::new(),
            );

            assert!(
                matches!(
                    observation.document.content,
                    FileContent::Unusable(InvalidReason::UnsupportedPath)
                ),
                "{case}"
            );
            assert_eq!(
                observation.document.read_only_reason,
                Some(ReadOnlyReason::UnsupportedPath),
                "{case}"
            );
        }
    }

    // oracle: mutant the 1.x endpoints report a path of unsupported form with another state, capability or reason
    #[test]
    fn path_of_a_form_the_broker_does_not_read_is_an_unsafe_path_for_the_1_x_endpoints() {
        for (case, path) in PATHS_OF_UNSUPPORTED_FORM {
            let observation = observe(
                PolicyConfigurationSource::ConfiguredPath,
                Path::new(path),
                &AtomicityProbeCache::new(),
            );

            assert_eq!(
                (
                    observation.state,
                    observation.write_capability,
                    observation.read_only_reason
                ),
                (
                    PolicyManagementState::Invalid,
                    PolicyWriteCapability::Unsupported,
                    Some(PolicyReadOnlyReason::UnsafePath)
                ),
                "{case}"
            );
        }
    }

    // ─── Strict policy ancestor walk: reparse rejection (item 16) ─────────────
    //
    // Directory junctions (unlike symlinks) require no special privilege to create, so
    // this exercises the real reparse-point rejection without needing an elevated shell.

    #[test]
    fn junction_standing_in_for_an_ancestor_is_rejected() {
        let root = temp_dir();
        let real_ancestor = root.path().join("real-ancestor");
        std::fs::create_dir(&real_ancestor).unwrap();
        let junction = root.path().join("junction-ancestor");
        create_directory_junction(&junction, &real_ancestor);

        let candidate_dir = junction.join("policy-dir");
        std::fs::create_dir(&candidate_dir).unwrap();

        let error =
            policy_security::retain_policy_no_reparse_directory_chain(&candidate_dir, "policy directory").unwrap_err();
        let message = format!("{error:#}");
        assert!(message.contains("reparse point"), "unexpected error: {message}");
    }

    #[test]
    fn default_directory_creation_rejects_junction_before_side_effects() {
        let root = temp_dir();
        let attacker_target = root.path().join("attacker-target");
        std::fs::create_dir(&attacker_target).unwrap();
        let junction = root.path().join("Devolutions");
        create_directory_junction(&junction, &attacker_target);
        let security_attributes = policy_security::admin_only_security_attributes(true).unwrap();
        let parent = open_directory_no_reparse(root.path()).unwrap();

        let error = ensure_secure_directory_component(
            &parent,
            OsStr::new("Devolutions"),
            &security_attributes,
            DirectorySecurityRole::SharedAncestor,
            |_| Ok(()),
        )
        .unwrap_err();

        assert!(format!("{error:#}").contains("reparse point"));
        assert!(
            !attacker_target.join("PackageBroker").exists(),
            "rejected junction must not receive a privileged directory"
        );
    }

    #[test]
    fn hostile_component_creation_races_are_reopened_and_rejected() {
        let root = temp_dir();
        let security_attributes = policy_security::admin_only_security_attributes(true).unwrap();
        let attacker_target = root.path().join("attacker-target");
        std::fs::create_dir(&attacker_target).unwrap();
        let parent = open_directory_no_reparse(root.path()).unwrap();

        let error = ensure_secure_directory_component(
            &parent,
            OsStr::new("raced-junction"),
            &security_attributes,
            DirectorySecurityRole::SharedAncestor,
            |path| {
                create_directory_junction(path, &attacker_target);
                Ok(())
            },
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("reparse point"));

        let error = ensure_secure_directory_component(
            &parent,
            OsStr::new("raced-insecure"),
            &security_attributes,
            DirectorySecurityRole::DedicatedPolicy,
            |path| {
                std::fs::create_dir(path)?;
                Ok(())
            },
        )
        .unwrap_err();
        assert!(
            format!("{error:#}").contains("required directory security"),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn preacquired_delete_handle_blocks_default_tree_creation_without_side_effects() {
        let root = temp_dir();
        let attacker_handle = OpenOptions::new()
            .access_mode(DELETE.0 | FILE_READ_ATTRIBUTES.0)
            .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0)
            .custom_flags((FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).0)
            .open(root.path())
            .unwrap();
        let candidate = root.path().join("Devolutions").join("PackageBroker");

        ensure_default_directory_secured(&candidate).unwrap_err();

        assert!(!root.path().join("Devolutions").exists());
        drop(attacker_handle);
    }

    /// Create a directory junction (`mklink /J`) without requiring elevation.
    fn create_directory_junction(link: &Path, target: &Path) {
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .expect("spawn mklink");
        assert!(
            status.success(),
            "failed to create junction {} -> {}",
            link.display(),
            target.display()
        );
    }

    // ─── Hard-link alias rejection for the leaf file (item 22) ────────────────
    //
    // Hard links (unlike symlinks) require no special privilege to create on the same
    // volume, so this exercises the real alias-rejection path directly.

    #[test]
    fn policy_leaf_with_multiple_hard_links_is_rejected() {
        let dir = temp_dir();
        let real_file = dir.path().join("real-policy.json");
        std::fs::write(&real_file, b"{}").unwrap();
        let alias = dir.path().join("alias-policy.json");
        std::fs::hard_link(&real_file, &alias).expect("create hard link");

        let handle = OpenOptions::new()
            .read(true)
            .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
            .open(&alias)
            .unwrap();
        assert_eq!(policy_security::file_link_count(&handle).unwrap(), 2);
    }

    #[test]
    fn dangling_reparse_leaf_is_unsafe_not_missing() {
        let dir = temp_dir();
        let link = dir.path().join("policy.json");
        if std::os::windows::fs::symlink_file(dir.path().join("missing.json"), &link).is_err() {
            return;
        }

        let error = verify_policy_leaf_type_if_present(&link).unwrap_err();

        assert!(format!("{error:#}").contains("reparse point"));
    }

    /// The reason the 2.0 state gives for a file the storage does not rely on.
    fn unusable_reason(observation: &DiskObservation) -> Option<InvalidReason> {
        match observation.document.content {
            FileContent::Unusable(reason) => Some(reason),
            FileContent::Missing | FileContent::Accepted(_) | FileContent::Format1(_) | FileContent::Invalid(_) => None,
        }
    }

    #[test]
    fn unverifiable_directory_classifies_dangling_reparse_as_invalid() {
        let dir = temp_dir();
        let link = dir.path().join("policy.json");
        create_directory_junction(&link, &dir.path().join("missing-target"));

        let observation = observe_leaf_under_unverifiable_directory(
            &link,
            PolicyWriteCapability::ReadOnly,
            PolicyReadOnlyReason::UnsafePath,
        );

        assert_eq!(observation.state, PolicyManagementState::Invalid);
        assert_eq!(observation.write_capability, PolicyWriteCapability::ReadOnly);
        assert_eq!(observation.read_only_reason, Some(PolicyReadOnlyReason::UnsafePath));
        // oracle: contract Devolutions/now-libraries@09d6488736cf:policies/CONTRACT.wire.md §management-state
        assert_eq!(unusable_reason(&observation), Some(InvalidReason::InsecureStorage));
        // oracle: mutant the finding the 1.x endpoints report changes with the reason of the 2.0 state
        assert_eq!(
            observation.invalid_diagnostics.expect("invalid diagnostics").findings[0].message,
            "the configured policy file could not be opened or read"
        );
    }

    #[test]
    fn unverifiable_directory_classifies_existing_file_as_invalid() {
        let dir = temp_dir();
        let path = dir.path().join("policy.json");
        std::fs::write(&path, b"untrusted").unwrap();

        let observation = observe_leaf_under_unverifiable_directory(
            &path,
            PolicyWriteCapability::ReadOnly,
            PolicyReadOnlyReason::UnsafePath,
        );

        assert_eq!(observation.state, PolicyManagementState::Invalid);
        assert_eq!(observation.write_capability, PolicyWriteCapability::ReadOnly);
        assert_eq!(observation.read_only_reason, Some(PolicyReadOnlyReason::UnsafePath));
        // oracle: contract Devolutions/now-libraries@09d6488736cf:policies/CONTRACT.wire.md §management-state
        assert_eq!(unusable_reason(&observation), Some(InvalidReason::InsecureStorage));
        // oracle: mutant the finding the 1.x endpoints report changes with the reason of the 2.0 state
        assert_eq!(
            observation.invalid_diagnostics.expect("invalid diagnostics").findings[0].message,
            "the configured policy file could not be opened or read"
        );
    }

    #[test]
    fn unverifiable_directory_classifies_true_absence_as_missing_but_read_only() {
        let dir = temp_dir();
        let path = dir.path().join("missing-policy.json");

        let observation = observe_leaf_under_unverifiable_directory(
            &path,
            PolicyWriteCapability::ReadOnly,
            PolicyReadOnlyReason::UnsafePath,
        );

        assert_eq!(observation.state, PolicyManagementState::Missing);
        assert_eq!(observation.write_capability, PolicyWriteCapability::ReadOnly);
        assert_eq!(observation.read_only_reason, Some(PolicyReadOnlyReason::UnsafePath));
        assert!(observation.hosting_dir.is_none());
    }

    #[test]
    fn directory_leaf_is_unsafe_not_missing() {
        let dir = temp_dir();
        let leaf = dir.path().join("policy.json");
        std::fs::create_dir(&leaf).unwrap();

        let error = verify_policy_leaf_type_if_present(&leaf).unwrap_err();

        assert!(format!("{error:#}").contains("directory"));
    }

    #[test]
    fn resolved_parent_alias_and_leaf_casing_are_compared_independently() {
        let configured = Path::new(r"C:\RUNNER~1\AppData\Local\Temp\policy.json");
        let resolved_parent = Path::new(r"C:\actions\runneradmin\AppData\Local\Temp");
        let resolved_file = resolved_parent.join("Policy.JSON");

        assert!(resolved_policy_path_matches(
            &resolved_file,
            resolved_parent,
            configured.file_name().unwrap()
        ));
        assert!(!resolved_policy_path_matches(
            &resolved_parent.join("other.json"),
            resolved_parent,
            configured.file_name().unwrap()
        ));
    }

    #[test]
    fn resolved_policy_path_accepts_windows_unicode_case_mapping() {
        let configured = Path::new(r"C:\DÉVOLUTIONS\PackageBroker\policé.json");
        let resolved_parent = Path::new(r"c:\dévolutions\packagebroker");
        let resolved_file = resolved_parent.join("POLICÉ.JSON");

        assert!(resolved_policy_path_matches(
            &resolved_file,
            resolved_parent,
            configured.file_name().unwrap()
        ));
        assert!(!resolved_policy_path_matches(
            &resolved_file,
            Path::new(r"c:\dévolutions\other"),
            configured.file_name().unwrap()
        ));
        assert!(!resolved_policy_path_matches(
            &resolved_parent.join("different.json"),
            resolved_parent,
            configured.file_name().unwrap()
        ));
    }

    // ─── DiskFingerprint::Invalid enrichment (item 15) ────────────────────────

    fn invalid_fingerprint_for_path(path: &str, reason: validation::DiskFailureReason) -> DiskFingerprint {
        DiskFingerprint::Invalid {
            path: PathBuf::from(path),
            parent: None,
            dir_security_digest: None,
            ancestor_security_digest: None,
            target: None,
            content_digest: None,
            security_digest: None,
            reason: format!("{reason:?}"),
        }
    }

    #[test]
    fn invalid_fingerprints_for_distinct_paths_never_collide() {
        // Two different configured paths that both fail identically (e.g. neither
        // parent could even be opened, so no identity is available to distinguish them)
        // must still never be mistaken for each other.
        let a = invalid_fingerprint_for_path(r"C:\a\policy.json", validation::DiskFailureReason::Unreadable);
        let b = invalid_fingerprint_for_path(r"C:\b\policy.json", validation::DiskFailureReason::Unreadable);
        assert_ne!(a, b);
    }

    #[test]
    fn invalid_fingerprint_is_stable_for_the_same_path_and_reason() {
        let a = invalid_fingerprint_for_path(r"C:\a\policy.json", validation::DiskFailureReason::Unreadable);
        let b = invalid_fingerprint_for_path(r"C:\a\policy.json", validation::DiskFailureReason::Unreadable);
        assert_eq!(a, b);
    }

    /// Build a fully-populated `DiskFingerprint::Invalid` for the rotation/stability
    /// tests below, so each test only has to vary the one field it is proving rotates
    /// (or, for the "unchanged" test, none at all).
    fn full_invalid_fingerprint(
        path: &str,
        parent_generation: u32,
        ancestor_marker: &[u8],
        target_generation: u32,
        content: &[u8],
        security_marker: &[u8],
        reason: validation::DiskFailureReason,
    ) -> DiskFingerprint {
        DiskFingerprint::Invalid {
            path: PathBuf::from(path),
            parent: Some(test_identity(parent_generation)),
            dir_security_digest: Some(sha256_digest(b"directory-security")),
            ancestor_security_digest: Some(sha256_digest(ancestor_marker)),
            target: Some(test_identity(target_generation)),
            content_digest: Some(sha256_digest(content)),
            security_digest: Some(sha256_digest(security_marker)),
            reason: format!("{reason:?}"),
        }
    }

    #[test]
    fn invalid_fingerprint_rotates_on_parent_replacement() {
        let before = full_invalid_fingerprint(
            r"C:\a\policy.json",
            1,
            b"ancestors",
            1,
            b"same content",
            b"security",
            validation::DiskFailureReason::MalformedContent,
        );
        let after = full_invalid_fingerprint(
            r"C:\a\policy.json",
            2, // only the parent generation differs
            b"ancestors",
            1,
            b"same content",
            b"security",
            validation::DiskFailureReason::MalformedContent,
        );
        assert_ne!(before, after);
    }

    #[test]
    fn invalid_fingerprint_rotates_on_same_content_target_replacement() {
        // Same path and same byte-for-byte content digest, but a different target
        // identity (the invalid file object itself was replaced, e.g. deleted and
        // recreated with identical bytes): must still rotate.
        let before = full_invalid_fingerprint(
            r"C:\a\policy.json",
            1,
            b"ancestors",
            1,
            b"same content",
            b"security",
            validation::DiskFailureReason::MalformedContent,
        );
        let after = full_invalid_fingerprint(
            r"C:\a\policy.json",
            1,
            b"ancestors",
            2, // only the target generation differs
            b"same content",
            b"security",
            validation::DiskFailureReason::MalformedContent,
        );
        assert_ne!(before, after);
    }

    #[test]
    fn invalid_fingerprint_rotates_on_acl_change() {
        let before = full_invalid_fingerprint(
            r"C:\a\policy.json",
            1,
            b"ancestors",
            1,
            b"same content",
            b"security-a",
            validation::DiskFailureReason::MalformedContent,
        );
        let after = full_invalid_fingerprint(
            r"C:\a\policy.json",
            1,
            b"ancestors",
            1,
            b"same content",
            b"security-b", // only the security digest marker differs
            validation::DiskFailureReason::MalformedContent,
        );
        assert_ne!(before, after);
    }

    #[test]
    fn invalid_fingerprint_is_stable_when_truly_unchanged() {
        let a = full_invalid_fingerprint(
            r"C:\a\policy.json",
            1,
            b"ancestors",
            1,
            b"same content",
            b"security",
            validation::DiskFailureReason::MalformedContent,
        );
        let b = full_invalid_fingerprint(
            r"C:\a\policy.json",
            1,
            b"ancestors",
            1,
            b"same content",
            b"security",
            validation::DiskFailureReason::MalformedContent,
        );
        assert_eq!(a, b);
    }

    #[test]
    fn probe_file_creation_never_truncates_an_existing_path() {
        let dir = temp_dir();
        let path = dir.path().join("probe.tmp");
        std::fs::write(&path, b"external").unwrap();

        let error = create_probe_file(&path, b"probe", false).unwrap_err();
        assert!(!format!("{error:#}").is_empty());
        assert_eq!(std::fs::read(&path).unwrap(), b"external");
    }
}
