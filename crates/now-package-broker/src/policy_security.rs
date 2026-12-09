//! Admin-only-writable file and registry key security validation.
//!
//! Shared by four trust boundaries in the package broker and the Agent:
//! - The policy directory and its files.
//! - Authenticated pipe-client executables.
//! - Package-manager executables resolved for elevated/machine-scope execution
//!   (e.g. `winget.exe`, `choco.exe`).
//! - Machine-wide uninstall registry keys that prove a package's machine-scope ownership.
//!
//! `C:\ProgramData` subtrees (and similar install roots) are a known spot for
//! over-permissive inherited ACEs: if a standard user can write the policy file, they
//! can self-authorize arbitrary elevated installs; if they can write (or replace) the
//! executable the broker launches with an elevated token, they can run arbitrary code
//! as SYSTEM/Administrator.
//!
//! As defense-in-depth, before trusting such a file, we verify that it is owned by
//! a trusted principal and that its DACL does not grant write access to any other
//! principal. Callers fail closed when this check fails.
//!
//! The policy store accepts only SYSTEM and built-in Administrators.
//! Executable checks also accept `NT SERVICE\TrustedInstaller` for Windows-protected
//! binaries under locations such as `System32`, `Program Files`, and `WindowsApps`.
//!
//! For elevated executables the verification additionally defends against
//! time-of-check/time-of-use races: the file is opened without write or delete sharing
//! and the returned [`VerifiedExecutable`] guard keeps that handle alive so the verified
//! object cannot be written, deleted, or renamed until it has been executed. Execution is
//! bound to the final path resolved from the verified handle (defeating reparse-point
//! retargeting of the originally supplied name), and every ancestor directory of that
//! path is checked so untrusted principals cannot swap path components either.

use std::ffi::{OsStr, OsString};
use std::fs::{File, OpenOptions};
use std::mem::size_of;
use std::os::windows::ffi::{OsStrExt as _, OsStringExt as _};
use std::os::windows::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::os::windows::io::AsRawHandle as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail};
use sha2::{Digest as _, Sha256};
use win_api_wrappers::identity::sid::Sid;
use win_api_wrappers::process::Process;
use win_api_wrappers::security::acl::{Acl, InheritableAcl, InheritableAclKind};
use win_api_wrappers::security::attributes::{SecurityAttributes, SecurityAttributesInit};
use windows::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS, GENERIC_ALL, GENERIC_WRITE, HANDLE, HLOCAL, LocalFree,
};
use windows::Win32::Globalization::{CSTR_EQUAL, CompareStringOrdinal};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, GetSecurityInfo, SE_FILE_OBJECT, SE_REGISTRY_KEY,
};
use windows::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION, GetAce, GetLengthSid,
    INHERIT_ONLY_ACE, IsWellKnownSid, OBJECT_INHERIT_ACE, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    TOKEN_QUERY, WinBuiltinAdministratorsSid, WinCreatorOwnerRightsSid, WinCreatorOwnerSid, WinLocalSystemSid,
};
use windows::Win32::Storage::FileSystem::{
    DELETE, FILE_APPEND_DATA, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO, FILE_DELETE_CHILD,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_LIST_DIRECTORY, FILE_NAME_NORMALIZED,
    FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE,
    FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FILE_WRITE_EA, FileAttributeTagInfo, GETFINALPATHNAMEBYHANDLE_FLAGS,
    GetFileInformationByHandleEx, GetFinalPathNameByHandleW, READ_CONTROL, VOLUME_NAME_GUID, VOLUME_NAME_NT, WRITE_DAC,
    WRITE_OWNER,
};
use windows::Win32::System::Registry::{HKEY, HKEY_LOCAL_MACHINE, KEY_SET_VALUE, RRF_RT_REG_DWORD, RegGetValueW};
use windows::core::{PWSTR, w};

/// Access rights that allow modifying the file content or its security descriptor.
const WRITE_ACCESS_MASK: u32 = FILE_WRITE_DATA.0 /* modify content */
    | FILE_APPEND_DATA.0 /* append content */
    | FILE_WRITE_EA.0 /* write extended attributes */
    | FILE_WRITE_ATTRIBUTES.0 /* write attributes */
    | DELETE.0 /* delete (and replace) the file */
    | WRITE_DAC.0 /* rewrite the DACL itself */
    | WRITE_OWNER.0 /* take ownership */
    | GENERIC_WRITE.0 /* generic write */
    | GENERIC_ALL.0; /* full control */

/// Access rights on an ancestor directory that allow swapping a path component underneath
/// a verified executable (renaming or deleting entries, or rewriting the directory's own
/// security descriptor). Rights that only allow *adding* new entries are deliberately not
/// included here: they cannot redirect an existing path component. The directory hosting
/// the executable itself is held to the stricter [`PARENT_DIRECTORY_TAMPER_MASK`].
const DIRECTORY_TAMPER_MASK: u32 = FILE_DELETE_CHILD.0 /* delete or rename child entries */
    | DELETE.0 /* delete or rename the directory itself */
    | WRITE_DAC.0 /* rewrite the DACL itself */
    | WRITE_OWNER.0 /* take ownership */
    | GENERIC_ALL.0; /* full control */

/// Additional rights that allow retargeting an ancestor that is itself a reparse point.
const REPARSE_POINT_TAMPER_MASK: u32 = FILE_WRITE_DATA.0 | GENERIC_WRITE.0;
const VOLUME_GUID_FINAL_PATH_FLAGS: GETFINALPATHNAMEBYHANDLE_FLAGS =
    GETFINALPATHNAMEBYHANDLE_FLAGS(FILE_NAME_NORMALIZED.0 | VOLUME_NAME_GUID.0);

/// Access rights on the directory hosting a verified executable that allow tampering with
/// its execution. On top of [`DIRECTORY_TAMPER_MASK`], create rights are rejected: a
/// principal able to add entries beside the executable can plant a DLL or another
/// application-loaded resource that the elevated process picks up at start (side-loading),
/// even though the verified binary itself is pinned. On directories, `FILE_WRITE_DATA` is
/// `FILE_ADD_FILE` and `FILE_APPEND_DATA` is `FILE_ADD_SUBDIRECTORY`.
const PARENT_DIRECTORY_TAMPER_MASK: u32 = DIRECTORY_TAMPER_MASK
    | FILE_WRITE_DATA.0 /* add files (plant DLLs) */
    | FILE_APPEND_DATA.0 /* add subdirectories */
    | GENERIC_WRITE.0; /* generic write (maps to add rights) */

/// `NT SERVICE\TrustedInstaller`, the Windows Modules Installer service SID.
///
/// Windows-protected binaries (under `System32`, `Program Files`, `WindowsApps`, ...) are
/// owned by this SID and grant it full control, so it must be trusted when verifying
/// executables. It is deliberately *not* trusted for the policy file, which is never
/// serviced by the Windows Modules Installer.
const TRUSTED_INSTALLER_SID: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

/// Principals trusted to hold write access over a verified file.
#[derive(Clone, Copy, PartialEq, Eq)]
enum TrustedWriters {
    /// SYSTEM and built-in Administrators only for the managed policy store.
    ManagedPolicy,
    /// SYSTEM, the built-in Administrators group, and `NT SERVICE\TrustedInstaller`
    /// (Windows-protected executables). `LOCAL SERVICE` is deliberately not trusted here:
    /// it is a low-privilege shared service identity, and accepting it for elevated
    /// executables would open a privilege-escalation path.
    AdminOrTrustedInstaller,
    /// SYSTEM, the built-in Administrators group, and `NT SERVICE\TrustedInstaller`, for an elevated custom install location or another folder an elevated process writes into.
    ///
    /// Inheritable ACEs are checked too, since they grant their rights on the folders and files the elevated process creates; `CREATOR OWNER` is accepted on inherit-only ACEs because the administrator token creates those objects.
    InstallLocation,
    /// SYSTEM, the built-in Administrators group, `NT SERVICE\TrustedInstaller` and `TERMINAL SERVER USER`, for a machine software registry key once [`MachineRegistryTrust`] shows Windows no longer adds that last group to new logon tokens.
    MachineRegistry,
}

/// `NT AUTHORITY\TERMINAL SERVER USER`, which the default `HKLM\SOFTWARE` DACL lets write every key below it.
const TERMINAL_SERVER_USER_SID: &str = "S-1-5-13";

// ACE type constants from winnt.h (the Win32_System_SystemServices feature is not enabled).
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_DENIED_ACE_TYPE: u8 = 1;
const SYSTEM_AUDIT_ACE_TYPE: u8 = 2;
const SYSTEM_ALARM_ACE_TYPE: u8 = 3;
const ACCESS_ALLOWED_CALLBACK_ACE_TYPE: u8 = 9;
const ACCESS_DENIED_CALLBACK_ACE_TYPE: u8 = 10;

/// String prefix of SIDs issued by the process trust authority (`SECURITY_PROCESS_TRUST_AUTHORITY`,
/// e.g. `S-1-19-512-4096` for "ProtectedLight-WinTcb").
///
/// These SIDs cannot be assigned to regular tokens; the kernel only grants them to
/// Windows-signed protected processes, so ACEs held by them are safe to trust.
const PROCESS_TRUST_SID_PREFIX: &str = "S-1-19-";

/// `IO_REPARSE_TAG_APPEXECLINK`, the reparse tag of Microsoft Store app execution aliases
/// (e.g. the per-user `winget.exe` under `%LOCALAPPDATA%\Microsoft\WindowsApps`).
///
/// From winnt.h (the Win32_System_SystemServices feature is not enabled).
const IO_REPARSE_TAG_APPEXECLINK: u32 = 0x8000_001B;

/// Maximum size of a reparse point data buffer, from ntifs.h.
const MAXIMUM_REPARSE_DATA_BUFFER_SIZE: usize = 16 * 1024;

/// Package family name of Microsoft App Installer, the Store package that delivers `winget.exe`.
///
/// The publisher-hash suffix is derived from Microsoft's signing certificate, so no other
/// publisher can install a package under this family.
const WINGET_PACKAGE_FAMILY: &str = "Microsoft.DesktopAppInstaller_8wekyb3d8bbwe";

/// Package family name of the Microsoft Store PowerShell 7 package that delivers `pwsh.exe`.
const POWERSHELL7_PACKAGE_FAMILY: &str = "Microsoft.PowerShell_8wekyb3d8bbwe";

/// Package family a supported app execution alias must belong to, by alias file name.
fn trusted_alias_package_family(alias_name: &str) -> Option<&'static str> {
    if alias_name.eq_ignore_ascii_case("winget.exe") {
        Some(WINGET_PACKAGE_FAMILY)
    } else if alias_name.eq_ignore_ascii_case("pwsh.exe") {
        Some(POWERSHELL7_PACKAGE_FAMILY)
    } else {
        None
    }
}

/// Security descriptor allocated by `GetSecurityInfo`, freed with `LocalFree` on drop.
struct OwnedSecurityDescriptor(PSECURITY_DESCRIPTOR);

impl Drop for OwnedSecurityDescriptor {
    fn drop(&mut self) {
        if self.0.0.is_null() {
            return;
        }
        // SAFETY: `self.0` was allocated by GetSecurityInfo and must be freed using LocalFree.
        unsafe { LocalFree(Some(HLOCAL(self.0.0))) };
    }
}

/// Verify the stricter managed-store policy-file ACL.
pub(crate) fn verify_managed_policy_file_security(file: &File) -> anyhow::Result<()> {
    verify_handle_security(file, "policy file", TrustedWriters::ManagedPolicy, WRITE_ACCESS_MASK)
}

/// Verify that the directory hosting a managed policy is not writable by untrusted principals.
pub(crate) fn verify_policy_directory_security(directory: &File) -> anyhow::Result<()> {
    verify_handle_security(
        directory,
        "policy directory",
        TrustedWriters::ManagedPolicy,
        PARENT_DIRECTORY_TAMPER_MASK,
    )
}

/// Verify the relaxed tamper policy used for an already-open policy ancestor.
pub(crate) fn verify_policy_ancestor_directory_security(dir: &File, subject: &str) -> anyhow::Result<()> {
    verify_handle_security(
        dir,
        subject,
        TrustedWriters::AdminOrTrustedInstaller,
        DIRECTORY_TAMPER_MASK,
    )
}

/// Verify that an opened policy file is not a reparse point and resolves to the validated path.
pub(crate) fn verify_policy_file_path(file: &File, path: &Path) -> anyhow::Result<()> {
    if is_reparse_point(file)? {
        bail!("policy file '{}' is a reparse point", path.display());
    }
    let final_path = final_path_from_handle(file)?;
    if !windows_paths_equal(
        &final_path,
        &dos_path_from_wide(&path.as_os_str().encode_wide().collect::<Vec<_>>()),
    ) {
        bail!("policy file '{}' resolved outside the validated path", path.display());
    }
    Ok(())
}

/// Returns whether `path` is `directory` or inside it, comparing with the operating system's ordinal case folding, which maps each UTF-16 unit to one unit and so never treats `ß` as `SS`.
pub fn path_within(path: &Path, directory: &Path) -> bool {
    let path: Vec<u16> = path.as_os_str().encode_wide().collect();
    let mut directory: Vec<u16> = directory.as_os_str().encode_wide().collect();
    while directory.last() == Some(&u16::from(b'\\')) {
        directory.pop();
    }
    let Some(head) = path.get(..directory.len()) else {
        return false;
    };
    let boundary = matches!(path.get(directory.len()), None | Some(&0x5C /* \ */));
    // SAFETY: Both slices contain valid, initialized UTF-16 code units.
    boundary && unsafe { CompareStringOrdinal(head, &directory, true) == CSTR_EQUAL }
}

/// Returns whether the existing directory `path` is reached without any link, junction or mount point and the system resolves it to `path` itself.
///
/// Each component is opened on its own without following a reparse point, and held open with read sharing only until the check ends.
/// A held directory can then be neither renamed, deleted nor made a reparse point, so the next open, which resolves the whole path again, never follows a link, not even to a remote share.
/// The final path then also rules out a drive letter that `subst` or a mapping points into another directory, and a short name.
pub fn is_unaliased_directory(path: &Path) -> bool {
    let mut current = PathBuf::new();
    let mut held = Vec::new();
    for component in path.components() {
        current.push(component);
        if matches!(component, std::path::Component::Prefix(_)) {
            continue;
        }
        // A share mode only constrains other opens of a handle with data access, hence the listing access.
        let Ok(handle) = OpenOptions::new()
            .access_mode(FILE_LIST_DIRECTORY.0 | FILE_READ_ATTRIBUTES.0)
            .share_mode(FILE_SHARE_READ.0)
            .custom_flags((FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).0)
            .open(&current)
        else {
            return false;
        };
        if is_reparse_point(&handle).unwrap_or(true) {
            return false;
        }
        held.push(handle);
    }
    let Some(handle) = held.last() else {
        return false;
    };
    handle.metadata().is_ok_and(|metadata| metadata.is_dir())
        && final_path_from_handle(handle).is_ok_and(|resolved| {
            let trimmed = path.as_os_str().to_string_lossy();
            let trimmed = match trimmed.strip_suffix('\\') {
                Some(rest) if !rest.ends_with(':') => rest.to_owned(),
                _ => trimmed.into_owned(),
            };
            windows_paths_equal(&resolved, Path::new(&trimmed))
        })
}

/// Opens the file, or the directory when not `file`, that `relative` names below `directory`, with the caller's rights, and fails unless the system resolves it to exactly that path.
///
/// `directory` must be a final path, as [`resolve_directory`] returns, so that a link or junction anywhere below it, swapped in at any time before the open, makes the resolved path differ.
pub fn open_user_entry(directory: &Path, relative: &[&str], file: bool) -> anyhow::Result<File> {
    let mut path = directory.to_path_buf();
    for name in relative {
        ensure_entry_name(name)?;
        path.push(name);
    }
    let mut options = OpenOptions::new();
    options
        .access_mode(FILE_READ_ATTRIBUTES.0 | FILE_READ_DATA.0)
        .share_mode(FILE_SHARE_READ.0);
    if !file {
        options.custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0);
    }
    let handle = options.open(&path).context("failed to open entry")?;
    if !windows_paths_equal(&final_path_from_handle(&handle)?, &path) {
        bail!("entry resolved outside its directory");
    }
    if handle.metadata().context("failed to inspect entry")?.is_file() != file {
        bail!("entry has another type");
    }
    Ok(handle)
}

/// Compare Windows paths using the operating system's ordinal case folding.
pub(crate) fn windows_paths_equal(left: &Path, right: &Path) -> bool {
    os_strings_match_case_insensitive(left.as_os_str(), right.as_os_str())
}

/// Accept only local volume devices because remote providers cannot satisfy local
/// trusted-writer and ancestor-pinning guarantees.
pub(crate) fn is_local_volume_device_path(path: &Path) -> bool {
    let path = path.as_os_str().to_string_lossy().to_ascii_lowercase();
    path.starts_with(r"\device\harddiskvolume") || path.starts_with(r"\device\volume{")
}

/// Accepts only plain drive-letter paths such as `C:\dir\client.exe`.
///
/// UNC, device, and namespace-prefixed paths, drive-relative paths, forward slashes,
/// alternate data streams, and control characters are rejected.
pub(crate) fn is_plain_local_drive_path(path: &str) -> bool {
    let [drive, b':', b'\\', rest @ ..] = path.as_bytes() else {
        return false;
    };

    // Multi-byte UTF-8 sequences never contain ASCII bytes, so a byte scan is sufficient.
    drive.is_ascii_alphabetic()
        && !rest.is_empty()
        && !rest
            .iter()
            .any(|&byte| matches!(byte, b':' | b'/') || byte.is_ascii_control())
}

/// Accepts only a drive-letter root such as `C:\`.
pub(crate) fn is_plain_local_drive_root(path: &str) -> bool {
    matches!(path.as_bytes(), [drive, b':', b'\\'] if drive.is_ascii_alphabetic())
}

pub(crate) fn paths_match_case_insensitive(left: &Path, right: &Path) -> bool {
    windows_paths_equal(left, right)
}

pub(crate) fn os_strings_match_case_insensitive(left: &OsStr, right: &OsStr) -> bool {
    let left: Vec<u16> = left.encode_wide().collect();
    let right: Vec<u16> = right.encode_wide().collect();
    // SAFETY: Both slices contain valid, initialized UTF-16 code units.
    unsafe { CompareStringOrdinal(&left, &right, true) == CSTR_EQUAL }
}

/// Verify and summarize retained policy ancestors in root-to-leaf order.
///
/// Ordered file identities define the path without encoding path text.
/// This avoids case normalization and preserves ill-formed UTF-16 path semantics.
pub(crate) fn verified_policy_ancestor_digest(handles: &[File], subject: &str) -> anyhow::Result<[u8; 32]> {
    let mut levels = Vec::with_capacity(handles.len());

    for (index, handle) in handles.iter().enumerate() {
        let dir_subject = format!("{subject} ancestor level {index}");
        if is_reparse_point(handle).with_context(|| format!("failed to inspect {dir_subject}"))? {
            bail!("{dir_subject} is a reparse point");
        }
        let attributes = handle
            .metadata()
            .with_context(|| format!("failed to query metadata for {dir_subject}"))?
            .file_attributes();
        if attributes & windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_DIRECTORY.0 == 0 {
            bail!("{dir_subject} is not a directory");
        }
        verify_policy_ancestor_directory_security(handle, &dir_subject)?;
        let security_digest =
            security_state_digest(handle).with_context(|| format!("failed to digest {dir_subject} security"))?;
        levels.push((
            file_identity(handle).with_context(|| format!("failed to identify {dir_subject}"))?,
            security_digest,
        ));
    }

    Ok(canonical_ancestor_digest(&levels))
}

fn canonical_ancestor_digest(levels: &[(FileIdentity, [u8; 32])]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"devolutions-policy-ancestor-digest-v2\0");
    hasher.update(
        u32::try_from(levels.len())
            .expect("ancestor count fits u32")
            .to_le_bytes(),
    );
    for &(identity, security_digest) in levels {
        update_ancestor_level_digest(&mut hasher, identity, security_digest);
    }
    hasher.finalize().into()
}

fn update_ancestor_level_digest(hasher: &mut Sha256, identity: FileIdentity, security_digest: [u8; 32]) {
    hasher.update(identity.volume_serial.to_le_bytes());
    hasher.update(identity.file_id);
    hasher.update(security_digest);
}

#[cfg(test)]
pub(crate) fn test_ancestor_digest(identity: FileIdentity, security_digest: [u8; 32]) -> [u8; 32] {
    canonical_ancestor_digest(&[(identity, security_digest)])
}

/// Open and retain every existing lexical component in a policy directory chain.
pub(crate) fn retain_policy_no_reparse_directory_chain(dir: &Path, subject: &str) -> anyhow::Result<Vec<File>> {
    let mut components: Vec<&Path> = dir.ancestors().filter(|path| !path.as_os_str().is_empty()).collect();
    components.reverse();
    let mut handles = Vec::with_capacity(components.len());

    for component in components {
        let component_subject = format!("{subject} component '{}'", component.display());
        let handle = OpenOptions::new()
            .access_mode((FILE_READ_ATTRIBUTES | FILE_TRAVERSE | READ_CONTROL).0)
            .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE).0)
            .custom_flags((FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).0)
            .open(component)
            .with_context(|| format!("failed to open {component_subject}"))?;

        if is_reparse_point(&handle).with_context(|| format!("failed to inspect {component_subject}"))? {
            bail!("{component_subject} is a reparse point");
        }
        let attributes = handle
            .metadata()
            .with_context(|| format!("failed to query metadata for {component_subject}"))?
            .file_attributes();
        if attributes & windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_DIRECTORY.0 == 0 {
            bail!("{component_subject} is not a directory");
        }
        handles.push(handle);
    }

    Ok(handles)
}

/// Digest verified owner and DACL state for opaque policy-store fingerprints.
pub(crate) fn security_state_digest(file: &File) -> anyhow::Result<[u8; 32]> {
    let handle = HANDLE(file.as_raw_handle());
    let mut owner = PSID::default();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut descriptor = OwnedSecurityDescriptor(PSECURITY_DESCRIPTOR::default());

    // SAFETY: The handle and all security-information output pointers are valid.
    let status = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            Some(&mut dacl),
            None,
            Some(&mut descriptor.0),
        )
    };
    if status != ERROR_SUCCESS {
        bail!("failed to read policy security state: error {}", status.0);
    }

    let owner_bytes = if owner.0.is_null() {
        None
    } else {
        // SAFETY: The owner SID points into the live security descriptor.
        let length = usize::try_from(unsafe { GetLengthSid(owner) }).expect("SID length fits usize");
        // SAFETY: GetLengthSid returned the complete size of the SID in the live descriptor.
        Some(unsafe { std::slice::from_raw_parts(owner.0.cast::<u8>(), length) })
    };
    let ace_bytes = if dacl.is_null() {
        None
    } else {
        // SAFETY: The DACL points into the live security descriptor.
        let ace_count = u32::from(unsafe { (*dacl).AceCount });
        let mut entries = Vec::with_capacity(usize::try_from(ace_count).expect("ACE count fits usize"));
        for index in 0..ace_count {
            let mut ace: *mut core::ffi::c_void = std::ptr::null_mut();
            // SAFETY: The index is within the DACL's reported ACE count.
            unsafe { GetAce(dacl, index, &mut ace) }.context("failed to read policy DACL entry")?;
            // SAFETY: GetAce returned a complete ACE beginning with ACE_HEADER.
            let size = usize::from(unsafe { (*ace.cast::<ACE_HEADER>()).AceSize });
            // SAFETY: AceSize bounds the complete ACE within the validated ACL.
            entries.push(unsafe { std::slice::from_raw_parts(ace.cast::<u8>(), size) });
        }
        Some(entries)
    };
    Ok(canonical_security_digest(owner_bytes, ace_bytes.as_deref()))
}

fn canonical_security_digest(owner: Option<&[u8]>, dacl: Option<&[&[u8]]>) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"devolutions-policy-security-digest-v1\0");
    update_optional_bytes(&mut hasher, owner);
    match dacl {
        Some(entries) => {
            hasher.update([1]);
            hasher.update(u32::try_from(entries.len()).expect("ACE count fits u32").to_le_bytes());
            for entry in entries {
                update_fixed_width_bytes(&mut hasher, entry);
            }
        }
        None => hasher.update([0]),
    }
    hasher.finalize().into()
}

fn update_optional_bytes(hasher: &mut Sha256, bytes: Option<&[u8]>) {
    match bytes {
        Some(bytes) => {
            hasher.update([1]);
            update_fixed_width_bytes(hasher, bytes);
        }
        None => hasher.update([0]),
    }
}

fn update_fixed_width_bytes(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update(
        u32::try_from(bytes.len())
            .expect("security component length fits u32")
            .to_le_bytes(),
    );
    hasher.update(bytes);
}

fn admin_only_acl(inheritance: windows::Win32::Security::ACE_FLAGS) -> anyhow::Result<Acl> {
    use win_api_wrappers::security::acl::{ExplicitAccess, Trustee};
    use windows::Win32::Security::Authorization::GRANT_ACCESS;

    let system = Sid::from_well_known(WinLocalSystemSid, None).context("resolve SYSTEM SID")?;
    let admins = Sid::from_well_known(WinBuiltinAdministratorsSid, None).context("resolve Administrators SID")?;

    Acl::new()
        .context("initialize ACL")?
        .set_entries(&[
            ExplicitAccess {
                access_permissions: GENERIC_ALL.0,
                access_mode: GRANT_ACCESS,
                inheritance,
                trustee: Trustee::Sid(system),
            },
            ExplicitAccess {
                access_permissions: GENERIC_ALL.0,
                access_mode: GRANT_ACCESS,
                inheritance,
                trustee: Trustee::Sid(admins),
            },
        ])
        .context("build admin-only ACL")
}

fn admin_only_security_attributes_for_owner(
    owner: Sid,
    inherit_to_children: bool,
) -> anyhow::Result<SecurityAttributes> {
    use windows::Win32::Security::{CONTAINER_INHERIT_ACE, NO_INHERITANCE, OBJECT_INHERIT_ACE};

    let inheritance = if inherit_to_children {
        CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE
    } else {
        NO_INHERITANCE
    };
    let acl = admin_only_acl(inheritance)?;

    Ok(SecurityAttributesInit {
        owner: Some(owner),
        dacl: Some(InheritableAcl {
            kind: InheritableAclKind::Protected,
            acl,
        }),
        ..Default::default()
    }
    .init())
}

pub(crate) fn admin_only_security_attributes(inherit_to_children: bool) -> anyhow::Result<SecurityAttributes> {
    let owner = Sid::from_well_known(WinLocalSystemSid, None).context("resolve SYSTEM SID")?;
    admin_only_security_attributes_for_owner(owner, inherit_to_children)
}

/// Build protected transaction-file attributes using the verified managed directory owner.
///
/// Production stores run as SYSTEM and retain SYSTEM ownership.
/// Elevated development stores whose directory is owned by Administrators retain that owner,
/// which avoids requiring an Administrator token to assign the unrelated SYSTEM SID.
pub(crate) fn managed_policy_transaction_security_attributes(directory: &File) -> anyhow::Result<SecurityAttributes> {
    verify_policy_directory_security(directory)
        .context("transaction directory failed managed policy security verification")?;

    let mut owner = PSID::default();
    let mut descriptor = OwnedSecurityDescriptor(PSECURITY_DESCRIPTOR::default());
    // SAFETY: `directory` is an open file handle, and the out parameters remain valid for the call.
    let result = unsafe {
        GetSecurityInfo(
            HANDLE(directory.as_raw_handle()),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            None,
            None,
            Some(&mut descriptor.0),
        )
    };
    if result != ERROR_SUCCESS {
        bail!("failed to read managed policy directory owner: error {}", result.0);
    }
    if owner.0.is_null() {
        bail!("managed policy directory has no owner information");
    }
    let process_owner = Process::current_process()
        .token(TOKEN_QUERY)
        .context("open current process token to select transaction owner")?
        .sid_and_attributes()
        .context("read current process owner to select transaction owner")?
        .sid;
    managed_policy_transaction_security_attributes_for_owners(owner, &process_owner)
}

fn managed_policy_transaction_security_attributes_for_owners(
    directory_owner: PSID,
    process_owner: &Sid,
) -> anyhow::Result<SecurityAttributes> {
    // SAFETY: Callers provide either a valid GetSecurityInfo owner SID or a test fixture SID.
    if !unsafe { is_trusted_sid(directory_owner, TrustedWriters::ManagedPolicy) } {
        // SAFETY: `owner` points into the valid descriptor returned by GetSecurityInfo.
        let owner_string = unsafe { sid_to_string(directory_owner) };
        bail!("managed policy directory owner {owner_string} is not a trusted principal");
    }
    let system = Sid::from_well_known(WinLocalSystemSid, None).context("resolve SYSTEM SID")?;
    let owner = if process_owner == &system {
        system
    } else {
        // SAFETY: The caller retains the valid directory owner SID through the copy.
        unsafe { Sid::from_psid(directory_owner) }.context("copy managed policy directory owner")?
    };
    admin_only_security_attributes_for_owner(owner, false)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct FileIdentity {
    pub(crate) volume_serial: u64,
    pub(crate) file_id: [u8; 16],
}

pub(crate) fn file_identity(file: &File) -> anyhow::Result<FileIdentity> {
    use windows::Win32::Storage::FileSystem::{FILE_ID_INFO, FileIdInfo, GetFileInformationByHandleEx};

    let mut info = FILE_ID_INFO::default();
    let info_size = u32::try_from(size_of::<FILE_ID_INFO>()).expect("FILE_ID_INFO size fits in u32");
    // SAFETY: `file` is open and the output buffer has the exact required size.
    unsafe {
        GetFileInformationByHandleEx(
            HANDLE(file.as_raw_handle()),
            FileIdInfo,
            (&raw mut info).cast(),
            info_size,
        )
    }
    .context("GetFileInformationByHandleEx(FileIdInfo) failed")?;

    Ok(FileIdentity {
        volume_serial: info.VolumeSerialNumber,
        file_id: info.FileId.Identifier,
    })
}

pub(crate) fn file_link_count(file: &File) -> anyhow::Result<u32> {
    use windows::Win32::Storage::FileSystem::{FILE_STANDARD_INFO, FileStandardInfo, GetFileInformationByHandleEx};

    let mut info = FILE_STANDARD_INFO::default();
    let info_size = u32::try_from(size_of::<FILE_STANDARD_INFO>()).expect("FILE_STANDARD_INFO size fits in u32");
    // SAFETY: `file` is open and the output buffer has the exact required size.
    unsafe {
        GetFileInformationByHandleEx(
            HANDLE(file.as_raw_handle()),
            FileStandardInfo,
            (&raw mut info).cast(),
            info_size,
        )
    }
    .context("GetFileInformationByHandleEx(FileStandardInfo) failed")?;

    Ok(info.NumberOfLinks)
}

/// A package-manager executable pinned at its final local path, and verified when it runs elevated.
///
/// The held file handle was opened without write or delete sharing, so the file object
/// cannot be written, deleted, or renamed, and none of its ancestor directories can be
/// renamed, while the guard is alive. Callers must
/// execute [`VerifiedExecutable::path()`] (the final path resolved from the pinned
/// handle) and keep the guard alive until the spawned process — or the script embedding
/// the path — has finished running, closing the TOCTOU window between verification and
/// image load.
#[derive(Debug)]
pub(crate) struct VerifiedExecutable {
    _file: File,
    path: PathBuf,
}

/// Opens filesystem paths on behalf of the broker.
///
/// Paths derived from a user environment must be opened with that user's identity and
/// device map, so that the service account never resolves them itself.
pub(crate) trait PathOpener {
    fn open(&self, options: &OpenOptions, path: &Path) -> std::io::Result<File>;
}

/// Opens paths as the broker service account.
///
/// Only for paths that are not derived from a user environment.
pub(crate) struct ServiceOpener;

impl PathOpener for ServiceOpener {
    fn open(&self, options: &OpenOptions, path: &Path) -> std::io::Result<File> {
        options.open(path)
    }
}

/// Pin the executable at `path` and return its final local path.
///
/// The file is opened through `opener` without write or delete sharing, which also keeps
/// every ancestor directory from being renamed while the guard is alive. The final path
/// must be on a local disk volume and have a drive letter, so the broker can later open it
/// as the service account without being redirected.
pub(crate) fn pin_executable(
    opener: &dyn PathOpener,
    path: &Path,
    subject: &str,
) -> anyhow::Result<VerifiedExecutable> {
    let mut options = OpenOptions::new();
    options.read(true).share_mode(FILE_SHARE_READ.0);
    let file = opener
        .open(&options, path)
        .with_context(|| format!("failed to open {subject}"))?;

    let final_path = verify_local_final_path(&file).with_context(|| format!("failed to pin {subject}"))?;

    Ok(VerifiedExecutable {
        _file: file,
        path: final_path,
    })
}

/// Return the final drive-letter path of `file`, requiring it to be on a local disk volume.
fn verify_local_final_path(file: &File) -> anyhow::Result<PathBuf> {
    verify_local_volume_file(file)?;

    let final_path = final_path_from_handle(file)?;
    if !final_path.to_str().is_some_and(is_plain_local_drive_path) {
        bail!("file has no plain local drive path: '{}'", final_path.display());
    }

    Ok(final_path)
}

/// Require `file` to be on a local disk volume rather than a redirector or another device.
pub(crate) fn verify_local_volume_file(file: &File) -> anyhow::Result<()> {
    let handle = HANDLE(file.as_raw_handle());
    let device_path = final_path_name(
        handle,
        GETFINALPATHNAMEBYHANDLE_FLAGS(FILE_NAME_NORMALIZED.0 | VOLUME_NAME_NT.0),
    )
    .context("GetFinalPathNameByHandleW failed for the device path")?;
    let device_path = PathBuf::from(OsString::from_wide(&device_path));
    if !is_local_volume_device_path(&device_path) {
        bail!("file is not on a local disk volume: '{}'", device_path.display());
    }

    Ok(())
}

impl VerifiedExecutable {
    /// The final path of the verified executable, resolved from the verified handle.
    ///
    /// This is the path callers must execute (or embed in generated scripts) so execution
    /// is bound to the object that was verified rather than to a reparse point that could
    /// be retargeted after the check.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// The pinned handle, for checks that must read the verified object itself.
    pub(crate) fn file(&self) -> &File {
        &self._file
    }
}

/// Security guard for an executable file already retained by its caller.
///
/// The caller must open the file without write or delete sharing, then keep both that handle
/// and this guard alive.
/// The handle binds later checks to the same object and blocks new writers, while the guard
/// pins each verified ancestor against rename or reparse-point substitution.
#[derive(Debug)]
pub(crate) struct RetainedExecutableSecurity {
    _ancestor_handles: Vec<File>,
}

impl RetainedExecutableSecurity {
    /// Guard that pins nothing, letting tests exercise checks performed after trusted-writer validation.
    #[cfg(test)]
    pub(crate) fn unchecked_for_tests() -> Self {
        Self {
            _ancestor_handles: Vec::new(),
        }
    }
}

/// Verify trusted-writer security for an already-retained executable and pin its ancestors.
pub(crate) fn verify_retained_executable_security(
    file: &File,
    subject: &str,
) -> anyhow::Result<RetainedExecutableSecurity> {
    let path = final_path_from_handle(file).with_context(|| format!("failed to resolve final path of {subject}"))?;

    verify_handle_security(
        file,
        subject,
        TrustedWriters::AdminOrTrustedInstaller,
        WRITE_ACCESS_MASK,
    )?;

    let ancestor_handles = retain_executable_ancestor_directories(&path, subject)?;

    Ok(RetainedExecutableSecurity {
        _ancestor_handles: ancestor_handles,
    })
}

/// Verify that a resolved package-manager executable which will be launched with an
/// elevated or machine-scope token cannot be tampered with by untrusted principals.
///
/// Returns `None` when `requires_elevation` is false, since non-elevated tool installs
/// (pip venvs, `~/.cargo`, `~/.bun`, etc.) are not expected to live under
/// admin-only-writable paths. Otherwise, fails closed on any error and returns a
/// [`VerifiedExecutable`] guard on success:
///
/// - The file is opened without write or delete sharing; the open fails if a writer
///   already has it open, and the guard prevents modification, deletion, and renaming
///   of the verified object until it is dropped.
/// - The executable's owner and DACL must only allow writes by SYSTEM, built-in
///   Administrators, or `NT SERVICE\TrustedInstaller` (see [`verify_handle_security`]
///   for the exact DACL rules).
/// - Every ancestor directory of the final path (resolved from the verified handle) must
///   not allow untrusted principals to rename or delete path components, so the name used
///   for execution cannot be redirected to a different file.
///
/// `opener` performs the initial opens of `path` and of an alias target, so that a
/// user-derived path is never resolved by the service account. Later checks only use the
/// pinned handle and its final local path.
pub(crate) fn verify_elevated_executable_security(
    opener: &dyn PathOpener,
    path: &Path,
    requires_elevation: bool,
) -> anyhow::Result<Option<VerifiedExecutable>> {
    if !requires_elevation {
        return Ok(None);
    }

    // App execution aliases (Microsoft Store shims such as the per-user `winget.exe`)
    // are reparse points that cannot be opened for read, so they cannot be verified or
    // pinned directly. `CreateProcess` resolves them internally, but the broker must
    // verify and execute the real target, which lives under the
    // TrustedInstaller-protected `WindowsApps` package directory.
    //
    // The alias reparse data lives in a user-writable location, so its content is
    // untrusted: the target is only substituted after `validate_app_exec_alias` has bound
    // it to the executable and package family expected for the alias (fail closed).
    let alias_target = match resolve_app_exec_alias(opener, path) {
        Some(alias) => Some(validate_app_exec_alias(path, alias, true)?),
        None => None,
    };
    let path = alias_target.as_deref().unwrap_or(path);
    let subject = format!("elevated package-manager executable '{}'", path.display());

    // Share only read access: while this handle is alive the file cannot be opened for
    // write or delete (rename), and this open fails if such a handle already exists.
    // The final path resolved from the handle is the very object pinned by the guard.
    let VerifiedExecutable {
        _file: file,
        path: final_path,
    } = pin_executable(opener, path, &subject)?;

    verify_handle_security(
        &file,
        &subject,
        TrustedWriters::AdminOrTrustedInstaller,
        WRITE_ACCESS_MASK,
    )?;

    // Preserve compatibility for existing package-manager installations under secured
    // junctions or mount points. The stricter caller guard below rejects and pins reparses.
    verify_directory_chain(
        final_path.parent(),
        &subject,
        TrustedWriters::AdminOrTrustedInstaller,
        TrustedWriters::AdminOrTrustedInstaller,
    )?;

    Ok(Some(VerifiedExecutable {
        _file: file,
        path: final_path,
    }))
}

/// Verify that only administrators can change the package-manager configuration file at `path`.
///
/// The path must not go through a reparse point, because the package manager opens it again by that path.
/// The file must be writable only by SYSTEM, built-in Administrators, or `NT SERVICE\TrustedInstaller`.
/// Untrusted principals must not be able to add entries to its folder, nor rename or delete any ancestor.
/// No other handle may be open for writing or deleting it, because a handle opened before the permissions were tightened keeps its access.
/// A handle opened earlier with only `WRITE_DAC` or `WRITE_OWNER` access doesn't conflict with sharing and can still loosen the permissions afterwards; Windows offers no way to find such a handle.
/// The file is not kept open, so the package manager can still rewrite it.
///
/// Returns handles to the folders that hold the file, opened without delete sharing, so no one can rename or replace them while the caller keeps the handles.
/// A handle opened earlier with delete access, for example while the folder's permissions were looser, makes the open fail.
/// The caller keeps them until the package manager has finished.
// UNTESTED: The elevated Chocolatey command keeps the returned handles until it exits, so no folder on the path can be renamed or replaced during the run.
// Only the ignored LocalSystem end-to-end test builds a command with these handles, and it doesn't check that they are kept; check that `PreparedCommand` still holds them when changing how the command is prepared.
pub(crate) fn verify_elevated_configuration_file(
    opener: &dyn PathOpener,
    path: &Path,
    subject: &str,
) -> anyhow::Result<Vec<File>> {
    let mut options = OpenOptions::new();
    options.read(true).share_mode(FILE_SHARE_READ.0);
    let file = opener
        .open(&options, path)
        .with_context(|| format!("failed to open {subject}"))?;
    let final_path = verify_local_final_path(&file).with_context(|| format!("failed to resolve {subject}"))?;
    let expected_path = dos_path_from_wide(&path.as_os_str().encode_wide().collect::<Vec<_>>());
    if !windows_paths_equal(&final_path, &expected_path) {
        bail!(
            "{subject} '{}' resolved to another location '{}'",
            path.display(),
            final_path.display()
        );
    }

    verify_handle_security(
        &file,
        subject,
        TrustedWriters::AdminOrTrustedInstaller,
        WRITE_ACCESS_MASK,
    )?;
    retain_ancestor_directories(
        final_path.parent(),
        TrustedWriters::AdminOrTrustedInstaller,
        PARENT_DIRECTORY_TAMPER_MASK,
        subject,
    )
}

/// Verify that only administrators can change the folder at `path` or what an elevated process creates in it, and that other principals can't rename or retarget it or its ancestors.
///
/// The folder must be on a local disk volume and must not be a reparse point.
/// Its owner and DACL, including inheritable ACEs, must not let principals other than SYSTEM, Administrators and TrustedInstaller write it.
/// Its ancestors may let other principals add entries, as `ProgramData` does, but not rename or delete them.
/// Every entry it already holds must pass the same owner and DACL check and must not be a reparse point.
pub(crate) fn verify_elevated_cache_folder(path: &Path, subject: &str) -> anyhow::Result<()> {
    verify_elevated_cache_folder_unless(path, subject, &|| false)
}

/// Verify the folder at `path` like [`verify_elevated_cache_folder`], failing with [`crate::executor::OperationCanceled`] as soon as `stopped` returns true between entries.
pub(crate) fn verify_elevated_cache_folder_unless(
    path: &Path,
    subject: &str,
    stopped: &dyn Fn() -> bool,
) -> anyhow::Result<()> {
    verify_folder_and_contents(path, subject, TrustedWriters::InstallLocation, stopped)
}

/// Verify a Store package folder that elevated processes only load files from, like [`verify_elevated_cache_folder_unless`], except that its ACEs are judged as an executable's are.
///
/// Windows gives the files of Store packages write ACEs for process trust labels, which only protected processes Windows signs hold, and inheritable ACEs matter only in a folder an elevated process writes into.
// UNTESTED: The folder and its entries are checked with `TrustedWriters::AdminOrTrustedInstaller`.
// Tests can't create files Windows labels this way, so checking with `InstallLocation` would go unnoticed here and refuse every App Installer package; check the trusted writers against `verify_elevated_executable_security` when changing this function.
pub(crate) fn verify_package_folder_unless(
    path: &Path,
    subject: &str,
    stopped: &dyn Fn() -> bool,
) -> anyhow::Result<()> {
    verify_folder_and_contents(path, subject, TrustedWriters::AdminOrTrustedInstaller, stopped)
}

/// Verify the folder at `path` and every entry below it, trusting `trusted_writers`.
fn verify_folder_and_contents(
    path: &Path,
    subject: &str,
    trusted_writers: TrustedWriters,
    stopped: &dyn Fn() -> bool,
) -> anyhow::Result<()> {
    let subject = format!("{subject} '{}'", path.display());
    let _handle = verify_elevated_folder_itself(path, &subject, trusted_writers)?;

    // Only administrators can add entries to the verified folder, so the entries checked here can't change after.
    // UNTESTED: The entries of the folder are checked.
    // Tests can't create a folder that passes the checks above and holds an entry users can change, so dropping this call would go unnoticed and let an elevated process read files users replaced; check that the call stays after the folder checks.
    verify_folder_contents(path, &subject, trusted_writers, stopped)
}

/// Verify that only administrators can change the PowerShell module folder at `path` or the modules it holds, or create it when it is missing.
///
/// An existing folder gets the checks of [`verify_elevated_cache_folder`].
/// For a missing folder, its nearest existing ancestor gets the same checks except for its entries, so that only administrators can create the folder.
///
/// SECURITY: The check rejects the rights to change a folder's DACL or owner, so a folder that passes stays closed to non-administrators.
/// Two exceptions remain: a handle opened while a non-administrator could still write the folder keeps that access, and backup and restore privileges bypass the DACL.
pub(crate) fn verify_elevated_module_folder(path: &Path) -> anyhow::Result<()> {
    let mut existing = path;
    loop {
        match std::fs::symlink_metadata(existing) {
            Ok(_) => break,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                existing = existing
                    .parent()
                    .with_context(|| format!("module folder '{}' has no existing ancestor", path.display()))?;
            }
            Err(error) => {
                return Err(error).with_context(|| format!("failed to inspect module folder '{}'", path.display()));
            }
        }
    }
    // UNTESTED: An existing module folder gets the entry checks too.
    // Tests can't create a folder that passes the folder checks and holds an entry users can change, so checking an existing folder like a missing folder's ancestor would go unnoticed; check that this branch stays.
    if existing == path {
        return verify_elevated_cache_folder(path, "module folder");
    }

    let subject = format!(
        "nearest existing folder '{}' of module folder '{}'",
        existing.display(),
        path.display()
    );
    verify_elevated_folder_itself(existing, &subject, TrustedWriters::InstallLocation)?;

    Ok(())
}

/// Verify that only administrators can change the folder `handle`, opened from `path`, or any entry below it, as [`verify_elevated_cache_folder`] checks except for the folder's ancestors.
///
/// For a folder whose parent the caller trusts, so that the folder can be verified through a handle that keeps it from being renamed meanwhile.
///
/// The machine `TEMP` securing deadline depends on this waiting on other processes only in synchronous file I/O; see `secure_cleanup_folders_in` in `executor/windows/machine_temp.rs`.
pub(crate) fn verify_admin_only_folder_tree(handle: &File, path: &Path, subject: &str) -> anyhow::Result<()> {
    verify_admin_only_folder(handle, path, subject, TrustedWriters::InstallLocation)?;

    // Only administrators can add entries to the verified folder, so the entries checked here can't change after.
    // Securing stops through `CancelSynchronousIo` rather than between entries, so that a stop at the deadline keeps the check's own error and isn't reported as a cancellation.
    verify_folder_contents(path, subject, TrustedWriters::InstallLocation, &|| false)
}

/// Verify the folder at `path`, but not its entries, as [`verify_elevated_cache_folder`] describes, and return the handle it was verified through.
fn verify_elevated_folder_itself(path: &Path, subject: &str, trusted_writers: TrustedWriters) -> anyhow::Result<File> {
    let handle = install_location_pin_options()
        .open(path)
        .with_context(|| format!("failed to open {subject}"))?;
    verify_admin_only_folder(&handle, path, subject, trusted_writers)?;
    retain_ancestor_directories(
        path.parent(),
        TrustedWriters::AdminOrTrustedInstaller,
        DIRECTORY_TAMPER_MASK,
        subject,
    )?;

    Ok(handle)
}

/// Verify that the folder `handle`, opened from `path`, is a local folder that only `trusted_writers` can change, not a reparse point.
fn verify_admin_only_folder(
    handle: &File,
    path: &Path,
    subject: &str,
    trusted_writers: TrustedWriters,
) -> anyhow::Result<()> {
    verify_local_plain_directory(handle, path, subject)?;
    verify_handle_security(handle, subject, trusted_writers, INSTALL_LOCATION_TAMPER_MASK)
        .with_context(|| format!("{subject} is writable by non-administrators"))
}

/// Verify that no entry below `folder` is a reparse point or can be changed by principals other than `trusted_writers`.
///
/// A folder secured after non-administrators wrote into it, or entries given their own DACL, can still hold files they can change even though the folder itself passes.
fn verify_folder_contents(
    folder: &Path,
    subject: &str,
    trusted_writers: TrustedWriters,
    stopped: &dyn Fn() -> bool,
) -> anyhow::Result<()> {
    let mut options = OpenOptions::new();
    options
        .access_mode(FILE_READ_ATTRIBUTES.0 | READ_CONTROL.0)
        .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0 | FILE_SHARE_DELETE.0)
        .custom_flags((FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).0);

    // Only administrators can delete entries here, so an entry removed during the check needs no verification.
    let mut pending = vec![(folder.to_owned(), subject.to_owned())];
    while let Some((directory, directory_subject)) = pending.pop() {
        let entries = match std::fs::read_dir(&directory) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error).with_context(|| format!("failed to list {directory_subject}")),
        };
        for entry in entries {
            if stopped() {
                return Err(anyhow::Error::new(crate::executor::OperationCanceled));
            }
            let path = entry
                .with_context(|| format!("failed to list {directory_subject}"))?
                .path();
            let entry_subject = format!("{subject} entry '{}'", path.display());
            let handle = match options.open(&path) {
                Ok(handle) => handle,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error).with_context(|| format!("failed to open {entry_subject}")),
            };

            if is_reparse_point(&handle).with_context(|| format!("failed to inspect {entry_subject}"))? {
                bail!("{entry_subject} is a reparse point");
            }
            let is_dir = handle
                .metadata()
                .with_context(|| format!("failed to inspect {entry_subject}"))?
                .is_dir();
            let tamper_mask = if is_dir {
                INSTALL_LOCATION_TAMPER_MASK
            } else {
                WRITE_ACCESS_MASK
            };
            verify_handle_security(&handle, &entry_subject, trusted_writers, tamper_mask)
                .with_context(|| format!("{entry_subject} is writable by non-administrators"))?;

            if is_dir {
                pending.push((path, entry_subject));
            }
        }
    }

    Ok(())
}

/// Verify that `handle`, opened from `path`, is a directory on a local disk volume, is not a reparse point, and resolves to `path`, so the folder later used through `path` is the one verified.
fn verify_local_plain_directory(handle: &File, path: &Path, subject: &str) -> anyhow::Result<()> {
    verify_local_volume_file(handle).with_context(|| format!("failed to verify {subject}"))?;
    if is_reparse_point(handle).with_context(|| format!("failed to inspect {subject}"))? {
        bail!("{subject} is a reparse point");
    }
    if !handle
        .metadata()
        .with_context(|| format!("failed to inspect {subject}"))?
        .is_dir()
    {
        bail!("{subject} is not a directory");
    }
    let resolved = final_path_from_handle(handle).with_context(|| format!("failed to resolve {subject}"))?;
    if !windows_paths_equal(&resolved, path) {
        bail!("{subject} resolved to an unexpected location '{}'", resolved.display());
    }

    Ok(())
}

/// Pin an executable the broker launches directly, verifying it when it runs elevated.
///
/// App execution aliases are resolved and validated first, because they cannot be opened
/// for read. The returned guard must stay alive until the process has been created.
pub(crate) fn pin_launch_executable(
    opener: &dyn PathOpener,
    path: &Path,
    requires_elevation: bool,
) -> anyhow::Result<VerifiedExecutable> {
    if let Some(verified) = verify_elevated_executable_security(opener, path, requires_elevation)? {
        return Ok(verified);
    }

    let target = match resolve_app_exec_alias(opener, path) {
        Some(alias) => validate_app_exec_alias(path, alias, false)?,
        None => path.to_owned(),
    };
    pin_executable(
        opener,
        &target,
        &format!("package-manager executable '{}'", target.display()),
    )
}

/// Rights on an elevated install location, directly or through inheritable ACEs, that let a
/// principal add, replace or delete what the installer puts there, or rewrite its security.
const INSTALL_LOCATION_TAMPER_MASK: u32 = PARENT_DIRECTORY_TAMPER_MASK | WRITE_ACCESS_MASK;

/// Handles pinning a verified elevated install location and its ancestors against rename.
#[derive(Debug)]
pub(crate) struct VerifiedInstallLocation {
    _handles: Vec<File>,
}

/// Options that open an install location folder for verification and pin it without delete sharing.
///
/// Share modes only constrain other opens when the handle has data access, so the folder is also
/// opened for listing.
fn install_location_pin_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options
        .access_mode(FILE_LIST_DIRECTORY.0 | FILE_READ_ATTRIBUTES.0 | READ_CONTROL.0)
        .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0)
        .custom_flags((FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).0);
    options
}

/// A directory opened with the caller's rights, and the final paths the system resolved it to.
pub struct ResolvedDirectory {
    /// The final path with its drive letter, after links and junctions.
    pub path: PathBuf,
    /// The same final path on the volume's GUID name, which a logon session cannot redefine for another account.
    pub volume_path: PathBuf,
}

/// Opens the existing directory `path` with the caller's rights and returns its final paths.
///
/// Fails when `path` is not a directory on a local disk volume.
pub fn resolve_directory(path: &Path) -> anyhow::Result<ResolvedDirectory> {
    let handle = OpenOptions::new()
        .access_mode(FILE_LIST_DIRECTORY.0 | FILE_READ_ATTRIBUTES.0)
        .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0 | FILE_SHARE_DELETE.0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
        .open(path)
        .context("failed to open directory")?;
    verify_local_volume_file(&handle)?;
    if !handle.metadata().context("failed to inspect directory")?.is_dir() {
        bail!("not a directory");
    }
    let volume_path = final_path_name(HANDLE(handle.as_raw_handle()), VOLUME_GUID_FINAL_PATH_FLAGS)
        .context("failed to resolve the directory's volume path")?;
    Ok(ResolvedDirectory {
        path: final_path_from_handle(&handle)?,
        volume_path: final_path_from_wide(&volume_path, true),
    })
}

/// A directory that only SYSTEM, Administrators, `NT SERVICE\TrustedInstaller` and Windows process trust labels own or can change, held open with its ancestors so that none of them can be renamed or replaced.
pub struct MachineDirectory {
    path: PathBuf,
    /// The directory and its ancestors, root first.
    handles: Vec<File>,
}

/// Opens `volume_path` from its volume root, one directory at a time without following a link, and verifies the directory and each ancestor.
///
/// `volume_path` must be a `\\?\Volume{GUID}\...` path, as [`resolve_directory`] returns.
/// Only trusted principals may own a directory on the way or have a right to delete, rename or re-permission it or its entries.
/// The directory itself must also give no one else a right to add entries.
pub fn open_machine_directory(volume_path: &Path) -> anyhow::Result<MachineDirectory> {
    let mut components = volume_path.components();
    let mut path = PathBuf::new();
    match (components.next(), components.next()) {
        (Some(std::path::Component::Prefix(prefix)), Some(std::path::Component::RootDir))
            if is_volume_guid_prefix(prefix.kind()) =>
        {
            path.push(prefix.as_os_str());
            path.push(std::path::Component::RootDir);
        }
        _ => bail!("not a volume GUID path"),
    }
    let names = components
        .map(|component| match component {
            std::path::Component::Normal(name) => Ok(name),
            _ => Err(anyhow::anyhow!("volume path is not normalized")),
        })
        .collect::<anyhow::Result<Vec<_>>>()?;

    let mut handles = vec![open_trusted_directory(&path, names.is_empty())?];
    for (index, name) in names.iter().enumerate() {
        path.push(name);
        let name = name.to_str().context("volume path is not valid Unicode")?;
        let parent = handles.last().expect("the volume root is held");
        handles.push(open_trusted_child_directory(
            parent,
            name,
            &path,
            index + 1 == names.len(),
        )?);
    }
    Ok(MachineDirectory { path, handles })
}

impl MachineDirectory {
    /// Returns whether `relative` names a file, or a directory when not `file`, below this directory, reached without following a link through directories that only trusted principals can add entries to, and that only trusted principals can change.
    pub fn contains(&self, relative: &[&str], file: bool) -> bool {
        self.open_below(relative, file, false).is_ok()
    }

    /// Reads the file `relative` below this directory when [`Self::contains`] accepts it, failing when it is larger than `limit` bytes.
    pub fn read(&self, relative: &[&str], limit: u64) -> anyhow::Result<Vec<u8>> {
        use std::io::Read as _;

        let (file, _held) = self.open_below(relative, true, true)?;
        let mut content = Vec::new();
        file.take(limit + 1)
            .read_to_end(&mut content)
            .context("failed to read file")?;
        if limit < u64::try_from(content.len()).unwrap_or(u64::MAX) {
            bail!("file is larger than {limit} bytes");
        }
        Ok(content)
    }

    fn open_below(&self, relative: &[&str], file: bool, read: bool) -> anyhow::Result<(File, Vec<File>)> {
        let Some((last, directories)) = relative.split_last() else {
            bail!("no entry named");
        };
        let mut path = self.path.clone();
        let mut held: Vec<File> = Vec::new();
        for name in directories {
            ensure_entry_name(name)?;
            path.push(name);
            let parent = held
                .last()
                .or_else(|| self.handles.last())
                .expect("the directory is held");
            let directory = open_trusted_child_directory(parent, name, &path, true)?;
            held.push(directory);
        }
        ensure_entry_name(last)?;
        path.push(last);
        let parent = held
            .last()
            .or_else(|| self.handles.last())
            .expect("the directory is held");
        if !file {
            return Ok((open_trusted_child_directory(parent, last, &path, true)?, held));
        }

        let subject = format!("machine file '{}'", path.display());
        let read_access = if read { FILE_READ_DATA.0 } else { 0 };
        let handle = open_child(
            parent,
            last,
            FILE_READ_ATTRIBUTES.0 | READ_CONTROL.0 | read_access,
            FILE_SHARE_READ.0,
            false,
        )
        .with_context(|| format!("failed to open {subject}"))?;
        if is_reparse_point(&handle)? {
            bail!("{subject} is a reparse point");
        }
        ensure_opened_at(&handle, &path, &subject)?;
        if !handle.metadata().context("failed to inspect file")?.is_file() {
            bail!("{subject} is not a file");
        }
        verify_handle_security(
            &handle,
            &subject,
            TrustedWriters::AdminOrTrustedInstaller,
            WRITE_ACCESS_MASK,
        )?;
        Ok((handle, held))
    }
}

/// Returns whether `prefix` is `\\?\Volume{...}`, a name the mount manager gives the volume, unlike a drive letter that a logon session can redefine.
fn is_volume_guid_prefix(prefix: std::path::Prefix<'_>) -> bool {
    let std::path::Prefix::Verbatim(name) = prefix else {
        return false;
    };
    let name = name.to_string_lossy();
    name.len() == "Volume{00000000-0000-0000-0000-000000000000}".len()
        && name.is_char_boundary("Volume{".len())
        && name[.."Volume{".len()].eq_ignore_ascii_case("Volume{")
        && name.ends_with('}')
}

/// Access to a held machine directory: listing access, because a share mode only constrains other opens of a handle with data access; without it the directory could still be renamed or deleted.
const TRUSTED_DIRECTORY_ACCESS: u32 = FILE_LIST_DIRECTORY.0 | FILE_READ_ATTRIBUTES.0 | READ_CONTROL.0;

/// Share mode of a held machine directory, which keeps it from being renamed or deleted.
const TRUSTED_DIRECTORY_SHARE: u32 = FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0;

/// Opens the directory `path` without following a link, and verifies that only trusted principals own it or can change it, or add entries to it when `leaf`.
fn open_trusted_directory(path: &Path, leaf: bool) -> anyhow::Result<File> {
    let subject = format!("machine directory '{}'", path.display());
    let handle = OpenOptions::new()
        .access_mode(TRUSTED_DIRECTORY_ACCESS)
        .share_mode(TRUSTED_DIRECTORY_SHARE)
        .custom_flags((FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).0)
        .open(path)
        .with_context(|| format!("failed to open {subject}"))?;
    verify_trusted_directory(handle, path, &subject, leaf)
}

/// Opens the directory `name` directly below the held directory `parent` without following a link, and verifies it as [`open_trusted_directory`] does; `path` is its volume GUID path.
///
/// The open is relative to `parent`'s handle, so it never resolves an ancestor again: a held ancestor that turned into a link after its check cannot redirect it.
fn open_trusted_child_directory(parent: &File, name: &str, path: &Path, leaf: bool) -> anyhow::Result<File> {
    let subject = format!("machine directory '{}'", path.display());
    let handle = open_child(parent, name, TRUSTED_DIRECTORY_ACCESS, TRUSTED_DIRECTORY_SHARE, true)
        .with_context(|| format!("failed to open {subject}"))?;
    verify_trusted_directory(handle, path, &subject, leaf)
}

/// Opens the entry `name` directly below the directory `parent`, relative to `parent`'s handle, without following a reparse point at `name`.
///
/// `name` is a single component, so no other component is resolved; `directory` requires a directory and otherwise a file.
fn open_child(parent: &File, name: &str, access: u32, share: u32, directory: bool) -> anyhow::Result<File> {
    use std::os::windows::io::FromRawHandle as _;

    use windows::Wdk::Foundation::OBJECT_ATTRIBUTES;
    use windows::Wdk::Storage::FileSystem::{
        FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_FOR_BACKUP_INTENT, FILE_OPEN_REPARSE_POINT,
        FILE_SYNCHRONOUS_IO_NONALERT, NtCreateFile,
    };
    use windows::Win32::Foundation::{OBJ_CASE_INSENSITIVE, UNICODE_STRING};
    use windows::Win32::Storage::FileSystem::{
        FILE_ACCESS_RIGHTS, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_MODE, SYNCHRONIZE,
    };
    use windows::Win32::System::IO::IO_STATUS_BLOCK;

    ensure_entry_name(name)?;
    let mut wide: Vec<u16> = name.encode_utf16().collect();
    let length = u16::try_from(wide.len() * 2).context("entry name is too long")?;
    let object_name = UNICODE_STRING {
        Length: length,
        MaximumLength: length,
        Buffer: PWSTR(wide.as_mut_ptr()),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: u32::try_from(size_of::<OBJECT_ATTRIBUTES>()).expect("the attributes size fits in u32"),
        RootDirectory: HANDLE(parent.as_raw_handle()),
        ObjectName: &object_name,
        Attributes: OBJ_CASE_INSENSITIVE,
        ..Default::default()
    };
    let kind = if directory {
        FILE_DIRECTORY_FILE | FILE_OPEN_FOR_BACKUP_INTENT
    } else {
        FILE_NON_DIRECTORY_FILE
    };
    let mut handle = HANDLE::default();
    let mut status_block = IO_STATUS_BLOCK::default();
    // SAFETY: `parent` is an open directory handle, `object_name` and `wide` outlive the call, and `handle` and `status_block` are live out variables.
    let status = unsafe {
        NtCreateFile(
            &mut handle,
            FILE_ACCESS_RIGHTS(access | SYNCHRONIZE.0),
            &attributes,
            &mut status_block,
            None,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            FILE_SHARE_MODE(share),
            FILE_OPEN,
            kind | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
            None,
            0,
        )
    };
    if status.is_err() {
        bail!("failed to open entry: NTSTATUS {:#010x}", status.0);
    }
    // SAFETY: `NtCreateFile` succeeded, so `handle` is an open handle that nothing else owns.
    Ok(unsafe { File::from_raw_handle(handle.0) })
}

/// Verifies that the directory `handle`, opened at `path`, is no link and that only trusted principals own it or can change it, or add entries to it when `leaf`.
fn verify_trusted_directory(handle: File, path: &Path, subject: &str, leaf: bool) -> anyhow::Result<File> {
    let subject = subject.to_owned();
    if is_reparse_point(&handle)? {
        bail!("{subject} is a reparse point");
    }
    ensure_opened_at(&handle, path, &subject)?;
    if !handle.metadata().context("failed to inspect directory")?.is_dir() {
        bail!("{subject} is not a directory");
    }
    // UNTESTED: A leaf whose attributes an untrusted principal can write is rejected, because an empty directory could be turned into a junction after this check.
    // Every ancestor holds the next directory, which no untrusted principal can delete, so only a leaf can be empty.
    // Tests cannot create directories that administrators own; keep FILE_WRITE_ATTRIBUTES in the leaf mask when changing this function.
    let mask = if leaf {
        PARENT_DIRECTORY_TAMPER_MASK | FILE_WRITE_ATTRIBUTES.0
    } else {
        DIRECTORY_TAMPER_MASK
    };
    verify_handle_security(&handle, &subject, TrustedWriters::AdminOrTrustedInstaller, mask)?;
    Ok(handle)
}

/// Fails unless `handle` is the object the volume GUID path `path` names.
///
/// Only the last component of an open is kept from following a link, so a directory on the way that became a junction after it was checked would lead the open elsewhere; the object reached then has another final path.
// UNTESTED: Tests cannot turn a directory that administrators own into a junction between two opens; keep this check after every open below a held directory.
fn ensure_opened_at(handle: &File, path: &Path, subject: &str) -> anyhow::Result<()> {
    let opened = final_path_name(HANDLE(handle.as_raw_handle()), VOLUME_GUID_FINAL_PATH_FLAGS)
        .with_context(|| format!("failed to resolve {subject}"))?;
    if !windows_paths_equal(&final_path_from_wide(&opened, true), path) {
        bail!("{subject} resolved to another path");
    }
    Ok(())
}

/// Fails unless `name` names an entry of the directory it is joined to, and nothing else.
fn ensure_entry_name(name: &str) -> anyhow::Result<()> {
    if name.is_empty() || name == "." || name == ".." || name.contains(['\\', '/', ':', '\0']) {
        bail!("invalid entry name");
    }
    Ok(())
}
/// Verify that an elevated operation may install into `location`.
///
/// The nearest existing folder, which is `location` itself when it exists, is opened through
/// `opener` so the path resolves as it does for the execution token.
/// That folder must be on a local disk volume, must not be a reparse point, and its owner and
/// DACL, including inheritable ACEs, must not let principals other than SYSTEM, Administrators
/// and TrustedInstaller write it.
/// Its ancestors must not be reparse points or be renamable by other principals.
/// When `location` already exists, its parent must also pass the same owner and DACL check, so an
/// elevated installer that renames, or deletes and recreates, its install root cannot let an
/// untrusted principal put a junction in its place or inherit write access to the new root.
/// This keeps the location safe without relying on the returned guard, which a canceled or timed-out
/// operation can release while installer processes it started are still running.
///
/// The returned guard must be kept alive until the installation completes.
/// It holds the folder without delete sharing, so installers can still create, modify and delete
/// entries inside it, but installers that delete or rename an existing install root (such as
/// rename-and-swap upgrades) fail.
pub(crate) fn verify_elevated_install_location(
    opener: &dyn PathOpener,
    location: &Path,
) -> anyhow::Result<VerifiedInstallLocation> {
    let options = install_location_pin_options();

    let mut folder = location;
    let mut location_exists = true;
    let handle = loop {
        match opener.open(&options, folder) {
            Ok(handle) => break handle,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                location_exists = false;
                folder = folder.parent().with_context(|| {
                    format!(
                        "custom install location '{}' is not on an existing drive",
                        location.display()
                    )
                })?;
            }
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("failed to open install location folder '{}'", folder.display()));
            }
        }
    };

    let subject = format!("install location folder '{}'", folder.display());
    verify_local_plain_directory(&handle, folder, &subject)?;

    verify_handle_security(
        &handle,
        &subject,
        TrustedWriters::InstallLocation,
        INSTALL_LOCATION_TAMPER_MASK,
    )
    .with_context(|| {
        format!(
            "custom install location '{}' is writable by non-administrators; \
             choose a location under Program Files or a folder restricted to administrators",
            location.display()
        )
    })?;

    // A folder created by the installer below the verified folder is protected by the verified
    // folder's own DACL. An existing install root may be renamed, or deleted and recreated, by the
    // installer, so its parent gets the same check: no untrusted create rights, and no write access
    // passed on through inheritable ACEs.
    let (parent_writers, parent_mask) = if location_exists {
        (TrustedWriters::InstallLocation, INSTALL_LOCATION_TAMPER_MASK)
    } else {
        (TrustedWriters::AdminOrTrustedInstaller, DIRECTORY_TAMPER_MASK)
    };
    let mut handles = retain_ancestor_directories(folder.parent(), parent_writers, parent_mask, &subject)
        .with_context(|| {
            if location_exists {
                format!(
                    "custom install location '{}' is in a folder where non-administrators can create entries or \
                     inherit write access; choose a location under Program Files or a folder restricted to \
                     administrators",
                    location.display()
                )
            } else {
                format!(
                    "custom install location '{}' is in a folder that non-administrators can redirect",
                    location.display()
                )
            }
        })?;
    handles.push(handle);

    Ok(VerifiedInstallLocation { _handles: handles })
}

/// Pin the target of the Microsoft Store app execution alias at `path`, verifying it when it
/// runs elevated.
///
/// Returns `None` when `path` is not an alias. The alias is read once, and only the target
/// that `validate_app_exec_alias` bound to the identity expected for the alias name is
/// pinned, so replacing the alias afterwards cannot redirect the launch. The returned guard
/// must stay alive until the process has been created.
pub(crate) fn pin_app_exec_alias_target(
    opener: &dyn PathOpener,
    path: &Path,
    requires_elevation: bool,
) -> anyhow::Result<Option<VerifiedExecutable>> {
    let Some(alias) = resolve_app_exec_alias(opener, path) else {
        return Ok(None);
    };
    let target = validate_app_exec_alias(path, alias, requires_elevation)?;
    if let Some(verified) = verify_elevated_executable_security(opener, &target, requires_elevation)? {
        return Ok(Some(verified));
    }
    pin_executable(
        opener,
        &target,
        &format!("package-manager executable '{}'", target.display()),
    )
    .map(Some)
}

/// Kind of Microsoft Store app execution alias found at a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AppExecAliasKind {
    /// Alias of an installed app.
    App,
    /// Alias that opens the Microsoft Store to install the app, such as `python.exe` without Python.
    StoreInstallerRedirect,
}

/// Executable that App Installer runs for the `python.exe` aliases of a system without Python.
const STORE_PYTHON_REDIRECTOR: &str = "AppInstallerPythonRedirector.exe";

/// Classify `path` as a Microsoft Store app execution alias, reading it through `opener`.
///
/// Returns `None` when `path` is not an alias.
pub(crate) fn app_exec_alias_kind(opener: &dyn PathOpener, path: &Path) -> Option<AppExecAliasKind> {
    let alias = resolve_app_exec_alias(opener, path)?;
    let is_store_redirect = alias.package_family.eq_ignore_ascii_case(WINGET_PACKAGE_FAMILY)
        && alias
            .target
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.eq_ignore_ascii_case(STORE_PYTHON_REDIRECTOR));

    Some(if is_store_redirect {
        AppExecAliasKind::StoreInstallerRedirect
    } else {
        AppExecAliasKind::App
    })
}

/// Create an app execution alias at `path`, for tests.
#[cfg(test)]
pub(crate) fn create_app_exec_alias_for_tests(path: &Path, package_family: &str, target: &Path) {
    use windows::Win32::System::IO::DeviceIoControl;
    use windows::Win32::System::Ioctl::FSCTL_SET_REPARSE_POINT;

    let mut strings: Vec<u16> = Vec::new();
    for value in [
        OsStr::new(package_family),
        OsStr::new(&format!("{package_family}!App")),
        target.as_os_str(),
        OsStr::new("0"),
    ] {
        strings.extend(value.encode_wide());
        strings.push(0);
    }
    let mut data = 3u32.to_le_bytes().to_vec();
    for unit in strings {
        data.extend(unit.to_le_bytes());
    }
    let mut buffer = IO_REPARSE_TAG_APPEXECLINK.to_le_bytes().to_vec();
    buffer.extend(u16::try_from(data.len()).expect("alias data fits in u16").to_le_bytes());
    buffer.extend(0u16.to_le_bytes());
    buffer.extend(data);

    std::fs::write(path, b"").expect("create alias file");
    let file = OpenOptions::new()
        .write(true)
        .custom_flags((FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS).0)
        .open(path)
        .expect("open alias file");
    // SAFETY: `file` is an open handle and `buffer` is a valid reparse data buffer for the call.
    unsafe {
        DeviceIoControl(
            HANDLE(file.as_raw_handle()),
            FSCTL_SET_REPARSE_POINT,
            Some(buffer.as_ptr().cast()),
            u32::try_from(buffer.len()).expect("reparse buffer size fits in u32"),
            None,
            0,
            None,
            None,
        )
    }
    .expect("set app execution alias reparse point");
}

/// A parsed Microsoft Store app execution alias.
#[derive(Debug, PartialEq, Eq)]
struct AppExecAlias {
    /// Package family name of the app the alias belongs to (e.g.
    /// `Microsoft.DesktopAppInstaller_8wekyb3d8bbwe`).
    package_family: String,
    /// Absolute path of the executable the alias points to.
    target: PathBuf,
}

/// Resolve a Microsoft Store app execution alias to the executable it points to.
///
/// Returns `None` when `path` is not an `IO_REPARSE_TAG_APPEXECLINK` reparse point
/// (including when it cannot be opened at all; the caller's regular open then reports
/// the actual error).
fn resolve_app_exec_alias(opener: &dyn PathOpener, path: &Path) -> Option<AppExecAlias> {
    use windows::Win32::System::IO::DeviceIoControl;
    use windows::Win32::System::Ioctl::FSCTL_GET_REPARSE_POINT;

    let mut options = OpenOptions::new();
    options
        .access_mode(FILE_READ_ATTRIBUTES.0 | READ_CONTROL.0)
        .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0 | FILE_SHARE_DELETE.0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0 | FILE_FLAG_BACKUP_SEMANTICS.0);
    let link = opener.open(&options, path).ok()?;

    let mut buffer = vec![0u8; MAXIMUM_REPARSE_DATA_BUFFER_SIZE];
    let mut returned = 0u32;

    // SAFETY: `link` is an open file handle, and `buffer` and `returned` are live for
    // the duration of the call.
    unsafe {
        DeviceIoControl(
            HANDLE(link.as_raw_handle()),
            FSCTL_GET_REPARSE_POINT,
            None,
            0,
            Some(buffer.as_mut_ptr().cast()),
            u32::try_from(buffer.len()).expect("reparse buffer size fits in u32"),
            Some(&mut returned),
            None,
        )
    }
    // A failure means `path` is not a reparse point (or its data is unreadable): not an alias.
    .ok()?;

    buffer.truncate(usize::try_from(returned).expect("u32 fits in usize on Windows"));
    parse_app_exec_alias(&buffer)
}

/// Validate an app execution alias against the identity expected for the aliased
/// executable and return its target path.
///
/// The alias reparse point lives in a user-writable directory
/// (`%LOCALAPPDATA%\Microsoft\WindowsApps`), so its content is untrusted: without this
/// binding, a crafted alias could redirect e.g. `winget.exe` to any other
/// TrustedInstaller-owned binary, which would then pass the ACL checks and run elevated.
///
/// Rules (fail-closed):
/// - Only `winget.exe` and `pwsh.exe` aliases are supported (the Store-app executables the
///   broker launches).
/// - The alias package family must be the one expected for the alias name
///   ([`WINGET_PACKAGE_FAMILY`] or [`POWERSHELL7_PACKAGE_FAMILY`]), whose publisher-hash
///   suffix is bound to Microsoft's signing certificate.
/// - The target file name must match the alias file name.
/// - The target must live inside a package directory of that same family (a
///   `<name>_<version>_<arch>__<publisher-hash>` full-name component).
fn validate_app_exec_alias(alias_path: &Path, alias: AppExecAlias, elevated: bool) -> anyhow::Result<PathBuf> {
    let alias_name = alias_path
        .file_name()
        .and_then(|name| name.to_str())
        .with_context(|| format!("app execution alias '{}' has no file name", alias_path.display()))?;

    let Some(expected_family) = trusted_alias_package_family(alias_name) else {
        if elevated {
            bail!(
                "Microsoft Store app execution alias '{}' is not supported for elevated execution",
                alias_path.display()
            );
        }
        bail!(
            "Microsoft Store app execution alias '{}' cannot be launched directly by the broker",
            alias_path.display()
        );
    };

    if !alias.package_family.eq_ignore_ascii_case(expected_family) {
        bail!(
            "app execution alias '{}' belongs to package family '{}'; expected '{expected_family}'",
            alias_path.display(),
            alias.package_family,
        );
    }

    let target_name_matches = alias
        .target
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case(alias_name));
    if !target_name_matches {
        bail!(
            "app execution alias '{}' points to '{}', which is not a '{alias_name}' executable",
            alias_path.display(),
            alias.target.display(),
        );
    }

    if !path_contains_package_full_name(&alias.target, expected_family) {
        bail!(
            "app execution alias '{}' points to '{}', which is outside the '{expected_family}' package directory",
            alias_path.display(),
            alias.target.display(),
        );
    }

    Ok(alias.target)
}

/// Whether `path` contains a directory component that is a package full name
/// (`<name>_<version>_<arch>__<publisher-hash>`) of the given package family
/// (`<name>_<publisher-hash>`).
fn path_contains_package_full_name(path: &Path, package_family: &str) -> bool {
    let Some((family_name, publisher_hash)) = package_family.rsplit_once('_') else {
        return false;
    };
    let prefix = format!("{family_name}_");
    let suffix = format!("__{publisher_hash}");

    path.components().any(|component| {
        component.as_os_str().to_str().is_some_and(|component| {
            component.len() >= prefix.len() + suffix.len()
                && component[..prefix.len()].eq_ignore_ascii_case(&prefix)
                && component[component.len() - suffix.len()..].eq_ignore_ascii_case(&suffix)
        })
    })
}

/// Parse the package family name and target executable path out of an
/// `IO_REPARSE_TAG_APPEXECLINK` reparse buffer.
///
/// Layout: a `REPARSE_DATA_BUFFER` header (tag, data length, reserved), then the
/// AppExecLink payload: a version field followed by NUL-separated UTF-16 strings —
/// package family name, application user model id, target executable path, and
/// application type.
fn parse_app_exec_alias(buffer: &[u8]) -> Option<AppExecAlias> {
    // Header: ReparseTag (4 bytes), ReparseDataLength (2 bytes), Reserved (2 bytes).
    let header = buffer.get(..8)?;
    let tag = u32::from_le_bytes(header[..4].try_into().ok()?);
    if tag != IO_REPARSE_TAG_APPEXECLINK {
        return None;
    }
    let data_length = usize::from(u16::from_le_bytes(header[4..6].try_into().ok()?));
    let data = buffer.get(8..8 + data_length)?;

    // AppExecLink payload: Version (4 bytes), then NUL-separated UTF-16 strings.
    let strings = data.get(4..)?;
    let wide: Vec<u16> = strings
        .as_chunks::<2>()
        .0
        .iter()
        .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
        .collect();
    let mut strings = wide.split(|&c| c == 0);
    let package_family = strings.next()?;
    let target = strings.nth(1)?;
    if package_family.is_empty() || target.is_empty() {
        return None;
    }

    let package_family = String::from_utf16(package_family).ok()?;
    let target = PathBuf::from(OsString::from_wide(target));
    target.is_absolute().then_some(AppExecAlias { package_family, target })
}

/// Verify that every ancestor directory of `path` denies untrusted principals the rights
/// needed to tamper with the executable's resolution or loading.
///
/// The directory hosting the executable is checked against
/// [`PARENT_DIRECTORY_TAMPER_MASK`], which additionally rejects create rights: a principal
/// able to add entries beside the binary can plant a DLL or another application-loaded
/// resource that the elevated process side-loads at start. Higher ancestors are checked
/// against [`DIRECTORY_TAMPER_MASK`]: without it, a principal with delete/rename rights
/// could replace a whole directory subtree so the verified name resolves to a different
/// file when the image is finally loaded. Create rights higher up are harmless (and are
/// granted to unprivileged users on stock drive roots), since they cannot redirect an
/// existing path component.
/// Each ancestor must not itself be a reparse point and must resolve to its own path.
/// The returned handles pin the verified chain and must be kept alive by the caller.
fn retain_executable_ancestor_directories(path: &Path, subject: &str) -> anyhow::Result<Vec<File>> {
    retain_ancestor_directories(
        path.parent(),
        TrustedWriters::AdminOrTrustedInstaller,
        PARENT_DIRECTORY_TAMPER_MASK,
        subject,
    )
}

/// Verify and pin `first` and each of its ancestors, checking `first` against `first_mask`
/// and higher ancestors against [`DIRECTORY_TAMPER_MASK`].
///
/// See [`retain_executable_ancestor_directories`] for the rationale.
fn retain_ancestor_directories(
    first: Option<&Path>,
    first_writers: TrustedWriters,
    first_mask: u32,
    subject: &str,
) -> anyhow::Result<Vec<File>> {
    let mut handles = Vec::new();
    let mut current = first;
    let mut trusted_writers = first_writers;
    let mut tamper_mask = first_mask;

    while let Some(dir) = current {
        let dir_subject = format!("{subject} ancestor directory '{}'", dir.display());
        // Windows checks share access only for opens that ask for data, execute (traverse) or delete access, so without `FILE_TRAVERSE` the missing delete sharing would neither fail on an existing delete handle nor block a later one.
        let handle = OpenOptions::new()
            .access_mode((FILE_READ_ATTRIBUTES | FILE_TRAVERSE | READ_CONTROL).0)
            .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0)
            .custom_flags((FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).0)
            .open(dir)
            .with_context(|| format!("failed to open {dir_subject}"))?;

        if is_reparse_point(&handle).with_context(|| format!("failed to inspect {dir_subject}"))? {
            bail!("{dir_subject} is a reparse point");
        }

        let resolved = final_path_from_handle(&handle).with_context(|| format!("failed to resolve {dir_subject}"))?;
        if !windows_paths_equal(&resolved, dir) {
            bail!(
                "{dir_subject} resolved to an unexpected location '{}'; refusing to trust a retargeted ancestor",
                resolved.display()
            );
        }

        verify_handle_security(&handle, &dir_subject, trusted_writers, tamper_mask)?;

        handles.push(handle);
        trusted_writers = TrustedWriters::AdminOrTrustedInstaller;
        tamper_mask = DIRECTORY_TAMPER_MASK;
        current = dir.parent();
    }

    Ok(handles)
}

fn verify_directory_chain(
    mut current: Option<&Path>,
    subject: &str,
    first_writers: TrustedWriters,
    ancestor_writers: TrustedWriters,
) -> anyhow::Result<()> {
    let mut tamper_mask = PARENT_DIRECTORY_TAMPER_MASK;
    let mut trusted_writers = first_writers;

    while let Some(dir) = current {
        let dir_subject = format!("{subject} ancestor directory '{}'", dir.display());

        let handle = OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES.0 | READ_CONTROL.0)
            .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0 | FILE_SHARE_DELETE.0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0)
            .open(dir)
            .with_context(|| format!("failed to open {dir_subject}"))?;

        let is_reparse = is_reparse_point(&handle).with_context(|| format!("failed to inspect {dir_subject}"))?;
        let reparse_mask = if is_reparse { REPARSE_POINT_TAMPER_MASK } else { 0 };
        verify_handle_security(&handle, &dir_subject, trusted_writers, tamper_mask | reparse_mask)?;

        tamper_mask = DIRECTORY_TAMPER_MASK;
        trusted_writers = ancestor_writers;
        current = dir.parent();
    }

    Ok(())
}

pub(crate) fn is_reparse_point(file: &File) -> anyhow::Result<bool> {
    let mut info = FILE_ATTRIBUTE_TAG_INFO::default();
    let size = u32::try_from(size_of::<FILE_ATTRIBUTE_TAG_INFO>()).expect("attribute info size fits u32");
    // SAFETY: The file handle and correctly sized output buffer are valid for the call.
    unsafe {
        GetFileInformationByHandleEx(
            HANDLE(file.as_raw_handle()),
            FileAttributeTagInfo,
            (&raw mut info).cast(),
            size,
        )
    }?;
    Ok(info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0)
}

/// Resolve the normalized final path of an open file from its handle.
pub(crate) fn final_path_from_handle(file: &File) -> anyhow::Result<PathBuf> {
    let handle = HANDLE(file.as_raw_handle());
    match final_path_name(handle, FILE_NAME_NORMALIZED) {
        Ok(path) => Ok(final_path_from_wide(&path, false)),
        Err(error) if should_retry_final_path_with_volume_guid(&error) => {
            let path = final_path_name(handle, VOLUME_GUID_FINAL_PATH_FLAGS)
                .context("GetFinalPathNameByHandleW failed for volume GUID path")?;
            Ok(final_path_from_wide(&path, true))
        }
        Err(error) => Err(error).context("GetFinalPathNameByHandleW failed"),
    }
}

fn should_retry_final_path_with_volume_guid(error: &windows::core::Error) -> bool {
    error.code() == ERROR_PATH_NOT_FOUND.to_hresult()
}

fn final_path_name(handle: HANDLE, flags: GETFINALPATHNAMEBYHANDLE_FLAGS) -> windows::core::Result<Vec<u16>> {
    let mut buffer = vec![0u16; 512];

    loop {
        // SAFETY: `handle` is a valid open file handle and `buffer` is a live mutable slice.
        let len = unsafe { GetFinalPathNameByHandleW(handle, &mut buffer, flags) };

        if len == 0 {
            return Err(windows::core::Error::from_win32());
        }

        let len = usize::try_from(len).expect("u32 fits in usize on Windows");

        // A return value smaller than the buffer is the number of characters written;
        // otherwise it is the required buffer size (including the null terminator).
        if len < buffer.len() {
            buffer.truncate(len);
            return Ok(buffer);
        }

        buffer.resize(len, 0);
    }
}

fn final_path_from_wide(wide: &[u16], preserve_verbatim_prefix: bool) -> PathBuf {
    if preserve_verbatim_prefix {
        PathBuf::from(OsString::from_wide(wide))
    } else {
        dos_path_from_wide(wide)
    }
}

/// Convert a possibly `\\?\`-prefixed wide path to its plain Win32 form.
///
/// The resolved path is embedded into generated batch scripts and passed to
/// `CreateProcessAsUserW`, and `cmd.exe` does not understand extended-length paths.
fn dos_path_from_wide(wide: &[u16]) -> PathBuf {
    let verbatim: Vec<u16> = r"\\?\".encode_utf16().collect();
    let verbatim_unc: Vec<u16> = r"\\?\UNC\".encode_utf16().collect();

    if wide.starts_with(&verbatim_unc) {
        // `\\?\UNC\server\share\...` → `\\server\share\...`.
        let mut path: Vec<u16> = r"\\".encode_utf16().collect();
        path.extend_from_slice(&wide[verbatim_unc.len()..]);
        PathBuf::from(OsString::from_wide(&path))
    } else if wide.starts_with(&verbatim) {
        // `\\?\C:\...` → `C:\...`.
        PathBuf::from(OsString::from_wide(&wide[verbatim.len()..]))
    } else {
        PathBuf::from(OsString::from_wide(wide))
    }
}

/// Access rights that allow changing a registry key's values or its security descriptor, or deleting it.
///
/// Rights that only add subkeys, such as the `KEY_CREATE_LINK` Windows Installer grants Everyone on its uninstall keys, cannot change the key's own values.
const REGISTRY_KEY_WRITE_MASK: u32 =
    KEY_SET_VALUE.0 | DELETE.0 | WRITE_DAC.0 | WRITE_OWNER.0 | GENERIC_WRITE.0 | GENERIC_ALL.0;

/// Proof that Windows does not add `TERMINAL SERVER USER` to the tokens of users who log on from now.
///
/// Windows grants that group write access to every key under `HKLM\SOFTWARE`, and adds it to the tokens of Remote Desktop users who log on in legacy application compatibility mode, which the `TSUserEnabled` value turns on.
/// This proof does not cover a session that logged on while the mode was on, which keeps the group until it logs off, nor what such a session wrote.
pub struct MachineRegistryTrust(());

impl MachineRegistryTrust {
    /// Fails when legacy application compatibility mode is on or its setting cannot be read.
    // UNTESTED: A nonzero `TSUserEnabled` fails, because `TERMINAL SERVER USER` then lets Remote Desktop users write every machine software key and forge a machine-wide uninstall entry.
    // Tests cannot turn the mode on; check the value name and the nonzero case when changing this function.
    pub fn establish() -> anyhow::Result<Self> {
        let mut value = 0u32;
        let mut size = u32::try_from(size_of::<u32>()).expect("a DWORD size fits in u32");

        // SAFETY: The key and value names are null-terminated literals, and `value` and `size` are live out
        // variables of the size `RRF_RT_REG_DWORD` writes.
        let status = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                w!(r"SYSTEM\CurrentControlSet\Control\Terminal Server"),
                w!("TSUserEnabled"),
                RRF_RT_REG_DWORD,
                None,
                Some(std::ptr::from_mut(&mut value).cast()),
                Some(&mut size),
            )
        };

        match status {
            ERROR_FILE_NOT_FOUND => Ok(Self(())),
            ERROR_SUCCESS if value == 0 => Ok(Self(())),
            ERROR_SUCCESS => {
                bail!("legacy application compatibility mode lets Remote Desktop users write machine software keys")
            }
            other => bail!(
                "failed to read the Remote Desktop application compatibility mode: error {}",
                other.0
            ),
        }
    }

    /// Verifies that only SYSTEM, the built-in Administrators group, `NT SERVICE\TrustedInstaller` and the inactive `TERMINAL SERVER USER` group own `key` and can change its values or security descriptor or delete it.
    ///
    /// # Safety
    ///
    /// `key` must be an open registry key handle with `READ_CONTROL` access.
    pub unsafe fn verify_key(&self, key: HKEY, subject: &str) -> anyhow::Result<()> {
        let mut owner = PSID::default();
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut descriptor = OwnedSecurityDescriptor(PSECURITY_DESCRIPTOR::default());

        // SAFETY: Per function contract, `key` is an open registry key handle; all out pointers point to live stack
        // variables, and the requested security information matches the provided out parameters.
        let ret = unsafe {
            GetSecurityInfo(
                HANDLE(key.0),
                SE_REGISTRY_KEY,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                Some(&mut owner),
                None,
                Some(&mut dacl),
                None,
                Some(&mut descriptor.0),
            )
        };

        if ret != ERROR_SUCCESS {
            bail!("failed to read {subject} security information: error {}", ret.0);
        }

        // SAFETY: On success, `owner` and `dacl` point into `descriptor` (or are null), which outlives this call.
        unsafe {
            verify_owner_and_dacl(
                subject,
                owner,
                dacl,
                TrustedWriters::MachineRegistry,
                REGISTRY_KEY_WRITE_MASK,
            )
        }
    }
}

/// Verify that `file` may only be written (per `tamper_mask`) by `trusted_writers` principals.
///
/// The check is performed on the already-opened handle so the verified security
/// descriptor belongs to the very same object that is subsequently used.
fn verify_handle_security(
    file: &File,
    subject: &str,
    trusted_writers: TrustedWriters,
    tamper_mask: u32,
) -> anyhow::Result<()> {
    let handle = HANDLE(file.as_raw_handle());

    let mut owner = PSID::default();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut descriptor = OwnedSecurityDescriptor(PSECURITY_DESCRIPTOR::default());

    // SAFETY: `handle` is a valid open file handle, all out pointers point to live stack
    // variables, and the requested security information matches the provided out parameters.
    let ret = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            Some(&mut dacl),
            None,
            Some(&mut descriptor.0),
        )
    };

    if ret != ERROR_SUCCESS {
        bail!("failed to read {subject} security information: error {}", ret.0);
    }

    // SAFETY: On success, `owner` and `dacl` point into `descriptor` (or are null), which
    // outlives this call.
    unsafe { verify_owner_and_dacl(subject, owner, dacl, trusted_writers, tamper_mask) }
}

/// Verify that `owner` is trusted and that `dacl` grants `tamper_mask` rights to
/// `trusted_writers` SIDs only.
///
/// # Safety
///
/// - `owner` must be null or point to a valid SID.
/// - `dacl` must be null or point to a valid, initialized ACL.
unsafe fn verify_owner_and_dacl(
    subject: &str,
    owner: PSID,
    dacl: *const ACL,
    trusted_writers: TrustedWriters,
    tamper_mask: u32,
) -> anyhow::Result<()> {
    if owner.0.is_null() {
        bail!("{subject} has no owner information");
    }

    // SAFETY: Per function contract, `owner` points to a valid SID.
    if !unsafe { is_trusted_sid(owner, trusted_writers) } {
        // SAFETY: Per function contract, `owner` points to a valid SID.
        let owner_string = unsafe { sid_to_string(owner) };
        bail!("{subject} owner {owner_string} is not a trusted principal");
    }

    if dacl.is_null() {
        bail!("{subject} has a NULL DACL granting full control to everyone");
    }

    // SAFETY: Per function contract, `dacl` is a valid, non-null pointer to an initialized ACL.
    let ace_count = u32::from(unsafe { (*dacl).AceCount });

    for idx in 0..ace_count {
        let mut ace_ptr: *mut core::ffi::c_void = std::ptr::null_mut();

        // SAFETY: `dacl` is a valid ACL pointer and `idx` is within `AceCount`.
        unsafe { GetAce(dacl, idx, &mut ace_ptr) }.with_context(|| format!("failed to read {subject} DACL entry"))?;

        // SAFETY: GetAce succeeded, so `ace_ptr` points to an ACE starting with an ACE_HEADER.
        let header = unsafe { &*ace_ptr.cast::<ACE_HEADER>() };

        // Inherit-only ACEs do not apply to the object itself, only to its children
        // (e.g. the `CREATOR OWNER` full-control template ACE on `Program Files`).
        // An install location also passes them on to what the installer creates there.
        let inherit_only = u32::from(header.AceFlags) & INHERIT_ONLY_ACE.0 != 0;
        if inherit_only && trusted_writers != TrustedWriters::InstallLocation {
            continue;
        }

        match header.AceType {
            // Deny and audit ACEs never grant access.
            ACCESS_DENIED_ACE_TYPE
            | ACCESS_DENIED_CALLBACK_ACE_TYPE
            | SYSTEM_AUDIT_ACE_TYPE
            | SYSTEM_ALARM_ACE_TYPE => {}
            // A callback (conditional) allow ACE shares the ACCESS_ALLOWED_ACE prefix layout
            // (header, mask, inline SID); its condition can only narrow the grant, so treating
            // it as an unconditional allow ACE is the fail-closed interpretation. Store-app
            // binaries under `Program Files\WindowsApps` carry such ACEs for trust-label SIDs.
            ACCESS_ALLOWED_ACE_TYPE | ACCESS_ALLOWED_CALLBACK_ACE_TYPE => {
                // SAFETY: Both matched ACE types start with the ACCESS_ALLOWED_ACE layout.
                let ace = unsafe { &*ace_ptr.cast::<ACCESS_ALLOWED_ACE>() };

                if ace.Mask & tamper_mask == 0 {
                    continue;
                }

                let trustee = PSID(std::ptr::from_ref(&ace.SidStart).cast_mut().cast());

                // On objects created by the administrator token, `CREATOR OWNER` grants that owner.
                // SAFETY: `SidStart` is the first DWORD of the trustee SID stored inline in the ACE.
                if inherit_only && unsafe { IsWellKnownSid(trustee, WinCreatorOwnerSid) }.as_bool() {
                    continue;
                }

                // `OWNER RIGHTS` on this object alone grants its owner, verified trusted above.
                // An entry passed on to other objects would grant their owners, which this check doesn't see.
                let passed_on = u32::from(header.AceFlags)
                    & (OBJECT_INHERIT_ACE.0 | CONTAINER_INHERIT_ACE.0 | INHERIT_ONLY_ACE.0)
                    != 0;
                // SAFETY: `SidStart` is the first DWORD of the trustee SID stored inline in the ACE.
                if !passed_on && unsafe { IsWellKnownSid(trustee, WinCreatorOwnerRightsSid) }.as_bool() {
                    continue;
                }

                // SAFETY: `SidStart` is the first DWORD of the trustee SID stored inline in the ACE.
                if !unsafe { is_trusted_sid(trustee, trusted_writers) } {
                    // SAFETY: `trustee` points to a valid SID inside the ACE.
                    let trustee_string = unsafe { sid_to_string(trustee) };
                    bail!(
                        "{subject} DACL grants write access to {trustee_string}; only trusted principals may be able to write it"
                    );
                }
            }
            // Fail closed on object and other exotic allow ACE types.
            other => bail!("{subject} DACL contains unsupported ACE type {other}"),
        }
    }

    Ok(())
}

/// Returns `true` when the SID is one of the `trusted_writers` principals.
///
/// # Safety
///
/// `sid` must point to a valid SID.
unsafe fn is_trusted_sid(sid: PSID, trusted_writers: TrustedWriters) -> bool {
    // SAFETY: Per function contract, `sid` points to a valid SID.
    if unsafe { IsWellKnownSid(sid, WinLocalSystemSid) }.as_bool() {
        return true;
    }

    // SAFETY: Per function contract, `sid` points to a valid SID.
    if unsafe { IsWellKnownSid(sid, WinBuiltinAdministratorsSid) }.as_bool() {
        return true;
    }

    if matches!(trusted_writers, TrustedWriters::ManagedPolicy) {
        return false;
    }

    // SAFETY: Per function contract, `sid` points to a valid SID.
    let sid_string = unsafe { sid_to_string(sid) };

    if sid_string.eq_ignore_ascii_case(TRUSTED_INSTALLER_SID) {
        return true;
    }

    if trusted_writers == TrustedWriters::MachineRegistry {
        return sid_string == TERMINAL_SERVER_USER_SID;
    }

    // Windows-protected executables (e.g. Store apps under `Program Files\WindowsApps`)
    // grant write access to TrustedInstaller and to process trust-label SIDs, which the
    // kernel only assigns to Windows-signed protected processes.
    trusted_writers == TrustedWriters::AdminOrTrustedInstaller && sid_string.starts_with(PROCESS_TRUST_SID_PREFIX)
}

/// Best-effort conversion of a SID to its string form for diagnostics.
///
/// # Safety
///
/// `sid` must point to a valid SID.
unsafe fn sid_to_string(sid: PSID) -> String {
    let mut string_sid = PWSTR::null();

    // SAFETY: Per function contract, `sid` points to a valid SID; `string_sid` is a live out variable.
    match unsafe { ConvertSidToStringSidW(sid, &mut string_sid) } {
        Ok(()) => {
            // SAFETY: On success, `string_sid` points to a valid null-terminated UTF-16 string.
            let value = unsafe { string_sid.to_string() }.unwrap_or_else(|_| "<invalid SID>".to_owned());
            // SAFETY: The string was allocated by ConvertSidToStringSidW and must be freed with LocalFree.
            unsafe { LocalFree(Some(HLOCAL(string_sid.as_ptr().cast()))) };
            value
        }
        Err(_) => "<unknown SID>".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use win_api_wrappers::identity::sid::Sid;
    use win_api_wrappers::security::acl::{
        Acl, ExplicitAccess, InheritableAcl, InheritableAclKind, Trustee, set_named_security_info,
    };
    use win_api_wrappers::str::U16CString;
    use windows::Win32::Foundation::ERROR_SHARING_VIOLATION;
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, GRANT_ACCESS, SDDL_REVISION_1,
    };
    use windows::Win32::Security::{
        GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, NO_INHERITANCE, WinLocalServiceSid, WinWorldSid,
    };

    use super::*;

    #[test]
    fn final_path_retries_only_when_dos_volume_resolution_is_unavailable() {
        let path_not_found = windows::core::Error::from_hresult(ERROR_PATH_NOT_FOUND.to_hresult());
        let access_denied =
            windows::core::Error::from_hresult(windows::Win32::Foundation::ERROR_ACCESS_DENIED.to_hresult());

        assert!(should_retry_final_path_with_volume_guid(&path_not_found));
        assert!(!should_retry_final_path_with_volume_guid(&access_denied));
        assert_eq!(VOLUME_GUID_FINAL_PATH_FLAGS.0, 1);
    }

    #[test]
    fn volume_guid_final_path_preserves_verbatim_prefix_and_root() {
        let raw = r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\Program Files\Client\client.exe";
        let wide: Vec<u16> = raw.encode_utf16().collect();
        let path = final_path_from_wide(&wide, true);
        let root = Path::new(r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\");

        assert_eq!(path, Path::new(raw));
        assert!(path.starts_with(root));
        assert_eq!(path.ancestors().last(), Some(root));
    }

    #[test]
    fn pinning_rejects_objects_outside_local_disk_volumes() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build runtime");
        let pipe_name = format!(r"\\.\pipe\now-package-broker-pin-test-{}", std::process::id());
        let _server = runtime.block_on(async {
            tokio::net::windows::named_pipe::ServerOptions::new()
                .first_pipe_instance(true)
                .create(&pipe_name)
                .expect("create pipe")
        });

        let error = pin_executable(&ServiceOpener, Path::new(&pipe_name), "test object")
            .expect_err("objects outside local disk volumes must fail closed");
        assert!(
            format!("{error:#}").contains("failed to pin test object"),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn local_volume_device_paths_are_classified() {
        assert!(is_local_volume_device_path(Path::new(
            r"\Device\HarddiskVolume3\tools\a.exe"
        )));
        assert!(is_local_volume_device_path(Path::new(
            r"\Device\Volume{01234567-89ab-cdef-0123-456789abcdef}\a.exe"
        )));
        for path in [
            r"\Device\Mup\server\share\a.exe",
            r"\Device\LanmanRedirector\server\share\a.exe",
            r"\Device\WebDavRedirector\server\share\a.exe",
            r"\Device\NamedPipe\pipe",
            r"\Device\CdRom0\a.exe",
        ] {
            assert!(!is_local_volume_device_path(Path::new(path)), "{path}");
        }
    }

    #[test]
    fn pinning_returns_the_local_final_path() {
        let executable = std::env::current_exe().expect("current executable");
        let pinned = pin_executable(&ServiceOpener, &executable, "test executable").expect("pin current executable");
        assert!(pinned.path().to_str().is_some_and(is_plain_local_drive_path));
        assert!(windows_paths_equal(
            pinned.path(),
            &final_path_from_handle(&File::open(&executable).expect("open current executable"))
                .expect("resolve current executable path")
        ));
    }

    #[test]
    fn final_path_resolves_current_executable_on_mounted_volume() {
        let executable = std::env::current_exe().expect("current executable");
        let file = File::open(&executable).expect("open current executable");
        let resolved = final_path_from_handle(&file).expect("resolve current executable path");

        assert!(windows_paths_equal(&resolved, &executable));
    }

    #[test]
    fn ace_digest_includes_callback_application_data() {
        let left_entry: &[u8] = &[1, 2, 3, 4];
        let right_entry: &[u8] = &[1, 2, 3, 5];
        let left = canonical_security_digest(Some(&[1, 2]), Some(&[left_entry]));
        let right = canonical_security_digest(Some(&[1, 2]), Some(&[right_entry]));

        assert_ne!(left, right);
    }

    #[test]
    fn security_digest_uses_fixed_width_golden_encoding() {
        let owner: &[u8] = &[1, 1, 0, 0, 0, 0, 0, 5];
        let first: &[u8] = &[0, 0, 8, 0, 1, 0, 0, 0];
        let second: &[u8] = &[9, 0, 12, 0, 2, 0, 0, 0, 7, 8, 9, 10];
        let digest = canonical_security_digest(Some(owner), Some(&[first, second]));

        assert_eq!(
            hex::encode(digest),
            "af334410d4d80b647c235e0f3e550c9cc0598127282068cf78ca142b00f09154"
        );

        let native_32 = [u32::try_from(first.len()).unwrap().to_le_bytes().as_slice(), first].concat();
        let native_64 = [u64::try_from(first.len()).unwrap().to_le_bytes().as_slice(), first].concat();
        assert_ne!(
            native_32, native_64,
            "legacy native-width streams differ across architectures"
        );
        assert_eq!(
            canonical_security_digest(Some(owner), Some(&[first, second])),
            digest,
            "canonical digest is independent of native pointer width"
        );
    }

    #[test]
    fn ancestor_digest_changes_when_object_identity_changes_at_same_path_and_acl() {
        let security = [7; 32];
        let first = FileIdentity {
            volume_serial: 1,
            file_id: [1; 16],
        };
        let second = FileIdentity {
            volume_serial: 1,
            file_id: [2; 16],
        };
        let digest = |identity| {
            let mut hasher = Sha256::new();
            hasher.update(b"devolutions-policy-ancestor-digest-v2\0");
            hasher.update(1u32.to_le_bytes());
            update_ancestor_level_digest(&mut hasher, identity, security);
            <[u8; 32]>::from(hasher.finalize())
        };

        assert_ne!(digest(first), digest(second));
    }

    #[test]
    fn ancestor_digest_binds_root_to_leaf_order() {
        let root = FileIdentity {
            volume_serial: 1,
            file_id: [1; 16],
        };
        let leaf = FileIdentity {
            volume_serial: 1,
            file_id: [2; 16],
        };
        let security = [7; 32];

        assert_ne!(
            canonical_ancestor_digest(&[(root, security), (leaf, security)]),
            canonical_ancestor_digest(&[(leaf, security), (root, security)])
        );
    }

    #[test]
    fn ancestor_digest_is_path_text_independent_without_lossy_collapse() {
        let upper = Path::new(r"C:\DÉVOLUTIONS");
        let lower = Path::new(r"c:\dévolutions");
        assert!(windows_paths_equal(upper, lower));
        let identity = FileIdentity {
            volume_serial: 1,
            file_id: [1; 16],
        };
        let digest = canonical_ancestor_digest(&[(identity, [7; 32])]);
        assert_eq!(digest, canonical_ancestor_digest(&[(identity, [7; 32])]));

        let first = OsString::from_wide(&[0xD800]);
        let second = OsString::from_wide(&[0xD801]);
        assert_eq!(first.to_string_lossy(), second.to_string_lossy());
        assert_ne!(
            canonical_ancestor_digest(&[(
                FileIdentity {
                    volume_serial: 1,
                    file_id: [1; 16],
                },
                [7; 32],
            )]),
            canonical_ancestor_digest(&[(
                FileIdentity {
                    volume_serial: 1,
                    file_id: [2; 16],
                },
                [7; 32],
            )])
        );
    }

    #[test]
    fn admin_only_security_attributes_use_a_protected_dacl() {
        let attributes = admin_only_security_attributes(false).expect("build admin-only security attributes");
        // SAFETY: `attributes` owns a live SECURITY_ATTRIBUTES and security descriptor.
        let raw = unsafe { &*attributes.as_ptr() };
        // SAFETY: lpSecurityDescriptor points to the descriptor retained by `attributes`.
        let descriptor = unsafe {
            &*raw
                .lpSecurityDescriptor
                .cast::<windows::Win32::Security::SECURITY_DESCRIPTOR>()
        };

        assert!(descriptor.Control.contains(windows::Win32::Security::SE_DACL_PROTECTED));
        assert!(descriptor.Control.contains(windows::Win32::Security::SE_DACL_PRESENT));
    }

    fn security_attributes_owner(attributes: &SecurityAttributes) -> PSID {
        // SAFETY: `attributes` owns the live security descriptor.
        let raw = unsafe { &*attributes.as_ptr() };
        let descriptor = PSECURITY_DESCRIPTOR(raw.lpSecurityDescriptor.cast());
        let mut owner = PSID::default();
        let mut defaulted = windows::core::BOOL(0);
        // SAFETY: The descriptor is valid and the out parameters point to live variables.
        unsafe { GetSecurityDescriptorOwner(descriptor, &mut owner, &mut defaulted) }
            .expect("security attributes retain an owner");
        assert!(!defaulted.as_bool());
        owner
    }

    #[test]
    fn transaction_security_attributes_preserve_each_trusted_managed_owner() {
        let system = Sid::from_well_known(WinLocalSystemSid, None).expect("resolve SYSTEM owner");
        let administrators =
            Sid::from_well_known(WinBuiltinAdministratorsSid, None).expect("resolve Administrators owner");
        let local_service = Sid::from_well_known(WinLocalServiceSid, None).expect("resolve LocalService owner");

        for (directory_owner, process_owner, expected_owner) in [
            (&system, &system, WinLocalSystemSid),
            (&administrators, &system, WinLocalSystemSid),
            (&administrators, &local_service, WinBuiltinAdministratorsSid),
        ] {
            let attributes = managed_policy_transaction_security_attributes_for_owners(
                directory_owner.as_psid_const(),
                process_owner,
            )
            .expect("build transaction attributes");
            let copied_owner = security_attributes_owner(&attributes);
            // SAFETY: `copied_owner` points into the security descriptor retained by `attributes`.
            assert!(unsafe { IsWellKnownSid(copied_owner, expected_owner) }.as_bool());
        }
    }

    #[test]
    fn transaction_security_attributes_reject_untrusted_directory_owner() {
        let owner = Sid::from_well_known(WinWorldSid, None).expect("resolve untrusted owner");
        let process_owner = Sid::from_well_known(WinLocalServiceSid, None).expect("resolve process owner");
        let error =
            match managed_policy_transaction_security_attributes_for_owners(owner.as_psid_const(), &process_owner) {
                Ok(_) => panic!("untrusted owner must not be copied into transaction files"),
                Err(error) => error,
            };
        assert!(error.to_string().contains("not a trusted principal"), "{error:#}");
    }

    /// SDDL-backed security descriptor together with its extracted owner and DACL pointers.
    struct SddlDescriptor {
        _descriptor: OwnedSecurityDescriptor,
        owner: PSID,
        dacl: *const ACL,
    }

    impl SddlDescriptor {
        fn parse(sddl: &str) -> Self {
            let wide = U16CString::from_str(sddl).unwrap();
            let mut descriptor = OwnedSecurityDescriptor(PSECURITY_DESCRIPTOR::default());

            // SAFETY: `wide` is a valid null-terminated UTF-16 string, and `descriptor.0` is a
            // live out variable.
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    windows::core::PCWSTR(wide.as_ptr()),
                    SDDL_REVISION_1,
                    &mut descriptor.0,
                    None,
                )
            }
            .unwrap();

            let mut owner = PSID::default();
            let mut owner_defaulted = windows::core::BOOL(0);

            // SAFETY: `descriptor.0` is a valid security descriptor; out pointers are live.
            unsafe { GetSecurityDescriptorOwner(descriptor.0, &mut owner, &mut owner_defaulted) }.unwrap();

            let mut dacl: *mut ACL = std::ptr::null_mut();
            let mut dacl_present = windows::core::BOOL(0);
            let mut dacl_defaulted = windows::core::BOOL(0);

            // SAFETY: `descriptor.0` is a valid security descriptor; out pointers are live.
            unsafe { GetSecurityDescriptorDacl(descriptor.0, &mut dacl_present, &mut dacl, &mut dacl_defaulted) }
                .unwrap();

            if !dacl_present.as_bool() {
                dacl = std::ptr::null_mut();
            }

            Self {
                _descriptor: descriptor,
                owner,
                dacl,
            }
        }

        fn verify(&self) -> anyhow::Result<()> {
            // SAFETY: `owner` and `dacl` point into the owned security descriptor, which outlives
            // this call.
            unsafe {
                verify_owner_and_dacl(
                    "test file",
                    self.owner,
                    self.dacl,
                    TrustedWriters::ManagedPolicy,
                    WRITE_ACCESS_MASK,
                )
            }
        }

        fn verify_as_executable(&self) -> anyhow::Result<()> {
            self.verify_with_mask(WRITE_ACCESS_MASK)
        }

        fn verify_as_managed_policy(&self, mask: u32) -> anyhow::Result<()> {
            // SAFETY: `owner` and `dacl` point into the owned security descriptor.
            unsafe {
                verify_owner_and_dacl(
                    "managed policy",
                    self.owner,
                    self.dacl,
                    TrustedWriters::ManagedPolicy,
                    mask,
                )
            }
        }

        fn verify_with_mask(&self, mask: u32) -> anyhow::Result<()> {
            // SAFETY: `owner` and `dacl` point into the owned security descriptor, which outlives
            // this call.
            unsafe {
                verify_owner_and_dacl(
                    "test executable",
                    self.owner,
                    self.dacl,
                    TrustedWriters::AdminOrTrustedInstaller,
                    mask,
                )
            }
        }

        fn verify_as_machine_registry(&self) -> anyhow::Result<()> {
            // SAFETY: `owner` and `dacl` point into the owned security descriptor, which outlives
            // this call.
            unsafe {
                verify_owner_and_dacl(
                    "test registry key",
                    self.owner,
                    self.dacl,
                    TrustedWriters::MachineRegistry,
                    REGISTRY_KEY_WRITE_MASK,
                )
            }
        }

        fn verify_as_install_location(&self) -> anyhow::Result<()> {
            // SAFETY: `owner` and `dacl` point into the owned security descriptor, which outlives
            // this call.
            unsafe {
                verify_owner_and_dacl(
                    "test install location",
                    self.owner,
                    self.dacl,
                    TrustedWriters::InstallLocation,
                    INSTALL_LOCATION_TAMPER_MASK,
                )
            }
        }
    }

    #[test]
    fn inheritable_untrusted_write_ace_is_rejected_for_install_locations_only() {
        // oracle: regression Devolutions/devolutions-gateway#2036 discussion_r4283749914
        // Users may modify what gets created inside the folder, but not the folder itself.
        let sd = SddlDescriptor::parse("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICIIO;0x1301bf;;;BU)");
        sd.verify_as_executable()
            .expect("inherit-only ACEs do not apply to an executable's ancestor itself");
        let error = sd.verify_as_install_location().unwrap_err();
        assert!(error.to_string().contains("S-1-5-32-545"), "unexpected error: {error}");
    }

    #[test]
    fn untrusted_create_rights_are_rejected_for_install_locations() {
        // oracle: regression Devolutions/devolutions-gateway#2036 discussion_r4283609524
        // Drive roots let Authenticated Users create subfolders.
        for ace in [
            "(A;;0x4;;;AU)",
            "(A;;0x2;;;AU)",
            "(A;OICI;0x1301bf;;;BU)",
            "(A;;GA;;;CO)",
        ] {
            let sd = SddlDescriptor::parse(&format!("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA){ace}"));
            assert!(sd.verify_as_install_location().is_err(), "{ace}");
        }
    }

    #[test]
    fn owner_rights_are_trusted_only_for_a_trusted_owner() {
        // oracle: reference Microsoft's "Well-known SIDs", where OWNER RIGHTS (S-1-3-4) represents the current owner of the object
        let trusted_owner = SddlDescriptor::parse("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;FA;;;OW)");
        trusted_owner
            .verify_as_install_location()
            .expect("OWNER RIGHTS grants the trusted owner");
        trusted_owner
            .verify_as_managed_policy(WRITE_ACCESS_MASK)
            .expect("OWNER RIGHTS grants the trusted owner");
        let untrusted_owner = SddlDescriptor::parse("O:BUD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;FA;;;OW)");
        assert!(untrusted_owner.verify_as_install_location().is_err());
        // An entry passed on to the objects created in the folder grants their owners, whom the folder's owner doesn't choose.
        for passed_on in [
            "(A;OI;FA;;;OW)",
            "(A;CI;FA;;;OW)",
            "(A;OICI;FA;;;OW)",
            "(A;OICIIO;FA;;;OW)",
        ] {
            let descriptor = SddlDescriptor::parse(&format!("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA){passed_on}"));
            assert!(descriptor.verify_as_install_location().is_err(), "{passed_on}");
        }
    }

    #[test]
    fn untrusted_owner_is_rejected_for_install_locations() {
        // oracle: mutant Accepting an untrusted owner for an install location.
        let sd = SddlDescriptor::parse("O:BUD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
        assert!(sd.verify_as_install_location().is_err());
    }

    #[test]
    fn install_location_with_inheritable_users_write_ace_is_rejected() {
        // oracle: regression Devolutions/devolutions-gateway#2036 discussion_r4283749914
        let temp = tempfile::tempdir().unwrap();
        let folder = temp.path().join("Contoso");
        std::fs::create_dir(&folder).unwrap();
        let users = Sid::from_well_known(windows::Win32::Security::WinBuiltinUsersSid, None).unwrap();
        let current_user = Process::current_process()
            .token(TOKEN_QUERY)
            .unwrap()
            .sid_and_attributes()
            .unwrap()
            .sid;
        set_security(
            &folder,
            None,
            &[
                grant(GENERIC_ALL.0, current_user),
                ExplicitAccess {
                    access_permissions: GENERIC_ALL.0,
                    access_mode: GRANT_ACCESS,
                    inheritance: windows::Win32::Security::SUB_CONTAINERS_AND_OBJECTS_INHERIT
                        | windows::Win32::Security::INHERIT_ONLY,
                    trustee: Trustee::Sid(users),
                },
            ],
        )
        .unwrap();

        let location = canonical_dir(&folder).join("App");
        let error = verify_elevated_install_location(&ServiceOpener, &location).unwrap_err();
        assert!(
            error.to_string().contains("is writable by non-administrators"),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn install_location_under_program_files_is_accepted() {
        // oracle: mutant Rejecting an install path with more than one missing ancestor under Program Files.
        let program_files = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".to_owned());
        let location = Path::new(&program_files).join(format!("now-package-broker-test-{}", uuid::Uuid::new_v4()));

        verify_elevated_install_location(&ServiceOpener, &location.join("App"))
            .expect("a new folder under Program Files must be accepted");
    }

    #[test]
    fn pinned_install_location_accepts_installer_writes_but_not_root_rename() {
        // oracle: regression Devolutions/devolutions-gateway#2036 discussion_r4192245640
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("App");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("old.dll"), b"v1").unwrap();

        let pin = install_location_pin_options().open(&root).unwrap();

        std::fs::write(root.join("app.exe"), b"v2").unwrap();
        std::fs::write(root.join("old.dll"), b"v2").unwrap();
        std::fs::create_dir(root.join("plugins")).unwrap();
        std::fs::write(root.join("plugins").join("plugin.dll"), b"v2").unwrap();
        std::fs::rename(root.join("old.dll"), root.join("old.dll.bak")).unwrap();
        std::fs::remove_file(root.join("old.dll.bak")).unwrap();
        assert!(
            std::fs::rename(&root, temp.path().join("App.old")).is_err(),
            "the pinned install root must not be renamed"
        );

        drop(pin);
        std::fs::rename(&root, temp.path().join("App.old")).expect("rename succeeds once the pin is released");
    }

    #[test]
    fn existing_install_root_requires_a_parent_that_passes_the_install_location_check() {
        // oracle: regression Devolutions/devolutions-gateway#2036 discussion_r4283609524 discussion_r4283749914
        let admins = Sid::from_well_known(WinBuiltinAdministratorsSid, None).unwrap();
        let system = Sid::from_well_known(WinLocalSystemSid, None).unwrap();
        let users = Sid::from_well_known(windows::Win32::Security::WinBuiltinUsersSid, None).unwrap();
        let admin_only = [grant(GENERIC_ALL.0, system), grant(GENERIC_ALL.0, admins.clone())];

        let parent_grants = [
            // Users may create subfolders in the parent, as on a drive root.
            grant(FILE_APPEND_DATA.0 | FILE_TRAVERSE.0, users.clone()),
            // Users get full control of what is created in the parent, such as a recreated root.
            ExplicitAccess {
                access_permissions: GENERIC_ALL.0,
                access_mode: GRANT_ACCESS,
                inheritance: windows::Win32::Security::SUB_CONTAINERS_AND_OBJECTS_INHERIT
                    | windows::Win32::Security::INHERIT_ONLY,
                trustee: Trustee::Sid(users),
            },
        ];

        for parent_grant in parent_grants {
            let temp = tempfile::tempdir().unwrap();
            let parent = canonical_dir(temp.path()).join("Parent");
            let root = parent.join("App");
            std::fs::create_dir_all(&root).unwrap();

            // Setting the owner to Administrators requires an elevated token; skip otherwise.
            // The DACL rules themselves are covered by the SDDL-based tests above.
            if set_security(&root, Some(&admins), &admin_only).is_err() {
                return;
            }
            let mut parent_entries = admin_only.to_vec();
            parent_entries.push(parent_grant);
            set_security(&parent, Some(&admins), &parent_entries).unwrap();
            let parent_subject = format!("ancestor directory '{}' DACL grants write access", parent.display());

            // The installer could rename, or delete and recreate, an existing install root.
            let error = verify_elevated_install_location(&ServiceOpener, &root).unwrap_err();
            let message = format!("{error:#}");
            assert!(
                message.contains("non-administrators can create entries or inherit write access"),
                "unexpected error: {message}"
            );
            assert!(message.contains(&parent_subject), "unexpected error: {message}");

            // A new folder below the verified root depends on the root's DACL instead, so the parent
            // passes; the user-writable temporary directory above it is rejected.
            let error = verify_elevated_install_location(&ServiceOpener, &root.join("New")).unwrap_err();
            let message = format!("{error:#}");
            assert!(message.contains("can redirect"), "unexpected error: {message}");
            assert!(!message.contains(&parent_subject), "unexpected error: {message}");
        }
    }

    fn canonical_dir(path: &Path) -> PathBuf {
        let canonical = path.canonicalize().unwrap();
        dos_path_from_wide(&canonical.as_os_str().encode_wide().collect::<Vec<_>>())
    }

    #[test]
    fn install_location_through_a_reparse_point_is_rejected() {
        // oracle: mutant Accepting a reparse point in an install path.
        let temp = tempfile::tempdir().unwrap();
        let base = canonical_dir(temp.path());
        let target = base.join("target");
        std::fs::create_dir(&target).unwrap();
        let link = base.join("link");
        std::os::windows::fs::symlink_dir(&target, &link).unwrap();

        let error = verify_elevated_install_location(&ServiceOpener, &link.join("App")).unwrap_err();
        assert!(
            error.to_string().contains("reparse point"),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn system_owner_with_admin_only_write_dacl_is_accepted() {
        // Owner: SYSTEM; SYSTEM and Administrators full control, Users read-only.
        let sd = SddlDescriptor::parse("O:SYD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)");
        sd.verify().expect("SYSTEM/Administrators-only DACL must be accepted");
    }

    #[test]
    fn administrators_owner_is_accepted() {
        let sd = SddlDescriptor::parse("O:BAD:(A;;FA;;;SY)(A;;FA;;;BA)");
        sd.verify().expect("Administrators owner must be accepted");
    }

    #[test]
    fn local_service_write_ace_is_rejected_for_managed_policy_storage() {
        let sd = SddlDescriptor::parse("O:SYD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;LS)");
        let error = sd.verify_as_managed_policy(WRITE_ACCESS_MASK).unwrap_err();
        assert!(
            error.to_string().contains("grants write access"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn shared_create_rights_are_rejected_during_managed_directory_bootstrap() {
        let shared = SddlDescriptor::parse("O:SYD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x6;;;BU)");
        shared
            .verify_with_mask(DIRECTORY_TAMPER_MASK)
            .expect("create-only rights are safe after a child is pinned");
        let error = shared
            .verify_as_managed_policy(PARENT_DIRECTORY_TAMPER_MASK)
            .unwrap_err();
        assert!(
            error.to_string().contains("grants write access"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn local_service_write_ace_is_rejected_for_executables() {
        // LOCAL SERVICE is a low-privilege shared service identity; a LOCAL
        // SERVICE-writable executable must not pass elevated-executable verification.
        let sd = SddlDescriptor::parse("O:SYD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;LS)");
        let error = sd.verify_as_executable().unwrap_err();
        assert!(
            error.to_string().contains("grants write access"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn network_service_write_ace_is_rejected() {
        let sd = SddlDescriptor::parse("O:SYD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;NS)");
        let error = sd.verify().unwrap_err();
        assert!(
            error.to_string().contains("grants write access"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn app_exec_alias_reparse_buffer_is_parsed() {
        // Synthetic AppExecLink buffer: version 3, then package family, entry point,
        // target path, and application type as NUL-separated UTF-16 strings.
        let strings: Vec<u16> =
            "Package_8wekyb3d8bbwe\0Package!App\0C:\\Program Files\\WindowsApps\\Package\\winget.exe\x000\0"
                .encode_utf16()
                .collect();
        let mut data = 3u32.to_le_bytes().to_vec();
        data.extend(strings.iter().flat_map(|c| c.to_le_bytes()));

        let mut buffer = IO_REPARSE_TAG_APPEXECLINK.to_le_bytes().to_vec();
        buffer.extend(u16::try_from(data.len()).unwrap().to_le_bytes());
        buffer.extend([0u8, 0]); // Reserved.
        buffer.extend(&data);

        let alias = parse_app_exec_alias(&buffer).expect("alias must be parsed");
        assert_eq!(alias.package_family, "Package_8wekyb3d8bbwe");
        assert_eq!(
            alias.target,
            PathBuf::from("C:\\Program Files\\WindowsApps\\Package\\winget.exe")
        );
    }

    #[test]
    fn non_appexeclink_reparse_buffer_is_ignored() {
        // A symlink reparse tag (0xA000000C) must not be treated as an alias.
        let mut buffer = 0xA000_000Cu32.to_le_bytes().to_vec();
        buffer.extend([0u8; 12]);
        assert!(parse_app_exec_alias(&buffer).is_none());
    }

    #[test]
    fn path_within_compares_whole_components_with_ordinal_case_folding() {
        // oracle: reference CompareStringOrdinal with bIgnoreCase maps each UTF-16 unit to one uppercase unit, so `ß` never equals `SS`, https://learn.microsoft.com/windows/win32/api/stringapiset/nf-stringapiset-comparestringordinal
        let profile = Path::new(r"C:\Users\alice");

        assert!(path_within(Path::new(r"C:\Users\alice"), profile));
        assert!(path_within(Path::new(r"c:\USERS\Alice\scoop\apps\git"), profile));
        assert!(path_within(
            Path::new(r"C:\Users\alice\x"),
            Path::new(r"C:\Users\alice\")
        ));
        assert!(!path_within(Path::new(r"C:\Users\alice2\x"), profile));
        assert!(!path_within(Path::new(r"C:\Users"), profile));
        assert!(!path_within(
            Path::new(r"C:\Users\STRASSE\x"),
            Path::new(r"C:\Users\Straße")
        ));
        assert!(path_within(
            Path::new(r"C:\Users\ÉLODIE\x"),
            Path::new(r"C:\Users\élodie")
        ));
    }

    #[test]
    fn user_entry_must_resolve_to_the_path_it_names() {
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §inventory
        let root = tempfile::tempdir().expect("create directory");
        let outside = tempfile::tempdir().expect("create directory");
        std::fs::create_dir(root.path().join("real")).expect("create directory");
        std::fs::write(root.path().join("real").join("manifest.json"), b"{}").expect("write file");
        std::fs::write(outside.path().join("manifest.json"), b"{}").expect("write file");
        let status = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(root.path().join("link"))
            .arg(outside.path())
            .stdout(std::process::Stdio::null())
            .status()
            .expect("run mklink");
        assert!(status.success());
        let directory = resolve_directory(root.path()).expect("resolve directory").path;

        assert!(open_user_entry(&directory, &["real", "manifest.json"], true).is_ok());
        assert!(open_user_entry(&directory, &["real"], false).is_ok());
        assert!(open_user_entry(&directory, &["link", "manifest.json"], true).is_err());
        assert!(open_user_entry(&directory, &["real"], true).is_err());
        assert!(open_user_entry(&directory, &["..", "manifest.json"], true).is_err());
    }

    #[test]
    fn app_exec_aliases_are_classified_and_non_winget_aliases_are_not_launched_directly() {
        let root = tempfile::tempdir().expect("create alias directory");
        let app = root.path().join("python.exe");
        create_app_exec_alias_for_tests(
            &app,
            "PythonSoftwareFoundation.Python.3.12_qbz5n2kfra8p0",
            Path::new(
                r"C:\Program Files\WindowsApps\PythonSoftwareFoundation.Python.3.12_3.12.0.0_x64__qbz5n2kfra8p0\python3.12.exe",
            ),
        );
        let redirect = root.path().join("python3.exe");
        create_app_exec_alias_for_tests(
            &redirect,
            WINGET_PACKAGE_FAMILY,
            Path::new(
                r"C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_1.0.0.0_x64__8wekyb3d8bbwe\AppInstallerPythonRedirector.exe",
            ),
        );
        let plain = root.path().join("plain.exe");
        std::fs::write(&plain, b"").expect("write plain file");

        assert_eq!(app_exec_alias_kind(&ServiceOpener, &app), Some(AppExecAliasKind::App));
        assert_eq!(
            app_exec_alias_kind(&ServiceOpener, &redirect),
            Some(AppExecAliasKind::StoreInstallerRedirect)
        );
        assert_eq!(app_exec_alias_kind(&ServiceOpener, &plain), None);

        let error = pin_launch_executable(&ServiceOpener, &app, false).expect_err("aliases are not launched directly");
        assert!(
            error.to_string().contains("cannot be launched directly"),
            "unexpected error: {error:#}"
        );
        let error = pin_launch_executable(&ServiceOpener, &app, true).expect_err("aliases are not launched elevated");
        assert!(
            error.to_string().contains("not supported for elevated execution"),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn winget_alias_with_expected_identity_is_validated() {
        let alias_path = Path::new(r"C:\Users\user\AppData\Local\Microsoft\WindowsApps\winget.exe");
        let alias = AppExecAlias {
            package_family: WINGET_PACKAGE_FAMILY.to_owned(),
            target: PathBuf::from(
                r"C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_1.26.430.0_x64__8wekyb3d8bbwe\winget.exe",
            ),
        };
        let target = validate_app_exec_alias(alias_path, alias, true).expect("valid winget alias must be accepted");
        assert!(target.ends_with("winget.exe"));
    }

    // oracle: reference the `pwsh.exe` app execution alias of Microsoft Store PowerShell 7.6.9, read with `fsutil reparsepoint query`
    #[test]
    fn pwsh_alias_with_expected_identity_is_validated() {
        let alias_path = Path::new(r"C:\Users\user\AppData\Local\Microsoft\WindowsApps\pwsh.exe");
        let alias = AppExecAlias {
            package_family: POWERSHELL7_PACKAGE_FAMILY.to_owned(),
            target: PathBuf::from(
                r"C:\Program Files\WindowsApps\Microsoft.PowerShell_7.6.9.0_x64__8wekyb3d8bbwe\pwsh.exe",
            ),
        };
        let target = validate_app_exec_alias(alias_path, alias, true).expect("valid pwsh alias must be accepted");
        assert!(target.ends_with("pwsh.exe"));
    }

    // oracle: mutant accepting a `pwsh.exe` alias bound to the App Installer package or to the PowerShell Preview package
    #[test]
    fn pwsh_alias_bound_to_another_package_is_rejected() {
        let alias_path = Path::new(r"C:\Users\user\AppData\Local\Microsoft\WindowsApps\pwsh.exe");
        for (family, target) in [
            // The family of another alias the broker supports.
            (
                WINGET_PACKAGE_FAMILY,
                r"C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_1.26.430.0_x64__8wekyb3d8bbwe\pwsh.exe",
            ),
            // The right family, but a target inside the PowerShell Preview package.
            (
                POWERSHELL7_PACKAGE_FAMILY,
                r"C:\Program Files\WindowsApps\Microsoft.PowerShellPreview_7.7.0.0_x64__8wekyb3d8bbwe\pwsh.exe",
            ),
        ] {
            let alias = AppExecAlias {
                package_family: family.to_owned(),
                target: PathBuf::from(target),
            };
            validate_app_exec_alias(alias_path, alias, true).expect_err("mismatched pwsh alias must be rejected");
        }
    }

    // oracle: reference the `pwsh.exe` app execution alias Microsoft Store PowerShell 7 installs, compared live
    #[test]
    fn pwsh_app_exec_alias_resolves_to_windowsapps_target() {
        // Opportunistic: only runs where the Microsoft Store PowerShell 7 alias is installed.
        let Some(local_app_data) = std::env::var_os("LOCALAPPDATA") else {
            return;
        };
        let alias_path = PathBuf::from(local_app_data).join("Microsoft\\WindowsApps\\pwsh.exe");
        if !alias_path.exists() {
            return;
        }

        let guard = pin_app_exec_alias_target(&ServiceOpener, &alias_path, false)
            .expect("pwsh alias must be launchable")
            .expect("pwsh alias must be an alias");
        assert!(guard.path().ends_with("pwsh.exe"));
        assert_ne!(guard.path(), alias_path);
    }

    // oracle: mutant pinning a regular file or an alias of another package in place of a validated alias target
    #[test]
    fn alias_target_pinning_requires_a_validated_alias() {
        let root = tempfile::tempdir().expect("create alias directory");
        let plain = root.path().join("pwsh.exe");
        std::fs::write(&plain, b"").expect("write plain file");
        assert!(
            pin_app_exec_alias_target(&ServiceOpener, &plain, false)
                .expect("a regular file is not an alias")
                .is_none()
        );

        let foreign = root.path().join("foreign").join("pwsh.exe");
        std::fs::create_dir_all(foreign.parent().expect("alias parent")).expect("create alias parent");
        create_app_exec_alias_for_tests(
            &foreign,
            WINGET_PACKAGE_FAMILY,
            Path::new(
                r"C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_1.0.0.0_x64__8wekyb3d8bbwe\pwsh.exe",
            ),
        );
        let error =
            pin_app_exec_alias_target(&ServiceOpener, &foreign, false).expect_err("foreign alias must be rejected");
        assert!(
            error.to_string().contains("package family"),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn alias_with_unexpected_package_family_is_rejected() {
        // A crafted alias claiming another (even Microsoft-published) package family
        // must not be substituted.
        let alias_path = Path::new(r"C:\Users\user\AppData\Local\Microsoft\WindowsApps\winget.exe");
        let alias = AppExecAlias {
            package_family: "Evil.FakeInstaller_0000000000000".to_owned(),
            target: PathBuf::from(
                r"C:\Program Files\WindowsApps\Evil.FakeInstaller_1.0.0.0_x64__0000000000000\winget.exe",
            ),
        };
        let error = validate_app_exec_alias(alias_path, alias, true).unwrap_err();
        assert!(
            error.to_string().contains("package family"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn alias_targeting_different_executable_is_rejected() {
        // The right family, but the target is redirected to another TrustedInstaller-owned
        // binary of the package.
        let alias_path = Path::new(r"C:\Users\user\AppData\Local\Microsoft\WindowsApps\winget.exe");
        let alias = AppExecAlias {
            package_family: WINGET_PACKAGE_FAMILY.to_owned(),
            target: PathBuf::from(
                r"C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_1.26.430.0_x64__8wekyb3d8bbwe\AppInstallerCLI.exe",
            ),
        };
        let error = validate_app_exec_alias(alias_path, alias, true).unwrap_err();
        assert!(
            error.to_string().contains("not a 'winget.exe' executable"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn alias_target_outside_package_directory_is_rejected() {
        // The right family and file name, but the target escapes the package directory.
        let alias_path = Path::new(r"C:\Users\user\AppData\Local\Microsoft\WindowsApps\winget.exe");
        let alias = AppExecAlias {
            package_family: WINGET_PACKAGE_FAMILY.to_owned(),
            target: PathBuf::from(r"C:\Users\user\Downloads\winget.exe"),
        };
        let error = validate_app_exec_alias(alias_path, alias, true).unwrap_err();
        assert!(error.to_string().contains("outside"), "unexpected error: {error}");
    }

    #[test]
    fn non_winget_alias_is_rejected() {
        let alias_path = Path::new(r"C:\Users\user\AppData\Local\Microsoft\WindowsApps\python.exe");
        let alias = AppExecAlias {
            package_family: WINGET_PACKAGE_FAMILY.to_owned(),
            target: PathBuf::from(
                r"C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_1.26.430.0_x64__8wekyb3d8bbwe\winget.exe",
            ),
        };
        let error = validate_app_exec_alias(alias_path, alias, true).unwrap_err();
        assert!(error.to_string().contains("not supported"), "unexpected error: {error}");
    }

    #[test]
    fn regular_file_is_not_an_app_exec_alias() {
        let exe = std::env::current_exe().expect("current exe");
        assert!(resolve_app_exec_alias(&ServiceOpener, &exe).is_none());
    }

    #[test]
    fn winget_app_exec_alias_resolves_to_windowsapps_target() {
        // Opportunistic: only runs where the per-user winget alias is installed.
        let Some(local_app_data) = std::env::var_os("LOCALAPPDATA") else {
            return;
        };
        let alias_path = PathBuf::from(local_app_data).join("Microsoft\\WindowsApps\\winget.exe");
        if !alias_path.exists() {
            return;
        }

        let alias = resolve_app_exec_alias(&ServiceOpener, &alias_path).expect("winget alias must resolve");
        assert!(alias.target.is_absolute());
        assert!(
            alias
                .target
                .file_name()
                .is_some_and(|name| name.eq_ignore_ascii_case("winget.exe"))
        );
        assert!(alias.package_family.eq_ignore_ascii_case(WINGET_PACKAGE_FAMILY));
        assert_ne!(alias.target, alias_path);
    }

    #[test]
    fn winget_app_exec_alias_uses_resolved_target_security() {
        // Opportunistic end-to-end check: the alias itself cannot be opened for read, so
        // verification must transparently target the real WindowsApps binary. A locally
        // modified WindowsApps ACL is expected to fail the same strict security check.
        let Some(local_app_data) = std::env::var_os("LOCALAPPDATA") else {
            return;
        };
        let alias = PathBuf::from(local_app_data).join("Microsoft\\WindowsApps\\winget.exe");
        if !alias.exists() {
            return;
        }
        let resolved = resolve_app_exec_alias(&ServiceOpener, &alias).expect("winget alias must resolve");
        let resolved_target = resolved.target.display().to_string();

        match verify_elevated_executable_security(&ServiceOpener, &alias, true) {
            Ok(guard) => {
                let guard = guard.expect("a guard must be produced for elevated execution");
                assert_ne!(guard.path(), alias);
            }
            // Non-elevated test runs cannot open `Program Files\WindowsApps` ancestors for
            // READ_CONTROL; the agent service (SYSTEM) can. Everything up to the ancestor
            // walk must have succeeded unless the resolved target itself has an insecure
            // owner or write grant.
            Err(error) => {
                let message = error.to_string();
                assert!(
                    message.contains(&resolved_target)
                        && (message.contains("ancestor directory")
                            || message.contains("owner")
                            || message.contains("DACL grants write access")),
                    "unexpected error: {error:#}"
                );
            }
        }
    }

    #[test]
    fn untrusted_owner_is_rejected() {
        // Owner: Everyone, even though the DACL itself is strict.
        let sd = SddlDescriptor::parse("O:WDD:(A;;FA;;;SY)(A;;FA;;;BA)");
        let error = sd.verify().unwrap_err();
        assert!(error.to_string().contains("owner"), "unexpected error: {error}");
    }

    // oracle: reference the DACLs Windows and Windows Installer give `HKLM\SOFTWARE\...\Uninstall` subkeys, captured on a Windows 11 machine
    #[test]
    fn default_machine_uninstall_keys_are_accepted() {
        for sddl in [
            "O:BAD:AI(A;ID;KR;;;BU)(A;CIIOID;GR;;;BU)(A;ID;KA;;;BA)(A;CIIOID;GA;;;BA)(A;ID;KA;;;SY)(A;CIIOID;GA;;;SY)\
             (A;CIIOID;GA;;;CO)(A;ID;CCDCLCSWRPSDRC;;;S-1-5-13)(A;CIIOID;SDGWGR;;;S-1-5-13)(A;ID;KR;;;AC)(A;CIIOID;GR;;;AC)",
            "O:BAG:SYD:P(A;OICI;CCSWRPWPRC;;;WD)(A;OICI;KA;;;SY)(A;OICI;KA;;;BA)",
        ] {
            SddlDescriptor::parse(sddl)
                .verify_as_machine_registry()
                .unwrap_or_else(|error| panic!("{sddl}: {error:#}"));
        }
    }

    #[test]
    fn machine_registry_key_writable_or_owned_by_a_user_is_rejected() {
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §inventory
        for sddl in [
            // KEY_SET_VALUE.
            "O:SYD:(A;;KA;;;SY)(A;;0x2;;;BU)",
            // GENERIC_WRITE.
            "O:SYD:(A;;KA;;;SY)(A;;GW;;;WD)",
            // DELETE.
            "O:SYD:(A;;KA;;;SY)(A;;SD;;;BU)",
            // WRITE_DAC.
            "O:SYD:(A;;KA;;;SY)(A;;WD;;;BU)",
            // WRITE_OWNER.
            "O:SYD:(A;;KA;;;SY)(A;;WO;;;BU)",
            // GENERIC_ALL.
            "O:SYD:(A;;KA;;;SY)(A;;GA;;;BU)",
            // A key the user created.
            "O:S-1-5-21-1-2-3-1001D:(A;;KA;;;SY)(A;;KR;;;BU)",
        ] {
            assert!(
                SddlDescriptor::parse(sddl).verify_as_machine_registry().is_err(),
                "{sddl}"
            );
        }
    }

    #[test]
    fn terminal_server_user_is_trusted_only_for_machine_registry_keys() {
        // oracle: mutant TERMINAL SERVER USER becomes a trusted writer for executables
        let sd = SddlDescriptor::parse("O:SYD:(A;;FA;;;SY)(A;;FA;;;S-1-5-13)");
        assert!(sd.verify_as_executable().is_err());
    }

    #[test]
    fn everyone_write_ace_is_rejected() {
        // Trusted owner, but the DACL grants Everyone generic write.
        let sd = SddlDescriptor::parse("O:SYD:(A;;FA;;;SY)(A;;GW;;;WD)");
        let error = sd.verify().unwrap_err();
        assert!(
            error.to_string().contains("grants write access"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn users_file_write_ace_is_rejected() {
        // Trusted owner, but BUILTIN\Users can write file data (0x2 = FILE_WRITE_DATA).
        let sd = SddlDescriptor::parse("O:SYD:(A;;FA;;;SY)(A;;0x2;;;BU)");
        let error = sd.verify().unwrap_err();
        assert!(
            error.to_string().contains("grants write access"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn users_delete_ace_is_rejected() {
        // DELETE allows replacing the policy file, so it counts as write access (0x10000 = DELETE).
        let sd = SddlDescriptor::parse("O:SYD:(A;;FA;;;SY)(A;;0x10000;;;BU)");
        let error = sd.verify().unwrap_err();
        assert!(
            error.to_string().contains("grants write access"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn users_read_only_ace_is_accepted() {
        let sd = SddlDescriptor::parse("O:SYD:(A;;FA;;;SY)(A;;FR;;;BU)");
        sd.verify().expect("read-only access for Users must be accepted");
    }

    #[test]
    fn deny_ace_for_untrusted_sid_is_ignored() {
        // A deny ACE never grants access, so it must not trigger a rejection.
        let sd = SddlDescriptor::parse("O:SYD:(D;;FA;;;WD)(A;;FA;;;SY)(A;;FA;;;BA)");
        sd.verify().expect("deny ACEs must be ignored");
    }

    #[test]
    fn inherit_only_write_ace_is_ignored() {
        // Inherit-only ACEs (e.g. the CREATOR OWNER template on Program Files) do not
        // apply to the object itself.
        let sd = SddlDescriptor::parse("O:SYD:(A;;FA;;;SY)(A;OICIIO;GA;;;WD)");
        sd.verify().expect("inherit-only ACEs must be ignored");
    }

    #[test]
    fn trusted_installer_owner_and_write_ace_are_accepted_for_executables() {
        // Windows-protected binaries (System32, WindowsApps, ...) are owned by and
        // writable by NT SERVICE\TrustedInstaller.
        let sddl = format!("O:{TRUSTED_INSTALLER_SID}D:(A;;FA;;;{TRUSTED_INSTALLER_SID})(A;;FR;;;BU)");
        let sd = SddlDescriptor::parse(&sddl);
        sd.verify_as_executable()
            .expect("TrustedInstaller must be trusted for executables");
    }

    #[test]
    fn trusted_installer_owner_is_rejected_for_policy_files() {
        // The policy file is never serviced by the Windows Modules Installer, so
        // TrustedInstaller stays untrusted there.
        let sddl = format!("O:{TRUSTED_INSTALLER_SID}D:(A;;FA;;;SY)(A;;FA;;;BA)");
        let sd = SddlDescriptor::parse(&sddl);
        let error = sd.verify().unwrap_err();
        assert!(error.to_string().contains("owner"), "unexpected error: {error}");
    }

    #[test]
    fn untrusted_add_file_right_is_rejected_on_hosting_directory() {
        // FILE_WRITE_DATA (0x2) on a directory is FILE_ADD_FILE: enough to plant a DLL
        // beside the executable for side-loading into the elevated process.
        let sd = SddlDescriptor::parse("O:SYD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x2;;;BU)");
        let error = sd.verify_with_mask(PARENT_DIRECTORY_TAMPER_MASK).unwrap_err();
        assert!(
            error.to_string().contains("grants write access"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn untrusted_add_subdirectory_right_is_rejected_on_hosting_directory() {
        // FILE_APPEND_DATA (0x4) on a directory is FILE_ADD_SUBDIRECTORY.
        let sd = SddlDescriptor::parse("O:SYD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x4;;;AU)");
        let error = sd.verify_with_mask(PARENT_DIRECTORY_TAMPER_MASK).unwrap_err();
        assert!(
            error.to_string().contains("grants write access"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn untrusted_create_rights_are_tolerated_on_higher_ancestors() {
        // Stock drive roots grant Authenticated Users add-file/add-subdirectory rights;
        // those cannot redirect an existing path component, so higher ancestors only
        // reject rename/delete and descriptor rewrites.
        let sd = SddlDescriptor::parse("O:SYD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x6;;;AU)");
        sd.verify_with_mask(DIRECTORY_TAMPER_MASK)
            .expect("create rights on higher ancestors must be tolerated");
    }

    #[test]
    fn untrusted_delete_child_right_is_rejected_on_higher_ancestors() {
        // FILE_DELETE_CHILD (0x40) lets a principal swap path components underneath the
        // verified executable.
        let sd = SddlDescriptor::parse("O:SYD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x40;;;BU)");
        // SAFETY: The owner and DACL point into the live SDDL-backed descriptor.
        let error = unsafe {
            verify_owner_and_dacl(
                "policy ancestor",
                sd.owner,
                sd.dacl,
                TrustedWriters::AdminOrTrustedInstaller,
                DIRECTORY_TAMPER_MASK,
            )
        }
        .unwrap_err();
        assert!(
            error.to_string().contains("grants write access"),
            "unexpected error: {error}"
        );
        let sd = SddlDescriptor::parse("O:SYD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x100;;;BU)");
        sd.verify_with_mask(DIRECTORY_TAMPER_MASK)
            .expect("write-attributes rights on a regular higher ancestor must be tolerated");
        let sd = SddlDescriptor::parse("O:SYD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;GW;;;BU)");
        let error = sd
            .verify_with_mask(DIRECTORY_TAMPER_MASK | REPARSE_POINT_TAMPER_MASK)
            .unwrap_err();
        assert!(error.to_string().contains("grants write access"));
    }

    #[test]
    fn missing_dacl_is_rejected() {
        // Owner only, no DACL: everyone gets full control.
        let sd = SddlDescriptor::parse("O:SY");
        let error = sd.verify().unwrap_err();
        assert!(error.to_string().contains("NULL DACL"), "unexpected error: {error}");
    }

    #[test]
    fn callback_allow_ace_is_treated_as_unconditional_allow() {
        // Conditional (callback) allow ACE for a trusted SID: the condition can only
        // narrow the grant, so it is accepted as if unconditional.
        let sd = SddlDescriptor::parse(r#"O:SYD:(XA;;FA;;;SY;(1==1))"#);
        sd.verify().unwrap();

        // The same callback ACE for an untrusted SID is still rejected.
        let sd = SddlDescriptor::parse(r#"O:SYD:(XA;;FA;;;WD;(1==1))"#);
        let error = sd.verify().unwrap_err();
        assert!(
            error.to_string().contains("grants write access"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn process_trust_label_write_ace_is_accepted_for_executables_only() {
        // `S-1-19-512-4096` (ProtectedLight-WinTcb) appears on Store-app binaries under
        // `Program Files\WindowsApps`; only Windows-signed protected processes hold it.
        let sd = SddlDescriptor::parse("O:SYD:(A;;FA;;;SY)(A;;FA;;;S-1-19-512-4096)");
        sd.verify_as_executable().unwrap();

        // For the policy file it remains untrusted.
        let error = sd.verify().unwrap_err();
        assert!(
            error.to_string().contains("grants write access"),
            "unexpected error: {error}"
        );
    }

    fn grant(permissions: u32, sid: Sid) -> ExplicitAccess {
        ExplicitAccess {
            access_permissions: permissions,
            access_mode: GRANT_ACCESS,
            inheritance: NO_INHERITANCE,
            trustee: Trustee::Sid(sid),
        }
    }

    fn set_security(path: &Path, owner: Option<&Sid>, entries: &[ExplicitAccess]) -> anyhow::Result<()> {
        let dacl = InheritableAcl {
            kind: InheritableAclKind::Protected,
            acl: Acl::new()?.set_entries(entries)?,
        };

        let name = U16CString::from_os_str(path.as_os_str()).expect("no interior NUL in temp path");

        set_named_security_info(&name, SE_FILE_OBJECT, owner, None, Some(&dacl), None)
    }

    // oracle: mutant rejecting a folder that only administrators and TrustedInstaller can change, or its entries
    #[test]
    fn protected_system_folder_is_accepted_as_an_elevated_cache_folder() {
        let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
        let folder = Path::new(&system_root).join(PROTECTED_SYSTEM_FOLDER);

        verify_elevated_cache_folder(&folder, "test cache folder")
            .expect("a Windows folder only administrators and TrustedInstaller can change");
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §local-elevated-updates
    #[test]
    fn cancellation_stops_a_folder_walk_before_its_entries_are_checked() {
        let temp = tempfile::tempdir().unwrap();
        let folder = canonical_dir(temp.path());
        std::fs::write(folder.join("response.dat"), b"cached feed response").unwrap();

        let error = verify_folder_contents(&folder, "test cache folder", TrustedWriters::InstallLocation, &|| true)
            .unwrap_err();

        assert!(
            crate::executor::is_canceled_error(&error),
            "unexpected error: {error:#}"
        );
    }
    // oracle: regression DGW-509
    #[test]
    fn cache_folder_file_a_user_can_change_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        let folder = canonical_dir(temp.path());
        std::fs::write(folder.join("response.dat"), b"cached feed response").unwrap();

        let error = verify_folder_contents(&folder, "test cache folder", TrustedWriters::InstallLocation, &|| false)
            .unwrap_err();

        let message = format!("{error:#}");
        assert!(
            message.contains("entry") && message.contains("response.dat"),
            "unexpected error: {message}"
        );
        assert!(
            message.contains("is writable by non-administrators"),
            "unexpected error: {message}"
        );
    }

    // oracle: regression DGW-509
    #[test]
    fn cache_folder_subfolder_a_user_can_change_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        let folder = canonical_dir(temp.path());
        std::fs::create_dir(folder.join("feed")).unwrap();

        let error = verify_folder_contents(&folder, "test cache folder", TrustedWriters::InstallLocation, &|| false)
            .unwrap_err();

        let message = format!("{error:#}");
        assert!(
            message.contains("entry") && message.contains("feed"),
            "unexpected error: {message}"
        );
        assert!(
            message.contains("is writable by non-administrators"),
            "unexpected error: {message}"
        );
    }

    #[test]
    fn only_a_directory_reached_without_links_and_spelled_as_resolved_is_unaliased() {
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §inventory
        let temp = tempfile::tempdir().unwrap();
        let folder = canonical_dir(temp.path());
        let real = folder.join("real");
        std::fs::create_dir_all(real.join("app")).unwrap();
        std::fs::write(folder.join("file"), b"").unwrap();
        // A junction, which needs no privilege to create, unlike a symbolic link.
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(folder.join("link"))
            .arg(&real)
            .stdout(std::process::Stdio::null())
            .status()
            .expect("spawn mklink");
        assert!(status.success());

        assert!(is_unaliased_directory(&real.join("app")));
        assert!(is_unaliased_directory(Path::new(&format!(
            r"{}\",
            real.join("app").display()
        ))));
        assert!(!is_unaliased_directory(&folder.join("link")));
        assert!(!is_unaliased_directory(&folder.join("link").join("app")));
        assert!(!is_unaliased_directory(&folder.join("missing")));
        assert!(!is_unaliased_directory(&folder.join("file")));
    }

    #[test]
    fn child_opens_stay_below_their_parent_handle_and_never_follow_a_link() {
        // oracle: reference NtCreateFile resolves ObjectName relative to RootDirectory, and FILE_OPEN_REPARSE_POINT opens a reparse point itself, https://learn.microsoft.com/windows/win32/api/winternl/nf-winternl-ntcreatefile
        let temp = tempfile::tempdir().unwrap();
        let folder = canonical_dir(temp.path());
        std::fs::create_dir(folder.join("child")).unwrap();
        std::fs::write(folder.join("file"), b"data").unwrap();
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(folder.join("link"))
            .arg(std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned()))
            .stdout(std::process::Stdio::null())
            .status()
            .expect("spawn mklink");
        assert!(status.success());
        let parent = OpenOptions::new()
            .access_mode(TRUSTED_DIRECTORY_ACCESS)
            .share_mode(TRUSTED_DIRECTORY_SHARE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
            .open(&folder)
            .unwrap();

        let child = open_child(
            &parent,
            "child",
            TRUSTED_DIRECTORY_ACCESS,
            TRUSTED_DIRECTORY_SHARE,
            true,
        )
        .unwrap();
        assert!(!is_reparse_point(&child).unwrap());
        assert!(windows_paths_equal(
            &final_path_from_handle(&child).unwrap(),
            &folder.join("child")
        ));
        let link = open_child(&parent, "link", TRUSTED_DIRECTORY_ACCESS, TRUSTED_DIRECTORY_SHARE, true).unwrap();
        assert!(is_reparse_point(&link).unwrap());
        assert!(open_child(&parent, "file", FILE_READ_ATTRIBUTES.0, FILE_SHARE_READ.0, false).is_ok());
        assert!(open_child(&parent, "file", TRUSTED_DIRECTORY_ACCESS, TRUSTED_DIRECTORY_SHARE, true).is_err());
        for name in ["..", r"child\..", "missing"] {
            assert!(
                open_child(&parent, name, FILE_READ_ATTRIBUTES.0, FILE_SHARE_READ.0, true).is_err(),
                "{name}"
            );
        }
    }

    // oracle: regression DGW-509
    #[test]
    fn cache_folder_entry_that_is_a_reparse_point_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        let folder = canonical_dir(temp.path());
        let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
        // A junction, which needs no privilege to create, unlike a symbolic link.
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(folder.join("feed"))
            .arg(Path::new(&system_root).join(PROTECTED_SYSTEM_FOLDER))
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .expect("spawn mklink");
        assert!(status.success(), "failed to create the junction");

        let error = verify_folder_contents(&folder, "test cache folder", TrustedWriters::InstallLocation, &|| false)
            .unwrap_err();

        let message = format!("{error:#}");
        assert!(message.contains("is a reparse point"), "unexpected error: {message}");
    }

    // oracle: reference `compact.exe /exe`, whose Windows Overlay Filter files CompactOS also produces and which open as plain files
    #[test]
    fn cache_folder_entry_compressed_by_the_overlay_filter_is_not_a_reparse_point() {
        let temp = tempfile::tempdir().unwrap();
        let folder = canonical_dir(temp.path());
        let module = folder.join("Module.psm1");
        std::fs::write(&module, "function Get-Example { 'example' }\r\n".repeat(20_000)).unwrap();
        // `compact /exe` skips a file that NTFS already compresses, as one created in a compressed folder is.
        for args in [&["/u"][..], &["/c", "/exe:xpress4k"]] {
            let status = std::process::Command::new("compact")
                .args(args)
                .arg(&module)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .expect("spawn compact");
            assert!(status.success(), "failed to run compact {args:?}");
        }
        // `compact` reports success even when it leaves the file alone, so ask the overlay filter instead.
        let module_wide = U16CString::from_os_str(module.as_os_str()).unwrap();
        let mut is_external = windows::core::BOOL::default();
        let mut provider = 0;
        // SAFETY: `module_wide` is a valid NUL-terminated path, both outputs are writable, and no provider data is requested.
        unsafe {
            windows::Win32::Storage::FileSystem::WofIsExternalFile(
                windows::core::PCWSTR(module_wide.as_ptr()),
                Some(&mut is_external),
                Some(&mut provider),
                None,
                None,
            )
        }
        .unwrap();
        assert!(
            is_external.as_bool() && provider == windows::Win32::Storage::FileSystem::WOF_PROVIDER_FILE,
            "compact didn't make the file overlay-filter backed (external: {is_external:?}, provider: {provider})"
        );

        // The folder is the test user's, so the entry is refused, but for its DACL rather than as a reparse point.
        let error = verify_folder_contents(&folder, "test cache folder", TrustedWriters::InstallLocation, &|| false)
            .unwrap_err();

        let message = format!("{error:#}");
        assert!(
            message.contains("is writable by non-administrators") && !message.contains("reparse point"),
            "unexpected error: {message}"
        );
    }

    // oracle: regression DGW-509
    #[test]
    fn module_folder_a_user_can_change_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        let folder = canonical_dir(temp.path());

        let error = verify_elevated_module_folder(&folder).unwrap_err();

        let message = format!("{error:#}");
        assert!(
            message.contains("module folder") && message.contains("is writable by non-administrators"),
            "unexpected error: {message}"
        );
    }

    // oracle: regression DGW-509
    #[test]
    fn missing_module_folder_a_user_can_create_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        let parent = canonical_dir(temp.path());

        let error = verify_elevated_module_folder(&parent.join("PowerShell").join("Modules")).unwrap_err();

        let message = format!("{error:#}");
        assert!(
            message.contains(&format!("folder '{}'", parent.display()))
                && message.contains("is writable by non-administrators"),
            "unexpected error: {message}"
        );
    }

    // oracle: regression DGW-509
    #[test]
    fn missing_module_folder_in_a_folder_users_can_add_to_is_refused() {
        // `ProgramData` belongs to SYSTEM and lets users add folders, but not change or remove them.
        let program_data = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".to_owned());
        let folder = Path::new(&program_data)
            .join(format!("devolutions-broker-test-{}", uuid::Uuid::new_v4()))
            .join("Modules");

        let error = verify_elevated_module_folder(&folder).unwrap_err();

        let message = format!("{error:#}");
        assert!(
            message.contains("nearest existing folder") && message.contains("is writable by non-administrators"),
            "unexpected error: {message}"
        );
    }

    // oracle: mutant refusing every missing module folder, or checking the nearest existing folder's entries
    #[test]
    fn missing_module_folder_only_administrators_can_create_is_accepted() {
        let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
        // The Windows folder holds entries users can write, such as its Temp folder, which a missing module folder doesn't depend on.
        let folder = Path::new(&system_root).join(r"NoSuchEdition\Modules");

        verify_elevated_module_folder(&folder)
            .expect("only administrators and TrustedInstaller can create folders in the Windows folder");
    }

    /// A folder under the Windows folder whose entries, like itself, only administrators and TrustedInstaller can change.
    const PROTECTED_SYSTEM_FOLDER: &str = r"System32\drivers\etc";

    #[test]
    fn everyone_writable_policy_file_is_rejected() {
        let temp = tempfile::NamedTempFile::new().unwrap();

        let everyone = Sid::from_well_known(WinWorldSid, None).unwrap();
        set_security(temp.path(), None, &[grant(GENERIC_ALL.0, everyone)]).unwrap();

        let file = File::open(temp.path()).unwrap();
        let result = verify_managed_policy_file_security(&file);

        assert!(result.is_err(), "everyone-writable policy file must be rejected");
    }

    #[test]
    fn system_owned_admin_only_policy_file_is_accepted() {
        let temp = tempfile::NamedTempFile::new().unwrap();
        let path = temp.path().canonicalize().unwrap();

        let admins = Sid::from_well_known(WinBuiltinAdministratorsSid, None).unwrap();

        // Setting the owner to Administrators requires an elevated token; skip otherwise.
        // The equivalent owner/DACL combinations are covered by the SDDL-based tests above.
        if set_security(&path, Some(&admins), &[]).is_err() {
            return;
        }

        let system = Sid::from_well_known(WinLocalSystemSid, None).unwrap();
        let users = Sid::from_well_known(windows::Win32::Security::WinBuiltinUsersSid, None).unwrap();
        set_security(
            &path,
            None,
            &[
                grant(GENERIC_ALL.0, system),
                grant(GENERIC_ALL.0, admins),
                grant(windows::Win32::Foundation::GENERIC_READ.0, users),
            ],
        )
        .unwrap();

        let file = OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
            .open(&path)
            .unwrap();

        verify_policy_file_path(&file, &path).expect("ordinary policy path must be accepted");
        verify_managed_policy_file_security(&file).expect("SYSTEM/Administrators-only policy file must be accepted");
    }

    #[test]
    fn policy_reparse_ancestor_is_rejected() {
        let temp = tempfile::tempdir().unwrap();
        let target = temp.path().join("target");
        std::fs::create_dir(&target).unwrap();
        let link = temp.path().join("link");
        std::os::windows::fs::symlink_dir(&target, &link).unwrap();

        let error = retain_policy_no_reparse_directory_chain(&link, "configured policy directory").unwrap_err();
        assert!(error.to_string().contains("reparse point"), "unexpected error: {error}");
    }

    #[test]
    fn chained_policy_reparse_destinations_are_rejected() {
        let temp = tempfile::tempdir().unwrap();
        let trusted_outer = temp.path().join("trusted-outer");
        let user_controlled = temp.path().join("user-controlled");
        let trusted_final = user_controlled.join("trusted-final");
        std::fs::create_dir(&trusted_outer).unwrap();
        std::fs::create_dir(&user_controlled).unwrap();
        std::fs::create_dir(&trusted_final).unwrap();

        let intermediate = trusted_outer.join("intermediate");
        std::os::windows::fs::symlink_dir(&user_controlled, &intermediate).unwrap();
        let configured = temp.path().join("configured");
        std::os::windows::fs::symlink_dir(&trusted_outer, &configured).unwrap();

        let escaped = configured.join("intermediate").join("trusted-final");
        let error = retain_policy_no_reparse_directory_chain(&escaped, "configured policy directory").unwrap_err();
        assert!(
            error.to_string().contains("reparse point") || error.to_string().contains("unexpected location"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn retained_policy_directory_chain_blocks_component_retargeting() {
        let temp = tempfile::tempdir().unwrap();
        let ancestor = temp.path().join("ancestor");
        let directory = ancestor.join("policy");
        std::fs::create_dir_all(&directory).unwrap();

        let handles = retain_policy_no_reparse_directory_chain(&directory, "configured policy directory").unwrap();
        let moved = temp.path().join("retargeted");
        assert!(std::fs::rename(&ancestor, &moved).is_err());

        drop(handles);
        std::fs::rename(&ancestor, &moved).expect("component can move after guards are dropped");
    }

    #[test]
    fn retained_policy_directory_handles_support_security_queries() {
        let temp = tempfile::tempdir().unwrap();
        let directory = temp.path().join("policy");
        std::fs::create_dir(&directory).unwrap();

        let handles = retain_policy_no_reparse_directory_chain(&directory, "configured policy directory").unwrap();
        for handle in &handles {
            security_state_digest(handle).expect("retained directory handle includes READ_CONTROL");
        }
    }

    #[test]
    fn policy_leaf_reparse_is_rejected() {
        let temp = tempfile::tempdir().unwrap();
        let target = temp.path().join("target.json");
        std::fs::write(&target, "{}").unwrap();
        let link = temp.path().join("policy.json");
        std::os::windows::fs::symlink_file(&target, &link).unwrap();
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
            .open(&link)
            .unwrap();

        let error = verify_policy_file_path(&file, &link).unwrap_err();
        assert!(error.to_string().contains("reparse point"), "unexpected error: {error}");
    }

    #[test]
    fn everyone_writable_executable_path_is_rejected() {
        let temp_dir = tempfile::tempdir().unwrap();
        let exe = temp_dir.path().join("fake.exe");
        std::fs::write(&exe, b"").unwrap();

        let everyone = Sid::from_well_known(WinWorldSid, None).unwrap();
        set_security(&exe, None, &[grant(GENERIC_ALL.0, everyone)]).unwrap();

        let error = verify_elevated_executable_security(&ServiceOpener, &exe, true).unwrap_err();
        assert!(
            error.to_string().contains("elevated package-manager executable"),
            "unexpected error: {error}"
        );
    }

    // oracle: mutant skipping the check of a configuration file that elevated runs read their sources from
    #[test]
    fn configuration_file_that_non_administrators_can_write_is_rejected() {
        let temp_dir = tempfile::tempdir().unwrap();
        // A short-name temporary path would fail the path comparison before the file is checked.
        let config = canonical_dir(temp_dir.path()).join("chocolatey.config");
        std::fs::write(&config, b"<chocolatey />").unwrap();

        let everyone = Sid::from_well_known(WinWorldSid, None).unwrap();
        set_security(&config, None, &[grant(GENERIC_ALL.0, everyone)]).unwrap();

        let error = verify_elevated_configuration_file(&ServiceOpener, &config, "test configuration file").unwrap_err();
        // The folder chain is user-owned too, so only a file-level error shows that the file itself was checked.
        let message = error.to_string();
        assert!(
            message.starts_with("test configuration file "),
            "unexpected error: {error:#}"
        );
        assert!(!message.contains("ancestor directory"), "unexpected error: {error:#}");
        assert!(!message.contains("another location"), "unexpected error: {error:#}");
    }

    // oracle: reference Windows `CreateFileW` sharing rules, which refuse an open that shares only reading while another handle has write access
    #[test]
    fn configuration_file_open_for_writing_elsewhere_is_rejected() {
        let temp_dir = tempfile::tempdir().unwrap();
        let config = canonical_dir(temp_dir.path()).join("chocolatey.config");
        std::fs::write(&config, b"<chocolatey />").unwrap();
        let _writer = OpenOptions::new().write(true).open(&config).unwrap();

        let error = verify_elevated_configuration_file(&ServiceOpener, &config, "test configuration file").unwrap_err();
        assert_eq!(error.to_string(), "failed to open test configuration file", "{error:#}");
        let os_error = error
            .root_cause()
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::raw_os_error);
        assert_eq!(os_error, i32::try_from(ERROR_SHARING_VIOLATION.0).ok(), "{error:#}");
    }

    // oracle: reference Windows `IoCheckShareAccess`, which checks sharing for an open that asks for execute access, and `CreateFileW` sharing rules, which refuse an open that doesn't share deleting while another handle has delete access
    // oracle: mutant opening the folders with only attribute and security access, which Windows exempts from sharing checks
    #[test]
    fn retained_folder_with_a_delete_handle_elsewhere_is_rejected() {
        let temp_dir = tempfile::tempdir().unwrap();
        let folder = canonical_dir(temp_dir.path());
        let _deleter = OpenOptions::new()
            .access_mode(DELETE.0)
            .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
            .open(&folder)
            .unwrap();

        let error = retain_ancestor_directories(
            Some(&folder),
            TrustedWriters::AdminOrTrustedInstaller,
            PARENT_DIRECTORY_TAMPER_MASK,
            "test folder",
        )
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            format!("failed to open test folder ancestor directory '{}'", folder.display()),
            "{error:#}"
        );
        let os_error = error
            .root_cause()
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::raw_os_error);
        assert_eq!(os_error, i32::try_from(ERROR_SHARING_VIOLATION.0).ok(), "{error:#}");
    }

    // oracle: mutant checking the target of a link while the package manager opens the configuration by the original path, whose link a user may retarget
    #[test]
    fn configuration_path_through_a_link_is_rejected() {
        let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
        let temp_dir = tempfile::tempdir().unwrap();
        let link = temp_dir.path().join("config");
        std::os::windows::fs::symlink_dir(Path::new(&system_root).join("System32"), &link).unwrap();

        let error = verify_elevated_configuration_file(&ServiceOpener, &link.join("cmd.exe"), "test file").unwrap_err();
        assert!(
            error.to_string().contains("another location"),
            "unexpected error: {error:#}"
        );
    }

    // oracle: mutant rejecting a configuration file only administrators can write
    #[test]
    fn protected_system32_file_is_accepted_as_configuration() {
        let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
        let system32 = Path::new(&system_root).join("System32");

        verify_elevated_configuration_file(&ServiceOpener, &system32.join("cmd.exe"), "test file")
            .expect("a protected System32 file must be accepted");
    }

    #[test]
    fn missing_executable_path_is_rejected() {
        let temp = tempfile::tempdir().unwrap();
        let missing = temp.path().join("does-not-exist.exe");

        let error = verify_elevated_executable_security(&ServiceOpener, &missing, true).unwrap_err();
        assert!(
            error.to_string().contains("failed to open"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn non_elevated_executable_is_not_verified() {
        let temp_dir = tempfile::tempdir().unwrap();
        let exe = temp_dir.path().join("fake.exe");
        std::fs::write(&exe, b"").unwrap();

        let guard = verify_elevated_executable_security(&ServiceOpener, &exe, false).unwrap();
        assert!(guard.is_none(), "no guard is produced for non-elevated executions");
    }

    #[test]
    fn protected_system32_executable_is_accepted_for_elevated_execution() {
        // Exercises the full chain on a real Windows-protected binary: TrustedInstaller
        // ownership and write ACEs on the file, plus the ancestor-directory walk over
        // System32, Windows, and the drive root.
        let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
        let cmd = Path::new(&system_root).join("System32").join("cmd.exe");

        let guard = verify_elevated_executable_security(&ServiceOpener, &cmd, true)
            .expect("a protected System32 executable must be accepted")
            .expect("a guard must be produced for elevated executions");

        assert!(guard.path().is_absolute());
        assert!(
            guard.path().ends_with("cmd.exe"),
            "unexpected final path: {}",
            guard.path().display()
        );
        assert!(
            !guard.path().to_string_lossy().starts_with(r"\\?\"),
            "final path must be in plain Win32 form: {}",
            guard.path().display()
        );
    }

    fn system32_volume_path() -> PathBuf {
        let system32 = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap()
            .join("System32");
        resolve_directory(&system32).unwrap().volume_path
    }

    #[test]
    fn resolving_a_missing_path_or_a_file_fails() {
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §inventory
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("file");
        std::fs::write(&file, b"x").unwrap();

        assert!(resolve_directory(&dir.path().join("missing")).is_err());
        assert!(resolve_directory(&file).is_err());
        let resolved = resolve_directory(dir.path()).unwrap();
        assert!(
            resolved.volume_path.to_string_lossy().starts_with(r"\\?\Volume{"),
            "{}",
            resolved.volume_path.display()
        );
    }

    // oracle: reference the DACLs Windows gives `%SystemRoot%\System32` and a user's temporary directory
    #[test]
    fn system32_is_a_machine_directory_but_a_user_directory_is_not() {
        assert!(open_machine_directory(&system32_volume_path()).is_ok());
        let system32 = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap()
            .join("System32");
        assert!(
            open_machine_directory(&system32).is_err(),
            "a drive-letter path is not a volume GUID path"
        );

        let dir = tempfile::tempdir().unwrap();
        let resolved = resolve_directory(dir.path()).unwrap();
        assert!(open_machine_directory(&resolved.volume_path).is_err());
        assert!(
            open_machine_directory(&resolved.path).is_err(),
            "a drive-letter path is not a volume path"
        );
    }

    // oracle: reference the DACLs Windows gives `%SystemRoot%\System32` and the files it holds
    #[test]
    fn machine_directory_entries_are_checked_by_kind_name_and_size() {
        let system32 = open_machine_directory(&system32_volume_path()).unwrap();

        assert!(system32.contains(&["kernel32.dll"], true));
        assert!(!system32.contains(&["kernel32.dll"], false));
        assert!(system32.contains(&["drivers"], false));
        assert!(!system32.contains(&["drivers"], true));
        assert!(!system32.contains(&["missing.dll"], true));
        assert!(!system32.contains(&["..", "System32", "kernel32.dll"], true));
        assert!(!system32.contains(&[r"drivers\etc"], false));
        assert!(system32.read(&["kernel32.dll"], 16).is_err());
        assert!(system32.read(&["drivers", "etc", "hosts"], 1 << 20).is_ok());
    }
}
