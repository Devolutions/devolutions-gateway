//! Package broker pipe client authentication.
//!
//! After opening the pipe-reported process ID, the broker retains that process and the file
//! object backing its main image, then verifies the file's signature and trusted-writer security.
//! Policy replacement additionally requires an elevated Administrators token.
//! These checks do not attest runtime memory integrity or historical file permissions.
//! They also cannot prove which process instance owned the pipe before the initial process open.

use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::os::windows::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use anyhow::{Context as _, bail};
use devolutions_agent_shared::windows::code_signing::validate_devolutions_authenticode_signature_for_file;
use now_policy_api::{CancelRequest, ClientContext, PackageRequest, StatusRequest};
use tokio::net::windows::named_pipe::NamedPipeServer;
use tracing::{debug, warn};
use widestring::U16CString;
use win_api_wrappers::identity::account::{get_username, lookup_account_by_name};
use win_api_wrappers::identity::sid::Sid;
use win_api_wrappers::process::Process;
use win_api_wrappers::token::Token;
use windows::Win32::Foundation::{GENERIC_READ, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows::Win32::Security::Authentication::Identity::NameSamCompatible;
use windows::Win32::Security::{TOKEN_DUPLICATE, TOKEN_QUERY, WinBuiltinAdministratorsSid};
use windows::Win32::Storage::FileSystem::{FILE_EXECUTE, FILE_READ_ATTRIBUTES, FILE_SHARE_READ};
use windows::Win32::System::Threading::{
    PROCESS_ACCESS_RIGHTS, PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ,
};

use crate::policy_security::{RetainedExecutableSecurity, is_plain_local_drive_path};

const PROCESS_SYNCHRONIZE: PROCESS_ACCESS_RIGHTS = PROCESS_ACCESS_RIGHTS(0x0010_0000);
const PROCESS_IDENTITY_ACCESS: PROCESS_ACCESS_RIGHTS = PROCESS_ACCESS_RIGHTS(
    PROCESS_QUERY_INFORMATION.0 | PROCESS_QUERY_LIMITED_INFORMATION.0 | PROCESS_VM_READ.0 | PROCESS_SYNCHRONIZE.0,
);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ProcessInstanceIdentity {
    process_id: u32,
    creation_time: SystemTime,
}

#[derive(Clone, Copy)]
enum ExecutableSecurityMode {
    Enforce,
    IdentityOnly,
    #[cfg(test)]
    Skip,
}

#[derive(Clone, Debug)]
pub(crate) struct PipeClient {
    process_id: u32,
    process_creation_time: SystemTime,
    process: Option<Arc<Process>>,
    executable_path: PathBuf,
    executable_file: Option<Arc<File>>,
    executable_security: Option<Arc<RetainedExecutableSecurity>>,
    /// Security identifier of the pipe client process token user, captured at connect.
    user_sid: Sid,
    /// Session of the pipe client process token, captured at connect.
    session_id: u32,
    /// Actual connected process token elevation, captured at connect.
    is_elevated: bool,
    /// Enabled built-in Administrators membership, captured at connect.
    is_administrator: bool,
    /// Impersonation token of the client process, used to open client-supplied paths
    /// with the client's identity and device map instead of the broker's.
    impersonation_token: Option<Arc<Token>>,
}

impl PipeClient {
    pub(crate) fn from_process_id_for_identity(process_id: u32) -> anyhow::Result<Self> {
        let process = Arc::new(
            Process::get_by_pid(process_id, PROCESS_IDENTITY_ACCESS)
                .with_context(|| format!("failed to open UniGetUI endpoint owner process {process_id}"))?,
        );
        Self::from_process(
            process_instance_identity(process_id, &process)?,
            process,
            ExecutableSecurityMode::IdentityOnly,
        )
    }

    /// Captures the identity of the process on the other end of a connected pipe instance.
    ///
    /// Retains the process and main-image file handles, then rechecks the reported process ID,
    /// retained process liveness, and creation time during capture.
    /// This cannot close the interval before the initial process handle is opened.
    /// This unauthenticated capture blocks on process and local-filesystem work, so callers
    /// must keep it off the accept loop and bound it with a connection permit.
    /// Account-name resolution remains deferred because it may contact a domain controller.
    pub(crate) fn from_connected_pipe(server: &NamedPipeServer) -> anyhow::Result<Self> {
        Self::from_pipe_client_process(&|| connected_pipe_client_process_id(server))
    }

    /// Captures the identity of the process on the other end of a connected pipe instance, as
    /// [`PipeClient::from_connected_pipe`] does, for a caller that does not lend the pipe for the whole capture.
    ///
    /// `client_process_id` reads the id of that process from the pipe, with [`connected_pipe_client_process_id`].
    /// The capture asks the pipe nothing else, and calls it once as it starts and once more before it returns.
    pub(crate) fn from_pipe_client_process(
        client_process_id: &dyn Fn() -> anyhow::Result<u32>,
    ) -> anyhow::Result<Self> {
        let process_id = client_process_id().context("failed to query pipe client process id")?;
        let process = Arc::new(
            Process::get_by_pid(process_id, PROCESS_IDENTITY_ACCESS)
                .with_context(|| format!("failed to open pipe client process {process_id}"))?,
        );
        Self::ensure_process_active(process_id, &process)?;
        let process_instance = process_instance_identity(process_id, &process)?;
        let client = Self::from_process(process_instance, Arc::clone(&process), ExecutableSecurityMode::Enforce)?;
        let confirmed_process_id = client_process_id().context("failed to confirm pipe client process id")?;
        if confirmed_process_id != process_id {
            bail!("pipe client process changed while its identity was captured");
        }
        Self::ensure_process_active(process_id, &process)?;
        let confirmation = Process::get_by_pid(process_id, PROCESS_IDENTITY_ACCESS)
            .with_context(|| format!("failed to reopen pipe client process {process_id}"))?;
        ensure_same_process_instance(process_instance, process_instance_identity(process_id, &confirmation)?)?;
        Ok(client)
    }

    fn ensure_process_active(process_id: u32, process: &Process) -> anyhow::Result<()> {
        match process
            .wait(Some(0))
            .with_context(|| format!("failed to query pipe client process {process_id} state"))?
        {
            WAIT_TIMEOUT => Ok(()),
            WAIT_OBJECT_0 => bail!("pipe client process {process_id} exited while its identity was captured"),
            status => bail!("unexpected wait status {status:?} for pipe client process {process_id}"),
        }
    }

    #[cfg(test)]
    fn from_process_id(process_id: u32) -> anyhow::Result<Self> {
        let process = Arc::new(
            Process::get_by_pid(process_id, PROCESS_IDENTITY_ACCESS)
                .with_context(|| format!("failed to open pipe client process {process_id}"))?,
        );
        Self::from_process(
            process_instance_identity(process_id, &process)?,
            process,
            ExecutableSecurityMode::Skip,
        )
    }

    #[cfg(test)]
    fn from_process_id_with_security(process_id: u32) -> anyhow::Result<Self> {
        let process = Arc::new(
            Process::get_by_pid(process_id, PROCESS_IDENTITY_ACCESS)
                .with_context(|| format!("failed to open pipe client process {process_id}"))?,
        );
        Self::from_process(
            process_instance_identity(process_id, &process)?,
            process,
            ExecutableSecurityMode::Enforce,
        )
    }

    fn from_process(
        process_instance: ProcessInstanceIdentity,
        process: Arc<Process>,
        executable_security_mode: ExecutableSecurityMode,
    ) -> anyhow::Result<Self> {
        let process_id = process_instance.process_id;
        let token = process
            .token(TOKEN_QUERY | TOKEN_DUPLICATE)
            .with_context(|| format!("failed to open pipe client process {process_id} token"))?;
        let executable_path = process
            .exe_path()
            .with_context(|| format!("failed to query pipe client process {process_id} executable path"))?;
        let (_image_address, mapped_executable_path) = process
            .main_image_mapped_path()
            .with_context(|| format!("failed to query pipe client process {process_id} mapped executable image"))?;
        if !crate::policy_security::is_local_volume_device_path(&mapped_executable_path) {
            bail!("pipe client process {process_id} mapped executable is not on a supported local volume");
        }
        let executable_file = Arc::new(open_native_executable_file(&mapped_executable_path).with_context(|| {
            format!(
                "failed to retain pipe client process {process_id} mapped executable '{}'",
                executable_path.display()
            )
        })?);
        process.verify_image_file_mapping(&executable_file).with_context(|| {
            format!("pipe client process {process_id} mapped executable file does not match its image")
        })?;
        let executable_security = match executable_security_mode {
            ExecutableSecurityMode::Enforce => Some(Arc::new(
                crate::policy_security::verify_retained_executable_security(
                    &executable_file,
                    "package broker pipe client executable",
                )
                .with_context(|| {
                    format!(
                        "pipe client process {process_id} executable '{}' failed trusted-writer security validation",
                        executable_path.display()
                    )
                })?,
            )),
            ExecutableSecurityMode::IdentityOnly => None,
            #[cfg(test)]
            ExecutableSecurityMode::Skip => None,
        };
        let user_sid = token
            .sid_and_attributes()
            .with_context(|| format!("failed to query pipe client process {process_id} token user"))?
            .sid;
        let session_id = token
            .session_id()
            .with_context(|| format!("failed to query pipe client process {process_id} token session"))?;
        let is_elevated = token
            .is_elevated()
            .with_context(|| format!("failed to query pipe client process {process_id} token elevation"))?;
        let administrators_sid =
            Sid::from_well_known(WinBuiltinAdministratorsSid, None).context("resolve Administrators SID")?;
        let is_administrator = token
            .is_member(&administrators_sid)
            .with_context(|| format!("failed to query pipe client process {process_id} Administrators membership"))?;
        let impersonation_token = Arc::new(
            crate::impersonation::impersonation_token(&token)
                .with_context(|| format!("failed to prepare pipe client process {process_id} token"))?,
        );
        process
            .verify_image_file_mapping(&executable_file)
            .with_context(|| format!("pipe client process {process_id} executable image changed during capture"))?;

        Ok(Self {
            process_id,
            process_creation_time: process_instance.creation_time,
            process: Some(process),
            executable_path,
            executable_file: Some(executable_file),
            executable_security,
            user_sid,
            session_id,
            is_elevated,
            is_administrator,
            impersonation_token: Some(impersonation_token),
        })
    }

    #[cfg(test)]
    pub(crate) fn from_current_process() -> anyhow::Result<Self> {
        Self::from_process_id(std::process::id())
    }

    #[cfg(test)]
    pub(crate) fn test_with_authority(is_elevated: bool, is_administrator: bool) -> anyhow::Result<Self> {
        let mut client = Self::from_current_process()?;
        client.is_elevated = is_elevated;
        client.is_administrator = is_administrator;
        Ok(client)
    }

    /// Security identifier of the authenticated pipe client user, captured at connect.
    pub(crate) fn user_sid(&self) -> &Sid {
        &self.user_sid
    }

    pub(crate) fn process_id(&self) -> u32 {
        self.process_id
    }

    /// Session of the authenticated pipe client, captured at connect.
    pub(crate) fn session_id(&self) -> u32 {
        self.session_id
    }

    pub(crate) fn executable_path(&self) -> &Path {
        &self.executable_path
    }

    /// Creation time of the retained process, which tells a process instance from a recycled process ID.
    pub(crate) fn process_creation_time(&self) -> SystemTime {
        self.process_creation_time
    }

    pub(crate) fn display_name(&self) -> anyhow::Result<String> {
        let token = self
            .impersonation_token
            .as_ref()
            .context("pipe client impersonation token is not retained")?;
        let _impersonation = token.impersonate().context("failed to impersonate process token")?;
        Ok(get_username(NameSamCompatible)
            .context("failed to resolve process account name")?
            .to_string_lossy())
    }

    pub(crate) fn ensure_process_instance(&self) -> anyhow::Result<()> {
        self.validate_process_instance()
    }

    pub(crate) fn validate_identity_signature(&self) -> anyhow::Result<()> {
        self.validate_process_instance()?;
        let process = self.process.as_ref().context("process handle is not retained")?;
        let executable_file = self
            .executable_file
            .as_deref()
            .context("process executable handle is not retained")?;
        process.verify_image_file_mapping(executable_file)?;
        validate_devolutions_authenticode_signature_for_file(&self.executable_path, executable_file)?;
        process.verify_image_file_mapping(executable_file)?;
        self.validate_process_instance()
    }

    pub(crate) fn is_elevated_administrator(&self) -> bool {
        self.is_elevated && self.is_administrator
    }

    pub(crate) fn is_elevated(&self) -> bool {
        self.is_elevated
    }

    pub(crate) fn validate_request(
        &self,
        request: &PackageRequest,
        skip_signature_validation: bool,
    ) -> anyhow::Result<()> {
        self.validate_connection(skip_signature_validation)?;
        self.validate_client_context(&request.client)
    }

    pub(crate) fn validate_status_request(
        &self,
        request: &StatusRequest,
        skip_signature_validation: bool,
    ) -> anyhow::Result<()> {
        self.validate_connection(skip_signature_validation)?;
        self.validate_client_context(&request.client)
    }

    pub(crate) fn validate_cancel_request(
        &self,
        request: &CancelRequest,
        skip_signature_validation: bool,
    ) -> anyhow::Result<()> {
        self.validate_connection(skip_signature_validation)?;
        self.validate_client_context(&request.client)
    }

    fn validate_client_context(&self, client: &ClientContext) -> anyhow::Result<()> {
        self.validate_effective_user(&client.effective_user)?;
        self.validate_executable_path(&client.client_executable_path)
    }

    pub(crate) fn validate_connection(&self, skip_signature_validation: bool) -> anyhow::Result<()> {
        self.validate_process_instance()?;
        if skip_signature_validation {
            warn!("DEBUG MODE: Skipping package broker client signature validation");
            return Ok(());
        }

        self.executable_security
            .as_ref()
            .context("pipe client executable trusted-writer security guard is not retained")?;
        let executable_file = self
            .executable_file
            .as_deref()
            .context("pipe client executable handle is not retained")?;
        let thumbprint = validate_devolutions_authenticode_signature_for_file(&self.executable_path, executable_file)?;

        debug!(
            process_id = self.process_id,
            process_creation_time = ?self.process_creation_time,
            executable = %self.executable_path.display(),
            certificate_thumbprint = %thumbprint,
            "Package broker pipe client authenticated"
        );

        Ok(())
    }

    fn validate_process_instance(&self) -> anyhow::Result<()> {
        let Some(process) = &self.process else {
            return Ok(());
        };

        Self::ensure_process_active(self.process_id, process)?;
        ensure_same_process_instance(
            ProcessInstanceIdentity {
                process_id: self.process_id,
                creation_time: self.process_creation_time,
            },
            process_instance_identity(self.process_id, process)?,
        )
    }

    /// Validate that the request's `effective_user` denotes the authenticated pipe client user.
    ///
    /// The name is resolved to a SID and compared against the SID captured at connect,
    /// so distinct accounts sharing the same name (e.g. `MACHINE\alice` vs `DOMAIN\alice`)
    /// cannot be confused with one another.
    fn validate_effective_user(&self, effective_user: &str) -> anyhow::Result<()> {
        let requested_sid = resolve_account_sid(effective_user)
            .with_context(|| format!("failed to resolve request effective_user '{effective_user}'"))?;

        if requested_sid == self.user_sid {
            return Ok(());
        }

        // Resolve the client account name lazily, only on this rare error path; doing it at
        // connect time would be unauthenticated work triggerable by a connection flood.
        let client_account = self
            .user_sid
            .lookup_account(None)
            .map(|account| {
                format!(
                    "{}\\{}",
                    account.domain_name.to_string_lossy(),
                    account.name.to_string_lossy()
                )
            })
            .unwrap_or_else(|_| String::from("<unresolved>"));

        bail!(
            "pipe client user '{}' ({}) does not match request effective_user '{}' ({})",
            client_account,
            self.user_sid,
            effective_user,
            requested_sid
        )
    }

    /// Match the request's executable path against the captured process image path.
    ///
    /// The path must be a plain local drive path, checked before any I/O. It is first compared
    /// as text with the captured and final image paths. Otherwise it is opened for attribute
    /// reads while impersonating the pipe client, never with the broker's identity, and must be
    /// the retained image file on a local disk volume.
    fn validate_executable_path(&self, requested_executable_path: &str) -> anyhow::Result<()> {
        if !is_plain_local_drive_path(requested_executable_path) {
            bail!("request client executable path is not a plain local drive path");
        }

        let requested_path = Path::new(requested_executable_path);
        if crate::policy_security::windows_paths_equal(requested_path, &self.executable_path) {
            return Ok(());
        }

        // Also accept the normalized final path of the retained image, which resolves short names.
        if let Some(executable_file) = &self.executable_file {
            let final_path = crate::policy_security::final_path_from_handle(executable_file)
                .context("failed to query retained pipe client executable final path")?;
            if crate::policy_security::windows_paths_equal(requested_path, &final_path) {
                return Ok(());
            }

            // Other spellings, such as paths through substituted drives, junctions, or mounted folders,
            // are resolved with the client's own identity and device map, never the broker's.
            if let Some(token) = &self.impersonation_token
                && opens_as_retained_image(token, requested_path, executable_file)?
            {
                return Ok(());
            }
        }

        bail!(
            "pipe client executable '{}' does not match request client executable '{}'",
            self.executable_path.display(),
            requested_executable_path
        )
    }
}

/// Looks up the token user of the process on the other end of a connected pipe instance.
///
/// This lookup is cheap, so per-user admission can run before [`PipeClient::from_connected_pipe`]
/// performs the full identity capture.
pub(crate) fn connected_pipe_client_user_sid(server: &NamedPipeServer) -> anyhow::Result<Sid> {
    let process_id = connected_pipe_client_process_id(server).context("failed to query pipe client process id")?;
    let process = Process::get_by_pid(process_id, PROCESS_QUERY_LIMITED_INFORMATION)
        .with_context(|| format!("failed to open pipe client process {process_id}"))?;
    let user_sid = process
        .token(TOKEN_QUERY)
        .with_context(|| format!("failed to open pipe client process {process_id} token"))?
        .sid_and_attributes()
        .with_context(|| format!("failed to query pipe client process {process_id} token user"))?
        .sid;

    Ok(user_sid)
}

/// Reads the id of the process on the other end of a connected pipe instance.
pub(crate) fn connected_pipe_client_process_id(server: &NamedPipeServer) -> anyhow::Result<u32> {
    use std::os::windows::io::AsRawHandle as _;

    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::Pipes::GetNamedPipeClientProcessId;

    let mut process_id = 0u32;
    let handle = HANDLE(server.as_raw_handle());

    // SAFETY: `server` is a connected named-pipe server instance and the process id
    // output pointer is valid for the duration of the call.
    unsafe { GetNamedPipeClientProcessId(handle, &mut process_id) }?;

    Ok(process_id)
}

fn process_instance_identity(process_id: u32, process: &Process) -> anyhow::Result<ProcessInstanceIdentity> {
    Ok(ProcessInstanceIdentity {
        process_id,
        creation_time: process
            .creation_time()
            .with_context(|| format!("failed to query pipe client process {process_id} creation time"))?,
    })
}

fn ensure_same_process_instance(
    expected: ProcessInstanceIdentity,
    actual: ProcessInstanceIdentity,
) -> anyhow::Result<()> {
    if expected != actual {
        bail!("pipe client process instance changed while its identity was captured");
    }
    Ok(())
}

fn open_executable_file(path: &Path) -> anyhow::Result<File> {
    OpenOptions::new()
        .access_mode(GENERIC_READ.0 | FILE_READ_ATTRIBUTES.0 | FILE_EXECUTE.0)
        .share_mode(FILE_SHARE_READ.0)
        .open(path)
        .context("failed to open executable without write or delete sharing")
}

fn open_native_executable_file(native_path: &Path) -> anyhow::Result<File> {
    let mut global_root_path = OsString::from(r"\\?\GLOBALROOT");
    global_root_path.push(native_path.as_os_str());
    open_executable_file(Path::new(&global_root_path))
}

/// Open `requested_path` as the pipe client and check that it is the retained image file.
///
/// The file is opened for attribute reads only, and must be on a local disk volume.
fn opens_as_retained_image(token: &Token, requested_path: &Path, retained: &File) -> anyhow::Result<bool> {
    use windows::Win32::Storage::FileSystem::{FILE_SHARE_DELETE, FILE_SHARE_WRITE};

    let requested = {
        let _impersonation =
            crate::impersonation::ThreadImpersonation::enter(token).context("failed to impersonate the pipe client")?;
        OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES.0)
            .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0)
            .open(requested_path)
    };
    let Ok(requested) = requested else {
        return Ok(false);
    };

    if crate::policy_security::verify_local_volume_file(&requested).is_err() {
        return Ok(false);
    }

    let requested_identity = crate::policy_security::file_identity(&requested)
        .context("failed to query request client executable identity")?;
    let retained_identity = crate::policy_security::file_identity(retained)
        .context("failed to query retained pipe client executable identity")?;

    Ok(requested_identity == retained_identity)
}

/// Resolve an account name (`DOMAIN\user` or `user`) to its security identifier.
fn resolve_account_sid(account_name: &str) -> anyhow::Result<Sid> {
    let account_name = U16CString::from_str(account_name).context("account name contains an interior NUL character")?;
    let account = lookup_account_by_name(&account_name).context("failed to look up account by name")?;
    Ok(account.sid.clone())
}

#[cfg(test)]
mod tests {
    use windows::Win32::Security::{WinLocalSystemSid, WinWorldSid};
    use windows::Win32::Storage::FileSystem::FILE_ID_INFO;

    use super::*;

    /// Queries the volume serial number and 128-bit file ID uniquely identifying the file.
    fn file_id(path: &Path) -> anyhow::Result<FILE_ID_INFO> {
        use windows::Win32::Storage::FileSystem::{FILE_SHARE_DELETE, FILE_SHARE_WRITE};

        let file = OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES.0)
            .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0)
            .open(path)?;

        file_id_from_handle(&file)
    }

    fn file_id_from_handle(file: &File) -> anyhow::Result<FILE_ID_INFO> {
        use std::os::windows::io::AsRawHandle as _;

        use windows::Win32::Foundation::HANDLE;
        use windows::Win32::Storage::FileSystem::{FileIdInfo, GetFileInformationByHandleEx};

        let mut info = FILE_ID_INFO::default();
        let info_size = u32::try_from(size_of::<FILE_ID_INFO>()).expect("FILE_ID_INFO size fits in u32");

        // SAFETY: `file` is an open file handle, and the output pointer points to a
        // properly sized FILE_ID_INFO valid for the duration of the call.
        unsafe {
            GetFileInformationByHandleEx(
                HANDLE(file.as_raw_handle()),
                FileIdInfo,
                (&raw mut info).cast(),
                info_size,
            )
        }?;

        Ok(info)
    }

    fn same_file(left: &FILE_ID_INFO, right: &FILE_ID_INFO) -> bool {
        left.VolumeSerialNumber == right.VolumeSerialNumber && left.FileId.Identifier == right.FileId.Identifier
    }

    fn system_sid() -> Sid {
        Sid::from_well_known(WinLocalSystemSid, None).expect("well-known SYSTEM SID")
    }

    /// Host-localized (domain, name) for the LocalSystem account.
    fn system_account_names() -> (String, String) {
        let account = system_sid().lookup_account(None).expect("SYSTEM account lookup");
        (account.domain_name.to_string_lossy(), account.name.to_string_lossy())
    }

    /// Host-localized unqualified name for the Everyone (World) group.
    fn everyone_account_name() -> String {
        Sid::from_well_known(WinWorldSid, None)
            .expect("well-known Everyone SID")
            .lookup_account(None)
            .expect("Everyone account lookup")
            .name
            .to_string_lossy()
    }

    fn system_client() -> PipeClient {
        PipeClient {
            process_id: 0,
            process_creation_time: SystemTime::UNIX_EPOCH,
            process: None,
            executable_path: PathBuf::new(),
            executable_file: None,
            executable_security: None,
            user_sid: system_sid(),
            session_id: 1,
            is_elevated: true,
            is_administrator: true,
            impersonation_token: None,
        }
    }

    #[test]
    fn mismatched_process_creation_time_is_rejected() {
        let expected = ProcessInstanceIdentity {
            process_id: 42,
            creation_time: SystemTime::UNIX_EPOCH,
        };
        let actual = ProcessInstanceIdentity {
            process_id: 42,
            creation_time: SystemTime::UNIX_EPOCH + std::time::Duration::from_nanos(100),
        };

        ensure_same_process_instance(expected, actual)
            .expect_err("a recycled PID with a different creation time must be rejected");
    }

    #[test]
    fn exited_process_cannot_supply_executable_identity() {
        let mut child = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-Command", "exit 0"])
            .spawn()
            .expect("start short-lived child");
        let process_id = child.id();
        let process = Process::get_by_pid(process_id, PROCESS_IDENTITY_ACCESS).expect("open child while it is running");
        child.wait().expect("wait for child");

        let error = PipeClient::ensure_process_active(process_id, &process)
            .expect_err("an exited process cannot authenticate a connected pipe client");
        assert!(error.to_string().contains("exited while its identity was captured"));
    }

    #[test]
    fn pipe_client_retains_process_handle_and_rejects_exit() {
        let mut child = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-Command", "Start-Sleep -Seconds 30"])
            .spawn()
            .expect("start child");
        let client = PipeClient::from_process_id(child.id()).expect("capture child identity");
        assert!(
            client.process.is_some(),
            "the exact authenticated process handle must be retained"
        );

        child.kill().expect("terminate child");
        child.wait().expect("wait for child");

        client
            .validate_process_instance()
            .expect_err("an inherited pipe cannot outlive the authenticated process");
    }

    fn client_user_sid() -> Sid {
        system_client().user_sid
    }

    #[test]
    fn resolve_account_sid_resolves_qualified_name() {
        let (domain, name) = system_account_names();
        let sid = resolve_account_sid(&format!("{domain}\\{name}")).expect("SYSTEM account should resolve");
        assert_eq!(sid, system_sid());
    }

    #[test]
    fn resolve_account_sid_resolves_unqualified_name() {
        let (_, name) = system_account_names();
        let sid = resolve_account_sid(&name).expect("SYSTEM account should resolve");
        assert_eq!(sid, system_sid());
    }

    #[test]
    fn resolve_account_sid_rejects_unknown_account() {
        assert!(resolve_account_sid("no-such-domain\\no-such-user-a2f6").is_err());
    }

    #[test]
    fn validate_effective_user_accepts_matching_sid() {
        let (domain, name) = system_account_names();
        assert!(
            system_client()
                .validate_effective_user(&format!("{domain}\\{name}"))
                .is_ok()
        );
    }

    #[test]
    fn validate_effective_user_rejects_different_account() {
        // The Everyone group resolves to a different SID than the SYSTEM caller.
        assert!(
            system_client()
                .validate_effective_user(&everyone_account_name())
                .is_err()
        );
    }

    #[test]
    fn file_id_matches_same_file_through_different_paths() {
        let exe = std::env::current_exe().expect("current exe");
        let direct = file_id(&exe).expect("file id via direct path");

        // Build an equivalent path with different casing and a redundant `.` component.
        let mut alternate = exe.parent().expect("exe parent").join(".");
        alternate.push(exe.file_name().expect("exe file name").to_ascii_uppercase());
        let alternate = file_id(&alternate).expect("file id via alternate path");

        assert!(same_file(&direct, &alternate));
    }

    #[test]
    fn file_id_differs_for_distinct_files() {
        let exe = std::env::current_exe().expect("current exe");
        let exe_id = file_id(&exe).expect("exe file id");

        let temp = std::env::temp_dir().join(format!("dgw-agent-file-id-test-{}", std::process::id()));
        std::fs::write(&temp, b"file identity test").expect("write temp file");
        let temp_id = file_id(&temp).expect("temp file id");
        std::fs::remove_file(&temp).expect("remove temp file");

        assert!(!same_file(&exe_id, &temp_id));
    }

    fn current_exe_client() -> PipeClient {
        PipeClient {
            executable_path: std::env::current_exe().expect("current exe"),
            ..system_client()
        }
    }

    #[test]
    fn plain_local_drive_path_shape() {
        for path in [
            r"C:\Program Files\Devolutions\client.exe",
            r"z:\client.exe",
            r"C:\Données\client.exe",
        ] {
            assert!(is_plain_local_drive_path(path), "{path}");
        }

        for path in [
            "",
            r"C:",
            r"C:\",
            r"C:client.exe",
            r"\client.exe",
            r"client.exe",
            r"..\client.exe",
            r"\\server\share\client.exe",
            r"\\server@80\share\client.exe",
            r"\\server@SSL\DavWWWRoot\client.exe",
            r"\\?\C:\client.exe",
            r"\\?\UNC\server\share\client.exe",
            r"\\.\C:\client.exe",
            r"\\.\pipe\client",
            r"\??\C:\client.exe",
            r"\??\UNC\server\share\client.exe",
            r"//server/share/client.exe",
            r"C:/client.exe",
            r"C:\dir/client.exe",
            r"C:\client.exe:stream",
            r"C:\client.exe::$DATA",
            "C:\\client.exe\0",
            "C:\\client\n.exe",
            r"1:\client.exe",
        ] {
            assert!(!is_plain_local_drive_path(path), "{path:?}");
        }
    }

    #[test]
    fn executable_path_rejects_non_local_shapes_before_io() {
        let client = current_exe_client();
        for path in [
            r"\\server\share\client.exe",
            r"\\server@80\share\client.exe",
            r"\\?\UNC\server\share\client.exe",
            r"\\.\C:\client.exe",
            r"\??\C:\client.exe",
            r"C:\client.exe:stream",
            r"C:client.exe",
        ] {
            let error = client
                .validate_executable_path(path)
                .expect_err("non-local executable path shapes must be rejected");
            assert!(
                error.to_string().contains("not a plain local drive path"),
                "unexpected error for {path}: {error:#}"
            );
        }
    }

    #[test]
    fn executable_path_accepts_captured_path_case_insensitively() {
        let client = current_exe_client();
        let requested = client.executable_path.to_str().expect("UTF-8 exe path").to_uppercase();
        client
            .validate_executable_path(&requested)
            .expect("the captured path must match regardless of case");
    }

    #[test]
    fn executable_path_without_client_identity_only_matches_text() {
        let client = current_exe_client();
        let exe = &client.executable_path;
        let mut alternate = exe.parent().expect("exe parent").join(".");
        alternate.push(exe.file_name().expect("exe file name"));
        let error = client
            .validate_executable_path(alternate.to_str().expect("UTF-8 exe path"))
            .expect_err("without a client identity, only the captured or final image path may match");
        assert!(error.to_string().contains("does not match"), "{error:#}");
    }

    /// A client captured from the current process, with its retained image and impersonation token.
    fn captured_current_process_client() -> PipeClient {
        let client = PipeClient::from_current_process().expect("capture current process");
        assert!(client.impersonation_token.is_some());
        client
    }

    #[test]
    fn executable_path_accepts_equivalent_spellings_opened_as_the_client() {
        let client = captured_current_process_client();
        let exe = client.executable_path.clone();

        let mut dotted = exe.parent().expect("exe parent").join(".");
        dotted.push(exe.file_name().expect("exe file name"));
        client
            .validate_executable_path(dotted.to_str().expect("UTF-8 path"))
            .expect("a '.' spelling of the client image must match");

        let root = tempfile::tempdir().expect("create junction test directory");
        let junction = root.path().join("client-dir");
        create_directory_junction(&junction, exe.parent().expect("exe parent"));
        client
            .validate_executable_path(
                junction
                    .join(exe.file_name().expect("exe file name"))
                    .to_str()
                    .expect("UTF-8 path"),
            )
            .expect("a path through a junction to the client image must match");
        crate::impersonation::tests::assert_thread_not_impersonating();
        std::fs::remove_dir(&junction).expect("remove junction");
    }

    #[test]
    fn executable_path_accepts_a_substituted_drive_opened_as_the_client() {
        let client = captured_current_process_client();
        let exe = client.executable_path.clone();
        let Some(drive) = ('P'..='Y')
            .rev()
            .find(|letter| !Path::new(&format!("{letter}:\\")).exists())
        else {
            return;
        };
        let substitute = |args: &[&std::ffi::OsStr]| {
            std::process::Command::new("subst")
                .args(args)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok_and(|status| status.success())
        };
        let drive_spec = format!("{drive}:");
        if !substitute(&[drive_spec.as_ref(), exe.parent().expect("exe parent").as_os_str()]) {
            return;
        }

        let result = client.validate_executable_path(&format!(
            "{drive}:\\{}",
            exe.file_name()
                .expect("exe file name")
                .to_str()
                .expect("UTF-8 file name")
        ));
        substitute(&[drive_spec.as_ref(), "/D".as_ref()]);

        result.expect("a substituted drive path to the client image must match");
    }

    #[test]
    fn executable_path_rejects_a_different_file_opened_as_the_client() {
        let client = captured_current_process_client();
        let root = tempfile::tempdir().expect("create temp directory");
        let other = root.path().join("other-client.exe");
        std::fs::write(&other, b"other").expect("write other file");

        let error = client
            .validate_executable_path(other.to_str().expect("UTF-8 path"))
            .expect_err("a different file must be rejected");
        assert!(error.to_string().contains("does not match"), "{error:#}");
        crate::impersonation::tests::assert_thread_not_impersonating();
    }

    #[test]
    fn executable_path_rejects_non_local_shapes_before_opening_them_as_the_client() {
        let client = captured_current_process_client();
        for path in [r"\\server\share\client.exe", r"\\?\UNC\server\share\client.exe"] {
            let error = client
                .validate_executable_path(path)
                .expect_err("non-local paths must be rejected");
            assert!(error.to_string().contains("not a plain local drive path"), "{error:#}");
        }
    }

    #[test]
    fn executable_path_accepts_retained_image_final_path() {
        let exe = std::env::current_exe().expect("current exe");
        let executable_file = File::open(&exe).expect("open current exe");
        let final_path = crate::policy_security::final_path_from_handle(&executable_file).expect("query final path");
        let client = PipeClient {
            executable_path: PathBuf::from(r"C:\captured\short~1\client.exe"),
            executable_file: Some(Arc::new(executable_file)),
            ..system_client()
        };

        client
            .validate_executable_path(&final_path.to_str().expect("UTF-8 path").to_uppercase())
            .expect("the normalized final path of the retained image must match");
        client
            .validate_executable_path(r"C:\captured\other\client.exe")
            .expect_err("unrelated paths must not match");
    }

    #[test]
    fn executable_path_rejects_different_file_name() {
        let client = current_exe_client();
        let other = client.executable_path.with_file_name("other-client.exe");
        let error = client
            .validate_executable_path(other.to_str().expect("UTF-8 path"))
            .expect_err("a different file name must be rejected");
        assert!(error.to_string().contains("does not match"), "{error:#}");
    }

    #[test]
    fn process_image_file_mapping_accepts_the_main_image_and_rejects_a_signed_substitute() {
        let process = Process::get_by_pid(std::process::id(), PROCESS_IDENTITY_ACCESS).expect("open current process");
        let executable =
            open_executable_file(&std::env::current_exe().expect("current executable")).expect("open current image");
        process
            .verify_image_file_mapping(&executable)
            .expect("current executable must match its process image");

        let Some(windows_dir) = std::env::var_os("WINDIR") else {
            return;
        };
        let signed_substitute = open_executable_file(&PathBuf::from(windows_dir).join(r"System32\cmd.exe"))
            .expect("open signed substitute");
        process
            .verify_image_file_mapping(&signed_substitute)
            .expect_err("a different signed image mapping must not substitute for the main executable");
    }

    #[test]
    fn mapped_image_path_rejects_network_and_non_volume_devices() {
        assert!(crate::policy_security::is_local_volume_device_path(Path::new(
            r"\Device\HarddiskVolume3\Program Files\Devolutions\client.exe"
        )));
        assert!(crate::policy_security::is_local_volume_device_path(Path::new(
            r"\Device\Volume{01234567-89ab-cdef-0123-456789abcdef}\client.exe"
        )));

        for path in [
            r"\Device\Mup\server\share\client.exe",
            r"\Device\LanmanRedirector\server\share\client.exe",
            r"\Device\WebDavRedirector\server\share\client.exe",
            r"\??\UNC\server\share\client.exe",
            r"\\server\share\client.exe",
        ] {
            assert!(
                !crate::policy_security::is_local_volume_device_path(Path::new(path)),
                "{path}"
            );
        }
    }

    #[test]
    fn retained_executable_handle_rejects_junction_retarget_to_signed_file() {
        use win_api_wrappers::security::crypt::{
            AuthenticodeSignatureStatus, authenticode_status, authenticode_status_for_file,
        };

        let Some(windows_dir) = std::env::var_os("WINDIR") else {
            return;
        };
        let signed_source = PathBuf::from(windows_dir).join(r"System32\cmd.exe");
        let root = tempfile::tempdir().expect("create retarget test directory");
        let unsigned_dir = root.path().join("unsigned");
        let signed_dir = root.path().join("signed");
        std::fs::create_dir(&unsigned_dir).expect("create unsigned directory");
        std::fs::create_dir(&signed_dir).expect("create signed directory");
        let unsigned_file = unsigned_dir.join("client.exe");
        let signed_file = signed_dir.join("client.exe");
        std::fs::copy(std::env::current_exe().expect("current executable"), &unsigned_file)
            .expect("copy unsigned test executable");
        std::fs::copy(signed_source, &signed_file).expect("copy signed system executable");

        let Ok(signed_status) = authenticode_status(&signed_file) else {
            return;
        };
        if !matches!(signed_status.status, AuthenticodeSignatureStatus::Valid) {
            return;
        }
        if authenticode_status(&unsigned_file)
            .is_ok_and(|status| matches!(status.status, AuthenticodeSignatureStatus::Valid))
        {
            return;
        }

        let junction = root.path().join("client-dir");
        create_directory_junction(&junction, &unsigned_dir);
        let aliased_file = junction.join("client.exe");
        let retained_unsigned = open_executable_file(&unsigned_file).expect("retain unsigned executable");

        std::fs::remove_dir(&junction).expect("remove original junction");
        create_directory_junction(&junction, &signed_dir);
        assert!(
            authenticode_status(&aliased_file)
                .is_ok_and(|status| matches!(status.status, AuthenticodeSignatureStatus::Valid)),
            "retargeted path should resolve to the signed control file"
        );

        let retained_status = authenticode_status_for_file(&aliased_file, &retained_unsigned);
        assert!(
            match retained_status {
                Ok(status) => !matches!(status.status, AuthenticodeSignatureStatus::Valid),
                Err(_) => true,
            },
            "signature verification must reject the retained unsigned object despite the retargeted signed path"
        );

        drop(retained_unsigned);
        std::fs::remove_dir(&junction).expect("remove retargeted junction");
    }

    #[test]
    fn process_capture_uses_the_running_image_instead_of_a_signed_path_replacement() {
        let Some(windows_dir) = std::env::var_os("WINDIR") else {
            return;
        };
        let root = tempfile::tempdir().expect("create process image test directory");
        let launch_path = root.path().join("client.exe");
        let mapped_path = root.path().join("mapped-client.exe");
        std::fs::copy(std::env::current_exe().expect("current test executable"), &launch_path)
            .expect("copy unsigned process image");
        let mut child = std::process::Command::new(&launch_path)
            .args(["--exact", "auth::tests::process_reimaging_child", "--ignored"])
            .spawn()
            .expect("start unsigned copied executable");
        let process = Process::get_by_pid(child.id(), PROCESS_IDENTITY_ACCESS).expect("open child process");
        let reported_launch_path = process.exe_path().expect("query reported process path");
        assert!(crate::policy_security::windows_paths_equal(
            &reported_launch_path,
            &launch_path
        ));

        std::fs::rename(&launch_path, &mapped_path).expect("rename the running mapped executable");
        std::fs::copy(PathBuf::from(&windows_dir).join(r"System32\cmd.exe"), &launch_path)
            .expect("place signed executable at cached launch path");

        let path_status = win_api_wrappers::security::crypt::authenticode_status(&reported_launch_path)
            .expect("verify signed path replacement");
        assert!(matches!(
            path_status.status,
            win_api_wrappers::security::crypt::AuthenticodeSignatureStatus::Valid
        ));
        let (_, mapped_native_path) = process
            .main_image_mapped_path()
            .expect("locate the running image section");
        let mapped_candidate =
            open_native_executable_file(&mapped_native_path).expect("open the running image candidate");
        process
            .verify_image_file_mapping(&mapped_candidate)
            .expect("renamed running image must match its process");
        let signed_replacement = open_executable_file(&launch_path).expect("open signed path replacement");
        process
            .verify_image_file_mapping(&signed_replacement)
            .expect_err("signed replacement must not match the process image file mapping");
        let security_error = PipeClient::from_process_id_with_security(child.id())
            .expect_err("a user-writable process image must fail trusted-writer security");
        assert!(
            security_error
                .to_string()
                .contains("trusted-writer security validation"),
            "unexpected security error: {security_error:#}"
        );

        let client = PipeClient::from_process_id(child.id()).expect("capture section-backed process image identity");
        let retained_id = file_id_from_handle(client.executable_file.as_deref().expect("retained executable"))
            .expect("query retained executable identity");

        assert!(same_file(
            &retained_id,
            &file_id(&mapped_path).expect("query running mapped executable identity")
        ));
        assert!(!same_file(
            &retained_id,
            &file_id(&launch_path).expect("query signed replacement executable identity")
        ));
        let retained_status = win_api_wrappers::security::crypt::authenticode_status_for_file(
            &client.executable_path,
            client.executable_file.as_deref().expect("retained executable"),
        );
        assert!(
            match retained_status {
                Ok(status) => !matches!(
                    status.status,
                    win_api_wrappers::security::crypt::AuthenticodeSignatureStatus::Valid
                ),
                Err(_) => true,
            },
            "section-backed verification must reject the unsigned mapped image"
        );

        child.kill().expect("terminate child");
        child.wait().expect("wait for child");
        drop(client);
    }

    #[test]
    fn same_stream_signed_rewrite_passes_class_44_but_fails_caller_security() {
        use std::ffi::c_void;
        use std::io::{Seek as _, SeekFrom, Write as _};
        use std::os::windows::io::AsRawHandle as _;

        use win_api_wrappers::handle::Handle;
        use windows::Win32::Foundation::{HANDLE, NTSTATUS};
        use windows::Win32::Storage::FileSystem::{FILE_SHARE_DELETE, FILE_SHARE_WRITE};
        use windows::Win32::System::Threading::{GetCurrentProcess, PROCESS_ALL_ACCESS};

        const SECTION_ALL_ACCESS: u32 = 0x000F_001F;
        const PAGE_READONLY: u32 = 0x02;
        const SEC_IMAGE: u32 = 0x0100_0000;

        #[link(name = "ntdll")]
        unsafe extern "system" {
            fn NtCreateSection(
                section_handle: *mut HANDLE,
                desired_access: u32,
                object_attributes: *const c_void,
                maximum_size: *const i64,
                section_page_protection: u32,
                allocation_attributes: u32,
                file_handle: HANDLE,
            ) -> NTSTATUS;
            fn NtCreateProcessEx(
                process_handle: *mut HANDLE,
                desired_access: u32,
                object_attributes: *const c_void,
                parent_process: HANDLE,
                flags: u32,
                section_handle: HANDLE,
                debug_port: HANDLE,
                exception_port: HANDLE,
                job_member_level: u32,
            ) -> NTSTATUS;
        }

        let Some(windows_dir) = std::env::var_os("WINDIR") else {
            return;
        };
        let root = tempfile::tempdir().expect("create same-stream test directory");
        let image_path = root.path().join("client.exe");
        let signed_bytes =
            std::fs::read(PathBuf::from(windows_dir).join(r"System32\cmd.exe")).expect("read signed control image");
        let mut unsigned_bytes = signed_bytes.clone();
        let dos_stub_byte = unsigned_bytes
            .get_mut(0x40)
            .expect("signed control image must contain a DOS stub");
        *dos_stub_byte ^= 1;
        std::fs::write(&image_path, &unsigned_bytes).expect("write tampered process image");
        assert!(
            !win_api_wrappers::security::crypt::authenticode_status(&image_path).is_ok_and(|status| matches!(
                status.status,
                win_api_wrappers::security::crypt::AuthenticodeSignatureStatus::Valid
            )),
            "the image used to create the process must not retain a valid signature"
        );

        let mut writer = OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0)
            .open(&image_path)
            .expect("open image stream for the herpaderping control");

        let mut section_handle = HANDLE::default();
        // SAFETY: All optional pointers are null, `writer` supplies a live file handle,
        // and the returned section handle is wrapped immediately.
        unsafe {
            NtCreateSection(
                &mut section_handle,
                SECTION_ALL_ACCESS,
                std::ptr::null(),
                std::ptr::null(),
                PAGE_READONLY,
                SEC_IMAGE,
                HANDLE(writer.as_raw_handle()),
            )
        }
        .ok()
        .expect("create image section from the unsigned stream");
        // SAFETY: NtCreateSection returned an owned section handle.
        let section = unsafe { Handle::new_owned(section_handle) }.expect("retain image section");

        let mut process_handle = HANDLE::default();
        // SAFETY: GetCurrentProcess has no preconditions and returns a pseudo handle.
        let parent_process = unsafe { GetCurrentProcess() };
        // SAFETY: `section` is a live SEC_IMAGE section and the current-process pseudo
        // handle is valid. The returned process handle is wrapped immediately.
        unsafe {
            NtCreateProcessEx(
                &mut process_handle,
                PROCESS_ALL_ACCESS.0,
                std::ptr::null(),
                parent_process,
                0,
                section.raw(),
                HANDLE::default(),
                HANDLE::default(),
                0,
            )
        }
        .ok()
        .expect("create process from the unsigned image section");
        // SAFETY: NtCreateProcessEx returned an owned process handle.
        let process = Process::from(unsafe { Handle::new_owned(process_handle) }.expect("retain created process"));
        drop(section);

        writer.seek(SeekFrom::Start(0)).expect("rewind image stream");
        writer.write_all(&signed_bytes).expect("write signed replacement bytes");
        writer.sync_all().expect("flush signed replacement bytes");
        drop(writer);

        let (_, mapped_native_path) = process
            .main_image_mapped_path()
            .expect("locate the created process image section");
        let candidate = open_native_executable_file(&mapped_native_path).expect("open same-stream candidate");
        process
            .verify_image_file_mapping(&candidate)
            .expect("class 44 must still match the same rewritten file object");
        let path_status = win_api_wrappers::security::crypt::authenticode_status_for_file(&image_path, &candidate)
            .expect("verify signed rewritten stream");
        assert!(matches!(
            path_status.status,
            win_api_wrappers::security::crypt::AuthenticodeSignatureStatus::Valid
        ));

        let error = crate::policy_security::verify_retained_executable_security(
            &candidate,
            "package broker pipe client executable",
        )
        .expect_err("trusted-writer security must reject a user-writable rewritten image");
        let message = error.to_string();
        assert!(
            message.contains("is not a trusted principal") || message.contains("DACL grants write access"),
            "unexpected security error: {error:#}"
        );
    }

    #[test]
    #[ignore = "helper process for the process-reimaging regression"]
    fn process_reimaging_child() {
        std::thread::sleep(std::time::Duration::from_secs(30));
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
        assert!(
            status.success(),
            "failed to create junction {} -> {}",
            link.display(),
            target.display()
        );
    }

    #[test]
    fn validate_connection_rejects_unsigned_client_by_default() {
        // Retain the executable handle and a security guard so validation reaches the Authenticode
        // check, which must reject the test binary because it is not Devolutions-signed.
        let executable_path = std::env::current_exe().expect("current test executable path");
        let executable_file = File::open(&executable_path).expect("open current test executable");
        let client = PipeClient {
            process_id: std::process::id(),
            process_creation_time: SystemTime::UNIX_EPOCH,
            process: None,
            executable_path,
            executable_file: Some(Arc::new(executable_file)),
            executable_security: Some(Arc::new(RetainedExecutableSecurity::unchecked_for_tests())),
            user_sid: client_user_sid(),
            session_id: 1,
            is_elevated: false,
            is_administrator: false,
            impersonation_token: None,
        };

        let error = client
            .validate_connection(false)
            .expect_err("an unsigned client must be rejected when the bypass is not requested");
        assert!(
            format!("{error:#}").contains("executable signature is not valid"),
            "unexpected validation error: {error:#}"
        );
    }

    #[test]
    fn validate_connection_skips_signature_only_when_requested() {
        // Without a retained handle or security guard, only the bypass lets validation succeed.
        let client = PipeClient {
            process_id: std::process::id(),
            process_creation_time: SystemTime::UNIX_EPOCH,
            process: None,
            executable_path: std::env::current_exe().expect("current test executable path"),
            executable_file: None,
            executable_security: None,
            user_sid: client_user_sid(),
            session_id: 1,
            is_elevated: false,
            is_administrator: false,
            impersonation_token: None,
        };

        assert!(client.validate_connection(true).is_ok());
    }

    #[test]
    fn signature_bypass_does_not_disable_trusted_writer_security() {
        let error = PipeClient::from_process_id_with_security(std::process::id())
            .expect_err("the user-writable test executable path must be rejected");
        assert!(
            error.to_string().contains("trusted-writer security validation"),
            "unexpected security error: {error:#}"
        );
    }
}
