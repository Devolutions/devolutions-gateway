//! Asks WinGet which installed package it would upgrade for a catalog package, through its in-process COM API.
//!
//! The query loads App Installer's own `WindowsPackageManager.dll`, the one beside the `winget.exe` that performs the upgrade, so it correlates installed packages exactly as that upgrade does.
//! It runs as SYSTEM in a child process, so the broker never loads WinGet or parses the source data WinGet downloads, and a crash or hang in WinGet costs one refused request.
//! The rule is in [CONTRACT.package-management.md §local-elevated-updates "Local-policy elevated updates"][contract].
//!
//! [contract]: ../../../agent-channel-proto/CONTRACT.package-management.md#local-elevated-updates

use std::ffi::c_void;
use std::fs::File;
use std::os::windows::process::CommandExt as _;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context as _, bail};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};
use win_api_wrappers::security::crypt::{AuthenticodeSignatureStatus, authenticode_status_for_file};
use windows::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows::Win32::System::Threading::CREATE_NO_WINDOW;
use windows::Win32::System::WinRT::{IActivationFactory, RO_INIT_MULTITHREADED, RoInitialize};
use windows::core::{HRESULT, HSTRING, IInspectable, Interface, s};

use super::winget_bindings::{
    CompositeSearchBehavior, ConnectResultStatus, CreateCompositePackageCatalogOptions, FindPackagesOptions,
    FindPackagesResultStatus, PackageCatalogReference, PackageFieldMatchOption, PackageInstallScope, PackageManager,
    PackageMatchField, PackageMatchFilter,
};
use crate::executor::OperationCanceled;

/// The Agent command that runs [`query_installed_package`] in a child process: `<command> <DLL path> <source> <package ID>`.
///
/// An empty package ID only opens WinGet's sources, updating them when they are out of date.
pub const INSTALLED_PACKAGE_COMMAND: &str = "winget-installed-package";

/// How long a query may take before its update is refused.
///
/// A query reads the sources as SYSTEM last stored them, so it is quick once they exist; the first time, WinGet downloads them, which took about four minutes in testing.
const QUERY_TIMEOUT: Duration = Duration::from_secs(60);

/// How long opening the sources in the background may take, including that first download.
const WARM_UP_TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// How often the background task opens WinGet's sources, so that queries find them stored and recent.
const WARM_UP_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// How long the background task waits after each of the first consecutive failures before it tries again, after which it waits [`WARM_UP_INTERVAL`].
const WARM_UP_RETRY_DELAYS: [Duration; 4] = [
    Duration::from_secs(60),
    Duration::from_secs(2 * 60),
    Duration::from_secs(5 * 60),
    Duration::from_secs(15 * 60),
];

/// How long after the broker starts the background task first opens WinGet's sources.
const WARM_UP_DELAY: Duration = Duration::from_secs(30);

/// How long to keep reading the child's output after it exits, in case something it started still holds its pipes.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// The most output kept from each of the child's streams; the rest is read and dropped.
const MAX_CHILD_OUTPUT_BYTES: usize = 64 * 1024;

/// How often a reader checks its pipe and stop request.
const READER_POLL_INTERVAL: Duration = Duration::from_millis(10);

/// The longest diagnostic kept from the child's standard error.
const MAX_DIAGNOSTIC_CHARS: usize = 512;

/// The output of a successful query: the WinGet local ID of the installed package, or nothing when none correlates.
const NOT_INSTALLED: &str = "";

/// SHA-1 thumbprints of the Microsoft roots that Microsoft's own code-signing certificates chain to.
const MICROSOFT_ROOT_THUMBPRINTS: [&str; 2] = [
    "8f43288ad272f3103b6fb1428485ea3014c0bcfe", // Microsoft Root Certificate Authority 2011
    "3b1efd3a66ea28b16697394703a72ca340a05bd5", // Microsoft Root Certificate Authority 2010
];

/// Verifies that `file`, opened from its final path `path`, is App Installer's `WindowsPackageManager.dll`, signed by Microsoft.
///
/// The name and package folder bind the signature to App Installer, since Microsoft signs many other DLLs, and every entry of that folder must be one only administrators can change, since the DLL loads its dependencies from it.
pub(crate) fn verify_app_installer_dll(stopped: &dyn Fn() -> bool, path: &Path, file: &File) -> anyhow::Result<()> {
    let architecture = if cfg!(target_arch = "aarch64") { "arm64" } else { "x64" };
    let in_app_installer = path
        .file_name()
        .is_some_and(|name| name.eq_ignore_ascii_case("WindowsPackageManager.dll"))
        && path
            .parent()
            .and_then(Path::file_name)
            .and_then(|folder| folder.to_str())
            .and_then(|folder| app_installer_version(folder, architecture))
            .is_some();
    if !in_app_installer {
        bail!("'{}' is not App Installer's WinGet in-process API", path.display());
    }
    verify_microsoft_signature(path, file)?;
    // The DLL loads its dependencies from its own folder, so none of them may be one a user can change.
    let folder = path.parent().context("WinGet's in-process API has no folder")?;
    crate::policy_security::verify_package_folder_unless(folder, "App Installer package folder", stopped)
}

/// Verifies that `file`, opened from `path`, carries a valid Authenticode signature by Microsoft Corporation, chaining to a Microsoft root.
fn verify_microsoft_signature(path: &Path, file: &File) -> anyhow::Result<()> {
    let result = authenticode_status_for_file(path, file)
        .with_context(|| format!("failed to read the signature of '{}'", path.display()))?;
    if !matches!(result.status, AuthenticodeSignatureStatus::Valid) {
        bail!("'{}' has no valid signature: {:?}", path.display(), result.status);
    }

    let chain = result
        .provider
        .as_ref()
        .and_then(|provider| provider.signers.first())
        .map(|signer| signer.cert_chain.as_slice())
        .unwrap_or_default();
    let (Some(signer), Some(root)) = (chain.first(), chain.last()) else {
        bail!("'{}' has no signing certificate chain", path.display());
    };
    let root =
        hex::encode(devolutions_agent_shared::windows::code_signing::certificate_sha1_thumbprint(&root.cert.encoded)?);
    let organization = subject_organization(&signer.cert.encoded)
        .with_context(|| format!("failed to read the signer of '{}'", path.display()))?;
    if organization != "Microsoft Corporation" || !MICROSOFT_ROOT_THUMBPRINTS.contains(&root.as_str()) {
        bail!("'{}' is not signed by Microsoft", path.display());
    }

    Ok(())
}

/// Returns the first organization (`O`) attribute of the subject of the DER-encoded certificate `encoded`, or an empty string when it has none.
fn subject_organization(encoded: &[u8]) -> anyhow::Result<String> {
    use windows::Win32::Security::Cryptography::{
        CERT_NAME_ATTR_TYPE, CertCreateCertificateContext, CertFreeCertificateContext, CertGetNameStringW,
        PKCS_7_ASN_ENCODING, X509_ASN_ENCODING, szOID_ORGANIZATION_NAME,
    };

    // SAFETY: `encoded` is a live slice for the duration of the call, which copies it.
    let context = unsafe { CertCreateCertificateContext(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, encoded) };
    if context.is_null() {
        return Err(windows::core::Error::from_win32()).context("failed to decode the signing certificate");
    }
    let mut buffer = [0u16; 256];
    // SAFETY: `context` is a live certificate context, the type parameter is a null-terminated OID string with static lifetime, and `buffer` is a live mutable slice.
    let length = unsafe {
        CertGetNameStringW(
            context,
            CERT_NAME_ATTR_TYPE,
            0,
            Some(szOID_ORGANIZATION_NAME.as_ptr().cast()),
            Some(&mut buffer),
        )
    };
    // SAFETY: `context` was created above and is not used afterwards.
    let _ = unsafe { CertFreeCertificateContext(Some(context)) };
    // The length counts the terminating NUL, and a value longer than the buffer comes back truncated.
    let length = usize::try_from(length).context("the organization name length overflows")?;
    if !(1 <= length && length < buffer.len()) {
        bail!("the signing certificate's organization name is too long");
    }
    Ok(String::from_utf16(&buffer[..length - 1])?)
}

/// Runs [`query_installed_package`] as SYSTEM in a child process, and returns the WinGet local ID of the installed package it reports.
///
/// The child is this executable started with [`INSTALLED_PACKAGE_COMMAND`], so the process must be the Agent.
/// `dll` must stay pinned until this returns.
/// Fails when the package is not installed, when the child fails, or when it runs past [`QUERY_TIMEOUT`]; cancelling `cancel` stops the child.
pub(crate) fn installed_package_in_child(
    cancel: &CancellationToken,
    dll: &Path,
    source: &str,
    package_id: &str,
) -> anyhow::Result<String> {
    let Some((status, stdout, stderr)) = run_child(cancel, dll, source, package_id, QUERY_TIMEOUT)? else {
        bail!(
            "WinGet did not answer within {} seconds; the first time SYSTEM opens WinGet's sources takes several minutes, so try again shortly",
            QUERY_TIMEOUT.as_secs()
        );
    };
    parse_query_output(status, &stdout, &stderr)
}

/// Starts opening WinGet's sources as SYSTEM in the background, now and every [`WARM_UP_INTERVAL`], until `shutdown` is cancelled.
///
/// A query never waits for WinGet to download or update a source, so without this the first elevated update after the sources expire would be refused.
pub(crate) fn spawn_source_warm_up(shutdown: CancellationToken) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut delay = WARM_UP_DELAY;
        let mut failures = 0;
        // A failure that repeats, such as App Installer missing on a server, is logged at `warn` once, then at `debug` until it changes.
        let mut last_failure: Option<String> = None;
        loop {
            tokio::select! {
                () = shutdown.cancelled() => return,
                () = tokio::time::sleep(delay) => {}
            }

            let cancel = shutdown.clone();
            let warmed = tokio::task::spawn_blocking(move || warm_up(&cancel)).await;
            let failure = match warmed {
                Ok(Ok(())) => None,
                Ok(Err(error)) if crate::executor::is_canceled_error(&error) => return,
                Ok(Err(error)) => Some(format!("{error:#}")),
                Err(error) => Some(format!("the warm-up task failed: {error}")),
            };
            failures = match &failure {
                None => {
                    debug!("Opened WinGet's sources as SYSTEM");
                    0
                }
                Some(error) if last_failure.as_ref() == Some(error) => {
                    debug!(%error, "Failed to open WinGet's sources as SYSTEM again");
                    failures + 1
                }
                Some(error) => {
                    warn!(%error, "Failed to open WinGet's sources as SYSTEM");
                    failures + 1
                }
            };
            last_failure = failure;
            delay = warm_up_delay(failures);
        }
    })
}

/// How long to wait before the next warm-up after `failures` consecutive failed ones.
fn warm_up_delay(failures: usize) -> Duration {
    failures
        .checked_sub(1)
        .and_then(|index| WARM_UP_RETRY_DELAYS.get(index))
        .copied()
        .unwrap_or(WARM_UP_INTERVAL)
}

/// Opens WinGet's sources as SYSTEM once, through App Installer's own in-process API.
// UNTESTED: The DLL is App Installer's, under `WindowsApps`, pinned, administrator-only and signed by Microsoft, like the one a query loads.
// Another DLL would run its code as SYSTEM; tests cannot run WinGet as SYSTEM, so when changing this function, check that it still verifies the DLL with `verify_elevated_executable_security` and `verify_app_installer_dll` before `run_child` loads it.
fn warm_up(cancel: &CancellationToken) -> anyhow::Result<()> {
    let dll = find_app_installer_dll()?;
    let dll = crate::policy_security::verify_elevated_executable_security(
        &crate::policy_security::ServiceOpener,
        &dll,
        true,
    )?
    .context("WinGet's in-process API was not verified")?;
    verify_app_installer_dll(&|| cancel.is_cancelled(), dll.path(), dll.file())?;

    match run_child(cancel, dll.path(), "", "", WARM_UP_TIMEOUT)? {
        Some((status, _, _)) if status.success() => Ok(()),
        Some((status, _, stderr)) => bail!(
            "the WinGet source warm-up failed with {}",
            child_failure(status, &stderr)
        ),
        None => bail!(
            "WinGet did not open its sources within {} minutes",
            WARM_UP_TIMEOUT.as_secs() / 60
        ),
    }
}

/// Returns the path of `WindowsPackageManager.dll` in the newest App Installer package for this machine's architecture.
fn find_app_installer_dll() -> anyhow::Result<std::path::PathBuf> {
    use windows::Win32::UI::Shell::{FOLDERID_ProgramFiles, KF_FLAG_DEFAULT, SHGetKnownFolderPath};

    // SAFETY: No preconditions; the returned string is freed below.
    let program_files = unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramFiles, KF_FLAG_DEFAULT, None) }
        .context("failed to locate Program Files")?;
    // SAFETY: On success, `program_files` is a null-terminated string that the call allocated.
    let windows_apps = std::path::PathBuf::from(unsafe { program_files.to_string() }?).join("WindowsApps");
    // SAFETY: `program_files` was allocated by `SHGetKnownFolderPath` and is not used afterwards.
    unsafe { windows::Win32::System::Com::CoTaskMemFree(Some(program_files.0.cast())) };

    let architecture = if cfg!(target_arch = "aarch64") { "arm64" } else { "x64" };
    let newest = std::fs::read_dir(&windows_apps)
        .with_context(|| format!("failed to list '{}'", windows_apps.display()))?
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            let version = app_installer_version(&name, architecture)?;
            Some((version, entry.path()))
        })
        .max_by_key(|(version, _)| *version)
        .context("App Installer is not installed")?;
    Ok(newest.1.join("WindowsPackageManager.dll"))
}

/// Returns the version of an App Installer package folder named `Microsoft.DesktopAppInstaller_<version>_<architecture>__8wekyb3d8bbwe`.
fn app_installer_version(name: &str, architecture: &str) -> Option<[u16; 4]> {
    let rest = name.strip_prefix("Microsoft.DesktopAppInstaller_")?;
    let (version, rest) = rest.split_once('_')?;
    if rest != format!("{architecture}__8wekyb3d8bbwe") {
        return None;
    }
    let mut parts = version.split('.').map(|part| part.parse::<u16>().ok());
    let version = [parts.next()??, parts.next()??, parts.next()??, parts.next()??];
    parts.next().is_none().then_some(version)
}

/// How a child that ran to completion exited: its exit status, standard output and standard error.
type ChildOutput = (std::process::ExitStatus, Vec<u8>, Vec<u8>);

/// Describes a child that failed by its exit code, followed by what it wrote to standard error, if anything.
fn child_failure(status: std::process::ExitStatus, stderr: &[u8]) -> String {
    let code = status.code().map_or_else(
        || "no exit code".to_owned(),
        |code| format!("exit code {:#010x}", u32::from_ne_bytes(code.to_ne_bytes())),
    );
    let diagnostic: String = String::from_utf8_lossy(stderr)
        .trim()
        .chars()
        .take(MAX_DIAGNOSTIC_CHARS)
        .collect();
    if diagnostic.is_empty() {
        code
    } else {
        format!("{code}: {diagnostic}")
    }
}

/// Runs the Agent's [`INSTALLED_PACKAGE_COMMAND`] as a child, returning how it exited, or `None` when it runs past `timeout`.
// UNTESTED: The child inherits the broker's SYSTEM token, and is killed when it runs too long or the operation is cancelled.
// A child under another token would see a different installed catalog, and one left running could hold the pinned DLL; tests cannot start the Agent as SYSTEM, so when changing this function, check that it never sets a token or user on the command and that every return after the spawn follows a `kill` and `wait` or the child's exit.
fn run_child(
    cancel: &CancellationToken,
    dll: &Path,
    source: &str,
    package_id: &str,
    timeout: Duration,
) -> anyhow::Result<Option<ChildOutput>> {
    let agent = std::env::current_exe().context("failed to locate the Agent executable")?;
    // The standard library creates the child with unrestricted handle inheritance.
    let spawn_lock = crate::executor::lock_capture_spawns();
    let mut child = Command::new(agent)
        .arg(INSTALLED_PACKAGE_COMMAND)
        .arg(dll)
        .arg(source)
        .arg(package_id)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW.0)
        .spawn()
        .context("failed to start the WinGet installed-package query")?;
    drop(spawn_lock);

    let stdout = PipeReader::spawn(child.stdout.take());
    let stderr = PipeReader::spawn(child.stderr.take());

    let deadline = Instant::now() + timeout;
    let status = loop {
        if let Some(status) = child
            .try_wait()
            .context("failed to wait for the WinGet installed-package query")?
        {
            break status;
        }
        if cancel.is_cancelled() || deadline <= Instant::now() {
            let _ = child.kill();
            let _ = child.wait();
            if cancel.is_cancelled() {
                return Err(anyhow::Error::new(OperationCanceled));
            }
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(50));
    };

    let drain_deadline = Instant::now() + DRAIN_TIMEOUT;
    let stdout = stdout.finish(drain_deadline);
    let stderr = stderr.finish(drain_deadline);
    let (Some(stdout), Some(stderr)) = (stdout, stderr) else {
        bail!("the WinGet installed-package query left its output open");
    };
    Ok(Some((status, stdout, stderr)))
}

/// Reads one of the child's output pipes on a thread that polls rather than blocks, so it stops when asked even while a process the child started keeps the pipe open.
///
/// Dropping the reader stops and joins its thread, so no reader outlives the query.
struct PipeReader {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<Option<Vec<u8>>>>,
}

impl PipeReader {
    fn spawn(pipe: Option<impl std::io::Read + std::os::windows::io::AsRawHandle + Send + 'static>) -> Self {
        use windows::Win32::Foundation::{ERROR_BROKEN_PIPE, HANDLE};
        use windows::Win32::System::Pipes::PeekNamedPipe;

        let stop = Arc::new(AtomicBool::new(false));
        let thread = pipe.map(|mut pipe| {
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                let mut output = Vec::new();
                let mut complete = true;
                let mut chunk = [0u8; 4096];
                while !stop.load(Ordering::Acquire) {
                    let mut available = 0u32;
                    // SAFETY: `pipe` owns a live pipe handle, and `available` is a live out variable.
                    let peeked = unsafe {
                        PeekNamedPipe(HANDLE(pipe.as_raw_handle()), None, 0, None, Some(&mut available), None)
                    };
                    // A peek fails with `ERROR_BROKEN_PIPE` once every write end closed and the pipe is empty; any other failure loses output.
                    if let Err(error) = peeked {
                        complete = error.code() == ERROR_BROKEN_PIPE.to_hresult();
                        break;
                    }
                    if available == 0 {
                        std::thread::sleep(READER_POLL_INTERVAL);
                        continue;
                    }
                    match pipe.read(&mut chunk) {
                        Ok(0) => break,
                        Err(_) => {
                            complete = false;
                            break;
                        }
                        Ok(read) => {
                            let kept = read.min(MAX_CHILD_OUTPUT_BYTES.saturating_sub(output.len()));
                            output.extend_from_slice(&chunk[..kept]);
                        }
                    }
                }
                complete.then_some(output)
            })
        });
        Self { stop, thread }
    }

    /// Returns the output once the pipe closes, or `None` when it is still open at `deadline` or output was lost.
    fn finish(mut self, deadline: Instant) -> Option<Vec<u8>> {
        let Some(thread) = self.thread.take() else {
            return Some(Vec::new());
        };
        while !thread.is_finished() && Instant::now() < deadline {
            std::thread::sleep(READER_POLL_INTERVAL);
        }
        let finished = thread.is_finished();
        self.stop.store(true, Ordering::Release);
        let output = thread.join().ok().flatten();
        output.filter(|_| finished)
    }
}

impl Drop for PipeReader {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Returns the local ID the child reported, failing unless it succeeded and wrote exactly one nonempty line.
fn parse_query_output(status: std::process::ExitStatus, stdout: &[u8], stderr: &[u8]) -> anyhow::Result<String> {
    if !status.success() {
        bail!(
            "the WinGet installed-package query failed with {}",
            child_failure(status, stderr)
        );
    }

    let stdout = std::str::from_utf8(stdout).context("the WinGet installed-package query wrote invalid UTF-8")?;
    // The child ends the local ID with a single line feed, so output without it is cut short, and any other line break is part of what it wrote.
    let output = if stdout.is_empty() {
        stdout
    } else {
        stdout
            .strip_suffix('\n')
            .context("the WinGet installed-package query's output is cut short")?
    };
    if output.contains(['\r', '\n']) {
        bail!("the WinGet installed-package query wrote more than one line");
    }
    if output == NOT_INSTALLED {
        bail!("WinGet reports no machine-scope installation correlated with this catalog package");
    }

    Ok(output.to_owned())
}

/// Returns the WinGet local ID of the installed package that WinGet correlates with the catalog package `package_id` from `source`, among machine-scope installations.
///
/// An empty `source` searches every configured source, as `winget upgrade` does without `--source`.
/// An empty `package_id` only opens the sources, letting WinGet update those that are out of date, and returns `None`.
/// The package ID matches exactly, including case, as `winget upgrade --exact` does.
/// Returns `None` when no installed package correlates, and fails when several catalog packages match.
///
/// Loads `dll`, App Installer's `WindowsPackageManager.dll`, into this process, so call it only in the child that [`installed_package_in_child`] starts.
pub fn query_installed_package(dll: &Path, source: &str, package_id: &str) -> anyhow::Result<Option<String>> {
    type InitializeFn = unsafe extern "system" fn() -> HRESULT;
    type GetActivationFactoryFn = unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT;

    // Anyone can start the Agent with this command, so the DLL is verified here too, before it runs any code in the Agent.
    let dll =
        crate::policy_security::verify_elevated_executable_security(&crate::policy_security::ServiceOpener, dll, true)?
            .context("WinGet's in-process API was not verified")?;
    // The broker stops this process when the operation is cancelled.
    verify_app_installer_dll(&|| false, dll.path(), dll.file())?;
    // The module stays loaded, and so pinned, until the process exits.
    let dll = std::mem::ManuallyDrop::new(dll);

    // The in-process API can deadlock on a single-threaded apartment.
    // SAFETY: No preconditions.
    unsafe { RoInitialize(RO_INIT_MULTITHREADED) }.context("failed to initialize the Windows Runtime")?;

    // SAFETY: `dll` is App Installer's DLL, pinned, administrator-only and signed by Microsoft, and its dependencies load from its own folder and System32 only.
    let module = unsafe {
        LoadLibraryExW(
            &HSTRING::from(dll.path().as_os_str()),
            None,
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    }
    .with_context(|| format!("failed to load '{}'", dll.path().display()))?;

    // SAFETY: `module` is loaded, and the name is a null-terminated literal.
    let initialize = unsafe { GetProcAddress(module, s!("WindowsPackageManagerInProcModuleInitialize")) };
    // SAFETY: Same as above.
    let get_activation_factory =
        unsafe { GetProcAddress(module, s!("WindowsPackageManagerInProcModuleGetActivationFactory")) };
    let (Some(initialize), Some(get_activation_factory)) = (initialize, get_activation_factory) else {
        bail!("App Installer is too old to provide WinGet's in-process API");
    };
    // SAFETY: WinGet's `WindowsPackageManager.h` declares the export with this signature.
    let initialize = unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, InitializeFn>(initialize) };
    // SAFETY: Same as above.
    let get_activation_factory = unsafe {
        std::mem::transmute::<unsafe extern "system" fn() -> isize, GetActivationFactoryFn>(get_activation_factory)
    };

    // SAFETY: The export takes no arguments and must be called outside `DllMain`, which this is.
    unsafe { initialize() }
        .ok()
        .context("failed to initialize WinGet's in-process API")?;

    let activate = |class: &str| -> anyhow::Result<IInspectable> {
        let class = HSTRING::from(class);
        let mut factory = std::ptr::null_mut();
        // SAFETY: An `HSTRING` has the ABI of the `HSTRING` handle the export takes, and `class` outlives the call.
        let class_handle = unsafe { std::mem::transmute_copy::<HSTRING, *mut c_void>(&class) };
        // SAFETY: `class_handle` is a live `HSTRING` handle, and `factory` is a live out variable.
        unsafe { get_activation_factory(class_handle, &mut factory) }
            .ok()
            .with_context(|| format!("WinGet cannot create {class}"))?;
        // SAFETY: On success, `factory` is an owned `IActivationFactory` reference.
        let factory = unsafe { IActivationFactory::from_raw(factory) };
        // SAFETY: No preconditions.
        Ok(unsafe { factory.ActivateInstance() }?)
    };

    let manager: PackageManager = activate("Microsoft.Management.Deployment.PackageManager")?.cast()?;
    let options: CreateCompositePackageCatalogOptions =
        activate("Microsoft.Management.Deployment.CreateCompositePackageCatalogOptions")?.cast()?;
    let references: Vec<PackageCatalogReference> = if source.is_empty() {
        manager.GetPackageCatalogs()?.into_iter().collect()
    } else {
        // The API returns a null reference, not an error, for an unknown name.
        match manager.GetPackageCatalogByName(&HSTRING::from(source)) {
            Ok(reference) => vec![reference],
            Err(error) if error.code().is_ok() => bail!("WinGet has no source named '{source}' for SYSTEM"),
            Err(error) => return Err(error).with_context(|| format!("WinGet cannot open the source '{source}'")),
        }
    };
    if package_id.is_empty() {
        // WinGet opens a composite's sources one after another and stops at the first failure, so each opens on its own here.
        let mut failures = Vec::new();
        for (index, reference) in references.iter().enumerate() {
            reference.SetAcceptSourceAgreements(true)?;
            match reference.Connect().and_then(|connected| connected.Status()) {
                Ok(ConnectResultStatus::Ok) => {}
                Ok(status) => failures.push(format!("source {index}: {status:?}")),
                Err(error) => failures.push(format!("source {index}: {error}")),
            }
        }
        if !failures.is_empty() {
            bail!("WinGet cannot open some of its sources: {}", failures.join(", "));
        }
        return Ok(None);
    }

    let catalogs = options.Catalogs()?;
    for reference in &references {
        // A query reads the sources as last stored, so that a source update never holds up an update request.
        reference.SetPackageCatalogBackgroundUpdateInterval(windows::Foundation::TimeSpan::default())?;
        // The update accepts them with `--accept-source-agreements`; opening a source with terms fails otherwise.
        reference.SetAcceptSourceAgreements(true)?;
        catalogs.Append(reference)?;
    }
    options.SetCompositeSearchBehavior(CompositeSearchBehavior::RemotePackagesFromAllCatalogs)?;
    // Machine scope leaves out the installations in SYSTEM's own profile, as `winget upgrade --scope machine` does.
    options.SetInstalledScope(PackageInstallScope::System)?;

    let connected = manager.CreateCompositePackageCatalog(&options)?.Connect()?;
    if connected.Status()? != ConnectResultStatus::Ok {
        bail!("WinGet cannot open its sources: {:?}", connected.Status()?);
    }
    let filter: PackageMatchFilter = activate("Microsoft.Management.Deployment.PackageMatchFilter")?.cast()?;
    filter.SetField(PackageMatchField::Id)?;
    filter.SetOption(PackageFieldMatchOption::Equals)?;
    filter.SetValue(&HSTRING::from(package_id))?;
    let find: FindPackagesOptions = activate("Microsoft.Management.Deployment.FindPackagesOptions")?.cast()?;
    find.Selectors()?.Append(&filter)?;

    let found = connected.PackageCatalog()?.FindPackages(&find)?;
    if found.Status()? != FindPackagesResultStatus::Ok {
        bail!("WinGet cannot search its sources: {:?}", found.Status()?);
    }
    let matches = found.Matches()?;
    let package = match matches.Size()? {
        0 => return Ok(None),
        1 => matches.GetAt(0)?.CatalogPackage()?,
        count => bail!("{count} WinGet packages have the ID '{package_id}'"),
    };

    // UNTESTED: The local ID is that of the installed version WinGet correlates with the one catalog package whose ID equals `package_id`, among machine-scope installations, in the named source.
    // A wrong search field, match option, scope or composite behavior could prove another installation than the one the update acts on; tests cannot run WinGet with a controlled source.
    // When changing the search, check on a machine with an installation correlated by product code (an MSI), one by name and publisher (an EXE such as Git.Git) and one in a user profile, which must not be returned.
    match package.InstalledVersion() {
        Ok(installed) => {
            let local_id = installed.Id()?.to_string();
            // The broker reads the local ID as one line.
            if local_id.contains(['\r', '\n']) {
                bail!("WinGet reported a local ID with a line break");
            }
            Ok(Some(local_id))
        }
        // The API returns a null reference, not an error, when the package is not installed.
        Err(error) if error.code().is_ok() => Ok(None),
        Err(error) => Err(error).context("WinGet cannot read the installed version"),
    }
}

#[cfg(test)]
mod tests {
    use std::os::windows::process::ExitStatusExt as _;

    use super::*;

    // oracle: reference App Installer's package folder is `Microsoft.DesktopAppInstaller_<major>.<minor>.<build>.<revision>_<architecture>__8wekyb3d8bbwe`, as `Get-AppxPackage Microsoft.DesktopAppInstaller` reports its install location, and package version parts are 16-bit, https://learn.microsoft.com/uwp/schemas/appxpackage/appxmanifestschema/element-identity
    #[test]
    fn app_installer_folders_parse_only_for_this_architecture_and_publisher() {
        let accepted = [
            (
                "Microsoft.DesktopAppInstaller_1.30.310.0_x64__8wekyb3d8bbwe",
                "x64",
                [1, 30, 310, 0],
            ),
            (
                "Microsoft.DesktopAppInstaller_1.28.2.0_arm64__8wekyb3d8bbwe",
                "arm64",
                [1, 28, 2, 0],
            ),
            (
                "Microsoft.DesktopAppInstaller_65535.0.0.0_x64__8wekyb3d8bbwe",
                "x64",
                [65535, 0, 0, 0],
            ),
        ];
        for (name, architecture, version) in accepted {
            assert_eq!(app_installer_version(name, architecture), Some(version), "{name}");
        }

        for name in [
            "Microsoft.DesktopAppInstaller_1.30.310.0_arm64__8wekyb3d8bbwe",
            "Microsoft.DesktopAppInstaller_1.30.310.0_x64__0000000000000",
            "Microsoft.DesktopAppInstaller_1.30.310_x64__8wekyb3d8bbwe",
            "Microsoft.DesktopAppInstaller_1.30.310.0.1_x64__8wekyb3d8bbwe",
            "Microsoft.DesktopAppInstaller_1.30.x.0_x64__8wekyb3d8bbwe",
            "Microsoft.DesktopAppInstaller_65536.0.0.0_x64__8wekyb3d8bbwe",
            "Evil.DesktopAppInstaller_1.30.310.0_x64__8wekyb3d8bbwe",
        ] {
            assert_eq!(app_installer_version(name, "x64"), None, "{name}");
        }
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §local-elevated-updates
    #[test]
    fn failed_warm_ups_retry_after_1_2_5_and_15_minutes_then_hourly() {
        let minutes = |failures| warm_up_delay(failures).as_secs() / 60;

        assert_eq!([1, 2, 3, 4, 5, 9].map(minutes), [1, 2, 5, 15, 60, 60]);
        assert_eq!(minutes(0), 60, "after a success");
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §local-elevated-updates
    #[test]
    fn microsoft_signed_dll_outside_app_installer_is_refused_before_loading() {
        let system32 = format!(
            r"{}\System32\kernel32.dll",
            std::env::var("SystemRoot").expect("SystemRoot")
        );
        let path = Path::new(&system32);

        // Anyone can start the Agent with the query command, so the query refuses the DLL before it loads anything.
        let error =
            query_installed_package(path, "winget", "Example.App").expect_err("kernel32.dll is not App Installer's");
        assert!(error.to_string().contains("not App Installer's"), "{error:#}");
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §local-elevated-updates
    #[test]
    fn query_output_other_than_one_local_id_proves_nothing() {
        let exited = |code: u32| std::process::ExitStatus::from_raw(code);
        for (name, status, stdout) in [
            ("failed", exited(1), r"ARP\Machine\X64\Example"),
            ("not installed", exited(0), ""),
            (
                "two lines",
                exited(0),
                "ARP\\Machine\\X64\\Example\nARP\\Machine\\X64\\Other\n",
            ),
            ("trailing carriage return", exited(0), "ARP\\Machine\\X64\\Example\r\n"),
            ("leading line", exited(0), "\nARP\\Machine\\X64\\Example\n"),
            ("cut short", exited(0), "ARP\\Machine\\X64\\Exam"),
        ] {
            parse_query_output(status, stdout.as_bytes(), b"").expect_err(name);
        }

        assert_eq!(
            parse_query_output(exited(0), b"ARP\\Machine\\X64\\Example\n", b"").expect("one local ID"),
            r"ARP\Machine\X64\Example"
        );
    }

    // oracle: reference a process ended by an unhandled exception exits with the exception code, such as 0xC0000005 for an access violation, https://learn.microsoft.com/windows/win32/debug/getexceptioncode
    #[test]
    fn a_child_that_crashes_without_a_diagnostic_is_reported_by_its_exit_code() {
        let crashed = std::process::ExitStatus::from_raw(0xC000_0005);

        let error = parse_query_output(crashed, b"", b"").expect_err("a crashed query proves nothing");

        assert!(error.to_string().ends_with("exit code 0xc0000005"), "{error:#}");
    }
}
