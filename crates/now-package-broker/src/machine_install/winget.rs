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
/// The name and package folder bind the signature to App Installer, since Microsoft signs many other DLLs.
pub(crate) fn verify_app_installer_dll(path: &Path, file: &File) -> anyhow::Result<()> {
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
    verify_microsoft_signature(path, file)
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
    if !signer.cert.info.subject.contains("Microsoft Corporation")
        || !MICROSOFT_ROOT_THUMBPRINTS.contains(&root.as_str())
    {
        bail!("'{}' is not signed by Microsoft", path.display());
    }

    Ok(())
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
    let Some((success, stdout, stderr)) = run_child(cancel, dll, source, package_id, QUERY_TIMEOUT)? else {
        bail!(
            "WinGet did not answer within {} seconds; the first time SYSTEM opens WinGet's sources takes several minutes, so try again shortly",
            QUERY_TIMEOUT.as_secs()
        );
    };
    parse_query_output(success, &stdout, &stderr)
}

/// Starts opening WinGet's sources as SYSTEM in the background, now and every [`WARM_UP_INTERVAL`], until `shutdown` is cancelled.
///
/// A query never waits for WinGet to download or update a source, so without this the first elevated update after the sources expire would be refused.
pub(crate) fn spawn_source_warm_up(shutdown: CancellationToken) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut delay = WARM_UP_DELAY;
        let mut failures = 0;
        loop {
            tokio::select! {
                () = shutdown.cancelled() => return,
                () = tokio::time::sleep(delay) => {}
            }

            let cancel = shutdown.clone();
            let warmed = tokio::task::spawn_blocking(move || warm_up(&cancel)).await;
            failures = match warmed {
                Ok(Ok(())) => {
                    debug!("Opened WinGet's sources as SYSTEM");
                    0
                }
                Ok(Err(error)) if crate::executor::is_canceled_error(&error) => return,
                Ok(Err(error)) => {
                    warn!(
                        error = format!("{error:#}"),
                        "Failed to open WinGet's sources as SYSTEM"
                    );
                    failures + 1
                }
                Err(error) => {
                    warn!(%error, "WinGet source warm-up task failed");
                    failures + 1
                }
            };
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
// Another DLL would run its code as SYSTEM; tests cannot run WinGet as SYSTEM.
fn warm_up(cancel: &CancellationToken) -> anyhow::Result<()> {
    let dll = find_app_installer_dll()?;
    let dll = crate::policy_security::verify_elevated_executable_security(
        &crate::policy_security::ServiceOpener,
        &dll,
        true,
    )?
    .context("WinGet's in-process API was not verified")?;
    verify_app_installer_dll(dll.path(), dll.file())?;

    match run_child(cancel, dll.path(), "", "", WARM_UP_TIMEOUT)? {
        Some((true, _, _)) => Ok(()),
        Some((false, _, stderr)) => {
            let diagnostic: String = String::from_utf8_lossy(&stderr)
                .trim()
                .chars()
                .take(MAX_DIAGNOSTIC_CHARS)
                .collect();
            bail!("{diagnostic}")
        }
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

/// How a child that ran to completion exited: its success, standard output and standard error.
type ChildOutput = (bool, Vec<u8>, Vec<u8>);

/// Runs the Agent's [`INSTALLED_PACKAGE_COMMAND`] as a child, returning how it exited, or `None` when it runs past `timeout`.
// UNTESTED: The child inherits the broker's SYSTEM token, and is killed when it runs too long or the operation is cancelled.
// A child under another token would see a different installed catalog, and one left running could hold the pinned DLL; tests cannot start the Agent as SYSTEM.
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

    let stdout = read_in_background(child.stdout.take());
    let stderr = read_in_background(child.stderr.take());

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
    let drained = |output: std::sync::mpsc::Receiver<Vec<u8>>| {
        output
            .recv_timeout(drain_deadline.saturating_duration_since(Instant::now()))
            .context("the WinGet installed-package query left its output open")
    };
    let stdout = drained(stdout)?;
    let stderr = drained(stderr)?;
    return Ok(Some((status.success(), stdout, stderr)));

    fn read_in_background(pipe: Option<impl std::io::Read + Send + 'static>) -> std::sync::mpsc::Receiver<Vec<u8>> {
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut output = Vec::new();
            if let Some(mut pipe) = pipe {
                let _ = pipe.read_to_end(&mut output);
            }
            let _ = sender.send(output);
        });
        receiver
    }
}

/// Returns the local ID the child reported, failing unless it succeeded and wrote exactly one nonempty line.
fn parse_query_output(success: bool, stdout: &[u8], stderr: &[u8]) -> anyhow::Result<String> {
    if !success {
        let diagnostic: String = String::from_utf8_lossy(stderr)
            .trim()
            .chars()
            .take(MAX_DIAGNOSTIC_CHARS)
            .collect();
        bail!("the WinGet installed-package query failed: {diagnostic}");
    }

    let stdout = std::str::from_utf8(stdout).context("the WinGet installed-package query wrote invalid UTF-8")?;
    let output = stdout.strip_suffix('\n').unwrap_or(stdout);
    let output = output.strip_suffix('\r').unwrap_or(output);
    if output.contains(['\r', '\n']) {
        bail!("the WinGet installed-package query wrote more than one line");
    }
    if output == NOT_INSTALLED {
        bail!("WinGet finds no installed package for it");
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
    verify_app_installer_dll(dll.path(), dll.file())?;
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
    let catalogs = options.Catalogs()?;
    for reference in &references {
        // A query reads the sources as last stored, so that a source update never holds up an update request.
        if !package_id.is_empty() {
            reference.SetPackageCatalogBackgroundUpdateInterval(windows::Foundation::TimeSpan::default())?;
        }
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
    if package_id.is_empty() {
        return Ok(None);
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

    match package.InstalledVersion() {
        Ok(installed) => Ok(Some(installed.Id()?.to_string())),
        // The API returns a null reference, not an error, when the package is not installed.
        Err(error) if error.code().is_ok() => Ok(None),
        Err(error) => Err(error).context("WinGet cannot read the installed version"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §local-elevated-updates
    #[test]
    fn failed_warm_ups_retry_after_1_2_5_and_15_minutes_then_hourly() {
        let minutes = |failures| warm_up_delay(failures).as_secs() / 60;

        assert_eq!([1, 2, 3, 4, 5, 9].map(minutes), [1, 2, 5, 15, 60, 60]);
        assert_eq!(minutes(0), 60, "after a success");
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §local-elevated-updates
    #[test]
    fn microsoft_signed_dll_outside_app_installer_is_refused() {
        let system32 = format!(
            r"{}\System32\kernel32.dll",
            std::env::var("SystemRoot").expect("SystemRoot")
        );
        let path = Path::new(&system32);
        let file = File::open(path).expect("open kernel32.dll");

        let error = verify_app_installer_dll(path, &file).expect_err("kernel32.dll is not App Installer's");
        assert!(error.to_string().contains("not App Installer's"), "{error:#}");
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §local-elevated-updates
    #[test]
    fn query_output_other_than_one_local_id_proves_nothing() {
        for (name, success, stdout) in [
            ("failed", false, r"ARP\Machine\X64\Example"),
            ("not installed", true, ""),
            (
                "two lines",
                true,
                "ARP\\Machine\\X64\\Example\r\nARP\\Machine\\X64\\Other\r\n",
            ),
            ("leading line", true, "\nARP\\Machine\\X64\\Example"),
        ] {
            parse_query_output(success, stdout.as_bytes(), b"").expect_err(name);
        }

        assert_eq!(
            parse_query_output(true, b"ARP\\Machine\\X64\\Example\r\n", b"").expect("one local ID"),
            r"ARP\Machine\X64\Example"
        );
    }
}
