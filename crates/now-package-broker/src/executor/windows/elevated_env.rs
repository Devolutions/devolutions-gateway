//! Environment of the processes the broker runs with an elevated token.
//!
//! The elevated token is the requesting user's linked token, or a LocalSystem token for an elevated Chocolatey plan.
//! The environment block Windows builds for the linked token holds the variables the user sets under `HKCU\Environment` and `HKCU\Volatile Environment`, and several of those make a process load code the user chose: `COR_PROFILER` for .NET Framework, `DOTNET_STARTUP_HOOKS` for .NET, `PSModulePath` for PowerShell, `NUGET_PLUGIN_PATHS` for NuGet credential providers, and the proxy variables, which route downloads through a server the user picks.
//! An elevated process therefore gets the machine environment and a few variables the broker sets, with its profile folders in a folder that only administrators can write.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail};
use tracing::warn;
use win_api_wrappers::identity::account::AccountWithType;
use win_api_wrappers::utils::{self, WideString};

use super::OwnedSecurityDescriptor;
use crate::policy_security;

/// DACL of the profile folders of an elevated process.
///
/// Only SYSTEM and built-in Administrators have access to what is created inside, and the owner to each folder itself.
/// The DACL is protected (`P`) so permissive entries are never inherited from the parent folder.
pub(super) const ADMIN_ONLY_DIRECTORY_DACL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;FA;;;OW)";

/// The environment block of an elevated process, and the profile folder it points to.
///
/// The folder is removed on drop, so the value must outlive every process started with it.
pub(super) struct ElevatedEnvironment {
    vars: HashMap<String, String>,
    profile: PathBuf,
}

impl ElevatedEnvironment {
    /// Builds the environment of a process elevated for the user whose account is `account`, with a new profile folder inside `parent`, or inside the broker's temporary folder.
    ///
    /// The folder has a random name and gets its DACL at creation, so other users can't predict, enter or rename it, even when the parent folder lets them add entries, as SYSTEM's `Windows\Temp` does on older Windows versions.
    // UNTESTED: An elevated process can create files in these folders, and WinGet, Chocolatey and Windows PowerShell installs succeed with this profile.
    // Tests can't obtain an elevated token or create SYSTEM-owned folders, so a profile the elevated token can't write would break elevated runs; check an elevated install with each manager when changing the folders or their DACL.
    pub(super) fn create(parent: Option<&Path>, account: &anyhow::Result<AccountWithType>) -> anyhow::Result<Self> {
        // SECURITY: Without a token, `CreateEnvironmentBlock` reads only the machine variables, so nothing from the user's registry hive or the broker's own environment reaches the elevated process.
        let machine = utils::environment_block(None, false).context("failed to load the machine environment block")?;

        let parent = parent.map_or_else(std::env::temp_dir, Path::to_owned);
        let folders = ProfileFolders::new(&parent.join(format!("devolutions-broker-profile-{}", uuid::Uuid::new_v4())));
        let descriptor = OwnedSecurityDescriptor::from_sddl(ADMIN_ONLY_DIRECTORY_DACL)
            .context("failed to build the elevated profile security descriptor")?;

        // The random name is new, so a failure here leaves nothing behind that drop would have to remove.
        create_directory_with_security_descriptor(&folders.profile, &descriptor)
            .with_context(|| format!("failed to create elevated profile folder {}", folders.profile.display()))?;
        let mut environment = Self {
            vars: HashMap::new(),
            profile: folders.profile.clone(),
        };

        // Each folder gets the descriptor at creation, so none ever exists with permissions inherited from its parent.
        for folder in [
            &folders.app_data_root,
            &folders.app_data,
            &folders.local_app_data,
            &folders.temp,
        ] {
            create_directory_with_security_descriptor(folder, &descriptor)
                .with_context(|| format!("failed to create elevated profile folder {}", folder.display()))?;
        }
        environment.vars = elevated_variables(machine, &folders)?;
        set_account_variables(&mut environment.vars, account);

        Ok(environment)
    }

    pub(super) fn vars(&self) -> &HashMap<String, String> {
        &self.vars
    }

    pub(super) fn var(&self, name: &str) -> Option<&str> {
        var(&self.vars, name)
    }

    pub(super) fn profile(&self) -> &Path {
        &self.profile
    }

    /// Refuse to run LocalSystem Chocolatey with this environment if Chocolatey's `Update-SessionEnvironment` would move `TEMP` out of the run's profile.
    ///
    /// It skips the user variables, which keep `TEMP` in the profile, when `USERNAME` is `SYSTEM` or the computer account, and after a refresh that found `USERNAME` unset or empty; see [`set_account_variables`].
    pub(super) fn verify_refresh_keeps_profile_temp(&self) -> anyhow::Result<()> {
        // A refresh copies the machine's `USERNAME`, `SYSTEM`, into the process and puts back only a name that was set, so a later refresh would skip the user variables.
        let user = self
            .var("USERNAME")
            .filter(|user| !user.is_empty())
            .context("the requester's account name couldn't be looked up")?;
        let computer_account = format!("{}$", self.var("COMPUTERNAME").unwrap_or_default());
        // Chocolatey 2 compares ordinally, and Chocolatey 1 with PowerShell's `-notcontains`, under which every pair of ordinally equal names is equal too.
        for reserved in ["SYSTEM", computer_account.as_str()] {
            let equal = equal_as_powershell_compares(user, reserved)
                .context("failed to compare the requester's account name as Chocolatey's environment refresh does")?;
            if equal {
                // Debug formatting shows the invisible characters that the comparison ignores.
                bail!("Chocolatey's environment refresh treats the requester's account name, {user:?}, as SYSTEM");
            }
        }

        Ok(())
    }

    #[cfg(test)]
    pub(super) fn set_var(&mut self, name: &str, value: &str) {
        set_var(&mut self.vars, name, value);
    }
}

impl Drop for ElevatedEnvironment {
    fn drop(&mut self) {
        if let Err(error) = std::fs::remove_dir_all(&self.profile) {
            warn!(%error, path = %self.profile.display(), "Failed to remove elevated profile folder");
        }
    }
}

/// The folders an elevated process uses as its profile, laid out as in a user profile.
struct ProfileFolders {
    profile: PathBuf,
    app_data_root: PathBuf,
    app_data: PathBuf,
    local_app_data: PathBuf,
    temp: PathBuf,
}

impl ProfileFolders {
    fn new(profile: &Path) -> Self {
        let app_data_root = profile.join("AppData");
        let local_app_data = app_data_root.join("Local");

        Self {
            profile: profile.to_owned(),
            app_data: app_data_root.join("Roaming"),
            temp: local_app_data.join("Temp"),
            local_app_data,
            app_data_root,
        }
    }
}

/// Returns the environment of an elevated process: the `machine` variables, with the profile variables pointing into `folders`.
///
/// Package managers find their caches, downloads and per-user configuration through these variables, and .NET and the shell resolve the AppData known folders through them, so the user can't plant or swap files there.
fn elevated_variables(
    mut vars: HashMap<String, String>,
    folders: &ProfileFolders,
) -> anyhow::Result<HashMap<String, String>> {
    let module_path = windows_powershell_module_path(&vars)?;

    for (name, folder) in [
        ("USERPROFILE", &folders.profile),
        ("APPDATA", &folders.app_data),
        ("LOCALAPPDATA", &folders.local_app_data),
        ("TEMP", &folders.temp),
        ("TMP", &folders.temp),
    ] {
        let folder = folder
            .to_str()
            .context("elevated profile folder path is not valid Unicode")?;
        set_var(&mut vars, name, folder);
    }
    set_var(&mut vars, "PSModulePath", &module_path);

    Ok(vars)
}

/// Returns the `PSModulePath` of an elevated process: the Windows PowerShell module folders under the system folder and under Program Files, in the order that differs from the machine value.
///
/// SECURITY: Windows PowerShell, including a PowerShell host inside another process such as Chocolatey, puts the user's module folders first when the process `PSModulePath` equals the machine value.
/// It reads them from `HKCU\Environment` and the user's Documents folder, not from the process environment, so the value must differ from the machine value.
/// The machine value lists Program Files first by default, so the system folder comes first unless the machine value already lists the two folders that way.
// UNTESTED: A PowerShell host inside another process applies the same rule as `powershell.exe`, which the tests run.
// If Chocolatey's host computed the path differently, its package scripts could import the user's modules; check with a package script that prints `$env:PSModulePath` in an elevated run.
fn windows_powershell_module_path(machine: &HashMap<String, String>) -> anyhow::Result<String> {
    let system_root = var(machine, "SystemRoot").context("the machine environment has no SystemRoot")?;
    let program_files = var(machine, "ProgramFiles").context("the machine environment has no ProgramFiles")?;
    let system_folder = format!(r"{system_root}\System32\WindowsPowerShell\v1.0\Modules");
    let program_files_folder = format!(r"{program_files}\WindowsPowerShell\Modules");
    let system_first = format!("{system_folder};{program_files_folder}");

    // Entries are compared without case, surrounding spaces, trailing backslashes or empty entries, so a machine value that differs only in how it is written still counts as the same order.
    // Choosing the other order costs nothing, so the comparison errs toward a match.
    let machine_lists_system_first = var(machine, "PSModulePath").is_some_and(|machine_value| {
        normalized_entries(&expand_variables(machine_value, machine)).eq(normalized_entries(&system_first))
    });
    if machine_lists_system_first {
        return Ok(format!("{program_files_folder};{system_folder}"));
    }

    return Ok(system_first);

    fn normalized_entries(module_path: &str) -> impl Iterator<Item = String> + '_ {
        module_path
            .split(';')
            .map(|entry| entry.trim().trim_end_matches('\\').to_ascii_lowercase())
            .filter(|entry| !entry.is_empty())
    }
}

/// Expands each `%NAME%` reference in `value` that names a variable in `vars`, as the machine block can hold references to variables defined after the one that uses them.
pub(super) fn expand_variables(value: &str, vars: &HashMap<String, String>) -> String {
    let mut expanded = String::with_capacity(value.len());
    let mut rest = value;

    while let Some(start) = rest.find('%') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('%') else {
            break;
        };

        expanded.push_str(&rest[..start]);
        match var(vars, &after[..end]) {
            Some(replacement) => {
                expanded.push_str(replacement);
                rest = &after[end + 1..];
            }
            None => {
                // An unknown name stays as written; its closing `%` may open the next reference.
                expanded.push('%');
                rest = after;
            }
        }
    }
    expanded.push_str(rest);

    expanded
}

/// Sets `USERNAME` and `USERDOMAIN` to the names of `account`, the user's account.
///
/// The machine block names SYSTEM as the user, and the user's own block can set any name, which a package script that grants rights to `%USERNAME%` would then apply to an account the user chose.
///
/// A LocalSystem plan gets the requester's names too, which keeps its `TEMP` in the run's profile.
/// Chocolatey's `Update-SessionEnvironment`, which package scripts call, resets `TEMP` to the machine value, `C:\Windows\Temp`, where users can create entries, and reads the user value after it only when `USERNAME` is neither `SYSTEM` nor the computer account.
/// SYSTEM's own value then expands into the run's profile, as long as it is Windows' default, `%USERPROFILE%\AppData\Local\Temp`, which only administrators and SYSTEM can change.
/// A refresh leaves the machine's `SYSTEM` in an unset or empty `USERNAME`, so later refreshes skip the user value.
fn set_account_variables(vars: &mut HashMap<String, String>, account: &anyhow::Result<AccountWithType>) {
    match account {
        Ok(account) => {
            set_var(vars, "USERNAME", &account.name.to_string_lossy());
            set_var(vars, "USERDOMAIN", &account.domain_name.to_string_lossy());
        }
        Err(error) => {
            warn!(
                error = format!("{error:#}"),
                "Failed to look up the elevated user's account name"
            );
            vars.retain(|name, _| !(same_var_name(name, "USERNAME") || same_var_name(name, "USERDOMAIN")));
        }
    }
}

/// Whether PowerShell's `-contains` and `-notcontains` treat `left` and `right` as equal.
///
/// Windows PowerShell compares strings in the invariant culture ignoring case, which .NET Framework runs as `CompareStringEx` with these flags.
/// That comparison ignores characters such as the soft hyphen and folds forms such as `ˢ` and `ﬆ`, which lowercasing leaves apart.
fn equal_as_powershell_compares(left: &str, right: &str) -> windows::core::Result<bool> {
    use windows::Win32::Globalization::{
        CSTR_EQUAL, CompareStringEx, LOCALE_NAME_INVARIANT, NORM_IGNORECASE, NORM_LINGUISTIC_CASING,
    };

    let left: Vec<u16> = left.encode_utf16().collect();
    let right: Vec<u16> = right.encode_utf16().collect();

    // SAFETY: Both slices outlive the call, which reads only their elements, and the invariant locale name is a static string.
    let result = unsafe {
        CompareStringEx(
            LOCALE_NAME_INVARIANT,
            NORM_IGNORECASE | NORM_LINGUISTIC_CASING,
            &left,
            &right,
            None,
            None,
            None,
        )
    };

    if result.0 == 0 {
        return Err(windows::core::Error::from_win32());
    }

    Ok(result == CSTR_EQUAL)
}

/// Whether Windows treats `left` and `right` as the name of one environment variable.
///
/// Windows compares the names ignoring case with its uppercase table, which covers more than ASCII letters, so `%ÉTAPE%` expands to the value of `étape`.
fn same_var_name(left: &str, right: &str) -> bool {
    policy_security::os_strings_match_case_insensitive(OsStr::new(left), OsStr::new(right))
}

fn var<'a>(vars: &'a HashMap<String, String>, name: &str) -> Option<&'a str> {
    vars.iter()
        .find(|(candidate, _)| same_var_name(candidate, name))
        .map(|(_, value)| value.as_str())
}

/// Sets `name` to `value`, replacing the variable under any casing of its name.
fn set_var(vars: &mut HashMap<String, String>, name: &str, value: &str) {
    vars.retain(|candidate, _| !same_var_name(candidate, name));
    vars.insert(name.to_owned(), value.to_owned());
}

/// Creates the folder at `path` with `descriptor`, failing if it already exists.
pub(super) fn create_directory_with_security_descriptor(
    path: &Path,
    descriptor: &OwnedSecurityDescriptor,
) -> anyhow::Result<()> {
    use windows::Win32::Foundation::FALSE;
    use windows::Win32::Security::SECURITY_ATTRIBUTES;
    use windows::Win32::Storage::FileSystem::CreateDirectoryW;

    let security_attributes = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).expect("SECURITY_ATTRIBUTES size fits in u32"),
        lpSecurityDescriptor: descriptor.0.0,
        bInheritHandle: FALSE,
    };
    let path = WideString::from(path);

    // SAFETY: `path` is a valid null-terminated UTF-16 path and `security_attributes` points to a valid structure that outlives the call; the kernel copies the descriptor at creation.
    unsafe {
        CreateDirectoryW(
            path.as_pcwstr(),
            Some(&security_attributes as *const SECURITY_ATTRIBUTES),
        )
    }
    .context("CreateDirectoryW failed")?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use win_api_wrappers::identity::sid::Sid;

    use super::*;

    /// Variables the broker sets in an elevated process instead of taking them from the machine.
    const BROKER_SET: [&str; 8] = [
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "TEMP",
        "TMP",
        "PSModulePath",
        "USERNAME",
        "USERDOMAIN",
    ];

    // oracle: regression DGW-509
    #[test]
    fn elevated_environment_is_the_machine_environment_with_an_admin_only_profile() {
        let machine = utils::environment_block(None, false).expect("load the machine environment block");
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let elevated = ElevatedEnvironment::create(Some(temp_dir.path()), &current_user().lookup_account(None))
            .expect("build the elevated environment");
        let vars = elevated.vars();

        for (name, value) in &machine {
            if !BROKER_SET.iter().any(|set| set.eq_ignore_ascii_case(name)) {
                assert_eq!(var(vars, name), Some(value.as_str()), "machine variable {name}");
            }
        }
        for (name, value) in vars {
            if BROKER_SET.iter().any(|set| set.eq_ignore_ascii_case(name)) {
                continue;
            }
            assert_eq!(
                var(&machine, name),
                Some(value.as_str()),
                "{name} is not a machine variable"
            );
        }
        for name in ["USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP"] {
            let folder = Path::new(var(vars, name).unwrap_or_else(|| panic!("{name} is set")));
            assert!(folder.starts_with(elevated.profile()), "{name} is {}", folder.display());
            // Protected DACL: SYSTEM and Administrators get full access to the folder and what it holds, and the folder's owner gets full access to the folder only.
            assert_eq!(
                super::super::tests::read_file_dacl_sddl(folder),
                "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;FA;;;OW)",
                "{name} folder"
            );
        }

        let profile = elevated.profile().to_owned();
        drop(elevated);
        assert!(!profile.exists(), "the profile folder is removed with the environment");
    }

    // oracle: reference chocolatey/choco@194ac6262ac75571c44aa0a431c3ab6f36fa73be:src/Chocolatey.PowerShell/Helpers/EnvironmentHelper.cs:220-232 and chocolatey/choco@d310003c28c8c152552dc9fa774f3cd63a5c7819:src/chocolatey.resources/helpers/functions/Update-SessionEnvironment.ps1:69-73 read the user variables unless USERNAME is SYSTEM or COMPUTERNAME followed by $
    // oracle: reference the same files at EnvironmentHelper.cs:258-262 and Update-SessionEnvironment.ps1:93 put back only a USERNAME that was set, after copying the machine's USERNAME, SYSTEM
    // oracle: reference Windows PowerShell 5.1.26100 evaluating the test at Update-SessionEnvironment.ps1:70 with COMPUTERNAME set to HOST-K: it skips the user scope for each name below marked refused, other than the missing and empty ones, and reads it for each marked allowed
    #[test]
    fn requesters_named_like_system_get_no_local_system_chocolatey_run() {
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let mut elevated = ElevatedEnvironment::create(Some(temp_dir.path()), &current_user().lookup_account(None))
            .expect("build the elevated environment");
        elevated.set_var("COMPUTERNAME", "HOST-K");

        for (user, refused) in [
            (Some("SYSTEM"), true),
            (Some("system"), true),
            (Some("HOST-K$"), true),
            (Some("host-k$"), true),
            (Some(""), true),
            (None, true),
            // Kelvin sign.
            (Some("host-\u{212A}$"), true),
            // Soft hyphen.
            (Some("SYS\u{AD}TEM"), true),
            // Modifier letter small s.
            (Some("\u{2E2}ystem"), true),
            // `st` ligature.
            (Some("SY\u{FB06}EM"), true),
            // Zero-width joiner and soft hyphen.
            (Some("HOST-K\u{200D}$"), true),
            (Some("HOST-K\u{AD}$"), true),
            (Some("alice"), false),
            (Some("SYSTEM2"), false),
            (Some("HOST-K"), false),
            (Some("SYS-TEM"), false),
            // Long s.
            (Some("sy\u{17F}tem"), false),
            // Zero-width space.
            (Some("SYS\u{200B}TEM"), false),
            // Full-width letters.
            (Some("\u{FF33}\u{FF39}\u{FF33}\u{FF34}\u{FF25}\u{FF2D}"), false),
        ] {
            elevated.vars.retain(|name, _| !name.eq_ignore_ascii_case("USERNAME"));
            if let Some(user) = user {
                elevated.set_var("USERNAME", user);
            }

            assert_eq!(
                elevated.verify_refresh_keeps_profile_temp().is_err(),
                refused,
                "{user:?}"
            );
        }
    }

    // oracle: mutant formatting the requester's name with `Display`, which prints the soft hyphen invisibly so that the name reads as `SYSTEM`
    #[test]
    fn the_refusal_shows_the_characters_the_comparison_ignores() {
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let mut elevated = ElevatedEnvironment::create(Some(temp_dir.path()), &current_user().lookup_account(None))
            .expect("build the elevated environment");
        elevated.set_var("USERNAME", "SYS\u{AD}TEM");

        let error = elevated
            .verify_refresh_keeps_profile_temp()
            .expect_err("Chocolatey's comparison ignores the soft hyphen");

        assert!(format!("{error:#}").contains(r"SYS\u{ad}TEM"), "{error:#}");
    }

    // oracle: reference powershell.exe (Windows PowerShell 5.1), run live with the elevated environment
    #[test]
    fn windows_powershell_keeps_the_elevated_module_path() {
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let elevated = ElevatedEnvironment::create(Some(temp_dir.path()), &current_user().lookup_account(None))
            .expect("build the elevated environment");
        let machine_folders = ["SystemRoot", "ProgramFiles"].map(|name| {
            PathBuf::from(
                var(elevated.vars(), name)
                    .unwrap_or_else(|| panic!("{name} is set"))
                    .to_lowercase(),
            )
        });

        let output = std::process::Command::new(super::super::trusted_windows_powershell_executable())
            .args(["-NoProfile", "-NonInteractive", "-Command", "$env:PSModulePath"])
            .env_clear()
            .envs(elevated.vars())
            .stdin(std::process::Stdio::null())
            .output()
            .expect("run Windows PowerShell");
        assert!(output.status.success(), "{output:?}");

        let module_path = String::from_utf8_lossy(&output.stdout);
        for folder in module_path.trim().split(';').filter(|folder| !folder.is_empty()) {
            let folder = PathBuf::from(folder.to_lowercase());
            assert!(
                machine_folders.iter().any(|machine| folder.starts_with(machine)),
                "Windows PowerShell added {} to the module path {module_path}",
                folder.display()
            );
        }
    }

    // oracle: regression DGW-509
    #[test]
    fn a_machine_module_path_listing_the_system_folder_first_gets_the_program_files_folder_first() {
        let cases = [
            (
                "with references",
                r"%SystemRoot%\System32\WindowsPowerShell\v1.0\Modules;%ProgramFiles%\WindowsPowerShell\Modules",
            ),
            (
                "written differently",
                r"c:\windows\system32\WindowsPowerShell\v1.0\Modules\; C:\Program Files\WindowsPowerShell\Modules;",
            ),
        ];

        for (name, machine_value) in cases {
            let machine = HashMap::from([
                ("SystemRoot".to_owned(), r"C:\Windows".to_owned()),
                ("ProgramFiles".to_owned(), r"C:\Program Files".to_owned()),
                ("PSModulePath".to_owned(), machine_value.to_owned()),
            ]);

            let module_path = windows_powershell_module_path(&machine).expect("build the module path");

            assert_eq!(
                module_path,
                r"C:\Program Files\WindowsPowerShell\Modules;C:\Windows\System32\WindowsPowerShell\v1.0\Modules",
                "{name}"
            );
        }
    }

    // oracle: regression DGW-509
    #[test]
    fn elevated_environment_names_the_requesting_user() {
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let elevated = ElevatedEnvironment::create(Some(temp_dir.path()), &current_user().lookup_account(None))
            .expect("build the elevated environment");

        // Windows sets these at logon for the account running the tests.
        for name in ["USERNAME", "USERDOMAIN"] {
            let expected = std::env::var(name).unwrap_or_else(|_| panic!("{name} is set for the test's own user"));
            let actual = var(elevated.vars(), name).unwrap_or_else(|| panic!("{name} is set"));
            assert!(
                actual.eq_ignore_ascii_case(&expected),
                "{name} is {actual}, expected {expected}"
            );
        }
    }

    // oracle: regression DGW-509
    #[test]
    fn an_unresolvable_user_leaves_no_account_name() {
        let unknown = Sid::from_string_sid(
            &win_api_wrappers::identity::sid::StringSid::from_str("S-1-5-21-1-2-3-9999").expect("valid string SID"),
        )
        .expect("parse the SID");
        let mut vars = HashMap::from([("USERNAME".to_owned(), "SYSTEM".to_owned())]);

        set_account_variables(&mut vars, &unknown.lookup_account(None));

        assert_eq!(
            var(&vars, "USERNAME"),
            None,
            "the elevated process must not be told it runs as SYSTEM"
        );
        assert_eq!(var(&vars, "USERDOMAIN"), None);
    }

    fn current_user() -> Sid {
        crate::impersonation::tests::current_process_token()
            .sid_and_attributes()
            .expect("query the token user")
            .sid
    }
}
