//! WinGet command-line builder.

use anyhow::bail;
use now_policy_api::{Architecture, ManagerName, Operation, PackageRequest, Scope};

use super::{
    SourceChoice, set_if_specified, set_if_true, uses_default_source, validate_batch_arguments,
    validate_package_version, validate_source_name,
};

/// Build the WinGet command line from a validated request.
///
/// Returns the command as a list of arguments (first element is the executable).
pub fn build_winget_command(request: &PackageRequest) -> anyhow::Result<Vec<String>> {
    build(
        request,
        SourceChoice::Request,
        None,
        PackageAgreements::AfterCustomParameters,
    )
}

/// Where a WinGet command has `--accept-package-agreements`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PackageAgreements {
    /// After the custom parameters, where one of them can take the option as its value or move it after a `--`.
    AfterCustomParameters,
    /// Before the custom parameters, as every other option the broker builds.
    BeforeCustomParameters,
}

/// Arguments WinGet hands to the installer it runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InstallerArguments<'a> {
    /// Arguments added to the ones WinGet passes to the installer.
    Append(&'a str),
    /// Arguments replacing the ones WinGet passes to the installer.
    Replace(&'a str),
}

/// Build the WinGet command line of a request that may carry installer arguments, on the source that `source` chooses.
///
/// Every option the broker builds comes before the custom parameters, so that no custom parameter takes one of them
/// as its value or moves it after a `--`.
pub(crate) fn build_winget_command_with(
    request: &PackageRequest,
    source: SourceChoice,
    installer_arguments: Option<InstallerArguments<'_>>,
) -> anyhow::Result<Vec<String>> {
    build(
        request,
        source,
        installer_arguments,
        PackageAgreements::BeforeCustomParameters,
    )
}

fn build(
    request: &PackageRequest,
    source: SourceChoice,
    installer_arguments: Option<InstallerArguments<'_>>,
    package_agreements: PackageAgreements,
) -> anyhow::Result<Vec<String>> {
    let source = if uses_default_source("WinGet", request, source)? {
        None
    } else {
        validate_source_name("WinGet", &request.source.name)?;
        Some(request.source.name.as_str())
    };
    if !matches!(request.operation, Operation::Uninstall)
        && let Some(version) = request.package.version.as_deref()
    {
        validate_package_version("WinGet", version, &[])?;
    }
    // WinGet could read such an id as an option rather than as the value of `--id`.
    if request.package.id.0.starts_with('-') {
        bail!("WinGet package id cannot start with a hyphen");
    }
    validate_custom_parameters(request)?;

    let operation = match request.operation {
        Operation::Install => "install",
        Operation::Update => "upgrade",
        Operation::Uninstall => "uninstall",
    };

    let mut command = vec![
        "winget.exe".to_owned(),
        operation.to_owned(),
        "--id".to_owned(),
        request.package.id.0.clone(),
        "--exact".to_owned(),
        "--accept-source-agreements".to_owned(),
    ];

    // Without `--source`, WinGet searches its configured sources, or the installed package for uninstall.
    // UNTESTED: An elevated run resolves a source name only through configuration that administrators control.
    // WinGet defines sources only in its built-in list, machine Group Policy, and registrations that it verifies
    // against a hash only administrators can write.
    // If WinGet accepted a source the user defines, elevated runs would have to refuse named sources.
    // Check with `winget source add` from a non-elevated shell after an upgrade.
    if let Some(source) = source {
        command.splice(4..4, ["--source".to_owned(), source.to_owned()]);
    }

    // Version pinning applies to install/update; uninstall removes whatever version is
    // installed (pinning a possibly-mismatched version would fail the uninstall).
    if !matches!(request.operation, Operation::Uninstall) {
        set_if_specified(&mut command, "--version", request.package.version.as_deref());
    }

    set_if_specified(
        &mut command,
        "--architecture",
        request.package.architecture.map(|arch| match arch {
            Architecture::X86 => "x86",
            Architecture::X64 => "x64",
            Architecture::Arm64 => "arm64",
            Architecture::Neutral => "neutral",
        }),
    );

    set_if_specified(
        &mut command,
        "--scope",
        match request.options.scope {
            Some(Scope::User) => Some("user"),
            Some(Scope::Machine) => Some("machine"),
            None => None,
        },
    );

    set_if_true(&mut command, "--interactive", request.options.interactive);

    set_if_true(&mut command, "--silent", !request.options.interactive);
    set_if_true(&mut command, "--disable-interactivity", !request.options.interactive);

    set_if_true(&mut command, "--ignore-security-hash", request.options.skip_hash_check);

    set_if_specified(
        &mut command,
        "--location",
        request.options.custom_install_location.as_deref(),
    );

    // `--no-upgrade` only applies to install (skip if a version is already present).
    if matches!(request.operation, Operation::Install) {
        set_if_true(&mut command, "--no-upgrade", request.options.no_upgrade);
    }

    // `--uninstall-previous` applies to upgrade (remove the previous version).
    if matches!(request.operation, Operation::Update) {
        set_if_true(&mut command, "--uninstall-previous", request.options.uninstall_previous);
    }

    // The installer arguments come before the custom parameters, so that no custom parameter takes them as its value
    // or moves them after a `--`.
    // `winget uninstall` takes neither option.
    if matches!(request.operation, Operation::Install | Operation::Update) {
        match installer_arguments {
            Some(InstallerArguments::Append(arguments)) => {
                command.push("--custom".to_owned());
                command.push(arguments.to_owned());
            }
            Some(InstallerArguments::Replace(arguments)) => {
                command.push("--override".to_owned());
                command.push(arguments.to_owned());
            }
            None => {}
        }
    }

    let accepts_package_agreements = matches!(request.operation, Operation::Install | Operation::Update);
    if accepts_package_agreements && package_agreements == PackageAgreements::BeforeCustomParameters {
        command.push("--accept-package-agreements".to_owned());
    }

    // Append any custom parameters.
    for param in &request.options.custom_parameters {
        if !param.is_empty() {
            command.push(param.0.clone());
        }
    }

    if accepts_package_agreements && package_agreements == PackageAgreements::AfterCustomParameters {
        command.push("--accept-package-agreements".to_owned());
    }

    // The Windows executor runs WinGet through a generated batch script.
    validate_batch_arguments("WinGet", &command)?;

    Ok(command)
}

/// Reject custom parameters whose effect policy evaluation cannot see.
fn validate_custom_parameters(request: &PackageRequest) -> anyhow::Result<()> {
    for parameter in &request.options.custom_parameters {
        if crate::evaluator::has_non_ascii_option_name(&parameter.0) {
            bail!("WinGet custom option names must be ASCII: {}", parameter.0);
        }
        // WinGet strips every leading `-` of a long option, so `---override` is `--override`, which a
        // `DeniedCustomParameters` pattern written for `--override` does not match.
        if parameter.0.starts_with("---") {
            bail!(
                "WinGet custom options must start with at most two hyphens: {}",
                parameter.0
            );
        }
    }

    let custom = crate::evaluator::custom_options(ManagerName::Winget, &request.options.custom_parameters);
    if custom.changes_source {
        bail!("WinGet custom parameters cannot change the package source");
    }
    if request.operation == Operation::Update && custom.selects_all_packages {
        bail!("WinGet custom parameters cannot upgrade every installed package");
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use now_policy_api::*;

    use super::*;

    fn make_request() -> PackageRequest {
        PackageRequest {
            request_kind: PackageRequestKind,
            request_version: API_VERSION_STR.into(),
            request_id: ResourceId::from("req-1"),
            created_at: Utc::now(),
            operation: Operation::Install,
            manager: ManagerName::Winget,
            source: RequestSource {
                name: "winget".to_owned(),
                url: None,
            },
            package: RequestPackage {
                id: PackageIdentifier::from("Mozilla.Firefox".to_owned()),
                version: None,
                architecture: None,
                channel: None,
            },
            options: RequestOptions {
                scope: None,
                interactive: false,
                skip_hash_check: false,
                pre_release: false,
                custom_install_location: None,
                custom_parameters: Vec::new(),
                pre_operation_command: None,
                post_operation_command: None,
                kill_before_operation: Vec::new(),
                uninstall_previous: false,
                no_upgrade: false,
            },
            client: ClientContext {
                transport: Transport::HttpNamedPipe,
                requested_elevation: Elevation::Elevated,
                effective_user: "DOMAIN\\user".to_owned(),
                client_executable_path: "C:\\Program Files\\Devolutions\\Package Broker\\PackageBrokerClient.exe"
                    .to_owned(),
                client_version: "1.0.0".to_owned(),
            },
            include_command_preview: false,
            capture_output: false,
        }
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[test]
    fn empty_source_omits_source_flag_for_update_and_uninstall() {
        for (operation, verb) in [(Operation::Update, "upgrade"), (Operation::Uninstall, "uninstall")] {
            let mut request = make_request();
            request.operation = operation;
            request.source.name = String::new();
            let cmd = build_winget_command(&request).expect("build command");
            assert_eq!(cmd[1], verb);
            assert!(!cmd.contains(&"--source".to_owned()));
            // oracle: mutant dropping the exact package-id selector, which would let an empty-source command match other packages
            assert_eq!(&cmd[2..5], ["--id", "Mozilla.Firefox", "--exact"]);
        }

        let mut request = make_request();
        request.operation = Operation::Update;
        let cmd = build_winget_command(&request).expect("build command");
        assert_eq!(&cmd[4..6], ["--source", "winget"]);
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[test]
    fn empty_source_is_rejected_for_install_and_with_url() {
        let mut request = make_request();
        request.source.name = String::new();
        build_winget_command(&request).expect_err("install requires a source");

        request.operation = Operation::Uninstall;
        request.source.url = Some("https://example.test/".to_owned());
        build_winget_command(&request).expect_err("empty source cannot carry a URL");
    }
    #[test]
    fn test_basic_install_command() {
        let request = make_request();
        let cmd = build_winget_command(&request).expect("build command");
        assert_eq!(cmd[0], "winget.exe");
        assert_eq!(cmd[1], "install");
        assert!(cmd.contains(&"--id".to_owned()));
        assert!(cmd.contains(&"Mozilla.Firefox".to_owned()));
        assert!(cmd.contains(&"--silent".to_owned()));
        assert!(cmd.contains(&"--accept-source-agreements".to_owned()));
    }

    #[test]
    fn test_upgrade_command() {
        let mut request = make_request();
        request.operation = Operation::Update;
        request.package.version = Some(VersionString("120.0.0".to_owned()));

        let cmd = build_winget_command(&request).expect("build command");
        assert_eq!(cmd[1], "upgrade");
        assert!(cmd.contains(&"--version".to_owned()));
        assert!(cmd.contains(&"120.0.0".to_owned()));
    }

    #[test]
    fn test_no_upgrade_flag_on_install_only() {
        let mut request = make_request();
        request.options.no_upgrade = true;

        // Install: flag is emitted.
        let cmd = build_winget_command(&request).expect("build command");
        assert!(cmd.contains(&"--no-upgrade".to_owned()));

        // Update: `--no-upgrade` is not an upgrade flag, so it must not appear.
        request.operation = Operation::Update;
        let cmd = build_winget_command(&request).expect("build command");
        assert!(!cmd.contains(&"--no-upgrade".to_owned()));
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[test]
    fn versioned_remote_install_does_not_force_or_skip_hash_checks() {
        let mut request = make_request();
        request.package.version = Some(VersionString("1.2.3".to_owned()));
        request.options.no_upgrade = true;

        let command = super::super::build_remote_grant_command(&request).expect("build remote command");

        assert!(command.contains(&"--no-upgrade".to_owned()));
        assert!(command.contains(&"--version".to_owned()));
        assert!(!command.contains(&"--force".to_owned()));
        assert!(!command.contains(&"--ignore-security-hash".to_owned()));
    }

    #[test]
    fn test_uninstall_previous_flag_on_update_only() {
        let mut request = make_request();
        request.options.uninstall_previous = true;

        // Install: `--uninstall-previous` is an upgrade flag, so it must not appear.
        let cmd = build_winget_command(&request).expect("build command");
        assert!(!cmd.contains(&"--uninstall-previous".to_owned()));

        // Update: flag is emitted.
        request.operation = Operation::Update;
        let cmd = build_winget_command(&request).expect("build command");
        assert!(cmd.contains(&"--uninstall-previous".to_owned()));
    }

    #[test]
    fn test_uninstall_omits_version() {
        let mut request = make_request();
        request.operation = Operation::Uninstall;
        request.package.version = Some(VersionString("120.0.0".to_owned()));

        // Even when the request carries a version, uninstall must not pin it.
        let cmd = build_winget_command(&request).expect("build command");
        assert_eq!(cmd[1], "uninstall");
        assert!(!cmd.contains(&"--version".to_owned()));
        assert!(!cmd.contains(&"120.0.0".to_owned()));
    }

    #[test]
    fn batch_metacharacters_are_rejected() {
        for metacharacter in crate::command_builder::BATCH_METACHARACTERS {
            let mut request = make_request();
            request.package.id = PackageIdentifier::from(format!("Vendor{metacharacter}Package"));
            build_winget_command(&request).expect_err("package id metacharacter must be rejected");

            let mut request = make_request();
            request.options.custom_parameters = vec![CustomParameterString(format!("--override=a{metacharacter}b"))];
            build_winget_command(&request).expect_err("custom parameter metacharacter must be rejected");

            let mut request = make_request();
            request.options.custom_install_location = Some(format!("C:\\Tools{metacharacter}"));
            build_winget_command(&request).expect_err("install location metacharacter must be rejected");
        }
    }

    #[test]
    fn version_and_source_reject_unsupported_characters() {
        for version in ["1.0 beta", "1.0\"", "1.0&x", "-1.0", ""] {
            let mut request = make_request();
            request.package.version = Some(VersionString(version.to_owned()));
            build_winget_command(&request).expect_err("unsupported version must be rejected");
        }

        for source in ["win\"get", "win&get", "-winget", "", "winget/x"] {
            let mut request = make_request();
            request.source.name = source.to_owned();
            build_winget_command(&request).expect_err("unsupported source must be rejected");
        }
    }

    // oracle: contract Devolutions/now-libraries@469ce8575463:policies/CONTRACT.policy.md §reading
    #[test]
    fn package_id_starting_with_a_hyphen_is_rejected() {
        for operation in [Operation::Install, Operation::Update, Operation::Uninstall] {
            let mut request = make_request();
            request.operation = operation;
            request.package.id = PackageIdentifier::from("-Mozilla.Firefox".to_owned());
            build_winget_command(&request).expect_err("leading hyphen must be rejected");
        }

        let mut request = make_request();
        request.package.id = PackageIdentifier::from("Mozilla-Firefox".to_owned());
        build_winget_command(&request).expect("inner hyphen is accepted");
    }

    // oracle: contract Devolutions/now-libraries@469ce8575463:policies/CONTRACT.policy.md §manager-winget
    #[test]
    fn custom_parameters_that_change_the_source_are_rejected() {
        for values in [
            &["--source", "msstore"][..],
            &["--Source=msstore"],
            &["-s", "msstore"],
            &["-es", "msstore"],
            &["--manifest", r"C:\m.yaml"],
            &["-m", r"C:\m.yaml"],
            &["--dependency-source", "other"],
            // `--log` takes no value in the contract's reading, so `-s` is read as an option.
            &["--log", "-s"],
        ] {
            for operation in [Operation::Install, Operation::Update, Operation::Uninstall] {
                let mut request = make_request();
                request.operation = operation;
                request.options.custom_parameters = custom_parameters(values);
                build_winget_command(&request).expect_err("source-changing parameter must be rejected");
            }
        }

        for values in [&["--", "--source", "msstore"][..], &["-S"], &["--location", "-s"]] {
            let mut request = make_request();
            request.options.custom_parameters = custom_parameters(values);
            build_winget_command(&request).expect("no source option is named");
        }
    }

    // oracle: contract Devolutions/now-libraries@469ce8575463:policies/CONTRACT.policy.md §manager-winget
    #[test]
    fn update_custom_parameters_that_select_every_package_are_rejected() {
        for values in [&["--all"][..], &["--recurse"], &["-r"], &["-er"]] {
            let mut request = make_request();
            request.operation = Operation::Update;
            request.options.custom_parameters = custom_parameters(values);
            build_winget_command(&request).expect_err("all-packages parameter must be rejected on update");
        }

        // On install, `-r` is `--rename`.
        let mut request = make_request();
        request.options.custom_parameters = custom_parameters(&["-r", "tool.exe"]);
        build_winget_command(&request).expect("rename is accepted on install");
    }

    // oracle: contract Devolutions/now-libraries@469ce8575463:policies/CONTRACT.policy.md §reading
    #[test]
    fn non_ascii_custom_option_names_are_rejected() {
        for value in ["--\u{212A}", "-\u{212A}", "--silent\u{e9}=1"] {
            let mut request = make_request();
            request.options.custom_parameters = custom_parameters(&[value]);
            build_winget_command(&request).expect_err("non-ASCII option name must be rejected");
        }

        let mut request = make_request();
        request.options.custom_parameters = custom_parameters(&["--log=C:\\Temp\\\u{e9}.txt"]);
        build_winget_command(&request).expect("a non-ASCII value is accepted");

        // The contract reads every element that starts with `-` as naming an option, values included.
        let mut request = make_request();
        request.options.custom_parameters = custom_parameters(&["--custom", "-\u{e9}"]);
        build_winget_command(&request).expect_err("an option-like value is checked too");
    }

    // oracle: reference winget-cli `ParseArgumentsStateMachine::StepInternal`, which strips every leading `-` of a long option
    #[test]
    fn long_options_with_surplus_hyphens_are_rejected() {
        for value in ["---override=/DIR=C:\\Windows", "---source=msstore", "----silent"] {
            let mut request = make_request();
            request.options.custom_parameters = custom_parameters(&[value]);
            build_winget_command(&request).expect_err(value);
        }
    }

    fn custom_parameters(values: &[&str]) -> Vec<CustomParameterString> {
        values
            .iter()
            .map(|value| CustomParameterString((*value).to_owned()))
            .collect()
    }
}
