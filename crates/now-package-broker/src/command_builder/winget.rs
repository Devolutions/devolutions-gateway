//! WinGet command-line builder.

use anyhow::bail;
use now_policy_api::{Architecture, Elevation, Operation, PackageRequest, Scope};

use super::{
    set_if_specified, set_if_true, uses_default_source, validate_batch_arguments, validate_package_version,
    validate_source_name,
};

/// Build the WinGet command line from a validated request.
///
/// Returns the command as a list of arguments (first element is the executable).
pub fn build_winget_command(request: &PackageRequest) -> anyhow::Result<Vec<String>> {
    if request.operation == Operation::Update
        && request.client.requested_elevation == Elevation::Elevated
        && (request.options.scope == Some(Scope::User)
            || crate::evaluator::effective_scope(request) == Some(Scope::User))
    {
        bail!("elevated WinGet updates cannot target user scope");
    }

    let source = if uses_default_source("WinGet", request)? {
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

    let is_elevated_update = request.operation == Operation::Update
        && crate::evaluator::effective_execution_elevation(request) == Elevation::Elevated;
    let has_custom_scope = request.options.custom_parameters.iter().any(|param| {
        param.0.eq_ignore_ascii_case("--scope")
            || param
                .0
                .get(..8)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("--scope="))
    });
    set_if_specified(
        &mut command,
        "--scope",
        match request.options.scope {
            Some(Scope::User) => Some("user"),
            Some(Scope::Machine) => Some("machine"),
            // Elevated WinGet upgrades must target machine scope so the upgrade cannot select a
            // coexisting user-scope installation that differs from the machine-installed pre-check.
            None if is_elevated_update && !has_custom_scope => Some("machine"),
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

    // Elevated updates skip dependency processing so missing packages cannot be installed
    // unchecked alongside an approved update.
    if is_elevated_update
        && !request
            .options
            .custom_parameters
            .iter()
            .any(|param| param.0.eq_ignore_ascii_case("--skip-dependencies"))
    {
        command.push("--skip-dependencies".to_owned());
    }

    // Append any custom parameters.
    for param in &request.options.custom_parameters {
        if !param.is_empty() {
            command.push(param.0.clone());
        }
    }

    if matches!(request.operation, Operation::Install | Operation::Update) {
        command.push("--accept-package-agreements".to_owned());
    }

    // The Windows executor runs WinGet through a generated batch script.
    validate_batch_arguments("WinGet", &command)?;

    Ok(command)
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
    fn elevated_user_scope_update_is_rejected() {
        // oracle: mutant Allowing an elevated WinGet update to target user scope.
        let mut request = make_request();
        request.operation = Operation::Update;
        request.client.requested_elevation = Elevation::Elevated;
        request.options.scope = Some(Scope::User);

        let error = build_winget_command(&request).expect_err("elevated user-scope update must fail");
        assert!(error.to_string().contains("user scope"), "{error:#}");

        // Custom-parameter `--scope user` must also be rejected when elevated.
        let mut via_param = make_request();
        via_param.operation = Operation::Update;
        via_param.client.requested_elevation = Elevation::Elevated;
        via_param.options.custom_parameters = vec![CustomParameterString("--scope=user".to_owned())];
        build_winget_command(&via_param).expect_err("elevated update with --scope=user must fail");

        // Standard elevation user-scope updates remain allowed.
        request.client.requested_elevation = Elevation::Standard;
        let cmd = build_winget_command(&request).expect("standard user-scope update should succeed");
        assert_eq!(cmd[1], "upgrade");
        assert!(cmd.contains(&"--scope".to_owned()));
        assert!(cmd.contains(&"user".to_owned()));

        // Elevated machine-scope and unspecified-scope updates pin `--scope machine` and
        // `--skip-dependencies` so the upgrade matches the machine-scope pre-check and cannot
        // install unchecked missing dependencies.
        for scope in [None, Some(Scope::Machine)] {
            let mut elevated = make_request();
            elevated.operation = Operation::Update;
            elevated.client.requested_elevation = Elevation::Elevated;
            elevated.options.scope = scope;
            let cmd = build_winget_command(&elevated).expect("elevated update should build");
            assert_eq!(cmd[1], "upgrade");
            assert!(
                cmd.windows(2).any(|pair| pair == ["--scope", "machine"]),
                "scope={scope:?}: {cmd:?}"
            );
            assert!(
                cmd.contains(&"--skip-dependencies".to_owned()),
                "scope={scope:?}: {cmd:?}"
            );
        }

        // Standard (non-elevated) user-scope updates do not force machine scope or skip dependencies.
        assert!(!cmd.contains(&"--skip-dependencies".to_owned()));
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
}
