//! Scoop command-line builder.
//!
//! UniGetUI runs Scoop through the user's `scoop.ps1` script. The broker keeps
//! that unelevated user-profile behavior and rejects elevated/global Scoop
//! operations instead of resolving a user-controlled script with an elevated token.

use anyhow::bail;
use now_policy_api::{Architecture, Elevation, Operation, PackageRequest, Scope};

use super::{quote_powershell_literal, uses_default_source};

/// Build a Scoop command from a validated request.
///
/// The command is returned as a PowerShell inline script so the Windows executor
/// can materialize it in a protected temporary `.ps1` file and replace the
/// PowerShell host with a trusted system path.
pub fn build_scoop_command(request: &PackageRequest) -> anyhow::Result<Vec<String>> {
    validate_scoop_request(request)?;

    let operation = match request.operation {
        Operation::Install => "install",
        Operation::Update => "update",
        Operation::Uninstall => "uninstall",
    };

    let mut scoop_args = vec![operation.to_owned(), scoop_package_ref(request)?];

    if matches!(request.operation, Operation::Install | Operation::Update) && request.options.skip_hash_check {
        scoop_args.push("--skip-hash-check".to_owned());
    }

    if matches!(request.operation, Operation::Install)
        && let Some(arch) = request.package.architecture
    {
        let arch = match arch {
            Architecture::X64 => "64bit",
            Architecture::X86 => "32bit",
            Architecture::Arm64 => "arm64",
            Architecture::Neutral => bail!("Scoop does not support the Neutral architecture"),
        };
        scoop_args.push("--arch".to_owned());
        scoop_args.push(arch.to_owned());
    }

    for param in &request.options.custom_parameters {
        if !param.is_empty() {
            scoop_args.push(param.0.clone());
        }
    }

    for arg in &scoop_args {
        validate_script_argument(arg)?;
    }

    let mut script = String::new();
    append_statement(&mut script, "$ErrorActionPreference = 'Stop'");
    append_statement(
        &mut script,
        "$scoop = (Get-Command -Name 'scoop.ps1' -CommandType ExternalScript -ErrorAction Stop | Select-Object -First 1).Source",
    );
    append_raw(&mut script, "& $scoop");
    for arg in &scoop_args {
        append_ps_arg(&mut script, arg);
    }
    script.push(';');
    append_statement(&mut script, "exit $LASTEXITCODE");

    Ok(vec![
        "powershell.exe".to_owned(),
        "-NoProfile".to_owned(),
        "-ExecutionPolicy".to_owned(),
        "Bypass".to_owned(),
        "-Command".to_owned(),
        script,
    ])
}

fn validate_scoop_request(request: &PackageRequest) -> anyhow::Result<()> {
    if request.options.scope == Some(Scope::Machine) {
        bail!("Scoop machine/global scope is not supported by the broker");
    }
    if crate::evaluator::effective_execution_elevation(request) == Elevation::Elevated {
        bail!(
            "Scoop elevated execution is not supported by the broker because scoop.ps1 is resolved from the target user profile"
        );
    }
    if !uses_default_source("Scoop", request)? && request.source.name.trim().is_empty() {
        bail!("Scoop package source name is required");
    }
    if request.package.version.is_some() {
        bail!("Scoop package versions are not supported by the broker");
    }
    if request.package.channel.is_some() {
        bail!("Scoop package channels are not supported by the broker");
    }
    if request.options.interactive {
        bail!("Scoop interactive installation is not supported by the broker");
    }
    if request.options.pre_release {
        bail!("Scoop pre-release installation is not supported by the broker");
    }
    if request.options.custom_install_location.is_some() {
        bail!("Scoop custom install locations are not supported by the broker");
    }
    if request.options.no_upgrade {
        bail!("Scoop no-upgrade is not supported by the broker");
    }
    if request.options.uninstall_previous {
        bail!("Scoop uninstall-previous is not supported by the broker");
    }
    if request.options.skip_hash_check && matches!(request.operation, Operation::Uninstall) {
        bail!("Scoop skip-hash-check is only supported for install and update operations");
    }
    if request.package.architecture.is_some() && !matches!(request.operation, Operation::Install) {
        bail!("Scoop architecture selection is only supported for install operations");
    }

    for param in &request.options.custom_parameters {
        if param.is_empty() {
            continue;
        }
        validate_custom_parameter(&param.0)?;
    }

    Ok(())
}

fn scoop_package_ref(request: &PackageRequest) -> anyhow::Result<String> {
    let source = request.source.name.trim();
    validate_script_argument(source)?;
    validate_package_id(&request.package.id.0)?;

    // Update and uninstall without a bucket act on the installed app by name.
    if source.is_empty() || source_is_direct_manifest(source) {
        Ok(request.package.id.0.clone())
    } else {
        Ok(format!("{source}/{}", request.package.id.0))
    }
}

fn source_is_direct_manifest(source: &str) -> bool {
    let lower = source.to_ascii_lowercase();
    source.contains("...") || source.contains(":\\") || lower.starts_with("http://") || lower.starts_with("https://")
}

/// Accept only package ids that Scoop reads as one package name.
///
/// Wildcards select every installed app, and a leading hyphen is read as an option.
fn validate_package_id(id: &str) -> anyhow::Result<()> {
    validate_script_argument(id)?;
    if id.trim().is_empty() {
        bail!("Scoop package id is required");
    }
    if id.contains(['*', '?', '[', ']']) {
        bail!("Scoop package ids cannot contain wildcard characters: {id}");
    }
    if id.starts_with('-') {
        bail!("Scoop package ids cannot start with a hyphen: {id}");
    }
    Ok(())
}

/// Whether `param` selects all apps (`--all`, `-a` on update) or an architecture (`--arch`, `-a` on install).
///
/// Both are rejected for every operation: the request names exactly one package, and its
/// architecture comes from the request field evaluated by the policy.
fn is_all_or_architecture_parameter(param: &str) -> bool {
    param.split_whitespace().any(|part| {
        let part = part.to_ascii_lowercase();
        if let Some(long_option) = part.strip_prefix("--") {
            let name = long_option.split_once('=').map_or(long_option, |(name, _)| name);
            return matches!(name, "all" | "arch");
        }

        part.strip_prefix('-')
            .is_some_and(|short_options| short_options.contains('a'))
    })
}

fn is_global_scope_parameter(param: &str) -> bool {
    param.split_whitespace().any(|part| {
        let part = part.to_ascii_lowercase();
        if part == "--global" || part.starts_with("--global=") {
            return true;
        }

        if let Some(short_options) = part.strip_prefix('-')
            && !short_options.starts_with('-')
        {
            return short_options.chars().any(|option| option == 'g');
        }

        false
    })
}

fn validate_custom_parameter(value: &str) -> anyhow::Result<()> {
    validate_script_argument(value)?;
    if value == "--" {
        bail!("Scoop custom parameters cannot include the option terminator");
    }
    if !value.starts_with('-') {
        bail!("Scoop custom parameters must be options, not positional arguments: {value}");
    }
    if is_global_scope_parameter(value) {
        bail!("Scoop global scope custom parameters are not supported by the broker: {value}");
    }
    if is_all_or_architecture_parameter(value) {
        bail!("Scoop all-apps and architecture custom parameters are not supported by the broker: {value}");
    }
    if value.chars().any(char::is_whitespace) {
        bail!("Scoop custom parameters must be a single option: {value}");
    }
    Ok(())
}

fn validate_script_argument(value: &str) -> anyhow::Result<()> {
    if value.contains(['\0', '\r', '\n']) {
        bail!("Scoop command arguments cannot contain control line separators");
    }
    Ok(())
}

fn append_statement(script: &mut String, statement: &str) {
    append_raw(script, statement);
    script.push(';');
}

fn append_raw(script: &mut String, value: &str) {
    if !script.is_empty() {
        script.push(' ');
    }
    script.push_str(value);
}

fn append_ps_arg(script: &mut String, value: &str) {
    append_raw(script, &quote_powershell_literal(value));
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
            request_id: ResourceId::from("req-scoop-1"),
            created_at: Utc::now(),
            operation: Operation::Install,
            manager: ManagerName::Scoop,
            source: RequestSource {
                name: "main".to_owned(),
                url: Some("https://github.com/ScoopInstaller/Main".to_owned()),
            },
            package: RequestPackage {
                id: PackageIdentifier::from("7zip".to_owned()),
                version: None,
                architecture: None,
                channel: None,
            },
            options: RequestOptions {
                scope: Some(Scope::User),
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
                requested_elevation: Elevation::Standard,
                effective_user: "DOMAIN\\user".to_owned(),
                client_executable_path: "C:\\Program Files\\Devolutions\\Package Broker\\PackageBrokerClient.exe"
                    .to_owned(),
                client_version: "1.0.0".to_owned(),
            },
            include_command_preview: false,
            capture_output: false,
        }
    }

    fn script_of(cmd: &[String]) -> &str {
        assert_eq!(cmd[0], "powershell.exe");
        assert_eq!(cmd[1], "-NoProfile");
        assert_eq!(cmd[2], "-ExecutionPolicy");
        assert_eq!(cmd[3], "Bypass");
        assert_eq!(cmd[4], "-Command");
        &cmd[5]
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[test]
    fn empty_source_is_accepted_for_update_and_uninstall_only() {
        for operation in [Operation::Update, Operation::Uninstall] {
            let mut request = make_request();
            request.operation = operation;
            request.source.name = String::new();
            request.source.url = None;
            build_scoop_command(&request).expect("empty source");
        }

        let mut request = make_request();
        request.source.name = String::new();
        build_scoop_command(&request).expect_err("install requires a named source");

        for operation in [Operation::Update, Operation::Uninstall] {
            let mut request = make_request();
            request.operation = operation;
            request.source.name = String::new();
            request.source.url = Some("https://example.test/".to_owned());
            build_scoop_command(&request).expect_err("empty source cannot carry a URL");
        }
    }
    #[test]
    fn install_uses_bucket_package_ref_and_architecture() {
        let mut request = make_request();
        request.package.architecture = Some(Architecture::X64);
        request.options.skip_hash_check = true;

        let cmd = build_scoop_command(&request).expect("build command");
        let script = script_of(&cmd);

        assert!(script.contains("Get-Command -Name 'scoop.ps1'"));
        assert!(script.contains("& $scoop 'install' 'main/7zip' '--skip-hash-check' '--arch' '64bit'"));
        assert!(script.contains("; exit $LASTEXITCODE;"));
    }

    #[test]
    fn update_uses_update_verb_and_custom_parameters() {
        let mut request = make_request();
        request.operation = Operation::Update;
        request.source.name = "versions".to_owned();
        request.options.custom_parameters = vec![CustomParameterString("--quiet".to_owned())];

        let cmd = build_scoop_command(&request).expect("build command");
        let script = script_of(&cmd);

        assert!(script.contains("& $scoop 'update' 'versions/7zip' '--quiet'"));
    }

    #[test]
    fn uninstall_allows_custom_purge_parameter() {
        let mut request = make_request();
        request.operation = Operation::Uninstall;
        request.options.custom_parameters = vec![CustomParameterString("--purge".to_owned())];

        let cmd = build_scoop_command(&request).expect("build command");
        let script = script_of(&cmd);

        assert!(script.contains("& $scoop 'uninstall' 'main/7zip' '--purge'"));
        assert!(!script.contains("--skip-hash-check"));
    }

    #[test]
    fn direct_manifest_source_omits_bucket_prefix() {
        let mut request = make_request();
        request.source.name = "https://example.test/app.json".to_owned();

        let cmd = build_scoop_command(&request).expect("build command");
        let script = script_of(&cmd);

        assert!(script.contains("& $scoop 'install' '7zip'"));
        assert!(!script.contains("https://example.test/app.json/7zip"));
    }

    #[test]
    fn implicit_user_scope_lowers_requested_elevation() {
        // oracle: regression Devolutions/devolutions-gateway#2036 discussion_r4379344015.
        let mut request = make_request();
        request.client.requested_elevation = Elevation::Elevated;
        request.options.scope = None;

        assert_eq!(
            crate::evaluator::effective_execution_elevation(&request),
            Elevation::Standard
        );
        build_scoop_command(&request).expect("implicit user scope runs with the standard token");
    }

    #[test]
    fn machine_scope_is_rejected() {
        let mut request = make_request();
        request.options.scope = Some(Scope::Machine);

        let error = build_scoop_command(&request).expect_err("machine-scope Scoop should fail");

        assert!(error.to_string().contains("machine/global scope"));
    }

    #[test]
    fn script_arguments_double_every_single_quote_character() {
        for quote in ['\'', '\u{2018}', '\u{2019}', '\u{201A}', '\u{201B}'] {
            let mut request = make_request();
            request.source.name = format!("main{quote}bucket");

            let cmd = build_scoop_command(&request).expect("build command");
            let script = script_of(&cmd);

            assert!(
                script.contains(&format!("& $scoop 'install' 'main{quote}{quote}bucket/7zip'")),
                "quote {quote:?} must be doubled: {script}"
            );
        }
    }

    #[test]
    fn global_custom_parameter_is_rejected() {
        let mut request = make_request();
        request.options.custom_parameters = vec![CustomParameterString("--global".to_owned())];

        let error = build_scoop_command(&request).expect_err("global parameter should fail");

        assert!(error.to_string().contains("global scope custom parameters"));
    }

    #[test]
    fn clustered_global_custom_parameter_is_rejected() {
        let mut request = make_request();
        request.options.custom_parameters = vec![CustomParameterString("-ig".to_owned())];

        let error = build_scoop_command(&request).expect_err("global parameter cluster should fail");

        assert!(error.to_string().contains("global scope custom parameters"));
    }

    #[test]
    fn positional_custom_parameter_is_rejected() {
        let mut request = make_request();
        request.options.custom_parameters = vec![CustomParameterString("extras/another-app".to_owned())];

        let error = build_scoop_command(&request).expect_err("positional parameter should fail");

        assert!(error.to_string().contains("positional arguments"));
    }

    #[test]
    fn all_packages_forms_are_rejected_for_every_operation() {
        for operation in [Operation::Install, Operation::Update, Operation::Uninstall] {
            for id in ["*", "7z*", "7zi?", "[7]zip", "-g", "--all"] {
                let mut request = make_request();
                request.operation = operation;
                request.package.architecture = None;
                request.package.id = PackageIdentifier::from(id.to_owned());
                build_scoop_command(&request).expect_err(id);
            }

            for param in [
                "--all",
                "--ALL",
                "--all=true",
                "-a",
                "-qa",
                "-A",
                "--arch",
                "--arch=64bit",
                "--quiet --all",
                "--quiet extras/app",
                "extras/app",
                "*",
            ] {
                let mut request = make_request();
                request.operation = operation;
                request.package.architecture = None;
                request.options.custom_parameters = vec![CustomParameterString(param.to_owned())];
                build_scoop_command(&request).expect_err(param);
            }
        }
    }

    #[test]
    fn single_package_forms_are_accepted() {
        for (operation, param) in [
            (Operation::Install, "--no-cache"),
            (Operation::Update, "--quiet"),
            (Operation::Update, "-fq"),
            (Operation::Uninstall, "--purge"),
        ] {
            let mut request = make_request();
            request.operation = operation;
            request.package.architecture = None;
            request.options.custom_parameters = vec![CustomParameterString(param.to_owned())];
            build_scoop_command(&request).expect(param);
        }
    }

    #[test]
    fn option_terminator_custom_parameter_is_rejected() {
        let mut request = make_request();
        request.options.custom_parameters = vec![CustomParameterString("--".to_owned())];

        let error = build_scoop_command(&request).expect_err("option terminator should fail");

        assert!(error.to_string().contains("option terminator"));
    }

    #[test]
    fn unsupported_options_are_rejected() {
        let mut request = make_request();
        request.package.version = Some(VersionString("1.2.3".to_owned()));
        assert!(
            build_scoop_command(&request)
                .expect_err("version should fail")
                .to_string()
                .contains("versions")
        );

        let mut request = make_request();
        request.options.custom_install_location = Some("C:\\Tools".to_owned());
        assert!(
            build_scoop_command(&request)
                .expect_err("install location should fail")
                .to_string()
                .contains("custom install locations")
        );

        let mut request = make_request();
        request.operation = Operation::Uninstall;
        request.options.skip_hash_check = true;
        assert!(
            build_scoop_command(&request)
                .expect_err("skip hash uninstall should fail")
                .to_string()
                .contains("skip-hash-check")
        );
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[cfg(windows)]
    #[test]
    fn generated_script_exits_with_scoop_exit_code() {
        let fake_scoop = tempfile::tempdir().expect("create temp dir");
        for operation in [Operation::Install, Operation::Update, Operation::Uninstall] {
            let mut request = make_request();
            request.operation = operation;
            let cmd = build_scoop_command(&request).expect("build command");
            for code in [7, 0] {
                std::fs::write(fake_scoop.path().join("scoop.ps1"), format!("exit {code}\r\n"))
                    .expect("write fake Scoop");
                assert_eq!(
                    crate::executor::run_prepared_for_test(&cmd, Some(fake_scoop.path())),
                    Some(code),
                    "{operation:?}"
                );
            }
        }
    }
}
