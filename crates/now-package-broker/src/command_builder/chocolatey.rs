//! Chocolatey command-line builder.

use anyhow::bail;
use now_policy_api::{Architecture, Operation, PackageRequest, Scope};

use super::{
    SourceChoice, set_if_true, uses_default_source, validate_batch_arguments, validate_package_version,
    validate_source_name,
};

/// Build the Chocolatey command line from a validated request.
///
/// Returns the command as a list of arguments (first element is the executable).
pub fn build_chocolatey_command(request: &PackageRequest) -> anyhow::Result<Vec<String>> {
    build_chocolatey_command_with(request, SourceChoice::Request)
}

/// Build the Chocolatey command line of a request, on the source that `source` chooses.
pub(crate) fn build_chocolatey_command_with(
    request: &PackageRequest,
    source: SourceChoice,
) -> anyhow::Result<Vec<String>> {
    validate_chocolatey_request(request, source)?;

    let operation = match request.operation {
        Operation::Install => "install",
        Operation::Update => "upgrade",
        Operation::Uninstall => "uninstall",
    };

    let mut command = vec![
        "choco.exe".to_owned(),
        operation.to_owned(),
        request.package.id.0.clone(),
        "-y".to_owned(),
    ];

    set_if_true(&mut command, "--notsilent", request.options.interactive);

    if matches!(request.operation, Operation::Install | Operation::Update) {
        command.push("--no-progress".to_owned());
        if let Some(source) = chocolatey_source(request, source)? {
            command.push("--source".to_owned());
            command.push(source.to_owned());
        }

        if request.package.architecture == Some(Architecture::X86) {
            command.push("--forcex86".to_owned());
        }

        set_if_true(&mut command, "--prerelease", request.options.pre_release);

        if request.options.skip_hash_check {
            command.push("--ignore-checksums".to_owned());
        }

        if let Some(version) = request.package.version.as_deref() {
            command.push(format!("--version={version}"));
            command.push("--allow-downgrade".to_owned());
        }
    }

    // The Windows executor runs Chocolatey through a generated batch script.
    validate_batch_arguments("Chocolatey", &command)?;

    Ok(command)
}

fn validate_chocolatey_request(request: &PackageRequest, source: SourceChoice) -> anyhow::Result<()> {
    validate_chocolatey_package_id(&request.package.id.0)?;

    if request.source.url.is_some() {
        bail!("Chocolatey package sources with URLs are not supported by the broker");
    }

    if request.package.channel.is_some() {
        bail!("Chocolatey package channels are not supported by the broker");
    }

    if request.options.scope == Some(Scope::User) {
        bail!("Chocolatey user scope is not supported by the broker");
    }

    if matches!(
        request.package.architecture,
        Some(Architecture::Arm64 | Architecture::Neutral)
    ) {
        bail!("Chocolatey only supports native x64/default or explicit x86 architecture selection");
    }

    if request
        .options
        .custom_install_location
        .as_deref()
        .is_some_and(|location| !location.is_empty())
    {
        bail!("Chocolatey custom install locations are not supported by the broker");
    }

    if let Some(param) = request.options.custom_parameters.iter().find(|param| !param.is_empty()) {
        bail!(
            "Chocolatey custom parameters are not supported by the broker: {}",
            param.0
        );
    }

    if request.options.no_upgrade {
        bail!("Chocolatey no-upgrade requests are not supported by the broker");
    }

    if request.options.uninstall_previous {
        bail!("Chocolatey uninstall-previous requests are not supported by the broker");
    }

    if matches!(request.operation, Operation::Uninstall) {
        if request.options.skip_hash_check {
            bail!("Chocolatey skip-hash-check is not supported for uninstall operations");
        }
        if request.options.pre_release {
            bail!("Chocolatey prerelease selection is not supported for uninstall operations");
        }
        if request.package.architecture.is_some() {
            bail!("Chocolatey architecture selection is not supported for uninstall operations");
        }
    }

    if matches!(request.operation, Operation::Install | Operation::Update) {
        chocolatey_source(request, source)?;
        if let Some(version) = request.package.version.as_deref() {
            validate_package_version("Chocolatey", version, &[])?;
        }
    }

    Ok(())
}

/// Accept only NuGet-style package IDs.
///
/// Chocolatey gives `;`-separated lists, `.config` and `.nupkg` names, paths,
/// and the `all` keyword special meaning instead of treating them as one package.
fn validate_chocolatey_package_id(id: &str) -> anyhow::Result<()> {
    const MAX_ID_LEN: usize = 100;

    if id.is_empty() || id.len() > MAX_ID_LEN {
        bail!("Chocolatey package id must be between 1 and {MAX_ID_LEN} bytes");
    }
    if id.starts_with(['-', '.']) {
        bail!("Chocolatey package id cannot start with a hyphen or a period");
    }
    if !id
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
    {
        bail!("Chocolatey package id contains unsupported characters");
    }

    let lower = id.to_ascii_lowercase();
    if lower.ends_with(".config") || lower.ends_with(".nupkg") {
        bail!("Chocolatey package id cannot name a packages.config or package file");
    }
    if lower == "all" {
        bail!("Chocolatey package id cannot be 'all'");
    }

    Ok(())
}

/// Chocolatey source types, which `--source` selects before it looks up configured source names.
///
/// Each type runs another installer, such as pip or gem, found through the environment.
/// Chocolatey compares them ignoring case, and accepts `windowsfeature` for `windowsfeatures`.
/// Chocolatey 1.x also has `webpi`.
const CHOCOLATEY_SOURCE_TYPES: [&str; 6] = ["cygwin", "python", "ruby", "webpi", "windowsfeature", "windowsfeatures"];

/// Report whether Chocolatey may read `source` as a source type rather than a configured source name.
///
/// Chocolatey 1.0 and 1.1 parse `--source` with `Enum.TryParse`, which also accepts the decimal value of a type.
/// It accepts a sign, surrounding spaces and comma lists too, which [`validate_source_name`] and trimming already
/// rule out.
fn selects_chocolatey_source_type(source: &str) -> bool {
    CHOCOLATEY_SOURCE_TYPES
        .iter()
        .any(|source_type| source_type.eq_ignore_ascii_case(source))
        || source.bytes().all(|byte| byte.is_ascii_digit())
}

/// The named source for `--source`, or `None` to use Chocolatey's configured default sources.
fn chocolatey_source(request: &PackageRequest, source: SourceChoice) -> anyhow::Result<Option<&str>> {
    if uses_default_source("Chocolatey", request, source)? {
        return Ok(None);
    }
    let name = request.source.name.trim();
    if name.is_empty() {
        bail!("Chocolatey package source name is required");
    }
    validate_source_name("Chocolatey", name)?;
    if selects_chocolatey_source_type(name) {
        bail!("Chocolatey package source name '{name}' selects a Chocolatey source type, not a configured source");
    }
    Ok(Some(name))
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
            request_id: ResourceId::from("req-choco-1"),
            created_at: Utc::now(),
            operation: Operation::Install,
            manager: ManagerName::Chocolatey,
            source: RequestSource {
                name: "community".to_owned(),
                url: None,
            },
            package: RequestPackage {
                id: PackageIdentifier::from("git".to_owned()),
                version: Some(VersionString("2.48.1".to_owned())),
                architecture: None,
                channel: None,
            },
            options: RequestOptions {
                scope: Some(Scope::Machine),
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
    fn empty_source_update_omits_source_flag() {
        let mut request = make_request();
        request.operation = Operation::Update;
        request.source.name = String::new();
        let cmd = build_chocolatey_command(&request).expect("empty source");
        assert!(!cmd.contains(&"--source".to_owned()));
    }
    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[test]
    fn empty_source_is_accepted_for_update_and_uninstall_only() {
        for operation in [Operation::Update, Operation::Uninstall] {
            let mut request = make_request();
            request.operation = operation;
            request.source.name = String::new();
            build_chocolatey_command(&request).expect("empty source");
        }

        let mut request = make_request();
        request.source.name = String::new();
        build_chocolatey_command(&request).expect_err("install requires a named source");

        for operation in [Operation::Update, Operation::Uninstall] {
            let mut request = make_request();
            request.operation = operation;
            request.source.name = String::new();
            request.source.url = Some("https://example.test/".to_owned());
            build_chocolatey_command(&request).expect_err("empty source cannot carry a URL");
        }
    }
    #[test]
    fn install_matches_chocolatey_semantics() {
        let request = make_request();
        let cmd = build_chocolatey_command(&request).expect("build command");

        assert_eq!(
            cmd,
            [
                "choco.exe",
                "install",
                "git",
                "-y",
                "--no-progress",
                "--source",
                "community",
                "--version=2.48.1",
                "--allow-downgrade"
            ]
        );
    }

    #[test]
    fn update_supports_x86_prerelease_and_skip_hash() {
        let mut request = make_request();
        request.operation = Operation::Update;
        request.package.architecture = Some(Architecture::X86);
        request.options.pre_release = true;
        request.options.skip_hash_check = true;
        request.options.interactive = true;

        let cmd = build_chocolatey_command(&request).expect("build command");

        assert_eq!(cmd[1], "upgrade");
        assert!(cmd.contains(&"--notsilent".to_owned()));
        assert!(cmd.contains(&"community".to_owned()));
        assert!(cmd.contains(&"--forcex86".to_owned()));
        assert!(cmd.contains(&"--prerelease".to_owned()));
        assert!(cmd.contains(&"--ignore-checksums".to_owned()));
        assert!(!cmd.contains(&"--force".to_owned()));
    }

    #[test]
    fn install_accepts_explicit_x64_without_forcex86() {
        let mut request = make_request();
        request.package.architecture = Some(Architecture::X64);

        let cmd = build_chocolatey_command(&request).expect("build command");

        assert!(!cmd.contains(&"--forcex86".to_owned()));
    }

    #[test]
    fn uninstall_omits_install_only_options_and_version() {
        let mut request = make_request();
        request.operation = Operation::Uninstall;
        request.package.version = Some(VersionString("2.48.1".to_owned()));
        request.options.interactive = true;

        let cmd = build_chocolatey_command(&request).expect("build command");

        assert_eq!(cmd, ["choco.exe", "uninstall", "git", "-y", "--notsilent"]);
    }

    #[test]
    fn custom_parameters_are_rejected() {
        let mut request = make_request();
        request.options.custom_parameters = vec![CustomParameterString("--allow-empty-checksums".to_owned())];

        let error = build_chocolatey_command(&request).expect_err("custom parameter should fail");

        assert!(error.to_string().contains("custom parameters"));
    }

    #[test]
    fn source_urls_are_rejected() {
        let mut request = make_request();
        request.source.url = Some("https://community.chocolatey.org/api/v2/".to_owned());

        let error = build_chocolatey_command(&request).expect_err("source URL should fail");

        assert!(error.to_string().contains("sources with URLs"));
    }

    #[test]
    fn unsupported_security_sensitive_uninstall_options_are_rejected() {
        let mut request = make_request();
        request.operation = Operation::Uninstall;
        request.options.skip_hash_check = true;

        let error = build_chocolatey_command(&request).expect_err("skip hash should fail");

        assert!(error.to_string().contains("skip-hash-check"));
    }

    #[test]
    fn unsupported_scope_architecture_and_location_are_rejected() {
        let mut request = make_request();
        request.options.scope = Some(Scope::User);
        assert!(build_chocolatey_command(&request).is_err());

        request = make_request();
        request.package.architecture = Some(Architecture::Arm64);
        assert!(build_chocolatey_command(&request).is_err());

        request = make_request();
        request.package.architecture = Some(Architecture::Neutral);
        assert!(build_chocolatey_command(&request).is_err());

        request = make_request();
        request.options.custom_install_location = Some("C:\\Tools".to_owned());
        assert!(build_chocolatey_command(&request).is_err());
    }

    #[test]
    fn batch_metacharacters_in_package_id_are_rejected() {
        for metacharacter in crate::command_builder::BATCH_METACHARACTERS {
            let mut request = make_request();
            request.package.id = PackageIdentifier::from(format!("git{metacharacter}x"));
            build_chocolatey_command(&request).expect_err("metacharacter must be rejected");
        }
    }

    #[test]
    fn package_ids_with_special_chocolatey_meaning_are_rejected() {
        for operation in [Operation::Install, Operation::Update, Operation::Uninstall] {
            for id in [
                "git;7zip",
                "packages.config",
                "Tools.CONFIG",
                "git.nupkg",
                "git.NuPkg",
                r"C:\pkgs\git",
                "pkgs/git",
                "pkgs\\git",
                "git:x",
                "git x",
                "all",
                "ALL",
                "-git",
                ".git",
                "",
            ] {
                let mut request = make_request();
                request.operation = operation;
                request.package.version = None;
                request.options.skip_hash_check = false;
                build_chocolatey_command(&request).expect("baseline request is valid");
                request.package.id = PackageIdentifier::from(id.to_owned());
                build_chocolatey_command(&request).expect_err(id);
            }
        }

        for id in [
            "git",
            "Microsoft.VisualStudioCode",
            "notepadplusplus.install",
            "dotnet-sdk_8",
            "allure",
        ] {
            let mut request = make_request();
            request.package.id = PackageIdentifier::from(id.to_owned());
            build_chocolatey_command(&request).expect(id);
        }
    }

    #[test]
    fn version_and_source_reject_unsupported_characters() {
        for version in ["2.48.1\"", "2.48.1&x", "2.48.1%PATH%", "-2.48.1", "2.48 1"] {
            let mut request = make_request();
            request.package.version = Some(VersionString(version.to_owned()));
            build_chocolatey_command(&request).expect_err("unsupported version must be rejected");
        }

        for source in ["comm\"unity", "comm|unity", "-community", "https://example.test/api/v2"] {
            let mut request = make_request();
            request.source.name = source.to_owned();
            build_chocolatey_command(&request).expect_err("unsupported source must be rejected");
        }
    }

    // oracle: reference chocolatey/choco 2.7.5 `GenericRunner.SetSourceType`, which matches `--source` against
    // the source types of `SourceTypes.cs` ignoring case, before any configured source name, and choco 1.4.8
    // `WebPiService`, whose source type is `webpi`
    #[test]
    fn source_type_names_are_rejected() {
        for source in [
            "cygwin",
            "python",
            "Ruby",
            "WebPI",
            "WINDOWSFEATURE",
            "windowsfeatures",
            " python ",
        ] {
            let mut request = make_request();
            request.source.name = source.to_owned();
            let error = build_chocolatey_command(&request).expect_err(source);
            assert_eq!(
                error.to_string(),
                format!(
                    "Chocolatey package source name '{}' selects a Chocolatey source type, not a configured source",
                    source.trim()
                )
            );
        }

        for source in ["pythons", "rubygems", "cygwin-mirror", "normal"] {
            let mut request = make_request();
            request.source.name = source.to_owned();
            build_chocolatey_command(&request).expect(source);
        }
    }

    // oracle: reference chocolatey/choco 1.0.0 `GenericRunner.set_source_type`, which reads `--source` with
    // `Enum.TryParse(config.Sources, true, out sourceType)`; .NET Framework 4.8 `Enum.TryParse` accepts `1`, `007`,
    // `+3`, ` 3 ` and `ruby, python`
    #[test]
    fn source_names_that_older_chocolatey_parses_as_a_type_are_rejected() {
        for source in ["1", "6", "007", "7", "99999999999"] {
            let mut request = make_request();
            request.source.name = source.to_owned();
            let error = build_chocolatey_command(&request).expect_err(source);
            assert!(
                error.to_string().contains("selects a Chocolatey source type"),
                "{source}: {error:#}"
            );
        }

        // A sign or a comma list fails source name validation first.
        for source in ["+3", "-1", "ruby,python", "ruby, python"] {
            let mut request = make_request();
            request.source.name = source.to_owned();
            let error = build_chocolatey_command(&request).expect_err(source);
            let message = error.to_string();
            assert!(
                message.contains("must start with an alphanumeric character")
                    || message.contains("unsupported characters"),
                "{source}: {error:#}"
            );
        }

        for source in ["feed1", "1feed", "1.0", "1 2"] {
            let mut request = make_request();
            request.source.name = source.to_owned();
            build_chocolatey_command(&request).expect(source);
        }
    }
}
