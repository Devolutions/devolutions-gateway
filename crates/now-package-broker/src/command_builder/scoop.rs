//! Scoop command-line builder.
//!
//! UniGetUI runs Scoop through the user's `scoop.ps1` script. The broker keeps
//! that unelevated user-profile behavior and rejects elevated/global Scoop
//! operations instead of resolving a user-controlled script with an elevated token.

use anyhow::bail;
use now_policy_api::{Architecture, Elevation, Operation, PackageRequest, Scope};

use super::{SourceChoice, quote_powershell_literal, uses_default_source};

/// Build a Scoop command from a validated request.
///
/// The command is returned as a PowerShell inline script so the Windows executor
/// can materialize it in a protected temporary `.ps1` file and replace the
/// PowerShell host with a trusted system path.
pub fn build_scoop_command(request: &PackageRequest) -> anyhow::Result<Vec<String>> {
    build_scoop(
        request,
        SourceChoice::Request,
        crate::evaluator::effective_execution_elevation(request),
        false,
    )
}

/// Build a Scoop command for a remote grant.
///
/// Unlike [`build_scoop_command`], this accepts an update: a grant authorizes updating the installed app
/// itself, without proof of the bucket it was installed from, so the bucket Scoop records at install is the
/// one the grant expects.
/// The caller must enforce the grant's target-user token and requested elevation.
pub(super) fn build_scoop_remote_grant_command(request: &PackageRequest) -> anyhow::Result<Vec<String>> {
    build_scoop(
        request,
        SourceChoice::Request,
        crate::evaluator::effective_execution_elevation(request),
        true,
    )
}

/// Build the command of a run whose token has the elevation `elevation`, on the source that `source` chooses.
pub(crate) fn build_scoop_command_as(
    request: &PackageRequest,
    source: SourceChoice,
    elevation: Elevation,
) -> anyhow::Result<Vec<String>> {
    build_scoop(request, source, elevation, false)
}

fn build_scoop(
    request: &PackageRequest,
    source: SourceChoice,
    elevation: Elevation,
    remote_grant: bool,
) -> anyhow::Result<Vec<String>> {
    validate_scoop_request(request, source, elevation, remote_grant)?;

    let operation = match request.operation {
        Operation::Install => "install",
        Operation::Update => "update",
        Operation::Uninstall => "uninstall",
    };

    let mut scoop_args = vec![operation.to_owned(), scoop_package_ref(request, source)?];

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

fn validate_scoop_request(
    request: &PackageRequest,
    source: SourceChoice,
    elevation: Elevation,
    remote_grant: bool,
) -> anyhow::Result<()> {
    // UNTESTED: refusing every local update of a request that chooses its source keeps Scoop from updating an app
    // from a bucket other than the one the request names, until the broker reads the bucket recorded at install
    // (`scoop-install.json` or `install.json` in the app's current version directory).
    // Scoop resolves that directory from `SCOOP`, its `root_path` setting or its own location, so such a check
    // must resolve it the way the `scoop.ps1` the broker runs does.
    // A request that leaves the source to Scoop names no bucket for the recorded one to differ from.
    if request.operation == Operation::Update && source == SourceChoice::Request && !remote_grant {
        bail!(
            "Scoop updates are not supported by the broker because Scoop updates an app from the bucket recorded at install, not from the requested bucket"
        );
    }
    if request.options.scope == Some(Scope::Machine) {
        bail!("Scoop machine/global scope is not supported by the broker");
    }
    if elevation == Elevation::Elevated {
        bail!(
            "Scoop elevated execution is not supported by the broker because scoop.ps1 is resolved from the target user profile"
        );
    }
    if !uses_default_source("Scoop", request, source)? && request.source.name.trim().is_empty() {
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

fn scoop_package_ref(request: &PackageRequest, source: SourceChoice) -> anyhow::Result<String> {
    // A request that leaves the source to Scoop names no bucket, and Scoop looks its package id up in its buckets.
    let source = match source {
        SourceChoice::Request => request.source.name.as_str(),
        SourceChoice::Manager => "",
    };
    let id = request.package.id.0.as_str();
    validate_script_argument(source)?;
    validate_script_argument(id)?;
    // PowerShell reads these as wildcards in the paths Scoop builds from the package id or manifest URL.
    if id.contains(['*', '?', '[', ']']) {
        bail!("Scoop package ids cannot contain wildcard characters: {id}");
    }

    if is_manifest_location(source) || is_manifest_location(id) {
        // Scoop acts on an installed app it derives from the URL, which the request does not name.
        if request.operation != Operation::Install {
            bail!("Scoop updates and uninstalls cannot name a manifest URL or path");
        }
        // The broker passes the URL alone, so only an equal source names what Scoop fetches.
        if id != source {
            bail!("a Scoop manifest install must name the same URL as its source and its package id");
        }
        validate_manifest_url(id)?;
        return Ok(id.to_owned());
    }

    // A command without a bucket names the app alone.
    if !source.is_empty() {
        validate_scoop_name("bucket name", source)?;
    }
    validate_scoop_name("package id", id)?;
    if id.to_ascii_lowercase().ends_with(".json") {
        bail!("Scoop package id cannot name a manifest file: {id}");
    }

    if source.is_empty() {
        Ok(id.to_owned())
    } else {
        Ok(format!("{source}/{id}"))
    }
}

/// Whether Scoop reads `value` as a manifest URL or local path rather than as a bucket or app name.
pub(crate) fn is_manifest_location(value: &str) -> bool {
    let unprefixed = value.trim_start_matches('/').to_ascii_lowercase();
    value.contains("...")
        || value.contains(":\\")
        || value.contains("\\\\")
        || ["http://", "https://", "ftp://", "ftps://"]
            .iter()
            .any(|scheme| unprefixed.starts_with(scheme))
}

/// Accept only an HTTP(S) manifest URL that no other spelling of the same URL can stand in for.
///
/// A percent-encoded character, a fragment, user information, an explicit port, an empty host, a trailing
/// `.` on the host or on a path segment, or a numeric host would let another text fetch the same manifest,
/// which a policy naming the URL would not match.
/// Scoop may also split the text after an `@` off the URL as a version.
/// .NET, which fetches the manifest, also reads `\` as `/` and maps a non-ASCII host to its ASCII
/// spelling, so only printable ASCII other than `\` is accepted.
fn validate_manifest_url(url: &str) -> anyhow::Result<()> {
    let lower = url.to_ascii_lowercase();
    let Some(rest) = ["http://", "https://"]
        .iter()
        .find_map(|scheme| lower.starts_with(scheme).then(|| &url[scheme.len()..]))
    else {
        bail!("Scoop manifest locations must be HTTP or HTTPS URLs: {url}");
    };
    if !url.chars().all(|c| c.is_ascii_graphic() && c != '\\') {
        bail!("Scoop manifest URLs must be printable ASCII without backslashes: {url}");
    }
    if url.contains(['%', '#', '@']) {
        bail!("Scoop manifest URLs cannot contain percent signs, fragments or user information: {url}");
    }

    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    let host_is_ambiguous = host.is_empty()
        || host.contains(':')
        || host.ends_with('.')
        || host
            .rsplit('.')
            .next()
            .is_some_and(|label| label.starts_with(|c: char| c.is_ascii_digit()));
    if host_is_ambiguous {
        bail!("Scoop manifest URL host must be a domain name without a port or trailing period: {url}");
    }
    // .NET Framework drops the trailing `.` of every path segment, so `app.json.` fetches `app.json` and
    // `...` acts as `..`.
    if path.split('/').any(|segment| segment.ends_with('.')) {
        bail!("Scoop manifest URL path segments cannot end with a period: {url}");
    }

    Ok(())
}

/// Accept only a bucket or app name that names exactly one directory.
///
/// Wildcards select every installed app, a leading hyphen is read as an option, `@` selects a version, `/`
/// names a path inside the bucket, and Windows drops a trailing `.` from a path segment.
fn validate_scoop_name(kind: &str, name: &str) -> anyhow::Result<()> {
    if name.is_empty() {
        bail!("Scoop {kind} is required");
    }
    if name.starts_with('-') {
        bail!("Scoop {kind} cannot start with a hyphen: {name}");
    }
    if name.ends_with('.') {
        bail!("Scoop {kind} cannot end with a period: {name}");
    }
    if !name
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        bail!("Scoop {kind} must contain only ASCII letters, digits, '-', '_' and '.': {name}");
    }
    Ok(())
}

/// Reject a custom parameter that Scoop reads as another app, or as an option the request expresses itself.
///
/// Scoop's option parser compares names ignoring case and reads every character of a short cluster as an
/// option, so a cluster is checked whole, `=` and what follows it included.
fn validate_custom_parameter(value: &str) -> anyhow::Result<()> {
    validate_script_argument(value)?;
    // Scoop reads `-` as an app, and every element after `--` or `--%` as an app.
    if matches!(value, "-" | "--" | "--%") {
        bail!("Scoop custom parameters cannot include '-' or an option terminator: {value}");
    }
    if !value.starts_with('-') {
        bail!("Scoop custom parameters must be options, not positional arguments: {value}");
    }
    // Scoop splits its arguments at spaces.
    if value.chars().any(char::is_whitespace) {
        bail!("Scoop custom parameters must be a single option: {value}");
    }
    if crate::evaluator::has_non_ascii_option_name(value) {
        bail!("Scoop custom option names must be ASCII: {value}");
    }

    match value.strip_prefix("--") {
        Some(long) => {
            let name = long.split('=').next().unwrap_or(long);
            if name.eq_ignore_ascii_case("global") {
                bail!("Scoop global scope custom parameters are not supported by the broker: {value}");
            }
            if name.eq_ignore_ascii_case("all") || name.eq_ignore_ascii_case("arch") {
                bail!("Scoop all-apps and architecture custom parameters are not supported by the broker: {value}");
            }
        }
        None => {
            let cluster = &value[1..];
            if !cluster.is_ascii() {
                bail!("Scoop custom option clusters must be ASCII: {value}");
            }
            if cluster.contains(['g', 'G']) {
                bail!("Scoop global scope custom parameters are not supported by the broker: {value}");
            }
            if cluster.contains(['a', 'A']) {
                bail!("Scoop all-apps and architecture custom parameters are not supported by the broker: {value}");
            }
        }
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
    fn empty_source_is_accepted_for_uninstall_only() {
        let mut request = make_request();
        request.operation = Operation::Uninstall;
        request.source.name = String::new();
        request.source.url = None;
        build_scoop_command(&request).expect("empty source");

        let mut request = make_request();
        request.source.name = String::new();
        build_scoop_command(&request).expect_err("install requires a named source");

        let mut request = make_request();
        request.operation = Operation::Uninstall;
        request.source.name = String::new();
        request.source.url = Some("https://example.test/".to_owned());
        build_scoop_command(&request).expect_err("empty source cannot carry a URL");
    }

    // oracle: contract Devolutions/now-libraries@469ce8575463:policies/CONTRACT.policy.md §manager-scoop
    #[test]
    fn update_is_rejected_because_scoop_updates_from_the_recorded_bucket() {
        for source in ["main", "versions", ""] {
            let mut request = make_request();
            request.operation = Operation::Update;
            request.source.name = source.to_owned();
            request.source.url = None;
            build_scoop_command(&request).expect_err("update must be rejected");
        }
    }

    /// The command of `operation` on `id` for a request that leaves the bucket to Scoop.
    fn build_without_bucket(operation: Operation, id: &str) -> anyhow::Result<Vec<String>> {
        let mut request = make_request();
        request.operation = operation;
        request.source = RequestSource {
            name: String::new(),
            url: None,
        };
        request.package.id = PackageIdentifier::from(id.to_owned());
        build_scoop_command_as(&request, SourceChoice::Manager, Elevation::Standard)
    }

    // oracle: contract Devolutions/now-libraries@3014fcbb899d:policies/CONTRACT.wire.md §bypass-reading
    #[test]
    fn a_request_that_leaves_the_bucket_to_scoop_names_one_app_by_its_package_id() {
        for operation in [Operation::Install, Operation::Update, Operation::Uninstall] {
            for id in ["7zip", "git-with_openssh", "python3.12"] {
                build_without_bucket(operation, id).unwrap_or_else(|error| panic!("{operation:?} {id}: {error:#}"));
            }
            for id in [
                "",
                "extras/7zip",
                "7zip@24.09",
                "7zip.json",
                "7zip.JSON",
                "7zip.",
                "a...b",
                "https://example.test/app.json",
            ] {
                assert!(build_without_bucket(operation, id).is_err(), "{operation:?} {id}");
            }
        }
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[test]
    fn remote_grant_update_runs_scoop_update() {
        for (source, package_ref) in [("main", "main/7zip"), ("", "7zip")] {
            let mut request = make_request();
            request.operation = Operation::Update;
            request.source.name = source.to_owned();
            request.source.url = None;
            let cmd = crate::command_builder::build_remote_grant_command(&request).expect("remote grant update");
            assert!(
                script_of(&cmd).contains(&format!("& $scoop 'update' '{package_ref}';")),
                "{source:?}"
            );
        }
    }

    // oracle: contract Devolutions/now-libraries@469ce8575463:policies/CONTRACT.policy.md §manager-scoop
    #[test]
    fn manifest_install_must_name_one_unambiguous_https_url() {
        for url in [
            "https://example.test/app.json",
            "HTTP://Example.Test/apps/app.json",
            "https://example.test",
        ] {
            let mut request = make_request();
            request.source.name = url.to_owned();
            request.package.id = PackageIdentifier::from(url.to_owned());
            let cmd = build_scoop_command(&request).expect(url);
            assert!(
                script_of(&cmd).contains(&format!("& $scoop 'install' '{url}';")),
                "{url}"
            );
        }

        for (source, id) in [
            // The broker would fetch the URL that `Package.Id` names, not the one in `Source.Name`.
            ("https://example.test/app.json", "7zip"),
            ("https://example.test/app.json", "https://example.test/other.json"),
            ("https://example.test/app.json", "HTTPS://example.test/app.json"),
            ("main", "https://example.test/app.json"),
            // Local paths and other schemes.
            (r"C:\manifests\app.json", r"C:\manifests\app.json"),
            (r"\\server\share\app.json", r"\\server\share\app.json"),
            ("ftp://example.test/app.json", "ftp://example.test/app.json"),
            ("//https://example.test/app.json", "//https://example.test/app.json"),
            ("main...json", "main...json"),
        ] {
            let mut request = make_request();
            request.source.name = source.to_owned();
            request.package.id = PackageIdentifier::from(id.to_owned());
            build_scoop_command(&request).expect_err(id);
        }

        for url in [
            "https://example.test/app.json@1.2",
            "https://user@example.test/app.json",
            "https://example.test/%61pp.json",
            "https://example.test/app.json#x",
            "https://example.test:443/app.json",
            "https:///app.json",
            "https://example.test./app.json",
            "https://10.0.0.5/app.json",
            "https://example.123/app.json",
            "https://example.test/./app.json",
            "https://example.test/x/../app.json",
            "https://example.test/[1].json",
            "https://example.test/app.json?x=1",
            "https://example.test/*.json",
            // .NET reads `\` as `/` and resolves the dot segment, so this fetches `https://example.test/app.json`.
            r"https://example.test/x\..\app.json",
            // IDNA maps the fullwidth letter to `e`.
            "https://\u{ff45}xample.test/app.json",
            "https://example.test/\u{e9}.json",
            "https://example.test/a pp.json",
            // .NET Framework drops a trailing `.` from each path segment.
            "https://example.test/app.json.",
            "https://example.test/x./app.json",
            "https://example.test/.../app.json",
        ] {
            let mut request = make_request();
            request.source.name = url.to_owned();
            request.package.id = PackageIdentifier::from(url.to_owned());
            build_scoop_command(&request).expect_err(url);
        }

        let mut request = make_request();
        request.operation = Operation::Uninstall;
        request.source.name = "https://example.test/app.json".to_owned();
        request.package.id = PackageIdentifier::from("https://example.test/app.json".to_owned());
        build_scoop_command(&request).expect_err("uninstall cannot name a manifest URL");
    }

    // oracle: contract Devolutions/now-libraries@469ce8575463:policies/CONTRACT.policy.md §manager-scoop
    #[test]
    fn bucket_and_app_names_must_name_one_directory() {
        for (source, id) in [
            ("main", "7zip@19.00"),
            ("main", "bin/7zip"),
            ("main", "7zip.json"),
            ("main", "7zip.JSON"),
            ("main", "7zip."),
            ("main.", "7zip"),
            ("main", ".."),
            ("ma:in", "7zip"),
            ("main", "7zip$"),
        ] {
            let mut request = make_request();
            request.source.name = source.to_owned();
            request.package.id = PackageIdentifier::from(id.to_owned());
            build_scoop_command(&request).expect_err(id);
        }

        let mut request = make_request();
        request.source.name = "nerd-fonts".to_owned();
        request.package.id = PackageIdentifier::from("Cascadia_Code.NF".to_owned());
        build_scoop_command(&request).expect("plain bucket and app names");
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

    // oracle: spec PowerShell about_Quoting_Rules §Single-quoted strings
    #[test]
    fn script_arguments_double_single_quotes() {
        let mut request = make_request();
        request.options.custom_parameters = vec![CustomParameterString("--no-cache'x".to_owned())];

        let cmd = build_scoop_command(&request).expect("build command");
        let script = script_of(&cmd);

        assert!(
            script.contains("& $scoop 'install' 'main/7zip' '--no-cache''x'"),
            "the quote must be doubled: {script}"
        );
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

    // oracle: contract Devolutions/now-libraries@469ce8575463:policies/CONTRACT.policy.md §manager-scoop
    #[test]
    fn custom_parameters_scoop_reads_as_apps_or_hidden_options_are_rejected() {
        for param in [
            "-",
            "--%",
            "-q=abcg",
            "-k=a",
            "--GLOBAL=1",
            "--ARCH=x",
            "-\u{212A}",
            "-k\u{e9}",
            "-k=\u{e9}",
            "--s\u{212A}ip-hash-check",
        ] {
            for operation in [Operation::Install, Operation::Uninstall] {
                let mut request = make_request();
                request.operation = operation;
                request.options.custom_parameters = vec![CustomParameterString(param.to_owned())];
                build_scoop_command(&request).expect_err(param);
            }
        }

        let mut request = make_request();
        request.options.custom_parameters = vec![CustomParameterString("--globalx".to_owned())];
        build_scoop_command(&request).expect("an unknown long option is read as itself");
    }

    #[test]
    fn single_package_forms_are_accepted() {
        for (operation, param) in [
            (Operation::Install, "--no-cache"),
            (Operation::Install, "-ku"),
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

        build_scoop_command(&request).expect_err("option terminator should fail");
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
        for operation in [Operation::Install, Operation::Uninstall] {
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
