//! vcpkg command-line builder.
//!
//! UniGetUI runs vcpkg package operations as:
//! - `vcpkg install <package[:triplet]>`
//! - `vcpkg upgrade <package[:triplet]> --no-dry-run`
//! - `vcpkg remove <package[:triplet]> --recurse`
//!
//! The broker maps the request source name to the vcpkg triplet and does not
//! accept command-line extensions that can redirect vcpkg to an arbitrary root,
//! overlay, registry, or script path.

use anyhow::bail;
use now_policy_api::{Elevation, Operation, PackageRequest, Scope};

use super::{SourceChoice, uses_default_source};

/// Build the vcpkg command line from a validated request.
pub fn build_vcpkg_command(request: &PackageRequest) -> anyhow::Result<Vec<String>> {
    build_vcpkg_command_as(
        request,
        SourceChoice::Request,
        crate::evaluator::effective_execution_elevation(request),
    )
}

/// Build the command of a run whose token has the elevation `elevation`, on the source that `source` chooses.
pub(crate) fn build_vcpkg_command_as(
    request: &PackageRequest,
    source: SourceChoice,
    elevation: Elevation,
) -> anyhow::Result<Vec<String>> {
    validate_vcpkg_request(request, source, elevation)?;

    let operation = match request.operation {
        Operation::Install => "install",
        Operation::Update => "upgrade",
        Operation::Uninstall => "remove",
    };

    let mut command = vec![
        "vcpkg.exe".to_owned(),
        operation.to_owned(),
        package_spec(request, source)?,
    ];

    match request.operation {
        Operation::Install => {}
        Operation::Update => command.push("--no-dry-run".to_owned()),
        Operation::Uninstall => command.push("--recurse".to_owned()),
    }

    Ok(command)
}

fn validate_vcpkg_request(request: &PackageRequest, source: SourceChoice, elevation: Elevation) -> anyhow::Result<()> {
    if request.options.scope == Some(Scope::Machine) {
        bail!("vcpkg machine-scope operations are not supported by the broker");
    }
    if elevation == Elevation::Elevated {
        bail!("vcpkg elevated operations are not supported by the broker");
    }
    if request.source.url.is_some() {
        bail!("vcpkg package sources with URLs are not supported by the broker");
    }
    if !uses_default_source("vcpkg", request, source)? && !is_valid_triplet(&request.source.name) {
        bail!("vcpkg package source name must be a triplet");
    }
    if request.package.version.is_some() {
        bail!("vcpkg package versions are not supported by the broker");
    }
    if request.package.architecture.is_some() {
        bail!("vcpkg package architecture is encoded by the triplet source");
    }
    if request.package.channel.is_some() {
        bail!("vcpkg package channels are not supported by the broker");
    }
    if request.options.interactive {
        bail!("vcpkg interactive operations are not supported by the broker");
    }
    if request.options.skip_hash_check {
        bail!("vcpkg skip-hash-check operations are not supported by the broker");
    }
    if request.options.pre_release {
        bail!("vcpkg prerelease operations are not supported by the broker");
    }
    if request.options.custom_install_location.is_some() {
        bail!("vcpkg custom install locations are not supported by the broker");
    }
    if let Some(param) = request.options.custom_parameters.iter().find(|param| !param.is_empty()) {
        bail!("vcpkg custom parameters are not supported by the broker: {}", param.0);
    }
    if request.options.uninstall_previous {
        bail!("vcpkg uninstall-previous operations are not supported by the broker");
    }
    if request.options.no_upgrade {
        bail!("vcpkg no-upgrade operations are not supported by the broker");
    }

    Ok(())
}

fn package_spec(request: &PackageRequest, source: SourceChoice) -> anyhow::Result<String> {
    let triplet = match source {
        SourceChoice::Request => request.source.name.trim(),
        SourceChoice::Manager => "",
    };
    let package_id = request.package.id.0.trim();

    if package_id.is_empty() {
        bail!("vcpkg package id is required");
    }
    if package_id != request.package.id.0 {
        bail!("vcpkg package id must not contain leading or trailing whitespace");
    }
    validate_port_spec(package_id)?;

    if let Some((port, package_triplet)) = package_id.split_once(':') {
        if port.is_empty() || package_triplet.is_empty() || package_triplet.contains(':') {
            bail!("vcpkg package id must be in the form '<port>[:<triplet>]'");
        }
        if !triplet.is_empty() && package_triplet != triplet {
            bail!("vcpkg package triplet must match the request source");
        }
        Ok(package_id.to_owned())
    } else if triplet.is_empty() {
        match source {
            // vcpkg would otherwise act on the default triplet, which may not be the installed one.
            SourceChoice::Request => {
                bail!("vcpkg package id must carry a triplet when the request has no source")
            }
            // The request leaves the triplet to vcpkg, which acts on its default one.
            SourceChoice::Manager => Ok(package_id.to_owned()),
        }
    } else {
        Ok(format!("{package_id}:{triplet}"))
    }
}

fn validate_port_spec(value: &str) -> anyhow::Result<()> {
    let (port_with_features, triplet) = value
        .split_once(':')
        .map_or((value, None), |(port_with_features, triplet)| {
            (port_with_features, Some(triplet))
        });

    if let Some(triplet) = triplet
        && !is_valid_triplet(triplet)
    {
        bail!("vcpkg package triplet is invalid");
    }

    let (port, features) = port_with_features
        .split_once('[')
        .map_or((port_with_features, None), |(port, features)| (port, Some(features)));

    if !is_valid_port_name(port) {
        bail!("vcpkg package port name is invalid");
    }

    let Some(features) = features else {
        return Ok(());
    };

    if !features.ends_with(']') || features[..features.len() - 1].contains(['[', ']']) {
        bail!("vcpkg package features are invalid");
    }

    let features = &features[..features.len() - 1];
    if features.is_empty() {
        bail!("vcpkg package features are invalid");
    }

    for feature in features.split(',') {
        if !is_valid_port_name(feature) {
            bail!("vcpkg package features are invalid");
        }
    }

    Ok(())
}

fn is_valid_port_name(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with('-')
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn is_valid_triplet(value: &str) -> bool {
    let value = value.trim();
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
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
            request_id: ResourceId::from("req-vcpkg-1"),
            created_at: Utc::now(),
            operation: Operation::Install,
            manager: ManagerName::Vcpkg,
            source: RequestSource {
                name: "x64-windows".to_owned(),
                url: None,
            },
            package: RequestPackage {
                id: PackageIdentifier::from("zlib".to_owned()),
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

    #[test]
    fn empty_source_requires_a_triplet_in_the_package_id() {
        for (operation, verb) in [(Operation::Update, "upgrade"), (Operation::Uninstall, "remove")] {
            let mut request = make_request();
            request.operation = operation;
            request.source.name = String::new();

            request.package.id = PackageIdentifier::from("zlib".to_owned());
            // oracle: mutant accepting an empty-source package id without a triplet, so vcpkg acts on its default triplet instead of the installed one
            build_vcpkg_command(&request).expect_err("default triplet is not the installed one");

            request.package.id = PackageIdentifier::from("zlib:x64-windows".to_owned());
            let cmd = build_vcpkg_command(&request).expect("explicit triplet");
            assert_eq!(&cmd[..3], ["vcpkg.exe", verb, "zlib:x64-windows"]);
        }

        let mut request = make_request();
        request.source.name = String::new();
        request.package.id = PackageIdentifier::from("zlib:x64-windows".to_owned());
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
        build_vcpkg_command(&request).expect_err("install requires a source");
    }

    // The package id of a request that leaves the triplet to vcpkg is still a port spec.
    // oracle: contract Devolutions/now-libraries@3014fcbb899d:policies/CONTRACT.wire.md §bypass-reading
    // oracle: contract Devolutions/now-libraries@3014fcbb899d:policies/CONTRACT.policy.md §manager-vcpkg
    #[test]
    fn a_request_that_leaves_the_triplet_to_vcpkg_must_name_a_port_spec() {
        for operation in [Operation::Install, Operation::Update, Operation::Uninstall] {
            for id in [
                "",
                "Zlib",
                "-zlib",
                "zlib:",
                "zlib:x64:windows",
                "zlib[]",
                "zlib[core",
                "zlib --overlay-ports=ports",
            ] {
                let mut request = make_request();
                request.operation = operation;
                request.source.name = String::new();
                request.package.id = PackageIdentifier::from(id.to_owned());

                assert!(
                    build_vcpkg_command_as(&request, SourceChoice::Manager, Elevation::Standard).is_err(),
                    "{operation:?} {id}"
                );
            }
        }
    }

    #[test]
    fn install_appends_source_triplet() {
        let request = make_request();
        let cmd = build_vcpkg_command(&request).expect("build command");

        assert_eq!(cmd, ["vcpkg.exe", "install", "zlib:x64-windows"]);
    }

    #[test]
    fn update_uses_unigetui_no_dry_run_semantics() {
        let mut request = make_request();
        request.operation = Operation::Update;
        request.package.id = PackageIdentifier::from("curl:x64-windows".to_owned());

        let cmd = build_vcpkg_command(&request).expect("build command");

        assert_eq!(cmd, ["vcpkg.exe", "upgrade", "curl:x64-windows", "--no-dry-run"]);
    }

    #[test]
    fn uninstall_uses_unigetui_recurse_semantics() {
        let mut request = make_request();
        request.operation = Operation::Uninstall;
        request.package.id = PackageIdentifier::from("openssl:x64-windows".to_owned());

        let cmd = build_vcpkg_command(&request).expect("build command");

        assert_eq!(cmd, ["vcpkg.exe", "remove", "openssl:x64-windows", "--recurse"]);
    }

    #[test]
    fn package_features_are_preserved() {
        let mut request = make_request();
        request.package.id = PackageIdentifier::from("curl[non-http,ssl]".to_owned());

        let cmd = build_vcpkg_command(&request).expect("build command");

        assert_eq!(cmd, ["vcpkg.exe", "install", "curl[non-http,ssl]:x64-windows"]);
    }

    #[test]
    fn package_triplet_must_match_source() {
        let mut request = make_request();
        request.package.id = PackageIdentifier::from("zlib:x86-windows".to_owned());

        let error = build_vcpkg_command(&request).expect_err("triplet mismatch should fail");

        assert!(error.to_string().contains("triplet"));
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
        build_vcpkg_command(&request).expect("implicit user scope runs with the standard token");
    }

    #[test]
    fn machine_scope_requests_are_rejected() {
        let mut request = make_request();
        request.options.scope = Some(Scope::Machine);

        let error = build_vcpkg_command(&request).expect_err("machine scope should fail");

        assert!(error.to_string().contains("machine-scope"));
    }

    #[test]
    fn custom_parameters_are_rejected() {
        let mut request = make_request();
        request.options.custom_parameters = vec![CustomParameterString(
            "--vcpkg-root=C:\\Users\\user\\checkout".to_owned(),
        )];

        let error = build_vcpkg_command(&request).expect_err("custom parameter should fail");

        assert!(error.to_string().contains("custom parameters"));
    }

    #[test]
    fn invalid_package_specs_are_rejected() {
        for package_id in [
            "--vcpkg-root=C:\\checkout",
            "zlib\" & calc & rem \"",
            "zlib & calc",
            "zlib[]",
            "zlib[bad feature]",
            "Zlib",
            "zlib:x64-windows:extra",
        ] {
            let mut request = make_request();
            request.package.id = PackageIdentifier::from(package_id.to_owned());

            let error = build_vcpkg_command(&request).expect_err("invalid package spec should fail");

            assert!(
                error.to_string().contains("vcpkg package"),
                "unexpected error for {package_id}: {error}"
            );
        }
    }

    #[test]
    fn unsupported_options_are_rejected() {
        let mut request = make_request();
        request.options.custom_install_location = Some("C:\\libs".to_owned());
        assert!(
            build_vcpkg_command(&request)
                .expect_err("custom install location should fail")
                .to_string()
                .contains("custom install")
        );

        request = make_request();
        request.package.version = Some(VersionString("1.2.3".to_owned()));
        assert!(
            build_vcpkg_command(&request)
                .expect_err("version should fail")
                .to_string()
                .contains("versions")
        );
    }
}
