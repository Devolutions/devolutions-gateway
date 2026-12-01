//! How the broker reads a bypass request ([§bypass-reading]), and which one names Devolutions Agent ([§bypass]).
//!
//! [§bypass]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#bypass
//! [§bypass-reading]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#bypass-reading

use now_policy_api::v2;
use now_policy_eval as eval;
use uuid::Uuid;

use crate::v2::wire;

/// How the broker reads a bypass request ([§bypass-reading]).
///
/// [§bypass-reading]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#bypass-reading
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Reading {
    /// The request is readable, and its operation runs for this request.
    ///
    /// It has the members of the bypass request and the `Source.Name` the reading gives it, which is none where the
    /// request leaves the choice of source to its manager.
    Readable(Box<eval::Request>),
    /// The request is unreadable.
    Unreadable,
}

/// Reads a bypass request ([§bypass-reading]).
///
/// Fails for a request that is not a well-formed bypass request ([§bypass]), which no body the broker reads as a
/// bypass request is.
///
/// [§bypass]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#bypass
/// [§bypass-reading]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#bypass-reading
pub(crate) fn read(request: &v2::BypassRequest) -> Result<Reading, eval::BadRequest> {
    let mut read_as = wire::evaluator_bypass_request(request);

    match eval::read_bypass(&read_as)? {
        eval::BypassReading::Readable { source } => {
            read_as.source = source;
            Ok(Reading::Readable(Box::new(read_as)))
        }
        eval::BypassReading::Unreadable => Ok(Reading::Unreadable),
    }
}

/// Tells whether an Uninstall through `manager` of `package_id` names Devolutions Agent ([§bypass]).
///
/// `agent_product_code` is the product code of the installed Devolutions Agent, when one is installed.
///
/// [§bypass]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#bypass
pub(crate) fn uninstall_names_agent(manager: v2::Manager, package_id: &str, agent_product_code: Option<Uuid>) -> bool {
    let name = package_id.split_once('#').map_or(package_id, |(name, _)| name);
    let name = name.rsplit_once('@').map_or(name, |(name, _)| name);

    match manager {
        v2::Manager::Winget => {
            name.eq_ignore_ascii_case("Devolutions.Agent")
                || agent_product_code
                    .is_some_and(|code| package_id.to_ascii_lowercase().contains(&code.hyphenated().to_string()))
        }
        v2::Manager::Chocolatey => name.eq_ignore_ascii_case("devo-agent"),
        v2::Manager::PowerShell
        | v2::Manager::PowerShell7
        | v2::Manager::Apt
        | v2::Manager::Bun
        | v2::Manager::Cargo
        | v2::Manager::Dnf
        | v2::Manager::Dotnet
        | v2::Manager::Flatpak
        | v2::Manager::Homebrew
        | v2::Manager::Npm
        | v2::Manager::Pacman
        | v2::Manager::Pip
        | v2::Manager::Scoop
        | v2::Manager::Snap
        | v2::Manager::Vcpkg => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(members: serde_json::Value) -> v2::BypassRequest {
        let mut body = serde_json::json!({
            "RequestId": "request-1",
            "Operation": "Install",
            "Manager": "Winget",
            "Package": { "Id": "Git.Git" },
            "Elevation": "NonElevated",
        });
        body.as_object_mut()
            .expect("an object")
            .extend(members.as_object().expect("an object").clone());
        wire::read_bypass_request(body.to_string().as_bytes()).expect("a bypass request")
    }

    /// The request the operation of `request` runs for.
    fn readable(request: &v2::BypassRequest) -> eval::Request {
        match read(request) {
            Ok(Reading::Readable(read)) => *read,
            other => panic!("the request is not readable: {other:?}"),
        }
    }

    /// The `Source.Name` the reading of `request` gives it, if it gives one.
    fn read_source_name(request: &v2::BypassRequest) -> Option<String> {
        readable(request).source.map(|source| source.name)
    }

    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §bypass-reading
    #[test]
    fn a_request_with_source_is_read_as_the_package_request_with_the_same_members() {
        let request = request(serde_json::json!({
            "Operation": "Update",
            "Manager": "Chocolatey",
            "Source": { "Name": "chocolatey" },
            "Package": { "Id": "git", "Version": "2.45.1" },
            "Scope": "Machine",
            "Elevation": "Elevated",
        }));

        let read = readable(&request);

        assert_eq!(read.operation, eval::Operation::Update);
        assert_eq!(read.manager, eval::Manager::Chocolatey);
        assert_eq!(read.source.map(|source| source.name).as_deref(), Some("chocolatey"));
        assert_eq!(read.package.id, "git");
        assert_eq!(read.package.version.as_deref(), Some("2.45.1"));
        assert_eq!(read.package.architecture, None);
        assert_eq!(read.scope, Some(eval::Scope::Machine));
        assert_eq!(read.elevation, eval::Elevation::Elevated);
        assert_eq!(read.opt_ins, eval::OptIns::default());
    }

    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.policy.md §reading
    #[test]
    fn a_request_with_source_that_is_unreadable_as_a_package_request_is_unreadable() {
        let cases = [
            (
                "a source name that ends with white space",
                serde_json::json!({ "Source": { "Name": "winget " } }),
            ),
            (
                "a WinGet source name that is not plain",
                serde_json::json!({ "Source": { "Name": "win/get" } }),
            ),
            (
                "a WinGet id that starts with a hyphen",
                serde_json::json!({ "Source": { "Name": "winget" }, "Package": { "Id": "-Git.Git" } }),
            ),
            (
                "a manager the broker builds no command for",
                serde_json::json!({ "Manager": "Apt", "Source": { "Name": "main" } }),
            ),
            (
                "NoUpgrade through Scoop",
                serde_json::json!({ "Manager": "Scoop", "Source": { "Name": "main" }, "OptIns": { "NoUpgrade": {} } }),
            ),
        ];

        for (case, members) in cases {
            assert_eq!(read(&request(members)), Ok(Reading::Unreadable), "{case}");
        }
    }

    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §bypass-reading
    // The only source names are those of CONTRACT.policy.md §manager-npm, §manager-bun, §manager-cargo, §manager-pip
    // and §manager-dotnet.
    #[test]
    fn a_request_without_source_is_read_with_the_only_source_name_of_its_manager() {
        let cases = [
            ("Npm", "Install", "left-pad", "npm"),
            ("Npm", "Uninstall", "left-pad", "npm"),
            ("Bun", "Update", "left-pad", "Bun"),
            ("Bun", "Uninstall", "left-pad", "Bun"),
            ("Cargo", "Install", "ripgrep", "crates.io"),
            ("Cargo", "Uninstall", "ripgrep", "crates.io"),
            ("Pip", "Update", "requests", "pip"),
            ("Pip", "Uninstall", "requests", "pip"),
            ("Dotnet", "Install", "dotnet-ef", "nuget.org"),
            ("Dotnet", "Update", "dotnet-ef", "nuget.org"),
        ];

        for (manager, operation, package_id, source_name) in cases {
            let request = request(serde_json::json!({
                "Manager": manager,
                "Operation": operation,
                "Package": { "Id": package_id },
            }));

            assert_eq!(
                read_source_name(&request).as_deref(),
                Some(source_name),
                "{manager} {operation}"
            );
        }
    }

    // oracle: contract Devolutions/now-libraries@3014fcbb899d:policies/CONTRACT.wire.md §bypass-reading
    // An Uninstall through Dotnet has no only source name (CONTRACT.policy.md §manager-dotnet).
    #[test]
    fn a_request_without_source_whose_manager_names_no_only_source_name_is_read_without_one() {
        let cases = [
            ("Winget", "Install", "Git.Git", "NonElevated"),
            ("Winget", "Update", "Git.Git", "Elevated"),
            ("Winget", "Uninstall", "Git.Git", "NonElevated"),
            ("Chocolatey", "Install", "git", "Elevated"),
            ("Chocolatey", "Uninstall", "git", "Elevated"),
            ("PowerShell", "Install", "Pester", "NonElevated"),
            ("PowerShell", "Uninstall", "Pester", "Elevated"),
            ("PowerShell7", "Update", "Pester", "NonElevated"),
            ("Dotnet", "Uninstall", "dotnet-ef", "NonElevated"),
            ("Scoop", "Install", "git", "NonElevated"),
            ("Scoop", "Uninstall", "git", "NonElevated"),
            ("Vcpkg", "Install", "zlib", "NonElevated"),
            ("Vcpkg", "Uninstall", "zlib:x64-windows", "NonElevated"),
        ];

        for (manager, operation, package_id, elevation) in cases {
            let request = request(serde_json::json!({
                "Manager": manager,
                "Operation": operation,
                "Package": { "Id": package_id },
                "Elevation": elevation,
            }));

            assert_eq!(read_source_name(&request), None, "{manager} {operation}");
        }
    }

    // oracle: contract Devolutions/now-libraries@3014fcbb899d:policies/CONTRACT.wire.md §bypass-reading
    #[test]
    fn a_request_without_source_runs_for_its_own_members() {
        let request = request(serde_json::json!({
            "Operation": "Update",
            "Manager": "Winget",
            "Package": { "Id": "Git.Git", "Version": "2.45.1" },
            "Scope": "Machine",
            "Elevation": "Elevated",
            "OptIns": { "NoUpgrade": {} },
        }));

        assert_eq!(
            readable(&request),
            eval::Request {
                operation: eval::Operation::Update,
                manager: eval::Manager::Winget,
                source: None,
                package: eval::Package {
                    id: "Git.Git".to_owned(),
                    version: Some("2.45.1".to_owned()),
                    architecture: None,
                },
                scope: Some(eval::Scope::Machine),
                elevation: eval::Elevation::Elevated,
                opt_ins: eval::OptIns {
                    no_upgrade: true,
                    ..eval::OptIns::default()
                },
            }
        );
    }

    // oracle: contract Devolutions/now-libraries@3014fcbb899d:policies/CONTRACT.wire.md §bypass-reading
    #[test]
    fn a_scoop_request_without_source_whose_id_names_one_app_is_readable() {
        // Two `.` in a row are not three, and `.jsonl` is not `.json`.
        for package_id in ["git", "7zip", "My_App-2", "a.b", "a..b", "app.jsonl"] {
            let request = request(serde_json::json!({ "Manager": "Scoop", "Package": { "Id": package_id } }));

            assert_eq!(read_source_name(&request), None, "{package_id}");
        }
    }

    // oracle: contract Devolutions/now-libraries@3014fcbb899d:policies/CONTRACT.wire.md §bypass-reading
    #[test]
    fn a_scoop_request_without_source_whose_id_may_name_anything_else_is_unreadable() {
        let cases = [
            ("Install", "main/git"),
            ("Install", "git@2.45.1"),
            ("Install", "a...b"),
            ("Install", "git."),
            ("Install", "app.json"),
            ("Install", "App.JSON"),
            ("Update", "main/git"),
            ("Uninstall", "app.json"),
        ];

        for (operation, package_id) in cases {
            let request = request(serde_json::json!({
                "Manager": "Scoop",
                "Operation": operation,
                "Package": { "Id": package_id },
            }));

            assert_eq!(read(&request), Ok(Reading::Unreadable), "{operation} {package_id}");
        }
    }

    // oracle: contract Devolutions/now-libraries@3014fcbb899d:policies/CONTRACT.wire.md §bypass-reading
    // A port spec is that of CONTRACT.policy.md §manager-vcpkg.
    #[test]
    fn a_vcpkg_request_without_source_is_read_by_its_port_spec_alone() {
        for package_id in ["zlib", "zlib:x64-windows", "zlib[core,tools]:arm64-windows"] {
            let request = request(serde_json::json!({ "Manager": "Vcpkg", "Package": { "Id": package_id } }));

            assert_eq!(read_source_name(&request), None, "{package_id}");
        }
    }

    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.policy.md §manager-npm
    #[test]
    fn a_request_without_source_is_unreadable_when_a_case_that_tests_other_members_makes_it_so() {
        // The identifier is neither a registry name nor an alias.
        let request = request(serde_json::json!({ "Manager": "Npm", "Package": { "Id": "-left-pad" } }));

        assert_eq!(read(&request), Ok(Reading::Unreadable));
    }

    // oracle: contract Devolutions/now-libraries@3014fcbb899d:policies/CONTRACT.wire.md §bypass-reading
    // Each case of a reading named here joins a test of `Source.Name` and a test of `Package.Id` with "or".
    #[test]
    fn a_request_without_source_is_unreadable_by_the_other_members_of_a_case_that_also_tests_the_source_name() {
        let cases = [
            // CONTRACT.policy.md §manager-vcpkg: the id is not a port spec, or its triplet differs from `Source.Name`.
            ("Vcpkg", "Zlib"),
            ("Vcpkg", "zlib:"),
            // CONTRACT.policy.md §manager-powershell: the source name is not plain, or the id contains `[` or `]`.
            ("PowerShell", "Pester[1]"),
            ("PowerShell7", "Pester]"),
        ];

        for (manager, package_id) in cases {
            let request = request(serde_json::json!({ "Manager": manager, "Package": { "Id": package_id } }));

            assert_eq!(read(&request), Ok(Reading::Unreadable), "{manager} {package_id}");
        }
    }

    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §bypass-reading
    #[test]
    fn an_elevated_install_or_update_without_source_is_unreadable_unless_through_winget_or_chocolatey() {
        let managers = [
            "PowerShell",
            "PowerShell7",
            "Apt",
            "Bun",
            "Cargo",
            "Dnf",
            "Dotnet",
            "Flatpak",
            "Homebrew",
            "Npm",
            "Pacman",
            "Pip",
            "Scoop",
            "Snap",
            "Vcpkg",
        ];

        for manager in managers {
            for operation in ["Install", "Update"] {
                let request = request(serde_json::json!({
                    "Manager": manager,
                    "Operation": operation,
                    "Package": { "Id": "package" },
                    "Elevation": "Elevated",
                }));

                assert_eq!(read(&request), Ok(Reading::Unreadable), "{manager} {operation}");
            }
        }
    }

    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §bypass-reading
    #[test]
    fn an_elevated_install_or_update_without_source_through_winget_or_chocolatey_is_not_unreadable() {
        for manager in ["Winget", "Chocolatey"] {
            for operation in ["Install", "Update"] {
                let request = request(serde_json::json!({
                    "Manager": manager,
                    "Operation": operation,
                    "Package": { "Id": "package" },
                    "Elevation": "Elevated",
                }));

                assert_ne!(read(&request), Ok(Reading::Unreadable), "{manager} {operation}");
            }
        }
    }

    // oracle: contract Devolutions/now-libraries@3014fcbb899d:policies/CONTRACT.wire.md §bypass
    #[test]
    fn a_request_that_is_not_a_well_formed_bypass_request_is_not_read() {
        // No body is read as an Uninstall with `Source`.
        let mut uninstall_with_source = request(serde_json::json!({ "Source": { "Name": "winget" } }));
        uninstall_with_source.operation = v2::Operation::Uninstall;

        assert_eq!(read(&uninstall_with_source), Err(eval::BadRequest));
    }

    const PRODUCT_CODE: &str = "0f2a6b3c-4d5e-4f60-8a9b-0c1d2e3f4a5b";

    fn product_code() -> Option<Uuid> {
        Some(PRODUCT_CODE.parse().expect("a UUID"))
    }

    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §bypass
    #[test]
    fn an_uninstall_names_devolutions_agent_by_its_id_or_by_its_product_code() {
        let cases = [
            (v2::Manager::Winget, "Devolutions.Agent"),
            (v2::Manager::Winget, "devolutions.AGENT"),
            // The text from the first `#` is removed, then the text from the last `@`.
            (v2::Manager::Winget, "Devolutions.Agent#main"),
            (v2::Manager::Winget, "Devolutions.Agent@2026.1.0"),
            (v2::Manager::Winget, "Devolutions.Agent@1#a@b#c"),
            (v2::Manager::Chocolatey, "devo-agent"),
            (v2::Manager::Chocolatey, "Devo-Agent"),
            (v2::Manager::Chocolatey, "devo-agent@2026.1.0"),
            (v2::Manager::Winget, "{0f2a6b3c-4d5e-4f60-8a9b-0c1d2e3f4a5b}"),
            (v2::Manager::Winget, "{0F2A6B3C-4D5E-4F60-8A9B-0C1D2E3F4A5B}"),
            (
                v2::Manager::Winget,
                "ARP/Machine/X64/{0f2a6b3c-4d5e-4f60-8a9b-0c1d2e3f4a5b}@1",
            ),
        ];

        for (manager, package_id) in cases {
            assert!(
                uninstall_names_agent(manager, package_id, product_code()),
                "{manager:?} {package_id}"
            );
        }
    }

    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §bypass
    #[test]
    fn an_uninstall_of_anything_else_does_not_name_devolutions_agent() {
        let cases = [
            (v2::Manager::Winget, "Devolutions.Agent2"),
            (v2::Manager::Winget, "Devolutions.Agent.Tools"),
            (v2::Manager::Winget, "devo-agent"),
            (v2::Manager::Chocolatey, "Devolutions.Agent"),
            (v2::Manager::Scoop, "Devolutions.Agent"),
            (v2::Manager::Winget, "scope@Devolutions.Agent"),
            (v2::Manager::Winget, "other#Devolutions.Agent"),
            // The product code names the Agent through WinGet only, and in hyphenated form.
            (v2::Manager::Chocolatey, "{0f2a6b3c-4d5e-4f60-8a9b-0c1d2e3f4a5b}"),
            (v2::Manager::Winget, "{0f2a6b3c4d5e4f608a9b0c1d2e3f4a5b}"),
            (v2::Manager::Winget, "{1f2a6b3c-4d5e-4f60-8a9b-0c1d2e3f4a5b}"),
        ];

        for (manager, package_id) in cases {
            assert!(
                !uninstall_names_agent(manager, package_id, product_code()),
                "{manager:?} {package_id}"
            );
        }
    }

    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §bypass
    #[test]
    fn without_an_installed_agent_no_product_code_names_it() {
        assert!(!uninstall_names_agent(
            v2::Manager::Winget,
            "{0f2a6b3c-4d5e-4f60-8a9b-0c1d2e3f4a5b}",
            None
        ));
        assert!(uninstall_names_agent(v2::Manager::Winget, "Devolutions.Agent", None));
    }
}
