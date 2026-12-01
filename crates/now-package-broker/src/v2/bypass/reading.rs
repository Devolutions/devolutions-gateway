//! How the broker reads a bypass request ([§bypass-reading]), and which one names Devolutions Agent ([§bypass]).
//!
//! [§bypass]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#bypass
//! [§bypass-reading]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#bypass-reading

use std::sync::LazyLock;

use now_policy_api::v2;
use now_policy_eval as eval;
use uuid::Uuid;

use crate::v2::wire;

/// How the broker reads a bypass request ([§bypass-reading]).
///
/// [§bypass-reading]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#bypass-reading
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Reading {
    /// The request is readable, and its operation runs the command of this package request.
    Readable(Box<eval::Request>),
    /// The request is unreadable.
    Unreadable,
    /// The broker cannot tell whether the request is readable, for the reason given, and runs nothing for it.
    NotRead(&'static str),
}

/// Reads a bypass request ([§bypass-reading]).
///
/// A request with a `Source.Name`, its own or the only one of its manager, is read as the package request with the
/// same members.
/// A request without one is not read, apart from the elevated ones that are unreadable whatever their other members:
/// the reading the broker has takes a package request, which always has a `Source.Name`, and reading such a request
/// under a name it does not have would apply the cases that test `Source.Name` to it.
///
/// [§bypass-reading]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#bypass-reading
pub(crate) fn read(request: &v2::BypassRequest) -> Reading {
    let listed_source = if request.source.is_none() {
        // A run as administrator uses only sources from machine-wide configuration, and only an administrator can
        // change the sources these two managers are configured with.
        if request.operation != v2::Operation::Uninstall
            && request.elevation == v2::Elevation::Elevated
            && !matches!(request.manager, v2::Manager::Winget | v2::Manager::Chocolatey)
        {
            return Reading::Unreadable;
        }

        match only_source_name(request.manager, request.operation).map(v2::SourceName::parse) {
            Some(Ok(name)) => Some(name),
            Some(Err(_)) => return Reading::NotRead("the only source name of the manager is not a source name"),
            None => None,
        }
    } else {
        None
    };

    let Some(package_request) = wire::bypass_package_request(request, listed_source.as_ref()) else {
        return Reading::NotRead("the broker does not read a request that has no source name");
    };
    let package_request = wire::evaluator_request(&package_request);

    match is_unreadable(&package_request) {
        Some(true) => Reading::Unreadable,
        Some(false) => Reading::Readable(Box::new(package_request)),
        None => Reading::NotRead("the evaluator did not read the package request"),
    }
}

/// Returns the only source name the reading of `manager` names for `operation`, if it names one ([§managers]).
///
/// [§managers]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.policy.md#managers
fn only_source_name(manager: v2::Manager, operation: v2::Operation) -> Option<&'static str> {
    match manager {
        v2::Manager::Npm => Some("npm"),
        v2::Manager::Bun => Some("Bun"),
        v2::Manager::Cargo => Some("crates.io"),
        v2::Manager::Pip => Some("pip"),
        // An Uninstall through Dotnet has no only source name.
        v2::Manager::Dotnet => (operation != v2::Operation::Uninstall).then_some("nuget.org"),
        v2::Manager::Winget
        | v2::Manager::PowerShell
        | v2::Manager::PowerShell7
        | v2::Manager::Apt
        | v2::Manager::Chocolatey
        | v2::Manager::Dnf
        | v2::Manager::Flatpak
        | v2::Manager::Homebrew
        | v2::Manager::Pacman
        | v2::Manager::Scoop
        | v2::Manager::Snap
        | v2::Manager::Vcpkg => None,
    }
}

/// A valid policy, which plays no part in what [`is_unreadable`] returns.
const ANY_POLICY: &str = r#"{
  "PolicyFormatVersion": "2.0.0",
  "Metadata": { "Id": "bypass-reading", "Publisher": "Devolutions", "Revision": 1, "PublishedAt": "2026-01-01T00:00:00Z" },
  "TrustedSources": [],
  "Rules": []
}"#;

/// A time at which [`ANY_POLICY`] is evaluated, which plays no part in what [`is_unreadable`] returns either.
const ANY_TIME: &str = "2026-01-01T00:00:00Z";

/// Tells whether `request` is unreadable ([CONTRACT.policy.md §reading]), or `None` when the evaluator does not say.
///
/// This stands in for a reading function, which the evaluator does not export: the only way to ask it whether a
/// request is unreadable is to evaluate the request and look at the check of the decision.
/// A bypass request is not evaluated against any policy, and this does not make it so: `UnreadableRequest` is the
/// first check of every evaluation ([§precedence]), decided from the request alone, so the policy and the time given
/// here change nothing of the answer, and nothing else of the decision is looked at.
///
/// [CONTRACT.policy.md §reading]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.policy.md#reading
/// [§precedence]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.policy.md#precedence
fn is_unreadable(request: &eval::Request) -> Option<bool> {
    static POLICY: LazyLock<Option<(eval::Policy, eval::Timestamp)>> =
        LazyLock::new(|| Some((eval::parse_policy(ANY_POLICY.as_bytes()).ok()?, ANY_TIME.parse().ok()?)));

    let (policy, time) = POLICY.as_ref()?;
    let decision = eval::evaluate(policy, request, *time).ok()?;

    Some(decision.check == eval::Check::UnreadableRequest)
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

    /// The `Source.Name` of the package request that `request` is read as.
    fn read_source_name(request: &v2::BypassRequest) -> String {
        match read(request) {
            Reading::Readable(package_request) => {
                package_request.source.map(|source| source.name).expect("a source name")
            }
            other => panic!("the request is not readable: {other:?}"),
        }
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

        let Reading::Readable(read) = read(&request) else {
            panic!("the request is not readable");
        };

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
            assert_eq!(read(&request(members)), Reading::Unreadable, "{case}");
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

            assert_eq!(read_source_name(&request), source_name, "{manager} {operation}");
        }
    }

    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.policy.md §manager-npm
    #[test]
    fn a_request_without_source_is_unreadable_when_a_case_that_tests_other_members_makes_it_so() {
        // The identifier is neither a registry name nor an alias.
        let request = request(serde_json::json!({ "Manager": "Npm", "Package": { "Id": "-left-pad" } }));

        assert_eq!(read(&request), Reading::Unreadable);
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

                assert_eq!(read(&request), Reading::Unreadable, "{manager} {operation}");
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

                assert_ne!(read(&request), Reading::Unreadable, "{manager} {operation}");
            }
        }
    }

    // oracle: mutant reading a request that has no source name under a name it does not have, or as unreadable
    #[test]
    fn a_request_that_has_no_source_name_is_not_read() {
        let cases = [
            ("Winget", "Install", "NonElevated"),
            ("Winget", "Update", "Elevated"),
            ("Winget", "Uninstall", "NonElevated"),
            ("Chocolatey", "Install", "Elevated"),
            ("Chocolatey", "Uninstall", "Elevated"),
            ("PowerShell", "Install", "NonElevated"),
            ("PowerShell", "Uninstall", "Elevated"),
            ("PowerShell7", "Update", "NonElevated"),
            ("Dotnet", "Uninstall", "NonElevated"),
            ("Scoop", "Install", "NonElevated"),
            ("Scoop", "Uninstall", "NonElevated"),
            ("Vcpkg", "Install", "NonElevated"),
            ("Vcpkg", "Uninstall", "NonElevated"),
        ];

        for (manager, operation, elevation) in cases {
            let request = request(serde_json::json!({
                "Manager": manager,
                "Operation": operation,
                "Package": { "Id": "package" },
                "Elevation": elevation,
            }));

            let reading = read(&request);

            assert!(
                matches!(reading, Reading::NotRead(_)),
                "{manager} {operation}: {reading:?}"
            );
        }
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
