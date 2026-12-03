//! The requests that would uninstall Devolutions Agent, for which the broker starts no operation
//! ([§protected-package]).
//!
//! [§protected-package]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#protected-package

use axum::response::Response;
use now_policy_api::v2;
use tracing::warn;
use uuid::Uuid;

use super::{Connection, error_response};

/// The members of a request that tell whether it is a protected uninstall ([§protected-package]).
///
/// [§protected-package]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#protected-package
pub(super) struct Target<'a> {
    /// Whether the request removes a package.
    removes_package: bool,
    manager: v2::Manager,
    package_id: &'a str,
}

impl<'a> From<&'a v2::PackageRequest> for Target<'a> {
    fn from(request: &'a v2::PackageRequest) -> Self {
        Self {
            removes_package: request.operation == v2::Operation::Uninstall
                || request
                    .opt_ins
                    .as_ref()
                    .is_some_and(|opt_ins| opt_ins.uninstall_previous.is_some()),
            manager: request.manager,
            package_id: request.package.id.as_str(),
        }
    }
}

impl<'a> From<&'a v2::BypassRequest> for Target<'a> {
    fn from(request: &'a v2::BypassRequest) -> Self {
        Self {
            // The `OptIns` of a bypass request never has `UninstallPrevious`.
            removes_package: request.operation == v2::Operation::Uninstall,
            manager: request.manager,
            package_id: request.package.id.as_str(),
        }
    }
}

impl Connection {
    /// Returns the response to `request` when it is a protected uninstall, and nothing when it is not one
    /// ([§protected-package]).
    ///
    /// The broker reads the product code of the installed Devolutions Agent for a request that removes a package
    /// through WinGet, and for no other: no id of another manager contains it.
    /// A request for which it fails to read that product code is answered like a protected uninstall, with a message
    /// of its own unless its id names the Agent without the product code.
    ///
    /// [§protected-package]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#protected-package
    pub(super) fn protected_uninstall(&self, request: Target<'_>) -> Option<Response> {
        let Target {
            removes_package,
            manager,
            package_id,
        } = request;

        if !removes_package {
            return None;
        }
        if manager != v2::Manager::Winget {
            return names_agent(manager, package_id, None).then(protected_package);
        }

        match (self.state.agent_product_code)() {
            Ok(agent_product_code) => names_agent(manager, package_id, agent_product_code).then(protected_package),
            Err(error) => {
                warn!(
                    error = format!("{error:#}"),
                    "Failed to read the product code of the installed Devolutions Agent"
                );
                if names_agent(manager, package_id, None) {
                    return Some(protected_package());
                }
                // The broker cannot verify that the id of the request does not contain the product code.
                Some(error_response(
                    v2::ErrorCode::ProtectedPackage,
                    "the broker cannot verify that the request does not uninstall Devolutions Agent",
                ))
            }
        }
    }
}

/// Returns the response to a request that names Devolutions Agent as the package it removes.
fn protected_package() -> Response {
    error_response(
        v2::ErrorCode::ProtectedPackage,
        "the broker does not uninstall Devolutions Agent",
    )
}

/// Tells whether a request through `manager` for `package_id` names Devolutions Agent ([§protected-package]).
///
/// `agent_product_code` is the product code of the installed Devolutions Agent, when one is installed from its MSI
/// package.
///
/// [§protected-package]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#protected-package
fn names_agent(manager: v2::Manager, package_id: &str, agent_product_code: Option<Uuid>) -> bool {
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

    const PRODUCT_CODE: &str = "0f2a6b3c-4d5e-4f60-8a9b-0c1d2e3f4a5b";

    fn product_code() -> Option<Uuid> {
        Some(PRODUCT_CODE.parse().expect("a UUID"))
    }

    // oracle: contract Devolutions/now-libraries@5ca59890e65f:policies/CONTRACT.wire.md §protected-package
    #[test]
    fn a_request_names_devolutions_agent_by_its_id_or_by_its_product_code() {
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
                names_agent(manager, package_id, product_code()),
                "{manager:?} {package_id}"
            );
        }
    }

    // oracle: contract Devolutions/now-libraries@5ca59890e65f:policies/CONTRACT.wire.md §protected-package
    #[test]
    fn a_request_for_anything_else_does_not_name_devolutions_agent() {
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
                !names_agent(manager, package_id, product_code()),
                "{manager:?} {package_id}"
            );
        }
    }

    // oracle: contract Devolutions/now-libraries@5ca59890e65f:policies/CONTRACT.wire.md §protected-package
    #[test]
    fn without_an_installed_agent_no_product_code_names_it() {
        assert!(!names_agent(
            v2::Manager::Winget,
            "{0f2a6b3c-4d5e-4f60-8a9b-0c1d2e3f4a5b}",
            None
        ));
        assert!(names_agent(v2::Manager::Winget, "Devolutions.Agent", None));
    }
}
