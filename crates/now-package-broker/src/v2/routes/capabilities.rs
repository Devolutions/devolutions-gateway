//! What the broker offers a client ([§capabilities]).
//!
//! [§capabilities]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#capabilities

use now_policy_api as v1;
use now_policy_api::v2;

use crate::operation_tracker::OperationTracker;

/// Returns the capabilities response for a user who has `managers`.
///
/// The timeout is the one the executor stops a process after.
pub(super) fn response(managers: Vec<v1::ManagerCapability>) -> Result<v2::CapabilitiesResponse, v2::ValueError> {
    let timeout = u32::try_from(OperationTracker::operation_timeout().as_secs()).unwrap_or(u32::MAX);

    Ok(v2::CapabilitiesResponse {
        server_version: v2::ServerVersion::parse(env!("CARGO_PKG_VERSION"))?,
        operation_timeout_seconds: v2::OperationTimeoutSeconds::new(timeout)?,
        managers: managers
            .into_iter()
            // A capability names at least one operation.
            .filter(|capability| !capability.operations.is_empty())
            .map(manager_capability)
            .collect(),
    })
}

fn manager_capability(capability: v1::ManagerCapability) -> v2::ManagerCapability {
    // The broker runs the commands and stops the processes itself, whatever the manager.
    let mut opt_ins = vec![v2::OptInName::PrePostCommands, v2::OptInName::KillBeforeOperation];
    if capability.supports_custom_parameters {
        opt_ins.push(v2::OptInName::CustomParameters);
    }
    if capability.supports_custom_install_location {
        opt_ins.push(v2::OptInName::CustomInstallLocation);
    }

    v2::ManagerCapability {
        manager: manager(capability.manager),
        operations: capability.operations.into_iter().map(operation).collect(),
        scopes: capability.scopes.into_iter().map(scope).collect(),
        architectures: capability.architectures.into_iter().map(architecture).collect(),
        opt_ins,
    }
}

fn manager(manager: v1::ManagerName) -> v2::Manager {
    match manager {
        v1::ManagerName::Winget => v2::Manager::Winget,
        v1::ManagerName::PowerShell => v2::Manager::PowerShell,
        v1::ManagerName::PowerShell7 => v2::Manager::PowerShell7,
        v1::ManagerName::Apt => v2::Manager::Apt,
        v1::ManagerName::Bun => v2::Manager::Bun,
        v1::ManagerName::Cargo => v2::Manager::Cargo,
        v1::ManagerName::Chocolatey => v2::Manager::Chocolatey,
        v1::ManagerName::Dnf => v2::Manager::Dnf,
        v1::ManagerName::Dotnet => v2::Manager::Dotnet,
        v1::ManagerName::Flatpak => v2::Manager::Flatpak,
        v1::ManagerName::Homebrew => v2::Manager::Homebrew,
        v1::ManagerName::Npm => v2::Manager::Npm,
        v1::ManagerName::Pacman => v2::Manager::Pacman,
        v1::ManagerName::Pip => v2::Manager::Pip,
        v1::ManagerName::Scoop => v2::Manager::Scoop,
        v1::ManagerName::Snap => v2::Manager::Snap,
        v1::ManagerName::Vcpkg => v2::Manager::Vcpkg,
    }
}

fn operation(operation: v1::Operation) -> v2::Operation {
    match operation {
        v1::Operation::Install => v2::Operation::Install,
        v1::Operation::Update => v2::Operation::Update,
        v1::Operation::Uninstall => v2::Operation::Uninstall,
    }
}

fn scope(scope: v1::Scope) -> v2::Scope {
    match scope {
        v1::Scope::User => v2::Scope::User,
        v1::Scope::Machine => v2::Scope::Machine,
    }
}

fn architecture(architecture: v1::Architecture) -> v2::Architecture {
    match architecture {
        v1::Architecture::X86 => v2::Architecture::X86,
        v1::Architecture::X64 => v2::Architecture::X64,
        v1::Architecture::Arm64 => v2::Architecture::Arm64,
        v1::Architecture::Neutral => v2::Architecture::Neutral,
    }
}
