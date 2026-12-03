//! What the broker offers a client ([§capabilities]).
//!
//! [§capabilities]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#capabilities

use now_policy_api as v1;
use now_policy_api::v2;

use crate::operation_tracker::OperationTracker;

/// Returns the capabilities response of a broker hosted by an Agent of version `agent_version`, for a user who has
/// `managers`.
///
/// The timeout is the one the executor stops a process after.
pub(super) fn response(
    agent_version: &v2::ServerVersion,
    managers: Vec<v1::ManagerCapability>,
) -> Result<v2::CapabilitiesResponse, v2::ValueError> {
    let timeout = u32::try_from(OperationTracker::operation_timeout().as_secs()).unwrap_or(u32::MAX);

    Ok(v2::CapabilitiesResponse {
        server_version: agent_version.clone(),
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
    let manager = manager(capability.manager);
    // A Vcpkg request that has `Package.Architecture` is unreadable ([§manager-vcpkg]), so its capability offers a
    // client no architecture to name.
    //
    // [§manager-vcpkg]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.policy.md#manager-vcpkg
    let architectures = if manager == v2::Manager::Vcpkg {
        Vec::new()
    } else {
        capability.architectures.into_iter().map(architecture).collect()
    };

    // The 1.x capability of Scoop offers no Update, because the 1.x route that evaluates the policy runs none.
    // A 2.0 Update through Scoop is readable ([§manager-scoop]), and the broker runs one that leaves the source to
    // Scoop, which only a bypass request does ([§bypass-reading]).
    //
    // [§manager-scoop]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.policy.md#manager-scoop
    // [§bypass-reading]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#bypass-reading
    let operations = if manager == v2::Manager::Scoop {
        vec![v2::Operation::Install, v2::Operation::Update, v2::Operation::Uninstall]
    } else {
        capability.operations.into_iter().map(operation).collect()
    };

    v2::ManagerCapability {
        manager,
        operations,
        scopes: capability.scopes.into_iter().map(scope).collect(),
        architectures,
        opt_ins: opt_ins(manager).to_vec(),
    }
}

/// Returns the opt-ins that change what the broker runs for a request through `manager`, in the order of [§opt-ins].
///
/// An opt-in is left out where the reading of the manager makes a request that has its key unreadable ([§managers]).
/// It is left out as well where the reading accepts the key and the command carries nothing for it, as the commands
/// of `PowerShell` and `PowerShell7` do for `Interactive`, so that a client offers nothing that has no effect.
/// A manager is listed with an opt-in that only some of its operations carry, as `Winget` is with `NoUpgrade`.
///
/// [§opt-ins]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.policy.md#opt-ins
/// [§managers]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.policy.md#managers
//
// UNTESTED: An opt-in listed for a manager is one the command builder of that manager acts on, or one the broker runs
// itself for it, and no other opt-in is.
// The tests compare the list with the keys the reading of each manager accepts, not with what the builders do, so a
// builder that starts or stops carrying an opt-in leaves them passing while a client is told the wrong thing.
// When a command builder or the plan of an operation changes what it does with an opt-in, change this list with it.
fn opt_ins(manager: v2::Manager) -> &'static [v2::OptInName] {
    use v2::OptInName as OptIn;

    // The broker runs the commands and stops the processes itself, for every manager whose builder lets it.
    const BROKER_RUN: &[OptIn] = &[OptIn::PrePostCommands, OptIn::KillBeforeOperation];

    match manager {
        v2::Manager::Winget => &[
            OptIn::Interactive,
            OptIn::SkipHashCheck,
            OptIn::CustomInstallLocation,
            OptIn::CustomParameters,
            OptIn::InstallerArguments,
            OptIn::PrePostCommands,
            OptIn::KillBeforeOperation,
            OptIn::UninstallPrevious,
            OptIn::NoUpgrade,
        ],
        v2::Manager::Chocolatey => &[
            OptIn::Interactive,
            OptIn::SkipHashCheck,
            OptIn::PrePostCommands,
            OptIn::KillBeforeOperation,
        ],
        v2::Manager::Scoop => &[
            OptIn::SkipHashCheck,
            OptIn::CustomParameters,
            OptIn::PrePostCommands,
            OptIn::KillBeforeOperation,
        ],
        v2::Manager::Cargo => &[OptIn::CustomInstallLocation],
        v2::Manager::Dotnet => &[
            OptIn::CustomInstallLocation,
            OptIn::PrePostCommands,
            OptIn::KillBeforeOperation,
        ],
        v2::Manager::PowerShell
        | v2::Manager::PowerShell7
        | v2::Manager::Bun
        | v2::Manager::Npm
        | v2::Manager::Pip
        | v2::Manager::Vcpkg => BROKER_RUN,
        // The broker builds no command for these managers.
        v2::Manager::Apt
        | v2::Manager::Dnf
        | v2::Manager::Flatpak
        | v2::Manager::Homebrew
        | v2::Manager::Pacman
        | v2::Manager::Snap => &[],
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
