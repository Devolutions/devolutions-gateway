//! What an operation runs for a 2.0 package request.
//!
//! The command builders take a 1.x request, so a 2.0 request is rewritten as one.
//! The run's elevation, the WinGet installer arguments and the absence of a source, which a 1.x request does not
//! state, are passed beside it.

use std::path::PathBuf;

use anyhow::{Context as _, bail};
use chrono::Utc;
use now_policy_api as v1;
use now_policy_eval::{Architecture, Elevation, InstallerArgumentsMode, Manager, Operation, Request, Scope};

use crate::command_builder::winget::InstallerArguments;
use crate::command_builder::{SourceChoice, build_command_as};
use crate::executor::KillProcessNames;

/// The steps of an operation ([§operations]) and the token they run with.
///
/// [§operations]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#operations
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Plan {
    /// Image names of the processes to stop first.
    pub(super) kill_processes: Vec<String>,
    /// The names of `KillBeforeOperation` for which the operation attempts nothing.
    pub(super) skipped_kill_processes: Vec<String>,
    pub(super) pre_command: Option<String>,
    /// The manager command, the executable first.
    pub(super) command: Vec<String>,
    pub(super) post_command: Option<String>,
    /// The elevation of the token every process of the operation runs with.
    pub(super) elevation: v1::Elevation,
    pub(super) scope: Option<v1::Scope>,
    pub(super) custom_install_location: Option<PathBuf>,
}

/// Returns what the operation of `request` runs.
///
/// An error means the operation runs no step and ends `Failed` ([§operations]); its text is the reason.
/// It is not a decision: the request was allowed before it got here.
///
/// [§operations]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#operations
pub(super) fn plan(request: &Request) -> anyhow::Result<Plan> {
    let opt_ins = &request.opt_ins;

    // SECURITY: A `Pre` or `Post` command is a raw command line that no policy rule describes, so it never runs
    // with administrator rights, whatever allowed the request.
    // Such a request is `NotRunnable` ([§not-runnable]) and is answered so before an operation starts; this refusal
    // keeps the broker from running anything for one that gets here all the same.
    //
    // [§not-runnable]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#not-runnable
    //
    // UNTESTED: A `NonElevated` request with `PrePostCommands` also runs no step when the token the executor obtains
    // is elevated, as when User Account Control is disabled.
    // That refusal is the executor's, which compares the token with the plan before the first step, and the tests of
    // this module replace the executor.
    // When changing the executor or the context it is given, check that it still refuses before it stops a process.
    if opt_ins.pre_post_commands.is_some() && request.elevation == Elevation::Elevated {
        bail!("pre-operation and post-operation commands never run with an elevated token");
    }

    // The manager updates from the source recorded at install, whatever source the request names.
    // The broker reads no such record before the first step, so it cannot tell that each names `Source.Name`.
    // A request without a source names none for a record to differ from.
    if request.operation == Operation::Update
        && request.source.is_some()
        && updates_from_recorded_source(request.manager)
    {
        bail!(
            "{} updates a package from the source recorded when it was installed, which the broker has not read",
            request.manager.as_str()
        );
    }

    let elevation = builder_elevation(request);
    let mut builder_request = builder_request(request, elevation);
    // SECURITY: A run as administrator that works for the user alone would write with administrator rights into
    // folders that the user's non-elevated processes can change.
    // Leaving `Scope` out must not get such a run, so the command of an elevated request without `Scope` is made
    // machine-wide where its manager takes a scope, and the request is read with the scope `Machine` ([§reading]).
    //
    // [§reading]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.policy.md#reading
    //
    // UNTESTED: An elevated request whose command the broker cannot make machine-wide runs no step, because such a
    // request is unreadable: an Uninstall through Windows PowerShell whatever its `Scope`, and a request without
    // `Scope` under a manager whose commands work for the user unless they are told otherwise.
    // Nothing here refuses it: an Uninstall through Windows PowerShell, for one, gets a plan whose command names no
    // scope.
    // The refusal is the caller's, which has to read a request before it plans the operation, and the tests of this
    // module make no such reading.
    // When changing how a request gets here, check that it was read first.
    if is_made_machine_wide(request, &builder_request) {
        builder_request.options.scope = Some(v1::Scope::Machine);
    }
    // SECURITY: An elevated install writes with administrator rights into the folder the request names, and the
    // executor verifies that folder only when the plan carries it.
    // The plan has no location for a path the broker cannot normalize, as one with a segment that ends with `.`,
    // while the command would keep that path as written.
    // A request with such a location fails the install location check ([§install-location]) and is denied before an
    // operation starts; this refusal keeps the broker from running anything for one that gets here all the same.
    //
    // [§install-location]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.policy.md#install-location
    if crate::evaluator::has_unacceptable_install_location(&builder_request) {
        bail!("the request does not name exactly one plain local install location");
    }
    let installer_arguments = opt_ins
        .installer_arguments
        .as_ref()
        .map(|arguments| match arguments.mode {
            InstallerArgumentsMode::Append => InstallerArguments::Append(&arguments.arguments),
            InstallerArgumentsMode::Replace => InstallerArguments::Replace(&arguments.arguments),
        });
    // A request without a source leaves the choice of source to its manager ([§bypass-reading]).
    //
    // [§bypass-reading]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#bypass-reading
    //
    // UNTESTED: An Install or Update without a source runs no step for an elevated run under a manager other than
    // WinGet and Chocolatey, because such a request is unreadable.
    // Nothing here refuses it: the builders refuse most of these requests, and a .NET tool one gets a plan.
    // The refusal is the caller's, which has to read a request without a source as a bypass request before it plans
    // the operation, and the tests of this module make no such reading.
    // When changing how a request gets here, check that one without a source was read that way first.
    let source = match request.source {
        Some(_) => SourceChoice::Request,
        None => SourceChoice::Manager,
    };
    let command = build_command_as(&builder_request, source, elevation, installer_arguments)?;
    // "No command the broker builds limits an uninstall to packages installed from `Source.Name`" ([§managers]).
    // The script that the PowerShell builders make for an uninstall that names its source fails unless the module
    // was installed from that source, so the command of such an uninstall is the one of a request that leaves the
    // source to its manager.
    // Neither cmdlet takes a repository, so that choice changes nothing else in the script.
    // The command above is built first all the same, so that the plan refuses the source names the builders refuse.
    //
    // [§managers]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.policy.md#managers
    let command = if source == SourceChoice::Request
        && request.operation == Operation::Uninstall
        && matches!(request.manager, Manager::PowerShell | Manager::PowerShell7)
    {
        build_command_as(&builder_request, SourceChoice::Manager, elevation, installer_arguments)?
    } else {
        command
    };

    // The executor refuses a whole plan for one name it cannot hand to `taskkill /IM` as one literal image name.
    // Such a name has a path, drive or stream separator, a quote or a control character, or starts with `-`, which
    // `taskkill` reads as one of its switches.
    // Nothing is attempted for it: it is left out of the plan, so the other steps still run, as they do after a
    // process could not be stopped, and it is returned beside the plan, as the request spells it, for the caller to
    // log.
    let (kill_processes, skipped_kill_processes): (Vec<String>, Vec<String>) = opt_ins
        .kill_before_operation
        .iter()
        .flat_map(|kill| &kill.processes)
        .cloned()
        .partition(|name| KillProcessNames::Literal.accepts(name));
    // A name without `.` stands for the executable of that name, so it is stopped as that name with `.exe`.
    let kill_processes = kill_processes
        .into_iter()
        .map(|name| crate::evaluator::normalize_kill_process_name(&name).into_owned())
        .collect();

    Ok(Plan {
        kill_processes,
        skipped_kill_processes,
        pre_command: builder_request.options.pre_operation_command.clone(),
        command,
        post_command: builder_request.options.post_operation_command.clone(),
        elevation,
        scope: builder_request.options.scope,
        custom_install_location: crate::evaluator::custom_install_location(&builder_request).map(PathBuf::from),
    })
}

/// Reads the MSI product code of the installed Devolutions Agent, `Ok(None)` when no Agent MSI is installed.
pub(super) type AgentProductCode = fn() -> anyhow::Result<Option<uuid::Uuid>>;

/// Returns what the operation of `request` runs, which never removes the Devolutions Agent.
///
/// It is [`plan`] for every other request.
pub(super) fn plan_protecting_agent(request: &Request, agent_product_code: AgentProductCode) -> anyhow::Result<Plan> {
    // SECURITY: The broker never removes the Devolutions Agent, which hosts it, whatever allowed the request.
    // A request that removes a package through WinGet runs no step either when the product code of the installed
    // Agent cannot be read, because an identifier that holds that code would then go unnoticed.
    // No identifier of another manager holds it, so the code is read for WinGet only ([§protected-package]).
    //
    // [§protected-package]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#protected-package
    let builder_request = builder_request(request, builder_elevation(request));
    if crate::evaluator::removes_package(&builder_request) {
        let agent_product_code = if request.manager == Manager::Winget {
            agent_product_code()
                .context("the broker cannot verify that the request does not uninstall the Devolutions Agent")?
        } else {
            None
        };
        if crate::evaluator::uninstalls_protected_package(&builder_request, agent_product_code) {
            bail!("the broker does not uninstall the Devolutions Agent");
        }
    }

    plan(request)
}

/// Returns the elevation that the command builders know the one of `request` as.
fn builder_elevation(request: &Request) -> v1::Elevation {
    match request.elevation {
        Elevation::NonElevated => v1::Elevation::Standard,
        Elevation::Elevated => v1::Elevation::Elevated,
    }
}

/// Whether the broker makes the command of `request` machine-wide ([§manager-winget], [§manager-powershell]).
///
/// It does so for an elevated request without `Scope`, by naming the machine scope among the options it builds.
/// WinGet takes `--scope` once, so the broker passes none of its own when a custom parameter names that option.
/// `Uninstall-Module` takes no scope.
///
/// [§manager-winget]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.policy.md#manager-winget
/// [§manager-powershell]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.policy.md#manager-powershell
fn is_made_machine_wide(request: &Request, builder_request: &v1::PackageRequest) -> bool {
    if request.elevation != Elevation::Elevated || request.scope.is_some() {
        return false;
    }

    match request.manager {
        Manager::Winget => {
            // "An element that is exactly `--` ends the options: no later element names an option"
            // ([§manager-winget]), so a request whose only `--scope` comes after one was read with the scope
            // `Machine`.
            // The reader below follows WinGet instead, which may take a `--` as the value of the option before it and
            // read on, so it gets only the custom parameters before the first `--`.
            // The two readings are the same for those: a 2.0 custom parameter is never empty, and the builder refuses
            // one that starts with `---`.
            // A `--` that the contract reads as the value of an option ends this reading too, so the broker may pass
            // its own scope although a later custom parameter names one.
            //
            // [§manager-winget]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.policy.md#manager-winget
            //
            // UNTESTED: An elevated run never works for the user alone because of a `--scope` that WinGet reads after
            // a `--` among the custom parameters.
            // Such a request was read with the scope `Machine`, so the rules that allowed it are those of a
            // machine-wide run.
            // Its command names `--scope` twice, and it matters that WinGet refuses such a command, which only a run
            // of WinGet shows.
            // When changing which custom parameters are read here, check that a `--scope` that WinGet may read and
            // the contract does not is never the only one of a command.
            let parameters = &builder_request.options.custom_parameters;
            let end_of_options = parameters
                .iter()
                .position(|parameter| parameter.0 == "--")
                .unwrap_or(parameters.len());

            crate::evaluator::custom_options(v1::ManagerName::Winget, &parameters[..end_of_options])
                .scopes
                .is_empty()
        }
        Manager::PowerShell => request.operation != Operation::Uninstall,
        Manager::PowerShell7 => true,
        _ => false,
    }
}

/// Whether `manager` updates a package from the source recorded when it was installed ([§managers]).
///
/// [§managers]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.policy.md#managers
fn updates_from_recorded_source(manager: Manager) -> bool {
    matches!(manager, Manager::Scoop | Manager::PowerShell)
}

/// Whether the command of `request` must tell its manager that the version it names is a pre-release.
///
/// A 2.0 request has no member that asks for pre-release versions: it names its version, and that version is the one
/// its command installs.
/// PowerShellGet and PSResourceGet leave pre-releases out of what they find unless told to include them, so a command
/// that names one needs the option to find it.
/// The option is set for these two managers only, because the builders of several others refuse a request that has
/// it.
fn names_pre_release(request: &Request) -> bool {
    matches!(request.manager, Manager::PowerShell | Manager::PowerShell7)
        && request.package.version.as_deref().is_some_and(is_pre_release)
}

/// Whether `version` is a version that has a pre-release ([§version-scheme]).
///
/// [§version-scheme]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.policy.md#version-scheme
fn is_pre_release(version: &str) -> bool {
    let version = version.strip_prefix(['v', 'V']).unwrap_or(version);
    // The build metadata may have a `-`, which starts no pre-release.
    let (version, build_metadata) = version.split_once('+').unwrap_or((version, ""));
    let Some((release, pre_release)) = version.split_once('-') else {
        return false;
    };

    return release
        .split('.')
        .all(|component| !component.is_empty() && is_numeric(component))
        && pre_release.split('.').all(|identifier| {
            !identifier.is_empty()
                && identifier
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                && !(is_numeric(identifier) && 1 < identifier.len() && identifier.starts_with('0'))
        })
        && build_metadata
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.');

    fn is_numeric(text: &str) -> bool {
        text.bytes().all(|byte| byte.is_ascii_digit())
    }
}

/// Rewrites `request` as the 1.x request the command builders read.
///
/// The builders read the operation, manager, source, package and options only.
/// The other members describe a 1.x client and its message, and get placeholders.
fn builder_request(request: &Request, elevation: v1::Elevation) -> v1::PackageRequest {
    let opt_ins = &request.opt_ins;
    let pre_post = opt_ins.pre_post_commands.as_ref();

    v1::PackageRequest {
        request_kind: v1::PackageRequestKind,
        request_version: v1::API_VERSION_STR.into(),
        request_id: v1::ResourceId::from("2.0"),
        created_at: Utc::now(),
        operation: match request.operation {
            Operation::Install => v1::Operation::Install,
            Operation::Update => v1::Operation::Update,
            Operation::Uninstall => v1::Operation::Uninstall,
        },
        manager: match request.manager {
            Manager::Winget => v1::ManagerName::Winget,
            Manager::PowerShell => v1::ManagerName::PowerShell,
            Manager::PowerShell7 => v1::ManagerName::PowerShell7,
            Manager::Apt => v1::ManagerName::Apt,
            Manager::Bun => v1::ManagerName::Bun,
            Manager::Cargo => v1::ManagerName::Cargo,
            Manager::Chocolatey => v1::ManagerName::Chocolatey,
            Manager::Dnf => v1::ManagerName::Dnf,
            Manager::Dotnet => v1::ManagerName::Dotnet,
            Manager::Flatpak => v1::ManagerName::Flatpak,
            Manager::Homebrew => v1::ManagerName::Homebrew,
            Manager::Npm => v1::ManagerName::Npm,
            Manager::Pacman => v1::ManagerName::Pacman,
            Manager::Pip => v1::ManagerName::Pip,
            Manager::Scoop => v1::ManagerName::Scoop,
            Manager::Snap => v1::ManagerName::Snap,
            Manager::Vcpkg => v1::ManagerName::Vcpkg,
        },
        source: v1::RequestSource {
            // The builders do not read the name of a request without a source.
            name: request
                .source
                .as_ref()
                .map(|source| source.name.clone())
                .unwrap_or_default(),
            url: None,
        },
        package: v1::RequestPackage {
            id: v1::PackageIdentifier(request.package.id.clone()),
            version: request.package.version.clone().map(v1::VersionString),
            architecture: request.package.architecture.map(|architecture| match architecture {
                Architecture::X86 => v1::Architecture::X86,
                Architecture::X64 => v1::Architecture::X64,
                Architecture::Arm64 => v1::Architecture::Arm64,
                Architecture::Neutral => v1::Architecture::Neutral,
            }),
            channel: None,
        },
        options: v1::RequestOptions {
            scope: request.scope.map(|scope| match scope {
                Scope::User => v1::Scope::User,
                Scope::Machine => v1::Scope::Machine,
            }),
            interactive: opt_ins.interactive,
            skip_hash_check: opt_ins.skip_hash_check,
            pre_release: names_pre_release(request),
            custom_install_location: opt_ins
                .custom_install_location
                .as_ref()
                .map(|location| location.path.clone()),
            custom_parameters: opt_ins
                .custom_parameters
                .iter()
                .flat_map(|parameters| &parameters.values)
                .cloned()
                .map(v1::CustomParameterString)
                .collect(),
            pre_operation_command: pre_post.and_then(|commands| commands.pre.clone()),
            post_operation_command: pre_post.and_then(|commands| commands.post.clone()),
            kill_before_operation: opt_ins
                .kill_before_operation
                .iter()
                .flat_map(|kill| &kill.processes)
                .cloned()
                .map(v1::ProcessName)
                .collect(),
            uninstall_previous: opt_ins.uninstall_previous,
            no_upgrade: opt_ins.no_upgrade,
        },
        client: v1::ClientContext {
            transport: v1::Transport::HttpNamedPipe,
            requested_elevation: elevation,
            effective_user: String::new(),
            client_executable_path: String::new(),
            client_version: String::new(),
        },
        include_command_preview: false,
        capture_output: true,
    }
}

#[cfg(test)]
pub(super) mod tests {
    use now_policy_eval::{
        CustomInstallLocation, CustomParameters, InstallerArguments as RequestInstallerArguments, KillBeforeOperation,
        OptIns, Package, PrePostCommands, Source,
    };

    use super::*;

    /// A plain WinGet install that asks for nothing beyond the package.
    pub(in crate::v2::execution) fn winget_install() -> Request {
        Request {
            operation: Operation::Install,
            manager: Manager::Winget,
            source: Some(Source {
                name: "winget".to_owned(),
            }),
            package: Package {
                id: "Contoso.Tool".to_owned(),
                version: Some("1.2.3".to_owned()),
                architecture: None,
            },
            scope: None,
            elevation: Elevation::NonElevated,
            opt_ins: OptIns::default(),
        }
    }

    fn with_installer_arguments(operation: Operation, mode: InstallerArgumentsMode) -> Request {
        let mut request = winget_install();
        request.operation = operation;
        request.opt_ins.installer_arguments = Some(RequestInstallerArguments {
            arguments: "/quiet /norestart".to_owned(),
            mode,
        });
        request.opt_ins.custom_parameters = Some(CustomParameters {
            values: vec!["--locale".to_owned(), "en-US".to_owned()],
        });
        request
    }

    /// The index of the only element of `command` equal to `element`.
    fn position(command: &[String], element: &str) -> usize {
        let mut positions = command
            .iter()
            .enumerate()
            .filter(|(_, candidate)| *candidate == element)
            .map(|(index, _)| index);
        let position = positions
            .next()
            .unwrap_or_else(|| panic!("{element} is absent from {command:?}"));
        assert_eq!(positions.next(), None, "{element} is repeated in {command:?}");
        position
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.policy.md §manager-winget
    #[test]
    fn winget_install_and_update_pass_installer_arguments_before_custom_parameters() {
        for (operation, mode, option, other_option) in [
            (
                Operation::Install,
                InstallerArgumentsMode::Append,
                "--custom",
                "--override",
            ),
            (
                Operation::Install,
                InstallerArgumentsMode::Replace,
                "--override",
                "--custom",
            ),
            (
                Operation::Update,
                InstallerArgumentsMode::Append,
                "--custom",
                "--override",
            ),
            (
                Operation::Update,
                InstallerArgumentsMode::Replace,
                "--override",
                "--custom",
            ),
        ] {
            let case = format!("{} {}", operation.as_str(), mode.as_str());
            let command = plan(&with_installer_arguments(operation, mode)).expect(&case).command;

            let option_at = position(&command, option);
            assert_eq!(command[option_at + 1], "/quiet /norestart", "{case}: {command:?}");
            let parameters_at = position(&command, "--locale");
            assert!(option_at + 1 < parameters_at, "{case}: {command:?}");
            // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.policy.md §reading
            assert_eq!(
                command[parameters_at..parameters_at + 2],
                ["--locale", "en-US"],
                "{case}: {command:?}"
            );

            assert!(
                !command.iter().any(|element| element == other_option),
                "{case}: {command:?}"
            );
        }
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.policy.md §manager-winget
    #[test]
    fn winget_uninstall_passes_no_installer_arguments() {
        for mode in [InstallerArgumentsMode::Append, InstallerArgumentsMode::Replace] {
            let command = plan(&with_installer_arguments(Operation::Uninstall, mode))
                .unwrap_or_else(|error| panic!("{}: {error:#}", mode.as_str()))
                .command;

            assert!(
                !command
                    .iter()
                    .any(|element| ["--custom", "--override", "/quiet /norestart"].contains(&element.as_str())),
                "{}: {command:?}",
                mode.as_str()
            );
        }
    }

    /// An elevated WinGet request without `Scope` that carries the custom parameters `parameters`.
    fn elevated_winget_without_scope(operation: Operation, parameters: &[&str]) -> Request {
        let mut request = winget_install();
        request.operation = operation;
        request.elevation = Elevation::Elevated;
        if !parameters.is_empty() {
            request.opt_ins.custom_parameters = Some(CustomParameters {
                values: parameters.iter().map(|&parameter| parameter.to_owned()).collect(),
            });
        }
        request
    }

    /// The number of elements of `command` that are `--scope` ignoring ASCII case, with or without a value after `=`.
    fn scope_options(command: &[String]) -> usize {
        command
            .iter()
            .filter(|element| {
                let name = element.split('=').next().unwrap_or(element);
                name.eq_ignore_ascii_case("--scope")
            })
            .count()
    }

    // oracle: contract Devolutions/now-libraries@09d6488736cf:policies/CONTRACT.policy.md §manager-winget
    #[test]
    fn winget_without_scope_passes_no_scope_option_when_the_run_is_not_elevated() {
        for operation in [Operation::Install, Operation::Update, Operation::Uninstall] {
            let mut request = winget_install();
            request.operation = operation;

            let command = command_of(&request);

            assert_eq!(scope_options(&command), 0, "{}: {command:?}", operation.as_str());
        }
    }

    // oracle: contract Devolutions/now-libraries@09d6488736cf:policies/CONTRACT.policy.md §manager-winget
    #[test]
    fn an_elevated_winget_command_without_scope_names_the_machine_scope_before_the_custom_parameters() {
        let no_custom_parameter_names_the_scope_option: [&[&str]; 9] = [
            &[],
            &["--locale", "en-US"],
            // "An element that is exactly `--` ends the options: no later element names an option."
            &["--", "--scope", "user"],
            // `--log` and `-o` are not options that the table lists with a value, so the `--` after one ends the
            // options.
            &["--log", "--", "--scope", "user"],
            &["-o", "--", "--scope=user"],
            &["--locale", "en-US", "--", "--SCOPE", "user"],
            // The option takes "the next element, which is then only that value, even when it is `--` or starts with
            // `-`".
            &["--version", "--scope"],
            &["-v", "--scope"],
            &["--architecture", "--scope", "--locale", "en-US"],
        ];

        for operation in [Operation::Install, Operation::Update, Operation::Uninstall] {
            for parameters in no_custom_parameter_names_the_scope_option {
                let case = format!("{} {parameters:?}", operation.as_str());
                let command = command_of(&elevated_winget_without_scope(operation, parameters));

                let scope_at = command
                    .iter()
                    .position(|element| element == "--scope")
                    .unwrap_or_else(|| panic!("{case}: {command:?}"));
                assert_eq!(command[scope_at + 1], "machine", "{case}: {command:?}");
                // The custom parameters are the last elements of the command.
                let own_options = &command[..command.len() - parameters.len()];
                assert!(scope_at + 1 < own_options.len(), "{case}: {command:?}");
                // "The broker passes `--scope` and `machine` as two elements", so its own options name the scope once.
                assert_eq!(scope_options(own_options), 1, "{case}: {command:?}");
            }
        }
    }

    // oracle: contract Devolutions/now-libraries@09d6488736cf:policies/CONTRACT.policy.md §manager-winget
    #[test]
    fn an_elevated_winget_command_gets_no_scope_of_the_broker_when_a_custom_parameter_names_the_scope_option() {
        let one_custom_parameter_names_the_scope_option: [&[&str]; 6] = [
            &["--scope", "machine"],
            &["--scope=machine"],
            // "A long option matches a name in the table ignoring ASCII case."
            &["--SCOPE", "machine"],
            &["--locale", "en-US", "--Scope=Machine"],
            // An option that takes no value "still has its effect".
            &["--locale", "en-US", "--scope"],
            // `--locale` is not an option that the table lists with a value, so the next element names an option.
            &["--locale", "--scope", "machine"],
        ];

        for operation in [Operation::Install, Operation::Update, Operation::Uninstall] {
            for parameters in one_custom_parameter_names_the_scope_option {
                let command = command_of(&elevated_winget_without_scope(operation, parameters));

                assert_eq!(
                    scope_options(&command),
                    1,
                    "{} {parameters:?}: {command:?}",
                    operation.as_str()
                );
            }
        }
    }

    // "The broker passes every option it builds, and the value of each that takes one, before the custom parameters".
    // oracle: contract Devolutions/now-libraries@09d6488736cf:policies/CONTRACT.policy.md §manager-winget
    #[test]
    fn a_winget_command_has_every_option_of_the_broker_before_the_custom_parameters() {
        let custom_parameters: [&[&str]; 3] = [&["--locale", "en-US"], &["--log"], &["--", "--locale"]];

        for operation in [Operation::Install, Operation::Update, Operation::Uninstall] {
            for elevation in [Elevation::NonElevated, Elevation::Elevated] {
                for parameters in custom_parameters {
                    let mut request = elevated_winget_without_scope(operation, parameters);
                    request.elevation = elevation;

                    let command = command_of(&request);

                    assert_eq!(
                        &command[command.len() - parameters.len()..],
                        parameters,
                        "{} {}: {command:?}",
                        operation.as_str(),
                        elevation.as_str()
                    );
                }
            }
        }
    }

    // oracle: contract Devolutions/now-libraries@09d6488736cf:policies/CONTRACT.policy.md §manager-winget
    #[test]
    fn a_winget_command_names_the_scope_of_the_request_once() {
        let mut machine_wide = winget_install();
        machine_wide.elevation = Elevation::Elevated;
        machine_wide.scope = Some(Scope::Machine);
        let for_the_user = Request {
            scope: Some(Scope::User),
            ..winget_install()
        };

        for (request, scope) in [(machine_wide, "machine"), (for_the_user, "user")] {
            let command = command_of(&request);

            let scope_at = position(&command, "--scope");
            assert_eq!(command[scope_at + 1], scope, "{command:?}");
            assert_eq!(scope_options(&command), 1, "{command:?}");
        }
    }

    /// The words after each `-Scope` of the script that the PowerShell command of `request` runs.
    fn powershell_scopes(request: &Request) -> Vec<String> {
        let words = script_words(request);
        words
            .iter()
            .enumerate()
            .filter(|(_, word)| *word == "-Scope")
            .map(|(index, _)| words.get(index + 1).cloned().unwrap_or_default())
            .collect()
    }

    // oracle: contract Devolutions/now-libraries@09d6488736cf:policies/CONTRACT.policy.md §manager-powershell
    #[test]
    fn an_elevated_powershell_command_without_scope_names_the_scope_of_all_users() {
        for request in [
            from_source(
                without_source(Operation::Install, Manager::PowerShell, "Pester"),
                "PSGallery",
            ),
            without_source(Operation::Uninstall, Manager::PowerShell7, "Pester"),
        ] {
            let request = Request {
                elevation: Elevation::Elevated,
                ..request
            };

            assert_eq!(
                powershell_scopes(&request),
                ["AllUsers"],
                "{} {}",
                request.manager.as_str(),
                request.operation.as_str()
            );
        }
    }

    // An elevated Update under `PowerShell` gets no plan: without `Source` it is unreadable, and with one the broker
    // has not read the recorded source.
    // So this checks only that the broker would make its command machine-wide, as it does the one of an Install.
    // oracle: contract Devolutions/now-libraries@09d6488736cf:policies/CONTRACT.policy.md §manager-powershell
    #[test]
    fn an_elevated_windows_powershell_update_without_scope_is_made_machine_wide() {
        let mut request = from_source(
            without_source(Operation::Update, Manager::PowerShell, "Pester"),
            "PSGallery",
        );
        request.elevation = Elevation::Elevated;

        let builder_request = builder_request(&request, v1::Elevation::Elevated);

        assert!(is_made_machine_wide(&request, &builder_request));
    }

    // "Under `PowerShell7`, when `Scope` is present, the broker passes `-Scope AllUsers` for `Machine` or
    // `-Scope CurrentUser` for `User` to `Uninstall-PSResource`".
    // oracle: contract Devolutions/now-libraries@09d6488736cf:policies/CONTRACT.policy.md §manager-powershell
    #[test]
    fn a_powershell7_uninstall_names_the_scope_of_the_request() {
        for (scope, elevation, expected) in [
            (Scope::Machine, Elevation::Elevated, "AllUsers"),
            (Scope::User, Elevation::NonElevated, "CurrentUser"),
        ] {
            let mut request = without_source(Operation::Uninstall, Manager::PowerShell7, "Pester");
            request.scope = Some(scope);
            request.elevation = elevation;

            assert_eq!(powershell_scopes(&request), [expected], "{scope:?}");
        }
    }

    // "Under `PowerShell7`, when `Scope` is absent and `Elevation` is `NonElevated`, the broker passes no `-Scope`",
    // and under `PowerShell` "`Uninstall-Module` takes no scope".
    // An elevated Uninstall under `PowerShell` is unreadable, so it gets no command.
    // oracle: contract Devolutions/now-libraries@09d6488736cf:policies/CONTRACT.policy.md §manager-powershell
    #[test]
    fn a_powershell_uninstall_that_is_not_elevated_names_no_scope_where_its_command_takes_or_gets_none() {
        for (manager, scope) in [
            (Manager::PowerShell7, None),
            (Manager::PowerShell, None),
            (Manager::PowerShell, Some(Scope::User)),
        ] {
            let mut request = without_source(Operation::Uninstall, manager, "Pester");
            request.scope = scope;

            assert_eq!(powershell_scopes(&request), [""; 0], "{} {scope:?}", manager.as_str());
        }
    }

    // "The scope is `Scope`, and `User` when it is absent."
    // oracle: contract Devolutions/now-libraries@09d6488736cf:policies/CONTRACT.policy.md §managers
    #[test]
    fn a_powershell_install_or_update_that_is_not_elevated_keeps_the_scope_of_the_current_user_without_scope() {
        for (manager, operation) in [
            (Manager::PowerShell, Operation::Install),
            (Manager::PowerShell, Operation::Update),
            (Manager::PowerShell7, Operation::Install),
            (Manager::PowerShell7, Operation::Update),
        ] {
            let request = without_source(operation, manager, "Pester");

            assert_eq!(
                powershell_scopes(&request),
                ["CurrentUser"],
                "{} {}",
                manager.as_str(),
                operation.as_str()
            );
        }
    }

    // oracle: contract Devolutions/now-libraries@09d6488736cf:policies/CONTRACT.policy.md §def-elevation
    #[test]
    fn the_run_has_the_elevation_the_request_asks_for() {
        for (elevation, scope, expected) in [
            (Elevation::Elevated, Some(Scope::Machine), v1::Elevation::Elevated),
            (Elevation::Elevated, None, v1::Elevation::Elevated),
            (Elevation::NonElevated, Some(Scope::User), v1::Elevation::Standard),
            (Elevation::NonElevated, None, v1::Elevation::Standard),
        ] {
            let mut request = winget_install();
            request.elevation = elevation;
            request.scope = scope;

            assert_eq!(
                plan(&request).expect("plan").elevation,
                expected,
                "{} {scope:?}",
                elevation.as_str()
            );
        }
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.policy.md §manager-npm
    #[test]
    fn no_npm_command_is_built_for_an_elevated_request_whatever_its_scope() {
        for scope in [None, Some(Scope::Machine)] {
            let mut request = winget_install();
            request.manager = Manager::Npm;
            request.source = Some(Source { name: "npm".to_owned() });
            request.package.id = "left-pad".to_owned();
            request.elevation = Elevation::Elevated;
            request.scope = scope;

            assert!(plan(&request).is_err(), "{scope:?}");
        }
    }

    // Such a request is `NotRunnable`, and "the broker runs nothing for the request".
    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §not-runnable
    #[test]
    fn pre_post_commands_never_get_a_plan_for_an_elevated_run() {
        for commands in [
            PrePostCommands {
                pre: Some("echo before".to_owned()),
                post: None,
            },
            PrePostCommands {
                pre: None,
                post: Some("echo after".to_owned()),
            },
        ] {
            let mut request = winget_install();
            request.elevation = Elevation::Elevated;
            request.opt_ins.pre_post_commands = Some(commands.clone());

            assert!(plan(&request).is_err(), "{commands:?}");
        }
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §operations
    #[test]
    fn the_plan_carries_the_pre_and_post_commands_of_a_run_that_is_not_elevated() {
        let mut request = winget_install();
        request.opt_ins.pre_post_commands = Some(PrePostCommands {
            pre: Some("echo before".to_owned()),
            post: Some("echo after".to_owned()),
        });

        let plan = plan(&request).expect("plan");

        assert_eq!(plan.pre_command.as_deref(), Some("echo before"));
        assert_eq!(plan.post_command.as_deref(), Some("echo after"));
    }

    /// An update under each manager that updates a package from the source recorded when it was installed.
    pub(in crate::v2::execution) fn updates_from_a_recorded_source() -> [Request; 2] {
        let scoop = Request {
            operation: Operation::Update,
            manager: Manager::Scoop,
            source: Some(Source {
                name: "main".to_owned(),
            }),
            package: Package {
                id: "7zip".to_owned(),
                version: None,
                architecture: None,
            },
            scope: None,
            elevation: Elevation::NonElevated,
            opt_ins: OptIns::default(),
        };
        let windows_powershell = Request {
            operation: Operation::Update,
            manager: Manager::PowerShell,
            source: Some(Source {
                name: "PSGallery".to_owned(),
            }),
            package: Package {
                id: "Pester".to_owned(),
                version: Some("5.5.0".to_owned()),
                architecture: None,
            },
            scope: None,
            elevation: Elevation::NonElevated,
            opt_ins: OptIns::default(),
        };

        [scoop, windows_powershell]
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.policy.md §managers
    #[test]
    fn an_update_from_a_recorded_source_gets_no_plan_while_the_record_is_not_read() {
        for request in updates_from_a_recorded_source() {
            assert!(plan(&request).is_err(), "{}", request.manager.as_str());
        }
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §operations
    #[test]
    fn only_an_update_waits_for_the_record_of_its_source() {
        for mut request in updates_from_a_recorded_source() {
            request.operation = Operation::Install;

            plan(&request).unwrap_or_else(|error| panic!("{}: {error:#}", request.manager.as_str()));
        }
    }

    // The broker reads the record for "an Update that has `Source`".
    // oracle: contract Devolutions/now-libraries@3014fcbb899d:policies/CONTRACT.wire.md §operations
    #[test]
    fn an_update_without_a_source_waits_for_no_record() {
        for mut request in updates_from_a_recorded_source() {
            request.source = None;

            plan(&request).unwrap_or_else(|error| panic!("{}: {error:#}", request.manager.as_str()));
        }
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.policy.md §manager-powershell
    #[test]
    fn a_powershell_7_update_names_its_repository_instead_of_reading_a_record() {
        let request = Request {
            operation: Operation::Update,
            manager: Manager::PowerShell7,
            source: Some(Source {
                name: "PSGallery".to_owned(),
            }),
            package: Package {
                id: "Pester".to_owned(),
                version: Some("5.5.0".to_owned()),
                architecture: None,
            },
            scope: None,
            elevation: Elevation::NonElevated,
            opt_ins: OptIns::default(),
        };

        let command = plan(&request).expect("plan").command;

        let script = command.last().expect("script");
        assert!(script.contains("Update-PSResource"), "{script}");
        assert!(script.contains("-Repository 'PSGallery'"), "{script}");
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §opt-ins
    #[test]
    fn the_plan_stops_processes_by_the_image_names_of_the_request() {
        let mut request = winget_install();
        request.opt_ins.kill_before_operation = Some(KillBeforeOperation {
            processes: vec!["Contoso Tool.exe".to_owned(), "helper.EXE".to_owned()],
        });

        let plan = plan(&request).expect("plan");

        assert_eq!(plan.kill_processes, ["Contoso Tool.exe", "helper.EXE"]);
        assert_eq!(plan.skipped_kill_processes, [""; 0]);
    }

    // oracle: contract Devolutions/now-libraries@09d6488736cf:policies/CONTRACT.wire.md §opt-ins
    #[test]
    fn the_plan_stops_processes_whose_image_name_does_not_end_in_exe() {
        let mut request = winget_install();
        request.opt_ins.kill_before_operation = Some(KillBeforeOperation {
            processes: vec!["Mystify.scr".to_owned(), "helper.com".to_owned(), "chrome.".to_owned()],
        });

        let plan = plan(&request).expect("plan");

        assert_eq!(plan.kill_processes, ["Mystify.scr", "helper.com", "chrome."]);
        assert_eq!(plan.skipped_kill_processes, [""; 0]);
    }

    // The broker stops, "for a name without a `.`, those of that name followed by `.exe`".
    // oracle: contract Devolutions/now-libraries@cf35155c2bae:policies/CONTRACT.wire.md §opt-ins
    #[test]
    fn the_plan_stops_a_name_without_a_dot_as_that_name_with_the_exe_extension() {
        let mut request = winget_install();
        request.opt_ins.kill_before_operation = Some(KillBeforeOperation {
            processes: vec![
                "notepad".to_owned(),
                "Contoso Tool".to_owned(),
                "notepad.exe".to_owned(),
            ],
        });

        let plan = plan(&request).expect("plan");

        assert_eq!(plan.kill_processes, ["notepad.exe", "Contoso Tool.exe", "notepad.exe"]);
        assert_eq!(plan.skipped_kill_processes, [""; 0]);
    }

    // "The broker stops no process for an image name that contains `\`, `/`, `:`, `"`, `'` or a control character",
    // "or for one that starts with `-`".
    // oracle: contract Devolutions/now-libraries@cf35155c2bae:policies/CONTRACT.wire.md §opt-ins
    // oracle: mutant handing the executor a name it refuses, which fails the plan before its first step
    #[test]
    fn a_name_the_executor_cannot_stop_is_left_out_of_the_plan() {
        let unstoppable = [
            r"C:\tool.exe",
            "bin/tool.scr",
            "tool.exe:stream",
            "\"tool.exe\"",
            "to'ol.exe",
            "tool\n.exe",
            // `taskkill` reads an argument that starts with `-` as one of its switches.
            "-T",
            "-tool.exe",
            "-tool",
        ];
        let mut request = winget_install();
        request.opt_ins.kill_before_operation = Some(KillBeforeOperation {
            processes: std::iter::once("tool.exe")
                .chain(unstoppable)
                .map(str::to_owned)
                .collect(),
        });

        let plan = plan(&request).expect("plan");

        assert_eq!(plan.kill_processes, ["tool.exe"]);
        assert_eq!(plan.skipped_kill_processes, unstoppable);
    }

    /// An operation on the version `version` of a module of the PowerShell Gallery.
    fn gallery_module(operation: Operation, manager: Manager, version: &str) -> Request {
        Request {
            operation,
            manager,
            source: Some(Source {
                name: "PSGallery".to_owned(),
            }),
            package: Package {
                id: "Pester".to_owned(),
                version: Some(version.to_owned()),
                architecture: None,
            },
            scope: None,
            elevation: Elevation::NonElevated,
            opt_ins: OptIns::default(),
        }
    }

    /// The words of the script that the PowerShell command of `request` runs, without the `;` that ends a statement.
    fn script_words(request: &Request) -> Vec<String> {
        let command = plan(request)
            .unwrap_or_else(|error| panic!("{} {:?}: {error:#}", request.manager.as_str(), request.package.version))
            .command;
        let script = command.last().expect("script");
        script
            .split_whitespace()
            .map(|word| word.trim_end_matches(';').to_owned())
            .collect()
    }

    // oracle: reference PowerShellGet, "Prerelease module versions" on Microsoft Learn: "To install a prerelease, always specify -AllowPrerelease. Specifying a prerelease version string is not sufficient."
    #[test]
    fn a_windows_powershell_install_pinned_to_a_pre_release_allows_pre_releases() {
        let words = script_words(&gallery_module(Operation::Install, Manager::PowerShell, "2.0.0-beta1"));

        assert_eq!(
            position(&words, "-RequiredVersion") + 1,
            position(&words, "'2.0.0-beta1'")
        );
        position(&words, "-AllowPrerelease");
    }

    // oracle: reference PSResourceGet on Microsoft Learn, `-Prerelease` of Install-PSResource: "When specified, includes prerelease versions in search results returned."; of Update-PSResource: "When specified, allows updating to a prerelease version."
    #[test]
    fn a_powershell_7_install_or_update_pinned_to_a_pre_release_includes_pre_releases() {
        for operation in [Operation::Install, Operation::Update] {
            let words = script_words(&gallery_module(operation, Manager::PowerShell7, "2.0.0-beta1"));

            assert_eq!(
                position(&words, "-Version") + 1,
                position(&words, "'2.0.0-beta1'"),
                "{}",
                operation.as_str()
            );
            position(&words, "-Prerelease");
        }
    }

    // oracle: mutant telling PowerShellGet or PSResourceGet to include pre-releases for a version that has none
    #[test]
    fn a_powershell_command_pinned_to_a_version_that_is_no_pre_release_asks_for_none() {
        for (manager, option) in [
            (Manager::PowerShell, "-AllowPrerelease"),
            (Manager::PowerShell7, "-Prerelease"),
        ] {
            // The build metadata of the second version has a `-`, and the version has no pre-release.
            // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.policy.md §version-scheme
            for version in ["2.0.0", "2.0.0+build-1"] {
                let words = script_words(&gallery_module(Operation::Install, manager, version));

                assert!(
                    !words.iter().any(|word| word == option),
                    "{} {version}: {words:?}",
                    manager.as_str()
                );
            }
        }
    }

    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.policy.md §version-scheme
    #[test]
    fn a_version_is_a_pre_release_when_it_is_a_version_that_has_a_pre_release() {
        for (version, expected) in [
            ("2.0.0-beta1", true),
            ("v1.0-rc.1", true),
            ("V3-alpha", true),
            ("1.2.3.4-x-y.0", true),
            ("1.0.0-beta+exp.sha-1", true),
            ("2.0.0", false),
            ("v2.0", false),
            // The `-` is in the build metadata.
            ("2.0.0+build-1", false),
            // No version: a pre-release identifier is empty, has a leading zero, or has another character.
            ("2.0.0-", false),
            ("2.0.0-a..b", false),
            ("2.0.0-01", false),
            ("2.0.0-beta_1", false),
            // No version: a release component is empty or is not made of digits.
            ("-beta", false),
            ("2..0-beta", false),
            ("2.x-beta", false),
            ("vv2-beta", false),
            // No version: the build metadata has another character.
            ("2.0.0-beta+a_b", false),
            // No version: a range of PowerShell 7.
            ("[1.0.0-beta, 2.0.0)", false),
        ] {
            assert_eq!(is_pre_release(version), expected, "{version}");
        }
    }

    // No case in which "the broker builds no Npm command" is a version that has a pre-release, and no other case of
    // an unreadable request is one.
    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.policy.md §manager-npm
    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.policy.md §reading
    #[test]
    fn a_version_with_a_pre_release_gets_a_plan_under_a_manager_that_is_told_nothing_about_it() {
        let mut request = winget_install();
        request.manager = Manager::Npm;
        request.source = Some(Source { name: "npm".to_owned() });
        request.package.id = "left-pad".to_owned();
        request.package.version = Some("2.0.0-beta.1".to_owned());

        plan(&request).expect("plan");
    }

    const OPERATIONS: [Operation; 3] = [Operation::Install, Operation::Update, Operation::Uninstall];

    /// A request for `id` through `manager` that names no source and asks for nothing beyond the package.
    fn without_source(operation: Operation, manager: Manager, id: &str) -> Request {
        Request {
            operation,
            manager,
            source: None,
            package: Package {
                id: id.to_owned(),
                version: None,
                architecture: None,
            },
            scope: None,
            elevation: Elevation::NonElevated,
            opt_ins: OptIns::default(),
        }
    }

    /// `request` with the source name `name`.
    fn from_source(mut request: Request, name: &str) -> Request {
        request.source = Some(Source { name: name.to_owned() });
        request
    }

    /// The command of the operation of `request`.
    fn command_of(request: &Request) -> Vec<String> {
        plan(request)
            .unwrap_or_else(|error| {
                panic!(
                    "{} {} from {:?}: {error:#}",
                    request.manager.as_str(),
                    request.operation.as_str(),
                    request.source
                )
            })
            .command
    }

    // Without a source, the request is read with the only source name of its manager, "and the broker runs the
    // command for it".
    // oracle: contract Devolutions/now-libraries@3014fcbb899d:policies/CONTRACT.wire.md §bypass-reading
    #[test]
    fn a_request_without_a_source_gets_the_command_of_the_only_source_name_of_its_manager() {
        for (manager, only_source_name, id, operations) in [
            // oracle: contract Devolutions/now-libraries@3014fcbb899d:policies/CONTRACT.policy.md §manager-npm
            (Manager::Npm, "npm", "left-pad", &OPERATIONS[..]),
            // oracle: contract Devolutions/now-libraries@3014fcbb899d:policies/CONTRACT.policy.md §manager-bun
            (Manager::Bun, "Bun", "left-pad", &OPERATIONS[..]),
            // oracle: contract Devolutions/now-libraries@3014fcbb899d:policies/CONTRACT.policy.md §manager-cargo
            (Manager::Cargo, "crates.io", "ripgrep", &OPERATIONS[..]),
            // oracle: contract Devolutions/now-libraries@3014fcbb899d:policies/CONTRACT.policy.md §manager-pip
            (Manager::Pip, "pip", "requests", &OPERATIONS[..]),
            // `nuget.org` is the only source name of an Install or Update.
            // oracle: contract Devolutions/now-libraries@3014fcbb899d:policies/CONTRACT.policy.md §manager-dotnet
            (
                Manager::Dotnet,
                "nuget.org",
                "dotnetsay",
                &[Operation::Install, Operation::Update][..],
            ),
        ] {
            for operation in operations {
                let request = without_source(*operation, manager, id);

                assert_eq!(
                    command_of(&request),
                    command_of(&from_source(request.clone(), only_source_name)),
                    "{} {}",
                    manager.as_str(),
                    operation.as_str()
                );
            }
        }
    }

    // Without a source, "the broker passes no source to the manager", and the request is read in the same way.
    // oracle: contract Devolutions/now-libraries@3014fcbb899d:policies/CONTRACT.wire.md §bypass-reading
    #[test]
    fn a_command_without_a_source_is_the_one_of_a_source_without_its_source_option() {
        for (manager, name, id, operations) in [
            // WinGet takes `Source.Name` as `--source`.
            // oracle: contract Devolutions/now-libraries@3014fcbb899d:policies/CONTRACT.policy.md §managers
            (Manager::Winget, "winget", "Contoso.Tool", &OPERATIONS[..]),
            // oracle: reference Chocolatey, "Install Command (choco install)" and "Upgrade Command (choco upgrade)" on docs.chocolatey.org, the option "-s, --source=VALUE": "Defaults to default feeds."
            (
                Manager::Chocolatey,
                "community",
                "git",
                &[Operation::Install, Operation::Update][..],
            ),
        ] {
            for operation in operations {
                let case = format!("{} {}", manager.as_str(), operation.as_str());
                let request = without_source(*operation, manager, id);
                let mut expected = command_of(&from_source(request.clone(), name));
                let option_at = position(&expected, "--source");
                assert_eq!(expected[option_at + 1], name, "{case}: {expected:?}");
                expected.drain(option_at..option_at + 2);

                assert_eq!(command_of(&request), expected, "{case}");
            }
        }
    }

    // oracle: contract Devolutions/now-libraries@3014fcbb899d:policies/CONTRACT.wire.md §bypass-reading
    #[test]
    fn an_uninstall_without_a_source_passes_no_source_option() {
        for (manager, id) in [
            // oracle: reference Chocolatey, "Install Command (choco install)" on docs.chocolatey.org, whose source option is "-s, --source=VALUE"
            (Manager::Chocolatey, "git"),
            // oracle: reference .NET CLI, "dotnet tool install" on Microsoft Learn, whose source options are "[--add-source <SOURCE>]" and "[--source <SOURCE>]"
            (Manager::Dotnet, "dotnetsay"),
        ] {
            let command = command_of(&without_source(Operation::Uninstall, manager, id));

            assert!(
                !command.iter().any(|element| {
                    ["-s", "--source", "--add-source"].contains(&element.as_str())
                        || element.starts_with("--source=")
                        || element.starts_with("--add-source=")
                }),
                "{}: {command:?}",
                manager.as_str()
            );
        }
    }

    /// An elevated Install and an elevated Update of `id` through `manager` that name no source.
    fn elevated_without_source(manager: Manager, id: &str) -> [Request; 2] {
        [Operation::Install, Operation::Update].map(|operation| {
            let mut request = without_source(operation, manager, id);
            request.elevation = Elevation::Elevated;
            request
        })
    }

    // Such a request is unreadable "unless its manager is `Winget` or `Chocolatey`".
    // oracle: contract Devolutions/now-libraries@3014fcbb899d:policies/CONTRACT.wire.md §bypass-reading
    #[test]
    fn an_elevated_install_or_update_without_a_source_gets_a_plan_under_winget_and_chocolatey() {
        for (manager, id) in [(Manager::Winget, "Contoso.Tool"), (Manager::Chocolatey, "git")] {
            for request in elevated_without_source(manager, id) {
                command_of(&request);
            }
        }
    }

    // oracle: mutant building, for a request without a source, the elevated command that the builder of its manager refuses for a request with one
    #[test]
    fn an_elevated_install_or_update_without_a_source_gets_no_plan_where_no_elevated_command_is_built() {
        for (manager, id) in [
            (Manager::PowerShell7, "Pester"),
            (Manager::Npm, "left-pad"),
            (Manager::Bun, "left-pad"),
            (Manager::Cargo, "ripgrep"),
            (Manager::Pip, "requests"),
            (Manager::Scoop, "7zip"),
            (Manager::Vcpkg, "zlib:x64-windows"),
        ] {
            for request in elevated_without_source(manager, id) {
                assert!(
                    plan(&request).is_err(),
                    "{} {}",
                    manager.as_str(),
                    request.operation.as_str()
                );
            }
        }
    }

    // oracle: mutant building an elevated Windows PowerShell command that names no repository, which leaves the choice among the registered repositories to PowerShellGet
    #[test]
    fn an_elevated_windows_powershell_install_or_update_without_a_source_gets_no_plan() {
        for request in elevated_without_source(Manager::PowerShell, "Pester") {
            assert!(plan(&request).is_err(), "{}", request.operation.as_str());
        }
    }

    // Without a source, "the broker passes no source to the manager", which PowerShell takes as `-Repository`.
    // oracle: contract Devolutions/now-libraries@3014fcbb899d:policies/CONTRACT.wire.md §bypass-reading
    // oracle: contract Devolutions/now-libraries@3014fcbb899d:policies/CONTRACT.policy.md §managers
    #[test]
    fn a_powershell_command_without_a_source_names_its_module_and_no_repository() {
        for (manager, operation, cmdlet) in [
            // oracle: reference PowerShellGet on Microsoft Learn, the cmdlets Install-Module, Update-Module and Uninstall-Module
            (Manager::PowerShell, Operation::Install, "Install-Module"),
            (Manager::PowerShell, Operation::Update, "Update-Module"),
            (Manager::PowerShell, Operation::Uninstall, "Uninstall-Module"),
            // oracle: reference PSResourceGet on Microsoft Learn, the cmdlets Install-PSResource, Update-PSResource and Uninstall-PSResource
            (Manager::PowerShell7, Operation::Install, "Install-PSResource"),
            (Manager::PowerShell7, Operation::Update, "Update-PSResource"),
            (Manager::PowerShell7, Operation::Uninstall, "Uninstall-PSResource"),
        ] {
            let case = format!("{} {}", manager.as_str(), operation.as_str());
            let words = script_words(&without_source(operation, manager, "Pester"));

            // The broker passes the identifier "whole as the value of `-Name`".
            // oracle: contract Devolutions/now-libraries@3014fcbb899d:policies/CONTRACT.policy.md §manager-powershell
            let cmdlet_at = position(&words, cmdlet);
            assert_eq!(
                words[cmdlet_at + 1..cmdlet_at + 3],
                ["-Name", "'Pester'"],
                "{case}: {words:?}"
            );
            assert!(!words.iter().any(|word| word == "-Repository"), "{case}: {words:?}");
        }
    }

    // "No command the broker builds limits an uninstall to packages installed from `Source.Name`".
    // oracle: contract Devolutions/now-libraries@09d6488736cf:policies/CONTRACT.policy.md §managers
    #[test]
    fn a_powershell_uninstall_from_a_source_does_not_check_the_repository_recorded_for_its_module() {
        for manager in [Manager::PowerShell, Manager::PowerShell7] {
            let request = from_source(without_source(Operation::Uninstall, manager, "Pester"), "PSGallery");

            let command = command_of(&request);

            // PowerShell reads names ignoring case.
            let script = command.last().expect("script").to_ascii_lowercase();
            // oracle: reference PowerShellGet and PSResourceGet on Microsoft Learn, the objects that Get-InstalledModule and Get-InstalledPSResource return, whose property `Repository` is the repository a module was installed from
            assert!(!script.contains(".repository"), "{}: {script}", manager.as_str());
            assert!(!script.contains("throw"), "{}: {script}", manager.as_str());
        }
    }

    // oracle: mutant building the command of an uninstall for a source name that the PowerShell builders refuse
    #[test]
    fn a_powershell_uninstall_from_a_source_name_that_its_builder_refuses_gets_no_plan() {
        for manager in [Manager::PowerShell, Manager::PowerShell7] {
            let request = from_source(without_source(Operation::Uninstall, manager, "Pester"), "PS;Gallery");

            assert!(plan(&request).is_err(), "{}", manager.as_str());
        }
    }

    /// An elevated WinGet install into the folder `path`.
    fn elevated_winget_install_into(path: &str) -> Request {
        let mut request = winget_install();
        request.elevation = Elevation::Elevated;
        request.opt_ins.custom_install_location = Some(CustomInstallLocation { path: path.to_owned() });
        request
    }

    // A plain local path starts with "an ASCII letter followed by `:` and a separator", and a segment of it "is not
    // `.` or `..`, does not start with a space (U+0020), does not end with `.` or a space".
    // oracle: contract Devolutions/now-libraries@09d6488736cf:policies/CONTRACT.policy.md §install-location
    #[test]
    fn an_install_location_that_is_not_a_plain_local_path_gets_no_plan() {
        let planned: Vec<&str> = [
            r"C:\Users\Public\Tools.",
            r"C:\Users\Public\Tools ",
            r"C:\Users\Public\ Tools",
            r"C:\Users\Public\..\Tools",
            r"\\server\share\Tools",
            r"Public\Tools",
        ]
        .into_iter()
        .filter(|path| plan(&elevated_winget_install_into(path)).is_ok())
        .collect();

        assert_eq!(planned, [] as [&str; 0]);
    }

    // A plain local path passes the install location check.
    // oracle: contract Devolutions/now-libraries@09d6488736cf:policies/CONTRACT.policy.md §install-location
    // oracle: mutant leaving the install location of a request out of its plan, so that the executor verifies no folder
    #[test]
    fn a_plan_carries_an_install_location_that_is_a_plain_local_path() {
        let plan = plan(&elevated_winget_install_into(r"C:\Users\Public\Tools")).expect("plan");

        assert_eq!(
            plan.custom_install_location,
            Some(PathBuf::from(r"C:\Users\Public\Tools"))
        );
    }

    // Under Scoop, "the broker passes `Package.Id` alone".
    // oracle: contract Devolutions/now-libraries@3014fcbb899d:policies/CONTRACT.wire.md §bypass-reading
    #[test]
    fn a_scoop_command_without_a_source_passes_the_package_id_alone() {
        for (operation, subcommand) in [
            // oracle: reference Scoop, `libexec/scoop-install.ps1`: "# Usage: scoop install <app> [options]"
            (Operation::Install, "'install'"),
            // oracle: reference Scoop, `libexec/scoop-update.ps1`: "# Usage: scoop update <app> [options]"
            (Operation::Update, "'update'"),
            // oracle: reference Scoop, `libexec/scoop-uninstall.ps1`: "# Usage: scoop uninstall <app> [options]"
            (Operation::Uninstall, "'uninstall'"),
        ] {
            let words = script_words(&without_source(operation, Manager::Scoop, "7zip"));

            assert_eq!(
                position(&words, subcommand) + 1,
                position(&words, "'7zip'"),
                "{}: {words:?}",
                operation.as_str()
            );
        }
    }

    // Under Vcpkg, "the broker passes `Package.Id` as it is", where it passes `<port>:<triplet>` for a source.
    // oracle: contract Devolutions/now-libraries@3014fcbb899d:policies/CONTRACT.wire.md §bypass-reading
    // oracle: contract Devolutions/now-libraries@3014fcbb899d:policies/CONTRACT.policy.md §managers
    #[test]
    fn a_vcpkg_command_without_a_source_passes_the_package_id_as_it_is() {
        for operation in OPERATIONS {
            let named = command_of(&from_source(
                without_source(operation, Manager::Vcpkg, "zlib"),
                "x64-windows",
            ));
            let spec_at = position(&named, "zlib:x64-windows");

            for id in ["zlib", "zlib:x64-windows", "curl[ssl]", "curl[ssl,http2]:arm64-windows"] {
                let mut expected = named.clone();
                expected[spec_at] = id.to_owned();

                assert_eq!(
                    command_of(&without_source(operation, Manager::Vcpkg, id)),
                    expected,
                    "{} {id}",
                    operation.as_str()
                );
            }
        }
    }
}
