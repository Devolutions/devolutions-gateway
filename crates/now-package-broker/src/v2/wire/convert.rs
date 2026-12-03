//! Conversions between the message types and the evaluator's types.
//!
//! Each closed set is mapped by a `match` without a wildcard arm, so a value added to the message types or to the
//! evaluator does not compile until it is mapped.

use chrono::{DateTime, Utc};
use now_policy_api::v2;
use now_policy_eval as eval;

/// Returns the evaluator's input for a package request ([§request-input]).
///
/// [§request-input]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.policy.md#request-input
pub fn evaluator_request(request: &v2::PackageRequest) -> eval::Request {
    eval::Request {
        operation: operation(request.operation),
        manager: manager(request.manager),
        source: Some(eval::Source {
            name: request.source.name.as_str().to_owned(),
        }),
        package: eval::Package {
            id: request.package.id.as_str().to_owned(),
            version: request
                .package
                .version
                .as_ref()
                .map(|version| version.as_str().to_owned()),
            architecture: request.package.architecture.map(architecture),
        },
        scope: request.scope.map(scope),
        elevation: elevation(request.elevation),
        opt_ins: request.opt_ins.as_ref().map(evaluator_opt_ins).unwrap_or_default(),
    }
}

fn evaluator_opt_ins(opt_ins: &v2::OptIns) -> eval::OptIns {
    eval::OptIns {
        interactive: opt_ins.interactive.is_some(),
        skip_hash_check: opt_ins.skip_hash_check.is_some(),
        custom_install_location: opt_ins
            .custom_install_location
            .as_ref()
            .map(|location| eval::CustomInstallLocation {
                path: location.path.as_str().to_owned(),
            }),
        custom_parameters: opt_ins
            .custom_parameters
            .as_ref()
            .map(|parameters| eval::CustomParameters {
                values: parameters
                    .values
                    .iter()
                    .map(|value| value.as_str().to_owned())
                    .collect(),
            }),
        installer_arguments: opt_ins
            .installer_arguments
            .as_ref()
            .map(|arguments| eval::InstallerArguments {
                arguments: arguments.arguments.as_str().to_owned(),
                mode: installer_arguments_mode(arguments.mode),
            }),
        pre_post_commands: opt_ins
            .pre_post_commands
            .as_ref()
            .map(|commands| eval::PrePostCommands {
                pre: commands.pre.as_ref().map(|command| command.as_str().to_owned()),
                post: commands.post.as_ref().map(|command| command.as_str().to_owned()),
            }),
        kill_before_operation: opt_ins
            .kill_before_operation
            .as_ref()
            .map(|kill| eval::KillBeforeOperation {
                processes: kill
                    .processes
                    .iter()
                    .map(|process| process.as_str().to_owned())
                    .collect(),
            }),
        uninstall_previous: opt_ins.uninstall_previous.is_some(),
        no_upgrade: opt_ins.no_upgrade.is_some(),
    }
}

/// Returns the body of a bypass request without its `RequestId`, as the evaluator reads it ([§bypass-reading]).
///
/// The request the evaluator reads has a source exactly when the bypass request has `Source`.
///
/// [§bypass-reading]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#bypass-reading
pub fn evaluator_bypass_request(request: &v2::BypassRequest) -> eval::Request {
    eval::Request {
        operation: operation(request.operation),
        manager: manager(request.manager),
        source: request.source.as_ref().map(|source| eval::Source {
            name: source.name.as_str().to_owned(),
        }),
        package: eval::Package {
            id: request.package.id.as_str().to_owned(),
            version: request
                .package
                .version
                .as_ref()
                .map(|version| version.as_str().to_owned()),
            architecture: None,
        },
        scope: request.scope.map(scope),
        elevation: elevation(request.elevation),
        opt_ins: eval::OptIns {
            no_upgrade: request
                .opt_ins
                .as_ref()
                .is_some_and(|opt_ins| opt_ins.no_upgrade.is_some()),
            ..eval::OptIns::default()
        },
    }
}

/// Returns the decision as a response carries it ([§decision]).
///
/// Fails when a rule id is not one a policy document can hold, which no decision of the evaluator has.
///
/// [§decision]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#decision
pub fn decision(decision: &eval::Decision) -> Result<v2::Decision, v2::ValueError> {
    let rules = decision
        .rules
        .iter()
        .map(|rule| {
            Ok(v2::Rule {
                id: v2::RuleId::parse(&rule.id)?,
                reason: rule.reason.clone(),
            })
        })
        .collect::<Result<_, v2::ValueError>>()?;

    Ok(v2::Decision {
        outcome: outcome(decision.outcome),
        check: check(decision.check),
        rules,
        opt_ins: decision.opt_ins.iter().copied().map(opt_in_name).collect(),
        audited: decision.audited,
    })
}

/// Returns the validation error as a response carries it ([§policy-errors]).
///
/// [§policy-errors]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#policy-errors
pub fn policy_error(error: &eval::ValidationError) -> v2::PolicyError {
    v2::PolicyError {
        code: policy_error_code(error.code),
        pointer: error.pointer.clone(),
    }
}

/// Returns the timestamp the broker writes for an instant, with the offset `Z` ([§values]).
///
/// Fails when the year of the instant is outside 0001 to 9999, or when the instant is a leap second, neither of which
/// a timestamp names ([§timestamps]).
///
/// [§values]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#values
/// [§timestamps]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.policy.md#timestamps
pub fn timestamp(instant: DateTime<Utc>) -> Result<v2::Timestamp, v2::ValueError> {
    v2::Timestamp::from_datetime(instant)
}

fn operation(operation: v2::Operation) -> eval::Operation {
    match operation {
        v2::Operation::Install => eval::Operation::Install,
        v2::Operation::Update => eval::Operation::Update,
        v2::Operation::Uninstall => eval::Operation::Uninstall,
    }
}

fn manager(manager: v2::Manager) -> eval::Manager {
    match manager {
        v2::Manager::Winget => eval::Manager::Winget,
        v2::Manager::PowerShell => eval::Manager::PowerShell,
        v2::Manager::PowerShell7 => eval::Manager::PowerShell7,
        v2::Manager::Apt => eval::Manager::Apt,
        v2::Manager::Bun => eval::Manager::Bun,
        v2::Manager::Cargo => eval::Manager::Cargo,
        v2::Manager::Chocolatey => eval::Manager::Chocolatey,
        v2::Manager::Dnf => eval::Manager::Dnf,
        v2::Manager::Dotnet => eval::Manager::Dotnet,
        v2::Manager::Flatpak => eval::Manager::Flatpak,
        v2::Manager::Homebrew => eval::Manager::Homebrew,
        v2::Manager::Npm => eval::Manager::Npm,
        v2::Manager::Pacman => eval::Manager::Pacman,
        v2::Manager::Pip => eval::Manager::Pip,
        v2::Manager::Scoop => eval::Manager::Scoop,
        v2::Manager::Snap => eval::Manager::Snap,
        v2::Manager::Vcpkg => eval::Manager::Vcpkg,
    }
}

fn scope(scope: v2::Scope) -> eval::Scope {
    match scope {
        v2::Scope::User => eval::Scope::User,
        v2::Scope::Machine => eval::Scope::Machine,
    }
}

fn architecture(architecture: v2::Architecture) -> eval::Architecture {
    match architecture {
        v2::Architecture::X86 => eval::Architecture::X86,
        v2::Architecture::X64 => eval::Architecture::X64,
        v2::Architecture::Arm64 => eval::Architecture::Arm64,
        v2::Architecture::Neutral => eval::Architecture::Neutral,
    }
}

fn elevation(elevation: v2::Elevation) -> eval::Elevation {
    match elevation {
        v2::Elevation::NonElevated => eval::Elevation::NonElevated,
        v2::Elevation::Elevated => eval::Elevation::Elevated,
    }
}

fn installer_arguments_mode(mode: v2::InstallerArgumentsMode) -> eval::InstallerArgumentsMode {
    match mode {
        v2::InstallerArgumentsMode::Append => eval::InstallerArgumentsMode::Append,
        v2::InstallerArgumentsMode::Replace => eval::InstallerArgumentsMode::Replace,
    }
}

fn outcome(outcome: eval::Outcome) -> v2::Outcome {
    match outcome {
        eval::Outcome::Allow => v2::Outcome::Allow,
        eval::Outcome::Deny => v2::Outcome::Deny,
    }
}

fn check(check: eval::Check) -> v2::Check {
    match check {
        eval::Check::UnreadableRequest => v2::Check::UnreadableRequest,
        eval::Check::ValidityWindow => v2::Check::ValidityWindow,
        eval::Check::InstallLocation => v2::Check::InstallLocation,
        eval::Check::MissingVersion => v2::Check::MissingVersion,
        eval::Check::UntrustedSource => v2::Check::UntrustedSource,
        eval::Check::DenyRule => v2::Check::DenyRule,
        eval::Check::UngrantedOptIn => v2::Check::UngrantedOptIn,
        eval::Check::DefaultDeny => v2::Check::DefaultDeny,
        eval::Check::AllowRules => v2::Check::AllowRules,
    }
}

fn opt_in_name(opt_in: eval::OptIn) -> v2::OptInName {
    match opt_in {
        eval::OptIn::Interactive => v2::OptInName::Interactive,
        eval::OptIn::SkipHashCheck => v2::OptInName::SkipHashCheck,
        eval::OptIn::CustomInstallLocation => v2::OptInName::CustomInstallLocation,
        eval::OptIn::CustomParameters => v2::OptInName::CustomParameters,
        eval::OptIn::InstallerArguments => v2::OptInName::InstallerArguments,
        eval::OptIn::PrePostCommands => v2::OptInName::PrePostCommands,
        eval::OptIn::KillBeforeOperation => v2::OptInName::KillBeforeOperation,
        eval::OptIn::UninstallPrevious => v2::OptInName::UninstallPrevious,
        eval::OptIn::NoUpgrade => v2::OptInName::NoUpgrade,
    }
}

fn policy_error_code(code: eval::ErrorCode) -> v2::PolicyErrorCode {
    match code {
        eval::ErrorCode::DocumentTooLarge => v2::PolicyErrorCode::DocumentTooLarge,
        eval::ErrorCode::MalformedDocument => v2::PolicyErrorCode::MalformedDocument,
        eval::ErrorCode::DuplicateKey => v2::PolicyErrorCode::DuplicateKey,
        eval::ErrorCode::UnsupportedFormatVersion => v2::PolicyErrorCode::UnsupportedFormatVersion,
        eval::ErrorCode::MissingKey => v2::PolicyErrorCode::MissingKey,
        eval::ErrorCode::UnknownKey => v2::PolicyErrorCode::UnknownKey,
        eval::ErrorCode::ConflictingKeys => v2::PolicyErrorCode::ConflictingKeys,
        eval::ErrorCode::WrongType => v2::PolicyErrorCode::WrongType,
        eval::ErrorCode::InvalidValue => v2::PolicyErrorCode::InvalidValue,
        eval::ErrorCode::DuplicateRuleId => v2::PolicyErrorCode::DuplicateRuleId,
    }
}

#[cfg(test)]
mod tests {
    use chrono::{TimeZone as _, Timelike as _};
    use serde::Serialize;
    use serde::de::DeserializeOwned;
    use serde_json::{Value, json};

    use super::*;
    use crate::v2::wire::{read_bypass_request, read_evaluation_request, read_execution_request};

    const NONE: &[&str] = &[];

    /// The operations of the policy contract's "Request properties".
    const OPERATIONS: [&str; 3] = ["Install", "Update", "Uninstall"];

    /// The manager identifiers of the policy contract's "Managers".
    const MANAGERS: [&str; 17] = [
        "Winget",
        "PowerShell",
        "PowerShell7",
        "Apt",
        "Bun",
        "Cargo",
        "Chocolatey",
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

    /// The scopes of the policy contract's "Request properties".
    const SCOPES: [&str; 2] = ["User", "Machine"];

    /// The architectures of the policy contract's "Request properties".
    const ARCHITECTURES: [&str; 4] = ["X86", "X64", "Arm64", "Neutral"];

    /// The elevations of the policy contract's "Request properties".
    const ELEVATIONS: [&str; 2] = ["NonElevated", "Elevated"];

    /// The values of `Mode` in the wire contract's "Opt-ins".
    const INSTALLER_ARGUMENTS_MODES: [&str; 2] = ["Append", "Replace"];

    /// The opt-ins of the policy contract's "Opt-ins", in the order of its table.
    const OPT_INS: [&str; 9] = [
        "Interactive",
        "SkipHashCheck",
        "CustomInstallLocation",
        "CustomParameters",
        "InstallerArguments",
        "PrePostCommands",
        "KillBeforeOperation",
        "UninstallPrevious",
        "NoUpgrade",
    ];

    /// A value of the message types' closed set `T`, from its name in the contract.
    fn named<T: DeserializeOwned>(name: &str) -> T {
        serde_json::from_value(json!(name)).expect("a value of the closed set")
    }

    /// The name a message carries for a value of a closed set.
    fn name_of<T: Serialize>(value: T) -> String {
        serde_json::to_value(value)
            .expect("a value of a closed set")
            .as_str()
            .expect("a closed-set value written as a string")
            .to_owned()
    }

    /// Returns the names that `mapped` changes.
    fn changed_names<'a>(names: &[&'a str], mapped: impl Fn(&str) -> String) -> Vec<&'a str> {
        names.iter().copied().filter(|name| mapped(name) != *name).collect()
    }

    fn names<T: Copy, N: AsRef<str>>(values: &[T], name: impl Fn(T) -> N) -> Vec<String> {
        values.iter().map(|value| name(*value).as_ref().to_owned()).collect()
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.policy.md §request-properties
    #[test]
    fn every_operation_keeps_its_name() {
        assert_eq!(
            changed_names(&OPERATIONS, |name| operation(named(name)).as_str().to_owned()),
            NONE
        );
        assert_eq!(names(eval::Operation::ALL, eval::Operation::as_str), OPERATIONS);
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.policy.md §managers
    #[test]
    fn every_manager_keeps_its_name() {
        assert_eq!(
            changed_names(&MANAGERS, |name| manager(named(name)).as_str().to_owned()),
            NONE
        );
        assert_eq!(names(eval::Manager::ALL, eval::Manager::as_str), MANAGERS);
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.policy.md §request-properties
    #[test]
    fn every_scope_keeps_its_name() {
        assert_eq!(
            changed_names(&SCOPES, |name| scope(named(name)).as_str().to_owned()),
            NONE
        );
        assert_eq!(names(eval::Scope::ALL, eval::Scope::as_str), SCOPES);
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.policy.md §request-properties
    #[test]
    fn every_architecture_keeps_its_name() {
        assert_eq!(
            changed_names(&ARCHITECTURES, |name| architecture(named(name)).as_str().to_owned()),
            NONE
        );
        assert_eq!(
            names(eval::Architecture::ALL, eval::Architecture::as_str),
            ARCHITECTURES
        );
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.policy.md §request-properties
    #[test]
    fn every_elevation_keeps_its_name() {
        assert_eq!(
            changed_names(&ELEVATIONS, |name| elevation(named(name)).as_str().to_owned()),
            NONE
        );
        assert_eq!(names(eval::Elevation::ALL, eval::Elevation::as_str), ELEVATIONS);
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §opt-ins
    #[test]
    fn every_installer_arguments_mode_keeps_its_name() {
        assert_eq!(
            changed_names(&INSTALLER_ARGUMENTS_MODES, |name| {
                installer_arguments_mode(named(name)).as_str().to_owned()
            }),
            NONE
        );
        assert_eq!(
            names(eval::InstallerArgumentsMode::ALL, eval::InstallerArgumentsMode::as_str),
            INSTALLER_ARGUMENTS_MODES
        );
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.policy.md §opt-ins
    #[test]
    fn every_opt_in_keeps_its_name() {
        assert_eq!(
            changed_names(&OPT_INS, |name| {
                name_of(opt_in_name(eval::OptIn::from_name(name).expect("an opt-in")))
            }),
            NONE
        );
        assert_eq!(names(eval::OptIn::ALL, eval::OptIn::as_str), OPT_INS);
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §decision
    #[test]
    fn every_outcome_keeps_its_name() {
        let outcomes = [eval::Outcome::Allow, eval::Outcome::Deny];

        assert_eq!(names(&outcomes, eval::Outcome::as_str), ["Allow", "Deny"]);
        assert_eq!(names(&outcomes, |value| name_of(outcome(value))), ["Allow", "Deny"]);
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.policy.md §precedence
    #[test]
    fn every_check_keeps_its_name() {
        const CHECKS: [&str; 9] = [
            "UnreadableRequest",
            "ValidityWindow",
            "InstallLocation",
            "MissingVersion",
            "UntrustedSource",
            "DenyRule",
            "UngrantedOptIn",
            "DefaultDeny",
            "AllowRules",
        ];
        let checks = [
            eval::Check::UnreadableRequest,
            eval::Check::ValidityWindow,
            eval::Check::InstallLocation,
            eval::Check::MissingVersion,
            eval::Check::UntrustedSource,
            eval::Check::DenyRule,
            eval::Check::UngrantedOptIn,
            eval::Check::DefaultDeny,
            eval::Check::AllowRules,
        ];

        assert_eq!(names(&checks, eval::Check::as_str), CHECKS);
        assert_eq!(names(&checks, |value| name_of(check(value))), CHECKS);
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.policy.md §errors
    #[test]
    fn every_validation_error_code_keeps_its_name() {
        const CODES: [&str; 10] = [
            "DocumentTooLarge",
            "MalformedDocument",
            "DuplicateKey",
            "UnsupportedFormatVersion",
            "MissingKey",
            "UnknownKey",
            "ConflictingKeys",
            "WrongType",
            "InvalidValue",
            "DuplicateRuleId",
        ];
        let codes = [
            eval::ErrorCode::DocumentTooLarge,
            eval::ErrorCode::MalformedDocument,
            eval::ErrorCode::DuplicateKey,
            eval::ErrorCode::UnsupportedFormatVersion,
            eval::ErrorCode::MissingKey,
            eval::ErrorCode::UnknownKey,
            eval::ErrorCode::ConflictingKeys,
            eval::ErrorCode::WrongType,
            eval::ErrorCode::InvalidValue,
            eval::ErrorCode::DuplicateRuleId,
        ];

        assert_eq!(names(&codes, eval::ErrorCode::as_str), CODES);
        assert_eq!(names(&codes, |value| name_of(policy_error_code(value))), CODES);
    }

    /// A body with every member of a package request, each with a value of its own.
    fn full_package_request() -> Value {
        json!({
            "Operation": "Update",
            "Manager": "Chocolatey",
            "Source": { "Name": "community" },
            "Package": { "Id": "git.install", "Version": "2.45.1", "Architecture": "Arm64" },
            "Scope": "Machine",
            "Elevation": "Elevated",
            "OptIns": {
                "Interactive": {},
                "SkipHashCheck": {},
                "CustomInstallLocation": { "Path": "D:\\Tools\\Git" },
                "CustomParameters": { "Values": ["--params", "/NoShellIntegration"] },
                "InstallerArguments": { "Arguments": "/VERYSILENT", "Mode": "Replace" },
                "PrePostCommands": { "Pre": "echo before", "Post": "echo after" },
                "KillBeforeOperation": { "Processes": ["git.exe", "bash.exe"] },
                "UninstallPrevious": {},
                "NoUpgrade": {},
            },
        })
    }

    /// The evaluator's request with the members of `full_package_request`.
    fn full_evaluator_request() -> eval::Request {
        eval::Request {
            operation: eval::Operation::Update,
            manager: eval::Manager::Chocolatey,
            source: Some(eval::Source {
                name: "community".to_owned(),
            }),
            package: eval::Package {
                id: "git.install".to_owned(),
                version: Some("2.45.1".to_owned()),
                architecture: Some(eval::Architecture::Arm64),
            },
            scope: Some(eval::Scope::Machine),
            elevation: eval::Elevation::Elevated,
            opt_ins: eval::OptIns {
                interactive: true,
                skip_hash_check: true,
                custom_install_location: Some(eval::CustomInstallLocation {
                    path: "D:\\Tools\\Git".to_owned(),
                }),
                custom_parameters: Some(eval::CustomParameters {
                    values: vec!["--params".to_owned(), "/NoShellIntegration".to_owned()],
                }),
                installer_arguments: Some(eval::InstallerArguments {
                    arguments: "/VERYSILENT".to_owned(),
                    mode: eval::InstallerArgumentsMode::Replace,
                }),
                pre_post_commands: Some(eval::PrePostCommands {
                    pre: Some("echo before".to_owned()),
                    post: Some("echo after".to_owned()),
                }),
                kill_before_operation: Some(eval::KillBeforeOperation {
                    processes: vec!["git.exe".to_owned(), "bash.exe".to_owned()],
                }),
                uninstall_previous: true,
                no_upgrade: true,
            },
        }
    }

    fn evaluation_request(body: &Value) -> v2::PackageRequest {
        read_evaluation_request(body.to_string().as_bytes()).expect("package request")
    }

    fn with(mut body: Value, pointer: &str, value: Value) -> Value {
        *body.pointer_mut(pointer).expect("a member of the body") = value;
        body
    }

    fn without(mut body: Value, parent: &str, key: &str) -> Value {
        body.pointer_mut(parent)
            .and_then(Value::as_object_mut)
            .expect("an object of the body")
            .remove(key)
            .expect("a member of the object");
        body
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.policy.md §request-input
    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §package-request
    #[test]
    fn evaluator_request_has_every_member_of_the_package_request() {
        let request = evaluation_request(&full_package_request());

        assert_eq!(evaluator_request(&request), full_evaluator_request());
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §package-request
    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §opt-ins
    #[test]
    fn evaluator_request_lacks_what_the_package_request_lacks() {
        let body = json!({
            "Operation": "Install",
            "Manager": "Winget",
            "Source": { "Name": "winget" },
            "Package": { "Id": "Git.Git" },
            "Elevation": "NonElevated",
        });
        let expected = eval::Request {
            operation: eval::Operation::Install,
            manager: eval::Manager::Winget,
            source: Some(eval::Source {
                name: "winget".to_owned(),
            }),
            package: eval::Package {
                id: "Git.Git".to_owned(),
                version: None,
                architecture: None,
            },
            scope: None,
            elevation: eval::Elevation::NonElevated,
            opt_ins: eval::OptIns {
                interactive: false,
                skip_hash_check: false,
                custom_install_location: None,
                custom_parameters: None,
                installer_arguments: None,
                pre_post_commands: None,
                kill_before_operation: None,
                uninstall_previous: false,
                no_upgrade: false,
            },
        };

        let with_empty_opt_ins = evaluation_request(&with(full_package_request(), "/OptIns", json!({})));

        assert_eq!(evaluator_request(&evaluation_request(&body)), expected);
        assert_eq!(
            evaluator_request(&with_empty_opt_ins).opt_ins,
            expected.opt_ins,
            "OptIns set to {{}} asks for no opt-in"
        );
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §opt-ins
    #[test]
    fn evaluator_request_asks_for_exactly_the_opt_ins_of_the_package_request() {
        let full = full_package_request();
        let all = full_evaluator_request().opt_ins;
        let asked = |opt_ins: &eval::OptIns| {
            [
                opt_ins.interactive,
                opt_ins.skip_hash_check,
                opt_ins.custom_install_location.is_some(),
                opt_ins.custom_parameters.is_some(),
                opt_ins.installer_arguments.is_some(),
                opt_ins.pre_post_commands.is_some(),
                opt_ins.kill_before_operation.is_some(),
                opt_ins.uninstall_previous,
                opt_ins.no_upgrade,
            ]
        };
        assert_eq!(asked(&all), [true; 9]);

        let wrong: Vec<&str> = OPT_INS
            .iter()
            .copied()
            .enumerate()
            .filter(|(index, name)| {
                let only = with(full.clone(), "/OptIns", json!({ *name: full["OptIns"][*name] }));
                let mut expected = [false; 9];
                expected[*index] = true;

                asked(&evaluator_request(&evaluation_request(&only)).opt_ins) != expected
            })
            .map(|(_, name)| name)
            .collect();

        assert_eq!(wrong, NONE);
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §opt-ins
    #[test]
    fn evaluator_request_keeps_a_lone_pre_or_post_command() {
        let pre = with(
            full_package_request(),
            "/OptIns/PrePostCommands",
            json!({ "Pre": "echo before" }),
        );
        let post = with(
            full_package_request(),
            "/OptIns/PrePostCommands",
            json!({ "Post": "echo after" }),
        );

        assert_eq!(
            evaluator_request(&evaluation_request(&pre)).opt_ins.pre_post_commands,
            Some(eval::PrePostCommands {
                pre: Some("echo before".to_owned()),
                post: None,
            })
        );
        assert_eq!(
            evaluator_request(&evaluation_request(&post)).opt_ins.pre_post_commands,
            Some(eval::PrePostCommands {
                pre: None,
                post: Some("echo after".to_owned()),
            })
        );
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §execute
    #[test]
    fn execution_request_gives_the_evaluator_request_of_its_package_request() {
        let mut body = full_package_request();
        body["RequestId"] = json!("request-1");

        let request = read_execution_request(body.to_string().as_bytes()).expect("execution request");

        assert_eq!(evaluator_request(&request.package_request()), full_evaluator_request());
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.policy.md §def-decision
    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §package-request
    #[test]
    fn evaluator_decides_the_request_of_a_package_request_at_its_limits() {
        const POLICY: &[u8] = br#"{"PolicyFormatVersion":"2.0.0","Metadata":{"Id":"policy","Publisher":"publisher","Revision":1,"PublishedAt":"2026-01-01T00:00:00Z"},"TrustedSources":[],"Rules":[]}"#;
        let policy = eval::parse_policy(POLICY).expect("valid policy");
        let time: eval::Timestamp = "2026-06-01T00:00:00Z".parse().expect("timestamp");
        let at_its_limits = json!({
            "Operation": "Install",
            "Manager": "Winget",
            "Source": { "Name": "é".repeat(64) },
            "Package": { "Id": format!("{}abcdefghi", "Az09._+@/:[],#$%{}-".repeat(13)), "Version": "é".repeat(64) },
            "Scope": "User",
            "Elevation": "NonElevated",
            "OptIns": {
                "CustomInstallLocation": { "Path": "é".repeat(1024) },
                "CustomParameters": { "Values": vec!["é".repeat(256); 64] },
                "InstallerArguments": { "Arguments": "é".repeat(1024), "Mode": "Append" },
                "PrePostCommands": { "Pre": "é".repeat(1024), "Post": "é".repeat(1024) },
                "KillBeforeOperation": { "Processes": vec!["é".repeat(64); 64] },
            },
        });
        assert_eq!(at_its_limits["Package"]["Id"].as_str().map(str::len), Some(256));

        let decided = [full_package_request(), at_its_limits]
            .iter()
            .map(|body| eval::evaluate(&policy, &evaluator_request(&evaluation_request(body)), time).is_ok())
            .collect::<Vec<_>>();

        assert_eq!(decided, [true, true]);
    }

    fn bypass_request(body: &Value) -> v2::BypassRequest {
        read_bypass_request(body.to_string().as_bytes()).expect("bypass request")
    }

    /// A body with every member of a bypass request.
    fn full_bypass_request() -> Value {
        json!({
            "RequestId": "request-1",
            "Operation": "Update",
            "Manager": "Chocolatey",
            "Source": { "Name": "community" },
            "Package": { "Id": "git.install", "Version": "2.45.1" },
            "Scope": "Machine",
            "Elevation": "Elevated",
            "OptIns": { "NoUpgrade": {} },
        })
    }

    // oracle: contract Devolutions/now-libraries@3014fcbb899d:policies/CONTRACT.wire.md §bypass-reading
    #[test]
    fn evaluator_bypass_request_of_a_request_with_source_is_that_of_the_package_request_with_the_same_members() {
        let body = full_bypass_request();

        let read = evaluator_bypass_request(&bypass_request(&body));

        assert_eq!(
            read,
            evaluator_request(&evaluation_request(&without(body, "", "RequestId")))
        );
        assert_eq!(read.source.map(|source| source.name).as_deref(), Some("community"));
    }

    // oracle: contract Devolutions/now-libraries@3014fcbb899d:policies/CONTRACT.wire.md §bypass-reading
    #[test]
    fn evaluator_bypass_request_of_a_request_without_source_has_no_source() {
        let body = without(full_bypass_request(), "", "Source");
        let expected = eval::Request {
            operation: eval::Operation::Update,
            manager: eval::Manager::Chocolatey,
            source: None,
            package: eval::Package {
                id: "git.install".to_owned(),
                version: Some("2.45.1".to_owned()),
                architecture: None,
            },
            scope: Some(eval::Scope::Machine),
            elevation: eval::Elevation::Elevated,
            opt_ins: eval::OptIns {
                no_upgrade: true,
                ..eval::OptIns::default()
            },
        };

        assert_eq!(evaluator_bypass_request(&bypass_request(&body)), expected);
    }

    // oracle: contract Devolutions/now-libraries@3014fcbb899d:policies/CONTRACT.wire.md §bypass
    #[test]
    fn evaluator_bypass_request_lacks_what_the_bypass_request_lacks() {
        let body = json!({
            "RequestId": "request-1",
            "Operation": "Uninstall",
            "Manager": "Winget",
            "Package": { "Id": "Git.Git" },
            "Elevation": "NonElevated",
        });
        let expected = eval::Request {
            operation: eval::Operation::Uninstall,
            manager: eval::Manager::Winget,
            source: None,
            package: eval::Package {
                id: "Git.Git".to_owned(),
                version: None,
                architecture: None,
            },
            scope: None,
            elevation: eval::Elevation::NonElevated,
            opt_ins: eval::OptIns::default(),
        };
        let with_empty_opt_ins = with(full_bypass_request(), "/OptIns", json!({}));

        assert_eq!(evaluator_bypass_request(&bypass_request(&body)), expected);
        assert_eq!(
            evaluator_bypass_request(&bypass_request(&with_empty_opt_ins)).opt_ins,
            eval::OptIns::default(),
            "OptIns set to {{}} asks for no opt-in"
        );
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §decision
    #[test]
    fn decision_is_written_with_the_members_of_its_table() {
        let evaluated = eval::Decision {
            outcome: eval::Outcome::Deny,
            check: eval::Check::DenyRule,
            rules: vec![
                eval::DecisionRule {
                    id: "block-games".to_owned(),
                    reason: Some("Games are not allowed.".to_owned()),
                },
                eval::DecisionRule {
                    id: "0.second_rule:b".to_owned(),
                    reason: None,
                },
            ],
            opt_ins: vec![eval::OptIn::SkipHashCheck, eval::OptIn::NoUpgrade],
            audited: false,
        };

        let written = serde_json::to_value(decision(&evaluated).expect("decision")).expect("decision");

        assert_eq!(
            written,
            json!({
                "Outcome": "Deny",
                "Check": "DenyRule",
                "Rules": [
                    { "Id": "block-games", "Reason": "Games are not allowed." },
                    { "Id": "0.second_rule:b" },
                ],
                "OptIns": ["SkipHashCheck", "NoUpgrade"],
                "Audited": false,
            })
        );
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §decision
    #[test]
    fn audited_decision_without_rules_is_written_with_empty_lists() {
        let evaluated = eval::Decision {
            outcome: eval::Outcome::Allow,
            check: eval::Check::DefaultDeny,
            rules: Vec::new(),
            opt_ins: Vec::new(),
            audited: true,
        };

        let written = serde_json::to_value(decision(&evaluated).expect("decision")).expect("decision");

        assert_eq!(
            written,
            json!({ "Outcome": "Allow", "Check": "DefaultDeny", "Rules": [], "OptIns": [], "Audited": true })
        );
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.policy.md §rules
    #[test]
    fn decision_naming_a_rule_id_no_policy_holds_is_an_error() {
        let ids: Vec<&str> = ["", "-rule", "rule id", "règle"]
            .into_iter()
            .filter(|id| {
                let evaluated = eval::Decision {
                    outcome: eval::Outcome::Deny,
                    check: eval::Check::DenyRule,
                    rules: vec![eval::DecisionRule {
                        id: (*id).to_owned(),
                        reason: None,
                    }],
                    opt_ins: Vec::new(),
                    audited: false,
                };

                decision(&evaluated).is_ok()
            })
            .collect();

        assert_eq!(ids, NONE);
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §policy-errors
    #[test]
    fn policy_error_is_written_with_its_code_and_pointer() {
        let located = eval::ValidationError {
            code: eval::ErrorCode::MissingKey,
            pointer: "/Rules/0/Select".to_owned(),
        };
        let whole_document = eval::ValidationError {
            code: eval::ErrorCode::MalformedDocument,
            pointer: String::new(),
        };

        assert_eq!(
            serde_json::to_value(policy_error(&located)).expect("policy error"),
            json!({ "Code": "MissingKey", "Pointer": "/Rules/0/Select" })
        );
        assert_eq!(
            serde_json::to_value(policy_error(&whole_document)).expect("policy error"),
            json!({ "Code": "MalformedDocument", "Pointer": "" })
        );
    }

    fn instant(year: i32, month: u32, day: u32, hour: u32, minute: u32, second: u32, nanosecond: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(year, month, day, hour, minute, second)
            .single()
            .and_then(|instant| instant.with_nanosecond(nanosecond))
            .expect("an instant")
    }

    /// Returns whether `text` is a timestamp with the offset `Z` that names `instant`.
    ///
    /// The evaluator decides whether the text is a timestamp, and `chrono` which instant it names.
    fn names_instant_with_offset_z(text: &str, instant: DateTime<Utc>) -> bool {
        text.ends_with('Z')
            && text.parse::<eval::Timestamp>().is_ok()
            && DateTime::parse_from_rfc3339(text).is_ok_and(|named| named == instant)
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §values
    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.policy.md §timestamps
    // oracle: reference now-policy-eval `Timestamp` and chrono `parse_from_rfc3339`
    #[test]
    fn timestamp_names_its_instant_with_the_offset_z() {
        let instants = [
            ("whole second", instant(2026, 12, 1, 13, 5, 9, 0)),
            ("half a second", instant(2026, 12, 1, 13, 5, 9, 500_000_000)),
            ("one nanosecond", instant(2026, 12, 1, 13, 5, 9, 1)),
            (
                "last nanosecond of a second",
                instant(2026, 12, 1, 13, 5, 9, 999_999_999),
            ),
            ("leap day", instant(2024, 2, 29, 0, 0, 0, 0)),
            ("first instant of year 0001", instant(1, 1, 1, 0, 0, 0, 0)),
            (
                "last instant of year 9999",
                instant(9999, 12, 31, 23, 59, 59, 999_999_999),
            ),
        ];

        let wrong: Vec<&str> = instants
            .iter()
            .filter(|(_, instant)| {
                !timestamp(*instant).is_ok_and(|written| names_instant_with_offset_z(written.as_str(), *instant))
            })
            .map(|(name, _)| *name)
            .collect();

        assert_eq!(wrong, NONE);
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.policy.md §timestamps
    #[test]
    fn instant_in_a_year_no_timestamp_names_is_an_error() {
        let instants = [
            ("year 0000", instant(0, 12, 31, 23, 59, 59, 0)),
            ("year 10000", instant(10000, 1, 1, 0, 0, 0, 0)),
            ("year before 0000", instant(-1, 6, 1, 0, 0, 0, 0)),
        ];

        let written: Vec<&str> = instants
            .iter()
            .filter(|(_, instant)| timestamp(*instant).is_ok())
            .map(|(name, _)| *name)
            .collect();

        assert_eq!(written, NONE);
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.policy.md §timestamps
    #[test]
    fn timestamp_of_a_leap_second_has_seconds_up_to_59() {
        // `chrono` holds a leap second as the second 59 with a nanosecond of 1_000_000_000 or more.
        let leap_second = instant(2016, 12, 31, 23, 59, 59, 1_500_000_000);

        let seconds = timestamp(leap_second).ok().and_then(|written| {
            written
                .as_str()
                .get(17..19)
                .and_then(|seconds| seconds.parse::<u32>().ok())
        });

        assert!(seconds.is_none_or(|seconds| seconds <= 59), "seconds are {seconds:?}");
    }
}
