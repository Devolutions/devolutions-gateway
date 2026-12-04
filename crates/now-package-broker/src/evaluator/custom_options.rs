//! Request options set through package manager custom parameters.
//!
//! The WinGet and Scoop command builders append custom parameters verbatim, so policy-relevant
//! options passed there take effect even when the corresponding request field is unset.
//! The other command builders reject custom parameters.
//!
//! Both readers follow the option grammar of the "Winget" and "Scoop" sections of the [policy contract][contract],
//! so the broker evaluates and refuses the options the contract reads.
//!
//! [contract]: https://github.com/Devolutions/now-libraries/blob/fd4c8f548a3cea840e8f8526331b52b93730789c/policies/CONTRACT.policy.md#managers

use now_policy_api::{Architecture, CustomParameterString, ManagerName, Operation, Scope};

/// Policy-relevant options found in custom parameters.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct CustomOptions<'a> {
    pub interactive: bool,
    pub skip_hash_check: bool,
    pub no_upgrade: bool,
    pub uninstall_previous: bool,
    /// Whether opaque installer arguments are passed (WinGet `--override` or `--custom`), which may
    /// select an install location that cannot be determined.
    pub installer_arguments: bool,
    /// Whether an option changes where WinGet gets the package or its dependencies from
    /// (`--source`, `-s`, `--manifest`, `-m` or `--dependency-source`).
    pub changes_source: bool,
    /// Whether an option makes a WinGet upgrade act on every installed package that has an update
    /// (`--all`, `--recurse` or `-r` on an Update).
    pub selects_all_packages: bool,
    /// Install location values; `None` when the value is missing.
    pub locations: Vec<Option<&'a str>>,
    /// Scope values; `None` when the value is missing or not recognized.
    pub scopes: Vec<Option<Scope>>,
    /// Architecture values; `None` when the value is missing or not recognized.
    pub architectures: Vec<Option<Architecture>>,
}

pub(crate) fn custom_options(
    manager: ManagerName,
    operation: Operation,
    parameters: &[CustomParameterString],
) -> CustomOptions<'_> {
    match manager {
        ManagerName::Winget => winget_options(operation, parameters),
        ManagerName::Scoop => scoop_options(parameters),
        _ => CustomOptions::default(),
    }
}

/// Whether `parameter` names an option whose name contains a code point above U+007F.
///
/// The name is the text after the leading `-` characters and before the first `=`.
/// A manager that compares option names ignoring case may read such a name as an ASCII option,
/// as Scoop under Windows PowerShell 5.1 reads `--sKip-hash-check`, spelled with U+212A KELVIN SIGN,
/// as `--skip-hash-check`.
pub(crate) fn has_non_ascii_option_name(parameter: &str) -> bool {
    parameter.starts_with('-')
        && parameter
            .trim_start_matches('-')
            .split('=')
            .next()
            .is_some_and(|name| !name.is_ascii())
}

/// Parse WinGet options for `operation`.
///
/// See the "Winget" section of the [policy contract][contract].
///
/// An element that is exactly `--` ends the options.
/// Before it, `--name` names a long option, matched ignoring ASCII case, and `-xy` names one short option
/// for each character before its first `=`, matched exactly, so `-ei` names `-e` and `-i`.
/// WinGet strips every leading `-` of a long option, so `---source` names `--source`.
/// An option that takes a value takes one only when it is a long option or the only short option of its
/// element: the text after the element's first `=`, or else the next element, which is then only that value.
///
/// WinGet has value-taking options this reader does not know, such as `--log`, and gives such an option the
/// next element whatever it is, so the element after an element that names one option without `=` is uncertain,
/// unless that option is listed for `operation` and its element is not itself uncertain.
/// An uncertain element is read both ways: its options have their effects, take no value, and leave their
/// scope, architecture or location unknown, so `--log --version --source=x` changes the source and
/// `--log --force --scope machine` leaves the scope unknown.
/// An uncertain `--` does not end the options, but WinGet may have ended them there, so every later scope and
/// architecture is unknown; a later location is still read, because WinGet uses it or no location at all.
/// `--all`, `--recurse` and `-r` are flags on an Update only: on an Install, `-r` is `--rename`, which takes
/// a value.
/// Values are kept exactly as WinGet receives them.
/// Empty elements are skipped, because the command builder does not pass them.
///
/// [contract]: https://github.com/Devolutions/now-libraries/blob/fd4c8f548a3cea840e8f8526331b52b93730789c/policies/CONTRACT.policy.md#manager-winget
fn winget_options(operation: Operation, parameters: &[CustomParameterString]) -> CustomOptions<'_> {
    let mut options = CustomOptions::default();
    let mut parameters = parameters
        .iter()
        .map(|parameter| parameter.0.as_str())
        .filter(|parameter| !parameter.is_empty());
    // Whether the previous element named one option without a value, which WinGet may complete with
    // the next element even when this reader does not know the option.
    let mut next_may_be_a_value = false;
    // Whether a `--` read as a possible value may instead have ended the options, so that WinGet reads every
    // later element as a positional argument and no later scope or architecture applies.
    let mut options_may_have_ended = false;

    while let Some(parameter) = parameters.next() {
        if parameter == "--" {
            if next_may_be_a_value {
                next_may_be_a_value = false;
                options_may_have_ended = true;
                continue;
            }
            break;
        }

        let (names, attached_value) = if parameter.starts_with("--") {
            let (name, value) = split_at_equals(parameter.trim_start_matches('-'));
            (vec![WingetOption::Long(name)], value)
        } else if let Some(short) = parameter.strip_prefix('-').filter(|short| !short.is_empty()) {
            let (names, value) = split_at_equals(short);
            (names.chars().map(WingetOption::Short).collect(), value)
        } else {
            next_may_be_a_value = false;
            continue;
        };
        // WinGet may take this element as the previous option's value; reading it as an option still sees
        // every effect it could have, but it then takes no value of its own and its value is unknown.
        let may_be_a_value = next_may_be_a_value;
        let may_take_value = names.len() == 1;
        next_may_be_a_value = may_take_value && attached_value.is_none();
        // A flag this reader knows for the operation takes no value, so the next element is not one, unless
        // this element is itself uncertain.
        let mut is_listed_flag = false;

        for option in names {
            let is = |long_name: &str, short_name: Option<char>| match option {
                WingetOption::Long(name) => name.eq_ignore_ascii_case(long_name),
                WingetOption::Short(name) => short_name == Some(name),
            };
            let mut value = || {
                if may_take_value && !may_be_a_value {
                    next_may_be_a_value = false;
                    attached_value.or_else(|| parameters.next())
                } else {
                    None
                }
            };

            if is("location", Some('l')) {
                options.locations.push(value());
            } else if is("scope", None) {
                let scope = value().filter(|_| !options_may_have_ended);
                options.scopes.push(scope.and_then(parse_scope));
            } else if is("architecture", Some('a')) {
                let architecture = value().filter(|_| !options_may_have_ended);
                options.architectures.push(architecture.and_then(parse_architecture));
            } else if is("override", None) || is("custom", None) {
                value();
                options.installer_arguments = true;
            } else if is("source", Some('s')) || is("manifest", Some('m')) || is("dependency-source", None) {
                value();
                options.changes_source = true;
            } else if is("version", Some('v')) {
                value();
            } else if is("interactive", Some('i')) {
                options.interactive = true;
                is_listed_flag = true;
            } else if is("ignore-security-hash", None) || is("force", None) {
                options.skip_hash_check = true;
                is_listed_flag = true;
            } else if is("no-upgrade", None) {
                options.no_upgrade = true;
                is_listed_flag = true;
            } else if is("uninstall-previous", None) {
                options.uninstall_previous = true;
                is_listed_flag = true;
            } else if is("silent", Some('h')) {
                is_listed_flag = true;
            } else if operation == Operation::Update && (is("all", None) || is("recurse", Some('r'))) {
                options.selects_all_packages = true;
                is_listed_flag = true;
            }
        }
        if is_listed_flag && !may_be_a_value {
            next_may_be_a_value = false;
        }
    }

    return options;

    #[derive(Clone, Copy)]
    enum WingetOption<'a> {
        Long(&'a str),
        Short(char),
    }
}

/// Parse Scoop options.
///
/// See the "Scoop" section of the [policy contract][contract].
///
/// Scoop matches option names ignoring letter case.
/// An element starting with `--` names the long option before its first `=`, and every character after
/// the `-` of a short cluster, `=` and what follows it included, is one of its option names.
/// An architecture set here is treated as unrecognized because its value may be attached to the cluster.
///
/// [contract]: https://github.com/Devolutions/now-libraries/blob/fd4c8f548a3cea840e8f8526331b52b93730789c/policies/CONTRACT.policy.md#manager-scoop
fn scoop_options(parameters: &[CustomParameterString]) -> CustomOptions<'_> {
    let mut options = CustomOptions::default();

    for parameter in parameters {
        if let Some(long) = parameter.0.strip_prefix("--") {
            let (name, _) = split_at_equals(long);
            if name.eq_ignore_ascii_case("skip-hash-check") {
                options.skip_hash_check = true;
            } else if name.eq_ignore_ascii_case("arch") {
                options.architectures.push(None);
            }
        } else if let Some(cluster) = parameter.0.strip_prefix('-') {
            if cluster.contains(['s', 'S']) {
                options.skip_hash_check = true;
            }
            if cluster.contains(['a', 'A']) {
                options.architectures.push(None);
            }
        }
    }

    options
}

/// Split an option at its first `=` into its name and its attached value.
fn split_at_equals(option: &str) -> (&str, Option<&str>) {
    match option.split_once('=') {
        Some((name, value)) => (name, Some(value)),
        None => (option, None),
    }
}

fn parse_scope(value: &str) -> Option<Scope> {
    match value {
        value if value.eq_ignore_ascii_case("user") => Some(Scope::User),
        value if value.eq_ignore_ascii_case("machine") => Some(Scope::Machine),
        _ => None,
    }
}

fn parse_architecture(value: &str) -> Option<Architecture> {
    match value {
        value if value.eq_ignore_ascii_case("x86") => Some(Architecture::X86),
        value if value.eq_ignore_ascii_case("x64") => Some(Architecture::X64),
        value if value.eq_ignore_ascii_case("arm64") => Some(Architecture::Arm64),
        value if value.eq_ignore_ascii_case("neutral") => Some(Architecture::Neutral),
        _ => None,
    }
}

/// Resolve a request value against values set through custom parameters.
///
/// Returns the single known value, or `None` when the custom parameters conflict with the request,
/// repeat the option, or use an unrecognized value.
pub(super) fn resolve<T: Copy>(requested: Option<T>, custom: &[Option<T>]) -> Option<Option<T>> {
    match (requested, custom) {
        (_, []) => None,
        (None, [value]) => Some(*value),
        _ => Some(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parameters(values: &[&str]) -> Vec<CustomParameterString> {
        values
            .iter()
            .map(|value| CustomParameterString((*value).to_owned()))
            .collect()
    }

    fn winget(values: &[&str]) -> CustomOptions<'static> {
        winget_on(Operation::Install, values)
    }

    fn winget_on(operation: Operation, values: &[&str]) -> CustomOptions<'static> {
        let parameters = parameters(values).leak();
        custom_options(ManagerName::Winget, operation, parameters)
    }

    fn scoop(values: &[&str]) -> CustomOptions<'static> {
        let parameters = parameters(values).leak();
        custom_options(ManagerName::Scoop, Operation::Install, parameters)
    }

    #[test]
    fn winget_location_values_are_extracted_in_every_accepted_form() {
        for values in [
            &["--location", r"C:\Tools"][..],
            &["--LOCATION", r"C:\Tools"],
            &[r"--location=C:\Tools"],
            &["-l", r"C:\Tools"],
            &[r"-l=C:\Tools"],
        ] {
            assert_eq!(winget(values).locations, [Some(r"C:\Tools")], "{values:?}");
        }
        assert_eq!(winget(&["--location"]).locations, [None]);

        assert_eq!(
            winget(&["--location", "C:\\Tools\n", "-l=C:\\Tools "]).locations,
            [Some("C:\\Tools\n"), Some("C:\\Tools ")]
        );
    }

    #[test]
    fn winget_policy_relevant_options_are_detected() {
        let options = winget(&[
            "--Interactive",
            "--ignore-security-hash",
            "--no-upgrade",
            "--uninstall-previous",
        ]);
        assert!(options.interactive && options.skip_hash_check && options.no_upgrade && options.uninstall_previous);

        assert!(winget(&["-i"]).interactive);
        assert!(winget(&["--FORCE"]).skip_hash_check);
        for values in [&["--override", "/DIR=C:\\Windows"][..], &["--Custom=/D=C:\\Windows"]] {
            assert!(winget(values).installer_arguments, "{values:?}");
        }

        let options = winget(&["--scope", "Machine", "-a=x86", "--architecture", "arm"]);
        assert_eq!(options.scopes, [Some(Scope::Machine)]);
        assert_eq!(options.architectures, [Some(Architecture::X86), None]);

        assert_eq!(
            winget(&["--silent", "--log", r"C:\Temp\log.txt", "-h"]),
            CustomOptions::default()
        );
    }

    // oracle: reference winget-cli `ParseArgumentsStateMachine::StepInternal`, where a value-taking option takes the next element whatever it is
    #[test]
    fn winget_terminator_after_a_possible_value_is_read_as_that_value() {
        for values in [
            &["--log", "--", "--dependency-source=other"][..],
            &["-o", "--", "--source", "msstore"],
            &["--header", "--", "-s", "msstore"],
        ] {
            assert!(winget(values).changes_source, "{values:?}");
        }
        assert!(winget(&["--log", "--", "--ignore-security-hash"]).skip_hash_check);

        // A known option has taken its value, and an option with an attached value takes no other.
        for values in [
            &["--scope", "user", "--", "--source"][..],
            &[r"--log=C:\Temp\log.txt", "--", "--source"],
            &["--log", r"C:\Temp\log.txt", "--", "--source"],
        ] {
            assert!(!winget(values).changes_source, "{values:?}");
        }
    }

    // oracle: reference winget-cli `ParseArgumentsStateMachine::StepInternal`, where a value-taking option takes the next element whatever it is
    #[test]
    fn winget_option_after_a_possible_value_takes_no_value_of_its_own() {
        // `--log` takes `--version` as its file name, and WinGet then reads the next element as an option.
        assert!(winget(&["--log", "--version", "--dependency-source=other"]).changes_source);
        assert!(winget(&["-o", "--scope", "--ignore-security-hash"]).skip_hash_check);
        assert_eq!(winget(&["--header", "-l", "--scope=machine"]).scopes, [None]);
        // An option that may be a value leaves its own value unknown.
        assert_eq!(winget(&["--log", "--scope=machine"]).scopes, [None]);
        assert_eq!(winget(&["--log", "-l", r"C:\Tools"]).locations, [None]);
        // The reader does not know that WinGet reads `--verbose-logs` as a flag, so `--architecture` may be its
        // value, and `--version` may take `--scope` as its value or not: either way the value is unknown.
        // oracle: contract Devolutions/now-libraries@fd4c8f548a3c:policies/CONTRACT.policy.md §manager-winget
        assert_eq!(
            winget(&["--verbose-logs", "--architecture", "x64"]).architectures,
            [None]
        );
        assert_eq!(
            winget(&["--verbose-logs", "--version", "--scope", "machine"]).scopes,
            [None]
        );
        assert!(winget(&["--verbose-logs", "--version", "--source", "--ignore-security-hash"]).skip_hash_check);
    }

    // oracle: contract Devolutions/now-libraries@fd4c8f548a3c:policies/CONTRACT.policy.md §manager-winget
    #[test]
    fn winget_terminator_that_may_be_a_value_leaves_later_scopes_unknown() {
        assert_eq!(winget(&["--log", "--", "--scope", "machine"]).scopes, [None]);
        assert_eq!(winget(&["-o", "--", "-a", "x64"]).architectures, [None]);
        // A location is read either way, and the options it names still have their effects.
        let options = winget(&["-o", "--", "-l", r"C:\Tools", "-i"]);
        assert_eq!(options.locations, [Some(r"C:\Tools")]);
        assert!(options.interactive);
        // A later `--` that is not uncertain ends the options.
        assert_eq!(winget(&["--log", "--", "--", "-i"]), CustomOptions::default());
    }

    // oracle: contract Devolutions/now-libraries@fd4c8f548a3c:policies/CONTRACT.policy.md §manager-winget
    #[test]
    fn winget_known_flag_leaves_the_next_element_certain_unless_it_is_uncertain_itself() {
        for flag in [
            "-i",
            "--interactive",
            "--force",
            "--ignore-security-hash",
            "--no-upgrade",
            "--uninstall-previous",
            "--silent",
            "-h",
        ] {
            assert_eq!(
                winget(&[flag, "--scope", "machine"]).scopes,
                [Some(Scope::Machine)],
                "{flag}"
            );
            assert_eq!(winget(&["--log", flag, "--scope", "machine"]).scopes, [None], "{flag}");
        }
        assert_eq!(
            winget(&["--silent", "--architecture", "x64"]).architectures,
            [Some(Architecture::X64)]
        );
    }

    // oracle: contract Devolutions/now-libraries@fd4c8f548a3c:policies/CONTRACT.policy.md §manager-winget
    #[test]
    fn winget_all_packages_flags_are_flags_on_update_only() {
        for flag in ["--all", "--recurse", "-r"] {
            assert_eq!(
                winget_on(Operation::Update, &[flag, "--scope", "machine"]).scopes,
                [Some(Scope::Machine)],
                "{flag}"
            );
            for operation in [Operation::Install, Operation::Uninstall] {
                let options = winget_on(operation, &[flag, "--scope", "machine"]);
                assert_eq!(options.scopes, [None], "{flag} {operation:?}");
                assert!(!options.selects_all_packages, "{flag} {operation:?}");
            }
        }
        // `-r` is `--rename` on an Install, so `--` may be its value.
        assert!(winget(&["-r", "--", "--source", "msstore"]).changes_source);
        assert!(!winget_on(Operation::Update, &["-r", "--", "--source", "msstore"]).changes_source);
    }

    // oracle: reference winget-cli `ParseArgumentsStateMachine::StepInternal`, which strips every leading `-` of a long option
    #[test]
    fn winget_long_options_ignore_surplus_hyphens() {
        assert!(winget(&["---dependency-source=other"]).changes_source);
        assert!(winget(&["----source", "msstore"]).changes_source);
        assert!(winget(&["---ignore-security-hash"]).skip_hash_check);
    }

    // oracle: mutant reading an empty element as an option value although the command builder never passes it
    #[test]
    fn winget_empty_elements_are_skipped_like_the_command_builder_does() {
        assert!(winget(&["--custom", "", "--", "--ignore-security-hash"]).skip_hash_check);
        assert_eq!(winget(&["--scope", "", "machine"]).scopes, [Some(Scope::Machine)]);
    }

    // oracle: contract Devolutions/now-libraries@469ce8575463:policies/CONTRACT.policy.md §manager-winget
    #[test]
    fn winget_short_clusters_name_each_character() {
        assert!(winget(&["-ei"]).interactive);
        assert!(winget(&["-es"]).changes_source);
        // `-a` in a cluster takes no value, so the architecture is unknown and the next element is an option.
        let options = winget(&["-ea", "-i"]);
        assert_eq!(options.architectures, [None]);
        assert!(options.interactive);
        // Short names match with their exact characters.
        assert_eq!(winget(&["-I", "-S"]), CustomOptions::default());
    }

    // oracle: contract Devolutions/now-libraries@469ce8575463:policies/CONTRACT.policy.md §manager-winget
    #[test]
    fn winget_value_is_not_read_as_an_option() {
        assert!(!winget(&["--override", "--interactive"]).interactive);
        assert!(!winget(&["--location", "-s"]).changes_source);
        assert!(!winget(&["-v", "--source"]).changes_source);
        // An option outside the table takes no value, so its next element is read as an option.
        assert!(winget(&["--log", "-s"]).changes_source);
    }

    // oracle: contract Devolutions/now-libraries@469ce8575463:policies/CONTRACT.policy.md §manager-winget
    #[test]
    fn winget_terminator_ends_the_options() {
        assert_eq!(winget(&["--", "--source", "-i"]), CustomOptions::default());
        // A `--` taken as an option's value does not end the options.
        assert!(winget(&["--location", "--", "-i"]).interactive);
    }

    // oracle: contract Devolutions/now-libraries@469ce8575463:policies/CONTRACT.policy.md §manager-winget
    #[test]
    fn winget_source_changing_options_are_detected() {
        for values in [
            &["--source", "msstore"][..],
            &["--SOURCE=msstore"],
            &["-s", "msstore"],
            &["-s=msstore"],
            &["--manifest", r"C:\m.yaml"],
            &["-m", r"C:\m.yaml"],
            &["--dependency-source", "other"],
        ] {
            assert!(winget(values).changes_source, "{values:?}");
        }
    }

    // oracle: contract Devolutions/now-libraries@fd4c8f548a3c:policies/CONTRACT.policy.md §manager-winget
    #[test]
    fn winget_all_packages_options_are_detected() {
        for values in [&["--all"][..], &["--Recurse"], &["-r"], &["-er"]] {
            assert!(winget_on(Operation::Update, values).selects_all_packages, "{values:?}");
        }
        assert!(!winget_on(Operation::Update, &["-R"]).selects_all_packages);
    }

    // oracle: contract Devolutions/now-libraries@469ce8575463:policies/CONTRACT.policy.md §manager-winget
    #[test]
    fn winget_scope_values_are_not_trimmed() {
        assert_eq!(winget(&["--scope", " machine"]).scopes, [None]);
    }

    #[test]
    fn scoop_policy_relevant_options_are_detected() {
        for values in [
            &["--skip-hash-check"][..],
            &["-s"],
            &["-ks"],
            &["-S"],
            &["--SKIP-HASH-CHECK"],
        ] {
            assert!(scoop(values).skip_hash_check, "{values:?}");
        }
        for values in [
            &["--arch", "32bit"][..],
            &["-a", "64bit"],
            &["-ka32bit"],
            &["-A", "64bit"],
        ] {
            assert_eq!(scoop(values).architectures, [None], "{values:?}");
        }
        assert_eq!(scoop(&["--no-cache", "-k"]), CustomOptions::default());
    }

    // oracle: contract Devolutions/now-libraries@469ce8575463:policies/CONTRACT.policy.md §manager-scoop
    #[test]
    fn scoop_short_cluster_options_include_text_after_equals() {
        assert!(scoop(&["-q=s"]).skip_hash_check);
        assert_eq!(scoop(&["-k=a"]).architectures, [None]);
        // A long option's name ends at `=`.
        assert!(scoop(&["--skip-hash-check=1"]).skip_hash_check);
        assert!(!scoop(&["--no-cache=s"]).skip_hash_check);
    }

    // oracle: contract Devolutions/now-libraries@469ce8575463:policies/CONTRACT.policy.md §reading
    #[test]
    fn non_ascii_option_names_are_detected() {
        for parameter in ["--s\u{212A}ip-hash-check", "-\u{212A}", "---\u{e9}=x"] {
            assert!(has_non_ascii_option_name(parameter), "{parameter:?}");
        }
        for parameter in ["--location=C:\\\u{e9}", "\u{212A}", "-k", "--"] {
            assert!(!has_non_ascii_option_name(parameter), "{parameter:?}");
        }
    }

    #[test]
    fn other_managers_ignore_custom_parameters() {
        let flags = parameters(&["--force", "--scope", "machine"]);
        assert_eq!(
            custom_options(ManagerName::Npm, Operation::Install, &flags),
            CustomOptions::default()
        );
    }

    #[test]
    fn custom_values_resolve_only_when_unambiguous() {
        assert_eq!(resolve::<Scope>(Some(Scope::User), &[]), None);
        assert_eq!(resolve(None, &[Some(Scope::Machine)]), Some(Some(Scope::Machine)));
        assert_eq!(resolve(Some(Scope::User), &[Some(Scope::User)]), Some(None));
        assert_eq!(resolve::<Scope>(None, &[None]), Some(None));
    }
}
