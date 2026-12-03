//! Built-in request restrictions that apply before, and regardless of, the policy.

use std::borrow::Cow;

use now_policy_api::{ManagerName, PackageRequest};
use uuid::Uuid;

use super::RequestFlags;
use super::identifier::selects_identifier;

/// Packages the broker never uninstalls, by package manager and identifier.
///
/// The Devolutions Agent hosts the broker, so removing it through the broker would remove the
/// policy enforcement with it.
/// To protect another package, add an entry for each package manager that distributes it, using
/// the identifier that manager uses for the package.
/// Entries are compared like Deny rule identifiers: letter case is ignored and decorated
/// identifiers (such as versioned specifiers) match.
const PROTECTED_PACKAGES: &[(ManagerName, &str)] = &[
    // https://github.com/microsoft/winget-pkgs/tree/master/manifests/d/Devolutions/Agent
    (ManagerName::Winget, "Devolutions.Agent"),
    // `package/chocolatey/devoagent/devoagent.template.nuspec`
    (ManagerName::Chocolatey, "devo-agent"),
];

/// Whether the request uninstalls a [`PROTECTED_PACKAGES`] entry, directly or as the previous
/// version replaced by an install or update.
pub(super) fn uninstalls_protected_package(request: &PackageRequest, flags: &RequestFlags) -> bool {
    flags.removes_package(request) && selects_protected_package(request.manager, &request.package.id.0)
}

/// Whether `package_id` selects a [`PROTECTED_PACKAGES`] entry of `manager`.
pub(super) fn selects_protected_package(manager: ManagerName, package_id: &str) -> bool {
    PROTECTED_PACKAGES
        .iter()
        .any(|(protected, identifier)| *protected == manager && selects_identifier(manager, package_id, identifier))
}

/// Whether a WinGet request that removes a package references the MSI `product_code`, in its
/// package identifier or custom parameters.
///
/// WinGet selects installed programs by `ARP\<scope>\<architecture>\{ProductCode}` identifiers,
/// and the product code of an MSI changes with each version, so the caller resolves it from the
/// installed product.
pub(super) fn uninstalls_product_code(request: &PackageRequest, flags: &RequestFlags, product_code: Uuid) -> bool {
    flags.removes_package(request)
        && (references_product_code(request.manager, &request.package.id.0, product_code)
            || request
                .options
                .custom_parameters
                .iter()
                .any(|parameter| references_product_code(request.manager, &parameter.0, product_code)))
}

/// Whether `value`, a WinGet package identifier or custom parameter, references the MSI `product_code`.
pub(super) fn references_product_code(manager: ManagerName, value: &str, product_code: Uuid) -> bool {
    manager == ManagerName::Winget
        && value
            .to_ascii_lowercase()
            .contains(&product_code.hyphenated().to_string())
}

/// Kill-before-operation entry as passed to `taskkill /IM`: `.exe` is appended to a name without
/// an extension, as clients may send bare process names (`chrome`).
///
/// Other names are returned unchanged; where only executables are stopped,
/// [`is_acceptable_kill_process_name`] rejects any other extension.
pub(crate) fn normalize_kill_process_name(name: &str) -> Cow<'_, str> {
    if name.is_empty() || name.contains('.') {
        Cow::Borrowed(name)
    } else {
        Cow::Owned(format!("{name}.exe"))
    }
}

/// Whether `name` is a plain executable image name that `taskkill /IM` matches literally.
///
/// `/IM` accepts `*` wildcards, so names must not contain wildcard characters, path separators,
/// drive or stream separators, quotes, or control characters, and must end in `.exe`.
/// Apply [`normalize_kill_process_name`] first.
pub(crate) fn is_acceptable_kill_process_name(name: &str) -> bool {
    const EXTENSION: &str = ".exe";

    let has_executable_extension = name.len() > EXTENSION.len()
        && name
            .get(name.len() - EXTENSION.len()..)
            .is_some_and(|extension| extension.eq_ignore_ascii_case(EXTENSION));

    has_executable_extension && has_only_literal_characters(name)
}

/// Whether `name` is an image name that `taskkill /IM` matches literally, whatever its extension.
///
/// It is [`is_acceptable_kill_process_name`] without the `.exe` requirement, and it refuses a name that starts with
/// `-`, which `taskkill` reads as one of its switches.
pub(crate) fn is_literal_kill_process_name(name: &str) -> bool {
    has_only_literal_characters(name) && !name.starts_with('-')
}

/// Whether `name` is not empty and has no wildcard, path, drive or stream separator, quote or control character.
fn has_only_literal_characters(name: &str) -> bool {
    !name.is_empty()
        && !name
            .chars()
            .any(|character| character.is_control() || matches!(character, '*' | '?' | '\\' | '/' | ':' | '"' | '\''))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_executable_names_are_acceptable_kill_targets() {
        // oracle: mutant Rejecting plain executable names in the kill-target validator.
        for name in ["Code.exe", "notepad.EXE", "My App.exe", "app-1.2.exe"] {
            assert!(is_acceptable_kill_process_name(name), "{name}");
        }
    }

    #[test]
    fn wildcard_path_and_malformed_kill_targets_are_rejected() {
        // oracle: mutant Allowing wildcard executable names in kill targets.
        for name in [
            "",
            ".exe",
            "*",
            "*.exe",
            "a?.exe",
            "notepad.exe ",
            r"C:\Windows\notepad.exe",
            "dir/notepad.exe",
            "C:notepad.exe",
            "\"notepad.exe\"",
            "note'pad.exe",
            "note\npad.exe",
            "note\u{0}pad.exe",
            "notepad.ex",
            "chrome.bat",
            "chrome.",
        ] {
            assert!(
                !is_acceptable_kill_process_name(&normalize_kill_process_name(name)),
                "{name:?}"
            );
        }
    }

    #[test]
    fn literal_kill_targets_need_no_executable_extension() {
        // oracle: mutant Requiring the `.exe` extension of a literal kill target.
        for name in ["Mystify.scr", "helper.com", "notepad", "Code.exe", "chrome."] {
            assert!(is_literal_kill_process_name(name), "{name}");
        }
    }

    #[test]
    fn wildcard_path_and_malformed_names_are_no_literal_kill_targets() {
        // oracle: mutant Allowing wildcard, path or quoted names as literal kill targets.
        for name in [
            "",
            "*",
            "*.scr",
            "a?.scr",
            r"C:\Windows\Mystify.scr",
            "dir/Mystify.scr",
            "C:Mystify.scr",
            "\"Mystify.scr\"",
            "Mysti'fy.scr",
            "Mystify\n.scr",
            "Mystify\u{0}.scr",
        ] {
            assert!(!is_literal_kill_process_name(name), "{name:?}");
        }
    }

    #[test]
    fn a_name_that_starts_with_a_hyphen_is_no_literal_kill_target() {
        // The broker stops no process for a name "that starts with `-`".
        // oracle: contract Devolutions/now-libraries@cf35155c2bae:policies/CONTRACT.wire.md §opt-ins
        for name in ["-T", "-t", "-IM", "-tool.exe", "-"] {
            assert!(!is_literal_kill_process_name(name), "{name}");
        }
    }

    #[test]
    fn a_hyphen_after_the_first_character_keeps_a_literal_kill_target() {
        // "It stops the processes of every other image name".
        // oracle: contract Devolutions/now-libraries@cf35155c2bae:policies/CONTRACT.wire.md §opt-ins
        assert!(is_literal_kill_process_name("my-tool.exe"));
    }

    #[test]
    fn a_name_that_starts_with_a_hyphen_stays_acceptable_where_only_executables_are_stopped() {
        // oracle: mutant Changing which names that end in `.exe` are acceptable where only executables are stopped.
        assert!(is_acceptable_kill_process_name("-tool.exe"));
    }

    #[test]
    fn names_without_an_extension_get_exe_appended() {
        // oracle: mutant Leaving extensionless kill targets unnormalized.
        assert_eq!(normalize_kill_process_name("chrome"), "chrome.exe");
        assert_eq!(normalize_kill_process_name("Chrome.EXE"), "Chrome.EXE");
        assert_eq!(normalize_kill_process_name("chrome.bat"), "chrome.bat");
        assert_eq!(normalize_kill_process_name(""), "");
        assert!(is_acceptable_kill_process_name(&normalize_kill_process_name("chrome")));
        assert!(is_acceptable_kill_process_name(&normalize_kill_process_name(
            "Chrome.EXE"
        )));
        assert!(!is_acceptable_kill_process_name(&normalize_kill_process_name("*")));
        assert!(!is_acceptable_kill_process_name(&normalize_kill_process_name(
            r"dir\chrome"
        )));
    }
}
