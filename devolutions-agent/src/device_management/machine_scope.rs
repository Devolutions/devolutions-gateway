//! Proves machine-scope ownership of WinGet inventory rows from registry state that only administrators can write.
//!
//! UniGetUI and WinGet run as the target user, so no value in a snapshot establishes ownership.
//! Code running as that user can forge a row's reported scope, package ID, name or version.
//! The Agent reads the machine-wide uninstall entry a row names itself and reports `MACHINE` only when that entry matches the row.
//! Every other row keeps an unknown scope.
//!
//! The rule is in `crates/agent-channel-proto/CONTRACT.package-management.md` §inventory.

use std::collections::HashMap;

use agent_channel_proto::InstalledPackage;

/// The ownership scope of a row that matches a proven machine-wide installation.
const MACHINE_SCOPE: &str = "MACHINE";

/// The registry view of a machine-wide uninstall entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum View {
    /// The 64-bit view, which WinGet names `X64` or `Arm64`.
    Wide,
    /// The 32-bit view, which WinGet names `X86`.
    Narrow,
}

/// Sets the scope of each WinGet row that a machine-wide uninstall entry proves to `MACHINE`, leaving every other row as is.
///
/// `entry` returns the display name and display version of the uninstall key named in a view, when only trusted principals can change it.
/// A row is proven when its package ID is `ARP\Machine\<architecture>\<key>`, no other WinGet row names the same key, and that key's display name and display version equal the row's name and version.
/// Keys are compared ignoring case, as the registry compares them, and the registry view is part of a key's identity.
pub(super) fn mark_machine_rows(
    packages: &mut [InstalledPackage],
    mut entry: impl FnMut(View, &str) -> Option<(String, String)>,
) {
    let keys: Vec<Option<(View, &str)>> = packages
        .iter()
        .map(|package| machine_arp_key(&package.id).filter(|_| is_winget(package)))
        .collect();
    let mut claims: HashMap<(View, String), usize> = HashMap::new();
    for (view, key) in keys.iter().flatten() {
        *claims.entry((*view, key.to_uppercase())).or_default() += 1;
    }

    let proven: Vec<usize> = packages
        .iter()
        .zip(&keys)
        .enumerate()
        .filter(|(_, (package, key))| {
            key.filter(|(view, key)| claims.get(&(*view, key.to_uppercase())) == Some(&1))
                .and_then(|(view, key)| entry(view, key))
                .is_some_and(|(name, version)| name == package.name && version == package.version)
        })
        .map(|(index, _)| index)
        .collect();

    for index in proven {
        packages[index].scope = MACHINE_SCOPE.to_owned();
    }
}

fn is_winget(package: &InstalledPackage) -> bool {
    package.manager.eq_ignore_ascii_case("winget")
}

/// Parses WinGet's package ID for a machine-wide uninstall entry, `ARP\Machine\<architecture>\<key>`.
fn machine_arp_key(id: &str) -> Option<(View, &str)> {
    let rest = id.strip_prefix(r"ARP\Machine\")?;
    let (architecture, key) = rest.split_once('\\')?;
    let view = match architecture {
        "X64" | "Arm64" => View::Wide,
        "X86" => View::Narrow,
        _ => return None,
    };
    // A separator would name a key below the uninstall entry, and a NUL would end the key name early.
    (!key.is_empty() && !key.contains(['\\', '\0'])).then_some((view, key))
}

/// Marks the WinGet rows of `packages` that a machine-wide uninstall entry proves, leaving every row unknown when the registry cannot be trusted.
#[cfg(windows)]
pub(super) fn prove_machine_rows(packages: &mut [InstalledPackage]) {
    let trust = match now_package_broker::MachineRegistryTrust::establish() {
        Ok(trust) => trust,
        Err(error) => {
            warn!(
                error = format!("{error:#}"),
                "Cannot trust machine uninstall entries; every package reports an unknown scope"
            );
            return;
        }
    };
    mark_machine_rows(packages, |view, key| machine_entry(&trust, view, key));
}

/// Returns the display name and display version of a machine-wide uninstall entry that only trusted principals can change.
// UNTESTED: The entry is read from `HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall\<key>` in the requested view, requires `REG_SZ` values, and passes the trusted-writer check on the same handle it reads.
// A different path or view, or a check on another handle, could let a row match an entry its user can write.
// Check the path and view against WinGet's `ARPHelper::GetARPKey` when changing this function.
#[cfg(windows)]
fn machine_entry(trust: &now_package_broker::MachineRegistryTrust, view: View, key: &str) -> Option<(String, String)> {
    use windows::Win32::System::Registry::{HKEY, KEY_WOW64_32KEY, KEY_WOW64_64KEY};
    use windows_registry::{LOCAL_MACHINE, Type};

    let access = match view {
        View::Wide => KEY_WOW64_64KEY.0,
        View::Narrow => KEY_WOW64_32KEY.0,
    };
    let key = LOCAL_MACHINE
        .options()
        .read()
        .access(access)
        .open(format!(r"Software\Microsoft\Windows\CurrentVersion\Uninstall\{key}"))
        .ok()?;

    let name = string(&key, "DisplayName")?;
    let version = string(&key, "DisplayVersion")?;

    // SAFETY: `key` is an open registry key handle, and `read()` includes `READ_CONTROL`.
    unsafe { trust.verify_key(HKEY(key.as_raw()), "machine uninstall entry") }.ok()?;
    return Some((name, version));

    fn string(key: &windows_registry::Key, name: &str) -> Option<String> {
        if key.get_type(name).ok()? != Type::String {
            return None;
        }
        String::from_utf16(&key.get_hstring(name).ok()?).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY_ID: &str = r"ARP\Machine\X64\{11111111-2222-3333-4444-555555555555}";
    const KEY: &str = "{11111111-2222-3333-4444-555555555555}";

    fn winget_row(id: &str, name: &str, version: &str) -> InstalledPackage {
        InstalledPackage {
            manager: "winget".to_owned(),
            source: "Local PC".to_owned(),
            source_name: String::new(),
            id: id.to_owned(),
            name: name.to_owned(),
            version: version.to_owned(),
            available_version: String::new(),
            scope: "UNKNOWN".to_owned(),
            reported_scope: String::new(),
        }
    }

    /// Marks `packages` against trusted machine entries and returns their scopes and the entries looked up.
    fn mark(
        entries: &[(View, &str, &str, &str)],
        mut packages: Vec<InstalledPackage>,
    ) -> (Vec<String>, Vec<(View, String)>) {
        let mut lookups = Vec::new();
        mark_machine_rows(&mut packages, |view, key| {
            lookups.push((view, key.to_owned()));
            entries
                .iter()
                .find(|entry| (entry.0, entry.1) == (view, key))
                .map(|entry| (entry.2.to_owned(), entry.3.to_owned()))
        });
        (packages.into_iter().map(|package| package.scope).collect(), lookups)
    }

    #[test]
    fn matching_machine_entry_proves_machine_scope() {
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §inventory
        let entries = [(View::Wide, KEY, "Example App", "1.2.3")];

        let (scopes, lookups) = mark(&entries, vec![winget_row(KEY_ID, "Example App", "1.2.3")]);

        assert_eq!(scopes, ["MACHINE"]);
        assert_eq!(lookups, [(View::Wide, KEY.to_owned())]);
    }

    #[test]
    fn architectures_select_the_registry_view_winget_reads() {
        // oracle: reference microsoft/winget-cli@05e9d6984607c27b283ba5972d361534d493e1ac:src/AppInstallerRepositoryCore/Microsoft/ARPHelper.cpp ARPHelper::GetARPKey opens X86 machine entries in the 32-bit view
        let entries = [
            (View::Narrow, "Narrow", "Narrow App", "1"),
            (View::Wide, "Wide", "Wide App", "1"),
        ];
        let rows = vec![
            winget_row(r"ARP\Machine\X86\Narrow", "Narrow App", "1"),
            winget_row(r"ARP\Machine\Arm64\Wide", "Wide App", "1"),
            winget_row(r"ARP\Machine\X64\Narrow", "Narrow App", "1"),
        ];

        assert_eq!(mark(&entries, rows).0, ["MACHINE", "MACHINE", "UNKNOWN"]);
    }

    #[test]
    fn forged_scope_label_or_machine_id_without_a_machine_entry_stays_unknown() {
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §inventory
        let forged = InstalledPackage {
            reported_scope: "Machine".to_owned(),
            ..winget_row(KEY_ID, "Example App", "1.2.3")
        };
        let label_only = InstalledPackage {
            reported_scope: "Machine".to_owned(),
            ..winget_row("Example.App", "Example App", "1.2.3")
        };

        assert_eq!(mark(&[], vec![forged, label_only]).0, ["UNKNOWN"; 2]);
    }

    #[test]
    fn entry_with_another_name_or_version_stays_unknown() {
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §inventory
        let entries = [(View::Wide, KEY, "Example App", "1.2.3")];
        let rows = vec![
            winget_row(KEY_ID, "Example App", "1.2"),
            winget_row(&KEY_ID.replace("X64", "Arm64"), "example app", "1.2.3"),
        ];

        assert_eq!(mark(&entries, rows).0, ["UNKNOWN"; 2]);
    }

    #[test]
    fn catalog_and_per_user_ids_are_never_looked_up() {
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §inventory
        let rows = vec![
            winget_row("Example.App", "Example App", "1.2.3"),
            winget_row(r"ARP\User\X64\Example", "Example App", "1.2.3"),
            winget_row(r"MSIX\Example_1.2.3_x64__abcdefghijklm", "Example App", "1.2.3"),
            winget_row(r"ARP\Machine\Arm\Example", "Example App", "1.2.3"),
            winget_row(r"ARP\Machine\X64\Example\Nested", "Example App", "1.2.3"),
            winget_row(r"ARP\Machine\X64\", "Example App", "1.2.3"),
        ];

        let (scopes, lookups) = mark(&[], rows);

        assert_eq!(scopes, ["UNKNOWN"; 6]);
        assert!(lookups.is_empty(), "{lookups:?}");
    }

    #[test]
    fn duplicated_package_id_or_other_manager_stays_unknown() {
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §inventory
        let entries = [(View::Wide, KEY, "Example App", "1.2.3")];
        let other_manager = InstalledPackage {
            manager: "chocolatey".to_owned(),
            ..winget_row(KEY_ID, "Example App", "1.2.3")
        };

        assert_eq!(
            mark(
                &entries,
                vec![
                    winget_row(KEY_ID, "Example App", "1.2.3"),
                    winget_row(KEY_ID, "Example App", "1.2.3")
                ]
            )
            .0,
            ["UNKNOWN"; 2]
        );
        assert_eq!(mark(&entries, vec![other_manager]).0, ["UNKNOWN"]);
    }

    #[test]
    fn package_ids_naming_one_key_in_different_spellings_prove_nothing() {
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §inventory
        let entries = [(View::Wide, KEY, "Example App", "1.2.3")];
        let rows = vec![
            winget_row(KEY_ID, "Example App", "1.2.3"),
            winget_row(&KEY_ID.replace("X64", "Arm64"), "Example App", "1.2.3"),
        ];
        assert_eq!(mark(&entries, rows).0, ["UNKNOWN"; 2]);

        let entries = [(View::Wide, "Example", "Example App", "1.2.3")];
        let rows = vec![
            winget_row(r"ARP\Machine\X64\Example", "Example App", "1.2.3"),
            winget_row(r"ARP\Machine\X64\EXAMPLE", "Example App", "1.2.3"),
        ];
        assert_eq!(mark(&entries, rows).0, ["UNKNOWN"; 2]);

        let (scopes, lookups) = mark(
            &entries,
            vec![winget_row("ARP\\Machine\\X64\\Example\0a", "Example App", "1.2.3")],
        );
        assert_eq!(scopes, ["UNKNOWN"]);
        assert!(lookups.is_empty());
    }
}
