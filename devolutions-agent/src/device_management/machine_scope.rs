//! Proves machine-scope ownership of WinGet inventory rows from registry state that only administrators can write.
//!
//! UniGetUI and WinGet run as the target user, so no value in a snapshot establishes ownership.
//! Code running as that user can forge a row's reported scope, package ID, name or version.
//! The Agent reads the machine-wide uninstall entry a row names itself and reports `MACHINE` only when that entry matches the row.
//! Every other row keeps an unknown scope.
//!
//! The rule is in [CONTRACT.package-management.md §inventory "Inventory"][contract].
//!
//! [contract]: ../../../crates/agent-channel-proto/CONTRACT.package-management.md#inventory

use std::collections::HashMap;

use agent_channel_proto::InstalledPackage;

use super::windows_installer::EntryOwner;

/// The ownership scope of a row that matches a proven machine-wide installation.
const MACHINE_SCOPE: &str = "MACHINE";

/// A machine uninstall entry that only trusted principals can change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct MachineEntry {
    pub(super) name: String,
    pub(super) version: String,
    pub(super) owner: EntryOwner,
}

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
/// `entry` returns the uninstall key named in a view, when only trusted principals can change it.
/// A row is proven when its package ID is `ARP\Machine\<architecture>\<key>`, no other WinGet row names the same key, that key's display name and display version equal the row's name and version, and the key belongs to the machine rather than to a user Windows Installer installed it for.
/// The registry view is part of a key's identity, and a package ID that differs only in case names the same key.
pub(super) fn mark_machine_rows(
    packages: &mut [InstalledPackage],
    mut entry: impl FnMut(View, &str) -> Option<MachineEntry>,
) {
    let winget = |package: &InstalledPackage| package.manager.eq_ignore_ascii_case("winget");
    let keys: Vec<Option<(View, &str)>> = packages
        .iter()
        .map(|package| machine_arp_key(&package.id).filter(|_| winget(package)))
        .collect();
    let mut claims: HashMap<(View, String), usize> = HashMap::new();
    for package in packages.iter().filter(|package| winget(package)) {
        if let Some((view, key)) = folded_machine_arp_key(&fold_key_case(&package.id)) {
            *claims.entry((view, key.to_owned())).or_default() += 1;
        }
    }

    let proven: Vec<usize> = packages
        .iter()
        .zip(&keys)
        .enumerate()
        .filter(|(_, (package, key))| {
            key.filter(|(view, key)| claims.get(&(*view, fold_key_case(key))) == Some(&1))
                .and_then(|(view, key)| entry(view, key))
                .is_some_and(|entry| {
                    entry.name == package.name && entry.version == package.version && entry.owner == EntryOwner::Machine
                })
        })
        .map(|(index, _)| index)
        .collect();

    for index in proven {
        packages[index].scope = MACHINE_SCOPE.to_owned();
    }
}

/// Marks rows like [`mark_machine_rows`], keeping the marks only when `unchanged` confirms, once every row is checked, that the state the proofs rest on did not change meanwhile.
pub(super) fn mark_machine_rows_if_unchanged(
    packages: &mut [InstalledPackage],
    entry: impl FnMut(View, &str) -> Option<MachineEntry>,
    unchanged: impl FnOnce() -> bool,
) {
    let scopes: Vec<String> = packages.iter().map(|package| package.scope.clone()).collect();
    mark_machine_rows(packages, entry);
    if !unchanged() {
        for (package, scope) in packages.iter_mut().zip(scopes) {
            package.scope = scope;
        }
    }
}

/// Returns what `read` returns both before and after `check` passes, or `None` when the two reads differ.
///
/// Values read one at a time while an entry changes can combine into a state the entry never had, such as the name of one version with the number of the next; a second read after the check catches any change between the first read and the check.
pub(super) fn read_unchanged<T: PartialEq>(
    mut read: impl FnMut() -> Option<T>,
    check: impl FnOnce() -> bool,
) -> Option<T> {
    let first = read()?;
    if !check() {
        return None;
    }
    (read()? == first).then_some(first)
}

/// Folds a registry key name's case so that any two names the registry treats as one fold alike.
///
/// The registry maps each character to a single uppercase character.
/// Full Unicode uppercasing maps every such pair alike too, and also merges a few names the registry keeps apart, such as `ß` and `SS`.
/// Merging more names only turns a proven row unknown, while merging fewer could let two rows claim one key.
fn fold_key_case(key: &str) -> String {
    key.to_uppercase()
}

/// Parses WinGet's package ID for a machine-wide uninstall entry, `ARP\Machine\<architecture>\<key>`.
fn machine_arp_key(id: &str) -> Option<(View, &str)> {
    let (architecture, key) = id.strip_prefix(r"ARP\Machine\")?.split_once('\\')?;
    let view = match architecture {
        "X64" | "Arm64" => View::Wide,
        "X86" => View::Narrow,
        _ => return None,
    };
    entry_key(key).map(|key| (view, key))
}

/// Parses a package ID that `fold_key_case` folded, for the uninstall entry it would name in any case.
fn folded_machine_arp_key(id: &str) -> Option<(View, &str)> {
    let (architecture, key) = id.strip_prefix(r"ARP\MACHINE\")?.split_once('\\')?;
    let view = match architecture {
        "X64" | "ARM64" => View::Wide,
        "X86" => View::Narrow,
        _ => return None,
    };
    entry_key(key).map(|key| (view, key))
}

/// Returns `key` when it can name an uninstall entry directly below the uninstall key.
fn entry_key(key: &str) -> Option<&str> {
    // A separator would name a key below the uninstall entry, and a NUL would end the key name early.
    (!key.is_empty() && !key.contains(['\\', '\0'])).then_some(key)
}

/// Marks the WinGet rows of `packages` that a machine-wide uninstall entry proves, leaving every row unknown when the registry cannot be trusted.
// UNTESTED: When `MachineRegistryTrust::establish` fails, or the Windows Installer registrations or the profile list change before every row is checked, no row is marked; tests can neither turn on legacy application compatibility mode nor change `UserData` or `ProfileList`.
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
    let registrations = super::windows_installer::Registrations::read();
    if registrations.is_none() {
        warn!("Cannot read Windows Installer registrations; no Windows Installer product reports a machine scope");
    }
    let profiles = super::windows_installer::Profiles::read(&trust);
    if profiles.is_none() {
        warn!("Cannot read the profile list; no entry outside Windows Installer reports a machine scope");
    }
    mark_machine_rows_if_unchanged(
        packages,
        |view, key| machine_entry(&trust, registrations.as_ref(), profiles.as_ref(), view, key),
        || {
            // Legacy application compatibility mode turned on, or a registration added after the SIDs were listed, could have let a proof rest on state a user wrote or on a missed registration.
            let unchanged = now_package_broker::MachineRegistryTrust::establish().is_ok()
                && registrations
                    .as_ref()
                    .is_none_or(|registrations| registrations.are_current())
                && profiles.as_ref().is_none_or(|profiles| profiles.are_current());
            if !unchanged {
                warn!(
                    "Machine registry trust, Windows Installer registrations or the profile list changed during the inventory; every package reports an unknown scope"
                );
            }
            unchanged
        },
    );
}

/// Returns a machine uninstall entry that only trusted principals can change.
// UNTESTED: The entry is read from `HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall\<key>` in the requested view, without following a registry link, requires `REG_SZ` values, passes the trusted-writer check on the same handle it reads, and reads the same values before and after that check.
// A different path or view, a followed link, or a check on another handle could let a row match an entry its user can write.
// Check the path and view against WinGet's `ARPHelper::GetARPKey` when changing this function.
#[cfg(windows)]
fn machine_entry(
    trust: &now_package_broker::MachineRegistryTrust,
    registrations: Option<&super::windows_installer::Registrations>,
    profiles: Option<&super::windows_installer::Profiles>,
    view: View,
    key: &str,
) -> Option<MachineEntry> {
    use windows::Win32::Foundation::ERROR_FILE_NOT_FOUND;
    use windows::Win32::System::Registry::{HKEY, KEY_WOW64_32KEY, KEY_WOW64_64KEY};
    use windows_registry::{LOCAL_MACHINE, Type};

    let access = match view {
        View::Wide => KEY_WOW64_64KEY.0,
        View::Narrow => KEY_WOW64_32KEY.0,
    };
    let entry = open_without_links(
        LOCAL_MACHINE,
        &format!(r"Software\Microsoft\Windows\CurrentVersion\Uninstall\{key}"),
        access,
    )?;

    let read = || {
        let windows_installer = match entry.get_type("WindowsInstaller") {
            Ok(_) => true,
            Err(error) if error.code() == ERROR_FILE_NOT_FOUND.to_hresult() => false,
            Err(_) => return None,
        };
        Some((
            string(&entry, "DisplayName")?,
            string(&entry, "DisplayVersion")?,
            windows_installer,
            string(&entry, "InstallLocation"),
        ))
    };
    // SAFETY: `entry` is an open registry key handle, and `KEY_READ` includes `READ_CONTROL`.
    let check = || unsafe { trust.verify_key(HKEY(entry.as_raw()), "machine uninstall entry") }.is_ok();
    let (name, version, windows_installer, install_location) = read_unchanged(read, check)?;
    // The location is compared as written, so it must also name its directory without a link, junction, mount point or drive alias that could lead into a profile.
    // Only an entry outside Windows Installer needs it, and the check opens every directory on the way.
    let outside_profiles = !windows_installer
        && install_location.as_deref().is_some_and(|location| {
            profiles.is_some_and(|profiles| profiles.exclude(location))
                && super::windows_installer::plain_install_location(location)
                    .is_some_and(|location| now_package_broker::is_unaliased_directory(std::path::Path::new(location)))
        });
    let owner =
        super::windows_installer::read_entry_owner(trust, registrations, key, windows_installer, outside_profiles);
    return Some(MachineEntry { name, version, owner });

    fn string(key: &windows_registry::Key, name: &str) -> Option<String> {
        if key.get_type(name).ok()? != Type::String {
            return None;
        }
        String::from_utf16(&key.get_hstring(name).ok()?).ok()
    }
}

/// Opens `path` below `root` one key at a time, failing when any key on the way is a registry link.
///
/// A link would make the checks that follow apply to the key it points to rather than to the key named.
#[cfg(windows)]
pub(super) fn open_without_links(
    root: &windows_registry::Key,
    path: &str,
    access: u32,
) -> Option<windows_registry::Key> {
    open_existing_without_links(root, path, access).ok().flatten()
}

/// Opens `path` below `root` like [`open_without_links`], returning `Ok(None)` only when a key on the way does not exist.
///
/// A link fails rather than counting as missing, even when its target does not exist.
#[cfg(windows)]
pub(super) fn open_existing_without_links(
    root: &windows_registry::Key,
    path: &str,
    access: u32,
) -> Result<Option<windows_registry::Key>, ()> {
    use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows::Win32::System::Registry::{
        HKEY, KEY_READ, REG_LINK, REG_OPTION_OPEN_LINK, REG_SAM_FLAGS, RegOpenKeyExW,
    };
    use windows::core::HSTRING;

    let mut current: Option<windows_registry::Key> = None;
    for name in path.split('\\') {
        let parent = current.as_ref().unwrap_or(root);
        let mut handle = HKEY::default();
        // SAFETY: `parent` is an open registry key, `name` is a null-terminated string that outlives the call, and `handle` is a live out variable.
        let status = unsafe {
            RegOpenKeyExW(
                HKEY(parent.as_raw()),
                &HSTRING::from(name),
                Some(REG_OPTION_OPEN_LINK.0),
                REG_SAM_FLAGS(KEY_READ.0 | access),
                &mut handle,
            )
        };
        if status == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if status != ERROR_SUCCESS {
            return Err(());
        }
        // SAFETY: `handle` is an open registry key that nothing else owns.
        let key = unsafe { windows_registry::Key::from_raw(handle.0) };
        // A key opened with `REG_OPTION_OPEN_LINK` is a link when it holds its target as a `REG_LINK` value; a failed query cannot rule that out.
        match key.get_type("SymbolicLinkValue") {
            Ok(windows_registry::Type::Other(kind)) if kind == REG_LINK.0 => return Err(()),
            Ok(_) => {}
            Err(error) if error.code() == ERROR_FILE_NOT_FOUND.to_hresult() => {}
            Err(_) => return Err(()),
        }
        current = Some(key);
    }
    Ok(current)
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
                .map(|entry| MachineEntry {
                    name: entry.2.to_owned(),
                    version: entry.3.to_owned(),
                    owner: EntryOwner::Machine,
                })
        });
        (packages.into_iter().map(|package| package.scope).collect(), lookups)
    }

    #[test]
    fn values_read_while_an_entry_changes_prove_nothing() {
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §inventory
        let torn_then_updated = [("A", "1"), ("B", "1")];
        let mut reads = torn_then_updated.into_iter();
        assert_eq!(read_unchanged(|| reads.next(), || true), None);

        let mut reads = [("A", "2"), ("A", "2")].into_iter();
        assert_eq!(read_unchanged(|| reads.next(), || true), Some(("A", "2")));

        let mut reads = [("A", "2"), ("A", "2")].into_iter();
        assert_eq!(read_unchanged(|| reads.next(), || false), None);
    }

    #[test]
    fn proofs_are_dropped_when_their_state_changed_during_the_inventory() {
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §inventory
        for (unchanged, expected) in [(true, "MACHINE"), (false, "UNKNOWN")] {
            let mut packages = vec![winget_row(KEY_ID, "Example App", "1.2.3")];
            mark_machine_rows_if_unchanged(
                &mut packages,
                |_, _| {
                    Some(MachineEntry {
                        name: "Example App".to_owned(),
                        version: "1.2.3".to_owned(),
                        owner: EntryOwner::Machine,
                    })
                },
                || unchanged,
            );
            assert_eq!(packages[0].scope, expected);
        }
    }

    #[cfg(windows)]
    #[test]
    fn registry_links_are_never_followed_and_never_count_as_missing() {
        // oracle: reference a key created with `REG_OPTION_CREATE_LINK` holds its target in a `REG_LINK` value named `SymbolicLinkValue`, and `REG_OPTION_OPEN_LINK` opens the link itself, https://learn.microsoft.com/windows/win32/api/winreg/nf-winreg-regcreatekeyexw
        use windows::Win32::Foundation::ERROR_SUCCESS;
        use windows::Win32::System::Registry::{
            HKEY, HKEY_CURRENT_USER, KEY_ALL_ACCESS, REG_CREATE_KEY_DISPOSITION, REG_LINK, REG_OPTION_CREATE_LINK,
            REG_OPTION_OPEN_LINK, REG_OPTION_VOLATILE, RegCloseKey, RegCreateKeyExW, RegDeleteKeyW, RegDeleteTreeW,
            RegOpenKeyExW, RegSetValueExW,
        };
        use windows::core::{HSTRING, w};

        #[link(name = "ntdll")]
        unsafe extern "system" {
            fn NtDeleteKey(key: HKEY) -> i32;
        }

        let root = format!(r"Software\DevolutionsAgentRegistryLinkTest-{}", std::process::id());
        let create = |parent: HKEY, name: &str, options| {
            let mut key = HKEY::default();
            // SAFETY: `parent` is an open key, `name` outlives the call, and `key` is a live out variable.
            let status = unsafe {
                RegCreateKeyExW(
                    parent,
                    &HSTRING::from(name),
                    None,
                    None,
                    options,
                    KEY_ALL_ACCESS,
                    None,
                    &mut key,
                    None::<*mut REG_CREATE_KEY_DISPOSITION>,
                )
            };
            assert_eq!(status, ERROR_SUCCESS, "create {name}");
            key
        };
        let root_key = create(HKEY_CURRENT_USER, &root, REG_OPTION_VOLATILE);
        let plain = create(root_key, "plain", REG_OPTION_VOLATILE);
        let child = create(plain, "child", REG_OPTION_VOLATILE);
        let link = create(root_key, "link", REG_OPTION_CREATE_LINK | REG_OPTION_VOLATILE);
        let target: Vec<u8> = format!(
            r"\REGISTRY\MACHINE\SOFTWARE\DevolutionsAgentMissing-{}",
            std::process::id()
        )
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
        // SAFETY: `link` is an open key, and the name and data outlive the call.
        let status = unsafe { RegSetValueExW(link, w!("SymbolicLinkValue"), None, REG_LINK, Some(&target)) };
        assert_eq!(status, ERROR_SUCCESS);

        let open =
            |path: &str| open_existing_without_links(windows_registry::CURRENT_USER, &format!(r"{root}\{path}"), 0);
        let plain_found = open(r"plain\child").is_ok_and(|key| key.is_some());
        let missing = matches!(open(r"plain\missing"), Ok(None));
        let link_rejected = open("link").is_err();
        let below_link_rejected = open(r"link\child").is_err();

        let close = |key: HKEY| {
            // SAFETY: `key` was opened above and is closed once.
            let _ = unsafe { RegCloseKey(key) };
        };
        close(child);
        close(plain);
        close(link);
        let mut opened_link = HKEY::default();
        // SAFETY: `root_key` is open, the name is a literal, and `opened_link` is a live out variable.
        let status = unsafe {
            RegOpenKeyExW(
                root_key,
                w!("link"),
                Some(REG_OPTION_OPEN_LINK.0),
                KEY_ALL_ACCESS,
                &mut opened_link,
            )
        };
        if status == ERROR_SUCCESS {
            // SAFETY: `opened_link` is an open handle with `DELETE` access to the link itself, which only `NtDeleteKey` can remove.
            let _ = unsafe { NtDeleteKey(opened_link) };
            close(opened_link);
        }
        // SAFETY: `root_key` is open.
        let _ = unsafe { RegDeleteTreeW(root_key, None) };
        close(root_key);
        // SAFETY: The name outlives the call.
        let _ = unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, &HSTRING::from(root.as_str())) };

        assert!(plain_found);
        assert!(missing);
        assert!(link_rejected);
        assert!(below_link_rejected);
    }

    #[test]
    fn entry_windows_installer_installed_for_a_user_stays_unknown() {
        // oracle: reference a per-user Microsoft Teams Meeting Add-in has WinGet ID `ARP\Machine\X64\{A7AB73A3-CB10-4AA5-9D38-6AEFFBDE4C91}` and an administrator-only uninstall key under `HKLM`, registered under `Installer\UserData\<user SID>\Products`
        for owner in [EntryOwner::User("S-1-5-21-1-2-3-1001".to_owned()), EntryOwner::Unknown] {
            let mut packages = vec![winget_row(KEY_ID, "Example App", "1.2.3")];
            mark_machine_rows(&mut packages, |_, _| {
                Some(MachineEntry {
                    name: "Example App".to_owned(),
                    version: "1.2.3".to_owned(),
                    owner: owner.clone(),
                })
            });
            assert_eq!(packages[0].scope, "UNKNOWN", "{owner:?}");
        }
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

        for row in [
            winget_row(KEY_ID, "Example App", "1.2"),
            winget_row(KEY_ID, "example app", "1.2.3"),
        ] {
            let (scopes, lookups) = mark(&entries, vec![row]);
            assert_eq!(scopes, ["UNKNOWN"]);
            assert_eq!(lookups, [(View::Wide, KEY.to_owned())]);
        }
    }

    #[test]
    fn package_ids_naming_one_key_in_any_case_prove_nothing() {
        // oracle: reference the registry maps `ᾀ` (U+1F80) and `ᾈ` (U+1F88) to one character, https://devblogs.microsoft.com/oldnewthing/20200804-00/?p=104040
        let entries = [(View::Wide, "ᾀ", "Example App", "1.2.3")];
        let rows = vec![
            winget_row(r"ARP\Machine\X64\ᾀ", "Example App", "1.2.3"),
            winget_row(r"ARP\Machine\X64\ᾈ", "Example App", "1.2.3"),
        ];
        assert_eq!(mark(&entries, rows).0, ["UNKNOWN"; 2]);

        let entries = [(View::Wide, "Example", "Example App", "1.2.3")];
        let rows = vec![
            winget_row(r"ARP\Machine\X64\Example", "Example App", "1.2.3"),
            winget_row(r"arp\machine\arm64\example", "Example App", "1.2.3"),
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
