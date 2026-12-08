//! Tells which account Windows Installer installed a product for, from the registrations it keeps under `HKLM`.
//!
//! Windows Installer writes the uninstall entry of a per-user product under `HKLM` too, with the same administrator-only security as a machine-wide one.
//! Only its registration under `Installer\UserData\<SID>\Products` tells the two apart, where `S-1-5-18` stands for a machine-wide installation.
//!
//! The rule is in [CONTRACT.package-management.md §inventory "Inventory"][contract].
//!
//! [contract]: ../../../crates/agent-channel-proto/CONTRACT.package-management.md#inventory

/// The SID under which Windows Installer registers machine-wide products.
const LOCAL_SYSTEM_SID: &str = "S-1-5-18";

/// The account a machine uninstall entry belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum EntryOwner {
    /// The installation is machine-wide.
    Machine,
    /// Windows Installer installed the product for the user with this SID only.
    User(String),
    /// The entry belongs to no single account the Agent can prove.
    Unknown,
}

/// Returns the owner of a machine uninstall entry from its `WindowsInstaller` value, the SIDs its product is registered under, and whether the install location it records is outside every profile.
///
/// `registrations` is empty when the entry's key name is not a product code.
/// An entry that is not a Windows Installer product is machine-wide only when it records an install location outside every profile, because an elevated installer can also write such an entry for an installation in one user's profile.
/// A Windows Installer product belongs to the single account it is registered for, and to none when it has no registration or several.
pub(super) fn entry_owner(windows_installer: bool, registrations: &[String], outside_profiles: bool) -> EntryOwner {
    match registrations {
        [] if windows_installer || !outside_profiles => EntryOwner::Unknown,
        [] => EntryOwner::Machine,
        [sid] if sid.eq_ignore_ascii_case(LOCAL_SYSTEM_SID) => EntryOwner::Machine,
        [sid] => EntryOwner::User(sid.clone()),
        _ => EntryOwner::Unknown,
    }
}

/// Returns the packed form Windows Installer stores a product code under, for a key name that is a braced product code.
///
/// The packed form reverses the hexadecimal digits of the first three groups and swaps the two digits of each byte of the last two.
pub(super) fn packed_product_code(key: &str) -> Option<String> {
    let groups: Vec<&str> = key.strip_prefix('{')?.strip_suffix('}')?.split('-').collect();
    let [first, second, third, fourth, fifth] = groups.as_slice() else {
        return None;
    };
    let lengths = [first.len(), second.len(), third.len(), fourth.len(), fifth.len()];
    if lengths != [8, 4, 4, 4, 12]
        || !groups
            .iter()
            .all(|group| group.bytes().all(|byte| byte.is_ascii_hexdigit()))
    {
        return None;
    }

    let mut packed = String::with_capacity(32);
    for group in &groups[..3] {
        packed.extend(group.chars().rev());
    }
    for group in &groups[3..] {
        // INVARIANT: Every group is ASCII, so each byte is one character.
        for pair in group.as_bytes().chunks(2) {
            packed.push(char::from(pair[1]));
            packed.push(char::from(pair[0]));
        }
    }
    Some(packed.to_ascii_uppercase())
}

/// Returns `location` without the double quotes some installers put around it, when it is a plain local drive path that names one directory only one way: `<letter>:\` followed by components with no `:`, `/`, NUL or `~`, none empty or ending in `.` or a space, and an optional trailing `\`.
pub(super) fn plain_install_location(location: &str) -> Option<&str> {
    let location = location
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap_or(location);
    let [drive, b':', b'\\', rest @ ..] = location.as_bytes() else {
        return None;
    };
    if !drive.is_ascii_alphabetic() || rest.iter().any(|byte| matches!(byte, b':' | b'/' | b'\0')) {
        return None;
    }
    // Windows drops `.` components, resolves `..`, merges empty components, trims trailing dots and spaces, and resolves short names, so a path spelled with any of them can name a profile while reading as another directory.
    let rest = &location[3..];
    let components = rest.strip_suffix('\\').unwrap_or(rest);
    let aliased = |component: &str| component.is_empty() || component.ends_with(['.', ' ']) || component.contains('~');
    (components.is_empty() || !components.split('\\').any(aliased)).then_some(location)
}

/// Where Windows Installer registers products for each account.
#[cfg(windows)]
const USER_DATA_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Installer\UserData";

/// The subkeys of a registry key, with the state of the key, of each subkey and optionally of one child of each subkey, as listed.
#[cfg(windows)]
struct Listing {
    key: windows_registry::Key,
    names: Vec<String>,
    child: Option<&'static str>,
    states: Vec<Option<KeyState>>,
}

/// A key's subkey count and last write time.
#[cfg(windows)]
type KeyState = (u32, u32, u32);

#[cfg(windows)]
impl Listing {
    /// Lists the subkeys of `key`, failing when the list changes while it is read or cannot be read whole.
    ///
    /// Enumeration goes by index, so a subkey removed meanwhile can shift another past it, and a failed step can end it early.
    /// The subkey count and last write time must match before and after, and the names read must match that count.
    fn read(key: windows_registry::Key, child: Option<&'static str>) -> Option<Self> {
        let before = subkey_state(&key)?;
        let names: Vec<String> = key.keys().ok()?.collect();
        let states = states(&key, &names, child)?;
        let complete = u32::try_from(names.len()).ok() == Some(before.0);
        (complete && states.first() == Some(&Some(before))).then_some(Self {
            key,
            names,
            child,
            states,
        })
    }

    /// Returns whether the key, its subkeys and their children are still in the state they were listed in.
    fn is_current(&self) -> bool {
        states(&self.key, &self.names, self.child).as_ref() == Some(&self.states)
    }
}

/// Returns the state of `key`, then of each subkey `names` lists and, when `child` is set, of that child of each, `None` standing for a child that does not exist.
///
/// Changing a subkey's values changes that subkey's state, and adding a key below a child changes the child's state, or the subkey's when it creates that child.
#[cfg(windows)]
fn states(key: &windows_registry::Key, names: &[String], child: Option<&str>) -> Option<Vec<Option<KeyState>>> {
    use windows::Win32::System::Registry::KEY_WOW64_64KEY;

    let mut states = vec![Some(subkey_state(key)?)];
    for name in names {
        let subkey = super::ownership::open_existing_without_links(key, name, KEY_WOW64_64KEY.0).ok()??;
        states.push(Some(subkey_state(&subkey)?));
        if let Some(child) = child {
            let child = super::ownership::open_existing_without_links(&subkey, child, KEY_WOW64_64KEY.0).ok()?;
            states.push(match child {
                Some(child) => Some(subkey_state(&child)?),
                None => None,
            });
        }
    }
    Some(states)
}

/// The accounts Windows Installer keeps product registrations for, read once per inventory.
#[cfg(windows)]
pub(super) struct Registrations(Listing);

#[cfg(windows)]
impl Registrations {
    /// Lists the SIDs under `Installer\UserData`, failing when the list changes while it is read or cannot be read whole.
    pub(super) fn read() -> Option<Self> {
        Self::read_at(windows_registry::LOCAL_MACHINE, USER_DATA_KEY)
    }

    /// Lists the SIDs under the key `path` below `root`, laid out as `Installer\UserData`.
    fn read_at(root: &windows_registry::Key, path: &str) -> Option<Self> {
        use windows::Win32::System::Registry::KEY_WOW64_64KEY;

        let user_data = super::ownership::open_without_links(root, path, KEY_WOW64_64KEY.0)?;
        Listing::read(user_data, Some("Products")).map(Self)
    }

    /// Returns whether the SIDs under `Installer\UserData` and the products registered under each are still in the state they were listed in, so that no registration added since can have been missed.
    pub(super) fn are_current(&self) -> bool {
        self.0.is_current()
    }
}

/// The profile directories of every account and the directory Windows creates new profiles in, as administrators recorded them.
#[cfg(windows)]
pub(super) struct Profiles {
    directories: Vec<std::path::PathBuf>,
    /// The SID and profile directory of every account that has one.
    accounts: Vec<(String, std::path::PathBuf)>,
    /// The profile list the directories were read from.
    listing: Option<Listing>,
}

#[cfg(windows)]
impl Profiles {
    /// Reads `ProfilesDirectory` and every `ProfileImagePath` under `ProfileList`, from keys reached without a registry link that only trusted principals can change, failing when the list changes while it is read.
    // UNTESTED: `ProfilesDirectory` and the `ProfileImagePath` of every profile are read from `HKLM\Software\Microsoft\Windows NT\CurrentVersion\ProfileList` in the 64-bit view, expanded as Windows expands them, and any failure other than a profile without `ProfileImagePath` withholds every directory.
    // A missed directory would let an entry recording an installation in that profile prove `MACHINE`; check the key path, the trust checks and the listing checks when changing this function.
    pub(super) fn read(trust: &now_package_broker::MachineRegistryTrust) -> Option<Self> {
        use windows::Win32::Foundation::ERROR_FILE_NOT_FOUND;
        use windows::Win32::System::Registry::{HKEY, KEY_WOW64_64KEY};

        let list = super::ownership::open_without_links(
            windows_registry::LOCAL_MACHINE,
            r"Software\Microsoft\Windows NT\CurrentVersion\ProfileList",
            KEY_WOW64_64KEY.0,
        )?;
        // SAFETY: `list` is an open registry key handle, and `KEY_READ` includes `READ_CONTROL`.
        unsafe { trust.verify_key(HKEY(list.as_raw()), "profile list") }.ok()?;
        // `ProfilesDirectory` is read after the listing captures the list key's state, so that the final recheck also covers a change to it.
        let listing = Listing::read(list, None)?;
        let mut directories = vec![expand_environment(&listing.key.get_hstring("ProfilesDirectory").ok()?)?];
        let mut accounts = Vec::new();
        for sid in &listing.names {
            let key = super::ownership::open_without_links(&listing.key, sid, KEY_WOW64_64KEY.0)?;
            // SAFETY: `key` is an open registry key handle, and `KEY_READ` includes `READ_CONTROL`.
            unsafe { trust.verify_key(HKEY(key.as_raw()), "profile key") }.ok()?;
            match key.get_hstring("ProfileImagePath") {
                Ok(image) => {
                    let directory = expand_environment(&image)?;
                    directories.push(directory.clone());
                    accounts.push((sid.clone(), directory));
                }
                Err(error) if error.code() == ERROR_FILE_NOT_FOUND.to_hresult() => {}
                Err(_) => return None,
            }
        }
        Some(Self {
            directories,
            accounts,
            listing: Some(listing),
        })
    }

    /// Returns the SID and profile directory of every account that has one.
    pub(super) fn accounts(&self) -> &[(String, std::path::PathBuf)] {
        &self.accounts
    }

    /// Returns whether the profile list is still in the state it was read in, so that no profile added or moved since can have been missed.
    pub(super) fn are_current(&self) -> bool {
        self.listing.as_ref().is_none_or(Listing::is_current)
    }

    /// Returns whether `location` is a plain local drive path outside every directory, compared as written.
    pub(super) fn exclude(&self, location: &str) -> bool {
        plain_install_location(location).is_some_and(|location| {
            let location = std::path::Path::new(location);
            !self
                .directories
                .iter()
                .any(|directory| now_package_broker::path_within(location, directory))
        })
    }
}
/// Expands environment references the way Windows expands a `REG_EXPAND_SZ` value, from the Agent's environment.
#[cfg(windows)]
pub(super) fn expand_environment(text: &windows_registry::HSTRING) -> Option<std::path::PathBuf> {
    use windows::Win32::System::Environment::ExpandEnvironmentStringsW;
    use windows::core::PCWSTR;

    let source = PCWSTR(text.as_ptr());
    let mut buffer = vec![0u16; 512];
    loop {
        // SAFETY: `source` is a null-terminated string that outlives the call, and `buffer` is a live mutable slice.
        let length = usize::try_from(unsafe { ExpandEnvironmentStringsW(source, Some(&mut buffer)) }).ok()?;
        if length == 0 {
            return None;
        }
        if length <= buffer.len() {
            buffer.truncate(length - 1);
            return String::from_utf16(&buffer).ok().map(std::path::PathBuf::from);
        }
        buffer.resize(length, 0);
    }
}

/// Returns the subkey count and last write time of `key`.
#[cfg(windows)]
fn subkey_state(key: &windows_registry::Key) -> Option<(u32, u32, u32)> {
    use windows::Win32::Foundation::{ERROR_SUCCESS, FILETIME};
    use windows::Win32::System::Registry::{HKEY, RegQueryInfoKeyW};

    let mut count = 0u32;
    let mut written = FILETIME::default();
    // SAFETY: `key` is an open registry key, and `count` and `written` are live out variables.
    let status = unsafe {
        RegQueryInfoKeyW(
            HKEY(key.as_raw()),
            None,
            None,
            None,
            Some(&mut count),
            None,
            None,
            None,
            None,
            None,
            None,
            Some(&mut written),
        )
    };
    (status == ERROR_SUCCESS).then_some((count, written.dwLowDateTime, written.dwHighDateTime))
}

/// Returns the owner of the machine uninstall entry named `key`, from its `WindowsInstaller` value, the Windows Installer registrations of its product and whether the install location it records is outside every profile.
///
/// `registrations` is `None` when they could not be read, which leaves every product unknown.
// UNTESTED: A product counts as registered under a SID when `HKLM\Software\Microsoft\Windows\CurrentVersion\Installer\UserData\<SID>\Products\<packed code>` exists in the 64-bit view, and every registration found must be reached without a registry link and pass the trusted-writer check.
// Any lookup failure other than a missing key or value, including a link whose target is missing, makes the owner unknown, so a registration the Agent cannot read never makes a per-user product machine-wide.
// Tests cannot register Windows Installer products; check the path, the view and the fail-closed lookups when changing this function.
#[cfg(windows)]
pub(super) fn read_entry_owner(
    trust: &now_package_broker::MachineRegistryTrust,
    registrations: Option<&Registrations>,
    key: &str,
    windows_installer: bool,
    outside_profiles: bool,
) -> EntryOwner {
    use windows::Win32::System::Registry::{HKEY, KEY_WOW64_64KEY};

    let Some(packed) = packed_product_code(key) else {
        return entry_owner(windows_installer, &[], outside_profiles);
    };
    let Some(registrations) = registrations else {
        return EntryOwner::Unknown;
    };

    let mut found = Vec::new();
    for sid in &registrations.0.names {
        let path = format!(r"{sid}\Products\{packed}");
        let registration =
            match super::ownership::open_existing_without_links(&registrations.0.key, &path, KEY_WOW64_64KEY.0) {
                Ok(Some(registration)) => registration,
                Ok(None) => continue,
                Err(()) => return EntryOwner::Unknown,
            };
        // SAFETY: `registration` is an open registry key handle, and `KEY_READ` includes `READ_CONTROL`.
        if unsafe { trust.verify_key(HKEY(registration.as_raw()), "Windows Installer product registration") }.is_err() {
            return EntryOwner::Unknown;
        }
        found.push(sid.clone());
    }
    entry_owner(windows_installer, &found, outside_profiles)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn product_code_packs_as_windows_installer_registers_it() {
        // oracle: reference a per-user Audacity 4.0 installation with uninstall key `{6CECECEA-CC25-46AF-AACE-DD7EA6FB83D3}` registered under `Installer\UserData\<SID>\Products\AECECEC652CCFA64AAECDDE76ABF383D`
        assert_eq!(
            packed_product_code("{6CECECEA-CC25-46AF-AACE-DD7EA6FB83D3}").as_deref(),
            Some("AECECEC652CCFA64AAECDDE76ABF383D")
        );
        assert_eq!(
            packed_product_code("{6cececea-cc25-46af-aace-dd7ea6fb83d3}").as_deref(),
            Some("AECECEC652CCFA64AAECDDE76ABF383D")
        );
    }

    #[test]
    fn names_that_are_not_braced_product_codes_have_no_packed_form() {
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §inventory
        for key in [
            "Git_is1",
            "6CECECEA-CC25-46AF-AACE-DD7EA6FB83D3",
            "{6CECECEA-CC25-46AF-AACE-DD7EA6FB83D}",
            "{6CECECEA-CC25-46AF-AACE-DD7EA6FB83DG}",
            "{6CECECEA-CC25-46AF-AACEDD7E-A6FB83D3}",
            "{6CECECEA-CC25-46AF-AACE-DD7EA6FB83D3}x",
            "{６CECECEA-CC25-46AF-AACE-DD7EA6FB83D3}",
        ] {
            assert_eq!(packed_product_code(key), None, "{key}");
        }
    }

    #[test]
    fn product_registered_for_one_user_belongs_to_that_user() {
        // oracle: reference per-user Windows Installer products registered under `Installer\UserData\<user SID>\Products` and machine-wide ones under `S-1-5-18`, https://learn.microsoft.com/windows/win32/msi/installation-context
        let user = "S-1-5-21-1-2-3-1001".to_owned();

        assert_eq!(
            entry_owner(true, std::slice::from_ref(&user), false),
            EntryOwner::User(user.clone())
        );
        assert_eq!(
            entry_owner(false, std::slice::from_ref(&user), true),
            EntryOwner::User(user)
        );
    }

    #[test]
    fn product_registered_for_the_machine_alone_is_machine_wide() {
        // oracle: reference machine-wide Windows Installer products registered under `Installer\UserData\S-1-5-18\Products`, https://learn.microsoft.com/windows/win32/msi/installation-context
        assert_eq!(entry_owner(true, &["S-1-5-18".to_owned()], false), EntryOwner::Machine);
    }

    #[test]
    fn product_with_no_registration_or_several_belongs_to_no_account() {
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §inventory
        assert_eq!(entry_owner(true, &[], true), EntryOwner::Unknown);
        assert_eq!(
            entry_owner(true, &["S-1-5-18".to_owned(), "S-1-5-21-1-2-3-1001".to_owned()], true),
            EntryOwner::Unknown
        );
    }

    #[test]
    fn entry_that_is_not_a_windows_installer_product_is_machine_wide_only_outside_every_profile() {
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §inventory
        assert_eq!(entry_owner(false, &[], true), EntryOwner::Machine);
        assert_eq!(entry_owner(false, &[], false), EntryOwner::Unknown);
    }

    #[test]
    fn install_location_counts_only_as_a_plain_local_drive_path() {
        // oracle: reference the Visual Studio Installer records `"C:\Program Files (x86)\Microsoft Visual Studio\Installer"` in double quotes and Git records `C:\Program Files\Git\`
        assert_eq!(
            plain_install_location(r#""C:\Program Files (x86)\Microsoft Visual Studio\Installer""#),
            Some(r"C:\Program Files (x86)\Microsoft Visual Studio\Installer")
        );
        assert_eq!(
            plain_install_location(r"C:\Program Files\Git\"),
            Some(r"C:\Program Files\Git\")
        );
        for location in [
            "",
            r"\\server\share\App",
            r"\\?\C:\App",
            r"C:App",
            "C:/Program Files/App",
            r"C:\App:stream",
            "C:\\App\0",
            r#""C:\App"#,
            r"C:\Program Files\..\Users\alice\App",
            r"C:\Program Files\.\App",
            r"C:\\Users\alice\App",
            r"C:\Users.\alice\App",
            r"C:\Users \alice\App",
            r"C:\PROGRA~1\App",
        ] {
            assert_eq!(plain_install_location(location), None, "{location}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn install_location_inside_a_profile_or_the_profiles_directory_is_not_outside_them() {
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §inventory
        let profiles = Profiles {
            directories: vec![r"C:\Users".into(), r"D:\Profiles\alice".into()],
            accounts: Vec::new(),
            listing: None,
        };

        assert!(profiles.exclude(r"C:\Program Files\Git\"));
        assert!(profiles.exclude(r"D:\Profiles\alice2\App"));
        assert!(!profiles.exclude(r"c:\users\bob\AppData\Local\Programs\App"));
        assert!(!profiles.exclude(r"D:\Profiles\Alice\App"));
        assert!(!profiles.exclude(r"\\server\share\App"));
    }

    #[cfg(windows)]
    #[test]
    fn registrations_are_stale_once_a_product_is_registered_under_any_sid() {
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §inventory
        let root = format!(r"Software\DevolutionsAgentRegistrationsTest-{}", std::process::id());
        let user_data = format!(r"{root}\UserData");
        let user = windows_registry::CURRENT_USER;
        let create = |path: &str| {
            user.create(format!(r"{user_data}\{path}")).expect("create key");
        };
        create(r"S-1-5-18\Products\AAAA");
        create("S-1-5-21-1-2-3-1001");

        let fresh = Registrations::read_at(user, &user_data).expect("read registrations");
        let unchanged = fresh.are_current();
        create(r"S-1-5-18\Products\BBBB");
        let product_under_listed_products = fresh.are_current();

        let fresh = Registrations::read_at(user, &user_data).expect("read registrations");
        create(r"S-1-5-21-1-2-3-1001\Products\CCCC");
        let products_key_created = fresh.are_current();

        let fresh = Registrations::read_at(user, &user_data).expect("read registrations");
        create(r"S-1-5-21-1-2-3-1002\Products\DDDD");
        let sid_added = fresh.are_current();

        let _ = user.remove_tree(&root);

        assert!(unchanged);
        assert!(!product_under_listed_products);
        assert!(!products_key_created);
        assert!(!sid_added);
    }
}
