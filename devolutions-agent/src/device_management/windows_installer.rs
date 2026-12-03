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

/// Returns the owner of a machine uninstall entry from its `WindowsInstaller` value and the SIDs its product is registered under.
///
/// `registrations` is empty when the entry's key name is not a product code.
/// An entry that is not a Windows Installer product is machine-wide, because only administrators can write the uninstall key.
/// A Windows Installer product belongs to the single account it is registered for, and to none when it has no registration or several.
pub(super) fn entry_owner(windows_installer: bool, registrations: &[String]) -> EntryOwner {
    match registrations {
        [] if windows_installer => EntryOwner::Unknown,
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

/// Where Windows Installer registers products for each account.
#[cfg(windows)]
const USER_DATA_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Installer\UserData";

/// The accounts Windows Installer keeps product registrations for, read once per inventory.
#[cfg(windows)]
pub(super) struct Registrations {
    user_data: windows_registry::Key,
    sids: Vec<String>,
    /// The subkey count and last write time of `UserData` when the SIDs were listed.
    state: (u32, u32, u32),
}

#[cfg(windows)]
impl Registrations {
    /// Lists the SIDs under `Installer\UserData`, failing when the list changes while it is read or cannot be read whole.
    // UNTESTED: Enumeration goes by index, so a SID removed meanwhile can shift another past it, and a failed step can end it early.
    // The subkey count and last write time must match before and after, and the SIDs read must match that count, or a missed registration could make a per-user product machine-wide.
    // Tests cannot change `UserData`; check both comparisons when changing this function.
    pub(super) fn read() -> Option<Self> {
        use windows::Win32::System::Registry::KEY_WOW64_64KEY;

        let user_data = super::machine_scope::open_without_links(
            windows_registry::LOCAL_MACHINE,
            USER_DATA_KEY,
            KEY_WOW64_64KEY.0,
        )?;
        let state = subkey_state(&user_data)?;
        let sids: Vec<String> = user_data.keys().ok()?.collect();
        let complete = u32::try_from(sids.len()).ok() == Some(state.0);
        (complete && subkey_state(&user_data)? == state).then_some(Self { user_data, sids, state })
    }

    /// Returns whether the SIDs under `Installer\UserData` are still those listed, so that no registration added since can have been missed.
    pub(super) fn are_current(&self) -> bool {
        subkey_state(&self.user_data) == Some(self.state)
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

/// Returns the owner of the machine uninstall entry `entry`, named `key`, from the Windows Installer registrations of its product.
///
/// `registrations` is `None` when they could not be read, which leaves every product unknown.
// UNTESTED: A product counts as registered under a SID when `HKLM\Software\Microsoft\Windows\CurrentVersion\Installer\UserData\<SID>\Products\<packed code>` exists in the 64-bit view, and every registration found must be reached without a registry link and pass the trusted-writer check.
// Any lookup failure other than a missing key or value, including a link whose target is missing, makes the owner unknown, so a registration the Agent cannot read never makes a per-user product machine-wide.
// Tests cannot register Windows Installer products; check the path, the view and the fail-closed lookups when changing this function.
#[cfg(windows)]
pub(super) fn read_entry_owner(
    trust: &now_package_broker::MachineRegistryTrust,
    registrations: Option<&Registrations>,
    entry: &windows_registry::Key,
    key: &str,
) -> EntryOwner {
    use windows::Win32::Foundation::ERROR_FILE_NOT_FOUND;
    use windows::Win32::System::Registry::{HKEY, KEY_WOW64_64KEY};

    let windows_installer = match entry.get_type("WindowsInstaller") {
        Ok(_) => true,
        Err(error) if error.code() == ERROR_FILE_NOT_FOUND.to_hresult() => false,
        Err(_) => return EntryOwner::Unknown,
    };
    let Some(packed) = packed_product_code(key) else {
        return entry_owner(windows_installer, &[]);
    };
    let Some(registrations) = registrations else {
        return EntryOwner::Unknown;
    };

    let mut found = Vec::new();
    for sid in &registrations.sids {
        let path = format!(r"{sid}\Products\{packed}");
        let registration =
            match super::machine_scope::open_existing_without_links(&registrations.user_data, &path, KEY_WOW64_64KEY.0)
            {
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
    entry_owner(windows_installer, &found)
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
            entry_owner(true, std::slice::from_ref(&user)),
            EntryOwner::User(user.clone())
        );
        assert_eq!(entry_owner(false, std::slice::from_ref(&user)), EntryOwner::User(user));
    }

    #[test]
    fn product_registered_for_the_machine_alone_is_machine_wide() {
        // oracle: reference machine-wide Windows Installer products registered under `Installer\UserData\S-1-5-18\Products`, https://learn.microsoft.com/windows/win32/msi/installation-context
        assert_eq!(entry_owner(true, &["S-1-5-18".to_owned()]), EntryOwner::Machine);
    }

    #[test]
    fn product_with_no_registration_or_several_belongs_to_no_account() {
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §inventory
        assert_eq!(entry_owner(true, &[]), EntryOwner::Unknown);
        assert_eq!(
            entry_owner(true, &["S-1-5-18".to_owned(), "S-1-5-21-1-2-3-1001".to_owned()]),
            EntryOwner::Unknown
        );
    }

    #[test]
    fn entry_that_is_not_a_windows_installer_product_is_machine_wide() {
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §inventory
        assert_eq!(entry_owner(false, &[]), EntryOwner::Machine);
    }
}
