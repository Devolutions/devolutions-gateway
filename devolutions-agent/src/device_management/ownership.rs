//! Proves the ownership scope of inventory rows from state the Agent reads itself.
//!
//! UniGetUI and the package managers run as the target user, so no value in a snapshot establishes ownership.
//! Code running as that user can forge a row's reported scope, package ID, name, version or evidence.
//! A row's evidence only names the installation to check; the Agent then reads that installation itself.
//! `MACHINE` needs state that only administrators can write.
//! `USER` needs an uninstall entry in the target user's own hive, an MSIX package registered for the target user, or Windows Installer's registration of a product for that user alone.
//! Every row the Agent cannot prove keeps an unknown scope.
//!
//! The rules are in [CONTRACT.package-management.md §inventory "Inventory"][contract].
//!
//! [contract]: ../../../crates/agent-channel-proto/CONTRACT.package-management.md#inventory

use std::collections::HashMap;

use agent_channel_proto::InstalledPackage;
use serde_json::Value;

use super::windows_installer::EntryOwner;

/// The ownership scope of a row that matches a proven machine-wide installation.
const MACHINE_SCOPE: &str = "MACHINE";

/// The ownership scope of a row that matches a proven installation of the target user.
const USER_SCOPE: &str = "USER";

/// Longest registry key name.
const MAX_KEY_NAME_CHARS: usize = 255;

/// The registry view of a machine-wide uninstall entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum View {
    /// The 64-bit view: `Registry64` in an installed entry, or `X64` or `Arm64` in a WinGet package ID.
    Wide,
    /// The 32-bit view: `Registry32` in an installed entry, or `X86` in a WinGet package ID.
    Narrow,
}

/// The installation a row names as its own, before the Agent has checked it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) enum InstalledEntry {
    /// An uninstall entry under `HKLM`.
    MachineArp { view: View, key: String },
    /// An uninstall entry in the target user's hive.
    UserArp { key: String },
    /// An MSIX package.
    Msix { family_name: String, full_name: String },
}

/// What UniGetUI claims about a row's installation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Evidence {
    pub(super) installed_entry: Option<InstalledEntry>,
    /// The package's install directory, as a drive-letter path; only its resolved final path is compared, so it needs no stricter form.
    pub(super) install_location: Option<String>,
}

/// The owner of an existing directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DirectoryOwner {
    /// The directory is inside the target user's profile.
    TargetUser,
    /// The directory is outside every profile, and only trusted principals can change it or its ancestors.
    Machine,
    /// The directory exists, but the Agent could not establish who owns it.
    Unverified,
}

/// An uninstall entry under `HKLM` that only trusted principals can change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct MachineEntry {
    pub(super) name: String,
    pub(super) version: String,
    pub(super) owner: EntryOwner,
}

/// Reads the installations rows name, from state the Agent trusts.
pub(super) trait Installations {
    /// Returns an uninstall entry under `HKLM` that only trusted principals can change.
    fn machine_entry(&mut self, view: View, key: &str) -> Option<MachineEntry>;

    /// Returns the display version of an uninstall entry in the target user's hive.
    fn user_entry(&mut self, key: &str) -> Option<String>;

    /// Returns whether the MSIX package `full_name` of family `family_name` is registered for the target user.
    fn msix_registered(&mut self, family_name: &str, full_name: &str) -> bool;

    /// Opens the existing directory `path` and returns its owner and its final path, after links and junctions.
    ///
    /// The directory stays the one `contains` and `read` look below until the next call.
    fn directory(&mut self, path: &str) -> Option<(DirectoryOwner, String)>;

    /// Returns whether `relative`, below the last directory, names a file, or a directory when not `file`, that its owner's rules accept.
    fn contains(&mut self, relative: &[&str], file: bool) -> bool;

    /// Reads the file `relative` below the last directory, when `contains` accepts it.
    fn read(&mut self, relative: &[&str]) -> Option<String>;

    /// Returns whether `directory` is where `manager` installs packages for every user: Scoop's global `apps`, Chocolatey's `lib`, or a PowerShell module directory of every user.
    fn is_machine_root(&mut self, manager: &str, directory: &str) -> bool;
}

/// Reads each row's evidence from a UniGetUI `GetInventorySnapshot` result, in `installedPackages` order.
///
/// Malformed or unknown evidence counts as absent and never fails the snapshot.
pub(super) fn parse_evidence(snapshot: &Value) -> Vec<Evidence> {
    let Some(items) = snapshot.get("installedPackages").and_then(Value::as_array) else {
        return Vec::new();
    };
    return items
        .iter()
        .map(|item| Evidence {
            installed_entry: item.get("installedEntry").and_then(installed_entry),
            install_location: item
                .get("installLocation")
                .and_then(Value::as_str)
                .filter(|path| is_install_location_path(path))
                .map(str::to_owned),
        })
        .collect();

    /// Returns whether `path` is `<letter>:\...` with no other `:` and no NUL, as §registration requires of an install location.
    fn is_install_location_path(path: &str) -> bool {
        let bytes = path.as_bytes();
        3 < bytes.len()
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2] == b'\\'
            && !path[2..].contains([':', '\0'])
    }

    fn installed_entry(value: &Value) -> Option<InstalledEntry> {
        let text = |name: &str| value.get(name).and_then(Value::as_str);
        match text("kind")? {
            "Arp" => {
                let view = match text("view")? {
                    "Registry64" => View::Wide,
                    "Registry32" => View::Narrow,
                    _ => return None,
                };
                let key = text("key").filter(|key| is_entry_key(key))?.to_owned();
                match text("hive")? {
                    "Machine" => Some(InstalledEntry::MachineArp { view, key }),
                    "User" => Some(InstalledEntry::UserArp { key }),
                    _ => None,
                }
            }
            "Msix" => {
                let family_name = text("packageFamilyName").filter(|name| is_plain(name))?;
                let full_name = text("packageFullName").filter(|name| is_plain(name))?;
                Some(InstalledEntry::Msix {
                    family_name: family_name.to_owned(),
                    full_name: full_name.to_owned(),
                })
            }
            _ => None,
        }
    }
}

/// Sets the scope of each row its evidence or package ID proves, leaving every other row as is.
///
/// `evidence` is aligned with `packages`; any other length counts as no evidence at all.
/// Only the installed entries of WinGet and `installer` rows count.
/// A row with such an entry is classified from that entry alone.
/// An `HKLM` uninstall entry with the row's version proves the scope of its owner, an uninstall entry of the target user with the row's version proves `USER`, and an MSIX package registered for the target user with the row's version proves `USER`.
/// A WinGet row without an installed entry proves the scope of the owner of the `HKLM` uninstall entry its package ID `ARP\Machine\<architecture>\<key>` names, when that entry has the row's name and version.
/// An `HKLM` uninstall entry owned by the machine proves `MACHINE`, and one Windows Installer installed for the user `user_sid` alone proves `USER`.
/// A row of another manager is classified from its install location, once the directory's final path and contents show it holds this package and version: the target user's profile proves `USER`, and a directory outside every profile, in its manager's shared installation directory, that only trusted principals can change proves `MACHINE`.
/// A row proves nothing when an installation it names, through its installed entry, package ID or install location, is also named by another row of its manager, or when its installed entry and package ID name different installations.
pub(super) fn classify_rows(
    installations: &mut dyn Installations,
    user_sid: &str,
    packages: &mut [InstalledPackage],
    evidence: &[Evidence],
) {
    let none = Evidence::default();
    let evidence: Vec<&Evidence> = if evidence.len() == packages.len() {
        evidence.iter().collect()
    } else {
        vec![&none; packages.len()]
    };

    // The installation each row is classified from, and every installation the row names.
    let rows: Vec<(Option<Claim<'_>>, Vec<Target>)> = packages
        .iter()
        .zip(&evidence)
        .map(|(package, evidence)| {
            let winget = package.manager.eq_ignore_ascii_case("winget");
            let entry = evidence
                .installed_entry
                .as_ref()
                .filter(|_| winget || package.manager.eq_ignore_ascii_case("installer"));
            let id_named = package_id_named(&package.id).filter(|_| winget);
            let entry_named = entry.map(InstalledEntry::named);
            // A local ID and an installed entry that name different installations contradict each other.
            let contradicts = matches!((entry_named, id_named), (Some(entry), Some(id)) if !entry.same_as(id));
            let mut targets: Vec<Target> = entry_named.into_iter().chain(id_named).map(Named::target).collect();
            targets.dedup();
            let claim = match entry {
                Some(_) if contradicts => None,
                Some(entry) => Some(Claim::Entry(entry)),
                None => match id_named {
                    Some(Named::Machine(view, key)) => Some(Claim::PackageId(view, key)),
                    _ => None,
                },
            };
            (claim, targets)
        })
        .collect();

    let mut counts: HashMap<(String, &Target), usize> = HashMap::new();
    for (package, (_, targets)) in packages.iter().zip(&rows) {
        for target in targets {
            *counts
                .entry((package.manager.to_ascii_lowercase(), target))
                .or_default() += 1;
        }
    }

    let mut scopes: Vec<Option<&'static str>> = packages
        .iter()
        .zip(&rows)
        .map(|(package, (claim, targets))| {
            let claim = claim.as_ref()?;
            let manager = package.manager.to_ascii_lowercase();
            if !targets
                .iter()
                .all(|target| counts.get(&(manager.clone(), target)) == Some(&1))
            {
                return None;
            }
            // An installed entry is compared by version only, because a row linked to a catalog package carries the catalog's name.
            match claim {
                Claim::Entry(InstalledEntry::MachineArp { view, key }) => installations
                    .machine_entry(*view, key)
                    .filter(|entry| entry.version == package.version)
                    .and_then(|entry| owner_scope(&entry.owner, user_sid)),
                Claim::Entry(InstalledEntry::UserArp { key }) => installations
                    .user_entry(key)
                    .is_some_and(|version| version == package.version)
                    .then_some(USER_SCOPE),
                Claim::Entry(InstalledEntry::Msix { family_name, full_name }) => {
                    // INVARIANT: A package full name is `<name>_<version>_<architecture>_<resource ID>_<publisher ID>`, and a package name has no underscore.
                    (full_name.split('_').nth(1) == Some(package.version.as_str())
                        && installations.msix_registered(family_name, full_name))
                    .then_some(USER_SCOPE)
                }
                Claim::PackageId(view, key) => installations
                    .machine_entry(*view, key)
                    .filter(|entry| entry.name == package.name && entry.version == package.version)
                    .and_then(|entry| owner_scope(&entry.owner, user_sid)),
            }
        })
        .collect();

    // Rows the evidence above leaves alone are classified from their install location.
    // Every row whose directory resolves counts toward its installation, whether or not its own checks pass.
    let locations: Vec<Option<(Option<&'static str>, String)>> = packages
        .iter()
        .zip(&rows)
        .zip(&evidence)
        .map(|((package, (claim, _)), evidence)| match claim {
            Some(_) => None,
            None => install_location_scope(installations, package, evidence.install_location.as_deref()?),
        })
        .collect();
    let mut location_counts: HashMap<(String, &str), usize> = HashMap::new();
    for (package, location) in packages.iter().zip(&locations) {
        if let Some((_, identity)) = location {
            *location_counts
                .entry((package.manager.to_ascii_lowercase(), identity.as_str()))
                .or_default() += 1;
        }
    }
    for ((package, location), scope) in packages.iter().zip(&locations).zip(&mut scopes) {
        if let Some((Some(proven), identity)) = location
            && location_counts.get(&(package.manager.to_ascii_lowercase(), identity.as_str())) == Some(&1)
        {
            *scope = Some(proven);
        }
    }

    for (package, scope) in packages.iter_mut().zip(scopes) {
        if let Some(scope) = scope {
            scope.clone_into(&mut package.scope);
        }
    }
    return;

    fn owner_scope(owner: &EntryOwner, user_sid: &str) -> Option<&'static str> {
        match owner {
            EntryOwner::Machine => Some(MACHINE_SCOPE),
            EntryOwner::User(sid) if sid.eq_ignore_ascii_case(user_sid) => Some(USER_SCOPE),
            EntryOwner::User(_) | EntryOwner::Unknown => None,
        }
    }
}

/// Classifies rows like [`classify_rows`], keeping the result only when `unchanged` confirms, once every row is checked, that the state the proofs rest on did not change meanwhile.
pub(super) fn classify_rows_if_unchanged<I: Installations>(
    installations: &mut I,
    user_sid: &str,
    packages: &mut [InstalledPackage],
    evidence: &[Evidence],
    unchanged: impl FnOnce(&I) -> bool,
) {
    let scopes: Vec<String> = packages.iter().map(|package| package.scope.clone()).collect();
    classify_rows(installations, user_sid, packages, evidence);
    if !unchanged(installations) {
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

/// The installation a row is classified from.
enum Claim<'a> {
    Entry(&'a InstalledEntry),
    /// A machine-wide uninstall entry named by a WinGet package ID.
    PackageId(View, &'a str),
}

/// An installation, with names folded by `fold_key_case`.
#[derive(Debug, PartialEq, Eq, Hash)]
enum Target {
    Machine(View, String),
    User(String),
    Msix(String),
}

/// An installation as a row names it, before its case is folded.
#[derive(Debug, Clone, Copy)]
enum Named<'a> {
    Machine(View, &'a str),
    User(&'a str),
    Msix(&'a str),
}

impl Named<'_> {
    fn target(self) -> Target {
        match self {
            Named::Machine(view, key) => Target::Machine(view, fold_key_case(key)),
            Named::User(key) => Target::User(fold_key_case(key)),
            Named::Msix(full_name) => Target::Msix(fold_key_case(full_name)),
        }
    }

    /// Returns whether both names surely name one installation.
    ///
    /// Only ASCII case is ignored: the registry folds it, and treating any other difference as another installation can only leave a row unknown, while `fold_key_case` would merge names the registry keeps apart, such as `ß` and `SS`.
    fn same_as(self, other: Self) -> bool {
        match (self, other) {
            (Named::Machine(view, key), Named::Machine(other_view, other_key)) => {
                view == other_view && key.eq_ignore_ascii_case(other_key)
            }
            (Named::User(key), Named::User(other_key)) => key.eq_ignore_ascii_case(other_key),
            (Named::Msix(full_name), Named::Msix(other_full_name)) => full_name.eq_ignore_ascii_case(other_full_name),
            _ => false,
        }
    }
}

impl InstalledEntry {
    fn named(&self) -> Named<'_> {
        match self {
            InstalledEntry::MachineArp { view, key } => Named::Machine(*view, key),
            InstalledEntry::UserArp { key } => Named::User(key),
            InstalledEntry::Msix { full_name, .. } => Named::Msix(full_name),
        }
    }
}

/// The managers whose rows are classified from their install location.
const LOCATION_MANAGERS: [&str; 9] = [
    "scoop",
    "chocolatey",
    "uv",
    "npm",
    "bun",
    "winps",
    "pwsh",
    "dotnet-tool",
    "pip",
];

/// Returns the installation the directory `location` names for `package`, and the scope it proves once the directory's final path and contents show it holds this package and version.
///
/// The installation is the directory's final path, and for `pip`, which shares one directory between packages, the package's name within it.
/// The directory is resolved even when the package ID or version cannot be used, so that the row still counts toward its installation.
fn install_location_scope(
    installations: &mut dyn Installations,
    package: &InstalledPackage,
    location: &str,
) -> Option<(Option<&'static str>, String)> {
    let manager = package.manager.to_ascii_lowercase();
    if !LOCATION_MANAGERS.contains(&manager.as_str()) {
        return None;
    }

    // Both values become path components below, so neither may name another directory.
    let is_component =
        |text: &str| !text.is_empty() && text != "." && text != ".." && !text.contains(['\\', '/', ':', '\0']);
    let id_parts: Vec<&str> = package.id.split('/').collect();
    // Only a scoped npm or Bun package, `@scope/name`, has a package ID of two components.
    let id_shape = match id_parts.as_slice() {
        [_] => true,
        [scope, _] => matches!(manager.as_str(), "npm" | "bun") && scope.starts_with('@'),
        _ => false,
    };
    let usable = id_shape && id_parts.iter().all(|part| is_component(part)) && is_component(&package.version);

    let (owner, final_path) = installations.directory(location)?;
    let id = package.id.as_str();
    let version = package.version.as_str();
    let identity = match manager.as_str() {
        "pip" => format!(r"{final_path}\{}", distribution_name(id)),
        _ => final_path.clone(),
    };
    if !usable {
        return Some((None, fold_key_case(&identity)));
    }

    let components: Vec<&str> = final_path.split('\\').filter(|part| !part.is_empty()).collect();
    let ends_with = |expected: &[&str]| {
        expected.len() <= components.len()
            && components[components.len() - expected.len()..]
                .iter()
                .zip(expected)
                .all(|(actual, expected)| actual.eq_ignore_ascii_case(expected))
    };
    let belongs = match manager.as_str() {
        // Scoop keeps each installed version in its own directory, next to the `current` link, with its manifest under the name Scoop 0.6 gives it or the earlier one.
        "scoop" => {
            ends_with(&["apps", id])
                && ["scoop-manifest.json", "manifest.json"]
                    .iter()
                    .any(|manifest| installations.contains(&[version, manifest], true))
        }
        "chocolatey" => {
            ends_with(&["lib", id])
                && installations
                    .read(&[&format!("{id}.nuspec")])
                    .is_some_and(|nuspec| nuspec_version(&nuspec).as_deref() == Some(version))
        }
        // uv writes a receipt into each tool's environment, which holds the tool's package metadata.
        "uv" => {
            ends_with(&[id])
                && installations.contains(&["uv-receipt.toml"], true)
                && holds_distribution(installations, &["Lib", "site-packages"], id, version)
        }
        // A dependency of another package lives in a nested `node_modules`, so the path holds exactly one.
        "npm" | "bun" => {
            let mut expected = vec!["node_modules"];
            expected.extend(&id_parts);
            let nested = 1 < components
                .iter()
                .filter(|part| part.eq_ignore_ascii_case("node_modules"))
                .count();
            !nested
                && ends_with(&expected)
                && installations
                    .read(&["package.json"])
                    .and_then(|manifest| serde_json::from_str::<Value>(&manifest).ok())
                    .is_some_and(|manifest| {
                        manifest.get("name").and_then(Value::as_str) == Some(id)
                            && manifest.get("version").and_then(Value::as_str) == Some(version)
                    })
        }
        // A module version's directory holds the module's manifest, in a `Modules` directory as PowerShell's module paths are.
        "winps" | "pwsh" => {
            ends_with(&["Modules", id, version]) && installations.contains(&[&format!("{id}.psd1")], true)
        }
        // The tool store keeps the restored package, with its manifest, below the tool's version.
        "dotnet-tool" => {
            ends_with(&[".store", id, version])
                && installations
                    .read(&[id, version, &format!("{id}.nuspec")])
                    .is_some_and(|nuspec| nuspec_version(&nuspec).as_deref() == Some(version))
        }
        "pip" => holds_distribution(installations, &[], id, version),
        _ => false,
    };

    // An application can ship its own copy of any manager's layout without it being a device-wide installation of the package.
    // Only the directory where Scoop or Chocolatey installs for every user, or a PowerShell module directory of every user, is a manager's shared installation.
    let root_depth = match manager.as_str() {
        "scoop" | "chocolatey" => Some(1),
        "winps" | "pwsh" => Some(2),
        _ => None,
    };
    // INVARIANT: `belongs` holds only after `ends_with` matched `lib\<id>`, `apps\<id>` or `Modules\<id>\<version>`, so `components` holds more than `root_depth` components.
    let machine_wide = belongs
        && root_depth.is_some_and(|depth| {
            installations.is_machine_root(&manager, &components[..components.len() - depth].join(r"\"))
        });
    let scope = match owner {
        DirectoryOwner::TargetUser => Some(USER_SCOPE),
        DirectoryOwner::Machine => machine_wide.then_some(MACHINE_SCOPE),
        DirectoryOwner::Unverified => None,
    };
    Some((scope.filter(|_| belongs), fold_key_case(&identity)))
}

/// Returns the text of a NuGet manifest's only `version` element, or `None` when the manifest has none, several, or one this reading cannot take at face value.
///
/// Comments and processing instructions are skipped, and character data is skipped outside the `version` element.
/// A `version` element holding character data or another element, a prefixed `version` element, a document type declaration, a tag left open, or elements that do not nest properly make the result `None`.
/// The manifest is read in one pass, so its length bounds the work.
fn nuspec_version(nuspec: &str) -> Option<String> {
    let mut found = None;
    let mut text: Option<String> = None;
    // The elements open at this point, so that a manifest cut short or closing the wrong element declares nothing.
    let mut open: Vec<&str> = Vec::new();
    let mut rest = nuspec;
    while let Some(start) = rest.find('<') {
        if let Some(text) = &mut text {
            text.push_str(&rest[..start]);
        }
        let tag = &rest[start..];
        // A terminator counts only after its whole opener, so `<!-->` does not close itself.
        let past = |open: &str, close: &str| tag[open.len()..].find(close).map(|end| open.len() + end + close.len());
        let consumed = if tag.starts_with("<!--") {
            past("<!--", "-->")?
        } else if tag.starts_with("<![CDATA[") {
            if text.is_some() {
                return None;
            }
            past("<![CDATA[", "]]>")?
        } else if tag.starts_with("<?") {
            past("<?", "?>")?
        } else if tag.starts_with("<!") {
            return None;
        } else {
            // A `>` inside a quoted attribute value does not end the tag.
            let mut quote = None;
            let end = tag.char_indices().find_map(|(index, character)| {
                match (quote, character) {
                    (None, '"' | '\'') => quote = Some(character),
                    (Some(open), _) if open == character => quote = None,
                    (None, '>') => return Some(index),
                    _ => {}
                }
                None
            })?;
            let inner = &tag[1..end];
            let (closing, body) = match inner.strip_prefix('/') {
                Some(body) => (true, body),
                None => (false, inner),
            };
            let name = body
                .split(|character: char| character.is_whitespace() || character == '/')
                .next()?;
            let self_closing = !closing && body.trim_end().ends_with('/');
            if closing {
                if body.trim_end() != name || open.pop()? != name {
                    return None;
                }
            } else if !self_closing {
                open.push(name);
            }
            let is_version = name == "version" || name.ends_with(":version");
            if is_version && name != "version" {
                return None;
            }
            match (is_version, closing, text.take()) {
                (true, true, Some(version)) => found = Some(version.trim().to_owned()),
                (true, false, None) if found.is_none() && !self_closing => text = Some(String::new()),
                (false, _, None) => {}
                _ => return None,
            }
            end + 1
        };
        rest = &tag[consumed..];
    }
    (open.is_empty() && text.is_none()).then_some(found).flatten()
}

/// Returns whether the directory `relative` below the checked directory holds the metadata of `id` at `version`, as the [Python packaging specification "Recording installed projects"][spec] records it.
///
/// The metadata directory is named after the normalized name, where each run of `-`, `_` and `.` becomes one `_` and letters are lowercase, or after the name with each `-` replaced by `_`.
/// Its `METADATA` header names fields case-insensitively, and a header that gives the name or version twice declares neither.
///
/// [spec]: https://packaging.python.org/en/latest/specifications/recording-installed-packages/
fn holds_distribution(installations: &mut dyn Installations, relative: &[&str], id: &str, version: &str) -> bool {
    // The package ID is normalized once, because a manifest may repeat its header many times.
    let wanted = distribution_name(id);
    let directories = [
        format!("{wanted}-{version}.dist-info"),
        format!("{}-{version}.dist-info", id.replace('-', "_")),
    ];
    return directories.iter().any(|directory| {
        let path: Vec<&str> = relative
            .iter()
            .copied()
            .chain([directory.as_str(), "METADATA"])
            .collect();
        installations.read(&path).is_some_and(|metadata| {
            let mut names = 0;
            let mut versions = 0;
            let mut name_matches = false;
            let mut version_matches = false;
            for line in metadata.lines().take_while(|line| !line.is_empty()) {
                if let Some(value) = field(line, "Name") {
                    names += 1;
                    name_matches = distribution_name(value) == wanted;
                } else if let Some(value) = field(line, "Version") {
                    versions += 1;
                    version_matches = value == version;
                }
            }
            names == 1 && versions == 1 && name_matches && version_matches
        })
    });

    fn field<'a>(line: &'a str, name: &str) -> Option<&'a str> {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case(name).then(|| value.trim())
    }
}

/// Returns a Python distribution's normalized name, where each run of `-`, `_` and `.` becomes one `_` and letters are lowercase.
fn distribution_name(id: &str) -> String {
    let mut normalized = String::new();
    for character in id.chars() {
        if matches!(character, '-' | '_' | '.') {
            if !normalized.ends_with('_') {
                normalized.push('_');
            }
        } else {
            normalized.push(character.to_ascii_lowercase());
        }
    }
    normalized
}

/// Folds a registry key name's case so that any two names the registry treats as one fold alike.
///
/// The registry maps each character to a single uppercase character.
/// Full Unicode uppercasing maps every such pair alike too, and also merges a few names the registry keeps apart, such as `ß` and `SS`.
/// Merging more names only turns a proven row unknown, while merging fewer could let two rows claim one installation.
fn fold_key_case(key: &str) -> String {
    key.to_uppercase()
}

/// Returns whether `name` is a nonempty name with no backslash and no NUL.
fn is_plain(name: &str) -> bool {
    !name.is_empty() && !name.contains(['\\', '\0'])
}

/// Returns whether `key` can name an uninstall entry directly below the uninstall key.
fn is_entry_key(key: &str) -> bool {
    // A separator would name a key below the uninstall entry, and a NUL would end the key name early.
    is_plain(key) && key.chars().count() <= MAX_KEY_NAME_CHARS
}

/// Returns the installation a WinGet package ID names in any case, when it is WinGet's local ID for an uninstall entry or MSIX package.
///
/// The ID's leading components compare after full Unicode uppercasing, as package IDs do in §inventory, while the name is checked as sent, because uppercasing can lengthen it.
fn package_id_named(id: &str) -> Option<Named<'_>> {
    let mut parts = id.splitn(4, '\\');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(msix), Some(full_name), None, None) if msix.to_uppercase() == "MSIX" => {
            is_plain(full_name).then_some(Named::Msix(full_name))
        }
        (Some(arp), Some(hive), Some(architecture), Some(key)) if arp.to_uppercase() == "ARP" && is_entry_key(key) => {
            let view = match architecture.to_uppercase().as_str() {
                "X64" | "ARM64" => View::Wide,
                "X86" => View::Narrow,
                _ => return None,
            };
            match hive.to_uppercase().as_str() {
                "MACHINE" => Some(Named::Machine(view, key)),
                "USER" => Some(Named::User(key)),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Classifies the rows of `packages` from what the Agent reads on this device for the user `user_sid` logged on to session `session_id`, starting no folder lookup after `deadline`.
// UNTESTED: When `MachineRegistryTrust::establish` fails, no row is `MACHINE`, because legacy application compatibility mode lets Remote Desktop users write machine uninstall entries.
// When the MSIX package manager cannot be created, no MSIX row is `USER`.
// When the Windows Installer registrations change before every row is checked, no row keeps a proven scope.
// Tests use a fake for these and cannot reach the failures; check that `machine_entry` and `msix_registered` still fail closed when changing this function.
#[cfg(windows)]
pub(super) fn classify_device_rows(
    user_sid: &win_api_wrappers::identity::sid::Sid,
    session_id: u32,
    deadline: std::time::Instant,
    packages: &mut [InstalledPackage],
    evidence: &[Evidence],
) {
    let trust = now_package_broker::MachineRegistryTrust::establish()
        .inspect_err(|error| {
            warn!(
                error = format!("{error:#}"),
                "Cannot trust machine registry keys; no package reports a machine scope, and no install folder proves a scope"
            );
        })
        .ok();
    let msix = windows::Management::Deployment::PackageManager::new()
        .inspect_err(|error| warn!(%error, "Cannot query MSIX packages; no MSIX package reports a user scope"))
        .ok();
    let trust_profiles = trust.as_ref().and_then(super::windows_installer::Profiles::read);
    if trust.is_some() && trust_profiles.is_none() {
        warn!("Cannot read the profile list; no machine uninstall entry outside Windows Installer reports a scope");
    }
    let registrations = super::windows_installer::Registrations::read();
    if registrations.is_none() {
        warn!(
            "Cannot read Windows Installer registrations; no machine uninstall entry of a Windows Installer product reports a scope"
        );
    }
    let session_user = now_package_broker::executor::SessionUser::new(session_id, user_sid)
        .inspect_err(|error| {
            warn!(
                error = format!("{error:#}"),
                "Cannot act as the target user; no install folder proves a scope"
            );
        })
        .ok();
    let user_sid = user_sid.to_string();
    let mut installations = DeviceInstallations {
        trust,
        registrations,
        entry_profiles: trust_profiles,
        user_sid: &user_sid,
        msix,
        session_user,
        deadline,
        directory: None,
    };
    classify_rows_if_unchanged(&mut installations, &user_sid, packages, evidence, |installations| {
        // Legacy application compatibility mode turned on, or a registration added after the SIDs were listed, could have let a proof rest on state a user wrote or on a missed registration.
        if now_package_broker::MachineRegistryTrust::establish().is_err() {
            warn!("Machine registry keys are not trusted after the inventory; every package reports an unknown scope");
            return false;
        }
        let current = installations
            .registrations
            .as_ref()
            .is_none_or(|registrations| registrations.are_current())
            && installations
                .entry_profiles
                .as_ref()
                .is_none_or(|profiles| profiles.are_current());
        if !current {
            warn!(
                "Windows Installer registrations or the profile list changed during the inventory; every package reports an unknown scope"
            );
        }
        current
    });
}

#[cfg(windows)]
struct DeviceInstallations<'a> {
    trust: Option<now_package_broker::MachineRegistryTrust>,
    /// The accounts Windows Installer registers products for, or `None` when they could not be read.
    registrations: Option<super::windows_installer::Registrations>,
    /// The profile directories install locations recorded in machine uninstall entries must lie outside, or `None` when they could not be read.
    entry_profiles: Option<super::windows_installer::Profiles>,
    user_sid: &'a str,
    msix: Option<windows::Management::Deployment::PackageManager>,
    /// Opens the paths UniGetUI names with the target user's rights, never the Agent's.
    session_user: Option<now_package_broker::executor::SessionUser>,
    /// The time after which no folder lookup starts, because the request no longer waits for it.
    deadline: std::time::Instant,
    /// The directory `contains` and `read` look below.
    directory: Option<CheckedDirectory>,
}

#[cfg(windows)]
enum CheckedDirectory {
    /// A directory in the target user's profile, opened by its final path with that user's rights.
    User(std::path::PathBuf),
    /// A verified machine directory, held open with its ancestors.
    Machine(now_package_broker::MachineDirectory),
}

#[cfg(windows)]
impl DeviceInstallations<'_> {
    /// Runs `lookup` with the target user's rights, returning `None` when the Agent cannot act as that user or the deadline has passed.
    fn as_user<T>(&self, mut lookup: impl FnMut() -> Option<T>) -> Option<T> {
        if self.deadline <= std::time::Instant::now() {
            return None;
        }
        let session_user = self.session_user.as_ref()?;
        let mut found = None;
        if let Err(error) = session_user.run(&mut || found = lookup()) {
            trace!(
                error = format!("{error:#}"),
                "Cannot act as the target user for an install folder lookup"
            );
            return None;
        }
        found
    }
}

#[cfg(windows)]
const UNINSTALL_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall";

// UNTESTED: Machine entries are read from `HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall\<key>` in the requested view and pass the trusted-writer check on the same handle they are read from.
// User entries are read from the same path in the target user's hive, and MSIX packages from the registrations of the target user.
// No registry link is followed at any level, because a link in the user's hive could lead to a machine entry or another user's hive.
// A directory UniGetUI names is resolved only while impersonating the target user, because a link it crosses could lead to a remote share that would authenticate the machine account.
// A machine directory is then verified as SYSTEM from its volume path, one directory at a time without following a link, with every directory held open so none can be swapped, and the files below it are read the same way.
// Tests run without the SeTcb privilege impersonation needs, so they never reach the directory lookups.
// A different path, view, hive, handle or a followed link could let a row match an entry its user can write, or another user's installation.
// Check the paths and views against WinGet's `ARPHelper::GetARPKey` when changing this implementation.
#[cfg(windows)]
impl Installations for DeviceInstallations<'_> {
    fn machine_entry(&mut self, view: View, key: &str) -> Option<MachineEntry> {
        use windows::Win32::Foundation::ERROR_FILE_NOT_FOUND;
        use windows::Win32::System::Registry::{HKEY, KEY_WOW64_32KEY, KEY_WOW64_64KEY};

        let trust = self.trust.as_ref()?;
        let access = match view {
            View::Wide => KEY_WOW64_64KEY.0,
            View::Narrow => KEY_WOW64_32KEY.0,
        };
        let entry = open_without_links(
            windows_registry::LOCAL_MACHINE,
            &format!(r"{UNINSTALL_KEY}\{key}"),
            access,
        )?;

        let read = || {
            let windows_installer = match entry.get_type("WindowsInstaller") {
                Ok(_) => true,
                Err(error) if error.code() == ERROR_FILE_NOT_FOUND.to_hresult() => false,
                Err(_) => return None,
            };
            Some((
                reg_sz(&entry, "DisplayName")?,
                reg_sz(&entry, "DisplayVersion")?,
                windows_installer,
                reg_sz(&entry, "InstallLocation"),
            ))
        };
        // SAFETY: `entry` is an open registry key handle, and `KEY_READ` includes `READ_CONTROL`.
        let check = || unsafe { trust.verify_key(HKEY(entry.as_raw()), "machine uninstall entry") }.is_ok();
        let (name, version, windows_installer, install_location) = read_unchanged(read, check)?;
        // The location is compared as written, so it must also name its directory without a link, junction, mount point or drive alias that could lead into a profile.
        // Only an entry outside Windows Installer needs it, and the check opens every directory on the way.
        let outside_profiles = !windows_installer
            && install_location.as_deref().is_some_and(|location| {
                self.entry_profiles
                    .as_ref()
                    .is_some_and(|profiles| profiles.exclude(location))
                    && super::windows_installer::plain_install_location(location).is_some_and(|location| {
                        now_package_broker::is_unaliased_directory(std::path::Path::new(location))
                    })
            });
        let owner = super::windows_installer::read_entry_owner(
            trust,
            self.registrations.as_ref(),
            key,
            windows_installer,
            outside_profiles,
        );
        Some(MachineEntry { name, version, owner })
    }

    fn user_entry(&mut self, key: &str) -> Option<String> {
        use windows::Win32::System::Registry::KEY_WOW64_64KEY;

        // The hive root is the loaded hive itself; a user can create links only below it.
        let hive = windows_registry::USERS
            .options()
            .read()
            .access(KEY_WOW64_64KEY.0)
            .open(self.user_sid)
            .ok()?;
        let key = open_without_links(&hive, &format!(r"{UNINSTALL_KEY}\{key}"), KEY_WOW64_64KEY.0)?;
        reg_sz(&key, "DisplayVersion")
    }

    fn msix_registered(&mut self, family_name: &str, full_name: &str) -> bool {
        use windows::core::HSTRING;

        let Some(msix) = &self.msix else {
            return false;
        };
        let Ok(packages) = msix
            .FindPackagesByUserSecurityIdPackageFamilyName(&HSTRING::from(self.user_sid), &HSTRING::from(family_name))
        else {
            return false;
        };
        let Ok(packages) = packages.First() else {
            return false;
        };
        packages.into_iter().any(|package| {
            package
                .Id()
                .and_then(|id| Ok((id.FullName()?, id.FamilyName()?)))
                .is_ok_and(|(full, family)| {
                    full.to_string_lossy().eq_ignore_ascii_case(full_name)
                        && family.to_string_lossy().eq_ignore_ascii_case(family_name)
                })
        })
    }

    fn directory(&mut self, path: &str) -> Option<(DirectoryOwner, String)> {
        self.directory = None;
        if self.deadline <= std::time::Instant::now() {
            return None;
        }
        // A machine directory's trust and the profile list both rest on registry keys that legacy application compatibility mode lets users write.
        self.trust.as_ref()?;
        // Without the profile list no folder can prove a scope, so the path is not even resolved.
        self.entry_profiles.as_ref()?;
        let resolved = self.as_user(|| now_package_broker::resolve_directory(std::path::Path::new(path)).ok())?;
        let final_path = resolved.path.to_str()?.to_owned();

        // Profile directories are compared as written: resolving them as SYSTEM could follow a link to a remote share, and as the user could follow a drive letter that user redefined.
        // A folder in a profile reached through a link is then outside every profile, and only a manager's shared directory can prove it machine-wide.
        // UNTESTED: A folder inside another account's profile is never the target's, even when it is also inside the target's profile, and SIDs compare ignoring ASCII case as SID strings do.
        // Tests use a fake for this decision; check both when changing this loop, because getting either wrong would let a folder in another account's profile prove `USER`.
        let profiles = self.entry_profiles.as_ref()?;
        let mut target = false;
        let mut other = false;
        for (sid, directory) in profiles.accounts() {
            if now_package_broker::path_within(&resolved.path, directory) {
                if sid.eq_ignore_ascii_case(self.user_sid) {
                    target = true;
                } else {
                    other = true;
                }
            }
        }
        // A folder the Agent cannot verify still names its installation, so that another row naming it proves nothing either.
        if other {
            return Some((DirectoryOwner::Unverified, final_path));
        }
        if target {
            self.directory = Some(CheckedDirectory::User(resolved.path));
            return Some((DirectoryOwner::TargetUser, final_path));
        }

        if self.deadline <= std::time::Instant::now() {
            return Some((DirectoryOwner::Unverified, final_path));
        }
        // The volume path holds no drive letter a user could redefine, and every directory on it is opened without following a link.
        let Ok(machine) = now_package_broker::open_machine_directory(&resolved.volume_path) else {
            return Some((DirectoryOwner::Unverified, final_path));
        };
        self.directory = Some(CheckedDirectory::Machine(machine));
        Some((DirectoryOwner::Machine, final_path))
    }

    fn contains(&mut self, relative: &[&str], file: bool) -> bool {
        if self.deadline <= std::time::Instant::now() {
            return false;
        }
        match &self.directory {
            Some(CheckedDirectory::Machine(directory)) => directory.contains(relative, file),
            Some(CheckedDirectory::User(directory)) => self
                .as_user(|| now_package_broker::open_user_entry(directory, relative, file).ok())
                .is_some(),
            None => false,
        }
    }

    fn read(&mut self, relative: &[&str]) -> Option<String> {
        const MAX_METADATA_BYTES: u64 = 1 << 20;

        if self.deadline <= std::time::Instant::now() {
            return None;
        }
        let content = match &self.directory {
            Some(CheckedDirectory::Machine(directory)) => directory.read(relative, MAX_METADATA_BYTES).ok()?,
            Some(CheckedDirectory::User(directory)) => self.as_user(|| {
                use std::io::Read as _;

                let file = now_package_broker::open_user_entry(directory, relative, true).ok()?;
                let mut content = Vec::new();
                file.take(MAX_METADATA_BYTES + 1).read_to_end(&mut content).ok()?;
                (u64::try_from(content.len()).ok()? <= MAX_METADATA_BYTES).then_some(content)
            })?,
            None => return None,
        };
        String::from_utf8(content).ok()
    }

    // UNTESTED: The roots are Scoop's global `apps` (`SCOOP_GLOBAL`, `%ProgramData%\scoop` only when it is unset), Chocolatey's `lib` (`ChocolateyInstall`, `%ProgramData%\chocolatey` only when it is unset), the two module directories of every user that Windows PowerShell searches by default, and those two plus PowerShell 7's two for `pwsh`, expanded from the Agent's environment, which holds the machine's variables.
    // Tests use a fake for this check; a wrong root or a prefix match instead of equality would let an application's private copy prove `MACHINE`, so check each root against its manager's documentation when changing it.
    fn is_machine_root(&mut self, manager: &str, directory: &str) -> bool {
        // A manager uses its default root only when the variable that moves it is not set.
        let configured = |variable: &str, root: &'static str, default: &'static str| {
            if std::env::var_os(variable).is_some() {
                root
            } else {
                default
            }
        };
        let roots: &[&str] = match manager {
            "scoop" => &[configured(
                "SCOOP_GLOBAL",
                r"%SCOOP_GLOBAL%\apps",
                r"%ProgramData%\scoop\apps",
            )],
            "chocolatey" => &[configured(
                "ChocolateyInstall",
                r"%ChocolateyInstall%\lib",
                r"%ProgramData%\chocolatey\lib",
            )],
            "winps" => &[
                r"%ProgramFiles%\WindowsPowerShell\Modules",
                r"%SystemRoot%\System32\WindowsPowerShell\v1.0\Modules",
            ],
            "pwsh" => &[
                r"%ProgramFiles%\WindowsPowerShell\Modules",
                r"%SystemRoot%\System32\WindowsPowerShell\v1.0\Modules",
                r"%ProgramFiles%\PowerShell\Modules",
                r"%ProgramFiles%\PowerShell\7\Modules",
            ],
            _ => &[],
        };
        let directory = std::path::Path::new(directory);
        roots.iter().any(|root| {
            super::windows_installer::expand_environment(&windows_registry::HSTRING::from(*root)).is_some_and(|root| {
                // A variable ending in `\` doubles the separator; components compare lexically, without resolving links.
                let root: std::path::PathBuf = root.components().collect();
                now_package_broker::path_within(directory, &root) && now_package_broker::path_within(&root, directory)
            })
        })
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
        // A key opened with `REG_OPTION_OPEN_LINK` is a link when it holds its target as a `REG_LINK` value.
        // A failed query cannot rule out a link.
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

/// Returns a `REG_SZ` value that is valid UTF-16 and at most `MAX_VALUE_UNITS` UTF-16 units long, without its trailing NULs.
///
/// The value is read into a buffer of that size, because the target user can write values of any size in their own hive.
#[cfg(windows)]
fn reg_sz(key: &windows_registry::Key, name: &str) -> Option<String> {
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::Registry::{HKEY, REG_SZ, REG_VALUE_TYPE, RegQueryValueExW};
    use windows::core::HSTRING;

    const MAX_VALUE_UNITS: usize = 2048;

    let mut buffer = [0u16; MAX_VALUE_UNITS];
    let mut kind = REG_VALUE_TYPE::default();
    let mut size = u32::try_from(size_of_val(&buffer)).expect("the buffer size fits in u32");
    // SAFETY: `key` is an open registry key, the name outlives the call, `buffer` holds `size` writable bytes, and `kind` and `size` are live out variables.
    let status = unsafe {
        RegQueryValueExW(
            HKEY(key.as_raw()),
            &HSTRING::from(name),
            None,
            Some(&mut kind),
            Some(buffer.as_mut_ptr().cast()),
            Some(&mut size),
        )
    };
    // A larger value fails with `ERROR_MORE_DATA` without being read.
    if status != ERROR_SUCCESS || kind != REG_SZ {
        return None;
    }
    // A string is whole UTF-16 units, so an odd byte count is malformed data rather than a string to truncate.
    let size = usize::try_from(size).ok()?;
    if size % 2 != 0 {
        return None;
    }
    let units = buffer.get(..size / 2)?;
    let end = units.iter().rposition(|unit| *unit != 0).map_or(0, |last| last + 1);
    String::from_utf16(&units[..end]).ok()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const KEY_ID: &str = r"ARP\Machine\X64\{11111111-2222-3333-4444-555555555555}";
    const KEY: &str = "{11111111-2222-3333-4444-555555555555}";
    const MSIX_FAMILY: &str = "Example.App_abcdefghijklm";
    const MSIX_FULL: &str = "Example.App_1.2.3.0_x64__abcdefghijklm";
    const TARGET_SID: &str = "S-1-5-21-1-2-3-1001";

    /// Trusted installations, recording every lookup.
    #[derive(Default)]
    struct Fake {
        machine: Vec<(View, &'static str, &'static str, &'static str)>,
        /// Owners of machine entries that do not belong to the machine.
        owners: Vec<(&'static str, EntryOwner)>,
        user: Vec<(&'static str, &'static str)>,
        msix: Vec<(&'static str, &'static str)>,
        /// Directories by requested path: owner and final path.
        directories: Vec<(&'static str, DirectoryOwner, &'static str)>,
        /// Files below the directories, by full path, with their content.
        files: Vec<(&'static str, &'static str)>,
        /// Directories below the directories, by full path.
        subdirectories: Vec<&'static str>,
        current: Option<String>,
        lookups: usize,
        /// Content checks below a directory.
        contents: usize,
    }

    impl Fake {
        fn below(&self, relative: &[&str]) -> Option<String> {
            Some(format!(r"{}\{}", self.current.as_ref()?, relative.join(r"\")))
        }
    }

    impl Installations for Fake {
        fn machine_entry(&mut self, view: View, key: &str) -> Option<MachineEntry> {
            self.lookups += 1;
            let entry = self.machine.iter().find(|entry| (entry.0, entry.1) == (view, key))?;
            let owner = self
                .owners
                .iter()
                .find(|owner| owner.0 == key)
                .map_or(EntryOwner::Machine, |owner| owner.1.clone());
            Some(MachineEntry {
                name: entry.2.to_owned(),
                version: entry.3.to_owned(),
                owner,
            })
        }

        fn user_entry(&mut self, key: &str) -> Option<String> {
            self.lookups += 1;
            self.user
                .iter()
                .find(|entry| entry.0 == key)
                .map(|entry| entry.1.to_owned())
        }

        fn msix_registered(&mut self, family_name: &str, full_name: &str) -> bool {
            self.lookups += 1;
            self.msix.contains(&(family_name, full_name))
        }

        fn directory(&mut self, path: &str) -> Option<(DirectoryOwner, String)> {
            self.lookups += 1;
            let found = self
                .directories
                .iter()
                .find(|directory| directory.0 == path)
                .map(|directory| (directory.1, directory.2.to_owned()));
            self.current = found.as_ref().map(|(_, final_path)| final_path.clone());
            found
        }

        fn contains(&mut self, relative: &[&str], file: bool) -> bool {
            self.contents += 1;
            let Some(path) = self.below(relative) else {
                return false;
            };
            if file {
                self.files.iter().any(|entry| entry.0.eq_ignore_ascii_case(&path))
            } else {
                self.subdirectories
                    .iter()
                    .any(|entry| entry.eq_ignore_ascii_case(&path))
            }
        }

        fn read(&mut self, relative: &[&str]) -> Option<String> {
            self.contents += 1;
            let path = self.below(relative)?;
            self.files
                .iter()
                .find(|entry| entry.0.eq_ignore_ascii_case(&path))
                .map(|entry| entry.1.to_owned())
        }

        fn is_machine_root(&mut self, manager: &str, directory: &str) -> bool {
            let root = match manager {
                "scoop" => r"C:\ProgramData\scoop\apps",
                "chocolatey" => r"C:\ProgramData\chocolatey\lib",
                "winps" | "pwsh" => r"C:\Program Files\WindowsPowerShell\Modules",
                _ => return false,
            };
            directory.eq_ignore_ascii_case(root)
        }
    }

    fn row(manager: &str, id: &str, name: &str, version: &str) -> InstalledPackage {
        InstalledPackage {
            manager: manager.to_owned(),
            source: "winget".to_owned(),
            source_name: String::new(),
            id: id.to_owned(),
            name: name.to_owned(),
            version: version.to_owned(),
            available_version: String::new(),
            scope: "UNKNOWN".to_owned(),
            reported_scope: String::new(),
        }
    }

    fn winget_row(id: &str, name: &str, version: &str) -> InstalledPackage {
        row("winget", id, name, version)
    }

    fn with(entry: InstalledEntry) -> Evidence {
        Evidence {
            installed_entry: Some(entry),
            install_location: None,
        }
    }

    fn at(location: &str) -> Evidence {
        Evidence {
            installed_entry: None,
            install_location: Some(location.to_owned()),
        }
    }

    fn machine_arp(key: &str) -> InstalledEntry {
        InstalledEntry::MachineArp {
            view: View::Wide,
            key: key.to_owned(),
        }
    }

    fn classify(installations: &mut Fake, rows: Vec<(InstalledPackage, Evidence)>) -> Vec<String> {
        let (mut packages, evidence): (Vec<_>, Vec<_>) = rows.into_iter().unzip();
        classify_rows(installations, TARGET_SID, &mut packages, &evidence);
        packages.into_iter().map(|package| package.scope).collect()
    }

    fn no_evidence(rows: Vec<InstalledPackage>) -> Vec<(InstalledPackage, Evidence)> {
        rows.into_iter().map(|row| (row, Evidence::default())).collect()
    }

    #[test]
    fn machine_entry_windows_installer_installed_for_one_user_proves_only_that_user() {
        // oracle: reference a per-user Microsoft Teams Meeting Add-in has WinGet ID `ARP\Machine\X64\{A7AB73A3-CB10-4AA5-9D38-6AEFFBDE4C91}` and an administrator-only uninstall key under `HKLM`, registered under `Installer\UserData\<user SID>\Products`
        for (owner, expected) in [
            (EntryOwner::User(TARGET_SID.to_ascii_lowercase()), "USER"),
            (EntryOwner::User("S-1-5-21-1-2-3-1002".to_owned()), "UNKNOWN"),
            (EntryOwner::Unknown, "UNKNOWN"),
        ] {
            let mut installations = Fake {
                machine: vec![(View::Wide, KEY, "Example App", "1.2.3")],
                owners: vec![(KEY, owner.clone())],
                ..Default::default()
            };
            let rows = [
                (winget_row(KEY_ID, "Example App", "1.2.3"), Evidence::default()),
                (winget_row("Example.App", "Example", "1.2.3"), with(machine_arp(KEY))),
            ];

            for row in rows {
                assert_eq!(classify(&mut installations, vec![row]), [expected], "{owner:?}");
            }
        }
    }

    #[test]
    fn values_read_while_an_entry_changes_prove_nothing() {
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §inventory
        let mut reads = [("A", "1"), ("B", "1")].into_iter();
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
            let mut installations = Fake {
                machine: vec![(View::Wide, KEY, "Example App", "1.2.3")],
                ..Default::default()
            };
            let mut packages = vec![winget_row(KEY_ID, "Example App", "1.2.3")];
            classify_rows_if_unchanged(&mut installations, TARGET_SID, &mut packages, &[], |_: &Fake| unchanged);
            assert_eq!(packages[0].scope, expected);
        }
    }

    #[test]
    fn installed_entry_selects_the_registry_view_it_names() {
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §registration
        let mut installations = Fake {
            machine: vec![(View::Narrow, "Example", "Example", "1.0")],
            ..Default::default()
        };
        let narrow = InstalledEntry::MachineArp {
            view: View::Narrow,
            key: "Example".to_owned(),
        };
        let rows = vec![
            (winget_row("Example.Narrow", "Example", "1.0"), with(narrow)),
            (
                winget_row("Example.Wide", "Example", "1.0"),
                with(machine_arp("Example")),
            ),
        ];

        assert_eq!(classify(&mut installations, rows), ["MACHINE", "UNKNOWN"]);
    }

    #[cfg(windows)]
    #[test]
    fn registry_strings_longer_than_the_read_buffer_or_of_odd_length_are_refused() {
        // oracle: reference RegQueryValueExW fails with ERROR_MORE_DATA without filling a buffer too small for the value, https://learn.microsoft.com/windows/win32/api/winreg/nf-winreg-regqueryvalueexw
        let path = format!(r"Software\DevolutionsAgentRegSzTest-{}", std::process::id());
        let key = windows_registry::CURRENT_USER.create(&path).expect("create key");
        key.set_string("Short", "1.2.3").expect("set value");
        key.set_string("Long", "9".repeat(100_000)).expect("set value");
        key.set_u32("Number", 1).expect("set value");
        let odd: Vec<u8> = "1.2.3"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .chain([0x41])
            .collect();
        // SAFETY: `key` is an open registry key, and the name and data outlive the call.
        let status = unsafe {
            windows::Win32::System::Registry::RegSetValueExW(
                windows::Win32::System::Registry::HKEY(key.as_raw()),
                windows::core::w!("Odd"),
                None,
                windows::Win32::System::Registry::REG_SZ,
                Some(&odd),
            )
        };
        assert_eq!(status, windows::Win32::Foundation::ERROR_SUCCESS);

        let short = reg_sz(&key, "Short");
        let long = reg_sz(&key, "Long");
        let number = reg_sz(&key, "Number");
        let odd = reg_sz(&key, "Odd");
        drop(key);
        let _ = windows_registry::CURRENT_USER.remove_tree(&path);

        assert_eq!(short.as_deref(), Some("1.2.3"));
        assert_eq!(long, None);
        assert_eq!(number, None);
        assert_eq!(odd, None);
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
    fn matching_machine_entry_proves_machine_scope() {
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §inventory
        let mut installations = Fake {
            machine: vec![(View::Wide, KEY, "Example App", "1.2.3")],
            ..Default::default()
        };

        let scopes = classify(
            &mut installations,
            no_evidence(vec![winget_row(KEY_ID, "Example App", "1.2.3")]),
        );

        assert_eq!(scopes, ["MACHINE"]);
    }

    #[test]
    fn architectures_select_the_registry_view_winget_reads() {
        // oracle: reference microsoft/winget-cli@05e9d6984607c27b283ba5972d361534d493e1ac:src/AppInstallerRepositoryCore/Microsoft/ARPHelper.cpp ARPHelper::GetARPKey opens X86 machine entries in the 32-bit view
        let mut installations = Fake {
            machine: vec![
                (View::Narrow, "Narrow", "Narrow App", "1"),
                (View::Wide, "Wide", "Wide App", "1"),
            ],
            ..Default::default()
        };
        let rows = vec![
            winget_row(r"ARP\Machine\X86\Narrow", "Narrow App", "1"),
            winget_row(r"ARP\Machine\Arm64\Wide", "Wide App", "1"),
            winget_row(r"ARP\Machine\X64\Narrow", "Narrow App", "1"),
        ];

        assert_eq!(
            classify(&mut installations, no_evidence(rows)),
            ["MACHINE", "MACHINE", "UNKNOWN"]
        );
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

        assert_eq!(
            classify(&mut Fake::default(), no_evidence(vec![forged, label_only])),
            ["UNKNOWN"; 2]
        );
    }

    #[test]
    fn entry_with_another_name_or_version_stays_unknown() {
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §inventory
        let mut installations = Fake {
            machine: vec![(View::Wide, KEY, "Example App", "1.2.3")],
            ..Default::default()
        };

        for row in [
            winget_row(KEY_ID, "Example App", "1.2"),
            winget_row(KEY_ID, "example app", "1.2.3"),
        ] {
            installations.lookups = 0;
            assert_eq!(classify(&mut installations, no_evidence(vec![row])), ["UNKNOWN"]);
            assert_eq!(installations.lookups, 1);
        }
    }

    #[test]
    fn catalog_and_per_user_ids_without_evidence_are_never_looked_up() {
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §inventory
        let rows = vec![
            winget_row("Example.App", "Example App", "1.2.3"),
            winget_row(r"ARP\User\X64\Example", "Example App", "1.2.3"),
            winget_row(r"MSIX\Example_1.2.3_x64__abcdefghijklm", "Example App", "1.2.3"),
            winget_row(r"ARP\Machine\Arm\Example", "Example App", "1.2.3"),
            winget_row(r"ARP\Machine\X64\Example\Nested", "Example App", "1.2.3"),
            winget_row(r"ARP\Machine\X64\", "Example App", "1.2.3"),
        ];
        let mut installations = Fake::default();

        assert_eq!(classify(&mut installations, no_evidence(rows)), ["UNKNOWN"; 6]);
        assert_eq!(installations.lookups, 0);
    }

    #[test]
    fn duplicated_package_id_or_other_manager_stays_unknown() {
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §inventory
        let mut installations = Fake {
            machine: vec![(View::Wide, KEY, "Example App", "1.2.3")],
            ..Default::default()
        };
        let duplicates = vec![
            winget_row(KEY_ID, "Example App", "1.2.3"),
            winget_row(KEY_ID, "Example App", "1.2.3"),
        ];
        assert_eq!(classify(&mut installations, no_evidence(duplicates)), ["UNKNOWN"; 2]);

        let other_manager = vec![row("chocolatey", KEY_ID, "Example App", "1.2.3")];
        assert_eq!(classify(&mut installations, no_evidence(other_manager)), ["UNKNOWN"]);
    }

    #[test]
    fn catalog_row_is_proven_from_its_installed_entry_by_version() {
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §inventory
        let mut installations = Fake {
            machine: vec![(View::Wide, "Git_is1", "Git", "2.47.0")],
            user: vec![("{771F}_is1", "1.140.0")],
            msix: vec![(MSIX_FAMILY, MSIX_FULL)],
            ..Default::default()
        };
        let rows = vec![
            (
                winget_row("Git.Git", "Git for Windows", "2.47.0"),
                with(machine_arp("Git_is1")),
            ),
            (
                winget_row("Microsoft.VisualStudioCode", "Visual Studio Code", "1.140.0"),
                with(InstalledEntry::UserArp {
                    key: "{771F}_is1".to_owned(),
                }),
            ),
            (
                winget_row("9EXAMPLE", "Example App", "1.2.3.0"),
                with(InstalledEntry::Msix {
                    family_name: MSIX_FAMILY.to_owned(),
                    full_name: MSIX_FULL.to_owned(),
                }),
            ),
        ];

        assert_eq!(classify(&mut installations, rows), ["MACHINE", "USER", "USER"]);
    }

    #[test]
    fn installed_entry_that_disagrees_with_the_device_stays_unknown() {
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §inventory
        let mut installations = Fake {
            machine: vec![(View::Wide, "Git_is1", "Git", "2.47.0")],
            user: vec![("{771F}_is1", "1.140.0")],
            msix: vec![(MSIX_FAMILY, MSIX_FULL)],
            ..Default::default()
        };
        let rows = vec![
            // Another version than the entry records.
            (winget_row("Git.Git", "Git", "2.46.0"), with(machine_arp("Git_is1"))),
            // A machine entry claimed in the user's hive.
            (
                winget_row("Git.Git.User", "Git", "2.47.0"),
                with(InstalledEntry::UserArp {
                    key: "Git_is1".to_owned(),
                }),
            ),
            // A user entry claimed under HKLM.
            (
                winget_row("Microsoft.VisualStudioCode", "Visual Studio Code", "1.140.0"),
                with(machine_arp("{771F}_is1")),
            ),
            // An MSIX package with another version than its full name.
            (
                winget_row("9EXAMPLE", "Example App", "1.2.4.0"),
                with(InstalledEntry::Msix {
                    family_name: MSIX_FAMILY.to_owned(),
                    full_name: MSIX_FULL.to_owned(),
                }),
            ),
            // An MSIX package not registered for the user.
            (
                winget_row("9OTHER", "Other App", "1.0.0.0"),
                with(InstalledEntry::Msix {
                    family_name: "Other.App_abcdefghijklm".to_owned(),
                    full_name: "Other.App_1.0.0.0_x64__abcdefghijklm".to_owned(),
                }),
            ),
        ];

        assert_eq!(classify(&mut installations, rows), ["UNKNOWN"; 5]);
    }

    #[test]
    fn shared_installed_entry_or_other_manager_proves_nothing() {
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §inventory
        let mut installations = Fake {
            machine: vec![(View::Wide, "Git_is1", "Git", "2.47.0")],
            ..Default::default()
        };
        let shared = vec![
            (winget_row("Git.Git", "Git", "2.47.0"), with(machine_arp("Git_is1"))),
            (winget_row("Other.Git", "Git", "2.47.0"), with(machine_arp("Git_is1"))),
        ];
        assert_eq!(classify(&mut installations, shared), ["UNKNOWN"; 2]);

        let other_manager = vec![(row("pip", "git", "Git", "2.47.0"), with(machine_arp("Git_is1")))];
        assert_eq!(classify(&mut installations, other_manager), ["UNKNOWN"]);

        let installer = vec![(row("installer", "Git", "Git", "2.47.0"), with(machine_arp("Git_is1")))];
        assert_eq!(classify(&mut installations, installer), ["MACHINE"]);
    }

    #[test]
    fn rows_naming_one_installation_in_different_spellings_prove_nothing() {
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §inventory
        let mut installations = Fake {
            machine: vec![(View::Wide, "Git_is1", "Git", "2.47.0")],
            ..Default::default()
        };
        let case_variants = vec![
            (winget_row("Git.Git", "Git", "2.47.0"), with(machine_arp("Git_is1"))),
            (winget_row("Other.Git", "Git", "2.47.0"), with(machine_arp("GIT_IS1"))),
        ];
        assert_eq!(classify(&mut installations, case_variants), ["UNKNOWN"; 2]);

        let evidence_and_package_id = vec![
            (winget_row("Git.Git", "Git", "2.47.0"), with(machine_arp("Git_is1"))),
            (
                winget_row(r"ARP\Machine\Arm64\Git_is1", "Git", "2.47.0"),
                Evidence::default(),
            ),
        ];
        assert_eq!(classify(&mut installations, evidence_and_package_id), ["UNKNOWN"; 2]);

        let nul = vec![(
            winget_row("ARP\\Machine\\X64\\Git_is1\0a", "Git", "2.47.0"),
            Evidence::default(),
        )];
        installations.lookups = 0;
        assert_eq!(classify(&mut installations, nul), ["UNKNOWN"]);
        assert_eq!(installations.lookups, 0);
    }

    #[test]
    fn package_id_names_an_installation_even_beside_an_installed_entry() {
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §inventory
        let mut installations = Fake {
            machine: vec![(View::Wide, "Git_is1", "Git", "2.47.0")],
            user: vec![("Example", "1.0"), ("Other", "2.47.0")],
            msix: vec![(MSIX_FAMILY, MSIX_FULL)],
            ..Default::default()
        };
        let user_entry = InstalledEntry::UserArp {
            key: "Example".to_owned(),
        };
        let msix = InstalledEntry::Msix {
            family_name: MSIX_FAMILY.to_owned(),
            full_name: MSIX_FULL.to_owned(),
        };
        let rows = vec![
            // A row without evidence whose local ID names the user entry another row claims.
            (winget_row("Example.App", "Example", "1.0"), with(user_entry)),
            (
                winget_row(r"ARP\User\X64\Example", "Example", "1.0"),
                Evidence::default(),
            ),
            // A row whose local ID names the MSIX package another row claims.
            (winget_row("9EXAMPLE", "Example App", "1.2.3.0"), with(msix)),
            (
                winget_row(&format!(r"MSIX\{MSIX_FULL}"), "Example App", "1.2.3.0"),
                Evidence::default(),
            ),
            // A row whose installed entry hides a package ID naming the machine entry another row claims.
            (winget_row("Git.Git", "Git", "2.47.0"), with(machine_arp("Git_is1"))),
            (
                winget_row(r"ARP\Machine\X64\GIT_IS1", "Git", "2.47.0"),
                with(InstalledEntry::UserArp {
                    key: "Other".to_owned(),
                }),
            ),
        ];

        assert_eq!(classify(&mut installations, rows), ["UNKNOWN"; 6]);
    }

    #[test]
    fn one_row_per_manager_may_name_an_installation() {
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §inventory
        let mut installations = Fake {
            machine: vec![(View::Wide, "Git_is1", "Git", "2.47.0")],
            ..Default::default()
        };
        let rows = vec![
            (winget_row("Git.Git", "Git", "2.47.0"), with(machine_arp("Git_is1"))),
            (row("installer", "Git", "Git", "2.47.0"), with(machine_arp("Git_is1"))),
        ];

        assert_eq!(classify(&mut installations, rows), ["MACHINE"; 2]);
    }

    #[test]
    fn user_and_msix_installations_named_in_any_case_prove_nothing() {
        // oracle: reference the registry maps `ᾀ` (U+1F80) and `ᾈ` (U+1F88) to one character, https://devblogs.microsoft.com/oldnewthing/20200804-00/?p=104040
        let mut installations = Fake {
            user: vec![("ᾀ", "1.0"), ("ᾈ", "1.0")],
            msix: vec![(MSIX_FAMILY, MSIX_FULL)],
            ..Default::default()
        };
        let user = |key: &str| with(InstalledEntry::UserArp { key: key.to_owned() });
        let msix = |full_name: &str| {
            with(InstalledEntry::Msix {
                family_name: MSIX_FAMILY.to_owned(),
                full_name: full_name.to_owned(),
            })
        };
        let rows = vec![
            (winget_row("A", "A", "1.0"), user("ᾀ")),
            (winget_row("B", "B", "1.0"), user("ᾈ")),
            (winget_row("C", "C", "1.2.3.0"), msix(MSIX_FULL)),
            (winget_row("D", "D", "1.2.3.0"), msix(&MSIX_FULL.to_lowercase())),
        ];

        assert_eq!(classify(&mut installations, rows), ["UNKNOWN"; 4]);
    }

    #[test]
    fn package_id_whose_key_lengthens_when_folded_still_names_its_installation() {
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §inventory
        let key = "ß".repeat(128);
        let id = format!(r"ARP\Machine\X64\{key}");
        let mut installations = Fake::default();
        let rows = vec![
            (winget_row(&id, "Example", "1.0"), Evidence::default()),
            (winget_row(&id, "Example", "1.0"), Evidence::default()),
        ];

        assert_eq!(
            package_id_named(&id).map(Named::target),
            Some(Target::Machine(View::Wide, "SS".repeat(128)))
        );
        assert_eq!(classify(&mut installations, rows), ["UNKNOWN"; 2]);
        assert_eq!(installations.lookups, 0);
    }

    #[test]
    fn installed_entry_that_contradicts_the_local_id_proves_nothing() {
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §inventory
        let mut installations = Fake {
            machine: vec![(View::Wide, "Git_is1", "Git", "2.47.0")],
            ..Default::default()
        };

        let contradicting = vec![(
            winget_row(r"ARP\User\X64\Example", "Git", "2.47.0"),
            with(machine_arp("Git_is1")),
        )];
        assert_eq!(classify(&mut installations, contradicting), ["UNKNOWN"]);
        let agreeing = vec![(
            winget_row(r"ARP\Machine\X64\Git_is1", "Git", "2.47.0"),
            with(machine_arp("Git_is1")),
        )];
        assert_eq!(classify(&mut installations, agreeing), ["MACHINE"]);
    }

    #[test]
    fn installed_entry_agrees_with_the_local_id_only_when_the_registry_surely_names_one_key() {
        // oracle: reference the registry folds ASCII case in key names but keeps `ß` and `SS` apart, https://devblogs.microsoft.com/oldnewthing/20200804-00/?p=104040
        let mut installations = Fake {
            machine: vec![
                (View::Wide, "SS", "Example", "1.0"),
                (View::Wide, "Git_is1", "Git", "2.47.0"),
            ],
            ..Default::default()
        };

        let distinct_keys = vec![(
            winget_row(r"ARP\Machine\X64\ß", "Example", "1.0"),
            with(machine_arp("SS")),
        )];
        assert_eq!(classify(&mut installations, distinct_keys), ["UNKNOWN"]);
        let ascii_case = vec![(
            winget_row(r"ARP\Machine\X64\GIT_IS1", "Git", "2.47.0"),
            with(machine_arp("Git_is1")),
        )];
        assert_eq!(classify(&mut installations, ascii_case), ["MACHINE"]);

        let mut installations = Fake {
            user: vec![("Example", "1.0")],
            msix: vec![(MSIX_FAMILY, MSIX_FULL)],
            ..Default::default()
        };
        let user = vec![(
            winget_row(r"arp\user\x64\EXAMPLE", "Example", "1.0"),
            with(InstalledEntry::UserArp {
                key: "Example".to_owned(),
            }),
        )];
        assert_eq!(classify(&mut installations, user), ["USER"]);
        let msix = vec![(
            winget_row(
                &format!(r"msix\{}", MSIX_FULL.to_ascii_lowercase()),
                "Example App",
                "1.2.3.0",
            ),
            with(InstalledEntry::Msix {
                family_name: MSIX_FAMILY.to_owned(),
                full_name: MSIX_FULL.to_owned(),
            }),
        )];
        assert_eq!(classify(&mut installations, msix), ["USER"]);
    }

    #[test]
    fn local_id_and_installed_entry_in_different_views_contradict_each_other() {
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §inventory
        let mut installations = Fake {
            machine: vec![(View::Wide, "Example", "Example", "1.0")],
            ..Default::default()
        };
        let rows = vec![(
            winget_row(r"ARP\Machine\X86\Example", "Example", "1.0"),
            with(machine_arp("Example")),
        )];

        assert_eq!(classify(&mut installations, rows), ["UNKNOWN"]);
    }

    #[test]
    fn user_entry_with_another_version_stays_unknown() {
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §inventory
        let mut installations = Fake {
            user: vec![("Example", "1.140.0")],
            ..Default::default()
        };
        let user_entry = InstalledEntry::UserArp {
            key: "Example".to_owned(),
        };
        let rows = vec![(winget_row("Example.App", "Example", "1.139.0"), with(user_entry))];

        assert_eq!(classify(&mut installations, rows), ["UNKNOWN"]);
    }

    #[test]
    fn package_id_prefix_in_any_unicode_case_names_its_installation() {
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §inventory
        let mut installations = Fake {
            machine: vec![(View::Wide, "Git_is1", "Git", "2.47.0")],
            ..Default::default()
        };
        let rows = no_evidence(vec![
            winget_row(r"ARP\Machine\X64\Git_is1", "Git", "2.47.0"),
            winget_row("ARP\\Mach\u{131}ne\\X64\\Git_is1", "Git", "2.47.0"),
        ]);

        assert_eq!(classify(&mut installations, rows), ["UNKNOWN"; 2]);
    }

    #[test]
    fn misaligned_evidence_is_ignored() {
        // oracle: mutant evidence is applied to the wrong rows when UniGetUI and the parser disagree on the row count
        let mut installations = Fake {
            machine: vec![(View::Wide, "Git_is1", "Git", "2.47.0")],
            ..Default::default()
        };
        let mut packages = vec![
            winget_row("Git.Git", "Git", "2.47.0"),
            winget_row("Other", "Other", "1"),
        ];

        classify_rows(
            &mut installations,
            TARGET_SID,
            &mut packages,
            &[with(machine_arp("Git_is1"))],
        );

        assert!(packages.iter().all(|package| package.scope == "UNKNOWN"));
    }

    #[test]
    fn evidence_is_parsed_per_row_and_malformed_evidence_counts_as_absent() {
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §registration
        let arp = |hive: &str, view: &str, key: &str| json!({ "installedEntry": { "kind": "Arp", "hive": hive, "view": view, "key": key } });
        let snapshot = json!({
            "installedPackages": [
                arp("Machine", "Registry64", "Git_is1"),
                arp("Machine", "Registry32", "Old"),
                arp("User", "Registry64", "{771F}_is1"),
                { "installedEntry": { "kind": "Msix", "packageFamilyName": MSIX_FAMILY, "packageFullName": MSIX_FULL } },
                {},
                { "installedEntry": null },
                arp("Machine", "Registry64", r"Nested\Key"),
                arp("Machine", "Registry64", ""),
                arp("Machine", "Registry64", &"k".repeat(256)),
                // A WinGet architecture label is not a view.
                arp("Machine", "X64", "Key"),
                arp("machine", "Registry64", "Key"),
                arp("Machine", "Registry64", "Key\0Suffix"),
                { "installedEntry": { "kind": "Msix", "packageFamilyName": r"Example\App", "packageFullName": MSIX_FULL } },
                { "installedEntry": { "kind": "Msix", "packageFamilyName": MSIX_FAMILY, "packageFullName": "Example\u{0}App" } },
                { "installedEntry": { "kind": "Arp", "hive": "Machine", "view": "Registry64" } },
                { "installedEntry": { "kind": "Msix", "packageFamilyName": MSIX_FAMILY } },
                { "installedEntry": { "kind": "Future" } },
            ]
        });

        let entries: Vec<_> = parse_evidence(&snapshot)
            .into_iter()
            .map(|evidence| evidence.installed_entry)
            .collect();

        assert_eq!(
            entries,
            [
                Some(machine_arp("Git_is1")),
                Some(InstalledEntry::MachineArp {
                    view: View::Narrow,
                    key: "Old".to_owned()
                }),
                Some(InstalledEntry::UserArp {
                    key: "{771F}_is1".to_owned()
                }),
                Some(InstalledEntry::Msix {
                    family_name: MSIX_FAMILY.to_owned(),
                    full_name: MSIX_FULL.to_owned()
                }),
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
            ]
        );
    }

    #[test]
    fn nuspec_version_is_the_text_of_its_only_version_element() {
        // oracle: reference XML 1.0 §2.4-2.7 and §3.1: comments and processing instructions are not character data, CDATA sections are, and an end tag is `</` Name S? `>`, https://www.w3.org/TR/xml/
        let read = |nuspec: &str| nuspec_version(nuspec);

        assert_eq!(
            read("<package><metadata><version>2.47.0</version></metadata></package>").as_deref(),
            Some("2.47.0")
        );
        assert_eq!(
            read("<metadata><version >1.8</version ><releaseNotes><![CDATA[<version>1.7</version>]]></releaseNotes><!-- <version>1.6</version> --></metadata>").as_deref(),
            Some("1.8")
        );
        assert_eq!(read("<version>1<!-- note -->.8</version>").as_deref(), Some("1.8"));
        assert_eq!(
            read("<metadata><!--> <version>9.9</version> --><version>1.0</version></metadata>").as_deref(),
            Some("1.0")
        );
        assert_eq!(
            read("<?xml version=\"1.0\"?><package><metadata><version>1.0</version></metadata></package>").as_deref(),
            Some("1.0")
        );
        assert_eq!(
            read(&format!("{}<version>3.0</version>", "<!---->".repeat(100_000))).as_deref(),
            Some("3.0")
        );
        assert_eq!(
            read(r#"<metadata><repository branch="a>b" /><version>1.0</version></metadata>"#).as_deref(),
            Some("1.0")
        );
        for nuspec in [
            "<version>1<![CDATA[.2]]>.3</version>",
            "<version>1.0</version",
            "<version>1.0</versionExtra>",
            "<version>1.0</version extra>",
            "<?pi <version>8.0</version> ?><n:version>7.0</n:version>",
            "<version>1.0</version><version>1.0</version>",
            "<version>1.<b/>0</version>",
            "<version/>",
            "<!DOCTYPE package [<!ENTITY v \"1.0\">]><version>&v;</version>",
            "<metadata><id>git</id></metadata>",
            "<version>1.0",
            "<!--> <version>9.9</version> -->",
            "<package><metadata><version>1.0</version>",
            "<package><metadata><version>1.0</version></package></metadata>",
        ] {
            assert_eq!(read(nuspec), None, "{nuspec}");
        }
    }

    const MACHINE: DirectoryOwner = DirectoryOwner::Machine;
    const USER: DirectoryOwner = DirectoryOwner::TargetUser;

    /// A fake whose every directory resolves to itself.
    fn layout(
        directories: &[(&'static str, DirectoryOwner)],
        files: &[(&'static str, &'static str)],
        subdirectories: &[&'static str],
    ) -> Fake {
        Fake {
            directories: directories.iter().map(|(path, owner)| (*path, *owner, *path)).collect(),
            files: files.to_vec(),
            subdirectories: subdirectories.to_vec(),
            ..Default::default()
        }
    }

    #[test]
    fn install_location_proves_the_scope_of_its_owner_once_it_holds_the_package_and_version() {
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §inventory
        let mut installations = layout(
            &[
                (r"C:\Users\alice\scoop\apps\git", USER),
                (r"C:\ProgramData\chocolatey\lib\git", MACHINE),
                (r"C:\Users\alice\AppData\Roaming\npm\node_modules\npm", USER),
                (r"C:\Users\alice\AppData\Roaming\npm\node_modules\@scope\tool", USER),
                (r"C:\Users\alice\AppData\Roaming\uv\tools\ruff", USER),
                (r"C:\Program Files\WindowsPowerShell\Modules\Pester\5.6.1", MACHINE),
                (r"C:\Users\alice\.dotnet\tools\.store\dotnet-ef\9.0.0", USER),
                (r"C:\Users\alice\AppData\Roaming\Python\Python312\site-packages", USER),
            ],
            &[
                (r"C:\Users\alice\scoop\apps\git\2.47.0\scoop-manifest.json", "{}"),
                (
                    r"C:\ProgramData\chocolatey\lib\git\git.nuspec",
                    "<package><metadata><version>2.47.0</version></metadata></package>",
                ),
                (
                    r"C:\Users\alice\AppData\Roaming\npm\node_modules\npm\package.json",
                    r#"{"name":"npm","version":"10.0.0"}"#,
                ),
                (
                    r"C:\Users\alice\AppData\Roaming\npm\node_modules\@scope\tool\package.json",
                    r#"{"name":"@scope/tool","version":"1.0.0"}"#,
                ),
                (r"C:\Users\alice\AppData\Roaming\uv\tools\ruff\uv-receipt.toml", ""),
                (
                    r"C:\Program Files\WindowsPowerShell\Modules\Pester\5.6.1\Pester.psd1",
                    "",
                ),
                (
                    r"C:\Users\alice\.dotnet\tools\.store\dotnet-ef\9.0.0\dotnet-ef\9.0.0\dotnet-ef.nuspec",
                    "<package><metadata><id>dotnet-ef</id><version>9.0.0</version></metadata></package>",
                ),
                (
                    r"C:\Users\alice\AppData\Roaming\uv\tools\ruff\Lib\site-packages\ruff-0.6.0.dist-info\METADATA",
                    "Metadata-Version: 2.1\nName: ruff\nVersion: 0.6.0\n\nDescription",
                ),
                (
                    r"C:\Users\alice\AppData\Roaming\Python\Python312\site-packages\zope_interface-6.0.dist-info\METADATA",
                    "Metadata-Version: 2.1\nName: zope.interface\nVersion: 6.0\n\nDescription",
                ),
                (
                    r"C:\Users\alice\AppData\Roaming\Python\Python312\site-packages\six-1.16.0.dist-info\METADATA",
                    "Metadata-Version: 2.1\nName: six\nVersion: 1.16.0\n\nDescription",
                ),
            ],
            &[],
        );
        let rows = vec![
            (
                row("Scoop", "git", "git", "2.47.0"),
                at(r"C:\Users\alice\scoop\apps\git"),
            ),
            (
                row("chocolatey", "git", "git", "2.47.0"),
                at(r"C:\ProgramData\chocolatey\lib\git"),
            ),
            (
                row("npm", "npm", "npm", "10.0.0"),
                at(r"C:\Users\alice\AppData\Roaming\npm\node_modules\npm"),
            ),
            (
                row("bun", "@scope/tool", "tool", "1.0.0"),
                at(r"C:\Users\alice\AppData\Roaming\npm\node_modules\@scope\tool"),
            ),
            (
                row("uv", "ruff", "ruff", "0.6.0"),
                at(r"C:\Users\alice\AppData\Roaming\uv\tools\ruff"),
            ),
            (
                row("winps", "Pester", "Pester", "5.6.1"),
                at(r"C:\Program Files\WindowsPowerShell\Modules\Pester\5.6.1"),
            ),
            (
                row("dotnet-tool", "dotnet-ef", "dotnet-ef", "9.0.0"),
                at(r"C:\Users\alice\.dotnet\tools\.store\dotnet-ef\9.0.0"),
            ),
            (
                row("pip", "zope.interface", "zope.interface", "6.0"),
                at(r"C:\Users\alice\AppData\Roaming\Python\Python312\site-packages"),
            ),
            // A second package in the same shared directory.
            (
                row("pip", "six", "six", "1.16.0"),
                at(r"C:\Users\alice\AppData\Roaming\Python\Python312\site-packages"),
            ),
        ];

        assert_eq!(
            classify(&mut installations, rows),
            [
                "USER", "MACHINE", "USER", "USER", "USER", "MACHINE", "USER", "USER", "USER"
            ]
        );
    }

    #[test]
    fn package_layout_an_application_can_ship_never_proves_machine_scope() {
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §inventory
        let mut installations = layout(
            &[
                (r"C:\Program Files\Acme\node_modules\left-pad", MACHINE),
                (r"C:\Program Files\Acme\bun\node_modules\left-pad", MACHINE),
                (r"C:\Program Files\Acme\python\Lib\site-packages", MACHINE),
                (r"C:\Program Files\Acme\tools\ruff", MACHINE),
                (r"C:\Program Files\Acme\tools\.store\dotnet-ef\9.0.0", MACHINE),
                (r"C:\Program Files\Acme\Modules\Pester\5.6.1", MACHINE),
                (r"C:\Program Files\Acme\lib\git", MACHINE),
                (r"C:\Program Files\Acme\apps\git", MACHINE),
            ],
            &[
                (r"C:\Program Files\Acme\tools\ruff\uv-receipt.toml", ""),
                (r"C:\Program Files\Acme\lib\git\git.nuspec", "<version>2.47.0</version>"),
                (r"C:\Program Files\Acme\apps\git\2.47.0\manifest.json", "{}"),
                (
                    r"C:\Program Files\Acme\python\Lib\site-packages\requests-2.32.3.dist-info\METADATA",
                    "Metadata-Version: 2.1\nName: requests\nVersion: 2.32.3\n",
                ),
                (
                    r"C:\Program Files\Acme\tools\ruff\Lib\site-packages\ruff-0.6.0.dist-info\METADATA",
                    "Metadata-Version: 2.1\nName: ruff\nVersion: 0.6.0\n",
                ),
                (
                    r"C:\Program Files\Acme\tools\.store\dotnet-ef\9.0.0\dotnet-ef\9.0.0\dotnet-ef.nuspec",
                    "<version>9.0.0</version>",
                ),
                (r"C:\Program Files\Acme\Modules\Pester\5.6.1\Pester.psd1", ""),
                (
                    r"C:\Program Files\Acme\node_modules\left-pad\package.json",
                    r#"{"name":"left-pad","version":"1.3.0"}"#,
                ),
                (
                    r"C:\Program Files\Acme\bun\node_modules\left-pad\package.json",
                    r#"{"name":"left-pad","version":"1.3.0"}"#,
                ),
            ],
            &[],
        );
        let rows = vec![
            (
                row("npm", "left-pad", "left-pad", "1.3.0"),
                at(r"C:\Program Files\Acme\node_modules\left-pad"),
            ),
            (
                row("bun", "left-pad", "left-pad", "1.3.0"),
                at(r"C:\Program Files\Acme\bun\node_modules\left-pad"),
            ),
            (
                row("pip", "requests", "requests", "2.32.3"),
                at(r"C:\Program Files\Acme\python\Lib\site-packages"),
            ),
            (
                row("uv", "ruff", "ruff", "0.6.0"),
                at(r"C:\Program Files\Acme\tools\ruff"),
            ),
            (
                row("dotnet-tool", "dotnet-ef", "dotnet-ef", "9.0.0"),
                at(r"C:\Program Files\Acme\tools\.store\dotnet-ef\9.0.0"),
            ),
            // A module outside the module directories of every user.
            (
                row("winps", "Pester", "Pester", "5.6.1"),
                at(r"C:\Program Files\Acme\Modules\Pester\5.6.1"),
            ),
            // Chocolatey and Scoop layouts outside those managers' shared directories.
            (
                row("chocolatey", "git", "git", "2.47.0"),
                at(r"C:\Program Files\Acme\lib\git"),
            ),
            (
                row("scoop", "git", "git", "2.47.0"),
                at(r"C:\Program Files\Acme\apps\git"),
            ),
        ];

        assert_eq!(classify(&mut installations, rows), ["UNKNOWN"; 8]);
    }

    #[test]
    fn install_location_that_does_not_hold_the_package_and_version_stays_unknown() {
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §inventory
        let mut installations = layout(
            &[
                (r"C:\Users\alice\AppData\Roaming\npm\node_modules\left-pad", USER),
                (r"C:\Users\alice\AppData\Roaming\npm\node_modules\npm", USER),
                (
                    r"C:\Users\alice\AppData\Roaming\npm\node_modules\npm\node_modules\semver",
                    USER,
                ),
                (r"C:\Users\alice\AppData\Roaming\Python\Python312\site-packages", USER),
                (r"C:\Program Files\Python312\Lib\email", MACHINE),
                (r"C:\ProgramData\scoop\apps\7zip", MACHINE),
                (r"C:\Windows", MACHINE),
                (r"C:\Windows\System32", MACHINE),
                (r"C:\Program Files\WindowsPowerShell\Modules\Pester\5.6.1", MACHINE),
                (r"C:\Program Files\Acme\Pester\5.6.1", MACHINE),
                (r"C:\ProgramData\chocolatey\lib\vlc", MACHINE),
                (r"C:\ProgramData\chocolatey\lib\curl", MACHINE),
                (r"C:\ProgramData\chocolatey\lib\jq", MACHINE),
                (r"C:\Users\alice\AppData\Roaming\uv\tools\black", USER),
                (r"C:\Users\alice\.dotnet\tools\.store\dotnet-t4\3.0.0", USER),
                (r"C:\Program Files\WindowsPowerShell\Modules\PSReadLine\2.3.5", MACHINE),
                (r"C:\Users\alice\scoop\buckets\git", USER),
                (r"C:\Users\alice\AppData\Roaming\npm\lib\chalk", USER),
                (r"C:\Users\alice\.bun\install\global\chalk", USER),
            ],
            &[
                (
                    r"C:\Users\alice\AppData\Roaming\npm\node_modules\left-pad\package.json",
                    r#"{"name":"right-pad","version":"1.0.0"}"#,
                ),
                (
                    r"C:\Users\alice\AppData\Roaming\npm\node_modules\npm\package.json",
                    r#"{"name":"npm","version":"10.0.0"}"#,
                ),
                (
                    r"C:\Users\alice\AppData\Roaming\npm\node_modules\npm\node_modules\semver\package.json",
                    r#"{"name":"semver","version":"7.6.0"}"#,
                ),
                (r"C:\Program Files\Acme\Pester\5.6.1\Pester.psd1", ""),
                (
                    r"C:\ProgramData\chocolatey\lib\vlc\vlc.nuspec",
                    "<package><metadata><version>3.0.20</version></metadata></package>",
                ),
                (
                    r"C:\ProgramData\chocolatey\lib\curl\curl.nuspec",
                    "<package><metadata><version>8.0</version><releaseNotes><![CDATA[<version>7.0</version>]]></releaseNotes></metadata></package>",
                ),
                (r"C:\Users\alice\AppData\Roaming\uv\tools\black\uv-receipt.toml", ""),
                (
                    r"C:\Users\alice\AppData\Roaming\Python\Python312\site-packages\requests-2.32.3.dist-info\METADATA",
                    "Metadata-Version: 2.1\nName: requests\nVersion: 2.32.3\n",
                ),
                (
                    r"C:\Users\alice\AppData\Roaming\Python\Python312\site-packages\six-1.16.0.dist-info\METADATA",
                    "Metadata-Version: 2.1\nName: other\nVersion: 1.16.0\n",
                ),
                (
                    r"C:\ProgramData\chocolatey\lib\jq\jq.nuspec",
                    "<package><metadata><version >1.8</version><releaseNotes><![CDATA[<version>1.7</version>]]></releaseNotes></metadata></package>",
                ),
                (r"C:\Users\alice\scoop\buckets\git\2.47.0\manifest.json", "{}"),
                (
                    r"C:\Users\alice\AppData\Roaming\npm\lib\chalk\package.json",
                    r#"{"name":"chalk","version":"5.0.0"}"#,
                ),
                (
                    r"C:\Users\alice\.bun\install\global\chalk\package.json",
                    r#"{"name":"chalk","version":"5.0.0"}"#,
                ),
                (r"C:\ProgramData\scoop\apps\7zip\24.08\manifest.json", "{}"),
                (
                    r"C:\Program Files\WindowsPowerShell\Modules\Pester\5.6.1\Pester.psd1",
                    "",
                ),
            ],
            &[
                r"C:\Users\alice\AppData\Roaming\Python\Python312\site-packages\idna-3.7.dist-info",
                r"C:\Users\alice\.dotnet\tools\.store\dotnet-t4\3.0.0\dotnet-t4\3.0.0",
            ],
        );
        let rows = vec![
            // Another package's metadata.
            (
                row("npm", "left-pad", "left-pad", "1.0.0"),
                at(r"C:\Users\alice\AppData\Roaming\npm\node_modules\left-pad"),
            ),
            // Another version than the package's metadata records.
            (
                row("npm", "npm", "npm", "11.0.0"),
                at(r"C:\Users\alice\AppData\Roaming\npm\node_modules\npm"),
            ),
            (
                row("scoop", "7zip", "7zip", "25.00"),
                at(r"C:\ProgramData\scoop\apps\7zip"),
            ),
            (
                row("winps", "Pester", "Pester", "5.7.0"),
                at(r"C:\Program Files\WindowsPowerShell\Modules\Pester\5.6.1"),
            ),
            // A dependency inside another package.
            (
                row("npm", "semver", "semver", "7.6.0"),
                at(r"C:\Users\alice\AppData\Roaming\npm\node_modules\npm\node_modules\semver"),
            ),
            // A shared directory without the package's metadata.
            (
                row("pip", "urllib3", "urllib3", "2.32.3"),
                at(r"C:\Users\alice\AppData\Roaming\Python\Python312\site-packages"),
            ),
            // A package ID whose trailing separator would normalize away.
            (
                row("pip", "requests-", "requests-", "2.32.3"),
                at(r"C:\Users\alice\AppData\Roaming\Python\Python312\site-packages"),
            ),
            // A module outside a `Modules` directory.
            (
                row("winps", "Pester", "Pester", "5.6.1"),
                at(r"C:\Program Files\Acme\Pester\5.6.1"),
            ),
            // Directories whose last components spell a row, without the manager's own files.
            (
                row("chocolatey", "email", "email", "1.0"),
                at(r"C:\Program Files\Python312\Lib\email"),
            ),
            (row("uv", "Windows", "Windows", "1"), at(r"C:\Windows")),
            (
                row("winps", "Windows", "Windows", "System32"),
                at(r"C:\Windows\System32"),
            ),
            // Another version than the Chocolatey manifest declares, or a manifest that declares a version twice.
            (
                row("chocolatey", "vlc", "vlc", "3.0.21"),
                at(r"C:\ProgramData\chocolatey\lib\vlc"),
            ),
            (
                row("chocolatey", "curl", "curl", "7.0"),
                at(r"C:\ProgramData\chocolatey\lib\curl"),
            ),
            (
                row("chocolatey", "jq", "jq", "1.7"),
                at(r"C:\ProgramData\chocolatey\lib\jq"),
            ),
            // A metadata directory without its `METADATA` file, or whose file names another project.
            (
                row("pip", "idna", "idna", "3.7"),
                at(r"C:\Users\alice\AppData\Roaming\Python\Python312\site-packages"),
            ),
            (
                row("pip", "six", "six", "1.16.0"),
                at(r"C:\Users\alice\AppData\Roaming\Python\Python312\site-packages"),
            ),
            // A uv tool environment without the package's metadata.
            (
                row("uv", "black", "black", "24.0"),
                at(r"C:\Users\alice\AppData\Roaming\uv\tools\black"),
            ),
            // A .NET tool store without the package's manifest.
            (
                row("dotnet-tool", "dotnet-t4", "dotnet-t4", "3.0.0"),
                at(r"C:\Users\alice\.dotnet\tools\.store\dotnet-t4\3.0.0"),
            ),
            // A module version without its manifest.
            (
                row("winps", "PSReadLine", "PSReadLine", "2.3.5"),
                at(r"C:\Program Files\WindowsPowerShell\Modules\PSReadLine\2.3.5"),
            ),
            // Matching contents in a directory with another path suffix.
            (
                row("scoop", "git", "git", "2.47.0"),
                at(r"C:\Users\alice\scoop\buckets\git"),
            ),
            (
                row("npm", "chalk", "chalk", "5.0.0"),
                at(r"C:\Users\alice\AppData\Roaming\npm\lib\chalk"),
            ),
            (
                row("bun", "chalk", "chalk", "5.0.0"),
                at(r"C:\Users\alice\.bun\install\global\chalk"),
            ),
            // A directory the Agent resolved but cannot verify, holding the package's manifest.
            (row("scoop", "git", "git", "2.47.0"), at(r"C:\Users\bob\scoop\apps\git")),
        ];
        installations.directories.push((
            r"C:\Users\bob\scoop\apps\git",
            DirectoryOwner::Unverified,
            r"C:\Users\bob\scoop\apps\git",
        ));
        installations
            .files
            .push((r"C:\Users\bob\scoop\apps\git\2.47.0\manifest.json", "{}"));

        assert_eq!(classify(&mut installations, rows), ["UNKNOWN"; 23]);
    }

    #[test]
    fn python_metadata_headers_match_in_any_case_and_once_only() {
        // oracle: reference the core metadata header fields are case-insensitive email headers, https://packaging.python.org/en/latest/specifications/core-metadata/
        let site = r"C:\Users\alice\AppData\Roaming\Python\Python312\site-packages";
        for (metadata, expected) in [
            ("metadata-version: 2.1\nname: six\nversion: 1.16.0\n", "USER"),
            ("Name: six\nVersion: 1.16.0\nVersion: 9.9\n", "UNKNOWN"),
            ("Name: six\nName: other\nVersion: 1.16.0\n", "UNKNOWN"),
        ] {
            let mut installations = layout(
                &[(site, USER)],
                &[(
                    r"C:\Users\alice\AppData\Roaming\Python\Python312\site-packages\six-1.16.0.dist-info\METADATA",
                    metadata,
                )],
                &[],
            );
            let rows = vec![(row("pip", "six", "six", "1.16.0"), at(site))];
            assert_eq!(classify(&mut installations, rows), [expected], "{metadata}");
        }
    }

    #[test]
    fn unverified_folder_still_counts_toward_its_installation() {
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §inventory
        let mut installations = layout(
            &[(r"C:\ProgramData\chocolatey\lib\git", MACHINE)],
            &[(
                r"C:\ProgramData\chocolatey\lib\git\git.nuspec",
                "<version>2.47.0</version>",
            )],
            &[],
        );
        installations.directories.push((
            r"C:\Choco\lib\git",
            DirectoryOwner::Unverified,
            r"C:\ProgramData\chocolatey\lib\git",
        ));
        let rows = vec![
            (
                row("chocolatey", "git", "git", "2.47.0"),
                at(r"C:\ProgramData\chocolatey\lib\git"),
            ),
            (row("chocolatey", "git", "git", "2.47.0"), at(r"C:\Choco\lib\git")),
        ];

        assert_eq!(classify(&mut installations, rows), ["UNKNOWN"; 2]);
    }

    #[test]
    fn shared_install_location_proves_nothing() {
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §inventory
        let mut installations = layout(
            &[(r"C:\ProgramData\chocolatey\lib\git", MACHINE)],
            &[(
                r"C:\ProgramData\chocolatey\lib\git\git.nuspec",
                "<version>2.47.0</version>",
            )],
            &[],
        );
        let rows = vec![
            (
                row("chocolatey", "git", "git", "2.47.0"),
                at(r"C:\ProgramData\chocolatey\lib\git"),
            ),
            (row("chocolatey", "GIT", "git", "2.47.0"), at(r"C:\Choco\lib\GIT")),
        ];
        installations.directories.extend([
            (r"C:\Choco\lib\GIT", MACHINE, r"C:\ProgramData\chocolatey\lib\git"),
            (
                r"C:\ProgramData\chocolatey\lib\.\git",
                MACHINE,
                r"C:\ProgramData\chocolatey\lib\git",
            ),
        ]);

        assert_eq!(classify(&mut installations, rows), ["UNKNOWN"; 2]);

        // A row whose version keeps its location from being opened still shares the location it names.
        let rows = vec![
            (
                row("chocolatey", "git", "git", "2.47.0"),
                at(r"C:\ProgramData\chocolatey\lib\git"),
            ),
            (
                row("chocolatey", "git", "git", ""),
                at(r"C:\ProgramData\chocolatey\lib\.\git"),
            ),
        ];
        assert_eq!(classify(&mut installations, rows), ["UNKNOWN"; 2]);
    }
    #[test]
    fn shared_install_location_proves_nothing_even_when_only_one_row_matches_it() {
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §inventory
        let mut installations = layout(
            &[(r"C:\ProgramData\chocolatey\lib\git", MACHINE)],
            &[(
                r"C:\ProgramData\chocolatey\lib\git\git.nuspec",
                "<version>2.47.0</version>",
            )],
            &[],
        );
        let rows = vec![
            (
                row("chocolatey", "git", "git", "2.47.0"),
                at(r"C:\ProgramData\chocolatey\lib\git"),
            ),
            (
                row("chocolatey", "git", "git", "2.46.0"),
                at(r"C:\ProgramData\chocolatey\lib\git"),
            ),
        ];

        assert_eq!(classify(&mut installations, rows), ["UNKNOWN"; 2]);
    }

    #[test]
    fn unusable_package_ids_and_versions_never_name_a_path() {
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §inventory
        let rows = vec![
            (
                row("pip", r"..\..\Windows", "x", "1"),
                at(r"C:\Program Files\Python312\Lib\site-packages"),
            ),
            (
                row("pip", "requests", "requests", r"1\..\..\x"),
                at(r"C:\Program Files\Python312\Lib\site-packages"),
            ),
            (row("scoop", "..", "x", "1"), at(r"C:\ProgramData\scoop\apps")),
            (
                row("npm", "a/b/c", "x", "1"),
                at(r"C:\Program Files\nodejs\node_modules\a\b\c"),
            ),
            (
                row("scoop", "@scope/tool", "x", "1"),
                at(r"C:\ProgramData\scoop\apps\tool"),
            ),
            (
                row("cargo", "ripgrep", "ripgrep", "14.0.0"),
                at(r"C:\Users\alice\.cargo\bin"),
            ),
            (row("winget", "Git.Git", "Git", "2.47.0"), at(r"C:\Program Files\Git")),
        ];
        let mut installations = layout(
            &[
                (r"C:\Program Files\Python312\Lib\site-packages", MACHINE),
                (r"C:\ProgramData\scoop\apps", MACHINE),
                (r"C:\Program Files\nodejs\node_modules\a\b\c", MACHINE),
                (r"C:\ProgramData\scoop\apps\tool", MACHINE),
                (r"C:\Users\alice\.cargo\bin", USER),
                (r"C:\Program Files\Git", MACHINE),
            ],
            &[],
            &[],
        );

        assert_eq!(classify(&mut installations, rows), ["UNKNOWN"; 7]);
        assert_eq!(installations.contents, 0);
    }

    #[test]
    fn install_location_must_be_a_plain_local_drive_path() {
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §registration
        let snapshot = json!({
            "installedPackages": [
                { "installLocation": r"C:\Program Files\Git" },
                { "installLocation": r"\\server\share\git" },
                { "installLocation": r"\\?\C:\Program Files\Git" },
                { "installLocation": "relative\\git" },
                { "installLocation": r"C:\Program Files\Git:stream" },
                { "installLocation": "C:" },
                { "installLocation": 42 },
            ]
        });

        let locations: Vec<_> = parse_evidence(&snapshot)
            .into_iter()
            .map(|evidence| evidence.install_location)
            .collect();

        assert_eq!(
            locations,
            [
                Some(r"C:\Program Files\Git".to_owned()),
                None,
                None,
                None,
                None,
                None,
                None
            ]
        );
    }
}
