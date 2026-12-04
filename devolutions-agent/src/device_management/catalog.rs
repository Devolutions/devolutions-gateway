//! Writes the software catalog that the Authority publishes where UniGetUI reads it.
//!
//! UniGetUI reads the machine-wide catalog from `SoftwareCatalog.json` in its global directory,
//! `%ProgramData%\Devolutions\UniGetUI`, as a JSON object with `version` 1 and a `catalogs` array.
//! The Agent keeps, for each authority, the revision it last applied and that revision's content in its own data
//! directory, where only SYSTEM can write, so that an older revision never replaces a newer one, and an older document
//! never brings back a catalog that a newer revision deleted.

use std::io::{Read as _, Write as _};

use agent_channel_proto::{CatalogSync, catalog_sync};
use anyhow::{Context as _, bail, ensure};
use camino::Utf8PathBuf;
use parking_lot::Mutex;
use private_fs::{Access, Account, Dir, ErrorKind, Existing, FileOptions, Replace, Rule, Share};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

const CATALOG_DIR: &str = "UniGetUI";
const CATALOG_NAME: &str = "SoftwareCatalog.json";
const CATALOG_TEMP_NAME: &str = "SoftwareCatalog.json.agent.tmp";
/// Where the applied revisions live below the Agent data directory.
const STATE_DIR: [&str; 2] = ["device-management", "software-catalog"];
const STATE_TEMP_NAME: &str = "state.tmp";
/// The record of which authority's revision the catalog file holds.
const INSTALLED_NAME: &str = "installed.json";
/// The record of an authority's revision being written to the catalog file, until the installed record names it.
const PENDING_NAME: &str = "pending.json";
/// The largest catalog read back to tell whose it is, as large as the state that records it.
const MAX_CATALOG_BYTES: u64 = MAX_STATE_BYTES;
const LOCK_NAME: &str = ".lock";
/// The largest state read back, far above a document that fits the 64 KiB channel envelope that carried it.
const MAX_STATE_BYTES: u64 = 1024 * 1024;

/// Serializes the synchronizations of this process, which would otherwise fail on each other's exclusive lock file.
static SYNC: Mutex<()> = Mutex::new(());

pub(super) struct Locations {
    /// The directory that holds UniGetUI's global directory, shared with other Devolutions products.
    pub(super) catalog_parent: Utf8PathBuf,
    /// The directory of the applied revisions.
    pub(super) state: Utf8PathBuf,
}

impl Locations {
    pub(super) fn system() -> anyhow::Result<Self> {
        let program_data = std::env::var("ProgramData").context("ProgramData is not set")?;
        let mut state = devolutions_agent_shared::get_data_dir();
        state.extend(STATE_DIR);
        Ok(Self {
            catalog_parent: Utf8PathBuf::from(program_data).join("Devolutions"),
            state,
        })
    }
}

pub(super) struct Rules {
    catalog: Rule,
    state: Rule,
}

impl Rules {
    /// SYSTEM and Administrators own and change the catalog directory and file, and every user reads them, as UniGetUI
    /// does unelevated; only SYSTEM owns and accesses the state.
    ///
    /// The catalog rule is exact, so that an existing directory missing a grant, such as one where SYSTEM can only
    /// read, is created again rather than kept, since the Agent could not write in it.
    /// An account other than SYSTEM cannot create what these rules describe, so synchronization fails there.
    // UNTESTED: these rules hold for the files the Agent service writes.
    // Tests run as an ordinary user with test rules.
    // Check, as SYSTEM, that the catalog directory and file grant exactly SYSTEM and Administrators full access and
    // Users read access, that the state directory and files grant only SYSTEM, and that an ordinary user can read the
    // catalog but neither add, change nor remove an entry of the catalog directory.
    pub(super) fn system() -> Self {
        Self {
            catalog: Rule::new()
                .owner(Account::System)
                .owner(Account::Administrators)
                .grant(Account::System, Access::Full)
                .grant(Account::Administrators, Access::Full)
                .grant(Account::Users, Access::Read)
                .exact(),
            state: Rule::new().owner(Account::System).grant(Account::System, Access::Full),
        }
    }
}

/// The revision last applied for an authority, and its catalog, `None` when the revision deleted it.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct State {
    revision: i64,
    document: Option<String>,
    /// Whether the catalog file was made to hold this revision, which a failure or crash after recording it can leave
    /// undone.
    #[serde(default)]
    completed: bool,
}

/// The authority and revision whose catalog, or deletion, the catalog file was last made to hold.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Installed {
    authority: Uuid,
    revision: i64,
}

/// Applies `request` from the authority `authority_id`, and fails when the catalog is not left as the request asks.
///
/// The revision last applied is applied again when requested again, so a catalog that a crash left unwritten or that
/// someone else changed matches it again.
/// Once that revision completed, another authority's catalog installed since is never replaced, and the request
/// succeeds without changing anything, because its revision was applied.
/// An older revision, or the revision applied with other content, fails and changes nothing.
///
/// A deletion removes only this authority's catalog: when another authority's catalog is installed, it is recorded
/// without changing that catalog.
///
/// Revisions are kept for each authority rather than each identity, because an authority numbers its catalogs once for
/// every device, so a request that an identity's replacement left queued is never newer than what the replacement
/// applied.
/// There is one catalog file, so when several authorities publish a catalog, the one applied last is the one UniGetUI
/// reads.
/// Once the synchronizations of this process are serialized, `cancelled` is asked whether the identity that received
/// the request is gone, and when it is, nothing changes.
pub(super) fn sync(
    locations: &Locations,
    rules: &Rules,
    authority_id: Uuid,
    request: CatalogSync,
    cancelled: &dyn Fn() -> bool,
) -> anyhow::Result<()> {
    ensure!(
        0 < request.revision,
        "invalid software catalog revision {}",
        request.revision
    );
    let document = match request
        .content
        .context("software catalog synchronization has no content")?
    {
        catalog_sync::Content::Document(document) => {
            validate_document(&document)?;
            Some(document)
        }
        catalog_sync::Content::Delete(true) => None,
        catalog_sync::Content::Delete(false) => bail!("invalid software catalog deletion"),
    };
    let requested = State {
        revision: request.revision,
        document,
        completed: false,
    };

    let _guard = SYNC.lock();
    ensure!(!cancelled(), "software catalog synchronization was cancelled");
    // The parent is shared with other Devolutions products, so it is never created here: creating it, or the Agent's
    // state below it, under a private rule would keep other products and users from adding their own directories.
    let parent = Dir::open_base(&locations.catalog_parent, &rules.catalog)
        .context("open software catalog parent directory")?
        .with_context(|| {
            format!(
                "software catalog parent directory {} does not exist",
                locations.catalog_parent
            )
        })?;
    let state_dir =
        Dir::create_base(&locations.state, &rules.state).context("open software catalog state directory")?;
    state_dir
        .check(&rules.state)
        .context("check software catalog state directory")?;
    let _lock = state_dir
        .open_or_create_file(
            LOCK_NAME,
            &rules.state,
            FileOptions::new().read(true).write(true).share(Share::Exclusive),
        )
        .context("lock software catalog state; another process may hold it")?;
    recover_pending(&parent, &state_dir, rules)?;
    let state_name = format!("{authority_id}.json");

    match read_json::<State>(&state_dir, &rules.state, &state_name)? {
        // Another authority's catalog may have replaced this one's since, so an obsolete request writes nothing.
        Some(applied) if requested.revision < applied.revision => bail!(
            "software catalog revision {} is older than the applied revision {}",
            requested.revision,
            applied.revision
        ),
        Some(applied) if requested.revision == applied.revision => {
            ensure!(
                applied.document == requested.document,
                "software catalog revision {} was applied with other content",
                applied.revision
            );
            if !applied.completed {
                return apply(&parent, &state_dir, rules, authority_id, &state_name, applied);
            }
            let installed = read_json::<Installed>(&state_dir, &rules.state, INSTALLED_NAME)?;
            let ours = Installed {
                authority: authority_id,
                revision: applied.revision,
            };
            if installed.is_some_and(|installed| installed != ours) {
                debug!(
                    revision = applied.revision,
                    "Software catalog revision was replaced by another authority's"
                );
                return Ok(());
            }
            write_catalog(&parent, &rules.catalog, &applied)
        }
        _ => apply(&parent, &state_dir, rules, authority_id, &state_name, requested),
    }
}

/// Makes the catalog hold `state` for `authority_id`, recording each step so that a retry completes what a failure or
/// crash left undone.
///
/// INVARIANT: the state is recorded as not completed before the catalog changes, and as completed only after the
/// installed record names this revision, so a retry of the same revision finds it not completed and applies it again
/// whatever step failed.
/// INVARIANT: a pending record names this revision before the catalog changes, and is removed only after the installed
/// record names it, so that whichever step fails, [`recover_pending`] finds whose catalog the file holds before any
/// later request relies on the installed record.
fn apply(
    parent: &Dir,
    state_dir: &Dir,
    rules: &Rules,
    authority_id: Uuid,
    state_name: &str,
    mut state: State,
) -> anyhow::Result<()> {
    state.completed = false;
    write_json(state_dir, &rules.state, state_name, &state)?;
    let installed = read_json::<Installed>(state_dir, &rules.state, INSTALLED_NAME)?;
    let other_installed = installed.is_some_and(|installed| installed.authority != authority_id);
    // A deletion means this authority publishes no catalog, so another authority's catalog stays.
    if !(state.document.is_none() && other_installed) {
        let installed = Installed {
            authority: authority_id,
            revision: state.revision,
        };
        write_json(state_dir, &rules.state, PENDING_NAME, &installed)?;
        write_catalog(parent, &rules.catalog, &state)?;
        write_json(state_dir, &rules.state, INSTALLED_NAME, &installed)?;
        state_dir
            .remove_file(PENDING_NAME)
            .context("remove pending software catalog record")?;
    }
    state.completed = true;
    write_json(state_dir, &rules.state, state_name, &state)
}

/// Settles a write of the catalog that a failure or crash interrupted: the installed record names the pending revision
/// when the catalog file holds that revision's document, or is absent for its deletion, and otherwise keeps naming the
/// authority whose catalog stayed.
fn recover_pending(parent: &Dir, state_dir: &Dir, rules: &Rules) -> anyhow::Result<()> {
    let Some(pending) = read_json::<Installed>(state_dir, &rules.state, PENDING_NAME)? else {
        return Ok(());
    };
    let state = read_json::<State>(state_dir, &rules.state, &format!("{}.json", pending.authority))?;
    if let Some(state) = state.filter(|state| state.revision == pending.revision)
        && catalog_holds(parent, &rules.catalog, state.document.as_deref())
    {
        write_json(state_dir, &rules.state, INSTALLED_NAME, &pending)?;
    }
    state_dir
        .remove_file(PENDING_NAME)
        .context("remove pending software catalog record")?;
    Ok(())
}

/// Reports whether the catalog file holds `document`, or is absent when `document` is `None`.
///
/// A catalog directory or file that fails its rule, or can't be read, holds no document of the Agent's.
fn catalog_holds(parent: &Dir, rule: &Rule, document: Option<&str>) -> bool {
    let Ok(dir) = parent.open_dir(CATALOG_DIR, rule, Share::Shared) else {
        return false;
    };
    let Some(dir) = dir else {
        return document.is_none();
    };
    match dir.open_file(CATALOG_NAME, rule, FileOptions::new().read(true)) {
        Ok(None) => document.is_none(),
        Ok(Some(file)) => {
            let mut content = Vec::new();
            file.take(MAX_CATALOG_BYTES + 1).read_to_end(&mut content).is_ok()
                && document.is_some_and(|document| content == document.as_bytes())
        }
        Err(_) => false,
    }
}

/// Rejects a document that UniGetUI's `SoftwareCatalog.Parse` would reject, so that the Agent never records a revision
/// whose catalog UniGetUI cannot load, and a corrected document at the same revision is still applied.
///
/// UniGetUI deserializes with System.Text.Json's defaults, whose property names are case-sensitive and whose nesting is
/// limited to 64 levels, and then requires a `version` of 1 and a `catalogs` array, each catalog an object with a
/// non-blank `id` unique ignoring case, a non-blank `name` and a `packages` array, and a `pkgFeed` that is absent, null
/// or non-blank, and each package an object with a non-blank `Id`, `Name`, `Source` and `ManagerName`, unique together
/// ignoring case within its catalog, and a `Version` that is absent or a string.
fn validate_document(document: &str) -> anyhow::Result<()> {
    use serde_json::Value;

    /// System.Text.Json's default `JsonSerializerOptions.MaxDepth`.
    const MAX_DEPTH: usize = 64;

    // UniGetUI reads every occurrence of a repeated member in turn, and fails on one of the wrong type, while `Value`
    // keeps only the last, so a repeated member is refused before parsing.
    let mut deserializer = serde_json::Deserializer::from_str(document);
    serde::de::DeserializeSeed::deserialize(UniqueMembers, &mut deserializer)
        .and_then(|()| deserializer.end())
        .context("software catalog is not JSON with unique member names")?;
    let parsed: Value = serde_json::from_str(document).context("software catalog is not JSON")?;
    ensure!(
        depth(&parsed) <= MAX_DEPTH,
        "software catalog nests deeper than {MAX_DEPTH} levels"
    );
    let root = parsed.as_object().context("software catalog is not a JSON object")?;
    ensure!(
        root.get("version").and_then(Value::as_i64) == Some(1),
        "software catalog version is not 1"
    );
    let catalogs = root
        .get("catalogs")
        .and_then(Value::as_array)
        .context("software catalog has no catalogs array")?;
    let mut catalog_ids = std::collections::HashSet::new();
    for (index, catalog) in catalogs.iter().enumerate() {
        let catalog = catalog
            .as_object()
            .with_context(|| format!("software catalog {index} is not an object"))?;
        let id = non_blank(catalog.get("id")).with_context(|| format!("software catalog {index} has no id"))?;
        non_blank(catalog.get("name")).with_context(|| format!("software catalog {index} has no name"))?;
        let packages = catalog
            .get("packages")
            .and_then(Value::as_array)
            .with_context(|| format!("software catalog {index} has no packages array"))?;
        ensure!(
            catalog_ids.insert(fold_ordinal_ignore_case(id)),
            "software catalog {index} repeats the id of another catalog"
        );
        match catalog.get("pkgFeed") {
            None | Some(Value::Null) => {}
            feed => {
                non_blank(feed).with_context(|| format!("software catalog {index} has an empty pkgFeed"))?;
            }
        }
        ensure!(
            matches!(
                catalog.get("allowUnsignedPackages"),
                None | Some(Value::Null | Value::Bool(_))
            ),
            "software catalog {index} has an allowUnsignedPackages that is not a boolean"
        );

        let mut identities = std::collections::HashSet::new();
        for (entry_index, entry) in packages.iter().enumerate() {
            let invalid = || format!("package {entry_index} of software catalog {index} is invalid");
            let entry = entry.as_object().with_context(invalid)?;
            let id = non_blank(entry.get("Id")).with_context(invalid)?;
            non_blank(entry.get("Name")).with_context(invalid)?;
            let source = non_blank(entry.get("Source")).with_context(invalid)?;
            let manager = non_blank(entry.get("ManagerName")).with_context(invalid)?;
            ensure!(
                matches!(entry.get("Version"), None | Some(Value::String(_))),
                "package {entry_index} of software catalog {index} has a version that is not a string"
            );
            ensure!(
                identities.insert((
                    fold_upper_invariant(id),
                    fold_upper_invariant(manager),
                    fold_upper_invariant(source)
                )),
                "package {entry_index} of software catalog {index} repeats another package"
            );
        }
    }
    return Ok(());

    /// Returns the string `value` holds when it is not blank, as .NET's `string.IsNullOrWhiteSpace` decides.
    fn non_blank(value: Option<&Value>) -> Option<&str> {
        value
            .and_then(Value::as_str)
            .filter(|value| !value.chars().all(char::is_whitespace))
    }

    /// Uppercases as .NET's `StringComparer.OrdinalIgnoreCase` compares, which UniGetUI uses for catalog identifiers:
    /// ICU's simple uppercase of each character, except that dotless i (U+0131) and long s (U+017F) stay themselves.
    fn fold_ordinal_ignore_case(value: &str) -> String {
        value
            .chars()
            .map(|character| match character {
                '\u{0131}' | '\u{017F}' => character,
                _ => simple_uppercase(character),
            })
            .collect()
    }

    /// Uppercases as .NET's `string.ToUpperInvariant` does, which UniGetUI uses for package identities: ICU's simple
    /// uppercase of each character, except that dotless i (U+0131) stays itself.
    fn fold_upper_invariant(value: &str) -> String {
        value
            .chars()
            .map(|character| match character {
                '\u{0131}' => character,
                _ => simple_uppercase(character),
            })
            .collect()
    }

    /// Returns the simple uppercase of `character`, as ICU's `u_toupper` does.
    ///
    /// Rust's uppercase is the full mapping, which differs from the simple one only where SpecialCasing.txt expands a
    /// character to several.
    /// Of those, only the Greek letters with ypogegrammeni have a simple uppercase in UnicodeData.txt, the
    /// corresponding letter with prosgegrammeni; every other one is its own simple uppercase.
    fn simple_uppercase(character: char) -> char {
        let mut upper = character.to_uppercase();
        match (upper.next(), upper.next()) {
            (Some(upper), None) => upper,
            _ => match u32::from(character) {
                // U+1F80..U+1F87, U+1F90..U+1F97 and U+1FA0..U+1FA7 map to U+1F88..U+1F8F, U+1F98..U+1F9F and
                // U+1FA8..U+1FAF.
                code @ (0x1F80..=0x1F87 | 0x1F90..=0x1F97 | 0x1FA0..=0x1FA7) => {
                    char::from_u32(code + 8).unwrap_or(character)
                }
                // U+1FB3, U+1FC3 and U+1FF3 map to U+1FBC, U+1FCC and U+1FFC.
                code @ (0x1FB3 | 0x1FC3 | 0x1FF3) => char::from_u32(code + 9).unwrap_or(character),
                _ => character,
            },
        }
    }

    /// Walks a JSON value and fails on an object that names a member twice.
    struct UniqueMembers;

    impl<'de> serde::de::DeserializeSeed<'de> for UniqueMembers {
        type Value = ();

        fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
            deserializer.deserialize_any(self)
        }
    }

    impl<'de> serde::de::Visitor<'de> for UniqueMembers {
        type Value = ();

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a JSON value")
        }

        fn visit_bool<E>(self, _: bool) -> Result<(), E> {
            Ok(())
        }

        fn visit_i64<E>(self, _: i64) -> Result<(), E> {
            Ok(())
        }

        fn visit_u64<E>(self, _: u64) -> Result<(), E> {
            Ok(())
        }

        fn visit_f64<E>(self, _: f64) -> Result<(), E> {
            Ok(())
        }

        fn visit_str<E>(self, _: &str) -> Result<(), E> {
            Ok(())
        }

        fn visit_unit<E>(self) -> Result<(), E> {
            Ok(())
        }

        fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut items: A) -> Result<(), A::Error> {
            while items.next_element_seed(UniqueMembers)?.is_some() {}
            Ok(())
        }

        fn visit_map<A: serde::de::MapAccess<'de>>(self, mut members: A) -> Result<(), A::Error> {
            let mut names = std::collections::HashSet::new();
            while let Some(name) = members.next_key::<String>()? {
                if !names.insert(name) {
                    return Err(serde::de::Error::custom("an object names a member twice"));
                }
                members.next_value_seed(UniqueMembers)?;
            }
            Ok(())
        }
    }

    /// Returns how many arrays and objects nest at the deepest point of `value`, counting `value` itself.
    fn depth(value: &Value) -> usize {
        match value {
            Value::Array(items) => 1 + items.iter().map(depth).max().unwrap_or(0),
            Value::Object(members) => 1 + members.values().map(depth).max().unwrap_or(0),
            _ => 0,
        }
    }
}

/// Makes the catalog file in `parent`'s UniGetUI directory hold what `state` says, or removes it when `state` deleted
/// it.
///
/// A file at the catalog's name or its temporary name that can't be removed or replaced, being read-only without
/// granting SYSTEM the access to clear that, or denying SYSTEM access, is renamed aside instead, which needs only the
/// access SYSTEM holds on the directory and changes nothing about the file through another hard link.
fn write_catalog(parent: &Dir, rule: &Rule, state: &State) -> anyhow::Result<()> {
    let dir = open_catalog_dir(parent, rule)?;
    let Some(document) = &state.document else {
        remove_or_set_aside(&dir, CATALOG_NAME)?;
        dir.sync().context("flush software catalog directory")?;
        return Ok(());
    };
    remove_or_set_aside(&dir, CATALOG_TEMP_NAME)?;
    let file = dir
        .create_file(CATALOG_TEMP_NAME, rule, FileOptions::new())
        .context("create temporary software catalog")?;
    let installed = (&file)
        .write_all(document.as_bytes())
        .context("write software catalog")
        .and_then(
            |()| match dir.persist(&file, CATALOG_TEMP_NAME, CATALOG_NAME, Replace::Allow) {
                Ok(()) => Ok(()),
                // The file stays under its temporary name when the rename is refused, as for a destination that can't be
                // replaced, so it is installed again once that destination is set aside; any other failure leaves the
                // destination in place, so that UniGetUI keeps a catalog.
                // UNTESTED: a persist failure other than a refused rename, such as a failed flush, leaves the destination
                // in place.
                // Tests can't make a flush fail; when changing this, keep `is_refused_rename` matching only the rename
                // step.
                Err(error) if is_refused_rename(&error) => {
                    if let Err(set_aside_error) = set_aside(&dir, CATALOG_NAME) {
                        return Err(anyhow::Error::new(error).context(format!(
                            "install software catalog, and set aside the existing one: {set_aside_error:#}"
                        )));
                    }
                    dir.persist(&file, CATALOG_TEMP_NAME, CATALOG_NAME, Replace::Refuse)
                        .context("install software catalog")
                }
                Err(error) => Err(error).context("install software catalog"),
            },
        );
    if let Err(error) = installed {
        let _ = dir.discard(&file, CATALOG_TEMP_NAME);
        return Err(error);
    }
    Ok(())
}

/// Reports whether `error` is the refusal of the rename itself, as for a destination that is a directory, is read-only,
/// or another process holds open without sharing deletion.
fn is_refused_rename(error: &private_fs::Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::Io { step: "rename file", source } if source.kind() == std::io::ErrorKind::PermissionDenied
    )
}

/// Removes the file `name` of `dir`, or renames it aside when it can't be removed, so that it is gone from that name.
fn remove_or_set_aside(dir: &Dir, name: &str) -> anyhow::Result<()> {
    match dir.remove_file(name) {
        Ok(_) => Ok(()),
        Err(error) => set_aside(dir, name).map_err(|set_aside_error| {
            anyhow::Error::new(error).context(format!("remove {name}, and set it aside: {set_aside_error:#}"))
        }),
    }
}

/// Opens UniGetUI's global directory, creating it when it doesn't exist.
///
/// An existing entry under the directory's name that doesn't already pass the rule is renamed aside, never followed or
/// repaired, and the directory is created again.
/// Such an entry is a link, a file, a directory that another account owns or that denies SYSTEM access, or one that
/// grants other accounts more than reading, as the directory UniGetUI's catalog editor creates with the access
/// ProgramData passes down does.
/// Repairing its access in place would not revoke a handle opened under the broader access, through which a user could
/// keep adding entries or changing its access.
/// Renaming needs only deletion access through the parent, which SYSTEM and Administrators hold whatever the entry's
/// own access.
fn open_catalog_dir(parent: &Dir, rule: &Rule) -> anyhow::Result<Dir> {
    // Each attempt but the last sets aside an entry planted again since the previous one.
    const ATTEMPTS: usize = 3;

    for _ in 1..ATTEMPTS {
        match parent.create_dir(CATALOG_DIR, rule, Existing::Check) {
            Ok(dir) => return Ok(dir),
            // A sharing violation comes from another process holding the entry open, not from the entry itself, so it
            // is reported and the entry kept, for a later retry to use once that process closes it.
            Err(error) if is_sharing_violation(&error) => {
                return Err(error).context("open software catalog directory");
            }
            // UNTESTED: an entry owned by an account the rule doesn't allow is set aside like a link.
            // Tests can't make another account own an entry without the restore privilege.
            // When changing this, keep every other failure on an existing entry setting it aside.
            Err(error) => {
                // A failure with no entry to set aside, such as one on the parent, is the one reported.
                if let Err(set_aside_error) = set_aside(parent, CATALOG_DIR) {
                    return Err(anyhow::Error::new(error).context(format!(
                        "open software catalog directory, and set it aside: {set_aside_error:#}"
                    )));
                }
            }
        }
    }
    parent
        .create_dir(CATALOG_DIR, rule, Existing::Check)
        .context("open software catalog directory")
}

fn is_sharing_violation(error: &private_fs::Error) -> bool {
    /// `ERROR_SHARING_VIOLATION`.
    const SHARING_VIOLATION: i32 = 32;

    matches!(error.kind(), ErrorKind::Io { source, .. } if source.raw_os_error() == Some(SHARING_VIOLATION))
}

/// Renames the entry `name` of `dir` to a unique name, renaming a link itself rather than what it points to.
fn set_aside(dir: &Dir, name: &str) -> anyhow::Result<()> {
    let aside = format!("{name}.set-aside-{}", Uuid::new_v4().simple());
    dir.rename(name, &aside, Replace::Refuse)
        .with_context(|| format!("set aside untrusted entry {name}"))?;
    warn!(path = %dir.path().join(name), %aside, "Set aside an untrusted software catalog entry");
    Ok(())
}

fn read_json<T: serde::de::DeserializeOwned>(dir: &Dir, rule: &Rule, name: &str) -> anyhow::Result<Option<T>> {
    let Some(file) = dir
        .open_file(name, rule, FileOptions::new().read(true))
        .context("open software catalog state")?
    else {
        return Ok(None);
    };
    let mut bytes = Vec::new();
    file.take(MAX_STATE_BYTES + 1)
        .read_to_end(&mut bytes)
        .context("read software catalog state")?;
    ensure!(
        u64::try_from(bytes.len())? <= MAX_STATE_BYTES,
        "software catalog state is larger than {MAX_STATE_BYTES} bytes"
    );
    let value = serde_json::from_slice(&bytes).context("software catalog state is malformed")?;
    Ok(Some(value))
}

fn write_json<T: Serialize>(dir: &Dir, rule: &Rule, name: &str, value: &T) -> anyhow::Result<()> {
    let bytes = serde_json::to_vec(value).context("encode software catalog state")?;
    // The lock is held, so a temporary left in place was never installed.
    dir.remove_file(STATE_TEMP_NAME)
        .context("remove abandoned temporary software catalog state")?;
    let file = dir
        .create_file(STATE_TEMP_NAME, rule, FileOptions::new())
        .context("create temporary software catalog state")?;
    let installed = (&file)
        .write_all(&bytes)
        .context("write software catalog state")
        .and_then(|()| {
            dir.persist(&file, STATE_TEMP_NAME, name, Replace::Allow)
                .context("install software catalog state")
        });
    if let Err(error) = installed {
        let _ = dir.discard(&file, STATE_TEMP_NAME);
        return Err(error);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::windows::fs::OpenOptionsExt as _;
    use std::os::windows::io::AsRawHandle as _;
    use std::process::{Command, Stdio};
    use std::sync::Arc;

    use camino::Utf8Path;
    use win_api_wrappers::identity::sid::Sid;
    use win_api_wrappers::raw::Win32::Foundation::HANDLE;
    use win_api_wrappers::raw::Win32::Security::Authorization::{GRANT_ACCESS, SE_FILE_OBJECT};
    use win_api_wrappers::raw::Win32::Security::{self, ACE_FLAGS};
    use win_api_wrappers::raw::Win32::Storage::FileSystem::{FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT};
    use win_api_wrappers::security::acl::{
        Acl, ExplicitAccess, InheritableAcl, InheritableAclKind, Trustee, set_named_security_info,
    };
    use win_api_wrappers::security::descriptor::SecurityDescriptor;
    use win_api_wrappers::str::U16CString;

    use super::*;

    const AUTHORITY: Uuid = Uuid::from_u128(0x0123_4567_89ab_4cde_8f01_2345_6789_abcd);
    /// `FILE_READ_DATA`, which is also `FILE_LIST_DIRECTORY`.
    const READ_DATA: u32 = 0x1;
    /// Every right that changes a file or a directory's entries: `FILE_WRITE_DATA` (`FILE_ADD_FILE`),
    /// `FILE_APPEND_DATA` (`FILE_ADD_SUBDIRECTORY`), `FILE_WRITE_EA`, `FILE_DELETE_CHILD`, `FILE_WRITE_ATTRIBUTES`,
    /// `DELETE`, `WRITE_DAC`, `WRITE_OWNER`, `GENERIC_ALL` and `GENERIC_WRITE`.
    const WRITE_RIGHTS: u32 =
        0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x1_0000 | 0x4_0000 | 0x8_0000 | 0x1000_0000 | 0x4000_0000;
    /// `FILE_ALL_ACCESS`.
    const FULL: u32 = 0x001F_01FF;
    /// `FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY | SYNCHRONIZE`.
    const ADD_ENTRIES: u32 = 0x0010_0006;
    /// `WRITE_DAC`.
    const WRITE_DAC: u32 = 0x4_0000;
    /// `CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE`.
    const INHERITED_BY_CHILDREN: u32 = 0x3;

    /// A machine in a temporary directory: the shared Devolutions directory and the Agent's state directory.
    struct Machine {
        root: tempfile::TempDir,
        locations: Locations,
        rules: Rules,
    }

    impl Drop for Machine {
        /// Removes the test directory, first resetting the access and read-only attribute of entries a test left
        /// obstructed, which the current user owns and can still change the access of.
        fn drop(&mut self) {
            let path = self.path().to_owned();
            if std::fs::remove_dir_all(&path).is_err() && path.exists() {
                let quiet = |program: &str, args: &[&str]| {
                    let _ = Command::new(program)
                        .args(args)
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status();
                };
                quiet("icacls", &[path.as_str(), "/reset", "/T", "/C", "/Q"]);
                quiet("attrib", &["-R", &format!("{path}\\*"), "/S", "/D"]);
                let _ = std::fs::remove_dir_all(&path);
            }
        }
    }
    impl Machine {
        fn new() -> Self {
            // The directories above must pass private-fs's check, so a temporary directory that other accounts can
            // replace makes every test fail, as it does for the private-fs suite.
            let root = tempfile::tempdir().expect("create test directory");
            let path = Utf8Path::from_path(root.path())
                .expect("the test directory path is UTF-8")
                .to_owned();
            let Rules { catalog, .. } = Rules::system();
            // The current user stands in for SYSTEM, which the test does not run as.
            let rules = Rules {
                catalog: catalog
                    .owner(Account::CurrentUser)
                    .grant(Account::CurrentUser, Access::Full),
                state: Rule::new()
                    .owner(Account::CurrentUser)
                    .grant(Account::CurrentUser, Access::Full),
            };
            // The installer creates the shared directory.
            std::fs::create_dir_all(path.join("Devolutions")).expect("create shared directory");
            Self {
                locations: Locations {
                    catalog_parent: path.join("Devolutions"),
                    state: path.join("Agent").join("software-catalog"),
                },
                rules,
                root,
            }
        }

        fn path(&self) -> &Utf8Path {
            Utf8Path::from_path(self.root.path()).expect("the test directory path is UTF-8")
        }

        fn catalog_dir(&self) -> Utf8PathBuf {
            self.locations.catalog_parent.join("UniGetUI")
        }

        fn catalog_path(&self) -> Utf8PathBuf {
            self.catalog_dir().join("SoftwareCatalog.json")
        }

        fn catalog(&self) -> Option<String> {
            match std::fs::read_to_string(self.catalog_path()) {
                Ok(catalog) => Some(catalog),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => panic!("read catalog: {error}"),
            }
        }

        fn publish(&self, revision: i64, document: &str) -> anyhow::Result<()> {
            self.sync(revision, catalog_sync::Content::Document(document.to_owned()))
        }

        fn delete(&self, revision: i64) -> anyhow::Result<()> {
            self.sync(revision, catalog_sync::Content::Delete(true))
        }

        fn sync(&self, revision: i64, content: catalog_sync::Content) -> anyhow::Result<()> {
            self.sync_as(AUTHORITY, revision, content)
        }

        fn sync_as(&self, authority_id: Uuid, revision: i64, content: catalog_sync::Content) -> anyhow::Result<()> {
            sync(
                &self.locations,
                &self.rules,
                authority_id,
                CatalogSync {
                    revision,
                    content: Some(content),
                },
                &|| false,
            )
        }
    }

    /// A document UniGetUI loads, with one package whose version is left out, as UniGetUI's editor writes it.
    fn document(name: &str) -> String {
        format!(
            r#"{{"version":1,"catalogs":[{{"id":"{name}","name":"{name}","pkgFeed":null,"packages":[{{"Id":"Git.Git","Name":"Git","Source":"winget","ManagerName":"WinGet"}}]}}]}}"#
        )
    }

    fn users() -> Sid {
        Sid::from_well_known(Security::WinBuiltinUsersSid, None).expect("make the Users SID")
    }

    fn allowed(kind: Security::WELL_KNOWN_SID_TYPE) -> Sid {
        Sid::from_well_known(kind, None).expect("make a well-known SID")
    }

    fn current_user() -> Sid {
        win_api_wrappers::token::Token::current_process_token()
            .sid_and_attributes()
            .expect("read the process user")
            .sid
    }

    /// Reads the allow entries of a protected, allow-only DACL, without following a reparse point.
    fn entries(path: &Utf8Path) -> Vec<(Sid, u32, u32)> {
        let file = std::fs::OpenOptions::new()
            .access_mode(0x0002_0000) // READ_CONTROL
            .share_mode(0x7)
            .custom_flags((FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).0)
            .open(path)
            .expect("open to read security");
        SecurityDescriptor::of_handle(HANDLE(file.as_raw_handle()), SE_FILE_OBJECT)
            .expect("read security descriptor")
            .protected_allow_entries()
            .expect("read protected allow entries")
            .into_iter()
            .map(|entry| (entry.sid, entry.mask, entry.flags))
            .collect()
    }

    /// Fails unless Users can read `path` and only SYSTEM, Administrators and the current user, standing in for SYSTEM,
    /// can change it.
    fn assert_read_only_for_users(path: &Utf8Path) {
        let entries = entries(path);
        let writers = [
            allowed(Security::WinLocalSystemSid),
            allowed(Security::WinBuiltinAdministratorsSid),
            current_user(),
        ];
        for (sid, mask, _) in &entries {
            assert!(
                mask & WRITE_RIGHTS == 0 || writers.contains(sid),
                "{path}: an account other than SYSTEM and Administrators can change it: {entries:?}"
            );
        }
        assert!(
            entries
                .iter()
                .any(|(sid, mask, _)| *sid == users() && mask & READ_DATA != 0),
            "{path}: Users cannot read it: {entries:?}"
        );
    }

    /// Sets the DACL of `path` through the path, as an installer or another program would.
    fn set_dacl(path: &Utf8Path, entries: &[(Sid, u32, u32)]) {
        let entries: Vec<_> = entries
            .iter()
            .map(|(sid, mask, flags)| ExplicitAccess {
                access_permissions: *mask,
                access_mode: GRANT_ACCESS,
                inheritance: ACE_FLAGS(*flags),
                trustee: Trustee::Sid(sid.clone()),
            })
            .collect();
        let acl = Acl::new().and_then(|acl| acl.set_entries(&entries)).expect("build ACL");
        set_named_security_info(
            &U16CString::from_str(path.as_str()).expect("path has no NUL"),
            SE_FILE_OBJECT,
            None,
            None,
            Some(&InheritableAcl {
                kind: InheritableAclKind::Protected,
                acl,
            }),
            None,
        )
        .expect("set DACL");
    }

    // oracle: reference Devolutions/UniGetUI@be8050cf4aee:src/UniGetUI.Core.Data/CoreData.cs
    #[test]
    fn a_published_catalog_is_where_unigetui_reads_it_and_users_can_only_read_it() {
        let machine = Machine::new();
        machine.publish(1, &document("a")).expect("publish revision 1");
        assert_eq!(machine.catalog(), Some(document("a")));
        // oracle: regression DGW-523
        assert_read_only_for_users(&machine.catalog_dir());
        assert_read_only_for_users(&machine.catalog_path());
    }

    // oracle: regression DGW-523
    #[test]
    fn an_older_revision_never_replaces_a_newer_one() {
        let machine = Machine::new();
        machine.publish(2, &document("new")).expect("publish revision 2");
        assert!(machine.publish(1, &document("old")).is_err());
        assert_eq!(machine.catalog(), Some(document("new")));
    }

    // oracle: regression DGW-523
    #[test]
    fn an_older_document_never_brings_back_a_deleted_catalog() {
        let machine = Machine::new();
        machine.publish(1, &document("a")).expect("publish revision 1");
        machine.delete(2).expect("delete at revision 2");
        assert_eq!(machine.catalog(), None);
        assert!(machine.publish(1, &document("a")).is_err());
        assert_eq!(machine.catalog(), None);
    }

    // DVLS sends the revision it targets again until the Agent reports it applied.
    // oracle: reference Devolutions/RDM@90dbb49ba1ba:DVLS/Server/server/Common/V2/Infractructure/Persistence/DeviceManagementCatalogDeploymentDataStore.cs
    #[test]
    fn the_applied_revision_sent_again_succeeds_and_restores_its_catalog() {
        let machine = Machine::new();
        machine.publish(3, &document("a")).expect("publish revision 3");
        std::fs::remove_file(machine.catalog_path()).expect("remove catalog");
        machine.publish(3, &document("a")).expect("publish revision 3 again");
        assert_eq!(machine.catalog(), Some(document("a")));
    }

    // oracle: regression DGW-523
    #[test]
    fn concurrent_revisions_leave_the_newest_catalog() {
        let machine = Arc::new(Machine::new());
        let workers: Vec<_> = [5, 2, 8, 1, 7, 3, 6, 4]
            .into_iter()
            .map(|revision| {
                let machine = Arc::clone(&machine);
                std::thread::spawn(move || {
                    let _ = machine.publish(revision, &document(&revision.to_string()));
                })
            })
            .collect();
        for worker in workers {
            worker.join().expect("worker does not panic");
        }
        assert_eq!(machine.catalog(), Some(document("8")));
        assert!(machine.publish(7, &document("7")).is_err());
        assert_eq!(machine.catalog(), Some(document("8")));
    }

    // Any user can add an entry to the shared Devolutions directory, and UniGetUI reads the catalog by path.
    // oracle: regression DGW-523
    #[test]
    fn a_junction_planted_as_the_catalog_directory_is_set_aside_not_followed() {
        let machine = Machine::new();
        let elsewhere = machine.path().join("elsewhere");
        std::fs::create_dir_all(&elsewhere).expect("create junction target");
        std::fs::create_dir_all(&machine.locations.catalog_parent).expect("create parent");
        let status = Command::new("cmd")
            .args(["/C", "mklink", "/J", machine.catalog_dir().as_str(), elsewhere.as_str()])
            .stdout(Stdio::null())
            .status()
            .expect("run mklink");
        assert!(status.success(), "mklink /J exited with {status}");

        machine.publish(1, &document("a")).expect("publish revision 1");
        assert_eq!(std::fs::read_dir(&elsewhere).expect("list junction target").count(), 0);
        let catalog_dir = std::fs::symlink_metadata(machine.catalog_dir()).expect("inspect catalog directory");
        assert!(catalog_dir.is_dir() && !catalog_dir.is_symlink());
        assert_eq!(machine.catalog(), Some(document("a")));
    }

    // oracle: regression DGW-523
    #[test]
    fn a_planted_directory_that_denies_the_agent_access_is_set_aside() {
        let machine = Machine::new();
        // The directory is left empty, so that the test can remove it through its parent once it is set aside.
        std::fs::create_dir_all(machine.catalog_dir()).expect("create catalog directory");
        // An OWNER RIGHTS entry takes away the READ_CONTROL and WRITE_DAC its owner otherwise keeps, so the current
        // user, standing in for SYSTEM, can neither read nor repair the directory's access, yet can still list it.
        let owner_rights =
            Sid::from_well_known(Security::WinCreatorOwnerRightsSid, None).expect("make OWNER RIGHTS SID");
        // FILE_LIST_DIRECTORY, FILE_TRAVERSE, FILE_READ_ATTRIBUTES and SYNCHRONIZE.
        set_dacl(&machine.catalog_dir(), &[(owner_rights, 0x0010_00A1, 0)]);

        machine.publish(1, &document("a")).expect("publish revision 1");
        assert_eq!(machine.catalog(), Some(document("a")));
        assert_read_only_for_users(&machine.catalog_dir());
    }

    // oracle: regression DGW-523
    #[test]
    fn a_directory_planted_under_the_catalog_names_does_not_block_publishing_or_deleting() {
        let machine = Machine::new();
        machine.publish(1, &document("a")).expect("publish revision 1");
        std::fs::remove_file(machine.catalog_path()).expect("remove catalog");
        std::fs::create_dir(machine.catalog_path()).expect("plant directory under the catalog name");
        std::fs::create_dir(machine.catalog_dir().join("SOFTWARECATALOG.JSON.AGENT.TMP"))
            .expect("plant directory under the temporary name");

        machine.publish(2, &document("b")).expect("publish revision 2");
        assert_eq!(machine.catalog(), Some(document("b")));
        std::fs::remove_file(machine.catalog_path()).expect("remove catalog");
        std::fs::create_dir(machine.catalog_path()).expect("plant directory under the catalog name again");
        machine.delete(3).expect("delete at revision 3");
        assert!(std::fs::symlink_metadata(machine.catalog_path()).is_err());
    }

    // oracle: regression DGW-523
    #[test]
    fn a_catalog_directory_the_agent_cannot_write_in_is_replaced() {
        let machine = Machine::new();
        std::fs::create_dir_all(machine.catalog_dir()).expect("create catalog directory");
        // FILE_GENERIC_READ | FILE_GENERIC_EXECUTE, for the current user standing in for SYSTEM.
        set_dacl(
            &machine.catalog_dir(),
            &[(current_user(), 0x0012_00A9, INHERITED_BY_CHILDREN)],
        );

        machine.publish(1, &document("a")).expect("publish revision 1");
        assert_eq!(machine.catalog(), Some(document("a")));
        assert_read_only_for_users(&machine.catalog_dir());
    }

    // oracle: regression DGW-523
    #[test]
    fn other_content_at_the_applied_revision_is_refused_and_leaves_the_catalog() {
        let machine = Machine::new();
        machine.publish(1, &document("a")).expect("publish revision 1");
        assert!(machine.publish(1, &document("b")).is_err());
        assert!(machine.delete(1).is_err());
        assert_eq!(machine.catalog(), Some(document("a")));
        machine.publish(1, &document("a")).expect("publish revision 1 again");
        assert_eq!(machine.catalog(), Some(document("a")));
    }

    // OrdinalIgnoreCase keeps dotless i and long s apart from I and S, and ToUpperInvariant keeps dotless i apart from I.
    // oracle: reference dotnet/runtime@6d574553e558:src/native/libs/System.Globalization.Native/pal_common.c
    #[rstest::rstest]
    #[case::catalog_ids_dotless_i(
        r#"{"version":1,"catalogs":[{"id":"ı","name":"a","packages":[]},{"id":"I","name":"b","packages":[]}]}"#
    )]
    #[case::catalog_ids_long_s(
        r#"{"version":1,"catalogs":[{"id":"ſ","name":"a","packages":[]},{"id":"s","name":"b","packages":[]}]}"#
    )]
    #[case::package_ids_dotless_i(
        r#"{"version":1,"catalogs":[{"id":"a","name":"a","packages":[{"Id":"ı","Name":"x","Source":"s","ManagerName":"m"},{"Id":"I","Name":"y","Source":"s","ManagerName":"m"}]}]}"#
    )]
    fn identifiers_that_dotnet_keeps_distinct_are_accepted(#[case] document: &str) {
        let machine = Machine::new();
        machine.publish(1, document).expect("publish revision 1");
        assert_eq!(machine.catalog().as_deref(), Some(document));
    }
    // .NET's OrdinalIgnoreCase and ToUpperInvariant use simple case mapping, which keeps ß and SS distinct.
    // oracle: spec Unicode "UAX 44 Unicode Character Database" §Simple_Uppercase_Mapping
    #[test]
    fn package_ids_that_differ_only_under_full_case_mapping_are_distinct() {
        let machine = Machine::new();
        let document = r#"{"version":1,"catalogs":[{"id":"a","name":"a","packages":[{"Id":"ß","Name":"x","Source":"s","ManagerName":"m"},{"Id":"SS","Name":"y","Source":"s","ManagerName":"m"}]}]}"#;
        machine.publish(1, document).expect("publish revision 1");
        assert_eq!(machine.catalog().as_deref(), Some(document));
    }

    // oracle: regression DGW-523
    #[test]
    fn an_obsolete_revision_does_not_replace_another_authority_s_newer_catalog() {
        let machine = Machine::new();
        let other = Uuid::from_u128(0xfedc_ba98_7654_4321_8fed_cba9_8765_4321);
        machine.publish(5, &document("first")).expect("publish revision 5");
        machine
            .sync_as(other, 1, catalog_sync::Content::Document(document("other")))
            .expect("publish the other authority's revision 1");
        assert!(machine.publish(4, &document("first-old")).is_err());
        assert_eq!(machine.catalog(), Some(document("other")));
    }
    // oracle: regression DGW-523
    #[test]
    fn a_hard_link_planted_as_the_catalog_is_replaced_not_written_through() {
        let machine = Machine::new();
        machine.publish(1, &document("a")).expect("publish revision 1");
        std::fs::remove_file(machine.catalog_path()).expect("remove catalog");
        let victim = machine.path().join("victim.txt");
        std::fs::write(&victim, "victim").expect("write victim");
        std::fs::hard_link(&victim, machine.catalog_path()).expect("plant hard link in the checked directory");

        machine.publish(2, &document("b")).expect("publish revision 2");
        assert_eq!(machine.catalog(), Some(document("b")));
        assert_eq!(std::fs::read_to_string(&victim).expect("read victim"), "victim");
    }

    // DVLS resends a revision whose result it didn't receive, and another authority may have published in between.
    // oracle: regression DGW-523
    #[test]
    fn a_retry_of_an_applied_revision_keeps_another_authority_s_later_catalog() {
        let machine = Machine::new();
        let other = Uuid::from_u128(0xfedc_ba98_7654_4321_8fed_cba9_8765_4321);
        machine.publish(1, &document("first")).expect("publish revision 1");
        machine
            .sync_as(other, 7, catalog_sync::Content::Document(document("other")))
            .expect("publish the other authority's revision 7");

        machine.publish(1, &document("first")).expect("retry revision 1");
        assert_eq!(machine.catalog(), Some(document("other")));
    }

    // A revision recorded but not installed, because the catalog write failed, is installed by its retry even after
    // another authority published, so the authority's retries never stop at a catalog that never reached the file.
    // oracle: regression DGW-523
    #[test]
    fn a_retry_installs_a_revision_whose_write_failed_after_another_authority_published() {
        let machine = Machine::new();
        let other = Uuid::from_u128(0xfedc_ba98_7654_4321_8fed_cba9_8765_4321);
        machine.publish(1, &document("first")).expect("publish revision 1");
        let holder = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0x4)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
            .open(machine.catalog_dir())
            .expect("hold the catalog directory open");
        assert!(machine.publish(2, &document("second")).is_err());
        drop(holder);
        machine
            .sync_as(other, 7, catalog_sync::Content::Document(document("other")))
            .expect("publish the other authority's revision 7");

        machine.publish(2, &document("second")).expect("retry revision 2");
        assert_eq!(machine.catalog(), Some(document("second")));
    }

    // A failed publication leaves the catalog of the authority that published before, so that authority's deletion still
    // removes it, and the failed authority's deletion does not.
    // oracle: regression DGW-523
    #[test]
    fn a_failed_publication_leaves_the_catalog_to_the_authority_that_installed_it() {
        let machine = Machine::new();
        let other = Uuid::from_u128(0xfedc_ba98_7654_4321_8fed_cba9_8765_4321);
        machine.publish(1, &document("first")).expect("publish revision 1");
        let holder = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0x4)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
            .open(machine.catalog_dir())
            .expect("hold the catalog directory open");
        assert!(
            machine
                .sync_as(other, 7, catalog_sync::Content::Document(document("other")))
                .is_err()
        );
        drop(holder);

        machine
            .sync_as(other, 8, catalog_sync::Content::Delete(true))
            .expect("the other authority deletes at revision 8");
        assert_eq!(machine.catalog(), Some(document("first")));
        machine.delete(2).expect("delete at revision 2");
        assert_eq!(machine.catalog(), None);
    }
    // A crash after another authority's catalog reached the file, but before the installed record named it, leaves that
    // catalog to the authority that wrote it.
    // oracle: regression DGW-523
    #[test]
    fn a_catalog_written_before_a_crash_belongs_to_the_authority_that_wrote_it() {
        let machine = Machine::new();
        let other = Uuid::from_u128(0xfedc_ba98_7654_4321_8fed_cba9_8765_4321);
        machine.publish(1, &document("first")).expect("publish revision 1");
        {
            let state_dir =
                Dir::create_base(&machine.locations.state, &machine.rules.state).expect("open the state directory");
            let crashed = State {
                revision: 7,
                document: Some(document("other")),
                completed: false,
            };
            write_json(&state_dir, &machine.rules.state, &format!("{other}.json"), &crashed)
                .expect("record revision 7");
            let pending = Installed {
                authority: other,
                revision: 7,
            };
            write_json(&state_dir, &machine.rules.state, PENDING_NAME, &pending).expect("record it pending");
            std::fs::write(machine.catalog_path(), document("other")).expect("write its catalog");
        }

        machine.delete(2).expect("delete at revision 2");
        assert_eq!(machine.catalog(), Some(document("other")));
        machine
            .sync_as(other, 8, catalog_sync::Content::Delete(true))
            .expect("the other authority deletes at revision 8");
        assert_eq!(machine.catalog(), None);
    }
    // A deletion means its authority publishes no catalog, not that no catalog may exist.
    // oracle: regression DGW-523
    #[test]
    fn a_deletion_keeps_another_authority_s_catalog() {
        let machine = Machine::new();
        let other = Uuid::from_u128(0xfedc_ba98_7654_4321_8fed_cba9_8765_4321);
        machine.publish(1, &document("first")).expect("publish revision 1");
        machine
            .sync_as(other, 7, catalog_sync::Content::Document(document("other")))
            .expect("publish the other authority's revision 7");

        machine.delete(2).expect("delete at revision 2");
        assert_eq!(machine.catalog(), Some(document("other")));
        machine.delete(2).expect("retry the deletion");
        assert_eq!(machine.catalog(), Some(document("other")));
    }
    // oracle: regression DGW-523
    #[test]
    fn a_catalog_directory_another_process_holds_open_is_kept_for_a_retry() {
        let machine = Machine::new();
        machine.publish(1, &document("a")).expect("publish revision 1");
        // FILE_SHARE_DELETE alone, so that the Agent's open fails on sharing while a rename still could succeed.
        let holder = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0x4)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
            .open(machine.catalog_dir())
            .expect("hold the catalog directory open");

        assert!(machine.publish(2, &document("b")).is_err());
        assert_eq!(machine.catalog(), Some(document("a")));
        drop(holder);
        machine
            .publish(2, &document("b"))
            .expect("publish revision 2 once the directory is closed");
        assert_eq!(machine.catalog(), Some(document("b")));
        assert_eq!(
            std::fs::read_dir(&machine.locations.catalog_parent)
                .expect("list the shared directory")
                .count(),
            1,
            "nothing was set aside"
        );
    }

    // UniGetUI's catalog editor creates the directory with the entries ProgramData passes down, which let Users add files,
    // and a handle opened under such access keeps it after the access changes.
    // oracle: regression DGW-523
    #[test]
    fn a_catalog_directory_others_can_change_is_replaced_not_repaired() {
        let machine = Machine::new();
        std::fs::create_dir_all(machine.catalog_dir()).expect("create catalog directory");
        set_dacl(
            &machine.catalog_dir(),
            &[
                (current_user(), FULL, INHERITED_BY_CHILDREN),
                (users(), ADD_ENTRIES | READ_DATA | WRITE_DAC, INHERITED_BY_CHILDREN),
            ],
        );
        let retained = std::fs::OpenOptions::new()
            .access_mode(WRITE_DAC)
            .share_mode(0x7)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
            .open(machine.catalog_dir())
            .expect("retain a handle that can change the directory's access");

        machine.publish(1, &document("a")).expect("publish revision 1");
        let published = std::fs::OpenOptions::new()
            .access_mode(0)
            .share_mode(0x7)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
            .open(machine.catalog_dir())
            .expect("open the published directory");
        assert_ne!(
            private_fs::file_id(&retained, &machine.catalog_dir()).expect("read retained ID"),
            private_fs::file_id(&published, &machine.catalog_dir()).expect("read published ID")
        );
        assert_read_only_for_users(&machine.catalog_dir());
        assert_eq!(machine.catalog(), Some(document("a")));
    }

    // oracle: regression DGW-523
    #[test]
    fn the_shared_devolutions_directory_is_left_unchanged() {
        let machine = Machine::new();
        std::fs::create_dir_all(&machine.locations.catalog_parent).expect("create parent");
        let shared = [
            (current_user(), FULL, INHERITED_BY_CHILDREN),
            (users(), ADD_ENTRIES, 0x2), // CONTAINER_INHERIT_ACE
        ];
        set_dacl(&machine.locations.catalog_parent, &shared);
        let before = entries(&machine.locations.catalog_parent);

        machine.publish(1, &document("a")).expect("publish revision 1");
        assert_eq!(entries(&machine.locations.catalog_parent), before);
    }

    // oracle: reference Devolutions/UniGetUI@54196759d644:src/UniGetUI.Avalonia/Models/SoftwareCatalog.cs
    #[rstest::rstest]
    #[case::not_an_object("[]")]
    #[case::repeated_member_whose_first_value_is_invalid(r#"{"version":"bad","version":1,"catalogs":[]}"#)]
    #[case::version_2(r#"{"version":2,"catalogs":[]}"#)]
    #[case::version_as_a_string(r#"{"version":"1","catalogs":[]}"#)]
    #[case::version_with_a_fraction(r#"{"version":1.0,"catalogs":[]}"#)]
    #[case::catalogs_in_another_case(r#"{"version":1,"Catalogs":[]}"#)]
    #[case::catalog_without_fields(r#"{"version":1,"catalogs":[{}]}"#)]
    #[case::catalog_with_a_null_entry(r#"{"version":1,"catalogs":[null]}"#)]
    #[case::catalog_with_a_blank_name(r#"{"version":1,"catalogs":[{"id":"a","name":" ","packages":[]}]}"#)]
    #[case::catalog_without_packages(r#"{"version":1,"catalogs":[{"id":"a","name":"a"}]}"#)]
    #[case::catalog_with_a_blank_feed(r#"{"version":1,"catalogs":[{"id":"a","name":"a","packages":[],"pkgFeed":""}]}"#)]
    #[case::catalogs_with_one_id_in_two_cases(
        r#"{"version":1,"catalogs":[{"id":"a","name":"a","packages":[]},{"id":"A","name":"b","packages":[]}]}"#
    )]
    #[case::package_without_a_manager(
        r#"{"version":1,"catalogs":[{"id":"a","name":"a","packages":[{"Id":"x","Name":"x","Source":"s"}]}]}"#
    )]
    #[case::package_with_a_null_version(
        r#"{"version":1,"catalogs":[{"id":"a","name":"a","packages":[{"Id":"x","Name":"x","Source":"s","ManagerName":"m","Version":null}]}]}"#
    )]
    #[case::package_fields_in_another_case(
        r#"{"version":1,"catalogs":[{"id":"a","name":"a","packages":[{"id":"x","name":"x","source":"s","managerName":"m"}]}]}"#
    )]
    #[case::one_package_twice_in_two_cases(
        r#"{"version":1,"catalogs":[{"id":"a","name":"a","packages":[{"Id":"x","Name":"x","Source":"s","ManagerName":"m"},{"Id":"X","Name":"y","Source":"S","ManagerName":"M"}]}]}"#
    )]
    // U+1F80's simple uppercase is U+1F88, while its full uppercase is U+1F08 U+0399.
    // oracle: spec Unicode "UAX 44 Unicode Character Database" §Simple_Uppercase_Mapping
    #[case::one_package_twice_under_simple_case_mapping(
        r#"{"version":1,"catalogs":[{"id":"a","name":"a","packages":[{"Id":"ᾀ","Name":"x","Source":"s","ManagerName":"m"},{"Id":"ᾈ","Name":"y","Source":"s","ManagerName":"m"}]}]}"#
    )]
    // ToUpperInvariant maps long s to S, so UniGetUI's package keys merge ſ and s.
    // oracle: reference dotnet/runtime@6d574553e558:src/native/libs/System.Globalization.Native/pal_casing.c
    #[case::one_package_twice_under_invariant_uppercase(
        r#"{"version":1,"catalogs":[{"id":"a","name":"a","packages":[{"Id":"ſ","Name":"x","Source":"s","ManagerName":"m"},{"Id":"s","Name":"y","Source":"s","ManagerName":"m"}]}]}"#
    )]
    fn a_document_unigetui_rejects_is_refused_and_leaves_its_revision_open(#[case] invalid: &str) {
        let machine = Machine::new();
        assert!(machine.publish(1, invalid).is_err());
        assert_eq!(machine.catalog(), None);
        machine
            .publish(1, &document("a"))
            .expect("publish a corrected revision 1");
        assert_eq!(machine.catalog(), Some(document("a")));
    }

    // System.Text.Json's default MaxDepth is 64.
    // oracle: spec Microsoft Learn "JsonSerializerOptions.MaxDepth Property" §Remarks
    #[test]
    fn a_document_nested_deeper_than_unigetui_reads_is_refused() {
        let machine = Machine::new();
        let nested = format!("{}{}", "[".repeat(64), "]".repeat(64));
        let deep = format!(r#"{{"version":1,"catalogs":[],"extra":{nested}}}"#);
        assert!(machine.publish(1, &deep).is_err());
        assert_eq!(machine.catalog(), None);
    }

    // oracle: regression DGW-523
    #[test]
    fn a_cancelled_synchronization_changes_nothing() {
        let machine = Machine::new();
        machine.publish(1, &document("a")).expect("publish revision 1");
        let cancelled = sync(
            &machine.locations,
            &machine.rules,
            AUTHORITY,
            CatalogSync {
                revision: 2,
                content: Some(catalog_sync::Content::Delete(true)),
            },
            &|| true,
        );
        assert!(cancelled.is_err());
        assert_eq!(machine.catalog(), Some(document("a")));
        machine.publish(2, &document("b")).expect("publish revision 2");
        assert_eq!(machine.catalog(), Some(document("b")));
    }

    // oracle: regression DGW-523
    #[test]
    fn a_missing_shared_directory_is_not_created() {
        let machine = Machine::new();
        std::fs::remove_dir(&machine.locations.catalog_parent).expect("remove shared directory");
        assert!(machine.publish(1, &document("a")).is_err());
        assert!(!machine.locations.catalog_parent.exists());
        assert!(!machine.locations.state.exists());
    }

    // An administrator or another tool can leave a file that is read-only and denies SYSTEM access under a name the Agent
    // writes.
    // oracle: regression DGW-523
    #[test]
    fn read_only_files_that_deny_the_agent_access_do_not_block_publishing_or_deleting() {
        let machine = Machine::new();
        machine.publish(1, &document("a")).expect("publish revision 1");
        for name in ["SoftwareCatalog.json", "SoftwareCatalog.json.agent.tmp"] {
            obstruct(&machine.catalog_dir().join(name));
        }

        machine.publish(2, &document("b")).expect("publish revision 2");
        assert_eq!(machine.catalog(), Some(document("b")));
        obstruct(&machine.catalog_path());
        machine.delete(3).expect("delete at revision 3");
        assert_eq!(machine.catalog(), None);
    }

    /// Plants a read-only file at `path` that gives its owner, the current user standing in for SYSTEM, nothing but
    /// reading its attributes, without SYNCHRONIZE.
    fn obstruct(path: &Utf8Path) {
        if !path.exists() {
            std::fs::write(path, "planted").expect("plant file");
        }
        let mut permissions = std::fs::metadata(path).expect("read metadata").permissions();
        permissions.set_readonly(true);
        std::fs::set_permissions(path, permissions).expect("make read-only");
        let owner_rights =
            Sid::from_well_known(Security::WinCreatorOwnerRightsSid, None).expect("make OWNER RIGHTS SID");
        // FILE_READ_ATTRIBUTES, and READ_CONTROL and WRITE_DAC, which don't let the Agent remove or replace the file,
        // so that the test can remove it afterwards.
        set_dacl(path, &[(owner_rights, 0x6_0080, 0)]);
    }
}
