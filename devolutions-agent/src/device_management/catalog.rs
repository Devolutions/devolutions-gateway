//! Writes the software catalog that the Authority publishes where UniGetUI reads it.
//!
//! UniGetUI reads the machine-wide catalog from `SoftwareCatalog.json` in its global directory,
//! `%ProgramData%\Devolutions\UniGetUI`, as a JSON object with `version` 1 and a `catalogs` array.
//! The Agent keeps, for each identity, the revision it last applied and that revision's content in its own data
//! directory, where only SYSTEM can write, so that an older revision never replaces a newer one, and an older document
//! never brings back a catalog that a newer revision deleted.

use std::io::{Read as _, Write as _};

use agent_channel_proto::{CatalogSync, catalog_sync};
use anyhow::{Context as _, bail, ensure};
use camino::Utf8PathBuf;
use parking_lot::Mutex;
use private_fs::{Access, Account, Dir, EntryKind, Existing, FileOptions, Replace, Rule, Share};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

const CATALOG_DIR: &str = "UniGetUI";
const CATALOG_NAME: &str = "SoftwareCatalog.json";
const CATALOG_TEMP_NAME: &str = "SoftwareCatalog.json.agent.tmp";
/// Where the applied revisions live below the Agent data directory.
const STATE_DIR: [&str; 2] = ["device-management", "software-catalog"];
const STATE_TEMP_NAME: &str = "state.tmp";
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
    /// An account other than SYSTEM cannot create what these rules describe, so synchronization fails there.
    // UNTESTED: these rules hold for the files the Agent service writes. Tests run as an ordinary user with test rules.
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
                .grant(Account::Users, Access::Read),
            state: Rule::new().owner(Account::System).grant(Account::System, Access::Full),
        }
    }
}

/// The revision last applied for an identity, and its catalog, `None` when the revision deleted it.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct State {
    revision: i64,
    document: Option<String>,
}

/// Applies `request` for the identity `identity_id`, and fails when the catalog is not left as the request asks.
///
/// The revision last applied is applied again when requested again, so a catalog that a crash left unwritten or that
/// someone else changed matches it again.
/// An older revision, or the revision applied with other content, fails and changes nothing.
///
/// Each identity has its own revisions, but there is one catalog file, so when several authorities publish a catalog,
/// the one applied last is the one UniGetUI reads.
pub(super) fn sync(
    locations: &Locations,
    rules: &Rules,
    identity_id: Uuid,
    request: CatalogSync,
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
    };

    let _guard = SYNC.lock();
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
    let state_name = format!("{identity_id}.json");

    match read_state(&state_dir, &rules.state, &state_name)? {
        // Another authority's catalog may have replaced this identity's since, so an obsolete request writes nothing.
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
            write_catalog(locations, &rules.catalog, &applied)
        }
        _ => {
            // INVARIANT: the state is durable before the catalog changes, so that after a crash in between, the newer
            // revision is the one a later request compares with and applies again.
            write_state(&state_dir, &rules.state, &state_name, &requested)?;
            write_catalog(locations, &rules.catalog, &requested)
        }
    }
}

/// Checks the shape UniGetUI requires before reading anything else of the catalog.
fn validate_document(document: &str) -> anyhow::Result<()> {
    let parsed: serde_json::Value = serde_json::from_str(document).context("software catalog is not JSON")?;
    ensure!(
        parsed["version"].as_u64() == Some(1) && parsed["catalogs"].is_array(),
        "software catalog is not a version 1 document with a catalogs array"
    );
    Ok(())
}

/// Makes the catalog file hold what `state` says, or removes it when `state` deleted it.
fn write_catalog(locations: &Locations, rule: &Rule, state: &State) -> anyhow::Result<()> {
    // The parent is shared with other Devolutions products: it is only checked, never changed.
    let parent = Dir::create_base(&locations.catalog_parent, rule).context("open software catalog parent directory")?;
    let dir = open_catalog_dir(&parent, rule)?;
    // Until its access was narrowed, any user could add entries here, such as a directory under a name the Agent writes,
    // which would make every later write or removal fail.
    for entry in dir.entries().context("list software catalog directory")? {
        let Some(name) = entry.name.to_str() else {
            continue;
        };
        let reserved = [CATALOG_NAME, CATALOG_TEMP_NAME]
            .iter()
            .any(|reserved| reserved.eq_ignore_ascii_case(name));
        if reserved && entry.kind != EntryKind::File {
            set_aside(&dir, name)?;
        }
    }
    let Some(document) = &state.document else {
        dir.remove_file(CATALOG_NAME).context("remove software catalog")?;
        dir.sync().context("flush software catalog directory")?;
        return Ok(());
    };
    dir.remove_file(CATALOG_TEMP_NAME)
        .context("remove abandoned temporary software catalog")?;
    let file = dir
        .create_file(CATALOG_TEMP_NAME, rule, FileOptions::new())
        .context("create temporary software catalog")?;
    let installed = (&file)
        .write_all(document.as_bytes())
        .context("write software catalog")
        .and_then(|()| {
            dir.persist(&file, CATALOG_TEMP_NAME, CATALOG_NAME, Replace::Allow)
                .context("install software catalog")
        });
    if let Err(error) = installed {
        let _ = dir.discard(&file, CATALOG_TEMP_NAME);
        return Err(error);
    }
    Ok(())
}

/// Opens UniGetUI's global directory, creating it, or bringing its access into line through the handle opened on it.
///
/// UniGetUI's catalog editor creates the directory with the access ProgramData passes down, which lets any user add
/// entries, such as a catalog of their own after a deletion, so its access is narrowed.
/// Any user can also add an entry to the shared parent, and UniGetUI reads the catalog by path, so an entry under the
/// directory's name that the Agent can't open as a directory in line with the rule, such as a link, a file, or a
/// directory that another account owns or that denies SYSTEM access, is renamed aside, never followed, and the
/// directory is created again.
/// Renaming needs only deletion access through the parent, which SYSTEM and Administrators hold whatever the entry's
/// own access.
fn open_catalog_dir(parent: &Dir, rule: &Rule) -> anyhow::Result<Dir> {
    // Each attempt but the last sets aside an entry planted again since the previous one.
    const ATTEMPTS: usize = 3;

    for _ in 1..ATTEMPTS {
        match parent.create_dir(CATALOG_DIR, rule, Existing::RepairAccess) {
            Ok(dir) => return Ok(dir),
            // UNTESTED: an entry owned by an account the rule doesn't allow is set aside like a link.
            // Tests can't make another account own an entry without the restore privilege.
            // When changing this, keep every failure on an existing entry setting it aside.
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
        .create_dir(CATALOG_DIR, rule, Existing::RepairAccess)
        .context("open software catalog directory")
}

/// Renames the entry `name` of `dir` to a unique name, renaming a link itself rather than what it points to.
fn set_aside(dir: &Dir, name: &str) -> anyhow::Result<()> {
    let aside = format!("{name}.set-aside-{}", Uuid::new_v4().simple());
    dir.rename(name, &aside, Replace::Refuse)
        .with_context(|| format!("set aside untrusted entry {name}"))?;
    warn!(path = %dir.path().join(name), %aside, "Set aside an untrusted software catalog entry");
    Ok(())
}

fn read_state(dir: &Dir, rule: &Rule, name: &str) -> anyhow::Result<Option<State>> {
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
    let state: State = serde_json::from_slice(&bytes).context("software catalog state is malformed")?;
    ensure!(0 < state.revision, "software catalog state has an invalid revision");
    Ok(Some(state))
}

fn write_state(dir: &Dir, rule: &Rule, name: &str, state: &State) -> anyhow::Result<()> {
    let bytes = serde_json::to_vec(state).context("encode software catalog state")?;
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

    const IDENTITY: Uuid = Uuid::from_u128(0x0123_4567_89ab_4cde_8f01_2345_6789_abcd);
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
    /// `CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE`.
    const INHERITED_BY_CHILDREN: u32 = 0x3;

    /// A machine in a temporary directory: the shared Devolutions directory and the Agent's state directory.
    struct Machine {
        root: tempfile::TempDir,
        locations: Locations,
        rules: Rules,
    }

    impl Machine {
        fn new() -> Self {
            // The system temporary directory can be writable by other accounts, which fails the check of the directories
            // above, so the root is under the user's local application data directory where there is one.
            let base = std::env::var_os("LOCALAPPDATA")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            let root = tempfile::tempdir_in(base).expect("create test directory");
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
            self.sync_as(IDENTITY, revision, content)
        }

        fn sync_as(&self, identity_id: Uuid, revision: i64, content: catalog_sync::Content) -> anyhow::Result<()> {
            sync(
                &self.locations,
                &self.rules,
                identity_id,
                CatalogSync {
                    revision,
                    content: Some(content),
                },
            )
        }
    }

    fn document(name: &str) -> String {
        format!(r#"{{"version":1,"catalogs":[{{"id":"{name}","name":"{name}","packages":[]}}]}}"#)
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
        std::fs::create_dir_all(machine.catalog_dir()).expect("create catalog directory");
        std::fs::write(machine.catalog_path(), document("planted")).expect("plant catalog");
        // An OWNER RIGHTS entry takes away the READ_CONTROL and WRITE_DAC its owner otherwise keeps, so the current
        // user, standing in for SYSTEM, can neither read nor repair the directory's access, yet can still list it and,
        // through the parent, remove it when the test ends.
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
    fn a_directory_planted_under_the_catalog_name_does_not_block_publishing_or_deleting() {
        let machine = Machine::new();
        std::fs::create_dir_all(machine.catalog_path()).expect("plant directory");

        machine.publish(1, &document("a")).expect("publish revision 1");
        assert_eq!(machine.catalog(), Some(document("a")));
        std::fs::create_dir_all(machine.catalog_dir().join("SOFTWARECATALOG.JSON.AGENT.TMP"))
            .expect("plant directory under the temporary name");
        machine.publish(2, &document("b")).expect("publish revision 2");
        assert_eq!(machine.catalog(), Some(document("b")));
        machine.delete(3).expect("delete at revision 3");
        assert_eq!(machine.catalog(), None);
    }

    // oracle: regression DGW-523
    #[test]
    fn an_obsolete_revision_does_not_replace_another_identity_s_newer_catalog() {
        let machine = Machine::new();
        let other = Uuid::from_u128(0xfedc_ba98_7654_4321_8fed_cba9_8765_4321);
        machine.publish(5, &document("first")).expect("publish revision 5");
        machine
            .sync_as(other, 1, catalog_sync::Content::Document(document("other")))
            .expect("publish the other identity's revision 1");
        assert!(machine.publish(4, &document("first-old")).is_err());
        assert_eq!(machine.catalog(), Some(document("other")));
    }
    // oracle: regression DGW-523
    #[test]
    fn a_hard_link_planted_as_the_catalog_is_replaced_not_written_through() {
        let machine = Machine::new();
        let victim = machine.path().join("victim.txt");
        std::fs::write(&victim, "victim").expect("write victim");
        std::fs::create_dir_all(machine.catalog_dir()).expect("create catalog directory");
        std::fs::hard_link(&victim, machine.catalog_path()).expect("plant hard link");

        machine.publish(1, &document("a")).expect("publish revision 1");
        assert_eq!(machine.catalog(), Some(document("a")));
        assert_eq!(std::fs::read_to_string(&victim).expect("read victim"), "victim");
    }

    // UniGetUI's catalog editor creates the directory with the entries ProgramData passes down, which let Users add files.
    // oracle: regression DGW-523
    #[test]
    fn a_catalog_directory_users_can_add_to_is_narrowed_to_read() {
        let machine = Machine::new();
        std::fs::create_dir_all(machine.catalog_dir()).expect("create catalog directory");
        set_dacl(
            &machine.catalog_dir(),
            &[
                (current_user(), FULL, INHERITED_BY_CHILDREN),
                (users(), ADD_ENTRIES | READ_DATA, INHERITED_BY_CHILDREN),
            ],
        );

        machine.publish(1, &document("a")).expect("publish revision 1");
        assert_read_only_for_users(&machine.catalog_dir());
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
}
