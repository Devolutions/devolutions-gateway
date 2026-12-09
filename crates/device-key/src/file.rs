use std::fs::File;
use std::io::{Read as _, Write as _};
use std::time::{Duration, Instant};

use anyhow::{Context as _, ensure};
use camino::Utf8Path;
use p384::ecdsa::{Signature, SigningKey, VerifyingKey};
use p384::elliptic_curve::Generate as _;
use p384::pkcs8::{DecodePrivateKey as _, EncodePrivateKey as _};
use private_fs::{Access, Account, Dir, EntryKind, FileOptions, Replace, Rule, Share};
use secure_memory::ProtectedBytes;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{DeviceKey, name_matches_prefix, validate_name};

const LOCK_NAME: &str = ".device-key.lock";
const LOCK_TIMEOUT: Duration = Duration::from_secs(5);
const LOCK_RETRY_INTERVAL: Duration = Duration::from_millis(25);
/// A P-384 key file takes about 185 bytes, so a file past this bound is not a key the crate wrote.
const MAX_KEY_FILE_LEN: u64 = 64 * 1024;
/// The length of a P-384 private scalar.
const SCALAR_LEN: usize = 48;

struct FileKey {
    name: String,
    scalar: ProtectedBytes<SCALAR_LEN>,
    public_key: VerifyingKey,
}

impl DeviceKey for FileKey {
    fn name(&self) -> &str {
        &self.name
    }

    fn public_key(&self) -> VerifyingKey {
        self.public_key
    }

    fn try_sign(&self, message: &[u8]) -> signature::Result<Signature> {
        let key = SigningKey::from_slice(self.scalar.expose_secret()).map_err(signature::Error::from_source)?;
        signature::Signer::<Signature>::try_sign(&key, message)
    }
}

/// The rule of the directories the crate creates for keys: the caller's account owns them, and only it and SYSTEM
/// (root on Linux and macOS) can access them.
fn key_dir_rule() -> Rule {
    Rule::new()
        .owner(Account::CurrentUser)
        .grant(Account::CurrentUser, Access::Full)
        .grant(Account::System, Access::Full)
}

/// The rule of key files and of the lock file: only the caller's account and SYSTEM (root on Linux and macOS) can own
/// or access them.
///
/// A check accepts a file that gives these accounts less access, since the access rule asks only that no other account
/// can access a key.
fn key_file_rule() -> Rule {
    Rule::new()
        .owner(Account::CurrentUser)
        .owner(Account::System)
        .grant(Account::CurrentUser, Access::Full)
        .grant(Account::System, Access::Full)
}

const KEY_FILE_SUFFIX: &str = ".p8";

fn key_file_name(name: &str) -> String {
    format!("{name}{KEY_FILE_SUFFIX}")
}

#[cfg(windows)]
fn tombstone_name(name: &str) -> String {
    format!(".{name}-{}.deleted", Uuid::new_v4())
}

pub(super) fn generate(dir: &Utf8Path, name: &str) -> anyhow::Result<Box<dyn DeviceKey>> {
    // An empty path would name the current directory.
    ensure!(!dir.as_str().is_empty(), "key directory is empty");
    let dir = Dir::create_base(dir, &key_dir_rule()).context("create key directory")?;
    let _lock = lock_and_reconcile(&dir)?;
    let file_name = key_file_name(name);
    // A file system that ignores case refuses the name when an entry's name differs from it in case alone; every
    // platform refuses it, so that generation succeeds or fails alike wherever it runs.
    ensure!(
        !dir.entries().context("list key directory")?.iter().any(|entry| entry
            .name
            .to_str()
            .is_some_and(|entry| entry.eq_ignore_ascii_case(&file_name))),
        "key file {file_name}, or one whose name differs from it in case alone, already exists"
    );
    let key = SigningKey::generate_from_rng(&mut rand::rng());
    let pkcs8 = key.to_pkcs8_der().context("encode device key")?;
    let public_key = *key.verifying_key();
    let mut bytes = [0u8; SCALAR_LEN];
    bytes.copy_from_slice(&key.to_bytes());
    let scalar = ProtectedBytes::new(&mut bytes);
    drop(key);
    let temporary = format!(".{name}-{}.tmp", Uuid::new_v4());
    let file = dir
        .create_file(&temporary, &key_file_rule(), FileOptions::new())
        .context("create key file")?;
    let written = (&file).write_all(pkcs8.as_bytes()).context("write key file");
    drop(pkcs8);
    let installed = written.and_then(|()| {
        dir.persist(&file, &temporary, &file_name, Replace::Refuse)
            .context("install key file")
    });
    if let Err(error) = installed {
        // A temporary left behind is removed by the next operation on the key directory.
        let _ = dir.discard(&file, &temporary);
        return Err(error);
    }
    Ok(Box::new(FileKey {
        name: name.to_owned(),
        scalar,
        public_key,
    }))
}

pub(super) fn open(dir: &Utf8Path, name: &str) -> anyhow::Result<Option<Box<dyn DeviceKey>>> {
    let Some(dir) = open_key_directory(dir)? else {
        return Ok(None);
    };
    let _lock = lock_and_reconcile(&dir)?;
    let Some(file) = dir
        .open_file(
            &key_file_name(name),
            &key_file_rule(),
            FileOptions::new().read(true).exact_name(true),
        )
        .context("open key file")?
    else {
        return Ok(None);
    };
    // UNTESTED: reading stops one byte past the bound, into a buffer that never reallocates.
    // An unbounded read lets a large file exhaust memory.
    // A reallocation leaves an unzeroized copy of the key in freed memory.
    // When changing this read, keep the `take` limit and a capacity that holds all it can read.
    let mut pkcs8 = Zeroizing::new(Vec::with_capacity(usize::try_from(MAX_KEY_FILE_LEN + 1)?));
    file.take(MAX_KEY_FILE_LEN + 1)
        .read_to_end(&mut pkcs8)
        .context("read key file")?;
    ensure!(
        u64::try_from(pkcs8.len())? <= MAX_KEY_FILE_LEN,
        "key file is larger than {MAX_KEY_FILE_LEN} bytes"
    );
    let key = SigningKey::from_pkcs8_der(&pkcs8).context("decode device key")?;
    let public_key = *key.verifying_key();
    let mut bytes = [0u8; SCALAR_LEN];
    bytes.copy_from_slice(&key.to_bytes());
    let scalar = ProtectedBytes::new(&mut bytes);
    drop(key);
    drop(pkcs8);
    Ok(Some(Box::new(FileKey {
        name: name.to_owned(),
        scalar,
        public_key,
    })))
}

pub(super) fn delete(dir: &Utf8Path, name: &str) -> anyhow::Result<()> {
    let Some(dir) = open_key_directory(dir)? else {
        return Ok(());
    };
    let _lock = lock_and_reconcile(&dir)?;
    let Some(file_name) = retire(&dir, &key_file_name(name), name).context("retire key file")? else {
        return Ok(());
    };
    dir.remove_file_exact(&file_name).context("delete key file")?;
    Ok(())
}

pub(super) fn list(dir: &Utf8Path, prefix: &str) -> anyhow::Result<Vec<String>> {
    let Some(dir) = open_key_directory(dir)? else {
        return Ok(Vec::new());
    };
    let _lock = lock_and_reconcile(&dir)?;
    let mut names = dir
        .entries()
        .context("list key directory")?
        .into_iter()
        // `crates/device-key/INTENT.md` ("Operations"): listing never returns a link, and a file with another hard link is
        // one, so an entry whose link count can't be read is skipped too; any other key that breaks the access rule is
        // still listed, so the listing reads only the link count.
        .filter(|entry| entry.kind == EntryKind::File && entry.links == Some(1))
        .filter_map(|entry| {
            let name = entry.name.to_str()?.strip_suffix(KEY_FILE_SUFFIX)?;
            name_matches_prefix(name, prefix).then(|| name.to_owned())
        })
        .collect::<Vec<_>>();
    names.sort_unstable();
    Ok(names)
}

/// Opens the key directory, or returns `None` when it doesn't exist.
fn open_key_directory(dir: &Utf8Path) -> anyhow::Result<Option<Dir>> {
    // An empty path would name the current directory, which holds no keys.
    if dir.as_str().is_empty() {
        return Ok(None);
    }
    Dir::open_base(dir, &key_dir_rule()).context("open key directory")
}

fn lock_and_reconcile(dir: &Dir) -> anyhow::Result<File> {
    let lock = lock_directory(dir)?;
    cleanup_abandoned(dir)?;
    Ok(lock)
}

fn abandoned_name(file_name: &str) -> Option<&str> {
    let stem = file_name
        .strip_prefix('.')?
        .strip_suffix(".tmp")
        .or_else(|| file_name.strip_prefix('.')?.strip_suffix(".deleted"))?;
    if !stem.is_ascii() || stem.len() < 37 {
        return None;
    }
    let (name_with_dash, suffix) = stem.split_at(stem.len() - 36);
    let name = name_with_dash.strip_suffix('-')?;
    let uuid = Uuid::parse_str(suffix).ok()?;
    (uuid.get_version_num() == 4
        && uuid.get_variant() == uuid::Variant::RFC4122
        && suffix == uuid.to_string()
        && validate_name(name).is_ok())
    .then_some(name)
}

fn cleanup_abandoned(dir: &Dir) -> anyhow::Result<()> {
    // A creator holds this lock until it removes its temporary, so every remaining temporary is abandoned.
    for entry in dir.entries().context("inspect abandoned key files")? {
        // The crate creates only regular files, and anything else at one of its names is not its own.
        if entry.kind != EntryKind::File {
            continue;
        }
        let Some(file_name) = entry.name.to_str() else {
            continue;
        };
        let Some(name) = abandoned_name(file_name) else {
            continue;
        };
        // `crates/device-key/INTENT.md` ("Operations"): a leftover's name follows the crate's scheme, so it counts as the
        // crate's own, and no leftover copy of a private key survives a later operation: one that can't be removed, as
        // while another process holds it open, fails the operation, listing included.
        let file_name = if file_name.ends_with(".tmp") {
            match retire(dir, file_name, name).context("retire abandoned key file")? {
                Some(file_name) => file_name,
                None => continue,
            }
        } else {
            file_name.to_owned()
        };
        dir.remove_file_exact(&file_name).context("remove abandoned key file")?;
    }
    Ok(())
}

/// Renames the file named exactly `file_name`, a file of the key `name`, to a tombstone on Windows, and returns the
/// name to remove, or `None` when no file has exactly that name.
///
/// Where Windows can't remove a file with POSIX semantics, such as on FAT or before Windows 10 1709, a removed file keeps
/// its name until every handle on it is closed, so it is renamed first to free its name at once.
#[cfg(windows)]
fn retire(dir: &Dir, file_name: &str, name: &str) -> anyhow::Result<Option<String>> {
    let tombstone = tombstone_name(name);
    Ok(dir
        .rename_exact(file_name, &tombstone, Replace::Refuse)?
        .then_some(tombstone))
}

#[cfg(not(windows))]
fn retire(_: &Dir, file_name: &str, _: &str) -> anyhow::Result<Option<String>> {
    Ok(Some(file_name.to_owned()))
}

fn lock_options() -> FileOptions {
    FileOptions::new().read(true).write(true).share(Share::Exclusive)
}

#[cfg(unix)]
fn lock_directory(dir: &Dir) -> anyhow::Result<File> {
    use std::io::ErrorKind;
    use std::os::fd::AsRawFd as _;

    let file = dir
        .open_or_create_file(LOCK_NAME, &key_file_rule(), lock_options())
        .context("open key-directory lock")?;
    let deadline = Instant::now() + LOCK_TIMEOUT;
    loop {
        // SAFETY: The file descriptor stays open until this lock guard is dropped.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(file);
        }
        let error = std::io::Error::last_os_error();
        if !matches!(error.kind(), ErrorKind::Interrupted | ErrorKind::WouldBlock) {
            return Err(error).context("lock key directory");
        }
        wait_for_lock(deadline)?;
    }
}

/// Opens the lock file with no sharing, which holds the lock until the handle is closed.
#[cfg(windows)]
fn lock_directory(dir: &Dir) -> anyhow::Result<File> {
    use windows::Win32::Foundation::ERROR_SHARING_VIOLATION;

    let sharing_violation = i32::try_from(ERROR_SHARING_VIOLATION.0)?;
    let deadline = Instant::now() + LOCK_TIMEOUT;
    loop {
        match dir.open_or_create_file(LOCK_NAME, &key_file_rule(), lock_options()) {
            Ok(file) => return Ok(file),
            Err(error)
                if matches!(
                    error.kind(),
                    private_fs::ErrorKind::Io { source, .. } if source.raw_os_error() == Some(sharing_violation)
                ) =>
            {
                wait_for_lock(deadline)?;
            }
            Err(error) => return Err(error).context("open key-directory lock"),
        }
    }
}

fn wait_for_lock(deadline: Instant) -> anyhow::Result<()> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    ensure!(
        !remaining.is_zero(),
        "timed out waiting for key-directory lock after five seconds"
    );
    std::thread::sleep(remaining.min(LOCK_RETRY_INTERVAL));
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;

    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use camino::Utf8PathBuf;
    use p384::ecdsa::signature::Verifier as _;

    use super::*;
    use crate::{KeyBackend, delete, generate, list, new_key_name, open};

    const TEST_PREFIX: &str = "devolutions-agent-test";

    struct KeyDirectory(Utf8PathBuf);

    impl KeyDirectory {
        /// Creates an empty key directory under the system's temporary directory.
        ///
        /// The key directory's ancestors must pass the crate's checks, which a build directory on a network or WSL
        /// volume may not.
        fn new() -> anyhow::Result<Self> {
            let temp = Utf8PathBuf::from_path_buf(std::env::temp_dir())
                .map_err(|path| anyhow::anyhow!("temporary directory {} is not UTF-8", path.display()))?;
            let dir = temp.join(format!("device-key-test-{}", Uuid::new_v4()));
            fs::create_dir_all(&dir)?;
            Ok(Self(dir))
        }

        fn backend(&self) -> KeyBackend {
            KeyBackend::File { dir: self.0.clone() }
        }

        fn open(&self) -> anyhow::Result<Dir> {
            Dir::open_base(&self.0, &key_dir_rule())?.context("missing key directory")
        }

        /// Creates the file `file_name` in the key directory as the crate creates a key file.
        fn create_file(&self, file_name: &str) -> anyhow::Result<File> {
            Ok(self
                .open()?
                .create_file(file_name, &key_file_rule(), FileOptions::new())?)
        }

        fn key_path(&self, name: &str) -> Utf8PathBuf {
            self.0.join(key_file_name(name))
        }
    }

    impl Drop for KeyDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Leaves the temporary of a creator that stopped before installing its key.
    fn create_leftover(directory: &KeyDirectory) -> anyhow::Result<Utf8PathBuf> {
        let file_name = format!(".{}-{}.tmp", new_key_name(TEST_PREFIX), Uuid::new_v4());
        directory
            .create_file(&file_name)?
            .write_all(b"unfinalized private key")?;
        Ok(directory.0.join(file_name))
    }

    // oracle: intent crates/device-key/INTENT.md §Operations
    #[test]
    fn round_trip_signature_and_delete() -> anyhow::Result<()> {
        let dir = KeyDirectory::new()?;
        let backend = dir.backend();
        let name = new_key_name(TEST_PREFIX);
        let key = generate(&backend, &name)?;
        let reopened = open(&backend, &name)?.context("generated key disappeared")?;
        // oracle: mutant a key reporting a name other than the one it was opened under
        assert_eq!(reopened.name(), name);
        // oracle: property round-trip
        assert_eq!(reopened.public_key(), key.public_key());
        assert_eq!(list(&backend, TEST_PREFIX)?, vec![name.clone()]);
        assert!(generate(&backend, &name).is_err());
        assert_eq!(
            open(&backend, &name)?
                .context("existing key was replaced")?
                .public_key(),
            key.public_key()
        );

        let message = b"file backend signatures";
        let raw = reopened.try_sign(message)?;
        // oracle: intent crates/device-key/INTENT.md §Signing
        reopened.public_key().verify(message, &raw)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;

            let mode = fs::metadata(dir.key_path(&name))?.permissions().mode();
            // oracle: intent crates/device-key/INTENT.md §Access
            assert_eq!(mode & 0o077, 0);
        }

        drop(reopened);
        drop(key);
        delete(&backend, &name)?;
        delete(&backend, &name)?;
        assert!(open(&backend, &name)?.is_none());
        assert!(list(&backend, TEST_PREFIX)?.is_empty());
        Ok(())
    }

    // oracle: intent crates/device-key/INTENT.md §File backend
    #[test]
    fn vector_key_file_signs_under_the_vector_public_key() -> anyhow::Result<()> {
        let dir = KeyDirectory::new()?;
        let backend = dir.backend();
        let name = new_key_name(TEST_PREFIX);
        let vector: serde_json::Value = serde_json::from_str(include_str!("../test-data/connect-vector.json"))?;
        let encoded = vector["private_key_pkcs8"]
            .as_str()
            .context("missing vector private key")?;
        let pkcs8 = Zeroizing::new(STANDARD.decode(encoded)?);
        let mut file = dir.create_file(&key_file_name(&name))?;
        file.write_all(&pkcs8)?;
        file.sync_all()?;
        drop(file);
        let public_key = VerifyingKey::from_sec1_bytes(
            &STANDARD.decode(
                vector["public_key_sec1"]
                    .as_str()
                    .context("missing vector public key")?,
            )?,
        )?;
        let key = open(&backend, &name)?.context("missing vector key")?;
        // oracle: reference docs/agent-identity/test-vectors.json
        assert_eq!(key.public_key(), public_key);
        let base = vector["signature_base"].as_str().context("missing signature base")?;
        let signature = key.try_sign(base.as_bytes())?;
        // oracle: intent docs/agent-identity/INTENT.agent-identity.md §Conformance
        public_key.verify(base.as_bytes(), &signature)?;
        Ok(())
    }

    // oracle: intent crates/device-key/INTENT.md §Operations
    #[test]
    fn a_key_file_of_another_algorithm_cannot_be_opened() -> anyhow::Result<()> {
        // A test-only P-521 PKCS#8 key that is otherwise a valid key file, so its curve is the only reason to refuse it.
        // Made with `openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-521 -pkeyopt ec_param_enc:named_curve
        // -outform DER` (OpenSSL 4.1.0), then encoded as base64.
        const P521_PKCS8: &str = "MIHuAgEAMBAGByqGSM49AgEGBSuBBAAjBIHWMIHTAgEBBEIAHCMSpcuZMqFUyi7+qi3Ua2yCnqm+NFsDpdbt1paZAv8E/PqtLX0wnq8hUpaeVp9hgzPNM7fva+SqKKQ316q1oSmhgYkDgYYABAG3+PXYqvy/8Bbh0+MtKDLFuhE3B+tUTrLJNL5Sr790Ro/WxS27n/N/DfYsFsadYIiM8af6Zk/Bas8biVhPqvp3xwGMTNSo/grBHvX5MvQLaQ5UjWuYgCb07UFdT5MzU51YvH/2cGb0m/S8zrdrW1VgTKXe+3bPEsZdcgdRGxcUA5P3yw==";

        let dir = KeyDirectory::new()?;
        let backend = dir.backend();
        let name = new_key_name(TEST_PREFIX);
        // The file is written as the crate writes a key file, so only its algorithm can refuse it.
        dir.create_file(&key_file_name(&name))?
            .write_all(&STANDARD.decode(P521_PKCS8)?)?;

        let error = open(&backend, &name)
            .err()
            .context("a key file of another algorithm was opened")?;
        // The curve is the PKCS#8 algorithm parameter, and secp521r1 is P-521 (RFC 5480 §2.1.1.1).
        // oracle: spec RFC 5480 §2.1.1.1
        assert!(
            matches!(
                error.downcast_ref::<p384::pkcs8::Error>(),
                Some(p384::pkcs8::Error::PublicKey(p384::pkcs8::spki::Error::OidUnknown { oid }))
                    if *oid == p384::pkcs8::ObjectIdentifier::new_unwrap("1.3.132.0.35")
            ),
            "{error:#}"
        );
        Ok(())
    }

    // oracle: intent crates/device-key/INTENT.md §Key name
    #[test]
    fn invalid_names_are_refused_by_every_operation() -> anyhow::Result<()> {
        let dir = KeyDirectory::new()?;
        let backend = dir.backend();
        // The second name would be a valid file name, so only the name check can refuse it.
        for invalid in ["../invalid", "Uppercase_part"] {
            assert!(generate(&backend, invalid).is_err(), "{invalid}");
            assert!(open(&backend, invalid).is_err(), "{invalid}");
            assert!(delete(&backend, invalid).is_err(), "{invalid}");
        }
        assert!(list(&backend, "../").is_err());
        Ok(())
    }

    // oracle: intent crates/device-key/INTENT.md §Operations
    #[test]
    fn concurrent_generators_cannot_replace_a_key() -> anyhow::Result<()> {
        use std::sync::{Arc, Barrier};

        let directory = KeyDirectory::new()?;
        let backend = directory.backend();
        let name = new_key_name(TEST_PREFIX);
        let barrier = Arc::new(Barrier::new(3));
        let spawn = |backend: KeyBackend, name: String, barrier: Arc<Barrier>| {
            std::thread::spawn(move || {
                barrier.wait();
                generate(&backend, &name).map(|key| key.public_key())
            })
        };
        let first = spawn(backend.clone(), name.clone(), Arc::clone(&barrier));
        let second = spawn(backend.clone(), name.clone(), Arc::clone(&barrier));
        barrier.wait();
        let first = first.join().map_err(|_| anyhow::anyhow!("first generator panicked"))?;
        let second = second
            .join()
            .map_err(|_| anyhow::anyhow!("second generator panicked"))?;
        assert_ne!(first.is_ok(), second.is_ok());
        let public_key = first.or(second)?;
        assert_eq!(
            open(&backend, &name)?.context("missing generated key")?.public_key(),
            public_key
        );
        Ok(())
    }

    // oracle: intent crates/device-key/INTENT.md §Operations
    #[test]
    fn abandoned_key_material_is_removed_by_a_later_operation() -> anyhow::Result<()> {
        let directory = KeyDirectory::new()?;
        let backend = directory.backend();
        let name = new_key_name(TEST_PREFIX);
        let orphan = format!(".{name}-{}.tmp", Uuid::new_v4());
        let mut file = directory.create_file(&orphan)?;
        file.write_all(b"unfinalized private key")?;
        file.sync_all()?;
        drop(file);

        let other_name = new_key_name("other");
        let other_orphan = format!(".{other_name}-{}.deleted", Uuid::new_v4());
        let mut file = directory.create_file(&other_orphan)?;
        file.write_all(b"abandoned key material")?;
        file.sync_all()?;
        drop(file);

        assert!(list(&backend, TEST_PREFIX)?.is_empty());
        assert!(!directory.0.join(orphan).exists());
        assert!(!directory.0.join(other_orphan).exists());
        Ok(())
    }

    // oracle: intent crates/device-key/INTENT.md §Key name
    // oracle: intent crates/device-key/INTENT.md §Operations
    #[test]
    fn leftovers_of_the_longest_key_name_are_recognized() {
        let name = format!("{}_{}", "a".repeat(64), "b".repeat(128));
        let uuid = Uuid::new_v4();

        assert_eq!(abandoned_name(&format!(".{name}-{uuid}.tmp")), Some(name.as_str()));
        assert_eq!(abandoned_name(&format!(".{name}-{uuid}.deleted")), Some(name.as_str()));
    }

    // oracle: intent crates/device-key/INTENT.md §Operations
    #[test]
    fn files_outside_the_naming_scheme_survive_list_and_delete() -> anyhow::Result<()> {
        let directory = KeyDirectory::new()?;
        let backend = directory.backend();
        let name = new_key_name(TEST_PREFIX);
        generate(&backend, &name)?;
        let leftover = create_leftover(&directory)?;
        let uuid = || Uuid::new_v4().to_string();
        // RFC 9562 §4 places the version in the first digit of the third group and the variant in the first digit of the fourth.
        let uuid_with_digit = |index: usize, digit: &str| {
            let mut uuid = Uuid::new_v4().to_string();
            uuid.replace_range(index..=index, digit);
            uuid
        };
        // The crate names a key `{key name}.p8` and its copies `.{key name}-{lowercase version 4 UUID}.tmp` or `.deleted`.
        // Each name below falls outside that scheme.
        let outside_files = [
            "notes.txt".to_owned(),
            format!("{name}.p8.bak"),
            format!(".{name}.tmp"),
            format!(".{name}.deleted"),
            // A letter in the first digit, which encodes neither version nor variant, makes the uppercase form differ.
            format!(".{name}-{}.tmp", uuid_with_digit(0, "a").to_uppercase()),
            format!(".{name}-{}.tmp", uuid_with_digit(14, "1")),
            format!(".{name}-{}.tmp", uuid_with_digit(19, "c")),
            format!(".{}-{}.tmp", name.to_uppercase(), uuid()),
            format!("{name}-{}.tmp", uuid()),
        ];
        for file_name in &outside_files {
            directory.create_file(file_name)?;
        }

        // An operation may skip an unexpected entry or fail, so only what it leaves behind is checked.
        let _ = list(&backend, TEST_PREFIX);
        let _ = delete(&backend, &name);

        assert!(!leftover.exists());
        for file_name in &outside_files {
            assert!(directory.0.join(file_name).is_file(), "{file_name}");
        }
        Ok(())
    }

    // oracle: intent crates/device-key/INTENT.md §Operations
    #[test]
    fn a_link_at_a_leftover_name_is_skipped_by_listing() -> anyhow::Result<()> {
        // Catches a cleanup that treats a link named like a leftover as one, which then fails every operation.
        let directory = KeyDirectory::new()?;
        let leftover = create_leftover(&directory)?;
        let target = directory.0.join("target");
        fs::create_dir(&target)?;
        let link = directory
            .0
            .join(format!(".{}-{}.tmp", new_key_name(TEST_PREFIX), Uuid::new_v4()));
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target, &link)?;
        // A directory junction needs no privilege, unlike a symbolic link.
        #[cfg(windows)]
        ensure!(
            std::process::Command::new("cmd")
                .args(["/C", "mklink", "/J", link.as_str(), target.as_str()])
                .output()?
                .status
                .success(),
            "create junction"
        );

        assert!(list(&directory.backend(), TEST_PREFIX)?.is_empty());
        assert!(!leftover.exists());
        assert!(fs::symlink_metadata(&link).is_ok());
        Ok(())
    }

    // oracle: intent crates/device-key/INTENT.md §Operations
    #[test]
    fn unexpected_entry_names_cause_no_panic() -> anyhow::Result<()> {
        let directory = KeyDirectory::new()?;
        let leftover = create_leftover(&directory)?;
        // Slicing these names by a UUID's or the prefix's length would land inside a character or past an end.
        let stray_names = [
            format!(".é{}.tmp", "0".repeat(35)),
            ".x.tmp".to_owned(),
            format!("{TEST_PREFIX}.p8"),
        ];
        for stray_name in &stray_names {
            directory.create_file(stray_name)?;
        }

        // An operation may skip an unexpected entry or fail; a panic fails this test.
        let _ = list(&directory.backend(), TEST_PREFIX);

        assert!(!leftover.exists());
        for stray_name in &stray_names {
            assert!(directory.0.join(stray_name).is_file(), "{stray_name}");
        }
        Ok(())
    }

    // oracle: intent crates/device-key/INTENT.md §Operations
    // APFS refuses file names that are not UTF-8.
    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn entry_names_that_are_not_utf8_cause_no_panic() -> anyhow::Result<()> {
        let directory = KeyDirectory::new()?;
        let leftover = create_leftover(&directory)?;
        #[cfg(unix)]
        let stray_name = {
            use std::os::unix::ffi::OsStringExt as _;

            std::ffi::OsString::from_vec(b".\xff.tmp".to_vec())
        };
        // An unpaired surrogate is a valid NTFS file name but has no UTF-8 form.
        #[cfg(windows)]
        let stray_name = {
            use std::os::windows::ffi::OsStringExt as _;

            let wide = [u16::from(b'.'), 0xD800]
                .into_iter()
                .chain(".tmp".encode_utf16())
                .collect::<Vec<_>>();
            std::ffi::OsString::from_wide(&wide)
        };
        let stray = directory.0.as_std_path().join(stray_name);
        File::create(&stray)?;

        // An operation may skip an unexpected entry or fail; a panic fails this test.
        let _ = list(&directory.backend(), TEST_PREFIX);

        assert!(!leftover.exists());
        assert!(stray.is_file());
        Ok(())
    }

    // oracle: intent crates/device-key/INTENT.md §Operations
    #[test]
    fn listing_requires_the_exact_prefix_and_a_well_formed_name() -> anyhow::Result<()> {
        let directory = KeyDirectory::new()?;
        let backend = directory.backend();
        let name = new_key_name("scope");
        let other_name = new_key_name("scope-longer");
        generate(&backend, &name)?;
        generate(&backend, &other_name)?;
        directory.create_file(&key_file_name("scope_INVALID"))?;

        assert_eq!(list(&backend, "scope")?, vec![name]);
        assert_eq!(list(&backend, "scope-longer")?, vec![other_name]);
        Ok(())
    }

    // oracle: intent crates/device-key/INTENT.md §Operations
    #[test]
    fn listing_splits_the_prefix_at_the_first_underscore() -> anyhow::Result<()> {
        let directory = KeyDirectory::new()?;
        let backend = directory.backend();
        let name = "scope_part_with_underscores";
        generate(&backend, name)?;

        assert_eq!(list(&backend, "scope")?, vec![name.to_owned()]);
        Ok(())
    }

    // oracle: intent crates/device-key/INTENT.md §Operations
    #[test]
    fn a_missing_key_directory_holds_no_keys() -> anyhow::Result<()> {
        let root = KeyDirectory::new()?;
        let backend = KeyBackend::File {
            dir: root.0.join("missing"),
        };
        let name = new_key_name(TEST_PREFIX);

        assert!(open(&backend, &name)?.is_none());
        delete(&backend, &name)?;
        assert!(list(&backend, TEST_PREFIX)?.is_empty());
        Ok(())
    }

    // oracle: intent crates/device-key/INTENT.md §Operations
    #[test]
    fn a_temporary_written_under_the_lock_is_not_a_leftover() -> anyhow::Result<()> {
        let directory = KeyDirectory::new()?;
        let backend = directory.backend();
        // The test holds the lock as a creator in another process would while it writes its temporary.
        let lock = lock_directory(&directory.open()?)?;
        let temporary = format!(".{}-{}.tmp", new_key_name(TEST_PREFIX), Uuid::new_v4());
        directory.create_file(&temporary)?;
        let temporary = directory.0.join(temporary);
        let lister = std::thread::spawn(move || list(&backend, TEST_PREFIX));
        std::thread::sleep(Duration::from_millis(500));

        assert!(temporary.exists());
        drop(lock);
        lister.join().map_err(|_| anyhow::anyhow!("lister panicked"))??;
        Ok(())
    }

    // oracle: intent crates/device-key/INTENT.md §Operations
    #[test]
    fn lock_wait_expires_and_a_later_operation_can_proceed() -> anyhow::Result<()> {
        let directory = KeyDirectory::new()?;
        let lock = lock_directory(&directory.open()?)?;
        let error = list(&directory.backend(), TEST_PREFIX)
            .err()
            .context("contended key-directory lock did not time out")?;
        // oracle: mutant a key-directory lock time-out reported as another failure
        assert!(
            error.to_string().contains("timed out waiting for key-directory lock"),
            "{error:#}"
        );
        drop(lock);
        assert!(list(&directory.backend(), TEST_PREFIX)?.is_empty());
        Ok(())
    }

    // oracle: intent crates/device-key/INTENT.md §Operations
    // The lock file is the crate's own entry, so it is not an unexpected entry that listing skips; failing promptly on one
    // that breaks its rule keeps both "no leftover survives a later operation" and "fails promptly" true.
    #[test]
    fn a_lock_file_that_fails_its_rule_stops_every_operation_promptly() -> anyhow::Result<()> {
        let directory = KeyDirectory::new()?;
        let backend = directory.backend();
        let name = new_key_name(TEST_PREFIX);
        generate(&backend, &name)?;
        let lock = directory.0.join(LOCK_NAME);
        fs::remove_file(&lock)?;
        // Created outside the crate, the file is readable by other accounts: on Unix through its mode, and on Windows
        // through the entries it inherits from the key directory.
        fs::write(&lock, b"")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;

            fs::set_permissions(&lock, fs::Permissions::from_mode(0o644))?;
        }

        let operations: [(&str, &dyn Fn() -> anyhow::Result<()>); 4] = [
            ("list", &|| list(&backend, TEST_PREFIX).map(drop)),
            ("open", &|| open(&backend, &name).map(drop)),
            ("generate", &|| generate(&backend, &new_key_name(TEST_PREFIX)).map(drop)),
            ("delete", &|| delete(&backend, &name)),
        ];
        for (operation, run) in operations {
            let started = Instant::now();
            let error = run()
                .err()
                .with_context(|| format!("{operation} ignored a lock file that fails its rule"))?;
            let elapsed = started.elapsed();

            assert!(elapsed < LOCK_TIMEOUT, "{operation}: {elapsed:?}");
            // The error names the lock file and why it fails, so that an operator can fix it.
            let refusal = error
                .chain()
                .find_map(|cause| cause.downcast_ref::<private_fs::Error>())
                .with_context(|| format!("{operation}: the failure is not a refusal: {error:#}"))?;
            assert!(refusal.is_refused(), "{operation}: {error:#}");
            // oracle: mutant an error that doesn't name the lock file, which leaves an operator unable to find it
            assert!(format!("{error:#}").contains(LOCK_NAME), "{operation}: {error:#}");
        }
        Ok(())
    }

    // oracle: intent crates/device-key/INTENT.md §Operations
    #[cfg(windows)]
    #[test]
    fn a_leftover_another_process_holds_open_fails_listing_until_it_is_released() -> anyhow::Result<()> {
        use std::os::windows::fs::OpenOptionsExt as _;

        let directory = KeyDirectory::new()?;
        let backend = directory.backend();
        let name = new_key_name(TEST_PREFIX);
        generate(&backend, &name)?;
        let leftover = create_leftover(&directory)?;
        // A handle that shares nothing makes the cleanup's rename of the leftover fail at once rather than wait.
        let held = fs::OpenOptions::new().read(true).share_mode(0).open(&leftover)?;

        let started = Instant::now();
        let listed = list(&backend, TEST_PREFIX);
        let elapsed = started.elapsed();
        drop(held);

        assert!(listed.is_err(), "{listed:?}");
        // Failing promptly means not waiting out a lock's time-out either.
        assert!(elapsed < LOCK_TIMEOUT, "{elapsed:?}");
        assert!(leftover.exists());
        assert_eq!(list(&backend, TEST_PREFIX)?, [name]);
        assert!(!leftover.exists());
        Ok(())
    }

    // oracle: intent crates/device-key/INTENT.md §Operations
    #[test]
    fn a_hard_linked_key_file_is_not_listed() -> anyhow::Result<()> {
        let directory = KeyDirectory::new()?;
        let backend = directory.backend();
        let linked = new_key_name(TEST_PREFIX);
        let kept = new_key_name(TEST_PREFIX);
        generate(&backend, &linked)?;
        generate(&backend, &kept)?;
        fs::hard_link(directory.key_path(&linked), directory.0.join("elsewhere"))?;

        assert_eq!(list(&backend, TEST_PREFIX)?, [kept]);
        Ok(())
    }

    // oracle: intent crates/device-key/INTENT.md §Operations
    #[cfg(unix)]
    #[test]
    fn a_hard_linked_key_file_the_caller_cannot_open_is_not_listed() -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt as _;

        // SAFETY: Reading the process's effective UID has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            writeln!(
                std::io::stderr(),
                "SKIP: a_hard_linked_key_file_the_caller_cannot_open_is_not_listed needs an account other than root"
            )?;
            return Ok(());
        }
        let directory = KeyDirectory::new()?;
        let backend = directory.backend();
        let linked = new_key_name(TEST_PREFIX);
        let kept = new_key_name(TEST_PREFIX);
        generate(&backend, &linked)?;
        generate(&backend, &kept)?;
        fs::hard_link(directory.key_path(&linked), directory.0.join("elsewhere"))?;
        fs::set_permissions(directory.key_path(&linked), fs::Permissions::from_mode(0o000))?;

        assert_eq!(list(&backend, TEST_PREFIX)?, [kept]);
        Ok(())
    }

    // oracle: intent crates/device-key/INTENT.md §Operations
    #[test]
    fn a_key_file_readable_by_other_accounts_is_still_listed() -> anyhow::Result<()> {
        let directory = KeyDirectory::new()?;
        let backend = directory.backend();
        let name = new_key_name(TEST_PREFIX);
        // Written outside the crate, the file is readable by other accounts: on Unix through its mode, and on Windows
        // through the entries it inherits from the key directory.
        fs::write(directory.key_path(&name), b"key material")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;

            fs::set_permissions(directory.key_path(&name), fs::Permissions::from_mode(0o644))?;
        }

        assert_eq!(list(&backend, TEST_PREFIX)?, [name]);
        Ok(())
    }

    // oracle: intent crates/device-key/INTENT.md §Operations
    #[test]
    fn lock_wait_on_an_existing_lock_file_expires() -> anyhow::Result<()> {
        let directory = KeyDirectory::new()?;
        // An earlier operation leaves the lock file behind, so the holder below opens it instead of creating it.
        list(&directory.backend(), TEST_PREFIX)?;
        let _lock = lock_directory(&directory.open()?)?;

        assert!(list(&directory.backend(), TEST_PREFIX).is_err());
        Ok(())
    }

    // oracle: intent crates/device-key/INTENT.md §Access
    #[cfg(unix)]
    #[test]
    fn key_files_must_not_be_readable_by_other_accounts() -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = KeyDirectory::new()?;
        let backend = directory.backend();
        let name = new_key_name(TEST_PREFIX);
        generate(&backend, &name)?;
        let path = directory.key_path(&name);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640))?;
        assert!(open(&backend, &name).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        assert!(open(&backend, &name)?.is_some());
        Ok(())
    }

    // oracle: intent crates/device-key/INTENT.md §Access
    #[cfg(unix)]
    #[test]
    fn root_only_a_key_file_owned_by_another_account_cannot_be_opened() -> anyhow::Result<()> {
        // SAFETY: Reading the current effective UID has no preconditions.
        let user = unsafe { libc::geteuid() };
        if user != 0 {
            // The test harness captures `eprintln!` output from a passing test, but not direct writes to stderr.
            writeln!(
                std::io::stderr(),
                "SKIP: root_only_a_key_file_owned_by_another_account_cannot_be_opened needs root"
            )?;
            return Ok(());
        }
        let nobody = {
            let mut entry = std::mem::MaybeUninit::<libc::passwd>::uninit();
            let mut buffer: [libc::c_char; 1024] = [0; 1024];
            let mut found = std::ptr::null_mut();
            // SAFETY: The name is NUL-terminated, and the entry, buffer and result pointers are writable for the call.
            let status = unsafe {
                libc::getpwnam_r(
                    c"nobody".as_ptr(),
                    entry.as_mut_ptr(),
                    buffer.as_mut_ptr(),
                    buffer.len(),
                    &mut found,
                )
            };
            ensure!(status == 0 && !found.is_null(), "look up the nobody account");
            // SAFETY: A lookup that succeeded and found the account filled the entry.
            unsafe { entry.assume_init() }.pw_uid
        };
        let directory = KeyDirectory::new()?;
        let backend = directory.backend();
        let name = new_key_name(TEST_PREFIX);
        let other_name = new_key_name(TEST_PREFIX);
        generate(&backend, &name)?;
        generate(&backend, &other_name)?;
        std::os::unix::fs::chown(directory.key_path(&name), Some(nobody), None)?;

        assert!(open(&backend, &name).is_err());
        // oracle: intent crates/device-key/INTENT.md §Operations
        assert!(list(&backend, TEST_PREFIX)?.contains(&other_name));
        // An operation may skip an unexpected entry or fail, so only what it leaves behind is checked.
        let _ = delete(&backend, &name);
        // The other key, created the same way but left with its owner, still opens.
        // oracle: intent crates/device-key/INTENT.md §Operations
        assert!(open(&backend, &other_name)?.is_some());
        Ok(())
    }

    // oracle: intent crates/device-key/INTENT.md §File backend
    #[cfg(unix)]
    #[test]
    fn nested_key_directories_are_owner_only() -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt as _;

        let root = KeyDirectory::new()?;
        let identity_dir = root.0.join("identity");
        let keys_dir = identity_dir.join("keys");
        let backend = KeyBackend::File { dir: keys_dir.clone() };
        generate(&backend, &new_key_name(TEST_PREFIX))?;
        assert_eq!(fs::metadata(identity_dir)?.permissions().mode() & 0o777, 0o700);
        assert_eq!(fs::metadata(keys_dir)?.permissions().mode() & 0o777, 0o700);
        Ok(())
    }

    /// Gives a test directory whose mode it narrowed its owner's full access back when dropped, so that it can be
    /// removed.
    #[cfg(unix)]
    struct RestorePermissions(Utf8PathBuf);

    #[cfg(unix)]
    impl Drop for RestorePermissions {
        fn drop(&mut self) {
            use std::os::unix::fs::PermissionsExt as _;

            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
        }
    }

    // oracle: intent crates/device-key/INTENT.md §File backend
    #[cfg(unix)]
    #[test]
    fn existing_keys_work_under_execute_only_ancestor() -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt as _;

        let root = KeyDirectory::new()?;
        let ancestor = root.0.join("execute-only");
        let keys = ancestor.join("keys");
        fs::create_dir_all(&keys)?;
        fs::set_permissions(&ancestor, fs::Permissions::from_mode(0o100))?;
        let _restore = RestorePermissions(ancestor);
        let backend = KeyBackend::File { dir: keys };
        let name = new_key_name(TEST_PREFIX);
        generate(&backend, &name)?;
        assert!(open(&backend, &name)?.is_some());
        Ok(())
    }

    // oracle: intent crates/private-fs/INTENT.md §paths
    #[cfg(unix)]
    #[test]
    fn a_missing_key_directory_under_an_execute_only_parent_is_refused() -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt as _;

        // `crates/device-key/INTENT.md` ("File backend") asks only two rights on the ancestors for keeping and using keys
        // once the key directory exists; creating it needs its parent open, to sync the new entry so that it survives a
        // power cut.

        // SAFETY: Reading the process's effective UID has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            writeln!(
                std::io::stderr(),
                "SKIP: a_missing_key_directory_under_an_execute_only_parent_is_refused needs an account other than root"
            )?;
            return Ok(());
        }
        let root = KeyDirectory::new()?;
        let parent = root.0.join("execute-only");
        fs::create_dir(&parent)?;
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o100))?;
        let restore = RestorePermissions(parent.clone());
        let backend = KeyBackend::File {
            dir: parent.join("keys"),
        };

        let generated = generate(&backend, &new_key_name(TEST_PREFIX));
        drop(restore);

        let error = generated
            .err()
            .context("a key directory was created under an execute-only parent")?;
        assert!(
            error.chain().any(|cause| cause
                .downcast_ref::<private_fs::Error>()
                .is_some_and(private_fs::Error::is_refused)),
            "{error:#}"
        );
        assert!(!parent.join("keys").exists());
        Ok(())
    }

    // oracle: intent crates/device-key/INTENT.md §Operations
    #[cfg(windows)]
    #[test]
    fn retired_key_is_discovered_after_interrupted_delete() -> anyhow::Result<()> {
        let directory = KeyDirectory::new()?;
        let backend = directory.backend();
        let name = new_key_name(TEST_PREFIX);
        generate(&backend, &name)?;
        let retired = format!(".{name}-{}.deleted", Uuid::new_v4());
        directory
            .open()?
            .rename(&key_file_name(&name), &retired, Replace::Refuse)?;

        assert!(open(&backend, &name)?.is_none());
        assert!(!directory.0.join(retired).exists());
        Ok(())
    }

    // oracle: intent crates/device-key/INTENT.md §Operations
    #[test]
    fn hard_linked_key_file_cannot_be_opened() -> anyhow::Result<()> {
        let directory = KeyDirectory::new()?;
        let backend = directory.backend();
        let real_name = new_key_name(TEST_PREFIX);
        let alias = new_key_name(TEST_PREFIX);
        generate(&backend, &real_name)?;
        fs::hard_link(directory.key_path(&real_name), directory.key_path(&alias))?;
        assert!(open(&backend, &alias).is_err());
        assert!(open(&backend, &real_name).is_err());
        fs::remove_file(directory.key_path(&alias))?;
        assert!(open(&backend, &real_name)?.is_some());
        Ok(())
    }

    // oracle: intent crates/device-key/INTENT.md §Operations
    #[cfg(windows)]
    #[test]
    fn a_key_file_held_exclusively_is_not_reported_missing() -> anyhow::Result<()> {
        use std::os::windows::fs::OpenOptionsExt as _;

        let directory = KeyDirectory::new()?;
        let backend = directory.backend();
        let name = new_key_name(TEST_PREFIX);
        generate(&backend, &name)?;
        let _holder = fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(directory.key_path(&name))?;

        assert!(!matches!(open(&backend, &name), Ok(None)));
        Ok(())
    }

    // oracle: intent crates/device-key/INTENT.md §Access
    #[cfg(windows)]
    #[test]
    fn a_key_file_another_account_can_read_cannot_be_opened() -> anyhow::Result<()> {
        use win_api_wrappers::identity::sid::Sid;
        use win_api_wrappers::raw::Win32::Security::Authorization::{GRANT_ACCESS, SE_FILE_OBJECT};
        use win_api_wrappers::raw::Win32::Security::{self, WinBuiltinUsersSid, WinLocalSystemSid};
        use win_api_wrappers::raw::Win32::Storage::FileSystem::{FILE_ALL_ACCESS, FILE_GENERIC_READ};
        use win_api_wrappers::security::acl::{
            Acl, ExplicitAccess, InheritableAcl, InheritableAclKind, Trustee, set_named_security_info,
        };
        use win_api_wrappers::str::U16CString;
        use win_api_wrappers::token::Token;

        let directory = KeyDirectory::new()?;
        let backend = directory.backend();
        let name = new_key_name(TEST_PREFIX);
        generate(&backend, &name)?;
        let entry = |sid, access_permissions| ExplicitAccess {
            access_permissions,
            access_mode: GRANT_ACCESS,
            inheritance: Security::NO_INHERITANCE,
            trustee: Trustee::Sid(sid),
        };
        let user = Token::current_process_token().sid_and_attributes()?.sid;
        let dacl = InheritableAcl {
            kind: InheritableAclKind::Protected,
            acl: Acl::new()?.set_entries(&[
                entry(Sid::from_well_known(WinLocalSystemSid, None)?, FILE_ALL_ACCESS.0),
                entry(user, FILE_ALL_ACCESS.0),
                entry(Sid::from_well_known(WinBuiltinUsersSid, None)?, FILE_GENERIC_READ.0),
            ])?,
        };
        let path = U16CString::from_str(directory.key_path(&name).as_str())?;
        set_named_security_info(&path, SE_FILE_OBJECT, None, None, Some(&dacl), None)?;

        assert!(open(&backend, &name).is_err());
        // oracle: intent crates/device-key/INTENT.md §Operations
        assert_eq!(list(&backend, TEST_PREFIX)?, vec![name.clone()]);
        delete(&backend, &name)?;
        assert!(list(&backend, TEST_PREFIX)?.is_empty());
        Ok(())
    }

    // oracle: intent crates/device-key/INTENT.md §Access
    #[cfg(windows)]
    #[test]
    fn elevated_only_a_key_file_owned_by_administrators_cannot_be_opened() -> anyhow::Result<()> {
        use win_api_wrappers::identity::sid::Sid;
        use win_api_wrappers::raw::Win32::Security::Authorization::SE_FILE_OBJECT;
        use win_api_wrappers::raw::Win32::Security::WinBuiltinAdministratorsSid;
        use win_api_wrappers::security::acl::set_named_security_info;
        use win_api_wrappers::str::U16CString;
        use win_api_wrappers::token::Token;

        // Only an elevated token can make BUILTIN\Administrators the owner without the restore privilege.
        if !Token::current_process_token().is_elevated()? {
            // The test harness captures `eprintln!` output from a passing test, but not direct writes to stderr.
            writeln!(
                std::io::stderr(),
                "SKIP: elevated_only_a_key_file_owned_by_administrators_cannot_be_opened needs elevation"
            )?;
            return Ok(());
        }
        let directory = KeyDirectory::new()?;
        let backend = directory.backend();
        let name = new_key_name(TEST_PREFIX);
        let other_name = new_key_name(TEST_PREFIX);
        generate(&backend, &name)?;
        generate(&backend, &other_name)?;
        // The owner of a file can change its DACL, so an owner other than the caller's account or SYSTEM breaks the
        // access rule even when the DACL holds.
        let administrators = Sid::from_well_known(WinBuiltinAdministratorsSid, None)?;
        set_named_security_info(
            &U16CString::from_str(directory.key_path(&name).as_str())?,
            SE_FILE_OBJECT,
            Some(&administrators),
            None,
            None,
            None,
        )?;

        assert!(open(&backend, &name).is_err());
        // oracle: intent crates/device-key/INTENT.md §Operations
        assert_eq!(list(&backend, TEST_PREFIX)?.len(), 2);
        delete(&backend, &name)?;
        // oracle: intent crates/device-key/INTENT.md §Operations
        assert_eq!(list(&backend, TEST_PREFIX)?, vec![other_name.clone()]);
        assert!(open(&backend, &other_name)?.is_some());
        Ok(())
    }

    // oracle: intent crates/device-key/INTENT.md §Operations
    #[cfg(unix)]
    #[test]
    fn a_fifo_at_a_key_name_neither_blocks_open_nor_holds_the_lock() -> anyhow::Result<()> {
        use std::ffi::CString;

        let directory = KeyDirectory::new()?;
        let backend = directory.backend();
        let name = new_key_name(TEST_PREFIX);
        let fifo = CString::new(directory.key_path(&name).as_str())?;
        // SAFETY: The path is NUL-terminated.
        let status = unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) };
        ensure!(status == 0, "create FIFO: {}", std::io::Error::last_os_error());
        let (sender, receiver) = std::sync::mpsc::channel();
        let opener_backend = backend.clone();
        // A blocked opener never finishes, so the test does not join it.
        std::thread::spawn(move || sender.send(open(&opener_backend, &name).map(|key| key.is_some())));

        // A blocked open would make every later operation wait out the five-second lock, so one second is ample.
        let opened = receiver.recv_timeout(Duration::from_secs(1));
        assert!(matches!(opened, Ok(Ok(false) | Err(_))), "{opened:?}");
        assert!(list(&backend, TEST_PREFIX)?.is_empty());
        Ok(())
    }

    // oracle: intent crates/device-key/INTENT.md §Operations
    #[test]
    fn a_key_file_name_with_an_uppercase_key_name_is_another_key() -> anyhow::Result<()> {
        let name = new_key_name(TEST_PREFIX);
        case_alias_is_another_key(&name, &format!("{}.p8", name.to_uppercase()))
    }

    // oracle: intent crates/device-key/INTENT.md §Operations
    #[test]
    fn a_key_file_name_with_an_uppercase_extension_is_another_key() -> anyhow::Result<()> {
        let name = new_key_name(TEST_PREFIX);
        case_alias_is_another_key(&name, &format!("{name}.P8"))
    }

    /// Leaves an alias, a key file named like `name`'s but for case, which a file system that ignores case, such as NTFS
    /// or APFS, resolves `name`'s key file to.
    fn case_alias_is_another_key(name: &str, alias: &str) -> anyhow::Result<()> {
        let directory = KeyDirectory::new()?;
        let backend = directory.backend();
        let pkcs8 = SigningKey::generate_from_rng(&mut rand::rng()).to_pkcs8_der()?;
        directory.create_file(alias)?.write_all(pkcs8.as_bytes())?;
        let alias = directory.0.join(alias);

        assert!(open(&backend, name)?.is_none());
        delete(&backend, name)?;
        // oracle: regression DGW-484
        assert!(generate(&backend, name).is_err());

        assert_eq!(fs::read(&alias)?, pkcs8.as_bytes());
        assert!(list(&backend, TEST_PREFIX)?.is_empty());
        Ok(())
    }

    // oracle: intent crates/device-key/INTENT.md §File backend
    #[test]
    fn key_files_open_up_to_64_kib_and_are_refused_past_it() -> anyhow::Result<()> {
        let directory = KeyDirectory::new()?;
        let backend = directory.backend();
        let key = SigningKey::generate_from_rng(&mut rand::rng());
        let pkcs8 = key.to_pkcs8_der()?;
        let at_bound = pad_pkcs8(pkcs8.as_bytes(), 64 * 1024)?;
        let name = new_key_name(TEST_PREFIX);
        directory.create_file(&key_file_name(&name))?.write_all(&at_bound)?;
        let opened = open(&backend, &name)?.context("a 64 KiB key file was refused")?;
        // oracle: property round-trip
        assert_eq!(opened.public_key(), *key.verifying_key());

        // The first file is a valid key one byte past the bound.
        // A reader that stops at the bound sees the key above in the second.
        for past_bound in [
            pad_pkcs8(pkcs8.as_bytes(), 64 * 1024 + 1)?,
            [at_bound.as_slice(), &[0]].concat(),
        ] {
            let name = new_key_name(TEST_PREFIX);
            directory.create_file(&key_file_name(&name))?.write_all(&past_bound)?;
            // An operation may skip an unexpected entry or fail, but never returns it as a key.
            assert!(!matches!(open(&backend, &name), Ok(Some(_))));
        }
        Ok(())
    }

    /// Pads a PKCS#8 key to `len` bytes, near 64 KiB, with an attribute that keeps it a valid key.
    fn pad_pkcs8(pkcs8: &[u8], len: usize) -> anyhow::Result<Vec<u8>> {
        // The key is a version 1 PrivateKeyInfo, whose optional attributes come last (RFC 5208 §5).
        // An attribute appended to its fields therefore keeps it a valid key.
        let header_len = match pkcs8.get(1) {
            Some(&length) if length < 0x80 => 2,
            Some(&length) => 2 + usize::from(length & 0x7F),
            None => anyhow::bail!("PKCS#8 key has no length"),
        };
        let fields = pkcs8.get(header_len..).context("PKCS#8 key is truncated")?;
        // An attribute is a SEQUENCE of a type OID and a SET of values (X.501); its value is an OCTET STRING of zeros.
        // At these lengths, each element's header is a tag, 0x82, then a 2-byte length (X.690 §8.1.3.5).
        let zeros = len
            .checked_sub(
                4 /* PrivateKeyInfo header */
                    + fields.len()
                    + 4 /* attributes header */
                    + 4 /* Attribute header */
                    + 5 /* type OID */
                    + 4 /* SET header */
                    + 4, /* OCTET STRING header */
            )
            .context("PKCS#8 key is too long to pad")?;
        let attribute = der(
            0x30,
            &[
                der(0x06, &[0x2A, 0x03, 0x04])?,
                der(0x31, &der(0x04, &vec![0; zeros])?)?,
            ]
            .concat(),
        )?;
        let padded = der(0x30, &[fields, der(0xA0, &attribute)?.as_slice()].concat())?;
        ensure!(padded.len() == len, "padded PKCS#8 key is {} bytes", padded.len());
        Ok(padded)
    }

    /// Encodes one DER element with the definite, minimal length that X.690 §10.1 requires.
    fn der(tag: u8, content: &[u8]) -> anyhow::Result<Vec<u8>> {
        let mut element = vec![tag];
        if let Ok(length @ 0..0x80) = u8::try_from(content.len()) {
            element.push(length);
        } else {
            let length = content.len().to_be_bytes();
            let significant = &length[length.iter().take_while(|&&byte| byte == 0).count()..];
            element.push(0x80 | u8::try_from(significant.len())?);
            element.extend_from_slice(significant);
        }
        element.extend_from_slice(content);
        Ok(element)
    }

    // oracle: intent crates/device-key/INTENT.md §Operations
    #[cfg(unix)]
    #[test]
    fn key_symlink_cannot_be_opened() -> anyhow::Result<()> {
        let directory = KeyDirectory::new()?;
        let backend = directory.backend();
        let real_name = new_key_name(TEST_PREFIX);
        let alias = new_key_name(TEST_PREFIX);
        generate(&backend, &real_name)?;
        std::os::unix::fs::symlink(directory.key_path(&real_name), directory.key_path(&alias))?;
        assert!(open(&backend, &alias).is_err());
        assert_eq!(list(&backend, TEST_PREFIX)?, vec![real_name.clone()]);
        delete(&backend, &alias)?;
        assert!(open(&backend, &real_name)?.is_some());
        Ok(())
    }
}
