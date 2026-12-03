//! Files and directories that only the accounts a rule allows can access.
//!
//! A caller describes who may own and access a file or directory with a [`Rule`], opens a base directory with
//! [`Dir::create_base`] or [`Dir::open_base`], and creates, opens, renames and removes what lies below it through
//! [`Dir`] handles, each checked against its rule, never by resolving a path again.
//!
//! See [`INTENT.md`] for what private-fs guarantees and why.
//!
//! [`INTENT.md`]: https://github.com/Devolutions/devolutions-gateway/blob/master/crates/private-fs/INTENT.md

mod error;
mod rule;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;

use std::ffi::OsString;
use std::fs::File;

use camino::{Utf8Path, Utf8PathBuf};

pub use self::error::{Error, ErrorKind, Refusal};
pub use self::rule::{Access, Account, Fallback, Rule};
#[cfg(unix)]
use self::unix as sys;
#[cfg(windows)]
use self::windows as sys;
#[cfg(windows)]
pub use self::windows::BackupPrivilege;

pub type Result<T> = std::result::Result<T, Error>;

/// An open directory, checked against a rule, through which the files and directories below it are created and opened.
#[derive(Debug)]
pub struct Dir {
    inner: sys::Dir,
    path: Utf8PathBuf,
}

/// What [`Dir::create_dir`] does with a directory that already exists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Existing {
    /// The directory counts as created only if it passes the rule.
    Check,
    /// The directory is brought into line with the rule.
    Repair,
    /// The directory's access is brought into line with the rule, and an owner the rule doesn't allow is refused first.
    RepairAccess,
}

/// Whether a rename may replace an existing entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Replace {
    Allow,
    Refuse,
}

/// Whether other handles may be open on a file or directory while this one is.
///
/// Linux and macOS have no such sharing control, and ignore it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Share {
    Shared,
    Exclusive,
}

/// How [`Dir::open_file`] and [`Dir::create_file`] open a file.
///
/// A file opened with neither read nor write is open only for checking its owner and access.
#[derive(Clone, Copy, Debug)]
pub struct FileOptions {
    read: bool,
    write: bool,
    share: Share,
    exact_name: bool,
}

/// An entry of a directory, as [`Dir::entries`] lists it.
#[derive(Clone, Debug)]
pub struct Entry {
    pub name: OsString,
    pub kind: EntryKind,
    /// The number of hard links of the entry, read without opening it for its content or its owner and access, so a
    /// caller can leave out a file with another hard link even when it can't open the file to check it.
    ///
    /// `None` when the count can't be read.
    pub links: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Directory,
    /// A symbolic link, or on Windows a reparse point whose tag is a name surrogate, such as a junction.
    Link,
    /// Anything else, including a Windows reparse point whose tag is not a name surrogate, such as a cloud placeholder.
    Other,
}

impl FileOptions {
    pub fn new() -> Self {
        Self {
            read: false,
            write: false,
            share: Share::Shared,
            exact_name: false,
        }
    }

    #[must_use]
    pub fn read(mut self, read: bool) -> Self {
        self.read = read;
        self
    }

    #[must_use]
    pub fn write(mut self, write: bool) -> Self {
        self.write = write;
        self
    }

    #[must_use]
    pub fn share(mut self, share: Share) -> Self {
        self.share = share;
        self
    }

    /// Makes [`Dir::open_file`] open only an entry named exactly as given, and return `None` for an entry whose name
    /// differs in case alone, which a file system that ignores case, such as NTFS or APFS, resolves the name to.
    ///
    /// On Windows, the name is compared on the open handle.
    /// On Linux and macOS, the directory is listed after the open, and the file must still be the entry of that name;
    /// another process that renames the directory's entries meanwhile can defeat that comparison.
    #[must_use]
    pub fn exact_name(mut self, exact_name: bool) -> Self {
        self.exact_name = exact_name;
        self
    }
}

impl Default for FileOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl Dir {
    /// Opens the directory at `path`, creating it and its missing parents under `rule`.
    ///
    /// The first directory of `path` that exists, and every directory above it on its resolved path up to the root,
    /// must be owned by the system account, administrators or an account of `rule`, and no other account may be able
    /// to rename or replace them; being able to add an entry beside one does not count.
    /// An account of `rule` is one it allows to own, or grants full or read-write access; a read or add-only grant
    /// doesn't let its account replace what `rule` covers, so it doesn't let it replace a directory above either.
    /// That first directory and everything below it must not be a link.
    /// Each directory created has exactly `rule` from the moment it exists, and one that another process creates first
    /// counts as created only if it passes `rule`.
    ///
    /// Only the directories this creates are checked against `rule`, including one another process creates after it was
    /// found missing.
    /// The first directory of `path` that exists, which is `path` itself when it exists, is the caller's starting point
    /// rather than something `rule` covers: it gets only the owner and replacement check above, so a directory an
    /// installer made can serve as a base.
    pub fn create_base(path: &Utf8Path, rule: &Rule) -> Result<Self> {
        sys::create_base(path, rule).map(|inner| Self {
            inner,
            path: path.to_owned(),
        })
    }

    /// Opens the existing directory at `path`, and returns `None` when it doesn't exist, without checking anything.
    ///
    /// The directory, the directories above it up to the root, and those between them get the owner and replacement
    /// check of [`Dir::create_base`], not `rule`, which only names the accounts that check allows.
    /// Check the returned directory with [`Dir::check`] where it must itself satisfy `rule`.
    /// A missing directory has nothing to protect, so a caller that must refuse a path an account could hide creates the
    /// directory with [`Dir::create_base`] instead.
    pub fn open_base(path: &Utf8Path, rule: &Rule) -> Result<Option<Self>> {
        if std::fs::symlink_metadata(path).is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound) {
            return Ok(None);
        }
        Ok(sys::open_base(path, rule)?.map(|inner| Self {
            inner,
            path: path.to_owned(),
        }))
    }

    pub fn path(&self) -> &Utf8Path {
        &self.path
    }

    /// Returns whether both handles refer to the same directory, even if it has been renamed.
    pub fn is_same_directory(&self, other: &Self) -> Result<bool> {
        sys::is_same_directory(&self.inner, &other.inner)
            .map_err(|error| Error::io(&self.path, "compare directories", error))
    }

    /// Creates the directory `name` with exactly `rule` from the moment it exists, and makes its entry durable.
    pub fn create_dir(&self, name: &str, rule: &Rule, existing: Existing) -> Result<Self> {
        let path = self.child(name)?;
        sys::create_dir(&self.inner, &path, name, rule, existing).map(|inner| Self { inner, path })
    }

    /// Opens the existing directory `name` once it passes `rule`, and returns `None` when it doesn't exist.
    pub fn open_dir(&self, name: &str, rule: &Rule, share: Share) -> Result<Option<Self>> {
        let path = self.child(name)?;
        Ok(sys::open_dir(&self.inner, &path, name, rule, share)?.map(|inner| Self { inner, path }))
    }

    /// Opens the existing file `name` once it passes `rule`, and returns `None` when it doesn't exist.
    ///
    /// A file with more than one hard link fails the check.
    pub fn open_file(&self, name: &str, rule: &Rule, options: FileOptions) -> Result<Option<File>> {
        let path = self.child(name)?;
        sys::open_file(&self.inner, &path, name, rule, options)
    }

    /// Creates the file `name`, which must not exist, with exactly `rule` from the moment it exists.
    ///
    /// The file is open for writing whatever `options` says.
    /// Its entry is durable only once [`Dir::persist`] or [`Dir::sync`] returns.
    pub fn create_file(&self, name: &str, rule: &Rule, options: FileOptions) -> Result<File> {
        let path = self.child(name)?;
        sys::create_file(&self.inner, &path, name, rule, options.write(true))
    }

    /// Opens the file `name` once it passes `rule`, or creates it as [`Dir::create_file`] does when it doesn't exist.
    ///
    /// With [`FileOptions::exact_name`], an entry whose name differs in case alone fails every creation but never opens,
    /// so the creation's error is returned after a few attempts.
    pub fn open_or_create_file(&self, name: &str, rule: &Rule, options: FileOptions) -> Result<File> {
        const EXACT_NAME_ATTEMPTS: usize = 3;

        let mut attempts = 0;
        loop {
            if let Some(file) = self.open_file(name, rule, options)? {
                return Ok(file);
            }
            match self.create_file(name, rule, options) {
                Err(error) if error.already_exists() => {
                    attempts += 1;
                    if options.exact_name && attempts == EXACT_NAME_ATTEMPTS {
                        return Err(error);
                    }
                }
                created => return created,
            }
        }
    }

    /// Renames the entry `from` to `to`, both in this directory.
    pub fn rename(&self, from: &str, to: &str, replace: Replace) -> Result<()> {
        let path = self.child(from)?;
        self.child(to)?;
        sys::rename(&self.inner, &path, from, to, replace)
    }

    /// Makes `file`, written under the name `from` in this directory, durable under the name `to`.
    ///
    /// Once this returns, a power cut leaves `to` with the content of `file`.
    /// After a failure, `file` may be under either name.
    pub fn persist(&self, file: &File, from: &str, to: &str, replace: Replace) -> Result<()> {
        let path = self.child(from)?;
        self.child(to)?;
        sys::persist(&self.inner, &path, file, from, to, replace)
    }

    /// Removes `file`, which this handle created as `name`, while it is still at `name`, and never another file.
    ///
    /// After a failed [`Dir::persist`], it removes the file only if the rename didn't happen.
    /// On Windows, names compare as NTFS compares them, ignoring case, so a rename that changes only case counts as the
    /// same name.
    ///
    /// A file can be created with a rule that gives its creator no access once created, so removing it by name again
    /// could be refused.
    pub fn discard(&self, file: &File, name: &str) -> Result<()> {
        let path = self.child(name)?;
        sys::discard(&self.inner, &path, file, name)
    }

    /// Removes the file `name`, and returns `false` when it doesn't exist.
    pub fn remove_file(&self, name: &str) -> Result<bool> {
        let path = self.child(name)?;
        sys::remove_file(&self.inner, &path, name)
    }

    /// Renames the entry named exactly `from` to `to`, both in this directory, and returns `false`, renaming nothing,
    /// when no entry has exactly that name, even if one differs from it in case alone.
    ///
    /// On Windows, the name is compared on a handle that shares no deletion, through which the entry is then renamed,
    /// so no other process can rename the entry in between.
    /// On Linux and macOS, the directory is listed before the rename, which leaves that window open.
    pub fn rename_exact(&self, from: &str, to: &str, replace: Replace) -> Result<bool> {
        let path = self.child(from)?;
        self.child(to)?;
        sys::rename_exact(&self.inner, &path, from, to, replace)
    }

    /// Removes the file named exactly `name`, and returns `false`, removing nothing, when no entry has exactly that
    /// name, even if one differs from it in case alone.
    ///
    /// The name is compared as [`Dir::rename_exact`] compares it.
    pub fn remove_file_exact(&self, name: &str) -> Result<bool> {
        let path = self.child(name)?;
        sys::remove_file_exact(&self.inner, &path, name)
    }

    /// Lists the entries of this directory, without `.` and `..`.
    pub fn entries(&self) -> Result<Vec<Entry>> {
        sys::entries(&self.inner, &self.path)
    }

    /// Makes the entries created, renamed and removed in this directory durable.
    ///
    /// On Windows, flushing a directory needs `FILE_ADD_FILE` on it: a directory that [`Dir::create_dir`] created holds it
    /// already, and any other is opened again with it, which fails when the directory is open exclusively or its rule
    /// doesn't give the current user that access.
    /// Holding that access, a directory created this way stays open for writing, so another open of it that doesn't
    /// share writing fails while this handle lives.
    pub fn sync(&self) -> Result<()> {
        sys::sync(&self.inner, &self.path)
    }

    /// Checks this directory against `rule`.
    pub fn check(&self, rule: &Rule) -> Result<()> {
        sys::check_dir(&self.inner, &self.path, rule)
    }

    /// Brings this directory into line with `rule`, without changing anything below it.
    ///
    /// On Linux and macOS the directory gets mode `0700`; a directory already in line is not written to.
    pub fn repair(&self, rule: &Rule) -> Result<()> {
        sys::repair_dir(&self.inner, &self.path, rule)
    }

    fn child(&self, name: &str) -> Result<Utf8PathBuf> {
        let path = self.path.join(name);
        if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\\']) || name.contains('\0') {
            return Err(Error::io(
                &path,
                "use entry name",
                std::io::Error::from(std::io::ErrorKind::InvalidInput),
            ));
        }
        Ok(path)
    }
}

/// Identifies a file for as long as it exists, across renames: its device or volume, and its number there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileId(sys::FileId);

/// Returns the identity of an open file, at `path`.
pub fn file_id(file: &File, path: &Utf8Path) -> Result<FileId> {
    sys::file_id(file)
        .map(FileId)
        .map_err(|error| Error::io(path, "read file ID", error))
}

/// Checks an open file, at `path`, against `rule`.
pub fn check_file(file: &File, path: &Utf8Path, rule: &Rule) -> Result<()> {
    sys::check_file(file, path, rule)
}

/// Brings an open file, at `path`, into line with `rule`, then checks it exactly.
///
/// A file with more than one hard link is refused rather than changed, since a change through one name applies to all.
/// On Linux and macOS the file gets mode `0600`; a file already in line is not written to.
pub fn repair_file(file: &File, path: &Utf8Path, rule: &Rule) -> Result<()> {
    sys::repair_file(file, path, rule)
}

impl Error {
    fn already_exists(&self) -> bool {
        matches!(self.kind(), ErrorKind::Io { source, .. } if source.kind() == std::io::ErrorKind::AlreadyExists)
    }
}
