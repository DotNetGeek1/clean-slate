//! The Documents folder: a [`Store`] the app reads and writes files through, and its listing.
//!
//! [`DocStore`] is the store over the runtime's directory capability (#312, #414): the launch
//! page's directory handle, which covers the Documents folder and nothing else of home. Host
//! tests run it over the runtime's fake kernel, an in-memory object store.

use alloc::vec::Vec;

use clean_slate_native_abi::directory::{
    validate_name, DirectoryError, DirectoryTable, DIRECTORY_MAX_ENTRY_BYTES, DIRECTORY_NAME_MAX,
};
use clean_slate_native_abi::status::{
    STATUS_EACCES, STATUS_EEXIST, STATUS_EFBIG, STATUS_EINVAL, STATUS_EIO, STATUS_ENAMETOOLONG,
    STATUS_ENOENT, STATUS_ENOSPC,
};
use clean_slate_runtime::storage::Directory;
use clean_slate_runtime::{Error, Syscalls};

/// What the app needs from its folder. Every call reads the folder afresh: the native shell
/// can change it too.
pub trait Store {
    /// The folder's name table as last committed.
    fn table(&mut self) -> Result<DirectoryTable, Error>;
    /// Reads `name` from its start into `out`; returns the bytes read.
    fn read(&mut self, name: &[u8], out: &mut [u8]) -> Result<usize, Error>;
    /// Replaces `name`'s bytes with `data` (creating it when missing), truncates it to their
    /// length and commits. On an error the table still records the old length.
    fn write(&mut self, name: &[u8], data: &[u8]) -> Result<(), Error>;
    /// Creates an empty `name`; `EEXIST` when there is one.
    fn create(&mut self, name: &[u8]) -> Result<(), Error>;
    /// Renames `from` to `to`; `EEXIST` when `to` is taken.
    fn rename(&mut self, from: &[u8], to: &[u8]) -> Result<(), Error>;
    /// Removes `name`.
    fn delete(&mut self, name: &[u8]) -> Result<(), Error>;
}

/// The store over a directory capability.
pub struct DocStore<S: Syscalls> {
    sys: S,
    dir: Directory,
}

impl<S: Syscalls> DocStore<S> {
    pub const fn new(sys: S, dir: Directory) -> Self {
        Self { sys, dir }
    }

    pub fn sys(&self) -> &S {
        &self.sys
    }

    pub fn sys_mut(&mut self) -> &mut S {
        &mut self.sys
    }

    pub const fn directory(&self) -> Directory {
        self.dir
    }

    /// Writes an empty table when the folder has none yet (first boot). Returns whether it
    /// wrote one.
    pub fn ensure(&mut self) -> Result<bool, Error> {
        self.dir.ensure(&mut self.sys)
    }
}

impl<S: Syscalls> Store for DocStore<S> {
    fn table(&mut self) -> Result<DirectoryTable, Error> {
        self.dir.table(&mut self.sys)
    }

    fn read(&mut self, name: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        let entry = self.dir.open(&mut self.sys, name)?;
        match entry.object.read_at(&mut self.sys, 0, out) {
            // An entry never written has no object yet.
            Err(Error::Failed(STATUS_ENOENT)) => Ok(0),
            other => other,
        }
    }

    fn write(&mut self, name: &[u8], data: &[u8]) -> Result<(), Error> {
        if data.len() as u64 > DIRECTORY_MAX_ENTRY_BYTES {
            return Err(Error::Failed(STATUS_EFBIG));
        }
        let entry = match self.dir.open(&mut self.sys, name) {
            Ok(entry) => entry,
            Err(Error::Failed(STATUS_ENOENT)) => self.dir.create(&mut self.sys, name)?,
            Err(error) => return Err(error),
        };
        entry.object.write_at(&mut self.sys, 0, data)?;
        entry.object.truncate(&mut self.sys, data.len() as u64)?;
        self.dir
            .set_len(&mut self.sys, entry.slot, data.len() as u64)
    }

    fn create(&mut self, name: &[u8]) -> Result<(), Error> {
        validate_name(name).map_err(name_error)?;
        if self.table()?.find(name).is_some() {
            return Err(Error::Failed(STATUS_EEXIST));
        }
        self.dir.create(&mut self.sys, name).map(drop)
    }

    fn rename(&mut self, from: &[u8], to: &[u8]) -> Result<(), Error> {
        validate_name(to).map_err(name_error)?;
        if from != to && self.table()?.find(to).is_some() {
            return Err(Error::Failed(STATUS_EEXIST));
        }
        self.dir.rename(&mut self.sys, from, to)
    }

    fn delete(&mut self, name: &[u8]) -> Result<(), Error> {
        self.dir.unlink(&mut self.sys, name)
    }
}

/// The status a refused name fails with.
pub fn name_error(error: DirectoryError) -> Error {
    Error::Failed(match error {
        DirectoryError::NameTooLong => STATUS_ENAMETOOLONG,
        DirectoryError::Full => STATUS_ENOSPC,
        _ => STATUS_EINVAL,
    })
}

/// A file name: at most [`DIRECTORY_NAME_MAX`] bytes, as the table holds it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Name {
    bytes: [u8; DIRECTORY_NAME_MAX],
    len: u8,
}

impl Name {
    /// `bytes` cut to [`DIRECTORY_NAME_MAX`].
    pub fn new(bytes: &[u8]) -> Self {
        let len = bytes.len().min(DIRECTORY_NAME_MAX);
        let mut name = Self {
            bytes: [0; DIRECTORY_NAME_MAX],
            len: len as u8,
        };
        name.bytes[..len].copy_from_slice(&bytes[..len]);
        name
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    /// The name as text: the native shell can make names that are not UTF-8, which show
    /// their longest valid prefix.
    pub fn display(&self) -> &str {
        match core::str::from_utf8(self.as_bytes()) {
            Ok(text) => text,
            Err(error) => {
                core::str::from_utf8(&self.as_bytes()[..error.valid_up_to()]).unwrap_or("")
            }
        }
    }

    /// The recovery name a stop notice saves an unsaved buffer to: `<name>.unsaved`, the
    /// name cut (at a character boundary) so the whole fits.
    pub fn recovery(&self) -> Self {
        const SUFFIX: &[u8] = b".unsaved";
        let name = self.as_bytes();
        let mut keep = name.len().min(DIRECTORY_NAME_MAX - SUFFIX.len());
        if let Ok(text) = core::str::from_utf8(name) {
            while !text.is_char_boundary(keep) {
                keep -= 1;
            }
        }
        let mut bytes = [0u8; DIRECTORY_NAME_MAX];
        bytes[..keep].copy_from_slice(&self.as_bytes()[..keep]);
        bytes[keep..keep + SUFFIX.len()].copy_from_slice(SUFFIX);
        Self::new(&bytes[..keep + SUFFIX.len()])
    }
}

impl core::fmt::Debug for Name {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Debug::fmt(self.display(), f)
    }
}

/// One file in the listing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileInfo {
    pub name: Name,
    /// The length the table records.
    pub len: u64,
}

/// The listing order. The folder's table records no times, so "newest first" cannot be
/// kept across boots; files are listed by name, ignoring ASCII case, and a name that differs
/// only in case keeps byte order.
pub fn sort_files(files: &mut [FileInfo]) {
    files.sort_unstable_by(|a, b| {
        let key = |name: &Name| {
            name.as_bytes()
                .iter()
                .map(u8::to_ascii_lowercase)
                .collect::<Vec<u8>>()
        };
        key(&a.name)
            .cmp(&key(&b.name))
            .then_with(|| a.name.as_bytes().cmp(b.name.as_bytes()))
    });
}

/// The table's files in listing order.
pub fn list(table: &DirectoryTable) -> Vec<FileInfo> {
    let mut files: Vec<FileInfo> = table
        .live()
        .map(|(_, entry)| FileInfo {
            name: Name::new(entry.name()),
            len: u64::from(entry.len),
        })
        .collect();
    sort_files(&mut files);
    files
}

/// A short reason for the status line.
pub fn describe(error: Error) -> &'static str {
    match error {
        Error::Failed(STATUS_ENOSPC) => "no space left in storage",
        Error::Failed(STATUS_EIO) => "storage could not read or write",
        Error::Failed(STATUS_ENOENT) => "the file is gone",
        Error::Failed(STATUS_EFBIG) => "the file is too large",
        Error::Failed(STATUS_EEXIST) => "a file with that name exists",
        Error::Failed(STATUS_ENAMETOOLONG) => "names are 27 bytes at most",
        Error::Failed(STATUS_EINVAL) => "that is not a valid name",
        Error::Failed(STATUS_EACCES) => "not allowed",
        Error::Gone => "the storage service is gone",
        Error::TimedOut => "storage timed out",
        _ => "storage refused",
    }
}

/// The status's short name for the console line.
pub fn status_name(error: Error) -> &'static str {
    match error {
        Error::Failed(STATUS_ENOSPC) => "ENOSPC",
        Error::Failed(STATUS_EIO) => "EIO",
        Error::Failed(STATUS_ENOENT) => "ENOENT",
        Error::Failed(STATUS_EFBIG) => "EFBIG",
        Error::Failed(STATUS_EEXIST) => "EEXIST",
        Error::Failed(STATUS_ENAMETOOLONG) => "ENAMETOOLONG",
        Error::Failed(STATUS_EINVAL) => "EINVAL",
        Error::Failed(STATUS_EACCES) => "EACCES",
        Error::Gone => "gone",
        Error::TimedOut => "ETIMEDOUT",
        Error::WouldBlock => "EAGAIN",
        Error::Failed(_) => "failed",
    }
}
