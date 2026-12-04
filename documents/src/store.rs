//! The Documents folder: a [`Store`] the app reads and writes files through, and its listing.
//!
//! [`DocStore`] is the store over a directory capability from the launch page: the Documents
//! folder's (#414, #509), a store folder reached with the folder operations
//! (`storage::Folder`), which covers Documents and nothing else of home; or the app's own
//! state directory (#464), a name table (`storage::Directory`). Host tests run it over the
//! runtime's fake kernel, an in-memory object store.
//!
//! The app shows a folder as the name table it was before #509: [`Store::table`] lists the
//! folder's files whose names a table holds (27 bytes at most), the first 15 of them, and the
//! app keeps to those limits for what it makes. Folders in Documents are not shown (#466).
//!
//! A file the person picks through the system's file picker (#458, #460) is reached through
//! the store too ([`Store::read_picked`], [`Store::write_picked`]): the kernel minted its
//! capability in the app's table, and [`DocStore`] checks that handle with
//! `runtime::picker::verified_file` before every use. That capability reaches the one file,
//! not the folder it is in; Documents' manifest row gains nothing for it.

use alloc::vec::Vec;

use clean_slate_native_abi::directory::is_folder_directory;
use clean_slate_native_abi::directory::{
    validate_name, DirectoryError, DirectoryTable, DIRECTORY_MAX_ENTRY_BYTES, DIRECTORY_NAME_MAX,
};
use clean_slate_native_abi::object::FolderRecord;
use clean_slate_native_abi::status::{
    STATUS_EACCES, STATUS_EEXIST, STATUS_EFBIG, STATUS_EINVAL, STATUS_EIO, STATUS_ENAMETOOLONG,
    STATUS_ENOENT, STATUS_ENOSPC,
};
use core::fmt::Write;

use clean_slate_graphics::protocol::picker::PICKED_NAME_MAX;
use clean_slate_runtime::picker::{verified_file, PickedFile};
use clean_slate_runtime::storage::{Directory, Folder};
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
    /// Reads the picked `file` from its start into `out`; returns the bytes read. `EACCES`
    /// when its handle is not a picked file's capability in the app's table (never was, or
    /// revoked since: the picker restarted).
    fn read_picked(&mut self, file: &PickedFile, out: &mut [u8]) -> Result<usize, Error>;
    /// Replaces the picked `file`'s bytes with `data`, truncates it to their length and
    /// commits. `EACCES` for a file picked to open (its handle is read-only) and as for
    /// [`Self::read_picked`]. On a failure partway the store tries to leave the file empty
    /// and committed; when that fails too, the part written stays staged and the store's
    /// next commit, by any holder, makes it durable.
    fn write_picked(&mut self, file: &PickedFile, data: &[u8]) -> Result<(), Error>;
    /// Drops the picked `file`'s capability from the app's table (#572): a late answer's file,
    /// which the app does not use. `EACCES`, and nothing dropped, when its handle is one of
    /// `in_use` (the picked and handed-over files the app uses) or is not a picked file's
    /// capability in the app's table (`runtime::picker::release`).
    fn release_picked(&mut self, file: &PickedFile, in_use: &[u64]) -> Result<(), Error>;
}

/// The store over a directory capability: a folder directory's, or a name table's.
pub struct DocStore<S: Syscalls> {
    sys: S,
    dir: Directory,
    /// The folder `dir`'s capability names, when it is a folder directory (#509).
    folder: Option<Folder>,
}

impl<S: Syscalls> DocStore<S> {
    pub fn new(sys: S, dir: Directory) -> Self {
        let folder = is_folder_directory(dir.id()).then(|| Folder::new(dir.handle(), dir.id()));
        Self { sys, dir, folder }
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

    /// Writes an empty table when a table directory has none yet (first boot). Returns whether
    /// it wrote one. A folder is the storage service's to make: never.
    pub fn ensure(&mut self) -> Result<bool, Error> {
        match self.folder {
            Some(_) => Ok(false),
            None => self.dir.ensure(&mut self.sys),
        }
    }

    /// The file `name` of the folder, `ENOENT` for none or for a folder.
    fn file(&mut self, folder: Folder, name: &[u8]) -> Result<FolderRecord, Error> {
        match folder.lookup(&mut self.sys, name)? {
            record if record.is_folder() => Err(Error::Failed(STATUS_ENOENT)),
            record => Ok(record),
        }
    }

    /// Whether the folder has a child `name`.
    fn has(&mut self, folder: Folder, name: &[u8]) -> Result<bool, Error> {
        match folder.lookup(&mut self.sys, name) {
            Ok(_) => Ok(true),
            Err(Error::Failed(STATUS_ENOENT)) => Ok(false),
            Err(error) => Err(error),
        }
    }
}

impl<S: Syscalls> Store for DocStore<S> {
    fn table(&mut self) -> Result<DirectoryTable, Error> {
        let Some(folder) = self.folder else {
            return self.dir.table(&mut self.sys);
        };
        let mut table = DirectoryTable::empty();
        let mut entries = folder.entries();
        while let Some(entry) = entries.next(&mut self.sys) {
            let entry = entry?;
            if entry.is_folder() || validate_name(entry.name()).is_err() {
                continue;
            }
            let Ok(slot) = table.free_slot() else {
                break;
            };
            table.create_at(slot, entry.name()).map_err(name_error)?;
            if let Some(row) = table.entry_mut(slot) {
                row.len = entry.len.min(DIRECTORY_MAX_ENTRY_BYTES) as u32;
            }
        }
        Ok(table)
    }

    fn read(&mut self, name: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        if let Some(folder) = self.folder {
            let file = self.file(folder, name)?;
            return folder.file(&file).read_at(&mut self.sys, 0, out);
        }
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
        if let Some(folder) = self.folder {
            let file = match self.file(folder, name) {
                Ok(file) => file,
                Err(Error::Failed(STATUS_ENOENT)) => folder.create_file(&mut self.sys, name)?,
                Err(error) => return Err(error),
            };
            let object = folder.file(&file);
            object.write_at(&mut self.sys, 0, data)?;
            object.truncate(&mut self.sys, data.len() as u64)?;
            return folder.commit(&mut self.sys);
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
        if let Some(folder) = self.folder {
            return folder.create_file(&mut self.sys, name).map(drop);
        }
        if self.table()?.find(name).is_some() {
            return Err(Error::Failed(STATUS_EEXIST));
        }
        self.dir.create(&mut self.sys, name).map(drop)
    }

    fn rename(&mut self, from: &[u8], to: &[u8]) -> Result<(), Error> {
        validate_name(to).map_err(name_error)?;
        if let Some(folder) = self.folder {
            if from != to && self.has(folder, to)? {
                return Err(Error::Failed(STATUS_EEXIST));
            }
            self.file(folder, from)?;
            return folder.rename(&mut self.sys, from, folder, to);
        }
        if from != to && self.table()?.find(to).is_some() {
            return Err(Error::Failed(STATUS_EEXIST));
        }
        self.dir.rename(&mut self.sys, from, to)
    }

    fn delete(&mut self, name: &[u8]) -> Result<(), Error> {
        if let Some(folder) = self.folder {
            self.file(folder, name)?;
            return folder.remove(&mut self.sys, name);
        }
        self.dir.unlink(&mut self.sys, name)
    }

    fn read_picked(&mut self, file: &PickedFile, out: &mut [u8]) -> Result<usize, Error> {
        let object = verified_file(&mut self.sys, file)?;
        object.read_at(&mut self.sys, 0, out)
    }

    fn write_picked(&mut self, file: &PickedFile, data: &[u8]) -> Result<(), Error> {
        if !file.writable {
            return Err(Error::Failed(STATUS_EACCES));
        }
        let object = verified_file(&mut self.sys, file)?;
        let written = object
            .write_at(&mut self.sys, 0, data)
            .and_then(|()| object.truncate(&mut self.sys, data.len() as u64))
            .and_then(|()| object.commit(&mut self.sys));
        if let Err(error) = written {
            // What was staged would be made durable by the store's next commit, anyone's
            // (the store has one commit point): leave the file empty instead, if the handle
            // still works.
            let _ = object
                .truncate(&mut self.sys, 0)
                .and_then(|()| object.commit(&mut self.sys));
            return Err(error);
        }
        Ok(())
    }

    fn release_picked(&mut self, file: &PickedFile, in_use: &[u64]) -> Result<(), Error> {
        clean_slate_runtime::picker::release(&mut self.sys, file, in_use)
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

/// The longest [`Name`]: a picked file's name (#460), longer than a Documents name
/// ([`DIRECTORY_NAME_MAX`]).
pub const NAME_BYTES: usize = PICKED_NAME_MAX;
const _: () = assert!(NAME_BYTES >= DIRECTORY_NAME_MAX);

/// A file name: a Documents name as the table holds it (at most [`DIRECTORY_NAME_MAX`]
/// bytes), or a picked file's (at most [`NAME_BYTES`]).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Name {
    bytes: [u8; NAME_BYTES],
    len: u8,
}

impl Name {
    /// `bytes` cut to [`NAME_BYTES`], at a character boundary when they are UTF-8.
    pub fn new(bytes: &[u8]) -> Self {
        let len = cut(bytes, NAME_BYTES);
        let mut name = Self {
            bytes: [0; NAME_BYTES],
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
        self.with_suffix(b".unsaved")
    }

    /// The `n`th recovery name for a file from elsewhere (#460): `<name>.other.unsaved`, then
    /// `<name>.other2.unsaved`, ..., distinct from a Documents file's [`Self::recovery`] and
    /// cut to fit a Documents name.
    pub fn other_recovery(&self, n: usize) -> Self {
        let mut suffix = crate::text::Text::<24>::new();
        let _ = if n <= 1 {
            write!(suffix, ".other.unsaved")
        } else {
            write!(suffix, ".other{n}.unsaved")
        };
        self.with_suffix(suffix.as_str().as_bytes())
    }

    /// The name cut (at a character boundary) so that it and `suffix` fit a Documents name,
    /// then `suffix`.
    fn with_suffix(&self, suffix: &[u8]) -> Self {
        let keep = cut(self.as_bytes(), DIRECTORY_NAME_MAX - suffix.len());
        let mut bytes = [0u8; DIRECTORY_NAME_MAX];
        bytes[..keep].copy_from_slice(&self.as_bytes()[..keep]);
        bytes[keep..keep + suffix.len()].copy_from_slice(suffix);
        Self::new(&bytes[..keep + suffix.len()])
    }
}

/// How many of `bytes` to keep for at most `max`: never inside a character of UTF-8 text.
fn cut(bytes: &[u8], max: usize) -> usize {
    let mut keep = bytes.len().min(max);
    if let Ok(text) = core::str::from_utf8(bytes) {
        while !text.is_char_boundary(keep) {
            keep -= 1;
        }
    }
    keep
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

/// A short reason for the status line about a picked file. A handle the app's table no longer
/// holds was revoked when the picker restarted (or never was a pick): the person picks again.
pub fn describe_picked(error: Error) -> &'static str {
    match error {
        Error::Failed(STATUS_EACCES) => "the picked file can no longer be reached, pick again",
        Error::Failed(STATUS_ENOENT) => "the picked file is gone",
        other => describe(other),
    }
}

/// The status's native name for the console line (`out-of-space`, `not-found`).
pub fn status_name(error: Error) -> &'static str {
    match (error, error.status()) {
        (Error::Gone, _) => "gone",
        (_, Some(status)) => status.name(),
        (_, None) => "failed",
    }
}
