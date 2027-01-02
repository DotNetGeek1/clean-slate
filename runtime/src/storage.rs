//! Native storage (#312): offset reads, writes, truncates and commits on a persistent object
//! the process holds a capability to (syscall 8, `OBJECT_SUBOP_SUBMIT_AT`).
//!
//! **Stable:** [`Directory`], [`Entry`], [`Object`]'s offset reads, writes, truncates and
//! commits, and [`app_state`]. **Unstable:** the shared-buffer transfers
//! ([`Object::write_from`], [`Object::read_into`]), which take a raw buffer handle.
//!
//! Writes and truncates are staged, not durable: [`Object::commit`] makes every staged change
//! in the store durable at once, and a crash or a storage service restart before it forgets
//! them; the next change then fails with `EIO` ([`OBJECT_OP_COMMIT`], #826). A write that would
//! take the store past its live-byte budget fails with
//! [`Error::Failed`]`(STATUS_ENOSPC)` and stages nothing; a capability bound to an object
//! that was deleted fails with [`Error::Gone`]. A request the kernel's request queue has no
//! slot for (#649: other clients hold both slots clients may; #665: of the four, one is the
//! package loader's and one the audit service's) fails with [`Error::WouldBlock`]
//! (`EAGAIN` at submit, #665) and changes nothing: the same call may be made again later. No
//! call here waits for a slot; the caller decides whether to retry.
//!
//! [`Object::write_from`] and [`Object::read_into`] move bytes through a shared buffer the
//! process holds ([`crate::buffer::SharedBuffer`]), up to
//! [`OBJECT_MAX_BUFFER_PAYLOAD_BYTES`] per request instead of 512.
//!
//! A [`Folder`] (#509) is a folder of the store reached through a folder directory's
//! capability: its children are found by name, files are read and written as [`Object`]s
//! through the same capability, and [`Folder::open`] gets a capability on a subfolder that
//! reaches that subfolder's subtree and nothing else.
//!
//! **Unstable:** [`StorageV2`] (#537), the client of the v2 storage service protocol: one
//! request at a time through a slice of a shared buffer, names up to 255 bytes. The storage
//! service answers every v2 request on a v4 disk `Unsupported` (#550). A client made
//! with [`StorageV2::with_write_counter`] numbers its writes from the process's one
//! [`WriteCounter`], as the SlateFS service requires.

use core::cell::Cell;

use clean_slate_capability::Rights;
use clean_slate_native_abi::object::{
    encode_rename, validate_folder_name, FolderNameError, FolderRecord, ObjectSubmitAt,
    FOLDER_LIST_RECORDS, FOLDER_RECORD_BYTES, OBJECT_MAX_BUFFER_PAYLOAD_BYTES,
    OBJECT_MAX_PAYLOAD_BYTES, OBJECT_OP_COMMIT, OBJECT_OP_CREATE_FILE, OBJECT_OP_CREATE_FOLDER,
    OBJECT_OP_LIST, OBJECT_OP_LOOKUP, OBJECT_OP_OPEN_FOLDER, OBJECT_OP_READ_AT, OBJECT_OP_REMOVE,
    OBJECT_OP_RENAME, OBJECT_OP_TRUNCATE, OBJECT_OP_WRITE_AT, OBJECT_POLL_NO_DEADLINE,
    OBJECT_SUBMIT_AT_BYTES, OBJECT_SUBOP_POLL, OBJECT_SUBOP_SUBMIT_AT, SYSCALL_NR_CAP_OBJECT,
};

use clean_slate_native_abi::storage_v2::{
    check_slice, encode_v2_rename, encode_v2_replacing_rename, validate_v2_name, V2Completion,
    V2Header, V2NameError, V2Op, V2Status, OBJECT_SUBOP_SUBMIT_V2, V2_COMPLETION_BYTES,
    V2_HEADER_BYTES, V2_RENAME_MAX_BYTES, V2_REPLACING_RENAME_MAX_BYTES,
};
#[cfg(doc)]
use clean_slate_native_abi::storage_v2::{
    V2Record, V2_LIST_MAX_RESULTS, V2_MAX_DATA_BYTES, V2_MAX_SLICE_BYTES, V2_NO_REVISION_CHECK,
};

use crate::buffer::SharedBuffer;
use clean_slate_native_abi::desktop::DesktopLaunchPage;
use clean_slate_native_abi::directory::{
    app_state_directory_of, entry_object_id, validate_name, DirectoryError, DirectoryTable,
    DIRECTORY_MAX_ENTRY_BYTES, DIRECTORY_TABLE_BYTES,
};
use clean_slate_native_abi::status::{
    Status, STATUS_EFBIG, STATUS_EINVAL, STATUS_EIO, STATUS_ENAMETOOLONG, STATUS_ENOENT,
    STATUS_ENOTDIR,
};

use crate::{Error, Syscalls};

/// A persistent object: the capability handle that authorises it and the object's id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Object {
    handle: u64,
    id: u64,
}

impl Object {
    /// The object `id`, authorised by the capability `handle`.
    pub const fn new(handle: u64, id: u64) -> Self {
        Self { handle, id }
    }

    /// The capability handle.
    pub const fn handle(self) -> u64 {
        self.handle
    }

    /// The object's id.
    pub const fn id(self) -> u64 {
        self.id
    }

    /// Reads into `out` from `offset`; returns the bytes read, fewer than `out.len()` only at
    /// the object's end.
    pub fn read_at<S: Syscalls>(
        self,
        sys: &mut S,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let mut done = 0;
        let total = out.len();
        while done < total {
            let chunk = &mut out[done..(done + OBJECT_MAX_PAYLOAD_BYTES).min(total)];
            let want = chunk.len();
            let read =
                self.request(sys, OBJECT_OP_READ_AT, offset + done as u64, want, 0, chunk)?;
            done += read;
            if read < want {
                break;
            }
        }
        Ok(done)
    }

    /// Stages `data` at `offset`, creating the object when it is missing and zero-filling any
    /// gap past its end.
    pub fn write_at<S: Syscalls>(self, sys: &mut S, offset: u64, data: &[u8]) -> Result<(), Error> {
        for (index, chunk) in data.chunks(OBJECT_MAX_PAYLOAD_BYTES).enumerate() {
            let at = offset + (index * OBJECT_MAX_PAYLOAD_BYTES) as u64;
            self.request(
                sys,
                OBJECT_OP_WRITE_AT,
                at,
                chunk.len(),
                chunk.as_ptr() as u64,
                &mut [],
            )?;
        }
        Ok(())
    }

    /// Stages `len` bytes from the shared buffer `buffer` (a capability handle with `READ`),
    /// starting `buffer_offset` bytes into it, at `offset` in the object.
    pub fn write_from<S: Syscalls>(
        self,
        sys: &mut S,
        offset: u64,
        buffer: u64,
        buffer_offset: u64,
        len: u64,
    ) -> Result<(), Error> {
        let mut done = 0;
        while done < len {
            let chunk = (len - done).min(OBJECT_MAX_BUFFER_PAYLOAD_BYTES as u64);
            self.submit_staged(
                sys,
                OBJECT_OP_WRITE_AT,
                offset + done,
                chunk,
                buffer,
                buffer_offset + done,
            )?;
            done += chunk;
        }
        Ok(())
    }

    /// Reads up to `len` bytes from `offset` into the shared buffer `buffer` (a capability
    /// handle with `WRITE`), starting `buffer_offset` bytes into it; returns the bytes read,
    /// fewer than `len` only at the object's end.
    pub fn read_into<S: Syscalls>(
        self,
        sys: &mut S,
        offset: u64,
        buffer: u64,
        buffer_offset: u64,
        len: u64,
    ) -> Result<u64, Error> {
        let mut done = 0;
        while done < len {
            let chunk = (len - done).min(OBJECT_MAX_BUFFER_PAYLOAD_BYTES as u64);
            let read = self.submit_staged(
                sys,
                OBJECT_OP_READ_AT,
                offset + done,
                chunk,
                buffer,
                buffer_offset + done,
            )?;
            done += read;
            if read < chunk {
                break;
            }
        }
        Ok(done)
    }

    /// Stages the object cut or zero-extended to `len` bytes.
    pub fn truncate<S: Syscalls>(self, sys: &mut S, len: u64) -> Result<(), Error> {
        self.request(sys, OBJECT_OP_TRUNCATE, len, 0, 0, &mut [])
            .map(drop)
    }

    /// Makes every staged change in the store durable.
    pub fn commit<S: Syscalls>(self, sys: &mut S) -> Result<(), Error> {
        self.request(sys, OBJECT_OP_COMMIT, 0, 0, 0, &mut [])
            .map(drop)
    }

    /// One request through a shared buffer; returns the bytes it moved.
    fn submit_staged<S: Syscalls>(
        self,
        sys: &mut S,
        op: u64,
        offset: u64,
        len: u64,
        buffer: u64,
        buffer_offset: u64,
    ) -> Result<u64, Error> {
        let descriptor = ObjectSubmitAt {
            op,
            object_id: self.id,
            offset,
            len,
            data: 0,
            buffer,
            buffer_offset,
        };
        self.submit_and_wait(sys, &descriptor, &mut [])
            .map(|moved| moved as u64)
    }

    /// One request: submit it, then wait for its completion. Returns the bytes copied to `out`.
    fn request<S: Syscalls>(
        self,
        sys: &mut S,
        op: u64,
        offset: u64,
        len: usize,
        data: u64,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let descriptor = ObjectSubmitAt {
            op,
            object_id: self.id,
            offset,
            len: len as u64,
            data,
            ..ObjectSubmitAt::default()
        };
        self.submit_and_wait(sys, &descriptor, out)
    }

    fn submit_and_wait<S: Syscalls>(
        self,
        sys: &mut S,
        descriptor: &ObjectSubmitAt,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let descriptor = descriptor.encode();
        let request_id = sys.call(
            SYSCALL_NR_CAP_OBJECT,
            [
                OBJECT_SUBOP_SUBMIT_AT,
                self.handle,
                descriptor.as_ptr() as u64,
                OBJECT_SUBMIT_AT_BYTES as u64,
                0,
                0,
            ],
        )?;
        let read = sys.call(
            SYSCALL_NR_CAP_OBJECT,
            [
                OBJECT_SUBOP_POLL,
                request_id,
                out.len() as u64,
                out.as_mut_ptr() as u64,
                OBJECT_POLL_NO_DEADLINE,
                0,
            ],
        )?;
        Ok(read as usize)
    }
}

/// A directory (#312, `clean_slate_native_abi::directory`): a name table object, and up to
/// 15 entry objects after it, all authorised by one capability with `DIRECTORY` on the
/// table. Every call reads the table afresh, so two handles on one directory see each
/// other's committed changes; concurrent writers are not ordered beyond the storage queue.
///
/// Names, lengths and entry bytes become durable together at the commit each of
/// [`create`](Self::create), [`set_len`](Self::set_len), [`rename`](Self::rename) and
/// [`unlink`](Self::unlink) ends with: write an entry's bytes through its [`Object`], then
/// record its length with `set_len`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Directory {
    table: Object,
}

/// How [`Directory::replace`] failed (#573).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Replaced {
    /// Before the new table was staged: every name is as it was.
    Unchanged(Error),
    /// The new table is staged and its commit failed.
    Staged(Error),
}

/// An entry of a [`Directory`]: its slot, and its object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Its slot in the directory's table.
    pub slot: usize,
    /// The object that holds its bytes.
    pub object: Object,
    /// The length the table records, as of the last commit.
    pub len: u64,
}

impl Directory {
    /// The directory whose table is object `id`, authorised by `handle`.
    pub const fn new(handle: u64, id: u64) -> Self {
        Self {
            table: Object::new(handle, id),
        }
    }

    /// The table object's id.
    pub const fn id(self) -> u64 {
        self.table.id
    }

    /// The capability handle that authorises the directory.
    pub const fn handle(self) -> u64 {
        self.table.handle
    }

    /// Writes and commits an empty table when the directory has none yet (#414), so it exists
    /// from first boot; a directory that has one is left as it is. Returns whether it wrote
    /// one. A table that does not decode is `EIO`, never overwritten.
    pub fn ensure<S: Syscalls>(self, sys: &mut S) -> Result<bool, Error> {
        let mut bytes = [0u8; DIRECTORY_TABLE_BYTES];
        match self.table.read_at(sys, 0, &mut bytes) {
            Ok(DIRECTORY_TABLE_BYTES) => DirectoryTable::decode(&bytes)
                .map(|_| false)
                .map_err(|_| Error::Failed(STATUS_EIO)),
            Ok(_) => Err(Error::Failed(STATUS_EIO)),
            Err(Error::Failed(STATUS_ENOENT)) => {
                self.commit_table(sys, &DirectoryTable::empty())?;
                Ok(true)
            }
            Err(error) => Err(error),
        }
    }

    /// The table as the store serves it now: its staged bytes, which are the last committed
    /// ones unless a change was staged since (#573: [`Self::replace`]'s recovery reads a table
    /// staged and not yet committed, and relies on seeing it). A directory never written is
    /// empty. A table that does not decode is `EIO`, never overwritten.
    pub fn table<S: Syscalls>(self, sys: &mut S) -> Result<DirectoryTable, Error> {
        let mut bytes = [0u8; DIRECTORY_TABLE_BYTES];
        match self.table.read_at(sys, 0, &mut bytes) {
            Ok(DIRECTORY_TABLE_BYTES) => {
                DirectoryTable::decode(&bytes).map_err(|_| Error::Failed(STATUS_EIO))
            }
            Ok(_) => Err(Error::Failed(STATUS_EIO)),
            Err(Error::Failed(STATUS_ENOENT)) => Ok(DirectoryTable::empty()),
            Err(error) => Err(error),
        }
    }

    /// The entry named `name`; `ENOENT` when there is none.
    pub fn open<S: Syscalls>(self, sys: &mut S, name: &[u8]) -> Result<Entry, Error> {
        let table = self.table(sys)?;
        let slot = table.find(name).ok_or(Error::Failed(STATUS_ENOENT))?;
        Ok(self.entry(&table, slot))
    }

    /// The entry named `name`, created empty when there is none.
    pub fn create<S: Syscalls>(self, sys: &mut S, name: &[u8]) -> Result<Entry, Error> {
        validate_name(name).map_err(refusal)?;
        let mut table = self.table(sys)?;
        if let Some(slot) = table.find(name) {
            return Ok(self.entry(&table, slot));
        }
        let slot = table.free_slot().map_err(refusal)?;
        // The slot's object may hold an unlinked entry's bytes.
        self.entry_object(slot).truncate(sys, 0)?;
        table.create_at(slot, name).map_err(refusal)?;
        self.commit_table(sys, &table)?;
        Ok(self.entry(&table, slot))
    }

    /// Records `len` as the length of the entry in `slot` and commits the directory, with
    /// every byte staged in its entries.
    pub fn set_len<S: Syscalls>(self, sys: &mut S, slot: usize, len: u64) -> Result<(), Error> {
        if len > DIRECTORY_MAX_ENTRY_BYTES {
            return Err(Error::Failed(STATUS_EFBIG));
        }
        let mut table = self.table(sys)?;
        let entry = table.entry_mut(slot).ok_or(Error::Failed(STATUS_ENOENT))?;
        entry.len = len as u32;
        self.commit_table(sys, &table)
    }

    /// Renames `from` to `to`, replacing `to` if it exists.
    ///
    /// The new table is staged before the replaced entry's object is emptied (#573): a failure
    /// before the table is staged changes nothing, and once it is staged `to` names `from`'s
    /// bytes, so no commit can make `to` name an emptied object. An object left unemptied is
    /// in no slot, and [`Self::create`] empties a slot it reuses.
    pub fn rename<S: Syscalls>(self, sys: &mut S, from: &[u8], to: &[u8]) -> Result<(), Error> {
        validate_name(to).map_err(refusal)?;
        let mut table = self.table(sys)?;
        let slot = table.find(from).ok_or(Error::Failed(STATUS_ENOENT))?;
        if from == to {
            return Ok(());
        }
        let victim = table.rename(slot, to).map_err(refusal)?;
        self.table.write_at(sys, 0, &table.encode())?;
        if let Some(victim) = victim {
            // Best effort: the rename is staged and the commit below makes it durable either way.
            let _ = self.entry_object(victim).truncate(sys, 0);
        }
        self.table.commit(sys)
    }

    /// Replaces `name`'s bytes with `data` (#573), creating the entry when there is none, so
    /// that nothing a name reaches changes until one commit makes the whole change durable:
    /// the bytes go to a free slot's object, which no name reaches (committed by anyone, they
    /// change no file); then one table write names that slot `name` with `data`'s length and
    /// drops the slot that held it, and one commit makes both durable. The old slot's object is
    /// emptied after the table is staged (best effort: a slot is emptied again when it is
    /// reused). One commit in all.
    ///
    /// [`Replaced::Unchanged`] when it failed before the table was staged: every name is as it
    /// was, whatever is committed later. [`Replaced::Staged`] when only the commit failed: the
    /// new table is staged, so the next commit (anyone's) makes the change durable, unless the
    /// storage service restarts first; the caller may commit again. `ENOSPC` (unchanged) when
    /// the table has no free slot, as when it already holds every slot it has (15): replacing a
    /// name needs a second slot, where `set_len` over the entry in place did not. Its callers, the
    /// state directories of Documents (`documents::store::DocStore`) and Settings
    /// (`settings::store::StateDir`, #828), hold one name each (`last-open`, the record), so
    /// their tables are never full; a table that can be should not use this.
    pub fn replace<S: Syscalls>(
        self,
        sys: &mut S,
        name: &[u8],
        data: &[u8],
    ) -> Result<(), Replaced> {
        let unchanged = Replaced::Unchanged;
        validate_name(name).map_err(|error| unchanged(refusal(error)))?;
        if data.len() as u64 > DIRECTORY_MAX_ENTRY_BYTES {
            return Err(unchanged(Error::Failed(STATUS_EFBIG)));
        }
        let mut table = self.table(sys).map_err(unchanged)?;
        let slot = table
            .free_slot()
            .map_err(|error| unchanged(refusal(error)))?;
        let object = self.entry_object(slot);
        object
            .truncate(sys, 0)
            .and_then(|()| object.write_at(sys, 0, data))
            .map_err(unchanged)?;
        let old = table.find(name);
        if let Some(old) = old {
            table.remove(old);
        }
        table
            .create_at(slot, name)
            .map_err(|error| unchanged(refusal(error)))?;
        if let Some(entry) = table.entry_mut(slot) {
            entry.len = data.len() as u32;
        }
        self.table
            .write_at(sys, 0, &table.encode())
            .map_err(unchanged)?;
        if let Some(old) = old {
            let _ = self.entry_object(old).truncate(sys, 0);
        }
        self.table.commit(sys).map_err(Replaced::Staged)
    }

    /// Commits the directory: every change staged in the store.
    pub fn commit<S: Syscalls>(self, sys: &mut S) -> Result<(), Error> {
        self.table.commit(sys)
    }

    /// Removes `name`: its object is emptied, and the commit drops the name.
    pub fn unlink<S: Syscalls>(self, sys: &mut S, name: &[u8]) -> Result<(), Error> {
        let mut table = self.table(sys)?;
        let slot = table.find(name).ok_or(Error::Failed(STATUS_ENOENT))?;
        self.entry_object(slot).truncate(sys, 0)?;
        table.remove(slot);
        self.commit_table(sys, &table)
    }

    fn entry_object(self, slot: usize) -> Object {
        Object::new(self.table.handle, entry_object_id(self.table.id, slot))
    }

    fn entry(self, table: &DirectoryTable, slot: usize) -> Entry {
        Entry {
            slot,
            object: self.entry_object(slot),
            len: table.entry(slot).map_or(0, |entry| u64::from(entry.len)),
        }
    }

    /// Stages the table, then commits it with every staged entry change: the commit point.
    fn commit_table<S: Syscalls>(self, sys: &mut S, table: &DirectoryTable) -> Result<(), Error> {
        self.table.write_at(sys, 0, &table.encode())?;
        self.table.commit(sys)
    }
}

/// A folder of the store (#509), reached through `handle`: a folder directory's capability
/// (`clean_slate_native_abi::directory::FOLDER_DIRECTORIES`, or a handle [`Folder::open`]
/// made), on this folder or on one it is within. `id` is the capability's own id for the
/// folder it names, or the folder's store id.
///
/// Every change ([`create_folder`](Self::create_folder), [`create_file`](Self::create_file),
/// [`rename`](Self::rename), [`remove`](Self::remove)) is committed before it returns, with
/// every change staged before it. A file's bytes are written through [`Folder::file`] and made
/// durable with a commit, as for any [`Object`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Folder {
    handle: u64,
    id: u64,
}

impl Folder {
    /// The folder `id` (a folder directory's fixed id, or a store id), through the
    /// capability `handle`.
    pub const fn new(handle: u64, id: u64) -> Self {
        Self { handle, id }
    }

    /// The capability handle that authorises the folder.
    pub const fn handle(self) -> u64 {
        self.handle
    }

    /// The folder's id: the fixed id its capability names, or its store id.
    pub const fn id(self) -> u64 {
        self.id
    }

    /// The folder `record` names, through this folder's capability. `ENOTDIR` for a file.
    pub fn folder(self, record: &FolderRecord) -> Result<Folder, Error> {
        if !record.is_folder() {
            return Err(Error::Failed(STATUS_ENOTDIR));
        }
        Ok(Folder::new(self.handle, record.id))
    }

    /// The file `record` names, as an [`Object`] through this folder's capability.
    pub const fn file(self, record: &FolderRecord) -> Object {
        Object::new(self.handle, record.id)
    }

    /// Creates the empty folder `name` here. `EEXIST` when the name is taken.
    pub fn create_folder<S: Syscalls>(
        self,
        sys: &mut S,
        name: &[u8],
    ) -> Result<FolderRecord, Error> {
        self.named(sys, OBJECT_OP_CREATE_FOLDER, name)
    }

    /// Creates the empty file `name` here. `EEXIST` when the name is taken.
    pub fn create_file<S: Syscalls>(self, sys: &mut S, name: &[u8]) -> Result<FolderRecord, Error> {
        self.named(sys, OBJECT_OP_CREATE_FILE, name)
    }

    /// The child `name`; `ENOENT` when there is none.
    pub fn lookup<S: Syscalls>(self, sys: &mut S, name: &[u8]) -> Result<FolderRecord, Error> {
        self.named(sys, OBJECT_OP_LOOKUP, name)
    }

    /// Up to [`FOLDER_LIST_RECORDS`] children from the `cursor`th, into `out`; returns how
    /// many. Fewer than a page means the listing ended.
    pub fn list_page<S: Syscalls>(
        self,
        sys: &mut S,
        cursor: u64,
        out: &mut [Option<FolderRecord>; FOLDER_LIST_RECORDS],
    ) -> Result<usize, Error> {
        let mut bytes = [0u8; OBJECT_MAX_PAYLOAD_BYTES];
        let read = self.request(sys, OBJECT_OP_LIST, cursor, &[], &mut bytes)?;
        let mut count = 0;
        for (slot, record) in out
            .iter_mut()
            .zip(bytes[..read].chunks_exact(FOLDER_RECORD_BYTES))
        {
            *slot = Some(FolderRecord::decode(record).ok_or(Error::Failed(STATUS_EIO))?);
            count += 1;
        }
        Ok(count)
    }

    /// Every child, a page at a time: call [`Entries::next`] until it gives `None`.
    pub const fn entries(self) -> Entries {
        Entries {
            folder: self,
            cursor: 0,
            page: [None; FOLDER_LIST_RECORDS],
            len: 0,
            at: 0,
            ended: false,
        }
    }

    /// Renames the child `name` to `new_name` in folder `to` (this one for a rename, another
    /// one this capability reaches for a move). A file replaces a file named `new_name`.
    pub fn rename<S: Syscalls>(
        self,
        sys: &mut S,
        name: &[u8],
        to: Folder,
        new_name: &[u8],
    ) -> Result<(), Error> {
        let (payload, len) = encode_rename(name, new_name).map_err(name_error)?;
        self.request(sys, OBJECT_OP_RENAME, to.id, &payload[..len], &mut [])
            .map(drop)
    }

    /// Removes the child `name`: a file, or an empty folder (`ENOTEMPTY` otherwise).
    pub fn remove<S: Syscalls>(self, sys: &mut S, name: &[u8]) -> Result<(), Error> {
        validate_folder_name(name).map_err(name_error)?;
        self.request(sys, OBJECT_OP_REMOVE, 0, name, &mut [])
            .map(drop)
    }

    /// A capability of its own on `folder`, a folder this one reaches, with at most `rights`
    /// of this capability's `READ`, `WRITE` and `DELEGATE` (empty for all of them). It reaches
    /// `folder`'s subtree and nothing else.
    pub fn open<S: Syscalls>(
        self,
        sys: &mut S,
        folder: &FolderRecord,
        rights: Rights,
    ) -> Result<Folder, Error> {
        if !folder.is_folder() {
            return Err(Error::Failed(STATUS_ENOTDIR));
        }
        let descriptor = ObjectSubmitAt {
            op: OBJECT_OP_OPEN_FOLDER,
            object_id: folder.id,
            offset: u64::from(rights.bits()),
            ..ObjectSubmitAt::default()
        };
        let mut record = [0u8; FOLDER_RECORD_BYTES];
        let handle =
            Object::new(self.handle, folder.id).submit_and_wait(sys, &descriptor, &mut record)?;
        Ok(Folder::new(handle as u64, folder.id))
    }

    /// Makes every staged change in the store durable: a file's bytes written through
    /// [`Folder::file`].
    pub fn commit<S: Syscalls>(self, sys: &mut S) -> Result<(), Error> {
        Object::new(self.handle, self.id).commit(sys)
    }

    fn named<S: Syscalls>(self, sys: &mut S, op: u64, name: &[u8]) -> Result<FolderRecord, Error> {
        validate_folder_name(name).map_err(name_error)?;
        let mut record = [0u8; FOLDER_RECORD_BYTES];
        let read = self.request(sys, op, 0, name, &mut record)?;
        if read != FOLDER_RECORD_BYTES {
            return Err(Error::Failed(STATUS_EIO));
        }
        FolderRecord::decode(&record).ok_or(Error::Failed(STATUS_EIO))
    }

    fn request<S: Syscalls>(
        self,
        sys: &mut S,
        op: u64,
        offset: u64,
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let descriptor = ObjectSubmitAt {
            op,
            object_id: self.id,
            offset,
            len: payload.len() as u64,
            data: if payload.is_empty() {
                0
            } else {
                payload.as_ptr() as u64
            },
            ..ObjectSubmitAt::default()
        };
        Object::new(self.handle, self.id).submit_and_wait(sys, &descriptor, out)
    }
}

/// A folder's children, a page at a time ([`Folder::entries`]).
#[derive(Clone, Copy, Debug)]
pub struct Entries {
    folder: Folder,
    cursor: u64,
    page: [Option<FolderRecord>; FOLDER_LIST_RECORDS],
    len: usize,
    at: usize,
    ended: bool,
}

impl Entries {
    /// The next child, `None` after the last; a failed page ends the listing with its error.
    pub fn next<S: Syscalls>(&mut self, sys: &mut S) -> Option<Result<FolderRecord, Error>> {
        if self.at == self.len {
            if self.ended {
                return None;
            }
            match self.folder.list_page(sys, self.cursor, &mut self.page) {
                Ok(len) => {
                    self.len = len;
                    self.at = 0;
                    self.cursor += len as u64;
                    self.ended = len < FOLDER_LIST_RECORDS;
                    if len == 0 {
                        return None;
                    }
                }
                Err(error) => {
                    self.ended = true;
                    self.len = 0;
                    self.at = 0;
                    return Some(Err(error));
                }
            }
        }
        let record = self.page[self.at];
        self.at += 1;
        record.map(Ok)
    }
}

/// The status a name the folder ops refuse fails with.
fn name_error(error: FolderNameError) -> Error {
    Error::Failed(match error {
        FolderNameError::TooLong => STATUS_ENAMETOOLONG,
        FolderNameError::Invalid => STATUS_EINVAL,
    })
}

/// The app's own state directory (#464), from its launch page: the [`Directory`] its row's
/// `Grant::AppState` put there, `None` when the row does not hold the grant. No other app's
/// capability reaches it, and its accesses are not in the privacy ledger. It holds at most
/// [`APP_STATE_MAX_BYTES`](clean_slate_native_abi::directory::APP_STATE_MAX_BYTES), its table
/// included; a write past that fails with `STATUS_ENOSPC`. Call [`Directory::ensure`] once at
/// start so it exists from the app's first launch.
pub fn app_state(page: &DesktopLaunchPage) -> Option<Directory> {
    let (handle, id) = page.app_state()?;
    (app_state_directory_of(id) == Some(id)).then_some(Directory::new(handle, id))
}

/// An object or folder a v2 request names (#537): its id and epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct V2Target {
    /// The object's id: a file, or a folder for a child op.
    pub id: u64,
    /// The object's epoch.
    pub epoch: u64,
}

/// A v2 request's answer (#537), read from the slice: the service's status, the committed or
/// read generation, and the bytes it returned (a read's data, a list's records, a lookup's or
/// a create's record).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct V2Reply<'r> {
    /// What the service answered; every request is [`V2Status::Unsupported`] until the storage
    /// service runs on SlateFS (#550). The client turns no status into an error. A program that
    /// turns [`V2Status::TooManySessions`] into a native status must not use `ENOSPC` or `ENOENT`:
    /// the disk is not full, and nothing is said of the object.
    pub status: V2Status,
    /// The committed or read generation.
    pub generation: u64,
    /// The bytes after the completion.
    pub output: &'r [u8],
}

/// Bytes of output a refused write's completion may carry: the session's latest recorded
/// sequence, u64 little-endian ([`V2Status::SequenceUsed`]).
const LATEST_SEQUENCE_BYTES: usize = 8;

/// The numbers of a process's v2 writes (#550), shared by every [`StorageV2`] made with it
/// ([`StorageV2::with_write_counter`]).
///
/// The SlateFS service accepts a write only with its session's last recorded number plus one,
/// and the kernel gives a process one session, so a process makes one counter and sends every
/// write through clients that share it. Reads, `COMMIT` and `OPEN_FOLDER` take no number.
///
/// **What uses a number.** An answer with a non-zero generation was recorded: the next write
/// takes the next number. A request refused before it was queued ([`Error::WouldBlock`] of a
/// busy queue among them) uses none: the next write, whatever it is, takes the same number. So
/// does a first send answered with generation 0, except those below: the service gives a refusal
/// such as `NotFound`, `Stale`, `NoSpace` or `TooManySessions` only if the session's latest record
/// is not this request, so a write sent for the first time, and never abandoned, did not run, also
/// when the kernel queued it again after an earlier instance had it. A first send answered
/// `SequenceUsed`, or `Invalid` with the latest recorded number, did not run; the counter
/// continues after the number the answer carries, and the caller sends the write again.
///
/// **An unknown outcome.** The write may or may not have been applied, and
/// [`Self::is_unsettled`] is true, after an `UnknownOutcome` answer, after a `Corrupt` one with
/// generation 0 (a service that serves nothing gives it without looking for the record, also to a
/// request the kernel queued again after an earlier instance had applied it), and after any
/// error once the request was queued. Making the identical call again (same operation, target,
/// arguments and bytes, through the same capability handle, by any sharing client) re-sends it
/// with its own number. Until it is settled every other write by a sharing client fails with
/// [`Status::Pending`] and is not sent.
///
/// **What settles it**: an answer to the re-send that proves the outcome.
///
/// - One with a non-zero generation, except `SequenceUsed`: the recorded outcome, or that of
///   running once now.
/// - `SequenceUsed` whose latest recorded number is the write's own: another write has the
///   number, so this one did not run. The caller sends it again, as a new write.
/// - `Invalid` with a latest recorded number below the write's own: its number was never
///   recorded, so it did not run, and the caller sends it again.
///
/// `SequenceUsed` with a later number proves nothing: the service keeps only the latest
/// record, so it cannot say whose the older number was. Every other answer with generation 0
/// leaves the write unsettled too, whatever its status: `NotFound`, `Stale`, `NoSpace` and
/// `TooManySessions` say that the session's latest record is not this request, but not whether a
/// later write was recorded after it, and `Invalid` can be given without looking for the record. So does a re-send refused
/// at submit. A write whose re-send is never answered with proof, or can no longer be made (its
/// handle is gone), stops every other write of the counter until the program calls
/// [`Self::abandon_unsettled`]. Nothing gives up by itself.
///
/// **A `TooLarge` answer with a non-zero generation** to a create, a rename or a link can mean
/// that the write was applied and only its record did not fit the slice, which needs
/// 75 bytes and the name (the new name of a rename, `temporary` for a temporary file; 330 bytes
/// have room for any). It uses the number and settles a re-send, and calling again is a new
/// write. So re-send through a slice with room for the record, or it is lost, and with it the
/// ID of a temporary file. From a slice with room, `TooLarge` says that the write failed.
///
/// **More than one counter.** Nothing prevents a second counter, or a client made with
/// [`StorageV2::new`] that writes, in the same process. It counts from 1 on the same session,
/// and then:
///
/// - Each takes numbers the other expects to be free. A write sent under the latest recorded
///   number is answered with the recorded outcome and does not run if it is identical to the
///   recorded write; any other write sent under a used number is answered `SequenceUsed`,
///   and one sent past the next number is refused as a gap. A client made with
///   [`StorageV2::new`] does not go on after the number such an answer carries.
/// - Neither waits for a write the other has unsettled. Once a later write is recorded, no
///   re-send can settle it any more, and only [`Self::abandon_unsettled`] lets this counter go
///   on. The same call made by the other client, or here after giving up, can apply it a second
///   time.
/// - A client made with [`StorageV2::new`] sends every call as a new write, also after an
///   unknown outcome, so making the call again can apply it a second time.
///
/// After number `u64::MAX` is used, every write fails with [`Error::Gone`] and is not sent.
///
/// Not `Sync`: a native process has one thread.
#[derive(Debug)]
pub struct WriteCounter {
    /// The number of the next write, or of the unsettled one; `None` once all are used.
    next: Cell<Option<u64>>,
    /// The write sent with `next` whose outcome is not known.
    unsettled: Cell<Option<SentWrite>>,
}

/// What makes a write the one sent before: its capability handle, its header without the
/// sequence and the slice's place, and a digest of its input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SentWrite {
    handle: u64,
    header: V2Header,
    input: u64,
}

impl SentWrite {
    fn new(handle: u64, header: &V2Header, input: &[u8]) -> Self {
        // FNV-1a, as the service's own request tag, which has the final say on a re-send.
        let digest = input.iter().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
            (hash ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01b3)
        });
        Self {
            handle,
            header: V2Header {
                sequence: 0,
                buffer_offset: 0,
                ..*header
            },
            input: digest,
        }
    }
}

impl WriteCounter {
    /// The counter of a process that has sent no write yet.
    pub const fn new() -> Self {
        Self {
            next: Cell::new(Some(1)),
            unsettled: Cell::new(None),
        }
    }

    /// Whether the last write's outcome is unknown, so that only its re-send is accepted.
    pub fn is_unsettled(&self) -> bool {
        self.unsettled.get().is_some()
    }

    /// Gives up the unsettled write: the program accepts not knowing whether it was applied, and
    /// other writes may go out again. With nothing unsettled it does nothing.
    ///
    /// The write's number is taken neither for used nor for free: the next write goes out with
    /// it. If the service has recorded the number, a different write is answered `SequenceUsed`
    /// and does not run, the counter continues after the latest recorded number, and the caller
    /// sends it again. The identical write gets the recorded outcome if the abandoned one is
    /// the latest recorded; with a later one recorded (by a second counter, or a client without
    /// one) it is answered `SequenceUsed` too. If the number was not recorded, the next write
    /// runs under it. The service runs at most one write under a number, in whichever order it
    /// meets the two.
    ///
    /// **Once an answer has moved the counter, `SequenceUsed` to the abandoned call itself
    /// included, making that call again is a new write and can apply it a second time.** Look at
    /// what is stored first. Even before that the call counts as a first send: a refusal of it,
    /// `SequenceUsed` included, does not say that the abandoned one did not run.
    pub fn abandon_unsettled(&self) {
        self.unsettled.set(None);
    }

    /// The number `write` goes out with, and whether it is a re-send. It is unsettled from here
    /// until [`Self::not_sent`] or [`Self::answered`] says otherwise.
    fn begin(&self, write: SentWrite) -> Result<(u64, bool), Error> {
        let number = self.next.get().ok_or(Error::Gone)?;
        match self.unsettled.get() {
            Some(sent) if sent != write => Err(Error::Failed(Status::Pending.raw())),
            Some(_) => Ok((number, true)),
            None => {
                self.unsettled.set(Some(write));
                Ok((number, false))
            }
        }
    }

    /// The kernel refused to queue the write: nothing is known that was not known before.
    fn not_sent(&self, resend: bool) {
        if !resend {
            self.unsettled.set(None);
        }
    }

    /// The service answered the write sent with `number`.
    fn answered(&self, number: u64, resend: bool, completion: &V2Completion, output: &[u8]) {
        let latest = <[u8; LATEST_SEQUENCE_BYTES]>::try_from(output)
            .ok()
            .map(u64::from_le_bytes);
        let next = match (completion.status, completion.generation, latest) {
            // Unknown (`Corrupt` is given without looking for the record, or because it could
            // not be read), or contradictory with generation 0: nothing is settled.
            (
                V2Status::Ok
                | V2Status::Corrupt
                | V2Status::UnknownOutcome
                | V2Status::SequenceUsed,
                0,
                _,
            ) => return,
            // A gap: `number` is past the latest recorded one, so it was never recorded. One
            // that is not says nothing about an earlier send.
            (V2Status::Invalid, 0, Some(latest)) if !resend || latest < number => {
                latest.checked_add(1)
            }
            // A refusal says that the latest record is not this write, not that none ever was.
            (_, 0, _) if resend => return,
            (_, 0, _) => Some(number),
            // Only the latest record is kept: another write has `number` if that is the latest,
            // and with a later one an earlier send may have been recorded.
            (V2Status::SequenceUsed, _, latest) if resend && latest != Some(number) => return,
            (V2Status::SequenceUsed, _, Some(latest)) => latest.max(number).checked_add(1),
            _ => number.checked_add(1),
        };
        self.next.set(next);
        self.unsettled.set(None);
    }
}

impl Default for WriteCounter {
    fn default() -> Self {
        Self::new()
    }
}

/// Whether the service records `op`'s outcome under its session's write number. `COMMIT` changes
/// nothing (every write is durable when it completes) and an open makes a capability.
const fn takes_write_number(op: V2Op) -> bool {
    match op {
        V2Op::CreateFile
        | V2Op::CreateFolder
        | V2Op::WriteAt
        | V2Op::Truncate
        | V2Op::Rename
        | V2Op::Remove
        | V2Op::CreateTemporary
        | V2Op::Link => true,
        V2Op::Lookup | V2Op::List | V2Op::ReadAt | V2Op::Commit | V2Op::OpenFolder => false,
    }
}

/// A client of the v2 storage service protocol (#537, `clean_slate_native_abi::storage_v2`):
/// requests through the object capability `handle`, each moving its input and answer through
/// one slice of a shared buffer the process owns (`capacity` bytes from `offset`). It builds
/// each request's header, writes the input into the slice, submits, waits, and checks the
/// completion answers that request and fits the slice before returning it. Unstable: no
/// program uses it until #551.
#[derive(Debug)]
pub struct StorageV2<'b> {
    handle: u64,
    buffer: &'b mut SharedBuffer,
    offset: usize,
    capacity: usize,
    next_sequence: u64,
    /// The process's write numbers; `None` counts writes in `next_sequence` with the reads.
    writes: Option<&'b WriteCounter>,
}

impl<'b> StorageV2<'b> {
    /// A client for `handle` whose requests use `capacity` bytes of `buffer` from `offset`:
    /// room for a completion, at most [`V2_MAX_SLICE_BYTES`], inside the buffer. `EINVAL`
    /// otherwise.
    pub fn new(
        handle: u64,
        buffer: &'b mut SharedBuffer,
        offset: usize,
        capacity: usize,
    ) -> Result<Self, Error> {
        let probe = V2Header {
            buffer_offset: offset as u64,
            ..V2Header::new(V2Op::Commit)
        };
        check_slice(&probe, capacity as u64, buffer.len() as u64)
            .map_err(|_| Error::Failed(STATUS_EINVAL))?;
        Ok(Self {
            handle,
            buffer,
            offset,
            capacity,
            next_sequence: 1,
            writes: None,
        })
    }

    /// [`Self::new`], with writes numbered by the process's `writes` (see [`WriteCounter`]).
    /// Reads keep this client's own sequence, which the service only echoes. The slice needs
    /// 8 bytes after the completion, where a refused write's answer has the latest recorded
    /// number, and room for the object's record if a create, a rename or a link is to return it
    /// ([`WriteCounter`] on `TooLarge`).
    pub fn with_write_counter(
        handle: u64,
        buffer: &'b mut SharedBuffer,
        offset: usize,
        capacity: usize,
        writes: &'b WriteCounter,
    ) -> Result<Self, Error> {
        if capacity < V2_COMPLETION_BYTES + LATEST_SEQUENCE_BYTES {
            return Err(Error::Failed(STATUS_EINVAL));
        }
        let client = Self::new(handle, buffer, offset, capacity)?;
        Ok(Self {
            writes: Some(writes),
            ..client
        })
    }

    /// The child `name` of `folder`.
    pub fn lookup<S: Syscalls>(
        &mut self,
        sys: &mut S,
        folder: V2Target,
        name: &[u8],
    ) -> Result<V2Reply<'_>, Error> {
        let name = normalise_name(name)?;
        self.call(sys, child(V2Op::Lookup, folder), name)
    }

    /// Up to `limit` (1 to [`V2_LIST_MAX_RESULTS`]) children of `folder` after the name
    /// `after` (empty: from the start), as [`V2Record`]s. With `expected_revision` other than
    /// [`V2_NO_REVISION_CHECK`], a folder that changed since answers `StaleCursor`.
    pub fn list<S: Syscalls>(
        &mut self,
        sys: &mut S,
        folder: V2Target,
        after: &[u8],
        limit: u64,
        expected_revision: u64,
    ) -> Result<V2Reply<'_>, Error> {
        let after = if after.is_empty() {
            after
        } else {
            normalise_name(after)?
        };
        let header = V2Header {
            arg: limit,
            expected_revision,
            ..child(V2Op::List, folder)
        };
        self.call(sys, header, after)
    }

    /// Creates the empty file `name` in `folder`.
    pub fn create_file<S: Syscalls>(
        &mut self,
        sys: &mut S,
        folder: V2Target,
        name: &[u8],
        expected_revision: u64,
    ) -> Result<V2Reply<'_>, Error> {
        self.named(sys, V2Op::CreateFile, folder, name, expected_revision)
    }

    /// Creates the empty folder `name` in `folder`.
    pub fn create_folder<S: Syscalls>(
        &mut self,
        sys: &mut S,
        folder: V2Target,
        name: &[u8],
        expected_revision: u64,
    ) -> Result<V2Reply<'_>, Error> {
        self.named(sys, V2Op::CreateFolder, folder, name, expected_revision)
    }

    /// Removes the child `name` of `folder`.
    pub fn remove<S: Syscalls>(
        &mut self,
        sys: &mut S,
        folder: V2Target,
        name: &[u8],
        expected_revision: u64,
    ) -> Result<V2Reply<'_>, Error> {
        self.named(sys, V2Op::Remove, folder, name, expected_revision)
    }

    /// Up to `len` bytes of `file` from `offset`; the slice holds at most its capacity less the
    /// completion.
    pub fn read_at<S: Syscalls>(
        &mut self,
        sys: &mut S,
        file: V2Target,
        offset: u64,
        len: u64,
    ) -> Result<V2Reply<'_>, Error> {
        let header = V2Header {
            arg: offset,
            input_len: len,
            ..child(V2Op::ReadAt, file)
        };
        self.call(sys, header, &[])
    }

    /// Writes `data` (at most [`V2_MAX_DATA_BYTES`], within the slice) to `file` at `offset`.
    pub fn write_at<S: Syscalls>(
        &mut self,
        sys: &mut S,
        file: V2Target,
        offset: u64,
        data: &[u8],
        expected_revision: u64,
    ) -> Result<V2Reply<'_>, Error> {
        let header = V2Header {
            arg: offset,
            expected_revision,
            ..child(V2Op::WriteAt, file)
        };
        self.call(sys, header, data)
    }

    /// Cuts or zero-extends `file` to `len` bytes.
    pub fn truncate<S: Syscalls>(
        &mut self,
        sys: &mut S,
        file: V2Target,
        len: u64,
        expected_revision: u64,
    ) -> Result<V2Reply<'_>, Error> {
        let header = V2Header {
            arg: len,
            expected_revision,
            ..child(V2Op::Truncate, file)
        };
        self.call(sys, header, &[])
    }

    /// Renames the child `name` of `folder` to `new_name` in folder `to` (`folder` itself for a
    /// rename in place).
    pub fn rename<S: Syscalls>(
        &mut self,
        sys: &mut S,
        folder: V2Target,
        name: &[u8],
        to: V2Target,
        new_name: &[u8],
        expected_revision: u64,
    ) -> Result<V2Reply<'_>, Error> {
        let mut payload = [0u8; V2_RENAME_MAX_BYTES];
        let len = encode_v2_rename(
            normalise_name(name)?,
            normalise_name(new_name)?,
            &mut payload,
        )
        .map_err(v2_name_error)?;
        let header = V2Header {
            arg: to.id,
            destination_epoch: to.epoch,
            expected_revision,
            ..child(V2Op::Rename, folder)
        };
        self.call(sys, header, &payload[..len])
    }

    /// Renames the child `name` of `folder` to `new_name` in folder `to`, where it replaces the
    /// file that has revision `replaced_revision` (#551): a name that is free, or that another
    /// revision or a folder has, is `Conflict`, and nothing changed. `expected_revision` is
    /// [`Self::rename`]'s, the revision of `folder`; both must hold. A file moved onto itself stays
    /// as it was. [`V2_NO_REVISION_CHECK`] is no `replaced_revision`: `EINVAL`.
    #[allow(clippy::too_many_arguments)]
    pub fn rename_replacing<S: Syscalls>(
        &mut self,
        sys: &mut S,
        folder: V2Target,
        name: &[u8],
        to: V2Target,
        new_name: &[u8],
        replaced_revision: u64,
        expected_revision: u64,
    ) -> Result<V2Reply<'_>, Error> {
        let mut payload = [0u8; V2_REPLACING_RENAME_MAX_BYTES];
        let len = encode_v2_replacing_rename(
            normalise_name(name)?,
            normalise_name(new_name)?,
            replaced_revision,
            &mut payload,
        )
        .map_err(v2_name_error)?;
        let header = V2Header {
            arg: to.id,
            destination_epoch: to.epoch,
            expected_revision,
            ..child(V2Op::Rename, folder)
        };
        self.call(sys, header, &payload[..len])
    }

    /// Flushes pending work through `object`.
    pub fn commit<S: Syscalls>(
        &mut self,
        sys: &mut S,
        object: V2Target,
    ) -> Result<V2Reply<'_>, Error> {
        self.call(sys, child(V2Op::Commit, object), &[])
    }

    /// A capability on `folder` with at most `rights` (empty: all the parent capability has).
    pub fn open_folder<S: Syscalls>(
        &mut self,
        sys: &mut S,
        folder: V2Target,
        rights: Rights,
    ) -> Result<V2Reply<'_>, Error> {
        let header = V2Header {
            arg: u64::from(rights.bits()),
            ..child(V2Op::OpenFolder, folder)
        };
        self.call(sys, header, &[])
    }

    /// An unnamed temporary file for `folder`, for a streaming save.
    pub fn create_temporary<S: Syscalls>(
        &mut self,
        sys: &mut S,
        folder: V2Target,
    ) -> Result<V2Reply<'_>, Error> {
        self.call(sys, child(V2Op::CreateTemporary, folder), &[])
    }

    /// Links the temporary file `temporary` into folder `folder` as `name`, which must be free; or,
    /// with an `expected_revision` other than [`V2_NO_REVISION_CHECK`], must be the file with that
    /// revision, which it replaces (#551; else `Conflict`, and nothing changed). Only a temporary
    /// of this process can replace a file: for anything else that is `Unsupported`.
    pub fn link<S: Syscalls>(
        &mut self,
        sys: &mut S,
        temporary: V2Target,
        folder: u64,
        name: &[u8],
        expected_revision: u64,
    ) -> Result<V2Reply<'_>, Error> {
        let name = normalise_name(name)?;
        let header = V2Header {
            arg: folder,
            expected_revision,
            ..child(V2Op::Link, temporary)
        };
        self.call(sys, header, name)
    }

    fn named<S: Syscalls>(
        &mut self,
        sys: &mut S,
        op: V2Op,
        folder: V2Target,
        name: &[u8],
        expected_revision: u64,
    ) -> Result<V2Reply<'_>, Error> {
        let name = normalise_name(name)?;
        let header = V2Header {
            expected_revision,
            ..child(op, folder)
        };
        self.call(sys, header, name)
    }

    /// One request: `header` with this client's next sequence, its slice, and `input` (a
    /// read's requested length stays in `header`). `EINVAL` for a request the protocol refuses
    /// (nothing is submitted), the kernel's status when it refuses or the request fails before
    /// a completion, and `EIO` for a completion that does not answer this request or does not
    /// fit the slice. A write of a client with a [`WriteCounter`] takes its number from there,
    /// and is not sent while another write is unsettled.
    pub fn call<S: Syscalls>(
        &mut self,
        sys: &mut S,
        mut header: V2Header,
        input: &[u8],
    ) -> Result<V2Reply<'_>, Error> {
        header.sequence = self.next_sequence;
        header.buffer_offset = self.offset as u64;
        if header.op != V2Op::ReadAt {
            header.input_len = input.len() as u64;
        }
        header
            .validate()
            .map_err(|_| Error::Failed(STATUS_EINVAL))?;
        check_slice(&header, self.capacity as u64, self.buffer.len() as u64)
            .map_err(|_| Error::Failed(STATUS_EINVAL))?;
        let numbered = match self.writes {
            Some(writes) if takes_write_number(header.op) => {
                let (number, resend) = writes.begin(SentWrite::new(self.handle, &header, input))?;
                header.sequence = number;
                Some((writes, resend))
            }
            _ => {
                self.next_sequence = self.next_sequence.wrapping_add(1);
                None
            }
        };
        let start = self.offset;
        self.buffer.bytes()[start..start + input.len()].copy_from_slice(input);
        let encoded = header.encode();
        let submitted = sys.call(
            SYSCALL_NR_CAP_OBJECT,
            [
                OBJECT_SUBOP_SUBMIT_V2,
                self.handle,
                encoded.as_ptr() as u64,
                V2_HEADER_BYTES as u64,
                self.buffer.handle(),
                self.capacity as u64,
            ],
        );
        if let (Err(_), Some((writes, resend))) = (submitted, numbered) {
            writes.not_sent(resend);
        }
        let request_id = submitted?;
        let written = sys.call(
            SYSCALL_NR_CAP_OBJECT,
            [
                OBJECT_SUBOP_POLL,
                request_id,
                0,
                0,
                OBJECT_POLL_NO_DEADLINE,
                0,
            ],
        )?;
        let malformed = Error::Failed(STATUS_EIO);
        let written = usize::try_from(written)
            .ok()
            .filter(|written| *written <= self.capacity)
            .ok_or(malformed)?;
        let slice = &self.buffer.bytes()[start..start + written];
        let completion = V2Completion::decode(slice).map_err(|_| malformed)?;
        completion
            .check(header.sequence, written as u64, self.capacity as u64)
            .map_err(|_| malformed)?;
        let output = &slice[V2_COMPLETION_BYTES..];
        if let Some((writes, resend)) = numbered {
            writes.answered(header.sequence, resend, &completion, output);
        }
        Ok(V2Reply {
            status: completion.status,
            generation: completion.generation,
            output,
        })
    }
}

/// A header for `op` on `target`, with no revision check.
const fn child(op: V2Op, target: V2Target) -> V2Header {
    let mut header = V2Header::new(op);
    header.object_id = target.id;
    header.epoch = target.epoch;
    header
}

/// The seam where names will be normalised to NFC (#535, `docs/SLATEFS-CORE.md` section 9:
/// the runtime normalises, the service only verifies). Until the name rules land it passes a
/// name through unchanged once it is one a request can carry ([`validate_v2_name`]).
fn normalise_name(name: &[u8]) -> Result<&[u8], Error> {
    validate_v2_name(name).map_err(v2_name_error)?;
    Ok(name)
}

/// The status a name the v2 protocol refuses fails with.
fn v2_name_error(error: V2NameError) -> Error {
    Error::Failed(match error {
        V2NameError::TooLong => STATUS_ENAMETOOLONG,
        V2NameError::Invalid => STATUS_EINVAL,
    })
}

/// The status a refused directory change fails with.
fn refusal(error: DirectoryError) -> Error {
    use clean_slate_native_abi::status::{STATUS_ENAMETOOLONG, STATUS_ENOSPC};
    Error::Failed(match error {
        DirectoryError::NameTooLong => STATUS_ENAMETOOLONG,
        DirectoryError::Full => STATUS_ENOSPC,
        _ => STATUS_EINVAL,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::FakeKernel;
    use clean_slate_native_abi::status::{STATUS_EACCES, STATUS_ENOENT, STATUS_ENOSPC};

    const OBJECT: Object = Object::new(0x77, 0x5100_0001);

    #[test]
    fn writes_stage_until_a_commit_and_read_back_across_chunks() {
        let mut sys = FakeKernel::new();
        sys.grant_object(OBJECT.handle(), OBJECT.id(), true);
        let data: std::vec::Vec<u8> = (0..1300u32).map(|n| n as u8).collect();
        OBJECT.write_at(&mut sys, 100, &data).unwrap();
        assert_eq!(sys.object_staged(OBJECT.id()).unwrap().len(), 1400);
        assert_eq!(sys.object_committed(OBJECT.id()), None);
        OBJECT.commit(&mut sys).unwrap();
        assert_eq!(sys.object_committed(OBJECT.id()).unwrap().len(), 1400);

        let mut out = [0xFFu8; 2048];
        assert_eq!(OBJECT.read_at(&mut sys, 0, &mut out), Ok(1400));
        assert_eq!(&out[..100], &[0; 100][..]);
        assert_eq!(&out[100..1400], &data[..]);
        // Three 512-byte reads: the third came back short at the end.
        let reads = sys
            .object_requests()
            .iter()
            .filter(|(op, ..)| *op == OBJECT_OP_READ_AT)
            .count();
        assert_eq!(reads, 3);
    }

    #[test]
    fn a_shared_buffer_moves_a_mebibyte_in_eight_requests() {
        use crate::buffer::SharedBuffer;
        const MIB: usize = 1024 * 1024;
        let mut sys = FakeKernel::new();
        sys.grant_object(OBJECT.handle(), OBJECT.id(), true);
        let mut buffer = SharedBuffer::allocate(&mut sys, MIB).unwrap();
        for (index, byte) in buffer.bytes().iter_mut().enumerate() {
            *byte = (index / 4096) as u8 ^ index as u8;
        }
        let expected = buffer.bytes().to_vec();
        OBJECT
            .write_from(&mut sys, 0, buffer.handle(), 0, MIB as u64)
            .unwrap();
        let writes = sys
            .object_requests()
            .iter()
            .filter(|(op, ..)| *op == OBJECT_OP_WRITE_AT)
            .count();
        assert_eq!(writes, MIB / OBJECT_MAX_BUFFER_PAYLOAD_BYTES);
        OBJECT.commit(&mut sys).unwrap();
        assert_eq!(sys.object_committed(OBJECT.id()), Some(&expected[..]));

        buffer.bytes().fill(0);
        assert_eq!(
            OBJECT.read_into(&mut sys, 0, buffer.handle(), 0, MIB as u64),
            Ok(MIB as u64)
        );
        assert_eq!(buffer.bytes(), &expected[..]);
        assert_eq!(
            OBJECT.read_into(&mut sys, MIB as u64 - 10, buffer.handle(), 0, 4096),
            Ok(10)
        );
        // The buffer range must fit the buffer.
        assert!(OBJECT
            .read_into(&mut sys, 0, buffer.handle(), 1, MIB as u64)
            .is_err());
    }

    const DIRECTORY: Directory = Directory::new(0x99, 0x5100_0000);

    fn directory_kernel() -> FakeKernel {
        let mut sys = FakeKernel::new();
        sys.grant_directory(0x99, 0x5100_0000);
        sys
    }

    #[test]
    fn a_named_entry_is_durable_once_its_length_is_set() {
        let mut sys = directory_kernel();
        assert_eq!(
            DIRECTORY.open(&mut sys, b"save.bin"),
            Err(Error::Failed(STATUS_ENOENT))
        );
        let entry = DIRECTORY.create(&mut sys, b"save.bin").unwrap();
        assert_eq!((entry.slot, entry.len), (0, 0));
        assert_eq!(entry.object.id(), 0x5100_0001);
        assert_eq!(DIRECTORY.create(&mut sys, b"save.bin"), Ok(entry));
        entry.object.write_at(&mut sys, 0, &[7; 1000]).unwrap();
        // Staged only: the committed table still says 0 bytes and the bytes are not durable.
        assert_eq!(sys.object_committed(0x5100_0001), Some(&[][..]));
        DIRECTORY.set_len(&mut sys, entry.slot, 1000).unwrap();
        assert_eq!(sys.object_committed(0x5100_0001), Some(&[7; 1000][..]));
        let reopened = DIRECTORY.open(&mut sys, b"save.bin").unwrap();
        assert_eq!(reopened.len, 1000);
        let table = DIRECTORY.table(&mut sys).unwrap();
        assert_eq!(table.live_count(), 1);
    }

    /// #573: `table` reads the table as staged, not as last committed: a table staged and not
    /// committed is what it returns. `replace`'s recovery depends on it.
    #[test]
    fn the_table_is_read_as_staged() {
        let mut sys = directory_kernel();
        DIRECTORY.ensure(&mut sys).unwrap();
        let mut staged = DirectoryTable::empty();
        staged.create_at(3, b"staged").unwrap();
        DIRECTORY
            .table
            .write_at(&mut sys, 0, &staged.encode())
            .unwrap();
        assert_eq!(DIRECTORY.table(&mut sys).unwrap().find(b"staged"), Some(3));
        let committed = sys.object_committed(0x5100_0000).unwrap().to_vec();
        assert_eq!(
            DirectoryTable::decode(&committed).unwrap().find(b"staged"),
            None,
            "not committed"
        );
    }

    /// #573: `replace` writes the new bytes where no name reaches them, then names them in one
    /// table write and one commit. Refused at any request before the table is staged, every
    /// name is as it was, and another commit after the failure changes nothing; refused at the
    /// commit, the new table is staged.
    #[test]
    fn replace_refuses_a_full_table_and_changes_nothing() {
        let mut sys = directory_kernel();
        DIRECTORY.ensure(&mut sys).unwrap();
        for n in 0..15u8 {
            DIRECTORY.replace(&mut sys, &[b'a' + n], &[n; 4]).unwrap();
        }
        assert_eq!(
            DIRECTORY.replace(&mut sys, b"a", b"new"),
            Err(Replaced::Unchanged(Error::Failed(
                clean_slate_native_abi::status::STATUS_ENOSPC
            )))
        );
        let mut out = [0u8; 8];
        let entry = DIRECTORY.open(&mut sys, b"a").unwrap();
        assert_eq!(entry.object.read_at(&mut sys, 0, &mut out), Ok(4));
        assert_eq!(&out[..4], &[0; 4]);
    }

    #[test]
    fn replace_changes_nothing_named_until_its_one_commit() {
        let mut sys = directory_kernel();
        DIRECTORY.ensure(&mut sys).unwrap();
        DIRECTORY.replace(&mut sys, b"notes", b"old text").unwrap();
        let durable = |sys: &FakeKernel| {
            let table = DirectoryTable::decode(sys.object_committed(0x5100_0000)?).ok()?;
            let slot = table.find(b"notes")?;
            let len = table.entry(slot)?.len as usize;
            Some(sys.object_committed(entry_object_id(0x5100_0000, slot))?[..len].to_vec())
        };
        assert_eq!(durable(&sys).as_deref(), Some(&b"old text"[..]));
        let new = [b'n'; 1300];
        // A whole replace: the table read, the slot emptied, three write chunks, the table
        // write, the old slot emptied, the commit.
        let before = sys.object_requests().len();
        DIRECTORY.replace(&mut sys, b"notes", &new).unwrap();
        let requests = sys.object_requests().len() - before;
        assert_eq!(durable(&sys).as_deref(), Some(&new[..]));
        let commits = sys.object_requests()[before..]
            .iter()
            .filter(|request| request.0 == OBJECT_OP_COMMIT)
            .count();
        assert_eq!(commits, 1, "one commit");
        for n in 1..=requests {
            let mut sys = directory_kernel();
            DIRECTORY.ensure(&mut sys).unwrap();
            DIRECTORY.replace(&mut sys, b"notes", b"old text").unwrap();
            // The `n`th object request of the replace is refused.
            let mut refused = Refusing {
                kernel: sys,
                submits: 0,
                refuse: n,
            };
            let result = DIRECTORY.replace(&mut refused, b"notes", &new);
            let sys = &mut refused.kernel;
            match result {
                // Only the best-effort emptying of the old slot, after the table is staged,
                // may be refused without failing the replace.
                Ok(()) => {
                    assert_eq!(
                        n,
                        requests - 1,
                        "request {n} of {requests} refused, yet it replaced"
                    );
                    assert_eq!(durable(sys).as_deref(), Some(&new[..]));
                }
                Err(Replaced::Unchanged(_)) => {
                    assert_eq!(durable(sys).as_deref(), Some(&b"old text"[..]), "{n}");
                    // Another holder's commit after the failure changes no name.
                    DIRECTORY.commit(sys).unwrap();
                    assert_eq!(durable(sys).as_deref(), Some(&b"old text"[..]), "{n}");
                }
                Err(Replaced::Staged(_)) => {
                    assert_eq!(n, requests, "only the commit fails staged");
                    DIRECTORY.commit(sys).unwrap();
                    assert_eq!(durable(sys).as_deref(), Some(&new[..]));
                }
            }
        }
    }

    /// Refuses the `refuse`th object request (counted from 1) with `EIO`, staging nothing.
    struct Refusing {
        kernel: FakeKernel,
        submits: usize,
        refuse: usize,
    }

    impl Syscalls for Refusing {
        fn syscall(&mut self, nr: u64, args: [u64; 6]) -> u64 {
            use clean_slate_native_abi::object::{OBJECT_SUBOP_SUBMIT_AT, SYSCALL_NR_CAP_OBJECT};
            if nr == SYSCALL_NR_CAP_OBJECT && args[0] == OBJECT_SUBOP_SUBMIT_AT {
                self.submits += 1;
                if self.submits == self.refuse {
                    return clean_slate_native_abi::status::STATUS_EIO;
                }
            }
            self.kernel.syscall(nr, args)
        }
    }

    /// #414, #509: home and Documents are folders: home's capability finds Documents in home
    /// and reaches its files; Documents' own capability reaches nothing of home's.
    #[test]
    fn home_reaches_documents_and_documents_reaches_nothing_of_home() {
        use clean_slate_native_abi::directory::{DOCUMENTS_DIRECTORY_ID, HOME_DIRECTORY_ID};
        let home = Folder::new(0x48, HOME_DIRECTORY_ID);
        let documents = Folder::new(0x49, DOCUMENTS_DIRECTORY_ID);
        let mut sys = FakeKernel::new();
        sys.grant_directory(0x48, HOME_DIRECTORY_ID);
        sys.grant_directory(0x49, DOCUMENTS_DIRECTORY_ID);
        let note = documents.create_file(&mut sys, b"note.txt").unwrap();
        documents
            .file(&note)
            .write_at(&mut sys, 0, b"hi\n")
            .unwrap();
        documents.commit(&mut sys).unwrap();
        // Through home: Documents by name, then its file by name.
        let found = home.lookup(&mut sys, b"Documents").unwrap();
        assert!(found.is_folder());
        let in_home = home.folder(&found).unwrap();
        let seen = in_home.lookup(&mut sys, b"note.txt").unwrap();
        assert_eq!((seen.id, seen.len), (note.id, 3));
        let mut out = [0u8; 8];
        assert_eq!(in_home.file(&seen).read_at(&mut sys, 0, &mut out), Ok(3));

        // Documents' capability reaches neither home nor a file of home's.
        let secret = home.create_file(&mut sys, b"secret").unwrap();
        assert_eq!(
            Folder::new(0x49, HOME_DIRECTORY_ID).lookup(&mut sys, b"secret"),
            Err(Error::Failed(STATUS_EACCES))
        );
        assert_eq!(
            Object::new(0x49, secret.id).read_at(&mut sys, 0, &mut out),
            Err(Error::Failed(STATUS_ENOENT))
        );
        assert_eq!(
            Folder::new(0x49, sys.fixed_folder(HOME_DIRECTORY_ID)).lookup(&mut sys, b"secret"),
            Err(Error::Failed(STATUS_ENOENT))
        );
    }

    /// #464: the launch page's state directory is a typed handle only when it names an app
    /// state directory; it is created once, and another app's directory is out of its
    /// capability's reach.
    #[test]
    fn the_app_state_directory_comes_from_the_launch_page_and_is_the_apps_alone() {
        use clean_slate_native_abi::desktop::{NO_APP_STATE, NO_CONSOLE, NO_HOME};
        use clean_slate_native_abi::directory::{app_state_directory_id, HOME_DIRECTORY_ID};
        use clean_slate_native_abi::status::STATUS_EACCES;
        let own = app_state_directory_id(0x5303);
        let other = app_state_directory_id(0x5304);
        let page = DesktopLaunchPage {
            self_pid: 9,
            graphics_resource_id: 0x5300,
            console_handle: NO_CONSOLE,
            flags: 0,
            tier: 0,
            home_handle: NO_HOME,
            home_directory_id: NO_HOME,
            state_handle: NO_APP_STATE,
            state_directory_id: NO_APP_STATE,
            apps_handle: u64::MAX,
            apps_directory_id: u64::MAX,
            hand_over_handle: u64::MAX,
            hand_over_object: u64::MAX,
            hand_over_flags: 0,
            hand_over_name_len: 0,
            hand_over_name: [0; 32],
        };
        assert_eq!(app_state(&page), None);
        // A page naming anything but an app state directory gives no handle.
        let home = DesktopLaunchPage {
            state_handle: 0x4A,
            state_directory_id: HOME_DIRECTORY_ID,
            ..page
        };
        assert_eq!(app_state(&home), None);
        let page = DesktopLaunchPage {
            state_handle: 0x4A,
            state_directory_id: own,
            ..page
        };
        let state = app_state(&page).unwrap();
        assert_eq!(state, Directory::new(0x4A, own));

        let mut sys = FakeKernel::new();
        sys.grant_directory(0x4A, own);
        assert_eq!(state.ensure(&mut sys), Ok(true));
        assert_eq!(state.ensure(&mut sys), Ok(false));
        let settings = state.create(&mut sys, b"settings").unwrap();
        settings
            .object
            .write_at(&mut sys, 0, b"scrollback=1000\n")
            .unwrap();
        state.set_len(&mut sys, settings.slot, 16).unwrap();
        assert_eq!(state.open(&mut sys, b"settings").unwrap().len, 16);

        // The same capability names another app's directory in vain.
        let theirs = Directory::new(0x4A, other);
        assert_eq!(theirs.table(&mut sys), Err(Error::Failed(STATUS_EACCES)));
        assert_eq!(
            theirs.create(&mut sys, b"settings"),
            Err(Error::Failed(STATUS_EACCES))
        );
    }

    #[test]
    fn a_damaged_table_is_never_replaced_by_ensure() {
        let mut sys = directory_kernel();
        Object::new(0x99, 0x5100_0000)
            .write_at(&mut sys, 0, &[0xAB; DIRECTORY_TABLE_BYTES])
            .unwrap();
        assert_eq!(DIRECTORY.ensure(&mut sys), Err(Error::Failed(STATUS_EIO)));
    }

    #[test]
    fn rename_and_unlink_change_the_names_and_empty_what_they_drop() {
        let mut sys = directory_kernel();
        let tmp = DIRECTORY.create(&mut sys, b"save.tmp").unwrap();
        let old = DIRECTORY.create(&mut sys, b"save").unwrap();
        old.object.write_at(&mut sys, 0, b"old").unwrap();
        DIRECTORY.set_len(&mut sys, old.slot, 3).unwrap();
        tmp.object.write_at(&mut sys, 0, b"newer").unwrap();
        DIRECTORY.set_len(&mut sys, tmp.slot, 5).unwrap();
        DIRECTORY.rename(&mut sys, b"save.tmp", b"save").unwrap();
        let save = DIRECTORY.open(&mut sys, b"save").unwrap();
        assert_eq!((save.slot, save.len), (tmp.slot, 5));
        assert_eq!(sys.object_committed(old.object.id()), Some(&[][..]));
        assert_eq!(
            DIRECTORY.open(&mut sys, b"save.tmp"),
            Err(Error::Failed(STATUS_ENOENT))
        );
        DIRECTORY.unlink(&mut sys, b"save").unwrap();
        assert_eq!(DIRECTORY.table(&mut sys).unwrap().live_count(), 0);
        assert_eq!(sys.object_committed(save.object.id()), Some(&[][..]));
        assert_eq!(
            DIRECTORY.unlink(&mut sys, b"save"),
            Err(Error::Failed(STATUS_ENOENT))
        );
    }

    #[test]
    fn bad_names_a_full_directory_and_a_damaged_table_are_refused() {
        use clean_slate_native_abi::directory::DIRECTORY_MAX_ENTRIES;
        use clean_slate_native_abi::status::{STATUS_ENAMETOOLONG, STATUS_ENOSPC};
        let mut sys = directory_kernel();
        assert_eq!(
            DIRECTORY.create(&mut sys, b"a/b"),
            Err(Error::Failed(STATUS_EINVAL))
        );
        assert_eq!(
            DIRECTORY.create(&mut sys, &[b'x'; 28]),
            Err(Error::Failed(STATUS_ENAMETOOLONG))
        );
        for index in 0..DIRECTORY_MAX_ENTRIES {
            DIRECTORY.create(&mut sys, &[b'a' + index as u8]).unwrap();
        }
        assert_eq!(
            DIRECTORY.create(&mut sys, b"one-more"),
            Err(Error::Failed(STATUS_ENOSPC))
        );
        assert_eq!(
            DIRECTORY.set_len(&mut sys, 0, DIRECTORY_MAX_ENTRY_BYTES + 1),
            Err(Error::Failed(STATUS_EFBIG))
        );
        Object::new(0x99, 0x5100_0000)
            .write_at(&mut sys, 0, b"garbage")
            .unwrap();
        assert_eq!(DIRECTORY.table(&mut sys), Err(Error::Failed(STATUS_EIO)));
    }

    const PROBE_FOLDER: u64 = clean_slate_native_abi::directory::STORAGE_PROBE_FOLDER_ID;

    fn folder_kernel() -> (FakeKernel, Folder) {
        let mut sys = FakeKernel::new();
        sys.grant_directory(0x55, PROBE_FOLDER);
        (sys, Folder::new(0x55, PROBE_FOLDER))
    }

    fn names<S: Syscalls>(sys: &mut S, folder: Folder) -> std::vec::Vec<std::vec::Vec<u8>> {
        let mut entries = folder.entries();
        let mut names = std::vec::Vec::new();
        while let Some(entry) = entries.next(sys) {
            names.push(entry.unwrap().name().to_vec());
        }
        names
    }

    /// #509: an app creates a subfolder, moves a file into it, lists it and reads the file
    /// back, across a storage restart.
    #[test]
    fn a_file_moves_into_a_subfolder_and_reads_back_after_a_restart() {
        let (mut sys, home) = folder_kernel();
        let letter = home.create_file(&mut sys, b"letter.txt").unwrap();
        home.file(&letter)
            .write_at(&mut sys, 0, b"Dear Sir")
            .unwrap();
        home.commit(&mut sys).unwrap();
        let drafts = home.create_folder(&mut sys, b"drafts").unwrap();
        let drafts = home.folder(&drafts).unwrap();
        home.rename(&mut sys, b"letter.txt", drafts, b"letter.txt")
            .unwrap();
        sys.restart_storage();
        assert_eq!(names(&mut sys, home), [b"drafts".to_vec()]);
        assert_eq!(names(&mut sys, drafts), [b"letter.txt".to_vec()]);
        let moved = drafts.lookup(&mut sys, b"letter.txt").unwrap();
        assert_eq!((moved.id, moved.len), (letter.id, 8));
        let mut out = [0u8; 16];
        assert_eq!(drafts.file(&moved).read_at(&mut sys, 0, &mut out), Ok(8));
        assert_eq!(&out[..8], b"Dear Sir");
        assert_eq!(
            home.lookup(&mut sys, b"letter.txt"),
            Err(Error::Failed(STATUS_ENOENT))
        );
    }

    #[test]
    fn a_listing_pages_through_many_children() {
        let (mut sys, home) = folder_kernel();
        for index in 0..20u8 {
            home.create_file(&mut sys, &[b'a' + index]).unwrap();
        }
        let listed = names(&mut sys, home);
        assert_eq!(listed.len(), 20);
        assert_eq!(listed[19], b"t");
        let lists = sys
            .object_requests()
            .iter()
            .filter(|(op, ..)| *op == OBJECT_OP_LIST)
            .count();
        assert_eq!(lists, 3);
    }

    #[test]
    fn folder_failures_keep_their_statuses() {
        use clean_slate_native_abi::status::{
            STATUS_EEXIST, STATUS_EISDIR, STATUS_ENAMETOOLONG, STATUS_ENOTEMPTY,
        };
        let (mut sys, home) = folder_kernel();
        let docs = home.create_folder(&mut sys, b"docs").unwrap();
        let docs = home.folder(&docs).unwrap();
        let file = docs.create_file(&mut sys, b"a").unwrap();
        assert_eq!(
            home.create_file(&mut sys, b"docs"),
            Err(Error::Failed(STATUS_EEXIST))
        );
        assert_eq!(
            home.remove(&mut sys, b"docs"),
            Err(Error::Failed(STATUS_ENOTEMPTY))
        );
        assert_eq!(
            home.lookup(&mut sys, b".."),
            Err(Error::Failed(STATUS_EINVAL))
        );
        assert_eq!(
            home.create_file(&mut sys, &[b'x'; 33]),
            Err(Error::Failed(STATUS_ENAMETOOLONG))
        );
        assert_eq!(home.folder(&file), Err(Error::Failed(STATUS_ENOTDIR)));
        assert_eq!(
            Object::new(0x55, docs.id()).write_at(&mut sys, 0, b"x"),
            Err(Error::Failed(STATUS_EISDIR))
        );
        docs.remove(&mut sys, b"a").unwrap();
        home.remove(&mut sys, b"docs").unwrap();
        assert!(names(&mut sys, home).is_empty());
    }

    /// #509: an opened subfolder's handle reaches its subtree and nothing else, and a handle
    /// opened without `WRITE` changes nothing.
    #[test]
    fn an_opened_subfolder_reaches_neither_its_parent_nor_a_sibling() {
        let (mut sys, home) = folder_kernel();
        let a = home.create_folder(&mut sys, b"a").unwrap();
        let b = home.create_folder(&mut sys, b"b").unwrap();
        let secret = home.create_file(&mut sys, b"secret").unwrap();
        let theirs = home
            .folder(&b)
            .unwrap()
            .create_file(&mut sys, b"theirs")
            .unwrap();
        let opened = home.open(&mut sys, &a, Rights::empty()).unwrap();
        assert_ne!(opened.handle(), home.handle());
        assert_eq!(opened.id(), a.id);
        opened.create_file(&mut sys, b"mine").unwrap();
        assert_eq!(names(&mut sys, opened), [b"mine".to_vec()]);
        let root = sys.fixed_folder(PROBE_FOLDER);
        let mut out = [0u8; 8];
        for id in [root, b.id, secret.id, theirs.id] {
            let through = Folder::new(opened.handle(), id);
            assert_eq!(
                through.lookup(&mut sys, b"secret"),
                Err(Error::Failed(STATUS_ENOENT)),
                "{id:#x}"
            );
            assert_eq!(
                Object::new(opened.handle(), id).read_at(&mut sys, 0, &mut out),
                Err(Error::Failed(STATUS_ENOENT))
            );
        }
        // Its fixed-id parent is not even forwarded.
        assert_eq!(
            Folder::new(opened.handle(), PROBE_FOLDER).lookup(&mut sys, b"a"),
            Err(Error::Failed(STATUS_EACCES))
        );
        assert_eq!(
            opened.rename(&mut sys, b"mine", Folder::new(0, b.id), b"mine"),
            Err(Error::Failed(STATUS_ENOENT))
        );
        // A read-only handle reads and changes nothing.
        let read_only = home.open(&mut sys, &a, Rights::READ).unwrap();
        assert_eq!(names(&mut sys, read_only), [b"mine".to_vec()]);
        assert_eq!(
            read_only.create_file(&mut sys, b"more"),
            Err(Error::Failed(STATUS_EACCES))
        );
        assert_eq!(
            home.open(&mut sys, &secret, Rights::empty()),
            Err(Error::Failed(STATUS_ENOTDIR))
        );
    }

    #[test]
    fn truncate_cuts_and_extends() {
        let mut sys = FakeKernel::new();
        sys.grant_object(OBJECT.handle(), OBJECT.id(), true);
        OBJECT.write_at(&mut sys, 0, b"hello").unwrap();
        OBJECT.truncate(&mut sys, 2).unwrap();
        OBJECT.truncate(&mut sys, 4).unwrap();
        let mut out = [0xFF; 8];
        assert_eq!(OBJECT.read_at(&mut sys, 0, &mut out), Ok(4));
        assert_eq!(&out[..4], b"he\0\0");
    }

    #[test]
    fn failures_keep_their_status() {
        let mut sys = FakeKernel::new();
        let mut out = [0; 4];
        assert_eq!(
            OBJECT.read_at(&mut sys, 0, &mut out),
            Err(Error::Failed(STATUS_EACCES))
        );
        sys.grant_object(OBJECT.handle(), OBJECT.id(), false);
        assert_eq!(
            OBJECT.read_at(&mut sys, 0, &mut out),
            Err(Error::Failed(STATUS_ENOENT))
        );
        assert_eq!(
            OBJECT.write_at(&mut sys, 0, b"x"),
            Err(Error::Failed(STATUS_EACCES))
        );
        sys.grant_object(OBJECT.handle(), OBJECT.id(), true);
        sys.set_object_budget(8);
        assert_eq!(
            OBJECT.write_at(&mut sys, 0, b"too many bytes"),
            Err(Error::Failed(STATUS_ENOSPC))
        );
        assert_eq!(sys.object_staged(OBJECT.id()), None);
        sys.object_gone(OBJECT.id());
        assert_eq!(OBJECT.commit(&mut sys), Err(Error::Gone));
    }

    /// #537: a stand-in for the kernel's v2 transport and a storage service behind it. It reads
    /// the header the client submits, takes the input from the client's buffer as the kernel
    /// copies it, and writes the completion `answer` gives into the slice; every other call
    /// goes to the fake kernel (which allocates the buffer).
    struct V2Kernel {
        kernel: FakeKernel,
        /// The client's buffer, as the kernel's pinned frames.
        buffer: (*mut u8, usize),
        /// Each request: its header and the input the service was given.
        seen: std::vec::Vec<(V2Header, std::vec::Vec<u8>)>,
        /// The bytes written into the slice, polled as their count.
        done: Option<u64>,
        /// A status the next submit is refused with.
        refuse: Option<u64>,
        answer: fn(&V2Header, &[u8]) -> std::vec::Vec<u8>,
    }

    impl Syscalls for V2Kernel {
        fn syscall(&mut self, nr: u64, args: [u64; 6]) -> u64 {
            use clean_slate_native_abi::storage_v2::V2_MAX_SLICE_BYTES;
            if nr != SYSCALL_NR_CAP_OBJECT {
                return self.kernel.syscall(nr, args);
            }
            match args[0] {
                OBJECT_SUBOP_SUBMIT_V2 => {
                    if let Some(status) = self.refuse.take() {
                        return status;
                    }
                    assert_eq!(args[3], V2_HEADER_BYTES as u64);
                    // SAFETY: the client passes its live header.
                    let bytes = unsafe { std::slice::from_raw_parts(args[2] as *const u8, 80) };
                    let Ok(header) = V2Header::decode(bytes) else {
                        return STATUS_EINVAL;
                    };
                    let capacity = args[5];
                    if check_slice(&header, capacity, self.buffer.1 as u64).is_err()
                        || capacity > V2_MAX_SLICE_BYTES as u64
                    {
                        return STATUS_EINVAL;
                    }
                    // SAFETY: `buffer` is the client's live buffer, and the slice is inside it.
                    let slice = unsafe {
                        std::slice::from_raw_parts_mut(
                            self.buffer.0.add(header.buffer_offset as usize),
                            capacity as usize,
                        )
                    };
                    let input = slice[..header.copy_in_len() as usize].to_vec();
                    let reply = (self.answer)(&header, &input);
                    // A faulty service's answer past the slice is cut, and polled at its length.
                    let fits = reply.len().min(slice.len());
                    slice[..fits].copy_from_slice(&reply[..fits]);
                    self.seen.push((header, input));
                    self.done = Some(reply.len() as u64);
                    0x700
                }
                OBJECT_SUBOP_POLL if args[1] == 0x700 => self.done.take().unwrap_or(STATUS_EINVAL),
                _ => self.kernel.syscall(nr, args),
            }
        }
    }

    fn completion(header: &V2Header, status: V2Status, output: &[u8]) -> std::vec::Vec<u8> {
        let mut reply = V2Completion {
            status,
            sequence: header.sequence,
            generation: 77,
            returned: output.len() as u64,
        }
        .encode()
        .to_vec();
        reply.extend_from_slice(output);
        reply
    }

    /// Today's storage service: every request `Unsupported`.
    fn unsupported(header: &V2Header, _: &[u8]) -> std::vec::Vec<u8> {
        completion(header, V2Status::Unsupported, &[])
    }

    fn v2_kernel(answer: fn(&V2Header, &[u8]) -> std::vec::Vec<u8>) -> (V2Kernel, SharedBuffer) {
        let mut kernel = FakeKernel::new();
        let mut buffer = SharedBuffer::allocate(&mut kernel, 8192).unwrap();
        let bytes = buffer.bytes();
        let sys = V2Kernel {
            buffer: (bytes.as_mut_ptr(), bytes.len()),
            kernel,
            seen: std::vec::Vec::new(),
            done: None,
            refuse: None,
            answer,
        };
        (sys, buffer)
    }

    const FOLDER: V2Target = V2Target {
        id: (1 << 63) + 5,
        epoch: 5,
    };

    /// #537: a lookup goes out with its name in the slice and comes back with its record; the
    /// client numbers its requests and checks each completion answers its own.
    #[test]
    fn a_v2_lookup_round_trips_through_the_slice() {
        use clean_slate_native_abi::object::FolderEntryKind;
        use clean_slate_native_abi::storage_v2::V2Record;
        fn found(header: &V2Header, input: &[u8]) -> std::vec::Vec<u8> {
            let mut record = [0u8; 300];
            let len = V2Record {
                dataset: 1,
                id: (1 << 63) + 9,
                epoch: 9,
                size: 3,
                revision: 2,
                kind: FolderEntryKind::File,
                name: input,
            }
            .encode_into(&mut record)
            .unwrap();
            completion(header, V2Status::Ok, &record[..len])
        }
        let (mut sys, mut buffer) = v2_kernel(found);
        let mut client = StorageV2::new(0x48, &mut buffer, 4000, 512).unwrap();
        let long = [b'n'; 255];
        for (index, name) in [&b"note.txt"[..], &long].into_iter().enumerate() {
            let reply = client.lookup(&mut sys, FOLDER, name).unwrap();
            assert_eq!((reply.status, reply.generation), (V2Status::Ok, 77));
            let (record, len) = V2Record::decode(reply.output).unwrap();
            assert_eq!((record.name, len), (name, reply.output.len()));
            let (header, input) = &sys.seen[index];
            assert_eq!(header.op, V2Op::Lookup);
            assert_eq!(header.sequence, index as u64 + 1);
            assert_eq!((header.object_id, header.epoch), (FOLDER.id, FOLDER.epoch));
            assert_eq!(header.buffer_offset, 4000);
            assert_eq!(&input[..], name);
        }
    }

    /// #537: every operation reaches the service with its fields and input, and today's
    /// service answers each `Unsupported`.
    #[test]
    fn every_v2_operation_reaches_the_service_and_is_unsupported_today() {
        use clean_slate_native_abi::storage_v2::{decode_v2_rename, V2_NO_REVISION_CHECK};
        let (mut sys, mut buffer) = v2_kernel(unsupported);
        let mut client = StorageV2::new(0x48, &mut buffer, 0, 8192).unwrap();
        let file = V2Target {
            id: (1 << 63) + 9,
            epoch: 9,
        };
        let other = V2Target {
            id: (1 << 63) + 6,
            epoch: 6,
        };
        let data = [7u8; 1000];
        let check = V2_NO_REVISION_CHECK;
        let replies = [
            client.lookup(&mut sys, FOLDER, b"a").map(|r| r.status),
            client.list(&mut sys, FOLDER, b"", 64, 3).map(|r| r.status),
            client
                .list(&mut sys, FOLDER, b"m", 1, check)
                .map(|r| r.status),
            client
                .create_file(&mut sys, FOLDER, b"f", 4)
                .map(|r| r.status),
            client
                .create_folder(&mut sys, FOLDER, b"d", check)
                .map(|r| r.status),
            client.read_at(&mut sys, file, 4096, 1000).map(|r| r.status),
            client
                .write_at(&mut sys, file, 4096, &data, check)
                .map(|r| r.status),
            client.truncate(&mut sys, file, 10, check).map(|r| r.status),
            client
                .rename(&mut sys, FOLDER, b"f", other, b"g", check)
                .map(|r| r.status),
            client
                .remove(&mut sys, FOLDER, b"g", check)
                .map(|r| r.status),
            client.commit(&mut sys, file).map(|r| r.status),
            client
                .open_folder(&mut sys, other, Rights::READ)
                .map(|r| r.status),
            client.create_temporary(&mut sys, FOLDER).map(|r| r.status),
            client
                .link(&mut sys, file, FOLDER.id, b"saved", check)
                .map(|r| r.status),
        ];
        for reply in replies {
            assert_eq!(reply, Ok(V2Status::Unsupported));
        }
        let ops: std::vec::Vec<V2Op> = sys.seen.iter().map(|(header, _)| header.op).collect();
        assert_eq!(
            ops,
            [
                V2Op::Lookup,
                V2Op::List,
                V2Op::List,
                V2Op::CreateFile,
                V2Op::CreateFolder,
                V2Op::ReadAt,
                V2Op::WriteAt,
                V2Op::Truncate,
                V2Op::Rename,
                V2Op::Remove,
                V2Op::Commit,
                V2Op::OpenFolder,
                V2Op::CreateTemporary,
                V2Op::Link,
            ]
        );
        let (list, cursor) = &sys.seen[1];
        assert_eq!((list.arg, list.expected_revision, cursor.len()), (64, 3, 0));
        assert_eq!(&sys.seen[2].1[..], b"m");
        let (read, input) = &sys.seen[5];
        assert_eq!((read.arg, read.input_len, input.len()), (4096, 1000, 0));
        assert_eq!(&sys.seen[6].1[..], &data[..]);
        let (rename, payload) = &sys.seen[8];
        assert_eq!(
            (rename.arg, rename.destination_epoch),
            (other.id, other.epoch)
        );
        assert_eq!(decode_v2_rename(payload), Ok((&b"f"[..], &b"g"[..])));
        assert_eq!(sys.seen[11].0.arg, u64::from(Rights::READ.bits()));
        let (link, name) = &sys.seen[13];
        assert_eq!(
            (link.object_id, link.arg, &name[..]),
            (file.id, FOLDER.id, &b"saved"[..])
        );
    }

    /// #551: the two calls that replace a file carry the revision where the service reads it, and
    /// take a write number as every other write.
    #[test]
    fn the_replacing_calls_carry_the_replaced_files_revision() {
        use clean_slate_native_abi::storage_v2::{decode_v2_rename_input, V2_NO_REVISION_CHECK};
        let (mut sys, mut buffer) = v2_kernel(unsupported);
        let writes = WriteCounter::new();
        let mut client =
            StorageV2::with_write_counter(0x48, &mut buffer, 0, 8192, &writes).unwrap();
        let other = V2Target {
            id: (1 << 63) + 6,
            epoch: 6,
        };
        for (number, replaced) in [(1, 0), (2, 12)] {
            let reply = client
                .rename_replacing(&mut sys, FOLDER, b"f", other, b"g", replaced, 5)
                .map(|reply| reply.status);
            assert_eq!(reply, Ok(V2Status::Unsupported));
            let (header, payload) = sys.seen.last().unwrap();
            assert_eq!((header.op, header.expected_revision), (V2Op::Rename, 5));
            assert_eq!((header.arg, header.destination_epoch), (other.id, 6));
            assert_eq!(
                decode_v2_rename_input(payload),
                Ok((&b"f"[..], &b"g"[..], Some(replaced)))
            );
            assert_eq!(header.sequence, number, "the fake records each");
        }
        // Names of the greatest length fit.
        let long = [b'n'; 255];
        client
            .rename_replacing(&mut sys, FOLDER, &long, other, &long, 1, 5)
            .unwrap();
        assert_eq!(sys.seen.last().unwrap().0.input_len, 522);
        client.link(&mut sys, other, FOLDER.id, b"g", 12).unwrap();
        assert_eq!(sys.seen.last().unwrap().0.expected_revision, 12);
        let sent = sys.seen.len();
        assert_eq!(
            client
                .rename_replacing(&mut sys, FOLDER, b"f", other, b"g", V2_NO_REVISION_CHECK, 5)
                .map(|reply| reply.status),
            Err(Error::Failed(STATUS_EINVAL))
        );
        assert_eq!(sys.seen.len(), sent, "nothing was submitted");
    }

    /// #537: a request the protocol refuses is never submitted, and a completion that does not
    /// answer the request, or does not fit the slice, is an error, never a reply.
    #[test]
    fn a_v2_client_refuses_bad_requests_and_bad_completions() {
        use clean_slate_native_abi::status::STATUS_EACCES;
        let (mut sys, mut buffer) = v2_kernel(unsupported);
        assert!(StorageV2::new(0x48, &mut buffer, 0, 31).is_err());
        assert!(StorageV2::new(0x48, &mut buffer, 8000, 193).is_err());
        assert!(StorageV2::new(0x48, &mut buffer, usize::MAX - 8, 64).is_err());
        let mut client = StorageV2::new(0x48, &mut buffer, 0, 64).unwrap();
        let einval = Err(Error::Failed(STATUS_EINVAL));
        assert_eq!(
            client
                .lookup(&mut sys, FOLDER, &[b'n'; 256])
                .map(|r| r.status),
            Err(Error::Failed(STATUS_ENAMETOOLONG))
        );
        assert_eq!(
            client.lookup(&mut sys, FOLDER, b"..").map(|r| r.status),
            einval
        );
        assert_eq!(
            client
                .list(&mut sys, FOLDER, b"", 65, u64::MAX)
                .map(|r| r.status),
            einval
        );
        assert_eq!(
            client
                .write_at(&mut sys, FOLDER, 0, &[0; 65], u64::MAX)
                .map(|r| r.status),
            einval,
            "the input does not fit the slice"
        );
        assert_eq!(
            client
                .write_at(&mut sys, FOLDER, u64::MAX, &[0; 2], u64::MAX)
                .map(|r| r.status),
            einval,
            "the range passes a u64 offset"
        );
        assert!(sys.seen.is_empty(), "nothing was submitted");

        fn wrong_sequence(header: &V2Header, _: &[u8]) -> std::vec::Vec<u8> {
            let other = V2Header {
                sequence: header.sequence + 1,
                ..*header
            };
            completion(&other, V2Status::Ok, &[])
        }
        fn miscounted(header: &V2Header, _: &[u8]) -> std::vec::Vec<u8> {
            let mut reply = completion(header, V2Status::Ok, &[1, 2, 3]);
            reply.pop();
            reply
        }
        fn too_long(header: &V2Header, _: &[u8]) -> std::vec::Vec<u8> {
            completion(header, V2Status::Ok, &[0; 40])
        }
        fn short(header: &V2Header, _: &[u8]) -> std::vec::Vec<u8> {
            completion(header, V2Status::Ok, &[])[..31].to_vec()
        }
        for answer in [wrong_sequence, miscounted, too_long, short] {
            let (mut sys, mut buffer) = v2_kernel(answer);
            let mut client = StorageV2::new(0x48, &mut buffer, 0, 64).unwrap();
            assert_eq!(
                client.commit(&mut sys, FOLDER).map(|r| r.status),
                Err(Error::Failed(STATUS_EIO))
            );
        }

        // The kernel's refusal is the call's error.
        let (mut sys, mut buffer) = v2_kernel(unsupported);
        sys.refuse = Some(STATUS_EACCES);
        let mut client = StorageV2::new(0x48, &mut buffer, 0, 64).unwrap();
        assert_eq!(
            client.commit(&mut sys, FOLDER).map(|r| r.status),
            Err(Error::Failed(STATUS_EACCES))
        );
    }

    /// #665: a submit the kernel's request queue has no slot for is `EAGAIN`, which fails
    /// [`Error::WouldBlock`] on every submit path (a request frame, a shared buffer, v2), with
    /// nothing staged, and the same call made again goes through. `ENOSPC` is never taken for
    /// a busy queue: at submit or at completion (the store's live-byte budget) it is
    /// `Failed(ENOSPC)`, so a caller that retries `WouldBlock` cannot retry a full store.
    #[test]
    fn a_queue_refusal_is_would_block_and_no_space_is_not() {
        use crate::buffer::SharedBuffer;
        use clean_slate_native_abi::status::STATUS_EAGAIN;
        let mut sys = FakeKernel::new();
        sys.grant_object(OBJECT.handle(), OBJECT.id(), true);
        sys.answer_next(SYSCALL_NR_CAP_OBJECT, STATUS_EAGAIN);
        assert_eq!(OBJECT.write_at(&mut sys, 0, b"x"), Err(Error::WouldBlock));
        assert_eq!(sys.object_staged(OBJECT.id()), None);
        OBJECT.write_at(&mut sys, 0, b"x").unwrap();
        sys.answer_next(SYSCALL_NR_CAP_OBJECT, STATUS_ENOSPC);
        assert_eq!(
            OBJECT.write_at(&mut sys, 0, b"x"),
            Err(Error::Failed(STATUS_ENOSPC))
        );

        let buffer = SharedBuffer::allocate(&mut sys, 4096).unwrap();
        sys.answer_next(SYSCALL_NR_CAP_OBJECT, STATUS_EAGAIN);
        assert_eq!(
            OBJECT.write_from(&mut sys, 0, buffer.handle(), 0, 16),
            Err(Error::WouldBlock)
        );

        sys.set_object_budget(8);
        assert_eq!(
            OBJECT.write_at(&mut sys, 0, b"too many bytes"),
            Err(Error::Failed(STATUS_ENOSPC))
        );

        let (mut sys, mut buffer) = v2_kernel(unsupported);
        sys.refuse = Some(STATUS_EAGAIN);
        let mut client = StorageV2::new(0x48, &mut buffer, 0, 64).unwrap();
        assert_eq!(
            client.commit(&mut sys, FOLDER).map(|r| r.status),
            Err(Error::WouldBlock)
        );
        assert_eq!(
            client.commit(&mut sys, FOLDER).map(|r| r.status),
            Ok(V2Status::Unsupported)
        );
        sys.refuse = Some(STATUS_ENOSPC);
        assert_eq!(
            client.commit(&mut sys, FOLDER).map(|r| r.status),
            Err(Error::Failed(STATUS_ENOSPC))
        );
    }

    /// A completion with generation `generation`.
    fn answered(
        header: &V2Header,
        status: V2Status,
        generation: u64,
        output: &[u8],
    ) -> std::vec::Vec<u8> {
        let mut reply = V2Completion {
            status,
            sequence: header.sequence,
            generation,
            returned: output.len() as u64,
        }
        .encode()
        .to_vec();
        reply.extend_from_slice(output);
        reply
    }

    fn recorded(header: &V2Header, _: &[u8]) -> std::vec::Vec<u8> {
        answered(header, V2Status::Ok, 5, &[])
    }

    fn unknown(header: &V2Header, _: &[u8]) -> std::vec::Vec<u8> {
        answered(header, V2Status::UnknownOutcome, 0, &[])
    }

    /// An answer for no request: the client cannot tell what became of its own.
    fn lost(header: &V2Header, _: &[u8]) -> std::vec::Vec<u8> {
        let other = V2Header {
            sequence: header.sequence ^ 1,
            ..*header
        };
        answered(&other, V2Status::Ok, 5, &[])
    }

    const FILE: V2Target = V2Target {
        id: (1 << 63) + 9,
        epoch: 9,
    };
    const PENDING: Result<V2Status, Error> = Err(Error::Failed(Status::Pending.raw()));

    fn write(
        sys: &mut V2Kernel,
        buffer: &mut SharedBuffer,
        writes: &WriteCounter,
        data: &[u8],
    ) -> Result<V2Status, Error> {
        StorageV2::with_write_counter(0x48, buffer, 0, 4096, writes)
            .unwrap()
            .write_at(sys, FILE, 0, data, u64::MAX)
            .map(|reply| reply.status)
    }

    fn sequences(sys: &V2Kernel) -> std::vec::Vec<u64> {
        sys.seen.iter().map(|(header, _)| header.sequence).collect()
    }

    /// #550: only what the service records takes a write number; the rest keeps the client's own
    /// sequence, and two clients share the write numbers but not that one.
    #[test]
    fn only_writes_take_a_write_number() {
        let (mut sys, mut buffer) = v2_kernel(recorded);
        let writes = WriteCounter::new();
        let any = u64::MAX;
        for (handle, first) in [(0x48, 1), (0x49, 9)] {
            let mut client =
                StorageV2::with_write_counter(handle, &mut buffer, 0, 4096, &writes).unwrap();
            client.list(&mut sys, FOLDER, b"", 64, any).unwrap();
            client.create_file(&mut sys, FOLDER, b"f", any).unwrap();
            client.lookup(&mut sys, FOLDER, b"f").unwrap();
            client.create_folder(&mut sys, FOLDER, b"d", any).unwrap();
            client.read_at(&mut sys, FILE, 0, 10).unwrap();
            client.write_at(&mut sys, FILE, 0, b"x", any).unwrap();
            client.commit(&mut sys, FILE).unwrap();
            client.truncate(&mut sys, FILE, 0, any).unwrap();
            client.open_folder(&mut sys, FOLDER, Rights::READ).unwrap();
            client
                .rename(&mut sys, FOLDER, b"f", FOLDER, b"g", any)
                .unwrap();
            client.remove(&mut sys, FOLDER, b"g", any).unwrap();
            client.create_temporary(&mut sys, FOLDER).unwrap();
            client.link(&mut sys, FILE, FOLDER.id, b"s", any).unwrap();
            let sent: std::vec::Vec<(V2Op, u64)> = sys
                .seen
                .drain(..)
                .map(|(header, _)| (header.op, header.sequence))
                .collect();
            assert_eq!(
                sent,
                [
                    (V2Op::List, 1),
                    (V2Op::CreateFile, first),
                    (V2Op::Lookup, 2),
                    (V2Op::CreateFolder, first + 1),
                    (V2Op::ReadAt, 3),
                    (V2Op::WriteAt, first + 2),
                    (V2Op::Commit, 4),
                    (V2Op::Truncate, first + 3),
                    (V2Op::OpenFolder, 5),
                    (V2Op::Rename, first + 4),
                    (V2Op::Remove, first + 5),
                    (V2Op::CreateTemporary, first + 6),
                    (V2Op::Link, first + 7),
                ]
            );
        }
    }

    /// #550: a number is used exactly when the answer has a generation, and a refusal that
    /// carries the latest recorded number moves the counter after it.
    #[test]
    fn an_answer_uses_its_number_only_when_it_was_recorded() {
        type Answer = fn(&V2Header, &[u8]) -> std::vec::Vec<u8>;
        // Each answer, and the number of the write after it. The answered write has number 2.
        let answers: [(Answer, u64); 9] = [
            (recorded, 3),
            (|h, _| answered(h, V2Status::Conflict, 6, &[]), 3),
            (|h, _| answered(h, V2Status::Invalid, 6, &[]), 3),
            (|h, _| answered(h, V2Status::Invalid, 0, &[]), 2),
            (|h, _| answered(h, V2Status::NotFound, 0, &[]), 2),
            (|h, _| answered(h, V2Status::NoSpace, 0, &[]), 2),
            (|h, _| answered(h, V2Status::Corrupt, 6, &[]), 3),
            (
                |h, _| answered(h, V2Status::SequenceUsed, 6, &7u64.to_le_bytes()),
                8,
            ),
            (
                |h, _| answered(h, V2Status::Invalid, 0, &0u64.to_le_bytes()),
                1,
            ),
        ];
        for (index, (answer, next)) in answers.into_iter().enumerate() {
            let (mut sys, mut buffer) = v2_kernel(recorded);
            let writes = WriteCounter::new();
            write(&mut sys, &mut buffer, &writes, b"first").unwrap();
            sys.answer = answer;
            write(&mut sys, &mut buffer, &writes, b"second").unwrap();
            assert!(!writes.is_unsettled(), "answer {index}");
            sys.answer = recorded;
            write(&mut sys, &mut buffer, &writes, b"third").unwrap();
            assert_eq!(sequences(&sys), [1, 2, next], "answer {index}");
        }
        // Today's service records nothing: every write is number 1.
        let (mut sys, mut buffer) = v2_kernel(|h, _| answered(h, V2Status::Unsupported, 0, &[]));
        let writes = WriteCounter::new();
        for data in [b"a", b"b"] {
            assert_eq!(
                write(&mut sys, &mut buffer, &writes, data),
                Ok(V2Status::Unsupported)
            );
        }
        assert_eq!(sequences(&sys), [1, 1]);
    }

    /// #550: a write refused because the service has room for no more sessions did not run, so it
    /// keeps its number and nothing waits for it. A re-send refused so settles nothing: the answer
    /// does not say what became of the first sending. The caller gets the status itself, never an
    /// error such as `ENOSPC`.
    #[test]
    fn too_many_sessions_uses_no_number_and_settles_no_resend() {
        let refused = |h: &V2Header, _: &[u8]| answered(h, V2Status::TooManySessions, 0, &[]);
        let (mut sys, mut buffer) = v2_kernel(recorded);
        let writes = WriteCounter::new();
        write(&mut sys, &mut buffer, &writes, b"first").unwrap();
        sys.answer = refused;
        for data in [b"second", b"third!"] {
            assert_eq!(
                write(&mut sys, &mut buffer, &writes, data),
                Ok(V2Status::TooManySessions)
            );
            assert!(!writes.is_unsettled());
        }
        sys.answer = unknown;
        write(&mut sys, &mut buffer, &writes, b"second").unwrap();
        sys.answer = refused;
        assert_eq!(
            write(&mut sys, &mut buffer, &writes, b"second"),
            Ok(V2Status::TooManySessions)
        );
        assert!(writes.is_unsettled());
        assert_eq!(write(&mut sys, &mut buffer, &writes, b"third!"), PENDING);
        sys.answer = recorded;
        write(&mut sys, &mut buffer, &writes, b"second").unwrap();
        assert!(!writes.is_unsettled());
        write(&mut sys, &mut buffer, &writes, b"third!").unwrap();
        assert_eq!(sequences(&sys), [1, 2, 2, 2, 2, 2, 3]);
    }

    /// #550: a write the kernel or the client refuses to send takes no number.
    #[test]
    fn a_write_that_was_not_sent_takes_no_number() {
        use clean_slate_native_abi::status::{STATUS_EACCES, STATUS_EAGAIN};
        let (mut sys, mut buffer) = v2_kernel(recorded);
        let writes = WriteCounter::new();
        write(&mut sys, &mut buffer, &writes, b"first").unwrap();
        for (status, error) in [
            (STATUS_EAGAIN, Error::WouldBlock),
            (STATUS_EACCES, Error::Failed(STATUS_EACCES)),
        ] {
            sys.refuse = Some(status);
            assert_eq!(write(&mut sys, &mut buffer, &writes, b"no"), Err(error));
            assert!(!writes.is_unsettled());
        }
        assert_eq!(
            write(&mut sys, &mut buffer, &writes, &[0; 4097]),
            Err(Error::Failed(STATUS_EINVAL))
        );
        assert!(!writes.is_unsettled());
        write(&mut sys, &mut buffer, &writes, b"second").unwrap();
        assert_eq!(sequences(&sys), [1, 2]);
    }

    /// #550: after an unknown outcome only the identical write goes out, with its own number,
    /// until an answer settles it.
    #[test]
    fn an_unsettled_write_lets_only_its_own_resend_out() {
        use clean_slate_native_abi::status::STATUS_EAGAIN;
        for (first, result) in [
            (
                unknown as fn(&V2Header, &[u8]) -> std::vec::Vec<u8>,
                Ok(V2Status::UnknownOutcome),
            ),
            (lost, Err(Error::Failed(STATUS_EIO))),
            (
                |h, _| answered(h, V2Status::Corrupt, 0, &[]),
                Ok(V2Status::Corrupt),
            ),
        ] {
            let (mut sys, mut buffer) = v2_kernel(first);
            let writes = WriteCounter::new();
            assert_eq!(write(&mut sys, &mut buffer, &writes, b"data"), result);
            assert!(writes.is_unsettled());
            sys.answer = recorded;

            // Other bytes, another operation, another target and another capability all wait.
            assert_eq!(write(&mut sys, &mut buffer, &writes, b"Data"), PENDING);
            let mut other =
                StorageV2::with_write_counter(0x49, &mut buffer, 0, 4096, &writes).unwrap();
            assert_eq!(
                other
                    .write_at(&mut sys, FILE, 0, b"data", u64::MAX)
                    .map(|reply| reply.status),
                PENDING
            );
            let mut same =
                StorageV2::with_write_counter(0x48, &mut buffer, 4096, 4096, &writes).unwrap();
            assert_eq!(
                same.write_at(&mut sys, FOLDER, 0, b"data", u64::MAX)
                    .map(|reply| reply.status),
                PENDING
            );
            assert_eq!(
                same.remove(&mut sys, FOLDER, b"data", u64::MAX)
                    .map(|reply| reply.status),
                PENDING
            );
            assert_eq!(sys.seen.len(), 1, "nothing was submitted");
            // Reads do not wait.
            same.read_at(&mut sys, FILE, 0, 4).unwrap();
            sys.seen.truncate(1);

            // A re-send that settles nothing leaves it so.
            sys.refuse = Some(STATUS_EAGAIN);
            assert_eq!(
                write(&mut sys, &mut buffer, &writes, b"data"),
                Err(Error::WouldBlock)
            );
            assert!(writes.is_unsettled());
            let answers = [
                unknown as fn(&V2Header, &[u8]) -> std::vec::Vec<u8>,
                lost,
                |h, _| answered(h, V2Status::Corrupt, 0, &[]),
                |h, _| answered(h, V2Status::NotFound, 0, &[]),
                |h, _| answered(h, V2Status::Stale, 0, &[]),
                |h, _| answered(h, V2Status::NoSpace, 0, &[]),
                |h, _| answered(h, V2Status::Invalid, 0, &[]),
                |h, _| answered(h, V2Status::Unsupported, 0, &[]),
            ];
            for answer in answers {
                sys.answer = answer;
                let _ = write(&mut sys, &mut buffer, &writes, b"data");
                assert!(writes.is_unsettled());
                assert_eq!(write(&mut sys, &mut buffer, &writes, b"next"), PENDING);
            }

            // Another client on the same capability, with its own slice, may settle it.
            sys.answer = recorded;
            let mut same =
                StorageV2::with_write_counter(0x48, &mut buffer, 4096, 4096, &writes).unwrap();
            same.write_at(&mut sys, FILE, 0, b"data", u64::MAX).unwrap();
            assert!(!writes.is_unsettled());
            write(&mut sys, &mut buffer, &writes, b"next").unwrap();
            let mut sent = std::vec![1; 2 + answers.len()];
            sent.push(2);
            assert_eq!(sequences(&sys), sent);
        }
    }

    /// #550: a recorded failure settles a re-send, and so does a refusal whose latest recorded
    /// number shows that the write has no record.
    #[test]
    fn a_resend_is_settled_by_an_answer_that_proves_its_outcome() {
        type Answer = fn(&V2Header, &[u8]) -> std::vec::Vec<u8>;
        // Each answer, and the number of the write after it. The re-sent write has number 5.
        let answers: [(Answer, u64); 5] = [
            (|h, _| answered(h, V2Status::NotFound, 6, &[]), 6),
            (|h, _| answered(h, V2Status::Corrupt, 6, &[]), 6),
            // Applied, and its record did not fit the slice.
            (|h, _| answered(h, V2Status::TooLarge, 6, &[]), 6),
            // Another write has the number.
            (
                |h, _| answered(h, V2Status::SequenceUsed, 6, &5u64.to_le_bytes()),
                6,
            ),
            // A gap: the number was never recorded.
            (
                |h, _| answered(h, V2Status::Invalid, 0, &3u64.to_le_bytes()),
                4,
            ),
        ];
        for (index, (answer, next)) in answers.into_iter().enumerate() {
            let (mut sys, mut buffer) =
                v2_kernel(|h, _| answered(h, V2Status::SequenceUsed, 6, &4u64.to_le_bytes()));
            let writes = WriteCounter::new();
            write(&mut sys, &mut buffer, &writes, b"data").unwrap();
            sys.answer = unknown;
            write(&mut sys, &mut buffer, &writes, b"data").unwrap();
            sys.answer = answer;
            write(&mut sys, &mut buffer, &writes, b"data").unwrap();
            assert!(!writes.is_unsettled(), "answer {index}");
            sys.answer = recorded;
            write(&mut sys, &mut buffer, &writes, b"next").unwrap();
            assert_eq!(sequences(&sys), [1, 5, 5, next], "answer {index}");
        }
    }

    /// #550: a re-send's refusal whose latest recorded number does not show what became of the
    /// write leaves it unsettled; giving up lets the next write move the counter on.
    #[test]
    fn a_later_recorded_number_proves_nothing_about_a_resend() {
        type Answer = fn(&V2Header, &[u8]) -> std::vec::Vec<u8>;
        // The re-sent write has number 1.
        let answers: [Answer; 5] = [
            |h, _| answered(h, V2Status::SequenceUsed, 6, &7u64.to_le_bytes()),
            |h, _| answered(h, V2Status::SequenceUsed, 6, &2u64.to_le_bytes()),
            |h, _| answered(h, V2Status::SequenceUsed, 6, &[]),
            |h, _| answered(h, V2Status::Invalid, 0, &1u64.to_le_bytes()),
            |h, _| answered(h, V2Status::Invalid, 0, &7u64.to_le_bytes()),
        ];
        for (index, answer) in answers.into_iter().enumerate() {
            let (mut sys, mut buffer) = v2_kernel(unknown);
            let writes = WriteCounter::new();
            write(&mut sys, &mut buffer, &writes, b"data").unwrap();
            sys.answer = answer;
            write(&mut sys, &mut buffer, &writes, b"data").unwrap();
            assert!(writes.is_unsettled(), "answer {index}");
            assert_eq!(write(&mut sys, &mut buffer, &writes, b"next"), PENDING);

            writes.abandon_unsettled();
            sys.answer = |h, _| answered(h, V2Status::SequenceUsed, 6, &7u64.to_le_bytes());
            write(&mut sys, &mut buffer, &writes, b"next").unwrap();
            assert!(!writes.is_unsettled());
            sys.answer = recorded;
            write(&mut sys, &mut buffer, &writes, b"next").unwrap();
            assert_eq!(sequences(&sys), [1, 1, 1, 8], "answer {index}");
        }
    }

    /// #550: giving up lets another write out with the unsettled one's number, and changes
    /// nothing when nothing is unsettled.
    #[test]
    fn abandoning_keeps_the_number_for_the_next_write() {
        let (mut sys, mut buffer) = v2_kernel(recorded);
        let writes = WriteCounter::new();
        writes.abandon_unsettled();
        write(&mut sys, &mut buffer, &writes, b"a").unwrap();
        writes.abandon_unsettled();
        sys.answer = lost;
        assert!(write(&mut sys, &mut buffer, &writes, b"b").is_err());
        sys.answer = recorded;
        assert_eq!(write(&mut sys, &mut buffer, &writes, b"c"), PENDING);
        writes.abandon_unsettled();
        assert!(!writes.is_unsettled());
        // The abandoned write was recorded: this one did not run.
        sys.answer = |h, _| answered(h, V2Status::SequenceUsed, 6, &2u64.to_le_bytes());
        write(&mut sys, &mut buffer, &writes, b"c").unwrap();
        sys.answer = recorded;
        write(&mut sys, &mut buffer, &writes, b"c").unwrap();
        assert_eq!(sequences(&sys), [1, 2, 2, 3]);
    }

    /// #550: the numbers end at `u64::MAX`; they never start again.
    #[test]
    fn write_numbers_never_wrap() {
        let (mut sys, mut buffer) =
            v2_kernel(|h, _| answered(h, V2Status::SequenceUsed, 6, &(u64::MAX - 1).to_le_bytes()));
        let writes = WriteCounter::new();
        write(&mut sys, &mut buffer, &writes, b"a").unwrap();
        sys.answer = unknown;
        write(&mut sys, &mut buffer, &writes, b"last").unwrap();
        sys.answer = recorded;
        write(&mut sys, &mut buffer, &writes, b"last").unwrap();
        assert_eq!(sequences(&sys), [1, u64::MAX, u64::MAX]);
        assert_eq!(
            write(&mut sys, &mut buffer, &writes, b"b"),
            Err(Error::Gone)
        );
        assert_eq!(sys.seen.len(), 3, "nothing was submitted");
        assert!(!writes.is_unsettled());
    }

    /// #550: a slice with no room for the latest recorded number is refused with a counter only.
    #[test]
    fn a_counted_client_needs_room_for_the_latest_number() {
        let (_sys, mut buffer) = v2_kernel(recorded);
        let writes = WriteCounter::new();
        assert!(StorageV2::new(0x48, &mut buffer, 0, 39).is_ok());
        assert!(StorageV2::with_write_counter(0x48, &mut buffer, 0, 39, &writes).is_err());
        assert!(StorageV2::with_write_counter(0x48, &mut buffer, 0, 40, &writes).is_ok());
        assert!(StorageV2::with_write_counter(0x48, &mut buffer, 8160, 40, &writes).is_err());
    }
}
