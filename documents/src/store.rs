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
//!
//! **A failed write leaves the file as it was (#573).** The store has one commit point: a
//! `COMMIT` makes every staged change durable, other holders' too, and it has no way to drop
//! one object's staged bytes. So a write that stages part of a file and then fails would be
//! made durable by the next commit, anyone's. [`DocStore`] therefore never stages a byte into
//! the file it replaces:
//!
//! - In a folder, [`Store::write`] creates a file of its own, [`SAVE_TEMP`], beside the file,
//!   sets its length and writes the new bytes to it, then renames it over the file, which the
//!   store does as one change committed before it completes. The storage service keeps that
//!   name the Documents app's alone (`store::access::documents_save_rule`): nobody else can
//!   make, write, remove or rename onto it, so the file renamed over the one saved holds
//!   exactly the bytes written. Until the rename the file saved is untouched, staged or
//!   durable, so no later commit can change it; a failure before it removes the temporary
//!   file. If the rename itself fails, the store looks the file's name up: the temporary
//!   file's id there means the rename was staged and only its commit failed, so it commits
//!   once more, and when that fails too it says so ([`SAVE_UNCONFIRMED`]: the file is then
//!   exactly the new bytes or exactly as it was, decided by the next commit or a storage
//!   restart); the temporary file still under its own name means the rename never happened,
//!   so it is removed and the error returned; anything else is an error, never a save. Two
//!   commits: the create and the rename. In a rescue it is not removed once it holds the whole
//!   text, which the app is about to lose: it is committed, and the next start shows it to the
//!   person ([`SAVE_KEPT`], #823).
//! - In a name table (the app's own state directory), `storage::Directory::replace` writes the
//!   bytes into a free slot, which no name reaches, and names it in one table write and one
//!   commit.
//!
//! A picked file (Save copy) is reached only through its own capability, so it cannot be
//! written beside and renamed; see [`Store::write_picked`].
//!
//! **Few, large writes (#823).** With a shared buffer ([`DocStore::use_large_writes`]) a file's
//! bytes go to storage 128 KiB a request in place of 512 bytes: a save of 1 MiB is 13 requests,
//! not 2,053. In a rescue, when the app is being stopped or has lost its window
//! ([`DocStore::stop_by`]), a request the busy queue refuses is sent again until shortly before
//! the app's deadline (see [`crate::stop`]).

use alloc::vec::Vec;

use clean_slate_native_abi::directory::is_folder_directory;
use clean_slate_native_abi::directory::{
    validate_name, DirectoryError, DirectoryTable, DIRECTORY_MAX_ENTRY_BYTES, DIRECTORY_NAME_MAX,
};
use clean_slate_native_abi::object::{FolderRecord, OBJECT_MAX_BUFFER_PAYLOAD_BYTES};
use clean_slate_native_abi::status::{
    Status, STATUS_EACCES, STATUS_EEXIST, STATUS_EFBIG, STATUS_EINVAL, STATUS_EIO,
    STATUS_ENAMETOOLONG, STATUS_ENOENT, STATUS_ENOSPC,
};
use core::fmt::Write;

use clean_slate_graphics::protocol::picker::PICKED_NAME_MAX;
use clean_slate_runtime::buffer::SharedBuffer;
use clean_slate_runtime::picker::{verified_file, PickedFile};
use clean_slate_runtime::port::WorkSet;
use clean_slate_runtime::storage::{Directory, Folder, Object, Replaced};
use clean_slate_runtime::{clock, Error, Syscalls};

use crate::stop::{Step, StopCalls, REFUSAL_MARGIN_NS};

/// The file a save writes before it replaces the one it saves (#573), beside it in the
/// Documents folder. Documents never lists it, and never makes or renames a file of its own to
/// this name; the storage service lets no one else touch it. A file of this name found when
/// Documents starts or at a save is moved aside, never deleted (#622): see
/// [`DocStore::recover_leftover`].
pub const SAVE_TEMP: &[u8] = clean_slate_native_abi::directory::DOCUMENTS_SAVE_TEMP_NAME;

/// Where a [`SAVE_TEMP`] found in the folder is moved to (#622), the first name here that is
/// free. Each is 27 bytes at most; the names are visible in the Documents list.
const RECOVERED: [&str; 9] = [
    "recovered-save",
    "recovered-save-2",
    "recovered-save-3",
    "recovered-save-4",
    "recovered-save-5",
    "recovered-save-6",
    "recovered-save-7",
    "recovered-save-8",
    "recovered-save-9",
];

/// A write whose outcome is not known yet (#573): its last commit failed, and so did the one
/// tried after it. What it staged stays staged, so the store's next commit (anyone's) makes it
/// durable, unless the storage service restarts first. For [`Store::write`] the file is then
/// exactly the new bytes or exactly as it was; for [`Store::write_picked`] it may hold part of
/// them.
pub const SAVE_UNCONFIRMED: Error = Error::Failed(Status::Pending.raw());

/// A rescue save, at a stop or a lost window, that could not give the text its name (#823): the
/// whole text is durable in [`SAVE_TEMP`], and the next start moves it to a name of
/// [`RECOVERED`]. The name saved is as it was. 0 is no status, so nothing else fails so. When a crash of the storage
/// service lost staged text of the save, the commit fails (#826): the save then fails with the
/// rename's error, and is never this.
pub const SAVE_KEPT: Error = Error::Failed(0);

/// What the app needs from its folder. Every call reads the folder afresh: the native shell
/// can change it too.
pub trait Store {
    /// The folder's name table as last committed.
    fn table(&mut self) -> Result<DirectoryTable, Error>;
    /// Reads `name` from its start into `out`; returns the bytes read.
    fn read(&mut self, name: &[u8], out: &mut [u8]) -> Result<usize, Error>;
    /// Replaces `name`'s bytes with `data` (creating it when missing) and commits. An error
    /// leaves `name` exactly as it was, staged and durable, whatever is committed later (#573);
    /// except [`SAVE_UNCONFIRMED`], after which it is either as it was or exactly `data`.
    /// [`SAVE_KEPT`], in a rescue only: `name` is as it was, and `data` is kept elsewhere.
    fn write(&mut self, name: &[u8], data: &[u8]) -> Result<(), Error>;
    /// Creates an empty `name`; `EEXIST` when there is one.
    fn create(&mut self, name: &[u8]) -> Result<(), Error>;
    /// Renames `from` to `to`; `EEXIST` when `to` is taken.
    fn rename(&mut self, from: &[u8], to: &[u8]) -> Result<(), Error>;
    /// Removes `name`.
    fn delete(&mut self, name: &[u8]) -> Result<(), Error>;
    /// Whether an `ENOSPC` from [`Self::delete`] means the file is kept as it was (#723). It
    /// does when a delete is one request, which the store refuses for space whole; not when a
    /// delete stages more than one change.
    fn delete_refused_for_space_keeps_the_file(&self) -> bool {
        false
    }
    /// Reads the picked `file` from its start into `out`; returns the bytes read. `EACCES`
    /// when its handle is not a picked file's capability in the app's table (never was, or
    /// revoked since: the picker restarted).
    fn read_picked(&mut self, file: &PickedFile, out: &mut [u8]) -> Result<usize, Error>;
    /// Writes `data` to the picked `file`, a new empty file the person named (a save pick),
    /// and commits. `EACCES` for a file picked to open (its handle is read-only) and as for
    /// [`Self::read_picked`]. The file's whole length is reserved first, in one request the
    /// store takes whole or not at all, so running out of space stages nothing. On any later
    /// failure (an I/O error, a revoked handle) the store empties the file again and commits
    /// that, so the file is left empty as it was; when that cleanup fails too it is
    /// [`SAVE_UNCONFIRMED`]: part of `data` may stay staged and become durable at the store's
    /// next commit. Between such a failure and the cleanup, another holder's commit can make
    /// the part written durable until the cleanup commits; a crash in that moment leaves it.
    /// That window is there with no failure too: from the reservation (the file zero-filled to
    /// its whole length) to the final commit, another holder's commit makes the file as written
    /// so far durable, zeros past it, and a crash then leaves it so; the final commit (or the
    /// cleanup) settles it.
    fn write_picked(&mut self, file: &PickedFile, data: &[u8]) -> Result<(), Error>;
    /// Drops the picked `file`'s capability from the app's table (#572): a late answer's file,
    /// which the app does not use. `EACCES`, and nothing dropped, when its handle is one of
    /// `in_use` (the picked and handed-over files the app uses) or is not a picked file's
    /// capability in the app's table (`runtime::picker::release`).
    fn release_picked(&mut self, file: &PickedFile, in_use: &[u64]) -> Result<(), Error>;
    /// Whether the last [`Self::write`] was refused for space while it wrote the second copy a
    /// save needs, over a file that already held bytes (#573): only then does the space the
    /// old file takes explain the refusal.
    fn needed_room_for_a_copy(&self) -> bool {
        false
    }
}

/// The store over a directory capability: a folder directory's, or a name table's.
pub struct DocStore<S: Syscalls> {
    sys: StopCalls<S>,
    dir: Directory,
    /// The folder `dir`'s capability names, when it is a folder directory (#509).
    folder: Option<Folder>,
    /// [`Store::needed_room_for_a_copy`] for the last write.
    copy_refused: bool,
    /// Whether to write through a shared buffer, and the buffer, when there was one to have.
    large_writes: bool,
    buffer: Option<SharedBuffer>,
}

impl<S: Syscalls> DocStore<S> {
    pub fn new(sys: S, dir: Directory) -> Self {
        let folder = is_folder_directory(dir.id()).then(|| Folder::new(dir.handle(), dir.id()));
        Self {
            sys: StopCalls::new(sys),
            dir,
            folder,
            copy_refused: false,
            large_writes: false,
            buffer: None,
        }
    }

    /// Writes files through a shared buffer of 128 KiB from now on (#823). It is allocated here,
    /// since there may be none to have in a rescue. Without one, files are written 512 bytes at a
    /// time as before, and the next write asks for one again.
    pub fn use_large_writes(&mut self) {
        self.large_writes = true;
        self.ask_for_buffer();
    }

    fn ask_for_buffer(&mut self) {
        if self.large_writes && self.buffer.is_none() {
            self.buffer =
                SharedBuffer::allocate(&mut self.sys, OBJECT_MAX_BUFFER_PAYLOAD_BYTES).ok();
        }
    }

    /// A rescue begins, and the app ends at `deadline_ns`: the time `process::stop_requested`
    /// gives at a stop, or the app's own at a lost window; `None` when it is not known. A request
    /// the busy storage queue refuses is sent again from now on, asleep on `idle_bit` of `work` in
    /// between, a bit nothing sets (#823). False when too little time is left for that, or the
    /// time is not known; a refusal is then an error at once, as before a rescue. Either way, a
    /// whole text that cannot be given its name is kept ([`SAVE_KEPT`]).
    pub fn stop_by(&mut self, deadline_ns: Option<u64>, work: WorkSet, idle_bit: u32) -> bool {
        self.sys.stop_by(deadline_ns, work, idle_bit)
    }

    /// The deadline [`Self::stop_by`] is given next is the app's own, at the loss of its window,
    /// and no stop's: should a stop be asked for before the save ends, its deadline counts from
    /// then on when it is the earlier one (#823).
    pub fn heed_stop(&mut self) {
        self.sys.heeds_stop = true;
    }

    /// Whether there is time in the rescue under way to make a failed save once more: as much as
    /// [`Self::take_old_refusal`] asks for, a stop asked for meanwhile counted.
    pub fn time_for_another_try(&mut self) -> bool {
        self.sys.has_left(REFUSAL_MARGIN_NS)
    }

    /// Takes the error the kernel may still owe the app for an earlier crash of the storage
    /// service (#826), so that the rescue that follows is not refused for it: one commit, whose
    /// answer is ignored. Called with a text to rescue, before [`Self::stop_by`]; it does
    /// nothing when too little time is left (`stop::REFUSAL_MARGIN_NS`) or the time is not known.
    pub fn take_old_refusal(&mut self, deadline_ns: Option<u64>) {
        let in_time = deadline_ns.is_some_and(|deadline_ns| {
            clock::monotonic(&mut self.sys)
                .is_ok_and(|now| now < deadline_ns.saturating_sub(REFUSAL_MARGIN_NS))
        });
        if in_time {
            let _ = self.dir.commit(&mut self.sys);
        }
    }

    /// Stages `data` from the start of `object`.
    fn write_data(&mut self, object: Object, data: &[u8]) -> Result<(), Error> {
        self.ask_for_buffer();
        let Some(buffer) = &mut self.buffer else {
            return object.write_at(&mut self.sys, 0, data);
        };
        let mut offset = 0;
        for piece in data.chunks(buffer.len()) {
            let len = piece.len() as u64;
            buffer.bytes()[..piece.len()].copy_from_slice(piece);
            object.write_from(&mut self.sys, offset, buffer.handle(), 0, len)?;
            offset += len;
        }
        Ok(())
    }

    /// Moves a file of [`SAVE_TEMP`]'s name found in the folder when Documents starts aside, to
    /// a name a person can see (#622). Returns the name used, or `None` when there was no such
    /// file. The file is no save's by its name alone: the storage service keeps the name for
    /// Documents, but an image made before it was reserved can hold a user's file there, so it
    /// is never deleted here. The leftover of a crashed save is kept too, for the person to
    /// see.
    pub fn recover_leftover(&mut self) -> Result<Option<&'static str>, Error> {
        let Some(folder) = self.folder else {
            return Ok(None);
        };
        self.move_temp_aside(folder)
    }

    pub fn sys(&self) -> &S {
        &self.sys.sys
    }

    pub fn sys_mut(&mut self) -> &mut S {
        &mut self.sys.sys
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

    /// Moves a file named [`SAVE_TEMP`] in `folder` aside (#622) to the first free name of
    /// [`RECOVERED`], and returns that name; `None` when there is no such file. A name is free
    /// when lookup gives `ENOENT` for it, and the rename only ever goes to a free name: the
    /// folder's rename replaces a file it finds at its target. `EEXIST` when all are taken; the
    /// file then stays where it is.
    fn move_temp_aside(&mut self, folder: Folder) -> Result<Option<&'static str>, Error> {
        match self.file(folder, SAVE_TEMP) {
            Ok(_) => {}
            Err(Error::Failed(STATUS_ENOENT)) => return Ok(None),
            Err(error) => return Err(error),
        }
        for name in RECOVERED {
            match folder.lookup(&mut self.sys, name.as_bytes()) {
                Ok(_) => {}
                Err(Error::Failed(STATUS_ENOENT)) => {
                    folder.rename(&mut self.sys, SAVE_TEMP, folder, name.as_bytes())?;
                    return Ok(Some(name));
                }
                Err(error) => return Err(error),
            }
        }
        Err(Error::Failed(STATUS_EEXIST))
    }

    /// [`Store::write`] in a folder (#573): `data` goes to a new [`SAVE_TEMP`] beside `name`,
    /// set to `data`'s length, whose rename over `name` is the one change that touches it. A
    /// file of [`SAVE_TEMP`]'s name already there is moved aside first (#622), never deleted;
    /// when that fails, the save fails with its error and nothing changes.
    fn write_in_folder(&mut self, folder: Folder, name: &[u8], data: &[u8]) -> Result<(), Error> {
        self.sys.step = Step::Write;
        self.move_temp_aside(folder)?;
        let old_len = match folder.lookup(&mut self.sys, name) {
            Ok(record) => record.len,
            Err(_) => 0,
        };
        let temp = folder.create_file(&mut self.sys, SAVE_TEMP)?;
        let object = folder.file(&temp);
        let written = object
            .truncate(&mut self.sys, data.len() as u64)
            .and_then(|()| self.write_data(object, data));
        if let Err(error) = written {
            self.copy_refused = error == Error::Failed(STATUS_ENOSPC) && old_len > 0;
            let _ = self.remove_temp(folder, temp.id);
            return Err(error);
        }
        self.sys.step = Step::Rename;
        let Err(error) = folder.rename(&mut self.sys, SAVE_TEMP, folder, name) else {
            return Ok(());
        };
        self.sys.step = Step::Cleanup;
        // Which way the rename went, by the temporary file's id: under the name saved, the
        // rename was staged and only its commit failed; under its own name, it never happened.
        // A rename the busy queue refused was never queued: no need to ask.
        if error != Error::WouldBlock {
            match folder.lookup(&mut self.sys, name) {
                Ok(record) if record.id == temp.id => {
                    return folder.commit(&mut self.sys).map_err(|_| SAVE_UNCONFIRMED);
                }
                Ok(_) | Err(Error::Failed(STATUS_ENOENT)) => {}
                Err(_) => return Err(SAVE_UNCONFIRMED),
            }
        }
        if self.sys.stopping {
            // The app ends, and the temporary file holds the whole text, perhaps its only copy.
            // When this commit fails the file stays all the same: the next commit, anyone's,
            // makes the text durable.
            folder.commit(&mut self.sys).map_err(|_| error)?;
            return Err(SAVE_KEPT);
        }
        let _ = self.remove_temp(folder, temp.id);
        Err(error)
    }

    /// Removes [`SAVE_TEMP`] when it is still the file `id` this save made.
    fn remove_temp(&mut self, folder: Folder, id: u64) -> Result<(), Error> {
        self.sys.step = Step::Cleanup;
        match folder.lookup(&mut self.sys, SAVE_TEMP) {
            Ok(record) if record.id == id => folder.remove(&mut self.sys, SAVE_TEMP),
            Ok(_) | Err(_) => Ok(()),
        }
    }

    /// [`Store::write`] in a name table (the app's state directory, #464): one
    /// `Directory::replace`, which changes no name until its one commit. When only that commit
    /// failed, the new table is staged: commit once more, and say it is unconfirmed when that
    /// fails too.
    fn write_in_table(&mut self, name: &[u8], data: &[u8]) -> Result<(), Error> {
        match self.dir.replace(&mut self.sys, name, data) {
            Ok(()) => Ok(()),
            Err(Replaced::Unchanged(error)) => Err(error),
            Err(Replaced::Staged(_)) => {
                self.dir.commit(&mut self.sys).map_err(|_| SAVE_UNCONFIRMED)
            }
        }
    }
}

/// `EINVAL` for the name a save writes to first: no file of Documents' is named so.
fn not_reserved(name: &[u8]) -> Result<(), Error> {
    if name == SAVE_TEMP {
        return Err(Error::Failed(STATUS_EINVAL));
    }
    Ok(())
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
            if entry.is_folder()
                || validate_name(entry.name()).is_err()
                || entry.name() == SAVE_TEMP
            {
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
        not_reserved(name)?;
        self.copy_refused = false;
        match self.folder {
            Some(folder) => self.write_in_folder(folder, name, data),
            None => self.write_in_table(name, data),
        }
    }

    fn create(&mut self, name: &[u8]) -> Result<(), Error> {
        validate_name(name).map_err(name_error)?;
        not_reserved(name)?;
        self.sys.step = Step::Write;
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
        not_reserved(to)?;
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
        // At a stop, a delete only removes the empty file made for a rescue save that failed for
        // certain (`App::stop`, #822).
        self.sys.step = Step::Cleanup;
        if let Some(folder) = self.folder {
            self.file(folder, name)?;
            return folder.remove(&mut self.sys, name);
        }
        self.dir.unlink(&mut self.sys, name)
    }

    /// A folder's remove is one request, committed before it completes: "no space" is a refusal
    /// that staged nothing (a busy queue is `WouldBlock`, a failed commit `EIO`). A name table's
    /// is not: the file's bytes are emptied before the table is written.
    fn delete_refused_for_space_keeps_the_file(&self) -> bool {
        self.folder.is_some()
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
        // The whole length first, in one request: out of space, it stages nothing. The writes
        // after it then grow nothing, so space cannot fail them.
        object.truncate(&mut self.sys, data.len() as u64)?;
        let written = self
            .write_data(object, data)
            .and_then(|()| object.commit(&mut self.sys));
        let Err(error) = written else {
            return Ok(());
        };
        // What was staged would be made durable by the store's next commit, anyone's (the
        // store has one commit point, and no way to drop one file's staged bytes): leave the
        // file empty again, as the pick made it.
        object
            .truncate(&mut self.sys, 0)
            .and_then(|()| object.commit(&mut self.sys))
            .map_err(|_| SAVE_UNCONFIRMED)?;
        Err(error)
    }

    fn release_picked(&mut self, file: &PickedFile, in_use: &[u64]) -> Result<(), Error> {
        clean_slate_runtime::picker::release(&mut self.sys, file, in_use)
    }

    fn needed_room_for_a_copy(&self) -> bool {
        self.copy_refused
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
        error if error == SAVE_UNCONFIRMED => {
            "storage did not confirm it; the file has its old text or all of the new"
        }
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
        // #665: the kernel's request queue had no slot (other apps hold them): nothing changed.
        Error::WouldBlock => "storage is busy; try again",
        _ => "storage refused",
    }
}

/// The notice for a delete the store refused for space, the file kept (#723).
pub const DELETE_NO_SPACE: &str =
    "Not enough free space to complete deletion. The file has been kept.";

/// A short reason for the status line about a picked file. A handle the app's table no longer
/// holds was revoked when the picker restarted (or never was a pick): the person picks again.
pub fn describe_picked(error: Error) -> &'static str {
    match error {
        error if error == SAVE_UNCONFIRMED => "storage did not confirm it",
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
