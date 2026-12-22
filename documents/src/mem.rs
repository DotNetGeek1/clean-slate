//! An in-memory [`Store`] for host tests and the reference renders: a name table of up to
//! [`DIRECTORY_MAX_ENTRIES`] files, with failures that can be armed per operation, and files
//! from elsewhere in home that the person picks (#460), whose handles a picker restart revokes.

use alloc::vec::Vec;

use clean_slate_native_abi::directory::{validate_name, DirectoryTable, DIRECTORY_MAX_ENTRIES};
use clean_slate_native_abi::status::{
    STATUS_EACCES, STATUS_EEXIST, STATUS_EIO, STATUS_ENOENT, STATUS_ENOSPC,
};
use clean_slate_runtime::picker::PickedFile;
use clean_slate_runtime::Error;

use crate::store::{name_error, Store, SAVE_UNCONFIRMED};

/// Which call an armed failure hits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Table,
    Read,
    Write,
    Create,
    Rename,
    Delete,
    /// A picked file's read or write.
    Picked,
}

/// A file outside Documents a pick handed the app: its handle, whether the handle may write,
/// and its bytes.
struct Picked {
    handle: u64,
    writable: bool,
    bytes: Vec<u8>,
    revoked: bool,
    /// The app dropped its capability (#572).
    released: bool,
}

/// The first handle [`MemStore::pick`] mints.
const FIRST_PICK: u64 = 0x0004_0011;

#[derive(Default)]
pub struct MemStore {
    files: Vec<(Vec<u8>, Vec<u8>)>,
    fail: Vec<(Op, Error)>,
    /// Bytes of all files together a write may not pass (`ENOSPC`).
    budget: Option<usize>,
    pub writes: usize,
    picked: Vec<Picked>,
    /// The next picked write fails after this many bytes; `true` when the store's cleanup
    /// (truncate to empty) then works.
    partial: Option<(usize, bool)>,
    /// Files the store holds at most: a folder holds more than the 15 a name table shows
    /// (#509). `None` is [`DIRECTORY_MAX_ENTRIES`].
    capacity: Option<usize>,
    /// A delete is more than one request, as in a name table (#723): a refusal for space does
    /// not say that the file is kept.
    delete_in_steps: bool,
}

impl MemStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// A store holding `files`, in that slot order.
    pub fn with(files: &[(&str, &[u8])]) -> Self {
        let mut store = Self::new();
        for (name, bytes) in files {
            store.files.push((name.as_bytes().to_vec(), bytes.to_vec()));
        }
        store
    }

    /// The next `op` fails with `error`.
    pub fn fail_next(&mut self, op: Op, error: Error) {
        self.fail.push((op, error));
    }

    pub fn set_budget(&mut self, bytes: usize) {
        self.budget = Some(bytes);
    }

    /// The store holds up to `files` files, as a folder past the 15 the app lists does;
    /// [`Store::table`] still shows the first 15.
    pub fn set_capacity(&mut self, files: usize) {
        self.capacity = Some(files);
    }

    /// Whether a delete refused for space is known to keep the file (#723); it is, unless this
    /// says otherwise.
    pub fn set_delete_keeps_the_file(&mut self, known: bool) {
        self.delete_in_steps = !known;
    }

    fn full(&self) -> bool {
        self.files.len() >= self.capacity.unwrap_or(DIRECTORY_MAX_ENTRIES)
    }

    pub fn get(&self, name: &str) -> Option<&[u8]> {
        self.files
            .iter()
            .find(|(n, _)| n == name.as_bytes())
            .map(|(_, bytes)| bytes.as_slice())
    }

    pub fn names(&self) -> Vec<&[u8]> {
        self.files.iter().map(|(n, _)| n.as_slice()).collect()
    }

    fn armed(&mut self, op: Op) -> Result<(), Error> {
        match self.fail.iter().position(|(o, _)| *o == op) {
            Some(index) => Err(self.fail.remove(index).1),
            None => Ok(()),
        }
    }

    fn index(&self, name: &[u8]) -> Option<usize> {
        self.files.iter().position(|(n, _)| n == name)
    }

    /// The person picks `name` elsewhere in home holding `bytes`: to open (`writable` false,
    /// a read-only handle) or as a new file to save to (`writable` true). Returns what the
    /// picker's `PickerResult` carries.
    pub fn pick(&mut self, name: &str, bytes: &[u8], writable: bool) -> PickedFile {
        let handle = FIRST_PICK + self.picked.len() as u64;
        self.picked.push(Picked {
            handle,
            writable,
            bytes: bytes.to_vec(),
            revoked: false,
            released: false,
        });
        PickedFile::new(handle, (1 << 63) + handle, writable, name.as_bytes()).expect("a name")
    }

    /// The next picked write fails after `after` bytes are written. With `cleanup` the store
    /// then leaves the file empty, as [`crate::store::DocStore`] does (`EIO`); without it the
    /// part written stays, and the write says so ([`SAVE_UNCONFIRMED`]).
    pub fn fail_picked_write(&mut self, after: usize, cleanup: bool) {
        self.partial = Some((after, cleanup));
    }

    /// The picker restarted: every handle it minted is revoked.
    pub fn revoke_picks(&mut self) {
        for picked in &mut self.picked {
            picked.revoked = true;
        }
    }

    /// Whether the app dropped the picked file `file`'s capability (#572).
    pub fn released(&self, file: &PickedFile) -> bool {
        self.picked
            .iter()
            .any(|p| p.handle == file.handle && p.released)
    }

    /// The bytes of the picked file `file`.
    pub fn picked_bytes(&self, file: &PickedFile) -> Option<&[u8]> {
        self.picked
            .iter()
            .find(|p| p.handle == file.handle)
            .map(|p| p.bytes.as_slice())
    }

    /// The picked file `file` as `verified_file` would accept it: a live handle the app holds
    /// with the rights the pick says.
    fn verified(&mut self, file: &PickedFile) -> Result<&mut Picked, Error> {
        self.armed(Op::Picked)?;
        self.picked
            .iter_mut()
            .find(|p| {
                p.handle == file.handle && !p.revoked && !p.released && p.writable == file.writable
            })
            .ok_or(Error::Failed(STATUS_EACCES))
    }
}

impl Store for MemStore {
    fn table(&mut self) -> Result<DirectoryTable, Error> {
        self.armed(Op::Table)?;
        let mut table = DirectoryTable::empty();
        // A folder past the table's slots lists its first files, as `DocStore` does.
        for (slot, (name, bytes)) in self.files.iter().enumerate().take(DIRECTORY_MAX_ENTRIES) {
            table.create_at(slot, name).map_err(name_error)?;
            if let Some(entry) = table.entry_mut(slot) {
                entry.len = bytes.len() as u32;
            }
        }
        Ok(table)
    }

    fn read(&mut self, name: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        self.armed(Op::Read)?;
        let index = self.index(name).ok_or(Error::Failed(STATUS_ENOENT))?;
        let bytes = &self.files[index].1;
        let n = bytes.len().min(out.len());
        out[..n].copy_from_slice(&bytes[..n]);
        Ok(n)
    }

    fn write(&mut self, name: &[u8], data: &[u8]) -> Result<(), Error> {
        self.armed(Op::Write)?;
        let others: usize = self
            .files
            .iter()
            .filter(|(n, _)| n != name)
            .map(|(_, b)| b.len())
            .sum();
        if self
            .budget
            .is_some_and(|budget| others + data.len() > budget)
        {
            return Err(Error::Failed(STATUS_ENOSPC));
        }
        match self.index(name) {
            Some(index) => self.files[index].1 = data.to_vec(),
            None => {
                validate_name(name).map_err(name_error)?;
                if self.full() {
                    return Err(Error::Failed(STATUS_ENOSPC));
                }
                self.files.push((name.to_vec(), data.to_vec()));
            }
        }
        self.writes += 1;
        Ok(())
    }

    fn create(&mut self, name: &[u8]) -> Result<(), Error> {
        self.armed(Op::Create)?;
        validate_name(name).map_err(name_error)?;
        if self.index(name).is_some() {
            return Err(Error::Failed(STATUS_EEXIST));
        }
        if self.full() {
            return Err(Error::Failed(STATUS_ENOSPC));
        }
        self.files.push((name.to_vec(), Vec::new()));
        Ok(())
    }

    fn rename(&mut self, from: &[u8], to: &[u8]) -> Result<(), Error> {
        self.armed(Op::Rename)?;
        validate_name(to).map_err(name_error)?;
        let index = self.index(from).ok_or(Error::Failed(STATUS_ENOENT))?;
        if from != to && self.index(to).is_some() {
            return Err(Error::Failed(STATUS_EEXIST));
        }
        self.files[index].0 = to.to_vec();
        Ok(())
    }

    fn delete(&mut self, name: &[u8]) -> Result<(), Error> {
        self.armed(Op::Delete)?;
        let index = self.index(name).ok_or(Error::Failed(STATUS_ENOENT))?;
        self.files.remove(index);
        Ok(())
    }

    fn delete_refused_for_space_keeps_the_file(&self) -> bool {
        !self.delete_in_steps
    }

    fn read_picked(&mut self, file: &PickedFile, out: &mut [u8]) -> Result<usize, Error> {
        let bytes = &self.verified(file)?.bytes;
        let n = bytes.len().min(out.len());
        out[..n].copy_from_slice(&bytes[..n]);
        Ok(n)
    }

    fn write_picked(&mut self, file: &PickedFile, data: &[u8]) -> Result<(), Error> {
        let partial = self.partial.take();
        let picked = self.verified(file)?;
        if !picked.writable {
            return Err(Error::Failed(STATUS_EACCES));
        }
        if let Some((after, cleanup)) = partial {
            picked.bytes = data[..after.min(data.len())].to_vec();
            if cleanup {
                picked.bytes.clear();
                return Err(Error::Failed(STATUS_EIO));
            }
            return Err(SAVE_UNCONFIRMED);
        }
        picked.bytes = data.to_vec();
        Ok(())
    }

    /// As `runtime::picker::release`: a handle in `in_use` is refused, and either rights a
    /// pick mints are accepted, whatever `file.writable` says.
    fn release_picked(&mut self, file: &PickedFile, in_use: &[u64]) -> Result<(), Error> {
        self.armed(Op::Picked)?;
        if in_use.contains(&file.handle) {
            return Err(Error::Failed(STATUS_EACCES));
        }
        let picked = self
            .picked
            .iter_mut()
            .find(|p| p.handle == file.handle && !p.revoked && !p.released)
            .ok_or(Error::Failed(STATUS_EACCES))?;
        picked.released = true;
        Ok(())
    }
}
