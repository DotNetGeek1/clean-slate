//! An in-memory [`Store`] for host tests and the reference renders: a name table of up to
//! [`DIRECTORY_MAX_ENTRIES`] files, with failures that can be armed per operation.

use alloc::vec::Vec;

use clean_slate_native_abi::directory::{validate_name, DirectoryTable, DIRECTORY_MAX_ENTRIES};
use clean_slate_native_abi::status::{STATUS_EEXIST, STATUS_ENOENT, STATUS_ENOSPC};
use clean_slate_runtime::Error;

use crate::store::{name_error, Store};

/// Which call an armed failure hits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Table,
    Read,
    Write,
    Create,
    Rename,
    Delete,
}

#[derive(Default)]
pub struct MemStore {
    files: Vec<(Vec<u8>, Vec<u8>)>,
    fail: Vec<(Op, Error)>,
    /// Bytes of all files together a write may not pass (`ENOSPC`).
    budget: Option<usize>,
    pub writes: usize,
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
}

impl Store for MemStore {
    fn table(&mut self) -> Result<DirectoryTable, Error> {
        self.armed(Op::Table)?;
        let mut table = DirectoryTable::empty();
        for (slot, (name, bytes)) in self.files.iter().enumerate() {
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
                if self.files.len() == DIRECTORY_MAX_ENTRIES {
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
        if self.files.len() == DIRECTORY_MAX_ENTRIES {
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
}
