//! [`Files`] over the runtime: listings through the picker's folder capability, and the
//! kernel's pick (`clean_slate_runtime::picker::grant`).

use alloc::vec::Vec;

use clean_slate_graphics::protocol::picker::PickMode;
use clean_slate_native_abi::object::FolderRecord;
use clean_slate_runtime::storage::Folder;
use clean_slate_runtime::Syscalls;

use crate::session::{Files, HostError};
use crate::state::MAX_ENTRIES;

/// The picker's storage: its folder capability `handle`, naming folder `root`.
pub struct RuntimeFiles<S: Syscalls> {
    sys: S,
    root: Folder,
}

impl<S: Syscalls> RuntimeFiles<S> {
    /// Files reached through the capability `handle` on folder `root`.
    pub const fn new(sys: S, handle: u64, root: u64) -> Self {
        Self {
            sys,
            root: Folder::new(handle, root),
        }
    }
}

impl<S: Syscalls> Files for RuntimeFiles<S> {
    fn list(&mut self, folder: u64, out: &mut Vec<FolderRecord>) -> Result<(), HostError> {
        let folder = Folder::new(self.root.handle(), folder);
        let mut entries = folder.entries();
        while let Some(record) = entries.next(&mut self.sys) {
            out.push(record?);
            if out.len() >= MAX_ENTRIES {
                break;
            }
        }
        Ok(())
    }

    fn grant(
        &mut self,
        folder: u64,
        name: &[u8],
        mode: PickMode,
    ) -> Result<(u64, FolderRecord), HostError> {
        clean_slate_runtime::picker::grant(&mut self.sys, self.root, folder, name, mode)
    }
}
