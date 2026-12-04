//! #460: `DocStore` reaches a picked file only through a handle `runtime::picker::verified_file`
//! accepts, over the runtime's fake object store. The fake kernel has no capability listing, so
//! [`Picks`] answers that one call as the kernel does and passes every other call through.

use clean_slate_capability::syscall_abi::{
    CAP_REVOKE_OP_DROP, SYSCALL_NR_CAP_DELEGATE, SYSCALL_NR_CAP_REVOKE,
};
use clean_slate_capability::{ResourceClass, Rights};
use clean_slate_documents::store::{DocStore, Store};
use clean_slate_native_abi::directory::DOCUMENTS_DIRECTORY_ID;
use clean_slate_native_abi::picker::CAPABILITY_LIST_OP;
use clean_slate_native_abi::status::STATUS_EACCES;
use clean_slate_runtime::fake::FakeKernel;
use clean_slate_runtime::picker::PickedFile;
use clean_slate_runtime::storage::{Directory, Object};
use clean_slate_runtime::{Error, Syscalls};

const DOCS: u64 = 0x48;
const OPENED: u64 = 0x0004_0011;
const SAVED: u64 = 0x0004_0012;
const OPENED_ID: u64 = (1 << 63) + 9;
const SAVED_ID: u64 = (1 << 63) + 10;

/// The fake kernel, with the app's capability table as `CAPABILITY_LIST_OP` lists it:
/// `(handle, class, rights, depth)`.
struct Picks {
    kernel: FakeKernel,
    table: Vec<[u64; 4]>,
    /// Handles the app dropped (#572).
    dropped: Vec<u64>,
}

impl Syscalls for Picks {
    fn syscall(&mut self, nr: u64, args: [u64; 6]) -> u64 {
        // #572: the app drops a capability of its own.
        if nr == SYSCALL_NR_CAP_REVOKE && args[0] == CAP_REVOKE_OP_DROP {
            self.dropped.push(args[1]);
            self.table.retain(|row| row[0] != args[1]);
            return 0;
        }
        if nr != SYSCALL_NR_CAP_DELEGATE || args[0] != CAPABILITY_LIST_OP {
            return self.kernel.syscall(nr, args);
        }
        let cursor = args[1] as usize;
        let Some(entry) = self.table.get(cursor) else {
            return 0;
        };
        // SAFETY: `verified_file` passes a live buffer of four `u64`.
        let out = unsafe { core::slice::from_raw_parts_mut(args[2] as *mut u64, 4) };
        out.copy_from_slice(entry);
        cursor as u64 + 1
    }
}

fn object_row(handle: u64, rights: Rights, depth: u64) -> [u64; 4] {
    [
        handle,
        u64::from(ResourceClass::PersistentObject.as_u8()),
        u64::from(rights.bits()),
        depth,
    ]
}

/// Documents over its folder, holding a file picked to open (`a.txt`, "elsewhere\n") and one
/// picked to save (a new, empty file).
fn store() -> DocStore<Picks> {
    let mut kernel = FakeKernel::new();
    kernel.grant_directory(DOCS, DOCUMENTS_DIRECTORY_ID);
    // The file elsewhere in home exists before the pick.
    kernel.grant_object(OPENED, OPENED_ID, true);
    let file = Object::new(OPENED, OPENED_ID);
    file.write_at(&mut kernel, 0, b"elsewhere\n").unwrap();
    file.commit(&mut kernel).unwrap();
    // What the pick minted: read-only for the open, read-write for the save.
    kernel.grant_object(OPENED, OPENED_ID, false);
    kernel.grant_object(SAVED, SAVED_ID, true);
    let directory = Rights::READ.union(Rights::WRITE).union(Rights::DIRECTORY);
    let table = vec![
        object_row(DOCS, directory, 0),
        object_row(OPENED, Rights::READ, 1),
        object_row(SAVED, Rights::READ.union(Rights::WRITE), 1),
    ];
    DocStore::new(
        Picks {
            kernel,
            table,
            dropped: Vec::new(),
        },
        Directory::new(DOCS, DOCUMENTS_DIRECTORY_ID),
    )
}

fn opened() -> PickedFile {
    PickedFile::new(OPENED, OPENED_ID, false, b"a.txt").unwrap()
}

fn saved() -> PickedFile {
    PickedFile::new(SAVED, SAVED_ID, true, b"copy.txt").unwrap()
}

#[test]
fn a_picked_file_is_read_and_a_copy_written_and_committed() {
    let mut store = store();
    let mut out = [0u8; 32];
    assert_eq!(store.read_picked(&opened(), &mut out), Ok(10));
    assert_eq!(&out[..10], b"elsewhere\n");
    store.write_picked(&saved(), b"a copy\n").unwrap();
    assert_eq!(
        store.sys().kernel.object_committed(SAVED_ID),
        Some(&b"a copy\n"[..])
    );
    // Neither reached Documents.
    assert!(store.table().unwrap().live_count() == 0);
}

#[test]
fn a_file_picked_to_open_is_never_written() {
    let mut store = store();
    let before = store.sys().kernel.object_requests().len();
    assert_eq!(
        store.write_picked(&opened(), b"x"),
        Err(Error::Failed(STATUS_EACCES))
    );
    assert_eq!(
        store.sys().kernel.object_requests().len(),
        before,
        "refused before any request"
    );
    // A pick that claims to be a save is checked against the table's read-only rights.
    let claimed = PickedFile::new(OPENED, OPENED_ID, true, b"a.txt").unwrap();
    assert_eq!(
        store.write_picked(&claimed, b"x"),
        Err(Error::Failed(STATUS_EACCES))
    );
    assert_eq!(
        store.sys().kernel.object_committed(OPENED_ID),
        Some(&b"elsewhere\n"[..])
    );
}

/// The store has one commit point, so bytes a failed copy staged would be made durable by
/// the next commit, anyone's: the store leaves the file empty instead.
#[test]
fn a_copy_that_fails_partway_is_left_empty_not_partial() {
    let mut store = store();
    // Room for the first 512-byte request and not the second.
    store.sys_mut().kernel.set_object_budget(600);
    let text = vec![b'x'; 2000];
    assert!(store.write_picked(&saved(), &text).is_err());
    let kernel = &store.sys().kernel;
    assert_eq!(kernel.object_staged(SAVED_ID).map(<[u8]>::len), Some(0));
    assert_eq!(kernel.object_committed(SAVED_ID).map(<[u8]>::len), Some(0));
}

#[test]
fn a_revoked_or_wrong_handle_is_refused() {
    let mut store = store();
    // The picker restarted: its grants are gone from the app's table.
    store.sys_mut().table.truncate(1);
    let mut out = [0u8; 8];
    assert_eq!(
        store.read_picked(&opened(), &mut out),
        Err(Error::Failed(STATUS_EACCES))
    );
    assert_eq!(
        store.write_picked(&saved(), b"x"),
        Err(Error::Failed(STATUS_EACCES))
    );
    // The Documents folder's own handle is never taken for a picked file.
    let docs = PickedFile::new(DOCS, OPENED_ID, false, b"a.txt").unwrap();
    assert_eq!(
        store.read_picked(&docs, &mut out),
        Err(Error::Failed(STATUS_EACCES))
    );
}

/// #572: a late answer's file is released: its capability is dropped from the app's table, and
/// only a picked file's; the Documents folder's own handle is never dropped for one.
#[test]
fn a_released_pick_is_dropped_and_nothing_else_is() {
    let mut store = store();
    // #572 L1: a handle the app names in use is never dropped.
    assert_eq!(
        store.release_picked(&opened(), &[OPENED]),
        Err(Error::Failed(STATUS_EACCES))
    );
    assert!(store.sys().dropped.is_empty());
    // #572 L2: a save pick's capability is dropped though the answer calls it read only.
    let claimed = PickedFile::new(SAVED, SAVED_ID, false, b"copy.txt").unwrap();
    store.release_picked(&claimed, &[OPENED]).unwrap();
    assert_eq!(store.sys().dropped, [SAVED]);
    assert_eq!(
        store.write_picked(&saved(), b"x"),
        Err(Error::Failed(STATUS_EACCES)),
        "gone from the table"
    );
    let docs = PickedFile::new(DOCS, OPENED_ID, false, b"a.txt").unwrap();
    assert_eq!(
        store.release_picked(&docs, &[]),
        Err(Error::Failed(STATUS_EACCES))
    );
    assert_eq!(store.sys().dropped, [SAVED], "the folder's handle stays");
    let mut out = [0u8; 16];
    assert_eq!(store.read_picked(&opened(), &mut out), Ok(10));
}
