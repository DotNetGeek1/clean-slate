//! #460: `DocStore` reaches a picked file only through a handle `runtime::picker::verified_file`
//! accepts, over the runtime's fake object store. The fake kernel has no capability listing, so
//! [`Picks`] answers that one call as the kernel does and passes every other call through.

use clean_slate_capability::syscall_abi::{
    CAP_REVOKE_OP_DROP, SYSCALL_NR_CAP_DELEGATE, SYSCALL_NR_CAP_REVOKE,
};
use clean_slate_capability::{ResourceClass, Rights};
use clean_slate_documents::store::SAVE_UNCONFIRMED;
use clean_slate_documents::store::{DocStore, Store};
use clean_slate_native_abi::directory::DOCUMENTS_DIRECTORY_ID;
use clean_slate_native_abi::object::{
    OBJECT_OP_TRUNCATE, OBJECT_SUBOP_SUBMIT_AT, SYSCALL_NR_CAP_OBJECT,
};
use clean_slate_native_abi::picker::CAPABILITY_LIST_OP;
use clean_slate_native_abi::status::{STATUS_EACCES, STATUS_EIO, STATUS_ENOSPC};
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
    /// #573: object requests submitted so far, and the ones (counted from 1) the store refuses
    /// with a status, staging nothing.
    submits: usize,
    refuse: Vec<(usize, u64)>,
}

impl Syscalls for Picks {
    fn syscall(&mut self, nr: u64, args: [u64; 6]) -> u64 {
        if nr == SYSCALL_NR_CAP_OBJECT && args[0] == OBJECT_SUBOP_SUBMIT_AT {
            self.submits += 1;
            let submits = self.submits;
            if let Some(&(_, status)) = self.refuse.iter().find(|(n, _)| *n == submits) {
                return status;
            }
        }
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
    // The pick made the file to save to: new, empty and committed.
    let saved = Object::new(SAVED, SAVED_ID);
    saved.truncate(&mut kernel, 0).unwrap();
    saved.commit(&mut kernel).unwrap();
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
            submits: 0,
            refuse: Vec::new(),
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

/// Another holder commits: every change staged in the store becomes durable.
fn other_commits(store: &mut DocStore<Picks>) {
    const OTHER: u64 = 0x50;
    const OTHER_ID: u64 = 0x0060_0000;
    let kernel = &mut store.sys_mut().kernel;
    kernel.grant_object(OTHER, OTHER_ID, true);
    let other = Object::new(OTHER, OTHER_ID);
    other.write_at(kernel, 0, b"theirs").unwrap();
    other.commit(kernel).unwrap();
}

/// #573: the store has one commit point, so bytes a failed copy staged would be made durable
/// by the next commit, anyone's. Out of space, the copy stages nothing at all: its length is
/// reserved in one request first. The file stays empty, as the pick made it, through another
/// holder's commit.
#[test]
fn a_copy_out_of_space_stages_nothing() {
    let mut store = store();
    // Room for a 512-byte request, not the whole copy.
    store.sys_mut().kernel.set_object_budget(600);
    let text = vec![b'x'; 2000];
    assert_eq!(
        store.write_picked(&saved(), &text),
        Err(Error::Failed(STATUS_ENOSPC))
    );
    let kernel = &store.sys().kernel;
    assert_eq!(kernel.object_staged(SAVED_ID), Some(&b""[..]));
    assert_eq!(
        kernel.object_requests().last().map(|r| r.0),
        Some(OBJECT_OP_TRUNCATE),
        "nothing after the reservation"
    );
    other_commits(&mut store);
    assert_eq!(
        store.sys().kernel.object_committed(SAVED_ID),
        Some(&b""[..])
    );
}

/// #573 acceptance for Save copy: refused at any one of its requests (the reservation, each
/// write chunk, the commit), the copy leaves the file empty, staged and durable, whatever is
/// committed after it. A cleanup that is refused too says the file is unconfirmed.
#[test]
fn a_copy_refused_at_any_request_leaves_the_file_empty() {
    let text: Vec<u8> = (0..1600u32).map(|i| b'a' + (i % 26) as u8).collect();
    // The reservation, four write chunks, the commit.
    const REQUESTS: usize = 6;
    let mut whole = store();
    whole.write_picked(&saved(), &text).unwrap();
    assert_eq!(whole.sys().submits, REQUESTS);
    for n in 1..=REQUESTS {
        let mut store = store();
        store.sys_mut().refuse = vec![(n, STATUS_EIO)];
        assert_eq!(
            store.write_picked(&saved(), &text),
            Err(Error::Failed(STATUS_EIO)),
            "request {n}"
        );
        assert_eq!(
            store.sys().kernel.object_staged(SAVED_ID),
            Some(&b""[..]),
            "request {n}"
        );
        other_commits(&mut store);
        assert_eq!(
            store.sys().kernel.object_committed(SAVED_ID),
            Some(&b""[..]),
            "request {n}"
        );
    }
    // A write chunk refused, then the cleanup's truncation: part of the copy stays staged,
    // and the store says the file is unconfirmed.
    let mut store = store();
    store.sys_mut().refuse = vec![(3, STATUS_EIO), (4, STATUS_EIO)];
    assert_eq!(store.write_picked(&saved(), &text), Err(SAVE_UNCONFIRMED));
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

/// #573, the issue's sequence: a Save fails for space, then Save copy fails too, and its
/// cleanup commits. That commit takes every change staged in the store with it, so it must
/// find nothing of the failed Save: the saved file is exactly as it was.
#[test]
fn a_failed_save_then_a_failed_copy_leave_the_saved_file_as_it_was() {
    let mut store = store();
    store.write(b"notes", b"the old text\n").unwrap();
    let text: Vec<u8> = (0..1600u32).map(|i| b'a' + (i % 26) as u8).collect();
    // Room for part of the new text, not all of it.
    store.sys_mut().kernel.set_object_budget(1000);
    assert_eq!(
        store.write(b"notes", &text),
        Err(Error::Failed(STATUS_ENOSPC))
    );
    // Save copy: out of space too; then, with room again, refused partway and cleaned up.
    assert_eq!(
        store.write_picked(&saved(), &text),
        Err(Error::Failed(STATUS_ENOSPC))
    );
    store.sys_mut().kernel.set_object_budget(1 << 20);
    let next = store.sys().submits + 3;
    store.sys_mut().refuse = vec![(next, STATUS_EIO)];
    assert_eq!(
        store.write_picked(&saved(), &text),
        Err(Error::Failed(STATUS_EIO))
    );
    other_commits(&mut store);
    // What is durable: drop everything staged, as a storage restart does, and read.
    store.sys_mut().kernel.restart_storage();
    let mut out = [0u8; 64];
    let read = store.read(b"notes", &mut out).unwrap();
    assert_eq!(&out[..read], b"the old text\n");
    assert_eq!(
        store.sys().kernel.object_committed(SAVED_ID),
        Some(&b""[..])
    );
}
