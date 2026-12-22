//! #573: a Save that fails partway leaves the file's durable bytes exactly as they were,
//! whatever is committed after it: by another holder, by Documents' own next write, or after a
//! storage restart. Over the runtime's fake object store, with the store failing the save's
//! requests one at a time.
//!
//! [`Faulty`] fails the `n`th object request of a save in one of two ways, the two the storage
//! service has: [`Fault::Refuse`], a request the store refuses and stages nothing for (out of
//! space, an I/O error); and [`Fault::Unconfirmed`], a request that commits and whose commit
//! failed after staging: the service then reports a failure for a change it staged (the fake
//! commits a folder change at once, so this is the case where the staged change did become
//! durable). Only a commit, or a folder change, which commits, can fail that way; a write or a
//! truncate that fails stages nothing, so the fault leaves those requests alone.

use clean_slate_documents::store::{describe, DocStore, Store, SAVE_TEMP, SAVE_UNCONFIRMED};
use clean_slate_native_abi::directory::{
    app_state_directory_id, entry_object_id, DirectoryTable, DOCUMENTS_DIRECTORY_ID,
};
use clean_slate_native_abi::object::{
    OBJECT_SUBOP_POLL, OBJECT_SUBOP_SUBMIT_AT, SYSCALL_NR_CAP_OBJECT,
};
use clean_slate_native_abi::status::{STATUS_EAGAIN, STATUS_EIO, STATUS_ENOSPC};
use clean_slate_runtime::fake::FakeKernel;
use clean_slate_runtime::storage::{Directory, Folder, Object};
use clean_slate_runtime::{Error, Syscalls};

const DOCS: u64 = 0x48;
const STATE: u64 = 0x4A;
/// Another holder's capability on an object of its own: its commit is the store's commit.
const OTHER: u64 = 0x50;
const OTHER_ID: u64 = 0x0060_0000;

const NAME: &[u8] = b"notes";
const OLD: &[u8] = b"the old text, saved before\n";

/// Three 512-byte write requests and a short one, so a failure can land on each.
fn new_text() -> Vec<u8> {
    (0..1600u32).map(|i| b'a' + (i % 26) as u8).collect()
}

#[derive(Clone, Copy)]
enum Fault {
    /// The request is refused: nothing staged.
    Refuse(u64),
    /// The request is carried out, and its poll says it failed.
    Unconfirmed,
    /// #573, M1: something else in the folder removes the save's temporary file just before
    /// the request, which is then refused.
    TempRemovedThenRefused,
    /// #573, M1: something else renames the temporary file away just before the request,
    /// which is then refused.
    TempMovedThenRefused,
}

struct Faulty {
    kernel: FakeKernel,
    /// Object requests submitted so far.
    submits: usize,
    /// `(n, fault)`: the `n`th request (from 1) fails so.
    faults: Vec<(usize, Fault)>,
    /// Requests whose poll is to say `EIO`.
    unconfirmed: Vec<u64>,
}

impl Syscalls for Faulty {
    fn syscall(&mut self, nr: u64, args: [u64; 6]) -> u64 {
        if nr == SYSCALL_NR_CAP_OBJECT && args[0] == OBJECT_SUBOP_SUBMIT_AT {
            self.submits += 1;
            let fault = self
                .faults
                .iter()
                .find(|(n, _)| *n == self.submits)
                .map(|(_, fault)| *fault);
            return match fault {
                Some(Fault::Refuse(status)) => status,
                Some(Fault::Unconfirmed) if commits(args) => {
                    let request = self.kernel.syscall(nr, args);
                    self.unconfirmed.push(request);
                    request
                }
                Some(Fault::Unconfirmed) => self.kernel.syscall(nr, args),
                Some(Fault::TempRemovedThenRefused) => {
                    let _ = Folder::new(DOCS, DOCUMENTS_DIRECTORY_ID)
                        .remove(&mut self.kernel, SAVE_TEMP);
                    STATUS_EIO
                }
                Some(Fault::TempMovedThenRefused) => {
                    let docs = Folder::new(DOCS, DOCUMENTS_DIRECTORY_ID);
                    let _ = docs.rename(&mut self.kernel, SAVE_TEMP, docs, b"moved");
                    STATUS_EIO
                }
                None => self.kernel.syscall(nr, args),
            };
        }
        if nr == SYSCALL_NR_CAP_OBJECT
            && args[0] == OBJECT_SUBOP_POLL
            && self.unconfirmed.contains(&args[1])
        {
            self.kernel.syscall(nr, args);
            return STATUS_EIO;
        }
        self.kernel.syscall(nr, args)
    }
}

/// Whether the object request `args` submits commits the store: a commit, or a folder change.
fn commits(args: [u64; 6]) -> bool {
    use clean_slate_native_abi::object::{
        ObjectSubmitAt, OBJECT_OP_COMMIT, OBJECT_OP_CREATE_FILE, OBJECT_OP_REMOVE,
        OBJECT_OP_RENAME, OBJECT_SUBMIT_AT_BYTES,
    };
    // SAFETY: the runtime passes a live descriptor of `OBJECT_SUBMIT_AT_BYTES` bytes.
    let bytes =
        unsafe { core::slice::from_raw_parts(args[2] as *const u8, OBJECT_SUBMIT_AT_BYTES) };
    ObjectSubmitAt::decode(bytes).is_ok_and(|submit| {
        matches!(
            submit.op,
            OBJECT_OP_COMMIT | OBJECT_OP_CREATE_FILE | OBJECT_OP_REMOVE | OBJECT_OP_RENAME
        )
    })
}

/// Where the store under test keeps its files.
#[derive(Clone, Copy, Debug)]
enum Kind {
    /// The Documents folder (#509).
    Folder,
    /// The app's state directory, a name table (#464).
    Table,
}

/// A store of `kind` holding [`NAME`] = [`OLD`], committed, with no fault armed.
fn store(kind: Kind) -> DocStore<Faulty> {
    let mut kernel = FakeKernel::new();
    kernel.grant_object(OTHER, OTHER_ID, true);
    let dir = match kind {
        Kind::Folder => {
            kernel.grant_directory(DOCS, DOCUMENTS_DIRECTORY_ID);
            Directory::new(DOCS, DOCUMENTS_DIRECTORY_ID)
        }
        Kind::Table => {
            let id = app_state_directory_id(0x5305);
            kernel.grant_directory(STATE, id);
            Directory::new(STATE, id)
        }
    };
    let faulty = Faulty {
        kernel,
        submits: 0,
        faults: Vec::new(),
        unconfirmed: Vec::new(),
    };
    let mut store = DocStore::new(faulty, dir);
    store.ensure().unwrap();
    store.write(NAME, OLD).unwrap();
    assert_eq!(durable(&store, kind, NAME).as_deref(), Some(OLD));
    store.sys_mut().submits = 0;
    store
}

/// `name`'s bytes as of the store's last commit.
fn durable(store: &DocStore<Faulty>, kind: Kind, name: &[u8]) -> Option<Vec<u8>> {
    let kernel = &store.sys().kernel;
    match kind {
        Kind::Folder => {
            // The fake commits a folder change at once: the tree is the committed one.
            let docs = kernel
                .folder_children(clean_slate_native_abi::directory::FOLDER_ID_BASE)
                .into_iter()
                .find(|record| record.name() == b"home")
                .and_then(|home| {
                    kernel
                        .folder_children(home.id)
                        .into_iter()
                        .find(|record| record.name() == b"Documents")
                })?;
            let file = kernel
                .folder_children(docs.id)
                .into_iter()
                .find(|record| record.name() == name)?;
            kernel.object_committed(file.id).map(<[u8]>::to_vec)
        }
        Kind::Table => {
            let dir = store.directory().id();
            let table = DirectoryTable::decode(kernel.object_committed(dir)?).ok()?;
            let slot = table.find(name)?;
            let len = table.entry(slot)?.len as usize;
            let bytes = kernel.object_committed(entry_object_id(dir, slot))?;
            Some(bytes[..len.min(bytes.len())].to_vec())
        }
    }
}

/// Another holder commits: every change staged in the store becomes durable.
fn other_commits(store: &mut DocStore<Faulty>) {
    let other = Object::new(OTHER, OTHER_ID);
    let kernel = &mut store.sys_mut().kernel;
    other.write_at(kernel, 0, b"theirs").unwrap();
    other.commit(kernel).unwrap();
}

/// How many object requests a save of [`new_text`] over [`OLD`] makes.
fn requests_of_a_save(kind: Kind) -> usize {
    let mut store = store(kind);
    store.write(NAME, &new_text()).unwrap();
    assert_eq!(durable(&store, kind, NAME), Some(new_text()));
    store.sys().submits
}

/// #573 acceptance: a save refused at any one of its requests, a write chunk included, leaves
/// the file exactly as it was, staged and durable: a commit by another holder, Documents' own
/// next write, and a storage restart after it all leave it so. The next save then works.
#[test]
fn a_save_refused_at_any_request_leaves_the_file_as_it_was() {
    for kind in [Kind::Folder, Kind::Table] {
        let requests = requests_of_a_save(kind);
        assert!(requests >= 6, "{kind:?}: {requests} requests");
        // #665: `EAGAIN` is the kernel's queue having no slot for the request.
        for status in [STATUS_ENOSPC, STATUS_EIO, STATUS_EAGAIN] {
            for n in 1..=requests {
                let mut store = store(kind);
                store.sys_mut().faults = vec![(n, Fault::Refuse(status))];
                let written = store.write(NAME, &new_text());
                if status == STATUS_EAGAIN {
                    // A busy queue is never "out of space", nor a reason a save needs room
                    // for a second copy.
                    assert!(!store.needed_room_for_a_copy(), "{kind:?} request {n}");
                    if let Err(error) = written {
                        assert_eq!(error, Error::WouldBlock, "{kind:?} request {n}");
                        assert_eq!(describe(error), "storage is busy; try again");
                    }
                }
                if written.is_ok() {
                    // A refusal the save can do without (a lookup of how long the old file
                    // was, the best-effort emptying of a replaced table entry): saved, whole.
                    assert!(
                        durable(&store, kind, NAME) == Some(new_text()),
                        "{kind:?} request {n}: saved, but not the new text"
                    );
                    continue;
                }
                let as_it_was = |store: &DocStore<Faulty>, when: &str| {
                    assert_eq!(
                        durable(store, kind, NAME).as_deref(),
                        Some(OLD),
                        "{kind:?} request {n}, {when}"
                    );
                };
                as_it_was(&store, "after the failure");
                other_commits(&mut store);
                as_it_was(&store, "after another holder's commit");
                store.write(b"other", b"x").unwrap();
                as_it_was(&store, "after Documents' next write");
                let mut out = [0u8; 64];
                let read = store.read(NAME, &mut out).unwrap();
                assert_eq!(
                    &out[..read],
                    OLD,
                    "{kind:?} request {n}: as the app reads it"
                );
                store.sys_mut().kernel.restart_storage();
                as_it_was(&store, "after a storage restart");
                assert!(
                    !store
                        .table()
                        .unwrap()
                        .live()
                        .any(|(_, entry)| entry.name() == SAVE_TEMP),
                    "never listed"
                );
                store.write(NAME, &new_text()).unwrap();
                assert_eq!(durable(&store, kind, NAME), Some(new_text()));
            }
        }
    }
}

/// #573: a request carried out but reported failed (a commit that failed keeps what it staged).
/// Before the rename the file is untouched; at the rename, the store commits once more and the
/// save is done, or says it is unconfirmed when that fails too: the file is then exactly the
/// old bytes or exactly the new ones, never a mix.
#[test]
fn an_unconfirmed_request_never_leaves_part_of_a_save() {
    for kind in [Kind::Folder, Kind::Table] {
        let requests = requests_of_a_save(kind);
        for n in 1..=requests {
            for then_refused in [false, true] {
                let mut store = store(kind);
                let mut faults = vec![(n, Fault::Unconfirmed)];
                if then_refused {
                    faults.push((n + 1, Fault::Refuse(STATUS_EIO)));
                }
                store.sys_mut().faults = faults;
                let saved = store.write(NAME, &new_text());
                other_commits(&mut store);
                let now = durable(&store, kind, NAME);
                match saved {
                    Ok(()) => assert!(now == Some(new_text()), "{kind:?} request {n}: saved"),
                    Err(error) if error == SAVE_UNCONFIRMED => assert!(
                        now.as_deref() == Some(OLD) || now == Some(new_text()),
                        "{kind:?} request {n}: a mix"
                    ),
                    Err(_) => assert!(now.as_deref() == Some(OLD), "{kind:?} request {n}"),
                }
            }
        }
    }
}

/// #573: a save's temporary file left by a save that could not remove it is not listed, is
/// removed by the next save, and is a name Documents never takes.
#[test]
fn the_temporary_file_is_never_the_apps() {
    let mut store = store(Kind::Folder);
    store.sys_mut().faults = vec![
        // Requests: 1 remove a leftover, 2 look the file up, 3 create, 4 set the length, 5 to 8
        // the four write chunks, 9 rename. The third chunk is refused; after it come the
        // temporary file's lookup (8) and its removal (9), refused too.
        (7, Fault::Refuse(STATUS_EIO)),
        (9, Fault::Refuse(STATUS_EIO)),
    ];
    assert!(store.write(NAME, &new_text()).is_err());
    let table = store.table().unwrap();
    assert!(table.find(SAVE_TEMP).is_none(), "not listed");
    assert_eq!(table.live_count(), 1);
    store.sys_mut().faults.clear();
    store.write(NAME, &new_text()).unwrap();
    assert_eq!(durable(&store, Kind::Folder, NAME), Some(new_text()));
    assert_eq!(durable(&store, Kind::Folder, SAVE_TEMP), None, "removed");
    for refused in [
        store.create(SAVE_TEMP),
        store.rename(NAME, SAVE_TEMP),
        store.write(SAVE_TEMP, b"x"),
    ] {
        assert_eq!(
            refused,
            Err(Error::Failed(clean_slate_native_abi::status::STATUS_EINVAL))
        );
    }
}

/// #573, M1: a save decides by the temporary file's id, never by its name being gone. If
/// something else in the folder removes or renames the temporary file during a save, the save
/// fails at whichever request that happens: it never reports a save, and the file saved is as
/// it was.
#[test]
fn a_save_whose_temporary_file_is_taken_is_never_saved() {
    let requests = requests_of_a_save(Kind::Folder);
    for fault in [Fault::TempRemovedThenRefused, Fault::TempMovedThenRefused] {
        // From the first write after the create to the rename.
        for n in 4..=requests {
            let mut store = store(Kind::Folder);
            store.sys_mut().faults = vec![(n, fault)];
            let saved = store.write(NAME, &new_text());
            assert!(saved.is_err(), "request {n}: a save reported");
            assert!(
                durable(&store, Kind::Folder, NAME).as_deref() == Some(OLD),
                "request {n}: the file changed"
            );
        }
    }
}

/// Makes a committed file `name` with `bytes` in the Documents folder, as a crash would leave
/// one, and resets the request count so a fault counts from the next request.
fn plant(store: &mut DocStore<Faulty>, name: &[u8], bytes: &[u8]) {
    let docs = Folder::new(DOCS, DOCUMENTS_DIRECTORY_ID);
    let file = docs.create_file(&mut store.sys_mut().kernel, name).unwrap();
    docs.file(&file)
        .write_at(&mut store.sys_mut().kernel, 0, bytes)
        .unwrap();
    docs.commit(&mut store.sys_mut().kernel).unwrap();
    store.sys_mut().submits = 0;
}

/// #573, M2, #622: a save's temporary file a crash left is moved aside when Documents starts,
/// under a name the person can see, with its bytes; it is not deleted.
#[test]
fn a_leftover_temporary_file_is_kept_aside_at_start() {
    let mut store = store(Kind::Folder);
    plant(&mut store, SAVE_TEMP, &new_text());
    assert_eq!(store.recover_leftover(), Ok(Some("recovered-save")));
    assert_eq!(durable(&store, Kind::Folder, SAVE_TEMP), None);
    assert_eq!(
        durable(&store, Kind::Folder, b"recovered-save"),
        Some(new_text())
    );
    assert_eq!(store.recover_leftover(), Ok(None), "nothing left");
    assert_eq!(durable(&store, Kind::Folder, NAME).as_deref(), Some(OLD));
}

/// #622: a file of the save's name that a person made before the name was reserved survives
/// startup recovery byte for byte, under the recovered name, and shows in the listing.
#[test]
fn a_user_file_named_like_the_save_temp_survives_startup() {
    let mut store = store(Kind::Folder);
    plant(&mut store, SAVE_TEMP, b"my own notes\n");
    assert_eq!(store.recover_leftover(), Ok(Some("recovered-save")));
    assert_eq!(
        durable(&store, Kind::Folder, b"recovered-save").as_deref(),
        Some(&b"my own notes\n"[..])
    );
    let table = store.table().unwrap();
    assert!(table.find(b"recovered-save").is_some(), "listed");
    assert!(
        table.find(SAVE_TEMP).is_none(),
        "not listed under its own name"
    );
}

/// #622: with a user's file of the save's name and no startup recovery, a save succeeds, the
/// saved file holds the new bytes, and the user's bytes survive under a recovered name.
#[test]
fn a_save_moves_a_user_file_named_like_the_save_temp_aside() {
    let mut store = store(Kind::Folder);
    plant(&mut store, SAVE_TEMP, b"my own notes\n");
    store.write(NAME, &new_text()).unwrap();
    assert_eq!(durable(&store, Kind::Folder, NAME), Some(new_text()));
    assert_eq!(
        durable(&store, Kind::Folder, b"recovered-save").as_deref(),
        Some(&b"my own notes\n"[..])
    );
}

/// #622: when `recovered-save` is taken, the next free name is used, and the file already
/// under `recovered-save` is not overwritten.
#[test]
fn the_next_free_recovered_name_is_used() {
    let mut store = store(Kind::Folder);
    plant(&mut store, b"recovered-save", b"older");
    plant(&mut store, SAVE_TEMP, b"mine");
    assert_eq!(store.recover_leftover(), Ok(Some("recovered-save-2")));
    assert_eq!(
        durable(&store, Kind::Folder, b"recovered-save").as_deref(),
        Some(&b"older"[..])
    );
    assert_eq!(
        durable(&store, Kind::Folder, b"recovered-save-2").as_deref(),
        Some(&b"mine"[..])
    );
}

/// #622: when every recovered name is taken, the file stays where it is, and the error is
/// returned; nothing is deleted.
#[test]
fn a_leftover_stays_put_when_every_recovered_name_is_taken() {
    let mut store = store(Kind::Folder);
    plant(&mut store, b"recovered-save", b"1");
    for n in 2..=9 {
        plant(&mut store, format!("recovered-save-{n}").as_bytes(), b"n");
    }
    plant(&mut store, SAVE_TEMP, b"mine");
    assert!(store.recover_leftover().is_err());
    assert_eq!(
        durable(&store, Kind::Folder, SAVE_TEMP).as_deref(),
        Some(&b"mine"[..])
    );
}

/// #622: if the file cannot be moved aside, the save fails with that error and both files are
/// intact: the file saved, and the user's file where it was.
#[test]
fn a_save_fails_and_keeps_both_files_when_the_move_aside_fails() {
    // Requests: 1 look up the save's name, 2 look up `recovered-save`, 3 rename it there.
    for n in 1..=3 {
        let mut store = store(Kind::Folder);
        plant(&mut store, SAVE_TEMP, b"mine");
        store.sys_mut().faults = vec![(n, Fault::Refuse(STATUS_EIO))];
        assert!(store.write(NAME, &new_text()).is_err(), "request {n}");
        assert_eq!(
            durable(&store, Kind::Folder, NAME).as_deref(),
            Some(OLD),
            "request {n}: the file saved"
        );
        assert_eq!(
            durable(&store, Kind::Folder, SAVE_TEMP).as_deref(),
            Some(&b"mine"[..]),
            "request {n}: the user's file"
        );
        assert_eq!(durable(&store, Kind::Folder, b"recovered-save"), None);
    }
}

/// #723: a delete in the folder is one request, so "no space" means the file is kept, and the
/// store says it may be claimed. A name table's delete empties the bytes first: "no space"
/// from a later request leaves an emptied file, so it may not.
#[test]
fn only_a_folder_delete_refused_for_space_is_known_to_keep_the_file() {
    let no_space = Err(Error::Failed(STATUS_ENOSPC));
    // Requests: 1 look the name up, 2 remove it.
    for n in 1..=2 {
        let mut store = store(Kind::Folder);
        store.sys_mut().faults = vec![(n, Fault::Refuse(STATUS_ENOSPC))];
        assert_eq!(store.delete(NAME), no_space, "request {n}");
        assert!(store.delete_refused_for_space_keeps_the_file());
        assert_eq!(durable(&store, Kind::Folder, NAME).as_deref(), Some(OLD));
        store.sys_mut().faults.clear();
        assert_eq!(store.delete(NAME), Ok(()));
        assert_eq!(
            store.sys().submits,
            n + 2,
            "a folder delete is two requests"
        );
        assert_eq!(durable(&store, Kind::Folder, NAME), None);
    }
    // Requests: 1 read the table, 2 empty the file, 3 write the table, 4 commit.
    let mut store = store(Kind::Table);
    store.sys_mut().faults = vec![(3, Fault::Refuse(STATUS_ENOSPC))];
    assert_eq!(store.delete(NAME), no_space);
    assert!(!store.delete_refused_for_space_keeps_the_file());
    let mut out = [0; 64];
    assert_eq!(
        store.read(NAME, &mut out),
        Ok(0),
        "the bytes are kept after all"
    );
}
