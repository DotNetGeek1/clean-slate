//! #573: a Save that fails partway leaves the file's durable bytes exactly as they were,
//! whatever is committed after it: by another holder, by Documents' own next write, or after a
//! storage restart. Over the runtime's fake object store, with the store failing the save's
//! requests one at a time.
//!
//! [`Faulty`] fails the `n`th object request of a save in one of two ways, the two the storage
//! service has: [`Fault::Refuse`], a request the store refuses and stages nothing for (out of
//! space, an I/O error); and [`Fault::Unconfirmed`], a request the store carried out but
//! reports as failed, as a commit that failed leaves what it staged staged (the fake commits a
//! folder change at once, so this is the case where the staged change did become durable).

use clean_slate_documents::store::{DocStore, Store, SAVE_TEMP, SAVE_UNCONFIRMED};
use clean_slate_native_abi::directory::{
    app_state_directory_id, entry_object_id, DirectoryTable, DOCUMENTS_DIRECTORY_ID,
};
use clean_slate_native_abi::object::{
    OBJECT_SUBOP_POLL, OBJECT_SUBOP_SUBMIT_AT, SYSCALL_NR_CAP_OBJECT,
};
use clean_slate_native_abi::status::{STATUS_EIO, STATUS_ENOSPC};
use clean_slate_runtime::fake::FakeKernel;
use clean_slate_runtime::storage::{Directory, Object};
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
                Some(Fault::Unconfirmed) => {
                    let request = self.kernel.syscall(nr, args);
                    self.unconfirmed.push(request);
                    request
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
        for status in [STATUS_ENOSPC, STATUS_EIO] {
            for n in 1..=requests {
                let mut store = store(kind);
                store.sys_mut().faults = vec![(n, Fault::Refuse(status))];
                if store.write(NAME, &new_text()).is_ok() {
                    // Only the table's best-effort emptying of the replaced entry may be
                    // refused without failing the save: the rename was staged before it.
                    assert!(matches!(kind, Kind::Table), "request {n}");
                    assert_eq!(durable(&store, kind, NAME), Some(new_text()));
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
                    Ok(()) => assert_eq!(now, Some(new_text()), "{kind:?} request {n}"),
                    Err(error) if error == SAVE_UNCONFIRMED => assert!(
                        now.as_deref() == Some(OLD) || now == Some(new_text()),
                        "{kind:?} request {n}: {now:?}"
                    ),
                    Err(_) => assert_eq!(now.as_deref(), Some(OLD), "{kind:?} request {n}"),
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
        // Requests: 1 remove a leftover, 2 create, 3 to 6 the four write chunks, 7 rename. The
        // third chunk is refused; after it come the lookup (6) and the removal (7), refused too.
        (5, Fault::Refuse(STATUS_EIO)),
        (7, Fault::Refuse(STATUS_EIO)),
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
