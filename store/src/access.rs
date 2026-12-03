//! Which app touched which file (#409, the privacy ledger's file half, #407).
//!
//! The kernel attests every object request's app and the directory capability that
//! authorised it ([`ObjectServiceRequest::app`], [`ObjectServiceRequest::directory`]). For
//! requests through a folder directory whose folder is a user's (home, its Documents, or a
//! folder within them: [`folder_is_ledgered`]), the storage service works out what each
//! request does to which object ([`accesses_of`]) and keeps one [`AccessEntry`] per (app,
//! object, mode) in an [`AccessLedger`]: the first access is reported to the kernel, which
//! writes it into the audit log; later ones add to the entry's count, and (#410) an entry
//! reports the accesses since its last report at most once per [`REPEAT_REPORT_INTERVAL_MS`],
//! on a request of that (app, object, mode), so a polling app costs a record per entry per
//! interval and the ledger's counts trail by that interval at most. Repeats the service has
//! not reported when it stops or the app stops accessing the entry stay uncounted in the
//! ledger.
//!
//! What is recorded (#509): a folder op on the child it changes, named by its store id: a
//! create ([`FileAccess::Create`], once the store has given the id: [`created_access`]), a
//! remove ([`FileAccess::Delete`]) and a rename or move ([`FileAccess::Rename`]); a list,
//! lookup or open is a [`FileAccess::Read`] of the folder; `READ`/`READ_AT` of a file is a
//! read, `WRITE`/`WRITE_AT` and a `TRUNCATE` that changes its length a write, `DELETE` a
//! delete. A request that names its capability's own folder by the capability's id (listing
//! home through home's capability) is recorded on that id, so the ledger shows it as home or
//! Documents. Names stay out of it: the service records the store id, which a rename or a move
//! keeps, and the ledger (#410) resolves it to a name at query time. The kernel takes such a
//! record for any store id, in the mode of the request's op; which folders are a user's is the
//! service's to know.

use alloc::vec::Vec;
use clean_slate_block::BlockDevice;
use clean_slate_native_abi::apps::{
    app_of_record_file, InstallRecord, APPS_DIRECTORY_ID, INSTALL_RECORD_BYTES,
};
use clean_slate_native_abi::directory::{is_folder_directory, is_tree_id, FOLDER_DIRECTORIES};
use clean_slate_native_abi::object::{
    decode_rename, FileAccess, FolderRecord, FOLDER_RECORD_BYTES, OBJECT_OP_CREATE_FILE,
    OBJECT_OP_CREATE_FOLDER, OBJECT_OP_LIST, OBJECT_OP_LOOKUP, OBJECT_OP_OPEN_FOLDER,
    OBJECT_OP_REMOVE, OBJECT_OP_RENAME,
};
use clean_slate_service_fixtures::{
    ObjectServiceRequest, OBJECT_NO_DIRECTORY, OBJECT_OP_DELETE, OBJECT_OP_READ, OBJECT_OP_READ_AT,
    OBJECT_OP_TRUNCATE, OBJECT_OP_WRITE, OBJECT_OP_WRITE_AT,
};

use crate::service::resolve_folder_directory;
use crate::ObjectStore;

/// How often an entry reports its repeat accesses at most (#410), as the network ledger
/// reports closes (#408).
pub const REPEAT_REPORT_INTERVAL_MS: u64 = 10_000;

/// Most (app, object, mode) entries one boot's ledger holds. A home directory has 16
/// objects and five modes, so this is room for three apps using every mode on every file.
pub const ACCESS_LEDGER_CAPACITY: usize = 256;

/// One (app, object, mode) the service has seen this boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccessEntry {
    pub app: u64,
    pub object: u64,
    /// The directory the object was reached through, as of the first access.
    pub directory: u64,
    pub mode: FileAccess,
    /// Accesses so far, the first included.
    pub count: u64,
    /// Accesses reported to the kernel so far.
    pub reported: u64,
    /// Monotonic ms of the last report.
    pub reported_at_ms: u64,
}

/// What [`AccessLedger::note`] did with an access.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Noted {
    /// A new entry: report it.
    First,
    /// The entry's count is now this; nothing to report yet.
    Repeat(u64),
    /// Report this many accesses: the ones since the entry's last report, this one included.
    Report(u64),
    /// The ledger is full: the access is only counted in [`AccessLedger::lost`].
    Lost,
}

/// The boot's (app, object, mode) entries, in first-access order. It lives as long as the
/// service instance: a restarted service starts empty and reports first accesses again.
#[derive(Debug, Default)]
pub struct AccessLedger {
    entries: Vec<AccessEntry>,
    lost: u64,
}

impl AccessLedger {
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
            lost: 0,
        }
    }

    /// Counts one access of `object` by `app` in `mode`, reached through `directory`, at
    /// monotonic time `now_ms`.
    pub fn note(
        &mut self,
        app: u64,
        object: u64,
        directory: u64,
        mode: FileAccess,
        now_ms: u64,
    ) -> Noted {
        if let Some(entry) = self
            .entries
            .iter_mut()
            .find(|entry| entry.app == app && entry.object == object && entry.mode == mode)
        {
            entry.count = entry.count.saturating_add(1);
            if now_ms.saturating_sub(entry.reported_at_ms) >= REPEAT_REPORT_INTERVAL_MS {
                let since = entry.count - entry.reported;
                entry.reported = entry.count;
                entry.reported_at_ms = now_ms;
                return Noted::Report(since);
            }
            return Noted::Repeat(entry.count);
        }
        if self.entries.len() >= ACCESS_LEDGER_CAPACITY {
            self.lost = self.lost.saturating_add(1);
            return Noted::Lost;
        }
        self.entries.push(AccessEntry {
            app,
            object,
            directory,
            mode,
            count: 1,
            reported: 1,
            reported_at_ms: now_ms,
        });
        Noted::First
    }

    pub fn entries(&self) -> &[AccessEntry] {
        &self.entries
    }

    /// The count of (app, object, mode), 0 when it was never seen.
    pub fn count_of(&self, app: u64, object: u64, mode: FileAccess) -> u64 {
        self.entries
            .iter()
            .find(|entry| entry.app == app && entry.object == object && entry.mode == mode)
            .map_or(0, |entry| entry.count)
    }

    /// Accesses a full ledger could not keep.
    pub fn lost(&self) -> u64 {
        self.lost
    }
}

/// What `request` would do, and to which objects, worked out before it is served. Empty for
/// a request no folder directory's capability authorised, through a folder that is not a
/// user's, and for a commit.
pub fn accesses_of<D: BlockDevice>(
    store: &ObjectStore<D>,
    request: &ObjectServiceRequest,
    payload: &[u8],
) -> Vec<(u64, FileAccess)> {
    let directory = request.directory;
    if directory == OBJECT_NO_DIRECTORY || !is_folder_directory(directory) {
        return Vec::new();
    }
    folder_accesses(store, request, payload)
}

/// Whether `folder` is a ledgered fixed-id folder or in one's subtree (#509): a user's files.
pub fn folder_is_ledgered<D: BlockDevice>(store: &ObjectStore<D>, folder: u64) -> bool {
    FOLDER_DIRECTORIES
        .iter()
        .filter(|fixed| fixed.ledgered)
        .filter_map(|fixed| resolve_folder_directory(store, fixed.id))
        .any(|root| store.is_within(root, folder))
}

/// The ledgered folder a request through folder directory `request.directory` acts on, if
/// it reaches one: the directory's folder for its own id, or a store id in its subtree.
fn ledgered_target<D: BlockDevice>(
    store: &ObjectStore<D>,
    request: &ObjectServiceRequest,
) -> Option<u64> {
    let root = resolve_folder_directory(store, request.directory)?;
    let object = request.object_id;
    let target = if object == request.directory {
        root
    } else {
        object
    };
    let reached = target == root || (is_tree_id(target) && store.is_within(root, target));
    (reached && folder_is_ledgered(store, target)).then_some(target)
}

/// What a request through a folder directory does, worked out before it is served (#509).
fn folder_accesses<D: BlockDevice>(
    store: &ObjectStore<D>,
    request: &ObjectServiceRequest,
    payload: &[u8],
) -> Vec<(u64, FileAccess)> {
    let mut out = Vec::new();
    let Some(target) = ledgered_target(store, request) else {
        return out;
    };
    // The capability's own folder, named by its id, is recorded by that id.
    let named = if request.object_id == request.directory {
        request.directory
    } else {
        target
    };
    let child = |name: &[u8]| {
        core::str::from_utf8(name)
            .ok()
            .and_then(|name| store.lookup(target, name).ok())
            .map(|child| child.id)
    };
    let access = match request.op {
        OBJECT_OP_READ
        | OBJECT_OP_READ_AT
        | OBJECT_OP_LIST
        | OBJECT_OP_LOOKUP
        | OBJECT_OP_OPEN_FOLDER => Some((named, FileAccess::Read)),
        OBJECT_OP_WRITE | OBJECT_OP_WRITE_AT => Some((named, FileAccess::Write)),
        OBJECT_OP_TRUNCATE => {
            let current = store.object_len(target).unwrap_or(0) as u64;
            (current != request.offset).then_some((named, FileAccess::Write))
        }
        OBJECT_OP_DELETE => Some((named, FileAccess::Delete)),
        OBJECT_OP_REMOVE => child(payload).map(|id| (id, FileAccess::Delete)),
        OBJECT_OP_RENAME => decode_rename(payload)
            .ok()
            .and_then(|(from, _)| child(from))
            .map(|id| (id, FileAccess::Rename)),
        _ => None,
    };
    out.extend(access);
    // A rename onto a file deletes that file (#509): the replaced file is recorded too.
    if request.op == OBJECT_OP_RENAME {
        out.extend(replaced_file(store, request, payload).map(|id| (id, FileAccess::Delete)));
    }
    out
}

/// The file a rename would replace: the file holding the new name in the target folder, when
/// it is not the file being renamed.
fn replaced_file<D: BlockDevice>(
    store: &ObjectStore<D>,
    request: &ObjectServiceRequest,
    payload: &[u8],
) -> Option<u64> {
    let (from, to) = decode_rename(payload).ok()?;
    let (from, to) = (
        core::str::from_utf8(from).ok()?,
        core::str::from_utf8(to).ok()?,
    );
    let root = resolve_folder_directory(store, request.directory)?;
    let source = crate::service::reach(store, request.directory, root, request.object_id)?;
    let target = crate::service::reach(store, request.directory, root, request.offset)?;
    let moving = store.lookup(source, from).ok()?;
    let victim = store.lookup(target, to).ok()?;
    (victim.id != moving.id
        && victim.kind == crate::ObjectKind::File
        && moving.kind == crate::ObjectKind::File)
        .then_some(victim.id)
}

/// An install or a removal a request through the apps folder's capability makes (#561): the
/// `NAME.app` file's store id and the install record's bytes, which the service reports to
/// the kernel (`clean_slate_native_abi::apps::OBJECT_SUBOP_RECORD_APP`) once the request is
/// served. The kernel decodes the bytes again itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppChange {
    pub object: u64,
    pub removed: bool,
    pub record: [u8; INSTALL_RECORD_BYTES],
}

/// The install or removal `request` would make, worked out before it is served (#561), as
/// [`accesses_of`] is:
///
/// - an install: a `WRITE` of a file `NAME.app` in the apps folder, or a `WRITE_AT` at offset
///   0 of one no longer than a record, whose bytes are a whole install record
///   ([`InstallRecord::decode`]) for `NAME`; that write completes the record;
/// - a removal: a `REMOVE` of a file `NAME.app` from the apps folder whose bytes are a whole
///   install record for `NAME` (the number and grants of the record removed).
///
/// `None` for anything else, an empty or damaged record included: that installed nothing.
pub fn app_change_of<D: BlockDevice>(
    store: &ObjectStore<D>,
    request: &ObjectServiceRequest,
    payload: &[u8],
) -> Option<AppChange> {
    if request.directory != APPS_DIRECTORY_ID {
        return None;
    }
    let root = resolve_folder_directory(store, APPS_DIRECTORY_ID)?;
    let record_of = |name: &[u8], bytes: &[u8]| {
        let record = InstallRecord::decode(bytes).ok()?;
        (app_of_record_file(name) == Some(record.name())).then_some(record.encode())
    };
    match request.op {
        OBJECT_OP_WRITE | OBJECT_OP_WRITE_AT => {
            let file = store
                .list(root)
                .ok()?
                .into_iter()
                .find(|child| child.id == request.object_id)?;
            let whole = request.op == OBJECT_OP_WRITE
                || (request.offset == 0 && file.len <= INSTALL_RECORD_BYTES);
            if file.kind != crate::ObjectKind::File || !whole {
                return None;
            }
            Some(AppChange {
                object: file.id,
                removed: false,
                record: record_of(file.name.as_bytes(), payload)?,
            })
        }
        OBJECT_OP_REMOVE => {
            let target = ledgered_target(store, request).filter(|target| *target == root)?;
            let name = core::str::from_utf8(payload).ok()?;
            let file = store.lookup(target, name).ok()?;
            if file.kind != crate::ObjectKind::File {
                return None;
            }
            let bytes = store.read_object_by_id(file.id).ok()?;
            Some(AppChange {
                object: file.id,
                removed: true,
                record: record_of(name.as_bytes(), &bytes)?,
            })
        }
        _ => None,
    }
}

/// The access a folder create made (#509), once it is served: a [`FileAccess::Create`] of the
/// new child, whose id is in the completion's record, when the folder is ledgered.
pub fn created_access<D: BlockDevice>(
    store: &ObjectStore<D>,
    request: &ObjectServiceRequest,
    served: Option<&[u8]>,
) -> Option<(u64, FileAccess)> {
    if !matches!(request.op, OBJECT_OP_CREATE_FOLDER | OBJECT_OP_CREATE_FILE)
        || request.directory == OBJECT_NO_DIRECTORY
        || !is_folder_directory(request.directory)
    {
        return None;
    }
    ledgered_target(store, request)?;
    let record = FolderRecord::decode(served?.get(..FOLDER_RECORD_BYTES)?)?;
    Some((record.id, FileAccess::Create))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::{ensure_folder_directories, serve_recorded};
    use alloc::vec;
    use clean_slate_block::fake::FakeBlockDevice;
    use clean_slate_block::{BlockDeviceId, BlockGeometry};
    use clean_slate_native_abi::directory::{
        app_state_directory_id, DOCUMENTS_DIRECTORY_ID, HOME_DIRECTORY_ID, STORAGE_PROBE_FOLDER_ID,
    };
    use clean_slate_native_abi::object::encode_rename;
    use clean_slate_service_fixtures::{
        OBJECT_OP_COMMIT, OBJECT_STATUS_NOT_FOUND, OBJECT_STATUS_OK,
    };

    const BUDGET: u64 = 64 * 1024;
    const SHELL: u64 = 7;
    const EDITOR: u64 = 9;
    const HOME: u64 = HOME_DIRECTORY_ID;
    const DOCS: u64 = DOCUMENTS_DIRECTORY_ID;

    struct Harness {
        store: ObjectStore<FakeBlockDevice>,
        ledger: AccessLedger,
        reported: Vec<(u64, u64, FileAccess)>,
        counts: Vec<u64>,
        /// #561: the installs and removals reported.
        apps: Vec<AppChange>,
        now_ms: u64,
    }

    impl Harness {
        fn new() -> Self {
            let geometry = BlockGeometry::new(BlockDeviceId::new(40), 512, 512, 8, false).unwrap();
            let mut store = ObjectStore::format(FakeBlockDevice::new(geometry).unwrap()).unwrap();
            ensure_folder_directories(&mut store).unwrap();
            Self {
                store,
                ledger: AccessLedger::new(),
                reported: Vec::new(),
                counts: Vec::new(),
                apps: Vec::new(),
                now_ms: 0,
            }
        }

        /// Serves `op` on `object` for `app` through `directory`'s capability.
        fn run(
            &mut self,
            app: u64,
            directory: u64,
            op: u64,
            object: u64,
            offset: u64,
            payload: &[u8],
        ) -> (u64, Option<Vec<u8>>) {
            let mut request = ObjectServiceRequest::new(1, op, object, payload.len() as u64);
            request.offset = offset;
            request.app = app;
            request.directory = directory;
            request.payload[..payload.len()].copy_from_slice(payload);
            let body = if op == OBJECT_OP_READ_AT {
                &[][..]
            } else {
                payload
            };
            let reported = &mut self.reported;
            let counts = &mut self.counts;
            let apps = &mut self.apps;
            serve_recorded(
                &mut self.store,
                &mut self.ledger,
                &request,
                body,
                BUDGET,
                self.now_ms,
                |object, mode, count| {
                    reported.push((app, object, mode));
                    counts.push(count);
                },
                |change| apps.push(*change),
            )
        }

        fn status(&mut self, app: u64, op: u64, object: u64, payload: &[u8]) -> u64 {
            self.run(app, HOME, op, object, 0, payload).0
        }

        /// Creates file `name` in folder `folder` through `directory`; its id.
        fn create(&mut self, app: u64, directory: u64, folder: u64, name: &[u8]) -> u64 {
            let (status, bytes) = self.run(app, directory, OBJECT_OP_CREATE_FILE, folder, 0, name);
            assert_eq!(status, OBJECT_STATUS_OK);
            FolderRecord::decode(&bytes.unwrap()).unwrap().id
        }

        fn home_folder(&self) -> u64 {
            resolve_folder_directory(&self.store, HOME).unwrap()
        }
    }

    #[test]
    fn one_read_is_one_record_and_five_reads_count_five() {
        let mut h = Harness::new();
        let file = h.create(SHELL, HOME, HOME, b"notes.txt");
        assert_eq!(
            h.status(SHELL, OBJECT_OP_WRITE, file, b"hello"),
            OBJECT_STATUS_OK
        );
        h.reported.clear();
        assert_eq!(h.status(SHELL, OBJECT_OP_READ, file, &[]), OBJECT_STATUS_OK);
        assert_eq!(h.reported, vec![(SHELL, file, FileAccess::Read)]);
        for _ in 0..4 {
            assert_eq!(
                h.run(SHELL, HOME, OBJECT_OP_READ_AT, file, 0, &[0; 5]).0,
                OBJECT_STATUS_OK
            );
        }
        assert_eq!(h.reported.len(), 1, "later reads only count");
        assert_eq!(h.ledger.count_of(SHELL, file, FileAccess::Read), 5);
        let entry = h
            .ledger
            .entries()
            .iter()
            .find(|entry| entry.mode == FileAccess::Read)
            .copied()
            .unwrap();
        assert_eq!((entry.directory, entry.count), (HOME, 5));
    }

    /// #410: repeats are reported, as a count since the last report, at most once per
    /// interval, on a request of the same (app, object, mode).
    #[test]
    fn repeats_are_reported_once_an_interval_has_passed() {
        let mut h = Harness::new();
        let file = h.create(SHELL, HOME, HOME, b"notes.txt");
        assert_eq!(
            h.status(SHELL, OBJECT_OP_WRITE, file, b"hello"),
            OBJECT_STATUS_OK
        );
        h.reported.clear();
        h.counts.clear();
        let read = |h: &mut Harness| {
            assert_eq!(
                h.run(SHELL, HOME, OBJECT_OP_READ_AT, file, 0, &[0; 5]).0,
                OBJECT_STATUS_OK
            )
        };
        h.now_ms = 1_000;
        read(&mut h);
        for _ in 0..3 {
            h.now_ms += 1_000;
            read(&mut h);
        }
        assert_eq!(h.counts, [1], "the first read only");
        h.now_ms = 1_000 + REPEAT_REPORT_INTERVAL_MS;
        read(&mut h);
        assert_eq!(h.counts, [1, 4]);
        h.now_ms += REPEAT_REPORT_INTERVAL_MS - 1;
        read(&mut h);
        h.now_ms += 1;
        read(&mut h);
        assert_eq!(h.counts, [1, 4, 2]);
        assert_eq!(h.reported, vec![(SHELL, file, FileAccess::Read); 3]);
        assert_eq!(h.ledger.count_of(SHELL, file, FileAccess::Read), 7);
    }

    /// #509: a folder op is recorded on the child it changes, by store id, which a rename and
    /// a move keep; listing and looking up are reads of the folder.
    #[test]
    fn folder_ops_are_creates_renames_moves_and_deletes_of_their_children() {
        let mut h = Harness::new();
        let home = h.home_folder();
        let docs = resolve_folder_directory(&h.store, DOCS).unwrap();
        let file = h.create(SHELL, HOME, HOME, b"draft.txt");
        assert_eq!(h.reported, vec![(SHELL, file, FileAccess::Create)]);
        h.reported.clear();
        let (rename, len) = encode_rename(b"draft.txt", b"final.txt").unwrap();
        assert_eq!(
            h.run(SHELL, HOME, OBJECT_OP_RENAME, HOME, HOME, &rename[..len])
                .0,
            OBJECT_STATUS_OK
        );
        let (moving, len) = encode_rename(b"final.txt", b"final.txt").unwrap();
        assert_eq!(
            h.run(SHELL, HOME, OBJECT_OP_RENAME, HOME, docs, &moving[..len])
                .0,
            OBJECT_STATUS_OK
        );
        // The second rename is a repeat of the same (app, object, mode): counted only.
        assert_eq!(h.reported, vec![(SHELL, file, FileAccess::Rename)]);
        // A rename onto a file deletes that file, and says so.
        let old = h.create(SHELL, HOME, HOME, b"old.txt");
        let new = h.create(SHELL, HOME, HOME, b"new.txt");
        h.reported.clear();
        let (over, len) = encode_rename(b"new.txt", b"old.txt").unwrap();
        assert_eq!(
            h.run(SHELL, HOME, OBJECT_OP_RENAME, HOME, HOME, &over[..len])
                .0,
            OBJECT_STATUS_OK
        );
        assert_eq!(
            h.reported,
            vec![
                (SHELL, new, FileAccess::Rename),
                (SHELL, old, FileAccess::Delete)
            ]
        );
        assert_eq!(h.ledger.count_of(SHELL, file, FileAccess::Rename), 2);
        h.reported.clear();
        assert_eq!(
            h.run(SHELL, HOME, OBJECT_OP_LIST, HOME, 0, &[]).0,
            OBJECT_STATUS_OK
        );
        assert_eq!(
            h.run(EDITOR, DOCS, OBJECT_OP_LOOKUP, DOCS, 0, b"final.txt")
                .0,
            OBJECT_STATUS_OK
        );
        assert_eq!(
            h.run(EDITOR, DOCS, OBJECT_OP_REMOVE, DOCS, 0, b"final.txt")
                .0,
            OBJECT_STATUS_OK
        );
        let (status, bytes) = h.run(SHELL, HOME, OBJECT_OP_CREATE_FOLDER, HOME, 0, b"Pictures");
        assert_eq!(status, OBJECT_STATUS_OK);
        let pictures = FolderRecord::decode(&bytes.unwrap()).unwrap().id;
        // Listing home through home's capability is a read of home, by its fixed id, and so
        // for Documents through its own.
        assert_eq!(
            h.reported,
            vec![
                (SHELL, HOME, FileAccess::Read),
                (EDITOR, DOCS, FileAccess::Read),
                (EDITOR, file, FileAccess::Delete),
                (SHELL, pictures, FileAccess::Create),
            ]
        );
        assert_eq!(
            h.run(SHELL, HOME, OBJECT_OP_LIST, docs, 0, &[]).0,
            OBJECT_STATUS_OK
        );
        assert_eq!(h.reported.last(), Some(&(SHELL, docs, FileAccess::Read)));
        assert_ne!(home, docs);
    }

    /// #509: a handle on a folder within home is ledgered like home; a folder outside it is
    /// not, and neither is an app's own state directory (#464).
    #[test]
    fn only_folders_within_home_are_recorded() {
        let mut h = Harness::new();
        let (status, bytes) = h.run(SHELL, HOME, OBJECT_OP_CREATE_FOLDER, HOME, 0, b"Pictures");
        assert_eq!(status, OBJECT_STATUS_OK);
        let pictures = FolderRecord::decode(&bytes.unwrap()).unwrap().id;
        h.reported.clear();
        let photo = h.create(EDITOR, pictures, pictures, b"cat.png");
        assert_eq!(h.reported, vec![(EDITOR, photo, FileAccess::Create)]);
        assert_eq!(h.ledger.entries()[1].directory, pictures);
        h.reported.clear();
        // The storage probe's folder is not a user's.
        let probe = STORAGE_PROBE_FOLDER_ID;
        let file = h.create(EDITOR, probe, probe, b"x");
        assert_eq!(
            h.run(EDITOR, probe, OBJECT_OP_WRITE_AT, file, 0, b"bytes")
                .0,
            OBJECT_STATUS_OK
        );
        // Nor is an app's state directory, a table directory.
        let state = app_state_directory_id(0x5303);
        for (op, object, payload) in [
            (OBJECT_OP_WRITE_AT, state + 1, &b"scrollback=1000\n"[..]),
            (OBJECT_OP_COMMIT, state, &[]),
            (OBJECT_OP_READ_AT, state + 1, &[0; 16]),
            (OBJECT_OP_DELETE, state + 1, &[]),
        ] {
            assert_eq!(
                h.run(EDITOR, state, op, object, 0, payload).0,
                OBJECT_STATUS_OK
            );
        }
        assert!(h.reported.is_empty(), "{:?}", h.reported);
    }

    #[test]
    fn two_apps_reading_one_object_are_two_records() {
        let mut h = Harness::new();
        let file = h.create(SHELL, HOME, HOME, b"shared");
        assert_eq!(
            h.status(SHELL, OBJECT_OP_WRITE, file, b"x"),
            OBJECT_STATUS_OK
        );
        h.reported.clear();
        assert_eq!(h.status(SHELL, OBJECT_OP_READ, file, &[]), OBJECT_STATUS_OK);
        assert_eq!(
            h.status(EDITOR, OBJECT_OP_READ, file, &[]),
            OBJECT_STATUS_OK
        );
        assert_eq!(
            h.status(EDITOR, OBJECT_OP_READ, file, &[]),
            OBJECT_STATUS_OK
        );
        assert_eq!(
            h.reported,
            vec![
                (SHELL, file, FileAccess::Read),
                (EDITOR, file, FileAccess::Read)
            ]
        );
        assert_eq!(h.ledger.count_of(EDITOR, file, FileAccess::Read), 2);
    }

    /// #414: a home capability reaches Documents' files, and a Documents capability reaches
    /// them on its own; both are recorded, each with its own directory.
    #[test]
    fn documents_is_recorded_through_its_own_or_homes_capability() {
        let mut h = Harness::new();
        // Through home, Documents is named by its store id, as a lookup finds it.
        let docs = resolve_folder_directory(&h.store, DOCS).unwrap();
        let letter = h.create(SHELL, HOME, docs, b"letter.txt");
        assert_eq!(
            h.run(EDITOR, DOCS, OBJECT_OP_WRITE_AT, letter, 0, b"Dear")
                .0,
            OBJECT_STATUS_OK
        );
        assert_eq!(
            h.run(SHELL, HOME, OBJECT_OP_READ_AT, letter, 0, &[0; 4]).0,
            OBJECT_STATUS_OK
        );
        assert_eq!(
            h.reported,
            vec![
                (SHELL, letter, FileAccess::Create),
                (EDITOR, letter, FileAccess::Write),
                (SHELL, letter, FileAccess::Read)
            ]
        );
        assert_eq!(h.ledger.entries()[0].directory, HOME);
        assert_eq!(h.ledger.entries()[1].directory, DOCS);
    }

    #[test]
    fn a_truncate_counts_only_when_it_changes_the_length() {
        let mut h = Harness::new();
        let file = h.create(SHELL, HOME, HOME, b"f");
        h.reported.clear();
        assert_eq!(
            h.run(SHELL, HOME, OBJECT_OP_TRUNCATE, file, 0, &[]).0,
            OBJECT_STATUS_OK
        );
        assert!(h.reported.is_empty());
        assert_eq!(
            h.run(SHELL, HOME, OBJECT_OP_WRITE_AT, file, 0, b"abc").0,
            OBJECT_STATUS_OK
        );
        assert_eq!(
            h.run(SHELL, HOME, OBJECT_OP_TRUNCATE, file, 0, &[]).0,
            OBJECT_STATUS_OK
        );
        assert_eq!(h.reported, vec![(SHELL, file, FileAccess::Write)]);
        assert_eq!(h.ledger.count_of(SHELL, file, FileAccess::Write), 2);
    }

    #[test]
    fn unledgered_directories_plain_objects_and_failed_requests_record_nothing() {
        let mut h = Harness::new();
        // A service's own store, such as the audit store, and an object reached by its own
        // capability.
        let audit_store = 0x004F_0000;
        assert_eq!(
            h.run(
                SHELL,
                audit_store,
                OBJECT_OP_WRITE,
                audit_store + 1,
                0,
                b"x"
            )
            .0,
            OBJECT_STATUS_OK
        );
        assert_eq!(
            h.run(SHELL, OBJECT_NO_DIRECTORY, OBJECT_OP_WRITE, 0x10, 0, b"x")
                .0,
            OBJECT_STATUS_OK
        );
        // A lookup of a missing file touched nothing; a commit is no access.
        assert_eq!(
            h.run(SHELL, HOME, OBJECT_OP_LOOKUP, HOME, 0, b"missing").0,
            OBJECT_STATUS_NOT_FOUND
        );
        assert_eq!(
            h.status(SHELL, OBJECT_OP_COMMIT, HOME, &[]),
            OBJECT_STATUS_OK
        );
        assert!(h.reported.is_empty());
        assert!(h.ledger.entries().is_empty());
    }

    #[test]
    fn a_full_ledger_counts_what_it_cannot_keep() {
        let file = 0x8000_0000_0000_0009;
        let mut ledger = AccessLedger::new();
        for app in 0..ACCESS_LEDGER_CAPACITY as u64 {
            assert_eq!(
                ledger.note(app, file, HOME, FileAccess::Read, 0),
                Noted::First
            );
        }
        assert_eq!(
            ledger.note(9999, file, HOME, FileAccess::Read, 0),
            Noted::Lost
        );
        assert_eq!(
            ledger.note(0, file, HOME, FileAccess::Read, 0),
            Noted::Repeat(2)
        );
        assert_eq!(ledger.lost(), 1);
    }

    /// #561: the write that completes `NAME.app` with a record for `NAME` reports an install,
    /// and the removal of such a file reports a removal with the record removed; nothing else
    /// does: an empty claim, a record for another name, a partial write, a file outside the
    /// apps folder, or a failed request.
    #[test]
    fn installs_and_removals_in_the_apps_folder_are_reported_with_their_record() {
        const APPS: u64 = APPS_DIRECTORY_ID;
        let record = InstallRecord::new(b"greeter", 0x8000, [1, 2, 3], 1 << 1, 1 << 1, 9, [5; 32])
            .unwrap()
            .encode();
        let mut h = Harness::new();
        let claim = h.create(SHELL, APPS, APPS, b"greeter.app");
        let other = h.create(SHELL, APPS, APPS, b"other.app");
        let package = h.create(SHELL, APPS, APPS, b"greeter.csapp");
        let in_home = h.create(SHELL, HOME, HOME, b"greeter.app");
        assert!(h.apps.is_empty(), "a claim is not an install");
        // Not a whole record, a record for another name, the package, a home file.
        for (directory, object, offset, bytes) in [
            (APPS, claim, 0, &record[..64]),
            (APPS, claim, 64, &record[..64]),
            (APPS, other, 0, &record[..]),
            (APPS, package, 0, &record[..]),
            (HOME, in_home, 0, &record[..]),
        ] {
            let status = h
                .run(SHELL, directory, OBJECT_OP_WRITE_AT, object, offset, bytes)
                .0;
            assert_eq!(status, OBJECT_STATUS_OK);
        }
        assert!(h.apps.is_empty(), "{:?}", h.apps);
        // The claim now holds 128 bytes; a fresh claim is written whole.
        h.run(SHELL, APPS, OBJECT_OP_TRUNCATE, claim, 0, &[]);
        let (status, _) = h.run(SHELL, APPS, OBJECT_OP_WRITE_AT, claim, 0, &record);
        assert_eq!(status, OBJECT_STATUS_OK);
        assert_eq!(
            h.apps,
            [AppChange {
                object: claim,
                removed: false,
                record
            }]
        );
        // A write past a record's length is no record: the file is longer than one.
        h.run(SHELL, APPS, OBJECT_OP_WRITE_AT, claim, 128, b"x");
        h.run(SHELL, APPS, OBJECT_OP_WRITE_AT, claim, 0, &record);
        assert_eq!(h.apps.len(), 1);
        h.run(SHELL, APPS, OBJECT_OP_TRUNCATE, claim, 128, &[]);
        h.status(SHELL, OBJECT_OP_COMMIT, APPS, &[]);

        // Removing the record reports its number; removing a damaged one reports nothing.
        let (status, _) = h.run(SHELL, APPS, OBJECT_OP_REMOVE, APPS, 0, b"greeter.app");
        assert_eq!(status, OBJECT_STATUS_OK);
        assert_eq!(
            h.apps[1],
            AppChange {
                object: claim,
                removed: true,
                record
            }
        );
        h.run(SHELL, APPS, OBJECT_OP_REMOVE, APPS, 0, b"other.app");
        h.run(SHELL, APPS, OBJECT_OP_REMOVE, APPS, 0, b"greeter.csapp");
        // A removal that fails reports nothing.
        let (status, _) = h.run(SHELL, APPS, OBJECT_OP_REMOVE, APPS, 0, b"greeter.app");
        assert_eq!(status, OBJECT_STATUS_NOT_FOUND);
        assert_eq!(h.apps.len(), 2);
    }
}
