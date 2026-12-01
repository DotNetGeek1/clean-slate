//! Which app touched which file (#409, the privacy ledger's file half, #407).
//!
//! The kernel attests every object request's app and the directory capability that
//! authorised it ([`ObjectServiceRequest::app`], [`ObjectServiceRequest::directory`]). For
//! requests through a ledgered directory ([`is_ledgered`]), the storage service works out
//! what each request does to which object ([`accesses_of`]) and keeps one [`AccessEntry`] per
//! (app, object, mode) in an [`AccessLedger`]: the first access is reported to the kernel,
//! which writes it into the audit log; later ones add to the entry's count, and (#410) an
//! entry reports the accesses since its last report at most once per
//! [`REPEAT_REPORT_INTERVAL_MS`], on a request of that (app, object, mode), so a polling app
//! costs a record per entry per interval and the ledger's counts trail by that interval at
//! most. Repeats the service has not reported when it stops or the app stops accessing the
//! entry stay uncounted in the ledger.
//!
//! Names stay out of it. An app writes the directory's name table itself, so a name it gives
//! is not evidence; the service records the object id, and the ledger (#410) resolves it to a
//! name by reading the table at query time. What a table write does is read from the table
//! itself: the service decodes the table it holds and the one being written, and a slot that
//! gains a name is a [`FileAccess::Create`] of its entry, one that loses its name a
//! [`FileAccess::Delete`], and one whose name changes a [`FileAccess::Rename`]. A table write
//! that changes only lengths records nothing: the entry writes it follows were recorded.
//!
//! Folders (#509): through a folder directory whose folder is in a ledgered fixed-id folder's
//! subtree ([`folder_is_ledgered`]), a folder op is recorded on the child it changes, named by
//! its store id: a create ([`created_access`], once the store has given the id), a remove
//! ([`FileAccess::Delete`]) and a rename or move ([`FileAccess::Rename`]); a list, lookup or
//! open is a [`FileAccess::Read`] of the folder, and the byte ops are recorded on the file as
//! they are on a table directory's entry. The folder directories are ledgered by the service,
//! which knows the tree; the kernel takes such a record for any store id.

use alloc::vec::Vec;
use clean_slate_block::BlockDevice;
use clean_slate_native_abi::directory::{
    covers, entry_object_id, is_ledgered, is_table_under, DirectoryTable, DIRECTORY_MAX_ENTRIES,
    DIRECTORY_TABLE_BYTES,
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

/// What `request` would do, and to which objects, worked out before it is served (a table
/// write is compared with the table it replaces). Empty for a request no ledgered
/// directory's capability authorised, and for a commit.
pub fn accesses_of<D: BlockDevice>(
    store: &ObjectStore<D>,
    request: &ObjectServiceRequest,
    payload: &[u8],
) -> Vec<(u64, FileAccess)> {
    let directory = request.directory;
    let object = request.object_id;
    let mut out = Vec::new();
    if directory != OBJECT_NO_DIRECTORY && is_folder_directory(directory) {
        return folder_accesses(store, request, payload);
    }
    if directory == OBJECT_NO_DIRECTORY || !is_ledgered(directory) {
        return out;
    }
    if object != directory && !covers(directory, object) {
        return out;
    }
    let mode = match request.op {
        OBJECT_OP_READ | OBJECT_OP_READ_AT => Some(FileAccess::Read),
        OBJECT_OP_DELETE => Some(FileAccess::Delete),
        OBJECT_OP_WRITE | OBJECT_OP_WRITE_AT if is_table_under(directory, object) => {
            match table_change(store, request, payload) {
                Some(changes) => {
                    out.extend(changes);
                    None
                }
                None => Some(FileAccess::Write),
            }
        }
        OBJECT_OP_WRITE | OBJECT_OP_WRITE_AT => Some(FileAccess::Write),
        OBJECT_OP_TRUNCATE => {
            let current = store.object_len(object).unwrap_or(0) as u64;
            (current != request.offset).then_some(FileAccess::Write)
        }
        _ => None,
    };
    if let Some(mode) = mode {
        out.push((object, mode));
    }
    out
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
        | OBJECT_OP_OPEN_FOLDER => Some((target, FileAccess::Read)),
        OBJECT_OP_WRITE | OBJECT_OP_WRITE_AT => Some((target, FileAccess::Write)),
        OBJECT_OP_TRUNCATE => {
            let current = store.object_len(target).unwrap_or(0) as u64;
            (current != request.offset).then_some((target, FileAccess::Write))
        }
        OBJECT_OP_DELETE => Some((target, FileAccess::Delete)),
        OBJECT_OP_REMOVE => child(payload).map(|id| (id, FileAccess::Delete)),
        OBJECT_OP_RENAME => decode_rename(payload)
            .ok()
            .and_then(|(from, _)| child(from))
            .map(|id| (id, FileAccess::Rename)),
        _ => None,
    };
    out.extend(access);
    out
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

/// The creates, deletes and renames a whole-table write makes, or `None` when the write is
/// not a whole table that decodes (it is then a plain write of the table object).
fn table_change<D: BlockDevice>(
    store: &ObjectStore<D>,
    request: &ObjectServiceRequest,
    payload: &[u8],
) -> Option<Vec<(u64, FileAccess)>> {
    let whole = request.offset == 0 && payload.len() == DIRECTORY_TABLE_BYTES;
    if !whole {
        return None;
    }
    let new = DirectoryTable::decode(payload).ok()?;
    let mut bytes = [0u8; DIRECTORY_TABLE_BYTES];
    let old = match store.read_object_at(request.object_id, 0, &mut bytes) {
        Ok(DIRECTORY_TABLE_BYTES) => DirectoryTable::decode(&bytes).ok()?,
        // A directory never written, or one cut short, has no names yet.
        Ok(_) | Err(_) => DirectoryTable::empty(),
    };
    let mut changes = Vec::new();
    for slot in 0..DIRECTORY_MAX_ENTRIES {
        let mode = match (old.entry(slot), new.entry(slot)) {
            (None, Some(_)) => FileAccess::Create,
            (Some(_), None) => FileAccess::Delete,
            (Some(before), Some(after)) if before.name() != after.name() => FileAccess::Rename,
            _ => continue,
        };
        changes.push((entry_object_id(request.object_id, slot), mode));
    }
    Some(changes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::serve_recorded;
    use alloc::vec;
    use clean_slate_block::fake::FakeBlockDevice;
    use clean_slate_block::{BlockDeviceId, BlockGeometry};
    use clean_slate_native_abi::directory::HOME_DIRECTORY_ID;
    use clean_slate_service_fixtures::{
        OBJECT_OP_COMMIT, OBJECT_STATUS_NOT_FOUND, OBJECT_STATUS_OK,
    };

    const BUDGET: u64 = 64 * 1024;
    const SHELL: u64 = 7;
    const EDITOR: u64 = 9;
    const HOME: u64 = HOME_DIRECTORY_ID;
    const FILE: u64 = HOME + 1;

    struct Harness {
        store: ObjectStore<FakeBlockDevice>,
        ledger: AccessLedger,
        reported: Vec<(u64, u64, FileAccess)>,
        counts: Vec<u64>,
        now_ms: u64,
    }

    impl Harness {
        fn new() -> Self {
            let geometry = BlockGeometry::new(BlockDeviceId::new(40), 512, 512, 8, false).unwrap();
            Self {
                store: ObjectStore::format(FakeBlockDevice::new(geometry).unwrap()).unwrap(),
                ledger: AccessLedger::new(),
                reported: Vec::new(),
                counts: Vec::new(),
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
        ) -> u64 {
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
            )
            .0
        }

        fn home(&mut self, app: u64, op: u64, object: u64, payload: &[u8]) -> u64 {
            self.run(app, HOME, op, object, 0, payload)
        }

        fn write_table(&mut self, app: u64, table: &DirectoryTable) {
            let bytes = table.encode();
            assert_eq!(
                self.run(app, HOME, OBJECT_OP_WRITE_AT, HOME, 0, &bytes),
                OBJECT_STATUS_OK
            );
            assert_eq!(
                self.home(app, OBJECT_OP_COMMIT, HOME, &[]),
                OBJECT_STATUS_OK
            );
        }
    }

    #[test]
    fn one_read_is_one_record_and_five_reads_count_five() {
        let mut h = Harness::new();
        assert_eq!(
            h.home(SHELL, OBJECT_OP_WRITE, FILE, b"hello"),
            OBJECT_STATUS_OK
        );
        h.reported.clear();
        assert_eq!(h.home(SHELL, OBJECT_OP_READ, FILE, &[]), OBJECT_STATUS_OK);
        assert_eq!(h.reported, vec![(SHELL, FILE, FileAccess::Read)]);
        for _ in 0..4 {
            assert_eq!(
                h.run(SHELL, HOME, OBJECT_OP_READ_AT, FILE, 0, &[0; 5]),
                OBJECT_STATUS_OK
            );
        }
        assert_eq!(h.reported.len(), 1, "later reads only count");
        assert_eq!(h.ledger.count_of(SHELL, FILE, FileAccess::Read), 5);
        let entry = h.ledger.entries()[1];
        assert_eq!((entry.directory, entry.count), (HOME, 5));
    }

    /// #410: repeats are reported, as a count since the last report, at most once per
    /// interval, on a request of the same (app, object, mode).
    #[test]
    fn repeats_are_reported_once_an_interval_has_passed() {
        let mut h = Harness::new();
        assert_eq!(
            h.home(SHELL, OBJECT_OP_WRITE, FILE, b"hello"),
            OBJECT_STATUS_OK
        );
        h.reported.clear();
        h.counts.clear();
        let read = |h: &mut Harness| {
            assert_eq!(
                h.run(SHELL, HOME, OBJECT_OP_READ_AT, FILE, 0, &[0; 5]),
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
        assert_eq!(h.reported, vec![(SHELL, FILE, FileAccess::Read); 3]);
        assert_eq!(h.ledger.count_of(SHELL, FILE, FileAccess::Read), 7);
    }

    #[test]
    fn a_write_then_a_delete_is_two_records() {
        let mut h = Harness::new();
        assert_eq!(h.home(SHELL, OBJECT_OP_WRITE, FILE, b"x"), OBJECT_STATUS_OK);
        assert_eq!(h.home(SHELL, OBJECT_OP_DELETE, FILE, &[]), OBJECT_STATUS_OK);
        assert_eq!(
            h.reported,
            vec![
                (SHELL, FILE, FileAccess::Write),
                (SHELL, FILE, FileAccess::Delete)
            ]
        );
    }

    #[test]
    fn two_apps_reading_one_object_are_two_records() {
        let mut h = Harness::new();
        assert_eq!(h.home(SHELL, OBJECT_OP_WRITE, FILE, b"x"), OBJECT_STATUS_OK);
        h.reported.clear();
        assert_eq!(h.home(SHELL, OBJECT_OP_READ, FILE, &[]), OBJECT_STATUS_OK);
        assert_eq!(h.home(EDITOR, OBJECT_OP_READ, FILE, &[]), OBJECT_STATUS_OK);
        assert_eq!(h.home(EDITOR, OBJECT_OP_READ, FILE, &[]), OBJECT_STATUS_OK);
        assert_eq!(
            h.reported,
            vec![
                (SHELL, FILE, FileAccess::Read),
                (EDITOR, FILE, FileAccess::Read)
            ]
        );
        assert_eq!(h.ledger.count_of(EDITOR, FILE, FileAccess::Read), 2);
    }

    #[test]
    fn table_writes_are_creates_renames_and_deletes_of_their_entries() {
        let mut h = Harness::new();
        let mut table = DirectoryTable::empty();
        table.create_at(0, b"notes.txt").unwrap();
        table.create_at(1, b"todo").unwrap();
        h.write_table(SHELL, &table);
        assert_eq!(
            h.reported,
            vec![
                (SHELL, HOME + 1, FileAccess::Create),
                (SHELL, HOME + 2, FileAccess::Create)
            ]
        );
        h.reported.clear();
        // A length change alone records nothing: the entry write it follows was recorded.
        table.entry_mut(0).unwrap().len = 4;
        h.write_table(SHELL, &table);
        assert!(h.reported.is_empty());
        table.rename(0, b"done.txt").unwrap();
        table.remove(1);
        h.write_table(SHELL, &table);
        assert_eq!(
            h.reported,
            vec![
                (SHELL, HOME + 1, FileAccess::Rename),
                (SHELL, HOME + 2, FileAccess::Delete)
            ]
        );
        // Listing the directory is a read of its table.
        h.reported.clear();
        assert_eq!(
            h.run(SHELL, HOME, OBJECT_OP_READ_AT, HOME, 0, &[0; 512]),
            OBJECT_STATUS_OK
        );
        assert_eq!(h.reported, vec![(SHELL, HOME, FileAccess::Read)]);
    }

    /// #464: an app's own state directory holds no user file, so nothing an app does in it,
    /// creating, writing, reading or deleting, is recorded, while the same app's home access
    /// still is.
    #[test]
    fn an_apps_own_state_is_never_recorded() {
        use clean_slate_native_abi::directory::app_state_directory_id;
        let state = app_state_directory_id(0x5303);
        let mut h = Harness::new();
        let mut table = DirectoryTable::empty();
        table.create_at(0, b"settings").unwrap();
        let bytes = table.encode();
        for (op, object, payload) in [
            (OBJECT_OP_WRITE_AT, state, &bytes[..]),
            (OBJECT_OP_WRITE_AT, state + 1, b"scrollback=1000\n"),
            (OBJECT_OP_COMMIT, state, &[]),
            (OBJECT_OP_READ_AT, state, &[0; 512]),
            (OBJECT_OP_READ_AT, state + 1, &[0; 16]),
            (OBJECT_OP_TRUNCATE, state + 1, &[]),
            (OBJECT_OP_DELETE, state + 1, &[]),
        ] {
            assert_eq!(
                h.run(EDITOR, state, op, object, 0, payload),
                OBJECT_STATUS_OK,
                "op {op}"
            );
        }
        assert!(h.reported.is_empty(), "{:?}", h.reported);
        assert!(h.ledger.entries().is_empty());
        assert_eq!(
            h.home(EDITOR, OBJECT_OP_WRITE, FILE, b"hello"),
            OBJECT_STATUS_OK
        );
        assert_eq!(h.reported, vec![(EDITOR, FILE, FileAccess::Write)]);
    }

    /// #414: the home capability reaches the Documents folder's table and files, and a
    /// Documents capability reaches them on its own; both are recorded.
    #[test]
    fn documents_is_recorded_through_its_own_or_homes_capability() {
        use clean_slate_native_abi::directory::DOCUMENTS_DIRECTORY_ID as DOCS;
        let mut h = Harness::new();
        let mut table = DirectoryTable::empty();
        table.create_at(0, b"letter.txt").unwrap();
        let bytes = table.encode();
        assert_eq!(
            h.run(SHELL, HOME, OBJECT_OP_WRITE_AT, DOCS, 0, &bytes),
            OBJECT_STATUS_OK
        );
        assert_eq!(
            h.run(EDITOR, DOCS, OBJECT_OP_WRITE_AT, DOCS + 1, 0, b"Dear"),
            OBJECT_STATUS_OK
        );
        assert_eq!(
            h.run(SHELL, HOME, OBJECT_OP_READ_AT, DOCS + 1, 0, &[0; 4]),
            OBJECT_STATUS_OK
        );
        assert_eq!(
            h.reported,
            vec![
                (SHELL, DOCS + 1, FileAccess::Create),
                (EDITOR, DOCS + 1, FileAccess::Write),
                (SHELL, DOCS + 1, FileAccess::Read)
            ]
        );
        assert_eq!(h.ledger.entries()[0].directory, HOME);
        assert_eq!(h.ledger.entries()[1].directory, DOCS);
    }

    #[test]
    fn a_table_write_that_does_not_decode_is_a_write_of_the_table() {
        let mut h = Harness::new();
        assert_eq!(
            h.run(SHELL, HOME, OBJECT_OP_WRITE_AT, HOME, 0, &[0xAA; 512]),
            OBJECT_STATUS_OK
        );
        assert_eq!(h.reported, vec![(SHELL, HOME, FileAccess::Write)]);
    }

    #[test]
    fn a_truncate_counts_only_when_it_changes_the_length() {
        let mut h = Harness::new();
        // `Directory::create` empties a slot's object before naming it: nothing to record.
        assert_eq!(
            h.run(SHELL, HOME, OBJECT_OP_TRUNCATE, FILE, 0, &[]),
            OBJECT_STATUS_OK
        );
        assert!(h.reported.is_empty());
        assert_eq!(
            h.run(SHELL, HOME, OBJECT_OP_WRITE_AT, FILE, 0, b"abc"),
            OBJECT_STATUS_OK
        );
        assert_eq!(
            h.run(SHELL, HOME, OBJECT_OP_TRUNCATE, FILE, 0, &[]),
            OBJECT_STATUS_OK
        );
        assert_eq!(h.reported, vec![(SHELL, FILE, FileAccess::Write)]);
        assert_eq!(h.ledger.count_of(SHELL, FILE, FileAccess::Write), 2);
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
            ),
            OBJECT_STATUS_OK
        );
        assert_eq!(
            h.run(SHELL, OBJECT_NO_DIRECTORY, OBJECT_OP_WRITE, 0x10, 0, b"x"),
            OBJECT_STATUS_OK
        );
        // A read of a missing file touched nothing; a commit is no access.
        assert_eq!(
            h.home(SHELL, OBJECT_OP_READ, FILE + 3, &[]),
            OBJECT_STATUS_NOT_FOUND
        );
        assert_eq!(h.home(SHELL, OBJECT_OP_COMMIT, HOME, &[]), OBJECT_STATUS_OK);
        assert!(h.reported.is_empty());
        assert!(h.ledger.entries().is_empty());
    }

    #[test]
    fn a_full_ledger_counts_what_it_cannot_keep() {
        let mut ledger = AccessLedger::new();
        for app in 0..ACCESS_LEDGER_CAPACITY as u64 {
            assert_eq!(
                ledger.note(app, FILE, HOME, FileAccess::Read, 0),
                Noted::First
            );
        }
        assert_eq!(
            ledger.note(9999, FILE, HOME, FileAccess::Read, 0),
            Noted::Lost
        );
        assert_eq!(
            ledger.note(0, FILE, HOME, FileAccess::Read, 0),
            Noted::Repeat(2)
        );
        assert_eq!(ledger.lost(), 1);
    }
}
