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
//! The ledger holds [`ACCESS_LEDGER_CAPACITY`] entries. When it is full a new (app, object,
//! mode) takes the place of one already reported (#573: a Save in Documents makes a new
//! object each time, so a boot of ordinary saving fills it): first an entry of an object the
//! ledger itself saw deleted (a remove, a delete, or a rename over it: no request can name it
//! again); then one with no repeats left to report; then the one reported longest ago. That is
//! one pass over the entries, with no lookup in the store, so a full ledger costs a request
//! [`ACCESS_LEDGER_CAPACITY`] comparisons at most. Every entry's first access was reported when it
//! was made, so evicting loses no first access: an evicted (app, object, mode) that comes back
//! is reported as a first access again, which the audit log then holds twice. What an eviction
//! can lose is the repeats an entry had not reported yet, as a stop or an app that stops
//! accessing a file already does; they are counted in [`AccessLedger::lost`]. That count is
//! reported to the kernel (#623, `OBJECT_SUBOP_REPORT_REPEATS_LOST`), which records it naming
//! no app: [`AccessLedger::lost_to_report`] gives what has not been reported, at most once per
//! [`REPEAT_REPORT_INTERVAL_MS`], and a report the kernel did not keep leaves it to report
//! again ([`AccessLedger::lost_report_tried`]).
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
    app_of_record_file, reserved_app_name, InstallRecord, APPS_DIRECTORY_ID, APPS_MAX_INSTALLED,
    INSTALL_RECORD_BYTES, INSTALL_RECORD_VERSION, RECORD_SUFFIX,
};
use clean_slate_native_abi::directory::{
    is_folder_directory, is_tree_id, DOCUMENTS_DIRECTORY_ID, DOCUMENTS_SAVE_TEMP_NAME,
    FOLDER_DIRECTORIES,
};
use clean_slate_native_abi::object::{
    decode_rename, FileAccess, FolderRecord, FOLDER_RECORD_BYTES, OBJECT_OP_CREATE_FILE,
    OBJECT_OP_CREATE_FOLDER, OBJECT_OP_LIST, OBJECT_OP_LOOKUP, OBJECT_OP_OPEN_FOLDER,
    OBJECT_OP_REMOVE, OBJECT_OP_RENAME, OBJECT_SUBOP_RECORD_ACCESS,
    OBJECT_SUBOP_REPORT_REPEATS_LOST,
};
use clean_slate_service_fixtures::{
    ObjectServiceRequest, DOCUMENTS_SERVICE_ID, OBJECT_NO_DIRECTORY, OBJECT_OP_DELETE,
    OBJECT_OP_READ, OBJECT_OP_READ_AT, OBJECT_OP_TRUNCATE, OBJECT_OP_WRITE, OBJECT_OP_WRITE_AT,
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
    /// #573: the ledger noted a delete of the object (a remove, a delete, or a rename over
    /// it), so no request can name it again.
    pub gone: bool,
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
}

/// The boot's (app, object, mode) entries, in first-access order. It lives as long as the
/// service instance: a restarted service starts empty and reports first accesses again.
#[derive(Debug, Default)]
pub struct AccessLedger {
    entries: Vec<AccessEntry>,
    lost: u64,
    evicted: u64,
    /// #623: of [`Self::lost`], what the kernel has recorded.
    lost_reported: u64,
    /// #623: monotonic ms of the last report of lost repeats tried, kept or not.
    lost_tried_at_ms: Option<u64>,
}

impl AccessLedger {
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
            lost: 0,
            evicted: 0,
            lost_reported: 0,
            lost_tried_at_ms: None,
        }
    }

    /// Counts one access of `object` by `app` in `mode`, reached through `directory`, at
    /// monotonic time `now_ms`; a full ledger makes room as the module says. A delete marks
    /// every entry of `object` gone, whichever app's.
    pub fn note(
        &mut self,
        app: u64,
        object: u64,
        directory: u64,
        mode: FileAccess,
        now_ms: u64,
    ) -> Noted {
        if mode == FileAccess::Delete {
            for entry in self
                .entries
                .iter_mut()
                .filter(|entry| entry.object == object)
            {
                entry.gone = true;
            }
        }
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
        let entry = AccessEntry {
            app,
            object,
            directory,
            mode,
            count: 1,
            reported: 1,
            reported_at_ms: now_ms,
            gone: mode == FileAccess::Delete,
        };
        if self.entries.len() < ACCESS_LEDGER_CAPACITY {
            self.entries.push(entry);
            return Noted::First;
        }
        // Full: the entry to give up, by what giving it up costs. An object seen deleted comes
        // first, then an entry with nothing left to report, then the entry reported longest
        // ago. One pass, nothing looked up.
        let victim = self
            .entries
            .iter()
            .enumerate()
            .min_by_key(|(_, entry)| {
                (
                    !entry.gone,
                    entry.count > entry.reported,
                    entry.reported_at_ms,
                )
            })
            .map(|(index, _)| index);
        if let Some(index) = victim {
            let given_up = self.entries[index];
            self.lost = self.lost.saturating_add(given_up.count - given_up.reported);
            self.evicted = self.evicted.saturating_add(1);
            self.entries[index] = entry;
        }
        Noted::First
    }

    /// Notes the accesses of one request served `OBJECT_STATUS_OK`, and reports what is due to the
    /// kernel through `report`: the report's sub-operation, the object, the mode and the count.
    /// It says whether the kernel kept the record, which matters for lost repeats only: those a
    /// full ledger gave up unreported (#623) go last, with the request's first access, which the
    /// kernel checks as it checks an access report.
    pub fn record(
        &mut self,
        app: u64,
        directory: u64,
        accesses: &[(u64, FileAccess)],
        now_ms: u64,
        mut report: impl FnMut(u64, u64, FileAccess, u64) -> bool,
    ) {
        for &(object, mode) in accesses {
            let count = match self.note(app, object, directory, mode, now_ms) {
                Noted::First => 1,
                Noted::Report(count) => count,
                Noted::Repeat(_) => continue,
            };
            report(OBJECT_SUBOP_RECORD_ACCESS, object, mode, count);
        }
        if let (Some(&(object, mode)), Some(count)) =
            (accesses.first(), self.lost_to_report(now_ms))
        {
            let kept = report(OBJECT_SUBOP_REPORT_REPEATS_LOST, object, mode, count);
            self.lost_report_tried(count, now_ms, kept);
        }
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

    /// Repeat accesses a full ledger gave up unreported with the entries it evicted.
    pub fn lost(&self) -> u64 {
        self.lost
    }

    /// Entries a full ledger gave up to make room.
    pub fn evicted(&self) -> u64 {
        self.evicted
    }

    /// #623: the lost repeats to report to the kernel at monotonic time `now_ms`: those not
    /// yet reported, at most `u32::MAX` (the record's count), or `None` when there are none or
    /// a report was tried less than [`REPEAT_REPORT_INTERVAL_MS`] ago, kept or not. So a
    /// service reports its losses at most once per interval, with all gathered since.
    pub fn lost_to_report(&self, now_ms: u64) -> Option<u64> {
        let pending = self.lost.saturating_sub(self.lost_reported);
        let due = self
            .lost_tried_at_ms
            .is_none_or(|at| now_ms.saturating_sub(at) >= REPEAT_REPORT_INTERVAL_MS);
        (pending != 0 && due).then(|| pending.min(u64::from(u32::MAX)))
    }

    /// #623: a report of `count` lost repeats was tried at `now_ms`; `kept` says whether the
    /// kernel recorded it. One it did not keep stays to be reported at the next interval.
    pub fn lost_report_tried(&mut self, count: u64, now_ms: u64, kept: bool) {
        self.lost_tried_at_ms = Some(now_ms);
        if kept {
            self.lost_reported = self.lost_reported.saturating_add(count).min(self.lost);
        }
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

/// What the apps folder allows a request through its capability to do to install records
/// (#561), worked out before the request is served, as [`accesses_of`] is. The service
/// refuses every change to a `NAME.app` file that it could not report as one install or one
/// removal, so the audit record follows the store's state and not the shape of a request:
///
/// - a `WRITE`, or a `WRITE_AT` at offset 0, of exactly one install record, version 2
///   ([`INSTALL_RECORD_VERSION`]), naming the file's app, into an empty `NAME.app`: allowed,
///   and reported as an install once served. Any other write to a `.app` file (a part of a
///   record, a write past offset 0, a write into a file that already holds bytes, bytes that
///   are no version 2 record for its name) is refused. A record therefore never changes in
///   place: a change is a removal and an install, two records;
/// - a `TRUNCATE` of a `.app` file to anything but its current length: refused;
/// - a `REMOVE` of a `.app` file: allowed, and reported as a removal when the file held a
///   record (either version) naming its app;
/// - a `DELETE` of a `.app` file by id: refused (`REMOVE` is the way);
/// - a `RENAME` from or to a `.app` name: refused, so a record never arrives under, or
///   leaves, a name without a write or a removal;
/// - a `CREATE_FOLDER`: refused, so the folder is flat and every `.app` file in it is one the
///   loader reads (one below it, from an older store, is no install and is never reported);
/// - a `CREATE_FILE` of a `.app` name when the folder already holds [`APPS_MAX_INSTALLED`] of
///   them: refused;
/// - a record naming a reserved app name ([`reserved_app_name`]): refused as any record that
///   is not the file's is, so every record the service lets in is one the kernel reports.
///
/// `Err(())` to refuse (`OBJECT_STATUS_REFUSED`), `Ok(Some(change))` to report once served,
/// `Ok(None)` for anything else. Requests through any other capability reach no apps-folder
/// file.
#[allow(clippy::result_unit_err)]
pub fn apps_folder_rule<D: BlockDevice>(
    store: &ObjectStore<D>,
    request: &ObjectServiceRequest,
    payload: &[u8],
) -> Result<Option<AppChange>, ()> {
    if request.directory != APPS_DIRECTORY_ID {
        return Ok(None);
    }
    let Some(root) = resolve_folder_directory(store, APPS_DIRECTORY_ID) else {
        return Ok(None);
    };
    let is_record_name = |name: &[u8]| name.ends_with(RECORD_SUFFIX);
    // A byte op names its file by id: a `.app` file directly in the apps folder, where the
    // loader looks.
    let record_file = || {
        store
            .child(request.object_id)
            .filter(|file| file.kind == crate::ObjectKind::File)
            .filter(|file| is_record_name(file.name.as_bytes()))
            .filter(|file| store.parent(file.id) == Some(root))
    };
    match request.op {
        // Review N1a: the apps folder holds no folders, so every `.app` file is one the loader
        // reads.
        OBJECT_OP_CREATE_FOLDER => Err(()),
        // Review N1b: at most `APPS_MAX_INSTALLED` `.app` names in it, so the ledger's table of
        // installed names (twice that) is never full of programs not known to be removed.
        OBJECT_OP_CREATE_FILE if is_record_name(payload) => {
            let held = store.list(root).map_or(0, |children| {
                children
                    .iter()
                    .filter(|child| is_record_name(child.name.as_bytes()))
                    .count()
            });
            if held >= APPS_MAX_INSTALLED {
                Err(())
            } else {
                Ok(None)
            }
        }
        OBJECT_OP_WRITE | OBJECT_OP_WRITE_AT => {
            let Some(file) = record_file() else {
                return Ok(None);
            };
            let whole = request.op == OBJECT_OP_WRITE || request.offset == 0;
            // Review N1c: never a reserved name, which the kernel would not report.
            let record = InstallRecord::decode(payload).ok().filter(|record| {
                payload[8] == INSTALL_RECORD_VERSION
                    && app_of_record_file(file.name.as_bytes()) == Some(record.name())
                    && !reserved_app_name(record.name())
            });
            match record {
                Some(record) if whole && file.len == 0 => Ok(Some(AppChange {
                    object: file.id,
                    removed: false,
                    record: record.encode(),
                })),
                _ => Err(()),
            }
        }
        OBJECT_OP_TRUNCATE => match record_file() {
            Some(file) if file.len as u64 != request.offset => Err(()),
            _ => Ok(None),
        },
        OBJECT_OP_DELETE => match record_file() {
            Some(_) => Err(()),
            None => Ok(None),
        },
        OBJECT_OP_RENAME => match decode_rename(payload) {
            Ok((from, to)) if is_record_name(from) || is_record_name(to) => Err(()),
            _ => Ok(None),
        },
        OBJECT_OP_REMOVE => {
            let Some(target) = ledgered_target(store, request).filter(|target| *target == root)
            else {
                return Ok(None);
            };
            let Ok(name) = core::str::from_utf8(payload) else {
                return Ok(None);
            };
            let Some(file) = store
                .lookup(target, name)
                .ok()
                .filter(|file| file.kind == crate::ObjectKind::File && is_record_name(payload))
            else {
                return Ok(None);
            };
            let record = store
                .read_object_by_id(file.id)
                .ok()
                .and_then(|bytes| InstallRecord::decode(&bytes).ok())
                .filter(|record| app_of_record_file(payload) == Some(record.name()));
            Ok(record.map(|record| AppChange {
                object: file.id,
                removed: true,
                record: record.encode(),
            }))
        }
        _ => Ok(None),
    }
}

/// #573: whether `request` may touch the Documents app's save file
/// ([`DOCUMENTS_SAVE_TEMP_NAME`]) directly in the Documents folder. Only the Documents app
/// (the kernel-attested app [`DOCUMENTS_SERVICE_ID`], its row's own instance) through the
/// Documents folder's capability may: anything else that would create, remove, rename, move
/// it or a file onto its name, or read, write, truncate or delete it by its id, is refused
/// (`Err`). Listing and looking it up stay allowed: a name is no authority. So the save file
/// is always one the Documents app made, and nobody else can change what a save renames
/// over the file it saves.
#[allow(clippy::result_unit_err)]
pub fn documents_save_rule<D: BlockDevice>(
    store: &ObjectStore<D>,
    request: &ObjectServiceRequest,
    payload: &[u8],
) -> Result<(), ()> {
    let owner = request.app == u64::from(DOCUMENTS_SERVICE_ID.0)
        && request.directory == DOCUMENTS_DIRECTORY_ID;
    if owner || request.directory == OBJECT_NO_DIRECTORY || !is_folder_directory(request.directory)
    {
        return Ok(());
    }
    let (Some(documents), Some(root)) = (
        resolve_folder_directory(store, DOCUMENTS_DIRECTORY_ID),
        resolve_folder_directory(store, request.directory),
    ) else {
        return Ok(());
    };
    let name = core::str::from_utf8(DOCUMENTS_SAVE_TEMP_NAME).unwrap_or("");
    let in_documents =
        |id: u64| crate::service::reach(store, request.directory, root, id) == Some(documents);
    let touches = match request.op {
        OBJECT_OP_CREATE_FILE | OBJECT_OP_CREATE_FOLDER | OBJECT_OP_REMOVE => {
            payload == DOCUMENTS_SAVE_TEMP_NAME && in_documents(request.object_id)
        }
        OBJECT_OP_RENAME => decode_rename(payload).is_ok_and(|(from, to)| {
            (from == DOCUMENTS_SAVE_TEMP_NAME && in_documents(request.object_id))
                || (to == DOCUMENTS_SAVE_TEMP_NAME && in_documents(request.offset))
        }),
        OBJECT_OP_READ | OBJECT_OP_READ_AT | OBJECT_OP_WRITE | OBJECT_OP_WRITE_AT
        | OBJECT_OP_TRUNCATE | OBJECT_OP_DELETE => store
            .lookup(documents, name)
            .is_ok_and(|file| file.id == request.object_id),
        _ => false,
    };
    if touches {
        Err(())
    } else {
        Ok(())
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
        /// #623: the lost-repeats reports tried: the access they came with and the count.
        lost: Vec<(u64, FileAccess, u64)>,
        /// #623: whether the kernel keeps a lost-repeats report.
        keeps_lost: bool,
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
                lost: Vec::new(),
                keeps_lost: true,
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
            let lost = &mut self.lost;
            let keeps_lost = self.keeps_lost;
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
                |object, mode, count| {
                    lost.push((object, mode, count));
                    keeps_lost
                },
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

    /// #573: a full ledger gives up an entry instead of a first access: one of an object the
    /// store no longer has first, then one with nothing left to report, then the one reported
    /// longest ago. It never holds more than its capacity, and counts the repeats it gave up.
    #[test]
    fn a_full_ledger_makes_room_and_never_loses_a_first_access() {
        let mut ledger = AccessLedger::new();
        let file = |n: u64| 0x8000_0000_0000_0000 + n;
        for n in 0..ACCESS_LEDGER_CAPACITY as u64 {
            assert_eq!(
                ledger.note(SHELL, file(n), HOME, FileAccess::Read, n),
                Noted::First
            );
        }
        // Entry 3 has a repeat it has not reported.
        assert_eq!(
            ledger.note(SHELL, file(3), HOME, FileAccess::Read, 3),
            Noted::Repeat(2)
        );
        // #573 review N1: another app deletes file 7. The ledger marks every entry of it gone
        // from the delete it notes (no lookup in the store: `note` is given none), and that
        // entry is the one the delete's own new entry replaces.
        assert_eq!(
            ledger.note(EDITOR, file(7), HOME, FileAccess::Delete, 1000),
            Noted::First
        );
        assert_eq!(
            ledger.count_of(SHELL, file(7), FileAccess::Read),
            0,
            "gone first"
        );
        assert_eq!(ledger.count_of(EDITOR, file(7), FileAccess::Delete), 1);
        // Then the oldest with nothing to report: entry 0, not entry 3. The delete entry,
        // itself gone, would go before it: it is the newest, so the one after shows the order.
        assert_eq!(
            ledger.note(EDITOR, file(901), HOME, FileAccess::Read, 1001),
            Noted::First
        );
        assert_eq!(
            ledger.count_of(EDITOR, file(7), FileAccess::Delete),
            0,
            "gone, so first"
        );
        assert_eq!(
            ledger.note(EDITOR, file(902), HOME, FileAccess::Read, 1002),
            Noted::First
        );
        assert_eq!(ledger.count_of(SHELL, file(0), FileAccess::Read), 0);
        assert_eq!(ledger.count_of(SHELL, file(3), FileAccess::Read), 2);
        assert_eq!(ledger.lost(), 0, "nothing unreported given up yet");
        assert_eq!(ledger.entries().len(), ACCESS_LEDGER_CAPACITY);
        // Evicted, then seen again: a first access again.
        assert_eq!(
            ledger.note(SHELL, file(0), HOME, FileAccess::Read, 1003),
            Noted::First
        );
        // Only entries with unreported repeats left: the one reported longest ago goes, and
        // its repeat is counted lost.
        let mut ledger = AccessLedger::new();
        for n in 0..ACCESS_LEDGER_CAPACITY as u64 {
            ledger.note(SHELL, file(n), HOME, FileAccess::Read, 10 + n);
            ledger.note(SHELL, file(n), HOME, FileAccess::Read, 10 + n);
        }
        assert_eq!(
            ledger.note(EDITOR, file(999), HOME, FileAccess::Read, 5000),
            Noted::First
        );
        assert_eq!(ledger.count_of(SHELL, file(0), FileAccess::Read), 0);
        assert_eq!((ledger.lost(), ledger.evicted()), (1, 1));
        assert_eq!(ledger.entries().len(), ACCESS_LEDGER_CAPACITY);
    }

    /// #573 review N1: an app cycling reads over more objects than the ledger holds makes
    /// every request evict, and each eviction is one pass over the entries with nothing looked
    /// up in the store (`note` is given no store at all), so a request costs at most
    /// [`ACCESS_LEDGER_CAPACITY`] comparisons, however many objects the store holds.
    #[test]
    fn eviction_is_one_pass_with_no_store_lookup() {
        let mut ledger = AccessLedger::new();
        let file = |n: u64| 0x8000_0000_0000_0000 + n;
        // Every request past the capacity is a new (app, object, mode): each evicts.
        for n in 0..2000u64 {
            ledger.note(SHELL, file(n % 300), HOME, FileAccess::Read, n);
            ledger.note(EDITOR, file(n % 300), HOME, FileAccess::Write, n);
        }
        assert!(ledger.evicted() > 1000);
        assert_eq!(ledger.entries().len(), ACCESS_LEDGER_CAPACITY);
        // `note` takes no store and no lookup: the bound is in its signature, and its only
        // loop is over the entries.
        let _: fn(&mut AccessLedger, u64, u64, u64, FileAccess, u64) -> Noted = AccessLedger::note;
    }

    /// Fills `ledger` with entries of objects no request names, each with `repeats` repeats it
    /// has not reported, at time 0.
    fn fill_with_unreported(ledger: &mut AccessLedger, repeats: u64) {
        for n in 0..ACCESS_LEDGER_CAPACITY as u64 {
            for _ in 0..=repeats {
                ledger.note(SHELL, 0x8000_0000_0000_0000 + n, HOME, FileAccess::Read, 0);
            }
        }
    }

    /// #623: nothing lost, nothing to report; repeats given up unreported are reported once,
    /// then not again within the interval; what is lost meanwhile is gathered into the next
    /// report; a report the kernel did not keep stays to be reported at the next interval.
    #[test]
    fn lost_repeats_are_reported_at_most_once_per_interval_and_never_dropped() {
        let mut ledger = AccessLedger::new();
        let file = |n: u64| 0x9000_0000_0000_0000 + n;
        assert_eq!(ledger.lost_to_report(0), None);
        // Full of entries with nothing left to report: evicting loses nothing.
        for n in 0..ACCESS_LEDGER_CAPACITY as u64 {
            ledger.note(SHELL, file(n), HOME, FileAccess::Read, 0);
        }
        ledger.note(EDITOR, file(999), HOME, FileAccess::Read, 1);
        assert_eq!((ledger.evicted(), ledger.lost()), (1, 0));
        assert_eq!(
            ledger.lost_to_report(1),
            None,
            "nothing lost, nothing reported"
        );

        let mut ledger = AccessLedger::new();
        fill_with_unreported(&mut ledger, 2);
        ledger.note(EDITOR, file(1), HOME, FileAccess::Read, 5);
        assert_eq!(ledger.lost(), 2);
        assert_eq!(ledger.lost_to_report(5), Some(2));
        ledger.lost_report_tried(2, 5, true);
        assert_eq!(ledger.lost_to_report(5), None, "reported");
        // Two more evictions within the interval: gathered, not reported yet. (Each new entry
        // is given a repeat first, so it is not the one with nothing to report that goes.)
        ledger.note(EDITOR, file(1), HOME, FileAccess::Read, 6);
        ledger.note(EDITOR, file(2), HOME, FileAccess::Read, 6);
        ledger.note(EDITOR, file(2), HOME, FileAccess::Read, 7);
        ledger.note(EDITOR, file(3), HOME, FileAccess::Read, 7);
        assert_eq!(ledger.lost(), 6);
        assert_eq!(
            ledger.lost_to_report(5 + REPEAT_REPORT_INTERVAL_MS - 1),
            None
        );
        let due = 5 + REPEAT_REPORT_INTERVAL_MS;
        assert_eq!(ledger.lost_to_report(due), Some(4), "the count since");
        // Not kept (refused, or the ring could not keep it): still pending, tried again at
        // the next interval, not before.
        ledger.lost_report_tried(4, due, false);
        assert_eq!(ledger.lost_to_report(due + 1), None);
        let again = due + REPEAT_REPORT_INTERVAL_MS;
        assert_eq!(ledger.lost_to_report(again), Some(4));
        ledger.lost_report_tried(4, again, true);
        assert_eq!(ledger.lost_to_report(again * 2), None);
    }

    /// #623: one report carries at most `u32::MAX` (the record's count); the rest stays.
    #[test]
    fn a_lost_report_is_saturated_and_the_rest_stays() {
        let mut ledger = AccessLedger::new();
        ledger.lost = u64::from(u32::MAX) + 7;
        assert_eq!(ledger.lost_to_report(0), Some(u64::from(u32::MAX)));
        ledger.lost_report_tried(u64::from(u32::MAX), 0, true);
        assert_eq!(ledger.lost_to_report(REPEAT_REPORT_INTERVAL_MS), Some(7));
        ledger.lost_report_tried(u64::MAX, REPEAT_REPORT_INTERVAL_MS, true);
        assert_eq!(ledger.lost_to_report(u64::MAX), None);
    }

    /// #623: through the service, a request whose first access evicts an entry with unreported
    /// repeats brings one lost report with the right count, with that request's access; a
    /// request that loses nothing brings none.
    #[test]
    fn an_eviction_with_unreported_repeats_is_reported_once_with_its_request() {
        let mut h = Harness::new();
        let file = h.create(SHELL, HOME, HOME, b"notes.txt");
        assert_eq!(
            h.status(SHELL, OBJECT_OP_WRITE, file, b"hello"),
            OBJECT_STATUS_OK
        );
        assert!(h.lost.is_empty(), "nothing lost yet");
        h.ledger = AccessLedger::new();
        fill_with_unreported(&mut h.ledger, 3);
        h.now_ms = 1;
        assert_eq!(
            h.status(EDITOR, OBJECT_OP_READ, file, &[]),
            OBJECT_STATUS_OK
        );
        assert_eq!(h.lost, vec![(file, FileAccess::Read, 3)]);
        // Its repeat loses nothing: no report.
        assert_eq!(
            h.status(EDITOR, OBJECT_OP_READ, file, &[]),
            OBJECT_STATUS_OK
        );
        assert_eq!(h.lost.len(), 1);
        // A second eviction within the interval waits; after it, one report with both.
        assert_eq!(
            h.status(EDITOR, OBJECT_OP_WRITE, file, b"again"),
            OBJECT_STATUS_OK
        );
        assert_eq!(h.lost.len(), 1);
        // #623 review M2: the pending count goes with the next eligible request once the
        // interval has passed, though that request evicts nothing itself.
        h.now_ms = 1 + REPEAT_REPORT_INTERVAL_MS;
        let evicted = h.ledger.evicted();
        assert_eq!(
            h.status(EDITOR, OBJECT_OP_READ, file, &[]),
            OBJECT_STATUS_OK
        );
        assert_eq!(h.ledger.evicted(), evicted, "this request lost nothing");
        assert_eq!(h.lost.len(), 2);
        assert_eq!(h.lost[1], (file, FileAccess::Read, 3));
        assert_eq!(h.ledger.lost_to_report(u64::MAX), None, "all reported");
        // A refused report stays pending and comes again an interval later.
        h.keeps_lost = false;
        h.ledger.lost = h.ledger.lost() + 5;
        h.now_ms += REPEAT_REPORT_INTERVAL_MS;
        assert_eq!(
            h.status(EDITOR, OBJECT_OP_READ, file, &[]),
            OBJECT_STATUS_OK
        );
        assert_eq!(h.lost.last().unwrap().2, 5);
        h.keeps_lost = true;
        h.now_ms += REPEAT_REPORT_INTERVAL_MS;
        assert_eq!(
            h.status(EDITOR, OBJECT_OP_READ, file, &[]),
            OBJECT_STATUS_OK
        );
        assert_eq!(h.lost.last().unwrap().2, 5, "reported again");
        assert_eq!(h.ledger.lost_to_report(u64::MAX), None);
    }

    /// #573, H1: Documents' Save writes a new file beside the one it saves and renames it over,
    /// so each save is new (app, object, mode) entries. After 70 such saves through the
    /// service, which take more entries than the ledger holds, a new app's first access to a
    /// file is still reported.
    #[test]
    fn seventy_saves_leave_room_for_every_first_access() {
        const DOCUMENTS: u64 = 0x5305;
        let mut h = Harness::new();
        let docs = DOCS;
        let target = h.create(DOCUMENTS, docs, docs, b"notes");
        for save in 0..70u64 {
            h.now_ms = save * 20_000;
            let temp = h.create(DOCUMENTS, docs, docs, b".documents-saving");
            assert_eq!(
                h.run(DOCUMENTS, docs, OBJECT_OP_WRITE_AT, temp, 0, b"text")
                    .0,
                OBJECT_STATUS_OK
            );
            let (rename, len) = encode_rename(b".documents-saving", b"notes").unwrap();
            assert_eq!(
                h.run(
                    DOCUMENTS,
                    docs,
                    OBJECT_OP_RENAME,
                    docs,
                    docs,
                    &rename[..len]
                )
                .0,
                OBJECT_STATUS_OK
            );
        }
        assert!(h.ledger.evicted() > 0, "the saves filled the ledger");
        assert!(h.ledger.entries().len() <= ACCESS_LEDGER_CAPACITY);
        assert_eq!(
            h.ledger.count_of(DOCUMENTS, target, FileAccess::Write),
            0,
            "the first file is long gone"
        );
        h.reported.clear();
        let home_file = h.create(SHELL, HOME, HOME, b"fresh.txt");
        assert!(h.reported.contains(&(SHELL, home_file, FileAccess::Create)));
        assert_eq!(
            h.status(EDITOR, OBJECT_OP_READ, home_file, &[]),
            OBJECT_STATUS_OK
        );
        assert!(h.reported.contains(&(EDITOR, home_file, FileAccess::Read)));
    }

    fn record_of(name: &[u8], program: u16, allowed: u64) -> [u8; INSTALL_RECORD_BYTES] {
        use clean_slate_native_abi::apps::ApprovedMemory;
        InstallRecord::new(name, program, [1, 2, 3], 0b110, allowed, 9, [5; 32])
            .unwrap()
            .with_memory(ApprovedMemory {
                heap_pages: 1,
                stack_pages: 4,
            })
            .unwrap()
            .encode()
    }

    /// #561: the installer's own path, as `app install` and `app remove` take it: claim, one
    /// whole version 2 record, a truncate to its length, a commit; then remove. One install and
    /// one removal are reported, each with the record.
    #[test]
    fn the_installers_path_is_allowed_and_reported() {
        const APPS: u64 = APPS_DIRECTORY_ID;
        let record = record_of(b"greeter", 0x8000, 0b10);
        let mut h = Harness::new();
        let claim = h.create(SHELL, APPS, APPS, b"greeter.app");
        let package = h.create(SHELL, APPS, APPS, b"greeter.csapp");
        assert!(h.apps.is_empty(), "a claim is not an install");
        // Packages and the mark are not records: any write goes.
        for offset in [0, 7] {
            let status = h
                .run(SHELL, APPS, OBJECT_OP_WRITE_AT, package, offset, b"pkg")
                .0;
            assert_eq!(status, OBJECT_STATUS_OK);
        }
        assert_eq!(
            h.run(SHELL, APPS, OBJECT_OP_WRITE_AT, claim, 0, &record).0,
            OBJECT_STATUS_OK
        );
        assert_eq!(
            h.run(SHELL, APPS, OBJECT_OP_TRUNCATE, claim, 128, &[]).0,
            OBJECT_STATUS_OK
        );
        assert_eq!(
            h.run(SHELL, APPS, OBJECT_OP_COMMIT, APPS, 0, &[]).0,
            OBJECT_STATUS_OK
        );
        let installed = AppChange {
            object: claim,
            removed: false,
            record,
        };
        assert_eq!(h.apps, [installed]);
        let (status, _) = h.run(SHELL, APPS, OBJECT_OP_REMOVE, APPS, 0, b"greeter.app");
        assert_eq!(status, OBJECT_STATUS_OK);
        assert_eq!(
            h.apps[1],
            AppChange {
                removed: true,
                ..installed
            }
        );
        // A removal that fails, or of a claim that holds no record, reports nothing.
        h.create(SHELL, APPS, APPS, b"empty.app");
        h.run(SHELL, APPS, OBJECT_OP_REMOVE, APPS, 0, b"empty.app");
        let (status, _) = h.run(SHELL, APPS, OBJECT_OP_REMOVE, APPS, 0, b"greeter.app");
        assert_eq!(status, OBJECT_STATUS_NOT_FOUND);
        assert_eq!(h.apps.len(), 2);
    }

    /// #561 review H1: every other way to put a record in `NAME.app`, change one, or take one
    /// away is refused, and a refused request changes nothing: two halves, a write past offset
    /// 0 after an install (raising its allowed grants), a write into a file that holds bytes,
    /// a truncate, a rename into or out of a `.app` name, a delete by id, a record for another
    /// name, and a version 1 record.
    #[test]
    fn every_change_the_service_could_not_report_is_refused() {
        use clean_slate_native_abi::object::encode_rename;
        use clean_slate_native_abi::object::OBJECT_STATUS_REFUSED;
        const APPS: u64 = APPS_DIRECTORY_ID;
        let record = record_of(b"greeter", 0x8000, 0);
        let mut h = Harness::new();
        let refused = |h: &mut Harness, op, object, offset, payload: &[u8]| {
            h.run(SHELL, APPS, op, object, offset, payload).0 == OBJECT_STATUS_REFUSED
        };
        let claim = h.create(SHELL, APPS, APPS, b"greeter.app");
        // Two halves: neither is a whole record, and the second is past offset 0.
        assert!(refused(&mut h, OBJECT_OP_WRITE_AT, claim, 0, &record[..64]));
        assert!(refused(
            &mut h,
            OBJECT_OP_WRITE_AT,
            claim,
            64,
            &record[64..]
        ));
        // A record for another name, and a version 1 record for this one.
        let other = record_of(b"other", 0x8001, 0);
        assert!(refused(&mut h, OBJECT_OP_WRITE_AT, claim, 0, &other));
        let mut v1 = InstallRecord::decode(&record).unwrap();
        v1.memory = None;
        assert!(refused(&mut h, OBJECT_OP_WRITE_AT, claim, 0, &v1.encode()));
        assert!(refused(&mut h, OBJECT_OP_WRITE, claim, 0, &v1.encode()));
        assert_eq!(h.store.object_len(claim), Ok(0), "nothing was written");

        // Installed, audited with allow=0; raising its grants in place is refused.
        assert_eq!(
            h.run(SHELL, APPS, OBJECT_OP_WRITE_AT, claim, 0, &record).0,
            OBJECT_STATUS_OK
        );
        let raised = record_of(b"greeter", 0x8000, 0b110);
        assert!(refused(
            &mut h,
            OBJECT_OP_WRITE_AT,
            claim,
            32,
            &raised[32..40]
        ));
        assert!(refused(&mut h, OBJECT_OP_WRITE_AT, claim, 0, &raised));
        assert!(refused(&mut h, OBJECT_OP_WRITE, claim, 0, &raised));
        // Truncating it away, or to anything but its length, is refused.
        assert!(refused(&mut h, OBJECT_OP_TRUNCATE, claim, 0, &[]));
        assert!(refused(&mut h, OBJECT_OP_TRUNCATE, claim, 127, &[]));
        // So is deleting it by id, or renaming it away.
        assert!(refused(&mut h, OBJECT_OP_DELETE, claim, 0, &[]));
        let away = encode_rename(b"greeter.app", b"kept.bin").unwrap();
        assert!(refused(
            &mut h,
            OBJECT_OP_RENAME,
            APPS,
            APPS,
            &away.0[..away.1]
        ));
        assert_eq!(h.store.read_object_by_id(claim).unwrap(), record);

        // A record written elsewhere cannot be renamed into place.
        let tmp = h.create(SHELL, APPS, APPS, b"x.tmp");
        assert_eq!(
            h.run(SHELL, APPS, OBJECT_OP_WRITE_AT, tmp, 0, &raised).0,
            OBJECT_STATUS_OK
        );
        let into = encode_rename(b"x.tmp", b"other.app").unwrap();
        assert!(refused(
            &mut h,
            OBJECT_OP_RENAME,
            APPS,
            APPS,
            &into.0[..into.1]
        ));
        // A longer write into a `.app` file, the first step of write-then-truncate, is refused.
        let long = h.create(SHELL, APPS, APPS, b"long.app");
        assert!(refused(&mut h, OBJECT_OP_WRITE_AT, long, 0, &[1; 200]));
        assert_eq!(h.store.object_len(long), Ok(0));
        // One install was reported, the first; none of the refused requests reported anything.
        assert_eq!(h.apps.len(), 1);
        assert_eq!(h.apps[0].record, record);
    }

    /// The apps folder's children, by name, sorted: what a refusal must leave as it was.
    fn apps_children(h: &Harness) -> Vec<(alloc::string::String, usize)> {
        let root = resolve_folder_directory(&h.store, APPS_DIRECTORY_ID).unwrap();
        let mut children: Vec<_> = h
            .store
            .list(root)
            .unwrap()
            .into_iter()
            .map(|child| (child.name, child.len))
            .collect();
        children.sort();
        children
    }

    /// #561 review N1a: the apps folder holds no folders, and a `.app` file below its root
    /// (left by an older store) is no install: a record written there is not reported.
    #[test]
    fn the_apps_folder_holds_no_folders_and_only_its_own_files_are_records() {
        use clean_slate_native_abi::object::OBJECT_STATUS_REFUSED;
        const APPS: u64 = APPS_DIRECTORY_ID;
        let mut h = Harness::new();
        let before = apps_children(&h);
        let (status, _) = h.run(SHELL, APPS, OBJECT_OP_CREATE_FOLDER, APPS, 0, b"sub");
        assert_eq!(status, OBJECT_STATUS_REFUSED);
        assert_eq!(apps_children(&h), before, "nothing was made");
        // An older store's folder, made past the service.
        let root = resolve_folder_directory(&h.store, APPS).unwrap();
        let sub = h.store.create_folder(root, "sub").unwrap();
        let nested = h.store.create_file(sub, "greeter.app").unwrap();
        let record = record_of(b"greeter", 0x8000, 0);
        let (status, _) = h.run(SHELL, APPS, OBJECT_OP_WRITE_AT, nested, 0, &record);
        assert_eq!(status, OBJECT_STATUS_OK);
        let (status, _) = h.run(SHELL, APPS, OBJECT_OP_REMOVE, sub, 0, b"greeter.app");
        assert_eq!(status, OBJECT_STATUS_OK);
        assert!(h.apps.is_empty(), "{:?}", h.apps);
    }

    /// #561 review N1b: the apps folder holds at most `APPS_MAX_INSTALLED` `.app` names; one
    /// more claim is refused and makes nothing. Other files are not counted.
    #[test]
    fn at_most_the_installed_limit_of_record_files() {
        use clean_slate_native_abi::object::OBJECT_STATUS_REFUSED;
        const APPS: u64 = APPS_DIRECTORY_ID;
        let mut h = Harness::new();
        for index in 0..APPS_MAX_INSTALLED {
            h.create(
                SHELL,
                APPS,
                APPS,
                alloc::format!("app{index}.app").as_bytes(),
            );
        }
        h.create(SHELL, APPS, APPS, b"extra.csapp");
        let before = apps_children(&h);
        let (status, _) = h.run(SHELL, APPS, OBJECT_OP_CREATE_FILE, APPS, 0, b"one-more.app");
        assert_eq!(status, OBJECT_STATUS_REFUSED);
        assert_eq!(apps_children(&h), before);
        // A removal makes room again.
        h.run(SHELL, APPS, OBJECT_OP_REMOVE, APPS, 0, b"app0.app");
        h.create(SHELL, APPS, APPS, b"one-more.app");
    }

    /// #561 review N1c: a record naming a reserved app name is refused, like any record that
    /// is not the file's, so the store never holds a record the kernel would not report.
    #[test]
    fn a_record_with_a_reserved_name_is_refused() {
        use clean_slate_native_abi::object::OBJECT_STATUS_REFUSED;
        const APPS: u64 = APPS_DIRECTORY_ID;
        let mut h = Harness::new();
        let claim = h.create(SHELL, APPS, APPS, b"hello.app");
        let before = apps_children(&h);
        let record = record_of(b"hello", 0x8000, 0);
        let (status, _) = h.run(SHELL, APPS, OBJECT_OP_WRITE_AT, claim, 0, &record);
        assert_eq!(status, OBJECT_STATUS_REFUSED);
        assert_eq!(apps_children(&h), before);
        assert_eq!(h.store.object_len(claim), Ok(0));
        assert!(h.apps.is_empty());
    }
    /// #573, M2: the Documents app's save file in the Documents folder is its own. Nothing
    /// else creates it, writes it, reads it, removes it, renames or moves it, or renames a file
    /// onto its name, through any capability; the same name elsewhere in home is ordinary.
    #[test]
    fn the_documents_save_file_is_the_documents_apps_alone() {
        use clean_slate_native_abi::object::OBJECT_STATUS_REFUSED;
        const DOCUMENTS: u64 = 0x5305;
        const TEMP: &[u8] = DOCUMENTS_SAVE_TEMP_NAME;
        let mut h = Harness::new();
        let docs = resolve_folder_directory(&h.store, DOCS).unwrap();
        // Another app, through home's capability and through a Documents capability of its
        // own, cannot make it.
        for (app, directory, folder) in [(SHELL, HOME, docs), (EDITOR, DOCS, DOCS)] {
            let (status, _) = h.run(app, directory, OBJECT_OP_CREATE_FILE, folder, 0, TEMP);
            assert_eq!(status, OBJECT_STATUS_REFUSED, "{app:#x}");
        }
        // The Documents app makes it; nobody else touches it.
        let temp = h.create(DOCUMENTS, DOCS, DOCS, TEMP);
        for op in [
            OBJECT_OP_WRITE_AT,
            OBJECT_OP_READ_AT,
            OBJECT_OP_TRUNCATE,
            OBJECT_OP_WRITE,
            OBJECT_OP_READ,
            OBJECT_OP_DELETE,
        ] {
            assert_eq!(
                h.run(SHELL, HOME, op, temp, 0, b"x").0,
                OBJECT_STATUS_REFUSED,
                "op {op}"
            );
        }
        assert_eq!(
            h.run(SHELL, HOME, OBJECT_OP_REMOVE, docs, 0, TEMP).0,
            OBJECT_STATUS_REFUSED
        );
        let home = h.home_folder();
        let (away, len) = encode_rename(TEMP, b"mine").unwrap();
        assert_eq!(
            h.run(SHELL, HOME, OBJECT_OP_RENAME, docs, docs, &away[..len])
                .0,
            OBJECT_STATUS_REFUSED
        );
        let (out, len_out) = encode_rename(TEMP, TEMP).unwrap();
        assert_eq!(
            h.run(SHELL, HOME, OBJECT_OP_RENAME, docs, home, &out[..len_out])
                .0,
            OBJECT_STATUS_REFUSED,
            "moved out"
        );
        let other = h.create(SHELL, HOME, HOME, b"plan.txt");
        let (onto, len) = encode_rename(b"plan.txt", TEMP).unwrap();
        assert_eq!(
            h.run(SHELL, HOME, OBJECT_OP_RENAME, home, docs, &onto[..len])
                .0,
            OBJECT_STATUS_REFUSED,
            "moved onto its name"
        );
        // Listing and looking it up stay allowed.
        assert_eq!(
            h.run(SHELL, HOME, OBJECT_OP_LOOKUP, docs, 0, TEMP).0,
            OBJECT_STATUS_OK
        );
        // The Documents app writes and renames it.
        assert_eq!(
            h.run(DOCUMENTS, DOCS, OBJECT_OP_WRITE_AT, temp, 0, b"text")
                .0,
            OBJECT_STATUS_OK
        );
        let (save, len) = encode_rename(TEMP, b"notes").unwrap();
        assert_eq!(
            h.run(DOCUMENTS, DOCS, OBJECT_OP_RENAME, DOCS, DOCS, &save[..len])
                .0,
            OBJECT_STATUS_OK
        );
        // The same name in home itself is an ordinary file.
        let mine = h.create(SHELL, HOME, HOME, TEMP);
        assert_eq!(
            h.run(SHELL, HOME, OBJECT_OP_WRITE_AT, mine, 0, b"x").0,
            OBJECT_STATUS_OK
        );
        let _ = other;
    }
}
