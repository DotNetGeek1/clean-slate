//! How the storage service serves one object request (#304, #312): the epoch check, the
//! live-byte budget, staging and commits. The service binary runs it against the disk; host
//! tests run it against a fake device.
//!
//! Folders (#509): a request through a folder directory's capability
//! (`directory::is_folder_directory`) names its folder by the capability's id, or a folder or
//! file by its store id. The kernel attests the capability's directory and checks nothing
//! more about such an id; [`serve`] resolves the directory to its folder
//! ([`resolve_folder_directory`]) and refuses, as `OBJECT_STATUS_NOT_FOUND`, any object that
//! is not that folder or in its subtree ([`ObjectStore::is_within`]). A store id is reached
//! through a folder directory and nothing else, and no folder op runs without one.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use clean_slate_block::BlockDevice;
use clean_slate_service_fixtures::{
    ObjectServiceRequest, OBJECT_EPOCH_UNBOUND, OBJECT_MAX_PAYLOAD_BYTES, OBJECT_NO_DIRECTORY,
    OBJECT_OP_COMMIT, OBJECT_OP_DELETE, OBJECT_OP_READ, OBJECT_OP_READ_AT, OBJECT_OP_TRUNCATE,
    OBJECT_OP_WRITE, OBJECT_OP_WRITE_AT, OBJECT_STATUS_NOT_FOUND, OBJECT_STATUS_NO_SPACE,
    OBJECT_STATUS_OK, OBJECT_STATUS_STALE, OBJECT_STATUS_STORE_ERROR, OBJECT_STATUS_TOO_LARGE,
};

use crate::access::{
    accesses_of, apps_folder_rule, created_access, AccessLedger, AppChange, Noted,
};
use crate::{ObjectKind, ObjectStore, StoreError, ROOT_FOLDER_ID};
use clean_slate_native_abi::apps::{APPS_DIRECTORY_ID, APPS_MAX_BYTES, APPS_MAX_OBJECTS};
use clean_slate_native_abi::directory::{
    app_state_directory_of, folder_directory, is_folder_directory, is_tree_id, APP_STATE_MAX_BYTES,
    DIRECTORY_MAX_ENTRIES, FOLDER_DIRECTORIES,
};
use clean_slate_native_abi::object::{
    decode_rename, is_folder_op, FileAccess, FolderEntryKind, FolderNameError, FolderRecord,
    FOLDER_LIST_RECORDS, OBJECT_OP_CREATE_FILE, OBJECT_OP_CREATE_FOLDER, OBJECT_OP_LIST,
    OBJECT_OP_LOOKUP, OBJECT_OP_OPEN_FOLDER, OBJECT_OP_REMOVE, OBJECT_OP_RENAME,
    OBJECT_STATUS_BAD_NAME, OBJECT_STATUS_IS_A_FOLDER, OBJECT_STATUS_NAME_TAKEN,
    OBJECT_STATUS_NAME_TOO_LONG, OBJECT_STATUS_NOT_A_FOLDER, OBJECT_STATUS_NOT_EMPTY,
    OBJECT_STATUS_REFUSED,
};
use clean_slate_native_abi::storage_v2::{
    V2Completion, V2Header, V2Status, OBJECT_OP_V2_REQUEST, OBJECT_REQUEST_V2, V2_COMPLETION_BYTES,
    V2_HEADER_BYTES,
};

/// The folder a folder directory names (#509): a folder handle's own id when it is a live
/// folder, or a fixed-id folder ([`FOLDER_DIRECTORIES`]) found by its name in its parent.
/// `None` when there is no such folder.
pub fn resolve_folder_directory<D: BlockDevice>(store: &ObjectStore<D>, id: u64) -> Option<u64> {
    if is_tree_id(id) {
        return (kind_of(store, id) == Some(ObjectKind::Folder)).then_some(id);
    }
    let fixed = folder_directory(id)?;
    let parent = match fixed.parent {
        Some(parent) => resolve_folder_directory(store, parent)?,
        None => ROOT_FOLDER_ID,
    };
    let child = store.lookup(parent, fixed.name).ok()?;
    (child.kind == ObjectKind::Folder).then_some(child.id)
}

/// Creates the fixed-id folders that are missing ([`FOLDER_DIRECTORIES`], parents first)
/// and commits them, once, when the service starts; returns how many it created. A store
/// that has them all is not written.
///
/// A fixed folder that cannot be made is left absent, and the service serves without it:
/// its capabilities reach nothing (`NOT_FOUND`) until a later start makes it. That is the
/// rule when its name in its parent is taken by a file (user data is never deleted or renamed
/// to make room), when its parent is absent, and when the object table is full. Only a
/// failed commit is an error, and the storage service starts anyway (#509).
pub fn ensure_folder_directories<D: BlockDevice>(
    store: &mut ObjectStore<D>,
) -> Result<usize, StoreError> {
    let created = stage_folder_directories(store)?;
    if created > 0 {
        store.commit()?;
    }
    Ok(created)
}

/// [`ensure_folder_directories`] without the commit: the missing fixed-id folders that can
/// be made, staged. Never fails: one that cannot be made is skipped.
pub fn stage_folder_directories<D: BlockDevice>(
    store: &mut ObjectStore<D>,
) -> Result<usize, StoreError> {
    let mut created = 0;
    for fixed in FOLDER_DIRECTORIES {
        if resolve_folder_directory(store, fixed.id).is_some() {
            continue;
        }
        let parent = match fixed.parent {
            Some(parent) => match resolve_folder_directory(store, parent) {
                Some(parent) => parent,
                None => continue,
            },
            None => ROOT_FOLDER_ID,
        };
        if store.create_folder(parent, fixed.name).is_ok() {
            created += 1;
        }
    }
    Ok(created)
}

/// The store ids of the fixed-id folders that exist (#509).
fn fixed_folder_ids<D: BlockDevice>(store: &ObjectStore<D>) -> Vec<u64> {
    FOLDER_DIRECTORIES
        .iter()
        .filter_map(|fixed| resolve_folder_directory(store, fixed.id))
        .collect()
}

/// Whether `name` in folder `parent` is a fixed-id folder's own name and place (#509): no
/// other object takes it, so the fixed folder is never shadowed, and one that is absent can
/// be made again at the next start.
fn reserved_name<D: BlockDevice>(store: &ObjectStore<D>, parent: u64, name: &str) -> bool {
    FOLDER_DIRECTORIES.iter().any(|fixed| {
        fixed.name == name
            && match fixed.parent {
                Some(fixed_parent) => resolve_folder_directory(store, fixed_parent) == Some(parent),
                None => parent == ROOT_FOLDER_ID,
            }
    })
}

/// Most bytes home's subtree holds, Documents and every folder in it included (#509). The
/// storage service's live-byte budget (`STORAGE_SERVICE_LIVE_BYTES_BUDGET`, about 2.67 MiB) is
/// shared with what the system itself keeps: the audit store (at most three 256 KiB segments),
/// the per-app state directories (64 KiB each, room for eight rows), the ledger index and
/// Linux `/tmp`, and with the apps folder (#447, `APPS_MAX_BYTES`, 160 KiB). Home takes
/// 1.125 MiB, still more than a Linux Doom port's six 180 KiB saves and its config, and
/// leaves [`SYSTEM_RESERVED_BYTES`] and the apps folder to the rest. (#509 gave home 1.25 MiB;
/// #447 took 128 KiB of it for the apps folder.)
pub const HOME_MAX_BYTES: u64 = 1152 * 1024;
/// The live bytes the system keeps out of home's reach (#509): three audit segments, eight
/// app state directories, and 128 KiB for the ledger index and `/tmp`.
pub const SYSTEM_RESERVED_BYTES: u64 = 3 * 256 * 1024 + 8 * APP_STATE_MAX_BYTES + 128 * 1024;
const _: () = assert!(
    HOME_MAX_BYTES + APPS_MAX_BYTES + SYSTEM_RESERVED_BYTES
        <= clean_slate_service_fixtures::STORAGE_SERVICE_LIVE_BYTES_BUDGET
);
/// Most bytes the storage probe's folder holds: it keeps a note and two folders.
pub const PROBE_FOLDER_MAX_BYTES: u64 = 64 * 1024;
/// Most objects the storage probe's folder holds.
pub const PROBE_FOLDER_MAX_OBJECTS: usize = 32;

/// The limit on fixed-id folder `id`'s subtree: objects (the folder itself not counted) and
/// bytes (#509). Home holds at most a quarter of the store's object table (1023 objects on
/// the lanes' 64 MiB disk, 32 on the smallest store) and [`HOME_MAX_BYTES`]; Documents is in
/// home and counts against home's limit, whichever capability a request comes through, so
/// neither a Documents capability nor a folder handle gets around it. The apps folder (#447)
/// holds [`APPS_MAX_OBJECTS`] objects (a package and an install record for each of 16 apps)
/// and [`APPS_MAX_BYTES`]. `None`: no limit of its own.
pub fn folder_limit<D: BlockDevice>(store: &ObjectStore<D>, id: u64) -> Option<(usize, u64)> {
    match id {
        clean_slate_native_abi::directory::HOME_DIRECTORY_ID => {
            Some((store.max_objects() / 4, HOME_MAX_BYTES))
        }
        APPS_DIRECTORY_ID => Some((APPS_MAX_OBJECTS, APPS_MAX_BYTES)),
        clean_slate_native_abi::directory::STORAGE_PROBE_FOLDER_ID => {
            Some((PROBE_FOLDER_MAX_OBJECTS, PROBE_FOLDER_MAX_BYTES))
        }
        _ => None,
    }
}

/// Whether adding `objects` objects and `bytes` bytes at `target` would take a limited
/// fixed folder containing it past its limit (#509). A limit whose folder already holds
/// `moving` (a move inside it) gains nothing. Content already past a limit stays; only growth
/// is refused.
fn over_folder_limits<D: BlockDevice>(
    store: &ObjectStore<D>,
    target: u64,
    objects: usize,
    bytes: u64,
    moving: Option<u64>,
) -> bool {
    if objects == 0 && bytes == 0 {
        return false;
    }
    FOLDER_DIRECTORIES.iter().any(|fixed| {
        let Some((max_objects, max_bytes)) = folder_limit(store, fixed.id) else {
            return false;
        };
        let Some(root) = resolve_folder_directory(store, fixed.id) else {
            return false;
        };
        if target != root && !store.is_within(root, target) {
            return false;
        }
        if moving.is_some_and(|moving| store.is_within(root, moving)) {
            return false;
        }
        let (held_objects, held_bytes) = store.subtree_usage(root);
        (objects > 0 && held_objects.saturating_add(objects) > max_objects)
            || (bytes > 0 && held_bytes.saturating_add(bytes) > max_bytes)
    }) || over_home_and_apps_share(store, target, bytes, moving)
}

/// Whether adding `bytes` at `target` in the apps folder (#447) would take home and the apps
/// folder together past [`HOME_MAX_BYTES`] + [`APPS_MAX_BYTES`], their share of the live-byte
/// budget. Home is held to its own limit, but a store written before #447 lowered it may hold
/// up to the old 1.25 MiB in home; the apps folder then gets only what home leaves of the
/// share, so the room the system keeps ([`SYSTEM_RESERVED_BYTES`]) stays the system's.
fn over_home_and_apps_share<D: BlockDevice>(
    store: &ObjectStore<D>,
    target: u64,
    bytes: u64,
    moving: Option<u64>,
) -> bool {
    if bytes == 0 {
        return false;
    }
    let Some(apps) = resolve_folder_directory(store, APPS_DIRECTORY_ID) else {
        return false;
    };
    if (target != apps && !store.is_within(apps, target))
        || moving.is_some_and(|moving| store.is_within(apps, moving))
    {
        return false;
    }
    let home =
        resolve_folder_directory(store, clean_slate_native_abi::directory::HOME_DIRECTORY_ID)
            .map_or(0, |home| store.subtree_usage(home).1);
    let apps_bytes = store.subtree_usage(apps).1;
    home.saturating_add(apps_bytes).saturating_add(bytes) > HOME_MAX_BYTES + APPS_MAX_BYTES
}

fn kind_of<D: BlockDevice>(store: &ObjectStore<D>, id: u64) -> Option<ObjectKind> {
    store
        .objects()
        .iter()
        .find(|object| object.id() == id)
        .map(|object| object.kind())
}

/// The object `request` acts on, or the status refusing it (#509). Through a folder
/// directory's capability: the directory's folder for its own id, else a store id in that
/// folder's subtree. Through anything else: a fixed id, and never a folder op.
pub fn admitted_object<D: BlockDevice>(
    store: &ObjectStore<D>,
    request: &ObjectServiceRequest,
) -> Result<u64, u64> {
    let directory = request.directory;
    if directory != OBJECT_NO_DIRECTORY && is_folder_directory(directory) {
        let root = resolve_folder_directory(store, directory).ok_or(OBJECT_STATUS_NOT_FOUND)?;
        return reach(store, directory, root, request.object_id).ok_or(OBJECT_STATUS_NOT_FOUND);
    }
    // A fixed folder's id is its capability's to name, never a plain object's (#509).
    if is_tree_id(request.object_id)
        || is_folder_op(request.op)
        || folder_directory(request.object_id).is_some()
    {
        return Err(OBJECT_STATUS_NOT_FOUND);
    }
    Ok(request.object_id)
}

/// `id` as a holder of folder directory `directory` (whose folder is `root`) names it: the
/// directory's id is its folder, and a store id counts only within the folder's subtree.
pub(crate) fn reach<D: BlockDevice>(
    store: &ObjectStore<D>,
    directory: u64,
    root: u64,
    id: u64,
) -> Option<u64> {
    if id == directory || id == root {
        return Some(root);
    }
    (is_tree_id(id) && store.is_within(root, id)).then_some(id)
}

/// The status a failed folder op completes with.
fn folder_status(error: StoreError) -> u64 {
    match error {
        StoreError::NotFound => OBJECT_STATUS_NOT_FOUND,
        StoreError::NameTaken => OBJECT_STATUS_NAME_TAKEN,
        StoreError::FolderNotEmpty => OBJECT_STATUS_NOT_EMPTY,
        StoreError::NotAFolder => OBJECT_STATUS_NOT_A_FOLDER,
        StoreError::NotAFile => OBJECT_STATUS_IS_A_FOLDER,
        StoreError::InvalidObjectName | StoreError::InvalidObjectId => OBJECT_STATUS_BAD_NAME,
        StoreError::ObjectNameTooLong { .. } => OBJECT_STATUS_NAME_TOO_LONG,
        StoreError::FolderTooDeep { .. } | StoreError::MoveIntoOwnSubtree => OBJECT_STATUS_REFUSED,
        StoreError::ObjectTableFull { .. } | StoreError::StorageFull { .. } => {
            OBJECT_STATUS_NO_SPACE
        }
        _ => OBJECT_STATUS_STORE_ERROR,
    }
}

fn name_status(error: FolderNameError) -> u64 {
    match error {
        FolderNameError::TooLong => OBJECT_STATUS_NAME_TOO_LONG,
        FolderNameError::Invalid => OBJECT_STATUS_BAD_NAME,
    }
}

fn utf8(name: &[u8]) -> Result<&str, u64> {
    core::str::from_utf8(name).map_err(|_| OBJECT_STATUS_BAD_NAME)
}

/// The [`FolderRecord`] of `child`.
fn record(child: &crate::Child) -> FolderRecord {
    let kind = match child.kind {
        ObjectKind::File => FolderEntryKind::File,
        ObjectKind::Folder => FolderEntryKind::Folder,
    };
    FolderRecord::new(
        child.id,
        child.epoch,
        child.len as u64,
        kind,
        child.name.as_bytes(),
    )
}

/// The record of the object `id`, found by id: what `OPEN_FOLDER` reports.
fn record_of<D: BlockDevice>(store: &ObjectStore<D>, id: u64) -> Option<FolderRecord> {
    let object = store.objects().iter().find(|object| object.id() == id)?;
    let kind = match object.kind() {
        ObjectKind::File => FolderEntryKind::File,
        ObjectKind::Folder => FolderEntryKind::Folder,
    };
    Some(FolderRecord::new(
        object.id(),
        object.epoch(),
        object.len() as u64,
        kind,
        object.name().as_bytes(),
    ))
}

/// Serves folder op `request` on `folder`, an admitted folder (#509). A change is committed
/// before it completes.
///
/// The fixed-id folders stay where they are: a fixed folder is never removed, renamed or
/// moved, and no other object takes a fixed folder's name in its parent
/// ([`reserved_name`]), so home and its Documents can be neither taken away nor shadowed,
/// whichever capability names them. Growth past a fixed folder's limit ([`folder_limit`]) is
/// refused with `OBJECT_STATUS_NO_SPACE` and stages nothing.
fn serve_folder<D: BlockDevice>(
    store: &mut ObjectStore<D>,
    request: &ObjectServiceRequest,
    folder: u64,
    payload: &[u8],
) -> Result<Vec<u8>, u64> {
    let commit = |store: &mut ObjectStore<D>| store.commit().map_err(|_| OBJECT_STATUS_STORE_ERROR);
    match request.op {
        OBJECT_OP_CREATE_FOLDER | OBJECT_OP_CREATE_FILE => {
            let name = utf8(payload)?;
            if reserved_name(store, folder, name) {
                return Err(OBJECT_STATUS_REFUSED);
            }
            if over_folder_limits(store, folder, 1, 0, None) {
                return Err(OBJECT_STATUS_NO_SPACE);
            }
            if request.op == OBJECT_OP_CREATE_FOLDER {
                store.create_folder(folder, name)
            } else {
                store.create_file(folder, name)
            }
            .map_err(folder_status)?;
            commit(store)?;
            let child = store.lookup(folder, name).map_err(folder_status)?;
            Ok(record(&child).encode().to_vec())
        }
        OBJECT_OP_LOOKUP => {
            let child = store
                .lookup(folder, utf8(payload)?)
                .map_err(folder_status)?;
            Ok(record(&child).encode().to_vec())
        }
        OBJECT_OP_LIST => {
            let start = usize::try_from(request.offset).unwrap_or(usize::MAX);
            Ok(store
                .list(folder)
                .map_err(folder_status)?
                .iter()
                .skip(start)
                .take(FOLDER_LIST_RECORDS)
                .flat_map(|child| record(child).encode())
                .collect())
        }
        OBJECT_OP_REMOVE => {
            let name = utf8(payload)?;
            let child = store.lookup(folder, name).map_err(folder_status)?;
            if fixed_folder_ids(store).contains(&child.id) {
                return Err(OBJECT_STATUS_REFUSED);
            }
            store.remove(folder, name).map_err(folder_status)?;
            commit(store)?;
            Ok(Vec::new())
        }
        OBJECT_OP_RENAME => {
            let (from, to) = decode_rename(payload).map_err(name_status)?;
            let root = resolve_folder_directory(store, request.directory)
                .ok_or(OBJECT_STATUS_NOT_FOUND)?;
            let target = reach(store, request.directory, root, request.offset)
                .ok_or(OBJECT_STATUS_NOT_FOUND)?;
            let (from, to) = (utf8(from)?, utf8(to)?);
            let child = store.lookup(folder, from).map_err(folder_status)?;
            if fixed_folder_ids(store).contains(&child.id) {
                return Err(OBJECT_STATUS_REFUSED);
            }
            if (target != folder || from != to) && reserved_name(store, target, to) {
                return Err(OBJECT_STATUS_REFUSED);
            }
            let (objects, bytes) = store.subtree_usage(child.id);
            if over_folder_limits(
                store,
                target,
                objects + 1,
                bytes + child.len as u64,
                Some(child.id),
            ) {
                return Err(OBJECT_STATUS_NO_SPACE);
            }
            store
                .rename(folder, from, target, to)
                .map_err(folder_status)?;
            commit(store)?;
            Ok(Vec::new())
        }
        OBJECT_OP_OPEN_FOLDER => {
            let opened = record_of(store, folder).ok_or(OBJECT_STATUS_NOT_FOUND)?;
            if !opened.is_folder() {
                return Err(OBJECT_STATUS_NOT_A_FOLDER);
            }
            Ok(opened.encode().to_vec())
        }
        _ => Err(OBJECT_STATUS_STORE_ERROR),
    }
}

/// `OBJECT_STATUS_STALE` when the request's capability is bound to an object epoch and the
/// object it names is gone, or now has another epoch: a capability to a deleted object never
/// reaches one re-created under its id. `None` lets the request go ahead.
fn stale_status<D: BlockDevice>(
    store: &ObjectStore<D>,
    request: &ObjectServiceRequest,
) -> Option<u64> {
    if request.epoch == OBJECT_EPOCH_UNBOUND {
        return None;
    }
    match store.epoch_of(request.object_id) {
        Ok(epoch) if epoch == request.epoch => None,
        _ => Some(OBJECT_STATUS_STALE),
    }
}

/// The bytes staging `request` would add to its object: 0 for a request that does not grow it.
fn growth<D: BlockDevice>(
    store: &ObjectStore<D>,
    request: &ObjectServiceRequest,
    len: usize,
) -> u64 {
    let current = store.object_len(request.object_id).unwrap_or(0) as u64;
    let new_len = match request.op {
        OBJECT_OP_WRITE => len as u64,
        OBJECT_OP_WRITE_AT => current.max(request.offset.saturating_add(len as u64)),
        OBJECT_OP_TRUNCATE => request.offset,
        _ => return 0,
    };
    new_len.saturating_sub(current)
}

/// Whether staging `request` would take the store's live bytes past `budget`: the heap must
/// still hold a commit's second copy of every payload, so a full store refuses the write
/// rather than running out of heap.
fn over_budget<D: BlockDevice>(
    store: &ObjectStore<D>,
    request: &ObjectServiceRequest,
    len: usize,
    budget: u64,
) -> bool {
    let grown = growth(store, request, len);
    grown != 0 && (store.live_bytes() as u64).saturating_add(grown) > budget
}

/// Whether staging `request` would take an app's state directory (#464) past
/// `APP_STATE_MAX_BYTES`: its table and every entry, as staged. The limit is on the object,
/// whichever capability the request came through, so no path grows a state directory past it.
fn over_app_state_limit<D: BlockDevice>(
    store: &ObjectStore<D>,
    request: &ObjectServiceRequest,
    len: usize,
) -> bool {
    let Some(directory) = app_state_directory_of(request.object_id) else {
        return false;
    };
    let grown = growth(store, request, len);
    grown != 0 && app_state_bytes(store, directory).saturating_add(grown) > APP_STATE_MAX_BYTES
}

/// The bytes app state directory `directory` holds, staged changes included: its table and
/// its entries.
fn app_state_bytes<D: BlockDevice>(store: &ObjectStore<D>, directory: u64) -> u64 {
    (0..=DIRECTORY_MAX_ENTRIES as u64)
        .map(|offset| store.object_len(directory + offset).unwrap_or(0) as u64)
        .sum()
}

/// Serves one request: its completion status and, for a read, the bytes. `payload` is a
/// write's bytes: the request frame's, or for a staged request (#312) the service's staging
/// area. A read asks for `request.len` bytes. A write, delete or commit is committed before it completes, so `OBJECT_STATUS_OK`
/// means it is durable, and the commit takes every staged offset write and truncate with it.
/// `WRITE_AT` and `TRUNCATE` only stage: many requests build an object, and one commit makes
/// it durable. A write that would take the store's live bytes past `budget`, or an app's state
/// directory past `APP_STATE_MAX_BYTES` (#464), is refused with `OBJECT_STATUS_NO_SPACE` and
/// stages nothing.
///
/// A block error during a commit, such as the reset-required a kernel virtio-blk reset
/// reports (#199), fails that request with `OBJECT_STATUS_STORE_ERROR` and leaves the
/// committed generation where it was: only a commit whose flushes all completed counts.
/// The store keeps serving. What the failed request staged stays staged: its outcome is
/// unknown, not durable, and the next commit that completes makes it durable along with
/// everything else staged (a rollback would silently drop other clients' staged writes).
pub fn serve<D: BlockDevice>(
    store: &mut ObjectStore<D>,
    request: &ObjectServiceRequest,
    payload: &[u8],
    budget: u64,
) -> (u64, Option<Vec<u8>>) {
    if is_v2_frame(request) {
        return (OBJECT_STATUS_STORE_ERROR, None);
    }
    let target = match admitted_object(store, request) {
        Ok(target) => target,
        Err(status) => return (status, None),
    };
    if is_folder_op(request.op) {
        return match serve_folder(store, request, target, payload) {
            Ok(bytes) => (OBJECT_STATUS_OK, Some(bytes)),
            Err(status) => (status, None),
        };
    }
    // A folder holds no bytes (#509); a commit through its capability is a commit.
    if request.op != OBJECT_OP_COMMIT && kind_of(store, target) == Some(ObjectKind::Folder) {
        return (OBJECT_STATUS_IS_A_FOLDER, None);
    }
    let resolved = ObjectServiceRequest {
        object_id: target,
        ..*request
    };
    let request = &resolved;
    if let Some(status) = stale_status(store, request) {
        return (status, None);
    }
    if over_budget(store, request, payload.len(), budget)
        || over_app_state_limit(store, request, payload.len())
        || (is_tree_id(target)
            && over_folder_limits(
                store,
                target,
                0,
                growth(store, request, payload.len()),
                None,
            ))
    {
        return (OBJECT_STATUS_NO_SPACE, None);
    }
    let staged = match request.op {
        OBJECT_OP_READ_AT => {
            let Ok(len) = usize::try_from(request.len) else {
                return (OBJECT_STATUS_TOO_LARGE, None);
            };
            let mut out = vec![0u8; len];
            return match store.read_object_at(request.object_id, request.offset, &mut out) {
                Ok(read) => {
                    out.truncate(read);
                    (OBJECT_STATUS_OK, Some(out))
                }
                Err(StoreError::NotFound) => (OBJECT_STATUS_NOT_FOUND, None),
                Err(_) => (OBJECT_STATUS_STORE_ERROR, None),
            };
        }
        OBJECT_OP_WRITE_AT | OBJECT_OP_TRUNCATE => {
            let name = object_name(request.object_id);
            let result = if request.op == OBJECT_OP_WRITE_AT {
                store.write_object_at(request.object_id, &name, request.offset, payload)
            } else {
                store.truncate_object(request.object_id, &name, request.offset)
            };
            let status = match result {
                Ok(()) => OBJECT_STATUS_OK,
                Err(StoreError::ObjectTooLarge { .. }) => OBJECT_STATUS_TOO_LARGE,
                Err(StoreError::ObjectTableFull { .. }) => OBJECT_STATUS_NO_SPACE,
                Err(_) => OBJECT_STATUS_STORE_ERROR,
            };
            return (status, None);
        }
        OBJECT_OP_READ => {
            return match store.read_object_by_id(request.object_id) {
                Ok(bytes) if bytes.len() <= OBJECT_MAX_PAYLOAD_BYTES => {
                    (OBJECT_STATUS_OK, Some(bytes))
                }
                Ok(_) => (OBJECT_STATUS_TOO_LARGE, None),
                Err(StoreError::NotFound) => (OBJECT_STATUS_NOT_FOUND, None),
                Err(_) => (OBJECT_STATUS_STORE_ERROR, None),
            };
        }
        OBJECT_OP_WRITE => {
            let name = object_name(request.object_id);
            store.write_object(request.object_id, &name, payload)
        }
        OBJECT_OP_DELETE => store.delete_object(request.object_id),
        OBJECT_OP_COMMIT => Ok(()),
        _ => return (OBJECT_STATUS_STORE_ERROR, None),
    };
    let status = match staged.and_then(|()| store.commit()) {
        Ok(()) => OBJECT_STATUS_OK,
        Err(StoreError::NotFound) => OBJECT_STATUS_NOT_FOUND,
        Err(_) => OBJECT_STATUS_STORE_ERROR,
    };
    (status, None)
}

/// [`serve`], and the file accesses it made (#409): each access of a request that completed
/// `OBJECT_STATUS_OK` is counted in `ledger` at monotonic time `now_ms`, and `report` is
/// called with the count to report for every (app, object, mode) the ledger had not seen (1)
/// and (#410) for one whose repeats are due ([`Noted::Report`]); the service reports them to
/// the kernel. A refused or failed request touched nothing, so it records nothing. After them,
/// `report_app` is called with the install or removal the request made (#561,
/// [`apps_folder_rule`]), which the service reports to the kernel too, at once: the store serves
/// staged bytes, so from that moment the loader reads the record. A request that rule refuses
/// is answered `OBJECT_STATUS_REFUSED` and touches nothing. Then (#623), when the ledger has
/// lost repeats to report ([`AccessLedger::lost_to_report`]) and the request made an access,
/// `report_lost` is called with its first access and the count, and says whether the kernel
/// kept the record; one it did not keep is reported again at the next interval.
#[allow(clippy::too_many_arguments)]
pub fn serve_recorded<D: BlockDevice>(
    store: &mut ObjectStore<D>,
    ledger: &mut AccessLedger,
    request: &ObjectServiceRequest,
    payload: &[u8],
    budget: u64,
    now_ms: u64,
    mut report: impl FnMut(u64, FileAccess, u64),
    mut report_app: impl FnMut(&AppChange),
    mut report_lost: impl FnMut(u64, FileAccess, u64) -> bool,
) -> (u64, Option<Vec<u8>>) {
    // #537: a v2 frame never reaches the v1 rules, the store or the ledger.
    if is_v2_frame(request) {
        return (OBJECT_STATUS_STORE_ERROR, None);
    }
    // #561: a change to an install record the service could not report is refused.
    let Ok(app_change) = apps_folder_rule(store, request, payload) else {
        return (OBJECT_STATUS_REFUSED, None);
    };
    // #573: the Documents app's save file is its own.
    if crate::access::documents_save_rule(store, request, payload).is_err() {
        return (OBJECT_STATUS_REFUSED, None);
    }
    let mut accesses = accesses_of(store, request, payload);
    let served = serve(store, request, payload, budget);
    if served.0 == OBJECT_STATUS_OK {
        accesses.extend(created_access(store, request, served.1.as_deref()));
        for &(object, mode) in &accesses {
            match ledger.note(request.app, object, request.directory, mode, now_ms) {
                Noted::First => report(object, mode, 1),
                Noted::Report(count) => report(object, mode, count),
                Noted::Repeat(_) => {}
            }
        }
        // #623: repeats a full ledger gave up unreported, with one of this request's accesses,
        // which the kernel checks as it checks an access report.
        if let (Some(&(object, mode)), Some(count)) =
            (accesses.first(), ledger.lost_to_report(now_ms))
        {
            let kept = report_lost(object, mode, count);
            ledger.lost_report_tried(count, now_ms, kept);
        }
        if let Some(change) = app_change {
            report_app(&change);
        }
    }
    served
}

/// Whether `request` is a v2 frame (#537): its op or its flags say so. The kernel never sends
/// one without the other, and the frame decoder refuses that; a v1 path refuses either.
pub fn is_v2_frame(request: &ObjectServiceRequest) -> bool {
    request.op == OBJECT_OP_V2_REQUEST || request.flags == OBJECT_REQUEST_V2
}

/// The storage service's answer to a v2 request (#537) on a v4 disk (a SlateFS disk serves it,
/// #550): [`V2Status::Unsupported`] for the request's sequence, nothing returned, generation 0. It
/// takes the frame alone, not the store or the ledger: a v2 request reads, changes and records
/// nothing. A header the kernel would never forward (it checked it at submit) is answered
/// [`V2Status::Invalid`].
pub fn answer_v2(request: &ObjectServiceRequest) -> [u8; V2_COMPLETION_BYTES] {
    let header = &request.payload[..V2_HEADER_BYTES];
    let status = match V2Header::decode(header) {
        Ok(_) => V2Status::Unsupported,
        Err(_) => V2Status::Invalid,
    };
    V2Completion {
        status,
        sequence: u64::from_le_bytes(header[8..16].try_into().unwrap()),
        generation: 0,
        returned: 0,
    }
    .encode()
}

/// What stopping did to the store (#374).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopFlush {
    /// Nothing was staged: every completed request was already durable.
    Clean,
    /// Staged offset writes and truncates were committed.
    Committed,
    /// The last commit failed; what was staged is lost with the instance, as in a crash.
    Failed(StoreError),
}

/// The storage service's answer to the stop notice: it commits whatever is staged, so data a
/// client wrote with `WRITE_AT` or `TRUNCATE` but never committed survives an orderly
/// shutdown as it would a commit, and returns how that went. The service then exits.
pub fn flush_on_stop<D: BlockDevice>(store: &mut ObjectStore<D>) -> StopFlush {
    if !store.has_uncommitted() {
        return StopFlush::Clean;
    }
    match store.commit() {
        Ok(()) => StopFlush::Committed,
        Err(error) => StopFlush::Failed(error),
    }
}

/// The store name of the object the service keeps for `id`: its id in hex, so every id has
/// its own name.
pub fn object_name(id: u64) -> String {
    alloc::format!("o{id:016x}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use clean_slate_block::fake::FakeBlockDevice;
    use clean_slate_block::{BlockDeviceId, BlockGeometry};

    const BUDGET: u64 = 4096;

    /// #199: a device reset in the middle of a commit fails the request in flight, the
    /// durable image still mounts the last completed commit, and the store keeps serving.
    #[test]
    fn a_device_reset_fails_the_request_in_flight_and_the_store_recovers() {
        use clean_slate_block::fault::{
            FaultAction, FaultInjectingBlockDevice, FaultPlan, FaultTrigger,
        };
        use clean_slate_block::{BlockIoError, BlockTransportError};

        let geometry = BlockGeometry::new(BlockDeviceId::new(21), 512, 128, 8, false).unwrap();
        let device = FaultInjectingBlockDevice::new(FakeBlockDevice::new(geometry).unwrap());
        let faults = device.controller();
        let mut store = ObjectStore::format(device).unwrap();
        let write = |store: &mut ObjectStore<FaultInjectingBlockDevice>, id, bytes: &[u8]| {
            serve(
                store,
                &request(OBJECT_OP_WRITE, id, 0, 0, bytes),
                bytes,
                BUDGET,
            )
            .0
        };
        assert_eq!(write(&mut store, 9, b"before"), OBJECT_STATUS_OK);
        let committed = store.committed_generation();

        let reset =
            FaultAction::IoError(BlockIoError::Transport(BlockTransportError::ResetRequired));
        // The commit's first flush (after the data and table writes) is the request the
        // device dropped; the kernel resets the device and fails it.
        faults.arm(FaultPlan {
            trigger: FaultTrigger::AfterFlush(faults.flush_count() + 1),
            action: reset,
        });
        assert_eq!(write(&mut store, 9, b"lost"), OBJECT_STATUS_STORE_ERROR);
        assert_eq!(store.committed_generation(), committed);
        let durable =
            ObjectStore::mount(store.into_inner().rebooted_from_durable().unwrap()).unwrap();
        assert_eq!(durable.read_object_by_id(9).unwrap(), b"before");

        // Again on a fresh disk, this time on the superblock's flush (the commit's second):
        // the store goes on serving and the next commit completes.
        let device = FaultInjectingBlockDevice::new(FakeBlockDevice::new(geometry).unwrap());
        let faults = device.controller();
        let mut store = ObjectStore::format(device).unwrap();
        assert_eq!(write(&mut store, 9, b"before"), OBJECT_STATUS_OK);
        faults.arm(FaultPlan {
            trigger: FaultTrigger::AfterFlush(faults.flush_count() + 2),
            action: reset,
        });
        assert_eq!(write(&mut store, 9, b"unknown"), OBJECT_STATUS_STORE_ERROR);
        assert_eq!(store.committed_generation(), committed);
        assert_eq!(write(&mut store, 10, b"after"), OBJECT_STATUS_OK);
        assert_eq!(store.committed_generation(), committed + 1);

        let mut rebooted =
            ObjectStore::mount(store.into_inner().rebooted_from_durable().unwrap()).unwrap();
        assert_eq!(rebooted.committed_generation(), committed + 1);
        assert_eq!(rebooted.read_object_by_id(10).unwrap(), b"after");
        // The failed write was never reported durable; it rode along with the next commit.
        assert_eq!(rebooted.read_object_by_id(9).unwrap(), b"unknown");
        assert_eq!(
            serve(
                &mut rebooted,
                &request(OBJECT_OP_READ, 10, 0, 0, &[]),
                &[],
                BUDGET
            ),
            (OBJECT_STATUS_OK, Some(b"after".to_vec()))
        );
    }

    /// #374: a stop commits what clients staged and never committed, and a store with nothing
    /// staged is left as it is.
    #[test]
    fn a_stop_commits_staged_writes_and_leaves_a_clean_store_alone() {
        let mut store = store();
        assert_eq!(flush_on_stop(&mut store), StopFlush::Clean);
        assert_eq!(store.committed_generation(), 0);

        assert_eq!(
            run(&mut store, OBJECT_OP_WRITE, 3, 0, 0, b"whole").0,
            OBJECT_STATUS_OK
        );
        let generation = store.committed_generation();
        assert!(!store.has_uncommitted(), "a whole write commits at once");
        assert_eq!(flush_on_stop(&mut store), StopFlush::Clean);
        assert_eq!(store.committed_generation(), generation);

        assert_eq!(
            run(&mut store, OBJECT_OP_WRITE_AT, 4, 0, 0, b"staged").0,
            OBJECT_STATUS_OK
        );
        assert_eq!(
            run(&mut store, OBJECT_OP_TRUNCATE, 3, 0, 2, &[]).0,
            OBJECT_STATUS_OK
        );
        assert!(store.has_uncommitted());
        assert_eq!(flush_on_stop(&mut store), StopFlush::Committed);
        assert_eq!(store.committed_generation(), generation + 1);
        assert!(!store.has_uncommitted());

        let mut rebooted = reboot(store);
        assert_eq!(
            run(&mut rebooted, OBJECT_OP_READ, 4, 0, 0, &[]),
            (OBJECT_STATUS_OK, Some(b"staged".to_vec()))
        );
        assert_eq!(
            run(&mut rebooted, OBJECT_OP_READ, 3, 0, 0, &[]),
            (OBJECT_STATUS_OK, Some(b"wh".to_vec()))
        );
    }

    fn store() -> ObjectStore<FakeBlockDevice> {
        let geometry = BlockGeometry::new(BlockDeviceId::new(21), 512, 128, 8, false).unwrap();
        ObjectStore::format(FakeBlockDevice::new(geometry).unwrap()).unwrap()
    }

    fn reboot(store: ObjectStore<FakeBlockDevice>) -> ObjectStore<FakeBlockDevice> {
        let device = store.into_inner();
        let rebooted =
            FakeBlockDevice::from_durable_bytes(device.geometry(), device.durable_bytes()).unwrap();
        ObjectStore::mount(rebooted).unwrap()
    }

    fn request(
        op: u64,
        object_id: u64,
        epoch: u64,
        offset: u64,
        payload: &[u8],
    ) -> ObjectServiceRequest {
        let mut request = ObjectServiceRequest::new(1, op, object_id, payload.len() as u64);
        request.epoch = epoch;
        request.offset = offset;
        request.payload[..payload.len()].copy_from_slice(payload);
        request
    }

    fn run(
        store: &mut ObjectStore<FakeBlockDevice>,
        op: u64,
        object_id: u64,
        epoch: u64,
        offset: u64,
        payload: &[u8],
    ) -> (u64, Option<Vec<u8>>) {
        serve(
            store,
            &request(op, object_id, epoch, offset, payload),
            payload,
            BUDGET,
        )
    }

    fn read_at(
        store: &mut ObjectStore<FakeBlockDevice>,
        id: u64,
        offset: u64,
        len: usize,
    ) -> (u64, Option<Vec<u8>>) {
        let mut request = request(OBJECT_OP_READ_AT, id, OBJECT_EPOCH_UNBOUND, offset, &[]);
        request.len = len as u64;
        serve(store, &request, &[], BUDGET)
    }

    /// #464: an app's state table, created on first launch the way
    /// `storage::Directory::ensure` does it (a read that finds nothing, then a table write and
    /// a commit), is left alone by a second launch and survives a remount with its entries.
    #[test]
    fn a_state_table_is_created_once_and_survives_a_remount() {
        use clean_slate_native_abi::directory::{
            app_state_directory_id, entry_object_id, DirectoryTable, DIRECTORY_TABLE_BYTES,
        };
        let table_id = app_state_directory_id(0x5303);
        // `ensure`: the table is written only when a read finds none.
        let ensure = |store: &mut ObjectStore<FakeBlockDevice>| -> bool {
            match read_at(store, table_id, 0, DIRECTORY_TABLE_BYTES) {
                (OBJECT_STATUS_NOT_FOUND, _) => {
                    let empty = DirectoryTable::empty().encode();
                    assert_eq!(
                        run(store, OBJECT_OP_WRITE_AT, table_id, 0, 0, &empty).0,
                        OBJECT_STATUS_OK
                    );
                    assert_eq!(
                        run(store, OBJECT_OP_COMMIT, table_id, 0, 0, &[]).0,
                        OBJECT_STATUS_OK
                    );
                    true
                }
                (OBJECT_STATUS_OK, Some(bytes)) => {
                    assert!(DirectoryTable::decode(&bytes).is_ok());
                    false
                }
                other => panic!("table read: {other:?}"),
            }
        };
        let mut store = store();
        assert!(ensure(&mut store));
        let generation = store.committed_generation();
        assert!(!ensure(&mut store));
        assert_eq!(store.committed_generation(), generation);

        // A note in it: the entry's bytes, then the table naming it, then the commit.
        let mut table = DirectoryTable::empty();
        table.create_at(0, b"note.txt").unwrap();
        table.entry_mut(0).unwrap().len = 3;
        let note = entry_object_id(table_id, 0);
        assert_eq!(
            run(&mut store, OBJECT_OP_WRITE_AT, note, 0, 0, b"hi\n").0,
            OBJECT_STATUS_OK
        );
        assert_eq!(
            run(
                &mut store,
                OBJECT_OP_WRITE_AT,
                table_id,
                0,
                0,
                &table.encode()
            )
            .0,
            OBJECT_STATUS_OK
        );
        assert_eq!(
            run(&mut store, OBJECT_OP_COMMIT, table_id, 0, 0, &[]).0,
            OBJECT_STATUS_OK
        );

        let mut rebooted = reboot(store);
        assert!(!ensure(&mut rebooted), "a second boot finds the table");
        let (status, bytes) = read_at(&mut rebooted, table_id, 0, DIRECTORY_TABLE_BYTES);
        assert_eq!(status, OBJECT_STATUS_OK);
        assert_eq!(DirectoryTable::decode(&bytes.unwrap()), Ok(table));
        assert_eq!(
            read_at(&mut rebooted, note, 0, 3),
            (OBJECT_STATUS_OK, Some(b"hi\n".to_vec()))
        );
    }

    #[test]
    fn offset_writes_stage_until_an_explicit_commit() {
        let mut store = store();
        assert_eq!(
            run(&mut store, OBJECT_OP_WRITE_AT, 9, 0, 0, b"head").0,
            OBJECT_STATUS_OK
        );
        assert_eq!(
            run(&mut store, OBJECT_OP_WRITE_AT, 9, 0, 600, b"tail").0,
            OBJECT_STATUS_OK
        );
        assert_eq!(
            read_at(&mut store, 9, 600, 512),
            (OBJECT_STATUS_OK, Some(b"tail".to_vec()))
        );
        // Not committed: a reboot forgets the object.
        let mut rebooted = reboot(store);
        assert_eq!(read_at(&mut rebooted, 9, 0, 4).0, OBJECT_STATUS_NOT_FOUND);

        assert_eq!(
            run(&mut rebooted, OBJECT_OP_WRITE_AT, 9, 0, 0, b"head").0,
            OBJECT_STATUS_OK
        );
        assert_eq!(
            run(&mut rebooted, OBJECT_OP_TRUNCATE, 9, 0, 1024, &[]).0,
            OBJECT_STATUS_OK
        );
        assert_eq!(
            run(&mut rebooted, OBJECT_OP_COMMIT, 9, 0, 0, &[]).0,
            OBJECT_STATUS_OK
        );
        let mut durable = reboot(rebooted);
        assert_eq!(durable.object_len(9), Ok(1024));
        assert_eq!(
            read_at(&mut durable, 9, 0, 4),
            (OBJECT_STATUS_OK, Some(b"head".to_vec()))
        );
        assert_eq!(
            read_at(&mut durable, 9, 1020, 512),
            (OBJECT_STATUS_OK, Some(vec![0; 4]))
        );
        assert_eq!(
            read_at(&mut durable, 9, 4096, 512),
            (OBJECT_STATUS_OK, Some(Vec::new()))
        );
    }

    #[test]
    fn a_staged_request_moves_more_than_a_frame() {
        let mut store = store();
        let bytes: Vec<u8> = (0..3000u32).map(|n| n as u8).collect();
        let mut write = request(OBJECT_OP_WRITE_AT, 9, 0, 100, &[]);
        write.len = bytes.len() as u64;
        write.flags = clean_slate_service_fixtures::OBJECT_REQUEST_STAGED;
        assert_eq!(
            serve(&mut store, &write, &bytes, BUDGET).0,
            OBJECT_STATUS_OK
        );
        let (status, read) = read_at(&mut store, 9, 100, 3000);
        assert_eq!(
            (status, read.as_deref()),
            (OBJECT_STATUS_OK, Some(&bytes[..]))
        );
        // The budget counts the staged bytes, not the frame.
        let mut big = write;
        big.offset = 0;
        big.object_id = 10;
        assert_eq!(
            serve(&mut store, &big, &bytes, BUDGET).0,
            OBJECT_STATUS_NO_SPACE
        );
    }

    #[test]
    fn a_commit_needs_no_object_and_changes_no_bytes() {
        let mut store = store();
        let generation = store.committed_generation();
        assert_eq!(
            run(&mut store, OBJECT_OP_COMMIT, 9, 0, 0, &[]).0,
            OBJECT_STATUS_OK
        );
        assert_eq!(store.committed_generation(), generation + 1);
        assert_eq!(store.object_len(9), Err(StoreError::NotFound));
    }

    #[test]
    fn writes_past_the_budget_are_refused_and_stage_nothing() {
        let mut store = store();
        assert_eq!(
            run(&mut store, OBJECT_OP_TRUNCATE, 9, 0, BUDGET, &[]).0,
            OBJECT_STATUS_OK
        );
        assert_eq!(store.live_bytes() as u64, BUDGET);
        // Growing anything now is past the budget.
        assert_eq!(
            run(&mut store, OBJECT_OP_WRITE_AT, 9, 0, BUDGET, b"x"),
            (OBJECT_STATUS_NO_SPACE, None)
        );
        assert_eq!(
            run(&mut store, OBJECT_OP_TRUNCATE, 9, 0, BUDGET + 1, &[]).0,
            OBJECT_STATUS_NO_SPACE
        );
        assert_eq!(
            run(&mut store, OBJECT_OP_WRITE_AT, 10, 0, 0, b"x").0,
            OBJECT_STATUS_NO_SPACE
        );
        assert_eq!(
            run(&mut store, OBJECT_OP_WRITE, 10, 0, 0, b"x").0,
            OBJECT_STATUS_NO_SPACE
        );
        assert_eq!(store.object_len(9), Ok(BUDGET as usize));
        assert_eq!(store.object_len(10), Err(StoreError::NotFound));
        // Rewriting bytes in place, shrinking and committing still work on a full store.
        assert_eq!(
            run(&mut store, OBJECT_OP_WRITE_AT, 9, 0, 0, b"in-place").0,
            OBJECT_STATUS_OK
        );
        assert_eq!(
            run(&mut store, OBJECT_OP_COMMIT, 9, 0, 0, &[]).0,
            OBJECT_STATUS_OK
        );
        assert_eq!(
            run(&mut store, OBJECT_OP_TRUNCATE, 9, 0, 16, &[]).0,
            OBJECT_STATUS_OK
        );
        assert_eq!(
            run(&mut store, OBJECT_OP_WRITE_AT, 10, 0, 0, b"room").0,
            OBJECT_STATUS_OK
        );
    }

    #[test]
    fn an_epoch_bound_request_never_reaches_a_recreated_object() {
        let mut store = store();
        assert_eq!(
            run(&mut store, OBJECT_OP_WRITE_AT, 9, 0, 0, b"v1").0,
            OBJECT_STATUS_OK
        );
        assert_eq!(
            run(&mut store, OBJECT_OP_COMMIT, 9, 0, 0, &[]).0,
            OBJECT_STATUS_OK
        );
        let epoch = store.epoch_of(9).unwrap();
        for op in [OBJECT_OP_WRITE_AT, OBJECT_OP_TRUNCATE, OBJECT_OP_COMMIT] {
            assert_eq!(run(&mut store, op, 9, epoch, 0, &[]).0, OBJECT_STATUS_OK);
        }
        assert_eq!(
            run(&mut store, OBJECT_OP_DELETE, 9, epoch, 0, &[]).0,
            OBJECT_STATUS_OK
        );
        assert_eq!(
            run(&mut store, OBJECT_OP_WRITE_AT, 9, 0, 0, b"v2").0,
            OBJECT_STATUS_OK
        );
        assert_ne!(store.epoch_of(9).unwrap(), epoch);
        for op in [
            OBJECT_OP_READ_AT,
            OBJECT_OP_WRITE_AT,
            OBJECT_OP_TRUNCATE,
            OBJECT_OP_COMMIT,
        ] {
            assert_eq!(
                run(&mut store, op, 9, epoch, 0, &[]),
                (OBJECT_STATUS_STALE, None)
            );
        }
        // Unbound requests reach whatever object has the id.
        assert_eq!(
            read_at(&mut store, 9, 0, 2),
            (OBJECT_STATUS_OK, Some(b"v2".to_vec()))
        );
    }
}

#[cfg(test)]
mod app_state_tests {
    use super::*;
    use clean_slate_block::fake::FakeBlockDevice;
    use clean_slate_block::{BlockDeviceId, BlockGeometry};
    use clean_slate_native_abi::directory::{
        app_state_directory_id, entry_object_id, DIRECTORY_TABLE_BYTES,
    };

    /// Room for every app's limit and more, so only the per-app limit refuses.
    const BUDGET: u64 = 1024 * 1024;

    fn store() -> ObjectStore<FakeBlockDevice> {
        let geometry = BlockGeometry::new(BlockDeviceId::new(22), 512, 4096, 8, false).unwrap();
        ObjectStore::format(FakeBlockDevice::new(geometry).unwrap()).unwrap()
    }

    fn run(
        store: &mut ObjectStore<FakeBlockDevice>,
        op: u64,
        object_id: u64,
        offset: u64,
        payload: &[u8],
    ) -> u64 {
        let mut request = ObjectServiceRequest::new(1, op, object_id, payload.len() as u64);
        request.offset = offset;
        request.payload[..payload.len()].copy_from_slice(payload);
        serve(store, &request, payload, BUDGET).0
    }

    /// #464: an app's state directory, its table and entries together, holds at most
    /// `APP_STATE_MAX_BYTES`; growing it past that is refused and stages nothing, shrinking
    /// it is not, and another app's directory and every other object keep their own limits.
    #[test]
    fn an_app_state_directory_is_held_to_its_limit() {
        let mut store = store();
        let terminal = app_state_directory_id(0x5303);
        let monitor = app_state_directory_id(0x5304);
        let table = DIRECTORY_TABLE_BYTES as u64;
        let first = entry_object_id(terminal, 0);
        let last = entry_object_id(terminal, DIRECTORY_MAX_ENTRIES - 1);
        assert_eq!(
            run(&mut store, OBJECT_OP_TRUNCATE, terminal, table, &[]),
            OBJECT_STATUS_OK
        );
        assert_eq!(
            run(
                &mut store,
                OBJECT_OP_TRUNCATE,
                first,
                APP_STATE_MAX_BYTES - table - 1,
                &[]
            ),
            OBJECT_STATUS_OK
        );
        // One byte left, in any entry.
        assert_eq!(
            run(&mut store, OBJECT_OP_WRITE_AT, last, 0, b"x"),
            OBJECT_STATUS_OK
        );
        assert_eq!(app_state_bytes(&store, terminal), APP_STATE_MAX_BYTES);
        for (op, object, offset, payload) in [
            (OBJECT_OP_WRITE_AT, last, 1, &b"y"[..]),
            (OBJECT_OP_WRITE, entry_object_id(terminal, 3), 0, b"y"),
            (OBJECT_OP_TRUNCATE, first, APP_STATE_MAX_BYTES, &[]),
            (OBJECT_OP_TRUNCATE, terminal, table + 1, &[]),
        ] {
            assert_eq!(
                run(&mut store, op, object, offset, payload),
                OBJECT_STATUS_NO_SPACE,
                "{object:#x}"
            );
        }
        assert_eq!(app_state_bytes(&store, terminal), APP_STATE_MAX_BYTES);
        // Rewriting bytes in place grows nothing; shrinking frees room.
        assert_eq!(
            run(&mut store, OBJECT_OP_WRITE_AT, last, 0, b"z"),
            OBJECT_STATUS_OK
        );
        assert_eq!(
            run(&mut store, OBJECT_OP_TRUNCATE, first, 0, &[]),
            OBJECT_STATUS_OK
        );
        assert_eq!(
            run(&mut store, OBJECT_OP_WRITE_AT, last, 1, b"y"),
            OBJECT_STATUS_OK
        );
        // Another app's directory has a limit of its own, and other objects have none.
        assert_eq!(app_state_bytes(&store, monitor), 0);
        assert_eq!(
            run(
                &mut store,
                OBJECT_OP_TRUNCATE,
                monitor,
                APP_STATE_MAX_BYTES,
                &[]
            ),
            OBJECT_STATUS_OK
        );
        assert_eq!(
            run(
                &mut store,
                OBJECT_OP_TRUNCATE,
                9,
                2 * APP_STATE_MAX_BYTES,
                &[]
            ),
            OBJECT_STATUS_OK
        );
    }
}

#[cfg(test)]
mod folder_tests {
    use super::*;
    use clean_slate_block::fake::FakeBlockDevice;
    use clean_slate_block::{BlockDeviceId, BlockGeometry};
    use clean_slate_native_abi::directory::{FOLDER_ID_BASE, STORAGE_PROBE_FOLDER_ID};
    use clean_slate_native_abi::object::{encode_rename, FOLDER_RECORD_BYTES};

    const BUDGET: u64 = 64 * 1024;
    const PROBE: u64 = STORAGE_PROBE_FOLDER_ID;

    fn store() -> ObjectStore<FakeBlockDevice> {
        let geometry = BlockGeometry::new(BlockDeviceId::new(23), 512, 1024, 8, false).unwrap();
        let mut store = ObjectStore::format(FakeBlockDevice::new(geometry).unwrap()).unwrap();
        assert_eq!(
            ensure_folder_directories(&mut store),
            Ok(FOLDER_DIRECTORIES.len())
        );
        store
    }

    fn reboot(store: ObjectStore<FakeBlockDevice>) -> ObjectStore<FakeBlockDevice> {
        let device = store.into_inner();
        let rebooted =
            FakeBlockDevice::from_durable_bytes(device.geometry(), device.durable_bytes()).unwrap();
        ObjectStore::mount(rebooted).unwrap()
    }

    /// Serves `op` on `object` through `directory`'s capability.
    fn run(
        store: &mut ObjectStore<FakeBlockDevice>,
        directory: u64,
        op: u64,
        object: u64,
        offset: u64,
        payload: &[u8],
    ) -> (u64, Option<Vec<u8>>) {
        let mut request = ObjectServiceRequest::new(1, op, object, payload.len() as u64);
        request.offset = offset;
        request.directory = directory;
        request.payload[..payload.len()].copy_from_slice(payload);
        let body = if op == OBJECT_OP_READ_AT {
            &[][..]
        } else {
            payload
        };
        serve(store, &request, body, BUDGET)
    }

    fn one(reply: (u64, Option<Vec<u8>>)) -> FolderRecord {
        assert_eq!(reply.0, OBJECT_STATUS_OK, "{reply:?}");
        FolderRecord::decode(&reply.1.unwrap()).unwrap()
    }

    fn names(reply: (u64, Option<Vec<u8>>)) -> Vec<Vec<u8>> {
        assert_eq!(reply.0, OBJECT_STATUS_OK);
        reply
            .1
            .unwrap()
            .chunks(FOLDER_RECORD_BYTES)
            .map(|bytes| FolderRecord::decode(bytes).unwrap().name().to_vec())
            .collect()
    }

    #[test]
    fn fixed_folders_are_created_once() {
        let mut store = store();
        let probe = resolve_folder_directory(&store, PROBE).unwrap();
        assert!(is_tree_id(probe));
        let generation = store.committed_generation();
        assert_eq!(ensure_folder_directories(&mut store), Ok(0));
        assert_eq!(store.committed_generation(), generation);
        let store = reboot(store);
        assert_eq!(resolve_folder_directory(&store, PROBE), Some(probe));
        // A folder handle resolves to itself; a missing id or a table directory to nothing.
        assert_eq!(resolve_folder_directory(&store, probe), Some(probe));
        assert_eq!(resolve_folder_directory(&store, probe + 99), None);
        assert_eq!(resolve_folder_directory(&store, 0x004E_0000), None);
    }

    /// #509: an app holding a folder creates a subfolder, moves a file into it, lists it and
    /// reads the file back, across a reboot.
    #[test]
    fn a_file_moves_into_a_new_subfolder_and_reads_back_after_a_reboot() {
        let mut store = store();
        let file = one(run(
            &mut store,
            PROBE,
            OBJECT_OP_CREATE_FILE,
            PROBE,
            0,
            b"letter.txt",
        ));
        assert_eq!((file.kind, file.len), (FolderEntryKind::File, 0));
        assert_eq!(
            run(
                &mut store,
                PROBE,
                OBJECT_OP_WRITE_AT,
                file.id,
                0,
                b"Dear Sir"
            )
            .0,
            OBJECT_STATUS_OK
        );
        assert_eq!(
            run(&mut store, PROBE, OBJECT_OP_COMMIT, PROBE, 0, &[]).0,
            OBJECT_STATUS_OK
        );
        let drafts = one(run(
            &mut store,
            PROBE,
            OBJECT_OP_CREATE_FOLDER,
            PROBE,
            0,
            b"drafts",
        ));
        assert!(drafts.is_folder());
        let (rename, len) = encode_rename(b"letter.txt", b"letter.txt").unwrap();
        assert_eq!(
            run(
                &mut store,
                PROBE,
                OBJECT_OP_RENAME,
                PROBE,
                drafts.id,
                &rename[..len]
            )
            .0,
            OBJECT_STATUS_OK
        );
        let mut store = reboot(store);
        assert_eq!(
            names(run(&mut store, PROBE, OBJECT_OP_LIST, PROBE, 0, &[])),
            [b"drafts"]
        );
        assert_eq!(
            names(run(&mut store, PROBE, OBJECT_OP_LIST, drafts.id, 0, &[])),
            [b"letter.txt"]
        );
        let moved = one(run(
            &mut store,
            PROBE,
            OBJECT_OP_LOOKUP,
            drafts.id,
            0,
            b"letter.txt",
        ));
        assert_eq!((moved.id, moved.len), (file.id, 8));
        let mut read = ObjectServiceRequest::new(1, OBJECT_OP_READ_AT, moved.id, 512);
        read.directory = PROBE;
        assert_eq!(
            serve(&mut store, &read, &[], BUDGET),
            (OBJECT_STATUS_OK, Some(b"Dear Sir".to_vec()))
        );
    }

    #[test]
    fn listing_pages_through_a_large_folder() {
        let mut store = store();
        for index in 0..19u8 {
            let name = [b'a' + index];
            one(run(
                &mut store,
                PROBE,
                OBJECT_OP_CREATE_FILE,
                PROBE,
                0,
                &name,
            ));
        }
        let mut seen = Vec::new();
        let mut cursor = 0;
        loop {
            let page = names(run(&mut store, PROBE, OBJECT_OP_LIST, PROBE, cursor, &[]));
            cursor += page.len() as u64;
            let last = page.len() < FOLDER_LIST_RECORDS;
            seen.extend(page);
            if last {
                break;
            }
        }
        assert_eq!(seen.len(), 19);
        assert_eq!(seen[18], b"s");
    }

    #[test]
    fn folder_op_failures_have_their_statuses() {
        let mut store = store();
        let docs = one(run(
            &mut store,
            PROBE,
            OBJECT_OP_CREATE_FOLDER,
            PROBE,
            0,
            b"docs",
        ));
        one(run(
            &mut store,
            PROBE,
            OBJECT_OP_CREATE_FILE,
            docs.id,
            0,
            b"a",
        ));
        let file = one(run(
            &mut store,
            PROBE,
            OBJECT_OP_CREATE_FILE,
            PROBE,
            0,
            b"plain",
        ));
        for (op, object, payload, status) in [
            (
                OBJECT_OP_CREATE_FILE,
                PROBE,
                &b"docs"[..],
                OBJECT_STATUS_NAME_TAKEN,
            ),
            (OBJECT_OP_REMOVE, PROBE, b"docs", OBJECT_STATUS_NOT_EMPTY),
            (OBJECT_OP_LOOKUP, PROBE, b"missing", OBJECT_STATUS_NOT_FOUND),
            (OBJECT_OP_LOOKUP, PROBE, b"..", OBJECT_STATUS_BAD_NAME),
            (OBJECT_OP_LIST, file.id, b"", OBJECT_STATUS_NOT_A_FOLDER),
            (
                OBJECT_OP_OPEN_FOLDER,
                file.id,
                b"",
                OBJECT_STATUS_NOT_A_FOLDER,
            ),
            (
                OBJECT_OP_WRITE_AT,
                docs.id,
                b"bytes",
                OBJECT_STATUS_IS_A_FOLDER,
            ),
            (OBJECT_OP_READ_AT, docs.id, b"", OBJECT_STATUS_IS_A_FOLDER),
            (
                OBJECT_OP_CREATE_FILE,
                PROBE,
                &[b'n'; 33][..],
                OBJECT_STATUS_NAME_TOO_LONG,
            ),
        ] {
            assert_eq!(
                run(&mut store, PROBE, op, object, 0, payload).0,
                status,
                "op {op}"
            );
        }
        // A folder never moves into its own subtree.
        let (rename, len) = encode_rename(b"docs", b"docs").unwrap();
        assert_eq!(
            run(
                &mut store,
                PROBE,
                OBJECT_OP_RENAME,
                PROBE,
                docs.id,
                &rename[..len]
            )
            .0,
            OBJECT_STATUS_REFUSED
        );
        // An empty folder and a file are removed.
        for (folder, name) in [(docs.id, &b"a"[..]), (PROBE, b"docs"), (PROBE, b"plain")] {
            assert_eq!(
                run(&mut store, PROBE, OBJECT_OP_REMOVE, folder, 0, name).0,
                OBJECT_STATUS_OK
            );
        }
        assert_eq!(
            run(&mut store, PROBE, OBJECT_OP_LIST, PROBE, 0, &[]),
            (OBJECT_STATUS_OK, Some(Vec::new()))
        );
        // The removed file's id is gone with it.
        assert_eq!(
            run(&mut store, PROBE, OBJECT_OP_WRITE_AT, file.id, 0, b"x").0,
            OBJECT_STATUS_NOT_FOUND
        );
    }

    /// #509: a subfolder's capability reaches its subtree and nothing else: not its parent,
    /// not a sibling or anything in one, not the store's root, and a move out of it fails.
    #[test]
    fn a_subfolder_handle_reaches_neither_its_parent_nor_its_siblings() {
        let mut store = store();
        let probe = resolve_folder_directory(&store, PROBE).unwrap();
        let a = one(run(
            &mut store,
            PROBE,
            OBJECT_OP_CREATE_FOLDER,
            PROBE,
            0,
            b"a",
        ));
        let b = one(run(
            &mut store,
            PROBE,
            OBJECT_OP_CREATE_FOLDER,
            PROBE,
            0,
            b"b",
        ));
        let in_a = one(run(
            &mut store,
            PROBE,
            OBJECT_OP_CREATE_FILE,
            a.id,
            0,
            b"mine",
        ));
        let in_b = one(run(
            &mut store,
            PROBE,
            OBJECT_OP_CREATE_FILE,
            b.id,
            0,
            b"theirs",
        ));
        let beside = one(run(
            &mut store,
            PROBE,
            OBJECT_OP_CREATE_FILE,
            PROBE,
            0,
            b"beside",
        ));
        let opened = one(run(&mut store, PROBE, OBJECT_OP_OPEN_FOLDER, a.id, 0, &[]));
        assert_eq!(opened.id, a.id);
        // The opened handle's directory is `a` itself.
        let handle = a.id;
        assert_eq!(
            names(run(&mut store, handle, OBJECT_OP_LIST, handle, 0, &[])),
            [b"mine"]
        );
        assert_eq!(
            run(&mut store, handle, OBJECT_OP_WRITE_AT, in_a.id, 0, b"ok").0,
            OBJECT_STATUS_OK
        );
        for object in [
            probe,
            b.id,
            in_b.id,
            beside.id,
            FOLDER_ID_BASE,
            PROBE,
            PROBE + 1,
        ] {
            for (op, payload) in [
                (OBJECT_OP_LIST, &b""[..]),
                (OBJECT_OP_LOOKUP, b"b"),
                (OBJECT_OP_CREATE_FILE, b"planted"),
                (OBJECT_OP_OPEN_FOLDER, b""),
                (OBJECT_OP_READ_AT, b""),
                (OBJECT_OP_WRITE_AT, b"x"),
                (OBJECT_OP_TRUNCATE, b""),
                (OBJECT_OP_DELETE, b""),
            ] {
                assert_eq!(
                    run(&mut store, handle, op, object, 0, payload).0,
                    OBJECT_STATUS_NOT_FOUND,
                    "op {op} on {object:#x}"
                );
            }
        }
        // A move to the parent or a sibling is refused, and the file stays.
        let (rename, len) = encode_rename(b"mine", b"mine").unwrap();
        for to in [probe, b.id, PROBE] {
            assert_eq!(
                run(
                    &mut store,
                    handle,
                    OBJECT_OP_RENAME,
                    handle,
                    to,
                    &rename[..len]
                )
                .0,
                OBJECT_STATUS_NOT_FOUND
            );
        }
        assert_eq!(
            one(run(
                &mut store,
                handle,
                OBJECT_OP_LOOKUP,
                handle,
                0,
                b"mine"
            ))
            .id,
            in_a.id
        );
        assert!(store.lookup(b.id, "planted").is_err());
        assert!(store.lookup(probe, "planted").is_err());
        // The parent's capability still reaches everything.
        assert_eq!(
            names(run(&mut store, PROBE, OBJECT_OP_LIST, b.id, 0, &[])),
            [b"theirs"]
        );
    }

    /// #509: store ids are reached through a folder directory and nothing else, and no folder
    /// op runs through a table directory, an object capability or a missing directory.
    #[test]
    fn store_ids_and_folder_ops_need_a_folder_directory() {
        let mut store = store();
        let file = one(run(
            &mut store,
            PROBE,
            OBJECT_OP_CREATE_FILE,
            PROBE,
            0,
            b"f",
        ));
        let state = clean_slate_native_abi::directory::app_state_directory_id(0x5303);
        for directory in [OBJECT_NO_DIRECTORY, 0x004E_0000, state] {
            assert_eq!(
                run(&mut store, directory, OBJECT_OP_WRITE_AT, file.id, 0, b"x").0,
                OBJECT_STATUS_NOT_FOUND
            );
            assert_eq!(
                run(&mut store, directory, OBJECT_OP_LIST, directory, 0, &[]).0,
                OBJECT_STATUS_NOT_FOUND
            );
            assert_eq!(
                run(
                    &mut store,
                    directory,
                    OBJECT_OP_CREATE_FILE,
                    directory,
                    0,
                    b"g"
                )
                .0,
                OBJECT_STATUS_NOT_FOUND
            );
        }
        // A folder directory reaches no fixed id either.
        assert_eq!(
            run(&mut store, PROBE, OBJECT_OP_WRITE_AT, 0x004E_0001, 0, b"x").0,
            OBJECT_STATUS_NOT_FOUND
        );
        assert_eq!(store.object_len(0x004E_0001), Err(StoreError::NotFound));
        // A folder directory whose folder is missing reaches nothing.
        let missing = FOLDER_ID_BASE + 999;
        assert_eq!(
            run(&mut store, missing, OBJECT_OP_LIST, missing, 0, &[]).0,
            OBJECT_STATUS_NOT_FOUND
        );
    }
}

/// #509 review: the fixed folders stay put whatever a holder does, the service starts even
/// when one cannot be made, and home is held to its limit so the system keeps its room.
#[cfg(test)]
mod guard_tests {
    use super::*;
    use clean_slate_block::fake::FakeBlockDevice;
    use clean_slate_block::{BlockDeviceId, BlockGeometry};
    use clean_slate_native_abi::directory::{
        app_state_directory_id, entry_object_id, DOCUMENTS_DIRECTORY_ID, HOME_DIRECTORY_ID,
    };
    use clean_slate_native_abi::object::encode_rename;

    const HOME: u64 = HOME_DIRECTORY_ID;
    const DOCS: u64 = DOCUMENTS_DIRECTORY_ID;
    const BUDGET: u64 = 4 * 1024 * 1024;
    const AUDIT_STORE: u64 = 0x004F_0000;

    /// 8 MiB: room for home's byte limit; the object table allows 128 objects, so home holds
    /// 32.
    fn store() -> ObjectStore<FakeBlockDevice> {
        let geometry = BlockGeometry::new(BlockDeviceId::new(24), 512, 2048, 8, false).unwrap();
        let mut store = ObjectStore::format(FakeBlockDevice::new(geometry).unwrap()).unwrap();
        ensure_folder_directories(&mut store).unwrap();
        store
    }

    fn big_store() -> ObjectStore<FakeBlockDevice> {
        let geometry = BlockGeometry::new(BlockDeviceId::new(25), 512, 16384, 8, false).unwrap();
        let mut store = ObjectStore::format(FakeBlockDevice::new(geometry).unwrap()).unwrap();
        ensure_folder_directories(&mut store).unwrap();
        store
    }

    /// A power cycle: the durable image mounted again, then what the service does at start.
    fn restart(store: ObjectStore<FakeBlockDevice>) -> ObjectStore<FakeBlockDevice> {
        let device = store.into_inner();
        let rebooted =
            FakeBlockDevice::from_durable_bytes(device.geometry(), device.durable_bytes()).unwrap();
        let mut store = ObjectStore::mount(rebooted).unwrap();
        assert!(crate::home_migration::migrate_home_tables(&mut store).is_ok());
        assert!(ensure_folder_directories(&mut store).is_ok());
        store
    }

    fn run(
        store: &mut ObjectStore<FakeBlockDevice>,
        directory: u64,
        op: u64,
        object: u64,
        offset: u64,
        payload: &[u8],
    ) -> (u64, Option<Vec<u8>>) {
        let mut request = ObjectServiceRequest::new(1, op, object, payload.len() as u64);
        request.offset = offset;
        request.directory = directory;
        request.payload[..payload.len().min(OBJECT_MAX_PAYLOAD_BYTES)]
            .copy_from_slice(&payload[..payload.len().min(OBJECT_MAX_PAYLOAD_BYTES)]);
        serve(store, &request, payload, BUDGET)
    }

    fn id(reply: (u64, Option<Vec<u8>>)) -> u64 {
        assert_eq!(reply.0, OBJECT_STATUS_OK, "{reply:?}");
        FolderRecord::decode(&reply.1.unwrap()).unwrap().id
    }

    fn rename(from: &[u8], to: &[u8]) -> Vec<u8> {
        let (payload, len) = encode_rename(from, to).unwrap();
        payload[..len].to_vec()
    }

    /// Home still serves: a listing through its capability works.
    fn home_serves(store: &mut ObjectStore<FakeBlockDevice>) {
        assert_eq!(
            run(store, HOME, OBJECT_OP_LIST, HOME, 0, &[]).0,
            OBJECT_STATUS_OK
        );
    }

    #[test]
    fn a_fixed_folder_is_never_removed_renamed_moved_or_shadowed() {
        let mut store = store();
        let home = resolve_folder_directory(&store, HOME).unwrap();
        let docs = resolve_folder_directory(&store, DOCS).unwrap();
        let other = id(run(
            &mut store,
            HOME,
            OBJECT_OP_CREATE_FOLDER,
            HOME,
            0,
            b"other",
        ));
        id(run(&mut store, HOME, OBJECT_OP_CREATE_FILE, HOME, 0, b"a"));
        // Through home's capability, and through a handle on home by its store id (what an
        // open of home's store id would mint).
        for directory in [HOME, home] {
            for (op, folder, offset, payload) in [
                (OBJECT_OP_REMOVE, HOME, 0, b"Documents".to_vec()),
                (OBJECT_OP_RENAME, HOME, HOME, rename(b"Documents", b"Docs")),
                (
                    OBJECT_OP_RENAME,
                    HOME,
                    other,
                    rename(b"Documents", b"Documents"),
                ),
                (OBJECT_OP_CREATE_FILE, HOME, 0, b"Documents".to_vec()),
                (OBJECT_OP_CREATE_FOLDER, HOME, 0, b"Documents".to_vec()),
                // A file renamed over the fixed folder's name.
                (OBJECT_OP_RENAME, HOME, HOME, rename(b"a", b"Documents")),
            ] {
                let folder = if folder == HOME && directory == home {
                    home
                } else {
                    folder
                };
                let offset = if offset == HOME && directory == home {
                    home
                } else {
                    offset
                };
                assert_eq!(
                    run(&mut store, directory, op, folder, offset, &payload).0,
                    OBJECT_STATUS_REFUSED,
                    "op {op} through {directory:#x}"
                );
            }
        }
        // The folder is a folder, removing its contents is fine, and it is still Documents.
        assert_eq!(resolve_folder_directory(&store, DOCS), Some(docs));
        id(run(&mut store, DOCS, OBJECT_OP_CREATE_FILE, DOCS, 0, b"x"));
        assert_eq!(
            run(&mut store, DOCS, OBJECT_OP_REMOVE, DOCS, 0, b"x").0,
            OBJECT_STATUS_OK
        );
        let mut store = restart(store);
        assert_eq!(resolve_folder_directory(&store, DOCS), Some(docs));
        home_serves(&mut store);
    }

    /// M1: a name taken by a file, or a full object table, leaves the fixed folder absent:
    /// the service starts, serves home, answers Documents' capability `NOT_FOUND`, and makes
    /// the folder at the first start that can. The file is never touched.
    #[test]
    fn the_service_starts_when_a_file_holds_documents_name() {
        let mut store = store();
        let home = resolve_folder_directory(&store, HOME).unwrap();
        // A store from before these guards: Documents gone, a file in its place.
        store.remove(home, "Documents").unwrap();
        let file = store.create_file(home, "Documents").unwrap();
        store.write_object_at(file, "-", 0, b"mine").unwrap();
        store.commit().unwrap();
        let mut store = restart(store);
        assert_eq!(resolve_folder_directory(&store, DOCS), None);
        home_serves(&mut store);
        assert_eq!(
            run(&mut store, DOCS, OBJECT_OP_LIST, DOCS, 0, &[]).0,
            OBJECT_STATUS_NOT_FOUND
        );
        assert_eq!(store.read_object_by_id(file), Ok(b"mine".to_vec()));
        // The person moves the file away: the next start makes the folder.
        assert_eq!(
            run(
                &mut store,
                HOME,
                OBJECT_OP_RENAME,
                HOME,
                HOME,
                &rename(b"Documents", b"mine")
            )
            .0,
            OBJECT_STATUS_OK
        );
        let mut store = restart(store);
        assert!(resolve_folder_directory(&store, DOCS).is_some());
        home_serves(&mut store);

        // A full object table: the folder cannot be made, and the service still starts.
        let docs = resolve_folder_directory(&store, DOCS).unwrap();
        store.remove(home, "mine").unwrap();
        store.delete_object(docs).unwrap();
        let mut next = 0x1000;
        while store.objects().len() < store.max_objects() {
            store.write_object(next, &object_name(next), b"").unwrap();
            next += 1;
        }
        store.commit().unwrap();
        let mut store = restart(store);
        assert_eq!(resolve_folder_directory(&store, DOCS), None);
        home_serves(&mut store);
    }

    /// M2: a Documents holder that fills its folder is refused at home's object limit, and an
    /// app's state and the audit store still take writes; a handle on a folder in Documents
    /// counts against the same limit.
    #[test]
    fn filling_documents_stops_at_homes_object_limit() {
        let mut store = store();
        let (limit, _) = folder_limit(&store, HOME).unwrap();
        assert_eq!(limit, store.max_objects() / 4);
        let inner = id(run(
            &mut store,
            DOCS,
            OBJECT_OP_CREATE_FOLDER,
            DOCS,
            0,
            b"inner",
        ));
        let mut made = 0;
        loop {
            let name = alloc::format!("f{made}");
            let (status, _) = run(
                &mut store,
                inner,
                OBJECT_OP_CREATE_FILE,
                inner,
                0,
                name.as_bytes(),
            );
            if status == OBJECT_STATUS_NO_SPACE {
                break;
            }
            assert_eq!(status, OBJECT_STATUS_OK);
            made += 1;
        }
        let home = resolve_folder_directory(&store, HOME).unwrap();
        assert_eq!(store.subtree_usage(home).0, limit);
        assert_eq!(
            run(
                &mut store,
                DOCS,
                OBJECT_OP_CREATE_FILE,
                DOCS,
                0,
                b"one-more"
            )
            .0,
            OBJECT_STATUS_NO_SPACE
        );
        assert_eq!(
            run(
                &mut store,
                HOME,
                OBJECT_OP_CREATE_FOLDER,
                HOME,
                0,
                b"one-more"
            )
            .0,
            OBJECT_STATUS_NO_SPACE
        );
        // The system's own objects still grow.
        let state = app_state_directory_id(0x5303);
        assert_eq!(
            run(
                &mut store,
                state,
                OBJECT_OP_WRITE_AT,
                entry_object_id(state, 0),
                0,
                b"x"
            )
            .0,
            OBJECT_STATUS_OK
        );
        assert_eq!(
            run(
                &mut store,
                AUDIT_STORE,
                OBJECT_OP_WRITE_AT,
                AUDIT_STORE + 1,
                0,
                b"x"
            )
            .0,
            OBJECT_STATUS_OK
        );
        // A move between Documents and the rest of home changes nothing home holds.
        assert_eq!(
            run(
                &mut store,
                HOME,
                OBJECT_OP_RENAME,
                inner,
                HOME,
                &rename(b"f0", b"f0")
            )
            .0,
            OBJECT_STATUS_OK
        );
    }

    /// M2: bytes are held to [`HOME_MAX_BYTES`] across home's subtree, through Documents and
    /// through a folder handle alike; growth past it stages nothing, and shrinking or the
    /// system's objects are not refused.
    #[test]
    fn filling_documents_stops_at_homes_byte_limit() {
        let mut store = big_store();
        let home_file = id(run(
            &mut store,
            HOME,
            OBJECT_OP_CREATE_FILE,
            HOME,
            0,
            b"big",
        ));
        assert_eq!(
            run(
                &mut store,
                HOME,
                OBJECT_OP_TRUNCATE,
                home_file,
                HOME_MAX_BYTES - 10,
                &[]
            )
            .0,
            OBJECT_STATUS_OK
        );
        let inner = id(run(
            &mut store,
            DOCS,
            OBJECT_OP_CREATE_FOLDER,
            DOCS,
            0,
            b"inner",
        ));
        let doc = id(run(&mut store, DOCS, OBJECT_OP_CREATE_FILE, inner, 0, b"d"));
        assert_eq!(
            run(&mut store, inner, OBJECT_OP_WRITE_AT, doc, 0, &[7; 10]).0,
            OBJECT_STATUS_OK
        );
        for (directory, object, offset) in [
            (DOCS, doc, 10),
            (inner, doc, 10),
            (HOME, home_file, HOME_MAX_BYTES - 10),
        ] {
            assert_eq!(
                run(
                    &mut store,
                    directory,
                    OBJECT_OP_WRITE_AT,
                    object,
                    offset,
                    b"x"
                )
                .0,
                OBJECT_STATUS_NO_SPACE,
                "{directory:#x}"
            );
        }
        assert_eq!(store.object_len(doc), Ok(10));
        // Rewriting in place and shrinking are fine.
        assert_eq!(
            run(&mut store, DOCS, OBJECT_OP_WRITE_AT, doc, 0, &[8; 10]).0,
            OBJECT_STATUS_OK
        );
        assert_eq!(
            run(&mut store, HOME, OBJECT_OP_TRUNCATE, home_file, 0, &[]).0,
            OBJECT_STATUS_OK
        );
        assert_eq!(
            run(&mut store, DOCS, OBJECT_OP_WRITE_AT, doc, 10, b"x").0,
            OBJECT_STATUS_OK
        );
        // Room the system keeps: an app's state and the audit store grow past what home has.
        assert_eq!(
            run(
                &mut store,
                HOME,
                OBJECT_OP_TRUNCATE,
                home_file,
                HOME_MAX_BYTES - 11,
                &[]
            )
            .0,
            OBJECT_STATUS_OK
        );
        let state = app_state_directory_id(0x5303);
        assert_eq!(
            run(
                &mut store,
                state,
                OBJECT_OP_TRUNCATE,
                entry_object_id(state, 0),
                60 * 1024,
                &[]
            )
            .0,
            OBJECT_STATUS_OK
        );
        assert_eq!(
            run(
                &mut store,
                AUDIT_STORE,
                OBJECT_OP_TRUNCATE,
                AUDIT_STORE + 1,
                256 * 1024,
                &[]
            )
            .0,
            OBJECT_STATUS_OK
        );
    }

    /// M2: content already past a limit (a store from before it) stays and reads; only growth
    /// is refused.
    #[test]
    fn content_already_past_the_limit_stays_readable() {
        let mut store = store();
        let home = resolve_folder_directory(&store, HOME).unwrap();
        let (limit, _) = folder_limit(&store, HOME).unwrap();
        for index in 0..limit + 5 {
            store
                .create_file(home, &alloc::format!("old{index}"))
                .unwrap();
        }
        store.commit().unwrap();
        let mut store = restart(store);
        let old = store.lookup(home, "old0").unwrap().id;
        assert_eq!(
            run(&mut store, HOME, OBJECT_OP_READ_AT, old, 0, &[]).0,
            OBJECT_STATUS_OK
        );
        assert_eq!(
            run(&mut store, HOME, OBJECT_OP_CREATE_FILE, HOME, 0, b"new").0,
            OBJECT_STATUS_NO_SPACE
        );
        assert_eq!(
            run(&mut store, HOME, OBJECT_OP_REMOVE, HOME, 0, b"old0").0,
            OBJECT_STATUS_OK
        );
    }

    /// #723: what a client may conclude from a failed `REMOVE`. It is answered
    /// `OBJECT_STATUS_NO_SPACE` only if the store kept the child, so a commit that finds the
    /// volume full after the removal was staged is `OBJECT_STATUS_STORE_ERROR`: the staged
    /// store no longer has the child, and the next commit that fits makes that durable.
    #[test]
    fn a_remove_whose_commit_finds_the_volume_full_is_not_answered_no_space() {
        let mut store = store();
        let home = resolve_folder_directory(&store, HOME).unwrap();
        assert_eq!(
            run(&mut store, HOME, OBJECT_OP_CREATE_FILE, HOME, 0, b"f").0,
            OBJECT_STATUS_OK
        );
        // More staged than the volume holds, as no request can stage past the budget.
        let volume = 4 * 1024 * 1024;
        store.write_object(9, "big", &vec![1; volume]).unwrap();
        assert!(matches!(
            store.commit(),
            Err(StoreError::StorageFull { .. })
        ));
        assert_eq!(
            run(&mut store, HOME, OBJECT_OP_REMOVE, HOME, 0, b"f").0,
            OBJECT_STATUS_STORE_ERROR
        );
        assert!(store.lookup(home, "f").is_err());
        store.write_object(9, "big", &[]).unwrap();
        store.commit().unwrap();
        assert!(restart(store).lookup(home, "f").is_err());
    }

    /// #509 review: growth near `u64::MAX` (a write-at at a huge offset) never wraps past
    /// the limit check.
    #[test]
    fn huge_growth_is_over_the_limit_not_wrapped() {
        let mut store = store();
        let file = id(run(&mut store, HOME, OBJECT_OP_CREATE_FILE, HOME, 0, b"f"));
        assert_eq!(
            run(&mut store, HOME, OBJECT_OP_WRITE_AT, file, 0, &[1; 64]).0,
            OBJECT_STATUS_OK
        );
        for bytes in [u64::MAX, u64::MAX - 1, u64::MAX - 64] {
            assert!(over_folder_limits(&store, file, 0, bytes, None));
        }
        assert!(over_folder_limits(&store, file, usize::MAX, 0, None));
        assert!(!over_folder_limits(&store, file, 0, 1, None));
    }

    /// L3: a fixed folder's id is never served as a plain object, so no capability without
    /// `DIRECTORY` reads an old table or writes a new one.
    #[test]
    fn a_fixed_folder_id_is_no_plain_object() {
        let mut store = store();
        for id in [HOME, DOCS] {
            for op in [OBJECT_OP_READ_AT, OBJECT_OP_WRITE_AT, OBJECT_OP_WRITE] {
                assert_eq!(
                    run(&mut store, OBJECT_NO_DIRECTORY, op, id, 0, b"table").0,
                    OBJECT_STATUS_NOT_FOUND
                );
            }
            assert_eq!(store.object_len(id), Err(StoreError::NotFound));
        }
    }
}

/// #447: the apps folder is made at start and kept like home, held to its own limits, and
/// nothing reached through home (its capability or a folder handle under it) touches it.
#[cfg(test)]
mod apps_folder_tests {
    use super::*;
    use clean_slate_block::fake::FakeBlockDevice;
    use clean_slate_block::{BlockDeviceId, BlockGeometry};
    use clean_slate_native_abi::directory::HOME_DIRECTORY_ID;
    use clean_slate_native_abi::object::encode_rename;

    const APPS: u64 = APPS_DIRECTORY_ID;
    const HOME: u64 = HOME_DIRECTORY_ID;
    const BUDGET: u64 = 4 * 1024 * 1024;

    fn store() -> ObjectStore<FakeBlockDevice> {
        let geometry = BlockGeometry::new(BlockDeviceId::new(27), 512, 4096, 8, false).unwrap();
        let mut store = ObjectStore::format(FakeBlockDevice::new(geometry).unwrap()).unwrap();
        ensure_folder_directories(&mut store).unwrap();
        store
    }

    fn serve_in(
        store: &mut ObjectStore<FakeBlockDevice>,
        directory: u64,
        op: u64,
        object: u64,
        offset: u64,
        payload: &[u8],
    ) -> (u64, Option<Vec<u8>>) {
        let mut request = ObjectServiceRequest::new(1, op, object, payload.len() as u64);
        request.offset = offset;
        request.directory = directory;
        let len = payload.len().min(OBJECT_MAX_PAYLOAD_BYTES);
        request.payload[..len].copy_from_slice(&payload[..len]);
        serve(store, &request, payload, BUDGET)
    }

    fn run(
        store: &mut ObjectStore<FakeBlockDevice>,
        directory: u64,
        op: u64,
        object: u64,
        offset: u64,
        payload: &[u8],
    ) -> u64 {
        serve_in(store, directory, op, object, offset, payload).0
    }

    /// Creates `name` in `folder` through `directory`'s capability; returns its store id.
    fn create(
        store: &mut ObjectStore<FakeBlockDevice>,
        directory: u64,
        op: u64,
        folder: u64,
        name: &[u8],
    ) -> u64 {
        let (status, bytes) = serve_in(store, directory, op, folder, 0, name);
        assert_eq!(status, OBJECT_STATUS_OK);
        FolderRecord::decode(&bytes.unwrap()).unwrap().id
    }

    fn rename(from: &[u8], to: &[u8]) -> Vec<u8> {
        let (payload, len) = encode_rename(from, to).unwrap();
        payload[..len].to_vec()
    }

    #[test]
    fn the_apps_folder_is_made_at_start_in_the_root_and_cannot_be_taken_away() {
        let mut store = store();
        let apps = resolve_folder_directory(&store, APPS).unwrap();
        assert!(is_tree_id(apps));
        assert_eq!(store.lookup(ROOT_FOLDER_ID, "apps").unwrap().id, apps);
        let home = resolve_folder_directory(&store, HOME).unwrap();
        assert!(!store.is_within(home, apps));
        assert!(fixed_folder_ids(&store).contains(&apps));
        assert!(reserved_name(&store, ROOT_FOLDER_ID, "apps"));
        assert_eq!(folder_limit(&store, APPS), Some((33, 160 * 1024)));
        // Its own capability lists it; nothing it reaches is the root, so it cannot move or
        // remove the folder itself, and a restart finds the same folder.
        assert_eq!(
            run(&mut store, APPS, OBJECT_OP_LIST, APPS, 0, &[]),
            OBJECT_STATUS_OK
        );
        assert_eq!(
            run(&mut store, APPS, OBJECT_OP_LIST, ROOT_FOLDER_ID, 0, &[]),
            OBJECT_STATUS_NOT_FOUND
        );
        assert_eq!(ensure_folder_directories(&mut store), Ok(0));
        assert_eq!(resolve_folder_directory(&store, APPS), Some(apps));
    }

    #[test]
    fn the_apps_folder_holds_its_object_and_byte_limits() {
        let mut store = store();
        let package = create(&mut store, APPS, OBJECT_OP_CREATE_FILE, APPS, b"big.csapp");
        assert_eq!(
            run(
                &mut store,
                APPS,
                OBJECT_OP_TRUNCATE,
                package,
                APPS_MAX_BYTES,
                &[]
            ),
            OBJECT_STATUS_OK
        );
        assert_eq!(
            run(
                &mut store,
                APPS,
                OBJECT_OP_WRITE_AT,
                package,
                APPS_MAX_BYTES,
                b"x"
            ),
            OBJECT_STATUS_NO_SPACE
        );
        assert_eq!(
            run(&mut store, APPS, OBJECT_OP_TRUNCATE, package, 0, &[]),
            OBJECT_STATUS_OK
        );
        for index in 1..APPS_MAX_OBJECTS {
            let name = alloc::format!("f{index}");
            create(
                &mut store,
                APPS,
                OBJECT_OP_CREATE_FILE,
                APPS,
                name.as_bytes(),
            );
        }
        assert_eq!(
            run(&mut store, APPS, OBJECT_OP_CREATE_FILE, APPS, 0, b"more"),
            OBJECT_STATUS_NO_SPACE
        );
        // Home's room is its own: a home file still grows.
        let note = create(&mut store, HOME, OBJECT_OP_CREATE_FILE, HOME, b"note");
        assert_eq!(
            run(&mut store, HOME, OBJECT_OP_WRITE_AT, note, 0, b"hi"),
            OBJECT_STATUS_OK
        );
    }

    /// A store from before #447 may hold up to the old 1.25 MiB in home. The apps folder then
    /// grows only into what home leaves of their shared share, so the system's reserved room
    /// is never used for packages; once home shrinks, the apps folder gets its room back.
    #[test]
    fn an_upgraded_home_over_its_new_limit_leaves_apps_only_the_rest_of_the_share() {
        const OLD_HOME_MAX_BYTES: u64 = 1280 * 1024;
        // 8 MiB: room for a commit of an old home at its limit.
        let geometry = BlockGeometry::new(BlockDeviceId::new(28), 512, 16384, 8, false).unwrap();
        let mut store = ObjectStore::format(FakeBlockDevice::new(geometry).unwrap()).unwrap();
        ensure_folder_directories(&mut store).unwrap();
        let home = resolve_folder_directory(&store, HOME).unwrap();
        // Written as the old limit allowed, past today's limit.
        let old = store.create_file(home, "doomsav0.dsg").unwrap();
        store
            .truncate_object(old, "doomsav0.dsg", OLD_HOME_MAX_BYTES)
            .unwrap();
        store.commit().unwrap();
        let room = HOME_MAX_BYTES + APPS_MAX_BYTES - OLD_HOME_MAX_BYTES;
        assert_eq!(room, 32 * 1024);
        let package = create(&mut store, APPS, OBJECT_OP_CREATE_FILE, APPS, b"big.csapp");
        assert_eq!(
            run(&mut store, APPS, OBJECT_OP_TRUNCATE, package, room + 1, &[]),
            OBJECT_STATUS_NO_SPACE
        );
        assert_eq!(
            run(&mut store, APPS, OBJECT_OP_WRITE_AT, package, room, b"x"),
            OBJECT_STATUS_NO_SPACE
        );
        assert_eq!(
            run(&mut store, APPS, OBJECT_OP_TRUNCATE, package, room, &[]),
            OBJECT_STATUS_OK
        );
        assert_eq!(store.object_len(package), Ok(room as usize));
        // Home shrinks: the apps folder may grow to its own limit again.
        assert_eq!(
            run(&mut store, HOME, OBJECT_OP_TRUNCATE, old, 0, &[]),
            OBJECT_STATUS_OK
        );
        assert_eq!(
            run(
                &mut store,
                APPS,
                OBJECT_OP_TRUNCATE,
                package,
                APPS_MAX_BYTES,
                &[]
            ),
            OBJECT_STATUS_OK
        );
    }

    /// Through home's capability, or a folder handle in home, the apps folder's id and every
    /// object in it are out of reach: read, write, list, create, rename into and remove.
    #[test]
    fn nothing_through_home_reaches_the_apps_folder() {
        let mut store = store();
        let apps = resolve_folder_directory(&store, APPS).unwrap();
        let package = create(
            &mut store,
            APPS,
            OBJECT_OP_CREATE_FILE,
            APPS,
            b"hello.csapp",
        );
        assert_eq!(
            run(&mut store, APPS, OBJECT_OP_WRITE_AT, package, 0, b"CSAPPKG"),
            OBJECT_STATUS_OK
        );
        let note = create(&mut store, HOME, OBJECT_OP_CREATE_FILE, HOME, b"note");
        let sub = create(&mut store, HOME, OBJECT_OP_CREATE_FOLDER, HOME, b"sub");
        for directory in [HOME, sub] {
            for (op, object, payload) in [
                (OBJECT_OP_READ_AT, package, &[][..]),
                (OBJECT_OP_WRITE_AT, package, b"x"),
                (OBJECT_OP_TRUNCATE, package, b""),
                (OBJECT_OP_LIST, apps, b""),
                (OBJECT_OP_LIST, APPS, b""),
                (OBJECT_OP_LOOKUP, apps, b"hello.csapp"),
                (OBJECT_OP_CREATE_FILE, apps, b"planted.app"),
                (OBJECT_OP_REMOVE, apps, b"hello.csapp"),
                (OBJECT_OP_OPEN_FOLDER, apps, b""),
            ] {
                assert_eq!(
                    run(&mut store, directory, op, object, 0, payload),
                    OBJECT_STATUS_NOT_FOUND,
                    "op {op} on {object:#x} through {directory:#x}"
                );
            }
        }
        // Renaming a home file into the apps folder, by its store id or its fixed id.
        for target in [apps, APPS] {
            assert_eq!(
                run(
                    &mut store,
                    HOME,
                    OBJECT_OP_RENAME,
                    HOME,
                    target,
                    &rename(b"note", b"evil.csapp")
                ),
                OBJECT_STATUS_NOT_FOUND
            );
        }
        // Nothing changed: the package is as written and the note stayed in home.
        let mut out = [0u8; 16];
        assert_eq!(store.read_object_at(package, 0, &mut out), Ok(7));
        assert_eq!(&out[..7], b"CSAPPKG");
        assert_eq!(store.lookup(apps, "hello.csapp").unwrap().id, package);
        assert!(store.lookup(apps, "evil.csapp").is_err());
        assert!(store.lookup(apps, "planted.app").is_err());
        let home = resolve_folder_directory(&store, HOME).unwrap();
        assert_eq!(store.lookup(home, "note").unwrap().id, note);
    }
}

#[cfg(test)]
mod v2_tests {
    use super::*;
    use clean_slate_block::fake::FakeBlockDevice;
    use clean_slate_block::{BlockDeviceId, BlockGeometry};
    use clean_slate_native_abi::directory::HOME_DIRECTORY_ID;
    use clean_slate_native_abi::storage_v2::{V2Attestation, V2Op, V2_ATTESTATION_BYTES};

    /// A v2 frame as the kernel forwards it: the header, then the attestation.
    fn frame(header: &V2Header) -> ObjectServiceRequest {
        let mut request = ObjectServiceRequest::new(
            5,
            OBJECT_OP_V2_REQUEST,
            header.object_id,
            header.copy_in_len(),
        );
        request.flags = OBJECT_REQUEST_V2;
        request.app = 0x21;
        request.directory = HOME_DIRECTORY_ID;
        request.payload[..V2_HEADER_BYTES].copy_from_slice(&header.encode());
        request.payload[V2_HEADER_BYTES..V2_HEADER_BYTES + V2_ATTESTATION_BYTES].copy_from_slice(
            &V2Attestation {
                holder: 61,
                session: 3,
                capability: HOME_DIRECTORY_ID,
                rights: 0b111,
                capacity: 4096,
            }
            .encode(),
        );
        request
    }

    fn header(op: V2Op) -> V2Header {
        let mut header = V2Header::new(op);
        header.sequence = 0x5EED + u64::from(op.as_u16());
        header.object_id = HOME_DIRECTORY_ID;
        header.input_len = match op {
            V2Op::Lookup | V2Op::CreateFile | V2Op::CreateFolder | V2Op::Remove | V2Op::Link => 4,
            V2Op::Rename => 6,
            V2Op::ReadAt | V2Op::WriteAt => 16,
            _ => 0,
        };
        if op == V2Op::List {
            header.arg = 8;
        }
        header
    }

    /// #537: until #550 every v2 request is answered `Unsupported` for its own sequence,
    /// returning nothing; the answer is made from the frame alone.
    #[test]
    fn every_v2_request_is_answered_unsupported() {
        for op in V2Op::ALL {
            let header = header(op);
            assert_eq!(header.validate(), Ok(()), "{op:?}");
            let request = frame(&header);
            assert_eq!(
                ObjectServiceRequest::decode(&request.encode()),
                Ok(request),
                "{op:?}"
            );
            let completion = V2Completion::decode(&answer_v2(&request)).unwrap();
            assert_eq!(
                completion,
                V2Completion {
                    status: V2Status::Unsupported,
                    sequence: header.sequence,
                    generation: 0,
                    returned: 0,
                },
                "{op:?}"
            );
            assert_eq!(
                completion.check(header.sequence, V2_COMPLETION_BYTES as u64, 4096),
                Ok(()),
                "the kernel accepts it"
            );
        }
        let mut bad = frame(&header(V2Op::Lookup));
        bad.payload[4] = 1;
        let completion = V2Completion::decode(&answer_v2(&bad)).unwrap();
        assert_eq!(completion.status, V2Status::Invalid);
        assert_eq!(completion.sequence, header(V2Op::Lookup).sequence);
    }

    /// #537, version confusion and the ledger: a v2 frame handed to the v1 service path is
    /// refused before the store, the app rules or the ledger see it. Nothing is staged,
    /// committed, recorded or reported.
    #[test]
    fn a_v2_frame_reaches_no_v1_service_path() {
        let geometry = BlockGeometry::new(BlockDeviceId::new(26), 512, 2048, 8, false).unwrap();
        let mut store = ObjectStore::format(FakeBlockDevice::new(geometry).unwrap()).unwrap();
        ensure_folder_directories(&mut store).unwrap();
        let generation = store.committed_generation();
        let mut ledger = AccessLedger::new();
        let mut frames = Vec::new();
        for op in V2Op::ALL {
            frames.push(frame(&header(op)));
            // A v1 op number under the v2 flags.
            let mut flagged =
                ObjectServiceRequest::new(6, u64::from(op.as_u16()), HOME_DIRECTORY_ID, 4);
            flagged.flags = OBJECT_REQUEST_V2;
            flagged.directory = HOME_DIRECTORY_ID;
            flagged.payload[..4].copy_from_slice(b"name");
            frames.push(flagged);
        }
        // The v2 op under the v1 flags.
        let mut bare = frame(&header(V2Op::CreateFile));
        bare.flags = 0;
        frames.push(bare);
        for request in &frames {
            let (mut reported, mut apps, mut lost) = (0, 0, 0);
            let served = serve_recorded(
                &mut store,
                &mut ledger,
                request,
                b"name",
                4 * 1024 * 1024,
                0,
                |_, _, _| reported += 1,
                |_| apps += 1,
                // #623: nor is a lost-repeats report attached to a v2 frame.
                |_, _, _| {
                    lost += 1;
                    true
                },
            );
            assert_eq!(served, (OBJECT_STATUS_STORE_ERROR, None), "{request:?}");
            assert_eq!(
                serve(&mut store, request, b"name", 4 * 1024 * 1024),
                (OBJECT_STATUS_STORE_ERROR, None)
            );
            assert_eq!((reported, apps, lost), (0, 0, 0));
            assert!(is_v2_frame(request));
        }
        assert!(!store.has_uncommitted());
        assert_eq!(store.committed_generation(), generation);
        let mut v1 = ObjectServiceRequest::new(7, OBJECT_OP_LIST, HOME_DIRECTORY_ID, 0);
        v1.directory = HOME_DIRECTORY_ID;
        assert!(!is_v2_frame(&v1));
    }
}
