//! How the storage service serves one object request (#304, #312): the epoch check, the
//! live-byte budget, staging and commits. The service binary runs it against the disk; host
//! tests run it against a fake device.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use clean_slate_block::BlockDevice;
use clean_slate_service_fixtures::{
    ObjectServiceRequest, OBJECT_EPOCH_UNBOUND, OBJECT_MAX_PAYLOAD_BYTES, OBJECT_OP_COMMIT,
    OBJECT_OP_DELETE, OBJECT_OP_READ, OBJECT_OP_READ_AT, OBJECT_OP_TRUNCATE, OBJECT_OP_WRITE,
    OBJECT_OP_WRITE_AT, OBJECT_STATUS_NOT_FOUND, OBJECT_STATUS_NO_SPACE, OBJECT_STATUS_OK,
    OBJECT_STATUS_STALE, OBJECT_STATUS_STORE_ERROR, OBJECT_STATUS_TOO_LARGE,
};

use crate::access::{accesses_of, AccessLedger, Noted};
use crate::{ObjectStore, StoreError};
use clean_slate_native_abi::directory::{
    app_state_directory_of, APP_STATE_MAX_BYTES, DIRECTORY_MAX_ENTRIES,
};
use clean_slate_native_abi::object::FileAccess;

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
    if let Some(status) = stale_status(store, request) {
        return (status, None);
    }
    if over_budget(store, request, payload.len(), budget)
        || over_app_state_limit(store, request, payload.len())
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
/// the kernel. A refused or failed request touched nothing, so it records nothing.
pub fn serve_recorded<D: BlockDevice>(
    store: &mut ObjectStore<D>,
    ledger: &mut AccessLedger,
    request: &ObjectServiceRequest,
    payload: &[u8],
    budget: u64,
    now_ms: u64,
    mut report: impl FnMut(u64, FileAccess, u64),
) -> (u64, Option<Vec<u8>>) {
    let accesses = accesses_of(store, request, payload);
    let served = serve(store, request, payload, budget);
    if served.0 == OBJECT_STATUS_OK {
        for (object, mode) in accesses {
            match ledger.note(request.app, object, request.directory, mode, now_ms) {
                Noted::First => report(object, mode, 1),
                Noted::Report(count) => report(object, mode, count),
                Noted::Repeat(_) | Noted::Lost => {}
            }
        }
    }
    served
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

    /// #414: the documents directory's table, created on first boot the way
    /// `storage::Directory::ensure` does it (a read that finds nothing, then a table write and
    /// a commit), is left alone by a second boot and survives a remount with its entries.
    #[test]
    fn the_documents_table_is_created_once_and_survives_a_remount() {
        use clean_slate_native_abi::directory::{
            entry_object_id, DirectoryTable, DIRECTORY_TABLE_BYTES, DOCUMENTS_DIRECTORY_ID,
        };
        let table_id = DOCUMENTS_DIRECTORY_ID;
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
