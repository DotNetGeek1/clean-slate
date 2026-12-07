use super::*;
use clean_slate_capability::{CapabilityError, CapabilityHandle, HolderId, ResourceRef};
use clean_slate_native_abi::directory::entry_object_id;
use clean_slate_native_abi::object::SYSCALL_NR_CAP_OBJECT;
use clean_slate_native_abi::status::STATUS_EIO;
use clean_slate_runtime::fake::FakeKernel;
use std::vec::Vec;

const HANDLE: u64 = 0x4f;
const STORE: u64 = 0x004F_0000;
const DIRECTORY: Directory = Directory::new(HANDLE, STORE);
const READER: u64 = 9;

fn store_kernel() -> FakeKernel {
    let mut sys = FakeKernel::new();
    sys.grant_directory(HANDLE, STORE);
    sys
}

fn bytes_of(event: &AuditEvent) -> [u8; AUDIT_EVENT_SIZE_BYTES] {
    let mut bytes = [0u8; AUDIT_EVENT_SIZE_BYTES];
    // SAFETY: `AuditEvent` is `repr(C)`, 64 bytes, with its padding spelled out as fields.
    unsafe {
        core::ptr::copy_nonoverlapping(
            (event as *const AuditEvent).cast::<u8>(),
            bytes.as_mut_ptr(),
            AUDIT_EVENT_SIZE_BYTES,
        );
    }
    bytes
}

fn denial(sequence: u64, timestamp_ns: u64) -> [u8; AUDIT_EVENT_SIZE_BYTES] {
    let mut event = clean_slate_capability::event_for(
        sequence,
        HolderId(4),
        ResourceRef::object(7),
        Rights::READ,
        CapabilityHandle::INVALID,
        0,
        Err(CapabilityError::MissingRight),
    );
    event.timestamp_ns = timestamp_ns;
    bytes_of(&event)
}

fn denials(sequences: core::ops::RangeInclusive<u64>) -> Vec<[u8; AUDIT_EVENT_SIZE_BYTES]> {
    sequences
        .map(|sequence| denial(sequence, sequence * 10))
        .collect()
}

/// The committed bytes of the entry `name`.
fn committed(sys: &mut FakeKernel, name: &[u8]) -> Vec<u8> {
    let entry = DIRECTORY.open(sys, name).expect("entry");
    let bytes = sys
        .object_committed(entry.object.id())
        .unwrap_or_default()
        .to_vec();
    assert_eq!(bytes.len() as u64, entry.len);
    bytes
}

fn header_of(bytes: &[u8]) -> SegmentHeader {
    SegmentHeader::decode(bytes[..AUDIT_STORE_BLOCK_BYTES].try_into().unwrap()).expect("header")
}

#[test]
fn a_header_round_trips_and_a_foreign_one_is_refused() {
    let header = SegmentHeader {
        boot: 3,
        next_since: 70,
        records: 12,
        segment: 2,
        anchor: [7; 32],
        head: [9; 32],
    };
    let bytes = header.encode();
    assert_eq!(SegmentHeader::decode(&bytes), Some(header));
    let mut foreign = bytes;
    foreign[0] = b'X';
    assert_eq!(SegmentHeader::decode(&foreign), None);
    let mut reserved = bytes;
    reserved[50] = 1;
    assert_eq!(SegmentHeader::decode(&reserved), None);
    assert_eq!(header.entry_len(), 13 * 128);
}

#[test]
fn the_chain_is_sha256_of_the_previous_hash_and_the_record_body() {
    // SHA-256 of 128 zero bytes (32 of anchor, 96 of body), from `head -c128 /dev/zero | sha256sum`.
    let empty = StoredRecord {
        event: [0; 64],
        wall_ns: 0,
        boot: 0,
    };
    let (block, hash) = empty.chain(&GENESIS);
    assert_eq!(&block[96..], &hash);
    assert_eq!(
        hash,
        [
            0x38, 0x72, 0x3a, 0x2e, 0x5e, 0x8a, 0x17, 0xaa, 0x79, 0x50, 0xdc, 0x00, 0x82, 0x09,
            0x94, 0x4e, 0x89, 0x8f, 0x69, 0xa7, 0xbd, 0x10, 0xa2, 0x3c, 0x83, 0x9d, 0x34, 0x1e,
            0x93, 0x5f, 0xd5, 0xca
        ]
    );
    let other = StoredRecord { boot: 1, ..empty };
    assert_ne!(other.chain(&GENESIS).1, hash, "the boot is covered");
    assert_ne!(empty.chain(&hash).1, hash, "the previous hash is covered");
}

#[test]
fn wall_time_is_the_boot_epoch_plus_the_record_time() {
    let event = denial(1, 2_000);
    assert_eq!(StoredRecord::wall_ns_of(&event, Some(1_000_000)), 1_002_000);
    assert_eq!(StoredRecord::wall_ns_of(&event, None), 0);
    let untimed = denial(1, 0);
    assert_eq!(StoredRecord::wall_ns_of(&untimed, Some(1_000_000)), 0);
}

#[test]
fn an_empty_store_gets_a_genesis_segment_and_appends_commit_records_with_the_cursor() {
    let mut sys = store_kernel();
    let (mut store, report) = AuditStore::open(&mut sys, DIRECTORY).unwrap();
    assert_eq!(
        report,
        OpenReport {
            started_segment: true,
            ..OpenReport::default()
        }
    );
    assert_eq!(*store.header(), SegmentHeader::GENESIS);
    store.begin_boot(&mut sys).unwrap();
    assert_eq!(header_of(&committed(&mut sys, AUDIT_LOG_NAME)).boot, 1);

    let batch = denials(1..=3);
    store
        .append(&mut sys, &batch, |_| true, Some(1_000_000_000), 4)
        .unwrap();
    let bytes = committed(&mut sys, AUDIT_LOG_NAME);
    assert_eq!(bytes.len(), 4 * 128);
    let header = header_of(&bytes);
    assert_eq!((header.boot, header.next_since, header.records), (1, 4, 3));
    let mut head = GENESIS;
    for (index, event) in batch.iter().enumerate() {
        let block = &bytes[(index + 1) * 128..][..128];
        assert_eq!(&block[..64], event);
        assert_eq!(
            word(block, 64),
            1_000_000_000 + (index as u64 + 1) * 10,
            "wall time"
        );
        assert_eq!(word(block, 72), 1, "boot");
        head = chain_hash(&head, &block[..96]);
        assert_eq!(&block[96..], &head);
    }
    assert_eq!(header.head, head);
    assert_eq!(*store.header(), header);

    // Nothing to append writes nothing.
    let requests = sys.object_requests().len();
    store.append(&mut sys, &[], |_| true, None, 9).unwrap();
    assert_eq!(sys.object_requests().len(), requests);
}

#[test]
fn a_reboot_finds_the_records_verified_and_a_new_boot_starts_at_sequence_one() {
    let mut sys = store_kernel();
    let (mut store, _) = AuditStore::open(&mut sys, DIRECTORY).unwrap();
    store.begin_boot(&mut sys).unwrap();
    store
        .append(&mut sys, &denials(1..=8), |_| true, None, 9)
        .unwrap();
    store
        .append(&mut sys, &denials(9..=10), |_| true, None, 11)
        .unwrap();
    let before = *store.header();
    sys.restart_storage();

    let (mut store, report) = AuditStore::open(&mut sys, DIRECTORY).unwrap();
    assert_eq!(
        report,
        OpenReport {
            verified: 10,
            ..OpenReport::default()
        }
    );
    assert_eq!(*store.header(), before);
    store.begin_boot(&mut sys).unwrap();
    assert_eq!((store.header().boot, store.header().next_since), (2, 1));
    store
        .append(&mut sys, &denials(1..=2), |_| true, None, 3)
        .unwrap();
    let bytes = committed(&mut sys, AUDIT_LOG_NAME);
    assert_eq!(word(&bytes[11 * 128..], 72), 2, "a boot 2 record");
    assert_eq!(&bytes[128..128 + 64], &denial(1, 10)[..], "boot 1's first");
}

#[test]
fn staged_records_a_crash_loses_leave_the_cursor_where_the_last_commit_put_it() {
    let mut sys = store_kernel();
    let (mut store, _) = AuditStore::open(&mut sys, DIRECTORY).unwrap();
    store.begin_boot(&mut sys).unwrap();
    store
        .append(&mut sys, &denials(1..=2), |_| true, None, 3)
        .unwrap();
    // The commit of the next batch fails: the store keeps its last committed header.
    let entry = DIRECTORY.open(&mut sys, AUDIT_LOG_NAME).unwrap();
    entry
        .object
        .write_at(&mut sys, 5 * 128, &[0xEE; 128])
        .unwrap();
    sys.restart_storage();
    let (store, report) = AuditStore::open(&mut sys, DIRECTORY).unwrap();
    assert_eq!(report.verified, 2);
    assert_eq!(store.header().next_since, 3);
}

#[test]
fn a_failed_commit_leaves_the_header_as_it_was() {
    let mut sys = store_kernel();
    let (mut store, _) = AuditStore::open(&mut sys, DIRECTORY).unwrap();
    store.begin_boot(&mut sys).unwrap();
    let before = *store.header();
    sys.answer_next(SYSCALL_NR_CAP_OBJECT, STATUS_EIO);
    assert_eq!(
        store.append(&mut sys, &denials(1..=1), |_| true, None, 2),
        Err(Error::Failed(STATUS_EIO))
    );
    assert_eq!(*store.header(), before);
}

fn fill_segment(sys: &mut FakeKernel, store: &mut AuditStore, mut sequence: u64) -> u64 {
    while store.header().records + 8 <= AUDIT_SEGMENT_MAX_RECORDS {
        store
            .append(
                sys,
                &denials(sequence..=sequence + 7),
                |_| true,
                None,
                sequence + 8,
            )
            .unwrap();
        sequence += 8;
    }
    sequence
}

#[test]
fn a_full_segment_rotates_and_the_new_one_chains_from_its_head() {
    let mut sys = store_kernel();
    let (mut store, _) = AuditStore::open(&mut sys, DIRECTORY).unwrap();
    store.begin_boot(&mut sys).unwrap();
    let sequence = fill_segment(&mut sys, &mut store, 1);
    let full = *store.header();
    assert_eq!(full.records, AUDIT_SEGMENT_MAX_RECORDS - 7);
    store
        .append(
            &mut sys,
            &denials(sequence..=sequence + 7),
            |_| true,
            None,
            sequence + 8,
        )
        .unwrap();
    let header = *store.header();
    assert_eq!(
        (header.segment, header.records, header.anchor),
        (1, 8, full.head)
    );
    assert_eq!(header_of(&committed(&mut sys, AUDIT_OLD_NAME)), full);

    sys.restart_storage();
    let (store, report) = AuditStore::open(&mut sys, DIRECTORY).unwrap();
    assert_eq!(report.verified, full.records + 8);
    assert_eq!(*store.header(), header);

    // A second rotation replaces the old segment.
    let mut store = store;
    let sequence = fill_segment(&mut sys, &mut store, sequence + 8);
    store
        .append(
            &mut sys,
            &denials(sequence..=sequence + 7),
            |_| true,
            None,
            sequence + 8,
        )
        .unwrap();
    assert_eq!(store.header().segment, 2);
    assert_eq!(header_of(&committed(&mut sys, AUDIT_OLD_NAME)).segment, 1);
    assert_eq!(DIRECTORY.table(&mut sys).unwrap().live_count(), 2);
}

#[test]
fn a_rotation_a_crash_interrupted_resumes_from_the_old_segment() {
    let mut sys = store_kernel();
    let (mut store, _) = AuditStore::open(&mut sys, DIRECTORY).unwrap();
    store.begin_boot(&mut sys).unwrap();
    store
        .append(&mut sys, &denials(1..=3), |_| true, None, 4)
        .unwrap();
    let old = *store.header();
    // The rename committed; the new segment never did.
    DIRECTORY
        .rename(&mut sys, AUDIT_LOG_NAME, AUDIT_OLD_NAME)
        .unwrap();
    let (store, report) = AuditStore::open(&mut sys, DIRECTORY).unwrap();
    assert!(report.started_segment);
    assert_eq!(report.verified, 3);
    assert_eq!(*store.header(), old.successor());
    assert_eq!(store.header().next_since, 4);
}

#[test]
fn a_changed_record_is_found_and_the_segment_set_aside() {
    let mut sys = store_kernel();
    let (mut store, _) = AuditStore::open(&mut sys, DIRECTORY).unwrap();
    store.begin_boot(&mut sys).unwrap();
    store
        .append(&mut sys, &denials(1..=6), |_| true, None, 7)
        .unwrap();
    let header = *store.header();
    let entry = DIRECTORY.open(&mut sys, AUDIT_LOG_NAME).unwrap();
    // Record 4's actor, changed without recomputing the chain.
    entry.object.write_at(&mut sys, 5 * 128 + 16, &[5]).unwrap();
    DIRECTORY.set_len(&mut sys, entry.slot, entry.len).unwrap();

    let (store, report) = AuditStore::open(&mut sys, DIRECTORY).unwrap();
    assert_eq!(report.log_damage, Some(Damage::Chain(4)));
    assert!(report.started_segment);
    assert_eq!(*store.header(), SegmentHeader::GENESIS);
    let bad = committed(&mut sys, AUDIT_BAD_NAME);
    assert_eq!(header_of(&bad), header, "kept, not overwritten");
}

#[test]
fn a_cut_segment_a_foreign_header_and_a_broken_link_are_found() {
    let mut sys = store_kernel();
    let (mut store, _) = AuditStore::open(&mut sys, DIRECTORY).unwrap();
    store.begin_boot(&mut sys).unwrap();
    store
        .append(&mut sys, &denials(1..=2), |_| true, None, 3)
        .unwrap();
    let entry = DIRECTORY.open(&mut sys, AUDIT_LOG_NAME).unwrap();
    assert_eq!(verify(&mut sys, &entry).unwrap(), Ok(*store.header()));
    let cut = Entry {
        len: entry.len - 128,
        ..entry
    };
    assert_eq!(verify(&mut sys, &cut).unwrap(), Err(Damage::Length));
    let mut head_changed = *store.header();
    head_changed.head[0] ^= 1;
    entry
        .object
        .write_at(&mut sys, 0, &head_changed.encode())
        .unwrap();
    assert_eq!(verify(&mut sys, &entry).unwrap(), Err(Damage::Chain(2)));
    entry.object.write_at(&mut sys, 0, b"NOTAUDIT").unwrap();
    assert_eq!(verify(&mut sys, &entry).unwrap(), Err(Damage::Header));

    // A current segment that does not chain from the old one's head.
    let mut sys = store_kernel();
    let (mut store, _) = AuditStore::open(&mut sys, DIRECTORY).unwrap();
    store.begin_boot(&mut sys).unwrap();
    store
        .append(&mut sys, &denials(1..=2), |_| true, None, 3)
        .unwrap();
    DIRECTORY
        .rename(&mut sys, AUDIT_LOG_NAME, AUDIT_OLD_NAME)
        .unwrap();
    AuditStore::start_segment(&mut sys, DIRECTORY, SegmentHeader::GENESIS).unwrap();
    let (store, report) = AuditStore::open(&mut sys, DIRECTORY).unwrap();
    assert_eq!(report.log_damage, Some(Damage::Link));
    assert_eq!(
        store.header().anchor,
        header_of(&committed(&mut sys, AUDIT_OLD_NAME)).head
    );
}

#[test]
fn the_readers_own_allowed_uses_and_the_storage_services_serving_uses_are_not_kept() {
    let use_of = |actor: u64, resource: ResourceRef, rights: Rights, result| {
        bytes_of(&clean_slate_capability::event_for(
            1,
            HolderId(actor),
            resource,
            rights,
            CapabilityHandle::new(1, 1),
            0,
            result,
        ))
    };
    let log = ResourceRef {
        class: ResourceClass::Audit,
        id: 0,
        instance_generation: 0,
    };
    let entry = ResourceRef::object(entry_object_id(STORE, 3));
    let keep = |event| worth_keeping(&event, READER, STORE);
    assert!(!keep(use_of(READER, log, Rights::AUDIT_READ, Ok(()))));
    assert!(!keep(use_of(
        READER,
        ResourceRef::object(STORE),
        Rights::WRITE,
        Ok(())
    )));
    assert!(!keep(use_of(READER, entry, Rights::READ, Ok(()))));
    // Its denials, anyone else's uses and its uses of anything else are kept.
    assert!(keep(use_of(
        READER,
        ResourceRef::object(STORE),
        Rights::WRITE,
        Err(CapabilityError::MissingRight)
    )));
    assert!(keep(use_of(READER + 1, log, Rights::AUDIT_READ, Ok(()))));
    assert!(keep(use_of(
        READER,
        ResourceRef::object(STORE + 16),
        Rights::READ,
        Ok(())
    )));
    assert!(keep(use_of(
        READER,
        ResourceRef::object(STORE - 1),
        Rights::READ,
        Ok(())
    )));
    assert!(keep(bytes_of(&AuditEvent::lost(1, 3))));
    // The storage service serving the store: its allowed uses of its role and its block
    // device are not kept, whoever holds them; their denials are.
    let role = ResourceRef::object(OBJECT_SERVICE_ROLE_ID);
    let block = ResourceRef {
        class: ResourceClass::BlockDevice,
        id: 1,
        instance_generation: 0,
    };
    const STORAGE: u64 = READER + 7;
    assert!(!keep(use_of(STORAGE, role, Rights::INSPECT, Ok(()))));
    assert!(!keep(use_of(STORAGE, block, Rights::READ, Ok(()))));
    assert!(keep(use_of(
        STORAGE,
        role,
        Rights::INSPECT,
        Err(CapabilityError::MissingRight)
    )));
    assert!(keep(use_of(
        STORAGE,
        block,
        Rights::WRITE,
        Err(CapabilityError::UnauthorizedHolder)
    )));
}

#[test]
fn a_whole_drain_is_one_commit_and_only_kept_records_are_chained() {
    let mut sys = store_kernel();
    let (mut store, _) = AuditStore::open(&mut sys, DIRECTORY).unwrap();
    store.begin_boot(&mut sys).unwrap();
    let before = sys.object_requests().len();
    let drain = denials(1..=20);
    store
        .append(&mut sys, &drain, |event| event[0] % 2 == 1, None, 21)
        .unwrap();
    let commits = sys.object_requests()[before..]
        .iter()
        .filter(|(op, ..)| *op == clean_slate_native_abi::object::OBJECT_OP_COMMIT)
        .count();
    assert_eq!(commits, 1);
    let bytes = committed(&mut sys, AUDIT_LOG_NAME);
    let header = header_of(&bytes);
    assert_eq!((header.records, header.next_since), (10, 21));
    for (index, sequence) in (1..=20).step_by(2).enumerate() {
        assert_eq!(word(&bytes[(index + 1) * 128..], 0), sequence);
    }
    let entry = DIRECTORY.open(&mut sys, AUDIT_LOG_NAME).unwrap();
    assert_eq!(verify(&mut sys, &entry).unwrap(), Ok(header));
}

/// #649: the kernel refuses the `refused`th storage submit (counting from 1) as its queue does
/// when it has no room for the caller (`EAGAIN`, #665); every other call goes to `sys`.
struct RefuseSubmit<'a> {
    sys: &'a mut FakeKernel,
    refused: usize,
    submits: usize,
}

impl Syscalls for RefuseSubmit<'_> {
    fn syscall(&mut self, nr: u64, args: [u64; 6]) -> u64 {
        use clean_slate_native_abi::object::OBJECT_SUBOP_SUBMIT_AT;
        if nr == SYSCALL_NR_CAP_OBJECT && args[0] == OBJECT_SUBOP_SUBMIT_AT {
            self.submits += 1;
            if self.submits == self.refused {
                return clean_slate_native_abi::status::STATUS_EAGAIN;
            }
        }
        self.sys.syscall(nr, args)
    }
}

/// The kernel's audit log for a drain: the records from a sequence on.
struct Log(Vec<[u8; AUDIT_EVENT_SIZE_BYTES]>);

impl crate::audit_reader::AuditLogSource for Log {
    fn read(
        &mut self,
        since: u64,
        out: &mut crate::audit_reader::AuditReadBuffer,
    ) -> Result<usize, u64> {
        let from = self.0.iter().filter(|event| word(&event[..], 0) >= since);
        let mut count = 0;
        for (slot, event) in out.iter_mut().zip(from) {
            *slot = *event;
            count += 1;
        }
        Ok(count)
    }
}

/// The audit service's persist path: the drain's batch appended through
/// `sys`: a busy refusal is `WouldBlock` there (#665: `EAGAIN` at submit).
struct Sink<'a> {
    sys: RefuseSubmit<'a>,
    store: AuditStore,
}

impl crate::audit_reader::AuditSink for Sink<'_> {
    fn persist(
        &mut self,
        batch: &[[u8; AUDIT_EVENT_SIZE_BYTES]],
        next_since: u64,
    ) -> Result<(), Error> {
        let sys = &mut self.sys;
        self.store.append(sys, batch, |_| true, None, next_since)
    }
}

/// #649: a store request the kernel's queue has no room for, at any point of an append, leaves
/// the audit service running: the drain fails `WouldBlock`, which it retries, the store's
/// header and the drain's cursor stay where they were, and the next drain keeps every record
/// once, in a chain that verifies.
#[test]
fn a_busy_queue_leaves_the_records_for_the_next_drain() {
    use crate::audit_reader::{AuditDrain, BusyDrains, DrainError, PersistFailure};
    let mut refused = 1;
    loop {
        let mut sys = store_kernel();
        let (mut store, _) = AuditStore::open(&mut sys, DIRECTORY).unwrap();
        store.begin_boot(&mut sys).unwrap();
        let before = *store.header();
        let mut sink = Sink {
            sys: RefuseSubmit {
                sys: &mut sys,
                refused,
                submits: 0,
            },
            store,
        };
        let mut log = Log(denials(1..=12));
        let mut drain = AuditDrain::new();
        let mut busy = BusyDrains::default();
        let first = drain.drain(&mut log, &mut sink, &mut |_| {});
        if sink.sys.submits < refused {
            // Past the append's last submit: every point has been refused once.
            assert!(first.is_ok());
            assert!(refused > 3, "an append takes several requests");
            break;
        }
        assert_eq!(
            first,
            Err(DrainError::Persist(Error::WouldBlock)),
            "submit {refused}"
        );
        assert_eq!(busy.failed(Error::WouldBlock), PersistFailure::Retry);
        assert_eq!(*sink.store.header(), before, "submit {refused}");
        assert_eq!(drain.next_since(), 1);

        let summary = drain.drain(&mut log, &mut sink, &mut |_| {}).unwrap();
        busy.kept();
        assert_eq!(summary.records, 12);
        assert_eq!(drain.next_since(), 13);
        let header = *sink.store.header();
        assert_eq!((header.records, header.next_since), (12, 13));
        let bytes = committed(&mut sys, AUDIT_LOG_NAME);
        for (index, sequence) in (1..=12).enumerate() {
            assert_eq!(word(&bytes[(index + 1) * 128..], 0), sequence);
        }
        let entry = DIRECTORY.open(&mut sys, AUDIT_LOG_NAME).unwrap();
        assert_eq!(verify(&mut sys, &entry).unwrap(), Ok(header));
        refused += 1;
    }
}

/// #649: the store's own `ENOSPC` (its live-byte budget), which comes with a completion, is no
/// busy queue: the audit service aborts on it as before.
#[test]
fn a_store_out_of_space_still_aborts_the_audit_service() {
    use crate::audit_reader::{AuditDrain, BusyDrains, DrainError, PersistFailure};
    use clean_slate_native_abi::status::STATUS_ENOSPC;
    let mut sys = store_kernel();
    let (mut store, _) = AuditStore::open(&mut sys, DIRECTORY).unwrap();
    store.begin_boot(&mut sys).unwrap();
    sys.set_object_budget(8);
    let mut sink = Sink {
        sys: RefuseSubmit {
            sys: &mut sys,
            refused: 0,
            submits: 0,
        },
        store,
    };
    let failed = drain_once(&mut sink);
    assert_eq!(
        failed,
        Err(DrainError::Persist(Error::Failed(STATUS_ENOSPC)))
    );
    assert_eq!(
        BusyDrains::default().failed(Error::Failed(STATUS_ENOSPC)),
        PersistFailure::Abort
    );

    // #665: `ENOSPC` at submit, which a busy queue no longer gives, is no busy queue either:
    // the drain fails with it and the service aborts rather than retrying it for ever.
    let mut sys = store_kernel();
    let (mut store, _) = AuditStore::open(&mut sys, DIRECTORY).unwrap();
    store.begin_boot(&mut sys).unwrap();
    sys.answer_next(SYSCALL_NR_CAP_OBJECT, STATUS_ENOSPC);
    let mut sink = Sink {
        sys: RefuseSubmit {
            sys: &mut sys,
            refused: 0,
            submits: 0,
        },
        store,
    };
    let failed = drain_once(&mut sink);
    assert_eq!(
        failed,
        Err(DrainError::Persist(Error::Failed(STATUS_ENOSPC)))
    );

    fn drain_once(sink: &mut Sink<'_>) -> Result<crate::audit_reader::DrainSummary, DrainError> {
        AuditDrain::new().drain(&mut Log(denials(1..=2)), sink, &mut |_| {})
    }
}

/// #649: busy drains in a row are retried, said every [`AUDIT_BUSY_DRAINS_REPORTED`] of them,
/// and counted afresh after a drain keeps its batch.
#[test]
fn busy_drains_are_reported_every_so_many() {
    use crate::audit_reader::{BusyDrains, PersistFailure, AUDIT_BUSY_DRAINS_REPORTED};
    let mut busy = BusyDrains::default();
    for round in 1..=2 {
        for _ in 1..AUDIT_BUSY_DRAINS_REPORTED {
            assert_eq!(busy.failed(Error::WouldBlock), PersistFailure::Retry);
        }
        assert_eq!(
            busy.failed(Error::WouldBlock),
            PersistFailure::RetryAndReport(round * AUDIT_BUSY_DRAINS_REPORTED)
        );
    }
    busy.kept();
    assert_eq!(busy.failed(Error::WouldBlock), PersistFailure::Retry);
    assert_eq!(busy.failed(Error::Gone), PersistFailure::Abort);
}

/// A store one record short of a full segment: its header and the next sequence.
fn one_record_short(sys: &mut FakeKernel) -> (AuditStore, u64) {
    let (mut store, _) = AuditStore::open(sys, DIRECTORY).unwrap();
    store.begin_boot(sys).unwrap();
    let sequence = fill_segment(sys, &mut store, 1);
    store
        .append(
            sys,
            &denials(sequence..=sequence + 5),
            |_| true,
            None,
            sequence + 6,
        )
        .unwrap();
    assert_eq!(store.header().records, AUDIT_SEGMENT_MAX_RECORDS - 1);
    (store, sequence + 6)
}

/// Both segments verify, `audit.log` chains from `audit.old`, and the records in them are
/// sequences `1..=last`, each once and in order.
fn every_record_once(sys: &mut FakeKernel, last: u64) {
    let old_entry = DIRECTORY.open(sys, AUDIT_OLD_NAME).unwrap();
    let old = verify(sys, &old_entry)
        .unwrap()
        .expect("audit.old verifies");
    assert_eq!(old.records, AUDIT_SEGMENT_MAX_RECORDS - 1);
    let log_entry = DIRECTORY.open(sys, AUDIT_LOG_NAME).unwrap();
    let log = verify(sys, &log_entry)
        .unwrap()
        .expect("audit.log verifies");
    assert_eq!(log.anchor, old.head);
    let mut sequences = Vec::new();
    for name in [AUDIT_OLD_NAME, AUDIT_LOG_NAME] {
        let bytes = committed(sys, name);
        let records = header_of(&bytes).records as usize;
        for index in 1..=records {
            sequences.push(word(&bytes[index * 128..], 0));
        }
    }
    assert_eq!(sequences, (1..=last).collect::<Vec<_>>());
}

/// #649 MF1: a rotation interrupted by a busy refusal, at any of its requests, never loses the
/// full segment. Retried, the append finishes the rotation without renaming anything over
/// `audit.old`; reopened instead (the service restarted), the store recovers with nothing lost,
/// and its next append keeps every record once.
#[test]
fn a_rotation_a_busy_refusal_interrupts_loses_no_segment() {
    let mut finished = Vec::new();
    for retry in [true, false] {
        let mut refused = 1;
        loop {
            let mut sys = store_kernel();
            let (mut store, sequence) = one_record_short(&mut sys);
            let batch = denials(sequence..=sequence + 1);
            let mut refusing = RefuseSubmit {
                sys: &mut sys,
                refused,
                submits: 0,
            };
            let first = store.append(&mut refusing, &batch, |_| true, None, sequence + 2);
            if refusing.submits < refused {
                assert!(first.is_ok());
                assert!(refused > 5, "a rotation takes several requests");
                break;
            }
            assert_eq!(first, Err(Error::WouldBlock), "submit {refused}");
            let mut store = if retry {
                store
            } else {
                let (store, report) = AuditStore::open(&mut sys, DIRECTORY).unwrap();
                // #665: neither segment is ever damaged. A refusal between the new segment's
                // header write and its length's staging leaves the header staged; open finds
                // it chaining over every record it counts and finishes that commit.
                assert_eq!(report.old_damage, None, "submit {refused}");
                assert_eq!(report.log_damage, None, "submit {refused}");
                assert!(DIRECTORY.open(&mut sys, AUDIT_BAD_NAME).is_err());
                if let Some(records) = report.finished_commit {
                    assert_eq!(records, 2, "submit {refused}");
                    finished.push(refused);
                }
                // Every record of the full segment, and the batch's when its commit was staged.
                let kept = store.header().next_since - sequence;
                assert_eq!(
                    report.verified,
                    AUDIT_SEGMENT_MAX_RECORDS - 1 + kept,
                    "submit {refused}"
                );
                store
            };
            // A reader restarted with the store resumes at its cursor.
            let resume = store.header().next_since;
            let rest: Vec<_> = batch
                .iter()
                .filter(|event| word(&event[..], 0) >= resume)
                .copied()
                .collect();
            store
                .append(&mut sys, &rest, |_| true, None, sequence + 2)
                .unwrap();
            // What is staged is durable at the next commit, anyone's.
            DIRECTORY.commit(&mut sys).unwrap();
            every_record_once(&mut sys, sequence + 1);
            refused += 1;
        }
    }
    // The header/length window: the new segment's header staged, and its length's table read
    // or write refused. #665: open finishes the commit at both points instead of reporting
    // `Length` damage and setting the segment aside.
    assert_eq!(finished.len(), 2, "{finished:?}");
    assert_eq!(finished[1], finished[0] + 1);
}

/// The store after `begin_boot` and an append of sequences `1..=6`, then an append of 7..=9
/// refused at the submit after its header's write: its header staged, its length not.
/// Returns the kernel and the header the interrupted commit staged.
fn header_staged_length_not() -> (FakeKernel, SegmentHeader) {
    let mut sys = store_kernel();
    let (mut store, _) = AuditStore::open(&mut sys, DIRECTORY).unwrap();
    store.begin_boot(&mut sys).unwrap();
    store
        .append(&mut sys, &denials(1..=6), |_| true, None, 7)
        .unwrap();
    // An append of 3 records with no rotation: the records' write (1), the header's (2), the
    // length's table read (3), table write (4), commit (5).
    let mut refusing = RefuseSubmit {
        sys: &mut sys,
        refused: 3,
        submits: 0,
    };
    assert_eq!(
        store.append(&mut refusing, &denials(7..=9), |_| true, None, 10,),
        Err(Error::WouldBlock)
    );
    let entry = DIRECTORY.open(&mut sys, AUDIT_LOG_NAME).unwrap();
    assert_eq!(entry.len, 7 * 128, "the length is the old one");
    let mut bytes = [0u8; AUDIT_STORE_BLOCK_BYTES];
    entry.object.read_at(&mut sys, 0, &mut bytes).unwrap();
    let staged = SegmentHeader::decode(&bytes).unwrap();
    assert_eq!((staged.records, staged.next_since), (9, 10));
    (sys, staged)
}

/// #665: an append interrupted between its header's write and its length's, then the audit
/// service restarted (here after another holder's commit made the header durable), is
/// finished by `open`: no damage, nothing set aside, and the batch kept once with the cursor
/// after it. Before #665 this open reported `Length` damage and moved the whole segment, every
/// record in it, to `audit.bad`.
#[test]
fn an_append_interrupted_after_its_header_is_finished_by_open() {
    let (mut sys, staged) = header_staged_length_not();
    DIRECTORY.commit(&mut sys).unwrap();
    let (mut store, report) = AuditStore::open(&mut sys, DIRECTORY).unwrap();
    assert_eq!(report.log_damage, None);
    assert_eq!(report.finished_commit, Some(9));
    assert!(!report.started_segment);
    assert_eq!(report.verified, 9);
    assert_eq!(*store.header(), staged);
    assert!(DIRECTORY.open(&mut sys, AUDIT_BAD_NAME).is_err());
    let bytes = committed(&mut sys, AUDIT_LOG_NAME);
    assert_eq!(header_of(&bytes), staged);
    for (index, sequence) in (1..=9).enumerate() {
        assert_eq!(word(&bytes[(index + 1) * 128..], 0), sequence);
    }
    // The reader resumes after the batch and appends from there.
    store
        .append(&mut sys, &denials(10..=11), |_| true, None, 12)
        .unwrap();
    let (_, report) = AuditStore::open(&mut sys, DIRECTORY).unwrap();
    assert_eq!((report.log_damage, report.finished_commit), (None, None));
    assert_eq!(report.verified, 11);
}

/// #665: `open` finishes only a commit whose header chains over every record it counts. A
/// staged header over a record that does not chain, over records the object does not hold,
/// or counting more than one drain's records past the length is still `Length` damage, set
/// aside as before.
#[test]
fn a_header_past_the_length_that_does_not_verify_is_still_damage() {
    // A record of the batch changed after it was chained.
    let (mut sys, _) = header_staged_length_not();
    let entry = DIRECTORY.open(&mut sys, AUDIT_LOG_NAME).unwrap();
    entry.object.write_at(&mut sys, 8 * 128 + 16, &[5]).unwrap();
    let (store, report) = AuditStore::open(&mut sys, DIRECTORY).unwrap();
    assert_eq!(report.log_damage, Some(Damage::Length));
    assert_eq!(report.finished_commit, None);
    assert!(report.started_segment);
    assert_eq!(*store.header(), SegmentHeader::GENESIS);
    assert!(DIRECTORY.open(&mut sys, AUDIT_BAD_NAME).is_ok());

    // The batch's records cut from the object.
    let (mut sys, _) = header_staged_length_not();
    let entry = DIRECTORY.open(&mut sys, AUDIT_LOG_NAME).unwrap();
    entry.object.truncate(&mut sys, 8 * 128).unwrap();
    let (_, report) = AuditStore::open(&mut sys, DIRECTORY).unwrap();
    assert_eq!(report.log_damage, Some(Damage::Length));
    assert_eq!(report.finished_commit, None);

    // A header that chains, but counts more records past the length than one drain appends.
    let mut sys = store_kernel();
    let (mut store, _) = AuditStore::open(&mut sys, DIRECTORY).unwrap();
    store.begin_boot(&mut sys).unwrap();
    let mut sequence = 1;
    while store.header().records <= AUDIT_DRAIN_MAX_RECORDS as u64 {
        let last = sequence + AUDIT_DRAIN_MAX_RECORDS as u64 - 1;
        store
            .append(
                &mut sys,
                &denials(sequence..=last),
                |_| true,
                None,
                last + 1,
            )
            .unwrap();
        sequence = last + 1;
    }
    let entry = DIRECTORY.open(&mut sys, AUDIT_LOG_NAME).unwrap();
    DIRECTORY.set_len(&mut sys, entry.slot, 128).unwrap();
    let (_, report) = AuditStore::open(&mut sys, DIRECTORY).unwrap();
    assert_eq!(report.log_damage, Some(Damage::Length));
    assert_eq!(report.finished_commit, None);

    // #665 review N5: a committed length that is not a whole number of blocks. Without that
    // check this one would be finished: 6.5 blocks read as 5 records, 4 short of the header.
    let (mut sys, _) = header_staged_length_not();
    let entry = DIRECTORY.open(&mut sys, AUDIT_LOG_NAME).unwrap();
    DIRECTORY
        .set_len(&mut sys, entry.slot, 6 * 128 + 64)
        .unwrap();
    let (_, report) = AuditStore::open(&mut sys, DIRECTORY).unwrap();
    assert_eq!(report.log_damage, Some(Damage::Length));
    assert_eq!(report.finished_commit, None);

    // #665 review N5: a header counting more records than a segment holds, one past the
    // length's.
    let (mut sys, staged) = header_staged_length_not();
    let entry = DIRECTORY.open(&mut sys, AUDIT_LOG_NAME).unwrap();
    let over = SegmentHeader {
        records: AUDIT_SEGMENT_MAX_RECORDS + 1,
        ..staged
    };
    entry.object.write_at(&mut sys, 0, &over.encode()).unwrap();
    DIRECTORY
        .set_len(&mut sys, entry.slot, AUDIT_SEGMENT_MAX_RECORDS * 128)
        .unwrap();
    let (_, report) = AuditStore::open(&mut sys, DIRECTORY).unwrap();
    assert_eq!(report.log_damage, Some(Damage::Length));
    assert_eq!(report.finished_commit, None);
}

/// #665 review N5: an interrupted commit of a segment that does not chain from `audit.old`'s
/// head (a wrong anchor) is not finished: it is `Link` damage, set aside with its committed
/// length as it was, and nothing is reported finished.
#[test]
fn an_unfinished_commit_with_the_wrong_anchor_is_link_damage_and_not_finished() {
    let mut sys = store_kernel();
    let (mut store, _) = AuditStore::open(&mut sys, DIRECTORY).unwrap();
    store.begin_boot(&mut sys).unwrap();
    store
        .append(&mut sys, &denials(1..=2), |_| true, None, 3)
        .unwrap();
    DIRECTORY
        .rename(&mut sys, AUDIT_LOG_NAME, AUDIT_OLD_NAME)
        .unwrap();
    let mut store = AuditStore::start_segment(&mut sys, DIRECTORY, SegmentHeader::GENESIS).unwrap();
    store
        .append(&mut sys, &denials(3..=5), |_| true, None, 6)
        .unwrap();
    let mut refusing = RefuseSubmit {
        sys: &mut sys,
        refused: 3,
        submits: 0,
    };
    assert_eq!(
        store.append(&mut refusing, &denials(6..=7), |_| true, None, 8),
        Err(Error::WouldBlock)
    );
    let (_, report) = AuditStore::open(&mut sys, DIRECTORY).unwrap();
    assert_eq!(report.old_damage, None);
    assert_eq!(report.log_damage, Some(Damage::Link));
    assert_eq!(
        (report.finished_commit, report.finish_pending),
        (None, None)
    );
    let bad = DIRECTORY.open(&mut sys, AUDIT_BAD_NAME).unwrap();
    assert_eq!(bad.len, 4 * 128, "set aside with the length it had");
}

/// #665 review N1: the finish's own length commit refused (any of its table read, table
/// write or commit) still reports the finish, once, with the refusal; the store's next commit
/// makes the length durable, every record is kept once, and an `open` after a refused commit,
/// which finds the length staged, sees a clean segment and reports nothing again.
#[test]
fn a_finish_whose_commit_is_refused_is_still_reported_once() {
    let mut pending = 0;
    let mut clean_after = 0;
    for refused in 1..=32 {
        let (mut sys, staged) = header_staged_length_not();
        let mut refusing = RefuseSubmit {
            sys: &mut sys,
            refused,
            submits: 0,
        };
        let opened = AuditStore::open(&mut refusing, DIRECTORY);
        let submits = refusing.submits;
        let Ok((mut store, report)) = opened else {
            // Refused before the finish's length commit: open fails as for any refused
            // request, the finish not reported, and the next open finds it unfinished and
            // reports it. #686 review N1: never a refusal after the finish committed, which
            // would leave a clean segment and the finish reported by no open.
            assert_eq!(opened.err(), Some(Error::WouldBlock));
            let (_, again) = AuditStore::open(&mut sys, DIRECTORY).unwrap();
            assert_eq!(again.finished_commit, Some(9), "submit {refused}");
            continue;
        };
        assert_eq!(report.finished_commit, Some(9), "submit {refused}");
        assert_eq!(*store.header(), staged);
        if submits < refused {
            // Past open's last submit: the finish committed.
            assert_eq!(report.finish_pending, None);
            break;
        }
        assert_eq!(
            report.finish_pending,
            Some(Error::WouldBlock),
            "submit {refused}"
        );
        pending += 1;
        // A restart before any other commit: an `open` that finds the length staged sees a
        // clean segment, so the report above was the finish's only one.
        let (_, again) = AuditStore::open(&mut sys, DIRECTORY).unwrap();
        if again.finished_commit.is_none() {
            assert_eq!(again.log_damage, None, "submit {refused}");
            clean_after += 1;
        }
        // The store's next commit makes the length durable with the header.
        store
            .append(&mut sys, &denials(10..=11), |_| true, None, 12)
            .unwrap();
        let (_, report) = AuditStore::open(&mut sys, DIRECTORY).unwrap();
        assert_eq!(
            (report.log_damage, report.finished_commit),
            (None, None),
            "submit {refused}"
        );
        assert_eq!(report.verified, 11);
        let bytes = committed(&mut sys, AUDIT_LOG_NAME);
        for (index, sequence) in (1..=11).enumerate() {
            assert_eq!(word(&bytes[(index + 1) * 128..], 0), sequence);
        }
    }
    assert_eq!(
        pending, 3,
        "the length's table read, table write and commit"
    );
    assert_eq!(
        clean_after, 1,
        "the refused commit leaves the length staged"
    );
}

/// #665 review N4: an append interrupted after staging its header (past the committed
/// length), then a different batch that rotates the segment: the rotation commits the full
/// segment's header as it was last committed before renaming it, so `audit.old` verifies, and
/// every record of the batch that rotated is kept once.
#[test]
fn a_header_staged_past_the_length_is_never_renamed_into_audit_old() {
    let mut sys = store_kernel();
    let (mut store, sequence) = one_record_short(&mut sys);
    let committed_header = *store.header();
    // One record, no rotation: refused after the header is staged with it.
    let mut refusing = RefuseSubmit {
        sys: &mut sys,
        refused: 3,
        submits: 0,
    };
    assert_eq!(
        store.append(
            &mut refusing,
            &denials(sequence..=sequence),
            |_| true,
            None,
            sequence + 1
        ),
        Err(Error::WouldBlock)
    );
    let entry = DIRECTORY.open(&mut sys, AUDIT_LOG_NAME).unwrap();
    let mut bytes = [0u8; AUDIT_STORE_BLOCK_BYTES];
    entry.object.read_at(&mut sys, 0, &mut bytes).unwrap();
    assert_eq!(
        SegmentHeader::decode(&bytes).unwrap().records,
        AUDIT_SEGMENT_MAX_RECORDS,
        "staged past the committed length"
    );
    assert_eq!(*store.header(), committed_header);
    // A different, larger batch: it does not fit, so the segment rotates.
    store
        .append(
            &mut sys,
            &denials(sequence..=sequence + 1),
            |_| true,
            None,
            sequence + 2,
        )
        .unwrap();
    DIRECTORY.commit(&mut sys).unwrap();
    let old_entry = DIRECTORY.open(&mut sys, AUDIT_OLD_NAME).unwrap();
    assert_eq!(
        verify(&mut sys, &old_entry).unwrap(),
        Ok(committed_header),
        "audit.old is the segment as last committed"
    );
    let (_, report) = AuditStore::open(&mut sys, DIRECTORY).unwrap();
    assert_eq!((report.old_damage, report.log_damage), (None, None));
    every_record_once(&mut sys, sequence + 1);
}

/// #665 review N4: the rotation is still resumable with the extra commit: refused at any of
/// its requests and retried, it keeps the full segment as `audit.old` and every record once.
#[test]
fn a_rotation_refused_at_any_request_and_retried_keeps_every_record() {
    let mut refused = 1;
    loop {
        let mut sys = store_kernel();
        let (mut store, sequence) = one_record_short(&mut sys);
        let batch = denials(sequence..=sequence + 1);
        let mut refusing = RefuseSubmit {
            sys: &mut sys,
            refused,
            submits: 0,
        };
        let first = store.append(&mut refusing, &batch, |_| true, None, sequence + 2);
        if refusing.submits < refused {
            first.unwrap();
            break;
        }
        assert_eq!(first, Err(Error::WouldBlock), "submit {refused}");
        store
            .append(&mut sys, &batch, |_| true, None, sequence + 2)
            .unwrap();
        DIRECTORY.commit(&mut sys).unwrap();
        every_record_once(&mut sys, sequence + 1);
        refused += 1;
    }
    assert!(refused > 20, "{refused} requests");
}

/// A sink whose store queue is busy for its next `busy` persists, keeping what it is given.
struct BusySink {
    busy: u32,
    kept: Vec<[u8; AUDIT_EVENT_SIZE_BYTES]>,
    persists: usize,
}

impl crate::audit_reader::AuditSink for BusySink {
    fn persist(&mut self, batch: &[[u8; AUDIT_EVENT_SIZE_BYTES]], _: u64) -> Result<(), Error> {
        self.persists += 1;
        if self.busy > 0 {
            self.busy -= 1;
            return Err(Error::WouldBlock);
        }
        self.kept.extend_from_slice(batch);
        Ok(())
    }
}

/// The kernel's log, counting its reads.
struct CountedLog {
    log: Log,
    reads: usize,
}

impl crate::audit_reader::AuditLogSource for CountedLog {
    fn read(
        &mut self,
        since: u64,
        out: &mut crate::audit_reader::AuditReadBuffer,
    ) -> Result<usize, u64> {
        self.reads += 1;
        self.log.read(since, out)
    }
}

/// #649 S1: while the store's queue is busy the drain keeps the batch it read and reads the log
/// no more; the batch is kept once when the queue frees, and records the log took meanwhile are
/// read by the next drain, none lost. The busy drains are still said every so many.
#[test]
fn a_busy_drain_keeps_its_batch_and_reads_nothing_more() {
    use crate::audit_reader::{
        AuditDrain, BusyDrains, DrainError, PersistFailure, AUDIT_BUSY_DRAINS_REPORTED,
    };
    let mut log = CountedLog {
        log: Log(denials(1..=5)),
        reads: 0,
    };
    let mut sink = BusySink {
        busy: AUDIT_BUSY_DRAINS_REPORTED,
        kept: Vec::new(),
        persists: 0,
    };
    let mut drain = AuditDrain::new();
    let mut busy = BusyDrains::default();
    for count in 1..=AUDIT_BUSY_DRAINS_REPORTED {
        assert_eq!(
            drain.drain(&mut log, &mut sink, &mut |_| {}),
            Err(DrainError::Persist(Error::WouldBlock))
        );
        let expected = if count == AUDIT_BUSY_DRAINS_REPORTED {
            PersistFailure::RetryAndReport(count)
        } else {
            PersistFailure::Retry
        };
        assert_eq!(busy.failed(Error::WouldBlock), expected);
        assert_eq!(log.reads, 1, "the log is read once");
        assert_eq!(drain.next_since(), 1);
        if count == 1 {
            // Records the log takes while the drain holds its batch.
            log.log.0.extend(denials(6..=9));
        }
    }
    let summary = drain.drain(&mut log, &mut sink, &mut |_| {}).unwrap();
    busy.kept();
    assert_eq!((summary.records, log.reads), (5, 1));
    assert_eq!(sink.kept, denials(1..=5));
    assert_eq!(drain.next_since(), 6);
    let summary = drain.drain(&mut log, &mut sink, &mut |_| {}).unwrap();
    assert_eq!(summary.records, 4);
    assert_eq!(sink.kept, denials(1..=9));
    assert_eq!(drain.next_since(), 10);
}

/// #649 S2: the stop's drain waits for room in the store's queue, a bounded number of times,
/// reading the log once; it gives up with the busy refusal, and any other failure is not
/// retried.
#[test]
fn the_stop_drain_waits_a_bounded_time_for_a_busy_queue() {
    use crate::audit_reader::{AuditDrain, DrainError, AUDIT_STOP_BUSY_TRIES};
    let stop = |busy: u32| {
        let mut log = CountedLog {
            log: Log(denials(1..=3)),
            reads: 0,
        };
        let mut sink = BusySink {
            busy,
            kept: Vec::new(),
            persists: 0,
        };
        let mut waits = 0;
        let drained =
            AuditDrain::new().drain_at_stop(&mut log, &mut sink, &mut |_| {}, &mut || waits += 1);
        (
            drained.map(|summary| summary.records),
            waits,
            log.reads,
            sink,
        )
    };
    let (drained, waits, reads, sink) = stop(3);
    assert_eq!((drained, waits, reads), (Ok(3), 3, 1));
    assert_eq!(sink.kept, denials(1..=3));
    let (drained, waits, reads, sink) = stop(u32::MAX);
    assert_eq!(drained, Err(DrainError::Persist(Error::WouldBlock)));
    assert_eq!(
        (waits, reads, sink.persists),
        (AUDIT_STOP_BUSY_TRIES - 1, 1, AUDIT_STOP_BUSY_TRIES as usize)
    );
    struct Failing;
    impl crate::audit_reader::AuditSink for Failing {
        fn persist(&mut self, _: &[[u8; AUDIT_EVENT_SIZE_BYTES]], _: u64) -> Result<(), Error> {
            Err(Error::Failed(STATUS_EIO))
        }
    }
    let mut waits = 0;
    let failed = AuditDrain::new().drain_at_stop(
        &mut Log(denials(1..=3)),
        &mut Failing,
        &mut |_| {},
        &mut || waits += 1,
    );
    assert_eq!(
        (failed, waits),
        (Err(DrainError::Persist(Error::Failed(STATUS_EIO))), 0)
    );
}

/// #625: a file's name record goes to the ledger index and never to the chain. The access
/// record it follows is kept as ever, and so is every other access record, an app-name record
/// included. An index fed the live drain (kept records and name records) knows the name; one
/// rebuilt from what the chain kept does not, so a rebuild cannot bring back a name the person
/// cleared (#624).
#[test]
fn a_file_name_record_is_never_kept_on_the_chain() {
    use clean_slate_capability::AccessRecord;
    use clean_slate_native_abi::apps::APP_AUDIT_PHASE_NAME;
    use clean_slate_native_abi::directory::{DOCUMENTS_DIRECTORY_ID, FOLDER_ID_BASE};
    use clean_slate_native_abi::object::{file_name_words, FileAccess, FILE_ACCESS_PHASE_NAME};
    const DOCUMENTS_APP: u64 = 0x5305;
    let file = FOLDER_ID_BASE + 11;
    let record = |sequence: u64, resource: u64, phase: u8, detail: u64, count: u32| {
        let mut event = AccessRecord::new(
            HolderId(12),
            DOCUMENTS_APP,
            ResourceClass::PersistentObject,
            resource,
            Rights::WRITE,
            phase,
        )
        .with_detail(detail)
        .with_count(count)
        .into_event();
        event.sequence = sequence;
        bytes_of(&event)
    };
    let (words, count) = file_name_words(b"Untitled");
    assert_eq!(count, 1);
    let (name_low, name_high, chunk) = words[0];
    let batch = [
        record(
            1,
            file,
            FileAccess::Create.as_u8(),
            DOCUMENTS_DIRECTORY_ID,
            1,
        ),
        record(2, name_low, FILE_ACCESS_PHASE_NAME, name_high, chunk),
    ];
    let keep = |event: &[u8; AUDIT_EVENT_SIZE_BYTES]| worth_keeping(event, READER, STORE);
    assert!(keep(&batch[0]));
    assert!(!keep(&batch[1]));
    assert!(is_file_name_record(&batch[1]) && !is_file_name_record(&batch[0]));
    assert!(keep(&record(3, 0, APP_AUDIT_PHASE_NAME, 0, 0)));
    // A denied record in the name phase is no name record: kept, like every denial.
    let mut denied = batch[1];
    denied[offset_of!(AuditEvent, outcome) + offset_of!(AuditOutcome, tag)] =
        AuditOutcome::TAG_DENIED;
    assert!(!is_file_name_record(&denied) && keep(&denied));

    let name_of = |index: &crate::ledger::LedgerIndex| {
        index.app(DOCUMENTS_APP).unwrap().files()[0]
            .known
            .name()
            .to_vec()
    };
    let mut live = crate::ledger::LedgerIndex::new();
    live.apply_kept(
        &batch,
        |event| keep(event) || is_file_name_record(event),
        None,
        1,
    );
    assert_eq!(name_of(&live), b"Untitled");
    let mut rebuilt = crate::ledger::LedgerIndex::new();
    rebuilt.apply_kept(&batch, keep, None, 1);
    assert_eq!(name_of(&rebuilt), b"");
}

/// A store with two verified segments: `audit.old` holding sequences 1..=3 and `audit.log`,
/// chained from it, holding 4..=6.
fn two_segments(sys: &mut FakeKernel) {
    let (mut store, _) = AuditStore::open(sys, DIRECTORY).unwrap();
    store.begin_boot(sys).unwrap();
    store
        .append(sys, &denials(1..=3), |_| true, None, 4)
        .unwrap();
    let old = *store.header();
    DIRECTORY
        .rename(sys, AUDIT_LOG_NAME, AUDIT_OLD_NAME)
        .unwrap();
    let mut store = AuditStore::start_segment(sys, DIRECTORY, old.successor()).unwrap();
    store
        .append(sys, &denials(4..=6), |_| true, None, 7)
        .unwrap();
}

/// Record 1 of segment `name` changed without recomputing the chain, and committed: the
/// segment no longer verifies (`Damage::Chain(1)`).
fn damage(sys: &mut FakeKernel, name: &[u8]) {
    let entry = DIRECTORY.open(sys, name).unwrap();
    entry.object.write_at(sys, 2 * 128 + 16, &[5]).unwrap();
    DIRECTORY.set_len(sys, entry.slot, entry.len).unwrap();
}

/// Each `before_loss` call: the segment's name, its damage and its length.
type Losses = Vec<(&'static [u8], Damage, u64)>;

/// `open_reporting`, with every `before_loss` call it made.
fn open_noting_losses<S: Syscalls>(
    sys: &mut S,
) -> (Result<(AuditStore, OpenReport), Error>, Losses) {
    let mut losses = Vec::new();
    let opened = AuditStore::open_reporting(sys, DIRECTORY, |name, damage, bytes| {
        losses.push((name, damage, bytes));
        Ok(())
    });
    (opened, losses)
}

/// #686: both segments damaged in one `open`, no `audit.bad` yet: `audit.old` is kept as
/// `audit.bad`, byte for byte, and `audit.log` is removed and reported as lost evidence, in
/// the report and before its removal.
#[test]
fn both_segments_damaged_in_one_open_keep_the_old_and_report_the_log_lost() {
    let mut sys = store_kernel();
    two_segments(&mut sys);
    damage(&mut sys, AUDIT_OLD_NAME);
    damage(&mut sys, AUDIT_LOG_NAME);
    let old = committed(&mut sys, AUDIT_OLD_NAME);
    let log_len = DIRECTORY.open(&mut sys, AUDIT_LOG_NAME).unwrap().len;

    let (opened, losses) = open_noting_losses(&mut sys);
    let (store, report) = opened.unwrap();
    assert_eq!(report.old_damage, Some(Damage::Chain(1)));
    assert_eq!(report.old_lost, None, "audit.old is kept");
    assert_eq!(report.log_damage, Some(Damage::Chain(1)));
    assert_eq!(report.log_lost, Some(log_len));
    assert_eq!(losses, [(AUDIT_LOG_NAME, Damage::Chain(1), log_len)]);
    assert_eq!(committed(&mut sys, AUDIT_BAD_NAME), old);
    assert!(DIRECTORY.open(&mut sys, AUDIT_OLD_NAME).is_err());
    assert!(report.started_segment);
    assert_eq!(*store.header(), SegmentHeader::GENESIS);
    assert_eq!(header_of(&committed(&mut sys, AUDIT_LOG_NAME)).records, 0);
}

/// #686: damage found on two consecutive opens. The first damaged segment stays `audit.bad`,
/// byte for byte; the second is removed and reported lost, and the store goes on.
#[test]
fn damage_on_two_opens_keeps_the_first_set_aside_segment() {
    let mut sys = store_kernel();
    let (mut store, _) = AuditStore::open(&mut sys, DIRECTORY).unwrap();
    store.begin_boot(&mut sys).unwrap();
    store
        .append(&mut sys, &denials(1..=3), |_| true, None, 4)
        .unwrap();
    damage(&mut sys, AUDIT_LOG_NAME);
    let first = committed(&mut sys, AUDIT_LOG_NAME);

    let (opened, losses) = open_noting_losses(&mut sys);
    let (mut store, report) = opened.unwrap();
    assert_eq!(report.log_damage, Some(Damage::Chain(1)));
    assert_eq!(report.log_lost, None, "kept as audit.bad");
    assert_eq!(report.bad_held, Some(first.len() as u64));
    assert!(losses.is_empty());
    assert_eq!(committed(&mut sys, AUDIT_BAD_NAME), first);

    store.begin_boot(&mut sys).unwrap();
    store
        .append(&mut sys, &denials(1..=4), |_| true, None, 5)
        .unwrap();
    damage(&mut sys, AUDIT_LOG_NAME);
    let second_len = DIRECTORY.open(&mut sys, AUDIT_LOG_NAME).unwrap().len;
    let (opened, losses) = open_noting_losses(&mut sys);
    let (store, report) = opened.unwrap();
    assert_eq!(report.log_damage, Some(Damage::Chain(1)));
    assert_eq!(report.log_lost, Some(second_len));
    assert_eq!(losses, [(AUDIT_LOG_NAME, Damage::Chain(1), second_len)]);
    assert_eq!(committed(&mut sys, AUDIT_BAD_NAME), first, "never replaced");
    assert_eq!(*store.header(), SegmentHeader::GENESIS);

    // A clean open after it reports nothing, and audit.bad is still the first.
    let (opened, losses) = open_noting_losses(&mut sys);
    let (_, report) = opened.unwrap();
    // L1: and says audit.bad is held, at every start.
    assert_eq!(
        report,
        OpenReport {
            bad_held: Some(first.len() as u64),
            ..OpenReport::default()
        }
    );
    assert!(losses.is_empty());
    assert_eq!(committed(&mut sys, AUDIT_BAD_NAME), first);
}

/// #686: an `audit.bad` from before #686, whatever it holds, is occupied: it survives a later
/// damaged `audit.old` and `audit.log`, both reported lost. An empty one holds no evidence and
/// takes the damaged segment.
#[test]
fn an_audit_bad_from_before_is_kept_and_an_empty_one_is_taken() {
    let mut sys = store_kernel();
    two_segments(&mut sys);
    let legacy = DIRECTORY.create(&mut sys, AUDIT_BAD_NAME).unwrap();
    legacy
        .object
        .write_at(&mut sys, 0, b"set aside before #686")
        .unwrap();
    DIRECTORY.set_len(&mut sys, legacy.slot, 21).unwrap();
    damage(&mut sys, AUDIT_OLD_NAME);
    damage(&mut sys, AUDIT_LOG_NAME);
    let old_len = DIRECTORY.open(&mut sys, AUDIT_OLD_NAME).unwrap().len;
    let log_len = DIRECTORY.open(&mut sys, AUDIT_LOG_NAME).unwrap().len;

    let (opened, losses) = open_noting_losses(&mut sys);
    let (_, report) = opened.unwrap();
    assert_eq!(
        (report.old_lost, report.log_lost),
        (Some(old_len), Some(log_len))
    );
    assert_eq!(
        losses,
        [
            (AUDIT_OLD_NAME, Damage::Chain(1), old_len),
            (AUDIT_LOG_NAME, Damage::Chain(1), log_len)
        ]
    );
    assert_eq!(
        committed(&mut sys, AUDIT_BAD_NAME),
        b"set aside before #686"
    );
    assert!(DIRECTORY.open(&mut sys, AUDIT_OLD_NAME).is_err());

    // An empty `audit.bad` is no evidence: the damaged segment takes the name.
    let mut sys = store_kernel();
    let (mut store, _) = AuditStore::open(&mut sys, DIRECTORY).unwrap();
    store.begin_boot(&mut sys).unwrap();
    store
        .append(&mut sys, &denials(1..=3), |_| true, None, 4)
        .unwrap();
    DIRECTORY.create(&mut sys, AUDIT_BAD_NAME).unwrap();
    damage(&mut sys, AUDIT_LOG_NAME);
    let log = committed(&mut sys, AUDIT_LOG_NAME);
    let (opened, losses) = open_noting_losses(&mut sys);
    let (_, report) = opened.unwrap();
    assert_eq!(report.log_lost, None);
    assert!(losses.is_empty());
    assert_eq!(committed(&mut sys, AUDIT_BAD_NAME), log);
}

/// #686: an `open` with both segments damaged, crashed (the storage service restarted, staged
/// changes forgotten) before each of its requests in turn, then opened again. Whatever the
/// point: `audit.bad` ends as the old segment byte for byte, the store starts, and the log's
/// loss is said by the crashed open (before its removal was committed) or by the next one;
/// never by neither.
#[test]
fn a_crash_at_any_step_of_setting_aside_keeps_the_old_and_says_the_loss() {
    let mut said_first = 0;
    let mut said_next = 0;
    for crash_at in 1.. {
        let mut sys = store_kernel();
        two_segments(&mut sys);
        damage(&mut sys, AUDIT_OLD_NAME);
        damage(&mut sys, AUDIT_LOG_NAME);
        let old = committed(&mut sys, AUDIT_OLD_NAME);
        let mut refusing = RefuseSubmit {
            sys: &mut sys,
            refused: crash_at,
            submits: 0,
        };
        let (opened, first) = open_noting_losses(&mut refusing);
        if refusing.submits < crash_at {
            assert!(opened.is_ok());
            assert!(crash_at > 5, "setting aside takes several requests");
            break;
        }
        assert!(opened.is_err(), "request {crash_at}");
        sys.restart_storage();

        let (opened, next) = open_noting_losses(&mut sys);
        let (store, report) = opened.unwrap();
        assert_eq!(
            committed(&mut sys, AUDIT_BAD_NAME),
            old,
            "request {crash_at}"
        );
        assert!(DIRECTORY.open(&mut sys, AUDIT_OLD_NAME).is_err());
        assert_eq!(
            *store.header(),
            SegmentHeader::GENESIS,
            "request {crash_at}"
        );
        assert_eq!(report.old_lost, None);
        // The log is said lost exactly when the next open still found it.
        assert_eq!(report.log_lost.is_some(), !next.is_empty());
        match (first.is_empty(), next.is_empty()) {
            (false, true) => said_first += 1,
            (_, false) => said_next += 1,
            (true, true) => panic!("request {crash_at}: the log's loss was never said"),
        }
    }
    // Both windows occur: a crash after the removal committed (said only by the crashed open,
    // before it committed), and one before (said again by the next).
    assert!(said_first > 0 && said_next > 0, "{said_first} {said_next}");
}

/// Every request the store submits, as `(op, object)`, shared with a `before_loss` callback;
/// those `refuse` matches are refused at submit (`EAGAIN`), as a busy queue refuses them.
struct Watch<'a> {
    sys: &'a mut FakeKernel,
    seen: std::rc::Rc<core::cell::RefCell<Vec<(u64, u64)>>>,
    refuse: fn(u64, u64) -> bool,
}

impl Syscalls for Watch<'_> {
    fn syscall(&mut self, nr: u64, args: [u64; 6]) -> u64 {
        use clean_slate_native_abi::object::{
            ObjectSubmitAt, OBJECT_SUBMIT_AT_BYTES, OBJECT_SUBOP_SUBMIT_AT,
        };
        if nr == SYSCALL_NR_CAP_OBJECT && args[0] == OBJECT_SUBOP_SUBMIT_AT {
            // SAFETY: the runtime passes a pointer to a live descriptor of this length.
            let bytes =
                unsafe { std::slice::from_raw_parts(args[2] as *const u8, OBJECT_SUBMIT_AT_BYTES) };
            let submit = ObjectSubmitAt::decode(bytes).expect("descriptor");
            self.seen.borrow_mut().push((submit.op, submit.object_id));
            if (self.refuse)(submit.op, submit.object_id) {
                return clean_slate_native_abi::status::STATUS_EAGAIN;
            }
        }
        self.sys.syscall(nr, args)
    }
}

/// A request that stages the directory table: every length commit (`set_len`) refused.
fn table_write(op: u64, object: u64) -> bool {
    op == clean_slate_native_abi::object::OBJECT_OP_WRITE_AT && object == STORE
}

/// #686 review M1: three length commits refused in a row (an append, the next instance's
/// finish of it, and that instance's own append on top) leave a header counting more than
/// one drain past the committed length. The next `open` must still find the segment whole:
/// no damage, nothing set aside or removed, and every record kept once.
#[test]
fn refused_length_commits_in_a_row_never_make_a_whole_segment_damage() {
    let mut sys = store_kernel();
    let (mut store, _) = AuditStore::open(&mut sys, DIRECTORY).unwrap();
    store.begin_boot(&mut sys).unwrap();
    store
        .append(&mut sys, &denials(1..=6), |_| true, None, 7)
        .unwrap();
    let seen = std::rc::Rc::new(core::cell::RefCell::new(Vec::new()));
    let mut refusing = Watch {
        sys: &mut sys,
        seen: seen.clone(),
        refuse: table_write,
    };
    // Instance 1: 100 records staged with their header, the length refused.
    assert_eq!(
        store.append(&mut refusing, &denials(7..=106), |_| true, None, 107),
        Err(Error::WouldBlock)
    );
    // Instance 2: finishes that commit, its length refused too, then drains 100 more.
    let (mut store, report) = AuditStore::open(&mut refusing, DIRECTORY).unwrap();
    assert_eq!(report.finished_commit, Some(106));
    assert_eq!(report.finish_pending, Some(Error::WouldBlock));
    assert_eq!(
        store.append(&mut refusing, &denials(107..=206), |_| true, None, 207),
        Err(Error::WouldBlock)
    );
    // Refused at the finish's commit, before any of the drain's records was staged.
    let entry = DIRECTORY.open(&mut refusing, AUDIT_LOG_NAME).unwrap();
    let mut bytes = [0u8; AUDIT_STORE_BLOCK_BYTES];
    entry.object.read_at(&mut refusing, 0, &mut bytes).unwrap();
    assert_eq!(SegmentHeader::decode(&bytes).unwrap().records, 106);
    // Instance 3, with the queue free again.
    let (mut store, report) = AuditStore::open(&mut sys, DIRECTORY).unwrap();
    assert_eq!((report.old_damage, report.log_damage), (None, None));
    assert!(!report.started_segment);
    assert!(DIRECTORY.open(&mut sys, AUDIT_BAD_NAME).is_err());
    let resume = store.header().next_since;
    let rest: Vec<_> = denials(resume..=206);
    store.append(&mut sys, &rest, |_| true, None, 207).unwrap();
    let (_, report) = AuditStore::open(&mut sys, DIRECTORY).unwrap();
    assert_eq!(
        report,
        OpenReport {
            verified: 206,
            ..OpenReport::default()
        }
    );
    let bytes = committed(&mut sys, AUDIT_LOG_NAME);
    let sequences: Vec<_> = (1..=206)
        .map(|index| word(&bytes[index * 128..], 0))
        .collect();
    assert_eq!(sequences, (1..=206).collect::<Vec<_>>());
}

/// #686 review M1: bytes staged past the committed length that are not a chain, under a
/// header that counts them, are still `Length` damage: `open` finishes only a commit whose
/// every staged record chains from the anchor to the header's head.
#[test]
fn garbage_staged_past_the_committed_length_is_still_damage() {
    let (mut sys, _) = header_staged_length_not();
    let entry = DIRECTORY.open(&mut sys, AUDIT_LOG_NAME).unwrap();
    entry
        .object
        .write_at(&mut sys, 7 * 128, &[0xA5; 3 * 128])
        .unwrap();
    let (store, report) = AuditStore::open(&mut sys, DIRECTORY).unwrap();
    assert_eq!(report.log_damage, Some(Damage::Length));
    assert_eq!(report.finished_commit, None);
    assert!(report.started_segment);
    assert_eq!(*store.header(), SegmentHeader::GENESIS);
    assert_eq!(
        DIRECTORY.open(&mut sys, AUDIT_BAD_NAME).unwrap().len,
        7 * 128
    );
}

/// A store whose `audit.bad` already holds a segment (one from before #686) and whose
/// `audit.log` is damaged. Returns the log's object id and its committed bytes.
fn bad_held_and_log_damaged(sys: &mut FakeKernel) -> (u64, Vec<u8>) {
    let (mut store, _) = AuditStore::open(sys, DIRECTORY).unwrap();
    store.begin_boot(sys).unwrap();
    store
        .append(sys, &denials(1..=3), |_| true, None, 4)
        .unwrap();
    let bad = DIRECTORY.create(sys, AUDIT_BAD_NAME).unwrap();
    bad.object.write_at(sys, 0, b"kept earlier").unwrap();
    DIRECTORY.set_len(sys, bad.slot, 12).unwrap();
    damage(sys, AUDIT_LOG_NAME);
    let log = DIRECTORY.open(sys, AUDIT_LOG_NAME).unwrap();
    (log.object.id(), committed(sys, AUDIT_LOG_NAME))
}

/// #686 review L3(a): `before_loss` runs before any request of the removal reaches storage:
/// the first request on the damaged log's object after the call is the removal's truncate,
/// and none comes before it.
#[test]
fn the_loss_is_said_before_the_removal_reaches_storage() {
    use clean_slate_native_abi::object::OBJECT_OP_TRUNCATE;
    let mut sys = store_kernel();
    let (log, _) = bad_held_and_log_damaged(&mut sys);
    const SAID: (u64, u64) = (u64::MAX, u64::MAX);
    let seen = std::rc::Rc::new(core::cell::RefCell::new(Vec::new()));
    let noted = seen.clone();
    let mut watching = Watch {
        sys: &mut sys,
        seen: seen.clone(),
        refuse: |_, _| false,
    };
    let (_, report) = AuditStore::open_reporting(&mut watching, DIRECTORY, |_, _, _| {
        noted.borrow_mut().push(SAID);
        Ok(())
    })
    .unwrap();
    assert!(report.log_lost.is_some());
    let seen = seen.borrow();
    let said = seen.iter().position(|&request| request == SAID).unwrap();
    let removal = seen
        .iter()
        .position(|&request| request == (OBJECT_OP_TRUNCATE, log))
        .expect("the removal empties the log's object");
    assert!(said < removal, "{seen:?}");
}

/// #686 review L3(b): a `before_loss` that fails (the console refused a loss line) ends the
/// open with its error and removes nothing: the damaged log is still there, byte for byte, and
/// the next open says the loss again and removes it.
#[test]
fn a_loss_that_cannot_be_said_leaves_the_segment_in_place() {
    let mut sys = store_kernel();
    let (_, log) = bad_held_and_log_damaged(&mut sys);
    let refused = Error::Failed(STATUS_EIO);
    let opened = AuditStore::open_reporting(&mut sys, DIRECTORY, |_, _, _| Err(refused));
    assert_eq!(opened.err(), Some(refused));
    sys.restart_storage();
    assert_eq!(committed(&mut sys, AUDIT_LOG_NAME), log);
    assert_eq!(committed(&mut sys, AUDIT_BAD_NAME), b"kept earlier");

    let (opened, losses) = open_noting_losses(&mut sys);
    let (_, report) = opened.unwrap();
    assert_eq!(
        losses,
        [(AUDIT_LOG_NAME, Damage::Chain(1), log.len() as u64)]
    );
    assert_eq!(report.log_lost, Some(log.len() as u64));
    assert_eq!(report.bad_held, Some(12));
    assert_eq!(committed(&mut sys, AUDIT_BAD_NAME), b"kept earlier");
}

/// #686 review L3(c): the loss lines and the held line, as the audit service prints them, fit
/// one console line whole at their largest: a chain break at the last record a segment holds
/// and the largest length a directory table records.
#[test]
fn the_set_aside_lines_fit_a_console_line_at_their_largest() {
    use crate::audit_reader::AUDIT_LINE_MAX_BYTES;
    let largest = u64::from(u32::MAX);
    let mut lines = Vec::new();
    for name in [AUDIT_OLD_NAME, AUDIT_LOG_NAME] {
        for damage in [
            Damage::Header,
            Damage::Length,
            Damage::Chain(AUDIT_SEGMENT_MAX_RECORDS),
            Damage::Link,
        ] {
            loss_lines(name, damage, largest, &mut |line| {
                lines.push(line.to_string())
            });
        }
    }
    bad_held_line(largest, &mut |line| lines.push(line.to_string()));
    assert_eq!(lines.len(), 17);
    for line in &lines {
        assert!(line.len() <= AUDIT_LINE_MAX_BYTES, "{line}");
        assert!(!line.ends_with('~'), "cut: {line}");
    }
    assert_eq!(
        lines[4],
        "[ADT ] FAIL audit.old damaged chain at=2047; audit.bad held"
    );
    assert_eq!(
        lines[5],
        "[ADT ] FAIL LOST EVIDENCE audit.old removing bytes=4294967295"
    );
    assert_eq!(
        lines[16],
        "[ADT ] audit.bad held bytes=4294967295; next damage is lost"
    );
}
