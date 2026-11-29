use super::*;
use clean_slate_capability::access::net_name_chunk_words;
use clean_slate_capability::{CapabilityError, HolderId, ResourceRef, Rights};
use std::vec::Vec;

pub(crate) const SHELL: u64 = 0x5400;
pub(crate) const MONITOR: u64 = 0x5304;
pub(crate) const HOME_FILE: u64 = 0x4D0001;

pub(crate) fn bytes_of(event: &AuditEvent) -> [u8; AUDIT_EVENT_SIZE_BYTES] {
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

pub(crate) fn file(app: u64, object: u64, mode: FileAccess, count: u32, t: u64) -> [u8; 64] {
    let mut event = AccessRecord::new(
        HolderId(12),
        app,
        ResourceClass::PersistentObject,
        object,
        Rights::READ,
        mode.as_u8(),
    )
    .with_detail(0x4D0000)
    .with_count(count)
    .into_event();
    event.timestamp_ns = t;
    bytes_of(&event)
}

pub(crate) fn net(app: u64, dest: NetDestination, phase: NetAccessPhase, t: u64) -> AccessRecord {
    let mut record = AccessRecord::new(
        HolderId(12),
        app,
        ResourceClass::Network,
        dest.encode(),
        Rights::NET_CONNECT,
        phase as u8,
    );
    record.timestamp_ns = t;
    record
}

pub(crate) fn tcp(last: u8, port: u16) -> NetDestination {
    NetDestination {
        transport: NetTransport::Tcp,
        addr: [10, 0, 2, last],
        port,
    }
}

/// A `Lookup` record of `name` and the `Name` records after it.
fn lookup(app: u64, name: &[u8], answer: [u8; 4], t: u64) -> Vec<[u8; 64]> {
    let resolved = NetDestination {
        transport: NetTransport::Resolve,
        addr: answer,
        port: 0,
    };
    let mut out = vec![bytes_of(
        &net(app, resolved, NetAccessPhase::Lookup, t)
            .with_detail(
                NetLookup {
                    name_len: name.len() as u8,
                    record_type: NetLookup::TYPE_A,
                    answers: 1,
                }
                .encode(),
            )
            .into_event(),
    )];
    for (index, chunk) in name.chunks(16).enumerate() {
        let (low, high) = net_name_chunk_words(chunk);
        let mut record = net(app, resolved, NetAccessPhase::Name, t)
            .with_count((index * 16) as u32)
            .with_detail(high);
        record.resource_id = low;
        out.push(bytes_of(&record.into_event()));
    }
    out
}

pub(crate) fn net_refusal(app: u64, dest: NetDestination, t: u64) -> [u8; 64] {
    let mut event = AuditEvent::new(
        AuditKind::Authorize,
        HolderId(12),
        ResourceRef {
            class: ResourceClass::Network,
            id: dest.encode(),
            instance_generation: 0,
        },
        Rights::NET_CONNECT,
    )
    .refused(PolicyRefusal::DestinationDenied);
    event.handle = app;
    event.timestamp_ns = t;
    bytes_of(&event)
}

fn file_refusal(app: u64, object: u64, t: u64) -> [u8; 64] {
    let mut event = AccessRecord::new(
        HolderId(12),
        app,
        ResourceClass::PersistentObject,
        object,
        Rights::READ,
        FileAccess::Read.as_u8(),
    )
    .into_event()
    .with_result(Err(CapabilityError::WrongResource));
    event.timestamp_ns = t;
    bytes_of(&event)
}

#[test]
fn file_records_merge_per_object_across_modes_and_boots() {
    let mut index = LedgerIndex::new();
    index.apply(&file(SHELL, HOME_FILE, FileAccess::Create, 1, 10), 0, 1);
    index.apply(&file(SHELL, HOME_FILE, FileAccess::Write, 1, 11), 0, 1);
    // A repeat report: 5 more writes since the last record.
    index.apply(&file(SHELL, HOME_FILE, FileAccess::Write, 5, 20), 0, 1);
    index.apply(&file(SHELL, HOME_FILE, FileAccess::Read, 1, 3), 1_700, 2);
    let shell = index.app(SHELL).expect("shell");
    let [entry] = shell.files() else {
        panic!("{:?}", shell.files())
    };
    assert_eq!(entry.object, HOME_FILE);
    assert_eq!(entry.directory, 0x4D0000);
    assert_eq!(entry.modes, 0b111);
    assert_eq!(entry.count, 8);
    assert_eq!(
        entry.first,
        Stamp {
            boot: 1,
            mono_ns: 10,
            wall_ns: 0
        }
    );
    assert_eq!(
        entry.last,
        Stamp {
            boot: 2,
            mono_ns: 3,
            wall_ns: 1_700
        }
    );
    assert_eq!(shell.first.boot, 1);
    assert_eq!(shell.last.boot, 2);
    let row = entry.row();
    assert!(!row.first.wall && row.last.wall);
    assert_eq!(row.last.ns, 1_700);
    assert_eq!(row.count, 8);
}

#[test]
fn a_full_list_rolls_off_the_entry_seen_longest_ago_and_counts_it() {
    let mut index = LedgerIndex::new();
    for slot in 0..LEDGER_FILES_PER_APP as u64 {
        index.apply(
            &file(SHELL, HOME_FILE + slot, FileAccess::Read, 1, 100 + slot),
            0,
            1,
        );
    }
    // The first file is seen again, so the second is now the oldest.
    index.apply(&file(SHELL, HOME_FILE, FileAccess::Read, 1, 200), 0, 1);
    index.apply(&file(SHELL, 0x4D0101, FileAccess::Read, 1, 201), 0, 1);
    let shell = index.app(SHELL).unwrap();
    assert_eq!(shell.files().len(), LEDGER_FILES_PER_APP);
    assert_eq!(shell.files_rolled, 1);
    let objects: Vec<u64> = shell.files().iter().map(|entry| entry.object).collect();
    assert!(objects.contains(&HOME_FILE));
    assert!(!objects.contains(&(HOME_FILE + 1)));
    assert!(objects.contains(&0x4D0101));
}

#[test]
fn a_full_index_rolls_off_the_app_seen_longest_ago() {
    let mut index = LedgerIndex::new();
    for app in 0..LEDGER_MAX_APPS as u64 {
        index.apply(
            &file(0x6000 + app, HOME_FILE, FileAccess::Read, 1, 10 + app),
            0,
            1,
        );
    }
    index.apply(&file(0x6000, HOME_FILE, FileAccess::Read, 1, 50), 0, 1);
    index.take_dirty();
    index.apply(&file(SHELL, HOME_FILE, FileAccess::Read, 1, 60), 0, 1);
    assert_eq!(index.apps().len(), LEDGER_MAX_APPS);
    assert_eq!(index.apps_rolled, 1);
    assert!(index.app(0x6000).is_some());
    assert!(index.app(0x6001).is_none());
    assert!(index.app(SHELL).is_some());
    assert_eq!(
        index.take_dirty(),
        1 << 1,
        "the new app took the rolled app's slot"
    );
}

#[test]
fn connections_closes_and_lookups_summarise_per_destination() {
    let mut index = LedgerIndex::new();
    let peer = tcp(2, 80);
    index.apply(
        &bytes_of(&net(SHELL, peer, NetAccessPhase::Connected, 10).into_event()),
        0,
        1,
    );
    let closed = net(SHELL, peer, NetAccessPhase::Closed, 20)
        .with_detail(
            NetCloseBytes {
                bytes_in: 300,
                bytes_out: 40,
            }
            .encode(),
        )
        .with_count(2);
    index.apply(&bytes_of(&closed.into_event()), 0, 1);
    index.apply(&bytes_of(&closed.into_event()), 0, 1);
    let name = b"a-rather-long-name.fixture.test";
    for event in lookup(SHELL, name, [10, 77, 0, 50], 30) {
        index.apply(&event, 0, 1);
    }
    for event in lookup(SHELL, name, [10, 77, 0, 51], 40) {
        index.apply(&event, 0, 1);
    }
    let shell = index.app(SHELL).unwrap();
    let [connection, looked_up] = shell.destinations() else {
        panic!("{:?}", shell.destinations())
    };
    assert_eq!(connection.destination, peer.encode());
    assert_eq!(connection.opens, 1);
    assert_eq!(connection.count, 4);
    assert_eq!((connection.bytes_in, connection.bytes_out), (600, 80));
    assert!(looked_up.is_lookup());
    assert_eq!(looked_up.name(), &name[..LEDGER_LOOKUP_NAME_BYTES]);
    assert!(looked_up.name_cut);
    assert_eq!(looked_up.count, 2);
    assert_eq!(
        NetDestination::decode(looked_up.destination).unwrap().addr,
        [10, 77, 0, 51]
    );
    let row = looked_up.row();
    assert!(row.is_lookup() && row.name_cut);
}

#[test]
fn a_lookup_cut_short_by_another_record_keeps_what_arrived() {
    let mut index = LedgerIndex::new();
    let events = lookup(SHELL, b"0123456789abcdef-and-more", [1, 2, 3, 4], 5);
    index.apply(&events[0], 0, 1);
    index.apply(&events[1], 0, 1);
    index.apply(&file(SHELL, HOME_FILE, FileAccess::Read, 1, 6), 0, 1);
    let shell = index.app(SHELL).unwrap();
    let [looked_up] = shell.destinations() else {
        panic!()
    };
    assert_eq!(looked_up.name(), b"0123456789abcdef");
    assert!(looked_up.name_cut);
}

#[test]
fn refusals_need_an_app_and_merge_per_target() {
    let mut index = LedgerIndex::new();
    let denied = tcp(9, 4001);
    index.apply(&net_refusal(SHELL, denied, 1), 0, 1);
    index.apply(&net_refusal(SHELL, denied, 2), 0, 1);
    index.apply(&net_refusal(0, denied, 3), 0, 1);
    index.apply(&file_refusal(MONITOR, 0x4E0001, 4), 0, 1);
    let [refusal] = index.app(SHELL).unwrap().refusals() else {
        panic!()
    };
    assert_eq!(refusal.class, ResourceClass::Network as u8);
    assert_eq!(refusal.target, denied.encode());
    assert_eq!(refusal.count, 2);
    assert_eq!(refusal.rights, Rights::NET_CONNECT.bits());
    let [refused_file] = index.app(MONITOR).unwrap().refusals() else {
        panic!()
    };
    assert_eq!(refused_file.class, ResourceClass::PersistentObject as u8);
    assert_eq!(refused_file.outcome.tag, AuditOutcome::TAG_DENIED);
    assert_eq!(refused_file.count, 1);
    assert_eq!(index.apps().len(), 2);
}

#[test]
fn records_without_an_app_or_outside_the_ledger_change_nothing() {
    let mut index = LedgerIndex::new();
    index.apply(&file(0, HOME_FILE, FileAccess::Read, 1, 1), 0, 1);
    let use_of = AuditEvent::new(
        AuditKind::Authorize,
        HolderId(3),
        ResourceRef::object(7),
        Rights::READ,
    );
    index.apply(&bytes_of(&use_of), 0, 1);
    assert!(index.apps().is_empty());
    assert_eq!(index.take_dirty(), 0);
}

#[test]
fn a_summary_round_trips_through_its_block() {
    let mut index = LedgerIndex::new();
    index.apply(&file(SHELL, HOME_FILE, FileAccess::Write, 3, 10), 99, 2);
    index.apply(
        &bytes_of(&net(SHELL, tcp(2, 80), NetAccessPhase::Accepted, 11).into_event()),
        0,
        2,
    );
    for event in lookup(SHELL, b"example.com", [1, 1, 1, 1], 12) {
        index.apply(&event, 0, 2);
    }
    index.apply(&net_refusal(SHELL, tcp(3, 81), 13), 0, 2);
    let summary = *index.app(SHELL).unwrap();
    let mut block = [0u8; LEDGER_APP_BLOCK_BYTES];
    summary.encode(&mut block);
    assert_eq!(AppSummary::decode(&block), Some(summary));
    AppSummary::EMPTY.encode(&mut block);
    assert_eq!(AppSummary::decode(&block), Some(AppSummary::EMPTY));
    block[56] = LEDGER_FILES_PER_APP as u8 + 1;
    assert_eq!(AppSummary::decode(&block), None);
}

#[test]
fn a_header_round_trips_and_junk_is_refused() {
    let header = LedgerHeader {
        segment: 2,
        records: 40,
        apps_rolled: 1,
        app_count: 3,
        head: [7; 32],
    };
    let bytes = header.encode();
    assert_eq!(LedgerHeader::decode(&bytes), Some(header));
    let mut junk = bytes;
    junk[0] = b'X';
    assert_eq!(LedgerHeader::decode(&junk), None);
    let mut junk = bytes;
    junk[40] = LEDGER_MAX_APPS as u8 + 1;
    assert_eq!(LedgerHeader::decode(&junk), None);
}
