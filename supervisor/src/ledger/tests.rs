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

// ---- pastes (#507) ----

pub(crate) const DOCUMENTS: u64 = 0x5305;
pub(crate) const TERMINAL: u64 = 0x5306;

/// A paste of `bytes` from `source` (pid 7) into `destination` (pid 9), as the kernel writes it.
pub(crate) fn paste(source: u64, destination: u64, bytes: u32, t: u64) -> [u8; 64] {
    let mut event = AccessRecord::paste(HolderId(9), destination, 7, source, bytes).into_event();
    event.timestamp_ns = t;
    bytes_of(&event)
}

#[test]
fn pastes_are_summed_per_source_app_under_the_destination() {
    let mut index = LedgerIndex::new();
    index.apply(&paste(DOCUMENTS, TERMINAL, 12, 10), 0, 1);
    index.apply(&paste(DOCUMENTS, TERMINAL, 30, 11), 5_000, 2);
    index.apply(&paste(SHELL, TERMINAL, 4, 12), 0, 2);
    index.apply(&paste(TERMINAL, DOCUMENTS, 8, 13), 0, 2);
    let terminal = index.app(TERMINAL).expect("the destination's summary");
    assert!(terminal.files().is_empty() && terminal.destinations().is_empty());
    let [from_documents, from_shell] = terminal.pastes() else {
        panic!("{:?}", terminal.pastes())
    };
    assert_eq!(from_documents.source, DOCUMENTS);
    assert_eq!((from_documents.count, from_documents.bytes), (2, 42));
    assert_eq!(
        (from_documents.first.boot, from_documents.last.boot),
        (1, 2)
    );
    assert_eq!(from_documents.last.wall_ns, 5_000);
    assert_eq!((from_shell.source, from_shell.count), (SHELL, 1));
    let row = from_documents.row();
    assert_eq!((row.source, row.count, row.bytes), (DOCUMENTS, 2, 42));
    // The source's own summary only holds what it received.
    assert_eq!(index.app(DOCUMENTS).unwrap().pastes()[0].source, TERMINAL);
}

#[test]
fn a_paste_without_an_app_or_another_graphics_record_changes_nothing() {
    let mut index = LedgerIndex::new();
    index.apply(&paste(DOCUMENTS, 0, 12, 10), 0, 1);
    let mut other = AccessRecord::paste(HolderId(9), TERMINAL, 7, DOCUMENTS, 3);
    other.phase = 2;
    index.apply(&bytes_of(&other.into_event()), 0, 1);
    assert!(index.apps().is_empty());
    // A paste from an app with none is kept, under source 0.
    index.apply(&paste(0, TERMINAL, 5, 11), 0, 1);
    assert_eq!(index.app(TERMINAL).unwrap().pastes()[0].source, 0);
}

#[test]
fn pastes_roll_off_the_source_seen_longest_ago() {
    let mut index = LedgerIndex::new();
    for source in 0..LEDGER_PASTES_PER_APP as u64 + 2 {
        index.apply(&paste(0x6000 + source, TERMINAL, 1, 10 + source), 0, 1);
    }
    let terminal = index.app(TERMINAL).unwrap();
    assert_eq!(terminal.pastes().len(), LEDGER_PASTES_PER_APP);
    assert_eq!(terminal.pastes_rolled, 2);
    assert!(terminal.pastes().iter().all(|p| p.source >= 0x6002));
}

#[test]
fn a_paste_block_round_trips_and_junk_is_refused() {
    let mut index = LedgerIndex::new();
    index.apply(&paste(DOCUMENTS, TERMINAL, 12, 10), 7, 1);
    index.apply(&paste(SHELL, TERMINAL, 16_384, 11), 0, 1);
    index.apply(&file(TERMINAL, HOME_FILE, FileAccess::Read, 1, 12), 0, 1);
    let summary = *index.app(TERMINAL).unwrap();
    let mut block = [0u8; LEDGER_APP_BLOCK_BYTES];
    summary.encode(&mut block);
    let mut pastes = [0u8; LEDGER_PASTE_BLOCK_BYTES];
    summary.encode_pastes(&mut pastes);
    // The app block is the version 1 block: pastes live only in their own block.
    let mut back = AppSummary::decode(&block).unwrap();
    assert!(back.pastes().is_empty());
    assert!(back.decode_pastes(&pastes));
    assert_eq!(back, summary);
    let mut junk = pastes;
    junk[0] = LEDGER_PASTES_PER_APP as u8 + 1;
    assert!(!back.decode_pastes(&junk));
    // An empty slot holds no pastes.
    let mut empty = AppSummary::EMPTY;
    assert!(!empty.decode_pastes(&pastes));
}

#[test]
fn version_1_and_2_headers_decode_and_others_do_not() {
    let header = LedgerHeader {
        segment: 1,
        records: 3,
        apps_rolled: 0,
        app_count: 1,
        head: [1; 32],
    };
    let mut bytes = header.encode();
    assert_eq!(LedgerHeader::version(&bytes), Some(LEDGER_INDEX_VERSION));
    bytes[8] = 1;
    assert_eq!(LedgerHeader::version(&bytes), Some(LEDGER_INDEX_VERSION_1));
    assert_eq!(LedgerHeader::decode(&bytes), Some(header));
    bytes[8] = 3;
    assert_eq!(LedgerHeader::version(&bytes), None);
    assert_eq!(LedgerHeader::decode(&bytes), None);
    assert_eq!(ledger_slot_bytes(1), LEDGER_APP_BLOCK_BYTES);
    assert_eq!(
        ledger_slot_bytes(2),
        LEDGER_APP_BLOCK_BYTES + LEDGER_PASTE_BLOCK_BYTES
    );
}
