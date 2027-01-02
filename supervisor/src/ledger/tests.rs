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

/// #623: the kernel's repeats-lost record, as `OBJECT_SUBOP_REPORT_REPEATS_LOST` writes it:
/// charged to the storage service (`service`), naming no app, no file and no directory.
pub(crate) fn repeats_lost(service: u64, count: u32, t: u64) -> [u8; 64] {
    let mut event = AccessRecord::new(
        HolderId(service),
        0,
        ResourceClass::PersistentObject,
        0,
        Rights::empty(),
        FILE_ACCESS_PHASE_REPEATS_LOST,
    )
    .with_count(count)
    .into_event();
    event.timestamp_ns = t;
    bytes_of(&event)
}

/// #623: a repeats-lost record adds its count to the index's figure and files nothing under
/// any app; the counts add up, saturating; a file record between is filed as ever.
#[test]
fn repeats_lost_are_counted_for_no_app() {
    let mut index = LedgerIndex::new();
    index.apply(&repeats_lost(2, 3, 10), 0, 1);
    assert_eq!(index.repeats_lost, 3);
    assert!(index.apps().is_empty(), "no app is named for them");
    index.apply(&file(SHELL, HOME_FILE, FileAccess::Read, 1, 11), 0, 1);
    index.apply(&repeats_lost(2, 4, 12), 0, 1);
    assert_eq!(index.repeats_lost, 7);
    assert_eq!(index.apps().len(), 1);
    assert_eq!(index.app(SHELL).unwrap().files()[0].count, 1);
    index.repeats_lost = u64::MAX - 1;
    index.apply(&repeats_lost(2, u32::MAX, 13), 0, 1);
    assert_eq!(index.repeats_lost, u64::MAX);
    index.clear();
    assert_eq!(index.repeats_lost, 0);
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
        unfiled: 9,
        repeats_lost: 11,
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
    // Earlier versions are checked below; a version from the future does not open.
    for version in [0, LEDGER_INDEX_VERSION + 1] {
        let mut other = bytes;
        other[8..16].copy_from_slice(&version.to_le_bytes());
        assert_eq!(LedgerHeader::decode(&other), None, "version {version}");
    }
}

/// #478: a spawned program's records make a summary of its own, named, which round-trips
/// through its block; the row's own summary is untouched.
#[test]
fn a_spawned_program_has_its_own_named_summary() {
    use clean_slate_native_abi::spawn::app_with_program;
    let hostile = app_with_program(SHELL, 2);
    let mut index = LedgerIndex::new();
    index.apply(&file(SHELL, HOME_FILE, FileAccess::Write, 1, 10), 0, 1);
    index.apply(&file_refusal(hostile, 0x4E0001, 11), 0, 1);
    index.apply(&file_refusal(hostile, 0x4E0001, 12), 0, 1);
    let shell = index.app(SHELL).unwrap();
    assert!(shell.program_name().is_empty());
    assert!(shell.refusals().is_empty());
    let program = *index.app(hostile).unwrap();
    assert_eq!(program.program_name(), b"hostile");
    let [refusal] = program.refusals() else {
        panic!("{:?}", program.refusals())
    };
    assert_eq!(refusal.count, 2);
    let mut block = [0u8; LEDGER_APP_BLOCK_BYTES];
    program.encode(&mut block);
    assert_eq!(AppSummary::decode(&block), Some(program));
    // A name on a row's block, or one too long, is not a block the index writes.
    let mut named_row = [0u8; LEDGER_APP_BLOCK_BYTES];
    shell.encode(&mut named_row);
    named_row[PROGRAM_NAME_LEN_AT] = 1;
    assert_eq!(AppSummary::decode(&named_row), None);
    block[PROGRAM_NAME_LEN_AT] = PROGRAM_NAME_MAX as u8 + 1;
    assert_eq!(AppSummary::decode(&block), None);
    // A number the program table does not have is kept, unnamed.
    let unknown = AppSummary::for_app(app_with_program(SHELL, 0x7000));
    assert!(unknown.program_name().is_empty());
}

/// A copy of `summary` named `name`, as an index from an image whose program table gave the
/// number that name would hold.
fn renamed(summary: &AppSummary, name: &[u8]) -> AppSummary {
    let mut renamed = *summary;
    renamed.program_name = [0; PROGRAM_NAME_MAX];
    renamed.program_name[..name.len()].copy_from_slice(name);
    renamed.program_name_len = name.len() as u8;
    renamed
}

/// An index whose summary of `program` was named `old` by an earlier image (a refusal of
/// `tcp(1, 1)`), after the program's activity in this one (a refusal of `tcp(1, 2)`).
pub(crate) fn renamed_index(program: u64, old: &[u8]) -> LedgerIndex {
    let mut index = LedgerIndex::new();
    index.apply(&net_refusal(program, tcp(1, 1), 1), 0, 1);
    let earlier = renamed(index.app(program).unwrap(), old);
    index.load_slot(0, earlier);
    index.apply(&net_refusal(program, tcp(1, 2), 2), 0, 2);
    index
}

/// Names the source of `app`'s paste entry `entry` `name`, as an earlier image would have.
pub(crate) fn set_paste_source_name(index: &mut LedgerIndex, app: u64, entry: usize, name: &[u8]) {
    let slot = index.apps().iter().position(|s| s.app == app).unwrap();
    index.apps[slot].pastes[entry].source_name = name_tag(name);
}

/// #525 acceptance: an index holds a summary for program N named `a`; the program table now
/// names N `hostile`. New activity of N is shown under `hostile`, the old stays under `a`.
#[test]
fn a_number_the_table_names_differently_closes_its_summary_and_starts_another() {
    use clean_slate_native_abi::spawn::app_with_program;
    let program = app_with_program(SHELL, 2);
    let (old_file, new_file) = (0x4E0001, 0x4E0002);
    // The earlier image's index, written to its block and read back as the next boot does.
    let mut earlier = LedgerIndex::new();
    earlier.apply(&file_refusal(program, old_file, 10), 0, 1);
    let mut block = [0u8; LEDGER_APP_BLOCK_BYTES];
    renamed(earlier.app(program).unwrap(), b"a").encode(&mut block);
    let mut index = LedgerIndex::new();
    index.load_slot(0, AppSummary::decode(&block).expect("block"));
    index.take_dirty();
    assert_eq!(index.app(program).unwrap().program_name(), b"a");

    index.apply(&file_refusal(program, new_file, 20), 0, 2);
    let live = *index.app(program).expect("the live summary");
    assert_eq!(live.program_name(), b"hostile");
    assert!(!live.is_closed());
    let [refusal] = live.refusals() else {
        panic!("{:?}", live.refusals())
    };
    assert_eq!(refusal.target, new_file);
    let closed: Vec<AppSummary> = index
        .apps()
        .iter()
        .filter(|summary| summary.is_closed())
        .copied()
        .collect();
    let [closed] = closed[..] else {
        panic!("{:?}", index.apps())
    };
    assert_eq!((closed.app, closed.program_name()), (program, &b"a"[..]));
    let [old] = closed.refusals() else {
        panic!("{:?}", closed.refusals())
    };
    assert_eq!((old.target, old.count), (old_file, 1));
    assert!(closed.row().closed && !live.row().closed);
    assert_eq!(index.take_dirty(), 0b11, "both slots are written");
    // More activity goes to the live summary; the closed one takes nothing.
    index.apply(&file_refusal(program, old_file, 30), 0, 2);
    assert_eq!(index.app(program).unwrap().refusals().len(), 2);
    assert_eq!(index.apps().len(), 2);
    // The closed summary round-trips with its mark; a mark on a row's block, or one that is
    // not 0 or 1, is not a block the index writes.
    closed.encode(&mut block);
    assert_eq!(AppSummary::decode(&block), Some(closed));
    block[CLOSED_AT] = 2;
    assert_eq!(AppSummary::decode(&block), None);
    let mut row_block = [0u8; LEDGER_APP_BLOCK_BYTES];
    AppSummary::for_app(SHELL).encode(&mut row_block);
    row_block[CLOSED_AT] = 1;
    assert_eq!(AppSummary::decode(&row_block), None);
}

/// #525: when the table gives a number its old name back, the closed summary of that name is
/// opened again (one summary per number and name), and the one it replaces is closed.
#[test]
fn a_number_given_its_old_name_back_reopens_that_summary() {
    use clean_slate_native_abi::spawn::app_with_program;
    let program = app_with_program(SHELL, 2);
    let mut index = LedgerIndex::new();
    index.apply(&file_refusal(program, 0x4E0001, 10), 0, 1);
    index.apply(&file_refusal(program, 0x4E0002, 11), 0, 1);
    // As an index from an image that named the number `b` after one that named it `hostile`.
    let current = *index.app(program).unwrap();
    let mut hostile = current;
    hostile.closed = true;
    hostile.refusal_count = 1;
    index.load_slot(0, hostile);
    let mut b = renamed(&current, b"b");
    b.refusals[0] = b.refusals[1];
    b.refusal_count = 1;
    index.load_slot(1, b);
    index.apply(&file_refusal(program, 0x4E0003, 12), 0, 2);
    assert_eq!(index.apps().len(), 2, "no third summary");
    let live = index.app(program).unwrap();
    assert_eq!(live.program_name(), b"hostile");
    let targets: Vec<u64> = live.refusals().iter().map(|r| r.target).collect();
    assert_eq!(targets, [0x4E0001, 0x4E0003]);
    let closed = index.apps().iter().find(|s| s.is_closed()).unwrap();
    assert_eq!(closed.program_name(), b"b");
    assert_eq!(closed.refusals()[0].target, 0x4E0002);
}

/// #525: a closed summary rolls off like any other app, the one seen longest ago first.
#[test]
fn a_closed_summary_rolls_off_when_it_is_the_app_seen_longest_ago() {
    use clean_slate_native_abi::spawn::app_with_program;
    let program = app_with_program(SHELL, 2);
    let mut index = LedgerIndex::new();
    index.apply(&file_refusal(program, 0x4E0001, 1), 0, 1);
    let old = renamed(index.app(program).unwrap(), b"a");
    index.load_slot(0, old);
    index.apply(&file_refusal(program, 0x4E0002, 2), 0, 1);
    assert_eq!(index.apps().len(), 2);
    for app in 0..(LEDGER_MAX_APPS - 1) as u64 {
        index.apply(
            &file(0x6000 + app, HOME_FILE, FileAccess::Read, 1, 10 + app),
            0,
            1,
        );
    }
    assert_eq!(index.apps_rolled, 1);
    assert!(index.apps().iter().all(|summary| !summary.is_closed()));
    assert_eq!(index.app(program).unwrap().program_name(), b"hostile");
}

/// The kernel's launch record of a program (as `native_spawn::launch_event` writes it).
pub(crate) fn launch(pid: u64, app: u64) -> [u8; 64] {
    let mut event = AuditEvent::new(
        AuditKind::Grant,
        HolderId::KERNEL,
        ResourceRef::process(pid, 0),
        Rights::empty(),
    )
    .with_subject(HolderId(pid))
    .with_program(clean_slate_native_abi::spawn::app_program(app));
    event.handle = app;
    event.flags = clean_slate_capability::AUDIT_FLAG_LAUNCH;
    bytes_of(&event)
}

/// The kernel's end record of a program (`native_spawn::end_event`).
pub(crate) fn ended(pid: u64, app: u64) -> [u8; 64] {
    let mut event = launch(pid, app);
    event[offset_of!(AuditEvent, kind)] = AuditKind::Revoke as u8;
    event
}

/// #478 M4: a refusal no launch record names is counted unfiled, not lost silently; a
/// record shaped like a launch but unmarked is not one.
#[test]
fn a_programs_refusal_without_its_launch_record_is_counted_unfiled() {
    use clean_slate_native_abi::spawn::app_with_program;
    let hostile = app_with_program(SHELL, 2);
    let mut index = LedgerIndex::new();
    let mut unmarked = launch(9, hostile);
    unmarked[offset_of!(AuditEvent, flags)] = 0;
    index.apply(&unmarked, 0, 1);
    index.apply(
        &denied_use(9, 2, ResourceClass::Console, CapabilityError::InvalidHandle),
        0,
        1,
    );
    assert!(index.apps().is_empty());
    assert_eq!(index.unfiled, 1);
}

/// #478 M4: a program that starts and reaps many short programs cannot push its own entry
/// out: an ended program's entry is freed, a running one's kept.
#[test]
fn ended_programs_free_their_entries_and_a_running_one_stays_filed() {
    use clean_slate_native_abi::spawn::app_with_program;
    let hostile = app_with_program(SHELL, 2);
    let hello = app_with_program(SHELL, 1);
    let mut index = LedgerIndex::new();
    index.apply(&launch(9, hostile), 0, 1);
    for pid in 100..(100 + 4 * LEDGER_PROGRAM_PIDS as u64) {
        index.apply(&launch(pid, hello), 0, 1);
        index.apply(&ended(pid, hello), 0, 1);
    }
    index.apply(
        &denied_use(9, 2, ResourceClass::Console, CapabilityError::InvalidHandle),
        0,
        1,
    );
    assert_eq!(index.app(hostile).unwrap().refusals()[0].count, 1);
    assert_eq!(index.unfiled, 0);
    // After its end, the pid files nothing.
    index.apply(&ended(9, hostile), 0, 1);
    index.apply(
        &denied_use(9, 2, ResourceClass::Console, CapabilityError::InvalidHandle),
        0,
        1,
    );
    assert_eq!(index.unfiled, 1);
}

/// #523: a full program map gives up the entries launched before the latest lost run (their
/// end may have been in it) before an entry launched since, whose program is running.
#[test]
fn a_full_program_map_gives_up_entries_whose_end_may_be_lost_first() {
    use clean_slate_native_abi::spawn::app_with_program;
    let hostile = app_with_program(SHELL, 2);
    let hello = app_with_program(SHELL, 1);
    let mut index = LedgerIndex::new();
    // Programs whose end records went missing in a lost run.
    for pid in 100..(100 + LEDGER_PROGRAM_PIDS as u64) {
        index.apply(&launch(pid, hello), 0, 1);
    }
    index.apply(&bytes_of(&AuditEvent::lost(40, 3)), 0, 1);
    index.apply(&launch(9, hostile), 0, 1);
    // One of them did end after all, and its entry is taken again; then launches find the map
    // full, and each gives up one of the entries whose end may be lost, never the running one.
    let last = 100 + LEDGER_PROGRAM_PIDS as u64 - 1;
    index.apply(&ended(last, hello), 0, 1);
    for pid in 200..(200 + LEDGER_PROGRAM_PIDS as u64 - 2) {
        index.apply(&launch(pid, hello), 0, 1);
    }
    assert!(index.programs.iter().all(|entry| entry.pid != 0), "full");
    index.apply(
        &denied_use(9, 2, ResourceClass::Console, CapabilityError::InvalidHandle),
        0,
        1,
    );
    assert_eq!(index.app(hostile).unwrap().refusals()[0].count, 1);
    assert_eq!(index.unfiled, 0);
}

/// #523 acceptance, through the kernel's ring: one row runs 64 spawn-and-exit cycles between
/// two drains while another row's program starts, is refused something and ends. The second
/// program's refusal is filed under its app, not unfiled; and the ends of the churning row's
/// programs that were running at the last drain still arrive, so no entry is left behind.
#[test]
fn spawn_churn_in_one_row_leaves_another_rows_refusals_filed() {
    use clean_slate_capability::{BoundedAuditLog, Charge, Recorded};
    use clean_slate_native_abi::spawn::{app_row, app_with_program};
    let churning = app_with_program(SHELL, 1);
    let hostile = app_with_program(MONITOR, 2);
    let mut ring = BoundedAuditLog::<256>::new();
    let mut index = LedgerIndex::new();
    let mut since = 1;
    let program = |ring: &mut BoundedAuditLog<256>, pid: u64, app: u64, end: bool| {
        let mut event = AuditEvent::new(
            if end {
                AuditKind::Revoke
            } else {
                AuditKind::Grant
            },
            HolderId::KERNEL,
            ResourceRef::process(pid, 0),
            Rights::empty(),
        )
        .with_subject(HolderId(pid))
        .with_program(clean_slate_native_abi::spawn::app_program(app));
        event.handle = app;
        event.flags = AUDIT_FLAG_LAUNCH;
        let recorded = ring.record_event_as(event, Charge::launch(app_row(app)));
        assert!(matches!(recorded, Recorded::Stored(_)), "{recorded:?}");
    };
    let drain = |ring: &mut BoundedAuditLog<256>, index: &mut LedgerIndex, since: &mut u64| loop {
        let mut page = [AuditEvent::EMPTY; 8];
        let (count, next) = ring.read_from(*since, &mut page);
        for event in &page[..count] {
            index.apply(&bytes_of(event), 0, 1);
        }
        ring.mark_read(next - 1);
        *since = next;
        if count < page.len() {
            return;
        }
    };
    // The churning row's six programs are running when the audit service reads.
    for pid in 100..106 {
        program(&mut ring, pid, churning, false);
    }
    drain(&mut ring, &mut index, &mut since);
    for pid in 100..106 {
        program(&mut ring, pid, churning, true);
    }
    // The other row's program starts, is refused something, and ends.
    program(&mut ring, 900, hostile, false);
    let refused = AuditEvent::new(
        AuditKind::Authorize,
        HolderId(900),
        ResourceRef::object(7),
        Rights::READ,
    )
    .with_result(Err(CapabilityError::InvalidHandle))
    .with_program(2);
    ring.record_event_as(refused, Charge::holder(HolderId(900)));
    program(&mut ring, 900, hostile, true);
    for pid in 1000..1064 {
        program(&mut ring, pid, churning, false);
        program(&mut ring, pid, churning, true);
    }
    drain(&mut ring, &mut index, &mut since);
    assert!(ring.dropped() > 0, "the churn lost records");
    let summary = index.app(hostile).expect("the refused program's summary");
    assert_eq!(summary.refusals()[0].count, 1);
    assert_eq!(index.unfiled, 0);
    assert!(
        index.programs.iter().all(|entry| entry.pid == 0),
        "every program's end arrived: {:?}",
        index.programs
    );
}

pub(crate) fn denied_use(
    pid: u64,
    program: u16,
    class: ResourceClass,
    error: CapabilityError,
) -> [u8; 64] {
    bytes_of(
        &AuditEvent::new(
            AuditKind::Authorize,
            HolderId(pid),
            ResourceRef {
                class,
                id: 0x10007,
                instance_generation: 0,
            },
            Rights::READ,
        )
        .with_result(Err(error))
        .with_program(program),
    )
}

/// #478: a spawned program's capability refusals are filed under the app its launch record
/// named, one entry per class and outcome; a row's own denials stay out of the ledger.
#[test]
fn a_programs_capability_refusals_are_filed_under_its_launch_records_app() {
    use clean_slate_native_abi::spawn::app_with_program;
    let hostile = app_with_program(SHELL, 2);
    let mut index = LedgerIndex::new();
    // Before its launch record, a pid is nobody's.
    index.apply(
        &denied_use(9, 2, ResourceClass::Console, CapabilityError::InvalidHandle),
        0,
        1,
    );
    assert!(index.apps().is_empty());
    index.apply(&launch(9, hostile), 0, 1);
    for _ in 0..3 {
        index.apply(
            &denied_use(9, 2, ResourceClass::Console, CapabilityError::InvalidHandle),
            0,
            1,
        );
    }
    index.apply(
        &denied_use(9, 2, ResourceClass::Ledger, CapabilityError::InvalidHandle),
        0,
        1,
    );
    // A row's process (no program) is not filed.
    index.apply(
        &denied_use(6, 0, ResourceClass::Console, CapabilityError::InvalidHandle),
        0,
        1,
    );
    let summary = *index.app(hostile).expect("the program's summary");
    assert_eq!(summary.program_name(), b"hostile");
    let refusals = summary.refusals();
    assert_eq!(refusals.len(), 2);
    assert!(refusals
        .iter()
        .all(|refusal| refusal.capability && refusal.target == 0));
    assert_eq!(refusals[0].count, 3);
    assert_eq!(refusals[0].class, ResourceClass::Console as u8);
    assert_eq!(index.apps().len(), 1);
    // #504: a summarised record counts every refusal it stands for.
    let mut summarised = denied_use(9, 2, ResourceClass::Console, CapabilityError::InvalidHandle);
    summarised[offset_of!(AuditEvent, flags)] = clean_slate_capability::AUDIT_FLAG_REPEATS;
    summarised[offset_of!(AuditEvent, count)..][..4].copy_from_slice(&250u32.to_le_bytes());
    index.apply(&summarised, 0, 1);
    assert_eq!(index.app(hostile).unwrap().refusals()[0].count, 253);
    // The next boot's pid 9 is another process.
    index.apply(
        &denied_use(9, 2, ResourceClass::Console, CapabilityError::InvalidHandle),
        0,
        2,
    );
    assert_eq!(index.app(hostile).unwrap().refusals()[0].count, 253);
    let mut block = [0u8; LEDGER_APP_BLOCK_BYTES];
    summary.encode(&mut block);
    assert_eq!(AppSummary::decode(&block), Some(summary));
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

/// #478: a version 3 (and, #525, 4, #561, 5, and #573, 6) header holds the unfiled count at
/// 48; a version 1 or 2 header (#507) must leave 48..64 zero, as those versions did, and still
/// decodes with none. #623: a version 7 header holds the repeats lost at 56, which every
/// earlier version leaves zero.
#[test]
fn version_1_to_7_headers_decode_and_others_do_not() {
    let header = LedgerHeader {
        segment: 1,
        records: 3,
        apps_rolled: 0,
        app_count: 1,
        unfiled: 5,
        repeats_lost: 0,
        head: [1; 32],
    };
    let lost = LedgerHeader {
        repeats_lost: 300,
        ..header
    };
    let mut bytes = lost.encode();
    assert_eq!(LedgerHeader::version(&bytes), Some(LEDGER_INDEX_VERSION));
    assert_eq!(LEDGER_INDEX_VERSION, 7);
    assert_eq!(LedgerHeader::decode(&bytes), Some(lost));
    // Before version 7, 56..64 stay zero: a count there is not one that version wrote.
    for version in [LEDGER_INDEX_VERSION_3, LEDGER_INDEX_VERSION_6] {
        bytes[8] = version as u8;
        assert_eq!(LedgerHeader::decode(&bytes), None, "version {version}");
    }
    bytes[56..64].fill(0);
    bytes[8] = LEDGER_INDEX_VERSION as u8;
    assert_eq!(LedgerHeader::decode(&bytes), Some(header));
    // #525, #561, #573: versions 3 to 6 have the same header as version 7, without the count.
    bytes[8] = LEDGER_INDEX_VERSION_6 as u8;
    assert_eq!(LedgerHeader::decode(&bytes), Some(header));
    bytes[8] = LEDGER_INDEX_VERSION_3 as u8;
    assert_eq!(LedgerHeader::version(&bytes), Some(LEDGER_INDEX_VERSION_3));
    assert_eq!(LedgerHeader::decode(&bytes), Some(header));
    // An earlier version with a count where it had zero is not one that version wrote.
    for version in [LEDGER_INDEX_VERSION_1, LEDGER_INDEX_VERSION_2] {
        bytes[8] = version as u8;
        assert_eq!(LedgerHeader::version(&bytes), Some(version));
        assert_eq!(LedgerHeader::decode(&bytes), None, "version {version}");
    }
    bytes[48..56].fill(0);
    let old = LedgerHeader {
        unfiled: 0,
        ..header
    };
    for version in [LEDGER_INDEX_VERSION_1, LEDGER_INDEX_VERSION_2] {
        bytes[8] = version as u8;
        assert_eq!(LedgerHeader::decode(&bytes), Some(old), "version {version}");
    }
    for version in [0, 8] {
        bytes[8] = version;
        assert_eq!(LedgerHeader::version(&bytes), None);
        assert_eq!(LedgerHeader::decode(&bytes), None);
    }
    assert_eq!(ledger_slot_bytes(1), LEDGER_APP_BLOCK_BYTES);
    for version in [2, 3, 4, 5] {
        assert_eq!(
            ledger_slot_bytes(version),
            LEDGER_APP_BLOCK_BYTES + LEDGER_PASTE_BLOCK_BYTES
        );
    }
    // #573: the file names block after the pastes; #623: version 7's slots are version 6's.
    for version in [6, 7] {
        assert_eq!(
            ledger_slot_bytes(version),
            LEDGER_APP_BLOCK_BYTES + LEDGER_PASTE_BLOCK_BYTES + LEDGER_FILE_NAMES_BLOCK_BYTES
        );
    }
}

/// #525 review NIT-2: a paste entry's name tag always has bit 0 set; a block with a tag that
/// does not, or with a tag on a row's source, is not one the index writes.
#[test]
fn a_paste_entry_with_a_tag_the_index_never_writes_is_refused() {
    use clean_slate_native_abi::spawn::app_with_program;
    let program = app_with_program(SHELL, 2);
    let mut index = LedgerIndex::new();
    index.apply(&paste(program, TERMINAL, 12, 10), 0, 1);
    let summary = *index.app(TERMINAL).unwrap();
    let mut pastes = [0u8; LEDGER_PASTE_BLOCK_BYTES];
    summary.encode_pastes(&mut pastes);
    let tag_at = PASTES_AT + 24;
    assert_eq!(get(&pastes, tag_at), name_tag(b"hostile"));
    let mut back = AppSummary::for_app(TERMINAL);
    assert!(back.decode_pastes(&pastes));
    let mut even = pastes;
    put(&mut even, tag_at, name_tag(b"hostile") & !1);
    assert!(!back.decode_pastes(&even));
    let mut on_a_row = pastes;
    put(&mut on_a_row, PASTES_AT, SHELL);
    assert!(!back.decode_pastes(&on_a_row));
}

// --- installed programs' names (#561) ---

/// The records the kernel writes when the shell `actor` installs (or removes) `name` as
/// `program`: the head and the name records (`clean_slate_native_abi::apps::app_audit_words`).
pub(crate) fn app_records(
    actor: u64,
    row: u64,
    name: &[u8],
    program: u16,
    removed: bool,
) -> Vec<[u8; 64]> {
    use clean_slate_native_abi::apps::{app_audit_words, InstallRecord};
    let record =
        InstallRecord::new(name, program, [1, 0, 0], 1 << 1, 1 << 1, 64, [0xC5; 32]).unwrap();
    let (words, count) = app_audit_words(&record, removed);
    words[..count]
        .iter()
        .map(|&(phase, resource, detail, count)| {
            let mut event = AccessRecord::new(
                HolderId(actor),
                row,
                ResourceClass::PersistentObject,
                resource,
                Rights::WRITE,
                phase,
            )
            .with_detail(detail)
            .with_count(count)
            .into_event();
            // In their own ring lane, as the kernel writes them (#561 review M3).
            event.flags = clean_slate_capability::AUDIT_FLAG_INSTALL;
            bytes_of(&event)
        })
        .collect()
}

/// #561: an installed program's summary goes by the name its install record gave, also one
/// that began before the name was learned; nothing of the install is filed as a file access.
#[test]
fn an_installed_program_is_named_from_its_install_record() {
    use clean_slate_native_abi::spawn::app_with_program;
    let greeter = app_with_program(SHELL, 0x8000);
    let mut index = LedgerIndex::new();
    // Activity before the install record was read (a chain that lost it, say): no name.
    index.apply(&net_refusal(greeter, tcp(9, 1), 1), 0, 1);
    assert_eq!(index.app(greeter).unwrap().program_name(), b"");
    for event in app_records(12, SHELL, b"greeter", 0x8000, false) {
        index.apply(&event, 0, 1);
    }
    assert_eq!(
        index.installed_names().name_of(0x8000),
        Some(&b"greeter"[..])
    );
    assert!(index.take_names_dirty());
    let summary = index.app(greeter).unwrap();
    assert_eq!(summary.program_name(), b"greeter");
    assert!(!summary.is_closed());
    // The install's records are no file of the shell's.
    assert!(index.app(SHELL).is_none());
    // Later activity goes to the same summary, and a new row's summary is named at once.
    index.apply(&net_refusal(greeter, tcp(9, 2), 2), 0, 1);
    assert_eq!(index.app(greeter).unwrap().refusals().len(), 2);
    let under_monitor = app_with_program(MONITOR, 0x8000);
    index.apply(&net_refusal(under_monitor, tcp(9, 3), 3), 0, 1);
    assert_eq!(index.app(under_monitor).unwrap().program_name(), b"greeter");
    assert_eq!(index.apps().iter().filter(|s| s.is_closed()).count(), 0);
}

/// #561: a name is learned only whole, in order, from one actor, and only when it is an
/// installable name no built-in has; anything else names nothing.
#[test]
fn a_cut_forged_or_reserved_name_names_nothing() {
    let learned = |events: &[[u8; 64]]| {
        let mut index = LedgerIndex::new();
        for event in events {
            index.apply(event, 0, 1);
        }
        index.installed_names().name_of(0x8001).map(<[u8]>::to_vec)
    };
    let long = b"a-name-of-twenty-six-bytes";
    let records = app_records(12, SHELL, long, 0x8001, false);
    assert_eq!(records.len(), 3);
    assert_eq!(learned(&records), Some(long.to_vec()));
    // The second part lost: another record in between ends it.
    let mut cut = records.clone();
    cut.insert(2, file(SHELL, HOME_FILE, FileAccess::Read, 1, 0));
    assert_eq!(learned(&cut), None);
    // A part out of order, or from another actor.
    let mut swapped = records.clone();
    swapped.swap(1, 2);
    assert_eq!(learned(&swapped), None);
    let mut other_actor = records.clone();
    other_actor[2] = app_records(13, SHELL, long, 0x8001, false)[2];
    assert_eq!(learned(&other_actor), None);
    // A built-in's name, in any case, in records written past the kernel's checks.
    let mut forged = app_records(12, SHELL, b"Hellx", 0x8001, false);
    forged[1][offset_of!(AuditEvent, resource_id) + 4] = b'o';
    assert_eq!(learned(&forged), None);
}

/// #561: a removal marks the program removed; the name installed again under a new number
/// names the new program, and the old summary keeps its own name; a record naming a number
/// otherwise closes the summary under the old name, as #525 does for a renamed program.
#[test]
fn removals_reinstalls_and_renamed_numbers() {
    use clean_slate_native_abi::spawn::app_with_program;
    let first = app_with_program(SHELL, 0x8000);
    let second = app_with_program(SHELL, 0x8001);
    let mut index = LedgerIndex::new();
    let apply = |index: &mut LedgerIndex, events: Vec<[u8; 64]>| {
        for event in events {
            index.apply(&event, 0, 1);
        }
    };
    apply(
        &mut index,
        app_records(12, SHELL, b"greeter", 0x8000, false),
    );
    index.apply(&net_refusal(first, tcp(9, 1), 1), 0, 1);
    apply(&mut index, app_records(12, SHELL, b"greeter", 0x8000, true));
    assert!(index.installed_names().is_removed(0x8000));
    apply(
        &mut index,
        app_records(12, SHELL, b"greeter", 0x8001, false),
    );
    index.apply(&net_refusal(second, tcp(9, 2), 2), 0, 1);
    assert_eq!(index.app(first).unwrap().program_name(), b"greeter");
    assert_eq!(index.app(second).unwrap().program_name(), b"greeter");
    assert_ne!(first, second, "the ids tell them apart");

    apply(
        &mut index,
        app_records(12, SHELL, b"renamed", 0x8001, false),
    );
    assert!(index.app(second).is_none(), "closed under the old name");
    index.apply(&net_refusal(second, tcp(9, 3), 3), 0, 1);
    assert_eq!(index.app(second).unwrap().program_name(), b"renamed");
    let closed = index.apps().iter().find(|s| s.is_closed()).unwrap();
    assert_eq!(
        (closed.app, closed.program_name()),
        (second, &b"greeter"[..])
    );
}

/// #573: the file names block round-trips, and a block no summary writes is refused.
#[test]
fn the_file_names_block_round_trips_and_malformed_ones_are_refused() {
    let mut index = LedgerIndex::new();
    index.apply(&file(SHELL, HOME_FILE, FileAccess::Read, 1, 10), 0, 1);
    index.apply(&file(SHELL, HOME_FILE + 1, FileAccess::Read, 1, 11), 0, 1);
    let mut summary = *index.app(SHELL).unwrap();
    summary.files[0].known = KnownName::new(b"Untitled", KnownFolder::Documents);
    let mut block = [0u8; LEDGER_FILE_NAMES_BLOCK_BYTES];
    summary.encode_file_names(&mut block);
    let mut back = summary;
    for file in &mut back.files {
        file.known = KnownName::NONE;
    }
    assert!(back.decode_file_names(&block));
    assert_eq!(back, summary);
    let mut cases = Vec::new();
    let mut bad = block;
    bad[0] = 29; // longer than a row carries
    cases.push(bad);
    let mut bad = block;
    bad[1] = 3; // no such folder
    cases.push(bad);
    let mut bad = block;
    bad[2] = 1;
    cases.push(bad);
    let mut bad = block;
    bad[4 + 8] = b'x'; // past the name
    cases.push(bad);
    let mut bad = block;
    bad[32 + 1] = 1; // a folder with no name
    cases.push(bad);
    let mut bad = block;
    bad[2 * 32] = 1; // a name for an entry the summary does not have
    cases.push(bad);
    for (index, bytes) in cases.iter().enumerate() {
        let mut copy = summary;
        assert!(!copy.decode_file_names(bytes), "case {index}");
        assert_eq!(copy, summary, "case {index}: nothing changed");
    }
}

/// #573: a full file list gives up a file known gone before a live one, the gone one seen
/// longest ago first; a list with none gone gives up the one seen longest ago, as before. The
/// gone and cut marks survive the names block.
#[test]
fn a_full_file_list_gives_up_gone_files_first() {
    let mut index = LedgerIndex::new();
    for n in 0..LEDGER_FILES_PER_APP as u64 {
        index.apply(
            &file(SHELL, HOME_FILE + n, FileAccess::Read, 1, 10 + n),
            0,
            1,
        );
    }
    // Files 5 and 9 are known gone; file 0 is the one seen longest ago.
    {
        let summary = index.slot_mut(0);
        summary.files[5].known.gone = true;
        summary.files[9].known.gone = true;
    }
    index.apply(
        &file(SHELL, HOME_FILE + 100, FileAccess::Read, 1, 100),
        0,
        1,
    );
    let objects = |index: &LedgerIndex| -> Vec<u64> {
        index
            .app(SHELL)
            .unwrap()
            .files()
            .iter()
            .map(|f| f.object)
            .collect()
    };
    assert!(
        !objects(&index).contains(&(HOME_FILE + 5)),
        "the older gone file"
    );
    assert!(objects(&index).contains(&HOME_FILE), "the live file stays");
    index.apply(
        &file(SHELL, HOME_FILE + 101, FileAccess::Read, 1, 101),
        0,
        1,
    );
    assert!(!objects(&index).contains(&(HOME_FILE + 9)));
    index.apply(
        &file(SHELL, HOME_FILE + 102, FileAccess::Read, 1, 102),
        0,
        1,
    );
    assert!(!objects(&index).contains(&HOME_FILE), "then the oldest");
    assert_eq!(index.app(SHELL).unwrap().files_rolled, 3);

    let mut summary = *index.app(SHELL).unwrap();
    summary.files[0].known = KnownName::new(&[b'n'; 40], KnownFolder::Documents);
    summary.files[1].known.gone = true;
    assert!(summary.files[0].known.cut);
    let mut block = [0u8; LEDGER_FILE_NAMES_BLOCK_BYTES];
    summary.encode_file_names(&mut block);
    let mut back = summary;
    for file in &mut back.files {
        file.known = KnownName::NONE;
    }
    assert!(back.decode_file_names(&block));
    assert_eq!(back, summary);
    let mut bad = block;
    bad[32 + 1] = 0b1000; // cut, with no name
    assert!(!back.decode_file_names(&bad));
    let mut bad = block;
    bad[1] = 0b1_0000; // an unknown bit
    assert!(!back.decode_file_names(&bad));
}

/// #573 review N3: among gone files, one the app created itself goes before one it only
/// deleted, though the deleted one was seen longer ago: the record that the app deleted a file
/// it did not make stays.
#[test]
fn a_gone_file_the_app_made_goes_before_one_it_deleted() {
    let mut index = LedgerIndex::new();
    // File 0: deleted by the app, seen first. File 1: created by the app (a save's object).
    index.apply(&file(SHELL, HOME_FILE, FileAccess::Delete, 1, 10), 0, 1);
    index.apply(&file(SHELL, HOME_FILE + 1, FileAccess::Create, 1, 11), 0, 1);
    for n in 2..LEDGER_FILES_PER_APP as u64 {
        index.apply(
            &file(SHELL, HOME_FILE + n, FileAccess::Read, 1, 10 + n),
            0,
            1,
        );
    }
    {
        let summary = index.slot_mut(0);
        summary.files[0].known.gone = true;
        summary.files[1].known.gone = true;
    }
    index.apply(
        &file(SHELL, HOME_FILE + 100, FileAccess::Read, 1, 100),
        0,
        1,
    );
    let objects: Vec<u64> = index
        .app(SHELL)
        .unwrap()
        .files()
        .iter()
        .map(|f| f.object)
        .collect();
    assert!(
        !objects.contains(&(HOME_FILE + 1)),
        "the app's own gone file goes"
    );
    assert!(
        objects.contains(&HOME_FILE),
        "the deletion of a file it did not make stays"
    );
}

/// #828: each `cp` or `>` over a file in home makes a new object and deletes the old one. The
/// deleted ones make room, so a file that the shell only read stays in its list; they keep no name.
#[test]
fn files_replaced_through_home_do_not_push_a_live_file_off() {
    const LIVE: u64 = HOME_FILE;
    let mut index = LedgerIndex::new();
    index.apply(&file(SHELL, LIVE, FileAccess::Read, 1, 10), 0, 1);
    let saves = 3 * LEDGER_FILES_PER_APP as u64;
    for n in 1..=saves {
        for (object, mode) in [
            (LIVE + n, FileAccess::Create),
            (LIVE + n, FileAccess::Write),
            (LIVE + n, FileAccess::Rename),
            (LIVE + n - 1, FileAccess::Delete),
        ] {
            // The first one replaces nothing.
            if object != LIVE {
                index.apply(&file(SHELL, object, mode, 1, 10 + n), 0, 1);
            }
        }
    }
    let shell = index.app(SHELL).unwrap();
    let entry = |object| shell.files().iter().find(|entry| entry.object == object);
    assert!(entry(LIVE).is_some_and(|entry| !entry.known.gone), "live");
    assert!(entry(LIVE + saves).is_some_and(|entry| !entry.known.gone));
    let gone = shell.files().iter().filter(|entry| entry.known.gone);
    assert_eq!(gone.clone().count(), LEDGER_FILES_PER_APP - 2);
    assert!(gone.clone().all(|entry| entry.known.is_none()), "no name");
    assert!(shell.files_rolled > 0);
    // The marks are in the index on disk.
    let mut block = [0u8; LEDGER_FILE_NAMES_BLOCK_BYTES];
    shell.encode_file_names(&mut block);
    let mut back = *shell;
    back.files
        .iter_mut()
        .for_each(|entry| entry.known = KnownName::NONE);
    assert!(back.decode_file_names(&block));
    assert_eq!(&back, shell);
}

/// #828: the record that the app deleted a file it did not make stays in a full list as long as any
/// other: until as many newer files as the list holds have pushed it off.
#[test]
fn the_deletion_of_a_file_the_app_did_not_make_stays_as_long_as_any_record() {
    const FILES: u64 = LEDGER_FILES_PER_APP as u64;
    let mut index = LedgerIndex::new();
    for n in 0..FILES {
        index.apply(
            &file(SHELL, HOME_FILE + n, FileAccess::Read, 1, 10 + n),
            0,
            1,
        );
    }
    index.apply(&file(SHELL, HOME_FILE, FileAccess::Delete, 1, 100), 0, 1);
    for n in 1..=FILES {
        let made = file(SHELL, HOME_FILE + 100 + n, FileAccess::Create, 1, 100 + n);
        index.apply(&made, 0, 1);
        let files = index.app(SHELL).unwrap().files();
        let kept = files.iter().any(|entry| entry.object == HOME_FILE);
        assert_eq!(kept, n < FILES, "after {n} new files");
    }
}

/// #828: a removal that was recorded and came to nothing is no end: a later access clears the
/// mark. Through an app's own folder a removal marks nothing: the walk of that folder does.
#[test]
fn a_file_used_after_its_removal_is_not_gone() {
    use clean_slate_native_abi::apps::APPS_DIRECTORY_ID;
    use clean_slate_native_abi::directory::{DOCUMENTS_DIRECTORY_ID, HOME_DIRECTORY_ID};
    for (directory, marked) in [
        (HOME_DIRECTORY_ID, true),
        (DOCUMENTS_DIRECTORY_ID, false),
        (APPS_DIRECTORY_ID, false),
    ] {
        let mut index = LedgerIndex::new();
        for (mode, gone) in [
            (FileAccess::Create, false),
            (FileAccess::Delete, marked),
            (FileAccess::Read, false),
        ] {
            let mut event = AccessRecord::new(
                HolderId(12),
                SHELL,
                ResourceClass::PersistentObject,
                HOME_FILE,
                Rights::READ,
                mode.as_u8(),
            )
            .with_detail(directory)
            .into_event();
            event.timestamp_ns = 10;
            index.apply(&bytes_of(&event), 0, 1);
            let entry = index.app(SHELL).unwrap().files()[0];
            assert_eq!(entry.known.gone, gone, "{directory:#x} {mode:?}");
        }
    }
}

/// #624: clearing one app's kept names clears them in each of its summaries, the closed one
/// too, and no other app's; a live file's name and a gone file's modes, count and times stay;
/// only the changed slots are dirty.
#[test]
fn clearing_an_apps_kept_names_reaches_its_closed_summary_and_no_other_app() {
    use clean_slate_native_abi::spawn::app_with_program;
    let program = app_with_program(SHELL, 2);
    let mut index = renamed_index(program, b"a");
    index.apply(&file(program, HOME_FILE, FileAccess::Write, 3, 20), 0, 2);
    index.apply(&file(MONITOR, HOME_FILE + 1, FileAccess::Read, 1, 21), 0, 2);
    let gone = KnownName {
        gone: true,
        ..KnownName::new(b"diary", KnownFolder::Documents)
    };
    // The closed summary (slot 0) and the live one each get a gone named file; the monitor too.
    index.apps[0].files[0] = FileEntry {
        object: HOME_FILE + 7,
        known: gone,
        ..FileEntry::default()
    };
    index.apps[0].file_count = 1;
    for slot in 1..index.app_count {
        let count = index.apps[slot].file_count;
        for file in &mut index.apps[slot].files[..count] {
            file.known = gone;
        }
    }
    let live = index.app(program).unwrap().files()[0];
    index.take_dirty();
    assert!(index.apps[0].is_closed());

    assert_eq!(index.clear_kept_names(Some(program), None), 2);
    let monitor_slot = index.apps().iter().position(|s| s.app == MONITOR).unwrap();
    assert_eq!(
        index.take_dirty(),
        ((1u32 << index.app_count) - 1) & !(1 << monitor_slot)
    );
    for summary in index.apps().iter().filter(|s| s.app == program) {
        for file in summary.files() {
            assert!(file.known.is_none() && file.known.gone, "{file:?}");
        }
    }
    let after = index.app(program).unwrap().files()[0];
    assert_eq!(
        (
            after.object,
            after.modes,
            after.count,
            after.first,
            after.last
        ),
        (live.object, live.modes, live.count, live.first, live.last)
    );
    assert_eq!(
        index.app(MONITOR).unwrap().files()[0].known.name(),
        b"diary"
    );
    // A live file's name is the store's: not cleared.
    index.apps[monitor_slot].files[0].known.gone = false;
    assert_eq!(index.clear_kept_names(None, None), 0);
    assert_eq!(index.take_dirty(), 0);
}
