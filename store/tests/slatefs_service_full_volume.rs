//! #717 through the storage service (#550 slice 1): on a full volume, every kernel
//! session-end notice for a session holding temporaries at the limit becomes acknowledgeable
//! with the service's normal idle housekeeping, and the same with 48 sessions (the kernel's
//! table of pending ends). The reserve on these 16 MiB volumes is 64 pages (1/64 of the
//! volume): the measured case, not the full reserve (64 MiB and up). The coordinator-level tests
//! are `slatefs_full_volume_end.rs`.
//!
//! #723 through the service: what a client's `Remove` is answered on such a volume, and when
//! a refused or an unanswered one may be sent again.

mod slatefs_testkit;

use std::collections::BTreeMap;

use clean_slate_block::fault_device::{CrashStep, FailedFlush, FaultConfig, FaultDevice};
use clean_slate_block::{BlockIoError, BlockTransportError};
use clean_slate_native_abi::storage_v2::{
    V2Completion, V2Header, V2Op, V2Record, V2Status, V2_COMPLETION_BYTES, V2_MAX_DATA_BYTES,
    V2_MAX_SLICE_BYTES,
};
use clean_slate_store::slatefs::{
    abandonment_reserve, check_orphan_records, check_volume_namespace, commit_objects, format,
    CoordinatorFaults, DatasetClass, MountOptions, ObjectFaults, ObjectInfo, ObjectKind, Scope,
    SessionEndSpace, SessionId, Volume, MAX_IO_BYTES, MAX_PAYLOAD_PAGES, MAX_SESSIONS,
    MAX_TEMPORARIES, PAGE_SIZE, RESERVE_FULL_VOLUME_PAGES,
};
use clean_slate_store::slatefs_service::{
    service_format_request, Attested, CapabilityScopes, NoAliases, Notice, ServiceNames,
    SessionEnd, SlateService, V2Request, MAX_READER_SESSIONS,
};
use slatefs_testkit::{check_scrub, Disk, UUID};

/// 16 MiB.
const DISK: Disk = Disk::new(512, 512, 4096);
const CAP: u64 = 0x5550_0717;
/// The filler's kernel session.
const FILLER: u64 = 2;

struct Fixture {
    device: FaultDevice,
    home: ObjectInfo,
    scope: Scope,
}

fn provision() -> Fixture {
    provision_on(&DISK)
}

fn provision_on(disk: &Disk) -> Fixture {
    let mut device = disk.device(FaultConfig::default());
    let request = service_format_request(512, disk.pages, UUID);
    format(&mut device, &request).unwrap();
    let mut volume = Volume::mount(device.clone(), MountOptions::default()).unwrap();
    let (home, _) = commit_objects(&mut volume, &ServiceNames, |w| {
        let root = w.create_dataset(DatasetClass::User, 1)?;
        let scope = Scope::dataset(root.dataset);
        w.create(&scope, root.id, b"home", ObjectKind::Folder, None)
    })
    .unwrap();
    drop(volume);
    let scope = Scope::folder(home.dataset, home.id, home.epoch);
    Fixture {
        device,
        home,
        scope,
    }
}

struct Scopes(BTreeMap<u64, Scope>);

impl CapabilityScopes for Scopes {
    fn scope(&mut self, capability: u64, _: u64, _: u64, _: u64) -> Option<Scope> {
        self.0.get(&capability).copied()
    }
}

type Service = SlateService<FaultDevice, Scopes>;

fn start(fixture: &Fixture) -> Service {
    let scopes = Scopes(BTreeMap::from([(CAP, fixture.scope)]));
    let mut service = SlateService::start(fixture.device.clone(), None, scopes);
    let notices = service.take_notices();
    assert!(service.is_serving(), "{notices:?}");
    service
}

fn holder(session: u64) -> u64 {
    1_000 + session
}

fn call(
    service: &mut Service,
    session: u64,
    header: V2Header,
    input: &[u8],
) -> (V2Status, Vec<u8>) {
    let (completion, output) = answer(service, session, header, input);
    // A refusal with generation 0 left the sequence unused.
    if completion.generation == 0 && completion.status != V2Status::Ok {
        UNUSED.with(|unused| unused.set(true));
    }
    (completion.status, output)
}

/// One request's completion and output.
fn answer(
    service: &mut Service,
    session: u64,
    header: V2Header,
    input: &[u8],
) -> (V2Completion, Vec<u8>) {
    let attested = Attested {
        holder: holder(session),
        session,
        capability: CAP,
        rights: 0,
        capacity: V2_MAX_SLICE_BYTES as u64,
        epoch: 0,
    };
    let mut header = header;
    header.input_len = input.len() as u64;
    header.validate().expect("a header the kernel forwards");
    let mut out = vec![0u8; V2_MAX_SLICE_BYTES];
    let written = service.serve(&V2Request { header, attested }, input, &mut out);
    let completion = V2Completion::decode(&out[..written]).unwrap();
    (completion, out[V2_COMPLETION_BYTES..written].to_vec())
}

thread_local! {
    /// Set by `call` when the last refusal left its sequence unused.
    static UNUSED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Whether a refusal since the last call left its sequence unused (and clears it).
fn sequence_unused() -> bool {
    UNUSED.with(|unused| unused.replace(false))
}

fn in_home(op: V2Op, sequence: u64, home: &ObjectInfo) -> V2Header {
    V2Header {
        sequence,
        object_id: home.id,
        epoch: home.epoch,
        ..V2Header::new(op)
    }
}

fn handle(output: &[u8]) -> (u64, u64) {
    let record = V2Record::decode(output).expect("a record").0;
    (record.id, record.epoch)
}

fn write_at(
    service: &mut Service,
    session: u64,
    sequence: u64,
    file: (u64, u64),
    offset: u64,
    data: &[u8],
) -> V2Status {
    let header = V2Header {
        sequence,
        object_id: file.0,
        epoch: file.1,
        arg: offset,
        ..V2Header::new(V2Op::WriteAt)
    };
    call(service, session, header, data).0
}

/// `sessions` sessions (numbers 100 and up) each holding 16 temporaries of `bytes` bytes,
/// then a filler written until a write is refused for space and empty files created until a
/// create is refused too.
fn fill(service: &mut Service, home: &ObjectInfo, sessions: u64, bytes: usize) -> Vec<u64> {
    let holders: Vec<u64> = (100..100 + sessions).collect();
    for session in &holders {
        let mut sequence = 0;
        for _ in 0..16 {
            sequence += 1;
            let (status, output) = call(
                service,
                *session,
                in_home(V2Op::CreateTemporary, sequence, home),
                &[],
            );
            assert_eq!(status, V2Status::Ok);
            if bytes > 0 {
                sequence += 1;
                let wrote = write_at(
                    service,
                    *session,
                    sequence,
                    handle(&output),
                    0,
                    &vec![3; bytes],
                );
                assert_eq!(wrote, V2Status::Ok);
            }
        }
    }
    let (status, output) = call(
        service,
        FILLER,
        in_home(V2Op::CreateFile, 1, home),
        b"filler",
    );
    assert_eq!(status, V2Status::Ok);
    let filler = handle(&output);
    let mut sequence = 1;
    let mut offset = 0;
    let chunk = vec![7u8; V2_MAX_DATA_BYTES];
    loop {
        sequence += 1;
        match write_at(service, FILLER, sequence, filler, offset, &chunk) {
            V2Status::Ok => offset += V2_MAX_DATA_BYTES as u64,
            V2Status::NoSpace => {
                if sequence_unused() {
                    sequence -= 1;
                }
                break;
            }
            other => panic!("filling: {other:?}"),
        }
    }
    let mut created = 0;
    sequence_unused();
    loop {
        sequence += 1;
        let name = format!("c{created}");
        match call(
            service,
            FILLER,
            in_home(V2Op::CreateFile, sequence, home),
            name.as_bytes(),
        )
        .0
        {
            V2Status::Ok => created += 1,
            V2Status::NoSpace => break,
            other => panic!("creating: {other:?}"),
        }
        assert!(created < 10_000);
    }
    holders
}

/// Presents every end, then runs idle steps until the service has nothing more to do now;
/// returns the acknowledgeable ends (sorted) and the idle steps it took.
fn end_all(service: &mut Service, holders: &[u64]) -> (Vec<SessionEnd>, usize) {
    for session in holders {
        service.session_ended(holder(*session), *session);
    }
    let mut steps = 0;
    while service.idle() {
        steps += 1;
        assert!(steps < 10_000, "the idle loop does not settle");
    }
    let mut acknowledged = service.take_acknowledgeable();
    acknowledged.sort_by_key(|end| end.session);
    (acknowledged, steps)
}

fn expected(holders: &[u64]) -> Vec<SessionEnd> {
    holders
        .iter()
        .map(|session| SessionEnd {
            holder: holder(*session),
            session: *session,
        })
        .collect()
}

#[test]
fn on_a_full_volume_every_session_end_notice_becomes_acknowledgeable() {
    let fixture = provision();
    let mut service = start(&fixture);
    let holders = fill(&mut service, &fixture.home, 4, 8192);
    // The ends are presented as the notices arrive: with the reserve none waits.
    for session in &holders {
        service.session_ended(holder(*session), *session);
    }
    assert_eq!(service.ended_sessions().1, 0, "an end was refused");
    let (acknowledged, steps) = end_all(&mut service, &[]);
    assert_eq!(acknowledged, expected(&holders));
    assert_eq!(service.ended_sessions(), (0, 0));
    eprintln!("4 ends through the service (MEASURED, 16 MiB): {steps} idle steps");
    // Space came back: a client create succeeds again.
    let (status, _) = call(
        &mut service,
        9,
        in_home(V2Op::CreateFile, 1, &fixture.home),
        b"after",
    );
    assert_eq!(status, V2Status::Ok);
}

#[test]
fn negative_control_without_the_reserve_ends_wait_on_a_full_volume() {
    let fixture = provision();
    let mut service = start(&fixture);
    service
        .coordinator_mut()
        .unwrap()
        .inject_faults(CoordinatorFaults {
            no_abandonment_reserve: true,
            ..CoordinatorFaults::default()
        });
    let holders = fill(&mut service, &fixture.home, 4, 8192);
    for session in &holders {
        service.session_ended(holder(*session), *session);
    }
    let waiting = service.ended_sessions().1;
    eprintln!("without the reserve: {waiting} of 4 ends refused when presented");
    assert!(waiting > 0, "the chain of #717 did not reproduce");
    assert!(service.take_acknowledgeable().len() < holders.len());
}

/// The measured part of the guarantee, through the service: 48 sessions at the temporary
/// limit, all ended at once on a full volume, with the service's normal idle steps.
#[test]
fn forty_eight_session_ends_on_a_full_volume_all_become_acknowledgeable() {
    let fixture = provision();
    let mut service = start(&fixture);
    let holders = fill(&mut service, &fixture.home, 48, 0);
    let mut waiting_after_notice = 0;
    for session in &holders {
        service.session_ended(holder(*session), *session);
        waiting_after_notice = waiting_after_notice.max(service.ended_sessions().1);
    }
    let (mut steps, mut stalled, mut ticks) = (0, 0, 0);
    loop {
        let before = service.stats().sessions_ended;
        let queued = service.ended_sessions().1;
        let more = service.idle();
        steps += 1;
        if queued > 0 && service.stats().sessions_ended == before {
            stalled += 1;
        }
        assert!(steps < 10_000, "the idle loop does not settle");
        if more {
            continue;
        }
        if service.ended_sessions().1 == 0 {
            break;
        }
        // Ends still queued and nothing to do now: the service waits for a timer tick.
        service.timer_tick();
        ticks += 1;
        assert!(ticks < 1_000, "an end is stuck");
    }
    let mut acknowledged = service.take_acknowledgeable();
    acknowledged.sort_by_key(|end| end.session);
    eprintln!(
        "48 ends through the service (MEASURED, 16 MiB): most waiting at once {waiting_after_notice}, {steps} idle steps, {stalled} with a queued end not taken, {ticks} timer ticks"
    );
    assert_eq!(acknowledged, expected(&holders));
    assert_eq!(service.ended_sessions(), (0, 0));
    assert_eq!(service.stats().ends_dropped, 0);
}

fn generation(service: &Service) -> u64 {
    service.coordinator().unwrap().volume().generation()
}

/// Review round 2: ends that stay refused (every abandonment refused for space, the test
/// hook standing in for a volume below twice the floor) are retried by the service on every
/// idle step and timer tick; the coordinator publishes one reclaim the first time and nothing
/// after it, so the retries write nothing.
#[test]
fn stuck_ends_retried_on_every_idle_step_write_nothing_after_the_first_reclaim() {
    let fixture = provision();
    let mut service = start(&fixture);
    let holders: Vec<u64> = (100..104).collect();
    for session in &holders {
        let (status, _) = call(
            &mut service,
            *session,
            in_home(V2Op::CreateTemporary, 1, &fixture.home),
            &[],
        );
        assert_eq!(status, V2Status::Ok);
    }
    service
        .coordinator_mut()
        .unwrap()
        .inject_faults(CoordinatorFaults {
            abandonment_always_refused_for_space: true,
            ..CoordinatorFaults::default()
        });
    let before = generation(&service);
    for session in &holders {
        service.session_ended(holder(*session), *session);
    }
    while service.idle() {}
    let settled = generation(&service);
    for _ in 0..50 {
        service.timer_tick();
        while service.idle() {}
    }
    let after = generation(&service);
    eprintln!(
        "stuck ends: generation {before} -> {settled} after the first attempts, {after} after 50 more rounds; {} ends queued",
        service.ended_sessions().1
    );
    assert_eq!(settled - before, 1, "one reclaim, then nothing");
    assert_eq!(after, settled, "retries of stuck ends wrote");
    assert_eq!(service.ended_sessions().1, holders.len());
    assert!(service.take_acknowledgeable().is_empty());
}

// --- Notices about the reserve (#722) -----------------------------------------------------

/// Starts the service, for a new boot or again in the boot `handed_over`, and returns the
/// notices of the start.
fn start_noticed(fixture: &Fixture, handed_over: Option<u64>) -> (Service, Vec<Notice>) {
    let scopes = Scopes(BTreeMap::from([(CAP, fixture.scope)]));
    let mut service = SlateService::start(fixture.device.clone(), handed_over, scopes);
    let notices = service.take_notices();
    assert!(service.is_serving(), "{notices:?}");
    (service, notices)
}

fn below_reserve(notices: &[Notice]) -> Vec<SessionEndSpace> {
    notices
        .iter()
        .filter_map(|notice| match notice {
            Notice::BelowSessionEndReserve(space) => Some(*space),
            _ => None,
        })
        .collect()
}

/// A volume filled by the rule before #717 mounts, says it is below the reserve, serves and
/// refuses as before, says it once (a reopen included), and no longer says it when started
/// again after space was freed. A restart within the same boot says it too.
#[test]
fn a_volume_filled_by_the_old_rule_is_served_with_a_notice_until_space_is_freed() {
    let fixture = provision();
    let mut service = start(&fixture);
    service
        .coordinator_mut()
        .unwrap()
        .inject_faults(CoordinatorFaults {
            no_abandonment_reserve: true,
            ..CoordinatorFaults::default()
        });
    fill(&mut service, &fixture.home, 0, 0);
    drop(service);

    let (service, notices) = start_noticed(&fixture, None);
    let below = below_reserve(&notices);
    assert_eq!(below.len(), 1, "{notices:?}");
    let space = below[0];
    let allocator = service.coordinator().unwrap().volume().allocator();
    let counters = allocator.counters();
    assert_eq!(space.available, counters.free + counters.retired);
    // 16 MiB: 4,096 / 64 pages above twice the floor.
    assert_eq!(space.required, 2 * allocator.commit_floor() + 64);
    assert!(space.available < space.required, "{space:?}");
    let notice = Notice::BelowSessionEndReserve(space);
    let text = notice.to_string();
    for part in [
        format!("{} pages are available", space.available),
        format!("{} are needed", space.required),
        format!("({} short)", space.required - space.available),
        "session ends may stall".to_owned(),
        "New writes, and sometimes deletes, can be refused".to_owned(),
        "a refused delete can succeed after other sessions end".to_owned(),
        "Free that much space".to_owned(),
    ] {
        assert!(text.contains(&part), "{text}");
    }
    let small = Notice::SmallVolume { pages: DISK.pages };
    assert!(notices.contains(&small));
    drop(service);

    // The service restarted within the boot: no commit, so the same figures.
    let (mut service, notices) = start_noticed(&fixture, Some(2));
    let resumed = Notice::Serving {
        boot_epoch: 2,
        resumed: true,
    };
    assert_eq!(notices, vec![resumed, notice, small]);

    // Served as before: reads answer, and growth is refused for space.
    let lookup = in_home(V2Op::Lookup, 1, &fixture.home);
    let (status, _) = call(&mut service, 9, lookup, b"filler");
    assert_eq!(status, V2Status::Ok);
    let create = in_home(V2Op::CreateFile, 1, &fixture.home);
    let (status, _) = call(&mut service, 9, create, b"more");
    assert_eq!(status, V2Status::NoSpace);

    // An unknown outcome reopens the volume, still below the reserve: not said again.
    let flush = fixture.device.flush_count() + 1;
    fixture.device.configure(|config| {
        config.failed_flushes = vec![FailedFlush {
            flush,
            error: BlockIoError::Transport(BlockTransportError::DeviceFault),
        }];
    });
    let remove = in_home(V2Op::Remove, 1, &fixture.home);
    let (status, _) = call(&mut service, 10, remove, b"filler");
    assert_eq!(status, V2Status::UnknownOutcome);
    assert!(!service.coordinator().unwrap().session_end_space().is_met());
    assert_eq!(service.take_notices(), vec![Notice::Reopened]);

    // The identical re-send finds the remove; cleanup frees the file.
    let (status, _) = call(&mut service, 10, remove, b"filler");
    assert_eq!(status, V2Status::Ok);
    while service.idle() {}
    assert_eq!(service.take_notices(), vec![]);
    drop(service);
    let (_, notices) = start_noticed(&fixture, None);
    assert_eq!(below_reserve(&notices), vec![], "{notices:?}");
}

/// What the notice says about deletes: below the reserve, removes of empty files from new
/// sessions (each adds a record and frees no page) are refused for space at some point, and
/// the same remove succeeds once the sessions before it have ended.
#[test]
fn a_delete_refused_below_the_reserve_succeeds_after_other_sessions_end() {
    let fixture = provision();
    let mut service = start(&fixture);
    service
        .coordinator_mut()
        .unwrap()
        .inject_faults(CoordinatorFaults {
            no_abandonment_reserve: true,
            ..CoordinatorFaults::default()
        });
    fill(&mut service, &fixture.home, 0, 0);
    drop(service);
    let (mut service, notices) = start_noticed(&fixture, None);
    assert_eq!(below_reserve(&notices).len(), 1, "{notices:?}");

    let remove = in_home(V2Op::Remove, 1, &fixture.home);
    let mut ended = Vec::new();
    let refused = loop {
        let session = 100 + ended.len() as u64;
        let name = format!("c{}", ended.len());
        match call(&mut service, session, remove, name.as_bytes()).0 {
            V2Status::Ok => ended.push(session),
            V2Status::NoSpace => break (session, name),
            other => panic!("removing {name}: {other:?}"),
        }
    };
    assert!(!ended.is_empty());
    let (acknowledged, _) = end_all(&mut service, &ended);
    assert_eq!(acknowledged, expected(&ended));
    let (status, _) = call(&mut service, refused.0, remove, refused.1.as_bytes());
    assert_eq!(status, V2Status::Ok);
}

/// A formatted, empty service volume of `pages` pages.
fn blank(pages: u64) -> FaultDevice {
    let mut device = Disk::new(512, 512, pages).device(FaultConfig::default());
    format(&mut device, &service_format_request(512, pages, UUID)).unwrap();
    device
}

fn serving(boot_epoch: u64) -> Notice {
    Notice::Serving {
        boot_epoch,
        resumed: false,
    }
}

#[test]
fn a_volume_under_64_mib_is_served_with_a_warning_and_one_of_64_mib_without() {
    assert_eq!(RESERVE_FULL_VOLUME_PAGES * 4096, 64 << 20);
    let device = blank(RESERVE_FULL_VOLUME_PAGES - 1);
    let mut service = SlateService::start(device, None, NoAliases);
    assert!(service.is_serving());
    let small = Notice::SmallVolume { pages: 16_383 };
    let text = small.to_string();
    for part in [
        "16383 pages",
        "64 MiB",
        "not proved",
        "session ends may stall",
    ] {
        assert!(text.contains(part), "{text}");
    }
    assert_eq!(service.take_notices(), vec![serving(1), small]);

    let device = blank(RESERVE_FULL_VOLUME_PAGES);
    let mut service = SlateService::start(device, None, NoAliases);
    assert_eq!(service.take_notices(), vec![serving(1)]);
}

/// The two notices are separate: a 64 MiB volume filled without the coordinator (no commit of
/// its kept the reserve) is below the reserve and not small.
#[test]
fn a_full_64_mib_volume_gets_the_reserve_notice_alone() {
    let device = blank(RESERVE_FULL_VOLUME_PAGES);
    let mut volume = Volume::mount(device.clone(), MountOptions::default()).unwrap();
    let (file, _) = commit_objects(&mut volume, &ServiceNames, |w| {
        let root = w.create_dataset(DatasetClass::User, 1)?;
        w.create(
            &Scope::dataset(root.dataset),
            root.id,
            b"filler",
            ObjectKind::File,
            None,
        )
    })
    .unwrap();
    let mut offset = 0;
    while commit_objects(&mut volume, &ServiceNames, |w| {
        w.write_at(
            &Scope::dataset(file.dataset),
            file.id,
            file.epoch,
            offset,
            &[7; MAX_IO_BYTES],
            None,
        )
    })
    .is_ok()
    {
        offset += MAX_IO_BYTES as u64;
    }
    drop(volume);
    let mut service = SlateService::start(device, None, NoAliases);
    assert!(service.is_serving());
    let notices = service.take_notices();
    let below = below_reserve(&notices);
    assert_eq!(below.len(), 1, "{notices:?}");
    assert_eq!(below[0].required, 2 * 32 + 256);
    assert_eq!(notices.len(), 2, "{notices:?}");
}

// ---------------------------------------------------------------------------------------
// #723: deletes at the reserve.
// ---------------------------------------------------------------------------------------

/// The session that makes the files the delete tests remove.
const MAKER: u64 = 3;
/// A session that only reads.
const READER: u64 = 4;
/// The bytes of a large file: more pages than one transaction can free.
const LARGE_BYTES: usize = (MAX_PAYLOAD_PAGES as usize + 1) * PAGE_SIZE;

fn large_content(file: usize) -> Vec<u8> {
    (0..LARGE_BYTES)
        .map(|at| (at / PAGE_SIZE * 3 + at % 251 + file) as u8)
        .collect()
}

/// `MAKER` makes `empty` empty files `e{i}`, `large` large files `l{i}` and the 16-page file
/// `small`; then the volume is filled ([`fill`]) with no session holding temporaries.
fn full_of_files(service: &mut Service, home: &ObjectInfo, empty: usize, large: usize) {
    let mut sequence = 0;
    let mut make = |service: &mut Service, name: String, content: &[u8]| {
        sequence += 1;
        let header = in_home(V2Op::CreateFile, sequence, home);
        let (status, output) = call(service, MAKER, header, name.as_bytes());
        assert_eq!(status, V2Status::Ok);
        for (at, chunk) in content.chunks(V2_MAX_DATA_BYTES).enumerate() {
            sequence += 1;
            let offset = (at * V2_MAX_DATA_BYTES) as u64;
            let wrote = write_at(service, MAKER, sequence, handle(&output), offset, chunk);
            assert_eq!(wrote, V2Status::Ok);
        }
    };
    for i in 0..empty {
        make(service, format!("e{i}"), &[]);
    }
    for i in 0..large {
        make(service, format!("l{i}"), &large_content(i));
    }
    make(service, "small".to_string(), &[9; 16 * PAGE_SIZE]);
    fill(service, home, 0, 0);
    while service.idle() {}
}

/// The record of `name`, `None` when home has no such name.
fn record(service: &mut Service, home: &ObjectInfo, name: &str) -> Option<Vec<u8>> {
    let header = in_home(V2Op::Lookup, 0, home);
    match call(service, READER, header, name.as_bytes()) {
        (V2Status::Ok, output) => Some(output),
        (V2Status::NotFound, _) => None,
        (other, _) => panic!("{name}: {other:?}"),
    }
}

/// Every byte of the file `record` names.
fn content(service: &mut Service, record: &[u8]) -> Vec<u8> {
    let found = V2Record::decode(record).unwrap().0;
    let coordinator = service.coordinator_mut().unwrap();
    let scope = Scope::dataset(found.dataset);
    let mut bytes = vec![0; found.size as usize];
    for (at, chunk) in bytes.chunks_mut(PAGE_SIZE).enumerate() {
        let offset = (at * PAGE_SIZE) as u64;
        let read = coordinator
            .read(|r| r.read_at(&scope, found.id, found.epoch, offset, chunk))
            .unwrap();
        assert_eq!(read, chunk.len());
    }
    bytes
}

fn remove(
    service: &mut Service,
    session: u64,
    sequence: u64,
    home: &ObjectInfo,
    name: &str,
) -> V2Completion {
    let header = in_home(V2Op::Remove, sequence, home);
    answer(service, session, header, name.as_bytes()).0
}

/// S = free + retired is at or above twice the live commit floor plus the reserve.
fn assert_reserve_whole(service: &Service) {
    let allocator = service.coordinator().unwrap().volume().allocator();
    let counters = allocator.counters();
    let s = counters.free + counters.retired;
    let bound =
        2 * allocator.commit_floor() + abandonment_reserve(allocator.page_count(), MAX_TEMPORARIES);
    assert!(s >= bound, "S {s}, bound {bound}");
}

/// The orphan records left, then the namespace check and the scrub on the service's volume.
fn check(service: Service) {
    let mut volume = Volume::mount(service.into_device().unwrap(), MountOptions::default())
        .expect("the volume mounts");
    assert!(check_orphan_records(&mut volume).unwrap().is_empty());
    let findings = check_volume_namespace(&mut volume).unwrap().findings;
    assert!(findings.is_empty(), "{findings:?}");
    check_scrub(&mut volume).unwrap();
}

/// #723: clients, each new, remove files on a full volume until one is refused. The refusal is
/// `NoSpace` with generation 0 (nothing recorded, the sequence free), the reserve is whole
/// after every answer, and the refused file keeps its record and bytes. Once space is back the
/// identical request runs, and sent once more it is answered from its record.
#[test]
fn removes_on_a_full_volume_are_refused_with_no_space_and_the_same_request_later_runs_once() {
    for (kind, files) in [("e", 300), ("l", 24)] {
        let fixture = provision();
        let home = &fixture.home;
        let mut service = start(&fixture);
        let (empty, large) = if kind == "e" { (files, 0) } else { (0, files) };
        full_of_files(&mut service, home, empty, large);
        assert_reserve_whole(&service);
        let mut refused = None;
        for i in 0..files {
            let (name, session) = (format!("{kind}{i}"), 1_000 + i as u64);
            let before = record(&mut service, home, &name).unwrap();
            let published = generation(&service);
            let done = remove(&mut service, session, 1, home, &name);
            assert_reserve_whole(&service);
            if done.status == V2Status::Ok {
                assert_ne!(done.generation, 0);
                assert_eq!(record(&mut service, home, &name), None);
                continue;
            }
            assert_eq!(
                (done.status, done.generation, done.sequence),
                (V2Status::NoSpace, 0, 1)
            );
            assert_eq!(generation(&service), published, "a refused remove wrote");
            assert_eq!(record(&mut service, home, &name), Some(before.clone()));
            let bytes = content(&mut service, &before);
            assert!(
                bytes
                    == if kind == "e" {
                        vec![]
                    } else {
                        large_content(i)
                    }
            );
            refused = Some((i, name, session));
            break;
        }
        let (accepted, name, session) = refused.expect("no remove was refused");
        eprintln!(
            "{kind}: {accepted} removes accepted at the reserve, then NoSpace (MEASURED, 16 MiB)"
        );
        // Space comes back: a remove that frees its pages at once, and any cleanup left.
        let freed = remove(&mut service, 900, 1, home, "small");
        assert_eq!(freed.status, V2Status::Ok);
        while service.idle() {}
        assert!(record(&mut service, home, &name).is_some());
        let ran = remove(&mut service, session, 1, home, &name);
        assert_eq!(ran.status, V2Status::Ok);
        assert_eq!(record(&mut service, home, &name), None);
        let published = generation(&service);
        assert_eq!(remove(&mut service, session, 1, home, &name), ran);
        assert_eq!(generation(&service), published, "the remove ran twice");
        while service.idle() {}
        check(service);
    }
}

/// #723: a space refusal the coordinator recorded (an engine `NoSpace` in the middle of the
/// remove, here the test hook) is that sequence's outcome: `NoSpace` with a non-zero
/// generation. The file is whole. The identical request is answered from the record even once
/// there is space, and only a request on the next sequence removes the file.
#[test]
fn a_recorded_space_refusal_of_a_remove_is_final_for_its_sequence_and_keeps_the_file() {
    let fixture = provision();
    let home = &fixture.home;
    let mut service = start(&fixture);
    full_of_files(&mut service, home, 0, 1);
    let before = record(&mut service, home, "l0").unwrap();
    let epoch = service.boot_epoch();
    let coordinator = service.coordinator_mut().unwrap();
    coordinator.inject_faults(CoordinatorFaults {
        object_faults: Some((
            SessionId::new(epoch, 50),
            ObjectFaults {
                fail_after_fence: true,
                ..ObjectFaults::default()
            },
        )),
        ..CoordinatorFaults::default()
    });
    let refused = remove(&mut service, 50, 1, home, "l0");
    assert_eq!(refused.status, V2Status::NoSpace);
    assert_ne!(refused.generation, 0);
    let coordinator = service.coordinator_mut().unwrap();
    coordinator.inject_faults(CoordinatorFaults::default());
    assert_eq!(
        remove(&mut service, 900, 1, home, "small").status,
        V2Status::Ok
    );
    assert_eq!(remove(&mut service, 50, 1, home, "l0"), refused);
    assert_eq!(record(&mut service, home, "l0"), Some(before.clone()));
    assert!(content(&mut service, &before) == large_content(0));
    assert_eq!(remove(&mut service, 50, 2, home, "l0").status, V2Status::Ok);
    assert_eq!(record(&mut service, home, "l0"), None);
    while service.idle() {}
    check(service);
}

/// #723: 48 kernel session-end notices for sessions at the temporary limit arrive on a full
/// volume among other clients' removes of empty and large files. Every end becomes
/// acknowledgeable; every remove is `Ok` or `NoSpace`, and its name agrees.
#[test]
fn removes_among_forty_eight_session_ends_leave_every_end_acknowledgeable() {
    let fixture = provision();
    let home = &fixture.home;
    let mut service = start(&fixture);
    let holders: Vec<u64> = (100..148).collect();
    for session in &holders {
        for sequence in 1..=MAX_TEMPORARIES as u64 {
            let header = in_home(V2Op::CreateTemporary, sequence, home);
            assert_eq!(call(&mut service, *session, header, &[]).0, V2Status::Ok);
        }
    }
    full_of_files(&mut service, home, 90, 6);
    let mut names = (0..90)
        .map(|i| format!("e{i}"))
        .chain((0..6).map(|i| format!("l{i}")))
        .collect::<Vec<_>>()
        .into_iter();
    let (mut accepted, mut refused) = (0, 0);
    for (at, session) in holders.iter().enumerate() {
        service.session_ended(holder(*session), *session);
        // Alternately from the empty and the large files.
        let next = [names.next(), names.next_back()];
        for (k, name) in next.into_iter().flatten().enumerate() {
            let client = 2_000 + 2 * at as u64 + k as u64;
            match remove(&mut service, client, 1, home, &name).status {
                V2Status::Ok => {
                    accepted += 1;
                    assert_eq!(record(&mut service, home, &name), None);
                }
                V2Status::NoSpace => {
                    refused += 1;
                    assert!(record(&mut service, home, &name).is_some());
                }
                other => panic!("{name}: {other:?}"),
            }
        }
    }
    let (acknowledged, steps) = end_all(&mut service, &[]);
    assert_eq!(acknowledged, expected(&holders));
    assert_eq!(service.ended_sessions(), (0, 0));
    assert_eq!(service.stats().ends_dropped, 0);
    eprintln!("48 ends among removes through the service (MEASURED, 16 MiB): {accepted} removes accepted, {refused} NoSpace, {steps} idle steps");
    assert!(accepted > 0 && refused > 0);
    check(service);
}

/// #723: power cut at every write and flush of a large file's remove on a full volume, with
/// nothing that was pending kept. A remove answered `Ok` is durable: the name is gone after the
/// restart. One answered `UnknownOutcome` left the file whole or gone, and the identical
/// request sent to the restarted service removes it or is answered from its record.
#[test]
fn a_remove_is_answered_only_once_it_is_durable_and_an_unknown_one_can_be_sent_again() {
    let fixture = provision();
    let home = &fixture.home;
    let mut service = start(&fixture);
    full_of_files(&mut service, home, 0, 1);
    let before = record(&mut service, home, "l0").unwrap();
    let epoch = service.boot_epoch();
    let image = service.into_device().unwrap().durable_image();
    let restart = |device: FaultDevice| {
        let scopes = Scopes(BTreeMap::from([(CAP, fixture.scope)]));
        let service = SlateService::start(device, Some(epoch), scopes);
        assert!(service.is_serving());
        service
    };
    let device = DISK.device_from_image(&image);
    let mut service = restart(device.clone());
    let start = device.log().len();
    assert_eq!(remove(&mut service, 50, 1, home, "l0").status, V2Status::Ok);
    // One operation past the answer: the cut then falls in the first cleanup commit.
    let end = device.log().len() + 1;
    let (mut kept, mut gone) = (0, 0);
    for at in start..end {
        for all_pending in [false, true] {
            let device = DISK.device_from_image_with(&image, FaultConfig::power_loss_at_op(at));
            let mut service = restart(device.clone());
            let done = remove(&mut service, 50, 1, home, "l0");
            let answered = done.status == V2Status::Ok;
            assert_eq!(answered, at == end - 1, "op {at}");
            if answered {
                while service.idle() && !device.is_powered_off() {}
            } else {
                assert_eq!(done.status, V2Status::UnknownOutcome, "op {at}");
            }
            let pending = if all_pending {
                device.pending().len()
            } else {
                0
            };
            let plan: Vec<CrashStep> = (0..pending).map(CrashStep::Persist).collect();
            let mut service = restart(DISK.device_from_image(&device.crash_image(&plan)));
            match record(&mut service, home, "l0") {
                Some(found) => {
                    assert!(!answered, "op {at}: answered before it was durable");
                    assert_eq!(found, before);
                    assert!(content(&mut service, &found) == large_content(0));
                    kept += 1;
                }
                None => gone += 1,
            }
            let again = remove(&mut service, 50, 1, home, "l0");
            assert_eq!(again.status, V2Status::Ok, "op {at}");
            assert_eq!(record(&mut service, home, "l0"), None);
            while service.idle() {}
            check(service);
        }
    }
    eprintln!(
        "remove through the service: {} crash points; file kept {kept}, gone {gone}",
        end - start
    );
    assert!(kept > 0 && gone > 0);
}

/// The pages only deletes may use (#723), through the service: on a 64 MiB volume that writes
/// have filled, 20 large files are deleted by 20 sessions with no idle step between, and after
/// them, at less room than writes must leave, a write is still refused and a delete still
/// accepted. By the rule before #723 some of the 20 are refused.
#[test]
fn on_a_full_64_mib_volume_large_deletes_are_accepted_where_a_write_is_refused() {
    let mut refusals = Vec::new();
    for no_delete_only_pages in [false, true] {
        let fixture = provision_on(&Disk::new(512, 512, RESERVE_FULL_VOLUME_PAGES));
        let home = &fixture.home;
        let mut service = start(&fixture);
        let faults = CoordinatorFaults {
            no_delete_only_pages,
            ..CoordinatorFaults::default()
        };
        service.coordinator_mut().unwrap().inject_faults(faults);
        // Room above the session-end line: twice the floor and 256 pages.
        let room = |service: &Service| {
            let allocator = service.coordinator().unwrap().volume().allocator();
            let counters = allocator.counters();
            (counters.free + counters.retired) as i64 - 2 * allocator.commit_floor() as i64 - 256
        };
        for n in 0..20 {
            let name = format!("big{n}");
            let create = in_home(V2Op::CreateFile, 1, home);
            let (status, output) = call(&mut service, 200 + n, create, name.as_bytes());
            assert_eq!(status, V2Status::Ok);
            let chunk = vec![5u8; V2_MAX_DATA_BYTES];
            // More than 64 pages, and so unlinked now and freed later.
            for part in 0..(80 + 7 * n) * 4096 / chunk.len() as u64 {
                let offset = part * chunk.len() as u64;
                let file = handle(&output);
                let wrote = write_at(&mut service, 200 + n, 2 + part, file, offset, &chunk);
                assert_eq!(wrote, V2Status::Ok);
            }
        }
        fill(&mut service, home, 0, 0);
        let remove = in_home(V2Op::Remove, 1, home);
        let mut refused = 0;
        for n in 0..20 {
            let name = format!("big{n}");
            match call(&mut service, 300 + n, remove, name.as_bytes()).0 {
                V2Status::Ok => {}
                V2Status::NoSpace => refused += 1,
                other => panic!("removing {name}: {other:?}"),
            }
        }
        eprintln!(
            "20 large deletes through the service (MEASURED, 64 MiB): {refused} refused, room {}",
            room(&service)
        );
        refusals.push(refused);
        if no_delete_only_pages {
            break;
        }
        // Deletes of empty files, each adding a new session's first record, until room is
        // below what a write must leave.
        let mut n = 0;
        while room(&service) >= 64 || n == 0 {
            let name = format!("c{n}");
            let (status, _) = call(&mut service, 400 + n, remove, name.as_bytes());
            assert_eq!(status, V2Status::Ok);
            n += 1;
        }
        let create = in_home(V2Op::CreateFile, 1, home);
        let long = [b'n'; 200];
        let (status, output) = call(&mut service, 390, create, &long);
        // A new name may fit into a node; its first page does not.
        if status == V2Status::Ok {
            let wrote = write_at(&mut service, 390, 2, handle(&output), 0, &[1; 4096]);
            assert_eq!(wrote, V2Status::NoSpace);
        } else {
            assert_eq!(status, V2Status::NoSpace);
        }
        let name = format!("c{n}");
        let (status, _) = call(&mut service, 391, remove, name.as_bytes());
        assert_eq!(status, V2Status::Ok);
        assert!((0..64).contains(&room(&service)));
        // Housekeeping gives the files' pages back, and writes are accepted again.
        while service.idle() {}
        let (status, _) = call(&mut service, 392, create, b"after");
        assert_eq!(status, V2Status::Ok);
        assert!(room(&service) > 64);
    }
    assert_eq!(refusals[0], 0);
    assert!(refusals[1] > 0, "the control refused nothing");
}

/// #550, P10d: a full disk and full session tables at the same time are told apart. A session the
/// service has gets `NoSpace` for a create, a new one `TooManySessions`, for a read too. After
/// another session has ended, the new one's same create gets the disk's own answer.
#[test]
fn a_full_disk_and_full_session_tables_are_told_apart() {
    let fixture = provision();
    let home = &fixture.home;
    let mut service = start(&fixture);
    full_of_files(&mut service, home, 0, 0);
    let create = in_home(V2Op::CreateFile, 1, home);
    // A name no create takes binds a writer and writes nothing.
    let mut writer = 10_000;
    while service.writer_bindings() < MAX_SESSIONS {
        writer += 1;
        let (bound, _) = answer(&mut service, writer, create, b"a/b");
        assert_eq!(bound.status, V2Status::Invalid);
    }
    let mut reader = 20_000;
    while service.reader_bindings() < MAX_READER_SESSIONS {
        reader += 1;
        let (bound, _) = answer(&mut service, reader, V2Header::new(V2Op::Commit), &[]);
        assert_eq!(bound.status, V2Status::Ok);
    }
    let published = generation(&service);
    let ask = |service: &mut Service, session, header, name: &[u8]| {
        let (completion, output) = answer(service, session, header, name);
        assert_eq!((completion.generation, output), (0, vec![]));
        completion.status
    };
    assert_eq!(
        ask(&mut service, writer, create, b"more"),
        V2Status::NoSpace
    );
    let too_many = V2Status::TooManySessions;
    assert_eq!(ask(&mut service, 9, create, b"more"), too_many);
    let lookup = in_home(V2Op::Lookup, 1, home);
    assert_eq!(ask(&mut service, 9, lookup, b"small"), too_many);

    service.session_ended(holder(writer), writer);
    assert_eq!(ask(&mut service, 9, create, b"more"), V2Status::NoSpace);
    assert_eq!(generation(&service), published, "nothing was written");
}
