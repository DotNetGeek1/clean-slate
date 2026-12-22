//! #717 through the storage service (#550 slice 1): on a full volume, every kernel
//! session-end notice for a session holding temporaries at the limit becomes acknowledgeable
//! with the service's normal idle housekeeping, and the same with 48 sessions (the kernel's
//! table of pending ends). The reserve on these 16 MiB volumes is 64 pages (1/64 of the
//! volume): the measured case, not the full reserve (64 MiB and up). The coordinator-level tests
//! are `slatefs_full_volume_end.rs`.

mod slatefs_testkit;

use std::collections::BTreeMap;

use clean_slate_block::fault_device::{FailedFlush, FaultConfig, FaultDevice};
use clean_slate_block::{BlockIoError, BlockTransportError};
use clean_slate_native_abi::storage_v2::{
    V2Completion, V2Header, V2Op, V2Record, V2Status, V2_COMPLETION_BYTES, V2_MAX_DATA_BYTES,
    V2_MAX_SLICE_BYTES,
};
use clean_slate_store::slatefs::{
    commit_objects, format, CoordinatorFaults, DatasetClass, MountOptions, ObjectInfo, ObjectKind,
    Scope, SessionEndSpace, Volume, MAX_IO_BYTES, RESERVE_FULL_VOLUME_PAGES,
};
use clean_slate_store::slatefs_service::{
    service_format_request, Attested, CapabilityScopes, NoAliases, Notice, ServiceNames,
    SessionEnd, SlateService, V2Request,
};
use slatefs_testkit::{Disk, UUID};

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
    let mut device = DISK.device(FaultConfig::default());
    let request = service_format_request(512, DISK.pages, UUID);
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
    // A refusal with generation 0 left the sequence unused.
    if completion.generation == 0 && completion.status != V2Status::Ok {
        UNUSED.with(|unused| unused.set(true));
    }
    (
        completion.status,
        out[V2_COMPLETION_BYTES..written].to_vec(),
    )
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
