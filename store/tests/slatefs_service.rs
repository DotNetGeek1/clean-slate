//! The storage service's SlateFS side, slice 1 of #550 (`clean_slate_store::slatefs_service`),
//! against the real engine on the sector-level fault device.
//!
//! Each requirement #544, #545 and #548 placed on #550 that the service meets has a test
//! named for it (`r544_*`, `r545_*`, `r548_*`), and #667's storage-service bullet has
//! `r667_*`. The rest: exactly-once across a same-boot restart with a requeued mutation (and
//! the negative control), session end, a refused mount, detection that never writes,
//! out-of-scope source and destination, long names, unknown outcomes and the idle loop.

mod slatefs_testkit;

use std::collections::BTreeMap;

use clean_slate_block::fault_device::{FailedFlush, FaultConfig, FaultDevice};
use clean_slate_block::{BlockDevice, BlockIoError, BlockTransportError};
use clean_slate_native_abi::directory::DOCUMENTS_DIRECTORY_ID;
use clean_slate_native_abi::object::FolderEntryKind;
use clean_slate_native_abi::storage_v2::{
    encode_v2_rename, V2Attestation, V2Completion, V2Header, V2Op, V2Record, V2Status,
    OBJECT_OP_V2_REQUEST, OBJECT_REQUEST_V2, V2_ATTESTATION_BYTES, V2_COMPLETION_BYTES,
    V2_HEADER_BYTES, V2_MAX_DATA_BYTES, V2_MAX_SLICE_BYTES, V2_NAME_MAX,
};
use clean_slate_service_fixtures::{ObjectServiceRequest, OBJECT_MAX_PAYLOAD_BYTES};
use clean_slate_store::slatefs::{
    commit_objects, format, CoordinatorFaults, DatasetClass, Features, MountOptions, ObjectInfo,
    ObjectKind, Orphan, OrphanKind, Scope, SessionId, SlateError, Volume, INCOMPAT_FIXED_ALIASES,
    INCOMPAT_ORPHAN_RECORDS, INCOMPAT_OUTCOME_RECORDS, MAX_SESSIONS,
};
use clean_slate_store::slatefs::{RecoveryInspection, INCOMPAT_ENCRYPTED_EXTENTS};
use clean_slate_store::slatefs_service::{
    boot_plan, decode_v2_frame, detect, housekeeping_may_run, memory_budget, request_tag,
    service_format_request, Attested, BootPlan, BootRefusal, CapabilityScopes, DiskKind, NoAliases,
    Notice, ServiceNames, SessionEnd, SlateService, V2Request, CACHE_INDEX_BYTES_PER_PAGE,
    ENDS_PER_STEP, HOUSEKEEPING_EVERY, SERVICE_CACHE_BYTES, SERVICE_HEAP_BYTES,
    SERVICE_HELD_PAYLOAD_BYTES, SERVICE_INCOMPATIBLE, TRANSACTION_WORKING_BYTES,
};
use clean_slate_store::ObjectStore;
use slatefs_testkit::{Disk, UUID};

const DISK: Disk = Disk::new(512, 512, 2048);
/// The capability the tests' clients hold: the `home` folder.
const CAP: u64 = 0x5550_0001;
/// A second capability reaching the same folder.
const CAP2: u64 = 0x5550_0002;

/// A provisioned volume: a user dataset with folders `home` (the capability's) and `outside`
/// beside it, made by the formatter's side, never by the service.
struct Fixture {
    device: FaultDevice,
    home: ObjectInfo,
    outside: ObjectInfo,
    scope: Scope,
}

fn provision_with(incompatible: u64) -> Fixture {
    let mut device = DISK.device(FaultConfig::default());
    let mut request = service_format_request(512, DISK.pages, UUID);
    request.features = Features {
        incompatible,
        ..Features::default()
    };
    format(&mut device, &request).unwrap();
    let mut volume = Volume::mount(device.clone(), MountOptions::default()).unwrap();
    let ((home, outside), _) = commit_objects(&mut volume, &ServiceNames, |w| {
        let root = w.create_dataset(DatasetClass::User, 1)?;
        let scope = Scope::dataset(root.dataset);
        let home = w.create(&scope, root.id, b"home", ObjectKind::Folder, None)?;
        let outside = w.create(&scope, root.id, b"outside", ObjectKind::Folder, None)?;
        Ok((home, outside))
    })
    .unwrap();
    drop(volume);
    let scope = Scope::folder(home.dataset, home.id, home.epoch);
    Fixture {
        device,
        home,
        outside,
        scope,
    }
}

fn provision() -> Fixture {
    provision_with(SERVICE_INCOMPATIBLE)
}

/// The test's stand-in for alias resolution (#706): `CAP` reaches `home`.
struct Scopes(BTreeMap<u64, Scope>);

impl CapabilityScopes for Scopes {
    fn scope(&mut self, capability: u64, _: u64, _: u64, _: u64) -> Option<Scope> {
        self.0.get(&capability).copied()
    }
}

type Service = SlateService<FaultDevice, Scopes>;

/// Starts without taking the notices or requiring a serving volume.
fn start_raw(fixture: &Fixture, handed_over: Option<u64>) -> Service {
    let scopes = Scopes(BTreeMap::from([
        (CAP, fixture.scope),
        (CAP2, fixture.scope),
    ]));
    SlateService::start(fixture.device.clone(), handed_over, scopes)
}

fn start(fixture: &Fixture, handed_over: Option<u64>) -> Service {
    start_on(fixture.device.clone(), fixture, handed_over)
}

fn start_on(device: FaultDevice, fixture: &Fixture, handed_over: Option<u64>) -> Service {
    let scopes = Scopes(BTreeMap::from([
        (CAP, fixture.scope),
        (CAP2, fixture.scope),
    ]));
    let mut service = SlateService::start(device, handed_over, scopes);
    let notices = service.take_notices();
    assert!(service.is_serving(), "{notices:?}");
    service
}

/// What the kernel attests for kernel session `session` through `CAP`.
fn attested(session: u64) -> Attested {
    Attested {
        holder: 40 + session,
        session,
        capability: CAP,
        rights: 0,
        capacity: V2_MAX_SLICE_BYTES as u64,
        epoch: 0,
    }
}

struct Reply {
    completion: V2Completion,
    output: Vec<u8>,
    bytes: Vec<u8>,
}

impl Reply {
    fn record(&self) -> V2Record<'_> {
        V2Record::decode(&self.output).expect("a record").0
    }

    fn status(&self) -> V2Status {
        self.completion.status
    }
}

fn call_with(service: &mut Service, attested: Attested, header: V2Header, input: &[u8]) -> Reply {
    let mut header = header;
    if header.op != V2Op::ReadAt {
        header.input_len = input.len() as u64;
    }
    header.validate().expect("a header the kernel forwards");
    let mut out = vec![0u8; V2_MAX_SLICE_BYTES];
    let written = service.serve(&V2Request { header, attested }, input, &mut out);
    let completion = V2Completion::decode(&out[..written]).unwrap();
    completion
        .check(header.sequence, written as u64, attested.capacity)
        .unwrap();
    Reply {
        completion,
        output: out[V2_COMPLETION_BYTES..written].to_vec(),
        bytes: out[..written].to_vec(),
    }
}

fn call(service: &mut Service, session: u64, header: V2Header, input: &[u8]) -> Reply {
    call_with(service, attested(session), header, input)
}

fn child(op: V2Op, sequence: u64, folder: &ObjectInfo) -> V2Header {
    V2Header {
        sequence,
        object_id: folder.id,
        epoch: folder.epoch,
        ..V2Header::new(op)
    }
}

fn create(
    service: &mut Service,
    session: u64,
    sequence: u64,
    folder: &ObjectInfo,
    name: &[u8],
) -> Reply {
    call(
        service,
        session,
        child(V2Op::CreateFile, sequence, folder),
        name,
    )
}

fn lookup(service: &mut Service, session: u64, folder: &ObjectInfo, name: &[u8]) -> Reply {
    call(service, session, child(V2Op::Lookup, 0, folder), name)
}

fn write_at(
    service: &mut Service,
    session: u64,
    sequence: u64,
    file: (u64, u64),
    offset: u64,
    data: &[u8],
) -> Reply {
    let header = V2Header {
        sequence,
        object_id: file.0,
        epoch: file.1,
        arg: offset,
        ..V2Header::new(V2Op::WriteAt)
    };
    call(service, session, header, data)
}

fn read_at(service: &mut Service, session: u64, file: (u64, u64), offset: u64, len: u64) -> Reply {
    let header = V2Header {
        object_id: file.0,
        epoch: file.1,
        arg: offset,
        input_len: len,
        ..V2Header::new(V2Op::ReadAt)
    };
    call(service, session, header, &[])
}

fn list(service: &mut Service, session: u64, folder: &ObjectInfo, capacity: u64) -> Reply {
    let header = V2Header {
        arg: 64,
        ..child(V2Op::List, 0, folder)
    };
    let attested = Attested {
        capacity,
        ..attested(session)
    };
    call_with(service, attested, header, &[])
}

fn names_in(reply: &Reply) -> Vec<Vec<u8>> {
    let mut names = Vec::new();
    let mut at = 0;
    while at < reply.output.len() {
        let (record, len) = V2Record::decode(&reply.output[at..]).unwrap();
        names.push(record.name.to_vec());
        at += len;
    }
    names
}

fn handle(reply: &Reply) -> (u64, u64) {
    let record = reply.record();
    (record.id, record.epoch)
}

// --- #544 -----------------------------------------------------------------------------------

/// #544 item 1: the session the coordinator sees is the boot epoch and the kernel's session
/// number, nothing else; two numbers are two sessions, each with its own sequence 1, and one
/// number's sequence again is that session's recorded outcome. A reused number would be taken
/// for the old session: since the outcome is bound to its request (owner ruling 2026-12-08), a
/// "new client" on a reused number asking for something else is refused rather than answered
/// with the old outcome, but its sequence 1 is still not run, and the identical request would
/// get the old client's answer. Uniqueness stays the kernel's (#710).
#[test]
fn r544_1_distinct_kernel_session_numbers_are_distinct_sessions() {
    let fixture = provision();
    let mut service = start(&fixture, None);
    let a = create(&mut service, 7, 1, &fixture.home, b"a");
    let b = create(&mut service, 8, 1, &fixture.home, b"b");
    assert_eq!(a.status(), V2Status::Ok);
    assert_eq!(b.status(), V2Status::Ok);
    assert_eq!(a.record().name, b"a");
    assert_eq!(b.record().name, b"b");
    // Negative control: a client on reused number 7 asking to create "c" as its sequence 1 is
    // refused (the sequence is used), and "c" is never made; the identical request gets session
    // 7's answer.
    let reused = create(&mut service, 7, 1, &fixture.home, b"c");
    assert_eq!(reused.status(), V2Status::SequenceUsed);
    assert_eq!(reused.completion.generation, a.completion.generation);
    let same = create(&mut service, 7, 1, &fixture.home, b"a");
    assert_eq!(same.bytes, a.bytes);
    assert_eq!(
        lookup(&mut service, 9, &fixture.home, b"c").status(),
        V2Status::NotFound
    );
}

/// #544 item 2: a session the kernel ended is never presented to the coordinator again; a
/// request in its name is refused before admission.
#[test]
fn r544_2_an_ended_session_is_never_presented_again() {
    let fixture = provision();
    let mut service = start(&fixture, None);
    assert_eq!(
        create(&mut service, 7, 1, &fixture.home, b"a").status(),
        V2Status::Ok
    );
    service.session_ended(40 + 7, 7);
    assert_eq!(service.stats().sessions_ended, 1);
    let counted = service.coordinator().unwrap().sessions_counted();
    for request in [
        create(&mut service, 7, 2, &fixture.home, b"b"),
        create(&mut service, 7, 1, &fixture.home, b"a"),
        lookup(&mut service, 7, &fixture.home, b"a"),
    ] {
        assert_eq!(request.status(), V2Status::Invalid);
        assert_eq!(request.completion.generation, 0);
    }
    assert_eq!(service.coordinator().unwrap().sessions_counted(), counted);
    assert_eq!(
        lookup(&mut service, 9, &fixture.home, b"b").status(),
        V2Status::NotFound
    );
}

/// #544 item 3: the boot plan from the kernel's handover (#709), every case.
#[test]
fn r544_3_boot_plan_new_boot_starts_restart_resumes_anything_else_refuses() {
    assert_eq!(boot_plan(None, 0), BootPlan::StartBoot);
    assert_eq!(boot_plan(None, 9), BootPlan::StartBoot);
    assert_eq!(boot_plan(Some(9), 9), BootPlan::Resume(9));
    assert_eq!(
        boot_plan(Some(0), 0),
        BootPlan::Refuse(BootRefusal::ZeroEpoch)
    );
    assert_eq!(
        boot_plan(Some(0), 9),
        BootPlan::Refuse(BootRefusal::ZeroEpoch)
    );
    for (handed_over, volume) in [(8, 9), (10, 9), (1, 0)] {
        assert_eq!(
            boot_plan(Some(handed_over), volume),
            BootPlan::Refuse(BootRefusal::EpochMismatch {
                handed_over,
                volume
            })
        );
    }
}

/// #544 item 3, on a volume: each new boot (nothing handed over) advances the boot epoch; a
/// restart handed the epoch resumes it and writes nothing; a mismatched epoch serves nothing.
#[test]
fn r544_3_every_new_boot_calls_start_boot_and_only_its_restart_resumes() {
    let fixture = provision();
    let first = start(&fixture, None);
    assert_eq!(first.boot_epoch(), 1);
    drop(first);
    let second = start(&fixture, None);
    assert_eq!(second.boot_epoch(), 2);
    drop(second);
    let writes = fixture.device.write_count();
    let mut restarted = start(&fixture, Some(2));
    assert_eq!(restarted.boot_epoch(), 2);
    assert!(
        restarted.take_notices().is_empty(),
        "notices were taken at start"
    );
    assert_eq!(
        fixture.device.write_count(),
        writes,
        "resume writes nothing"
    );
    drop(restarted);
    for handed_over in [1, 3, 0] {
        let scopes = Scopes(BTreeMap::new());
        let mut refused = SlateService::start(fixture.device.clone(), Some(handed_over), scopes);
        assert!(!refused.is_serving());
        assert!(matches!(
            refused.take_notices().as_slice(),
            [Notice::BootRefused(_)]
        ));
        assert_eq!(fixture.device.write_count(), writes, "nothing written");
        assert_eq!(
            lookup(&mut refused, 7, &fixture.home, b"x").status(),
            V2Status::Corrupt
        );
        assert_eq!(fixture.device.write_count(), writes, "nothing written");
    }
}

/// #544 item 4 and #545 item 1: the format request asks for both record features; a volume
/// without either is not served.
#[test]
fn r544_4_r545_1_the_formatter_requests_outcome_and_orphan_records() {
    let request = service_format_request(512, DISK.pages, UUID);
    assert_eq!(
        request.features.incompatible,
        INCOMPAT_OUTCOME_RECORDS | INCOMPAT_ORPHAN_RECORDS | INCOMPAT_FIXED_ALIASES
    );
    assert_eq!(SERVICE_INCOMPATIBLE, request.features.incompatible);
    for features in [INCOMPAT_OUTCOME_RECORDS, INCOMPAT_ORPHAN_RECORDS, 0] {
        let fixture = provision_with(features);
        let writes = fixture.device.write_count();
        let mut service = SlateService::start(fixture.device.clone(), None, NoAliases);
        assert!(!service.is_serving(), "features {features:#x}");
        assert_eq!(
            service.take_notices(),
            vec![Notice::MissingFeatures {
                missing: SERVICE_INCOMPATIBLE & !features
            }]
        );
        assert_eq!(fixture.device.write_count(), writes);
    }
}

/// #544 item 5 and #545 item 3: with nothing to submit, idle `run_once` calls retire the
/// records of boots older than the previous one; the loop ends by itself.
#[test]
fn r544_5_r545_3_idle_run_once_retires_old_records() {
    let fixture = provision();
    let mut service = start(&fixture, None);
    assert_eq!(
        create(&mut service, 5, 1, &fixture.home, b"a").status(),
        V2Status::Ok
    );
    drop(service);
    drop(start(&fixture, None));
    let mut service = start(&fixture, None);
    assert_eq!(service.boot_epoch(), 3);
    let coordinator = service.coordinator().unwrap();
    assert_eq!(coordinator.retiring(), 1);
    assert!(coordinator.housekeeping_pending());
    let mut steps = 0;
    while service.idle() {
        steps += 1;
        assert!(steps < 16, "idle keeps finding work");
    }
    assert!(service.stats().housekeeping_runs >= 1);
    assert_eq!(service.coordinator().unwrap().retiring(), 0);
    assert!(!service.coordinator().unwrap().housekeeping_pending());
    // Nothing pending: idle does nothing.
    let runs = service.stats().housekeeping_runs;
    assert!(!service.idle());
    assert_eq!(service.stats().housekeeping_runs, runs);
}

/// #545 item 3: while housekeeping is blocked (or failed), idle calls do not run it; a timer
/// tick or a client commit arms exactly one more try.
#[test]
fn r545_3_the_idle_loop_does_not_spin_when_housekeeping_is_blocked() {
    for (pending, blocked, failed, armed, runs) in [
        (false, false, false, false, false),
        (false, false, false, true, false),
        (true, false, false, false, true),
        (true, true, false, false, false),
        (true, false, true, false, false),
        (true, true, true, false, false),
        (true, true, false, true, true),
        (true, false, true, true, true),
    ] {
        assert_eq!(
            housekeeping_may_run(pending, blocked, failed, armed),
            runs,
            "{pending} {blocked} {failed} {armed}"
        );
    }

    let fixture = provision();
    let mut service = start(&fixture, None);
    // A temporary, abandoned when its session ends: orphan cleanup has work.
    let temp = call(
        &mut service,
        6,
        child(V2Op::CreateTemporary, 1, &fixture.home),
        &[],
    );
    assert_eq!(temp.status(), V2Status::Ok);
    service
        .coordinator_mut()
        .unwrap()
        .inject_faults(CoordinatorFaults {
            cleanup_refused_for_space: true,
            ..CoordinatorFaults::default()
        });
    service.session_ended(40 + 6, 6);
    assert!(service.coordinator().unwrap().orphans_waiting());
    // The session's record retires first; then cleanup is refused for space and waits.
    let mut steps = 0;
    while service.idle() {
        steps += 1;
        assert!(steps < 8, "idle keeps going while blocked");
    }
    assert!(service
        .coordinator()
        .unwrap()
        .housekeeping_blocked()
        .is_some());
    assert!(service.coordinator().unwrap().orphans_waiting());
    let runs = service.stats().housekeeping_runs;
    for _ in 0..10 {
        assert!(!service.idle());
    }
    assert_eq!(
        service.stats().housekeeping_runs,
        runs,
        "no spin while blocked"
    );
    service.timer_tick();
    assert!(!service.idle());
    assert_eq!(
        service.stats().housekeeping_runs,
        runs + 1,
        "one try per tick"
    );
    assert!(!service.idle());
    assert_eq!(service.stats().housekeeping_runs, runs + 1);
    // A client commit arms one try too.
    assert_eq!(
        create(&mut service, 7, 1, &fixture.home, b"x").status(),
        V2Status::Ok
    );
    service.idle();
    assert_eq!(service.stats().housekeeping_runs, runs + 2);
    // The fault cleared, a tick lets cleanup finish.
    service
        .coordinator_mut()
        .unwrap()
        .inject_faults(CoordinatorFaults::default());
    service.timer_tick();
    while service.idle() {}
    assert!(!service.coordinator().unwrap().orphans_waiting());
}

/// #544 item 6 as the owner reworded it (2026-12-08: never re-issued as a new request): an
/// unknown outcome is answered `UnknownOutcome` with no generation, and the service runs the
/// operation no further on its own: nothing is left queued in the reopened coordinator, which
/// serves on. The client's identical re-send is covered by the `p2*` tests below.
#[test]
fn r544_6_no_reissue_after_an_unknown_outcome() {
    let fixture = provision();
    let mut service = start(&fixture, None);
    assert_eq!(
        create(&mut service, 7, 1, &fixture.home, b"a").status(),
        V2Status::Ok
    );
    let first_copy_flush = fixture.device.flush_count() + 1;
    fixture.device.configure(|config| {
        config.failed_flushes = vec![FailedFlush {
            flush: first_copy_flush,
            error: BlockIoError::Transport(BlockTransportError::DeviceFault),
        }];
    });
    let maybe = create(&mut service, 7, 2, &fixture.home, b"maybe");
    assert_eq!(maybe.status(), V2Status::UnknownOutcome);
    assert_eq!(maybe.completion.generation, 0);
    assert!(maybe.output.is_empty());
    assert!(service.take_notices().contains(&Notice::Reopened));
    assert!(service.is_serving());
    let coordinator = service.coordinator().unwrap();
    assert_eq!(coordinator.queued(), 0, "nothing left to run again");
    assert_eq!(coordinator.held_payload(), 0);
    assert_eq!(service.stats().mutations, 2, "the service ran it once");
    // Idle steps and a tick re-issue nothing.
    let generation = service.coordinator().unwrap().volume().generation();
    service.timer_tick();
    while service.idle() {}
    assert_eq!(
        service.coordinator().unwrap().volume().generation(),
        generation
    );
    // Other clients carry on.
    assert_eq!(
        create(&mut service, 8, 1, &fixture.home, b"b").status(),
        V2Status::Ok
    );
}

/// #544 item 7 (with #545's write path): `Write` and `Truncate` go together: a file a client
/// grows it can cut back.
#[test]
fn r544_7_write_and_truncate_go_together() {
    let fixture = provision();
    let mut service = start(&fixture, None);
    let file = handle(&create(&mut service, 7, 1, &fixture.home, b"f"));
    let data: Vec<u8> = (0..10_000u32).map(|i| i as u8).collect();
    let wrote = write_at(&mut service, 7, 2, file, 0, &data);
    assert_eq!(wrote.status(), V2Status::Ok);
    let header = V2Header {
        sequence: 3,
        object_id: file.0,
        epoch: file.1,
        arg: 100,
        ..V2Header::new(V2Op::Truncate)
    };
    assert_eq!(call(&mut service, 7, header, &[]).status(), V2Status::Ok);
    let back = read_at(&mut service, 7, file, 0, 4096);
    assert_eq!(back.status(), V2Status::Ok);
    assert_eq!(back.output, data[..100]);
    let looked = lookup(&mut service, 7, &fixture.home, b"f");
    assert_eq!(looked.record().size, 100);
}

// --- #545 -----------------------------------------------------------------------------------

/// #545 item 2: begin, stage and commit run in one step; anything that fails before commit is
/// abandoned: nothing stays begun or held, and the sequence stays free (answered with no
/// generation).
#[test]
fn r545_2_one_step_per_request_and_abandon_what_cannot_finish() {
    let fixture = provision();
    let mut service = start(&fixture, None);
    let file = handle(&create(&mut service, 7, 1, &fixture.home, b"f"));
    // A write naming a stale epoch fails its target check after `begin`.
    let stale = write_at(&mut service, 7, 2, (file.0, file.1 + 1), 0, &[1; 4096]);
    assert_eq!(stale.status(), V2Status::Stale);
    assert_eq!(
        stale.completion.generation, 0,
        "not recorded: sequence 2 is free"
    );
    let coordinator = service.coordinator().unwrap();
    assert_eq!(coordinator.held_payload(), 0);
    assert_eq!(coordinator.queued(), 0);
    // A create in a folder outside the scope, the same way.
    let outside = create(&mut service, 7, 2, &fixture.outside, b"x");
    assert_eq!(outside.status(), V2Status::NotFound);
    assert_eq!(outside.completion.generation, 0);
    // Sequence 2 is still free, and the session is not left with a request outstanding.
    let ok = write_at(&mut service, 7, 2, file, 0, &[1; 4096]);
    assert_eq!(ok.status(), V2Status::Ok);
    assert_ne!(ok.completion.generation, 0);
    assert_eq!(service.coordinator().unwrap().held_payload(), 0);
    // A failure recorded by the commit (a taken name) uses its sequence: the generation says.
    let taken = create(&mut service, 7, 3, &fixture.home, b"f");
    assert_eq!(taken.status(), V2Status::Conflict);
    assert_ne!(taken.completion.generation, 0);
    // The same sequence: the identical request gets the recorded failure, another is refused
    // as using it.
    assert_eq!(
        create(&mut service, 7, 3, &fixture.home, b"f").bytes,
        taken.bytes
    );
    assert_eq!(
        create(&mut service, 7, 3, &fixture.home, b"g").status(),
        V2Status::SequenceUsed
    );
    assert_eq!(
        create(&mut service, 7, 4, &fixture.home, b"g").status(),
        V2Status::Ok
    );
    // A gap is refused without a record.
    let gap = create(&mut service, 7, 9, &fixture.home, b"h");
    assert_eq!(gap.status(), V2Status::Invalid);
    assert_eq!(gap.completion.generation, 0);
}

/// #545 item 4: only kernel-attested values become identity: the session, the capability
/// and the frame's epoch come from the kernel-written part of the frame, and a request with
/// no kernel session is refused before admission.
#[test]
fn r545_4_only_kernel_attested_session_ids_reach_the_coordinator() {
    let header = V2Header {
        sequence: 4,
        object_id: 1 << 63 | 5,
        epoch: 2,
        input_len: 1,
        ..V2Header::new(V2Op::Lookup)
    };
    let attestation = V2Attestation {
        holder: 41,
        session: 9,
        capability: CAP,
        rights: 3,
        capacity: 512,
    };
    let mut frame = ObjectServiceRequest {
        request_id: 1,
        op: OBJECT_OP_V2_REQUEST,
        object_id: header.object_id,
        len: 1,
        epoch: 77,
        offset: 0,
        flags: OBJECT_REQUEST_V2,
        app: 0,
        directory: CAP,
        payload: [0; OBJECT_MAX_PAYLOAD_BYTES],
    };
    frame.payload[..V2_HEADER_BYTES].copy_from_slice(&header.encode());
    frame.payload[V2_HEADER_BYTES..V2_HEADER_BYTES + V2_ATTESTATION_BYTES]
        .copy_from_slice(&attestation.encode());
    let request = decode_v2_frame(&frame).unwrap();
    assert_eq!(request.header, header);
    assert_eq!(
        request.attested,
        Attested {
            holder: 41,
            session: 9,
            capability: CAP,
            rights: 3,
            capacity: 512,
            epoch: 77,
        }
    );
    // Not a v2 frame: nothing decoded.
    for (op, flags) in [(OBJECT_OP_V2_REQUEST, 0), (1, OBJECT_REQUEST_V2)] {
        let other = ObjectServiceRequest { op, flags, ..frame };
        assert_eq!(decode_v2_frame(&other), None);
    }

    let fixture = provision();
    let mut service = start(&fixture, None);
    let counted = service.coordinator().unwrap().sessions_counted();
    let none = create(&mut service, 0, 1, &fixture.home, b"a");
    assert_eq!(none.status(), V2Status::Invalid);
    assert_eq!(service.coordinator().unwrap().sessions_counted(), counted);
}

/// Plants a kind 1 orphan record on a live, named file: an inconsistent orphan state.
fn plant_inconsistent_orphan(fixture: &Fixture) -> ObjectInfo {
    let mut volume = Volume::mount(fixture.device.clone(), MountOptions::default()).unwrap();
    let (named, _) = commit_objects(&mut volume, &ServiceNames, |w| {
        w.create(
            &fixture.scope,
            fixture.home.id,
            b"named",
            ObjectKind::File,
            None,
        )
    })
    .unwrap();
    let orphan = Orphan {
        dataset: named.dataset,
        object: named.id,
        epoch: named.epoch,
        kind: OrphanKind::Unlinked,
        session: SessionId::from_bytes([0; 16]),
        cursor: 0,
    };
    volume
        .commit(|tx| {
            let parts = tx.parts();
            parts
                .security
                .insert(
                    parts.store,
                    parts.space,
                    parts.generation,
                    &orphan.key(),
                    &orphan.encode(),
                )
                .map(|_| ())
        })
        .unwrap();
    named
}

/// #545 item 5: a fail-closed cleanup is reported to the person, once, saying no repair tool
/// exists; changes are refused and reads still answer.
#[test]
fn r545_5_cleanup_error_is_reported_and_no_repair_tool_exists() {
    let fixture = provision();
    plant_inconsistent_orphan(&fixture);
    // Found at open (#550): reported before the first request.
    let mut service = start_raw(&fixture, None);
    assert!(service.coordinator().unwrap().cleanup_error().is_some());
    let notices = service.take_notices();
    let reported: Vec<String> = notices
        .iter()
        .filter(|notice| matches!(notice, Notice::CleanupFailedClosed(_)))
        .map(|notice| notice.to_string())
        .collect();
    assert_eq!(reported.len(), 1, "{notices:?}");
    assert!(
        reported[0].contains("No repair tool exists"),
        "{}",
        reported[0]
    );
    assert!(service.coordinator().unwrap().cleanup_error().is_some());
    assert_eq!(
        create(&mut service, 7, 1, &fixture.home, b"x").status(),
        V2Status::Corrupt
    );
    service.timer_tick();
    while service.idle() {}
    assert!(service.take_notices().is_empty(), "reported once");
}

// --- #548 -----------------------------------------------------------------------------------

/// #548 item 6: no alias records yet (#706), so the service maps no fixed launch ID: with
/// `NoAliases` every request with a kernel session, through any capability, is `NotFound`, and
/// nothing is admitted.
#[test]
fn r548_without_alias_records_no_capability_reaches_anything() {
    let fixture = provision();
    let mut service = SlateService::start(fixture.device.clone(), None, NoAliases);
    assert!(service.is_serving());
    let counted = service.coordinator().unwrap().sessions_counted();
    for capability in [DOCUMENTS_DIRECTORY_ID, CAP, fixture.home.id] {
        let header = V2Header {
            sequence: 1,
            ..child(V2Op::CreateFile, 1, &fixture.home)
        };
        let mut out = vec![0u8; V2_MAX_SLICE_BYTES];
        let attested = Attested {
            capability,
            ..attested(7)
        };
        let mut header = header;
        header.input_len = 1;
        let written = service.serve(&V2Request { header, attested }, b"a", &mut out);
        let completion = V2Completion::decode(&out[..written]).unwrap();
        assert_eq!(completion.status, V2Status::NotFound);
        assert_eq!(completion.generation, 0);
    }
    assert_eq!(service.coordinator().unwrap().sessions_counted(), counted);
}

// --- #667 -----------------------------------------------------------------------------------

/// #667: a volume normal mount refuses (both copies of the newest selector slot destroyed) is
/// reported as such, serves nothing, writes nothing, never mounts the older state, and offers
/// the read-only administrative inspection only when asked.
#[test]
fn r667_a_refused_mount_is_reported_serves_nothing_and_offers_recovery() {
    let fixture = provision();
    let volume = Volume::mount(fixture.device.clone(), MountOptions::default()).unwrap();
    let generation = volume.generation();
    let device = volume.into_device();
    let mut raw = device.clone();
    let zero = vec![0u8; 512];
    for copy in 0..2 {
        raw.write_blocks(DISK.selector_lba(generation % 2, copy), 1, &zero)
            .unwrap();
    }
    raw.flush().unwrap();
    let writes = device.write_count();
    let scopes = Scopes(BTreeMap::from([(CAP, fixture.scope)]));
    let mut service = SlateService::start(device.clone(), None, scopes);
    assert!(!service.is_serving());
    let notices = service.take_notices();
    assert_eq!(
        notices,
        vec![Notice::MountRefused(SlateError::LatestStateNotEstablished)]
    );
    let text = notices[0].to_string();
    assert!(text.contains("refused normal mount"), "{text}");
    assert!(text.contains("no older state is mounted"), "{text}");
    assert!(text.contains("Administrative recovery"), "{text}");
    let refused = lookup(&mut service, 7, &fixture.home, b"x");
    assert_eq!(refused.status(), V2Status::Corrupt);
    assert!(!service.idle());
    assert_eq!(device.write_count(), writes, "nothing written");
    let inspection = service
        .into_recovery_inspection()
        .expect("the mount was refused")
        .expect("inspection opens a generation");
    assert!(inspection.report().may_be_older_than_acknowledged);
    assert!(inspection.report().generation < generation);
    assert_eq!(device.write_count(), writes, "inspection writes nothing");
}

// --- The rest -------------------------------------------------------------------------------

/// A same-boot restart with a requeued mutation (the kernel hands the in-service request to
/// the new instance): handed the epoch, the instance resumes and the same sequence returns the
/// recorded outcome; it was applied once. Negative control: `start_boot` instead runs the
/// request again (a second create, refused as taken) and refuses a later sequence as a gap.
#[test]
fn exactly_once_across_a_same_boot_restart_with_a_requeued_mutation() {
    let fixture = provision();
    let mut first = start(&fixture, None);
    let epoch = first.boot_epoch();
    let made = create(&mut first, 7, 1, &fixture.home, b"doc");
    assert_eq!(made.status(), V2Status::Ok);
    let renamed_from = {
        let mut input = vec![0u8; 64];
        let len = encode_v2_rename(b"doc", b"doc2", &mut input).unwrap();
        input.truncate(len);
        input
    };
    let rename = V2Header {
        arg: fixture.home.id,
        destination_epoch: fixture.home.epoch,
        ..child(V2Op::Rename, 2, &fixture.home)
    };
    let moved = call(&mut first, 7, rename, &renamed_from);
    assert_eq!(moved.status(), V2Status::Ok);
    // The instance dies before its completions reach the client; the kernel requeues.
    let device = first.into_device().unwrap();
    let mut second = start_on(device, &fixture, Some(epoch));
    assert_eq!(second.boot_epoch(), epoch);
    let again = call(&mut second, 7, rename, &renamed_from);
    assert_eq!(again.status(), V2Status::Ok);
    assert_eq!(
        again.bytes, moved.bytes,
        "the recorded answer, byte for byte"
    );
    let made_again = create(&mut second, 7, 1, &fixture.home, b"doc");
    assert_eq!(
        made_again.status(),
        V2Status::SequenceUsed,
        "older than the latest"
    );
    let listed = list(&mut second, 8, &fixture.home, V2_MAX_SLICE_BYTES as u64);
    assert_eq!(names_in(&listed), vec![b"doc2".to_vec()], "applied once");

    // Negative control: the same requeue after `start_boot`.
    let fixture = provision();
    let mut first = start(&fixture, None);
    let made = create(&mut first, 7, 1, &fixture.home, b"doc");
    assert_eq!(made.status(), V2Status::Ok);
    let device = first.into_device().unwrap();
    let mut wrong = start_on(device, &fixture, None);
    let rerun = create(&mut wrong, 7, 1, &fixture.home, b"doc");
    assert_eq!(
        rerun.status(),
        V2Status::Conflict,
        "the request ran a second time"
    );
    assert_ne!(rerun.completion.generation, made.completion.generation);
    let gap = call(
        &mut wrong,
        7,
        child(V2Op::CreateFolder, 3, &fixture.home),
        b"later",
    );
    assert_eq!(gap.status(), V2Status::Invalid, "refused as a gap");
}

/// Session end (#710) frees the session's admission slot and abandons its temporaries.
#[test]
fn a_session_end_frees_its_admission_slot_and_abandons_its_temporaries() {
    let fixture = provision();
    let mut service = start(&fixture, None);
    let temp = call(
        &mut service,
        1,
        child(V2Op::CreateTemporary, 1, &fixture.home),
        &[],
    );
    assert_eq!(temp.status(), V2Status::Ok);
    assert!(!service.coordinator().unwrap().orphans_waiting());
    // A mutation refused before its commit admits its session and writes no record.
    let admit = |service: &mut Service, session: u64| {
        create(service, session, 1, &fixture.outside, b"x").status()
    };
    for session in 2..=MAX_SESSIONS as u64 {
        assert_eq!(admit(&mut service, session), V2Status::NotFound);
    }
    assert_eq!(
        service.coordinator().unwrap().sessions_counted(),
        MAX_SESSIONS
    );
    assert_eq!(admit(&mut service, 5000), V2Status::TooManySessions);
    // A session with no record frees its slot at once.
    service.session_ended(40 + 2, 2);
    assert_eq!(admit(&mut service, 5000), V2Status::NotFound);
    // Session 1 holds a record and a temporary: its end abandons the temporary, and its slot
    // frees once housekeeping retires the record.
    assert_eq!(admit(&mut service, 5001), V2Status::TooManySessions);
    service.session_ended(40 + 1, 1);
    assert!(service.coordinator().unwrap().orphans_waiting());
    while service.idle() {}
    assert!(!service.coordinator().unwrap().orphans_waiting());
    assert_eq!(service.coordinator().unwrap().retiring(), 0);
    assert_eq!(admit(&mut service, 5001), V2Status::NotFound);
}

/// Unauthorised is absent: a source or a destination outside the capability's subtree is
/// `NotFound`, byte for byte the answer for an object that does not exist.
#[test]
fn out_of_scope_source_and_destination_answer_not_found_like_absence() {
    let fixture = provision();
    let mut service = start(&fixture, None);
    assert_eq!(
        create(&mut service, 7, 1, &fixture.home, b"a").status(),
        V2Status::Ok
    );
    let absent = ObjectInfo {
        id: fixture.outside.id + 1000,
        ..fixture.outside.clone()
    };
    // Source.
    let outside = lookup(&mut service, 7, &fixture.outside, b"a");
    let missing = lookup(&mut service, 7, &absent, b"a");
    assert_eq!(outside.status(), V2Status::NotFound);
    assert_eq!(outside.bytes, missing.bytes);
    let mut input = vec![0u8; 16];
    let len = encode_v2_rename(b"a", b"b", &mut input).unwrap();
    input.truncate(len);
    let from_outside = V2Header {
        arg: fixture.home.id,
        destination_epoch: fixture.home.epoch,
        ..child(V2Op::Rename, 2, &fixture.outside)
    };
    let from_absent = V2Header {
        object_id: absent.id,
        ..from_outside
    };
    let a = call(&mut service, 7, from_outside, &input);
    let b = call(&mut service, 7, from_absent, &input);
    assert_eq!(a.status(), V2Status::NotFound);
    assert_eq!(a.bytes, b.bytes);
    // Destination.
    let to_outside = V2Header {
        arg: fixture.outside.id,
        destination_epoch: fixture.outside.epoch,
        ..child(V2Op::Rename, 2, &fixture.home)
    };
    let to_absent = V2Header {
        arg: absent.id,
        ..to_outside
    };
    let a = call(&mut service, 7, to_outside, &input);
    let b = call(&mut service, 7, to_absent, &input);
    assert_eq!(a.status(), V2Status::NotFound);
    assert_eq!(a.bytes, b.bytes);
    // Nothing moved; sequence 2 is still free.
    assert_eq!(
        lookup(&mut service, 7, &fixture.home, b"a").status(),
        V2Status::Ok
    );
    assert_eq!(
        create(&mut service, 7, 2, &fixture.home, b"c").status(),
        V2Status::Ok
    );
}

/// A name of the full 255 bytes round-trips whole; a list slice too small for its record is
/// `TooLarge`, never a cut name; a longer name never reaches the engine.
#[test]
fn a_long_name_is_never_truncated() {
    let fixture = provision();
    let mut service = start(&fixture, None);
    let long = vec![b'n'; V2_NAME_MAX];
    let made = create(&mut service, 7, 1, &fixture.home, &long);
    assert_eq!(made.status(), V2Status::Ok);
    assert_eq!(made.record().name, long.as_slice());
    let listed = list(&mut service, 7, &fixture.home, V2_MAX_SLICE_BYTES as u64);
    assert_eq!(names_in(&listed), vec![long.clone()]);
    let record_len = listed.output.len() as u64;
    let tight = list(
        &mut service,
        7,
        &fixture.home,
        V2_COMPLETION_BYTES as u64 + record_len - 1,
    );
    assert_eq!(tight.status(), V2Status::TooLarge);
    assert!(tight.output.is_empty());
    let exact = list(
        &mut service,
        7,
        &fixture.home,
        V2_COMPLETION_BYTES as u64 + record_len,
    );
    assert_eq!(names_in(&exact), vec![long.clone()]);
    // 256 bytes: the kernel refuses the header; a service handed one anyway refuses it too.
    let longer = vec![b'n'; V2_NAME_MAX + 1];
    let header = V2Header {
        input_len: longer.len() as u64,
        ..child(V2Op::CreateFile, 2, &fixture.home)
    };
    assert!(header.validate().is_err());
    let mut out = vec![0u8; V2_MAX_SLICE_BYTES];
    let written = service.serve(
        &V2Request {
            header,
            attested: attested(7),
        },
        &longer,
        &mut out,
    );
    let completion = V2Completion::decode(&out[..written]).unwrap();
    assert_eq!(completion.status, V2Status::Invalid);
    assert_eq!(
        names_in(&list(
            &mut service,
            7,
            &fixture.home,
            V2_MAX_SLICE_BYTES as u64
        )),
        vec![long]
    );
}

/// The acceptance operations through v2: create, write, read, list, rename and remove; and
/// `COMMIT` is a no-op answered with the current generation, writing nothing.
#[test]
fn create_write_read_list_rename_remove_and_commit_through_v2() {
    let fixture = provision();
    let mut service = start(&fixture, None);
    let folder = create_folder(&mut service, 7, 1, &fixture.home, b"sub");
    let file = handle(&create(&mut service, 7, 2, &folder, b"one"));
    let data: Vec<u8> = (0..V2_MAX_DATA_BYTES).map(|i| (i % 251) as u8).collect();
    assert_eq!(
        write_at(&mut service, 7, 3, file, 4096, &data).status(),
        V2Status::Ok
    );
    let back = read_at(&mut service, 7, file, 4096, V2_MAX_DATA_BYTES as u64);
    assert_eq!(back.output, data);
    let mut input = vec![0u8; 16];
    let len = encode_v2_rename(b"one", b"two", &mut input).unwrap();
    input.truncate(len);
    let rename = V2Header {
        arg: fixture.home.id,
        destination_epoch: fixture.home.epoch,
        ..child(V2Op::Rename, 4, &folder)
    };
    let moved = call(&mut service, 7, rename, &input);
    assert_eq!(moved.status(), V2Status::Ok);
    assert_eq!(moved.record().name, b"two");
    assert_eq!(moved.record().kind, FolderEntryKind::File);
    assert_eq!(
        names_in(&list(
            &mut service,
            7,
            &fixture.home,
            V2_MAX_SLICE_BYTES as u64
        )),
        vec![b"sub".to_vec(), b"two".to_vec()]
    );
    let writes = fixture.device.write_count();
    let committed = call(&mut service, 7, V2Header::new(V2Op::Commit), &[]);
    assert_eq!(committed.status(), V2Status::Ok);
    assert_eq!(
        committed.completion.generation,
        service.coordinator().unwrap().volume().generation()
    );
    assert_eq!(
        fixture.device.write_count(),
        writes,
        "nothing pending, nothing written"
    );
    let removed = call(
        &mut service,
        7,
        child(V2Op::Remove, 5, &fixture.home),
        b"two",
    );
    assert_eq!(removed.status(), V2Status::Ok);
    assert_eq!(
        lookup(&mut service, 7, &fixture.home, b"two").status(),
        V2Status::NotFound
    );
    // A capability the kernel cannot mint from a v2 completion yet.
    let open = V2Header {
        object_id: folder.id,
        epoch: folder.epoch,
        ..V2Header::new(V2Op::OpenFolder)
    };
    assert_eq!(
        call(&mut service, 7, open, &[]).status(),
        V2Status::Unsupported
    );
}

fn create_folder(
    service: &mut Service,
    session: u64,
    sequence: u64,
    parent: &ObjectInfo,
    name: &[u8],
) -> ObjectInfo {
    let reply = call(
        service,
        session,
        child(V2Op::CreateFolder, sequence, parent),
        name,
    );
    assert_eq!(reply.status(), V2Status::Ok);
    let record = reply.record();
    ObjectInfo {
        dataset: record.dataset,
        id: record.id,
        epoch: record.epoch,
        parent: parent.id,
        revision: record.revision,
        length: 0,
        kind: ObjectKind::Folder,
        name: name.to_vec(),
    }
}

/// A streaming save through a temporary: create-temporary, writes, link.
#[test]
fn a_temporary_is_written_and_linked_through_v2() {
    let fixture = provision();
    let mut service = start(&fixture, None);
    let temp = call(
        &mut service,
        7,
        child(V2Op::CreateTemporary, 1, &fixture.home),
        &[],
    );
    assert_eq!(temp.status(), V2Status::Ok);
    let file = handle(&temp);
    assert_eq!(
        write_at(&mut service, 7, 2, file, 0, b"saved").status(),
        V2Status::Ok
    );
    // Another session does not reach it.
    assert_eq!(
        read_at(&mut service, 8, file, 0, 5).status(),
        V2Status::NotFound
    );
    let link = V2Header {
        sequence: 3,
        object_id: file.0,
        epoch: file.1,
        arg: fixture.home.id,
        ..V2Header::new(V2Op::Link)
    };
    let linked = call(&mut service, 7, link, b"saved.txt");
    assert_eq!(linked.status(), V2Status::Ok);
    assert_eq!(linked.record().name, b"saved.txt");
    assert_eq!(read_at(&mut service, 8, file, 0, 5).output, b"saved");
}

/// One app streaming a large write does not hold up another: each 64 KiB request completes
/// alone, and the other session's requests are answered between them.
#[test]
fn unrelated_sessions_progress_while_one_streams_a_large_write() {
    let fixture = provision();
    let mut service = start(&fixture, None);
    let big = handle(&create(&mut service, 7, 1, &fixture.home, b"big"));
    let chunk = vec![0x5A; V2_MAX_DATA_BYTES];
    for index in 0..16u64 {
        let wrote = write_at(
            &mut service,
            7,
            2 + index,
            big,
            index * chunk.len() as u64,
            &chunk,
        );
        assert_eq!(wrote.status(), V2Status::Ok);
        let name = format!("small-{index}");
        let other = create(&mut service, 8, 1 + index, &fixture.home, name.as_bytes());
        assert_eq!(other.status(), V2Status::Ok, "{index}");
        assert!(other.completion.generation > wrote.completion.generation);
    }
    let looked = lookup(&mut service, 9, &fixture.home, b"big");
    assert_eq!(looked.record().size, 16 * V2_MAX_DATA_BYTES as u64);
}

// --- Detection ------------------------------------------------------------------------------

/// Detection reads and never writes; a SlateFS volume whose page-0 selector copy is gone is
/// still SlateFS (the v4 probe alone would call it blank and format it).
#[test]
fn detection_routes_blank_and_v4_disks_to_v4_untouched_and_never_writes() {
    let mut blank = DISK.device(FaultConfig::default());
    assert_eq!(detect(&mut blank).unwrap(), DiskKind::Blank);
    assert!(DiskKind::Blank.is_v4_path());
    assert_eq!(blank.write_count(), 0);

    let v4 = DISK.device(FaultConfig::default());
    let (store, _) = ObjectStore::open(v4.clone()).unwrap();
    drop(store);
    let writes = v4.write_count();
    let mut probe = v4.clone();
    assert_eq!(detect(&mut probe).unwrap(), DiskKind::V4);
    assert!(DiskKind::V4.is_v4_path());
    assert_eq!(v4.write_count(), writes);

    let fixture = provision();
    let mut slatefs = fixture.device.clone();
    let writes = slatefs.write_count();
    assert_eq!(detect(&mut slatefs).unwrap(), DiskKind::SlateFs);
    assert!(!DiskKind::SlateFs.is_v4_path());
    assert_eq!(slatefs.write_count(), writes);

    // Page 0's copy destroyed: both v4 superblock blocks read zero.
    let zero = vec![0u8; 512];
    slatefs.write_blocks(0, 1, &zero).unwrap();
    slatefs.flush().unwrap();
    assert_eq!(
        clean_slate_store::probe(&mut slatefs.clone()).unwrap(),
        clean_slate_store::Probe::Blank,
        "the hazard: v4 alone would format it"
    );
    let writes = slatefs.write_count();
    assert_eq!(detect(&mut slatefs).unwrap(), DiskKind::SlateFs);
    assert_eq!(slatefs.write_count(), writes);

    let mut unknown = DISK.device(FaultConfig::default());
    unknown.write_blocks(0, 1, &[0xA5; 512]).unwrap();
    unknown.flush().unwrap();
    let writes = unknown.write_count();
    assert_eq!(detect(&mut unknown).unwrap(), DiskKind::Unknown);
    assert!(DiskKind::Unknown.is_v4_path());
    assert_eq!(unknown.write_count(), writes);
}

// --- Memory ---------------------------------------------------------------------------------

/// The 8 MiB budget by checked arithmetic over the real constants.
#[test]
fn the_memory_budget_adds_up_within_eight_mib() {
    let budget = memory_budget(SERVICE_CACHE_BYTES, SERVICE_HELD_PAYLOAD_BYTES).unwrap();
    assert_eq!(budget.heap, 8 * 1024 * 1024);
    assert_eq!(budget.cache, 4 * 1024 * 1024);
    assert_eq!(budget.dirty_plan, 1_310_720);
    assert_eq!(budget.held_payload, 64 * 1024);
    assert_eq!(budget.cache_index, 1024 * CACHE_INDEX_BYTES_PER_PAGE);
    assert_eq!(
        budget.cache
            + budget.dirty_plan
            + budget.held_payload
            + budget.cache_index
            + budget.ipc
            + budget.session_tables
            + budget.transaction_working
            + budget.remainder,
        SERVICE_HEAP_BYTES
    );
    eprintln!("service budget: {budget:?}");
    // Owner decision 2026-12-09 (#719): the transaction working memory was carved out of the
    // remainder as its own line; the line plus the remainder keep the old floor.
    assert!(
        budget.remainder >= 2 * 1024 * 1024 - TRANSACTION_WORKING_BYTES,
        "{budget:?}"
    );
    assert!(
        budget.remainder + budget.transaction_working >= 2 * 1024 * 1024,
        "{budget:?}"
    );
    // The coordinator's default held payload (1 MiB) still fits; a heap-sized cache does not.
    assert!(memory_budget(SERVICE_CACHE_BYTES, 1 << 20).is_ok());
    assert!(memory_budget(SERVICE_HEAP_BYTES, SERVICE_HELD_PAYLOAD_BYTES).is_err());
    assert!(memory_budget(usize::MAX, 0).is_err());
}

// --- Review round 1 -------------------------------------------------------------------------

/// Fails the flush that makes the next commit's first selector copy durable: the commit's
/// outcome is unknown to the service, though the copy is written (and the reopen's flush makes
/// it durable).
fn fail_first_copy_flush(device: &FaultDevice) {
    let flush = device.flush_count() + 1;
    device.configure(|config| {
        config.failed_flushes = vec![FailedFlush {
            flush,
            error: BlockIoError::Transport(BlockTransportError::DeviceFault),
        }];
    });
}

/// Fails the next commit's first flush (its pages, before any selector): not durable.
fn fail_pages_flush(device: &FaultDevice) {
    let flush = device.flush_count();
    device.configure(|config| {
        config.failed_flushes = vec![FailedFlush {
            flush,
            error: BlockIoError::Transport(BlockTransportError::DeviceFault),
        }];
    });
}

/// The reviewer's P2 (owner ruling 2026-12-08): after an unknown outcome a different request on
/// the same sequence is refused, nothing run, and never answered with the earlier outcome.
#[test]
fn p2_a_different_request_on_a_used_sequence_is_refused() {
    let fixture = provision();
    let mut service = start(&fixture, None);
    let file = handle(&create(&mut service, 7, 1, &fixture.home, b"f"));
    fail_first_copy_flush(&fixture.device);
    let wrote = write_at(&mut service, 7, 2, file, 0, b"durable");
    assert_eq!(wrote.status(), V2Status::UnknownOutcome);
    let other = create(&mut service, 7, 2, &fixture.home, b"next");
    assert_eq!(
        other.status(),
        V2Status::SequenceUsed,
        "a different request on sequence 2"
    );
    assert_ne!(other.completion.generation, 0, "the sequence is used");
    assert_eq!(
        other.output,
        2u64.to_le_bytes(),
        "the latest recorded sequence"
    );
    assert_eq!(
        lookup(&mut service, 8, &fixture.home, b"next").status(),
        V2Status::NotFound
    );
}

/// P2b: the identical re-send after an unknown outcome is the inquiry: the write was durable,
/// so it returns the recorded Ok and runs nothing.
#[test]
fn p2b_an_identical_resend_after_an_unknown_outcome_returns_the_recorded_ok() {
    let fixture = provision();
    let mut service = start(&fixture, None);
    let file = handle(&create(&mut service, 7, 1, &fixture.home, b"f"));
    fail_first_copy_flush(&fixture.device);
    assert_eq!(
        write_at(&mut service, 7, 2, file, 0, b"durable").status(),
        V2Status::UnknownOutcome
    );
    let generation = service.coordinator().unwrap().volume().generation();
    let again = write_at(&mut service, 7, 2, file, 0, b"durable");
    assert_eq!(again.status(), V2Status::Ok);
    assert_ne!(again.completion.generation, 0);
    assert_eq!(
        service.coordinator().unwrap().volume().generation(),
        generation,
        "nothing ran"
    );
    assert_eq!(read_at(&mut service, 7, file, 0, 16).output, b"durable");
}

/// An identical re-send after an unknown outcome that was not durable runs exactly once.
#[test]
fn an_identical_resend_after_an_unknown_outcome_that_was_not_durable_runs_once() {
    let fixture = provision();
    let mut service = start(&fixture, None);
    let file = handle(&create(&mut service, 7, 1, &fixture.home, b"f"));
    let before = service.coordinator().unwrap().volume().generation();
    fail_pages_flush(&fixture.device);
    assert_eq!(
        write_at(&mut service, 7, 2, file, 0, b"lost").status(),
        V2Status::UnknownOutcome
    );
    assert_eq!(service.coordinator().unwrap().volume().generation(), before);
    assert_eq!(read_at(&mut service, 7, file, 0, 16).output, b"");
    let again = write_at(&mut service, 7, 2, file, 0, b"lost");
    assert_eq!(again.status(), V2Status::Ok);
    assert_eq!(again.completion.generation, before + 1, "one commit");
    let twice = write_at(&mut service, 7, 2, file, 0, b"lost");
    assert_eq!(twice.bytes, again.bytes, "then the recorded answer");
    assert_eq!(
        service.coordinator().unwrap().volume().generation(),
        before + 1
    );
}

/// The reviewer's P3: a reopen after an unknown outcome keeps the sessions ended before it:
/// their records are still retired this boot and free their admission slots.
#[test]
fn p3_a_reopen_keeps_ended_sessions_retiring() {
    let fixture = provision();
    let mut service = start(&fixture, None);
    assert_eq!(
        create(&mut service, 5, 1, &fixture.home, b"a").status(),
        V2Status::Ok
    );
    service.session_ended(40 + 5, 5);
    let file = handle(&create(&mut service, 7, 1, &fixture.home, b"f"));
    fail_first_copy_flush(&fixture.device);
    assert_eq!(
        write_at(&mut service, 7, 2, file, 0, b"x").status(),
        V2Status::UnknownOutcome
    );
    service.timer_tick();
    while service.idle() {}
    assert_eq!(service.coordinator().unwrap().retiring(), 0);
    assert_eq!(
        service.coordinator().unwrap().sessions_counted(),
        1,
        "only session 7 still counts"
    );
}

/// Reads take no admission slot: more read-only clients than `MAX_SESSIONS` all answer.
#[test]
fn read_only_clients_take_no_admission_slots() {
    let fixture = provision();
    let mut service = start(&fixture, None);
    // Each read-only client ends (as the kernel says when its process exits), which frees its
    // holder binding at once: it was never admitted and holds no record.
    for session in 1..=MAX_SESSIONS as u64 + 10 {
        assert_eq!(
            lookup(&mut service, session, &fixture.home, b"none").status(),
            V2Status::NotFound,
            "{session}"
        );
        service.session_ended(40 + session, session);
    }
    assert_eq!(service.coordinator().unwrap().sessions_counted(), 0);
    assert_eq!(service.holder_bindings(), 0);
    assert_eq!(service.take_acknowledgeable().len(), MAX_SESSIONS + 10);
    assert_eq!(
        create(&mut service, 1, 1, &fixture.home, b"a").status(),
        V2Status::Ok
    );
}

/// Owner ruling 2026-12-08: once the coordinator failed closed, every client request, reads
/// included, answers `Corrupt`, for an admitted and a never-admitted session alike, byte for
/// byte the same whether the object exists or not.
#[test]
fn every_client_request_answers_corrupt_on_a_failed_closed_volume() {
    let fixture = provision();
    let mut first = start(&fixture, None);
    let epoch = first.boot_epoch();
    let file = handle(&create(&mut first, 7, 1, &fixture.home, b"a"));
    drop(first.into_device());
    plant_inconsistent_orphan(&fixture);
    let mut service = start(&fixture, Some(epoch));
    assert!(service.coordinator().unwrap().cleanup_error().is_some());
    let absent_folder = ObjectInfo {
        id: fixture.home.id + 1000,
        ..fixture.home.clone()
    };
    for session in [7, 9] {
        let present = lookup(&mut service, session, &fixture.home, b"named");
        let absent = lookup(&mut service, session, &fixture.home, b"absent");
        assert_eq!(present.status(), V2Status::Corrupt, "session {session}");
        assert_eq!(present.completion.generation, 0);
        assert_eq!(present.bytes, absent.bytes);
        let read = read_at(&mut service, session, file, 0, 16);
        let unread = read_at(&mut service, session, (file.0 + 1000, file.1), 0, 16);
        assert_eq!(read.status(), V2Status::Corrupt);
        assert_eq!(read.bytes, unread.bytes);
        let listed = list(
            &mut service,
            session,
            &fixture.home,
            V2_MAX_SLICE_BYTES as u64,
        );
        let unlisted = list(
            &mut service,
            session,
            &absent_folder,
            V2_MAX_SLICE_BYTES as u64,
        );
        assert_eq!(listed.status(), V2Status::Corrupt);
        assert_eq!(listed.bytes, unlisted.bytes);
        let committed = call(&mut service, session, V2Header::new(V2Op::Commit), &[]);
        assert_eq!(committed.status(), V2Status::Corrupt);
        assert_eq!(
            create(&mut service, session, 2, &fixture.home, b"x").status(),
            V2Status::Corrupt
        );
    }
}

/// The reviewer's P6: a SlateFS volume whose four selector sectors are zeroed but whose trees
/// are intact is not blank: the v4 path must refuse it, never format it. A truly blank disk is
/// blank.
#[test]
fn p6_a_volume_with_zeroed_selectors_is_unknown_not_blank() {
    let fixture = provision();
    let mut device = fixture.device.clone();
    let zero = vec![0u8; 512];
    for slot in 0..2 {
        for copy in 0..2 {
            device
                .write_blocks(DISK.selector_lba(slot, copy), 1, &zero)
                .unwrap();
        }
    }
    device.flush().unwrap();
    assert_eq!(detect(&mut device).unwrap(), DiskKind::Unknown);
    let mut blank = DISK.device(FaultConfig::default());
    assert_eq!(detect(&mut blank).unwrap(), DiskKind::Blank);
}

/// `COMMIT` is checked like every request: a missing session is `Invalid`, an unresolved
/// capability `NotFound`, both with no generation.
#[test]
fn commit_is_checked_like_every_request() {
    let fixture = provision();
    let mut service = SlateService::start(fixture.device.clone(), None, NoAliases);
    assert!(service.is_serving());
    for (session, status) in [(0, V2Status::Invalid), (7, V2Status::NotFound)] {
        let header = V2Header::new(V2Op::Commit);
        let mut out = vec![0u8; V2_MAX_SLICE_BYTES];
        let written = service.serve(
            &V2Request {
                header,
                attested: attested(session),
            },
            &[],
            &mut out,
        );
        let completion = V2Completion::decode(&out[..written]).unwrap();
        assert_eq!(completion.status, status, "session {session}");
        assert_eq!(completion.generation, 0);
    }
}

/// A session number is bound to the holder that first used it: another holder presenting it
/// is refused.
#[test]
fn a_session_is_bound_to_the_holder_that_first_used_it() {
    let fixture = provision();
    let mut service = start(&fixture, None);
    assert_eq!(
        create(&mut service, 7, 1, &fixture.home, b"a").status(),
        V2Status::Ok
    );
    let stranger = Attested {
        holder: 999,
        ..attested(7)
    };
    let header = V2Header {
        input_len: 1,
        ..child(V2Op::CreateFile, 2, &fixture.home)
    };
    assert_eq!(
        call_with(&mut service, stranger, header, b"b").status(),
        V2Status::Invalid
    );
    let read = V2Header {
        input_len: 1,
        ..child(V2Op::Lookup, 0, &fixture.home)
    };
    assert_eq!(
        call_with(&mut service, stranger, read, b"a").status(),
        V2Status::Invalid
    );
    assert_eq!(
        create(&mut service, 7, 2, &fixture.home, b"b").status(),
        V2Status::Ok
    );
}

/// A degraded volume the service refuses (a missing feature, a mismatched epoch) is refused
/// before anything is written: the redundancy restore of a read-write mount never runs.
#[test]
fn a_degraded_volume_refused_before_mounting_writes_nothing() {
    for (features, handed_over) in [
        (INCOMPAT_OUTCOME_RECORDS, None),
        (SERVICE_INCOMPATIBLE, Some(42)),
    ] {
        let fixture = provision_with(features);
        let volume = Volume::mount(fixture.device.clone(), MountOptions::default()).unwrap();
        let generation = volume.generation();
        drop(volume);
        let mut raw = fixture.device.clone();
        raw.write_blocks(DISK.selector_lba(generation % 2, 1), 1, &[0u8; 512])
            .unwrap();
        raw.flush().unwrap();
        let writes = fixture.device.write_count();
        let mut service = SlateService::start(fixture.device.clone(), handed_over, NoAliases);
        assert!(!service.is_serving());
        assert_eq!(
            fixture.device.write_count(),
            writes,
            "{features:#x} {handed_over:?}"
        );
        let notices = service.take_notices();
        match handed_over {
            None => assert_eq!(
                notices,
                vec![Notice::MissingFeatures {
                    missing: SERVICE_INCOMPATIBLE & !INCOMPAT_OUTCOME_RECORDS
                }]
            ),
            Some(_) => assert!(matches!(notices.as_slice(), [Notice::BootRefused(_)])),
        }
    }
}

/// Sets up three boots so the first boot's outcome record waits for retirement.
fn with_record_to_retire() -> (Fixture, Service) {
    let fixture = provision();
    let mut service = start(&fixture, None);
    assert_eq!(
        create(&mut service, 5, 1, &fixture.home, b"a").status(),
        V2Status::Ok
    );
    drop(service);
    drop(start(&fixture, None));
    let service = start(&fixture, None);
    assert_eq!(service.coordinator().unwrap().retiring(), 1);
    (fixture, service)
}

/// Sustained requests never let `idle` run; `after_completion` still moves housekeeping, one
/// step every `HOUSEKEEPING_EVERY` served requests. Negative control: without it, retirement
/// never runs under the same load.
#[test]
fn housekeeping_progresses_under_requests_that_never_let_the_queue_empty() {
    let (fixture, mut service) = with_record_to_retire();
    let mut steps = 0;
    for _ in 0..2 * HOUSEKEEPING_EVERY {
        let _ = lookup(&mut service, 9, &fixture.home, b"a");
        steps += u32::from(service.after_completion());
    }
    assert_eq!(steps, 2, "one step every {HOUSEKEEPING_EVERY} requests");
    assert_eq!(service.coordinator().unwrap().retiring(), 0);
    assert!(service.stats().housekeeping_runs >= 1);

    let (fixture, mut service) = with_record_to_retire();
    for _ in 0..2 * HOUSEKEEPING_EVERY {
        let _ = lookup(&mut service, 9, &fixture.home, b"a");
    }
    assert_eq!(service.coordinator().unwrap().retiring(), 1, "starved");
    assert_eq!(service.stats().housekeeping_runs, 0);
}

/// Memory outside the budget stays bounded: an end the coordinator does not take records
/// nothing; ends are not queued while failed closed; notices keep one of each kind.
#[test]
fn ended_sessions_queued_ends_and_notices_stay_bounded() {
    let fixture = provision();
    let mut service = start(&fixture, None);
    for session in 1..=10_000 {
        service.session_ended(40 + session, session);
    }
    assert_eq!(
        service.ended_sessions(),
        (0, 0),
        "never admitted: nothing kept"
    );

    let file = handle(&create(&mut service, 7, 1, &fixture.home, b"f"));
    for sequence in 2..5 {
        fail_first_copy_flush(&fixture.device);
        assert_eq!(
            write_at(&mut service, 7, sequence, file, 0, b"x").status(),
            V2Status::UnknownOutcome
        );
        // The identical re-send finds the recorded outcome.
        assert_eq!(
            write_at(&mut service, 7, sequence, file, 0, b"x").status(),
            V2Status::Ok
        );
    }
    let notices = service.take_notices();
    assert_eq!(
        notices
            .iter()
            .filter(|notice| **notice == Notice::Reopened)
            .count(),
        1
    );
    assert!(
        notices.contains(&Notice::Dropped {
            kind: "reopened",
            count: 2
        }),
        "{notices:?}"
    );

    let fixture = provision();
    plant_inconsistent_orphan(&fixture);
    let mut service = start(&fixture, None);
    while service.idle() {}
    assert!(service.coordinator().unwrap().cleanup_error().is_some());
    for session in 1..=100 {
        service.session_ended(40 + session, session);
    }
    assert_eq!(service.ended_sessions(), (0, 0));
    assert_eq!(service.stats().ends_dropped, 100);
}

/// Session ends are bounded per step: a reopen re-presents every ended session that still has
/// a record, and `idle` takes at most `ENDS_PER_STEP` of them a step.
#[test]
fn session_ends_are_bounded_per_step() {
    let fixture = provision();
    let mut service = start(&fixture, None);
    for session in 1..=10 {
        let name = format!("s{session}");
        assert_eq!(
            create(&mut service, session, 1, &fixture.home, name.as_bytes()).status(),
            V2Status::Ok
        );
        service.session_ended(40 + session, session);
    }
    assert_eq!(service.ended_sessions(), (10, 0));
    let file = handle(&create(&mut service, 20, 1, &fixture.home, b"f"));
    fail_first_copy_flush(&fixture.device);
    assert_eq!(
        write_at(&mut service, 20, 2, file, 0, b"x").status(),
        V2Status::UnknownOutcome
    );
    assert_eq!(
        service.ended_sessions(),
        (10, 10),
        "re-presented after the reopen, still refused meanwhile"
    );
    assert!(service.idle());
    assert_eq!(service.ended_sessions().1, 10 - ENDS_PER_STEP);
    while service.idle() {}
    assert_eq!(service.ended_sessions(), (0, 0));
    assert_eq!(service.coordinator().unwrap().retiring(), 0);
    assert_eq!(service.coordinator().unwrap().sessions_counted(), 1);
}

/// The request tag covers every field and the whole input, and the capability.
#[test]
fn the_request_tag_covers_the_whole_request() {
    let base = V2Header {
        sequence: 3,
        object_id: 1 << 63 | 9,
        epoch: 2,
        arg: 4096,
        input_len: 5,
        ..V2Header::new(V2Op::WriteAt)
    };
    let tag = request_tag(&base, b"hello", CAP);
    assert_eq!(
        request_tag(
            &V2Header {
                sequence: 4,
                ..base
            },
            b"hello",
            CAP
        ),
        tag,
        "the sequence is not part of it"
    );
    for other in [
        request_tag(&base, b"hellp", CAP),
        request_tag(&base, b"hello", CAP + 1),
        request_tag(&V2Header { arg: 4097, ..base }, b"hello", CAP),
        request_tag(&V2Header { epoch: 3, ..base }, b"hello", CAP),
        request_tag(
            &V2Header {
                object_id: base.object_id + 1,
                ..base
            },
            b"hello",
            CAP,
        ),
        request_tag(
            &V2Header {
                op: V2Op::CreateFile,
                ..base
            },
            b"hello",
            CAP,
        ),
        request_tag(
            &V2Header {
                expected_revision: 1,
                ..base
            },
            b"hello",
            CAP,
        ),
        request_tag(
            &V2Header {
                destination_epoch: 1,
                ..base
            },
            b"hello",
            CAP,
        ),
    ] {
        assert_ne!(other, tag);
    }
}

// --- Review round 2 -------------------------------------------------------------------------

/// The reviewer's 3,000-session probe: sessions that write and end leave nothing behind once
/// their records are retired.
#[test]
fn ended_sessions_are_forgotten_once_their_records_retire() {
    let fixture = provision();
    let mut service = start(&fixture, None);
    for session in 1..=3_000u64 {
        let name = format!("p{session}");
        assert_eq!(
            create(&mut service, session, 1, &fixture.home, name.as_bytes()).status(),
            V2Status::Ok,
            "{session}"
        );
        service.session_ended(40 + session, session);
        if session % 100 == 0 {
            while service.idle() {}
        }
    }
    while service.idle() {}
    assert_eq!(service.ended_sessions(), (0, 0));
    assert_eq!(service.coordinator().unwrap().retiring(), 0);
    assert_eq!(service.coordinator().unwrap().sessions_counted(), 0);
}

/// What the completion of a mutation tells its client: a non-zero generation means the
/// sequence is used, without exception; 0 means nothing was recorded and it is free.
#[test]
fn a_mutations_status_and_generation_say_what_the_client_does_next() {
    let fixture = provision();
    let mut service = start(&fixture, None);
    // Ok, recorded: the sequence is used.
    let made = create(&mut service, 7, 1, &fixture.home, b"a");
    assert_eq!(made.status(), V2Status::Ok);
    assert_ne!(made.completion.generation, 0);
    // A recorded failure of this request: used.
    let taken = create(&mut service, 7, 2, &fixture.home, b"a");
    assert_eq!(taken.status(), V2Status::Conflict);
    assert_ne!(taken.completion.generation, 0);
    // A different request on the latest sequence: SequenceUsed, with the recorded generation.
    let other = create(&mut service, 7, 2, &fixture.home, b"b");
    assert_eq!(other.status(), V2Status::SequenceUsed);
    assert_eq!(other.completion.generation, taken.completion.generation);
    // An older sequence, identical or not: SequenceUsed, non-zero.
    for name in [&b"a"[..], b"c"] {
        let older = create(&mut service, 7, 1, &fixture.home, name);
        assert_eq!(older.status(), V2Status::SequenceUsed);
        assert_ne!(older.completion.generation, 0);
    }
    // The identical request through another capability is a different request.
    let header = V2Header {
        input_len: 1,
        ..child(V2Op::CreateFile, 2, &fixture.home)
    };
    let elsewhere = call_with(
        &mut service,
        Attested {
            capability: CAP2,
            ..attested(7)
        },
        header,
        b"a",
    );
    assert_eq!(elsewhere.status(), V2Status::SequenceUsed);
    // Refused before any record (a target out of scope): free, generation 0.
    let refused = create(&mut service, 7, 3, &fixture.outside, b"x");
    assert_eq!(refused.status(), V2Status::NotFound);
    assert_eq!(refused.completion.generation, 0);
    // A gap: free, generation 0.
    let gap = create(&mut service, 7, 9, &fixture.home, b"x");
    assert_eq!(gap.status(), V2Status::Invalid);
    assert_eq!(gap.completion.generation, 0);
    // Unknown: generation 0; the identical re-send finds out.
    let file = handle(&create(&mut service, 7, 3, &fixture.home, b"f"));
    fail_first_copy_flush(&fixture.device);
    let unknown = write_at(&mut service, 7, 4, file, 0, b"x");
    assert_eq!(unknown.status(), V2Status::UnknownOutcome);
    assert_eq!(unknown.completion.generation, 0);
    let resent = write_at(&mut service, 7, 4, file, 0, b"x");
    assert_eq!(resent.status(), V2Status::Ok);
    assert_ne!(resent.completion.generation, 0);
}

/// Holder bindings: made by the first request of any kind, kept across a reopen.
#[test]
fn a_holder_binding_is_made_by_any_request_and_survives_a_reopen() {
    let fixture = provision();
    let mut service = start(&fixture, None);
    // A read binds session 9 to its holder.
    assert_eq!(
        lookup(&mut service, 9, &fixture.home, b"none").status(),
        V2Status::NotFound
    );
    let stranger = |session| Attested {
        holder: 999,
        ..attested(session)
    };
    let read = V2Header {
        input_len: 1,
        ..child(V2Op::Lookup, 0, &fixture.home)
    };
    assert_eq!(
        call_with(&mut service, stranger(9), read, b"a").status(),
        V2Status::Invalid
    );
    // A reopen keeps the bindings of session 7 (a writer) and 9.
    let file = handle(&create(&mut service, 7, 1, &fixture.home, b"f"));
    fail_first_copy_flush(&fixture.device);
    assert_eq!(
        write_at(&mut service, 7, 2, file, 0, b"x").status(),
        V2Status::UnknownOutcome
    );
    assert!(service.take_notices().contains(&Notice::Reopened));
    for session in [7, 9] {
        assert_eq!(
            call_with(&mut service, stranger(session), read, b"a").status(),
            V2Status::Invalid,
            "{session}"
        );
    }
}

/// #710's acknowledgement: an end is offered for acknowledgement only once the session's
/// abandonment is durable and its outcome record retired, never while the record waits, and so
/// across a reopen; an end the coordinator has nothing for is offered at once; an end dropped
/// while failed closed is never offered.
#[test]
fn an_end_is_acknowledgeable_only_once_its_record_is_retired() {
    let fixture = provision();
    let mut service = start(&fixture, None);
    assert_eq!(
        create(&mut service, 5, 1, &fixture.home, b"a").status(),
        V2Status::Ok
    );
    service.session_ended(45, 5);
    assert_eq!(
        service.take_acknowledgeable(),
        vec![],
        "record still waiting"
    );
    assert_eq!(service.ended_sessions(), (1, 0));
    while service.idle() {}
    assert_eq!(
        service.take_acknowledgeable(),
        vec![SessionEnd {
            holder: 45,
            session: 5
        }]
    );
    assert_eq!(service.ended_sessions(), (0, 0));
    // Never admitted, no record: at once.
    service.session_ended(46, 6);
    assert_eq!(
        service.take_acknowledgeable(),
        vec![SessionEnd {
            holder: 46,
            session: 6
        }]
    );
    // Across a reopen: still not acknowledgeable until retired.
    assert_eq!(
        create(&mut service, 8, 1, &fixture.home, b"b").status(),
        V2Status::Ok
    );
    service.session_ended(48, 8);
    let file = handle(&create(&mut service, 7, 1, &fixture.home, b"f"));
    fail_first_copy_flush(&fixture.device);
    assert_eq!(
        write_at(&mut service, 7, 2, file, 0, b"x").status(),
        V2Status::UnknownOutcome
    );
    assert_eq!(service.take_acknowledgeable(), vec![]);
    while service.idle() {}
    assert_eq!(
        service.take_acknowledgeable(),
        vec![SessionEnd {
            holder: 48,
            session: 8
        }]
    );
    // Failed closed: dropped, never offered (the kernel redelivers to the next instance).
    let fixture = provision();
    plant_inconsistent_orphan(&fixture);
    let mut service = start(&fixture, None);
    while service.idle() {}
    service.session_ended(49, 9);
    assert_eq!(service.take_acknowledgeable(), vec![]);
    assert_eq!(service.stats().ends_dropped, 1);
}

// --- Review round 3 -------------------------------------------------------------------------

/// The reviewer's PR3: an inconsistent orphan record already on the volume fails the volume
/// closed at open, before the first request: a fresh start and a restarted instance both answer
/// `Corrupt` to the very first request, read or write, write nothing, and commit nothing for a
/// redelivered session end.
#[test]
fn pr3_an_inconsistent_orphan_state_fails_closed_before_the_first_request() {
    // A fresh start.
    let fixture = provision();
    plant_inconsistent_orphan(&fixture);
    let writes = fixture.device.write_count();
    let mut service = start_raw(&fixture, None);
    assert!(service.coordinator().unwrap().cleanup_error().is_some());
    assert_eq!(
        lookup(&mut service, 9, &fixture.home, b"named").status(),
        V2Status::Corrupt
    );
    assert_eq!(
        create(&mut service, 9, 1, &fixture.home, b"x").status(),
        V2Status::Corrupt
    );
    service.session_ended(49, 9);
    assert_eq!(fixture.device.write_count(), writes, "nothing written");
    assert!(service
        .take_notices()
        .iter()
        .any(|notice| matches!(notice, Notice::CleanupFailedClosed(_))));

    // A busy instance, then the record appears, then a same-boot restart.
    let fixture = provision();
    let mut first = start(&fixture, None);
    let epoch = first.boot_epoch();
    for session in 1..=8 {
        let name = format!("busy{session}");
        assert_eq!(
            create(&mut first, session, 1, &fixture.home, name.as_bytes()).status(),
            V2Status::Ok
        );
    }
    drop(first.into_device());
    plant_inconsistent_orphan(&fixture);
    let writes = fixture.device.write_count();
    let mut second = start(&fixture, Some(epoch));
    for request in [
        write_at(
            &mut second,
            3,
            2,
            (fixture.home.id, fixture.home.epoch),
            0,
            b"x",
        ),
        lookup(&mut second, 3, &fixture.home, b"busy3"),
    ] {
        assert_eq!(request.status(), V2Status::Corrupt);
    }
    second.session_ended(43, 3);
    assert_eq!(second.take_acknowledgeable(), vec![]);
    assert_eq!(fixture.device.write_count(), writes, "nothing written");
}

/// A gap and a used sequence return the session's latest recorded sequence (8 bytes, little
/// endian) so the client can resynchronise.
#[test]
fn a_gap_and_a_used_sequence_return_the_latest_recorded_sequence() {
    let fixture = provision();
    let mut service = start(&fixture, None);
    for sequence in 1..=3 {
        let name = format!("n{sequence}");
        assert_eq!(
            create(&mut service, 7, sequence, &fixture.home, name.as_bytes()).status(),
            V2Status::Ok
        );
    }
    let gap = create(&mut service, 7, 9, &fixture.home, b"x");
    assert_eq!(gap.status(), V2Status::Invalid);
    assert_eq!(gap.completion.generation, 0);
    assert_eq!(gap.output, 3u64.to_le_bytes());
    for sequence in [3, 1] {
        let used = create(&mut service, 7, sequence, &fixture.home, b"y");
        assert_eq!(used.status(), V2Status::SequenceUsed);
        assert_ne!(used.completion.generation, 0);
        assert_eq!(used.output, 3u64.to_le_bytes(), "sequence {sequence}");
    }
    // Resynchronised: the next sequence after the latest runs.
    assert_eq!(
        create(&mut service, 7, 4, &fixture.home, b"y").status(),
        V2Status::Ok
    );
    // Any other refusal carries no output.
    let refused = create(&mut service, 7, 5, &fixture.outside, b"z");
    assert_eq!(refused.status(), V2Status::NotFound);
    assert!(refused.output.is_empty());
}

/// During a reopen the ended sessions stay refused (they are copied to the end queue, not
/// taken from the ended map).
#[test]
fn ended_sessions_stay_refused_across_a_reopen() {
    let fixture = provision();
    let mut service = start(&fixture, None);
    assert_eq!(
        create(&mut service, 5, 1, &fixture.home, b"a").status(),
        V2Status::Ok
    );
    service.session_ended(45, 5);
    let file = handle(&create(&mut service, 7, 1, &fixture.home, b"f"));
    fail_first_copy_flush(&fixture.device);
    assert_eq!(
        write_at(&mut service, 7, 2, file, 0, b"x").status(),
        V2Status::UnknownOutcome
    );
    assert_eq!(service.ended_sessions(), (1, 1));
    assert_eq!(
        create(&mut service, 5, 2, &fixture.home, b"b").status(),
        V2Status::Invalid
    );
    assert_eq!(
        lookup(&mut service, 5, &fixture.home, b"a").status(),
        V2Status::Invalid
    );
    while service.idle() {}
    assert_eq!(service.ended_sessions(), (0, 0));
    assert_eq!(
        service.take_acknowledgeable(),
        vec![SessionEnd {
            holder: 45,
            session: 5
        }]
    );
}

// --- The merge with #713 --------------------------------------------------------------------

/// A volume with encrypted extents (incompatible bit 0) is refused until the service can
/// attach keys: not served, nothing written, the person told it is encrypted. Decided on the
/// read-only probe mount, before any read-write mount.
#[test]
fn an_encrypted_volume_is_refused_with_a_notice_and_nothing_written() {
    let mut device = DISK.device(FaultConfig::default());
    let mut request = service_format_request(512, DISK.pages, UUID);
    request.features.incompatible |= INCOMPAT_ENCRYPTED_EXTENTS;
    format(&mut device, &request).unwrap();
    let writes = device.write_count();
    let flushes = device.flush_count();
    let mut service = SlateService::start(device.clone(), None, NoAliases);
    assert!(!service.is_serving());
    assert_eq!(device.write_count(), writes, "nothing written");
    assert_eq!(
        device.flush_count(),
        flushes,
        "not even a read-write mount's flush"
    );
    let notices = service.take_notices();
    assert_eq!(notices.len(), 1, "{notices:?}");
    let text = notices[0].to_string();
    assert!(text.contains("encrypted"), "{text}");
    assert!(text.contains("cannot open"), "{text}");
    let header = V2Header {
        input_len: 1,
        ..V2Header::new(V2Op::Lookup)
    };
    let mut out = vec![0u8; V2_MAX_SLICE_BYTES];
    let written = service.serve(
        &V2Request {
            header,
            attested: attested(7),
        },
        b"a",
        &mut out,
    );
    assert_eq!(
        V2Completion::decode(&out[..written]).unwrap().status,
        V2Status::Corrupt
    );
    // A plain volume of the same features otherwise is served.
    let fixture = provision();
    assert!(start_raw(&fixture, None).is_serving());
}

/// The administrative path a refused volume is offered exists and scrubs: the read-only
/// inspection runs the namespace check (#713 replaced `check_namespace` with it).
#[test]
fn a_refused_volume_can_be_inspected_and_scrubbed() {
    let fixture = provision();
    let volume = Volume::mount(fixture.device.clone(), MountOptions::default()).unwrap();
    let generation = volume.generation();
    let device = volume.into_device();
    let mut raw = device.clone();
    for copy in 0..2 {
        raw.write_blocks(DISK.selector_lba(generation % 2, copy), 1, &[0u8; 512])
            .unwrap();
    }
    raw.flush().unwrap();
    let service = SlateService::start(device, None, NoAliases);
    assert!(!service.is_serving());
    let mut inspection: RecoveryInspection<FaultDevice> = service
        .into_recovery_inspection()
        .expect("refused")
        .expect("inspection opens");
    let report = inspection.check_namespace().unwrap();
    assert!(report.is_clean(), "{report:?}");
}

// --- #725: the holder slot is taken only after the scope resolves ----------------------------

/// A capability the tests' resolver does not know: it reaches nothing.
const NOWHERE: u64 = 0x5550_DEAD;

/// What the kernel attests for kernel session `session` (its usual holder) through a
/// capability that reaches nothing.
fn unauthorised(session: u64) -> Attested {
    Attested {
        capability: NOWHERE,
        ..attested(session)
    }
}

/// Another holder presenting kernel session `session` through `CAP`.
fn stranger(session: u64) -> Attested {
    Attested {
        holder: 999,
        ..attested(session)
    }
}

/// #725: requests whose capability reaches nothing (a read, a mutation and a `COMMIT` from
/// each of more than `MAX_SESSIONS` sessions) are `NotFound` and bind nothing, so the holder
/// table never fills and a writer is then admitted. The negative control (the old order,
/// binding before the scope is resolved) fails this test.
#[test]
fn n725_requests_whose_capability_reaches_nothing_never_fill_the_holder_table() {
    let fixture = provision();
    let mut service = start(&fixture, None);
    let lookup_header = V2Header {
        input_len: 1,
        ..child(V2Op::Lookup, 0, &fixture.home)
    };
    let create_header = V2Header {
        input_len: 1,
        ..child(V2Op::CreateFile, 1, &fixture.home)
    };
    for session in 1..=MAX_SESSIONS as u64 + 10 {
        let attested = unauthorised(session);
        for (header, input) in [
            (lookup_header, &b"a"[..]),
            (create_header, &b"a"[..]),
            (V2Header::new(V2Op::Commit), &b""[..]),
        ] {
            let reply = call_with(&mut service, attested, header, input);
            assert_eq!(
                reply.status(),
                V2Status::NotFound,
                "{session} {:?}",
                header.op
            );
            assert_eq!(reply.completion.generation, 0);
        }
    }
    assert_eq!(service.holder_bindings(), 0);
    assert_eq!(service.coordinator().unwrap().sessions_counted(), 0);
    assert_eq!(
        create(&mut service, 5000, 1, &fixture.home, b"a").status(),
        V2Status::Ok
    );
    assert_eq!(service.holder_bindings(), 1);
}

/// #725: an authorised `COMMIT` binds its session like an authorised read (it is a request
/// the holder was authorised for); only unauthorised requests stop binding. Were it not to
/// bind, another holder's later request with the same number, refused today, would be served.
#[test]
fn n725_an_authorised_commit_binds_and_an_unauthorised_one_does_not() {
    let fixture = provision();
    let mut service = start(&fixture, None);
    let commit = V2Header::new(V2Op::Commit);
    let unbound = call_with(&mut service, unauthorised(7), commit, &[]);
    assert_eq!(unbound.status(), V2Status::NotFound);
    assert_eq!(service.holder_bindings(), 0);
    assert_eq!(call(&mut service, 7, commit, &[]).status(), V2Status::Ok);
    assert_eq!(service.holder_bindings(), 1);
    assert_eq!(
        call_with(&mut service, stranger(7), commit, &[]).status(),
        V2Status::Invalid
    );
    assert_eq!(service.coordinator().unwrap().sessions_counted(), 0);
}

/// #725: once a holder is admitted, its session number presented by another holder is
/// `Invalid` for every kind of request, and so even through a capability that reaches nothing:
/// the binding is checked before the scope.
#[test]
fn n725_a_second_holder_of_an_admitted_session_is_refused_invalid() {
    let fixture = provision();
    let mut service = start(&fixture, None);
    let file = handle(&create(&mut service, 7, 1, &fixture.home, b"a"));
    assert!(service
        .coordinator()
        .unwrap()
        .is_admitted(&SessionId::new(service.boot_epoch(), 7)));
    let mutation = V2Header {
        input_len: 1,
        ..child(V2Op::CreateFile, 2, &fixture.home)
    };
    let read = V2Header {
        input_len: 1,
        ..child(V2Op::Lookup, 0, &fixture.home)
    };
    let read_file = V2Header {
        object_id: file.0,
        epoch: file.1,
        input_len: 1,
        ..V2Header::new(V2Op::ReadAt)
    };
    let listing = V2Header {
        arg: 8,
        ..child(V2Op::List, 0, &fixture.home)
    };
    let requests: [(V2Header, &[u8]); 5] = [
        (mutation, b"b"),
        (read, b"a"),
        (read_file, b""),
        (listing, b""),
        (V2Header::new(V2Op::Commit), b""),
    ];
    for attested in [
        stranger(7),
        Attested {
            capability: NOWHERE,
            ..stranger(7)
        },
    ] {
        for (header, input) in requests {
            let reply = call_with(&mut service, attested, header, input);
            assert_eq!(reply.status(), V2Status::Invalid, "{:?}", header.op);
            assert_eq!(reply.completion.generation, 0);
        }
    }
    assert_eq!(
        lookup(&mut service, 8, &fixture.home, b"b").status(),
        V2Status::NotFound,
        "nothing was made"
    );
    assert_eq!(
        create(&mut service, 7, 2, &fixture.home, b"b").status(),
        V2Status::Ok
    );
}

/// #725: holder B presenting holder A's session number cannot read A's temporary; A reads it.
#[test]
fn n725_another_holder_cannot_read_a_temporary_by_presenting_its_session() {
    let fixture = provision();
    let mut service = start(&fixture, None);
    let temp = call(
        &mut service,
        7,
        child(V2Op::CreateTemporary, 1, &fixture.home),
        &[],
    );
    assert_eq!(temp.status(), V2Status::Ok);
    let file = handle(&temp);
    assert_eq!(
        write_at(&mut service, 7, 2, file, 0, b"saved").status(),
        V2Status::Ok
    );
    let header = V2Header {
        object_id: file.0,
        epoch: file.1,
        input_len: 5,
        ..V2Header::new(V2Op::ReadAt)
    };
    let refused = call_with(&mut service, stranger(7), header, &[]);
    assert_eq!(refused.status(), V2Status::Invalid);
    assert!(refused.output.is_empty());
    assert_eq!(
        read_at(&mut service, 8, file, 0, 5).status(),
        V2Status::NotFound
    );
    assert_eq!(read_at(&mut service, 7, file, 0, 5).output, b"saved");
}

/// #725, the window between a session's first request and its admission, as step 1 leaves it:
/// an authorised read binds the number, so another holder's mutation with it is `Invalid`; a
/// request whose capability reaches nothing binds nothing, so the number goes to the holder of
/// the first authorised request. (A session number is the kernel's and never shared between
/// holders, #709/#710; this pins what the service does if one were.)
#[test]
fn n725_the_first_authorised_request_binds_the_session_number() {
    let fixture = provision();
    let mut service = start(&fixture, None);
    let mutation = V2Header {
        input_len: 1,
        ..child(V2Op::CreateFile, 1, &fixture.home)
    };
    // An authorised read first.
    assert_eq!(
        lookup(&mut service, 7, &fixture.home, b"none").status(),
        V2Status::NotFound
    );
    assert_eq!(service.holder_bindings(), 1);
    assert_eq!(
        call_with(&mut service, stranger(7), mutation, b"x").status(),
        V2Status::Invalid
    );
    assert_eq!(
        lookup(&mut service, 7, &fixture.home, b"x").status(),
        V2Status::NotFound,
        "the stranger made nothing"
    );
    // An unauthorised request first.
    let read = V2Header {
        input_len: 1,
        ..child(V2Op::Lookup, 0, &fixture.home)
    };
    assert_eq!(
        call_with(&mut service, unauthorised(8), read, b"a").status(),
        V2Status::NotFound
    );
    assert_eq!(service.holder_bindings(), 1);
    assert_eq!(
        call_with(&mut service, stranger(8), mutation, b"y").status(),
        V2Status::Ok
    );
    assert_eq!(service.holder_bindings(), 2);
    for attested in [attested(8), unauthorised(8)] {
        assert_eq!(
            call_with(&mut service, attested, read, b"y").status(),
            V2Status::Invalid
        );
    }
}

/// #725: session end releases what was bound (a reader's binding, and a writer's once its
/// record is retired); an end for a session that never bound (its only request reached
/// nothing, or it sent none) is acknowledged at once; afterwards every table is empty.
#[test]
fn n725_session_end_releases_bindings_and_acknowledges_never_bound_sessions() {
    let fixture = provision();
    let mut service = start(&fixture, None);
    assert_eq!(
        lookup(&mut service, 7, &fixture.home, b"none").status(),
        V2Status::NotFound
    );
    assert_eq!(
        create(&mut service, 8, 1, &fixture.home, b"a").status(),
        V2Status::Ok
    );
    let read = V2Header {
        input_len: 1,
        ..child(V2Op::Lookup, 0, &fixture.home)
    };
    assert_eq!(
        call_with(&mut service, unauthorised(9), read, b"a").status(),
        V2Status::NotFound
    );
    assert_eq!(service.holder_bindings(), 2);
    // The never-bound sessions: acknowledged at once, nothing kept.
    for session in [9, 10] {
        service.session_ended(40 + session, session);
        assert_eq!(
            service.take_acknowledgeable(),
            vec![SessionEnd {
                holder: 40 + session,
                session
            }]
        );
        assert_eq!(service.holder_bindings(), 2);
        assert_eq!(service.ended_sessions(), (0, 0));
    }
    // The reader: never admitted, released at once.
    service.session_ended(47, 7);
    assert_eq!(
        service.take_acknowledgeable(),
        vec![SessionEnd {
            holder: 47,
            session: 7
        }]
    );
    assert_eq!(service.holder_bindings(), 1);
    // The writer: released once its record is retired.
    service.session_ended(48, 8);
    while service.idle() {}
    assert_eq!(
        service.take_acknowledgeable(),
        vec![SessionEnd {
            holder: 48,
            session: 8
        }]
    );
    assert_eq!(service.holder_bindings(), 0);
    assert_eq!(service.ended_sessions(), (0, 0));
    assert_eq!(service.coordinator().unwrap().sessions_counted(), 0);
    assert_eq!(service.coordinator().unwrap().retiring(), 0);
}

/// #725: the holder cap is unchanged: the 1,025th admitted session is `TooManySessions`. A
/// request whose capability reaches nothing is `NotFound` even then (it is refused before the
/// table is looked at), and bound sessions are still served.
#[test]
fn n725_the_holder_cap_still_refuses_the_1025th_admitted_session() {
    let fixture = provision();
    let mut service = start(&fixture, None);
    // A mutation refused before its commit admits its session and writes no record.
    for session in 1..=MAX_SESSIONS as u64 {
        assert_eq!(
            create(&mut service, session, 1, &fixture.outside, b"x").status(),
            V2Status::NotFound
        );
    }
    assert_eq!(service.holder_bindings(), MAX_SESSIONS);
    assert_eq!(
        service.coordinator().unwrap().sessions_counted(),
        MAX_SESSIONS
    );
    let refused = create(&mut service, 5000, 1, &fixture.home, b"a");
    assert_eq!(refused.status(), V2Status::TooManySessions);
    assert_eq!(refused.completion.generation, 0);
    // Changed by the owner's decision on #725 (2026-12-09, the reader table): a read from a
    // new session is no longer refused because 1,024 writers are bound; it is answered (the
    // name is absent) and binds 5000 as a reader.
    assert_eq!(
        lookup(&mut service, 5000, &fixture.home, b"a").status(),
        V2Status::NotFound
    );
    let read = V2Header {
        input_len: 1,
        ..child(V2Op::Lookup, 0, &fixture.home)
    };
    assert_eq!(
        call_with(&mut service, unauthorised(5000), read, b"a").status(),
        V2Status::NotFound
    );
    // Changed by the owner's decision on #725, as above: the writers are counted on their own.
    assert_eq!(service.writer_bindings(), MAX_SESSIONS);
    assert_eq!(service.reader_bindings(), 1);
    assert_eq!(
        create(&mut service, 1, 1, &fixture.home, b"a").status(),
        V2Status::Ok
    );
}

/// #725, the reader half. Flipped by the owner's decision on #725 (2026-12-09, a separate
/// bounded reader table): until then this test pinned that `MAX_SESSIONS` open authorised
/// read-only sessions refused a writer's first request (`NoSpace`). Now readers are bound in a
/// table of their own that does not count against the `MAX_SESSIONS` writers: with 1,024
/// readers bound a writer is admitted, and a 1,025th new reader is `TooManySessions` while writers
/// are still admitted.
#[test]
fn n725_open_authorised_readers_take_no_writer_slots() {
    let fixture = provision();
    let mut service = start(&fixture, None);
    for session in 1..=MAX_SESSIONS as u64 {
        assert_eq!(
            lookup(&mut service, session, &fixture.home, b"none").status(),
            V2Status::NotFound
        );
    }
    assert_eq!(service.reader_bindings(), MAX_SESSIONS);
    assert_eq!(service.writer_bindings(), 0);
    assert_eq!(service.coordinator().unwrap().sessions_counted(), 0);
    assert_eq!(
        create(&mut service, 5000, 1, &fixture.home, b"a").status(),
        V2Status::Ok
    );
    let refused = lookup(&mut service, 5001, &fixture.home, b"a");
    assert_eq!(refused.status(), V2Status::TooManySessions);
    assert_eq!(refused.completion.generation, 0);
    assert_eq!(service.bindings_of(5001), (None, None));
    assert_eq!(
        create(&mut service, 5002, 1, &fixture.home, b"b").status(),
        V2Status::Ok
    );
    assert_eq!(service.reader_bindings(), MAX_SESSIONS);
    assert_eq!(service.writer_bindings(), 2);
}

// --- #725, the reader table ------------------------------------------------------------------

/// The requests a second holder is refused for: a read, a mutation and a `COMMIT`.
fn n725r_requests(fixture: &Fixture) -> [(V2Header, &'static [u8]); 3] {
    let read = V2Header {
        input_len: 1,
        ..child(V2Op::Lookup, 0, &fixture.home)
    };
    let mutation = V2Header {
        input_len: 1,
        ..child(V2Op::CreateFile, 1, &fixture.home)
    };
    [
        (read, b"a"),
        (mutation, b"s"),
        (V2Header::new(V2Op::Commit), b""),
    ]
}

/// Holder 999 presents `session`, through `CAP` and through a capability that reaches nothing:
/// every request is `Invalid`, generation 0, and the binding is unchanged.
fn n725r_strangers_refused(service: &mut Service, fixture: &Fixture, session: u64) {
    let before = service.bindings_of(session);
    for attested in [
        stranger(session),
        Attested {
            capability: NOWHERE,
            ..stranger(session)
        },
    ] {
        for (header, input) in n725r_requests(fixture) {
            let reply = call_with(service, attested, header, input);
            assert_eq!(
                reply.status(),
                V2Status::Invalid,
                "{session} {:?}",
                header.op
            );
            assert_eq!(reply.completion.generation, 0);
        }
    }
    assert_eq!(service.bindings_of(session), before);
}

/// The tables' invariants over the session numbers `seen`: no number in both tables, the
/// counts are the tables' entries, both within their caps, and every session the coordinator
/// admitted is in the writer table (none in the reader table).
fn n725r_check_tables(service: &Service, seen: &[u64]) {
    use clean_slate_store::slatefs_service::MAX_READER_SESSIONS;
    let (mut readers, mut writers) = (0, 0);
    let coordinator = service.coordinator().unwrap();
    for session in seen {
        let (reader, writer) = service.bindings_of(*session);
        assert!(
            reader.is_none() || writer.is_none(),
            "{session} is in both tables"
        );
        readers += usize::from(reader.is_some());
        writers += usize::from(writer.is_some());
        if coordinator.is_admitted(&SessionId::new(service.boot_epoch(), *session)) {
            assert!(writer.is_some(), "{session} admitted but not a writer");
        }
    }
    assert_eq!(service.reader_bindings(), readers);
    assert_eq!(service.writer_bindings(), writers);
    assert_eq!(service.holder_bindings(), readers + writers);
    assert!(readers <= MAX_READER_SESSIONS);
    assert!(writers <= MAX_SESSIONS);
}

/// #725: both tables at their caps at once. 1,024 readers and then 1,024 writers are all
/// served; a new reader and a new writer are then `TooManySessions` (the reader for a read and a
/// `COMMIT`); an existing reader still reads and an existing writer still writes.
#[test]
fn n725r_1024_readers_and_1024_writers_fill_both_tables() {
    use clean_slate_store::slatefs_service::MAX_READER_SESSIONS;
    assert_eq!(MAX_READER_SESSIONS, MAX_SESSIONS);
    let fixture = provision();
    let mut service = start(&fixture, None);
    for session in 1..=MAX_READER_SESSIONS as u64 {
        assert_eq!(
            lookup(&mut service, session, &fixture.home, b"none").status(),
            V2Status::NotFound
        );
    }
    // One writer makes a file; the rest are admitted by a mutation refused before its commit.
    assert_eq!(
        create(&mut service, 2001, 1, &fixture.home, b"w").status(),
        V2Status::Ok
    );
    for session in 2002..2001 + MAX_SESSIONS as u64 {
        assert_eq!(
            create(&mut service, session, 1, &fixture.outside, b"x").status(),
            V2Status::NotFound
        );
    }
    assert_eq!(service.reader_bindings(), MAX_READER_SESSIONS);
    assert_eq!(service.writer_bindings(), MAX_SESSIONS);
    let reader = lookup(&mut service, 9000, &fixture.home, b"w");
    assert_eq!(reader.status(), V2Status::TooManySessions);
    assert_eq!(reader.completion.generation, 0);
    assert_eq!(
        call(&mut service, 9000, V2Header::new(V2Op::Commit), &[]).status(),
        V2Status::TooManySessions
    );
    let writer = create(&mut service, 9001, 1, &fixture.home, b"y");
    assert_eq!(writer.status(), V2Status::TooManySessions);
    assert_eq!(writer.completion.generation, 0);
    assert_eq!(service.bindings_of(9000), (None, None));
    assert_eq!(service.bindings_of(9001), (None, None));
    assert_eq!(
        lookup(&mut service, 1, &fixture.home, b"w").status(),
        V2Status::Ok
    );
    assert_eq!(
        create(&mut service, 2001, 2, &fixture.home, b"w2").status(),
        V2Status::Ok
    );
    let seen: Vec<u64> = (1..=MAX_SESSIONS as u64)
        .chain(2001..2001 + MAX_SESSIONS as u64)
        .chain([9000, 9001])
        .collect();
    n725r_check_tables(&service, &seen);
}

/// #725: a session whose first request is a mutation goes straight to the writer table and is
/// never in the reader table, whether the mutation is served or refused after binding; its
/// later reads leave it there.
#[test]
fn n725r_a_session_whose_first_request_is_a_mutation_is_never_a_reader() {
    let fixture = provision();
    let mut service = start(&fixture, None);
    assert_eq!(
        create(&mut service, 7, 1, &fixture.home, b"a").status(),
        V2Status::Ok
    );
    assert_eq!(service.bindings_of(7), (None, Some(47)));
    assert_eq!(
        create(&mut service, 8, 1, &fixture.outside, b"a").status(),
        V2Status::NotFound
    );
    assert_eq!(service.bindings_of(8), (None, Some(48)));
    for session in [7, 8] {
        assert_eq!(
            lookup(&mut service, session, &fixture.home, b"a").status(),
            V2Status::Ok
        );
        assert_eq!(
            call(&mut service, session, V2Header::new(V2Op::Commit), &[]).status(),
            V2Status::Ok
        );
    }
    assert_eq!(service.reader_bindings(), 0);
    assert_eq!(service.writer_bindings(), 2);
    n725r_check_tables(&service, &[7, 8]);
}

/// #725: a reader's first mutation moves it: in exactly one table before and after, one entry
/// leaving the reader table and one entering the writer table. Its later reads keep it a
/// writer.
#[test]
fn n725r_a_readers_first_mutation_moves_it_to_the_writer_table() {
    let fixture = provision();
    let mut service = start(&fixture, None);
    assert_eq!(
        call(&mut service, 7, V2Header::new(V2Op::Commit), &[]).status(),
        V2Status::Ok
    );
    assert_eq!(
        lookup(&mut service, 7, &fixture.home, b"a").status(),
        V2Status::NotFound
    );
    assert_eq!(service.bindings_of(7), (Some(47), None));
    assert_eq!(
        (service.reader_bindings(), service.writer_bindings()),
        (1, 0)
    );
    assert_eq!(
        create(&mut service, 7, 1, &fixture.home, b"a").status(),
        V2Status::Ok
    );
    assert_eq!(service.bindings_of(7), (None, Some(47)));
    assert_eq!(
        (service.reader_bindings(), service.writer_bindings()),
        (0, 1)
    );
    assert_eq!(
        lookup(&mut service, 7, &fixture.home, b"a").status(),
        V2Status::Ok
    );
    assert_eq!(service.bindings_of(7), (None, Some(47)));
    n725r_check_tables(&service, &[7]);
}

/// #725: with the writer table full, a reader's mutation is `TooManySessions` (generation 0,
/// nothing made, nothing admitted) and the session stays a bound reader: its reads are served and
/// a stranger is still `Invalid`. Once a writer's end frees a slot, the same mutation moves it.
#[test]
fn n725r_with_the_writer_table_full_a_readers_mutation_is_too_many_sessions_and_it_stays_a_reader()
{
    let fixture = provision();
    let mut service = start(&fixture, None);
    assert_eq!(
        lookup(&mut service, 5000, &fixture.home, b"a").status(),
        V2Status::NotFound
    );
    for session in 1..=MAX_SESSIONS as u64 {
        assert_eq!(
            create(&mut service, session, 1, &fixture.outside, b"x").status(),
            V2Status::NotFound
        );
    }
    assert_eq!(service.writer_bindings(), MAX_SESSIONS);
    let refused = create(&mut service, 5000, 1, &fixture.home, b"r");
    assert_eq!(refused.status(), V2Status::TooManySessions);
    assert_eq!(refused.completion.generation, 0);
    assert_eq!(service.bindings_of(5000), (Some(5040), None));
    assert!(!service
        .coordinator()
        .unwrap()
        .is_admitted(&SessionId::new(service.boot_epoch(), 5000)));
    // A bound writer makes `a`; the reader reads it; `r` was never made.
    assert_eq!(
        create(&mut service, 1, 1, &fixture.home, b"a").status(),
        V2Status::Ok
    );
    assert_eq!(
        lookup(&mut service, 5000, &fixture.home, b"a").status(),
        V2Status::Ok
    );
    assert_eq!(
        lookup(&mut service, 5000, &fixture.home, b"r").status(),
        V2Status::NotFound
    );
    n725r_strangers_refused(&mut service, &fixture, 5000);
    // A writer with no record ends: its slot is free at once, and the mutation moves 5000.
    service.session_ended(42, 2);
    assert_eq!(service.take_acknowledgeable().len(), 1);
    assert_eq!(
        create(&mut service, 5000, 1, &fixture.home, b"r").status(),
        V2Status::Ok
    );
    assert_eq!(service.bindings_of(5000), (None, Some(5040)));
    let seen: Vec<u64> = (1..=MAX_SESSIONS as u64).chain([5000]).collect();
    n725r_check_tables(&service, &seen);
}

/// #725, design point 3, pinned: a reader moves to the writer table where a new session's first
/// mutation is bound, after the refusals and the scope and before the coordinator is asked.
/// So a reader's mutation refused afterwards (out of scope, an invalid name, a sequence gap
/// the coordinator refuses) still moves it and holds a writer slot, exactly as a new session's
/// refused first mutation does; a mutation refused before binding (its capability reaches
/// nothing) leaves it a reader.
#[test]
fn n725r_a_readers_mutation_refused_after_binding_still_moves_it() {
    let fixture = provision();
    let mut service = start(&fixture, None);
    for session in [7, 8, 9, 10] {
        assert_eq!(
            lookup(&mut service, session, &fixture.home, b"a").status(),
            V2Status::NotFound
        );
    }
    // Refused before binding: the capability reaches nothing.
    let mutation = V2Header {
        input_len: 1,
        ..child(V2Op::CreateFile, 1, &fixture.home)
    };
    assert_eq!(
        call_with(&mut service, unauthorised(7), mutation, b"a").status(),
        V2Status::NotFound
    );
    assert_eq!(service.bindings_of(7), (Some(47), None));
    // Out of scope.
    assert_eq!(
        create(&mut service, 8, 1, &fixture.outside, b"a").status(),
        V2Status::NotFound
    );
    // An invalid name.
    assert_eq!(
        create(&mut service, 9, 1, &fixture.home, b"a/b").status(),
        V2Status::Invalid
    );
    // A sequence gap: the coordinator refuses it.
    let gap = create(&mut service, 10, 5, &fixture.home, b"a");
    assert_eq!(gap.status(), V2Status::Invalid);
    for session in [8, 9, 10] {
        assert_eq!(
            service.bindings_of(session),
            (None, Some(40 + session)),
            "{session}"
        );
    }
    assert_eq!(
        (service.reader_bindings(), service.writer_bindings()),
        (1, 3)
    );
    n725r_check_tables(&service, &[7, 8, 9, 10]);
}

/// #725: a second holder presenting a reader's number, or a promoted session's, is `Invalid` for
/// a read, a mutation and a `COMMIT`, through a valid capability and through one that reaches
/// nothing; and so after a reopen, which keeps both tables.
#[test]
fn n725r_a_second_holder_of_a_reader_or_a_promoted_session_is_refused_invalid() {
    let fixture = provision();
    let mut service = start(&fixture, None);
    assert_eq!(
        lookup(&mut service, 7, &fixture.home, b"a").status(),
        V2Status::NotFound
    );
    assert_eq!(
        lookup(&mut service, 8, &fixture.home, b"a").status(),
        V2Status::NotFound
    );
    let file = handle(&create(&mut service, 8, 1, &fixture.home, b"f"));
    assert_eq!(service.bindings_of(7), (Some(47), None));
    assert_eq!(service.bindings_of(8), (None, Some(48)));
    for session in [7, 8] {
        n725r_strangers_refused(&mut service, &fixture, session);
    }
    fail_first_copy_flush(&fixture.device);
    assert_eq!(
        write_at(&mut service, 8, 2, file, 0, b"x").status(),
        V2Status::UnknownOutcome
    );
    assert!(service.take_notices().contains(&Notice::Reopened));
    assert_eq!(service.bindings_of(7), (Some(47), None));
    assert_eq!(service.bindings_of(8), (None, Some(48)));
    for session in [7, 8] {
        n725r_strangers_refused(&mut service, &fixture, session);
    }
    assert_eq!(
        lookup(&mut service, 7, &fixture.home, b"s").status(),
        V2Status::NotFound,
        "no stranger made anything"
    );
    n725r_check_tables(&service, &[7, 8]);
}

/// #725, the #732 window closed for authorised readers: a number in the reader table cannot be
/// claimed by another holder's mutation (`Invalid`, nothing made, the binding unchanged); the
/// reader's own mutation then moves it.
#[test]
fn n725r_a_readers_number_cannot_be_claimed_by_another_holders_mutation() {
    let fixture = provision();
    let mut service = start(&fixture, None);
    assert_eq!(
        lookup(&mut service, 7, &fixture.home, b"x").status(),
        V2Status::NotFound
    );
    let mutation = V2Header {
        input_len: 1,
        ..child(V2Op::CreateFile, 1, &fixture.home)
    };
    let claimed = call_with(&mut service, stranger(7), mutation, b"x");
    assert_eq!(claimed.status(), V2Status::Invalid);
    assert_eq!(claimed.completion.generation, 0);
    assert_eq!(service.bindings_of(7), (Some(47), None));
    assert_eq!(service.coordinator().unwrap().sessions_counted(), 0);
    assert_eq!(
        lookup(&mut service, 7, &fixture.home, b"x").status(),
        V2Status::NotFound,
        "the stranger made nothing"
    );
    assert_eq!(
        create(&mut service, 7, 1, &fixture.home, b"x").status(),
        V2Status::Ok
    );
    assert_eq!(service.bindings_of(7), (None, Some(47)));
    n725r_check_tables(&service, &[7]);
}

/// #725: a reader's end frees its reader slot at once (a new reader is then admitted to a table
/// that was full) and is acknowledged at once, like a never-admitted session's.
#[test]
fn n725r_a_readers_end_frees_its_reader_slot() {
    use clean_slate_store::slatefs_service::MAX_READER_SESSIONS;
    let fixture = provision();
    let mut service = start(&fixture, None);
    for session in 1..=MAX_READER_SESSIONS as u64 {
        assert_eq!(
            lookup(&mut service, session, &fixture.home, b"none").status(),
            V2Status::NotFound
        );
    }
    assert_eq!(
        lookup(&mut service, 5000, &fixture.home, b"none").status(),
        V2Status::TooManySessions
    );
    service.session_ended(41, 1);
    assert_eq!(
        service.take_acknowledgeable(),
        vec![SessionEnd {
            holder: 41,
            session: 1
        }]
    );
    assert_eq!(service.bindings_of(1), (None, None));
    assert_eq!(service.reader_bindings(), MAX_READER_SESSIONS - 1);
    assert_eq!(service.ended_sessions(), (0, 0));
    assert_eq!(
        lookup(&mut service, 5000, &fixture.home, b"none").status(),
        V2Status::NotFound
    );
    assert_eq!(service.reader_bindings(), MAX_READER_SESSIONS);
    let seen: Vec<u64> = (1..=MAX_READER_SESSIONS as u64).chain([5000]).collect();
    n725r_check_tables(&service, &seen);
}

/// #725: the other ends behave as before. A promoted session's end waits for its record's
/// retirement, then frees its writer slot; a never-bound session's and one bound by nothing
/// (its only request reached nothing) are acknowledged at once; afterwards both tables are
/// empty.
#[test]
fn n725r_ends_of_promoted_and_never_bound_sessions_are_unchanged() {
    let fixture = provision();
    let mut service = start(&fixture, None);
    assert_eq!(
        lookup(&mut service, 7, &fixture.home, b"a").status(),
        V2Status::NotFound
    );
    assert_eq!(
        create(&mut service, 7, 1, &fixture.home, b"a").status(),
        V2Status::Ok
    );
    let read = V2Header {
        input_len: 1,
        ..child(V2Op::Lookup, 0, &fixture.home)
    };
    assert_eq!(
        call_with(&mut service, unauthorised(10), read, b"a").status(),
        V2Status::NotFound
    );
    for session in [9, 10] {
        service.session_ended(40 + session, session);
        assert_eq!(
            service.take_acknowledgeable(),
            vec![SessionEnd {
                holder: 40 + session,
                session
            }]
        );
    }
    service.session_ended(47, 7);
    assert_eq!(
        service.take_acknowledgeable(),
        vec![],
        "record still waiting"
    );
    assert_eq!(service.bindings_of(7), (None, Some(47)));
    while service.idle() {}
    assert_eq!(
        service.take_acknowledgeable(),
        vec![SessionEnd {
            holder: 47,
            session: 7
        }]
    );
    assert_eq!(service.holder_bindings(), 0);
    assert_eq!(service.ended_sessions(), (0, 0));
    n725r_check_tables(&service, &[7, 9, 10]);
}

/// #725: an unauthorised request binds nothing in either table, and a reader's own mutation
/// through a capability that reaches nothing does not move it.
#[test]
fn n725r_unauthorised_requests_bind_nothing_in_either_table() {
    let fixture = provision();
    let mut service = start(&fixture, None);
    for (header, input) in n725r_requests(&fixture) {
        assert_eq!(
            call_with(&mut service, unauthorised(7), header, input).status(),
            V2Status::NotFound,
            "{:?}",
            header.op
        );
        assert_eq!(service.bindings_of(7), (None, None));
    }
    assert_eq!(
        lookup(&mut service, 8, &fixture.home, b"a").status(),
        V2Status::NotFound
    );
    for (header, input) in n725r_requests(&fixture) {
        assert_eq!(
            call_with(&mut service, unauthorised(8), header, input).status(),
            V2Status::NotFound
        );
        assert_eq!(service.bindings_of(8), (Some(48), None));
    }
    assert_eq!(service.holder_bindings(), 1);
    n725r_check_tables(&service, &[7, 8]);
}

/// #725: a deterministic random sequence of reads, `COMMIT`s, mutations (served and refused),
/// unauthorised requests, strangers' requests and ends from many sessions; after every step the
/// tables' invariants hold, and a request from a holder other than the bound one is `Invalid`.
#[test]
fn n725r_the_tables_stay_consistent_under_a_random_sequence() {
    let fixture = provision();
    let mut service = start(&fixture, None);
    let mut state: u64 = 0x725_725_725;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    // Live session numbers; an ended number is replaced by a fresh one, never reused.
    let mut live: Vec<u64> = (1..=24).collect();
    let mut fresh = 25;
    let mut seen: Vec<u64> = live.clone();
    let mut sequences: BTreeMap<u64, u64> = BTreeMap::new();
    let read = V2Header {
        input_len: 1,
        ..child(V2Op::Lookup, 0, &fixture.home)
    };
    for step in 0..1500u64 {
        let slot = (next() % live.len() as u64) as usize;
        let session = live[slot];
        let bound = {
            let (reader, writer) = service.bindings_of(session);
            reader.or(writer)
        };
        let choice = next() % 8;
        let holder_is_stranger = next() % 5 == 0;
        let who = if holder_is_stranger {
            stranger(session)
        } else {
            attested(session)
        };
        let status = match choice {
            0 | 1 => call_with(&mut service, who, read, b"a").status(),
            2 => call_with(&mut service, who, V2Header::new(V2Op::Commit), &[]).status(),
            3 => {
                let sequence = sequences.get(&session).copied().unwrap_or(0) + 1;
                let name = format!("n{step}");
                let header = V2Header {
                    input_len: name.len() as u64,
                    ..child(V2Op::CreateFile, sequence, &fixture.home)
                };
                let status = call_with(&mut service, who, header, name.as_bytes()).status();
                if status == V2Status::Ok {
                    sequences.insert(session, sequence);
                }
                status
            }
            4 => {
                let header = V2Header {
                    input_len: 1,
                    ..child(V2Op::CreateFile, 1, &fixture.outside)
                };
                call_with(&mut service, who, header, b"x").status()
            }
            5 => call_with(
                &mut service,
                Attested {
                    capability: NOWHERE,
                    ..who
                },
                read,
                b"a",
            )
            .status(),
            _ => {
                service.session_ended(40 + session, session);
                while service.idle() {}
                service.take_acknowledgeable();
                if service.bindings_of(session) == (None, None) && service.ended_sessions().0 == 0 {
                    live[slot] = fresh;
                    seen.push(fresh);
                    fresh += 1;
                }
                n725r_check_tables(&service, &seen);
                continue;
            }
        };
        if let Some(holder) = bound {
            if holder != who.holder {
                assert_eq!(status, V2Status::Invalid, "step {step}: {session}");
            }
        }
        n725r_check_tables(&service, &seen);
    }
    assert!(fresh > 25, "the sequence ended sessions");
}

/// #725 review L2: the random sequence again, near and at both caps. 1,020 writers and 1,020
/// readers are bound first and stay bound, so the random sessions fill the last slots of each
/// table, are refused at the caps and free slots by ending; a reopen (a write whose outcome is
/// unknown) is one of the random steps. After every step the invariants hold and: a stranger
/// is `Invalid`; a reader's mutation with the writer table full is `TooManySessions` and leaves it
/// a bound reader; a new reader with the reader table full is `TooManySessions` and binds nothing;
/// a new writer with the writer table full likewise. Each case is counted and must occur.
#[test]
fn n725r_the_tables_stay_consistent_at_their_caps_under_a_random_sequence() {
    use clean_slate_store::slatefs_service::MAX_READER_SESSIONS;
    const PREFILLED: u64 = 1_020;
    const WRITERS: u64 = 10_000;
    const READERS: u64 = 20_000;
    let fixture = provision();
    let mut service = start(&fixture, None);
    // The reopen writer holds a file and a record; the other writers hold none.
    let file = handle(&create(&mut service, WRITERS, 1, &fixture.home, b"reopen"));
    let mut reopen_sequence = 1;
    for session in WRITERS + 1..WRITERS + PREFILLED {
        assert_eq!(
            create(&mut service, session, 1, &fixture.outside, b"x").status(),
            V2Status::NotFound
        );
    }
    for session in READERS..READERS + PREFILLED {
        assert_eq!(
            call(&mut service, session, V2Header::new(V2Op::Commit), &[]).status(),
            V2Status::Ok
        );
    }
    assert_eq!(service.writer_bindings(), PREFILLED as usize);
    assert_eq!(service.reader_bindings(), PREFILLED as usize);
    let mut seen: Vec<u64> = (WRITERS..WRITERS + PREFILLED)
        .chain(READERS..READERS + PREFILLED)
        .collect();
    let mut state: u64 = 0x725_0002;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut live: Vec<u64> = (1..=16).collect();
    let mut fresh = 17;
    seen.extend(live.iter().copied());
    let mut sequences: BTreeMap<u64, u64> = BTreeMap::new();
    let read = V2Header {
        input_len: 1,
        ..child(V2Op::Lookup, 0, &fixture.home)
    };
    // Counts: promotions refused at the writer cap, new readers and new writers refused at
    // their caps, promotions, reopens, strangers refused, steps with each table full.
    let mut counts = [0usize; 8];
    for step in 0..1500u64 {
        let slot = (next() % live.len() as u64) as usize;
        let session = live[slot];
        let before = service.bindings_of(session);
        let bound = before.0.or(before.1);
        let readers_full = service.reader_bindings() == MAX_READER_SESSIONS;
        let writers_full = service.writer_bindings() == MAX_SESSIONS;
        counts[6] += usize::from(readers_full);
        counts[7] += usize::from(writers_full);
        let who = if next() % 6 == 0 {
            stranger(session)
        } else {
            attested(session)
        };
        let choice = next() % 12;
        let (status, mutation) = match choice {
            0..=2 => (call_with(&mut service, who, read, b"a").status(), false),
            3 => (
                call_with(&mut service, who, V2Header::new(V2Op::Commit), &[]).status(),
                false,
            ),
            4..=5 => {
                let sequence = sequences.get(&session).copied().unwrap_or(0) + 1;
                let name = format!("m{step}");
                let header = V2Header {
                    input_len: name.len() as u64,
                    ..child(V2Op::CreateFile, sequence, &fixture.home)
                };
                let status = call_with(&mut service, who, header, name.as_bytes()).status();
                if status == V2Status::Ok {
                    sequences.insert(session, sequence);
                }
                (status, true)
            }
            6 => {
                let header = V2Header {
                    input_len: 1,
                    ..child(V2Op::CreateFile, 1, &fixture.outside)
                };
                (call_with(&mut service, who, header, b"x").status(), true)
            }
            7 => (
                call_with(
                    &mut service,
                    Attested {
                        capability: NOWHERE,
                        ..who
                    },
                    read,
                    b"a",
                )
                .status(),
                false,
            ),
            8 => {
                // A reopen: the writer's next write has an unknown outcome; its identical
                // re-send then answers it.
                reopen_sequence += 1;
                fail_first_copy_flush(&fixture.device);
                assert_eq!(
                    write_at(&mut service, WRITERS, reopen_sequence, file, 0, b"r").status(),
                    V2Status::UnknownOutcome
                );
                assert!(service.take_notices().contains(&Notice::Reopened));
                assert_eq!(
                    write_at(&mut service, WRITERS, reopen_sequence, file, 0, b"r").status(),
                    V2Status::Ok
                );
                counts[4] += 1;
                n725r_check_tables(&service, &seen);
                continue;
            }
            9..=10 if next() % 3 == 0 => {
                service.session_ended(40 + session, session);
                while service.idle() {}
                service.take_acknowledgeable();
                if service.bindings_of(session) == (None, None) && service.ended_sessions().0 == 0 {
                    live[slot] = fresh;
                    seen.push(fresh);
                    fresh += 1;
                }
                n725r_check_tables(&service, &seen);
                continue;
            }
            _ => (call_with(&mut service, who, read, b"a").status(), false),
        };
        let after = service.bindings_of(session);
        let authorised = choice != 7;
        match bound {
            Some(holder) if holder != who.holder => {
                assert_eq!(
                    status,
                    V2Status::Invalid,
                    "step {step}: stranger on {session}"
                );
                assert_eq!(after, before);
                counts[5] += 1;
            }
            _ if !authorised => assert_eq!(after, before, "step {step}"),
            // A bound reader's mutation.
            Some(_) if mutation && before.0.is_some() => {
                if writers_full {
                    assert_eq!(status, V2Status::TooManySessions, "step {step}: promotion");
                    assert_eq!(after, before, "step {step}: still a reader");
                    counts[0] += 1;
                } else {
                    assert_eq!(after, (None, before.0), "step {step}: moved");
                    counts[3] += 1;
                }
            }
            Some(_) => assert_eq!(after, before, "step {step}"),
            // A new session.
            None if mutation && writers_full => {
                assert_eq!(status, V2Status::TooManySessions, "step {step}: new writer");
                assert_eq!(after, (None, None));
                counts[2] += 1;
            }
            None if !mutation && readers_full => {
                assert_eq!(status, V2Status::TooManySessions, "step {step}: new reader");
                assert_eq!(after, (None, None));
                counts[1] += 1;
            }
            None if mutation => assert_eq!(after, (None, Some(who.holder)), "step {step}"),
            None => assert_eq!(after, (Some(who.holder), None), "step {step}"),
        }
        n725r_check_tables(&service, &seen);
    }
    eprintln!(
        "n725r at the caps: promotions refused at the writer cap {}, new readers refused {}, \
         new writers refused {}, promotions {}, reopens {}, strangers refused {}; steps with the \
         reader table full {}, with the writer table full {}; sessions ended {}",
        counts[0],
        counts[1],
        counts[2],
        counts[3],
        counts[4],
        counts[5],
        counts[6],
        counts[7],
        fresh - 17,
    );
    assert!(counts.iter().all(|count| *count > 0), "{counts:?}");
}

// --- #761: a request already recorded is answered before it is refused ---------------------------

/// The next instance of the same boot, which finds only what `capabilities` reach (all `home`).
fn restart_reaching(fixture: &Fixture, epoch: u64, capabilities: &[u64]) -> Service {
    let scopes = capabilities.iter().map(|cap| (*cap, fixture.scope));
    let mut service = SlateService::start(
        fixture.device.clone(),
        Some(epoch),
        Scopes(scopes.collect()),
    );
    let notices = service.take_notices();
    assert!(service.is_serving(), "{notices:?}");
    service
}

fn n761_refused(reply: &Reply, status: V2Status, what: &str) {
    assert_eq!(reply.status(), status, "{what}");
    assert_eq!(reply.completion.generation, 0, "{what}");
    assert_eq!(reply.output, b"", "{what}");
}

/// #761: with the writer table full of other sessions, a request an earlier instance recorded gets
/// its recorded answer, byte for byte, as an unbound session and as a reader; it takes no slot and
/// writes nothing. Any other request of that session is the plain `TooManySessions`: the same body
/// under the number before, the next one and a later one, and another body under the recorded
/// number.
#[test]
fn n761_a_recorded_request_is_answered_with_the_writer_table_full() {
    let fixture = provision();
    let mut first = start(&fixture, None);
    let epoch = first.boot_epoch();
    let older = create(&mut first, 7, 1, &fixture.home, b"a");
    assert_eq!(older.status(), V2Status::Ok);
    let made = create(&mut first, 7, 2, &fixture.home, b"b");
    assert_eq!(made.status(), V2Status::Ok);
    drop(first);
    let mut service = start(&fixture, Some(epoch));
    for session in 1001..=1000 + MAX_SESSIONS as u64 {
        // Refused after it is bound: out of scope, and the last by the coordinator's own bound.
        let refused = create(&mut service, session, 1, &fixture.outside, b"x");
        assert_ne!(refused.status(), V2Status::Ok);
    }
    assert_eq!(service.writer_bindings(), MAX_SESSIONS);
    let writes = fixture.device.write_count();
    let session = SessionId::new(epoch, 7);
    for reader in [false, true] {
        if reader {
            let found = lookup(&mut service, 7, &fixture.home, b"b");
            assert_eq!(found.status(), V2Status::Ok);
        }
        let bound = (reader.then_some(47), None);
        let again = create(&mut service, 7, 2, &fixture.home, b"b");
        assert_eq!(again.bytes, made.bytes, "reader {reader}");
        for (sequence, name) in [(1, b"a"), (1, b"b"), (3, b"b"), (9, b"b"), (2, b"c")] {
            let what = format!("reader {reader} {sequence} {name:?}");
            let other = create(&mut service, 7, sequence, &fixture.home, name);
            n761_refused(&other, V2Status::TooManySessions, &what);
        }
        let stranger = create(&mut service, 8, 2, &fixture.home, b"b");
        n761_refused(&stranger, V2Status::TooManySessions, "another session");
        assert_eq!(service.bindings_of(7), bound);
        assert_eq!(service.bindings_of(8), (None, None));
        assert_eq!(service.writer_bindings(), MAX_SESSIONS);
        assert!(!service.coordinator().unwrap().is_admitted(&session));
    }
    assert_eq!(fixture.device.write_count(), writes);
}

/// #761: a number bound to its holder answers no other holder, even the exact recorded request:
/// `Invalid`, whether its capability still reaches the folder or not.
#[test]
fn n761_another_holder_never_gets_a_recorded_answer() {
    let fixture = provision();
    let mut first = start(&fixture, None);
    let epoch = first.boot_epoch();
    let made = create(&mut first, 7, 1, &fixture.home, b"a");
    assert_eq!(made.status(), V2Status::Ok);
    drop(first);
    let header = child(V2Op::CreateFile, 1, &fixture.home);
    for capabilities in [&[CAP, CAP2][..], &[CAP2]] {
        let what = format!("{capabilities:x?}");
        let mut service = restart_reaching(&fixture, epoch, capabilities);
        // Its holder binds the number, through the other capability.
        let through = Attested {
            capability: CAP2,
            ..attested(7)
        };
        let bound = call_with(&mut service, through, V2Header::new(V2Op::Commit), &[]);
        assert_eq!(bound.status(), V2Status::Ok, "{what}");
        let other = call_with(&mut service, stranger(7), header, b"a");
        n761_refused(&other, V2Status::Invalid, &what);
        let again = call_with(&mut service, attested(7), header, b"a");
        assert_eq!(again.bytes, made.bytes, "{what}");
    }
}

/// #761: an ended session gets no answer from its record while the record waits for removal:
/// `Invalid`, whether its capability still reaches the folder or not.
#[test]
fn n761_an_ended_session_never_gets_its_recorded_answer() {
    for capabilities in [&[CAP][..], &[]] {
        let what = format!("{capabilities:x?}");
        let fixture = provision();
        let mut first = start(&fixture, None);
        let epoch = first.boot_epoch();
        let made = create(&mut first, 7, 1, &fixture.home, b"a");
        assert_eq!(made.status(), V2Status::Ok);
        drop(first);
        let mut service = restart_reaching(&fixture, epoch, capabilities);
        service.session_ended(47, 7);
        let recorded = service
            .coordinator_mut()
            .unwrap()
            .recorded(SessionId::new(epoch, 7), 1)
            .unwrap();
        assert!(recorded.is_some(), "the record still waits: {what}");
        let again = create(&mut service, 7, 1, &fixture.home, b"a");
        n761_refused(&again, V2Status::Invalid, &what);
    }
}

// --- #550, P10d: too many sessions is not a full disk ---------------------------------------------

/// Fills the writer table with sessions 1 to `MAX_SESSIONS`, none with a record, and the reader
/// table with as many from 2001 on.
fn fill_both_tables(service: &mut Service, fixture: &Fixture) {
    use clean_slate_store::slatefs_service::MAX_READER_SESSIONS;
    for session in 1..=MAX_SESSIONS as u64 {
        let bound = create(service, session, 1, &fixture.outside, b"x");
        assert_eq!(bound.status(), V2Status::NotFound);
    }
    for session in 2001..=2000 + MAX_READER_SESSIONS as u64 {
        let bound = lookup(service, session, &fixture.home, b"none");
        assert_eq!(bound.status(), V2Status::NotFound);
    }
    assert_eq!(service.writer_bindings(), MAX_SESSIONS);
    assert_eq!(service.reader_bindings(), MAX_READER_SESSIONS);
}

/// With both tables full a new session's write, read and `COMMIT` are `TooManySessions`: nothing
/// runs, nothing is recorded and nothing is bound. The same write and the same read are served once
/// a session of their table has ended.
#[test]
fn too_many_sessions_runs_nothing_and_the_same_request_is_served_after_an_end() {
    let fixture = provision();
    let mut service = start(&fixture, None);
    fill_both_tables(&mut service, &fixture);
    let writes = fixture.device.write_count();
    for _ in 0..2 {
        let write = create(&mut service, 5000, 1, &fixture.home, b"w");
        n761_refused(&write, V2Status::TooManySessions, "a write");
        let read = lookup(&mut service, 5001, &fixture.home, b"w");
        n761_refused(&read, V2Status::TooManySessions, "a read");
        let commit = call(&mut service, 5001, V2Header::new(V2Op::Commit), &[]);
        n761_refused(&commit, V2Status::TooManySessions, "a commit");
    }
    assert_eq!(fixture.device.write_count(), writes);
    for session in [5000, 5001] {
        assert_eq!(service.bindings_of(session), (None, None));
    }
    let coordinator = service.coordinator_mut().unwrap();
    let session = SessionId::new(coordinator.boot_epoch(), 5000);
    assert!(!coordinator.is_admitted(&session));
    assert!(coordinator.recorded(session, 1).unwrap().is_none());

    service.session_ended(42, 2);
    let write = create(&mut service, 5000, 1, &fixture.home, b"w");
    assert_eq!(write.status(), V2Status::Ok);
    service.session_ended(40 + 2001, 2001);
    let read = lookup(&mut service, 5001, &fixture.home, b"w");
    assert_eq!(read.status(), V2Status::Ok);
}

/// The coordinator's own bound is `TooManySessions` too. It also counts the sessions an earlier
/// instance of this boot recorded, so it can refuse while the writer table still has room. A
/// recorded session is served as before, and the refused write runs once a session has ended.
#[test]
fn the_coordinators_own_session_bound_is_too_many_sessions() {
    let fixture = provision();
    let mut first = start(&fixture, None);
    let epoch = first.boot_epoch();
    for (session, name) in [(7, b"a"), (8, b"b")] {
        let made = create(&mut first, session, 1, &fixture.home, name);
        assert_eq!(made.status(), V2Status::Ok);
    }
    drop(first);
    let mut service = start(&fixture, Some(epoch));
    for session in 1001..=998 + MAX_SESSIONS as u64 {
        let bound = create(&mut service, session, 1, &fixture.outside, b"x");
        assert_eq!(bound.status(), V2Status::NotFound);
    }
    assert_eq!(service.writer_bindings(), MAX_SESSIONS - 2);
    assert_eq!(
        service.coordinator().unwrap().sessions_counted(),
        MAX_SESSIONS
    );
    let writes = fixture.device.write_count();
    let refused = create(&mut service, 5000, 1, &fixture.home, b"w");
    n761_refused(&refused, V2Status::TooManySessions, "a new session");
    assert_eq!(fixture.device.write_count(), writes);
    let session = SessionId::new(epoch, 5000);
    assert!(!service.coordinator().unwrap().is_admitted(&session));
    // It holds a writer slot, as every session whose first write is refused after it is bound.
    assert_eq!(service.writer_bindings(), MAX_SESSIONS - 1);

    let next = create(&mut service, 7, 2, &fixture.home, b"c");
    assert_eq!(next.status(), V2Status::Ok);
    service.session_ended(40 + 1001, 1001);
    let write = create(&mut service, 5000, 1, &fixture.home, b"w");
    assert_eq!(write.status(), V2Status::Ok);
}

/// A session's 17th temporary file is still `NoSpace`, also while the tables are full.
#[test]
fn a_17th_temporary_is_no_space_and_not_too_many_sessions() {
    let fixture = provision();
    let mut service = start(&fixture, None);
    fill_both_tables(&mut service, &fixture);
    let temporary = |service: &mut Service, sequence| {
        let header = child(V2Op::CreateTemporary, sequence, &fixture.home);
        call(service, 1, header, &[]).status()
    };
    for sequence in 1..=16 {
        assert_eq!(temporary(&mut service, sequence), V2Status::Ok);
    }
    assert_eq!(temporary(&mut service, 17), V2Status::NoSpace);
}
