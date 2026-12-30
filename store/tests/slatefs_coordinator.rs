//! SlateFS FS2 (#544): the serial commit coordinator, group commit, sessions bound to the
//! durable boot epoch and exactly-once outcome records (security tag 0x05).
//! `docs/SLATEFS-CORE.md` section 6 ("The coordinator is serial..." and the session
//! paragraph) and section 4 are the contract.
//!
//! What the issue's acceptance list names, each with a negative control where one is
//! practical: N queued requests commit with fewer than 2N flushes (group size 1 does not);
//! one invalid request in a group fails alone (an operation that fails after it wrote is cut
//! out; without the rebuild its half applies); a duplicate sequence returns the original
//! result after a service restart (without outcome records it runs again); after a reboot
//! old sessions are refused (without the boot epoch advance they are admitted); a read-only
//! mount does not advance the boot epoch and admits no mutating session. The crash cases with
//! group commits are in `slatefs_crash_matrix.rs`.

mod slatefs_testkit;

use clean_slate_block::fault_device::{
    CrashStep, FailedFlush, FaultConfig, FaultDevice, OpRef, PowerLoss,
};
use clean_slate_block::{BlockIoError, BlockTransportError};
use clean_slate_store::slatefs::{
    check_outcome_records, check_volume_namespace, commit_objects, format, outcome_key, Begun,
    Completion, Coordinator, CoordinatorFaults, CoordinatorOptions, DatasetClass, Disposition,
    Features, MountMode, MountOptions, Mutation, NameCheck, ObjectError, ObjectFaults, ObjectKind,
    Outcome, ResultObject, Scope, SessionId, Volume, INCOMPAT_OUTCOME_RECORDS, KNOWN_INCOMPATIBLE,
    MAX_OPERATION_MUTATIONS, MAX_RESULT_BYTES, MAX_SESSIONS, OBJECT_ID_BASE, OUTCOME_KEY_BYTES,
    RETIRE_BATCH, SECURITY_OUTCOME_TAG, STATUS_OK, UNMOUNTABLE_INCOMPATIBLE,
};
use clean_slate_store::slatefs::{
    ObjectReader, Orphan, OrphanKind, RequestTag, INCOMPAT_ORPHAN_RECORDS,
    OUTCOME_VALUE_FIXED_BYTES,
};
use slatefs_testkit::{check_scrub, Disk};

const DISK: Disk = Disk::new(512, 512, 1024);
/// The dataset the first request creates: the first object epoch.
const A: u64 = OBJECT_ID_BASE + 1;

struct Nfc;

impl NameCheck for Nfc {
    fn unicode_version(&self) -> u32 {
        clean_slate_names::UNICODE_VERSION
    }

    fn is_nfc(&self, name: &str) -> bool {
        clean_slate_names::validate(name.as_bytes()).is_ok()
    }
}

type Coord = Coordinator<FaultDevice, Nfc>;

fn formatted(features: u64) -> FaultDevice {
    let mut device = DISK.device(FaultConfig::default());
    let mut request = DISK.format_request();
    request.features = Features {
        incompatible: features,
        ..Features::default()
    };
    format(&mut device, &request).unwrap();
    device
}

fn mount(device: FaultDevice) -> Volume<FaultDevice> {
    Volume::mount(device, MountOptions::default()).unwrap()
}

fn boot(device: FaultDevice, options: CoordinatorOptions) -> Coord {
    Coordinator::start_boot(mount(device), Nfc, options).unwrap()
}

/// A fresh volume with the outcome feature, booted, with dataset A created by session
/// (epoch, 1) as its sequence 1.
fn setup(options: CoordinatorOptions) -> (FaultDevice, Coord) {
    let device = formatted(INCOMPAT_OUTCOME_RECORDS);
    let mut coord = boot(device.clone(), options);
    assert_eq!(coord.boot_epoch(), 1);
    let admin = SessionId::new(1, 1);
    coord.admit(admin).unwrap();
    let outcome = request(
        &mut coord,
        admin,
        1,
        vec![Mutation::CreateDataset {
            class: DatasetClass::User,
            owner: 7,
        }],
    );
    assert_eq!(ResultObject::decode(&outcome.result).unwrap().id, A);
    (device, coord)
}

fn create(name: &str) -> Mutation {
    Mutation::Create {
        scope: Scope::dataset(A),
        folder: A,
        name: name.as_bytes().to_vec(),
        kind: ObjectKind::File,
        expected_revision: None,
    }
}

/// Begins, stages and commits one operation without running the queue.
fn submit(coord: &mut Coord, session: SessionId, sequence: u64, mutations: Vec<Mutation>) {
    let Begun::Operation(operation) = coord
        .begin(session, sequence, RequestTag::default())
        .unwrap()
    else {
        panic!("sequence {sequence} of {session:?} is a duplicate");
    };
    for mutation in mutations {
        coord.stage(operation, mutation).unwrap();
    }
    coord.commit(operation).unwrap();
}

/// One request, run alone; its durable outcome.
fn request(
    coord: &mut Coord,
    session: SessionId,
    sequence: u64,
    mutations: Vec<Mutation>,
) -> Outcome {
    submit(coord, session, sequence, mutations);
    let done = coord.run().unwrap();
    assert_eq!(done.len(), 1);
    durable(&done[0])
}

fn durable(completion: &Completion) -> Outcome {
    match &completion.disposition {
        Disposition::Durable(outcome) => outcome.clone(),
        other => panic!("{completion:?}: {other:?}"),
    }
}

fn exists(coord: &mut Coord, name: &str) -> bool {
    match coord.read(|r| r.lookup(&Scope::dataset(A), A, name.as_bytes())) {
        Ok(_) => true,
        Err(ObjectError::NotFound) => false,
        Err(error) => panic!("lookup {name}: {error:?}"),
    }
}

/// Restarts the service on the same boot: the volume is mounted again from the device and the
/// coordinator resumes with the same boot epoch.
fn restart(coord: Coord) -> Coord {
    let epoch = coord.boot_epoch();
    let (volume, names) = coord.into_parts();
    let volume = mount(volume.into_device());
    Coordinator::resume(volume, names, CoordinatorOptions::default(), epoch).unwrap()
}

/// Queues `n` sessions' create requests and runs the queue; returns the flushes it took and
/// the completions.
fn grouped(options: CoordinatorOptions, n: u64) -> (usize, Vec<Completion>, Coord) {
    let (device, mut coord) = setup(options);
    for session in 0..n {
        let id = SessionId::new(1, 100 + session);
        coord.admit(id).unwrap();
        submit(&mut coord, id, 1, vec![create(&format!("file-{session}"))]);
    }
    assert_eq!(coord.queued(), n as usize);
    let before = device.flush_count();
    let done = coord.run().unwrap();
    (device.flush_count() - before, done, coord)
}

#[test]
fn n_queued_requests_commit_with_fewer_than_two_n_flushes() {
    const N: u64 = 16;
    let (flushes, done, mut coord) = grouped(CoordinatorOptions::default(), N);
    eprintln!("{N} queued requests: {flushes} flushes in one group commit");
    assert!(flushes < 2 * N as usize, "{flushes} flushes");
    assert_eq!(flushes, 3, "one group commit is three flushes");
    assert_eq!(done.len(), N as usize);
    let generation = durable(&done[0]).generation;
    for (index, completion) in done.iter().enumerate() {
        let outcome = durable(completion);
        assert_eq!(outcome.status, STATUS_OK);
        assert_eq!(
            outcome.generation, generation,
            "one generation for the group"
        );
        assert_eq!(completion.sequence, 1);
        assert!(exists(&mut coord, &format!("file-{index}")));
    }
    assert_eq!(coord.volume().generation(), generation);
    let (mut volume, _) = coord.into_parts();
    check_scrub(&mut volume).unwrap();
}

#[test]
fn negative_control_one_request_per_commit_takes_at_least_two_n_flushes() {
    const N: u64 = 16;
    let options = CoordinatorOptions {
        max_group: 1,
        ..CoordinatorOptions::default()
    };
    let (flushes, done, _) = grouped(options, N);
    eprintln!("{N} requests one per commit: {flushes} flushes");
    assert_eq!(done.len(), N as usize);
    assert!(flushes >= 2 * N as usize, "{flushes} flushes");
}

#[test]
fn requests_queued_while_a_group_commits_wait_for_the_next() {
    let (device, mut coord) = setup(CoordinatorOptions {
        max_group: 4,
        ..CoordinatorOptions::default()
    });
    for session in 0..10 {
        let id = SessionId::new(1, 100 + session);
        coord.admit(id).unwrap();
        submit(&mut coord, id, 1, vec![create(&format!("f{session}"))]);
    }
    let before = device.flush_count();
    let first = coord.run_once().unwrap();
    assert_eq!(first.len(), 4);
    assert_eq!(coord.queued(), 6);
    let rest = coord.run().unwrap();
    assert_eq!(rest.len(), 6);
    // Ten requests in groups of 4, 4 and 2: three commits.
    assert_eq!(device.flush_count() - before, 9);
    let generations: Vec<u64> = first
        .iter()
        .chain(&rest)
        .map(|c| durable(c).generation)
        .collect();
    assert!(generations.windows(2).all(|w| w[0] <= w[1]));
}

#[test]
fn one_invalid_request_in_a_group_fails_alone() {
    let (device, mut coord) = setup(CoordinatorOptions::default());
    let names = ["one", "two", "bad/name", "four", "five"];
    for (index, name) in names.iter().enumerate() {
        let id = SessionId::new(1, 200 + index as u64);
        coord.admit(id).unwrap();
        submit(&mut coord, id, 1, vec![create(name)]);
    }
    let before = device.flush_count();
    let done = coord.run().unwrap();
    assert_eq!(device.flush_count() - before, 3, "one commit");
    let generation = durable(&done[0]).generation;
    for (index, completion) in done.iter().enumerate() {
        let outcome = durable(completion);
        assert_eq!(outcome.generation, generation);
        if index == 2 {
            assert_eq!(outcome.failure(), Some(ObjectError::InvalidName.status()));
            assert!(outcome.result.is_empty());
        } else {
            assert_eq!(outcome.status, STATUS_OK, "{index}");
            assert!(exists(&mut coord, names[index]));
        }
    }
    // The failure is recorded: inquiry and a duplicate return it.
    let bad = SessionId::new(1, 202);
    assert_eq!(coord.inquire(bad, 1).unwrap(), durable(&done[2]));
    assert_eq!(
        coord.begin(bad, 1, RequestTag::default()).unwrap(),
        Begun::Duplicate(durable(&done[2]))
    );
}

/// An operation of two creates whose second fails (the name is taken by the first) wrote its
/// first create: it is cut out by a rebuild, the rest of the group commits.
fn half_failing_group(faults: CoordinatorFaults) -> (Vec<Completion>, Coord) {
    let (_, mut coord) = setup(CoordinatorOptions::default());
    coord.inject_faults(faults);
    let ids: Vec<SessionId> = (0..3).map(|n| SessionId::new(1, 300 + n)).collect();
    for id in &ids {
        coord.admit(*id).unwrap();
    }
    submit(&mut coord, ids[0], 1, vec![create("before")]);
    submit(
        &mut coord,
        ids[1],
        1,
        vec![create("twice"), create("twice")],
    );
    submit(&mut coord, ids[2], 1, vec![create("after")]);
    let done = coord.run().unwrap();
    (done, coord)
}

#[test]
fn an_operation_failing_after_it_wrote_fails_alone_and_applies_nothing() {
    let (done, mut coord) = half_failing_group(CoordinatorFaults::default());
    assert_eq!(done.len(), 3);
    assert_eq!(
        durable(&done[1]).failure(),
        Some(ObjectError::Conflict.status())
    );
    assert_eq!(durable(&done[0]).status, STATUS_OK);
    assert_eq!(durable(&done[2]).status, STATUS_OK);
    assert!(exists(&mut coord, "before") && exists(&mut coord, "after"));
    assert!(
        !exists(&mut coord, "twice"),
        "half of the failed operation applied"
    );
}

#[test]
fn negative_control_without_the_rebuild_half_a_failed_operation_applies() {
    let faults = CoordinatorFaults {
        no_rebuild: true,
        ..CoordinatorFaults::default()
    };
    let (done, mut coord) = half_failing_group(faults);
    assert_eq!(
        durable(&done[1]).failure(),
        Some(ObjectError::Conflict.status())
    );
    assert!(exists(&mut coord, "twice"), "the control must apply half");
}

#[test]
fn a_duplicate_sequence_returns_the_original_result_after_a_service_restart() {
    let (_, mut coord) = setup(CoordinatorOptions::default());
    let client = SessionId::new(1, 400);
    coord.admit(client).unwrap();
    let original = request(&mut coord, client, 1, vec![create("once")]);
    let object = ResultObject::decode(&original.result).unwrap();
    let generation = coord.volume().generation();

    let mut coord = restart(coord);
    assert_eq!(coord.admit(client).unwrap(), 1, "the sequence continues");
    assert_eq!(
        coord.begin(client, 1, RequestTag::default()).unwrap(),
        Begun::Duplicate(original.clone())
    );
    assert_eq!(coord.volume().generation(), generation, "nothing ran again");
    // Older, gap, and the next sequence.
    assert_eq!(
        coord.begin(client, 0, RequestTag::default()),
        Err(ObjectError::InvalidName)
    );
    assert_eq!(
        coord.begin(client, 3, RequestTag::default()),
        Err(ObjectError::InvalidName)
    );
    let next = request(&mut coord, client, 2, vec![create("twice")]);
    assert_eq!(next.status, STATUS_OK);
    // An older sequence is used (#550): nothing run, the record's generation returned.
    assert_eq!(
        coord.begin(client, 1, RequestTag::default()),
        Ok(Begun::Used {
            generation: next.generation
        })
    );
    assert_eq!(coord.inquire(client, 1), Err(ObjectError::Stale));
    assert_eq!(coord.inquire(client, 2).unwrap(), next);
    let found = coord
        .read(|r| r.lookup(&Scope::dataset(A), A, b"once"))
        .unwrap();
    assert_eq!((found.id, found.epoch), (object.id, object.epoch));
}

#[test]
fn negative_control_without_outcome_records_a_duplicate_runs_again() {
    let (_, mut coord) = setup(CoordinatorOptions::default());
    coord.inject_faults(CoordinatorFaults {
        skip_outcome_records: true,
        ..CoordinatorFaults::default()
    });
    let client = SessionId::new(1, 401);
    coord.admit(client).unwrap();
    request(&mut coord, client, 1, vec![create("once")]);
    let mut coord = restart(coord);
    coord.admit(client).unwrap();
    // The request is not recognised: it would be run a second time.
    assert!(matches!(
        coord.begin(client, 1, RequestTag::default()),
        Ok(Begun::Operation(_))
    ));
}

#[test]
fn one_outstanding_request_per_session() {
    let (_, mut coord) = setup(CoordinatorOptions::default());
    let client = SessionId::new(1, 500);
    assert_eq!(
        coord.begin(client, 1, RequestTag::default()),
        Err(ObjectError::InvalidName),
        "not admitted"
    );
    coord.admit(client).unwrap();
    submit(&mut coord, client, 1, vec![create("a")]);
    assert_eq!(
        coord.begin(client, 2, RequestTag::default()),
        Err(ObjectError::InvalidName)
    );
    assert_eq!(
        coord.begin(client, 1, RequestTag::default()),
        Err(ObjectError::InvalidName)
    );
    assert_eq!(
        coord.end_session(client),
        Err(ObjectError::InvalidName),
        "ending a session with a request outstanding"
    );
    // No ID or result before the commit is durable: the queued request has no record yet.
    assert_eq!(coord.inquire(client, 1), Err(ObjectError::UnknownOutcome));
    coord.run().unwrap();
    assert_eq!(coord.inquire(client, 1).unwrap().status, STATUS_OK);
    // A refused commit leaves the sequence unused.
    let Begun::Operation(empty) = coord.begin(client, 2, RequestTag::default()).unwrap() else {
        panic!()
    };
    assert_eq!(coord.commit(empty), Err(ObjectError::InvalidName));
    let Begun::Operation(long) = coord.begin(client, 2, RequestTag::default()).unwrap() else {
        panic!()
    };
    coord.stage(long, create(&"x".repeat(256))).unwrap();
    assert_eq!(coord.commit(long), Err(ObjectError::InvalidName));
    assert!(matches!(
        coord.begin(client, 2, RequestTag::default()),
        Ok(Begun::Operation(_))
    ));
}

#[test]
fn a_new_boot_advances_the_epoch_and_old_sessions_are_invalid() {
    let (device, mut coord) = setup(CoordinatorOptions::default());
    let old = SessionId::new(1, 600);
    coord.admit(old).unwrap();
    let before = request(&mut coord, old, 1, vec![create("old")]);
    drop(coord);

    let mut coord = boot(device.clone(), CoordinatorOptions::default());
    assert_eq!(coord.boot_epoch(), 2);
    assert_eq!(coord.volume().volume_record().boot_epoch, 2);
    assert_eq!(coord.admit(old), Err(ObjectError::Stale));
    assert_eq!(coord.admit(SessionId::new(3, 600)), Err(ObjectError::Stale));
    // The explicit inquiry still answers for the old session and repeats nothing.
    let generation = coord.volume().generation();
    assert_eq!(coord.inquire(old, 1).unwrap(), before);
    assert_eq!(coord.inquire(old, 2), Err(ObjectError::UnknownOutcome));
    assert_eq!(coord.volume().generation(), generation);
    let new = SessionId::new(2, 600);
    assert_eq!(coord.admit(new).unwrap(), 0);
    request(&mut coord, new, 1, vec![create("new")]);
    // A same-boot restart keeps the epoch and writes nothing; a wrong epoch is refused.
    let writes = device.write_count();
    let (volume, names) = coord.into_parts();
    let volume = mount(volume.into_device());
    let refused = Coordinator::resume(volume, names, CoordinatorOptions::default(), 1).unwrap_err();
    assert_eq!(refused.error, ObjectError::Stale);
    let coord =
        Coordinator::resume(*refused.volume, Nfc, CoordinatorOptions::default(), 2).unwrap();
    assert_eq!(coord.boot_epoch(), 2);
    assert_eq!(device.write_count(), writes);
}

#[test]
fn negative_control_without_the_boot_epoch_advance_an_old_session_is_admitted() {
    let (device, mut coord) = setup(CoordinatorOptions::default());
    let old = SessionId::new(1, 601);
    coord.admit(old).unwrap();
    drop(coord);
    let faults = CoordinatorFaults {
        keep_boot_epoch: true,
        ..CoordinatorFaults::default()
    };
    let mut coord = Coordinator::start_boot_with_faults(
        mount(device),
        Nfc,
        CoordinatorOptions::default(),
        faults,
    )
    .unwrap();
    assert_eq!(
        coord.admit(old),
        Ok(0),
        "the control must admit the old session"
    );
}

#[test]
fn a_read_only_mount_does_not_advance_the_boot_epoch_and_admits_no_mutating_session() {
    let (device, coord) = setup(CoordinatorOptions::default());
    let client = SessionId::new(1, 700);
    drop(coord);
    let writes = device.write_count();
    let flushes = device.flush_count();
    let volume = Volume::mount(device.clone(), MountOptions { read_only: true }).unwrap();
    assert_eq!(volume.mode(), MountMode::ReadOnly);
    let refused = Coordinator::start_boot(volume, Nfc, CoordinatorOptions::default()).unwrap_err();
    assert_eq!(refused.error, ObjectError::Unsupported);
    assert_eq!(refused.volume.volume_record().boot_epoch, 1);
    let refused =
        Coordinator::resume(*refused.volume, Nfc, CoordinatorOptions::default(), 1).unwrap_err();
    assert_eq!(refused.error, ObjectError::Unsupported);
    let mut coord = Coordinator::read_only(*refused.volume, Nfc).unwrap();
    assert!(!coord.is_writable());
    assert_eq!(coord.admit(client), Err(ObjectError::Unsupported));
    assert_eq!(
        coord.begin(client, 1, RequestTag::default()),
        Err(ObjectError::Unsupported)
    );
    assert_eq!(coord.run_once(), Err(ObjectError::Unsupported));
    // Reads work. An inquiry cannot be answered: a read-only mount does not flush, so it
    // cannot tell what is durable, and never reports a recorded success, even for a request
    // that is recorded.
    assert_eq!(
        coord.inquire(SessionId::new(1, 1), 1),
        Err(ObjectError::UnknownOutcome)
    );
    assert!(coord.read(|r| r.dataset(A)).is_ok());
    assert_eq!(coord.volume().volume_record().boot_epoch, 1);
    assert_eq!(
        device.write_count(),
        writes,
        "a read-only coordinator wrote"
    );
    assert_eq!(
        device.flush_count(),
        flushes,
        "a read-only coordinator flushed"
    );
}

#[test]
fn a_volume_without_the_outcome_feature_refuses_a_writing_coordinator() {
    let device = formatted(0);
    let writes = device.write_count();
    let refused =
        Coordinator::start_boot(mount(device.clone()), Nfc, CoordinatorOptions::default())
            .unwrap_err();
    assert_eq!(refused.error, ObjectError::Unsupported);
    assert_eq!(refused.volume.volume_record().boot_epoch, 0);
    assert_eq!(device.write_count(), writes);
    // The bit is incompatible, known and mountable: an engine without it refuses the mount.
    assert_ne!(KNOWN_INCOMPATIBLE & INCOMPAT_OUTCOME_RECORDS, 0);
    assert_eq!(UNMOUNTABLE_INCOMPATIBLE & INCOMPAT_OUTCOME_RECORDS, 0);
}

#[test]
fn session_admission_is_bounded_and_refused_before_overflow() {
    let options = CoordinatorOptions {
        max_sessions: 3,
        ..CoordinatorOptions::default()
    };
    let (_, mut coord) = setup(options);
    // The admin session (1, 1) has a record: it counts.
    assert_eq!(coord.sessions_counted(), 1);
    coord.admit(SessionId::new(1, 2)).unwrap();
    coord.admit(SessionId::new(1, 3)).unwrap();
    assert_eq!(coord.admit(SessionId::new(1, 4)), Err(ObjectError::NoSpace));
    assert_eq!(coord.sessions_counted(), 3);
    // Ending a session frees its place; its record goes with the next commit.
    coord.end_session(SessionId::new(1, 1)).unwrap();
    coord.run().unwrap();
    assert_eq!(coord.sessions_counted(), 2);
    assert_eq!(
        coord.inquire(SessionId::new(1, 1), 1),
        Err(ObjectError::UnknownOutcome),
        "the record is gone"
    );
    // Its record removed, the coordinator forgets the ended session (#550): the caller's
    // contract (never presented again) keeps it out from here.
    assert_eq!(coord.ended_waiting(), 0);
    assert_eq!(coord.take_released(), vec![SessionId::new(1, 1)]);
    coord.admit(SessionId::new(1, 4)).unwrap();
    // Records on disk count after a restart too.
    let s2 = SessionId::new(1, 2);
    request(&mut coord, s2, 1, vec![create("bounded")]);
    let epoch = coord.boot_epoch();
    let (volume, names) = coord.into_parts();
    let mut coord =
        Coordinator::resume(mount(volume.into_device()), names, options, epoch).unwrap();
    assert_eq!(coord.sessions_counted(), 1);
    coord.admit(SessionId::new(1, 5)).unwrap();
    coord.admit(SessionId::new(1, 6)).unwrap();
    assert_eq!(coord.admit(SessionId::new(1, 7)), Err(ObjectError::NoSpace));
    assert_eq!(
        coord.admit(s2),
        Ok(1),
        "a session with a record is already counted"
    );
    let refused = Coordinator::resume(
        coord.into_parts().0,
        Nfc,
        CoordinatorOptions {
            max_sessions: MAX_SESSIONS + 1,
            ..options
        },
        epoch,
    )
    .unwrap_err();
    assert_eq!(refused.error, ObjectError::InvalidName);
}

#[test]
fn outcome_records_round_trip_and_refuse_what_they_do_not_know() {
    let outcome = Outcome {
        sequence: 9,
        tag: RequestTag(0x1122_3344_5566_7788),
        status: STATUS_OK,
        result: vec![0xAB; MAX_RESULT_BYTES],
        generation: 44,
    };
    let bytes = outcome.encode().unwrap();
    assert_eq!(bytes.len(), 35 + MAX_RESULT_BYTES);
    assert_eq!(OUTCOME_VALUE_FIXED_BYTES, 35);
    assert_eq!(Outcome::decode(&bytes).unwrap(), outcome);
    // Field order: version, sequence, request tag, status, length, result, generation.
    assert_eq!(bytes[0], 1);
    assert_eq!(&bytes[1..9], &9u64.to_le_bytes());
    assert_eq!(&bytes[9..17], &0x1122_3344_5566_7788u64.to_le_bytes());
    assert_eq!(&bytes[17..25], &0u64.to_le_bytes());
    assert_eq!(&bytes[25..27], &(MAX_RESULT_BYTES as u16).to_le_bytes());
    assert_eq!(&bytes[bytes.len() - 8..], &44u64.to_le_bytes());

    let mut version = bytes.clone();
    version[0] = 2;
    assert_eq!(Outcome::decode(&version), Err(ObjectError::Unsupported));
    let mut status = bytes.clone();
    status[17] = 12;
    assert_eq!(Outcome::decode(&status), Err(ObjectError::Unsupported));
    assert_eq!(
        Outcome::decode(&bytes[..bytes.len() - 1]),
        Err(ObjectError::Corrupt)
    );
    assert_eq!(Outcome::decode(&[]), Err(ObjectError::Corrupt));
    let long = Outcome {
        result: vec![0; MAX_RESULT_BYTES + 1],
        ..outcome.clone()
    };
    assert!(long.encode().is_err());
    assert!(Outcome {
        sequence: 0,
        ..outcome.clone()
    }
    .encode()
    .is_err());

    // Monotonic: sequence and generation strictly rise; tag, status and result are free across
    // sequences (and fixed within one, since a record never replaces one of its sequence).
    let later = Outcome {
        sequence: 10,
        tag: RequestTag(5),
        generation: 45,
        status: 3,
        result: Vec::new(),
    };
    assert!(!later.rewinds(&outcome));
    assert!(outcome.rewinds(&later));
    assert!(Outcome {
        generation: 44,
        ..later.clone()
    }
    .rewinds(&outcome));
    assert!(Outcome {
        sequence: 9,
        ..later.clone()
    }
    .rewinds(&outcome));
    assert!(Outcome {
        tag: RequestTag(6),
        ..outcome.clone()
    }
    .rewinds(&outcome));

    let session = SessionId::new(0x0102, 0x0304);
    let key = outcome_key(&session);
    assert_eq!(key.len(), OUTCOME_KEY_BYTES);
    assert_eq!(key[0], SECURITY_OUTCOME_TAG);
    assert_eq!(&key[1..9], &0x0102u64.to_be_bytes());
    assert_eq!(&key[9..], &0x0304u64.to_be_bytes());
    assert_eq!(session.boot_epoch(), 0x0102);
    assert_eq!(session.kernel_session(), 0x0304);
    assert_eq!(SessionId::from_bytes(session.bytes()), session);
}

#[test]
fn the_namespace_and_page_scrubs_stay_clean_with_outcome_records() {
    let (_, _, coord) = grouped(CoordinatorOptions::default(), 8);
    let (mut volume, _) = coord.into_parts();
    check_scrub(&mut volume).unwrap();
    let report = check_volume_namespace(&mut volume).unwrap();
    assert!(report.is_clean(), "{report:?}");
}

// ---------------------------------------------------------------------------------------
// Review of #544: durability of inquiry, the kernel contract, ended sessions, rewinds,
// unannounced records, and the rebuild and budget paths.
// ---------------------------------------------------------------------------------------

/// Writes `value` under `key` in the security tree with a raw tree write, bypassing the
/// coordinator, in a commit of its own.
fn plant(volume: &mut Volume<FaultDevice>, key: &[u8], value: &[u8]) {
    volume
        .commit(|tx| {
            let parts = tx.parts();
            parts
                .security
                .insert(parts.store, parts.space, parts.generation, key, value)
                .map(|_| ())
        })
        .unwrap();
}

fn clean_namespace(volume: &mut Volume<FaultDevice>) {
    check_scrub(volume).unwrap();
    let report = check_volume_namespace(&mut *volume).unwrap();
    assert!(report.is_clean(), "{report:?}");
}

#[test]
fn a_read_only_remount_after_a_poisoned_group_commit_reports_no_outcome() {
    let (device, mut coord) = setup(CoordinatorOptions::default());
    let client = SessionId::new(1, 800);
    coord.admit(client).unwrap();
    submit(&mut coord, client, 1, vec![create("maybe")]);
    // The commit's flushes: pages, first selector copy, second copy. The first copy's flush
    // fails: the copy is written, not durable, and the writer is poisoned.
    let first_copy_flush = device.flush_count() + 1;
    device.configure(|config| {
        config.failed_flushes = vec![FailedFlush {
            flush: first_copy_flush,
            error: BlockIoError::Transport(BlockTransportError::DeviceFault),
        }];
    });
    let done = coord.run().unwrap();
    assert_eq!(done[0].disposition, Disposition::Unknown);
    assert!(coord.is_poisoned());
    let generation = coord.volume().generation();
    drop(coord);
    device.configure(|config| config.failed_flushes.clear());
    // A read-only mount sees the unflushed selector copy and serves its generation ...
    let volume = Volume::mount(device.clone(), MountOptions { read_only: true }).unwrap();
    assert_eq!(
        volume.generation(),
        generation + 1,
        "the scenario needs the copy"
    );
    let mut coord = Coordinator::read_only(volume, Nfc).unwrap();
    assert!(exists(&mut coord, "maybe"));
    // ... but the outcome is not durable, so inquiry must not report it.
    assert_eq!(coord.inquire(client, 1), Err(ObjectError::UnknownOutcome));
    // A power loss now loses it.
    let volume = mount(DISK.device_from_image(&device.durable_image()));
    assert_eq!(volume.generation(), generation);
    let mut coord = Coordinator::resume(volume, Nfc, CoordinatorOptions::default(), 1).unwrap();
    assert_eq!(coord.inquire(client, 1), Err(ObjectError::UnknownOutcome));
    assert!(!exists(&mut coord, "maybe"));
}

/// Pins today's behaviour: the engine keeps no durable trace of an ended session once its
/// record is removed, so after a same-boot restart the ended session is admitted again and its
/// sequence 1 runs again. Safety rests on the kernel contract (module notes of
/// `coordinator.rs`, amendment item 12): an ended session is never presented again and a
/// session number is never reused within a boot. The storage service (#550) must meet and
/// test it. If the engine ever closes this gap, this test changes.
#[test]
fn kernel_contract_an_ended_session_is_forgotten_after_a_same_boot_restart() {
    let (_, mut coord) = setup(CoordinatorOptions::default());
    let ended = SessionId::new(1, 900);
    coord.admit(ended).unwrap();
    request(&mut coord, ended, 1, vec![create("first")]);
    coord.end_session(ended).unwrap();
    assert_eq!(
        coord.admit(ended),
        Err(ObjectError::Stale),
        "within one life"
    );
    coord.run().unwrap();
    let mut coord = restart(coord);
    assert_eq!(
        coord.admit(ended),
        Ok(0),
        "nothing durable remembers the session"
    );
    assert!(matches!(
        coord.begin(ended, 1, RequestTag::default()),
        Ok(Begun::Operation(_))
    ));
}

#[test]
fn end_session_refuses_sessions_neither_admitted_nor_recorded() {
    let (device, mut coord) = setup(CoordinatorOptions::default());
    // Never admitted, no record: refused, and nothing remembered.
    assert_eq!(
        coord.end_session(SessionId::new(1, 77)),
        Err(ObjectError::InvalidName)
    );
    assert_eq!(
        coord.end_session(SessionId::new(9, 77)),
        Err(ObjectError::InvalidName)
    );
    assert_eq!(
        coord.admit(SessionId::new(1, 77)),
        Ok(0),
        "not marked ended"
    );
    // Admitted without a record: ends and is released at once; nothing is kept for it (#550),
    // so it is not ended twice.
    coord.end_session(SessionId::new(1, 77)).unwrap();
    assert_eq!(coord.take_released(), vec![SessionId::new(1, 77)]);
    assert_eq!(coord.ended_waiting(), 0);
    assert_eq!(
        coord.end_session(SessionId::new(1, 77)),
        Err(ObjectError::InvalidName)
    );
    // A record of an earlier boot, not admitted: ends, and its record goes.
    let old = SessionId::new(1, 78);
    coord.admit(old).unwrap();
    request(&mut coord, old, 1, vec![create("old")]);
    drop(coord);
    let mut coord = boot(device, CoordinatorOptions::default());
    // The previous boot's records are kept and not counted against this boot's bound.
    assert_eq!(coord.sessions_counted(), 0);
    assert_eq!(coord.retiring(), 0);
    coord.end_session(old).unwrap();
    assert_eq!(coord.retiring(), 1);
    coord.run().unwrap();
    assert_eq!(coord.retiring(), 0);
    assert_eq!(coord.inquire(old, 1), Err(ObjectError::UnknownOutcome));
    assert_eq!(coord.end_session(old), Err(ObjectError::InvalidName));
}

#[test]
fn a_commit_that_would_lower_an_outcome_record_is_refused_and_writes_nothing() {
    let (device, mut coord) = setup(CoordinatorOptions::default());
    let client = SessionId::new(1, 1000);
    coord.admit(client).unwrap();
    request(&mut coord, client, 1, vec![create("one")]);
    // A raw write puts sequence 9 on disk while the coordinator expects the next to be 2: its
    // write of sequence 2 would lower the record.
    let generation = coord.volume().generation() + 1;
    let planted = Outcome {
        sequence: 9,
        tag: RequestTag::default(),
        status: STATUS_OK,
        result: Vec::new(),
        generation,
    };
    plant(
        coord.volume_mut(),
        &outcome_key(&client),
        &planted.encode().unwrap(),
    );
    let writes = device.write_count();
    let Begun::Operation(operation) = coord.begin(client, 2, RequestTag::default()).unwrap() else {
        panic!("sequence 2 is new to the coordinator")
    };
    coord.stage(operation, create("two")).unwrap();
    coord.commit(operation).unwrap();
    let done = coord.run().unwrap();
    // `SlateError::HighWaterRewound` inside the commit; the object layer's error set reports
    // it as Corrupt, as #542 does for the volume record.
    assert_eq!(
        done[0].disposition,
        Disposition::Refused(ObjectError::Corrupt)
    );
    assert_eq!(device.write_count(), writes, "nothing written");
    assert_eq!(coord.volume().generation(), generation);
    assert!(!exists(&mut coord, "two"));
    let (mut volume, _) = coord.into_parts();
    let security = volume.security().unwrap();
    let mut pages = volume.reader().unwrap();
    let kept = security
        .get(&mut pages, &outcome_key(&client))
        .unwrap()
        .unwrap();
    assert_eq!(Outcome::decode(&kept).unwrap(), planted);
}

#[test]
fn an_outcome_record_newer_than_the_volume_refuses_the_coordinator() {
    let (_, coord) = setup(CoordinatorOptions::default());
    let (mut volume, _) = coord.into_parts();
    let future = Outcome {
        sequence: 1,
        tag: RequestTag::default(),
        status: STATUS_OK,
        result: Vec::new(),
        generation: volume.generation() + 100,
    };
    plant(
        &mut volume,
        &outcome_key(&SessionId::new(1, 1100)),
        &future.encode().unwrap(),
    );
    assert_eq!(
        check_outcome_records(&mut volume),
        Err(ObjectError::Corrupt)
    );
    let refused = Coordinator::resume(volume, Nfc, CoordinatorOptions::default(), 1).unwrap_err();
    assert_eq!(refused.error, ObjectError::Corrupt);
    let refused = Coordinator::read_only(*refused.volume, Nfc).unwrap_err();
    assert_eq!(refused.error, ObjectError::Corrupt);
}

#[test]
fn an_outcome_record_on_a_volume_without_the_feature_is_refused() {
    let mut volume = mount(formatted(0));
    let outcome = Outcome {
        sequence: 1,
        tag: RequestTag::default(),
        status: STATUS_OK,
        result: Vec::new(),
        generation: volume.generation() + 1,
    };
    plant(
        &mut volume,
        &outcome_key(&SessionId::new(1, 1200)),
        &outcome.encode().unwrap(),
    );
    assert_eq!(
        check_outcome_records(&mut volume),
        Err(ObjectError::Unsupported)
    );
    let refused = Coordinator::read_only(volume, Nfc).unwrap_err();
    assert_eq!(refused.error, ObjectError::Unsupported);
    // The same volume without the record passes.
    let mut clean = mount(formatted(0));
    assert_eq!(check_outcome_records(&mut clean), Ok(0));
    assert!(Coordinator::read_only(clean, Nfc).is_ok());
}

#[test]
fn a_poisoned_writer_at_group_index_one_defers_then_records_its_failure() {
    let (_, mut coord) = setup(CoordinatorOptions::default());
    let first = SessionId::new(1, 1300);
    let second = SessionId::new(1, 1301);
    let third = SessionId::new(1, 1302);
    for session in [first, second, third] {
        coord.admit(session).unwrap();
    }
    request(&mut coord, second, 1, vec![create("doomed")]);
    // The second session's remove fails with NoSpace right after writing its tombstone: an
    // engine error after a write, which poisons the object writer, at group index 1.
    coord.inject_faults(CoordinatorFaults {
        object_faults: Some((
            second,
            ObjectFaults {
                fail_after_fence: true,
                ..ObjectFaults::default()
            },
        )),
        ..CoordinatorFaults::default()
    });
    submit(&mut coord, first, 1, vec![create("kept")]);
    submit(
        &mut coord,
        second,
        2,
        vec![Mutation::Remove {
            scope: Scope::dataset(A),
            folder: A,
            name: b"doomed".to_vec(),
            expected_revision: None,
        }],
    );
    submit(&mut coord, third, 1, vec![create("later")]);
    let group = coord.run_once().unwrap();
    assert_eq!(group.len(), 1, "only index 0 commits: {group:?}");
    assert_eq!(group[0].session, first);
    assert_eq!(durable(&group[0]).status, STATUS_OK);
    assert_eq!(coord.queued(), 2, "index 1 and after wait");
    let next = coord.run_once().unwrap();
    assert_eq!(next.len(), 2);
    assert_eq!(next[0].session, second);
    let failed = durable(&next[0]);
    assert_eq!(failed.failure(), Some(ObjectError::NoSpace.status()));
    assert_eq!(next[1].session, third);
    assert_eq!(durable(&next[1]).status, STATUS_OK);
    assert!(failed.generation > durable(&group[0]).generation);
    // Nothing half applied: the remove's tombstone and unlink are not there.
    assert!(exists(&mut coord, "doomed"));
    assert!(exists(&mut coord, "kept") && exists(&mut coord, "later"));
    assert_eq!(coord.inquire(second, 2).unwrap(), failed);
    let (mut volume, _) = coord.into_parts();
    clean_namespace(&mut volume);
}

#[test]
fn a_group_past_the_transaction_budget_commits_in_several_generations_in_order() {
    const BIG_DISK: Disk = Disk::new(512, 512, 8192);
    const FOLDERS: usize = 3072;
    const SESSIONS: u64 = 64;
    let mut device = BIG_DISK.device(FaultConfig::default());
    let mut request_format = BIG_DISK.format_request();
    request_format.features.incompatible = INCOMPAT_OUTCOME_RECORDS;
    format(&mut device, &request_format).unwrap();
    let mut coord = boot(device, CoordinatorOptions::default());
    let admin = SessionId::new(1, 1);
    coord.admit(admin).unwrap();
    request(
        &mut coord,
        admin,
        1,
        vec![Mutation::CreateDataset {
            class: DatasetClass::User,
            owner: 7,
        }],
    );
    let sessions: Vec<SessionId> = (0..SESSIONS).map(|n| SessionId::new(1, 2000 + n)).collect();
    for session in &sessions {
        coord.admit(*session).unwrap();
    }
    // Many folders with long names, so their object records fill hundreds of leaves.
    let mut folders = Vec::new();
    let mut sequence = 0;
    while folders.len() < FOLDERS {
        sequence += 1;
        for (s, session) in sessions.iter().enumerate() {
            let mutations = (0..MAX_OPERATION_MUTATIONS)
                .map(|k| Mutation::Create {
                    scope: Scope::dataset(A),
                    folder: A,
                    name: format!("{sequence:0>8}-{s:0>4}-{k:0>220}").into_bytes(),
                    kind: ObjectKind::Folder,
                    expected_revision: None,
                })
                .collect();
            submit(&mut coord, *session, sequence, mutations);
        }
        for completion in coord.run().unwrap() {
            let outcome = durable(&completion);
            assert_eq!(outcome.status, STATUS_OK, "{completion:?}");
        }
        folders = coord
            .read(|r| {
                let mut all = Vec::new();
                let mut after: Option<Vec<u8>> = None;
                loop {
                    let page = r.list(&Scope::dataset(A), A, after.as_deref(), 64, None)?;
                    let Some(last) = page.last() else {
                        return Ok(all);
                    };
                    after = Some(last.name.clone());
                    all.extend(page.iter().map(|info| info.id));
                }
            })
            .unwrap();
    }
    // One group: every session creates a file in eight folders spread over the dataset.
    sequence += 1;
    let stride = folders.len() / (sessions.len() * MAX_OPERATION_MUTATIONS);
    for (s, session) in sessions.iter().enumerate() {
        let mutations = (0..MAX_OPERATION_MUTATIONS)
            .map(|k| Mutation::Create {
                scope: Scope::dataset(A),
                folder: folders[(s * MAX_OPERATION_MUTATIONS + k) * stride],
                name: format!("{s:0>200}").into_bytes(),
                kind: ObjectKind::File,
                expected_revision: None,
            })
            .collect();
        submit(&mut coord, *session, sequence, mutations);
    }
    let done = coord.run().unwrap();
    assert_eq!(done.len(), sessions.len());
    for completion in &done {
        assert_eq!(durable(completion).status, STATUS_OK, "{completion:?}");
    }
    let answered: Vec<SessionId> = done.iter().map(|c| c.session).collect();
    assert_eq!(answered, sessions, "queue order kept");
    let generations: Vec<u64> = done.iter().map(|c| durable(c).generation).collect();
    assert!(generations.windows(2).all(|w| w[0] <= w[1]));
    let distinct = generations.windows(2).filter(|w| w[0] != w[1]).count() + 1;
    eprintln!("a group of {SESSIONS} spread operations: {distinct} generations");
    assert!(
        distinct >= 2,
        "the group fit one transaction: {generations:?}"
    );
    let (mut volume, _) = coord.into_parts();
    clean_namespace(&mut volume);
}

#[test]
fn a_budget_refusal_before_writing_at_index_one_waits_for_the_next_transaction() {
    let (_, mut coord) = setup(CoordinatorOptions::default());
    let sessions: Vec<SessionId> = (0..4).map(|n| SessionId::new(1, 1400 + n)).collect();
    for session in &sessions {
        coord.admit(*session).unwrap();
    }
    // The second session's operation is refused for the budget, before writing anything,
    // whenever another member comes before it in the transaction.
    coord.inject_faults(CoordinatorFaults {
        budget_refused_unless_first: Some(sessions[1]),
        ..CoordinatorFaults::default()
    });
    for (n, session) in sessions.iter().enumerate() {
        submit(&mut coord, *session, 1, vec![create(&format!("b{n}"))]);
    }
    let first = coord.run_once().unwrap();
    assert_eq!(first.len(), 1, "{first:?}");
    assert_eq!(first[0].session, sessions[0]);
    assert_eq!(
        coord.queued(),
        3,
        "deferred with those after it, not recorded"
    );
    assert_eq!(
        coord.inquire(sessions[1], 1),
        Err(ObjectError::UnknownOutcome)
    );
    let rest = coord.run().unwrap();
    let order: Vec<SessionId> = first.iter().chain(&rest).map(|c| c.session).collect();
    assert_eq!(order, sessions, "queue order kept");
    for completion in first.iter().chain(&rest) {
        assert_eq!(durable(completion).status, STATUS_OK, "{completion:?}");
    }
    for n in 0..4 {
        assert!(exists(&mut coord, &format!("b{n}")));
    }
}

/// Boots `epochs` times (each a new boot of the same device); in each boot `per_boot` new
/// sessions send one create each. Returns the device, each boot's sessions with their
/// outcomes, and the last coordinator.
fn boots_with_records(
    epochs: u64,
    per_boot: u64,
    options: CoordinatorOptions,
) -> (FaultDevice, Vec<Vec<(SessionId, Outcome)>>, Coord) {
    let (device, mut coord) = setup(options);
    let mut by_boot = Vec::new();
    for epoch in 1..=epochs {
        if epoch > 1 {
            drop(coord);
            coord = boot(device.clone(), options);
            assert_eq!(coord.boot_epoch(), epoch);
            coord.run().unwrap();
        }
        for n in 0..per_boot {
            let session = SessionId::new(epoch, 5000 + n);
            coord.admit(session).unwrap();
            submit(
                &mut coord,
                session,
                1,
                vec![create(&format!("e{epoch}s{n}"))],
            );
        }
        let done = coord.run().unwrap();
        by_boot.push(
            done.iter()
                .map(|completion| (completion.session, durable(completion)))
                .collect(),
        );
    }
    (device, by_boot, coord)
}

#[test]
fn a_reboot_with_a_full_bound_admits_new_sessions() {
    // The review's lockout: the bound full of one boot's records, then a reboot.
    let options = CoordinatorOptions {
        max_sessions: 3,
        ..CoordinatorOptions::default()
    };
    // The admin session (1, 1) and two clients fill the bound.
    let (_, by_boot, mut coord) = boots_with_records(1, 2, options);
    assert_eq!(
        coord.admit(SessionId::new(1, 9999)),
        Err(ObjectError::NoSpace)
    );
    let (volume, _) = coord.into_parts();
    let mut coord = boot(volume.into_device(), options);
    for n in 0..3 {
        coord.admit(SessionId::new(2, n + 1)).unwrap();
    }
    assert_eq!(
        coord.admit(SessionId::new(2, 4)),
        Err(ObjectError::NoSpace),
        "the bound still holds within the boot"
    );
    // The previous boot's records still answer.
    let (session, outcome) = by_boot[0][0].clone();
    assert_eq!(coord.inquire(session, 1).unwrap(), outcome);
}

#[test]
fn only_the_previous_boot_s_records_are_kept() {
    let (device, by_boot, coord) = boots_with_records(2, 5, CoordinatorOptions::default());
    drop(coord);
    let mut coord = boot(device, CoordinatorOptions::default());
    assert_eq!(coord.boot_epoch(), 3);
    // Boot 1's records (five and the admin's) wait for removal; inquiry does not answer for
    // them even before they go, and their sessions are refused.
    assert_eq!(coord.retiring(), 6);
    let (old, _) = by_boot[0][0];
    assert_eq!(coord.inquire(old, 1), Err(ObjectError::UnknownOutcome));
    assert_eq!(coord.admit(old), Err(ObjectError::Stale));
    coord.run().unwrap();
    assert_eq!(coord.retiring(), 0);
    for (session, _) in &by_boot[0] {
        assert_eq!(coord.inquire(*session, 1), Err(ObjectError::UnknownOutcome));
        assert_eq!(
            coord.admit(*session),
            Err(ObjectError::Stale),
            "without a record"
        );
    }
    // Boot 2's records stay and answer.
    for (session, outcome) in &by_boot[1] {
        assert_eq!(&coord.inquire(*session, 1).unwrap(), outcome);
    }
    let (mut volume, _) = coord.into_parts();
    assert_eq!(check_outcome_records(&mut volume), Ok(5));
    clean_namespace(&mut volume);
}

#[test]
fn negative_control_retiring_the_previous_boot_loses_its_inquiries() {
    let (device, by_boot, coord) = boots_with_records(2, 2, CoordinatorOptions::default());
    drop(coord);
    let faults = CoordinatorFaults {
        retire_previous_boot: true,
        ..CoordinatorFaults::default()
    };
    let mut coord = Coordinator::start_boot_with_faults(
        mount(device),
        Nfc,
        CoordinatorOptions::default(),
        faults,
    )
    .unwrap();
    coord.run().unwrap();
    let (session, _) = by_boot[1][0];
    assert_eq!(
        coord.inquire(session, 1),
        Err(ObjectError::UnknownOutcome),
        "the control must lose the previous boot's outcome"
    );
}

#[test]
fn a_read_only_mount_retires_nothing() {
    let (device, _, coord) = boots_with_records(2, 3, CoordinatorOptions::default());
    drop(coord);
    // A third boot: boot 1's four records are to go, but nothing runs before the mount.
    drop(boot(device.clone(), CoordinatorOptions::default()));
    let writes = device.write_count();
    let flushes = device.flush_count();
    let volume = Volume::mount(device.clone(), MountOptions { read_only: true }).unwrap();
    let mut coord = Coordinator::read_only(volume, Nfc).unwrap();
    assert_eq!(coord.retiring(), 4, "boot 1's records are due");
    assert_eq!(coord.run(), Err(ObjectError::Unsupported));
    assert_eq!(coord.run_once(), Err(ObjectError::Unsupported));
    let (mut volume, _) = coord.into_parts();
    assert_eq!(check_outcome_records(&mut volume), Ok(7));
    assert_eq!(device.write_count(), writes);
    assert_eq!(device.flush_count(), flushes);
}

/// What a third boot's clients were told.
#[derive(Default)]
struct Told {
    /// Durable completions.
    acked: Vec<(SessionId, Outcome)>,
    /// Requests answered `Unknown`.
    unknown: Vec<SessionId>,
}

/// The third boot of a volume with more boot-1 records than one batch: start, three client
/// requests, and retirement in several commits.
fn third_boot(device: FaultDevice) -> Told {
    let mut told = Told::default();
    let Ok(volume) = Volume::mount(device, MountOptions::default()) else {
        return told;
    };
    let Ok(mut coord) = Coordinator::start_boot(volume, Nfc, CoordinatorOptions::default()) else {
        return told;
    };
    for n in 0..3u64 {
        let session = SessionId::new(3, 7000 + n);
        if coord.admit(session).is_err() {
            return told;
        }
        submit(&mut coord, session, 1, vec![create(&format!("c{n}"))]);
        let Ok(done) = coord.run() else {
            // `run` fails only before it attempted anything (a coordinator already poisoned),
            // so the request cannot be durable; it is deliberately not counted as told. An
            // older `run` that failed after committing a group would leave a durable request
            // its client never heard of, and the check below catches that.
            return told;
        };
        for completion in done {
            match completion.disposition {
                Disposition::Durable(outcome) => told.acked.push((completion.session, outcome)),
                _ => told.unknown.push(completion.session),
            }
        }
        if coord.is_poisoned() {
            return told;
        }
    }
    // `run` returns as soon as the queue is drained (#545); retirement runs on idle calls,
    // every batch of it, so a crash can land in any of them.
    while coord.housekeeping_pending() && !coord.is_poisoned() {
        if coord.run_once().is_err() {
            break;
        }
    }
    told
}

#[test]
fn a_crash_during_retirement_resumes_and_keeps_the_current_and_previous_boots() {
    let per_boot = RETIRE_BATCH as u64 + 20;
    let (device, by_boot, coord) = boots_with_records(2, per_boot, CoordinatorOptions::default());
    drop(coord);
    let image = device.durable_image();
    let clean = DISK.device_from_image(&image);
    let start = clean.log().len();
    let told = third_boot(clean.clone());
    assert_eq!(told.acked.len(), 3);
    let end = clean.log().len();
    let mut cases = 0;
    for at in start..end {
        let crashed = DISK.device_from_image_with(
            &image,
            FaultConfig {
                power_loss: Some(PowerLoss {
                    at: OpRef::Op(at),
                    completes: false,
                }),
                ..FaultConfig::default()
            },
        );
        let told = third_boot(crashed.clone());
        let acked = &told.acked;
        let pending = crashed.pending().len();
        for plan in [Vec::new(), (0..pending).map(CrashStep::Persist).collect()] {
            cases += 1;
            let context = format!("crash at operation {at}, plan {plan:?}");
            let volume = mount(DISK.device_from_image(&crashed.crash_image(&plan)));
            // A same-boot restart if boot 3 became durable, else a new boot: either goes on.
            let mut coord = match volume.volume_record().boot_epoch {
                3 => Coordinator::resume(volume, Nfc, CoordinatorOptions::default(), 3).unwrap(),
                2 => Coordinator::start_boot(volume, Nfc, CoordinatorOptions::default()).unwrap(),
                other => panic!("{context}: boot epoch {other}"),
            };
            while coord.housekeeping_pending() {
                assert!(coord.run_once().unwrap().is_empty(), "{context}");
            }
            assert_eq!(coord.retiring(), 0, "{context}");
            // The previous boot's records always answer; boot 1's are gone.
            for (session, outcome) in &by_boot[1] {
                assert_eq!(&coord.inquire(*session, 1).unwrap(), outcome, "{context}");
            }
            for (session, _) in &by_boot[0] {
                assert_eq!(
                    coord.inquire(*session, 1),
                    Err(ObjectError::UnknownOutcome),
                    "{context}"
                );
            }
            // No acknowledged record of the current boot was removed, and every current-boot
            // record found was either acknowledged or answered `Unknown`: no durable request
            // went unreported (a housekeeping failure after it must not hide its completion).
            for (session, outcome) in acked {
                assert_eq!(&coord.inquire(*session, 1).unwrap(), outcome, "{context}");
            }
            for n in 0..3u64 {
                let session = SessionId::new(3, 7000 + n);
                if coord.inquire(session, 1).is_ok() {
                    assert!(
                        acked.iter().any(|(s, _)| *s == session) || told.unknown.contains(&session),
                        "{context}: {session:?} is durable but its client was told nothing"
                    );
                }
            }
            let (mut volume, _) = coord.into_parts();
            // Boot 2's records and boot 3's acknowledged ones, plus any boot-3 request whose
            // commit became durable unacknowledged; nothing of boot 1.
            let found = check_outcome_records(&mut volume).unwrap();
            assert!(
                found >= by_boot[1].len() + acked.len() && found <= by_boot[1].len() + 3,
                "{context}: {found} records"
            );
        }
    }
    assert!(end - start > 20, "{} operations", end - start);
    eprintln!(
        "retirement crashes: {} operations, {cases} cases",
        end - start
    );
}

#[test]
fn a_removal_commit_that_poisons_after_a_group_keeps_the_group_s_completions() {
    let (device, _, coord) = boots_with_records(2, 3, CoordinatorOptions::default());
    drop(coord);
    let mut coord = boot(device.clone(), CoordinatorOptions::default());
    assert!(coord.retiring() > 0, "boot 1's records wait for removal");
    let client = SessionId::new(3, 9000);
    coord.admit(client).unwrap();
    submit(&mut coord, client, 1, vec![create("grouped")]);
    // The group commit takes three flushes; the removal commit after it, on the next idle
    // call (`run` returns once the queue is drained, #545), fails at its first flush, after
    // its pages were written.
    let removal_flush = device.flush_count() + 3;
    device.configure(|config| {
        config.failed_flushes = vec![FailedFlush {
            flush: removal_flush,
            error: BlockIoError::Transport(BlockTransportError::DeviceFault),
        }];
    });
    let done = coord.run().unwrap();
    assert_eq!(done.len(), 1, "the group's completion is returned");
    let outcome = durable(&done[0]);
    assert_eq!(outcome.status, STATUS_OK);
    assert!(
        !coord.is_poisoned(),
        "no housekeeping before the completion"
    );
    // The removal commit poisons the writer; housekeeping never turns that into an error.
    assert_eq!(coord.run(), Ok(Vec::new()));
    assert!(coord.is_poisoned());

    assert_eq!(coord.run(), Err(ObjectError::UnknownOutcome));
    drop(coord);
    device.configure(|config| config.failed_flushes.clear());
    // A reopen agrees with what the client was told.
    let mut coord =
        Coordinator::resume(mount(device), Nfc, CoordinatorOptions::default(), 3).unwrap();
    assert_eq!(coord.inquire(client, 1).unwrap(), outcome);
    assert!(exists(&mut coord, "grouped"));
    coord.run().unwrap();
    assert_eq!(coord.retiring(), 0);
}

#[test]
fn a_semantic_too_large_at_index_one_is_recorded_in_the_same_commit() {
    let (device, mut coord) = setup(CoordinatorOptions::default());
    // A chain of folders down to the depth limit.
    let admin = SessionId::new(1, 1);
    let mut folder = A;
    for depth in 0..64u64 {
        let outcome = request(
            &mut coord,
            admin,
            depth + 2,
            vec![Mutation::Create {
                scope: Scope::dataset(A),
                folder,
                name: format!("d{depth}").into_bytes(),
                kind: ObjectKind::Folder,
                expected_revision: None,
            }],
        );
        assert_eq!(outcome.status, STATUS_OK, "depth {depth}");
        folder = ResultObject::decode(&outcome.result).unwrap().id;
    }
    let sessions: Vec<SessionId> = (0..3).map(|n| SessionId::new(1, 9100 + n)).collect();
    for session in &sessions {
        coord.admit(*session).unwrap();
    }
    submit(&mut coord, sessions[0], 1, vec![create("shallow")]);
    submit(
        &mut coord,
        sessions[1],
        1,
        vec![Mutation::Create {
            scope: Scope::dataset(A),
            folder,
            name: b"too-deep".to_vec(),
            kind: ObjectKind::File,
            expected_revision: None,
        }],
    );
    submit(&mut coord, sessions[2], 1, vec![create("after")]);
    let before = device.flush_count();
    let done = coord.run_once().unwrap();
    assert_eq!(done.len(), 3, "the group is not cut: {done:?}");
    assert_eq!(device.flush_count() - before, 3, "one commit");
    let generation = durable(&done[0]).generation;
    assert!(done.iter().all(|c| durable(c).generation == generation));
    assert_eq!(
        durable(&done[1]).failure(),
        Some(ObjectError::TooLarge.status())
    );
    assert_eq!(durable(&done[0]).status, STATUS_OK);
    assert_eq!(durable(&done[2]).status, STATUS_OK);
    assert_eq!(coord.queued(), 0);
}

// ---------------------------------------------------------------------------------------
// Extents (#543): removing or replacing files with extents in one group.
// ---------------------------------------------------------------------------------------

/// Pages in each file the extent tests remove: two of them free more than the 64 payload
/// pages one transaction may free, one fits.
const EXTENT_PAGES: usize = 40;

/// Creates `name` in dataset A with [`EXTENT_PAGES`] extents, outside the coordinator (it has
/// no write mutation), one transaction per file.
fn file_with_extents(coord: Coord, name: &str) -> Coord {
    let epoch = coord.boot_epoch();
    let (mut volume, names) = coord.into_parts();
    let (info, _) = commit_objects(&mut volume, &names, |w| {
        w.create(
            &Scope::dataset(A),
            A,
            name.as_bytes(),
            ObjectKind::File,
            None,
        )
    })
    .unwrap();
    let chunk = vec![0x5Au8; 16 * 4096];
    for part in 0..EXTENT_PAGES / 16 + 1 {
        let start = part * 16;
        let pages = (EXTENT_PAGES - start).min(16);
        if pages == 0 {
            break;
        }
        commit_objects(&mut volume, &names, |w| {
            w.write_at(
                &Scope::dataset(A),
                info.id,
                info.epoch,
                (start * 4096) as u64,
                &chunk[..pages * 4096],
                None,
            )
        })
        .unwrap();
    }
    Coordinator::resume(volume, names, CoordinatorOptions::default(), epoch).unwrap()
}

/// Two sessions each remove (or replace by a rename) a file of [`EXTENT_PAGES`] extents in one
/// group. Returns the completions of the first and of the second `run_once`.
fn two_extent_removals(replace: bool) -> (Vec<Completion>, Vec<Completion>, Coord) {
    let (_, mut coord) = setup(CoordinatorOptions::default());
    coord = file_with_extents(coord, "big-one");
    coord = file_with_extents(coord, "big-two");
    let sessions = [SessionId::new(1, 9500), SessionId::new(1, 9501)];
    for session in sessions {
        coord.admit(session).unwrap();
    }
    if replace {
        request(&mut coord, sessions[1], 1, vec![create("small")]);
    }
    let mutation = |name: &str, n: usize| -> Mutation {
        if replace && n == 1 {
            Mutation::Rename {
                from: Scope::dataset(A),
                from_parent: A,
                from_name: b"small".to_vec(),
                to: Scope::dataset(A),
                to_parent: A,
                to_name: name.as_bytes().to_vec(),
                replace: true,
                expected_revision: None,
            }
        } else {
            Mutation::Remove {
                scope: Scope::dataset(A),
                folder: A,
                name: name.as_bytes().to_vec(),
                expected_revision: None,
            }
        }
    };
    let sequence = |n: usize| if replace && n == 1 { 2 } else { 1 };
    for (n, (session, name)) in sessions.iter().zip(["big-one", "big-two"]).enumerate() {
        submit(&mut coord, *session, sequence(n), vec![mutation(name, n)]);
    }
    let first = coord.run_once().unwrap();
    let second = coord.run_once().unwrap();
    (first, second, coord)
}

fn check_extent_removals(replace: bool) {
    let (first, second, mut coord) = two_extent_removals(replace);
    let label = if replace { "rename-replace" } else { "remove" };
    assert_eq!(first.len(), 1, "{label}: the second waits: {first:?}");
    assert_eq!(durable(&first[0]).status, STATUS_OK, "{label}");
    assert_eq!(second.len(), 1, "{label}: {second:?}");
    let outcome = durable(&second[0]);
    assert_eq!(
        outcome.status, STATUS_OK,
        "{label}: deferred, not recorded TooLarge"
    );
    assert!(outcome.generation > durable(&first[0]).generation);
    assert_eq!(
        [first[0].session, second[0].session],
        [SessionId::new(1, 9500), SessionId::new(1, 9501)],
        "{label}: queue order"
    );
    assert!(!exists(&mut coord, "big-one"));
    assert_eq!(exists(&mut coord, "big-two"), replace, "{label}");
    // A retry of the same sequence returns the original success.
    let (session, sequence) = (second[0].session, second[0].sequence);
    assert_eq!(
        coord
            .begin(session, sequence, RequestTag::default())
            .unwrap(),
        Begun::Duplicate(outcome)
    );
    let (mut volume, _) = coord.into_parts();
    clean_namespace(&mut volume);
}

#[test]
fn two_extent_file_removals_in_one_group_both_end_durable() {
    check_extent_removals(false);
}

#[test]
fn a_rename_replacing_an_extent_file_after_a_removal_ends_durable() {
    check_extent_removals(true);
}

/// One tagged request, run alone; its durable outcome.
fn tagged(coord: &mut Coord, session: SessionId, sequence: u64, tag: u64, name: &str) -> Outcome {
    let Begun::Operation(operation) = coord.begin(session, sequence, RequestTag(tag)).unwrap()
    else {
        panic!("sequence {sequence} is a duplicate");
    };
    coord.stage(operation, create(name)).unwrap();
    coord.commit(operation).unwrap();
    let done = coord.run().unwrap();
    durable(&done[0])
}

/// #550 owner ruling 2026-12-08: a recorded outcome answers only the request it recorded. The
/// same sequence with the recorded tag returns it; with another tag it is `Used` (the record's
/// generation), nothing run and nothing written; the binding holds across a same-boot `resume`.
#[test]
fn a_recorded_outcome_answers_only_the_request_it_recorded() {
    let (device, mut coord) = setup(CoordinatorOptions::default());
    let client = SessionId::new(1, 900);
    coord.admit(client).unwrap();
    let first = tagged(&mut coord, client, 1, 0xA1, "tagged");
    assert_eq!(first.tag, RequestTag(0xA1));
    assert_eq!(
        coord.begin(client, 1, RequestTag(0xA1)).unwrap(),
        Begun::Duplicate(first.clone())
    );
    let writes = device.write_count();
    let generation = coord.volume().generation();
    assert_eq!(
        coord.begin(client, 1, RequestTag(0xB2)),
        Ok(Begun::Used {
            generation: first.generation
        }),
        "another request on a used sequence"
    );
    assert_eq!(device.write_count(), writes, "nothing written");
    assert_eq!(coord.volume().generation(), generation);
    // The session is not left with a request outstanding: the next sequence runs.
    let second = tagged(&mut coord, client, 2, 0xB2, "second");
    assert_eq!(second.tag, RequestTag(0xB2));
    // Across a same-boot restart, from the durable record.
    let mut coord = restart(coord);
    coord.admit(client).unwrap();
    assert_eq!(
        coord.begin(client, 2, RequestTag(0xB2)).unwrap(),
        Begun::Duplicate(second.clone())
    );
    assert_eq!(
        coord.begin(client, 2, RequestTag(0xA1)),
        Ok(Begun::Used {
            generation: second.generation
        })
    );
    assert_eq!(coord.inquire(client, 2).unwrap().tag, RequestTag(0xB2));
    assert_eq!(coord.volume().generation(), generation + 1);
}

/// `is_admitted`: admitted sessions only, never an ended one.
#[test]
fn is_admitted_names_admitted_sessions_that_have_not_ended() {
    let (_, mut coord) = setup(CoordinatorOptions::default());
    let client = SessionId::new(1, 901);
    assert!(!coord.is_admitted(&client));
    coord.admit(client).unwrap();
    assert!(coord.is_admitted(&client));
    coord.end_session(client).unwrap();
    assert!(!coord.is_admitted(&client));
}

/// An ended session with a record is kept out only until its record is removed, then released
/// (#550): the ended set never grows with every session ended in a boot.
#[test]
fn an_ended_session_is_kept_only_until_its_record_is_removed() {
    let (_, mut coord) = setup(CoordinatorOptions::default());
    let _ = coord.take_released();
    for number in 0..300u64 {
        let session = SessionId::new(1, 2_000 + number);
        coord.admit(session).unwrap();
        request(&mut coord, session, 1, vec![create(&format!("e{number}"))]);
        coord.end_session(session).unwrap();
        assert_eq!(coord.admit(session), Err(ObjectError::Stale), "kept out");
    }
    assert_eq!(coord.ended_waiting(), 300);
    assert!(coord.take_released().is_empty(), "records still there");
    while coord.housekeeping_pending() {
        coord.run_once().unwrap();
    }
    assert_eq!(coord.ended_waiting(), 0);
    assert_eq!(coord.take_released().len(), 300);
    assert_eq!(coord.sessions_counted(), 1, "the admin session only");
}

/// Owner ruling 2026-12-08: once failed closed, client reads and inquiries answer `Corrupt`;
/// `read_for_inspection` still reads, for administration. An inconsistent orphan record already
/// on the volume fails the coordinator closed at open (`start_boot` and `resume`), before any
/// write.
#[test]
fn a_failed_closed_coordinator_refuses_client_reads_and_inquiries() {
    let device = formatted(INCOMPAT_OUTCOME_RECORDS | INCOMPAT_ORPHAN_RECORDS);
    let mut coord = boot(device.clone(), CoordinatorOptions::default());
    let admin = SessionId::new(1, 1);
    coord.admit(admin).unwrap();
    request(
        &mut coord,
        admin,
        1,
        vec![Mutation::CreateDataset {
            class: DatasetClass::User,
            owner: 7,
        }],
    );
    let client = SessionId::new(1, 3_000);
    coord.admit(client).unwrap();
    request(&mut coord, client, 1, vec![create("kept")]);
    let named = coord
        .read(|r| r.lookup(&Scope::dataset(A), A, b"kept"))
        .unwrap();
    // A kind 1 record planted on the live, named file: cleanup finds it inconsistent.
    let orphan = Orphan {
        dataset: A,
        object: named.id,
        epoch: named.epoch,
        kind: OrphanKind::Unlinked,
        session: SessionId::from_bytes([0; 16]),
        cursor: 0,
    };
    plant(coord.volume_mut(), &orphan.key(), &orphan.encode());
    let generation = coord.volume().generation();
    let epoch = coord.boot_epoch();
    drop(coord);
    // The open-time pass (#550) finds it: failed closed before anyone is admitted, with no
    // boot-epoch commit and nothing written.
    let writes = device.write_count();
    let mut coord = boot(device.clone(), CoordinatorOptions::default());
    assert_eq!(coord.cleanup_error(), Some(ObjectError::Corrupt));
    assert_eq!(coord.volume().generation(), generation);
    assert_eq!(coord.boot_epoch(), epoch, "no epoch advanced");
    assert_eq!(device.write_count(), writes, "nothing written");
    let client = SessionId::new(coord.boot_epoch(), 3_000);
    assert_eq!(coord.admit(client), Err(ObjectError::Corrupt));
    assert!(!coord.orphans_waiting());
    // The same on a same-boot resume.
    let (volume, names) = coord.into_parts();
    let resumed = Coordinator::resume(
        mount(volume.into_device()),
        names,
        CoordinatorOptions::default(),
        epoch,
    )
    .unwrap();
    assert_eq!(resumed.cleanup_error(), Some(ObjectError::Corrupt));
    let (volume, names) = resumed.into_parts();
    let mut coord = Coordinator::resume(
        mount(volume.into_device()),
        names,
        CoordinatorOptions::default(),
        epoch,
    )
    .unwrap();
    let lookup = |r: &mut ObjectReader<'_>| r.lookup(&Scope::dataset(A), A, b"kept");
    assert_eq!(coord.read(lookup).map(|i| i.id), Err(ObjectError::Corrupt));
    assert_eq!(
        coord.read_as(client, lookup).map(|i| i.id),
        Err(ObjectError::Corrupt)
    );
    assert_eq!(coord.inquire(client, 1), Err(ObjectError::Corrupt));
    assert_eq!(
        coord.read_for_inspection(lookup).map(|i| i.id),
        Ok(named.id)
    );
}

/// #731: names are client bytes the coordinator holds, counted with write data against
/// `max_held_payload` at `stage`, at their buffers' capacity, and released on every exit.
fn named(name: &[u8]) -> Mutation {
    Mutation::Create {
        scope: Scope::dataset(A),
        folder: A,
        name: name.to_vec(),
        kind: ObjectKind::File,
        expected_revision: None,
    }
}

fn renamed(from: &[u8], to: &[u8]) -> Mutation {
    Mutation::Rename {
        from: Scope::dataset(A),
        from_parent: A,
        from_name: from.to_vec(),
        to: Scope::dataset(A),
        to_parent: A,
        to_name: to.to_vec(),
        replace: false,
        expected_revision: None,
    }
}

fn begun(
    coord: &mut Coord,
    session: SessionId,
    sequence: u64,
) -> clean_slate_store::slatefs::OperationId {
    match coord
        .begin(session, sequence, RequestTag::default())
        .unwrap()
    {
        Begun::Operation(operation) => operation,
        other => panic!("{other:?}"),
    }
}

#[test]
fn held_bytes_count_names_at_stage_and_refuse_past_the_cap_holding_nothing() {
    let cap = clean_slate_store::slatefs::MAX_IO_BYTES;
    let (_, mut coord) = setup(CoordinatorOptions {
        max_held_payload: cap,
        ..CoordinatorOptions::default()
    });
    let client = SessionId::new(1, 2000);
    coord.admit(client).unwrap();
    let long = [b'a'; 255];
    let other = [b'b'; 255];
    // A rename holds both names; a create its one.
    let operation = begun(&mut coord, client, 1);
    coord.stage(operation, named(&long)).unwrap();
    assert_eq!(coord.held_payload(), 255);
    coord.stage(operation, renamed(&long, &other)).unwrap();
    assert_eq!(coord.held_payload(), 255 + 510);
    // Counted at capacity: a name buffer with room to spare holds all of it.
    let mut roomy = Vec::with_capacity(cap - 255 - 510);
    roomy.extend_from_slice(b"roomy");
    let filler = SessionId::new(1, 2001);
    coord.admit(filler).unwrap();
    let filling = begun(&mut coord, filler, 1);
    coord
        .stage(
            filling,
            Mutation::Remove {
                scope: Scope::dataset(A),
                folder: A,
                name: roomy,
                expected_revision: None,
            },
        )
        .unwrap();
    assert_eq!(coord.held_payload(), cap);
    // At the cap: one more name byte is refused for space and nothing is held.
    assert_eq!(
        coord.stage(operation, named(b"x")),
        Err(ObjectError::NoSpace)
    );
    assert_eq!(coord.held_payload(), cap);
    // The refused stage left the operation as it was: it commits and runs with its two.
    coord.abandon(filling).unwrap();
    assert_eq!(coord.held_payload(), 255 + 510);
    coord.commit(operation).unwrap();
    assert_eq!(coord.held_payload(), 255 + 510, "queued, still held");
    let done = coord.run().unwrap();
    assert_eq!(durable(&done[0]).status, STATUS_OK);
    assert_eq!(coord.held_payload(), 0, "answered durably: released");
    assert!(exists(&mut coord, core::str::from_utf8(&other).unwrap()));
}

#[test]
fn held_name_bytes_come_back_on_every_exit() {
    let (device, mut coord) = setup(CoordinatorOptions::default());
    let client = SessionId::new(1, 2100);
    coord.admit(client).unwrap();
    // Abandoned.
    let operation = begun(&mut coord, client, 1);
    coord.stage(operation, renamed(b"from", b"to")).unwrap();
    assert_eq!(coord.held_payload(), 6);
    // A session with a request outstanding cannot end, so no bytes outlive a session.
    assert_eq!(coord.end_session(client), Err(ObjectError::InvalidName));
    coord.abandon(operation).unwrap();
    assert_eq!(coord.held_payload(), 0, "abandoned");
    // Dropped at `commit`: an over-long name is held (and counted) until `commit` refuses it.
    let operation = begun(&mut coord, client, 1);
    coord.stage(operation, named(&[b'c'; 300])).unwrap();
    assert_eq!(coord.held_payload(), 300);
    assert_eq!(coord.commit(operation), Err(ObjectError::InvalidName));
    assert_eq!(coord.held_payload(), 0, "dropped at commit");
    // Answered durably.
    let outcome = request(&mut coord, client, 1, vec![named(b"kept")]);
    assert_eq!(outcome.status, STATUS_OK);
    assert_eq!(coord.held_payload(), 0, "answered durably");
    // Refused: a planted record the commit would lower (as
    // `a_commit_that_would_lower_an_outcome_record_is_refused_and_writes_nothing`).
    let generation = coord.volume().generation() + 1;
    let planted = Outcome {
        sequence: 9,
        tag: RequestTag::default(),
        status: STATUS_OK,
        result: Vec::new(),
        generation,
    };
    plant(
        coord.volume_mut(),
        &outcome_key(&client),
        &planted.encode().unwrap(),
    );
    submit(&mut coord, client, 2, vec![renamed(b"kept", b"moved")]);
    assert_eq!(coord.held_payload(), 9);
    let done = coord.run().unwrap();
    assert_eq!(
        done[0].disposition,
        Disposition::Refused(ObjectError::Corrupt)
    );
    assert_eq!(coord.held_payload(), 0, "refused");
    // Unknown: the commit's first selector copy fails to flush and the writer is poisoned.
    let unknown = SessionId::new(1, 2101);
    coord.admit(unknown).unwrap();
    submit(&mut coord, unknown, 1, vec![named(b"maybe")]);
    assert_eq!(coord.held_payload(), 5);
    let first_copy_flush = device.flush_count() + 1;
    device.configure(|config| {
        config.failed_flushes = vec![FailedFlush {
            flush: first_copy_flush,
            error: BlockIoError::Transport(BlockTransportError::DeviceFault),
        }];
    });
    let done = coord.run().unwrap();
    assert_eq!(done[0].disposition, Disposition::Unknown);
    assert_eq!(coord.held_payload(), 0, "unknown outcome");
}

#[test]
fn the_outstanding_cap_is_validated_and_its_default_admits_one_operation_per_session() {
    use clean_slate_store::slatefs::MAX_OUTSTANDING_OPERATIONS;
    assert_eq!(MAX_OUTSTANDING_OPERATIONS, MAX_SESSIONS);
    assert_eq!(
        CoordinatorOptions::default().max_outstanding,
        MAX_OUTSTANDING_OPERATIONS
    );
    for max_outstanding in [0, MAX_OUTSTANDING_OPERATIONS + 1] {
        let options = CoordinatorOptions {
            max_outstanding,
            ..CoordinatorOptions::default()
        };
        let device = formatted(INCOMPAT_OUTCOME_RECORDS);
        assert!(
            Coordinator::start_boot(mount(device), Nfc, options).is_err(),
            "{max_outstanding}"
        );
    }
}

/// #731: at most `max_outstanding` operations begun or queued; past it `begin` is refused with
/// `NoSpace` before anything is held, and the room comes back on every exit.
#[test]
fn the_outstanding_cap_refuses_begin_past_it_and_comes_back_on_every_exit() {
    let (device, mut coord) = setup(CoordinatorOptions {
        max_outstanding: 1,
        ..CoordinatorOptions::default()
    });
    let first = SessionId::new(1, 2200);
    let second = SessionId::new(1, 2201);
    coord.admit(first).unwrap();
    coord.admit(second).unwrap();
    // Refused past the cap: nothing held, the operation counter unmoved, the sequence free.
    let operation = begun(&mut coord, first, 1);
    assert_eq!(coord.outstanding(), 1);
    assert_eq!(
        coord.begin(second, 1, RequestTag::default()),
        Err(ObjectError::NoSpace)
    );
    assert_eq!(coord.outstanding(), 1);
    // A duplicate is still answered from its record at the cap (the setup's request).
    assert!(matches!(
        coord.begin(SessionId::new(1, 1), 1, RequestTag::default()),
        Ok(Begun::Duplicate(_))
    ));
    // The room comes back on each exit: another session then begins.
    let next_is_free = |coord: &mut Coord, why: &str| {
        assert_eq!(coord.outstanding(), 0, "{why}");
        let other = begun(coord, second, 1);
        coord.abandon(other).unwrap();
    };
    // Abandoned.
    coord.abandon(operation).unwrap();
    next_is_free(&mut coord, "abandoned");
    // Dropped at `commit` (no mutations).
    let operation = begun(&mut coord, first, 1);
    assert_eq!(coord.commit(operation), Err(ObjectError::InvalidName));
    next_is_free(&mut coord, "dropped at commit");
    // Queued: still outstanding until answered; answered durably.
    submit(&mut coord, first, 1, vec![named(b"one")]);
    assert_eq!(coord.outstanding(), 1, "queued");
    assert_eq!(
        coord.begin(second, 1, RequestTag::default()),
        Err(ObjectError::NoSpace)
    );
    assert_eq!(durable(&coord.run().unwrap()[0]).status, STATUS_OK);
    next_is_free(&mut coord, "answered durably");
    // Refused: a planted record the commit would lower.
    let generation = coord.volume().generation() + 1;
    let planted = Outcome {
        sequence: 9,
        tag: RequestTag::default(),
        status: STATUS_OK,
        result: Vec::new(),
        generation,
    };
    plant(
        coord.volume_mut(),
        &outcome_key(&first),
        &planted.encode().unwrap(),
    );
    submit(&mut coord, first, 2, vec![named(b"two")]);
    assert_eq!(
        coord.run().unwrap()[0].disposition,
        Disposition::Refused(ObjectError::Corrupt)
    );
    next_is_free(&mut coord, "refused");
    // Unknown: the writer is poisoned; nothing is outstanding (and nothing more begins).
    submit(&mut coord, second, 1, vec![named(b"maybe")]);
    let first_copy_flush = device.flush_count() + 1;
    device.configure(|config| {
        config.failed_flushes = vec![FailedFlush {
            flush: first_copy_flush,
            error: BlockIoError::Transport(BlockTransportError::DeviceFault),
        }];
    });
    assert_eq!(coord.run().unwrap()[0].disposition, Disposition::Unknown);
    assert_eq!(coord.outstanding(), 0, "unknown outcome");
}

/// #761: `recorded` returns a session's latest outcome for its own sequence only, without admitting
/// the session or writing, also for a session not admitted since the restart.
#[test]
fn recorded_answers_for_the_latest_sequence_and_admits_nothing() {
    let (device, mut coord) = setup(CoordinatorOptions::default());
    let client = SessionId::new(1, 900);
    coord.admit(client).unwrap();
    tagged(&mut coord, client, 1, 0xA1, "one");
    let latest = tagged(&mut coord, client, 2, 0xA2, "two");
    let mut coord = restart(coord);
    let counted = coord.sessions_counted();
    let writes = device.write_count();
    for (sequence, expected) in [(0, None), (1, None), (2, Some(latest)), (3, None)] {
        assert_eq!(coord.recorded(client, sequence), Ok(expected), "{sequence}");
    }
    let never = SessionId::new(1, 901);
    assert_eq!(coord.recorded(never, 2), Ok(None), "another session");
    let later = SessionId::new(2, 900);
    assert_eq!(coord.recorded(later, 2), Ok(None), "another boot");
    assert!(!coord.is_admitted(&client) && !coord.is_admitted(&never));
    assert_eq!(coord.sessions_counted(), counted);
    assert_eq!(device.write_count(), writes, "nothing written");
}

/// #761: where a mutation is refused `recorded` is too, so its `None` never stands for a record
/// that was not looked for: a poisoned writer, a read-only volume and a coordinator failed closed.
#[test]
fn recorded_is_refused_where_a_mutation_is() {
    // Failed closed: an orphan record planted on the live, named file.
    let device = formatted(INCOMPAT_OUTCOME_RECORDS | INCOMPAT_ORPHAN_RECORDS);
    let mut coord = boot(device.clone(), CoordinatorOptions::default());
    let client = SessionId::new(1, 1);
    coord.admit(client).unwrap();
    let dataset = Mutation::CreateDataset {
        class: DatasetClass::User,
        owner: 7,
    };
    request(&mut coord, client, 1, vec![dataset]);
    let kept = request(&mut coord, client, 2, vec![create("kept")]);
    assert_eq!(coord.recorded(client, 2), Ok(Some(kept.clone())));
    let file = ResultObject::decode(&kept.result).unwrap();
    let orphan = Orphan {
        dataset: A,
        object: file.id,
        epoch: file.epoch,
        kind: OrphanKind::Unlinked,
        session: SessionId::from_bytes([0; 16]),
        cursor: 0,
    };
    plant(coord.volume_mut(), &orphan.key(), &orphan.encode());
    let mut coord = restart(coord);
    assert_eq!(coord.cleanup_error(), Some(ObjectError::Corrupt));
    assert_eq!(coord.recorded(client, 2), Err(ObjectError::Corrupt));

    // Poisoned: the first selector copy's flush fails.
    let (device, mut coord) = setup(CoordinatorOptions::default());
    submit(&mut coord, client, 2, vec![create("maybe")]);
    let first_copy_flush = device.flush_count() + 1;
    device.configure(|config| {
        config.failed_flushes = vec![FailedFlush {
            flush: first_copy_flush,
            error: BlockIoError::Transport(BlockTransportError::DeviceFault),
        }];
    });
    assert_eq!(coord.run().unwrap()[0].disposition, Disposition::Unknown);
    assert!(coord.is_poisoned());
    for sequence in [1, 2] {
        assert_eq!(
            coord.recorded(client, sequence),
            Err(ObjectError::UnknownOutcome)
        );
    }
    drop(coord);

    // Read-only: it cannot tell what is durable.
    let volume = Volume::mount(device, MountOptions { read_only: true }).unwrap();
    let mut coord = Coordinator::read_only(volume, Nfc).unwrap();
    assert_eq!(coord.recorded(client, 2), Err(ObjectError::Unsupported));
}
