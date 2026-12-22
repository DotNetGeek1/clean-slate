//! #718 through the storage service (`slatefs_service.rs`):
//! - a backlog of earlier boots' outcome records above `BACKLOG_NOTICE_RECORDS` (2,048) is
//!   reported with a notice, at a new boot and at a same-boot restart; none at or below it;
//! - housekeeping keeps its priority and is not starved: under a steady stream of client
//!   requests (recorded creates and reads) with no idle step at all, `after_completion` alone
//!   drains a backlog of 3,072 records, one batch every `HOUSEKEEPING_EVERY` requests;
//!   negative control: without it the same stream retires nothing;
//! - after each kind of open refusal the service offers read-only recovery inspection (it was
//!   offered only after a mount refusal), with an outcome report naming the first impossible
//!   record; nothing is written, by the refusal or the inspection.

mod outcome_backlog;

use std::collections::BTreeMap;

use clean_slate_native_abi::storage_v2::{
    V2Completion, V2Header, V2Op, V2Status, V2_MAX_SLICE_BYTES,
};
use clean_slate_store::slatefs::{
    commit_objects, outcome_key, DatasetClass, MountOptions, ObjectError, ObjectInfo, ObjectKind,
    OutcomeFault, OutcomeProblem, Scope, SessionId, Volume, BACKLOG_NOTICE_RECORDS, MAX_SESSIONS,
    RETIRE_BATCH,
};
use clean_slate_store::slatefs_service::{
    Attested, CapabilityScopes, NoAliases, Notice, ServiceNames, SlateService, V2Request,
    HOUSEKEEPING_EVERY,
};
use outcome_backlog::{boot_with_records, boots, outcome, plant, plant_raw, Ram, PAGES};

const FULL: u64 = MAX_SESSIONS as u64;
const CAP: u64 = 0x718_0001;

struct Scopes(BTreeMap<u64, Scope>);

impl CapabilityScopes for Scopes {
    fn scope(&mut self, capability: u64, _: u64, _: u64, _: u64) -> Option<Scope> {
        self.0.get(&capability).copied()
    }
}

#[test]
fn a_backlog_above_twice_max_sessions_is_reported_and_none_at_or_below() {
    // `start_boot` of epoch 5 keeps boot 4: boots 1 to 3 are the backlog.
    let at_bound = boots(&[FULL, FULL, 0, 0]);
    let mut service = SlateService::start(at_bound.clone(), None, NoAliases);
    assert!(service.is_serving());
    assert_eq!(
        service.coordinator().unwrap().retirement_backlog(),
        BACKLOG_NOTICE_RECORDS
    );
    assert_eq!(
        service.take_notices(),
        vec![
            Notice::Serving {
                boot_epoch: 5,
                resumed: false
            },
            Notice::SmallVolume { pages: PAGES }
        ]
    );
    let above = boots(&[FULL, FULL, 1, 0]);
    let mut service = SlateService::start(above.clone(), None, NoAliases);
    let notices = service.take_notices();
    assert_eq!(
        notices,
        vec![
            Notice::Serving {
                boot_epoch: 5,
                resumed: false
            },
            Notice::OutcomeBacklog {
                records: BACKLOG_NOTICE_RECORDS + 1
            },
            Notice::SmallVolume { pages: PAGES }
        ]
    );
    let text = notices[1].to_string();
    assert!(text.contains("2049 outcome records"), "{text}");
    // Housekeeping keeps its priority: the backlog is retired, nothing is refused.
    assert!(service.coordinator().unwrap().housekeeping_pending());
    // A same-boot restart (handed the epoch) at epoch 4 keeps boot 3: boots 1 and 2 are the
    // backlog, at the bound; one more boot puts the 2,049 below the kept ones.
    let mut service = SlateService::start(above, Some(4), NoAliases);
    assert_eq!(
        service.take_notices(),
        vec![
            Notice::Serving {
                boot_epoch: 4,
                resumed: true
            },
            Notice::SmallVolume { pages: PAGES }
        ]
    );
    let later = boot_with_records(service.into_device().unwrap(), 0);
    let mut service = SlateService::start(later, Some(5), NoAliases);
    assert_eq!(
        service.take_notices(),
        vec![
            Notice::Serving {
                boot_epoch: 5,
                resumed: true
            },
            Notice::OutcomeBacklog {
                records: BACKLOG_NOTICE_RECORDS + 1
            },
            Notice::SmallVolume { pages: PAGES }
        ]
    );
}

/// A volume whose home folder `CAP` reaches, then four boots of 1,024 recorded sessions:
/// `start_boot` (epoch 5) finds 3,072 records of boots 1 to 3 to retire.
fn served_backlog() -> (Ram, ObjectInfo) {
    let mut volume = Volume::mount(Ram::formatted(), MountOptions::default()).unwrap();
    let (home, _) = commit_objects(&mut volume, &ServiceNames, |w| {
        let root = w.create_dataset(DatasetClass::User, 1)?;
        w.create(
            &Scope::dataset(root.dataset),
            root.id,
            b"home",
            ObjectKind::Folder,
            None,
        )
    })
    .unwrap();
    let mut disk = volume.into_device();
    for _ in 0..4 {
        disk = boot_with_records(disk, FULL);
    }
    (disk, home)
}

/// One request through `serve`, as session 1 of holder 1; its status.
fn serve(
    service: &mut SlateService<Ram, Scopes>,
    home: &ObjectInfo,
    op: V2Op,
    sequence: u64,
    name: &[u8],
) -> V2Status {
    let header = V2Header {
        sequence,
        object_id: home.id,
        epoch: home.epoch,
        input_len: name.len() as u64,
        ..V2Header::new(op)
    };
    let attested = Attested {
        holder: 1,
        session: 1,
        capability: CAP,
        rights: 0,
        capacity: V2_MAX_SLICE_BYTES as u64,
        epoch: 0,
    };
    let mut out = vec![0u8; V2_MAX_SLICE_BYTES];
    let written = service.serve(&V2Request { header, attested }, name, &mut out);
    V2Completion::decode(&out[..written]).unwrap().status
}

/// A steady stream of client requests, never an idle step: a recorded create, then three
/// lookups, again and again; `after_completion` after each when `housekeep`. Returns the
/// requests served until the backlog was gone (or `limit`).
fn steady_stream(housekeep: bool, limit: u64) -> (u64, SlateService<Ram, Scopes>) {
    let (disk, home) = served_backlog();
    let scopes = Scopes(BTreeMap::from([(
        CAP,
        Scope::folder(home.dataset, home.id, home.epoch),
    )]));
    let mut service = SlateService::start(disk, None, scopes);
    assert!(service.is_serving());
    assert_eq!(
        service.coordinator().unwrap().retirement_backlog(),
        3 * MAX_SESSIONS
    );
    let mut served = 0;
    let mut sequence = 0;
    while served < limit && service.coordinator().unwrap().retirement_backlog() > 0 {
        let status = if served % 4 == 0 {
            sequence += 1;
            let name = format!("f{sequence}");
            serve(
                &mut service,
                &home,
                V2Op::CreateFile,
                sequence,
                name.as_bytes(),
            )
        } else {
            serve(&mut service, &home, V2Op::Lookup, 0, b"f1")
        };
        assert_eq!(status, V2Status::Ok, "request {served}");
        served += 1;
        if housekeep {
            service.after_completion();
        }
    }
    (served, service)
}

#[test]
fn a_steady_stream_of_client_requests_does_not_starve_retirement() {
    let backlog = 3 * MAX_SESSIONS as u64;
    let batches = backlog.div_ceil(RETIRE_BATCH as u64);
    let (served, service) = steady_stream(true, u64::MAX);
    // One housekeeping step every `HOUSEKEEPING_EVERY` served requests, each a full batch.
    assert_eq!(served, batches * HOUSEKEEPING_EVERY);
    assert_eq!(service.stats().housekeeping_runs, batches);
    assert_eq!(service.coordinator().unwrap().retiring(), 0);
    assert!(service.stats().mutations > 0);
    eprintln!(
        "{backlog} records retired in {batches} batches over {served} client requests, no idle step"
    );
}

#[test]
fn negative_control_without_after_completion_the_same_stream_retires_nothing() {
    let limit = 2 * 48 * HOUSEKEEPING_EVERY;
    let (served, service) = steady_stream(false, limit);
    assert_eq!(served, limit);
    assert_eq!(
        service.coordinator().unwrap().retirement_backlog(),
        3 * MAX_SESSIONS,
        "starved"
    );
    assert_eq!(service.stats().housekeeping_runs, 0);
}

/// The service refuses `disk` at open with `error` (a new boot, or the restart named), offers
/// inspection, whose report names `problem`; nothing is written by either.
fn assert_inspectable(
    disk: &Ram,
    handed_over: Option<u64>,
    error: ObjectError,
    problem: OutcomeProblem,
    context: &str,
) {
    let mut service = SlateService::start(disk.clone(), handed_over, NoAliases);
    assert!(!service.is_serving(), "{context}");
    let notices = service.take_notices();
    assert_eq!(notices, vec![Notice::OpenFailed(error)], "{context}");
    let text = notices[0].to_string();
    assert!(
        text.contains("Administrative recovery"),
        "{context}: {text}"
    );
    let mut inspection = service
        .into_recovery_inspection()
        .expect("an open refusal offers inspection")
        .expect("inspection opens the generation");
    assert!(inspection.report().normal_mount.is_none(), "{context}");
    let report = inspection.outcome_report().unwrap();
    assert_eq!(report.first_problem, Some(problem), "{context}");
    let volume = Volume::mount(disk.clone(), MountOptions { read_only: true }).unwrap();
    assert_eq!(report.volume_boot_epoch, volume.volume_record().boot_epoch);
    assert_eq!(report.generation, volume.generation());
    assert!(
        inspection.check_namespace().unwrap().is_clean(),
        "{context}"
    );
    let device = inspection.into_device();
    assert_eq!(device.writes, 0, "{context}: written");
    assert!(device.bytes == disk.bytes, "{context}: the disk changed");
}

#[test]
fn every_kind_of_open_refusal_offers_read_only_inspection_with_an_outcome_report() {
    let session = |epoch, n| Some(SessionId::new(epoch, n));
    let corrupt = |at, fault| OutcomeProblem { session: at, fault };
    // 1,025 records in the current epoch, and in a historical one.
    let disk = plant(&boots(&[5, FULL]), &[SessionId::new(2, 5000)]);
    let problem = corrupt(session(2, 5000), OutcomeFault::EpochOverfull);
    assert_inspectable(
        &disk,
        None,
        ObjectError::Corrupt,
        problem,
        "current overfull",
    );
    assert_inspectable(
        &disk,
        Some(2),
        ObjectError::Corrupt,
        problem,
        "restart, overfull",
    );
    let disk = plant(&boots(&[FULL, 3, 3]), &[SessionId::new(1, 0)]);
    let problem = corrupt(session(1, FULL), OutcomeFault::EpochOverfull);
    assert_inspectable(
        &disk,
        None,
        ObjectError::Corrupt,
        problem,
        "historical overfull",
    );
    // Epochs E + 1 and E + 7, and epoch 0.
    let base = boots(&[4, 4]);
    for future in [3, 9] {
        let disk = plant(&base, &[SessionId::new(future, 1)]);
        let problem = corrupt(session(future, 1), OutcomeFault::FutureEpoch);
        assert_inspectable(&disk, None, ObjectError::Corrupt, problem, "future epoch");
    }
    let disk = plant(&base, &[SessionId::new(0, 1)]);
    let problem = corrupt(session(0, 1), OutcomeFault::EpochZero);
    assert_inspectable(&disk, None, ObjectError::Corrupt, problem, "epoch 0");
    // The refusals that existed: a newer generation, a key of the wrong length, values that
    // do not decode.
    let generation = Volume::mount(base.clone(), MountOptions { read_only: true })
        .unwrap()
        .generation();
    let key = outcome_key(&SessionId::new(2, 77)).to_vec();
    let disk = plant_raw(
        base.clone(),
        &[(key.clone(), outcome(generation + 100).encode().unwrap())],
    );
    let problem = corrupt(session(2, 77), OutcomeFault::NewerThanVolume);
    assert_inspectable(
        &disk,
        None,
        ObjectError::Corrupt,
        problem,
        "newer generation",
    );
    let disk = plant_raw(
        base.clone(),
        &[(vec![0x05, 1, 2, 3], outcome(generation).encode().unwrap())],
    );
    let problem = corrupt(None, OutcomeFault::KeyLength);
    assert_inspectable(&disk, None, ObjectError::Corrupt, problem, "key length");
    let mut truncated = outcome(generation).encode().unwrap();
    truncated.pop();
    let disk = plant_raw(base.clone(), &[(key.clone(), truncated)]);
    let problem = corrupt(
        session(2, 77),
        OutcomeFault::Undecodable(ObjectError::Corrupt),
    );
    assert_inspectable(&disk, None, ObjectError::Corrupt, problem, "truncated");
    let mut versioned = outcome(generation).encode().unwrap();
    versioned[0] = 0xEE;
    let disk = plant_raw(base, &[(key, versioned)]);
    let problem = corrupt(
        session(2, 77),
        OutcomeFault::Undecodable(ObjectError::Unsupported),
    );
    assert_inspectable(
        &disk,
        None,
        ObjectError::Unsupported,
        problem,
        "other version",
    );
}

#[test]
fn a_served_volume_offers_no_inspection() {
    // Unchanged: inspection is for a refused volume only.
    let service = SlateService::start(boots(&[2]), None, NoAliases);
    assert!(service.is_serving());
    assert!(service.into_recovery_inspection().is_none());
}
