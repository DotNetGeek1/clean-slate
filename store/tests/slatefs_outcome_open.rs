//! #718 (owner decision 2026-12-09, option C): bounded memory for outcome records at
//! coordinator open, without weakening exactly-once replay or changing the format.
//!
//! What this binary proves (the memory, crash, service and measurement cases are in the other
//! `slatefs_outcome_open_*` binaries):
//! - impossible outcome-record states are refused `Corrupt` by `start_boot`, `resume` and
//!   `read_only` with nothing written (the disk's bytes, selectors and generation included,
//!   unchanged): 1,025 records in the current epoch or in a historical one, records of epochs
//!   E + 1 and E + 7, a record of epoch 0; with a negative control (without the epoch check a
//!   planted E + 1 session is admitted and locks new sessions out);
//! - the refusals that existed keep their exact errors;
//! - a full current boot (1,024 records) is accepted and bounds admission exactly as before;
//! - legitimate backlogs of several epochs open, drain to 0 by streamed batches of
//!   `RETIRE_BATCH` (also across a restart part-way), and every current and previous-boot
//!   record still answers while older ones answer `UnknownOutcome`;
//! - duplicates of the current boot are answered from their records (nothing runs);
//! - ends of earlier boots' sessions are found on the volume and bounded at `MAX_SESSIONS`;
//! - the outcome report lists the highest epochs and totals the rest.

mod outcome_backlog;

use clean_slate_store::slatefs::{
    check_outcome_records, inspect_outcome_records, outcome_key, Begun, Coordinator,
    CoordinatorFaults, CoordinatorOptions, Disposition, EpochCount, MountOptions, ObjectError,
    OpenError, OutcomeFault, OutcomeProblem, RequestTag, SessionId, Volume, MAX_SESSIONS,
    REPORT_EPOCHS, RETIRE_BATCH,
};
use clean_slate_store::slatefs_service::ServiceNames;
use outcome_backlog::{boots, outcome, plant, plant_raw, record_sessions, Coord, Ram};

#[derive(Clone, Copy, Debug)]
enum Entry {
    StartBoot,
    Resume,
    ReadOnly,
}

const ENTRIES: [Entry; 3] = [Entry::StartBoot, Entry::Resume, Entry::ReadOnly];

fn open(disk: Ram, entry: Entry) -> Result<Coord<Ram>, OpenError<Ram>> {
    open_with(disk, entry, CoordinatorFaults::default())
}

fn open_with(
    disk: Ram,
    entry: Entry,
    faults: CoordinatorFaults,
) -> Result<Coord<Ram>, OpenError<Ram>> {
    let read_only = matches!(entry, Entry::ReadOnly);
    let volume = Volume::mount(disk, MountOptions { read_only }).unwrap();
    let epoch = volume.volume_record().boot_epoch;
    let options = CoordinatorOptions::default();
    match entry {
        Entry::StartBoot => {
            Coordinator::start_boot_with_faults(volume, ServiceNames, options, faults)
        }
        Entry::Resume => {
            Coordinator::resume_with_faults(volume, ServiceNames, options, epoch, faults)
        }
        Entry::ReadOnly => Coordinator::read_only_with_faults(volume, ServiceNames, faults),
    }
}

/// Every entry point refuses `disk` with `error`, and nothing is written: the device saw no
/// write and its bytes (selectors, roots, every page) are the bytes it started with, so the
/// generation, the selector bytes and the boot epoch are unchanged.
fn assert_refused_everywhere(disk: &Ram, error: ObjectError, context: &str) {
    let before = Volume::mount(disk.clone(), MountOptions { read_only: true }).unwrap();
    let generation = before.generation();
    let epoch = before.volume_record().boot_epoch;
    for entry in ENTRIES {
        let refused = match open(disk.clone(), entry) {
            Ok(_) => panic!("{context}: {entry:?} opened"),
            Err(refused) => refused,
        };
        assert_eq!(refused.error, error, "{context}: {entry:?}");
        assert_eq!(
            refused.volume.generation(),
            generation,
            "{context}: {entry:?}"
        );
        assert_eq!(
            refused.volume.volume_record().boot_epoch,
            epoch,
            "{context}: {entry:?}"
        );
        let after = refused.volume.into_device();
        assert_eq!(after.writes, 0, "{context}: {entry:?} wrote");
        assert!(
            after.bytes == disk.bytes,
            "{context}: {entry:?} changed the disk"
        );
    }
}

fn first_problem(disk: &Ram) -> Option<OutcomeProblem> {
    let mut volume = Volume::mount(disk.clone(), MountOptions { read_only: true }).unwrap();
    inspect_outcome_records(&mut volume).unwrap().first_problem
}

#[test]
fn a_full_current_boot_is_accepted_on_resume_and_bounds_admission_as_before() {
    let disk = boots(&[MAX_SESSIONS as u64]);
    let mut coord = open(disk, Entry::Resume).unwrap();
    assert_eq!(coord.boot_epoch(), 1);
    assert_eq!(coord.sessions_counted(), MAX_SESSIONS);
    assert_eq!(coord.retirement_backlog(), 0);
    // A new session is refused; a recorded one is admitted, with its latest sequence.
    assert_eq!(
        coord.admit(SessionId::new(1, 5000)),
        Err(ObjectError::NoSpace)
    );
    assert_eq!(coord.admit(SessionId::new(1, 7)), Ok(1));
    assert_eq!(coord.sessions_counted(), MAX_SESSIONS);
    // One ended and retired: a new session is admitted.
    coord.end_session(SessionId::new(1, 7)).unwrap();
    assert_eq!(coord.retiring(), 1);
    assert_eq!(
        coord.admit(SessionId::new(1, 5000)),
        Err(ObjectError::NoSpace),
        "an ended session counts until its record is removed"
    );
    while coord.housekeeping_pending() {
        assert!(coord.run_once().unwrap().is_empty());
    }
    assert_eq!(coord.take_released(), vec![SessionId::new(1, 7)]);
    assert_eq!(coord.sessions_counted(), MAX_SESSIONS - 1);
    assert_eq!(coord.admit(SessionId::new(1, 5000)), Ok(0));
    assert_eq!(
        coord.admit(SessionId::new(1, 5001)),
        Err(ObjectError::NoSpace)
    );
    // The same bound after a new boot is empty: 1,024 new sessions, then no more.
    let disk = coord.into_parts().0.into_device();
    let mut coord = open(disk, Entry::StartBoot).unwrap();
    assert_eq!(coord.sessions_counted(), 0);
    record_sessions(&mut coord, 1, MAX_SESSIONS as u64);
    assert_eq!(coord.sessions_counted(), MAX_SESSIONS);
    assert_eq!(
        coord.admit(SessionId::new(2, 5000)),
        Err(ObjectError::NoSpace)
    );
}

#[test]
fn more_than_max_sessions_in_the_current_epoch_is_refused_by_every_entry_point() {
    let disk = boots(&[5, MAX_SESSIONS as u64]);
    let disk = plant(&disk, &[SessionId::new(2, 5000)]);
    assert_eq!(
        first_problem(&disk),
        Some(OutcomeProblem {
            session: Some(SessionId::new(2, 5000)),
            fault: OutcomeFault::EpochOverfull
        }),
        "the 1,025th record in key order (numbers 1 to 1,024, then 5,000)"
    );
    assert_refused_everywhere(&disk, ObjectError::Corrupt, "1,025 in the current epoch");
}

#[test]
fn more_than_max_sessions_in_a_historical_epoch_is_refused_by_every_entry_point() {
    // Epoch 1 is two boots older than the volume's epoch 3, so its records are historical.
    let disk = boots(&[MAX_SESSIONS as u64, 3, 3]);
    let disk = plant(&disk, &[SessionId::new(1, 0)]);
    assert_eq!(
        first_problem(&disk),
        Some(OutcomeProblem {
            session: Some(SessionId::new(1, MAX_SESSIONS as u64)),
            fault: OutcomeFault::EpochOverfull
        })
    );
    assert_refused_everywhere(&disk, ObjectError::Corrupt, "1,025 in epoch 1");
}

#[test]
fn records_of_a_future_epoch_are_refused_by_every_entry_point() {
    let base = boots(&[4, 4]);
    for future in [3, 9] {
        let disk = plant(&base, &[SessionId::new(future, 1)]);
        assert_eq!(
            first_problem(&disk),
            Some(OutcomeProblem {
                session: Some(SessionId::new(future, 1)),
                fault: OutcomeFault::FutureEpoch
            })
        );
        assert_refused_everywhere(&disk, ObjectError::Corrupt, &format!("epoch {future}"));
    }
}

#[test]
fn a_record_of_epoch_zero_is_refused_by_every_entry_point() {
    let disk = plant(&boots(&[4]), &[SessionId::new(0, 1)]);
    assert_eq!(
        first_problem(&disk),
        Some(OutcomeProblem {
            session: Some(SessionId::new(0, 1)),
            fault: OutcomeFault::EpochZero
        })
    );
    assert_refused_everywhere(&disk, ObjectError::Corrupt, "epoch 0");
    let mut volume = Volume::mount(disk, MountOptions { read_only: true }).unwrap();
    assert_eq!(
        check_outcome_records(&mut volume),
        Err(ObjectError::Corrupt)
    );
}

#[test]
fn negative_control_without_the_epoch_check_a_planted_next_epoch_locks_new_sessions_out() {
    // Volume epoch 2; a full bound of records of epoch 3, the epoch `start_boot` makes next.
    let base = boots(&[4, 4]);
    let planted: Vec<SessionId> = (1..=MAX_SESSIONS as u64)
        .map(|n| SessionId::new(3, 9000 + n))
        .collect();
    let disk = plant(&base, &planted);
    assert_refused_everywhere(&disk, ObjectError::Corrupt, "E + 1");
    let faults = CoordinatorFaults {
        skip_outcome_epoch_check: true,
        ..CoordinatorFaults::default()
    };
    let mut coord = open_with(disk, Entry::StartBoot, faults).unwrap();
    assert_eq!(coord.boot_epoch(), 3);
    assert_eq!(
        coord.admit(SessionId::new(3, 9001)),
        Ok(1),
        "the control must admit the planted session"
    );
    assert_eq!(
        coord.admit(SessionId::new(3, 1)),
        Err(ObjectError::NoSpace),
        "the control must lock new sessions out"
    );
}

#[test]
fn the_refusals_that_existed_keep_their_errors() {
    // A newer generation is still `Corrupt` (the record is otherwise fine: epoch 1 of 1).
    let base = boots(&[2]);
    let generation = Volume::mount(base.clone(), MountOptions { read_only: true })
        .unwrap()
        .generation();
    let newer = plant_raw(
        base.clone(),
        &[(
            outcome_key(&SessionId::new(1, 77)).to_vec(),
            outcome(generation + 100).encode().unwrap(),
        )],
    );
    assert_eq!(
        first_problem(&newer).map(|problem| problem.fault),
        Some(OutcomeFault::NewerThanVolume)
    );
    assert_refused_everywhere(&newer, ObjectError::Corrupt, "newer generation");
    // A key of the wrong length is `Corrupt`; a value that does not decode is the decoder's
    // error (a truncated value: `Corrupt`; another version: `Unsupported`).
    let short_key = plant_raw(
        base.clone(),
        &[(vec![0x05, 1, 2, 3], outcome(generation).encode().unwrap())],
    );
    assert_eq!(
        first_problem(&short_key),
        Some(OutcomeProblem {
            session: None,
            fault: OutcomeFault::KeyLength
        })
    );
    assert_refused_everywhere(&short_key, ObjectError::Corrupt, "key length");
    let mut truncated = outcome(generation).encode().unwrap();
    truncated.pop();
    let undecodable = plant_raw(
        base.clone(),
        &[(outcome_key(&SessionId::new(1, 78)).to_vec(), truncated)],
    );
    assert_refused_everywhere(&undecodable, ObjectError::Corrupt, "truncated value");
    let mut versioned = outcome(generation).encode().unwrap();
    versioned[0] = 0xEE;
    let other_version = plant_raw(
        base,
        &[(outcome_key(&SessionId::new(1, 79)).to_vec(), versioned)],
    );
    assert_eq!(
        first_problem(&other_version).map(|problem| problem.fault),
        Some(OutcomeFault::Undecodable(ObjectError::Unsupported))
    );
    assert_refused_everywhere(&other_version, ObjectError::Unsupported, "other version");
}

#[test]
fn a_record_on_a_volume_without_the_feature_is_still_unsupported_first() {
    // A volume without outcome records (orphan records only). The writing entry points refuse
    // the volume itself (`Unsupported`, nothing written). A record planted under the mount
    // (mount itself refuses it on the next mount, #546) at epoch 1, above the volume's boot
    // epoch 0: the feature check comes first, as before, so `Unsupported` and not `Corrupt`.
    let mut disk = Ram::new(outcome_backlog::PAGES);
    let mut request = clean_slate_store::slatefs_service::service_format_request(
        512,
        outcome_backlog::PAGES,
        *b"no-outcome-bit!!",
    );
    request.features.incompatible = clean_slate_store::slatefs::INCOMPAT_ORPHAN_RECORDS;
    clean_slate_store::slatefs::format(&mut disk, &request).unwrap();
    for entry in [Entry::StartBoot, Entry::Resume] {
        let refused = match open(disk.clone(), entry) {
            Ok(_) => panic!("{entry:?} opened"),
            Err(refused) => refused,
        };
        assert_eq!(refused.error, ObjectError::Unsupported, "{entry:?}");
        let after = refused.volume.into_device();
        assert_eq!(after.writes, 0);
        assert!(after.bytes == disk.bytes);
    }
    let mut volume = Volume::mount(disk, MountOptions::default()).unwrap();
    let generation = volume.generation();
    volume
        .commit(|tx| {
            let parts = tx.parts();
            parts.security.insert(
                parts.store,
                parts.space,
                parts.generation,
                &outcome_key(&SessionId::new(1, 1200)),
                &outcome(generation).encode().unwrap(),
            )?;
            Ok(())
        })
        .unwrap();
    assert_eq!(
        check_outcome_records(&mut volume),
        Err(ObjectError::Unsupported)
    );
    assert_eq!(
        inspect_outcome_records(&mut volume)
            .unwrap()
            .first_problem
            .map(|problem| problem.fault),
        Some(OutcomeFault::NotAnnounced)
    );
    let refused = Coordinator::read_only(volume, ServiceNames).unwrap_err();
    assert_eq!(refused.error, ObjectError::Unsupported);
}

/// The sessions each built boot recorded: (epoch, numbers 1 to count).
fn built(per_boot: &[u64]) -> impl Iterator<Item = (SessionId, u64)> + '_ {
    per_boot.iter().enumerate().flat_map(|(index, count)| {
        (1..=*count).map(move |n| (SessionId::new(index as u64 + 1, n), n))
    })
}

#[test]
fn a_legitimate_backlog_opens_drains_in_streamed_batches_and_keeps_two_boots_answering() {
    let per_boot = [MAX_SESSIONS as u64, 700, 1, MAX_SESSIONS as u64, 300];
    let disk = boots(&per_boot);
    for entry in ENTRIES {
        assert!(open(disk.clone(), entry).is_ok(), "{entry:?}");
    }
    let mut coord = open(disk, Entry::StartBoot).unwrap();
    assert_eq!(coord.boot_epoch(), 6);
    let backlog = MAX_SESSIONS * 2 + 700 + 1;
    assert_eq!(coord.retirement_backlog(), backlog);
    assert_eq!(coord.retiring(), backlog);
    assert_eq!(coord.sessions_counted(), 0);
    let check_answers = |coord: &mut Coord<Ram>| {
        for (session, n) in built(&per_boot) {
            let answer = coord.inquire(session, 1);
            if session.boot_epoch() == 5 {
                let found = answer.unwrap();
                assert_eq!(found.tag, RequestTag(n));
                assert_eq!(found.status, ObjectError::NotFound.status());
            } else {
                assert_eq!(answer, Err(ObjectError::UnknownOutcome), "{session:?}");
                assert_eq!(coord.admit(session), Err(ObjectError::Stale));
            }
        }
    };
    check_answers(&mut coord);
    // Ten batches, then a restart part-way: the count is recomputed from the volume.
    for _ in 0..10 {
        let before = coord.retirement_backlog();
        assert!(coord.run_once().unwrap().is_empty());
        assert_eq!(coord.retirement_backlog(), before - RETIRE_BATCH);
    }
    let disk = coord.into_parts().0.into_device();
    let mut coord = open(disk, Entry::Resume).unwrap();
    assert_eq!(coord.boot_epoch(), 6);
    assert_eq!(coord.retirement_backlog(), backlog - 10 * RETIRE_BATCH);
    let mut batches = 10;
    while coord.housekeeping_pending() {
        let before = coord.retirement_backlog();
        assert!(coord.run_once().unwrap().is_empty());
        assert_eq!(
            coord.retirement_backlog(),
            before - before.min(RETIRE_BATCH),
            "one batch of {RETIRE_BATCH} a commit"
        );
        batches += 1;
    }
    assert_eq!(batches, backlog.div_ceil(RETIRE_BATCH));
    assert_eq!(coord.retirement_backlog(), 0);
    assert_eq!(coord.retiring(), 0);
    check_answers(&mut coord);
    let (mut volume, _) = coord.into_parts();
    assert_eq!(check_outcome_records(&mut volume), Ok(300));
    let report = inspect_outcome_records(&mut volume).unwrap();
    assert_eq!(
        report.listed(),
        &[EpochCount {
            epoch: 5,
            records: 300
        }]
    );
    assert_eq!(report.volume_boot_epoch, 6);
}

#[test]
fn duplicates_and_inquiries_of_the_current_boot_are_answered_from_its_records() {
    let per_boot = [
        MAX_SESSIONS as u64,
        MAX_SESSIONS as u64,
        MAX_SESSIONS as u64,
    ];
    let disk = boots(&per_boot);
    let mut coord = open(disk, Entry::Resume).unwrap();
    assert_eq!(coord.retirement_backlog(), MAX_SESSIONS);
    assert_eq!(coord.sessions_counted(), MAX_SESSIONS);
    let generation = coord.volume().generation();
    for n in [1, 512, MAX_SESSIONS as u64] {
        let session = SessionId::new(3, n);
        assert_eq!(coord.admit(session), Ok(1));
        // The same sequence with the recorded tag: the recorded outcome, nothing run.
        let Begun::Duplicate(found) = coord.begin(session, 1, RequestTag(n)).unwrap() else {
            panic!("sequence 1 of {session:?} is recorded");
        };
        assert_eq!(found.tag, RequestTag(n));
        assert_eq!(found.status, ObjectError::NotFound.status());
        // Another request on the used sequence: refused, with the record's generation.
        assert_eq!(
            coord.begin(session, 1, RequestTag(n + 1)),
            Ok(Begun::Used {
                generation: found.generation
            })
        );
        assert_eq!(coord.inquire(session, 1), Ok(found.clone()));
        // The previous boot's record answers too.
        assert_eq!(
            coord.inquire(SessionId::new(2, n), 1).map(|o| o.tag),
            Ok(RequestTag(n))
        );
    }
    assert_eq!(coord.volume().generation(), generation, "nothing ran");
    // The next sequence runs, once.
    let session = SessionId::new(3, 1);
    let Begun::Operation(operation) = coord.begin(session, 2, RequestTag(77)).unwrap() else {
        panic!("sequence 2 is new");
    };
    coord
        .stage(operation, outcome_backlog::missing_truncate())
        .unwrap();
    coord.commit(operation).unwrap();
    assert_eq!(coord.run().unwrap().len(), 1);
    assert_eq!(coord.inquire(session, 1), Err(ObjectError::Stale));
    assert_eq!(coord.inquire(session, 2).map(|o| o.tag), Ok(RequestTag(77)));
}

#[test]
fn ends_of_earlier_boots_are_found_on_the_volume_and_bounded() {
    let disk = boots(&[MAX_SESSIONS as u64, MAX_SESSIONS as u64]);
    let mut coord = open(disk, Entry::StartBoot).unwrap();
    assert_eq!(coord.boot_epoch(), 3);
    assert_eq!(coord.retirement_backlog(), MAX_SESSIONS);
    for n in 1..=MAX_SESSIONS as u64 {
        coord.end_session(SessionId::new(2, n)).unwrap();
    }
    assert_eq!(coord.ended_waiting(), MAX_SESSIONS);
    // Ending one again is no new end; a session without a record is not one to end.
    coord.end_session(SessionId::new(2, 1)).unwrap();
    assert_eq!(
        coord.end_session(SessionId::new(2, 5000)),
        Err(ObjectError::InvalidName)
    );
    // One more earlier-boot end (a backlog record of boot 1) waits for room: refused, and
    // nothing written.
    let generation = coord.volume().generation();
    let writes = coord.volume().device().writes;
    assert_eq!(
        coord.end_session(SessionId::new(1, 1)),
        Err(ObjectError::NoSpace)
    );
    assert_eq!(coord.volume().generation(), generation);
    assert_eq!(coord.volume().device().writes, writes);
    assert_eq!(coord.retiring(), 2 * MAX_SESSIONS);
    let mut released = Vec::new();
    while coord.housekeeping_pending() {
        assert!(coord.run_once().unwrap().is_empty());
        released.extend(coord.take_released());
    }
    assert_eq!(released.len(), MAX_SESSIONS);
    assert!(released.iter().all(|session| session.boot_epoch() == 2));
    assert_eq!(coord.ended_waiting(), 0);
    assert_eq!(
        coord.inquire(SessionId::new(2, 1), 1),
        Err(ObjectError::UnknownOutcome),
        "its record is gone"
    );
    let (mut volume, _) = coord.into_parts();
    assert_eq!(check_outcome_records(&mut volume), Ok(0));
}

#[test]
fn the_outcome_report_lists_the_highest_epochs_and_totals_the_rest() {
    let per_boot = [3u64; 12];
    let disk = boots(&per_boot);
    let mut volume = Volume::mount(disk.clone(), MountOptions { read_only: true }).unwrap();
    let report = inspect_outcome_records(&mut volume).unwrap();
    assert_eq!(report.volume_boot_epoch, 12);
    assert_eq!(report.records, 36);
    assert_eq!(report.epochs, 12);
    assert_eq!(report.listed, REPORT_EPOCHS);
    let listed: Vec<EpochCount> = (5..=12)
        .map(|epoch| EpochCount { epoch, records: 3 })
        .collect();
    assert_eq!(report.listed(), listed.as_slice());
    assert_eq!((report.older_epochs, report.older_records), (4, 12));
    assert_eq!(report.fullest, 3);
    assert_eq!(report.first_problem, None);
    assert_eq!(check_outcome_records(&mut volume), Ok(36));
    // Impossible records are reported, the first in key order named, and all counted.
    let disk = plant(&disk, &[SessionId::new(0, 1), SessionId::new(14, 2)]);
    let mut volume = Volume::mount(disk, MountOptions { read_only: true }).unwrap();
    let report = inspect_outcome_records(&mut volume).unwrap();
    assert_eq!(report.records, 38);
    assert_eq!(report.epochs, 14);
    assert_eq!(
        report.first_problem,
        Some(OutcomeProblem {
            session: Some(SessionId::new(0, 1)),
            fault: OutcomeFault::EpochZero
        })
    );
    assert_eq!(
        report.listed().last(),
        Some(&EpochCount {
            epoch: 14,
            records: 1
        })
    );
    assert_eq!(
        check_outcome_records(&mut volume),
        Err(ObjectError::Corrupt)
    );
}

/// Review L1: were the recorded set ever full at a commit (an invariant broken; only a test
/// hook can fill it), the set does not grow and the membership is not dropped silently: the
/// committed request is answered as committed, the coordinator fails closed, the request still
/// queued behind it is refused `Corrupt` (nothing of it written), and the outcome on the volume
/// answers after a restart.
#[test]
fn a_full_recorded_set_at_a_commit_fails_closed_and_never_grows() {
    let disk = boots(&[4]);
    let volume = Volume::mount(disk, MountOptions::default()).unwrap();
    let options = CoordinatorOptions {
        max_group: 1,
        ..CoordinatorOptions::default()
    };
    let mut coord = Coordinator::resume(volume, ServiceNames, options, 1).unwrap();
    let first = SessionId::new(1, 500);
    let second = SessionId::new(1, 501);
    for session in [first, second] {
        assert_eq!(coord.admit(session), Ok(0));
        let Begun::Operation(operation) = coord.begin(session, 1, RequestTag(7)).unwrap() else {
            panic!("new session");
        };
        coord
            .stage(operation, outcome_backlog::missing_truncate())
            .unwrap();
        coord.commit(operation).unwrap();
    }
    coord.fill_recorded_set();
    assert_eq!(
        coord.session_vectors()[1],
        ("durable", MAX_SESSIONS, MAX_SESSIONS)
    );
    let generation = coord.volume().generation();
    let done = coord.run_once().unwrap();
    assert_eq!(done.len(), 1);
    assert_eq!(done[0].session, first);
    assert!(
        matches!(done[0].disposition, Disposition::Durable(_)),
        "{done:?}"
    );
    assert_eq!(coord.volume().generation(), generation + 1);
    assert_eq!(
        coord.session_vectors()[1],
        ("durable", MAX_SESSIONS, MAX_SESSIONS),
        "the set did not grow"
    );
    assert_eq!(coord.cleanup_error(), Some(ObjectError::Corrupt));
    let stranded = coord.run_once().unwrap();
    assert_eq!(stranded.len(), 1);
    assert_eq!(stranded[0].session, second);
    assert_eq!(
        stranded[0].disposition,
        Disposition::Refused(ObjectError::Corrupt)
    );
    assert_eq!(coord.volume().generation(), generation + 1, "nothing more");
    assert_eq!(
        coord.admit(SessionId::new(1, 502)),
        Err(ObjectError::Corrupt)
    );
    assert_eq!(coord.end_session(first), Err(ObjectError::Corrupt));
    // The committed outcome is on the volume, and a restart answers it.
    let disk = coord.into_parts().0.into_device();
    let mut coord = open(disk, Entry::Resume).unwrap();
    assert_eq!(coord.inquire(first, 1).map(|o| o.tag), Ok(RequestTag(7)));
    assert_eq!(coord.inquire(second, 1), Err(ObjectError::UnknownOutcome));
}

/// Review L2: the session sets' room is reserved before `start_boot`'s epoch commit, so a heap
/// that cannot give it refuses the open (`NoSpace`) with nothing written: the disk is
/// byte-identical and the boot epoch unchanged. `resume` likewise; a read-only coordinator
/// reserves nothing (L3) and opens.
#[test]
fn a_refused_session_room_refuses_the_open_before_anything_is_written() {
    let disk = boots(&[4, 4]);
    let faults = CoordinatorFaults {
        refuse_session_room: true,
        ..CoordinatorFaults::default()
    };
    for entry in [Entry::StartBoot, Entry::Resume] {
        let refused = match open_with(disk.clone(), entry, faults) {
            Ok(_) => panic!("{entry:?} opened"),
            Err(refused) => refused,
        };
        assert_eq!(refused.error, ObjectError::NoSpace, "{entry:?}");
        assert_eq!(refused.volume.volume_record().boot_epoch, 2, "{entry:?}");
        let after = refused.volume.into_device();
        assert_eq!(after.writes, 0, "{entry:?} wrote");
        assert!(after.bytes == disk.bytes, "{entry:?} changed the disk");
    }
    let coord = open_with(disk, Entry::ReadOnly, faults).unwrap();
    assert_eq!(
        coord.session_vectors(),
        [("sessions", 0, 0), ("durable", 0, 0), ("ended", 0, 0)]
    );
}
