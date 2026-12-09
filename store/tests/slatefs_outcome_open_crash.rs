//! #718: retirement streamed from the volume is crash-safe. #544 item 10's retirement crash
//! test (`slatefs_coordinator.rs`) rerun on the streamed batches, with a backlog spanning
//! three epochs and more than one batch in each (100 records an epoch, batches of
//! `RETIRE_BATCH` = 64, so every batch boundary but one falls inside an epoch), at 512-byte,
//! 4096-byte and split 4096-byte sectors, with a power loss at every write and flush of the
//! fifth boot (its epoch commit, three client requests, every retirement batch), each crash
//! image taken with nothing pending persisted and with everything pending persisted.
//!
//! After every crash the volume is mounted and opened as the service would (a same-boot
//! restart if boot 5's epoch is durable, else a new boot), and before and after retirement
//! finishes: every acknowledged outcome is found; no record of the current or the previous
//! boot was removed; the count of records to retire is exactly what the volume holds below the
//! kept boots; the page scrub and the namespace check pass.

mod outcome_backlog;
mod slatefs_testkit;

use clean_slate_block::fault_device::{CrashStep, FaultConfig, FaultDevice, OpRef, PowerLoss};
use clean_slate_store::slatefs::{
    check_outcome_records, check_volume_namespace, format, inspect_outcome_records, Begun,
    Coordinator, CoordinatorOptions, Disposition, MountOptions, ObjectError, Outcome, RequestTag,
    SessionId, Volume, INCOMPAT_ORPHAN_RECORDS, INCOMPAT_OUTCOME_RECORDS, RETIRE_BATCH,
};
use clean_slate_store::slatefs_service::ServiceNames;
use outcome_backlog::{boot_with_records, missing_truncate};
use slatefs_testkit::{check_scrub, Disk};

/// Records each earlier boot leaves: more than one batch in every epoch.
const PER_BOOT: u64 = 100;
const DISKS: [Disk; 3] = [
    Disk::new(512, 512, 1024),
    Disk::new(4096, 4096, 1024),
    Disk::new(4096, 512, 1024),
];

/// Four boots of `PER_BOOT` recorded sessions (numbers 1 up, tag = number): at the fifth,
/// boots 1 to 3 are the backlog and boot 4 the previous boot.
fn four_boots(disk: &Disk) -> Vec<u8> {
    let mut device = disk.device(FaultConfig::default());
    let mut request = disk.format_request();
    request.features.incompatible |= INCOMPAT_OUTCOME_RECORDS | INCOMPAT_ORPHAN_RECORDS;
    format(&mut device, &request).unwrap();
    for _ in 0..4 {
        device = boot_with_records(device, PER_BOOT);
    }
    device.durable_image()
}

/// What the fifth boot's clients were told.
#[derive(Default)]
struct Told {
    acked: Vec<(SessionId, Outcome)>,
    unknown: Vec<SessionId>,
}

/// The fifth boot: `start_boot`, three client requests, then retirement by idle steps until
/// none is pending, stopping at the first failure (as a crash leaves it).
fn fifth_boot(device: FaultDevice) -> Told {
    let mut told = Told::default();
    let Ok(volume) = Volume::mount(device, MountOptions::default()) else {
        return told;
    };
    let Ok(mut coord) =
        Coordinator::start_boot(volume, ServiceNames, CoordinatorOptions::default())
    else {
        return told;
    };
    for n in 0..3u64 {
        let session = SessionId::new(5, 7000 + n);
        if coord.admit(session).is_err() {
            return told;
        }
        let Ok(Begun::Operation(operation)) = coord.begin(session, 1, RequestTag(n)) else {
            return told;
        };
        if coord.stage(operation, missing_truncate()).is_err() || coord.commit(operation).is_err() {
            return told;
        }
        let Ok(done) = coord.run() else {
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
    while coord.housekeeping_pending() && !coord.is_poisoned() {
        if coord.run_once().is_err() {
            break;
        }
    }
    told
}

/// Checks one crash image (see the module notes).
fn check_image(disk: &Disk, image: &[u8], told: &Told, previous: &[(SessionId, Outcome)]) {
    let mut volume = Volume::mount(disk.device_from_image(image), MountOptions::default())
        .unwrap_or_else(|error| panic!("mount refused: {:?}", error.error));
    // No record of the previous boot (4) or this boot (5) went: those records are kept by the
    // crashed run whatever it did, whether or not boot 5's epoch became durable.
    let report = inspect_outcome_records(&mut volume).unwrap();
    assert_eq!(report.first_problem, None);
    let kept_four = report
        .listed()
        .iter()
        .find(|epoch| epoch.epoch == 4)
        .map_or(0, |epoch| epoch.records);
    assert_eq!(kept_four, PER_BOOT, "boot 4's records are all kept");
    let older: u64 = report
        .listed()
        .iter()
        .filter(|epoch| epoch.epoch < 4)
        .map(|epoch| epoch.records)
        .sum::<u64>()
        + report.older_records;
    let mut coord = match volume.volume_record().boot_epoch {
        5 => Coordinator::resume(volume, ServiceNames, CoordinatorOptions::default(), 5).unwrap(),
        4 => Coordinator::start_boot(volume, ServiceNames, CoordinatorOptions::default()).unwrap(),
        other => panic!("boot epoch {other}"),
    };
    assert_eq!(coord.boot_epoch(), 5);
    assert_eq!(
        coord.retirement_backlog() as u64,
        older,
        "the count is what the volume holds"
    );
    let check_answers = |coord: &mut Coordinator<FaultDevice, ServiceNames>| {
        for (session, outcome) in previous {
            assert_eq!(&coord.inquire(*session, 1).unwrap(), outcome);
        }
        for (session, outcome) in &told.acked {
            assert_eq!(&coord.inquire(*session, 1).unwrap(), outcome);
        }
        for n in 0..3u64 {
            let session = SessionId::new(5, 7000 + n);
            if coord.inquire(session, 1).is_ok() {
                assert!(
                    told.acked.iter().any(|(s, _)| *s == session)
                        || told.unknown.contains(&session),
                    "{session:?} is durable but its client was told nothing"
                );
            }
        }
        for epoch in 1..4 {
            assert_eq!(
                coord.inquire(SessionId::new(epoch, 1), 1),
                Err(ObjectError::UnknownOutcome)
            );
        }
    };
    check_answers(&mut coord);
    let mut batches = 0;
    while coord.housekeeping_pending() {
        let before = coord.retirement_backlog();
        assert!(coord.run_once().unwrap().is_empty());
        assert_eq!(
            coord.retirement_backlog(),
            before - before.min(RETIRE_BATCH)
        );
        batches += 1;
    }
    assert_eq!(batches as u64, older.div_ceil(RETIRE_BATCH as u64));
    assert_eq!(coord.retiring(), 0);
    check_answers(&mut coord);
    let (mut volume, _) = coord.into_parts();
    let found = check_outcome_records(&mut volume).unwrap();
    assert!(
        found >= previous.len() + told.acked.len() && found <= previous.len() + 3,
        "{found} records"
    );
    check_scrub(&mut volume).unwrap();
    let namespace = check_volume_namespace(&mut volume).unwrap();
    assert!(namespace.is_clean(), "{namespace:?}");
}

#[test]
fn a_crash_at_every_boundary_of_streamed_retirement_keeps_both_boots_and_every_answer() {
    for disk in DISKS {
        let started = std::time::Instant::now();
        let image = four_boots(&disk);
        let clean = disk.device_from_image(&image);
        let start = clean.log().len();
        let told = fifth_boot(clean.clone());
        assert_eq!(told.acked.len(), 3);
        let end = clean.log().len();
        // Boot 4's records and outcomes, as a client of boot 4 would inquire.
        let previous: Vec<(SessionId, Outcome)> = {
            let volume =
                Volume::mount(disk.device_from_image(&image), MountOptions::default()).unwrap();
            let mut coord =
                Coordinator::resume(volume, ServiceNames, CoordinatorOptions::default(), 4)
                    .unwrap();
            (1..=PER_BOOT)
                .map(|n| {
                    let session = SessionId::new(4, n);
                    (session, coord.inquire(session, 1).unwrap())
                })
                .collect()
        };
        let mut cases = 0;
        for at in start..end {
            let crashed = disk.device_from_image_with(
                &image,
                FaultConfig {
                    power_loss: Some(PowerLoss {
                        at: OpRef::Op(at),
                        completes: false,
                    }),
                    ..FaultConfig::default()
                },
            );
            let told = fifth_boot(crashed.clone());
            let pending = crashed.pending().len();
            for plan in [Vec::new(), (0..pending).map(CrashStep::Persist).collect()] {
                cases += 1;
                let image = crashed.crash_image(&plan);
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    check_image(&disk, &image, &told, &previous)
                }));
                if let Err(panic) = result {
                    eprintln!(
                        "{}/{}: crash at operation {at}, plan {plan:?}",
                        disk.sector, disk.patch
                    );
                    std::panic::resume_unwind(panic);
                }
            }
        }
        assert!(end - start > 40, "{} operations", end - start);
        eprintln!(
            "streamed retirement crashes {}/{}: {} operations, {cases} cases in {:.2?}",
            disk.sector,
            disk.patch,
            end - start,
            started.elapsed()
        );
    }
}
