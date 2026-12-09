//! #718: the coordinator's open and the outcome report hold memory that does not grow with
//! the outcome records on the volume. A counting allocator (per thread, so the tests beside it
//! are not counted) measures each call's peak: bytes requested above what was live when it
//! started, the coordinator it returns included. Every figure printed is MEASURED.
//!
//! Volumes of 2, 6 and 42 boots of 1,024 recorded sessions, built through the engine with
//! retirement held back (`outcome_backlog`): `resume` and `read_only` at the last boot see
//! 0, 4,096 and 40,960 records older than the previous boot, `start_boot` 1,024, 5,120 and
//! 41,984. Opens run on a volume mounted with no page cache, so cached pages do not hide what
//! the open holds. The peaks agree within [`OPEN_BOUND`]: what still varies is the cursor's
//! path, one decoded node per tree level (the security tree grows from two levels to three).
//! Negative control: the open loading every record, as before #718, fails the same check.

mod outcome_backlog;

use std::sync::OnceLock;

use clean_slate_store::slatefs::{
    inspect_outcome_records, outcome_key, Coordinator, CoordinatorFaults, CoordinatorOptions,
    MountOptions, Outcome, RequestTag, SessionId, Volume, MAX_SESSIONS, PAGE_SIZE, STATUS_OK,
};
use clean_slate_store::slatefs_service::{
    NoAliases, Notice, ServiceNames, SlateService, CACHE_INDEX_BYTES_PER_PAGE,
};
use outcome_backlog::{backlog_volumes, measure, record_sessions, Coord, Counting, Ram};

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// Boots of the measured volumes: 0, 4,096 and 40,960 records older than the previous boot
/// for `resume` and `read_only`.
const EPOCHS: [u64; 3] = [2, 6, 42];
/// How far the open's peaks (and the report pass's) may differ across the volumes: 16 KiB.
const OPEN_BOUND: usize = 16 * 1024;

fn volumes() -> &'static [(u64, Ram)] {
    static VOLUMES: OnceLock<Vec<(u64, Ram)>> = OnceLock::new();
    VOLUMES.get_or_init(|| backlog_volumes(&EPOCHS))
}

#[derive(Clone, Copy, Debug)]
enum Entry {
    StartBoot,
    Resume,
    ReadOnly,
}

const ENTRIES: [Entry; 3] = [Entry::StartBoot, Entry::Resume, Entry::ReadOnly];

/// Opens `disk` (mounted with no page cache, outside the measurement) and measures the open.
fn measured_open(disk: &Ram, entry: Entry, faults: CoordinatorFaults) -> (Coord<Ram>, usize) {
    let read_only = matches!(entry, Entry::ReadOnly);
    let volume = Volume::mount_with_cache(disk.clone(), MountOptions { read_only }, 0).unwrap();
    let epoch = volume.volume_record().boot_epoch;
    let options = CoordinatorOptions::default();
    let (coord, heap) = measure(|| {
        match entry {
            Entry::StartBoot => {
                Coordinator::start_boot_with_faults(volume, ServiceNames, options, faults)
            }
            Entry::Resume => {
                Coordinator::resume_with_faults(volume, ServiceNames, options, epoch, faults)
            }
            Entry::ReadOnly => Coordinator::read_only_with_faults(volume, ServiceNames, faults),
        }
        .unwrap()
    });
    (coord, heap.peak)
}

/// Each entry point's peak on each volume: (entry, [(backlog, peak)]).
fn open_peaks(faults: CoordinatorFaults) -> Vec<(Entry, Vec<(usize, usize)>)> {
    ENTRIES
        .iter()
        .map(|entry| {
            let peaks = volumes()
                .iter()
                .map(|(_, disk)| {
                    let (coord, peak) = measured_open(disk, *entry, faults);
                    (coord.retirement_backlog(), peak)
                })
                .collect();
            (*entry, peaks)
        })
        .collect()
}

fn spread(peaks: &[(usize, usize)]) -> usize {
    let most = peaks.iter().map(|(_, peak)| *peak).max().unwrap();
    let least = peaks.iter().map(|(_, peak)| *peak).min().unwrap();
    most - least
}

#[test]
fn the_open_s_peak_does_not_grow_with_the_backlog() {
    for (entry, peaks) in open_peaks(CoordinatorFaults::default()) {
        eprintln!("MEASURED open peak, {entry:?}: (backlog, bytes) {peaks:?}");
        assert!(
            spread(&peaks) <= OPEN_BOUND,
            "{entry:?}: peaks {peaks:?} differ by more than {OPEN_BOUND} B"
        );
    }
    // What the open keeps: the current boot's recorded sessions, exactly, and nothing else.
    for (epoch, disk) in volumes() {
        for entry in ENTRIES {
            let (coord, _) = measured_open(disk, entry, CoordinatorFaults::default());
            let current = match entry {
                Entry::StartBoot => 0,
                _ => MAX_SESSIONS,
            };
            assert_eq!(
                coord.session_vectors(),
                [
                    ("sessions", 0, 0),
                    ("durable", current, current),
                    ("ended", 0, 0)
                ],
                "{entry:?} at epoch {epoch}"
            );
        }
    }
}

#[test]
fn negative_control_loading_every_record_makes_the_open_s_peak_grow() {
    let faults = CoordinatorFaults {
        load_every_outcome_record: true,
        ..CoordinatorFaults::default()
    };
    for (entry, peaks) in open_peaks(faults) {
        eprintln!("MEASURED open peak under the control, {entry:?}: (backlog, bytes) {peaks:?}");
        assert!(
            spread(&peaks) > OPEN_BOUND,
            "the control must fail the bound: {entry:?} {peaks:?}"
        );
    }
}

/// Every session vector within its bound, in length and capacity: the admitted sessions and
/// the durable set at most `MAX_SESSIONS`, the ended set at most twice that.
fn assert_within_bounds(coord: &Coord<Ram>, context: &str) {
    for (name, len, capacity) in coord.session_vectors() {
        let bound = if name == "ended" {
            2 * MAX_SESSIONS
        } else {
            MAX_SESSIONS
        };
        assert!(
            len <= capacity && capacity <= bound,
            "{context}: {name} holds {len} in {capacity}, bound {bound}"
        );
    }
}

#[test]
fn session_vectors_stay_within_their_bounds_in_length_and_capacity() {
    let (_, disk) = &volumes()[0];
    // Boot 3 on a volume whose boot 2 recorded 1,024 sessions.
    let volume = Volume::mount_with_cache(disk.clone(), MountOptions::default(), 0).unwrap();
    let mut coord =
        Coordinator::start_boot(volume, ServiceNames, CoordinatorOptions::default()).unwrap();
    assert_eq!(coord.boot_epoch(), 3);
    assert_within_bounds(&coord, "opened");
    // 1,024 new sessions recorded, then every previous-boot session ended (earlier-boot ends,
    // read from the volume), then every new one ended.
    record_sessions(&mut coord, 1, MAX_SESSIONS as u64);
    assert_within_bounds(&coord, "1,024 recorded");
    assert_eq!(
        coord.session_vectors()[1],
        ("durable", MAX_SESSIONS, MAX_SESSIONS)
    );
    for n in 1..=MAX_SESSIONS as u64 {
        coord.end_session(SessionId::new(2, n)).unwrap();
        assert_within_bounds(&coord, "previous boot ending");
    }
    for n in 1..=MAX_SESSIONS as u64 {
        coord.end_session(SessionId::new(3, n)).unwrap();
        assert_within_bounds(&coord, "this boot ending");
    }
    assert_eq!(coord.session_vectors()[2].1, 2 * MAX_SESSIONS);
    // Retirement half-way, then sessions again: the vectors shrink, and grow back within
    // their bounds.
    for _ in 0..16 {
        coord.run_once().unwrap();
        coord.take_released();
        assert_within_bounds(&coord, "retiring");
    }
    while coord.housekeeping_pending() {
        coord.run_once().unwrap();
        coord.take_released();
        assert_within_bounds(&coord, "retiring");
    }
    assert_eq!(
        coord.session_vectors(),
        [("sessions", 0, 0), ("durable", 0, 0), ("ended", 0, 0)]
    );
    record_sessions(&mut coord, 5000, 300);
    assert_within_bounds(&coord, "300 more");
    for n in 5000..5300 {
        coord.end_session(SessionId::new(3, n)).unwrap();
    }
    while coord.housekeeping_pending() {
        coord.run_once().unwrap();
        assert_within_bounds(&coord, "retiring the 300");
    }
    record_sessions(&mut coord, 6000, MAX_SESSIONS as u64);
    assert_within_bounds(&coord, "1,024 after shrinking");
}

/// A volume that refuses to open with its one impossible record last in key order (epoch
/// E + 1), so the open and the report both read every record.
fn refused_volume(disk: &Ram) -> Ram {
    let mut volume = Volume::mount(disk.clone(), MountOptions::default()).unwrap();
    let epoch = volume.volume_record().boot_epoch;
    let generation = volume.generation();
    let value = Outcome {
        sequence: 1,
        tag: RequestTag(1),
        status: STATUS_OK,
        result: Vec::new(),
        generation,
    }
    .encode()
    .unwrap();
    volume
        .commit(|tx| {
            let parts = tx.parts();
            parts.security.insert(
                parts.store,
                parts.space,
                parts.generation,
                &outcome_key(&SessionId::new(epoch + 1, 1)),
                &value,
            )?;
            Ok(())
        })
        .unwrap();
    volume.into_device()
}

#[test]
fn the_outcome_report_s_peak_does_not_grow_with_the_records() {
    // The pass itself, on a volume mounted with no page cache.
    let mut peaks = Vec::new();
    for (_, disk) in &volumes()[1..] {
        let mut volume =
            Volume::mount_with_cache(refused_volume(disk), MountOptions::default(), 0).unwrap();
        let (report, heap) = measure(|| inspect_outcome_records(&mut volume).unwrap());
        assert!(report.first_problem.is_some());
        peaks.push((report.records as usize, heap.peak));
    }
    eprintln!("MEASURED report pass peak, no cache: (records, bytes) {peaks:?}");
    assert!(spread(&peaks) <= OPEN_BOUND, "{peaks:?}");
}

#[test]
fn recovery_inspection_after_an_open_refusal_does_not_grow_with_the_records() {
    // Through the service: the open refused, the inspection opened (#546's code, unchanged),
    // then its outcome report measured. The inspection's page cache is a fixed budget (4 MiB
    // of pages, and its index), which the pass fills with what it reads: the page bytes it
    // gained are taken off the peak, and the index they need is allowed at the service's pinned
    // bound a page. Nothing else may grow with the records.
    let mut measured = Vec::new();
    for (_, disk) in &volumes()[1..] {
        let mut service = SlateService::start(refused_volume(disk), None, NoAliases);
        assert!(!service.is_serving());
        assert!(matches!(
            service.take_notices().as_slice(),
            [Notice::OpenFailed(_)]
        ));
        let mut inspection = service.into_recovery_inspection().unwrap().unwrap();
        let before = inspection.cache_stats().resident_bytes;
        let (report, heap) = measure(|| inspection.outcome_report().unwrap());
        assert!(report.first_problem.is_some());
        let gained = inspection.cache_stats().peak_bytes - before;
        let index = gained / PAGE_SIZE * CACHE_INDEX_BYTES_PER_PAGE;
        let beside_cache = heap
            .peak
            .checked_sub(gained)
            .expect("the peak holds the pages the cache gained");
        measured.push((
            report.records as usize,
            heap.peak,
            gained,
            index,
            beside_cache,
        ));
    }
    eprintln!(
        "MEASURED inspection report peak through the service: (records, peak bytes, cache page \
         bytes gained, index allowance for them, peak less the pages) {measured:?}"
    );
    let (small, large) = (measured[0], measured[1]);
    assert!(
        large.4 <= small.4 + large.3 + OPEN_BOUND,
        "peak beside the cache's pages grew: {measured:?}"
    );
}
