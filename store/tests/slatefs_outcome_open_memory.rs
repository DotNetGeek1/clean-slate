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

use std::collections::BTreeMap;
use std::sync::OnceLock;

use clean_slate_native_abi::storage_v2::{
    V2Completion, V2Header, V2Op, V2Status, V2_MAX_SLICE_BYTES,
};
use clean_slate_store::slatefs::{
    commit_objects, inspect_outcome_records, outcome_key, Coordinator, CoordinatorFaults,
    CoordinatorOptions, DatasetClass, MountOptions, ObjectKind, Outcome, RequestTag, Scope,
    SessionId, Volume, MAX_SESSIONS, PAGE_SIZE, SESSION_ID_BYTES, STATUS_OK,
};
use clean_slate_store::slatefs_service::{
    Attested, CapabilityScopes, NoAliases, Notice, ServiceNames, SlateService, V2Request,
    CACHE_INDEX_BYTES_PER_PAGE, SESSION_TABLE_BYTES_PER_SESSION,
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
    // What the open keeps: a writable coordinator, the current boot's recorded sessions in
    // room reserved at the bound and the ended sessions' room at twice it; a read-only one,
    // which admits and ends nothing, no room at all (review L3); nothing else.
    for (epoch, disk) in volumes() {
        for entry in ENTRIES {
            let (coord, _) = measured_open(disk, entry, CoordinatorFaults::default());
            let expected = match entry {
                Entry::StartBoot => [
                    ("sessions", 0, 0),
                    ("durable", 0, MAX_SESSIONS),
                    ("ended", 0, 2 * MAX_SESSIONS),
                ],
                Entry::Resume => [
                    ("sessions", 0, 0),
                    ("durable", MAX_SESSIONS, MAX_SESSIONS),
                    ("ended", 0, 2 * MAX_SESSIONS),
                ],
                Entry::ReadOnly => [("sessions", 0, 0), ("durable", 0, 0), ("ended", 0, 0)],
            };
            assert_eq!(
                coord.session_vectors(),
                expected,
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

/// Every session vector within its bound: the admitted sessions at most `MAX_SESSIONS` in
/// length and capacity; the durable and ended sets exactly their reserved room
/// (`MAX_SESSIONS` and twice it), never regrown or shrunk, holding at most that.
fn assert_within_bounds(coord: &Coord<Ram>, context: &str) {
    for (name, len, capacity) in coord.session_vectors() {
        let (bound, fixed) = match name {
            "ended" => (2 * MAX_SESSIONS, true),
            "durable" => (MAX_SESSIONS, true),
            _ => (MAX_SESSIONS, false),
        };
        assert!(
            len <= capacity && capacity <= bound && (!fixed || capacity == bound),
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
    // Retirement half-way, then sessions again: the admitted sessions shrink and grow back
    // within their bound; the two sets keep their room.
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
        [
            ("sessions", 0, 0),
            ("durable", 0, MAX_SESSIONS),
            ("ended", 0, 2 * MAX_SESSIONS)
        ]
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

struct Scopes(BTreeMap<u64, Scope>);

impl CapabilityScopes for Scopes {
    fn scope(&mut self, capability: u64, _: u64, _: u64, _: u64) -> Option<Scope> {
        self.0.get(&capability).copied()
    }
}

const CAP: u64 = 0x718_0003;

/// The session structures at `MAX_SESSIONS` sessions, through the service, stay within the
/// service's `session_tables` line (`MAX_SESSIONS * SESSION_TABLE_BYTES_PER_SESSION`). Counted:
/// the coordinator's two reserved sets (their whole room, from the open), plus what 1,024
/// sessions each recording a create, and then all ending, add to what the service holds,
/// counting the highest point, less the page bytes the cache gained and the cache's index for
/// them at the service's pinned bound a page (the cache has its own budget lines).
#[test]
fn session_structures_at_max_sessions_fit_the_session_tables_line() {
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
    let scopes = Scopes(BTreeMap::from([(
        CAP,
        Scope::folder(home.dataset, home.id, home.epoch),
    )]));
    let mut service = SlateService::start(volume.into_device(), None, scopes);
    assert!(service.is_serving());
    let reserved: usize = service
        .coordinator()
        .unwrap()
        .session_vectors()
        .iter()
        .filter(|(name, _, _)| *name != "sessions")
        .map(|(_, _, capacity)| capacity * SESSION_ID_BYTES)
        .sum();
    assert_eq!(
        reserved,
        3 * MAX_SESSIONS * SESSION_ID_BYTES,
        "16 KiB and 32 KiB"
    );
    let resident = |service: &SlateService<Ram, Scopes>| {
        service
            .coordinator()
            .unwrap()
            .volume()
            .cache_stats()
            .resident_bytes as isize
    };
    let beside_cache = |kept: isize, gained: isize| {
        kept - gained - gained.max(0) / PAGE_SIZE as isize * CACHE_INDEX_BYTES_PER_PAGE as isize
    };
    let mut out = vec![0u8; V2_MAX_SLICE_BYTES];
    let before = resident(&service);
    let ((), recorded) = measure(|| {
        for session in 1..=MAX_SESSIONS as u64 {
            let name = format!("s{session}");
            let header = V2Header {
                sequence: 1,
                object_id: home.id,
                epoch: home.epoch,
                input_len: name.len() as u64,
                ..V2Header::new(V2Op::CreateFile)
            };
            let attested = Attested {
                holder: session,
                session,
                capability: CAP,
                rights: 0,
                capacity: V2_MAX_SLICE_BYTES as u64,
                epoch: 0,
            };
            let written = service.serve(&V2Request { header, attested }, name.as_bytes(), &mut out);
            let status = V2Completion::decode(&out[..written]).unwrap().status;
            assert_eq!(status, V2Status::Ok);
        }
    });
    let after_recorded = resident(&service);
    assert_eq!(
        service.coordinator().unwrap().sessions_counted(),
        MAX_SESSIONS
    );
    let ((), ended) = measure(|| {
        for session in 1..=MAX_SESSIONS as u64 {
            service.session_ended(session, session);
        }
    });
    let after_ended = resident(&service);
    assert_eq!(service.ended_sessions(), (MAX_SESSIONS, 0));
    let at_recorded = beside_cache(recorded.kept, after_recorded - before);
    let at_ended = beside_cache(recorded.kept + ended.kept, after_ended - before);
    let total = reserved as isize + at_recorded.max(at_ended);
    let line = (MAX_SESSIONS * SESSION_TABLE_BYTES_PER_SESSION) as isize;
    eprintln!(
        "MEASURED session structures at {MAX_SESSIONS} sessions: {reserved} B reserved + \
         {at_recorded} B with all recorded, {at_ended} B with all ended (beside the cache) = \
         {total} B of the {line} B session_tables line"
    );
    assert!(total <= line, "{total} B > {line} B");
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
