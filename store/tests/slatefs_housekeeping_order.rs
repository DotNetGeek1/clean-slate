// SlateFS #747 and #742: the order of work inside housekeeping.
//
// #747: after a reboot, cleanup frees what is already fenced beside fencing the earlier boot's
// temporaries, instead of fencing all of them first, so on a full volume the work pays for
// itself. #742: retirement and orphan cleanup take turns while both have work. The scheduled
// steps of the storage service, and how long a session end waits for its acknowledgement, are
// in `slatefs_service_fair_maintenance.rs`.
//
// The negative controls are `abandon_before_freeing` and `retire_before_cleanup`, the orders
// before. Plain and encrypted: `slatefs_housekeeping_order_encrypted.rs` `include!`s this file
// (hence `//`, not `//!`).

mod slatefs_testkit;

use std::collections::BTreeMap;

use clean_slate_block::fault_device::{
    sampled_plans, CrashStep, FaultConfig, FaultDevice, SplitMix64 as Rng,
};
use clean_slate_store::slatefs::{
    check_orphan_records, check_volume_namespace, commit_objects, format, reclaim_orphans, Begun,
    Completion, Coordinator, CoordinatorFaults, CoordinatorOptions, DatasetClass, Disposition,
    Features, MountOptions, Mutation, NameCheck, ObjectError, ObjectFaults, ObjectKind, Orphan,
    OrphanKind, RequestTag, ResultObject, Scope, SessionId, Volume, HOUSEKEEPING_FAILURE_BOUND,
    INCOMPAT_ORPHAN_RECORDS, INCOMPAT_OUTCOME_RECORDS, MAX_IO_BYTES, MAX_SESSIONS, MAX_TEMPORARIES,
    OBJECT_ID_BASE, ORPHAN_BATCH, PAGE_SIZE, STATUS_OK,
};
use slatefs_testkit::{check_scrub, Disk};

/// 64 MiB.
const BIG: Disk = Disk::new(512, 512, 16_384);
/// 4 MiB, for the power cuts and the turns.
const SMALL: Disk = Disk::new(512, 512, 1_024);
/// The dataset every volume here creates first.
const A: u64 = OBJECT_ID_BASE + 1;
/// The session that fills volumes.
const FILLER: u64 = 2;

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

/// The order as built.
fn built() -> CoordinatorFaults {
    CoordinatorFaults::default()
}

/// The order inside cleanup before #747.
fn before_747() -> CoordinatorFaults {
    CoordinatorFaults {
        abandon_before_freeing: true,
        ..CoordinatorFaults::default()
    }
}

/// The order inside housekeeping before #742.
fn before_742() -> CoordinatorFaults {
    CoordinatorFaults {
        retire_before_cleanup: true,
        ..CoordinatorFaults::default()
    }
}

/// The rule for client commits before #723: volumes filled further.
fn before_723() -> CoordinatorFaults {
    CoordinatorFaults {
        no_delete_only_pages: true,
        ..CoordinatorFaults::default()
    }
}

fn status(completion: &Completion) -> Result<u16, ObjectError> {
    match &completion.disposition {
        Disposition::Durable(outcome) => Ok(outcome.status),
        Disposition::Refused(error) => Err(*error),
        Disposition::Unknown => panic!("unknown outcome"),
    }
}

fn is_ok(completion: &Completion) -> bool {
    status(completion) == Ok(STATUS_OK)
}

/// Refused for space: recorded `NoSpace`, or refused unrecorded with `NoSpace`.
fn is_no_space(completion: &Completion) -> bool {
    matches!(status(completion), Ok(s) if s == ObjectError::NoSpace.status())
        || status(completion) == Err(ObjectError::NoSpace)
}

fn object(completion: &Completion) -> (u64, u64) {
    match &completion.disposition {
        Disposition::Durable(outcome) if outcome.status == STATUS_OK => {
            let object = ResultObject::decode(&outcome.result).unwrap();
            (object.id, object.epoch)
        }
        other => panic!("{other:?}"),
    }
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

fn remove(name: &str) -> Mutation {
    Mutation::Remove {
        scope: Scope::dataset(A),
        folder: A,
        name: name.as_bytes().to_vec(),
        expected_revision: None,
    }
}

fn write(file: (u64, u64), offset: u64, bytes: usize) -> Mutation {
    Mutation::Write {
        scope: Scope::dataset(A),
        file: file.0,
        epoch: file.1,
        offset,
        data: vec![7; bytes],
        expected_revision: None,
    }
}

fn temporary() -> Mutation {
    Mutation::CreateTemporary {
        scope: Scope::dataset(A),
        folder: A,
    }
}

struct Harness {
    coord: Coord,
    /// The latest sequence each session used.
    sequences: BTreeMap<SessionId, u64>,
}

impl Harness {
    fn new(coord: Coord) -> Self {
        Self {
            coord,
            sequences: BTreeMap::new(),
        }
    }

    fn session(&self, number: u64) -> SessionId {
        SessionId::new(self.coord.boot_epoch(), number)
    }

    /// One request per entry, all queued, then one `run`. Each session may appear once.
    fn group(&mut self, requests: Vec<(u64, Vec<Mutation>)>) -> Vec<Completion> {
        for (session, mutations) in requests {
            let session = self.session(session);
            let latest = match self.sequences.get(&session) {
                Some(latest) => *latest,
                None => self.coord.admit(session).unwrap(),
            };
            self.sequences.insert(session, latest);
            let tag = RequestTag::default();
            let Begun::Operation(operation) = self.coord.begin(session, latest + 1, tag).unwrap()
            else {
                panic!("duplicate");
            };
            for mutation in mutations {
                self.coord.stage(operation, mutation).unwrap();
            }
            self.coord.commit(operation).unwrap();
        }
        let done = self.coord.run().unwrap();
        for completion in &done {
            if matches!(completion.disposition, Disposition::Durable(_)) {
                self.sequences
                    .insert(completion.session, completion.sequence);
            }
        }
        done
    }

    /// One request of one mutation, in a group commit of its own.
    fn one(&mut self, session: u64, mutation: Mutation) -> Completion {
        let mut done = self.group(vec![(session, vec![mutation])]);
        assert_eq!(done.len(), 1);
        done.remove(0)
    }

    /// Gives each of `sessions` 16 empty temporaries, one after another (their records then
    /// lie together) or in turn, one each at a time (every session's are spread).
    fn temporaries(&mut self, sessions: std::ops::Range<u64>, spread: bool) {
        let numbers: Vec<u64> = sessions.collect();
        let (each, rounds, together) = if spread {
            (1, MAX_TEMPORARIES, 32)
        } else {
            (8, MAX_TEMPORARIES / 8, 1)
        };
        for group in numbers.chunks(if spread { numbers.len() } else { 1 }) {
            for _ in 0..rounds {
                for some in group.chunks(together) {
                    let requests = some
                        .iter()
                        .map(|session| (*session, vec![temporary(); each]))
                        .collect();
                    assert!(self.group(requests).iter().all(is_ok));
                }
            }
        }
    }

    /// A file of `pages` pages; above 64 its removal leaves them for cleanup to free.
    fn file(&mut self, name: &str, pages: usize) {
        let file = object(&self.one(FILLER, create(name)));
        self.write_pages(FILLER, file, pages);
    }

    fn write_pages(&mut self, session: u64, file: (u64, u64), pages: usize) {
        let bytes = pages * PAGE_SIZE;
        for offset in (0..bytes).step_by(MAX_IO_BYTES) {
            let some = MAX_IO_BYTES.min(bytes - offset);
            assert!(is_ok(&self.one(session, write(file, offset as u64, some))));
        }
    }

    /// Writes 64 KiB at a time to a new file, then makes empty files, each until refused.
    fn fill(&mut self) {
        let boot = self.coord.boot_epoch();
        let filler = object(&self.one(FILLER, create(&format!("filler{boot}"))));
        let mut length = 0;
        loop {
            let wrote = self.one(FILLER, write(filler, length, MAX_IO_BYTES));
            if !is_ok(&wrote) {
                assert!(is_no_space(&wrote), "{wrote:?}");
                break;
            }
            length += MAX_IO_BYTES as u64;
        }
        for n in 0.. {
            assert!(n < 20_000, "creates never refused");
            let made = self.one(FILLER, create(&format!("c{boot}-{n}")));
            if !is_ok(&made) {
                assert!(is_no_space(&made), "{made:?}");
                break;
            }
        }
    }

    /// S = free + retired, less twice the live floor: what the planner lets a commit that
    /// lowers S spend.
    fn spare(&self) -> i64 {
        let allocator = self.coord.volume().allocator();
        let counters = allocator.counters();
        (counters.free + counters.retired) as i64 - 2 * allocator.commit_floor() as i64
    }

    /// Orphan records of each kind: unlinked (fenced) and temporary.
    fn orphans(&mut self) -> (usize, usize) {
        count(&check_orphan_records(self.coord.volume_mut()).unwrap())
    }

    /// Idle steps until housekeeping has nothing left, or reports why it stopped.
    fn housekeep(&mut self) -> Housekeeping {
        let mut done = Housekeeping {
            steps: 0,
            lowest: self.spare(),
            stopped: None,
        };
        while self.coord.housekeeping_pending() && done.stopped.is_none() {
            assert!(self.coord.run_once().unwrap().is_empty());
            assert_eq!(self.coord.cleanup_error(), None);
            assert!(!self.coord.is_poisoned());
            assert_eq!(self.coord.housekeeping_failed(), None);
            done.steps += 1;
            done.lowest = done.lowest.min(self.spare());
            done.stopped = self.coord.housekeeping_blocked();
            assert!(done.steps < 20_000, "housekeeping does not finish");
        }
        done
    }

    fn image(&self) -> Image {
        Image {
            disk: match self.coord.volume().allocator().page_count() {
                pages if pages == BIG.pages => BIG,
                _ => SMALL,
            },
            bytes: self.coord.volume().device().durable_image(),
            epoch: self.coord.boot_epoch(),
        }
    }

    fn check(self) {
        check(&mut self.coord.into_parts().0);
    }
}

fn count(orphans: &[Orphan]) -> (usize, usize) {
    let unlinked = |orphan: &&Orphan| orphan.kind == OrphanKind::Unlinked;
    let fenced = orphans.iter().filter(unlinked).count();
    (fenced, orphans.len() - fenced)
}

/// The namespace check and the scrub.
fn check(volume: &mut Volume<FaultDevice>) {
    let findings = check_volume_namespace(volume).unwrap().findings;
    assert!(findings.is_empty(), "{findings:?}");
    check_scrub(volume).unwrap();
}

/// What a run of idle steps did.
#[derive(Clone, Copy, Debug)]
struct Housekeeping {
    steps: usize,
    /// The lowest [`Harness::spare`] on the way.
    lowest: i64,
    /// Why housekeeping stopped with work left, if it did.
    stopped: Option<ObjectError>,
}

/// A volume on the device, and the boot it was written in.
struct Image {
    disk: Disk,
    bytes: Vec<u8>,
    epoch: u64,
}

impl Image {
    fn mount(&self) -> Volume<FaultDevice> {
        let device = self.disk.device_from_image(&self.bytes);
        slatefs_testkit::mount(device, MountOptions::default()).unwrap()
    }

    /// The next boot.
    fn reboot(&self, faults: CoordinatorFaults) -> Harness {
        let options = CoordinatorOptions::default();
        let coord = Coordinator::start_boot_with_faults(self.mount(), Nfc, options, faults);
        Harness::new(coord.unwrap())
    }

    /// The same boot again (a restart of the service), on `device`.
    fn resume_on(&self, device: FaultDevice) -> Harness {
        let volume = slatefs_testkit::mount(device, MountOptions::default()).unwrap();
        let options = CoordinatorOptions::default();
        Harness::new(Coordinator::resume(volume, Nfc, options, self.epoch).unwrap())
    }
}

/// A started boot on a fresh volume with dataset A.
fn booted(disk: &Disk, faults: CoordinatorFaults) -> Harness {
    let device = disk.device(FaultConfig::default());
    let mut request = disk.format_request();
    request.features = Features {
        incompatible: INCOMPAT_OUTCOME_RECORDS
            | INCOMPAT_ORPHAN_RECORDS
            | slatefs_testkit::mode_features().incompatible,
        ..Features::default()
    };
    // A clone shares the device's image: format writes through it.
    format(&mut device.clone(), &request).unwrap();
    let volume = slatefs_testkit::mount(device, MountOptions::default()).unwrap();
    let options = CoordinatorOptions::default();
    let coord = Coordinator::start_boot_with_faults(volume, Nfc, options, faults).unwrap();
    let mut h = Harness::new(coord);
    let class = DatasetClass::User;
    let dataset = h.one(1, Mutation::CreateDataset { class, owner: 1 });
    assert_eq!(object(&dataset).0, A);
    h
}

/// A full 64 MiB volume with `sessions` sessions of 16 empty temporaries each, cut off;
/// `large` files of 70 pages and one of 64 lie on it too.
fn cut_off(sessions: u64, spread: bool, filled_by: CoordinatorFaults, large: usize) -> Image {
    let mut h = booted(&BIG, filled_by);
    for n in 0..large {
        h.file(&format!("big{n}"), 70);
    }
    h.file("room", 64);
    h.temporaries(1..sessions + 1, spread);
    h.fill();
    h.image()
}

// ---------------------------------------------------------------------------------------
// #747: after a reboot on a full volume.
// ---------------------------------------------------------------------------------------

/// Up to 1,024 sessions of 16 temporaries each, the most there can be, cut off on a full 64 MiB
/// volume: after a reboot housekeeping alone cleans them all up, two idle steps a session, and
/// S never falls more than a few pages below where it started. With the order before, the
/// volumes whose sessions made their temporaries in turn run out of space with thousands of
/// them left; one stuck like that is cleaned up in the next boot. One of them is also cleaned
/// up without a coordinator.
#[test]
fn a_full_volume_cleans_up_after_a_reboot_however_many_sessions_were_cut_off() {
    let cases = [
        (800, true, before_723()),
        (MAX_SESSIONS as u64, true, built()),
        (MAX_SESSIONS as u64, false, before_723()),
    ];
    let run = |(sessions, spread, filled_by): (u64, bool, CoordinatorFaults)| {
        let image = cut_off(sessions, spread, filled_by, 0);
        let left = sessions as usize * MAX_TEMPORARIES;
        let label = format!("{sessions} sessions, spread {spread}");

        let mut h = image.reboot(built());
        assert_eq!(h.orphans(), (0, left));
        let start = h.spare();
        let done = h.housekeep();
        eprintln!("{label} (MEASURED): spare {start}, {done:?}");
        assert_eq!(done.stopped, None, "{label}");
        assert_eq!(done.steps, 2 * sessions as usize, "{label}");
        assert!(done.lowest >= start - 8, "{label}: {done:?} from {start}");
        assert_eq!(h.orphans(), (0, 0));
        h.check();
        if !spread {
            // The order before may just finish here (it stopped or was a page from it).
            return;
        }

        let mut h = image.reboot(before_747());
        let done = h.housekeep();
        let orphans = h.orphans();
        eprintln!("    the order before: {done:?}, (fenced, temporary) left {orphans:?}");
        assert_eq!(done.stopped, Some(ObjectError::NoSpace), "{label}");
        assert!(orphans.0 > 0 && orphans.1 > 0);

        let mut h = h.image().reboot(built());
        let start = h.spare();
        let done = h.housekeep();
        eprintln!("    then the next boot: spare {start}, {done:?}");
        assert_eq!(done.stopped, None, "{label}, stuck before");
        assert_eq!(h.orphans(), (0, 0));
        h.check();

        if sessions == 800 {
            let mut volume = image.mount();
            let mut batches = 0;
            while reclaim_orphans(&mut volume, &Nfc, u64::MAX).unwrap().0.more {
                batches += 1;
                assert!(batches <= 2 * sessions);
            }
            assert_eq!(check_orphan_records(&mut volume).unwrap(), []);
            check(&mut volume);
        }
    };
    std::thread::scope(|scope| {
        for case in cases {
            scope.spawn(move || run(case));
        }
    });
}

/// After such a reboot 48 sessions of the new boot make 16 temporaries each, on a volume filled
/// again to where writes stop. They end one by one while cleanup goes on, and 20 large files
/// are deleted near its end, which only the pages for deletes (#723) let through: none is
/// refused, every end is released, and housekeeping finishes. With the order before, some of
/// them are refused on the way, and housekeeping stops.
#[test]
fn sessions_end_and_large_files_are_deleted_while_a_full_volume_is_cleaned_up() {
    const SESSIONS: u64 = MAX_SESSIONS as u64;
    let image = cut_off(SESSIONS, true, built(), 20);
    let mut refusals = Vec::new();
    for (label, faults) in [("as built", built()), ("fencing first", before_747())] {
        let mut h = image.reboot(faults);
        assert!(is_ok(&h.one(FILLER, remove("room"))));
        for session in 101..149 {
            h.temporaries(session..session + 1, false);
        }
        h.fill();
        let start = h.spare();
        let (mut ends, mut deletes) = (0, 0);
        let (mut waiting, mut lowest) = (101..149, start);
        let mut next = waiting.next();
        let mut stopped = 0;
        for step in 1..2 * SESSIONS as usize {
            h.coord.run_once().unwrap();
            stopped += usize::from(h.coord.housekeeping_blocked().is_some());
            if let (0, Some(number)) = (step % 25, next) {
                let session = h.session(number);
                match h.coord.end_session(session) {
                    Ok(()) => next = waiting.next(),
                    Err(error) => {
                        assert_eq!(error, ObjectError::NoSpace);
                        ends += 1;
                    }
                }
            }
            if step >= 1_000 && step % 5 == 0 && (step - 1_000) / 5 < 20 {
                let name = format!("big{}", (step - 1_000) / 5);
                let done = h.one(200 + step as u64, remove(&name));
                deletes += usize::from(!is_ok(&done));
                assert!(is_ok(&done) || is_no_space(&done), "{done:?}");
            }
            lowest = lowest.min(h.spare());
        }
        eprintln!(
            "{label}: spare {start}, lowest {lowest}; refused: {ends} ends, {deletes} large \
             deletes, {stopped} housekeeping steps (MEASURED)"
        );
        refusals.push((ends, deletes, stopped));
        if faults == built() {
            assert_eq!(next, None);
            assert_eq!(h.housekeep().stopped, None);
            assert_eq!(h.coord.take_released().len(), 48);
            assert_eq!(h.orphans(), (0, 0));
            h.check();
        }
    }
    assert_eq!(refusals[0], (0, 0, 0));
    let (ends, deletes, stopped) = refusals[1];
    assert!(ends + deletes > 0 && stopped > 0, "{refusals:?}");
}

/// The batch sizes cleanup tries, in its order: orphans and pages.
const SIZES: [(usize, u64); 3] = [(ORPHAN_BATCH, 64), (4, 16), (1, 1)];

/// What a batch may not do, from the orphan records before and after it: free anything of an
/// object it fences. A temporary it takes becomes a fenced record with nothing freed; whatever
/// it finishes was fenced before.
fn freed_what_it_fenced(before: &[Orphan], after: &[Orphan]) -> bool {
    before
        .iter()
        .filter(|orphan| orphan.kind == OrphanKind::Temporary)
        .any(|temporary| {
            !after.iter().any(|now| {
                (now.dataset, now.object, now.epoch)
                    == (temporary.dataset, temporary.object, temporary.epoch)
                    && now.cursor == 0
            })
        })
}

/// Twenty large unlinked files wait ahead of 210 temporaries of cut-off sessions, 50 of them
/// with pages. At each batch size neither holds the other back: while both wait every batch
/// frees all the pages it may, and fences half its number of temporaries (the smallest, of one,
/// only frees); no batch frees anything of what it fences. The controls: fencing first frees
/// nothing until every temporary is fenced, and freeing in the fencing commit is seen.
#[test]
fn batches_free_and_fence_side_by_side_and_never_free_what_they_fence() {
    let mut h = booted(&Disk::new(512, 512, 8_192), built());
    for n in 0..20 {
        h.file(&format!("big{n}"), 70);
    }
    h.temporaries(101..111, false);
    for session in 111..161 {
        let made = object(&h.one(session, temporary()));
        h.write_pages(session, made, 3);
    }
    for n in 0..20 {
        assert!(is_ok(&h.one(FILLER, remove(&format!("big{n}")))));
    }
    let bytes = h.coord.volume().device().durable_image();
    let mount = || {
        let device = Disk::new(512, 512, 8_192).device_from_image(&bytes);
        slatefs_testkit::mount(device, MountOptions::default()).unwrap()
    };
    let batch = |volume: &mut Volume<FaultDevice>, (orphans, pages), faults: ObjectFaults| {
        let before = check_orphan_records(volume).unwrap();
        let (done, _) = commit_objects(volume, &Nfc, |w| {
            w.inject_faults(faults);
            w.reclaim_orphans(u64::MAX, orphans, pages)
        })
        .unwrap();
        let after = check_orphan_records(volume).unwrap();
        (count(&before), done, freed_what_it_fenced(&before, &after))
    };
    for (orphans, pages) in SIZES {
        let mut volume = mount();
        let mut batches = 0;
        loop {
            let ((fenced, temporary), done, early) =
                batch(&mut volume, (orphans, pages), ObjectFaults::default());
            assert!(!early, "batch {batches} of {orphans}");
            let share = (orphans / 2).max(orphans.saturating_sub(fenced));
            assert_eq!(done.abandoned, share.min(temporary) as u64);
            // The files left are empty or of three pages: a whole batch of them is finished.
            if temporary == 0 && batches > 1_400 / pages && orphans > 1 {
                assert_eq!(done.finished, orphans.min(fenced) as u64);
            }
            // Twenty files of 70 pages lie ahead of everything else, and go first.
            if batches < 1_400 / pages {
                assert_eq!(done.freed_pages, pages, "batch {batches} of {orphans}");
            }
            batches += 1;
            if !done.more {
                break;
            }
        }
        eprintln!("batches of {orphans} orphans and {pages} pages: {batches}");
        assert_eq!(check_orphan_records(&mut volume).unwrap(), []);
        check(&mut volume);
    }

    let mut volume = mount();
    for _ in 0..210 / ORPHAN_BATCH {
        let faults = ObjectFaults {
            abandon_before_freeing: true,
            ..ObjectFaults::default()
        };
        let (_, done, _) = batch(&mut volume, SIZES[0], faults);
        assert_eq!((done.abandoned, done.freed_pages), (16, 0), "the control");
    }
    let faults = ObjectFaults {
        free_with_abandonment: true,
        ..ObjectFaults::default()
    };
    let mut seen = false;
    let mut volume = mount();
    while !check_orphan_records(&mut volume).unwrap().is_empty() {
        seen |= batch(&mut volume, SIZES[0], faults).2;
    }
    assert!(seen, "the control freed nothing early");
}

// ---------------------------------------------------------------------------------------
// Power cuts.
// ---------------------------------------------------------------------------------------

/// Three cut-off sessions' temporaries, some with pages, and an unlinked large file on a full
/// 4 MiB volume, cleaned up after the reboot with the power cut at every device operation. What
/// is on the disk is always what one of the batches published. A restart of the service in the
/// same boot, and the next boot, each find a consistent volume where nobody reaches a temporary,
/// and finish the cleanup.
#[test]
fn a_power_cut_anywhere_in_the_cleanup_after_a_reboot_leaves_a_volume_that_finishes_it() {
    let mut h = booted(&SMALL, built());
    h.file("big", 70);
    let mut handles = Vec::new();
    for session in 101..104 {
        for pages in 0..MAX_TEMPORARIES {
            let made = object(&h.one(session, temporary()));
            h.write_pages(session, made, usize::from(pages % 4 == 0));
            handles.push(made);
        }
    }
    h.fill();
    assert!(is_ok(&h.one(FILLER, remove("big"))));
    let h = h.image().reboot(built());
    let image = h.image();
    drop(h);

    // Every generation the cleanup publishes, with its orphan records.
    let device = SMALL.device_from_image(&image.bytes);
    let mut h = image.resume_on(device.clone());
    let start = device.log().len();
    let mut published = BTreeMap::new();
    loop {
        let orphans = check_orphan_records(h.coord.volume_mut()).unwrap();
        published.insert(h.coord.volume().generation(), orphans);
        if !h.coord.housekeeping_pending() {
            break;
        }
        h.coord.run_once().unwrap();
        assert_eq!(h.coord.housekeeping_blocked(), None);
    }
    let end = device.log().len();
    assert_eq!(h.orphans(), (0, 0));
    let batches: Vec<_> = published.values().zip(published.values().skip(1)).collect();
    let did_both = batches.iter().filter(|(before, after)| {
        assert!(!freed_what_it_fenced(before, after));
        count(after).1 < count(before).1 && after.len() < before.len()
    });
    assert!(did_both.count() >= 3, "no batches fenced and freed");

    let cut = |at: usize| {
        let mut cases = 0;
        let device = SMALL.device_from_image_with(&image.bytes, FaultConfig::power_loss_at_op(at));
        let mut h = image.resume_on(device.clone());
        while h.coord.housekeeping_pending() && h.coord.run_once().is_ok() {}
        assert!(device.is_powered_off(), "op {at}");
        let pending = device.pending().len();
        let mut plans: Vec<Vec<CrashStep>> =
            vec![Vec::new(), (0..pending).map(CrashStep::Persist).collect()];
        plans.extend(sampled_plans(pending, 1, &mut Rng(0x747 + at as u64)));
        for plan in plans {
            let crashed = Image {
                disk: SMALL,
                bytes: device.crash_image(&plan),
                epoch: image.epoch,
            };
            let mut volume = crashed.mount();
            let orphans = check_orphan_records(&mut volume).unwrap();
            assert_eq!(
                published.get(&volume.generation()),
                Some(&orphans),
                "op {at}"
            );
            check(&mut volume);
            for mut h in [
                crashed.resume_on(SMALL.device_from_image(&crashed.bytes)),
                crashed.reboot(built()),
            ] {
                let session = h.session(900);
                h.coord.admit(session).unwrap();
                for (file, epoch) in &handles {
                    let scope = Scope::dataset(A);
                    let opened = h.coord.read_as(session, |r| r.open(&scope, *file, *epoch));
                    assert_eq!(opened.unwrap_err(), ObjectError::NotFound, "op {at}");
                }
                assert_eq!(h.housekeep().stopped, None, "op {at}");
                assert_eq!(h.orphans(), (0, 0), "op {at}");
                h.check();
                cases += 1;
            }
        }
        cases
    };
    let workers = 8;
    let cases: usize = std::thread::scope(|scope| {
        let cut = &cut;
        let running: Vec<_> = (0..workers)
            .map(|worker| {
                scope.spawn(move || {
                    (start + worker..end)
                        .step_by(workers)
                        .map(cut)
                        .sum::<usize>()
                })
            })
            .collect();
        running.into_iter().map(|one| one.join().unwrap()).sum()
    });
    eprintln!(
        "power cuts at {} operations of {} batches: {cases} recoveries",
        end - start,
        published.len() - 1
    );
}

// ---------------------------------------------------------------------------------------
// #742: retirement and cleanup take turns.
// ---------------------------------------------------------------------------------------

/// What an idle step did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Took {
    Retirement,
    Cleanup,
    Nothing,
}
use Took::{Cleanup, Nothing, Retirement};

fn step(h: &mut Harness) -> Took {
    let (generation, records) = (h.coord.volume().generation(), h.coord.retiring());
    let orphans = check_orphan_records(h.coord.volume_mut()).unwrap();
    assert!(h.coord.run_once().unwrap().is_empty());
    let retired = h.coord.retiring() < records;
    let cleaned = check_orphan_records(h.coord.volume_mut()).unwrap() != orphans;
    let commits = h.coord.volume().generation() - generation;
    assert_eq!(commits, u64::from(retired) + u64::from(cleaned));
    match (retired, cleaned) {
        (true, false) => Retirement,
        (false, true) => Cleanup,
        (false, false) => Nothing,
        (true, true) => panic!("both in one step"),
    }
}

/// A new boot with `batches` batches of records to retire (of the boot before the previous
/// one), and `sessions` sessions' 16 temporaries of the previous one to clean up.
fn both_waiting(batches: u64, sessions: u64, faults: CoordinatorFaults) -> Harness {
    let mut h = booted(&Disk::new(512, 512, 4_096), built());
    // The dataset's session and these fill the batches.
    for first in (0..batches * 64 - 1).step_by(32) {
        let some = first..(first + 32).min(batches * 64 - 1);
        let creates = some.map(|n| (100 + n, vec![create(&format!("f{n}"))]));
        assert!(h.group(creates.collect()).iter().all(is_ok));
    }
    let remount = |h: Harness, faults| {
        let device = h.coord.into_parts().0.into_device();
        let volume = slatefs_testkit::mount(device, MountOptions::default()).unwrap();
        let options = CoordinatorOptions::default();
        let coord = Coordinator::start_boot_with_faults(volume, Nfc, options, faults).unwrap();
        Harness::new(coord)
    };
    let mut h = remount(h, built());
    h.temporaries(1..sessions + 1, false);
    let mut h = remount(h, faults);
    assert_eq!(h.coord.retiring() as u64, 64 * batches);
    assert_eq!(h.orphans(), (0, sessions as usize * MAX_TEMPORARIES));
    h
}

fn steps(h: &mut Harness, count: usize) -> Vec<Took> {
    (0..count).map(|_| step(h)).collect()
}

/// While both have work neither takes two steps in a row; one alone takes every step, whichever
/// it is, and the other is then owed one step, not more. The control retires everything first.
#[test]
fn retirement_and_cleanup_take_turns_while_both_have_work() {
    // Cleanup of n sessions takes 2 n batches here.
    let mut h = both_waiting(3, 4, built());
    let (r, c) = (Retirement, Cleanup);
    assert_eq!(
        steps(&mut h, 12),
        [r, c, r, c, r, c, c, c, c, c, c, Nothing]
    );
    // An end adds a record and orphans: after cleanup ran alone retirement goes first, once.
    let new_work = |h: &mut Harness, numbers: std::ops::Range<u64>| {
        for number in numbers {
            h.temporaries(number..number + 1, false);
            let session = h.session(number);
            h.coord.end_session(session).unwrap();
        }
    };
    new_work(&mut h, 1..81);
    assert_eq!(steps(&mut h, 5), [r, c, r, c, c]);
    h.check();

    let mut h = both_waiting(5, 1, built());
    assert_eq!(steps(&mut h, 8), [r, c, r, c, r, r, r, Nothing]);
    // Retirement ran alone, so cleanup goes first.
    new_work(&mut h, 1..81);
    assert_eq!(steps(&mut h, 4), [c, r, c, r]);
    h.check();

    let mut h = both_waiting(3, 2, before_742());
    assert_eq!(steps(&mut h, 8), [r, r, r, c, c, c, c, Nothing]);
}

/// A side refused for space hands its step over at once: the other takes every step, nothing is
/// reported blocked until the other is done, and then what waits is. Once it can pass, the
/// next step is its own.
#[test]
fn a_side_refused_for_space_gives_every_step_to_the_other() {
    let cleanup_refused = CoordinatorFaults {
        cleanup_refused_for_space: true,
        ..built()
    };
    let retirement_refused = CoordinatorFaults {
        retirement_refused_for_space: true,
        ..built()
    };
    for (faults, refused, other) in [
        (cleanup_refused, Cleanup, Retirement),
        (retirement_refused, Retirement, Cleanup),
    ] {
        let mut h = both_waiting(4, 2, faults);
        for _ in 0..3 {
            assert_eq!(step(&mut h), other);
            assert_eq!(h.coord.housekeeping_blocked(), None);
        }
        h.coord.inject_faults(built());
        assert_eq!(steps(&mut h, 2), [refused, other], "it can pass again");
        h.coord.inject_faults(faults);
        assert_eq!(steps(&mut h, 2), [Nothing; 2]);
        assert_eq!(h.coord.housekeeping_blocked(), Some(ObjectError::NoSpace));
        assert_eq!(h.coord.housekeeping_failed(), None);
        assert!(h.coord.housekeeping_pending());
        h.coord.inject_faults(built());
        assert_eq!(step(&mut h), refused);
        assert_eq!(h.coord.housekeeping_blocked(), None);
        assert_eq!(h.housekeep().stopped, None);
        h.check();
    }
}

/// A side that fails before writing hands its step over in the same way: the other takes every
/// step, and nothing is counted or reported meanwhile. Once the other is done, the failures count
/// alone, and suspend housekeeping after the bound with that side's work still waiting. When it
/// can pass, one try goes to it and housekeeping finishes.
#[test]
fn a_side_that_fails_gives_every_step_to_the_other_and_suspends_only_when_alone() {
    let cleanup_fails = CoordinatorFaults {
        cleanup_fails: true,
        ..built()
    };
    let retirement_fails = CoordinatorFaults {
        retirement_fails: true,
        ..built()
    };
    for (faults, failing, other) in [
        (cleanup_fails, Cleanup, Retirement),
        (retirement_fails, Retirement, Cleanup),
    ] {
        // Four batches each.
        let mut h = both_waiting(4, 2, faults);
        for n in 0..4 {
            assert_eq!(step(&mut h), other, "step {n}, {failing:?} fails");
            assert_eq!(h.coord.housekeeping_failed(), None);
            assert_eq!(h.coord.housekeeping_blocked(), None);
        }
        for n in 1..=HOUSEKEEPING_FAILURE_BOUND {
            assert_eq!(h.coord.housekeeping_failed(), None, "failure {n}");
            assert_eq!(step(&mut h), Nothing);
        }
        assert!(h.coord.housekeeping_failed().is_some());
        assert_eq!(h.coord.housekeeping_blocked(), None);
        assert!(h.coord.housekeeping_pending());
        assert!(!h.coord.is_poisoned() && h.coord.cleanup_error().is_none());

        h.coord.inject_faults(built());
        assert_eq!(step(&mut h), Nothing, "suspended");
        h.coord.retry_suspended_housekeeping();
        assert_eq!(
            steps(&mut h, 5),
            [failing, failing, failing, failing, Nothing]
        );
        assert_eq!(h.coord.housekeeping_failed(), None);
        assert!(!h.coord.housekeeping_pending());
        h.check();
    }
}

/// A session that recorded something ends before every step, with four temporaries of a page
/// each, for 400 steps. Cleanup keeps up with them, so their space comes back while they keep
/// ending, and every end is released within a few steps. With the order before cleanup never
/// runs, and the space goes down until the ends pause.
#[test]
fn cleanup_returns_space_while_recorded_sessions_keep_ending() {
    let mut results = Vec::new();
    for (label, faults) in [("in turn", built()), ("retiring first", before_742())] {
        let mut h = booted(&BIG, faults);
        let start = h.spare();
        let (mut most, mut waited, mut released) = (0, 0, 0);
        for number in 101..501 {
            for _ in 0..4 {
                let made = object(&h.one(number, temporary()));
                h.write_pages(number, made, 1);
            }
            let session = h.session(number);
            h.coord.end_session(session).unwrap();
            step(&mut h);
            released += h.coord.take_released().len();
            waited = waited.max(h.coord.ended_waiting());
            most = most.max(h.orphans().0);
        }
        let taken = start - h.spare();
        eprintln!(
            "400 sessions ending, {label}: at most {most} orphans and {waited} ends waiting, \
             {taken} pages down (MEASURED)"
        );
        assert!(released + waited >= 400);
        assert!(waited <= 1, "{waited}");
        results.push((most, taken));
        assert_eq!(h.housekeep().stopped, None);
        h.check();
    }
    let (built, before) = (results[0], results[1]);
    assert!(built.0 <= 3 * 4, "{built:?}");
    assert_eq!(before.0, 400 * 4);
    assert!(before.1 >= 1_600 && built.1 < 400, "{results:?}");
}
