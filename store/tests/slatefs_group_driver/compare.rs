//! A child of the stress test's module (see `../slatefs_group_driver.rs`), so it can use what is
//! private there.

use super::*;

use clean_slate_store::slatefs_group_driver::{
    find_files, GroupDriver, GroupError, GroupKind, HeapAccess, MaximumRun,
};
use clean_slate_store::slatefs_probe_disk::{
    format_probe_disk, load_name, load_probe_disk, LoadedFiles, ProbeLoad, GROUP_FILES_MIN,
};

const SESSIONS: u64 = 1_000_000;
const READERS: u64 = 2_000_000;
/// The three fixed groups and the most one search runs.
const GROUPS_MAX: usize = 3 + JOINT_TRIES_MAX;

/// The states the stress test runs its groups in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// Its run "4 transaction": the sessions of the groups and nothing else.
    Alone,
    /// Its run "all five": the earlier boots' records, a full cache, 1,024 recorded sessions
    /// and 1,024 readers.
    Combined,
}

impl State {
    /// The session that lists the folder before each measured group.
    fn refill(self) -> Option<u64> {
        (self == Self::Combined).then_some(SESSIONS)
    }

    /// Brings `rig` there; every group session has then used sequence 1.
    fn reach(self, rig: &mut Rig, sessions: &[u64; GROUP]) {
        match self {
            Self::Alone => {
                for session in sessions {
                    assert_eq!(rig.create(*session, "c"), V2Status::Ok);
                }
            }
            Self::Combined => {
                prove_backlog_at_open(rig);
                rig.list_home(SESSIONS);
                prove_cache_full(rig);
                admit_all(rig, SESSIONS, MAX_SESSIONS);
                prove_sessions(rig, SESSIONS);
                let readers = READERS..READERS + MAX_READER_SESSIONS as u64;
                bind_readers(rig, readers, READERS + MAX_READER_SESSIONS as u64);
            }
        }
    }
}

/// What one group came to, by the stress test's own allocator.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Figures {
    generations: usize,
    first: usize,
    held: usize,
    payload_queued: usize,
    new_pages: Option<u64>,
    /// At the peak and at the highs, by owner.
    categories: Categories,
    left: (usize, usize),
}

/// A run's groups in order.
type Series = ([Figures; GROUPS_MAX], usize);

fn series(groups: &Groups) -> Series {
    let joint = &groups.joint;
    let mut all = [Figures::default(); GROUPS_MAX];
    let fixed = [&groups.one_page, &groups.straddling, &groups.metadata];
    let runs = fixed.into_iter().chain(&joint.tries[..joint.attempts]);
    for (slot, group) in all.iter_mut().zip(runs) {
        *slot = Figures {
            generations: group.generations,
            first: group.first,
            held: group.held,
            payload_queued: group.payload_queued,
            new_pages: group.new_pages,
            categories: group.categories,
            left: group.left,
        };
    }
    (all, fixed.len() + joint.attempts)
}

/// The heap a run was served by, for the driver.
struct Heap;

impl HeapAccess for Heap {
    fn with<T>(&mut self, f: impl FnOnce(&mut FreeListHeap) -> T) -> T {
        lock();
        // SAFETY: under `LOCK`, and `f` allocates nothing.
        let value = f(unsafe { &mut *HEAP.0.get() });
        unlock();
        value
    }
}

/// The driver's groups on `rig`, each measured by the stress test's allocator as well.
fn drive(rig: &mut Rig, driver: &mut GroupDriver, refill: Option<u64>) -> Series {
    let mut all = [Figures::default(); GROUPS_MAX];
    let mut run = 0;
    while driver.next().is_some() {
        if let Some(reader) = refill.filter(|_| driver.needs_a_full_cache()) {
            rig.list_home(reader);
            prove_cache_full(rig);
        }
        start_phase();
        let coordinator = rig.service.coordinator_mut().unwrap();
        let group = driver.step(coordinator, &mut Heap).unwrap().unwrap();
        let categories = Categories::of_phase();
        assert!(categories.partition_holds());
        // The heap's own account by owner is the test allocator's.
        assert_eq!(
            [
                group.high.requested,
                group.high.pages,
                group.high.payload,
                group.high.working
            ]
            .map(|bytes| bytes as isize),
            [
                categories.transient,
                categories.max_pages,
                categories.max_payload,
                categories.max_working
            ],
            "{group:?}"
        );
        all[run] = Figures {
            generations: group.generations,
            first: group.first,
            held: group.held,
            payload_queued: group.payload_queued,
            new_pages: group.new_pages,
            categories,
            left: group.left,
        };
        run += 1;
    }
    (all, run)
}

/// Runs `body` on a fresh service heap, and checks the heap's counters against the test
/// allocator's.
fn measured_run(name: &'static str, body: impl FnOnce()) -> Run {
    let run = measure(name, |_| body());
    let stats = Heap.with(|heap| heap.stats());
    assert_eq!(stats.allocations, run.allocations as u64);
    assert_eq!(
        (stats.peak_block_bytes, stats.high_water),
        (run.blocks_peak, run.high_water)
    );
    assert_eq!((stats.live_bytes, stats.block_bytes), (0, 0));
    assert_eq!(run.left.blocks, 0);
    assert_eq!(run.failures, 0);
    assert!(run.headroom() >= HEADROOM_FLOOR_BYTES, "{run:?}");
    run
}

fn check_driven(what: &str, driven: &MaximumRun, run: &Run) {
    assert!(driven.reached_the_budgets(), "{what}: {driven:?}");
    let high = &driven.high;
    assert!(high.pages <= DIRTY_PLAN_BYTES, "{what}: {high:?}");
    assert_eq!(high.payload, SERVICE_HELD_PAYLOAD_BYTES, "{what}");
    assert!(
        high.working <= TRANSACTION_WORKING_BYTES,
        "{what}: {high:?}"
    );
    let joint = driven.joint.unwrap();
    println!(
        "{what}: {} groups, {:?}, joint transient {} B; highest in any group: page buffers {} B, \
         payload {} B, working {} B of {TRANSACTION_WORKING_BYTES}; run: {} allocations, requested \
         peak {} B, blocks peak {} B, high-water {} B ({} B left); {:.1} s",
        driven.groups,
        joint.kind,
        joint.high.requested,
        high.pages,
        high.payload,
        high.working,
        run.allocations,
        run.requested_peak,
        run.blocks_peak,
        run.high_water,
        run.headroom(),
        run.seconds,
    );
}

/// The guest finds the files by name; a folder without them all, or with one made apart from the
/// others, is refused.
fn check_find_files(fixture: &Fixture, files: LoadedFiles) {
    let find = |device: Ram, count: usize| {
        let mut service = SlateService::start(device, None, Scopes(CAP, fixture.scope));
        let unknown = LoadedFiles {
            first_epoch: 0,
            count,
            ..files
        };
        find_files(service.coordinator_mut().unwrap(), unknown)
    };
    assert_eq!(find(fixture.plain.clone(), POPULATION), Ok(files));
    assert_eq!(
        find(fixture.plain.clone(), POPULATION + 1),
        Err(GroupError::Engine(ObjectError::NotFound))
    );
    let mut volume = Volume::mount(fixture.plain.clone(), MountOptions::default()).unwrap();
    let (folder, last) = (fixture.home.id, load_name(POPULATION - 1));
    commit_objects(&mut volume, &ServiceNames, |w| {
        w.remove(&fixture.scope, folder, last.as_bytes(), None)?;
        w.create(
            &fixture.scope,
            folder,
            last.as_bytes(),
            ObjectKind::File,
            None,
        )
    })
    .unwrap();
    assert_eq!(
        find(volume.into_device(), POPULATION),
        Err(GroupError::Files)
    );
}

pub fn run() {
    let fixture = fixture();
    let sessions: [u64; GROUP] =
        std::array::from_fn(|i| SESSIONS + (i * (MAX_SESSIONS / GROUP)) as u64);
    // The driver knows the files by the first one's ID.
    let files = LoadedFiles {
        dataset: fixture.scope.dataset,
        folder: fixture.home.id,
        folder_epoch: fixture.home.epoch,
        first_epoch: fixture.population[0].epoch,
        count: POPULATION,
    };
    assert_eq!(files.scope(), fixture.scope);
    for (index, file) in fixture.population.iter().enumerate() {
        assert_eq!(files.file(index), (file.id, file.epoch));
    }
    for (member, target) in fixture.targets.iter().enumerate() {
        assert_eq!(
            files.file(files.group_file(member)),
            (target.id, target.epoch)
        );
    }
    check_find_files(&fixture, files);

    for state in [State::Alone, State::Combined] {
        let disk = match state {
            State::Alone => &fixture.plain,
            State::Combined => &fixture.backlog,
        };
        let scopes = Scopes(CAP, fixture.scope);

        let device = disk.clone();
        let mut reference = Groups::default();
        let reference_run = measured_run("the stress test's groups", || {
            let mut rig = Rig::start(device, scopes, fixture.home);
            state.reach(&mut rig, &sessions);
            reference = groups(&mut rig, &fixture, &sessions, &mut 2, state.refill());
            drop(rig.into_device());
        });
        prove_groups(&reference);

        let device = disk.clone();
        let mut driver = GroupDriver::new(files, sessions, 2).unwrap();
        let mut driven = ([Figures::default(); GROUPS_MAX], 0);
        let driven_run = measured_run("the driver's groups", || {
            let mut rig = Rig::start(device, scopes, fixture.home);
            state.reach(&mut rig, &sessions);
            driven = drive(&mut rig, &mut driver, state.refill());
            drop(rig.into_device());
        });

        let (expected, count) = series(&reference);
        assert_eq!(driven.1, count, "{state:?}: groups run");
        for (n, (driven, expected)) in driven.0.iter().zip(&expected).enumerate() {
            assert_eq!(driven, expected, "{state:?}, group {n}");
        }
        let result = *driver.result();
        assert_eq!(result.groups, count);
        assert_eq!(
            (result.joint.unwrap().kind, result.cut_at, result.cut_first),
            (
                GroupKind::Joint(reference.joint.extra),
                reference.joint.cut_at,
                reference.joint.cut_first
            )
        );
        // The whole run: the same allocations in the same places.
        let whole = |run: &Run| {
            (
                run.allocations,
                run.requested_peak,
                run.blocks_peak,
                run.high_water,
            )
        };
        assert_eq!(whole(&driven_run), whole(&reference_run), "{state:?}");
        check_driven(&format!("{state:?}, equal in both"), &result, &driven_run);
    }

    // The driver on the disk the guest will run it on: other IDs and a dataset root for the
    // folder, so other figures, under the same lines.
    // Then on the smallest folder the driver takes: it must reach the budgets there too.
    let smallest = ProbeLoad {
        probe_files: GROUP_FILES_MIN,
        ..ProbeLoad::MEMORY
    };
    for (what, load, state) in [
        ("The guest's disk", ProbeLoad::MEMORY, State::Combined),
        ("The smallest folder", smallest, State::Alone),
    ] {
        let (device, made) =
            format_probe_disk(Ram::new(PAGES), 512, PAGES, *b"service-stress!!").unwrap();
        let (device, loaded) = load_probe_disk(device, &made, &load).unwrap();
        let files = loaded.probe;
        let home = File {
            id: files.folder,
            epoch: files.folder_epoch,
        };
        let mut driver = GroupDriver::new(files, sessions, 2).unwrap();
        let run = measured_run("the driver on the host-made disk", || {
            let mut rig = Rig::start(device, Scopes(CAP, files.scope()), home);
            state.reach(&mut rig, &sessions);
            drive(&mut rig, &mut driver, state.refill());
            if state == State::Combined {
                // Each step put the service's own configuration back.
                prove_service_cap(&mut rig, (SESSIONS + 1, 2), (SESSIONS + 2, 2));
            }
            drop(rig.into_device());
        });
        check_driven(what, driver.result(), &run);
    }
}
