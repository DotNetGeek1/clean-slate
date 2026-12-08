//! SlateFS crash matrix (FS1c, #541): format, the three-flush commit with mirrored
//! selectors, and mount, on the sector-level fault device (#532). `docs/SLATEFS-CORE.md`
//! sections 2, 3 and 6 are the contract.
//!
//! Each seeded workload (testkit) formats a volume, mounts it and runs its commits, with
//! the scrub after every commit. It is then run again with a power loss at every write and
//! flush boundary in turn (the interrupted operation stays in flight), the pending sector
//! patches are resolved by mode-specific crash plans, and the durable image is mounted.
//!
//! **One assertion every mode passes through** ([`no_rollback`]): a normal mount never
//! returns a generation older than the last acknowledged one. It mounts the last
//! acknowledged generation or the one in flight, with exactly that generation's contents
//! (every record, every payload byte) and a clean scrub whose counts agree with the
//! allocator, or it refuses; and it may refuse only where its mode says so (before format
//! is acknowledged; a destroyed newest slot; a damaged root; a malformed newest selector).
//!
//! Modes: honest (any subset and order of pending sectors) at 512 and 4096-byte sectors;
//! 4096-byte sectors split into 512-byte patches; byte tears; several tears in one power
//! loss (every unflushed write torn, and subsets); failed I/O (a failed write, landed or
//! not, or a failed flush, at every operation, with the device online), after which the
//! poisoned writer reopens and learns the outcome; a full disk; and corruption after an
//! acknowledged commit: one copy of the newest slot damaged (flipped, zeroed or its magic
//! destroyed; it must mount, degraded), both copies destroyed (it must refuse, and
//! administrative recovery must open an intact earlier generation), a bit flipped in a root
//! page (it must refuse), and a resealed malformed copy (it must refuse with that copy's
//! error). Where a mount found something to recover (an interrupted publication it
//! completes, or degraded copies), a sample is crashed again at every boundary of that
//! recovery and of the commits that restore full redundancy.
//!
//! Negative controls arm one fault each through the store's `test-hooks` and assert the
//! matrix fails, every failure of the expected kind: omitting the first flush, splicing the
//! other slot's security root into the mount, writing only one selector copy before
//! acknowledging, writing both copies in one flush window, and skipping the deferred-free
//! rule.
//!
//! Every mount reads through the page cache (#557) at its default budget; the honest mode
//! runs again without it and the failed-I/O mode with a two-page cache.
//!
//! `SLATEFS_CRASH_SCALE=N` runs N times as many seeded workloads in every mode.

mod slatefs_testkit;

use std::collections::BTreeMap;
use std::time::Instant;

use clean_slate_block::fault_device::{
    exhaustive_plans, multi_tear_plans, random_subset, write_prefix_plans, CrashStep, FailedFlush,
    FailedWrite, FailureRecord, FaultConfig, FaultDevice, OpKind, OpRef, Patch, PowerLoss,
    SplitMix64 as Rng,
};
use clean_slate_block::{BlockDevice, BlockIoError, BlockTransportError};
use clean_slate_store::slatefs::{
    crc32c, Begun, Committed, Coordinator, CoordinatorFaults, CoordinatorOptions, Corruption,
    DatasetClass, Disposition, MountOptions, Mutation, ObjectError, ObjectKind,
    Outcome as CoordOutcome, PlannerFault, RecoveryInspection, Scope, Selector, SessionId,
    SlateError, Volume, VolumeFaults, INCOMPAT_OUTCOME_RECORDS, PAGE_SIZE, SELECTOR_CRC_OFFSET,
};
use slatefs_testkit::{
    apply, check_scrub, format_device, read_model, read_trees, run_step, workload, Disk, Model, Op,
    Shape, Step, FULL_DISK_PREFILL_STEPS,
};

const SCALE_ENV: &str = "SLATEFS_CRASH_SCALE";
const FIRST_SEED: u64 = 0x541_0000;
/// Pending patches up to which every subset and order is tried.
const EXHAUSTIVE_PATCHES: usize = 6;
/// Random patch subsets tried when the pending patches are more.
const SAMPLED_PLANS: usize = 4;
/// Random subsets of whole pending writes tried per crash.
const WHOLE_WRITE_PLANS: usize = 2;
/// Patches torn per crash point in the torn mode, besides the interrupted write's last.
const TORN_PATCHES: usize = 6;
/// Random subsets of torn writes per crash point in the multi-tear mode, besides all.
const MULTI_TEAR_SAMPLES: usize = 1;
/// Mounts that found something to recover whose recovery is crashed again at every
/// boundary: one case in this many.
const RECOVERY_SAMPLE: u64 = 9;
/// Other recovered volumes that commit once more and remount: one case in this many.
const WRITABLE_SAMPLE: u64 = 7;

const DISK_512: Disk = Disk::new(512, 512, 256);
const DISK_4K: Disk = Disk::new(4096, 4096, 256);
const DISK_4K_SPLIT: Disk = Disk::new(4096, 512, 256);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Honest,
    Split,
    Torn,
    FailedIo,
    /// Several pending writes torn in one power loss.
    MultiTear,
    /// Corruption after an acknowledged commit: one copy of the newest acknowledged slot
    /// damaged.
    DamageOneCopy,
    /// Corruption after an acknowledged commit: both copies of the newest acknowledged
    /// slot destroyed (outside the single-sector fault model).
    DestroyNewestSlot,
    /// Corruption: a bit flip in a root page the newest acknowledged selector names (any
    /// sector of the directory, security and free roots and of the deferred-list head).
    FlipNewestRoot,
    /// Corruption: the newest acknowledged selector rewritten with one format v1 rule
    /// broken and its CRC-32C resealed, as no torn write could leave it.
    MalformedNewest,
}

#[derive(Clone, Copy, Debug)]
struct Matrix {
    mode: Mode,
    disk: Disk,
    shape: Shape,
    commits: usize,
    seeds: u64,
    faults: VolumeFaults,
    /// Crash points start at the first operation of this step (format and the steps
    /// before it run uncrashed).
    crash_from_step: Option<usize>,
    /// Random subsets of torn writes per crash point in the multi-tear mode, besides all.
    tear_samples: usize,
}

impl Matrix {
    fn new(mode: Mode, disk: Disk, seeds: u64) -> Self {
        Self {
            mode,
            disk,
            shape: Shape::Mixed,
            commits: 4,
            seeds,
            faults: VolumeFaults::default(),
            crash_from_step: None,
            tear_samples: MULTI_TEAR_SAMPLES,
        }
    }

    /// The full-disk workload, crashed from its last fill commit on: the commits that
    /// reach the full disk, the refused ones, the delete and the reuse.
    fn full_disk(mut self) -> Self {
        self.shape = Shape::FullDisk;
        self.commits = 3;
        self.crash_from_step = Some(FULL_DISK_PREFILL_STEPS + 1);
        self
    }

    fn with_faults(mut self, faults: VolumeFaults) -> Self {
        self.faults = faults;
        self
    }
}

/// One run of a workload on a fault device.
struct Run {
    device: FaultDevice,
    /// The last generation whose commit (or format, for 0) returned `Ok`.
    acked: Option<u64>,
    /// The generation being formed when the run stopped on an error, if any.
    in_flight: Option<u64>,
    /// The model of every generation the run formed, by generation.
    models: BTreeMap<u64, Model>,
    /// Commits refused with `NoSpace` (each wrote nothing).
    refused: u64,
    /// The device's operation count when each step started.
    step_ops: Vec<usize>,
    /// The state at the start of [`Matrix::crash_from_step`], in a clean run.
    snapshot: Option<Snapshot>,
}

/// A run's state at the start of a step, all of it durable: crash runs resume from it
/// instead of replaying the steps before.
#[derive(Clone)]
struct Snapshot {
    step: usize,
    image: Vec<u8>,
    acked: Option<u64>,
    model: Model,
    models: BTreeMap<u64, Model>,
    /// The device's operation count at the snapshot.
    ops: usize,
}

/// Runs `steps` on a fresh disk with `config` armed. Stops at the first error, except
/// `NoSpace`, which must leave the device untouched and lets the workload go on. With
/// `recover`, an error poisons the writer, which must then refuse everything until it
/// reopens; the run reopens, checks the outcome and goes on to the end. With `scrub`, the
/// scrub runs after every commit.
fn run_workload(
    matrix: &Matrix,
    steps: &[Step],
    config: FaultConfig,
    recover: bool,
    scrub: bool,
    resume: Option<&Snapshot>,
) -> Result<Run, String> {
    let device = match resume {
        Some(snapshot) => matrix.disk.device_from_image_with(&snapshot.image, config),
        None => matrix.disk.device(config),
    };
    let mut run = Run {
        device: device.clone(),
        acked: None,
        // Format publishes generations 0 and 1: 1 is in flight until it returns.
        in_flight: Some(1),
        models: BTreeMap::from([(0, Model::genesis()), (1, Model::genesis())]),
        refused: 0,
        step_ops: Vec::new(),
        snapshot: None,
    };
    let mut model = Model::genesis();
    let mut index = 0;
    match resume {
        Some(snapshot) => {
            run.acked = snapshot.acked;
            run.in_flight = None;
            run.models = snapshot.models.clone();
            model = snapshot.model.clone();
            index = snapshot.step;
        }
        None => {
            let mut format_target = device.clone();
            if format_device(&mut format_target, &matrix.disk).is_err() {
                return Ok(run);
            }
            run.acked = Some(1);
            run.in_flight = None;
        }
    }
    let Ok(mut volume) =
        Volume::mount_with_faults(device.clone(), MountOptions::default(), matrix.faults)
    else {
        return Ok(run);
    };
    while index < steps.len() {
        let step = &steps[index];
        if resume.is_none() && matrix.crash_from_step == Some(index) {
            assert!(
                device.pending().is_empty(),
                "a step starts with writes pending"
            );
            run.snapshot = Some(Snapshot {
                step: index,
                image: device.durable_image(),
                acked: run.acked,
                model: model.clone(),
                models: run.models.clone(),
                ops: device.log().len(),
            });
        }
        let base = volume.generation();
        let ops_before = device.log().len();
        run.step_ops.push(ops_before);
        // The model of the generation this step forms, even if the commit fails.
        let mut next = model.clone();
        let result = match step {
            Step::Commit(ops) => volume.commit(|tx| apply(tx, ops, &mut next)),
            Step::Reclaim => volume.reclaim(),
        };
        match result {
            Ok(Committed::Published { generation, .. }) => {
                if generation != base + 1 {
                    return Err(format!("published {generation} after {base}"));
                }
                run.acked = Some(generation);
                run.models.insert(generation, next.clone());
                model = next;
                if scrub {
                    check_scrub(&mut volume).map_err(|e| format!("scrub after commit: {e}"))?;
                }
            }
            Ok(Committed::Unchanged { generation }) => {
                if generation != base || device.log().len() != ops_before {
                    return Err("an empty commit reached the device".into());
                }
            }
            Err(SlateError::NoSpace) => {
                if device.log().len() != ops_before || volume.is_poisoned() {
                    return Err("a refused commit wrote or poisoned".into());
                }
                run.refused += 1;
            }
            Err(error) => {
                run.in_flight = Some(base + 1);
                run.models.insert(base + 1, next.clone());
                if !recover {
                    return Ok(run);
                }
                // The writer is poisoned until it reopens; then the generation it finds
                // says whether the commit landed.
                if !volume.is_poisoned() {
                    return Err(format!("{error:?} did not poison the writer"));
                }
                if volume.commit(|_| Ok(())) != Err(SlateError::Poisoned) {
                    return Err("a poisoned writer accepted a commit".into());
                }
                volume = volume
                    .reopen()
                    .map_err(|e| format!("reopen after {error:?}: {e:?}"))?;
                // The generation established on disk; a read-write mount may then have
                // published empty generations to restore redundancy.
                let found = volume.mount_report().generation;
                let expected = if found == base {
                    &model
                } else if found == base + 1 {
                    &next
                } else {
                    return Err(format!("reopened generation {found} after {base}"));
                };
                let read = read_model(&mut volume).map_err(|e| format!("reopened: {e}"))?;
                if &read != expected {
                    return Err(format!("reopened generation {found}: contents differ"));
                }
                check_scrub(&mut volume).map_err(|e| format!("scrub after reopen: {e}"))?;
                run.in_flight = None;
                if found == base + 1 {
                    run.acked = Some(found);
                    model = next;
                    index += 1;
                } else {
                    run.models.remove(&(base + 1));
                }
                let now = volume.generation();
                for restored in found + 1..=now {
                    run.models.insert(restored, model.clone());
                    run.acked = Some(restored);
                }
                // The failed step runs again if it did not land.
                continue;
            }
        }
        index += 1;
    }
    Ok(run)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Outcome {
    LastAcked,
    InFlight,
    RefusedBeforeFormatAck,
    /// Corruption modes only: both copies of the newest slot destroyed; normal mount
    /// refused, and administrative recovery opened an intact earlier generation.
    RefusedLatestLost,
    /// Corruption modes only: the newest selector's root was damaged and the mount
    /// refused rather than fall back.
    RefusedDamagedRoot,
    /// Corruption modes only: a copy of the newest selector is intact but malformed, and
    /// the mount refused rather than fall back.
    RefusedMalformedNewest,
}

const fn is_corruption(mode: Mode) -> bool {
    matches!(
        mode,
        Mode::DamageOneCopy
            | Mode::DestroyNewestSlot
            | Mode::FlipNewestRoot
            | Mode::MalformedNewest
    )
}

/// The one rule every mode passes through: a normal mount returns the last acknowledged
/// generation or the one in flight, never an older one.
fn no_rollback(run: &Run, generation: u64) -> Result<Outcome, String> {
    if Some(generation) == run.acked {
        Ok(Outcome::LastAcked)
    } else if Some(generation) == run.in_flight {
        Ok(Outcome::InFlight)
    } else {
        Err(format!(
            "generation: mounted {generation}, last acknowledged {:?}, in flight {:?}",
            run.acked, run.in_flight
        ))
    }
}

/// Mounts `image` and checks it against the run. Failure messages start with their kind.
/// `expected` is the refusal a malformed newest selector must cause.
fn check(
    matrix: &Matrix,
    run: &Run,
    image: &[u8],
    case: u64,
    expected: Option<SlateError>,
    rng: &mut Rng,
) -> Result<Outcome, String> {
    let device = matrix.disk.device_from_image(image);
    let mounted = Volume::mount_with_faults(device.clone(), MountOptions::default(), matrix.faults)
        .map_err(|failure| failure.error);
    let mut volume = match mounted {
        Ok(volume) => volume,
        Err(
            SlateError::Corrupt(Corruption::NoValidSelector)
            | SlateError::LatestStateNotEstablished,
        ) if run.acked.is_none() => return Ok(Outcome::RefusedBeforeFormatAck),
        Err(SlateError::LatestStateNotEstablished) if matrix.mode == Mode::DestroyNewestSlot => {
            check_recovery(matrix, run, image)?;
            return Ok(Outcome::RefusedLatestLost);
        }
        // A damaged node fails its own CRC-32C, or the checksum or generation its parent
        // expects; nothing else is a damaged root.
        Err(SlateError::Corrupt(
            Corruption::PageChecksum | Corruption::ChildChecksum | Corruption::ChildGeneration,
        )) if matrix.mode == Mode::FlipNewestRoot => return Ok(Outcome::RefusedDamagedRoot),
        // Only when the malformed selector is the newest: the in-flight one did not
        // persist (or the malformation is an unknown version, which refuses outright).
        Err(error)
            if matrix.mode == Mode::MalformedNewest
                && Some(error) == expected
                && (!in_flight_persisted(matrix, run, image)
                    || matches!(
                        error,
                        SlateError::Corrupt(Corruption::UnsupportedVersion(_))
                    )) =>
        {
            return Ok(Outcome::RefusedMalformedNewest)
        }
        Err(error) => return Err(format!("refused: {error:?}")),
    };
    // The generation established on disk: the no-rollback rule applies to it. A read-write
    // mount may then publish empty generations to restore redundancy, which change nothing.
    let generation = volume.mount_report().generation;
    let outcome = no_rollback(run, generation)?;
    if volume.generation() > generation + 2 || !volume.selector_report().is_fully_redundant() {
        return Err(format!(
            "degraded: mounted {generation}, left at {} {:?}",
            volume.generation(),
            volume.redundancy_restore_error()
        ));
    }
    match matrix.mode {
        Mode::FlipNewestRoot | Mode::MalformedNewest if outcome != Outcome::InFlight => {
            return Err(format!(
                "generation: mounted {generation} over a damaged or malformed newest selector"
            ));
        }
        Mode::DestroyNewestSlot => {
            return Err(format!(
                "generation: mounted {generation} with the newest slot destroyed"
            ));
        }
        _ => {}
    }
    // Nothing is reported healthy while a copy is damaged.
    if matrix.mode == Mode::DamageOneCopy && volume.mount_report().is_fully_redundant() {
        return Err("degraded: a damaged copy reported as fully redundant".into());
    }
    let expected = run
        .models
        .get(&generation)
        .ok_or_else(|| format!("generation: no model of {generation}"))?;
    let read = read_model(&mut volume).map_err(|e| format!("contents: {e}"))?;
    if &read != expected {
        return Err(format!(
            "contents: generation {generation} differs from its model"
        ));
    }
    check_scrub(&mut volume).map_err(|e| format!("scrub: {e}"))?;
    let found = *volume.mount_report();
    drop(volume);
    if !found.is_fully_redundant() && case % RECOVERY_SAMPLE == 0 {
        crash_during_recovery(matrix, image, generation, &read, rng)?;
    } else if case % WRITABLE_SAMPLE == 0 {
        let mut volume =
            Volume::mount_with_faults(device.clone(), MountOptions::default(), matrix.faults)
                .map_err(|e| format!("writable: remount {e:?}"))?;
        let step = Step::Commit(vec![Op::WriteExtent {
            dataset: 1,
            object: 7777,
            index: 0,
        }]);
        let mut model = read;
        match run_step(&mut volume, &step, &mut model) {
            Ok(_) | Err(SlateError::NoSpace) => {}
            Err(error) => return Err(format!("writable: {error:?}")),
        }
        let mut again = Volume::mount(device, MountOptions::default())
            .map_err(|e| format!("writable: remount {e:?}"))?;
        if read_model(&mut again).map_err(|e| format!("writable: {e}"))? != model {
            return Err("writable: the commit after recovery differs".into());
        }
    }
    Ok(outcome)
}

/// Administrative recovery of an image normal mount refused: it opens a generation whose
/// contents are exactly that generation's, never writes, and the scrub of what it opened
/// is clean. This is what the deferred-free rule still protects once normal mount never
/// falls back: the previous generation, intact for salvage.
fn check_recovery(matrix: &Matrix, run: &Run, image: &[u8]) -> Result<(), String> {
    let device = matrix.disk.device_from_image(image);
    let mut inspection = RecoveryInspection::open_for_recovery(device.clone())
        .map_err(|failure| format!("recovery: nothing opens: {:?}", failure.error))?;
    if inspection.report().normal_mount != Some(SlateError::LatestStateNotEstablished) {
        return Err("recovery: report disagrees with normal mount".into());
    }
    let generation = inspection.generation();
    let expected = run
        .models
        .get(&generation)
        .ok_or_else(|| format!("recovery: no model of {generation}"))?;
    let directory = inspection
        .directory()
        .map_err(|e| format!("recovery: {e:?}"))?;
    let security = inspection
        .security()
        .map_err(|e| format!("recovery: {e:?}"))?;
    let mut reader = inspection
        .reader()
        .map_err(|e| format!("recovery: {e:?}"))?;
    let read =
        read_trees(directory, security, &mut reader).map_err(|e| format!("recovery: {e}"))?;
    if &read != expected {
        return Err(format!(
            "recovery: generation {generation} differs from its model"
        ));
    }
    let report = inspection
        .scrub()
        .map_err(|e| format!("recovery: scrub {e:?}"))?;
    if !report.is_clean() {
        return Err(format!("recovery: generation {generation} scrub not clean"));
    }
    if device.write_count() != 0 || device.flush_count() != 0 {
        return Err("recovery: administrative recovery wrote or flushed".into());
    }
    Ok(())
}

/// Crashes the recovery of a mount that found something to recover at every boundary: the
/// read-write mount itself (which completes an interrupted publication) and the commits
/// that restore full redundancy (or, if there are none, one more commit). After each
/// crash the volume must mount a generation at or after `mounted`, never before it, with
/// the contents it had (restoring commits change nothing; a further commit adds `extra`).
fn crash_during_recovery(
    matrix: &Matrix,
    image: &[u8],
    mounted: u64,
    model: &Model,
    rng: &mut Rng,
) -> Result<(), String> {
    let device = matrix.disk.device_from_image(image);
    let mut volume =
        Volume::mount_with_faults(device.clone(), MountOptions::default(), matrix.faults)
            .map_err(|e| format!("refused: remount for recovery: {:?}", e.error))?;
    // The read-write mount restores redundancy itself; nothing is left to restore.
    let restored = volume
        .restore_redundancy()
        .map_err(|e| format!("refused: restoring redundancy: {e:?}"))?;
    if restored != 0 || !volume.selector_report().is_fully_redundant() {
        return Err("degraded: the mount did not restore redundancy".into());
    }
    let last = volume.generation();
    if last > mounted + 2 {
        return Err(format!("generation: restored to {last} from {mounted}"));
    }
    drop(volume);
    let ops = device.log().len();
    for crash in 0..=ops {
        let attempt = matrix.disk.device_from_image_with(
            image,
            FaultConfig {
                power_loss: Some(PowerLoss {
                    at: OpRef::Op(crash),
                    completes: false,
                }),
                ..FaultConfig::default()
            },
        );
        if let Ok(mut volume) =
            Volume::mount_with_faults(attempt.clone(), MountOptions::default(), matrix.faults)
        {
            let _ = volume.restore_redundancy();
        }
        let pending = attempt.pending();
        let mut plans = vec![
            Vec::new(),
            (0..pending.len()).map(CrashStep::Persist).collect(),
        ];
        plans.extend(multi_tear_plans(&pending, 1, rng));
        for plan in plans {
            let after = matrix.disk.device_from_image(&attempt.crash_image(&plan));
            let mut volume =
                Volume::mount_with_faults(after, MountOptions::default(), matrix.faults).map_err(
                    |e| format!("refused: crash at op {crash} of recovery: {:?}", e.error),
                )?;
            let generation = volume.mount_report().generation;
            if generation < mounted || generation > last {
                return Err(format!(
                    "generation: crash at op {crash} of recovery mounted {generation}, \
                     recovery ran from {mounted} to {last}"
                ));
            }
            let read = read_model(&mut volume)
                .map_err(|e| format!("contents: crash at op {crash} of recovery: {e}"))?;
            if &read != model {
                return Err(format!(
                    "contents: crash at op {crash} of recovery: generation {generation} differs"
                ));
            }
        }
    }
    Ok(())
}

/// Every subset and order of the pending patches when they are few, else nothing, all and
/// a sample of random subsets in random orders.
fn sector_plans(pending: &[Patch], samples: usize, rng: &mut Rng) -> Vec<Vec<CrashStep>> {
    let count = pending.len();
    if count <= EXHAUSTIVE_PATCHES {
        return exhaustive_plans(pending);
    }
    let mut plans = vec![Vec::new(), (0..count).map(CrashStep::Persist).collect()];
    plans.extend((0..samples).map(|_| random_subset(count, rng)));
    plans
}

/// `samples` random subsets of the pending writes, each persisted whole, in random order.
fn whole_write_samples(pending: &[Patch], samples: usize, rng: &mut Rng) -> Vec<Vec<CrashStep>> {
    let mut writes: Vec<usize> = pending.iter().map(|patch| patch.write).collect();
    writes.dedup();
    if writes.len() < 2 {
        return Vec::new();
    }
    (0..samples)
        .map(|_| {
            let mut chosen: Vec<usize> = writes.iter().copied().filter(|_| rng.coin()).collect();
            rng.shuffle(&mut chosen);
            chosen
                .iter()
                .flat_map(|write| {
                    pending
                        .iter()
                        .enumerate()
                        .filter(move |(_, patch)| patch.write == *write)
                        .map(|(index, _)| CrashStep::Persist(index))
                })
                .collect()
        })
        .collect()
}

/// Patches the crash plans of `mode` persist or tear, beyond the honest subsets.
fn crash_plans(matrix: &Matrix, run: &Run, rng: &mut Rng) -> Vec<Vec<CrashStep>> {
    let pending = run.device.pending();
    let count = pending.len();
    let mut plans = match matrix.mode {
        // A full disk is slow to check (every payload page is read back): fewer samples.
        Mode::Honest if matrix.shape == Shape::FullDisk => {
            let mut plans = sector_plans(&pending, 1, rng);
            plans.extend(whole_write_samples(&pending, 1, rng));
            plans
        }
        Mode::Honest | Mode::FailedIo => {
            let mut plans = sector_plans(&pending, SAMPLED_PLANS, rng);
            plans.extend(whole_write_samples(&pending, WHOLE_WRITE_PLANS, rng));
            plans
        }
        Mode::Split => {
            let mut plans = sector_plans(&pending, SAMPLED_PLANS, rng);
            // Tears at 512-byte boundaries of the interrupted (last) write.
            let chosen = [pending.last().map(|patch| patch.write)];
            let prefixes = write_prefix_plans(&pending, rng);
            plans.extend(prefixes.into_iter().filter(|plan| {
                plan.iter()
                    .rev()
                    .find_map(|step| match step {
                        CrashStep::Persist(index) => Some(pending[*index].write),
                        _ => None,
                    })
                    .is_some_and(|write| chosen.contains(&Some(write)))
            }));
            plans
        }
        Mode::Torn => {
            // The last pending patch (the interrupted write's) and a few others, each torn
            // at a random byte over a random subset of the rest.
            let mut plans = Vec::new();
            let mut torn: Vec<usize> = (0..TORN_PATCHES).map(|_| rng.below(count.max(1))).collect();
            torn.push(count.saturating_sub(1));
            torn.sort_unstable();
            torn.dedup();
            for index in torn.into_iter().filter(|index| *index < count) {
                let bytes = 1 + rng.below(pending[index].data.len() - 1);
                let mut plan = random_subset(count, rng);
                plan.retain(|step| *step != CrashStep::Persist(index));
                plan.push(CrashStep::Tear {
                    patch: index,
                    bytes,
                });
                plans.push(plan);
            }
            plans.push((0..count).map(CrashStep::Persist).collect());
            plans
        }
        Mode::MultiTear => {
            let mut plans = vec![Vec::new()];
            plans.extend(multi_tear_plans(&pending, matrix.tear_samples, rng));
            plans
        }
        Mode::DamageOneCopy
        | Mode::DestroyNewestSlot
        | Mode::FlipNewestRoot
        | Mode::MalformedNewest => {
            let mut plans = vec![Vec::new(), (0..count).map(CrashStep::Persist).collect()];
            plans.extend((0..3).map(|_| random_subset(count, rng)));
            plans
        }
    };
    if is_corruption(matrix.mode) && run.acked.is_none() {
        return Vec::new();
    }
    if matrix.mode == Mode::FlipNewestRoot {
        let Some(acked) = run.acked else {
            return Vec::new();
        };
        let sector = matrix.disk.sector as usize;
        let lbas = newest_root_lbas(matrix, run, acked);
        let bits = sector * 8;
        for plan in &mut plans {
            let lba = lbas[rng.below(lbas.len())];
            plan.push(CrashStep::FlipBit {
                lba,
                bit: rng.below(bits),
            });
        }
    }
    plans
}

/// Every LBA of each root page the newest acknowledged selector names (the deferred-list
/// head too, when there is one).
fn newest_root_lbas(matrix: &Matrix, run: &Run, acked: u64) -> Vec<u64> {
    // The durable image holds the acknowledged selector (both copies; an in-flight one may
    // be durable in one copy of the other slot).
    let image = run.device.durable_image();
    let sector = matrix.disk.sector as usize;
    let slot = acked % 2;
    let start = usize::try_from(matrix.disk.selector_lba(slot, 0)).unwrap() * sector;
    let selector = Selector::decode_copy(&image[start..start + sector], slot as u8, 0)
        .expect("the acknowledged selector is durable");
    assert_eq!(selector.generation, acked);
    let per_page = u64::from(4096 / matrix.disk.sector);
    [
        selector.dataset_directory_root,
        selector.security_root,
        selector.free_root,
        selector.deferred_free_head,
    ]
    .iter()
    .filter(|root| !root.is_null())
    .flat_map(|root| root.page * per_page..(root.page + 1) * per_page)
    .collect()
}

/// Whether `image` holds a valid copy of the run's in-flight generation's selector.
fn in_flight_persisted(matrix: &Matrix, run: &Run, image: &[u8]) -> bool {
    let Some(generation) = run.in_flight else {
        return false;
    };
    let sector = matrix.disk.sector as usize;
    let slot = generation % 2;
    (0..2).any(|copy| {
        let start = usize::try_from(matrix.disk.selector_lba(slot, copy)).unwrap() * sector;
        Selector::decode_copy(&image[start..start + sector], slot as u8, copy as u8)
            .is_ok_and(|selector| selector.generation == generation)
    })
}

/// Damages copy `copy` of the newest acknowledged slot in `image`, the way `kind` says: a
/// flipped bit in the header, the whole sector zeroed, or the magic overwritten.
fn damage(matrix: &Matrix, run: &Run, image: &mut [u8], copy: u64, kind: usize) {
    let acked = run.acked.expect("damage needs an acknowledged generation");
    let sector = matrix.disk.sector as usize;
    let start = usize::try_from(matrix.disk.selector_lba(acked % 2, copy)).unwrap() * sector;
    let bytes = &mut image[start..start + sector];
    match kind % 3 {
        0 => bytes[40 + kind % 140] ^= 0x10,
        1 => bytes.fill(0),
        _ => bytes[..8].copy_from_slice(b"NOTSLATE"),
    }
}

/// The ways [`Mode::MalformedNewest`] breaks a selector, each with the refusal it causes:
/// (offset, bytes written there, expected error). The free root's page is set past the
/// volume; the parent generation, the header length, a reserved byte, the slot byte, the
/// sector-size field and the format version are each made wrong.
fn malformations(disk: &Disk, sector: &[u8]) -> Vec<(usize, Vec<u8>, SlateError)> {
    let le = |offset: usize| u64::from_le_bytes(sector[offset..offset + 8].try_into().unwrap());
    let other_size: u32 = if disk.sector == 512 { 4096 } else { 512 };
    vec![
        (
            128,
            (disk.pages + 5).to_le_bytes().to_vec(),
            SlateError::Corrupt(Corruption::PageRefOutsideVolume),
        ),
        (
            176,
            (le(176) + 1).to_le_bytes().to_vec(),
            SlateError::Corrupt(Corruption::ParentGeneration),
        ),
        (
            10,
            193u16.to_le_bytes().to_vec(),
            SlateError::Corrupt(Corruption::BadHeaderLength(193)),
        ),
        (
            50,
            vec![1],
            SlateError::Corrupt(Corruption::NonzeroReserved),
        ),
        (
            48,
            vec![sector[48] ^ 1],
            SlateError::Corrupt(Corruption::SlotMismatch),
        ),
        (
            12,
            other_size.to_le_bytes().to_vec(),
            SlateError::Corrupt(Corruption::SectorSizeMismatch),
        ),
        (
            8,
            2u16.to_le_bytes().to_vec(),
            SlateError::Corrupt(Corruption::UnsupportedVersion(2)),
        ),
    ]
}

/// Rewrites copy 0 of the newest acknowledged selector in `image` with malformation
/// `which`, CRC resealed, and returns the refusal it must cause.
fn malform(matrix: &Matrix, run: &Run, image: &mut [u8], which: usize) -> SlateError {
    let acked = run
        .acked
        .expect("a malformed selector needs an acknowledged one");
    let sector = matrix.disk.sector as usize;
    let start = usize::try_from(matrix.disk.selector_lba(acked % 2, 0)).unwrap() * sector;
    let bytes = &mut image[start..start + sector];
    let all = malformations(&matrix.disk, bytes);
    let (offset, patch, expected) = all[which % all.len()].clone();
    bytes[offset..offset + patch.len()].copy_from_slice(&patch);
    bytes[SELECTOR_CRC_OFFSET..SELECTOR_CRC_OFFSET + 4].fill(0);
    let crc = crc32c(bytes);
    bytes[SELECTOR_CRC_OFFSET..SELECTOR_CRC_OFFSET + 4].copy_from_slice(&crc.to_le_bytes());
    expected
}

#[derive(Default)]
struct Report {
    workloads: u64,
    crash_points: u64,
    cases: u64,
    refused_commits: u64,
    outcomes: BTreeMap<Outcome, u64>,
    failures: Vec<String>,
    failure_count: u64,
    failure_kinds: BTreeMap<String, u64>,
}

const REPORTED_FAILURES: usize = 8;

impl Report {
    fn record(&mut self, result: Result<Outcome, String>, context: impl FnOnce() -> String) {
        self.cases += 1;
        match result {
            Ok(outcome) => *self.outcomes.entry(outcome).or_default() += 1,
            Err(failure) => {
                self.failure_count += 1;
                let kind = failure.split(':').next().unwrap_or_default().to_owned();
                *self.failure_kinds.entry(kind).or_default() += 1;
                if self.failures.len() < REPORTED_FAILURES {
                    self.failures.push(format!("{}: {failure}", context()));
                }
            }
        }
    }

    fn assert_holds(&self) {
        assert!(self.cases > 0, "the matrix ran no cases");
        assert!(
            self.failure_count == 0,
            "{} of {} cases broke the invariant; kinds {:?}; first {}:\n{}",
            self.failure_count,
            self.cases,
            self.failure_kinds,
            self.failures.len(),
            self.failures.join("\n")
        );
    }

    /// The matrix failed, and every failure is of one of `kinds`.
    fn assert_fails_only_as(&self, kinds: &[&str]) {
        assert!(
            self.failure_count > 0,
            "the matrix passed: the control went unnoticed"
        );
        let unexpected: Vec<_> = self
            .failure_kinds
            .keys()
            .filter(|kind| !kinds.contains(&kind.as_str()))
            .collect();
        assert!(
            unexpected.is_empty(),
            "failures not of the expected kinds {kinds:?}: {:?}\nfirst failures:\n{}",
            self.failure_kinds,
            self.failures.join("\n")
        );
        eprintln!("expected failures by kind: {:?}", self.failure_kinds);
    }

    fn saw(&self, outcome: Outcome) -> bool {
        self.outcomes.contains_key(&outcome)
    }
}

fn scale() -> u64 {
    std::env::var(SCALE_ENV)
        .ok()
        .map(|value| value.parse::<u64>().expect("scale is a positive integer"))
        .unwrap_or(1)
        .max(1)
}

fn crash_matrix(matrix: Matrix) -> Report {
    let started = Instant::now();
    let mut report = Report::default();
    for seed in (0..matrix.seeds * scale()).map(|index| FIRST_SEED + index) {
        let mut rng = Rng(seed);
        let steps = workload(&mut rng, matrix.shape, matrix.commits);
        let clean = match run_workload(&matrix, &steps, FaultConfig::default(), false, true, None) {
            Ok(run) => run,
            Err(failure) => {
                report.record(Err(failure), || format!("seed {seed:#x} clean run"));
                continue;
            }
        };
        assert_eq!(
            clean.in_flight, None,
            "seed {seed:#x}: the clean run failed"
        );
        report.workloads += 1;
        report.refused_commits += clean.refused;
        let log = clean.device.log();
        if matrix.mode == Mode::FailedIo {
            let mut writes = 0;
            let mut flushes = 0;
            for op in &log {
                let configs = match op.kind {
                    OpKind::Write { .. } => {
                        writes += 1;
                        [true, false]
                            .map(|landed| FaultConfig {
                                failed_writes: vec![FailedWrite {
                                    write: writes - 1,
                                    landed,
                                    error: BlockIoError::Transport(
                                        BlockTransportError::DeviceFault,
                                    ),
                                }],
                                ..FaultConfig::default()
                            })
                            .to_vec()
                    }
                    OpKind::Flush => {
                        flushes += 1;
                        vec![FaultConfig {
                            failed_flushes: vec![FailedFlush {
                                flush: flushes - 1,
                                error: BlockIoError::Transport(BlockTransportError::DeviceFault),
                            }],
                            ..FaultConfig::default()
                        }]
                    }
                };
                for config in configs {
                    report.crash_points += 1;
                    let run = match run_workload(&matrix, &steps, config.clone(), true, true, None)
                    {
                        Ok(run) => run,
                        Err(failure) => {
                            report.record(Err(failure), || {
                                format!("seed {seed:#x} faults {config:?}")
                            });
                            continue;
                        }
                    };
                    // The run finished on a device that stayed online; a crash now keeps
                    // whatever is pending (some subset of it).
                    for plan in crash_plans(&matrix, &run, &mut rng) {
                        let image = run.device.crash_image(&plan);
                        let case = report.cases;
                        report.record(check(&matrix, &run, &image, case, None, &mut rng), || {
                            let record = FailureRecord::capture(&run.device, seed, &plan);
                            format!("{:?} faults {config:?}: {record}", matrix.mode)
                        });
                    }
                }
            }
            continue;
        }
        let resume = clean.snapshot.as_ref();
        let first = resume.map_or(0, |snapshot| snapshot.ops);
        for prefix in first..=log.len() {
            let config = FaultConfig {
                power_loss: Some(PowerLoss {
                    at: OpRef::Op(prefix - first),
                    completes: false,
                }),
                ..FaultConfig::default()
            };
            let run = match run_workload(&matrix, &steps, config, false, false, resume) {
                Ok(run) => run,
                Err(failure) => {
                    report.record(Err(failure), || format!("seed {seed:#x} crash at {prefix}"));
                    continue;
                }
            };
            report.crash_points += 1;
            for plan in crash_plans(&matrix, &run, &mut rng) {
                let mut image = run.device.crash_image(&plan);
                let case = report.cases;
                let expected = (matrix.mode == Mode::MalformedNewest)
                    .then(|| malform(&matrix, &run, &mut image, case as usize));
                match matrix.mode {
                    Mode::DamageOneCopy => {
                        damage(&matrix, &run, &mut image, case % 2, case as usize / 2)
                    }
                    Mode::DestroyNewestSlot => {
                        damage(&matrix, &run, &mut image, 0, case as usize);
                        damage(&matrix, &run, &mut image, 1, case as usize + 1);
                    }
                    _ => {}
                }
                report.record(
                    check(&matrix, &run, &image, case, expected, &mut rng),
                    || {
                        let record = FailureRecord::capture(&run.device, seed, &plan);
                        format!(
                            "{:?} {}/{}-byte sectors/patches: {record}",
                            matrix.mode, matrix.disk.sector, matrix.disk.patch
                        )
                    },
                );
            }
        }
    }
    eprintln!(
        "{:?} {:?} {}/{}: {} workloads, {} crash points, {} cases, {} refused commits, {:?}, {} \
         failures, {:.2?}",
        matrix.mode,
        matrix.shape,
        matrix.disk.sector,
        matrix.disk.patch,
        report.workloads,
        report.crash_points,
        report.cases,
        report.refused_commits,
        report.outcomes,
        report.failure_count,
        started.elapsed()
    );
    report
}

fn assert_both_sides(report: &Report) {
    assert!(report.saw(Outcome::LastAcked) && report.saw(Outcome::InFlight));
    assert!(report.saw(Outcome::RefusedBeforeFormatAck));
}

#[test]
fn honest_crash_at_every_boundary_with_512_byte_sectors() {
    let report = crash_matrix(Matrix::new(Mode::Honest, DISK_512, 1));
    report.assert_holds();
    assert_both_sides(&report);
}

#[test]
fn honest_crash_at_every_boundary_with_4096_byte_sectors() {
    let report = crash_matrix(Matrix::new(Mode::Honest, DISK_4K, 1));
    report.assert_holds();
    assert_both_sides(&report);
}

#[test]
fn split_4096_byte_sectors_at_every_boundary() {
    let report = crash_matrix(Matrix::new(Mode::Split, DISK_4K_SPLIT, 1));
    report.assert_holds();
    assert_both_sides(&report);
}

#[test]
fn torn_writes_at_every_boundary_never_mix_generations() {
    let report = crash_matrix(Matrix::new(Mode::Torn, DISK_512, 1));
    report.assert_holds();
    assert_both_sides(&report);
}

/// Several unflushed writes torn in one power loss, every one of them or a subset: the
/// three-flush protocol leaves at most one selector write unflushed, so it always
/// recovers automatically.
#[test]
fn several_torn_writes_in_one_power_loss_recover_automatically() {
    for disk in [DISK_512, DISK_4K, DISK_4K_SPLIT] {
        let report = crash_matrix(Matrix::new(Mode::MultiTear, disk, 1));
        report.assert_holds();
        assert_both_sides(&report);
    }
}

fn full_disk(disk: Disk) {
    let report = crash_matrix(Matrix::new(Mode::Honest, disk, 1).full_disk());
    report.assert_holds();
    assert!(report.refused_commits > 0, "the disk never filled");
    assert!(report.saw(Outcome::LastAcked) && report.saw(Outcome::InFlight));
}

#[test]
fn full_disk_at_every_boundary_with_512_byte_sectors() {
    full_disk(DISK_512);
}

#[test]
fn full_disk_at_every_boundary_with_4096_byte_sectors() {
    full_disk(DISK_4K);
}

#[test]
fn failed_io_at_every_operation_poisons_and_reopens_to_a_known_outcome() {
    for disk in [DISK_512, DISK_4K] {
        let report = crash_matrix(Matrix::new(Mode::FailedIo, disk, 1));
        report.assert_holds();
        assert!(report.saw(Outcome::LastAcked));
    }
}

/// One copy of the newest acknowledged slot flipped, zeroed or with its magic destroyed:
/// the volume mounts that generation from the mirror, reports degraded redundancy, and the
/// commits that restore it survive a crash at every boundary.
fn one_damaged_copy(disk: Disk) {
    let report = crash_matrix(Matrix::new(Mode::DamageOneCopy, disk, 1));
    report.assert_holds();
    assert!(report.saw(Outcome::LastAcked));
}

#[test]
fn one_damaged_copy_of_the_newest_slot_mounts_degraded_from_its_mirror() {
    one_damaged_copy(DISK_512);
}

#[test]
fn one_damaged_copy_of_the_newest_slot_mounts_degraded_from_its_mirror_with_4096_byte_sectors() {
    one_damaged_copy(DISK_4K);
}

/// Both copies of the newest acknowledged slot destroyed: normal mount refuses (fails
/// closed) rather than fall back, and administrative recovery opens an intact earlier
/// generation without writing.
#[test]
fn both_destroyed_copies_of_the_newest_slot_fail_closed() {
    let report = crash_matrix(Matrix::new(Mode::DestroyNewestSlot, DISK_512, 1));
    report.assert_holds();
    assert!(report.saw(Outcome::RefusedLatestLost));
    assert!(!report.saw(Outcome::LastAcked));
}

/// An intact (CRC-32C resealed) copy of the newest selector that breaks a format rule is
/// not a torn write: mount refuses with that rule's error and never falls back.
#[test]
fn a_malformed_newest_selector_refuses_the_mount() {
    let report = crash_matrix(Matrix::new(Mode::MalformedNewest, DISK_512, 1));
    report.assert_holds();
    assert!(report.saw(Outcome::RefusedMalformedNewest));
}

#[test]
fn a_damaged_root_of_the_newest_selector_fails_closed() {
    let report = crash_matrix(Matrix::new(Mode::FlipNewestRoot, DISK_512, 1));
    report.assert_holds();
    assert!(report.saw(Outcome::RefusedDamagedRoot));
}

/// Every run above reads through the page cache (#557) at its default budget, since a
/// mount makes one. This runs the honest mode again without it.
#[test]
fn the_honest_matrix_holds_without_the_page_cache() {
    let faults = VolumeFaults {
        cache_bytes: Some(0),
        ..VolumeFaults::default()
    };
    let report = crash_matrix(Matrix::new(Mode::Honest, DISK_512, 1).with_faults(faults));
    report.assert_holds();
    assert_both_sides(&report);
}

/// The failed-I/O mode with a page cache of two pages, which evicts on almost every read,
/// so failed writes and the reopens after them (which keep the budget) meet a cache in
/// every state.
#[test]
fn the_failed_io_matrix_holds_with_a_two_page_cache() {
    let faults = VolumeFaults {
        cache_bytes: Some(2 * PAGE_SIZE),
        ..VolumeFaults::default()
    };
    let report = crash_matrix(Matrix::new(Mode::FailedIo, DISK_512, 1).with_faults(faults));
    report.assert_holds();
    assert!(report.saw(Outcome::LastAcked));
}

/// Seeds the negative controls run: enough to fail, few enough to stay quick.
const CONTROL_SEEDS: u64 = 1;
/// The two-flush control fails only when a crash tears both selector copies of one
/// publication: more seeds, so its failures are many.
const TWO_FLUSH_CONTROL_SEEDS: u64 = 3;

/// Negative control: a commit that does not flush its pages before writing its selector
/// lets a crash persist the selector over pages that never landed.
#[test]
fn negative_control_omitting_the_first_flush_fails_the_honest_matrix() {
    let report = crash_matrix(
        Matrix::new(Mode::Honest, DISK_512, CONTROL_SEEDS).with_faults(VolumeFaults {
            omit_first_flush: true,
            ..VolumeFaults::default()
        }),
    );
    report.assert_fails_only_as(&["refused", "contents"]);
}

/// Negative control: a mount that splices the other slot's security root onto the newest
/// selector's other roots.
#[test]
fn negative_control_swapping_root_pointers_between_selectors_fails_the_honest_matrix() {
    let report = crash_matrix(
        Matrix::new(Mode::Honest, DISK_512, CONTROL_SEEDS).with_faults(VolumeFaults {
            splice_security_root: true,
            ..VolumeFaults::default()
        }),
    );
    report.assert_fails_only_as(&["refused", "contents"]);
}

/// Negative control: a commit acknowledged with one selector copy written. Damaging that
/// one copy afterwards leaves the slot's older copy valid, and the mount lands behind the
/// acknowledged generation: the no-rollback assertion fails. (Where a recovery is crashed
/// again, its own single-copy publications leave a slot with no valid copy: refusals.)
#[test]
fn negative_control_acknowledging_one_selector_copy_fails_the_damaged_copy_matrix() {
    let report = crash_matrix(
        Matrix::new(Mode::DamageOneCopy, DISK_512, CONTROL_SEEDS).with_faults(VolumeFaults {
            single_copy: true,
            ..VolumeFaults::default()
        }),
    );
    report.assert_fails_only_as(&["generation", "refused"]);
    assert!(report
        .failure_kinds
        .get("generation")
        .is_some_and(|count| *count > 0));
}

/// Negative control: the two-flush protocol (both selector copies written in one flush
/// window). A power loss that tears both leaves the slot with no valid copy, and the volume
/// refuses normal mount after an ordinary crash.
#[test]
fn negative_control_writing_both_copies_in_one_flush_fails_the_multi_tear_matrix() {
    let mut matrix =
        Matrix::new(Mode::MultiTear, DISK_512, TWO_FLUSH_CONTROL_SEEDS).with_faults(VolumeFaults {
            both_copies_one_flush: true,
            ..VolumeFaults::default()
        });
    // A tear past the selector's CRC leaves a whole new copy: more samples per crash.
    matrix.tear_samples = 6;
    let report = crash_matrix(matrix);
    report.assert_fails_only_as(&["refused"]);
    // Every publication of every seeded workload is a chance: the signal is not one case.
    assert!(
        report.failure_count >= 15,
        "{} failures",
        report.failure_count
    );
}

/// Negative control: retired pages freed at once rather than a generation later. Normal
/// mount never falls back, so the honest matrix cannot see it; what the rule still
/// protects is the previous generation for administrative recovery when the newest slot is
/// destroyed, and the destroyed-slot matrix finds it overwritten.
#[test]
fn negative_control_skipping_the_deferred_free_rule_fails_administrative_recovery() {
    let faults = VolumeFaults {
        planner: Some(PlannerFault::SkipDeferredFree),
        ..VolumeFaults::default()
    };
    crash_matrix(Matrix::new(Mode::Honest, DISK_512, CONTROL_SEEDS).with_faults(faults))
        .assert_holds();
    let report =
        crash_matrix(Matrix::new(Mode::DestroyNewestSlot, DISK_512, 2).with_faults(faults));
    report.assert_fails_only_as(&["recovery"]);
}

/// Damages copy `copy` of the slot the NEXT commit publishes into, through the mounted
/// volume's own device (written and flushed, as corruption after an acknowledged commit),
/// then crashes that next commit at every boundary, with multi-tear plans. The volume must
/// recover automatically: it mounts the last acknowledged generation or the one in flight,
/// with its exact contents, and never refuses.
fn damaged_target_matrix(disk: Disk, seeds: u64) -> Report {
    let started = Instant::now();
    let mut report = Report::default();
    let matrix = Matrix::new(Mode::MultiTear, disk, seeds);
    for seed in (0..seeds * scale()).map(|index| FIRST_SEED + index) {
        let mut rng = Rng(seed);
        let steps = workload(&mut rng, Shape::Mixed, matrix.commits);
        let clean = run_workload(&matrix, &steps, FaultConfig::default(), false, false, None)
            .expect("the clean run");
        report.workloads += 1;
        let image = clean.device.durable_image();
        let acked = clean.acked.expect("an acknowledged generation");
        let model = clean.models[&acked].clone();
        let target = (acked + 1) % 2;
        for copy in 0..2u64 {
            // The run: mount, damage, one commit. Count its operations once, cleanly.
            let run_once = |config: FaultConfig| -> (FaultDevice, Model, Result<(), SlateError>) {
                let device = matrix.disk.device_from_image_with(&image, config);
                let mut next = model.clone();
                let Ok(mut volume) = Volume::mount_with_faults(
                    device.clone(),
                    MountOptions::default(),
                    matrix.faults,
                ) else {
                    return (device, next, Err(SlateError::Poisoned));
                };
                let mut raw = device.clone();
                let lba = matrix.disk.selector_lba(target, copy);
                let garbage = vec![0xC3u8; matrix.disk.sector as usize];
                if raw.write_blocks(lba, 1, &garbage).is_err() || raw.flush().is_err() {
                    return (device, next, Err(SlateError::Poisoned));
                }
                let ops = vec![Op::WriteExtent {
                    dataset: 2,
                    object: 31,
                    index: 0,
                }];
                let result = volume.commit(|tx| apply(tx, &ops, &mut next)).map(|_| ());
                (device, next, result)
            };
            let (clean_device, next_model, result) = run_once(FaultConfig::default());
            assert!(
                result.is_ok(),
                "seed {seed:#x}: the commit after the damage failed"
            );
            let ops = clean_device.log().len();
            let mut models = clean.models.clone();
            models.insert(acked + 1, next_model);
            for crash in 0..=ops {
                let (device, _, _) = run_once(FaultConfig {
                    power_loss: Some(PowerLoss {
                        at: OpRef::Op(crash),
                        completes: false,
                    }),
                    ..FaultConfig::default()
                });
                report.crash_points += 1;
                let pending = device.pending();
                let mut plans = vec![
                    Vec::new(),
                    (0..pending.len()).map(CrashStep::Persist).collect(),
                ];
                plans.extend(multi_tear_plans(&pending, MULTI_TEAR_SAMPLES + 1, &mut rng));
                let run = Run {
                    device: device.clone(),
                    acked: Some(acked),
                    in_flight: Some(acked + 1),
                    models: models.clone(),
                    refused: 0,
                    step_ops: Vec::new(),
                    snapshot: None,
                };
                for plan in plans {
                    let image = device.crash_image(&plan);
                    let case = report.cases;
                    report.record(check(&matrix, &run, &image, case, None, &mut rng), || {
                        let record = FailureRecord::capture(&device, seed, &plan);
                        format!("damaged target copy {copy}: {record}")
                    });
                }
            }
        }
    }
    eprintln!(
        "damaged target {}/{}: {} workloads, {} crash points, {} cases, {:?}, {} failures, {:.2?}",
        disk.sector,
        disk.patch,
        report.workloads,
        report.crash_points,
        report.cases,
        report.outcomes,
        report.failure_count,
        started.elapsed()
    );
    report
}

/// The review's sequence (inside the fault model): the slot the next commit publishes into
/// loses one copy after the last acknowledged commit, while the volume is mounted, and a
/// power loss tears the next publication's selector writes. Publication reads the slot
/// before each write, never overwrites its only valid copy, so the volume always recovers.
#[test]
fn a_target_slot_damaged_after_mount_still_recovers_from_every_crash_of_the_next_commit() {
    for disk in [DISK_512, DISK_4K] {
        let report = damaged_target_matrix(disk, 1);
        report.assert_holds();
        assert!(report.saw(Outcome::LastAcked) && report.saw(Outcome::InFlight));
    }
}

// ---------------------------------------------------------------------------------------
// Group commits through the serial coordinator (#544).
// ---------------------------------------------------------------------------------------

/// The service's NFC check: the names crate (#535), pinned to its Unicode version.
struct Nfc;

impl clean_slate_store::slatefs::NameCheck for Nfc {
    fn unicode_version(&self) -> u32 {
        clean_slate_names::UNICODE_VERSION
    }

    fn is_nfc(&self, name: &str) -> bool {
        clean_slate_names::validate(name.as_bytes()).is_ok()
    }
}

/// Client sessions of each group, after the admin session that creates the dataset.
const GROUP_CLIENTS: u64 = 4;
/// Group commits after the dataset's.
const GROUP_ROUNDS: u64 = 2;
/// The dataset the admin session creates: the first object epoch.
const GROUP_DATASET: u64 = clean_slate_store::slatefs::OBJECT_ID_BASE + 1;

/// One request of the group workload: who sent it, its sequence and the file it creates
/// (`None` for the dataset).
#[derive(Clone, Debug)]
struct GroupRequest {
    session: SessionId,
    sequence: u64,
    name: Option<String>,
}

struct GroupRun {
    device: FaultDevice,
    /// Requests whose completion was durable, with the outcome.
    acked: Vec<(GroupRequest, CoordOutcome)>,
    /// Every request queued.
    sent: Vec<GroupRequest>,
    /// Operations after format: crash points start here (the boot epoch's commit included).
    first_op: usize,
    /// The boot epoch handed to the clients, if `start_boot` returned.
    boot_epoch: Option<u64>,
}

fn group_format_request(disk: &Disk) -> clean_slate_store::slatefs::FormatRequest {
    let mut request = disk.format_request();
    request.features.incompatible = INCOMPAT_OUTCOME_RECORDS;
    request
}

fn group_mutation(request: &GroupRequest) -> Mutation {
    match &request.name {
        None => Mutation::CreateDataset {
            class: DatasetClass::User,
            owner: 1,
        },
        Some(name) => Mutation::Create {
            scope: Scope::dataset(GROUP_DATASET),
            folder: GROUP_DATASET,
            name: name.as_bytes().to_vec(),
            kind: ObjectKind::File,
            expected_revision: None,
        },
    }
}

/// Formats, boots the coordinator, creates the dataset with the admin session, then runs
/// [`GROUP_ROUNDS`] group commits of [`GROUP_CLIENTS`] creates each, stopping at the first
/// failure.
fn group_run(disk: Disk, config: FaultConfig, faults: CoordinatorFaults) -> GroupRun {
    let device = disk.device(config);
    let mut run = GroupRun {
        device: device.clone(),
        acked: Vec::new(),
        sent: Vec::new(),
        first_op: 0,
        boot_epoch: None,
    };
    let mut target = device.clone();
    if clean_slate_store::slatefs::format(&mut target, &group_format_request(&disk)).is_err() {
        return run;
    }
    run.first_op = device.log().len();
    let Ok(volume) = Volume::mount(device.clone(), MountOptions::default()) else {
        return run;
    };
    let Ok(mut coord) =
        Coordinator::start_boot_with_faults(volume, Nfc, CoordinatorOptions::default(), faults)
    else {
        return run;
    };
    let epoch = coord.boot_epoch();
    run.boot_epoch = Some(epoch);
    let admin = SessionId::new(epoch, 1);
    let clients: Vec<SessionId> = (0..GROUP_CLIENTS)
        .map(|n| SessionId::new(epoch, 10 + n))
        .collect();
    for session in std::iter::once(admin).chain(clients.iter().copied()) {
        if coord.admit(session).is_err() {
            return run;
        }
    }
    let mut rounds: Vec<Vec<GroupRequest>> = vec![vec![GroupRequest {
        session: admin,
        sequence: 1,
        name: None,
    }]];
    for round in 0..GROUP_ROUNDS {
        rounds.push(
            clients
                .iter()
                .enumerate()
                .map(|(index, session)| GroupRequest {
                    session: *session,
                    sequence: round + 1,
                    name: Some(format!("r{round}c{index}")),
                })
                .collect(),
        );
    }
    for group in rounds {
        for request in &group {
            let Ok(Begun::Operation(operation)) = coord.begin(request.session, request.sequence)
            else {
                return run;
            };
            if coord.stage(operation, group_mutation(request)).is_err()
                || coord.commit(operation).is_err()
            {
                return run;
            }
            run.sent.push(request.clone());
        }
        let Ok(done) = coord.run() else {
            return run;
        };
        for completion in done {
            if let Disposition::Durable(outcome) = completion.disposition {
                let request = run
                    .sent
                    .iter()
                    .find(|r| r.session == completion.session && r.sequence == completion.sequence)
                    .cloned()
                    .expect("a completion for a request that was sent");
                run.acked.push((request, outcome));
            }
        }
        if coord.is_poisoned() {
            return run;
        }
    }
    run
}

/// Mounts a crash image and checks every request against its durable outcome record: an
/// acknowledged request is recorded with its acknowledged outcome and its mutation is
/// present; any other request is either recorded as a success with its mutation present (its
/// commit was in flight and became durable) or `UnknownOutcome` with its mutation absent,
/// never a success without its mutation. The inquiry runs as the service would after a
/// reboot: a read-write mount (which flushes, so what it reads is durable) and a new boot,
/// which moves the boot epoch past the run's and refuses the run's sessions.
fn check_group_image(disk: &Disk, run: &GroupRun, image: &[u8]) -> Result<(), String> {
    let device = disk.device_from_image(image);
    let volume = Volume::mount(device, MountOptions::default())
        .map_err(|error| format!("mount refused: {:?}", error.error))?;
    let mut coord = Coordinator::start_boot(volume, Nfc, CoordinatorOptions::default())
        .map_err(|e| format!("new boot: {:?}", e.error))?;
    if let Some(epoch) = run.boot_epoch {
        if coord.boot_epoch() <= epoch {
            return Err(format!(
                "the new boot's epoch {} is not above the run's {epoch}",
                coord.boot_epoch()
            ));
        }
        if coord.admit(SessionId::new(epoch, 10)) != Err(ObjectError::Stale) {
            return Err("a session of the earlier boot was admitted".into());
        }
    }
    let dataset_exists = coord.read(|r| r.dataset(GROUP_DATASET)).is_ok();
    for request in &run.sent {
        let acked = run
            .acked
            .iter()
            .find(|(r, _)| r.session == request.session && r.sequence == request.sequence)
            .map(|(_, outcome)| outcome);
        let present = match &request.name {
            None => dataset_exists,
            Some(name) => {
                dataset_exists
                    && coord
                        .read(|r| {
                            r.lookup(
                                &Scope::dataset(GROUP_DATASET),
                                GROUP_DATASET,
                                name.as_bytes(),
                            )
                        })
                        .is_ok()
            }
        };
        // A later request of the same session whose commit became durable replaced the record.
        let superseded = run
            .sent
            .iter()
            .any(|r| r.session == request.session && r.sequence > request.sequence);
        let inquired = coord.inquire(request.session, request.sequence);
        match (&inquired, acked) {
            (Ok(found), Some(acked)) if found == acked && present => {}
            (Err(ObjectError::Stale), Some(_)) if superseded && present => {}
            (_, Some(acked)) => {
                return Err(format!(
                "{request:?} was acknowledged {acked:?}; inquiry {inquired:?}, present {present}"
            ))
            }
            (Ok(found), None) if found.status == 0 && present => {}
            (Err(ObjectError::UnknownOutcome), None) if !present => {}
            _ => {
                return Err(format!(
                    "{request:?}: inquiry {inquired:?} with the mutation present {present}"
                ))
            }
        }
    }
    Ok(())
}

/// Crashes the group workload at every write and flush boundary after format (the boot
/// epoch's commit included), with every subset and order of the pending patches when they are
/// few and a sample otherwise; returns (crash points, cases).
fn group_crash_matrix(disk: Disk, faults: CoordinatorFaults) -> Result<(usize, usize), String> {
    let clean = group_run(disk, FaultConfig::default(), faults);
    if clean.acked.len() as u64 != 1 + GROUP_CLIENTS * GROUP_ROUNDS {
        return Err(format!("the clean run acknowledged {}", clean.acked.len()));
    }
    let mut rng = Rng(FIRST_SEED ^ 0x544);
    let mut points = 0;
    let mut cases = 0;
    for at in clean.first_op..=clean.device.log().len() {
        let config = FaultConfig {
            power_loss: Some(PowerLoss {
                at: OpRef::Op(at),
                completes: false,
            }),
            ..FaultConfig::default()
        };
        let run = group_run(disk, config, faults);
        points += 1;
        for plan in sector_plans(&run.device.pending(), SAMPLED_PLANS, &mut rng) {
            cases += 1;
            let image = run.device.crash_image(&plan);
            check_group_image(&disk, &run, &image)
                .map_err(|e| format!("crash at operation {at}, plan {plan:?}: {e}"))?;
        }
    }
    Ok((points, cases))
}

#[test]
fn group_commits_never_report_a_success_a_crash_lost() {
    for disk in [DISK_512, DISK_4K, DISK_4K_SPLIT] {
        let started = Instant::now();
        let (points, cases) = group_crash_matrix(disk, CoordinatorFaults::default()).unwrap();
        assert!(points > 20, "{points} crash points");
        eprintln!(
            "group commits {}/{}: {points} crash points, {cases} cases in {:.2?}",
            disk.sector,
            disk.patch,
            started.elapsed()
        );
    }
}

#[test]
fn negative_control_outcomes_outside_the_mutations_commit_fail_the_group_matrix() {
    let faults = CoordinatorFaults {
        skip_outcome_records: true,
        ..CoordinatorFaults::default()
    };
    let result = group_crash_matrix(DISK_512, faults);
    assert!(
        result.as_ref().is_err_and(|e| e.contains("inquiry")),
        "{result:?}"
    );
}

// ---------------------------------------------------------------------------------------
// Extents (#543): partial-page writes, truncates, a remove and a rename-replace of files with
// extents at every write and flush boundary, and
// #667's extent-ID share (no reuse across a crash and a crash during the recovering mount).
// ---------------------------------------------------------------------------------------

mod extent_crashes {
    use std::collections::BTreeMap;

    use clean_slate_block::fault_device::{
        sampled_plans, CrashStep, FaultConfig, FaultDevice, OpRef, PowerLoss, SplitMix64 as Rng,
    };
    use clean_slate_store::slatefs::{
        check_namespace, commit_objects, read_objects, Committed, DatasetClass, MountOptions,
        NameCheck, ObjectError, ObjectFaults, ObjectInfo, ObjectKind, ObjectReader, Rename, Scope,
        Volume, MAX_EXTENT_MAP_ENTRIES, OBJECT_ID_BASE, PAGE_SIZE,
    };

    use super::slatefs_testkit::{check_scrub, format_device, Disk};

    const DISK: Disk = Disk::new(512, 512, 256);
    const A: u64 = OBJECT_ID_BASE + 1;
    const PAGE: u64 = PAGE_SIZE as u64;
    const SEED: u64 = 0x543_c000;
    /// Second crashes sampled inside the recovering mount of each crash image.
    const RECOVERY_CRASHES: usize = 1;
    /// Every name the workload uses.
    const NAMES: [&str; 3] = ["f", "g", "h"];
    const PROBE: &str = "probe";

    struct Nfc;

    impl NameCheck for Nfc {
        fn unicode_version(&self) -> u32 {
            clean_slate_names::UNICODE_VERSION
        }

        fn is_nfc(&self, name: &str) -> bool {
            clean_slate_names::validate(name.as_bytes()).is_ok()
        }
    }

    #[derive(Clone, Copy, Debug)]
    enum Step {
        /// Creates dataset A.
        Setup,
        Create(&'static str),
        Write(&'static str, u64, u8, usize),
        Truncate(&'static str, u64),
        Remove(&'static str),
        /// Renames the first name over the second, replacing it.
        Replace(&'static str, &'static str),
    }

    /// Whole pages, two partial pages across a page boundary, a shrink with a partial page,
    /// a partial page inside, an extend, a partial page past every old extent, a clear and a
    /// rewrite (where IDs taken from the file's own records would repeat), then a rename
    /// that replaces a file with extents and a remove of a file with extents.
    const STEPS: &[Step] = &[
        Step::Setup,
        Step::Create("f"),
        Step::Write("f", 0, 0xA1, 3 * PAGE_SIZE),
        Step::Write("f", 4000, 0xB2, 200),
        Step::Truncate("f", PAGE + 100),
        Step::Write("f", 50, 0xC3, 10),
        Step::Truncate("f", 3 * PAGE + 5),
        Step::Write("f", 3 * PAGE, 0xD4, 2),
        Step::Truncate("f", 0),
        Step::Write("f", 0, 0xE5, 7),
        Step::Create("g"),
        Step::Write("g", 0, 0xF6, 2 * PAGE_SIZE + 10),
        Step::Replace("g", "f"),
        Step::Create("h"),
        Step::Write("h", 0, 0x17, 3 * PAGE_SIZE),
        Step::Remove("h"),
    ];

    /// The files of one generation by name, or `None` before the dataset exists.
    type Files = Option<BTreeMap<&'static str, Vec<u8>>>;

    fn model_step(files: &mut Files, step: Step) {
        if let Step::Setup = step {
            *files = Some(BTreeMap::new());
            return;
        }
        let files = files.as_mut().unwrap();
        match step {
            Step::Setup => {}
            Step::Create(name) => {
                files.insert(name, Vec::new());
            }
            Step::Write(name, offset, byte, len) => {
                let bytes = files.get_mut(name).unwrap();
                let end = offset as usize + len;
                if bytes.len() < end {
                    bytes.resize(end, 0);
                }
                bytes[offset as usize..end].fill(byte);
            }
            Step::Truncate(name, length) => files.get_mut(name).unwrap().resize(length as usize, 0),
            Step::Remove(name) => {
                files.remove(name);
            }
            Step::Replace(from, to) => {
                let moved = files.remove(from).unwrap();
                files.insert(to, moved);
            }
        }
    }

    fn engine_step(
        volume: &mut Volume<FaultDevice>,
        step: Step,
        faults: ObjectFaults,
    ) -> Result<Committed, ObjectError> {
        let scope = Scope::dataset(A);
        commit_objects(volume, &Nfc, |w| {
            w.inject_faults(faults);
            let lookup = |w: &mut clean_slate_store::slatefs::ObjectWriter<'_>, name: &str| {
                w.reader().lookup(&scope, A, name.as_bytes())
            };
            match step {
                Step::Setup => {
                    let root = w.create_dataset(DatasetClass::User, 1)?;
                    assert_eq!(root.dataset, A);
                }
                Step::Create(name) => {
                    w.create(&scope, A, name.as_bytes(), ObjectKind::File, None)?;
                }
                Step::Write(name, offset, byte, len) => {
                    let file = lookup(w, name)?;
                    w.write_at(&scope, file.id, file.epoch, offset, &vec![byte; len], None)?;
                }
                Step::Truncate(name, length) => {
                    let file = lookup(w, name)?;
                    w.truncate(&scope, file.id, file.epoch, length, None)?;
                }
                Step::Remove(name) => {
                    w.remove(&scope, A, name.as_bytes(), None)?;
                }
                Step::Replace(from, to) => {
                    w.rename(&Rename {
                        from: scope,
                        from_parent: A,
                        from_name: from.as_bytes(),
                        to: scope,
                        to_parent: A,
                        to_name: to.as_bytes(),
                        replace: true,
                        expected_revision: None,
                    })?;
                }
            }
            Ok(())
        })
        .map(|(_, committed)| committed)
    }

    fn file(r: &mut ObjectReader<'_>, name: &str) -> Result<Option<ObjectInfo>, ObjectError> {
        match r.lookup(&Scope::dataset(A), A, name.as_bytes()) {
            Ok(info) => Ok(Some(info)),
            Err(ObjectError::NotFound) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Every workload file's bytes, read back through `read_at`.
    fn contents(
        volume: &mut Volume<FaultDevice>,
    ) -> Result<BTreeMap<&'static str, Vec<u8>>, ObjectError> {
        let scope = Scope::dataset(A);
        read_objects(volume, &Nfc, |r| {
            let mut files = BTreeMap::new();
            for name in NAMES {
                let Some(info) = file(r, name)? else {
                    continue;
                };
                let mut out = vec![0u8; info.length as usize];
                let mut at = 0;
                while at < out.len() {
                    let end = out.len().min(at + 65536);
                    let got =
                        r.read_at(&scope, info.id, info.epoch, at as u64, &mut out[at..end])?;
                    assert!(got > 0);
                    at += got;
                }
                files.insert(name, out);
            }
            Ok(files)
        })
    }

    /// The extent IDs of the named files that exist.
    fn extent_ids(
        volume: &mut Volume<FaultDevice>,
        names: &[&str],
    ) -> Result<Vec<u64>, ObjectError> {
        read_objects(volume, &Nfc, |r| {
            let mut ids = Vec::new();
            for name in names {
                if let Some(info) = file(r, name)? {
                    let map = r.extent_map(
                        &Scope::dataset(A),
                        info.id,
                        info.epoch,
                        0,
                        MAX_EXTENT_MAP_ENTRIES,
                    )?;
                    ids.extend(map.iter().map(|extent| extent.id));
                }
            }
            Ok(ids)
        })
    }

    struct Run {
        device: FaultDevice,
        acked: u64,
        in_flight: Option<u64>,
        models: BTreeMap<u64, Files>,
        /// Every extent ID an acknowledged generation held.
        acked_ids: Vec<u64>,
        first_op: usize,
    }

    fn run(config: FaultConfig, faults: ObjectFaults, check_clean: bool) -> Result<Run, String> {
        let clean = config.power_loss.is_none();
        let device = DISK.device(config);
        let mut format_target = device.clone();
        format_device(&mut format_target, &DISK).map_err(|e| format!("format: {e:?}"))?;
        let mut run = Run {
            device: device.clone(),
            acked: 1,
            in_flight: None,
            models: BTreeMap::from([(1, None)]),
            acked_ids: Vec::new(),
            first_op: 0,
        };
        let mut volume = Volume::mount(device.clone(), MountOptions::default())
            .map_err(|e| format!("mount: {:?}", e.error))?;
        run.first_op = device.log().len();
        let mut model: Files = None;
        for step in STEPS {
            let generation = volume.generation() + 1;
            let mut next = model.clone();
            model_step(&mut next, *step);
            match engine_step(&mut volume, *step, faults) {
                Ok(Committed::Published {
                    generation: got, ..
                }) if got == generation => {
                    let ids = extent_ids(&mut volume, &NAMES).map_err(|e| format!("map: {e:?}"))?;
                    for id in ids {
                        if run.acked_ids.contains(&id) {
                            continue;
                        }
                        if check_clean && run.acked_ids.iter().any(|acked| *acked >= id) {
                            return Err(format!("extent ID {id} is not above {:?}", run.acked_ids));
                        }
                        run.acked_ids.push(id);
                    }
                    run.acked = generation;
                    run.models.insert(generation, next.clone());
                    model = next;
                }
                Ok(other) => return Err(format!("committed {other:?}")),
                Err(error) => {
                    if clean {
                        return Err(format!("the clean run failed at {step:?}: {error:?}"));
                    }
                    run.in_flight = Some(generation);
                    run.models.insert(generation, next);
                    return Ok(run);
                }
            }
        }
        Ok(run)
    }

    /// Mounts `image` and checks it: the acknowledged or in-flight generation with exactly
    /// its files and bytes, clean scrubs, and a new extent whose ID is above every
    /// acknowledged one.
    fn check_image(run: &Run, image: &[u8], faults: ObjectFaults) -> Result<(), String> {
        let mut volume = Volume::mount(DISK.device_from_image(image), MountOptions::default())
            .map_err(|e| format!("mount refused: {:?}", e.error))?;
        check_volume(run, &mut volume, faults)
    }

    fn check_volume(
        run: &Run,
        volume: &mut Volume<FaultDevice>,
        faults: ObjectFaults,
    ) -> Result<(), String> {
        let found = volume.generation();
        if found != run.acked && Some(found) != run.in_flight {
            return Err(format!(
                "mounted generation {found}, acknowledged {}, in flight {:?}",
                run.acked, run.in_flight
            ));
        }
        let Some(model) = run.models[&found].clone() else {
            return Ok(());
        };
        let files = contents(volume).map_err(|e| format!("read: {e:?}"))?;
        if files != model {
            return Err(format!("generation {found}: the files differ"));
        }
        let directory = volume.directory().map_err(|e| format!("{e:?}"))?;
        let security = volume.security().map_err(|e| format!("{e:?}"))?;
        let mut reader = volume.reader().map_err(|e| format!("{e:?}"))?;
        let report = check_namespace(&mut reader, directory, security, found)
            .map_err(|e| format!("{e:?}"))?;
        if !report.is_clean() {
            return Err(format!("findings {:?}", report.findings));
        }
        check_scrub(volume)?;
        // A new extent in a new file: its ID may not repeat or fall below an acknowledged one.
        for step in [Step::Create(PROBE), Step::Write(PROBE, 0, 0x5A, PAGE_SIZE)] {
            let probe = engine_step(volume, step, faults).map_err(|e| format!("probe: {e:?}"))?;
            if !matches!(probe, Committed::Published { .. }) {
                return Err("the probe published nothing".into());
            }
        }
        let ids = extent_ids(volume, &[PROBE]).map_err(|e| format!("{e:?}"))?;
        let new = ids.first().copied().ok_or("the probe left no extent")?;
        if run.acked_ids.iter().any(|acked| *acked >= new) {
            return Err(format!(
                "after the crash the new extent ID {new} is not above every acknowledged one {:?}",
                run.acked_ids
            ));
        }
        Ok(())
    }

    /// Crashes again inside the read-write mount of `image` (which may complete an
    /// interrupted publication and restore redundancy), at one sampled operation, then
    /// checks the result.
    fn crash_during_recovery(
        run: &Run,
        image: &[u8],
        faults: ObjectFaults,
        rng: &mut Rng,
    ) -> Result<usize, String> {
        let device = DISK.device_from_image(image);
        let volume = Volume::mount(device.clone(), MountOptions::default())
            .map_err(|e| format!("recovering mount refused: {:?}", e.error))?;
        drop(volume);
        let ops = device.log().len();
        let mut cases = 0;
        for _ in 0..RECOVERY_CRASHES {
            let at = rng.below(ops + 1);
            let config = FaultConfig {
                power_loss: Some(PowerLoss {
                    at: OpRef::Op(at),
                    completes: false,
                }),
                ..FaultConfig::default()
            };
            let attempt = DISK.device_from_image_with(image, config);
            let crashed = match Volume::mount(attempt.clone(), MountOptions::default()) {
                Ok(volume) => volume.into_device(),
                Err(error) => error.device,
            };
            let pending = crashed.pending();
            let mut plans: Vec<Vec<CrashStep>> = vec![
                Vec::new(),
                (0..pending.len()).map(CrashStep::Persist).collect(),
            ];
            plans.extend(sampled_plans(pending.len(), 1, rng));
            for plan in plans {
                cases += 1;
                let again = crashed.crash_image(&plan);
                check_image(run, &again, faults)
                    .map_err(|e| format!("second crash at mount op {at}, plan {plan:?}: {e}"))?;
            }
        }
        Ok(cases)
    }

    /// Crashes the workload at every write and flush boundary after format, persisting none,
    /// all and two random subsets of the pending sector patches, and crashes again inside the
    /// recovering mount of each crash image.
    fn check_crashes(faults: ObjectFaults, check_clean: bool) -> Result<(usize, usize), String> {
        let clean = run(FaultConfig::default(), faults, check_clean)?;
        if clean.in_flight.is_some() {
            return Err("the clean run failed".into());
        }
        let mut rng = Rng(SEED);
        let mut points = 0;
        let mut cases = 0;
        for at in clean.first_op..=clean.device.log().len() {
            let config = FaultConfig {
                power_loss: Some(PowerLoss {
                    at: OpRef::Op(at),
                    completes: false,
                }),
                ..FaultConfig::default()
            };
            let crashed = run(config, faults, check_clean)?;
            points += 1;
            let pending = crashed.device.pending();
            let mut plans: Vec<Vec<CrashStep>> = vec![
                Vec::new(),
                (0..pending.len()).map(CrashStep::Persist).collect(),
            ];
            plans.extend(sampled_plans(pending.len(), 2, &mut rng));
            for plan in plans {
                cases += 1;
                let image = crashed.device.crash_image(&plan);
                check_image(&crashed, &image, faults)
                    .map_err(|e| format!("crash at operation {at}, plan {plan:?}: {e}"))?;
                cases += crash_during_recovery(&crashed, &image, faults, &mut rng)
                    .map_err(|e| format!("crash at operation {at}, plan {plan:?}: {e}"))?;
            }
        }
        Ok((points, cases))
    }

    #[test]
    fn partial_page_writes_truncates_removes_and_replaces_survive_a_crash_at_every_boundary() {
        let started = std::time::Instant::now();
        let (points, cases) = check_crashes(ObjectFaults::default(), true).unwrap();
        assert!(points > 100, "{points} crash points");
        eprintln!(
            "{points} crash points, {cases} cases in {:.2?}",
            started.elapsed()
        );
    }

    #[test]
    fn negative_control_extent_ids_from_data_history_repeat_an_id_after_a_crash() {
        let faults = ObjectFaults {
            extent_ids_from_data_history: true,
            ..ObjectFaults::default()
        };
        // The clean run's own check is off: the reuse must show at a crash point, after the
        // remount.
        let result = check_crashes(faults, false);
        assert!(
            result
                .as_ref()
                .is_err_and(|e| e.contains("crash at operation") && e.contains("after the crash")),
            "{result:?}"
        );
    }
}

// ---------------------------------------------------------------------------------------
// Orphans (#545): a streaming save through `create_temporary`, writes and the final `link`
// replacing a file, crashed at every write and flush boundary. Every image shows the old file
// or the complete new one, never a partial publication and never the temporary; mount-time
// cleanup then reclaims any temporary the crash left.
// ---------------------------------------------------------------------------------------

mod orphan_crashes {
    use std::collections::BTreeMap;

    use clean_slate_block::fault_device::{
        sampled_plans, CrashStep, FaultConfig, FaultDevice, OpRef, PowerLoss, SplitMix64 as Rng,
    };
    use clean_slate_store::slatefs::{
        check_namespace, check_orphan_records, commit_objects, format, read_objects,
        reclaim_orphans, Committed, DatasetClass, Features, MountOptions, NameCheck, ObjectError,
        ObjectKind, Scope, SessionId, Volume, INCOMPAT_ORPHAN_RECORDS, OBJECT_ID_BASE, PAGE_SIZE,
    };

    use super::slatefs_testkit::{check_scrub, Disk};

    const DISK: Disk = Disk::new(512, 512, 256);
    const A: u64 = OBJECT_ID_BASE + 1;
    const PAGE: u64 = PAGE_SIZE as u64;
    const SEED: u64 = 0x545_c000;
    const OLD: &[u8] = b"the old document, acknowledged before the save started";

    struct Nfc;

    impl NameCheck for Nfc {
        fn unicode_version(&self) -> u32 {
            clean_slate_names::UNICODE_VERSION
        }

        fn is_nfc(&self, name: &str) -> bool {
            clean_slate_names::validate(name.as_bytes()).is_ok()
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Step {
        Setup,
        CreateDoc,
        WriteDoc,
        CreateTemporary,
        /// Writes chunk `n` of the new contents into the temporary.
        WriteTemporary(u64),
        /// Publishes the temporary as `doc`, replacing the old one.
        Link,
    }

    const STEPS: &[Step] = &[
        Step::Setup,
        Step::CreateDoc,
        Step::WriteDoc,
        Step::CreateTemporary,
        Step::WriteTemporary(0),
        Step::WriteTemporary(1),
        Step::Link,
    ];

    /// The new contents: two chunks of a page and a half, so the second write rewrites a
    /// partial page the first left.
    fn new_contents() -> Vec<u8> {
        (0..3 * PAGE).map(|i| (i % 251) as u8 ^ 0x5A).collect()
    }

    fn chunk(n: u64) -> (u64, Vec<u8>) {
        let half = 3 * PAGE / 2;
        let all = new_contents();
        let at = (n * half) as usize;
        (n * half, all[at..at + half as usize].to_vec())
    }

    /// What `doc` holds after each step (`None` before it exists or the dataset does).
    fn doc_after(step: Step) -> Option<Vec<u8>> {
        match step {
            Step::Setup => None,
            Step::CreateDoc => Some(Vec::new()),
            Step::Link => Some(new_contents()),
            _ => Some(OLD.to_vec()),
        }
    }

    fn session() -> SessionId {
        SessionId::new(1, 1)
    }

    fn engine_step(
        volume: &mut Volume<FaultDevice>,
        step: Step,
        temp: &mut Option<(u64, u64)>,
    ) -> Result<Committed, ObjectError> {
        let scope = Scope::dataset(A);
        let mut made = None;
        let committed = commit_objects(volume, &Nfc, |w| {
            w.set_session_for_test(Some(session()));
            match step {
                Step::Setup => {
                    w.create_dataset(DatasetClass::User, 1)?;
                }
                Step::CreateDoc => {
                    w.create(&scope, A, b"doc", ObjectKind::File, None)?;
                }
                Step::WriteDoc => {
                    let doc = w.reader().lookup(&scope, A, b"doc")?;
                    w.write_at(&scope, doc.id, doc.epoch, 0, OLD, None)?;
                }
                Step::CreateTemporary => {
                    let info = w.create_temporary(&scope, A)?;
                    made = Some((info.id, info.epoch));
                }
                Step::WriteTemporary(n) => {
                    let (id, epoch) = temp.expect("a temporary");
                    let (offset, bytes) = chunk(n);
                    w.write_at(&scope, id, epoch, offset, &bytes, None)?;
                }
                Step::Link => {
                    let (id, epoch) = temp.expect("a temporary");
                    let doc = w.reader().lookup(&scope, A, b"doc")?;
                    w.link(&scope, id, epoch, A, b"doc", Some((doc.id, doc.epoch)))?;
                }
            }
            Ok(())
        })
        .map(|(_, committed)| committed);
        if made.is_some() && committed.is_ok() {
            *temp = made;
        }
        committed
    }

    struct Run {
        device: FaultDevice,
        acked: u64,
        in_flight: Option<u64>,
        /// `doc` at each generation.
        docs: BTreeMap<u64, Option<Vec<u8>>>,
        /// The generation the link step forms.
        link_generation: u64,
        first_op: usize,
    }

    fn run(config: FaultConfig) -> Result<Run, String> {
        let clean = config.power_loss.is_none();
        let device = DISK.device(config);
        let mut request = DISK.format_request();
        request.features = Features {
            incompatible: INCOMPAT_ORPHAN_RECORDS,
            ..Features::default()
        };
        format(&mut device.clone(), &request).map_err(|e| format!("format: {e:?}"))?;
        let mut volume = Volume::mount(device.clone(), MountOptions::default())
            .map_err(|e| format!("mount: {:?}", e.error))?;
        let mut run = Run {
            device: device.clone(),
            acked: volume.generation(),
            in_flight: None,
            docs: BTreeMap::from([(volume.generation(), None)]),
            link_generation: volume.generation() + STEPS.len() as u64,
            first_op: device.log().len(),
        };
        let mut temp = None;
        for step in STEPS {
            let generation = volume.generation() + 1;
            run.docs.insert(generation, doc_after(*step));
            match engine_step(&mut volume, *step, &mut temp) {
                Ok(Committed::Published {
                    generation: got, ..
                }) if got == generation => run.acked = generation,
                Ok(other) => return Err(format!("committed {other:?}")),
                Err(error) => {
                    if clean {
                        return Err(format!("the clean run failed at {step:?}: {error:?}"));
                    }
                    run.in_flight = Some(generation);
                    return Ok(run);
                }
            }
        }
        Ok(run)
    }

    /// Mounts `image`: the acknowledged or in-flight generation, `doc` exactly as that
    /// generation holds it (the old file or the complete new one), no other name, clean
    /// scrubs, and mount-time cleanup reclaiming every orphan without touching `doc`.
    /// Returns whether `doc` was the new file.
    fn check_image(run: &Run, image: &[u8]) -> Result<bool, String> {
        let mut volume = Volume::mount(DISK.device_from_image(image), MountOptions::default())
            .map_err(|e| format!("mount refused: {:?}", e.error))?;
        let found = volume.generation();
        if found != run.acked && Some(found) != run.in_flight {
            return Err(format!(
                "mounted generation {found}, acknowledged {}, in flight {:?}",
                run.acked, run.in_flight
            ));
        }
        let Some(expected) = run.docs[&found].clone() else {
            return Ok(false);
        };
        let doc = read_doc(&mut volume)?;
        if doc != expected {
            return Err(format!(
                "generation {found}: doc has {} bytes, expected {} (a partial publication?)",
                doc.len(),
                expected.len()
            ));
        }
        check(&mut volume, found)?;
        // Mount-time cleanup: no session survives a remount.
        loop {
            let (batch, _) = reclaim_orphans(&mut volume, &Nfc, u64::MAX)
                .map_err(|e| format!("cleanup: {e:?}"))?;
            if !batch.more {
                break;
            }
        }
        let left = check_orphan_records(&mut volume).map_err(|e| format!("{e:?}"))?;
        if !left.is_empty() {
            return Err(format!("orphans left after cleanup: {left:?}"));
        }
        if read_doc(&mut volume)? != expected {
            return Err("cleanup changed doc".into());
        }
        let generation = volume.generation();
        check(&mut volume, generation)?;
        Ok(expected == new_contents())
    }

    fn read_doc(volume: &mut Volume<FaultDevice>) -> Result<Vec<u8>, String> {
        let scope = Scope::dataset(A);
        read_objects(volume, &Nfc, |r| {
            let listed = r.list(&scope, A, None, 64, None)?;
            if listed.len() != 1 || listed[0].name != b"doc" {
                return Err(ObjectError::Conflict);
            }
            let doc = &listed[0];
            let mut out = vec![0u8; doc.length as usize];
            let got = r.read_at(&scope, doc.id, doc.epoch, 0, &mut out)?;
            out.truncate(got);
            Ok(out)
        })
        .map_err(|e| format!("reading doc: {e:?} (Conflict: other names are visible)"))
    }

    fn check(volume: &mut Volume<FaultDevice>, generation: u64) -> Result<(), String> {
        let directory = volume.directory().map_err(|e| format!("{e:?}"))?;
        let security = volume.security().map_err(|e| format!("{e:?}"))?;
        let mut reader = volume.reader().map_err(|e| format!("{e:?}"))?;
        let report = check_namespace(&mut reader, directory, security, generation)
            .map_err(|e| format!("{e:?}"))?;
        if !report.is_clean() {
            return Err(format!("findings {:?}", report.findings));
        }
        check_scrub(volume)
    }

    #[test]
    fn every_flush_of_a_streaming_save_and_its_final_link_shows_the_old_or_the_new_file() {
        let started = std::time::Instant::now();
        let clean = run(FaultConfig::default()).unwrap();
        assert!(clean.in_flight.is_none());
        let mut rng = Rng(SEED);
        let (mut points, mut cases) = (0, 0);
        let (mut old_in_link, mut new_in_link) = (0, 0);
        for at in clean.first_op..=clean.device.log().len() {
            let config = FaultConfig {
                power_loss: Some(PowerLoss {
                    at: OpRef::Op(at),
                    completes: false,
                }),
                ..FaultConfig::default()
            };
            let crashed = run(config).unwrap();
            points += 1;
            let pending = crashed.device.pending();
            let mut plans: Vec<Vec<CrashStep>> = vec![
                Vec::new(),
                (0..pending.len()).map(CrashStep::Persist).collect(),
            ];
            plans.extend(sampled_plans(pending.len(), 2, &mut rng));
            for plan in plans {
                cases += 1;
                let image = crashed.device.crash_image(&plan);
                let new = check_image(&crashed, &image)
                    .unwrap_or_else(|e| panic!("crash at operation {at}, plan {plan:?}: {e}"));
                if crashed.in_flight == Some(crashed.link_generation) {
                    if new {
                        new_in_link += 1;
                    } else {
                        old_in_link += 1;
                    }
                }
            }
        }
        eprintln!(
            "{points} crash points, {cases} cases ({old_in_link} old and {new_in_link} new inside \
             the link commit) in {:.2?}",
            started.elapsed()
        );
        assert!(points > 50, "{points} crash points");
        // Crashes inside the link commit show both sides.
        assert!(old_in_link > 0 && new_in_link > 0);
    }
}

// ---------------------------------------------------------------------------------------
// Encrypted extents (#546): writes, a partial-page write, a truncate and a remove on an
// encrypted volume, then a key rotation in batches (each an ordinary commit, then the
// publication of the new epoch), crashed at every write and flush boundary. Every image
// mounts at the acknowledged or in-flight generation with exactly its bytes, every extent
// paired with its key record and every key record under the volume's current epoch or the
// next; a rotation the crash interrupted finishes when run again.
// ---------------------------------------------------------------------------------------

mod encryption_crashes {
    use std::collections::BTreeMap;

    use clean_slate_block::fault_device::{
        sampled_plans, CrashStep, FaultConfig, FaultDevice, OpRef, PowerLoss, SplitMix64 as Rng,
    };
    use clean_slate_store::slatefs::{
        check_volume_namespace, commit_objects, format, read_objects, rotate_key_epoch,
        DatasetClass, Features, MountOptions, NameCheck, ObjectError, ObjectKind, Scope,
        SlateError, Volume, INCOMPAT_ENCRYPTED_EXTENTS, OBJECT_ID_BASE, PAGE_SIZE,
    };

    use super::slatefs_testkit::{check_scrub, keys_for, Disk};

    const DISK: Disk = Disk::new(512, 512, 256);
    const A: u64 = OBJECT_ID_BASE + 1;
    const PAGE: u64 = PAGE_SIZE as u64;
    const SEED: u64 = 0x546_c000;
    /// Key records per rotation batch: three batches for the workload's keys.
    const BATCH: usize = 2;

    struct Nfc;

    impl NameCheck for Nfc {
        fn unicode_version(&self) -> u32 {
            clean_slate_names::UNICODE_VERSION
        }

        fn is_nfc(&self, name: &str) -> bool {
            clean_slate_names::validate(name.as_bytes()).is_ok()
        }
    }

    #[derive(Clone, Copy, Debug)]
    enum Step {
        Setup,
        Create(&'static str),
        Write(&'static str, u64, u8, usize),
        Truncate(&'static str, u64),
        Remove(&'static str),
        /// Rotates the key epoch 0 to 1 in batches of [`BATCH`].
        Rotate,
    }

    const STEPS: &[Step] = &[
        Step::Setup,
        Step::Create("f"),
        Step::Write("f", 0, 0xA1, 2 * PAGE_SIZE + 9),
        Step::Write("f", PAGE - 3, 0xB2, 10),
        Step::Truncate("f", PAGE + 100),
        Step::Create("g"),
        Step::Write("g", 0, 0xC3, 3 * PAGE_SIZE),
        Step::Remove("g"),
        Step::Rotate,
    ];

    type Files = Option<BTreeMap<&'static str, Vec<u8>>>;

    fn model_step(files: &mut Files, step: Step) {
        match step {
            Step::Setup => *files = Some(BTreeMap::new()),
            Step::Create(name) => {
                files.as_mut().unwrap().insert(name, Vec::new());
            }
            Step::Write(name, offset, byte, len) => {
                let bytes = files.as_mut().unwrap().get_mut(name).unwrap();
                let end = offset as usize + len;
                if bytes.len() < end {
                    bytes.resize(end, 0);
                }
                bytes[offset as usize..end].fill(byte);
            }
            Step::Truncate(name, length) => {
                files
                    .as_mut()
                    .unwrap()
                    .get_mut(name)
                    .unwrap()
                    .resize(length as usize, 0);
            }
            Step::Remove(name) => {
                files.as_mut().unwrap().remove(name);
            }
            Step::Rotate => {}
        }
    }

    fn engine_step(volume: &mut Volume<FaultDevice>, step: Step) -> Result<(), String> {
        let scope = Scope::dataset(A);
        if let Step::Rotate = step {
            return rotate_key_epoch(volume, BATCH)
                .map(|_| ())
                .map_err(|e| format!("{e:?}"));
        }
        commit_objects(volume, &Nfc, |w| {
            let lookup = |w: &mut clean_slate_store::slatefs::ObjectWriter<'_>, name: &str| {
                w.reader().lookup(&scope, A, name.as_bytes())
            };
            match step {
                Step::Setup => {
                    w.create_dataset(DatasetClass::User, 1)?;
                }
                Step::Create(name) => {
                    w.create(&scope, A, name.as_bytes(), ObjectKind::File, None)?;
                }
                Step::Write(name, offset, byte, len) => {
                    let file = lookup(w, name)?;
                    w.write_at(&scope, file.id, file.epoch, offset, &vec![byte; len], None)?;
                }
                Step::Truncate(name, length) => {
                    let file = lookup(w, name)?;
                    w.truncate(&scope, file.id, file.epoch, length, None)?;
                }
                Step::Remove(name) => {
                    w.remove(&scope, A, name.as_bytes(), None)?;
                }
                Step::Rotate => {}
            }
            Ok(())
        })
        .map(|_| ())
        .map_err(|e| format!("{e:?}"))
    }

    fn contents(
        volume: &mut Volume<FaultDevice>,
    ) -> Result<BTreeMap<&'static str, Vec<u8>>, ObjectError> {
        let scope = Scope::dataset(A);
        read_objects(volume, &Nfc, |r| {
            let mut files = BTreeMap::new();
            for name in ["f", "g"] {
                let info = match r.lookup(&scope, A, name.as_bytes()) {
                    Ok(info) => info,
                    Err(ObjectError::NotFound) => continue,
                    Err(error) => return Err(error),
                };
                let mut out = vec![0u8; info.length as usize];
                let mut at = 0;
                while at < out.len() {
                    at += r.read_at(&scope, info.id, info.epoch, at as u64, &mut out[at..])?;
                }
                files.insert(name, out);
            }
            Ok(files)
        })
    }

    struct Run {
        device: FaultDevice,
        acked: u64,
        in_flight: Option<u64>,
        /// The files of every generation the run reached (a rotation's generations share
        /// them).
        models: BTreeMap<u64, Files>,
        first_op: usize,
    }

    fn mount(device: FaultDevice) -> Result<Volume<FaultDevice>, String> {
        let mut volume = Volume::mount(device, MountOptions::default())
            .map_err(|e| format!("mount: {:?}", e.error))?;
        // The provider holds epochs 0 and 1 throughout: the run destroys epoch 0 only in the
        // provider it rotated with, after the publication, and a crash image is checked with
        // the epochs its own volume record allows (see `check_image`).
        volume
            .attach_keys(keys_for(&[0, 1]))
            .map_err(|e| format!("keys: {e:?}"))?;
        Ok(volume)
    }

    fn run(config: FaultConfig) -> Result<Run, String> {
        let clean = config.power_loss.is_none();
        let device = DISK.device(config);
        let mut request = DISK.format_request();
        request.features = Features {
            incompatible: INCOMPAT_ENCRYPTED_EXTENTS,
            ..Features::default()
        };
        format(&mut device.clone(), &request).map_err(|e| format!("format: {e:?}"))?;
        let mut run = Run {
            device: device.clone(),
            acked: 1,
            in_flight: None,
            models: BTreeMap::from([(1, None)]),
            first_op: 0,
        };
        let mut volume = mount(device.clone())?;
        run.first_op = device.log().len();
        let mut model: Files = None;
        for step in STEPS {
            let mut next = model.clone();
            model_step(&mut next, *step);
            let before = volume.generation();
            match engine_step(&mut volume, *step) {
                Ok(()) => {
                    for generation in before + 1..=volume.generation() {
                        run.models.insert(generation, next.clone());
                    }
                    run.acked = volume.generation();
                    model = next;
                }
                Err(error) => {
                    if clean {
                        return Err(format!("the clean run failed at {step:?}: {error}"));
                    }
                    // A poisoned writer still reports the generation before the failed
                    // commit: the last acknowledged one. A rotation may have published some
                    // batches before it.
                    for generation in before + 1..=volume.generation() {
                        run.models.insert(generation, next.clone());
                    }
                    run.acked = volume.generation();
                    run.in_flight = Some(run.acked + 1);
                    run.models.insert(run.acked + 1, next);
                    return Ok(run);
                }
            }
        }
        Ok(run)
    }

    fn check_image(run: &Run, image: &[u8]) -> Result<(), String> {
        let device = DISK.device_from_image(image);
        let mut volume = Volume::mount(device, MountOptions::default())
            .map_err(|e| format!("mount refused: {:?}", e.error))?;
        let found = volume.generation();
        if found != run.acked && Some(found) != run.in_flight {
            return Err(format!(
                "mounted generation {found}, acknowledged {}, in flight {:?}",
                run.acked, run.in_flight
            ));
        }
        // Once epoch 1 is published every key record must open without epoch 0, which the
        // rotation destroys next; before that, a record may be under either.
        let epoch = volume.volume_record().key_epoch;
        let epochs: &[u32] = if epoch == 1 { &[1] } else { &[0, 1] };
        volume
            .attach_keys(keys_for(epochs))
            .map_err(|e| format!("keys: {e:?}"))?;
        let Some(model) = run.models[&found].clone() else {
            return Ok(());
        };
        let files = contents(&mut volume).map_err(|e| format!("read: {e:?}"))?;
        if files != model {
            return Err(format!("generation {found}: the files differ"));
        }
        let report = check_volume_namespace(&mut volume).map_err(|e| format!("{e:?}"))?;
        if !report.is_clean() {
            return Err(format!("findings {:?}", report.findings));
        }
        check_scrub(&mut volume)?;
        // An interrupted rotation finishes when run again; a finished one needs epoch 2.
        if epoch == 0 {
            let rotation = rotate_key_epoch(&mut volume, BATCH).map_err(|e| format!("{e:?}"))?;
            if rotation.to != 1 {
                return Err(format!("rotated to {}", rotation.to));
            }
        } else if rotate_key_epoch(&mut volume, BATCH)
            != Err(SlateError::Crypto(
                clean_slate_store::slatefs::crypto::CryptoError::UnknownEpoch(2),
            ))
        {
            return Err("a rotation past epoch 1 ran without its secret".into());
        }
        let again = contents(&mut volume).map_err(|e| format!("read after rotation: {e:?}"))?;
        if again != model {
            return Err("the files changed across the rotation".into());
        }
        Ok(())
    }

    #[test]
    fn encrypted_writes_removes_and_a_rotation_survive_a_crash_at_every_boundary() {
        let started = std::time::Instant::now();
        let clean = run(FaultConfig::default()).unwrap();
        assert!(clean.in_flight.is_none());
        let mut rng = Rng(SEED);
        let mut points = 0;
        let mut cases = 0;
        for at in clean.first_op..=clean.device.log().len() {
            let config = FaultConfig {
                power_loss: Some(PowerLoss {
                    at: OpRef::Op(at),
                    completes: false,
                }),
                ..FaultConfig::default()
            };
            let crashed = run(config).unwrap();
            points += 1;
            let pending = crashed.device.pending();
            let mut plans: Vec<Vec<CrashStep>> = vec![
                Vec::new(),
                (0..pending.len()).map(CrashStep::Persist).collect(),
            ];
            plans.extend(sampled_plans(pending.len(), 2, &mut rng));
            for plan in plans {
                cases += 1;
                let image = crashed.device.crash_image(&plan);
                check_image(&crashed, &image)
                    .map_err(|e| format!("crash at operation {at}, plan {plan:?}: {e}"))
                    .unwrap();
            }
        }
        eprintln!(
            "encrypted: {points} crash points, {cases} cases in {:.2?}",
            started.elapsed()
        );
        assert!(points > 60, "{points} crash points");
    }
}
