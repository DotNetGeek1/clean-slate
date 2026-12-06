//! SlateFS crash matrix (FS1c, #541): format, the two-selector commit and mount on the
//! sector-level fault device (#532). `docs/SLATEFS-CORE.md` sections 2, 3 and 6 are the
//! contract.
//!
//! Each seeded workload (testkit) formats a volume, mounts it and runs its commits, with
//! the scrub after every commit. It is then run again with a power loss at every write and
//! flush boundary in turn (the interrupted operation stays in flight), the pending sector
//! patches are resolved by mode-specific crash plans, and the durable image is mounted. On
//! an honest device every case must mount the last acknowledged generation or the one in
//! flight, with exactly that generation's contents (every record, every payload byte) and
//! a clean scrub whose counts agree with the allocator; before format is acknowledged it
//! may instead be refused for having no valid selector. A sample of the recovered volumes
//! then commits once more and remounts, so recovery leaves a writable volume.
//!
//! Modes: honest (any subset and order of pending sectors) at 512 and 4096-byte sectors;
//! 4096-byte sectors split into 512-byte patches; byte tears of every write at 512; failed
//! I/O (a failed write, landed or not, or a failed flush, at every operation, with the
//! device online): the writer is poisoned, reopens and learns the outcome from the
//! generation it finds, which must be the last acknowledged or the one in flight, and the
//! workload then goes on to the end; a full disk (payload until refused, then deletes);
//! and two corruption modes: a bit flipped in the newest acknowledged selector (the mount
//! may then fall back one generation, which must be intact, or find no valid selector)
//! and a bit flipped in a root page of the newest selector (the mount must refuse, never
//! fall back).
//!
//! Negative controls arm one fault each through the store's `test-hooks` and assert the
//! matrix fails, every failure of the expected kind: omitting the first flush fails the
//! honest mode, splicing the older selector's security root into the mount fails it too,
//! and skipping the deferred-free rule fails the newest-selector bit-flip mode.
//!
//! `SLATEFS_CRASH_SCALE=N` runs N times as many seeded workloads in every mode.

mod slatefs_testkit;

use std::collections::BTreeMap;
use std::time::Instant;

use clean_slate_block::fault_device::{
    exhaustive_plans, random_subset, write_prefix_plans, CrashStep, FailedFlush, FailedWrite,
    FailureRecord, FaultConfig, FaultDevice, OpKind, OpRef, Patch, PowerLoss, SplitMix64 as Rng,
};
use clean_slate_block::{BlockIoError, BlockTransportError};
use clean_slate_store::slatefs::{
    crc32c, Committed, Corruption, MountOptions, PlannerFault, Selector, SlateError, Volume,
    VolumeFaults, SELECTOR_CRC_OFFSET,
};
use slatefs_testkit::{
    apply, check_scrub, format_device, read_model, run_step, workload, Disk, Model, Op, Shape,
    Step, FULL_DISK_PREFILL_STEPS,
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
/// Recovered volumes that commit once more and remount: one case in this many.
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
    /// Corruption: a bit flip in the selector of the last acknowledged generation.
    FlipNewestSelector,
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
        in_flight: Some(0),
        models: BTreeMap::from([(0, Model::genesis())]),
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
            run.acked = Some(0);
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
                let found = volume.generation();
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
    /// Corruption modes only: the generation before the last acknowledged one.
    RolledBack,
    RefusedBeforeFormatAck,
    /// Corruption modes only.
    RefusedNoSelector,
    /// Corruption modes only: the newest selector's root was damaged and the mount
    /// refused rather than fall back.
    RefusedDamagedRoot,
    /// Corruption modes only: the newest selector is intact but malformed, and the mount
    /// refused rather than fall back.
    RefusedMalformedNewest,
}

/// Mounts `image` and checks it against the run. Failure messages start with their kind.
/// `expected` is the refusal a malformed newest selector must cause.
fn check(
    matrix: &Matrix,
    run: &Run,
    image: &[u8],
    case: u64,
    expected: Option<SlateError>,
) -> Result<Outcome, String> {
    let device = matrix.disk.device_from_image(image);
    let mounted = Volume::mount_with_faults(device.clone(), MountOptions::default(), matrix.faults)
        .map_err(|failure| failure.error);
    let corruption = matches!(
        matrix.mode,
        Mode::FlipNewestSelector | Mode::FlipNewestRoot | Mode::MalformedNewest
    );
    let mut volume = match mounted {
        Ok(volume) => volume,
        Err(SlateError::Corrupt(Corruption::NoValidSelector)) if run.acked.is_none() => {
            return Ok(Outcome::RefusedBeforeFormatAck)
        }
        Err(SlateError::Corrupt(Corruption::NoValidSelector))
            if matrix.mode == Mode::FlipNewestSelector =>
        {
            return Ok(Outcome::RefusedNoSelector)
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
    let generation = volume.generation();
    let outcome = if Some(generation) == run.acked {
        Outcome::LastAcked
    } else if Some(generation) == run.in_flight {
        Outcome::InFlight
    } else if corruption
        && run
            .acked
            .is_some_and(|acked| acked > 0 && generation == acked - 1)
        && matrix.mode == Mode::FlipNewestSelector
    {
        Outcome::RolledBack
    } else {
        return Err(format!(
            "generation: mounted {generation}, last acknowledged {:?}, in flight {:?}",
            run.acked, run.in_flight
        ));
    };
    if matches!(matrix.mode, Mode::FlipNewestRoot | Mode::MalformedNewest)
        && outcome != Outcome::InFlight
    {
        return Err(format!(
            "generation: mounted {generation} over a damaged or malformed newest selector"
        ));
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
    if case % WRITABLE_SAMPLE == 0 {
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
        Mode::FlipNewestSelector | Mode::FlipNewestRoot | Mode::MalformedNewest => {
            let mut plans = vec![Vec::new(), (0..count).map(CrashStep::Persist).collect()];
            plans.extend((0..3).map(|_| random_subset(count, rng)));
            plans
        }
    };
    if matrix.mode == Mode::MalformedNewest && run.acked.is_none() {
        return Vec::new();
    }
    if matches!(matrix.mode, Mode::FlipNewestSelector | Mode::FlipNewestRoot) {
        let Some(acked) = run.acked else {
            return Vec::new();
        };
        let sector = matrix.disk.sector as usize;
        let (lbas, bits): (Vec<u64>, usize) = match matrix.mode {
            // Bits past the selector header are zero padding the CRC still covers.
            Mode::FlipNewestSelector => (vec![matrix.disk.selector_lba(acked % 2)], 512 * 8),
            _ => (newest_root_lbas(matrix, run, acked), sector * 8),
        };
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
    let image = run.device.durable_image();
    let device = matrix.disk.device_from_image(&image);
    // The durable image holds the acknowledged selector; a newer one is still pending.
    let volume =
        Volume::mount(device, MountOptions { read_only: true }).expect("acknowledged image mounts");
    assert_eq!(
        volume.generation(),
        acked,
        "the durable image is the acknowledged one"
    );
    let roots = volume.roots();
    let per_page = u64::from(4096 / matrix.disk.sector);
    [roots.directory, roots.security, roots.free, roots.deferred]
        .iter()
        .filter(|root| !root.is_null())
        .flat_map(|root| root.page * per_page..(root.page + 1) * per_page)
        .collect()
}

/// Whether `image` holds a valid selector of the run's in-flight generation.
fn in_flight_persisted(matrix: &Matrix, run: &Run, image: &[u8]) -> bool {
    let Some(generation) = run.in_flight else {
        return false;
    };
    let sector = matrix.disk.sector as usize;
    let slot = generation % 2;
    let start = usize::try_from(matrix.disk.selector_lba(slot)).unwrap() * sector;
    Selector::decode_header(&image[start..start + sector], slot as u8)
        .is_ok_and(|selector| selector.generation == generation)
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

/// Rewrites the newest acknowledged selector in `image` with malformation `which`, CRC
/// resealed, and returns the refusal it must cause.
fn malform(matrix: &Matrix, run: &Run, image: &mut [u8], which: usize) -> SlateError {
    let acked = run
        .acked
        .expect("a malformed selector needs an acknowledged one");
    let sector = matrix.disk.sector as usize;
    let start = usize::try_from(matrix.disk.selector_lba(acked % 2)).unwrap() * sector;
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
                        report.record(check(&matrix, &run, &image, case, None), || {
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
                report.record(check(&matrix, &run, &image, case, expected), || {
                    let record = FailureRecord::capture(&run.device, seed, &plan);
                    format!(
                        "{:?} {}/{}-byte sectors/patches: {record}",
                        matrix.mode, matrix.disk.sector, matrix.disk.patch
                    )
                });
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
    let report = crash_matrix(Matrix::new(Mode::Honest, DISK_512, 2));
    report.assert_holds();
    assert_both_sides(&report);
}

#[test]
fn honest_crash_at_every_boundary_with_4096_byte_sectors() {
    let report = crash_matrix(Matrix::new(Mode::Honest, DISK_4K, 2));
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

#[test]
fn a_flipped_newest_selector_falls_back_only_to_an_intact_generation() {
    let report = crash_matrix(Matrix::new(Mode::FlipNewestSelector, DISK_512, 2));
    report.assert_holds();
    assert!(report.saw(Outcome::RolledBack));
}

/// An intact (CRC-32C resealed) newest selector that breaks a format rule is not a torn
/// write: mount refuses with that rule's error and never falls back to the older one.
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

/// Seeds the negative controls run: enough to fail, few enough to stay quick.
const CONTROL_SEEDS: u64 = 1;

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

/// Negative control: a mount that splices the older selector's security root onto the
/// newest selector's other roots.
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

/// Negative control: retired pages freed at once rather than a generation later. The
/// honest matrix cannot see it (no honest crash needs the older selector once the newer
/// is durable); the corruption mode that flips the newest selector falls back to a
/// generation whose pages the next commit has overwritten.
#[test]
fn negative_control_skipping_the_deferred_free_rule_fails_the_selector_flip_matrix() {
    let faults = VolumeFaults {
        planner: Some(PlannerFault::SkipDeferredFree),
        ..VolumeFaults::default()
    };
    crash_matrix(Matrix::new(Mode::Honest, DISK_512, CONTROL_SEEDS).with_faults(faults))
        .assert_holds();
    let report =
        crash_matrix(Matrix::new(Mode::FlipNewestSelector, DISK_512, 2).with_faults(faults));
    report.assert_fails_only_as(&["refused", "contents"]);
}
