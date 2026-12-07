//! Sector-level fault device for crash tests (SlateFS FS1a, #532).
//!
//! [`FaultDevice`] holds a live image, which reads see, in front of a separate
//! durable image, the bytes that survive a power loss. It knows nothing of any
//! on-disk format: the store's v4 crash tests and SlateFS's run on the same
//! device.
//!
//! A write lands in the live image and joins the pending (unflushed) set as
//! ordered **patches**, one per `patch_bytes` of the write: by default one per
//! logical sector, or smaller to split a sector (a 4 KiB sector written as
//! eight 512-byte patches). What survives a power loss is decided afterwards
//! by a crash plan ([`CrashStep`]) applied to a copy of the durable image, so
//! one device state can be crashed many ways.
//!
//! Honest semantics:
//! - reads see the latest completed write;
//! - a successful flush persists every earlier successful write, patch by
//!   patch in issue order, so a later write to an LBA wins;
//! - a power loss interrupts a counted operation ([`PowerLoss`]): it returns
//!   an error and every later call fails. An interrupted write stays pending,
//!   so a plan may persist or tear it; an interrupted flush leaves its pending
//!   patches pending, so a plan may persist some, all or none of them. With
//!   [`PowerLoss::completes`] the operation finishes (a flush persists
//!   everything) before power goes, and still returns an error;
//! - a failed write ([`FailedWrite`]) returns an error but may have landed:
//!   when it has, it is in the live image and pending like any other write;
//! - a failed flush ([`FailedFlush`]) returns an error, persists nothing and
//!   leaves the device online with its writes pending;
//! - [`FaultDevice::rebooted`] is a fresh device on a crash image: the cache
//!   and every armed fault are gone.
//!
//! A crash plan may persist any subset of the pending patches in any order,
//! including overlapping writes to one LBA, and tear a patch at a byte offset
//! as defence in depth; a plan may tear several patches in one power loss
//! ([`multi_tear_plans`] tears whole sets of pending writes). [`exhaustive_plans`] enumerates every subset
//! and order up to [`EXHAUSTIVE_PATCH_LIMIT`] patches; [`sampled_plans`],
//! [`whole_write_plans`] and [`write_prefix_plans`] are deterministic samples
//! for larger cases.
//!
//! Dishonest and corrupting faults are kept apart, in [`Dishonesty`] and
//! [`CrashStep::FlipBit`]: a lying flush acknowledged without persisting
//! anything, a write that lands at another LBA (in both images), and a flipped
//! bit in a stored sector. [`FaultConfig::is_honest`] and [`plan_is_honest`]
//! tell the two worlds apart so a test can hold an honest device to a
//! stronger promise.
//!
//! A test that finds a broken invariant reports a [`FailureRecord`]: the seed,
//! the operation the crash interrupted, the sector choices of the plan and
//! the durable image.

use alloc::collections::BTreeSet;
use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::fmt;

use crate::fake::FakeBlockDevice;
use crate::{BlockDevice, BlockGeometry, BlockIoError, BlockTransportError};

/// Pending-patch counts up to this enumerate every subset and order.
pub const EXHAUSTIVE_PATCH_LIMIT: usize = 6;

/// An operation, counted from the device's creation: by its index over writes
/// and flushes together, or by its 0-based ordinal among writes or flushes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpRef {
    Op(usize),
    Write(usize),
    Flush(usize),
}

/// The power loss: which operation it interrupts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PowerLoss {
    pub at: OpRef,
    /// The operation completes before power goes (a flush persists every
    /// pending patch); its completion is lost, so it still returns an error.
    pub completes: bool,
}

/// A write that returns `error`. With `landed` it reached the live image and
/// the cache like a completed write, so it may be durable after a flush or a
/// crash; without, it changed nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FailedWrite {
    pub write: usize,
    pub landed: bool,
    pub error: BlockIoError,
}

/// A flush that returns `error`, persists nothing and leaves the device
/// online with its writes still pending.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FailedFlush {
    pub flush: usize,
    pub error: BlockIoError,
}

/// Faults outside the honest-device contract.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Dishonesty {
    /// 0-based flush ordinals acknowledged without persisting anything; their
    /// writes stay pending.
    pub lying_flushes: Vec<usize>,
    /// (0-based write ordinal, LBA the write lands at instead).
    pub misdirected_writes: Vec<(usize, u64)>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FaultConfig {
    /// Bytes per pending patch; must divide the logical sector size. `None`
    /// is one patch per logical sector.
    pub patch_bytes: Option<usize>,
    pub power_loss: Option<PowerLoss>,
    pub failed_writes: Vec<FailedWrite>,
    pub failed_flushes: Vec<FailedFlush>,
    pub dishonest: Dishonesty,
}

impl FaultConfig {
    /// A power loss that interrupts operation `op` (writes and flushes
    /// counted together, from 0).
    pub fn power_loss_at_op(op: usize) -> Self {
        Self {
            power_loss: Some(PowerLoss {
                at: OpRef::Op(op),
                completes: false,
            }),
            ..Self::default()
        }
    }

    /// No lying flush and no misdirected write.
    pub fn is_honest(&self) -> bool {
        self.dishonest == Dishonesty::default()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpKind {
    Write {
        /// Where the caller aimed the write.
        lba: u64,
        /// Where the device put it.
        landed_lba: u64,
        data: Vec<u8>,
    },
    Flush,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpOutcome {
    Completed,
    /// A flush acknowledged without persisting anything.
    Lied,
    /// Returned an error with the device still online.
    Failed,
    /// The power loss interrupted it; it returned an error.
    Interrupted,
    /// It completed, then power was lost; it returned an error.
    CompletedThenPowerLoss,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Op {
    pub kind: OpKind,
    pub outcome: OpOutcome,
}

/// Up to one logical sector of a write that is in the cache but not yet
/// durable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Patch {
    /// Index of the write in the op log.
    pub op: usize,
    /// 0-based write ordinal.
    pub write: usize,
    /// Logical sector the patch lands in.
    pub lba: u64,
    /// Byte offset of the patch in the image.
    pub offset: usize,
    pub data: Vec<u8>,
}

/// One step of a crash plan, applied in order to a copy of the durable image.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CrashStep {
    /// Persist pending patch `n` in full.
    Persist(usize),
    /// Persist only the first `bytes` bytes of pending patch `patch`.
    Tear { patch: usize, bytes: usize },
    /// Corruption, not an honest crash: flip bit `bit` (0 = least significant
    /// bit of the first byte) of the stored sector at `lba`.
    FlipBit { lba: u64, bit: usize },
}

/// The plan only persists or tears pending patches.
pub fn plan_is_honest(plan: &[CrashStep]) -> bool {
    !plan
        .iter()
        .any(|step| matches!(step, CrashStep::FlipBit { .. }))
}

#[derive(Debug)]
struct State {
    sector_bytes: usize,
    patch_bytes: usize,
    live: FakeBlockDevice,
    durable: Vec<u8>,
    pending: Vec<Patch>,
    log: Vec<Op>,
    config: FaultConfig,
    writes: usize,
    flushes: usize,
    powered_off: bool,
}

impl State {
    fn persist_pending(&mut self) {
        for patch in self.pending.drain(..) {
            self.durable[patch.offset..patch.offset + patch.data.len()]
                .copy_from_slice(&patch.data);
        }
    }

    fn power_loss_hits(&self, op: usize, ordinal: OpRef) -> Option<PowerLoss> {
        self.config
            .power_loss
            .filter(|loss| loss.at == OpRef::Op(op) || loss.at == ordinal)
    }
}

/// Cloning shares the device, so a test keeps a handle after the code under
/// test takes ownership of it (or drops it).
#[derive(Clone, Debug)]
pub struct FaultDevice {
    state: Rc<RefCell<State>>,
}

impl FaultDevice {
    /// A zeroed device with `config`'s faults armed.
    ///
    /// # Panics
    /// If the geometry does not fit host memory or `patch_bytes` does not
    /// divide the logical sector size.
    pub fn new(geometry: BlockGeometry, config: FaultConfig) -> Self {
        let live = FakeBlockDevice::new(geometry).expect("host-sized test geometry");
        let sector_bytes = sector_bytes(geometry);
        let patch_bytes = config.patch_bytes.unwrap_or(sector_bytes);
        assert!(
            patch_bytes > 0 && sector_bytes % patch_bytes == 0,
            "patch size {patch_bytes} does not divide the {sector_bytes}-byte sector"
        );
        let durable = live.durable_bytes().to_vec();
        Self {
            state: Rc::new(RefCell::new(State {
                sector_bytes,
                patch_bytes,
                live,
                durable,
                pending: Vec::new(),
                log: Vec::new(),
                config,
                writes: 0,
                flushes: 0,
                powered_off: false,
            })),
        }
    }

    /// A device whose live and durable images both start as `image`.
    pub fn from_image(geometry: BlockGeometry, image: &[u8]) -> Self {
        Self::from_image_with(geometry, image, FaultConfig::default())
    }

    /// As [`from_image`](Self::from_image), with `config`'s faults armed.
    pub fn from_image_with(geometry: BlockGeometry, image: &[u8], config: FaultConfig) -> Self {
        let live =
            FakeBlockDevice::from_durable_bytes(geometry, image).expect("image matches geometry");
        let device = Self::new(geometry, config);
        {
            let mut state = device.state.borrow_mut();
            state.live = live;
            state.durable = image.to_vec();
        }
        device
    }

    /// Change the armed faults, for a fault armed after the code under test
    /// took the device. Counts stay cumulative over the device's life.
    ///
    /// # Panics
    /// If the change alters the patch size: pending patches were cut at the
    /// old size, and plans tell outcomes apart by patch offset.
    pub fn configure(&self, change: impl FnOnce(&mut FaultConfig)) {
        let mut state = self.state.borrow_mut();
        let patch_bytes = state.config.patch_bytes;
        change(&mut state.config);
        assert!(
            state.config.patch_bytes == patch_bytes,
            "the patch size is fixed when the device is made"
        );
    }

    pub fn config(&self) -> FaultConfig {
        self.state.borrow().config.clone()
    }

    pub fn log(&self) -> Vec<Op> {
        self.state.borrow().log.clone()
    }

    /// Pending patches in issue order; a plan names them by index.
    pub fn pending(&self) -> Vec<Patch> {
        self.state.borrow().pending.clone()
    }

    pub fn is_powered_off(&self) -> bool {
        self.state.borrow().powered_off
    }

    pub fn write_count(&self) -> usize {
        self.state.borrow().writes
    }

    pub fn flush_count(&self) -> usize {
        self.state.borrow().flushes
    }

    pub fn sector_bytes(&self) -> usize {
        self.state.borrow().sector_bytes
    }

    pub fn patch_bytes(&self) -> usize {
        self.state.borrow().patch_bytes
    }

    /// The bytes that survive a power loss in which no pending patch persists.
    pub fn durable_image(&self) -> Vec<u8> {
        self.state.borrow().durable.clone()
    }

    /// The cache writes back write `write`'s pending patches now, before any
    /// flush, as an honest cache may.
    pub fn write_back(&self, write: usize) {
        let mut state = self.state.borrow_mut();
        let State {
            durable, pending, ..
        } = &mut *state;
        pending.retain(|patch| {
            if patch.write != write {
                return true;
            }
            durable[patch.offset..patch.offset + patch.data.len()].copy_from_slice(&patch.data);
            false
        });
    }

    /// The durable image after a power loss that applies `plan`.
    ///
    /// # Panics
    /// If the plan names a patch that is not pending, tears past the end of
    /// a patch or flips a bit outside the device.
    pub fn crash_image(&self, plan: &[CrashStep]) -> Vec<u8> {
        let state = self.state.borrow();
        let sector = state.sector_bytes;
        let mut image = state.durable.clone();
        for step in plan {
            match *step {
                CrashStep::Persist(index) => {
                    let patch = &state.pending[index];
                    image[patch.offset..patch.offset + patch.data.len()]
                        .copy_from_slice(&patch.data);
                }
                CrashStep::Tear { patch, bytes } => {
                    let patch = &state.pending[patch];
                    assert!(bytes <= patch.data.len(), "tear past the end of the patch");
                    image[patch.offset..patch.offset + bytes].copy_from_slice(&patch.data[..bytes]);
                }
                CrashStep::FlipBit { lba, bit } => {
                    assert!(bit < sector * 8, "bit outside the sector");
                    image[offset_of(lba, sector) + bit / 8] ^= 1 << (bit % 8);
                }
            }
        }
        image
    }

    /// The device after a power loss that applies `plan` and a reboot: live
    /// and durable images are the crash image, the cache is empty, no fault
    /// is armed and the patch size is kept.
    pub fn rebooted(&self, plan: &[CrashStep]) -> Self {
        let image = self.crash_image(plan);
        let (geometry, patch_bytes) = {
            let state = self.state.borrow();
            (state.live.geometry(), state.config.patch_bytes)
        };
        Self::from_image_with(
            geometry,
            &image,
            FaultConfig {
                patch_bytes,
                ..FaultConfig::default()
            },
        )
    }

    /// Index of the operation the crash or a failure ended the run at, if any.
    pub fn crash_op(&self) -> Option<usize> {
        self.state
            .borrow()
            .log
            .iter()
            .position(|op| !matches!(op.outcome, OpOutcome::Completed | OpOutcome::Lied))
    }
}

impl BlockDevice for FaultDevice {
    fn geometry(&self) -> BlockGeometry {
        self.state.borrow().live.geometry()
    }

    fn read_blocks(
        &mut self,
        lba: u64,
        blocks: u32,
        buffer: &mut [u8],
    ) -> Result<(), BlockIoError> {
        let mut state = self.state.borrow_mut();
        if state.powered_off {
            return Err(power_loss_error());
        }
        state.live.read_blocks(lba, blocks, buffer)
    }

    fn write_blocks(&mut self, lba: u64, blocks: u32, buffer: &[u8]) -> Result<(), BlockIoError> {
        let mut state = self.state.borrow_mut();
        let geometry = state.live.geometry();
        geometry.validate_write(lba, blocks, buffer.len())?;
        if state.powered_off {
            return Err(power_loss_error());
        }
        let op = state.log.len();
        let ordinal = state.writes;
        let landed_lba = state
            .config
            .dishonest
            .misdirected_writes
            .iter()
            .find(|(write, _)| *write == ordinal)
            .map_or(lba, |(_, target)| *target);
        geometry.validate_write(landed_lba, blocks, buffer.len())?;
        state.writes += 1;

        let power_loss = state.power_loss_hits(op, OpRef::Write(ordinal));
        let failure = state
            .config
            .failed_writes
            .iter()
            .find(|failed| failed.write == ordinal)
            .copied();
        let (outcome, landed, result) = match (power_loss, failure) {
            (Some(loss), _) => {
                state.powered_off = true;
                let outcome = if loss.completes {
                    OpOutcome::CompletedThenPowerLoss
                } else {
                    OpOutcome::Interrupted
                };
                (outcome, true, Err(power_loss_error()))
            }
            (None, Some(failed)) => (OpOutcome::Failed, failed.landed, Err(failed.error)),
            (None, None) => (OpOutcome::Completed, true, Ok(())),
        };
        state.log.push(Op {
            kind: OpKind::Write {
                lba,
                landed_lba,
                data: buffer.to_vec(),
            },
            outcome,
        });
        if landed {
            let sector = state.sector_bytes;
            let patch_bytes = state.patch_bytes;
            let start = offset_of(landed_lba, sector);
            for (index, chunk) in buffer.chunks(patch_bytes).enumerate() {
                let offset = start + index * patch_bytes;
                state.pending.push(Patch {
                    op,
                    write: ordinal,
                    lba: u64::try_from(offset / sector).expect("LBA fits u64"),
                    offset,
                    data: chunk.to_vec(),
                });
            }
            if !state.powered_off {
                state.live.write_blocks(landed_lba, blocks, buffer)?;
            }
        }
        result
    }

    fn flush(&mut self) -> Result<(), BlockIoError> {
        let mut state = self.state.borrow_mut();
        if state.powered_off {
            return Err(power_loss_error());
        }
        let op = state.log.len();
        let ordinal = state.flushes;
        state.flushes += 1;

        let (outcome, result) = if let Some(loss) = state.power_loss_hits(op, OpRef::Flush(ordinal))
        {
            state.powered_off = true;
            if loss.completes {
                state.persist_pending();
                (OpOutcome::CompletedThenPowerLoss, Err(power_loss_error()))
            } else {
                (OpOutcome::Interrupted, Err(power_loss_error()))
            }
        } else if let Some(failed) = state
            .config
            .failed_flushes
            .iter()
            .find(|failed| failed.flush == ordinal)
            .copied()
        {
            (OpOutcome::Failed, Err(failed.error))
        } else if state.config.dishonest.lying_flushes.contains(&ordinal) {
            (OpOutcome::Lied, Ok(()))
        } else {
            state.persist_pending();
            (OpOutcome::Completed, Ok(()))
        };
        state.log.push(Op {
            kind: OpKind::Flush,
            outcome,
        });
        result
    }
}

pub fn sector_bytes(geometry: BlockGeometry) -> usize {
    usize::try_from(geometry.logical_block_size()).expect("sector size fits usize")
}

fn offset_of(lba: u64, sector_bytes: usize) -> usize {
    usize::try_from(lba).expect("test LBA fits usize") * sector_bytes
}

/// The error every call returns once power is lost.
pub fn power_loss_error() -> BlockIoError {
    BlockIoError::Transport(BlockTransportError::DeviceFault)
}

/// SplitMix64: a small seedable generator, so every case is reproducible from
/// the seed printed with a failure.
#[derive(Clone, Debug)]
pub struct SplitMix64(pub u64);

impl SplitMix64 {
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Uniform-ish in `0..bound`; `bound` must be non-zero.
    pub fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next_u64() % u64::try_from(bound).expect("bound fits u64"))
            .expect("value below a usize bound fits usize")
    }

    pub fn coin(&mut self) -> bool {
        self.next_u64() & 1 == 1
    }

    pub fn shuffle<T>(&mut self, items: &mut [T]) {
        for index in (1..items.len()).rev() {
            items.swap(index, self.below(index + 1));
        }
    }
}

/// Every subset of `pending`, each in every order, keeping one plan per
/// distinct durable image: patches land on whole aligned `patch_bytes`
/// ranges, so a plan's image is fixed by which patch persists last on each
/// range it touches.
///
/// # Panics
/// Above [`EXHAUSTIVE_PATCH_LIMIT`] patches.
pub fn exhaustive_plans(pending: &[Patch]) -> Vec<Vec<CrashStep>> {
    assert!(
        pending.len() <= EXHAUSTIVE_PATCH_LIMIT,
        "{} patches is too many to enumerate",
        pending.len()
    );
    let mut seen = BTreeSet::new();
    let mut plans = Vec::new();
    for mask in 0..1usize << pending.len() {
        let mut chosen = (0..pending.len())
            .filter(|index| mask & (1 << index) != 0)
            .collect::<Vec<_>>();
        for_each_permutation(&mut chosen, &mut |order| {
            if seen.insert(outcome_key(pending, order)) {
                plans.push(order.iter().copied().map(CrashStep::Persist).collect());
            }
        });
    }
    plans
}

/// For each byte range a plan writes, the patch that persists last there.
fn outcome_key(pending: &[Patch], order: &[usize]) -> Vec<(usize, usize)> {
    let mut winners = Vec::<(usize, usize)>::new();
    for &index in order {
        let offset = pending[index].offset;
        match winners.iter_mut().find(|(start, _)| *start == offset) {
            Some(winner) => winner.1 = index,
            None => winners.push((offset, index)),
        }
    }
    winners.sort_unstable();
    winners
}

/// Heap's algorithm.
fn for_each_permutation(items: &mut [usize], visit: &mut impl FnMut(&[usize])) {
    let count = items.len();
    let mut counters = alloc::vec![0usize; count];
    visit(items);
    let mut index = 1;
    while index < count {
        if counters[index] < index {
            let other = if index % 2 == 0 { 0 } else { counters[index] };
            items.swap(other, index);
            visit(items);
            counters[index] += 1;
            index = 1;
        } else {
            counters[index] = 0;
            index += 1;
        }
    }
}

/// A random subset of `count` patches persisted in a random order.
pub fn random_subset(count: usize, rng: &mut SplitMix64) -> Vec<CrashStep> {
    let mut steps = (0..count)
        .filter(|_| rng.coin())
        .map(CrashStep::Persist)
        .collect::<Vec<_>>();
    rng.shuffle(&mut steps);
    steps
}

/// `samples` random subsets of the pending patches, each in a random order.
pub fn sampled_plans(count: usize, samples: usize, rng: &mut SplitMix64) -> Vec<Vec<CrashStep>> {
    (0..samples).map(|_| random_subset(count, rng)).collect()
}

/// Every plan of [`exhaustive_plans`] when few patches are pending, else
/// `samples` of [`sampled_plans`].
pub fn subset_plans(
    pending: &[Patch],
    samples: usize,
    rng: &mut SplitMix64,
) -> Vec<Vec<CrashStep>> {
    if pending.len() <= EXHAUSTIVE_PATCH_LIMIT {
        exhaustive_plans(pending)
    } else {
        sampled_plans(pending.len(), samples, rng)
    }
}

/// Plans that persist whole writes: every subset of the pending writes when
/// there are at most [`EXHAUSTIVE_PATCH_LIMIT`], else `samples` random
/// subsets, each in a random order.
pub fn whole_write_plans(
    pending: &[Patch],
    samples: usize,
    rng: &mut SplitMix64,
) -> Vec<Vec<CrashStep>> {
    let mut writes = pending.iter().map(|patch| patch.write).collect::<Vec<_>>();
    writes.dedup();
    let persist = |chosen: &[usize], rng: &mut SplitMix64| {
        let mut order = chosen.to_vec();
        rng.shuffle(&mut order);
        order
            .iter()
            .flat_map(|write| {
                pending
                    .iter()
                    .enumerate()
                    .filter(move |(_, patch)| patch.write == *write)
                    .map(|(index, _)| CrashStep::Persist(index))
            })
            .collect::<Vec<_>>()
    };
    if writes.len() <= EXHAUSTIVE_PATCH_LIMIT {
        (0..1usize << writes.len())
            .map(|mask| {
                let chosen = writes
                    .iter()
                    .enumerate()
                    .filter(|(bit, _)| mask & (1 << bit) != 0)
                    .map(|(_, write)| *write)
                    .collect::<Vec<_>>();
                persist(&chosen, rng)
            })
            .collect()
    } else {
        (0..samples)
            .map(|_| {
                let chosen = writes
                    .iter()
                    .copied()
                    .filter(|_| rng.coin())
                    .collect::<Vec<_>>();
                persist(&chosen, rng)
            })
            .collect()
    }
}

/// For each pending write of more than one patch, each proper prefix of its
/// patches (a tear at a patch boundary), alone and over a random subset of
/// the other patches.
pub fn write_prefix_plans(pending: &[Patch], rng: &mut SplitMix64) -> Vec<Vec<CrashStep>> {
    let mut plans = Vec::new();
    let mut start = 0;
    while start < pending.len() {
        let write = pending[start].write;
        let end = start
            + pending[start..]
                .iter()
                .take_while(|patch| patch.write == write)
                .count();
        for cut in start + 1..end {
            let prefix = (start..cut).map(CrashStep::Persist).collect::<Vec<_>>();
            let mut others = random_subset(pending.len(), rng);
            others.retain(
                |step| !matches!(step, CrashStep::Persist(index) if (start..end).contains(index)),
            );
            others.extend(prefix.iter().copied());
            plans.push(prefix);
            plans.push(others);
        }
        start = end;
    }
    plans
}

/// Plans that tear several pending writes in one power loss: for every pending
/// write, the patches before a randomly chosen one persist and that patch tears
/// at a random byte inside it (a write of one byte-long patch persists
/// instead). One plan tears every pending write; `samples` more tear a random
/// nonempty subset of them and persist or drop each other write whole, in a
/// random order. Existing plan generators are unchanged.
pub fn multi_tear_plans(
    pending: &[Patch],
    samples: usize,
    rng: &mut SplitMix64,
) -> Vec<Vec<CrashStep>> {
    let mut writes: Vec<(usize, Vec<usize>)> = Vec::new();
    for (index, patch) in pending.iter().enumerate() {
        match writes.last_mut() {
            Some((write, patches)) if *write == patch.write => patches.push(index),
            _ => writes.push((patch.write, alloc::vec![index])),
        }
    }
    if writes.is_empty() {
        return Vec::new();
    }
    let tear = |patches: &[usize], rng: &mut SplitMix64| -> Vec<CrashStep> {
        let at = rng.below(patches.len());
        let mut steps: Vec<CrashStep> = patches[..at]
            .iter()
            .copied()
            .map(CrashStep::Persist)
            .collect();
        let patch = patches[at];
        let len = pending[patch].data.len();
        if len > 1 {
            steps.push(CrashStep::Tear {
                patch,
                bytes: 1 + rng.below(len - 1),
            });
        } else {
            steps.push(CrashStep::Persist(patch));
        }
        steps
    };
    let mut plans = Vec::new();
    let mut all = Vec::new();
    for (_, patches) in &writes {
        all.extend(tear(patches, rng));
    }
    plans.push(all);
    for _ in 0..samples {
        let mut order: Vec<usize> = (0..writes.len()).collect();
        rng.shuffle(&mut order);
        let torn = 1 + rng.below(writes.len());
        let mut plan = Vec::new();
        for (rank, write) in order.into_iter().enumerate() {
            let patches = &writes[write].1;
            if rank < torn {
                plan.extend(tear(patches, rng));
            } else if rng.coin() {
                plan.extend(patches.iter().copied().map(CrashStep::Persist));
            }
        }
        plans.push(plan);
    }
    plans
}

/// What a crash test reports when an invariant breaks: enough to replay the
/// case (the seed and the operation the crash ended the run at), the sector
/// choices of the plan, and the durable image that broke it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FailureRecord {
    pub seed: u64,
    /// Operation the crash or a failure ended the run at; `None` when the run
    /// completed.
    pub crash_op: Option<usize>,
    pub op_count: usize,
    pub plan: Vec<CrashStep>,
    /// Each pending patch the plan names: (step, write ordinal, LBA, byte
    /// offset in the image, bytes it put down).
    pub choices: Vec<(CrashStep, usize, u64, usize, usize)>,
    pub image: Vec<u8>,
}

impl FailureRecord {
    pub fn capture(device: &FaultDevice, seed: u64, plan: &[CrashStep]) -> Self {
        let pending = device.pending();
        let choices = plan
            .iter()
            .filter_map(|step| {
                let (index, bytes) = match *step {
                    CrashStep::Persist(index) => (index, pending[index].data.len()),
                    CrashStep::Tear { patch, bytes } => (patch, bytes),
                    CrashStep::FlipBit { .. } => return None,
                };
                let patch = &pending[index];
                Some((*step, patch.write, patch.lba, patch.offset, bytes))
            })
            .collect();
        Self {
            seed,
            crash_op: device.crash_op(),
            op_count: device.log().len(),
            plan: plan.to_vec(),
            choices,
            image: device.crash_image(plan),
        }
    }

    /// FNV-1a over the durable image, to tell images apart in a log.
    pub fn image_digest(&self) -> u64 {
        self.image.iter().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
            (hash ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3)
        })
    }
}

impl fmt::Display for FailureRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "seed {:#x}, crash at op ", self.seed)?;
        match self.crash_op {
            Some(op) => write!(f, "{op}")?,
            None => write!(f, "none")?,
        }
        write!(f, " of {}, sector choices [", self.op_count)?;
        for (index, (step, write, lba, offset, bytes)) in self.choices.iter().enumerate() {
            if index > 0 {
                write!(f, ", ")?;
            }
            write!(
                f,
                "{step:?}: write {write} lba {lba} offset {offset} {bytes}B"
            )?;
        }
        write!(f, "]")?;
        for step in &self.plan {
            if let CrashStep::FlipBit { lba, bit } = step {
                write!(f, ", flip lba {lba} bit {bit}")?;
            }
        }
        write!(
            f,
            ", durable image {} bytes fnv1a {:#018x}",
            self.image.len(),
            self.image_digest()
        )
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::vec;

    use super::*;
    use crate::{BlockDeviceId, BlockGeometry, BlockUnsupportedError};

    const SECTOR: usize = 512;

    fn geometry() -> BlockGeometry {
        BlockGeometry::new(BlockDeviceId::new(41), 512, 8, 2, false).unwrap()
    }

    fn geometry_4k() -> BlockGeometry {
        BlockGeometry::new(BlockDeviceId::new(42), 4096, 4, 2, false).unwrap()
    }

    fn sector(byte: u8) -> Vec<u8> {
        vec![byte; SECTOR]
    }

    fn stored(image: &[u8], lba: usize) -> &[u8] {
        &image[lba * SECTOR..(lba + 1) * SECTOR]
    }

    fn read(device: &mut FaultDevice, lba: u64) -> Vec<u8> {
        let mut buffer = sector(0);
        device.read_blocks(lba, 1, &mut buffer).unwrap();
        buffer
    }

    fn other_error() -> BlockIoError {
        BlockIoError::Transport(BlockTransportError::ResetRequired)
    }

    #[test]
    fn multi_tear_plans_tear_several_writes_in_one_power_loss() {
        let mut device = FaultDevice::new(geometry(), FaultConfig::default());
        for (lba, byte) in [(1, 0x11), (3, 0x33), (5, 0x55)] {
            device.write_blocks(lba, 1, &sector(byte)).unwrap();
        }
        let pending = device.pending();
        let mut rng = SplitMix64(7);
        let plans = multi_tear_plans(&pending, 4, &mut rng);
        assert_eq!(plans.len(), 5);
        // The first plan tears all three writes: each sector holds a nonempty strict
        // prefix of its new bytes over zeros.
        assert_eq!(
            plans[0]
                .iter()
                .filter(|step| matches!(step, CrashStep::Tear { .. }))
                .count(),
            3
        );
        let image = device.crash_image(&plans[0]);
        for (lba, byte) in [(1usize, 0x11u8), (3, 0x33), (5, 0x55)] {
            let stored = stored(&image, lba);
            let written = stored.iter().take_while(|b| **b == byte).count();
            assert!(written > 0 && written < SECTOR, "lba {lba}: {written}");
            assert!(stored[written..].iter().all(|b| *b == 0));
        }
        // Every plan tears at least one write and names each patch at most once.
        for plan in &plans {
            assert!(plan
                .iter()
                .any(|step| matches!(step, CrashStep::Tear { .. })));
            let mut named: Vec<usize> = plan
                .iter()
                .map(|step| match step {
                    CrashStep::Persist(index) | CrashStep::Tear { patch: index, .. } => *index,
                    CrashStep::FlipBit { .. } => unreachable!(),
                })
                .collect();
            named.sort_unstable();
            named.dedup();
            assert_eq!(named.len(), plan.len());
        }
        assert!(multi_tear_plans(&[], 3, &mut rng).is_empty());
    }

    #[test]
    fn flush_persists_pending_writes_in_issue_order_and_logs_them() {
        let mut device = FaultDevice::new(geometry(), FaultConfig::default());
        device.write_blocks(3, 1, &sector(0xaa)).unwrap();
        device.write_blocks(3, 1, &sector(0xbb)).unwrap();
        assert!(device.durable_image().iter().all(|byte| *byte == 0));
        assert_eq!(device.pending().len(), 2);
        assert_eq!(read(&mut device, 3), sector(0xbb));

        device.flush().unwrap();

        assert_eq!(stored(&device.durable_image(), 3), &sector(0xbb)[..]);
        assert!(device.pending().is_empty());
        assert_eq!(device.log().len(), 3);
        assert_eq!(
            device.log()[0],
            Op {
                kind: OpKind::Write {
                    lba: 3,
                    landed_lba: 3,
                    data: sector(0xaa),
                },
                outcome: OpOutcome::Completed,
            }
        );
        assert_eq!(
            device.log()[2],
            Op {
                kind: OpKind::Flush,
                outcome: OpOutcome::Completed,
            }
        );
    }

    #[test]
    fn a_multi_sector_write_is_one_patch_per_sector() {
        let mut device = FaultDevice::new(geometry(), FaultConfig::default());
        device
            .write_blocks(2, 2, &[sector(0x11), sector(0x22)].concat())
            .unwrap();

        let pending = device.pending();
        assert_eq!(pending.len(), 2);
        assert_eq!((pending[0].lba, pending[0].offset), (2, 2 * SECTOR));
        assert_eq!((pending[1].lba, pending[1].offset), (3, 3 * SECTOR));
        let image = device.crash_image(&[CrashStep::Persist(1)]);
        assert_eq!(stored(&image, 2), &sector(0)[..]);
        assert_eq!(stored(&image, 3), &sector(0x22)[..]);
    }

    #[test]
    fn a_4k_sector_can_be_split_into_512_byte_patches() {
        let config = FaultConfig {
            patch_bytes: Some(512),
            ..FaultConfig::default()
        };
        let mut device = FaultDevice::new(geometry_4k(), config);
        let data = (0..4096)
            .map(|index| (index / 512 + 1) as u8)
            .collect::<Vec<_>>();
        device.write_blocks(1, 1, &data).unwrap();

        let pending = device.pending();
        assert_eq!(pending.len(), 8);
        assert!(pending.iter().all(|patch| patch.lba == 1));
        let image = device.crash_image(&[CrashStep::Persist(0), CrashStep::Persist(1)]);
        assert_eq!(image[4096..4096 + 1024], data[..1024]);
        assert!(image[4096 + 1024..8192].iter().all(|byte| *byte == 0));
    }

    #[test]
    #[should_panic(expected = "does not divide")]
    fn a_patch_size_must_divide_the_sector() {
        FaultDevice::new(
            geometry(),
            FaultConfig {
                patch_bytes: Some(384),
                ..FaultConfig::default()
            },
        );
    }

    #[test]
    #[should_panic(expected = "patch size is fixed")]
    fn configure_refuses_to_change_the_patch_size() {
        let mut device = FaultDevice::new(geometry_4k(), FaultConfig::default());
        device.write_blocks(0, 1, &vec![1; 4096]).unwrap();
        device.configure(|config| config.patch_bytes = Some(512));
    }

    #[test]
    fn configure_arms_faults_and_keeps_the_patch_size() {
        let config = FaultConfig {
            patch_bytes: Some(512),
            ..FaultConfig::default()
        };
        let mut device = FaultDevice::new(geometry_4k(), config);
        device.configure(|config| {
            config.failed_flushes.push(FailedFlush {
                flush: 0,
                error: other_error(),
            })
        });
        device.write_blocks(0, 1, &vec![1; 4096]).unwrap();
        assert_eq!(device.flush(), Err(other_error()));
        assert_eq!(device.pending().len(), 8);
    }

    #[test]
    fn lying_flush_acks_without_persisting_and_keeps_writes_pending() {
        let config = FaultConfig {
            dishonest: Dishonesty {
                lying_flushes: vec![0],
                ..Dishonesty::default()
            },
            ..FaultConfig::default()
        };
        assert!(!config.is_honest());
        let mut device = FaultDevice::new(geometry(), config);
        device.write_blocks(2, 1, &sector(0x11)).unwrap();

        assert_eq!(device.flush(), Ok(()));

        assert!(device.durable_image().iter().all(|byte| *byte == 0));
        assert_eq!(device.pending().len(), 1);
        assert_eq!(device.log()[1].outcome, OpOutcome::Lied);
        assert_eq!(read(&mut device, 2), sector(0x11));

        device.flush().unwrap();
        assert_eq!(stored(&device.durable_image(), 2), &sector(0x11)[..]);
    }

    #[test]
    fn power_loss_interrupts_the_counted_op_and_keeps_an_in_flight_write_pending() {
        let mut device = FaultDevice::new(geometry(), FaultConfig::power_loss_at_op(1));
        device.write_blocks(0, 1, &sector(0x01)).unwrap();

        assert_eq!(
            device.write_blocks(1, 1, &sector(0x02)),
            Err(power_loss_error())
        );
        assert!(device.is_powered_off());
        assert_eq!(device.flush(), Err(power_loss_error()));
        let mut buffer = sector(0);
        assert_eq!(
            device.read_blocks(0, 1, &mut buffer),
            Err(power_loss_error())
        );

        assert_eq!(device.pending().len(), 2);
        assert_eq!(device.log().len(), 2);
        assert_eq!(device.log()[1].outcome, OpOutcome::Interrupted);
        assert_eq!(device.crash_op(), Some(1));
    }

    #[test]
    fn an_interrupted_flush_leaves_some_all_or_none_of_its_writes() {
        let mut device = FaultDevice::new(geometry(), FaultConfig::power_loss_at_op(2));
        device.write_blocks(4, 1, &sector(0x10)).unwrap();
        device.write_blocks(5, 1, &sector(0x20)).unwrap();

        assert_eq!(device.flush(), Err(power_loss_error()));

        assert_eq!(device.log()[2].outcome, OpOutcome::Interrupted);
        let images = exhaustive_plans(&device.pending())
            .iter()
            .map(|plan| {
                let image = device.crash_image(plan);
                (stored(&image, 4)[0], stored(&image, 5)[0])
            })
            .collect::<BTreeSet<_>>();
        let expected = [(0, 0), (0x10, 0), (0, 0x20), (0x10, 0x20)];
        assert_eq!(images, expected.into_iter().collect());
    }

    #[test]
    fn a_power_loss_after_a_completed_flush_keeps_its_writes() {
        let config = FaultConfig {
            power_loss: Some(PowerLoss {
                at: OpRef::Flush(0),
                completes: true,
            }),
            ..FaultConfig::default()
        };
        let mut device = FaultDevice::new(geometry(), config);
        device.write_blocks(4, 1, &sector(0x10)).unwrap();

        assert_eq!(device.flush(), Err(power_loss_error()));

        assert_eq!(device.log()[1].outcome, OpOutcome::CompletedThenPowerLoss);
        assert!(device.pending().is_empty());
        assert_eq!(stored(&device.durable_image(), 4), &sector(0x10)[..]);
    }

    #[test]
    fn a_failed_write_may_have_landed() {
        let config = FaultConfig {
            failed_writes: vec![
                FailedWrite {
                    write: 0,
                    landed: true,
                    error: other_error(),
                },
                FailedWrite {
                    write: 1,
                    landed: false,
                    error: other_error(),
                },
            ],
            ..FaultConfig::default()
        };
        let mut device = FaultDevice::new(geometry(), config);

        assert_eq!(device.write_blocks(1, 1, &sector(0x01)), Err(other_error()));
        assert_eq!(device.write_blocks(2, 1, &sector(0x02)), Err(other_error()));

        assert!(!device.is_powered_off());
        assert_eq!(read(&mut device, 1), sector(0x01));
        assert_eq!(read(&mut device, 2), sector(0));
        assert_eq!(device.pending().len(), 1);
        assert_eq!(device.log()[1].outcome, OpOutcome::Failed);
        device.flush().unwrap();
        assert_eq!(stored(&device.durable_image(), 1), &sector(0x01)[..]);
        assert_eq!(stored(&device.durable_image(), 2), &sector(0)[..]);
    }

    #[test]
    fn a_failed_flush_persists_nothing_and_the_device_stays_online() {
        let config = FaultConfig {
            failed_flushes: vec![FailedFlush {
                flush: 0,
                error: other_error(),
            }],
            ..FaultConfig::default()
        };
        let mut device = FaultDevice::new(geometry(), config);
        device.write_blocks(6, 1, &sector(0x66)).unwrap();

        assert_eq!(device.flush(), Err(other_error()));
        assert!(device.durable_image().iter().all(|byte| *byte == 0));
        assert_eq!(device.pending().len(), 1);

        device.flush().unwrap();
        assert_eq!(stored(&device.durable_image(), 6), &sector(0x66)[..]);
    }

    #[test]
    fn reboot_discards_the_cache_and_the_faults() {
        let mut device = FaultDevice::new(geometry(), FaultConfig::power_loss_at_op(2));
        device.write_blocks(1, 1, &sector(0x01)).unwrap();
        device.write_blocks(2, 1, &sector(0x02)).unwrap();
        assert_eq!(device.flush(), Err(power_loss_error()));

        let mut rebooted = device.rebooted(&[CrashStep::Persist(1)]);

        assert!(!rebooted.is_powered_off());
        assert!(rebooted.pending().is_empty());
        assert_eq!(read(&mut rebooted, 1), sector(0));
        assert_eq!(read(&mut rebooted, 2), sector(0x02));
        rebooted.write_blocks(3, 1, &sector(0x03)).unwrap();
        rebooted.flush().unwrap();
        assert_eq!(stored(&rebooted.durable_image(), 3), &sector(0x03)[..]);
    }

    #[test]
    fn write_back_persists_one_write_before_any_flush() {
        let mut device = FaultDevice::new(geometry(), FaultConfig::default());
        device.write_blocks(0, 1, &sector(0x33)).unwrap();
        device.write_blocks(1, 1, &sector(0x44)).unwrap();

        device.write_back(0);

        assert_eq!(stored(&device.durable_image(), 0), &sector(0x33)[..]);
        assert_eq!(stored(&device.durable_image(), 1), &sector(0)[..]);
        assert_eq!(device.pending().len(), 1);
    }

    #[test]
    fn crash_plan_persists_any_subset_in_any_order() {
        let mut device = FaultDevice::new(geometry(), FaultConfig::default());
        device.write_blocks(4, 1, &sector(0x10)).unwrap();
        device.write_blocks(5, 1, &sector(0x20)).unwrap();
        device.write_blocks(4, 1, &sector(0x30)).unwrap();

        let only_second = device.crash_image(&[CrashStep::Persist(1)]);
        assert_eq!(stored(&only_second, 4), &sector(0)[..]);
        assert_eq!(stored(&only_second, 5), &sector(0x20)[..]);

        let newest_first = device.crash_image(&[CrashStep::Persist(2), CrashStep::Persist(0)]);
        assert_eq!(stored(&newest_first, 4), &sector(0x10)[..]);

        assert!(device.crash_image(&[]).iter().all(|byte| *byte == 0));
    }

    /// The enumeration keeps one plan per distinct outcome, and loses none:
    /// every image any subset in any order produces is among its images.
    #[test]
    fn exhaustive_plans_cover_every_subset_and_order() {
        let mut device = FaultDevice::new(geometry(), FaultConfig::default());
        device.write_blocks(4, 1, &sector(0x10)).unwrap();
        device
            .write_blocks(4, 2, &[sector(0x20), sector(0x21)].concat())
            .unwrap();
        device.write_blocks(5, 1, &sector(0x30)).unwrap();
        device.write_blocks(6, 1, &sector(0x40)).unwrap();
        device.write_blocks(4, 1, &sector(0x50)).unwrap();
        let pending = device.pending();
        assert_eq!(pending.len(), EXHAUSTIVE_PATCH_LIMIT);

        let plans = exhaustive_plans(&pending);
        let images = plans
            .iter()
            .map(|plan| device.crash_image(plan))
            .collect::<BTreeSet<_>>();
        assert_eq!(images.len(), plans.len(), "two plans gave one image");

        let mut every = BTreeSet::new();
        for mask in 0..1usize << pending.len() {
            let mut chosen = (0..pending.len())
                .filter(|index| mask & (1 << index) != 0)
                .collect::<Vec<_>>();
            for_each_permutation(&mut chosen, &mut |order| {
                let plan = order
                    .iter()
                    .copied()
                    .map(CrashStep::Persist)
                    .collect::<Vec<_>>();
                every.insert(device.crash_image(&plan));
            });
        }
        assert_eq!(images, every);
        // Three patches overlap at LBA 4, two at LBA 5, one at LBA 6. A sector
        // ends as it was or as the patch persisted last there: 4 * 3 * 2.
        assert_eq!(plans.len(), 24);
    }

    #[test]
    fn heaps_algorithm_visits_every_order_once() {
        let mut items = vec![0, 1, 2, 3];
        let mut orders = BTreeSet::new();
        let mut visits = 0;
        for_each_permutation(&mut items, &mut |order| {
            visits += 1;
            orders.insert(order.to_vec());
        });
        assert_eq!((visits, orders.len()), (24, 24));
    }

    #[test]
    fn sampled_and_prefix_plans_are_deterministic_per_seed() {
        let mut device = FaultDevice::new(geometry(), FaultConfig::default());
        device
            .write_blocks(0, 2, &[sector(1), sector(2)].concat())
            .unwrap();
        for lba in 2..8 {
            device.write_blocks(lba, 1, &sector(lba as u8)).unwrap();
        }
        let pending = device.pending();
        let all = |seed| {
            let mut rng = SplitMix64(seed);
            let mut plans = subset_plans(&pending, 16, &mut rng);
            plans.extend(whole_write_plans(&pending, 16, &mut rng));
            plans.extend(write_prefix_plans(&pending, &mut rng));
            plans
        };
        assert_eq!(all(7), all(7));
        assert_ne!(all(7), all(8));
        let prefixes = write_prefix_plans(&pending, &mut SplitMix64(1));
        assert_eq!(prefixes.len(), 2);
        assert_eq!(prefixes[0], vec![CrashStep::Persist(0)]);
        assert!(!prefixes[1].contains(&CrashStep::Persist(1)));
        let writes = whole_write_plans(&pending, 16, &mut SplitMix64(1));
        assert!(writes.iter().all(|plan| {
            plan.contains(&CrashStep::Persist(0)) == plan.contains(&CrashStep::Persist(1))
        }));
    }

    #[test]
    fn torn_patch_persists_a_byte_prefix_over_the_old_bytes() {
        let mut device = FaultDevice::new(geometry(), FaultConfig::default());
        device
            .write_blocks(2, 2, &[sector(0x11), sector(0x11)].concat())
            .unwrap();
        device.flush().unwrap();
        device
            .write_blocks(2, 2, &[sector(0x22), sector(0x22)].concat())
            .unwrap();

        let image = device.crash_image(&[
            CrashStep::Persist(0),
            CrashStep::Tear {
                patch: 1,
                bytes: 13,
            },
        ]);

        assert_eq!(stored(&image, 2), &sector(0x22)[..]);
        assert!(stored(&image, 3)[..13].iter().all(|byte| *byte == 0x22));
        assert!(stored(&image, 3)[13..].iter().all(|byte| *byte == 0x11));
    }

    #[test]
    fn bit_flip_changes_exactly_one_stored_bit() {
        let mut device = FaultDevice::new(geometry(), FaultConfig::default());
        device.write_blocks(1, 1, &sector(0xf0)).unwrap();
        device.flush().unwrap();
        let plan = [CrashStep::FlipBit {
            lba: 1,
            bit: 8 * 7 + 1,
        }];

        let image = device.crash_image(&plan);

        let mut expected = device.durable_image();
        expected[SECTOR + 7] = 0xf2;
        assert_eq!(image, expected);
        assert!(!plan_is_honest(&plan));
        assert!(plan_is_honest(&[CrashStep::Persist(0)]));
    }

    #[test]
    fn misdirected_write_lands_at_the_other_lba_and_logs_both() {
        let config = FaultConfig {
            dishonest: Dishonesty {
                misdirected_writes: vec![(1, 6)],
                ..Dishonesty::default()
            },
            ..FaultConfig::default()
        };
        let mut device = FaultDevice::new(geometry(), config);
        device.write_blocks(2, 1, &sector(0x01)).unwrap();
        device.write_blocks(3, 1, &sector(0x02)).unwrap();
        device.flush().unwrap();

        let image = device.durable_image();
        assert_eq!(stored(&image, 3), &sector(0)[..]);
        assert_eq!(stored(&image, 6), &sector(0x02)[..]);
        assert_eq!(read(&mut device, 6), sector(0x02));
        assert_eq!(
            device.log()[1].kind,
            OpKind::Write {
                lba: 3,
                landed_lba: 6,
                data: sector(0x02),
            }
        );
    }

    #[test]
    fn invalid_requests_are_rejected_before_they_count() {
        let mut device = FaultDevice::new(
            BlockGeometry::new(BlockDeviceId::new(43), 512, 8, 2, true).unwrap(),
            FaultConfig::default(),
        );
        assert_eq!(
            device.write_blocks(0, 1, &sector(1)),
            Err(BlockIoError::Unsupported(
                BlockUnsupportedError::WriteProtected
            ))
        );
        assert_eq!(device.write_count(), 0);
        assert!(device.log().is_empty());
    }

    #[test]
    fn a_failure_record_names_the_seed_op_choices_and_image() {
        let mut device = FaultDevice::new(geometry(), FaultConfig::power_loss_at_op(1));
        device.write_blocks(5, 1, &sector(0x55)).unwrap();
        assert!(device.flush().is_err());
        let plan = [CrashStep::Tear { patch: 0, bytes: 7 }];

        let record = FailureRecord::capture(&device, 0xfeed, &plan);

        assert_eq!(record.crash_op, Some(1));
        assert_eq!(record.op_count, 2);
        assert_eq!(record.choices, vec![(plan[0], 0, 5, 5 * SECTOR, 7)]);
        assert_eq!(record.image, device.crash_image(&plan));
        let shown = format!("{record}");
        assert!(
            shown.starts_with("seed 0xfeed, crash at op 1 of 2"),
            "{shown}"
        );
        assert!(shown.contains("write 0 lba 5 offset 2560 7B"), "{shown}");
        assert!(shown.contains(&format!("{:#018x}", record.image_digest())));
    }
}
