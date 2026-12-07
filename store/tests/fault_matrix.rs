//! Crash matrix for the `clean-slate-store` commit protocol on a faulty device.
//!
//! Seeded random workloads (create, update and delete objects, commit) run on
//! the sector-level [`FaultDevice`] (#532). Each workload is crashed at every
//! operation prefix (the power loss interrupts that write or flush, which stays
//! in flight), the crash is resolved by fault-mode-specific crash plans over
//! the pending logical-sector patches, and the durable image is mounted. Every
//! case must satisfy the store's promise for devices that may lie: the mount
//! yields exactly one generation that some `commit` wrote (its generation
//! number and every object byte), or a clean `Corrupt` / `Incompatible` error.
//! Never a mix, and never data no commit wrote. An unmountable image must probe
//! as `Refused`, so the storage service leaves it alone, unless both superblock
//! slots are all zero; only then is it `Blank`. `ObjectStore::open` must reach
//! the same decision, and write nothing unless it formats a blank image. A
//! refusal must name the damage on disk: a payload when some slot holds an
//! intact superblock, an interrupted first format when each slot is blank or a
//! zero-filled byte prefix of the block `format` wrote, "not a store" when
//! neither slot holds the magic, and corrupt superblocks otherwise; never
//! another format version, since no fault here produces a foreign slot with a
//! valid checksum.
//!
//! Stronger checks where the device allows them:
//! - unless writes are misdirected, every superblock on disk sits in the slot
//!   it was written for, so the mount must be exactly the newest generation
//!   whose superblock and payload bytes are intact, or an error when none is;
//! - on an honest device (flushes kept, writes in place; pending sectors may
//!   persist in any subset and order, a failed write may have landed, a failed
//!   or interrupted flush may persist some, all or none of its writes), the
//!   newest intact superblock must mount, and never one older than the last
//!   acknowledged commit;
//! - once `format` is acknowledged on a device that keeps flushes and writes
//!   in place, no crash or bit flip makes the image `Blank` again;
//! - the store's device contract is that a one-logical-block write is atomic on
//!   power loss. On an honest device that keeps it, no crash, including one
//!   during the first `format`, leaves the image refused. That holds with 512
//!   and 4096-byte sectors, and with 4 KiB sectors written as 512-byte patches
//!   (a superblock's meaningful bytes sit in its first 512). The modes and
//!   disks each test runs are listed in `docs/DEVELOPMENT.md`;
//! - as defence in depth, on an honest device whose writes tear at any byte,
//!   an image is refused only when the first `format` was interrupted, and
//!   then as `InterruptedFormat`. No format order avoids such refusals: the
//!   first write to make a slot non-zero can tear just after its first
//!   non-zero byte, which leaves a slot that is neither blank nor a superblock;
//! - `InterruptedFormat` never names damage to a store whose `format` was
//!   acknowledged, on a device that keeps flushes and writes in place.
//!
//! Negative controls run the same matrix on a deliberately broken protocol
//! (the store's device wrapped so it omits each commit's payload flush, or
//! keeps a single superblock slot with no fallback) and assert that it fails.
//!
//! The run is bounded for `cargo test` by a fixed seed set; set
//! `CLEAN_SLATE_STORE_FAULT_SCALE=N` to run N times as many seeded workloads in
//! every mode, and `CLEAN_SLATE_FAULT_DUMP_DIR=<dir>` to write the durable
//! image of each reported failure there.

use std::collections::BTreeMap;
use std::time::Instant;

use clean_slate_block::fake::FakeBlockDevice;
use clean_slate_block::fault_device::{
    plan_is_honest, random_subset, subset_plans, whole_write_plans, write_prefix_plans, CrashStep,
    Dishonesty, FailedFlush, FailedWrite, FailureRecord, FaultConfig, FaultDevice, OpKind,
    OpOutcome, OpRef, Patch, PowerLoss, SplitMix64 as Rng,
};
use clean_slate_block::{
    BlockDevice, BlockDeviceId, BlockGeometry, BlockIoError, BlockTransportError,
};
use clean_slate_store::{
    probe, ObjectStore, OpenError, Opened, Probe, Refusal, StoreError, MIN_OBJECT_LIMIT,
    STORE_MAGIC, SUPERBLOCK_SLOTS, TABLE_ENTRY_BYTES,
};

const SCALE_ENV: &str = "CLEAN_SLATE_STORE_FAULT_SCALE";
const DUMP_ENV: &str = "CLEAN_SLATE_FAULT_DUMP_DIR";
/// Device-fault configurations (dropped flushes or a misdirected write) tried
/// per workload, each crashed at every prefix.
const FAULT_RUNS_PER_SEED: usize = 4;
const FIRST_SEED: u64 = 0x224b_0000;

const BLOCK_COUNT: u64 = 64;
/// Blocks in each of the two payload arenas.
const ARENA_BLOCKS: u64 = (BLOCK_COUNT - SUPERBLOCK_SLOTS) / 2;
const MAX_LIVE_OBJECTS: usize = 5;
const MAX_OBJECT_BLOCKS: usize = 4;
const _: () = assert!(MAX_LIVE_OBJECTS <= MIN_OBJECT_LIMIT);
const _: () = assert!((MAX_LIVE_OBJECTS * MAX_OBJECT_BLOCKS) as u64 <= ARENA_BLOCKS);

/// Format layout used by the intactness oracle: the superblock's generation,
/// object count and object-table extent, and in each table entry the object
/// id, start LBA and payload length.
const GENERATION_OFFSET: usize = 12;
const OBJECT_COUNT_OFFSET: usize = 36;
const TABLE_START_OFFSET: usize = 56;
const TABLE_BLOCKS_OFFSET: usize = 64;
const ENTRY_ID_OFFSET: usize = 0;
const ENTRY_START_OFFSET: usize = 16;
const ENTRY_LEN_OFFSET: usize = 24;

/// Fixed tear offsets into a write: the checksum, generation, object-count,
/// next-epoch and table-extent fields of a superblock, the start, length and
/// second-entry fields of an object table. [`tear_offsets`] adds the sector
/// boundary of a two-sector write.
const TEAR_OFFSETS: &[usize] = &[1, 4, 8, 12, 16, 20, 24, 36, 48, 56, 64, 68, 72, 144];
const RANDOM_TEAR_OFFSETS: usize = 3;
/// Fixed bit flips in each superblock slot: the magic, the version field (4
/// becomes 5, 6 and 260), the checksum and the generation.
const FLIP_BITS: &[usize] = &[0, 32, 33, 40, 64, 96];
/// Plans sampled when the pending sectors (or writes) are too many to
/// enumerate.
const SAMPLED_PLANS: usize = 64;
/// Sector-level subsets sampled per crash in the split and failed-I/O retry
/// modes, whose crashes are many (eight patches a sector, or a crash at
/// every operation after each failure).
const SMALL_SAMPLED_PLANS: usize = 16;

/// Logical sector size, pending-patch size and fixed seed count of one run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Disk {
    sector: usize,
    patch: usize,
    seeds: u64,
}

const DISK_512: Disk = Disk {
    sector: 512,
    patch: 512,
    seeds: 16,
};
const DISK_4K: Disk = Disk {
    sector: 4096,
    patch: 4096,
    seeds: 2,
};
/// 4 KiB sectors whose writes split at 512-byte boundaries.
const DISK_4K_SPLIT: Disk = Disk {
    sector: 4096,
    patch: 512,
    seeds: 2,
};

fn geometry(disk: Disk) -> BlockGeometry {
    let sector = u32::try_from(disk.sector).unwrap();
    BlockGeometry::new(BlockDeviceId::new(224), sector, BLOCK_COUNT, 2, false).unwrap()
}

type Snapshot = BTreeMap<u64, (String, Vec<u8>)>;

enum Mutation {
    Write {
        id: u64,
        name: String,
        data: Vec<u8>,
    },
    Delete {
        id: u64,
    },
}

/// Each entry is the writes and deletes staged before one commit.
struct Workload {
    commits: Vec<Vec<Mutation>>,
}

/// Creates, updates and deletes. A create sometimes takes the name of an object deleted
/// earlier, under a new id, so a commit can drop one object and add another of the same name.
fn generate_workload(rng: &mut Rng, sector: usize) -> Workload {
    let mut live: Vec<(u64, String)> = Vec::new();
    let mut freed_names: Vec<String> = Vec::new();
    let mut next_index = 0u64;
    let commit_count = 3 + rng.below(4);
    let commits = (0..commit_count)
        .map(|_| {
            let mutation_count = 1 + rng.below(3);
            (0..mutation_count)
                .map(|_| {
                    if !live.is_empty() && rng.below(4) == 0 {
                        let (id, name) = live.swap_remove(rng.below(live.len()));
                        freed_names.push(name);
                        return Mutation::Delete { id };
                    }
                    let create = live.is_empty() || (live.len() < MAX_LIVE_OBJECTS && rng.coin());
                    let (id, name) = if create {
                        next_index += 1;
                        let id = 0x100 + next_index;
                        let name = if !freed_names.is_empty() && rng.coin() {
                            freed_names.swap_remove(rng.below(freed_names.len()))
                        } else {
                            format!("obj{next_index}")
                        };
                        live.push((id, name.clone()));
                        (id, name)
                    } else {
                        live[rng.below(live.len())].clone()
                    };
                    Mutation::Write {
                        id,
                        name,
                        data: payload(rng, sector),
                    }
                })
                .collect()
        })
        .collect();
    Workload { commits }
}

/// Every full block holds the same bytes (0..=255 repeated) in a fresh order,
/// so a stale full block in place of a new one never changes an additive byte
/// sum: only a real checksum tells them apart.
fn payload(rng: &mut Rng, sector: usize) -> Vec<u8> {
    let len = match rng.below(4) {
        0 => rng.below(65),
        1 | 2 => sector * (1 + rng.below(MAX_OBJECT_BLOCKS)),
        _ => sector * rng.below(MAX_OBJECT_BLOCKS) + 1 + rng.below(sector - 1),
    };
    let mut data = Vec::with_capacity(len.next_multiple_of(sector));
    while data.len() < len {
        let mut block = (0..sector).map(|index| index as u8).collect::<Vec<_>>();
        rng.shuffle(&mut block);
        data.extend_from_slice(&block);
    }
    data.truncate(len);
    data
}

fn snapshot_of<D: BlockDevice>(store: &ObjectStore<D>) -> Snapshot {
    store
        .objects()
        .iter()
        .map(|object| {
            let data = store.read_object_by_id(object.id()).unwrap();
            (object.id(), (object.name().to_owned(), data))
        })
        .collect()
}

/// The commit protocol under test: v4 as it is, or v4 deliberately broken by
/// wrapping its device, for the negative controls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Protocol {
    V4,
    /// Each commit's first flush (after the payload and table, before the
    /// superblock) is never issued.
    OmitPayloadFlush,
    /// Both superblock slots are one block on disk, so each superblock is
    /// written in place over the last committed one: no fallback.
    SingleSuperblockSlot,
}

/// The device the store sees under `protocol`.
#[derive(Clone, Debug)]
struct ProtocolDevice<D> {
    inner: D,
    protocol: Protocol,
    superblock_since_flush: bool,
}

fn under<D>(protocol: Protocol, inner: D) -> ProtocolDevice<D> {
    ProtocolDevice {
        inner,
        protocol,
        superblock_since_flush: false,
    }
}

impl<D: BlockDevice> ProtocolDevice<D> {
    fn physical(&self, lba: u64) -> u64 {
        if self.protocol == Protocol::SingleSuperblockSlot && lba < SUPERBLOCK_SLOTS {
            0
        } else {
            lba
        }
    }
}

impl<D: BlockDevice> BlockDevice for ProtocolDevice<D> {
    fn geometry(&self) -> BlockGeometry {
        self.inner.geometry()
    }

    fn read_blocks(
        &mut self,
        lba: u64,
        blocks: u32,
        buffer: &mut [u8],
    ) -> Result<(), BlockIoError> {
        let physical = self.physical(lba);
        assert!(
            physical == lba || blocks == 1,
            "superblock reads are one block"
        );
        self.inner.read_blocks(physical, blocks, buffer)
    }

    fn write_blocks(&mut self, lba: u64, blocks: u32, buffer: &[u8]) -> Result<(), BlockIoError> {
        let physical = self.physical(lba);
        assert!(
            physical == lba || blocks == 1,
            "superblock writes are one block"
        );
        self.superblock_since_flush |= lba < SUPERBLOCK_SLOTS;
        self.inner.write_blocks(physical, blocks, buffer)
    }

    fn flush(&mut self) -> Result<(), BlockIoError> {
        let payload_flush = !self.superblock_since_flush;
        self.superblock_since_flush = false;
        if self.protocol == Protocol::OmitPayloadFlush && payload_flush {
            return Ok(());
        }
        self.inner.flush()
    }
}

struct Run {
    device: FaultDevice,
    /// `snapshots[g]` is what the commit producing generation `g` wrote;
    /// generation 0 is the empty store `format` writes.
    snapshots: Vec<Snapshot>,
    last_acked: Option<u64>,
}

/// Format and run `workload`, stopping at the power loss. An injected I/O
/// error stops the run too, unless `retry`: then, the device still online,
/// the failed `format` or `commit` is tried once more and the run goes on.
fn run_workload(
    workload: &Workload,
    faults: FaultConfig,
    disk: Disk,
    protocol: Protocol,
    retry: bool,
) -> Run {
    let device = FaultDevice::new(geometry(disk), faults);
    let mut run = Run {
        device: device.clone(),
        snapshots: vec![Snapshot::new()],
        last_acked: None,
    };
    let mut retried = false;
    let mut may_retry = |run: &Run| {
        let again = retry && !retried && !run.device.is_powered_off();
        retried |= again;
        again
    };
    let mut store = loop {
        match ObjectStore::format(under(protocol, device.clone())) {
            Ok(store) => break store,
            Err(error) => {
                assert!(run.device.crash_op().is_some(), "format failed: {error:?}");
                if !may_retry(&run) {
                    return run;
                }
            }
        }
    };
    run.last_acked = Some(0);
    for commit in &workload.commits {
        for mutation in commit {
            match mutation {
                Mutation::Write { id, name, data } => store
                    .write_object(*id, name, data)
                    .expect("workload stays within store limits"),
                Mutation::Delete { id } => store
                    .delete_object(*id)
                    .expect("workload deletes only live objects"),
            }
        }
        run.snapshots.push(snapshot_of(&store));
        loop {
            match store.commit() {
                Ok(()) => {
                    run.last_acked = Some(store.committed_generation());
                    break;
                }
                Err(error) => {
                    assert!(run.device.crash_op().is_some(), "commit failed: {error:?}");
                    if !may_retry(&run) {
                        return run;
                    }
                }
            }
        }
    }
    run
}

fn mount(image: &[u8], disk: Disk, protocol: Protocol) -> Result<(u64, Snapshot), StoreError> {
    let device = FakeBlockDevice::from_durable_bytes(geometry(disk), image).unwrap();
    let store = ObjectStore::mount(under(protocol, device))?;
    Ok((store.committed_generation(), snapshot_of(&store)))
}

struct SuperblockWrite {
    generation: u64,
    /// Where the superblock was written on the device.
    lba: u64,
    bytes: Vec<u8>,
    /// The object table this superblock names, as its commit wrote it: the
    /// newest write aimed at each of its blocks before the superblock write.
    table: Vec<u8>,
}

impl SuperblockWrite {
    fn table_start(&self) -> u64 {
        read_u64(&self.bytes, TABLE_START_OFFSET)
    }

    fn entries(&self) -> impl Iterator<Item = &[u8]> {
        let count = usize::try_from(read_u32(&self.bytes, OBJECT_COUNT_OFFSET)).unwrap();
        self.table[..count * TABLE_ENTRY_BYTES].chunks_exact(TABLE_ENTRY_BYTES)
    }
}

fn superblock_writes(device: &FaultDevice) -> Vec<SuperblockWrite> {
    let sector = device.sector_bytes();
    let mut written = BTreeMap::<u64, Vec<u8>>::new();
    let mut writes = Vec::new();
    for op in device.log() {
        let OpKind::Write { lba, data, .. } = op.kind else {
            continue;
        };
        if lba < SUPERBLOCK_SLOTS {
            let table_start = read_u64(&data, TABLE_START_OFFSET);
            let table_blocks = u64::from(read_u32(&data, TABLE_BLOCKS_OFFSET));
            let table = (table_start..table_start + table_blocks)
                .flat_map(|block| written[&block].clone())
                .collect();
            writes.push(SuperblockWrite {
                generation: read_u64(&data, GENERATION_OFFSET),
                lba,
                bytes: data,
                table,
            });
        } else {
            for (index, block) in data.chunks_exact(sector).enumerate() {
                written.insert(lba + u64::try_from(index).unwrap(), block.to_vec());
            }
        }
    }
    writes
}

fn stored_block(image: &[u8], lba: u64, sector: usize) -> &[u8] {
    let start = usize::try_from(lba).unwrap() * sector;
    &image[start..start + sector]
}

/// The object table and every payload byte the superblock references are on
/// disk as its commit wrote them.
fn payload_intact(
    image: &[u8],
    superblock: &SuperblockWrite,
    snapshot: &Snapshot,
    sector: usize,
) -> bool {
    let table_start = usize::try_from(superblock.table_start()).unwrap() * sector;
    if image[table_start..table_start + superblock.table.len()] != superblock.table[..] {
        return false;
    }
    superblock.entries().all(|entry| {
        let len = usize::try_from(read_u32(entry, ENTRY_LEN_OFFSET)).unwrap();
        let start = usize::try_from(read_u64(entry, ENTRY_START_OFFSET)).unwrap() * sector;
        let (_, data) = &snapshot[&read_u64(entry, ENTRY_ID_OFFSET)];
        image[start..start + len] == data[..]
    })
}

/// The newest generation whose superblock sits intact in the slot it was
/// written for and, with `with_payload`, whose payload is intact too.
fn newest_intact(run: &Run, image: &[u8], with_payload: bool) -> Option<u64> {
    let sector = run.device.sector_bytes();
    superblock_writes(&run.device)
        .iter()
        .filter(|write| stored_block(image, write.lba, sector) == write.bytes)
        .filter(|write| {
            let snapshot = &run.snapshots[usize::try_from(write.generation).unwrap()];
            !with_payload || payload_intact(image, write, snapshot, sector)
        })
        .map(|write| write.generation)
        .max()
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

fn read_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    /// Pending sectors persist in any subset and order at the crash.
    Honest,
    /// As `Honest`, with plans that tear writes at sector boundaries.
    SectorAtomic,
    /// As `Honest`, on a disk whose sectors split into smaller patches: the
    /// plans tear inside a logical sector at patch boundaries.
    Split,
    /// As `Honest`, and one pending write tears at a byte offset.
    Torn,
    /// As `Honest`, but the crash point is an operation that fails with an
    /// I/O error and the device stays online: a failed write that may have
    /// landed, or a failed flush that persisted nothing.
    FailedIo,
    /// As `FailedIo`, but the store tries the failed `format` or `commit`
    /// again on the still-online device and the workload goes on; then a
    /// power loss interrupts each later operation in turn.
    FailedIoRetry,
    /// Flushes are acknowledged without persisting; pending writes then
    /// persist in any subset and order, or tear.
    DroppedFlush,
    /// As `Honest`, then one stored bit flips.
    BitFlip,
    /// One write lands at another LBA.
    Misdirected,
}

impl Mode {
    /// The device keeps its flush promise and stores data where it was told.
    fn is_honest(self) -> bool {
        matches!(
            self,
            Self::Honest
                | Self::SectorAtomic
                | Self::Split
                | Self::Torn
                | Self::FailedIo
                | Self::FailedIoRetry
        )
    }

    /// Honest, and no logical block is ever left part old and part new
    /// except at a 512-byte boundary of a larger sector.
    fn is_sector_atomic(self) -> bool {
        matches!(
            self,
            Self::Honest | Self::SectorAtomic | Self::Split | Self::FailedIo | Self::FailedIoRetry
        )
    }

    /// What a flush acknowledged stays on disk where it was written, give or take a flipped bit.
    fn persists_acknowledged_writes(self) -> bool {
        self.is_honest() || self == Self::BitFlip
    }

    /// Every superblock on disk sits in the slot it was written for.
    fn writes_in_place(self) -> bool {
        self != Self::Misdirected
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
    /// The commit in flight at the crash (or not acknowledged because of it).
    InFlight,
    LastAcked,
    /// A generation older than the last acknowledged commit.
    RolledBack,
    /// Unmountable, so the storage service refuses the disk and leaves it as is.
    Refused(Refusal),
    /// Refused, and `format` was never acknowledged: the crash interrupted the first format.
    RefusedBeforeFormatAck(Refusal),
    /// Unmountable with both superblock slots still all zero: no format or
    /// commit reached them, so the service formats a disk that holds nothing.
    Blank,
}

fn describe(snapshot: &Snapshot) -> String {
    let objects = snapshot
        .iter()
        .map(|(id, (name, data))| format!("{id:#x}/{name}/{}B", data.len()))
        .collect::<Vec<_>>();
    format!("[{}]", objects.join(", "))
}

/// One matrix: a mode on a disk under a protocol.
#[derive(Clone, Copy, Debug)]
struct Matrix {
    mode: Mode,
    disk: Disk,
    protocol: Protocol,
    /// Fixed seeds, before scaling.
    seeds: u64,
}

impl Matrix {
    fn new(mode: Mode, disk: Disk) -> Self {
        Self {
            mode,
            disk,
            protocol: Protocol::V4,
            seeds: disk.seeds,
        }
    }

    fn seeds(self, seeds: u64) -> Self {
        Self { seeds, ..self }
    }

    fn under(self, protocol: Protocol, seeds: u64) -> Self {
        Self {
            protocol,
            seeds,
            ..self
        }
    }
}

fn check(matrix: Matrix, run: &Run, image: &[u8]) -> Result<Outcome, String> {
    let Matrix {
        mode,
        disk,
        protocol,
        ..
    } = matrix;
    let mounted = mount(image, disk, protocol);
    let generation = match &mounted {
        Ok((generation, objects)) => {
            let Some(written) = run.snapshots.get(usize::try_from(*generation).unwrap()) else {
                return Err(format!(
                    "mounted generation {generation}, which no commit wrote"
                ));
            };
            if written != objects {
                let matching = run
                    .snapshots
                    .iter()
                    .position(|snapshot| snapshot == objects);
                return Err(format!(
                    "MIX: generation {generation} mounted {}, its commit wrote {} \
                     (matches the objects of generation {matching:?})",
                    describe(objects),
                    describe(written),
                ));
            }
            Some(*generation)
        }
        Err(StoreError::Corrupt(_) | StoreError::Incompatible(_)) => None,
        Err(error) => return Err(format!("unclean mount error {error:?}")),
    };
    let shown = match &mounted {
        Ok((generation, _)) => format!("generation {generation}"),
        Err(error) => format!("{error:?}"),
    };

    if mode.writes_in_place() {
        let expected = newest_intact(run, image, true);
        if generation != expected {
            return Err(format!(
                "mounted {shown}; newest generation intact on disk is {expected:?}"
            ));
        }
    }
    if mode.is_honest() {
        let expected = newest_intact(run, image, false);
        if generation != expected {
            return Err(format!(
                "honest device mounted {shown}; newest intact superblock is generation {expected:?}"
            ));
        }
        if generation < run.last_acked {
            return Err(format!(
                "honest device mounted {shown}, older than acknowledged generation {:?}",
                run.last_acked
            ));
        }
    }

    let device = FakeBlockDevice::from_durable_bytes(geometry(disk), image).unwrap();
    let probed =
        probe(&mut under(protocol, device)).map_err(|error| format!("probe failed: {error:?}"))?;
    let blank = image[..SUPERBLOCK_SLOTS as usize * disk.sector]
        .iter()
        .all(|&byte| byte == 0);
    let decision_holds = match probed {
        Probe::Mountable => generation.is_some(),
        Probe::Blank => generation.is_none() && blank,
        Probe::Refused(_) => generation.is_none() && !blank,
    };
    if !decision_holds {
        return Err(format!(
            "mounted {shown} with superblock slots {}, but the service would decide {probed:?}",
            if blank { "all zero" } else { "not all zero" }
        ));
    }
    if probed == Probe::Blank && run.last_acked.is_some() && mode.persists_acknowledged_writes() {
        return Err(format!(
            "format was acknowledged, yet the image probes {probed:?} and would be reformatted"
        ));
    }
    if let Probe::Refused(refusal) = probed {
        if let Some(expected) = expected_refusal(run, image) {
            if refusal != expected {
                return Err(format!(
                    "refused as {refusal:?}, but the damage on disk is {expected:?}"
                ));
            }
        }
        if mode.is_sector_atomic() {
            return Err(format!(
                "a crash on an honest device with sector-atomic writes left it refused as \
                 {refusal:?}"
            ));
        }
        if mode == Mode::Torn
            && (refusal != Refusal::InterruptedFormat
                || run.last_acked.is_some()
                || !torn_first_format(run, image))
        {
            return Err(format!(
                "honest device refused as {refusal:?}, and not because a tear interrupted the \
                 first format"
            ));
        }
        if refusal == Refusal::InterruptedFormat
            && run.last_acked.is_some()
            && mode.persists_acknowledged_writes()
        {
            return Err(
                "a store whose format was acknowledged is refused as an interrupted first format"
                    .to_owned(),
            );
        }
    }
    check_open(image, probed, &mounted, disk, protocol)?;

    Ok(match (generation, run.last_acked) {
        (None, None) => match probed {
            Probe::Refused(refusal) => Outcome::RefusedBeforeFormatAck(refusal),
            _ => Outcome::Blank,
        },
        (None, Some(_)) => match probed {
            Probe::Refused(refusal) => Outcome::Refused(refusal),
            _ => Outcome::Blank,
        },
        (Some(generation), Some(acked)) if generation < acked => Outcome::RolledBack,
        (Some(generation), Some(acked)) if generation == acked => Outcome::LastAcked,
        (Some(_), _) => Outcome::InFlight,
    })
}

/// The refusal an unmountable image must get, judged from where its slot bytes
/// came from rather than by the store's decoder. `None` when a slot holds a
/// superblock aimed at the other slot, which may or may not decode where it
/// landed.
fn expected_refusal(run: &Run, image: &[u8]) -> Option<Refusal> {
    let sector = run.device.sector_bytes();
    let writes = superblock_writes(&run.device);
    let slots = (0..SUPERBLOCK_SLOTS)
        .map(|lba| (lba, stored_block(image, lba, sector)))
        .collect::<Vec<_>>();
    if slots.iter().any(|(lba, bytes)| {
        writes
            .iter()
            .any(|write| write.lba == *lba && write.bytes == *bytes)
    }) {
        Some(Refusal::PayloadInvalid)
    } else if slots
        .iter()
        .any(|(_, bytes)| writes.iter().any(|write| write.bytes == *bytes))
    {
        None
    } else if torn_first_format(run, image) {
        Some(Refusal::InterruptedFormat)
    } else if slots
        .iter()
        .all(|(_, bytes)| bytes[..4] != STORE_MAGIC.to_le_bytes())
    {
        Some(Refusal::NotAStore)
    } else {
        Some(Refusal::SuperblocksInvalid)
    }
}

/// Each superblock slot is blank or a strict byte prefix of the block `format`
/// wrote, zero-filled after it: a sub-sector tear of the first format.
fn torn_first_format(run: &Run, image: &[u8]) -> bool {
    let sector = run.device.sector_bytes();
    let Some(format_block) = superblock_writes(&run.device)
        .into_iter()
        .find(|write| write.generation == 0)
        .map(|write| write.bytes)
    else {
        return false;
    };
    (0..SUPERBLOCK_SLOTS).all(|lba| {
        let slot = stored_block(image, lba, sector);
        let written = slot
            .iter()
            .rposition(|&byte| byte != 0)
            .map_or(0, |last| last + 1);
        slot[..written] == format_block[..written] && slot != format_block.as_slice()
    })
}

/// `open` must reach the decision `probe` made, and write nothing unless it
/// formats a blank image.
fn check_open(
    image: &[u8],
    probed: Probe,
    mounted: &Result<(u64, Snapshot), StoreError>,
    disk: Disk,
    protocol: Protocol,
) -> Result<(), String> {
    let device = FaultDevice::from_image(geometry(disk), image);
    let opened = ObjectStore::open(under(protocol, device.clone()));
    let mutations = device.log().len();
    let holds = match (&opened, probed) {
        (Ok((store, Opened::Formatted)), Probe::Blank) => {
            store.committed_generation() == 0 && store.objects().is_empty()
        }
        (Ok((store, Opened::Mounted)), Probe::Mountable) => {
            mutations == 0
                && mounted.as_ref().ok()
                    == Some(&(store.committed_generation(), snapshot_of(store)))
        }
        (Err(OpenError::Refused(refusal)), Probe::Refused(probed_refusal)) => {
            mutations == 0 && *refusal == probed_refusal
        }
        _ => false,
    };
    if holds {
        Ok(())
    } else {
        Err(format!(
            "probe decided {probed:?}, but open gave {:?} after {mutations} writes and flushes",
            opened.map(|(store, how)| (how, store.committed_generation()))
        ))
    }
}

/// Device faults for one run: none, a random non-empty set of dropped
/// flushes, or one misdirected write.
fn device_faults(matrix: Matrix, clean: &Run, rng: &mut Rng) -> FaultConfig {
    let log = clean.device.log();
    let base = FaultConfig {
        patch_bytes: Some(matrix.disk.patch),
        ..FaultConfig::default()
    };
    match matrix.mode {
        Mode::Honest
        | Mode::SectorAtomic
        | Mode::Split
        | Mode::Torn
        | Mode::FailedIo
        | Mode::FailedIoRetry
        | Mode::BitFlip => base,
        Mode::DroppedFlush => {
            let flushes = log.iter().filter(|op| op.kind == OpKind::Flush).count();
            let mut lying_flushes = (0..flushes).filter(|_| rng.coin()).collect::<Vec<_>>();
            if lying_flushes.is_empty() {
                lying_flushes.push(rng.below(flushes));
            }
            FaultConfig {
                dishonest: Dishonesty {
                    lying_flushes,
                    ..Dishonesty::default()
                },
                ..base
            }
        }
        Mode::Misdirected => {
            let writes = log
                .iter()
                .filter_map(|op| match &op.kind {
                    OpKind::Write { lba, data, .. } => {
                        Some((*lba, data.len() / matrix.disk.sector))
                    }
                    OpKind::Flush => None,
                })
                .collect::<Vec<_>>();
            let ordinal = rng.below(writes.len());
            let (lba, blocks) = writes[ordinal];
            FaultConfig {
                dishonest: Dishonesty {
                    misdirected_writes: vec![(ordinal, misdirect_target(lba, blocks, rng))],
                    ..Dishonesty::default()
                },
                ..base
            }
        }
    }
}

/// The faults that end the run at operation `prefix`: a power loss that
/// interrupts it or, in the failed-I/O modes, an I/O error on it: a failed
/// write that landed and one that did not, or a failed flush.
fn crash_point(
    matrix: Matrix,
    faults: &FaultConfig,
    clean: &Run,
    prefix: usize,
) -> Vec<FaultConfig> {
    let mut faults = faults.clone();
    if !matches!(matrix.mode, Mode::FailedIo | Mode::FailedIoRetry) {
        faults.power_loss = Some(power_loss_at(prefix));
        return vec![faults];
    }
    let log = clean.device.log();
    let error = BlockIoError::Transport(BlockTransportError::ResetRequired);
    match log[prefix].kind {
        OpKind::Write { .. } => [true, false]
            .into_iter()
            .map(|landed| {
                let mut faults = faults.clone();
                faults.failed_writes.push(FailedWrite {
                    write: log[..prefix]
                        .iter()
                        .filter(|op| op.kind != OpKind::Flush)
                        .count(),
                    landed,
                    error,
                });
                faults
            })
            .collect(),
        OpKind::Flush => {
            faults.failed_flushes.push(FailedFlush {
                flush: log[..prefix]
                    .iter()
                    .filter(|op| op.kind == OpKind::Flush)
                    .count(),
                error,
            });
            vec![faults]
        }
    }
}

fn power_loss_at(op: usize) -> PowerLoss {
    PowerLoss {
        at: OpRef::Op(op),
        completes: false,
    }
}

/// Another LBA for a `blocks`-block write aimed at `lba`: the other
/// superblock slot, the same place in the other arena, a neighbour, or
/// anywhere in the payload area.
fn misdirect_target(lba: u64, blocks: usize, rng: &mut Rng) -> u64 {
    let blocks = u64::try_from(blocks).unwrap();
    let fits = |target: u64| target != lba && target + blocks <= BLOCK_COUNT;
    loop {
        let target = match rng.below(4) {
            0 if blocks == 1 => u64::try_from(rng.below(2)).unwrap(),
            1 if lba >= SUPERBLOCK_SLOTS + ARENA_BLOCKS => lba - ARENA_BLOCKS,
            1 if lba >= SUPERBLOCK_SLOTS => lba + ARENA_BLOCKS,
            2 if rng.coin() && lba > 0 => lba - 1,
            2 => lba + 1,
            _ => {
                SUPERBLOCK_SLOTS
                    + u64::try_from(
                        rng.below(usize::try_from(BLOCK_COUNT - SUPERBLOCK_SLOTS).unwrap()),
                    )
                    .unwrap()
            }
        };
        if fits(target) {
            return target;
        }
    }
}

/// Persist `indices` in a random order.
fn persist_shuffled(indices: impl IntoIterator<Item = usize>, rng: &mut Rng) -> Vec<CrashStep> {
    let mut steps = indices
        .into_iter()
        .map(CrashStep::Persist)
        .collect::<Vec<_>>();
    rng.shuffle(&mut steps);
    steps
}

/// The pending writes, each as (op index, its patches' indices in order).
fn pending_writes(pending: &[Patch]) -> Vec<(usize, Vec<usize>)> {
    let mut writes: Vec<(usize, Vec<usize>)> = Vec::new();
    for (index, patch) in pending.iter().enumerate() {
        match writes.last_mut() {
            Some((op, patches)) if *op == patch.op => patches.push(index),
            _ => writes.push((patch.op, vec![index])),
        }
    }
    writes
}

fn tear_offsets(len: usize, sector: usize, rng: &mut Rng) -> Vec<usize> {
    let mut offsets = TEAR_OFFSETS
        .iter()
        .copied()
        .chain([sector - 1, sector, sector + 1, sector + 48])
        .filter(|offset| *offset < len)
        .collect::<Vec<_>>();
    offsets.extend((0..RANDOM_TEAR_OFFSETS).map(|_| 1 + rng.below(len - 1)));
    offsets
}

/// `others` persisted (in their given order, less any patch of the torn
/// write), then the first `bytes` bytes of the write made of `patches`.
fn with_tear(
    mut others: Vec<CrashStep>,
    pending: &[Patch],
    patches: &[usize],
    bytes: usize,
) -> Vec<CrashStep> {
    others.retain(|step| !matches!(step, CrashStep::Persist(index) if patches.contains(index)));
    let mut left = bytes;
    for &patch in patches {
        let len = pending[patch].data.len();
        if left >= len {
            others.push(CrashStep::Persist(patch));
            left -= len;
        } else {
            if left > 0 {
                others.push(CrashStep::Tear { patch, bytes: left });
            }
            break;
        }
    }
    others
}

fn crash_plans(mode: Mode, device: &FaultDevice, rng: &mut Rng) -> Vec<Vec<CrashStep>> {
    let pending = device.pending();
    let count = pending.len();
    let log = device.log();
    let writes = pending_writes(&pending);
    let write_len = |patches: &[usize]| -> usize {
        patches.iter().map(|patch| pending[*patch].data.len()).sum()
    };
    match mode {
        Mode::Honest | Mode::FailedIo => {
            let mut plans = subset_plans(&pending, SAMPLED_PLANS, rng);
            plans.extend(whole_write_plans(&pending, SAMPLED_PLANS, rng));
            plans
        }
        Mode::SectorAtomic => {
            let mut plans = whole_write_plans(&pending, SAMPLED_PLANS, rng);
            plans.extend(write_prefix_plans(&pending, rng));
            plans
        }
        Mode::FailedIoRetry => subset_plans(&pending, SMALL_SAMPLED_PLANS, rng),
        Mode::Split => {
            let mut plans = subset_plans(&pending, SMALL_SAMPLED_PLANS, rng);
            plans.extend(whole_write_plans(&pending, SAMPLED_PLANS, rng));
            plans.extend(write_prefix_plans(&pending, rng));
            plans
        }
        Mode::Torn => {
            let mut plans = Vec::new();
            for (op, patches) in &writes {
                let len = write_len(patches);
                if log[*op].outcome == OpOutcome::Interrupted {
                    for bytes in tear_offsets(len, device.sector_bytes(), rng) {
                        let all_others = persist_shuffled(0..count, rng);
                        plans.push(with_tear(Vec::new(), &pending, patches, bytes));
                        plans.push(with_tear(all_others, &pending, patches, bytes));
                        plans.push(with_tear(
                            random_subset(count, rng),
                            &pending,
                            patches,
                            bytes,
                        ));
                    }
                } else {
                    let bytes = 1 + rng.below(len - 1);
                    plans.push(with_tear(
                        random_subset(count, rng),
                        &pending,
                        patches,
                        bytes,
                    ));
                }
            }
            plans
        }
        Mode::DroppedFlush => {
            let mut plans = vec![
                Vec::new(),
                (0..count).map(CrashStep::Persist).collect(),
                (0..count).rev().map(CrashStep::Persist).collect(),
            ];
            plans.extend((0..6).map(|_| random_subset(count, rng)));
            if !writes.is_empty() {
                for _ in 0..2 {
                    let (_, patches) = &writes[rng.below(writes.len())];
                    let bytes = 1 + rng.below(write_len(patches) - 1);
                    plans.push(with_tear(
                        random_subset(count, rng),
                        &pending,
                        patches,
                        bytes,
                    ));
                }
            }
            plans
        }
        Mode::BitFlip => {
            let sector = device.sector_bytes();
            let written = log
                .iter()
                .filter_map(|op| match &op.kind {
                    OpKind::Write {
                        landed_lba, data, ..
                    } => Some((*landed_lba, data.len() / sector)),
                    OpKind::Flush => None,
                })
                .flat_map(|(lba, blocks)| lba..lba + u64::try_from(blocks).unwrap())
                .collect::<Vec<_>>();
            let mut plans = (0..6)
                .map(|_| {
                    let mut plan = random_subset(count, rng);
                    let lba = if written.is_empty() || rng.below(4) == 0 {
                        u64::try_from(rng.below(2)).unwrap()
                    } else {
                        written[rng.below(written.len())]
                    };
                    plan.push(CrashStep::FlipBit {
                        lba,
                        bit: rng.below(sector * 8),
                    });
                    plan
                })
                .collect::<Vec<_>>();
            for lba in 0..SUPERBLOCK_SLOTS {
                for &bit in FLIP_BITS {
                    let mut plan = random_subset(count, rng);
                    plan.push(CrashStep::FlipBit { lba, bit });
                    plans.push(plan);
                }
            }
            plans
        }
        Mode::Misdirected => {
            let mut plans = vec![Vec::new(), (0..count).map(CrashStep::Persist).collect()];
            plans.extend((0..4).map(|_| random_subset(count, rng)));
            plans
        }
    }
}

#[derive(Default)]
struct Report {
    workloads: u64,
    device_configs: u64,
    crash_points: u64,
    cases: u64,
    outcomes: BTreeMap<String, u64>,
    failures: Vec<String>,
    failure_count: u64,
    /// Every failure, by its message with the numbers taken out.
    failure_kinds: BTreeMap<String, u64>,
}

const REPORTED_FAILURES: usize = 8;

/// A failure message with each number (decimal or hex) replaced by `N`, so
/// failures of one kind share one key.
fn failure_kind(failure: &str) -> String {
    let mut kind = String::new();
    let mut chars = failure.chars().peekable();
    while let Some(c) = chars.next() {
        if c.is_ascii_digit() {
            while chars
                .peek()
                .is_some_and(|next| next.is_ascii_alphanumeric())
            {
                chars.next();
            }
            kind.push('N');
        } else {
            kind.push(c);
        }
    }
    kind
}

impl Report {
    fn record(&mut self, result: Result<Outcome, String>, context: impl FnOnce() -> String) {
        self.cases += 1;
        match result {
            Ok(outcome) => *self.outcomes.entry(format!("{outcome:?}")).or_default() += 1,
            Err(failure) => {
                self.failure_count += 1;
                *self
                    .failure_kinds
                    .entry(failure_kind(&failure))
                    .or_default() += 1;
                if self.failures.len() < REPORTED_FAILURES {
                    self.failures.push(format!("{}: {failure}", context()));
                }
            }
        }
    }

    /// The matrix failed, and every failure is of one of `kinds`.
    fn assert_fails_only_as(&self, kinds: &[&str]) {
        assert!(
            self.failure_count > 0,
            "the matrix passed: the control went unnoticed"
        );
        let explained = self
            .failure_kinds
            .iter()
            .filter(|(kind, _)| kinds.contains(&kind.as_str()))
            .map(|(_, count)| count)
            .sum::<u64>();
        assert_eq!(
            explained,
            self.failure_count,
            "failures not of the expected kinds; all kinds: {:#?}\nfirst failures:\n{}",
            self.failure_kinds,
            self.failures.join("\n")
        );
        eprintln!("expected failures by kind: {:#?}", self.failure_kinds);
    }
}

fn scale() -> u64 {
    std::env::var(SCALE_ENV)
        .ok()
        .map(|value| value.parse::<u64>().expect("scale is a positive integer"))
        .unwrap_or(1)
        .max(1)
}

/// Writes the failure's durable image to `CLEAN_SLATE_FAULT_DUMP_DIR`, if set,
/// and names the file.
fn dump(matrix: Matrix, record: &FailureRecord) -> String {
    if matrix.protocol != Protocol::V4 {
        return "image not kept: a negative control's failures are expected".to_owned();
    }
    let Some(dir) = std::env::var_os(DUMP_ENV) else {
        return format!("set {DUMP_ENV} to keep the image");
    };
    let path = std::path::Path::new(&dir).join(format!(
        "{:?}-{:?}-{}-{}-{:#x}-op{}-{:016x}.img",
        matrix.mode,
        matrix.protocol,
        matrix.disk.sector,
        matrix.disk.patch,
        record.seed,
        record
            .crash_op
            .map_or_else(|| "none".to_owned(), |op| op.to_string()),
        record.image_digest()
    ));
    std::fs::create_dir_all(&dir).expect("dump directory");
    std::fs::write(&path, &record.image).expect("dump image");
    format!("image at {}", path.display())
}

fn crash_matrix(matrix: Matrix) -> Report {
    let Matrix {
        mode,
        disk,
        protocol,
        seeds,
    } = matrix;
    let started = Instant::now();
    let mut report = Report::default();
    let configs_per_seed = if mode.is_honest() || mode == Mode::BitFlip {
        1
    } else {
        FAULT_RUNS_PER_SEED
    };
    for seed in (0..seeds * scale()).map(|index| FIRST_SEED + index) {
        let mut rng = Rng(seed);
        let workload = generate_workload(&mut rng, disk.sector);
        let retry = mode == Mode::FailedIoRetry;
        let clean = run_workload(&workload, FaultConfig::default(), disk, protocol, false);
        let op_count = clean.device.log().len();
        report.workloads += 1;
        // A power loss can also come after the last operation; an I/O error
        // needs an operation to fail.
        let crash_points = if matches!(mode, Mode::FailedIo | Mode::FailedIoRetry) {
            op_count
        } else {
            op_count + 1
        };
        for _ in 0..configs_per_seed {
            let faults = device_faults(matrix, &clean, &mut rng);
            report.device_configs += 1;
            for prefix in 0..crash_points {
                for config in crash_point(matrix, &faults, &clean, prefix) {
                    let configs = if retry {
                        // The failure, the retry, then a power loss at each
                        // later operation (or none, after the last).
                        let retried = run_workload(&workload, config.clone(), disk, protocol, true);
                        assert_eq!(
                            retried.last_acked,
                            Some(u64::try_from(workload.commits.len()).unwrap()),
                            "seed {seed:#x}: the retry after {config:?} did not finish the workload"
                        );
                        let ops = retried.device.log().len();
                        (prefix + 1..=ops)
                            .map(|later| FaultConfig {
                                power_loss: Some(power_loss_at(later)),
                                ..config.clone()
                            })
                            .collect()
                    } else {
                        vec![config]
                    };
                    for config in configs {
                        if mode.is_honest() {
                            assert!(config.is_honest(), "{mode:?} armed {config:?}");
                        }
                        let run = run_workload(&workload, config.clone(), disk, protocol, retry);
                        report.crash_points += 1;
                        for plan in crash_plans(mode, &run.device, &mut rng) {
                            if mode.is_honest() {
                                assert!(plan_is_honest(&plan), "{mode:?} planned {plan:?}");
                            }
                            let image = run.device.crash_image(&plan);
                            report.record(check(matrix, &run, &image), || {
                                let record = FailureRecord::capture(&run.device, seed, &plan);
                                format!(
                                    "{mode:?} {protocol:?} {}/{}-byte sectors/patches faults \
                                     {config:?}: {record}; {}",
                                    disk.sector,
                                    disk.patch,
                                    dump(matrix, &record)
                                )
                            });
                        }
                    }
                }
            }
        }
    }
    eprintln!(
        "{mode:?} {protocol:?} {}/{}: {} workloads, {} device configs, {} crash points, {} cases, \
         {:?}, {} failures, {:.2?}",
        disk.sector,
        disk.patch,
        report.workloads,
        report.device_configs,
        report.crash_points,
        report.cases,
        report.outcomes,
        report.failure_count,
        started.elapsed(),
    );
    report
}

fn assert_holds(report: &Report) {
    assert!(report.cases > 0, "matrix ran no cases");
    assert!(
        report.failure_count == 0,
        "{} of {} cases broke the invariant; first {}:\n{}",
        report.failure_count,
        report.cases,
        report.failures.len(),
        report.failures.join("\n")
    );
}

fn has_outcome(report: &Report, prefix: &str) -> bool {
    report.outcomes.keys().any(|key| key.starts_with(prefix))
}

fn assert_reaches_both_sides_of_a_commit(report: &Report) {
    assert!(report.outcomes.contains_key("InFlight") && report.outcomes.contains_key("LastAcked"));
    assert!(report.outcomes.contains_key("Blank"));
}

#[test]
fn honest_crash_at_every_prefix_mounts_newest_intact_commit() {
    let report = crash_matrix(Matrix::new(Mode::Honest, DISK_512));
    assert_holds(&report);
    assert_reaches_both_sides_of_a_commit(&report);
}

#[test]
fn sector_atomic_tear_with_4k_sectors_never_leaves_a_refused_disk() {
    let report = crash_matrix(Matrix::new(Mode::SectorAtomic, DISK_4K));
    assert_holds(&report);
    assert_reaches_both_sides_of_a_commit(&report);
}

/// As the 512-byte torn mode, on 4 KiB sectors: tears at the superblock's
/// fields and anywhere else in a write.
#[test]
fn torn_write_with_4k_sectors_never_mixes_generations() {
    let report = crash_matrix(Matrix::new(Mode::Torn, DISK_4K));
    assert_holds(&report);
    assert_only_refusal_is_an_interrupted_first_format(&report);
}

#[test]
fn failed_io_with_4k_sectors_mounts_newest_intact_commit() {
    let report = crash_matrix(Matrix::new(Mode::FailedIo, DISK_4K));
    assert_holds(&report);
    assert_reaches_both_sides_of_a_commit(&report);
}

/// An I/O error at any write or flush, then the store tries again on the
/// still-online device and the workload goes on; a power loss then cuts each
/// later operation in turn. The newest intact commit mounts, and never one
/// older than the last acknowledged.
#[test]
fn failed_io_then_retry_then_crash_at_every_later_operation() {
    let report = crash_matrix(Matrix::new(Mode::FailedIoRetry, DISK_512).seeds(1));
    assert_holds(&report);
    assert_reaches_both_sides_of_a_commit(&report);
}

#[test]
fn honest_crash_with_4k_sectors_mounts_newest_intact_commit() {
    let report = crash_matrix(Matrix::new(Mode::Honest, DISK_4K));
    assert_holds(&report);
    assert_reaches_both_sides_of_a_commit(&report);
}

/// The first `format` included: every crash leaves the disk blank or mountable.
#[test]
fn sector_atomic_tear_at_every_prefix_never_leaves_a_refused_disk() {
    let report = crash_matrix(Matrix::new(Mode::SectorAtomic, DISK_512));
    assert_holds(&report);
    assert_reaches_both_sides_of_a_commit(&report);
}

/// 4 KiB writes split at 512-byte boundaries: a superblock's meaningful bytes
/// are in its first 512, so a split superblock is the old or the new one, and
/// a split payload fails its checksum.
#[test]
fn split_4k_sectors_at_every_prefix_never_leave_a_refused_disk() {
    let report = crash_matrix(Matrix::new(Mode::Split, DISK_4K_SPLIT));
    assert_holds(&report);
    assert_reaches_both_sides_of_a_commit(&report);
}

/// Outside the sector-atomic contract: a sub-sector tear during the first
/// `format` can leave a disk refused as `InterruptedFormat`, and nothing else
/// is ever refused.
#[test]
fn torn_write_at_every_prefix_never_mixes_generations() {
    let report = crash_matrix(Matrix::new(Mode::Torn, DISK_512));
    assert_holds(&report);
    assert_only_refusal_is_an_interrupted_first_format(&report);
}

fn assert_only_refusal_is_an_interrupted_first_format(report: &Report) {
    assert!(report.outcomes.contains_key("InFlight") && report.outcomes.contains_key("LastAcked"));
    let refused = report
        .outcomes
        .keys()
        .filter(|key| key.starts_with("Refused"))
        .collect::<Vec<_>>();
    assert_eq!(refused, ["RefusedBeforeFormatAck(InterruptedFormat)"]);
}

/// An I/O error at any write or flush, the device online: the store reports
/// the failure, and whatever the failed operation left, the crash after it
/// mounts the newest intact commit.
#[test]
fn failed_io_at_every_operation_mounts_newest_intact_commit() {
    let report = crash_matrix(Matrix::new(Mode::FailedIo, DISK_512));
    assert_holds(&report);
    assert_reaches_both_sides_of_a_commit(&report);
}

#[test]
fn dropped_flush_at_every_prefix_never_mixes_generations() {
    let report = crash_matrix(Matrix::new(Mode::DroppedFlush, DISK_512));
    assert_holds(&report);
    assert!(report.outcomes.contains_key("RolledBack") || has_outcome(&report, "Refused("));
}

#[test]
fn bit_flip_at_every_prefix_never_mixes_generations() {
    let report = crash_matrix(Matrix::new(Mode::BitFlip, DISK_512));
    assert_holds(&report);
    assert!(report
        .outcomes
        .contains_key("RefusedBeforeFormatAck(SuperblocksInvalid)"));
}

/// A superblock needs a valid CRC-32C and a table inside its own slot's arena,
/// the table must match the CRC-32C the superblock gives it (bound to the
/// generation and the table's location), and each payload the CRC-32C in its
/// entry (bound to the object's id, epoch and location), so a misdirected
/// write can roll the mount back or fail it, but not mix generations.
#[test]
fn misdirected_write_at_every_prefix_never_mixes_generations() {
    let report = crash_matrix(Matrix::new(Mode::Misdirected, DISK_512));
    assert_holds(&report);
}

/// Seeds the negative controls run: enough to fail, few enough to stay quick.
const CONTROL_SEEDS: u64 = 4;

/// Negative control (#532): a commit that never issues its payload flush lets
/// an honest write-back cache persist the superblock ahead of the payload it
/// names. The matrix must catch it: the same seeds pass under v4 and fail
/// here, where a crash leaves the newest superblock intact over a payload that
/// is not.
#[test]
fn negative_control_omitting_the_payload_flush_fails_the_honest_matrix() {
    let honest = Matrix::new(Mode::Honest, DISK_512);
    assert_holds(&crash_matrix(honest.under(Protocol::V4, CONTROL_SEEDS)));

    let report = crash_matrix(honest.under(Protocol::OmitPayloadFlush, CONTROL_SEEDS));

    report.assert_fails_only_as(&[
        "honest device mounted generation N; newest intact superblock is generation Some(N)",
    ]);
}

/// Negative control (#532): a superblock written in place over the last
/// committed one, with no second slot to fall back to. Sector-atomic writes
/// keep that safe, so the honest matrix holds; a write that tears inside the
/// superblock destroys the only copy, and the torn matrix must fail.
#[test]
fn negative_control_torn_superblock_without_its_fallback_fails_the_torn_matrix() {
    let single_slot = |mode| {
        crash_matrix(
            Matrix::new(mode, DISK_512).under(Protocol::SingleSuperblockSlot, CONTROL_SEEDS),
        )
    };
    assert_holds(&single_slot(Mode::Honest));

    let report = single_slot(Mode::Torn);

    report.assert_fails_only_as(&[
        "honest device mounted Corrupt(ChecksumMismatch), older than acknowledged generation \
         Some(N)",
    ]);
}

#[test]
fn generator_is_deterministic_per_seed() {
    let first = generate_workload(&mut Rng(FIRST_SEED), 512);
    let second = generate_workload(&mut Rng(FIRST_SEED), 512);
    let shape = |workload: &Workload| {
        workload
            .commits
            .iter()
            .flatten()
            .map(|mutation| match mutation {
                Mutation::Write { id, data, .. } => (*id, Some(data.clone())),
                Mutation::Delete { id } => (*id, None),
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(shape(&first), shape(&second));
    assert_ne!(
        shape(&first),
        shape(&generate_workload(&mut Rng(FIRST_SEED + 1), 512))
    );
}

/// The crash matrix only covers deletes if the workloads hold them, including a delete and a
/// create of the same name in one commit.
#[test]
fn workloads_delete_and_reuse_names() {
    let mut deletes = 0;
    let mut same_commit_name_reuse = 0;
    for seed in FIRST_SEED..FIRST_SEED + DISK_512.seeds {
        let workload = generate_workload(&mut Rng(seed), 512);
        let mut names: BTreeMap<u64, String> = BTreeMap::new();
        for commit in &workload.commits {
            let mut deleted_here = Vec::new();
            for mutation in commit {
                match mutation {
                    Mutation::Delete { id } => {
                        deletes += 1;
                        deleted_here.push(names[id].clone());
                    }
                    Mutation::Write { id, name, .. } => {
                        if !names.contains_key(id) && deleted_here.contains(name) {
                            same_commit_name_reuse += 1;
                        }
                        names.insert(*id, name.clone());
                    }
                }
            }
        }
    }
    assert!(deletes >= DISK_512.seeds, "only {deletes} deletes");
    assert!(
        same_commit_name_reuse > 0,
        "no commit reuses a deleted name"
    );
}

#[test]
fn full_payload_blocks_share_one_byte_sum() {
    for sector in [512, 4096] {
        let mut rng = Rng(FIRST_SEED);
        let payloads = (0..16)
            .map(|_| payload(&mut rng, sector))
            .collect::<Vec<_>>();
        let sums = payloads
            .iter()
            .flat_map(|data| data.chunks_exact(sector))
            .map(|block| block.iter().map(|byte| u32::from(*byte)).sum::<u32>())
            .collect::<Vec<_>>();
        assert!(sums.len() > 1);
        assert!(sums.windows(2).all(|pair| pair[0] == pair[1]));
    }
}

/// The protocol wrapper leaves v4 alone, and each mutation does what its
/// control claims: one flush fewer per commit, or every superblock in slot 0.
#[test]
fn protocol_mutations_change_only_what_they_name() {
    let ops = |protocol| {
        let device = FaultDevice::new(geometry(DISK_512), FaultConfig::default());
        let mut store = ObjectStore::format(under(protocol, device.clone())).unwrap();
        store.write_object(1, "a", &[7; 700]).unwrap();
        store.commit().unwrap();
        store.write_object(1, "a", &[8; 300]).unwrap();
        store.commit().unwrap();
        device
            .log()
            .into_iter()
            .map(|op| match op.kind {
                OpKind::Write { lba, .. } => Some(lba),
                OpKind::Flush => None,
            })
            .collect::<Vec<_>>()
    };
    let v4 = ops(Protocol::V4);
    let superblock = |lba: &Option<u64>| matches!(lba, Some(lba) if *lba < SUPERBLOCK_SLOTS);
    assert_eq!(
        v4.iter().filter(|op| superblock(op)).collect::<Vec<_>>(),
        [&Some(0), &Some(1), &Some(1), &Some(0)]
    );
    assert_eq!(v4.iter().filter(|op| op.is_none()).count(), 5);

    let omitted = ops(Protocol::OmitPayloadFlush);
    assert_eq!(omitted.iter().filter(|op| op.is_none()).count(), 3);
    assert_eq!(
        omitted.iter().filter(|op| op.is_some()).collect::<Vec<_>>(),
        v4.iter().filter(|op| op.is_some()).collect::<Vec<_>>()
    );

    let single = ops(Protocol::SingleSuperblockSlot);
    assert_eq!(single.len(), v4.len());
    assert!(single
        .iter()
        .filter(|op| superblock(op))
        .all(|op| *op == Some(0)));
}
