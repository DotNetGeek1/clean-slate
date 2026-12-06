//! SlateFS mirrored selectors (#541, owner ruling on #664): what mount decides from the
//! four selector copies, the three-flush publication, degraded redundancy and its
//! restoration, the interrupted publication a read-write mount completes, and
//! administrative recovery. `store/src/slatefs/banks.rs` holds the rule and its table;
//! every row is tested here. The one invariant every test holds: a normal mount never
//! returns a generation older than the last acknowledged one.

mod slatefs_testkit;

use std::cell::Cell;
use std::collections::BTreeMap;
use std::rc::Rc;

use clean_slate_block::fault_device::{FaultConfig, FaultDevice, OpKind, OpRef, PowerLoss};
use clean_slate_block::{BlockDevice, BlockGeometry, BlockIoError, BlockTransportError};
use clean_slate_store::slatefs::{
    crc32c, encode_node, free_range_key, free_range_value, Committed, CopyFinding, Corruption,
    MountMode, MountOptions, NodeBody, Record, RecoveryInspection, Selector, SlateError, TreeId,
    Volume, SELECTOR_CRC_OFFSET,
};
use slatefs_testkit::{
    check_scrub, format_device, read_model, read_trees, run_step, Disk, Model, Op, Step,
};

const DISK_512: Disk = Disk::new(512, 512, 256);
const DISK_4K: Disk = Disk::new(4096, 4096, 256);

fn mount(device: &FaultDevice) -> Result<Volume<FaultDevice>, SlateError> {
    Volume::mount(device.clone(), MountOptions::default()).map_err(|failure| failure.error)
}

fn read_only(device: &FaultDevice) -> Result<Volume<FaultDevice>, SlateError> {
    Volume::mount(device.clone(), MountOptions { read_only: true }).map_err(|failure| failure.error)
}

fn read_sector(device: &mut FaultDevice, disk: &Disk, lba: u64) -> Vec<u8> {
    let mut bytes = vec![0u8; disk.sector as usize];
    device.read_blocks(lba, 1, &mut bytes).unwrap();
    bytes
}

fn write_sector(device: &mut FaultDevice, lba: u64, bytes: &[u8]) {
    device.write_blocks(lba, 1, bytes).unwrap();
    device.flush().unwrap();
}

/// A volume formatted (generations 0 and 1) and then committed `commits` times, with the
/// model and the copy-0 selector sector of every generation.
struct Built {
    device: FaultDevice,
    models: BTreeMap<u64, Model>,
    sectors: BTreeMap<u64, Vec<u8>>,
}

fn build(disk: &Disk, commits: u64) -> Built {
    let mut device = disk.device(FaultConfig::default());
    format_device(&mut device, disk).unwrap();
    let mut built = Built {
        device: device.clone(),
        models: BTreeMap::from([(0, Model::genesis()), (1, Model::genesis())]),
        sectors: BTreeMap::new(),
    };
    for generation in [0, 1] {
        let sector = read_sector(&mut device, disk, disk.selector_lba(generation % 2, 0));
        built.sectors.insert(generation, sector);
    }
    let mut volume = mount(&device).unwrap();
    let mut model = Model::genesis();
    for commit in 0..commits {
        let ops = vec![
            Op::WriteExtent {
                dataset: 1,
                object: commit,
                index: 0,
            },
            Op::Secure {
                key: commit,
                len: 20,
            },
        ];
        run_step(&mut volume, &Step::Commit(ops), &mut model).unwrap();
        let generation = volume.generation();
        built.models.insert(generation, model.clone());
        let sector = read_sector(&mut device, disk, disk.selector_lba(generation % 2, 0));
        built.sectors.insert(generation, sector);
    }
    assert_eq!(volume.generation(), 1 + commits);
    built
}

impl Built {
    fn image(&self) -> FaultDevice {
        FaultDevice::from_image(DISK_512.geometry(), &self.device.durable_image())
    }

    fn image_on(&self, disk: &Disk) -> FaultDevice {
        FaultDevice::from_image(disk.geometry(), &self.device.durable_image())
    }
}

/// What a copy is made to hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Put {
    /// Left as it is.
    Keep,
    /// The whole sector zeroed.
    Zero,
    /// The magic overwritten.
    NoMagic,
    /// One header bit flipped (its CRC-32C fails).
    Flip,
    /// The valid selector of generation `g` (it must belong to this copy's slot), with
    /// this copy's number.
    Generation(u64),
}

/// Applies `put[slot][copy]` to the four copies.
fn shape(built: &Built, disk: &Disk, device: &mut FaultDevice, put: [[Put; 2]; 2]) {
    for slot in 0..2u64 {
        for copy in 0..2u64 {
            let lba = disk.selector_lba(slot, copy);
            let mut bytes = read_sector(device, disk, lba);
            match put[slot as usize][copy as usize] {
                Put::Keep => continue,
                Put::Zero => bytes.fill(0),
                Put::NoMagic => bytes[..8].copy_from_slice(b"NOTSLATE"),
                Put::Flip => bytes[44] ^= 0x01,
                Put::Generation(generation) => {
                    assert_eq!(generation % 2, slot);
                    bytes = built.sectors[&generation].clone();
                    bytes[49] = copy as u8;
                    bytes[SELECTOR_CRC_OFFSET..SELECTOR_CRC_OFFSET + 4].fill(0);
                    let crc = crc32c(&bytes);
                    bytes[SELECTOR_CRC_OFFSET..SELECTOR_CRC_OFFSET + 4]
                        .copy_from_slice(&crc.to_le_bytes());
                }
            }
            write_sector(device, lba, &bytes);
        }
    }
}

/// One row of the table: the four copies, the generation mounted (or the refusal) and the
/// degraded copies reported.
type Row = ([[Put; 2]; 2], Result<u64, SlateError>, Vec<(usize, usize)>);

/// The table in `banks.rs`, row by row, on a volume whose newest acknowledged generation is
/// 4 (slot 0) over 3 (slot 1). Each damaged copy is tried zeroed, without its magic and
/// with a failed CRC-32C: the result never depends on which.
#[test]
fn every_row_of_the_four_copy_table() {
    let disk = DISK_512;
    let built = build(&disk, 3);
    use Put::{Generation as G, Keep as K};
    for damaged in [Put::Zero, Put::NoMagic, Put::Flip] {
        let d = damaged;
        // (copies, expected generation or refusal, fully redundant, degraded copies)
        let rows: Vec<Row> = vec![
            ([[K, K], [K, K]], Ok(4), vec![]),
            ([[K, d], [K, K]], Ok(4), vec![(0, 1)]),
            ([[d, K], [K, K]], Ok(4), vec![(0, 0)]),
            ([[K, K], [K, d]], Ok(4), vec![(1, 1)]),
            ([[K, d], [d, K]], Ok(4), vec![(0, 1), (1, 0)]),
            // Left by an earlier interrupted publication: the other slot holds a stale
            // generation in one copy.
            ([[K, K], [G(1), K]], Ok(4), vec![(1, 0)]),
            ([[K, K], [G(1), d]], Ok(4), vec![(1, 0), (1, 1)]),
            // Fails closed: a slot with no valid copy.
            (
                [[K, K], [d, d]],
                Err(SlateError::LatestStateNotEstablished),
                vec![],
            ),
            (
                [[d, d], [K, K]],
                Err(SlateError::LatestStateNotEstablished),
                vec![],
            ),
            (
                [[K, d], [d, d]],
                Err(SlateError::LatestStateNotEstablished),
                vec![],
            ),
            (
                [[d, d], [d, d]],
                Err(SlateError::Corrupt(Corruption::NoValidSelector)),
                vec![],
            ),
        ];
        for (put, expected, degraded) in rows {
            let mut device = built.image();
            shape(&built, &disk, &mut device, put);
            let result = read_only(&device);
            match (&expected, result) {
                (Ok(generation), Ok(mut volume)) => {
                    assert_eq!(volume.generation(), *generation, "{put:?}");
                    let report = *volume.mount_report();
                    assert_eq!(report.is_fully_redundant(), degraded.is_empty(), "{put:?}");
                    assert_eq!(
                        report.degraded_copies().collect::<Vec<_>>(),
                        degraded,
                        "{put:?}"
                    );
                    assert_eq!(read_model(&mut volume).unwrap(), built.models[generation]);
                }
                (Err(error), Err(found)) => assert_eq!(found, *error, "{put:?}"),
                (expected, found) => panic!("{put:?}: expected {expected:?}, found {found:?}"),
            }
        }
    }
    // The newest slot holding the newest generation in one copy and an older one in the
    // other is an interrupted publication: it mounts that generation (unacknowledged), and
    // a read-write mount completes it.
    let mut device = built.image();
    shape(&built, &disk, &mut device, [[K, G(2)], [K, K]]);
    let volume = read_only(&device).unwrap();
    assert_eq!(volume.generation(), 4);
    assert!(volume.mount_report().interrupted_publication());
    assert_eq!(
        volume.mount_report().copies[0],
        [CopyFinding::Current, CopyFinding::Stale { generation: 2 }]
    );
}

/// The owner's acceptance items: destroy each copy's magic, or zero its whole sector, one
/// at a time and in every pair, at genesis, after one commit and in steady state. Nothing
/// mounts behind the last acknowledged generation, nothing damaged is reported healthy, and
/// a slot that loses both copies refuses.
#[test]
fn destroying_any_one_or_two_copies_follows_the_table() {
    let disk = DISK_512;
    let copies: Vec<(u64, u64)> = (0..2).flat_map(|s| (0..2).map(move |c| (s, c))).collect();
    let mut subsets: Vec<Vec<(u64, u64)>> = copies.iter().map(|copy| vec![*copy]).collect();
    for a in 0..4 {
        for b in a + 1..4 {
            subsets.push(vec![copies[a], copies[b]]);
        }
    }
    for commits in [0, 1, 3] {
        let built = build(&disk, commits);
        let newest = 1 + commits;
        for kind in [Put::NoMagic, Put::Zero] {
            for subset in &subsets {
                let mut put = [[Put::Keep; 2]; 2];
                for (slot, copy) in subset {
                    put[*slot as usize][*copy as usize] = kind;
                }
                let mut device = built.image();
                shape(&built, &disk, &mut device, put);
                let slot_lost =
                    (0..2).any(|slot| subset.iter().filter(|(s, _)| *s == slot).count() == 2);
                for result in [read_only(&device), mount(&device)] {
                    match result {
                        Ok(volume) => {
                            assert!(!slot_lost, "{commits} {kind:?} {subset:?}");
                            // What mount established; a read-write mount then restores
                            // redundancy by publishing one or two empty generations.
                            assert_eq!(volume.mount_report().generation, newest);
                            if volume.mode() == MountMode::ReadWrite {
                                assert!(volume.selector_report().is_fully_redundant());
                                assert!((newest + 1..=newest + 2).contains(&volume.generation()));
                            } else {
                                assert_eq!(volume.generation(), newest);
                            }
                            let report = volume.mount_report();
                            assert!(!report.is_fully_redundant());
                            let mut degraded: Vec<(usize, usize)> = subset
                                .iter()
                                .map(|(s, c)| (*s as usize, *c as usize))
                                .collect();
                            degraded.sort_unstable();
                            assert_eq!(report.degraded_copies().collect::<Vec<_>>(), degraded);
                        }
                        Err(error) => {
                            assert!(slot_lost, "{commits} {kind:?} {subset:?}: {error:?}");
                            assert_eq!(error, SlateError::LatestStateNotEstablished);
                        }
                    }
                }
            }
        }
    }
}

/// One copy corrupted after an acknowledged commit: the generation mounts from its mirror,
/// and the read-write mount restores full redundancy before it returns (one empty
/// generation when the damage is in the previous slot, two when it is in the newest),
/// writing a damaged copy's location first. A read-only mount writes nothing and stays
/// degraded.
#[test]
fn a_damaged_copy_mounts_degraded_and_the_read_write_mount_restores_redundancy() {
    for disk in [DISK_512, DISK_4K] {
        let built = build(&disk, 3);
        for (slot, copy) in [(0u64, 0u64), (0, 1), (1, 0), (1, 1)] {
            let mut device = built.image_on(&disk);
            let mut put = [[Put::Keep; 2]; 2];
            put[slot as usize][copy as usize] = Put::Flip;
            shape(&built, &disk, &mut device, put);
            let device = FaultDevice::from_image(disk.geometry(), &device.durable_image());
            let viewed = read_only(&device).unwrap();
            assert!(!viewed.selector_report().is_fully_redundant());
            assert_eq!(device.write_count(), 0);
            drop(viewed);
            let mut volume = mount(&device).unwrap();
            assert_eq!(volume.mount_report().generation, 4);
            assert!(!volume.mount_report().is_fully_redundant());
            assert!(volume.selector_report().is_fully_redundant());
            assert_eq!(volume.redundancy_restore_error(), None);
            let published = volume.generation() - 4;
            assert_eq!(published, if slot == 0 { 2 } else { 1 }, "slot {slot}");
            assert_eq!(volume.restore_redundancy().unwrap(), 0);
            // The first selector write into the damaged slot went to the damaged copy.
            let selector_writes: Vec<u64> = device
                .log()
                .iter()
                .filter_map(|op| match op.kind {
                    OpKind::Write { lba, .. } if lba < 4 * u64::from(4096 / disk.sector) => {
                        Some(lba)
                    }
                    _ => None,
                })
                .collect();
            let into_damaged = if slot == 0 { 2 } else { 0 };
            assert_eq!(
                selector_writes[into_damaged],
                disk.selector_lba(slot, copy),
                "{selector_writes:?}"
            );
            let mut again = mount(&device).unwrap();
            assert!(again.mount_report().is_fully_redundant());
            assert_eq!(again.generation(), 4 + published);
            assert_eq!(read_model(&mut again).unwrap(), built.models[&4]);
            check_scrub(&mut again).unwrap();
        }
    }
}

/// A power loss after the publication's second flush and before its third leaves the new
/// generation in one copy and the old in the other. Every mount takes the new generation,
/// deterministically; a read-only mount writes nothing; a read-write mount completes the
/// publication (one selector write and a flush) before it returns.
#[test]
fn an_interrupted_publication_is_completed_only_by_a_read_write_mount() {
    let disk = DISK_512;
    let built = build(&disk, 3);
    // Find the operation that writes the second copy of generation 5.
    let probe = built.image();
    let mut volume = mount(&probe).unwrap();
    let start = probe.log().len();
    volume.reclaim().unwrap();
    let second_copy = probe.log()[start..]
        .iter()
        .rposition(|op| matches!(op.kind, OpKind::Write { .. }))
        .unwrap();
    let crashed = FaultDevice::from_image_with(
        disk.geometry(),
        &built.device.durable_image(),
        FaultConfig {
            power_loss: Some(PowerLoss {
                at: OpRef::Op(start + second_copy),
                completes: false,
            }),
            ..FaultConfig::default()
        },
    );
    // Replays the same mount and commit on the crashing device: the mount's own flush is
    // operation 0, so the operation indices line up with the probe's.
    let mut volume = mount(&crashed).unwrap();
    assert!(volume.reclaim().is_err());
    let after = crashed.rebooted(&[]);
    for _ in 0..2 {
        let volume = read_only(&after).unwrap();
        assert_eq!(volume.generation(), 5);
        assert!(volume.mount_report().interrupted_publication());
    }
    assert_eq!(after.write_count(), 0);
    assert_eq!(after.flush_count(), 0);
    let volume = mount(&after).unwrap();
    assert_eq!(volume.generation(), 5);
    assert!(volume.mount_report().interrupted_publication());
    assert!(volume.selector_report().is_fully_redundant());
    // The mount's flush, then the missing copy and its flush: full, nothing to restore.
    assert_eq!(after.write_count(), 1);
    assert_eq!(after.flush_count(), 2);
    let again = mount(&after).unwrap();
    assert!(again.mount_report().is_fully_redundant());
}

/// Counts the reads of selector sectors and passes everything through.
struct CountingReads {
    inner: FaultDevice,
    below: u64,
    reads: Rc<Cell<usize>>,
}

impl BlockDevice for CountingReads {
    fn geometry(&self) -> BlockGeometry {
        self.inner.geometry()
    }

    fn read_blocks(
        &mut self,
        lba: u64,
        blocks: u32,
        buffer: &mut [u8],
    ) -> Result<(), BlockIoError> {
        if lba < self.below {
            self.reads.set(self.reads.get() + blocks as usize);
        }
        self.inner.read_blocks(lba, blocks, buffer)
    }

    fn write_blocks(&mut self, lba: u64, blocks: u32, buffer: &[u8]) -> Result<(), BlockIoError> {
        self.inner.write_blocks(lba, blocks, buffer)
    }

    fn flush(&mut self) -> Result<(), BlockIoError> {
        self.inner.flush()
    }
}

/// Pins the protocol's cost so a change in flush count cannot slip in unnoticed: a
/// published generation costs exactly three flushes, two selector writes and six selector
/// sector reads (both copies before each write and once more to see both hold the new
/// generation); an unchanged commit nothing.
#[test]
fn the_commit_protocol_costs_three_flushes_and_two_selector_writes() {
    for disk in [DISK_512, DISK_4K] {
        let built = build(&disk, 1);
        let device = built.image_on(&disk);
        let selector_lbas = 4 * u64::from(4096 / disk.sector);
        let reads = Rc::new(Cell::new(0));
        let mut volume = Volume::mount(
            CountingReads {
                inner: device.clone(),
                below: selector_lbas,
                reads: reads.clone(),
            },
            MountOptions::default(),
        )
        .unwrap();
        for step in [
            Step::Commit(vec![Op::Secure { key: 99, len: 9 }]),
            Step::Reclaim,
        ] {
            let before = device.log().len();
            reads.set(0);
            let committed = run_step(&mut volume, &step, &mut Model::genesis()).unwrap();
            assert!(matches!(committed, Committed::Published { .. }));
            assert_eq!(reads.get(), 6, "{step:?}");
            let ops = &device.log()[before..];
            let flushes = ops.iter().filter(|op| op.kind == OpKind::Flush).count();
            let selector_writes = ops
                .iter()
                .filter(|op| matches!(op.kind, OpKind::Write { lba, .. } if lba < selector_lbas))
                .count();
            assert_eq!((flushes, selector_writes), (3, 2), "{step:?}");
        }
        let before = device.log().len();
        assert!(matches!(
            volume.commit(|_| Ok(())),
            Ok(Committed::Unchanged { .. })
        ));
        assert_eq!(device.log().len(), before);
    }
}

/// Administrative recovery: a separate entry point, read-only, that opens the newest
/// generation it can establish when normal mount refuses, and says what it could not.
#[test]
fn administrative_recovery_opens_read_only_and_reports_what_it_could_not_establish() {
    let disk = DISK_512;
    let built = build(&disk, 3);
    // Both copies of generation 4 destroyed: normal mount fails closed.
    let mut device = built.image();
    shape(
        &built,
        &disk,
        &mut device,
        [[Put::NoMagic, Put::Zero], [Put::Keep, Put::Keep]],
    );
    let device = FaultDevice::from_image(disk.geometry(), &device.durable_image());
    assert_eq!(
        mount(&device).map(|_| ()),
        Err(SlateError::LatestStateNotEstablished)
    );
    let mut inspection = RecoveryInspection::open_for_recovery(device.clone()).unwrap();
    let report = inspection.report().clone();
    assert_eq!(
        report.normal_mount,
        Some(SlateError::LatestStateNotEstablished)
    );
    assert_eq!(report.claimed, [[None, None], [Some(3), Some(3)]]);
    assert_eq!(report.generation, 3);
    assert!(report.skipped.is_empty());
    let directory = inspection.directory().unwrap();
    let security = inspection.security().unwrap();
    let read = read_trees(directory, security, &mut inspection.reader().unwrap()).unwrap();
    assert_eq!(read, built.models[&3]);
    assert!(inspection.scrub().unwrap().is_clean());
    use clean_slate_store::slatefs::PageStore;
    assert_eq!(
        inspection.reader().unwrap().write_page(100, &[0u8; 4096]),
        Err(SlateError::Unsupported)
    );
    let device = inspection.into_device();
    assert_eq!((device.write_count(), device.flush_count()), (0, 0));

    // A damaged root of the newest generation: normal mount refuses, recovery skips that
    // generation, says why, and opens the one before.
    let mut device = built.image();
    let volume = read_only(&device).unwrap();
    let root = volume.roots().security.page;
    drop(volume);
    let lba = root * 8;
    let mut bytes = read_sector(&mut device, &disk, lba);
    bytes[100] ^= 0x40;
    write_sector(&mut device, lba, &bytes);
    let device = FaultDevice::from_image(disk.geometry(), &device.durable_image());
    let refusal = mount(&device).map(|_| ()).unwrap_err();
    let inspection = RecoveryInspection::open_for_recovery(device).unwrap();
    assert_eq!(inspection.generation(), 3);
    assert_eq!(inspection.report().skipped, vec![(4, refusal)]);
    assert_eq!(inspection.report().normal_mount, Some(refusal));

    // On a healthy volume it opens what normal mount would.
    let inspection = RecoveryInspection::open_for_recovery(built.image()).unwrap();
    assert_eq!(inspection.generation(), 4);
    assert_eq!(inspection.report().normal_mount, None);
}

/// Corrupts one sector after the device's `after`-th flush (counted from its creation),
/// writing and flushing the damage through the inner device: corruption of a selector copy
/// that was written and flushed but not yet acknowledged.
struct CorruptAfterFlush {
    inner: FaultDevice,
    flushes: usize,
    after: usize,
    lba: u64,
}

impl BlockDevice for CorruptAfterFlush {
    fn geometry(&self) -> BlockGeometry {
        self.inner.geometry()
    }

    fn read_blocks(
        &mut self,
        lba: u64,
        blocks: u32,
        buffer: &mut [u8],
    ) -> Result<(), BlockIoError> {
        self.inner.read_blocks(lba, blocks, buffer)
    }

    fn write_blocks(&mut self, lba: u64, blocks: u32, buffer: &[u8]) -> Result<(), BlockIoError> {
        self.inner.write_blocks(lba, blocks, buffer)
    }

    fn flush(&mut self) -> Result<(), BlockIoError> {
        self.inner.flush()?;
        self.flushes += 1;
        if self.flushes == self.after {
            let garbage = vec![0x5Au8; self.inner.sector_bytes()];
            self.inner.write_blocks(self.lba, 1, &garbage)?;
            self.inner.flush()?;
        }
        Ok(())
    }
}

/// O2: the publication's first copy is durable at the new generation, then corrupted
/// before the second is written. The publication reads the slot before its next write,
/// sees the first copy is no longer valid, and rewrites it (and flushes) before it touches
/// the copy still holding the older valid selector. A crash at any point of that, with
/// any of its writes torn, mounts the acknowledged generation or the new one; never a
/// refusal, never older.
#[test]
fn a_first_copy_corrupted_after_its_flush_is_rewritten_before_the_other_is_touched() {
    let disk = DISK_512;
    let built = build(&disk, 3);
    // Generation 5 goes to slot 1; its copy 0 is written first (both copies valid).
    let target = disk.selector_lba(1, 0);
    // The mount's flush is the first; the commit's pages flush the second; the first
    // selector copy's flush the third.
    let run = |config: FaultConfig| -> (FaultDevice, Result<(), SlateError>) {
        let inner =
            FaultDevice::from_image_with(disk.geometry(), &built.device.durable_image(), config);
        let wrapped = CorruptAfterFlush {
            inner: inner.clone(),
            flushes: 0,
            after: 3,
            lba: target,
        };
        let Ok(mut volume) = Volume::mount(wrapped, MountOptions::default()) else {
            return (inner, Err(SlateError::Poisoned));
        };
        let result = run_step(
            &mut volume,
            &Step::Commit(vec![Op::Secure { key: 500, len: 5 }]),
            &mut built.models[&4].clone(),
        )
        .map(|_| ());
        (inner, result)
    };
    let (clean, result) = run(FaultConfig::default());
    result.unwrap();
    // Three selector writes: copy 0, copy 0 again after its corruption, then copy 1.
    let selector_writes: Vec<u64> = clean
        .log()
        .iter()
        .filter_map(|op| match op.kind {
            OpKind::Write { lba, .. } if lba < 32 => Some(lba),
            _ => None,
        })
        .collect();
    assert_eq!(
        selector_writes,
        [target, target, target, disk.selector_lba(1, 1)]
    );
    let after = clean.rebooted(&[]);
    let volume = read_only(&after).unwrap();
    assert_eq!(volume.generation(), 5);
    assert!(volume.mount_report().is_fully_redundant());

    let ops = clean.log().len();
    let mut rng = clean_slate_block::fault_device::SplitMix64(0x0201);
    for crash in 1..=ops {
        let (device, _) = run(FaultConfig {
            power_loss: Some(PowerLoss {
                at: OpRef::Op(crash),
                completes: false,
            }),
            ..FaultConfig::default()
        });
        let pending = device.pending();
        let mut plans = vec![Vec::new()];
        plans.push(
            (0..pending.len())
                .map(clean_slate_block::fault_device::CrashStep::Persist)
                .collect(),
        );
        plans.extend(clean_slate_block::fault_device::multi_tear_plans(
            &pending, 3, &mut rng,
        ));
        for plan in plans {
            let after = device.rebooted(&plan);
            let volume = mount(&after).unwrap_or_else(|error| {
                panic!("crash at op {crash}, plan {plan:?}: refused {error:?}")
            });
            let found = volume.mount_report().generation;
            assert!(
                (4..=5).contains(&found),
                "crash at op {crash}: mounted {found}"
            );
        }
    }
}

/// O1: degraded redundancy is not left for someone to notice. The newest slot's second
/// copy is damaged (as a torn final write leaves it); a read-write mount restores full
/// redundancy at once; a later acknowledged commit and then one corruption of a copy of
/// the other slot still mount the newest generation, never a refusal.
#[test]
fn a_read_write_mount_restores_redundancy_so_a_later_single_corruption_still_mounts() {
    let disk = DISK_512;
    let built = build(&disk, 3);
    let mut device = built.image();
    shape(
        &built,
        &disk,
        &mut device,
        [[Put::Keep, Put::Flip], [Put::Keep, Put::Keep]],
    );
    let device = FaultDevice::from_image(disk.geometry(), &device.durable_image());
    let mut volume = mount(&device).unwrap();
    assert_eq!(volume.mount_report().generation, 4);
    assert!(volume.selector_report().is_fully_redundant());
    let mut model = built.models[&4].clone();
    run_step(
        &mut volume,
        &Step::Commit(vec![Op::Secure { key: 700, len: 7 }]),
        &mut model,
    )
    .unwrap();
    let acknowledged = volume.generation();
    drop(volume);
    // One corruption of a copy of the slot that does not hold the acknowledged generation.
    let older = 1 - acknowledged % 2;
    let mut raw = device.clone();
    write_sector(&mut raw, disk.selector_lba(older, 0), &vec![0u8; 512]);
    let mut volume = mount(&device).unwrap();
    assert_eq!(volume.mount_report().generation, acknowledged);
    assert!(volume.selector_report().is_fully_redundant());
    assert_eq!(read_model(&mut volume).unwrap(), model);
}

/// A read-write mount that cannot restore redundancy does not pretend. Refused before any
/// write (no room for the empty commit): it is mounted at its established generation,
/// degraded, with the reason. Failing once it has written (an I/O error): the mount fails
/// and hands the device back, and a later mount restores redundancy.
#[test]
fn a_mount_that_cannot_restore_redundancy_says_so() {
    let disk = DISK_512;
    // A fresh volume whose free tree holds only ten pages: too few for a commit's pool.
    let built = build(&disk, 0);
    let mut device = built.image();
    let (bytes, free) = encode_node(
        TreeId::Free,
        0,
        6,
        0,
        0,
        &NodeBody::Leaf(vec![Record {
            key: free_range_key(100).to_vec(),
            value: free_range_value(10).to_vec(),
        }]),
    )
    .unwrap();
    device.write_blocks(6 * 8, 8, &bytes).unwrap();
    for slot in 0..2u64 {
        for copy in 0..2u64 {
            let lba = disk.selector_lba(slot, copy);
            let sector = read_sector(&mut device, &disk, lba);
            let mut selector = Selector::decode_copy(&sector, slot as u8, copy as u8).unwrap();
            selector.free_root = free;
            write_sector(&mut device, lba, &selector.encode_copy(copy as u8).unwrap());
        }
    }
    shape(
        &built,
        &disk,
        &mut device,
        [[Put::Keep, Put::Zero], [Put::Keep, Put::Keep]],
    );
    let device = FaultDevice::from_image(disk.geometry(), &device.durable_image());
    let volume = mount(&device).unwrap();
    assert_eq!(volume.generation(), 1);
    assert_eq!(volume.redundancy_restore_error(), Some(SlateError::NoSpace));
    assert!(!volume.selector_report().is_fully_redundant());
    assert!(!volume.is_poisoned());
    assert_eq!(device.write_count(), 0);

    // A write error during the restore fails the mount and hands the device back.
    let built = build(&disk, 3);
    let mut damaged = built.image();
    shape(
        &built,
        &disk,
        &mut damaged,
        [[Put::Keep, Put::Flip], [Put::Keep, Put::Keep]],
    );
    let image = damaged.durable_image();
    let failing = FaultDevice::from_image_with(
        disk.geometry(),
        &image,
        FaultConfig {
            failed_writes: vec![clean_slate_block::fault_device::FailedWrite {
                write: 0,
                landed: false,
                error: BlockIoError::Transport(BlockTransportError::DeviceFault),
            }],
            ..FaultConfig::default()
        },
    );
    let failure = Volume::mount(failing, MountOptions::default()).unwrap_err();
    assert!(
        matches!(failure.error, SlateError::Io(_)),
        "{:?}",
        failure.error
    );
    let mut volume = Volume::mount(failure.device, MountOptions::default()).unwrap();
    assert_eq!(volume.mount_report().generation, 4);
    assert!(volume.selector_report().is_fully_redundant());
    assert_eq!(read_model(&mut volume).unwrap(), built.models[&4]);
}

/// Administrative recovery reads every copy it can: a copy of an unknown format version
/// (which refuses a normal mount outright) is reported, not fatal; copies that disagree on
/// the volume are reported; and the report says plainly when what is opened may be older
/// than the last acknowledged generation.
#[test]
fn administrative_recovery_reports_every_copy_it_can_read() {
    let disk = DISK_512;
    let built = build(&disk, 3);
    let mut device = built.image();
    // An unknown format version in copy 1 of the newest slot.
    let lba = disk.selector_lba(0, 1);
    let mut bytes = read_sector(&mut device, &disk, lba);
    bytes[8..10].copy_from_slice(&2u16.to_le_bytes());
    bytes[SELECTOR_CRC_OFFSET..SELECTOR_CRC_OFFSET + 4].fill(0);
    let crc = crc32c(&bytes);
    bytes[SELECTOR_CRC_OFFSET..SELECTOR_CRC_OFFSET + 4].copy_from_slice(&crc.to_le_bytes());
    write_sector(&mut device, lba, &bytes);
    // And copy 1 of the older slot names another volume.
    let lba = disk.selector_lba(1, 1);
    let sector = read_sector(&mut device, &disk, lba);
    let mut other = Selector::decode_copy(&sector, 1, 1).unwrap();
    other.volume_uuid[3] ^= 0xFF;
    write_sector(&mut device, lba, &other.encode_copy(1).unwrap());
    let device = FaultDevice::from_image(disk.geometry(), &device.durable_image());
    let refusal = SlateError::Corrupt(Corruption::UnsupportedVersion(2));
    assert_eq!(mount(&device).map(|_| ()), Err(refusal));
    let inspection = RecoveryInspection::open_for_recovery(device).unwrap();
    let report = inspection.report();
    assert_eq!(report.unreadable, vec![(0, 1, refusal)]);
    assert_eq!(report.claimed, [[Some(4), None], [Some(3), Some(3)]]);
    assert_eq!(report.generation, 4);
    assert_eq!(report.disagreeing, vec![(1, 1)]);
    assert_eq!(report.normal_mount, Some(refusal));
    assert!(report.may_be_older_than_acknowledged);

    let healthy = RecoveryInspection::open_for_recovery(built.image()).unwrap();
    assert!(!healthy.report().may_be_older_than_acknowledged);
    assert!(healthy.report().unreadable.is_empty() && healthy.report().disagreeing.is_empty());
}
