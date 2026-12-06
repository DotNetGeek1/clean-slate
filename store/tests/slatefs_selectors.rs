//! SlateFS mirrored selectors (#541, owner ruling on #664): what mount decides from the
//! four selector copies, the three-flush publication, degraded redundancy and its
//! restoration, the interrupted publication a read-write mount completes, and
//! administrative recovery. `store/src/slatefs/banks.rs` holds the rule and its table;
//! every row is tested here. The one invariant every test holds: a normal mount never
//! returns a generation older than the last acknowledged one.

mod slatefs_testkit;

use std::collections::BTreeMap;

use clean_slate_block::fault_device::{FaultConfig, FaultDevice, OpKind, OpRef, PowerLoss};
use clean_slate_block::BlockDevice;
use clean_slate_store::slatefs::{
    crc32c, Committed, CopyFinding, Corruption, MountOptions, RecoveryInspection, SlateError,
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
                            assert_eq!(volume.generation(), newest);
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
/// degraded, and publishing restores full redundancy (one generation when the damage is in
/// the previous slot, two when it is in the newest). The commit into a slot with a damaged
/// copy writes that copy's location first.
#[test]
fn a_damaged_copy_mounts_degraded_and_publishing_restores_redundancy() {
    for disk in [DISK_512, DISK_4K] {
        let built = build(&disk, 3);
        for (slot, copy) in [(0u64, 0u64), (0, 1), (1, 0), (1, 1)] {
            let mut device = built.image_on(&disk);
            let mut put = [[Put::Keep; 2]; 2];
            put[slot as usize][copy as usize] = Put::Flip;
            shape(&built, &disk, &mut device, put);
            let mut volume = mount(&device).unwrap();
            assert_eq!(volume.generation(), 4);
            assert!(!volume.mount_report().is_fully_redundant());
            let before = device.log().len();
            let published = volume.restore_redundancy().unwrap();
            assert_eq!(published, if slot == 0 { 2 } else { 1 }, "slot {slot}");
            assert!(volume.selector_report().is_fully_redundant());
            // The first selector write into the damaged slot went to the damaged copy.
            let selector_writes: Vec<u64> = device.log()[before..]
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
            assert_eq!(again.generation(), 4 + u64::from(published));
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
    assert_eq!(after.write_count(), 1);
    assert_eq!(after.flush_count(), 2);
    let again = mount(&after).unwrap();
    assert!(again.mount_report().is_fully_redundant());
}

/// Pins the protocol's cost so a change in flush count cannot slip in unnoticed: a
/// published generation costs exactly three flushes and two selector writes, an unchanged
/// commit nothing.
#[test]
fn the_commit_protocol_costs_three_flushes_and_two_selector_writes() {
    for disk in [DISK_512, DISK_4K] {
        let built = build(&disk, 1);
        let device = built.image_on(&disk);
        let mut volume = mount(&device).unwrap();
        let selector_lbas = 4 * u64::from(4096 / disk.sector);
        for step in [
            Step::Commit(vec![Op::Secure { key: 99, len: 9 }]),
            Step::Reclaim,
        ] {
            let before = device.log().len();
            let committed = run_step(&mut volume, &step, &mut Model::genesis()).unwrap();
            assert!(matches!(committed, Committed::Published { .. }));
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
