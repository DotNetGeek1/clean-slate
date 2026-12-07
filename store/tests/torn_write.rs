//! Torn-write tests for the `clean-slate-store` commit protocol.
//!
//! A torn write leaves a block whose leading bytes are new and whose trailing
//! bytes are whatever the block held before. These tests build the same
//! history the QEMU crash lane uses (generation 1 and 2, then a generation-3
//! commit of `alpha`) on the sector-level fault device, cut the power at the
//! generation-3 commit's final flush, and crash with a plan that tears one
//! write of that commit; recovery must mount exactly generation 2 (or, for a
//! tear at a 512-byte boundary of a 4 KiB superblock, exactly 2 or 3).
//!
//! Generation 3 lands in superblock slot 1 and payload arena 1, which still
//! hold generation 1, so every stale byte a tear exposes is real generation-1
//! content rather than zeros.

use clean_slate_block::fake::FakeBlockDevice;
use clean_slate_block::fault_device::{
    CrashStep, Dishonesty, FaultConfig, FaultDevice, OpRef, PowerLoss,
};
use clean_slate_block::{BlockDevice, BlockDeviceId, BlockGeometry};
use clean_slate_store::{ObjectStore, SUPERBLOCK_SLOTS};

const ALPHA_ID: u64 = 1;
const BETA_ID: u64 = 2;
const ALPHA_V1: [u8; 1300] = [0x11; 1300];
const ALPHA_V2: [u8; 900] = [0x22; 900];
const ALPHA_V3: [u8; 700] = [0x33; 700];
const BETA_V1: &[u8] = b"beta-stable";
/// Byte offset of the superblock's object-table extent. A tear here keeps
/// generation 3's header up to its next epoch and leaves generation 1's table
/// extent and table checksum behind (generation 1's table sits one block
/// later in the arena, after its larger `alpha`).
const SUPERBLOCK_TEAR_OFFSET: usize = 56;
const SECTOR_BYTES: usize = 512;

fn geometry(block_size: u32) -> BlockGeometry {
    BlockGeometry::new(BlockDeviceId::new(31), block_size, 64, 8, false).unwrap()
}

fn block_bytes(geometry: BlockGeometry) -> usize {
    usize::try_from(geometry.logical_block_size()).unwrap()
}

fn remount(geometry: BlockGeometry, image: &[u8]) -> ObjectStore<FakeBlockDevice> {
    ObjectStore::mount(FakeBlockDevice::from_durable_bytes(geometry, image).unwrap()).unwrap()
}

/// First LBA of the payload arena paired with superblock `slot`.
fn arena_start(geometry: BlockGeometry, slot: u64) -> u64 {
    2 + slot * ((geometry.block_count() - 2) / 2)
}

/// A generation-3 commit of `alpha_v3` on top of generation 1 (`alpha_v1`,
/// `beta`) and generation 2 (`alpha_v2`, `beta`), with the power lost at the
/// commit's final flush.
struct GenerationThree {
    /// The durable image before the commit.
    before: Vec<u8>,
    /// The durable image after the commit completes.
    after: Vec<u8>,
    /// The device the power was lost on; its pending patches are the
    /// commit's unflushed writes.
    crashed: FaultDevice,
}

/// `config` adds faults (a patch size, a lying flush) to the crashed commit.
fn generation_three(
    geometry: BlockGeometry,
    alpha_v1: &[u8],
    alpha_v2: &[u8],
    alpha_v3: &[u8],
    config: FaultConfig,
) -> GenerationThree {
    let device = FaultDevice::new(geometry, FaultConfig::default());
    let mut store = ObjectStore::format(device.clone()).unwrap();
    store.write_object(ALPHA_ID, "alpha", alpha_v1).unwrap();
    store.write_object(BETA_ID, "beta", BETA_V1).unwrap();
    store.commit().unwrap();
    store.write_object(ALPHA_ID, "alpha", alpha_v2).unwrap();
    store.commit().unwrap();
    assert_eq!(store.committed_generation(), 2);
    let before = device.durable_image();

    let commit = |config: FaultConfig| {
        let device = FaultDevice::from_image_with(geometry, &before, config);
        let mut store = ObjectStore::mount(device.clone()).unwrap();
        store.write_object(ALPHA_ID, "alpha", alpha_v3).unwrap();
        (device, store.commit())
    };
    let (clean, result) = commit(FaultConfig::default());
    result.unwrap();
    let after = clean.durable_image();
    let (crashed, result) = commit(FaultConfig {
        power_loss: Some(PowerLoss {
            at: OpRef::Flush(1),
            completes: false,
        }),
        ..config
    });
    assert!(result.is_err());
    assert!(crashed.is_powered_off());
    GenerationThree {
        before,
        after,
        crashed,
    }
}

/// Indices of the pending patches of the superblock write.
fn superblock_patches(device: &FaultDevice) -> Vec<usize> {
    device
        .pending()
        .iter()
        .enumerate()
        .filter(|(_, patch)| patch.lba < SUPERBLOCK_SLOTS)
        .map(|(index, _)| index)
        .collect()
}

fn assert_generation_two(geometry: BlockGeometry, image: &[u8], alpha_v2: &[u8]) {
    let store = remount(geometry, image);
    assert_eq!(store.committed_generation(), 2);
    assert_eq!(store.read_object_by_id(ALPHA_ID).unwrap(), alpha_v2);
    assert_eq!(store.read_object_by_id(BETA_ID).unwrap(), BETA_V1);
}

#[test]
fn sub_sector_torn_superblock_falls_back_to_previous_commit() {
    let geometry = geometry(512);
    let GenerationThree {
        before,
        after,
        crashed,
    } = generation_three(
        geometry,
        &ALPHA_V1,
        &ALPHA_V2,
        &ALPHA_V3,
        FaultConfig::default(),
    );
    let slot = block_bytes(geometry);
    assert_eq!(
        superblock_patches(&crashed),
        [0],
        "only the superblock is unflushed"
    );
    let image = crashed.crash_image(&[CrashStep::Tear {
        patch: 0,
        bytes: SUPERBLOCK_TEAR_OFFSET,
    }]);

    assert_eq!(image[..slot], after[..slot]);
    assert_eq!(image[2 * slot..], after[2 * slot..]);
    assert_ne!(
        image[slot..2 * slot],
        after[slot..2 * slot],
        "tear changed nothing"
    );
    assert_ne!(
        image[slot..2 * slot],
        before[slot..2 * slot],
        "tear wrote nothing"
    );
    assert_generation_two(geometry, &image, &ALPHA_V2);
}

/// Every meaningful superblock byte sits in its first sector, so on a device
/// that tears only at sector boundaries a multi-sector superblock write
/// recovers to exactly the old or exactly the new commit. The 4 KiB
/// superblock is written as eight 512-byte patches.
#[test]
fn sector_granular_torn_superblock_recovers_old_or_new_commit() {
    let geometry = geometry(4096);
    let GenerationThree { crashed, .. } = generation_three(
        geometry,
        &ALPHA_V1,
        &ALPHA_V2,
        &ALPHA_V3,
        FaultConfig {
            patch_bytes: Some(SECTOR_BYTES),
            ..FaultConfig::default()
        },
    );
    let slot = block_bytes(geometry);
    let superblock = superblock_patches(&crashed);
    assert_eq!(superblock.len(), slot / SECTOR_BYTES);
    for sectors_written in 0..(slot / SECTOR_BYTES) {
        let plan = superblock[..sectors_written]
            .iter()
            .copied()
            .map(CrashStep::Persist)
            .collect::<Vec<_>>();
        let store = remount(geometry, &crashed.crash_image(&plan));
        if sectors_written == 0 {
            assert_eq!(store.committed_generation(), 2);
            assert_eq!(store.read_object_by_id(ALPHA_ID).unwrap(), ALPHA_V2);
        } else {
            assert_eq!(store.committed_generation(), 3, "sectors={sectors_written}");
            assert_eq!(store.read_object_by_id(ALPHA_ID).unwrap(), ALPHA_V3);
        }
        assert_eq!(store.read_object_by_id(BETA_ID).unwrap(), BETA_V1);
    }
}

/// The commit flushes its payload before writing the superblock, so this
/// image needs a device that acknowledged that flush without persisting a
/// payload write in full (here a lying flush), or a misdirected write. The
/// payload checksum is what rejects that commit.
fn lying_payload_flush() -> FaultConfig {
    FaultConfig {
        dishonest: Dishonesty {
            lying_flushes: vec![0],
            ..Dishonesty::default()
        },
        ..FaultConfig::default()
    }
}

/// Every pending patch persisted except the one at `lba`.
fn all_but(device: &FaultDevice, lba: u64) -> Vec<CrashStep> {
    let pending = device.pending();
    assert_eq!(
        pending.iter().filter(|patch| patch.lba == lba).count(),
        1,
        "one pending write to LBA {lba}"
    );
    (0..pending.len())
        .filter(|index| pending[*index].lba != lba)
        .map(CrashStep::Persist)
        .collect()
}

#[test]
fn torn_payload_under_landed_superblock_falls_back_to_previous_commit() {
    let geometry = geometry(512);
    let GenerationThree { after, crashed, .. } = generation_three(
        geometry,
        &ALPHA_V1,
        &ALPHA_V2,
        &ALPHA_V3,
        lying_payload_flush(),
    );
    let block = block_bytes(geometry);
    let image = crashed.crash_image(&all_but(&crashed, arena_start(geometry, 1) + 1));

    assert_ne!(image, after, "tear changed nothing");
    assert_eq!(image[block..2 * block], after[block..2 * block]);
    assert_generation_two(geometry, &image, &ALPHA_V2);
}

/// `alpha` is a sorted table rewritten with each block's records in reverse
/// order. Both blocks differ between versions, but each holds the same bytes
/// in another order, so tearing the second block leaves an additive byte sum
/// unchanged; the payload CRC-32C must still reject the mixed payload.
#[test]
fn torn_payload_with_equal_byte_sum_falls_back_to_previous_commit() {
    let geometry = geometry(512);
    let block = block_bytes(geometry);
    let table: Vec<u8> = (0..2 * block).map(|index| (index % 251) as u8).collect();
    let mut reversed = table.clone();
    reversed.chunks_mut(block).for_each(|chunk| chunk.reverse());
    let GenerationThree { after, crashed, .. } = generation_three(
        geometry,
        &table,
        &ALPHA_V2,
        &reversed,
        lying_payload_flush(),
    );
    let image = crashed.crash_image(&all_but(&crashed, arena_start(geometry, 1) + 1));
    assert_ne!(image, after, "tear changed nothing");

    let mut device = FakeBlockDevice::from_durable_bytes(geometry, &image).unwrap();
    let mut mixed = vec![0; 2 * block];
    device
        .read_blocks(arena_start(geometry, 1), 2, &mut mixed)
        .unwrap();
    assert_ne!(mixed, table);
    assert_ne!(mixed, reversed);
    assert_generation_two(geometry, &image, &ALPHA_V2);
}
