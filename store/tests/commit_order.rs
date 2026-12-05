//! Commit ordering for the `clean-slate-store` protocol.
//!
//! A write-back cache may persist writes issued between two flushes in any
//! order, so the only ordering a commit can rely on is the flush boundary.
//! These tests record the block operations a commit issues and require:
//! every payload write, then a flush, then the superblock write, then a flush.

use clean_slate_block::fault_device::{FaultConfig, FaultDevice, OpKind, OpOutcome};
use clean_slate_block::{BlockDeviceId, BlockGeometry};
use clean_slate_store::{ObjectStore, SUPERBLOCK_SLOTS};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BlockOp {
    Write { lba: u64, blocks: u32 },
    Flush,
}

/// Single-block transfers split each multi-block payload into several writes.
fn geometry() -> BlockGeometry {
    BlockGeometry::new(BlockDeviceId::new(41), 512, 32, 1, false).unwrap()
}

/// The block operations `device` was given, from its op log.
fn ops(device: &FaultDevice) -> Vec<BlockOp> {
    device
        .log()
        .into_iter()
        .map(|op| {
            assert_eq!(op.outcome, OpOutcome::Completed);
            match op.kind {
                OpKind::Write { lba, data, .. } => BlockOp::Write {
                    lba,
                    blocks: u32::try_from(data.len() / 512).unwrap(),
                },
                OpKind::Flush => BlockOp::Flush,
            }
        })
        .collect()
}

/// Ops issued by commit number `generation` of `alpha` (1300 bytes, three
/// blocks) and `beta` (one block), after `generation - 1` earlier commits.
fn record_commit(generation: u64) -> Vec<BlockOp> {
    let mut store =
        ObjectStore::format(FaultDevice::new(geometry(), FaultConfig::default())).unwrap();
    store.write_object(1, "alpha", &[0x11; 1300]).unwrap();
    store.write_object(2, "beta", b"beta-stable").unwrap();
    for _ in 1..generation {
        store.commit().unwrap();
    }
    let device = FaultDevice::from_image(geometry(), &store.into_inner().durable_image());
    let mut store = ObjectStore::mount(device.clone()).unwrap();
    store.write_object(1, "alpha", &[0x22; 1300]).unwrap();
    store.write_object(2, "beta", b"beta-stable").unwrap();
    store.commit().unwrap();
    assert_eq!(store.committed_generation(), generation);
    ops(&device)
}

#[test]
fn commit_is_payload_and_table_then_flush_then_superblock_then_flush() {
    for generation in 1..=2 {
        let ops = record_commit(generation);
        let superblock_slot = generation % SUPERBLOCK_SLOTS;
        let (payload, commit_tail) = ops.split_at(ops.len() - 3);

        assert_eq!(
            commit_tail,
            [
                BlockOp::Flush,
                BlockOp::Write {
                    lba: superblock_slot,
                    blocks: 1
                },
                BlockOp::Flush,
            ],
            "generation {generation}: {ops:?}"
        );
        assert_eq!(
            payload.len(),
            5,
            "alpha's 3 blocks, beta's 1 and the object table's 1: {ops:?}"
        );
        assert!(
            payload
                .iter()
                .all(|op| matches!(op, BlockOp::Write { lba, .. } if *lba >= SUPERBLOCK_SLOTS)),
            "payload phase must hold only payload and table writes: {ops:?}"
        );
    }
}
