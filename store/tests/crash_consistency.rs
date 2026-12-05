//! Crash-consistency tests for the canonical `clean-slate-store` object store.
//!
//! The commit protocol is: object data into the inactive arena, `flush`, then
//! the next-generation superblock into the inactive slot, then `flush`. The
//! commit point is the successful return from the second `flush`. These tests
//! inject a
//! deterministic power loss or I/O error at every counted write/flush boundary,
//! model legal partial pre-flush persistence, then reboot from the durable
//! image and assert that recovery exposes exactly the previous generation or
//! exactly the new one.
//!
//! The device is the sector-level fault device (#532). Besides the reboot that
//! keeps only what was flushed, every fault is also crashed with every subset
//! and order of the sectors still pending: the new generation must mount
//! exactly when the superblock write is durable, the previous one otherwise.

use clean_slate_block::fake::FakeBlockDevice;
use clean_slate_block::fault::{
    FaultAction, FaultController, FaultInjectingBlockDevice, FaultPlan, FaultTrigger,
};
use clean_slate_block::fault_device::{
    subset_plans, CrashStep, FailureRecord, FaultDevice, Patch, SplitMix64,
};
use clean_slate_block::{BlockDeviceId, BlockGeometry, BlockIoError, BlockTransportError};
use clean_slate_store::{ObjectStore, StoreError, SUPERBLOCK_SLOTS};

const ALPHA_ID: u64 = 0xaaaa;
const ALPHA_NAME: &str = "alpha";
const BETA_ID: u64 = 0xbbbb;
const BETA_NAME: &str = "beta";
const BETA_BYTES: &[u8] = b"beta-stable";

/// Byte range of the superblock checksum field (see `clean-slate-store` docs).
const SUPERBLOCK_CHECKSUM_OFFSET: usize = 8;
/// The payload flush, then the commit flush after the superblock write.
const COMMIT_FLUSHES: u64 = 2;

type FaultStore = ObjectStore<FaultInjectingBlockDevice>;

/// Single-block transfers force multi-block objects to be written in several
/// chunks, so a crash can land between chunks of one object.
fn geometry() -> BlockGeometry {
    BlockGeometry::new(BlockDeviceId::new(21), 512, 32, 1, false).unwrap()
}

fn previous_alpha() -> Vec<u8> {
    vec![0x11; 1300]
}

fn next_alpha() -> Vec<u8> {
    vec![0x22; 900]
}

fn device_fault() -> BlockIoError {
    BlockIoError::Transport(BlockTransportError::DeviceFault)
}

fn fault_error() -> StoreError {
    StoreError::Block(device_fault())
}

/// Reboot the device from its durable image and mount it, handing back the
/// new device's fault controller so the caller can arm faults after mount.
fn reboot_and_mount(device: &FaultInjectingBlockDevice) -> (FaultStore, FaultController) {
    let rebooted = device.rebooted_from_durable().unwrap();
    let controller = rebooted.controller();
    (ObjectStore::mount(rebooted).unwrap(), controller)
}

/// Format, commit generation 1 (with or without `alpha`), then remount from
/// the durable image so no un-flushed state leaks into the test.
fn build_baseline(include_alpha: bool) -> (FaultStore, FaultController) {
    let device = FaultInjectingBlockDevice::new(FakeBlockDevice::new(geometry()).unwrap());
    let mut store = ObjectStore::format(device).unwrap();
    if include_alpha {
        store
            .write_object(ALPHA_ID, ALPHA_NAME, &previous_alpha())
            .unwrap();
    }
    store.write_object(BETA_ID, BETA_NAME, BETA_BYTES).unwrap();
    store.commit().unwrap();
    assert_eq!(store.committed_generation(), 1);
    reboot_and_mount(&store.into_inner())
}

/// Stage the mutation under test: create or overwrite `alpha`.
fn stage_alpha_update(store: &mut FaultStore) {
    store
        .write_object(ALPHA_ID, ALPHA_NAME, &next_alpha())
        .unwrap();
}

/// Run one un-faulted commit of the mutation and return how many block writes
/// it issues, so the crash matrix covers every write boundary exactly once.
fn count_commit_writes(include_alpha: bool) -> u64 {
    let (mut store, controller) = build_baseline(include_alpha);
    stage_alpha_update(&mut store);
    let before = controller.write_count();
    store.commit().unwrap();
    let writes = controller.write_count() - before;
    assert_eq!(controller.flush_count(), COMMIT_FLUSHES);
    writes
}

fn assert_previous_generation(store: &FaultStore, had_alpha: bool) {
    assert_eq!(store.committed_generation(), 1);
    if had_alpha {
        assert_eq!(store.read_object_by_id(ALPHA_ID).unwrap(), previous_alpha());
    } else {
        assert_eq!(store.read_object_by_id(ALPHA_ID), Err(StoreError::NotFound));
    }
    assert_eq!(store.read_object_by_name(BETA_NAME).unwrap(), BETA_BYTES);
}

fn assert_new_generation(store: &FaultStore) {
    assert_eq!(store.committed_generation(), 2);
    assert_eq!(store.read_object_by_id(ALPHA_ID).unwrap(), next_alpha());
    assert_eq!(store.read_object_by_name(BETA_NAME).unwrap(), BETA_BYTES);
}

/// Pending-patch counts above `EXHAUSTIVE_PATCH_LIMIT` take this many sampled plans.
const SAMPLED_PLANS: usize = 64;
/// Seeds the sampled plans.
const PLAN_SEED: u64 = 0x5eed;

fn superblock_slots(image: &[u8]) -> &[u8] {
    &image[..512 * usize::try_from(SUPERBLOCK_SLOTS).unwrap()]
}

/// Crash `device` every way its pending patches allow: the new generation
/// must mount exactly when the superblock write is durable. The commit
/// flushed the payload before it wrote the superblock, so a durable
/// superblock never names a partial payload.
fn assert_every_crash_is_previous_or_new(device: &FaultDevice, had_alpha: bool, fault: FaultPlan) {
    let pending = device.pending();
    let baseline = build_baseline_image(had_alpha);
    let superblock_durable =
        superblock_slots(&device.durable_image()) != superblock_slots(&baseline);
    let mut rng = SplitMix64(PLAN_SEED);
    for plan in subset_plans(&pending, SAMPLED_PLANS, &mut rng) {
        let image = device.crash_image(&plan);
        let new = superblock_durable || plan_keeps_superblock(&pending, &plan);
        let record = || FailureRecord::capture(device, PLAN_SEED, &plan);
        let rebooted = FaultInjectingBlockDevice::new(
            FakeBlockDevice::from_durable_bytes(geometry(), &image).unwrap(),
        );
        let store = ObjectStore::mount(rebooted)
            .unwrap_or_else(|error| panic!("{fault:?}: mount failed {error:?}: {}", record()));
        assert_eq!(
            store.committed_generation(),
            if new { 2 } else { 1 },
            "{fault:?}: {}",
            record()
        );
        if new {
            assert_new_generation(&store);
        } else {
            assert_previous_generation(&store, had_alpha);
        }
    }
}

fn plan_keeps_superblock(pending: &[Patch], plan: &[CrashStep]) -> bool {
    plan.iter().any(
        |step| matches!(step, CrashStep::Persist(index) if pending[*index].lba < SUPERBLOCK_SLOTS),
    )
}

/// The durable image of the baseline: generation 1, as `build_baseline` commits it.
fn build_baseline_image(include_alpha: bool) -> Vec<u8> {
    let (store, _) = build_baseline(include_alpha);
    store.into_inner().durable_bytes()
}

/// Commit with `plan` armed, assert the deterministic error, crash every way
/// the pending writes allow, then reboot from the durable image and remount.
fn commit_under_fault(include_alpha: bool, plan: FaultPlan) -> FaultStore {
    let (mut store, controller) = build_baseline(include_alpha);
    stage_alpha_update(&mut store);
    controller.arm(plan);

    let result = store.commit();
    assert_eq!(result, Err(fault_error()), "plan {plan:?}");

    let device = store.into_inner();
    assert_every_crash_is_previous_or_new(&device.fault_device(), include_alpha, plan);
    let (remounted, _) = reboot_and_mount(&device);
    remounted
}

fn commit_under_fault_with_early_persistence(
    include_alpha: bool,
    early_persist_writes: &[u64],
    plan: FaultPlan,
) -> FaultStore {
    let (mut store, controller) = build_baseline(include_alpha);
    stage_alpha_update(&mut store);
    controller.set_early_persist_writes(early_persist_writes);
    controller.arm(plan);

    let result = store.commit();
    assert_eq!(result, Err(fault_error()), "plan {plan:?}");

    let device = store.into_inner();
    assert_every_crash_is_previous_or_new(&device.fault_device(), include_alpha, plan);
    let (remounted, _) = reboot_and_mount(&device);
    remounted
}

fn crash_matrix(include_alpha: bool) {
    let commit_writes = count_commit_writes(include_alpha);
    // At least one data chunk for each object plus the superblock write.
    assert!(commit_writes >= 3, "commit issued {commit_writes} writes");

    // Power loss after any write before the commit flush: previous generation.
    for write_index in 1..=commit_writes {
        let store = commit_under_fault(
            include_alpha,
            FaultPlan {
                trigger: FaultTrigger::AfterWrite(write_index),
                action: FaultAction::PowerLoss,
            },
        );
        assert_previous_generation(&store, include_alpha);
    }

    // Rejected write (device stays online, nothing applied): previous generation.
    for write_index in 1..=commit_writes {
        let store = commit_under_fault(
            include_alpha,
            FaultPlan {
                trigger: FaultTrigger::AfterWrite(write_index),
                action: FaultAction::IoError(device_fault()),
            },
        );
        assert_previous_generation(&store, include_alpha);
    }

    // Either flush rejected: the superblock is not durable, previous generation.
    for flush_index in 1..=COMMIT_FLUSHES {
        let store = commit_under_fault(
            include_alpha,
            FaultPlan {
                trigger: FaultTrigger::AfterFlush(flush_index),
                action: FaultAction::IoError(device_fault()),
            },
        );
        assert_previous_generation(&store, include_alpha);
    }

    // Power loss right after the payload flush: the payload is durable but no
    // superblock references it yet, previous generation.
    let store = commit_under_fault(
        include_alpha,
        FaultPlan {
            trigger: FaultTrigger::AfterFlush(1),
            action: FaultAction::PowerLoss,
        },
    );
    assert_previous_generation(&store, include_alpha);

    // Power loss immediately after the commit flush completed: the commit
    // point has passed, so the new generation is the only valid recovery
    // target even though the caller observed an error.
    let store = commit_under_fault(
        include_alpha,
        FaultPlan {
            trigger: FaultTrigger::AfterFlush(COMMIT_FLUSHES),
            action: FaultAction::PowerLoss,
        },
    );
    assert_new_generation(&store);
}

#[test]
fn crash_matrix_for_create_exposes_only_previous_or_new_generation() {
    crash_matrix(false);
}

#[test]
fn crash_matrix_for_overwrite_exposes_only_previous_or_new_generation() {
    crash_matrix(true);
}

#[test]
fn recovery_falls_back_to_previous_generation_when_newer_superblock_is_corrupted() {
    let (mut store, _) = build_baseline(true);
    stage_alpha_update(&mut store);
    store.commit().unwrap();
    assert_eq!(store.committed_generation(), 2);

    // Commit `k` lands in superblock slot `k % SUPERBLOCK_SLOTS`; corrupt the
    // checksum field of the slot holding generation 2.
    let newer_slot = usize::try_from(2 % SUPERBLOCK_SLOTS).unwrap();
    let block_size = usize::try_from(geometry().logical_block_size()).unwrap();
    let mut image = store.into_inner().durable_bytes();
    image[newer_slot * block_size + SUPERBLOCK_CHECKSUM_OFFSET] ^= 0xff;
    let device = FaultInjectingBlockDevice::new(
        FakeBlockDevice::from_durable_bytes(geometry(), &image).unwrap(),
    );

    let (remounted, _) = reboot_and_mount(&device);
    assert_previous_generation(&remounted, true);
}

#[test]
fn successful_commit_after_recovered_crash_reuses_the_freed_arena() {
    // Crash mid-commit, recover to generation 1, then commit again cleanly.
    // The retried commit must land in the same inactive slot/arena the
    // interrupted commit was targeting, and read back consistently.
    let mut store = commit_under_fault(
        true,
        FaultPlan {
            trigger: FaultTrigger::AfterWrite(2),
            action: FaultAction::PowerLoss,
        },
    );
    assert_previous_generation(&store, true);

    stage_alpha_update(&mut store);
    store.commit().unwrap();

    let (remounted, _) = reboot_and_mount(&store.into_inner());
    assert_new_generation(&remounted);
}

#[test]
fn partial_preflush_payload_persistence_without_metadata_keeps_previous_generation() {
    let store = commit_under_fault_with_early_persistence(
        true,
        &[1],
        FaultPlan {
            trigger: FaultTrigger::AfterWrite(2),
            action: FaultAction::PowerLoss,
        },
    );

    assert_previous_generation(&store, true);
}

/// The device persists the superblock write early and then loses power before
/// the commit flush, having persisted only the first payload chunk on its
/// own. The payload flush already made every payload chunk durable, so the
/// superblock never references a partial payload and the new generation is
/// recovered. Without that flush this would fall back on the payload checksum
/// (see `torn_write.rs`).
#[test]
fn superblock_persisted_early_references_payload_made_durable_by_payload_flush() {
    let commit_writes = count_commit_writes(true);
    let store = commit_under_fault_with_early_persistence(
        true,
        &[1, commit_writes],
        FaultPlan {
            trigger: FaultTrigger::AfterWrite(commit_writes),
            action: FaultAction::PowerLoss,
        },
    );

    assert_new_generation(&store);
}

#[test]
fn late_power_loss_with_fully_persisted_payload_and_metadata_recovers_new_generation() {
    let commit_writes = count_commit_writes(true);
    let early_persist_writes = (1..=commit_writes).collect::<Vec<_>>();
    let store = commit_under_fault_with_early_persistence(
        true,
        &early_persist_writes,
        FaultPlan {
            trigger: FaultTrigger::AfterWrite(commit_writes),
            action: FaultAction::PowerLoss,
        },
    );

    assert_new_generation(&store);
}
