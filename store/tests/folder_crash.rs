//! Crash consistency of folder changes (#463).
//!
//! A commit of folder changes (moves of files and folders, renames, creates and removes) is
//! crashed at every write and flush on the sector-level fault device, with 512 and 4096-byte
//! logical sectors, and each crash keeps every subset of the sectors not yet flushed (in every
//! order when there are at most `EXHAUSTIVE_PATCH_LIMIT`). The remounted store must be exactly
//! the tree before the commit or exactly the tree after it, and in every case each object must be
//! in exactly one folder.

use std::collections::BTreeSet;

use clean_slate_block::fake::FakeBlockDevice;
use clean_slate_block::fault_device::{
    exhaustive_plans, CrashStep, FailureRecord, FaultConfig, FaultDevice, EXHAUSTIVE_PATCH_LIMIT,
};
use clean_slate_block::{BlockDeviceId, BlockGeometry};
use clean_slate_store::{ObjectKind, ObjectStore, ROOT_FOLDER_ID};

const ROOT: u64 = ROOT_FOLDER_ID;

/// One-block writes, so a crash can keep any subset of a commit's blocks.
fn geometry(sector: u32) -> BlockGeometry {
    BlockGeometry::new(BlockDeviceId::new(65), sector, 64, 1, false).unwrap()
}

/// Every object as (path from the root, whether it is a folder, bytes), found by walking the folders down
/// from the root. Panics unless every object is reached exactly once.
fn tree<D: clean_slate_block::BlockDevice>(
    store: &ObjectStore<D>,
) -> BTreeSet<(String, bool, Vec<u8>)> {
    let mut seen = BTreeSet::new();
    let mut out = BTreeSet::new();
    let mut folders = vec![(ROOT, String::new())];
    while let Some((folder, path)) = folders.pop() {
        for child in store.list(folder).unwrap() {
            assert!(seen.insert(child.id), "{:#x} is in two folders", child.id);
            let child_path = format!("{path}/{}", child.name);
            if child.kind == ObjectKind::Folder {
                folders.push((child.id, child_path.clone()));
            }
            out.insert((
                child_path,
                child.kind == ObjectKind::Folder,
                store.read_object_by_id(child.id).unwrap(),
            ));
        }
    }
    assert_eq!(
        seen.len(),
        store.objects().len(),
        "an object is in no folder"
    );
    out
}

/// A committed baseline, from the durable image.
fn baseline(geometry: BlockGeometry) -> Vec<u8> {
    let mut store = ObjectStore::format(FakeBlockDevice::new(geometry).unwrap()).unwrap();
    let a = store.create_folder(ROOT, "a").unwrap();
    let b = store.create_folder(ROOT, "b").unwrap();
    let f = store.create_file(a, "f").unwrap();
    store.write_object_at(f, "-", 0, &[0x0F; 300]).unwrap();
    let c = store.create_folder(a, "c").unwrap();
    let g = store.create_file(c, "g").unwrap();
    store.write_object_at(g, "-", 0, &[0x06; 200]).unwrap();
    let h = store.create_file(b, "h").unwrap();
    store.write_object_at(h, "-", 0, &[0x08; 100]).unwrap();
    store.commit().unwrap();
    store.into_inner().durable_bytes().to_vec()
}

type Change = fn(&mut ObjectStore<FaultDevice>);

fn folder(store: &ObjectStore<FaultDevice>, parent: u64, name: &str) -> u64 {
    store.lookup(parent, name).unwrap().id
}

/// A file moves from one folder to another.
fn move_a_file(store: &mut ObjectStore<FaultDevice>) {
    let (a, b) = (folder(store, ROOT, "a"), folder(store, ROOT, "b"));
    store.rename(a, "f", b, "f").unwrap();
}

/// A folder moves with its file, a file is renamed over another, a folder is created
/// and a file removed, all in one commit.
fn move_a_folder_and_more(store: &mut ObjectStore<FaultDevice>) {
    let (a, b) = (folder(store, ROOT, "a"), folder(store, ROOT, "b"));
    store.rename(a, "c", b, "c2").unwrap();
    store.rename(a, "f", b, "h").unwrap();
    let d = store.create_folder(ROOT, "d").unwrap();
    store.create_file(d, "new").unwrap();
    store.remove(ROOT, "a").unwrap();
}

/// Every subset of the pending patches, and every order too when there are few.
fn plans(device: &FaultDevice) -> Vec<Vec<CrashStep>> {
    let pending = device.pending();
    if pending.len() <= EXHAUSTIVE_PATCH_LIMIT {
        return exhaustive_plans(&pending);
    }
    let count = pending.len();
    assert!(count <= 10, "{count} pending patches");
    (0..1usize << count)
        .map(|mask| {
            (0..count)
                .filter(|index| mask & (1 << index) != 0)
                .map(CrashStep::Persist)
                .collect()
        })
        .collect()
}

fn mount(geometry: BlockGeometry, image: &[u8]) -> ObjectStore<FakeBlockDevice> {
    ObjectStore::mount(FakeBlockDevice::from_durable_bytes(geometry, image).unwrap()).unwrap()
}

fn crash_matrix(change: Change) {
    for sector in [512, 4096] {
        crash_matrix_on(geometry(sector), change);
    }
}

fn crash_matrix_on(geometry: BlockGeometry, change: Change) {
    let image = baseline(geometry);
    let before = tree(&mount(geometry, &image));

    let clean = FaultDevice::from_image(geometry, &image);
    let mut store = ObjectStore::mount(clean.clone()).unwrap();
    change(&mut store);
    store.commit().unwrap();
    let after = tree(&store);
    assert_ne!(before, after);
    let ops = clean.log().len();

    let mut outcomes = [0usize; 2];
    for crash_at in 0..ops {
        let device =
            FaultDevice::from_image_with(geometry, &image, FaultConfig::power_loss_at_op(crash_at));
        let mut store = ObjectStore::mount(device.clone()).unwrap();
        change(&mut store);
        assert!(store.commit().is_err(), "op {crash_at}");
        for plan in plans(&device) {
            let found = tree(&mount(geometry, &device.crash_image(&plan)));
            if found == before {
                outcomes[0] += 1;
            } else {
                assert_eq!(
                    found,
                    after,
                    "{}-byte sectors (no seed: the case is fixed): {}",
                    geometry.logical_block_size(),
                    FailureRecord::capture(&device, 0, &plan)
                );
                outcomes[1] += 1;
            }
        }
    }
    assert!(
        outcomes[0] > 0 && outcomes[1] > 0,
        "both outcomes: {outcomes:?}"
    );
}

#[test]
fn a_crashed_file_move_leaves_the_file_in_exactly_one_folder() {
    crash_matrix(move_a_file);
}

#[test]
fn a_crashed_compound_folder_change_is_all_or_nothing() {
    crash_matrix(move_a_folder_and_more);
}
