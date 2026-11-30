//! Crash consistency of folder changes (#463).
//!
//! A commit of folder changes (moves of files and folders, renames, creates and removes) is
//! crashed at every write and flush, and each crash keeps every subset of the writes not yet
//! flushed, one block each. The remounted store must be exactly the tree before the commit or
//! exactly the tree after it, and in every case each object must be in exactly one folder.

mod support;

use std::collections::BTreeSet;

use clean_slate_block::fake::FakeBlockDevice;
use clean_slate_block::{BlockDeviceId, BlockGeometry};
use clean_slate_store::{ObjectKind, ObjectStore, ROOT_FOLDER_ID};
use support::fault_device::{CrashStep, FaultConfig, FaultDevice};

const ROOT: u64 = ROOT_FOLDER_ID;

/// One-block writes, so a crash can keep any subset of a commit's blocks.
fn geometry() -> BlockGeometry {
    BlockGeometry::new(BlockDeviceId::new(65), 512, 64, 1, false).unwrap()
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
fn baseline() -> Vec<u8> {
    let mut store = ObjectStore::format(FakeBlockDevice::new(geometry()).unwrap()).unwrap();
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

/// Every subset of `count` pending writes.
fn subsets(count: usize) -> Vec<Vec<CrashStep>> {
    assert!(count <= 10, "{count} pending writes");
    (0..1usize << count)
        .map(|mask| {
            (0..count)
                .filter(|index| mask & (1 << index) != 0)
                .map(CrashStep::Persist)
                .collect()
        })
        .collect()
}

fn mount(image: &[u8]) -> ObjectStore<FakeBlockDevice> {
    ObjectStore::mount(FakeBlockDevice::from_durable_bytes(geometry(), image).unwrap()).unwrap()
}

fn crash_matrix(change: Change) {
    let image = baseline();
    let before = tree(&mount(&image));

    let clean = FaultDevice::from_image(geometry(), &image);
    let mut store = ObjectStore::mount(clean.clone()).unwrap();
    change(&mut store);
    store.commit().unwrap();
    let after = tree(&store);
    assert_ne!(before, after);
    let ops = clean.log().len();

    let mut outcomes = [0usize; 2];
    for crash_at in 0..ops {
        let device = FaultDevice::from_image_with(
            geometry(),
            &image,
            FaultConfig {
                power_loss_at_op: Some(crash_at),
                ..FaultConfig::default()
            },
        );
        let mut store = ObjectStore::mount(device.clone()).unwrap();
        change(&mut store);
        assert!(store.commit().is_err(), "op {crash_at}");
        for plan in subsets(device.pending().len()) {
            let found = tree(&mount(&device.crash_image(&plan)));
            if found == before {
                outcomes[0] += 1;
            } else {
                assert_eq!(found, after, "op {crash_at} plan {plan:?}");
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
