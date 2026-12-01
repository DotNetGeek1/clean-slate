//! The move of home and Documents from name tables into folders (#509).
//!
//! `fixtures/home_tables_v4.img` was captured with the code before #509 (origin/main at
//! 11b565f0, the generator in this test's doc below): a format 4 store whose home and Documents
//! are the name tables the apps wrote through the storage service, with files of every kind
//! the tables could hold, an orphaned entry object, and objects that are not home's (the audit
//! store, a `/tmp` object and an app's state table). The migration must move every named file
//! with its name and the bytes its table recorded, leave the other objects as they were, run
//! once, and under a crash at any point leave either the tables or the folders, never a file
//! in both or in neither.
//!
//! The generator wrote each directory as `storage::Directory` did: each entry's object
//! emptied, its bytes written with `WRITE_AT`, then the table naming it, then a commit, all
//! through `clean_slate_store::service::serve`. Home: `notes.txt` (18 bytes), `doomsav0.dsg`
//! (2000), `empty` (0), `short.txt` (4 bytes recorded of 14 written), `Documents` (a file, made
//! by the Linux shell) and `caf\xe9` (not UTF-8), and slot 9's object holding `orphan` with no
//! name. Documents: `letter.txt` and `plan.md`.

mod support;

use std::collections::BTreeMap;

use clean_slate_block::fake::FakeBlockDevice;
use clean_slate_block::{BlockDevice, BlockDeviceId, BlockGeometry};
use clean_slate_native_abi::directory::{
    app_state_directory_id, entry_object_id, DirectoryTable, DOCUMENTS_DIRECTORY_ID,
    HOME_DIRECTORY_ID,
};
use clean_slate_store::home_migration::{migrate_home_tables, Migrated};
use clean_slate_store::service::resolve_folder_directory;
use clean_slate_store::{ObjectKind, ObjectStore};
use support::fault_device::{CrashStep, FaultConfig, FaultDevice};

const FIXTURE: &[u8] = include_bytes!("fixtures/home_tables_v4.img");
/// The same files on a disk of the size the QEMU lanes attach (64 MiB), as
/// `test-system-native-shell` boots it: its non-zero blocks, each a little-endian `u64` block
/// number and the block's bytes.
const LANE_DISK_BLOCKS: &[u8] = include_bytes!("fixtures/home_tables_v4_64mib.blocks");

fn geometry(max_transfer: u32) -> BlockGeometry {
    BlockGeometry::new(BlockDeviceId::new(509), 512, 256, max_transfer, false).unwrap()
}

fn mount(image: &[u8]) -> ObjectStore<FakeBlockDevice> {
    ObjectStore::mount(FakeBlockDevice::from_durable_bytes(geometry(8), image).unwrap()).unwrap()
}

/// The files a person sees after the migration: path and bytes.
fn expected() -> BTreeMap<String, Vec<u8>> {
    let save: Vec<u8> = (0..2000u32).map(|n| (n * 7) as u8).collect();
    [
        ("home/notes.txt", b"remember the milk\n".to_vec()),
        ("home/doomsav0.dsg", save),
        ("home/empty", Vec::new()),
        ("home/short.txt", b"keep".to_vec()),
        ("home/Documents~1", b"a file, not the folder\n".to_vec()),
        ("home/caf_", b"latin-1 name\n".to_vec()),
        (
            "home/Documents/letter.txt",
            b"Dear Sir,\nI write to complain.\n".to_vec(),
        ),
        ("home/Documents/plan.md", b"# Plan\n1. folders\n".to_vec()),
    ]
    .into_iter()
    .map(|(path, bytes)| (path.to_owned(), bytes))
    .collect()
}

/// Every file under the home folder, by path from the root; empty without a home folder.
fn folder_files<D: BlockDevice>(store: &ObjectStore<D>) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let Some(home) = resolve_folder_directory(store, HOME_DIRECTORY_ID) else {
        return out;
    };
    let mut folders = vec![(home, "home".to_owned())];
    while let Some((folder, path)) = folders.pop() {
        for child in store.list(folder).unwrap() {
            let child_path = format!("{path}/{}", child.name);
            match child.kind {
                ObjectKind::Folder => folders.push((child.id, child_path)),
                ObjectKind::File => {
                    out.insert(child_path, store.read_object_by_id(child.id).unwrap());
                }
            }
        }
    }
    out
}

/// Whether any table or entry object of the old layout is left.
fn table_objects_left<D: BlockDevice>(store: &ObjectStore<D>) -> usize {
    [HOME_DIRECTORY_ID, DOCUMENTS_DIRECTORY_ID]
        .iter()
        .flat_map(|&table| (0..16).map(move |offset| table + offset))
        .filter(|&id| store.object_len(id).is_ok())
        .count()
}

/// The objects that are not home's: they come through as they were.
fn others<D: BlockDevice>(store: &ObjectStore<D>) -> Vec<(u64, u64, Vec<u8>)> {
    let state = app_state_directory_id(0x5303);
    [0x004F_0001, 0x004C_0001, state, entry_object_id(state, 0)]
        .iter()
        .map(|&id| {
            (
                id,
                store.epoch_of(id).unwrap(),
                store.read_object_by_id(id).unwrap(),
            )
        })
        .collect()
}

#[test]
fn the_captured_tables_move_into_the_home_and_documents_folders() {
    let mut store = mount(FIXTURE);
    // The fixture is the old layout: both tables, no home folder.
    assert!(DirectoryTable::decode(&store.read_object_by_id(HOME_DIRECTORY_ID).unwrap()).is_ok());
    assert_eq!(resolve_folder_directory(&store, HOME_DIRECTORY_ID), None);
    assert_eq!(
        store.read_object_by_id(entry_object_id(HOME_DIRECTORY_ID, 9)),
        Ok(b"orphan".to_vec())
    );
    let before = others(&store);
    let generation = store.committed_generation();

    let migrated = migrate_home_tables(&mut store).unwrap();
    assert_eq!(
        migrated,
        Migrated {
            tables: 2,
            files: 8,
            recovered: 0
        }
    );
    assert_eq!(store.committed_generation(), generation + 1, "one commit");
    assert_eq!(folder_files(&store), expected());
    assert_eq!(table_objects_left(&store), 0);
    assert_eq!(others(&store), before);
    // Documents is a folder in home, and every file has a store id of its own.
    let home = resolve_folder_directory(&store, HOME_DIRECTORY_ID).unwrap();
    let documents = store.lookup(home, "Documents").unwrap();
    assert_eq!(documents.kind, ObjectKind::Folder);
    assert_eq!(
        resolve_folder_directory(&store, DOCUMENTS_DIRECTORY_ID),
        Some(documents.id)
    );

    // Durable, and a second run (the next start) changes nothing.
    let image = store.into_inner().durable_bytes().to_vec();
    let mut again = mount(&image);
    assert_eq!(folder_files(&again), expected());
    let generation = again.committed_generation();
    assert_eq!(migrate_home_tables(&mut again), Ok(Migrated::default()));
    assert_eq!(again.committed_generation(), generation, "nothing written");
    assert_eq!(folder_files(&again), expected());
}

#[test]
fn a_store_without_tables_is_not_written() {
    let geometry = geometry(8);
    let mut store = ObjectStore::format(FakeBlockDevice::new(geometry).unwrap()).unwrap();
    assert_eq!(migrate_home_tables(&mut store), Ok(Migrated::default()));
    assert_eq!(store.committed_generation(), 0);
}

/// L4: a table that does not decode loses nothing: it and its entry objects move whole into
/// `home/recovered`, where they can be seen.
#[test]
fn a_table_that_does_not_decode_is_recovered_whole() {
    let mut store = mount(FIXTURE);
    store
        .write_object(HOME_DIRECTORY_ID, "damaged", &[0xAB; 512])
        .unwrap();
    store.commit().unwrap();
    let migrated = migrate_home_tables(&mut store).unwrap();
    assert_eq!(
        migrated,
        Migrated {
            tables: 1,
            files: 2,
            recovered: 1
        }
    );
    let files = folder_files(&store);
    assert!(files.contains_key("home/Documents/letter.txt"));
    assert_eq!(files["home/recovered/recovered-4d0000"], vec![0xAB; 512]);
    assert_eq!(
        files["home/recovered/recovered-4d0001"],
        b"remember the milk\n".to_vec()
    );
    // Slot 3's bytes come whole, the ones past its recorded length too, and the orphan.
    assert_eq!(
        files["home/recovered/recovered-4d0004"],
        b"keep|drop-this".to_vec()
    );
    assert_eq!(files["home/recovered/recovered-4d000a"], b"orphan".to_vec());
    assert_eq!(table_objects_left(&store), 0);
}

/// L3: once the home folder exists the move never runs again: a table object that appears
/// later is never decoded into files.
#[test]
fn a_table_that_appears_after_the_move_is_never_decoded() {
    let mut store = mount(FIXTURE);
    migrate_home_tables(&mut store).unwrap();
    let image = store.into_inner().durable_bytes().to_vec();
    let mut store = mount(&image);
    let mut table = DirectoryTable::empty();
    table.create_at(0, b"planted").unwrap();
    store
        .write_object(HOME_DIRECTORY_ID, "late", &table.encode())
        .unwrap();
    store.commit().unwrap();
    let generation = store.committed_generation();
    assert_eq!(migrate_home_tables(&mut store), Ok(Migrated::default()));
    assert_eq!(store.committed_generation(), generation);
    assert_eq!(folder_files(&store), expected());
}

/// Every subset of the pending writes when there are few; otherwise none, all, each prefix,
/// each one alone, each one left out, and 64 more drawn from a fixed seed.
fn plans(count: usize) -> Vec<Vec<CrashStep>> {
    let from_mask = |mask: u128| {
        (0..count)
            .filter(|index| mask & (1 << index) != 0)
            .map(CrashStep::Persist)
            .collect::<Vec<_>>()
    };
    assert!(count < 128, "{count} pending writes");
    if count <= 10 {
        return (0..1u128 << count).map(from_mask).collect();
    }
    let all = (1u128 << count) - 1;
    let mut masks = vec![0, all];
    masks.extend((1..count).map(|prefix| (1u128 << prefix) - 1));
    masks.extend((0..count).map(|index| 1u128 << index));
    masks.extend((0..count).map(|index| all & !(1u128 << index)));
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    for _ in 0..64 {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        masks.push(u128::from(seed) & all);
    }
    masks.into_iter().map(from_mask).collect()
}

/// A crash at every write and flush of the migration's commit, keeping each of many subsets
/// of the unflushed writes: the remounted store has the tables and no moved file, or the
/// folders and no table object; never both, never neither. An old layout migrates again to
/// the same files. The other objects come through every crash unchanged.
#[test]
fn a_crash_at_any_point_of_the_migration_leaves_the_tables_or_the_folders() {
    // One block per write, so a crash can keep any subset of the commit's blocks.
    let geometry = geometry(1);
    let others_before = others(&mount(FIXTURE));
    let clean = FaultDevice::from_image(geometry, FIXTURE);
    let mut store = ObjectStore::mount(clean.clone()).unwrap();
    let start = clean.log().len();
    migrate_home_tables(&mut store).unwrap();
    let ops = clean.log().len() - start;
    assert!(ops > 4, "{ops} ops");

    let mut outcomes = [0usize; 2];
    for crash_at in 0..ops {
        let device = FaultDevice::from_image_with(
            geometry,
            FIXTURE,
            FaultConfig {
                power_loss_at_op: Some(start + crash_at),
                ..FaultConfig::default()
            },
        );
        let mut store = ObjectStore::mount(device.clone()).unwrap();
        assert!(migrate_home_tables(&mut store).is_err(), "op {crash_at}");
        for plan in plans(device.pending().len()) {
            let image = device.crash_image(&plan);
            let mut store =
                ObjectStore::mount(FakeBlockDevice::from_durable_bytes(geometry, &image).unwrap())
                    .unwrap_or_else(|error| panic!("op {crash_at} plan {plan:?}: {error:?}"));
            assert_eq!(others(&store), others_before, "op {crash_at} plan {plan:?}");
            let files = folder_files(&store);
            let left = table_objects_left(&store);
            if left > 0 {
                // The old layout, whole: nothing moved yet. It migrates again.
                assert!(files.is_empty(), "op {crash_at} plan {plan:?}: {files:?}");
                assert_eq!(left, table_objects_left(&mount(FIXTURE)));
                migrate_home_tables(&mut store).unwrap();
                assert_eq!(folder_files(&store), expected());
                outcomes[0] += 1;
            } else {
                assert_eq!(files, expected(), "op {crash_at} plan {plan:?}");
                outcomes[1] += 1;
            }
        }
    }
    assert!(
        outcomes[0] > 0 && outcomes[1] > 0,
        "both outcomes: {outcomes:?}"
    );
}

/// The disk `test-system-native-shell` boots for #509 migrates as the fixture does.
#[test]
fn the_lane_disk_migrates_to_the_same_files() {
    const BLOCKS: u64 = 64 * 1024 * 1024 / 512;
    let geometry = BlockGeometry::new(BlockDeviceId::new(510), 512, BLOCKS, 8, false).unwrap();
    let mut image = vec![0u8; BLOCKS as usize * 512];
    for block in LANE_DISK_BLOCKS.chunks_exact(8 + 512) {
        let lba = u64::from_le_bytes(block[..8].try_into().unwrap()) as usize;
        image[lba * 512..(lba + 1) * 512].copy_from_slice(&block[8..]);
    }
    let mut store =
        ObjectStore::mount(FakeBlockDevice::from_durable_bytes(geometry, &image).unwrap()).unwrap();
    assert!(table_objects_left(&store) > 0);
    migrate_home_tables(&mut store).unwrap();
    assert_eq!(folder_files(&store), expected());
    assert_eq!(table_objects_left(&store), 0);
}

/// #509 review: a move that fails at start (here a full object table) leaves the old layout,
/// serves it, and reports the reason at every start until room is made, when the next start
/// moves the files.
#[test]
fn a_failing_move_is_reported_at_each_start_until_room_is_made() {
    use clean_slate_store::home_migration::{start, StartReport};
    let mut store = mount(FIXTURE);
    let mut id = 0x1000;
    while store.objects().len() < store.max_objects() {
        store.write_object(id, &format!("o{id:x}"), b"").unwrap();
        id += 1;
    }
    store.commit().unwrap();
    let image = store.into_inner().durable_bytes().to_vec();
    for _ in 0..2 {
        let (store, report) = start(mount(&image)).unwrap();
        assert_eq!(report, StartReport { home_pending: 1 });
        assert_eq!(resolve_folder_directory(&store, HOME_DIRECTORY_ID), None);
        assert!(table_objects_left(&store) > 0);
        assert_eq!(others(&store), others(&mount(FIXTURE)));
    }
    // Room made (what the person does by deleting files): the next start moves the files.
    let mut store = mount(&image);
    for dummy in 0x1000..id {
        store.delete_object(dummy).unwrap();
    }
    store.commit().unwrap();
    let (store, report) = start(store).unwrap();
    assert_eq!(report, StartReport::default());
    assert_eq!(folder_files(&store), expected());
}
