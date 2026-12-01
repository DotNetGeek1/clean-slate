//! Migration from format version 3 (flat objects) to version 4 (folders, #463).
//!
//! Two kinds of old image: `fixtures/v3_home_documents.img`, captured from the version 3
//! store (commit 943aa6fb) as the system used it: the home and Documents directory tables
//! and their files written through the storage service, an audit-store object built from
//! offset writes, and a whole-object write; and images written here by [`legacy`], a frozen
//! version 3 encoder that does not share code with the store. Every object must come through
//! the migration with its id, epoch, name and bytes, in the root folder, and a crash at any
//! point of the migration must leave a store that mounts with the same objects.

mod support;

use clean_slate_block::fake::FakeBlockDevice;
use clean_slate_block::{BlockDevice, BlockDeviceId, BlockGeometry};
use clean_slate_native_abi::directory::{
    entry_object_id, DirectoryTable, DIRECTORY_TABLE_BYTES, DOCUMENTS_DIRECTORY_ID,
    HOME_DIRECTORY_ID,
};
use clean_slate_service_fixtures::{ObjectServiceRequest, OBJECT_OP_READ_AT, OBJECT_STATUS_OK};
use clean_slate_store::service::serve;
use clean_slate_store::{
    probe, superblock_format_version, ObjectKind, ObjectStore, Opened, Probe, ROOT_FOLDER_ID,
    STORE_VERSION,
};
use support::fault_device::{CrashStep, FaultConfig, FaultDevice, OpKind};

const FIXTURE: &[u8] = include_bytes!("fixtures/v3_home_documents.img");

/// A frozen version 3 encoder and decoder, written from the version 3 format description
/// and independent of the store's own code.
mod legacy {
    use clean_slate_block::BlockGeometry;

    pub const VERSION: u16 = 3;
    const MAGIC: u32 = 0x4353_4F31;
    const ENTRY: usize = 72;
    const HEADER: usize = 72;
    const NAME_MAX: usize = 32;

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Object {
        pub id: u64,
        pub epoch: u64,
        pub name: String,
        pub data: Vec<u8>,
    }

    pub fn crc32c(parts: &[&[u8]]) -> u32 {
        let mut crc = !0u32;
        for part in parts {
            for byte in *part {
                crc ^= u32::from(*byte);
                for _ in 0..8 {
                    crc = if crc & 1 != 0 {
                        (crc >> 1) ^ 0x82F6_3B78
                    } else {
                        crc >> 1
                    };
                }
            }
        }
        !crc
    }

    fn arena(geometry: BlockGeometry, slot: u64) -> (u64, u64) {
        let blocks = (geometry.block_count() - 2) / 2;
        (2 + slot * blocks, blocks)
    }

    fn object_limit(geometry: BlockGeometry) -> u32 {
        let (_, blocks) = arena(geometry, 0);
        (blocks / 16).clamp(128, 65_536) as u32
    }

    /// Writes one version 3 generation into `image`: payloads, then the table, in `slot`'s
    /// arena, then the superblock in `slot`.
    pub fn write_generation(
        image: &mut [u8],
        geometry: BlockGeometry,
        slot: u64,
        generation: u64,
        next_epoch: u64,
        objects: &[Object],
    ) {
        let block = geometry.logical_block_size() as usize;
        let (start, _) = arena(geometry, slot);
        let mut lba = start;
        let mut table = vec![0u8; objects.len() * ENTRY];
        for (entry, object) in table.chunks_exact_mut(ENTRY).zip(objects) {
            let blocks = object.data.len().div_ceil(block) as u64;
            let at = lba as usize * block;
            image[at..at + object.data.len()].copy_from_slice(&object.data);
            let crc = crc32c(&[
                &object.id.to_le_bytes(),
                &object.epoch.to_le_bytes(),
                &lba.to_le_bytes(),
                &(object.data.len() as u32).to_le_bytes(),
                &object.data,
            ]);
            entry[0..8].copy_from_slice(&object.id.to_le_bytes());
            entry[8..16].copy_from_slice(&object.epoch.to_le_bytes());
            entry[16..24].copy_from_slice(&lba.to_le_bytes());
            entry[24..28].copy_from_slice(&(object.data.len() as u32).to_le_bytes());
            entry[28..32].copy_from_slice(&(blocks as u32).to_le_bytes());
            entry[32..36].copy_from_slice(&crc.to_le_bytes());
            entry[36..38].copy_from_slice(&(object.name.len() as u16).to_le_bytes());
            entry[40..40 + object.name.len()].copy_from_slice(object.name.as_bytes());
            lba += blocks;
        }
        let table_blocks = table.len().div_ceil(block) as u64;
        let table_start = if table_blocks == 0 { 0 } else { lba };
        let at = table_start as usize * block;
        if table_blocks != 0 {
            image[at..at + table_blocks as usize * block].fill(0);
            image[at..at + table.len()].copy_from_slice(&table);
        }
        let table_crc = crc32c(&[
            &generation.to_le_bytes(),
            &table_start.to_le_bytes(),
            &(objects.len() as u32).to_le_bytes(),
            &table,
        ]);

        let mut sb = vec![0u8; block];
        sb[0..4].copy_from_slice(&MAGIC.to_le_bytes());
        sb[4..6].copy_from_slice(&VERSION.to_le_bytes());
        sb[12..20].copy_from_slice(&generation.to_le_bytes());
        sb[20..24].copy_from_slice(&geometry.logical_block_size().to_le_bytes());
        sb[24..32].copy_from_slice(&geometry.block_count().to_le_bytes());
        sb[32..36].copy_from_slice(&object_limit(geometry).to_le_bytes());
        sb[36..40].copy_from_slice(&(objects.len() as u32).to_le_bytes());
        sb[40..48].copy_from_slice(&2u64.to_le_bytes());
        sb[48..56].copy_from_slice(&next_epoch.to_le_bytes());
        sb[56..64].copy_from_slice(&table_start.to_le_bytes());
        sb[64..68].copy_from_slice(&(table_blocks as u32).to_le_bytes());
        sb[68..72].copy_from_slice(&table_crc.to_le_bytes());
        let crc = crc32c(&[&sb[..8], &[0; 4], &sb[12..]]);
        sb[8..12].copy_from_slice(&crc.to_le_bytes());
        let at = slot as usize * block;
        image[at..at + block].copy_from_slice(&sb);
    }

    /// The generation number and objects of the newest valid version 3 superblock in
    /// `image`, read with only the checks this test needs.
    pub fn read_newest(image: &[u8], geometry: BlockGeometry) -> (u64, Vec<Object>) {
        let block = geometry.logical_block_size() as usize;
        let mut best: Option<(u64, Vec<Object>)> = None;
        for slot in 0..2 {
            let sb = &image[slot * block..(slot + 1) * block];
            if u32::from_le_bytes(sb[0..4].try_into().unwrap()) != MAGIC
                || u16::from_le_bytes(sb[4..6].try_into().unwrap()) != VERSION
                || crc32c(&[&sb[..8], &[0; 4], &sb[12..]])
                    != u32::from_le_bytes(sb[8..12].try_into().unwrap())
            {
                continue;
            }
            assert!(sb[HEADER..].iter().all(|byte| *byte == 0));
            let generation = u64::from_le_bytes(sb[12..20].try_into().unwrap());
            let count = u32::from_le_bytes(sb[36..40].try_into().unwrap()) as usize;
            let table_start = u64::from_le_bytes(sb[56..64].try_into().unwrap()) as usize;
            let table = &image[table_start * block..table_start * block + count * ENTRY];
            let objects = table
                .chunks_exact(ENTRY)
                .map(|entry| {
                    let start = u64::from_le_bytes(entry[16..24].try_into().unwrap()) as usize;
                    let len = u32::from_le_bytes(entry[24..28].try_into().unwrap()) as usize;
                    let name_len = u16::from_le_bytes(entry[36..38].try_into().unwrap()) as usize;
                    assert!(name_len <= NAME_MAX);
                    Object {
                        id: u64::from_le_bytes(entry[0..8].try_into().unwrap()),
                        epoch: u64::from_le_bytes(entry[8..16].try_into().unwrap()),
                        name: String::from_utf8(entry[40..40 + name_len].to_vec()).unwrap(),
                        data: image[start * block..start * block + len].to_vec(),
                    }
                })
                .collect();
            if best.as_ref().is_none_or(|(best, _)| generation > *best) {
                best = Some((generation, objects));
            }
        }
        best.expect("a valid version 3 superblock")
    }
}

/// The geometry the fixture was captured on.
fn fixture_geometry() -> BlockGeometry {
    BlockGeometry::new(BlockDeviceId::new(63), 512, 64, 8, false).unwrap()
}

/// Every write is one block, so a crash plan can keep any subset of a commit's blocks.
fn one_block_geometry() -> BlockGeometry {
    BlockGeometry::new(BlockDeviceId::new(64), 512, 64, 1, false).unwrap()
}

fn newest_slot_version(image: &[u8]) -> u16 {
    let versions = [&image[..512], &image[512..1024]].map(|slot| {
        let generation = u64::from_le_bytes(slot[12..20].try_into().unwrap());
        (generation, superblock_format_version(slot).unwrap())
    });
    versions.iter().max().unwrap().1
}

/// Asserts `store` holds exactly `objects`, as files in the root folder.
fn assert_holds<D: BlockDevice>(store: &ObjectStore<D>, objects: &[legacy::Object]) {
    assert_eq!(store.objects().len(), objects.len());
    for object in objects {
        assert_eq!(store.read_object_by_id(object.id).unwrap(), object.data);
        assert_eq!(store.epoch_of(object.id).unwrap(), object.epoch);
        let child = store.lookup(ROOT_FOLDER_ID, &object.name).unwrap();
        assert_eq!(
            (child.id, child.kind, child.len),
            (object.id, ObjectKind::File, object.data.len())
        );
    }
    assert_eq!(store.list(ROOT_FOLDER_ID).unwrap().len(), objects.len());
}

/// Reads `len` bytes of `id` the way a client of the storage service does.
fn service_read(store: &mut ObjectStore<FakeBlockDevice>, id: u64, len: usize) -> Vec<u8> {
    let mut request = ObjectServiceRequest::new(1, OBJECT_OP_READ_AT, id, len as u64);
    request.offset = 0;
    let (status, bytes) = serve(store, &request, &[], 1 << 20);
    assert_eq!(status, OBJECT_STATUS_OK);
    bytes.unwrap()
}

#[test]
fn the_captured_version_three_image_migrates_with_home_and_documents_intact() {
    let geometry = fixture_geometry();
    assert_eq!(newest_slot_version(FIXTURE), legacy::VERSION);
    let (old_generation, old_objects) = legacy::read_newest(FIXTURE, geometry);
    assert_eq!(old_objects.len(), 6, "{old_objects:?}");

    let mut device = FakeBlockDevice::from_durable_bytes(geometry, FIXTURE).unwrap();
    assert_eq!(probe(&mut device), Ok(Probe::Mountable));
    let (store, opened) = ObjectStore::open(device).unwrap();
    assert_eq!(opened, Opened::Mounted);
    assert_eq!(store.migrated_from(), Some(legacy::VERSION));
    assert_eq!(store.committed_generation(), old_generation + 1);
    assert_holds(&store, &old_objects);

    // The migration is durable: after a reboot the newest slot is version 4, the store
    // mounts without migrating again, and every object reads back.
    let image = store.into_inner().durable_bytes().to_vec();
    assert_eq!(newest_slot_version(&image), STORE_VERSION);
    let mut store =
        ObjectStore::mount(FakeBlockDevice::from_durable_bytes(geometry, &image).unwrap()).unwrap();
    assert_eq!(store.migrated_from(), None);
    assert_eq!(store.committed_generation(), old_generation + 1);
    assert_holds(&store, &old_objects);

    // Home and Documents read as the shell and Documents app read them.
    let home = DirectoryTable::decode(
        // The table's own id is the home folder's now (#509): read it from the store.
        &store.read_object_by_id(HOME_DIRECTORY_ID).unwrap()[..DIRECTORY_TABLE_BYTES],
    )
    .unwrap();
    let slot = home.find(b"notes.txt").unwrap();
    assert_eq!(home.entry(slot).unwrap().len, 6);
    assert_eq!(
        service_read(&mut store, entry_object_id(HOME_DIRECTORY_ID, slot), 64),
        b"hello\n"
    );
    let documents = DirectoryTable::decode(
        // The table's own id is the home folder's now (#509): read it from the store.
        &store.read_object_by_id(DOCUMENTS_DIRECTORY_ID).unwrap()[..DIRECTORY_TABLE_BYTES],
    )
    .unwrap();
    let slot = documents.find(b"letter.txt").unwrap();
    assert_eq!(
        service_read(
            &mut store,
            entry_object_id(DOCUMENTS_DIRECTORY_ID, slot),
            64
        ),
        b"Dear Ada,\n"
    );
    let audit: Vec<u8> = (0..1500u32).map(|n| (n % 251) as u8).collect();
    assert_eq!(service_read(&mut store, 0x004F_0001, 4096), audit);
    assert_eq!(service_read(&mut store, 0x10, 16), b"tmp");

    // Folders work on the migrated store, beside the old objects.
    let folder = store.create_folder(ROOT_FOLDER_ID, "Projects").unwrap();
    store.create_file(folder, "plan.txt").unwrap();
    store.commit().unwrap();
    let image = store.into_inner().durable_bytes().to_vec();
    let store =
        ObjectStore::mount(FakeBlockDevice::from_durable_bytes(geometry, &image).unwrap()).unwrap();
    assert_eq!(store.list(folder).unwrap().len(), 1);
    assert_eq!(store.objects().len(), old_objects.len() + 2);
}

fn sample_objects(tag: u8) -> Vec<legacy::Object> {
    vec![
        legacy::Object {
            id: 0x004D_0000,
            epoch: 3,
            name: String::from("o00000000004d0000"),
            data: vec![tag; 512],
        },
        legacy::Object {
            id: 0x004D_0001,
            epoch: 4,
            name: String::from("o00000000004d0001"),
            data: vec![tag ^ 0xFF; 700],
        },
        legacy::Object {
            id: 0x10,
            epoch: 7,
            name: String::from("tmp"),
            data: Vec::new(),
        },
    ]
}

/// A version 3 image with an older generation in slot 0 and the newest in slot 1.
fn legacy_image(geometry: BlockGeometry) -> (Vec<u8>, Vec<legacy::Object>) {
    let mut image = vec![0u8; geometry.capacity_bytes() as usize];
    let older = sample_objects(0x11);
    let newer = sample_objects(0x22);
    legacy::write_generation(&mut image, geometry, 0, 4, 8, &older);
    legacy::write_generation(&mut image, geometry, 1, 5, 9, &newer);
    (image, newer)
}

#[test]
fn an_encoded_version_three_image_migrates_its_newest_generation() {
    let geometry = one_block_geometry();
    let (image, newer) = legacy_image(geometry);
    assert_eq!(legacy::read_newest(&image, geometry), (5, newer.clone()));

    let store =
        ObjectStore::mount(FakeBlockDevice::from_durable_bytes(geometry, &image).unwrap()).unwrap();
    assert_eq!(store.migrated_from(), Some(legacy::VERSION));
    assert_eq!(store.committed_generation(), 6);
    assert_holds(&store, &newer);
    // A new object after the migration takes an epoch no version 3 object had.
    let mut store = store;
    let folder = store.create_folder(ROOT_FOLDER_ID, "new").unwrap();
    assert!(store.epoch_of(folder).unwrap() >= 9);
}

#[test]
fn a_migrated_store_whose_new_generation_is_damaged_falls_back_and_migrates_again() {
    let geometry = one_block_geometry();
    let (image, newer) = legacy_image(geometry);
    let store =
        ObjectStore::mount(FakeBlockDevice::from_durable_bytes(geometry, &image).unwrap()).unwrap();
    let mut migrated = store.into_inner().durable_bytes().to_vec();
    // Generation 6 went to slot 0, beside the version 3 generation 5 in slot 1.
    assert_eq!(
        superblock_format_version(&migrated[..512]),
        Some(STORE_VERSION)
    );
    assert_eq!(
        superblock_format_version(&migrated[512..1024]),
        Some(legacy::VERSION)
    );
    migrated[8] ^= 0xFF;
    let store =
        ObjectStore::mount(FakeBlockDevice::from_durable_bytes(geometry, &migrated).unwrap())
            .unwrap();
    assert_eq!(store.migrated_from(), Some(legacy::VERSION));
    assert_eq!(store.committed_generation(), 6);
    assert_holds(&store, &newer);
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

#[test]
fn a_crash_at_any_point_of_the_migration_leaves_the_objects_readable() {
    let geometry = one_block_geometry();
    let (image, newer) = legacy_image(geometry);

    // How many writes and flushes the migration's commit issues.
    let clean = FaultDevice::from_image(geometry, &image);
    ObjectStore::mount(clean.clone()).unwrap();
    let ops = clean.log().len();
    let writes = clean
        .log()
        .iter()
        .filter(|op| matches!(op.kind, OpKind::Write { .. }))
        .count();
    // Three payloads, the table and the superblock, each one block; two flushes.
    assert_eq!((writes, ops), (5, 7));

    let mut outcomes = [0usize; 2];
    for crash_at in 0..ops {
        let device = FaultDevice::from_image_with(
            geometry,
            &image,
            FaultConfig {
                power_loss_at_op: Some(crash_at),
                ..FaultConfig::default()
            },
        );
        assert!(ObjectStore::mount(device.clone()).is_err(), "op {crash_at}");
        for plan in subsets(device.pending().len()) {
            let crashed = device.crash_image(&plan);
            let store = ObjectStore::mount(
                FakeBlockDevice::from_durable_bytes(geometry, &crashed).unwrap(),
            )
            .unwrap_or_else(|error| panic!("op {crash_at} plan {plan:?}: {error:?}"));
            assert_holds(&store, &newer);
            assert_eq!(store.committed_generation(), 6);
            // Either the version 3 generation survived and migrated again now, or the
            // version 4 one was already durable.
            outcomes[usize::from(store.migrated_from().is_none())] += 1;
        }
    }
    assert!(
        outcomes[0] > 0 && outcomes[1] > 0,
        "both outcomes: {outcomes:?}"
    );
}
