//! Offline v4-to-SlateFS migration (FS3, #548): `docs/SLATEFS-CORE.md` section 8.
//!
//! Captured v4 images (the pre-#509 home tables at two disk sizes, and the version 3 image)
//! and stores built here with the v4 store's own code are migrated to a second, freshly
//! formatted device and verified. Every test that migrates also checks the source device
//! received no write and no flush and holds exactly its old bytes, including the refusals.
//! Negative controls show the checks notice what they are for: the v4 mount without the
//! overlay writes the source, a damaged target page and a wrong manifest digest fail
//! verification, and the engine's import refuses identities it must not take.

mod slatefs_testkit;

use std::collections::BTreeMap;

use clean_slate_block::fake::FakeBlockDevice;
use clean_slate_block::fault_device::{FailedWrite, FaultConfig, FaultDevice};
use clean_slate_block::{
    BlockDevice, BlockDeviceId, BlockGeometry, BlockIoError, BlockTransportError,
};
use clean_slate_native_abi::directory::{
    app_state_directory_id, entry_object_id, DirectoryTable, DOCUMENTS_DIRECTORY_ID,
    HOME_DIRECTORY_ID,
};
use clean_slate_service_fixtures::audit_service::AUDIT_STORE_DIRECTORY_ID;
use clean_slate_store::home_migration::migrate_home_tables;
use clean_slate_store::slatefs::{
    commit_objects, read_objects, session_end_space, DatasetClass, MountOptions, NameCheck,
    ObjectError, ObjectKind, Scope, SessionEndSpace, Volume, OBJECT_ID_BASE, PAGE_SIZE,
    SECURITY_CLASS_TAG,
};
use clean_slate_store::slatefs_migrate::{
    blockers, manifest_digest, migrate, target_space, verify, Activation, Blocker, Conflict,
    DatasetRole, Manifest, MigrationError, MigrationNames, Origin, SkipReason, LINUX_TMP_FIRST_ID,
};
use clean_slate_store::{ObjectStore, ROOT_FOLDER_ID, TREE_ID_BASE};
use slatefs_testkit::{format_device, Disk};

const PRE_509: &[u8] = include_bytes!("fixtures/home_tables_v4.img");
const V3: &[u8] = include_bytes!("fixtures/v3_home_documents.img");
const LANE_DISK_BLOCKS: &[u8] = include_bytes!("fixtures/home_tables_v4_64mib.blocks");
const TARGET: Disk = Disk::new(512, 512, 2048);

/// The target's names: the names crate (#535), its NFC check and its runtime normaliser.
struct Nfc;

impl NameCheck for Nfc {
    fn unicode_version(&self) -> u32 {
        clean_slate_names::UNICODE_VERSION
    }

    fn is_nfc(&self, name: &str) -> bool {
        clean_slate_names::validate(name.as_bytes()).is_ok()
    }
}

impl MigrationNames for Nfc {
    fn normalise(&self, raw: &[u8]) -> Option<Vec<u8>> {
        clean_slate_names::normalize(raw)
            .ok()
            .map(|name| name.as_bytes().to_vec())
    }
}

/// A source device that counts every write and flush it is asked for.
struct Watched {
    inner: FakeBlockDevice,
    writes: u64,
    flushes: u64,
}

impl Watched {
    /// The source attached read-only, as the cutover lane (#554) attaches it.
    fn read_only(blocks: u64, image: &[u8]) -> Self {
        let geometry = BlockGeometry::new(BlockDeviceId::new(548), 512, blocks, 8, true).unwrap();
        Self::new(geometry, image)
    }

    fn new(geometry: BlockGeometry, image: &[u8]) -> Self {
        Self {
            inner: FakeBlockDevice::from_durable_bytes(geometry, image).unwrap(),
            writes: 0,
            flushes: 0,
        }
    }

    /// The device received reads only and holds exactly `image`.
    fn assert_untouched(&self, image: &[u8]) {
        assert_eq!(
            (self.writes, self.flushes),
            (0, 0),
            "the source was written"
        );
        assert!(self.inner.durable_bytes() == image, "the source changed");
    }
}

impl BlockDevice for Watched {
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
        self.writes += 1;
        self.inner.write_blocks(lba, blocks, buffer)
    }

    fn flush(&mut self) -> Result<(), BlockIoError> {
        self.flushes += 1;
        self.inner.flush()
    }
}

fn geometry(blocks: u64) -> BlockGeometry {
    BlockGeometry::new(BlockDeviceId::new(548), 512, blocks, 8, false).unwrap()
}

fn target() -> Volume<FaultDevice> {
    let mut device = TARGET.device(FaultConfig::default());
    format_device(&mut device, &TARGET).unwrap();
    Volume::mount(device, MountOptions::default()).unwrap()
}

/// A v4 store built here: `build` stages into a freshly formatted store, then one commit.
fn v4_image(blocks: u64, build: impl FnOnce(&mut ObjectStore<FakeBlockDevice>)) -> Vec<u8> {
    let device = FakeBlockDevice::new(geometry(blocks)).unwrap();
    let mut store = ObjectStore::format(device).unwrap();
    build(&mut store);
    store.commit().unwrap();
    store.into_inner().durable_bytes().to_vec()
}

fn lane_disk() -> (BlockGeometry, Vec<u8>) {
    const BLOCKS: u64 = 64 * 1024 * 1024 / 512;
    let mut image = vec![0u8; BLOCKS as usize * 512];
    for block in LANE_DISK_BLOCKS.chunks_exact(8 + 512) {
        let lba = u64::from_le_bytes(block[..8].try_into().unwrap()) as usize;
        image[lba * 512..(lba + 1) * 512].copy_from_slice(&block[8..]);
    }
    (geometry(BLOCKS), image)
}

/// Every file of a dataset by path from its root, and every folder (bytes `None`).
fn dataset_tree(
    volume: &mut Volume<FaultDevice>,
    dataset: u64,
) -> BTreeMap<String, Option<Vec<u8>>> {
    read_objects(volume, &Nfc, |reader| {
        let scope = Scope::dataset(dataset);
        let mut out = BTreeMap::new();
        let mut folders = vec![(dataset, String::new())];
        while let Some((folder, path)) = folders.pop() {
            let mut after: Option<Vec<u8>> = None;
            loop {
                let page = reader.list(&scope, folder, after.as_deref(), 64, None)?;
                let Some(last) = page.last() else { break };
                after = Some(last.name.clone());
                for child in page {
                    let name = String::from_utf8(child.name.clone()).unwrap();
                    let child_path = if path.is_empty() {
                        name
                    } else {
                        format!("{path}/{name}")
                    };
                    match child.kind {
                        ObjectKind::Folder => {
                            out.insert(child_path.clone(), None);
                            folders.push((child.id, child_path));
                        }
                        ObjectKind::File => {
                            let mut bytes = vec![0u8; child.length as usize];
                            let mut done = 0;
                            while done < bytes.len() {
                                let end = (done + 65536).min(bytes.len());
                                done += reader.read_at(
                                    &scope,
                                    child.id,
                                    child.epoch,
                                    done as u64,
                                    &mut bytes[done..end],
                                )?;
                            }
                            out.insert(child_path, Some(bytes));
                        }
                    }
                }
            }
        }
        Ok(out)
    })
    .unwrap()
}

fn dataset_of(manifest: &Manifest, role: DatasetRole) -> u64 {
    manifest
        .datasets
        .iter()
        .find(|d| d.role == role)
        .unwrap_or_else(|| panic!("no {role:?} dataset"))
        .dataset
}

/// The v4 objects as the migration reads them: the source mounted on a copy, converted.
fn converted_objects(geometry: BlockGeometry, image: &[u8]) -> Vec<(u64, u64)> {
    let mut store =
        ObjectStore::mount(FakeBlockDevice::from_durable_bytes(geometry, image).unwrap()).unwrap();
    migrate_home_tables(&mut store).unwrap();
    store
        .objects()
        .iter()
        .map(|o| (o.id(), o.epoch()))
        .collect()
}

/// Every converted v4 object is in the manifest: an entry, an alias's table, or skipped;
/// and no table entry of the captured images held bytes past its recorded length.
fn assert_accounted(manifest: &Manifest, objects: &[(u64, u64)]) {
    let tails: Vec<(u64, u64)> = manifest
        .entries
        .iter()
        .filter(|e| e.dropped_tail > 0)
        .map(|e| (e.source_id, e.dropped_tail))
        .collect();
    assert_eq!(tails, [], "dropped tails");
    for &(id, epoch) in objects {
        let entry = manifest
            .entries
            .iter()
            .any(|e| e.source_id == id && e.source_epoch == epoch);
        let alias = manifest.aliases.iter().any(|a| a.fixed == id);
        let skipped = manifest
            .skipped
            .iter()
            .any(|s| s.source_id == id && s.source_epoch == epoch);
        assert!(
            entry || alias || skipped,
            "v4 object {id:#x} is not accounted for"
        );
    }
}

/// The pre-#509 fixture's home files, from `tests/home_migration.rs`.
fn pre_509_home() -> BTreeMap<String, Option<Vec<u8>>> {
    let save: Vec<u8> = (0..2000u32).map(|n| (n * 7) as u8).collect();
    [
        ("home", None),
        ("home/Documents", None),
        ("home/notes.txt", Some(b"remember the milk\n".to_vec())),
        ("home/doomsav0.dsg", Some(save)),
        ("home/empty", Some(Vec::new())),
        ("home/short.txt", Some(b"keep".to_vec())),
        (
            "home/Documents~1",
            Some(b"a file, not the folder\n".to_vec()),
        ),
        ("home/caf_", Some(b"latin-1 name\n".to_vec())),
        (
            "home/Documents/letter.txt",
            Some(b"Dear Sir,\nI write to complain.\n".to_vec()),
        ),
        (
            "home/Documents/plan.md",
            Some(b"# Plan\n1. folders\n".to_vec()),
        ),
    ]
    .into_iter()
    .map(|(path, bytes)| (path.to_owned(), bytes))
    .collect()
}

#[test]
fn the_captured_pre_509_image_migrates_through_the_home_conversion_and_verifies() {
    let mut source = Watched::new(geometry(256), PRE_509);
    let mut volume = target();
    let migration = migrate(&mut source, &mut volume, &Nfc).unwrap();
    source.assert_untouched(PRE_509);
    let manifest = &migration.manifest;

    let user = dataset_of(manifest, DatasetRole::User);
    let mut home = dataset_tree(&mut volume, user);
    home.retain(|path, _| path.starts_with("home"));
    assert_eq!(home, pre_509_home());
    assert_accounted(manifest, &converted_objects(geometry(256), PRE_509));
    verify(&mut volume, manifest, &Nfc).unwrap();
    // Fixed launch IDs need aliases, which the engine does not have: activation fails closed.
    let Activation::Refused(blockers) = &migration.activation else {
        panic!("activation must be refused: {:?}", migration.activation);
    };
    assert!(blockers
        .iter()
        .any(|b| matches!(b, Blocker::AliasesUnsupported { .. })));
    let aliased: Vec<u64> = manifest.aliases.iter().map(|a| a.fixed).collect();
    assert!(aliased.contains(&HOME_DIRECTORY_ID) && aliased.contains(&DOCUMENTS_DIRECTORY_ID));
    // The fixture's audit object has no table naming it; the audit capability reached it by
    // range, so it is on the target, recovered, with its bytes.
    let audit_bytes =
        ObjectStore::mount(FakeBlockDevice::from_durable_bytes(geometry(256), PRE_509).unwrap())
            .unwrap()
            .read_object_by_id(AUDIT_STORE_DIRECTORY_ID + 1)
            .unwrap();
    let audit = dataset_of(manifest, DatasetRole::Audit);
    assert_eq!(
        dataset_tree(&mut volume, audit).get("recovered-4f0001"),
        Some(&Some(audit_bytes))
    );
    assert!(manifest.skipped.is_empty());
}

#[test]
fn the_captured_version_3_image_migrates_through_both_conversions() {
    let mut source = Watched::new(geometry(64), V3);
    let mut volume = target();
    let migration = migrate(&mut source, &mut volume, &Nfc).unwrap();
    // The version 3 mount commits its conversion: only the overlay saw it.
    source.assert_untouched(V3);
    let manifest = &migration.manifest;
    let user = dataset_of(manifest, DatasetRole::User);
    let tree = dataset_tree(&mut volume, user);
    assert_eq!(tree.get("home"), Some(&None));
    assert_eq!(tree.get("home/Documents"), Some(&None));
    assert!(tree.keys().filter(|path| path.starts_with("home/")).count() > 1);
    assert_accounted(manifest, &converted_objects(geometry(64), V3));
    verify(&mut volume, manifest, &Nfc).unwrap();
}

#[test]
fn the_captured_lane_disk_migrates_and_verifies() {
    let (geometry, image) = lane_disk();
    let mut source = Watched::new(geometry, &image);
    let mut volume = target();
    let migration = migrate(&mut source, &mut volume, &Nfc).unwrap();
    source.assert_untouched(&image);
    let user = dataset_of(&migration.manifest, DatasetRole::User);
    let mut home = dataset_tree(&mut volume, user);
    home.retain(|path, _| path.starts_with("home"));
    assert_eq!(home, pre_509_home());
    assert_accounted(&migration.manifest, &converted_objects(geometry, &image));
}

#[test]
fn tree_identities_are_kept_and_the_high_water_starts_above_every_source_epoch() {
    let mut ids = BTreeMap::new();
    let image = v4_image(1024, |store| {
        let home = store.create_folder(ROOT_FOLDER_ID, "home").unwrap();
        let documents = store.create_folder(home, "Documents").unwrap();
        let a = store.create_folder(home, "a").unwrap();
        let b = store.create_folder(a, "b").unwrap();
        let file = store.create_file(b, "deep.txt").unwrap();
        store.write_object(file, "deep.txt", b"deep bytes").unwrap();
        let gone = store.create_file(documents, "gone").unwrap();
        store.delete_object(gone).unwrap();
        // A folder made later, then the older folder moved into it: a child's epoch below
        // its parent's, so the import cannot go in epoch order.
        let c = store.create_folder(home, "c").unwrap();
        store.rename(home, "a", c, "a").unwrap();
        ids.extend([("home", home), ("a", a), ("b", b), ("c", c), ("deep", file)]);
    });
    let next_epoch = {
        let store = ObjectStore::mount(
            FakeBlockDevice::from_durable_bytes(geometry(1024), &image).unwrap(),
        )
        .unwrap();
        store.next_epoch()
    };
    let mut source = Watched::new(geometry(1024), &image);
    let mut volume = target();
    let migration = migrate(&mut source, &mut volume, &Nfc).unwrap();
    source.assert_untouched(&image);
    let manifest = &migration.manifest;
    assert_eq!(manifest.high_water, next_epoch - 1);
    assert!(ids["a"] < ids["c"]);
    for &id in ids.values() {
        let entry = manifest.entries.iter().find(|e| e.source_id == id).unwrap();
        assert_eq!(entry.origin, Origin::Tree);
        assert_eq!(
            (entry.target_id, entry.target_epoch),
            (id, id - TREE_ID_BASE)
        );
    }
    let user = dataset_of(manifest, DatasetRole::User);
    let tree = dataset_tree(&mut volume, user);
    assert_eq!(
        tree.get("home/c/a/b/deep.txt"),
        Some(&Some(b"deep bytes".to_vec()))
    );
    // Every dataset ID, and every ID allocated after the migration, is above every epoch the
    // source issued, the deleted file's included.
    assert!(manifest.datasets.iter().all(|d| d.epoch > next_epoch - 1));
    let (made, _) = commit_objects(&mut volume, &Nfc, |writer| {
        writer.create(
            &Scope::dataset(user),
            ids["home"],
            b"new",
            ObjectKind::File,
            None,
        )
    })
    .unwrap();
    assert!(made.epoch > next_epoch - 1);
    assert!(manifest.entries.iter().all(|e| e.target_id < made.id));
    assert!(volume.volume_record().object_epoch_high_water >= made.epoch);
}

#[test]
fn legacy_names_are_normalised_to_nfc() {
    let image = v4_image(256, |store| {
        let home = store.create_folder(ROOT_FOLDER_ID, "home").unwrap();
        let file = store.create_file(home, "cafe\u{301}").unwrap();
        store
            .write_object(file, "cafe\u{301}", b"decomposed")
            .unwrap();
    });
    let mut source = Watched::new(geometry(256), &image);
    let mut volume = target();
    let migration = migrate(&mut source, &mut volume, &Nfc).unwrap();
    source.assert_untouched(&image);
    let user = dataset_of(&migration.manifest, DatasetRole::User);
    let tree = dataset_tree(&mut volume, user);
    assert_eq!(
        tree.get("home/caf\u{e9}"),
        Some(&Some(b"decomposed".to_vec()))
    );
    assert!(!tree.contains_key("home/cafe\u{301}"));
}

#[test]
fn an_nfc_collision_is_reported_and_nothing_is_written() {
    let mut ids = Vec::new();
    let image = v4_image(256, |store| {
        let home = store.create_folder(ROOT_FOLDER_ID, "home").unwrap();
        for name in ["caf\u{e9}", "cafe\u{301}"] {
            let file = store.create_file(home, name).unwrap();
            store.write_object(file, name, name.as_bytes()).unwrap();
            ids.push(file);
        }
    });
    let mut source = Watched::new(geometry(256), &image);
    let mut volume = target();
    let before = volume.generation();
    let error = migrate(&mut source, &mut volume, &Nfc).unwrap_err();
    assert_eq!(
        error,
        MigrationError::Conflicts(vec![Conflict::NameCollision {
            first: ids[0],
            second: ids[1],
            name: "caf\u{e9}".as_bytes().to_vec(),
        }])
    );
    source.assert_untouched(&image);
    assert_eq!(volume.generation(), before, "the target was written");
}

#[test]
fn malformed_names_and_tables_are_conflicts() {
    let state = app_state_directory_id(7);
    let broken = app_state_directory_id(8);
    let image = v4_image(256, |store| {
        let mut table = DirectoryTable::empty();
        table.create_at(0, b"caf\xe9").unwrap();
        store.write_object(state, "state", &table.encode()).unwrap();
        store
            .write_object(entry_object_id(state, 0), "entry", b"x")
            .unwrap();
        store.write_object(broken, "broken", &[0x55; 512]).unwrap();
        store
            .write_object(LINUX_TMP_FIRST_ID, "a/b", b"tmp")
            .unwrap();
    });
    let mut source = Watched::new(geometry(256), &image);
    let mut volume = target();
    let before = volume.generation();
    let MigrationError::Conflicts(conflicts) = migrate(&mut source, &mut volume, &Nfc).unwrap_err()
    else {
        panic!("conflicts expected");
    };
    assert!(conflicts.contains(&Conflict::MalformedName {
        source: entry_object_id(state, 0),
        name: b"caf\xe9".to_vec(),
    }));
    assert!(conflicts.contains(&Conflict::MalformedName {
        source: LINUX_TMP_FIRST_ID,
        name: b"a/b".to_vec(),
    }));
    assert!(conflicts.contains(&Conflict::MalformedTable { table: broken }));
    assert_eq!(conflicts.len(), 3);
    source.assert_untouched(&image);
    assert_eq!(volume.generation(), before);
}

#[test]
fn corrupt_blank_and_unknown_sources_are_refused_untouched() {
    let mut corrupt = PRE_509.to_vec();
    // Both superblock slots damaged: no generation is intact.
    corrupt[100] ^= 1;
    corrupt[512 + 100] ^= 1;
    let blank = vec![0u8; PRE_509.len()];
    let mut foreign = vec![0u8; PRE_509.len()];
    foreign[..512].fill(0xA5);
    foreign[512..1024].fill(0x5A);
    for image in [corrupt, blank, foreign] {
        let mut source = Watched::new(geometry(256), &image);
        let mut volume = target();
        let before = volume.generation();
        assert!(matches!(
            migrate(&mut source, &mut volume, &Nfc),
            Err(MigrationError::Source(_))
        ));
        source.assert_untouched(&image);
        assert_eq!(volume.generation(), before);
    }
}

#[test]
fn unknown_ownership_is_not_migrated_and_refuses_activation() {
    let mut unknown = Vec::new();
    let image = v4_image(256, |store| {
        store.create_folder(ROOT_FOLDER_ID, "home").unwrap();
        store
            .write_object(0x0012_3456, "mystery", b"whose?")
            .unwrap();
        let projects = store.create_folder(ROOT_FOLDER_ID, "projects").unwrap();
        let plan = store.create_file(projects, "plan").unwrap();
        store.write_object(plan, "plan", b"secret").unwrap();
        unknown.extend([0x0012_3456, projects, plan]);
    });
    let mut source = Watched::new(geometry(256), &image);
    let mut volume = target();
    let migration = migrate(&mut source, &mut volume, &Nfc).unwrap();
    source.assert_untouched(&image);
    let manifest = &migration.manifest;
    for id in &unknown {
        assert!(manifest
            .skipped
            .iter()
            .any(|s| s.source_id == *id && s.reason == SkipReason::UnknownOwnership));
        assert!(!manifest.entries.iter().any(|e| e.source_id == *id));
    }
    let Activation::Refused(blockers) = &migration.activation else {
        panic!("unknown ownership must refuse activation");
    };
    let mut expected = unknown.clone();
    expected.sort_unstable();
    assert!(blockers.contains(&Blocker::UnknownOwnership { sources: expected }));
    // Nothing of it reached the target.
    let user = dataset_of(manifest, DatasetRole::User);
    assert_eq!(
        dataset_tree(&mut volume, user).keys().collect::<Vec<_>>(),
        ["home"]
    );
}

#[test]
fn app_state_tmp_and_audit_tables_map_to_their_datasets() {
    let state = app_state_directory_id(7);
    let image = v4_image(256, |store| {
        let mut table = DirectoryTable::empty();
        table.create_at(0, b"settings").unwrap();
        table.entry_mut(0).unwrap().len = 4;
        table.create_at(3, b"never written").unwrap();
        store.write_object(state, "state", &table.encode()).unwrap();
        // Bytes past the recorded length were never recorded.
        store
            .write_object(entry_object_id(state, 0), "e0", b"keep these not")
            .unwrap();
        store
            .write_object(entry_object_id(state, 5), "e5", b"no name")
            .unwrap();
        let mut audit = DirectoryTable::empty();
        audit.create_at(0, b"segment-0").unwrap();
        audit.entry_mut(0).unwrap().len = 5;
        store
            .write_object(AUDIT_STORE_DIRECTORY_ID, "audit", &audit.encode())
            .unwrap();
        store
            .write_object(entry_object_id(AUDIT_STORE_DIRECTORY_ID, 0), "a0", b"chain")
            .unwrap();
        store
            .write_object(LINUX_TMP_FIRST_ID + 1, "cafe\u{301}.txt", b"tmp bytes")
            .unwrap();
    });
    let mut source = Watched::new(geometry(256), &image);
    let mut volume = target();
    let migration = migrate(&mut source, &mut volume, &Nfc).unwrap();
    source.assert_untouched(&image);
    let manifest = &migration.manifest;

    let app = manifest
        .datasets
        .iter()
        .find(|d| d.role == DatasetRole::AppState(7))
        .unwrap();
    assert_eq!((app.class, app.owner), (DatasetClass::App, 7));
    let files = dataset_tree(&mut volume, app.dataset);
    assert_eq!(files.get("settings"), Some(&Some(b"keep".to_vec())));
    assert_eq!(files.get("never written"), Some(&Some(Vec::new())));
    // An entry object no slot names is still in the directory's range: recovered whole.
    let recovered = format!("recovered-{:x}", entry_object_id(state, 5));
    assert_eq!(files.get(&recovered), Some(&Some(b"no name".to_vec())));
    assert_eq!(files.len(), 3);
    assert!(manifest.skipped.is_empty());

    let audit = dataset_of(manifest, DatasetRole::Audit);
    assert_eq!(
        dataset_tree(&mut volume, audit).get("segment-0"),
        Some(&Some(b"chain".to_vec()))
    );
    let tmp = dataset_of(manifest, DatasetRole::Tmp);
    assert_eq!(
        dataset_tree(&mut volume, tmp).get("tmp/caf\u{e9}.txt"),
        Some(&Some(b"tmp bytes".to_vec()))
    );
    let aliased: Vec<u64> = manifest.aliases.iter().map(|a| a.fixed).collect();
    assert_eq!(
        aliased,
        [LINUX_TMP_FIRST_ID + 1, AUDIT_STORE_DIRECTORY_ID, state]
    );
    let Activation::Refused(blockers) = &migration.activation else {
        panic!("app state needs folder grants");
    };
    assert!(blockers.contains(&Blocker::FolderGrantsUnsupported { apps: vec![7] }));
    assert!(blockers.contains(&Blocker::AliasesUnsupported { aliases: 3 }));
    // `settings` recorded 4 bytes of a 14-byte object: the 10 not copied are recorded and
    // block activation; the audit entry recorded all 5 of its bytes.
    let tail = |source: u64| {
        manifest
            .entries
            .iter()
            .find(|e| e.source_id == source)
            .unwrap()
            .dropped_tail
    };
    assert_eq!(tail(entry_object_id(state, 0)), 10);
    assert_eq!(tail(entry_object_id(AUDIT_STORE_DIRECTORY_ID, 0)), 0);
    assert!(blockers.contains(&Blocker::DroppedTails {
        sources: vec![entry_object_id(state, 0)]
    }));
}

#[test]
fn an_empty_store_migrates_to_an_activatable_empty_target() {
    let image = v4_image(256, |_| {});
    let mut source = Watched::new(geometry(256), &image);
    let mut volume = target();
    let migration = migrate(&mut source, &mut volume, &Nfc).unwrap();
    source.assert_untouched(&image);
    assert!(migration.activation.is_ready());
    assert!(migration.manifest.datasets.is_empty() && migration.manifest.entries.is_empty());
    assert!(blockers(&migration.manifest).is_empty());
    assert!(verify(&mut volume, &migration.manifest, &Nfc)
        .unwrap()
        .is_ready());
}

#[test]
fn a_target_that_is_not_empty_is_refused_unwritten() {
    let mut volume = target();
    commit_objects(&mut volume, &Nfc, |writer| {
        writer.create_dataset(DatasetClass::User, 0)
    })
    .unwrap();
    let before = volume.generation();
    let mut source = Watched::new(geometry(256), PRE_509);
    assert_eq!(
        migrate(&mut source, &mut volume, &Nfc),
        Err(MigrationError::TargetNotEmpty)
    );
    source.assert_untouched(PRE_509);
    assert_eq!(volume.generation(), before);
}

#[test]
fn a_target_that_runs_out_of_space_fails_and_leaves_the_source_identical() {
    let big: Vec<u8> = (0..1_500_000u32).map(|n| (n % 251) as u8).collect();
    let image = v4_image(8192, |store| {
        let home = store.create_folder(ROOT_FOLDER_ID, "home").unwrap();
        let file = store.create_file(home, "big").unwrap();
        store.write_object(file, "big", &big).unwrap();
    });
    let small = Disk::new(512, 512, 256);
    let mut device = small.device(FaultConfig::default());
    format_device(&mut device, &small).unwrap();
    let mut volume = Volume::mount(device, MountOptions::default()).unwrap();
    let mut source = Watched::new(geometry(8192), &image);
    assert_eq!(
        migrate(&mut source, &mut volume, &Nfc),
        Err(MigrationError::OutOfSpace(SessionEndSpace {
            available: 99,
            required: 68
        }))
    );
    source.assert_untouched(&image);
    // What a partial target looks like: the high-water commit landed and part of the import
    // with it; the big file did not fit. No verdict exists for it (`migrate` returned none),
    // a fresh migration refuses it, and `verify` against an empty manifest fails (the target
    // holds datasets the manifest does not).
    let next_epoch =
        ObjectStore::mount(FakeBlockDevice::from_durable_bytes(geometry(8192), &image).unwrap())
            .unwrap()
            .next_epoch();
    // The high-water commit landed (the dataset roots allocated above it since).
    assert!(volume.volume_record().object_epoch_high_water >= next_epoch - 1);
    let mut again = Watched::new(geometry(8192), &image);
    assert_eq!(
        migrate(&mut again, &mut volume, &Nfc),
        Err(MigrationError::TargetNotEmpty)
    );
    assert!(verify(&mut volume, &Manifest::default(), &Nfc).is_err());
}

#[test]
fn negative_control_the_v4_mount_without_the_overlay_writes_the_source() {
    // What the overlay is for: the version 3 mount commits its conversion to the device.
    let store = ObjectStore::mount(Watched::new(geometry(64), V3)).unwrap();
    let source = store.into_inner();
    assert!(source.writes > 0 && source.flushes > 0);
    assert!(source.inner.durable_bytes() != V3);
}

#[test]
fn negative_control_verification_finds_a_damaged_page_and_a_wrong_digest() {
    let mut source = Watched::new(geometry(256), PRE_509);
    let mut volume = target();
    let migration = migrate(&mut source, &mut volume, &Nfc).unwrap();
    source.assert_untouched(PRE_509);
    let mut manifest = migration.manifest.clone();

    // A wrong digest in the manifest.
    let notes = manifest
        .entries
        .iter_mut()
        .find(|e| e.name == b"notes.txt")
        .unwrap();
    notes.sha256[0] ^= 1;
    let failure = verify(&mut volume, &manifest, &Nfc).unwrap_err();
    assert_eq!(failure.check, "bytes");

    // A damaged payload page on the target device.
    let mut image = volume.into_device().durable_image();
    let page = image
        .chunks(PAGE_SIZE)
        .position(|page| page.starts_with(b"remember the milk\n"))
        .unwrap();
    image[page * PAGE_SIZE + 3] ^= 0x20;
    let mut volume =
        Volume::mount(TARGET.device_from_image(&image), MountOptions::default()).unwrap();
    let notes = migration
        .manifest
        .entries
        .iter()
        .find(|e| e.name == b"notes.txt")
        .unwrap();
    let failure = verify(&mut volume, &migration.manifest, &Nfc).unwrap_err();
    assert_eq!(
        (failure.check, failure.source_id, failure.target_id),
        ("bytes unreadable", notes.source_id, notes.target_id)
    );
}

#[test]
fn the_engine_import_refuses_identities_it_must_not_take() {
    let mut volume = target();
    let (root, _) = commit_objects(&mut volume, &Nfc, |writer| {
        writer.create_dataset(DatasetClass::User, 0)
    })
    .unwrap();
    volume
        .commit(|tx| {
            let mut record = tx.volume_record();
            record.object_epoch_high_water = 100;
            tx.set_volume_record(record)
        })
        .unwrap();
    let scope = Scope::dataset(root.dataset);
    let import = |volume: &mut Volume<FaultDevice>, name: &[u8], id: u64, epoch: u64| {
        commit_objects(volume, &Nfc, |writer| {
            writer.import_object(&scope, root.id, name, ObjectKind::File, id, epoch)
        })
        .map(|(info, _)| info)
    };
    let before = volume.generation();
    // Above the high-water: an allocation could issue it.
    assert_eq!(
        import(&mut volume, b"x", OBJECT_ID_BASE + 101, 101),
        Err(ObjectError::InvalidName)
    );
    // Not base + epoch, and epoch 0.
    assert_eq!(
        import(&mut volume, b"x", OBJECT_ID_BASE + 51, 50),
        Err(ObjectError::InvalidName)
    );
    assert_eq!(
        import(&mut volume, b"x", OBJECT_ID_BASE, 0),
        Err(ObjectError::InvalidName)
    );
    // Held by the dataset's root folder.
    assert_eq!(
        import(&mut volume, b"x", root.id, root.epoch),
        Err(ObjectError::Conflict)
    );
    assert_eq!(volume.generation(), before, "a refused import wrote");

    let kept = import(&mut volume, b"kept", OBJECT_ID_BASE + 50, 50).unwrap();
    assert_eq!((kept.id, kept.epoch), (OBJECT_ID_BASE + 50, 50));
    assert_eq!(
        import(&mut volume, b"again", OBJECT_ID_BASE + 50, 50),
        Err(ObjectError::Conflict)
    );
    // Once anything was removed (a tombstone exists), the volume is no import target at all:
    // not the removed incarnation, and not a fresh epoch either.
    commit_objects(&mut volume, &Nfc, |writer| {
        writer.remove(&scope, root.id, b"kept", None)
    })
    .unwrap();
    let after_remove = volume.generation();
    assert_eq!(
        import(&mut volume, b"back", OBJECT_ID_BASE + 50, 50),
        Err(ObjectError::Unsupported)
    );
    assert_eq!(
        import(&mut volume, b"fresh", OBJECT_ID_BASE + 60, 60),
        Err(ObjectError::Unsupported)
    );
    assert_eq!(volume.generation(), after_remove, "a refused import wrote");
    // The high-water never moved for an import; allocation stays above it.
    assert_eq!(volume.volume_record().object_epoch_high_water, 100);
}

#[test]
fn read_only_sources_migrate_through_the_conversions() {
    for (blocks, image) in [(256, PRE_509), (64, V3)] {
        let mut source = Watched::read_only(blocks, image);
        assert!(source.geometry().is_read_only());
        let mut volume = target();
        let migration = migrate(&mut source, &mut volume, &Nfc).unwrap();
        source.assert_untouched(image);
        let user = dataset_of(&migration.manifest, DatasetRole::User);
        assert_eq!(dataset_tree(&mut volume, user).get("home"), Some(&None));
    }
}

#[test]
fn an_audit_object_no_table_names_is_recovered_not_dropped() {
    let image = v4_image(256, |store| {
        store
            .write_object(AUDIT_STORE_DIRECTORY_ID + 1, "audit-1", b"audit record")
            .unwrap();
    });
    let mut source = Watched::new(geometry(256), &image);
    let mut volume = target();
    let migration = migrate(&mut source, &mut volume, &Nfc).unwrap();
    source.assert_untouched(&image);
    let manifest = &migration.manifest;
    let audit = dataset_of(manifest, DatasetRole::Audit);
    assert_eq!(
        dataset_tree(&mut volume, audit),
        BTreeMap::from([(
            "recovered-4f0001".to_owned(),
            Some(b"audit record".to_vec())
        )])
    );
    let entry = manifest
        .entries
        .iter()
        .find(|e| e.source_id == AUDIT_STORE_DIRECTORY_ID + 1)
        .unwrap();
    assert_eq!(
        entry.origin,
        Origin::Recovered {
            table: AUDIT_STORE_DIRECTORY_ID
        }
    );
    assert!(manifest.skipped.is_empty());
    // The directory's fixed ID needs an alias: not activatable, and nothing was lost.
    assert!(!migration.activation.is_ready());
}

#[test]
fn a_retired_home_table_that_is_not_migrated_blocks_activation() {
    let image = v4_image(256, |store| {
        store.create_folder(ROOT_FOLDER_ID, "home").unwrap();
        store
            .write_object(HOME_DIRECTORY_ID, "old-table", &[7u8; 512])
            .unwrap();
    });
    let mut source = Watched::new(geometry(256), &image);
    let mut volume = target();
    let migration = migrate(&mut source, &mut volume, &Nfc).unwrap();
    source.assert_untouched(&image);
    assert!(migration
        .manifest
        .skipped
        .iter()
        .any(|s| s.source_id == HOME_DIRECTORY_ID
            && s.reason == SkipReason::RetiredHomeTable
            && s.size == 512));
    let Activation::Refused(blockers) = &migration.activation else {
        panic!("a skipped object with bytes must block activation");
    };
    assert!(blockers.contains(&Blocker::NotMigrated {
        sources: vec![HOME_DIRECTORY_ID]
    }));
}

/// A normaliser that returns its input: wrong for any non-NFC name.
struct Identity;

impl NameCheck for Identity {
    fn unicode_version(&self) -> u32 {
        clean_slate_names::UNICODE_VERSION
    }

    fn is_nfc(&self, name: &str) -> bool {
        clean_slate_names::validate(name.as_bytes()).is_ok()
    }
}

impl MigrationNames for Identity {
    fn normalise(&self, raw: &[u8]) -> Option<Vec<u8>> {
        Some(raw.to_vec())
    }
}

/// A normaliser that decomposes `é`: its output is not NFC.
struct Decomposing;

impl NameCheck for Decomposing {
    fn unicode_version(&self) -> u32 {
        clean_slate_names::UNICODE_VERSION
    }

    fn is_nfc(&self, name: &str) -> bool {
        clean_slate_names::validate(name.as_bytes()).is_ok()
    }
}

impl MigrationNames for Decomposing {
    fn normalise(&self, raw: &[u8]) -> Option<Vec<u8>> {
        let nfc = clean_slate_names::normalize(raw).ok()?;
        Some(nfc.as_str().replace('\u{e9}', "e\u{301}").into_bytes())
    }
}

#[test]
fn a_wrong_normaliser_is_a_conflict_before_the_target_is_written() {
    let mut ids = Vec::new();
    let image = v4_image(256, |store| {
        let home = store.create_folder(ROOT_FOLDER_ID, "home").unwrap();
        for name in ["caf\u{e9}", "cafe\u{301}"] {
            ids.push(store.create_file(home, name).unwrap());
        }
    });
    let names: [&dyn MigrationNames; 2] = [&Identity, &Decomposing];
    for (names, malformed) in names.into_iter().zip([
        vec![(ids[1], "cafe\u{301}")],
        vec![(ids[0], "caf\u{e9}"), (ids[1], "cafe\u{301}")],
    ]) {
        let mut source = Watched::new(geometry(256), &image);
        let mut volume = target();
        let before = volume.generation();
        let MigrationError::Conflicts(conflicts) =
            migrate(&mut source, &mut volume, names).unwrap_err()
        else {
            panic!("conflicts expected");
        };
        for (source_id, name) in malformed {
            assert!(
                conflicts.contains(&Conflict::MalformedName {
                    source: source_id,
                    name: name.as_bytes().to_vec(),
                }),
                "{conflicts:?}"
            );
        }
        source.assert_untouched(&image);
        assert_eq!(volume.generation(), before, "the target was written");
        assert_eq!(volume.volume_record().object_epoch_high_water, 0);
    }
}

#[test]
fn verification_refuses_anything_the_manifest_does_not_hold() {
    let mut source = Watched::new(geometry(256), PRE_509);
    let mut volume = target();
    let migration = migrate(&mut source, &mut volume, &Nfc).unwrap();
    source.assert_untouched(PRE_509);
    let user = dataset_of(&migration.manifest, DatasetRole::User);

    // An extra dataset with a file.
    let mut extra = Volume::mount(
        TARGET.device_from_image(&volume.into_device().durable_image()),
        MountOptions::default(),
    )
    .unwrap();
    let image_before_extra = extra.device().durable_image();
    commit_objects(&mut extra, &Nfc, |writer| {
        let root = writer.create_dataset(DatasetClass::User, 0)?;
        writer.create(
            &Scope::dataset(root.dataset),
            root.id,
            b"extra",
            ObjectKind::File,
            None,
        )
    })
    .unwrap();
    assert_eq!(
        verify(&mut extra, &migration.manifest, &Nfc)
            .unwrap_err()
            .check,
        "datasets"
    );

    // An extra object in a migrated dataset.
    let mut volume = Volume::mount(
        TARGET.device_from_image(&image_before_extra),
        MountOptions::default(),
    )
    .unwrap();
    commit_objects(&mut volume, &Nfc, |writer| {
        writer.create(
            &Scope::dataset(user),
            user,
            b"stowaway",
            ObjectKind::Folder,
            None,
        )
    })
    .unwrap();
    let failure = verify(&mut volume, &migration.manifest, &Nfc).unwrap_err();
    assert_eq!(
        (failure.check, failure.target_id),
        ("dataset objects", user)
    );
}

#[test]
fn tmp_and_the_probe_get_separate_scratch_datasets_and_app_row_zero_blocks() {
    let image = v4_image(256, |store| {
        store
            .write_object(LINUX_TMP_FIRST_ID, "scratch.txt", b"tmp")
            .unwrap();
        let probe = store
            .create_folder(ROOT_FOLDER_ID, "storage-probe")
            .unwrap();
        store.create_file(probe, "probe.bin").unwrap();
        let state = app_state_directory_id(0);
        store
            .write_object(state, "state", &DirectoryTable::empty().encode())
            .unwrap();
    });
    let mut source = Watched::new(geometry(256), &image);
    let mut volume = target();
    let migration = migrate(&mut source, &mut volume, &Nfc).unwrap();
    source.assert_untouched(&image);
    let manifest = &migration.manifest;
    let tmp = manifest
        .datasets
        .iter()
        .find(|d| d.role == DatasetRole::Tmp)
        .unwrap();
    let probe = manifest
        .datasets
        .iter()
        .find(|d| d.role == DatasetRole::Probe)
        .unwrap();
    assert_ne!(tmp.dataset, probe.dataset);
    assert_eq!(
        (tmp.class, probe.class),
        (DatasetClass::Scratch, DatasetClass::Scratch)
    );
    assert_eq!(
        dataset_tree(&mut volume, tmp.dataset)
            .keys()
            .collect::<Vec<_>>(),
        ["tmp", "tmp/scratch.txt"]
    );
    assert_eq!(
        dataset_tree(&mut volume, probe.dataset)
            .keys()
            .collect::<Vec<_>>(),
        ["storage-probe", "storage-probe/probe.bin"]
    );
    let Activation::Refused(blockers) = &migration.activation else {
        panic!("refused expected");
    };
    assert!(blockers.contains(&Blocker::AppOwnerZero));
}

// FIPS 180-4 examples: `abc` and the empty message.
#[test]
fn the_manifest_digest_is_sha256() {
    let hex = |digest: [u8; 32]| {
        digest
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    assert_eq!(
        hex(manifest_digest(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        hex(manifest_digest(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

#[test]
fn verification_refuses_a_manifest_whose_roles_or_aliases_were_edited() {
    let state = app_state_directory_id(7);
    let image = v4_image(256, |store| {
        let mut table = DirectoryTable::empty();
        table.create_at(0, b"settings").unwrap();
        table.entry_mut(0).unwrap().len = 4;
        store.write_object(state, "state", &table.encode()).unwrap();
        store
            .write_object(entry_object_id(state, 0), "e0", b"keep")
            .unwrap();
    });
    let mut source = Watched::new(geometry(256), &image);
    let mut volume = target();
    let migration = migrate(&mut source, &mut volume, &Nfc).unwrap();
    source.assert_untouched(&image);
    assert_eq!(
        migration.activation,
        Activation::Refused(vec![
            Blocker::AliasesUnsupported { aliases: 1 },
            Blocker::FolderGrantsUnsupported { apps: vec![7] },
        ])
    );
    // The reviewer's case: aliases cleared and the role relabelled, class and owner kept.
    let mut edited = migration.manifest.clone();
    edited.aliases.clear();
    edited.datasets[0].role = DatasetRole::Apps;
    assert_eq!(
        verify(&mut volume, &edited, &Nfc).unwrap_err().check,
        "dataset role"
    );
    // Aliases cleared alone: they are derived from the roles and entries and must match.
    let mut edited = migration.manifest.clone();
    edited.aliases.clear();
    assert_eq!(
        verify(&mut volume, &edited, &Nfc).unwrap_err().check,
        "aliases"
    );
    // A role listed twice.
    let mut edited = migration.manifest.clone();
    let twice = edited.datasets[0].clone();
    edited.datasets.push(twice);
    assert_eq!(
        verify(&mut volume, &edited, &Nfc).unwrap_err().check,
        "dataset role"
    );
    // The unedited manifest still verifies, to the same refusal.
    assert_eq!(
        verify(&mut volume, &migration.manifest, &Nfc).unwrap(),
        migration.activation
    );
}

/// An encrypted target (#546). With keys attached the migration writes, reads back and
/// verifies every file through the extents' ciphertext; without keys it is refused before
/// anything is written, never left as a partial target that fails verification.
fn encrypted_target() -> Volume<FaultDevice> {
    let device = TARGET.device(FaultConfig::default());
    let mut request = TARGET.format_request();
    request.features.incompatible |= clean_slate_store::slatefs::INCOMPAT_ENCRYPTED_EXTENTS;
    clean_slate_store::slatefs::format(&mut device.clone(), &request).unwrap();
    Volume::mount(device, MountOptions::default()).unwrap()
}

#[test]
fn the_lane_disk_migrates_onto_an_encrypted_target_and_verifies() {
    let (geometry, image) = lane_disk();
    let mut source = Watched::new(geometry, &image);
    let mut volume = encrypted_target();
    volume.attach_keys(slatefs_testkit::keys_for(&[0])).unwrap();
    let migration = migrate(&mut source, &mut volume, &Nfc).unwrap();
    source.assert_untouched(&image);
    let user = dataset_of(&migration.manifest, DatasetRole::User);
    let mut home = dataset_tree(&mut volume, user);
    home.retain(|path, _| path.starts_with("home"));
    assert_eq!(home, pre_509_home());
    assert!(verify(&mut volume, &migration.manifest, &Nfc).is_ok());
}

#[test]
fn an_encrypted_target_without_keys_is_refused_unwritten() {
    let mut volume = encrypted_target();
    let before = volume.generation();
    let mut source = Watched::new(geometry(256), PRE_509);
    assert_eq!(
        migrate(&mut source, &mut volume, &Nfc),
        Err(MigrationError::TargetKeysMissing)
    );
    source.assert_untouched(PRE_509);
    assert_eq!(volume.generation(), before);
}

// ---------------------------------------------------------------------------------------
// The session-end reserve (#722).
// ---------------------------------------------------------------------------------------

/// Blocks of the v4 source the reserve tests fill an 8 MiB target from.
const FULL_SOURCE_BLOCKS: u64 = 40_000;
/// What [`TARGET`] (2,048 pages) must keep at the service's limit of 16 temporaries, worked out
/// by hand: twice the commit floor of 32, and 2,048 / 64 for one abandonment commit.
const TARGET_REQUIRED: u64 = 2 * 32 + 32;

/// A v4 store whose `home` holds one file of `pages` pages.
fn source_of(pages: u64) -> (Vec<u8>, Vec<u8>) {
    let bytes: Vec<u8> = (0..pages * PAGE_SIZE as u64)
        .map(|n| (n % 251) as u8)
        .collect();
    let image = v4_image(FULL_SOURCE_BLOCKS, |store| {
        let home = store.create_folder(ROOT_FOLDER_ID, "home").unwrap();
        let file = store.create_file(home, "big").unwrap();
        store.write_object(file, "big", &bytes).unwrap();
    });
    (image, bytes)
}

fn reserve_target(encrypted: bool) -> Volume<FaultDevice> {
    if encrypted {
        let mut volume = encrypted_target();
        volume.attach_keys(slatefs_testkit::keys_for(&[0])).unwrap();
        volume
    } else {
        target()
    }
}

/// Migrates a file of `pages` pages to a fresh [`TARGET`]; the source is untouched whatever
/// comes back.
fn migrate_pages(
    pages: u64,
    encrypted: bool,
) -> (
    Result<clean_slate_store::slatefs_migrate::Migration, MigrationError>,
    Volume<FaultDevice>,
) {
    let (image, _) = source_of(pages);
    let mut source = Watched::new(geometry(FULL_SOURCE_BLOCKS), &image);
    let mut volume = reserve_target(encrypted);
    let result = migrate(&mut source, &mut volume, &Nfc);
    source.assert_untouched(&image);
    (result, volume)
}

/// The file size, in pages, whose migration leaves the target exactly at the requirement.
fn exact_pages(encrypted: bool) -> u64 {
    // Low enough that the whole source fits; an encrypted target also holds key records.
    let mut pages = 1_750;
    for _ in 0..8 {
        let (result, volume) = migrate_pages(pages, encrypted);
        assert!(!matches!(result, Err(MigrationError::OutOfSpace(_))));
        let space = target_space(&volume);
        assert_eq!(space.required, TARGET_REQUIRED);
        if space.available == space.required {
            return pages;
        }
        pages = pages + space.available - space.required;
    }
    panic!("no file size leaves the target exactly at its requirement");
}

/// The manifest of `source`, from a migration to a target twice the size: a smaller target
/// gets the same IDs, so it is the manifest a refused one would have had.
fn roomy_manifest(source: &mut Watched) -> Manifest {
    let larger = Disk::new(512, 512, 4096);
    let mut device = larger.device(FaultConfig::default());
    format_device(&mut device, &larger).unwrap();
    let mut roomy = Volume::mount(device, MountOptions::default()).unwrap();
    migrate(source, &mut roomy, &Nfc).unwrap().manifest
}

fn the_reserve_boundary(encrypted: bool) {
    let exact = exact_pages(encrypted);
    // Exactly at the requirement: migrated, and verified again.
    let (migration, mut volume) = migrate_pages(exact, encrypted);
    let migration = migration.unwrap();
    assert_eq!(target_space(&volume).shortfall(), 0);
    verify(&mut volume, &migration.manifest, &Nfc).unwrap();
    // One page more of source: one page short, with the figures.
    let (result, mut volume) = migrate_pages(exact + 1, encrypted);
    let space = SessionEndSpace {
        available: TARGET_REQUIRED - 1,
        required: TARGET_REQUIRED,
    };
    let error = result.unwrap_err();
    assert_eq!(error, MigrationError::BelowSessionEndReserve(space));
    let text = error.to_string();
    for part in ["95 pages available", "96 required", "1 short"] {
        assert!(text.contains(part), "{text}");
    }
    // Everything else fitted and is as recorded: against the source's manifest `verify` finds
    // the space and nothing else.
    let (image, bytes) = source_of(exact + 1);
    let mut source = Watched::new(geometry(FULL_SOURCE_BLOCKS), &image);
    let manifest = roomy_manifest(&mut source);
    let user = dataset_of(&manifest, DatasetRole::User);
    assert_eq!(
        dataset_tree(&mut volume, user).get("home/big"),
        Some(&Some(bytes))
    );
    let failure = verify(&mut volume, &manifest, &Nfc).unwrap_err();
    assert_eq!(failure.check, "session-end reserve");
    assert_eq!(failure.space, Some(space));
    // It is no target for a second attempt either.
    assert_eq!(
        migrate(&mut source, &mut volume, &Nfc),
        Err(MigrationError::TargetNotEmpty)
    );
    source.assert_untouched(&image);
}

#[test]
fn a_plain_target_passes_at_the_session_end_reserve_and_fails_one_page_below() {
    the_reserve_boundary(false);
}

#[test]
fn an_encrypted_target_passes_at_the_session_end_reserve_and_fails_one_page_below() {
    the_reserve_boundary(true);
}

/// The reserve is checked last: a target one page short that also holds a damaged page is
/// reported as damaged, without figures, so the reserve failure always means the rest is as
/// recorded.
#[test]
fn a_target_both_damaged_and_short_fails_on_its_content() {
    for encrypted in [false, true] {
        let pages = exact_pages(encrypted) + 1;
        let (result, volume) = migrate_pages(pages, encrypted);
        assert!(matches!(
            result,
            Err(MigrationError::BelowSessionEndReserve(_))
        ));
        let (image, _) = source_of(pages);
        let manifest = roomy_manifest(&mut Watched::new(geometry(FULL_SOURCE_BLOCKS), &image));
        // The file fills most of the 2,048 pages, this one included (the check below says so).
        let mut damaged = volume.into_device().durable_image();
        damaged[1_000 * PAGE_SIZE + 3] ^= 0x20;
        let device = TARGET.device_from_image(&damaged);
        let mut volume = Volume::mount(device, MountOptions::default()).unwrap();
        if encrypted {
            volume.attach_keys(slatefs_testkit::keys_for(&[0])).unwrap();
        }
        assert_eq!(target_space(&volume).shortfall(), 1);
        let failure = verify(&mut volume, &manifest, &Nfc).unwrap_err();
        assert_eq!((failure.check, failure.space), ("bytes unreadable", None));
    }
}

/// The reserve comes after both scrubs too: a short target with a fault that only one of them
/// reads (every object, name and byte is as recorded) is reported for that fault, without
/// figures.
#[test]
fn a_short_target_with_a_fault_only_a_scrub_finds_fails_on_the_scrub() {
    for encrypted in [false, true] {
        let pages = exact_pages(encrypted) + 1;
        let (result, mut volume) = migrate_pages(pages, encrypted);
        assert!(matches!(
            result,
            Err(MigrationError::BelowSessionEndReserve(_))
        ));
        let (image, _) = source_of(pages);
        let manifest = roomy_manifest(&mut Watched::new(geometry(FULL_SOURCE_BLOCKS), &image));
        assert_eq!(
            verify(&mut volume, &manifest, &Nfc).unwrap_err().check,
            "session-end reserve"
        );
        let device = volume.into_device();
        let mounted = |device: FaultDevice| {
            let mut volume = Volume::mount(device, MountOptions::default()).unwrap();
            if encrypted {
                volume.attach_keys(slatefs_testkit::keys_for(&[0])).unwrap();
            }
            volume
        };

        // The page scrub: the free tree's root, damaged under a mounted volume.
        let mut shared = TARGET.device_from_image(&device.durable_image());
        let mut volume = mounted(shared.clone());
        let page = volume.allocator().free_root().page;
        shared
            .write_blocks(page * (PAGE_SIZE / 512) as u64, 1, &[0xa5; 512])
            .unwrap();
        assert_eq!(target_space(&volume).shortfall(), 1);
        let failure = verify(&mut volume, &manifest, &Nfc).unwrap_err();
        assert_eq!((failure.check, failure.space), ("page scrub", None));

        // The structural scrub: a class record for a dataset that does not exist.
        let mut volume = mounted(TARGET.device_from_image(&device.durable_image()));
        let class_key = |dataset: u64| {
            let mut key = vec![SECURITY_CLASS_TAG];
            key.extend_from_slice(&dataset.to_be_bytes());
            key
        };
        let user = dataset_of(&manifest, DatasetRole::User);
        volume
            .commit(|tx| {
                let parts = tx.parts();
                let class = parts.security.get(parts.store, &class_key(user))?.unwrap();
                parts.security.insert(
                    parts.store,
                    parts.space,
                    parts.generation,
                    &class_key(u64::MAX),
                    &class,
                )?;
                Ok(())
            })
            .unwrap();
        assert!(target_space(&volume).shortfall() > 0);
        let failure = verify(&mut volume, &manifest, &Nfc).unwrap_err();
        assert_eq!(
            (failure.check, failure.space),
            ("structural scrub findings", None)
        );
    }
}

/// The target is checked for the limit the service runs with, and another limit changes what
/// the same target needs: 17 temporaries take two abandonment commits, 64 take four.
#[test]
fn the_required_reserve_is_for_the_services_temporary_limit_and_follows_it() {
    let service = clean_slate_store::slatefs_service::service_options().max_temporaries;
    let (migration, volume) = migrate_pages(exact_pages(false), false);
    assert!(migration.is_ok());
    let at = |limit| session_end_space(volume.allocator(), limit);
    assert_eq!(target_space(&volume), at(service));
    assert!(at(16).is_met());
    assert_eq!(at(17).required, TARGET_REQUIRED + 32);
    assert_eq!(at(17).shortfall(), 32);
    assert_eq!(at(64).required, TARGET_REQUIRED + 3 * 32);
    assert_eq!(at(64).shortfall(), 3 * 32);
}

/// Out of space part-way: the error carries the figures of the target's last commit, and its
/// text gives them without calling their difference the shortfall.
#[test]
fn a_target_that_runs_out_part_way_says_so_and_still_gives_its_figures() {
    for encrypted in [false, true] {
        let (result, volume) = migrate_pages(2_100, encrypted);
        let counters = volume.allocator().counters();
        let space = SessionEndSpace {
            available: counters.free + counters.retired,
            required: TARGET_REQUIRED,
        };
        let error = result.unwrap_err();
        assert_eq!(error, MigrationError::OutOfSpace(space));
        let text = error.to_string();
        for part in [
            "ran out of space",
            &format!("{} pages were available", space.available),
            "96 are required",
            "how much larger the target must be is not known",
            "must be formatted again, larger",
            "source is unchanged",
        ] {
            assert!(text.contains(part), "{text}");
        }
    }
}

/// A target whose first write fails holds nothing of the source, and the error's text does not
/// say that it does.
#[test]
fn a_target_that_fails_before_anything_is_written_is_not_said_to_hold_an_import() {
    let mut source = Watched::new(geometry(256), PRE_509);
    let mut volume = target();
    let empty = volume.device().durable_image();
    let write = volume.device().write_count();
    volume.device().configure(|config| {
        config.failed_writes = vec![FailedWrite {
            write,
            error: BlockIoError::Transport(BlockTransportError::DeviceFault),
            landed: false,
        }];
    });
    let error = migrate(&mut source, &mut volume, &Nfc).unwrap_err();
    source.assert_untouched(PRE_509);
    assert!(volume.device().durable_image() == empty, "written");
    assert!(volume.device().pending().is_empty());
    assert!(matches!(error, MigrationError::Target(_)), "{error:?}");
    let text = error.to_string();
    assert!(text.contains("may hold a partial import"), "{text}");
    assert!(!text.contains("it holds"), "{text}");
}

/// The capability the served-migration test's client holds: the whole user dataset.
struct UserDataset(u64);

impl clean_slate_store::slatefs_service::CapabilityScopes for UserDataset {
    fn scope(&mut self, _: u64, _: u64, _: u64, _: u64) -> Option<Scope> {
        Some(Scope::dataset(self.0))
    }
}

/// A small volume (8 MiB) still migrates, mounts and is served: a fixture's import with room to
/// spare gets the size warning only, and so does one left exactly at its requirement (the
/// first start's own commit does not lower S there).
#[test]
fn a_small_migrated_volume_is_served_with_the_size_warning_only() {
    use clean_slate_native_abi::storage_v2::{V2Completion, V2Header, V2Op, V2Status};
    use clean_slate_store::slatefs_service::{
        service_format_request, Attested, Notice, SlateService, V2Request,
    };
    let (full, _) = source_of(exact_pages(false));
    for (blocks, image) in [(256, PRE_509), (FULL_SOURCE_BLOCKS, &full[..])] {
        let device = TARGET.device(FaultConfig::default());
        let request = service_format_request(512, TARGET.pages, *b"served-migration");
        clean_slate_store::slatefs::format(&mut device.clone(), &request).unwrap();
        let mut volume = Volume::mount(device.clone(), MountOptions::default()).unwrap();
        let mut source = Watched::new(geometry(blocks), image);
        let migration = migrate(&mut source, &mut volume, &Nfc).unwrap();
        source.assert_untouched(image);
        drop(volume);
        let user = dataset_of(&migration.manifest, DatasetRole::User);
        let mut service = SlateService::start(device, None, UserDataset(user));
        assert!(service.is_serving());
        assert_eq!(
            service.take_notices(),
            vec![
                Notice::Serving {
                    boot_epoch: 1,
                    resumed: false
                },
                Notice::SmallVolume {
                    pages: TARGET.pages
                }
            ]
        );
        // The migrated home folder answers to its kept identity.
        let home = migration
            .manifest
            .entries
            .iter()
            .find(|e| e.name == b"home")
            .unwrap();
        let mut header = V2Header::new(V2Op::Lookup);
        header.object_id = home.parent;
        header.epoch = migration
            .manifest
            .datasets
            .iter()
            .find(|d| d.dataset == user)
            .unwrap()
            .epoch;
        header.input_len = 4;
        let attested = Attested {
            holder: 40,
            session: 7,
            capability: 1,
            rights: 0,
            capacity: 65_536,
            epoch: 0,
        };
        let mut out = vec![0u8; 65_536];
        let written = service.serve(&V2Request { header, attested }, b"home", &mut out);
        let completion = V2Completion::decode(&out[..written]).unwrap();
        assert_eq!(completion.status, V2Status::Ok);
    }
}
