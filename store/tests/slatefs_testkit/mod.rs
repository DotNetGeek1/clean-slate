//! SlateFS testkit (#541): disks on the sector-level fault device, seeded workloads of
//! opaque records, and an independent model of what each generation must hold.
//!
//! The data and directory trees hold opaque records in the section 4 layouts the scrub
//! follows (`slatefs::scrub`'s exported constants): a directory record per dataset naming
//! its data tree, object records (tag 0x02) with arbitrary values, and extent records (tag
//! 0x04) naming payload pages whose bytes are stamped with the extent and checked against
//! the record's CRC-32C. The security tree holds the volume record, bumped by every commit
//! so every generation's security root differs, and opaque records under tag 0x07.
//!
//! [`read_model`] reads a mounted volume back into a [`Model`] without the commit code's
//! bookkeeping; a crash test compares it with the model of the generation that mounted.
//!
//! **Encrypted mode (#546).** A test binary whose crate name ends in `_encrypted` (one that
//! `include!`s a plain test file) runs on encrypted volumes: [`Disk::format_request`] sets
//! feature bit 0, and [`mount`] attaches fixture keys ([`attach_fixture_keys`]) to every
//! encrypted volume it mounts. The raw opaque workload ([`apply`]) writes unencrypted extents
//! and is for plain volumes only.

#![allow(dead_code)]

use std::collections::btree_map::Entry;
use std::collections::BTreeMap;
use std::ops::Bound;
use std::sync::atomic::{AtomicU64, Ordering};

use clean_slate_block::fault_device::{FaultConfig, FaultDevice, SplitMix64 as Rng};
use clean_slate_block::{BlockDevice, BlockDeviceId, BlockGeometry};
use clean_slate_store::slatefs::{
    crc32c, fixture_keys, format, selector_page, BTree, Committed, ExtentKeys, Features,
    FormatRequest, MountError, MountOptions, Overwrite, PageRef, PageStore, SlateError,
    Transaction, TreeId, TreeIdentity, Volume, VolumeRecord, DATA_EXTENT_TAG, DATA_OBJECT_TAG,
    DIRECTORY_DATASET_TAG, DIRECTORY_VALUE_BYTES, EXTENT_VALUE_BYTES, INCOMPAT_ENCRYPTED_EXTENTS,
    PAGE_REF_BYTES, PAGE_SIZE, RECORD_VERSION, VOLUME_RECORD_KEY,
};

/// The volume UUID every testkit volume carries.
pub const UUID: [u8; 16] = *b"slatefs-testkit!";

/// Whether this test binary runs on encrypted volumes (see the module notes).
pub fn encrypted_mode() -> bool {
    env!("CARGO_CRATE_NAME").ends_with("_encrypted")
}

/// The feature words this binary formats with: bit 0 in encrypted mode.
pub fn mode_features() -> Features {
    Features {
        incompatible: if encrypted_mode() {
            INCOMPAT_ENCRYPTED_EXTENTS
        } else {
            0
        },
        ..Features::default()
    }
}

/// A fresh entropy seed for every set of fixture keys this process makes, so no two mounts'
/// fixture entropy repeats a nonce.
fn next_seed() -> u64 {
    static SEED: AtomicU64 = AtomicU64::new(0x546_0000);
    SEED.fetch_add(0x1_0000_0001, Ordering::Relaxed)
}

/// Fixture keys holding the fixture secrets of `epochs`, with fresh fixture entropy.
pub fn keys_for(epochs: &[u32]) -> ExtentKeys {
    fixture_keys(epochs, next_seed())
}

/// Attaches fixture keys for the volume record's current key epoch and the next one (a
/// rotation under way) to `volume` if it is encrypted; nothing otherwise.
pub fn attach_fixture_keys<D: BlockDevice>(volume: &mut Volume<D>) {
    if volume.selector().features.encrypted_extents() {
        let epoch = volume.volume_record().key_epoch;
        volume
            .attach_keys(keys_for(&[epoch, epoch + 1]))
            .expect("the fixture provider hands out the current epoch");
    }
}

/// [`Volume::mount`], then [`attach_fixture_keys`].
pub fn mount<D: BlockDevice>(device: D, options: MountOptions) -> Result<Volume<D>, MountError<D>> {
    let mut volume = Volume::mount(device, options)?;
    attach_fixture_keys(&mut volume);
    Ok(volume)
}
/// Security-tree tag of the testkit's opaque records (a change record's tag).
pub const OPAQUE_SECURITY_TAG: u8 = 0x07;

/// A disk: logical sector size, pending-patch size, sectors per request and volume pages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Disk {
    pub sector: u32,
    pub patch: usize,
    pub max_transfer: u32,
    pub pages: u64,
}

impl Disk {
    pub const fn new(sector: u32, patch: usize, pages: u64) -> Self {
        // One request per page.
        let max_transfer = 4096 / sector;
        Self {
            sector,
            patch,
            max_transfer,
            pages,
        }
    }

    pub fn geometry(&self) -> BlockGeometry {
        let sectors = self.pages * u64::from(4096 / self.sector);
        BlockGeometry::new(
            BlockDeviceId::new(541),
            self.sector,
            sectors,
            self.max_transfer,
            false,
        )
        .unwrap()
    }

    pub fn device(&self, config: FaultConfig) -> FaultDevice {
        FaultDevice::new(
            self.geometry(),
            FaultConfig {
                patch_bytes: Some(self.patch),
                ..config
            },
        )
    }

    pub fn device_from_image(&self, image: &[u8]) -> FaultDevice {
        self.device_from_image_with(image, FaultConfig::default())
    }

    pub fn device_from_image_with(&self, image: &[u8], config: FaultConfig) -> FaultDevice {
        FaultDevice::from_image_with(
            self.geometry(),
            image,
            FaultConfig {
                patch_bytes: Some(self.patch),
                ..config
            },
        )
    }

    pub fn format_request(&self) -> FormatRequest {
        FormatRequest {
            sector_size: self.sector,
            page_count: self.pages,
            volume_uuid: UUID,
            features: mode_features(),
            unicode_version: clean_slate_names::UNICODE_VERSION,
            overwrite: Overwrite::BlankOnly,
        }
    }

    /// The first LBA of copy `copy` of selector slot `slot`.
    pub fn selector_lba(&self, slot: u64, copy: u64) -> u64 {
        selector_page(slot, copy).expect("a selector copy") * u64::from(4096 / self.sector)
    }
}

pub fn format_device<D: BlockDevice>(device: &mut D, disk: &Disk) -> Result<(), SlateError> {
    format(device, &disk.format_request())
}

/// What one generation holds, logically.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Model {
    /// Dataset -> object records (key without the tag -> value).
    pub objects: BTreeMap<u64, BTreeMap<u64, Vec<u8>>>,
    /// (dataset, object, logical page) -> payload stamp.
    pub extents: BTreeMap<(u64, u64, u64), u64>,
    /// The security tree's opaque records (key -> value).
    pub security: BTreeMap<u64, Vec<u8>>,
    pub record: VolumeRecord,
}

impl Model {
    pub fn genesis() -> Self {
        Self {
            record: VolumeRecord::genesis(clean_slate_names::UNICODE_VERSION),
            ..Self::default()
        }
    }
}

/// One mutation of a workload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
    PutObject {
        dataset: u64,
        object: u64,
        len: usize,
    },
    DeleteObject {
        dataset: u64,
        object: u64,
    },
    WriteExtent {
        dataset: u64,
        object: u64,
        index: u64,
    },
    DeleteExtent {
        dataset: u64,
        object: u64,
        index: u64,
    },
    Secure {
        key: u64,
        len: usize,
    },
    Unsecure {
        key: u64,
    },
}

/// One commit of a workload: its ops (none is an empty commit, which publishes nothing),
/// or a reclaim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    Commit(Vec<Op>),
    Reclaim,
}

pub fn directory_identity() -> TreeIdentity {
    TreeIdentity::new(TreeId::DatasetDirectory, 0).unwrap()
}

pub fn security_identity() -> TreeIdentity {
    TreeIdentity::new(TreeId::Security, 0).unwrap()
}

pub fn data_identity(dataset: u64) -> TreeIdentity {
    TreeIdentity::new(TreeId::DatasetData, dataset).unwrap()
}

fn directory_key(dataset: u64) -> Vec<u8> {
    let mut key = vec![DIRECTORY_DATASET_TAG];
    key.extend_from_slice(&dataset.to_be_bytes());
    key
}

fn directory_value(root: PageRef) -> Vec<u8> {
    let mut value = vec![RECORD_VERSION];
    value.extend_from_slice(&root.encode());
    value.extend_from_slice(&0u64.to_le_bytes());
    value.extend_from_slice(&0u64.to_le_bytes());
    assert_eq!(value.len(), DIRECTORY_VALUE_BYTES);
    value
}

fn directory_root(value: &[u8]) -> Result<PageRef, String> {
    if value.len() != DIRECTORY_VALUE_BYTES {
        return Err("directory record has the wrong length".into());
    }
    PageRef::decode(&value[1..1 + PAGE_REF_BYTES]).map_err(|error| format!("{error:?}"))
}

fn object_key(object: u64) -> Vec<u8> {
    let mut key = vec![DATA_OBJECT_TAG];
    key.extend_from_slice(&object.to_be_bytes());
    key
}

fn extent_key(object: u64, index: u64) -> Vec<u8> {
    let mut key = vec![DATA_EXTENT_TAG];
    key.extend_from_slice(&object.to_be_bytes());
    key.extend_from_slice(&index.to_be_bytes());
    key
}

fn extent_value(stamp: u64, page: u64, generation: u64, crc: u32) -> Vec<u8> {
    let mut value = vec![RECORD_VERSION];
    value.extend_from_slice(&stamp.to_le_bytes());
    value.extend_from_slice(&page.to_le_bytes());
    value.extend_from_slice(&1u32.to_le_bytes());
    value.extend_from_slice(&generation.to_le_bytes());
    value.extend_from_slice(&crc.to_le_bytes());
    assert_eq!(value.len(), EXTENT_VALUE_BYTES);
    value
}

fn le_u64(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

fn le_u32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn security_key(key: u64) -> Vec<u8> {
    let mut out = vec![OPAQUE_SECURITY_TAG];
    out.extend_from_slice(&key.to_be_bytes());
    out
}

/// Deterministic bytes for an opaque value.
pub fn value_bytes(seed: u64, len: usize) -> Vec<u8> {
    (0..len)
        .map(|index| (seed.wrapping_mul(31).wrapping_add(index as u64 * 7)) as u8)
        .collect()
}

/// A payload page stamped with its extent: a torn or misplaced page shows.
pub fn payload(stamp: u64) -> Vec<u8> {
    let mut bytes = value_bytes(stamp ^ 0x5A5A, PAGE_SIZE);
    bytes[..8].copy_from_slice(&stamp.to_le_bytes());
    bytes
}

/// A payload stamp unique to an extent written in one generation.
pub fn stamp(generation: u64, dataset: u64, object: u64, index: u64) -> u64 {
    (generation << 32) ^ (dataset << 24) ^ (object << 8) ^ index
}

/// Applies `ops` in `tx` and to `model`, and bumps the volume record's object-epoch
/// high-water so every commit changes the security root.
pub fn apply<S: PageStore>(
    tx: &mut Transaction<'_, S>,
    ops: &[Op],
    model: &mut Model,
) -> Result<(), SlateError> {
    let generation = tx.generation();
    let mut datasets: BTreeMap<u64, BTree> = BTreeMap::new();
    for op in ops {
        let dataset = match op {
            Op::PutObject { dataset, .. }
            | Op::DeleteObject { dataset, .. }
            | Op::WriteExtent { dataset, .. }
            | Op::DeleteExtent { dataset, .. } => *dataset,
            Op::Secure { .. } | Op::Unsecure { .. } => 0,
        };
        let parts = tx.parts();
        let data = if dataset == 0 {
            None
        } else {
            if let Entry::Vacant(slot) = datasets.entry(dataset) {
                let tree = match parts.directory.get(parts.store, &directory_key(dataset))? {
                    Some(value) => BTree::open(
                        data_identity(dataset),
                        directory_root(&value).map_err(|_| SlateError::InternalInvariant)?,
                    )?,
                    None => {
                        BTree::create(parts.store, parts.space, data_identity(dataset), generation)?
                    }
                };
                slot.insert(tree);
            }
            datasets.get_mut(&dataset)
        };
        match (op, data) {
            (Op::PutObject { object, len, .. }, Some(data)) => {
                let value = value_bytes(generation ^ object, *len);
                data.insert(
                    parts.store,
                    parts.space,
                    generation,
                    &object_key(*object),
                    &value,
                )?;
                model
                    .objects
                    .entry(dataset)
                    .or_default()
                    .insert(*object, value);
            }
            (Op::DeleteObject { object, .. }, Some(data)) => {
                data.remove(parts.store, parts.space, generation, &object_key(*object))?;
                if let Some(objects) = model.objects.get_mut(&dataset) {
                    objects.remove(object);
                    if objects.is_empty() {
                        model.objects.remove(&dataset);
                    }
                }
            }
            (Op::WriteExtent { object, index, .. }, Some(data)) => {
                let page = parts.space.allocate_payload_page()?;
                let stamp = stamp(generation, dataset, *object, *index);
                let bytes = payload(stamp);
                parts.store.write_page(page, &bytes)?;
                let old = data.insert(
                    parts.store,
                    parts.space,
                    generation,
                    &extent_key(*object, *index),
                    &extent_value(stamp, page, generation, crc32c(&bytes)),
                )?;
                if let Some(old) = old {
                    parts.space.free_payload_page(le_u64(&old, 9))?;
                }
                model.extents.insert((dataset, *object, *index), stamp);
            }
            (Op::DeleteExtent { object, index, .. }, Some(data)) => {
                let key = extent_key(*object, *index);
                if let Some(old) = data.remove(parts.store, parts.space, generation, &key)? {
                    parts.space.free_payload_page(le_u64(&old, 9))?;
                }
                model.extents.remove(&(dataset, *object, *index));
            }
            (Op::Secure { key, len }, None) => {
                let value = value_bytes(generation ^ key, *len);
                parts.security.insert(
                    parts.store,
                    parts.space,
                    generation,
                    &security_key(*key),
                    &value,
                )?;
                model.security.insert(*key, value);
            }
            (Op::Unsecure { key }, None) => {
                parts
                    .security
                    .remove(parts.store, parts.space, generation, &security_key(*key))?;
                model.security.remove(key);
            }
            _ => unreachable!("an op of the wrong tree"),
        }
    }
    for (dataset, data) in datasets {
        let parts = tx.parts();
        parts.directory.insert(
            parts.store,
            parts.space,
            generation,
            &directory_key(dataset),
            &directory_value(data.root()),
        )?;
    }
    if !ops.is_empty() {
        let mut record = tx.volume_record();
        record.object_epoch_high_water += 1;
        tx.set_volume_record(record)?;
        model.record = record;
    }
    Ok(())
}

/// Runs one step on `volume`, keeping `model` in step with the generation that is current
/// afterwards. A refused step leaves the model alone.
pub fn run_step<D: BlockDevice>(
    volume: &mut Volume<D>,
    step: &Step,
    model: &mut Model,
) -> Result<Committed, SlateError> {
    match step {
        Step::Commit(ops) => {
            let mut next = model.clone();
            let committed = volume.commit(|tx| apply(tx, ops, &mut next))?;
            if matches!(committed, Committed::Published { .. }) {
                *model = next;
            }
            Ok(committed)
        }
        Step::Reclaim => volume.reclaim(),
    }
}

/// Reads the current generation of `volume` back into a model: every dataset's object
/// and extent records (each extent's payload page checked against its CRC and stamp),
/// the opaque security records and the volume record. Says what is wrong.
pub fn read_model<D: BlockDevice>(volume: &mut Volume<D>) -> Result<Model, String> {
    let fail = |what: &str, error: SlateError| format!("{what}: {error:?}");
    let directory = volume.directory().map_err(|e| fail("directory", e))?;
    let security = volume.security().map_err(|e| fail("security", e))?;
    let mut reader = volume.reader().map_err(|e| fail("reader", e))?;
    read_trees(directory, security, &mut reader)
}

/// [`read_model`] from the directory and security trees of a generation, read through
/// `reader` (a mounted volume's, or administrative recovery's).
pub fn read_trees<S: PageStore>(
    directory: BTree,
    security: BTree,
    reader: &mut S,
) -> Result<Model, String> {
    let fail = |what: &str, error: SlateError| format!("{what}: {error:?}");
    let mut model = Model::default();
    let mut cursor = directory
        .range(reader, Bound::Unbounded, Bound::Unbounded)
        .map_err(|e| fail("directory", e))?;
    while let Some(record) = cursor.next(reader).map_err(|e| fail("directory", e))? {
        let dataset = u64::from_be_bytes(record.key[1..9].try_into().unwrap());
        let data = BTree::open(data_identity(dataset), directory_root(&record.value)?)
            .map_err(|e| fail("data", e))?;
        let mut records = data
            .range(reader, Bound::Unbounded, Bound::Unbounded)
            .map_err(|e| fail("data", e))?;
        while let Some(record) = records.next(reader).map_err(|e| fail("data", e))? {
            let object = u64::from_be_bytes(record.key[1..9].try_into().unwrap());
            match record.key[0] {
                DATA_OBJECT_TAG => {
                    model
                        .objects
                        .entry(dataset)
                        .or_default()
                        .insert(object, record.value);
                }
                DATA_EXTENT_TAG => {
                    let index = u64::from_be_bytes(record.key[9..17].try_into().unwrap());
                    let stamp = le_u64(&record.value, 1);
                    let page = le_u64(&record.value, 9);
                    let crc = le_u32(&record.value, 29);
                    let mut bytes = vec![0u8; PAGE_SIZE];
                    reader
                        .read_page(page, &mut bytes)
                        .map_err(|e| fail("payload", e))?;
                    // The CRC the record holds was taken from `payload(stamp)` when it was
                    // written: a page that matches it and starts with the stamp is that page.
                    if crc32c(&bytes) != crc || bytes[..8] != stamp.to_le_bytes() {
                        return Err(format!(
                            "payload page {page} of extent ({dataset}, {object}, {index}) differs"
                        ));
                    }
                    model.extents.insert((dataset, object, index), stamp);
                }
                tag => return Err(format!("data tag {tag}")),
            }
        }
    }
    let mut cursor = security
        .range(reader, Bound::Unbounded, Bound::Unbounded)
        .map_err(|e| fail("security", e))?;
    while let Some(record) = cursor.next(reader).map_err(|e| fail("security", e))? {
        if record.key == VOLUME_RECORD_KEY {
            model.record =
                VolumeRecord::decode(&record.value).map_err(|e| fail("volume record", e))?;
        } else {
            let key = u64::from_be_bytes(record.key[1..9].try_into().unwrap());
            model.security.insert(key, record.value);
        }
    }
    Ok(model)
}

/// The scrub of the current generation is clean and agrees with the allocator's counters.
pub fn check_scrub<D: BlockDevice>(volume: &mut Volume<D>) -> Result<(), String> {
    let counters = volume.allocator().counters();
    let report = volume.scrub().map_err(|error| format!("{error:?}"))?;
    if !report.is_clean() {
        return Err(format!(
            "leaked {:?}, doubly claimed {:?}",
            report.leaked, report.doubly_claimed
        ));
    }
    if !report.matches(&counters) {
        return Err("counters disagree".into());
    }
    Ok(())
}

/// What a workload exercises.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shape {
    /// Mixed records, extents and deletes, an empty commit and a reclaim.
    Mixed,
    /// Payload until the volume refuses it, then deletes, on a minimum-size volume.
    FullDisk,
}

/// A seeded workload.
pub fn workload(rng: &mut Rng, shape: Shape, commits: usize) -> Vec<Step> {
    match shape {
        Shape::Mixed => mixed(rng, commits),
        Shape::FullDisk => full_disk(rng, commits),
    }
}

fn mixed(rng: &mut Rng, commits: usize) -> Vec<Step> {
    let mut steps = Vec::new();
    let mut live_extents: Vec<(u64, u64, u64)> = Vec::new();
    let mut live_objects: Vec<(u64, u64)> = Vec::new();
    let mut live_secure: Vec<u64> = Vec::new();
    let empty_at = 1 + rng.below(commits.max(2) - 1);
    let reclaim_at = 1 + rng.below(commits.max(2) - 1);
    for commit in 0..commits {
        if commit == empty_at {
            steps.push(Step::Commit(Vec::new()));
        }
        if commit == reclaim_at {
            steps.push(Step::Reclaim);
        }
        let mut ops = Vec::new();
        for _ in 0..1 + rng.below(5) {
            let dataset = 1 + rng.below(2) as u64;
            match rng.below(10) {
                0..=2 => {
                    let object = rng.below(40) as u64;
                    let index = rng.below(3) as u64;
                    ops.push(Op::WriteExtent {
                        dataset,
                        object,
                        index,
                    });
                    if !live_extents.contains(&(dataset, object, index)) {
                        live_extents.push((dataset, object, index));
                    }
                }
                3..=4 => {
                    let object = rng.below(200) as u64;
                    ops.push(Op::PutObject {
                        dataset,
                        object,
                        len: rng.below(400),
                    });
                    live_objects.push((dataset, object));
                }
                5 if !live_extents.is_empty() => {
                    let (dataset, object, index) =
                        live_extents.swap_remove(rng.below(live_extents.len()));
                    ops.push(Op::DeleteExtent {
                        dataset,
                        object,
                        index,
                    });
                }
                6 if !live_objects.is_empty() => {
                    let (dataset, object) = live_objects.swap_remove(rng.below(live_objects.len()));
                    ops.push(Op::DeleteObject { dataset, object });
                }
                7 if !live_secure.is_empty() => {
                    let key = live_secure.swap_remove(rng.below(live_secure.len()));
                    ops.push(Op::Unsecure { key });
                }
                _ => {
                    let key = rng.below(500) as u64;
                    ops.push(Op::Secure {
                        key,
                        len: 1 + rng.below(300),
                    });
                    live_secure.push(key);
                }
            }
        }
        steps.push(Step::Commit(ops));
    }
    steps
}

/// Steps of the full-disk workload before its 16-page commits: two 64-page commits.
pub const FULL_DISK_PREFILL_STEPS: usize = 2;

/// Two 64-page commits, then `commits` 16-page commits (the last ones refused for want of
/// space), a delete of a seeded selection of up to 60 extents, a reclaim, and 8 new pages.
fn full_disk(rng: &mut Rng, commits: usize) -> Vec<Step> {
    let write = |object: u64, pages: u64| {
        Step::Commit(
            (0..pages)
                .map(|index| Op::WriteExtent {
                    dataset: 1,
                    object,
                    index,
                })
                .collect(),
        )
    };
    let mut steps = vec![write(100, 64), write(101, 64)];
    for commit in 0..commits as u64 {
        steps.push(write(commit, 16));
    }
    let mut deletes = Vec::new();
    for object in (0..commits as u64).chain([100, 101]) {
        let pages = if object >= 100 { 64 } else { 16 };
        for index in 0..pages {
            if rng.below(4) == 0 && deletes.len() < 60 {
                deletes.push(Op::DeleteExtent {
                    dataset: 1,
                    object,
                    index,
                });
            }
        }
    }
    steps.push(Step::Commit(deletes));
    steps.push(Step::Reclaim);
    steps.push(write(999, 8));
    steps
}
