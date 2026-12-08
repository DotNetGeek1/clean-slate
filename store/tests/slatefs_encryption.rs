//! SlateFS FS2 (#546): encrypted extents on volumes with incompatible feature bit 0, their
//! key records (security tag 0x03), key epochs and rotation. `docs/SLATEFS-CORE.md` sections 4
//! and 5 and the #546 entry of its amendment log are the contract.
//!
//! What the issue's acceptance list asks of this file: tampered ciphertext (and a tampered,
//! moved or missing key record) is refused, never returned as zeroes; after rotation and the
//! test provider's destruction of epoch e, a deleted extent's stale wrapped key from a retired
//! page cannot be unwrapped (and before the destruction it can: the control); key records come
//! and go in the same commit as their extents, and orphan cleanup removes them only after the
//! fence is durable (the `free_with_abandonment` control is caught); the coordinator serves an
//! encrypted volume (`Write`, `Truncate`, temporaries, `link`, a large unlink and its cleanup);
//! the metadata cost per payload page is measured against section 4's budget. Only the test
//! key provider is exercised: verified destruction of an epoch secret is a later hardware and
//! key-provider gate.

mod slatefs_testkit;

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;
use std::rc::Rc;

use clean_slate_block::fault_device::{FaultConfig, FaultDevice};
use clean_slate_block::BlockDevice;
use clean_slate_store::slatefs::crypto::{
    open_extent, CryptoError, EntropyError, EntropySource, ExtentIdentity, ExtentPlace,
    FixtureKeyProvider, KeyProvider, KeyRecord, EXTENT_BYTES, KEY_BYTES,
};
use clean_slate_store::slatefs::{
    check_orphan_records, check_volume_namespace, commit_objects, encode_extent, extent_key,
    fixture_secret, format, key_record_key, read_objects, rotate_key_epoch, BTree, Begun,
    Committed, Completion, Coordinator, CoordinatorOptions, DatasetClass, Disposition, Extent,
    ExtentKeys, Features, FixtureEntropy, MountOptions, Mutation, NameCheck, NamespaceFinding,
    ObjectError, ObjectFaults, ObjectInfo, ObjectKind, ObjectReader, ObjectWriter, Rename,
    ResultObject, Scope, SessionId, SlateError, TreeId, TreeIdentity, Volume,
    DIRECTORY_DATASET_TAG, INCOMPAT_ENCRYPTED_EXTENTS, INCOMPAT_ORPHAN_RECORDS,
    INCOMPAT_OUTCOME_RECORDS, MAX_IO_BYTES, MAX_METADATA_PAGES, MAX_PAYLOAD_PAGES,
    MAX_ROTATION_BATCH, OBJECT_ID_BASE, PAGE_REF_BYTES, PAGE_SIZE, SECURITY_KEY_TAG, STATUS_OK,
};
use slatefs_testkit::{check_scrub, Disk, UUID};

const DISK: Disk = Disk::new(512, 512, 2048);
const PAGE: u64 = PAGE_SIZE as u64;
const A: u64 = OBJECT_ID_BASE + 1;
/// More extents than one transaction can free: three cleanup batches.
const LARGE: u64 = 2 * MAX_PAYLOAD_PAGES + 22;
const SECTORS_PER_PAGE: u64 = PAGE / 512;

struct Nfc;

impl NameCheck for Nfc {
    fn unicode_version(&self) -> u32 {
        clean_slate_names::UNICODE_VERSION
    }

    fn is_nfc(&self, name: &str) -> bool {
        clean_slate_names::validate(name.as_bytes()).is_ok()
    }
}

fn scope() -> Scope {
    Scope::dataset(A)
}

// ---------------------------------------------------------------------------------------
// A key provider the test shares with the volume, and an entropy source that remembers its
// draws (so the test knows every extent key the engine drew).
// ---------------------------------------------------------------------------------------

#[derive(Clone, Default)]
struct Shared(Rc<RefCell<FixtureKeyProvider>>);

impl Shared {
    fn with(epochs: &[u32]) -> Self {
        let shared = Self::default();
        for epoch in epochs {
            shared.add(*epoch);
        }
        shared
    }

    fn add(&self, epoch: u32) {
        self.0
            .borrow_mut()
            .add_epoch(epoch, &fixture_secret(epoch))
            .unwrap();
    }
}

impl KeyProvider for Shared {
    fn volume_secret(&self, epoch: u32, secret: &mut [u8; KEY_BYTES]) -> Result<(), CryptoError> {
        self.0.borrow().volume_secret(epoch, secret)
    }

    fn destroy_epoch(&mut self, epoch: u32) -> Result<(), CryptoError> {
        self.0.borrow_mut().destroy_epoch(epoch)
    }
}

type Draws = Rc<RefCell<Vec<Vec<u8>>>>;

struct Recording {
    source: FixtureEntropy,
    draws: Draws,
}

impl EntropySource for Recording {
    fn fill(&mut self, out: &mut [u8]) -> Result<usize, EntropyError> {
        let filled = self.source.fill(out)?;
        self.draws.borrow_mut().push(out.to_vec());
        Ok(filled)
    }
}

// ---------------------------------------------------------------------------------------
// A mounted encrypted volume with dataset A.
// ---------------------------------------------------------------------------------------

fn formatted(disk: &Disk, incompatible: u64) -> FaultDevice {
    let device = disk.device(FaultConfig::default());
    let mut request = disk.format_request();
    request.features = Features {
        incompatible,
        ..Features::default()
    };
    format(&mut device.clone(), &request).unwrap();
    device
}

struct Fs {
    volume: Volume<FaultDevice>,
    provider: Shared,
    draws: Draws,
    seed: u64,
    faults: ObjectFaults,
}

impl Fs {
    fn new() -> Self {
        Self::with_features(INCOMPAT_ENCRYPTED_EXTENTS)
    }

    fn with_features(incompatible: u64) -> Self {
        let device = formatted(&DISK, incompatible);
        let mut fs = Self::on(device, Shared::with(&[0]));
        let root = fs
            .commit(|w| w.create_dataset(DatasetClass::User, 1))
            .unwrap();
        assert_eq!(root.dataset, A);
        fs
    }

    /// Mounts `device` with `provider` attached.
    fn on(device: FaultDevice, provider: Shared) -> Self {
        let volume = Volume::mount(device, MountOptions::default()).unwrap();
        let mut fs = Self {
            volume,
            provider,
            draws: Draws::default(),
            seed: 0x546_e000,
            faults: ObjectFaults::default(),
        };
        let keys = fs.keys();
        fs.volume.attach_keys(keys).unwrap();
        fs
    }

    fn keys(&mut self) -> ExtentKeys {
        self.seed += 0x1_0001;
        ExtentKeys::new(
            Box::new(self.provider.clone()),
            Box::new(Recording {
                source: FixtureEntropy::new(self.seed),
                draws: self.draws.clone(),
            }),
        )
    }

    /// Unmounts and mounts again with the same provider.
    fn remount(self) -> Self {
        let device = self.volume.into_device();
        let mut fs = Self::on(device, self.provider.clone());
        fs.draws = self.draws;
        fs.seed = self.seed + 7;
        fs
    }

    fn commit_full<T>(
        &mut self,
        build: impl FnOnce(&mut ObjectWriter<'_>) -> Result<T, ObjectError>,
    ) -> Result<(T, Committed), ObjectError> {
        let faults = self.faults;
        commit_objects(&mut self.volume, &Nfc, |w| {
            w.inject_faults(faults);
            build(w)
        })
    }

    fn commit<T>(
        &mut self,
        build: impl FnOnce(&mut ObjectWriter<'_>) -> Result<T, ObjectError>,
    ) -> Result<T, ObjectError> {
        self.commit_full(build).map(|(value, _)| value)
    }

    fn read<T>(
        &mut self,
        read: impl FnOnce(&mut ObjectReader<'_>) -> Result<T, ObjectError>,
    ) -> Result<T, ObjectError> {
        read_objects(&mut self.volume, &Nfc, read)
    }

    fn file(&mut self, name: &str) -> ObjectInfo {
        self.commit(|w| w.create(&scope(), A, name.as_bytes(), ObjectKind::File, None))
            .unwrap()
    }

    fn write(
        &mut self,
        file: &ObjectInfo,
        offset: u64,
        data: &[u8],
    ) -> Result<ObjectInfo, ObjectError> {
        self.commit(|w| w.write_at(&scope(), file.id, file.epoch, offset, data, None))
    }

    /// Fills `file` with `pages` pages of `byte`, 64 pages a commit.
    fn fill(&mut self, file: &ObjectInfo, pages: u64, byte: u8) {
        let chunk = vec![byte; MAX_IO_BYTES];
        let per_call = MAX_IO_BYTES as u64 / PAGE;
        let mut at = 0;
        while at < pages {
            self.commit(|w| {
                for call in 0..4 {
                    let page = at + call * per_call;
                    if page >= pages {
                        break;
                    }
                    let n = ((pages - page).min(per_call) * PAGE) as usize;
                    w.write_at(
                        &scope(),
                        file.id,
                        file.epoch,
                        page * PAGE,
                        &chunk[..n],
                        None,
                    )?;
                }
                Ok(())
            })
            .unwrap();
            at += 4 * per_call;
        }
    }

    /// The whole file through `read_at`.
    fn contents(&mut self, file: &ObjectInfo) -> Result<Vec<u8>, ObjectError> {
        self.read(|r| contents(r, file))
    }

    fn extents(&mut self, file: &ObjectInfo) -> Vec<Extent> {
        self.read(|r| {
            let mut all: Vec<Extent> = Vec::new();
            loop {
                let from = all.last().map_or(0, |last| last.index + 1);
                let page = r.extent_map(&scope(), file.id, file.epoch, from, 64)?;
                let done = page.len() < 64;
                all.extend(page);
                if done {
                    return Ok(all);
                }
            }
        })
        .unwrap()
    }

    /// Every key record of the current generation: (dataset, extent ID) -> value.
    fn key_records(&mut self) -> BTreeMap<(u64, u64), Vec<u8>> {
        key_records(&mut self.volume)
    }

    fn findings(&mut self) -> Vec<NamespaceFinding> {
        check_volume_namespace(&mut self.volume).unwrap().findings
    }

    fn check(&mut self) -> Result<(), String> {
        let findings = self.findings();
        if !findings.is_empty() {
            return Err(format!("namespace findings {findings:?}"));
        }
        check_scrub(&mut self.volume)
    }

    fn data_tree(&mut self) -> BTree {
        let root = self.read(|r| r.dataset(A)).unwrap().data_root;
        BTree::open(TreeIdentity::new(TreeId::DatasetData, A).unwrap(), root).unwrap()
    }

    /// Writes `value` (or removes the record, for `None`) at `key` of A's data tree, keeping
    /// the directory in step: a raw write the engine would never make.
    fn plant_data(&mut self, key: &[u8], value: Option<&[u8]>) {
        self.volume
            .commit(|tx| {
                let parts = tx.parts();
                let mut dkey = vec![DIRECTORY_DATASET_TAG];
                dkey.extend_from_slice(&A.to_be_bytes());
                let mut dvalue = parts.directory.get(parts.store, &dkey)?.unwrap();
                let root =
                    clean_slate_store::slatefs::PageRef::decode(&dvalue[1..1 + PAGE_REF_BYTES])?;
                let mut data = BTree::open(TreeIdentity::new(TreeId::DatasetData, A)?, root)?;
                match value {
                    Some(value) => {
                        data.insert(parts.store, parts.space, parts.generation, key, value)?;
                    }
                    None => {
                        data.remove(parts.store, parts.space, parts.generation, key)?;
                    }
                }
                dvalue[1..1 + PAGE_REF_BYTES].copy_from_slice(&data.root().encode());
                parts.directory.insert(
                    parts.store,
                    parts.space,
                    parts.generation,
                    &dkey,
                    &dvalue,
                )?;
                Ok(())
            })
            .unwrap();
    }

    /// Writes `value` (or removes the record) at `key` of the security tree.
    fn plant_security(&mut self, key: &[u8], value: Option<&[u8]>) -> Result<(), SlateError> {
        self.volume
            .commit(|tx| {
                let parts = tx.parts();
                match value {
                    Some(value) => parts
                        .security
                        .insert(parts.store, parts.space, parts.generation, key, value)
                        .map(|_| ()),
                    None => parts
                        .security
                        .remove(parts.store, parts.space, parts.generation, key)
                        .map(|_| ()),
                }
            })
            .map(|_| ())
    }

    /// Overwrites physical page `page` on the device with `bytes`, flushed.
    fn poke_page(self, page: u64, bytes: &[u8]) -> Self {
        let provider = self.provider.clone();
        let mut device = self.volume.into_device();
        device
            .write_blocks(page * SECTORS_PER_PAGE, SECTORS_PER_PAGE as u32, bytes)
            .unwrap();
        device.flush().unwrap();
        Self::on(device, provider)
    }

    fn raw_page(&mut self, page: u64) -> Vec<u8> {
        let mut bytes = vec![0u8; PAGE_SIZE];
        self.volume
            .reader()
            .unwrap()
            .read_page(page, &mut bytes)
            .unwrap();
        bytes
    }
}

use clean_slate_store::slatefs::PageStore;

fn contents(r: &mut ObjectReader<'_>, file: &ObjectInfo) -> Result<Vec<u8>, ObjectError> {
    let length = r.open(&scope(), file.id, file.epoch)?.length;
    let mut out = Vec::new();
    let mut buffer = vec![0u8; MAX_IO_BYTES];
    while (out.len() as u64) < length {
        let got = r.read_at(&scope(), file.id, file.epoch, out.len() as u64, &mut buffer)?;
        assert!(got > 0);
        out.extend_from_slice(&buffer[..got]);
    }
    Ok(out)
}

fn key_records<D: BlockDevice>(volume: &mut Volume<D>) -> BTreeMap<(u64, u64), Vec<u8>> {
    let security = volume.security().unwrap();
    let mut pages = volume.reader().unwrap();
    let start = [SECURITY_KEY_TAG];
    let end = [SECURITY_KEY_TAG + 1];
    let mut cursor = security
        .range(
            &mut pages,
            Bound::Included(&start[..]),
            Bound::Excluded(&end[..]),
        )
        .unwrap();
    let mut found = BTreeMap::new();
    while let Some(record) = cursor.next(&mut pages).unwrap() {
        let dataset = u64::from_be_bytes(record.key[1..9].try_into().unwrap());
        let extent = u64::from_be_bytes(record.key[9..17].try_into().unwrap());
        found.insert((dataset, extent), record.value);
    }
    found
}

fn pattern(seed: u64, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut x = seed | 1;
    while out.len() < len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.extend_from_slice(&x.to_le_bytes());
    }
    out.truncate(len);
    out
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

// ---------------------------------------------------------------------------------------
// Round trip, no plaintext and no plaintext key on the disk.
// ---------------------------------------------------------------------------------------

#[test]
fn an_encrypted_volume_round_trips_and_keeps_no_plaintext_or_extent_key_on_disk() {
    let mut fs = Fs::new();
    let file = fs.file("f");
    let mut model = vec![];
    let apply = |model: &mut Vec<u8>, offset: usize, data: &[u8]| {
        if model.len() < offset + data.len() {
            model.resize(offset + data.len(), 0);
        }
        model[offset..offset + data.len()].copy_from_slice(data);
    };
    // A marker no tree or allocator page could hold by chance.
    let marker = b"#546 plaintext marker that must never reach the disk".to_vec();
    let mut first = pattern(1, 3 * PAGE_SIZE + 700);
    first[100..100 + marker.len()].copy_from_slice(&marker);
    fs.write(&file, 0, &first).unwrap();
    apply(&mut model, 0, &first);
    let partial = pattern(2, 900);
    fs.write(&file, 4000, &partial).unwrap();
    apply(&mut model, 4000, &partial);
    assert_eq!(fs.contents(&file).unwrap(), model);
    // Truncate into a page, extend: the cleared tail reads back as zeroes.
    fs.commit(|w| w.truncate(&scope(), file.id, file.epoch, 2 * PAGE + 10, None))
        .unwrap();
    model.truncate(2 * PAGE_SIZE + 10);
    fs.commit(|w| w.truncate(&scope(), file.id, file.epoch, 3 * PAGE, None))
        .unwrap();
    model.resize(3 * PAGE_SIZE, 0);
    assert_eq!(fs.contents(&file).unwrap(), model);
    fs.check().unwrap();

    // Every stored page differs from its plaintext, and its CRC is the ciphertext's.
    for extent in fs.extents(&file) {
        let stored = fs.raw_page(extent.page);
        let start = extent.index as usize * PAGE_SIZE;
        let plain = &model[start..(start + PAGE_SIZE).min(model.len())];
        assert_ne!(&stored[..plain.len()], plain);
        assert_eq!(clean_slate_store::slatefs::crc32c(&stored), extent.crc);
    }
    // Neither the plaintext marker nor any extent key the engine drew is anywhere on the disk,
    // on any page (data, security, retired or free).
    let image = fs.volume.device().durable_image();
    assert!(!contains(&image, &marker), "plaintext on the disk");
    let draws = fs.draws.borrow().clone();
    let keys: Vec<&Vec<u8>> = draws
        .iter()
        .filter(|draw| draw.len() == KEY_BYTES)
        .collect();
    assert!(keys.len() >= 5, "{} extent keys drawn", keys.len());
    for key in keys {
        assert!(!contains(&image, key), "a plaintext extent key on the disk");
    }
    // A remount with the same provider reads the same bytes.
    let mut fs = fs.remount();
    assert_eq!(fs.contents(&file).unwrap(), model);
}

#[test]
fn key_records_are_written_and_removed_in_the_same_commit_as_their_extents() {
    let mut fs = Fs::new();
    let f = fs.file("f");
    let g = fs.file("g");
    let check = |fs: &mut Fs, files: &[&ObjectInfo]| {
        // The scrub of the published generation pairs every extent with its key record and
        // finds no key without an extent: both were written (or removed) by one commit.
        fs.check().unwrap();
        let extents: BTreeSet<(u64, u64)> = files
            .iter()
            .flat_map(|file| fs.extents(file))
            .map(|extent| (A, extent.id))
            .collect();
        let keys: BTreeSet<(u64, u64)> = fs.key_records().into_keys().collect();
        assert_eq!(extents, keys);
    };
    fs.write(&f, 0, &pattern(3, 5 * PAGE_SIZE)).unwrap();
    check(&mut fs, &[&f]);
    // An overwrite of two pages and part of a third: three new keys, three old ones gone.
    let before = fs.key_records();
    fs.write(&g, 0, &pattern(4, 2 * PAGE_SIZE)).unwrap();
    fs.write(&f, PAGE + 1, &pattern(5, 2 * PAGE_SIZE)).unwrap();
    check(&mut fs, &[&f, &g]);
    let after = fs.key_records();
    assert_eq!(
        before.keys().filter(|key| !after.contains_key(key)).count(),
        3
    );
    // Truncate, a replacing rename and a remove.
    fs.commit(|w| w.truncate(&scope(), f.id, f.epoch, PAGE + 5, None))
        .unwrap();
    check(&mut fs, &[&f, &g]);
    fs.commit(|w| {
        w.rename(&Rename {
            from: scope(),
            from_parent: A,
            from_name: b"g",
            to: scope(),
            to_parent: A,
            to_name: b"f",
            replace: true,
            expected_revision: None,
        })
    })
    .unwrap();
    check(&mut fs, &[&g]);
    fs.commit(|w| w.remove(&scope(), A, b"f", None)).unwrap();
    check(&mut fs, &[]);
    assert!(fs.key_records().is_empty());
}

// ---------------------------------------------------------------------------------------
// Authentication, checksum and identity before plaintext.
// ---------------------------------------------------------------------------------------

/// A volume with `f` (three full pages) and `g` (one page): (fs, f, g).
fn two_files() -> (Fs, ObjectInfo, ObjectInfo) {
    let mut fs = Fs::new();
    let f = fs.file("f");
    let g = fs.file("g");
    fs.write(&f, 0, &pattern(10, 3 * PAGE_SIZE)).unwrap();
    fs.write(&g, 0, &pattern(11, PAGE_SIZE)).unwrap();
    (fs, f, g)
}

fn read_page(fs: &mut Fs, file: &ObjectInfo, index: u64) -> Result<Vec<u8>, ObjectError> {
    let mut out = vec![0x5Au8; PAGE_SIZE];
    fs.read(|r| r.read_at(&scope(), file.id, file.epoch, index * PAGE, &mut out))?;
    Ok(out)
}

#[test]
fn tampered_ciphertext_is_refused_as_corrupt_never_returned_as_zeroes() {
    // One bit of the stored ciphertext: the extent's CRC-32C refuses it first.
    let (mut fs, f, _) = two_files();
    let extent = fs.extents(&f)[1];
    let mut bytes = fs.raw_page(extent.page);
    bytes[77] ^= 0x10;
    let mut fs = fs.poke_page(extent.page, &bytes);
    assert_eq!(read_page(&mut fs, &f, 1), Err(ObjectError::Corrupt));
    assert!(read_page(&mut fs, &f, 0).is_ok(), "other pages still read");
    // A write that keeps bytes of the damaged page is refused before anything is written.
    let generation = fs.volume.generation();
    assert_eq!(fs.write(&f, PAGE + 3, b"xy"), Err(ObjectError::Corrupt));
    assert_eq!(fs.volume.generation(), generation);

    // The same bit, with the extent record's CRC made to match: the AEAD refuses it.
    let (mut fs, f, _) = two_files();
    let extent = fs.extents(&f)[1];
    let mut bytes = fs.raw_page(extent.page);
    bytes[77] ^= 0x10;
    let forged = Extent {
        crc: clean_slate_store::slatefs::crc32c(&bytes),
        ..extent
    };
    fs.plant_data(&extent_key(f.id, 1), Some(&encode_extent(&forged)));
    let mut fs = fs.poke_page(extent.page, &bytes);
    assert_eq!(read_page(&mut fs, &f, 1), Err(ObjectError::Corrupt));
    assert_eq!(fs.write(&f, PAGE + 3, b"xy"), Err(ObjectError::Corrupt));
    // The scrub's tail check opens pages too: truncating into the damaged page is refused.
    assert_eq!(
        fs.commit(|w| w.truncate(&scope(), f.id, f.epoch, PAGE + 9, None)),
        Err(ObjectError::Corrupt)
    );
}

#[test]
fn a_ciphertext_moved_to_another_page_or_object_is_refused() {
    // Page 2's extent record (its ciphertext, CRC and extent ID, so its own key record) put
    // at page 0 of the same file: the data AAD binds the page index.
    let (mut fs, f, g) = two_files();
    let extents = fs.extents(&f);
    fs.plant_data(&extent_key(f.id, 0), Some(&encode_extent(&extents[2])));
    assert_eq!(read_page(&mut fs, &f, 0), Err(ObjectError::Corrupt));
    assert!(read_page(&mut fs, &f, 2).is_ok());
    // f's page 1 put at page 0 of g: the data AAD binds the object.
    let (mut fs, f, g2) = two_files();
    let extents = fs.extents(&f);
    fs.plant_data(&extent_key(g2.id, 0), Some(&encode_extent(&extents[1])));
    assert_eq!(read_page(&mut fs, &g2, 0), Err(ObjectError::Corrupt));
    let _ = g;
    // A key record moved to another extent ID: the wrap AAD binds the extent ID.
    let (mut fs, f, g) = two_files();
    let f0 = fs.extents(&f)[0];
    let g0 = fs.extents(&g)[0];
    let records = fs.key_records();
    let moved = records[&(A, f0.id)].clone();
    fs.plant_security(&key_record_key(A, g0.id), Some(&moved))
        .unwrap();
    assert_eq!(read_page(&mut fs, &g, 0), Err(ObjectError::Corrupt));
    assert!(read_page(&mut fs, &f, 0).is_ok());
}

#[test]
fn a_tampered_missing_or_unknown_key_record_is_refused() {
    let (mut fs, f, _) = two_files();
    let extent = fs.extents(&f)[0];
    let key = key_record_key(A, extent.id);
    let original = fs.key_records()[&(A, extent.id)].clone();
    // A bit of the wrapped key, then of the data tag.
    for at in [40, 117] {
        let mut value = original.clone();
        value[at] ^= 1;
        fs.plant_security(&key, Some(&value)).unwrap();
        assert_eq!(
            read_page(&mut fs, &f, 0),
            Err(ObjectError::Corrupt),
            "byte {at}"
        );
    }
    // The epoch relabelled: the wrap AAD and the wrapping key bind it.
    let mut value = original.clone();
    value[2] = 1;
    fs.plant_security(&key, Some(&value)).unwrap();
    assert_eq!(read_page(&mut fs, &f, 0), Err(ObjectError::Corrupt));
    // Another record version or algorithm is incompatible, not corrupt.
    for at in [0, 1] {
        let mut value = original.clone();
        value[at] = 2;
        fs.plant_security(&key, Some(&value)).unwrap();
        assert_eq!(
            read_page(&mut fs, &f, 0),
            Err(ObjectError::Unsupported),
            "byte {at}"
        );
    }
    // Gone: the extent cannot be opened, and the scrub says why.
    fs.plant_security(&key, None).unwrap();
    assert_eq!(read_page(&mut fs, &f, 0), Err(ObjectError::Corrupt));
    assert!(fs.findings().contains(&NamespaceFinding::MissingKey {
        dataset: A,
        object: f.id,
        index: 0
    }));
    // Back as it was: it opens again.
    fs.plant_security(&key, Some(&original)).unwrap();
    assert!(read_page(&mut fs, &f, 0).is_ok());
    // A key record no extent names is reported.
    fs.plant_security(&key_record_key(A, 999_999), Some(&original))
        .unwrap();
    assert!(fs.findings().contains(&NamespaceFinding::StrayKey {
        dataset: A,
        extent: 999_999
    }));
}

// ---------------------------------------------------------------------------------------
// Keys attached or not; plain volumes.
// ---------------------------------------------------------------------------------------

#[test]
fn without_keys_an_encrypted_volume_serves_names_but_never_bytes() {
    let (fs, f, _) = two_files();
    let mut volume = Volume::mount(fs.volume.into_device(), MountOptions::default()).unwrap();
    assert!(!volume.has_keys());
    let found = read_objects(&mut volume, &Nfc, |r| r.lookup(&scope(), A, b"f")).unwrap();
    assert_eq!((found.id, found.length), (f.id, 3 * PAGE));
    let mut out = vec![0x5Au8; 100];
    assert_eq!(
        read_objects(&mut volume, &Nfc, |r| r.read_at(
            &scope(),
            f.id,
            f.epoch,
            0,
            &mut out
        )),
        Err(ObjectError::Unsupported)
    );
    let generation = volume.generation();
    assert_eq!(
        commit_objects(&mut volume, &Nfc, |w| w.write_at(
            &scope(),
            f.id,
            f.epoch,
            0,
            b"x",
            None
        ))
        .map(|_| ()),
        Err(ObjectError::Unsupported)
    );
    assert_eq!(volume.generation(), generation);
    // The scrub's tail check of a partial last page needs the keys too.
    commit_objects(&mut volume, &Nfc, |w| {
        w.truncate(&scope(), f.id, f.epoch, 2 * PAGE, None)
    })
    .unwrap();
    assert!(check_volume_namespace(&mut volume).is_ok());
    // Removing needs no key: the records go with the extents.
    commit_objects(&mut volume, &Nfc, |w| w.remove(&scope(), A, b"f", None)).unwrap();
    assert!(check_volume_namespace(&mut volume).unwrap().is_clean());
    // A provider without the current epoch is refused; with it, bytes come back.
    assert_eq!(
        volume.attach_keys(ExtentKeys::new(
            Box::new(Shared::with(&[5])),
            Box::new(FixtureEntropy::new(1))
        )),
        Err(SlateError::Crypto(CryptoError::UnknownEpoch(0)))
    );
    volume
        .attach_keys(ExtentKeys::new(
            Box::new(Shared::with(&[0])),
            Box::new(FixtureEntropy::new(2)),
        ))
        .unwrap();
    let g = read_objects(&mut volume, &Nfc, |r| r.lookup(&scope(), A, b"g")).unwrap();
    let mut out = vec![0u8; PAGE_SIZE];
    read_objects(&mut volume, &Nfc, |r| {
        r.read_at(&scope(), g.id, g.epoch, 0, &mut out)
    })
    .unwrap();
    assert_eq!(out, pattern(11, PAGE_SIZE));
    // The debug form shows no key material.
    assert_eq!(
        format!("{:?}", volume.detach_keys().unwrap()),
        "ExtentKeys(<redacted>)"
    );
}

#[test]
fn a_plain_volume_takes_no_keys_and_refuses_a_key_record_at_commit() {
    let device = formatted(&DISK, 0);
    let mut volume = Volume::mount(device, MountOptions::default()).unwrap();
    assert_eq!(
        volume.attach_keys(ExtentKeys::new(
            Box::new(Shared::with(&[0])),
            Box::new(FixtureEntropy::new(3))
        )),
        Err(SlateError::Unsupported)
    );
    let generation = volume.generation();
    let refused = volume.commit(|tx| {
        let parts = tx.parts();
        parts.security.insert(
            parts.store,
            parts.space,
            parts.generation,
            &key_record_key(A, 1),
            &[1; 118],
        )?;
        Ok(())
    });
    assert_eq!(
        refused.map(|_| ()),
        Err(SlateError::UnsupportedFeatures(INCOMPAT_ENCRYPTED_EXTENTS))
    );
    assert_eq!(volume.generation(), generation);
}

// ---------------------------------------------------------------------------------------
// Key epochs and rotation.
// ---------------------------------------------------------------------------------------

/// Everything needed to try to open one extent outside the engine: its identity, place, key
/// record and ciphertext.
struct Stale {
    identity: ExtentIdentity,
    place: ExtentPlace,
    record: KeyRecord,
    ciphertext: Vec<u8>,
    record_bytes: Vec<u8>,
}

fn try_open(provider: &dyn KeyProvider, stale: &Stale) -> Result<Vec<u8>, CryptoError> {
    let mut plain = vec![0u8; EXTENT_BYTES];
    open_extent(
        provider,
        &stale.identity,
        stale.place,
        &stale.record,
        stale.ciphertext.as_slice().try_into().unwrap(),
        plain.as_mut_slice().try_into().unwrap(),
    )?;
    Ok(plain)
}

#[test]
fn rotation_rewraps_every_key_in_batches_and_a_destroyed_epochs_stale_key_cannot_be_unwrapped() {
    let mut fs = Fs::new();
    let big = fs.file("big");
    fs.fill(&big, 150, 0x42);
    let small = fs.file("small");
    fs.write(&small, 0, &pattern(20, 2 * PAGE_SIZE + 3))
        .unwrap();
    let doomed = fs.file("doomed");
    let secret = pattern(21, PAGE_SIZE);
    fs.write(&doomed, 0, &secret).unwrap();
    // The doomed extent's key record and ciphertext, as they stand before it is deleted.
    let extent = fs.extents(&doomed)[0];
    let record_bytes = fs.key_records()[&(A, extent.id)].clone();
    let stale = Stale {
        identity: ExtentIdentity {
            volume_uuid: UUID,
            dataset: A,
            extent: extent.id,
        },
        place: ExtentPlace {
            object: doomed.id,
            page_index: 0,
        },
        record: KeyRecord::decode(&record_bytes).unwrap(),
        ciphertext: fs.raw_page(extent.page),
        record_bytes,
    };
    fs.commit(|w| w.remove(&scope(), A, b"doomed", None))
        .unwrap();
    assert!(!fs.key_records().contains_key(&(A, extent.id)));
    // The removed record survives on the disk in the retired security page (copy-on-write),
    // and with epoch 0 still alive it opens: the threat rotation answers.
    let image = fs.volume.device().durable_image();
    assert!(
        contains(&image, &stale.record_bytes),
        "the stale copy is on the disk"
    );
    assert_eq!(try_open(&fs.provider, &stale), Ok(secret.clone()));

    // A rotation is refused, writing nothing, until the provider holds epoch 1.
    let generation = fs.volume.generation();
    assert_eq!(
        rotate_key_epoch(&mut fs.volume, 16),
        Err(SlateError::Crypto(CryptoError::UnknownEpoch(1)))
    );
    assert_eq!(fs.volume.generation(), generation);
    fs.provider.add(1);
    let keys = fs.key_records().len() as u64;
    assert_eq!(keys, 150 + 3);
    let rotation = rotate_key_epoch(&mut fs.volume, 16).unwrap();
    assert_eq!((rotation.from, rotation.to), (0, 1));
    assert_eq!(rotation.rewrapped, keys);
    assert_eq!(rotation.batches, keys.div_ceil(16));
    // Bounded batches, each an ordinary commit, then the publication of the epoch.
    assert_eq!(fs.volume.generation(), generation + rotation.batches + 1);
    assert_eq!(fs.volume.volume_record().key_epoch, 1);
    for value in fs.key_records().values() {
        assert_eq!(KeyRecord::decode(value).unwrap().wrapped.epoch, 1);
    }
    // Epoch 0 is destroyed: the stale wrapped key cannot be unwrapped any more, by this
    // provider or by one that never had epoch 0.
    assert_eq!(
        try_open(&fs.provider, &stale),
        Err(CryptoError::EpochDestroyed(0))
    );
    assert_eq!(
        try_open(&Shared::with(&[1]), &stale),
        Err(CryptoError::UnknownEpoch(0))
    );
    // The live data is intact, also after a remount with a provider holding epoch 1 only.
    let big_bytes = fs.contents(&big).unwrap();
    assert!(big_bytes.iter().all(|byte| *byte == 0x42));
    let small_bytes = fs.contents(&small).unwrap();
    fs.check().unwrap();
    let device = fs.volume.into_device();
    let mut fs = Fs::on(device, Shared::with(&[1]));
    assert_eq!(fs.contents(&big).unwrap(), big_bytes);
    assert_eq!(fs.contents(&small).unwrap(), small_bytes);
    // New extents are sealed under epoch 1.
    let fresh = fs.file("fresh");
    fs.write(&fresh, 0, b"after rotation").unwrap();
    let id = fs.extents(&fresh)[0].id;
    assert_eq!(
        KeyRecord::decode(&fs.key_records()[&(A, id)])
            .unwrap()
            .wrapped
            .epoch,
        1
    );
    fs.check().unwrap();
    // And again, 1 to 2, in batches as large as allowed.
    fs.provider.add(2);
    let again = rotate_key_epoch(&mut fs.volume, 1_000).unwrap();
    assert_eq!((again.from, again.to), (1, 2));
    assert_eq!(
        again.batches,
        again.rewrapped.div_ceil(MAX_ROTATION_BATCH as u64)
    );
    assert_eq!(fs.contents(&big).unwrap(), big_bytes);
    // An attempt to lower the key epoch is refused before anything is written.
    let generation = fs.volume.generation();
    assert_eq!(
        fs.volume
            .commit(|tx| {
                let mut record = tx.volume_record();
                record.key_epoch = 1;
                tx.set_volume_record(record)
            })
            .map(|_| ()),
        Err(SlateError::HighWaterRewound)
    );
    assert_eq!(fs.volume.generation(), generation);
}

#[test]
fn an_interrupted_rotation_finishes_when_run_again_and_the_scrub_accepts_its_middle() {
    let mut fs = Fs::new();
    let file = fs.file("f");
    fs.fill(&file, 40, 7);
    fs.provider.add(1);
    // Half re-wrapped by hand (as a crash between batches leaves it): the scrub accepts keys
    // under the current epoch and the next one, and reads still work.
    let records = fs.key_records();
    let provider = fs.provider.clone();
    let mut entropy = FixtureEntropy::new(99);
    for ((dataset, extent), value) in records.iter().take(20) {
        let record = KeyRecord::decode(value).unwrap();
        let identity = ExtentIdentity {
            volume_uuid: UUID,
            dataset: *dataset,
            extent: *extent,
        };
        let next = clean_slate_store::slatefs::crypto::rewrap_key_record(
            &provider,
            1,
            &mut entropy,
            &identity,
            &record,
        )
        .unwrap();
        fs.plant_security(&key_record_key(*dataset, *extent), Some(&next.encode()))
            .unwrap();
    }
    fs.check().unwrap();
    assert!(fs.contents(&file).unwrap().iter().all(|byte| *byte == 7));
    let rotation = rotate_key_epoch(&mut fs.volume, 8).unwrap();
    assert_eq!((rotation.rewrapped, rotation.already), (20, 20));
    assert_eq!(rotation.batches, 3);
    assert_eq!(fs.volume.volume_record().key_epoch, 1);
    fs.check().unwrap();
    // A key under an epoch that is neither current nor next is reported.
    let (key, value) = fs.key_records().into_iter().next().unwrap();
    let mut forged = value.clone();
    forged[2..6].copy_from_slice(&7u32.to_le_bytes());
    fs.plant_security(&key_record_key(key.0, key.1), Some(&forged))
        .unwrap();
    assert!(fs
        .findings()
        .contains(&NamespaceFinding::KeyEpochOutOfRange {
            dataset: key.0,
            extent: key.1,
            epoch: 7
        }));
}

// ---------------------------------------------------------------------------------------
// Orphans: keys go only after the fence is durable.
// ---------------------------------------------------------------------------------------

fn reclaim(fs: &mut Fs) -> (bool, Committed) {
    let faults = fs.faults;
    commit_objects(&mut fs.volume, &Nfc, |w| {
        w.inject_faults(faults);
        w.reclaim_orphans(u64::MAX, 16, MAX_PAYLOAD_PAGES)
    })
    .map(|(batch, committed)| (batch.more, committed))
    .unwrap()
}

#[test]
fn a_large_unlink_keeps_its_keys_until_cleanup_batches_after_the_fence() {
    let mut fs = Fs::with_features(INCOMPAT_ENCRYPTED_EXTENTS | INCOMPAT_ORPHAN_RECORDS);
    let big = fs.file("big");
    fs.fill(&big, LARGE, 0x24);
    assert_eq!(fs.key_records().len() as u64, LARGE);
    // The unlink commit fences the file and hides it: every key record is still there.
    fs.commit(|w| w.remove(&scope(), A, b"big", None)).unwrap();
    assert_eq!(check_orphan_records(&mut fs.volume).unwrap().len(), 1);
    assert_eq!(fs.key_records().len() as u64, LARGE);
    fs.check().unwrap();
    // Each later batch removes keys together with the extents it frees.
    let mut left = LARGE;
    loop {
        let (more, _) = reclaim(&mut fs);
        let keys = fs.key_records().len() as u64;
        assert!(keys < left || !more, "a batch removed no key");
        left = keys;
        fs.check().unwrap();
        if !more {
            break;
        }
    }
    assert_eq!(left, 0);
    assert!(check_orphan_records(&mut fs.volume).unwrap().is_empty());
}

fn abandonment_order(control: bool) -> Result<(), String> {
    let mut fs = Fs::with_features(INCOMPAT_ENCRYPTED_EXTENTS | INCOMPAT_ORPHAN_RECORDS);
    fs.faults.free_with_abandonment = control;
    let session = SessionId::new(1, 1);
    let temp = commit_objects(&mut fs.volume, &Nfc, |w| {
        w.set_session_for_test(Some(session));
        w.create_temporary(&scope(), A)
    })
    .unwrap()
    .0;
    commit_objects(&mut fs.volume, &Nfc, |w| {
        w.set_session_for_test(Some(session));
        w.write_at(&scope(), temp.id, temp.epoch, 0, &[3; 2 * PAGE_SIZE], None)
    })
    .unwrap();
    if fs.key_records().len() != 2 {
        return Err("two keys before".into());
    }
    // The batch that abandons the temporary fences it; its keys must outlive that commit.
    reclaim(&mut fs);
    let after_fence = fs.key_records().len();
    if after_fence != 2 {
        return Err(format!(
            "{after_fence} keys left after the fencing commit: removed before the fence was durable"
        ));
    }
    while reclaim(&mut fs).0 {}
    if !fs.key_records().is_empty() {
        return Err("keys left after cleanup".into());
    }
    fs.check()
}

#[test]
fn abandonment_removes_keys_only_after_the_fence_and_a_control_that_does_not_is_caught() {
    abandonment_order(false).unwrap();
    let caught = abandonment_order(true);
    assert!(caught.is_err(), "the control was not caught");
    eprintln!("control: {}", caught.unwrap_err());
}

// ---------------------------------------------------------------------------------------
// The coordinator on an encrypted volume.
// ---------------------------------------------------------------------------------------

type Coord = Coordinator<FaultDevice, Nfc>;

fn request(coord: &mut Coord, session: SessionId, sequence: u64, mutation: Mutation) -> Completion {
    let Begun::Operation(operation) = coord.begin(session, sequence).unwrap() else {
        panic!("duplicate");
    };
    coord.stage(operation, mutation).unwrap();
    coord.commit(operation).unwrap();
    let mut done = coord.run().unwrap();
    assert_eq!(done.len(), 1);
    done.remove(0)
}

fn ok_object(completion: &Completion) -> ResultObject {
    match &completion.disposition {
        Disposition::Durable(outcome) if outcome.status == STATUS_OK => {
            ResultObject::decode(&outcome.result).unwrap()
        }
        other => panic!("{other:?}"),
    }
}

fn coord_contents(coord: &mut Coord, session: SessionId, id: u64, epoch: u64) -> Vec<u8> {
    coord
        .read_as(session, |r| {
            contents(
                r,
                &ObjectInfo {
                    dataset: A,
                    id,
                    epoch,
                    parent: A,
                    revision: 0,
                    length: 0,
                    kind: ObjectKind::File,
                    name: Vec::new(),
                },
            )
        })
        .unwrap()
}

#[test]
fn the_coordinator_serves_an_encrypted_volume_end_to_end() {
    let device = formatted(
        &DISK,
        INCOMPAT_ENCRYPTED_EXTENTS | INCOMPAT_OUTCOME_RECORDS | INCOMPAT_ORPHAN_RECORDS,
    );
    let mut volume = Volume::mount(device, MountOptions::default()).unwrap();
    volume
        .attach_keys(ExtentKeys::new(
            Box::new(Shared::with(&[0])),
            Box::new(FixtureEntropy::new(0x546_c000)),
        ))
        .unwrap();
    let mut coord = Coordinator::start_boot(volume, Nfc, CoordinatorOptions::default()).unwrap();
    let client = SessionId::new(coord.boot_epoch(), 1);
    coord.admit(client).unwrap();
    let mut sequence = 0;
    let mut next = || {
        sequence += 1;
        sequence
    };
    let dataset = ok_object(&request(
        &mut coord,
        client,
        next(),
        Mutation::CreateDataset {
            class: DatasetClass::User,
            owner: 1,
        },
    ));
    assert_eq!(dataset.id, A);
    // Write and Truncate on a named file.
    let doc = ok_object(&request(
        &mut coord,
        client,
        next(),
        Mutation::Create {
            scope: scope(),
            folder: A,
            name: b"doc".to_vec(),
            kind: ObjectKind::File,
            expected_revision: None,
        },
    ));
    let bytes = pattern(30, 3 * PAGE_SIZE + 11);
    let wrote = ok_object(&request(
        &mut coord,
        client,
        next(),
        Mutation::Write {
            scope: scope(),
            file: doc.id,
            epoch: doc.epoch,
            offset: 0,
            data: bytes.clone(),
            expected_revision: None,
        },
    ));
    assert_eq!(wrote.length, bytes.len() as u64);
    assert_eq!(coord_contents(&mut coord, client, doc.id, doc.epoch), bytes);
    ok_object(&request(
        &mut coord,
        client,
        next(),
        Mutation::Truncate {
            scope: scope(),
            file: doc.id,
            epoch: doc.epoch,
            length: PAGE + 5,
            expected_revision: None,
        },
    ));
    assert_eq!(
        coord_contents(&mut coord, client, doc.id, doc.epoch),
        bytes[..PAGE_SIZE + 5].to_vec()
    );
    // A temporary filled past one transaction's budget, linked over `doc`.
    let temp = ok_object(&request(
        &mut coord,
        client,
        next(),
        Mutation::CreateTemporary {
            scope: scope(),
            folder: A,
        },
    ));
    let chunk = pattern(31, MAX_IO_BYTES);
    let mut at = 0;
    while at < LARGE * PAGE {
        ok_object(&request(
            &mut coord,
            client,
            next(),
            Mutation::Write {
                scope: scope(),
                file: temp.id,
                epoch: temp.epoch,
                offset: at,
                data: chunk.clone(),
                expected_revision: None,
            },
        ));
        at += MAX_IO_BYTES as u64;
    }
    let linked = ok_object(&request(
        &mut coord,
        client,
        next(),
        Mutation::Link {
            scope: scope(),
            file: temp.id,
            epoch: temp.epoch,
            folder: A,
            name: b"doc".to_vec(),
            expected_replaced: Some((doc.id, doc.epoch)),
        },
    ));
    assert_eq!(linked.id, temp.id);
    let linked_bytes = coord_contents(&mut coord, client, temp.id, temp.epoch);
    assert_eq!(linked_bytes.len() as u64, at);
    assert_eq!(&linked_bytes[..MAX_IO_BYTES], &chunk[..]);
    assert_eq!(
        check_volume_namespace(coord.volume_mut()).unwrap().findings,
        vec![]
    );
    // A large unlink through the coordinator: keys stay until the idle cleanup batches.
    let pages = at / PAGE;
    let keys = key_records(coord.volume_mut()).len() as u64;
    assert_eq!(keys, pages);
    let removed = request(
        &mut coord,
        client,
        next(),
        Mutation::Remove {
            scope: scope(),
            folder: A,
            name: b"doc".to_vec(),
            expected_revision: None,
        },
    );
    assert_eq!(ok_object(&removed).id, temp.id);
    assert_eq!(key_records(coord.volume_mut()).len() as u64, pages);
    assert!(coord.orphans_waiting());
    let mut commits = 0;
    while coord.housekeeping_pending() {
        assert!(coord.run_once().unwrap().is_empty());
        commits += 1;
        assert!(commits < 100);
        assert!(check_volume_namespace(coord.volume_mut())
            .unwrap()
            .is_clean());
    }
    assert_eq!(commits, pages.div_ceil(MAX_PAYLOAD_PAGES));
    assert!(key_records(coord.volume_mut()).is_empty());
    let (mut volume, _) = coord.into_parts();
    check_scrub(&mut volume).unwrap();
}

// ---------------------------------------------------------------------------------------
// Budgets: section 4's metadata estimate, and a 64-page write in one transaction.
// ---------------------------------------------------------------------------------------

#[test]
fn encrypted_metadata_per_payload_page_is_measured() {
    // The method of #543's `extent_and_metadata_bytes_per_payload_page_are_measured`: node
    // pages of the trees that grow with payload, divided by the payload pages. With
    // encryption the security tree grows too, by one key record per page.
    for (pattern_name, sparse) in [("sequential", false), ("every other page", true)] {
        let mut fs = Fs::new();
        let file = fs.file("f");
        let pages: u64 = 2048 - 400;
        if sparse {
            let mut at = 0;
            while at < pages {
                fs.commit(|w| {
                    for k in 0..32 {
                        let page = at + 2 * k;
                        if page < pages {
                            w.write_at(
                                &scope(),
                                file.id,
                                file.epoch,
                                page * PAGE,
                                &[1; PAGE_SIZE],
                                None,
                            )?;
                        }
                    }
                    Ok(())
                })
                .unwrap();
                at += 64;
            }
        } else {
            fs.fill(&file, pages, 1);
        }
        let payload = fs.extents(&file).len() as u64;
        let data = fs.data_tree();
        let security = fs.volume.security().unwrap();
        let mut reader = fs.volume.reader().unwrap();
        let data_stats = data.verify(&mut reader).unwrap();
        let security_stats = security.verify(&mut reader).unwrap();
        let page = PAGE as f64;
        let data_per_page = data_stats.nodes as f64 * page / payload as f64;
        let security_per_page = security_stats.nodes as f64 * page / payload as f64;
        let total = data_per_page + security_per_page;
        let percent = 100.0 * total / page;
        // Records alone: an extent record and a key record with their slots and lengths.
        let records = (17 + 33 + 4 + 2) as f64 + (17 + 118 + 4 + 2) as f64;
        eprintln!(
            "encrypted, {pattern_name}: {payload} payload pages; data tree {} nodes ({} leaves, \
             height {}), security tree {} nodes ({} leaves, height {}, {} records); \
             {data_per_page:.1} + {security_per_page:.1} = {total:.1} metadata bytes per \
             payload page ({percent:.2}%); records alone {records} bytes ({:.2}%)",
            data_stats.nodes,
            data_stats.leaves,
            data_stats.height,
            security_stats.nodes,
            security_stats.leaves,
            security_stats.height,
            security_stats.records,
            100.0 * records / page,
        );
        // Not section 4's ~4% (see the #546 amendment entry: the measured figure is over it,
        // a finding reported there, not a budget change); the bound only catches a regression
        // past what was measured when this test was written (10.1% sequential).
        assert!(percent < 12.0, "{percent:.2}% of payload");
        fs.check().unwrap();
    }
}

#[test]
fn a_64_page_write_with_its_key_records_fits_one_transaction() {
    // The worst shape for the security tree within one transaction: 64 new key records and
    // 64 removed ones, the removed ones interleaved with another file's keys so they sit in
    // as many leaves as possible.
    let mut fs = Fs::new();
    let a = fs.file("a");
    let b = fs.file("b");
    for index in 0..64u64 {
        fs.commit(|w| {
            w.write_at(&scope(), a.id, a.epoch, index * PAGE, &[1; PAGE_SIZE], None)?;
            w.write_at(&scope(), b.id, b.epoch, index * PAGE, &[2; PAGE_SIZE], None)
        })
        .unwrap();
    }
    let chunk = vec![9u8; MAX_IO_BYTES];
    let (_, committed) = fs
        .commit_full(|w| {
            for call in 0..4u64 {
                w.write_at(&scope(), a.id, a.epoch, call * 16 * PAGE, &chunk, None)?;
            }
            Ok(())
        })
        .unwrap();
    let Committed::Published { summary, .. } = committed else {
        panic!("nothing published");
    };
    let allocated = summary.allocated.iter_pages().count() as u64;
    let metadata = allocated - 64;
    eprintln!(
        "64-page overwrite with 64 key records written and 64 removed: {allocated} pages \
         allocated ({metadata} metadata, pool and list included; budget {MAX_METADATA_PAGES}), \
         {} retired",
        summary.retired.iter_pages().count()
    );
    assert!(metadata <= MAX_METADATA_PAGES);
    assert!(fs.contents(&a).unwrap().iter().all(|byte| *byte == 9));
    fs.check().unwrap();
}
