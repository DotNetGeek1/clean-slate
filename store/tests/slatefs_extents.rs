// SlateFS FS2 (#543): extents, sparse files, range reads and writes and truncate, checked
// against an independent byte model. `docs/SLATEFS-CORE.md` sections 4 and 7 are the
// contract; #667's extent-ID share is tested here (no reuse, a bounded and durable
// high-water, overflow refused) and across crashes in `slatefs_crash_matrix.rs`.
//
// The model ([`FileModel`]) is a `Vec<u8>` and the set of logical pages that hold an extent:
// it shares no code with the engine. Seeded sequences of sparse writes, overwrites,
// truncates, extends, removes and recreates drive both, a commit at a time, and after every
// commit each file's bytes (read back through `read_at`), its extent map, its length and the
// extent-ID high-water must equal the model's, and the structural and page scrubs must be
// clean.
//
// Plain and encrypted (#546): `slatefs_extents_encrypted.rs` `include!`s this file and runs
// every test on encrypted volumes (`slatefs_testkit`'s encrypted mode; hence `//`, not `//!`,
// above). Where a test looks at stored bytes or plants records raw, encrypted mode seals and
// opens them outside the engine (`seal_for_test`, `open_for_test`) or expects the key-record
// findings the raw edit causes; the measurement test's figures stay the data tree's alone
// (`slatefs_encryption.rs` measures the key records).

mod slatefs_testkit;

use std::collections::BTreeSet;

use clean_slate_block::fault_device::{FaultConfig, FaultDevice, SplitMix64 as Rng};
use clean_slate_store::slatefs::{
    check_volume_namespace, commit_objects, encode_extent, extent_key, key_record_key,
    read_objects, BTree, Committed, DatasetClass, Extent, MountOptions, NameCheck,
    NamespaceFinding, ObjectError, ObjectFaults, ObjectInfo, ObjectKind, ObjectReader,
    ObjectWriter, PageRef, PlanSummary, Rename, Scope, TreeId, TreeIdentity, Volume,
    DIRECTORY_DATASET_TAG, MAX_EXTENT_ID, MAX_EXTENT_MAP_ENTRIES, MAX_IO_BYTES, MAX_PAYLOAD_PAGES,
    OBJECT_ID_BASE, PAGE_REF_BYTES, PAGE_SIZE, RECORD_VERSION, SECURITY_TOMBSTONE_TAG,
    VOLUME_RECORD_KEY,
};
use slatefs_testkit::{check_scrub, format_device, Disk};

const DISK: Disk = Disk::new(512, 512, 4096);
const PAGE: u64 = PAGE_SIZE as u64;
/// The dataset every volume here creates first: its ID is its root folder's.
const A: u64 = OBJECT_ID_BASE + 1;
const FIRST_SEED: u64 = 0x543_0000;
const MODEL_SEEDS: u64 = 4;
const MODEL_STEPS: usize = 90;
/// Model files stay below this many pages, so a whole-file check stays cheap.
const MODEL_FILE_PAGES: u64 = 100;
const SCALE_ENV: &str = "SLATEFS_EXTENTS_SCALE";

fn scale() -> u64 {
    std::env::var(SCALE_ENV)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(1)
}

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
// A mounted volume with dataset A.
// ---------------------------------------------------------------------------------------

struct Fs {
    volume: Volume<FaultDevice>,
    faults: ObjectFaults,
}

impl Fs {
    fn new() -> Self {
        Self::with_faults(ObjectFaults::default())
    }

    fn with_faults(faults: ObjectFaults) -> Self {
        let mut device = DISK.device(FaultConfig::default());
        format_device(&mut device, &DISK).unwrap();
        let volume = slatefs_testkit::mount(device, MountOptions::default()).unwrap();
        let mut fs = Self { volume, faults };
        let dataset = fs
            .commit(|w| w.create_dataset(DatasetClass::User, 1))
            .unwrap();
        assert_eq!(dataset.dataset, A);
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

    fn truncate(&mut self, file: &ObjectInfo, length: u64) -> Result<ObjectInfo, ObjectError> {
        self.commit(|w| w.truncate(&scope(), file.id, file.epoch, length, None))
    }

    /// The whole file, read back through `read_at` in 64 KiB calls.
    fn contents(&mut self, file: &ObjectInfo) -> Result<Vec<u8>, ObjectError> {
        self.read(|r| {
            let length = r.open(&scope(), file.id, file.epoch)?.length;
            let mut out = Vec::new();
            let mut buffer = vec![0u8; MAX_IO_BYTES];
            while (out.len() as u64) < length {
                let got =
                    r.read_at(&scope(), file.id, file.epoch, out.len() as u64, &mut buffer)?;
                assert!(got > 0, "a read inside the file returned nothing");
                out.extend_from_slice(&buffer[..got]);
            }
            Ok(out)
        })
    }

    /// Every extent of the file, through `extent_map` pages.
    fn extents(&mut self, file: &ObjectInfo) -> Result<Vec<Extent>, ObjectError> {
        self.read(|r| {
            let mut all: Vec<Extent> = Vec::new();
            loop {
                let from = all.last().map_or(0, |last| last.index + 1);
                let page =
                    r.extent_map(&scope(), file.id, file.epoch, from, MAX_EXTENT_MAP_ENTRIES)?;
                let done = page.len() < MAX_EXTENT_MAP_ENTRIES;
                all.extend(page);
                if done {
                    return Ok(all);
                }
            }
        })
    }

    fn high_water(&mut self) -> u64 {
        self.read(|r| r.volume_record())
            .unwrap()
            .extent_id_high_water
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

    /// The dataset's data tree as the current generation names it.
    fn data_tree(&mut self) -> BTree {
        let root = self.read(|r| r.dataset(A)).unwrap().data_root;
        BTree::open(TreeIdentity::new(TreeId::DatasetData, A).unwrap(), root).unwrap()
    }
}

fn pattern(rng: &mut Rng, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        out.extend_from_slice(&rng.next_u64().to_le_bytes());
    }
    out.truncate(len);
    // Some zero runs, so a page of zeroes is written as data too.
    if rng.below(4) == 0 {
        let zeros = rng.below(len + 1);
        out[..zeros].fill(0);
    }
    out
}

fn summary(committed: &Committed) -> &PlanSummary {
    match committed {
        Committed::Published { summary, .. } => summary,
        other => panic!("nothing published: {other:?}"),
    }
}

/// Fills `file` with `pages` pages of `byte`, 64 pages a commit.
fn fill(fs: &mut Fs, file: &ObjectInfo, pages: u64, byte: u8) {
    let chunk = vec![byte; MAX_IO_BYTES];
    let per_call = MAX_IO_BYTES as u64 / PAGE;
    let mut at = 0;
    while at < pages {
        fs.commit(|w| {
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

// ---------------------------------------------------------------------------------------
// The independent model.
// ---------------------------------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct FileModel {
    bytes: Vec<u8>,
    /// Logical pages that hold an extent.
    pages: BTreeSet<u64>,
}

impl FileModel {
    /// Returns the extents the write creates.
    fn write(&mut self, offset: u64, data: &[u8]) -> u64 {
        if data.is_empty() {
            return 0;
        }
        let end = offset + data.len() as u64;
        if (self.bytes.len() as u64) < end {
            self.bytes.resize(end as usize, 0);
        }
        self.bytes[offset as usize..end as usize].copy_from_slice(data);
        let (first, last) = (offset / PAGE, (end - 1) / PAGE);
        self.pages.extend(first..=last);
        last - first + 1
    }

    /// Pages a shrink to `length` frees and rewrites, or `None` for no shrink.
    fn shrink_cost(&self, length: u64) -> Option<(u64, u64)> {
        if length >= self.bytes.len() as u64 {
            return None;
        }
        let keep = length.div_ceil(PAGE);
        let removed = self.pages.range(keep..).count() as u64;
        let partial = u64::from(length % PAGE != 0 && self.pages.contains(&(keep - 1)));
        Some((removed, partial))
    }

    /// Returns the extents the truncate creates, or `None` if it is too large.
    fn truncate(&mut self, length: u64) -> Option<u64> {
        let mut created = 0;
        if let Some((removed, partial)) = self.shrink_cost(length) {
            if removed + partial > MAX_PAYLOAD_PAGES {
                return None;
            }
            created = partial;
            let keep = length.div_ceil(PAGE);
            self.pages.retain(|page| *page < keep);
        }
        self.bytes.resize(length as usize, 0);
        Some(created)
    }
}

#[derive(Clone, Debug)]
enum Op {
    Write {
        file: usize,
        offset: u64,
        data: Vec<u8>,
    },
    Truncate {
        file: usize,
        length: u64,
    },
    Recreate {
        file: usize,
    },
}

fn random_op(rng: &mut Rng, files: usize, sizes: &[u64]) -> Op {
    let file = rng.below(files);
    let limit = MODEL_FILE_PAGES * PAGE;
    match rng.below(10) {
        0..=5 => {
            // Sparse writes far out, overwrites inside, appends at the end.
            let offset = match rng.below(3) {
                0 => rng.next_u64() % limit,
                1 => rng.next_u64() % (sizes[file] + 1),
                _ => sizes[file],
            };
            let max = (limit - offset).min(MAX_IO_BYTES as u64) as usize;
            let len = match rng.below(4) {
                0 => rng.below(max.min(64) + 1),
                1 => max.min(PAGE_SIZE),
                _ => rng.below(max + 1),
            };
            Op::Write {
                file,
                offset,
                data: pattern(rng, len),
            }
        }
        6..=8 => {
            let length = match rng.below(4) {
                0 => 0,
                1 => rng.next_u64() % (sizes[file] + 1),
                2 => (rng.next_u64() % MODEL_FILE_PAGES) * PAGE,
                _ => rng.next_u64() % limit,
            };
            Op::Truncate { file, length }
        }
        _ => Op::Recreate { file },
    }
}

/// Runs one seeded sequence, checking everything after every commit.
fn run_model(seed: u64, steps: usize) -> Result<(), String> {
    let mut rng = Rng(seed);
    let mut fs = Fs::new();
    let names = ["f0", "f1", "f2"];
    let mut handles: Vec<ObjectInfo> = names.iter().map(|name| fs.file(name)).collect();
    let mut models = vec![FileModel::default(); names.len()];
    let mut high_water = fs.high_water();
    let mut seen_ids: BTreeSet<u64> = BTreeSet::new();
    for step in 0..steps {
        // Writes group up to three to a commit; truncates and recreates commit alone, so the
        // model can predict the per-transaction budget exactly.
        let mut ops = vec![random_op(&mut rng, names.len(), &sizes(&models))];
        if matches!(ops[0], Op::Write { .. }) {
            for _ in 0..rng.below(3) {
                let op = random_op(&mut rng, names.len(), &sizes(&models));
                if matches!(op, Op::Write { .. }) {
                    ops.push(op);
                }
            }
        }
        let mut next = models.clone();
        let mut created = 0;
        let mut expect_error = None;
        for op in &ops {
            match op {
                Op::Write { file, offset, data } => created += next[*file].write(*offset, data),
                Op::Truncate { file, length } => match next[*file].truncate(*length) {
                    Some(n) => created += n,
                    None => expect_error = Some(ObjectError::TooLarge),
                },
                Op::Recreate { file } => {
                    if next[*file].pages.len() as u64 > MAX_PAYLOAD_PAGES {
                        expect_error = Some(ObjectError::TooLarge);
                    } else {
                        next[*file] = FileModel::default();
                    }
                }
            }
        }
        let current = handles.clone();
        let result = fs.commit(|w| {
            let mut renewed = Vec::new();
            for op in &ops {
                match op {
                    Op::Write { file, offset, data } => {
                        let h = &current[*file];
                        w.write_at(&scope(), h.id, h.epoch, *offset, data, None)?;
                    }
                    Op::Truncate { file, length } => {
                        let h = &current[*file];
                        w.truncate(&scope(), h.id, h.epoch, *length, None)?;
                    }
                    Op::Recreate { file } => {
                        let name = names[*file].as_bytes();
                        w.remove(&scope(), A, name, None)?;
                        renewed.push((*file, w.create(&scope(), A, name, ObjectKind::File, None)?));
                    }
                }
            }
            Ok(renewed)
        });
        match (result, expect_error) {
            (Ok(renewed), None) => {
                for (file, info) in renewed {
                    handles[file] = info;
                }
                models = next;
                high_water += created;
            }
            (Err(got), Some(want)) if got == want => {}
            (got, want) => {
                return Err(format!(
                    "seed {seed:#x} step {step}: {ops:?} gave {:?}, model expects {want:?}",
                    got.map(|_| ())
                ))
            }
        }
        // The high-water rises by exactly the extents created.
        let found = fs.high_water();
        if found != high_water {
            return Err(format!(
                "seed {seed:#x} step {step}: extent high-water {found}, model {high_water}"
            ));
        }
        // The scrubs first, so a dirty tail is reported by the scrub before an extend
        // shows it in the bytes.
        fs.check()
            .map_err(|e| format!("seed {seed:#x} step {step}: {e}"))?;
        for (file, model) in models.iter().enumerate() {
            let handle = handles[file].clone();
            let bytes = fs.contents(&handle).map_err(|e| format!("read: {e:?}"))?;
            if bytes != model.bytes {
                let at = bytes.iter().zip(&model.bytes).position(|(a, b)| a != b);
                return Err(format!(
                    "seed {seed:#x} step {step}: file {file} differs (lengths {} and {}, first \
                     difference at {at:?}) after {ops:?}",
                    bytes.len(),
                    model.bytes.len()
                ));
            }
            let extents = fs.extents(&handle).map_err(|e| format!("map: {e:?}"))?;
            let pages: BTreeSet<u64> = extents.iter().map(|e| e.index).collect();
            if pages != model.pages {
                return Err(format!(
                    "seed {seed:#x} step {step}: file {file} extent pages {pages:?}, model {:?}",
                    model.pages
                ));
            }
            for extent in extents {
                if extent.id == 0 || extent.id > high_water {
                    return Err(format!("extent ID {} outside 1..={high_water}", extent.id));
                }
                seen_ids.insert(extent.id);
            }
        }
    }
    if seen_ids.len() < 100 {
        return Err(format!("only {} extents were ever seen", seen_ids.len()));
    }
    Ok(())
}

fn sizes(models: &[FileModel]) -> Vec<u64> {
    models.iter().map(|m| m.bytes.len() as u64).collect()
}

#[test]
fn random_sparse_writes_overwrites_truncates_and_extends_match_the_model_byte_for_byte() {
    for seed in FIRST_SEED..FIRST_SEED + MODEL_SEEDS * scale() {
        run_model(seed, MODEL_STEPS).unwrap();
    }
}

// ---------------------------------------------------------------------------------------
// Reads, writes and their limits.
// ---------------------------------------------------------------------------------------

#[test]
fn missing_pages_read_as_zeroes_and_reads_stop_at_the_length() {
    let mut fs = Fs::new();
    let file = fs.file("sparse");
    // One byte far out: every page before it is missing.
    let info = fs.write(&file, 10 * PAGE + 5, b"x").unwrap();
    assert_eq!(info.length, 10 * PAGE + 6);
    let extents = fs.extents(&file).unwrap();
    assert_eq!(extents.iter().map(|e| e.index).collect::<Vec<_>>(), [10]);
    let bytes = fs.contents(&file).unwrap();
    assert!(bytes[..(10 * PAGE + 5) as usize].iter().all(|b| *b == 0));
    assert_eq!(bytes[(10 * PAGE + 5) as usize], b'x');
    // A read past the end returns nothing, one across it stops there.
    let (past, across) = fs
        .read(|r| {
            let mut out = [7u8; 100];
            let past = r.read_at(&scope(), file.id, file.epoch, info.length, &mut out)?;
            let across = r.read_at(&scope(), file.id, file.epoch, info.length - 3, &mut out)?;
            Ok((past, (across, out)))
        })
        .unwrap();
    assert_eq!(past, 0);
    assert_eq!(across.0, 3);
    assert_eq!(&across.1[..3], &[0, 0, b'x']);
}

#[test]
fn limits_and_handles_are_checked() {
    let mut fs = Fs::new();
    let file = fs.file("f");
    let big = vec![1u8; MAX_IO_BYTES + 1];
    assert_eq!(fs.write(&file, 0, &big), Err(ObjectError::TooLarge));
    assert_eq!(
        fs.read(|r| r.read_at(
            &scope(),
            file.id,
            file.epoch,
            0,
            &mut vec![0; MAX_IO_BYTES + 1]
        )),
        Err(ObjectError::TooLarge)
    );
    // The length is u64: an end past it is refused, and so is anything at u64::MAX.
    assert_eq!(fs.write(&file, u64::MAX, b"ab"), Err(ObjectError::TooLarge));
    let near = u64::MAX - 1;
    let info = fs.write(&file, near, b"z").unwrap();
    assert_eq!(info.length, u64::MAX);
    assert_eq!(fs.extents(&file).unwrap()[0].index, near / PAGE);
    let tail = fs
        .read(|r| {
            let mut out = [0u8; 8];
            let n = r.read_at(&scope(), file.id, file.epoch, near, &mut out)?;
            Ok(out[..n].to_vec())
        })
        .unwrap();
    assert_eq!(tail, b"z");
    // Folders hold no data; stale and fenced handles are refused.
    let folder = fs
        .commit(|w| w.create(&scope(), A, b"d", ObjectKind::Folder, None))
        .unwrap();
    assert_eq!(fs.write(&folder, 0, b"x"), Err(ObjectError::InvalidName));
    assert_eq!(fs.truncate(&folder, 1), Err(ObjectError::InvalidName));
    let stale = ObjectInfo {
        epoch: file.epoch + 1,
        ..file.clone()
    };
    assert_eq!(fs.write(&stale, 0, b"x"), Err(ObjectError::Stale));
    // The expected revision is the file's.
    let now = fs.read(|r| r.open(&scope(), file.id, file.epoch)).unwrap();
    assert_eq!(
        fs.commit(|w| w.write_at(
            &scope(),
            file.id,
            file.epoch,
            0,
            b"x",
            Some(now.revision - 1)
        )),
        Err(ObjectError::Conflict)
    );
    let written = fs
        .commit(|w| w.write_at(&scope(), file.id, file.epoch, 0, b"x", Some(now.revision)))
        .unwrap();
    assert_eq!(written.revision, fs.volume.generation());
    // An empty write and a truncate to the same length publish nothing.
    let (_, committed) = fs
        .commit_full(|w| {
            w.write_at(&scope(), file.id, file.epoch, 5, b"", None)?;
            w.truncate(&scope(), file.id, file.epoch, u64::MAX, None)
        })
        .unwrap();
    assert!(
        matches!(committed, Committed::Unchanged { .. }),
        "{committed:?}"
    );
    fs.check().unwrap();
}

#[test]
fn a_partial_page_write_reads_and_verifies_the_old_page() {
    let mut fs = Fs::new();
    let file = fs.file("f");
    fs.write(&file, 0, &[0xAB; PAGE_SIZE]).unwrap();
    let old = fs.extents(&file).unwrap()[0];
    // Overwrite the middle: the rest of the page survives, in a new page.
    fs.write(&file, 100, b"hello").unwrap();
    let new = fs.extents(&file).unwrap()[0];
    assert_ne!(new.page, old.page);
    assert!(new.id > old.id);
    let bytes = fs.contents(&file).unwrap();
    assert_eq!(&bytes[100..105], b"hello");
    assert!(bytes[..100].iter().chain(&bytes[105..]).all(|b| *b == 0xAB));

    // Damage the payload page on the device: reads and partial writes refuse it, never
    // substituting zeroes; a whole-page overwrite does not read it and replaces it.
    let generation = fs.volume.generation();
    let mut image = fs.volume.into_device().durable_image();
    let at = (new.page * PAGE) as usize + 7;
    image[at] ^= 0x40;
    let volume =
        slatefs_testkit::mount(DISK.device_from_image(&image), MountOptions::default()).unwrap();
    assert_eq!(volume.generation(), generation);
    let mut fs = Fs {
        volume,
        faults: ObjectFaults::default(),
    };
    assert_eq!(fs.contents(&file), Err(ObjectError::Corrupt));
    assert_eq!(fs.write(&file, 0, b"x"), Err(ObjectError::Corrupt));
    assert_eq!(fs.truncate(&file, 10), Err(ObjectError::Corrupt));
    assert_eq!(
        fs.volume.generation(),
        generation,
        "a refused write published"
    );
    // The refusal comes before any write, so it does not poison a group: the rest commits.
    fs.commit(|w| {
        let refused = w.write_at(&scope(), file.id, file.epoch, 1, b"y", None);
        assert_eq!(refused, Err(ObjectError::Corrupt));
        w.create(&scope(), A, b"g", ObjectKind::File, None)
    })
    .unwrap();
    assert_eq!(fs.volume.generation(), generation + 1);
    fs.write(&file, 0, &[0x11; PAGE_SIZE]).unwrap();
    assert_eq!(fs.contents(&file).unwrap(), vec![0x11; PAGE_SIZE]);
    fs.check().unwrap();
}

#[test]
fn shrinking_clears_the_tail_so_a_later_extend_reads_zeroes() {
    let mut fs = Fs::new();
    let file = fs.file("f");
    fs.write(&file, 0, &[0xEE; 3 * PAGE_SIZE]).unwrap();
    fs.truncate(&file, PAGE + 10).unwrap();
    // The structural scrub reads the new last page and finds its tail zero.
    assert_eq!(fs.findings(), []);
    let extents = fs.extents(&file).unwrap();
    assert_eq!(extents.iter().map(|e| e.index).collect::<Vec<_>>(), [0, 1]);
    // The last page was rewritten with its tail cleared: its stored bytes past the length
    // are zero, not merely hidden.
    let tail_page = extents[1];
    let mut raw = vec![0u8; PAGE_SIZE];
    {
        let mut reader = fs.volume.reader().unwrap();
        clean_slate_store::slatefs::PageStore::read_page(&mut reader, tail_page.page, &mut raw)
            .unwrap();
    }
    if slatefs_testkit::encrypted_mode() {
        // Encrypted mode (#546): what is stored is ciphertext; the sealed plaintext, opened
        // outside the engine with its key record, is what holds the cleared tail.
        raw = open_for_test(&mut fs, file.id, &tail_page, &raw);
    }
    assert!(raw[..10].iter().all(|b| *b == 0xEE));
    assert!(raw[10..].iter().all(|b| *b == 0));
    // Extend with truncate, then with a write further out: no stale byte comes back.
    fs.truncate(&file, 3 * PAGE).unwrap();
    fs.write(&file, 5 * PAGE, b"end").unwrap();
    let bytes = fs.contents(&file).unwrap();
    let mut want = vec![0u8; (5 * PAGE + 3) as usize];
    want[..(PAGE + 10) as usize].fill(0xEE);
    want[(5 * PAGE) as usize..].copy_from_slice(b"end");
    assert_eq!(bytes, want);
    fs.check().unwrap();
}

#[test]
fn a_truncate_larger_than_one_transaction_is_too_large_and_writes_nothing() {
    let mut fs = Fs::new();
    let file = fs.file("big");
    fill(&mut fs, &file, MAX_PAYLOAD_PAGES + 2, 0x5A);
    let generation = fs.volume.generation();
    let before = fs.contents(&file).unwrap();
    // 66 extents past 0: too many; 65 past a partial page: too many (65 freed + 1 rewrite).
    assert_eq!(fs.truncate(&file, 0), Err(ObjectError::TooLarge));
    assert_eq!(fs.truncate(&file, PAGE / 2), Err(ObjectError::TooLarge));
    // Removing the file is refused the same way (orphan cleanup is #545).
    assert_eq!(
        fs.commit(|w| w.remove(&scope(), A, b"big", None)),
        Err(ObjectError::TooLarge)
    );
    assert_eq!(fs.volume.generation(), generation);
    assert_eq!(fs.contents(&file).unwrap(), before);
    // In bounded steps it works: 64 freed, then the rest.
    fs.truncate(&file, 2 * PAGE).unwrap();
    fs.truncate(&file, 0).unwrap();
    assert!(fs.extents(&file).unwrap().is_empty());
    fs.commit(|w| w.remove(&scope(), A, b"big", None)).unwrap();
    fs.check().unwrap();
}

#[test]
fn a_range_truncate_touches_only_the_affected_pages() {
    let mut fs = Fs::new();
    let file = fs.file("f");
    fill(&mut fs, &file, 200, 0x33);
    let before = fs.extents(&file).unwrap();
    let (_, committed) = fs
        .commit_full(|w| w.truncate(&scope(), file.id, file.epoch, 190 * PAGE, None))
        .unwrap();
    let summary = summary(&committed);
    // Exactly the ten payload pages past the new length are retired, and no payload page is
    // written: the extents below 190 are untouched.
    let freed: Vec<u64> = before[190..].iter().map(|e| e.page).collect();
    for page in &freed {
        assert!(summary.retired.contains(*page), "page {page} not retired");
    }
    let payload_retired = before
        .iter()
        .filter(|e| summary.retired.contains(e.page))
        .count();
    assert_eq!(payload_retired, 10);
    assert_eq!(fs.extents(&file).unwrap(), before[..190].to_vec());
    fs.check().unwrap();
}

#[test]
fn a_4k_overwrite_in_a_large_file_writes_only_that_pages_path() {
    let mut fs = Fs::new();
    let file = fs.file("large");
    let pages = 1024;
    fill(&mut fs, &file, pages, 0x77);
    let data_before = fs.data_tree();
    let height = data_before
        .verify(&mut fs.volume.reader().unwrap())
        .unwrap()
        .height;
    assert!(
        height >= 2,
        "the file's tree should have internal nodes (height {height})"
    );
    let before = fs.extents(&file).unwrap();
    let target = 500;
    let (_, committed) = fs
        .commit_full(|w| {
            w.write_at(
                &scope(),
                file.id,
                file.epoch,
                target * PAGE,
                &[0x99; PAGE_SIZE],
                None,
            )
        })
        .unwrap();
    let summary = summary(&committed).clone();
    let after = fs.extents(&file).unwrap();
    // Exactly one extent changed: page 500, to a new payload page.
    for (old, new) in before.iter().zip(&after) {
        if old.index == target {
            assert_ne!(old.page, new.page);
        } else {
            assert_eq!(old, new);
        }
    }
    // Everything this generation newly holds, besides the allocator's own nodes: the payload
    // page, the data-tree paths to the extent and to the file's record, the directory path
    // and the security path (the extent-ID high-water).
    let data = fs.data_tree();
    let directory = fs.volume.directory().unwrap();
    let security = fs.volume.security().unwrap();
    let mut reader = fs.volume.reader().unwrap();
    let mut paths: BTreeSet<u64> = BTreeSet::new();
    paths.extend(
        data.path(&mut reader, &extent_key(file.id, target))
            .unwrap(),
    );
    let mut object_key = vec![0x02];
    object_key.extend_from_slice(&file.id.to_be_bytes());
    paths.extend(data.path(&mut reader, &object_key).unwrap());
    let mut directory_key = vec![DIRECTORY_DATASET_TAG];
    directory_key.extend_from_slice(&A.to_be_bytes());
    paths.extend(directory.path(&mut reader, &directory_key).unwrap());
    paths.extend(security.path(&mut reader, &VOLUME_RECORD_KEY).unwrap());
    let mut key_paths = 0;
    if slatefs_testkit::encrypted_mode() {
        // Encrypted mode (#546): the new extent's key record and the leaf the old one left.
        for id in [after[target as usize].id, before[target as usize].id] {
            let path = security.path(&mut reader, &key_record_key(A, id)).unwrap();
            key_paths += path.len();
            paths.extend(path);
        }
    }
    paths.insert(after[target as usize].page);
    let own: u64 = summary.free_tree_pages.pages() + summary.list_pages.pages();
    let written = summary.allocated.pages() - own;
    for page in &paths {
        assert!(
            summary.allocated.contains(*page),
            "path page {page} not written"
        );
    }
    assert_eq!(
        written,
        paths.len() as u64,
        "pages written beyond the page's path (data-tree height {height})"
    );
    // A bound independent of the file's size: one payload page and at most two data-tree
    // paths, one directory leaf and the security path.
    assert!(
        paths.len() <= 1 + 2 * height + 1 + 2 + key_paths,
        "{} pages",
        paths.len()
    );
    eprintln!(
        "4 KiB overwrite in a {pages}-page file: {written} pages written besides the allocator's \
         {own} (data-tree height {height})"
    );
    fs.check().unwrap();
}

#[test]
fn removing_and_replacing_files_send_their_extents_to_the_deferred_free_path() {
    let mut fs = Fs::new();
    let a = fs.file("a");
    let b = fs.file("b");
    fs.write(&a, 0, &[1; 3 * PAGE_SIZE]).unwrap();
    fs.write(&b, 0, &[2; 2 * PAGE_SIZE]).unwrap();
    let a_pages: Vec<u64> = fs.extents(&a).unwrap().iter().map(|e| e.page).collect();
    let b_pages: Vec<u64> = fs.extents(&b).unwrap().iter().map(|e| e.page).collect();
    let (_, committed) = fs
        .commit_full(|w| w.remove(&scope(), A, b"a", None))
        .unwrap();
    for page in &a_pages {
        assert!(summary(&committed).retired.contains(*page));
    }
    fs.check().unwrap();
    // A rename that replaces `b` takes b's extents with it.
    let c = fs.file("c");
    fs.write(&c, 0, b"new").unwrap();
    let (_, committed) = fs
        .commit_full(|w| {
            w.rename(&Rename {
                from: scope(),
                from_parent: A,
                from_name: b"c",
                to: scope(),
                to_parent: A,
                to_name: b"b",
                replace: true,
                expected_revision: None,
            })
        })
        .unwrap();
    for page in &b_pages {
        assert!(summary(&committed).retired.contains(*page));
    }
    assert_eq!(fs.contents(&c).unwrap(), b"new");
    fs.check().unwrap();
    // Two generations on, the space is free again.
    let free = fs.volume.allocator().counters().free;
    fs.volume.reclaim().unwrap();
    fs.volume.reclaim().unwrap();
    assert!(fs.volume.allocator().counters().free > free);
    fs.check().unwrap();
}

#[test]
fn several_writes_to_one_page_in_one_transaction_keep_only_the_last_page() {
    let mut fs = Fs::new();
    let file = fs.file("f");
    let (_, committed) = fs
        .commit_full(|w| {
            w.write_at(&scope(), file.id, file.epoch, 0, b"aaaa", None)?;
            w.write_at(&scope(), file.id, file.epoch, 2, b"bb", None)?;
            w.truncate(&scope(), file.id, file.epoch, 3, None)?;
            w.write_at(&scope(), file.id, file.epoch, 5, b"c", None)
        })
        .unwrap();
    assert_eq!(fs.contents(&file).unwrap(), b"aab\0\0c");
    let extents = fs.extents(&file).unwrap();
    assert_eq!(extents.len(), 1);
    // The pages the earlier writes took are free again, never published.
    let summary = summary(&committed);
    let payload: Vec<u64> = summary
        .allocated
        .iter_pages()
        .filter(|page| *page == extents[0].page)
        .collect();
    assert_eq!(payload, [extents[0].page]);
    // Four extents created, four IDs taken: the high-water never goes back.
    assert_eq!(fs.high_water(), 4);
    assert_eq!(extents[0].id, 4);
    fs.check().unwrap();
}

// ---------------------------------------------------------------------------------------
// The structural scrub.
// ---------------------------------------------------------------------------------------

/// What [`plant_extent`] plants.
#[derive(Clone, Copy)]
struct Plant {
    file: u64,
    index: u64,
    id: u64,
    /// Raise the extent-ID high-water to cover `id`, as the engine would.
    raise: bool,
    /// The payload byte (the whole page).
    byte: u8,
    /// Generations after the planting one the record claims to be born in.
    born_later: u64,
}

impl Plant {
    const fn new(file: u64, index: u64, id: u64) -> Self {
        Self {
            file,
            index,
            id,
            raise: true,
            byte: 0,
            born_later: 0,
        }
    }
}

/// `plaintext` sealed as extent `id` of logical page `index` of `object` in `dataset` under
/// the fixture secret of epoch 0, as the engine seals it (encrypted mode, #546): the
/// ciphertext and the key record value.
fn seal_for_test(
    dataset: u64,
    object: u64,
    index: u64,
    id: u64,
    plaintext: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    use clean_slate_store::slatefs::crypto::{
        seal_extent, ExtentIdentity, ExtentPlace, FixtureKeyProvider,
    };
    let mut provider = FixtureKeyProvider::new();
    provider
        .add_epoch(0, &clean_slate_store::slatefs::fixture_secret(0))
        .unwrap();
    let mut ciphertext = vec![0u8; PAGE_SIZE];
    let record = seal_extent(
        &provider,
        0,
        &mut clean_slate_store::slatefs::FixtureEntropy::new(0x5467_0000 ^ id),
        &ExtentIdentity {
            volume_uuid: slatefs_testkit::UUID,
            dataset,
            extent: id,
        },
        ExtentPlace {
            object,
            page_index: index,
        },
        plaintext.try_into().unwrap(),
        ciphertext.as_mut_slice().try_into().unwrap(),
    )
    .unwrap();
    (ciphertext, record.encode().to_vec())
}

/// The plaintext of `ciphertext`, extent `extent` of `object` in dataset A, opened outside the
/// engine with its key record and the fixture secret of epoch 0 (encrypted mode, #546).
fn open_for_test(fs: &mut Fs, object: u64, extent: &Extent, ciphertext: &[u8]) -> Vec<u8> {
    use clean_slate_store::slatefs::crypto::{
        open_extent, ExtentIdentity, ExtentPlace, FixtureKeyProvider, KeyRecord,
    };
    let security = fs.volume.security().unwrap();
    let value = security
        .get(
            &mut fs.volume.reader().unwrap(),
            &key_record_key(A, extent.id),
        )
        .unwrap()
        .unwrap();
    let mut provider = FixtureKeyProvider::new();
    provider
        .add_epoch(0, &clean_slate_store::slatefs::fixture_secret(0))
        .unwrap();
    let mut plain = vec![0u8; PAGE_SIZE];
    open_extent(
        &provider,
        &ExtentIdentity {
            volume_uuid: slatefs_testkit::UUID,
            dataset: A,
            extent: extent.id,
        },
        ExtentPlace {
            object,
            page_index: extent.index,
        },
        &KeyRecord::decode(&value).unwrap(),
        ciphertext.try_into().unwrap(),
        plain.as_mut_slice().try_into().unwrap(),
    )
    .unwrap();
    plain
}

/// Plants an extent with a real payload page, through a raw transaction. A record already
/// at its key is replaced (its page is then leaked: only the structural scrub is checked).
fn plant_extent(fs: &mut Fs, plant: Plant) {
    fs.volume
        .commit(|tx| {
            if plant.raise {
                let mut record = tx.volume_record();
                record.extent_id_high_water = record.extent_id_high_water.max(plant.id);
                tx.set_volume_record(record)?;
            }
            let parts = tx.parts();
            let mut dkey = vec![DIRECTORY_DATASET_TAG];
            dkey.extend_from_slice(&A.to_be_bytes());
            let mut dvalue = parts.directory.get(parts.store, &dkey)?.unwrap();
            let root = PageRef::decode(&dvalue[1..1 + PAGE_REF_BYTES])?;
            let mut data = BTree::open(TreeIdentity::new(TreeId::DatasetData, A)?, root)?;
            let page = parts.space.allocate_payload_page()?;
            let mut bytes = vec![plant.byte; PAGE_SIZE];
            if slatefs_testkit::encrypted_mode() {
                // Encrypted mode (#546): a valid encrypted extent, sealed and keyed as the
                // engine would, so the plant breaks only what the test means to break. The
                // extent it replaces takes its key record with it, as the engine's would.
                if let Some(old) = data.get(parts.store, &extent_key(plant.file, plant.index))? {
                    let old_id = u64::from_le_bytes(old[1..9].try_into().unwrap());
                    parts.security.remove(
                        parts.store,
                        parts.space,
                        parts.generation,
                        &key_record_key(A, old_id),
                    )?;
                }
                let sealed = seal_for_test(A, plant.file, plant.index, plant.id, &bytes);
                bytes = sealed.0;
                parts.security.insert(
                    parts.store,
                    parts.space,
                    parts.generation,
                    &key_record_key(A, plant.id),
                    &sealed.1,
                )?;
            }
            clean_slate_store::slatefs::PageStore::write_page(parts.store, page, &bytes)?;
            let extent = Extent {
                index: plant.index,
                id: plant.id,
                page,
                birth: parts.generation + plant.born_later,
                crc: clean_slate_store::slatefs::crc32c(&bytes),
            };
            data.insert(
                parts.store,
                parts.space,
                parts.generation,
                &extent_key(plant.file, plant.index),
                &encode_extent(&extent),
            )?;
            dvalue[1..1 + PAGE_REF_BYTES].copy_from_slice(&data.root().encode());
            parts
                .directory
                .insert(parts.store, parts.space, parts.generation, &dkey, &dvalue)?;
            Ok(())
        })
        .unwrap();
}

#[test]
fn the_scrub_catches_a_planted_extent_past_the_length() {
    let mut fs = Fs::new();
    let file = fs.file("f");
    fs.write(&file, 0, &[1; PAGE_SIZE + 1]).unwrap();
    fs.check().unwrap();
    // Page 2 starts past the length's last page. A fresh ID, so only the length is wrong:
    // the page scrub stays clean (the page is reachable and allocated) and the structural
    // scrub finds exactly this.
    let id = fs.high_water() + 1;
    plant_extent(&mut fs, Plant::new(file.id, 2, id));
    check_scrub(&mut fs.volume).unwrap();
    assert_eq!(
        fs.findings(),
        [NamespaceFinding::ExtentPastLength {
            dataset: A,
            object: file.id,
            index: 2
        }]
    );
    // The length's own last page is not past it (its tail is zero, so nothing at all).
    let mut fs = Fs::new();
    let file = fs.file("f");
    fs.truncate(&file, PAGE + 1).unwrap();
    plant_extent(&mut fs, Plant::new(file.id, 1, 1));
    assert_eq!(fs.findings(), []);
}

#[test]
fn the_scrub_catches_extents_on_folders_and_ids_above_the_high_water() {
    let mut fs = Fs::new();
    let folder = fs
        .commit(|w| w.create(&scope(), A, b"d", ObjectKind::Folder, None))
        .unwrap();
    let file = fs.file("f");
    fs.write(&file, 0, b"x").unwrap();
    plant_extent(&mut fs, Plant::new(folder.id, 0, 50));
    plant_extent(
        &mut fs,
        Plant {
            raise: false,
            ..Plant::new(file.id, 0, 99)
        },
    );
    assert_eq!(
        fs.findings(),
        [
            NamespaceFinding::StrayExtent {
                dataset: A,
                object: folder.id
            },
            NamespaceFinding::ExtentAboveHighWater {
                dataset: A,
                object: file.id,
                index: 0
            }
        ]
    );
}

#[test]
fn the_scrub_catches_duplicate_extent_ids_in_a_file_across_files_and_across_datasets() {
    let mut fs = Fs::new();
    let file = fs.file("f");
    let other = fs.file("g");
    fs.write(&file, 0, &[1; 2 * PAGE_SIZE]).unwrap();
    fs.write(&other, 0, &[2; PAGE_SIZE]).unwrap();
    fs.check().unwrap();
    let ids: Vec<u64> = fs.extents(&file).unwrap().iter().map(|e| e.id).collect();
    // The same file, inside its length.
    fs.truncate(&file, 4 * PAGE).unwrap();
    plant_extent(&mut fs, Plant::new(file.id, 3, ids[0]));
    // Another file.
    fs.truncate(&other, 2 * PAGE).unwrap();
    plant_extent(&mut fs, Plant::new(other.id, 1, ids[1]));
    let findings = fs.findings();
    assert_eq!(
        findings,
        [
            NamespaceFinding::DuplicateExtentId {
                id: ids[0],
                dataset: A,
                object: file.id,
                index: 3
            },
            NamespaceFinding::DuplicateExtentId {
                id: ids[1],
                dataset: A,
                object: other.id,
                index: 1
            }
        ]
    );

    // Extent IDs are volume-wide: a second dataset holding an ID the first holds is found.
    let mut fs = Fs::new();
    let file = fs.file("f");
    fs.write(&file, 0, b"a").unwrap();
    let id = fs.extents(&file).unwrap()[0].id;
    let (b, in_b) = fs
        .commit(|w| {
            let b = w.create_dataset(DatasetClass::App, 2)?;
            let in_b = w.create(
                &Scope::dataset(b.dataset),
                b.id,
                b"h",
                ObjectKind::File,
                None,
            )?;
            w.write_at(
                &Scope::dataset(b.dataset),
                in_b.id,
                in_b.epoch,
                0,
                b"b",
                None,
            )?;
            Ok((b.dataset, in_b))
        })
        .unwrap();
    fs.check().unwrap();
    // Re-point B's extent at A's ID, raw.
    fs.volume
        .commit(|tx| {
            let parts = tx.parts();
            let mut dkey = vec![DIRECTORY_DATASET_TAG];
            dkey.extend_from_slice(&b.to_be_bytes());
            let mut dvalue = parts.directory.get(parts.store, &dkey)?.unwrap();
            let root = PageRef::decode(&dvalue[1..1 + PAGE_REF_BYTES])?;
            let mut data = BTree::open(TreeIdentity::new(TreeId::DatasetData, b)?, root)?;
            let key = extent_key(in_b.id, 0);
            let mut value = data.get(parts.store, &key)?.unwrap();
            value[1..9].copy_from_slice(&id.to_le_bytes());
            data.insert(parts.store, parts.space, parts.generation, &key, &value)?;
            dvalue[1..1 + PAGE_REF_BYTES].copy_from_slice(&data.root().encode());
            parts
                .directory
                .insert(parts.store, parts.space, parts.generation, &dkey, &dvalue)?;
            Ok(())
        })
        .unwrap();
    let findings = fs.findings();
    // In encrypted mode (#546) the raw edit also leaves B's extent without its key record and
    // B's key record without its extent, and the scrub says so.
    let want = if slatefs_testkit::encrypted_mode() {
        3
    } else {
        1
    };
    assert_eq!(findings.len(), want, "{findings:?}");
    assert!(matches!(
        findings[0],
        NamespaceFinding::DuplicateExtentId { id: found, .. } if found == id
    ));
}

#[test]
fn the_scrub_catches_an_extent_born_after_the_generation() {
    let mut fs = Fs::new();
    let file = fs.file("f");
    fs.truncate(&file, PAGE).unwrap();
    plant_extent(
        &mut fs,
        Plant {
            born_later: 5,
            ..Plant::new(file.id, 0, 1)
        },
    );
    assert_eq!(
        fs.findings(),
        [NamespaceFinding::ExtentBornLater {
            dataset: A,
            object: file.id,
            index: 0
        }]
    );
    // Reads refuse it too.
    assert_eq!(fs.contents(&file), Err(ObjectError::Corrupt));
}

#[test]
fn the_scrub_catches_non_zero_bytes_past_the_length() {
    let mut fs = Fs::new();
    let file = fs.file("f");
    fs.write(&file, 0, &[7; PAGE_SIZE + 10]).unwrap();
    fs.check().unwrap();
    // Replace the last, partial page with one whose tail is not zero: reads inside the
    // length still match, but an extend would reveal the tail.
    let id = fs.high_water() + 1;
    plant_extent(
        &mut fs,
        Plant {
            byte: 7,
            ..Plant::new(file.id, 1, id)
        },
    );
    assert_eq!(fs.contents(&file).unwrap(), vec![7; PAGE_SIZE + 10]);
    assert_eq!(
        fs.findings(),
        [NamespaceFinding::ExtentTailNotZero {
            dataset: A,
            object: file.id,
            index: 1
        }]
    );
    // A page-aligned length has no tail to check.
    let mut fs = Fs::new();
    let file = fs.file("f");
    fs.truncate(&file, PAGE).unwrap();
    plant_extent(
        &mut fs,
        Plant {
            byte: 7,
            ..Plant::new(file.id, 0, 1)
        },
    );
    assert_eq!(fs.findings(), []);
}

#[test]
fn an_extent_naming_a_selector_page_or_born_in_generation_0_is_refused_before_use() {
    let mut fs = Fs::new();
    let file = fs.file("f");
    fs.write(&file, 0, &[3; 2 * PAGE_SIZE]).unwrap();
    let extent = fs.extents(&file).unwrap()[1];
    let mut selector_page = extent;
    selector_page.page = 2;
    let mut unborn = extent;
    unborn.birth = 0;
    for bad in [selector_page, unborn] {
        let mut fs2 = Fs {
            volume: slatefs_testkit::mount(
                DISK.device_from_image(&fs.volume_image()),
                MountOptions::default(),
            )
            .unwrap(),
            faults: ObjectFaults::default(),
        };
        replace_raw_extent(&mut fs2, file.id, 1, &encode_extent(&bad));
        let generation = fs2.volume.generation();
        assert_eq!(fs2.contents(&file), Err(ObjectError::Corrupt));
        assert_eq!(fs2.extents(&file), Err(ObjectError::Corrupt));
        // Paths that would free the page without reading it refuse the record too.
        assert_eq!(fs2.truncate(&file, 0), Err(ObjectError::Corrupt));
        assert_eq!(
            fs2.commit(|w| w.remove(&scope(), A, b"f", None)),
            Err(ObjectError::Corrupt)
        );
        assert_eq!(
            fs2.write(&file, PAGE, &[0; PAGE_SIZE]),
            Err(ObjectError::Corrupt)
        );
        assert_eq!(
            fs2.volume.generation(),
            generation,
            "a refused operation published"
        );
        assert_eq!(
            check_volume_namespace(&mut fs2.volume).err(),
            Some(ObjectError::Corrupt)
        );
    }
}

#[test]
fn an_extent_with_another_page_count_is_refused_as_incompatible() {
    let mut fs = Fs::new();
    let file = fs.file("f");
    fs.write(&file, 0, b"x").unwrap();
    let extent = fs.extents(&file).unwrap()[0];
    let mut value = encode_extent(&extent).to_vec();
    value[17..21].copy_from_slice(&2u32.to_le_bytes());
    let mut other_version = encode_extent(&extent).to_vec();
    other_version[0] = RECORD_VERSION + 1;
    for (bad, want) in [
        (value, ObjectError::Unsupported),
        (other_version, ObjectError::Unsupported),
    ] {
        let mut fs2 = Fs {
            volume: slatefs_testkit::mount(
                DISK.device_from_image(&fs.volume_image()),
                MountOptions::default(),
            )
            .unwrap(),
            faults: ObjectFaults::default(),
        };
        replace_raw_extent(&mut fs2, file.id, 0, &bad);
        assert_eq!(fs2.contents(&file), Err(want));
        assert_eq!(check_volume_namespace(&mut fs2.volume).err(), Some(want));
    }
}

impl Fs {
    fn volume_image(&mut self) -> Vec<u8> {
        let generation = self.volume.generation();
        let device = std::mem::replace(
            &mut self.volume,
            slatefs_testkit::mount(
                {
                    let mut d = DISK.device(FaultConfig::default());
                    format_device(&mut d, &DISK).unwrap();
                    d
                },
                MountOptions::default(),
            )
            .unwrap(),
        )
        .into_device();
        let image = device.durable_image();
        self.volume =
            slatefs_testkit::mount(DISK.device_from_image(&image), MountOptions::default())
                .unwrap();
        assert_eq!(self.volume.generation(), generation);
        image
    }
}

/// Overwrites the raw value of `file`'s extent `index` (no page changes hands).
fn replace_raw_extent(fs: &mut Fs, file: u64, index: u64, value: &[u8]) {
    fs.volume
        .commit(|tx| {
            let parts = tx.parts();
            let mut dkey = vec![DIRECTORY_DATASET_TAG];
            dkey.extend_from_slice(&A.to_be_bytes());
            let mut dvalue = parts.directory.get(parts.store, &dkey)?.unwrap();
            let root = PageRef::decode(&dvalue[1..1 + PAGE_REF_BYTES])?;
            let mut data = BTree::open(TreeIdentity::new(TreeId::DatasetData, A)?, root)?;
            data.insert(
                parts.store,
                parts.space,
                parts.generation,
                &extent_key(file, index),
                value,
            )?;
            dvalue[1..1 + PAGE_REF_BYTES].copy_from_slice(&data.root().encode());
            parts
                .directory
                .insert(parts.store, parts.space, parts.generation, &dkey, &dvalue)?;
            Ok(())
        })
        .unwrap();
}

// ---------------------------------------------------------------------------------------
// Extent IDs (#667's share): from the high-water, bounded, never reused, overflow refused.
// ---------------------------------------------------------------------------------------

/// Replaces, partly overwrites, shrinks and removes extents over five rounds, and fails if
/// any extent ID it sees appear was seen before.
fn reuse_rounds(faults: ObjectFaults) -> Result<(), String> {
    let mut fs = Fs::with_faults(faults);
    let mut file = fs.file("f");
    let mut issued: BTreeSet<u64> = BTreeSet::new();
    let mut live: BTreeSet<u64> = BTreeSet::new();
    let mut note = |fs: &mut Fs, file: &ObjectInfo| -> Result<(), String> {
        let now: BTreeSet<u64> = fs.extents(file).unwrap().iter().map(|e| e.id).collect();
        for id in now.difference(&live) {
            if !issued.insert(*id) {
                return Err(format!("extent ID {id} issued twice"));
            }
        }
        live = now;
        Ok(())
    };
    for round in 0..5u8 {
        // Whole-page overwrites, a partial overwrite, a shrink with a partial page.
        fs.write(&file, 0, &[round; 3 * PAGE_SIZE]).unwrap();
        note(&mut fs, &file)?;
        fs.write(&file, PAGE + 7, b"partial").unwrap();
        note(&mut fs, &file)?;
        fs.truncate(&file, PAGE + 3).unwrap();
        note(&mut fs, &file)?;
        // Removing the file with its extents, then a new file under the same name.
        file = fs
            .commit(|w| {
                w.remove(&scope(), A, b"f", None)?;
                w.create(&scope(), A, b"f", ObjectKind::File, None)
            })
            .unwrap();
        note(&mut fs, &file)?;
    }
    if issued.len() != 5 * (3 + 1 + 1) || fs.high_water() != *issued.last().unwrap() {
        return Err(format!(
            "{} IDs issued, high-water {}",
            issued.len(),
            fs.high_water()
        ));
    }
    fs.check()
}

#[test]
fn extent_ids_are_never_reused_after_their_extents_are_replaced_or_removed() {
    reuse_rounds(ObjectFaults::default()).unwrap();
}

#[test]
fn negative_control_extent_ids_from_data_history_repeat_an_id() {
    // The fault takes IDs from the file's own records, which a remove empties: the reuse
    // detector above must catch the acknowledged ID handed out again.
    let faults = ObjectFaults {
        extent_ids_from_data_history: true,
        ..ObjectFaults::default()
    };
    let result = reuse_rounds(faults);
    assert!(
        result.as_ref().is_err_and(|e| e.contains("issued twice")),
        "{result:?}"
    );
    // Across two live files the same fault makes two extents share an ID. On a plain volume the
    // structural scrub reports it. On an encrypted one (#546) the engine refuses it outright:
    // the second extent's key record would overwrite the first's, and a key record is never
    // overwritten, so the second write fails (`Corrupt`) with nothing written and the duplicate
    // never reaches the disk.
    let mut fs = Fs::with_faults(faults);
    let f = fs.file("f");
    let g = fs.file("g");
    fs.write(&f, 0, b"one").unwrap();
    if slatefs_testkit::encrypted_mode() {
        let generation = fs.volume.generation();
        assert_eq!(fs.write(&g, 0, b"two"), Err(ObjectError::Corrupt));
        assert_eq!(fs.volume.generation(), generation);
        return;
    }
    fs.write(&g, 0, b"two").unwrap();
    let findings = fs.findings();
    assert!(
        findings
            .iter()
            .any(|f| matches!(f, NamespaceFinding::DuplicateExtentId { .. })),
        "{findings:?}"
    );
}

// ---------------------------------------------------------------------------------------
// Scoped callers: the same refusals as the object operations give.
// ---------------------------------------------------------------------------------------

/// Every extent call on `(file, epoch)` through `scope` gives `open`'s error.
fn assert_refused_like_open(fs: &mut Fs, scope: Scope, file: u64, epoch: u64) {
    let want = fs
        .read(|r| r.open(&scope, file, epoch))
        .expect_err("the handle should be refused");
    let generation = fs.volume.generation();
    let read = fs.read(|r| r.read_at(&scope, file, epoch, 0, &mut [0u8; 8]));
    let map = fs.read(|r| r.extent_map(&scope, file, epoch, 0, 1));
    let write = fs.commit(|w| w.write_at(&scope, file, epoch, 0, b"x", None));
    let truncate = fs.commit(|w| w.truncate(&scope, file, epoch, 0, None));
    assert_eq!(read, Err(want), "read_at");
    assert_eq!(map.map(|_| ()), Err(want), "extent_map");
    assert_eq!(write.map(|_| ()), Err(want), "write_at");
    assert_eq!(truncate.map(|_| ()), Err(want), "truncate");
    assert_eq!(
        fs.volume.generation(),
        generation,
        "a refused call published"
    );
}

#[test]
fn scoped_callers_get_the_object_operations_refusals() {
    let mut fs = Fs::new();
    let inside = fs
        .commit(|w| w.create(&scope(), A, b"in", ObjectKind::Folder, None))
        .unwrap();
    let outside = fs
        .commit(|w| w.create(&scope(), A, b"out", ObjectKind::Folder, None))
        .unwrap();
    let make = |fs: &mut Fs, parent: u64, name: &[u8]| {
        let file = fs
            .commit(|w| w.create(&scope(), parent, name, ObjectKind::File, None))
            .unwrap();
        fs.write(&file, 0, b"data").unwrap();
        file
    };
    let mine = make(&mut fs, inside.id, b"mine");
    let theirs = make(&mut fs, outside.id, b"theirs");
    let anchored = Scope::folder(A, inside.id, inside.epoch);
    // Inside the anchor every call works.
    let n = fs
        .read(|r| r.read_at(&anchored, mine.id, mine.epoch, 0, &mut [0u8; 8]))
        .unwrap();
    assert_eq!(n, 4);
    // Outside the anchor: Denied (answered as NotFound at the boundary).
    assert_eq!(
        fs.read(|r| r.open(&anchored, theirs.id, theirs.epoch)),
        Err(ObjectError::Denied)
    );
    assert_refused_like_open(&mut fs, anchored, theirs.id, theirs.epoch);

    // A removed file's (ID, epoch), and a file replaced by a rename.
    let gone = make(&mut fs, inside.id, b"gone");
    fs.commit(|w| w.remove(&scope(), inside.id, b"gone", None))
        .unwrap();
    assert_refused_like_open(&mut fs, anchored, gone.id, gone.epoch);
    assert_refused_like_open(&mut fs, scope(), gone.id, gone.epoch);
    let replaced = make(&mut fs, inside.id, b"old");
    let new = make(&mut fs, inside.id, b"new");
    fs.commit(|w| {
        w.rename(&Rename {
            from: scope(),
            from_parent: inside.id,
            from_name: b"new",
            to: scope(),
            to_parent: inside.id,
            to_name: b"old",
            replace: true,
            expected_revision: None,
        })
    })
    .unwrap();
    assert_refused_like_open(&mut fs, anchored, replaced.id, replaced.epoch);
    assert_eq!(fs.contents(&new).unwrap(), b"data");

    // A fenced folder on the walk (only a forbidden rollback can leave one; planted raw):
    // Denied at or above the anchor, Stale below it or for an unscoped caller.
    let below = fs
        .commit(|w| w.create(&scope(), inside.id, b"sub", ObjectKind::Folder, None))
        .unwrap();
    let deep = make(&mut fs, below.id, b"deep");
    plant_fence(&mut fs, below.id, below.epoch, inside.id);
    assert_eq!(
        fs.read(|r| r.open(&anchored, deep.id, deep.epoch)),
        Err(ObjectError::Stale)
    );
    assert_refused_like_open(&mut fs, anchored, deep.id, deep.epoch);
    assert_refused_like_open(&mut fs, scope(), deep.id, deep.epoch);
    plant_fence(&mut fs, inside.id, inside.epoch, A);
    assert_eq!(
        fs.read(|r| r.open(&anchored, mine.id, mine.epoch)),
        Err(ObjectError::Denied)
    );
    assert_refused_like_open(&mut fs, anchored, mine.id, mine.epoch);
}

/// Plants a tombstone for the live incarnation `(id, epoch)` (records the engine never writes
/// for a live object).
fn plant_fence(fs: &mut Fs, id: u64, epoch: u64, parent: u64) {
    let mut key = vec![SECURITY_TOMBSTONE_TAG];
    for part in [A, id, epoch] {
        key.extend_from_slice(&part.to_be_bytes());
    }
    let mut value = vec![RECORD_VERSION];
    value.extend_from_slice(&fs.volume.generation().to_le_bytes());
    value.extend_from_slice(&parent.to_le_bytes());
    value.push(1);
    fs.volume
        .commit(|tx| {
            let parts = tx.parts();
            parts
                .security
                .insert(parts.store, parts.space, parts.generation, &key, &value)?;
            Ok(())
        })
        .unwrap();
}

#[test]
fn the_high_water_advance_is_bounded_and_refuses_overflow_before_writing() {
    let mut fs = Fs::new();
    let file = fs.file("f");
    // One write of 17 pages (64 KiB at an unaligned offset) raises it by exactly 17.
    let before = fs.high_water();
    fs.write(&file, 100, &[3; MAX_IO_BYTES]).unwrap();
    assert_eq!(fs.high_water(), before + 17);
    let ids: Vec<u64> = fs.extents(&file).unwrap().iter().map(|e| e.id).collect();
    assert_eq!(ids, (before + 1..=before + 17).collect::<Vec<_>>());
    // A refused operation leaves it alone.
    assert_eq!(fs.write(&file, u64::MAX, b"xy"), Err(ObjectError::TooLarge));
    assert_eq!(fs.high_water(), before + 17);

    // Near the end of the ID space: a one-page write fits, two pages do not, and the refusal
    // writes nothing.
    fs.volume
        .commit(|tx| {
            let mut record = tx.volume_record();
            record.extent_id_high_water = MAX_EXTENT_ID - 1;
            tx.set_volume_record(record)
        })
        .unwrap();
    let generation = fs.volume.generation();
    assert_eq!(
        fs.write(&file, 0, &[9; 2 * PAGE_SIZE]),
        Err(ObjectError::NoSpace)
    );
    assert_eq!(fs.volume.generation(), generation);
    fs.write(&file, 0, b"last").unwrap();
    assert_eq!(fs.high_water(), MAX_EXTENT_ID);
    assert_eq!(fs.write(&file, 0, b"none"), Err(ObjectError::NoSpace));
    assert_eq!(fs.truncate(&file, 2), Err(ObjectError::NoSpace));
    // Removing data needs no new ID.
    fs.truncate(&file, 0).unwrap();
    fs.check().unwrap();
}

#[test]
fn the_high_water_is_in_the_same_commit_as_the_extents_it_covers() {
    // A transaction's extents and its high-water are published together: after every
    // commit the scrub finds no extent ID above the durable high-water, and a remount reads
    // the same high-water back.
    let mut fs = Fs::new();
    let file = fs.file("f");
    for round in 0..4u64 {
        fs.write(&file, round * 3 * PAGE, &[round as u8; 2 * PAGE_SIZE])
            .unwrap();
        let high_water = fs.high_water();
        let image = fs.volume_image();
        let mut again = Fs {
            volume: slatefs_testkit::mount(DISK.device_from_image(&image), MountOptions::default())
                .unwrap(),
            faults: ObjectFaults::default(),
        };
        assert_eq!(again.high_water(), high_water);
        again.check().unwrap();
        let max = again.extents(&file).unwrap().iter().map(|e| e.id).max();
        assert_eq!(max, Some(high_water));
    }
}

// ---------------------------------------------------------------------------------------
// Instrumentation: extent and metadata bytes per payload page (section 4's ~4% budget).
// ---------------------------------------------------------------------------------------

#[test]
fn extent_and_metadata_bytes_per_payload_page_are_measured() {
    for (pattern_name, sparse) in [("sequential", false), ("every other page", true)] {
        let mut fs = Fs::new();
        let file = fs.file("f");
        let pages: u64 = 2048;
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
            fill(&mut fs, &file, pages, 1);
        }
        let payload = fs.extents(&file).unwrap().len() as u64;
        let data = fs.data_tree();
        let stats = data.verify(&mut fs.volume.reader().unwrap()).unwrap();
        // Each extent record: key and value plus the record's two u16 lengths and its slot.
        let record_bytes = (17 + 33 + 4 + 2) as f64;
        let node_bytes = stats.nodes as f64 * PAGE as f64;
        let per_page = node_bytes / payload as f64;
        let percent = 100.0 * per_page / PAGE as f64;
        let record_percent = 100.0 * record_bytes / PAGE as f64;
        eprintln!(
            "{pattern_name}: {payload} payload pages, data tree {} nodes ({} leaves, height {}), \
             {per_page:.1} metadata bytes per payload page ({percent:.2}%), extent record \
             {record_bytes} bytes ({record_percent:.2}%)",
            stats.nodes, stats.leaves, stats.height
        );
        // Unencrypted v1: the extent records alone, in half-full to full leaves.
        assert!(percent < 4.0, "{percent:.2}% of payload");
        fs.check().unwrap();
    }
}
