//! SlateFS fixed-ID aliases (#706): the pair of security records (tag 0x06) that binds a fixed ID
//! to one object for the volume's life. `docs/SLATEFS-CORE.md`, the #706 proposal (its item 15
//! numbers the tests) as the entry that adopts it corrects it, is the contract.
//!
//! What must hold: an alias is written once and its target pinned, whatever writes the tree; a
//! lookup answers found, absent or damaged, and damage, a failed read included, is never absent
//! and closes the whole volume, at open and later; a crash leaves a dataset with its alias or
//! neither, and an acknowledged alias still reaches its first target (#667).

mod slatefs_testkit;

use std::cell::Cell;
use std::rc::Rc;

use clean_slate_block::fault_device::{
    sampled_plans, CrashStep, FaultConfig, FaultDevice, OpRef, PowerLoss, SplitMix64 as Rng,
};
use clean_slate_block::{BlockDevice, BlockGeometry, BlockIoError, BlockTransportError};
use clean_slate_store::slatefs::{
    abandonment_reserve, alias_forward_key, alias_reverse_key, check_orphan_records,
    check_outcome_records, check_volume_namespace, client_commit_space, commit_objects, crc32c,
    decode_alias_record, format, read_objects, unlinked_key, Alias, AliasLookup, AliasRecord,
    BTree, Begun, Committed, Coordinator, CoordinatorOptions, DatasetClass, Disposition, Features,
    MountOptions, Mutation, NameCheck, NamespaceFinding, ObjectError, ObjectFaults, ObjectInfo,
    ObjectKind, ObjectReader, ObjectWriter, OpenError, Orphan, OrphanKind, PageRef,
    RecoveryInspection, Rename, RequestTag, Scope, SessionId, SlateError, Volume, VolumeFaults,
    DIRECTORY_DATASET_TAG, INCOMPAT_ENCRYPTED_EXTENTS, INCOMPAT_FIXED_ALIASES,
    INCOMPAT_ORPHAN_RECORDS, INCOMPAT_OUTCOME_RECORDS, KNOWN_INCOMPATIBLE, MAX_FOLDER_DEPTH,
    MAX_IO_BYTES, MAX_KEY_BYTES, MAX_PAYLOAD_PAGES, MAX_TEMPORARIES, MAX_VALUE_BYTES,
    OBJECT_ID_BASE, PAGE_REF_BYTES, PAGE_SIZE, SECURITY_ALIAS_TAG, SECURITY_TOMBSTONE_TAG,
    STATUS_OK, UNMOUNTABLE_INCOMPATIBLE,
};
use slatefs_testkit::{attach_fixture_keys, check_scrub, data_identity, Disk};

const DISK: Disk = Disk::new(512, 512, 2048);
const SMALL_DISK: Disk = Disk::new(512, 512, 512);
/// Every bit the storage service will format with, aliases included.
const ALL: u64 = INCOMPAT_OUTCOME_RECORDS | INCOMPAT_ORPHAN_RECORDS | INCOMPAT_FIXED_ALIASES;
/// The dataset every [`Fs`] creates first, and its root folder.
const A: u64 = OBJECT_ID_BASE + 1;
const SECTORS_PER_PAGE: u64 = PAGE_SIZE as u64 / 512;
const HOME: u64 = 0x4D_0000;
const PROBE: u64 = 0x4E_0100;

struct Nfc;

impl NameCheck for Nfc {
    fn unicode_version(&self) -> u32 {
        clean_slate_names::UNICODE_VERSION
    }

    fn is_nfc(&self, name: &str) -> bool {
        clean_slate_names::validate(name.as_bytes()).is_ok()
    }
}

/// A fault device one of whose reads can fail, the one after `fail_after` good ones, or all while
/// it is `down`. One read of the sector `flip_once` can come back with a changed byte.
#[derive(Clone)]
struct Dev {
    inner: FaultDevice,
    fail_after: Rc<Cell<Option<u64>>>,
    down: Rc<Cell<bool>>,
    flip_once: Rc<Cell<Option<u64>>>,
}

impl Dev {
    fn new(inner: FaultDevice) -> Self {
        Self {
            inner,
            fail_after: Rc::new(Cell::new(None)),
            down: Rc::new(Cell::new(false)),
            flip_once: Rc::new(Cell::new(None)),
        }
    }

    /// Changes one byte of page `page` on the device.
    fn corrupt(&mut self, page: u64) {
        let lba = page * SECTORS_PER_PAGE;
        let mut sector = vec![0u8; 512];
        self.inner.read_blocks(lba, 1, &mut sector).unwrap();
        sector[100] ^= 0x55;
        self.inner.write_blocks(lba, 1, &sector).unwrap();
        self.inner.flush().unwrap();
    }
}

impl BlockDevice for Dev {
    fn geometry(&self) -> BlockGeometry {
        self.inner.geometry()
    }

    fn read_blocks(
        &mut self,
        lba: u64,
        blocks: u32,
        buffer: &mut [u8],
    ) -> Result<(), BlockIoError> {
        if self.down.get() {
            return Err(BlockIoError::Transport(BlockTransportError::DeviceFault));
        }
        match self.fail_after.get() {
            Some(0) => {
                self.fail_after.set(None);
                return Err(BlockIoError::Transport(BlockTransportError::DeviceFault));
            }
            Some(left) => self.fail_after.set(Some(left - 1)),
            None => {}
        }
        self.inner.read_blocks(lba, blocks, buffer)?;
        if let Some(at) = self.flip_once.get().and_then(|flip| flip.checked_sub(lba)) {
            if at < u64::from(blocks) {
                buffer[at as usize * 512 + 100] ^= 0x55;
                self.flip_once.set(None);
            }
        }
        Ok(())
    }

    fn write_blocks(&mut self, lba: u64, blocks: u32, buffer: &[u8]) -> Result<(), BlockIoError> {
        self.inner.write_blocks(lba, blocks, buffer)
    }

    fn flush(&mut self) -> Result<(), BlockIoError> {
        self.inner.flush()
    }
}

type Coord = Coordinator<Dev, Nfc>;

fn formatted(disk: &Disk, incompatible: u64) -> Dev {
    formatted_with(disk, incompatible, FaultConfig::default())
}

fn formatted_with(disk: &Disk, incompatible: u64, config: FaultConfig) -> Dev {
    let device = disk.device(config);
    let mut request = disk.format_request();
    request.features = Features {
        incompatible,
        ..Features::default()
    };
    format(&mut device.clone(), &request).unwrap();
    Dev::new(device)
}

fn scope() -> Scope {
    Scope::dataset(A)
}

/// The security tree edits of one raw transaction: a key, and its value or `None` to remove it.
type Edits<'e> = &'e [(Vec<u8>, Option<Vec<u8>>)];

/// Commits `edits` to the security tree, and `data` to dataset A's data tree, below every writer.
fn raw_commit(volume: &mut Volume<Dev>, security: Edits, data: Edits) -> Result<(), SlateError> {
    volume
        .commit(|tx| {
            let parts = tx.parts();
            for (key, value) in security {
                match value {
                    Some(value) => parts.security.insert(
                        parts.store,
                        parts.space,
                        parts.generation,
                        key,
                        value,
                    )?,
                    None => {
                        parts
                            .security
                            .remove(parts.store, parts.space, parts.generation, key)?
                    }
                };
            }
            if data.is_empty() {
                return Ok(());
            }
            let mut directory_key = vec![DIRECTORY_DATASET_TAG];
            directory_key.extend_from_slice(&A.to_be_bytes());
            let mut record = parts
                .directory
                .get(parts.store, &directory_key)?
                .expect("dataset A");
            let root = PageRef::decode(&record[1..1 + PAGE_REF_BYTES])?;
            let mut tree = BTree::open(data_identity(A), root)?;
            for (key, value) in data {
                match value {
                    Some(value) => {
                        tree.insert(parts.store, parts.space, parts.generation, key, value)?
                    }
                    None => tree.remove(parts.store, parts.space, parts.generation, key)?,
                };
            }
            record[1..1 + PAGE_REF_BYTES].copy_from_slice(&tree.root().encode());
            parts.directory.insert(
                parts.store,
                parts.space,
                parts.generation,
                &directory_key,
                &record,
            )?;
            Ok(())
        })
        .map(|_| ())
}

/// A mounted volume with dataset A.
struct Fs {
    volume: Volume<Dev>,
    faults: ObjectFaults,
}

impl Fs {
    fn new() -> Self {
        Self::with(ALL, VolumeFaults::default())
    }

    /// A volume whose commit does not check the alias records, for planting damaged ones.
    fn unchecked() -> Self {
        Self::with(
            ALL,
            VolumeFaults {
                skip_alias_check: true,
                ..VolumeFaults::default()
            },
        )
    }

    fn with(incompatible: u64, faults: VolumeFaults) -> Self {
        let device = formatted(&DISK, incompatible);
        let volume = Volume::mount_with_faults(device, MountOptions::default(), faults).unwrap();
        let mut fs = Self {
            volume,
            faults: ObjectFaults::default(),
        };
        let root = fs
            .commit(|w| w.create_dataset(DatasetClass::User, 1))
            .unwrap();
        assert_eq!(root.dataset, A);
        fs
    }

    fn commit<T>(
        &mut self,
        build: impl FnOnce(&mut ObjectWriter<'_>) -> Result<T, ObjectError>,
    ) -> Result<T, ObjectError> {
        let faults = self.faults;
        commit_objects(&mut self.volume, &Nfc, |w| {
            w.inject_faults(faults);
            build(w)
        })
        .map(|(value, _)| value)
    }

    /// A commit that must be refused as `error` with nothing written.
    fn refused<T: std::fmt::Debug + PartialEq>(
        &mut self,
        error: ObjectError,
        build: impl FnOnce(&mut ObjectWriter<'_>) -> Result<T, ObjectError>,
    ) {
        let generation = self.volume.generation();
        let writes = self.volume.device().inner.write_count();
        assert_eq!(self.commit(build), Err(error));
        assert_eq!(self.volume.generation(), generation);
        assert_eq!(self.volume.device().inner.write_count(), writes);
        assert!(!self.volume.is_poisoned());
    }

    fn read<T>(
        &mut self,
        read: impl FnOnce(&mut ObjectReader<'_>) -> Result<T, ObjectError>,
    ) -> Result<T, ObjectError> {
        read_objects(&mut self.volume, &Nfc, read)
    }

    fn resolve(&mut self, fixed: u64) -> AliasLookup {
        self.read(|r| Ok(r.resolve_alias(fixed))).unwrap()
    }

    fn create(&mut self, parent: u64, name: &str, kind: ObjectKind) -> ObjectInfo {
        self.commit(|w| w.create(&scope(), parent, name.as_bytes(), kind, None))
            .unwrap()
    }

    fn file(&mut self, name: &str) -> ObjectInfo {
        self.create(A, name, ObjectKind::File)
    }

    fn folder(&mut self, name: &str) -> ObjectInfo {
        self.create(A, name, ObjectKind::Folder)
    }

    fn alias(&mut self, fixed: u64, target: &ObjectInfo) -> Alias {
        self.commit(|w| w.create_alias(fixed, target.dataset, target.id, target.epoch))
            .unwrap()
    }

    fn findings(&mut self) -> Vec<NamespaceFinding> {
        check_volume_namespace(&mut self.volume).unwrap().findings
    }

    fn check(&mut self) {
        assert_eq!(self.findings(), []);
        check_scrub(&mut self.volume).unwrap();
    }
}

fn tombstone_key(object: &ObjectInfo) -> Vec<u8> {
    let mut key = vec![SECURITY_TOMBSTONE_TAG];
    key.extend_from_slice(&object.dataset.to_be_bytes());
    key.extend_from_slice(&object.id.to_be_bytes());
    key.extend_from_slice(&object.epoch.to_be_bytes());
    key
}

/// A well-formed tombstone value: deleted in generation 1, last parent A.
fn tombstone_value() -> Vec<u8> {
    let mut value = vec![1u8];
    value.extend_from_slice(&1u64.to_le_bytes());
    value.extend_from_slice(&A.to_le_bytes());
    value.push(1);
    value
}

/// Both records of `alias`, as raw edits.
fn pair(alias: &Alias) -> Vec<(Vec<u8>, Option<Vec<u8>>)> {
    vec![
        (
            alias_forward_key(alias.fixed).to_vec(),
            Some(alias.encode_forward().to_vec()),
        ),
        (
            alias.reverse_key().to_vec(),
            Some(alias.encode_reverse().to_vec()),
        ),
    ]
}

// ---------------------------------------------------------------------------------------
// The records.
// ---------------------------------------------------------------------------------------

#[test]
fn the_alias_records_round_trip_and_refuse_what_they_do_not_know() {
    assert_eq!(INCOMPAT_FIXED_ALIASES, 1 << 3);
    assert_ne!(KNOWN_INCOMPATIBLE & INCOMPAT_FIXED_ALIASES, 0);
    assert_eq!(UNMOUNTABLE_INCOMPATIBLE & INCOMPAT_FIXED_ALIASES, 0);
    let alias = Alias {
        fixed: HOME,
        dataset: 0x1122,
        object: OBJECT_ID_BASE + 9,
        epoch: 9,
        kind: ObjectKind::Folder,
        created: 77,
    };
    // The layout, byte for byte: keys big-endian, values little-endian.
    let forward_key = alias_forward_key(HOME);
    assert_eq!(forward_key, [6, 1, 0, 0, 0, 0, 0, 0x4D, 0, 0]);
    let forward = alias.encode_forward();
    let mut expected = vec![1u8, 0x22, 0x11, 0, 0, 0, 0, 0, 0];
    expected.extend_from_slice(&[9, 0, 0, 0, 0, 0, 0, 0x80]);
    expected.extend_from_slice(&[9, 0, 0, 0, 0, 0, 0, 0]);
    expected.extend_from_slice(&[2, 0]);
    expected.extend_from_slice(&[77, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(forward.to_vec(), expected);
    let reverse_key = alias.reverse_key();
    assert_eq!(
        reverse_key,
        alias_reverse_key(0x1122, OBJECT_ID_BASE + 9, 9)
    );
    assert_eq!(reverse_key[..10], [6, 2, 0, 0, 0, 0, 0, 0, 0x11, 0x22]);
    assert_eq!(
        reverse_key[10..],
        [0x80, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 9]
    );
    let reverse = alias.encode_reverse();
    assert_eq!(reverse, [1, 0, 0, 0x4D, 0, 0, 0, 0, 0]);
    assert_eq!(
        decode_alias_record(&forward_key, &forward),
        Ok(AliasRecord::Forward(alias))
    );
    assert_eq!(
        decode_alias_record(&reverse_key, &reverse),
        Ok(AliasRecord::Reverse {
            dataset: 0x1122,
            object: OBJECT_ID_BASE + 9,
            epoch: 9,
            fixed: HOME,
        })
    );
    // One byte changed at a time: (what, key, value, error).
    let patched = |bytes: &[u8], at: usize, byte: u8| {
        let mut bytes = bytes.to_vec();
        bytes[at] = byte;
        bytes
    };
    let zeroed = |bytes: &[u8], range: std::ops::Range<usize>| {
        let mut bytes = bytes.to_vec();
        bytes[range].fill(0);
        bytes
    };
    let (fk, f, rk, r) = (&forward_key, &forward, &reverse_key, &reverse);
    for (what, key, value, error) in [
        // Incompatible: a version, record kind, object kind or flag not known here.
        (
            "version",
            fk.to_vec(),
            patched(f, 0, 2),
            ObjectError::Unsupported,
        ),
        (
            "reverse version",
            rk.to_vec(),
            patched(r, 0, 2),
            ObjectError::Unsupported,
        ),
        (
            "record kind",
            patched(fk, 1, 3),
            f.to_vec(),
            ObjectError::Unsupported,
        ),
        (
            "object kind",
            fk.to_vec(),
            patched(f, 25, 3),
            ObjectError::Unsupported,
        ),
        (
            "flag",
            fk.to_vec(),
            patched(f, 26, 1),
            ObjectError::Unsupported,
        ),
        // Corrupt: out of shape.
        ("tag", patched(fk, 0, 7), f.to_vec(), ObjectError::Corrupt),
        ("bare tag", vec![6], f.to_vec(), ObjectError::Corrupt),
        (
            "short key",
            fk[..9].to_vec(),
            f.to_vec(),
            ObjectError::Corrupt,
        ),
        (
            "short value",
            fk.to_vec(),
            f[..34].to_vec(),
            ObjectError::Corrupt,
        ),
        ("empty value", fk.to_vec(), Vec::new(), ObjectError::Corrupt),
        (
            "long reverse",
            rk.to_vec(),
            [&r[..], &[0]].concat(),
            ObjectError::Corrupt,
        ),
        (
            "fixed 0",
            zeroed(fk, 2..10),
            f.to_vec(),
            ObjectError::Corrupt,
        ),
        (
            "fixed an object ID",
            patched(fk, 2, 0x80),
            f.to_vec(),
            ObjectError::Corrupt,
        ),
        (
            "epoch 0",
            fk.to_vec(),
            zeroed(f, 17..25),
            ObjectError::Corrupt,
        ),
        (
            "created 0",
            fk.to_vec(),
            zeroed(f, 27..35),
            ObjectError::Corrupt,
        ),
        (
            "reverse fixed 0",
            rk.to_vec(),
            zeroed(r, 1..9),
            ObjectError::Corrupt,
        ),
        (
            "reverse object ID",
            rk.to_vec(),
            patched(r, 8, 0x80),
            ObjectError::Corrupt,
        ),
        (
            "reverse epoch 0",
            zeroed(rk, 18..26),
            r.to_vec(),
            ObjectError::Corrupt,
        ),
    ] {
        assert_eq!(decode_alias_record(&key, &value), Err(error), "{what}");
    }
}

// ---------------------------------------------------------------------------------------
// (1), (4), (5): what an alias reaches.
// ---------------------------------------------------------------------------------------

#[test]
fn an_alias_resolves_to_its_target_and_scopes_its_subtree() {
    let mut fs = Fs::new();
    assert_eq!(fs.resolve(HOME), AliasLookup::Absent);
    let home = fs.folder("home");
    let inner = fs.create(home.id, "inner", ObjectKind::File);
    let outside = fs.file("outside");
    let root = fs.read(|r| r.inspect(&scope(), A)).unwrap();
    for (fixed, target) in [(HOME, &home), (PROBE, &root), (0x4C_0000, &outside)] {
        let alias = fs.alias(fixed, target);
        assert_eq!(
            alias,
            Alias {
                fixed,
                dataset: A,
                object: target.id,
                epoch: target.epoch,
                kind: target.kind,
                created: fs.volume.generation(),
            }
        );
        assert_eq!(fs.resolve(fixed), AliasLookup::Found(alias));
    }
    // IDs with no alias, and IDs that can be no alias key.
    for fixed in [0, 1, HOME + 1, HOME - 1, OBJECT_ID_BASE - 1, A, u64::MAX] {
        assert_eq!(fs.resolve(fixed), AliasLookup::Absent, "{fixed:#x}");
    }
    let scoped = |fs: &mut Fs, fixed: u64| {
        let AliasLookup::Found(alias) = fs.resolve(fixed) else {
            panic!("{fixed:#x} does not resolve");
        };
        Scope::folder(alias.dataset, alias.object, alias.epoch)
    };
    let below_home = scoped(&mut fs, HOME);
    let whole = scoped(&mut fs, PROBE);
    let one_file = scoped(&mut fs, 0x4C_0000);
    let reached = |fs: &mut Fs, scope: &Scope, info: &ObjectInfo| {
        fs.read(|r| r.open(scope, info.id, info.epoch)).map(|_| ())
    };
    assert_eq!(reached(&mut fs, &below_home, &home), Ok(()));
    assert_eq!(reached(&mut fs, &below_home, &inner), Ok(()));
    assert_eq!(
        reached(&mut fs, &below_home, &outside).map_err(ObjectError::status),
        Err(ObjectError::NotFound.status())
    );
    assert_eq!(reached(&mut fs, &whole, &inner), Ok(()));
    assert_eq!(reached(&mut fs, &whole, &outside), Ok(()));
    // An alias of a file reaches that file only.
    assert_eq!(reached(&mut fs, &one_file, &outside), Ok(()));
    for other in [&home, &inner, &root] {
        assert_eq!(reached(&mut fs, &one_file, other), Err(ObjectError::Denied));
    }
    fs.check();
    // The same after a remount.
    let expected = fs.resolve(HOME);
    fs.volume = fs.volume.reopen().unwrap();
    assert_eq!(fs.resolve(HOME), expected);
}

#[test]
fn create_alias_refuses_bad_targets() {
    let mut fs = Fs::new();
    let home = fs.folder("home");
    let gone = fs.file("gone");
    fs.commit(|w| w.remove(&scope(), A, b"gone", None)).unwrap();
    let session = SessionId::new(1, 1);
    let temporary = fs
        .commit(|w| {
            w.set_session_for_test(Some(session));
            w.create_temporary(&scope(), A)
        })
        .unwrap();
    // An unlinked file too large to free at once: its hidden object stays.
    let large = large_file(&mut fs, "large");
    fs.commit(|w| w.remove(&scope(), A, b"large", None))
        .unwrap();
    let try_alias = |fixed, dataset, object, epoch, error| (fixed, dataset, object, epoch, error);
    for (fixed, dataset, object, epoch, error) in [
        try_alias(0, A, home.id, home.epoch, ObjectError::InvalidName),
        try_alias(
            OBJECT_ID_BASE,
            A,
            home.id,
            home.epoch,
            ObjectError::InvalidName,
        ),
        try_alias(A, A, home.id, home.epoch, ObjectError::InvalidName),
        try_alias(HOME, A + 77, home.id, home.epoch, ObjectError::NotFound),
        try_alias(HOME, A, home.id + 77, home.epoch, ObjectError::NotFound),
        try_alias(HOME, A, home.id, home.epoch + 1, ObjectError::Stale),
        try_alias(HOME, A, gone.id, gone.epoch, ObjectError::NotFound),
        try_alias(
            HOME,
            A,
            temporary.id,
            temporary.epoch,
            ObjectError::NotFound,
        ),
        try_alias(HOME, A, large.id, large.epoch, ObjectError::Stale),
    ] {
        // The session a temporary belongs to does not make it a target either.
        fs.refused(error, |w| {
            w.set_session_for_test(Some(session));
            w.create_alias(fixed, dataset, object, epoch)
        });
    }
    // A fenced target, and a fenced folder above one, which only a raw write can leave live.
    let child = fs.create(home.id, "child", ObjectKind::File);
    raw_commit(
        &mut fs.volume,
        &[(tombstone_key(&home), Some(tombstone_value()))],
        &[],
    )
    .unwrap();
    for target in [&home, &child] {
        fs.refused(ObjectError::Stale, |w| {
            w.create_alias(HOME, A, target.id, target.epoch)
        });
    }
    assert_eq!(fs.resolve(HOME), AliasLookup::Absent);
}

/// A file of more extents than one transaction can free.
fn large_file(fs: &mut Fs, name: &str) -> ObjectInfo {
    let file = fs.file(name);
    let chunk = vec![7u8; MAX_IO_BYTES];
    let per_write = (MAX_IO_BYTES / PAGE_SIZE) as u64;
    let mut at = 0;
    while at <= MAX_PAYLOAD_PAGES {
        fs.commit(|w| {
            w.write_at(
                &scope(),
                file.id,
                file.epoch,
                at * PAGE_SIZE as u64,
                &chunk,
                None,
            )
        })
        .unwrap();
        at += per_write;
    }
    file
}

#[test]
fn an_alias_never_reaches_another_incarnation() {
    let mut fs = Fs::new();
    let home = fs.folder("home");
    fs.alias(HOME, &home);
    // Another incarnation of the target's ID, in place of the first and just as consistent.
    let mut object_key = vec![0x02];
    object_key.extend_from_slice(&home.id.to_be_bytes());
    let mut child_key = vec![0x03];
    child_key.extend_from_slice(&A.to_be_bytes());
    child_key.extend_from_slice(b"home");
    let object = data_get(&mut fs.volume, &object_key);
    let mut other = object.clone();
    other[1..9].copy_from_slice(&(home.epoch + 100).to_le_bytes());
    let mut entry = data_get(&mut fs.volume, &child_key);
    entry[9..17].copy_from_slice(&(home.epoch + 100).to_le_bytes());
    raw_commit(
        &mut fs.volume,
        &[],
        &[(object_key, Some(other)), (child_key, Some(entry))],
    )
    .unwrap();
    assert_eq!(
        fs.read(|r| r.open(&scope(), home.id, home.epoch + 100))
            .map(|info| info.id),
        Ok(home.id)
    );
    assert_eq!(fs.resolve(HOME), AliasLookup::Damaged);
}

fn data_get(volume: &mut Volume<Dev>, key: &[u8]) -> Vec<u8> {
    let directory = volume.directory().unwrap();
    let mut pages = volume.reader().unwrap();
    let mut directory_key = vec![DIRECTORY_DATASET_TAG];
    directory_key.extend_from_slice(&A.to_be_bytes());
    let record = directory.get(&mut pages, &directory_key).unwrap().unwrap();
    let root = PageRef::decode(&record[1..1 + PAGE_REF_BYTES]).unwrap();
    let data = BTree::open(data_identity(A), root).unwrap();
    data.get(&mut pages, key).unwrap().unwrap()
}

// ---------------------------------------------------------------------------------------
// (2), (3), (6): written once, pinned, and only with the bit.
// ---------------------------------------------------------------------------------------

#[test]
fn an_alias_is_written_once() {
    let mut fs = Fs::new();
    let home = fs.folder("home");
    let other = fs.folder("other");
    let alias = fs.alias(HOME, &home);
    // The same fixed ID again, to another target or the same, and a second ID for the target.
    for (fixed, target) in [(HOME, &other), (HOME, &home), (PROBE, &home)] {
        fs.refused(ObjectError::Conflict, |w| {
            w.create_alias(fixed, A, target.id, target.epoch)
        });
    }
    // Twice in one transaction.
    fs.refused(ObjectError::Conflict, |w| {
        w.create_alias(PROBE, A, other.id, other.epoch)?;
        w.create_alias(PROBE, A, A, 1)
    });
    // Raw writes of the security tree, below every writer.
    let forward = alias_forward_key(HOME).to_vec();
    let reverse = alias.reverse_key().to_vec();
    let next = fs.volume.generation() + 1;
    let fresh = Alias {
        fixed: PROBE,
        object: other.id,
        epoch: other.epoch,
        created: next,
        ..alias
    };
    let repointed = Alias {
        fixed: HOME,
        ..fresh
    };
    let half = |at: usize| vec![pair(&fresh)[at].clone()];
    let mut moved = pair(&repointed);
    moved.push((reverse.clone(), None));
    let mut mispaired = pair(&fresh);
    mispaired[1].1 = Some(alias.encode_reverse().to_vec());
    let mut removed_and_added = pair(&fresh);
    removed_and_added.extend([(forward.clone(), None), (reverse.clone(), None)]);
    for (what, edits) in [
        ("the forward record removed", vec![(forward.clone(), None)]),
        ("the reverse record removed", vec![(reverse.clone(), None)]),
        (
            "the pair removed",
            vec![(forward.clone(), None), (reverse.clone(), None)],
        ),
        ("the pair replaced by another", removed_and_added),
        ("the alias repointed", moved),
        ("a second forward record", half(0)),
        ("a second reverse record", half(1)),
        ("a pair that disagrees", mispaired),
        (
            "the creating generation changed",
            pair(&Alias {
                created: next,
                ..alias
            }),
        ),
        (
            "a pair said to be older than its commit",
            pair(&Alias {
                created: alias.created,
                ..fresh
            }),
        ),
        (
            "a record that does not decode",
            vec![(vec![SECURITY_ALIAS_TAG, 9, 9], Some(vec![1]))],
        ),
    ] {
        assert_eq!(
            raw_commit(&mut fs.volume, &edits, &[]),
            Err(SlateError::HighWaterRewound),
            "{what}"
        );
        assert_eq!(fs.volume.generation(), next - 1, "{what}");
        assert!(!fs.volume.is_poisoned(), "{what}");
    }
    // What is refused is the change, not the way it was written: a whole new pair commits.
    raw_commit(&mut fs.volume, &pair(&fresh), &[]).unwrap();
    assert_eq!(fs.resolve(PROBE), AliasLookup::Found(fresh));
    assert_eq!(fs.resolve(HOME), AliasLookup::Found(alias));
    fs.check();
}

/// The commit's check where the records fill several leaves: neighbours of the range change
/// freely, and one changed record in the middle is still refused.
#[test]
fn the_commit_check_covers_every_leaf_of_a_large_alias_set() {
    let mut fs = Fs::new();
    let mut aliases = Vec::new();
    for batch in 0..15u64 {
        aliases.extend(
            fs.commit(|w| {
                (0..20)
                    .map(|n| {
                        let name = std::format!("f{:03}", batch * 20 + n);
                        let file =
                            w.create(&scope(), A, name.as_bytes(), ObjectKind::File, None)?;
                        w.create_alias(HOME + batch * 20 + n, A, file.id, file.epoch)
                    })
                    .collect::<Result<Vec<_>, _>>()
            })
            .unwrap(),
        );
    }
    assert_eq!(aliases.len(), 300);
    let stats = {
        let security = fs.volume.security().unwrap();
        security.verify(&mut fs.volume.reader().unwrap()).unwrap()
    };
    assert!(stats.leaves > 6, "{} leaves", stats.leaves);
    // Records of the tags on both sides, so the range's first and last leaves are rewritten.
    for tag in [0x05u8, 0x07] {
        for n in 0..40u8 {
            let edit = [(vec![tag, n], Some(vec![n; 200]))];
            raw_commit(&mut fs.volume, &edit, &[]).unwrap();
        }
        for n in 0..40u8 {
            raw_commit(&mut fs.volume, &[(vec![tag, n], None)], &[]).unwrap();
        }
    }
    for alias in aliases.iter().step_by(37) {
        for (key, _) in pair(alias) {
            assert_eq!(
                raw_commit(&mut fs.volume, &[(key, None)], &[]),
                Err(SlateError::HighWaterRewound)
            );
        }
        assert_eq!(fs.resolve(alias.fixed), AliasLookup::Found(*alias));
    }
    fs.check();
}

#[test]
fn alias_targets_are_pinned() {
    let mut fs = Fs::new();
    let session = SessionId::new(1, 1);
    let pinned = fs.file("pinned");
    let folder = fs.folder("folder");
    let large = large_file(&mut fs, "large");
    let mover = fs.file("mover");
    let temporary = fs
        .commit(|w| {
            w.set_session_for_test(Some(session));
            w.create_temporary(&scope(), A)
        })
        .unwrap();
    let targets = [&pinned, &folder, &large];
    let aliases: Vec<Alias> = (0..)
        .zip(targets)
        .map(|(n, target)| fs.alias(HOME + n, target))
        .collect();
    let rename = |from_name: &'static [u8], to_parent: u64, to_name: &'static [u8]| Rename {
        from: scope(),
        from_parent: A,
        from_name,
        to: scope(),
        to_parent,
        to_name,
        replace: true,
        expected_revision: None,
    };
    for name in ["pinned", "folder", "large"] {
        fs.refused(ObjectError::Conflict, |w| {
            w.remove(&scope(), A, name.as_bytes(), None)
        });
    }
    for name in [&b"pinned"[..], b"large"] {
        fs.refused(ObjectError::Conflict, |w| {
            w.rename(&rename(b"mover", A, name))
        });
    }
    for target in [&pinned, &large] {
        fs.refused(ObjectError::Conflict, |w| {
            w.set_session_for_test(Some(session));
            w.link(
                &scope(),
                temporary.id,
                temporary.epoch,
                A,
                &target.name,
                Some((target.id, target.epoch)),
            )
        });
    }
    // Defence in depth: the fence itself refuses a target.
    fs.refused(ObjectError::Corrupt, |w| w.fence_for_test(&pinned));
    let security = fs.volume.security().unwrap();
    for target in targets {
        let mut pages = fs.volume.reader().unwrap();
        assert_eq!(
            security.get(&mut pages, &tombstone_key(target)).unwrap(),
            None
        );
    }
    // Renaming, moving, writing and truncating a target are ordinary.
    fs.commit(|w| {
        w.rename(&rename(b"pinned", folder.id, b"moved"))?;
        w.rename(&rename(b"folder", A, b"renamed"))?;
        w.write_at(&scope(), pinned.id, pinned.epoch, 0, b"bytes", None)?;
        w.truncate(&scope(), pinned.id, pinned.epoch, 2, None)?;
        // So is removing what no alias names.
        w.remove(&scope(), A, b"mover", None)
    })
    .unwrap();
    assert_eq!(
        fs.read(|r| r.open(&scope(), mover.id, mover.epoch)),
        Err(ObjectError::Stale)
    );
    for alias in &aliases {
        assert_eq!(fs.resolve(alias.fixed), AliasLookup::Found(*alias));
    }
    fs.check();
    // The control: unpinned, the removal commits, and the alias no longer resolves.
    fs.faults.alias_unpinned = true;
    fs.commit(|w| w.remove(&scope(), folder.id, b"moved", None))
        .unwrap();
    assert_eq!(fs.resolve(HOME), AliasLookup::Damaged);
}

#[test]
fn the_alias_feature_bit() {
    let mut fs = Fs::with(
        INCOMPAT_OUTCOME_RECORDS | INCOMPAT_ORPHAN_RECORDS,
        VolumeFaults::default(),
    );
    let home = fs.folder("home");
    // Refused by the writer itself, before the commit would.
    fs.commit(|w| {
        assert_eq!(
            w.create_alias(HOME, A, home.id, home.epoch),
            Err(ObjectError::Unsupported)
        );
        Ok(())
    })
    .unwrap();
    assert_eq!(fs.resolve(HOME), AliasLookup::Absent);
    let generation = fs.volume.generation();
    let alias = Alias {
        fixed: HOME,
        dataset: A,
        object: home.id,
        epoch: home.epoch,
        kind: ObjectKind::Folder,
        created: generation + 1,
    };
    for edits in [
        pair(&alias),
        vec![(vec![SECURITY_ALIAS_TAG, 0], Some(vec![0]))],
    ] {
        assert_eq!(
            raw_commit(&mut fs.volume, &edits, &[]),
            Err(SlateError::UnsupportedFeatures(INCOMPAT_FIXED_ALIASES))
        );
        assert_eq!(fs.volume.generation(), generation);
    }
    // Objects go as before the bit existed.
    fs.commit(|w| w.remove(&scope(), A, b"home", None)).unwrap();
    fs.check();

    // A volume whose bit was cleared on the raw disk, its records still there, is refused, and
    // the scrub of an administrative inspection refuses it too.
    let mut fs = Fs::new();
    let home = fs.folder("home");
    fs.alias(HOME, &home);
    let mut image = fs.volume.into_device().inner.durable_image();
    for copy in 0..4 {
        let sector = &mut image[copy * PAGE_SIZE..][..512];
        let word = u64::from_le_bytes(sector[72..80].try_into().unwrap());
        assert_eq!(word, ALL);
        sector[72..80].copy_from_slice(&(word & !INCOMPAT_FIXED_ALIASES).to_le_bytes());
        sector[184..188].fill(0);
        let crc = crc32c(sector);
        sector[184..188].copy_from_slice(&crc.to_le_bytes());
    }
    let device = || Dev::new(DISK.device_from_image(&image));
    for read_only in [false, true] {
        assert_eq!(
            Volume::mount(device(), MountOptions { read_only })
                .map(|_| ())
                .map_err(|refused| refused.error),
            Err(SlateError::UnsupportedFeatures(INCOMPAT_FIXED_ALIASES))
        );
    }
    let mut inspection = RecoveryInspection::open_for_recovery(device()).unwrap();
    assert_eq!(
        inspection.check_namespace().map(|_| ()),
        Err(ObjectError::Unsupported)
    );
}

/// Aliases and encrypted extents on one volume: a pinned file keeps its bytes and its keys, and
/// another goes with its own.
#[test]
fn aliases_on_an_encrypted_volume() {
    let mut fs = Fs::with(ALL | INCOMPAT_ENCRYPTED_EXTENTS, VolumeFaults::default());
    attach_fixture_keys(&mut fs.volume);
    let pinned = fs.file("pinned");
    let other = fs.file("other");
    for file in [&pinned, &other] {
        fs.commit(|w| w.write_at(&scope(), file.id, file.epoch, 0, b"secret", None))
            .unwrap();
    }
    let alias = fs.alias(HOME, &pinned);
    fs.refused(ObjectError::Conflict, |w| {
        w.remove(&scope(), A, b"pinned", None)
    });
    fs.commit(|w| w.remove(&scope(), A, b"other", None))
        .unwrap();
    fs.volume = fs.volume.reopen().unwrap();
    assert_eq!(fs.resolve(HOME), AliasLookup::Found(alias));
    let mut bytes = [0u8; 6];
    fs.read(|r| r.read_at(&scope(), pinned.id, pinned.epoch, 0, &mut bytes))
        .unwrap();
    assert_eq!(&bytes, b"secret");
    fs.check();
}

// ---------------------------------------------------------------------------------------
// (8): damage. Each kind the scrub names, what a lookup says, and that no coordinator serves it.
// ---------------------------------------------------------------------------------------

/// A volume with `HOME` at folder `home`, `PROBE` at the file `home/probe` and a spare file, whose
/// commits do not check alias records.
struct Damage {
    fs: Fs,
    home: Alias,
    probe: Alias,
    folder: ObjectInfo,
    file: ObjectInfo,
    spare: ObjectInfo,
}

impl Damage {
    fn new() -> Self {
        let mut fs = Fs::unchecked();
        let folder = fs.folder("home");
        let file = fs.create(folder.id, "probe", ObjectKind::File);
        let spare = fs.file("spare");
        let home = fs.alias(HOME, &folder);
        let probe = fs.alias(PROBE, &file);
        fs.check();
        Self {
            fs,
            home,
            probe,
            folder,
            file,
            spare,
        }
    }
}

/// Damage, as raw edits of the security tree and of dataset A's data tree.
type Planted = (
    Vec<(Vec<u8>, Option<Vec<u8>>)>,
    Vec<(Vec<u8>, Option<Vec<u8>>)>,
);

fn object_key(id: u64) -> Vec<u8> {
    let mut key = vec![0x02];
    key.extend_from_slice(&id.to_be_bytes());
    key
}

fn child_key(parent: u64, name: &[u8]) -> Vec<u8> {
    let mut key = vec![0x03];
    key.extend_from_slice(&parent.to_be_bytes());
    key.extend_from_slice(name);
    key
}

/// What is planted and how, the fixed IDs a lookup must then call damaged, and the alias findings
/// of the scrub or the error it stops with.
type Case = (
    &'static str,
    fn(&Damage) -> Planted,
    &'static [u64],
    Result<&'static [NamespaceFinding], ObjectError>,
);

const HOME_MISMATCH: NamespaceFinding = NamespaceFinding::AliasMismatch { fixed: HOME };

const CASES: &[Case] = &[
    (
        "the forward record is gone",
        |d| {
            let key = alias_forward_key(d.home.fixed).to_vec();
            (vec![(key, None)], vec![])
        },
        &[HOME],
        Ok(&[HOME_MISMATCH]),
    ),
    (
        "the reverse record is gone",
        |d| (vec![(d.home.reverse_key().to_vec(), None)], vec![]),
        &[HOME],
        Ok(&[HOME_MISMATCH]),
    ),
    (
        "the forward record names another object",
        |d| {
            let repointed = Alias {
                object: d.spare.id,
                epoch: d.spare.epoch,
                kind: ObjectKind::File,
                ..d.home
            };
            (vec![pair(&repointed)[0].clone()], vec![])
        },
        &[HOME],
        Ok(&[HOME_MISMATCH]),
    ),
    (
        "the reverse record names another fixed ID",
        |d| {
            let other = Alias {
                fixed: HOME + 5,
                ..d.home
            };
            (vec![pair(&other)[1].clone()], vec![])
        },
        &[HOME, HOME + 5],
        Ok(&[
            HOME_MISMATCH,
            NamespaceFinding::AliasMismatch { fixed: HOME + 5 },
        ]),
    ),
    (
        "two forward records name one target",
        |d| {
            let second = Alias {
                fixed: HOME + 5,
                ..d.home
            };
            (vec![pair(&second)[0].clone()], vec![])
        },
        &[HOME + 5],
        Ok(&[NamespaceFinding::AliasMismatch { fixed: HOME + 5 }]),
    ),
    (
        "the record is newer than the volume",
        |d| {
            let later = Alias {
                created: u64::MAX,
                ..d.home
            };
            (vec![pair(&later)[0].clone()], vec![])
        },
        &[HOME],
        Ok(&[NamespaceFinding::AliasAfterGeneration { fixed: HOME }]),
    ),
    (
        "the target's object record is gone",
        |d| {
            (
                vec![],
                vec![
                    (object_key(d.file.id), None),
                    (child_key(d.folder.id, b"probe"), None),
                ],
            )
        },
        &[PROBE],
        Ok(&[NamespaceFinding::AliasDangling { fixed: PROBE }]),
    ),
    (
        "the recorded kind is wrong",
        |d| {
            let file = Alias {
                kind: ObjectKind::File,
                ..d.home
            };
            (vec![pair(&file)[0].clone()], vec![])
        },
        &[HOME],
        Ok(&[NamespaceFinding::AliasDangling { fixed: HOME }]),
    ),
    (
        "the dataset does not exist",
        |d| {
            let elsewhere = Alias {
                dataset: 0x77,
                ..d.home
            };
            let mut edits = pair(&elsewhere);
            edits.push((d.home.reverse_key().to_vec(), None));
            (edits, vec![])
        },
        &[HOME],
        Ok(&[NamespaceFinding::AliasDangling { fixed: HOME }]),
    ),
    (
        "the target and the folder above the other are fenced",
        |d| {
            (
                vec![(tombstone_key(&d.folder), Some(tombstone_value()))],
                vec![],
            )
        },
        &[HOME, PROBE],
        Ok(&[
            NamespaceFinding::AliasFenced { fixed: HOME },
            NamespaceFinding::AliasFenced { fixed: PROBE },
        ]),
    ),
    (
        "no child entry names the target",
        |d| (vec![], vec![(child_key(d.folder.id, b"probe"), None)]),
        &[PROBE],
        Ok(&[NamespaceFinding::AliasHidden { fixed: PROBE }]),
    ),
    (
        "no child entry names the folder above the target",
        |_| (vec![], vec![(child_key(A, b"home"), None)]),
        &[HOME, PROBE],
        Ok(&[
            NamespaceFinding::AliasHidden { fixed: HOME },
            NamespaceFinding::AliasHidden { fixed: PROBE },
        ]),
    ),
    (
        "the target is an unlinked file",
        |d| {
            let orphan = Orphan {
                dataset: A,
                object: d.file.id,
                epoch: d.file.epoch,
                kind: OrphanKind::Unlinked,
                session: SessionId::from_bytes([0; 16]),
                cursor: 0,
            };
            (
                vec![
                    (
                        unlinked_key(A, d.file.id).to_vec(),
                        Some(orphan.encode().to_vec()),
                    ),
                    (tombstone_key(&d.file), Some(tombstone_value())),
                ],
                vec![(child_key(d.folder.id, b"probe"), None)],
            )
        },
        &[PROBE],
        Ok(&[
            NamespaceFinding::AliasFenced { fixed: PROBE },
            NamespaceFinding::AliasHidden { fixed: PROBE },
        ]),
    ),
    (
        "a flag nobody defined",
        |d| {
            let mut value = d.home.encode_forward().to_vec();
            value[26] = 1;
            (
                vec![(alias_forward_key(HOME).to_vec(), Some(value))],
                vec![],
            )
        },
        &[HOME],
        Err(ObjectError::Unsupported),
    ),
    (
        "a record kind nobody defined",
        |_| (vec![(vec![SECURITY_ALIAS_TAG, 3], Some(vec![1]))], vec![]),
        // It says nothing of the aliases beside it, but no other ID can be called absent.
        &[HOME + 5],
        Err(ObjectError::Unsupported),
    ),
    (
        "a short record",
        |d| {
            let value = d.home.encode_forward()[..20].to_vec();
            (
                vec![(alias_forward_key(HOME).to_vec(), Some(value))],
                vec![],
            )
        },
        &[HOME],
        Err(ObjectError::Corrupt),
    ),
    (
        "a fixed ID in the object ID range",
        |d| {
            let mut key = alias_forward_key(HOME).to_vec();
            key[2] = 0x80;
            (vec![(key, Some(d.home.encode_forward().to_vec()))], vec![])
        },
        &[],
        Err(ObjectError::Corrupt),
    ),
];

fn is_alias_finding(finding: &NamespaceFinding) -> bool {
    matches!(
        finding,
        NamespaceFinding::AliasDangling { .. }
            | NamespaceFinding::AliasFenced { .. }
            | NamespaceFinding::AliasHidden { .. }
            | NamespaceFinding::AliasMismatch { .. }
            | NamespaceFinding::AliasAfterGeneration { .. }
    )
}

#[test]
fn every_kind_of_damage_is_reported_and_no_open_serves_it() {
    for (what, plant, damaged, scrubbed) in CASES {
        let mut damage = Damage::new();
        let (security, data) = plant(&damage);
        raw_commit(&mut damage.fs.volume, &security, &data).unwrap();
        for fixed in *damaged {
            assert_eq!(
                damage.fs.resolve(*fixed),
                AliasLookup::Damaged,
                "{what}: {fixed:#x}"
            );
        }
        for alias in [damage.home, damage.probe] {
            if !damaged.contains(&alias.fixed) {
                assert_eq!(
                    damage.fs.resolve(alias.fixed),
                    AliasLookup::Found(alias),
                    "{what}"
                );
            }
        }
        let report = check_volume_namespace(&mut damage.fs.volume)
            .map(|report| report.findings)
            .map(|mut findings| {
                findings.retain(is_alias_finding);
                findings
            });
        assert_eq!(report, scrubbed.map(<[_]>::to_vec), "{what}");
        // Every way to open a coordinator: failed closed, no boot epoch commit, nothing served.
        let generation = damage.fs.volume.generation();
        let device = damage.fs.volume.into_device();
        let mount = || Volume::mount(device.clone(), MountOptions::default()).unwrap();
        type Open = fn(Volume<Dev>) -> Result<Coord, OpenError<Dev>>;
        let opens: [(&str, Open); 2] = [
            ("start_boot", |v| {
                Coordinator::start_boot(v, Nfc, CoordinatorOptions::default())
            }),
            ("read_only", |v| Coordinator::read_only(v, Nfc)),
        ];
        for (how, open) in opens {
            let mut coord = open(mount()).unwrap();
            assert_closed(&mut coord, &std::format!("{what}, {how}"));
            assert_eq!(coord.volume().generation(), generation, "{what}, {how}");
        }
    }
}

/// The coordinator serves nobody: reads, lookups, admissions, inquiries and provisioning.
fn assert_closed(coord: &mut Coord, what: &str) {
    assert_eq!(coord.cleanup_error(), Some(ObjectError::Corrupt), "{what}");
    let writes = coord.volume().device().inner.write_count();
    assert_eq!(
        coord.read(|r| r.inspect(&scope(), A)).map(|_| ()),
        Err(ObjectError::Corrupt),
        "{what}"
    );
    for fixed in [HOME, HOME + 5] {
        assert_eq!(
            coord.resolve_alias(fixed),
            Err(ObjectError::Corrupt),
            "{what}"
        );
    }
    if coord.is_writable() {
        let session = SessionId::new(coord.boot_epoch(), 99);
        assert_eq!(coord.admit(session), Err(ObjectError::Corrupt), "{what}");
        assert_eq!(
            coord.inquire(session, 1),
            Err(ObjectError::Corrupt),
            "{what}"
        );
        assert_eq!(
            coord.create_aliased_dataset(HOME + 9, DatasetClass::User, 1),
            Err(ObjectError::Corrupt),
            "{what}"
        );
        // A housekeeping step that was waiting is refused.
        let idle = if coord.housekeeping_pending() {
            Err(ObjectError::Corrupt)
        } else {
            Ok(Vec::new())
        };
        assert_eq!(coord.run(), idle, "{what}");
    }
    assert_eq!(
        coord.volume().device().inner.write_count(),
        writes,
        "{what}"
    );
}

/// A same-boot restart, and the reopen after a poisoned commit, make the same pass.
#[test]
fn resume_and_reopen_check_the_aliases_again() {
    let (mut coord, alias) = served(VolumeFaults {
        skip_alias_check: true,
        ..VolumeFaults::default()
    });
    let epoch = coord.boot_epoch();
    // Sound: the restart serves.
    let (volume, _) = coord.into_parts();
    coord = Coordinator::resume(volume, Nfc, CoordinatorOptions::default(), epoch).unwrap();
    assert_eq!(coord.cleanup_error(), None);
    assert_eq!(coord.resolve_alias(HOME), Ok(AliasLookup::Found(alias)));
    let edit = [(alias.reverse_key().to_vec(), None)];
    raw_commit(coord.volume_mut(), &edit, &[]).unwrap();
    let (volume, _) = coord.into_parts();
    let volume = volume.reopen().unwrap();
    let mut coord = Coordinator::resume(volume, Nfc, CoordinatorOptions::default(), epoch).unwrap();
    assert_closed(&mut coord, "resume");
}

// ---------------------------------------------------------------------------------------
// Damage and read errors after a clean open.
// ---------------------------------------------------------------------------------------

/// A coordinator on a fresh volume whose first dataset is aliased by `HOME`.
fn served(faults: VolumeFaults) -> (Coord, Alias) {
    let volume = Volume::mount_with_faults(
        formatted(&DISK, ALL),
        MountOptions::default(),
        VolumeFaults {
            // No cache: a read error must reach the engine.
            cache_bytes: Some(0),
            ..faults
        },
    )
    .unwrap();
    let mut coord = Coordinator::start_boot(volume, Nfc, CoordinatorOptions::default()).unwrap();
    let alias = coord
        .create_aliased_dataset(HOME, DatasetClass::User, 1)
        .unwrap();
    assert_eq!(alias.object, A);
    (coord, alias)
}

fn submit(coord: &mut Coord, session: SessionId, sequence: u64, mutation: Mutation) {
    let Ok(Begun::Operation(operation)) = coord.begin(session, sequence, RequestTag(sequence))
    else {
        panic!("sequence {sequence} did not begin");
    };
    coord.stage(operation, mutation).unwrap();
    coord.commit(operation).unwrap();
}

fn create(name: &str) -> Mutation {
    Mutation::Create {
        scope: scope(),
        folder: A,
        name: name.as_bytes().to_vec(),
        kind: ObjectKind::File,
        expected_revision: None,
    }
}

#[test]
fn damage_found_by_a_lookup_closes_the_volume() {
    // The record of the ID asked for, and the forward record gone: never answered as absent.
    for reverse in [false, true] {
        let (mut coord, alias) = served(VolumeFaults {
            skip_alias_check: true,
            ..VolumeFaults::default()
        });
        assert_eq!(coord.resolve_alias(PROBE), Ok(AliasLookup::Absent));
        let key = if reverse {
            alias.reverse_key().to_vec()
        } else {
            alias_forward_key(HOME).to_vec()
        };
        raw_commit(coord.volume_mut(), &[(key, None)], &[]).unwrap();
        // Another session's request waits, and one has begun.
        let queued = SessionId::new(1, 1);
        let begun = SessionId::new(1, 2);
        coord.admit(queued).unwrap();
        coord.admit(begun).unwrap();
        submit(&mut coord, queued, 1, create("queued"));
        coord.begin(begun, 1, RequestTag(1)).unwrap();
        let generation = coord.volume().generation();
        assert_eq!(coord.resolve_alias(HOME), Ok(AliasLookup::Damaged));
        let refused = coord.run().unwrap();
        assert_eq!(
            refused
                .iter()
                .map(|done| (done.session, done.disposition.clone()))
                .collect::<Vec<_>>(),
            [queued, begun].map(|s| (s, Disposition::Refused(ObjectError::Corrupt)))
        );
        assert_closed(&mut coord, "after the lookup");
        assert_eq!(coord.volume().generation(), generation);
    }
}

/// However a client read came to look an alias up, damage it finds closes the volume, whatever
/// the read then answered.
#[test]
fn damage_found_inside_a_read_closes_the_volume() {
    let (mut coord, alias) = served(VolumeFaults {
        skip_alias_check: true,
        ..VolumeFaults::default()
    });
    raw_commit(
        coord.volume_mut(),
        &[(alias.reverse_key().to_vec(), None)],
        &[],
    )
    .unwrap();
    let session = SessionId::new(1, 1);
    coord.admit(session).unwrap();
    assert_eq!(
        coord.read_as(session, |r| {
            r.resolve_alias(HOME);
            Ok(())
        }),
        Err(ObjectError::Corrupt)
    );
    assert_closed(&mut coord, "after the read");
}

/// A request that would remove a target whose pair is damaged: refused, unrecorded, and the
/// volume closes.
#[test]
fn damage_found_by_a_request_closes_the_volume() {
    let (mut coord, _) = served(VolumeFaults {
        skip_alias_check: true,
        ..VolumeFaults::default()
    });
    let session = SessionId::new(1, 1);
    coord.admit(session).unwrap();
    submit(&mut coord, session, 1, create("file"));
    assert_eq!(coord.run().unwrap().len(), 1);
    let file = coord.read(|r| r.lookup(&scope(), A, b"file")).unwrap();
    // A reverse record with no forward one.
    let half = Alias {
        fixed: PROBE,
        dataset: A,
        object: file.id,
        epoch: file.epoch,
        kind: ObjectKind::File,
        created: 1,
    };
    raw_commit(coord.volume_mut(), &pair(&half)[1..], &[]).unwrap();
    let generation = coord.volume().generation();
    let remove = Mutation::Remove {
        scope: scope(),
        folder: A,
        name: b"file".to_vec(),
        expected_revision: None,
    };
    submit(&mut coord, session, 2, remove);
    let done = coord.run().unwrap();
    assert_eq!(done.len(), 1);
    assert_eq!(
        done[0].disposition,
        Disposition::Refused(ObjectError::Corrupt)
    );
    assert_closed(&mut coord, "after the request");
    assert_eq!(coord.volume().generation(), generation);
}

/// A request that would remove a sound alias's target is an ordinary recorded refusal.
#[test]
fn a_request_to_remove_a_target_is_recorded_as_a_conflict() {
    let (mut coord, _) = served(VolumeFaults::default());
    let session = SessionId::new(1, 1);
    coord.admit(session).unwrap();
    submit(&mut coord, session, 1, create("file"));
    coord.run().unwrap();
    let file = coord.read(|r| r.lookup(&scope(), A, b"file")).unwrap();
    commit_objects(coord.volume_mut(), &Nfc, |w| {
        w.create_alias(PROBE, A, file.id, file.epoch)
    })
    .unwrap();
    let remove = Mutation::Remove {
        scope: scope(),
        folder: A,
        name: b"file".to_vec(),
        expected_revision: None,
    };
    submit(&mut coord, session, 2, remove);
    let done = coord.run().unwrap();
    let Disposition::Durable(outcome) = &done[0].disposition else {
        panic!("{done:?}");
    };
    assert_eq!(outcome.status, ObjectError::Conflict.status());
    assert_eq!(coord.cleanup_error(), None);
    assert!(matches!(
        coord.resolve_alias(PROBE),
        Ok(AliasLookup::Found(_))
    ));
}

/// Every read of a lookup failing in turn, for an ID that has an alias and one that has none: no
/// failed read is ever answered as found or absent, and each closes the volume.
#[test]
fn a_read_error_during_a_lookup_closes_the_volume() {
    for (fixed, clean_answer_is_found) in [(HOME, true), (PROBE, false)] {
        let mut failures = 0;
        for reads in 0.. {
            let (mut coord, alias) = served(VolumeFaults::default());
            let fail = coord.volume().device().fail_after.clone();
            fail.set(Some(reads));
            let answer = coord.resolve_alias(fixed);
            let failed = fail.get().is_none();
            fail.set(None);
            if answer != Ok(AliasLookup::Damaged) {
                // The lookup needed no more reads than succeeded.
                let clean = if clean_answer_is_found {
                    AliasLookup::Found(alias)
                } else {
                    AliasLookup::Absent
                };
                assert_eq!(answer, Ok(clean));
                assert_eq!(coord.cleanup_error(), None);
                break;
            }
            assert!(failed, "damaged after {reads} good reads, none failed");
            failures += 1;
            // The device works again; the volume stays closed until it is opened again.
            assert_closed(&mut coord, "after the read error");
            let epoch = coord.boot_epoch();
            let (volume, _) = coord.into_parts();
            let mut coord = Coordinator::resume(
                volume.reopen().unwrap(),
                Nfc,
                CoordinatorOptions::default(),
                epoch,
            )
            .unwrap();
            assert_eq!(coord.resolve_alias(HOME), Ok(AliasLookup::Found(alias)));
        }
        assert!(failures > 0, "no read of the lookup failed");
    }
}

/// The opening pass meeting a read error: refused or failed closed, never served.
#[test]
fn a_read_error_in_the_opening_pass_is_never_served() {
    let (coord, alias) = served(VolumeFaults::default());
    let device = coord.into_parts().0.into_device();
    let mut closed = 0;
    for reads in 0.. {
        let volume = Volume::mount_with_cache(device.clone(), MountOptions::default(), 0).unwrap();
        let generation = volume.generation();
        device.fail_after.set(Some(reads));
        let opened = Coordinator::start_boot(volume, Nfc, CoordinatorOptions::default());
        let failed = device.fail_after.get().is_none();
        device.fail_after.set(None);
        match opened {
            Err(_) => assert!(failed),
            Ok(mut coord) if coord.cleanup_error().is_some() => {
                assert_closed(&mut coord, "at open");
                assert_eq!(coord.volume().generation(), generation);
                closed += 1;
            }
            Ok(mut coord) => {
                assert!(!failed, "served after a failed read ({reads} good ones)");
                assert_eq!(coord.resolve_alias(HOME), Ok(AliasLookup::Found(alias)));
                break;
            }
        }
    }
    // Those that failed inside the alias pass.
    assert!(closed > 0);
}

/// Ending a session looks at no alias but the fence's own check, so a read that fails refuses the
/// end or poisons its commit, as without aliases, and does not close the volume.
#[test]
fn a_read_error_while_a_session_ends_does_not_close_the_volume() {
    let mut refused = 0;
    for reads in 0.. {
        let (mut coord, alias) = served(VolumeFaults::default());
        let session = SessionId::new(1, 1);
        coord.admit(session).unwrap();
        let temporary = Mutation::CreateTemporary {
            scope: scope(),
            folder: A,
        };
        submit(&mut coord, session, 1, temporary);
        coord.run().unwrap();
        let fail = coord.volume().device().fail_after.clone();
        fail.set(Some(reads));
        let ended = coord.end_session(session);
        let failed = fail.get().is_none();
        fail.set(None);
        assert_eq!(coord.cleanup_error(), None, "after {reads} good reads");
        if ended.is_ok() && !failed {
            break;
        }
        if !coord.is_poisoned() {
            refused += 1;
            assert_eq!(coord.end_session(session), Ok(()));
            assert_eq!(coord.resolve_alias(HOME), Ok(AliasLookup::Found(alias)));
        }
    }
    assert!(refused > 0);
}

/// Damage at the fence: a reverse record that names a temporary closes the volume.
#[test]
fn an_alias_of_a_temporary_closes_the_volume_when_its_session_ends() {
    let (mut coord, _) = served(VolumeFaults {
        skip_alias_check: true,
        ..VolumeFaults::default()
    });
    let session = SessionId::new(1, 1);
    coord.admit(session).unwrap();
    let temporary = Mutation::CreateTemporary {
        scope: scope(),
        folder: A,
    };
    submit(&mut coord, session, 1, temporary);
    coord.run().unwrap();
    let orphan = check_orphan_records(coord.volume_mut()).unwrap()[0];
    let half = Alias {
        fixed: PROBE,
        dataset: A,
        object: orphan.object,
        epoch: orphan.epoch,
        kind: ObjectKind::File,
        created: 1,
    };
    raw_commit(coord.volume_mut(), &pair(&half)[1..], &[]).unwrap();
    assert_eq!(coord.end_session(session), Err(ObjectError::Corrupt));
    assert_closed(&mut coord, "after the session's end");
}

/// The pages from the root of the current security tree to the leaf for `key`.
fn security_path(coord: &mut Coord, key: &[u8]) -> Vec<u64> {
    let security = coord.volume().security().unwrap();
    let mut pages = coord.volume_mut().reader().unwrap();
    security.path(&mut pages, key).unwrap()
}

/// A served volume where `session` holds a temporary in dataset A and a second dataset has
/// `files` aliased files; with the temporary, and the page of the alias leaf its fence reads.
fn with_temporary(session: SessionId, files: u64) -> (Coord, Orphan, u64) {
    let (mut coord, _) = served(VolumeFaults::default());
    let other = coord
        .create_aliased_dataset(PROBE, DatasetClass::User, 1)
        .unwrap();
    for batch in 0..files / 20 {
        commit_objects(coord.volume_mut(), &Nfc, |w| {
            for n in batch * 20..(batch + 1) * 20 {
                let name = std::format!("f{n:03}");
                let file = w.create(
                    &Scope::dataset(other.dataset),
                    other.dataset,
                    name.as_bytes(),
                    ObjectKind::File,
                    None,
                )?;
                w.create_alias(0x10_0000 + n, other.dataset, file.id, file.epoch)?;
            }
            Ok(())
        })
        .unwrap();
    }
    coord.admit(session).unwrap();
    let temporary = Mutation::CreateTemporary {
        scope: scope(),
        folder: A,
    };
    submit(&mut coord, session, 1, temporary);
    coord.run().unwrap();
    let orphan = check_orphan_records(coord.volume_mut()).unwrap()[0];
    let reverse = alias_reverse_key(A, orphan.object, orphan.epoch);
    let leaf = *security_path(&mut coord, &reverse).last().unwrap();
    // Of what a session end or a cleanup batch reads, only the fence's check goes there.
    for key in [vec![0x01], vec![SECURITY_TOMBSTONE_TAG, 0xFF], orphan.key()] {
        assert!(!security_path(&mut coord, &key).contains(&leaf));
    }
    (coord, orphan, leaf)
}

/// A corrupt alias leaf, met by the fence of a session's end or of the next boot's cleanup:
/// corruption never passes, so the volume closes at the first try, even if only that one read
/// returned it.
#[test]
fn a_corrupt_alias_leaf_met_by_a_fence_closes_the_volume() {
    let session = SessionId::new(1, 1);
    for cleanup in [false, true] {
        for once in [false, true] {
            let what = std::format!("cleanup {cleanup}, once {once}");
            let (mut coord, orphan, leaf) = with_temporary(session, 400);
            if cleanup {
                let volume = coord.into_parts().0.reopen().unwrap();
                coord =
                    Coordinator::start_boot(volume, Nfc, CoordinatorOptions::default()).unwrap();
            }
            assert_eq!(coord.cleanup_error(), None, "{what}");
            let mut device = coord.volume().device().clone();
            if once {
                device.flip_once.set(Some(leaf * SECTORS_PER_PAGE));
            } else {
                device.corrupt(leaf);
            }
            let generation = coord.volume().generation();
            if cleanup {
                assert_eq!(coord.run_once(), Ok(Vec::new()), "{what}");
            } else {
                assert_eq!(
                    coord.end_session(session),
                    Err(ObjectError::Corrupt),
                    "{what}"
                );
                assert_eq!(coord.take_released(), [], "{what}");
            }
            assert_eq!(
                device.flip_once.get(),
                None,
                "{what}: the leaf was not read"
            );
            assert_closed(&mut coord, &what);
            assert_eq!(coord.volume().generation(), generation, "{what}");
            assert_eq!(
                coord.end_session(session),
                Err(ObjectError::Corrupt),
                "{what}"
            );
            // Not fenced: the temporary is as it was.
            assert_eq!(check_orphan_records(coord.volume_mut()), Ok(vec![orphan]));
        }
    }
}

/// The same two fences: the alias records are what the coordinator says closed it, not the orphan
/// state both steps are about.
#[test]
fn a_fence_that_meets_a_corrupt_alias_leaf_names_the_aliases_as_the_cause() {
    let session = SessionId::new(1, 1);
    for cleanup in [false, true] {
        let (mut coord, _, leaf) = with_temporary(session, 400);
        if cleanup {
            let volume = coord.into_parts().0.reopen().unwrap();
            coord = Coordinator::start_boot(volume, Nfc, CoordinatorOptions::default()).unwrap();
        }
        assert!(!coord.aliases_damaged(), "cleanup {cleanup}");
        coord.volume().device().clone().corrupt(leaf);
        if cleanup {
            assert_eq!(coord.run_once(), Ok(Vec::new()));
        } else {
            assert_eq!(coord.end_session(session), Err(ObjectError::Corrupt));
        }
        assert_eq!(coord.cleanup_error(), Some(ObjectError::Corrupt));
        assert!(coord.aliases_damaged(), "cleanup {cleanup}");
    }
}

/// What a coordinator does that is not a lookup, on a volume whose session 1 holds a temporary
/// and a recorded outcome.
type Step = (&'static str, fn(&mut Coord));

const STEPS: &[Step] = &[
    ("a client read", |coord| {
        assert!(coord.read(|r| r.inspect(&scope(), A)).is_err());
    }),
    ("an admission", |coord| {
        assert!(coord.admit(SessionId::new(1, 2)).is_err());
    }),
    ("an inquiry", |coord| {
        assert!(coord.inquire(SessionId::new(1, 1), 1).is_err());
    }),
    ("a request", |coord| {
        submit(coord, SessionId::new(1, 1), 2, create("file"));
        let done = coord.run().unwrap();
        assert_eq!(
            done[0].disposition,
            Disposition::Refused(ObjectError::Corrupt)
        );
    }),
    ("a session's end", |coord| {
        assert!(coord.end_session(SessionId::new(1, 1)).is_err());
    }),
    ("provisioning", |coord| {
        assert!(coord
            .create_aliased_dataset(HOME + 1, DatasetClass::User, 1)
            .is_err());
    }),
];

/// Every other step of a coordinator, where the alias records share their leaf with the records
/// it needs: corruption closes the volume at the first try, a device error that passes does not.
#[test]
fn corruption_that_reaches_the_aliases_closes_the_volume_whatever_meets_it() {
    let session = SessionId::new(1, 1);
    let start = || {
        let (mut coord, _) = served(VolumeFaults::default());
        coord.admit(session).unwrap();
        let temporary = Mutation::CreateTemporary {
            scope: scope(),
            folder: A,
        };
        submit(&mut coord, session, 1, temporary);
        coord.run().unwrap();
        let path = security_path(&mut coord, &alias_forward_key(HOME));
        assert_eq!(path.len(), 1, "one leaf");
        (coord, path[0])
    };
    for (what, step) in STEPS {
        let (mut coord, leaf) = start();
        coord.volume().device().clone().corrupt(leaf);
        step(&mut coord);
        assert_closed(&mut coord, what);
    }
    // Housekeeping: the removal of an ended session's record, then of what it left.
    for ended in [false, true] {
        let (mut coord, _) = start();
        coord.end_session(session).unwrap();
        if ended {
            coord.run_once().unwrap();
            assert_eq!(coord.take_released(), [session]);
        }
        assert!(coord.housekeeping_pending());
        let leaf = security_path(&mut coord, &alias_forward_key(HOME))[0];
        let generation = coord.volume().generation();
        coord.volume().device().clone().corrupt(leaf);
        assert_eq!(coord.run_once(), Ok(Vec::new()));
        assert_closed(&mut coord, "housekeeping");
        assert_eq!(coord.volume().generation(), generation);
    }
    // The records an earlier boot left, which are read from the volume to be removed; with no
    // temporary, no cleanup waits beside them.
    let (mut coord, _) = served(VolumeFaults::default());
    coord.admit(session).unwrap();
    submit(&mut coord, session, 1, create("file"));
    coord.run().unwrap();
    for _ in 0..2 {
        let volume = coord.into_parts().0.reopen().unwrap();
        coord = Coordinator::start_boot(volume, Nfc, CoordinatorOptions::default()).unwrap();
    }
    assert!(coord.retiring() > 0 && !coord.orphans_waiting());
    let leaf = security_path(&mut coord, &alias_forward_key(HOME))[0];
    coord.volume().device().clone().corrupt(leaf);
    assert_eq!(coord.run_once(), Ok(Vec::new()));
    assert_closed(&mut coord, "the backlog");
    // One read fails, or every one for a while: refused, and good again once the device is.
    let (mut coord, _) = start();
    let device = coord.volume().device().clone();
    for passing in [
        |coord: &mut Coord| coord.read(|r| r.inspect(&scope(), A)).map(|_| ()),
        |coord: &mut Coord| coord.admit(SessionId::new(1, 2)).map(|_| ()),
        |coord: &mut Coord| {
            coord
                .create_aliased_dataset(HOME + 1, DatasetClass::User, 1)
                .map(|_| ())
        },
        |coord: &mut Coord| coord.end_session(SessionId::new(1, 1)),
    ] {
        device.fail_after.set(Some(0));
        assert_eq!(passing(&mut coord), Err(ObjectError::Corrupt));
        assert_eq!(device.fail_after.get(), None);
        device.down.set(true);
        assert_eq!(passing(&mut coord), Err(ObjectError::Corrupt));
        device.down.set(false);
        assert_eq!(coord.cleanup_error(), None);
        assert_eq!(passing(&mut coord), Ok(()));
    }
}

/// Damage met inside a request's operation that looks at no alias: the last alias records share
/// their leaf with the session's temporaries. Unrecorded, though the outcome record's own leaf is
/// sound.
#[test]
fn corruption_met_by_an_operation_closes_the_volume() {
    let session = SessionId::new(1, 1);
    let (mut coord, orphan, _) = with_temporary(session, 400);
    let shared = *security_path(&mut coord, &orphan.key()).last().unwrap();
    let last = alias_reverse_key(u64::MAX, u64::MAX, u64::MAX);
    assert_eq!(security_path(&mut coord, &last).last(), Some(&shared));
    let first = security_path(&mut coord, &[SECURITY_ALIAS_TAG]);
    assert!(!first.contains(&shared));
    coord.volume().device().clone().corrupt(shared);
    let generation = coord.volume().generation();
    let another = Mutation::CreateTemporary {
        scope: scope(),
        folder: A,
    };
    submit(&mut coord, session, 2, another);
    let done = coord.run().unwrap();
    assert_eq!(
        done[0].disposition,
        Disposition::Refused(ObjectError::Corrupt)
    );
    assert_closed(&mut coord, "after the request");
    assert_eq!(coord.volume().generation(), generation);
}

/// Damage that only a commit's last steps meet, after its operations have run: a node above the
/// alias and outcome records. The cleanup batch takes no path through it, so there it is the
/// commit's own check of the aliases that does.
#[test]
fn corruption_met_late_in_a_commit_closes_the_volume() {
    for what in ["cleanup", "retirement", "request"] {
        let (mut coord, _) = served(VolumeFaults::default());
        let client = SessionId::new(1, 1);
        let holder = SessionId::new(1, 2);
        coord.admit(client).unwrap();
        coord.admit(holder).unwrap();
        // The temporary comes from no request, so its session has no record to remove.
        let (temporary, _) = commit_objects(coord.volume_mut(), &Nfc, |w| {
            w.set_session_for_test(Some(holder));
            w.create_temporary(&scope(), A)
        })
        .unwrap();
        // Long keys on both sides of the range, so its leaves get an internal node of their own.
        for tag in [SECURITY_TOMBSTONE_TAG, 0x07] {
            for n in 0..60u8 {
                let mut key = vec![0xFF; MAX_KEY_BYTES];
                key[0] = tag;
                key[MAX_KEY_BYTES - 1] = n;
                let edit = [(key, Some(vec![n; MAX_VALUE_BYTES]))];
                raw_commit(coord.volume_mut(), &edit, &[]).unwrap();
            }
        }
        commit_objects(coord.volume_mut(), &Nfc, |w| {
            for n in 0..60u64 {
                let name = std::format!("f{n:03}");
                let file = w.create(&scope(), A, name.as_bytes(), ObjectKind::File, None)?;
                w.create_alias(0x10_0000 + n, A, file.id, file.epoch)?;
            }
            Ok(())
        })
        .unwrap();
        submit(&mut coord, client, 1, create("file"));
        coord.run().unwrap();
        match what {
            "cleanup" => coord.end_session(holder).unwrap(),
            "retirement" => coord.end_session(client).unwrap(),
            _ => submit(&mut coord, client, 2, create("again")),
        }
        let above = security_path(&mut coord, &alias_forward_key(HOME));
        let mut alone = above[1..above.len() - 1].to_vec();
        for key in [
            vec![0x01],
            tombstone_key(&temporary),
            unlinked_key(A, temporary.id).to_vec(),
        ] {
            let path = security_path(&mut coord, &key);
            alone.retain(|page| !path.contains(page));
        }
        let node = *alone.first().expect("a node above the aliases alone");
        coord.volume().device().clone().corrupt(node);
        let generation = coord.volume().generation();
        let done = coord.run_once().unwrap();
        assert!(
            done.iter()
                .all(|done| done.disposition == Disposition::Refused(ObjectError::Corrupt)),
            "{what}"
        );
        assert_eq!(done.len(), usize::from(what == "request"), "{what}");
        assert_closed(&mut coord, what);
        assert_eq!(coord.volume().generation(), generation, "{what}");
    }
}

/// Removing or replacing a target looks only at its reverse record. With that one lost, which no
/// commit allows, it is an ordinary success; the next lookup of the ID and the next open find the
/// forward record without its pair, or without its target, and close the volume.
#[test]
fn a_lost_reverse_record_is_found_by_the_next_lookup_or_open_not_by_a_removal() {
    for replace in [false, true] {
        for reopen in [false, true] {
            let what = std::format!("replace {replace}, reopen {reopen}");
            let (mut coord, home) = served(VolumeFaults {
                skip_alias_check: true,
                ..VolumeFaults::default()
            });
            let session = SessionId::new(1, 1);
            coord.admit(session).unwrap();
            submit(&mut coord, session, 1, create("file"));
            coord.run().unwrap();
            submit(&mut coord, session, 2, create("other"));
            coord.run().unwrap();
            let file = coord.read(|r| r.lookup(&scope(), A, b"file")).unwrap();
            let (alias, _) = commit_objects(coord.volume_mut(), &Nfc, |w| {
                w.create_alias(PROBE, A, file.id, file.epoch)
            })
            .unwrap();
            let lost = [(alias.reverse_key().to_vec(), None)];
            raw_commit(coord.volume_mut(), &lost, &[]).unwrap();
            let mutation = if replace {
                Mutation::Rename {
                    from: scope(),
                    from_parent: A,
                    from_name: b"other".to_vec(),
                    to: scope(),
                    to_parent: A,
                    to_name: b"file".to_vec(),
                    replace: true,
                    expected_revision: None,
                }
            } else {
                Mutation::Remove {
                    scope: scope(),
                    folder: A,
                    name: b"file".to_vec(),
                    expected_revision: None,
                }
            };
            submit(&mut coord, session, 3, mutation);
            let done = coord.run().unwrap();
            let Disposition::Durable(outcome) = &done[0].disposition else {
                panic!("{what}: {done:?}");
            };
            assert_eq!(outcome.status, STATUS_OK, "{what}");
            assert_eq!(coord.cleanup_error(), None, "{what}");
            assert_eq!(coord.resolve_alias(HOME), Ok(AliasLookup::Found(home)));
            // The scrub reports it.
            let findings = check_volume_namespace(coord.volume_mut()).unwrap().findings;
            assert!(findings.contains(&NamespaceFinding::AliasMismatch { fixed: PROBE }));
            assert!(findings.contains(&NamespaceFinding::AliasDangling { fixed: PROBE }));
            if reopen {
                let device = coord.into_parts().0.into_device();
                let volume = Volume::mount(device, MountOptions::default()).unwrap();
                coord =
                    Coordinator::start_boot(volume, Nfc, CoordinatorOptions::default()).unwrap();
            } else {
                assert_eq!(coord.resolve_alias(PROBE), Ok(AliasLookup::Damaged));
            }
            assert_closed(&mut coord, &what);
        }
    }
}

// ---------------------------------------------------------------------------------------
// (7): the provisioning call.
// ---------------------------------------------------------------------------------------

#[test]
fn an_aliased_dataset_is_one_commit_of_its_own_with_no_outcome_record() {
    let volume = Volume::mount(formatted(&DISK, ALL), MountOptions::default()).unwrap();
    let mut coord = Coordinator::start_boot(volume, Nfc, CoordinatorOptions::default()).unwrap();
    let generation = coord.volume().generation();
    let home = coord
        .create_aliased_dataset(HOME, DatasetClass::User, 7)
        .unwrap();
    assert_eq!(coord.volume().generation(), generation + 1);
    assert_eq!(home.created, generation + 1);
    assert_eq!((home.object, home.kind), (home.dataset, ObjectKind::Folder));
    assert_eq!(coord.sessions_counted(), 0);
    assert_eq!(check_outcome_records(coord.volume_mut()), Ok(0));
    let info = coord.read(|r| r.dataset(home.dataset)).unwrap();
    assert_eq!((info.class, info.owner), (DatasetClass::User, 7));
    // A queued request stays queued, and is no part of the commit.
    let session = SessionId::new(1, 1);
    coord.admit(session).unwrap();
    submit(&mut coord, session, 1, create("client"));
    let probe = coord
        .create_aliased_dataset(PROBE, DatasetClass::Scratch, 0)
        .unwrap();
    assert_eq!(coord.volume().generation(), generation + 2);
    assert_eq!(coord.queued(), 1);
    assert_eq!(check_outcome_records(coord.volume_mut()), Ok(0));
    let done = coord.run().unwrap();
    let Disposition::Durable(outcome) = &done[0].disposition else {
        panic!("{done:?}");
    };
    assert_eq!(
        (outcome.status, outcome.generation),
        (STATUS_OK, generation + 3)
    );
    // Again for an ID that has one: refused, no second dataset, nothing written.
    let datasets = check_volume_namespace(coord.volume_mut()).unwrap().datasets;
    assert_eq!(datasets, 2);
    let writes = coord.volume().device().inner.write_count();
    assert_eq!(
        coord.create_aliased_dataset(HOME, DatasetClass::User, 7),
        Err(ObjectError::Conflict)
    );
    assert_eq!(
        coord.create_aliased_dataset(A, DatasetClass::User, 7),
        Err(ObjectError::InvalidName)
    );
    assert_eq!(coord.volume().device().inner.write_count(), writes);
    assert_eq!(coord.volume().generation(), generation + 3);
    for alias in [home, probe] {
        assert_eq!(
            coord.resolve_alias(alias.fixed),
            Ok(AliasLookup::Found(alias))
        );
    }
    // A coordinator that cannot write, and a volume without the bit.
    let device = coord.into_parts().0.into_device();
    let volume = Volume::mount(device, MountOptions { read_only: true }).unwrap();
    let mut reader = Coordinator::read_only(volume, Nfc).unwrap();
    assert_eq!(
        reader.create_aliased_dataset(HOME + 1, DatasetClass::User, 7),
        Err(ObjectError::Unsupported)
    );
    assert_eq!(reader.resolve_alias(HOME), Ok(AliasLookup::Found(home)));
    let volume = Volume::mount(
        formatted(&DISK, INCOMPAT_OUTCOME_RECORDS),
        MountOptions::default(),
    )
    .unwrap();
    let mut old = Coordinator::start_boot(volume, Nfc, CoordinatorOptions::default()).unwrap();
    let generation = old.volume().generation();
    assert_eq!(
        old.create_aliased_dataset(HOME, DatasetClass::User, 7),
        Err(ObjectError::Unsupported)
    );
    assert_eq!(old.volume().generation(), generation);
    assert_eq!(old.resolve_alias(HOME), Ok(AliasLookup::Absent));
}

/// On a volume filled to what client commits must leave, the provisioning commit is refused like
/// theirs; the same operations with no reserve to keep would have fitted.
#[test]
fn provisioning_keeps_the_client_reserve() {
    let (mut coord, _) = served(VolumeFaults::default());
    let pages = coord.volume().allocator().page_count();
    assert!(abandonment_reserve(pages, MAX_TEMPORARIES) > 0);
    let chunk = vec![3u8; PAGE_SIZE];
    let mut at = 0u64;
    let file = commit_objects(coord.volume_mut(), &Nfc, |w| {
        w.create(&scope(), A, b"fill", ObjectKind::File, None)
    })
    .unwrap()
    .0;
    while client_commit_space(coord.volume().allocator(), MAX_TEMPORARIES).is_met() {
        commit_objects(coord.volume_mut(), &Nfc, |w| {
            for _ in 0..4 {
                w.write_at(
                    &scope(),
                    file.id,
                    file.epoch,
                    at * PAGE_SIZE as u64,
                    &chunk,
                    None,
                )?;
                at += 1;
            }
            Ok(())
        })
        .unwrap();
    }
    let generation = coord.volume().generation();
    assert_eq!(
        coord.create_aliased_dataset(PROBE, DatasetClass::Scratch, 0),
        Err(ObjectError::NoSpace)
    );
    assert_eq!(coord.volume().generation(), generation);
    assert_eq!(coord.cleanup_error(), None);
    assert_eq!(coord.resolve_alias(PROBE), Ok(AliasLookup::Absent));
    let (_, committed) = commit_objects(coord.volume_mut(), &Nfc, |w| {
        let root = w.create_dataset(DatasetClass::Scratch, 0)?;
        w.create_alias(PROBE, root.dataset, root.id, root.epoch)
    })
    .unwrap();
    assert!(matches!(committed, Committed::Published { .. }));
}

/// A target at the greatest depth resolves: the walk's bound is the tree's.
#[test]
fn a_target_at_the_deepest_level_resolves() {
    let mut fs = Fs::new();
    let mut parent = A;
    for level in 0..MAX_FOLDER_DEPTH {
        parent = fs
            .create(parent, &std::format!("d{level}"), ObjectKind::Folder)
            .id;
    }
    let deepest = fs.read(|r| r.inspect(&scope(), parent)).unwrap();
    let alias = fs.alias(HOME, &deepest);
    assert_eq!(fs.resolve(HOME), AliasLookup::Found(alias));
    fs.check();
}

// ---------------------------------------------------------------------------------------
// (7) and (11): crashes.
// ---------------------------------------------------------------------------------------

/// A crashed run: the aliases acknowledged, and the fixed ID being provisioned, if any.
struct Run {
    device: Dev,
    acked: Vec<Alias>,
    in_flight: Option<u64>,
    first_op: usize,
}

const FIXED: [u64; 3] = [HOME, PROBE, HOME + 0x100];

/// Provisions the three fixed IDs with client requests in between, one of them renaming inside
/// an aliased dataset, until the power goes.
fn provision(config: FaultConfig) -> Run {
    let device = formatted_with(&SMALL_DISK, ALL, config);
    let first_op = device.inner.log().len();
    let mut run = Run {
        device: device.clone(),
        acked: Vec::new(),
        in_flight: None,
        first_op,
    };
    let Ok(volume) = Volume::mount(device, MountOptions::default()) else {
        return run;
    };
    let Ok(mut coord) = Coordinator::start_boot(volume, Nfc, CoordinatorOptions::default()) else {
        return run;
    };
    let session = SessionId::new(1, 1);
    coord.admit(session).unwrap();
    for (sequence, fixed) in (1..).zip(FIXED) {
        run.in_flight = Some(fixed);
        match coord.create_aliased_dataset(fixed, DatasetClass::User, fixed) {
            Ok(alias) => run.acked.push(alias),
            Err(error) => {
                assert_eq!(error, ObjectError::UnknownOutcome);
                return run;
            }
        }
        run.in_flight = None;
        let mutation = if sequence == 2 {
            Mutation::Rename {
                from: scope(),
                from_parent: A,
                from_name: b"client1".to_vec(),
                to: scope(),
                to_parent: A,
                to_name: b"renamed".to_vec(),
                replace: false,
                expected_revision: None,
            }
        } else {
            create(&std::format!("client{sequence}"))
        };
        submit(&mut coord, session, sequence, mutation);
        if !matches!(coord.run().unwrap()[0].disposition, Disposition::Durable(_)) {
            return run;
        }
    }
    run
}

/// Mounts `image` as the next boot: every acknowledged alias reaches its first target, the one in
/// flight is there whole or not at all, and provisioning it then makes it once. Whether it was
/// there.
fn check_image(run: &Run, image: &[u8]) -> Result<bool, String> {
    let volume = Volume::mount(
        Dev::new(SMALL_DISK.device_from_image(image)),
        MountOptions::default(),
    )
    .map_err(|e| std::format!("mount refused: {:?}", e.error))?;
    let mut coord = Coordinator::start_boot(volume, Nfc, CoordinatorOptions::default())
        .map_err(|e| std::format!("not opened: {:?}", e.error))?;
    if let Some(error) = coord.cleanup_error() {
        return Err(std::format!("failed closed: {error:?}"));
    }
    let mut aliases = run.acked.clone();
    let mut landed = false;
    for fixed in FIXED {
        let found = coord.resolve_alias(fixed).unwrap();
        match run.acked.iter().find(|alias| alias.fixed == fixed) {
            Some(alias) if found != AliasLookup::Found(*alias) => {
                return Err(std::format!("acknowledged {alias:?} is now {found:?}"));
            }
            Some(_) => {}
            None => match found {
                AliasLookup::Found(alias) if run.in_flight == Some(fixed) => {
                    aliases.push(alias);
                    landed = true;
                }
                AliasLookup::Absent => {}
                other => return Err(std::format!("{fixed:#x} is {other:?}")),
            },
        }
    }
    let check = |coord: &mut Coord, aliases: usize| {
        let report =
            check_volume_namespace(coord.volume_mut()).map_err(|e| std::format!("{e:?}"))?;
        // Every dataset here was made with its alias, so neither exists without the other.
        if !report.is_clean() || report.datasets != aliases as u64 {
            return Err(std::format!("{aliases} aliases, {report:?}"));
        }
        check_scrub(coord.volume_mut())
    };
    check(&mut coord, aliases.len())?;
    // The next boot provisions what is missing, and only that.
    for fixed in FIXED {
        let had = aliases.iter().any(|alias| alias.fixed == fixed);
        match coord.create_aliased_dataset(fixed, DatasetClass::User, fixed) {
            Ok(alias) if !had => aliases.push(alias),
            Err(ObjectError::Conflict) if had => {}
            other => return Err(std::format!("provisioning {fixed:#x} again: {other:?}")),
        }
    }
    let volume = coord
        .into_parts()
        .0
        .reopen()
        .map_err(|e| std::format!("{:?}", e.error))?;
    let mut coord = Coordinator::start_boot(volume, Nfc, CoordinatorOptions::default())
        .map_err(|e| std::format!("{:?}", e.error))?;
    for alias in &aliases {
        if coord.resolve_alias(alias.fixed) != Ok(AliasLookup::Found(*alias)) {
            return Err(std::format!("{alias:?} was lost"));
        }
    }
    check(&mut coord, FIXED.len())?;
    Ok(landed)
}

#[test]
fn a_crash_leaves_a_dataset_with_its_alias_or_neither_and_loses_no_acknowledged_one() {
    let started = std::time::Instant::now();
    let clean = provision(FaultConfig::default());
    assert_eq!(clean.acked.len(), FIXED.len());
    let mut rng = Rng(0x706_0000);
    let (mut points, mut cases, mut landed, mut absent) = (0, 0, 0, 0);
    for at in clean.first_op..=clean.device.inner.log().len() {
        let crashed = provision(FaultConfig {
            power_loss: Some(PowerLoss {
                at: OpRef::Op(at),
                completes: false,
            }),
            ..FaultConfig::default()
        });
        points += 1;
        let pending = crashed.device.inner.pending().len();
        let mut plans: Vec<Vec<CrashStep>> =
            vec![Vec::new(), (0..pending).map(CrashStep::Persist).collect()];
        plans.extend(sampled_plans(pending, 2, &mut rng));
        for plan in plans {
            cases += 1;
            let image = crashed.device.inner.crash_image(&plan);
            let there = check_image(&crashed, &image)
                .unwrap_or_else(|e| panic!("crash at operation {at}, plan {plan:?}: {e}"));
            if crashed.in_flight.is_some() {
                if there {
                    landed += 1;
                } else {
                    absent += 1;
                }
            }
        }
    }
    eprintln!(
        "{points} crash points, {cases} cases; inside a provisioning commit: {landed} with the \
         alias, {absent} without; {:.2?}",
        started.elapsed()
    );
    assert!(points > 50, "{points} crash points");
    assert!(landed > 0 && absent > 0);
}
