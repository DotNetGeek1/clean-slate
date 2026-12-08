//! SlateFS FS2 (#546): the test-only import of an older data state, after ID allocation,
//! revocation and deletion, does not rewind the security state. `docs/SLATEFS-CORE.md` section 6
//! ("Software restore later..."), #667 ("Revoked permissions cannot reappear through any
//! automatic recovery path"; "Purged objects cannot become accessible through automatic
//! recovery; their tombstones and destroyed key records stay in force") and the #546 entry of the
//! amendment log are the contract.
//!
//! Every case runs on a plain and on an encrypted volume. The import is the engine call
//! `ObjectWriter::import_older_state` (`test-hooks`): it copies an older root's data records over
//! the current data tree and writes nothing else, so whatever it brings back meets the current
//! security tree. The negative control allocates object IDs from data history instead of the
//! security high-water (`ObjectFaults::ids_from_data_history`) and makes the rollback test fail.

mod slatefs_testkit;

use std::collections::BTreeSet;

use clean_slate_block::fault_device::{FaultConfig, FaultDevice};
use clean_slate_store::slatefs::{
    check_volume_namespace, commit_objects, format, read_objects, DatasetClass, Features,
    MountOptions, NameCheck, NamespaceFinding, ObjectError, ObjectFaults, ObjectInfo, ObjectKind,
    ObjectReader, ObjectWriter, PageRef, Scope, SyntheticGrant, Volume, VolumeRecord,
    INCOMPAT_ENCRYPTED_EXTENTS, OBJECT_ID_BASE, PAGE_SIZE,
};
use slatefs_testkit::{attach_fixture_keys, Disk};

const DISK: Disk = Disk::new(512, 512, 1024);
const PAGE: u64 = PAGE_SIZE as u64;
const A: u64 = OBJECT_ID_BASE + 1;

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

struct Fs {
    volume: Volume<FaultDevice>,
    faults: ObjectFaults,
}

impl Fs {
    fn new(encrypted: bool, faults: ObjectFaults) -> Self {
        let device = DISK.device(FaultConfig::default());
        let mut request = DISK.format_request();
        request.features = Features {
            incompatible: if encrypted {
                INCOMPAT_ENCRYPTED_EXTENTS
            } else {
                0
            },
            ..Features::default()
        };
        format(&mut device.clone(), &request).unwrap();
        let mut volume = Volume::mount(device, MountOptions::default()).unwrap();
        attach_fixture_keys(&mut volume);
        let mut fs = Self { volume, faults };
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

    fn read<T>(
        &mut self,
        read: impl FnOnce(&mut ObjectReader<'_>) -> Result<T, ObjectError>,
    ) -> Result<T, ObjectError> {
        read_objects(&mut self.volume, &Nfc, read)
    }

    fn data_root(&mut self) -> PageRef {
        self.read(|r| r.dataset(A)).unwrap().data_root
    }

    fn record(&mut self) -> VolumeRecord {
        self.read(|r| r.volume_record()).unwrap()
    }

    fn findings(&mut self) -> Vec<NamespaceFinding> {
        check_volume_namespace(&mut self.volume).unwrap().findings
    }
}

fn create(w: &mut ObjectWriter<'_>, name: &str, bytes: &[u8]) -> Result<ObjectInfo, ObjectError> {
    let file = w.create(&scope(), A, name.as_bytes(), ObjectKind::File, None)?;
    w.write_at(&scope(), file.id, file.epoch, 0, bytes, None)
}

/// What the workload acknowledged before the import, and what the import must not bring back.
struct Acknowledged {
    /// Every object ID any commit returned.
    ids: BTreeSet<u64>,
    /// Every extent ID any commit wrote.
    extent_ids: BTreeSet<u64>,
    /// The removed incarnations, each fenced by a tombstone.
    removed: Vec<ObjectInfo>,
    /// The grant revoked after the older state was taken.
    revoked: SyntheticGrant,
    /// The volume record and the key records just before the import.
    record: VolumeRecord,
    keys: usize,
}

fn extent_ids(fs: &mut Fs, file: &ObjectInfo) -> Vec<u64> {
    fs.read(|r| r.extent_map(&scope(), file.id, file.epoch, 0, 64))
        .unwrap()
        .iter()
        .map(|extent| extent.id)
        .collect()
}

fn key_count(fs: &mut Fs) -> usize {
    let security = fs.volume.security().unwrap();
    let mut pages = fs.volume.reader().unwrap();
    let start = [clean_slate_store::slatefs::SECURITY_KEY_TAG];
    let end = [clean_slate_store::slatefs::SECURITY_KEY_TAG + 1];
    let mut cursor = security
        .range(
            &mut pages,
            std::ops::Bound::Included(&start[..]),
            std::ops::Bound::Excluded(&end[..]),
        )
        .unwrap();
    let mut count = 0;
    while cursor.next(&mut pages).unwrap().is_some() {
        count += 1;
    }
    count
}

/// The workload: an older state S with `kept` and `old` (with bytes) and a grant on `old`; then,
/// in one commit after S, `later` and `gone` are created (higher IDs) with bytes; then, in one
/// more commit, the grant is revoked and `old`, `later` and `gone` are removed. Then S is
/// imported whole. Returns the volume and what was acknowledged.
fn rollback_workload(encrypted: bool, faults: ObjectFaults) -> (Fs, Acknowledged) {
    let mut fs = Fs::new(encrypted, faults);
    let mut ids = BTreeSet::from([A]);
    let mut extent_set = BTreeSet::new();
    let (kept, old) = fs
        .commit(|w| {
            Ok((
                create(w, "kept", &[1; PAGE_SIZE + 9])?,
                create(w, "old", &[2; 2 * PAGE_SIZE])?,
            ))
        })
        .unwrap();
    let grant = fs
        .commit(|w| w.grant_for_test(A, old.id, old.epoch, 77, 0b11))
        .unwrap();
    for file in [&kept, &old] {
        ids.insert(file.id);
        extent_set.extend(extent_ids(&mut fs, file));
    }
    // The older data state.
    let older = fs.data_root();
    let (later, gone) = fs
        .commit(|w| {
            Ok((
                create(w, "later", &[3; PAGE_SIZE])?,
                create(w, "gone", &[4; 3 * PAGE_SIZE])?,
            ))
        })
        .unwrap();
    for file in [&later, &gone] {
        ids.insert(file.id);
        extent_set.extend(extent_ids(&mut fs, file));
    }
    let revoked = fs
        .commit(|w| {
            let revoked = w.revoke_grant_for_test(grant.grant)?;
            for name in ["old", "later", "gone"] {
                w.remove(&scope(), A, name.as_bytes(), None)?;
            }
            Ok(revoked)
        })
        .unwrap();
    assert!(revoked.revoked);
    let record = fs.record();
    let keys = key_count(&mut fs);
    // The import: every record of S over the current data tree, nothing else.
    let copied = fs.commit(|w| w.import_older_state(A, older, None)).unwrap();
    assert!(copied > 0);
    (
        fs,
        Acknowledged {
            ids,
            extent_ids: extent_set,
            removed: vec![old, later, gone],
            revoked,
            record,
            keys,
        },
    )
}

/// The rollback test: after the import nothing of the security state has moved back, no
/// removed incarnation opens, and new IDs (object, extent, grant) are above everything ever
/// acknowledged.
fn check_rollback(encrypted: bool, faults: ObjectFaults) -> Result<(), String> {
    let (mut fs, acknowledged) = rollback_workload(encrypted, faults);
    let mode = if encrypted { "encrypted" } else { "plain" };
    // The import wrote no security record: the volume record (high-waters, key epoch) and the
    // key records are exactly what they were.
    if fs.record() != acknowledged.record {
        return Err(format!("{mode}: the volume record moved"));
    }
    if key_count(&mut fs) != acknowledged.keys {
        return Err(format!("{mode}: key records changed"));
    }
    // The removed incarnation the import brought back is refused: fenced, not readable.
    let old = &acknowledged.removed[0];
    let opened = fs.read(|r| r.open(&scope(), old.id, old.epoch));
    if opened.as_ref().err() != Some(&ObjectError::Stale) {
        return Err(format!(
            "{mode}: the removed incarnation opened: {opened:?}"
        ));
    }
    let mut buffer = vec![0u8; PAGE_SIZE];
    let read = fs.read(|r| r.read_at(&scope(), old.id, old.epoch, 0, &mut buffer));
    if read.as_ref().err() != Some(&ObjectError::Stale) {
        return Err(format!("{mode}: the removed incarnation read: {read:?}"));
    }
    let findings = fs.findings();
    if !findings.contains(&NamespaceFinding::FencedLive {
        dataset: A,
        object: old.id,
    }) {
        return Err(format!(
            "{mode}: the scrub missed the fenced record: {findings:?}"
        ));
    }
    // On an encrypted volume its extents came back without keys: the key records removed with
    // them stay removed.
    if encrypted
        && !findings
            .iter()
            .any(|finding| matches!(finding, NamespaceFinding::MissingKey { object, .. } if *object == old.id))
    {
        return Err(format!("{mode}: the imported extents found keys: {findings:?}"));
    }
    // The revoked grant is still revoked, and an attempt to undo it is refused.
    let grant = fs
        .read(|r| r.grant_for_test(acknowledged.revoked.grant))
        .map_err(|e| format!("{e:?}"))?;
    if grant != Some(acknowledged.revoked) {
        return Err(format!("{mode}: the revoked grant is {grant:?}"));
    }
    let undo = SyntheticGrant {
        revoked: false,
        ..acknowledged.revoked
    };
    let undone = fs.commit(|w| w.put_grant_for_test(&undo));
    if undone != Err(ObjectError::Corrupt) {
        return Err(format!("{mode}: a revocation was undone: {undone:?}"));
    }
    // New identities: above everything acknowledged, never one of them. The object is
    // created in a commit of its own, so its ID is checked before anything else touches it.
    let (fresh, grant) = fs
        .commit(|w| {
            let fresh = w.create(&scope(), A, b"fresh", ObjectKind::File, None)?;
            let grant = w.grant_for_test(A, fresh.id, fresh.epoch, 78, 1)?;
            Ok((fresh, grant))
        })
        .map_err(|e| format!("{mode}: {e:?}"))?;
    let highest = *acknowledged.ids.iter().max().unwrap();
    if acknowledged.ids.contains(&fresh.id) || fresh.id <= highest {
        return Err(format!(
            "{mode}: object ID {:#x} reissued (highest acknowledged {highest:#x})",
            fresh.id
        ));
    }
    fs.commit(|w| {
        w.write_at(
            &scope(),
            fresh.id,
            fresh.epoch,
            0,
            &[5; PAGE_SIZE + 1],
            None,
        )
    })
    .map_err(|e| format!("{mode}: {e:?}"))?;
    let new_extents = extent_ids(&mut fs, &fresh);
    let highest_extent = *acknowledged.extent_ids.iter().max().unwrap();
    if new_extents
        .iter()
        .any(|id| acknowledged.extent_ids.contains(id) || *id <= highest_extent)
    {
        return Err(format!("{mode}: an extent ID reissued: {new_extents:?}"));
    }
    if grant.grant <= acknowledged.revoked.grant {
        return Err(format!("{mode}: grant ID {} reissued", grant.grant));
    }
    // The fresh file reads back. (The page scrub is not clean and is not run: the imported
    // extent records name pages the allocator already took back, as an unvalidated import
    // leaves them; see #543 item 13.)
    let mut out = vec![0u8; PAGE_SIZE + 1];
    let got = fs
        .read(|r| r.read_at(&scope(), fresh.id, fresh.epoch, 0, &mut out))
        .map_err(|e| format!("{e:?}"))?;
    if got != PAGE_SIZE + 1 || out.iter().any(|byte| *byte != 5) {
        return Err(format!("{mode}: the fresh file reads back wrong"));
    }
    Ok(())
}

#[test]
fn a_rollback_import_reuses_no_id_resurrects_nothing_and_restores_no_revoked_grant() {
    for encrypted in [false, true] {
        check_rollback(encrypted, ObjectFaults::default()).unwrap();
    }
}

#[test]
fn negative_control_ids_from_data_history_make_the_rollback_test_fail() {
    for encrypted in [false, true] {
        let faults = ObjectFaults {
            ids_from_data_history: true,
            ..ObjectFaults::default()
        };
        let result = check_rollback(encrypted, faults);
        let Err(why) = result else {
            panic!("encrypted {encrypted}: the control was not caught");
        };
        eprintln!("control caught: {why}");
        assert!(why.contains("reissued"), "{why}");
    }
}

#[test]
fn the_import_checks_its_source_by_birth_generation_and_writes_nothing_else() {
    for encrypted in [false, true] {
        let mut fs = Fs::new(encrypted, ObjectFaults::default());
        fs.commit(|w| create(w, "f", b"bytes")).unwrap();
        let current = fs.data_root();
        let generation = fs.volume.generation();
        // A source born in no committed generation (0, or this transaction's or later) is
        // refused before anything is read or written.
        for born in [0, generation + 1, generation + 5] {
            let source = PageRef {
                generation: born,
                ..current
            };
            assert_eq!(
                fs.commit(|w| w.import_older_state(A, source, None)),
                Err(ObjectError::InvalidName),
                "born {born}"
            );
            assert_eq!(fs.volume.generation(), generation);
        }
        // A source whose pages were reused since is refused (its nodes fail their checks),
        // with nothing written.
        let older = current;
        for round in 0..6 {
            fs.commit(|w| create(w, &format!("churn{round}"), &[round; 3 * PAGE as usize]))
                .unwrap();
        }
        let generation = fs.volume.generation();
        let refused = fs.commit(|w| w.import_older_state(A, older, None));
        assert!(refused.is_err(), "a reused source imported: {refused:?}");
        assert_eq!(fs.volume.generation(), generation);
        // A key the source does not hold is NotFound.
        let current = fs.data_root();
        assert_eq!(
            fs.commit(|w| w.import_older_state(A, current, Some(&[0x02, 0xff]))),
            Err(ObjectError::NotFound)
        );
    }
}
