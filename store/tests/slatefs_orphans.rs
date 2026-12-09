// SlateFS FS2 (#545): orphan records (security tag 0x08), large unlinks reclaimed in batches,
// `create_temporary` and `link`, and mount-time and session-end cleanup of temporaries.
// `docs/SLATEFS-CORE.md` section 4 (the two paragraphs on orphans and `create-temporary`) is
// the contract; #667's share for orphans is that cleanup never makes a fenced incarnation
// reachable and never drops its tombstone.
//
// The acceptance list of the issue, each with a negative control where one is practical: a
// crash at any point before `link` leaves no visible file and the orphan is reclaimed on the
// next mount; a crash during batch cleanup resumes from the cursor (a cursor that runs ahead
// of the work fails it); a stale handle to an unlinked file is refused (cleanup that drops the
// tombstone fails it); an unlink without its orphan record is never reclaimed and the scrub
// says so. The crash cases of the final `link` transaction are in `slatefs_crash_matrix.rs`.
//
// Plain and encrypted (#546): `slatefs_orphans_encrypted.rs` `include!`s this file and runs
// every test on encrypted volumes, feature bit 0 added to the features each test formats with
// (`slatefs_testkit`'s encrypted mode; hence `//`, not `//!`, above). Key removal only after the
// fence is asserted in `slatefs_encryption.rs`.

mod slatefs_testkit;

use clean_slate_block::fault_device::{
    sampled_plans, CrashStep, FaultConfig, FaultDevice, OpRef, PowerLoss, SplitMix64 as Rng,
};
use clean_slate_block::BlockDevice;
use clean_slate_store::slatefs::RequestTag;
use clean_slate_store::slatefs::{
    check_orphan_records, check_volume_namespace, commit_objects, crc32c, decode_orphan_record,
    encode_extent, extent_key, format, read_objects, reclaim_orphans, temporary_key, unlinked_key,
    BTree, Begun, Committed, Completion, Coordinator, CoordinatorFaults, CoordinatorOptions,
    DatasetClass, Disposition, Extent, Features, MountOptions, Mutation, NameCheck,
    NamespaceFinding, ObjectError, ObjectFaults, ObjectInfo, ObjectKind, ObjectReader,
    ObjectWriter, Orphan, OrphanKind, PageRef, PageStore, Rename, ResultObject, Scope, SessionId,
    SlateError, TreeId, TreeIdentity, Volume, DEFAULT_HELD_PAYLOAD, DIRECTORY_DATASET_TAG,
    HOUSEKEEPING_FAILURE_BOUND, INCOMPAT_ORPHAN_RECORDS, INCOMPAT_OUTCOME_RECORDS,
    KNOWN_INCOMPATIBLE, MAX_IO_BYTES, MAX_PAYLOAD_PAGES, MAX_TEMPORARIES, OBJECT_ID_BASE,
    ORPHAN_VALUE_BYTES, PAGE_REF_BYTES, PAGE_SIZE, RECORD_VERSION, SECURITY_TOMBSTONE_TAG,
    SELECTOR_CRC_OFFSET, STATUS_OK, TEMPORARY_NAME, UNMOUNTABLE_INCOMPATIBLE,
};
use slatefs_testkit::{check_scrub, Disk};

const DISK: Disk = Disk::new(512, 512, 2048);
/// A smaller disk for the crash loops.
const CRASH_DISK: Disk = Disk::new(512, 512, 512);
const PAGE: u64 = PAGE_SIZE as u64;
/// The dataset every volume here creates first.
const A: u64 = OBJECT_ID_BASE + 1;
/// More extents than one transaction can free: three cleanup batches.
const LARGE: u64 = 2 * MAX_PAYLOAD_PAGES + 22;
const SEED: u64 = 0x545_0000;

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

fn session(n: u64) -> SessionId {
    SessionId::new(1, n)
}

fn formatted(disk: &Disk, incompatible: u64) -> FaultDevice {
    formatted_with(disk, incompatible, FaultConfig::default())
}

fn formatted_with(disk: &Disk, incompatible: u64, config: FaultConfig) -> FaultDevice {
    let device = disk.device(config);
    let mut request = disk.format_request();
    request.features = Features {
        incompatible: incompatible | slatefs_testkit::mode_features().incompatible,
        ..Features::default()
    };
    // A clone shares the device's image: format writes through it.
    format(&mut device.clone(), &request).unwrap();
    device
}

// ---------------------------------------------------------------------------------------
// A mounted volume with dataset A.
// ---------------------------------------------------------------------------------------

struct Fs {
    volume: Volume<FaultDevice>,
    faults: ObjectFaults,
    session: Option<SessionId>,
}

impl Fs {
    fn new(incompatible: u64) -> Self {
        Self::on(formatted(&DISK, incompatible))
    }

    fn on(device: FaultDevice) -> Self {
        let volume = slatefs_testkit::mount(device, MountOptions::default()).unwrap();
        // The mode this binary runs in (plain, or encrypted with keys attached, #546).
        assert_eq!(
            volume.selector().features.encrypted_extents(),
            slatefs_testkit::encrypted_mode()
        );
        assert_eq!(volume.has_keys(), slatefs_testkit::encrypted_mode());
        let mut fs = Self {
            volume,
            faults: ObjectFaults::default(),
            session: None,
        };
        let root = fs
            .commit(|w| w.create_dataset(DatasetClass::User, 1))
            .unwrap();
        assert_eq!(root.dataset, A);
        fs
    }

    fn commit_full<T>(
        &mut self,
        build: impl FnOnce(&mut ObjectWriter<'_>) -> Result<T, ObjectError>,
    ) -> Result<(T, Committed), ObjectError> {
        let faults = self.faults;
        let session = self.session;
        commit_objects(&mut self.volume, &Nfc, |w| {
            w.inject_faults(faults);
            w.set_session_for_test(session);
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
        let session = self.session;
        read_objects(&mut self.volume, &Nfc, |r| {
            r.set_session_for_test(session);
            read(r)
        })
    }

    fn file(&mut self, name: &str) -> ObjectInfo {
        self.commit(|w| w.create(&scope(), A, name.as_bytes(), ObjectKind::File, None))
            .unwrap()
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

    fn orphans(&mut self) -> Vec<Orphan> {
        check_orphan_records(&mut self.volume).unwrap()
    }

    fn security_get(&mut self, key: &[u8]) -> Option<Vec<u8>> {
        let security = self.volume.security().unwrap();
        let mut pages = self.volume.reader().unwrap();
        security.get(&mut pages, key).unwrap()
    }

    fn security_put(&mut self, key: &[u8], value: Option<&[u8]>) {
        self.try_security_put(key, value).unwrap();
    }

    fn try_security_put(&mut self, key: &[u8], value: Option<&[u8]>) -> Result<(), SlateError> {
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

    /// One cleanup batch with every session abandoned (as a fresh mount sees them).
    fn reclaim(&mut self) -> Result<(bool, Committed), ObjectError> {
        let faults = self.faults;
        commit_objects(&mut self.volume, &Nfc, |w| {
            w.inject_faults(faults);
            w.reclaim_orphans(u64::MAX, 16, MAX_PAYLOAD_PAGES)
        })
        .map(|(batch, committed)| (batch.more, committed))
    }

    /// Cleanup batches until nothing is left; the commits that published.
    fn reclaim_all(&mut self) -> usize {
        let mut commits = 0;
        loop {
            let (more, committed) = self.reclaim().unwrap();
            if matches!(committed, Committed::Published { .. }) {
                commits += 1;
            }
            if !more {
                return commits;
            }
            assert!(commits < 10_000, "cleanup does not finish");
        }
    }
}

fn tombstone_key(dataset: u64, id: u64, epoch: u64) -> Vec<u8> {
    let mut key = vec![SECURITY_TOMBSTONE_TAG];
    key.extend_from_slice(&dataset.to_be_bytes());
    key.extend_from_slice(&id.to_be_bytes());
    key.extend_from_slice(&epoch.to_be_bytes());
    key
}

fn remove(fs: &mut Fs, name: &str) -> Result<ObjectInfo, ObjectError> {
    fs.commit(|w| w.remove(&scope(), A, name.as_bytes(), None))
}

// ---------------------------------------------------------------------------------------
// The record.
// ---------------------------------------------------------------------------------------

fn sample(kind: OrphanKind) -> Orphan {
    Orphan {
        dataset: A,
        object: OBJECT_ID_BASE + 9,
        epoch: 9,
        kind,
        session: match kind {
            OrphanKind::Unlinked => SessionId::from_bytes([0; 16]),
            OrphanKind::Temporary => session(4),
        },
        cursor: 0,
    }
}

#[test]
fn the_orphan_record_round_trips_and_refuses_what_it_does_not_know() {
    assert_eq!(
        KNOWN_INCOMPATIBLE & INCOMPAT_ORPHAN_RECORDS,
        INCOMPAT_ORPHAN_RECORDS
    );
    assert_eq!(UNMOUNTABLE_INCOMPATIBLE & INCOMPAT_ORPHAN_RECORDS, 0);
    assert_eq!(INCOMPAT_ORPHAN_RECORDS, 1 << 2);
    for kind in [OrphanKind::Unlinked, OrphanKind::Temporary] {
        let orphan = Orphan {
            cursor: if kind == OrphanKind::Unlinked { 77 } else { 0 },
            ..sample(kind)
        };
        let key = orphan.key();
        let value = orphan.encode();
        assert_eq!(value.len(), ORPHAN_VALUE_BYTES);
        assert_eq!(value[0], RECORD_VERSION);
        assert_eq!(decode_orphan_record(&key, &value), Ok(orphan));
    }
    // The layout: kind 1 under 0x08 0x01, kind 2 under 0x08 0x02 and its session.
    assert_eq!(unlinked_key(A, 5)[..2], [0x08, 0x01]);
    assert_eq!(unlinked_key(A, 5).len(), 18);
    let temporary = temporary_key(&session(4), A, 5);
    assert_eq!(temporary[..2], [0x08, 0x02]);
    assert_eq!(temporary[2..18], session(4).bytes());
    let key = sample(OrphanKind::Temporary).key();
    let good = sample(OrphanKind::Temporary).encode();
    // A key of an unknown kind is incompatible; a key whose kind or session disagrees with
    // the value is corrupt.
    let mut unknown_kind = key.clone();
    unknown_kind[1] = 3;
    assert_eq!(
        decode_orphan_record(&unknown_kind, &good),
        Err(ObjectError::Unsupported)
    );
    let other_session = temporary_key(&session(5), A, OBJECT_ID_BASE + 9);
    assert_eq!(
        decode_orphan_record(&other_session, &good),
        Err(ObjectError::Corrupt)
    );
    assert_eq!(
        decode_orphan_record(&sample(OrphanKind::Unlinked).key(), &good),
        Err(ObjectError::Corrupt)
    );
    let patched = |at: usize, byte: u8| {
        let mut value = good;
        value[at] = byte;
        decode_orphan_record(&key, &value)
    };
    // Another version or kind: incompatible.
    assert_eq!(patched(0, 2), Err(ObjectError::Unsupported));
    assert_eq!(patched(9, 3), Err(ObjectError::Unsupported));
    // Out of shape: corrupt.
    assert_eq!(
        decode_orphan_record(&key, &good[..33]),
        Err(ObjectError::Corrupt)
    );
    assert_eq!(
        decode_orphan_record(&key[..33], &good),
        Err(ObjectError::Corrupt)
    );
    assert_eq!(decode_orphan_record(&key, &[]), Err(ObjectError::Corrupt));
    // A temporary with a cursor, a value of the other kind, epoch 0, no session.
    assert_eq!(patched(26, 1), Err(ObjectError::Corrupt));
    assert_eq!(patched(9, 1), Err(ObjectError::Corrupt));
    let mut zero_epoch = good;
    zero_epoch[1..9].fill(0);
    assert_eq!(
        decode_orphan_record(&key, &zero_epoch),
        Err(ObjectError::Corrupt)
    );
    let mut no_session = good;
    no_session[10..26].fill(0);
    assert_eq!(
        decode_orphan_record(&key, &no_session),
        Err(ObjectError::Corrupt)
    );
}

#[test]
fn every_field_of_the_orphan_record_is_classified() {
    let unlinked = Orphan {
        cursor: 64,
        ..sample(OrphanKind::Unlinked)
    };
    let temporary = sample(OrphanKind::Temporary);
    // Allowed: the cursor rising or staying, and a temporary becoming unlinked.
    assert!(!Orphan {
        cursor: 128,
        ..unlinked
    }
    .rewinds(&unlinked));
    assert!(!unlinked.rewinds(&unlinked));
    assert!(!sample(OrphanKind::Unlinked).rewinds(&temporary));
    // Refused: the cursor going down, any identity field changing, unlinked back to
    // temporary, a temporary changing hands.
    assert!(Orphan {
        cursor: 63,
        ..unlinked
    }
    .rewinds(&unlinked));
    assert!(Orphan {
        epoch: 10,
        ..unlinked
    }
    .rewinds(&unlinked));
    assert!(Orphan {
        object: 1,
        ..unlinked
    }
    .rewinds(&unlinked));
    assert!(Orphan {
        dataset: 1,
        ..unlinked
    }
    .rewinds(&unlinked));
    assert!(temporary.rewinds(&sample(OrphanKind::Unlinked)));
    assert!(Orphan {
        session: session(5),
        ..temporary
    }
    .rewinds(&temporary));
}

// ---------------------------------------------------------------------------------------
// Large unlinks.
// ---------------------------------------------------------------------------------------

#[test]
fn without_the_orphan_feature_a_large_remove_is_still_too_large() {
    let mut fs = Fs::new(0);
    let big = fs.file("big");
    fs.fill(&big, MAX_PAYLOAD_PAGES + 1, 1);
    let generation = fs.volume.generation();
    assert_eq!(remove(&mut fs, "big"), Err(ObjectError::TooLarge));
    assert_eq!(fs.volume.generation(), generation);
    fs.session = Some(session(1));
    assert_eq!(
        fs.commit(|w| w.create_temporary(&scope(), A)),
        Err(ObjectError::Unsupported)
    );
}

#[test]
fn a_large_file_is_unlinked_in_one_commit_and_reclaimed_in_batches() {
    for pages in [LARGE, 10 * MAX_PAYLOAD_PAGES] {
        let mut fs = Fs::new(INCOMPAT_ORPHAN_RECORDS);
        let free_before = fs.volume.allocator().counters().free;
        let big = fs.file("big");
        fs.fill(&big, pages, 0x45);
        // The unlink: one commit, the name gone, the incarnation fenced, a kind 1 record.
        let generation = fs.volume.generation();
        let removed = remove(&mut fs, "big").unwrap();
        assert_eq!(fs.volume.generation(), generation + 1);
        assert_eq!((removed.id, removed.epoch), (big.id, big.epoch));
        assert_eq!(
            fs.read(|r| r.lookup(&scope(), A, b"big")).err(),
            Some(ObjectError::NotFound)
        );
        assert_eq!(
            fs.orphans(),
            vec![Orphan {
                dataset: A,
                object: big.id,
                epoch: big.epoch,
                kind: OrphanKind::Unlinked,
                session: SessionId::from_bytes([0; 16]),
                cursor: 0,
            }]
        );
        assert!(fs
            .security_get(&tombstone_key(A, big.id, big.epoch))
            .is_some());
        fs.check().unwrap();
        // Batches: each frees up to 64 pages and advances the cursor; the last removes the
        // hidden object and the record.
        let mut commits = 0;
        let mut cursors = Vec::new();
        loop {
            let (more, committed) = fs.reclaim().unwrap();
            assert!(matches!(committed, Committed::Published { .. }));
            commits += 1;
            fs.check().unwrap();
            match fs.orphans().first() {
                Some(orphan) => cursors.push(orphan.cursor),
                None => break,
            }
            assert!(more);
        }
        let expected = pages.div_ceil(MAX_PAYLOAD_PAGES);
        eprintln!("{pages} extents reclaimed in {commits} cleanup commits, cursors {cursors:?}");
        assert_eq!(commits as u64, expected);
        let want: Vec<u64> = (1..expected).map(|n| n * MAX_PAYLOAD_PAGES).collect();
        assert_eq!(cursors, want);
        // Nothing eligible: the next batch publishes nothing.
        assert!(matches!(
            fs.reclaim().unwrap(),
            (false, Committed::Unchanged { .. })
        ));
        // The hidden object is gone, the tombstone stays, the handle stays refused.
        assert_eq!(
            fs.read(|r| r.inspect(&scope(), big.id)).err(),
            Some(ObjectError::NotFound)
        );
        assert_eq!(
            fs.read(|r| r.open(&scope(), big.id, big.epoch)).err(),
            Some(ObjectError::Stale)
        );
        assert!(fs
            .security_get(&tombstone_key(A, big.id, big.epoch))
            .is_some());
        // Two generations on, the space is free again (the file's record and the dataset's
        // root stay accounted for in the tree pages; payload is all back).
        fs.volume.reclaim().unwrap();
        fs.volume.reclaim().unwrap();
        let free_after = fs.volume.allocator().counters().free;
        assert!(
            free_before.abs_diff(free_after) < 16,
            "free {free_before} before, {free_after} after"
        );
        // A new file never takes the unlinked file's ID.
        let probe = fs.file("probe");
        assert!(probe.id > big.id);
        fs.check().unwrap();
    }
}

#[test]
fn a_rename_and_a_link_replacing_a_large_file_unlink_it_too() {
    let mut fs = Fs::new(INCOMPAT_ORPHAN_RECORDS);
    let big = fs.file("big");
    fs.fill(&big, LARGE, 7);
    let small = fs.file("small");
    fs.commit(|w| w.write_at(&scope(), small.id, small.epoch, 0, b"new", None))
        .unwrap();
    let renamed = fs
        .commit(|w| {
            w.rename(&Rename {
                from: scope(),
                from_parent: A,
                from_name: b"small",
                to: scope(),
                to_parent: A,
                to_name: b"big",
                replace: true,
                expected_revision: None,
            })
        })
        .unwrap();
    assert_eq!(renamed.replaced, Some((big.id, big.epoch)));
    assert_eq!(fs.orphans().len(), 1);
    fs.check().unwrap();
    // And through link.
    let big2 = fs.file("big2");
    fs.fill(&big2, LARGE, 8);
    fs.session = Some(session(1));
    let temp = fs.commit(|w| w.create_temporary(&scope(), A)).unwrap();
    let linked = fs
        .commit(|w| {
            w.link(
                &scope(),
                temp.id,
                temp.epoch,
                A,
                b"big2",
                Some((big2.id, big2.epoch)),
            )
        })
        .unwrap();
    assert_eq!(linked.replaced, Some((big2.id, big2.epoch)));
    assert_eq!(fs.orphans().len(), 2);
    fs.check().unwrap();
    let commits = fs.reclaim_all();
    assert_eq!(commits as u64, 2 * LARGE.div_ceil(MAX_PAYLOAD_PAGES) - 1);
    assert!(fs.orphans().is_empty());
    fs.check().unwrap();
}

#[test]
fn a_stale_handle_to_an_unlinked_file_is_refused_everywhere() {
    let mut fs = Fs::new(INCOMPAT_ORPHAN_RECORDS);
    let folder = fs
        .commit(|w| w.create(&scope(), A, b"d", ObjectKind::Folder, None))
        .unwrap();
    let inner = Scope::folder(A, folder.id, folder.epoch);
    let big = fs
        .commit(|w| w.create(&inner, folder.id, b"big", ObjectKind::File, None))
        .unwrap();
    fs.fill(&big, LARGE, 3);
    fs.commit(|w| w.remove(&inner, folder.id, b"big", None))
        .unwrap();
    // Before and after cleanup: every call through the old (ID, epoch) is refused.
    for round in 0..2 {
        for scope in [scope(), inner] {
            let mut buffer = [0u8; 16];
            assert_eq!(
                fs.read(|r| r.read_at(&scope, big.id, big.epoch, 0, &mut buffer)),
                Err(ObjectError::Stale),
                "round {round}"
            );
            assert_eq!(
                fs.read(|r| r.open(&scope, big.id, big.epoch)).err(),
                Some(ObjectError::Stale)
            );
            assert_eq!(
                fs.read(|r| r.inspect(&scope, big.id)).err(),
                Some(ObjectError::NotFound)
            );
            assert_eq!(
                fs.commit(|w| w.write_at(&scope, big.id, big.epoch, 0, b"x", None))
                    .err(),
                Some(ObjectError::Stale)
            );
            assert_eq!(
                fs.commit(|w| w.truncate(&scope, big.id, big.epoch, 0, None))
                    .err(),
                Some(ObjectError::Stale)
            );
            fs.session = Some(session(1));
            assert_eq!(
                fs.commit(|w| w.link(&scope, big.id, big.epoch, folder.id, b"back", None))
                    .err(),
                Some(ObjectError::Stale)
            );
            fs.session = None;
        }
        // Outside the scope the removal stays invisible.
        let other = fs
            .commit(|w| w.create(&scope(), A, &[b'o', b'0' + round], ObjectKind::Folder, None))
            .unwrap();
        let outside = Scope::folder(A, other.id, other.epoch);
        assert_eq!(
            fs.read(|r| r.open(&outside, big.id, big.epoch)).err(),
            Some(ObjectError::NotFound)
        );
        fs.reclaim_all();
    }
    fs.check().unwrap();
}

#[test]
fn negative_control_an_unlink_without_its_orphan_record_is_never_reclaimed() {
    let mut fs = Fs::new(INCOMPAT_ORPHAN_RECORDS);
    fs.faults.skip_orphan_record = true;
    let big = fs.file("big");
    fs.fill(&big, LARGE, 1);
    remove(&mut fs, "big").unwrap();
    assert!(fs.orphans().is_empty());
    assert_eq!(fs.reclaim_all(), 0);
    let findings = fs.findings();
    assert!(
        findings.contains(&NamespaceFinding::FencedLive {
            dataset: A,
            object: big.id
        }) && findings.contains(&NamespaceFinding::MissingEntry {
            dataset: A,
            object: big.id
        }),
        "{findings:?}"
    );
}

#[test]
fn cleanup_never_removes_the_tombstone_and_a_control_that_does_is_caught() {
    for drop in [false, true] {
        let mut fs = Fs::new(INCOMPAT_ORPHAN_RECORDS);
        fs.faults.cleanup_drops_tombstone = drop;
        let big = fs.file("big");
        fs.fill(&big, LARGE, 1);
        remove(&mut fs, "big").unwrap();
        fs.reclaim_all();
        let kept = fs
            .security_get(&tombstone_key(A, big.id, big.epoch))
            .is_some();
        let open = fs.read(|r| r.open(&scope(), big.id, big.epoch)).err();
        if drop {
            assert!(!kept);
            assert_eq!(open, Some(ObjectError::NotFound), "the control shows");
        } else {
            assert!(kept);
            assert_eq!(open, Some(ObjectError::Stale));
        }
    }
}

#[test]
fn the_cleanup_cursor_never_goes_back() {
    let mut fs = Fs::new(INCOMPAT_ORPHAN_RECORDS);
    let big = fs.file("big");
    fs.fill(&big, LARGE, 1);
    remove(&mut fs, "big").unwrap();
    fs.reclaim().unwrap();
    assert_eq!(fs.orphans()[0].cursor, MAX_PAYLOAD_PAGES);
    // A batch that would write the cursor back to 0 is refused and writes nothing.
    fs.faults.orphan_cursor_rewound = true;
    let generation = fs.volume.generation();
    assert_eq!(fs.reclaim().err(), Some(ObjectError::Corrupt));
    assert_eq!(fs.volume.generation(), generation);
    assert_eq!(fs.orphans()[0].cursor, MAX_PAYLOAD_PAGES);
}

// ---------------------------------------------------------------------------------------
// Temporaries.
// ---------------------------------------------------------------------------------------

#[test]
fn a_temporary_is_reachable_only_by_its_session_until_link_publishes_it() {
    let mut fs = Fs::new(INCOMPAT_ORPHAN_RECORDS);
    let old = fs.file("doc");
    fs.commit(|w| w.write_at(&scope(), old.id, old.epoch, 0, b"old", None))
        .unwrap();
    assert_eq!(
        fs.commit(|w| w.create_temporary(&scope(), A)),
        Err(ObjectError::InvalidName),
        "a temporary needs a session"
    );
    fs.session = Some(session(1));
    let temp = fs.commit(|w| w.create_temporary(&scope(), A)).unwrap();
    assert_eq!(temp.name, TEMPORARY_NAME);
    assert_eq!(temp.parent, A);
    fs.commit(|w| w.write_at(&scope(), temp.id, temp.epoch, 0, b"new bytes", None))
        .unwrap();
    // No name: the folder lists only `doc`.
    let listed = fs.read(|r| r.list(&scope(), A, None, 64, None)).unwrap();
    assert_eq!(listed.len(), 1);
    fs.check().unwrap();
    // Another session, and no session, find nothing.
    for other in [Some(session(2)), None] {
        fs.session = other;
        let mut buffer = [0u8; 9];
        assert_eq!(
            fs.read(|r| r.read_at(&scope(), temp.id, temp.epoch, 0, &mut buffer)),
            Err(ObjectError::NotFound)
        );
        assert_eq!(
            fs.commit(|w| w.write_at(&scope(), temp.id, temp.epoch, 0, b"x", None))
                .err(),
            Some(ObjectError::NotFound)
        );
        if other.is_some() {
            assert_eq!(
                fs.commit(|w| w.link(&scope(), temp.id, temp.epoch, A, b"x", None))
                    .err(),
                Some(ObjectError::NotFound)
            );
        }
    }
    fs.session = Some(session(1));
    // Scope is checked: a folder scope that does not hold the temporary's folder.
    let other = fs
        .commit(|w| w.create(&scope(), A, b"other", ObjectKind::Folder, None))
        .unwrap();
    let outside = Scope::folder(A, other.id, other.epoch);
    assert_eq!(
        fs.commit(|w| w.link(&outside, temp.id, temp.epoch, other.id, b"x", None))
            .err(),
        Some(ObjectError::Denied)
    );
    // Wrong epoch is stale.
    assert_eq!(
        fs.commit(|w| w.link(&scope(), temp.id, temp.epoch + 1, A, b"x", None))
            .err(),
        Some(ObjectError::Stale)
    );
    // The name is taken: without the expected file, or with another one, Conflict.
    for expected in [
        None,
        Some((old.id, old.epoch + 1)),
        Some((other.id, other.epoch)),
    ] {
        assert_eq!(
            fs.commit(|w| w.link(&scope(), temp.id, temp.epoch, A, b"doc", expected))
                .err(),
            Some(ObjectError::Conflict)
        );
    }
    // Link replacing exactly `doc`: one commit, the old incarnation fenced.
    let generation = fs.volume.generation();
    let linked = fs
        .commit(|w| {
            w.link(
                &scope(),
                temp.id,
                temp.epoch,
                A,
                b"doc",
                Some((old.id, old.epoch)),
            )
        })
        .unwrap();
    assert_eq!(fs.volume.generation(), generation + 1);
    assert_eq!(linked.replaced, Some((old.id, old.epoch)));
    assert_eq!(
        (linked.object.id, linked.object.name.as_slice()),
        (temp.id, &b"doc"[..])
    );
    assert!(fs.orphans().is_empty());
    // Now an ordinary file, for every caller.
    fs.session = None;
    let found = fs.read(|r| r.lookup(&scope(), A, b"doc")).unwrap();
    assert_eq!((found.id, found.length), (temp.id, 9));
    assert_eq!(
        fs.read(|r| r.open(&scope(), old.id, old.epoch)).err(),
        Some(ObjectError::Stale)
    );
    // Linking it again: it is no temporary any more.
    fs.session = Some(session(1));
    assert_eq!(
        fs.commit(|w| w.link(&scope(), temp.id, temp.epoch, A, b"again", None))
            .err(),
        Some(ObjectError::NotFound)
    );
    fs.check().unwrap();
}

#[test]
fn an_abandoned_temporary_is_fenced_then_reclaimed() {
    let mut fs = Fs::new(INCOMPAT_ORPHAN_RECORDS);
    fs.session = Some(session(1));
    let temp = fs.commit(|w| w.create_temporary(&scope(), A)).unwrap();
    fs.fill(&temp, 70, 2);
    // A temporary of the current boot (1) is not touched by mount-time cleanup of boot 1.
    let kept = reclaim_orphans(&mut fs.volume, &Nfc, 1).unwrap();
    assert!(matches!(kept.1, Committed::Unchanged { .. }));
    // Abandoned: the first batch fences it and makes it kind 1, freeing nothing yet.
    let (batch, _) = reclaim_orphans(&mut fs.volume, &Nfc, u64::MAX).unwrap();
    assert_eq!(
        (batch.abandoned, batch.freed_pages, batch.more),
        (1, 0, true)
    );
    assert_eq!(fs.orphans()[0].kind, OrphanKind::Unlinked);
    assert!(fs
        .security_get(&tombstone_key(A, temp.id, temp.epoch))
        .is_some());
    // Its tombstone has no placeable last parent: every caller, its old session included,
    // learns only absence.
    for caller in [Some(session(1)), Some(session(2)), None] {
        fs.session = caller;
        assert_eq!(
            fs.read(|r| r.open(&scope(), temp.id, temp.epoch)).err(),
            Some(ObjectError::NotFound)
        );
    }
    fs.check().unwrap();
    // Then reclaimed like any unlinked file: 70 pages, two batches.
    assert_eq!(fs.reclaim_all(), 2);
    assert!(fs.orphans().is_empty());
    fs.check().unwrap();
}

#[test]
fn a_temporary_whose_folder_was_removed_is_stale_and_still_reclaimed() {
    let mut fs = Fs::new(INCOMPAT_ORPHAN_RECORDS);
    let folder = fs
        .commit(|w| w.create(&scope(), A, b"d", ObjectKind::Folder, None))
        .unwrap();
    fs.session = Some(session(1));
    let temp = fs
        .commit(|w| w.create_temporary(&scope(), folder.id))
        .unwrap();
    // The folder has no child entry, so it is empty and can go.
    fs.commit(|w| w.remove(&scope(), A, b"d", None)).unwrap();
    assert_eq!(
        fs.commit(|w| w.write_at(&scope(), temp.id, temp.epoch, 0, b"x", None))
            .err(),
        Some(ObjectError::Stale)
    );
    fs.check().unwrap();
    fs.reclaim_all();
    assert!(fs.orphans().is_empty());
    fs.check().unwrap();
}

// ---------------------------------------------------------------------------------------
// The scrub and the feature bit.
// ---------------------------------------------------------------------------------------

#[test]
fn the_scrub_accepts_a_fenced_live_record_only_behind_an_unlinked_orphan_record() {
    // Negative control: a fenced live record with no orphan record is still a finding.
    let mut fs = Fs::new(INCOMPAT_ORPHAN_RECORDS);
    let file = fs.file("f");
    let mut tombstone = vec![RECORD_VERSION];
    tombstone.extend_from_slice(&fs.volume.generation().to_le_bytes());
    tombstone.extend_from_slice(&A.to_le_bytes());
    tombstone.push(1);
    fs.security_put(&tombstone_key(A, file.id, file.epoch), Some(&tombstone));
    assert!(fs.findings().contains(&NamespaceFinding::FencedLive {
        dataset: A,
        object: file.id
    }));
    // A kind 2 record does not excuse a fence either, and a named object with an orphan
    // record is reported.
    let temporary = Orphan {
        dataset: A,
        object: file.id,
        epoch: file.epoch,
        kind: OrphanKind::Temporary,
        session: session(1),
        cursor: 0,
    };
    fs.security_put(&temporary.key(), Some(&temporary.encode()));
    let findings = fs.findings();
    assert!(findings.contains(&NamespaceFinding::FencedLive {
        dataset: A,
        object: file.id
    }));
    assert!(findings.contains(&NamespaceFinding::NamedOrphan {
        dataset: A,
        object: file.id
    }));

    // The inverse: a record with no hidden object, and a hidden object with no tombstone.
    let mut fs = Fs::new(INCOMPAT_ORPHAN_RECORDS);
    let ghost = sample(OrphanKind::Unlinked);
    fs.security_put(&ghost.key(), Some(&ghost.encode()));
    assert_eq!(
        fs.findings(),
        vec![NamespaceFinding::OrphanMismatch {
            dataset: A,
            object: ghost.object
        }]
    );
    let mut fs = Fs::new(INCOMPAT_ORPHAN_RECORDS);
    let big = fs.file("big");
    fs.fill(&big, LARGE, 1);
    remove(&mut fs, "big").unwrap();
    fs.check().unwrap();
    fs.security_put(&tombstone_key(A, big.id, big.epoch), None);
    assert_eq!(
        fs.findings(),
        vec![NamespaceFinding::UnfencedOrphan {
            dataset: A,
            object: big.id
        }]
    );
}

/// Clears `bits` from the newest selector's incompatible word (both copies), as a volume
/// whose records were written without announcing them would look.
fn clear_newest_features(fs: Fs, bits: u64) -> FaultDevice {
    let slot = fs.volume.generation() % 2;
    let mut device = fs.volume.into_device();
    for copy in 0..2 {
        let lba = DISK.selector_lba(slot, copy);
        let mut sector = vec![0u8; DISK.sector as usize];
        device.read_blocks(lba, 1, &mut sector).unwrap();
        let word = u64::from_le_bytes(sector[72..80].try_into().unwrap()) & !bits;
        sector[72..80].copy_from_slice(&word.to_le_bytes());
        sector[SELECTOR_CRC_OFFSET..SELECTOR_CRC_OFFSET + 4].fill(0);
        let crc = crc32c(&sector);
        sector[SELECTOR_CRC_OFFSET..SELECTOR_CRC_OFFSET + 4].copy_from_slice(&crc.to_le_bytes());
        device.write_blocks(lba, 1, &sector).unwrap();
    }
    device.flush().unwrap();
    device
}

#[test]
fn an_orphan_record_on_a_volume_without_the_feature_is_refused() {
    // A commit that would publish one is refused, however the builder wrote it.
    let mut fs = Fs::new(0);
    let file = fs.file("f");
    let record = Orphan {
        dataset: A,
        object: file.id,
        epoch: file.epoch,
        kind: OrphanKind::Temporary,
        session: session(1),
        cursor: 0,
    };
    let generation = fs.volume.generation();
    assert_eq!(
        fs.try_security_put(&record.key(), Some(&record.encode())),
        Err(SlateError::UnsupportedFeatures(INCOMPAT_ORPHAN_RECORDS))
    );
    assert_eq!(fs.volume.generation(), generation);
    // A volume that holds one without announcing it: every reader of the records refuses.
    let mut fs = Fs::new(INCOMPAT_ORPHAN_RECORDS | INCOMPAT_OUTCOME_RECORDS);
    let file = fs.file("f");
    let record = Orphan {
        object: file.id,
        epoch: file.epoch,
        ..record
    };
    fs.security_put(&record.key(), Some(&record.encode()));
    // Since #546 the mount itself refuses it (one probe of the tag's range), read-write and
    // read-only, so no reader of the records is reached. (Before, each reader refused it as
    // incompatible; those checks stay, behind the mount's.)
    let device = clear_newest_features(fs, INCOMPAT_ORPHAN_RECORDS);
    for options in [MountOptions::default(), MountOptions { read_only: true }] {
        assert_eq!(
            Volume::mount(device.clone(), options)
                .map(|_| ())
                .map_err(|failure| failure.error),
            Err(SlateError::UnsupportedFeatures(INCOMPAT_ORPHAN_RECORDS))
        );
    }
}

// ---------------------------------------------------------------------------------------
// Crashes.
// ---------------------------------------------------------------------------------------

/// The pending-patch plans of a crash point: none, all and `samples` random subsets.
fn plans(device: &FaultDevice, samples: usize, rng: &mut Rng) -> Vec<Vec<CrashStep>> {
    let pending = device.pending();
    let mut plans: Vec<Vec<CrashStep>> = vec![
        Vec::new(),
        (0..pending.len()).map(CrashStep::Persist).collect(),
    ];
    plans.extend(sampled_plans(pending.len(), samples, rng));
    plans
}

fn crash_config(at: usize) -> FaultConfig {
    FaultConfig {
        power_loss: Some(PowerLoss {
            at: OpRef::Op(at),
            completes: false,
        }),
        ..FaultConfig::default()
    }
}

/// Creates a temporary and writes it in three commits; returns the temporary if every step
/// was acknowledged.
fn temporary_workload(fs: &mut Fs) -> Result<ObjectInfo, ObjectError> {
    fs.session = Some(session(1));
    let temp = fs.commit(|w| w.create_temporary(&scope(), A))?;
    for chunk in 0..3u64 {
        fs.commit(|w| {
            w.write_at(
                &scope(),
                temp.id,
                temp.epoch,
                chunk * 3 * PAGE,
                &[0xC0 + chunk as u8; 3 * PAGE_SIZE],
                None,
            )
        })?;
    }
    Ok(temp)
}

#[test]
fn a_crash_at_any_point_before_link_leaves_no_visible_file_and_the_next_mount_reclaims_it() {
    let started = std::time::Instant::now();
    let clean_device = formatted(&CRASH_DISK, INCOMPAT_ORPHAN_RECORDS);
    let mut clean = Fs::on(clean_device.clone());
    let first_op = clean_device.log().len();
    temporary_workload(&mut clean).unwrap();
    let last_op = clean_device.log().len();
    let mut rng = Rng(SEED);
    let (mut points, mut cases) = (0, 0);
    for at in first_op..=last_op {
        let device = formatted_with(&CRASH_DISK, INCOMPAT_ORPHAN_RECORDS, crash_config(at));
        let mut fs = Fs::on(device.clone());
        let _ = temporary_workload(&mut fs);
        points += 1;
        for plan in plans(&device, 1, &mut rng) {
            cases += 1;
            let image = device.crash_image(&plan);
            let mut fs = Fs {
                volume: slatefs_testkit::mount(
                    CRASH_DISK.device_from_image(&image),
                    MountOptions::default(),
                )
                .map_err(|e| format!("op {at}: mount {:?}", e.error))
                .unwrap(),
                faults: ObjectFaults::default(),
                session: None,
            };
            // No visible file: the folder lists nothing, and the scrub is clean.
            let listed = fs.read(|r| r.list(&scope(), A, None, 64, None));
            match listed {
                Ok(list) => assert!(list.is_empty(), "op {at}: {list:?}"),
                // The dataset's own commit did not survive.
                Err(ObjectError::NotFound) => continue,
                Err(error) => panic!("op {at}: {error:?}"),
            }
            fs.check()
                .unwrap_or_else(|e| panic!("op {at} {plan:?}: {e}"));
            // Mount-time cleanup (every session abandoned) reclaims it.
            let temps: Vec<Orphan> = fs.orphans();
            fs.reclaim_all();
            assert!(fs.orphans().is_empty(), "op {at}");
            for temp in temps {
                assert!(fs
                    .security_get(&tombstone_key(A, temp.object, temp.epoch))
                    .is_some());
                assert_eq!(
                    fs.read(|r| r.inspect(&scope(), temp.object)).err(),
                    Some(ObjectError::NotFound)
                );
            }
            fs.check()
                .unwrap_or_else(|e| panic!("op {at} {plan:?}: {e}"));
        }
    }
    eprintln!(
        "{points} crash points, {cases} cases in {:.2?}",
        started.elapsed()
    );
    assert!(points > 20, "{points}");
}

/// Unlinks a `LARGE` file and runs cleanup to the end on a fresh volume over `device`;
/// returns the operation index where cleanup starts. Errors from the crash are ignored.
fn cleanup_workload(
    device: &FaultDevice,
    faults: ObjectFaults,
) -> Result<(usize, ObjectInfo), ObjectError> {
    let mut fs = Fs::on(device.clone());
    fs.faults = faults;
    let big = fs.file("big");
    fs.fill(&big, LARGE, 0x5A);
    remove(&mut fs, "big")?;
    let start = device.log().len();
    loop {
        let (more, _) = fs.reclaim()?;
        if !more {
            return Ok((start, big));
        }
    }
}

/// Crashes the cleanup of an unlinked file at every operation, remounts and checks that the
/// durable cursor is one a batch published, that nothing below it survives, and that cleanup
/// resumes from it and finishes in the batches left.
fn cleanup_crashes(faults: ObjectFaults) -> Result<(usize, usize), String> {
    let clean = formatted(&CRASH_DISK, INCOMPAT_ORPHAN_RECORDS);
    let (start, big) = cleanup_workload(&clean, faults).map_err(|e| format!("{e:?}"))?;
    let end = clean.log().len();
    let mut rng = Rng(SEED + 1);
    let (mut points, mut cases) = (0, 0);
    let batches = LARGE.div_ceil(MAX_PAYLOAD_PAGES);
    for at in start..=end {
        let device = formatted_with(&CRASH_DISK, INCOMPAT_ORPHAN_RECORDS, crash_config(at));
        let _ = cleanup_workload(&device, faults);
        points += 1;
        for plan in plans(&device, 1, &mut rng) {
            cases += 1;
            let image = device.crash_image(&plan);
            let mut fs = Fs {
                volume: slatefs_testkit::mount(
                    CRASH_DISK.device_from_image(&image),
                    MountOptions::default(),
                )
                .map_err(|e| format!("op {at}: mount {:?}", e.error))?,
                faults,
                session: None,
            };
            fs.check().map_err(|e| format!("op {at} {plan:?}: {e}"))?;
            let left = match fs.orphans().first() {
                Some(orphan) => {
                    if orphan.cursor % MAX_PAYLOAD_PAGES != 0 || orphan.cursor >= LARGE {
                        return Err(format!("op {at}: cursor {}", orphan.cursor));
                    }
                    batches - orphan.cursor / MAX_PAYLOAD_PAGES
                }
                None => 0,
            };
            let commits = fs.reclaim_all();
            if commits as u64 != left {
                return Err(format!(
                    "op {at}: {commits} commits to finish, {left} batches were left"
                ));
            }
            fs.check()
                .map_err(|e| format!("op {at} {plan:?} after cleanup: {e}"))?;
            if fs.read(|r| r.inspect(&scope(), big.id)).err() != Some(ObjectError::NotFound)
                || fs
                    .security_get(&tombstone_key(A, big.id, big.epoch))
                    .is_none()
            {
                return Err(format!("op {at}: the hidden object or its fence is wrong"));
            }
        }
    }
    Ok((points, cases))
}

#[test]
fn a_crash_during_batch_cleanup_resumes_from_the_cursor() {
    let started = std::time::Instant::now();
    let (points, cases) = cleanup_crashes(ObjectFaults::default()).unwrap();
    eprintln!(
        "{points} crash points, {cases} cases in {:.2?}",
        started.elapsed()
    );
    assert!(points > 20, "{points}");
}

#[test]
fn negative_control_a_cursor_ahead_of_the_work_fails_the_cleanup_crash_test() {
    let faults = ObjectFaults {
        orphan_cursor_skips_ahead: true,
        ..ObjectFaults::default()
    };
    let result = cleanup_crashes(faults);
    // The extent the cursor skipped is never reclaimed: the final batch's probe from page 0
    // refuses to drop the hidden object over it (`Corrupt`), and the scrub reports it as an
    // extent below the cursor.
    assert!(
        result
            .as_ref()
            .is_err_and(|e| e.contains("Corrupt") || e.contains("ExtentBelowCursor")),
        "{result:?}"
    );
}

// ---------------------------------------------------------------------------------------
// The coordinator: session-end and mount-time cleanup, and exactly-once link.
// ---------------------------------------------------------------------------------------

type Coord = Coordinator<FaultDevice, Nfc>;

fn coordinator_device() -> FaultDevice {
    formatted(&DISK, INCOMPAT_OUTCOME_RECORDS | INCOMPAT_ORPHAN_RECORDS)
}

fn boot(device: FaultDevice, options: CoordinatorOptions) -> Coord {
    let volume = slatefs_testkit::mount(device, MountOptions::default()).unwrap();
    Coordinator::start_boot(volume, Nfc, options).unwrap()
}

/// Idle `run_once` calls until no housekeeping is left; the commits they published.
fn drain(coord: &mut Coord) -> usize {
    let mut commits = 0;
    while coord.housekeeping_pending() {
        let before = coord.volume().generation();
        assert!(coord.run_once().unwrap().is_empty());
        let after = coord.volume().generation();
        assert!(after > before, "housekeeping made no progress");
        commits += (after - before) as usize;
    }
    commits
}

fn request(coord: &mut Coord, session: SessionId, sequence: u64, mutation: Mutation) -> Completion {
    let Begun::Operation(operation) = coord
        .begin(session, sequence, RequestTag::default())
        .unwrap()
    else {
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

fn status(completion: &Completion) -> u16 {
    match &completion.disposition {
        Disposition::Durable(outcome) => outcome.status,
        other => panic!("{other:?}"),
    }
}

/// A booted coordinator with dataset A and a temporary of session (1, 2) holding 5 bytes;
/// returns the coordinator and the temporary.
fn coordinator_with_temporary(device: FaultDevice) -> (Coord, ResultObject) {
    coordinator_with_temporary_options(device, CoordinatorOptions::default())
}

fn coordinator_with_temporary_options(
    device: FaultDevice,
    options: CoordinatorOptions,
) -> (Coord, ResultObject) {
    let mut coord = boot(device, options);
    let admin = SessionId::new(coord.boot_epoch(), 1);
    coord.admit(admin).unwrap();
    let dataset = request(
        &mut coord,
        admin,
        1,
        Mutation::CreateDataset {
            class: DatasetClass::User,
            owner: 1,
        },
    );
    assert_eq!(ok_object(&dataset).id, A);
    let writer = SessionId::new(coord.boot_epoch(), 2);
    coord.admit(writer).unwrap();
    let temp = ok_object(&request(
        &mut coord,
        writer,
        1,
        Mutation::CreateTemporary {
            scope: scope(),
            folder: A,
        },
    ));
    let wrote = request(
        &mut coord,
        writer,
        2,
        Mutation::Write {
            scope: scope(),
            file: temp.id,
            epoch: temp.epoch,
            offset: 0,
            data: b"hello".to_vec(),
            expected_revision: None,
        },
    );
    assert_eq!(ok_object(&wrote).length, 5);
    (coord, temp)
}

fn orphan_count(coord: &mut Coord) -> usize {
    check_orphan_records(coord.volume_mut()).unwrap().len()
}

#[test]
fn the_coordinator_links_a_temporary_exactly_once_and_only_for_its_session() {
    let (mut coord, temp) = coordinator_with_temporary(coordinator_device());
    let writer = SessionId::new(coord.boot_epoch(), 2);
    let intruder = SessionId::new(coord.boot_epoch(), 3);
    coord.admit(intruder).unwrap();
    // Another session's write and link find nothing (recorded as NotFound).
    let refused = request(
        &mut coord,
        intruder,
        1,
        Mutation::Write {
            scope: scope(),
            file: temp.id,
            epoch: temp.epoch,
            offset: 0,
            data: b"x".to_vec(),
            expected_revision: None,
        },
    );
    assert_eq!(status(&refused), ObjectError::NotFound.status());
    let mut buffer = [0u8; 5];
    assert_eq!(
        coord.read_as(intruder, |r| r.read_at(
            &scope(),
            temp.id,
            temp.epoch,
            0,
            &mut buffer
        )),
        Err(ObjectError::NotFound)
    );
    assert_eq!(
        coord.read_as(writer, |r| r.read_at(
            &scope(),
            temp.id,
            temp.epoch,
            0,
            &mut buffer
        )),
        Ok(5)
    );
    assert_eq!(&buffer, b"hello");
    let link = Mutation::Link {
        scope: scope(),
        file: temp.id,
        epoch: temp.epoch,
        folder: A,
        name: b"doc".to_vec(),
        expected_replaced: None,
    };
    let linked = request(&mut coord, writer, 3, link);
    assert_eq!(ok_object(&linked).id, temp.id);
    // The same sequence again returns the recorded outcome and runs nothing.
    match coord.begin(writer, 3, RequestTag::default()).unwrap() {
        Begun::Duplicate(outcome) => assert_eq!(Disposition::Durable(outcome), linked.disposition),
        other => panic!("{other:?}"),
    }
    let found = coord.read(|r| r.lookup(&scope(), A, b"doc")).unwrap();
    assert_eq!((found.id, found.length), (temp.id, 5));
}

#[test]
fn a_temporary_is_abandoned_durably_when_its_session_ends() {
    let (mut coord, temp) = coordinator_with_temporary(coordinator_device());
    let writer = SessionId::new(coord.boot_epoch(), 2);
    let generation = coord.volume().generation();
    coord.end_session(writer).unwrap();
    // The abandonment is one durable commit of its own, before the end takes effect.
    assert_eq!(coord.volume().generation(), generation + 1);
    let found = check_orphan_records(coord.volume_mut()).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].kind, OrphanKind::Unlinked);
    assert!(coord.orphans_waiting());
    drain(&mut coord);
    assert_eq!(orphan_count(&mut coord), 0);
    assert_eq!(
        coord.read(|r| r.open(&scope(), temp.id, temp.epoch)).err(),
        Some(ObjectError::NotFound)
    );
    let (mut volume, _) = coord.into_parts();
    check_scrub(&mut volume).unwrap();
}

#[test]
fn an_ended_session_reaches_nothing_through_read_as_or_a_restart() {
    let device = coordinator_device();
    let (mut coord, temp) = coordinator_with_temporary(device);
    let epoch = coord.boot_epoch();
    let writer = SessionId::new(epoch, 2);
    let mut buffer = [0u8; 5];
    // Not admitted, another boot's, or ended: `read_as` answers NotFound before reading.
    for stranger in [SessionId::new(epoch, 77), SessionId::new(epoch + 1, 2)] {
        assert_eq!(
            coord.read_as(stranger, |r| r.read_at(
                &scope(),
                temp.id,
                temp.epoch,
                0,
                &mut buffer
            )),
            Err(ObjectError::NotFound)
        );
    }
    coord.end_session(writer).unwrap();
    assert_eq!(
        coord.read_as(writer, |r| r.read_at(
            &scope(),
            temp.id,
            temp.epoch,
            0,
            &mut buffer
        )),
        Err(ObjectError::NotFound)
    );
    // A same-boot restart forgets the end (the kernel contract), and the session can be
    // admitted again: its temporary is fenced, so it can neither read nor link it.
    let (volume, names) = coord.into_parts();
    let volume = slatefs_testkit::mount(volume.into_device(), MountOptions::default()).unwrap();
    let mut coord =
        Coordinator::resume(volume, names, CoordinatorOptions::default(), epoch).unwrap();
    assert_eq!(coord.admit(writer), Ok(2));
    assert_eq!(
        coord.read_as(writer, |r| r.read_at(
            &scope(),
            temp.id,
            temp.epoch,
            0,
            &mut buffer
        )),
        Err(ObjectError::NotFound)
    );
    let linked = request(
        &mut coord,
        writer,
        3,
        Mutation::Link {
            scope: scope(),
            file: temp.id,
            epoch: temp.epoch,
            folder: A,
            name: b"doc".to_vec(),
            expected_replaced: None,
        },
    );
    assert_eq!(status(&linked), ObjectError::NotFound.status());
    assert!(coord
        .read(|r| r.lookup(&scope(), A, b"doc"))
        .is_err_and(|e| e == ObjectError::NotFound));
}

#[test]
fn temporaries_survive_a_same_boot_restart_and_are_reclaimed_on_the_next_boot() {
    let device = coordinator_device();
    let (coord, temp) = coordinator_with_temporary(device.clone());
    let epoch = coord.boot_epoch();
    let writer = SessionId::new(epoch, 2);
    // A same-boot service restart: the session is still live and keeps its temporary.
    let (volume, names) = coord.into_parts();
    let volume = slatefs_testkit::mount(volume.into_device(), MountOptions::default()).unwrap();
    let mut coord =
        Coordinator::resume(volume, names, CoordinatorOptions::default(), epoch).unwrap();
    assert!(!coord.orphans_waiting());
    coord.admit(writer).unwrap();
    drain(&mut coord);
    assert_eq!(orphan_count(&mut coord), 1);
    let mut buffer = [0u8; 5];
    assert_eq!(
        coord.read_as(writer, |r| r.read_at(
            &scope(),
            temp.id,
            temp.epoch,
            0,
            &mut buffer
        )),
        Ok(5)
    );
    // A new boot: every earlier boot's temporary is abandoned; cleanup runs only on idle
    // calls, never in a commit with a request.
    let (volume, names) = coord.into_parts();
    let volume = slatefs_testkit::mount(volume.into_device(), MountOptions::default()).unwrap();
    let mut coord = Coordinator::start_boot(volume, names, CoordinatorOptions::default()).unwrap();
    assert!(coord.orphans_waiting());
    let client = SessionId::new(coord.boot_epoch(), 9);
    coord.admit(client).unwrap();
    let before = coord.volume().generation();
    let made = request(
        &mut coord,
        client,
        1,
        Mutation::Create {
            scope: scope(),
            folder: A,
            name: b"fresh".to_vec(),
            kind: ObjectKind::File,
            expected_revision: None,
        },
    );
    assert_eq!(status(&made), STATUS_OK);
    assert_eq!(coord.volume().generation(), before + 1, "the request alone");
    assert_eq!(orphan_count(&mut coord), 1);
    drain(&mut coord);
    assert_eq!(orphan_count(&mut coord), 0);
    assert!(!coord.orphans_waiting());
    let (mut volume, _) = coord.into_parts();
    check_scrub(&mut volume).unwrap();
}

/// Fills the temporary of session (epoch, 2) past one transaction's budget, links it as `big`,
/// and returns the next sequence.
fn large_linked_file(coord: &mut Coord, temp: &ResultObject) -> u64 {
    let writer = SessionId::new(coord.boot_epoch(), 2);
    let mut sequence = 3;
    let chunk = vec![0x33u8; MAX_IO_BYTES];
    let mut at = 0;
    while at < LARGE * PAGE {
        let wrote = request(
            coord,
            writer,
            sequence,
            Mutation::Write {
                scope: scope(),
                file: temp.id,
                epoch: temp.epoch,
                offset: at,
                data: chunk.clone(),
                expected_revision: None,
            },
        );
        assert_eq!(status(&wrote), STATUS_OK);
        sequence += 1;
        at += MAX_IO_BYTES as u64;
    }
    let linked = request(
        coord,
        writer,
        sequence,
        Mutation::Link {
            scope: scope(),
            file: temp.id,
            epoch: temp.epoch,
            folder: A,
            name: b"big".to_vec(),
            expected_replaced: None,
        },
    );
    assert_eq!(status(&linked), STATUS_OK);
    assert!(
        !coord.orphans_waiting(),
        "a link with nothing replaced orphans nothing"
    );
    sequence + 1
}

#[test]
fn a_large_removal_completes_before_its_cleanup_which_runs_on_idle_calls() {
    let (mut coord, temp) = coordinator_with_temporary(coordinator_device());
    let writer = SessionId::new(coord.boot_epoch(), 2);
    let sequence = large_linked_file(&mut coord, &temp);
    let generation = coord.volume().generation();
    let removed = request(
        &mut coord,
        writer,
        sequence,
        Mutation::Remove {
            scope: scope(),
            folder: A,
            name: b"big".to_vec(),
            expected_revision: None,
        },
    );
    // `run` returned the completion right after the removal's own commit: no cleanup commit
    // came before it.
    let Disposition::Durable(outcome) = &removed.disposition else {
        panic!("{removed:?}");
    };
    assert_eq!(outcome.status, STATUS_OK);
    assert_eq!(outcome.generation, generation + 1);
    assert_eq!(coord.volume().generation(), generation + 1);
    assert!(coord.orphans_waiting());
    // Cleanup on idle calls, one commit each.
    let commits = drain(&mut coord);
    eprintln!("{LARGE} extents removed through the coordinator: {commits} idle cleanup commits");
    assert_eq!(commits as u64, LARGE.div_ceil(MAX_PAYLOAD_PAGES));
    assert_eq!(orphan_count(&mut coord), 0);
    let (mut volume, _) = coord.into_parts();
    check_scrub(&mut volume).unwrap();
}

#[test]
fn a_small_removal_schedules_no_cleanup() {
    let (mut coord, temp) = coordinator_with_temporary(coordinator_device());
    let writer = SessionId::new(coord.boot_epoch(), 2);
    let linked = request(
        &mut coord,
        writer,
        3,
        Mutation::Link {
            scope: scope(),
            file: temp.id,
            epoch: temp.epoch,
            folder: A,
            name: b"small".to_vec(),
            expected_replaced: None,
        },
    );
    assert_eq!(status(&linked), STATUS_OK);
    let removed = request(
        &mut coord,
        writer,
        4,
        Mutation::Remove {
            scope: scope(),
            folder: A,
            name: b"small".to_vec(),
            expected_revision: None,
        },
    );
    assert_eq!(status(&removed), STATUS_OK);
    assert!(!coord.orphans_waiting());
    assert!(!coord.housekeeping_pending());
}

#[test]
fn held_payload_has_one_hard_cap_at_stage_and_comes_back_on_every_exit() {
    let (mut coord, temp) = coordinator_with_temporary(coordinator_device());
    let epoch = coord.boot_epoch();
    let write = |len: usize| Mutation::Write {
        scope: scope(),
        file: temp.id,
        epoch: temp.epoch,
        offset: 0,
        data: vec![1; len],
        expected_revision: None,
    };
    let begin = |coord: &mut Coord, session: SessionId, sequence: u64| match coord
        .begin(session, sequence, RequestTag::default())
        .unwrap()
    {
        Begun::Operation(operation) => operation,
        other => panic!("{other:?}"),
    };
    // Per write and per operation: 64 KiB, TooLarge, nothing held.
    let writer = SessionId::new(epoch, 2);
    let op = begin(&mut coord, writer, 3);
    assert_eq!(
        coord.stage(op, write(MAX_IO_BYTES + 1)),
        Err(ObjectError::TooLarge)
    );
    coord.stage(op, write(40 * 1024)).unwrap();
    assert_eq!(
        coord.stage(op, write(40 * 1024)),
        Err(ObjectError::TooLarge)
    );
    assert_eq!(coord.held_payload(), 40 * 1024);
    coord.abandon(op).unwrap();
    assert_eq!(coord.held_payload(), 0);
    // The cap (default 1 MiB) holds at `stage` across sessions that begin and never commit:
    // the 17th 64 KiB stage is NoSpace and holds nothing.
    let mut begun = Vec::new();
    for n in 0..17u64 {
        let session = SessionId::new(epoch, 100 + n);
        coord.admit(session).unwrap();
        let op = begin(&mut coord, session, 1);
        let staged = coord.stage(op, write(MAX_IO_BYTES));
        if n < 16 {
            staged.unwrap();
        } else {
            assert_eq!(staged, Err(ObjectError::NoSpace));
        }
        begun.push((session, op));
    }
    assert_eq!(coord.held_payload(), DEFAULT_HELD_PAYLOAD);
    // A session holding staged bytes cannot end until its operation is dropped.
    let (first, first_op) = begun[0];
    assert_eq!(coord.end_session(first), Err(ObjectError::InvalidName));
    // `abandon` releases the bytes, leaves the session usable, and its sequence free.
    coord.abandon(first_op).unwrap();
    assert_eq!(coord.held_payload(), DEFAULT_HELD_PAYLOAD - MAX_IO_BYTES);
    let (refused, refused_op) = begun[16];
    coord.stage(refused_op, write(MAX_IO_BYTES)).unwrap();
    assert_eq!(coord.held_payload(), DEFAULT_HELD_PAYLOAD);
    let again = begin(&mut coord, first, 1);
    assert_eq!(coord.stage(again, write(1)), Err(ObjectError::NoSpace));
    coord.abandon(again).unwrap();
    coord.end_session(first).unwrap();
    // Refused at commit (a bad name): released.
    let (session, op) = begun[1];
    coord
        .stage(
            op,
            Mutation::Create {
                scope: scope(),
                folder: A,
                name: Vec::new(),
                kind: ObjectKind::File,
                expected_revision: None,
            },
        )
        .unwrap();
    assert_eq!(coord.commit(op), Err(ObjectError::InvalidName));
    assert_eq!(coord.held_payload(), DEFAULT_HELD_PAYLOAD - MAX_IO_BYTES);
    let _ = session;
    // Answered (the engine refuses another session's write to the temporary: recorded
    // NotFound): released.
    coord.commit(refused_op).unwrap();
    let done = coord.run().unwrap();
    assert_eq!(status(&done[0]), ObjectError::NotFound.status());
    assert_eq!(
        coord.held_payload(),
        DEFAULT_HELD_PAYLOAD - 2 * MAX_IO_BYTES
    );
    // A duplicate stages nothing.
    assert!(matches!(
        coord.begin(refused, 1, RequestTag::default()),
        Ok(Begun::Duplicate(_))
    ));
    // Everything else dropped: back to zero.
    for (_, op) in &begun[2..16] {
        coord.abandon(*op).unwrap();
    }
    assert_eq!(coord.held_payload(), 0);
    // The writer's own write, committed and answered durably: released.
    let wrote = request(&mut coord, writer, 3, write(MAX_IO_BYTES));
    assert_eq!(status(&wrote), STATUS_OK);
    assert_eq!(coord.held_payload(), 0);
}

#[test]
fn a_session_holds_at_most_its_limit_of_temporaries_across_a_restart() {
    let options = CoordinatorOptions {
        max_temporaries: 2,
        ..CoordinatorOptions::default()
    };
    let (coord, _) = coordinator_with_temporary_options(coordinator_device(), options);
    let epoch = coord.boot_epoch();
    let writer = SessionId::new(epoch, 2);
    let create = Mutation::CreateTemporary {
        scope: scope(),
        folder: A,
    };
    let mut coord = coord;
    assert_eq!(
        status(&request(&mut coord, writer, 3, create.clone())),
        STATUS_OK
    );
    assert_eq!(
        status(&request(&mut coord, writer, 4, create.clone())),
        ObjectError::NoSpace.status()
    );
    // Counted from the records: a same-boot restart keeps the limit.
    let (volume, names) = coord.into_parts();
    let volume = slatefs_testkit::mount(volume.into_device(), MountOptions::default()).unwrap();
    let mut coord = Coordinator::resume(volume, names, options, epoch).unwrap();
    coord.admit(writer).unwrap();
    assert_eq!(
        status(&request(&mut coord, writer, 5, create.clone())),
        ObjectError::NoSpace.status()
    );
    // Another session has its own.
    let other = SessionId::new(epoch, 3);
    coord.admit(other).unwrap();
    assert_eq!(status(&request(&mut coord, other, 1, create)), STATUS_OK);
    // The object layer's default limit.
    let mut fs = Fs::new(INCOMPAT_ORPHAN_RECORDS);
    fs.session = Some(session(1));
    for _ in 0..MAX_TEMPORARIES {
        fs.commit(|w| w.create_temporary(&scope(), A)).unwrap();
    }
    assert_eq!(
        fs.commit(|w| w.create_temporary(&scope(), A)).err(),
        Some(ObjectError::NoSpace)
    );
}

// ---------------------------------------------------------------------------------------
// Cleanup fails closed.
// ---------------------------------------------------------------------------------------

/// Plants a raw security record `orphan` (and, with `fence`, a tombstone of its incarnation).
fn plant(fs: &mut Fs, orphan: &Orphan, fence: bool) {
    fs.security_put(&orphan.key(), Some(&orphan.encode()));
    if fence {
        let mut tombstone = vec![RECORD_VERSION];
        tombstone.extend_from_slice(&fs.volume.generation().to_le_bytes());
        tombstone.extend_from_slice(&A.to_le_bytes());
        tombstone.push(1);
        fs.security_put(
            &tombstone_key(orphan.dataset, orphan.object, orphan.epoch),
            Some(&tombstone),
        );
    }
}

#[test]
fn cleanup_refuses_orphan_records_that_disagree_with_the_namespace_and_writes_nothing() {
    for (kind, fence) in [
        (OrphanKind::Unlinked, false),
        (OrphanKind::Unlinked, true),
        (OrphanKind::Temporary, false),
    ] {
        let mut fs = Fs::new(INCOMPAT_ORPHAN_RECORDS);
        let file = fs.file("named");
        fs.commit(|w| w.write_at(&scope(), file.id, file.epoch, 0, &[7; 3 * PAGE_SIZE], None))
            .unwrap();
        let orphan = Orphan {
            dataset: A,
            object: file.id,
            epoch: file.epoch,
            kind,
            session: if kind == OrphanKind::Temporary {
                SessionId::new(0, 1)
            } else {
                SessionId::from_bytes([0; 16])
            },
            cursor: 0,
        };
        plant(&mut fs, &orphan, fence);
        let generation = fs.volume.generation();
        assert_eq!(
            fs.reclaim().err(),
            Some(ObjectError::Corrupt),
            "{kind:?}, fenced {fence}"
        );
        assert_eq!(fs.volume.generation(), generation);
        // The named file is untouched.
        let found = fs.read(|r| r.lookup(&scope(), A, b"named"));
        if fence {
            assert_eq!(found.err(), Some(ObjectError::Stale));
        } else {
            let mut out = vec![0u8; 3 * PAGE_SIZE];
            assert_eq!(
                fs.read(|r| r.read_at(&scope(), file.id, file.epoch, 0, &mut out)),
                Ok(3 * PAGE_SIZE)
            );
            assert!(out.iter().all(|byte| *byte == 7));
        }
    }
    // A hidden object whose tombstone is gone: kind 1 without its fence.
    let mut fs = Fs::new(INCOMPAT_ORPHAN_RECORDS);
    let big = fs.file("big");
    fs.fill(&big, LARGE, 1);
    remove(&mut fs, "big").unwrap();
    fs.security_put(&tombstone_key(A, big.id, big.epoch), None);
    let generation = fs.volume.generation();
    assert_eq!(fs.reclaim().err(), Some(ObjectError::Corrupt));
    assert_eq!(fs.volume.generation(), generation);
}

#[test]
fn the_final_batch_refuses_an_extent_left_below_the_cursor() {
    let mut fs = Fs::new(INCOMPAT_ORPHAN_RECORDS);
    let big = fs.file("big");
    fs.fill(&big, LARGE, 1);
    remove(&mut fs, "big").unwrap();
    fs.reclaim().unwrap();
    fs.reclaim().unwrap();
    assert_eq!(fs.orphans()[0].cursor, 2 * MAX_PAYLOAD_PAGES);
    // An extent below the cursor (a bug, or damage): the final batch must not leak it.
    plant_extent(&mut fs, big.id, 3);
    let generation = fs.volume.generation();
    assert_eq!(fs.reclaim().err(), Some(ObjectError::Corrupt));
    assert_eq!(fs.volume.generation(), generation);
    assert!(fs
        .findings()
        .contains(&NamespaceFinding::ExtentBelowCursor {
            dataset: A,
            object: big.id,
            index: 3
        }));
}

/// Plants an extent record of `file` at logical page `index` with a real payload page.
fn plant_extent(fs: &mut Fs, file: u64, index: u64) {
    fs.volume
        .commit(|tx| {
            let mut record = tx.volume_record();
            record.extent_id_high_water += 1;
            let id = record.extent_id_high_water;
            tx.set_volume_record(record)?;
            let parts = tx.parts();
            let mut dkey = vec![DIRECTORY_DATASET_TAG];
            dkey.extend_from_slice(&A.to_be_bytes());
            let mut dvalue = parts.directory.get(parts.store, &dkey)?.unwrap();
            let root = PageRef::decode(&dvalue[1..1 + PAGE_REF_BYTES])?;
            let mut data = BTree::open(TreeIdentity::new(TreeId::DatasetData, A)?, root)?;
            let page = parts.space.allocate_payload_page()?;
            let bytes = vec![9u8; PAGE_SIZE];
            PageStore::write_page(parts.store, page, &bytes)?;
            let extent = Extent {
                index,
                id,
                page,
                birth: parts.generation,
                crc: crc32c(&bytes),
            };
            data.insert(
                parts.store,
                parts.space,
                parts.generation,
                &extent_key(file, index),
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
fn an_inconsistent_orphan_record_stops_the_coordinator_loudly_and_fails_closed() {
    let device = coordinator_device();
    let (mut coord, _) = coordinator_with_temporary(device);
    let admin = SessionId::new(coord.boot_epoch(), 1);
    let made = request(
        &mut coord,
        admin,
        2,
        Mutation::Create {
            scope: scope(),
            folder: A,
            name: b"named".to_vec(),
            kind: ObjectKind::File,
            expected_revision: None,
        },
    );
    let named = ok_object(&made);
    // A kind 1 record planted on the live, named, unfenced file.
    let orphan = Orphan {
        dataset: A,
        object: named.id,
        epoch: named.epoch,
        kind: OrphanKind::Unlinked,
        session: SessionId::from_bytes([0; 16]),
        cursor: 0,
    };
    coord
        .volume_mut()
        .commit(|tx| {
            let parts = tx.parts();
            parts
                .security
                .insert(
                    parts.store,
                    parts.space,
                    parts.generation,
                    &orphan.key(),
                    &orphan.encode(),
                )
                .map(|_| ())
        })
        .unwrap();
    // The next open finds the planted record (#550's open-time pass): failed closed at once,
    // before the boot-epoch commit, so nothing is written.
    let (volume, names) = coord.into_parts();
    let volume = slatefs_testkit::mount(volume.into_device(), MountOptions::default()).unwrap();
    let generation = volume.generation();
    let mut coord = Coordinator::start_boot(volume, names, CoordinatorOptions::default()).unwrap();
    assert_eq!(coord.cleanup_error(), Some(ObjectError::Corrupt));
    assert!(!coord.orphans_waiting());
    assert_eq!(coord.volume().generation(), generation, "nothing written");
    assert!(!coord.is_poisoned());
    // Fail closed: no mutation, and (owner ruling 2026-12-08, #550) no client read either;
    // the administrative inspection still reads.
    let client = SessionId::new(coord.boot_epoch(), 5);
    assert_eq!(coord.admit(client), Err(ObjectError::Corrupt));
    assert_eq!(coord.run_once(), Err(ObjectError::Corrupt));
    assert_eq!(
        coord
            .read(|r| r.lookup(&scope(), A, b"named"))
            .map(|i| i.id),
        Err(ObjectError::Corrupt)
    );
    assert_eq!(
        coord
            .read_for_inspection(|r| r.lookup(&scope(), A, b"named"))
            .map(|i| i.id),
        Ok(named.id)
    );
}

#[test]
fn link_refuses_a_removed_folder_and_writes_nothing() {
    let mut fs = Fs::new(INCOMPAT_ORPHAN_RECORDS);
    let folder = fs
        .commit(|w| w.create(&scope(), A, b"d", ObjectKind::Folder, None))
        .unwrap();
    fs.session = Some(session(1));
    let temp = fs.commit(|w| w.create_temporary(&scope(), A)).unwrap();
    fs.commit(|w| w.remove(&scope(), A, b"d", None)).unwrap();
    let generation = fs.volume.generation();
    assert_eq!(
        fs.commit(|w| w.link(&scope(), temp.id, temp.epoch, folder.id, b"x", None))
            .err(),
        Some(ObjectError::NotFound)
    );
    // Through a scope anchored at the removed folder: the grant no longer stands.
    let inside = Scope::folder(A, folder.id, folder.epoch);
    assert!(fs
        .commit(|w| w.link(&inside, temp.id, temp.epoch, folder.id, b"x", None))
        .is_err());
    assert_eq!(fs.volume.generation(), generation);
    assert_eq!(fs.orphans().len(), 1);
}

#[test]
fn abandonment_frees_nothing_in_the_commit_that_fences_and_a_control_that_does_is_caught() {
    for control in [false, true] {
        let mut fs = Fs::new(INCOMPAT_ORPHAN_RECORDS);
        fs.faults.free_with_abandonment = control;
        fs.session = Some(session(1));
        let temp = fs.commit(|w| w.create_temporary(&scope(), A)).unwrap();
        fs.commit(|w| w.write_at(&scope(), temp.id, temp.epoch, 0, &[3; 2 * PAGE_SIZE], None))
            .unwrap();
        let pages: Vec<u64> = fs
            .read(|r| r.extent_map(&scope(), temp.id, temp.epoch, 0, 64))
            .unwrap()
            .iter()
            .map(|extent| extent.page)
            .collect();
        assert_eq!(pages.len(), 2);
        let (_, committed) = fs.reclaim().unwrap();
        let Committed::Published { summary, .. } = committed else {
            panic!("nothing published");
        };
        let freed = pages.iter().any(|page| summary.retired.contains(*page));
        // The fence must be durable before any page of the incarnation is released (the
        // order section 5 asks of key removal, #546).
        assert_eq!(freed, control, "control {control}");
    }
}

// ---------------------------------------------------------------------------------------
// A crash during a session end's abandonment.
// ---------------------------------------------------------------------------------------

#[test]
fn a_crash_during_a_session_end_leaves_the_temporary_live_or_fenced_never_between() {
    let started = std::time::Instant::now();
    let clean = coordinator_device();
    let (mut coord, _) = coordinator_with_temporary(clean.clone());
    let start = clean.log().len();
    coord.end_session(SessionId::new(1, 2)).unwrap();
    let end = clean.log().len();
    let mut rng = Rng(SEED + 2);
    let (mut points, mut cases) = (0, 0);
    let (mut live, mut fenced) = (0, 0);
    for at in start..=end {
        let device = formatted_with(
            &DISK,
            INCOMPAT_OUTCOME_RECORDS | INCOMPAT_ORPHAN_RECORDS,
            crash_config(at),
        );
        let (mut coord, temp) = coordinator_with_temporary(device.clone());
        let _ = coord.end_session(SessionId::new(1, 2));
        points += 1;
        for plan in plans(&device, 1, &mut rng) {
            cases += 1;
            let image = device.crash_image(&plan);
            let volume =
                slatefs_testkit::mount(DISK.device_from_image(&image), MountOptions::default())
                    .unwrap();
            let mut coord =
                Coordinator::resume(volume, Nfc, CoordinatorOptions::default(), 1).unwrap();
            let writer = SessionId::new(1, 2);
            // The session's outcome record is still there (retirement comes later).
            assert_eq!(coord.inquire(writer, 2).map(|o| o.status), Ok(STATUS_OK));
            let found = check_orphan_records(coord.volume_mut()).unwrap();
            assert_eq!(found.len(), 1, "op {at}");
            coord.admit(writer).unwrap();
            let mut buffer = [0u8; 5];
            let read = coord.read_as(writer, |r| {
                r.read_at(&scope(), temp.id, temp.epoch, 0, &mut buffer)
            });
            match found[0].kind {
                OrphanKind::Temporary => {
                    live += 1;
                    assert_eq!(read, Ok(5), "op {at}");
                }
                OrphanKind::Unlinked => {
                    fenced += 1;
                    assert_eq!(read, Err(ObjectError::NotFound), "op {at}");
                }
            }
            drain(&mut coord);
            let (mut volume, _) = coord.into_parts();
            check_scrub(&mut volume).unwrap_or_else(|e| panic!("op {at}: {e}"));
        }
    }
    eprintln!(
        "{points} crash points, {cases} cases ({live} live, {fenced} fenced) in {:.2?}",
        started.elapsed()
    );
    assert!(live > 0 && fenced > 0);
}

// ---------------------------------------------------------------------------------------
// Second review: N1 (readers know the features), N2 (session ends of any size, no stranded
// requests), N3 (device errors during cleanup are not corruption).
// ---------------------------------------------------------------------------------------

#[test]
fn n1_no_public_reader_of_a_bit_2_volume_reaches_a_temporary() {
    // `ObjectReader::new` is crate-private now: every public reader takes the feature words
    // from the volume. Each is tried, with no session and with another session.
    let (mut coord, temp) = coordinator_with_temporary(coordinator_device());
    let epoch = coord.boot_epoch();
    let stranger = SessionId::new(epoch, 3);
    coord.admit(stranger).unwrap();
    let probe = |r: &mut ObjectReader<'_>| -> Vec<Option<ObjectError>> {
        let mut buffer = [0u8; 5];
        vec![
            r.read_at(&scope(), temp.id, temp.epoch, 0, &mut buffer)
                .err(),
            r.inspect(&scope(), temp.id).err(),
            r.open(&scope(), temp.id, temp.epoch).err(),
            r.within(&scope(), temp.id).err(),
        ]
    };
    let refused = vec![Some(ObjectError::NotFound); 4];
    assert_eq!(
        coord.read(|r| Ok(probe(r))).unwrap(),
        refused,
        "Coordinator::read"
    );
    assert_eq!(
        coord.read_as(stranger, |r| Ok(probe(r))).unwrap(),
        refused,
        "read_as"
    );
    let (mut volume, _) = coord.into_parts();
    assert_eq!(
        read_objects(&mut volume, &Nfc, |r| Ok(probe(r))).unwrap(),
        refused,
        "read_objects"
    );
    let from_writer = commit_objects(&mut volume, &Nfc, |w| Ok(probe(&mut w.reader())))
        .unwrap()
        .0;
    assert_eq!(from_writer, refused, "ObjectWriter::reader");
}

#[test]
fn n6_only_abandonment_writes_a_tombstone_with_no_placeable_parent() {
    let mut fs = Fs::new(INCOMPAT_ORPHAN_RECORDS);
    let root = fs.read(|r| r.inspect(&scope(), A)).unwrap();
    let generation = fs.volume.generation();
    // Fencing an object with parent 0 (a dataset's root folder) is refused before writing.
    assert_eq!(
        fs.commit(|w| w.fence_for_test(&root)).err(),
        Some(ObjectError::Corrupt)
    );
    assert_eq!(fs.volume.generation(), generation);
    // An ordinary file is fenced with its real folder, and stays placeable (`Stale`).
    let file = fs.file("f");
    fs.commit(|w| w.fence_for_test(&file)).unwrap();
    assert_eq!(
        fs.read(|r| r.open(&scope(), file.id, file.epoch)).err(),
        Some(ObjectError::Stale)
    );
}

#[test]
fn n2_a_session_with_more_temporaries_than_the_cap_ends_and_strands_no_one() {
    let wide = CoordinatorOptions {
        max_temporaries: 64,
        ..CoordinatorOptions::default()
    };
    let (mut coord, _) = coordinator_with_temporary_options(coordinator_device(), wide);
    let epoch = coord.boot_epoch();
    let writer = SessionId::new(epoch, 2);
    let create = Mutation::CreateTemporary {
        scope: scope(),
        folder: A,
    };
    for sequence in 3..5 {
        let Begun::Operation(op) = coord
            .begin(writer, sequence, RequestTag::default())
            .unwrap()
        else {
            panic!("duplicate");
        };
        for _ in 0..8 {
            coord.stage(op, create.clone()).unwrap();
        }
        coord.commit(op).unwrap();
        assert_eq!(status(&coord.run().unwrap()[0]), STATUS_OK);
    }
    // 17 temporaries; a same-boot restart lowers the cap to 16.
    let (volume, names) = coord.into_parts();
    let volume = slatefs_testkit::mount(volume.into_device(), MountOptions::default()).unwrap();
    let mut coord =
        Coordinator::resume(volume, names, CoordinatorOptions::default(), epoch).unwrap();
    coord.admit(writer).unwrap();
    let other = SessionId::new(epoch, 3);
    coord.admit(other).unwrap();
    let Begun::Operation(op) = coord.begin(other, 1, RequestTag::default()).unwrap() else {
        panic!("duplicate");
    };
    coord
        .stage(
            op,
            Mutation::Create {
                scope: scope(),
                folder: A,
                name: b"other".to_vec(),
                kind: ObjectKind::File,
                expected_revision: None,
            },
        )
        .unwrap();
    coord.commit(op).unwrap();
    // A count above the cap is work, not corruption.
    coord.end_session(writer).unwrap();
    assert_eq!(coord.cleanup_error(), None);
    let found = check_orphan_records(coord.volume_mut()).unwrap();
    assert_eq!(found.len(), 17);
    assert!(found.iter().all(|o| o.kind == OrphanKind::Unlinked));
    assert_eq!(status(&coord.run().unwrap()[0]), STATUS_OK);
    drain(&mut coord);
    assert_eq!(orphan_count(&mut coord), 0);
}

#[test]
fn n2_when_the_coordinator_fails_closed_every_queued_and_begun_request_is_answered() {
    let device = coordinator_device();
    let (mut coord, _) = coordinator_with_temporary(device);
    let epoch = coord.boot_epoch();
    // A kind 1 record planted on a live, named file, on the live coordinator (an open would
    // find it at once, #550): cleanup will meet it.
    let admin = SessionId::new(epoch, 1);
    let named = ok_object(&request(
        &mut coord,
        admin,
        2,
        Mutation::Create {
            scope: scope(),
            folder: A,
            name: b"named".to_vec(),
            kind: ObjectKind::File,
            expected_revision: None,
        },
    ));
    let orphan = Orphan {
        dataset: A,
        object: named.id,
        epoch: named.epoch,
        kind: OrphanKind::Unlinked,
        session: SessionId::from_bytes([0; 16]),
        cursor: 0,
    };
    // A queued request of one session and a begun one of another; the planted record is
    // written on the live coordinator after they began.
    let epoch = coord.boot_epoch();
    let queued = SessionId::new(epoch, 10);
    let begun = SessionId::new(epoch, 11);
    coord.admit(queued).unwrap();
    coord.admit(begun).unwrap();
    let Begun::Operation(op_q) = coord.begin(queued, 1, RequestTag::default()).unwrap() else {
        panic!()
    };
    coord
        .stage(
            op_q,
            Mutation::Write {
                scope: scope(),
                file: named.id,
                epoch: named.epoch,
                offset: 0,
                data: vec![1; 100],
                expected_revision: None,
            },
        )
        .unwrap();
    coord.commit(op_q).unwrap();
    let Begun::Operation(op_b) = coord.begin(begun, 1, RequestTag::default()).unwrap() else {
        panic!()
    };
    coord
        .stage(
            op_b,
            Mutation::Write {
                scope: scope(),
                file: named.id,
                epoch: named.epoch,
                offset: 0,
                data: vec![2; 50],
                expected_revision: None,
            },
        )
        .unwrap();
    // Run the queued request first, then go idle and fail closed.
    assert_eq!(status(&coord.run().unwrap()[0]), STATUS_OK);
    let Begun::Operation(op_q2) = coord.begin(queued, 2, RequestTag::default()).unwrap() else {
        panic!()
    };
    coord
        .stage(
            op_q2,
            Mutation::Truncate {
                scope: scope(),
                file: named.id,
                epoch: named.epoch,
                length: 0,
                expected_revision: None,
            },
        )
        .unwrap();
    coord
        .volume_mut()
        .commit(|tx| {
            let parts = tx.parts();
            parts
                .security
                .insert(
                    parts.store,
                    parts.space,
                    parts.generation,
                    &orphan.key(),
                    &orphan.encode(),
                )
                .map(|_| ())
        })
        .unwrap();
    // A session that ends with a temporary: its abandonment writes a kind 1 record, so cleanup
    // has work and an idle call meets the planted record too.
    let ender = SessionId::new(epoch, 12);
    coord.admit(ender).unwrap();
    let made = request(
        &mut coord,
        ender,
        1,
        Mutation::CreateTemporary {
            scope: scope(),
            folder: A,
        },
    );
    assert_eq!(status(&made), STATUS_OK);
    coord.end_session(ender).unwrap();
    assert!(coord.orphans_waiting());
    // Not committed yet: housekeeping runs on idle calls (an empty queue); the ended session's
    // record retires first, then cleanup meets the planted record.
    for _ in 0..4 {
        if coord.cleanup_error().is_some() {
            break;
        }
        assert!(coord.run_once().unwrap().is_empty());
    }
    assert_eq!(coord.cleanup_error(), Some(ObjectError::Corrupt));
    // Every begun operation has a definite answer, and nothing is held.
    let answered = coord.run_once().unwrap();
    let mut operations: Vec<_> = answered.iter().map(|c| c.operation).collect();
    operations.sort();
    let mut expected = vec![op_b, op_q2];
    expected.sort();
    assert_eq!(operations, expected);
    for completion in &answered {
        assert_eq!(
            completion.disposition,
            Disposition::Refused(ObjectError::Corrupt)
        );
    }
    assert_eq!(coord.held_payload(), 0);
    assert_eq!(coord.run_once(), Err(ObjectError::Corrupt));
}

#[test]
fn a_coordinator_failing_closed_answers_its_begun_operations_in_operation_order() {
    // #711: begun operations are kept in `OperationId` order; the answers of a fail-closed
    // coordinator come out in that order, as a map keyed by ID gave them, not in session order.
    let device = coordinator_device();
    let (mut coord, _) = coordinator_with_temporary(device);
    let epoch = coord.boot_epoch();
    let admin = SessionId::new(epoch, 1);
    let named = ok_object(&request(
        &mut coord,
        admin,
        2,
        Mutation::Create {
            scope: scope(),
            folder: A,
            name: b"named".to_vec(),
            kind: ObjectKind::File,
            expected_revision: None,
        },
    ));
    let write = |byte: u8| Mutation::Write {
        scope: scope(),
        file: named.id,
        epoch: named.epoch,
        offset: 0,
        data: vec![byte; 10],
        expected_revision: None,
    };
    // Begun in an order unlike the sessions' order.
    let sessions: Vec<SessionId> = [24, 21, 25, 22, 23]
        .into_iter()
        .map(|number| SessionId::new(epoch, number))
        .collect();
    let mut begun = Vec::new();
    for (at, session) in sessions.iter().enumerate() {
        coord.admit(*session).unwrap();
        let Begun::Operation(operation) = coord.begin(*session, 1, RequestTag::default()).unwrap()
        else {
            panic!()
        };
        coord.stage(operation, write(at as u8)).unwrap();
        begun.push((*session, operation));
    }
    // One from the middle is committed and answered; another from the middle is abandoned and
    // begun again, so its new, higher ID now comes last.
    let (_, committed) = begun.remove(1);
    coord.commit(committed).unwrap();
    let done = coord.run().unwrap();
    assert_eq!(done.len(), 1);
    assert_eq!(done[0].operation, committed);
    let (again, abandoned) = begun.remove(1);
    coord.abandon(abandoned).unwrap();
    let Begun::Operation(renewed) = coord.begin(again, 1, RequestTag::default()).unwrap() else {
        panic!()
    };
    coord.stage(renewed, write(9)).unwrap();
    begun.push((again, renewed));
    assert!(renewed > abandoned);
    // A kind 1 record planted on the live, named file: cleanup meets it and fails closed.
    let orphan = Orphan {
        dataset: A,
        object: named.id,
        epoch: named.epoch,
        kind: OrphanKind::Unlinked,
        session: SessionId::from_bytes([0; 16]),
        cursor: 0,
    };
    coord
        .volume_mut()
        .commit(|tx| {
            let parts = tx.parts();
            parts
                .security
                .insert(
                    parts.store,
                    parts.space,
                    parts.generation,
                    &orphan.key(),
                    &orphan.encode(),
                )
                .map(|_| ())
        })
        .unwrap();
    let ender = SessionId::new(epoch, 30);
    coord.admit(ender).unwrap();
    let made = request(
        &mut coord,
        ender,
        1,
        Mutation::CreateTemporary {
            scope: scope(),
            folder: A,
        },
    );
    assert_eq!(status(&made), STATUS_OK);
    coord.end_session(ender).unwrap();
    for _ in 0..4 {
        if coord.cleanup_error().is_some() {
            break;
        }
        assert!(coord.run_once().unwrap().is_empty());
    }
    assert_eq!(coord.cleanup_error(), Some(ObjectError::Corrupt));
    // Unsorted: the answers come out in ascending operation ID, which is begin order here.
    let answered = coord.run_once().unwrap();
    let operations: Vec<_> = answered.iter().map(|c| c.operation).collect();
    let expected: Vec<_> = begun.iter().map(|(_, operation)| *operation).collect();
    assert_eq!(operations, expected);
    assert!(operations.windows(2).all(|pair| pair[0] < pair[1]));
    for (completion, (session, _)) in answered.iter().zip(&begun) {
        assert_eq!(completion.session, *session);
        assert_eq!(
            completion.disposition,
            Disposition::Refused(ObjectError::Corrupt)
        );
    }
    assert_eq!(coord.held_payload(), 0);
}

/// A device whose read number `fail_at` (counted from when it is set) fails once.
struct FlakyReads {
    inner: FaultDevice,
    reads: std::rc::Rc<std::cell::Cell<u64>>,
    fail_at: std::rc::Rc<std::cell::Cell<Option<u64>>>,
    /// While set, every read fails.
    failing: std::rc::Rc<std::cell::Cell<bool>>,
}

impl BlockDevice for FlakyReads {
    fn geometry(&self) -> clean_slate_block::BlockGeometry {
        self.inner.geometry()
    }

    fn read_blocks(
        &mut self,
        lba: u64,
        blocks: u32,
        buffer: &mut [u8],
    ) -> Result<(), clean_slate_block::BlockIoError> {
        let read = self.reads.get();
        self.reads.set(read + 1);
        if self.failing.get() {
            return Err(clean_slate_block::BlockIoError::Transport(
                clean_slate_block::BlockTransportError::DeviceFault,
            ));
        }
        if self.fail_at.get() == Some(read) {
            self.fail_at.set(None);
            return Err(clean_slate_block::BlockIoError::Transport(
                clean_slate_block::BlockTransportError::DeviceFault,
            ));
        }
        self.inner.read_blocks(lba, blocks, buffer)
    }

    fn write_blocks(
        &mut self,
        lba: u64,
        blocks: u32,
        buffer: &[u8],
    ) -> Result<(), clean_slate_block::BlockIoError> {
        self.inner.write_blocks(lba, blocks, buffer)
    }

    fn flush(&mut self) -> Result<(), clean_slate_block::BlockIoError> {
        self.inner.flush()
    }
}

/// Boot 2 of a volume holding a temporary of boot 1 (cleanup work), on a device without a
/// cache whose `fail_at`-th read after `start_boot` fails once (`None`: never). Runs one idle
/// call and returns the coordinator, the temporary, the reads that call made and whether
/// the failure fired.
fn flaky_cleanup(fail_at: Option<u64>) -> (Coordinator<FlakyReads, Nfc>, ResultObject, u64, bool) {
    let (coord, temp) = coordinator_with_temporary(coordinator_device());
    let (volume, _) = coord.into_parts();
    let reads = std::rc::Rc::new(std::cell::Cell::new(0));
    let fail = std::rc::Rc::new(std::cell::Cell::new(None));
    let flaky = FlakyReads {
        inner: volume.into_device(),
        reads: reads.clone(),
        fail_at: fail.clone(),
        failing: std::rc::Rc::new(std::cell::Cell::new(false)),
    };
    let volume = Volume::mount_with_cache(flaky, MountOptions::default(), 0).unwrap();
    let mut coord = Coordinator::start_boot(volume, Nfc, CoordinatorOptions::default()).unwrap();
    assert!(coord.orphans_waiting());
    let before = reads.get();
    fail.set(fail_at.map(|at| before + at));
    assert_eq!(coord.run_once(), Ok(Vec::new()));
    let fired = fail_at.is_some() && fail.get().is_none();
    fail.set(None);
    (coord, temp, reads.get() - before, fired)
}

#[test]
fn n3_a_read_error_during_cleanup_is_retried_not_taken_for_corruption() {
    let (_, _, reads, _) = flaky_cleanup(None);
    assert!(reads > 0);
    let (mut retried, mut poisoned) = (0, 0);
    for at in 0..reads {
        let (mut coord, temp, _, fired) = flaky_cleanup(Some(at));
        assert!(fired, "read {at}");
        assert_eq!(
            coord.cleanup_error(),
            None,
            "read {at}: a device error is not corruption"
        );
        if coord.is_poisoned() {
            // After the writes started, exactly as a client commit hitting it.
            poisoned += 1;
            continue;
        }
        retried += 1;
        // A later idle call completes the cleanup; nothing was half-applied.
        while coord.housekeeping_pending() {
            coord.run_once().unwrap();
        }
        assert_eq!(
            check_orphan_records(coord.volume_mut()).unwrap().len(),
            0,
            "read {at}"
        );
        assert_eq!(
            coord.read(|r| r.open(&scope(), temp.id, temp.epoch)).err(),
            Some(ObjectError::NotFound)
        );
        let (mut volume, _) = coord.into_parts();
        check_scrub(&mut volume).unwrap();
    }
    eprintln!("{reads} read positions: {retried} retried, {poisoned} poisoned the writer");
    assert!(retried > 0);
}

#[test]
fn n5_a_temporary_is_refused_over_an_existing_unlinked_record() {
    let mut fs = Fs::new(INCOMPAT_ORPHAN_RECORDS);
    // The next object ID, with a stray kind 1 record already naming it.
    let next = fs
        .read(|r| r.volume_record())
        .unwrap()
        .object_epoch_high_water
        + 1;
    let stray = Orphan {
        dataset: A,
        object: OBJECT_ID_BASE + next,
        epoch: next,
        kind: OrphanKind::Unlinked,
        session: SessionId::from_bytes([0; 16]),
        cursor: 0,
    };
    fs.security_put(&stray.key(), Some(&stray.encode()));
    fs.session = Some(session(1));
    let generation = fs.volume.generation();
    assert_eq!(
        fs.commit(|w| w.create_temporary(&scope(), A)).err(),
        Some(ObjectError::Corrupt)
    );
    assert_eq!(fs.volume.generation(), generation);
}

// ---------------------------------------------------------------------------------------
// Third review: R1 (the session binding is the coordinator's), R2 (no silent retry for ever).
// ---------------------------------------------------------------------------------------

#[test]
fn r1_no_caller_but_the_owning_admitted_session_reaches_a_live_temporary() {
    // `set_session` is crate-private: only `read_as` (after its admission checks) and the
    // coordinator (per request) present a session. Every public path, as anyone else:
    let (mut coord, temp) = coordinator_with_temporary(coordinator_device());
    let epoch = coord.boot_epoch();
    let stranger = SessionId::new(epoch, 3);
    coord.admit(stranger).unwrap();
    let mut buffer = [0u8; 5];
    // Reads: `Coordinator::read` (no session) and `read_as` (another admitted session).
    for read in [
        coord.read(|r| r.read_at(&scope(), temp.id, temp.epoch, 0, &mut buffer)),
        coord.read_as(stranger, |r| {
            r.read_at(&scope(), temp.id, temp.epoch, 0, &mut buffer)
        }),
    ] {
        assert_eq!(read, Err(ObjectError::NotFound));
    }
    assert_eq!(
        coord.read(|r| r.inspect(&scope(), temp.id)).err(),
        Some(ObjectError::NotFound)
    );
    // Requests of another session: write, truncate, link, all recorded NotFound.
    let mutations = [
        Mutation::Write {
            scope: scope(),
            file: temp.id,
            epoch: temp.epoch,
            offset: 0,
            data: b"x".to_vec(),
            expected_revision: None,
        },
        Mutation::Truncate {
            scope: scope(),
            file: temp.id,
            epoch: temp.epoch,
            length: 0,
            expected_revision: None,
        },
        Mutation::Link {
            scope: scope(),
            file: temp.id,
            epoch: temp.epoch,
            folder: A,
            name: b"stolen".to_vec(),
            expected_replaced: None,
        },
    ];
    for (sequence, mutation) in (1..).zip(mutations) {
        let done = request(&mut coord, stranger, sequence, mutation);
        assert_eq!(status(&done), ObjectError::NotFound.status());
    }
    // Below the coordinator: `read_objects` and `commit_objects` present no session at all.
    let (mut volume, _) = coord.into_parts();
    assert_eq!(
        read_objects(&mut volume, &Nfc, |r| r.read_at(
            &scope(),
            temp.id,
            temp.epoch,
            0,
            &mut buffer
        )),
        Err(ObjectError::NotFound)
    );
    let generation = volume.generation();
    for attempt in 0..4 {
        let result = commit_objects(&mut volume, &Nfc, |w| match attempt {
            0 => w
                .write_at(&scope(), temp.id, temp.epoch, 0, b"x", None)
                .map(|_| ()),
            1 => w
                .truncate(&scope(), temp.id, temp.epoch, 0, None)
                .map(|_| ()),
            2 => w
                .link(&scope(), temp.id, temp.epoch, A, b"x", None)
                .map(|_| ()),
            _ => w.reader().inspect(&scope(), temp.id).map(|_| ()),
        });
        assert!(result.is_err(), "attempt {attempt}");
    }
    assert_eq!(volume.generation(), generation, "nothing written");
    // The owner still reads it.
    let volume = slatefs_testkit::mount(volume.into_device(), MountOptions::default()).unwrap();
    let mut coord = Coordinator::resume(volume, Nfc, CoordinatorOptions::default(), epoch).unwrap();
    let owner = SessionId::new(epoch, 2);
    coord.admit(owner).unwrap();
    assert_eq!(
        coord.read_as(owner, |r| r.read_at(
            &scope(),
            temp.id,
            temp.epoch,
            0,
            &mut buffer
        )),
        Ok(5)
    );
}

/// The coordinator device with dataset A and a `LARGE`-extent file unlinked (a kind 1
/// orphan), with `plant` applied to the hidden file's extents (its pages, in index order) and
/// the device handed back.
fn unlinked_with(plant: impl FnOnce(&mut Fs, &ObjectInfo, &[Extent])) -> FaultDevice {
    let mut fs = Fs::on(coordinator_device());
    let big = fs.file("big");
    fs.fill(&big, LARGE, 1);
    let extents: Vec<Extent> = fs
        .read(|r| {
            let mut all = Vec::new();
            while (all.len() as u64) < LARGE {
                let from = all.last().map_or(0, |e: &Extent| e.index + 1);
                all.extend(r.extent_map(&scope(), big.id, big.epoch, from, 64)?);
            }
            Ok(all)
        })
        .unwrap();
    remove(&mut fs, "big").unwrap();
    plant(&mut fs, &big, &extents);
    fs.volume.into_device()
}

/// Writes `value` as the extent record of `file`'s logical page `index`, raw.
fn plant_extent_value(fs: &mut Fs, file: u64, index: u64, value: &[u8]) {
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

/// Boots `device` and makes up to `calls` idle `run_once` calls; returns the coordinator.
fn idle_calls(device: FaultDevice, calls: usize) -> Coord {
    let volume = slatefs_testkit::mount(device, MountOptions::default()).unwrap();
    let mut coord = Coordinator::start_boot(volume, Nfc, CoordinatorOptions::default()).unwrap();
    for _ in 0..calls {
        if coord.cleanup_error().is_some() || coord.is_poisoned() {
            break;
        }
        coord.run_once().unwrap();
    }
    coord
}

#[test]
fn r2_an_undecodable_extent_of_an_unlinked_file_stops_cleanup_loudly() {
    let device = unlinked_with(|fs, big, _| {
        plant_extent_value(fs, big.id, 3, &[RECORD_VERSION, 0, 0]);
    });
    let coord = idle_calls(device, 1);
    assert_eq!(coord.cleanup_error(), Some(ObjectError::Corrupt));
    assert!(!coord.is_poisoned());
}

#[test]
fn r2_an_extent_naming_a_page_another_extent_holds_stops_cleanup_loudly() {
    let device = unlinked_with(|fs, big, extents| {
        let doubled = Extent {
            page: extents[4].page,
            ..extents[5]
        };
        plant_extent_value(fs, big.id, 5, &encode_extent(&doubled));
    });
    let coord = idle_calls(device, 1);
    assert_eq!(coord.cleanup_error(), Some(ObjectError::Corrupt));
}

#[test]
fn r2_a_failure_that_never_clears_suspends_housekeeping_and_clients_carry_on() {
    let (coord, temp) = coordinator_with_temporary(coordinator_device());
    let (volume, _) = coord.into_parts();
    let failing = std::rc::Rc::new(std::cell::Cell::new(false));
    let flaky = FlakyReads {
        inner: volume.into_device(),
        reads: std::rc::Rc::new(std::cell::Cell::new(0)),
        fail_at: std::rc::Rc::new(std::cell::Cell::new(None)),
        failing: failing.clone(),
    };
    let volume = Volume::mount_with_cache(flaky, MountOptions::default(), 0).unwrap();
    let mut coord = Coordinator::start_boot(volume, Nfc, CoordinatorOptions::default()).unwrap();
    assert!(coord.orphans_waiting());
    // A begun and a queued client request, around a device that fails every read.
    let begun = SessionId::new(coord.boot_epoch(), 9);
    let queued = SessionId::new(coord.boot_epoch(), 10);
    coord.admit(begun).unwrap();
    coord.admit(queued).unwrap();
    let Begun::Operation(begun_op) = coord.begin(begun, 1, RequestTag::default()).unwrap() else {
        panic!()
    };
    let create = |name: &str| Mutation::Create {
        scope: scope(),
        folder: A,
        name: name.as_bytes().to_vec(),
        kind: ObjectKind::File,
        expected_revision: None,
    };
    coord.stage(begun_op, create("begun")).unwrap();
    failing.set(true);
    let mut calls = 0;
    while coord.housekeeping_failed().is_none() && calls < 10 {
        coord.run_once().unwrap();
        calls += 1;
    }
    assert_eq!(
        calls, HOUSEKEEPING_FAILURE_BOUND as usize,
        "suspended after the bound"
    );
    // Reported, not fatal: the real error, no fail-closed state.
    assert!(coord.housekeeping_failed().is_some());
    assert_eq!(coord.cleanup_error(), None);
    assert!(!coord.is_poisoned());
    // Suspended: idle calls do nothing, nothing is answered `Refused(Corrupt)`.
    let generation = coord.volume().generation();
    for _ in 0..5 {
        assert_eq!(coord.run_once(), Ok(Vec::new()));
    }
    assert_eq!(coord.volume().generation(), generation);
    // The device recovers: both client requests commit.
    failing.set(false);
    coord.commit(begun_op).unwrap();
    let Begun::Operation(queued_op) = coord.begin(queued, 1, RequestTag::default()).unwrap() else {
        panic!()
    };
    coord.stage(queued_op, create("queued")).unwrap();
    coord.commit(queued_op).unwrap();
    let done = coord.run().unwrap();
    assert_eq!(done.len(), 2);
    for completion in &done {
        assert_eq!(status(completion), STATUS_OK);
    }
    assert_eq!(coord.held_payload(), 0);
    // The published group lifted the suspension: idle calls finish the cleanup and clear it.
    let mut idle = 0;
    while coord.housekeeping_pending() {
        coord.run_once().unwrap();
        idle += 1;
        assert!(idle < 20, "cleanup does not finish");
    }
    assert_eq!(coord.housekeeping_failed(), None);
    assert!(check_orphan_records(coord.volume_mut()).unwrap().is_empty());
    assert_eq!(
        coord.read(|r| r.open(&scope(), temp.id, temp.epoch)).err(),
        Some(ObjectError::NotFound)
    );
}

#[test]
fn retention_under_a_device_failure_waits_and_never_fails_a_client() {
    // Boot 1 holds outcome records; on boot 3 they are retired (#544's retention).
    let (coord, _) = coordinator_with_temporary(coordinator_device());
    let (volume, _) = coord.into_parts();
    let volume = slatefs_testkit::mount(volume.into_device(), MountOptions::default()).unwrap();
    let coord = Coordinator::start_boot(volume, Nfc, CoordinatorOptions::default()).unwrap();
    let (volume, _) = coord.into_parts();
    let failing = std::rc::Rc::new(std::cell::Cell::new(false));
    let flaky = FlakyReads {
        inner: volume.into_device(),
        reads: std::rc::Rc::new(std::cell::Cell::new(0)),
        fail_at: std::rc::Rc::new(std::cell::Cell::new(None)),
        failing: failing.clone(),
    };
    let volume = Volume::mount_with_cache(flaky, MountOptions::default(), 0).unwrap();
    let mut coord = Coordinator::start_boot(volume, Nfc, CoordinatorOptions::default()).unwrap();
    assert_eq!(coord.boot_epoch(), 3);
    let waiting = coord.retiring();
    assert!(waiting > 0, "boot 1's records wait for removal");
    failing.set(true);
    for _ in 0..10 {
        assert_eq!(coord.run_once(), Ok(Vec::new()));
    }
    // Retention waits: no fail-closed state, the records still wait, clients unaffected.
    assert_eq!(coord.cleanup_error(), None);
    assert!(!coord.is_poisoned());
    assert!(coord.housekeeping_failed().is_some());
    assert_eq!(coord.retiring(), waiting);
    failing.set(false);
    let client = SessionId::new(3, 9);
    coord.admit(client).unwrap();
    let Begun::Operation(op) = coord.begin(client, 1, RequestTag::default()).unwrap() else {
        panic!()
    };
    coord
        .stage(
            op,
            Mutation::Create {
                scope: scope(),
                folder: A,
                name: b"after".to_vec(),
                kind: ObjectKind::File,
                expected_revision: None,
            },
        )
        .unwrap();
    coord.commit(op).unwrap();
    let made = coord.run().unwrap().remove(0);
    assert_eq!(status(&made), STATUS_OK);
    let mut idle = 0;
    while coord.housekeeping_pending() {
        coord.run_once().unwrap();
        idle += 1;
        assert!(idle < 20, "retention does not finish");
    }
    assert_eq!(coord.retiring(), 0);
    assert_eq!(coord.housekeeping_failed(), None);
}

#[test]
fn s1_a_cleanup_refused_for_space_waits_and_never_fails_closed() {
    let (coord, temp) = coordinator_with_temporary(coordinator_device());
    let (volume, _) = coord.into_parts();
    let volume = slatefs_testkit::mount(volume.into_device(), MountOptions::default()).unwrap();
    let faults = CoordinatorFaults {
        cleanup_refused_for_space: true,
        ..CoordinatorFaults::default()
    };
    let mut coord =
        Coordinator::start_boot_with_faults(volume, Nfc, CoordinatorOptions::default(), faults)
            .unwrap();
    assert!(coord.orphans_waiting());
    for _ in 0..10 {
        coord.run_once().unwrap();
    }
    assert_eq!(coord.cleanup_error(), None, "no room is not corruption");
    assert!(!coord.is_poisoned());
    assert!(coord.housekeeping_pending());
    assert_eq!(coord.housekeeping_blocked(), Some(ObjectError::NoSpace));
    // Requests still commit while it waits.
    let client = SessionId::new(coord.boot_epoch(), 9);
    coord.admit(client).unwrap();
    let made = request(
        &mut coord,
        client,
        1,
        Mutation::Create {
            scope: scope(),
            folder: A,
            name: b"still".to_vec(),
            kind: ObjectKind::File,
            expected_revision: None,
        },
    );
    assert_eq!(status(&made), STATUS_OK);
    // Room again: it goes on and finishes.
    coord.inject_faults(CoordinatorFaults::default());
    drain(&mut coord);
    assert_eq!(coord.housekeeping_blocked(), None);
    assert_eq!(orphan_count(&mut coord), 0);
    assert_eq!(
        coord.read(|r| r.open(&scope(), temp.id, temp.epoch)).err(),
        Some(ObjectError::NotFound)
    );
}

#[test]
fn s2_on_a_full_volume_housekeeping_proceeds_or_waits_and_a_remove_still_commits() {
    let disk = Disk::new(512, 512, 512);
    let mut fs = Fs::on(formatted(
        &disk,
        INCOMPAT_OUTCOME_RECORDS | INCOMPAT_ORPHAN_RECORDS,
    ));
    // A file too large for one transaction, unlinked: a kind 1 orphan awaiting cleanup.
    let big = fs.file("big");
    fs.fill(&big, MAX_PAYLOAD_PAGES + 6, 1);
    remove(&mut fs, "big").unwrap();
    // Fill the rest with a file until a write is refused, then with empty files until a
    // create is refused too.
    let filler = fs.file("filler");
    let chunk = vec![7u8; MAX_IO_BYTES];
    let mut at = 0u64;
    loop {
        match fs.commit(|w| w.write_at(&scope(), filler.id, filler.epoch, at, &chunk, None)) {
            Ok(_) => at += MAX_IO_BYTES as u64,
            Err(ObjectError::NoSpace) => break,
            Err(error) => panic!("filling: {error:?}"),
        }
    }
    let mut created = 0;
    let refused = loop {
        let name = format!("c{created}");
        match fs.commit(|w| w.create(&scope(), A, name.as_bytes(), ObjectKind::File, None)) {
            Ok(_) => created += 1,
            Err(error) => break error,
        }
        assert!(created < 5_000, "creates never refused");
    };
    assert_eq!(refused, ObjectError::NoSpace);
    eprintln!(
        "full volume: {} KiB written, {created} empty files created before NoSpace",
        at / 1024
    );
    // The coordinator on the full volume: many idle calls, never failed closed.
    let volume = slatefs_testkit::mount(fs.volume.into_device(), MountOptions::default()).unwrap();
    let mut coord = Coordinator::start_boot(volume, Nfc, CoordinatorOptions::default()).unwrap();
    let (mut committed, mut blocked) = (0, 0);
    for _ in 0..20 {
        let before = coord.volume().generation();
        coord.run_once().unwrap();
        assert_eq!(coord.cleanup_error(), None);
        assert!(!coord.is_poisoned());
        if coord.volume().generation() > before {
            committed += 1;
        } else if coord.housekeeping_blocked().is_some() {
            blocked += 1;
        }
    }
    eprintln!("full volume: {committed} housekeeping commits, {blocked} calls blocked for space");
    // A client remove still commits, and housekeeping then completes.
    let client = SessionId::new(coord.boot_epoch(), 9);
    coord.admit(client).unwrap();
    let removed = request(
        &mut coord,
        client,
        1,
        Mutation::Remove {
            scope: scope(),
            folder: A,
            name: b"filler".to_vec(),
            expected_revision: None,
        },
    );
    assert_eq!(status(&removed), STATUS_OK);
    let mut calls = 0;
    while coord.housekeeping_pending() {
        coord.run_once().unwrap();
        assert_eq!(coord.cleanup_error(), None);
        calls += 1;
        assert!(calls < 50, "housekeeping does not finish");
    }
    assert_eq!(orphan_count(&mut coord), 0);
    let (mut volume, _) = coord.into_parts();
    check_scrub(&mut volume).unwrap();
}

/// #731: the name bytes of begun operations a fail-closed coordinator strands are released with
/// their answers, as `n2_when_the_coordinator_fails_closed_...` does with write data
/// (`fail_closed` releases queued ones through the same `finish`).
#[test]
fn held_name_bytes_of_stranded_operations_are_released_when_the_coordinator_fails_closed() {
    let (mut coord, _) = coordinator_with_temporary(coordinator_device());
    let epoch = coord.boot_epoch();
    let admin = SessionId::new(epoch, 1);
    let named = ok_object(&request(
        &mut coord,
        admin,
        2,
        Mutation::Create {
            scope: scope(),
            folder: A,
            name: b"named".to_vec(),
            kind: ObjectKind::File,
            expected_revision: None,
        },
    ));
    let orphan = Orphan {
        dataset: A,
        object: named.id,
        epoch: named.epoch,
        kind: OrphanKind::Unlinked,
        session: SessionId::from_bytes([0; 16]),
        cursor: 0,
    };
    // A queued rename (two names) and a begun create (one name), of two sessions.
    let queued = SessionId::new(epoch, 10);
    let begun = SessionId::new(epoch, 11);
    coord.admit(queued).unwrap();
    coord.admit(begun).unwrap();
    let Begun::Operation(op_q) = coord.begin(queued, 1, RequestTag::default()).unwrap() else {
        panic!()
    };
    coord
        .stage(
            op_q,
            Mutation::Rename {
                from: scope(),
                from_parent: A,
                from_name: b"named".to_vec(),
                to: scope(),
                to_parent: A,
                to_name: b"renamed".to_vec(),
                replace: false,
                expected_revision: None,
            },
        )
        .unwrap();
    coord.commit(op_q).unwrap();
    let Begun::Operation(op_b) = coord.begin(begun, 1, RequestTag::default()).unwrap() else {
        panic!()
    };
    coord
        .stage(
            op_b,
            Mutation::Create {
                scope: scope(),
                folder: A,
                name: b"begun-name".to_vec(),
                kind: ObjectKind::File,
                expected_revision: None,
            },
        )
        .unwrap();
    assert_eq!(coord.held_payload(), 5 + 7 + 10);
    // The queued rename is answered durably: its bytes come back; the begun create's stay.
    assert_eq!(status(&coord.run().unwrap()[0]), STATUS_OK);
    assert_eq!(coord.held_payload(), 10);
    coord
        .volume_mut()
        .commit(|tx| {
            let parts = tx.parts();
            parts
                .security
                .insert(
                    parts.store,
                    parts.space,
                    parts.generation,
                    &orphan.key(),
                    &orphan.encode(),
                )
                .map(|_| ())
        })
        .unwrap();
    // A session that ends with a temporary, so cleanup has work and meets the planted record.
    let ender = SessionId::new(epoch, 12);
    coord.admit(ender).unwrap();
    let made = request(
        &mut coord,
        ender,
        1,
        Mutation::CreateTemporary {
            scope: scope(),
            folder: A,
        },
    );
    assert_eq!(status(&made), STATUS_OK);
    assert_eq!(coord.held_payload(), 10);
    // A second begun operation with a name: both are stranded when the coordinator fails closed.
    let Begun::Operation(op_q2) = coord.begin(queued, 2, RequestTag::default()).unwrap() else {
        panic!()
    };
    coord
        .stage(
            op_q2,
            Mutation::Remove {
                scope: scope(),
                folder: A,
                name: b"renamed".to_vec(),
                expected_revision: None,
            },
        )
        .unwrap();
    assert_eq!(coord.held_payload(), 10 + 7);
    assert_eq!(coord.outstanding(), 2);
    coord.end_session(ender).unwrap();
    assert!(coord.orphans_waiting());
    for _ in 0..4 {
        if coord.cleanup_error().is_some() {
            break;
        }
        assert!(coord.run_once().unwrap().is_empty());
    }
    assert_eq!(coord.cleanup_error(), Some(ObjectError::Corrupt));
    assert_eq!(coord.held_payload(), 0, "stranded by fail_closed: released");
    assert_eq!(coord.outstanding(), 0, "stranded by fail_closed");
    let answered = coord.run_once().unwrap();
    let mut operations: Vec<_> = answered.iter().map(|c| c.operation).collect();
    operations.sort();
    let mut expected = vec![op_b, op_q2];
    expected.sort();
    assert_eq!(operations, expected);
    for completion in &answered {
        assert_eq!(
            completion.disposition,
            Disposition::Refused(ObjectError::Corrupt)
        );
    }
}
