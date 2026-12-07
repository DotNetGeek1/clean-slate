//! SlateFS FS2 (#545): orphan records (security tag 0x08), large unlinks reclaimed in batches,
//! `create_temporary` and `link`, and mount-time and session-end cleanup of temporaries.
//! `docs/SLATEFS-CORE.md` section 4 (the two paragraphs on orphans and `create-temporary`) is
//! the contract; #667's share for orphans is that cleanup never makes a fenced incarnation
//! reachable and never drops its tombstone.
//!
//! The acceptance list of the issue, each with a negative control where one is practical: a
//! crash at any point before `link` leaves no visible file and the orphan is reclaimed on the
//! next mount; a crash during batch cleanup resumes from the cursor (a cursor that runs ahead
//! of the work fails it); a stale handle to an unlinked file is refused (cleanup that drops the
//! tombstone fails it); an unlink without its orphan record is never reclaimed and the scrub
//! says so. The crash cases of the final `link` transaction are in `slatefs_crash_matrix.rs`.

mod slatefs_testkit;

use clean_slate_block::fault_device::{
    sampled_plans, CrashStep, FaultConfig, FaultDevice, OpRef, PowerLoss, SplitMix64 as Rng,
};
use clean_slate_store::slatefs::{
    check_namespace, check_orphan_records, commit_objects, decode_orphan_record, format,
    orphan_key, read_objects, reclaim_orphans, Begun, Committed, Completion, Coordinator,
    CoordinatorOptions, DatasetClass, Disposition, Features, MountOptions, Mutation, NameCheck,
    NamespaceFinding, ObjectError, ObjectFaults, ObjectInfo, ObjectKind, ObjectReader,
    ObjectWriter, Orphan, OrphanKind, Rename, ResultObject, Scope, SessionId, Volume,
    INCOMPAT_ORPHAN_RECORDS, INCOMPAT_OUTCOME_RECORDS, KNOWN_INCOMPATIBLE, MAX_IO_BYTES,
    MAX_PAYLOAD_PAGES, OBJECT_ID_BASE, ORPHAN_VALUE_BYTES, PAGE_SIZE, RECORD_VERSION,
    SECURITY_TOMBSTONE_TAG, STATUS_OK, TEMPORARY_NAME, UNMOUNTABLE_INCOMPATIBLE,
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
        incompatible,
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
        let volume = Volume::mount(device, MountOptions::default()).unwrap();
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
            w.set_session(session);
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
            r.set_session(session);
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
        let directory = self.volume.directory().unwrap();
        let security = self.volume.security().unwrap();
        let generation = self.volume.generation();
        let mut reader = self.volume.reader().unwrap();
        check_namespace(&mut reader, directory, security, generation)
            .unwrap()
            .findings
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
            .unwrap();
    }

    /// One cleanup batch with every session abandoned (as a fresh mount sees them).
    fn reclaim(&mut self) -> Result<(bool, Committed), ObjectError> {
        let faults = self.faults;
        commit_objects(&mut self.volume, &Nfc, |w| {
            w.inject_faults(faults);
            w.reclaim_orphans(&|_| true, 16, MAX_PAYLOAD_PAGES)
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
        let key = orphan_key(orphan.dataset, orphan.object);
        let value = orphan.encode();
        assert_eq!(value.len(), ORPHAN_VALUE_BYTES);
        assert_eq!(value[0], RECORD_VERSION);
        assert_eq!(decode_orphan_record(&key, &value), Ok(orphan));
    }
    let key = orphan_key(A, OBJECT_ID_BASE + 9);
    let good = sample(OrphanKind::Temporary).encode();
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
        decode_orphan_record(&key[..16], &good),
        Err(ObjectError::Corrupt)
    );
    assert_eq!(decode_orphan_record(&key, &[]), Err(ObjectError::Corrupt));
    // A temporary with a cursor, an unlinked file with a session, epoch 0, no session.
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
    // A live session's temporary is not touched.
    let kept = commit_objects(&mut fs.volume, &Nfc, |w| {
        w.reclaim_orphans(&|s| *s != session(1), 16, MAX_PAYLOAD_PAGES)
    })
    .unwrap();
    assert!(matches!(kept.1, Committed::Unchanged { .. }));
    // Abandoned: the first batch fences it and makes it kind 1, freeing nothing yet.
    let (batch, _) = reclaim_orphans(&mut fs.volume, &Nfc, &|_| true).unwrap();
    assert_eq!(
        (batch.abandoned, batch.freed_pages, batch.more),
        (1, 0, true)
    );
    assert_eq!(fs.orphans()[0].kind, OrphanKind::Unlinked);
    assert!(fs
        .security_get(&tombstone_key(A, temp.id, temp.epoch))
        .is_some());
    assert_eq!(
        fs.read(|r| r.open(&scope(), temp.id, temp.epoch)).err(),
        Some(ObjectError::Stale)
    );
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
    fs.security_put(&orphan_key(A, file.id), Some(&temporary.encode()));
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
    fs.security_put(&orphan_key(A, ghost.object), Some(&ghost.encode()));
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

#[test]
fn an_orphan_record_on_a_volume_without_the_feature_is_refused() {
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
    fs.security_put(&orphan_key(A, file.id), Some(&record.encode()));
    assert_eq!(
        check_orphan_records(&mut fs.volume).err(),
        Some(ObjectError::Unsupported)
    );
    assert_eq!(
        fs.read(|r| r.open(&scope(), file.id, file.epoch)).err(),
        Some(ObjectError::Unsupported)
    );
    assert_eq!(
        reclaim_orphans(&mut fs.volume, &Nfc, &|_| true).err(),
        Some(ObjectError::Unsupported)
    );
    // And the coordinator refuses to open it.
    let (volume, _) = (fs.volume, ());
    let refused = Coordinator::start_boot(volume, Nfc, CoordinatorOptions::default());
    assert!(refused.is_err());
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
                volume: Volume::mount(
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
                volume: Volume::mount(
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
    // The extent the cursor skipped is never reclaimed: once the hidden object goes it is a
    // stray extent (or, before that, an extent below the cursor).
    assert!(
        result.as_ref().is_err_and(|e| e.contains("Extent")),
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

fn boot(device: FaultDevice) -> Coord {
    let volume = Volume::mount(device, MountOptions::default()).unwrap();
    Coordinator::start_boot(volume, Nfc, CoordinatorOptions::default()).unwrap()
}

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

fn status(completion: &Completion) -> u16 {
    match &completion.disposition {
        Disposition::Durable(outcome) => outcome.status,
        other => panic!("{other:?}"),
    }
}

/// A booted coordinator with dataset A and a temporary of session (1, 2) holding 5 bytes;
/// returns the coordinator and the temporary.
fn coordinator_with_temporary(device: FaultDevice) -> (Coord, ResultObject) {
    let mut coord = boot(device);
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
    match coord.begin(writer, 3).unwrap() {
        Begun::Duplicate(outcome) => assert_eq!(Disposition::Durable(outcome), linked.disposition),
        other => panic!("{other:?}"),
    }
    let found = coord.read(|r| r.lookup(&scope(), A, b"doc")).unwrap();
    assert_eq!((found.id, found.length), (temp.id, 5));
}

#[test]
fn a_temporary_is_reclaimed_when_its_session_ends() {
    let (mut coord, temp) = coordinator_with_temporary(coordinator_device());
    let writer = SessionId::new(coord.boot_epoch(), 2);
    coord.end_session(writer).unwrap();
    assert!(coord.orphans_waiting());
    coord.run().unwrap();
    assert!(!coord.orphans_waiting());
    assert_eq!(orphan_count(&mut coord), 0);
    assert_eq!(
        coord.read(|r| r.open(&scope(), temp.id, temp.epoch)).err(),
        Some(ObjectError::Stale)
    );
    let (mut volume, _) = coord.into_parts();
    check_scrub(&mut volume).unwrap();
}

#[test]
fn temporaries_survive_a_same_boot_restart_and_are_reclaimed_on_the_next_boot() {
    let device = coordinator_device();
    let (coord, temp) = coordinator_with_temporary(device.clone());
    let epoch = coord.boot_epoch();
    let writer = SessionId::new(epoch, 2);
    // A same-boot service restart: the session is still live and keeps its temporary.
    let (volume, names) = coord.into_parts();
    let volume = Volume::mount(volume.into_device(), MountOptions::default()).unwrap();
    let mut coord =
        Coordinator::resume(volume, names, CoordinatorOptions::default(), epoch).unwrap();
    assert!(!coord.orphans_waiting());
    coord.admit(writer).unwrap();
    coord.run().unwrap();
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
    // A new boot: every earlier boot's temporary is abandoned; cleanup runs with the queue
    // idle and never shares a commit with a request.
    let (volume, names) = coord.into_parts();
    let volume = Volume::mount(volume.into_device(), MountOptions::default()).unwrap();
    let mut coord = Coordinator::start_boot(volume, names, CoordinatorOptions::default()).unwrap();
    assert!(coord.orphans_waiting());
    let client = SessionId::new(coord.boot_epoch(), 9);
    coord.admit(client).unwrap();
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
    coord.run().unwrap();
    assert_eq!(orphan_count(&mut coord), 0);
    assert!(!coord.orphans_waiting());
    let (mut volume, _) = coord.into_parts();
    check_scrub(&mut volume).unwrap();
}

#[test]
fn the_coordinator_reclaims_a_large_removal_in_housekeeping_commits() {
    let (mut coord, temp) = coordinator_with_temporary(coordinator_device());
    let writer = SessionId::new(coord.boot_epoch(), 2);
    let mut sequence = 3;
    // Fill the temporary past one transaction's budget, 16 pages a request.
    let chunk = vec![0x33u8; MAX_IO_BYTES];
    let mut at = 0;
    while at < LARGE * PAGE {
        let wrote = request(
            &mut coord,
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
        &mut coord,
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
    sequence += 1;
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
    // The removal's own commit, then the cleanup batches in commits of their own, all within
    // the same `run`.
    let Disposition::Durable(outcome) = &removed.disposition else {
        panic!("{removed:?}");
    };
    assert_eq!(outcome.status, STATUS_OK);
    assert_eq!(outcome.generation, generation + 1);
    let cleanup = coord.volume().generation() - outcome.generation;
    eprintln!("{LARGE} extents removed through the coordinator: {cleanup} cleanup commits");
    assert_eq!(cleanup, LARGE.div_ceil(MAX_PAYLOAD_PAGES));
    assert_eq!(orphan_count(&mut coord), 0);

    let (mut volume, _) = coord.into_parts();
    check_scrub(&mut volume).unwrap();
}
