// SlateFS #717: session abandonment commits on a full volume from a reserve client commits
// cannot spend (`ABANDONMENT_RESERVE_PAGES`, `abandonment_reserve`). The coordinator's
// client group commits keep the reserve: one that lowers S = free + retired may not leave S
// below twice the live commit floor plus the reserve. Abandonment, retirement, orphan
// cleanup and `start_boot` keep the planner's rules and may spend it. The reserve is 256
// pages per abandonment commit on 64 MiB and up (one worst-case end proved), 1/64 of the
// volume below (measured only; under about 5 MiB no guarantee).
//
// What is tested here: every session ends on a full volume and cleanup returns the
// temporaries' space; the reproduction of the chain without the reserve (negative control);
// the reserve's scaling and its derivation; a session at the highest temporary limit; a
// tiny volume, where an end can still be refused (and nothing is half done); clients cannot
// spend the reserve, while a removal and a mutation that does not lower S are treated as
// before; a volume filled by the old rule; many ends with housekeeping between them (the
// measured part of the guarantee); a crash at every write and flush of a full-volume
// abandonment and its first cleanup; and the usable space the reserve costs. The storage
// service side is `slatefs_service_full_volume.rs`.
//
// Plain and encrypted: `slatefs_full_volume_end_encrypted.rs` `include!`s this file (hence
// `//`, not `//!`, above).

mod slatefs_testkit;

use std::collections::BTreeMap;

use clean_slate_block::fault_device::{
    sampled_plans, CrashStep, FaultConfig, FaultDevice, OpRef, PowerLoss, SplitMix64 as Rng,
};
use clean_slate_store::slatefs::{
    abandonment_reserve, check_orphan_records, check_volume_namespace, format, Begun, Committed,
    Completion, Coordinator, CoordinatorFaults, CoordinatorOptions, DatasetClass, Disposition,
    Features, MountOptions, Mutation, NameCheck, ObjectError, ObjectKind, ObjectWriter, OrphanKind,
    RequestTag, ResultObject, Scope, SessionId, SlateError, ABANDONMENT_RESERVE_PAGES,
    EMERGENCY_HEADROOM_PAGES, INCOMPAT_ORPHAN_RECORDS, INCOMPAT_OUTCOME_RECORDS, MAX_IO_BYTES,
    MAX_METADATA_PAGES, MAX_TEMPORARIES, MAX_TEMPORARIES_LIMIT, MIN_NEXT_COMMIT_PAGES,
    OBJECT_ID_BASE, PAGE_SIZE, RESERVE_FULL_VOLUME_PAGES, RESERVE_VOLUME_DIVISOR, STATUS_OK,
};
use slatefs_testkit::{check_scrub, Disk};

/// 64 MiB: the whole 256-page reserve, where one worst-case end is proved.
const BIG: Disk = Disk::new(512, 512, RESERVE_FULL_VOLUME_PAGES);
/// 16 MiB: a 64-page reserve, measured only.
const MID: Disk = Disk::new(512, 512, 4096);
/// 8 MiB: a 32-page reserve, for the crash loop (measured only).
const CRASH_DISK: Disk = Disk::new(512, 512, 2048);
/// 1 MiB: a 4-page reserve, no guarantee.
const TINY: Disk = Disk::new(512, 512, 256);
const PAGE: u64 = PAGE_SIZE as u64;
/// The dataset every volume here creates first.
const A: u64 = OBJECT_ID_BASE + 1;
const SEED: u64 = 0x717_0000;

struct Nfc;

impl NameCheck for Nfc {
    fn unicode_version(&self) -> u32 {
        clean_slate_names::UNICODE_VERSION
    }

    fn is_nfc(&self, name: &str) -> bool {
        clean_slate_names::validate(name.as_bytes()).is_ok()
    }
}

type Coord = Coordinator<FaultDevice, Nfc>;

fn scope() -> Scope {
    Scope::dataset(A)
}

fn formatted(disk: &Disk) -> FaultDevice {
    let device = disk.device(FaultConfig::default());
    let mut request = disk.format_request();
    request.features = Features {
        incompatible: INCOMPAT_OUTCOME_RECORDS
            | INCOMPAT_ORPHAN_RECORDS
            | slatefs_testkit::mode_features().incompatible,
        ..Features::default()
    };
    // A clone shares the device's image: format writes through it.
    format(&mut device.clone(), &request).unwrap();
    device
}

fn without_reserve() -> CoordinatorFaults {
    CoordinatorFaults {
        no_abandonment_reserve: true,
        ..CoordinatorFaults::default()
    }
}

/// The reserve a coordinator with the default temporary limit keeps from client commits on
/// its volume.
fn reserve_of(coord: &Coord) -> u64 {
    let pages = coord.volume().allocator().page_count();
    abandonment_reserve(pages, MAX_TEMPORARIES)
}

/// S = free + retired, and the live commit floor.
fn space(coord: &Coord) -> (u64, u64) {
    let allocator = coord.volume().allocator();
    let counters = allocator.counters();
    (counters.free + counters.retired, allocator.commit_floor())
}

fn status(completion: &Completion) -> Result<u16, ObjectError> {
    match &completion.disposition {
        Disposition::Durable(outcome) => Ok(outcome.status),
        Disposition::Refused(error) => Err(*error),
        Disposition::Unknown => panic!("unknown outcome"),
    }
}

fn is_ok(completion: &Completion) -> bool {
    status(completion) == Ok(STATUS_OK)
}

/// Refused for space: recorded `NoSpace`, or refused unrecorded with `NoSpace`.
fn is_no_space(completion: &Completion) -> bool {
    matches!(status(completion), Ok(s) if s == ObjectError::NoSpace.status())
        || status(completion) == Err(ObjectError::NoSpace)
}

fn object(completion: &Completion) -> ResultObject {
    match &completion.disposition {
        Disposition::Durable(outcome) if outcome.status == STATUS_OK => {
            ResultObject::decode(&outcome.result).unwrap()
        }
        other => panic!("{other:?}"),
    }
}

/// A coordinator and the next sequence of every session it served.
struct Harness {
    coord: Coord,
    sequences: BTreeMap<SessionId, u64>,
}

impl Harness {
    fn new(coord: Coord) -> Self {
        Self {
            coord,
            sequences: BTreeMap::new(),
        }
    }

    fn session(&self, number: u64) -> SessionId {
        SessionId::new(self.coord.boot_epoch(), number)
    }

    /// One request in one group commit; the sequence advances only when it was used.
    fn submit(&mut self, session: SessionId, mutation: Mutation) -> Completion {
        let latest = match self.sequences.get(&session) {
            Some(latest) => *latest,
            None => {
                let latest = self.coord.admit(session).unwrap();
                self.sequences.insert(session, latest);
                latest
            }
        };
        let Begun::Operation(operation) = self
            .coord
            .begin(session, latest + 1, RequestTag::default())
            .unwrap()
        else {
            panic!("duplicate");
        };
        self.coord.stage(operation, mutation).unwrap();
        self.coord.commit(operation).unwrap();
        let mut done = self.coord.run().unwrap();
        assert_eq!(done.len(), 1);
        let completion = done.remove(0);
        if matches!(completion.disposition, Disposition::Durable(_)) {
            self.sequences.insert(session, latest + 1);
        }
        completion
    }

    fn create(&mut self, session: SessionId, name: &[u8]) -> Completion {
        self.submit(
            session,
            Mutation::Create {
                scope: scope(),
                folder: A,
                name: name.to_vec(),
                kind: ObjectKind::File,
                expected_revision: None,
            },
        )
    }

    fn write(
        &mut self,
        session: SessionId,
        file: &ResultObject,
        offset: u64,
        data: Vec<u8>,
    ) -> Completion {
        self.submit(
            session,
            Mutation::Write {
                scope: scope(),
                file: file.id,
                epoch: file.epoch,
                offset,
                data,
                expected_revision: None,
            },
        )
    }

    fn remove(&mut self, session: SessionId, name: &[u8]) -> Completion {
        self.submit(
            session,
            Mutation::Remove {
                scope: scope(),
                folder: A,
                name: name.to_vec(),
                expected_revision: None,
            },
        )
    }

    fn temporary(&mut self, session: SessionId) -> Completion {
        self.submit(
            session,
            Mutation::CreateTemporary {
                scope: scope(),
                folder: A,
            },
        )
    }

    /// Idle `run_once` calls until no housekeeping is left (bounded).
    fn drain(&mut self) {
        let mut calls = 0;
        while self.coord.housekeeping_pending() {
            assert!(self.coord.run_once().unwrap().is_empty());
            assert_eq!(self.coord.cleanup_error(), None);
            calls += 1;
            assert!(calls < 1_000, "housekeeping does not finish");
        }
    }
}

/// A full volume: dataset A, `holders` sessions with `per_session` temporaries of
/// `temp_bytes` bytes each, then a filler file written 64 KiB at a time until a write is
/// refused, then empty files created until a create is refused.
struct Full {
    harness: Harness,
    holders: Vec<SessionId>,
    temporaries: Vec<ResultObject>,
    filler: ResultObject,
    filler_bytes: u64,
    created: usize,
}

fn fill(
    device: FaultDevice,
    options: CoordinatorOptions,
    faults: CoordinatorFaults,
    holders: u64,
    per_session: usize,
    temp_bytes: usize,
) -> Full {
    let volume = slatefs_testkit::mount(device, MountOptions::default()).unwrap();
    let coord = Coordinator::start_boot_with_faults(volume, Nfc, options, faults).unwrap();
    let mut harness = Harness::new(coord);
    let admin = harness.session(1);
    let dataset = harness.submit(
        admin,
        Mutation::CreateDataset {
            class: DatasetClass::User,
            owner: 1,
        },
    );
    assert_eq!(object(&dataset).id, A);
    let holders: Vec<SessionId> = (0..holders).map(|n| harness.session(100 + n)).collect();
    let mut temporaries = Vec::new();
    for holder in &holders {
        for _ in 0..per_session {
            let temp = object(&harness.temporary(*holder));
            if temp_bytes > 0 {
                assert!(is_ok(&harness.write(
                    *holder,
                    &temp,
                    0,
                    vec![3; temp_bytes]
                )));
            }
            temporaries.push(temp);
        }
    }
    let filler_session = harness.session(2);
    let filler = object(&harness.create(filler_session, b"filler"));
    let mut filler_bytes = 0;
    loop {
        let wrote = harness.write(filler_session, &filler, filler_bytes, vec![7; MAX_IO_BYTES]);
        if !is_ok(&wrote) {
            assert!(is_no_space(&wrote), "{wrote:?}");
            break;
        }
        filler_bytes += MAX_IO_BYTES as u64;
    }
    let mut created = 0;
    loop {
        let made = harness.create(filler_session, format!("c{created}").as_bytes());
        if !is_ok(&made) {
            assert!(is_no_space(&made), "{made:?}");
            break;
        }
        created += 1;
        assert!(created < 10_000, "creates never refused");
    }
    Full {
        harness,
        holders,
        temporaries,
        filler,
        filler_bytes,
        created,
    }
}

fn full(disk: &Disk, faults: CoordinatorFaults, holders: u64, temp_bytes: usize) -> Full {
    fill(
        formatted(disk),
        CoordinatorOptions::default(),
        faults,
        holders,
        MAX_TEMPORARIES,
        temp_bytes,
    )
}

fn orphan_count(coord: &mut Coord) -> usize {
    check_orphan_records(coord.volume_mut()).unwrap().len()
}

/// The namespace check and the scrub.
fn check(coord: Coord) {
    let (mut volume, _) = coord.into_parts();
    let findings = check_volume_namespace(&mut volume).unwrap().findings;
    assert!(findings.is_empty(), "{findings:?}");
    check_scrub(&mut volume).unwrap();
}

// ---------------------------------------------------------------------------------------
// The reserve.
// ---------------------------------------------------------------------------------------

#[test]
fn the_reserve_scales_with_the_volume_and_the_temporary_limit() {
    // The constants it rests on.
    assert_eq!(ABANDONMENT_RESERVE_PAGES, MAX_METADATA_PAGES);
    const _: () = assert!(2 * MIN_NEXT_COMMIT_PAGES >= EMERGENCY_HEADROOM_PAGES);
    assert_eq!(RESERVE_FULL_VOLUME_PAGES * PAGE, 64 << 20);
    assert_eq!(
        RESERVE_FULL_VOLUME_PAGES / RESERVE_VOLUME_DIVISOR,
        ABANDONMENT_RESERVE_PAGES
    );
    // 1/64 of the volume below 64 MiB, 256 from there.
    for (pages, base) in [
        (256, 4),
        (1_279, 19),
        (1_280, 20),
        (4_096, 64),
        (16_383, 255),
        (16_384, 256),
        (262_144, 256),
        ((16u64 << 30) / PAGE, 256),
    ] {
        assert_eq!(
            abandonment_reserve(pages, MAX_TEMPORARIES),
            base,
            "{pages} pages"
        );
        assert_eq!(abandonment_reserve(pages, 1), base, "{pages} pages");
        assert_eq!(abandonment_reserve(pages, 17), 2 * base, "{pages} pages");
        assert_eq!(
            abandonment_reserve(pages, MAX_TEMPORARIES_LIMIT),
            4 * base,
            "{pages} pages"
        );
    }
}

#[test]
fn the_reserve_derivation_holds_on_a_64_mib_volume() {
    // On a full 64 MiB volume, one abandonment of a session at the limit, run by hand: it
    // starts at or above twice the floor plus the reserve, consumes and lowers S by no more
    // than the reserve, and leaves what the planner's rules ask.
    let full = full(&BIG, CoordinatorFaults::default(), 1, PAGE_SIZE);
    let (s_full, floor) = space(&full.harness.coord);
    let reserve = reserve_of(&full.harness.coord);
    assert_eq!(reserve, ABANDONMENT_RESERVE_PAGES);
    assert!(s_full >= 2 * floor + reserve, "S {s_full}, floor {floor}");
    let holder = full.holders[0];
    let (mut volume, _) = full.harness.coord.into_parts();
    let committed = volume
        .commit(|tx| {
            let mut writer =
                ObjectWriter::new(tx.parts(), &Nfc).map_err(|_| SlateError::Unsupported)?;
            let (abandoned, more) = writer
                .abandon_session(&holder)
                .map_err(|_| SlateError::Unsupported)?;
            assert_eq!((abandoned, more), (MAX_TEMPORARIES as u64, false));
            Ok(())
        })
        .unwrap();
    let Committed::Published { summary, .. } = committed else {
        panic!("nothing published");
    };
    let after = summary.state.counters();
    let s_after = after.free + after.retired;
    eprintln!(
        "abandonment of {MAX_TEMPORARIES} (MEASURED): S {s_full} -> {s_after}, consumed {}, floor {floor} -> {}",
        summary.consumed,
        summary.state.commit_floor()
    );
    assert!(summary.consumed <= ABANDONMENT_RESERVE_PAGES);
    assert!(s_full.saturating_sub(s_after) <= ABANDONMENT_RESERVE_PAGES);
    assert!(after.free >= summary.state.commit_floor());
    assert!(s_after >= 2 * summary.state.commit_floor());
    check_scrub(&mut volume).unwrap();
}

/// Fills `disk` with four sessions at the limit, ends them back to back and checks that
/// every end completes, every one is released, cleanup returns the temporaries' pages and a
/// client mutation succeeds afterwards.
fn every_session_ends_on(disk: &Disk, label: &str) {
    let mut full = full(disk, CoordinatorFaults::default(), 4, 2 * PAGE_SIZE);
    let (s_full, floor) = space(&full.harness.coord);
    let reserve = reserve_of(&full.harness.coord);
    let used_full = full.harness.coord.volume().allocator().counters().used;
    eprintln!(
        "{label}: full at S {s_full}, floor {floor}, reserve {reserve}; {} KiB of filler, {} empty files",
        full.filler_bytes / 1024,
        full.created
    );
    let coord = &mut full.harness.coord;
    // Back to back, no housekeeping between them: every end completes.
    for holder in &full.holders {
        let generation = coord.volume().generation();
        assert_eq!(coord.end_session(*holder), Ok(()), "{label}");
        assert_eq!(coord.volume().generation(), generation + 1);
    }
    full.harness.drain();
    let coord = &mut full.harness.coord;
    let mut released = coord.take_released();
    released.sort();
    assert_eq!(released, full.holders);
    assert_eq!(orphan_count(coord), 0);
    for temp in &full.temporaries {
        assert_eq!(
            coord.read(|r| r.open(&scope(), temp.id, temp.epoch)).err(),
            Some(ObjectError::NotFound)
        );
    }
    // The temporaries' pages came back.
    let (s_after, _) = space(coord);
    let used_after = coord.volume().allocator().counters().used;
    let payload = full.temporaries.len() as u64 * 2;
    eprintln!("{label}: after cleanup S {s_after}, used {used_full} -> {used_after}");
    assert!(
        used_after + payload <= used_full + 8,
        "used {used_full} -> {used_after}"
    );
    assert!(s_after + 8 >= s_full + payload);
    // A client mutation succeeds again.
    let client = full.harness.session(9);
    assert!(is_ok(&full.harness.create(client, b"after")));
    check(full.harness.coord);
}

#[test]
fn every_session_ends_on_a_full_64_mib_volume_proved_case() {
    every_session_ends_on(&BIG, "64 MiB (proved case)");
}

#[test]
fn every_session_ends_on_a_full_16_mib_volume_measured_case() {
    every_session_ends_on(&MID, "16 MiB (MEASURED case)");
}

#[test]
fn negative_control_without_the_reserve_a_full_volume_refuses_session_ends() {
    let mut full = full(&MID, without_reserve(), 4, 2 * PAGE_SIZE);
    let (s_full, floor) = space(&full.harness.coord);
    let coord = &mut full.harness.coord;
    let mut refused = Vec::new();
    for holder in &full.holders {
        let generation = coord.volume().generation();
        if let Err(error) = coord.end_session(*holder) {
            assert_eq!(error, ObjectError::NoSpace);
            assert_as_it_was(coord, *holder, &full.temporaries, generation);
            refused.push(*holder);
        }
    }
    eprintln!(
        "without the reserve: S {s_full} at floor {floor}, {} of {} ends refused for space",
        refused.len(),
        full.holders.len()
    );
    assert!(!refused.is_empty(), "the chain of #717 did not reproduce");
    for session in coord.take_released() {
        assert!(!refused.contains(&session));
    }
}

/// A refused end left `holder` as it was: nothing committed, still admitted, every one of its
/// temporaries live and reachable by it.
fn assert_as_it_was(coord: &mut Coord, holder: SessionId, temps: &[ResultObject], generation: u64) {
    assert_eq!(coord.volume().generation(), generation);
    let reachable = temps
        .iter()
        .filter(|t| {
            coord
                .read_as(holder, |r| r.open(&scope(), t.id, t.epoch))
                .is_ok()
        })
        .count();
    assert_eq!(reachable, MAX_TEMPORARIES);
}

#[test]
fn a_session_at_the_highest_temporary_limit_ends_on_a_full_64_mib_volume() {
    let options = CoordinatorOptions {
        max_temporaries: MAX_TEMPORARIES_LIMIT,
        ..CoordinatorOptions::default()
    };
    let mut full = fill(
        formatted(&BIG),
        options,
        CoordinatorFaults::default(),
        1,
        MAX_TEMPORARIES_LIMIT,
        PAGE_SIZE,
    );
    let (s_full, floor) = space(&full.harness.coord);
    let reserve = abandonment_reserve(BIG.pages, MAX_TEMPORARIES_LIMIT);
    assert_eq!(reserve, 1_024);
    assert!(s_full >= 2 * floor + reserve);
    let coord = &mut full.harness.coord;
    let generation = coord.volume().generation();
    assert_eq!(coord.end_session(full.holders[0]), Ok(()));
    // Four commits of 16.
    assert_eq!(coord.volume().generation(), generation + 4);
    full.harness.drain();
    assert_eq!(full.harness.coord.take_released(), full.holders);
    assert_eq!(orphan_count(&mut full.harness.coord), 0);
    check(full.harness.coord);
}

/// The honest case: on a 1 MiB volume the reserve is 4 pages, under what one end consumes,
/// so an end on a full volume may still be refused for space as before #717. Whatever
/// happens, a refused end leaves the session wholly as it was, a completed one wholly
/// ended, and nothing is lost.
#[test]
fn on_a_tiny_volume_an_end_may_still_be_refused_and_nothing_is_half_done() {
    let mut full = full(&TINY, CoordinatorFaults::default(), 4, 0);
    let (s_full, floor) = space(&full.harness.coord);
    assert_eq!(reserve_of(&full.harness.coord), 4);
    let coord = &mut full.harness.coord;
    let mut refused = 0;
    for holder in &full.holders {
        let generation = coord.volume().generation();
        match coord.end_session(*holder) {
            Ok(()) => assert_eq!(coord.volume().generation(), generation + 1),
            Err(error) => {
                assert_eq!(error, ObjectError::NoSpace);
                assert_as_it_was(coord, *holder, &full.temporaries, generation);
                refused += 1;
            }
        }
        assert_eq!(coord.cleanup_error(), None);
        assert!(!coord.is_poisoned());
    }
    // Whatever was abandoned is fenced: the only kind 2 records left are the refused ones'.
    let orphans = check_orphan_records(coord.volume_mut()).unwrap();
    let live = orphans
        .iter()
        .filter(|o| o.kind == OrphanKind::Temporary)
        .count();
    assert_eq!(live, refused * MAX_TEMPORARIES);
    eprintln!(
        "1 MiB (no guarantee): full at S {s_full}, floor {floor}; {refused} of {} back-to-back ends refused for space",
        full.holders.len()
    );
    check(full.harness.coord);
}

// ---------------------------------------------------------------------------------------
// Clients and the reserve.
// ---------------------------------------------------------------------------------------

/// Runs `mutation` and checks the client rule: a published client commit that lowered S
/// left it at or above twice the live floor plus the reserve. Returns the completion and
/// whether S went down.
fn client_step(
    harness: &mut Harness,
    session: SessionId,
    mutation: Mutation,
) -> (Completion, bool) {
    let (before, _) = space(&harness.coord);
    let generation = harness.coord.volume().generation();
    let reserve = reserve_of(&harness.coord);
    let done = harness.submit(session, mutation);
    let (after, floor) = space(&harness.coord);
    if harness.coord.volume().generation() != generation && after < before && reserve > 0 {
        assert!(
            after >= 2 * floor + reserve,
            "S {before} -> {after}, floor {floor}"
        );
    }
    (done, after < before)
}

#[test]
fn clients_cannot_spend_the_reserve_and_each_lowering_mutation_is_refused_for_space() {
    let mut full = full(&MID, CoordinatorFaults::default(), 1, 0);
    let h = &mut full.harness;
    let client = h.session(30);
    let mut refusals = BTreeMap::new();
    for attempt in 0..300u32 {
        let kinds: Vec<(&str, Mutation)> = vec![
            (
                "create",
                Mutation::Create {
                    scope: scope(),
                    folder: A,
                    name: format!("n{attempt}").into_bytes(),
                    kind: ObjectKind::File,
                    expected_revision: None,
                },
            ),
            (
                "create folder",
                Mutation::Create {
                    scope: scope(),
                    folder: A,
                    name: format!("d{attempt}").into_bytes(),
                    kind: ObjectKind::Folder,
                    expected_revision: None,
                },
            ),
            (
                "create dataset",
                Mutation::CreateDataset {
                    class: DatasetClass::User,
                    owner: 2,
                },
            ),
            (
                "write",
                Mutation::Write {
                    scope: scope(),
                    file: full.filler.id,
                    epoch: full.filler.epoch,
                    offset: full.filler_bytes,
                    data: vec![1; PAGE_SIZE],
                    expected_revision: None,
                },
            ),
        ];
        for (kind, mutation) in kinds {
            if refusals.contains_key(kind) {
                continue;
            }
            let (done, _) = client_step(h, client, mutation);
            if !is_ok(&done) {
                assert!(is_no_space(&done), "{kind}: {done:?}");
                refusals.insert(kind, attempt);
            }
        }
        // A temporary from a fresh session each time (each may hold 16).
        if !refusals.contains_key("create temporary") {
            let holder = h.session(1_000 + u64::from(attempt));
            let (done, _) = client_step(
                h,
                holder,
                Mutation::CreateTemporary {
                    scope: scope(),
                    folder: A,
                },
            );
            if !is_ok(&done) {
                assert!(is_no_space(&done), "create temporary: {done:?}");
                refusals.insert("create temporary", attempt);
            }
        }
        if refusals.len() == 5 {
            break;
        }
    }
    eprintln!("first refusal (attempt) per kind: {refusals:?}");
    assert_eq!(refusals.len(), 5, "{refusals:?}");
    // A growing truncate allocates no page (the new tail reads as zeros), so it need not
    // lower S: it is refused only if it does.
    let (grown, lowered) = client_step(
        h,
        client,
        Mutation::Truncate {
            scope: scope(),
            file: full.filler.id,
            epoch: full.filler.epoch,
            length: full.filler_bytes + 8 * PAGE,
            expected_revision: None,
        },
    );
    eprintln!("truncate up: {:?}, lowered S {lowered}", grown.disposition);
    let expected = if is_ok(&grown) {
        full.filler_bytes + 8 * PAGE
    } else {
        assert!(is_no_space(&grown), "{grown:?}");
        full.filler_bytes
    };
    // Nothing of a refused write was applied.
    let filler = h
        .coord
        .read(|r| r.open(&scope(), full.filler.id, full.filler.epoch))
        .unwrap();
    assert_eq!(filler.length, expected);
    check(full.harness.coord);
}

/// What a test needs of a full volume besides its image.
struct Saved {
    holders: Vec<SessionId>,
    temporaries: Vec<ResultObject>,
    filler: ResultObject,
    filler_bytes: u64,
}

/// The full volume's image, the boot epoch it was filled in and what else a test needs.
fn full_image(full: Full) -> (Vec<u8>, u64, Saved) {
    let epoch = full.harness.coord.boot_epoch();
    let (volume, _) = full.harness.coord.into_parts();
    let image = volume.into_device().durable_image();
    (
        image,
        epoch,
        Saved {
            holders: full.holders,
            temporaries: full.temporaries,
            filler: full.filler,
            filler_bytes: full.filler_bytes,
        },
    )
}

/// The same boot again on `image` (a same-boot service restart): resume writes nothing.
fn resumed(disk: &Disk, image: &[u8], epoch: u64, faults: CoordinatorFaults) -> Harness {
    let volume =
        slatefs_testkit::mount(disk.device_from_image(image), MountOptions::default()).unwrap();
    let mut coord = Coordinator::resume(volume, Nfc, CoordinatorOptions::default(), epoch).unwrap();
    coord.inject_faults(faults);
    Harness::new(coord)
}

#[test]
fn a_removal_and_a_mutation_that_does_not_lower_s_are_treated_as_before() {
    let (image, epoch, saved) = full_image(full(&MID, CoordinatorFaults::default(), 1, 0));
    let mut results = Vec::new();
    for faults in [CoordinatorFaults::default(), without_reserve()] {
        let mut h = resumed(&MID, &image, epoch, faults);
        let client = h.session(2);
        // An overwrite in place: as many payload pages freed as taken.
        let (overwrite, lowered) = client_step(
            &mut h,
            client,
            Mutation::Write {
                scope: scope(),
                file: saved.filler.id,
                epoch: saved.filler.epoch,
                offset: 0,
                data: vec![9; MAX_IO_BYTES],
                expected_revision: None,
            },
        );
        assert!(!lowered, "the overwrite lowered S");
        let after_overwrite = space(&h.coord);
        // A removal that frees the filler.
        let (removed, lowered) = client_step(
            &mut h,
            client,
            Mutation::Remove {
                scope: scope(),
                folder: A,
                name: b"filler".to_vec(),
                expected_revision: None,
            },
        );
        assert!(!lowered);
        assert!(is_ok(&removed), "{removed:?}");
        h.drain();
        results.push((
            overwrite.disposition,
            after_overwrite,
            removed.disposition,
            space(&h.coord),
        ));
        check(h.coord);
    }
    assert!(matches!(results[0].0, Disposition::Durable(ref o) if o.status == STATUS_OK));
    assert_eq!(
        results[0], results[1],
        "the reserve changed a non-lowering mutation"
    );
}

#[test]
fn a_volume_filled_by_the_old_rule_mounts_ends_sessions_and_refuses_only_what_lowers_s() {
    let (image, epoch, saved) = full_image(full(&MID, without_reserve(), 4, 0));
    // Mounted again with the reserve on: below it already.
    let mut h = resumed(&MID, &image, epoch, CoordinatorFaults::default());
    let (s, floor) = space(&h.coord);
    let reserve = reserve_of(&h.coord);
    assert!(s < 2 * floor + reserve, "S {s} floor {floor}");
    let client = h.session(2);
    // An S-lowering client mutation is refused for space and changes nothing.
    let grow = h.write(
        client,
        &saved.filler,
        saved.filler_bytes,
        vec![1; PAGE_SIZE],
    );
    assert!(is_no_space(&grow), "{grow:?}");
    // Every session ends, with idle housekeeping between attempts as the service does. They
    // are admitted again first (a same-boot restart), so a refusal can be checked through
    // their own reads.
    for holder in &saved.holders {
        h.coord.admit(*holder).unwrap();
    }
    let mut waiting: Vec<SessionId> = saved.holders.clone();
    let mut refused = 0;
    let mut rounds = 0;
    while !waiting.is_empty() {
        let holder = waiting.remove(0);
        let generation = h.coord.volume().generation();
        match h.coord.end_session(holder) {
            Ok(()) => {}
            Err(ObjectError::NoSpace) => {
                assert_as_it_was(&mut h.coord, holder, &saved.temporaries, generation);
                refused += 1;
                waiting.push(holder);
                let _ = h.coord.run_once().unwrap();
            }
            Err(other) => panic!("{other:?}"),
        }
        rounds += 1;
        assert!(rounds < 200, "an end is stuck");
    }
    h.drain();
    let mut released = h.coord.take_released();
    released.sort();
    assert_eq!(released, saved.holders);
    eprintln!(
        "old-rule volume (S {s}, floor {floor}; MEASURED): {refused} end attempts refused on the way"
    );
    let filler = h
        .coord
        .read(|r| r.open(&scope(), saved.filler.id, saved.filler.epoch))
        .unwrap();
    assert_eq!(filler.length, saved.filler_bytes);
    // A removal is accepted.
    let removed = h.remove(client, b"filler");
    assert!(is_ok(&removed), "{removed:?}");
    h.drain();
    check(h.coord);
}

/// The measured part of the guarantee: 48 sessions at the temporary limit (the kernel's
/// table of pending ends) on a full volume, each end tried once per round with an idle
/// housekeeping call after each refusal, as the storage service does.
#[test]
fn many_ends_on_a_full_volume_all_complete_with_housekeeping_between_them() {
    let mut full = full(&MID, CoordinatorFaults::default(), 48, 0);
    let mut waiting = full.holders.clone();
    let (mut refused, mut attempts) = (0, 0);
    while !waiting.is_empty() {
        let holder = waiting.remove(0);
        attempts += 1;
        match full.harness.coord.end_session(holder) {
            Ok(()) => {}
            Err(ObjectError::NoSpace) => {
                refused += 1;
                waiting.push(holder);
                let _ = full.harness.coord.run_once().unwrap();
            }
            Err(other) => panic!("{other:?}"),
        }
        assert!(attempts < 48 * 20, "an end is stuck");
    }
    full.harness.drain();
    let mut released = full.harness.coord.take_released();
    released.sort();
    assert_eq!(released, full.holders);
    eprintln!("48 ends, 16 MiB (MEASURED): {attempts} attempts, {refused} refused for space");
    assert_eq!(orphan_count(&mut full.harness.coord), 0);
    check(full.harness.coord);
}

// ---------------------------------------------------------------------------------------
// Crashes.
// ---------------------------------------------------------------------------------------

fn crash_config(at: usize) -> FaultConfig {
    FaultConfig {
        power_loss: Some(PowerLoss {
            at: OpRef::Op(at),
            completes: false,
        }),
        ..FaultConfig::default()
    }
}

/// The session end of `holder` on the full volume, then housekeeping until the first
/// cleanup commit (retirement of its outcome record comes first).
fn end_and_first_cleanup(h: &mut Harness, holder: SessionId) {
    if h.coord.end_session(holder).is_err() {
        return;
    }
    for _ in 0..3 {
        let generation = h.coord.volume().generation();
        let was_waiting = h.coord.orphans_waiting();
        if h.coord.run_once().is_err() || h.coord.is_poisoned() {
            return;
        }
        if was_waiting && h.coord.volume().generation() > generation && !h.coord.orphans_waiting() {
            return;
        }
    }
}

#[test]
fn a_crash_in_a_full_volume_session_end_or_its_first_cleanup_leaves_it_ended_or_as_it_was() {
    let started = std::time::Instant::now();
    let (image, epoch, saved) = full_image(full(
        &CRASH_DISK,
        CoordinatorFaults::default(),
        1,
        PAGE_SIZE,
    ));
    let holder = saved.holders[0];
    // A clean run: the operations to crash at.
    let device = CRASH_DISK.device_from_image(&image);
    let volume = slatefs_testkit::mount(device.clone(), MountOptions::default()).unwrap();
    let coord = Coordinator::resume(volume, Nfc, CoordinatorOptions::default(), epoch).unwrap();
    let mut h = Harness::new(coord);
    let start = device.log().len();
    end_and_first_cleanup(&mut h, holder);
    let end = device.log().len();
    assert_eq!(h.coord.take_released(), vec![holder]);
    assert!(!h.coord.orphans_waiting());
    let mut rng = Rng(SEED);
    let (mut points, mut cases, mut as_it_was, mut ended) = (0, 0, 0, 0);
    for at in start..end {
        let device = CRASH_DISK.device_from_image_with(&image, crash_config(at));
        let volume = slatefs_testkit::mount(device.clone(), MountOptions::default()).unwrap();
        let coord = Coordinator::resume(volume, Nfc, CoordinatorOptions::default(), epoch).unwrap();
        let mut h = Harness::new(coord);
        end_and_first_cleanup(&mut h, holder);
        points += 1;
        let pending = device.pending();
        let mut plans: Vec<Vec<CrashStep>> = vec![
            Vec::new(),
            (0..pending.len()).map(CrashStep::Persist).collect(),
        ];
        plans.extend(sampled_plans(pending.len(), 1, &mut rng));
        for plan in plans {
            cases += 1;
            let image = device.crash_image(&plan);
            let volume = slatefs_testkit::mount(
                CRASH_DISK.device_from_image(&image),
                MountOptions::default(),
            )
            .unwrap_or_else(|e| panic!("op {at}: {:?}", e.error));
            let mut coord =
                Coordinator::resume(volume, Nfc, CoordinatorOptions::default(), epoch).unwrap();
            let orphans = check_orphan_records(coord.volume_mut()).unwrap();
            let live = orphans
                .iter()
                .filter(|o| o.kind == OrphanKind::Temporary)
                .count();
            let fenced = orphans
                .iter()
                .filter(|o| o.kind == OrphanKind::Unlinked)
                .count();
            coord.admit(holder).unwrap();
            let reachable = saved
                .temporaries
                .iter()
                .filter(|t| {
                    coord
                        .read_as(holder, |r| r.open(&scope(), t.id, t.epoch))
                        .is_ok()
                })
                .count();
            if live > 0 {
                // As it was: every temporary live and reachable by its session.
                assert_eq!((live, fenced), (MAX_TEMPORARIES, 0), "op {at}");
                assert_eq!(reachable, MAX_TEMPORARIES, "op {at}");
                as_it_was += 1;
            } else {
                // Ended: none reachable; the records are fenced or already cleaned up.
                assert_eq!(reachable, 0, "op {at}");
                assert!(fenced <= MAX_TEMPORARIES, "op {at}");
                ended += 1;
            }
            let mut h = Harness::new(coord);
            h.drain();
            check(h.coord);
        }
    }
    eprintln!(
        "{points} crash points, {cases} cases ({as_it_was} as it was, {ended} ended) in {:.2?}",
        started.elapsed()
    );
    assert!(as_it_was > 0 && ended > 0);
}

// ---------------------------------------------------------------------------------------
// Cost.
// ---------------------------------------------------------------------------------------

#[test]
fn usable_space_lost_to_the_reserve_is_measured_per_volume_size() {
    for disk in [TINY, MID, BIG] {
        let mut written = Vec::new();
        for faults in [CoordinatorFaults::default(), without_reserve()] {
            let full = full(&disk, faults, 0, 0);
            let (s, floor) = space(&full.harness.coord);
            written.push((full.filler_bytes / PAGE, full.created, s, floor));
        }
        let lost = written[1].0 as i64 - written[0].0 as i64;
        let reserve = abandonment_reserve(disk.pages, MAX_TEMPORARIES);
        eprintln!(
            "{} MiB (MEASURED): reserve {reserve} pages ({:.4}%); filler pages, empty files, S, floor with the reserve {:?}, without {:?}; {lost} payload pages fewer",
            (disk.pages * PAGE) >> 20,
            reserve as f64 * 100.0 / disk.pages as f64,
            written[0],
            written[1]
        );
        // What clients can no longer take is the S they leave behind: the reserve, to
        // within a node or two of the last refused commit. How it splits between payload
        // and empty files' nodes depends on where the 64 KiB writes stop.
        let kept = written[0].2 as i64 - written[1].2 as i64;
        assert!(
            (kept - reserve as i64).abs() <= 4,
            "S kept {kept}, reserve {reserve}"
        );
        assert!(lost <= reserve as i64, "lost {lost}, reserve {reserve}");
    }
    for (label, pages) in [
        ("1 GiB", (1u64 << 30) / PAGE),
        ("16 GiB", (16u64 << 30) / PAGE),
    ] {
        let reserve = abandonment_reserve(pages, MAX_TEMPORARIES);
        eprintln!(
            "{label} (COMPUTED, not filled): reserve {reserve} pages, {:.4}%",
            reserve as f64 * 100.0 / pages as f64
        );
        assert_eq!(reserve, ABANDONMENT_RESERVE_PAGES);
    }
}
