// SlateFS #717: session abandonment commits on a full volume from a reserve client commits
// cannot spend (`ABANDONMENT_RESERVE_PAGES`, `abandonment_reserve`). The coordinator's
// client group commits keep the reserve: one that lowers S = free + retired may not leave S
// below twice the live commit floor plus the reserve. Abandonment, retirement, orphan
// cleanup and `start_boot` keep the planner's rules and may spend it. The reserve is 256
// pages per abandonment commit on 64 MiB and up (one worst-case end, under the conditions the coordinator states), 1/64 of the
// volume below (measured only; under about 5 MiB no guarantee). From 64 MiB up, client commits
// other than single deletes stop 64 pages earlier (#723, `slatefs_delete_only_pages.rs`).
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

/// 64 MiB: the full 256-page reserve.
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

    /// Admits `session` if needed and returns the sequence its next request uses.
    fn next_sequence(&mut self, session: SessionId) -> u64 {
        let latest = match self.sequences.get(&session) {
            Some(latest) => *latest,
            None => {
                let latest = self.coord.admit(session).unwrap();
                self.sequences.insert(session, latest);
                latest
            }
        };
        latest + 1
    }

    /// One request per entry, all queued, then one `run`: as many group commits as the
    /// coordinator makes of them. Each session may appear once.
    fn group(&mut self, requests: Vec<(SessionId, Vec<Mutation>)>) -> Vec<Completion> {
        for (session, mutations) in requests {
            let sequence = self.next_sequence(session);
            let Begun::Operation(operation) = self
                .coord
                .begin(session, sequence, RequestTag::default())
                .unwrap()
            else {
                panic!("duplicate");
            };
            for mutation in mutations {
                self.coord.stage(operation, mutation).unwrap();
            }
            self.coord.commit(operation).unwrap();
        }
        let done = self.coord.run().unwrap();
        for completion in &done {
            if matches!(completion.disposition, Disposition::Durable(_)) {
                self.sequences
                    .insert(completion.session, completion.sequence);
            }
        }
        done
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
    let mut harness = booted(device, options, faults);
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
    let (filler, filler_bytes, created) = fill_up(&mut harness);
    Full {
        harness,
        holders,
        temporaries,
        filler,
        filler_bytes,
        created,
    }
}

/// A started boot on `device` with dataset A.
fn booted(device: FaultDevice, options: CoordinatorOptions, faults: CoordinatorFaults) -> Harness {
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
    harness
}

/// Session 2 writes a filler file 64 KiB at a time until a write is refused, then creates
/// empty files until a create is refused; returns the filler, its length and the files made.
fn fill_up(harness: &mut Harness) -> (ResultObject, u64, usize) {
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
        assert!(created < 20_000, "creates never refused");
    }
    (filler, filler_bytes, created)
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
fn every_session_ends_on_a_full_64_mib_volume_full_reserve() {
    every_session_ends_on(&BIG, "64 MiB (full reserve)");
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
    // At most the one reclaim `end_session` publishes before its retry (no tree changes).
    let published = coord.volume().generation() - generation;
    assert!(
        published <= 1,
        "{published} generations published by a refused end"
    );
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
            // The abandonment, after one reclaim if F(N) was short.
            Ok(()) => assert!((1..=2).contains(&(coord.volume().generation() - generation))),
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

/// Ends every holder in turn, each like the storage service does (an idle housekeeping call
/// and one more try after a refusal, at most `tries` times), then housekeeping until the
/// first cleanup commit (retirement of the outcome records comes first).
fn end_and_first_cleanup(h: &mut Harness, holders: &[SessionId], tries: usize) {
    for holder in holders {
        for _ in 0..tries {
            match h.coord.end_session(*holder) {
                Ok(()) => break,
                Err(ObjectError::NoSpace) => {
                    if h.coord.run_once().is_err() || h.coord.is_poisoned() {
                        return;
                    }
                }
                Err(_) => return,
            }
        }
        if h.coord.is_poisoned() {
            return;
        }
    }
    for _ in 0..4 {
        let generation = h.coord.volume().generation();
        let was_waiting = h.coord.orphans_waiting();
        if h.coord.run_once().is_err() || h.coord.is_poisoned() {
            return;
        }
        if was_waiting && h.coord.volume().generation() > generation {
            return;
        }
    }
}

/// What a crash matrix runs on: a full volume's image and the sessions to end.
struct CrashCase {
    label: &'static str,
    disk: Disk,
    image: Vec<u8>,
    epoch: u64,
    options: CoordinatorOptions,
    /// Armed for the crashed run only, never for the recovery.
    faults: CoordinatorFaults,
    holders: Vec<SessionId>,
    /// Each holder's temporaries, in holder order.
    temporaries: Vec<Vec<ResultObject>>,
    tries: usize,
}

fn resume_on(case: &CrashCase, device: FaultDevice) -> Harness {
    let volume = slatefs_testkit::mount(device, MountOptions::default()).unwrap();
    let coord = Coordinator::resume(volume, Nfc, case.options, case.epoch).unwrap();
    Harness::new(coord)
}

/// Crashes the case's ends and first cleanup at every write and flush boundary (no pages,
/// all pages and one sampled subset each). After recovery each holder's live temporaries are
/// exactly those its session still reaches and come in whole batches of `ORPHAN_BATCH` (16):
/// an abandonment commit is never half applied. The namespace check and the scrub pass.
/// Returns how many holder states were as they were, partly ended by whole batches, ended.
fn crash_matrix(case: &CrashCase) -> (usize, usize, usize) {
    let started = std::time::Instant::now();
    let device = case.disk.device_from_image(&case.image);
    let mut h = resume_on(case, device.clone());
    h.coord.inject_faults(case.faults);
    let start = device.log().len();
    end_and_first_cleanup(&mut h, &case.holders, case.tries);
    let end = device.log().len();
    let released = h.coord.take_released().len();
    eprintln!(
        "{}: clean run released {released} of {}",
        case.label,
        case.holders.len()
    );
    let mut rng = Rng(SEED);
    let (mut points, mut cases) = (0, 0);
    let (mut as_it_was, mut partly, mut ended) = (0, 0, 0);
    for at in start..end {
        let device = case
            .disk
            .device_from_image_with(&case.image, crash_config(at));
        let mut h = resume_on(case, device.clone());
        h.coord.inject_faults(case.faults);
        end_and_first_cleanup(&mut h, &case.holders, case.tries);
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
                case.disk.device_from_image(&image),
                MountOptions::default(),
            )
            .unwrap_or_else(|e| panic!("{} op {at}: {:?}", case.label, e.error));
            let mut coord = Coordinator::resume(volume, Nfc, case.options, case.epoch).unwrap();
            let orphans = check_orphan_records(coord.volume_mut()).unwrap();
            for (holder, temps) in case.holders.iter().zip(&case.temporaries) {
                let live = orphans
                    .iter()
                    .filter(|o| o.kind == OrphanKind::Temporary && o.session == *holder)
                    .count();
                coord.admit(*holder).unwrap();
                let reachable = temps
                    .iter()
                    .filter(|t| {
                        coord
                            .read_as(*holder, |r| r.open(&scope(), t.id, t.epoch))
                            .is_ok()
                    })
                    .count();
                assert_eq!(reachable, live, "{} op {at}", case.label);
                assert_eq!(live % 16, 0, "{} op {at}: half a batch", case.label);
                if live == temps.len() {
                    as_it_was += 1;
                } else if live == 0 {
                    ended += 1;
                } else {
                    partly += 1;
                }
            }
            let mut h = Harness::new(coord);
            h.drain();
            check(h.coord);
        }
    }
    eprintln!(
        "{}: {points} crash points, {cases} cases; holder states as they were {as_it_was}, partly ended by whole batches {partly}, ended {ended}; {:.2?}",
        case.label,
        started.elapsed()
    );
    (as_it_was, partly, ended)
}

fn crash_case(
    label: &'static str,
    full: Full,
    options: CoordinatorOptions,
    faults: CoordinatorFaults,
    per_session: usize,
    tries: usize,
) -> CrashCase {
    let (image, epoch, saved) = full_image(full);
    let temporaries = saved
        .temporaries
        .chunks(per_session)
        .map(<[ResultObject]>::to_vec)
        .collect();
    CrashCase {
        label,
        disk: CRASH_DISK,
        image,
        epoch,
        options,
        faults,
        holders: saved.holders,
        temporaries,
        tries,
    }
}

/// The reclaim-and-retry path: the first abandonment of the end is refused for space before
/// writing (test hook), so `end_session` publishes a reclaim and retries; a crash anywhere in
/// the reclaim, the retried abandonment or the first cleanup leaves the session ended or as
/// it was.
#[test]
fn a_crash_in_the_reclaim_or_the_retried_abandonment_leaves_the_session_ended_or_as_it_was() {
    let full = full(&CRASH_DISK, CoordinatorFaults::default(), 1, PAGE_SIZE);
    let faults = CoordinatorFaults {
        abandonment_refused_for_space: true,
        ..CoordinatorFaults::default()
    };
    let case = crash_case(
        "reclaim and retry",
        full,
        CoordinatorOptions::default(),
        faults,
        MAX_TEMPORARIES,
        1,
    );
    // The clean run takes the path: a reclaim generation, then the abandonment.
    let mut h = resume_on(&case, case.disk.device_from_image(&case.image));
    h.coord.inject_faults(faults);
    let generation = h.coord.volume().generation();
    assert_eq!(h.coord.end_session(case.holders[0]), Ok(()));
    assert_eq!(h.coord.volume().generation(), generation + 2);
    let (as_it_was, partly, ended) = crash_matrix(&case);
    assert!(as_it_was > 0 && ended > 0);
    assert_eq!(partly, 0);
}

/// A session at the highest limit: its end is four abandonment commits; a crash between them
/// leaves whole batches fenced (each commit is durable on its own, as before #717), never half
/// of one.
#[test]
fn a_crash_in_an_end_of_four_abandonment_commits_never_leaves_half_a_batch() {
    let options = CoordinatorOptions {
        max_temporaries: MAX_TEMPORARIES_LIMIT,
        ..CoordinatorOptions::default()
    };
    let full = fill(
        formatted(&CRASH_DISK),
        options,
        CoordinatorFaults::default(),
        1,
        MAX_TEMPORARIES_LIMIT,
        0,
    );
    let case = crash_case(
        "limit 64",
        full,
        options,
        CoordinatorFaults::default(),
        MAX_TEMPORARIES_LIMIT,
        1,
    );
    let (as_it_was, partly, ended) = crash_matrix(&case);
    assert!(as_it_was > 0 && partly > 0 && ended > 0);
}

/// A volume filled by the old rule (below the reserve): two sessions ended with housekeeping
/// between refused attempts, crashed anywhere.
#[test]
fn a_crash_in_ends_on_a_volume_filled_by_the_old_rule_leaves_each_ended_or_as_it_was() {
    let full = full(&CRASH_DISK, without_reserve(), 2, 0);
    let case = crash_case(
        "old rule",
        full,
        CoordinatorOptions::default(),
        CoordinatorFaults::default(),
        MAX_TEMPORARIES,
        4,
    );
    // What it asserts: whatever the crash point, each session is as it was or ended by
    // whole batches, never half a batch, and the scrubs pass. What it does not assert:
    // that the ends complete. Whether they do depends on whether an abandonment splits a
    // node, since such a volume is below the reserve (the stall predates #717; before #717 a
    // refused end wrote nothing, now at most one reclaim is published per generation advanced
    // by anything else). Measured: both ended on the plain volume; on the encrypted one both
    // stayed refused, so its crash points are only the one reclaim and the housekeeping.
    let (as_it_was, partly, ended) = crash_matrix(&case);
    eprintln!("old rule: {ended} holder states ended");
    assert!(as_it_was > 0);
    assert_eq!(partly, 0);
}

#[test]
fn a_crash_in_a_full_volume_session_end_or_its_first_cleanup_leaves_it_ended_or_as_it_was() {
    let full = full(&CRASH_DISK, CoordinatorFaults::default(), 1, PAGE_SIZE);
    let case = crash_case(
        "one session",
        full,
        CoordinatorOptions::default(),
        CoordinatorFaults::default(),
        MAX_TEMPORARIES,
        1,
    );
    let (as_it_was, partly, ended) = crash_matrix(&case);
    assert!(as_it_was > 0 && ended > 0);
    assert_eq!(partly, 0);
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
        // What clients can no longer take is the S they leave behind: the reserve, and at
        // 64 MiB the 64 pages for deletes (#723), to within a node or two of the last refused
        // commit. How it splits between payload and empty files' nodes depends on where the
        // 64 KiB writes stop.
        let expected = reserve as i64 + if disk.pages == BIG.pages { 64 } else { 0 };
        let kept = written[0].2 as i64 - written[1].2 as i64;
        assert!(
            (kept - expected).abs() <= 4,
            "S kept {kept}, expected {expected}"
        );
        assert!(lost <= expected, "lost {lost}, expected {expected}");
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

// ---------------------------------------------------------------------------------------
// The F(N) gap (review round 1): S above the reserve, F(N) short.
// ---------------------------------------------------------------------------------------

/// Files per round between two temporaries of the spread layout.
const SPREAD_FILES: usize = 200;
/// Sessions that each own a one-page file to overwrite in place.
const WRITERS: u64 = 64;

/// The spread layout: 16 rounds, each creating `SPREAD_FILES` files (8 per request) and
/// removing them again, so their tombstones sit between the temporaries' in key order, with
/// four writer files kept among them (each written once by its own session), then one
/// temporary of `holder`. Returns the holder, its temporaries and the writers' files.
fn spread(h: &mut Harness) -> (SessionId, Vec<ResultObject>, Vec<(SessionId, ResultObject)>) {
    let other = h.session(3);
    let holder = h.session(100);
    let mut temporaries = Vec::new();
    let mut writers = Vec::new();
    for round in 0..MAX_TEMPORARIES {
        let names: Vec<Vec<u8>> = (0..SPREAD_FILES)
            .map(|j| format!("r{round}_{j}").into_bytes())
            .collect();
        for (k, chunk) in names.chunks(8).enumerate() {
            let creates = chunk
                .iter()
                .map(|name| Mutation::Create {
                    scope: scope(),
                    folder: A,
                    name: name.clone(),
                    kind: ObjectKind::File,
                    expected_revision: None,
                })
                .collect();
            let made = h.group(vec![(other, creates)]);
            assert!(is_ok(&made[0]), "{made:?}");
            if k % 6 == 0 && writers.len() < (round + 1) * 4 {
                let writer = h.session(200 + writers.len() as u64);
                let name = format!("w{}", writers.len());
                let file = object(&h.create(writer, name.as_bytes()));
                assert!(is_ok(&h.write(writer, &file, 0, vec![5; PAGE_SIZE])));
                writers.push((writer, file));
            }
        }
        for chunk in names.chunks(8) {
            let removes = chunk
                .iter()
                .map(|name| Mutation::Remove {
                    scope: scope(),
                    folder: A,
                    name: name.clone(),
                    expected_revision: None,
                })
                .collect();
            let gone = h.group(vec![(other, removes)]);
            assert!(is_ok(&gone[0]), "{gone:?}");
        }
        temporaries.push(object(&h.temporary(holder)));
    }
    assert_eq!(writers.len() as u64, WRITERS);
    (holder, temporaries, writers)
}

/// One group of in-place one-page overwrites, one per writer: S does not go down, but the
/// group takes its new pages from F(N) and retires as many into R(N + 1).
fn overwrite_group(h: &mut Harness, writers: &[(SessionId, ResultObject)]) -> Vec<Completion> {
    let requests = writers
        .iter()
        .map(|(session, file)| {
            (
                *session,
                vec![Mutation::Write {
                    scope: scope(),
                    file: file.id,
                    epoch: file.epoch,
                    offset: 0,
                    data: vec![6; PAGE_SIZE],
                    expected_revision: None,
                }],
            )
        })
        .collect();
    h.group(requests)
}

/// Review round 1, item 1a: an abandonment draws only on F(N). On a 64 MiB volume filled to
/// the reserve, with the ending session's temporaries spread among tombstones and a group of
/// in-place overwrites just before the end (no housekeeping pending), the end commits. As
/// measured it did not reproduce the gap (the group of 64 one-page overwrites left F(N) at
/// 224 with 96 retired, well above what the abandonment needed), so this pins the case; the
/// reclaim-and-retry path itself is driven by the test hook in the crash matrix below.
#[test]
fn an_end_right_after_an_overwrite_group_commits_on_a_full_64_mib_volume() {
    let mut h = booted(
        formatted(&BIG),
        CoordinatorOptions::default(),
        CoordinatorFaults::default(),
    );
    let (holder, temporaries, writers) = spread(&mut h);
    fill_up(&mut h);
    let reserve = reserve_of(&h.coord);
    let (s_full, floor) = space(&h.coord);
    assert!(s_full >= 2 * floor + reserve, "S {s_full}, floor {floor}");
    let done = overwrite_group(&mut h, &writers);
    let written = done.iter().filter(|c| is_ok(c)).count();
    let counters = h.coord.volume().allocator().counters();
    let (s_now, floor_now) = space(&h.coord);
    eprintln!(
        "F gap (64 MiB): full at S {s_full} (floor {floor}, reserve {reserve}); after a group of {written}/{} in-place overwrites: F {} R {} S {s_now} floor {floor_now}; housekeeping pending {}",
        writers.len(),
        counters.free,
        counters.retired,
        h.coord.housekeeping_pending()
    );
    assert!(s_now >= s_full, "the overwrite group lowered S");
    assert!(!h.coord.housekeeping_pending());
    let generation = h.coord.volume().generation();
    let ended = h.coord.end_session(holder);
    let published = h.coord.volume().generation() - generation;
    eprintln!("F gap (64 MiB): end_session {ended:?}, {published} generations published (2 when a reclaim ran first)");
    assert_eq!(ended, Ok(()));
    h.drain();
    assert_eq!(h.coord.take_released(), vec![holder]);
    for temp in &temporaries {
        assert_eq!(
            h.coord
                .read(|r| r.open(&scope(), temp.id, temp.epoch))
                .err(),
            Some(ObjectError::NotFound)
        );
    }
    check(h.coord);
}

// ---------------------------------------------------------------------------------------
// Review round 1: the band below the reserve, where lowering stops, fill shapes, reboot.
// ---------------------------------------------------------------------------------------

/// A 16 MiB volume filled by the old rule (S = 2 × floor), then a 32-page file removed:
/// S inside the band 2 × floor < S < 2 × floor + reserve. 400 empty files `e{i}` made by
/// session 3 wait to be removed.
fn band_image() -> (Vec<u8>, u64) {
    let mut h = booted(
        formatted(&MID),
        CoordinatorOptions::default(),
        without_reserve(),
    );
    let maker = h.session(3);
    let names: Vec<Vec<u8>> = (0..400).map(|i| format!("e{i}").into_bytes()).collect();
    for chunk in names.chunks(8) {
        let creates = chunk
            .iter()
            .map(|name| Mutation::Create {
                scope: scope(),
                folder: A,
                name: name.clone(),
                kind: ObjectKind::File,
                expected_revision: None,
            })
            .collect();
        assert!(is_ok(&h.group(vec![(maker, creates)])[0]));
    }
    // 32 pages to give back once the volume is full.
    let spare = object(&h.create(maker, b"spare"));
    for half in 0..2u64 {
        let wrote = h.write(
            maker,
            &spare,
            half * MAX_IO_BYTES as u64,
            vec![8; MAX_IO_BYTES],
        );
        assert!(is_ok(&wrote));
    }
    // A 16-page file a client removes in the band: small enough to be freed in its own
    // commit (a file of more than 64 pages is unlinked behind an orphan record instead).
    let small = object(&h.create(maker, b"small"));
    assert!(is_ok(&h.write(maker, &small, 0, vec![9; MAX_IO_BYTES])));
    fill_up(&mut h);
    let removed = h.remove(maker, b"spare");
    assert!(is_ok(&removed), "{removed:?}");
    h.drain();
    let epoch = h.coord.boot_epoch();
    let (volume, _) = h.coord.into_parts();
    (volume.into_device().durable_image(), epoch)
}

fn conflict() -> Mutation {
    Mutation::Create {
        scope: scope(),
        folder: A,
        name: b"e0".to_vec(),
        kind: ObjectKind::File,
        expected_revision: None,
    }
}

/// Item 3 of the review: in the band, outcome records are under the reserve too. A request
/// whose only effect is recording its failure (a create over an existing name, `Conflict`)
/// from a brand-new session can come back `Refused(NoSpace)` unrecorded, where without the
/// reserve the same request is recorded; it wrote nothing and its sequence stays free. A
/// brand-new session's remove of an empty file can be refused for space the same way. A
/// remove that frees payload is accepted. Pinned as measured; the behaviour is not changed.
#[test]
fn in_the_band_outcome_records_are_under_the_reserve() {
    let (image, epoch) = band_image();
    let mut on = resumed(&MID, &image, epoch, CoordinatorFaults::default());
    let (s, floor) = space(&on.coord);
    let reserve = reserve_of(&on.coord);
    assert!(
        s > 2 * floor && s < 2 * floor + reserve,
        "S {s} floor {floor}"
    );
    // Failure-only members from new sessions until one is refused unrecorded.
    let mut refused_at = None;
    for k in 0..300u64 {
        let session = on.session(5_000 + k);
        let generation = on.coord.volume().generation();
        let done = on.submit(session, conflict());
        match status(&done) {
            Ok(code) => assert_eq!(code, ObjectError::Conflict.status()),
            Err(error) => {
                assert_eq!(error, ObjectError::NoSpace);
                assert_eq!(on.coord.volume().generation(), generation, "it wrote");
                // Its sequence is still free.
                assert_eq!(on.next_sequence(session), 1);
                refused_at = Some(k);
                break;
            }
        }
    }
    let refused_at = refused_at.expect("no failure-only member was refused in the band");
    // Without the reserve, the same requests are all recorded.
    let mut off = resumed(&MID, &image, epoch, without_reserve());
    for k in 0..=refused_at {
        let session = off.session(5_000 + k);
        let done = off.submit(session, conflict());
        assert_eq!(status(&done), Ok(ObjectError::Conflict.status()), "k {k}");
    }
    // A new session's first operation, a remove of an empty file, until one is refused.
    let mut on = resumed(&MID, &image, epoch, CoordinatorFaults::default());
    let mut remove_refused = None;
    for i in 0..400u64 {
        let session = on.session(6_000 + i);
        let name = format!("e{i}");
        let done = on.remove(session, name.as_bytes());
        if !is_ok(&done) {
            assert_eq!(status(&done), Err(ObjectError::NoSpace), "{done:?}");
            let still = on.coord.read(|r| r.lookup(&scope(), A, name.as_bytes()));
            assert!(still.is_ok(), "a refused remove removed");
            remove_refused = Some(i);
            break;
        }
    }
    let remove_refused = remove_refused.expect("no new session's empty remove was refused");
    let mut off = resumed(&MID, &image, epoch, without_reserve());
    for i in 0..=remove_refused {
        let session = off.session(6_000 + i);
        let done = off.remove(session, format!("e{i}").as_bytes());
        assert!(is_ok(&done), "without the reserve, remove {i}: {done:?}");
    }
    // Removes of empty files from the session that already has a record (it made them).
    let mut on = resumed(&MID, &image, epoch, CoordinatorFaults::default());
    let maker = on.session(3);
    let (mut accepted, mut refused) = (0, 0);
    for i in 0..40u64 {
        let done = on.remove(maker, format!("e{i}").as_bytes());
        if is_ok(&done) {
            accepted += 1;
        } else {
            assert!(is_no_space(&done), "{done:?}");
            refused += 1;
        }
    }
    // A remove that frees payload in its own commit (16 pages).
    let freed = on.remove(maker, b"small");
    assert!(is_ok(&freed), "{freed:?}");
    // The filler is larger than one transaction can free: its remove unlinks it behind an
    // orphan record and frees nothing in that commit, so it is under the reserve like any
    // commit that lowers S (pinned as measured, either outcome accepted here).
    let filler_session = on.session(2);
    let large = on.remove(filler_session, b"filler");
    assert!(is_ok(&large) || is_no_space(&large), "{large:?}");
    eprintln!(
        "band S {s} (floor {floor}, reserve {reserve}): failure-only member refused unrecorded at new session {refused_at}; new session's empty remove refused at {remove_refused}; recorded session's empty removes {accepted} accepted, {refused} refused; 16-page remove accepted; large-file remove {:?}",
        large.disposition
    );
    assert!(accepted > 0);
    on.drain();
    check(on.coord);
}

/// Item 4 of the review: with space freed first, lowering client mutations stop at
/// S >= 2 × floor + reserve, not at 2 × floor; without the reserve they go on to 2 × floor.
#[test]
fn lowering_client_mutations_stop_at_the_reserve_and_without_it_at_twice_the_floor() {
    let mut stops = Vec::new();
    for faults in [CoordinatorFaults::default(), without_reserve()] {
        let mut h = booted(formatted(&MID), CoordinatorOptions::default(), faults);
        fill_up(&mut h);
        let client = h.session(2);
        assert!(is_ok(&h.remove(client, b"filler")));
        h.drain();
        let (freed, _) = space(&h.coord);
        let writer = h.session(4);
        let file = object(&h.create(writer, b"again"));
        let mut at = 0;
        loop {
            let wrote = h.write(writer, &file, at, vec![1; MAX_IO_BYTES]);
            if !is_ok(&wrote) {
                assert!(is_no_space(&wrote), "{wrote:?}");
                break;
            }
            at += MAX_IO_BYTES as u64;
        }
        let mut created = 0;
        loop {
            let made = h.create(writer, format!("x{created}").as_bytes());
            if !is_ok(&made) {
                break;
            }
            created += 1;
            assert!(created < 20_000);
        }
        let (s, floor) = space(&h.coord);
        stops.push((freed, s, floor, reserve_of(&h.coord)));
    }
    eprintln!(
        "freed S, stop S, floor, reserve: with the reserve {:?}, without {:?}",
        stops[0], stops[1]
    );
    let (freed, s, floor, reserve) = stops[0];
    assert!(freed > 2 * floor + reserve + 64);
    assert!(
        s >= 2 * floor + reserve && s < 2 * floor + reserve + 16,
        "stopped at {s}"
    );
    let (_, s, floor, reserve) = stops[1];
    assert!(
        s >= 2 * floor && s < 2 * floor + reserve,
        "without the reserve, stopped at {s}"
    );
}

/// The fill shapes of review item 4.
#[derive(Clone, Copy, Debug)]
enum Shape {
    /// The holder's 16 temporaries made one after another, one page each.
    Compact,
    /// Before the fill, 2,000 one-KiB writes at distinct pages of another file.
    SmallWrites,
    /// The temporaries in a folder 48 levels deep.
    DeepPath,
    /// The temporaries in a second dataset.
    SecondDataset,
    /// Each temporary written, overwritten and cut back; another file churned the same way.
    ExtentChurn,
    /// The spread layout of item 1a (tombstones between the temporaries).
    Interleaved,
}

/// Builds `shape` on a fresh volume, fills it to the reserve and runs the holder's
/// abandonment by hand; returns (consumed, S before, S after).
fn abandonment_on(disk: &Disk, shape: Shape) -> (u64, u64, u64) {
    let mut h = booted(
        formatted(disk),
        CoordinatorOptions::default(),
        CoordinatorFaults::default(),
    );
    let mut holder = h.session(100);
    let other = h.session(3);
    let mut temp_scope = scope();
    let mut folder = A;
    match shape {
        Shape::SmallWrites => {
            let file = object(&h.create(other, b"sparse"));
            for chunk in 0..250u64 {
                let writes = (0..8u64)
                    .map(|k| Mutation::Write {
                        scope: scope(),
                        file: file.id,
                        epoch: file.epoch,
                        offset: (chunk * 8 + k) * 2 * PAGE,
                        data: vec![2; 1024],
                        expected_revision: None,
                    })
                    .collect();
                assert!(is_ok(&h.group(vec![(other, writes)])[0]));
            }
        }
        Shape::DeepPath => {
            for depth in 0..48 {
                let made = h.submit(
                    other,
                    Mutation::Create {
                        scope: scope(),
                        folder,
                        name: format!("d{depth}").into_bytes(),
                        kind: ObjectKind::Folder,
                        expected_revision: None,
                    },
                );
                folder = object(&made).id;
            }
        }
        Shape::SecondDataset => {
            let made = h.submit(
                other,
                Mutation::CreateDataset {
                    class: DatasetClass::User,
                    owner: 2,
                },
            );
            let root = object(&made);
            temp_scope = Scope::dataset(root.dataset);
            folder = root.id;
        }
        Shape::ExtentChurn => {
            let file = object(&h.create(other, b"churn"));
            for round in 0..8u8 {
                assert!(is_ok(&h.write(other, &file, 0, vec![round; MAX_IO_BYTES])));
                let cut = h.submit(
                    other,
                    Mutation::Truncate {
                        scope: scope(),
                        file: file.id,
                        epoch: file.epoch,
                        length: 3 * PAGE + 100,
                        expected_revision: None,
                    },
                );
                assert!(is_ok(&cut));
            }
        }
        Shape::Compact | Shape::Interleaved => {}
    }
    if let Shape::Interleaved = shape {
        holder = spread(&mut h).0;
    } else {
        for _ in 0..MAX_TEMPORARIES {
            let temp = object(&h.submit(
                holder,
                Mutation::CreateTemporary {
                    scope: temp_scope,
                    folder,
                },
            ));
            let write = |data: Vec<u8>, offset: u64| Mutation::Write {
                scope: temp_scope,
                file: temp.id,
                epoch: temp.epoch,
                offset,
                data,
                expected_revision: None,
            };
            if let Shape::ExtentChurn = shape {
                assert!(is_ok(&h.submit(holder, write(vec![4; 4 * PAGE_SIZE], 0))));
                assert!(is_ok(&h.submit(holder, write(vec![5; PAGE_SIZE], PAGE))));
                let cut = h.submit(
                    holder,
                    Mutation::Truncate {
                        scope: temp_scope,
                        file: temp.id,
                        epoch: temp.epoch,
                        length: PAGE,
                        expected_revision: None,
                    },
                );
                assert!(is_ok(&cut));
            } else {
                assert!(is_ok(&h.submit(holder, write(vec![3; PAGE_SIZE], 0))));
            }
        }
    }
    fill_up(&mut h);
    let (before, _) = space(&h.coord);
    let (mut volume, _) = h.coord.into_parts();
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
    check_scrub(&mut volume).unwrap();
    (summary.consumed, before, after.free + after.retired)
}

/// Item 4 of the review: pages one abandonment of 16 consumes, per fill shape (MEASURED, 16
/// MiB volumes); all within the reserve's bound.
#[test]
fn abandonment_consumption_is_measured_per_fill_shape() {
    for shape in [
        Shape::Compact,
        Shape::SmallWrites,
        Shape::DeepPath,
        Shape::SecondDataset,
        Shape::ExtentChurn,
        Shape::Interleaved,
    ] {
        let (consumed, before, after) = abandonment_on(&MID, shape);
        eprintln!(
            "shape {shape:?} (MEASURED, 16 MiB): abandonment of 16 consumed {consumed} pages, S {before} -> {after}"
        );
        assert!(consumed <= ABANDONMENT_RESERVE_PAGES);
        assert!(before.saturating_sub(after) <= ABANDONMENT_RESERVE_PAGES);
    }
}

/// Item 4 of the review: after a reboot, cleanup's earlier-boot phase abandons the earlier
/// boot's temporaries in batches of 16 before it frees anything. With 48 sessions' worth of
/// empty temporaries left on a full 16 MiB volume (MEASURED): how far that phase lowers S,
/// and whether a session end arriving during it commits.
#[test]
fn after_a_reboot_cleanup_abandons_before_it_frees_and_an_end_during_it_is_measured() {
    let mut full = full(&MID, CoordinatorFaults::default(), 48, 0);
    // Room for the new boot's session to make its temporaries.
    let filler_session = full.harness.session(2);
    let cut = full.harness.submit(
        filler_session,
        Mutation::Truncate {
            scope: scope(),
            file: full.filler.id,
            epoch: full.filler.epoch,
            length: full.filler_bytes - 32 * PAGE,
            expected_revision: None,
        },
    );
    assert!(is_ok(&cut));
    let (volume, _) = full.harness.coord.into_parts();
    let volume = slatefs_testkit::mount(volume.into_device(), MountOptions::default()).unwrap();
    let coord = Coordinator::start_boot(volume, Nfc, CoordinatorOptions::default()).unwrap();
    let mut h = Harness::new(coord);
    let ender = h.session(7);
    for _ in 0..MAX_TEMPORARIES {
        assert!(is_ok(&h.temporary(ender)));
    }
    let (start, floor) = space(&h.coord);
    let reserve = reserve_of(&h.coord);
    let mut lowest = start;
    let mut steps = 0;
    let mut end_result = None;
    let mut not_raising = 0;
    while h.coord.housekeeping_pending() {
        let before = space(&h.coord).0;
        assert!(h.coord.run_once().unwrap().is_empty());
        assert_eq!(h.coord.cleanup_error(), None);
        let after = space(&h.coord).0;
        lowest = lowest.min(after);
        if after <= before && steps < 20 {
            not_raising += 1;
        }
        steps += 1;
        if steps == 20 {
            let generation = h.coord.volume().generation();
            let ended = h.coord.end_session(ender);
            end_result = Some((
                ended,
                h.coord.volume().generation() - generation,
                space(&h.coord).0,
            ));
        }
        assert!(steps < 2_000, "cleanup does not finish");
    }
    eprintln!(
        "reboot with 48 x 16 temporaries (MEASURED, 16 MiB): S {start} at the start (floor {floor}, reserve {reserve}), lowest {lowest}; {not_raising} of the first 20 housekeeping steps did not raise S; {steps} steps in all; an end at step 20 (result, generations, S after): {end_result:?}"
    );
    assert!(lowest >= 2 * floor);
    assert!(matches!(end_result, Some((Ok(()), _, _))), "{end_result:?}");
    h.drain();
    assert_eq!(orphan_count(&mut h.coord), 0);
    check(h.coord);
}

// ---------------------------------------------------------------------------------------
// Review round 2: futile reclaims are bounded.
// ---------------------------------------------------------------------------------------

/// Ends every holder in turn, `rounds` times, with nothing else committing in between.
/// Checks the bound: a refused end publishes at most one generation (its reclaim), and none
/// at all once a refused end has already reclaimed since the last other commit. Returns
/// (refused calls, generations they published, ends that committed).
fn refused_rounds(
    h: &mut Harness,
    holders: &mut Vec<SessionId>,
    rounds: usize,
) -> (usize, u64, usize) {
    let (mut refused, mut published, mut ended) = (0, 0, 0);
    let mut reclaimed_since_commit = false;
    let mut done: Vec<SessionId> = Vec::new();
    for _ in 0..rounds {
        for holder in holders.iter() {
            if done.contains(holder) {
                continue;
            }
            let generation = h.coord.volume().generation();
            match h.coord.end_session(*holder) {
                Ok(()) => {
                    ended += 1;
                    done.push(*holder);
                    reclaimed_since_commit = false;
                }
                Err(ObjectError::NoSpace) => {
                    refused += 1;
                    let wrote = h.coord.volume().generation() - generation;
                    assert!(wrote <= 1, "a refused end published {wrote} generations");
                    if wrote == 1 {
                        assert!(!reclaimed_since_commit, "a second futile reclaim");
                        reclaimed_since_commit = true;
                    }
                    published += wrote;
                }
                Err(other) => panic!("{other:?}"),
            }
        }
    }
    holders.retain(|holder| !done.contains(holder));
    (refused, published, ended)
}

/// Review round 2, item 1, on a real volume filled by the old rule (S = 2 × floor): ends
/// that stay refused publish at most one reclaim until something else commits; after a
/// client commit advances the generation, one more is allowed.
#[test]
fn refused_ends_on_an_old_rule_volume_publish_at_most_one_reclaim_per_generation() {
    let (image, epoch, saved) = full_image(full(&MID, without_reserve(), 8, 0));
    let mut h = resumed(&MID, &image, epoch, CoordinatorFaults::default());
    for holder in &saved.holders {
        h.coord.admit(*holder).unwrap();
    }
    let mut waiting = saved.holders.clone();
    let (refused, published, ended) = refused_rounds(&mut h, &mut waiting, 3);
    eprintln!("old rule, first rounds: {refused} refused calls published {published} generations; {ended} ends committed");
    assert!(refused >= 2, "ends did not stay refused");
    // Something else commits: one housekeeping step (the ended sessions' records retire).
    let generation = h.coord.volume().generation();
    assert!(h.coord.housekeeping_pending());
    assert!(h.coord.run_once().unwrap().is_empty());
    assert!(h.coord.volume().generation() > generation);
    let (refused, published, ended) = refused_rounds(&mut h, &mut waiting, 3);
    eprintln!("old rule, after a housekeeping commit: {refused} refused calls published {published} generations; {ended} ends committed");
    assert!(published <= 1 + ended as u64);
    check(h.coord);
}

/// Review round 2, item 1, deterministic: every abandonment refused (test hook). Ten
/// refused ends of four sessions publish exactly one generation; after a client commit,
/// exactly one more; once the hook is lifted every end commits.
#[test]
fn ends_that_stay_refused_publish_one_reclaim_until_something_else_commits() {
    let mut full = full(&MID, CoordinatorFaults::default(), 4, 0);
    let stuck = CoordinatorFaults {
        abandonment_always_refused_for_space: true,
        ..CoordinatorFaults::default()
    };
    full.harness.coord.inject_faults(stuck);
    let start = full.harness.coord.volume().generation();
    for k in 0..10 {
        let holder = full.holders[k % full.holders.len()];
        assert_eq!(
            full.harness.coord.end_session(holder),
            Err(ObjectError::NoSpace)
        );
    }
    let first = full.harness.coord.volume().generation();
    assert_eq!(
        first - start,
        1,
        "ten refused ends published {}",
        first - start
    );
    // A client commit that does not lower S.
    let client = full.harness.session(2);
    let overwrite = full
        .harness
        .write(client, &full.filler, 0, vec![4; PAGE_SIZE]);
    assert!(is_ok(&overwrite), "{overwrite:?}");
    let advanced = full.harness.coord.volume().generation();
    for k in 0..10 {
        let holder = full.holders[k % full.holders.len()];
        assert_eq!(
            full.harness.coord.end_session(holder),
            Err(ObjectError::NoSpace)
        );
    }
    assert_eq!(full.harness.coord.volume().generation() - advanced, 1);
    // Every refused session is as it was.
    for (holder, temps) in full
        .holders
        .iter()
        .zip(full.temporaries.chunks(MAX_TEMPORARIES))
    {
        let generation = full.harness.coord.volume().generation();
        assert_as_it_was(&mut full.harness.coord, *holder, temps, generation);
    }
    full.harness
        .coord
        .inject_faults(CoordinatorFaults::default());
    for holder in &full.holders {
        assert_eq!(full.harness.coord.end_session(*holder), Ok(()));
    }
    full.harness.drain();
    check(full.harness.coord);
}

// ---------------------------------------------------------------------------------------
// The shared calculation (#722).
// ---------------------------------------------------------------------------------------

/// `Coordinator::session_end_space` (what the service's start notice uses) draws the line where
/// client commits are refused, at every temporary limit: one-page writes run until one is
/// refused, with the requirement still met; the same write let through by the negative control
/// leaves it unmet. This volume is below 64 MiB, where that line and `client_commit_space`'s
/// (what the migration's check uses) are the same. From 64 MiB up client commits other than a
/// single delete stop 64 pages above it (#723, `slatefs_delete_only_pages.rs`).
#[test]
fn the_space_calculation_and_the_client_commit_rule_draw_the_same_line() {
    for (limit, abandonments) in [(1, 1), (16, 1), (17, 2), (64, 4)] {
        let options = CoordinatorOptions {
            max_temporaries: limit,
            ..CoordinatorOptions::default()
        };
        let mut h = booted(
            formatted(&CRASH_DISK),
            options,
            CoordinatorFaults::default(),
        );
        let session = h.session(2);
        let file = object(&h.create(session, b"filler"));
        let mut offset = 0;
        for bytes in [MAX_IO_BYTES, PAGE_SIZE] {
            loop {
                let before = h.coord.session_end_space();
                let wrote = h.write(session, &file, offset, vec![7; bytes]);
                if !is_ok(&wrote) {
                    assert!(is_no_space(&wrote), "{wrote:?}");
                    break;
                }
                offset += bytes as u64;
                let after = h.coord.session_end_space();
                assert!(
                    after.is_met() || after.available >= before.available,
                    "limit {limit}: an accepted write went from {before:?} to {after:?}"
                );
            }
        }
        let refused = h.coord.session_end_space();
        let (s, floor) = space(&h.coord);
        assert_eq!(refused.available, s);
        assert_eq!(
            refused.required,
            2 * floor + abandonments * (CRASH_DISK.pages / 64)
        );
        assert!(refused.is_met(), "limit {limit}: {refused:?}");
        h.coord.inject_faults(without_reserve());
        assert!(is_ok(&h.write(session, &file, offset, vec![7; PAGE_SIZE])));
        let let_through = h.coord.session_end_space();
        assert!(!let_through.is_met(), "limit {limit}: {let_through:?}");
        assert!(let_through.shortfall() > 0);
    }
}

// ---------------------------------------------------------------------------------------
// #723: deletes at the reserve.
// ---------------------------------------------------------------------------------------

/// Empty files `e{i}` a delete test may remove.
const EMPTY_FILES: u64 = 400;
/// Files `l{i}` of `LARGE_PAGES` pages: more than one transaction can free, so a remove
/// unlinks the file behind an orphan record and frees nothing in that commit.
const LARGE_FILES: u64 = 24;
const LARGE_PAGES: u64 = 65;
const LARGE_BYTES: u64 = LARGE_PAGES * PAGE;
const _: () = assert!(LARGE_PAGES > clean_slate_store::slatefs::MAX_PAYLOAD_PAGES);

/// Page `page` of large file `file`: its own bytes.
fn large_page(file: u64, page: u64) -> Vec<u8> {
    vec![(file * 7 + page * 3 + 1) as u8; PAGE_SIZE]
}

fn make_large(h: &mut Harness, session: SessionId, file: u64) {
    let made = object(&h.create(session, format!("l{file}").as_bytes()));
    let per_write = (MAX_IO_BYTES / PAGE_SIZE) as u64;
    for first in (0..LARGE_PAGES).step_by(per_write as usize) {
        let data = (first..LARGE_PAGES.min(first + per_write))
            .flat_map(|page| large_page(file, page))
            .collect();
        assert!(is_ok(&h.write(session, &made, first * PAGE, data)));
    }
}

/// Every byte of large file `file`, read through its name.
fn assert_large_content(coord: &mut Coord, file: u64) {
    let info = lookup(coord, format!("l{file}").as_bytes()).unwrap();
    assert_eq!(info.length, LARGE_BYTES);
    for page in 0..LARGE_PAGES {
        let mut out = vec![0; PAGE_SIZE];
        let read = coord
            .read(|r| r.read_at(&scope(), info.id, info.epoch, page * PAGE, &mut out))
            .unwrap();
        assert_eq!(read, PAGE_SIZE);
        assert!(out == large_page(file, page), "l{file} page {page}");
    }
}

fn lookup(
    coord: &mut Coord,
    name: &[u8],
) -> Result<clean_slate_store::slatefs::ObjectInfo, ObjectError> {
    coord.read(|r| r.lookup(&scope(), A, name))
}

/// A 16 MiB volume with the empty and the large files and a 16-page file `small`, filled by
/// clients until a write and then a create are refused: S at the reserve.
fn deletable_image() -> (Vec<u8>, u64) {
    let mut h = booted(
        formatted(&MID),
        CoordinatorOptions::default(),
        CoordinatorFaults::default(),
    );
    let maker = h.session(3);
    let names: Vec<Vec<u8>> = (0..EMPTY_FILES)
        .map(|i| format!("e{i}").into_bytes())
        .collect();
    for chunk in names.chunks(8) {
        let creates = chunk
            .iter()
            .map(|name| Mutation::Create {
                scope: scope(),
                folder: A,
                name: name.clone(),
                kind: ObjectKind::File,
                expected_revision: None,
            })
            .collect();
        assert!(is_ok(&h.group(vec![(maker, creates)])[0]));
    }
    for file in 0..LARGE_FILES {
        make_large(&mut h, maker, file);
    }
    let small = object(&h.create(maker, b"small"));
    assert!(is_ok(&h.write(maker, &small, 0, vec![9; MAX_IO_BYTES])));
    fill_up(&mut h);
    h.drain();
    let epoch = h.coord.boot_epoch();
    let (volume, _) = h.coord.into_parts();
    (volume.into_device().durable_image(), epoch)
}

fn removal(name: &[u8]) -> Mutation {
    Mutation::Remove {
        scope: scope(),
        folder: A,
        name: name.to_vec(),
        expected_revision: None,
    }
}

/// S is at or above twice the live floor plus the reserve.
fn assert_reserve_whole(coord: &Coord) {
    let (s, floor) = space(coord);
    let bound = 2 * floor + reserve_of(coord);
    assert!(s >= bound, "S {s}, bound {bound}");
}

/// What the names a request touches hold.
type Found = Vec<Result<clean_slate_store::slatefs::ObjectInfo, ObjectError>>;

/// Request `i` of a series at the reserve: the names it touches, the mutation given what they
/// hold, and whether what they hold before and after is the mutation done.
struct Series<'a> {
    names: &'a dyn Fn(u64) -> Vec<String>,
    mutation: &'a dyn Fn(u64, &Found) -> Mutation,
    done: &'a dyn Fn(&Found, &Found) -> bool,
}

/// Sends requests 0, 1, ... with no housekeeping between them until one is refused. S never
/// goes below the bound; the refused request is an unrecorded `NoSpace` that wrote nothing
/// and left its files as they were. Then space is freed and the identical request sent again:
/// it runs once. Returns how many were accepted first, `None` when all were.
fn send_until_refused(
    h: &mut Harness,
    count: u64,
    session: impl Fn(&Harness, u64) -> SessionId,
    series: &Series<'_>,
) -> Option<u64> {
    let find = |h: &mut Harness, i: u64| -> Found {
        (series.names)(i)
            .iter()
            .map(|name| lookup(&mut h.coord, name.as_bytes()))
            .collect()
    };
    assert_reserve_whole(&h.coord);
    for i in 0..count {
        let before = find(h, i);
        let mutation = (series.mutation)(i, &before);
        let (generation, s) = (h.coord.volume().generation(), space(&h.coord));
        let client = session(h, i);
        let done = h.submit(client, mutation.clone());
        assert_reserve_whole(&h.coord);
        if is_ok(&done) {
            assert!((series.done)(&before, &find(h, i)), "request {i}");
            continue;
        }
        assert_eq!(status(&done), Err(ObjectError::NoSpace), "{done:?}");
        assert_eq!(h.coord.volume().generation(), generation, "it wrote");
        assert_eq!(space(&h.coord), s);
        assert_eq!(find(h, i), before);
        // The same request while there is no space: refused the same way.
        let sequence = h.next_sequence(client);
        let again = h.submit(client, mutation.clone());
        assert_eq!(status(&again), Err(ObjectError::NoSpace));
        assert_eq!(h.next_sequence(client), sequence);
        // Space comes back; the request, with its sequence, runs now and only once.
        let other = h.session(3);
        assert!(is_ok(&h.remove(other, b"small")));
        h.drain();
        assert_eq!(find(h, i), before);
        let ran = h.submit(client, mutation);
        assert!(is_ok(&ran), "{ran:?}");
        assert_eq!(ran.sequence, sequence);
        assert!((series.done)(&before, &find(h, i)));
        let generation = h.coord.volume().generation();
        let Begun::Duplicate(outcome) = h
            .coord
            .begin(client, sequence, RequestTag::default())
            .unwrap()
        else {
            panic!("the request would run twice");
        };
        assert_eq!(Disposition::Durable(outcome), ran.disposition);
        assert_eq!(h.coord.volume().generation(), generation);
        assert_reserve_whole(&h.coord);
        return Some(i);
    }
    None
}

/// The removes of `prefix`0, `prefix`1, ... ([`send_until_refused`]).
fn remove_until_refused(
    h: &mut Harness,
    prefix: &str,
    files: u64,
    session: impl Fn(&Harness, u64) -> SessionId,
) -> Option<u64> {
    let removes = Series {
        names: &|i| vec![format!("{prefix}{i}")],
        mutation: &|i, _| removal(format!("{prefix}{i}").as_bytes()),
        done: &|_, after| after[0] == Err(ObjectError::NotFound),
    };
    send_until_refused(h, files, session, &removes)
}

/// #723: removes of empty files on a full volume, from one session and from a new session
/// each, stop at the reserve.
#[test]
fn empty_file_removes_on_a_full_volume_stop_at_the_reserve_and_the_refused_one_runs_once_later() {
    let (image, epoch) = deletable_image();
    let mut h = resumed(&MID, &image, epoch, CoordinatorFaults::default());
    let start = space(&h.coord);
    let one = remove_until_refused(&mut h, "e", EMPTY_FILES, |h, _| h.session(3));
    h.drain();
    check(h.coord);
    let mut h = resumed(&MID, &image, epoch, CoordinatorFaults::default());
    let each = remove_until_refused(&mut h, "e", EMPTY_FILES, |h, i| h.session(6_000 + i));
    h.drain();
    check(h.coord);
    eprintln!("empty-file removes from (S, floor) {start:?} (MEASURED, 16 MiB): refused after {one:?} by one session, after {each:?} by a new session each");
    assert!(each.is_some(), "no remove was refused");
}

/// A new session for each request of `series` on a full volume: some are accepted, one is
/// refused, and S never goes below the bound ([`send_until_refused`]).
fn new_sessions_stop_at_the_reserve(what: &str, count: u64, series: &Series<'_>) {
    let (image, epoch) = deletable_image();
    let mut h = resumed(&MID, &image, epoch, CoordinatorFaults::default());
    let start = space(&h.coord);
    let accepted = send_until_refused(&mut h, count, |h, i| h.session(6_000 + i), series);
    h.drain();
    check(h.coord);
    eprintln!("{what} from (S, floor) {start:?}, a new session each (MEASURED, 16 MiB): refused after {accepted:?}");
    assert!(
        accepted.expect("none was refused") > 0,
        "none was accepted at the reserve"
    );
}

fn renaming(from: String, to: String, replace: bool) -> Mutation {
    Mutation::Rename {
        from: scope(),
        from_parent: A,
        from_name: from.into_bytes(),
        to: scope(),
        to_parent: A,
        to_name: to.into_bytes(),
        replace,
        expected_revision: None,
    }
}

/// The second name holds the file the first one had, which has no file now.
fn renamed(before: &Found, after: &Found) -> bool {
    let id = |found: &Found, at: usize| found[at].clone().map(|info| (info.id, info.epoch));
    after[0] == Err(ObjectError::NotFound) && id(after, 1).is_ok() && id(after, 1) == id(before, 0)
}

/// #723: renames to a free name from new sessions stop at the reserve like removes.
#[test]
fn renames_on_a_full_volume_stop_at_the_reserve() {
    let renames = Series {
        names: &|i| vec![format!("e{i}"), format!("r{i}")],
        mutation: &|i, _| renaming(format!("e{i}"), format!("r{i}"), false),
        done: &renamed,
    };
    new_sessions_stop_at_the_reserve("renames", EMPTY_FILES, &renames);
}

/// #723: a rename that replaces a file deletes that file, and is under the same rule. A
/// refused one leaves both files under their names.
#[test]
fn renames_that_replace_a_file_on_a_full_volume_stop_at_the_reserve() {
    let renames = Series {
        names: &|i| vec![format!("e{}", 2 * i), format!("e{}", 2 * i + 1)],
        mutation: &|i, _| renaming(format!("e{}", 2 * i), format!("e{}", 2 * i + 1), true),
        done: &renamed,
    };
    new_sessions_stop_at_the_reserve("replacing renames", EMPTY_FILES / 2, &renames);
}

/// #723: truncates from new sessions stop at the reserve. These lengthen an empty file, which
/// writes no payload page: what they cost is metadata.
#[test]
fn truncates_on_a_full_volume_stop_at_the_reserve() {
    let truncates = Series {
        names: &|i| vec![format!("e{i}")],
        mutation: &|_, before| {
            let file = before[0].as_ref().unwrap();
            Mutation::Truncate {
                scope: scope(),
                file: file.id,
                epoch: file.epoch,
                length: PAGE,
                expected_revision: None,
            }
        },
        done: &|_, after| after[0].as_ref().is_ok_and(|info| info.length == PAGE),
    };
    new_sessions_stop_at_the_reserve("truncates", EMPTY_FILES, &truncates);
}

/// #723: a file of more than 64 pages is removed when the rules allow it, and refused for
/// space, whole, when its unlink would spend the reserve. Its cleanup then returns its pages.
#[test]
fn large_file_removes_on_a_full_volume_are_accepted_or_refused_by_the_same_rule() {
    let (image, epoch) = deletable_image();
    let mut h = resumed(&MID, &image, epoch, CoordinatorFaults::default());
    let start = space(&h.coord);
    let mut accepted = 0;
    let mut refused = None;
    for i in 0..LARGE_FILES {
        let name = format!("l{i}").into_bytes();
        let before = lookup(&mut h.coord, &name).unwrap();
        let used = h.coord.volume().allocator().counters().used;
        let client = h.session(7_000 + i);
        let done = h.submit(client, removal(&name));
        assert_reserve_whole(&h.coord);
        if is_ok(&done) {
            accepted += 1;
            // The pages are not free yet: only the name is gone.
            assert_eq!(lookup(&mut h.coord, &name), Err(ObjectError::NotFound));
            assert!(h.coord.volume().allocator().counters().used + 8 >= used);
            continue;
        }
        assert_eq!(status(&done), Err(ObjectError::NoSpace), "{done:?}");
        assert_eq!(lookup(&mut h.coord, &name), Ok(before));
        assert_large_content(&mut h.coord, i);
        refused = Some((client, name));
        break;
    }
    eprintln!("large-file removes from (S, floor) {start:?} (MEASURED, 16 MiB): {accepted} accepted, then refused: {}", refused.is_some());
    assert!(accepted > 0);
    let (client, name) = refused.expect("no large-file remove was refused");
    // The accepted ones' cleanup returns their pages; the refused remove then runs.
    let before = space(&h.coord).0;
    let mut lowest = before;
    while h.coord.housekeeping_pending() {
        assert!(h.coord.run_once().unwrap().is_empty());
        assert_eq!(h.coord.cleanup_error(), None);
        lowest = lowest.min(space(&h.coord).0);
    }
    let after = space(&h.coord).0;
    eprintln!("their cleanup (MEASURED): S {before} -> {after}, lowest {lowest}");
    assert!(after + 8 >= before + accepted * LARGE_PAGES);
    assert!(is_ok(&h.submit(client, removal(&name))));
    h.drain();
    assert_eq!(orphan_count(&mut h.coord), 0);
    check(h.coord);
}

/// #723: 48 sessions at the temporary limit end on a full volume while clients keep removing
/// empty and large files. Every end completes, client commits leave the reserve alone, and a
/// remove is accepted or refused for space, never anything else.
#[test]
fn removes_while_many_sessions_abandon_temporaries_never_stop_an_end() {
    let mut h = booted(
        formatted(&MID),
        CoordinatorOptions::default(),
        CoordinatorFaults::default(),
    );
    let maker = h.session(3);
    for i in 0..150 {
        assert!(is_ok(&h.create(maker, format!("e{i}").as_bytes())));
    }
    for file in 0..6 {
        make_large(&mut h, maker, file);
    }
    let holders: Vec<SessionId> = (0..48).map(|n| h.session(100 + n)).collect();
    for holder in &holders {
        for _ in 0..MAX_TEMPORARIES {
            assert!(is_ok(&h.temporary(*holder)));
        }
    }
    fill_up(&mut h);
    let names: Vec<String> = (0..150)
        .map(|i| {
            if i % 25 == 24 {
                format!("l{}", i / 25)
            } else {
                format!("e{i}")
            }
        })
        .collect();
    let mut removes = names.iter().enumerate();
    let mut waiting = holders.clone();
    let (mut accepted, mut refused, mut ends_refused, mut attempts) = (0, 0, 0, 0);
    while !waiting.is_empty() {
        let holder = waiting.remove(0);
        attempts += 1;
        assert!(attempts < 48 * 20, "an end is stuck");
        match h.coord.end_session(holder) {
            Ok(()) => {}
            Err(ObjectError::NoSpace) => {
                ends_refused += 1;
                waiting.push(holder);
                h.coord.run_once().unwrap();
            }
            Err(other) => panic!("{other:?}"),
        }
        for (i, name) in removes.by_ref().take(3) {
            let session = h.session(8_000 + i as u64);
            let (done, _) = client_step(&mut h, session, removal(name.as_bytes()));
            let found = lookup(&mut h.coord, name.as_bytes());
            if is_ok(&done) {
                assert_eq!(found, Err(ObjectError::NotFound));
                accepted += 1;
            } else {
                assert_eq!(status(&done), Err(ObjectError::NoSpace), "{done:?}");
                assert!(found.is_ok(), "a refused remove removed {name}");
                refused += 1;
            }
        }
    }
    h.drain();
    let mut released = h.coord.take_released();
    released.sort();
    assert_eq!(released, holders);
    assert_eq!(orphan_count(&mut h.coord), 0);
    eprintln!("48 ends among removes (MEASURED, 16 MiB): {ends_refused} end attempts refused, {accepted} removes accepted, {refused} refused for space");
    assert!(accepted > 0 && refused > 0);
    check(h.coord);
}

/// One remove of the large file `l0` by session 40, then its cleanup to the end. Returns
/// whether the remove was answered as a success; stops at the first failure.
fn remove_and_clean(h: &mut Harness) -> bool {
    let client = h.session(40);
    let sequence = h.next_sequence(client);
    let Ok(Begun::Operation(operation)) = h.coord.begin(client, sequence, RequestTag::default())
    else {
        panic!("not begun");
    };
    h.coord.stage(operation, removal(b"l0")).unwrap();
    h.coord.commit(operation).unwrap();
    let answered = match h.coord.run() {
        Ok(done) => done
            .iter()
            .any(|c| matches!(&c.disposition, Disposition::Durable(o) if o.status == STATUS_OK)),
        Err(_) => false,
    };
    while !h.coord.is_poisoned() && h.coord.housekeeping_pending() {
        if h.coord.run_once().is_err() {
            break;
        }
    }
    answered
}

/// #723: power cut at every write and flush of a large-file remove on a full volume and of
/// its whole cleanup, then a restart (the same boot, and the next one). The file is whole
/// under its name or the name is gone; it is gone whenever the remove had been answered; the
/// restarted cleanup returns the space, and the checkers find nothing.
#[test]
fn a_crash_in_a_large_remove_or_its_cleanup_leaves_the_file_whole_or_gone() {
    let mut h = booted(
        formatted(&CRASH_DISK),
        CoordinatorOptions::default(),
        CoordinatorFaults::default(),
    );
    let maker = h.session(3);
    make_large(&mut h, maker, 0);
    fill_up(&mut h);
    let id = lookup(&mut h.coord, b"l0").unwrap();
    let used_full = h.coord.volume().allocator().counters().used;
    let epoch = h.coord.boot_epoch();
    let (volume, _) = h.coord.into_parts();
    let image = volume.into_device().durable_image();

    let device = CRASH_DISK.device_from_image(&image);
    let open = |device: FaultDevice, next_boot: bool| {
        let volume = slatefs_testkit::mount(device, MountOptions::default()).unwrap();
        let options = CoordinatorOptions::default();
        Harness::new(if next_boot {
            Coordinator::start_boot(volume, Nfc, options).unwrap()
        } else {
            Coordinator::resume(volume, Nfc, options, epoch).unwrap()
        })
    };
    let mut h = open(device.clone(), false);
    let start = device.log().len();
    assert!(remove_and_clean(&mut h), "the remove was refused");
    let end = device.log().len();
    let mut rng = Rng(SEED);
    let (mut whole, mut gone, mut gone_with_cleanup, mut answered_cases) = (0, 0, 0, 0);
    for at in start..end {
        let device = CRASH_DISK.device_from_image_with(&image, crash_config(at));
        let answered = remove_and_clean(&mut open(device.clone(), false));
        let pending = device.pending();
        let mut plans: Vec<Vec<CrashStep>> = vec![
            Vec::new(),
            (0..pending.len()).map(CrashStep::Persist).collect(),
        ];
        plans.extend(sampled_plans(pending.len(), 1, &mut rng));
        for (case, plan) in plans.iter().enumerate() {
            let crashed = device.crash_image(plan);
            let mut h = open(CRASH_DISK.device_from_image(&crashed), case % 2 == 1);
            let orphans = orphan_count(&mut h.coord);
            match lookup(&mut h.coord, b"l0") {
                Ok(found) => {
                    assert!(!answered, "op {at}: answered, and the name is back");
                    assert_eq!(found, id, "op {at}");
                    assert_eq!(orphans, 0, "op {at}: a named file with an orphan record");
                    assert_large_content(&mut h.coord, 0);
                    whole += 1;
                }
                Err(error) => {
                    assert_eq!(error, ObjectError::NotFound);
                    assert_eq!(
                        h.coord.read(|r| r.open(&scope(), id.id, id.epoch)).err(),
                        Some(ObjectError::Stale)
                    );
                    gone += 1;
                    gone_with_cleanup += usize::from(orphans > 0);
                    answered_cases += usize::from(answered);
                    h.drain();
                    let used = h.coord.volume().allocator().counters().used;
                    assert!(
                        used + LARGE_PAGES <= used_full + 8,
                        "op {at}: used {used_full} -> {used}"
                    );
                }
            }
            h.drain();
            assert_eq!(orphan_count(&mut h.coord), 0);
            check(h.coord);
        }
    }
    eprintln!("large remove and cleanup: {} crash points; file whole {whole}, gone {gone} ({gone_with_cleanup} with cleanup left, {answered_cases} after the answer)", end - start);
    assert!(whole > 0 && gone_with_cleanup > 0 && answered_cases > 0);
}
