// SlateFS #723: on volumes of 64 MiB and up, 64 pages that only deletes may use
// (`DELETE_ONLY_PAGES`). A client group commit that lowers S = free + retired must leave
// S >= 2 x floor + A + 64, A being the session-end reserve (#717); a group of exactly one
// request that is exactly one `Remove` must leave S >= 2 x floor + A, as before #723. The
// offline migration requires the 64 pages of its target too.
//
// "Room" below is S - (2 x floor + A): writes stop at room 64, deletes at room 0. The negative
// control `no_delete_only_pages` is the rule before #723, `no_abandonment_reserve` the one
// before #717 (it shows what a commit would have left, had it not been refused).
//
// The storage service side is in `slatefs_service_full_volume.rs`. Plain and encrypted:
// `slatefs_delete_only_pages_encrypted.rs` `include!`s this file (hence `//`, not `//!`).

mod slatefs_testkit;

use std::collections::BTreeMap;

use clean_slate_block::fake::FakeBlockDevice;
use clean_slate_block::fault_device::{
    sampled_plans, CrashStep, FaultConfig, FaultDevice, OpRef, PowerLoss, SplitMix64 as Rng,
};
use clean_slate_block::{BlockDeviceId, BlockGeometry};
use clean_slate_store::slatefs::{
    check_volume_namespace, client_commit_space, client_reserve, format, session_end_space, Begun,
    Completion, Coordinator, CoordinatorFaults, CoordinatorOptions, DatasetClass, Disposition,
    Features, MountOptions, Mutation, NameCheck, ObjectError, ObjectKind, RequestTag, ResultObject,
    Scope, SessionEndSpace, SessionId, Volume, DELETE_ONLY_PAGES, INCOMPAT_ORPHAN_RECORDS,
    INCOMPAT_OUTCOME_RECORDS, MAX_IO_BYTES, MAX_TEMPORARIES, MAX_TEMPORARIES_LIMIT, OBJECT_ID_BASE,
    PAGE_SIZE, STATUS_OK,
};
use clean_slate_store::slatefs_migrate::{
    migrate, target_space, verify, Migration, MigrationError, MigrationNames,
};
use clean_slate_store::{ObjectStore, ROOT_FOLDER_ID};
use slatefs_testkit::{check_scrub, Disk};

/// 64 MiB: the smallest volume with pages for deletes, and a session-end reserve of 256.
const BIG: Disk = Disk::new(512, 512, 16_384);
/// One page less: no pages for deletes, and a reserve of 16,383 / 64 = 255.
const UNDER: Disk = Disk::new(512, 512, 16_383);
const PAGE: u64 = PAGE_SIZE as u64;
/// The dataset every volume here creates first.
const A: u64 = OBJECT_ID_BASE + 1;
/// The session that fills volumes.
const FILLER: u64 = 2;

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

type Coord = Coordinator<FaultDevice, Nfc>;

/// The rule as built.
fn rule() -> CoordinatorFaults {
    CoordinatorFaults::default()
}

/// The rule before #723.
fn before() -> CoordinatorFaults {
    CoordinatorFaults {
        no_delete_only_pages: true,
        ..CoordinatorFaults::default()
    }
}

/// The rule before #717: only the planner's own.
fn no_reserve() -> CoordinatorFaults {
    CoordinatorFaults {
        no_abandonment_reserve: true,
        ..CoordinatorFaults::default()
    }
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

fn create(name: &str, kind: ObjectKind) -> Mutation {
    Mutation::Create {
        scope: Scope::dataset(A),
        folder: A,
        name: name.as_bytes().to_vec(),
        kind,
        expected_revision: None,
    }
}

fn remove(name: &str) -> Mutation {
    Mutation::Remove {
        scope: Scope::dataset(A),
        folder: A,
        name: name.as_bytes().to_vec(),
        expected_revision: None,
    }
}

fn write(file: (u64, u64), offset: u64, bytes: usize) -> Mutation {
    Mutation::Write {
        scope: Scope::dataset(A),
        file: file.0,
        epoch: file.1,
        offset,
        data: vec![7; bytes],
        expected_revision: None,
    }
}

fn temporary() -> Mutation {
    Mutation::CreateTemporary {
        scope: Scope::dataset(A),
        folder: A,
    }
}

fn rename(from: &str, to: &str) -> Mutation {
    Mutation::Rename {
        from: Scope::dataset(A),
        from_parent: A,
        from_name: from.as_bytes().to_vec(),
        to: Scope::dataset(A),
        to_parent: A,
        to_name: to.as_bytes().to_vec(),
        replace: false,
        expected_revision: None,
    }
}

type Request = (SessionId, Vec<Mutation>);

struct Harness {
    coord: Coord,
    /// The latest sequence each session used.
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

    fn generation(&self) -> u64 {
        self.coord.volume().generation()
    }

    /// The length of the file `name`, `None` when there is no such name.
    fn length(&mut self, name: &str) -> Option<u64> {
        let scope = Scope::dataset(A);
        match self.coord.read(|r| r.lookup(&scope, A, name.as_bytes())) {
            Ok(info) => Some(info.length),
            Err(ObjectError::NotFound) => None,
            Err(error) => panic!("{name}: {error:?}"),
        }
    }

    /// One request per entry, all queued, then one `run`. Each session may appear once.
    fn group(&mut self, requests: Vec<Request>) -> Vec<Completion> {
        for (session, mutations) in requests {
            let latest = match self.sequences.get(&session) {
                Some(latest) => *latest,
                None => self.coord.admit(session).unwrap(),
            };
            self.sequences.insert(session, latest);
            let Begun::Operation(operation) = self
                .coord
                .begin(session, latest + 1, RequestTag::default())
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

    /// One request of one mutation, in a group commit of its own.
    fn one(&mut self, session: u64, mutation: Mutation) -> Completion {
        let session = self.session(session);
        let mut done = self.group(vec![(session, vec![mutation])]);
        assert_eq!(done.len(), 1);
        done.remove(0)
    }

    /// S = free + retired.
    fn s(&self) -> u64 {
        let counters = self.coord.volume().allocator().counters();
        counters.free + counters.retired
    }

    fn floor(&self) -> u64 {
        self.coord.volume().allocator().commit_floor()
    }

    /// S above twice the live floor and the session-end reserve (256 pages on 64 MiB, written
    /// out here: the tests do not take the bound from the code they check).
    fn room(&self) -> i64 {
        assert_eq!(self.coord.volume().allocator().page_count(), BIG.pages);
        self.s() as i64 - 2 * self.floor() as i64 - 256
    }

    /// Idle calls until no housekeeping is left (bounded).
    fn drain(&mut self) {
        let mut calls = 0;
        while self.coord.housekeeping_pending() {
            assert!(self.coord.run_once().unwrap().is_empty());
            assert_eq!(self.coord.cleanup_error(), None);
            calls += 1;
            assert!(calls < 2_000, "housekeeping does not finish");
        }
    }

    /// Appends single pages to `file` under the planner's own rule until at most `room` is
    /// left, and returns what is (a write that adds a node takes more than its page).
    fn lower_to(&mut self, file: &mut Growing, room: i64) -> i64 {
        self.coord.inject_faults(no_reserve());
        while self.room() > room {
            assert!(is_ok(&file.append(self, PAGE_SIZE)));
        }
        self.coord.inject_faults(rule());
        self.room()
    }

    /// The volume as it is on the device now, for [`Image::resume`].
    fn image(&self) -> Image {
        Image {
            bytes: self.coord.volume().device().durable_image(),
            epoch: self.coord.boot_epoch(),
        }
    }

    /// The namespace check and the scrub.
    fn check(self) {
        let (mut volume, _) = self.coord.into_parts();
        let findings = check_volume_namespace(&mut volume).unwrap().findings;
        assert!(findings.is_empty(), "{findings:?}");
        check_scrub(&mut volume).unwrap();
    }
}

/// A file one session appends to.
#[derive(Clone, Copy)]
struct Growing {
    session: u64,
    file: (u64, u64),
    length: u64,
}

impl Growing {
    fn append(&mut self, h: &mut Harness, bytes: usize) -> Completion {
        let wrote = h.one(self.session, write(self.file, self.length, bytes));
        if is_ok(&wrote) {
            self.length += bytes as u64;
        }
        wrote
    }
}

#[derive(Clone)]
struct Image {
    bytes: Vec<u8>,
    epoch: u64,
}

impl Image {
    /// The same boot again (a same-boot service restart): resume writes nothing.
    fn resume(&self, faults: CoordinatorFaults) -> Harness {
        self.resume_on(BIG.device_from_image(&self.bytes), faults)
    }

    fn resume_on(&self, device: FaultDevice, faults: CoordinatorFaults) -> Harness {
        let volume = slatefs_testkit::mount(device, MountOptions::default()).unwrap();
        let options = CoordinatorOptions::default();
        let mut coord = Coordinator::resume(volume, Nfc, options, self.epoch).unwrap();
        coord.inject_faults(faults);
        Harness::new(coord)
    }

    /// The next boot.
    fn reboot(&self, faults: CoordinatorFaults) -> Harness {
        let device = BIG.device_from_image(&self.bytes);
        let volume = slatefs_testkit::mount(device, MountOptions::default()).unwrap();
        let options = CoordinatorOptions::default();
        Harness::new(Coordinator::start_boot_with_faults(volume, Nfc, options, faults).unwrap())
    }
}

/// A started boot on a fresh volume with dataset A.
fn booted(disk: &Disk, faults: CoordinatorFaults) -> Harness {
    let volume = slatefs_testkit::mount(formatted(disk), MountOptions::default()).unwrap();
    let options = CoordinatorOptions::default();
    let coord = Coordinator::start_boot_with_faults(volume, Nfc, options, faults).unwrap();
    let mut h = Harness::new(coord);
    let dataset = h.one(
        1,
        Mutation::CreateDataset {
            class: DatasetClass::User,
            owner: 1,
        },
    );
    assert_eq!(object(&dataset).id, A);
    h
}

fn make_file(h: &mut Harness, name: &str, pages: usize) -> Growing {
    let made = object(&h.one(FILLER, create(name, ObjectKind::File)));
    let mut file = Growing {
        session: FILLER,
        file: (made.id, made.epoch),
        length: 0,
    };
    let mut left = pages * PAGE_SIZE;
    while left > 0 {
        let bytes = left.min(MAX_IO_BYTES);
        assert!(is_ok(&file.append(h, bytes)));
        left -= bytes;
    }
    file
}

/// What a volume holds before it is filled up.
#[derive(Clone, Copy, Default)]
struct Contents {
    /// Sessions 100 and up, each with 16 empty temporaries.
    holders: u64,
    /// Files `big0` and up, of 65 pages and more.
    large: usize,
    /// Empty files `e0` and up.
    empty: usize,
}

/// A volume filled until the rule it was filled by refused more.
struct Filled {
    h: Harness,
    filler: Growing,
    /// The holders' temporaries, 16 to each, in holder order.
    temporaries: Vec<(u64, u64)>,
}

/// Contents, one of each other kind of thing to delete, then a filler written 64 KiB at a time
/// and empty files made, each until refused for space, by the rule of `faults`.
fn filled(faults: CoordinatorFaults, contents: Contents) -> Filled {
    let mut h = booted(&BIG, faults);
    let mut temporaries = Vec::new();
    for holder in 0..contents.holders {
        for _ in 0..MAX_TEMPORARIES {
            let made = object(&h.one(100 + holder, temporary()));
            temporaries.push((made.id, made.epoch));
        }
    }
    for n in 0..contents.large {
        make_file(&mut h, &format!("big{n}"), 65 + 7 * (n % 20));
    }
    for (name, pages) in [("one", 1), ("sixteen", 16), ("sixtyfour", 64)] {
        make_file(&mut h, name, pages);
    }
    for name in ["folder", "full folder"] {
        let made = object(&h.one(FILLER, create(name, ObjectKind::Folder)));
        if name == "full folder" {
            let child = Mutation::Create {
                scope: Scope::dataset(A),
                folder: made.id,
                name: b"child".to_vec(),
                kind: ObjectKind::File,
                expected_revision: None,
            };
            assert!(is_ok(&h.one(FILLER, child)));
        }
    }
    let names: Vec<String> = (0..contents.empty).map(|n| format!("e{n}")).collect();
    for names in names.chunks(8) {
        let session = h.session(FILLER);
        let creates = names.iter().map(|n| create(n, ObjectKind::File)).collect();
        assert!(is_ok(&h.group(vec![(session, creates)])[0]));
    }
    let mut filler = make_file(&mut h, "filler", 0);
    loop {
        let wrote = filler.append(&mut h, MAX_IO_BYTES);
        if !is_ok(&wrote) {
            assert!(is_no_space(&wrote), "{wrote:?}");
            break;
        }
    }
    for n in 0.. {
        assert!(n < 20_000, "creates never refused");
        let made = h.one(FILLER, create(&format!("c{n}"), ObjectKind::File));
        if !is_ok(&made) {
            assert!(is_no_space(&made), "{made:?}");
            break;
        }
    }
    Filled {
        h,
        filler,
        temporaries,
    }
}

/// Sends `mutations` one by one, each from a session of its own (numbers `first` and up), with
/// no housekeeping between; returns how many were refused for space and the lowest room.
fn from_new_sessions(h: &mut Harness, first: u64, mutations: Vec<Mutation>) -> (usize, i64) {
    let (mut refused, mut lowest) = (0, h.room());
    for (n, mutation) in mutations.into_iter().enumerate() {
        let done = h.one(first + n as u64, mutation);
        if !is_ok(&done) {
            assert!(is_no_space(&done), "{done:?}");
            refused += 1;
        }
        lowest = lowest.min(h.room());
    }
    (refused, lowest)
}

fn large_deletes(count: usize) -> Vec<Mutation> {
    (0..count).map(|n| remove(&format!("big{n}"))).collect()
}

const LARGE: usize = 20;

// ---------------------------------------------------------------------------------------
// The bound.
// ---------------------------------------------------------------------------------------

/// The 64 pages start at 16,384 pages, whatever the temporary limit, and the two calculations
/// over a state differ by exactly them.
#[test]
fn the_pages_for_deletes_start_at_64_mib() {
    assert_eq!(DELETE_ONLY_PAGES, 64);
    for (pages, limit, reserve) in [
        (256, MAX_TEMPORARIES, 4),
        (2_048, MAX_TEMPORARIES, 32),
        (16_383, MAX_TEMPORARIES, 255),
        (16_384, MAX_TEMPORARIES, 256 + 64),
        (16_384, 17, 512 + 64),
        (16_384, MAX_TEMPORARIES_LIMIT, 1_024 + 64),
        (262_144, MAX_TEMPORARIES, 256 + 64),
    ] {
        assert_eq!(client_reserve(pages, limit), reserve, "{pages}, {limit}");
    }
    for (disk, extra) in [(UNDER, 0), (BIG, 64)] {
        let h = booted(&disk, rule());
        let state = h.coord.volume().allocator();
        let ends = session_end_space(state, MAX_TEMPORARIES);
        let clients = client_commit_space(state, MAX_TEMPORARIES);
        assert_eq!(clients.available, ends.available);
        assert_eq!(clients.required, ends.required + extra);
        // What the service's start notice reads stays the session-end line.
        assert_eq!(h.coord.session_end_space(), ends);
    }
}

/// One-page writes stop at exactly 2 x floor + 255 on 16,383 pages and at 2 x floor + 256 + 64
/// on 16,384; by the rule before #723, 64 pages later on the second only.
#[test]
fn writes_stop_64_pages_earlier_from_16_384_pages_up() {
    for (disk, faults, kept) in [
        (UNDER, rule(), 255),
        (UNDER, before(), 255),
        (BIG, rule(), 320),
        (BIG, before(), 256),
    ] {
        let mut h = booted(&disk, faults);
        let mut file = make_file(&mut h, "filler", 0);
        for bytes in [MAX_IO_BYTES, PAGE_SIZE] {
            loop {
                let wrote = file.append(&mut h, bytes);
                if !is_ok(&wrote) {
                    assert!(is_no_space(&wrote), "{wrote:?}");
                    break;
                }
            }
        }
        assert_eq!(h.s(), 2 * h.floor() + kept, "{} pages", disk.pages);
    }
}

/// Page by page to both bounds. One-page writes run until one is refused, which is at room 64
/// exactly; then, from room 4, empty files are deleted, each by a session of its own (which
/// adds its first outcome record), until one is refused. Every accepted commit left its bound
/// or did not lower S, and each refused one would have gone below its bound: measured by
/// letting it through with no reserve.
#[test]
fn writes_stop_at_room_64_and_deletes_at_room_0() {
    let contents = Contents {
        empty: 400,
        ..Contents::default()
    };
    let Filled {
        mut h, mut filler, ..
    } = filled(rule(), contents);
    while is_ok(&filler.append(&mut h, PAGE_SIZE)) {
        assert!(h.room() >= 64);
    }
    assert_eq!(h.room(), 64);
    let grow = |filler: &Growing| write(filler.file, filler.length, PAGE_SIZE);
    let mut free = h.image().resume(no_reserve());
    assert!(is_ok(&free.one(FILLER, grow(&filler))));
    assert!(free.room() < 64, "{}", free.room());

    h.lower_to(&mut filler, 4);
    let done = h.one(FILLER, grow(&filler));
    assert_eq!(status(&done), Err(ObjectError::NoSpace));
    for n in 0..400 {
        let (room, delete) = (h.room(), remove(&format!("e{n}")));
        let done = h.one(400 + n, delete.clone());
        if is_ok(&done) {
            assert!(h.room() >= 0 || h.room() >= room);
            continue;
        }
        assert_eq!(status(&done), Err(ObjectError::NoSpace));
        assert_eq!(h.room(), room);
        h.coord.inject_faults(no_reserve());
        assert!(is_ok(&h.one(400 + n, delete)));
        eprintln!(
            "delete {n} refused at room {room}, would leave {}",
            h.room()
        );
        assert!(h.room() < 0, "refused at room {room}, left {}", h.room());
        return h.check();
    }
    panic!("no delete was refused");
}

/// A volume at room `room` or a little less whose next large delete lowers S (it splits a tree
/// node; most do not), and that delete's file.
fn before_a_lowering_delete(room: i64) -> (Harness, Growing, String) {
    let contents = Contents {
        large: 2 * LARGE,
        ..Contents::default()
    };
    let Filled {
        mut h, mut filler, ..
    } = filled(rule(), contents);
    for n in 0..contents.large {
        h.lower_to(&mut filler, room);
        let (image, room) = (h.image(), h.room());
        let name = format!("big{n}");
        assert!(is_ok(&h.one(200 + n as u64, remove(&name))));
        if h.room() < room {
            return (image.resume(rule()), filler, name);
        }
    }
    panic!("no large delete lowered S");
}
// ---------------------------------------------------------------------------------------
// Large files.
// ---------------------------------------------------------------------------------------

/// The reported case: 20 large files deleted one after the other on a volume that writes have
/// filled, no housekeeping between. Filled and served by the rule before #723, some are
/// refused.
#[test]
fn twenty_large_files_are_deleted_on_a_full_volume() {
    let contents = Contents {
        large: LARGE,
        ..Contents::default()
    };
    let mut refusals = Vec::new();
    for faults in [rule(), before()] {
        let mut h = filled(faults, contents).h;
        let start = h.room();
        let (refused, lowest) = from_new_sessions(&mut h, 200, large_deletes(LARGE));
        eprintln!("20 large deletes (MEASURED): room {start}, lowest {lowest}, refused {refused}");
        assert!(lowest >= 0);
        refusals.push(refused);
        h.drain();
        h.check();
    }
    assert_eq!(refusals[0], 0);
    assert!(refusals[1] > 0, "the control refused nothing");
}

/// The same 20 queued together: every one is accepted, whatever groups halving makes of them.
#[test]
fn every_large_delete_of_a_group_is_accepted() {
    let contents = Contents {
        large: LARGE,
        ..Contents::default()
    };
    let Filled {
        mut h, mut filler, ..
    } = filled(rule(), contents);
    h.lower_to(&mut filler, 64);
    let requests = large_deletes(LARGE)
        .into_iter()
        .enumerate()
        .map(|(n, delete)| (h.session(200 + n as u64), vec![delete]))
        .collect();
    let done = h.group(requests);
    assert_eq!(done.len(), LARGE);
    assert!(done.iter().all(is_ok), "{done:?}");
    assert!(h.room() >= 0);
    h.drain();
    h.check();
}

// ---------------------------------------------------------------------------------------
// Who gets the lower bound.
// ---------------------------------------------------------------------------------------

/// A volume filled by the rule before #723, at about room 32: deletes given back, then taken.
fn already_full(contents: Contents) -> Filled {
    let mut full = filled(before(), contents);
    assert!((0..=2).contains(&full.h.room()), "{}", full.h.room());
    assert!(is_ok(&full.h.one(FILLER, remove("sixtyfour"))));
    full.h.drain();
    full.h.lower_to(&mut full.filler, 32);
    full
}

/// On volumes filled by the rule before #723 every kind of delete, failing ones included, is
/// answered as by that rule: the same answers, generations and space, commit by commit, with
/// no room and with some.
#[test]
fn every_kind_of_delete_on_a_volume_already_full_is_answered_as_before() {
    let contents = Contents {
        large: 10,
        empty: 400,
        ..Contents::default()
    };
    let mut names: Vec<String> = (0..5).map(|n| format!("big{n}")).collect();
    names.extend(["folder", "full folder", "no such name"].map(str::to_owned));
    names.extend((0..400).map(|n| format!("e{n}")));
    names.extend((5..10).map(|n| format!("big{n}")));
    // Last, because these give their pages back at once.
    names.extend(["one", "sixteen"].map(str::to_owned));
    let mut images = vec![already_full(contents).h.image()];
    images.push(filled(before(), contents).h.image());
    let mut refusals = 0;
    for image in images {
        let run = |faults| {
            let mut h = image.resume(faults);
            let start = h.room();
            let mut answers = Vec::new();
            for (n, name) in names.iter().enumerate() {
                // New sessions, then one session for the last files.
                let session = if n < 300 { 300 + n as u64 } else { FILLER };
                let done = h.one(session, remove(name));
                answers.push((status(&done), h.generation(), h.s(), h.floor()));
            }
            (h, start, answers)
        };
        let (_, _, today) = run(before());
        let (h, start, ruled) = run(rule());
        assert!(start < 64);
        assert_eq!(ruled, today);
        let refused = ruled.iter().filter(|a| a.0 == Err(ObjectError::NoSpace));
        let refused = refused.count();
        eprintln!(
            "{} deletes from room {start} (MEASURED): {refused} refused",
            names.len()
        );
        refusals += refused;
        h.check();
    }
    // The images do reach the line, where today's rule refuses too.
    assert!(refusals > 0);
}

type Kind<'a> = (&'static str, Box<dyn Fn(u64) -> (u64, Vec<Mutation>) + 'a>);

/// Everything that is not a single delete is refused where it would lower S below room 64,
/// one request with several deletes and one that only records its failure included; before
/// #723 each of them was accepted there.
#[test]
fn nothing_but_a_single_delete_gets_the_lower_bound() {
    let contents = Contents {
        holders: 3,
        large: 2,
        empty: 400,
    };
    let full = already_full(contents);
    let image = full.h.image();
    let (filler, temporaries) = (full.filler, &full.temporaries);
    let long = |n: u64| format!("{n:0>200}");
    let kinds: Vec<Kind> = vec![
        ("create a file", {
            Box::new(|n| (400 + n, vec![create(&long(n), ObjectKind::File)]))
        }),
        ("create a folder", {
            Box::new(|n| (400 + n, vec![create(&long(n), ObjectKind::Folder)]))
        }),
        ("create a dataset", {
            let class = DatasetClass::User;
            Box::new(move |n| (400 + n, vec![Mutation::CreateDataset { class, owner: 1 }]))
        }),
        ("create a temporary", {
            Box::new(|n| (400 + n, vec![temporary()]))
        }),
        ("write a page", {
            Box::new(move |_| (FILLER, vec![write(filler.file, filler.length, PAGE_SIZE)]))
        }),
        ("rename", {
            Box::new(|n| (400 + n, vec![rename(&format!("e{n}"), &long(n))]))
        }),
        ("link", {
            Box::new(|n| {
                let (file, epoch) = temporaries[n as usize];
                let link = Mutation::Link {
                    scope: Scope::dataset(A),
                    file,
                    epoch,
                    folder: A,
                    name: long(n).into_bytes(),
                    expected_replaced: None,
                };
                (100 + n / MAX_TEMPORARIES as u64, vec![link])
            })
        }),
        ("a create that fails", {
            Box::new(|n| (400 + n, vec![create("filler", ObjectKind::File)]))
        }),
        ("two deletes", {
            let pair = |n: u64| {
                vec![
                    remove(&format!("e{}", 2 * n)),
                    remove(&format!("e{}", 2 * n + 1)),
                ]
            };
            Box::new(move |n| (400 + n, pair(n)))
        }),
        ("a create and a delete", {
            Box::new(|n| {
                let made = create(&long(n), ObjectKind::File);
                (400 + n, vec![made, remove(&format!("e{n}"))])
            })
        }),
    ];
    for (kind, request) in kinds {
        let mut h = image.resume(rule());
        let mut tries = 0;
        let (session, mutations) = loop {
            let (session, mutations) = request(tries);
            let (room, generation) = (h.room(), h.generation());
            let id = h.session(session);
            let done = h.group(vec![(id, mutations.clone())]).remove(0);
            if status(&done) == Err(ObjectError::NoSpace) {
                assert_eq!((h.room(), h.generation()), (room, generation), "{kind}");
                break (id, mutations);
            }
            assert!(
                h.room() >= room,
                "{kind}: accepted from {room} to {}",
                h.room()
            );
            tries += 1;
            assert!(tries < 200, "{kind}: never lowered S");
        };
        // The very same request, by the rule before #723.
        let room = h.room();
        h.coord.inject_faults(before());
        let done = h.group(vec![(session, mutations)]).remove(0);
        assert!(
            status(&done).is_ok() && !is_no_space(&done),
            "{kind}: {done:?}"
        );
        eprintln!(
            "{kind}: refused at try {tries}, room {room}, would leave {}",
            h.room()
        );
        assert!((0..64).contains(&h.room()) && h.room() < room, "{kind}");
    }
}

/// A request of two deletes that is refused, as above: its deletes, sent as two requests, are
/// both accepted from the same state.
#[test]
fn deletes_refused_in_one_request_are_accepted_one_by_one() {
    let contents = Contents {
        empty: 400,
        ..Contents::default()
    };
    let mut h = already_full(contents).h.image().resume(rule());
    for n in 0..200 {
        let pair = [
            remove(&format!("e{}", 2 * n)),
            remove(&format!("e{}", 2 * n + 1)),
        ];
        let session = h.session(400 + n);
        let done = h.group(vec![(session, pair.to_vec())]).remove(0);
        if status(&done) == Err(ObjectError::NoSpace) {
            for delete in pair {
                assert!(is_ok(&h.one(400 + n, delete)));
            }
            h.drain();
            return h.check();
        }
    }
    panic!("no pair was refused");
}

/// Deletes and writes in one group commit, whose writes take the group below room 64: halving
/// leaves such a delete alone in the end, so every delete is accepted and some write is not.
/// Two deletes that together lower S share no commit below room 64 either.
#[test]
fn in_a_mixed_group_the_deletes_are_accepted_and_the_writes_refused() {
    let (mut h, filler, lowering) = before_a_lowering_delete(32);
    let image = h.image();
    let mut files: Vec<String> = (0..2 * LARGE).map(|n| format!("big{n}")).collect();
    files.retain(|name| *name != lowering && h.length(name).is_some());
    // `true` is a delete; each member has a session of its own.
    for members in [
        vec![true, false],
        vec![false, true],
        vec![true, false, true, false, true],
        vec![false, true, true, true],
    ] {
        for (faults, writes_pass) in [(rule(), false), (before(), true)] {
            let mut h = image.resume(faults);
            // The delete that lowers S is the first of each group.
            let mut deletes = std::iter::once(&lowering).chain(&files);
            let requests = members.iter().enumerate().map(|(n, delete)| {
                let mutation = if *delete {
                    remove(deletes.next().unwrap())
                } else {
                    write(filler.file, filler.length + n as u64 * PAGE, PAGE_SIZE)
                };
                (h.session(900 + n as u64), vec![mutation])
            });
            let requests: Vec<Request> = requests.collect();
            let done = h.group(requests);
            assert_eq!(done.len(), members.len());
            let answers = || done.iter().zip(&members);
            assert!(answers().all(|(done, delete)| is_ok(done) || !delete));
            // In a larger group a write can share its commit with a delete that gives a node
            // back, and is then rightly accepted: S does not go down. Never all of them.
            let every_write = answers().all(|(done, delete)| is_ok(done) || *delete);
            assert_eq!(every_write, writes_pass, "{members:?}");
            assert!(h.room() >= 0);
        }
    }

    // Two deletes that together lower S: one commit by the rule before, two by this one.
    let pair = |h: &Harness, other: &String| {
        vec![
            (h.session(900), vec![remove(&lowering)]),
            (h.session(901), vec![remove(other)]),
        ]
    };
    let together = files.iter().find(|other| {
        let mut h = image.resume(before());
        let (room, generation, requests) = (h.room(), h.generation(), pair(&h, other));
        assert!(h.group(requests).iter().all(is_ok));
        assert_eq!(h.generation(), generation + 1);
        h.room() < room
    });
    let mut h = image.resume(rule());
    let generation = h.generation();
    let requests = pair(&h, together.expect("no pair lowers S"));
    assert!(h.group(requests).iter().all(is_ok));
    assert_eq!(h.generation(), generation + 2);
}

// ---------------------------------------------------------------------------------------
// Heavier use.
// ---------------------------------------------------------------------------------------

/// 800 empty files deleted by 800 sessions, each adding its first outcome record, then 20
/// large files, no housekeeping anywhere: all accepted. By the rule before #723 some are not.
#[test]
fn empty_deletes_from_many_sessions_leave_room_for_large_ones() {
    let contents = Contents {
        large: LARGE,
        empty: 800,
        ..Contents::default()
    };
    let mut refusals = Vec::new();
    for faults in [rule(), before()] {
        let mut h = filled(faults, contents).h;
        let empties = (0..800).map(|n| remove(&format!("e{n}"))).collect();
        let (empty, lowest) = from_new_sessions(&mut h, 100, empties);
        let (large, after) = from_new_sessions(&mut h, 950, large_deletes(LARGE));
        eprintln!(
            "800 empty deletes (MEASURED): {empty} refused, lowest room {lowest}; then 20 large: \
             {large} refused, lowest {after}"
        );
        assert!(lowest >= 0 && after >= 0);
        refusals.push((empty, large));
        h.drain();
        h.check();
    }
    assert_eq!(refusals[0], (0, 0));
    assert!(refusals[1].0 > 0, "the control refused nothing");
}

/// The next boot, with 48 sessions' 16 temporaries each left by the one before and none of
/// them cleaned up yet: 40 large files are deleted at once.
#[test]
fn large_files_are_deleted_after_a_reboot_with_earlier_temporaries() {
    let contents = Contents {
        holders: 48,
        large: 2 * LARGE,
        ..Contents::default()
    };
    let mut refusals = Vec::new();
    for faults in [rule(), before()] {
        let mut h = filled(faults, contents).h.image().reboot(faults);
        assert!(h.coord.orphans_waiting());
        let (refused, lowest) = from_new_sessions(&mut h, 200, large_deletes(2 * LARGE));
        eprintln!(
            "40 large deletes after a reboot (MEASURED): {refused} refused, lowest room {lowest}"
        );
        refusals.push(refused);
        h.drain();
        h.check();
    }
    assert_eq!(refusals[0], 0);
    assert!(refusals[1] > 0, "the control refused nothing");
}

/// With the 64 pages gone the session-end reserve is still whole: 48 sessions at the temporary
/// limit all end, none refused on the way. On a volume filled with no reserve some are.
#[test]
fn forty_eight_sessions_end_after_the_pages_for_deletes_are_used() {
    let contents = Contents {
        holders: 48,
        ..Contents::default()
    };
    let mut refusals = Vec::new();
    for faults in [rule(), no_reserve()] {
        let mut full = filled(faults, contents);
        if faults == rule() {
            full.h.lower_to(&mut full.filler, 0);
        }
        let mut h = full.h.image().resume(rule());
        let room = h.room();
        let mut refused = 0;
        for holder in 0..48 {
            let holder = h.session(100 + holder);
            h.coord.admit(holder).unwrap();
            while let Err(error) = h.coord.end_session(holder) {
                assert_eq!(error, ObjectError::NoSpace);
                refused += 1;
                assert!(refused < 1_000, "an end is stuck");
                h.coord.run_once().unwrap();
            }
        }
        eprintln!("48 ends from room {room} (MEASURED): {refused} refused on the way");
        refusals.push(refused);
        h.drain();
        assert_eq!(h.coord.take_released().len(), 48);
        h.check();
    }
    assert_eq!(refusals[0], 0);
    assert!(refusals[1] > 0, "the control refused nothing");
}

// ---------------------------------------------------------------------------------------
// Power cuts.
// ---------------------------------------------------------------------------------------

/// A delete only its own bound allows (from room 64 to less), with the power cut at every
/// device operation of it: afterwards the file is whole or gone, as the session's outcome
/// record says, the same request can be sent again or finds its answer, and cleanup finishes.
#[test]
fn a_power_cut_anywhere_in_a_delete_that_uses_the_pages_leaves_it_done_or_not() {
    let (mut h, _, name) = before_a_lowering_delete(64);
    let delete = remove(&name);
    let image = h.image();
    let length = h.length(&name);
    assert!(length.is_some());
    drop(h);

    let device = BIG.device_from_image(&image.bytes);
    let mut h = image.resume_on(device.clone(), rule());
    let start = device.log().len();
    assert!(is_ok(&h.one(900, delete.clone())));
    assert!((0..64).contains(&h.room()), "{}", h.room());
    let end = device.log().len();

    let mut rng = Rng(0x723);
    let (mut whole, mut gone) = (0, 0);
    for at in start..end {
        let config = FaultConfig {
            power_loss: Some(PowerLoss {
                at: OpRef::Op(at),
                completes: false,
            }),
            ..FaultConfig::default()
        };
        let device = BIG.device_from_image_with(&image.bytes, config);
        let mut h = image.resume_on(device.clone(), rule());
        let session = h.session(900);
        h.group(vec![(session, vec![delete.clone()])]);
        let pending = device.pending().len();
        let mut plans: Vec<Vec<CrashStep>> =
            vec![Vec::new(), (0..pending).map(CrashStep::Persist).collect()];
        plans.extend(sampled_plans(pending, 1, &mut rng));
        for plan in plans {
            let crashed = Image {
                bytes: device.crash_image(&plan),
                epoch: image.epoch,
            };
            let mut h = crashed.resume(rule());
            let latest = h.coord.admit(session).unwrap();
            match h.length(&name) {
                None => {
                    assert_eq!(latest, 1, "op {at}: gone, not recorded");
                    gone += 1;
                }
                found => {
                    assert_eq!((found, latest), (length, 0), "op {at}: recorded, not gone");
                    whole += 1;
                }
            }
            let begun = h.coord.begin(session, 1, RequestTag::default()).unwrap();
            match begun {
                Begun::Operation(operation) => {
                    assert_eq!(latest, 0);
                    h.coord.stage(operation, delete.clone()).unwrap();
                    h.coord.commit(operation).unwrap();
                    assert!(is_ok(&h.coord.run().unwrap()[0]), "op {at}");
                }
                Begun::Duplicate(outcome) => {
                    assert_eq!((latest, outcome.status), (1, STATUS_OK));
                }
                used => panic!("op {at}: {used:?}"),
            }
            h.drain();
            assert_eq!(h.length(&name), None);
            h.check();
        }
    }
    eprintln!(
        "power cuts at {} operations: {whole} whole, {gone} gone",
        end - start
    );
    assert!(whole > 0 && gone > 0);
}

// ---------------------------------------------------------------------------------------
// The offline migration.
// ---------------------------------------------------------------------------------------

/// Migrates a v4 store whose `home` holds one file of `pages` pages and `others` of one page
/// to a fresh volume on `disk`; the source is as it was whatever comes back.
fn migrate_pages(
    disk: &Disk,
    pages: u64,
    others: u64,
) -> (Result<Migration, MigrationError>, Volume<FaultDevice>) {
    let bytes: Vec<u8> = (0..pages * PAGE).map(|n| (n % 251) as u8).collect();
    // v4 keeps two arenas, each with room for the files and some more.
    let blocks = 2 * (pages + 512) * 8;
    let geometry = BlockGeometry::new(BlockDeviceId::new(548), 512, blocks, 8, false).unwrap();
    let mut store = ObjectStore::format(FakeBlockDevice::new(geometry).unwrap()).unwrap();
    let home = store.create_folder(ROOT_FOLDER_ID, "home").unwrap();
    let file = store.create_file(home, "big").unwrap();
    store.write_object(file, "big", &bytes).unwrap();
    for n in 0..others {
        let name = format!("other{n}");
        let file = store.create_file(home, &name).unwrap();
        store.write_object(file, &name, &[7; PAGE_SIZE]).unwrap();
    }
    store.commit().unwrap();
    let mut source = store.into_inner();
    let image = source.durable_bytes().to_vec();
    let mut volume = slatefs_testkit::mount(formatted(disk), MountOptions::default()).unwrap();
    let result = migrate(&mut source, &mut volume, &Nfc);
    assert!(source.durable_bytes() == image, "the source changed");
    (result, volume)
}

/// A migration that leaves exactly `left` pages (S), searched for from a file of `pages` pages.
/// One page of file can take two of S (a tree node), so the search also varies the small files.
fn migration_leaving(
    disk: &Disk,
    left: u64,
    pages: &mut u64,
) -> (Result<Migration, MigrationError>, Volume<FaultDevice>) {
    for others in [24, 0, 48] {
        let mut tried = Vec::new();
        while !tried.contains(pages) {
            let (result, volume) = migrate_pages(disk, *pages, others);
            if matches!(result, Err(MigrationError::OutOfSpace(_))) {
                // The copy did not finish: the space left says nothing.
                *pages -= 64;
                continue;
            }
            let available = target_space(&volume).available;
            if available == left {
                return (result, volume);
            }
            tried.push(*pages);
            *pages = *pages + available - left;
        }
    }
    panic!("no source leaves exactly {left} pages");
}

/// A target of 64 MiB must be left with the 64 pages too: exactly enough is migrated and
/// verified, a page less is refused with the figures, and so is what passed before #723, when
/// only the session-end reserve was required. A target of 8 MiB needs what it did.
#[test]
fn a_migration_target_of_64_mib_keeps_the_pages_for_deletes() {
    let small = Disk::new(512, 512, 2_048);
    // Twice the floor of 32 and the session-end reserve; then with the pages for deletes.
    for (disk, ends, required, start) in [
        (small, 64 + 32, 64 + 32, 1_750),
        (BIG, 64 + 256, 64 + 256 + 64, 14_500),
    ] {
        let mut pages = start;
        let (result, mut volume) = migration_leaving(&disk, required, &mut pages);
        assert_eq!(target_space(&volume).required, required);
        verify(&mut volume, &result.unwrap().manifest, &Nfc).unwrap();

        // The larger target's second case is the old line, which was enough before #723.
        let refused = if ends < required {
            vec![required - 1, ends]
        } else {
            vec![required - 1]
        };
        for available in refused {
            let (result, volume) = migration_leaving(&disk, available, &mut pages);
            let space = SessionEndSpace {
                available,
                required,
            };
            let error = result.unwrap_err();
            assert_eq!(error, MigrationError::BelowSessionEndReserve(space));
            let text = error.to_string();
            for part in [
                "too little space for session ends and deletes".to_owned(),
                format!("{available} pages available"),
                format!("{required} required"),
                format!("{} short", required - available),
            ] {
                assert!(text.contains(&part), "{text}");
            }
            // What the service's start notice reads is the session-end line alone.
            let line = session_end_space(volume.allocator(), MAX_TEMPORARIES);
            assert_eq!(line.required, ends);
            assert_eq!(line.is_met(), available >= ends);
        }
    }
}
