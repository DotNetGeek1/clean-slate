//! #729: how the storage service shares its scheduled maintenance steps between queued session
//! ends and housekeeping (`idle` and `after_completion`), when an end refused for space is
//! tried again, and how long an end waits for its acknowledgement under sustained load with
//! every one of the kernel's 48 session slots occupied (`SESSION_ENDS_CAPACITY`,
//! `kernel/src/capability/object_session.rs`).
//!
//! Ends that stay refused are made with the coordinator's test fault
//! `abandonment_always_refused_for_space`, except in
//! `ends_the_planner_refused_complete_as_housekeeping_returns_space`, where the allocator
//! refuses them on a full volume.

mod outcome_backlog;

use std::cell::Cell;
use std::collections::BTreeMap;
use std::rc::Rc;

use clean_slate_block::{BlockDevice, BlockGeometry, BlockIoError, BlockTransportError};
use clean_slate_native_abi::storage_v2::{
    V2Completion, V2Header, V2Op, V2Record, V2Status, V2_COMPLETION_BYTES, V2_MAX_DATA_BYTES,
    V2_MAX_SLICE_BYTES,
};
use clean_slate_store::slatefs::{
    commit_objects, format, CoordinatorFaults, DatasetClass, MountOptions, ObjectInfo, ObjectKind,
    Scope, Volume, MAX_SESSIONS, MAX_TEMPORARIES, RETIRE_BATCH,
};
use clean_slate_store::slatefs_service::{
    service_format_request, Attested, CapabilityScopes, Notice, ServiceNames, SlateService,
    V2Request, ENDS_PER_STEP, HOUSEKEEPING_EVERY,
};
use outcome_backlog::{boot_with_records, Ram, PAGES};

const CAP: u64 = 0x729_0001;
/// The session whose lookups are the load.
const READER: u64 = 1;
/// A session that writes.
const WRITER: u64 = 2;
/// The kernel's `SESSION_ENDS_CAPACITY` (#710): sessions live, ended or not acknowledged yet.
const KERNEL_SLOTS: usize = 48;

/// The faults of a [`Flaky`] device, shared with the test.
#[derive(Clone, Default)]
struct Faults {
    /// Every read fails.
    reads: Rc<Cell<bool>>,
    /// Every write fails.
    writes: Rc<Cell<bool>>,
    /// This many flushes fail, from the next one on.
    flushes: Rc<Cell<u32>>,
}

/// A RAM disk whose reads, writes and flushes can fail.
struct Flaky {
    ram: Ram,
    faults: Faults,
}

const FAULT: BlockIoError = BlockIoError::Transport(BlockTransportError::DeviceFault);

impl BlockDevice for Flaky {
    fn geometry(&self) -> BlockGeometry {
        self.ram.geometry()
    }

    fn read_blocks(
        &mut self,
        lba: u64,
        blocks: u32,
        buffer: &mut [u8],
    ) -> Result<(), BlockIoError> {
        if self.faults.reads.get() {
            return Err(FAULT);
        }
        self.ram.read_blocks(lba, blocks, buffer)
    }

    fn write_blocks(&mut self, lba: u64, blocks: u32, buffer: &[u8]) -> Result<(), BlockIoError> {
        if self.faults.writes.get() {
            return Err(FAULT);
        }
        self.ram.write_blocks(lba, blocks, buffer)
    }

    fn flush(&mut self) -> Result<(), BlockIoError> {
        let failing = self.faults.flushes.get();
        if failing > 0 {
            self.faults.flushes.set(failing - 1);
            return Err(FAULT);
        }
        self.ram.flush()
    }
}

struct Scopes(BTreeMap<u64, Scope>);

impl CapabilityScopes for Scopes {
    fn scope(&mut self, capability: u64, _: u64, _: u64, _: u64) -> Option<Scope> {
        self.0.get(&capability).copied()
    }
}

/// Which side took a scheduled step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Side {
    Ends,
    Housekeeping,
}
use Side::{Ends, Housekeeping};

/// How a scheduled step is reached.
#[derive(Clone, Copy, Debug)]
enum Via {
    Idle,
    Requests,
}

struct Rig {
    service: SlateService<Flaky, Scopes>,
    home: ObjectInfo,
    faults: Faults,
    /// The next sequence of each session that mutates.
    sequences: BTreeMap<u64, u64>,
}

impl Rig {
    /// A served volume of `pages` pages; with `backlog`, three earlier boots of
    /// `MAX_SESSIONS` recorded sessions, so 2,048 records wait for retirement.
    fn new(pages: u64, backlog: bool) -> Self {
        let mut disk = Ram::new(pages);
        format(
            &mut disk,
            &service_format_request(512, pages, *b"fair-maintenance"),
        )
        .unwrap();
        let mut volume = Volume::mount(disk, MountOptions::default()).unwrap();
        let (home, _) = commit_objects(&mut volume, &ServiceNames, |w| {
            let root = w.create_dataset(DatasetClass::User, 1)?;
            w.create(
                &Scope::dataset(root.dataset),
                root.id,
                b"home",
                ObjectKind::Folder,
                None,
            )
        })
        .unwrap();
        let mut disk = volume.into_device();
        if backlog {
            for _ in 0..3 {
                disk = boot_with_records(disk, MAX_SESSIONS as u64);
            }
        }
        let faults = Faults::default();
        let scopes = Scopes(BTreeMap::from([(
            CAP,
            Scope::folder(home.dataset, home.id, home.epoch),
        )]));
        let device = Flaky {
            ram: disk,
            faults: faults.clone(),
        };
        let service = SlateService::start(device, None, scopes);
        assert!(service.is_serving());
        let expected = if backlog { 2 * MAX_SESSIONS } else { 0 };
        assert_eq!(service.coordinator().unwrap().retiring(), expected);
        Self {
            service,
            home,
            faults,
            sequences: BTreeMap::new(),
        }
    }

    fn serve(&mut self, session: u64, header: V2Header, input: &[u8]) -> (V2Status, Vec<u8>) {
        let attested = Attested {
            holder: session,
            session,
            capability: CAP,
            rights: 0,
            capacity: V2_MAX_SLICE_BYTES as u64,
            epoch: 0,
        };
        let header = V2Header {
            input_len: input.len() as u64,
            ..header
        };
        let mut out = vec![0u8; V2_MAX_SLICE_BYTES];
        let written = self
            .service
            .serve(&V2Request { header, attested }, input, &mut out);
        let completion = V2Completion::decode(&out[..written]).unwrap();
        (
            completion.status,
            out[V2_COMPLETION_BYTES..written].to_vec(),
        )
    }

    /// One mutation of `session` on `target`, on its next sequence, which moves on when it is
    /// answered `Ok`.
    fn mutate(
        &mut self,
        session: u64,
        op: V2Op,
        target: (u64, u64),
        arg: u64,
        input: &[u8],
    ) -> (V2Status, Vec<u8>) {
        let sequence = *self.sequences.entry(session).or_insert(1);
        let header = V2Header {
            sequence,
            object_id: target.0,
            epoch: target.1,
            arg,
            ..V2Header::new(op)
        };
        let reply = self.serve(session, header, input);
        if reply.0 == V2Status::Ok {
            self.sequences.insert(session, sequence + 1);
        }
        reply
    }

    fn home(&self) -> (u64, u64) {
        (self.home.id, self.home.epoch)
    }

    fn create(&mut self, session: u64, name: &str) -> (u64, u64) {
        let home = self.home();
        let (status, output) = self.mutate(session, V2Op::CreateFile, home, 0, name.as_bytes());
        assert_eq!(status, V2Status::Ok, "creating {name}");
        let record = V2Record::decode(&output).unwrap().0;
        (record.id, record.epoch)
    }

    fn temporary(&mut self, session: u64) -> (u64, u64) {
        let home = self.home();
        let (status, output) = self.mutate(session, V2Op::CreateTemporary, home, 0, &[]);
        assert_eq!(status, V2Status::Ok, "a temporary of session {session}");
        let record = V2Record::decode(&output).unwrap().0;
        (record.id, record.epoch)
    }

    /// A file too large for its removal to free in the same commit, so cleanup has work.
    fn big_file(&mut self) {
        let file = self.create(WRITER, "big");
        for index in 0..5 {
            let offset = index * V2_MAX_DATA_BYTES as u64;
            let chunk = vec![7; V2_MAX_DATA_BYTES];
            let (status, _) = self.mutate(WRITER, V2Op::WriteAt, file, offset, &chunk);
            assert_eq!(status, V2Status::Ok);
        }
    }

    /// 200 files, every other one removed again (which leaves a tombstone): called before and
    /// after an object is made, it puts that object's records in leaves a mount does not read,
    /// so after a reopen its abandonment or cleanup has to read the device.
    fn populate(&mut self, prefix: &str) {
        let home = self.home();
        for index in 0..200 {
            let name = format!("{prefix}-{index}");
            self.create(WRITER, &name);
            if index % 2 == 0 {
                let (status, _) = self.mutate(WRITER, V2Op::Remove, home, 0, name.as_bytes());
                assert_eq!(status, V2Status::Ok);
            }
        }
    }

    /// One request of the load, which changes nothing.
    fn lookup(&mut self) {
        let header = V2Header {
            object_id: self.home.id,
            epoch: self.home.epoch,
            ..V2Header::new(V2Op::Lookup)
        };
        let (status, _) = self.serve(READER, header, b"absent");
        assert_eq!(status, V2Status::NotFound);
    }

    /// Every later abandonment is refused for space, or none.
    fn refuse_abandonments(&mut self, refuse: bool) {
        self.service
            .coordinator_mut()
            .unwrap()
            .inject_faults(CoordinatorFaults {
                abandonment_always_refused_for_space: refuse,
                ..CoordinatorFaults::default()
            });
    }

    /// `count` sessions from `first` on, each with a temporary, whose ends are delivered while
    /// every abandonment is refused for space: they stay queued. The refusal stays on.
    fn stuck(&mut self, first: u64, count: usize) {
        let sessions = first..first + count as u64;
        for session in sessions.clone() {
            self.temporary(session);
        }
        self.refuse_abandonments(true);
        for session in sessions {
            self.end(session);
        }
    }

    fn end(&mut self, session: u64) {
        self.service.session_ended(session, session);
    }

    fn queued(&self) -> usize {
        self.service.ended_sessions().1
    }

    fn attempts(&self) -> u64 {
        self.service.stats().end_attempts
    }

    /// Scheduled steps taken so far.
    fn steps(&self) -> u64 {
        let stats = self.service.stats();
        stats.end_steps + stats.housekeeping_runs
    }

    /// One scheduled step: which side took it, if any, and for `Via::Idle` what `idle` said.
    fn step(&mut self, via: Via) -> (Option<Side>, bool) {
        let before = self.service.stats();
        let more = match via {
            Via::Idle => self.service.idle(),
            Via::Requests => {
                self.lookup();
                while !self.service.after_completion() {
                    self.lookup();
                }
                false
            }
        };
        let after = self.service.stats();
        let side = match (
            after.end_steps - before.end_steps,
            after.housekeeping_runs - before.housekeeping_runs,
        ) {
            (0, 0) => None,
            (1, 0) => Some(Ends),
            (0, 1) => Some(Housekeeping),
            other => panic!("more than one step at once: {other:?}"),
        };
        (side, more)
    }

    /// Idle steps until the service has nothing more to do now; how many calls it took.
    fn settle(&mut self) -> usize {
        let mut calls = 1;
        while self.service.idle() {
            calls += 1;
            assert!(calls < 1_000, "the idle loop does not settle");
        }
        calls
    }

    /// F, S and the commit floor.
    fn room(&self) -> (u64, u64, u64) {
        let allocator = self.service.coordinator().unwrap().volume().allocator();
        let counters = allocator.counters();
        (
            counters.free,
            counters.free + counters.retired,
            allocator.commit_floor(),
        )
    }
}

/// Whether `now` is better than `refused` in F, S or S less twice the floor.
fn better(now: (u64, u64, u64), refused: (u64, u64, u64)) -> bool {
    let spare = |room: (u64, u64, u64)| room.1 as i64 - 2 * room.2 as i64;
    now.0 > refused.0 || now.1 > refused.1 || spare(now) > spare(refused)
}

// --- Turns ----------------------------------------------------------------------------------

/// With both sides runnable at every step (a backlog, and ends a tick makes eligible again
/// before each step), the steps alternate strictly, reached through `after_completion`, through
/// `idle`, and through both in turn and out of step with the alternation.
#[test]
fn both_runnable_sides_alternate_step_by_step() {
    let patterns: [&[Via]; 4] = [
        &[Via::Requests],
        &[Via::Idle],
        &[Via::Idle, Via::Requests],
        &[Via::Idle, Via::Idle, Via::Requests],
    ];
    for pattern in patterns {
        let mut rig = Rig::new(PAGES, true);
        rig.stuck(101, ENDS_PER_STEP);
        let mut taken = Vec::new();
        for via in pattern.iter().cycle().take(24) {
            rig.service.timer_tick();
            taken.push(rig.step(*via).0.expect("both sides are runnable"));
        }
        for pair in taken.windows(2) {
            assert_ne!(pair[0], pair[1], "{pattern:?}: {taken:?}");
        }
        assert_eq!(rig.queued(), ENDS_PER_STEP);
    }
}

/// Housekeeping alone runnable takes every step; when ends become runnable they are owed one
/// step, not the ones they had no use for.
#[test]
fn housekeeping_takes_every_step_while_no_end_is_runnable() {
    for via in [Via::Requests, Via::Idle] {
        let mut rig = Rig::new(PAGES, true);
        for _ in 0..8 {
            assert_eq!(rig.step(via).0, Some(Housekeeping));
        }
        assert_eq!(
            rig.service.coordinator().unwrap().retiring(),
            2 * MAX_SESSIONS - 8 * RETIRE_BATCH
        );
        rig.stuck(101, ENDS_PER_STEP);
        for expected in [Ends, Housekeeping, Ends, Housekeeping] {
            rig.service.timer_tick();
            assert_eq!(rig.step(via).0, Some(expected), "{via:?}");
        }
    }
}

/// Session ends alone runnable take every step; when housekeeping becomes runnable it is owed
/// one step, not more.
#[test]
fn ends_take_every_step_while_housekeeping_is_not_runnable() {
    for via in [Via::Requests, Via::Idle] {
        let mut rig = Rig::new(PAGES, false);
        rig.stuck(101, 3 * ENDS_PER_STEP);
        rig.settle();
        rig.service.timer_tick();
        for _ in 0..3 {
            assert_eq!(rig.step(via).0, Some(Ends));
        }
        assert_eq!(rig.step(via).0, None, "{via:?}: every end waits again");
        // 200 recorded sessions end: their records are housekeeping's work, four batches.
        rig.refuse_abandonments(false);
        for session in 1_001..=1_200 {
            rig.create(session, &format!("f{session}"));
            rig.end(session);
        }
        rig.refuse_abandonments(true);
        for expected in [Housekeeping, Ends, Housekeeping, Ends] {
            rig.service.timer_tick();
            assert_eq!(rig.step(via).0, Some(expected), "{via:?}");
        }
    }
}

/// Ends delivered between two steps, whether they complete at once, are taken or are refused,
/// change neither whose turn it is nor how many tries the waiting ends had.
#[test]
fn delivering_ends_neither_resets_the_turn_nor_tries_a_waiting_end() {
    let mut rig = Rig::new(PAGES, true);
    for session in 201..=208 {
        rig.create(session, &format!("r{session}"));
    }
    rig.temporary(301);
    rig.stuck(101, ENDS_PER_STEP);
    rig.service.timer_tick();
    let mut last = rig.step(Via::Requests).0.unwrap();
    for round in 0..8u64 {
        rig.service.timer_tick();
        rig.service.take_acknowledgeable();
        let (steps, attempts) = (rig.steps(), rig.attempts());
        // Fresh ends with nothing to end: acknowledged at once.
        for session in 0..5 {
            rig.end(10_000 + 10 * round + session);
        }
        assert_eq!(rig.service.take_acknowledgeable().len(), 5);
        // A recorded session's: taken at once.
        rig.refuse_abandonments(false);
        rig.end(201 + round);
        rig.refuse_abandonments(true);
        assert_eq!(rig.attempts() - attempts, 6, "one try for each delivery");
        assert_eq!(rig.steps(), steps, "a delivery is not a scheduled step");
        let next = rig.step(Via::Requests).0.unwrap();
        assert_ne!(next, last, "round {round}");
        last = next;
    }
    // One that is refused is tried once, and delivered again while it waits, not at all.
    let attempts = rig.attempts();
    rig.end(301);
    assert_eq!(rig.attempts() - attempts, 1);
    rig.end(301);
    assert_eq!(rig.attempts() - attempts, 1);
    assert_eq!(rig.queued(), ENDS_PER_STEP + 1);
}

// --- Ends that wait for space ---------------------------------------------------------------

/// While the volume's room is as it was, a waiting end is not tried: not by requests, not by
/// idle calls, which return false at once; and not even once it could complete, until a tick.
#[test]
fn a_waiting_end_is_not_tried_while_the_room_is_unchanged() {
    let mut rig = Rig::new(PAGES, false);
    rig.stuck(101, 6);
    rig.settle();
    let (attempts, room) = (rig.attempts(), rig.room());
    for _ in 0..4 {
        assert_eq!(rig.step(Via::Requests).0, None);
        assert_eq!(rig.step(Via::Idle), (None, false));
    }
    rig.refuse_abandonments(false);
    for _ in 0..4 {
        assert_eq!(rig.step(Via::Requests).0, None);
        assert_eq!(rig.step(Via::Idle), (None, false));
    }
    assert_eq!(rig.room(), room);
    assert_eq!(rig.attempts(), attempts);
    assert_eq!(rig.queued(), 6);
    // The backstop: nothing changed but the tick.
    rig.service.timer_tick();
    rig.settle();
    assert_eq!(rig.queued(), 0);
    assert_eq!(rig.service.take_acknowledgeable().len(), 6);
}

/// A client commit makes a waiting end eligible exactly when it leaves more room than the end
/// was refused in; one that does not (it raises neither F, S nor S less twice the floor) does
/// not count, although the generation moved.
#[test]
fn a_client_commit_counts_only_when_it_leaves_more_room() {
    let mut rig = Rig::new(PAGES, false);
    let file = rig.create(WRITER, "shrinks");
    let (status, _) = rig.mutate(WRITER, V2Op::WriteAt, file, 0, &vec![7; V2_MAX_DATA_BYTES]);
    assert_eq!(status, V2Status::Ok);
    rig.stuck(101, 1);
    rig.settle();
    let mut refused = rig.room();
    let (mut counted, mut ignored) = (0, 0);
    for index in 0..40 {
        let generation = rig.service.coordinator().unwrap().volume().generation();
        if index < 39 {
            rig.create(WRITER, &format!("w{index}"));
        } else {
            // The last frees the file's pages.
            let (status, _) = rig.mutate(WRITER, V2Op::Truncate, file, 0, &[]);
            assert_eq!(status, V2Status::Ok);
        }
        assert!(rig.service.coordinator().unwrap().volume().generation() > generation);
        let expected = better(rig.room(), refused);
        let attempts = rig.attempts();
        rig.settle();
        assert_eq!(
            rig.attempts() - attempts,
            u64::from(expected),
            "commit {index}: {:?} against {refused:?}",
            rig.room()
        );
        if expected {
            counted += 1;
            refused = rig.room();
        } else {
            ignored += 1;
        }
    }
    eprintln!("40 client commits: {counted} left more room, {ignored} did not");
    assert!(ignored > 0 && counted > 0);
}

/// Space a cleanup returns makes the waiting ends eligible: they complete with no tick.
#[test]
fn ends_complete_once_cleanup_returns_space_without_a_tick() {
    for via in [Via::Requests, Via::Idle] {
        let mut rig = Rig::new(PAGES, false);
        rig.big_file();
        rig.stuck(101, 6);
        rig.settle();
        let refused = rig.room();
        rig.refuse_abandonments(false);
        let home = rig.home();
        let (status, _) = rig.mutate(WRITER, V2Op::Remove, home, 0, b"big");
        assert_eq!(status, V2Status::Ok);
        let mut steps = 0;
        while rig.queued() > 0 {
            assert!(rig.step(via).0.is_some(), "{via:?}: parked");
            steps += 1;
            assert!(steps < 32);
        }
        rig.settle();
        assert!(better(rig.room(), refused));
        assert_eq!(rig.service.take_acknowledgeable().len(), 6);
    }
}

/// The same with the allocator's own refusal: a 16 MiB volume filled with no abandonment reserve
/// kept (the negative control of #717, filled as in `slatefs_service_full_volume.rs`), whose
/// session ends the planner refuses. One was taken; the cleanup and retirement after it return
/// the space the others need, one after another, and all complete under requests with no tick
/// and no idle step.
#[test]
fn ends_the_planner_refused_complete_as_housekeeping_returns_space() {
    let mut rig = Rig::new(4096, false);
    rig.service
        .coordinator_mut()
        .unwrap()
        .inject_faults(CoordinatorFaults {
            no_abandonment_reserve: true,
            ..CoordinatorFaults::default()
        });
    let sessions = 101..=104u64;
    for session in sessions.clone() {
        for _ in 0..MAX_TEMPORARIES {
            let file = rig.temporary(session);
            let (status, _) = rig.mutate(session, V2Op::WriteAt, file, 0, &[3; 8192]);
            assert_eq!(status, V2Status::Ok);
        }
    }
    let filler = rig.create(WRITER, "filler");
    for index in 0.. {
        let offset = index * V2_MAX_DATA_BYTES as u64;
        let chunk = vec![7; V2_MAX_DATA_BYTES];
        let (status, _) = rig.mutate(WRITER, V2Op::WriteAt, filler, offset, &chunk);
        if status == V2Status::NoSpace {
            break;
        }
        assert_eq!(status, V2Status::Ok);
    }
    // The refusal can be recorded, which uses its sequence.
    resync(&mut rig, WRITER);
    // Then empty files, until one is refused too.
    for index in 0.. {
        let home = rig.home();
        let name = format!("empty-{index}");
        let (status, _) = rig.mutate(WRITER, V2Op::CreateFile, home, 0, name.as_bytes());
        if status == V2Status::NoSpace {
            break;
        }
        assert_eq!(status, V2Status::Ok);
    }
    resync(&mut rig, WRITER);
    for session in sessions {
        rig.end(session);
    }
    let refused = rig.queued();
    assert!(refused > 0, "the planner refused no end");
    assert!(refused < 4, "no end was taken, so nothing returns space");
    let before = rig.steps();
    while rig.queued() > 0 {
        assert!(rig.step(Via::Requests).0.is_some(), "parked");
    }
    eprintln!(
        "16 MiB, {refused} of 4 ends refused by the planner on delivery: all taken after {} \
         scheduled steps",
        rig.steps() - before
    );
    while rig.step(Via::Requests).0.is_some() {}
    assert_eq!(rig.service.take_acknowledgeable().len(), 4);
}

/// Sets `session`'s next sequence to the one after its latest recorded.
fn resync(rig: &mut Rig, session: u64) {
    let home = rig.home();
    rig.sequences.insert(session, u64::MAX);
    let (status, output) = rig.mutate(session, V2Op::CreateFile, home, 0, b"gap");
    assert_eq!(status, V2Status::Invalid);
    let latest = u64::from_le_bytes(output.try_into().unwrap());
    rig.sequences.insert(session, latest + 1);
}

/// A tick gives every waiting end one try, however many ticks came before it and however many
/// steps follow.
#[test]
fn a_tick_is_one_round_of_the_waiting_ends() {
    for via in [Via::Requests, Via::Idle] {
        let mut rig = Rig::new(PAGES, false);
        rig.stuck(101, 10);
        rig.settle();
        for ticks in 1..=3 {
            let (attempts, steps) = (rig.attempts(), rig.steps());
            for _ in 0..ticks {
                rig.service.timer_tick();
            }
            for _ in 0..8 {
                rig.step(via);
            }
            assert_eq!(rig.attempts() - attempts, 10, "{via:?}, {ticks} ticks");
            assert_eq!(rig.steps() - steps, 3, "10 ends, {ENDS_PER_STEP} a step");
            assert!(!rig.service.idle());
        }
    }
}

/// A client commit whose first flush fails: the volume is reopened with an empty page cache, and
/// every queued end is eligible again.
fn reopen(rig: &mut Rig) {
    rig.faults.flushes.set(1);
    let home = rig.home();
    let (status, _) = rig.mutate(WRITER, V2Op::CreateFile, home, 0, b"unknown");
    assert_eq!(status, V2Status::UnknownOutcome);
    assert!(rig.service.take_notices().contains(&Notice::Reopened));
}

/// Ends waiting for space at the front of the queue are passed over: an end behind them that is
/// eligible (its abandonment met a device error, not a lack of space) is the one the next step
/// presents. Such an end alone does not keep `idle` asking for steps.
#[test]
fn a_waiting_end_hides_no_eligible_one_and_a_failed_one_does_not_keep_idle_going() {
    let mut rig = Rig::new(PAGES, false);
    rig.populate("before");
    rig.temporary(201);
    rig.populate("after");
    rig.stuck(101, 2 * ENDS_PER_STEP);
    // With an empty cache, an abandonment has to read the device.
    reopen(&mut rig);
    rig.refuse_abandonments(true);
    rig.settle();
    assert_eq!(rig.queued(), 2 * ENDS_PER_STEP);
    rig.refuse_abandonments(false);
    rig.faults.reads.set(true);
    rig.end(201);
    assert_eq!(rig.queued(), 2 * ENDS_PER_STEP + 1, "a device error");
    // Tried by every ends step while the device fails, and `idle` says to wait each time.
    for _ in 0..3 {
        let attempts = rig.attempts();
        assert_eq!(rig.step(Via::Idle), (Some(Ends), false));
        assert!(rig.attempts() > attempts);
        assert_eq!(rig.queued(), 2 * ENDS_PER_STEP + 1);
    }
    rig.faults.reads.set(false);
    assert_eq!(rig.step(Via::Requests).0, Some(Ends));
    // An ended session's requests are refused: 201 was taken, from behind the eight.
    let home = rig.home();
    let (status, _) = rig.mutate(201, V2Op::CreateTemporary, home, 0, &[]);
    assert_eq!(status, V2Status::Invalid);
}

// --- Reopen, blocked and failed housekeeping ------------------------------------------------

/// A housekeeping commit of unknown outcome reopens the volume. The idle step says to wait, the
/// turn is where it was (the ends' next), and the waiting ends are eligible without a tick.
#[test]
fn a_reopen_keeps_the_turn_and_makes_every_queued_end_eligible() {
    let mut rig = Rig::new(PAGES, true);
    rig.stuck(101, ENDS_PER_STEP);
    rig.service.timer_tick();
    // Every end is refused again: none is eligible in the room there is.
    assert_eq!(rig.step(Via::Idle).0, Some(Ends));
    let refused = rig.room();
    rig.faults.flushes.set(1);
    assert_eq!(rig.step(Via::Idle), (Some(Housekeeping), false));
    assert!(rig.service.take_notices().contains(&Notice::Reopened));
    assert_eq!(rig.queued(), ENDS_PER_STEP);
    assert!(!better(rig.room(), refused), "the room alone re-arms them");
    // The resumed coordinator has no fault armed: the ends complete.
    assert_eq!(rig.step(Via::Requests).0, Some(Ends));
    assert_eq!(rig.queued(), 0);
    assert_eq!(rig.step(Via::Requests).0, Some(Housekeeping));
    rig.settle();
    assert_eq!(rig.service.take_acknowledgeable().len(), ENDS_PER_STEP);
    assert_eq!(rig.service.coordinator().unwrap().retiring(), 0);
}

/// While every write fails, each idle call takes at most one step and says to wait: no busy
/// loop, with ends and retirement both waiting. Once the device works, everything completes.
#[test]
fn a_device_that_fails_every_commit_never_keeps_idle_going() {
    let mut rig = Rig::new(PAGES, true);
    rig.stuck(101, 3);
    rig.create(201, "recorded");
    rig.refuse_abandonments(false);
    rig.end(201);
    rig.faults.writes.set(true);
    let mut reopened = 0;
    for _ in 0..12 {
        rig.service.timer_tick();
        let (side, more) = rig.step(Via::Idle);
        assert!(side.is_some());
        if rig.service.take_notices().contains(&Notice::Reopened) {
            reopened += 1;
            assert!(!more, "asked for another step after a reopen");
        }
    }
    assert!(reopened >= 6, "{reopened}");
    rig.faults.writes.set(false);
    rig.settle();
    assert_eq!(rig.service.take_acknowledgeable().len(), 4);
    assert_eq!(rig.service.coordinator().unwrap().retiring(), 0);
}

/// Cleanup blocked for space with ends waiting for space too: nothing runs until a tick, which
/// is worth one round of the ends and one try of housekeeping. Ends that become able to
/// complete then do, with cleanup still blocked.
#[test]
fn blocked_housekeeping_with_ends_waiting_runs_once_a_tick() {
    let mut rig = Rig::new(PAGES, false);
    rig.temporary(201);
    rig.end(201);
    for session in 101..=106 {
        rig.temporary(session);
    }
    let faults = CoordinatorFaults {
        abandonment_always_refused_for_space: true,
        cleanup_refused_for_space: true,
        ..CoordinatorFaults::default()
    };
    let arm = |rig: &mut Rig, faults| {
        rig.service.coordinator_mut().unwrap().inject_faults(faults);
    };
    arm(&mut rig, faults);
    for session in 101..=106 {
        rig.end(session);
    }
    // The writer's commits armed a try before the ends came.
    rig.settle();
    let coordinator = rig.service.coordinator().unwrap();
    assert!(coordinator.housekeeping_blocked().is_some());
    assert!(coordinator.housekeeping_pending());
    for _ in 0..4 {
        assert_eq!(rig.step(Via::Idle), (None, false));
        assert_eq!(rig.step(Via::Requests).0, None);
    }
    for _ in 0..3 {
        let before = rig.service.stats();
        rig.service.timer_tick();
        rig.settle();
        let after = rig.service.stats();
        assert_eq!(after.end_attempts - before.end_attempts, 6);
        assert_eq!(after.end_steps - before.end_steps, 2);
        assert_eq!(after.housekeeping_runs - before.housekeeping_runs, 1);
    }
    arm(
        &mut rig,
        CoordinatorFaults {
            cleanup_refused_for_space: true,
            ..CoordinatorFaults::default()
        },
    );
    rig.service.timer_tick();
    // Under requests: the ends need two steps, and cleanup, blocked, takes none from them.
    assert_eq!(rig.step(Via::Requests).0, Some(Ends));
    assert_eq!(rig.step(Via::Requests).0, Some(Ends));
    assert_eq!(rig.queued(), 0);
}

/// Housekeeping suspended after repeated device errors, with ends waiting: `idle` settles; a tick
/// is worth one round of the ends and one try; the ends complete while it is still suspended,
/// and are acknowledged once a client commit lifts the suspension.
#[test]
fn suspended_housekeeping_with_ends_waiting_does_not_hold_them_back() {
    let mut rig = Rig::new(PAGES, false);
    rig.populate("before");
    rig.big_file();
    rig.populate("after");
    rig.stuck(101, 3);
    let home = rig.home();
    let (status, _) = rig.mutate(WRITER, V2Op::Remove, home, 0, b"big");
    assert_eq!(status, V2Status::Ok);
    // With an empty cache, cleanup has to read the device. The ends are refused again first, and
    // cleanup with them, so that it is still to do when the device starts to fail.
    reopen(&mut rig);
    rig.service
        .coordinator_mut()
        .unwrap()
        .inject_faults(CoordinatorFaults {
            abandonment_always_refused_for_space: true,
            cleanup_refused_for_space: true,
            ..CoordinatorFaults::default()
        });
    rig.settle();
    rig.refuse_abandonments(true);
    rig.faults.reads.set(true);
    rig.service.timer_tick();
    rig.settle();
    let coordinator = rig.service.coordinator().unwrap();
    assert!(coordinator.housekeeping_failed().is_some());
    assert!(coordinator.housekeeping_pending());
    for _ in 0..4 {
        assert_eq!(rig.step(Via::Idle), (None, false));
        assert_eq!(rig.step(Via::Requests).0, None);
    }
    let before = rig.service.stats();
    rig.service.timer_tick();
    rig.settle();
    let after = rig.service.stats();
    assert_eq!(after.end_attempts - before.end_attempts, 3);
    assert_eq!(after.housekeeping_runs - before.housekeeping_runs, 1);
    rig.faults.reads.set(false);
    rig.refuse_abandonments(false);
    rig.service.timer_tick();
    assert_eq!(rig.step(Via::Requests).0, Some(Ends));
    assert_eq!(rig.queued(), 0);
    let coordinator = rig.service.coordinator().unwrap();
    assert!(coordinator.housekeeping_failed().is_some());
    assert_eq!(rig.service.take_acknowledgeable(), vec![]);
    rig.create(WRITER, "after");
    rig.settle();
    assert_eq!(rig.service.take_acknowledgeable().len(), 3);
}

// --- Acknowledgement latency ----------------------------------------------------------------

/// The most scheduled steps between an end being delivered (or, for one refused for space,
/// becoming eligible) and its being acknowledgeable, with `backlog` older records waiting, at
/// most [`KERNEL_SLOTS`] ends unacknowledged, and every storage operation able to progress.
///
/// Every end is taken within ceil(48 / 4) = 12 steps of the ends: an ends step presents the
/// first four eligible ends, one refused goes behind the others and a new one is queued behind
/// them, so nothing gets in front of an end. An end taken on delivery needs none. From then on it
/// is one of at most 48 ended sessions with a record, and housekeeping retires the backlog, then
/// those, 64 records a step before it does anything else: ceil((backlog + 48) / 64) steps of
/// housekeeping. By the alternation at most one step of the other side goes before each step
/// that is needed, hence the factor of two.
fn bound(backlog: usize, refused_first: bool) -> u64 {
    let taken = if refused_first {
        KERNEL_SLOTS.div_ceil(ENDS_PER_STEP)
    } else {
        0
    };
    2 * (taken + (backlog + KERNEL_SLOTS).div_ceil(RETIRE_BATCH)) as u64
}

/// The load: requests served one after another with `after_completion` after each and no idle
/// step, and the latency of every end in requests and in scheduled steps.
struct Load {
    rig: Rig,
    served: u64,
    /// Ends whose latency is running: requests served and steps taken when it started.
    waiting: BTreeMap<u64, (u64, u64)>,
    acknowledged: usize,
    worst: (u64, u64),
}

impl Load {
    fn new(rig: Rig) -> Self {
        Self {
            rig,
            served: 0,
            waiting: BTreeMap::new(),
            acknowledged: 0,
            worst: (0, 0),
        }
    }

    fn start(&mut self, session: u64) {
        self.waiting
            .insert(session, (self.served, self.rig.steps()));
    }

    /// After a request was served.
    fn completed(&mut self) -> Vec<u64> {
        self.served += 1;
        self.rig.service.after_completion();
        let mut freed = Vec::new();
        for end in self.rig.service.take_acknowledgeable() {
            let (served, steps) = self.waiting.remove(&end.session).expect("a delivered end");
            self.worst.0 = self.worst.0.max(self.served - served);
            self.worst.1 = self.worst.1.max(self.rig.steps() - steps);
            self.acknowledged += 1;
            freed.push(end.session);
        }
        freed
    }

    fn report(&self, label: &str, bound: u64) {
        eprintln!(
            "{label}: worst {} requests, {} steps over {} ends (bound {} requests, {bound} steps)",
            self.worst.0,
            self.worst.1,
            self.acknowledged,
            bound * HOUSEKEEPING_EVERY,
        );
        assert!(self.worst.1 <= bound, "{label}: {} steps", self.worst.1);
        assert!(
            self.worst.0 <= bound * HOUSEKEEPING_EVERY,
            "{label}: {} requests",
            self.worst.0
        );
    }
}

/// Forty-eight sessions, each holding 16 temporaries and an outcome record, all ended at once,
/// under lookups that never let the queue empty, plain volume, with and without a backlog (2,048
/// older records, of which one step has retired 64 when the ends arrive):
///
/// - all taken on delivery (housekeeping has every step);
/// - 44 taken on delivery and the other four slots held by ends that stay refused, eligible
///   again before every step (a tick each time), so the ends take every other step;
/// - all refused for space, then able to complete from the next tick on.
#[test]
fn forty_eight_ends_at_once_are_acknowledgeable_within_the_bound() {
    for backlog in [false, true] {
        for (label, stuck, refused_first) in [
            ("taken on delivery", 0, false),
            ("beside four stuck ends", ENDS_PER_STEP, false),
            ("refused for space first", 0, true),
        ] {
            let mut rig = Rig::new(PAGES, backlog);
            let sessions: Vec<u64> = (101..101 + KERNEL_SLOTS as u64).collect();
            for session in &sessions {
                for _ in 0..MAX_TEMPORARIES {
                    rig.temporary(*session);
                }
            }
            let (measured, held) = sessions.split_at(KERNEL_SLOTS - stuck);
            // The requests above ran no maintenance. This step is housekeeping's if there is a
            // backlog, so the ends go first from here on: the worse order.
            rig.step(Via::Requests);
            let records = rig.service.coordinator().unwrap().retiring();
            rig.refuse_abandonments(true);
            for session in held {
                rig.end(*session);
            }
            rig.refuse_abandonments(refused_first);
            let mut load = Load::new(rig);
            for session in measured {
                load.rig.end(*session);
                load.start(*session);
            }
            assert!(load.rig.service.take_acknowledgeable().is_empty());
            let queued = if refused_first { KERNEL_SLOTS } else { stuck };
            assert_eq!(load.rig.queued(), queued);
            if refused_first {
                load.rig.refuse_abandonments(false);
                load.rig.service.timer_tick();
            } else {
                load.rig.refuse_abandonments(true);
            }
            let bound = bound(records, refused_first);
            while !load.waiting.is_empty() {
                assert!(load.served <= bound * HOUSEKEEPING_EVERY, "{label}");
                if stuck > 0 {
                    load.rig.service.timer_tick();
                }
                load.rig.lookup();
                load.completed();
            }
            assert_eq!(load.acknowledged, KERNEL_SLOTS - stuck);
            load.report(&format!("{label}, backlog {records}"), bound);
        }
    }
}

/// The same bound with the 48 slots kept occupied: each is a session that makes 16 temporaries,
/// ends, and is replaced as soon as its end is acknowledgeable, over 4,096 requests, one lookup
/// between every two of the sessions' own. The first 48 have made all but one of theirs before
/// any maintenance ran, so their ends meet the whole backlog.
#[test]
fn forty_eight_slots_kept_occupied_acknowledge_every_end_within_the_bound() {
    for backlog in [false, true] {
        let records = if backlog { 2 * MAX_SESSIONS } else { 0 };
        let mut rig = Rig::new(PAGES, backlog);
        let mut next = 101u64;
        // The sessions that have not ended, with the temporaries each still makes.
        let mut live: Vec<(u64, usize)> = Vec::new();
        while live.len() < KERNEL_SLOTS {
            for _ in 1..MAX_TEMPORARIES {
                rig.temporary(next);
            }
            live.push((next, 1));
            next += 1;
        }
        let mut load = Load::new(rig);
        let mut turn = 0;
        while load.served < 4_096 {
            while live.len() + load.waiting.len() < KERNEL_SLOTS {
                live.push((next, MAX_TEMPORARIES));
                next += 1;
            }
            if load.served % 2 == 0 || live.is_empty() {
                load.rig.lookup();
            } else {
                turn = (turn + 1) % live.len();
                let session = live[turn].0;
                load.rig.temporary(session);
                live[turn].1 -= 1;
                if live[turn].1 == 0 {
                    live.swap_remove(turn);
                    load.rig.end(session);
                    load.start(session);
                }
            }
            load.completed();
        }
        assert!(load.acknowledged > KERNEL_SLOTS, "{}", load.acknowledged);
        load.report(
            &format!("48 slots kept occupied, backlog {records} at the start"),
            bound(records, false),
        );
    }
}
