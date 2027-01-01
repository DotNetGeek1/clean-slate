//! The whole script against a stand-in for the storage service, which keeps names, files and session
//! tables and answers as the real one does. What it shows of memory is made up.

use std::boxed::Box;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;
use std::vec::Vec;

use super::*;
use crate::diagnostics::log::{capture_test_log, take_test_log};
use clean_slate_native_abi::directory::FOLDER_ID_BASE;
use clean_slate_native_abi::object::FolderEntryKind;
use clean_slate_native_abi::storage_v2::decode_v2_rename;
use clean_slate_service_fixtures::slatefs_gate_lines::{
    ended_by_churn, ended_in_run, Line, BASELINE_SESSIONS, KEPT_WRITERS,
};

const FULL: u64 = 4 << 20;

/// What the stand-in does wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wrong {
    Nothing,
    /// The first name of each page is left out once a session has ended.
    LosesNames,
    /// Once a session has ended, one name is another one that sorts the same.
    ChangesAName,
    /// The same with one object ID.
    ChangesAnId,
    /// One byte of a file reads back changed.
    FlipsAByte,
    /// The pages of a write that is not at a file's start are stored in another order.
    TurnsPages,
    /// A lookup's record has another file's name.
    AnswersAnotherName,
    /// A rename's record has the old name.
    AnswersTheOldName,
    /// It admits one writer too many.
    AdmitsTooMany,
    /// It answers with another request's sequence.
    Sequence,
    /// It never acknowledges the end of this session.
    Keeps(u64),
}

struct Fake {
    wrong: Wrong,
    names: BTreeMap<Vec<u8>, u64>,
    /// Length, and the last write at each offset.
    files: BTreeMap<u64, (u64, BTreeMap<u64, Vec<u8>>)>,
    next: u64,
    writers: BTreeSet<u64>,
    readers: BTreeSet<u64>,
    temporaries: BTreeMap<u64, u64>,
    sequences: BTreeMap<u64, u64>,
    ended: BTreeSet<u64>,
    /// The ended writers whose end is not acknowledged: they keep their places.
    retiring: BTreeSet<u64>,
    /// Coordinator groups still to run.
    groups: u64,
    leaked: u64,
}

impl Fake {
    fn new(wrong: Wrong) -> Self {
        let mut fake = Self {
            wrong,
            names: BTreeMap::new(),
            files: BTreeMap::new(),
            next: 1,
            writers: BTreeSet::new(),
            readers: BTreeSet::new(),
            temporaries: BTreeMap::new(),
            sequences: BTreeMap::new(),
            ended: BTreeSet::new(),
            retiring: BTreeSet::new(),
            groups: 3,
            leaked: 0,
        };
        for n in 0..LISTED_NAMES {
            let id = fake.make();
            let prefix = if n < LOADED_FILES { "a-file" } else { "boot" };
            let name = std::format!("{prefix}-{n:06}").into_bytes();
            fake.names.insert(name, id);
        }
        fake
    }

    fn make(&mut self) -> u64 {
        let id = FOLDER_ID_BASE + self.next;
        self.next += 1;
        self.files.insert(id, (0, BTreeMap::new()));
        id
    }

    fn record(&self, id: u64, name: &[u8]) -> Vec<u8> {
        let record = V2Record {
            dataset: 1,
            id,
            epoch: id - FOLDER_ID_BASE,
            size: self.files[&id].0,
            revision: 1,
            kind: FolderEntryKind::File,
            name,
        };
        let mut bytes = std::vec![0; record.encoded_len()];
        record.encode_into(&mut bytes).unwrap();
        bytes
    }

    fn serve(&mut self, frame: &ObjectServiceRequest, input: &[u8]) -> Vec<u8> {
        let header = V2Header::decode(&frame.payload[..V2_HEADER_BYTES]).unwrap();
        let attested = &frame.payload[V2_HEADER_BYTES..V2_FRAME_PAYLOAD_BYTES];
        let attested = V2Attestation::decode(attested).unwrap();
        assert_eq!(attested.capability, STORAGE_PROBE_FOLDER_ID);
        assert_eq!(attested.holder, attested.session);
        let (status, output) = match self.answer(&header, attested.session, input) {
            Ok(output) => (V2Status::Ok, output),
            Err(status) => (status, Vec::new()),
        };
        let completion = V2Completion {
            status,
            sequence: header.sequence + u64::from(self.wrong == Wrong::Sequence),
            generation: 1,
            returned: output.len() as u64,
        };
        let mut answer = completion.encode().to_vec();
        answer.extend(output);
        answer
    }

    /// Binds `session` as the service does, and checks its sequence.
    fn bind(&mut self, header: &V2Header, session: u64) -> Result<(), V2Status> {
        assert!(!self.ended.contains(&session), "{session} has ended");
        let reads = [V2Op::Commit, V2Op::List, V2Op::Lookup, V2Op::ReadAt].contains(&header.op);
        let (table, most) = if reads {
            (&mut self.readers, GATE_READERS)
        } else {
            let more = u64::from(self.wrong == Wrong::AdmitsTooMany);
            (&mut self.writers, GATE_WRITERS + more)
        };
        if !table.contains(&session) && table.len() as u64 == most {
            return Err(V2Status::TooManySessions);
        }
        table.insert(session);
        if !reads {
            let sequence = self.sequences.entry(session).or_default();
            *sequence += 1;
            assert_eq!(header.sequence, *sequence, "session {session}");
        }
        Ok(())
    }

    fn answer(
        &mut self,
        header: &V2Header,
        session: u64,
        input: &[u8],
    ) -> Result<Vec<u8>, V2Status> {
        self.bind(header, session)?;
        Ok(match header.op {
            V2Op::Commit => Vec::new(),
            V2Op::List => {
                let after = (Bound::Excluded(input.to_vec()), Bound::Unbounded);
                let wrong = |wrong| self.wrong == wrong && !self.ended.is_empty();
                let mut page: Vec<_> = self
                    .names
                    .range(after)
                    .take(header.arg as usize)
                    .skip(usize::from(wrong(Wrong::LosesNames)))
                    .map(|(name, id)| (name.clone(), *id))
                    .collect();
                if let Some((name, id)) = page.first_mut() {
                    if wrong(Wrong::ChangesAName) {
                        name.push(b'+');
                    }
                    if wrong(Wrong::ChangesAnId) {
                        *id += 1;
                    }
                }
                let records = page.iter().map(|(name, id)| self.record(*id, name));
                records.flatten().collect()
            }
            V2Op::Lookup if self.wrong == Wrong::AnswersAnotherName => {
                self.record(self.names[input], b"another")
            }
            V2Op::Lookup => self.record(self.names[input], input),
            V2Op::ReadAt => {
                let mut bytes = self.files[&header.object_id].1[&header.arg].clone();
                bytes[0] ^= u8::from(self.wrong == Wrong::FlipsAByte);
                bytes
            }
            V2Op::CreateFile => {
                let id = self.make();
                assert_eq!(self.names.insert(input.to_vec(), id), None);
                self.record(id, input)
            }
            V2Op::WriteAt => {
                let file = self.files.get_mut(&header.object_id).unwrap();
                file.0 = file.0.max(header.arg + input.len() as u64);
                let mut bytes = input.to_vec();
                if self.wrong == Wrong::TurnsPages && header.arg != 0 {
                    bytes.rotate_left(4096);
                }
                file.1.insert(header.arg, bytes);
                Vec::new()
            }
            V2Op::Truncate => {
                let file = self.files.get_mut(&header.object_id).unwrap();
                file.0 = header.arg;
                file.1.retain(|offset, _| *offset < header.arg);
                Vec::new()
            }
            V2Op::Rename => {
                let (from, to) = decode_v2_rename(input).unwrap();
                let id = self.names.remove(from).unwrap();
                assert_eq!(self.names.insert(to.to_vec(), id), None);
                let old = self.wrong == Wrong::AnswersTheOldName;
                self.record(id, if old { from } else { to })
            }
            V2Op::Remove => {
                let id = self.names.remove(input).unwrap();
                self.files.remove(&id).unwrap();
                Vec::new()
            }
            V2Op::CreateTemporary => {
                let held = self.temporaries.entry(session).or_default();
                if *held == TEMPORARIES_EACH {
                    return Err(V2Status::NoSpace);
                }
                *held += 1;
                let id = self.make();
                self.record(id, b"temporary")
            }
            V2Op::Link => {
                let id = header.object_id;
                assert_eq!(self.names.insert(input.to_vec(), id), None);
                self.record(id, input)
            }
            V2Op::CreateFolder | V2Op::OpenFolder => panic!("{:?}", header.op),
        })
    }

    fn command(&mut self, frame: &ObjectServiceRequest) -> Vec<u8> {
        let mut figures = MemoryGateFigures {
            writers: (self.writers.len() + self.retiring.len()) as u64,
            retiring_sessions: self.retiring.len() as u64,
            readers: self.readers.len() as u64,
            cached: FULL,
            high_requested: 9,
            ..MemoryGateFigures::NONE
        };
        match MemoryGateCommand::from_u64(frame.object_id).unwrap() {
            MemoryGateCommand::Measure => {}
            MemoryGateCommand::FillCache => figures.listed = self.names.len() as u64,
            MemoryGateCommand::Group => {
                assert_eq!((frame.offset, frame.epoch), (2, LOADED_FILES));
                let sessions = frame.payload.chunks_exact(8);
                for bytes in sessions.take(MEMORY_GATE_GROUP_SESSIONS) {
                    let session = u64::from_le_bytes(bytes.try_into().unwrap());
                    // Its next unused sequence is the frame's.
                    assert_eq!(self.sequences[&session], 1);
                    assert!(self.writers.contains(&session));
                }
                self.groups -= 1;
                figures.group = 5;
                figures.group_extra = 7;
                figures.group_more = u64::from(self.groups > 0);
                figures.budgets_reached = 1 - figures.group_more;
            }
            MemoryGateCommand::Leak => self.leaked += 1,
        }
        figures.working = 100 + self.leaked;
        figures.encode().to_vec()
    }
}

/// Runs the whole script against the stand-in. The lines it says, or why it ended.
fn run(labelled: bool, sessions: u64, wrong: Wrong) -> Result<Vec<GateLine>, Fault> {
    capture_test_log();
    let mut feeder = Box::new(Feeder::new());
    feeder.labelled = labelled;
    feeder.churn = sessions;
    let mut fake = Fake::new(wrong);
    loop {
        let work = feeder.next();
        match work {
            Work::Request { .. } | Work::Command(_) => {
                // As the service decodes it.
                let frame = feeder.frame(7, work).encode();
                let frame = ObjectServiceRequest::decode(&frame).unwrap();
                let input = feeder.io[..frame.len as usize].to_vec();
                let answer = match work {
                    Work::Command(_) => fake.command(&frame),
                    _ => fake.serve(&frame, &input),
                };
                feeder.pending = Some(Pending { number: 7, work });
                feeder.io[..answer.len()].copy_from_slice(&answer);
                feeder.answered(OBJECT_STATUS_OK, answer.len())?;
            }
            Work::End(session) => {
                let writer = fake.writers.remove(&session) && fake.retiring.insert(session);
                assert!(writer || fake.readers.remove(&session));
                assert!(fake.ended.insert(session));
                feeder.ended(session);
            }
            Work::Quiet => {
                for session in &fake.ended {
                    let waits = feeder.sessions[*session as usize] == Session::Ended;
                    if waits && fake.wrong != Wrong::Keeps(*session) {
                        feeder.acknowledged(*session)?;
                    }
                }
                fake.retiring.clear();
                let Stage::Settle(after) = feeder.stage else {
                    panic!("quiet at {:?}", feeder.stage);
                };
                feeder.settled(after)?;
            }
            Work::Done => break,
        }
    }
    assert_eq!(feeder.ends.acknowledged, ended_in_run(sessions));
    assert_eq!(fake.names.len() as u64, LISTED_NAMES);
    assert_eq!((fake.writers.len(), fake.readers.len()), (0, 1));
    let lines = take_test_log();
    Ok(lines
        .lines()
        .map(|line| GateLine::parse(line).unwrap())
        .collect())
}

fn all<T: Line>(lines: &[GateLine]) -> Vec<T> {
    lines.iter().filter_map(T::of).collect()
}

#[test]
fn the_shipped_run_makes_its_script() {
    let lines = run(false, BASELINE_SESSIONS, Wrong::Nothing).unwrap();
    let listings: Vec<Listing> = all(&lines);
    let at: Vec<ListedAt> = listings.iter().map(|listing| listing.at).collect();
    let expected = [
        ListedAt::Start,
        ListedAt::M1,
        ListedAt::AfterM2,
        ListedAt::AfterChurn,
        ListedAt::Last,
    ];
    assert_eq!(at, expected);
    assert!(listings.iter().all(|listing| listing.names == LISTED_NAMES));
    let full = Tables {
        writers: GATE_WRITERS,
        readers: GATE_READERS,
        temporaries: TEMPORARY_WRITERS * TEMPORARIES_EACH,
        refused_writers: 1,
        refused_readers: 1,
        refused_temporaries: 1,
    };
    assert_eq!(all::<Tables>(&lines), [full]);
    let moments: Vec<MomentState> = all(&lines);
    assert_eq!(moments.len() as u64, 2 * MEASURED_REQUESTS);
    for (n, moment) in (0..).zip(&moments) {
        let expected = if n < MEASURED_REQUESTS {
            (Moment::M1, GATE_WRITERS, 0)
        } else {
            (Moment::M2, KEPT_WRITERS, ENDED_WRITERS)
        };
        assert_eq!((moment.at, moment.writers, moment.waiting), expected);
        assert_eq!(moment.number, n % MEASURED_REQUESTS + 1);
        assert_eq!((moment.readers, moment.cache), (GATE_READERS, None));
        assert_eq!((moment.table_writers, moment.retiring), (None, None));
    }
    let done = Operations::of_churn(BASELINE_SESSIONS);
    assert_eq!(all::<Operations>(&lines), [done]);
    let progress: Vec<Progress> = all(&lines);
    assert_eq!(progress.len(), 4);
    assert_eq!(progress[3].acknowledged, ended_by_churn(BASELINE_SESSIONS));
    assert!(all::<Reading>(&lines).is_empty() && all::<Call>(&lines).is_empty());
}

#[test]
fn the_labelled_run_measures_groups_reads_and_plants_a_leak() {
    let lines = run(true, CHURN_SESSIONS, Wrong::Nothing).unwrap();
    assert_eq!(all::<Call>(&lines).len() as u64, 2 * MEASURED_REQUESTS);
    let moments: Vec<MomentState> = all(&lines);
    assert!(moments.iter().all(|moment| moment.cache == Some(FULL)));
    for moment in &moments {
        // The table is as full at M2, of other sessions.
        assert_eq!(moment.writers + moment.waiting, GATE_WRITERS);
        assert_eq!(moment.table_writers, Some(GATE_WRITERS));
        assert_eq!(moment.table_readers, Some(GATE_READERS));
        assert_eq!(moment.retiring, Some(moment.waiting));
        assert_eq!(moment.queued, Some(0));
    }
    let before_group = |moment: &&MomentState| moment.before == Measured::Group;
    assert_eq!(moments.iter().filter(before_group).count(), 3);
    let groups: Vec<Groups> = all(&lines);
    assert_eq!(groups.len(), 1);
    assert_eq!(
        (groups[0].run, groups[0].joint, groups[0].reached),
        (3, 7, true)
    );
    let readings: Vec<Reading> = all(&lines);
    let sessions: Vec<u64> = readings.iter().map(|reading| reading.sessions).collect();
    assert_eq!(sessions, READINGS);
    for reading in &readings {
        assert!(reading.quiet && reading.unacknowledged == 0);
        assert_eq!((reading.writers, reading.readers), (0, KEPT_READERS));
    }
    let planted: Vec<Planted> = all(&lines);
    assert_eq!(planted.len(), 1);
    assert_eq!(planted[0].working, readings[4].working + 1);
    let done = Operations::of_churn(CHURN_SESSIONS);
    assert_eq!(all::<Operations>(&lines), [done]);
}

#[test]
fn a_wrong_answer_ends_the_run() {
    let fault = |wrong| run(false, BASELINE_SESSIONS, wrong).unwrap_err();
    assert!(matches!(fault(Wrong::LosesNames), Fault::Names(_)));
    for wrong in [Wrong::ChangesAName, Wrong::ChangesAnId] {
        assert_eq!(fault(wrong), Fault::Changed, "{wrong:?}");
    }
    for wrong in [
        Wrong::FlipsAByte,
        Wrong::TurnsPages,
        Wrong::AnswersAnotherName,
        Wrong::AnswersTheOldName,
    ] {
        assert_eq!(fault(wrong), Fault::Output, "{wrong:?}");
    }
    assert_eq!(fault(Wrong::Sequence), Fault::Completion);
    let admitted = Fault::Status {
        got: V2Status::Ok,
        wanted: V2Status::TooManySessions,
    };
    assert_eq!(fault(Wrong::AdmitsTooMany), admitted);
    assert_eq!(fault(Wrong::Keeps(CHURN + 70)), Fault::Unacknowledged(1));
}

#[test]
fn an_end_is_acknowledged_once_and_only_after_it_was_handed_out() {
    let mut feeder = Box::new(Feeder::new());
    feeder.sessions[5] = Session::Live;
    for wrong in [0, 5, 6, SESSIONS, u64::MAX] {
        assert_eq!(feeder.acknowledged(wrong), Err(Fault::Acknowledged(wrong)));
    }
    assert_eq!(feeder.ends.unknown, 5);
    feeder.ended(5);
    assert_eq!(feeder.acknowledged(5), Ok(()));
    assert_eq!(feeder.acknowledged(5), Err(Fault::Acknowledged(5)));
    assert_eq!((feeder.ends.acknowledged, feeder.ends.twice), (1, 1));
}

#[test]
fn a_batch_writes_from_one_byte_to_the_most() {
    for batch in [0, 1, 63] {
        let sizes: BTreeSet<u64> = (0..BATCH_WRITERS)
            .map(|writer| file_bytes(batch, writer))
            .collect();
        assert_eq!(sizes.len() as u64, BATCH_WRITERS);
        assert_eq!(sizes.first(), Some(&1));
        assert_eq!(sizes.last(), Some(&(V2_MAX_DATA_BYTES as u64)));
    }
}

/// Without a script the kernel is the lane's: nothing here answers a call.
#[test]
fn the_lane_is_left_alone_without_a_script() {
    read_script();
    assert!(!has_script() && ends().is_none());
    assert!(!session_end_done(1));
}

/// The largest writes of a moment have three places that do not overlap, and the file the next
/// moment cuts has two extents: so every one can be read back once the moment is over.
#[test]
fn the_largest_writes_are_all_there_when_their_moment_ends() {
    let mut feeder = Box::new(Feeder::new());
    let file = |id| Object { id, epoch: 1 };
    feeder.largest = [file(1), file(2)];
    let mut numbers = BTreeSet::new();
    for (at, cut) in [(Moment::M1, 2), (Moment::M2, 1)] {
        assert_eq!(feeder.largest_request(at, 0).object_id, cut);
        let writes: Vec<_> = (0..LARGEST_WRITES)
            .map(|write| feeder.largest_write(at, write))
            .collect();
        let places: BTreeSet<_> = writes
            .iter()
            .map(|(file, offset, _)| (file.id, *offset))
            .collect();
        let kept = 3 - cut;
        assert_eq!(
            places,
            BTreeSet::from([(cut, STRADDLING), (kept, STRADDLING), (kept, SPARSE)])
        );
        numbers.extend(writes.iter().map(|(_, _, number)| *number));
    }
    assert_eq!(numbers.len(), 6);
}
