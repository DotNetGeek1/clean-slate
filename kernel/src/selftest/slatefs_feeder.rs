//! #550, #719: the request feeder of the SlateFS memory gate (`cargo xtask slatefs-memory-gate`).
//! The kernel tracks 48 sessions and runs 24 processes; the gate needs 1,024 writers and 1,024
//! readers. So this gives the storage service requests and session ends of its own, in the frames the
//! kernel uses, and checks the answers.
//!
//! **What it checks.** Of every answer the status, the sequence and the length. Of one record the
//! kind, the name, the size and, where it is known, the ID and epoch. That each name of a listing
//! comes after the one before it, and that every full listing has the first one's names and object
//! IDs ([`Feeder::listing_hash`]). Every byte of the churn's reads and of the largest writes, which
//! are read back once the last measurement of their moment is made. **What it does not check:** the
//! names and IDs of the first full listing, but for their number and order, and those of the churn's
//! single pages likewise; the kinds, epochs, sizes and revisions in a listing; the revision of a
//! single record; the contents of the loaded files; a file's size after a truncate; and what the
//! labelled program's groups wrote.
//!
//! **Where it stands.** One gated call each in `handle_service_next`, `handle_service_complete` and
//! `session_end_done`, after the role check. With nothing to hand out it lets the call go on to the
//! real queue with the service's own deadline, and never says "timed out" itself. A service that
//! forgets its deadline looks quiet: the run then fails with [`Fault::Unacknowledged`] if a session
//! end is unfinished. Other housekeeping left pending is seen only in the labelled build's readings
//! and in the lane's Q10.
//!
//! **The measured moments.** At M1 both session tables are full of live sessions. M2 comes directly
//! after [`ENDED_WRITERS`] writers ended back to back: they keep their places in the writer table
//! until their records are retired, so it is still full, of live and of waiting sessions. Every
//! request brings the service's next maintenance step nearer, so nothing comes in between, and what
//! is not measured (the reads, the full listing) comes after. The labelled build has its cache
//! filled before each measurement, by private commands that count as no request, and says what the
//! service's own tables hold.
//!
//! **What the shipped build cannot show:** its moments carry the feeder's count of the sessions, not
//! the service's, and its cache is read only when it stops. What its cache holds at a moment is
//! known from the labelled build alone, whose first `Measure` there comes before anything fills it.
//! MEASURED: all of its 4 MiB at M1, and 5 pages fewer at M2.
//!
//! **What it knows.** Only what a client could: the probe folder's fixed ID, and the object IDs of
//! `Lookup`, `List` and create answers. Holder and session numbers are its own. It writes the frame
//! and the staging area of `SERVICE_NEXT` and reads what `SERVICE_COMPLETE` points at, and nothing
//! else of the service's memory.
//!
//! [`Feeder`] is the script: [`Feeder::next`] says what comes next and [`Feeder::answered`] takes
//! the answer. The rest of the file joins it to the syscalls. The lines it prints and its numbers
//! are in `clean_slate_service_fixtures::slatefs_gate_lines`.
//!
//! What it skips: the kernel's queue, its session table and the clients' pinned buffers. The run
//! with real programs (`slatefs_programs`) covers those.

use core::fmt::Write as _;

use crate::arch::x86_64::interrupt_context::SyscallContext;
use crate::boot::boot_options::read_self_test_file;
use crate::capability::object::wake_object_service;
use crate::diagnostics::log::kernel_log_fmt;
use crate::diagnostics::qemu::fatal_kernel_error;
use crate::mm::user_access::{copy_from_user, copy_to_user};
use crate::selftest::slatefs_programs;
use crate::selftest::slatefs_service::{end_boot, on_service_next};
use crate::sync::global_cell::GlobalCell;
use crate::time::monotonic_ns;
use clean_slate_native_abi::directory::STORAGE_PROBE_FOLDER_ID;
use clean_slate_native_abi::object::{FolderEntryKind, OBJECT_STATUS_OK};
use clean_slate_native_abi::storage_session::{
    ServiceNextArgs, SessionEnd, OBJECT_SERVICE_NEXT_GOT_SESSION_END,
};
use clean_slate_native_abi::storage_v2::{
    encode_v2_rename, V2Attestation, V2Completion, V2Header, V2Op, V2Record, V2Status,
    OBJECT_OP_V2_REQUEST, OBJECT_REQUEST_V2, V2_COMPLETION_BYTES, V2_FRAME_PAYLOAD_BYTES,
    V2_HEADER_BYTES, V2_LIST_MAX_RESULTS, V2_MAX_DATA_BYTES, V2_MAX_SLICE_BYTES, V2_NAME_MAX,
};
use clean_slate_service_fixtures::memory_gate::{
    MemoryGateCommand, MemoryGateFigures, MEMORY_GATE_ANSWER_BYTES, MEMORY_GATE_GROUP_SESSIONS,
    MEMORY_GATE_OP,
};
use clean_slate_service_fixtures::slatefs_gate_lines::{
    Call, Ends, GateLine, GateScript, Groups, ListedAt, Listing, Measured, Moment, MomentState,
    Operations, Planted, Program, Progress, Reading, Run, Script, Tables, BATCH_READERS,
    BATCH_SESSIONS, BATCH_WRITERS, CHURN_SESSIONS, ENDED_WRITERS, GATE_FAILED, GATE_READERS,
    GATE_SCRIPT_FILE, GATE_WRITERS, KEPT_READERS, LISTED_NAMES, LOADED_FILES, MEASURED_REQUESTS,
    READINGS, TEMPORARIES_EACH, TEMPORARY_WRITERS,
};
use clean_slate_service_fixtures::slatefs_lane::{slate_byte, SLATE_FEEDER_MARKER};
use clean_slate_service_fixtures::{encode_session_end, ObjectServiceRequest};

/// The labelled program can be asked for its memory by owner.
const LABELLED: bool = cfg!(feature = "slatefs-memory-labelled-self-test");

// --- Sessions ----------------------------------------------------------------------------------

/// Reader 1 makes every full listing and is never ended. The readers after [`KEPT_READERS`] end
/// with the kept writers.
const LISTER: u64 = 1;
/// The writer of the measured requests.
const LARGEST: u64 = GATE_READERS + 1;
/// The 64 writers a coordinator group runs on.
const GROUP: u64 = LARGEST + 1;
/// The writers whose ends begin M2. The first [`TEMPORARY_WRITERS`] of them hold the temporaries.
const ENDED: u64 = GROUP + MEMORY_GATE_GROUP_SESSIONS as u64;
const CHURN: u64 = GATE_READERS + GATE_WRITERS + 1;
/// One past the last session there can be.
const SESSIONS: u64 = CHURN + CHURN_SESSIONS;
/// Refused, so they are no sessions of the service and are not ended.
const REFUSED_WRITER: u64 = SESSIONS;
const REFUSED_READER: u64 = SESSIONS + 1;

const _: () = assert!(ENDED + ENDED_WRITERS == CHURN);
const _: () = assert!(BATCH_READERS <= BATCH_WRITERS / 3);
const _: () = assert!(MEMORY_GATE_ANSWER_BYTES <= V2_MAX_SLICE_BYTES);

/// A session as the service must know it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Session {
    Unused,
    /// A request of it was answered.
    Live,
    /// Its end was handed out.
    Ended,
    Acknowledged,
}

/// Numbers of the feeder's requests: far from the kernel's own.
const FIRST_REQUEST: u64 = 1 << 48;

// --- Files ---------------------------------------------------------------------------------------

/// Places in the first listing of the files the feeder changes. They are loaded files, empty, and
/// none that a coordinator group writes or truncates (`slatefs_group_driver`).
const LARGEST_AT: [u64; 2] = [2, 6];
const TRUNCATED_AT: u64 = 4;
/// The churn's readers start their listings this many names apart.
const CURSOR_STRIDE: u64 = LISTED_NAMES / BATCH_READERS;
/// Where the hash of a listing starts (FNV-1a).
const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
/// The name in every record of a temporary (the store's `TEMPORARY_NAME`).
const TEMPORARY: &[u8] = b"temporary";
/// Longer than any name on the disk.
const CURSOR_BYTES: usize = 96;
/// The longest name there is, in one of the largest requests.
const LONGEST_NAME: [u8; V2_NAME_MAX] = [b'q'; V2_NAME_MAX];
const LONGEST_NEW_NAME: [u8; V2_NAME_MAX] = [b'r'; V2_NAME_MAX];
/// Where the largest writes start: inside a page, so that 64 KiB lie on 17.
const STRADDLING: u64 = 2048;
/// A write far behind the file's end.
const SPARSE: u64 = (1 << 30) + STRADDLING;
/// The writes of [`Stage::Prepare`], and those of a moment. Every write has a content of its own.
const PREPARED: u64 = 3;
const LARGEST_WRITES: u64 = 3;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Object {
    id: u64,
    epoch: u64,
}

const FOLDER: Object = Object {
    id: STORAGE_PROBE_FOLDER_ID,
    // The service knows its folder's.
    epoch: 0,
};

/// A short name, built in place.
#[derive(Clone, Copy)]
struct Name {
    bytes: [u8; 32],
    len: usize,
}

impl Name {
    fn new(text: core::fmt::Arguments<'_>) -> Self {
        let mut name = Self {
            bytes: [0; 32],
            len: 0,
        };
        // Every name here fits.
        let _ = name.write_fmt(text);
        name
    }

    fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

impl core::fmt::Write for Name {
    fn write_str(&mut self, text: &str) -> core::fmt::Result {
        let end = self.len + text.len();
        self.bytes
            .get_mut(self.len..end)
            .ok_or(core::fmt::Error)?
            .copy_from_slice(text.as_bytes());
        self.len = end;
        Ok(())
    }
}

// --- The churn -----------------------------------------------------------------------------------

/// What one request of a batch does, and for which of its writers or readers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChurnStep {
    Create(u64),
    Write(u64),
    /// From a place of the reader's own.
    List(u64),
    /// The file of one writer, read back below.
    Lookup(u64),
    Read(u64),
    Rename(u64),
    Truncate(u64),
    /// One temporary more, to link.
    LinkedTemporary(u64),
    Link(u64),
    RemoveLink(u64),
    Remove(u64),
    /// The one it leaves behind.
    Temporary(u64),
}

const MADE: u64 = 2 * BATCH_WRITERS;
const READ: u64 = MADE + 3 * BATCH_READERS;
/// What three writers do from there on: one renames, one truncates and one links.
const BY_THREE: u64 = 11;
const BATCH_REQUESTS: u64 = READ + BATCH_WRITERS / 3 * BY_THREE;

/// Request `step` of a batch, `None` after the last.
fn churn_step(step: u64) -> Option<ChurnStep> {
    use ChurnStep::*;
    if step < MADE {
        let made = [Create, Write][(step % 2) as usize];
        return Some(made(step / 2));
    }
    if step < READ {
        let read = [List, Lookup, Read][((step - MADE) % 3) as usize];
        return Some(read((step - MADE) / 3));
    }
    if step >= BATCH_REQUESTS {
        return None;
    }
    let (three, at) = ((step - READ) / BY_THREE, (step - READ) % BY_THREE);
    let first = 3 * three;
    Some(match at {
        0 => Rename(first),
        1 => Remove(first),
        2 => Temporary(first),
        3 => Truncate(first + 1),
        4 => Remove(first + 1),
        5 => Temporary(first + 1),
        6 => LinkedTemporary(first + 2),
        7 => Link(first + 2),
        8 => RemoveLink(first + 2),
        9 => Remove(first + 2),
        _ => Temporary(first + 2),
    })
}

/// The writer whose file reader `reader` of a batch reads: over three readers one of each kind.
const fn read_writer(reader: u64) -> u64 {
    3 * reader + reader % 3
}

/// The bytes writer `writer` of batch `batch` writes: from 1 to 64 KiB over a batch, and another
/// writer's share, with another kind of change after it, in the next.
const fn file_bytes(batch: u64, writer: u64) -> u64 {
    let step = (batch + writer) % BATCH_WRITERS;
    1 + step * (V2_MAX_DATA_BYTES as u64 - 1) / (BATCH_WRITERS - 1)
}

const fn churn_file(session: u64) -> u8 {
    session as u8
}

/// The file of a churn's writer, and the name it is renamed to or its temporary is linked under.
fn churn_name(session: u64) -> Name {
    Name::new(format_args!("churn-{session:08}"))
}

fn changed_name(session: u64) -> Name {
    Name::new(format_args!("churn-{session:08}-moved"))
}

// --- The script -----------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    Listing(ListedAt),
    Writers,
    Readers,
    Temporaries,
    /// Gives the largest requests of M1 what those of M2 find: a file to overwrite and one to cut.
    Prepare,
    /// The largest single requests at a moment.
    Largest(Moment),
    /// The writes among them, once the moment's last measurement is made.
    ReadBack(Moment),
    /// Back to back, so that no idle step drains what waits.
    EndWriters,
    /// The labelled build's groups.
    Groups,
    EndKept,
    /// The requests of this batch, then its ends.
    Churn(u64),
    /// The labelled build is read, after this batch.
    Reading(u64),
    EndReaders,
    /// Until the service is quiet, then on.
    Settle(Settled),
    Done,
}

/// What a [`Stage::Settle`] waits for the end of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Settled {
    Kept,
    Batch(u64),
    Readers,
}

/// What the service is given next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Work {
    /// The input is in [`Feeder::io`].
    Request {
        session: u64,
        header: V2Header,
    },
    Command(MemoryGateCommand),
    End(u64),
    /// Nothing until it is quiet.
    Quiet,
    Done,
}

/// The request the service has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Pending {
    number: u64,
    work: Work,
}

/// What was wrong. The run ends with it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    /// A completion that is none, or not of this request.
    Completion,
    Status {
        got: V2Status,
        wanted: V2Status,
    },
    /// The output is not what the request asks for.
    Output,
    Names(u64),
    /// A full listing has other names or IDs than the first one.
    Changed,
    /// The private operation failed.
    Command,
    /// The acknowledgement of an end never handed out, or of one that had it already.
    Acknowledged(u64),
    /// The service is quiet, and so many ends have no acknowledgement.
    Unacknowledged(u64),
}

type Checked<T = ()> = Result<T, Fault>;

struct Feeder {
    /// Whether the storage program answers the private operation.
    labelled: bool,
    churn: u64,
    stage: Stage,
    /// Where in the stage.
    step: u64,
    /// Nothing but private commands since the service was quiet.
    quiet: bool,
    requests: u64,
    pending: Option<Pending>,
    /// The input of the request that is next, then the answer to it.
    io: [u8; V2_MAX_SLICE_BYTES],

    sessions: [Session; SESSIONS as usize],
    ends: Ends,
    tables: Tables,
    operations: Operations,
    figures: MemoryGateFigures,
    /// The page cache's bytes after it was filled last.
    full_cache: u64,
    groups: Groups,
    /// The next sequence of [`LARGEST`] and of the group's sessions.
    largest_sequence: u64,

    /// The full listing that is running: the names so far, the last of them, whether the answer
    /// that ends it came, and a hash of every name and object ID.
    listed: u64,
    listing_hash: u64,
    /// The first listing's, which every later one must have.
    first_hash: Option<u64>,
    last: [u8; CURSOR_BYTES],
    last_len: usize,
    listed_all: bool,
    cursors: [([u8; CURSOR_BYTES], usize); BATCH_READERS as usize],
    /// The files of the largest requests, which change places between the moments.
    largest: [Object; 2],
    truncated: Object,
    /// The files of the batch's writers, and the temporaries to link.
    files: [Object; BATCH_WRITERS as usize],
    links: [Object; BATCH_WRITERS as usize],
}

impl Feeder {
    const fn new() -> Self {
        Self {
            labelled: LABELLED,
            churn: 0,
            stage: Stage::Listing(ListedAt::Start),
            step: 0,
            quiet: false,
            requests: 0,
            pending: None,
            io: [0; V2_MAX_SLICE_BYTES],
            sessions: [Session::Unused; SESSIONS as usize],
            ends: Ends {
                handed: 0,
                acknowledged: 0,
                twice: 0,
                unknown: 0,
            },
            tables: Tables {
                writers: 0,
                readers: 0,
                temporaries: 0,
                refused_writers: 0,
                refused_readers: 0,
                refused_temporaries: 0,
            },
            operations: Operations::of_churn(0),
            figures: MemoryGateFigures::NONE,
            full_cache: 0,
            groups: Groups {
                run: 0,
                reached: false,
                joint: 0,
                requested: 0,
                pages: 0,
                payload: 0,
                working: 0,
            },
            largest_sequence: 2,
            listed: 0,
            listing_hash: FNV_OFFSET,
            first_hash: None,
            last: [0; CURSOR_BYTES],
            last_len: 0,
            listed_all: false,
            cursors: [([0; CURSOR_BYTES], 0); BATCH_READERS as usize],
            largest: [Object { id: 0, epoch: 0 }; 2],
            truncated: Object { id: 0, epoch: 0 },
            files: [Object { id: 0, epoch: 0 }; BATCH_WRITERS as usize],
            links: [Object { id: 0, epoch: 0 }; BATCH_WRITERS as usize],
        }
    }

    /// What comes next. The same again until it was answered, handed out or, for
    /// [`Work::Quiet`], [`settled`](Self::settled).
    fn next(&mut self) -> Work {
        loop {
            match self.stage {
                Stage::Listing(at) if self.listed_all => self.after_listing(at),
                Stage::Listing(_) => return self.list_page(LISTER),
                Stage::Writers if self.step == GATE_WRITERS + 1 => self.enter(Stage::Readers),
                Stage::Writers => {
                    let session = match self.step {
                        GATE_WRITERS => REFUSED_WRITER,
                        step => LARGEST + step,
                    };
                    // An empty file cut to nothing: one commit, which leaves the session's record.
                    let header = on(V2Op::Truncate, self.truncated, 1);
                    return Work::Request { session, header };
                }
                Stage::Readers if self.step == GATE_READERS => self.enter(Stage::Temporaries),
                Stage::Readers => {
                    // The lister is bound already.
                    let session = match LISTER + 1 + self.step {
                        session if session > GATE_READERS => REFUSED_READER,
                        session => session,
                    };
                    let header = V2Header::new(V2Op::Commit);
                    return Work::Request { session, header };
                }
                Stage::Temporaries if self.step == TEMPORARY_WRITERS * TEMPORARIES_EACH + 1 => {
                    say(self.tables);
                    self.enter(Stage::Prepare);
                }
                Stage::Temporaries => {
                    let (writer, sequence) = match self.step {
                        step if step < TEMPORARY_WRITERS * TEMPORARIES_EACH => {
                            (step / TEMPORARIES_EACH, step % TEMPORARIES_EACH + 2)
                        }
                        _ => (0, TEMPORARIES_EACH + 2),
                    };
                    return Work::Request {
                        session: ENDED + writer,
                        header: on(V2Op::CreateTemporary, FOLDER, sequence),
                    };
                }
                Stage::Prepare if self.step == PREPARED => {
                    self.enter(Stage::Listing(ListedAt::M1));
                }
                Stage::Prepare => {
                    let [first, second] = self.largest;
                    let (file, offset) =
                        [(first, STRADDLING), (second, STRADDLING), (second, SPARSE)]
                            [self.step as usize];
                    let number = 2 * LARGEST_WRITES + 1 + self.step;
                    let (sequence, most) = (self.largest_sequence, V2_MAX_DATA_BYTES as u64);
                    return Work::Request {
                        session: LARGEST,
                        header: self.write(file, sequence, offset, number as u8, most),
                    };
                }
                Stage::Largest(at) => match self.next_largest(at) {
                    Some(work) => return work,
                    None if at == Moment::M2 && self.labelled => self.enter(Stage::Groups),
                    None => self.enter(Stage::ReadBack(at)),
                },
                Stage::ReadBack(at) if self.step == LARGEST_WRITES => self.enter(match at {
                    Moment::M1 => Stage::EndWriters,
                    Moment::M2 => Stage::Listing(ListedAt::AfterM2),
                }),
                Stage::ReadBack(at) => {
                    let (file, offset, _) = self.largest_write(at, self.step);
                    let header = V2Header {
                        arg: offset,
                        input_len: V2_MAX_DATA_BYTES as u64,
                        ..on(V2Op::ReadAt, file, 0)
                    };
                    let session = LISTER;
                    return Work::Request { session, header };
                }
                Stage::EndWriters if self.step == ENDED_WRITERS => {
                    self.enter(Stage::Largest(Moment::M2));
                }
                Stage::EndWriters => return Work::End(ENDED + self.step),
                Stage::Groups => {
                    // The last answer was a group's, and it was the last one.
                    if self.step > 0 && self.figures.group != 0 && self.figures.group_more == 0 {
                        say(self.groups);
                        self.enter(Stage::ReadBack(Moment::M2));
                        continue;
                    }
                    if self.step % 2 == 0 {
                        // A group measured from a full cache fills it again itself. After the
                        // others it mostly still is.
                        if self.groups.run == 0 || self.figures.cached < self.full_cache {
                            return Work::Command(MemoryGateCommand::FillCache);
                        }
                        self.step += 1;
                    }
                    self.moment(Moment::M2, Measured::Group, self.groups.run + 1);
                    return Work::Command(MemoryGateCommand::Group);
                }
                // The kept writers, then the readers after the kept ones.
                Stage::EndKept => {
                    let writers = ENDED - LARGEST;
                    let session = match self.step {
                        step if step < writers => LARGEST + step,
                        step => KEPT_READERS + 1 + step - writers,
                    };
                    if self.step >= writers && session > GATE_READERS {
                        self.enter(Stage::Settle(Settled::Kept));
                        continue;
                    }
                    return Work::End(session);
                }
                Stage::Churn(batch) => {
                    let first = CHURN + batch * BATCH_SESSIONS;
                    if let Some(step) = churn_step(self.step) {
                        return self.churn_request(batch, first, step);
                    }
                    let end = self.step - BATCH_REQUESTS;
                    if end < BATCH_SESSIONS {
                        return Work::End(first + end);
                    }
                    self.enter(Stage::Settle(Settled::Batch(batch)));
                }
                Stage::Reading(batch) => {
                    let done = (batch + 1) * BATCH_SESSIONS;
                    return Work::Command(match self.step {
                        // What it is before anything fills the cache, for the record.
                        0 => MemoryGateCommand::Measure,
                        1 => MemoryGateCommand::FillCache,
                        2 if done == CHURN_SESSIONS => MemoryGateCommand::Leak,
                        _ => {
                            self.after_batch(batch);
                            continue;
                        }
                    });
                }
                Stage::EndReaders if self.step == KEPT_READERS - 1 => {
                    self.enter(Stage::Settle(Settled::Readers));
                }
                Stage::EndReaders => return Work::End(LISTER + 1 + self.step),
                Stage::Settle(_) => return Work::Quiet,
                Stage::Done => return Work::Done,
            }
        }
    }

    fn enter(&mut self, stage: Stage) {
        self.stage = stage;
        self.step = 0;
        if matches!(stage, Stage::Listing(_)) {
            self.listed = 0;
            self.listing_hash = FNV_OFFSET;
            self.last_len = 0;
            self.listed_all = false;
        }
    }

    fn after_listing(&mut self, at: ListedAt) {
        say(Listing {
            at,
            names: self.listed,
        });
        self.enter(match at {
            ListedAt::Start => Stage::Writers,
            ListedAt::M1 => Stage::Largest(Moment::M1),
            ListedAt::AfterM2 => Stage::EndKept,
            ListedAt::AfterChurn => Stage::EndReaders,
            ListedAt::Last | ListedAt::Program => Stage::Done,
        });
    }

    /// The service is quiet: what that ends, and what follows.
    fn settled(&mut self, after: Settled) -> Checked {
        match self.waiting() {
            0 => {}
            left => return Err(Fault::Unacknowledged(left)),
        }
        self.quiet = true;
        match after {
            Settled::Kept => self.enter(Stage::Churn(0)),
            Settled::Readers => self.enter(Stage::Listing(ListedAt::Last)),
            Settled::Batch(batch) => {
                let sessions = (batch + 1) * BATCH_SESSIONS;
                if sessions % (self.churn / 4) == 0 {
                    say(Progress {
                        sessions,
                        ended: self.ends.handed,
                        acknowledged: self.ends.acknowledged,
                    });
                }
                if self.labelled && READINGS.contains(&sessions) {
                    self.enter(Stage::Reading(batch));
                } else {
                    self.after_batch(batch);
                }
            }
        }
        Ok(())
    }

    fn after_batch(&mut self, batch: u64) {
        if (batch + 1) * BATCH_SESSIONS < self.churn {
            return self.enter(Stage::Churn(batch + 1));
        }
        say(self.operations);
        self.enter(Stage::Listing(ListedAt::AfterChurn));
    }

    /// Ends handed out and not acknowledged: the record of each still waits.
    const fn waiting(&self) -> u64 {
        self.ends.handed - self.ends.acknowledged
    }

    // --- Requests --------------------------------------------------------------------------

    /// Puts `input` where the request that is next takes it from; its length.
    fn input(&mut self, input: &[u8]) -> u64 {
        self.io[..input.len()].copy_from_slice(input);
        input.len() as u64
    }

    fn named(&mut self, op: V2Op, sequence: u64, name: &[u8]) -> V2Header {
        V2Header {
            input_len: self.input(name),
            ..on(op, FOLDER, sequence)
        }
    }

    fn rename(&mut self, sequence: u64, from: &[u8], to: &[u8]) -> V2Header {
        V2Header {
            // Both names are valid and fit.
            input_len: encode_v2_rename(from, to, &mut self.io).unwrap_or(0) as u64,
            arg: FOLDER.id,
            ..on(V2Op::Rename, FOLDER, sequence)
        }
    }

    fn write(
        &mut self,
        file: Object,
        sequence: u64,
        offset: u64,
        number: u8,
        len: u64,
    ) -> V2Header {
        for (at, byte) in self.io[..len as usize].iter_mut().enumerate() {
            *byte = slate_byte(number, at as u64);
        }
        V2Header {
            arg: offset,
            input_len: len,
            ..on(V2Op::WriteAt, file, sequence)
        }
    }

    /// The page after the last name listed.
    fn list_page(&mut self, session: u64) -> Work {
        let last = self.last;
        let header = V2Header {
            arg: V2_LIST_MAX_RESULTS,
            input_len: self.input(&last[..self.last_len]),
            ..on(V2Op::List, FOLDER, 0)
        };
        Work::Request { session, header }
    }

    /// The largest single requests the service takes, of the shapes the host's stress test makes.
    /// In the labelled build the cache is filled before each and the memory it took is read after it.
    fn next_largest(&mut self, at: Moment) -> Option<Work> {
        loop {
            let (request, part) = (self.step / 4, self.step % 4);
            if request == MEASURED_REQUESTS {
                return None;
            }
            match part {
                // Once, for the record: the cache as what came before left it, which is how the
                // shipped program meets the first request.
                0 if self.labelled && request == 0 => {
                    return Some(Work::Command(MemoryGateCommand::Measure))
                }
                1 if self.labelled => return Some(Work::Command(MemoryGateCommand::FillCache)),
                3 if self.labelled => return Some(Work::Command(MemoryGateCommand::Measure)),
                2 => {
                    self.moment(at, Measured::Request, request + 1);
                    return Some(Work::Request {
                        session: LARGEST,
                        header: self.largest_request(at, request),
                    });
                }
                _ => self.step += 1,
            }
        }
    }

    /// Truncates the file that has two extents, then writes: so each write is still there when the
    /// moment is over, and the next moment finds a file of either kind again.
    fn largest_request(&mut self, at: Moment, request: u64) -> V2Header {
        let sequence = self.largest_sequence;
        match request {
            0 => on(V2Op::Truncate, self.largest_write(at, 0).0, sequence),
            1..=LARGEST_WRITES => {
                let (file, offset, number) = self.largest_write(at, request - 1);
                self.write(file, sequence, offset, number, V2_MAX_DATA_BYTES as u64)
            }
            4 => self.named(V2Op::CreateFile, sequence, &LONGEST_NAME),
            5 => self.rename(sequence, &LONGEST_NAME, &LONGEST_NEW_NAME),
            _ => self.named(V2Op::Remove, sequence, &LONGEST_NEW_NAME),
        }
    }

    /// Write `write` of a moment: the file, where it starts, and its content's number. The first is
    /// into the file just cut to nothing, the second over another's bytes, the third far behind them.
    fn largest_write(&self, at: Moment, write: u64) -> (Object, u64, u8) {
        let ([kept, cut], first) = match at {
            Moment::M1 => (self.largest, 1),
            Moment::M2 => ([self.largest[1], self.largest[0]], 1 + LARGEST_WRITES),
        };
        let (file, offset) =
            [(cut, STRADDLING), (kept, STRADDLING), (kept, SPARSE)][write as usize];
        (file, offset, (first + write) as u8)
    }

    fn churn_request(&mut self, batch: u64, first: u64, step: ChurnStep) -> Work {
        let reader = |reader: u64| first + BATCH_WRITERS + reader;
        let file = |writer: u64| churn_name(first + writer);
        let changed = |writer: u64| changed_name(first + writer);
        let (session, header) = match step {
            ChurnStep::Create(writer) => (
                first + writer,
                self.named(V2Op::CreateFile, 1, file(writer).as_bytes()),
            ),
            ChurnStep::Write(writer) => {
                let made = self.files[writer as usize];
                let number = churn_file(first + writer);
                let len = file_bytes(batch, writer);
                (first + writer, self.write(made, 2, 0, number, len))
            }
            ChurnStep::List(at) => {
                let (name, len) = self.cursors[at as usize];
                let header = V2Header {
                    arg: V2_LIST_MAX_RESULTS,
                    ..self.named(V2Op::List, 0, &name[..len])
                };
                (reader(at), header)
            }
            ChurnStep::Lookup(at) => {
                let name = file(read_writer(at));
                (reader(at), self.named(V2Op::Lookup, 0, name.as_bytes()))
            }
            ChurnStep::Read(at) => {
                let header = V2Header {
                    input_len: V2_MAX_DATA_BYTES as u64,
                    ..on(V2Op::ReadAt, self.files[read_writer(at) as usize], 0)
                };
                (reader(at), header)
            }
            ChurnStep::Rename(writer) => {
                let (from, to) = (file(writer), changed(writer));
                let header = self.rename(3, from.as_bytes(), to.as_bytes());
                (first + writer, header)
            }
            ChurnStep::Truncate(writer) => {
                let header = V2Header {
                    arg: file_bytes(batch, writer) / 2,
                    ..on(V2Op::Truncate, self.files[writer as usize], 3)
                };
                (first + writer, header)
            }
            ChurnStep::LinkedTemporary(writer) => {
                (first + writer, on(V2Op::CreateTemporary, FOLDER, 3))
            }
            ChurnStep::Link(writer) => {
                let header = V2Header {
                    input_len: self.input(changed(writer).as_bytes()),
                    arg: FOLDER.id,
                    ..on(V2Op::Link, self.links[writer as usize], 4)
                };
                (first + writer, header)
            }
            ChurnStep::RemoveLink(writer) => (
                first + writer,
                self.named(V2Op::Remove, 5, changed(writer).as_bytes()),
            ),
            ChurnStep::Remove(writer) => {
                let (name, sequence) = match writer % 3 {
                    0 => (changed(writer), 4),
                    1 => (file(writer), 4),
                    _ => (file(writer), 6),
                };
                let header = self.named(V2Op::Remove, sequence, name.as_bytes());
                (first + writer, header)
            }
            ChurnStep::Temporary(writer) => {
                let sequence = if writer % 3 == 2 { 7 } else { 5 };
                let header = on(V2Op::CreateTemporary, FOLDER, sequence);
                (first + writer, header)
            }
        };
        Work::Request { session, header }
    }

    // --- Answers -----------------------------------------------------------------------------

    /// Takes the answer to the pending request: `len` bytes in [`Self::io`], with `status` beside
    /// them.
    fn answered(&mut self, status: u64, len: usize) -> Checked {
        let Some(Pending { work, .. }) = self.pending.take() else {
            return Err(Fault::Completion);
        };
        if status != OBJECT_STATUS_OK {
            return Err(match work {
                Work::Command(_) => Fault::Command,
                _ => Fault::Completion,
            });
        }
        match work {
            Work::Command(command) => {
                self.figures = MemoryGateFigures::decode(&self.io[..len]).ok_or(Fault::Command)?;
                self.commanded(command)?;
            }
            Work::Request { session, header } => {
                self.quiet = false;
                let (completion, capacity) =
                    (V2Completion::decode(&self.io[..len]), V2_MAX_SLICE_BYTES);
                let completion = completion.map_err(|_| Fault::Completion)?;
                completion
                    .check(header.sequence, len as u64, capacity as u64)
                    .map_err(|_| Fault::Completion)?;
                let wanted = self.wanted(session);
                if completion.status != wanted {
                    return Err(Fault::Status {
                        got: completion.status,
                        wanted,
                    });
                }
                self.requested(session, V2_COMPLETION_BYTES..len)?;
            }
            Work::End(_) | Work::Quiet | Work::Done => return Err(Fault::Completion),
        }
        self.step += 1;
        Ok(())
    }

    /// Everything succeeds but the three requests past a table's end. The two sessions are not
    /// told that the disk is full; the session with one temporary too many is.
    fn wanted(&self, session: u64) -> V2Status {
        let last_temporary = TEMPORARY_WRITERS * TEMPORARIES_EACH;
        if session == REFUSED_WRITER || session == REFUSED_READER {
            V2Status::TooManySessions
        } else if self.stage == Stage::Temporaries && self.step == last_temporary {
            V2Status::NoSpace
        } else {
            V2Status::Ok
        }
    }

    /// The request of `session` was answered as wanted, with `output` in [`Self::io`].
    fn requested(&mut self, session: u64, output: core::ops::Range<usize>) -> Checked {
        match session {
            REFUSED_WRITER => {
                self.tables.refused_writers += 1;
                return Ok(());
            }
            REFUSED_READER => {
                self.tables.refused_readers += 1;
                return Ok(());
            }
            _ => {}
        }
        let known = &mut self.sessions[session as usize];
        let first = *known == Session::Unused;
        *known = Session::Live;
        match self.stage {
            Stage::Listing(at) => return self.page_listed(at, output, first),
            Stage::Writers => self.tables.writers += u64::from(first),
            Stage::Readers => self.tables.readers += u64::from(first),
            Stage::Temporaries if self.wanted(session) == V2Status::NoSpace => {
                self.tables.refused_temporaries += 1;
            }
            Stage::Temporaries => {
                self.record(output, TEMPORARY, 0)?;
                self.tables.temporaries += 1;
            }
            Stage::Prepare => self.largest_sequence += 1,
            Stage::Largest(_) => {
                self.largest_sequence += 1;
                match self.step / 4 {
                    4 => drop(self.record(output, &LONGEST_NAME, 0)?),
                    5 => drop(self.record(output, &LONGEST_NEW_NAME, 0)?),
                    _ => {}
                }
            }
            Stage::ReadBack(at) => {
                let (_, _, number) = self.largest_write(at, self.step);
                self.bytes(output, number, V2_MAX_DATA_BYTES as u64)?;
            }
            Stage::Churn(batch) => return self.churned(batch, output),
            _ => return Err(Fault::Completion),
        }
        Ok(())
    }

    /// The object of an answer that is one record: of a file `name`, `size` bytes long.
    fn record(&self, output: core::ops::Range<usize>, name: &[u8], size: u64) -> Checked<Object> {
        let output = &self.io[output];
        match V2Record::decode(output) {
            Some((record, len))
                if len == output.len()
                    && (record.kind, record.name) == (FolderEntryKind::File, name)
                    && record.size == size =>
            {
                Ok(Object {
                    id: record.id,
                    epoch: record.epoch,
                })
            }
            _ => Err(Fault::Output),
        }
    }

    /// An answer that is the first `len` bytes of content `number`.
    fn bytes(&self, output: core::ops::Range<usize>, number: u8, len: u64) -> Checked {
        let read = &self.io[output];
        let right = read.len() as u64 == len
            && (0..)
                .zip(read)
                .all(|(offset, byte)| *byte == slate_byte(number, offset));
        if right {
            Ok(())
        } else {
            Err(Fault::Output)
        }
    }

    /// The names of a page after `after`, in order, given to `each`.
    fn names(
        &self,
        output: core::ops::Range<usize>,
        after: &[u8],
        mut each: impl FnMut(u64, &V2Record<'_>),
    ) -> Checked<u64> {
        let mut records = &self.io[output];
        let (mut before, mut count) = (after, 0);
        while !records.is_empty() {
            let (record, len) = V2Record::decode(records).ok_or(Fault::Output)?;
            if record.name <= before {
                return Err(Fault::Output);
            }
            each(count, &record);
            (before, records) = (record.name, &records[len..]);
            count += 1;
        }
        Ok(count)
    }

    fn page_listed(
        &mut self,
        at: ListedAt,
        output: core::ops::Range<usize>,
        first: bool,
    ) -> Checked {
        self.tables.readers += u64::from(first);
        if output.is_empty() {
            self.listed_all = true;
            if self.listed != LISTED_NAMES {
                return Err(Fault::Names(self.listed));
            }
            return match self.first_hash.replace(self.listing_hash) {
                Some(first) if first != self.listing_hash => Err(Fault::Changed),
                _ => Ok(()),
            };
        }
        let before = self.last;
        let mut last = (self.last, self.last_len);
        let (mut largest, mut truncated) = (self.largest, self.truncated);
        let mut cursors = self.cursors;
        let listed = self.listed;
        let mut hash = self.listing_hash;
        let mut long = false;
        let count = self.names(output, &before[..self.last_len], |n, record| {
            let place = listed + n;
            let Some(kept) = last.0.get_mut(..record.name.len()) else {
                long = true;
                return;
            };
            kept.copy_from_slice(record.name);
            last.1 = record.name.len();
            // No name holds a zero byte, so it ends one.
            hash = hashed(hash, record.name);
            hash = hashed(hash, &[0]);
            hash = hashed(hash, &record.id.to_le_bytes());
            if at != ListedAt::Start {
                return;
            }
            let object = Object {
                id: record.id,
                epoch: record.epoch,
            };
            if let Some(file) = LARGEST_AT.iter().position(|at| *at == place) {
                largest[file] = object;
            }
            if place == TRUNCATED_AT {
                truncated = object;
            }
            if place % CURSOR_STRIDE == 0 && place / CURSOR_STRIDE < BATCH_READERS {
                cursors[(place / CURSOR_STRIDE) as usize] = last;
            }
        })?;
        if long {
            return Err(Fault::Output);
        }
        (self.last, self.last_len) = last;
        (self.largest, self.truncated, self.cursors) = (largest, truncated, cursors);
        self.listing_hash = hash;
        self.listed += count;
        Ok(())
    }

    fn churned(&mut self, batch: u64, output: core::ops::Range<usize>) -> Checked {
        let Some(step) = churn_step(self.step) else {
            return Err(Fault::Completion);
        };
        let first = CHURN + batch * BATCH_SESSIONS;
        let done = &mut self.operations;
        match step {
            ChurnStep::Create(writer) => {
                done.creates += 1;
                let name = churn_name(first + writer);
                self.files[writer as usize] = self.record(output, name.as_bytes(), 0)?;
            }
            ChurnStep::Write(_) => done.writes += 1,
            ChurnStep::List(at) => {
                done.lists += 1;
                let (after, len) = self.cursors[at as usize];
                match self.names(output, &after[..len], |_, _| {})? {
                    V2_LIST_MAX_RESULTS => {}
                    names => return Err(Fault::Names(names)),
                }
            }
            ChurnStep::Lookup(at) => {
                done.lookups += 1;
                let writer = read_writer(at);
                let name = churn_name(first + writer);
                let found = self.record(output, name.as_bytes(), file_bytes(batch, writer))?;
                if found != self.files[writer as usize] {
                    return Err(Fault::Output);
                }
            }
            ChurnStep::Read(at) => {
                done.reads += 1;
                let writer = read_writer(at);
                let number = churn_file(first + writer);
                self.bytes(output, number, file_bytes(batch, writer))?;
            }
            ChurnStep::Rename(writer) => {
                done.renames += 1;
                let name = changed_name(first + writer);
                let size = file_bytes(batch, writer);
                if self.record(output, name.as_bytes(), size)? != self.files[writer as usize] {
                    return Err(Fault::Output);
                }
            }
            ChurnStep::Truncate(_) => done.truncates += 1,
            ChurnStep::LinkedTemporary(writer) => {
                done.temporaries += 1;
                self.links[writer as usize] = self.record(output, TEMPORARY, 0)?;
            }
            ChurnStep::Link(writer) => {
                done.links += 1;
                // It is the temporary, under a name now.
                let name = changed_name(first + writer);
                let linked = self.record(output, name.as_bytes(), 0)?;
                if linked != self.links[writer as usize] {
                    return Err(Fault::Output);
                }
            }
            ChurnStep::RemoveLink(_) | ChurnStep::Remove(_) => done.removes += 1,
            ChurnStep::Temporary(_) => {
                done.temporaries += 1;
                self.record(output, TEMPORARY, 0)?;
            }
        }
        Ok(())
    }

    // --- The labelled program ------------------------------------------------------------------

    /// The private operation's answer is in [`Self::figures`].
    fn commanded(&mut self, command: MemoryGateCommand) -> Checked {
        let figures = self.figures;
        // The longest name is there from its create to its removal, the fifth request and the last.
        let own = matches!(self.stage, Stage::Largest(_)) && self.step / 4 >= 5;
        if command == MemoryGateCommand::FillCache
            && figures.listed != LISTED_NAMES + u64::from(own)
        {
            return Err(Fault::Names(figures.listed));
        }
        if command == MemoryGateCommand::FillCache {
            self.full_cache = figures.cached;
        }
        match self.stage {
            Stage::Largest(at) if self.step % 4 == 3 => say(Call {
                at,
                number: self.step / 4 + 1,
                requested: figures.high_requested,
                pages: figures.high_pages,
                payload: figures.high_payload,
                working: figures.high_working,
            }),
            Stage::Groups if command == MemoryGateCommand::Group => {
                let groups = &mut self.groups;
                groups.run += 1;
                groups.requested = groups.requested.max(figures.high_requested);
                groups.pages = groups.pages.max(figures.high_pages);
                groups.payload = groups.payload.max(figures.high_payload);
                groups.working = groups.working.max(figures.high_working);
                groups.reached = figures.budgets_reached == 1;
                groups.joint = figures.group_extra;
            }
            Stage::Reading(batch) => {
                let reading = self.reading((batch + 1) * BATCH_SESSIONS);
                match command {
                    MemoryGateCommand::FillCache => say(reading),
                    MemoryGateCommand::Leak => say(planted(reading)),
                    _ => {}
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn reading(&self, sessions: u64) -> Reading {
        let figures = &self.figures;
        Reading {
            sessions,
            requested: figures.requested,
            pages: figures.pages,
            payload: figures.payload,
            working: figures.working,
            writers: figures.writers,
            readers: figures.readers,
            queued: figures.queued_ends,
            unacknowledged: self.waiting(),
            housekeeping: figures.housekeeping_pending != 0,
            quiet: self.quiet,
        }
    }

    /// Says what the next measured request or group meets.
    fn moment(&self, at: Moment, before: Measured, number: u64) {
        let live = |sessions: core::ops::Range<u64>| {
            let sessions = &self.sessions[sessions.start as usize..sessions.end as usize];
            sessions.iter().filter(|s| **s == Session::Live).count() as u64
        };
        say(MomentState {
            at,
            before,
            number,
            writers: live(LARGEST..CHURN),
            readers: live(LISTER..LARGEST),
            waiting: self.waiting(),
            // As the command just before this said, which is the last thing the service did.
            table_writers: self.labelled.then_some(self.figures.writers),
            table_readers: self.labelled.then_some(self.figures.readers),
            retiring: self.labelled.then_some(self.figures.retiring_sessions),
            queued: self.labelled.then_some(self.figures.queued_ends),
            cache: self.labelled.then_some(self.figures.cached),
        });
    }

    // --- Session ends ----------------------------------------------------------------------------

    /// The end of `session` was handed out.
    fn ended(&mut self, session: u64) {
        self.quiet = false;
        self.sessions[session as usize] = Session::Ended;
        self.ends.handed += 1;
        self.step += 1;
    }

    fn acknowledged(&mut self, session: u64) -> Checked {
        let known = usize::try_from(session)
            .ok()
            .and_then(|session| self.sessions.get_mut(session));
        match known {
            Some(known) if *known == Session::Ended => {
                *known = Session::Acknowledged;
                self.ends.acknowledged += 1;
                return Ok(());
            }
            Some(Session::Acknowledged) => self.ends.twice += 1,
            _ => self.ends.unknown += 1,
        }
        Err(Fault::Acknowledged(session))
    }

    // --- Frames ------------------------------------------------------------------------------------

    /// The kernel's frame for `work`, a request or a command, numbered `number`.
    fn frame(&self, number: u64, work: Work) -> ObjectServiceRequest {
        match work {
            Work::Request { session, header } => {
                let len = header.copy_in_len();
                let object = header.object_id;
                let mut frame =
                    ObjectServiceRequest::new(number, OBJECT_OP_V2_REQUEST, object, len);
                let attestation = V2Attestation {
                    // Each session is a program of its own.
                    holder: session,
                    session,
                    capability: STORAGE_PROBE_FOLDER_ID,
                    rights: 0,
                    capacity: V2_MAX_SLICE_BYTES as u64,
                };
                frame.flags = OBJECT_REQUEST_V2;
                frame.payload[..V2_HEADER_BYTES].copy_from_slice(&header.encode());
                frame.payload[V2_HEADER_BYTES..V2_FRAME_PAYLOAD_BYTES]
                    .copy_from_slice(&attestation.encode());
                frame
            }
            Work::Command(command) => {
                let mut frame =
                    ObjectServiceRequest::new(number, MEMORY_GATE_OP, command as u64, 0);
                if command == MemoryGateCommand::Group {
                    // Each group's session has made one request.
                    frame.offset = 2;
                    frame.epoch = LOADED_FILES;
                    for (bytes, session) in frame.payload.chunks_exact_mut(8).zip(GROUP..ENDED) {
                        bytes.copy_from_slice(&session.to_le_bytes());
                    }
                }
                frame
            }
            Work::End(_) | Work::Quiet | Work::Done => ObjectServiceRequest::new(number, 0, 0, 0),
        }
    }
}

/// FNV-1a: `hash` with `bytes` after what it holds.
fn hashed(hash: u64, bytes: &[u8]) -> u64 {
    bytes.iter().fold(hash, |hash, byte| {
        (hash ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

/// A request on `object` with nothing in its other fields.
const fn on(op: V2Op, object: Object, sequence: u64) -> V2Header {
    V2Header {
        object_id: object.id,
        epoch: object.epoch,
        sequence,
        ..V2Header::new(op)
    }
}

fn planted(reading: Reading) -> Planted {
    Planted {
        sessions: reading.sessions,
        requested: reading.requested,
        pages: reading.pages,
        payload: reading.payload,
        working: reading.working,
        writers: reading.writers,
        readers: reading.readers,
        queued: reading.queued,
        unacknowledged: reading.unacknowledged,
        housekeeping: reading.housekeeping,
        quiet: reading.quiet,
    }
}

pub(crate) fn say(line: impl Into<GateLine>) {
    kernel_log_fmt(format_args!("{}\n", line.into()));
}

// --- The service's calls ----------------------------------------------------------------------------

struct Gate {
    script: Option<GateScript>,
    /// The service has asked for work once, so the kernel has fixed the mode it asks in.
    started: bool,
    feeder: Feeder,
}

static GATE: GlobalCell<Gate> = GlobalCell::new(Gate {
    script: None,
    started: false,
    feeder: Feeder::new(),
});

/// As the lane's state: used with interrupts masked, in a syscall or the idle thread, and no borrow
/// is held across a call that can come back here.
fn gate() -> &'static mut Gate {
    unsafe { &mut *GATE.get() }
}

/// The feeder while it feeds the service.
fn feeding() -> Option<&'static mut Feeder> {
    let gate = gate();
    let feeds = gate.started && matches!(gate.script, Some(GateScript::Feeder { .. }));
    feeds.then_some(&mut gate.feeder)
}

fn fail(what: core::fmt::Arguments<'_>) -> ! {
    kernel_log_fmt(format_args!("{GATE_FAILED}{what}\n"));
    end_boot(false)
}

fn fault(feeder: &Feeder, pending: Option<Pending>, fault: Fault) -> ! {
    let (stage, step) = (feeder.stage, feeder.step);
    fail(format_args!(
        "{fault:?} at {stage:?} step {step} after {pending:?}"
    ))
}

/// Which script QEMU's [`GATE_SCRIPT_FILE`] names. Without that file the kernel runs the lane's roles.
pub(crate) fn read_script() {
    let mut text = [0; 32];
    let Some(len) = read_self_test_file(GATE_SCRIPT_FILE.as_bytes(), &mut text) else {
        return;
    };
    let script = GateScript::parse(&text[..len])
        .unwrap_or_else(|| fatal_kernel_error("[GATE] no such script"));
    let gate = gate();
    gate.script = Some(script);
    let program = if LABELLED {
        Program::Labelled
    } else {
        Program::Shipped
    };
    if let GateScript::Feeder { sessions } = script {
        gate.feeder.churn = sessions;
        say(Run {
            program,
            script: Script::Feeder,
            sessions,
        });
    }
}

/// Whether a script of the gate runs in place of the lane's roles.
pub(crate) fn has_script() -> bool {
    gate().script.is_some()
}

/// The idle thread is about to halt. `blocked`: the service waits in `SERVICE_NEXT`; `quiet`: with
/// no deadline. Whether the script is done.
pub(crate) fn on_idle(blocked: bool, quiet: bool) -> bool {
    if gate().script == Some(GateScript::Programs) {
        return slatefs_programs::on_idle(quiet);
    }
    if !gate().started {
        // Its first call went to the real queue and fixed the mode.
        if blocked {
            gate().started = true;
            wake_object_service();
        }
        return false;
    }
    let feeder = &mut gate().feeder;
    match feeder.stage {
        Stage::Settle(after) if quiet => {
            if let Err(wrong) = feeder.settled(after) {
                fault(feeder, None, wrong);
            }
            wake_object_service();
            false
        }
        Stage::Done => true,
        _ => false,
    }
}

/// `SERVICE_NEXT` of the instance `service`: hands out what comes next and answers the call. `false`
/// if there is nothing: the real queue then answers it.
pub(crate) fn service_next(service: u64, frame: &mut SyscallContext) -> bool {
    core::hint::black_box(SLATE_FEEDER_MARKER);
    let Some(feeder) = feeding() else {
        return false;
    };
    if feeder.pending.is_some() {
        fail(format_args!(
            "more was asked for before {:?} was answered",
            feeder.pending
        ));
    }
    let before = feeder.stage;
    let work = feeder.next();
    log_stage(before, feeder.stage);
    let handed = match work {
        Work::Quiet | Work::Done => return false,
        Work::End(session) => {
            if !ServiceNextArgs::decode(frame.r9).is_some_and(|args| args.takes_session_ends) {
                fail(format_args!("the service does not take session ends"));
            }
            let end = SessionEnd {
                holder: session,
                session,
            };
            let written = copy_to_user(frame.rdx, &encode_session_end(end));
            feeder.ended(session);
            written.map(|()| OBJECT_SERVICE_NEXT_GOT_SESSION_END)
        }
        Work::Request { .. } | Work::Command(_) => {
            let number = FIRST_REQUEST + feeder.requests;
            feeder.requests += 1;
            feeder.pending = Some(Pending { number, work });
            let request = feeder.frame(number, work);
            let input = &feeder.io[..request.len as usize];
            if request.len > frame.r8 {
                fail(format_args!("a staging area of {} bytes", frame.r8));
            }
            let staged = if input.is_empty() {
                Ok(())
            } else {
                copy_to_user(frame.r10, input)
            };
            staged
                .and_then(|()| copy_to_user(frame.rdx, &request.encode()))
                .map(|()| 1)
        }
    };
    match handed {
        Ok(rax) => frame.rax = rax,
        Err(why) => fail(format_args!("the service's buffers: {why}")),
    }
    on_service_next(service, frame.rax);
    true
}

/// `SERVICE_COMPLETE`: takes the answer to the feeder's request, and answers the call. `false` for
/// the answer to a real one.
pub(crate) fn service_complete(frame: &mut SyscallContext) -> bool {
    if gate().script == Some(GateScript::Programs) {
        slatefs_programs::on_service_complete(frame);
    }
    let Some(feeder) = feeding() else {
        return false;
    };
    let pending = feeder.pending;
    if pending.map(|pending| pending.number) != Some(frame.rdx) {
        fail(format_args!(
            "an answer to {:#x}, which the service does not have",
            frame.rdx
        ));
    }
    let len = match usize::try_from(frame.r9) {
        Ok(len) if len <= feeder.io.len() => len,
        _ => fail(format_args!("an answer of {} bytes", frame.r9)),
    };
    if len > 0 && copy_from_user(&mut feeder.io[..len], frame.r8).is_err() {
        fail(format_args!("an answer that cannot be read"));
    }
    if let Err(wrong) = feeder.answered(frame.r10, len) {
        fault(feeder, pending, wrong);
    }
    if let Some(Pending {
        work: Work::Command(command),
        ..
    }) = pending
    {
        let figures = &feeder.figures;
        kernel_log_fmt(format_args!(
            "[SLATE] gate figures {command:?} live={} high-water={} requested={} pages={} payload={} \
             working={} cached={} retiring={} queued={} group={}+{} generations={} first={}\n",
            figures.live_bytes,
            figures.high_water,
            figures.requested,
            figures.pages,
            figures.payload,
            figures.working,
            figures.cached,
            figures.retiring_sessions,
            figures.queued_ends,
            figures.group,
            figures.group_extra,
            figures.group_generations,
            figures.group_first,
        ));
    }
    frame.rax = 0;
    true
}

/// `SESSION_END_DONE` of `session`: `false` while the real sessions are the service's.
pub(crate) fn session_end_done(session: u64) -> bool {
    let Some(feeder) = feeding() else {
        return false;
    };
    if let Err(wrong) = feeder.acknowledged(session) {
        fault(feeder, None, wrong);
    }
    true
}

/// The feeder's session ends; `None` if the real ones count.
pub(crate) fn ends() -> Option<Ends> {
    feeding().map(|feeder| feeder.ends)
}

/// When the script came to each part of it: the churn's batches are left to its own lines.
fn log_stage(before: Stage, now: Stage) {
    let batch = |stage| matches!(stage, Stage::Churn(1..) | Stage::Settle(Settled::Batch(_)));
    if before != now && !batch(now) {
        let ms = monotonic_ns() / 1_000_000;
        kernel_log_fmt(format_args!("[SLATE] gate at {now:?} ms={ms}\n"));
    }
}

#[cfg(test)]
mod tests;
