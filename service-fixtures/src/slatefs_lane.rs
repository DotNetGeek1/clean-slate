//! #550 (P8): what the native storage probe, the SlateFS lanes' test kernel and their host side
//! share: the probe's roles, the calls it reports and asks through, the lines the kernel prints,
//! the names and sizes on the disk, and the marker texts of the kernel's test-only code.
//!
//! # The probe
//!
//! The image is the storage probe's (`clean-slate-storage-probe-userspace`). A launcher that
//! writes [`SlateProbeBootstrap`] with a [`SlateRole`] gets that role; the v4 lane's launcher writes
//! the shorter [`StorageProbeBootstrap`], the page's rest is zero, and role 0 is the v4 probe as it
//! was. A role's only authority is `READ | WRITE | DIRECTORY` on the folder
//! `STORAGE_PROBE_FOLDER_ID`; the directory fields are 0. One process runs one role once, as one
//! session with one write counter.
//!
//! A submit the kernel answers `EAGAIN` is made again after [`SLATE_RETRY_NS`], for
//! [`SLATE_RETRY_LIMIT_NS`] at most. After that the role fails with `EAGAIN`: a program must never
//! be told to try again for good.
//!
//! # How a role reports
//!
//! Every report is `SYSCALL_NR_CAP_GRANT` with `rdi` = [`SLATE_SUBOP_LANE_CHECK`], `rsi` = a check
//! number and `rdx` = its argument. The kernel decodes the two with [`SlateCall::decode`] (`None`:
//! answer `EINVAL`), prints a [`SlateReport`] through [`SlateLine`] and answers 0. So each line's
//! text is in this file only, and the host builds the line it expects the same way.
//!
//! - **One verdict a role, its last call:** [`SlateReport::Passed`] or [`SlateReport::Failed`]. The
//!   process then exits, with code 0 after a pass and 1 after a failure. A role that ends without a
//!   verdict (a fault, a kill) has failed, and the kernel must say so itself.
//! - A step is reported as it starts, so the last one tells where a role hangs.
//! - Figures ([`SlateFigure`]) are printed for the record. No role judges a time but `faults`.
//!
//! **The boot's verdict is the kernel's, not a role's:** once its script is done and its own checks
//! hold it prints [`SLATE_BOOT_PASS`], else [`SLATE_BOOT_FAIL`], and ends QEMU through the
//! debug-exit device. The host takes a transcript with neither for "incomplete, no verdict". A
//! failed role's line begins with `[SLATE] FAIL` too, which xtask's runner takes for a failure.
//!
//! # What a role asks
//!
//! A [`SlateAsk`] is the same call, and the role goes on once it is answered. The kernel must not
//! block in it, but for [`SlateAsk::Release`], [`SlateAsk::StreamRuns`], [`SlateAsk::HoldersReady`]
//! and [`SlateAsk::EndWave`], where it may keep the caller for less than [`SLATE_ASK_LIMIT_NS`]. It
//! answers:
//!
//! - `EAGAIN` while what was asked is not done yet: the role sleeps [`SLATE_ASK_PAUSE_NS`] and asks again
//!   with the same argument, for [`SLATE_ASK_LIMIT_NS`] at most. So the kernel starts the work at
//!   the first call and must know the later ones for the same request.
//! - a value under the status range once it is done. It is 0 unless the ask says otherwise.
//! - any other status when its own check failed, after printing what it found. The role then fails
//!   with that status.
//!
//! **"Quiet"** ([`SlateAsk::Quiet`]) means that the storage service is blocked in `SERVICE_NEXT`
//! with no deadline: no request, session end or housekeeping is left. A role asks for it before
//! everything that is compared or counted.
//!
//! # The cases
//!
//! "Fresh" is a disk straight from `format_probe_disk`. Each row's roles run one after another,
//! each after the last one's process is gone, unless it says otherwise.
//!
//! | Case | Roles, in order | What the kernel or the host does besides answering |
//! | --- | --- | --- |
//! | Q2, Q1, Q11 | `scope` on a fresh disk, then `basic`, then `v1` | One boot. `scope` and `v1` leave no name behind |
//! | Q4 | `restart` on a fresh disk | At [`SlateAsk::HoldWrite`] arms the hold. When it is reached: `Restart` and `Start` through the lifecycle controller, while the role waits for its answer |
//! | Q4b | `changed-disk` on a fresh disk | Does all of [`SlateAsk::ChangeDisk`] |
//! | Q5 | `reread`, in a new QEMU on Q1's disk | The host compares the epochs of the two boots |
//! | Q8b | `refused` on each refused disk | The host compares the disk's hash |
//! | Q8c | `damage` on a fresh disk, then [`SLATE_CLOSED_PROGRAMS`] times `one-request` | Arms the damage at [`SlateAsk::DamageAlias`] |
//! | Q9c | `list-all`, then `session`, as many at once as the tables allow, and again until at least [`SLATE_SESSIONS_MIN`] have passed, then `list-all` | Answers [`SlateAsk::Release`] once no more can be started |
//! | Q10 | `leave-temporary`, named once; the kernel runs it again for each round | Fails block write N of the clean-up after each exit, N from 1 until a clean-up makes fewer, then of one more clean-up the first write of two tries. Prints [`SLATE_CLEANUP_LINE`] a round: N, the acknowledgements and the real waits are the kernel's to count, as the role's process is gone |
//! | Q13 | `faults` on a fresh disk | Fails the writes it is asked to, and checks the sum at [`SlateAsk::LimitHeld`] |
//! | Q3 | `stream`, `peer` and `compute` at once, on a fresh disk | Ends the stream after [`SLATE_STREAM_WRITES`] writes. Prints [`SLATE_PROGRESS_LINE`] |
//! | Q7, in Q3's boot | `stream` and `peer`; beside them `holder`, one started after another, [`SLATE_ENDING_PROGRAMS`] in [`SLATE_ENDING_ROUNDS`] rounds | Releases a round's holders together and lets the peer overwrite. The next round starts once every end is acknowledged, the processes are gone and the peer has had one write of this round answered `Ok`. Ends the stream after the last round. Prints [`SLATE_MANY_ENDS_LINE`] |
//! | Q6 | `fill` on the nearly full disk; beside it `holder`, one started after another, [`SLATE_WAVE_PROGRAMS`] for each of [`SLATE_WAVES`] waves | Releases a wave's holders at [`SlateAsk::EndWave`]; in the last wave block reads fail for a time. Prints [`SLATE_FULL_DISK_LINE`] a wave |
//!
//! Q3, Q7 and Q6 are the load scripts of [`SLATE_SCRIPTS_FILE`]: the roles file names no role, and
//! the kernel starts the programs itself. It prints the figures and the host judges them.
//!
//! Q8a and Q12 run no role: the service exits before it serves, and the system image has its own
//! programs.

use core::fmt;

use clean_slate_native_abi::status::Status;
use clean_slate_native_abi::storage_v2::V2Status;

use crate::storage_probe::{probe_byte, StorageProbeBootstrap, STORAGE_PROBE_SUBOP_LANE_CHECK};

/// The harness sub-operation every call here is made with: the storage probe's.
pub const SLATE_SUBOP_LANE_CHECK: u64 = STORAGE_PROBE_SUBOP_LANE_CHECK;

/// The bootstrap page of a role: the v4 probe's fields, then the role's [`SlateRole::code`].
/// `probe.directory_handle` and `probe.directory_id` are 0. At
/// `storage_probe::STORAGE_PROBE_BOOTSTRAP_ADDRESS`, as the v4 probe's.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlateProbeBootstrap {
    pub probe: StorageProbeBootstrap,
    pub role: u64,
}

const _: () = assert!(core::mem::size_of::<SlateProbeBootstrap>() == 48);
const _: () = assert!(core::mem::offset_of!(SlateProbeBootstrap, role) == 40);

/// An enum of the protocol: each variant's number and the word the lines print for it.
macro_rules! codes {
    (
        $(#[$doc:meta])*
        $name:ident { $($(#[$variant_doc:meta])* $variant:ident = $code:literal, $text:literal;)* }
    ) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[repr(u64)]
        pub enum $name {
            $($(#[$variant_doc])* $variant = $code,)*
        }

        impl $name {
            pub const ALL: &'static [Self] = &[$(Self::$variant),*];

            pub const fn code(self) -> u64 {
                self as u64
            }

            pub const fn from_code(code: u64) -> Option<Self> {
                match code {
                    $($code => Some(Self::$variant),)*
                    _ => None,
                }
            }

            pub const fn name(self) -> &'static str {
                match self {
                    $(Self::$variant => $text,)*
                }
            }
        }
    };
}

codes! {
    /// What one probe process does. Every role expects a served SlateFS volume, unless it says
    /// otherwise. "Quiet" and the other asks are in the module documentation.
    SlateRole {
        /// Q1. Makes the tree [`SLATE_BASIC_FOLDER`] with every operation once at least, checking
        /// each status and byte, and leaves it for [`Self::Reread`]. Prints the write and read time
        /// of [`SLATE_LARGE_BYTES`].
        Basic = 1, "basic";
        /// Q2. No object outside the folder can be told from one that does not exist, also by its
        /// true ID and epoch; and every other fixed ID is `EACCES`, as an object and as the folder
        /// a rename or a link goes to, with no request handed to the service. Its disk must be fresh:
        /// an object of the probe's own that was removed is `Stale`, which this would take for one
        /// outside the folder.
        Scope = 2, "scope";
        /// Q4. Creates files with the service held and restarted. First after the last block write
        /// of a create, so that the boot's first instance leaves a durable one to a resumed one;
        /// then after block write 1, 2 and so on, until a create finishes first. Each file exists
        /// once and its identical re-send gets the recorded outcome. Of the later creates at least
        /// one must have been durable at the restart, and at least one not.
        Restart = 3, "restart";
        /// Q4b. Serves, then the disk reads as blank after a restart: `Corrupt` to every request.
        ChangedDisk = 4, "changed-disk";
        /// Q5. Reads the tree of [`Self::Basic`] back: every name, length and byte.
        Reread = 5, "reread";
        /// Q8b, on a volume that was refused at the start: `Corrupt` to every request.
        Refused = 6, "refused";
        /// Q8c. Loads the volume and works on after an alias record is damaged, until `Corrupt`
        /// is answered, and only that from then on.
        Damage = 7, "damage";
        /// Q8c, on the volume [`Self::Damage`] left closed: its one request is `Corrupt`.
        OneRequest = 8, "one-request";
        /// Q10. Leaves a temporary with [`SLATE_LEFT_BYTES`] behind and exits.
        LeaveTemporary = 9, "leave-temporary";
        /// Q11. Of six v1 requests the three reads say what v2 says, and the three changes are
        /// `EIO` and change nothing; a v2 read then works.
        V1 = 10, "v1";
        /// Q13. Writes whose first block write fails, until the kernel has dropped
        /// [`SLATE_REPORTS_DROPPED`] reports; then one more whose report must be printed. Each is
        /// settled by its re-send.
        Faults = 11, "faults";
        /// Q9c. An ordinary program: writes, reads, leaves a temporary, and stays until released.
        Session = 12, "session";
        /// Q9c. Lists the probe's folder to its end and says how many names it holds.
        ListAll = 13, "list-all";
        // 14, the letter `n`, and 0x2B below stay free: tests take them for no role and no ask.
        /// Q3 and Q7. Creates a file of [`SLATE_STREAM_BYTES`] and writes it
        /// [`SLATE_REQUEST_BYTES`] at a time, from the start again after its end. Asks
        /// [`SlateAsk::StreamNext`] after each write.
        Stream = 15, "stream";
        /// Q3 and Q7. Asks [`SlateAsk::StreamRuns`] before each turn: creates a small file and reads
        /// from it, or writes [`SLATE_PEER_BYTES`] over its own file, until the stream is over.
        Peer = 16, "peer";
        /// Q3. Arithmetic in short units, with no storage request. Asks [`SlateAsk::StreamRuns`]
        /// after each unit until the stream is over.
        Compute = 17, "compute";
        /// Q7 and Q6. Makes [`SLATE_HOLDER_TEMPORARIES`] temporaries of [`SLATE_HOLDER_BYTES`],
        /// gives its buffers back, and stays until [`SlateAsk::Release`] is answered.
        Holder = 18, "holder";
        /// Q6, on the nearly full disk. An append to [`SLATE_FILLER_FILE`] finds no space; the spare
        /// files can be deleted; then [`SlateAsk::HoldersReady`]. For each wave it writes
        /// [`SLATE_FILL_FILE`] until there is no space and asks [`SlateAsk::EndWave`]. At the end it
        /// deletes that file, and after [`SlateAsk::Quiet`] a new file can be written and read back.
        Fill = 19, "fill";
    }
}

codes! {
    /// A step of a role, reported as it starts and named by its failure.
    SlateStep {
        /// Buffers and the clock.
        Setup = 1, "setup";
        CreateFolder = 2, "create folder";
        CreateFile = 3, "create file";
        Write = 4, "write";
        ReadBack = 5, "read back";
        LongName = 6, "255-byte name";
        List = 7, "list";
        Rename = 8, "rename";
        Move = 9, "move";
        /// A write, then a truncate of the same file, shorter and longer.
        Truncate = 10, "write then truncate";
        Temporary = 11, "temporary";
        Link = 12, "link";
        /// Requests the service refuses, each with its status.
        Refusals = 13, "refusals";
        Remove = 14, "remove";
        Commit = 15, "commit";
        /// The whole tree of [`SlateRole::Basic`].
        Tree = 16, "tree";
        /// IDs from 2^63 up. A failure's value is the object's epoch, its ID less 2^63.
        ForeignIds = 17, "foreign object ids";
        /// The probe folder's own root was among the IDs tried once, so the range covers what the
        /// disk was formatted with. A failure's value is how often it was.
        OwnRoot = 18, "own root seen";
        /// A failure's value is the index in [`slate_other_fixed_ids`].
        OtherFixedIds = 19, "other fixed ids";
        Quiet = 20, "quiet";
        /// [`SlateAsk::WindowOpen`] and [`SlateAsk::WindowClose`].
        Window = 21, "counted requests";
        Hold = 22, "hold";
        HeldCreate = 23, "held create";
        ResentCreate = 24, "re-sent create";
        FoundOnce = 25, "found once";
        /// A failure's value is 1 if no create was durable at the restart, 2 if none was redone,
        /// 3 if none finished before the hold, 4 if the first instance was never held or its create
        /// was not durable.
        BothOutcomes = 26, "durable and redone";
        ChangeDisk = 27, "change disk";
        /// Every request is `Corrupt` with nothing returned.
        Corrupt = 28, "corrupt";
        DamageAlias = 29, "damage alias";
        /// A failure's value is the writes made without the volume closing.
        VolumeClosed = 30, "volume closed";
        /// A v1 request. A failure's value is its number, from 1, if it was a read answered
        /// wrongly or a change that succeeded.
        V1Requests = 31, "v1 requests";
        /// The volume's generation and the file are as before the v1 requests.
        V1Unchanged = 32, "v1 changed nothing";
        TokenWait = 33, "wait for report tokens";
        /// The first answer to a write whose block write fails.
        FailedWrite = 34, "failed write";
        ResentWrite = 35, "re-sent write";
        /// A failure's value is the failed writes made.
        ReportsDropped = 36, "reports dropped";
        /// One failed write takes a second or more on average, so reports cannot come faster than
        /// their tokens. The value is that average in microseconds. The case cannot be judged on
        /// this machine: stop and report it.
        TooSlow = 37, "failures too slow to judge";
        LimitHeld = 38, "report limit";
        Release = 39, "release";
        /// A link and a move over a file with a named revision (#551): refused at another one.
        Replace = 40, "replace";
    }
}

codes! {
    /// A number a role prints: a time or a count, which no verdict rests on.
    SlateFigure {
        /// Microseconds to write [`SLATE_LARGE_BYTES`], [`SLATE_REQUEST_BYTES`] a request.
        WriteMicros = 1, "write-us";
        /// Microseconds to read them back and compare them.
        ReadMicros = 2, "read-us";
        /// Restarts of [`SlateRole::Restart`].
        Restarts = 3, "restarts";
        /// Of those, creates that were durable already.
        DurableAtRestart = 4, "durable-at-restart";
        /// Object IDs tried by [`SlateRole::Scope`].
        ForeignIds = 5, "foreign-ids";
        /// Writes of [`SlateRole::Faults`] whose block write failed.
        FailedWrites = 6, "failed-writes";
        /// Microseconds of one of them on average, its re-send included.
        FailureMicros = 7, "failure-us";
        /// Writes [`SlateRole::Damage`] made after the damage before the volume closed.
        WritesToClose = 8, "writes-to-close";
        /// Submits answered `EAGAIN`, and tries that found no free shared buffer.
        BusyRetries = 9, "busy-retries";
        /// The names [`SlateRole::ListAll`] listed.
        Names = 10, "names";
    }
}

codes! {
    /// What a role asks of the test kernel (module documentation). "The next request" is the next
    /// one the service is handed after the ask is answered; only this process has one then.
    SlateAsk {
        /// Answered once the service is quiet. No argument (0), as below unless said.
        Quiet = 0x20, "quiet";
        /// Notes how many requests the service has been handed and how many block writes there were.
        WindowOpen = 0x21, "window-open";
        /// The argument is the requests that must have been handed over since
        /// [`Self::WindowOpen`], and no block write must have been made. The kernel prints both
        /// numbers, and answers `EIO` if one is wrong.
        WindowClose = 0x22, "window-close";
        /// Holds the service after block write N of the next request (N, from 1, is the argument)
        /// and restarts it: the same request is then handed to the new instance. If the request
        /// completes with fewer block writes, nothing is held.
        HoldWrite = 0x23, "hold-write";
        /// Disarms the hold and says what became of it: [`SLATE_HOLD_NOT_REACHED`],
        /// [`SLATE_HOLD_DURABLE`] or [`SLATE_HOLD_REDONE`]. The kernel prints how many block
        /// writes the new instance made from when it was handed the request to its completion.
        HoldResult = 0x24, "hold-result";
        /// Stops the service, makes the first 1 MiB of the disk read as zeros, and starts it again.
        /// Answered once the new instance is quiet.
        ChangeDisk = 0x25, "change-disk";
        /// From now on every block read whose data hold [`SLATE_PROBE_ALIAS_KEY`] comes back with
        /// one byte of the page changed, until the boot ends. The page is in the service's cache
        /// when this is asked, and each commit writes it anew: the read after the role's next write
        /// meets the damage.
        DamageAlias = 0x26, "damage-alias";
        /// Fails the first block write of the next request, once: the re-send meets no fault.
        FailNextWrite = 0x27, "fail-next-write";
        /// The reports the kernel has dropped since the boot began, printed counts or not.
        ReportsDropped = 0x28, "reports-dropped";
        /// The argument is how many writes this role had failed. The kernel checks that it counted
        /// as many reopens as it failed writes, that reports printed plus reports dropped are that
        /// many, and that the last one's report was printed, after a count of those dropped. It
        /// prints the numbers, and answers `EIO` if one is wrong.
        LimitHeld = 0x29, "limit-held";
        /// Answered once no more programs can be started beside the ones waiting here.
        Release = 0x2A, "release";
        /// Whether [`SlateRole::Stream`] makes one more write: [`SLATE_STREAM_OVER`] or
        /// [`SLATE_STREAM_GOES_ON`].
        StreamNext = 0x2C, "stream-next";
        /// What [`SlateRole::Peer`] does next: [`SLATE_STREAM_OVER`], [`SLATE_TURN_CREATE`] or
        /// [`SLATE_TURN_OVERWRITE`]. It waits while it has no answer. To [`SlateRole::Compute`]
        /// every answer but the first says that the stream still runs.
        StreamRuns = 0x2D, "stream-runs";
        /// Answered once the holders of all waves of Q6 wait for their release; the first call has
        /// them started.
        HoldersReady = 0x2E, "holders-ready";
        /// Has the holders of one wave of Q6 released. The argument is the wave, from 1. Answered
        /// once they are gone, their ends are acknowledged and the service is quiet.
        EndWave = 0x2F, "end-wave";
    }
}

/// [`SlateAsk::StreamNext`] and [`SlateAsk::StreamRuns`]: no more writes of the stream.
pub const SLATE_STREAM_OVER: u64 = 0;
/// [`SlateAsk::StreamNext`]: one more write.
pub const SLATE_STREAM_GOES_ON: u64 = 1;
/// [`SlateAsk::StreamRuns`]: create a small file and read from it.
pub const SLATE_TURN_CREATE: u64 = 1;
/// [`SlateAsk::StreamRuns`]: one write over the peer's own file.
pub const SLATE_TURN_OVERWRITE: u64 = 2;

/// [`SlateAsk::HoldResult`]: the request completed before the hold.
pub const SLATE_HOLD_NOT_REACHED: u64 = 0;
/// [`SlateAsk::HoldResult`]: restarted, and the new instance answered with no block write: the
/// change was durable already.
pub const SLATE_HOLD_DURABLE: u64 = 1;
/// [`SlateAsk::HoldResult`]: restarted, and the new instance wrote the change.
pub const SLATE_HOLD_REDONE: u64 = 2;

const CHECK_STEP: u64 = 0x10;
const CHECK_FIGURE: u64 = 0x11;
const CHECK_PASSED: u64 = 0x12;
const CHECK_FAILED: u64 = 0x13;

/// The code of a step or a figure is above its value.
const CODE_SHIFT: u32 = 56;
const FIGURE_MASK: u64 = (1 << CODE_SHIFT) - 1;
/// In a failure the kind of its detail is between the two.
const KIND_SHIFT: u32 = 48;
const DETAIL_MASK: u64 = (1 << KIND_SHIFT) - 1;

/// What was wrong at a step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlateDetail {
    /// A call failed with this native status.
    Status(u64),
    /// The service answered `got`.
    Answer { got: V2Status, wanted: V2Status },
    /// A wrong offset, length, count or index, as the step says; its low 48 bits.
    Value(u64),
}

/// A failed step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlateFailure {
    pub step: SlateStep,
    pub detail: SlateDetail,
}

impl SlateFailure {
    const fn encode(self) -> u64 {
        let (kind, detail) = match self.detail {
            SlateDetail::Status(status) => (1, u64::MAX - status),
            SlateDetail::Answer { got, wanted } => {
                (2, (wanted.as_u16() as u64) << 16 | got.as_u16() as u64)
            }
            SlateDetail::Value(value) => (3, value),
        };
        self.step.code() << CODE_SHIFT | kind << KIND_SHIFT | detail & DETAIL_MASK
    }

    fn decode(raw: u64) -> Option<Self> {
        let detail = raw & DETAIL_MASK;
        Some(Self {
            step: SlateStep::from_code(raw >> CODE_SHIFT)?,
            detail: match raw >> KIND_SHIFT & 0xFF {
                1 => SlateDetail::Status(u64::MAX - detail),
                2 => SlateDetail::Answer {
                    got: V2Status::from_u16(detail as u16)?,
                    wanted: V2Status::from_u16(u16::try_from(detail >> 16).ok()?)?,
                },
                3 => SlateDetail::Value(detail),
                _ => return None,
            },
        })
    }
}

/// What a role tells the kernel, which prints it ([`SlateLine`]) and answers 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlateReport {
    Step(SlateStep),
    /// The value's low 56 bits.
    Figure(SlateFigure, u64),
    /// The verdict: this role passed. The kernel fails the boot if it launched another.
    Passed(SlateRole),
    /// The verdict: it failed.
    Failed(SlateFailure),
}

/// A call of a role.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlateCall {
    Report(SlateReport),
    /// An ask and its argument.
    Ask(SlateAsk, u64),
}

impl SlateCall {
    /// The check number and its argument: `rsi` and `rdx`.
    pub const fn encode(self) -> (u64, u64) {
        match self {
            Self::Report(SlateReport::Step(step)) => (CHECK_STEP, step.code()),
            Self::Report(SlateReport::Figure(figure, value)) => (
                CHECK_FIGURE,
                figure.code() << CODE_SHIFT | value & FIGURE_MASK,
            ),
            Self::Report(SlateReport::Passed(role)) => (CHECK_PASSED, role.code()),
            Self::Report(SlateReport::Failed(failure)) => (CHECK_FAILED, failure.encode()),
            Self::Ask(ask, argument) => (ask.code(), argument),
        }
    }

    /// `None` for anything [`Self::encode`] does not make.
    pub fn decode(check: u64, argument: u64) -> Option<Self> {
        let report = match check {
            CHECK_STEP => SlateReport::Step(SlateStep::from_code(argument)?),
            CHECK_FIGURE => SlateReport::Figure(
                SlateFigure::from_code(argument >> CODE_SHIFT)?,
                argument & FIGURE_MASK,
            ),
            CHECK_PASSED => SlateReport::Passed(SlateRole::from_code(argument)?),
            CHECK_FAILED => SlateReport::Failed(SlateFailure::decode(argument)?),
            _ => return Some(Self::Ask(SlateAsk::from_code(check)?, argument)),
        };
        Some(Self::Report(report))
    }
}

/// The console line of a report, without its newline:
///
/// ```text
/// [SLATE] basic pid=7 step list
/// [SLATE] basic pid=7 write-us=81234
/// [SLATE] basic pid=7 PASS
/// [SLATE] FAIL basic pid=7 step list: answered NotFound, wanted Ok
/// [SLATE] FAIL basic pid=7 step read back: value 0x1000
/// [SLATE] FAIL basic pid=7 step write: status WouldBlock
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlateLine {
    /// The role the kernel launched as `pid`.
    pub role: SlateRole,
    pub pid: u64,
    pub report: SlateReport,
}

impl fmt::Display for SlateLine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (role, pid) = (self.role.name(), self.pid);
        match self.report {
            SlateReport::Step(step) => write!(f, "[SLATE] {role} pid={pid} step {}", step.name()),
            SlateReport::Figure(figure, value) => {
                write!(f, "[SLATE] {role} pid={pid} {}={value}", figure.name())
            }
            SlateReport::Passed(_) => write!(f, "[SLATE] {role} pid={pid} PASS"),
            SlateReport::Failed(SlateFailure { step, detail }) => {
                write!(f, "[SLATE] FAIL {role} pid={pid} step {}: ", step.name())?;
                match detail {
                    SlateDetail::Status(raw) => match Status::from_raw(raw) {
                        Some(status) => write!(f, "status {status:?}"),
                        None => write!(f, "status {raw:#x}"),
                    },
                    SlateDetail::Answer { got, wanted } => {
                        write!(f, "answered {got:?}, wanted {wanted:?}")
                    }
                    SlateDetail::Value(value) => write!(f, "value {value:#x}"),
                }
            }
        }
    }
}

/// QEMU's `fw_cfg` file that says which roles the test kernel runs, one after another: a
/// [`slate_role_letter`] each, [`SLATE_ROLES_MAX`] at most. So one kernel serves every case.
pub const SLATE_ROLES_FILE: &str = "opt/clean-slate/slatefs-roles";
/// The whole file for a boot without a role: QEMU takes no empty one.
pub const SLATE_NO_ROLES: &str = "-";
pub const SLATE_ROLES_MAX: usize = 64;

/// `a` for the role with code 1, and so on.
pub const fn slate_role_letter(role: SlateRole) -> u8 {
    b'a' + (role.code() as u8 - 1)
}

/// The role of a [`slate_role_letter`].
pub const fn slate_role_of(letter: u8) -> Option<SlateRole> {
    if letter < b'a' {
        return None;
    }
    SlateRole::from_code((letter - b'a') as u64 + 1)
}

/// QEMU's `fw_cfg` file that names the load scripts the test kernel runs, in order, with commas
/// between them. A boot without one has no such file.
pub const SLATE_SCRIPTS_FILE: &str = "opt/clean-slate/slatefs-load";
/// Q3, Q7 and Q6 in [`SLATE_SCRIPTS_FILE`].
pub const SLATE_SCRIPT_PROGRESS: &str = "progress";
pub const SLATE_SCRIPT_MANY_ENDS: &str = "many-ends";
pub const SLATE_SCRIPT_FULL_DISK: &str = "full-disk";

/// What the kernel's line with the figures of Q3 starts with; `key=value` fields follow, here and in
/// the two below. The host's judge (`xtask/src/slatefs_service_lane.rs`) fixes which, and their
/// order.
pub const SLATE_PROGRESS_LINE: &str = "[SLATE] progress ";
/// The same of Q7. Its `peer` counts the peer's writes answered `Ok` while ends were waited for, so
/// not the one it makes before the first round.
pub const SLATE_MANY_ENDS_LINE: &str = "[SLATE] many-ends ";
/// The same of one wave of Q6.
pub const SLATE_FULL_DISK_LINE: &str = "[SLATE] full-disk ";

/// What the kernel's line starts with when it restarts a held service: the block write, from 1,
/// after which it was held follows.
pub const SLATE_RESTART_LINE: &str = "[SLATE] restart after-write=";
/// What the kernel's line with the counts of the whole boot starts with; `key=value` fields follow.
pub const SLATE_COUNTS_LINE: &str = "[SLATE] counts ";

/// What the kernel's line about one clean-up of [`SlateRole::LeaveTemporary`]'s session starts with,
/// printed once its end is acknowledged and the service is quiet. The fields after it: `fail-at`,
/// the block write that was to fail; `tries`, how many tries were to; `failed`, the writes that did;
/// `block-writes`, all of them; `requests` handed out meanwhile; `real-waits`, waits that blocked
/// until their deadline; and `us`, the time since the role's verdict.
pub const SLATE_CLEANUP_LINE: &str = "[SLATE] clean-up ";
/// How long one clean-up may take before the kernel fails the boot.
pub const SLATE_CLEANUP_LIMIT_NS: u64 = 30_000_000_000;
/// The most block writes of one clean-up that are tried: more than any makes.
pub const SLATE_CLEANUP_WRITES_MAX: u64 = 64;

/// The boot's one final line when everything in it held. The kernel prints it, as the next one, and
/// ends the boot.
pub const SLATE_BOOT_PASS: &str = "[SLATE] boot PASS";
/// The boot's one final line otherwise. The kernel prints what failed before it.
pub const SLATE_BOOT_FAIL: &str = "[SLATE] FAIL boot";

/// How long a role waits before it makes a submit again.
pub const SLATE_RETRY_NS: u64 = 1_000_000;
/// How long it goes on submitting.
pub const SLATE_RETRY_LIMIT_NS: u64 = 10_000_000_000;
/// How long it waits before it asks again. Longer than for a submit: many `session` programs ask at
/// once while others are still to be started.
pub const SLATE_ASK_PAUSE_NS: u64 = 10_000_000;
/// How long it goes on asking.
pub const SLATE_ASK_LIMIT_NS: u64 = 120_000_000_000;

/// The folder [`SlateRole::Basic`] leaves in the probe's folder, which holds nothing else then. In
/// it, in the order they are listed:
///
/// | Name | Contents |
/// | --- | --- |
/// | [`SLATE_LINKED_FILE`] | [`SLATE_LINKED_BYTES`] of [`slate_byte`], written while it was a temporary, which then replaced an older file of other bytes |
/// | [`SLATE_LARGE_FILE`] | [`SLATE_LARGE_BYTES`] |
/// | [`slate_long_name`] | [`SLATE_LONG_NAME_BYTES`] |
/// | [`SLATE_MOVED_FILE`] | [`SLATE_CUT_BYTES`], then zeros to [`SLATE_EXTENDED_BYTES`]; moved over an older file of other bytes |
pub const SLATE_BASIC_FOLDER: &[u8] = b"basic";
pub const SLATE_LARGE_FILE: &[u8] = b"large.bin";
pub const SLATE_LARGE_BYTES: u64 = 1024 * 1024;
/// The bytes of its one write request and of the largest any role makes.
pub const SLATE_REQUEST_BYTES: usize = 64 * 1024;
pub const SLATE_LINKED_FILE: &[u8] = b"a-linked.bin";
pub const SLATE_LINKED_BYTES: u64 = 5000;
pub const SLATE_LONG_NAME_BYTES: u64 = 17;
pub const SLATE_MOVED_FILE: &[u8] = b"moved.bin";
/// The moved file is written this long, cut to [`SLATE_CUT_BYTES`] inside its second page, then
/// extended again, so that bytes the cut dropped would show.
pub const SLATE_UNCUT_BYTES: u64 = 10_000;
pub const SLATE_CUT_BYTES: u64 = 4097;
pub const SLATE_EXTENDED_BYTES: u64 = 6000;

/// A 255-byte name, the longest there is, with characters of two and three bytes.
pub const fn slate_long_name() -> [u8; 255] {
    let mut name = [b'l'; 255];
    let end = "-é-€".as_bytes();
    let mut at = 0;
    while at < end.len() {
        name[255 - end.len() + at] = end[at];
        at += 1;
    }
    name
}

/// The byte at `offset` of the file with content number `file`; two files differ everywhere.
pub const fn slate_byte(file: u8, offset: u64) -> u8 {
    probe_byte(offset) ^ file
}

/// The folder of [`SlateRole::Restart`]: one empty file a create, `held-001` and so on.
pub const SLATE_RESTART_FOLDER: &[u8] = b"restart";
pub const SLATE_HELD_PREFIX: &[u8] = b"held-";
/// The most block writes of one create it will hold at.
pub const SLATE_HOLDS_MAX: u64 = 64;
/// Where it looks for a create's last block write, going down: more than a create makes (7 when
/// this was written). Keep it above that: a create that is not durable yet at this one fails the
/// role.
pub const SLATE_FIRST_HOLD: u64 = 12;

/// The files [`SlateRole::Damage`] makes in the probe's folder, `load-001` and so on: before the
/// damage [`SLATE_LOAD_FILES`], and one a write after it, [`SLATE_DAMAGE_WRITES_MAX`] at most.
pub const SLATE_LOAD_PREFIX: &[u8] = b"load-";
pub const SLATE_LOAD_FILES: u64 = 16;
pub const SLATE_DAMAGE_WRITES_MAX: u64 = 64;
/// The [`SlateRole::OneRequest`] programs after it: more than the kernel's 48 tracked sessions.
pub const SLATE_CLOSED_PROGRAMS: usize = 60;

/// The file a role makes in the probe's folder for itself; `scope` and `v1` remove it again.
pub const SLATE_OWN_FILE: &[u8] = b"own.bin";
/// A name nothing has.
pub const SLATE_ABSENT_NAME: &[u8] = b"absent";
/// The object IDs [`SlateRole::Scope`] tries: 2^63 and an epoch from 1 to this, with that epoch.
/// Everything `format_probe_disk` makes in either dataset is among them.
pub const SLATE_FOREIGN_EPOCHS: u64 = 64;

/// What [`SlateRole::LeaveTemporary`] writes into its temporary.
pub const SLATE_LEFT_BYTES: u64 = SLATE_REQUEST_BYTES as u64;

/// A [`SlateRole::Session`] program's file is this and its pid in 16 hexadecimal digits.
pub const SLATE_SESSION_PREFIX: &[u8] = b"session-";
/// The least number of sessions Q9c runs.
pub const SLATE_SESSIONS_MIN: usize = 60;

/// The writes of [`SlateRole::Stream`] that fill its file. Q3 ends the stream there; in Q7 it goes on
/// until the last end is acknowledged.
pub const SLATE_STREAM_WRITES: u64 = 128;
pub const SLATE_STREAM_BYTES: u64 = SLATE_STREAM_WRITES * SLATE_REQUEST_BYTES as u64;
/// What [`SlateRole::Peer`] writes over its own file in one turn.
pub const SLATE_PEER_BYTES: u64 = 4096;
/// The temporaries of one [`SlateRole::Holder`], and the bytes of each.
pub const SLATE_HOLDER_TEMPORARIES: u64 = 4;
pub const SLATE_HOLDER_BYTES: u64 = 4096;
/// Q7: the holders that end during the stream, and the rounds they end in, equally many in each.
pub const SLATE_ENDING_PROGRAMS: u64 = 60;
pub const SLATE_ENDING_ROUNDS: u64 = 4;
/// Q6: the waves, and the holders that end in each.
pub const SLATE_WAVES: u64 = 2;
pub const SLATE_WAVE_PROGRAMS: u64 = 4;

/// The files in the probe's folder on Q6's disk: `spare-001` and so on, of [`SLATE_REQUEST_BYTES`]
/// each, for [`SlateRole::Fill`] to delete, and the one that fills the disk.
pub const SLATE_SPARE_PREFIX: &[u8] = b"spare-";
pub const SLATE_SPARE_FILES: usize = 24;
pub const SLATE_FILLER_FILE: &[u8] = b"filler.bin";
/// The file [`SlateRole::Fill`] makes there and fills what is left with.
pub const SLATE_FILL_FILE: &[u8] = b"fill.bin";

/// How long [`SlateRole::Faults`] waits first, for all 16 report tokens to be back (one a second).
pub const SLATE_TOKENS_BACK_NS: u64 = 17_000_000_000;
/// How many reports must be dropped before it waits for a token. Two in a row show that they are
/// counted, not only that there were some; where a token comes back between them they are apart.
pub const SLATE_REPORTS_DROPPED: u64 = 2;
/// Its cap on failed writes before that many reports must have been dropped.
pub const SLATE_FAULTS_MAX: u64 = 200;
/// The failed writes after which it judges whether they are fast enough: the tokens at the start.
pub const SLATE_FAULTS_JUDGED: u64 = 16;
/// A failed write must take less than this on average: a token comes back in it.
pub const SLATE_FAULT_LIMIT_NS: u64 = 1_000_000_000;
/// How long it waits before the last one, whose report must be printed.
pub const SLATE_TOKEN_NS: u64 = 3_000_000_000;

const _: () = assert!(
    SLATE_FIRST_HOLD + SLATE_HOLDS_MAX < 1000 && SLATE_LOAD_FILES + SLATE_DAMAGE_WRITES_MAX < 1000
);
const _: () = assert!(SLATE_SPARE_FILES < 1000 && SLATE_ENDING_PROGRAMS % SLATE_ENDING_ROUNDS == 0);

/// `prefix` and `number`, under 1,000, in three digits, in `out`.
pub fn slate_numbered<'n>(prefix: &[u8], number: u64, out: &'n mut [u8; 16]) -> &'n [u8] {
    let len = prefix.len() + 3;
    out[..prefix.len()].copy_from_slice(prefix);
    for (at, unit) in [100, 10, 1].into_iter().enumerate() {
        out[prefix.len() + at] = b'0' + (number / unit % 10) as u8;
    }
    &out[..len]
}

/// The IDs that the probe folder's capability must not carry a request to: fixed ones with an alias
/// on the lane's disk (home) and without, one that no part of the system uses, 0, and the two ends
/// of the object IDs, which name no object.
pub const fn slate_other_fixed_ids() -> [u64; 12] {
    use crate::storage_probe::STORAGE_PROBE_DIRECTORY_ID;
    use clean_slate_native_abi::apps::APPS_DIRECTORY_ID;
    use clean_slate_native_abi::directory::{
        app_state_directory_id, DOCUMENTS_DIRECTORY_ID, FOLDER_ID_BASE, HOME_DIRECTORY_ID,
        STORAGE_PROBE_FOLDER_ID,
    };
    [
        HOME_DIRECTORY_ID,
        DOCUMENTS_DIRECTORY_ID,
        APPS_DIRECTORY_ID,
        STORAGE_PROBE_DIRECTORY_ID,
        STORAGE_PROBE_DIRECTORY_ID + 1,
        STORAGE_PROBE_FOLDER_ID - 1,
        STORAGE_PROBE_FOLDER_ID + 1,
        0x004F_0000,
        app_state_directory_id(7),
        0,
        FOLDER_ID_BASE,
        u64::MAX,
    ]
}

/// The key of the probe folder's alias record as it is in the leaf that holds it (the store's
/// `alias_forward_key(STORAGE_PROBE_FOLDER_ID)`: tag 6, kind 1, the fixed ID big-endian), for the
/// block hook of [`SlateAsk::DamageAlias`] to know the page by.
pub const SLATE_PROBE_ALIAS_KEY: [u8; 10] = {
    let id = clean_slate_native_abi::directory::STORAGE_PROBE_FOLDER_ID.to_be_bytes();
    [6, 1, id[0], id[1], id[2], id[3], id[4], id[5], id[6], id[7]]
};

/// The marker texts of the kernel's test-only code. Each part keeps its own in the kernel that has
/// it (through `core::hint::black_box`, or the text may be built from code and be nowhere in the
/// image), so that a search shows a shipped kernel to hold none and a test kernel to hold its own.
///
/// The fourth, the labelled storage program's, is that program's to define (`memory_gate`'s
/// `MEMORY_GATE_MARKER`): a search needs it besides [`SLATE_KERNEL_MARKERS`].
pub const SLATE_FEEDER_MARKER: &str = "clean-slate SlateFS request feeder (memory gate kernel)";
pub const SLATE_BLOCK_HOOK_MARKER: &str = "clean-slate SlateFS block fault hook (lane kernel)";
pub const SLATE_LAUNCHER_MARKER: &str = "clean-slate SlateFS probe launcher (lane kernel)";
pub const SLATE_KERNEL_MARKERS: [&str; 3] = [
    SLATE_FEEDER_MARKER,
    SLATE_BLOCK_HOOK_MARKER,
    SLATE_LAUNCHER_MARKER,
];

#[cfg(test)]
mod tests {
    use super::*;
    use clean_slate_native_abi::status::{STATUS_EAGAIN, STATUS_EIO};
    use clean_slate_native_abi::storage_v2::validate_v2_name;
    use std::format;
    use std::string::ToString;
    use std::vec::Vec;

    /// Every call the probe can make comes back as it was, and no two are the same.
    #[test]
    fn every_call_round_trips() {
        let mut calls: Vec<SlateCall> = Vec::new();
        for step in SlateStep::ALL {
            calls.push(SlateCall::Report(SlateReport::Step(*step)));
            for detail in [
                SlateDetail::Status(STATUS_EAGAIN),
                SlateDetail::Status(u64::MAX),
                SlateDetail::Answer {
                    got: V2Status::SequenceUsed,
                    wanted: V2Status::Ok,
                },
                SlateDetail::Value(0),
                SlateDetail::Value(DETAIL_MASK),
            ] {
                let failure = SlateFailure {
                    step: *step,
                    detail,
                };
                calls.push(SlateCall::Report(SlateReport::Failed(failure)));
            }
        }
        for figure in SlateFigure::ALL {
            calls.push(SlateCall::Report(SlateReport::Figure(*figure, FIGURE_MASK)));
        }
        for role in SlateRole::ALL {
            calls.push(SlateCall::Report(SlateReport::Passed(*role)));
        }
        for ask in SlateAsk::ALL {
            calls.push(SlateCall::Ask(*ask, 6));
        }
        for (at, call) in calls.iter().enumerate() {
            let (check, argument) = call.encode();
            assert_eq!(SlateCall::decode(check, argument), Some(*call));
            assert!(calls[..at]
                .iter()
                .all(|other| other.encode() != call.encode()));
        }
    }

    /// Nothing the v4 probe sends is a call here, and neither is a malformed one.
    #[test]
    fn anything_else_does_not_decode() {
        for (check, argument) in [
            (0, 1),
            (1, 1),
            (2, 1),
            (3, 1),
            (CHECK_STEP, 0),
            (CHECK_FIGURE, 5),
            (CHECK_PASSED, 0),
            (CHECK_PASSED, 1 << 32),
            (CHECK_FAILED, 0),
            (CHECK_FAILED, 1 << CODE_SHIFT),
            (CHECK_FAILED, 1 << CODE_SHIFT | 2 << KIND_SHIFT | 0xFF),
            (0x1F, 0),
            (0x2B, 0),
        ] {
            assert_eq!(SlateCall::decode(check, argument), None, "{check:#x}");
        }
    }

    #[test]
    fn the_lines_say_which_role_and_what() {
        let line = |report| {
            SlateLine {
                role: SlateRole::Basic,
                pid: 7,
                report,
            }
            .to_string()
        };
        let failed = |step, detail| line(SlateReport::Failed(SlateFailure { step, detail }));
        assert_eq!(
            line(SlateReport::Step(SlateStep::List)),
            "[SLATE] basic pid=7 step list"
        );
        assert_eq!(
            line(SlateReport::Figure(SlateFigure::WriteMicros, 81234)),
            "[SLATE] basic pid=7 write-us=81234"
        );
        assert_eq!(
            line(SlateReport::Passed(SlateRole::Basic)),
            "[SLATE] basic pid=7 PASS"
        );
        assert_eq!(
            failed(
                SlateStep::List,
                SlateDetail::Answer {
                    got: V2Status::NotFound,
                    wanted: V2Status::Ok
                }
            ),
            "[SLATE] FAIL basic pid=7 step list: answered NotFound, wanted Ok"
        );
        assert_eq!(
            failed(SlateStep::ReadBack, SlateDetail::Value(0x1000)),
            "[SLATE] FAIL basic pid=7 step read back: value 0x1000"
        );
        assert_eq!(
            failed(SlateStep::Write, SlateDetail::Status(STATUS_EIO)),
            "[SLATE] FAIL basic pid=7 step write: status IoFailed"
        );
    }

    /// The boot's lines are no role's, and only the failure reads as one to xtask's runner, which
    /// looks for `] FAIL`.
    #[test]
    fn a_verdict_is_taken_for_no_other() {
        for role in SlateRole::ALL {
            assert!(!SLATE_BOOT_PASS.contains(role.name()));
            assert!(!SLATE_BOOT_FAIL.contains(role.name()));
            let passed = SlateLine {
                role: *role,
                pid: 1,
                report: SlateReport::Passed(*role),
            };
            assert!(!format!("{passed}").contains("] FAIL"));
        }
        assert!(!SLATE_BOOT_PASS.contains("] FAIL"));
        assert!(SLATE_BOOT_FAIL.contains("] FAIL"));
    }

    #[test]
    fn every_role_has_its_letter() {
        const _: () = assert!(SlateRole::ALL.len() <= 26);
        for role in SlateRole::ALL {
            let letter = slate_role_letter(*role);
            assert!(letter.is_ascii_lowercase());
            assert_eq!(slate_role_of(letter), Some(*role));
        }
        for other in [
            0,
            SLATE_NO_ROLES.as_bytes()[0],
            b'A',
            b'`',
            b'n',
            b'z',
            0xFF,
        ] {
            assert_eq!(slate_role_of(other), None);
        }
    }

    #[test]
    fn the_names_are_ones_the_service_takes() {
        let long = slate_long_name();
        let mut listed = [SLATE_LINKED_FILE, &long, SLATE_LARGE_FILE, SLATE_MOVED_FILE];
        listed.sort_unstable();
        assert_eq!(
            listed,
            [SLATE_LINKED_FILE, SLATE_LARGE_FILE, &long, SLATE_MOVED_FILE],
            "the order the tree's table gives"
        );
        for name in listed.into_iter().chain([
            SLATE_BASIC_FOLDER,
            SLATE_RESTART_FOLDER,
            SLATE_OWN_FILE,
            SLATE_ABSENT_NAME,
        ]) {
            assert_eq!(validate_v2_name(name), Ok(()));
        }
        let mut out = [0; 16];
        assert_eq!(slate_numbered(SLATE_HELD_PREFIX, 1, &mut out), b"held-001");
        assert_eq!(slate_numbered(SLATE_LOAD_PREFIX, 80, &mut out), b"load-080");
    }

    /// The load cases' codes, letters, words and names are the ones their design fixes.
    #[test]
    fn the_load_cases_have_their_codes_and_names() {
        for (letter, name) in [
            (b'o', "stream"),
            (b'p', "peer"),
            (b'q', "compute"),
            (b'r', "holder"),
            (b's', "fill"),
        ] {
            assert_eq!(slate_role_of(letter).map(SlateRole::name), Some(name));
        }
        for (code, ask) in [
            (0x2C, SlateAsk::StreamNext),
            (0x2D, SlateAsk::StreamRuns),
            (0x2E, SlateAsk::HoldersReady),
            (0x2F, SlateAsk::EndWave),
        ] {
            assert_eq!(SlateAsk::from_code(code), Some(ask));
        }
        let scripts = [
            SLATE_SCRIPT_PROGRESS,
            SLATE_SCRIPT_MANY_ENDS,
            SLATE_SCRIPT_FULL_DISK,
        ];
        assert_eq!(scripts.join(","), "progress,many-ends,full-disk");
        for (script, line) in scripts.into_iter().zip([
            SLATE_PROGRESS_LINE,
            SLATE_MANY_ENDS_LINE,
            SLATE_FULL_DISK_LINE,
        ]) {
            assert_eq!(line, format!("[SLATE] {script} "));
        }
        for name in [SLATE_FILLER_FILE, SLATE_FILL_FILE] {
            assert_eq!(validate_v2_name(name), Ok(()));
        }
        let mut out = [0; 16];
        let last = slate_numbered(SLATE_SPARE_PREFIX, SLATE_SPARE_FILES as u64, &mut out);
        assert_eq!(last, b"spare-024");
        assert_eq!(SLATE_STREAM_BYTES, 8 * 1024 * 1024);
    }

    /// The probe's folder is none of the IDs it must not reach.
    #[test]
    fn the_other_fixed_ids_are_others() {
        use clean_slate_native_abi::directory::{is_tree_id, STORAGE_PROBE_FOLDER_ID};
        let ids = slate_other_fixed_ids();
        for (at, id) in ids.iter().enumerate() {
            assert!(
                *id != STORAGE_PROBE_FOLDER_ID && !is_tree_id(*id),
                "{id:#x}"
            );
            assert!(!ids[..at].contains(id), "{id:#x} twice");
        }
    }

    /// A search for one marker finds only that one.
    #[test]
    fn no_marker_is_in_another() {
        for (at, marker) in SLATE_KERNEL_MARKERS.iter().enumerate() {
            assert!(marker.len() >= 40);
            for (other, text) in SLATE_KERNEL_MARKERS.iter().enumerate() {
                assert_eq!(text.contains(marker), other == at);
            }
        }
    }
}
