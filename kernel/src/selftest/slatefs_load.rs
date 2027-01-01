//! #550 (P9) the load cases of the SlateFS storage service's lane: progress beside a large write
//! (Q3), many session ends during one (Q7) and session ends on a full disk, for a time with failing
//! reads (Q6). `clean_slate_service_fixtures::slatefs_lane` has the cases' table and what the programs
//! ask; QEMU's [`SLATE_SCRIPTS_FILE`] names the scripts of a boot.
//!
//! The idle thread starts the programs ([`on_idle`]), which then run beside one another. This module
//! answers their asks, counts what the service does, as the service's own calls show it, and prints
//! the figures. **The host judges them.** The kernel itself fails a boot only for one of
//! these ([`Failure`]):
//!
//! - the service is gone, or what it completed is no answer to the request it has;
//! - nothing went on for [`SLATE_CLEANUP_LIMIT_NS`], or a wave of Q6 took that long;
//! - in Q7 an end waited [`OVERDUE`] completions;
//! - a program failed, ended without a verdict, or reported one that is not its own.
//!
//! It also stops at once if QEMU's file names a script that it does not know. In Q3 `compute`'s asks
//! look for a stall too. In Q7 and Q6 only the idle thread does, and it does not run beside a program
//! that spins: such a boot ends at the host's limit of 180 s, without figures. It still cannot pass.
//!
//! **At most two storage clients make requests at any time**, and the kernel admits two requests of
//! ordinary clients at once: the writer and the peer, or the writer and one holder that is being
//! started. So no program of these cases can starve (#808), and no case shows that a third client
//! would get its turn.
//!
//! All programs that wait sleep on one key, as the kernel has only 16 work sets to sleep on. The
//! memory gate's programs (`slatefs_programs`) share that and the decoding of the service's frames.

use core::fmt;

use crate::arch::x86_64::interrupt_context::SyscallContext;
use crate::boot::boot_options::read_self_test_file;
use crate::capability::object::{client_waits, refused_submits, session};
use crate::diagnostics::log::kernel_log_fmt;
use crate::diagnostics::qemu::fatal_kernel_error;
use crate::limits::PROCESS_REGISTRY_CAPACITY;
use crate::mm::user_access::copy_from_user;
use crate::process::{current_process_id, process_registry_mut};
use crate::sched::scheduler_mut;
use crate::sched::wait::{
    block_current_thread_with_resume, wake_all_registered, BlockedResume, Deadline, WaitKey,
};
use crate::selftest::slatefs_service::{end_boot, is_quiet, launch, service_pid};
use crate::sync::global_cell::GlobalCell;
use crate::time::monotonic_ns;
use clean_slate_capability::syscall_abi::SYSCALL_NR_CAP_GRANT;
use clean_slate_native_abi::object::OBJECT_STATUS_OK;
use clean_slate_native_abi::status::{STATUS_EAGAIN, STATUS_EINVAL};
use clean_slate_native_abi::storage_report::StorageReportCode;
use clean_slate_native_abi::storage_v2::{
    V2Attestation, V2Completion, V2Header, V2Op, V2Status, OBJECT_OP_V2_REQUEST,
    V2_COMPLETION_BYTES, V2_FRAME_PAYLOAD_BYTES, V2_HEADER_BYTES,
};
use clean_slate_service_fixtures::slatefs_lane::{
    SlateAsk, SlateCall, SlateLine, SlateReport, SlateRole, SlateStep, SLATE_CLEANUP_LIMIT_NS,
    SLATE_ENDING_PROGRAMS, SLATE_ENDING_ROUNDS, SLATE_FULL_DISK_LINE, SLATE_MANY_ENDS_LINE,
    SLATE_PROGRESS_LINE, SLATE_SCRIPTS_FILE, SLATE_SCRIPT_FULL_DISK, SLATE_SCRIPT_MANY_ENDS,
    SLATE_SCRIPT_PROGRESS, SLATE_STREAM_GOES_ON, SLATE_STREAM_OVER, SLATE_STREAM_WRITES,
    SLATE_TURN_CREATE, SLATE_TURN_OVERWRITE, SLATE_WAVES, SLATE_WAVE_PROGRAMS,
};
use clean_slate_service_fixtures::{
    BlockTransportOp, ObjectServiceRequest, OBJECT_SERVICE_REQUEST_BYTES,
};

// --- Shared with the memory gate's programs ---------------------------------------------------------

/// The programs that wait sleep on this, for so long at a time.
const RELEASE_KEY: WaitKey = WaitKey(0x53 << 56 | 0x719);
const RELEASE_WAIT_NS: u64 = 30_000_000_000;

/// Puts the calling program to sleep until [`wake_waiting`], which makes its call again, or for
/// [`RELEASE_WAIT_NS`], after which it is told to ask again. `frame.rax` is `EAGAIN` already.
pub(crate) fn sleep_until_woken(frame: &mut SyscallContext) {
    let asked = block_current_thread_with_resume(
        frame,
        RELEASE_KEY,
        Some(Deadline::MonotonicNs(monotonic_ns() + RELEASE_WAIT_NS)),
        BlockedResume::RestartSyscall {
            nr: SYSCALL_NR_CAP_GRANT,
            timeout_rax: STATUS_EAGAIN,
        },
    );
    // It comes back only if it did not sleep: the program asks again.
    if let Err(message) = asked {
        fatal_kernel_error(message);
    }
}

/// Every program that sleeps makes its call again.
pub(crate) fn wake_waiting() {
    wake_all_registered(RELEASE_KEY);
}

/// A v2 request the service has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Served {
    pub(crate) number: u64,
    /// The process that made it.
    pub(crate) client: u64,
    pub(crate) op: V2Op,
}

/// The request that `SERVICE_NEXT`, answered with 1, handed out; `None` if it is no v2 request.
pub(crate) fn served_request(frame: &SyscallContext) -> Option<Served> {
    let mut bytes = [0; OBJECT_SERVICE_REQUEST_BYTES];
    // What the kernel wrote there just now.
    copy_from_user(&mut bytes, frame.rdx).ok()?;
    let request = ObjectServiceRequest::decode(&bytes).ok()?;
    if request.op != OBJECT_OP_V2_REQUEST {
        return None;
    }
    let header = V2Header::decode(&request.payload[..V2_HEADER_BYTES]).ok()?;
    let attested = &request.payload[V2_HEADER_BYTES..V2_FRAME_PAYLOAD_BYTES];
    Some(Served {
        number: request.request_id,
        client: V2Attestation::decode(attested)?.holder,
        op: header.op,
    })
}

/// What `SERVICE_COMPLETE` answers to request `number`; `None` if it is no answer to it.
pub(crate) fn answered_status(frame: &SyscallContext, number: u64) -> Option<V2Status> {
    let mut bytes = [0; V2_COMPLETION_BYTES];
    let read = copy_from_user(&mut bytes, frame.r8).is_ok();
    V2Completion::decode(&bytes)
        .ok()
        .filter(|_| read && number == frame.rdx && frame.r10 == OBJECT_STATUS_OK)
        .map(|completion| completion.status)
}

// --- State ---------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Script {
    Progress,
    ManyEnds,
    FullDisk,
}

const SCRIPTS_MAX: usize = 3;

impl Script {
    fn parse(name: &[u8]) -> Option<Self> {
        [
            (SLATE_SCRIPT_PROGRESS, Self::Progress),
            (SLATE_SCRIPT_MANY_ENDS, Self::ManyEnds),
            (SLATE_SCRIPT_FULL_DISK, Self::FullDisk),
        ]
        .into_iter()
        .find(|(text, _)| text.as_bytes() == name)
        .map(|(_, script)| script)
    }

    /// The programs it starts first, all in one idle step: with `compute` among them the idle
    /// thread may not run again before the stream is over.
    const fn first(self) -> &'static [SlateRole] {
        match self {
            Self::Progress => &[SlateRole::Stream, SlateRole::Peer, SlateRole::Compute],
            Self::ManyEnds => &[SlateRole::Stream, SlateRole::Peer],
            Self::FullDisk => &[SlateRole::Fill],
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Program {
    pid: u64,
    role: SlateRole,
    /// The last step it reported.
    step: Option<SlateStep>,
    /// It sleeps in an ask, so it makes no request.
    waits: bool,
    /// A holder that may exit.
    released: bool,
    passed: bool,
}

/// A session end that the service was handed and has not acknowledged, with the counts at that time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct End {
    session: u64,
    completions: u64,
    flushes: u64,
    timed_out: u64,
}

/// Q3.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Progress {
    creates: u64,
    reads: u64,
    failed: u64,
    /// The peer's request in service was handed out after the stream's first write.
    in_stream: bool,
    /// The writer's requests handed out while the peer's one waits, and the most of them.
    overtaking: u64,
    overtaken: u64,
    /// The units of `compute` in each quarter of the stream.
    units: [u64; 4],
    compute_ticks: u64,
    /// When the stream's last write was answered.
    over_ns: Option<u64>,
}

/// Q7: where a round is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Part {
    /// Holders are started, one once the last one waits. The peer waits too, after one write.
    #[default]
    Filling,
    /// The round's holders were released, and the peer writes.
    Ending,
    /// No round is left: until the stream is over.
    Closing,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct ManyEnds {
    part: Part,
    /// The rounds that are done.
    rounds: u64,
    /// Of this round: the holders started, the ends acknowledged, and the peer's writes answered
    /// `Ok`. For the first round that is the write the peer makes before it.
    started: u64,
    round_acknowledged: u64,
    round_writes: u64,
    /// An end waited [`OVERDUE`] completions.
    overdue: bool,
    passed: u64,
    handed: u64,
    acknowledged: u64,
    longest_wait: u64,
    fewest_flushes: Option<u64>,
    under_load: u64,
    /// The peer's writes answered `Ok` between a round's release, which can be a little before its
    /// first end is handed out, and its last acknowledgement: in
    /// this round, in all, and the fewest in a round that is done.
    round_peer: u64,
    peer: u64,
    fewest_peer: Option<u64>,
    most_tracked: u64,
}

const ROUND_PROGRAMS: u64 = SLATE_ENDING_PROGRAMS / SLATE_ENDING_ROUNDS;
/// Q7: the completions after which an end that waits stops the stream, so that the boot ends with
/// its figures: twice the 64 that the host allows.
const OVERDUE: u64 = 128;

/// Q6: how far a wave is. Reads fail from [`WavePart::Suspending`] to [`WavePart::Waits`], which only
/// the last wave comes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WavePart {
    /// Until the service is quiet. Then the holders are released: all, or in the last wave one.
    Settling,
    /// Until the one holder's end is handed out.
    FirstEnd,
    /// Until `SERVICE_NEXT` answers "timed out" the first time after it. The end was taken in a
    /// commit of its own then, and no step of the clean-up has begun, so each meets the fault in
    /// its first read, before it writes.
    FirstTaken,
    /// Until the service reports that housekeeping is suspended.
    Suspending,
    /// Until the idle thread releases the other holders.
    Suspended,
    /// Until all their ends are handed out.
    LaterEnds,
    /// Until [`FAILING_WAITS`] more waits of the service reached their deadline.
    Waits,
    /// Until every end is acknowledged, the programs are gone and the service is quiet.
    Ending,
}

/// The waits of step d: three timer periods with no request.
const FAILING_WAITS: u64 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Wave {
    part: WavePart,
    since_ns: u64,
    passed: u64,
    handed: u64,
    acknowledged: u64,
    requests: u64,
    failed_reads: u64,
    writes_while_failing: u64,
    acknowledged_while_failing: u64,
    suspended: u64,
    waits_while_failing: u64,
    real_waits: u64,
}

impl Wave {
    const fn new(since_ns: u64) -> Self {
        Self {
            part: WavePart::Settling,
            since_ns,
            passed: 0,
            handed: 0,
            acknowledged: 0,
            requests: 0,
            failed_reads: 0,
            writes_while_failing: 0,
            acknowledged_while_failing: 0,
            suspended: 0,
            waits_while_failing: 0,
            real_waits: 0,
        }
    }

    const fn reads_fail(&self) -> bool {
        matches!(
            self.part,
            WavePart::Suspending | WavePart::Suspended | WavePart::LaterEnds | WavePart::Waits
        )
    }
}

/// Q6.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct FullDisk {
    /// `fill` asked for the holders.
    wanted: bool,
    started: u64,
    /// All of them wait.
    ready: bool,
    /// The waves that are done.
    waves: u64,
    wave: Option<Wave>,
    /// The writes of `fill` answered `NoSpace` since the last wave.
    refused_writes: u64,
}

/// Submits refused so far, for want of a slot and of a session.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Refused {
    clients: u64,
    sessions: u64,
}

impl Refused {
    fn now() -> Self {
        let (clients, sessions) = refused_submits();
        Self { clients, sessions }
    }
}

struct Load {
    scripts: [Option<Script>; SCRIPTS_MAX],
    /// The script that runs.
    at: usize,
    /// It has begun: the service was quiet.
    begun: bool,
    /// How many of [`Script::first`] were started.
    first_started: usize,
    programs: [Option<Program>; PROCESS_REGISTRY_CAPACITY],
    began_ns: u64,
    /// When something last went on ([`Load::check_time`]).
    moved_ns: u64,
    refused_before: Refused,
    served: Option<Served>,
    completions: u64,
    /// The flushes made while no request was in service.
    flushes: u64,
    /// "Timed out" answers of `SERVICE_NEXT`.
    timed_out: u64,
    /// The stream's writes handed out, and those answered `Ok`.
    stream_handed: u64,
    stream: u64,
    ends: [Option<End>; PROCESS_REGISTRY_CAPACITY],
    progress: Progress,
    many_ends: ManyEnds,
    full_disk: FullDisk,
}

/// What the idle thread does next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Next {
    Nothing,
    Start(SlateRole),
    Wake,
    /// The script is done: its figures, then the next one.
    EndScript,
    /// The wave is done: its figures, then `fill` goes on.
    EndWave,
    /// No script is left.
    Done,
}

/// Why the kernel fails the boot itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Failure {
    ServiceGone,
    /// Nothing went on for [`SLATE_CLEANUP_LIMIT_NS`], or a wave took that long.
    Stalled,
    /// An end waited [`OVERDUE`] completions.
    EndOverdue,
    NoVerdict(SlateRole, u64),
    NotItsVerdict(SlateRole, u64),
    Failed(SlateRole, u64),
    /// What the service completed is no answer to the request it has.
    NoAnswer(Option<Served>),
}

static LOAD: GlobalCell<Load> = GlobalCell::new(Load::new());

/// As the lane's state: used with interrupts masked, in a syscall or the idle thread, and no borrow
/// is held across a call that can come back here.
fn load() -> &'static mut Load {
    unsafe { &mut *LOAD.get() }
}

impl Load {
    const fn new() -> Self {
        Self {
            scripts: [None; SCRIPTS_MAX],
            at: 0,
            begun: false,
            first_started: 0,
            programs: [None; PROCESS_REGISTRY_CAPACITY],
            began_ns: 0,
            moved_ns: 0,
            refused_before: Refused {
                clients: 0,
                sessions: 0,
            },
            served: None,
            completions: 0,
            flushes: 0,
            timed_out: 0,
            stream_handed: 0,
            stream: 0,
            ends: [None; PROCESS_REGISTRY_CAPACITY],
            progress: Progress {
                creates: 0,
                reads: 0,
                failed: 0,
                in_stream: false,
                overtaking: 0,
                overtaken: 0,
                units: [0; 4],
                compute_ticks: 0,
                over_ns: None,
            },
            many_ends: ManyEnds {
                part: Part::Filling,
                rounds: 0,
                started: 0,
                round_acknowledged: 0,
                round_writes: 0,
                overdue: false,
                passed: 0,
                handed: 0,
                acknowledged: 0,
                longest_wait: 0,
                fewest_flushes: None,
                under_load: 0,
                round_peer: 0,
                peer: 0,
                fewest_peer: None,
                most_tracked: 0,
            },
            full_disk: FullDisk {
                wanted: false,
                started: 0,
                ready: false,
                waves: 0,
                wave: None,
                refused_writes: 0,
            },
        }
    }

    /// The scripts of the file `text`, names with commas between them; `None` if it names another.
    fn named(text: &[u8]) -> Option<[Option<Script>; SCRIPTS_MAX]> {
        let mut scripts = [None; SCRIPTS_MAX];
        for (at, name) in text.split(|byte| *byte == b',').enumerate() {
            *scripts.get_mut(at)? = Some(Script::parse(name)?);
        }
        Some(scripts)
    }

    /// The script that runs, or is next to.
    fn script(&self) -> Option<Script> {
        self.scripts.get(self.at).copied().flatten()
    }

    fn end_script(&mut self, now_ns: u64) {
        *self = Self {
            scripts: self.scripts,
            at: self.at + 1,
            moved_ns: now_ns,
            ..Self::new()
        };
    }

    // --- The programs ---

    fn started(&mut self, pid: u64, role: SlateRole) {
        // There are as many places as processes.
        if let Some(free) = self.programs.iter_mut().find(|place| place.is_none()) {
            *free = Some(Program {
                pid,
                role,
                step: None,
                waits: false,
                released: false,
                passed: false,
            });
        }
    }

    fn program(&mut self, pid: u64) -> Option<&mut Program> {
        let mut programs = self.programs.iter_mut().flatten();
        programs.find(|program| program.pid == pid)
    }

    fn of_role(&self, role: SlateRole) -> impl Iterator<Item = &Program> {
        let programs = self.programs.iter().flatten();
        programs.filter(move |program| program.role == role)
    }

    fn role_of(&self, pid: u64) -> Option<SlateRole> {
        let mut programs = self.programs.iter().flatten();
        Some(programs.find(|program| program.pid == pid)?.role)
    }

    /// The process `pid` is gone.
    fn gone(&mut self, pid: u64) -> Result<(), Failure> {
        for place in &mut self.programs {
            if let Some(program) = place.filter(|program| program.pid == pid) {
                *place = None;
                if !program.passed {
                    return Err(Failure::NoVerdict(program.role, pid));
                }
                if program.role == SlateRole::Holder {
                    self.many_ends.passed += 1;
                    if let Some(wave) = &mut self.full_disk.wave {
                        wave.passed += 1;
                    }
                }
            }
        }
        Ok(())
    }

    /// Lets `count` of the holders that wait go.
    fn release(&mut self, count: u64) {
        let programs = self.programs.iter_mut().flatten();
        let holders =
            programs.filter(|program| program.role == SlateRole::Holder && !program.released);
        for holder in holders.take(count as usize) {
            holder.released = true;
        }
    }

    /// The script has moved on lately: a request was answered, or a wave has not taken too long.
    fn check_time(&self, now_ns: u64) -> Result<(), Failure> {
        let since_ns = match self.full_disk.wave {
            Some(wave) => wave.since_ns,
            None => self.moved_ns,
        };
        if now_ns.saturating_sub(since_ns) > SLATE_CLEANUP_LIMIT_NS {
            return Err(Failure::Stalled);
        }
        Ok(())
    }

    // --- The idle thread's step ---

    /// What to do next, with the service `quiet` or not and every process waiting or gone.
    fn step(&mut self, quiet: bool, now_ns: u64) -> Result<Next, Failure> {
        let Some(script) = self.script() else {
            return Ok(Next::Done);
        };
        if !self.begun {
            if !quiet {
                return Ok(Next::Nothing);
            }
            self.begun = true;
            (self.began_ns, self.moved_ns) = (now_ns, now_ns);
        }
        if let Some(role) = script.first().get(self.first_started) {
            self.first_started += 1;
            return Ok(Next::Start(*role));
        }
        if self.many_ends.overdue {
            // The stream was told that it is over. The ends may never be finished.
            return match self.of_role(SlateRole::Stream).next() {
                Some(_) => Ok(Next::Nothing),
                None => Err(Failure::EndOverdue),
            };
        }
        if self.programs.iter().all(Option::is_none) {
            return Ok(Next::EndScript);
        }
        match script {
            Script::Progress => Ok(Next::Nothing),
            Script::ManyEnds => Ok(self.step_many_ends()),
            Script::FullDisk => Ok(self.step_full_disk(quiet)),
        }
    }

    /// Whether every holder that was started and not released waits.
    fn holders_wait(&self) -> bool {
        self.of_role(SlateRole::Holder).all(|holder| holder.waits)
    }

    fn step_many_ends(&mut self) -> Next {
        let holders_wait = self.holders_wait();
        let holders_gone = self.of_role(SlateRole::Holder).next().is_none();
        let peer_waits = self.of_role(SlateRole::Peer).all(|peer| peer.waits);
        let ends = &mut self.many_ends;
        match ends.part {
            Part::Filling if !peer_waits || !holders_wait => {}
            Part::Filling if ends.started < ROUND_PROGRAMS => {
                ends.started += 1;
                return Next::Start(SlateRole::Holder);
            }
            Part::Filling => {
                ends.part = Part::Ending;
                (ends.round_acknowledged, ends.round_writes) = (0, 0);
                ends.round_peer = 0;
                self.release(ROUND_PROGRAMS);
                return Next::Wake;
            }
            Part::Ending
                if ends.round_acknowledged >= ROUND_PROGRAMS
                    && holders_gone
                    && ends.round_writes > 0 =>
            {
                ends.rounds += 1;
                ends.started = 0;
                let least = ends.fewest_peer.unwrap_or(u64::MAX);
                ends.fewest_peer = Some(least.min(ends.round_peer));
                ends.part = if ends.rounds == SLATE_ENDING_ROUNDS {
                    Part::Closing
                } else {
                    Part::Filling
                };
            }
            Part::Ending | Part::Closing => {}
        }
        Next::Nothing
    }

    fn step_full_disk(&mut self, quiet: bool) -> Next {
        let holders_wait = self.holders_wait();
        let releasing = self
            .of_role(SlateRole::Holder)
            .any(|holder| holder.released);
        let disk = &mut self.full_disk;
        if disk.wanted && !disk.ready && holders_wait {
            if disk.started < SLATE_WAVES * SLATE_WAVE_PROGRAMS {
                disk.started += 1;
                return Next::Start(SlateRole::Holder);
            }
            disk.ready = true;
            return Next::Wake;
        }
        let last = disk.waves + 1 == SLATE_WAVES;
        let Some(wave) = &mut disk.wave else {
            return Next::Nothing;
        };
        let (part, count) = match wave.part {
            WavePart::Settling if quiet && last => (WavePart::FirstEnd, 1),
            WavePart::Settling if quiet => (WavePart::Ending, SLATE_WAVE_PROGRAMS),
            WavePart::Suspended => (WavePart::LaterEnds, SLATE_WAVE_PROGRAMS - 1),
            WavePart::Ending if quiet && !releasing && wave.acknowledged >= SLATE_WAVE_PROGRAMS => {
                return Next::EndWave;
            }
            _ => return Next::Nothing,
        };
        wave.part = part;
        self.release(count);
        Next::Wake
    }

    fn end_wave(&mut self, now_ns: u64) {
        let disk = &mut self.full_disk;
        disk.waves += 1;
        disk.wave = None;
        disk.refused_writes = 0;
        self.moved_ns = now_ns;
    }

    // --- The programs' asks ---

    fn stream_is_over(&self) -> bool {
        let enough = self.stream >= SLATE_STREAM_WRITES;
        match self.script() {
            Some(Script::ManyEnds) => {
                self.many_ends.overdue || self.many_ends.part == Part::Closing && enough
            }
            _ => enough,
        }
    }

    /// What `pid` is told. `EAGAIN` in an ask of [`may_sleep`]: it waits.
    fn answer(&mut self, pid: u64, ask: SlateAsk, argument: u64, quiet: bool, now_ns: u64) -> u64 {
        let Some(program) = self.program(pid).map(|program| *program) else {
            return STATUS_EINVAL;
        };
        let over = self.stream_is_over();
        let waits_unless = |done: bool| if done { 0 } else { STATUS_EAGAIN };
        let answer = match (program.role, ask) {
            (_, SlateAsk::Quiet) => waits_unless(quiet),
            (SlateRole::Holder, SlateAsk::Release) => waits_unless(program.released),
            (SlateRole::Stream, SlateAsk::StreamNext) if over => SLATE_STREAM_OVER,
            (SlateRole::Stream, SlateAsk::StreamNext) => SLATE_STREAM_GOES_ON,
            (SlateRole::Peer | SlateRole::Compute, SlateAsk::StreamRuns) if over => {
                SLATE_STREAM_OVER
            }
            (SlateRole::Compute, SlateAsk::StreamRuns) => {
                // None before the first write is handed out.
                if let Some(written) = self.stream_handed.checked_sub(1) {
                    let quarter = written.min(SLATE_STREAM_WRITES - 1) * 4 / SLATE_STREAM_WRITES;
                    self.progress.units[quarter as usize] += 1;
                }
                SLATE_TURN_CREATE
            }
            (SlateRole::Peer, SlateAsk::StreamRuns) => match self.script() {
                Some(Script::ManyEnds) => {
                    let ends = &self.many_ends;
                    if ends.part == Part::Filling && ends.round_writes > 0 {
                        STATUS_EAGAIN
                    } else {
                        SLATE_TURN_OVERWRITE
                    }
                }
                _ => SLATE_TURN_CREATE,
            },
            (SlateRole::Fill, SlateAsk::HoldersReady) => {
                self.full_disk.wanted = true;
                waits_unless(self.full_disk.ready)
            }
            (SlateRole::Fill, SlateAsk::EndWave) => self.wave_asked(argument, now_ns),
            _ => STATUS_EINVAL,
        };
        if let Some(program) = self.program(pid) {
            program.waits = answer == STATUS_EAGAIN && may_sleep(ask);
        }
        answer
    }

    fn wave_asked(&mut self, number: u64, now_ns: u64) -> u64 {
        let disk = &mut self.full_disk;
        if (1..=disk.waves).contains(&number) {
            return 0;
        }
        if !disk.ready || number != disk.waves + 1 || number > SLATE_WAVES {
            return STATUS_EINVAL;
        }
        disk.wave.get_or_insert(Wave::new(now_ns));
        STATUS_EAGAIN
    }

    // --- What the service does ---

    /// The service was handed `served`. `peer_waits`: a request of the peer is in the queue.
    fn handed(&mut self, served: Served, peer_waits: bool, tracked: u64) {
        self.served = Some(served);
        let ends = &mut self.many_ends;
        ends.most_tracked = ends.most_tracked.max(tracked);
        if let Some(wave) = &mut self.full_disk.wave {
            wave.requests += 1;
        }
        let progress = &mut self.progress;
        match self
            .programs
            .iter()
            .flatten()
            .find(|program| program.pid == served.client)
            .map(|program| program.role)
        {
            Some(SlateRole::Stream) => {
                self.stream_handed += u64::from(served.op == V2Op::WriteAt);
                progress.overtaking += u64::from(peer_waits);
                progress.overtaken = progress.overtaken.max(progress.overtaking);
            }
            Some(SlateRole::Peer) => {
                progress.overtaking = 0;
                progress.in_stream = self.stream_handed > 0;
            }
            _ => {}
        }
    }

    /// The service answered `served` with `status`.
    fn answered(&mut self, served: Served, status: V2Status, now_ns: u64) {
        self.completions += 1;
        self.moved_ns = now_ns;
        let completions = self.completions;
        self.many_ends.overdue |= self.script() == Some(Script::ManyEnds)
            && self
                .ends
                .iter()
                .flatten()
                .any(|end| completions - end.completions >= OVERDUE);
        let ok = status == V2Status::Ok;
        match (self.role_of(served.client), served.op) {
            (Some(SlateRole::Stream), V2Op::WriteAt) if ok => {
                self.stream += 1;
                if self.stream == SLATE_STREAM_WRITES {
                    self.progress.over_ns = Some(now_ns);
                }
            }
            (Some(SlateRole::Peer), _) if !ok => self.progress.failed += 1,
            (Some(SlateRole::Peer), op) => {
                // The last write of Q3's stream is not handed out yet.
                let counts = self.progress.in_stream && self.stream_handed < SLATE_STREAM_WRITES;
                match op {
                    V2Op::CreateFile => self.progress.creates += u64::from(counts),
                    V2Op::ReadAt => self.progress.reads += u64::from(counts),
                    V2Op::WriteAt => {
                        let ends = &mut self.many_ends;
                        ends.round_writes += 1;
                        let waited_for =
                            ends.part == Part::Ending && ends.round_acknowledged < ROUND_PROGRAMS;
                        ends.round_peer += u64::from(waited_for);
                        ends.peer += u64::from(waited_for);
                    }
                    _ => {}
                }
            }
            (Some(SlateRole::Fill), V2Op::WriteAt) if status == V2Status::NoSpace => {
                self.full_disk.refused_writes += 1;
            }
            _ => {}
        }
    }

    /// `SERVICE_NEXT` answered "timed out". `real`: the service had waited until its deadline.
    fn timed_out(&mut self, real: bool) {
        self.timed_out += 1;
        let Some(wave) = &mut self.full_disk.wave else {
            return;
        };
        wave.real_waits += u64::from(real);
        match wave.part {
            WavePart::FirstTaken => wave.part = WavePart::Suspending,
            WavePart::Waits if real => {
                wave.waits_while_failing += 1;
                if wave.waits_while_failing == FAILING_WAITS {
                    wave.part = WavePart::Ending;
                }
            }
            _ => {}
        }
    }

    fn end_handed(&mut self, session: u64) {
        if let Some(wave) = &mut self.full_disk.wave {
            wave.handed += 1;
            wave.part = match wave.part {
                WavePart::FirstEnd => WavePart::FirstTaken,
                WavePart::LaterEnds if wave.handed == SLATE_WAVE_PROGRAMS => WavePart::Waits,
                part => part,
            };
        } else if self.many_ends.part == Part::Ending {
            self.many_ends.handed += 1;
            if let Some(free) = self.ends.iter_mut().find(|place| place.is_none()) {
                *free = Some(End {
                    session,
                    completions: self.completions,
                    flushes: self.flushes,
                    timed_out: self.timed_out,
                });
            }
        }
    }

    /// The service acknowledged the end of `session`, which it had.
    fn end_done(&mut self, session: u64) {
        if let Some(wave) = &mut self.full_disk.wave {
            wave.acknowledged += 1;
            wave.acknowledged_while_failing += u64::from(wave.reads_fail());
            return;
        }
        let handed = |place: &&mut Option<End>| place.is_some_and(|end| end.session == session);
        let Some(end) = self.ends.iter_mut().find(handed).and_then(Option::take) else {
            return;
        };
        let flushes = self.flushes - end.flushes;
        let ends = &mut self.many_ends;
        ends.acknowledged += 1;
        ends.round_acknowledged += 1;
        ends.longest_wait = ends.longest_wait.max(self.completions - end.completions);
        ends.fewest_flushes = Some(
            ends.fewest_flushes
                .map_or(flushes, |least| least.min(flushes)),
        );
        ends.under_load += u64::from(self.timed_out == end.timed_out);
    }

    fn reported(&mut self, code: Option<StorageReportCode>) {
        if code != Some(StorageReportCode::HousekeepingSuspended) {
            return;
        }
        if let Some(wave) = &mut self.full_disk.wave {
            wave.suspended += 1;
            if wave.part == WavePart::Suspending {
                wave.part = WavePart::Suspended;
            }
        }
    }

    /// A block request of the service; `true` if it is to fail. One that waits for the device is seen
    /// again at each entry of its syscall, `resuming`, and counts once.
    fn block_request(&mut self, operation: BlockTransportOp, resuming: bool) -> bool {
        if resuming {
            return false;
        }
        if operation == BlockTransportOp::Flush && self.served.is_none() {
            self.flushes += 1;
        }
        let wave = self.full_disk.wave.as_mut();
        let Some(wave) = wave.filter(|wave| wave.reads_fail()) else {
            return false;
        };
        match operation {
            BlockTransportOp::Read => {
                wave.failed_reads += 1;
                true
            }
            BlockTransportOp::Write => {
                wave.writes_while_failing += 1;
                false
            }
            BlockTransportOp::Flush | BlockTransportOp::Geometry => false,
        }
    }

    // --- The figures ---

    /// The figures of what runs now; `None` if there are none yet.
    fn figures(&self, refused: Refused, now_ns: u64) -> Option<Figures<'_>> {
        let script = self.script().filter(|_| self.begun)?;
        if script == Script::FullDisk {
            self.full_disk.wave?;
        }
        Some(Figures {
            script,
            load: self,
            refused,
            now_ns,
        })
    }
}

/// The line the host judges: `xtask/src/slatefs_service_lane.rs` has its fields and their limits.
struct Figures<'a> {
    script: Script,
    load: &'a Load,
    refused: Refused,
    now_ns: u64,
}

impl fmt::Display for Figures<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let load = self.load;
        let refused_clients = self.refused.clients - load.refused_before.clients;
        let refused_sessions = self.refused.sessions - load.refused_before.sessions;
        let us = |since_ns: u64, to_ns: u64| to_ns.saturating_sub(since_ns) / 1_000;
        match self.script {
            Script::Progress => {
                let progress = &load.progress;
                let [first, second, third, fourth] = progress.units;
                write!(
                    f,
                    "{SLATE_PROGRESS_LINE}stream={} peer-creates={} peer-reads={} peer-failed={} \
                     overtaken={} units={first},{second},{third},{fourth} \
                     refused-clients={refused_clients} refused-sessions={refused_sessions} \
                     compute-ticks={} us={}",
                    load.stream,
                    progress.creates,
                    progress.reads,
                    progress.failed,
                    progress.overtaken,
                    progress.compute_ticks,
                    us(load.began_ns, progress.over_ns.unwrap_or(self.now_ns))
                )
            }
            Script::ManyEnds => {
                let ends = &load.many_ends;
                let waiting = load.ends.iter().flatten();
                let waiting = waiting.map(|end| load.completions - end.completions);
                write!(
                    f,
                    "{SLATE_MANY_ENDS_LINE}programs={} handed={} acknowledged={} longest-wait={} \
                     fewest-flushes={} under-load={} stream={} peer={} fewest-peer={} \
                     most-tracked={} refused-clients={refused_clients} \
                     refused-sessions={refused_sessions} us={}",
                    ends.passed,
                    ends.handed,
                    ends.acknowledged,
                    waiting.fold(ends.longest_wait, u64::max),
                    ends.fewest_flushes.unwrap_or(0),
                    ends.under_load,
                    load.stream,
                    ends.peer,
                    ends.fewest_peer.unwrap_or(0),
                    ends.most_tracked,
                    us(load.began_ns, self.now_ns)
                )
            }
            Script::FullDisk => {
                let disk = &load.full_disk;
                let Some(wave) = disk.wave else {
                    return Ok(());
                };
                write!(
                    f,
                    "{SLATE_FULL_DISK_LINE}wave={} programs={} refused-writes={} handed={} \
                     acknowledged={} requests={} failed-reads={} writes-while-failing={} \
                     acknowledged-while-failing={} suspended={} waits-while-failing={} \
                     real-waits={} us={}",
                    disk.waves + 1,
                    wave.passed,
                    disk.refused_writes,
                    wave.handed,
                    wave.acknowledged,
                    wave.requests,
                    wave.failed_reads,
                    wave.writes_while_failing,
                    wave.acknowledged_while_failing,
                    wave.suspended,
                    wave.waits_while_failing,
                    wave.real_waits,
                    us(wave.since_ns, self.now_ns)
                )
            }
        }
    }
}

/// The asks a program may be kept in. One that gets `EAGAIN` in another asks again by itself.
const fn may_sleep(ask: SlateAsk) -> bool {
    matches!(
        ask,
        SlateAsk::Release | SlateAsk::StreamRuns | SlateAsk::HoldersReady | SlateAsk::EndWave
    )
}

// --- The kernel's side ------------------------------------------------------------------------------

/// Which scripts QEMU's [`SLATE_SCRIPTS_FILE`] names. Without that file there is none.
pub(crate) fn read_scripts() {
    let mut text = [0; 64];
    let Some(len) = read_self_test_file(SLATE_SCRIPTS_FILE.as_bytes(), &mut text) else {
        return;
    };
    load().scripts = Load::named(&text[..len])
        .unwrap_or_else(|| fatal_kernel_error("[SLATE] no such load script"));
}

/// Whether this boot has a load script, done or not.
pub(crate) fn has_script() -> bool {
    load().scripts[0].is_some()
}

fn say_figures() {
    if let Some(figures) = load().figures(Refused::now(), monotonic_ns()) {
        kernel_log_fmt(format_args!("{figures}\n"));
    }
}

/// Ends the boot, with the figures there are and what each program did last.
fn fail(failure: Failure) -> ! {
    say_figures();
    for program in load().programs.iter().flatten() {
        kernel_log_fmt(format_args!(
            "[SLATE] {} pid={} waits={} released={} last step {}\n",
            program.role.name(),
            program.pid,
            program.waits,
            program.released,
            program.step.map_or("none", SlateStep::name)
        ));
    }
    kernel_log_fmt(format_args!(
        "[SLATE] FAIL load script {:?}: {failure:?}\n",
        load().script()
    ));
    end_boot(false)
}

/// The storage service is gone while a load script is named.
pub(crate) fn on_service_gone() -> ! {
    fail(Failure::ServiceGone)
}

/// Fails the boot if the script cannot go on: the service is gone, a program ended without a verdict,
/// or nothing has moved for too long.
fn check(now_ns: u64) {
    if service_pid().is_none() {
        fail(Failure::ServiceGone);
    }
    let load = load();
    for pid in load
        .programs
        .map(|program| program.map(|program| program.pid))
    {
        let Some(pid) = pid else { continue };
        if unsafe { process_registry_mut() }.get(pid).is_none() {
            load.gone(pid).unwrap_or_else(|failure| fail(failure));
        }
    }
    load.check_time(now_ns)
        .unwrap_or_else(|failure| fail(failure));
}

/// The idle thread is about to halt. `quiet`: the service waits with no deadline. Whether every
/// script is done.
pub(crate) fn on_idle(quiet: bool) -> bool {
    let now_ns = monotonic_ns();
    if load().moved_ns == 0 {
        load().moved_ns = now_ns;
    }
    check(now_ns);
    loop {
        if !load().begun {
            load().refused_before = Refused::now();
        }
        let next = load()
            .step(quiet, now_ns)
            .unwrap_or_else(|failure| fail(failure));
        match next {
            Next::Nothing => return false,
            Next::Start(role) => {
                let pid = launch(role);
                load().started(pid, role);
            }
            Next::Wake => {
                wake_waiting();
                return false;
            }
            Next::EndScript => {
                say_figures();
                load().end_script(now_ns);
            }
            Next::EndWave => {
                say_figures();
                load().end_wave(now_ns);
                wake_waiting();
                return false;
            }
            Next::Done => return true,
        }
    }
}

/// Serves a call of a load script's program; `false` if the caller is none.
pub(crate) fn handle_call(frame: &mut SyscallContext) -> bool {
    let Ok(pid) = current_process_id() else {
        return false;
    };
    let Some(program) = load().program(pid).map(|program| *program) else {
        return false;
    };
    frame.rax = match SlateCall::decode(frame.rsi, frame.rdx) {
        None => STATUS_EINVAL,
        Some(SlateCall::Report(report)) => {
            reported(program, report);
            0
        }
        Some(SlateCall::Ask(ask, argument)) => {
            let now_ns = monotonic_ns();
            if program.role == SlateRole::Compute {
                // The idle thread does not run beside it.
                check(now_ns);
                let scheduler = unsafe { scheduler_mut() };
                scheduler.charge_current();
                load().progress.compute_ticks = scheduler.cpu_ticks_for_process(pid);
            }
            let answer = load().answer(pid, ask, argument, is_quiet(), now_ns);
            if answer == STATUS_EAGAIN && may_sleep(ask) {
                frame.rax = answer;
                sleep_until_woken(frame);
                return true;
            }
            answer
        }
    };
    true
}

/// `program` reported. The line of each step would be hundreds here: only the last one is kept, for
/// [`fail`].
fn reported(program: Program, report: SlateReport) {
    let Program {
        pid, role, passed, ..
    } = program;
    let Some(program) = load().program(pid) else {
        return;
    };
    if let SlateReport::Step(step) = report {
        program.step = Some(step);
        return;
    }
    kernel_log_fmt(format_args!("{}\n", SlateLine { role, pid, report }));
    match report {
        SlateReport::Passed(of) if of == role && !passed => program.passed = true,
        SlateReport::Passed(_) => fail(Failure::NotItsVerdict(role, pid)),
        SlateReport::Failed(_) => fail(Failure::Failed(role, pid)),
        SlateReport::Step(_) | SlateReport::Figure(..) => {}
    }
}

/// `SERVICE_NEXT` was answered with `frame.rax`, after `slatefs_service::on_service_next`.
pub(crate) fn on_service_next(frame: &SyscallContext) {
    if !has_script() || frame.rax != 1 {
        return;
    }
    let load = load();
    load.served = None;
    if let Some(served) = served_request(frame) {
        let peer = load.of_role(SlateRole::Peer).next();
        let peer_waits = peer.is_some_and(|peer| client_waits(peer.pid));
        load.handed(served, peer_waits, session::tracked_sessions() as u64);
    }
}

/// `SERVICE_NEXT` answered "timed out". `real`: the service had waited until its deadline.
pub(crate) fn on_timed_out(real: bool) {
    load().timed_out(real);
}

/// `SERVICE_COMPLETE`, before the kernel looks at the answer. So this counts what the service answered,
/// and not what the kernel delivered.
pub(crate) fn on_service_complete(frame: &SyscallContext) {
    if !has_script() {
        return;
    }
    let load = load();
    let served = load.served.take();
    let answer = served.and_then(|served| Some((served, answered_status(frame, served.number)?)));
    let Some((served, status)) = answer else {
        fail(Failure::NoAnswer(served));
    };
    load.answered(served, status, monotonic_ns());
}

pub(crate) fn on_session_end_handed(session: u64) {
    load().end_handed(session);
}

/// `done`: the service had that end.
pub(crate) fn on_session_end_done(session: u64, done: bool) {
    if done {
        load().end_done(session);
    }
}

pub(crate) fn on_service_report(code: Option<StorageReportCode>) {
    load().reported(code);
}

/// A block request of the service; `true` if it is to fail.
pub(crate) fn on_block_request(operation: BlockTransportOp, resuming: bool) -> bool {
    load().block_request(operation, resuming)
}

/// As a boot whose [`SLATE_SCRIPTS_FILE`] is `text`.
#[cfg(test)]
pub(crate) fn name_scripts_for_test(text: &str) {
    load().scripts = Load::named(text.as_bytes()).unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::object::ObjectRequestQueue;
    use std::format;
    use std::string::ToString;
    use std::vec::Vec;

    const STREAM: u64 = 11;
    const PEER: u64 = 12;
    const COMPUTE: u64 = 13;
    const FILL: u64 = 14;
    /// The first holder's pid, which is its session too.
    const HOLDERS: u64 = 100;

    use SlateAsk::{EndWave, HoldersReady, Quiet, Release, StreamNext, StreamRuns};

    /// `script` with its first programs running.
    fn running(script: &str) -> Load {
        let mut load = Load::new();
        load.scripts = Load::named(script.as_bytes()).unwrap();
        assert_eq!(load.step(false, 1), Ok(Next::Nothing), "not quiet yet");
        for role in load.script().unwrap().first() {
            assert_eq!(load.step(true, 1), Ok(Next::Start(*role)));
            let pid = match role {
                SlateRole::Stream => STREAM,
                SlateRole::Peer => PEER,
                SlateRole::Compute => COMPUTE,
                _ => FILL,
            };
            load.started(pid, *role);
        }
        load
    }

    fn ask(load: &mut Load, pid: u64, ask: SlateAsk, argument: u64) -> u64 {
        load.answer(pid, ask, argument, true, 1)
    }

    fn hand(load: &mut Load, client: u64, op: V2Op, peer_waits: bool) {
        let served = Served {
            number: 1,
            client,
            op,
        };
        load.handed(served, peer_waits, 17);
    }

    fn complete(load: &mut Load, status: V2Status) {
        let served = load.served.take().unwrap();
        load.answered(served, status, 1);
    }

    fn serve(load: &mut Load, client: u64, op: V2Op, status: V2Status) {
        hand(load, client, op, false);
        complete(load, status);
    }

    fn write(load: &mut Load, client: u64) {
        serve(load, client, V2Op::WriteAt, V2Status::Ok);
    }

    fn flush(load: &mut Load, times: u64) {
        for _ in 0..times {
            assert!(!load.block_request(BlockTransportOp::Flush, false));
        }
    }

    fn exit(load: &mut Load, pid: u64) {
        load.program(pid).unwrap().passed = true;
        assert_eq!(load.gone(pid), Ok(()));
    }

    /// Starts `count` holders from `first` on, each once the last one waits, and only then.
    fn start_holders(load: &mut Load, first: u64, count: u64) {
        for pid in first..first + count {
            assert_eq!(load.step(false, 1), Ok(Next::Start(SlateRole::Holder)));
            load.started(pid, SlateRole::Holder);
            assert_eq!(load.step(false, 1), Ok(Next::Nothing), "it works");
            assert_eq!(ask(load, pid, Release, 0), STATUS_EAGAIN);
        }
    }

    /// Q7 with the first round's holders released.
    fn ending() -> Load {
        let mut load = running("many-ends");
        assert_eq!(ask(&mut load, PEER, StreamRuns, 0), SLATE_TURN_OVERWRITE);
        write(&mut load, PEER);
        assert_eq!(load.step(false, 1), Ok(Next::Nothing), "it may go on yet");
        assert_eq!(ask(&mut load, PEER, StreamRuns, 0), STATUS_EAGAIN);
        start_holders(&mut load, HOLDERS, ROUND_PROGRAMS);
        assert_eq!(load.step(false, 1), Ok(Next::Wake));
        load
    }

    fn figures(load: &Load) -> std::string::String {
        let refused = Refused::default();
        load.figures(refused, 2_000_000).unwrap().to_string()
    }

    fn field(load: &Load, key: &str) -> u64 {
        let line = figures(load);
        let mut fields = line.split(' ');
        let value = fields.find_map(|field| field.strip_prefix(key)?.strip_prefix('='));
        value.unwrap().parse().unwrap()
    }

    #[test]
    fn the_file_names_the_scripts_in_order() {
        let both = [Some(Script::Progress), Some(Script::ManyEnds), None];
        assert_eq!(Load::named(b"progress,many-ends"), Some(both));
        let one = [Some(Script::FullDisk), None, None];
        assert_eq!(Load::named(b"full-disk"), Some(one));
        for wrong in ["", "progress,,many-ends", "progress,", "full disk"] {
            assert_eq!(Load::named(wrong.as_bytes()), None, "{wrong:?}");
        }
    }

    // --- Q3 ---

    #[test]
    fn the_overtaking_counter_reaches_two() {
        let mut load = running("progress");
        write(&mut load, STREAM);
        hand(&mut load, STREAM, V2Op::WriteAt, true);
        assert_eq!(field(&load, "overtaken"), 1);
        hand(&mut load, PEER, V2Op::ReadAt, false);
        hand(&mut load, STREAM, V2Op::WriteAt, true);
        assert_eq!(field(&load, "overtaken"), 1, "another request of the peer");
        hand(&mut load, STREAM, V2Op::WriteAt, true);
        assert_eq!(field(&load, "overtaken"), 2);
        hand(&mut load, PEER, V2Op::ReadAt, false);
        assert_eq!(field(&load, "overtaken"), 2, "the most of them");
    }

    /// What `peer_waits` is read from: queued, and not with the service.
    #[test]
    fn a_client_waits_until_its_request_is_handed_out() {
        use clean_slate_capability::HolderId;
        let mut queue = ObjectRequestQueue::new();
        queue.submit(HolderId(PEER), 1, 1, 1, &[]).unwrap();
        assert!(queue.has_pending(HolderId(PEER)) && !queue.has_pending(HolderId(STREAM)));
        queue.service_next().unwrap();
        assert!(!queue.has_pending(HolderId(PEER)));
    }

    #[test]
    fn only_good_answers_to_the_peer_during_the_stream_count_as_progress() {
        let mut load = running("progress");
        serve(&mut load, PEER, V2Op::CreateFile, V2Status::Ok);
        assert_eq!(field(&load, "peer-creates"), 0, "before the first write");
        write(&mut load, STREAM);
        serve(&mut load, PEER, V2Op::CreateFile, V2Status::Ok);
        serve(&mut load, PEER, V2Op::ReadAt, V2Status::Ok);
        for op in [V2Op::CreateFile, V2Op::ReadAt] {
            serve(&mut load, PEER, op, V2Status::NoSpace);
        }
        let counts =
            |load: &Load| ["peer-creates", "peer-reads", "peer-failed"].map(|key| field(load, key));
        assert_eq!(counts(&load), [1, 1, 2]);
        for _ in 2..SLATE_STREAM_WRITES {
            write(&mut load, STREAM);
        }
        serve(&mut load, PEER, V2Op::ReadAt, V2Status::Ok);
        assert_eq!(counts(&load), [1, 2, 2]);
        write(&mut load, STREAM);
        serve(&mut load, PEER, V2Op::ReadAt, V2Status::Ok);
        assert_eq!(counts(&load), [1, 2, 2], "after the last write");
    }

    #[test]
    fn the_stream_is_over_after_its_last_good_write_and_units_count_by_quarter() {
        let mut load = running("progress");
        let unit = |load: &mut Load| ask(load, COMPUTE, StreamRuns, 0);
        assert_eq!(unit(&mut load), SLATE_TURN_CREATE);
        serve(&mut load, STREAM, V2Op::CreateFile, V2Status::Ok);
        assert_eq!(load.progress.units, [0; 4], "before the first write");
        for number in 1..=SLATE_STREAM_WRITES {
            assert_eq!(ask(&mut load, STREAM, StreamNext, 0), SLATE_STREAM_GOES_ON);
            assert_eq!(ask(&mut load, PEER, StreamRuns, 0), SLATE_TURN_CREATE);
            hand(&mut load, STREAM, V2Op::WriteAt, false);
            if [1, 32, 33, 96, 97, 128].contains(&number) {
                assert_ne!(unit(&mut load), SLATE_STREAM_OVER);
            }
            complete(&mut load, V2Status::Ok);
        }
        assert_eq!(load.progress.units, [2, 1, 1, 2]);
        assert_eq!(ask(&mut load, STREAM, StreamNext, 0), SLATE_STREAM_OVER);
        assert_eq!(ask(&mut load, PEER, StreamRuns, 0), SLATE_STREAM_OVER);
        assert_eq!(unit(&mut load), SLATE_STREAM_OVER);
        assert_eq!(load.progress.units, [2, 1, 1, 2]);
        for pid in [STREAM, PEER, COMPUTE] {
            assert_eq!(load.step(true, 1), Ok(Next::Nothing));
            exit(&mut load, pid);
        }
        assert_eq!(load.step(true, 1), Ok(Next::EndScript));
        load.end_script(2);
        assert_eq!(load.step(true, 2), Ok(Next::Done));
    }

    #[test]
    fn a_script_that_does_not_go_on_has_stalled() {
        let mut load = running("progress");
        write(&mut load, STREAM);
        assert_eq!(load.check_time(1 + SLATE_CLEANUP_LIMIT_NS), Ok(()));
        let late = 2 + SLATE_CLEANUP_LIMIT_NS;
        assert_eq!(load.check_time(late), Err(Failure::Stalled));
        hand(&mut load, PEER, V2Op::ReadAt, false);
        let served = load.served.take().unwrap();
        load.answered(served, V2Status::Ok, late);
        assert_eq!(load.check_time(late), Ok(()));
    }

    #[test]
    fn a_program_without_a_verdict_fails_the_boot() {
        let mut load = running("progress");
        let failure = Failure::NoVerdict(SlateRole::Peer, PEER);
        assert_eq!(load.gone(PEER), Err(failure));
    }

    // --- Q7 ---

    #[test]
    fn many_ends_go_through_their_rounds() {
        let mut load = ending();
        for round in 0..SLATE_ENDING_ROUNDS {
            let first = HOLDERS + round * ROUND_PROGRAMS;
            if round > 0 {
                start_holders(&mut load, first, ROUND_PROGRAMS);
                assert_eq!(load.step(false, 1), Ok(Next::Wake));
            }
            assert_eq!(ask(&mut load, PEER, StreamRuns, 0), SLATE_TURN_OVERWRITE);
            for pid in first..first + ROUND_PROGRAMS {
                assert_eq!(ask(&mut load, pid, Release, 0), 0);
                exit(&mut load, pid);
                load.end_handed(pid);
            }
            for pid in first..first + ROUND_PROGRAMS - 1 {
                flush(&mut load, 6);
                load.end_done(pid);
            }
            write(&mut load, PEER);
            assert_eq!(load.step(false, 1), Ok(Next::Nothing));
            assert_eq!(load.many_ends.part, Part::Ending, "one is not finished");
            flush(&mut load, 6);
            load.end_done(first + ROUND_PROGRAMS - 1);
            assert_eq!(load.step(false, 1), Ok(Next::Nothing));
            assert_eq!(load.many_ends.rounds, round + 1);
            if round + 1 < SLATE_ENDING_ROUNDS {
                assert_eq!(load.step(false, 1), Ok(Next::Nothing), "the peer may write");
                assert_eq!(ask(&mut load, PEER, StreamRuns, 0), STATUS_EAGAIN);
            }
        }
        assert_eq!(
            ask(&mut load, STREAM, StreamNext, 0),
            SLATE_STREAM_GOES_ON,
            "too few writes"
        );
        for _ in 0..SLATE_STREAM_WRITES {
            write(&mut load, STREAM);
        }
        assert_eq!(ask(&mut load, STREAM, StreamNext, 0), SLATE_STREAM_OVER);
        assert_eq!(ask(&mut load, PEER, StreamRuns, 0), SLATE_STREAM_OVER);
        exit(&mut load, STREAM);
        exit(&mut load, PEER);
        assert_eq!(load.step(false, 1), Ok(Next::EndScript));
        assert_eq!(
            figures(&load),
            "[SLATE] many-ends programs=60 handed=60 acknowledged=60 longest-wait=1 \
             fewest-flushes=6 under-load=60 stream=128 peer=4 fewest-peer=1 \
             most-tracked=17 refused-clients=0 refused-sessions=0 us=1999"
        );
    }

    /// The next round waits for a write of the peer in this one. Only one made while an end was
    /// waited for is printed.
    #[test]
    fn a_round_is_not_over_before_the_peer_has_written_in_it() {
        let mut load = ending();
        assert_eq!(field(&load, "peer"), 0, "the write before the round");
        for pid in HOLDERS..HOLDERS + ROUND_PROGRAMS {
            exit(&mut load, pid);
            load.end_handed(pid);
            load.end_done(pid);
        }
        serve(&mut load, PEER, V2Op::WriteAt, V2Status::NoSpace);
        assert_eq!(load.step(false, 1), Ok(Next::Nothing));
        assert_eq!(load.many_ends.rounds, 0, "no good write yet");
        write(&mut load, PEER);
        assert_eq!(load.step(false, 1), Ok(Next::Nothing));
        assert_eq!(load.many_ends.rounds, 1);
        assert_eq!(field(&load, "peer"), 0, "no end waited any more");
    }

    /// Writes in one round do not make up for another's, before it or after it, and a round counts once
    /// it is done.
    #[test]
    fn a_round_without_a_write_beside_its_ends_gives_0() {
        let mut load = ending();
        let counts = |load: &Load| ["peer", "fewest-peer"].map(|key| field(load, key));
        for round in 0..3 {
            let first = HOLDERS + round * ROUND_PROGRAMS;
            if round > 0 {
                start_holders(&mut load, first, ROUND_PROGRAMS);
                assert_eq!(load.step(false, 1), Ok(Next::Wake));
            }
            for pid in first..first + ROUND_PROGRAMS {
                exit(&mut load, pid);
                load.end_handed(pid);
            }
            if round != 1 {
                (0..5).for_each(|_| write(&mut load, PEER));
                let total = [5, 0, 10][round as usize];
                assert_eq!(counts(&load), [total, 0]);
            }
            (first..first + ROUND_PROGRAMS).for_each(|pid| load.end_done(pid));
            if round == 1 {
                write(&mut load, PEER);
                assert_eq!(counts(&load), [5, 5], "not done yet");
            }
            assert_eq!(load.step(false, 1), Ok(Next::Nothing));
            assert_eq!(load.many_ends.rounds, round + 1);
            assert_eq!(ask(&mut load, PEER, StreamRuns, 0), STATUS_EAGAIN);
            assert_eq!(counts(&load), [[5, 5], [5, 0], [10, 0]][round as usize]);
        }
    }

    #[test]
    fn a_flush_counts_once_and_only_outside_a_request() {
        let mut load = ending();
        let flushes = |load: &mut Load, session: u64, between: &dyn Fn(&mut Load)| {
            load.many_ends.fewest_flushes = None;
            load.end_handed(session);
            between(load);
            load.end_done(session);
            field(load, "fewest-flushes")
        };
        assert_eq!(flushes(&mut load, 1, &|_| {}), 0, "acknowledged at once");
        let client_commits = |load: &mut Load| {
            for _ in 0..2 {
                hand(load, STREAM, V2Op::WriteAt, false);
                flush(load, 3);
                complete(load, V2Status::Ok);
            }
        };
        assert_eq!(flushes(&mut load, 2, &client_commits), 0);
        let one = |load: &mut Load| {
            for resuming in [false, true, true] {
                load.block_request(BlockTransportOp::Flush, resuming);
            }
        };
        assert_eq!(flushes(&mut load, 3, &one), 1, "seen three times");
    }

    #[test]
    fn an_end_is_under_load_if_no_call_timed_out_before_it_was_finished() {
        let mut load = ending();
        load.timed_out(false);
        load.end_handed(1);
        load.end_handed(2);
        load.end_done(1);
        load.timed_out(false);
        load.end_done(2);
        load.end_done(3);
        assert_eq!(field(&load, "under-load"), 1);
        assert_eq!(field(&load, "acknowledged"), 2, "one was never handed out");
    }

    #[test]
    fn the_stream_stops_at_twice_the_bound() {
        let mut load = ending();
        load.end_handed(HOLDERS);
        for _ in 1..OVERDUE {
            write(&mut load, STREAM);
        }
        assert_eq!(ask(&mut load, STREAM, StreamNext, 0), SLATE_STREAM_GOES_ON);
        write(&mut load, STREAM);
        assert_eq!(field(&load, "longest-wait"), OVERDUE);
        assert_eq!(ask(&mut load, STREAM, StreamNext, 0), SLATE_STREAM_OVER);
        assert_eq!(ask(&mut load, PEER, StreamRuns, 0), SLATE_STREAM_OVER);
        assert_eq!(load.step(false, 1), Ok(Next::Nothing), "it runs still");
        exit(&mut load, STREAM);
        assert_eq!(load.step(false, 1), Err(Failure::EndOverdue));
        for pid in (HOLDERS..HOLDERS + ROUND_PROGRAMS).chain([PEER]) {
            exit(&mut load, pid);
        }
        assert_eq!(load.step(false, 1), Err(Failure::EndOverdue));
    }

    // --- Q6 ---

    const READ: BlockTransportOp = BlockTransportOp::Read;

    /// Q6 up to where `fill` sleeps in its ask for wave 1.
    fn first_wave() -> Load {
        let mut load = running("full-disk");
        serve(&mut load, FILL, V2Op::WriteAt, V2Status::NoSpace);
        assert_eq!(ask(&mut load, FILL, EndWave, 1), STATUS_EINVAL);
        assert_eq!(load.step(true, 1), Ok(Next::Nothing), "not asked for yet");
        assert_eq!(ask(&mut load, FILL, HoldersReady, 0), STATUS_EAGAIN);
        start_holders(&mut load, HOLDERS, SLATE_WAVES * SLATE_WAVE_PROGRAMS);
        assert_eq!(load.step(true, 1), Ok(Next::Wake));
        assert_eq!(ask(&mut load, FILL, HoldersReady, 0), 0);
        serve(&mut load, FILL, V2Op::WriteAt, V2Status::NoSpace);
        assert_eq!(ask(&mut load, FILL, EndWave, 2), STATUS_EINVAL);
        assert_eq!(ask(&mut load, FILL, EndWave, 1), STATUS_EAGAIN);
        load
    }

    fn released(load: &mut Load) -> Vec<u64> {
        let pids = HOLDERS..HOLDERS + 8;
        pids.filter(|pid| ask(load, *pid, Release, 0) == 0)
            .collect()
    }

    /// Q6 up to where `fill` sleeps in its ask for wave 2.
    fn last_wave() -> Load {
        let mut load = first_wave();
        assert_eq!(load.step(false, 1), Ok(Next::Nothing), "not quiet");
        assert_eq!(released(&mut load), []);
        assert_eq!(load.step(true, 1), Ok(Next::Wake));
        let first = released(&mut load);
        assert_eq!(first, [100, 101, 102, 103]);
        for pid in first {
            exit(&mut load, pid);
            load.end_handed(pid);
            load.timed_out(true);
            assert!(!load.block_request(READ, false));
            assert_eq!(load.step(true, 1), Ok(Next::Nothing));
            load.end_done(pid);
        }
        assert_eq!(load.step(false, 1), Ok(Next::Nothing), "not quiet");
        assert_eq!(load.step(true, 1), Ok(Next::EndWave));
        assert_eq!(
            figures(&load),
            "[SLATE] full-disk wave=1 programs=4 refused-writes=2 handed=4 acknowledged=4 \
             requests=0 failed-reads=0 writes-while-failing=0 acknowledged-while-failing=0 \
             suspended=0 waits-while-failing=0 real-waits=4 us=1999"
        );
        load.end_wave(1);
        assert!(load.figures(Refused::default(), 1).is_none());
        assert_eq!(ask(&mut load, FILL, EndWave, 1), 0);
        serve(&mut load, FILL, V2Op::WriteAt, V2Status::NoSpace);
        assert_eq!(ask(&mut load, FILL, EndWave, 2), STATUS_EAGAIN);
        load
    }

    #[test]
    fn the_steps_of_the_fault_go_in_order() {
        let suspended = Some(StorageReportCode::HousekeepingSuspended);
        let mut load = last_wave();
        load.timed_out(true);
        assert!(!load.block_request(READ, false), "a: nothing released");
        assert_eq!(load.step(true, 1), Ok(Next::Wake));
        assert_eq!(released(&mut load), [104]);
        exit(&mut load, 104);
        load.timed_out(true);
        assert!(!load.block_request(READ, false), "a: the end is not out");
        load.end_handed(104);
        assert!(!load.block_request(READ, false), "a: its own commit");
        load.reported(Some(StorageReportCode::Reopened));
        load.timed_out(false);
        for resuming in [false, true, true] {
            assert_eq!(load.block_request(READ, resuming), !resuming);
        }
        assert!(!load.block_request(BlockTransportOp::Flush, false));
        assert_eq!(field(&load, "failed-reads"), 1, "seen three times");
        load.timed_out(true);
        assert_eq!(load.step(false, 1), Ok(Next::Nothing), "b: no report yet");
        load.reported(suspended);
        assert_eq!(load.step(false, 1), Ok(Next::Wake));
        assert_eq!(released(&mut load), [105, 106, 107]);
        load.timed_out(true);
        for pid in [105, 106, 107] {
            exit(&mut load, pid);
            assert!(load.block_request(READ, false), "c");
            load.end_handed(pid);
        }
        assert_eq!(field(&load, "waits-while-failing"), 0);
        for wait in 1..=FAILING_WAITS {
            load.timed_out(false);
            assert!(load.block_request(READ, false), "d: wait {wait}");
            load.timed_out(true);
        }
        assert!(!load.block_request(READ, false), "e");
        for pid in 104..108 {
            assert_eq!(load.step(true, 1), Ok(Next::Nothing));
            load.end_done(pid);
        }
        load.timed_out(true);
        assert_eq!(load.step(true, 1), Ok(Next::EndWave));
        assert_eq!(
            figures(&load),
            "[SLATE] full-disk wave=2 programs=4 refused-writes=1 handed=4 acknowledged=4 \
             requests=0 failed-reads=7 writes-while-failing=0 acknowledged-while-failing=0 \
             suspended=1 waits-while-failing=3 real-waits=8 us=1999"
        );
        load.end_wave(1);
        assert_eq!(ask(&mut load, FILL, EndWave, 2), 0);
        assert_eq!(ask(&mut load, FILL, EndWave, 3), STATUS_EINVAL);
        assert_eq!(ask(&mut load, FILL, Quiet, 0), 0);
        exit(&mut load, FILL);
        assert_eq!(load.step(true, 1), Ok(Next::EndScript));
    }

    #[test]
    fn what_goes_on_while_reads_fail_is_counted() {
        let mut load = last_wave();
        load.step(true, 1).unwrap();
        load.end_handed(104);
        load.timed_out(false);
        assert!(!load.block_request(BlockTransportOp::Write, false));
        assert!(!load.block_request(BlockTransportOp::Write, true));
        load.end_done(104);
        hand(&mut load, FILL, V2Op::ReadAt, false);
        let keys = [
            "writes-while-failing",
            "acknowledged-while-failing",
            "requests",
        ];
        assert_eq!(keys.map(|key| field(&load, key)), [1; 3]);
    }

    /// Requests are none in a wave, so it has a limit of its own.
    #[test]
    fn a_wave_that_takes_too_long_has_stalled() {
        let mut load = first_wave();
        write(&mut load, FILL);
        load.moved_ns = 2 * SLATE_CLEANUP_LIMIT_NS;
        assert_eq!(load.check_time(1 + SLATE_CLEANUP_LIMIT_NS), Ok(()));
        let late = load.check_time(2 + SLATE_CLEANUP_LIMIT_NS);
        assert_eq!(late, Err(Failure::Stalled));
    }

    // --- All ---

    #[test]
    fn a_program_gets_an_answer_only_to_the_asks_of_its_role() {
        let mut load = running("progress");
        for (pid, wrong) in [
            (STREAM, StreamRuns),
            (PEER, StreamNext),
            (COMPUTE, Release),
            (STREAM, EndWave),
            (99, StreamNext),
        ] {
            assert_eq!(
                ask(&mut load, pid, wrong, 1),
                STATUS_EINVAL,
                "{pid} {wrong:?}"
            );
        }
    }

    #[test]
    fn the_figures_of_q3_are_as_the_host_reads_them() {
        let mut load = running("progress");
        load.stream = 128;
        load.progress = Progress {
            creates: 1,
            reads: 31,
            overtaken: 1,
            units: [1, 2, 3, 4],
            compute_ticks: 700,
            over_ns: Some(5_001),
            ..Progress::default()
        };
        load.refused_before = Refused {
            clients: 2,
            sessions: 3,
        };
        let refused = Refused {
            clients: 3,
            sessions: 5,
        };
        assert_eq!(
            format!("{}", load.figures(refused, 9_000).unwrap()),
            "[SLATE] progress stream=128 peer-creates=1 peer-reads=31 peer-failed=0 \
             overtaken=1 units=1,2,3,4 refused-clients=1 refused-sessions=2 compute-ticks=700 \
             us=5"
        );
    }
}
