//! #550, #719: the memory gate's run with real programs (`--run real-programs`): the storage probe's
//! `session` role, as many at once as the process table takes, again and again. It covers what the
//! feeder (`slatefs_feeder`) goes past: the kernel's request queue, its session table and the
//! clients' pinned buffers.
//!
//! One program lists the whole folder first and one more last. Each round between them starts
//! programs until no process is free, lets them go once all of them have done their work and wait
//! ([`SlateAsk::Release`]), and starts the next when all are gone, whatever the service still has to
//! clean up after them.
//!
//! The programs of a round start in groups of [`GROUP`], the next once the last one's have done their
//! work. The kernel admits two client requests at a time and keeps no turn for the rest, which are
//! told to try again. So more than two compete, but never with new ones without end. MEASURED on a
//! loaded PC: with all 23 working at once, or four with each replaced as it finished, one was told to
//! try again for 10 seconds, the most a role takes (`SLATE_RETRY_LIMIT_NS`), and failed.
//!
//! A program that waits for its release sleeps in the kernel ([`handle_call`]). The kernel has 16
//! work sets to sleep on, so with more waiting the others would look at the clock for their whole
//! time slice, and the service would hardly run.
//!
//! The requests are counted as the service answers them, not as the programs say.

use crate::arch::x86_64::interrupt_context::SyscallContext;
use crate::capability::object::session;
use crate::diagnostics::log::kernel_log_fmt;
use crate::diagnostics::qemu::fatal_kernel_error;
use crate::limits::PROCESS_REGISTRY_CAPACITY;
use crate::mm::user_access::copy_from_user;
use crate::process::{current_process_id, process_registry_mut};
use crate::sched::wait::{
    block_current_thread_with_resume, wake_all_registered, BlockedResume, Deadline, WaitKey,
};
use crate::selftest::slatefs_feeder::say;
use crate::selftest::slatefs_service::{allocator, end_boot};
use crate::service::control::ServiceLifecycleController;
use crate::service::service_lifecycle_controller_mut;
use crate::service::spawn::launch_slatefs_probe;
use crate::sync::global_cell::GlobalCell;
use crate::time::monotonic_ns;
use clean_slate_capability::syscall_abi::SYSCALL_NR_CAP_GRANT;
use clean_slate_native_abi::object::OBJECT_STATUS_OK;
use clean_slate_native_abi::status::{STATUS_EAGAIN, STATUS_EINVAL};
use clean_slate_native_abi::storage_v2::{
    V2Completion, V2Header, V2Op, V2Status, OBJECT_OP_V2_REQUEST, V2_COMPLETION_BYTES,
    V2_HEADER_BYTES,
};
use clean_slate_service_fixtures::slatefs_gate_lines::{
    ListedAt, Listing, Operations, Program, Programs, Run, Script, GATE_FAILED, PROGRAM_LISTINGS,
};
use clean_slate_service_fixtures::slatefs_lane::{
    SlateAsk, SlateCall, SlateFigure, SlateLine, SlateReport, SlateRole, SLATE_SESSIONS_MIN,
};
use clean_slate_service_fixtures::{ObjectServiceRequest, OBJECT_SERVICE_REQUEST_BYTES};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Probe {
    pid: u64,
    role: SlateRole,
    /// It asked for its release.
    waits: bool,
    passed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Part {
    FirstListing,
    Rounds,
    LastListing,
}

struct Rounds {
    part: Part,
    /// The programs of this round, or the one that lists.
    probes: [Option<Probe>; PROCESS_REGISTRY_CAPACITY],
    /// The programs started in this round.
    round: u64,
    /// The round has been let go.
    released: bool,
    programs: Programs,
    operations: Operations,
    /// The v2 request the service has: its number and what it does.
    served: Option<(u64, V2Op)>,
}

static ROUNDS: GlobalCell<Rounds> = GlobalCell::new(Rounds::new());

/// As the lane's state.
fn rounds() -> &'static mut Rounds {
    unsafe { &mut *ROUNDS.get() }
}

fn fail(what: core::fmt::Arguments<'_>) -> ! {
    kernel_log_fmt(format_args!("{GATE_FAILED}{what}\n"));
    end_boot(false)
}

impl Rounds {
    const fn new() -> Self {
        Self {
            part: Part::FirstListing,
            probes: [None; PROCESS_REGISTRY_CAPACITY],
            round: 0,
            released: false,
            programs: Programs {
                sessions: 0,
                finished: 0,
                rounds: 0,
                most_live: 0,
                most_tracked: 0,
            },
            operations: Operations::of_churn(0),
            served: None,
        }
    }

    fn live(&self) -> usize {
        self.probes.iter().flatten().count()
    }

    fn working(&self) -> usize {
        let probes = self.probes.iter().flatten();
        probes.filter(|probe| !probe.waits).count()
    }

    fn started(&mut self, pid: u64, role: SlateRole) {
        self.programs.sessions += 1;
        let free = self.probes.iter_mut().find(|probe| probe.is_none());
        // There are as many places as processes.
        if let Some(free) = free {
            *free = Some(Probe {
                pid,
                role,
                waits: false,
                passed: false,
            });
        }
    }

    /// Whether `pid`, which waits, may go. All go at once, when the table is full and each has done
    /// its work.
    fn release(&mut self, pid: u64) -> u64 {
        for probe in self.probes.iter_mut().flatten() {
            probe.waits |= probe.pid == pid;
        }
        self.released |= self.round == ROUND && self.working() == 0;
        if self.released {
            0
        } else {
            STATUS_EAGAIN
        }
    }

    /// The process `pid` is gone. `Err` if it had no verdict.
    fn gone(&mut self, pid: u64) -> Result<(), Probe> {
        for place in &mut self.probes {
            if let Some(probe) = place.filter(|probe| probe.pid == pid) {
                *place = None;
                if !probe.passed {
                    return Err(probe);
                }
                self.programs.finished += 1;
            }
        }
        Ok(())
    }

    /// A v2 request was answered `status`. Only a lookup of a name just removed fails here.
    fn answered(&mut self, op: V2Op, status: V2Status) -> Result<(), V2Status> {
        match (op, status) {
            (V2Op::Lookup, V2Status::NotFound) => return Ok(()),
            (_, V2Status::Ok) => {}
            (_, other) => return Err(other),
        }
        let done = &mut self.operations;
        *match op {
            V2Op::CreateFile => &mut done.creates,
            V2Op::WriteAt => &mut done.writes,
            V2Op::Rename => &mut done.renames,
            V2Op::Truncate => &mut done.truncates,
            V2Op::Link => &mut done.links,
            V2Op::Remove => &mut done.removes,
            V2Op::CreateTemporary => &mut done.temporaries,
            V2Op::List => &mut done.lists,
            V2Op::Lookup => &mut done.lookups,
            V2Op::ReadAt => &mut done.reads,
            V2Op::CreateFolder | V2Op::Commit | V2Op::OpenFolder => return Ok(()),
        } += 1;
        Ok(())
    }
}

/// The programs of a round: the storage service has the one other process.
const ROUND: u64 = PROCESS_REGISTRY_CAPACITY as u64 - 1;
/// More than the kernel admits, so that some are told to try again.
const GROUP: u64 = 3;

/// The programs that wait for their release sleep on this, for so long at a time.
const RELEASE_KEY: WaitKey = WaitKey(0x53 << 56 | 0x719);
const RELEASE_WAIT_NS: u64 = 30_000_000_000;
/// As many whole rounds as it takes, and the two that list.
const SESSIONS: u64 = (SLATE_SESSIONS_MIN as u64).div_ceil(ROUND) * ROUND + PROGRAM_LISTINGS;
/// All but the one that lists last.
const BEFORE_LAST: u64 = SESSIONS - 1;

/// The idle thread is about to halt. Whether the script is done.
pub(crate) fn on_idle(quiet: bool) -> bool {
    let rounds = rounds();
    for pid in rounds.probes.map(|probe| probe.map(|probe| probe.pid)) {
        let Some(pid) = pid else { continue };
        if unsafe { process_registry_mut() }.get(pid).is_none() {
            if let Err(Probe { role, pid, .. }) = rounds.gone(pid) {
                fail(format_args!(
                    "{} pid={pid} ended without a verdict",
                    role.name()
                ));
            }
        }
    }
    if rounds.live() == 0 {
        (rounds.round, rounds.released) = (0, false);
    }
    match rounds.part {
        Part::Rounds
            if rounds.round > 0 || rounds.live() == 0 && rounds.programs.sessions < BEFORE_LAST =>
        {
            // Not after the service is quiet: the ends of the last round wait beside this one.
            fill(rounds);
        }
        // The one that lists.
        _ if rounds.live() > 0 => return false,
        // Each listing is of a folder at rest.
        Part::FirstListing if !quiet => return false,
        Part::FirstListing => {
            say(Run {
                program: Program::Shipped,
                script: Script::Programs,
                sessions: SESSIONS,
            });
            rounds.started(start(SlateRole::ListAll), SlateRole::ListAll);
            rounds.part = Part::Rounds;
        }
        Part::Rounds if !quiet => return false,
        Part::Rounds => {
            rounds.started(start(SlateRole::ListAll), SlateRole::ListAll);
            rounds.part = Part::LastListing;
        }
        Part::LastListing => {
            say(rounds.operations);
            say(rounds.programs);
            return true;
        }
    }
    false
}

/// Starts the round's next group once none of the last one's works.
fn fill(rounds: &mut Rounds) {
    if rounds.working() > 0 {
        return;
    }
    for _ in 0..GROUP.min(ROUND - rounds.round) {
        rounds.started(start(SlateRole::Session), SlateRole::Session);
        rounds.round += 1;
        if rounds.round == ROUND {
            let full = unsafe { process_registry_mut() }.occupied_slots();
            if full != PROCESS_REGISTRY_CAPACITY {
                fail(format_args!("{full} processes do not fill the table"));
            }
            let live = rounds.live() as u64;
            let programs = &mut rounds.programs;
            programs.rounds += 1;
            programs.most_live = programs.most_live.max(live);
        }
    }
}

/// Starts a program; its pid.
fn start(role: SlateRole) -> u64 {
    let slot = unsafe { service_lifecycle_controller_mut() }
        .allocate_scheduler_slot()
        .unwrap_or_else(|message| fatal_kernel_error(message));
    let stack_top = ServiceLifecycleController::resolve_kernel_stack_top(slot)
        .unwrap_or_else(|_| fatal_kernel_error("[GATE] no stack for a program"));
    launch_slatefs_probe(allocator(), stack_top, slot, role)
        .unwrap_or_else(|message| fatal_kernel_error(message))
        .pid
}

/// Serves a call of one of these programs; `false` if the caller is none. One that may not go yet is
/// put to sleep until its round is released, or told to ask again after [`RELEASE_WAIT_NS`].
pub(crate) fn handle_call(frame: &mut SyscallContext) -> bool {
    let caller = current_process_id().ok();
    let Some(answer) = lane_check(caller, frame.rsi, frame.rdx) else {
        return false;
    };
    frame.rax = answer;
    if answer == STATUS_EAGAIN {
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
    true
}

/// A call of the program `caller` (`slatefs_lane::SlateCall`); `None` if it is none of these.
fn lane_check(caller: Option<u64>, check: u64, argument: u64) -> Option<u64> {
    let rounds = rounds();
    let mut probes = rounds.probes.iter_mut().flatten();
    let probe = probes.find(|probe| Some(probe.pid) == caller)?;
    let Some(call) = SlateCall::decode(check, argument) else {
        return Some(STATUS_EINVAL);
    };
    let report = match call {
        SlateCall::Ask(SlateAsk::Release, _) => {
            let tracked = session::tracked_sessions() as u64;
            rounds.programs.most_tracked = rounds.programs.most_tracked.max(tracked);
            let answer = rounds.release(caller?);
            if answer == 0 {
                wake_all_registered(RELEASE_KEY);
            }
            return Some(answer);
        }
        // No role here asks for anything else.
        SlateCall::Ask(..) => return Some(STATUS_EINVAL),
        SlateCall::Report(report) => report,
    };
    let Probe { pid, role, .. } = *probe;
    match report {
        // A line for each step of each program says nothing here.
        SlateReport::Step(_) => return Some(0),
        SlateReport::Figure(SlateFigure::Names, names) => say(Listing {
            at: ListedAt::Program,
            names,
        }),
        SlateReport::Passed(passed) if passed == role => probe.passed = true,
        SlateReport::Figure(..) | SlateReport::Passed(_) | SlateReport::Failed(_) => {}
    }
    kernel_log_fmt(format_args!("{}\n", SlateLine { role, pid, report }));
    match report {
        SlateReport::Failed(_) => end_boot(false),
        _ => Some(0),
    }
}

/// `SERVICE_NEXT` was answered with `frame.rax`: notes the request that was handed out.
pub(crate) fn on_service_next(frame: &SyscallContext) {
    if frame.rax != 1 {
        return;
    }
    let mut bytes = [0; OBJECT_SERVICE_REQUEST_BYTES];
    // What the kernel wrote there just now.
    if copy_from_user(&mut bytes, frame.rdx).is_err() {
        return;
    }
    let request = ObjectServiceRequest::decode(&bytes).ok();
    rounds().served = request
        .filter(|request| request.op == OBJECT_OP_V2_REQUEST)
        .and_then(|request| {
            let header = V2Header::decode(&request.payload[..V2_HEADER_BYTES]).ok()?;
            Some((request.request_id, header.op))
        });
}

/// `SERVICE_COMPLETE`, before the kernel looks at it: counts the answer.
pub(crate) fn on_service_complete(frame: &SyscallContext) {
    let Some((number, op)) = rounds().served.take() else {
        fail(format_args!("an answer to no v2 request"));
    };
    let mut bytes = [0; V2_COMPLETION_BYTES];
    let read = copy_from_user(&mut bytes, frame.r8).is_ok();
    let completion = V2Completion::decode(&bytes)
        .ok()
        .filter(|_| read && number == frame.rdx && frame.r10 == OBJECT_STATUS_OK);
    let Some(completion) = completion else {
        fail(format_args!("an answer to {op:?} that is none"));
    };
    if let Err(status) = rounds().answered(op, completion.status) {
        fail(format_args!("{op:?} answered {status:?}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ask(pid: u64, call: SlateCall) -> Option<u64> {
        let (check, argument) = call.encode();
        lane_check(Some(pid), check, argument)
    }

    #[test]
    fn a_round_is_let_go_when_every_program_waits() {
        let release = SlateCall::Ask(SlateAsk::Release, 0);
        for pid in [11, 12] {
            rounds().started(pid, SlateRole::Session);
        }
        assert_eq!(ask(13, release), None, "none of these programs");
        rounds().round = ROUND;
        assert_eq!(ask(11, release), Some(STATUS_EAGAIN));
        assert_eq!(ask(11, release), Some(STATUS_EAGAIN), "it alone asks again");
        rounds().round = ROUND - 1;
        assert_eq!(rounds().release(12), STATUS_EAGAIN, "one is to be started");
        rounds().round = ROUND;
        assert_eq!(ask(12, release), Some(0));
        assert_eq!(ask(11, release), Some(0));
        let quiet = SlateCall::Ask(SlateAsk::Quiet, 0);
        assert_eq!(ask(11, quiet), Some(STATUS_EINVAL));

        let passed = SlateCall::Report(SlateReport::Passed(SlateRole::Session));
        assert_eq!(ask(11, passed), Some(0));
        assert_eq!(rounds().gone(11), Ok(()));
        assert!(rounds().gone(12).is_err(), "it had no verdict");
        assert_eq!((rounds().live(), rounds().programs.finished), (0, 1));
    }

    #[test]
    fn only_good_answers_count_and_a_bad_one_fails() {
        let rounds = rounds();
        assert_eq!(rounds.answered(V2Op::WriteAt, V2Status::Ok), Ok(()));
        assert_eq!(rounds.answered(V2Op::Lookup, V2Status::NotFound), Ok(()));
        for (op, status) in [
            (V2Op::ReadAt, V2Status::NotFound),
            (V2Op::CreateFile, V2Status::NoSpace),
        ] {
            assert_eq!(rounds.answered(op, status), Err(status));
        }
        let one_write = Operations {
            writes: 1,
            ..Operations::of_churn(0)
        };
        assert_eq!(rounds.operations, one_write);
    }

    const _: () = assert!(SESSIONS >= SLATE_SESSIONS_MIN as u64 && SESSIONS % ROUND == 2);
}
