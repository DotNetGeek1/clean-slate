//! #550 (P8) the SlateFS storage service's lane (`cargo xtask test-slatefs-service`): the shipped
//! storage service on a SlateFS disk, and the storage probe in the roles that QEMU's
//! [`SLATE_ROLES_FILE`] names, one process after another. The contract with the probe and the host
//! is in `clean_slate_service_fixtures::slatefs_lane`; this is its kernel side.
//!
//! **The script** runs from the idle thread ([`on_idle`]), so nothing else is in the middle of
//! anything: it starts each role once the last one's process is gone, restarts a held service, and
//! after the last role waits until the service is quiet, stops it through the lifecycle controller,
//! prints its counts and ends QEMU. With no role it only waits and stops.
//!
//! **What it watches**, through one gated call each in the shipped code: every answer of
//! `SERVICE_NEXT`, each wait in it, completions, session ends and their acknowledgements
//! (`capability::object`), the service's reports before their rate limit decides, its block requests
//! (`service::block_bridge`) and its heap as it exits.
//!
//! **What it can do** to the service's block requests ([`Plan`], [`DiskView`]): fail a write, hold
//! the service after one, make the start of the disk read as zeros, and damage the page that holds
//! the probe folder's alias.
//!
//! The load scripts (`slatefs_load`), if QEMU names one, take the place of the roles in
//! [`Phase::Roles`]. Most of the hooks here tell them what the service does.
//!
//! The memory gate's kernels (`slatefs-memory-self-test`) share this module: one of the gate's scripts
//! (`slatefs_feeder`, `slatefs_programs`), if QEMU names one, takes the place of the roles in
//! [`Phase::Roles`]. A case that needs more than one role after another extends [`next_role`], as
//! [`Round`] does for a fault in the clean-up after an exit.

use crate::arch::x86_64::context_switch::restore_task_context;
use crate::arch::x86_64::interrupt_context::SyscallContext;
use crate::boot::boot_options::read_self_test_file;
use crate::capability::object::{service_waits_for_work, session};
use crate::diagnostics::log::kernel_log_fmt;
use crate::diagnostics::qemu::{
    fatal_kernel_error, qemu_exit, QEMU_EXIT_FAILURE, QEMU_EXIT_SUCCESS,
};
use crate::interrupt::timer::initialize_timer;
use crate::mm::frame_allocator::PageAllocator;
use crate::mm::paging::current_root_frame_address;
use crate::mm::user_access::copy_from_user;
use crate::mm::PAGE_SIZE;
use crate::process::current_process_id;
use crate::process::id_allocator::{id_allocator_mut, IdAllocator};
use crate::process::process_registry_mut;
use crate::sched::dispatch::start_current_scheduler_thread;
use crate::sched::{scheduler_mut, Scheduler};
use crate::selftest::slatefs_load;
use crate::service::block_bridge::BlockRequestStep;
use crate::service::control::ServiceLifecycleController;
use crate::service::service_lifecycle_controller_mut;
use crate::service::spawn::launch_slatefs_probe;
use crate::sync::global_cell::GlobalCell;
use crate::syscall::install_service_lifecycle_syscall_allocator;
use crate::syscall::service_lifecycle_syscall_allocator_mut;
use crate::time::monotonic_ns;
use clean_slate_native_abi::status::{STATUS_EAGAIN, STATUS_EINVAL, STATUS_EIO};
use clean_slate_native_abi::storage_report::StorageReportCode;
use clean_slate_native_abi::storage_session::{
    OBJECT_SERVICE_NEXT_GOT_SESSION_END, OBJECT_SERVICE_NEXT_TIMED_OUT,
};
use clean_slate_service_fixtures::slatefs_gate_lines::{Ends, GateLine, HeapScan, GATE_PASSED};
use clean_slate_service_fixtures::slatefs_lane::{
    slate_role_of, SlateAsk, SlateCall, SlateLine, SlateReport, SlateRole, SLATE_BLOCK_HOOK_MARKER,
    SLATE_BOOT_FAIL, SLATE_BOOT_PASS, SLATE_CLEANUP_LIMIT_NS, SLATE_CLEANUP_LINE,
    SLATE_CLEANUP_WRITES_MAX, SLATE_COUNTS_LINE, SLATE_HOLD_DURABLE, SLATE_HOLD_NOT_REACHED,
    SLATE_HOLD_REDONE, SLATE_NO_ROLES, SLATE_PROBE_ALIAS_KEY, SLATE_RESTART_LINE, SLATE_ROLES_FILE,
    SLATE_ROLES_MAX, SLATE_SUBOP_LANE_CHECK,
};
use clean_slate_service_fixtures::{
    BlockTransportOp, BlockTransportRequest, BlockTransportStatus, STORAGE_SERVICE_HEAP_ADDRESS,
    STORAGE_SERVICE_HEAP_BYTES, STORAGE_SERVICE_ID,
};
use clean_slate_service_lifecycle::{ControlRequest, ControlRequestKind, LifecycleMessage};

/// Who holds the lifecycle capability: no process of any case comes to this pid, whose exit would
/// take the capability with it.
const SUPERVISOR_TEST_PID: u64 = 1 << 32;
/// What [`SlateAsk::ChangeDisk`] makes read as zeros.
const ZEROED_BYTES: u64 = 1024 * 1024;

/// The session ends told apart: more than the sessions of any case.
const ENDS_REMEMBERED: usize = 256;

// --- State ---------------------------------------------------------------------------------------

/// What happens to a block write of the service. Writes are numbered from 1, from when the service is
/// handed the next request ([`Watch`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Plan {
    /// `tries` writes from number `at` fail and do not reach the disk. A failed write ends the try,
    /// so with 2 the first write of the next try fails too.
    Fail { at: u64, tries: u64 },
    /// The service does not run on after write `at`, which is on the disk.
    Hold { at: u64 },
}

/// A plan and the writes it has counted; `None` until the request it is for is handed out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Watch {
    plan: Plan,
    writes: Option<u64>,
}

/// What became of the last [`Plan::Hold`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Hold {
    NotReached,
    /// The instance `pid` is held after its write `after`, until the idle thread restarts it.
    Held {
        pid: u64,
        after: u64,
    },
    /// Restarted. `writes`: the new instance's since it was handed the request again.
    Restarted {
        writes: Option<u64>,
    },
    /// It completed the request with so many block writes of its own.
    Completed {
        writes: u64,
    },
}

/// Q10: one run of [`SlateRole::LeaveTemporary`] and the clean-up after it, in which block write `at`
/// fails, and with `tries` 2 the first write of the next try too. The kernel runs the role again
/// for each: `at` is 1, 2 and so on until a clean-up makes fewer writes, then one round has two
/// tries that fail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Round {
    at: u64,
    tries: u64,
    clean_up: CleanUp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CleanUp {
    /// The round's program still runs.
    NotYet,
    /// It has passed, at this time, and its end is not handed to the service yet.
    Exiting { since_ns: u64 },
    /// The end of `session` was handed out, with these counts before anything was done for it.
    Running {
        since_ns: u64,
        session: u64,
        before: Counts,
    },
}

/// What a read of the disk shows that is not on it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct DiskView {
    start_is_zero: bool,
    alias_is_damaged: bool,
}

/// How far [`SlateAsk::ChangeDisk`] is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DiskChange {
    None,
    Asked,
    Stopping,
    Started,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Counts {
    /// What `SERVICE_NEXT` answered.
    requests: u64,
    ends: u64,
    timed_out: u64,
    stopped: u64,
    refused: u64,
    /// Of `timed_out`, those of a call that was blocked until its deadline had passed. The others
    /// asked with a deadline already past, only to look.
    real_waits: u64,
    /// The service's block writes, the failed ones included.
    block_writes: u64,
    /// Those failed on purpose.
    failed_writes: u64,
    /// The most sessions the kernel's table held when a request was handed out.
    most_tracked: u64,
}

/// The session ends of the boot, each counted once however often it was handed out.
struct SessionEndLog {
    handed: [u64; ENDS_REMEMBERED],
    acknowledged: [u64; ENDS_REMEMBERED],
    ends: Ends,
}

/// The service's reports as it sent them, and what the kernel's limit did with them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Reports {
    reopens: u64,
    reopens_printed: u64,
    dropped: u64,
    /// Those dropped that the console was told of.
    dropped_said: u64,
    /// The last reopen's report was printed, after a count of dropped ones.
    last_after_count: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// One role after another.
    Roles,
    /// The last role is done: until the service is quiet.
    Settling,
    /// Until the service has stopped.
    Stopping,
}

/// The role whose process was started last.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Running {
    role: SlateRole,
    pid: u64,
    passed: bool,
}

struct Lane {
    lifecycle_capability: u64,
    roles: [u8; SLATE_ROLES_MAX],
    role_count: usize,
    next_role: usize,
    phase: Phase,
    running: Option<Running>,
    watch: Option<Watch>,
    round: Option<Round>,
    hold: Hold,
    view: DiskView,
    change: DiskChange,
    counts: Counts,
    /// The counts at [`SlateAsk::WindowOpen`].
    window: Option<Counts>,
    /// The service instance that last blocked in `SERVICE_NEXT` and was not answered since, and its
    /// deadline.
    waiting: Option<(u64, Option<u64>)>,
    session_ends: SessionEndLog,
    reports: Reports,
    heap_scan: Option<HeapScan>,
}

impl Lane {
    const fn new() -> Self {
        Self {
            lifecycle_capability: 0,
            roles: [0; SLATE_ROLES_MAX],
            role_count: 0,
            next_role: 0,
            phase: Phase::Roles,
            running: None,
            watch: None,
            round: None,
            hold: Hold::NotReached,
            view: DiskView {
                start_is_zero: false,
                alias_is_damaged: false,
            },
            change: DiskChange::None,
            counts: Counts {
                requests: 0,
                ends: 0,
                timed_out: 0,
                stopped: 0,
                refused: 0,
                real_waits: 0,
                block_writes: 0,
                failed_writes: 0,
                most_tracked: 0,
            },
            window: None,
            waiting: None,
            session_ends: SessionEndLog::new(),
            reports: Reports {
                reopens: 0,
                reopens_printed: 0,
                dropped: 0,
                dropped_said: 0,
                last_after_count: false,
            },
            heap_scan: None,
        }
    }
}

static LANE: GlobalCell<Lane> = GlobalCell::new(Lane::new());

/// Everything here runs with interrupts masked, in a syscall, an exit trap or the idle thread. No
/// borrow is held across a call that can come back here.
fn lane() -> &'static mut Lane {
    unsafe { &mut *LANE.get() }
}

// --- The service's calls ------------------------------------------------------------------------

/// `SERVICE_NEXT` of the instance `pid` is answered with `rax`.
pub(crate) fn on_service_next(pid: u64, rax: u64) {
    let tracked = session::tracked_sessions() as u64;
    let lane = lane();
    let waited = lane.waiting.take();
    let counts = &mut lane.counts;
    match rax {
        0 => counts.stopped += 1,
        1 => {
            counts.requests += 1;
            counts.most_tracked = counts.most_tracked.max(tracked);
            lane.request_handed();
        }
        OBJECT_SERVICE_NEXT_GOT_SESSION_END => counts.ends += 1,
        OBJECT_SERVICE_NEXT_TIMED_OUT => {
            counts.timed_out += 1;
            // Blocked since its last answer, and now told that its time is over.
            let real = matches!(waited, Some((waiter, Some(_))) if waiter == pid);
            counts.real_waits += u64::from(real);
            slatefs_load::on_timed_out(real);
        }
        _ => counts.refused += 1,
    }
}

/// The calling service instance is about to block in `SERVICE_NEXT`.
pub(crate) fn on_service_wait(deadline_ns: Option<u64>) {
    lane().waiting = current_process_id().ok().map(|pid| (pid, deadline_ns));
}

/// The service completed a request.
pub(crate) fn on_service_complete() {
    let lane = lane();
    if lane.watch.is_some_and(|watch| watch.writes.is_some()) {
        lane.watch = None;
    }
    if let Hold::Restarted {
        writes: Some(writes),
    } = lane.hold
    {
        lane.hold = Hold::Completed { writes };
    }
}

pub(crate) fn on_session_end_handed(session: u64) {
    slatefs_load::on_session_end_handed(session);
    let lane = lane();
    lane.session_ends.handed(session);
    lane.clean_up_begins(session);
}

/// The service acknowledged the end of `session`; `done`: the kernel had handed it that end.
pub(crate) fn on_session_end_done(session: u64, done: bool) {
    slatefs_load::on_session_end_done(session, done);
    lane().session_ends.acknowledged(session, done);
}

/// The service reported `code`. `printed`: the count of dropped reports that was printed before it,
/// or `None` if it was dropped itself.
pub(crate) fn on_service_report(code: Option<StorageReportCode>, printed: Option<u64>) {
    slatefs_load::on_service_report(code);
    lane()
        .reports
        .sent(code == Some(StorageReportCode::Reopened), printed);
}

impl Lane {
    fn request_handed(&mut self) {
        if let Some(watch) = &mut self.watch {
            watch.writes.get_or_insert(0);
        }
        if let Hold::Restarted { writes } = &mut self.hold {
            writes.get_or_insert(0);
        }
    }

    /// The end of `session` was handed out: the clean-up of a [`Round`] whose program has exited
    /// begins, and its block writes count from here.
    fn clean_up_begins(&mut self, session: u64) {
        let Some(round) = &mut self.round else {
            return;
        };
        if let CleanUp::Exiting { since_ns } = round.clean_up {
            round.clean_up = CleanUp::Running {
                since_ns,
                session,
                before: self.counts,
            };
            self.watch = Some(Watch {
                plan: Plan::Fail {
                    at: round.at,
                    tries: round.tries,
                },
                writes: Some(0),
            });
        }
    }
}

impl Round {
    const FIRST: Self = Self {
        at: 1,
        tries: 1,
        clean_up: CleanUp::NotYet,
    };

    /// The round after this one, in which `failed` block writes failed; `None` after the last.
    fn next(self, failed: u64) -> Option<Self> {
        match (self.tries, failed) {
            (1, 0) => Some(Self {
                tries: 2,
                ..Self::FIRST
            }),
            (1, _) => Some(Self {
                at: self.at + 1,
                ..Self::FIRST
            }),
            _ => None,
        }
    }
}

impl Reports {
    fn sent(&mut self, reopened: bool, printed: Option<u64>) {
        match printed {
            Some(said) => self.dropped_said += said,
            None => self.dropped += 1,
        }
        if reopened {
            self.reopens += 1;
            self.reopens_printed += u64::from(printed.is_some());
            self.last_after_count = printed.is_some_and(|said| said > 0);
        }
    }

    /// Whether `failures` failed writes made as many reopens, and every one's report was printed or
    /// is in a count that was, the last one printed after such a count.
    fn add_up(&self, failures: u64) -> bool {
        self.reopens == failures
            && self.reopens_printed + self.dropped == failures
            && self.dropped_said == self.dropped
            && self.last_after_count
    }
}

impl SessionEndLog {
    const fn new() -> Self {
        Self {
            handed: [0; ENDS_REMEMBERED],
            acknowledged: [0; ENDS_REMEMBERED],
            ends: Ends {
                handed: 0,
                acknowledged: 0,
                twice: 0,
                unknown: 0,
            },
        }
    }

    /// An end that an instance did not finish is handed to the next one again.
    fn handed(&mut self, session: u64) {
        if self.handed.contains(&session) {
            return;
        }
        // Session numbers are never 0. Beyond the last place the count still goes on, but an end
        // handed out again would count twice.
        if let Some(slot) = self.handed.iter_mut().find(|slot| **slot == 0) {
            *slot = session;
        }
        self.ends.handed += 1;
    }

    fn is_acknowledged(&self, session: u64) -> bool {
        self.acknowledged.contains(&session)
    }

    fn acknowledged(&mut self, session: u64, done: bool) {
        if !done {
            if self.acknowledged.contains(&session) {
                self.ends.twice += 1;
            } else {
                self.ends.unknown += 1;
            }
            return;
        }
        if let Some(slot) = self.acknowledged.iter_mut().find(|slot| **slot == 0) {
            *slot = session;
        }
        self.ends.acknowledged += 1;
    }
}

// --- The block hook -------------------------------------------------------------------------------

/// What the block bridge does with a request before the device sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BlockFault {
    None,
    /// The device failed.
    Fail,
    /// The caller waits ([`HELD`]).
    Hold,
}

/// A held caller's step. Its deadline never passes: the restart ends it.
pub(crate) const HELD: BlockRequestStep = BlockRequestStep::Wait {
    deadline_ns: u64::MAX,
};

/// `request` of `pid`, seen again at each entry of its syscall (`resuming`).
pub(crate) fn before_block_request(
    pid: u64,
    request: &BlockTransportRequest,
    resuming: bool,
) -> BlockFault {
    // Says in the image that this kernel can fail the service's requests.
    core::hint::black_box(SLATE_BLOCK_HOOK_MARKER);
    if slatefs_load::on_block_request(request.operation, resuming) {
        return BlockFault::Fail;
    }
    let lane = lane();
    if matches!(lane.hold, Hold::Held { pid: held, .. } if held == pid) {
        return BlockFault::Hold;
    }
    if resuming || request.operation != BlockTransportOp::Write {
        return BlockFault::None;
    }
    lane.counts.block_writes += 1;
    if let Hold::Restarted {
        writes: Some(writes),
    } = &mut lane.hold
    {
        *writes += 1;
    }
    let Some(Watch {
        plan,
        writes: Some(writes),
    }) = &mut lane.watch
    else {
        return BlockFault::None;
    };
    *writes += 1;
    match *plan {
        Plan::Fail { at, tries } if *writes >= at && *writes - at < tries => {
            lane.counts.failed_writes += 1;
            BlockFault::Fail
        }
        _ => BlockFault::None,
    }
}

/// The bridge's `step` for `request` of `pid`: held if it completes the write to hold after, and with
/// what a read is to show in `payload`.
pub(crate) fn after_block_step(
    pid: u64,
    request: &BlockTransportRequest,
    payload: &mut [u8],
    step: BlockRequestStep,
) -> BlockRequestStep {
    let BlockRequestStep::Complete(response) = step else {
        return step;
    };
    if response.status != BlockTransportStatus::Ok {
        return step;
    }
    let lane = lane();
    match request.operation {
        BlockTransportOp::Read => {
            let start = request.lba * u64::from(response.logical_block_size);
            lane.view.show(start, payload);
        }
        BlockTransportOp::Write => {
            if let Some(Watch {
                plan: Plan::Hold { at },
                writes: Some(writes),
            }) = lane.watch
            {
                if writes == at {
                    lane.watch = None;
                    lane.hold = Hold::Held { pid, after: at };
                    return HELD;
                }
            }
        }
        BlockTransportOp::Flush | BlockTransportOp::Geometry => {}
    }
    step
}

impl DiskView {
    /// Changes `bytes`, read from byte `start` of the disk, to what the view shows.
    fn show(self, start: u64, bytes: &mut [u8]) {
        if self.start_is_zero && start < ZEROED_BYTES {
            let zeroed = bytes.len().min((ZEROED_BYTES - start) as usize);
            bytes[..zeroed].fill(0);
        }
        if self.alias_is_damaged {
            let key = bytes
                .windows(SLATE_PROBE_ALIAS_KEY.len())
                .position(|window| window == SLATE_PROBE_ALIAS_KEY);
            if let Some(at) = key {
                bytes[at] ^= 0xFF;
            }
        }
    }
}

// --- The probe's calls ----------------------------------------------------------------------------

/// Serves the probe's lane check (`SYSCALL_NR_CAP_GRANT` sub-operation [`SLATE_SUBOP_LANE_CHECK`]);
/// `false` for any other sub-operation.
pub(crate) fn handle_harness_subop(frame: &mut SyscallContext) -> bool {
    if frame.rdi != SLATE_SUBOP_LANE_CHECK {
        return false;
    }
    #[cfg(feature = "slatefs-memory-self-test")]
    if crate::selftest::slatefs_programs::handle_call(frame) {
        return true;
    }
    if slatefs_load::handle_call(frame) {
        return true;
    }
    frame.rax = lane_check(frame.rsi, frame.rdx);
    true
}

fn lane_check(check: u64, argument: u64) -> u64 {
    let caller = current_process_id().ok();
    let Some(running) = lane().running.filter(|running| Some(running.pid) == caller) else {
        return STATUS_EINVAL;
    };
    match SlateCall::decode(check, argument) {
        None => STATUS_EINVAL,
        Some(SlateCall::Ask(ask, argument)) => answer(ask, argument),
        Some(SlateCall::Report(report)) => {
            let line = SlateLine {
                role: running.role,
                pid: running.pid,
                report,
            };
            kernel_log_fmt(format_args!("{line}\n"));
            match report {
                SlateReport::Step(_) | SlateReport::Figure(..) => {}
                SlateReport::Passed(role) if role == running.role && !running.passed => {
                    let lane = lane();
                    lane.running = Some(Running {
                        passed: true,
                        ..running
                    });
                    if let Some(round) = &mut lane.round {
                        round.clean_up = CleanUp::Exiting {
                            since_ns: monotonic_ns(),
                        };
                    }
                }
                SlateReport::Passed(_) => fail(format_args!("not the verdict of the one role")),
                SlateReport::Failed(_) => end_boot(false),
            }
            0
        }
    }
}

/// What a role asked. `EAGAIN`: not yet, it asks again.
fn answer(ask: SlateAsk, argument: u64) -> u64 {
    let quiet = is_quiet();
    let lane = lane();
    match ask {
        SlateAsk::Quiet if quiet => 0,
        SlateAsk::Quiet => STATUS_EAGAIN,
        SlateAsk::WindowOpen => {
            lane.window = Some(lane.counts);
            0
        }
        SlateAsk::WindowClose => {
            let Some(opened) = lane.window.take() else {
                return STATUS_EINVAL;
            };
            let handed = lane.counts.requests - opened.requests;
            let writes = lane.counts.block_writes - opened.block_writes;
            kernel_log_fmt(format_args!(
                "[SLATE] window requests={handed} expected={argument} block-writes={writes}\n"
            ));
            status_of(handed == argument && writes == 0)
        }
        SlateAsk::HoldWrite if argument == 0 => STATUS_EINVAL,
        SlateAsk::HoldWrite => {
            lane.hold = Hold::NotReached;
            lane.watch = Some(Watch {
                plan: Plan::Hold { at: argument },
                writes: None,
            });
            0
        }
        SlateAsk::HoldResult => {
            lane.watch = None;
            match lane.hold {
                Hold::NotReached => SLATE_HOLD_NOT_REACHED,
                Hold::Held { .. } | Hold::Restarted { .. } => STATUS_EAGAIN,
                Hold::Completed { writes } => {
                    lane.hold = Hold::NotReached;
                    kernel_log_fmt(format_args!(
                        "[SLATE] request handed out again block-writes={writes}\n"
                    ));
                    if writes == 0 {
                        SLATE_HOLD_DURABLE
                    } else {
                        SLATE_HOLD_REDONE
                    }
                }
            }
        }
        SlateAsk::ChangeDisk => match lane.change {
            DiskChange::None => {
                lane.change = DiskChange::Asked;
                STATUS_EAGAIN
            }
            DiskChange::Started if quiet => {
                lane.change = DiskChange::None;
                0
            }
            _ => STATUS_EAGAIN,
        },
        SlateAsk::DamageAlias => {
            lane.view.alias_is_damaged = true;
            0
        }
        SlateAsk::FailNextWrite => {
            lane.watch = Some(Watch {
                plan: Plan::Fail { at: 1, tries: 1 },
                writes: None,
            });
            0
        }
        SlateAsk::ReportsDropped => lane.reports.dropped,
        SlateAsk::LimitHeld => {
            let (reports, failed) = (lane.reports, lane.counts.failed_writes);
            kernel_log_fmt(format_args!(
                "[SLATE] reports failed-writes={failed} expected={argument} reopens={} printed={} \
                 dropped={} dropped-said={} last-after-count={}\n",
                reports.reopens,
                reports.reopens_printed,
                reports.dropped,
                reports.dropped_said,
                reports.last_after_count
            ));
            status_of(failed == argument && reports.add_up(argument))
        }
        // One role runs at a time, so no more can be started beside this one.
        SlateAsk::Release => 0,
        // Only the programs of a load script ask these, and `slatefs_load` answers them.
        SlateAsk::StreamNext
        | SlateAsk::StreamRuns
        | SlateAsk::HoldersReady
        | SlateAsk::EndWave => STATUS_EINVAL,
    }
}

const fn status_of(held: bool) -> u64 {
    if held {
        0
    } else {
        STATUS_EIO
    }
}

/// Whether the service is blocked in `SERVICE_NEXT` with no deadline: nothing is left for it to do.
pub(crate) fn is_quiet() -> bool {
    let Some(service) = service_pid() else {
        return false;
    };
    lane().waiting == Some((service, None)) && service_waits_for_work(service)
}

// --- The service's exit ----------------------------------------------------------------------------

/// `pid`, the current process, issued its exit trap.
pub(crate) fn on_exit_trap(pid: u64) {
    if service_pid() == Some(pid) {
        lane().heap_scan = Some(HeapScan {
            end: heap_end(),
            of: STORAGE_SERVICE_HEAP_BYTES,
        });
    }
}

/// Where the last word that is not zero ends in the heap of the storage service, the current process.
/// The kernel mapped the heap zeroed.
fn heap_end() -> u64 {
    let mut page = [0u8; PAGE_SIZE as usize];
    for index in (0..STORAGE_SERVICE_HEAP_BYTES / PAGE_SIZE).rev() {
        let start = index * PAGE_SIZE;
        if copy_from_user(&mut page, STORAGE_SERVICE_HEAP_ADDRESS + start).is_err() {
            fatal_kernel_error("[SLATE] the storage service's heap cannot be read");
        }
        if let Some(end) = last_word_end(&page) {
            return start + end;
        }
    }
    0
}

fn last_word_end(bytes: &[u8]) -> Option<u64> {
    let last = bytes.iter().rposition(|byte| *byte != 0)?;
    Some((last as u64 / 8 + 1) * 8)
}

// --- The script -------------------------------------------------------------------------------------

/// The live storage service instance.
pub(crate) fn service_pid() -> Option<u64> {
    unsafe { service_lifecycle_controller_mut() }.live_pid(STORAGE_SERVICE_ID)
}

pub(crate) fn allocator() -> &'static mut PageAllocator {
    service_lifecycle_syscall_allocator_mut()
        .as_mut()
        .unwrap_or_else(|| fatal_kernel_error("[SLATE] allocator missing"))
}

/// Asks the lifecycle controller for `kind` of the storage service, as init would.
fn control(kind: ControlRequestKind) {
    let request = LifecycleMessage::ControlRequest(ControlRequest::new(STORAGE_SERVICE_ID, kind));
    let asked = unsafe { service_lifecycle_controller_mut() }.handle_control_message(
        allocator(),
        SUPERVISOR_TEST_PID,
        lane().lifecycle_capability,
        &request.encode(),
    );
    if let Err(error) = asked {
        fail(format_args!("storage service {kind:?}: {error:?}"));
    }
}

/// The idle thread is about to halt: every process waits or is gone.
pub(crate) fn on_idle() {
    if let Hold::Held { after, .. } = lane().hold {
        kernel_log_fmt(format_args!("{SLATE_RESTART_LINE}{after}\n"));
        lane().hold = Hold::Restarted { writes: None };
        control(ControlRequestKind::Restart);
        control(ControlRequestKind::Start);
        return;
    }
    let service_lives = service_pid().is_some();
    match lane().change {
        DiskChange::Asked => {
            lane().change = DiskChange::Stopping;
            control(ControlRequestKind::Stop);
            return;
        }
        DiskChange::Stopping => {
            if !service_lives {
                lane().view.start_is_zero = true;
                lane().change = DiskChange::Started;
                control(ControlRequestKind::Start);
            }
            return;
        }
        DiskChange::None | DiskChange::Started => {}
    }
    match lane().phase {
        // A disk that is refused before anything is served ends the service; the host judges why.
        Phase::Stopping => {
            if !service_lives {
                finish();
            }
        }
        _ if !service_lives && runs_nothing() => finish(),
        _ if !service_lives && slatefs_load::has_script() => slatefs_load::on_service_gone(),
        _ if !service_lives => fail(format_args!("the storage service is gone")),
        #[cfg(feature = "slatefs-memory-self-test")]
        Phase::Roles if runs_gate() => {
            let blocked = service_pid().is_some_and(service_waits_for_work);
            if crate::selftest::slatefs_feeder::on_idle(blocked, is_quiet()) {
                lane().phase = Phase::Settling;
            }
        }
        // Before the roles, as there are none and that would end the boot's script.
        Phase::Roles if slatefs_load::has_script() => {
            if slatefs_load::on_idle(is_quiet()) {
                lane().phase = Phase::Settling;
            }
        }
        Phase::Roles => next_role(),
        Phase::Settling => {
            if is_quiet() {
                lane().phase = Phase::Stopping;
                control(ControlRequestKind::Stop);
            }
        }
    }
}

/// Whether this boot has no role and no script, so that a service that ends is the end of it.
fn runs_nothing() -> bool {
    lane().role_count == 0 && !runs_gate() && !slatefs_load::has_script()
}

/// Whether a script of the memory gate runs in place of the roles.
fn runs_gate() -> bool {
    #[cfg(feature = "slatefs-memory-self-test")]
    return crate::selftest::slatefs_feeder::has_script();
    #[cfg(not(feature = "slatefs-memory-self-test"))]
    false
}

/// Starts the next role once the last one's process is gone, or ends the roles.
fn next_role() {
    if let Some(running) = lane().running {
        if unsafe { process_registry_mut() }.get(running.pid).is_some() {
            return;
        }
        if !running.passed {
            let Running { role, pid, .. } = running;
            fail(format_args!(
                "{} pid={pid} ended without a verdict",
                role.name()
            ));
        }
        if let Some(round) = lane().round {
            if !clean_up_is_done(round) {
                return;
            }
        }
        lane().running = None;
    }
    let lane = lane();
    if lane.next_role == lane.role_count {
        lane.phase = Phase::Settling;
        return;
    }
    let letter = lane.roles[lane.next_role];
    lane.next_role += 1;
    let Some(role) = slate_role_of(letter) else {
        fail(format_args!("no role has the letter {letter:#x}"));
    };
    if role == SlateRole::LeaveTemporary {
        lane.round.get_or_insert(Round::FIRST);
    }
    lane.running = Some(Running {
        role,
        pid: launch(role),
        passed: false,
    });
}

/// Starts the probe as `role`; its pid.
pub(crate) fn launch(role: SlateRole) -> u64 {
    let slot = unsafe { service_lifecycle_controller_mut() }
        .allocate_scheduler_slot()
        .unwrap_or_else(|message| fatal_kernel_error(message));
    let stack_top = ServiceLifecycleController::resolve_kernel_stack_top(slot)
        .unwrap_or_else(|_| fatal_kernel_error("[SLATE] no stack for the probe"));
    let pid = launch_slatefs_probe(allocator(), stack_top, slot, role)
        .unwrap_or_else(|message| fatal_kernel_error(message))
        .pid;
    kernel_log_fmt(format_args!("[SLATE] {} pid={pid} started\n", role.name()));
    pid
}

/// Whether the clean-up of `round`, whose program is gone, is done: its session's end acknowledged and
/// nothing left to do. Then prints what it took, and sets the next round up with the same role
/// again.
fn clean_up_is_done(round: Round) -> bool {
    let quiet = is_quiet();
    let lane = lane();
    let since_ns = match round.clean_up {
        CleanUp::NotYet => fail(format_args!("a round without its program")),
        CleanUp::Exiting { since_ns } | CleanUp::Running { since_ns, .. } => since_ns,
    };
    let took_ns = monotonic_ns().saturating_sub(since_ns);
    let done = match round.clean_up {
        CleanUp::Running {
            session, before, ..
        } if quiet && lane.session_ends.is_acknowledged(session) => before,
        _ if took_ns > SLATE_CLEANUP_LIMIT_NS => fail(format_args!(
            "the clean-up with write {} failing stalled: quiet={quiet} {:?}",
            round.at, round.clean_up
        )),
        _ => return false,
    };
    lane.watch = None;
    let failed = lane.counts.failed_writes - done.failed_writes;
    kernel_log_fmt(format_args!(
        "{SLATE_CLEANUP_LINE}fail-at={} tries={} failed={failed} block-writes={} requests={} \
         real-waits={} us={}\n",
        round.at,
        round.tries,
        lane.counts.block_writes - done.block_writes,
        lane.counts.requests - done.requests,
        lane.counts.real_waits - done.real_waits,
        took_ns / 1_000
    ));
    lane.round = round.next(failed);
    if let Some(next) = lane.round {
        if next.at > SLATE_CLEANUP_WRITES_MAX {
            fail(format_args!("a clean-up of too many block writes"));
        }
        lane.next_role -= 1;
    }
    true
}

/// The script is done and the service gone: what was counted, for the host to judge, and the verdict.
fn finish() -> ! {
    let tracked = session::tracked_sessions();
    let lane = lane();
    let counts = lane.counts;
    kernel_log_fmt(format_args!(
        "{SLATE_COUNTS_LINE}requests={} ends={} timed-out={} stopped={} refused={} real-waits={} \
         block-writes={} failed-writes={} most-tracked={} tracked={tracked}\n",
        counts.requests,
        counts.ends,
        counts.timed_out,
        counts.stopped,
        counts.refused,
        counts.real_waits,
        counts.block_writes,
        counts.failed_writes,
        counts.most_tracked
    ));
    let ends = lane.session_ends.ends;
    #[cfg(feature = "slatefs-memory-self-test")]
    let ends = crate::selftest::slatefs_feeder::ends().unwrap_or(ends);
    let ends = GateLine::Ends(ends);
    kernel_log_fmt(format_args!("{ends}\n"));
    if let Some(scan) = lane.heap_scan {
        kernel_log_fmt(format_args!("{}\n", GateLine::HeapScan(scan)));
    }
    if runs_gate() {
        kernel_log_fmt(format_args!("{GATE_PASSED}\n"));
    }
    end_boot(true)
}

/// The kernel's own check failed.
fn fail(what: core::fmt::Arguments<'_>) -> ! {
    kernel_log_fmt(format_args!("[SLATE] FAIL {what}\n"));
    end_boot(false)
}

/// The boot's one verdict, after which QEMU ends.
pub(crate) fn end_boot(passed: bool) -> ! {
    let (line, status) = if passed {
        (SLATE_BOOT_PASS, QEMU_EXIT_SUCCESS)
    } else {
        (SLATE_BOOT_FAIL, QEMU_EXIT_FAILURE)
    };
    kernel_log_fmt(format_args!("{line}\n"));
    qemu_exit(status)
}

pub(crate) fn start_slatefs_service_self_test(page_allocator: PageAllocator) -> ! {
    unsafe {
        *id_allocator_mut() = IdAllocator::new();
        process_registry_mut().clear();
        *scheduler_mut() = Scheduler::new();
    }
    let lane = lane();
    let count = read_self_test_file(SLATE_ROLES_FILE.as_bytes(), &mut lane.roles)
        .unwrap_or_else(|| fatal_kernel_error("[SLATE] fw_cfg does not say which roles to run"));
    if &lane.roles[..count] != SLATE_NO_ROLES.as_bytes() {
        lane.role_count = count;
    }
    slatefs_load::read_scripts();
    #[cfg(feature = "slatefs-memory-self-test")]
    crate::selftest::slatefs_feeder::read_script();
    let kernel_root = current_root_frame_address();
    install_service_lifecycle_syscall_allocator(page_allocator);
    lane.lifecycle_capability = {
        let controller = unsafe { service_lifecycle_controller_mut() };
        controller.clear();
        controller.configure_launch_context(kernel_root);
        controller
            .declare_service(STORAGE_SERVICE_ID)
            .unwrap_or_else(|message| fatal_kernel_error(message));
        controller
            .grant_lifecycle_control_capability(SUPERVISOR_TEST_PID, &[STORAGE_SERVICE_ID])
            .unwrap_or_else(|message| fatal_kernel_error(message))
    };
    control(ControlRequestKind::Start);

    initialize_timer();
    // `m3-entry-self-test` skips calibration inside `initialize_timer`; the service's deadlines and
    // the bridge's are in monotonic time.
    crate::time::calibration::calibrate_apic_tick();
    let frame_pointer =
        start_current_scheduler_thread().unwrap_or_else(|message| fatal_kernel_error(message));
    unsafe { restore_task_context(frame_pointer) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clean_slate_service_fixtures::{block_response, STORAGE_BLOCK_DEVICE_ID};

    const SERVICE: u64 = 7;
    const REPLACEMENT: u64 = 8;

    fn request(operation: BlockTransportOp, lba: u64) -> BlockTransportRequest {
        BlockTransportRequest {
            request_id: 1,
            device_id: STORAGE_BLOCK_DEVICE_ID,
            operation,
            lba,
            blocks: 8,
            buffer_len: 4096,
        }
    }

    fn completed(request: &BlockTransportRequest) -> BlockRequestStep {
        let geometry = clean_slate_block::BlockGeometry::new(
            clean_slate_block::BlockDeviceId::new(STORAGE_BLOCK_DEVICE_ID),
            512,
            1 << 17,
            8,
            false,
        )
        .unwrap();
        BlockRequestStep::Complete(block_response(request, geometry, BlockTransportStatus::Ok))
    }

    /// One write of `pid` through both halves of the hook.
    fn write(pid: u64) -> Result<BlockRequestStep, BlockFault> {
        let write = request(BlockTransportOp::Write, 0);
        match before_block_request(pid, &write, false) {
            BlockFault::None => {
                assert_eq!(before_block_request(pid, &write, true), BlockFault::None);
                Ok(after_block_step(pid, &write, &mut [], completed(&write)))
            }
            fault => Err(fault),
        }
    }

    fn done() -> Result<BlockRequestStep, BlockFault> {
        Ok(completed(&request(BlockTransportOp::Write, 0)))
    }

    #[test]
    fn a_failing_plan_waits_for_the_next_request_and_fails_that_write_only() {
        assert_eq!(answer(SlateAsk::FailNextWrite, 0), 0);
        assert_eq!(write(SERVICE), done(), "no request was handed out yet");
        on_service_next(SERVICE, 1);
        assert_eq!(write(SERVICE), Err(BlockFault::Fail));
        assert_eq!(write(SERVICE), done());
        on_service_complete();
        on_service_next(SERVICE, 1);
        assert_eq!(write(SERVICE), done(), "the re-send meets no fault");
        assert_eq!(lane().counts.block_writes, 4);
        assert_eq!(lane().counts.failed_writes, 1);
    }

    /// The write after a failed one is the first of the next try.
    #[test]
    fn a_plan_of_two_tries_fails_the_write_after_the_failed_one_too() {
        lane().watch = Some(Watch {
            plan: Plan::Fail { at: 2, tries: 2 },
            writes: Some(0),
        });
        let failed = [1, 2, 3, 4, 5].map(|_| write(SERVICE).is_err());
        assert_eq!(failed, [false, true, true, false, false]);
    }

    /// Q10's rounds: each write of the clean-up fails once, and only from when the program's end is
    /// handed out; the last round fails two tries.
    #[test]
    fn a_round_fails_one_write_of_the_clean_up_and_the_last_round_two_tries() {
        const WRITES: u64 = 3;
        let mut round = Some(Round::FIRST);
        let mut seen = std::vec::Vec::new();
        let mut session = 10;
        while let Some(now) = round {
            session += 1;
            lane().round = round;
            on_session_end_handed(1);
            assert_eq!(lane().round, round, "the end of another program");
            lane().round = Some(Round {
                clean_up: CleanUp::Exiting { since_ns: 0 },
                ..now
            });
            assert_eq!(write(SERVICE), done(), "before the end was handed out");
            let before = lane().counts;
            on_session_end_handed(session);
            assert!(matches!(
                lane().round.map(|round| round.clean_up),
                Some(CleanUp::Running { session: of, before: at, .. })
                    if of == session && at == before
            ));
            // Each try starts again, and is over at its first failed write.
            while !(0..WRITES).all(|_| write(SERVICE).is_ok()) {}
            lane().watch = None;
            let failed = lane().counts.failed_writes - before.failed_writes;
            seen.push((now.at, now.tries, failed));
            round = now.next(failed);
        }
        assert_eq!(
            seen,
            [(1, 1, 1), (2, 1, 1), (3, 1, 1), (4, 1, 0), (1, 2, 2)]
        );
    }

    #[test]
    fn a_held_service_stays_held_and_the_next_instance_is_counted() {
        assert_eq!(answer(SlateAsk::HoldWrite, 0), STATUS_EINVAL);
        for (again, result) in [(0, SLATE_HOLD_DURABLE), (3, SLATE_HOLD_REDONE)] {
            assert_eq!(answer(SlateAsk::HoldWrite, 2), 0);
            on_service_next(SERVICE, 1);
            assert_eq!(write(SERVICE), done());
            assert_eq!(write(SERVICE), Ok(HELD));
            for operation in [BlockTransportOp::Flush, BlockTransportOp::Read] {
                let next = request(operation, 0);
                assert_eq!(
                    before_block_request(SERVICE, &next, false),
                    BlockFault::Hold
                );
            }
            assert_eq!(answer(SlateAsk::HoldResult, 0), STATUS_EAGAIN);
            // What the idle thread does, without the controller.
            lane().hold = Hold::Restarted { writes: None };
            assert_eq!(write(REPLACEMENT), done(), "a write of its start");
            on_service_next(REPLACEMENT, 1);
            for _ in 0..again {
                assert_eq!(write(REPLACEMENT), done());
            }
            assert_eq!(answer(SlateAsk::HoldResult, 0), STATUS_EAGAIN);
            on_service_complete();
            assert_eq!(answer(SlateAsk::HoldResult, 0), result);
        }
    }

    #[test]
    fn a_request_that_completes_first_is_not_held() {
        assert_eq!(answer(SlateAsk::HoldWrite, 2), 0);
        on_service_next(SERVICE, 1);
        assert_eq!(write(SERVICE), done());
        on_service_complete();
        assert_eq!(write(SERVICE), done(), "housekeeping after it");
        assert_eq!(answer(SlateAsk::HoldResult, 0), SLATE_HOLD_NOT_REACHED);
    }

    #[test]
    fn only_the_first_mebibyte_reads_as_zeros() {
        let shown = |start: u64| {
            let mut bytes = [0xAA; 4096];
            let view = DiskView {
                start_is_zero: true,
                alias_is_damaged: false,
            };
            view.show(start, &mut bytes);
            bytes.iter().filter(|byte| **byte == 0).count()
        };
        assert_eq!(shown(0), 4096);
        assert_eq!(shown(ZEROED_BYTES - 4096), 4096);
        assert_eq!(shown(ZEROED_BYTES - 512), 512);
        assert_eq!(shown(ZEROED_BYTES), 0);
    }

    #[test]
    fn a_read_of_the_alias_page_is_damaged_in_one_byte_and_no_other_is() {
        assert_eq!(answer(SlateAsk::DamageAlias, 0), 0);
        let read = request(BlockTransportOp::Read, 8);
        let mut page = [0x11; 4096];
        after_block_step(SERVICE, &read, &mut page, completed(&read));
        assert_eq!(page, [0x11; 4096]);
        page[100..110].copy_from_slice(&SLATE_PROBE_ALIAS_KEY);
        let stored = page;
        after_block_step(SERVICE, &read, &mut page, completed(&read));
        let changed = page.iter().zip(&stored).filter(|(now, was)| now != was);
        assert_eq!(changed.count(), 1);
    }

    /// The loop's own looks answer "timed out" too, and prove nothing.
    #[test]
    fn only_a_wait_that_blocked_until_its_deadline_is_a_real_one() {
        let timed_out = OBJECT_SERVICE_NEXT_TIMED_OUT;
        on_service_next(SERVICE, timed_out);
        assert_eq!(lane().counts.real_waits, 0, "it never blocked");
        lane().waiting = Some((SERVICE, Some(5)));
        on_service_next(SERVICE, 1);
        on_service_next(SERVICE, timed_out);
        assert_eq!(lane().counts.real_waits, 0, "work ended the wait");
        lane().waiting = Some((SERVICE, None));
        on_service_next(SERVICE, timed_out);
        lane().waiting = Some((SERVICE, Some(5)));
        on_service_next(REPLACEMENT, timed_out);
        assert_eq!(lane().counts.real_waits, 0, "another instance's wait");
        lane().waiting = Some((SERVICE, Some(5)));
        on_service_next(SERVICE, timed_out);
        assert_eq!(lane().counts.real_waits, 1);
        assert_eq!(lane().counts.timed_out, 5);
    }

    #[test]
    fn a_window_counts_requests_and_allows_no_block_write() {
        assert_eq!(answer(SlateAsk::WindowClose, 0), STATUS_EINVAL, "not open");
        for (requests, writes, expected, status) in [
            (2, 0, 2, 0),
            (1, 0, 2, STATUS_EIO),
            (3, 0, 2, STATUS_EIO),
            (2, 1, 2, STATUS_EIO),
        ] {
            assert_eq!(answer(SlateAsk::WindowOpen, 0), 0);
            for _ in 0..requests {
                on_service_next(SERVICE, 1);
            }
            for _ in 0..writes {
                assert_eq!(write(SERVICE), done());
            }
            assert_eq!(answer(SlateAsk::WindowClose, expected), status);
        }
    }

    #[test]
    fn each_session_end_counts_once_and_a_wrong_acknowledgement_is_told_apart() {
        for session in [11, 12, 11] {
            on_session_end_handed(session);
        }
        on_session_end_done(11, true);
        on_session_end_done(11, false);
        on_session_end_done(99, false);
        assert_eq!(
            lane().session_ends.ends,
            Ends {
                handed: 2,
                acknowledged: 1,
                twice: 1,
                unknown: 1
            }
        );
    }

    #[test]
    fn the_reports_add_up_only_with_the_last_one_printed_after_a_count() {
        let reopened = Some(StorageReportCode::Reopened);
        let send = |printed: &[Option<u64>]| {
            lane().reports = Reports::default();
            for printed in printed {
                on_service_report(reopened, *printed);
            }
            lane().reports
        };
        let good = send(&[Some(0), None, None, Some(2)]);
        assert!(good.add_up(4) && !good.add_up(3) && !good.add_up(5));
        assert!(!send(&[Some(0), None, None, Some(1)]).add_up(4), "one lost");
        assert!(!send(&[Some(0), None, Some(1), None]).add_up(4));
        assert!(!send(&[Some(0), Some(0)]).add_up(2), "none dropped");
        // A token came back between the drops.
        assert!(send(&[Some(0), None, Some(1), None, Some(1)]).add_up(5));
        assert_eq!(answer(SlateAsk::ReportsDropped, 0), 2);
    }

    /// A service that is gone then fails the boot, and is not the end of the script.
    #[test]
    fn a_boot_with_a_load_script_has_something_to_run() {
        assert!(runs_nothing(), "no role and no script");
        slatefs_load::name_scripts_for_test("progress,many-ends");
        assert!(!runs_nothing());
        assert!(!runs_gate(), "the memory gate's pass line is not for it");
    }

    #[test]
    fn the_scan_ends_after_the_last_word_that_is_not_zero() {
        let mut page = [0u8; 4096];
        assert_eq!(last_word_end(&page), None);
        page[0] = 1;
        assert_eq!(last_word_end(&page), Some(8));
        page[8] = 1;
        assert_eq!(last_word_end(&page), Some(16));
        page[4095] = 1;
        assert_eq!(last_word_end(&page), Some(4096));
    }
}
