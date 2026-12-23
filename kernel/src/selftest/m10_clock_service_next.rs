//! #550, in the clock lane once its clock fixture has exited: the storage service's
//! `SERVICE_NEXT` with a deadline, on the real blocking path.
//!
//! Two fixtures. The *service* holds the object service role (this lane runs no storage
//! service) and makes the calls; the *driver* acts only when it sees the service registered in
//! the wait table, so nothing here depends on who runs first. In order:
//!
//! 1. A deadline already past is answered at once, and one 50 ms away ends the wait at or after
//!    it.
//! 2. A wake with nothing to hand blocks again until the same absolute deadline; a request then
//!    ends the wait long before it.
//! 3. A request that comes after the deadline ended the wait, but before the service ran, is
//!    handed out: work goes before a timeout.
//! 4. The service is killed while it waits: its wait and deadline go with it.
//!
//! After 1, 2 and 3 the service has no wait registered, and after 4 no thread has.

use clean_slate_capability::syscall_abi::{SYSCALL_NR_CAP_OBJECT, SYSCALL_NR_WORK_SET};
use clean_slate_capability::HolderId;
use clean_slate_native_abi::status::{STATUS_EACCES, STATUS_EINVAL, STATUS_ETIMEDOUT};
use clean_slate_native_abi::storage_session::{
    ServiceNextArgs, OBJECT_SERVICE_FRAME_BYTES, OBJECT_SERVICE_NEXT_TIMED_OUT,
    OBJECT_SUBOP_REPORT_BOOT_EPOCH,
};
use clean_slate_native_abi::work_set::{WORK_SET_OP_CREATE, WORK_SET_OP_WAIT};
use clean_slate_service_fixtures::m6_fixture::{
    M6FixtureBootstrap, M6FixtureStep, ARG_DATA_PTR, ARG_RESULT_OF, M6_FIXTURE_DATA_BYTES,
};
use clean_slate_service_fixtures::OBJECT_SUBOP_SERVICE_NEXT;

use crate::arch::x86_64::context_switch::task_stack_top;
use crate::capability::object::{
    grant_object_service_role, hold_client_slot_for_self_test, reclaim_object_requests_for_holder,
    wake_object_service,
};
use crate::diagnostics::log::{kernel_log_fmt, kernel_log_line};
use crate::diagnostics::qemu::fatal_kernel_error;
use crate::mm::address_space::kernel_root_frame;
use crate::mm::frame_allocator::PageAllocator;
use crate::process::domain::teardown_process_by_id;
use crate::sched::task_stacks_mut;
use crate::sched::wait::{expire_waiters_due, wait_of, waiter_occupancy, Deadline};
use crate::selftest::m6_fixture::{
    fixture_service, lane_check_step, lane_query_step, on_fixture_exiting, spawn_fixture,
    wait_exit_step,
};
use crate::sync::global_cell::GlobalCell;
use crate::time::monotonic_ns;

const _: () = assert!(OBJECT_SERVICE_FRAME_BYTES <= M6_FIXTURE_DATA_BYTES);

const SOON_NS: u64 = 50_000_000;
/// Far past the lane's 60 s limit: a wait that ends did not end at this deadline.
const FAR_NS: u64 = 600_000_000_000;
/// How often the driver looks at the service, and at most how many times (10 s in all).
const DRIVE_PERIOD_NS: u64 = 5_000_000;
const DRIVE_PASSES: u64 = 2_000;

/// Service queries: its role handle; `r9` with a deadline [`SOON_NS`] or [`FAR_NS`] away.
const QUERY_ROLE: u64 = 0x10;
const QUERY_SOON: u64 = 0x11;
const QUERY_FAR: u64 = 0x12;
/// Service checks, after its call returned.
const CHECK_TIMED_OUT: u64 = 0x13;
const CHECK_WOKEN: u64 = 0x14;
const CHECK_WORK_BEFORE_TIMEOUT: u64 = 0x15;
/// Driver query: when to look next. Driver checks: act on a waiting service; all is done.
const QUERY_PERIOD: u64 = 0x16;
const CHECK_DRIVE: u64 = 0x17;
const CHECK_DONE: u64 = 0x18;

/// Holder ids no process has; each queues one request.
const CLIENTS: [HolderId; 2] = [HolderId(0xC10C_0001), HolderId(0xC10C_0002)];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    /// The service waits for its near deadline by itself.
    Soon,
    /// To be woken with nothing to hand, then handed a request; then the service checks.
    Far,
    FarAgain,
    Submitted,
    /// To be expired and handed a request in one step; then the service checks.
    Race,
    Raced,
    /// To be killed while it waits.
    Kill,
    Done,
}

struct State {
    service_pid: u64,
    driver_pid: u64,
    role: u64,
    stage: Stage,
    deadline_ns: u64,
}

static STATE: GlobalCell<Option<State>> = GlobalCell::new(None);

fn state() -> &'static mut State {
    unsafe {
        (*STATE.get())
            .as_mut()
            .unwrap_or_else(|| fatal_kernel_error("[M10.clock] SERVICE_NEXT state missing"))
    }
}

/// `r9` in the mode that takes session ends, with a deadline `delay_ns` from now, which becomes
/// the deadline the checks compare with.
fn arm(state: &mut State, delay_ns: u64) -> u64 {
    let args = ServiceNextArgs {
        takes_session_ends: true,
        deadline_us: Some((monotonic_ns() + delay_ns).div_ceil(1_000)),
    };
    state.deadline_ns = args.deadline_ns().unwrap_or(0);
    args.encode()
}

fn program(steps: &[M6FixtureStep]) -> M6FixtureBootstrap {
    let mut program = M6FixtureBootstrap::new();
    for step in steps {
        program
            .push(*step)
            .unwrap_or_else(|_| fatal_kernel_error("[M10.clock] program too long"));
    }
    program
}

const fn result_of(step: u64) -> u64 {
    ARG_RESULT_OF | step
}

fn service_program(after: u64) -> M6FixtureBootstrap {
    const ROLE: u64 = result_of(1);
    let next = |r9: u64, expect: u64| {
        M6FixtureStep::syscall(
            SYSCALL_NR_CAP_OBJECT,
            [OBJECT_SUBOP_SERVICE_NEXT, ROLE, ARG_DATA_PTR, 0, 0, r9],
        )
        .expect_eq(expect)
    };
    let not_waiting = ServiceNextArgs {
        takes_session_ends: true,
        deadline_us: Some(0),
    };
    program(&[
        // 0
        wait_exit_step(after),
        // 1
        lane_query_step(QUERY_ROLE, 0).expect_ne(STATUS_EINVAL),
        // 2: session ends are only for a boot with an epoch.
        M6FixtureStep::syscall(
            SYSCALL_NR_CAP_OBJECT,
            [OBJECT_SUBOP_REPORT_BOOT_EPOCH, ROLE, 1, 0, 0, 0],
        )
        .expect_eq(0),
        // 3
        next(not_waiting.encode(), OBJECT_SERVICE_NEXT_TIMED_OUT),
        // 4
        lane_query_step(QUERY_SOON, 0).expect_ne(STATUS_EINVAL),
        next(result_of(4), OBJECT_SERVICE_NEXT_TIMED_OUT),
        lane_check_step(CHECK_TIMED_OUT, 0),
        // 7
        lane_query_step(QUERY_FAR, 0).expect_ne(STATUS_EINVAL),
        next(result_of(7), 1),
        lane_check_step(CHECK_WOKEN, 0),
        // 10
        lane_query_step(QUERY_FAR, 0).expect_ne(STATUS_EINVAL),
        next(result_of(10), 1),
        lane_check_step(CHECK_WORK_BEFORE_TIMEOUT, 0),
        // 13
        lane_query_step(QUERY_FAR, 0).expect_ne(STATUS_EINVAL),
        // Killed here: a return, whatever it says, is a mismatch.
        next(result_of(13), u64::MAX),
        M6FixtureStep::report(),
    ])
}

fn driver_program(after: u64) -> M6FixtureBootstrap {
    program(&[
        // 0
        wait_exit_step(after),
        // 1
        M6FixtureStep::syscall(SYSCALL_NR_WORK_SET, [WORK_SET_OP_CREATE, 0, 0, 0, 0, 0])
            .expect_ne(STATUS_EACCES),
        // 2
        lane_query_step(QUERY_PERIOD, 0).expect_ne(STATUS_EINVAL),
        // 3: nothing sets bit 0; the service runs meanwhile.
        M6FixtureStep::syscall(
            SYSCALL_NR_WORK_SET,
            [WORK_SET_OP_WAIT, result_of(1), 1, result_of(2), 0, 0],
        )
        .expect_eq(STATUS_ETIMEDOUT),
        lane_check_step(CHECK_DRIVE, 0),
        M6FixtureStep::repeat(2, DRIVE_PASSES),
        lane_check_step(CHECK_DONE, 0),
        M6FixtureStep::report(),
    ])
}

/// Spawns both fixtures into scheduler slots 1 and 2; they start once `after` has exited.
pub(super) fn spawn(allocator: &mut PageAllocator, after: u64) {
    let mut spawn_one = |slot: usize, program: &M6FixtureBootstrap| {
        let stacks = unsafe { &*task_stacks_mut() };
        spawn_fixture(
            allocator,
            task_stack_top(&stacks[slot]),
            slot,
            fixture_service(slot as u64),
            program,
        )
        .unwrap_or_else(|message| fatal_kernel_error(message))
        .pid
    };
    let service_pid = spawn_one(1, &service_program(after));
    let driver_pid = spawn_one(2, &driver_program(after));
    let role = grant_object_service_role(HolderId(service_pid))
        .unwrap_or_else(|_| fatal_kernel_error("[M10.clock] service role grant failed"))
        .encode();
    unsafe {
        *STATE.get() = Some(State {
            service_pid,
            driver_pid,
            role,
            stage: Stage::Soon,
            deadline_ns: 0,
        });
    }
}

/// Whether `pid` is the driver, which reports only once every stage has passed.
pub(super) fn is_driver(pid: u64) -> bool {
    pid == state().driver_pid
}

fn mismatch(what: &str) -> u64 {
    let state = state();
    kernel_log_fmt(format_args!(
        "[M10.clock] SERVICE_NEXT {what} stage={:?} deadline_ns={} now={}\n",
        state.stage,
        state.deadline_ns,
        monotonic_ns()
    ));
    STATUS_EINVAL
}

/// The lane checks of the two fixtures; `EINVAL` for any other caller or check.
pub(super) fn lane_check(allocator: &mut PageAllocator, pid: u64, check: u64) -> u64 {
    let state = state();
    if pid == state.service_pid {
        service_check(state, check)
    } else if pid == state.driver_pid {
        driver_check(allocator, state, check)
    } else {
        STATUS_EINVAL
    }
}

fn service_check(state: &mut State, check: u64) -> u64 {
    match check {
        QUERY_ROLE => return state.role,
        QUERY_SOON => return arm(state, SOON_NS),
        QUERY_FAR => return arm(state, FAR_NS),
        _ => {}
    }
    if wait_of(state.service_pid).is_some() {
        return mismatch("left a wait registered");
    }
    let has_passed = monotonic_ns() >= state.deadline_ns;
    let (after, next, line) = match check {
        CHECK_TIMED_OUT if has_passed => (
            Stage::Soon,
            Stage::Far,
            "[M10.clock] SERVICE_NEXT timed out at its deadline",
        ),
        CHECK_WOKEN if !has_passed => (
            Stage::Submitted,
            Stage::Race,
            "[M10.clock] SERVICE_NEXT kept its deadline over a wake and took work before it",
        ),
        CHECK_WORK_BEFORE_TIMEOUT => (
            Stage::Raced,
            Stage::Kill,
            "[M10.clock] SERVICE_NEXT took work that came after its deadline ended the wait",
        ),
        _ => return mismatch("returned at the wrong time"),
    };
    if state.stage != after {
        return mismatch("returned out of turn");
    }
    // The taken request goes, or its requeue would wake the service's wait key when the service
    // is killed, and free the wait the teardown itself must cancel.
    for client in CLIENTS {
        reclaim_object_requests_for_holder(client);
    }
    state.stage = next;
    kernel_log_line(line);
    0
}

fn driver_check(allocator: &mut PageAllocator, state: &mut State, check: u64) -> u64 {
    match check {
        // Once all is done the remaining passes do not wait.
        QUERY_PERIOD if state.stage == Stage::Done => 1,
        QUERY_PERIOD => monotonic_ns() + DRIVE_PERIOD_NS,
        CHECK_DRIVE => drive(allocator, state),
        CHECK_DONE if state.stage == Stage::Done => 0,
        CHECK_DONE => mismatch("never got there"),
        _ => STATUS_EINVAL,
    }
}

/// Takes the stage's step if the service waits for it; nothing to do otherwise.
fn drive(allocator: &mut PageAllocator, state: &mut State) -> u64 {
    if !matches!(
        state.stage,
        Stage::Far | Stage::FarAgain | Stage::Race | Stage::Kill
    ) {
        return 0;
    }
    let Some((_, deadline)) = wait_of(state.service_pid) else {
        return 0;
    };
    if deadline != Some(Deadline::MonotonicNs(state.deadline_ns)) {
        return mismatch("waits with another deadline");
    }
    match state.stage {
        Stage::Far => {
            wake_object_service();
            if wait_of(state.service_pid).is_some() {
                return mismatch("was not woken");
            }
            state.stage = Stage::FarAgain;
        }
        Stage::FarAgain => {
            if hold_client_slot_for_self_test(CLIENTS[0]).is_err() {
                return mismatch("got no request");
            }
            state.stage = Stage::Submitted;
        }
        Stage::Race => {
            // The driver runs and the service is the only other thread, so this expires it alone.
            if expire_waiters_due(state.deadline_ns) != 1 {
                return mismatch("did not expire");
            }
            if hold_client_slot_for_self_test(CLIENTS[1]).is_err() {
                return mismatch("got no request");
            }
            state.stage = Stage::Raced;
        }
        _ => {
            if let Err(message) =
                teardown_process_by_id(allocator, kernel_root_frame(), state.service_pid, 0, false)
            {
                return mismatch(message);
            }
            on_fixture_exiting(state.service_pid);
            if wait_of(state.service_pid).is_some()
                || waiter_occupancy() != 0
                || expire_waiters_due(state.deadline_ns) != 0
            {
                return mismatch("left a wait behind when killed");
            }
            state.stage = Stage::Done;
            kernel_log_line("[M10.clock] SERVICE_NEXT left no wait or deadline when killed");
        }
    }
    0
}
