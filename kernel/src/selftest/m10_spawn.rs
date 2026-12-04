//! #389 native spawn lane: one native app (the spawn probe, `clean-slate-spawn-probe-userspace`)
//! whose row holds the kernel console and `Grant::NativeSpawn`, started through the lifecycle
//! controller from `SPAWN_PROBE_MANIFEST`.
//!
//! The probe starts the `hello` program with syscall 30: with two arguments (it prints them on
//! the console and exits 0), with an exit code, with a fault, and hung until the probe stops
//! it, waiting for each through `WAIT` and its work set. It is refused a child with a grant its
//! row does not hold, and the kernel checks the refusal is in the audit log. It is told a
//! program that does not exist is not found. Last it starts a child that never ends and exits:
//! the kernel must tear that child down with it, and the lane passes there.
//!
//! With `m10-spawn-package-self-test` (#446) the storage service starts first and the probe's
//! row asks for its package steps (`SPAWN_PACKAGE_MANIFEST`): an installed app the program
//! table does not have starts from the apps folder, one asking for a grant its install
//! record does not allow is refused (the kernel checks the audit record), and a corrupt and a
//! truncated package are refused. The boot passes at the probe's done check.

use crate::arch::x86_64::context_switch::restore_task_context;
use crate::arch::x86_64::interrupt_context::SyscallContext;
use crate::capability::audit::with_audit_log;
use crate::diagnostics::log::kernel_log_fmt;
use crate::diagnostics::qemu::{fatal_kernel_error, qemu_exit, QEMU_EXIT_SUCCESS};
use crate::interrupt::timer::initialize_timer;
use crate::mm::frame_allocator::PageAllocator;
use crate::mm::paging::current_root_frame_address;
use crate::process::current_process_id;
use crate::process::id_allocator::{id_allocator_mut, IdAllocator};
use crate::process::process_registry_mut;
use crate::sched::dispatch::start_current_scheduler_thread;
use crate::sched::{scheduler_mut, Scheduler};
use crate::service::service_lifecycle_controller_mut;
use crate::syscall::install_service_lifecycle_syscall_allocator;
use crate::syscall::service_lifecycle_syscall_allocator_mut;
use clean_slate_capability::{AuditOutcome, HolderId, PolicyRefusal};
use clean_slate_native_abi::status::STATUS_EINVAL;
use clean_slate_service_fixtures::spawn_probe::{
    SpawnProbeFailure, SpawnProbeStep, SPAWN_PROBE_CHECK_FAILED, SPAWN_PROBE_CHECK_ORPHAN,
    SPAWN_PROBE_CHECK_REFUSED, SPAWN_PROBE_CHECK_STEP, SPAWN_PROBE_DENIED_GRANTS,
    SPAWN_PROBE_SERVICE_ID, SPAWN_PROBE_SUBOP_LANE_CHECK,
};
#[cfg(feature = "m10-spawn-package-self-test")]
use clean_slate_service_fixtures::spawn_probe::{
    SPAWN_PROBE_CHECK_PACKAGES_DONE, SPAWN_PROBE_CHECK_PACKAGE_DAMAGED,
    SPAWN_PROBE_CHECK_PACKAGE_MEMORY, SPAWN_PROBE_CHECK_PACKAGE_REFUSED,
    SPAWN_PROBE_CHECK_QUEUED_SAME,
};
use clean_slate_service_lifecycle::{ControlRequest, ControlRequestKind, LifecycleMessage};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

const SUPERVISOR_TEST_PID: u64 = 61;

static PROBE_PID: AtomicU64 = AtomicU64::new(0);
static ORPHAN_PID: AtomicU64 = AtomicU64::new(0);
/// Bit `code` for each step the probe reported.
static STEPS: AtomicU64 = AtomicU64::new(0);
static REFUSAL_AUDITED: AtomicBool = AtomicBool::new(false);
/// #446: damaged packages whose refusal the kernel found audited.
#[cfg(feature = "m10-spawn-package-self-test")]
static DAMAGED_AUDITED: AtomicU64 = AtomicU64::new(0);
/// #563: the package over its approved memory was refused, and the refusal audited.
#[cfg(feature = "m10-spawn-package-self-test")]
static MEMORY_AUDITED: AtomicBool = AtomicBool::new(false);
/// #578: queued starts whose refusal the kernel found audited exactly as their blocking start.
#[cfg(feature = "m10-spawn-package-self-test")]
static QUEUED_AUDITED: AtomicU64 = AtomicU64::new(0);

/// Serves the probe's lane check (`SYSCALL_NR_CAP_GRANT` sub-operation
/// [`SPAWN_PROBE_SUBOP_LANE_CHECK`]); `false` for any other sub-operation.
pub(crate) fn handle_harness_subop(frame: &mut SyscallContext) -> bool {
    if frame.rdi != SPAWN_PROBE_SUBOP_LANE_CHECK {
        return false;
    }
    let pid = current_process_id().unwrap_or(0);
    frame.rax = lane_check(pid, frame.rsi, frame.rdx);
    true
}

fn lane_check(pid: u64, check: u64, arg: u64) -> u64 {
    if pid == 0 || pid != PROBE_PID.load(Ordering::Relaxed) {
        return STATUS_EINVAL;
    }
    match check {
        SPAWN_PROBE_CHECK_STEP => {
            let Some(step) = SpawnProbeStep::from_code(arg) else {
                return STATUS_EINVAL;
            };
            STEPS.fetch_or(1 << step.code(), Ordering::Relaxed);
            kernel_log_fmt(format_args!("[M10.spawn] step {}\n", step.name()));
            0
        }
        SPAWN_PROBE_CHECK_REFUSED => {
            if arg != SPAWN_PROBE_DENIED_GRANTS.bits() || !refusal_is_audited(pid, arg) {
                fatal_kernel_error("[M10.spawn] the refused start has no audit record");
            }
            REFUSAL_AUDITED.store(true, Ordering::Relaxed);
            kernel_log_fmt(format_args!(
                "[M10.spawn] refusal audited actor={pid} missing={arg:#x}\n"
            ));
            0
        }
        #[cfg(feature = "m10-spawn-package-self-test")]
        SPAWN_PROBE_CHECK_PACKAGE_REFUSED => {
            use clean_slate_native_abi::spawn::app_with_program;
            use clean_slate_service_fixtures::spawn_probe::{
                PACKAGE_UNDECLARED_MISSING, PACKAGE_UNDECLARED_PROGRAM,
            };
            let package_app = app_with_program(
                u64::from(SPAWN_PROBE_SERVICE_ID.0),
                PACKAGE_UNDECLARED_PROGRAM,
            );
            if arg != PACKAGE_UNDECLARED_MISSING
                || !package_refusal_is_audited(pid, arg, package_app)
            {
                fatal_kernel_error("[M10.spawn] the refused package has no audit record");
            }
            REFUSAL_AUDITED.store(true, Ordering::Relaxed);
            kernel_log_fmt(format_args!(
                "[M10.spawn] package refusal audited actor={pid} app={package_app:#x} missing={arg:#x}\n"
            ));
            0
        }
        #[cfg(feature = "m10-spawn-package-self-test")]
        SPAWN_PROBE_CHECK_PACKAGE_DAMAGED => {
            use clean_slate_native_abi::spawn::{app_with_program, package_refusal};
            let Ok(program) = u16::try_from(arg) else {
                return STATUS_EINVAL;
            };
            let package_app = app_with_program(u64::from(SPAWN_PROBE_SERVICE_ID.0), program);
            if !package_audit_has(
                pid,
                PolicyRefusal::InvalidRequest,
                package_refusal::PACKAGE,
                package_app,
            ) {
                fatal_kernel_error("[M10.spawn] the refused damaged package has no audit record");
            }
            DAMAGED_AUDITED.fetch_add(1, Ordering::Relaxed);
            kernel_log_fmt(format_args!(
                "[M10.spawn] damaged package audited actor={pid} app={package_app:#x}\n"
            ));
            0
        }
        #[cfg(feature = "m10-spawn-package-self-test")]
        SPAWN_PROBE_CHECK_PACKAGE_MEMORY => {
            use clean_slate_native_abi::spawn::{app_with_program, package_refusal};
            use clean_slate_service_fixtures::spawn_probe::PACKAGE_MEMORY_PROGRAM;
            let package_app =
                app_with_program(u64::from(SPAWN_PROBE_SERVICE_ID.0), PACKAGE_MEMORY_PROGRAM);
            if arg != u64::from(PACKAGE_MEMORY_PROGRAM)
                || !package_audit_has(
                    pid,
                    PolicyRefusal::InvalidRequest,
                    package_refusal::MEMORY_NOT_APPROVED,
                    package_app,
                )
            {
                fatal_kernel_error(
                    "[M10.spawn] the package over its approved memory has no audit record",
                );
            }
            MEMORY_AUDITED.store(true, Ordering::Relaxed);
            kernel_log_fmt(format_args!(
                "[M10.spawn] memory refusal audited actor={pid} app={package_app:#x}
"
            ));
            0
        }
        #[cfg(feature = "m10-spawn-package-self-test")]
        SPAWN_PROBE_CHECK_QUEUED_SAME => {
            use clean_slate_native_abi::spawn::{app_with_program, package_refusal};
            use clean_slate_service_fixtures::spawn_probe::{
                PACKAGE_CORRUPT_PROGRAM, PACKAGE_MEMORY_PROGRAM, PACKAGE_TRUNCATED_PROGRAM,
                PACKAGE_UNDECLARED_MISSING, PACKAGE_UNDECLARED_PROGRAM,
            };
            let row = u64::from(SPAWN_PROBE_SERVICE_ID.0);
            let program = u16::try_from(arg).unwrap_or(u16::MAX);
            let app = app_with_program(row, program);
            // The record the blocking start of the case left (#446, #448, #563).
            let (refusal, count, handle) = match program {
                0 => (
                    PolicyRefusal::GrantNotHeld,
                    SPAWN_PROBE_DENIED_GRANTS.bits(),
                    0,
                ),
                PACKAGE_UNDECLARED_PROGRAM => {
                    (PolicyRefusal::GrantNotHeld, PACKAGE_UNDECLARED_MISSING, app)
                }
                PACKAGE_CORRUPT_PROGRAM | PACKAGE_TRUNCATED_PROGRAM => {
                    (PolicyRefusal::InvalidRequest, package_refusal::PACKAGE, app)
                }
                PACKAGE_MEMORY_PROGRAM => (
                    PolicyRefusal::InvalidRequest,
                    package_refusal::MEMORY_NOT_APPROVED,
                    app,
                ),
                _ => return STATUS_EINVAL,
            };
            // One record for the blocking start and one, the same, for the queued start.
            let same = package_audit_count(pid, refusal, count, handle);
            if same != 2 {
                kernel_log_fmt(format_args!(
                    "[M10.spawn] queued refusal case={arg} records={same}\n"
                ));
                fatal_kernel_error("[M10.spawn] the queued start was not audited as START was");
            }
            QUEUED_AUDITED.fetch_add(1, Ordering::Relaxed);
            kernel_log_fmt(format_args!(
                "[M10.spawn] queued refusal audited as blocking case={arg} records={same}\n"
            ));
            0
        }
        #[cfg(feature = "m10-spawn-package-self-test")]
        SPAWN_PROBE_CHECK_PACKAGES_DONE => {
            let every_step = SpawnProbeStep::PACKAGE_STEPS
                .iter()
                .fold(0u64, |bits, step| bits | 1 << step.code());
            if STEPS.load(Ordering::Relaxed) != every_step
                || !REFUSAL_AUDITED.load(Ordering::Relaxed)
                || DAMAGED_AUDITED.load(Ordering::Relaxed) != 2
                || !MEMORY_AUDITED.load(Ordering::Relaxed)
                || QUEUED_AUDITED.load(Ordering::Relaxed) != 5
            {
                fatal_kernel_error("[M10.spawn] the probe finished before every package step");
            }
            kernel_log_fmt(format_args!("[M10.spawn] PASS packages pid={pid}\n"));
            qemu_exit(QEMU_EXIT_SUCCESS)
        }
        SPAWN_PROBE_CHECK_ORPHAN => {
            ORPHAN_PID.store(arg, Ordering::Relaxed);
            kernel_log_fmt(format_args!("[M10.spawn] exiting with child pid={arg}\n"));
            0
        }
        SPAWN_PROBE_CHECK_FAILED => {
            match SpawnProbeFailure::decode(arg) {
                Some(failure) => kernel_log_fmt(format_args!(
                    "[M10.spawn] FAIL step={} got={:#x}\n",
                    failure.step.name(),
                    failure.got
                )),
                None => kernel_log_fmt(format_args!("[M10.spawn] FAIL raw={arg:#x}\n")),
            }
            fatal_kernel_error("[M10.spawn] probe failed")
        }
        _ => STATUS_EINVAL,
    }
}

/// Whether the audit log holds the probe's refused start, with the missing grants as its count.
fn refusal_is_audited(pid: u64, missing: u64) -> bool {
    with_audit_log(|log| {
        let (Some(oldest), Some(newest)) = (log.oldest_sequence(), log.newest_sequence()) else {
            return false;
        };
        (oldest..=newest)
            .filter_map(|sequence| log.get(sequence))
            .any(|event| {
                event.actor == HolderId(pid)
                    && event.outcome == AuditOutcome::refused(PolicyRefusal::GrantNotHeld)
                    && u64::from(event.count) == missing
            })
    })
}

/// #446: whether the audit log holds the probe's refused package start: its refusal, with the
/// grants the install record did not allow as its count and the package's app word as its
/// handle.
#[cfg(feature = "m10-spawn-package-self-test")]
fn package_refusal_is_audited(pid: u64, missing: u64, package_app: u64) -> bool {
    package_audit_has(pid, PolicyRefusal::GrantNotHeld, missing, package_app)
}

/// #446: whether the audit log holds a refused package start of `pid`'s: `refusal`, `count`
/// and the package's app word as its handle.
#[cfg(feature = "m10-spawn-package-self-test")]
fn package_audit_has(pid: u64, refusal: PolicyRefusal, count: u64, package_app: u64) -> bool {
    package_audit_count(pid, refusal, count, package_app) > 0
}

/// #578: how many such records the audit log holds.
#[cfg(feature = "m10-spawn-package-self-test")]
fn package_audit_count(pid: u64, refusal: PolicyRefusal, count: u64, package_app: u64) -> usize {
    with_audit_log(|log| {
        let (Some(oldest), Some(newest)) = (log.oldest_sequence(), log.newest_sequence()) else {
            return 0;
        };
        (oldest..=newest)
            .filter_map(|sequence| log.get(sequence))
            .filter(|event| {
                event.actor == HolderId(pid)
                    && event.outcome == AuditOutcome::refused(refusal)
                    && u64::from(event.count) == count
                    && event.handle == package_app
            })
            .count()
    })
}

/// Called by the teardown hook once `parent`'s running children are torn down. The lane
/// passes when the probe's last child went with it and every step came first.
pub(crate) fn on_children_torn_down(parent: u64, pids: &[u64]) {
    let orphan = ORPHAN_PID.load(Ordering::Relaxed);
    if parent != PROBE_PID.load(Ordering::Relaxed) || orphan == 0 {
        return;
    }
    if !pids.contains(&orphan) {
        fatal_kernel_error("[M10.spawn] the probe's last child was not torn down with it");
    }
    if unsafe { process_registry_mut().get(orphan).is_some() } {
        fatal_kernel_error("[M10.spawn] the probe's last child is still registered");
    }
    let every_step = SpawnProbeStep::ALL
        .iter()
        .fold(0u64, |bits, step| bits | 1 << step.code());
    // The orphan step is the teardown itself.
    let reported = STEPS.load(Ordering::Relaxed) | 1 << SpawnProbeStep::Orphan.code();
    if reported != every_step || !REFUSAL_AUDITED.load(Ordering::Relaxed) {
        fatal_kernel_error("[M10.spawn] probe exited before every step");
    }
    kernel_log_fmt(format_args!(
        "[M10.spawn] orphan pid={orphan} torn down with parent={parent}\n"
    ));
    kernel_log_fmt(format_args!("[M10.spawn] PASS pid={parent}\n"));
    qemu_exit(QEMU_EXIT_SUCCESS)
}

pub(crate) fn start_m10_spawn_self_test(page_allocator: PageAllocator) -> ! {
    unsafe {
        *id_allocator_mut() = IdAllocator::new();
        process_registry_mut().clear();
        *scheduler_mut() = Scheduler::new();
    }
    let kernel_root = current_root_frame_address();
    install_service_lifecycle_syscall_allocator(page_allocator);
    // #446: the package boot starts the storage service first, which serves the apps
    // directory; the probe's row then says which steps it runs.
    #[cfg(feature = "m10-spawn-package-self-test")]
    let (manifest, services) = (
        clean_slate_service_fixtures::spawn_probe::SPAWN_PACKAGE_MANIFEST,
        [
            clean_slate_service_fixtures::STORAGE_SERVICE_ID,
            SPAWN_PROBE_SERVICE_ID,
        ],
    );
    #[cfg(not(feature = "m10-spawn-package-self-test"))]
    let (manifest, services) = (
        clean_slate_service_fixtures::spawn_probe::SPAWN_PROBE_MANIFEST,
        [SPAWN_PROBE_SERVICE_ID],
    );
    let lifecycle_capability = {
        let controller = unsafe { service_lifecycle_controller_mut() };
        controller.clear();
        controller.use_scenario_manifest(manifest);
        controller.configure_launch_context(kernel_root);
        for service in services {
            controller
                .declare_service(service)
                .unwrap_or_else(|message| fatal_kernel_error(message));
        }
        controller
            .grant_lifecycle_control_capability(SUPERVISOR_TEST_PID, &services)
            .unwrap_or_else(|message| fatal_kernel_error(message))
    };
    let allocator = service_lifecycle_syscall_allocator_mut()
        .as_mut()
        .unwrap_or_else(|| fatal_kernel_error("[M10.spawn] allocator missing"));
    let controller = unsafe { service_lifecycle_controller_mut() };
    let mut started = 0;
    for service in services {
        started = controller
            .handle_control_message(
                allocator,
                SUPERVISOR_TEST_PID,
                lifecycle_capability,
                &LifecycleMessage::ControlRequest(ControlRequest::new(
                    service,
                    ControlRequestKind::Start,
                ))
                .encode(),
            )
            .unwrap_or_else(|_| fatal_kernel_error("[M10.spawn] service launch failed"))
            .event
            .map(|event| event.instance.pid.0)
            .unwrap_or_else(|| fatal_kernel_error("[M10.spawn] service pid missing"));
        if service != SPAWN_PROBE_SERVICE_ID {
            kernel_log_fmt(format_args!(
                "[M10.spawn] service {} started pid={started}\n",
                service.0
            ));
        }
    }
    // The probe is the last row started.
    let probe = started;
    PROBE_PID.store(probe, Ordering::Relaxed);
    kernel_log_fmt(format_args!("[M10.spawn] probe started pid={probe}\n"));

    initialize_timer();
    // #446: the storage service's block completion waits use TSC `MonotonicNs` deadlines, and
    // `m3-entry-self-test` skips calibration inside `initialize_timer`.
    #[cfg(feature = "m10-spawn-package-self-test")]
    crate::time::calibration::calibrate_apic_tick();
    let frame_pointer =
        start_current_scheduler_thread().unwrap_or_else(|message| fatal_kernel_error(message));
    unsafe { restore_task_context(frame_pointer) }
}
