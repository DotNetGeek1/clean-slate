//! `system-test-hooks` (#218 S7b, S6d): the test-only differences between the kernel that
//! `cargo xtask test-system` boots and the default image. Nothing else enables the feature.
//!
//! **Fault bytes.** Each of eight control bytes on COM1 asks for the live instance of one service
//! to fault: Ctrl-\ (`0x1C`) the network service, Ctrl-] (`0x1D`) the compositor, Ctrl-^ (`0x1E`)
//! the desktop shell, Ctrl-_ (`0x1F`) the app, Ctrl-X (`0x18`) the console service (#310),
//! Ctrl-Y (`0x19`) the audit service (#219), Ctrl-T (`0x14`) the terminal and Ctrl-W (`0x17`)
//! the terminal's shell (#358). The default line discipline drops all eight as
//! unhandled control bytes in every build, so the hooks build changes nothing about how the
//! shell's input is processed; it only also notices them.
//!
//! The fault is a genuine CPU exception, not a simulated death: the hook points the saved
//! syscall frame of the target's thread parked in a syscall at address 0, which is unmapped
//! in every address space, and cancels its waits. The thread leaves the syscall, fetches its
//! next instruction from page 0 and takes a user-mode page fault. From there everything
//! (fault report, teardown, init's restart policy, the clients' `ServerGone`) is the
//! production path the default image runs.
//!
//! **Hang (#376).** Ctrl-N (`0x0E`) mutes the health reports of the live console service
//! instance: from then on the kernel still answers its `SERVICE_HEALTH` calls as accepted, so
//! the service keeps serving as before, but passes nothing on to init. To init that is an
//! instance whose loop has stopped turning, alive but silent; init must end it once its
//! liveness period passes and restart it under the row's policy. The mute belongs to that pid,
//! so the restarted instance reports again.
//!
//! **Storage crash in a save (#826).** Ctrl-E (`0x05`) and Ctrl-F (`0x06`) ask for the live
//! storage service to fault at a point of the serial shell's next save: Ctrl-E as it answers the
//! shell's second good `WRITE_AT` since, Ctrl-F as it takes the shell's next `COMMIT`, which is
//! not carried out. The syscall it is in returns to address 0, as above. The line says how many
//! good commits, anyone's, there were since the shell's first such write: with none the shell's
//! file on the disk is as it was. Each client that lost changes, in this crash or any other, has
//! a line of its own (`[HOOK] storage loss client=PID`): it is refused once and may end for it,
//! as the audit service does.
//!
//! **Display mode (#314).** Ctrl-V (`0x16`) asks the display for its smallest settable mode
//! other than the current one, through the same `SET_MODE` path the presenter's syscall takes,
//! on behalf of the bound presenter: a mode change the compositor did not start, so a lane can
//! check that the desktop re-lays itself out. A busy display (a present or a mode change in
//! flight) is asked again on the next tick; the hook logs the size and the answer once.
//!
//! **Audit flood.** Ctrl-A (`0x01`) queues one denial and Ctrl-B (`0x02`) commits the queue. In
//! one interrupt-context call the kernel denies init one audit-log read (the witness), then
//! denies the shell's holder one read per queued byte, through the production rights check that
//! records each refusal. Nothing else records in between, so what the ring keeps is decided by
//! its rules alone: the witness, and the shell's identical denials summarised (#504) into one
//! record that counts them. The hook logs the sequences it used and how many records the
//! shell's holder keeps; the audit service must report exactly that, from its own reads. Before the
//! flood it also logs how many records of the audit service's own reads the log holds, which
//! polling must neither grow nor lose, and how many records a full log has aged out (the only
//! way the reader's one record can go).
//!
//! **Desktop evidence.** Three checks need a kernel-chosen moment and are lane evidence rather
//! than system behaviour:
//! - the desktop resource snapshot, taken at the first quiescence (no runnable thread, no
//!   present in flight) once the compositor, desktop shell and app instances, and on the default
//!   desktop the terminal's and its shell's, are live and have all reported ready: the first is
//!   `[RSRC] baseline`, each later one is compared with it. The baseline also waits until every
//!   at-boot row init starts has settled, whatever its desktop role, and until init has reported
//!   that its boot has settled (`[HOOK] init settled`, init's one `SERVICE_READY` with
//!   `INIT_BOOT_SETTLED_DETAIL`, from init's pid only: a row waiting on init's retry timer looks
//!   `Faulted` or `Exited` to the kernel, like a row init gave up), logging
//!   `[RSRC] deferred boot rows=N init=0|1` while it does (#619; no time limit, since a baseline
//!   taken early is wrong). Quiescent is not settled: a
//!   client can be blocked with a timeout on storage while storage waits on the device and the
//!   client's reply sits queued. So the snapshot is also put off while any port request or event
//!   is queued or a block request is in flight (`[RSRC] deferred ...` once, then
//!   `[RSRC] deferral end ...` before the snapshot), for at most 5 s, after which it is taken as it
//!   stands so a real residue still shows (#602);
//! - after the baseline, `[IDLE ] quiet ... presents=N` once per stretch of at least half a
//!   second in which nothing ran, so a lane can require that an untouched desktop does not
//!   present;
//! - the stale-generation probe: a desktop client launched after a compositor restart is given a
//!   probe record naming the previous compositor generation's port, which must be refused as
//!   stale by the live port and is then revoked. The terminal is probed like the app.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};

use clean_slate_capability::{AuditEvent, AuditKind, HolderId, ResourceClass, ResourceRef, Rights};
use clean_slate_native_abi::object::{OBJECT_OP_COMMIT, OBJECT_OP_WRITE_AT, OBJECT_STATUS_OK};
use clean_slate_native_abi::service_ready::{ServiceReadyResult, INIT_BOOT_SETTLED_DETAIL};
use clean_slate_port::PortError;
use clean_slate_service_fixtures::manifest::Start;
use clean_slate_service_fixtures::{
    AUDIT_SERVICE_ID, COMPOSITOR_SERVICE_ID, CONSOLE_SERVICE_ID, DESKTOP_SHELL_SERVICE_ID,
    PLAYGROUND_SERVICE_ID, SYSTEM_SHELL_SERVICE_ID, TERMINAL_SERVICE_ID, TERMINAL_SHELL_SERVICE_ID,
};
use clean_slate_service_lifecycle::{ServiceId, ServiceInstanceId, ServiceLifecycleState};

use crate::arch::x86_64::interrupt_context::SyscallContext;
use crate::capability::network::NETWORK_SERVICE_ID;
use crate::diagnostics::log::kernel_log_fmt;
use crate::process::domain::{desktop_resource_snapshot, DesktopResourceSnapshot};
use crate::sync::global_cell::GlobalCell;

use super::control::with_service_lifecycle_controller;

/// Where the redirected thread resumes: page 0 is never mapped, so the fetch faults.
const FAULT_USER_RIP: u64 = 0;

/// One service a COM1 byte faults.
struct FaultTarget {
    byte: u8,
    service: ServiceId,
    name: &'static str,
}

/// None of these bytes is printable or one the line discipline acts on (CR, LF, BS, DEL,
/// Ctrl-U, Ctrl-D), so each reaches the discipline as an ordinary dropped control byte.
const FAULT_TARGETS: [FaultTarget; 8] = [
    FaultTarget {
        byte: 0x1c,
        service: NETWORK_SERVICE_ID,
        name: "network",
    },
    FaultTarget {
        byte: 0x1d,
        service: COMPOSITOR_SERVICE_ID,
        name: "compositor",
    },
    FaultTarget {
        byte: 0x1e,
        service: DESKTOP_SHELL_SERVICE_ID,
        name: "desktop-shell",
    },
    FaultTarget {
        byte: 0x1f,
        service: PLAYGROUND_SERVICE_ID,
        name: "app",
    },
    FaultTarget {
        byte: 0x18,
        service: CONSOLE_SERVICE_ID,
        name: "console",
    },
    FaultTarget {
        byte: 0x19,
        service: AUDIT_SERVICE_ID,
        name: "audit",
    },
    FaultTarget {
        byte: 0x14,
        service: TERMINAL_SERVICE_ID,
        name: "terminal",
    },
    FaultTarget {
        byte: 0x17,
        service: TERMINAL_SHELL_SERVICE_ID,
        name: "terminal-shell",
    },
];

/// Set by the receive path, cleared once the fault is armed or there is nothing to fault.
static FAULT_REQUESTED: [AtomicBool; FAULT_TARGETS.len()] =
    [const { AtomicBool::new(false) }; FAULT_TARGETS.len()];

/// Like the fault bytes, ordinary dropped control bytes to the line discipline.
const AUDIT_FLOOD_QUEUE_BYTE: u8 = 0x01;
const AUDIT_FLOOD_COMMIT_BYTE: u8 = 0x02;

const DISPLAY_MODE_BYTE: u8 = 0x16;

/// Ctrl-E and Ctrl-F: fault the storage service in the middle of the serial shell's save (#826).
const STORAGE_FAULT_AT_WRITE_BYTE: u8 = 0x05;
const STORAGE_FAULT_AT_COMMIT_BYTE: u8 = 0x06;
/// The byte whose fault is asked for; 0 for none.
static STORAGE_FAULT_ARMED: AtomicU8 = AtomicU8::new(0);
/// Since it was asked for: the shell's good `WRITE_AT`s, and the good commits after the first.
static STORAGE_SHELL_WRITES: AtomicU32 = AtomicU32::new(0);
static STORAGE_COMMITS: AtomicU32 = AtomicU32::new(0);
/// The object syscall the storage service is in returns to [`FAULT_USER_RIP`].
static STORAGE_FAULT_NOW: AtomicBool = AtomicBool::new(false);

/// Ctrl-N: mute the console service's health reports (#376).
const HEALTH_MUTE_BYTE: u8 = 0x0e;
static HEALTH_MUTE_REQUESTED: AtomicBool = AtomicBool::new(false);
/// The pid whose reports are dropped; 0 for none.
static HEALTH_MUTED_PID: AtomicU64 = AtomicU64::new(0);
static DISPLAY_MODE_REQUESTED: AtomicBool = AtomicBool::new(false);

static AUDIT_FLOOD_QUEUED: AtomicU32 = AtomicU32::new(0);
static AUDIT_FLOOD_COMMIT: AtomicBool = AtomicBool::new(false);

/// Printed once COM1 receive is on, so every transcript says which build produced it.
pub(crate) fn announce() {
    kernel_log_fmt(format_args!(
        "[HOOK] system-test-hooks build: Ctrl-\\ on COM1 faults the network service, Ctrl-] the compositor, Ctrl-^ the desktop shell, Ctrl-_ the app, Ctrl-X the console service, Ctrl-Y the audit service, Ctrl-T the terminal, Ctrl-W the terminal's shell; Ctrl-A queues an audit denial, Ctrl-B commits them; Ctrl-V sets the smallest other display mode; Ctrl-N mutes the console service's health reports; Ctrl-E faults the storage service at the shell's second write, Ctrl-F at its commit\n"
    ));
}

/// COM1 receive path: records a fault request when `byte` is a fault byte, and counts the
/// audit flood bytes.
pub(crate) fn observe_received_byte(byte: u8) {
    if let Some(index) = FAULT_TARGETS.iter().position(|target| target.byte == byte) {
        FAULT_REQUESTED[index].store(true, Ordering::Relaxed);
    }
    match byte {
        AUDIT_FLOOD_QUEUE_BYTE => {
            AUDIT_FLOOD_QUEUED.fetch_add(1, Ordering::Relaxed);
        }
        AUDIT_FLOOD_COMMIT_BYTE => AUDIT_FLOOD_COMMIT.store(true, Ordering::Relaxed),
        DISPLAY_MODE_BYTE => DISPLAY_MODE_REQUESTED.store(true, Ordering::Relaxed),
        HEALTH_MUTE_BYTE => HEALTH_MUTE_REQUESTED.store(true, Ordering::Relaxed),
        STORAGE_FAULT_AT_WRITE_BYTE | STORAGE_FAULT_AT_COMMIT_BYTE => {
            STORAGE_SHELL_WRITES.store(0, Ordering::Relaxed);
            STORAGE_COMMITS.store(0, Ordering::Relaxed);
            STORAGE_FAULT_ARMED.store(byte, Ordering::Relaxed);
        }
        _ => {}
    }
}

/// Arms requested faults and runs a committed audit flood. Called after every COM1 receive
/// interrupt and on every timer tick: a thread can only be redirected while it is parked in a
/// syscall, so a request that arrives while the target is running waits for the next tick that
/// finds it parked.
pub(crate) fn run_pending() {
    for (target, requested) in FAULT_TARGETS.iter().zip(&FAULT_REQUESTED) {
        if requested.load(Ordering::Relaxed) {
            arm(target, requested);
        }
    }
    if AUDIT_FLOOD_COMMIT.swap(false, Ordering::Relaxed) {
        audit_flood(AUDIT_FLOOD_QUEUED.swap(0, Ordering::Relaxed));
    }
    if DISPLAY_MODE_REQUESTED.load(Ordering::Relaxed) {
        set_display_mode();
    }
    if HEALTH_MUTE_REQUESTED.swap(false, Ordering::Relaxed) {
        mute_console_health();
    }
}

fn is_serial_shell(client: u64) -> bool {
    with_service_lifecycle_controller(|controller| controller.live_pid(SYSTEM_SHELL_SERVICE_ID))
        == Some(client)
}

/// The storage service `server` takes `client`'s request `op` (#826).
pub(crate) fn on_storage_request(server: u64, client: u64, op: u64) {
    if STORAGE_FAULT_ARMED.load(Ordering::Relaxed) == STORAGE_FAULT_AT_COMMIT_BYTE
        && op == OBJECT_OP_COMMIT
        && is_serial_shell(client)
    {
        fault_storage(server, "commit");
    }
}

/// The storage service `server` answers `client`'s request `op` with `status` (#826). `commits`:
/// a good answer means that everything staged is durable.
pub(crate) fn on_storage_answer(server: u64, client: u64, op: u64, status: u64, commits: bool) {
    let armed = STORAGE_FAULT_ARMED.load(Ordering::Relaxed);
    if armed == 0 || status != OBJECT_STATUS_OK {
        return;
    }
    if commits && STORAGE_SHELL_WRITES.load(Ordering::Relaxed) > 0 {
        STORAGE_COMMITS.fetch_add(1, Ordering::Relaxed);
    }
    if op == OBJECT_OP_WRITE_AT && is_serial_shell(client) {
        let writes = STORAGE_SHELL_WRITES.fetch_add(1, Ordering::Relaxed) + 1;
        if armed == STORAGE_FAULT_AT_WRITE_BYTE && writes == 2 {
            fault_storage(server, "write");
        }
    }
}

/// `client` relied on changes that went with the storage service (#826).
pub(crate) fn on_storage_loss(client: u64) {
    kernel_log_fmt(format_args!("[HOOK] storage loss client={client}\n"));
}

fn fault_storage(server: u64, at: &str) {
    STORAGE_FAULT_ARMED.store(0, Ordering::Relaxed);
    STORAGE_FAULT_NOW.store(true, Ordering::Relaxed);
    kernel_log_fmt(format_args!(
        "[HOOK] storage fault armed pid={server} at={at} writes={} commits={} at-ms={}\n",
        STORAGE_SHELL_WRITES.load(Ordering::Relaxed),
        STORAGE_COMMITS.load(Ordering::Relaxed),
        uptime_ms()
    ));
}

/// After every object syscall: the one the fault was asked for in returns to address 0.
pub(crate) fn redirect_storage_service(frame: &mut SyscallContext) {
    if STORAGE_FAULT_NOW.swap(false, Ordering::Relaxed) {
        frame.user_rip = FAULT_USER_RIP;
    }
}

/// Ctrl-N: from now on the live console instance's health reports go nowhere.
fn mute_console_health() {
    let instance = with_service_lifecycle_controller(|controller| {
        controller.live_service_instance_id(CONSOLE_SERVICE_ID)
    });
    let Some(instance) = instance else {
        kernel_log_fmt(format_args!(
            "[HOOK] console health mute requested but no console instance is live; ignored\n"
        ));
        return;
    };
    HEALTH_MUTED_PID.store(instance.pid.0, Ordering::Relaxed);
    kernel_log_fmt(format_args!(
        "[HOOK] console health muted pid={} gen={} at-ms={}\n",
        instance.pid.0,
        instance.generation.0,
        uptime_ms()
    ));
}

/// Whether `instance`'s health report is to be dropped (Ctrl-N).
pub(crate) fn health_report_muted(instance: ServiceInstanceId) -> bool {
    let muted = HEALTH_MUTED_PID.load(Ordering::Relaxed);
    muted != 0 && muted == instance.pid.0
}

/// Ctrl-V: the smallest other settable mode, retried while the display is busy.
fn set_display_mode() {
    use clean_slate_graphics::display::DisplayError;

    let Some(((width, height), result)) = crate::device::display::hook_set_smallest_mode() else {
        DISPLAY_MODE_REQUESTED.store(false, Ordering::Relaxed);
        kernel_log_fmt(format_args!(
            "[HOOK] display mode requested but no presenter or other settable mode; ignored\n"
        ));
        return;
    };
    if result == Err(DisplayError::BufferBusy) {
        return;
    }
    DISPLAY_MODE_REQUESTED.store(false, Ordering::Relaxed);
    match result {
        Ok(()) => kernel_log_fmt(format_args!(
            "[HOOK] display mode {width}x{height} requested status=ok at-ms={}\n",
            uptime_ms()
        )),
        Err(error) => kernel_log_fmt(format_args!(
            "[HOOK] display mode {width}x{height} requested status={error:?}\n"
        )),
    }
}

/// Runs with interrupts masked, so the witness and the denials take contiguous sequences.
fn audit_flood(denials: u32) {
    use crate::capability::audit::{with_audit_log, AUDIT_RESOURCE};

    let Some(init) = super::system_init::init_pid() else {
        kernel_log_fmt(format_args!(
            "[HOOK] audit flood requested before init launched; ignored\n"
        ));
        return;
    };
    let Some(shell) = with_service_lifecycle_controller(|controller| {
        controller.live_pid(SYSTEM_SHELL_SERVICE_ID)
    }) else {
        kernel_log_fmt(format_args!(
            "[HOOK] audit flood requested but no shell instance is live; ignored\n"
        ));
        return;
    };
    let read_audit_log = |holder: u64| {
        u32::from(crate::capability::holder_has_resource_rights(
            HolderId(holder),
            AUDIT_RESOURCE,
            Rights::AUDIT_READ,
        ))
    };
    let reader =
        with_service_lifecycle_controller(|controller| controller.live_pid(AUDIT_SERVICE_ID))
            .unwrap_or(0);
    let (reader_reads, aged_out) = with_audit_log(|log| {
        let is_read_by_reader = |event: &AuditEvent| {
            event.actor == HolderId(reader)
                && event.kind == AuditKind::Authorize
                && event.class == ResourceClass::Audit
                && event.requested == Rights::AUDIT_READ
                && event.is_allowed()
        };
        let reader_reads = log.oldest_sequence().map_or(0, |oldest| {
            (oldest..log.next_sequence())
                .filter_map(|sequence| log.get(sequence))
                .filter(is_read_by_reader)
                .count()
        });
        (reader_reads, log.aged_out())
    });
    let witness_seq = with_audit_log(|log| log.next_sequence());
    let mut allowed = read_audit_log(init);
    let first_seq = with_audit_log(|log| log.next_sequence());
    for _ in 0..denials {
        allowed += read_audit_log(shell);
    }
    let (next_seq, held) =
        with_audit_log(|log| (log.next_sequence(), log.held_by(HolderId(shell))));
    kernel_log_fmt(format_args!(
        "[HOOK] audit flood witness-holder={init} witness-seq={witness_seq} holder={shell} denials={denials} first-seq={first_seq} next-seq={next_seq} allowed={allowed} held={held} reader={reader} reader-reads={reader_reads} aged-out={aged_out}\n"
    ));
}

fn arm(target: &FaultTarget, requested: &AtomicBool) {
    let (instance, pid) = with_service_lifecycle_controller(|controller| {
        (
            controller.live_service_instance_id(target.service),
            controller.live_pid(target.service),
        )
    });
    let Some(instance) = instance else {
        requested.store(false, Ordering::Relaxed);
        kernel_log_fmt(format_args!(
            "[HOOK] {name} fault requested but no {name} instance is live; ignored\n",
            name = target.name
        ));
        return;
    };
    let Some(pid) = pid else {
        return;
    };
    let Some(process_generation) = crate::process::live_instance_generation(pid) else {
        return;
    };
    let Some(parked_in) = crate::sched::wait::redirect_parked_syscall(pid, FAULT_USER_RIP) else {
        return;
    };
    requested.store(false, Ordering::Relaxed);
    kernel_log_fmt(format_args!(
        "[HOOK] {} fault armed pid={} gen={} user_rip={:#x} parked-in={} at-ms={}\n",
        target.name,
        pid,
        instance.generation.0,
        FAULT_USER_RIP,
        parked_in.name(),
        uptime_ms()
    ));
    crate::sched::wait::cancel_waiters_for_process(pid, process_generation);
}

/// Kernel monotonic time, for the lane to measure restart delays on the guest's clock.
fn uptime_ms() -> u64 {
    crate::time::monotonic_ns() / 1_000_000
}

/// The rows the desktop evidence follows. The last two are declared only on the default
/// desktop; on the bare one they are left out of the snapshot and its line.
const DESKTOP_ROWS: [ServiceId; 5] = [
    COMPOSITOR_SERVICE_ID,
    DESKTOP_SHELL_SERVICE_ID,
    PLAYGROUND_SERVICE_ID,
    TERMINAL_SERVICE_ID,
    TERMINAL_SHELL_SERVICE_ID,
];
const TERMINAL_ROW: usize = 3;

struct DesktopEvidence {
    /// Each desktop row's pid that last reported ready.
    ready: [Option<u64>; 5],
    /// The desktop row pids the last snapshot was taken with; 0 for a row not declared.
    snapshot_pids: Option<[u64; 5]>,
    baseline: Option<DesktopResourceSnapshot>,
    /// The snapshot being put off while work is still moving (#602).
    deferral: Option<Deferral>,
    /// Whether the current stretch of the baseline being put off for pending at-boot rows (#619)
    /// has been logged.
    boot_deferral_reported: bool,
    /// The live compositor's port generation, and the one before it once it has restarted.
    port_generation: Option<u32>,
    retired_port_generation: Option<u32>,
    /// The quiet stretch in progress: when it began and the display's submitted sequence then.
    quiet_since: Option<(u64, u64)>,
    quiet_reported: bool,
}

static EVIDENCE: GlobalCell<DesktopEvidence> = GlobalCell::new(DesktopEvidence {
    ready: [None; 5],
    snapshot_pids: None,
    baseline: None,
    deferral: None,
    boot_deferral_reported: false,
    port_generation: None,
    retired_port_generation: None,
    quiet_since: None,
    quiet_reported: false,
});

/// How long nothing may run before a quiet stretch is reported.
const QUIET_PROOF_NS: u64 = 500_000_000;

fn evidence() -> &'static mut DesktopEvidence {
    unsafe { &mut *EVIDENCE.get() }
}

fn desktop_row_index(service: ServiceId) -> Option<usize> {
    DESKTOP_ROWS.iter().position(|row| *row == service)
}

/// Set once init has reported that its boot settled (#619); never cleared.
static INIT_BOOT_SETTLED: AtomicBool = AtomicBool::new(false);

/// What a `SERVICE_READY` call is to the boot-settle gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SettleReport {
    /// Not init's boot-settled report: the call is handled as in every build.
    NotOne,
    /// Init's first report: the gate opens.
    First,
    /// Init reported again; nothing changes.
    Repeat,
}

/// Classifies `detail` from `caller_pid`. Only the kernel-identified init (`init_pid`) can send
/// the report: from any other pid, the same detail word is that caller's own ready report and
/// leaves `settled` as it was.
fn settle_report(
    settled: &AtomicBool,
    caller_pid: u64,
    init_pid: Option<u64>,
    detail: u64,
) -> SettleReport {
    if detail != INIT_BOOT_SETTLED_DETAIL || init_pid != Some(caller_pid) {
        return SettleReport::NotOne;
    }
    if settled.swap(true, Ordering::Relaxed) {
        SettleReport::Repeat
    } else {
        SettleReport::First
    }
}

/// `SERVICE_READY` from `caller_pid`, before the controller sees it: the answer to init's
/// boot-settled report, or `None` for every other call. Reads only init's pid and this module's
/// flag, so it takes no controller (#521, #576).
pub(crate) fn on_ready_call(caller_pid: u64, detail: u64) -> Option<ServiceReadyResult> {
    match settle_report(
        &INIT_BOOT_SETTLED,
        caller_pid,
        super::system_init::init_pid(),
        detail,
    ) {
        SettleReport::NotOne => None,
        SettleReport::First => {
            kernel_log_fmt(format_args!(
                "{}\n",
                InitSettledLine {
                    pid: caller_pid,
                    ms: uptime_ms()
                }
            ));
            Some(ServiceReadyResult::Accepted)
        }
        SettleReport::Repeat => Some(ServiceReadyResult::NotStarting),
    }
}

/// `[HOOK] init settled pid=N ms=N`: init's boot-settled report was taken.
struct InitSettledLine {
    pid: u64,
    ms: u64,
}

impl core::fmt::Display for InitSettledLine {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "[HOOK] init settled pid={} ms={}",
            self.pid,
            saturated(self.ms)
        )
    }
}

/// The kernel accepted `pid`'s ready report for `service`.
pub(crate) fn on_service_ready(service: ServiceId, pid: u64) {
    if let Some(index) = desktop_row_index(service) {
        evidence().ready[index] = Some(pid);
        kernel_log_fmt(format_args!(
            "[HOOK] ready service={} pid={pid} at-ms={}\n",
            service.0,
            uptime_ms()
        ));
    }
}

/// `service`'s instance `pid` has its grants and passed its launch audit; it has not run.
/// A compositor's port generation is recorded; a desktop client launched after a compositor
/// restart runs the stale-generation probe.
pub(crate) fn on_service_launched(service: ServiceId, pid: u64) {
    kernel_log_fmt(format_args!(
        "[HOOK] launched service={} pid={pid} at-ms={}\n",
        service.0,
        uptime_ms()
    ));
    let Some(generation) = crate::process::live_instance_generation(pid) else {
        return;
    };
    let state = evidence();
    if service == COMPOSITOR_SERVICE_ID {
        state.retired_port_generation = state.port_generation;
        state.port_generation = Some(generation.0);
        return;
    }
    if service != DESKTOP_SHELL_SERVICE_ID
        && service != PLAYGROUND_SERVICE_ID
        && service != TERMINAL_SERVICE_ID
    {
        return;
    }
    if let (Some(retired), Some(live)) = (state.retired_port_generation, state.port_generation) {
        probe_stale_generation(service, pid, retired, live);
    }
}

/// Grants `pid` a connect record on the retired compositor generation's port, asks the live
/// port to accept it, then revokes it. The refusal must be `Stale`.
fn probe_stale_generation(service: ServiceId, pid: u64, retired: u32, live: u32) {
    use crate::capability::graphics::APP_GRAPHICS_RIGHTS;

    let holder = HolderId(pid);
    let retired_port =
        ResourceRef::graphics(u64::from(COMPOSITOR_SERVICE_ID.0), u64::from(retired));
    let Ok(handle) = crate::capability::grant_root(holder, retired_port, APP_GRAPHICS_RIGHTS)
    else {
        kernel_log_fmt(format_args!(
            "[HOOK] stale generation probe service={} pid={pid}: probe record refused\n",
            service.0
        ));
        return;
    };
    let outcome = super::port::kernel_client_connect(
        holder,
        handle,
        ResourceClass::Graphics,
        u64::from(COMPOSITOR_SERVICE_ID.0),
    );
    if let Ok(connection) = outcome {
        let _ = super::port::kernel_client_close(holder, connection, 0);
    }
    // Only this record: revoking by resource would match every generation of the port.
    let revoked = u8::from(
        unsafe { crate::capability::capability_space_mut() }
            .revoke(handle)
            .is_ok(),
    );
    if revoked == 1 {
        crate::capability::audit::record_kernel_revoke(holder, retired_port, 1);
    }
    let outcome = outcome.map(|_| ());
    kernel_log_fmt(format_args!(
        "[HOOK] stale generation probe service={} pid={pid} port={}:{retired} live={}:{live} result={} revoked={revoked}\n",
        service.0,
        COMPOSITOR_SERVICE_ID.0,
        COMPOSITOR_SERVICE_ID.0,
        connect_outcome_name(outcome)
    ));
}

fn connect_outcome_name(outcome: Result<(), PortError>) -> &'static str {
    match outcome {
        Ok(()) => "connected",
        Err(PortError::Stale) => "stale",
        Err(PortError::Denied) => "denied",
        Err(PortError::Refused) => "refused",
        Err(PortError::Invalid) => "invalid",
        Err(PortError::NoSpace) => "nospace",
        Err(_) => "other",
    }
}

/// The idle thread is about to halt (interrupts off): the resource snapshot and the quiet proof.
pub(crate) fn on_idle() {
    snapshot_at_quiescence();
    observe_quiet();
}

/// The idle thread is about to dispatch a thread: the quiet stretch, if any, ends.
pub(crate) fn on_idle_exit() {
    let state = evidence();
    state.quiet_since = None;
    state.quiet_reported = false;
}

/// Once the desktop baseline is taken, each stretch of [`QUIET_PROOF_NS`] in which no thread ran
/// and no present was in flight logs `[IDLE ] quiet` once, with the presents submitted during
/// it: a desktop nobody touches must not present.
fn observe_quiet() {
    let state = evidence();
    if state.baseline.is_none() {
        return;
    }
    let status = crate::device::display::with_active_display(|display| {
        display.map(|display| display.state().status())
    });
    if unsafe { crate::sched::scheduler_mut() }.has_runnable_threads()
        || status.is_some_and(|status| status.in_flight_index.is_some())
    {
        state.quiet_since = None;
        return;
    }
    let submitted_seq = status.map_or(0, |status| status.submitted_seq);
    let now_ns = crate::time::monotonic_ns();
    match state.quiet_since {
        None => state.quiet_since = Some((now_ns, submitted_seq)),
        Some((since_ns, since_seq))
            if !state.quiet_reported && now_ns.saturating_sub(since_ns) >= QUIET_PROOF_NS =>
        {
            state.quiet_reported = true;
            kernel_log_fmt(format_args!(
                "[IDLE ] quiet ms={} presents={} seq={submitted_seq}\n",
                now_ns.saturating_sub(since_ns) / 1_000_000,
                submitted_seq.saturating_sub(since_seq)
            ));
        }
        Some(_) => {}
    }
}

/// Takes the desktop resource snapshot once every live desktop row has reported ready under a
/// set of pids not yet snapshotted, and the system is quiescent and settled: no port request
/// or event queued and no block request in flight, or [`SETTLE_LIMIT_NS`] spent waiting for
/// that (#602, [`decide_snapshot`]). The baseline also waits, with no time limit, until no
/// at-boot row is pending ([`boot_rows_pending`]) and init has reported its boot settled
/// ([`BootGate`], #619); later snapshots do not.
///
/// Runs on the idle thread with interrupts masked, outside every scheduler, registry and
/// lifecycle controller method (#521, #576). It reads: its own `EVIDENCE`, otherwise written
/// only by the ready and launch hooks in syscall context, also masked; the lifecycle controller
/// through the read-only `with_service_lifecycle_controller`; the scheduler's runnable check;
/// the active display's status; the port core's global counts through `port::with_ports`; the
/// block bridge's in-flight request (`block_bridge::request_in_flight`); the monotonic clock;
/// and, once it takes the snapshot, everything `desktop_resource_snapshot` counts. None of
/// those is borrowed by the code the idle thread interrupted, because the idle thread runs only
/// when no other thread does.
fn snapshot_at_quiescence() {
    let state = evidence();
    let mut pids = [0u64; 5];
    for (index, row) in DESKTOP_ROWS.iter().enumerate() {
        let (declared, live) = with_service_lifecycle_controller(|controller| {
            (controller.is_declared(*row), controller.live_pid(*row))
        });
        if index >= TERMINAL_ROW && !declared {
            continue;
        }
        let Some(pid) = live else {
            return;
        };
        if state.ready[index] != Some(pid) {
            return;
        }
        pids[index] = pid;
    }
    if state.snapshot_pids == Some(pids) {
        return;
    }
    if unsafe { crate::sched::scheduler_mut() }.has_runnable_threads() {
        return;
    }
    if state.baseline.is_none() {
        let gate = BootGate {
            rows_pending: boot_rows_pending_now(),
            init_settled: INIT_BOOT_SETTLED.load(Ordering::Relaxed),
        };
        if !gate.open() {
            if !state.boot_deferral_reported {
                state.boot_deferral_reported = true;
                kernel_log_fmt(format_args!("{}\n", BootDeferredLine(gate)));
            }
            return;
        }
        state.boot_deferral_reported = false;
    }
    let presenting = crate::device::display::with_active_display(|display| {
        display.is_some_and(|display| display.state().status().in_flight_index.is_some())
    });
    if presenting {
        return;
    }
    let ports = super::port::global_counts();
    let moving = Moving {
        queued_requests: ports.queued_requests,
        queued_events: ports.queued_events,
        block_request: super::block_bridge::request_in_flight(),
    };
    let now_ns = crate::time::monotonic_ns();
    match decide_snapshot(&mut state.deferral, pids, moving, now_ns) {
        SnapshotDecision::Defer { first } => {
            if first {
                kernel_log_fmt(format_args!("{}\n", DeferredLine(moving)));
            }
            return;
        }
        SnapshotDecision::Take(None) => {}
        SnapshotDecision::Take(Some(ended)) => {
            kernel_log_fmt(format_args!("{}\n", DeferralEndLine(ended)));
        }
    }
    let after = state
        .snapshot_pids
        .map(|before| restarted_row(before, pids));
    state.snapshot_pids = Some(pids);
    let snapshot = desktop_resource_snapshot();
    let [compositor, shell, app, terminal, terminal_shell] = pids;
    let label = if after.is_some() {
        "snapshot"
    } else {
        "baseline"
    };
    if terminal == 0 {
        kernel_log_fmt(format_args!(
            "[RSRC] {label} compositor={compositor} desktop-shell={shell} app={app} {}\n",
            SnapshotFields(&snapshot)
        ));
    } else {
        kernel_log_fmt(format_args!(
            "[RSRC] {label} compositor={compositor} desktop-shell={shell} app={app} terminal={terminal} terminal-shell={terminal_shell} {}\n",
            SnapshotFields(&snapshot)
        ));
    }
    match (after, state.baseline) {
        (None, _) | (_, None) => state.baseline = Some(snapshot),
        (Some(after), Some(baseline)) => kernel_log_fmt(format_args!(
            "[RSRC] compare after={after} baseline={}\n",
            if baseline == snapshot {
                "match"
            } else {
                "mismatch"
            }
        )),
    }
}

/// How long a due snapshot is put off while work is still moving before it is taken anyway.
/// A storage request is abandoned by the block bridge after `BLOCK_COMPLETION_TIMEOUT_NS` (5 s),
/// so anything still queued or in flight after that is residue, which the snapshot must show:
/// the lane's comparison then fails with the true numbers. Well inside a lane step's 60 s.
const SETTLE_LIMIT_NS: u64 = 5_000_000_000;

/// Work still moving at an idle where the snapshot is due (#602). A quiescent system can still be
/// waiting on it: a client blocked with a timeout on storage while storage waits on the device,
/// with a reply queued for that client it will read once it runs again.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Moving {
    /// Port requests queued for a server, over every port.
    queued_requests: usize,
    /// Port events queued for a client, over every port.
    queued_events: usize,
    /// A block request is on the device and not yet harvested.
    block_request: bool,
}

impl Moving {
    fn is_settled(&self) -> bool {
        self.queued_requests == 0 && self.queued_events == 0 && !self.block_request
    }
}

/// A due snapshot being put off, for the desktop pids it is due for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Deferral {
    pids: [u64; 5],
    since_ns: u64,
    /// Idles at which the snapshot was due and put off.
    idles: u32,
}

/// The end of a put-off snapshot: how long it waited, and whether the work settled or the
/// [`SETTLE_LIMIT_NS`] bound was reached first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DeferralEnd {
    idles: u32,
    waited_ns: u64,
    settled: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SnapshotDecision {
    /// Take the snapshot now, ending the deferral if there was one.
    Take(Option<DeferralEnd>),
    /// Put it off to a later idle; `first` on the first idle of this attempt.
    Defer { first: bool },
}

/// Whether the snapshot due for `pids` is taken at this quiescent idle. It is put off while
/// `moving` is not settled, for at most [`SETTLE_LIMIT_NS`] from the first idle it was put off
/// at; past that it is taken as it stands. A deferral for other pids (a restart came first) is
/// dropped, and the new attempt starts its own.
fn decide_snapshot(
    deferral: &mut Option<Deferral>,
    pids: [u64; 5],
    moving: Moving,
    now_ns: u64,
) -> SnapshotDecision {
    if deferral.is_some_and(|current| current.pids != pids) {
        *deferral = None;
    }
    let end = |current: Deferral, settled: bool| DeferralEnd {
        idles: current.idles,
        waited_ns: now_ns.saturating_sub(current.since_ns),
        settled,
    };
    if moving.is_settled() {
        return SnapshotDecision::Take(deferral.take().map(|current| end(current, true)));
    }
    match deferral {
        None => {
            *deferral = Some(Deferral {
                pids,
                since_ns: now_ns,
                idles: 1,
            });
            SnapshotDecision::Defer { first: true }
        }
        Some(current) if now_ns.saturating_sub(current.since_ns) >= SETTLE_LIMIT_NS => {
            let ended = end(*current, false);
            *deferral = None;
            SnapshotDecision::Take(Some(ended))
        }
        Some(current) => {
            current.idles = current.idles.saturating_add(1);
            SnapshotDecision::Defer { first: false }
        }
    }
}

/// Counts shown saturated to `u32` so the line fits a console line whatever they are.
fn saturated(count: impl TryInto<u32>) -> u32 {
    count.try_into().unwrap_or(u32::MAX)
}

/// `[RSRC] deferred qreq=N qev=N blk=0|1`: logged once per snapshot attempt, at the first idle
/// it is put off at.
struct DeferredLine(Moving);

impl core::fmt::Display for DeferredLine {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "[RSRC] deferred qreq={} qev={} blk={}",
            saturated(self.0.queued_requests),
            saturated(self.0.queued_events),
            u8::from(self.0.block_request)
        )
    }
}

/// `[RSRC] deferral end idles=N ms=N settled=0|1`: logged just before the put-off snapshot.
/// `settled=0` means the bound was reached and the snapshot shows what was still moving.
struct DeferralEndLine(DeferralEnd);

impl core::fmt::Display for DeferralEndLine {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "[RSRC] deferral end idles={} ms={} settled={}",
            self.0.idles,
            saturated(self.0.waited_ns / 1_000_000),
            u8::from(self.0.settled)
        )
    }
}

/// Which restart changed the desktop pids from `before` to `now`: a new compositor means its
/// clients were restarted with it, and a new terminal a new shell for it.
fn restarted_row(before: [u64; 5], now: [u64; 5]) -> &'static str {
    let changed = |index: usize| before[index] != now[index];
    match (changed(0), changed(1), changed(2), changed(3), changed(4)) {
        (true, ..) => "compositor-restart",
        (false, true, true, ..) => "desktop-shell-and-app-restart",
        (false, true, ..) => "desktop-shell-restart",
        (false, false, true, ..) => "app-restart",
        (false, false, false, true, _) => "terminal-restart",
        _ => "terminal-shell-restart",
    }
}

/// One at-boot row as the kernel records it now, for [`boot_rows_pending`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BootRow {
    /// `Start::AtBoot` or `Start::AtBootOnce`: init starts the row at boot.
    at_boot: bool,
    /// `Start::AtBootOnce`: the row's one job, and so its exit, is still to come while it runs.
    one_shot: bool,
    state: ServiceLifecycleState,
    /// Every row in `depends_on` is `Running`.
    dependencies_running: bool,
}

impl BootRow {
    /// Whether this row has not settled, so boot is not settled on its account. A row is pending
    /// while init is starting or restarting it, and once its dependencies run while init has not
    /// launched it yet. A one-shot row is pending while `Running` too: its exit, which init waits
    /// for before boot is done, has not come. A `Running` row is otherwise settled. `Exited`,
    /// `Faulted` and `Stopping` rows are settled. A row never launched whose dependency is not
    /// running is not pending: init blocks it (or gives up on the dependency), and a dependency
    /// still starting is itself pending.
    fn pending(&self) -> bool {
        self.at_boot
            && match self.state {
                ServiceLifecycleState::Starting | ServiceLifecycleState::RestartPending => true,
                ServiceLifecycleState::Declared => self.dependencies_running,
                ServiceLifecycleState::Running => self.one_shot,
                ServiceLifecycleState::Stopping
                | ServiceLifecycleState::Exited
                | ServiceLifecycleState::Faulted => false,
            }
    }
}

/// How many of `rows` have not settled (#619).
fn boot_rows_pending(rows: impl IntoIterator<Item = BootRow>) -> usize {
    rows.into_iter().filter(BootRow::pending).count()
}

/// The active manifest's at-boot rows, as the kernel records them now (#619).
fn boot_rows_pending_now() -> usize {
    with_service_lifecycle_controller(|controller| {
        let state_of = |service: ServiceId| controller.service_state(service);
        boot_rows_pending(controller.manifest().iter().map(|spec| {
            BootRow {
                at_boot: matches!(spec.start, Start::AtBoot | Start::AtBootOnce),
                one_shot: matches!(spec.start, Start::AtBootOnce),
                // A row init has not declared is not launched yet.
                state: state_of(spec.id).unwrap_or(ServiceLifecycleState::Declared),
                dependencies_running: spec.depends_on.iter().all(|dependency| {
                    state_of(*dependency) == Some(ServiceLifecycleState::Running)
                }),
            }
        }))
    })
}

/// What the baseline waits for at boot (#619): the kernel's own view of the at-boot rows, and
/// init's report, which alone tells a row waiting on init's retry timer from a row init gave
/// up. Both must hold; neither has a time limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BootGate {
    /// [`boot_rows_pending`] now.
    rows_pending: usize,
    /// Init has reported that its boot settled ([`on_ready_call`]).
    init_settled: bool,
}

impl BootGate {
    fn open(&self) -> bool {
        self.rows_pending == 0 && self.init_settled
    }
}

/// `[RSRC] deferred boot rows=N init=0|1`: logged once per stretch in which the baseline is put
/// off for at-boot rows that have not settled or for init's report (#619), with the counts at
/// its start. Distinct from the `[RSRC] deferred qreq=` line.
struct BootDeferredLine(BootGate);

impl core::fmt::Display for BootDeferredLine {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "[RSRC] deferred boot rows={} init={}",
            saturated(self.0.rows_pending),
            u8::from(self.0.init_settled)
        )
    }
}

struct SnapshotFields<'a>(&'a DesktopResourceSnapshot);

impl core::fmt::Display for SnapshotFields<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let s = self.0;
        write!(
            f,
            "procs={} caps={} lcaps={} ws={} ports={} conns={} qreq={} qev={} xfer={} bufs={} pages={} maps={} presenter={} wake={} consumer={} scanout={} gpu={}",
            s.processes,
            s.capabilities,
            s.lifecycle_capabilities,
            s.work_sets,
            s.ports,
            s.port_connections,
            s.port_queued_requests,
            s.port_queued_events,
            s.port_undelivered_transfers,
            s.shared_buffers,
            s.shared_buffer_pages,
            s.shared_mappings,
            u8::from(s.presenter_bound),
            u8::from(s.presenter_wake_bound),
            u8::from(s.input_consumer_bound),
            s.scanout_buffers,
            s.gpu_resources,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_fault_bytes_are_distinct_unhandled_control_bytes() {
        let handled = [b'\r', b'\n', 0x08, 0x7f, 0x15, 0x04];
        for (index, target) in FAULT_TARGETS.iter().enumerate() {
            assert!(target.byte < b' ', "{}", target.name);
            assert!(!handled.contains(&target.byte), "{}", target.name);
            assert!(
                FAULT_TARGETS[index + 1..]
                    .iter()
                    .all(|other| other.byte != target.byte),
                "{}",
                target.name
            );
        }
        let services: std::vec::Vec<u32> = FAULT_TARGETS
            .iter()
            .map(|target| target.service.0)
            .collect();
        assert_eq!(
            services,
            [0x5200, 0x5300, 0x5301, 0x5302, 0x5600, 0x5500, 0x5303, 0x5401]
        );
        for byte in [AUDIT_FLOOD_QUEUE_BYTE, AUDIT_FLOOD_COMMIT_BYTE] {
            assert!(byte < b' ');
            assert!(!handled.contains(&byte));
            assert!(FAULT_TARGETS.iter().all(|target| target.byte != byte));
        }
        assert_ne!(AUDIT_FLOOD_QUEUE_BYTE, AUDIT_FLOOD_COMMIT_BYTE);
    }

    const PIDS: [u64; 5] = [5, 6, 7, 8, 9];
    const SETTLED: Moving = Moving {
        queued_requests: 0,
        queued_events: 0,
        block_request: false,
    };
    /// The #602 window: the launcher's list (5 entries and an end marker) queued for the
    /// restarted shell while storage waits on the device.
    const SHELL_WAITING: Moving = Moving {
        queued_requests: 0,
        queued_events: 6,
        block_request: true,
    };

    #[test]
    fn a_settled_snapshot_is_taken_at_once() {
        let mut deferral = None;
        assert_eq!(
            decide_snapshot(&mut deferral, PIDS, SETTLED, 100),
            SnapshotDecision::Take(None)
        );
        assert_eq!(deferral, None);
    }

    #[test]
    fn queued_port_work_or_a_block_request_puts_the_snapshot_off_until_it_settles() {
        for moving in [
            SHELL_WAITING,
            Moving {
                queued_events: 1,
                ..SETTLED
            },
            Moving {
                queued_requests: 1,
                ..SETTLED
            },
            Moving {
                block_request: true,
                ..SETTLED
            },
        ] {
            let mut deferral = None;
            assert_eq!(
                decide_snapshot(&mut deferral, PIDS, moving, 1_000),
                SnapshotDecision::Defer { first: true },
                "{moving:?}"
            );
            assert_eq!(
                decide_snapshot(&mut deferral, PIDS, moving, 2_000_000),
                SnapshotDecision::Defer { first: false }
            );
            assert_eq!(
                decide_snapshot(&mut deferral, PIDS, moving, 3_000_000),
                SnapshotDecision::Defer { first: false }
            );
            assert_eq!(
                decide_snapshot(&mut deferral, PIDS, SETTLED, 21_001_000),
                SnapshotDecision::Take(Some(DeferralEnd {
                    idles: 3,
                    waited_ns: 21_000_000,
                    settled: true,
                }))
            );
            assert_eq!(deferral, None);
        }
    }

    #[test]
    fn work_that_never_settles_is_snapshotted_once_the_bound_is_reached() {
        let mut deferral = None;
        let start = 7_000;
        assert_eq!(
            decide_snapshot(&mut deferral, PIDS, SHELL_WAITING, start),
            SnapshotDecision::Defer { first: true }
        );
        assert_eq!(
            decide_snapshot(
                &mut deferral,
                PIDS,
                SHELL_WAITING,
                start + SETTLE_LIMIT_NS - 1
            ),
            SnapshotDecision::Defer { first: false }
        );
        // Taken as it stands: the lane's exact comparison then reports the residue.
        assert_eq!(
            decide_snapshot(&mut deferral, PIDS, SHELL_WAITING, start + SETTLE_LIMIT_NS),
            SnapshotDecision::Take(Some(DeferralEnd {
                idles: 2,
                waited_ns: SETTLE_LIMIT_NS,
                settled: false,
            }))
        );
        assert_eq!(deferral, None);
        // However many idles come first, the bound is on time from the first deferral.
        let mut deferral = None;
        let mut decisions = (0..100_000u64).map(|idle| {
            decide_snapshot(&mut deferral, PIDS, SHELL_WAITING, start + idle * 100_000)
        });
        let taken_at = decisions
            .position(|decision| matches!(decision, SnapshotDecision::Take(_)))
            .unwrap();
        assert_eq!(taken_at as u64, SETTLE_LIMIT_NS / 100_000);
    }

    #[test]
    fn a_restart_during_a_deferral_starts_a_new_attempt() {
        let mut deferral = None;
        decide_snapshot(&mut deferral, PIDS, SHELL_WAITING, 0);
        let restarted = [5, 16, 7, 8, 9];
        // The new pids get their own first idle and their own bound, not the old one's.
        assert_eq!(
            decide_snapshot(&mut deferral, restarted, SHELL_WAITING, SETTLE_LIMIT_NS),
            SnapshotDecision::Defer { first: true }
        );
        assert_eq!(
            deferral,
            Some(Deferral {
                pids: restarted,
                since_ns: SETTLE_LIMIT_NS,
                idles: 1,
            })
        );
        assert_eq!(
            decide_snapshot(&mut deferral, restarted, SETTLED, SETTLE_LIMIT_NS + 1),
            SnapshotDecision::Take(Some(DeferralEnd {
                idles: 1,
                waited_ns: 1,
                settled: true,
            }))
        );
    }

    #[test]
    fn the_deferral_lines_fit_a_console_line_and_do_not_look_like_snapshot_lines() {
        use clean_slate_native_abi::desktop::CONSOLE_LINE_BYTES;

        let deferred = std::format!("{}\n", DeferredLine(SHELL_WAITING));
        assert_eq!(deferred, "[RSRC] deferred qreq=0 qev=6 blk=1\n");
        let ended = DeferralEnd {
            idles: 3,
            waited_ns: 21_500_000,
            settled: true,
        };
        assert_eq!(
            std::format!("{}\n", DeferralEndLine(ended)),
            "[RSRC] deferral end idles=3 ms=21 settled=1\n"
        );
        let widest = [
            std::format!(
                "{}\n",
                DeferredLine(Moving {
                    queued_requests: usize::MAX,
                    queued_events: usize::MAX,
                    block_request: true,
                })
            ),
            std::format!(
                "{}\n",
                DeferralEndLine(DeferralEnd {
                    idles: u32::MAX,
                    waited_ns: u64::MAX,
                    settled: false,
                })
            ),
            std::format!(
                "{}\n",
                BootDeferredLine(BootGate {
                    rows_pending: usize::MAX,
                    init_settled: true,
                })
            ),
            std::format!(
                "{}\n",
                InitSettledLine {
                    pid: u64::MAX,
                    ms: u64::MAX,
                }
            ),
        ];
        assert_eq!(
            std::format!(
                "{}\n",
                BootDeferredLine(BootGate {
                    rows_pending: 3,
                    init_settled: false,
                })
            ),
            "[RSRC] deferred boot rows=3 init=0\n"
        );
        assert_eq!(
            std::format!(
                "{}\n",
                BootDeferredLine(BootGate {
                    rows_pending: 0,
                    init_settled: false,
                })
            ),
            "[RSRC] deferred boot rows=0 init=0\n"
        );
        assert_eq!(
            std::format!("{}\n", InitSettledLine { pid: 1, ms: 912 }),
            "[HOOK] init settled pid=1 ms=912\n"
        );
        for line in widest.iter().chain([&deferred]) {
            assert!(line.len() <= CONSOLE_LINE_BYTES, "{line:?}");
            for lane_prefix in ["[RSRC] baseline", "[RSRC] snapshot", "[RSRC] compare"] {
                assert!(!line.starts_with(lane_prefix), "{line:?}");
            }
        }
    }

    /// An at-boot row in `state`, its dependencies running or not.
    fn boot_row(state: ServiceLifecycleState, dependencies_running: bool) -> BootRow {
        BootRow {
            at_boot: true,
            one_shot: false,
            state,
            dependencies_running,
        }
    }

    #[test]
    fn the_boot_settle_gate_follows_the_order_the_at_boot_rows_start_in() {
        use ServiceLifecycleState::{Declared, Running, Starting};
        // The #619 order: the desktop rows are up and the playground was first; three more
        // at-boot rows are still to be launched, each with its dependencies running.
        let mut rows = [
            boot_row(Declared, true),
            boot_row(Declared, true),
            boot_row(Declared, true),
        ];
        assert_eq!(boot_rows_pending(rows), 3);
        rows[0].state = Starting;
        assert_eq!(boot_rows_pending(rows), 3);
        rows[0].state = Running;
        assert_eq!(boot_rows_pending(rows), 2);
        rows[1].state = Starting;
        assert_eq!(boot_rows_pending(rows), 2);
        rows[1].state = Running;
        assert_eq!(boot_rows_pending(rows), 1);
        rows[2].state = Starting;
        assert_eq!(boot_rows_pending(rows), 1);
        rows[2].state = Running;
        assert_eq!(boot_rows_pending(rows), 0);
    }

    #[test]
    fn a_never_launched_row_whose_dependency_is_not_running_is_not_pending() {
        use ServiceLifecycleState::{Declared, Faulted, Starting};
        // The dependency gave up (Faulted) or is still starting: the starting one is the pending
        // row, and the blocked one waits on it rather than blocking boot by itself.
        assert_eq!(boot_rows_pending([boot_row(Declared, false)]), 0);
        assert_eq!(boot_rows_pending([boot_row(Faulted, false)]), 0);
        assert_eq!(boot_rows_pending([boot_row(Starting, false)]), 1);
    }

    #[test]
    fn an_on_request_row_is_never_pending() {
        use ServiceLifecycleState::{Declared, RestartPending, Starting};
        for state in [Declared, Starting, RestartPending] {
            let row = BootRow {
                at_boot: false,
                one_shot: false,
                state,
                dependencies_running: true,
            };
            assert_eq!(boot_rows_pending([row]), 0, "{state:?}");
        }
    }

    #[test]
    fn restarting_and_starting_at_boot_rows_are_pending_and_settled_states_are_not() {
        use ServiceLifecycleState::{Exited, Faulted, Running, Starting, Stopping};
        assert_eq!(
            boot_rows_pending([boot_row(ServiceLifecycleState::RestartPending, true)]),
            1
        );
        assert_eq!(
            boot_rows_pending([boot_row(ServiceLifecycleState::RestartPending, false)]),
            1
        );
        assert_eq!(boot_rows_pending([boot_row(Starting, true)]), 1);
        for state in [Running, Exited, Faulted, Stopping] {
            assert_eq!(boot_rows_pending([boot_row(state, true)]), 0, "{state:?}");
        }
    }

    #[test]
    fn a_one_shot_row_is_pending_until_its_exit_is_reported() {
        use ServiceLifecycleState::{Declared, Exited, Faulted, Running};
        let one_shot = |state, dependencies_running| BootRow {
            at_boot: true,
            one_shot: true,
            state,
            dependencies_running,
        };
        // Launched after its dependencies run, and still running: its exit will move the counts.
        assert_eq!(boot_rows_pending([one_shot(Declared, true)]), 1);
        assert_eq!(boot_rows_pending([one_shot(Running, true)]), 1);
        // Its exit has been reported (Done or a failure nothing restarts), or its dependencies
        // never came up.
        assert_eq!(boot_rows_pending([one_shot(Exited, true)]), 0);
        assert_eq!(boot_rows_pending([one_shot(Faulted, true)]), 0);
        assert_eq!(boot_rows_pending([one_shot(Declared, false)]), 0);
    }

    const INIT: u64 = 1;

    #[test]
    fn only_init_can_report_its_boot_settled_and_only_once() {
        let settled = AtomicBool::new(false);
        // Another process with the same word (a service, or a spawned program): its call is its
        // own ready report, handled as in every build, and the gate stays shut.
        for caller in [2, 7, 0, u64::MAX] {
            assert_eq!(
                settle_report(&settled, caller, Some(INIT), INIT_BOOT_SETTLED_DETAIL),
                SettleReport::NotOne,
                "{caller}"
            );
        }
        // Before init is launched no pid is init, pid 0 included.
        assert_eq!(
            settle_report(&settled, 0, None, INIT_BOOT_SETTLED_DETAIL),
            SettleReport::NotOne
        );
        // Init's other ready call, its boot probe, stays an ordinary (refused) ready report.
        for detail in [0, 1, INIT_BOOT_SETTLED_DETAIL ^ 1] {
            assert_eq!(
                settle_report(&settled, INIT, Some(INIT), detail),
                SettleReport::NotOne
            );
        }
        assert!(!settled.load(Ordering::Relaxed));
        assert_eq!(
            settle_report(&settled, INIT, Some(INIT), INIT_BOOT_SETTLED_DETAIL),
            SettleReport::First
        );
        assert!(settled.load(Ordering::Relaxed));
        assert_eq!(
            settle_report(&settled, INIT, Some(INIT), INIT_BOOT_SETTLED_DETAIL),
            SettleReport::Repeat
        );
        // Once open, nobody else's call changes anything either.
        assert_eq!(
            settle_report(&settled, 2, Some(INIT), INIT_BOOT_SETTLED_DETAIL),
            SettleReport::NotOne
        );
        assert!(settled.load(Ordering::Relaxed));
    }

    /// The #619 remainder: an at-boot row faulted at boot and init will retry it after its
    /// back-off. The kernel reads it `Faulted`, exactly as it reads a row init has given up, so
    /// its own count says boot is settled; only init's report opens the gate.
    #[test]
    fn a_row_waiting_on_inits_retry_timer_holds_the_baseline_until_init_reports() {
        use ServiceLifecycleState::{Faulted, Running, Starting};
        let mut rows = [boot_row(Running, true), boot_row(Faulted, true)];
        let gate = |rows: [BootRow; 2], init_settled| BootGate {
            rows_pending: boot_rows_pending(rows),
            init_settled,
        };
        assert_eq!(gate(rows, false).rows_pending, 0);
        assert!(!gate(rows, false).open());
        // The retry fires: the row restarts, which the kernel's own count sees too.
        rows[1].state = Starting;
        assert!(!gate(rows, false).open());
        rows[1].state = Running;
        assert!(!gate(rows, false).open());
        // Init settles and reports.
        assert!(gate(rows, true).open());
        // A row the kernel still sees starting holds it even after init's report.
        rows[1].state = Starting;
        assert!(!gate(rows, true).open());
    }

    /// The boots that took a baseline before #619's report, and still must: init settles in
    /// each (its host tests in `supervisor/src/system_init.rs` show the report is sent), and the
    /// kernel's own count is 0 too. A row given up after its retries and a row with no restart
    /// policy that ended both read `Faulted` or `Exited`, and init counts each as down.
    #[test]
    fn a_given_up_row_or_a_row_with_no_restart_policy_still_reaches_a_baseline() {
        use ServiceLifecycleState::{Declared, Exited, Faulted, Running};
        for ended in [Faulted, Exited] {
            // The ended row, a row blocked on it (never launched), and a running row.
            let rows = [
                boot_row(ended, true),
                boot_row(Declared, false),
                boot_row(Running, true),
            ];
            let gate = BootGate {
                rows_pending: boot_rows_pending(rows),
                init_settled: true,
            };
            assert!(gate.open(), "{ended:?}");
        }
    }

    /// A system stop begun during boot: init stops settling, so it never reports, and no
    /// baseline is taken, ever. That fails loudly rather than hanging quietly: the lane's wait for
    /// `[RSRC] baseline` times out, and the one deferral line names init as the reason. A
    /// baseline taken while rows are being stopped would be wrong anyway.
    #[test]
    fn a_stop_during_boot_shuts_the_gate_and_the_deferral_line_says_why() {
        use ServiceLifecycleState::{Exited, Running, Stopping};
        let rows = [
            boot_row(Running, true),
            boot_row(Stopping, true),
            boot_row(Exited, true),
        ];
        let gate = BootGate {
            rows_pending: boot_rows_pending(rows),
            init_settled: false,
        };
        assert!(!gate.open());
        assert_eq!(
            std::format!("{}", BootDeferredLine(gate)),
            "[RSRC] deferred boot rows=0 init=0"
        );
    }

    #[test]
    fn the_init_settled_line_is_not_inits_own_settle_line() {
        let line = std::format!("{}", InitSettledLine { pid: 1, ms: 5 });
        assert!(!line.contains("boot settled"));
        assert!(line.starts_with("[HOOK] "));
    }

    #[test]
    fn a_restart_is_named_by_the_rows_whose_pid_changed() {
        let bare = [5, 6, 7, 0, 0];
        assert_eq!(restarted_row(bare, [5, 6, 9, 0, 0]), "app-restart");
        assert_eq!(
            restarted_row(bare, [5, 9, 7, 0, 0]),
            "desktop-shell-restart"
        );
        assert_eq!(restarted_row(bare, [9, 10, 11, 0, 0]), "compositor-restart");
        assert_eq!(
            restarted_row(bare, [5, 9, 10, 0, 0]),
            "desktop-shell-and-app-restart"
        );
        let full = [5, 6, 7, 8, 9];
        assert_eq!(
            restarted_row(full, [11, 12, 13, 14, 15]),
            "compositor-restart"
        );
        assert_eq!(restarted_row(full, [5, 6, 13, 8, 9]), "app-restart");
        assert_eq!(restarted_row(full, [5, 6, 7, 14, 15]), "terminal-restart");
        assert_eq!(restarted_row(full, [5, 6, 7, 14, 9]), "terminal-restart");
        assert_eq!(
            restarted_row(full, [5, 6, 7, 8, 15]),
            "terminal-shell-restart"
        );
    }
}
