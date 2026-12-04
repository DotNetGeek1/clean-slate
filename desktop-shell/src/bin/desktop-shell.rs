//! CPL3 desktop shell (#116/#118).
//!
//! Thin adapter over [`clean_slate_desktop_shell::ShellSession`]: connects to the compositor
//! port named on the launch page with its `Graphics{GFX_CONNECT|GFX_SHELL}` capability through
//! the runtime's compositor client, which allocates and maps the background and rail buffers
//! once the output size is known. Once the shell is ready it also connects to init's launcher
//! port (#237), which also carries the rail's Shut down and Restart (#375). Both connections set
//! bits of one work set; the shell sleeps in `WAIT` and hands each event to the session.
//!
//! #448: once ready it also lists the apps folder through its names-only capability
//! (`Grant::AppNames`), and again each time the pointer comes onto the rail (at most once a
//! second, [`LIST_MIN_INTERVAL_NS`]), so the rail follows installs and removals when a person
//! reaches for it. A page the storage service has not served is polled again on a short
//! deadline, a bounded number of times; that is the only time the shell wakes without an
//! event. A click on an installed app asks syscall 30 for a queued start (#578): the shell
//! goes on serving its connections while the kernel loads the app, and takes each step of the
//! start when the kernel sets the start's work-set bit. The end of each app it started sets
//! another bit. Without the capability the rail shows the built-in rows only; a clock that
//! cannot be read skips a listing.
//!
//! When the compositor goes away the shell releases everything and exits; the desktop launch
//! policy relaunches it against the restarted compositor.

#![no_std]
#![no_main]
#![feature(alloc_error_handler)]

extern crate alloc;

use core::alloc::Layout;
use core::ptr::addr_of_mut;
use core::sync::atomic::{AtomicU64, Ordering};

use alloc::vec::Vec;

use clean_slate_desktop_shell::host::Client;
use clean_slate_desktop_shell::installed::{
    installed_names, AppsLister, Listing, PendingRun, RunStep, LIST_FAILURES_MAX,
    LIST_MIN_INTERVAL_NS, LIST_RETRIES_MAX, LIST_RETRY_NS, LIST_WAIT_NS, RUN_POLL_NS,
};
use clean_slate_desktop_shell::{diag, ExitReason, Outcome, ShellSession};
use clean_slate_native_abi::apps::APPS_DIRECTORY_ID;
use clean_slate_native_abi::desktop::{
    ConsoleLine, DesktopLaunchPage, DESKTOP_LAUNCH_ADDRESS, NO_CONSOLE,
};
use clean_slate_native_abi::launcher::{AppName, LauncherEvent, StopAction};
use clean_slate_native_abi::spawn::ChildStatus;
use clean_slate_runtime::clock;
use clean_slate_runtime::console::Console;
use clean_slate_runtime::heap::{exit_out_of_memory, RuntimeHeap};
use clean_slate_runtime::launcher::Launcher;
use clean_slate_runtime::port::{Deadline, Wait, WorkSet};
use clean_slate_runtime::process::Child;
use clean_slate_runtime::{process, Error, Kernel};
use clean_slate_ui::shell::RailPower;
use clean_slate_ui::QualityTier;

#[global_allocator]
static HEAP: RuntimeHeap = RuntimeHeap::new();

/// The console handle the out-of-memory line goes to, once the launch page is read.
static LOG_HANDLE: AtomicU64 = AtomicU64::new(NO_CONSOLE);

/// Kept out of the user stack, whose size is the launch policy's choice.
static mut SESSION: ShellSession = ShellSession::new(QualityTier::Q1);

/// Syscall 22, once both shell surfaces are committed (after `[SHELL] ready`).
///
/// Accepted when this process is the live `Starting` instance of service `0x5301`. A refusal
/// changes nothing, and the shell keeps running either way.
fn report_service_ready() {
    let _ = process::report_ready(&mut Kernel, 0);
}

fn console(boot: &DesktopLaunchPage, line: &ConsoleLine) {
    if let Some(handle) = boot.console() {
        let _ = Console::new(handle).send(&mut Kernel, line.as_bytes());
    }
}

/// Work-set bits: compositor events, launcher events.
const WAKE_COMPOSITOR: u32 = 1 << 0;
const WAKE_LAUNCHER: u32 = 1 << 1;
/// The stop notice (#374).
const WAKE_STOP_BIT: u32 = 2;
/// #448: an installed app the shell started has ended.
const WAKE_CHILD_BIT: u32 = 3;
const WAKE_CHILD: u32 = 1 << WAKE_CHILD_BIT;
/// #578: the queued start of an installed app may have moved on.
const WAKE_RUN_BIT: u32 = 4;
const WAKE_RUN: u32 = 1 << WAKE_RUN_BIT;

/// Most events handled from one source before the other gets a turn.
const MAX_DRAIN: usize = 64;

/// #237: connects to init's launcher port, binds its events to `work_set` and asks for the
/// listing. `None` (with a diagnostic) when init cannot be reached: the rail stays empty.
fn connect_launcher(boot: &DesktopLaunchPage, work_set: WorkSet) -> Option<Launcher> {
    let Ok(launcher) = Launcher::connect(&mut Kernel) else {
        console(boot, &diag::launcher_unavailable_line("connect"));
        return None;
    };
    let bound =
        launcher
            .connection()
            .bind_events(&mut Kernel, work_set, WAKE_LAUNCHER.trailing_zeros());
    if bound.is_err() || launcher.request_list(&mut Kernel).is_err() {
        console(boot, &diag::launcher_unavailable_line("send"));
        let _ = launcher.connection().close(&mut Kernel, 0);
        return None;
    }
    Some(launcher)
}

/// How a bounded drain ended.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Drained {
    /// Nothing more is queued.
    Empty,
    /// [`MAX_DRAIN`] events handled; more may be queued, and the work-set bit that announced
    /// them is already cleared.
    More,
    /// The connection is gone.
    Gone,
}

/// Drains init's launcher events into the session. On [`Drained::Gone`] the rail keeps the
/// last state it was told (init never restarts).
fn drain_launcher(
    boot: &DesktopLaunchPage,
    launcher: Launcher,
    session: &mut ShellSession,
    client: &mut Client<Kernel>,
    outcome: &mut Outcome,
) -> Drained {
    for _ in 0..MAX_DRAIN {
        match launcher.next_event(&mut Kernel, Wait::No) {
            Ok(event) => {
                match event {
                    LauncherEvent::ListEnd { count } => {
                        console(boot, &diag::launcher_listed_line(usize::from(count)));
                    }
                    LauncherEvent::StartResult { result, .. } => {
                        console(boot, &diag::launch_result_line(result));
                    }
                    LauncherEvent::StopResult(result) => {
                        console(boot, &diag::stop_result_line(result));
                    }
                    LauncherEvent::Entry(_) | LauncherEvent::Changed(_) => {}
                }
                *outcome = session.handle_launcher(&event, client);
                if *outcome != Outcome::Continue {
                    return Drained::Empty;
                }
            }
            Err(Error::WouldBlock) => return Drained::Empty,
            Err(_) => {
                console(boot, &diag::launcher_unavailable_line("gone"));
                return Drained::Gone;
            }
        }
    }
    Drained::More
}

/// #448: the listing of the apps folder: whether one is wanted, when the last one started, and
/// when a page that was not served is polled again.
struct Installed {
    lister: AppsLister,
    /// A listing is wanted: at ready, when the pointer came onto the rail, or when a start
    /// found no such app.
    wanted: bool,
    /// Monotonic time the last listing started.
    started_ns: Option<u64>,
    /// When to poll an unserved page again.
    retry_ns: Option<u64>,
    /// Polls of the unserved page so far.
    retries: u32,
    /// Listings that failed in a row.
    failures: u32,
    /// The counts the last `[SHELL] installed` line printed.
    reported: Option<(usize, usize)>,
}

impl Installed {
    /// When the shell must wake for the listing: a retry, or a wanted listing that
    /// [`LIST_MIN_INTERVAL_NS`] holds back. `None` when nothing is pending.
    fn wake_ns(&self) -> Option<u64> {
        let held = self.wanted.then(|| {
            self.started_ns
                .map_or(0, |started| started.saturating_add(LIST_MIN_INTERVAL_NS))
        });
        match (self.retry_ns, held) {
            (Some(retry), Some(held)) => Some(retry.min(held)),
            (retry, held) => retry.or(held),
        }
    }
}

/// #448: a lister on the apps folder when the launch page carries the folder's names-only
/// handle; `None`, with a diagnostic, otherwise. Its first listing is wanted at once.
fn installed_lister(boot: &DesktopLaunchPage) -> Option<Installed> {
    let Some((handle, APPS_DIRECTORY_ID)) = boot.apps() else {
        console(boot, &diag::installed_unavailable_line("no-grant"));
        return None;
    };
    Some(Installed {
        lister: AppsLister::new(handle, APPS_DIRECTORY_ID),
        wanted: true,
        started_ns: None,
        retry_ns: None,
        retries: 0,
        failures: 0,
        reported: None,
    })
}

/// #448: starts a wanted listing (at most one per [`LIST_MIN_INTERVAL_NS`]) or polls an
/// unserved page again when its retry is due, and hands a whole listing to the session. A page
/// not served within [`LIST_WAIT_NS`] is polled again [`LIST_RETRY_NS`] later, at most
/// [`LIST_RETRIES_MAX`] times; after that the next listing the shell starts polls it again.
/// The clock is read only when a listing is wanted or a retry is pending; a failed read skips
/// that attempt (the next pointer visit to the rail asks again). After [`LIST_FAILURES_MAX`]
/// failed listings in a row the shell stops listing and the rail shows no installed apps until
/// the shell restarts. Returns `false` once listing has stopped.
fn list_installed(
    boot: &DesktopLaunchPage,
    state: &mut Installed,
    session: &mut ShellSession,
    client: &mut Client<Kernel>,
    outcome: &mut Outcome,
) -> bool {
    if !state.wanted && state.retry_ns.is_none() {
        return true;
    }
    // Without the clock there is no deadline to wait for: skip this attempt rather than spin.
    // The page in flight, if any, stays queued and the next listing polls it.
    let Ok(now) = clock::monotonic(&mut Kernel) else {
        console(boot, &diag::installed_unavailable_line("clock"));
        state.wanted = false;
        state.retry_ns = None;
        return true;
    };
    let retry = state.retry_ns.is_some_and(|due| now >= due);
    let start = state.wanted && state.wake_ns().is_some_and(|due| now >= due);
    if !retry && !start {
        return true;
    }
    if start {
        state.wanted = false;
        state.started_ns = Some(now);
        state.retries = 0;
    }
    state.retry_ns = None;
    match state
        .lister
        .step(&mut Kernel, Deadline::after(now, LIST_WAIT_NS))
    {
        Listing::Done(records) => {
            state.failures = 0;
            *outcome = session.handle_installed(installed_names(&records), client);
            let apps = session.apps();
            let counts = (apps.installed_listed(), apps.installed_shown());
            if state.reported != Some(counts) {
                state.reported = Some(counts);
                console(boot, &diag::installed_line(counts.0, counts.1));
            }
        }
        Listing::Waiting => {
            state.retries += 1;
            if state.retries < LIST_RETRIES_MAX {
                state.retry_ns = Some(now.saturating_add(LIST_RETRY_NS));
            }
        }
        Listing::Failed(_) => {
            state.failures += 1;
            if state.failures >= LIST_FAILURES_MAX {
                console(boot, &diag::installed_unavailable_line("list-failed"));
                *outcome = session.handle_installed(Vec::new(), client);
                return false;
            }
        }
    }
    true
}

/// #578: asks the kernel to start installed app `name` without blocking (a queued start, with
/// [`WAKE_RUN`] bound to it), and shows it as starting. The kernel holds one queued start per
/// process: a click while another is pending is refused (`would-block`) and logged.
fn run_installed(
    boot: &DesktopLaunchPage,
    name: AppName,
    work_set: WorkSet,
    session: &mut ShellSession,
    client: &mut Client<Kernel>,
) -> (Outcome, Option<PendingRun>) {
    match PendingRun::start(&mut Kernel, name, work_set, WAKE_RUN_BIT) {
        Ok(run) => {
            console(boot, &diag::run_queued_line(&name));
            (session.installed_starting(name, client), Some(run))
        }
        Err(error) => {
            console(boot, &diag::run_line(&name, Err(error)));
            (Outcome::Continue, None)
        }
    }
}

/// #448/#578: takes the next step of the queued start `run`. Once the kernel has started the
/// app it has the kernel set [`WAKE_CHILD`] when it ends. The kernel checks the app and gives
/// it its manifest's grants only within what the START names (#448): the shell names the
/// console alone, so an app asking for more, the spawn grant included, is refused and audited.
/// Returns whether the start is over, and whether the kernel found no app by that name, so the
/// shell's listing was stale.
fn step_run(
    boot: &DesktopLaunchPage,
    run: &PendingRun,
    work_set: WorkSet,
    children: &mut Vec<(AppName, Child)>,
    session: &mut ShellSession,
    client: &mut Client<Kernel>,
) -> (Outcome, bool, bool) {
    let name = run.name();
    match run.step(&mut Kernel) {
        RunStep::Pending => (Outcome::Continue, false, false),
        RunStep::Started(child) => {
            console(boot, &diag::run_line(&name, Ok(child.pid())));
            // Without the wake its end is still found when the pointer next comes onto the rail.
            let _ = child.bind_wake(&mut Kernel, work_set, WAKE_CHILD_BIT);
            children.push((name, child));
            (
                session.installed_started(name, child.pid(), client),
                true,
                false,
            )
        }
        RunStep::Refused(error) => {
            console(boot, &diag::run_line(&name, Err(error)));
            let relist = process::is_no_such_program(&error);
            (session.installed_start_failed(name, client), true, relist)
        }
    }
}

/// #448: reaps every installed app the shell started that has ended, so the kernel frees its
/// child record, and tells the session.
fn reap_installed(
    boot: &DesktopLaunchPage,
    children: &mut Vec<(AppName, Child)>,
    session: &mut ShellSession,
    client: &mut Client<Kernel>,
) -> Outcome {
    let mut index = 0;
    while let Some(&(name, child)) = children.get(index) {
        let status = match child.try_wait(&mut Kernel) {
            Ok(ChildStatus::Running) => {
                index += 1;
                continue;
            }
            Ok(status) => status,
            // The handle is gone: the child is too.
            Err(_) => ChildStatus::Stopped,
        };
        children.swap_remove(index);
        console(boot, &diag::ended_line(&name, child.pid(), status));
        let outcome = session.installed_ended(child.pid(), client);
        if outcome != Outcome::Continue {
            return outcome;
        }
    }
    Outcome::Continue
}

fn run(boot: &DesktopLaunchPage, session: &mut ShellSession) {
    let Ok(work_set) = WorkSet::create(&mut Kernel) else {
        console(boot, &diag::exit_line("work-set"));
        return;
    };
    let Ok(mut client) = Client::connect(Kernel, boot.graphics_resource_id) else {
        console(boot, &diag::exit_line("connect"));
        return;
    };
    if client
        .connection()
        .bind_events(&mut Kernel, work_set, WAKE_COMPOSITOR.trailing_zeros())
        .is_err()
    {
        console(boot, &diag::exit_line("bind"));
        client.shut_down();
        return;
    }
    let stop = process::StopNotice::bind(&mut Kernel, work_set, WAKE_STOP_BIT);
    let mut launcher: Option<Launcher> = None;
    let mut installed: Option<Installed> = None;
    let mut children: Vec<(AppName, Child)> = Vec::new();
    let mut run: Option<PendingRun> = None;
    let mut outcome = session.start(&mut client);
    let mut announced = false;
    let mut woke = WAKE_COMPOSITOR;
    'serve: while outcome == Outcome::Continue {
        // Sources with events left over from a capped drain: their bits are already cleared.
        let mut more = 0;
        if woke & WAKE_COMPOSITOR != 0 {
            more |= WAKE_COMPOSITOR;
            for _ in 0..MAX_DRAIN {
                let event = match client.next_event(Wait::No) {
                    Ok(event) => event,
                    Err(Error::WouldBlock) => {
                        more &= !WAKE_COMPOSITOR;
                        break;
                    }
                    Err(error) => {
                        outcome = Outcome::Exit(ExitReason::HostFailed(error));
                        break 'serve;
                    }
                };
                outcome = session.handle(&event, &mut client);
                if outcome != Outcome::Continue {
                    break 'serve;
                }
                if !announced && session.is_running() {
                    if let Some(line) = diag::ready_line(session) {
                        announced = true;
                        console(boot, &line);
                        report_service_ready();
                        launcher = connect_launcher(boot, work_set);
                        installed = installed_lister(boot);
                    }
                }
            }
        }
        if let (true, Some(open)) = (woke & WAKE_LAUNCHER != 0, launcher) {
            match drain_launcher(boot, open, session, &mut client, &mut outcome) {
                Drained::Empty => {}
                Drained::More => more |= WAKE_LAUNCHER,
                Drained::Gone => launcher = None,
            }
            if outcome != Outcome::Continue {
                break;
            }
        }
        // #448: installed apps that ended (also looked for when the pointer comes onto the rail,
        // which catches an end whose wake could not be bound), then the apps folder.
        let wanted = session.take_list_wanted();
        if let Some(state) = installed.as_mut() {
            state.wanted |= wanted;
        }
        if woke & WAKE_CHILD != 0 || wanted {
            outcome = reap_installed(boot, &mut children, session, &mut client);
            if outcome != Outcome::Continue {
                break;
            }
        }
        if let Some(state) = installed.as_mut() {
            if !list_installed(boot, state, session, &mut client, &mut outcome) {
                installed = None;
            }
            if outcome != Outcome::Continue {
                break;
            }
        }
        if let Some(action) = session.take_action() {
            console(boot, &diag::action_line(action));
        }
        // #578: a click asks for a queued start; the shell never blocks while the kernel
        // loads the app, and steps the start when its bit is set (or, unbound, every
        // `RUN_POLL_NS`).
        if let Some(name) = session.take_run() {
            let (asked, queued) = run_installed(boot, name, work_set, session, &mut client);
            outcome = asked;
            if outcome != Outcome::Continue {
                break;
            }
            if queued.is_some() {
                run = queued;
                woke |= WAKE_RUN;
            }
        }
        if let Some(pending) = run.filter(|pending| woke & WAKE_RUN != 0 || !pending.is_bound()) {
            let (stepped, over, relist) = step_run(
                boot,
                &pending,
                work_set,
                &mut children,
                session,
                &mut client,
            );
            outcome = stepped;
            if over {
                run = None;
            }
            // A start that finds no such app: the listing was stale.
            if let (true, Some(state)) = (relist, installed.as_mut()) {
                state.wanted = true;
            }
            if outcome != Outcome::Continue {
                break;
            }
        }
        if let Some(name) = session.take_launch() {
            let sent = launcher.map(|l| l.request_start(&mut Kernel, name.as_str()));
            if !matches!(sent, Some(Ok(()))) {
                console(boot, &diag::launcher_unavailable_line("start"));
            }
        }
        // #375: init stops every service, this shell among them, then powers off or resets.
        if let Some(power) = session.take_power() {
            let action = match power {
                RailPower::ShutDown => StopAction::PowerOff,
                RailPower::Restart => StopAction::Restart,
            };
            let sent = launcher.map(|l| l.request_system_stop(&mut Kernel, action));
            if !matches!(sent, Some(Ok(()))) {
                console(boot, &diag::launcher_unavailable_line("stop"));
            }
        }
        // With work left over, only collect new bits; otherwise sleep until an event or a
        // pending listing step (#448), or (#578) the next poll of a queued start whose bit
        // could not be bound.
        let poll_ns = run
            .filter(|pending| !pending.is_bound())
            .and_then(|_| clock::monotonic(&mut Kernel).ok())
            .map(|now| now.saturating_add(RUN_POLL_NS));
        let due = match (installed.as_ref().and_then(Installed::wake_ns), poll_ns) {
            (Some(listing), Some(poll)) => Some(listing.min(poll)),
            (listing, poll) => listing.or(poll),
        };
        let wait = match (more, due) {
            (0, Some(due)) => Wait::Until(Deadline::at(due)),
            (0, None) => Wait::FOREVER,
            _ => Wait::No,
        };
        woke = more
            | match work_set.wait(
                &mut Kernel,
                WAKE_COMPOSITOR | WAKE_LAUNCHER | WAKE_CHILD | WAKE_RUN | stop.mask(),
                wait,
            ) {
                // #374: nothing to save yet; the panel goes when init asks.
                Ok(bits) if stop.asked(bits) => {
                    outcome = Outcome::Exit(ExitReason::Stopped);
                    break;
                }
                Ok(bits) => bits,
                Err(Error::WouldBlock | Error::TimedOut) => 0,
                Err(error) => {
                    outcome = Outcome::Exit(ExitReason::HostFailed(error));
                    break;
                }
            };
    }
    console(boot, &diag::exit_line(diag::exit_reason(outcome)));
    if let Some(open) = launcher {
        let _ = open.connection().close(&mut Kernel, 0);
    }
    client.shut_down();
    let _ = work_set.destroy(&mut Kernel);
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    // SAFETY: the launch policy maps and fills the launch page before entry.
    let boot = unsafe { *(DESKTOP_LAUNCH_ADDRESS as *const DesktopLaunchPage) };
    let tier = if boot.is_opaque_tier() {
        QualityTier::Q0
    } else {
        QualityTier::Q1
    };
    LOG_HANDLE.store(boot.console().unwrap_or(NO_CONSOLE), Ordering::Relaxed);
    // SAFETY: single-threaded process; this is the only reference to `SESSION`.
    let session = unsafe { &mut *addr_of_mut!(SESSION) };
    *session = ShellSession::new(tier);
    run(&boot, session);
    process::exit();
}

#[alloc_error_handler]
fn out_of_memory(layout: Layout) -> ! {
    let handle = LOG_HANDLE.load(Ordering::Relaxed);
    exit_out_of_memory((handle != NO_CONSOLE).then_some(handle), "[SHELL]", layout)
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    process::exit();
}
