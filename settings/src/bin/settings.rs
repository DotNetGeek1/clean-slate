//! CPL3 Settings app (#473), and the boot instance that puts its choices in force.
//!
//! The launch page says which this process is, from the row that started it:
//!
//! - **Settings** (`Grant::AppState`): its own state directory, `READ | WRITE | DIRECTORY`.
//!   It loads the record, connects to the compositor and maps its window, then waits on the
//!   connection and the stop notice through one work set; it never wakes on its own. Each
//!   choice is sent to the compositor and saved at once, so a stop notice has nothing to save.
//! - **settings-apply** (`Grant::SettingsReader`): the Settings row's state directory in the
//!   launch page's directory fields, `READ | DIRECTORY` only. It reads the record, sends the
//!   layout and display size when there is one, closes the connection, reports ready and exits
//!   with code 0 (#568: a one-shot row, so it holds no process slot and no `GFX_SETTINGS` after
//!   boot). It draws nothing.
//!
//! Authority is exactly what the row grants: `Graphics{GFX_CONNECT | GFX_SETTINGS}`
//! (`Grant::GraphicsAppRole` with `Grant::GraphicsSettings`), the console its lines go to,
//! and the one directory above. Neither row has a network grant or home.

#![no_std]
#![no_main]
#![feature(alloc_error_handler)]

extern crate alloc;

use alloc::boxed::Box;
use core::alloc::Layout;
use core::sync::atomic::{AtomicU64, Ordering};

use clean_slate_native_abi::desktop::{DesktopLaunchPage, DESKTOP_LAUNCH_ADDRESS, NO_CONSOLE};
use clean_slate_native_abi::directory::app_state_directory_of;
use clean_slate_runtime::console::Console;
use clean_slate_runtime::heap::{exit_out_of_memory, RuntimeHeap};
use clean_slate_runtime::port::{self, Deadline, Wait, WorkSet};
use clean_slate_runtime::storage::{self, Directory};
use clean_slate_runtime::{process, Error, Kernel};
use clean_slate_settings::apply::{nothing_line, Applied, BootApply, BOOT_APPLY_TIMEOUT_NS};
use clean_slate_settings::host::{allocate_buffers, exit_reason, Client};
use clean_slate_settings::report::{ready_line, state_line};
use clean_slate_settings::store::{load_waiting, save, ReadOnlyState, StateDir, StateRead};
use clean_slate_settings::{App, ExitReason, Outcome, Session};

/// Work-set bits: the compositor connection, and the stop notice (#374).
const COMPOSITOR_BIT: u32 = 0;
const STOP_BIT: u32 = 1;

#[global_allocator]
static HEAP: RuntimeHeap = RuntimeHeap::new();

/// The console handle the out-of-memory line goes to, once the launch page is read.
static LOG_HANDLE: AtomicU64 = AtomicU64::new(NO_CONSOLE);

struct Log(u64);

impl Log {
    fn line(&self, text: &str) {
        if self.0 != NO_CONSOLE {
            Console::new(self.0).write_str(&mut Kernel, text);
        }
    }

    /// The lines the app logged since the last call.
    fn drain(&self, session: &mut Session) {
        for line in session.app_mut().take_lines() {
            self.line(line.as_str());
        }
    }
}

/// Why the window's loop ended, beyond the session's own outcome.
#[derive(Clone, Copy)]
enum End {
    Session(Outcome),
    WaitFailed,
    /// Init asked the app to stop (#374).
    Stopped,
}

// ---- the window ---------------------------------------------------------------------------

fn window(log: &Log, boot: &DesktopLaunchPage) -> End {
    // #464: the record, in the app's own state directory; nothing is kept without it.
    let mut state = storage::app_state(boot).and_then(|dir| {
        let mut state = StateDir::new(Kernel, dir);
        state.ensure().is_ok().then_some(state)
    });
    let (settings, source) = load_waiting(
        state.as_mut().map(|s| s as &mut dyn StateRead),
        &mut busy_wait,
    );
    log.line(state_line(&settings, source).as_str());
    let mut session = Box::new(Session::new(App::new(settings, state.is_some())));
    let Ok(mut client) = Client::connect(Kernel, boot.graphics_resource_id) else {
        log.line("[SET ] exit reason=connect\n");
        return End::Session(Outcome::Continue);
    };
    let end = attached(log, &mut client, state.as_mut(), &mut session);
    log.drain(&mut session);
    client.shut_down();
    end
}

/// Saves what the app asks to, and tells it how that went.
fn save_pending(state: Option<&mut StateDir<Kernel>>, session: &mut Session) {
    if let Some(settings) = session.app_mut().take_save() {
        let ok = state.is_some_and(|state| save(state, &settings).is_ok());
        session.app_mut().saved(ok);
    }
}

fn attached(
    log: &Log,
    client: &mut Client<Kernel>,
    mut state: Option<&mut StateDir<Kernel>>,
    session: &mut Session,
) -> End {
    if allocate_buffers(client).is_err() {
        return End::Session(Outcome::Exit(ExitReason::NoPixels));
    }
    let Ok(work) = WorkSet::create(&mut Kernel) else {
        return End::WaitFailed;
    };
    if client
        .connection()
        .bind_events(&mut Kernel, work, COMPOSITOR_BIT)
        .is_err()
    {
        return End::WaitFailed;
    }
    let stop = process::StopNotice::bind(&mut Kernel, work, STOP_BIT);
    let mut outcome = session.start(client);
    let mut announced = false;
    while outcome == Outcome::Continue {
        // A new display mode's countdown wakes the app each second; otherwise it sleeps.
        let deadline = session
            .app()
            .next_tick()
            .map_or(Deadline::NEVER, Deadline::at);
        let ready =
            match work.sleep_until(&mut Kernel, (1 << COMPOSITOR_BIT) | stop.mask(), deadline) {
                Ok(ready) if stop.asked(ready) => {
                    // A new display mode not yet kept goes back before the app does.
                    let _ = session.stop(client);
                    log.drain(session);
                    return End::Stopped;
                }
                Ok(ready) => ready,
                Err(_) => return End::WaitFailed,
            };
        outcome = match port::now(&mut Kernel) {
            Ok(now) => session.tick(now, client),
            // Without the clock no countdown can end: a mode waiting to be kept is reverted.
            Err(_) => session.clock_lost(client),
        };
        log.drain(session);
        if outcome != Outcome::Continue {
            break;
        }
        if ready & (1 << COMPOSITOR_BIT) != 0 {
            loop {
                match client.next_event(Wait::No) {
                    Ok(event) => {
                        outcome = session.handle(&event, client);
                        save_pending(state.as_deref_mut(), session);
                        log.drain(session);
                        if outcome != Outcome::Continue {
                            break;
                        }
                        // A save's notice repaints.
                        outcome = session.present(client);
                        if outcome != Outcome::Continue {
                            break;
                        }
                    }
                    Err(Error::WouldBlock) => break,
                    Err(error) => {
                        outcome = Outcome::Exit(ExitReason::HostFailed(error));
                        break;
                    }
                }
            }
        }
        // Ready once the window is mapped.
        if !announced && session.is_running() {
            announced = true;
            log.line(ready_line(session.app().page().word()).as_str());
            let _ = process::report_ready(&mut Kernel, 0);
        }
    }
    End::Session(outcome)
}

// ---- the boot instance --------------------------------------------------------------------

/// The Settings row's state directory, when the page carries one in its directory fields:
/// `Grant::SettingsReader`'s read-only handle.
fn settings_state(boot: &DesktopLaunchPage) -> Option<Directory> {
    let (handle, id) = boot.home()?;
    (app_state_directory_of(id) == Some(id)).then_some(Directory::new(handle, id))
}

/// #665: how long a read that found storage busy waits before it is made again.
const LOAD_BUSY_WAIT_NS: u64 = 50_000_000;

/// #665: sleeps [`LOAD_BUSY_WAIT_NS`] on a work set of its own, between tries of a settings
/// read the kernel's busy request queue refused; returns at once when it cannot sleep.
fn busy_wait() {
    let Ok(work) = WorkSet::create(&mut Kernel) else {
        return;
    };
    if let Ok(now) = clean_slate_runtime::clock::monotonic(&mut Kernel) {
        // Bit 0 of a new work set: nothing is bound to it.
        let _ = work.sleep_until(&mut Kernel, 1, Deadline::after(now, LOAD_BUSY_WAIT_NS));
    }
    let _ = work.destroy(&mut Kernel);
}

fn boot_apply(log: &Log, boot: &DesktopLaunchPage, dir: Directory) {
    let mut state = ReadOnlyState::new(Kernel, dir);
    let (settings, source) = load_waiting(Some(&mut state), &mut busy_wait);
    if !BootApply::needed(source) {
        log.line(nothing_line(source).as_str());
        return;
    }
    let mut apply = BootApply::new(settings);
    let Ok(mut client) = Client::connect(Kernel, boot.graphics_resource_id) else {
        log.line("[SET ] boot exit reason=connect\n");
        return;
    };
    let mut done = apply.start(&mut client);
    // Bounded: the instance reports ready afterwards whatever the compositor did.
    let deadline = port::now(&mut Kernel).map_or(Deadline::NEVER, |now| {
        Deadline::after(now, BOOT_APPLY_TIMEOUT_NS)
    });
    while done.is_none() {
        match client.next_event(Wait::Until(deadline)) {
            Ok(event) => done = apply.handle(&event, &mut client),
            Err(Error::TimedOut) => done = apply.expire(),
            Err(_) => done = Some(Applied::Failed),
        }
    }
    if let Some(applied) = done {
        log.line(apply.line(applied).as_str());
    }
    client.shut_down();
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    // SAFETY: the launch policy maps and fills the launch page before entry.
    let boot = unsafe { *(DESKTOP_LAUNCH_ADDRESS as *const DesktopLaunchPage) };
    let log = Log(boot.console_handle);
    LOG_HANDLE.store(boot.console_handle, Ordering::Relaxed);
    if boot.app_state().is_none() {
        if let Some(dir) = settings_state(&boot) {
            log.line("[SET ] boot start\n");
            boot_apply(&log, &boot, dir);
            // #568: ready, then a clean exit: the kernel counts the row done and revokes its
            // capabilities with the rest of the process. Init takes the ready report as the
            // end of the job only together with that exit.
            let _ = process::report_ready(&mut Kernel, 0);
            log.line("[SET ] boot exit reason=done\n");
            process::exit();
        }
    }
    log.line("[SET ] start\n");
    let end = window(&log, &boot);
    match end {
        End::Session(outcome) => log.line(match exit_reason(outcome) {
            "closed" => "[SET ] exit reason=closed\n",
            "compositor-gone" => "[SET ] exit reason=compositor-gone\n",
            _ => "[SET ] exit reason=failed\n",
        }),
        End::WaitFailed => log.line("[SET ] exit reason=wait-failed\n"),
        End::Stopped => log.line("[SET ] exit reason=stopped\n"),
    }
    process::exit();
}

#[alloc_error_handler]
fn out_of_memory(layout: Layout) -> ! {
    let handle = LOG_HANDLE.load(Ordering::Relaxed);
    exit_out_of_memory((handle != NO_CONSOLE).then_some(handle), "[SET ]", layout)
}

/// A nonzero code: the boot instance's exit counts as done only with code 0 (#568).
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    process::exit_with(1);
}
