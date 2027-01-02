//! CPL3 Documents app (#415).
//!
//! Reads the Documents folder through the directory capability on its launch page (#414),
//! connects to the compositor port named there and maps its window, then waits on the
//! connection and the stop notice through one work set. It never wakes on its own. Closing
//! the window asks about unsaved changes first; the stop notice (#374) saves a dirty buffer to
//! `<name>.unsaved` and ends it. It keeps trying until shortly before the kernel ends the app
//! (#823, `clean_slate_documents::stop`).
//!
//! Authority is exactly what its manifest row grants: `Graphics{GFX_CONNECT}`, the console
//! its lines go to, `READ | WRITE | DIRECTORY` on the Documents folder alone, and the same on
//! its own state directory (#464), where it keeps the last open document's name, plus the
//! buffers this process allocates. It has no network grant. A file elsewhere in home comes
//! only through the system's file picker (#460): the kernel mints the one file the person
//! picks into this process's table, the store checks the handle with
//! `runtime::picker::verified_file` before each use, and the row gains no grant for it. #459:
//! a file a person handed this instance when starting it (the native shell's `open`, the file
//! picker's "Open in Documents") comes the same way, minted by the kernel while the launch page
//! is written; the page names it, and it opens over the restored document.
//!
//! The editor's arena (1.5 MiB) and the file being opened are on the runtime heap (#356),
//! within the row's `memory_pages`. An allocation the app cannot do without that the heap
//! refuses logs `[DOC ] exit reason=out-of-memory` and exits.

#![no_std]
#![no_main]
#![feature(alloc_error_handler)]

extern crate alloc;

use alloc::boxed::Box;
use core::alloc::Layout;
use core::fmt::Write;
use core::sync::atomic::{AtomicU64, Ordering};

use clean_slate_documents::host::{allocate_buffers, exit_reason, Client};
use clean_slate_documents::report::ready_line;
use clean_slate_documents::state::LastOpen;
use clean_slate_documents::{DocStore, ExitReason, Outcome, Session};
use clean_slate_native_abi::desktop::{DesktopLaunchPage, DESKTOP_LAUNCH_ADDRESS, NO_CONSOLE};
use clean_slate_runtime::console::Console;
use clean_slate_runtime::heap::{exit_out_of_memory, RuntimeHeap};
use clean_slate_runtime::port::{Deadline, Wait, WorkSet};
use clean_slate_runtime::storage::{self, Directory};
use clean_slate_runtime::{process, Error, Kernel};
use clean_slate_ui::editor::Limits;

/// Work-set bits: the compositor connection, and the stop notice (#374).
const COMPOSITOR_BIT: u32 = 0;
const STOP_BIT: u32 = 1;
/// A bit nothing is bound to: a stop's wait for a busy storage queue sleeps on it.
const IDLE_BIT: u32 = 2;
/// #665: how long a stop waits between tries of a save the busy storage queue refused, when the
/// stop's deadline is not known or too near for `DocStore::stop_by`.
const STOP_BUSY_WAIT_NS: u64 = 50_000_000;
// The waits take at most a tenth of the stop grace period init gives the app.
const _: () = assert!(
    (clean_slate_documents::app::STOP_BUSY_TRIES as u64 - 1) * STOP_BUSY_WAIT_NS
        <= clean_slate_native_abi::service_stop::SERVICE_STOP_GRACE_NS / 10
);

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
            self.line(&line);
        }
    }
}

/// Why the loop ended, beyond the session's own outcome.
#[derive(Clone, Copy)]
enum End {
    Session(Outcome),
    NoFolder,
    WaitFailed,
    /// Init asked the app to stop (#374); a dirty buffer was saved aside.
    Stopped,
}

fn run(log: &Log, boot: &DesktopLaunchPage, session: &mut Session) -> End {
    let Some((handle, id)) = boot.home() else {
        return End::NoFolder;
    };
    let mut store = DocStore::new(Kernel, Directory::new(handle, id));
    if let Ok(true) = store.ensure() {
        log.line("[DOC ] folder created\n");
    }
    // #573, #622: a save's temporary file a crash left behind, or a file of its name, is kept.
    if let Ok(Some(name)) = store.recover_leftover() {
        let mut line = clean_slate_documents::text::Text::<64>::new();
        let _ = writeln!(line, "[DOC ] leftover save kept as {name}");
        log.line(line.as_str());
    }
    session.app_mut().refresh(&mut store);
    // #464: the last open document, from the app's own state directory; off without it.
    let state = storage::app_state(boot).and_then(|dir| {
        let mut state = DocStore::new(Kernel, dir);
        state.ensure().is_ok().then_some(state)
    });
    let mut last = LastOpen::new(state);
    let line = last.restore(session.app_mut(), &mut store);
    log.drain(session);
    log.line(line.as_str());
    // #459: the one file a person handed this instance at its start opens over the restored
    // document; the store checks its handle before reading it.
    if let Some(file) = clean_slate_runtime::picker::handed_over(boot) {
        session.app_mut().open_handed(&file, &mut store);
        log.drain(session);
    }
    let Ok(mut client) = Client::connect(Kernel, boot.graphics_resource_id) else {
        log.line("[DOC ] exit reason=connect\n");
        return End::Session(Outcome::Continue);
    };
    let end = attached(log, &mut client, &mut store, &mut last, session);
    client.shut_down();
    end
}

fn attached(
    log: &Log,
    client: &mut Client<Kernel>,
    store: &mut DocStore<Kernel>,
    last: &mut LastOpen<DocStore<Kernel>>,
    session: &mut Session,
) -> End {
    if allocate_buffers(client).is_err() {
        return End::Session(Outcome::Exit(ExitReason::NoPixels));
    }
    // #823: after the window's own buffers, which the app cannot do without.
    store.use_large_writes();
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
        let ready = match work.wait(
            &mut Kernel,
            (1 << COMPOSITOR_BIT) | stop.mask(),
            Wait::FOREVER,
        ) {
            Ok(ready) if stop.asked(ready) => {
                // #823: the store sends a refused request again until shortly before the
                // deadline, and then lets no further try of the save begin.
                let deadline = process::stop_requested(&mut Kernel).ok().flatten();
                // #826: an error owed for an earlier crash of storage is not the rescue's.
                if session.app().is_dirty() {
                    store.take_old_refusal(deadline);
                }
                let keeps_trying = store.stop_by(deadline, work, IDLE_BIT);
                // #665: without that, a busy storage queue gets a few short waits before the
                // text is given up on (`STOP_BUSY_TRIES`, `STOP_BUSY_WAIT_NS` apart: 200 ms at
                // most).
                let mut wait = || {
                    if keeps_trying {
                        return;
                    }
                    if let Ok(now) = clean_slate_runtime::clock::monotonic(&mut Kernel) {
                        let deadline = Deadline::after(now, STOP_BUSY_WAIT_NS);
                        let _ = work.sleep_until(&mut Kernel, 1 << IDLE_BIT, deadline);
                    }
                };
                session.app_mut().stop_waiting(store, &mut wait);
                log.drain(session);
                return End::Stopped;
            }
            Ok(ready) => ready,
            Err(_) => return End::WaitFailed,
        };
        if ready & (1 << COMPOSITOR_BIT) != 0 {
            loop {
                match client.next_event(Wait::No) {
                    Ok(event) => {
                        outcome = session.handle(&event, client, store);
                        log.drain(session);
                        last.note(session.app());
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
            log.line(ready_line(session.app().files().len()).as_str());
            let _ = process::report_ready(&mut Kernel, 0);
        }
    }
    End::Session(outcome)
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    // SAFETY: the launch policy maps and fills the launch page before entry.
    let boot = unsafe { *(DESKTOP_LAUNCH_ADDRESS as *const DesktopLaunchPage) };
    let log = Log(boot.console_handle);
    LOG_HANDLE.store(boot.console_handle, Ordering::Relaxed);
    log.line("[DOC ] start\n");
    let mut session = Box::new(Session::new(Limits::DOCUMENT));
    let end = run(&log, &boot, &mut session);
    log.drain(&mut session);
    match end {
        End::Session(outcome) => log.line(match exit_reason(outcome) {
            "closed" => "[DOC ] exit reason=closed\n",
            "compositor-gone" => "[DOC ] exit reason=compositor-gone\n",
            _ => "[DOC ] exit reason=failed\n",
        }),
        End::NoFolder => log.line("[DOC ] exit reason=no-folder\n"),
        End::WaitFailed => log.line("[DOC ] exit reason=wait-failed\n"),
        End::Stopped => log.line("[DOC ] exit reason=stopped\n"),
    }
    process::exit();
}

#[alloc_error_handler]
fn out_of_memory(layout: Layout) -> ! {
    let handle = LOG_HANDLE.load(Ordering::Relaxed);
    exit_out_of_memory((handle != NO_CONSOLE).then_some(handle), "[DOC ]", layout)
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    process::exit();
}
