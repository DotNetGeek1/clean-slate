//! CPL3 terminal window (#311).
//!
//! Connects to the compositor port named on the launch page and attaches to the console service
//! (#310) as the console session's front end, then waits on both connections through one work
//! set (`BIND_EVENTS`). Compositor events go to the session; session output is drawn; the lines
//! typed into the window go back to the console service, which hands them to the session's
//! shell. It never wakes on its own. The stop notice (#374) ends it.
//!
//! Authority is exactly what its manifest row grants: `Graphics{GFX_CONNECT}`, and
//! `Console{CONSOLE_CONNECT | CONSOLE_ATTACH}` on the console port, `READ | WRITE | DIRECTORY`
//! on its own state directory (#464), where it keeps its scrollback setting, plus the buffers
//! this process allocates.
//!
//! The screen's rows and scrollback are on the runtime heap (#356), within the row's
//! `memory_pages`. An allocation the terminal cannot do without that the heap refuses logs
//! `[TERM] exit reason=out-of-memory` and exits, and the restart policy opens a new terminal.

#![no_std]
#![no_main]
#![feature(alloc_error_handler)]

extern crate alloc;

use core::alloc::Layout;
use core::ptr::addr_of_mut;
use core::sync::atomic::{AtomicU64, Ordering};

use clean_slate_native_abi::console::CONSOLE_FRAME_PAYLOAD;
use clean_slate_native_abi::desktop::{
    ConsoleLine, DesktopLaunchPage, DESKTOP_LAUNCH_ADDRESS, NO_CONSOLE,
};
use clean_slate_runtime::console::{Console, ConsoleFrontEnd};
use clean_slate_runtime::heap::{exit_out_of_memory, RuntimeHeap};
use clean_slate_runtime::port::{Deadline, Wait, WorkSet};
use clean_slate_runtime::{process, storage, Error, Kernel};
use clean_slate_terminal::app::INPUT_CAPACITY;
use clean_slate_terminal::host::{allocate_buffers, exit_reason, Client};
use clean_slate_terminal::screen::Screen;
use clean_slate_terminal::settings::{self, Settings};
use clean_slate_terminal::{ExitReason, Outcome, Session};

/// Work-set bits: one per connection, and the stop notice (#374).
const COMPOSITOR_BIT: u32 = 0;
const CONSOLE_BIT: u32 = 1;
const STOP_BIT: u32 = 2;
const ALL_BITS: u32 = (1 << COMPOSITOR_BIT) | (1 << CONSOLE_BIT);

#[global_allocator]
static HEAP: RuntimeHeap = RuntimeHeap::new();

/// The console handle the out-of-memory line goes to, once the launch page is read.
static LOG_HANDLE: AtomicU64 = AtomicU64::new(NO_CONSOLE);

/// The session without its rows (those are on the heap); kept out of the user stack all the
/// same, with its input queue and line editor.
static mut SESSION: Session = Session::new();

struct Log(u64);

impl Log {
    fn line(&self, text: &str) {
        if self.0 != NO_CONSOLE {
            Console::new(self.0).write_str(&mut Kernel, text);
        }
    }
}

/// Why the loop ended, beyond the session's own outcome.
#[derive(Clone, Copy)]
enum End {
    Session(Outcome),
    ConsoleGone,
    WaitFailed,
    /// Init asked the terminal to stop (#374); it has nothing to save.
    Stopped,
}

fn run(log: &Log, boot: &DesktopLaunchPage, session: &mut Session) -> End {
    let Ok(mut client) = Client::connect(Kernel, boot.graphics_resource_id) else {
        log.line("[TERM] exit reason=connect\n");
        return End::Session(Outcome::Continue);
    };
    let end = attached(log, &mut client, session);
    client.shut_down();
    end
}

fn attached(log: &Log, client: &mut Client<Kernel>, session: &mut Session) -> End {
    if allocate_buffers(client).is_err() {
        return End::Session(Outcome::Exit(ExitReason::NoPixels));
    }
    let Ok(front) = ConsoleFrontEnd::attach(&mut Kernel) else {
        return End::ConsoleGone;
    };
    let Ok(work) = WorkSet::create(&mut Kernel) else {
        return End::WaitFailed;
    };
    if client
        .connection()
        .bind_events(&mut Kernel, work, COMPOSITOR_BIT)
        .is_err()
        || front
            .connection()
            .bind_events(&mut Kernel, work, CONSOLE_BIT)
            .is_err()
    {
        return End::WaitFailed;
    }
    if front
        .request_output(&mut Kernel, CONSOLE_FRAME_PAYLOAD)
        .is_err()
    {
        return End::ConsoleGone;
    }
    let stop = process::StopNotice::bind(&mut Kernel, work, STOP_BIT);
    log.line("[TERM] attached as the console session front end\n");
    let mut outcome = session.start(client);
    let mut announced = false;
    let mut output = [0u8; CONSOLE_FRAME_PAYLOAD];
    let mut input = [0u8; INPUT_CAPACITY];
    while outcome == Outcome::Continue {
        let ready = match work.wait(&mut Kernel, ALL_BITS | stop.mask(), Wait::FOREVER) {
            Ok(ready) if stop.asked(ready) => return End::Stopped,
            Ok(ready) => ready,
            Err(_) => return End::WaitFailed,
        };
        if ready & (1 << COMPOSITOR_BIT) != 0 {
            loop {
                match client.next_event(Wait::No) {
                    Ok(event) => {
                        outcome = session.handle(&event, client);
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
            if !announced && session.is_running() {
                announced = true;
                // Whether the compositor sends text events (#309) or the US map types keys.
                log.line(if session.terminal().text_events() {
                    "[TERM] ready text=on\n"
                } else {
                    "[TERM] ready text=off\n"
                });
                let _ = process::report_ready(&mut Kernel, 0);
            }
        }
        if outcome != Outcome::Continue {
            break;
        }
        if ready & (1 << CONSOLE_BIT) != 0 {
            loop {
                match front.receive_output(&mut Kernel, &mut output, Wait::No) {
                    Ok(count) => {
                        outcome = session.output(&output[..count], client);
                        if front
                            .request_output(&mut Kernel, CONSOLE_FRAME_PAYLOAD)
                            .is_err()
                        {
                            return End::ConsoleGone;
                        }
                        if outcome != Outcome::Continue {
                            break;
                        }
                    }
                    Err(Error::WouldBlock) => break,
                    Err(_) => return End::ConsoleGone,
                }
            }
        }
        // The lines typed since the last pass, then an end of input if one was asked for.
        let terminal = session.terminal_mut();
        let pending = terminal.pending_input().len().min(input.len());
        if pending > 0 {
            input[..pending].copy_from_slice(&terminal.pending_input()[..pending]);
            terminal.consume_input(pending);
            if front
                .feed(&mut Kernel, &input[..pending], Deadline::NEVER)
                .is_err()
            {
                return End::ConsoleGone;
            }
        }
        if session.terminal().end_pending() {
            session.terminal_mut().consume_end();
            if front.feed_end(&mut Kernel, Deadline::NEVER).is_err() {
                return End::ConsoleGone;
            }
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
    // SAFETY: single-threaded process; this is the only reference to `SESSION`.
    let session = unsafe { &mut *addr_of_mut!(SESSION) };
    log.line("[TERM] start\n");
    // #464: the scrollback setting from the terminal's own state directory, before the
    // screen allocates a row. Without it the terminal runs on the default.
    let settings = match storage::app_state(&boot).map(|state| settings::load(&mut Kernel, state)) {
        Some(Ok((settings, source))) => {
            log.line(
                ConsoleLine::format(format_args!(
                    "[TERM] settings scrollback={} source={}\n",
                    settings.scrollback,
                    source.name()
                ))
                .as_str(),
            );
            settings
        }
        Some(Err(_)) | None => {
            log.line("[TERM] settings source=default\n");
            Settings::DEFAULT
        }
    };
    *session.terminal_mut().screen_mut() = Screen::with_scrollback(settings.scrollback);
    match run(&log, &boot, session) {
        End::Session(outcome) => log.line(match exit_reason(outcome) {
            "closed" => "[TERM] exit reason=closed\n",
            "compositor-gone" => "[TERM] exit reason=compositor-gone\n",
            _ => "[TERM] exit reason=failed\n",
        }),
        End::ConsoleGone => log.line("[TERM] exit reason=console-gone\n"),
        End::WaitFailed => log.line("[TERM] exit reason=wait-failed\n"),
        End::Stopped => log.line("[TERM] exit reason=stopped\n"),
    }
    process::exit();
}

#[alloc_error_handler]
fn out_of_memory(layout: Layout) -> ! {
    let handle = LOG_HANDLE.load(Ordering::Relaxed);
    exit_out_of_memory((handle != NO_CONSOLE).then_some(handle), "[TERM]", layout)
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    process::exit();
}
