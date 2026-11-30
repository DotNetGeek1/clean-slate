//! CPL3 task monitor (#380).
//!
//! Connects to the compositor port named on the launch page, maps its window, and then waits
//! on the connection and the stop notice through one work set. While the window is shown (the
//! last commit's `FrameDone` came) it takes a resource snapshot and reads the network counters
//! once a second; while it is minimised or covered no `FrameDone` comes and it only waits for
//! events. The stop notice (#374) ends it, and so does closing the window.
//!
//! A click on a row shows its app's Access view (#411): what the privacy ledger says it
//! touched. The ledger is asked when the view opens and with each refresh while it is shown.
//!
//! Authority is exactly what its manifest row grants: `Graphics{GFX_CONNECT}`, the system
//! observer right (#379), the native network client with `NET_STATS` (#378), the ledger
//! reader's `LEDGER_READ` (#410), and the console its lines go to, plus the buffers this
//! process allocates. It has no heap.

#![no_std]
#![no_main]

use core::ptr::addr_of_mut;

use clean_slate_monitor::host::{allocate_buffers, exit_reason, Client};
use clean_slate_monitor::report::{access_line, gone_line, order_line, ready_line, top_line, Line};
use clean_slate_monitor::sample::{refresh, refresh_access, Sample};
use clean_slate_monitor::{ExitReason, Outcome, Session};
use clean_slate_native_abi::desktop::{DesktopLaunchPage, DESKTOP_LAUNCH_ADDRESS, NO_CONSOLE};
use clean_slate_runtime::console::Console;
use clean_slate_runtime::port::{self, Deadline, Wait, WorkSet};
use clean_slate_runtime::{process, Error, Kernel};

/// Work-set bits: the compositor connection, and the stop notice (#374).
const COMPOSITOR_BIT: u32 = 0;
const STOP_BIT: u32 = 1;

/// Between refreshes while the window is shown.
const REFRESH_NS: u64 = 1_000_000_000;

/// The session and its table, kept off the user stack.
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
    WaitFailed,
    /// Init asked the monitor to stop (#374); it has nothing to save.
    Stopped,
}

/// One refresh: the snapshot folded into the table, and a line for each change.
fn sample(log: &Log, session: &mut Session, self_pid: u64) -> Option<Sample> {
    match refresh(&mut Kernel, session.table_mut(), self_pid) {
        Ok(sample) => {
            if let Some(top) = sample.changes.new_top {
                log.line(top_line(&top).as_str());
            }
            for process in sample.changes.gone() {
                log.line(gone_line(process).as_str());
            }
            Some(sample)
        }
        Err(_) => None,
    }
}

/// Asks the ledger for the Access view's app, and reports the answer when it changed.
fn sample_access(log: &Log, session: &mut Session, reported: &mut Line) {
    let Some(access) = session.access_mut() else {
        return;
    };
    refresh_access(&mut Kernel, access);
    let line = access_line(access);
    if line.as_str() != reported.as_str() {
        log.line(line.as_str());
        *reported = line;
    }
}

fn run(log: &Log, boot: &DesktopLaunchPage, session: &mut Session) -> End {
    let Ok(mut client) = Client::connect(Kernel, boot.graphics_resource_id) else {
        log.line("[MON ] exit reason=connect\n");
        return End::Session(Outcome::Continue);
    };
    let end = attached(log, boot.self_pid, &mut client, session);
    client.shut_down();
    end
}

fn attached(log: &Log, self_pid: u64, client: &mut Client<Kernel>, session: &mut Session) -> End {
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
    // The first window shows the processes; their CPU shares come with the next snapshot.
    let mut first = sample(log, session, self_pid);
    if first.is_none() {
        log.line("[MON ] snapshot refused\n");
    }
    let mut next_refresh = port::now(&mut Kernel).unwrap_or(0) + REFRESH_NS;
    let mut outcome = session.start(client);
    let mut announced = false;
    let mut reported = Line::new();
    while outcome == Outcome::Continue {
        let deadline = if session.may_refresh() {
            Deadline::at(next_refresh)
        } else {
            Deadline::NEVER
        };
        let ready =
            match work.sleep_until(&mut Kernel, (1 << COMPOSITOR_BIT) | stop.mask(), deadline) {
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
            if outcome != Outcome::Continue {
                break;
            }
            let notes = session.take_notes();
            if notes.sorted {
                log.line(order_line(session.table()).as_str());
            }
            if notes.closed {
                reported = Line::new();
            }
            if notes.opened {
                reported = Line::new();
                sample_access(log, session, &mut reported);
                outcome = session.present(client);
                if outcome != Outcome::Continue {
                    break;
                }
            }
        }
        let now = port::now(&mut Kernel).unwrap_or(next_refresh);
        if session.may_refresh() && now >= next_refresh {
            if let Some(latest) = sample(log, session, self_pid) {
                first = first.or(Some(latest));
            }
            sample_access(log, session, &mut reported);
            next_refresh = now + REFRESH_NS;
            outcome = session.present(client);
        }
        // Ready once the window is mapped.
        if !announced && session.is_running() {
            announced = true;
            match first {
                Some(sample) => log.line(ready_line(&sample).as_str()),
                None => log.line("[MON ] ready rows=0 self=0 net=off\n"),
            }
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
    // SAFETY: single-threaded process; this is the only reference to `SESSION`.
    let session = unsafe { &mut *addr_of_mut!(SESSION) };
    log.line("[MON ] start\n");
    match run(&log, &boot, session) {
        End::Session(outcome) => log.line(match exit_reason(outcome) {
            "closed" => "[MON ] exit reason=closed\n",
            "compositor-gone" => "[MON ] exit reason=compositor-gone\n",
            _ => "[MON ] exit reason=failed\n",
        }),
        End::WaitFailed => log.line("[MON ] exit reason=wait-failed\n"),
        End::Stopped => log.line("[MON ] exit reason=stopped\n"),
    }
    process::exit();
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    process::exit();
}
