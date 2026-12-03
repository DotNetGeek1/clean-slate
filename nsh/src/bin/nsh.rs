//! CPL3 native shell (#388).
//!
//! Reads the launch page for its pid (`$$`) and its console handle, connects a console stream
//! (in the console session when its row holds `Grant::ConsoleSession`), reports ready and runs
//! the session until `exit`, the end of input or the stream going. Then it logs why on its
//! console line and exits, and the row's restart policy starts a new shell.
//!
//! Authority is exactly what its manifest row grants: the kernel console line,
//! `Console{CONSOLE_CONNECT}` on the console port, its heap budget (#356), the native spawn
//! grant (#389), with which it starts programs in its console session, and, with
//! `Grant::HomeDirectory`, the home folder its file commands work in (#390, #509), and with
//! `Grant::AppInstaller`, the apps folder `app` installs packages into (#447). Home, its
//! `Documents/` folder and the apps folder are the storage service's, which makes them when it
//! starts.
//!
//! Lines on the kernel console (`[IPC ] console pid=N: ...`):
//!
//! - `[NSH ] start pid=N`
//! - `[NSH ] ready home=on|off`
//! - `[NSH ] console reconnected`: on the serial line (a plain console client, #392), the
//!   console service went and the shell connected a stream on its next instance, keeping its
//!   state. A session's shell (the terminal's) ends instead: its session went with the service.
//! - `[NSH ] exit reason=exit|end-of-input status=S`, or `reason=console-gone`, or
//!   `reason=no-console` when no stream could be connected.

#![no_std]
#![no_main]
#![feature(alloc_error_handler)]

extern crate alloc;

use alloc::format;
use core::alloc::Layout;
use core::sync::atomic::{AtomicU64, Ordering};

use clean_slate_native_abi::desktop::{
    DesktopLaunchPage, DESKTOP_LAUNCH_ADDRESS, LAUNCH_FLAG_CONSOLE_SESSION, NO_CONSOLE,
};
use clean_slate_nsh::programs::{SpawnPrograms, SERIAL_CHILD_GRANTS, SERIAL_PACKAGE_GRANTS};
use clean_slate_nsh::session::{run_session, End};
use clean_slate_nsh::Shell;
use clean_slate_runtime::console::{Console, ConsoleStream, LiveConsoleStream, Tended};
use clean_slate_runtime::heap::{exit_out_of_memory, RuntimeHeap};
use clean_slate_runtime::port::{self, Deadline, WorkSet};
use clean_slate_runtime::storage::Folder;
use clean_slate_runtime::{process, Kernel};

/// How long a serial shell waits for the console service to come back before it exits and
/// leaves the restart to its row's policy.
const RECONNECT_NS: u64 = 30_000_000_000;

/// A stream on the console service's next instance, once the kernel has reissued the shell's
/// client record on its port; `None` if none could be connected within [`RECONNECT_NS`].
fn reconnect() -> Option<ConsoleStream> {
    let set = WorkSet::create(&mut Kernel).ok()?;
    let give_up = port::now(&mut Kernel).ok()?.saturating_add(RECONNECT_NS);
    let mut live = LiveConsoleStream::new();
    let stream = loop {
        if live.tend(&mut Kernel) == Tended::Connected {
            break live.stream();
        }
        let Ok(now) = port::now(&mut Kernel) else {
            break None;
        };
        if now >= give_up {
            break None;
        }
        // Bit 0 is bound to nothing: this only waits.
        let _ = set.sleep_until(
            &mut Kernel,
            1,
            Deadline::after(now, LiveConsoleStream::RETRY_NS),
        );
    };
    let _ = set.destroy(&mut Kernel);
    stream
}

#[global_allocator]
static HEAP: RuntimeHeap = RuntimeHeap::new();

/// The console handle the out-of-memory line goes to, once the launch page is read.
static LOG_HANDLE: AtomicU64 = AtomicU64::new(NO_CONSOLE);

fn log(text: &str) {
    let handle = LOG_HANDLE.load(Ordering::Relaxed);
    if handle != NO_CONSOLE {
        Console::new(handle).write_str(&mut Kernel, text);
    }
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    // SAFETY: the launch policy maps and fills the launch page before entry.
    let boot = unsafe { *(DESKTOP_LAUNCH_ADDRESS as *const DesktopLaunchPage) };
    LOG_HANDLE.store(boot.console_handle, Ordering::Relaxed);
    log(&format!("[NSH ] start pid={}\n", boot.self_pid));
    let Ok(stream) = ConsoleStream::connect(&mut Kernel) else {
        log("[NSH ] exit reason=no-console\n");
        process::exit();
    };
    let _ = process::report_ready(&mut Kernel, 0);
    let home = boot.home().map(|(handle, id)| Folder::new(handle, id));
    log(if home.is_some() {
        "[NSH ] ready home=on\n"
    } else {
        "[NSH ] ready home=off\n"
    });
    // #389: a name no builtin has is started from the kernel's program table, in the console
    // session, and waited for.
    let session = boot.flags & LAUNCH_FLAG_CONSOLE_SESSION != 0;
    // #392: the serial shell's programs get the console line it holds; only a session shell
    // can capture a program's output for `>` (#401), so only it gets the stream.
    let programs = if session {
        SpawnPrograms::new(Kernel).with_console(stream)
    } else {
        SpawnPrograms::new(Kernel)
            .with_grants(SERIAL_CHILD_GRANTS)
            .with_package_grants(SERIAL_PACKAGE_GRANTS)
    };
    let mut shell = Shell::with_programs(boot.self_pid, programs);
    shell.state.home = home;
    shell.state.apps = boot.apps().map(|(handle, id)| Folder::new(handle, id));
    shell
        .state
        .commands
        .register(clean_slate_nsh::system::SYSTEM);
    shell
        .state
        .commands
        .register(clean_slate_nsh::ledger::LEDGER);
    shell.state.commands.register(clean_slate_nsh::app::APP);
    let mut stream = stream;
    let end = loop {
        let end = run_session(&mut Kernel, stream, &mut shell);
        // #392: the serial shell outlives a console service restart, as BusyBox does.
        if end != End::ConsoleGone || session {
            break end;
        }
        // The service ended the connection; close our end so it leaves nothing behind.
        let _ = stream.connection().close(&mut Kernel, 0);
        match reconnect() {
            Some(next) => {
                stream = next;
                log("[NSH ] console reconnected\n");
            }
            None => break end,
        }
    };
    match end.status() {
        Some(status) => {
            log(&format!(
                "[NSH ] exit reason={} status={status}\n",
                end.reason()
            ));
            process::exit_with(u32::from(status));
        }
        None => log(&format!("[NSH ] exit reason={}\n", end.reason())),
    }
    process::exit();
}

#[alloc_error_handler]
fn out_of_memory(layout: Layout) -> ! {
    let handle = LOG_HANDLE.load(Ordering::Relaxed);
    exit_out_of_memory((handle != NO_CONSOLE).then_some(handle), "[NSH ]", layout)
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    process::exit();
}
