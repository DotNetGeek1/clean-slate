//! `cs run` (#454): Ctrl-C. While QEMU runs, `cs` keeps the terminal's interrupt for itself:
//! the handler only sets a flag, and the run loop, which looks at it every 100 ms, stops and
//! reaps QEMU and removes the boot's files. QEMU runs in a process group of its own, so the
//! interrupt never reaches it directly.
//!
//! Unix: SIGINT, SIGTERM and SIGHUP through `signal(2)`. Windows: Ctrl-C, Ctrl-Break and the
//! console window closing, through `SetConsoleCtrlHandler`. Both come from the C library or
//! `kernel32`, which the standard library links already; no crate is added for them.

use std::sync::atomic::{AtomicBool, Ordering};

static INTERRUPTED: AtomicBool = AtomicBool::new(false);
/// Set once the run has stopped QEMU and removed its files.
static FINISHED: AtomicBool = AtomicBool::new(false);

/// Whether the person asked to stop since [`install`].
pub fn interrupted() -> bool {
    INTERRUPTED.load(Ordering::SeqCst)
}

/// Says the run has cleaned up, so a handler waiting for that can let the process end.
pub fn finished() {
    FINISHED.store(true, Ordering::SeqCst);
}

#[cfg(unix)]
mod imp {
    use super::{Ordering, INTERRUPTED};

    const SIGHUP: i32 = 1;
    const SIGINT: i32 = 2;
    const SIGTERM: i32 = 15;

    extern "C" {
        fn signal(signum: i32, handler: usize) -> usize;
    }

    extern "C" fn on_signal(_signum: i32) {
        // Only an atomic store: nothing else is safe in a signal handler.
        INTERRUPTED.store(true, Ordering::SeqCst);
    }

    pub fn install() {
        for signum in [SIGHUP, SIGINT, SIGTERM] {
            // SAFETY: `signal` is the C library's, with its C signature; the handler is an
            // `extern "C" fn(i32)` that only stores to an atomic, which is async-signal-safe.
            unsafe {
                signal(signum, on_signal as extern "C" fn(i32) as usize);
            }
        }
    }
}

#[cfg(windows)]
mod imp {
    use super::{Ordering, FINISHED, INTERRUPTED};

    const CTRL_C_EVENT: u32 = 0;
    const CTRL_BREAK_EVENT: u32 = 1;
    const CTRL_CLOSE_EVENT: u32 = 2;

    type HandlerRoutine = unsafe extern "system" fn(u32) -> i32;

    #[link(name = "kernel32")]
    extern "system" {
        fn SetConsoleCtrlHandler(handler: Option<HandlerRoutine>, add: i32) -> i32;
    }

    unsafe extern "system" fn on_ctrl(kind: u32) -> i32 {
        match kind {
            CTRL_C_EVENT | CTRL_BREAK_EVENT => {
                INTERRUPTED.store(true, Ordering::SeqCst);
                1
            }
            CTRL_CLOSE_EVENT => {
                // Windows ends the process once this returns (and at the latest 5 s after the
                // window closed), so wait here for the run loop to stop QEMU and clean up.
                INTERRUPTED.store(true, Ordering::SeqCst);
                let deadline = std::time::Instant::now() + std::time::Duration::from_millis(4500);
                while !FINISHED.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                1
            }
            _ => 0,
        }
    }

    pub fn install() {
        // SAFETY: `SetConsoleCtrlHandler` is kernel32's, with its documented signature; the
        // routine has the `HandlerRoutine` ABI and only stores to an atomic.
        unsafe {
            SetConsoleCtrlHandler(Some(on_ctrl), 1);
        }
    }
}

/// Takes the terminal's interrupt from here on: [`interrupted`] says whether it came.
pub fn install() {
    imp::install();
}
