//! Start-up (#451): the entry point, the panic handler and the launch page, so a native app is
//! a `main` function and a manifest row.
//!
//! **Stable:** [`entry!`](crate::entry), [`LaunchPage`], [`Exit`], [`console`] and
//! [`PANIC_EXIT_CODE`]. `start` and `panic` are what the macro expands to and are hidden from
//! the docs; call the macro, not them.
//!
//! ```ignore
//! #![no_std]
//! #![no_main]
//!
//! use clean_slate_native_abi::spawn::ProgramLaunchPage;
//!
//! clean_slate_runtime::entry!(main);
//!
//! fn main(launch: &ProgramLaunchPage) -> u32 {
//!     0
//! }
//! ```
//!
//! [`entry!`](crate::entry) defines `_start` and the panic handler. `_start` reads the launch
//! page the kernel mapped, keeps its console handle for [`console`], calls `main` with the page
//! and exits with what `main` returned ([`Exit`]). A panic writes one console line,
//! `panic: <message> at <file>:<line>`, and exits with [`PANIC_EXIT_CODE`].
//!
//! The type `main` takes says which launch page the app is started with ([`LaunchPage`]):
//! [`ProgramLaunchPage`] for a program the kernel starts from its program table (#389), linked at
//! `SERVICE_USER_CODE_ADDRESS`; [`DesktopLaunchPage`] for a desktop app started from a manifest
//! row, linked at `DESKTOP_IMAGE_BASE`.
//!
//! An app on the runtime heap still declares the allocator and its `#[alloc_error_handler]`
//! (`heap`), which hands [`console`] to `heap::exit_out_of_memory`.

use core::fmt;
use core::panic::{Location, PanicInfo};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use clean_slate_native_abi::desktop::{
    ConsoleLine, DesktopLaunchPage, DESKTOP_LAUNCH_ADDRESS, NO_CONSOLE,
};
use clean_slate_native_abi::spawn::{ProgramLaunchPage, PROGRAM_LAUNCH_PAGE_ADDRESS};

use crate::console::Console;
use crate::{process, Kernel};

/// The exit code after a panic. A program's parent reads it from `Child::wait`; a service row's
/// is not reported.
pub const PANIC_EXIT_CODE: u32 = 101;

/// The launch page's console handle, once `_start` has read the page.
static CONSOLE: AtomicU64 = AtomicU64::new(NO_CONSOLE);

/// Set by the first panic, so a panic while reporting one ends the process at once.
static PANICKING: AtomicBool = AtomicBool::new(false);

mod sealed {
    pub trait Sealed {}
    impl Sealed for super::ProgramLaunchPage {}
    impl Sealed for super::DesktopLaunchPage {}
}

/// A launch page the kernel maps before an app's first instruction.
///
/// Every field of each page is an integer, so whatever the kernel left at the address is a valid
/// page; an app started without that page mapped faults on the first read.
pub trait LaunchPage: sealed::Sealed + Sync + 'static {
    /// Where the kernel maps the page.
    const ADDRESS: u64;

    /// The `IPC_SEND` handle on the kernel console, if the app was given one.
    fn console_handle(&self) -> Option<u64>;
}

impl LaunchPage for ProgramLaunchPage {
    const ADDRESS: u64 = PROGRAM_LAUNCH_PAGE_ADDRESS;

    fn console_handle(&self) -> Option<u64> {
        self.console()
    }
}

impl LaunchPage for DesktopLaunchPage {
    const ADDRESS: u64 = DESKTOP_LAUNCH_ADDRESS;

    fn console_handle(&self) -> Option<u64> {
        self.console()
    }
}

/// What `main` returns: the process's exit code.
pub trait Exit {
    /// The exit code.
    fn code(self) -> u32;
}

impl Exit for () {
    fn code(self) -> u32 {
        0
    }
}

impl Exit for u32 {
    fn code(self) -> u32 {
        self
    }
}

/// The console handle from the launch page, once `main` has been called.
pub fn console() -> Option<u64> {
    let handle = CONSOLE.load(Ordering::Relaxed);
    (handle != NO_CONSOLE).then_some(handle)
}

/// `_start`'s body: reads the launch page, runs `main` and exits with its code.
#[doc(hidden)]
pub fn start<L: LaunchPage, R: Exit>(main: impl FnOnce(&'static L) -> R) -> ! {
    process::exit_with(run(launch_page::<L>(), main))
}

/// The panic handler's body: one console line, then exit with [`PANIC_EXIT_CODE`].
#[doc(hidden)]
pub fn panic(info: &PanicInfo<'_>) -> ! {
    if PANICKING.swap(true, Ordering::Relaxed) {
        process::abort();
    }
    if let Some(handle) = console() {
        let line = panic_line(info.message(), info.location());
        let _ = Console::new(handle).send(&mut Kernel, line.as_bytes());
    }
    process::exit_with(PANIC_EXIT_CODE)
}

fn run<L: LaunchPage, R: Exit>(page: &'static L, main: impl FnOnce(&'static L) -> R) -> u32 {
    CONSOLE.store(
        page.console_handle().unwrap_or(NO_CONSOLE),
        Ordering::Relaxed,
    );
    main(page).code()
}

/// `panic: <message> at <file>:<line>`, cut at one console message.
fn panic_line(message: impl fmt::Display, location: Option<&Location<'_>>) -> ConsoleLine {
    match location {
        Some(at) => ConsoleLine::format(format_args!(
            "panic: {message} at {}:{}",
            at.file(),
            at.line()
        )),
        None => ConsoleLine::format(format_args!("panic: {message}")),
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
fn launch_page<L: LaunchPage>() -> &'static L {
    // SAFETY: the kernel maps `L`'s page at `L::ADDRESS` before the app's first instruction and
    // never unmaps it. Every field is an integer, so any bytes there are a valid `L`.
    unsafe { &*(L::ADDRESS as *const L) }
}

#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
fn launch_page<L: LaunchPage>() -> &'static L {
    panic!("no launch page at {:#x} off the target", L::ADDRESS)
}

/// Defines a native app's `_start` and panic handler around `main` (see [`start`](crate::start)).
///
/// `main` takes the launch page (`&ProgramLaunchPage` or `&DesktopLaunchPage`) and returns `()`
/// or a `u32` exit code.
#[macro_export]
macro_rules! entry {
    ($main:path) => {
        #[no_mangle]
        pub extern "C" fn _start() -> ! {
            $crate::start::start($main)
        }

        #[panic_handler]
        fn __clean_slate_panic(info: &::core::panic::PanicInfo<'_>) -> ! {
            $crate::start::panic(info)
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use clean_slate_native_abi::desktop::{CONSOLE_LINE_BYTES, NO_APP_STATE};
    use clean_slate_native_abi::spawn::SpawnGrants;
    use std::boxed::Box;
    use std::sync::Mutex;

    /// The tests that run `main` share [`CONSOLE`].
    static STARTED: Mutex<()> = Mutex::new(());

    fn program_page(console: u64) -> &'static ProgramLaunchPage {
        Box::leak(Box::new(
            ProgramLaunchPage::new(7, console, SpawnGrants::CONSOLE, b"one\0").unwrap(),
        ))
    }

    #[test]
    fn main_gets_the_page_and_its_code_is_the_exit_code() {
        let _started = STARTED.lock().unwrap();
        let page = program_page(9);
        let code = run(page, |launch: &ProgramLaunchPage| {
            assert_eq!(launch.self_pid, 7);
            assert_eq!(console(), Some(9));
            42u32
        });
        assert_eq!(code, 42);
        assert_eq!(run(page, |_: &ProgramLaunchPage| {}), 0);
    }

    #[test]
    fn a_page_without_a_console_leaves_none() {
        let _started = STARTED.lock().unwrap();
        let page = Box::leak(Box::new(DesktopLaunchPage {
            self_pid: 3,
            graphics_resource_id: 5,
            console_handle: NO_CONSOLE,
            flags: 0,
            tier: 0,
            home_handle: u64::MAX,
            home_directory_id: u64::MAX,
            state_handle: NO_APP_STATE,
            state_directory_id: NO_APP_STATE,
            apps_handle: u64::MAX,
            apps_directory_id: u64::MAX,
            hand_over_handle: u64::MAX,
            hand_over_object: u64::MAX,
            hand_over_flags: 0,
            hand_over_name_len: 0,
            hand_over_name: [0; 32],
        }));
        run(page, |launch: &DesktopLaunchPage| {
            assert_eq!(launch.graphics_resource_id, 5);
            assert_eq!(console(), None);
        });
    }

    #[test]
    fn pages_are_read_where_the_kernel_maps_them() {
        assert_eq!(ProgramLaunchPage::ADDRESS, 0x0000_4000_0010_0000);
        assert_eq!(DesktopLaunchPage::ADDRESS, 0x0000_4000_0000_1000);
    }

    #[test]
    fn panic_line_names_the_message_and_the_place() {
        let at = Location::caller();
        let line = panic_line("bad index", Some(at));
        assert_eq!(
            line.as_str(),
            std::format!("panic: bad index at {}:{}", at.file(), at.line())
        );
        assert_eq!(panic_line("no place", None).as_str(), "panic: no place");
    }

    #[test]
    fn panic_line_is_one_console_message() {
        let long = "x".repeat(200);
        let line = panic_line(&long, None);
        assert_eq!(line.as_bytes().len(), CONSOLE_LINE_BYTES);
        assert!(line.as_str().starts_with("panic: xxx"));
    }
}
