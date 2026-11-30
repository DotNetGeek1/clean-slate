//! hello-window: a Clean-Slate windowed app. `cs build` turns it into an image.
//!
//! Start-up only: the heap, `entry!` and what happens when the heap runs out. The window is in
//! `src/lib.rs`.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]
// `#[alloc_error_handler]` is unstable. `cs build` sets RUSTC_BOOTSTRAP=1 (`-Z build-std` needs
// it too), which allows it on the pinned stable toolchain.
#![feature(alloc_error_handler)]

use core::alloc::Layout;

use clean_slate_native_abi::desktop::{ConsoleLine, DesktopLaunchPage};
use clean_slate_runtime::console::Console;
use clean_slate_runtime::heap::{exit_out_of_memory, RuntimeHeap};
use clean_slate_runtime::{start, Kernel};
use hello_window::{greeting, run, Client};

/// The heap: pages from the kernel, up to `heap-pages` in `Cargo.toml`.
#[global_allocator]
static HEAP: RuntimeHeap = RuntimeHeap::new();

clean_slate_runtime::entry!(main);

/// The launch page names the compositor this app may connect to. The exit code is 0 once the
/// window was closed, 1 when it could not be shown or the compositor went away.
fn main(page: &DesktopLaunchPage) -> u32 {
    let text = greeting(page.self_pid);
    let mut client = match Client::connect(Kernel, page.graphics_resource_id) {
        Ok(client) => client,
        Err(error) => {
            say(ConsoleLine::format(format_args!(
                "hello-window: no compositor: {error:?}"
            )));
            return 1;
        }
    };
    let ended = run(&mut client, &text);
    client.shut_down();
    match ended {
        Ok(()) => 0,
        Err(failure) => {
            say(ConsoleLine::format(format_args!(
                "hello-window: {failure:?}"
            )));
            1
        }
    }
}

/// One line on the console, when the app was given one.
fn say(line: ConsoleLine) {
    if let Some(console) = start::console() {
        let _ = Console::new(console).send(&mut Kernel, line.as_bytes());
    }
}

/// A refused allocation: one console line with the heap's pages, then a normal exit.
#[alloc_error_handler]
fn out_of_memory(layout: Layout) -> ! {
    exit_out_of_memory(start::console(), "hello-window:", layout)
}
