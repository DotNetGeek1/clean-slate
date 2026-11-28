//! #389 `hello`: the demo program of the kernel's program table. It reads its arguments and
//! console from the launch page, writes `hello:` and the arguments, and exits as
//! [`clean_slate_programs::hello::mode`] says. Its only authority is what its parent passed on.

#![no_std]
#![no_main]

use clean_slate_native_abi::spawn::SpawnGrants;
use clean_slate_programs::hello::{self, Hello};
use clean_slate_runtime::console::Console;
use clean_slate_runtime::port::{Wait, WorkSet};
use clean_slate_runtime::{process, Kernel};

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let mut sys = Kernel;
    // SAFETY: this image is only ever started from the kernel's program table.
    let page = unsafe { process::program_launch_page() };
    let grants = SpawnGrants::from_bits(page.grants).unwrap_or_default();
    match hello::run(
        &mut sys,
        page.args(),
        page.console().map(Console::new),
        grants,
    ) {
        Hello::Exit(code) => process::exit_with(code),
        Hello::Fault => process::abort(),
        Hello::Hang => {
            if let Ok(work_set) = WorkSet::create(&mut sys) {
                loop {
                    // Nothing sets bit 31: this waits until the parent ends the child.
                    let _ = work_set.wait(&mut sys, 1 << 31, Wait::FOREVER);
                }
            }
            loop {
                core::hint::spin_loop();
            }
        }
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    process::abort();
}
