//! #389 `hello`: the demo program of the kernel's program table. It reads its arguments and
//! console from the launch page, writes `hello:` and the arguments, and exits as
//! [`clean_slate_programs::hello::mode`] says. Its only authority is what its parent passed on.
//!
//! The runtime's [`entry!`](clean_slate_runtime::entry) supplies the start-up (#451), so this
//! file is the app's `main` and nothing else.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use clean_slate_native_abi::spawn::{ProgramLaunchPage, SpawnGrants};
use clean_slate_programs::hello::{self, Hello};
use clean_slate_runtime::console::Console;
use clean_slate_runtime::port::{Wait, WorkSet};
use clean_slate_runtime::{process, Kernel};

clean_slate_runtime::entry!(main);

fn main(page: &ProgramLaunchPage) -> u32 {
    let mut sys = Kernel;
    let grants = SpawnGrants::from_bits(page.grants).unwrap_or_default();
    match hello::run(
        &mut sys,
        page.args(),
        page.console().map(Console::new),
        grants,
    ) {
        Hello::Exit(code) => code,
        Hello::Fault => process::abort(),
        Hello::Spin(ms) => {
            hello::spin(&mut sys, ms);
            0
        }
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
