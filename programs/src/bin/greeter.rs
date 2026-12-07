//! #449 `greeter`: the sample installed app of `test-system-apps`. It runs
//! [`clean_slate_programs::greeter::run`] with the console from its launch page and exits with
//! the code that returns. Only installed as a package; the kernel image does not carry it.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use clean_slate_native_abi::spawn::ProgramLaunchPage;
use clean_slate_programs::greeter;
use clean_slate_runtime::console::Console;
use clean_slate_runtime::Kernel;

clean_slate_runtime::entry!(main);

fn main(page: &ProgramLaunchPage) -> u32 {
    greeter::run(&mut Kernel, page.console().map(Console::new))
}
