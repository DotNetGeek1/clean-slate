//! hello-console: a Clean-Slate native program. `cs build` turns it into an image.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use clean_slate_native_abi::spawn::ProgramLaunchPage;
use clean_slate_runtime::console::Console;
use clean_slate_runtime::Kernel;

clean_slate_runtime::entry!(main);

fn main(page: &ProgramLaunchPage) -> u32 {
    if let Some(console) = page.console() {
        let _ = Console::new(console).send(&mut Kernel, b"hello-console: hello");
    }
    0
}
