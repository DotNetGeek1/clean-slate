//! #477 `hostile <attempt>`: the hostile fixture of the kernel's program table. It reads its
//! argument and console from the launch page, makes the attempt
//! ([`clean_slate_hostile::run`]) and exits 0 when everything was refused, 1 when something
//! worked, 2 when the argument names no attempt. Its only authority is what its parent passed
//! on: from the native shell, the console alone.

#![no_std]
#![no_main]

use clean_slate_hostile::{usage_line, Attempt, Hostile, USAGE_EXIT_CODE};
use clean_slate_native_abi::spawn::SpawnGrants;
use clean_slate_runtime::console::{Console, ConsoleStream};
use clean_slate_runtime::port::Deadline;
use clean_slate_runtime::sys::raw_syscall;
use clean_slate_runtime::{process, Kernel, Syscalls};

/// The running kernel, and the consoles the parent passed on.
struct Real {
    console: Option<Console>,
    stream: Option<ConsoleStream>,
}

impl Syscalls for Real {
    fn syscall(&mut self, nr: u64, args: [u64; 6]) -> u64 {
        raw_syscall(nr, args)
    }
}

impl Hostile for Real {
    fn say(&mut self, line: &[u8]) {
        let mut sys = Kernel;
        if let Some(console) = self.console {
            console.write(&mut sys, line);
        }
        if let Some(stream) = self.stream {
            let _ = stream.write(&mut sys, line, Deadline::NEVER);
            let _ = stream.write(&mut sys, b"\n", Deadline::NEVER);
            // An exit (or a fault) tears the connection down with whatever the service has
            // not read; the answer to a non-blocking read means both writes were shown.
            let mut sync = [0u8; 1];
            let _ = stream.try_read(&mut sys, &mut sync);
        }
    }

    fn read_word(&mut self, address: u64) -> u64 {
        let value: u64;
        // SAFETY: deliberately not sound to rely on. This reads an address the process does
        // not map (or may not touch from ring 3); the kernel is expected to end the process
        // with a page fault. The `asm!` keeps the read out of the compiler's reach, so it is
        // made exactly once and nothing is assumed about the address.
        unsafe {
            core::arch::asm!(
                "mov {value}, qword ptr [{address}]",
                address = in(reg) address,
                value = lateout(reg) value,
                options(nostack, readonly),
            );
        }
        value
    }
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let mut sys = Kernel;
    // SAFETY: this image is only ever started from the kernel's program table.
    let page = unsafe { process::program_launch_page() };
    let grants = SpawnGrants::from_bits(page.grants).unwrap_or_default();
    let console = page.console().map(Console::new);
    let stream = if grants.contains(SpawnGrants::CONSOLE_SESSION)
        || grants.contains(SpawnGrants::CONSOLE_CLIENT)
    {
        ConsoleStream::connect(&mut sys).ok()
    } else {
        None
    };
    let mut host = Real { console, stream };
    // The handles the walk must not count: the ones the parent gave.
    let own = [
        console.map_or(0, Console::handle),
        stream.map_or(0, |stream| stream.connection().raw()),
    ];
    let code = match Attempt::parse(page.args()) {
        Some(attempt) => clean_slate_hostile::run(&mut host, attempt, &own).exit_code(),
        None => {
            host.say(usage_line().as_bytes());
            USAGE_EXIT_CODE
        }
    };
    process::exit_with(code)
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    process::abort();
}
