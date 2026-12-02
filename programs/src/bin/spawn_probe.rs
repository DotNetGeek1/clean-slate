//! #389 CPL3 spawn probe: runs [`clean_slate_programs::spawn_probe::run`] and reports through
//! the lane checks the `m10-spawn-self-test` kernel serves, then exits with its last child still
//! running, which the kernel must tear down with it.

#![no_std]
#![no_main]

use clean_slate_capability::syscall_abi::SYSCALL_NR_CAP_GRANT;
use clean_slate_runtime::console::Console;
use clean_slate_runtime::{process, Kernel, Syscalls};
use clean_slate_service_fixtures::spawn_probe::{
    SpawnProbeBootstrap, SPAWN_PROBE_BOOTSTRAP_ADDRESS, SPAWN_PROBE_CHECK_FAILED,
    SPAWN_PROBE_CHECK_PACKAGES_DONE, SPAWN_PROBE_MODE_PACKAGES, SPAWN_PROBE_SUBOP_LANE_CHECK,
};

fn lane_check<S: Syscalls>(sys: &mut S, check: u64, arg: u64) -> u64 {
    sys.syscall(
        SYSCALL_NR_CAP_GRANT,
        [SPAWN_PROBE_SUBOP_LANE_CHECK, check, arg, 0, 0, 0],
    )
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let mut sys = Kernel;
    // SAFETY: the kernel maps the bootstrap page before the first instruction.
    let bootstrap = unsafe { *(SPAWN_PROBE_BOOTSTRAP_ADDRESS as *const SpawnProbeBootstrap) };
    let console = Console::new(bootstrap.console_handle);
    console.write_str(&mut sys, "spawn probe started");
    if bootstrap.mode == SPAWN_PROBE_MODE_PACKAGES {
        // #446: the installed-package steps; the kernel ends the boot at the done check.
        match clean_slate_programs::spawn_probe::run_packages(&mut sys, lane_check) {
            Ok(()) => {
                lane_check(&mut sys, SPAWN_PROBE_CHECK_PACKAGES_DONE, 0);
                process::exit()
            }
            Err(failure) => {
                lane_check(&mut sys, SPAWN_PROBE_CHECK_FAILED, failure.encode());
                process::abort();
            }
        }
    }
    match clean_slate_programs::spawn_probe::run(&mut sys, lane_check) {
        // The orphan check is reported; exiting now must take the child with the probe.
        Ok(_orphan) => process::exit(),
        Err(failure) => {
            lane_check(&mut sys, SPAWN_PROBE_CHECK_FAILED, failure.encode());
            process::abort();
        }
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    process::abort();
}
