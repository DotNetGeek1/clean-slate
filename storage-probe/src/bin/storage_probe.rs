//! #312 CPL3 storage probe: reads its bootstrap page, runs one stage
//! ([`clean_slate_storage_probe::run`]) on its directory, and reports through the lane check
//! the `m10-storage-self-test` kernel serves. The kernel ends the boot at the report, so the
//! probe never returns.
//!
//! A launcher that puts a role behind the page's v4 fields gets that role of
//! [`clean_slate_storage_probe::slatefs`] instead (#550), and the process exits after its verdict.
//!
//! Its only authority is the directory and folder capabilities in the bootstrap page, the
//! folder handle it opens, and the shared buffers it allocates (#656: a 4 KiB one for the v2
//! check, then the stage's).

#![no_std]
#![no_main]

use clean_slate_capability::syscall_abi::SYSCALL_NR_CAP_GRANT;
use clean_slate_runtime::storage::{Directory, Folder};
use clean_slate_runtime::{process, Kernel, Syscalls};
use clean_slate_service_fixtures::slatefs_lane::SlateProbeBootstrap;
use clean_slate_service_fixtures::storage_probe::{
    StorageProbeBootstrap, STORAGE_PROBE_BOOTSTRAP_ADDRESS, STORAGE_PROBE_CHECK_FAILED,
    STORAGE_PROBE_CHECK_STAGE_DONE, STORAGE_PROBE_CHECK_STEP, STORAGE_PROBE_SUBOP_LANE_CHECK,
};

fn lane_check<S: Syscalls>(sys: &mut S, check: u64, arg: u64) {
    let _ = sys.syscall(
        SYSCALL_NR_CAP_GRANT,
        [STORAGE_PROBE_SUBOP_LANE_CHECK, check, arg, 0, 0, 0],
    );
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    // SAFETY: the kernel maps the bootstrap page at this address before the first instruction,
    // zero behind what the launcher wrote: a v4 launcher's page has role 0.
    let page = unsafe { *(STORAGE_PROBE_BOOTSTRAP_ADDRESS as *const SlateProbeBootstrap) };
    if page.role != 0 {
        let passed = clean_slate_storage_probe::slatefs::run(&mut Kernel, &page);
        process::exit_with(u32::from(!passed));
    }
    let bootstrap: StorageProbeBootstrap = page.probe;
    let directory = Directory::new(bootstrap.directory_handle, bootstrap.directory_id);
    let folder = Folder::new(bootstrap.folder_handle, bootstrap.folder_id);
    let mut sys = Kernel;
    let note = |sys: &mut Kernel, step: clean_slate_service_fixtures::storage_probe::ProbeStep| {
        lane_check(sys, STORAGE_PROBE_CHECK_STEP, step.code())
    };
    let result = clean_slate_storage_probe::check_folders(&mut sys, folder, note)
        .and_then(|()| clean_slate_storage_probe::check_v2(&mut sys, folder, directory, note))
        .and_then(|()| clean_slate_storage_probe::run(&mut sys, directory, note));
    match result {
        Ok(stage) => lane_check(&mut sys, STORAGE_PROBE_CHECK_STAGE_DONE, stage.code()),
        Err(failure) => lane_check(&mut sys, STORAGE_PROBE_CHECK_FAILED, failure.encode()),
    }
    // The kernel ends the boot at either report; reaching here is a fault of its own.
    process::abort();
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    process::abort();
}
