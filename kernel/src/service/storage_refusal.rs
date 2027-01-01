//! The storage service has no console, so when it refuses a data disk it records the reason in
//! its bootstrap page and exits; the kernel prints that reason while the exiting service's
//! address space is still active. The line is the service's own claim about the disk.
//!
//! How much of its stack an instance used is the kernel's own reading, a lower bound
//! ([`StackUse`]): on the exit line of a clean stop, and on a line of its own when the instance
//! ends any other way (a fault, a kill, a refused disk, a self-test phase's trap).
//!
//! #550: an instance that takes session ends has its block requests counted, not logged one by
//! one (`service::block_bridge`); the counts are one line at its teardown, however it ended.

use clean_slate_capability::HolderId;
use clean_slate_service_fixtures::{
    DiskRefusal, StorageServiceBootstrap, STORAGE_SERVICE_BOOTSTRAP_ADDRESS, STORAGE_SERVICE_ID,
    STORAGE_SERVICE_RESULT_OK,
};

use crate::diagnostics::log::kernel_log_fmt;
use crate::mm::address_space::StackUse;
use crate::mm::user_access::read_user;
use crate::process::process_registry_mut;
use crate::service::block_bridge::BlockCounts;
use crate::service::control::with_service_lifecycle_controller;

/// Logs the refusal recorded in `report`, if any.
pub(crate) fn log_refusal(report: &StorageServiceBootstrap) {
    if let Some(reason) = RefusalReason::from_code(report.refusal) {
        kernel_log_fmt(format_args!("[STOR] refusing data disk: {reason}\n"));
    }
}

/// A non-zero refusal code from the bootstrap page. A code this kernel cannot decode is still a
/// refusal and is reported as such.
#[derive(Debug, PartialEq, Eq)]
enum RefusalReason {
    Known(DiskRefusal),
    Unknown(u64),
}

impl RefusalReason {
    fn from_code(code: u64) -> Option<Self> {
        match (code, DiskRefusal::decode(code)) {
            (0, _) => None,
            (_, Some(refusal)) => Some(Self::Known(refusal)),
            (_, None) => Some(Self::Unknown(code)),
        }
    }
}

impl core::fmt::Display for RefusalReason {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Known(refusal) => write!(f, "{refusal}"),
            Self::Unknown(code) => write!(f, "unknown refusal code {code:#x}"),
        }
    }
}

/// Logs the refusal recorded by `pid`, which must be the current process and has just issued its
/// exit trap, if it is the live storage service instance.
pub(crate) fn log_storage_service_exit(pid: u64) {
    if with_service_lifecycle_controller(|controller| controller.live_pid(STORAGE_SERVICE_ID))
        == Some(pid)
    {
        log_exiting_service_refusal(pid);
    }
}

/// Logs the stack use of the storage service instance `pid`, called by its teardown when no exit
/// line has reported it.
pub(crate) fn log_ended_service_stack(pid: u64, stack: StackUse) {
    kernel_log_fmt(format_args!(
        "[STOR] storage service ended pid={pid} {stack}\n"
    ));
}

/// Logs the block requests counted for the storage service instance `pid`, called by its
/// teardown.
pub(crate) fn log_service_block_counts(pid: u64, blocks: BlockCounts) {
    kernel_log_fmt(format_args!(
        "[STOR] storage service blocks pid={pid} {blocks}\n"
    ));
}

/// The stack field of the exit line. An instance whose launch recorded no stack says so.
struct ExitStack(Option<StackUse>);

impl core::fmt::Display for ExitStack {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match &self.0 {
            Some(stack) => write!(f, "{stack}"),
            None => f.write_str("stack=unrecorded"),
        }
    }
}

/// The stack use of the exiting instance `pid`, taken so its teardown does not report it again.
fn take_stack_use(pid: u64) -> Option<StackUse> {
    unsafe { process_registry_mut() }
        .get_mut(pid)
        .and_then(|process| process.resource_domain.address_space_mut())
        .and_then(|address_space| address_space.take_stack_use())
}

/// Logs the refusal recorded by `pid`, which must be the current process and the exiting storage
/// service.
fn log_exiting_service_refusal(pid: u64) {
    match read_user::<StorageServiceBootstrap>(STORAGE_SERVICE_BOOTSTRAP_ADDRESS) {
        Ok(report) => {
            // #826: an orderly stop commits everything staged before it exits, or fails.
            if report.result_code == STORAGE_SERVICE_RESULT_OK {
                crate::capability::object::storage_service_saved(HolderId(pid));
            }
            log_refusal(&report);
            if report.refusal == 0 {
                kernel_log_fmt(format_args!(
                    "[STOR] storage service exited result={} aux={:#x} heap={:#x}+{:#x} {}\n",
                    report.result_code,
                    report.aux_status,
                    report.heap_address,
                    report.heap_bytes,
                    ExitStack(take_stack_use(pid))
                ));
            }
        }
        Err(message) => kernel_log_fmt(format_args!(
            "[STOR] storage service bootstrap page unreadable at exit: {message}\n"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_stack_record_is_named_and_not_a_reading() {
        let used = |at_least| {
            ExitStack(Some(StackUse {
                at_least,
                bytes: 65_536,
            }))
        };
        assert_eq!(std::format!("{}", used(11_160)), "stack>=11160/65536");
        assert_eq!(std::format!("{}", used(0)), "stack>=0/65536");
        assert_eq!(std::format!("{}", ExitStack(None)), "stack=unrecorded");
    }

    #[test]
    fn zero_is_no_refusal() {
        assert_eq!(RefusalReason::from_code(0), None);
    }

    #[test]
    fn a_known_code_reads_as_the_service_reason() {
        let code = DiskRefusal::InterruptedFormat.encode();
        let reason = RefusalReason::from_code(code).unwrap();
        assert_eq!(
            std::format!("{reason}"),
            std::format!("{}", DiskRefusal::InterruptedFormat)
        );
    }

    #[test]
    fn an_undecodable_code_is_still_reported() {
        for code in [6, 0xff, DiskRefusal::NotAStore.encode() | 1 << 8] {
            let reason = RefusalReason::from_code(code).unwrap();
            assert_eq!(
                std::format!("{reason}"),
                std::format!("unknown refusal code {code:#x}")
            );
        }
    }
}
