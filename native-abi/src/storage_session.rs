//! What the kernel tells the storage service about the boot (#709), for the SlateFS commit
//! coordinator's kernel contract (`docs/SLATEFS-CORE.md`, the #544 amendment entry, item 12).
//! It rides syscall 8 (`SYSCALL_NR_CAP_OBJECT`) and needs the object service role, as every
//! storage-service call does; no client can make it.
//!
//! **Boot epoch (#709).** The kernel keeps, for the life of one kernel boot, one optional
//! word: the SlateFS boot epoch the storage service reported with
//! [`OBJECT_SUBOP_REPORT_BOOT_EPOCH`] after its `start_boot` succeeded. Every storage-service
//! instance the kernel starts finds it in its bootstrap page (`StorageServiceBootstrap::boot_epoch`
//! in `clean-slate-service-fixtures`): absent while none was reported (the instance calls
//! `start_boot`), else the epoch (the instance calls `resume` with it). It is reported once per
//! kernel boot, and only a reboot clears it.

/// The storage service reports the boot epoch its coordinator's `start_boot` made durable.
/// `rsi` = service role handle, `rdx` = the epoch (nonzero). Returns 0 once per kernel boot;
/// the kernel then hands that epoch to every later storage-service instance of the boot. A
/// holder without the object service role is `EACCES`; a zero epoch is `EINVAL`; any report
/// after the first accepted one (the same epoch or another, from any instance, a restarted one
/// included) is `EEXIST`. Every call is audited: the role check as every role use is, and a
/// refusal past it as a refused use of the role (`PolicyRefusal::InvalidRequest`).
///
/// The service reports before it takes its first request: an instance that dies between a
/// durable `start_boot` and its report has then served nothing under that epoch, and the next
/// instance, finding no epoch, calls `start_boot` again.
pub const OBJECT_SUBOP_REPORT_BOOT_EPOCH: u64 = 17;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_report_subop_takes_no_number_in_use() {
        use crate::object::{
            OBJECT_SUBOP_CLAIM_BOOTSTRAP_GRANT, OBJECT_SUBOP_POLL, OBJECT_SUBOP_RECORD_ACCESS,
            OBJECT_SUBOP_REPORT_REPEATS_LOST, OBJECT_SUBOP_SERVICE_COMPLETE,
            OBJECT_SUBOP_SERVICE_NEXT, OBJECT_SUBOP_SUBMIT, OBJECT_SUBOP_SUBMIT_AT,
        };
        use crate::storage_v2::OBJECT_SUBOP_SUBMIT_V2;
        let taken = [
            OBJECT_SUBOP_SUBMIT,
            OBJECT_SUBOP_POLL,
            OBJECT_SUBOP_SERVICE_NEXT,
            OBJECT_SUBOP_SERVICE_COMPLETE,
            OBJECT_SUBOP_CLAIM_BOOTSTRAP_GRANT,
            OBJECT_SUBOP_SUBMIT_AT,
            OBJECT_SUBOP_RECORD_ACCESS,
            crate::picker::OBJECT_SUBOP_PICK,
            crate::apps::OBJECT_SUBOP_RECORD_APP,
            crate::handover::OBJECT_SUBOP_HAND_OVER,
            OBJECT_SUBOP_REPORT_REPEATS_LOST,
            OBJECT_SUBOP_SUBMIT_V2,
        ];
        assert!(!taken.contains(&OBJECT_SUBOP_REPORT_BOOT_EPOCH));
        assert_eq!(OBJECT_SUBOP_REPORT_BOOT_EPOCH, 17);
    }
}
