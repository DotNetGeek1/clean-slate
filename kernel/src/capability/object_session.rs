//! #709: what the kernel keeps for the storage service across its restarts within one kernel
//! boot (`clean_slate_native_abi::storage_session`).
//!
//! **Boot epoch.** One optional word per kernel boot: the SlateFS boot epoch the storage
//! service reported after its coordinator's `start_boot` succeeded. It starts absent (the
//! static's initial value; nothing resets it, so only a reboot clears it), is set once by
//! [`OBJECT_SUBOP_REPORT_BOOT_EPOCH`] from the holder of the object service role, and every
//! later storage-service instance of the boot finds it in its bootstrap page
//! (`service::spawn`), so a same-boot restart calls `resume` with it and never `start_boot`
//! (`docs/SLATEFS-CORE.md`, #544 amendment item 12, clause 3).
//!
//! Who may report, and when: the role's holder, once per kernel boot. A second report is
//! refused whatever its value and whichever instance makes it, so an instance that was handed
//! an epoch (it was started after the report) can never report: its predecessor's report is
//! the one the boot keeps. A zero epoch is refused (no `start_boot` makes epoch 0, and 0 is the
//! bootstrap's "absent").
//!
//! If the boot's first instance dies before it reports, the next instance is handed "absent"
//! and calls `start_boot` again, making a new epoch. That is sound only if the first instance
//! served nothing under the epoch it made: a request it had committed and acknowledged under
//! session (E, s) would, after the requeue, run again under (E + 1, s), applied twice or
//! refused as a gap. The service therefore reports before it takes its first request, and the
//! kernel holds it to that on the path that serves sessions: an instance asking for session
//! ends (#710) is refused until an epoch is reported.

use clean_slate_capability::PolicyRefusal;
use clean_slate_native_abi::status::STATUS_EEXIST;

use super::*;

/// The boot epoch the storage service reported in this kernel boot; `None` until it does.
static STORAGE_BOOT_EPOCH: GlobalCell<Option<u64>> = GlobalCell::new(None);

fn boot_epoch_mut() -> &'static mut Option<u64> {
    unsafe { &mut *STORAGE_BOOT_EPOCH.get() }
}

/// The boot epoch to hand a storage-service instance starting now: `None` until one was
/// reported in this kernel boot. Read by the storage service's launch, which the m1 and m2
/// self-test kernels do not build.
#[cfg_attr(
    any(
        feature = "m1-self-test",
        feature = "m2-double-fault-self-test",
        feature = "m2-timer-self-test"
    ),
    allow(dead_code)
)]
pub(crate) fn reported_storage_boot_epoch() -> Option<u64> {
    *boot_epoch_mut()
}

/// [`OBJECT_SUBOP_REPORT_BOOT_EPOCH`]: `rsi` = service role handle, `rdx` = the epoch.
pub(super) fn handle_report_boot_epoch(frame: &mut SyscallContext) {
    let holder = match current_holder() {
        Ok(holder) => holder,
        Err(_) => {
            frame.rax = SYSCALL_EACCES;
            return;
        }
    };
    frame.rax = report_boot_epoch(holder, frame.rsi, frame.rdx);
}

/// `holder`'s report of `epoch` through its role handle `raw_role`. The role check is audited
/// and its refusal logged as every service-role use's is ([`authorize_role_for`]); a refusal
/// past it (a zero epoch `EINVAL`, any report after the first `EEXIST`) is audited as a refused
/// use of the role and changes nothing. The accepted report is logged once.
pub(crate) fn report_boot_epoch(holder: HolderId, raw_role: u64, epoch: u64) -> u64 {
    if let Err(error) = authorize_role_for(holder, raw_role) {
        log_deny(holder, OBJECT_SERVICE_ROLE_ID, 0, error);
        return error.syscall_status();
    }
    let status = accept_boot_epoch(boot_epoch_mut(), epoch);
    if status != 0 {
        let handle = CapabilityHandle::decode(raw_role).unwrap_or(CapabilityHandle::INVALID);
        super::super::audit::record(
            AuditEvent::new(
                AuditKind::Authorize,
                holder,
                ResourceRef::object(OBJECT_SERVICE_ROLE_ID),
                Rights::INSPECT,
            )
            .with_handle(handle)
            .refused(PolicyRefusal::InvalidRequest),
        );
        return status;
    }
    flush_submit_lines();
    kernel_log_fmt(format_args!(
        "[CAP ] storage boot epoch reported holder={} epoch={epoch}\n",
        holder.0
    ));
    0
}

/// Takes `epoch` as the boot's epoch if none was reported: 0, or the status of the refusal.
fn accept_boot_epoch(reported: &mut Option<u64>, epoch: u64) -> u64 {
    if epoch == 0 {
        return SYSCALL_EINVAL;
    }
    if reported.is_some() {
        return STATUS_EEXIST;
    }
    *reported = Some(epoch);
    0
}

/// The object service role check of `holder`'s handle `raw_handle`, audited exactly as
/// `authorize_current` audits it for the calling process.
pub(super) fn authorize_role_for(holder: HolderId, raw_handle: u64) -> Result<(), CapabilityError> {
    let resource = ResourceRef::object(OBJECT_SERVICE_ROLE_ID);
    let handle = CapabilityHandle::decode(raw_handle).unwrap_or(CapabilityHandle::INVALID);
    let result = with_capability_space(|table| {
        super::super::authorize_decoded(table, holder, raw_handle, resource, Rights::INSPECT)
    });
    let depth = result.as_ref().map_or(0, |record| record.provenance.depth);
    super::super::audit::record_decision(
        holder,
        resource,
        Rights::INSPECT,
        handle,
        depth,
        result.map(|_| ()),
    );
    result.map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clean_slate_capability::syscall_abi::SYSCALL_ESTALE;
    use clean_slate_capability::AuditOutcome;

    const SERVICE: u64 = 71;
    const RESTARTED: u64 = 72;
    const CLIENT: u64 = 73;

    /// A syscall 8 frame of sub-operation `subop`, as a process that is none would make it.
    fn frame(subop: u64, rsi: u64, rdx: u64, r9: u64) -> SyscallContext {
        SyscallContext {
            rax: SYSCALL_NR_CAP_OBJECT,
            rdx,
            rbx: 0,
            rbp: 0,
            rsi,
            rdi: subop,
            r8: 0,
            r9,
            r10: 0,
            r12: 0,
            r13: 0,
            r14: 0,
            r15: 0,
            user_rip: 0x40_1002,
            user_rflags: 0x202,
            user_rsp: 0x7fff_0000,
        }
    }

    fn role(holder: u64) -> u64 {
        crate::capability::grant_root(
            HolderId(holder),
            ResourceRef::object(OBJECT_SERVICE_ROLE_ID),
            Rights::INSPECT,
        )
        .expect("grant")
        .encode()
    }

    /// How many refusals of `holder`'s the audit log holds that `matches`, a record the ring
    /// summarised counting for the refusals it stands for (#504).
    fn refusals(holder: u64, matches: impl Fn(&AuditEvent) -> bool) -> u64 {
        crate::capability::audit::with_audit_log(|log| {
            let newest = log.newest_sequence().unwrap_or(0);
            (1..=newest)
                .filter_map(|seq| log.get(seq))
                .filter(|event| {
                    event.kind == AuditKind::Authorize
                        && event.actor == HolderId(holder)
                        && !event.is_allowed()
                        && matches(event)
                })
                .map(|event| {
                    if event.is_summary() {
                        u64::from(event.count)
                    } else {
                        1
                    }
                })
                .sum()
        })
    }

    /// `holder`'s refused reports past the role check.
    fn refused_reports(holder: u64) -> u64 {
        refusals(holder, |event| {
            event.resource_id == OBJECT_SERVICE_ROLE_ID
                && event.outcome == AuditOutcome::refused(PolicyRefusal::InvalidRequest)
        })
    }

    /// `holder`'s refused role uses, at the role check or past it.
    fn refused_uses(holder: u64) -> u64 {
        refusals(holder, |_| true)
    }

    fn allowed_role_uses(holder: u64) -> u64 {
        crate::capability::audit::with_audit_log(|log| {
            let newest = log.newest_sequence().unwrap_or(0);
            (1..=newest)
                .filter_map(|seq| log.get(seq))
                .filter(|event| {
                    event.actor == HolderId(holder)
                        && event.resource_id == OBJECT_SERVICE_ROLE_ID
                        && event.is_allowed()
                })
                .map(|event| u64::from(event.count.max(1)))
                .sum()
        })
    }

    /// #709: a fresh boot hands no epoch; the role's holder reports one once, and the boot
    /// keeps it: a second report (the same value or another, from the same instance or from a
    /// restarted one that was handed it), a zero value and a report from a holder without the
    /// role are refused, audited, and change nothing.
    #[test]
    fn the_boot_epoch_is_reported_once_by_the_role_holder() {
        assert_eq!(
            reported_storage_boot_epoch(),
            None,
            "absent on a fresh boot"
        );
        let service = role(SERVICE);
        let client_handle = crate::capability::grant_root(
            HolderId(CLIENT),
            ResourceRef::object(directory::HOME_DIRECTORY_ID),
            Rights::READ,
        )
        .unwrap()
        .encode();

        // A zero epoch: refused and audited, nothing kept.
        assert_eq!(
            report_boot_epoch(HolderId(SERVICE), service, 0),
            SYSCALL_EINVAL
        );
        assert_eq!(refused_reports(SERVICE), 1);
        assert_eq!(reported_storage_boot_epoch(), None);

        // Holders without the role, with their own handle, the service's or none: refused at
        // the role check, which is audited.
        for (at, handle) in [client_handle, service, 0].into_iter().enumerate() {
            let refused = report_boot_epoch(HolderId(CLIENT), handle, 9);
            assert!(
                clean_slate_native_abi::status::is_status(refused),
                "{refused:#x}"
            );
            assert_eq!(refused_uses(CLIENT), at as u64 + 1);
            assert_eq!(reported_storage_boot_epoch(), None);
        }

        // The first report from the role's holder is kept, its role use audited as allowed.
        let allowed = allowed_role_uses(SERVICE);
        assert_eq!(report_boot_epoch(HolderId(SERVICE), service, 5), 0);
        assert!(allowed_role_uses(SERVICE) > allowed);
        assert_eq!(reported_storage_boot_epoch(), Some(5));

        // Again, with the same value or another: refused and audited, the first kept.
        for (at, (epoch, status)) in [(5, STATUS_EEXIST), (6, STATUS_EEXIST), (0, SYSCALL_EINVAL)]
            .into_iter()
            .enumerate()
        {
            assert_eq!(report_boot_epoch(HolderId(SERVICE), service, epoch), status);
            assert_eq!(refused_reports(SERVICE), at as u64 + 2);
            assert_eq!(reported_storage_boot_epoch(), Some(5));
        }

        // The service restarts within the boot: its old role goes with it, and the new
        // instance holds the role and is handed the epoch. It cannot report another.
        crate::capability::revoke_for_resource(ResourceRef::object(OBJECT_SERVICE_ROLE_ID));
        // Its role was revoked with it: the handle is stale.
        assert_eq!(
            report_boot_epoch(HolderId(SERVICE), service, 7),
            SYSCALL_ESTALE
        );
        let restarted = role(RESTARTED);
        assert_eq!(
            reported_storage_boot_epoch(),
            Some(5),
            "handed to the next instance"
        );
        assert_eq!(
            report_boot_epoch(HolderId(RESTARTED), restarted, 7),
            STATUS_EEXIST
        );
        assert_eq!(refused_reports(RESTARTED), 1);
        assert_eq!(reported_storage_boot_epoch(), Some(5));
    }

    /// #709: if the boot's first instance dies before it reports, the next instance is handed
    /// "absent", and its report is the boot's.
    #[test]
    fn an_instance_that_died_before_reporting_leaves_the_epoch_absent() {
        let service = role(SERVICE);
        crate::capability::revoke_for_resource(ResourceRef::object(OBJECT_SERVICE_ROLE_ID));
        // Its role was revoked with it: the handle is stale.
        assert_eq!(
            report_boot_epoch(HolderId(SERVICE), service, 3),
            SYSCALL_ESTALE
        );
        assert_eq!(reported_storage_boot_epoch(), None);
        let restarted = role(RESTARTED);
        assert_eq!(report_boot_epoch(HolderId(RESTARTED), restarted, 4), 0);
        assert_eq!(reported_storage_boot_epoch(), Some(4));
    }

    /// #709: the sub-operation reaches its handler (a caller that is no process is refused
    /// there, not answered `ENOSYS`).
    #[test]
    fn the_report_subop_reaches_its_handler() {
        let mut frame = frame(OBJECT_SUBOP_REPORT_BOOT_EPOCH, 1, 5, 0);
        handle_syscall(&mut frame);
        assert_eq!(frame.rax, SYSCALL_EACCES);
        assert_eq!(reported_storage_boot_epoch(), None);
    }
}
