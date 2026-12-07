//! M6.7 bounded capability audit log + reader syscall (SYSCALL_NR_CAP_AUDIT_READ).

use core::fmt::{self, Write};

use crate::arch::x86_64::interrupt_context::SyscallContext;
use crate::diagnostics::log::kernel_log_fmt;
use crate::mm::user_access::copy_to_user;
use crate::mm::user_mapping::validate_user_writable_pointer_range;
use crate::sync::global_cell::GlobalCell;
use clean_slate_capability::syscall_abi::SYSCALL_NR_CAP_AUDIT_READ;
use clean_slate_capability::{
    event_for, format_audit_line, AuditEvent, AuditKind, BoundedAuditLog, CapabilityError,
    CapabilityHandle, Charge, HolderId, Recorded, ResourceClass, ResourceRef, Rights,
    AUDIT_EVENT_SIZE_BYTES, AUDIT_FLAG_LAUNCH,
};

use super::{authorize_current, grant_root};

/// Records the ring holds (#504): enough for everything the default boot records before the
/// audit service's first read (about 90 on the default image; 64 lost the earliest), with room
/// for a desktop boot's rows and for several holders at their budget at once.
pub(crate) const AUDIT_RING_CAPACITY: usize = 256;
const MAX_AUDIT_READ_EVENTS: usize = 8;

static AUDIT_LOG: GlobalCell<BoundedAuditLog<AUDIT_RING_CAPACITY>> =
    GlobalCell::new(BoundedAuditLog::new());
static AUDIT_SERIAL_ECHO: GlobalCell<bool> = GlobalCell::new(false);

pub(crate) const AUDIT_RESOURCE: ResourceRef = ResourceRef {
    class: ResourceClass::Audit,
    id: 0,
    instance_generation: 0,
};

struct AuditLineBuf {
    bytes: [u8; 256],
    len: usize,
}

impl Write for AuditLineBuf {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let chunk = s.as_bytes();
        if self.len + chunk.len() > self.bytes.len() {
            return Err(fmt::Error);
        }
        self.bytes[self.len..self.len + chunk.len()].copy_from_slice(chunk);
        self.len += chunk.len();
        Ok(())
    }
}

/// Returns the global audit log for call sites that hold the reference across other calls.
///
/// # Safety
/// The caller must ensure no other live reference to the audit log exists for the
/// lifetime of the returned borrow.
pub(crate) unsafe fn audit_log_mut() -> &'static mut BoundedAuditLog<AUDIT_RING_CAPACITY> {
    unsafe { &mut *AUDIT_LOG.get() }
}

#[cfg_attr(not(feature = "m6-audit-self-test"), allow(dead_code))] // The audit service's ready report, the system-test hooks and M6 self-tests; builds without services never call it.
pub(crate) fn with_audit_log<R>(f: impl FnOnce(&BoundedAuditLog<AUDIT_RING_CAPACITY>) -> R) -> R {
    f(unsafe { &*AUDIT_LOG.get() })
}

#[cfg_attr(not(feature = "m6-audit-self-test"), allow(dead_code))] // Launch-policy API; exercised by M6 self-tests and the M6.8 integration path.
pub(crate) fn set_audit_serial_echo(enabled: bool) {
    unsafe {
        *AUDIT_SERIAL_ECHO.get() = enabled;
    }
}

/// Monotonic time for a record; 0 before the TSC is calibrated.
fn audit_timestamp_ns() -> u64 {
    crate::time::tsc_hz().map_or(0, |_| crate::time::monotonic_ns())
}

/// Marks a budget principal that is an app row, not a holder (pids stay far below it).
const ROW_PRINCIPAL: u64 = 1 << 63;

/// Row instances by row: `(pid, row)`, one per row, replaced when the row restarts and freed
/// when the registry releases the instance.
const ROW_INSTANCES: usize = 32;
// Every row the controller can hold, and every process the registry can hold, has a slot, so
// the instance table is never full (#504).
const _: () = assert!(crate::limits::SERVICE_REGISTRY_CAPACITY <= ROW_INSTANCES);
const _: () = assert!(crate::limits::PROCESS_REGISTRY_CAPACITY <= ROW_INSTANCES);
/// Processes forked from a row's process tree: `(pid, row)`. One slot per process the registry
/// can hold, and a slot is held from the fork until the registry releases the process
/// ([`forget_member`]), so every live fork has one and none is ever pushed out (#504 M-1).
const ROW_FORKS: usize = crate::limits::PROCESS_REGISTRY_CAPACITY;

/// Who belongs to which row, for the ring budget (#504). Kept here, apart from the service
/// controller and the process registry, and filled by the paths that launch an instance or
/// fork a process: [`audit_charge`] runs inside those paths (a launch records its grants while
/// the controller is borrowed), so it must not borrow either of them again (#504 L-1).
/// Reached only through [`with_row_members`]; pid 0 marks a free slot.
struct RowMembers {
    instances: [(u64, u64); ROW_INSTANCES],
    forks: [(u64, u64); ROW_FORKS],
}

impl RowMembers {
    const fn new() -> Self {
        Self {
            instances: [(0, 0); ROW_INSTANCES],
            forks: [(0, 0); ROW_FORKS],
        }
    }

    /// `pid` is `row`'s instance. Fails, changing nothing, only when every slot is held, which
    /// the assertions on [`ROW_INSTANCES`] rule out.
    fn add_instance(&mut self, pid: u64, row: u64) -> Result<(), ()> {
        let slot = self
            .instances
            .iter()
            .position(|(_, known)| *known == row)
            .or_else(|| self.instances.iter().position(|(known, _)| *known == 0))
            .ok_or(())?;
        self.instances[slot] = (pid, row);
        Ok(())
    }

    /// `child` counts against `row` as a descendant. Fails only when every slot is held.
    fn add_fork(&mut self, child: u64, row: u64) -> Result<(), ()> {
        let slot = self
            .forks
            .iter()
            .position(|(known, _)| *known == child)
            .or_else(|| self.forks.iter().position(|(known, _)| *known == 0))
            .ok_or(())?;
        self.forks[slot] = (child, row);
        Ok(())
    }

    /// The row `pid` is an instance or a fork of, and whether it is a descendant.
    fn row_of(&self, pid: u64) -> Option<(u64, bool)> {
        if pid == 0 {
            return None;
        }
        if let Some((_, row)) = self.instances.iter().find(|(known, _)| *known == pid) {
            return Some((*row, false));
        }
        self.forks
            .iter()
            .find(|(known, _)| *known == pid)
            .map(|(_, row)| (*row, true))
    }

    fn forget(&mut self, pid: u64) {
        for entry in self.instances.iter_mut().chain(self.forks.iter_mut()) {
            if entry.0 == pid {
                *entry = (0, 0);
            }
        }
    }
}

static ROW_MEMBERS: GlobalCell<RowMembers> = GlobalCell::new(RowMembers::new());

/// Runs `f` on the row table with interrupts off (#504 L-4). `f` must not reach this table
/// again (nothing in [`RowMembers`] does).
fn with_row_members<R>(f: impl FnOnce(&mut RowMembers) -> R) -> R {
    crate::arch::x86_64::cpu::without_interrupts(|| f(unsafe { &mut *ROW_MEMBERS.get() }))
}

/// The controller launched `pid` as the instance of manifest row `row` (#504): its records
/// count against the row's budget, as its instance's.
#[cfg_attr(not(clean_slate_system_init), allow(dead_code))]
pub(crate) fn register_row_instance(pid: u64, row: u64) {
    if with_row_members(|members| members.add_instance(pid, row)).is_err() {
        // Never overwrite another row's instance: this one counts against its own budget.
        kernel_log_fmt(format_args!(
            "[AUD ] FAIL row table full: pid={pid} row={row:#x} charged to itself\n"
        ));
    }
}

/// A Linux `fork` of `parent` made `child` (#504): when the parent belongs to a row, the child
/// counts against that row's budget as a descendant until the registry releases it. `Err`
/// when the table has no free slot, which the fork turns into `EAGAIN`: with a slot per
/// registry slot that happens only if a released process was never forgotten.
#[cfg_attr(not(clean_slate_linux_proc), allow(dead_code))]
pub(crate) fn register_fork(parent: u64, child: u64) -> Result<(), ()> {
    match row_of(parent) {
        Some((row, _)) => with_row_members(|members| members.add_fork(child, row)),
        None => Ok(()),
    }
}

/// The process registry released `pid` (#504 M-1): it is no member of any row now. Called
/// after its teardown, so the records its teardown wrote still counted against its row. A
/// record written about `pid` after this (a late paste or access report naming a client that
/// has closed) is charged to `pid` itself, under its own budget, not its row's.
pub(crate) fn forget_member(pid: u64) {
    #[cfg(test)]
    crate::sync::held::run_probe();
    with_row_members(|members| members.forget(pid));
}

/// The process registry was emptied (a self-test or boot reset, which also restarts pid and
/// generation numbering): no process is a member of any row (#504).
pub(crate) fn forget_all_members() {
    #[cfg(test)]
    crate::sync::held::run_probe();
    with_row_members(|members| *members = RowMembers::new());
}

/// The row `pid` belongs to, and whether it is a descendant of the row's instance.
fn row_of(pid: u64) -> Option<(u64, bool)> {
    #[cfg(clean_slate_native_spawn)]
    if let Some(app) = crate::service::native_spawn::child_app(pid) {
        return Some((clean_slate_native_abi::spawn::app_row(app), true));
    }
    with_row_members(|members| members.row_of(pid))
}

/// The ring budget a record counts against (#504): one per app row, shared by the row's
/// instance and every process it spawned or forked, the latter marked as descendants (H-2);
/// the holder itself for a process of no row; the kernel's for the kernel's own records and
/// for a program's launch and end records, which the program must not be able to push out.
/// A launch or end record also names the row of the program it is about, from the app word it
/// carries in `handle`, so a row's spawn churn pays with its own ended programs' records (#523).
fn audit_charge(event: &AuditEvent) -> Charge {
    let holder = event.charged_holder();
    if event.flags & AUDIT_FLAG_LAUNCH != 0 {
        return Charge::launch(clean_slate_native_abi::spawn::app_row(event.handle));
    }
    if holder == HolderId::KERNEL {
        return Charge::holder(HolderId::KERNEL);
    }
    match row_of(holder.0) {
        Some((row, descendant)) if row != 0 && row <= u64::from(u32::MAX) => Charge {
            principal: ROW_PRINCIPAL | row,
            descendant,
            row: 0,
        },
        _ => Charge::holder(holder),
    }
}

/// Records one security decision after it has been made (never affects the outcome).
/// Every path that grants, derives, revokes, inherits or checks authority calls this
/// (or [`record_decision`]); `audit_coverage` tests hold that.
pub(crate) fn record(event: AuditEvent) {
    record_kept(event);
}

/// [`record`], saying whether the ring kept the event (stored, or merged into a record it
/// holds): `false` when the ring could not keep it (#623: a report that must not be lost
/// silently is then refused, so its sender keeps it).
pub(crate) fn record_kept(mut event: AuditEvent) -> bool {
    event.timestamp_ns = audit_timestamp_ns();
    // #478: a record charged to a spawned program names the program, from the kernel's spawn
    // record alone. Only a program's own launch or end record, which the kernel writes with
    // the program it names, keeps its number once the child is gone from the table.
    #[cfg(clean_slate_native_spawn)]
    {
        let running = crate::service::native_spawn::child_program(event.charged_holder().0);
        if running != 0 || event.flags & AUDIT_FLAG_LAUNCH == 0 {
            event.program = running;
        }
    }
    let principal = audit_charge(&event);
    let class = event.class;
    let log = unsafe { audit_log_mut() };
    let sequence = match log.record_event_as(event, principal) {
        Recorded::Stored(sequence) | Recorded::Merged(sequence) => sequence,
        // Not kept: a descendant past its share (#504 H-2); its loss is reported in-band.
        Recorded::Lost(_) => return false,
    };
    let echo = unsafe { *AUDIT_SERIAL_ECHO.get() };
    // Serial `[AUD ]` lines are for attribution proof (M6.7/M6.8 gates), not every
    // capability check — object-service polls would otherwise flood the log. A merged
    // use re-echoes the record it joined, with its new `count`.
    if echo && class == ResourceClass::Audit {
        let stored = log
            .get(sequence)
            .expect("audit record should exist after insert");
        let mut line = AuditLineBuf {
            bytes: [0; 256],
            len: 0,
        };
        if format_audit_line(&stored, &mut line).is_ok() {
            let text = core::str::from_utf8(&line.bytes[..line.len]).unwrap_or("?");
            kernel_log_fmt(format_args!("{}\n", text));
        }
    }
    true
}

/// Records an [`AuditKind::Authorize`] decision.
pub(crate) fn record_decision(
    actor: HolderId,
    resource: ResourceRef,
    requested: Rights,
    handle: CapabilityHandle,
    depth: u8,
    result: Result<(), CapabilityError>,
) {
    record(event_for(
        0, actor, resource, requested, handle, depth, result,
    ));
}

/// Records `count` capabilities of `subject` revoked by the kernel (teardown, instance gone).
pub(crate) fn record_kernel_revoke(subject: HolderId, resource: ResourceRef, count: usize) {
    record(
        AuditEvent::new(
            AuditKind::Revoke,
            HolderId::KERNEL,
            resource,
            Rights::empty(),
        )
        .with_subject(subject)
        .with_count(count),
    );
}
/// Readers cannot make more readers: the log-read merge rule in `BoundedAuditLog` assumes one.
const _: () = assert!(!Rights::AUDIT_READ.contains(Rights::DELEGATE));

#[cfg_attr(not(feature = "m6-audit-self-test"), allow(dead_code))] // The audit service row's `AuditReader` grant and M6 self-tests; builds without services never call it.
pub(crate) fn grant_audit_reader(holder: HolderId) -> Result<CapabilityHandle, CapabilityError> {
    grant_root(holder, AUDIT_RESOURCE, Rights::AUDIT_READ)
}

pub(crate) fn handle_syscall(frame: &mut SyscallContext) {
    let _ = SYSCALL_NR_CAP_AUDIT_READ;
    let since = frame.rsi;
    let max_events = usize::try_from(frame.r10)
        .map(|count| count.min(MAX_AUDIT_READ_EVENTS))
        .unwrap_or(0);
    if max_events == 0 {
        frame.rax = CapabilityError::InvalidHandle.syscall_status();
        return;
    }
    let byte_len = max_events * AUDIT_EVENT_SIZE_BYTES;
    if validate_user_writable_pointer_range(frame.rdx, byte_len as u64).is_err() {
        frame.rax = CapabilityError::InvalidHandle.syscall_status();
        return;
    }

    if let Err(error) = authorize_current(frame.rdi, AUDIT_RESOURCE, Rights::AUDIT_READ) {
        frame.rax = error.syscall_status();
        return;
    }

    let log = unsafe { audit_log_mut() };
    let mut scratch = [AuditEvent::EMPTY; MAX_AUDIT_READ_EVENTS];
    // Gaps in what the reader asked for come back as `AuditKind::Lost` records.
    let (count, next_since) = log.read_from(since, &mut scratch[..max_events]);
    if count > 0 {
        // SAFETY: `AuditEvent` is `repr(C)` with its padding spelled out as zeroed fields, so all
        // `count * AUDIT_EVENT_SIZE_BYTES` bytes of the kernel scratch are initialised.
        let bytes = unsafe {
            core::slice::from_raw_parts(
                scratch.as_ptr().cast::<u8>(),
                count * AUDIT_EVENT_SIZE_BYTES,
            )
        };
        if copy_to_user(frame.rdx, bytes).is_err() {
            frame.rax = CapabilityError::InvalidHandle.syscall_status();
            return;
        }
        // Later uses must not change what this reader was given, except that its own repeated
        // reads keep counting in its read record.
        log.mark_read(next_since - 1);
    }
    frame.rax = count as u64;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::capability::lifecycle_capabilities_mut;
    use clean_slate_capability::AUDIT_HOLDER_BUDGET;

    fn newest() -> AuditEvent {
        with_audit_log(|log| {
            log.get(log.newest_sequence().expect("a record"))
                .expect("newest record")
        })
    }

    fn next_sequence() -> u64 {
        with_audit_log(|log| log.next_sequence())
    }

    #[test]
    fn a_root_grant_records_the_kernel_granting_to_the_holder() {
        let holder = HolderId(41);
        let handle = grant_root(holder, AUDIT_RESOURCE, Rights::AUDIT_READ).expect("grant");

        let event = newest();
        assert_eq!(event.kind, AuditKind::Grant);
        assert_eq!(event.actor, HolderId::KERNEL);
        assert_eq!(event.subject, holder);
        assert_eq!(event.handle, handle.encode());
        assert!(event.is_allowed());
    }

    /// The log-read merge rule assumes one reader; a delegable grant would let its holder make
    /// another.
    #[test]
    fn the_audit_reader_grant_cannot_be_delegated() {
        let holder = HolderId(49);
        let handle = grant_audit_reader(holder).expect("grant");
        let record =
            super::super::with_capability_space(|table| table.record(handle)).expect("record");
        assert_eq!(record.rights, Rights::AUDIT_READ);
        assert!(!record.rights.contains(Rights::DELEGATE));
    }

    #[test]
    fn teardown_records_how_many_capabilities_the_holder_lost() {
        let holder = HolderId(42);
        grant_root(holder, AUDIT_RESOURCE, Rights::AUDIT_READ).expect("first grant");
        grant_root(holder, AUDIT_RESOURCE, Rights::AUDIT_READ).expect("second grant");

        assert_eq!(super::super::revoke_for_holder(holder), 2);
        let event = newest();
        assert_eq!(event.kind, AuditKind::Revoke);
        assert_eq!(event.actor, HolderId::KERNEL);
        assert_eq!(event.subject, holder);
        assert_eq!(event.count, 2);
    }

    #[test]
    fn teardown_of_a_holder_with_nothing_records_nothing() {
        let before = next_sequence();
        assert_eq!(super::super::revoke_for_holder(HolderId(43)), 0);
        assert_eq!(next_sequence(), before);
    }

    #[test]
    fn a_kernel_rights_check_records_its_refusal() {
        let holder = HolderId(44);
        assert!(!super::super::holder_has_resource_rights(
            holder,
            AUDIT_RESOURCE,
            Rights::AUDIT_READ
        ));
        let event = newest();
        assert_eq!(event.kind, AuditKind::Authorize);
        assert_eq!(event.actor, holder);
        assert!(!event.is_allowed());
    }

    #[test]
    fn lifecycle_table_grants_and_refusals_are_recorded() {
        let tables = unsafe { lifecycle_capabilities_mut() };
        tables.clear();
        let handle = tables
            .block_device
            .grant_block_device_capability(45, 1)
            .expect("grant block device");
        let grant = newest();
        assert_eq!(grant.kind, AuditKind::Grant);
        assert_eq!(grant.subject, HolderId(45));
        assert!(grant.is_allowed());

        assert!(tables
            .block_device
            .authorize_block_device_access(46, handle, 1)
            .is_err());
        let refusal = newest();
        assert_eq!(refusal.kind, AuditKind::Authorize);
        assert_eq!(refusal.actor, HolderId(46));
        assert!(!refusal.is_allowed());
    }

    #[test]
    fn repeated_allowed_decisions_are_one_record_with_a_count() {
        let holder = HolderId(48);
        let handle = grant_root(holder, AUDIT_RESOURCE, Rights::AUDIT_READ).expect("grant");
        let first = next_sequence();
        for _ in 0..3 {
            record_decision(
                holder,
                AUDIT_RESOURCE,
                Rights::AUDIT_READ,
                handle,
                0,
                Ok(()),
            );
        }
        assert_eq!(next_sequence(), first + 1);
        let merged = with_audit_log(|log| log.get(first)).expect("merged record");
        assert_eq!((merged.actor, merged.count), (holder, 3));
    }

    /// #504 M-1: a long-lived fork keeps its row however many other forks come and go, and
    /// its own forks count against the row too; a full table is refused, not overwritten.
    #[test]
    fn a_long_lived_fork_stays_in_its_row_through_fork_churn() {
        const ROW: u64 = 0x5400;
        let (instance, kept, grandchild) = (9_000, 9_001, 9_002);
        register_row_instance(instance, ROW);
        register_fork(instance, kept).unwrap();
        for cycle in 0..(4 * ROW_FORKS as u64 + 64) {
            let child = 10_000 + cycle;
            register_fork(instance, child).unwrap();
            forget_member(child);
        }
        assert_eq!(row_of(kept), Some((ROW, true)));
        register_fork(kept, grandchild).unwrap();
        assert_eq!(row_of(grandchild), Some((ROW, true)));
        let refused = AuditEvent::new(
            AuditKind::Authorize,
            HolderId(kept),
            ResourceRef::object(1),
            Rights::READ,
        );
        assert_eq!(
            audit_charge(&refused),
            Charge {
                principal: ROW_PRINCIPAL | ROW,
                descendant: true,
                row: 0,
            }
        );
        for pid in [grandchild, kept, instance] {
            forget_member(pid);
        }
        assert_eq!(row_of(kept), None);

        let mut members = RowMembers::new();
        for pid in 1..=ROW_FORKS as u64 {
            members.add_fork(pid, ROW).unwrap();
        }
        assert_eq!(members.add_fork(99, ROW), Err(()));
        assert_eq!(members.row_of(1), Some((ROW, true)), "never overwritten");
        members.forget(1);
        members.add_fork(99, ROW).unwrap();
        assert_eq!(members.row_of(99), Some((ROW, true)));
    }

    /// #504: a holder repeating one refusal faster than any reader drains holds one record
    /// that counts them, and takes one sequence.
    #[test]
    fn a_flooding_holder_is_one_summarised_record_and_loses_nothing() {
        let first = next_sequence();
        let total = AUDIT_RING_CAPACITY as u64 + 37;
        for _ in 0..total {
            record_decision(
                HolderId(47),
                AUDIT_RESOURCE,
                Rights::AUDIT_READ,
                CapabilityHandle::INVALID,
                0,
                Err(CapabilityError::InvalidHandle),
            );
        }

        assert_eq!(next_sequence(), first + 1);
        let mut out = [AuditEvent::EMPTY; 2];
        let (count, _) = with_audit_log(|log| log.read_from(first, &mut out));
        assert_eq!(count, 1);
        assert_eq!(out[0].kind, AuditKind::Authorize);
        assert_eq!((out[0].sequence, u64::from(out[0].count)), (first, total));
        // An invalid handle named nothing: the run keeps its handle range.
        assert_eq!(
            out[0].flags,
            clean_slate_capability::AUDIT_FLAG_REPEATS
                | clean_slate_capability::AUDIT_FLAG_HANDLE_RANGE
        );
        assert_eq!(with_audit_log(|log| log.held_by(HolderId(47))), 1);
    }

    /// #478 M4: a program's launch record counts against the kernel's budget, so the program's
    /// own flood (records no rule can merge) pushes out its own records, never its launch.
    #[test]
    fn a_programs_flood_cannot_push_out_its_launch_record() {
        let child = HolderId(61);
        let mut launch = AuditEvent::new(
            AuditKind::Grant,
            HolderId::KERNEL,
            ResourceRef::process(child.0, 0),
            Rights::empty(),
        )
        .with_subject(child);
        launch.flags = AUDIT_FLAG_LAUNCH;
        record(launch);
        let launched = next_sequence() - 1;
        for id in 0..(3 * AUDIT_HOLDER_BUDGET as u64) {
            record(
                AuditEvent::new(
                    AuditKind::Grant,
                    HolderId::KERNEL,
                    ResourceRef::object(id),
                    Rights::READ,
                )
                .with_subject(child),
            );
        }
        let kept = with_audit_log(|log| log.get(launched)).expect("the launch record is kept");
        assert_eq!(kept.flags, AUDIT_FLAG_LAUNCH);
        assert_eq!(
            with_audit_log(|log| log.held_by_principal(child.0, false)),
            AUDIT_HOLDER_BUDGET
        );
    }

    /// #504: a holder refusing more kinds of operation than its budget, between two reads,
    /// cannot push out another holder's records, and every refusal it made is counted.
    #[test]
    fn a_holder_refused_many_ways_keeps_its_budget_and_another_holders_records() {
        let other = HolderId(50);
        let witness = next_sequence();
        record_decision(
            other,
            AUDIT_RESOURCE,
            Rights::AUDIT_READ,
            CapabilityHandle::INVALID,
            0,
            Err(CapabilityError::InvalidHandle),
        );
        let first = next_sequence();
        let walker = HolderId(51);
        let classes: Vec<ResourceClass> =
            (0..=u8::MAX).filter_map(ResourceClass::from_u8).collect();
        let errors = [
            CapabilityError::InvalidHandle,
            CapabilityError::StaleHandle,
            CapabilityError::WrongResource,
            CapabilityError::MissingRight,
            CapabilityError::Revoked,
            CapabilityError::UnauthorizedHolder,
        ];
        // More kinds of refusal than the budget holds, so the walk also folds.
        assert!(classes.len() * errors.len() > AUDIT_HOLDER_BUDGET);
        let mut refused = 0u64;
        for &class in &classes {
            for error in errors {
                for id in 0..10 {
                    let resource = ResourceRef {
                        class,
                        id,
                        instance_generation: 0,
                    };
                    record_decision(
                        walker,
                        resource,
                        Rights::READ,
                        CapabilityHandle::INVALID,
                        0,
                        Err(error),
                    );
                    refused += 1;
                }
            }
        }
        let next = next_sequence();
        let witnessed = with_audit_log(|log| log.get(witness)).expect("the other holder's record");
        assert_eq!(witnessed.actor, other);
        assert!(with_audit_log(|log| log.held_by(walker)) <= AUDIT_HOLDER_BUDGET);
        let mut out = [AuditEvent::EMPTY; AUDIT_RING_CAPACITY];
        let (count, through) = with_audit_log(|log| log.read_from(first, &mut out));
        assert_eq!(through, next);
        let records = &out[..count];
        // Every refusal is in a kept record's count, or in a record whose loss is reported,
        // named as the walker's: none is anyone else's.
        let mut accounted = 0u64;
        for event in records {
            if event.kind == AuditKind::Lost {
                assert_eq!(event.lost_holder(), Some(walker));
            } else {
                assert_eq!(event.actor, walker);
            }
        }
        let kept: u64 = records
            .iter()
            .filter(|event| event.kind != AuditKind::Lost)
            .map(|event| u64::from(event.count.max(1)))
            .sum();
        accounted += kept;
        assert!(accounted <= refused);
        let lost_records: u64 = records
            .iter()
            .filter(|event| event.kind == AuditKind::Lost)
            .map(|event| event.resource_id)
            .sum();
        let kept_records = records.iter().filter(|e| e.kind != AuditKind::Lost).count() as u64;
        assert_eq!(
            kept_records + lost_records,
            next - first,
            "sequences all accounted"
        );
    }
}
