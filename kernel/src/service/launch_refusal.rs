//! #582: launch refusals reach the audit chain.
//!
//! Init refuses some launcher `START`s and `START_WITH`s (#459): any while a system stop is
//! under way (#373), and one of a row that is not listed (#480) from anyone but the serial
//! shell's live instance. Init holds no capability that reaches the audit ring, so each such
//! refusal is recorded by the kernel, as below; so (#600) is a request a narrow launcher
//! connection may not make.
//!
//! **Not listed (#596): at receive.** When init receives a launcher request ([`received`]), the
//! kernel looks at it itself ([`judge`]): it finds the row the request names in this boot's
//! manifest (`row_named`, which looks at every row the same way whatever the name) and whether
//! the requester is the live instance of [`UNLISTED_STARTER`] at that moment. It stamps the
//! latter on the record init gets (`LAUNCHER_FROM_UNLISTED_STARTER` in its `reason`), and when
//! `refused_not_listed` holds it writes the refusal record before the receive returns. Init
//! answers from the stamp by the same rule on the same manifest (`manifest_for` of the one boot
//! word both are given), so the record is written exactly when the request names an unlisted
//! row from anyone but the starter, and init never starts the row then. For a `START` init
//! refuses it for that reason; a `START_WITH` init refuses before that rule is reached, for
//! want of the open-with grant or (#600) because the row takes no hand-over, answered as every
//! such name is. Init's work is the same for an unlisted row as for a name no row has, down
//! to the instruction: one look for the name over every slot and byte, the same exit, the
//! same line and answer, no report. The kernel's work at receive is the same lookups for every
//! request; what differs is its one append of the record to the in-memory audit ring, before
//! the receive returns. A request the kernel judged and recorded but that init then does not
//! answer (its client slots all taken, so it disconnects the client, or the copy of the record
//! out to init fails) still leaves its record.
//!
//! **No start right (#600): at receive.** A connection whose capability lacks `LAUNCH_START`
//! (the file picker's, `Grant::LauncherStartWith`) may send `START_WITH` and nothing that lists
//! or plainly starts a row. [`judge`] records a `LIST` or `START` on it as a refused use of the
//! launcher capability for want of `LAUNCH_START` (`MissingRight`, resource the launcher port,
//! charged to the requester, summarised like any refusal), before it looks at the name; init
//! answers it refused by the same predicate on the same kernel-stamped rights
//! (`LauncherRequest::refused_without_start_right`), so the two cannot disagree either.
//!
//! **System stopping: init's report.** Init reports that refusal after it has posted the
//! client's answer (`PORT_OP_REPORT_LAUNCH_REFUSAL`, syscall 17), and the kernel decides what
//! the record says, in this order ([`run`]):
//!
//! 1. **Authorisation**, before any argument is looked at: the reporter is the registered,
//!    live server of the `Launcher` port (the kernel registers it for init alone), checked as
//!    for every serve operation, `LAUNCH_SERVE` right included. Anyone else is refused with
//!    `EACCES` and audited the same way whatever the arguments.
//! 2. **Arguments**: a known [`LaunchRefusal`], a nonzero sequence, `r8` and `r9` zero; else
//!    `EINVAL`.
//! 3. **The request in service**: the kernel keeps the last record init received from the
//!    launcher port ([`received`]); posting the answer does not change it, only init's next
//!    receive does. The report must name that record's `kernel_seq`, and it must be a request;
//!    the kernel then forgets it, so each request is reported at most once and init cannot
//!    report one it never received or one it received before another. Else `EINVAL`.
//! 4. **The request itself**, from the kernel's own copy of its frame and its own facts
//!    ([`Facts`]): a `START` or `START_WITH` of a row of this boot's manifest that has a
//!    launch name, so the record names the row the client asked for, not one init picks. The
//!    reason must be `SystemStopping`, and init must have begun a system stop, which the kernel
//!    knows from init's first `Stop`. A stop that finds no running row sends no `Stop`, so its
//!    refusals are `EINVAL` and init logs them as not audited. A `NotListed` report is
//!    `EINVAL`: the kernel recorded that refusal at receive. Else `EINVAL`.
//!
//! Either record is an [`AuditKind::Authorize`] refusal of class `Launcher` charged to the
//! requester the request's envelope names, whether or not it is still running, so a client
//! that sends a `START` and exits at once is still recorded. Pids are never reused
//! (`crate::process::id_allocator`), so the pid names that client and no other. The record's
//! `resource_id` is the row's service id, `requested` `LAUNCH_CONNECT`, outcome
//! [`PolicyRefusal::SystemStopping`] or [`PolicyRefusal::NotListed`]. It is an ordinary
//! record, in the requester's own ordinary budget: its row's while it is a member of one, its
//! own once the registry has released it (`crate::capability::audit::forget_member`). No new
//! budget. The ring summarises repeated refusals ([`clean_slate_capability::BoundedAuditLog`],
//! #504): a client asking again and again for the same row for the same reason holds one
//! unread record whose count grows, and past its budget it pushes out only its own records.
//! The client's answer is init's and does not change; a client cannot read the audit ring.
//!
//! A report the kernel accepts writes only its record: a serve check that passes records
//! nothing (`record_port_decision` records an allowed serve decision only where asked to).

use clean_slate_capability::{
    AuditEvent, AuditKind, CapabilityError, CapabilityTable, HolderId, PolicyRefusal,
    ResourceClass, ResourceRef, Rights,
};
use clean_slate_native_abi::launcher::{
    LaunchRefusal, LauncherRequest, LAUNCHER_FROM_UNLISTED_STARTER,
};
use clean_slate_native_abi::port::PORT_FRAME_BYTES;
use clean_slate_native_abi::{PortRecvRecord, RecvKind};
use clean_slate_port::{Caller, PortCore, PortError};
use clean_slate_service_fixtures::manifest::{
    refused_not_listed, row_named, ServiceSpec, UNLISTED_STARTER,
};

use crate::arch::x86_64::interrupt_context::SyscallContext;
use crate::sync::global_cell::GlobalCell;

/// The launcher request init received last, as the kernel delivered it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct InService {
    seq: u64,
    pid: u64,
    frame: [u8; PORT_FRAME_BYTES],
}

/// The launcher port's request in service: the last record its server received, while it is
/// a request not yet reported. One slot: init answers each record before it takes the next.
static IN_SERVICE: GlobalCell<Option<InService>> = GlobalCell::new(None);

/// A server's receive on a port of `class` (`None` when the handle names nothing) returned
/// `record`. A record received from the launcher port replaces the request in service: a
/// request becomes it, a client notice leaves none. A receive on any other port leaves it as
/// it was, and so does one that returned nothing (`WouldBlock`, a refusal), which never calls
/// this. Called with interrupts disabled, from the receive itself.
pub(crate) fn received(class: Option<ResourceClass>, record: &PortRecvRecord) {
    observe(unsafe { &mut *IN_SERVICE.get() }, class, record);
}

fn observe(slot: &mut Option<InService>, class: Option<ResourceClass>, record: &PortRecvRecord) {
    if class == Some(ResourceClass::Launcher) {
        note(slot, record);
    }
}

fn note(slot: &mut Option<InService>, record: &PortRecvRecord) {
    *slot = (record.kind == RecvKind::Request).then_some(InService {
        seq: record.envelope.kernel_seq,
        pid: record.envelope.pid,
        frame: record.frame,
    });
}

/// A report whose own fields are well formed: `rdx` the request's sequence, `r10` the reason,
/// `r8` and `r9` zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Report {
    seq: u64,
    reason: LaunchRefusal,
}

impl Report {
    pub(crate) fn decode(seq: u64, reason: u64, r8: u64, r9: u64) -> Result<Self, PortError> {
        let reason = LaunchRefusal::from_u64(reason).ok_or(PortError::Invalid)?;
        if seq == 0 || r8 != 0 || r9 != 0 {
            return Err(PortError::Invalid);
        }
        Ok(Self { seq, reason })
    }
}

/// What the kernel knows that a request is judged by and a report must agree with.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Facts {
    /// This boot's manifest.
    pub(crate) manifest: &'static [ServiceSpec],
    /// The pid of [`UNLISTED_STARTER`]'s live instance ([`judge`] only).
    pub(crate) starter: Option<u64>,
    /// Whether init has begun a system stop.
    pub(crate) system_stopping: bool,
}

/// Step 1: whether `caller`, presenting `serve`, is the registered server of the live
/// `Launcher` port. A refusal is `Denied` (or the serve check's own error).
pub(crate) fn authorize<const P: usize, const C: usize, B: Copy + PartialEq, const N: usize>(
    core: &PortCore<P, C, B>,
    table: &CapabilityTable<N>,
    caller: Caller,
    serve: u64,
) -> Result<(), PortError> {
    let (resource, []) = core.serves_clients(table, caller, serve, [])?;
    if resource.class != ResourceClass::Launcher {
        return Err(PortError::Denied);
    }
    Ok(())
}

/// Step 3: takes the request in service when `report` names it. Taken either way once named,
/// so it is never reported twice.
fn take(slot: &mut Option<InService>, report: &Report) -> Result<InService, PortError> {
    match *slot {
        Some(request) if request.seq == report.seq => {
            *slot = None;
            Ok(request)
        }
        _ => Err(PortError::Invalid),
    }
}

/// The name a `START` or `START_WITH` asks for. #459: `START_WITH` is a `START` with a file
/// attached; init refuses it for the same reasons, and the record is the same.
fn start_name(frame: &[u8; PORT_FRAME_BYTES]) -> Option<clean_slate_native_abi::launcher::AppName> {
    match LauncherRequest::decode(frame) {
        Ok(LauncherRequest::Start(name) | LauncherRequest::StartWith(name)) => Some(name),
        _ => None,
    }
}

/// The record of `pid`'s start of `row`, refused for `refusal`.
fn refusal_record(pid: u64, row: &ServiceSpec, refusal: PolicyRefusal) -> AuditEvent {
    let row_ref = ResourceRef {
        class: ResourceClass::Launcher,
        id: u64::from(row.id.0),
        instance_generation: 0,
    };
    AuditEvent::new(
        AuditKind::Authorize,
        HolderId(pid),
        row_ref,
        Rights::LAUNCH_CONNECT,
    )
    .refused(refusal)
}

/// Step 4: the record for `request`, refused for `reason`, from the kernel's `facts`. Only a
/// `SystemStopping` refusal is reported; the kernel records `NotListed` itself ([`judge`]).
fn record_for(
    request: &InService,
    reason: LaunchRefusal,
    facts: &Facts,
) -> Result<AuditEvent, PortError> {
    let name = start_name(&request.frame).ok_or(PortError::Invalid)?;
    let row = row_named(facts.manifest, name.as_bytes()).ok_or(PortError::Invalid)?;
    match reason {
        LaunchRefusal::SystemStopping if facts.system_stopping => Ok(refusal_record(
            request.pid,
            row,
            PolicyRefusal::SystemStopping,
        )),
        LaunchRefusal::SystemStopping | LaunchRefusal::NotListed => Err(PortError::Invalid),
    }
}

/// #596: what the kernel finds in a launcher request as init receives it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Receipt {
    /// The record's `reason`: [`LAUNCHER_FROM_UNLISTED_STARTER`] when the requester is the
    /// live instance of [`UNLISTED_STARTER`], else 0.
    pub(crate) stamp: u32,
    /// The refusal record to write, charged to the requester, when init refuses the request
    /// because the connection lacks `LAUNCH_START` (#600) or because the row is not listed.
    pub(crate) refusal: Option<AuditEvent>,
}

/// #600, #628: the record of `pid`'s launcher request on a connection without `right`: a
/// refused use of its launcher capability for want of that right.
fn missing_right_record(pid: u64, right: Rights) -> AuditEvent {
    AuditEvent::new(
        AuditKind::Authorize,
        HolderId(pid),
        ResourceRef::launcher_port(),
        right,
    )
    .with_result(Err(CapabilityError::MissingRight))
}

/// #596: judges launcher request `record` from the kernel's `facts`, by the rules init answers
/// by, in init's order:
///
/// 1. (#600) A `LIST` or `START` on a connection whose capability lacks `LAUNCH_START` (the
///    rights the envelope carries) is refused whatever it names:
///    `LauncherRequest::refused_without_start_right`.
/// 2. (#628) A `SYSTEM_STOP` on a connection whose capability lacks `LAUNCH_POWER` is refused:
///    `LauncherRequest::refused_without_power_right`.
/// 3. A `START` or `START_WITH` of a row that is not listed, from anyone but the live
///    starter: `refused_not_listed` on the stamp init gets.
///
/// Every request gets the same lookups whatever it asks for: its name (empty when it has none)
/// against every row of the manifest (`row_named`), and its requester against the live
/// starter's pid.
pub(crate) fn judge(record: &PortRecvRecord, facts: &Facts) -> Receipt {
    let pid = record.envelope.pid;
    let from_starter = pid != 0 && facts.starter == Some(pid);
    let request = LauncherRequest::decode(&record.frame);
    let name = start_name(&record.frame);
    let row = row_named(
        facts.manifest,
        name.as_ref().map_or(&[][..], |name| name.as_bytes()),
    );
    let lacks_start =
        request.is_ok_and(|request| request.refused_without_start_right(record.envelope.rights));
    let lacks_power =
        request.is_ok_and(|request| request.refused_without_power_right(record.envelope.rights));
    let not_listed = name.is_some() & refused_not_listed(row, from_starter);
    // At most one rule applies to a request: the start right to `LIST` and `START`, the power
    // right to `SYSTEM_STOP`, and not-listed only to a name, which only `START` and `START_WITH`
    // carry. So the chain below picks the only record there can be.
    let refusal = if lacks_start {
        Some(missing_right_record(pid, Rights::LAUNCH_START))
    } else if lacks_power {
        Some(missing_right_record(pid, Rights::LAUNCH_POWER))
    } else {
        row.filter(|_| not_listed)
            .map(|row| refusal_record(pid, row, PolicyRefusal::NotListed))
    };
    Receipt {
        stamp: if from_starter {
            LAUNCHER_FROM_UNLISTED_STARTER
        } else {
            0
        },
        refusal,
    }
}

/// #596: [`judge`] on a request init has just received from the launcher port, with this
/// boot's manifest and the live starter's pid read through the controller's read-only
/// accessor. Called from `port::server_recv` with interrupts disabled, so nothing changes
/// between the receive and this look. That path is a syscall of init's own and is never
/// reached from inside a controller method, so the controller is free (#521: the accessor's
/// count checks it in host tests and `system-test-hooks` kernels); it reads only the
/// controller's own rows, not the scheduler or the process registry (#576).
pub(crate) fn on_request(record: &PortRecvRecord) -> Receipt {
    let facts = crate::service::control::with_service_lifecycle_controller(|controller| Facts {
        manifest: controller.manifest(),
        starter: controller.live_pid(UNLISTED_STARTER),
        system_stopping: controller.system_stopping(),
    });
    judge(record, &facts)
}

/// The steps in order, each on what the one before allowed: `authorize` (step 1) before the
/// arguments `[seq, reason, r8, r9]` are decoded (2), `take` (3) before the request is judged
/// against `facts` (4), and `record` only for a report that passed every step.
fn run(
    authorize: impl FnOnce() -> Result<(), PortError>,
    args: [u64; 4],
    take: impl FnOnce(&Report) -> Result<InService, PortError>,
    facts: impl FnOnce() -> Facts,
    record: impl FnOnce(AuditEvent),
) -> Result<u64, PortError> {
    authorize()?;
    let [seq, reason, r8, r9] = args;
    let report = Report::decode(seq, reason, r8, r9)?;
    let request = take(&report)?;
    record(record_for(&request, report.reason, &facts())?);
    Ok(0)
}

/// `PORT_OP_REPORT_LAUNCH_REFUSAL`: [`run`] on the kernel's port engine, request in service,
/// service controller and audit ring.
pub(crate) fn report(frame: &SyscallContext, holder: HolderId) -> Result<u64, PortError> {
    use crate::arch::x86_64::cpu::without_interrupts;
    run(
        || {
            crate::service::port::serve_check(holder, frame.rsi, |core, table, caller| {
                authorize(core, table, caller, frame.rsi)
            })
        },
        [frame.rdx, frame.r10, frame.r8, frame.r9],
        |report| without_interrupts(|| take(unsafe { &mut *IN_SERVICE.get() }, report)),
        || {
            crate::service::control::with_service_lifecycle_controller(|controller| Facts {
                manifest: controller.manifest(),
                starter: controller.live_pid(UNLISTED_STARTER),
                system_stopping: controller.system_stopping(),
            })
        },
        |event| without_interrupts(|| crate::capability::audit::record(event)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use clean_slate_capability::{AuditOutcome, BoundedAuditLog, Provenance};
    use clean_slate_native_abi::launcher::{AppName, StopAction};
    use clean_slate_native_abi::port::TrustedEnvelope;
    use clean_slate_native_abi::{ConnectionId, PortParams};
    use clean_slate_service_fixtures::manifest::{
        SYSTEM_DESKTOP_MANIFEST, SYSTEM_TERMINAL_DESKTOP_MANIFEST,
    };
    use clean_slate_service_fixtures::{HOSTILE_SERVICE_ID, PLAYGROUND_SERVICE_ID};

    const INIT: Caller = caller(1, 11);
    const SHELL: Caller = caller(2, 22);
    const SERIAL_SHELL: Caller = caller(3, 33);
    const OTHER_SERVER: Caller = caller(4, 44);
    const PARAMS: PortParams = PortParams {
        event_depth: 4,
        request_depth: 4,
        max_connections: 4,
        max_outstanding: 2,
        max_connections_per_holder: 1,
    };
    const CONSOLE: ResourceRef = ResourceRef::console_port(0x5310, 1);

    const fn caller(pid: u64, generation: u64) -> Caller {
        Caller {
            holder: HolderId(pid),
            generation,
            domain: pid,
        }
    }

    fn start(name: &str) -> [u8; PORT_FRAME_BYTES] {
        LauncherRequest::Start(AppName::new(name.as_bytes()).unwrap()).encode()
    }

    fn start_with(name: &str) -> [u8; PORT_FRAME_BYTES] {
        LauncherRequest::StartWith(AppName::new(name.as_bytes()).unwrap()).encode()
    }

    fn request(seq: u64, from: Caller, frame: [u8; PORT_FRAME_BYTES]) -> PortRecvRecord {
        PortRecvRecord {
            kind: RecvKind::Request,
            reason: 0,
            envelope: TrustedEnvelope {
                connection: ConnectionId::new(1, 1).unwrap(),
                pid: from.holder.0,
                domain: from.domain,
                instance_generation: from.generation,
                kernel_seq: seq,
                rights: Rights::LAUNCH_CONNECT.union(Rights::LAUNCH_START).bits(),
                transfer: None,
            },
            frame,
        }
    }

    /// The default desktop with the serial shell's instance live as `starter`.
    fn facts(starter: Option<u64>) -> Facts {
        Facts {
            manifest: SYSTEM_TERMINAL_DESKTOP_MANIFEST,
            starter,
            system_stopping: false,
        }
    }

    /// Steps 2 to 4 as the syscall runs them, on a slot of its own, with a system stop under
    /// way: what init gets back.
    fn report_on(
        slot: &mut Option<InService>,
        seq: u64,
        reason: u64,
        manifest: &'static [ServiceSpec],
    ) -> Result<AuditEvent, PortError> {
        let report = Report::decode(seq, reason, 0, 0)?;
        let request = take(slot, &report)?;
        record_for(
            &request,
            report.reason,
            &Facts {
                manifest,
                starter: None,
                system_stopping: true,
            },
        )
    }

    const NOT_LISTED: u64 = LaunchRefusal::NotListed as u64;
    const STOPPING: u64 = LaunchRefusal::SystemStopping as u64;

    /// #596: a start of the hostile window by anyone but the live serial shell is recorded as
    /// it is received, naming the requester, the row and the reason.
    #[test]
    fn a_received_start_of_the_hostile_window_is_recorded_with_the_requester_the_row_and_the_reason(
    ) {
        let receipt = judge(
            &request(7, SHELL, start("hostile-window")),
            &facts(Some(SERIAL_SHELL.holder.0)),
        );
        assert_eq!(receipt.stamp, 0);
        let event = receipt.refusal.expect("the refusal is recorded");
        assert_eq!(event.kind, AuditKind::Authorize);
        assert_eq!(event.actor, SHELL.holder);
        assert_eq!(event.charged_holder(), SHELL.holder);
        assert_eq!(event.class, ResourceClass::Launcher);
        assert_eq!(event.resource_id, u64::from(HOSTILE_SERVICE_ID.0));
        assert_eq!(event.requested, Rights::LAUNCH_CONNECT);
        assert_eq!(
            event.outcome,
            AuditOutcome::refused(PolicyRefusal::NotListed)
        );
        assert!(!event.is_ledger_record());
    }

    /// #596: the stamp says whether the requester is the live serial shell, on every request;
    /// a refusal is recorded exactly for a start of the unlisted row without the stamp, by the
    /// rule init answers by (`refused_not_listed` on the stamp). A `SYSTEM_STOP` without
    /// `LAUNCH_POWER` is recorded too (#628, checked in the loop). Nothing else is recorded: a
    /// listed row, a name no row has, a `LIST` with the start right.
    #[test]
    fn the_stamp_and_the_record_follow_the_one_rule_init_answers_by() {
        let frames = [
            start("hostile-window"),
            start_with("hostile-window"),
            start("playground"),
            start_with("documents"),
            start("no-such-row"),
            start_with("no-such-row"),
            LauncherRequest::List.encode(),
            LauncherRequest::SystemStop(StopAction::Stay).encode(),
        ];
        let manifest = SYSTEM_TERMINAL_DESKTOP_MANIFEST;
        for frame in frames {
            for from in [SHELL, SERIAL_SHELL] {
                for starter in [None, Some(SERIAL_SHELL.holder.0), Some(SHELL.holder.0)] {
                    let receipt = judge(&request(1, from, frame), &facts(starter));
                    let from_starter = starter == Some(from.holder.0);
                    assert_eq!(
                        receipt.stamp != 0,
                        from_starter,
                        "{frame:?} {from:?} {starter:?}"
                    );
                    assert_eq!(receipt.stamp & !LAUNCHER_FROM_UNLISTED_STARTER, 0);
                    if matches!(
                        LauncherRequest::decode(&frame),
                        Ok(LauncherRequest::SystemStop(_))
                    ) {
                        // #628: `request` grants the start right, not `LAUNCH_POWER`, so a
                        // SYSTEM_STOP is refused for want of the power right, whoever sends it.
                        let event = receipt
                            .refusal
                            .expect("a SYSTEM_STOP without LAUNCH_POWER is recorded");
                        assert_eq!(event.actor, from.holder);
                        assert_eq!(event.requested, Rights::LAUNCH_POWER);
                        assert_eq!(
                            event.outcome,
                            AuditOutcome::from_result(Err(CapabilityError::MissingRight))
                        );
                        continue;
                    }
                    // Init's rule, on the stamp it gets.
                    let refused = start_name(&frame).is_some_and(|name| {
                        refused_not_listed(
                            row_named(manifest, name.as_bytes()),
                            receipt.stamp & LAUNCHER_FROM_UNLISTED_STARTER != 0,
                        )
                    });
                    assert_eq!(
                        receipt.refusal.is_some(),
                        refused,
                        "{frame:?} {from:?} {starter:?}"
                    );
                    let unlisted = frame[2..16] == *b"hostile-window";
                    assert_eq!(refused, unlisted && !from_starter);
                }
            }
        }
    }

    /// #600: on a connection without `LAUNCH_START` a `LIST` or a `START` is recorded as a
    /// refused use of the launcher capability for want of that right, whatever it names and
    /// before the not-listed rule; `START_WITH` and `SYSTEM_STOP` are judged as on any
    /// connection. The same predicate is init's.
    #[test]
    fn a_list_or_start_without_the_start_right_is_recorded_and_start_with_is_not() {
        let narrow = |frame| {
            let mut record = request(1, SHELL, frame);
            record.envelope.rights = Rights::LAUNCH_CONNECT.bits();
            record
        };
        let facts = facts(Some(SERIAL_SHELL.holder.0));
        for frame in [
            LauncherRequest::List.encode(),
            start("playground"),
            start("hostile-window"),
            start("no-such-row"),
        ] {
            let event = judge(&narrow(frame), &facts)
                .refusal
                .expect("the refusal is recorded");
            assert_eq!(event.kind, AuditKind::Authorize);
            assert_eq!(event.actor, SHELL.holder);
            assert_eq!(event.charged_holder(), SHELL.holder);
            assert_eq!(event.class, ResourceClass::Launcher);
            assert_eq!(event.resource_id, ResourceRef::launcher_port().id);
            assert_eq!(event.requested, Rights::LAUNCH_START);
            assert_eq!(
                event.outcome,
                AuditOutcome::from_result(Err(CapabilityError::MissingRight))
            );
            assert!(LauncherRequest::decode(&frame)
                .unwrap()
                .refused_without_start_right(Rights::LAUNCH_CONNECT.bits()));
        }
        // Whatever it names, the same record: nothing about the row shows.
        assert_eq!(
            judge(&narrow(start("hostile-window")), &facts),
            judge(&narrow(start("no-such-row")), &facts)
        );
        assert_eq!(
            judge(&narrow(start_with("documents")), &facts).refusal,
            None
        );
        // This connection lacks `LAUNCH_POWER` too, so a `SYSTEM_STOP` is recorded for that
        // right, not the start right (#628).
        assert_eq!(
            judge(
                &narrow(LauncherRequest::SystemStop(StopAction::Stay).encode()),
                &facts
            )
            .refusal
            .map(|event| event.requested),
            Some(Rights::LAUNCH_POWER)
        );
        // A `START_WITH` of the unlisted row is still not listed, on a narrow connection too.
        let event = judge(&narrow(start_with("hostile-window")), &facts)
            .refusal
            .expect("not listed");
        assert_eq!(
            event.outcome,
            AuditOutcome::refused(PolicyRefusal::NotListed)
        );
        // With the right, a `LIST` and a listed `START` record nothing.
        for frame in [LauncherRequest::List.encode(), start("playground")] {
            assert_eq!(judge(&request(1, SHELL, frame), &facts).refusal, None);
        }
    }

    /// #628: a `SYSTEM_STOP` on a connection without `LAUNCH_POWER` is recorded as a refused
    /// use of the launcher capability for want of that right, charged to the requester; with
    /// the right, nothing is. The same predicate is init's.
    #[test]
    fn a_system_stop_without_the_power_right_is_recorded_and_with_it_is_not() {
        let stop = LauncherRequest::SystemStop(StopAction::PowerOff).encode();
        let facts = facts(Some(SERIAL_SHELL.holder.0));
        let narrow = request(1, SHELL, stop);
        assert!(LauncherRequest::decode(&stop)
            .unwrap()
            .refused_without_power_right(narrow.envelope.rights));
        let event = judge(&narrow, &facts)
            .refusal
            .expect("the refusal is recorded");
        assert_eq!(event.kind, AuditKind::Authorize);
        assert_eq!(event.actor, SHELL.holder);
        assert_eq!(event.charged_holder(), SHELL.holder);
        assert_eq!(event.class, ResourceClass::Launcher);
        assert_eq!(event.resource_id, ResourceRef::launcher_port().id);
        assert_eq!(event.requested, Rights::LAUNCH_POWER);
        assert_eq!(
            event.outcome,
            AuditOutcome::from_result(Err(CapabilityError::MissingRight))
        );
        let mut powered = request(2, SHELL, stop);
        powered.envelope.rights = Rights::LAUNCH_CONNECT.union(Rights::LAUNCH_POWER).bits();
        assert_eq!(judge(&powered, &facts).refusal, None);
    }

    /// A client looping on `LIST` without the start right holds one summarised record.
    #[test]
    fn a_client_looping_without_the_start_right_holds_one_record() {
        let mut log = BoundedAuditLog::<16>::new();
        let mut record = request(1, SHELL, LauncherRequest::List.encode());
        record.envelope.rights = Rights::LAUNCH_CONNECT.bits();
        for _ in 0..100 {
            log.record_event(judge(&record, &facts(None)).refusal.unwrap());
        }
        assert_eq!(log.held_by(SHELL.holder), 1);
    }

    /// No pid is stamped the starter when the starter has no live instance, and pid 0 never is.
    #[test]
    fn without_a_live_starter_nobody_is_stamped() {
        let mut nobody = request(1, caller(0, 0), start("hostile-window"));
        let receipt = judge(&nobody, &facts(Some(0)));
        assert_eq!(receipt.stamp, 0);
        assert!(receipt.refusal.is_some());
        nobody.envelope.pid = SERIAL_SHELL.holder.0;
        let receipt = judge(&nobody, &facts(None));
        assert_eq!(receipt.stamp, 0);
        assert!(receipt.refusal.is_some());
    }

    #[test]
    fn a_start_during_a_system_stop_names_the_row() {
        let mut slot = None;
        note(&mut slot, &request(3, SHELL, start("playground")));
        let event = report_on(&mut slot, 3, STOPPING, SYSTEM_DESKTOP_MANIFEST).unwrap();
        assert_eq!(event.resource_id, u64::from(PLAYGROUND_SERVICE_ID.0));
        assert_eq!(
            event.outcome,
            AuditOutcome::refused(PolicyRefusal::SystemStopping)
        );
    }

    /// #459: a refused `START_WITH` (the unlisted row at receive, or any row during a stop) is
    /// recorded exactly as the `START` would be.
    #[test]
    fn a_refused_start_with_is_recorded_as_its_start() {
        let facts = facts(Some(SERIAL_SHELL.holder.0));
        let with = judge(&request(5, SHELL, start_with("hostile-window")), &facts);
        let plain = judge(&request(6, SHELL, start("hostile-window")), &facts);
        assert!(with.refusal.is_some());
        assert_eq!(with, plain);

        let manifest = SYSTEM_TERMINAL_DESKTOP_MANIFEST;
        let mut slot = None;
        note(&mut slot, &request(5, SHELL, start_with("playground")));
        let with = report_on(&mut slot, 5, STOPPING, manifest);
        note(&mut slot, &request(6, SHELL, start("playground")));
        let plain = report_on(&mut slot, 6, STOPPING, manifest);
        assert!(with.is_ok());
        assert_eq!(with, plain);
    }

    /// Only the request init received last, and only while it is still the last record.
    #[test]
    fn only_the_request_in_service_can_be_reported() {
        let mut slot = None;
        let manifest = SYSTEM_TERMINAL_DESKTOP_MANIFEST;
        // Nothing received yet.
        assert_eq!(
            report_on(&mut slot, 1, STOPPING, manifest),
            Err(PortError::Invalid)
        );
        note(&mut slot, &request(4, SHELL, start("hostile-window")));
        note(&mut slot, &request(5, SHELL, start("playground")));
        // An earlier request, once another came in.
        assert_eq!(
            report_on(&mut slot, 4, STOPPING, manifest),
            Err(PortError::Invalid)
        );
        // A request after a client notice: the notice ended it.
        note(&mut slot, &request(6, SHELL, start("hostile-window")));
        let mut notice = request(0, SHELL, [0; PORT_FRAME_BYTES]);
        notice.kind = RecvKind::ClientClosed;
        note(&mut slot, &notice);
        assert_eq!(
            report_on(&mut slot, 6, STOPPING, manifest),
            Err(PortError::Invalid)
        );
        // A sequence no request had.
        note(&mut slot, &request(8, SHELL, start("hostile-window")));
        assert_eq!(
            report_on(&mut slot, 9, STOPPING, manifest),
            Err(PortError::Invalid)
        );
    }

    /// The kernel's own facts decide what may be said: init cannot name another row than the
    /// one asked for or report a request that is no start, and (#596) a `NotListed` report is
    /// refused whatever it names, since the kernel recorded that refusal at receive.
    #[test]
    fn a_report_the_request_or_the_manifest_contradicts_is_refused() {
        let manifest = SYSTEM_TERMINAL_DESKTOP_MANIFEST;
        let cases = [
            (start("playground"), SHELL, NOT_LISTED),
            (start("hostile-window"), SHELL, NOT_LISTED),
            (start_with("hostile-window"), SHELL, NOT_LISTED),
            (start("hostile-window"), SERIAL_SHELL, NOT_LISTED),
            (start("no-such-row"), SHELL, NOT_LISTED),
            (start("no-such-row"), SHELL, STOPPING),
            (LauncherRequest::List.encode(), SHELL, STOPPING),
        ];
        for (frame, from, reason) in cases {
            let mut slot = None;
            note(&mut slot, &request(2, from, frame));
            assert_eq!(
                report_on(&mut slot, 2, reason, manifest),
                Err(PortError::Invalid)
            );
            assert_eq!(slot, None, "taken, so it cannot be tried again");
        }
    }

    #[test]
    fn malformed_reports_are_invalid() {
        assert!(Report::decode(1, NOT_LISTED, 0, 0).is_ok());
        for (seq, reason, r8, r9) in [
            (1, 0, 0, 0),
            (1, 3, 0, 0),
            (1, u64::MAX, 0, 0),
            (0, NOT_LISTED, 0, 0),
            (1, NOT_LISTED, 1, 0),
            (1, STOPPING, 0, 1),
        ] {
            assert_eq!(Report::decode(seq, reason, r8, r9), Err(PortError::Invalid));
        }
    }

    /// Only the launcher port's live server may report: a client presenting its connect
    /// capability, a forged serve grant, init's handle in another process's hands, or the
    /// server of another class of port is `Denied`.
    #[test]
    fn only_the_launcher_ports_server_may_report() {
        let mut core: PortCore<2, 8, u32> = PortCore::new();
        let mut table: CapabilityTable<32> = CapabilityTable::new();
        let launcher = ResourceRef::launcher_port();
        core.register(launcher, INIT.holder, INIT.generation, PARAMS)
            .unwrap();
        core.register(
            CONSOLE,
            OTHER_SERVER.holder,
            OTHER_SERVER.generation,
            PARAMS,
        )
        .unwrap();
        let mut grant = |who: Caller, resource: ResourceRef, rights: Rights| {
            table
                .grant(who.holder, resource, rights, Provenance::root(who.holder))
                .unwrap()
                .encode()
        };
        let serve = grant(INIT, launcher, Rights::LAUNCH_SERVE);
        let connect = grant(SHELL, launcher, Rights::LAUNCH_CONNECT);
        let forged = grant(SHELL, launcher, Rights::LAUNCH_SERVE);
        let console_serve = grant(OTHER_SERVER, CONSOLE, Rights::CONSOLE_SERVE);
        assert_eq!(authorize(&core, &table, INIT, serve), Ok(()));
        for (who, handle) in [
            (SHELL, connect),
            (SHELL, forged),
            (SHELL, serve),
            (OTHER_SERVER, console_serve),
        ] {
            assert_eq!(
                authorize(&core, &table, who, handle),
                Err(PortError::Denied),
                "{who:?}"
            );
        }
        assert_eq!(authorize(&core, &table, INIT, 0), Err(PortError::Invalid));
    }

    /// A client looping on refused starts holds one summarised record, in its own budget: the
    /// ring never pushes out another holder's records for it (#504). One record per request.
    #[test]
    fn a_client_looping_on_refused_starts_holds_one_record_and_pushes_out_no_one_elses() {
        let mut log = BoundedAuditLog::<16>::new();
        let bystander = AuditEvent::new(
            AuditKind::Authorize,
            SERIAL_SHELL.holder,
            ResourceRef::launcher_port(),
            Rights::LAUNCH_CONNECT,
        );
        log.record_event(bystander);
        for seq in 1..=200 {
            let receipt = judge(
                &request(seq, SHELL, start("hostile-window")),
                &facts(Some(SERIAL_SHELL.holder.0)),
            );
            log.record_event(receipt.refusal.unwrap());
        }
        assert_eq!(log.held_by(SHELL.holder), 1);
        assert_eq!(log.held_by(SERIAL_SHELL.holder), 1);
        let held = log.get(2).expect("the shell's refusal record");
        assert_eq!(held.actor, SHELL.holder);
        assert_eq!(held.count, 200);
    }

    /// A `SystemStopping` report stands only once init has begun a system stop, as the kernel
    /// knows from init's first `Stop`.
    #[test]
    fn a_system_stopping_report_needs_a_system_stop() {
        for (stopping, expected) in [(false, Err(PortError::Invalid)), (true, Ok(()))] {
            let mut slot = None;
            note(&mut slot, &request(3, SHELL, start("playground")));
            let report = Report::decode(3, STOPPING, 0, 0).unwrap();
            let request = take(&mut slot, &report).unwrap();
            let facts = Facts {
                manifest: SYSTEM_DESKTOP_MANIFEST,
                starter: None,
                system_stopping: stopping,
            };
            assert_eq!(
                record_for(&request, report.reason, &facts).map(|_| ()),
                expected,
                "system_stopping={stopping}"
            );
        }
    }

    /// Only a record the launcher port's server received replaces the request in service: a
    /// receive on another port, or one whose handle names nothing, leaves it as it was.
    #[test]
    fn only_a_record_received_from_the_launcher_port_changes_the_request_in_service() {
        let mut slot = None;
        let launcher = Some(ResourceClass::Launcher);
        observe(
            &mut slot,
            launcher,
            &request(4, SHELL, start("hostile-window")),
        );
        let in_service = slot;
        assert!(in_service.is_some());
        let other = request(5, SHELL, start("playground"));
        observe(&mut slot, Some(ResourceClass::Console), &other);
        observe(&mut slot, None, &other);
        assert_eq!(slot, in_service);
        observe(&mut slot, launcher, &other);
        assert_eq!(slot.map(|request| request.seq), Some(5));
    }

    /// The whole report, as the syscall runs it, with the kernel's audit ring.
    struct World {
        core: PortCore<2, 8, u32>,
        table: CapabilityTable<32>,
        serve: u64,
        connect: u64,
        slot: Option<InService>,
        facts: Facts,
        recorded: Vec<AuditEvent>,
    }

    impl World {
        fn new() -> Self {
            let mut core = PortCore::new();
            let mut table: CapabilityTable<32> = CapabilityTable::new();
            let launcher = ResourceRef::launcher_port();
            core.register(launcher, INIT.holder, INIT.generation, PARAMS)
                .unwrap();
            let serve = table
                .grant(
                    INIT.holder,
                    launcher,
                    Rights::LAUNCH_SERVE,
                    Provenance::root(INIT.holder),
                )
                .unwrap()
                .encode();
            let connect = table
                .grant(
                    SHELL.holder,
                    launcher,
                    Rights::LAUNCH_CONNECT,
                    Provenance::root(SHELL.holder),
                )
                .unwrap()
                .encode();
            Self {
                core,
                table,
                serve,
                connect,
                slot: None,
                facts: Facts {
                    manifest: SYSTEM_TERMINAL_DESKTOP_MANIFEST,
                    starter: Some(SERIAL_SHELL.holder.0),
                    system_stopping: false,
                },
                recorded: Vec::new(),
            }
        }

        fn report(&mut self, who: Caller, handle: u64, args: [u64; 4]) -> Result<u64, PortError> {
            let Self {
                core,
                table,
                slot,
                facts,
                recorded,
                ..
            } = self;
            run(
                || authorize(core, table, who, handle),
                args,
                |report| take(slot, report),
                || *facts,
                |event| recorded.push(event),
            )
        }
    }

    /// Authorisation comes first: a caller that is not the launcher's server is `Denied`
    /// whatever its arguments, and its report neither takes the request in service nor
    /// records anything.
    #[test]
    fn a_report_is_authorised_before_its_arguments_are_read() {
        let mut world = World::new();
        world.facts.system_stopping = true;
        note(&mut world.slot, &request(7, SHELL, start("playground")));
        let in_service = world.slot;
        let connect = world.connect;
        for args in [[7, STOPPING, 0, 0], [0, 99, 1, 1]] {
            assert_eq!(world.report(SHELL, connect, args), Err(PortError::Denied));
        }
        // Init's own malformed report is `Invalid`, and still takes nothing.
        let serve = world.serve;
        assert_eq!(
            world.report(INIT, serve, [7, 99, 0, 0]),
            Err(PortError::Invalid)
        );
        assert_eq!(world.slot, in_service);
        assert!(world.recorded.is_empty());
        assert_eq!(world.report(INIT, serve, [7, STOPPING, 0, 0]), Ok(0));
        assert_eq!(world.recorded.len(), 1);
    }

    /// The request is taken before it is judged: a report naming the request in service
    /// spends it even when the kernel's facts then refuse it, so it cannot be tried again
    /// with another reason. A report naming another sequence leaves it in service.
    #[test]
    fn the_request_is_taken_then_judged() {
        let mut world = World::new();
        let serve = world.serve;
        note(&mut world.slot, &request(9, SHELL, start("hostile-window")));
        assert_eq!(
            world.report(INIT, serve, [8, STOPPING, 0, 0]),
            Err(PortError::Invalid)
        );
        assert!(world.slot.is_some(), "another sequence takes nothing");
        // No system stop: the facts refuse this reason, and the request is spent.
        assert_eq!(
            world.report(INIT, serve, [9, STOPPING, 0, 0]),
            Err(PortError::Invalid)
        );
        assert_eq!(world.slot, None);
        world.facts.system_stopping = true;
        assert_eq!(
            world.report(INIT, serve, [9, STOPPING, 0, 0]),
            Err(PortError::Invalid)
        );
        assert!(world.recorded.is_empty());
    }

    /// A client that sends its `START` and exits before init receives it is still recorded,
    /// charged to its pid (never reused), and once the registry has released that pid the
    /// record counts against the pid's own budget: kept, and bounded like any holder's.
    #[test]
    fn a_requester_that_has_exited_is_still_recorded_in_its_own_bounded_budget() {
        use crate::capability::audit::{forget_member, register_row_instance, with_audit_log};
        use clean_slate_capability::AUDIT_HOLDER_BUDGET;
        const GONE: Caller = caller(8_820_001, 5);
        const ROW: u64 = 0x5820;
        register_row_instance(GONE.holder.0, ROW);
        forget_member(GONE.holder.0);

        for seq in 1..=3 {
            let receipt = judge(
                &request(seq, GONE, start("hostile-window")),
                &facts(Some(SERIAL_SHELL.holder.0)),
            );
            let event = receipt.refusal.expect("recorded");
            assert_eq!(event.charged_holder(), GONE.holder);
            crate::capability::audit::record(event);
        }
        assert_eq!(
            with_audit_log(|log| log.held_by(GONE.holder)),
            1,
            "kept, and repeats summarised"
        );
        // Bounded: more distinct refusals than a budget holds keep at most a budget's worth.
        for id in 0..(2 * AUDIT_HOLDER_BUDGET as u64) {
            crate::capability::audit::record(
                AuditEvent::new(
                    AuditKind::Authorize,
                    GONE.holder,
                    ResourceRef {
                        class: ResourceClass::Launcher,
                        id: 0x10_000 + id,
                        instance_generation: 0,
                    },
                    Rights::LAUNCH_CONNECT,
                )
                .refused(PolicyRefusal::NotListed),
            );
        }
        assert!(with_audit_log(|log| log.held_by(GONE.holder)) <= AUDIT_HOLDER_BUDGET);
    }
}
