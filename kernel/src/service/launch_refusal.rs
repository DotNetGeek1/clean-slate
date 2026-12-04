//! #582: init's launch refusals reach the audit chain.
//!
//! Init refuses some launcher `START`s: any while a system stop is under way (#373), and one of
//! a row that is not listed (#480) from anyone but the serial shell's live instance. Init holds
//! no capability that reaches the audit ring, so it reports each such refusal here
//! (`PORT_OP_REPORT_LAUNCH_REFUSAL`, syscall 17) and the kernel decides what the record says,
//! in this order:
//!
//! 1. **Authorisation**, before any argument is looked at: the reporter is the registered,
//!    live server of the `Launcher` port (the kernel registers it for init alone), checked as
//!    for every serve operation, `LAUNCH_SERVE` right included. Anyone else is refused with
//!    `EACCES` and audited the same way whatever the arguments.
//! 2. **Arguments**: a known [`LaunchRefusal`], `r8` and `r9` zero; else `EINVAL`.
//! 3. **The request in service**: the kernel keeps the last record init received from the
//!    launcher port ([`received`]). The report must name that record's `kernel_seq`, and it
//!    must be a request; the kernel then forgets it, so each request is reported at most once
//!    and init cannot report one it never received or one it received before another. Else
//!    `EINVAL`.
//! 4. **The request itself**, from the kernel's own copy of its frame: a `START` of a row of
//!    this boot's manifest that has a launch name, so the record names the row the client
//!    asked for, not one init picks. A `NotListed` reason must agree with the kernel's facts:
//!    the row is not listed and the requester is not the live instance of
//!    [`UNLISTED_STARTER`]. Else `EINVAL`. (Init alone decides a system stop, so the kernel
//!    takes `SystemStopping` as given.)
//! 5. **The requester** is still the instance that sent the request (its pid's live instance
//!    generation is the envelope's); else `EPIPE`, and nothing is written, so a reused pid is
//!    never charged.
//!
//! The record is an [`AuditKind::Authorize`] refusal of class `Launcher` charged to the
//! requester: `resource_id` the row's service id, `requested` `LAUNCH_CONNECT`, outcome
//! [`PolicyRefusal::SystemStopping`] or [`PolicyRefusal::NotListed`]. It is an ordinary
//! record, in the requester's own ordinary budget: no new budget. The ring summarises repeated
//! refusals ([`clean_slate_capability::BoundedAuditLog`], #504): a client asking again and
//! again for the same row for the same reason holds one unread record whose count grows, and
//! past its budget it pushes out only its own records. The client's answer is init's and does
//! not change; a client cannot read the audit ring, so a refusal of an unlisted row stays
//! indistinguishable to it from a name no row has.

use clean_slate_capability::{
    AuditEvent, AuditKind, CapabilityTable, HolderId, PolicyRefusal, ResourceClass, ResourceRef,
    Rights,
};
use clean_slate_native_abi::launcher::{LaunchRefusal, LauncherRequest};
use clean_slate_native_abi::port::PORT_FRAME_BYTES;
use clean_slate_native_abi::{PortRecvRecord, RecvKind};
use clean_slate_port::{Caller, PortCore, PortError};
use clean_slate_service_fixtures::manifest::{ServiceSpec, UNLISTED_STARTER};

use crate::arch::x86_64::interrupt_context::SyscallContext;
use crate::sync::global_cell::GlobalCell;

/// The launcher request init received last, as the kernel delivered it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct InService {
    seq: u64,
    pid: u64,
    generation: u64,
    frame: [u8; PORT_FRAME_BYTES],
}

/// The launcher port's request in service: the last record its server received, while it is
/// a request not yet reported. One slot: init answers each record before it takes the next.
static IN_SERVICE: GlobalCell<Option<InService>> = GlobalCell::new(None);

/// Every record the launcher port's server receives replaces the request in service: a
/// request becomes it, a client notice leaves none. Called with interrupts disabled, from the
/// receive itself.
pub(crate) fn received(record: &PortRecvRecord) {
    note(unsafe { &mut *IN_SERVICE.get() }, record);
}

fn note(slot: &mut Option<InService>, record: &PortRecvRecord) {
    *slot = (record.kind == RecvKind::Request).then_some(InService {
        seq: record.envelope.kernel_seq,
        pid: record.envelope.pid,
        generation: record.envelope.instance_generation,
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

/// Step 4: the record for `request`, refused for `reason`, from the kernel's facts: this
/// boot's `manifest` and the pid of [`UNLISTED_STARTER`]'s live instance.
fn record_for(
    request: &InService,
    reason: LaunchRefusal,
    manifest: &[ServiceSpec],
    starter: Option<u64>,
) -> Result<AuditEvent, PortError> {
    let Ok(LauncherRequest::Start(name)) = LauncherRequest::decode(&request.frame) else {
        return Err(PortError::Invalid);
    };
    let row = manifest
        .iter()
        .find(|spec| {
            spec.launch_name
                .is_some_and(|own| own.as_bytes() == name.as_bytes())
        })
        .ok_or(PortError::Invalid)?;
    let refusal = match reason {
        LaunchRefusal::SystemStopping => PolicyRefusal::SystemStopping,
        LaunchRefusal::NotListed if row.listed() || starter == Some(request.pid) => {
            return Err(PortError::Invalid)
        }
        LaunchRefusal::NotListed => PolicyRefusal::NotListed,
    };
    let row_ref = ResourceRef {
        class: ResourceClass::Launcher,
        id: u64::from(row.id.0),
        instance_generation: 0,
    };
    Ok(AuditEvent::new(
        AuditKind::Authorize,
        HolderId(request.pid),
        row_ref,
        Rights::LAUNCH_CONNECT,
    )
    .refused(refusal))
}

/// `PORT_OP_REPORT_LAUNCH_REFUSAL`: authorises the caller, checks the report against the
/// request in service, writes the refusal record charged to the requester.
pub(crate) fn report(frame: &SyscallContext, holder: HolderId) -> Result<u64, PortError> {
    use crate::service::port::serve_check;
    serve_check(holder, frame.rsi, |core, table, caller| {
        authorize(core, table, caller, frame.rsi)
    })?;
    let report = Report::decode(frame.rdx, frame.r10, frame.r8, frame.r9)?;
    let request = crate::arch::x86_64::cpu::without_interrupts(|| {
        take(unsafe { &mut *IN_SERVICE.get() }, &report)
    })?;
    let (manifest, starter) =
        crate::service::control::with_service_lifecycle_controller(|controller| {
            (controller.manifest(), controller.live_pid(UNLISTED_STARTER))
        });
    let event = record_for(&request, report.reason, manifest, starter)?;
    let live = crate::service::instance_generation::live_instance_generation_for_pid(request.pid)
        .map(|generation| u64::from(generation.0));
    if live != Some(request.generation) {
        return Err(PortError::PeerClosed);
    }
    crate::arch::x86_64::cpu::without_interrupts(|| crate::capability::audit::record(event));
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clean_slate_capability::{AuditOutcome, BoundedAuditLog, Provenance};
    use clean_slate_native_abi::launcher::AppName;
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
                rights: Rights::LAUNCH_CONNECT.bits(),
                transfer: None,
            },
            frame,
        }
    }

    /// Steps 2 to 4 as the syscall runs them, on a slot of its own: what init gets back.
    fn report_on(
        slot: &mut Option<InService>,
        seq: u64,
        reason: u64,
        manifest: &[ServiceSpec],
        starter: Option<u64>,
    ) -> Result<AuditEvent, PortError> {
        let report = Report::decode(seq, reason, 0, 0)?;
        let request = take(slot, &report)?;
        record_for(&request, report.reason, manifest, starter)
    }

    const NOT_LISTED: u64 = LaunchRefusal::NotListed as u64;
    const STOPPING: u64 = LaunchRefusal::SystemStopping as u64;

    #[test]
    fn a_refused_start_of_the_hostile_window_names_the_requester_the_row_and_the_reason() {
        let mut slot = None;
        note(&mut slot, &request(7, SHELL, start("hostile-window")));
        let event = report_on(
            &mut slot,
            7,
            NOT_LISTED,
            SYSTEM_TERMINAL_DESKTOP_MANIFEST,
            Some(SERIAL_SHELL.holder.0),
        )
        .expect("the refusal stands");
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
        // Once per request: the same report again, or any other, finds nothing in service.
        assert_eq!(
            report_on(
                &mut slot,
                7,
                NOT_LISTED,
                SYSTEM_TERMINAL_DESKTOP_MANIFEST,
                None
            ),
            Err(PortError::Invalid)
        );
    }

    #[test]
    fn a_start_during_a_system_stop_names_the_row() {
        let mut slot = None;
        note(&mut slot, &request(3, SHELL, start("playground")));
        let event = report_on(&mut slot, 3, STOPPING, SYSTEM_DESKTOP_MANIFEST, None).unwrap();
        assert_eq!(event.resource_id, u64::from(PLAYGROUND_SERVICE_ID.0));
        assert_eq!(
            event.outcome,
            AuditOutcome::refused(PolicyRefusal::SystemStopping)
        );
    }

    /// Only the request init received last, and only while it is still the last record.
    #[test]
    fn only_the_request_in_service_can_be_reported() {
        let mut slot = None;
        let manifest = SYSTEM_TERMINAL_DESKTOP_MANIFEST;
        // Nothing received yet.
        assert_eq!(
            report_on(&mut slot, 1, NOT_LISTED, manifest, None),
            Err(PortError::Invalid)
        );
        note(&mut slot, &request(4, SHELL, start("hostile-window")));
        note(&mut slot, &request(5, SHELL, start("playground")));
        // An earlier request, once another came in.
        assert_eq!(
            report_on(&mut slot, 4, NOT_LISTED, manifest, None),
            Err(PortError::Invalid)
        );
        // A request after a client notice: the notice ended it.
        note(&mut slot, &request(6, SHELL, start("hostile-window")));
        let mut notice = request(0, SHELL, [0; PORT_FRAME_BYTES]);
        notice.kind = RecvKind::ClientClosed;
        note(&mut slot, &notice);
        assert_eq!(
            report_on(&mut slot, 6, NOT_LISTED, manifest, None),
            Err(PortError::Invalid)
        );
        // A sequence no request had.
        note(&mut slot, &request(8, SHELL, start("hostile-window")));
        assert_eq!(
            report_on(&mut slot, 9, NOT_LISTED, manifest, None),
            Err(PortError::Invalid)
        );
    }

    /// The kernel's own facts decide what may be said: init cannot name another row than the
    /// one asked for, report a request that is no start, or call a listed row unlisted or the
    /// serial shell's start of the hidden row a refusal.
    #[test]
    fn a_report_the_request_or_the_manifest_contradicts_is_refused() {
        let manifest = SYSTEM_TERMINAL_DESKTOP_MANIFEST;
        let cases = [
            (start("playground"), SHELL, NOT_LISTED, None),
            (
                start("hostile-window"),
                SERIAL_SHELL,
                NOT_LISTED,
                Some(SERIAL_SHELL.holder.0),
            ),
            (start("no-such-row"), SHELL, NOT_LISTED, None),
            (start("no-such-row"), SHELL, STOPPING, None),
            (LauncherRequest::List.encode(), SHELL, STOPPING, None),
        ];
        for (frame, from, reason, starter) in cases {
            let mut slot = None;
            note(&mut slot, &request(2, from, frame));
            assert_eq!(
                report_on(&mut slot, 2, reason, manifest, starter),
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
    /// ring never pushes out another holder's records for it (#504).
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
        let mut slot = None;
        for seq in 1..=200 {
            note(&mut slot, &request(seq, SHELL, start("hostile-window")));
            let event = report_on(
                &mut slot,
                seq,
                NOT_LISTED,
                SYSTEM_TERMINAL_DESKTOP_MANIFEST,
                Some(SERIAL_SHELL.holder.0),
            )
            .unwrap();
            log.record_event(event);
        }
        assert_eq!(log.held_by(SHELL.holder), 1);
        assert_eq!(log.held_by(SERIAL_SHELL.holder), 1);
        let held = log.get(2).expect("the shell's refusal record");
        assert_eq!(held.actor, SHELL.holder);
        assert_eq!(held.count, 200);
    }
}
