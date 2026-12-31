//! #709, #710: what the kernel keeps for the storage service across its restarts within one
//! kernel boot (`clean_slate_native_abi::storage_session`).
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
//! kernel holds it to that as far as it can: an instance asking for session ends (#710) is
//! refused (`ENODATA`) until an epoch is reported; every instance keeps the mode of its first
//! `SERVICE_NEXT` that is not refused, kept per instance ([`SessionEnds::fix_mode`]); and an
//! instance that has asked `SERVICE_NEXT` in either mode may no longer report (L4). So an
//! instance that serves sessions has taken no request, new or requeued, before the boot's epoch
//! was reported, by itself or by an earlier instance whose report its bootstrap handed it; and
//! an instance that reports has taken nothing before. What stays the service's to do: report
//! right after `start_boot` succeeds and before its first `SERVICE_NEXT`, `resume` the epoch it
//! was handed, and ask for session ends from its first `SERVICE_NEXT`. A service that never
//! asks for session ends and never reports (v4) is held to nothing. The manifest gives the
//! object service role to one row only (`Grant::ObjectServiceRole` is exclusive, L1), so the
//! boot has one storage service; the per-instance mode does not depend on that check.
//!
//! Known limit, not closable in the kernel: an instance that dies after a durable `start_boot`
//! but before its report leaves the next instance "absent", which calls `start_boot` again. Two
//! `start_boot`s in one kernel boot make the first epoch (empty) the coordinator's "previous
//! boot", so the outcome records of the kernel boot before are retired one boot early (#544
//! item 13): their inquiries answer `UnknownOutcome`, which item 13 allows after retention. A
//! fix is the engine's: retention that skips a boot epoch with no session, or an idempotent
//! `start_boot_at(E)` the service can repeat with the epoch it was about to report.
//!
//! **Session ends (#710).** A session is a client's process instance, and its number is the
//! instance generation the kernel attests on every v2 request of it (`V2Attestation::session`,
//! from `live_instance_generation_for_pid` at submit). The process registry hands generations
//! out from one counter that only rises, refuses one already handed out (a caller-chosen
//! generation below the counter included), never wraps (it refuses a launch when exhausted) and
//! starts again only when the registry is cleared, at boot before any process runs: so no two
//! instances of one kernel boot share a session number, and none is ever reused in it
//! (`process::ProcessRegistry::insert_or_return`).
//!
//! [`SessionEnds`] holds one entry per session that had a v2 request admitted, from its first
//! admission: live while the instance lives; at its exit (the `ObjectQueues` teardown hook, on
//! the exit and the kill path alike) dropped if no storage-service instance taking session ends
//! ever took a request of it (no such instance saw it), else ended. An ended entry is handed to
//! a storage-service instance asking for session ends ([`SessionEnds::take`]) only once the
//! request of the session in service at the exit, if any, was completed by the instance that
//! had it ([`SessionEnds::request_done`]) or that instance exited. An ended entry stays the
//! kernel's while it is untaken, and while it is taken and not acknowledged: until the instance
//! it was handed to says it is done ([`SessionEnds::done`]); if that instance exits first, it
//! goes back to be handed out again ([`SessionEnds::holder_gone`], run for every exiting
//! holder, so it does not depend on the instance still holding the role at teardown, L2). An
//! instance is handed each at most once. The audit service's sessions are tracked as any
//! client's (M3): ends exist to clean up the state a session leaves in the coordinator, and
//! the audit service's v2 session would leave the same. So that its kept request slot stays
//! meaningful, one table entry is kept for it as its slot is: while it has no live session,
//! no other new session may take the last free entry ([`SessionEnds::admit`]).
//!
//! Ordering: at the exit, the queue frees every pending request of the session (none of them is
//! ever handed to the service), and a client has at most one request in a slot
//! (`OBJECT_CLIENT_SLOTS`), so at most one in service, which the entry waits for. No request of
//! the session exists after that, and no new one can be made: the instance is gone and its
//! session number is never handed out again. So the end follows the session's last request,
//! and never comes for a live session.
//!
//! Bound (M2): [`SESSION_ENDS_CAPACITY`] = 2 x `PROCESS_REGISTRY_CAPACITY` (48) entries in a
//! fixed array; an entry is made only at a v2 admission and only into a free one, so the table
//! never overflows and nothing a client does grows it. Live entries are at most the registered
//! processes (24: each is a distinct registered process that has not passed its teardown hook);
//! the rest are ended. Ended entries are freed only when the service finishes them, so new
//! sessions wait while ended entries fill the table, whether untaken, waiting on a request in
//! service, or taken and not yet acknowledged: with no entry free, the first v2 request of a
//! new session is refused like a submit the queue has no slot for (`EAGAIN`, counted as
//! `Busy::Sessions`). A service that never acknowledges can hold the table full: that refuses
//! new v2 sessions only. A session that has its entry is always admitted, every request is
//! handed out as before (no request is held back for ends: on a full volume a client's delete
//! may be what lets the service finish one), v1 traffic is untouched, and no end is ever lost.
//! Session ends go ahead of every request, the audit service's included (L5): a request waits
//! for at most the table's ended entries (at most 48), each one end handed out per
//! `SERVICE_NEXT`. A client starting and ending sessions makes at most one end per session the
//! service served. No session end takes a request slot, so neither the clients' slots nor the
//! audit service's kept one are touched. With a storage service that never asks for session
//! ends (the v4 service) no entry ever ends: each is dropped at its client's exit.
//!
//! Requirements on the storage service (#550 slice 4): acknowledge each end
//! (`OBJECT_SUBOP_SESSION_END_DONE`) as soon as its effects are durable; never rely on
//! receiving a request to make progress on ends. Open design point, for the engine or the
//! service and not the kernel: on a full volume the abandonment commit of `end_session` may be
//! refused for space, which keeps its end unacknowledged until space is freed.

use clean_slate_capability::PolicyRefusal;
use clean_slate_native_abi::status::{STATUS_EEXIST, STATUS_ENODATA};
use clean_slate_native_abi::storage_session::{
    ServiceNextArgs, SessionEnd, OBJECT_SERVICE_NEXT_GOT_SESSION_END,
};

use crate::limits::PROCESS_REGISTRY_CAPACITY;
use crate::service::block_bridge::BlockCounts;

use super::*;

/// The boot epoch the storage service reported in this kernel boot; `None` until it does.
static STORAGE_BOOT_EPOCH: GlobalCell<Option<u64>> = GlobalCell::new(None);

fn boot_epoch_mut() -> &'static mut Option<u64> {
    unsafe { &mut *STORAGE_BOOT_EPOCH.get() }
}

/// The boot epoch to hand a storage-service instance starting now: `None` until one was
/// reported in this kernel boot.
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
/// use of the role and changes nothing; so is (L4) a report from an instance that already
/// asked `SERVICE_NEXT`, in either mode (`EINVAL`). The accepted report is logged once.
pub(crate) fn report_boot_epoch(holder: HolderId, raw_role: u64, epoch: u64) -> u64 {
    if let Err(error) = authorize_role_for(holder, raw_role) {
        log_deny(holder, OBJECT_SERVICE_ROLE_ID, 0, error);
        return error.syscall_status();
    }
    // L4: an instance that already asked `SERVICE_NEXT` (in either mode) has taken work, so
    // it reports too late: the epoch must be known before any request reaches it.
    let took_work = queue_mut().sessions.mode_of(holder).is_some();
    let status = accept_boot_epoch(boot_epoch_mut(), epoch, took_work);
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

/// Takes `epoch` as the boot's epoch if none was reported and the reporter has taken no work
/// (`took_work`): 0, or the status of the refusal.
fn accept_boot_epoch(reported: &mut Option<u64>, epoch: u64, took_work: bool) -> u64 {
    if epoch == 0 || took_work {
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

/// #710: how many sessions the kernel tracks at once: twice the process registry, so with every
/// registered process's session live the table still holds as many ended ones (module
/// documentation, the bound). One entry is kept for the audit service ([`SessionEnds::admit`]).
pub(super) const SESSION_ENDS_CAPACITY: usize = 2 * PROCESS_REGISTRY_CAPACITY;

// The ordering argument counts one request per client: see the module documentation.
const _: () = assert!(OBJECT_CLIENT_SLOTS == 1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Free,
    /// The client instance lives. `served`: a storage-service instance asking for session
    /// ends took one of its requests.
    Live {
        served: bool,
    },
    /// The client instance is gone. `after`: the request of the session that was in service
    /// when it went, and the storage-service instance that had it, until that instance
    /// completes it or exits. `taken_by`: the storage-service instance it was handed to, until
    /// that instance is done with it or exits.
    Ended {
        after: Option<(u64, HolderId)>,
        taken_by: Option<HolderId>,
    },
}

#[derive(Clone, Copy, Debug)]
struct Entry {
    phase: Phase,
    holder: HolderId,
    session: u64,
    /// The audit service's session (M3).
    audit: bool,
}

impl Entry {
    const FREE: Self = Self {
        phase: Phase::Free,
        holder: HolderId(0),
        session: 0,
        audit: false,
    };
}

/// #710: the sessions the storage service is told the end of (module documentation).
pub(super) struct SessionEnds {
    entries: [Entry; SESSION_ENDS_CAPACITY],
    /// Each storage-service instance that asked `SERVICE_NEXT`, with the mode it chose at its
    /// first call that was not refused (whether it takes session ends), kept until it exits
    /// ([`Self::fix_mode`]). Keyed per instance, so the rule holds whatever the number of role
    /// holders; an instance is a live process, so there are at most as many as the registry.
    modes: [Option<ServiceMode>; PROCESS_REGISTRY_CAPACITY],
}

/// A storage-service instance that asked `SERVICE_NEXT`.
#[derive(Clone, Copy, Debug)]
struct ServiceMode {
    service: HolderId,
    takes_session_ends: bool,
    /// Its block requests since, if it takes session ends ([`SessionEnds::block_counts`]).
    blocks: BlockCounts,
}

impl SessionEnds {
    pub(super) const fn new() -> Self {
        Self {
            entries: [Entry::FREE; SESSION_ENDS_CAPACITY],
            modes: [None; PROCESS_REGISTRY_CAPACITY],
        }
    }

    /// The mode `service` chose, if it asked `SERVICE_NEXT` and was not refused.
    pub(super) fn mode_of(&self, service: HolderId) -> Option<bool> {
        self.modes
            .iter()
            .flatten()
            .find(|mode| mode.service == service)
            .map(|mode| mode.takes_session_ends)
    }

    /// #550: where `service`'s block requests are counted instead of logged; `None` unless it
    /// takes session ends. Kept until it exits, as its mode is.
    pub(super) fn block_counts(&mut self, service: HolderId) -> Option<&mut BlockCounts> {
        self.modes
            .iter_mut()
            .flatten()
            .find(|mode| mode.service == service && mode.takes_session_ends)
            .map(|mode| &mut mode.blocks)
    }

    /// `service` asks `SERVICE_NEXT` taking session ends or not: whether that is the mode it
    /// chose at its first call. A new instance chooses; an instance never switches, so one
    /// that serves sessions was handed nothing before it first asked for session ends, which
    /// needs a boot epoch ([`service_next_for`]).
    fn fix_mode(&mut self, service: HolderId, takes_session_ends: bool) -> bool {
        if let Some(mode) = self.mode_of(service) {
            return mode == takes_session_ends;
        }
        let Some(free) = self.modes.iter_mut().find(|mode| mode.is_none()) else {
            return false;
        };
        *free = Some(ServiceMode {
            service,
            takes_session_ends,
            blocks: BlockCounts::default(),
        });
        true
    }

    fn live(&mut self, holder: HolderId) -> Option<&mut Entry> {
        self.entries
            .iter_mut()
            .find(|entry| matches!(entry.phase, Phase::Live { .. }) && entry.holder == holder)
    }

    /// A v2 request of `holder`'s session `session` is being admitted (`audit`: it is the
    /// audit service's, in the slot kept for it): whether the session has an entry, made now
    /// in a free one if it had none. A session that has its entry is always admitted. A new
    /// one is refused (`false`) when no entry is free; one entry is kept for the audit
    /// service while it has no live session (M3), so only its new session may take the last
    /// free one. Session 0 (a caller with no registered instance) is never tracked.
    pub(super) fn admit(&mut self, holder: HolderId, session: u64, audit: bool) -> bool {
        if session == 0 {
            return true;
        }
        if let Some(entry) = self.live(holder) {
            return entry.session == session;
        }
        let free = self
            .entries
            .iter()
            .filter(|entry| entry.phase == Phase::Free)
            .count();
        let audit_live = self
            .entries
            .iter()
            .any(|entry| entry.audit && matches!(entry.phase, Phase::Live { .. }));
        if free <= usize::from(!audit && !audit_live) {
            return false;
        }
        let Some(entry) = self
            .entries
            .iter_mut()
            .find(|entry| entry.phase == Phase::Free)
        else {
            return false;
        };
        *entry = Entry {
            phase: Phase::Live { served: false },
            holder,
            session,
            audit,
        };
        true
    }

    /// A storage-service instance asking for session ends took a request of `holder`'s
    /// session `session`.
    pub(super) fn served(&mut self, holder: HolderId, session: u64) {
        if let Some(entry) = self.live(holder) {
            if entry.session == session {
                entry.phase = Phase::Live { served: true };
            }
        }
    }

    /// `holder` is exiting, with request `in_service` of it in service (and the instance that
    /// has it), if any: its session ends, or is forgotten if no instance asking for session
    /// ends took a request of it. Whether an end is ready to hand out now.
    ///
    /// L-a: the end waits on the request only while the instance that has it lives. Every
    /// instance that took a request has a recorded mode until its exit ([`Self::holder_gone`]),
    /// so a server with none is gone, and the request will never be completed: waiting on it
    /// would pin the end for the rest of the boot (possible if that instance's role was revoked
    /// before its exit, so the role-gated requeue skipped it). Nothing is handed out by this:
    /// the request's slot is freed with its client here, and no request goes to anyone.
    pub(super) fn holder_exit(
        &mut self,
        holder: HolderId,
        in_service: Option<(u64, HolderId)>,
    ) -> bool {
        let in_service = in_service.filter(|(_, server)| self.mode_of(*server).is_some());
        let Some(entry) = self.live(holder) else {
            return false;
        };
        if entry.phase != (Phase::Live { served: true }) {
            *entry = Entry::FREE;
            return false;
        }
        entry.phase = Phase::Ended {
            after: in_service,
            taken_by: None,
        };
        in_service.is_none()
    }

    /// The storage service completed `request_id` (or tried to: the slot may be gone): an
    /// ended session waiting for it waits no longer. The caller is the service itself, so no
    /// wake is needed for its next `SERVICE_NEXT` to see it.
    pub(super) fn request_done(&mut self, request_id: u64) {
        for entry in &mut self.entries {
            if let Phase::Ended { after, .. } = &mut entry.phase {
                if after.is_some_and(|(waited, _)| waited == request_id) {
                    *after = None;
                }
            }
        }
    }

    /// `holder` is exiting, whatever it holds or held (L2: not gated on the role, which a path
    /// may have revoked first): the requests it had in service went with it, the session ends
    /// it was handed and never finished go back to be handed out again, and its mode is
    /// forgotten. Whether an end is ready to hand out now.
    pub(super) fn holder_gone(&mut self, holder: HolderId) -> bool {
        for mode in &mut self.modes {
            if mode.is_some_and(|mode| mode.service == holder) {
                *mode = None;
            }
        }
        let mut ready = false;
        for entry in &mut self.entries {
            if let Phase::Ended { after, taken_by } = &mut entry.phase {
                if after.is_some_and(|(_, server)| server == holder) {
                    *after = None;
                }
                if *taken_by == Some(holder) {
                    *taken_by = None;
                }
                ready |= after.is_none() && taken_by.is_none();
            }
        }
        ready
    }

    /// A session end ready for `service`, now handed to it: ended, waiting for no request, and
    /// held by no instance.
    pub(super) fn take(&mut self, service: HolderId) -> Option<SessionEnd> {
        let entry = self.entries.iter_mut().find(|entry| {
            entry.phase
                == Phase::Ended {
                    after: None,
                    taken_by: None,
                }
        })?;
        entry.phase = Phase::Ended {
            after: None,
            taken_by: Some(service),
        };
        Some(SessionEnd {
            holder: entry.holder.0,
            session: entry.session,
        })
    }

    /// `service` could not be given the session end `session` it was handed: it goes back.
    fn give_back(&mut self, service: HolderId, session: u64) {
        let held = Phase::Ended {
            after: None,
            taken_by: Some(service),
        };
        for entry in &mut self.entries {
            if entry.session == session && entry.phase == held {
                entry.phase = Phase::Ended {
                    after: None,
                    taken_by: None,
                };
            }
        }
    }

    /// `service` is done with the session end `session` it was handed: the kernel forgets it.
    /// `false` if `service` holds no such session end.
    pub(super) fn done(&mut self, service: HolderId, session: u64) -> bool {
        let held = Phase::Ended {
            after: None,
            taken_by: Some(service),
        };
        let Some(entry) = self
            .entries
            .iter_mut()
            .find(|entry| entry.session == session && entry.phase == held)
        else {
            return false;
        };
        *entry = Entry::FREE;
        true
    }

    /// Entries in use, live or ended.
    #[cfg(any(test, clean_slate_userspace_selftest = "slatefs-service"))]
    pub(super) fn occupied(&self) -> usize {
        self.entries
            .iter()
            .filter(|entry| entry.phase != Phase::Free)
            .count()
    }

    /// Ended entries, handed out or not.
    #[cfg(test)]
    pub(super) fn ended(&self) -> usize {
        self.entries
            .iter()
            .filter(|entry| matches!(entry.phase, Phase::Ended { .. }))
            .count()
    }
}

/// [`SessionEnds::block_counts`] of the kernel's table, for the block bridge.
pub(crate) fn block_counts(service: HolderId) -> Option<&'static mut BlockCounts> {
    queue_mut().sessions.block_counts(service)
}

/// How many sessions the kernel's table holds, live or ended.
#[cfg(clean_slate_userspace_selftest = "slatefs-service")]
pub(crate) fn tracked_sessions() -> usize {
    queue_mut().sessions.occupied()
}

/// What `OBJECT_SUBOP_SERVICE_NEXT` hands the storage service.
// One value, handed back once and written out at once; boxing it needs an allocator.
#[allow(clippy::large_enum_variant)]
pub(super) enum ServiceNext {
    Request(ObjectServiceRequest, Option<StagedBytes>),
    SessionEnd(SessionEnd),
}

/// What `OBJECT_SUBOP_SERVICE_NEXT` hands `service`, asking with `r9` = `flags`
/// ([`ServiceNextArgs`]): in mode 0 the next request; in mode
/// `OBJECT_SERVICE_NEXT_SESSION_ENDS` a session end ready for it before
/// any request, and only once a boot epoch was reported (`ENODATA` before); any other mode
/// `EINVAL`. The deadline above the mode is the caller's (`handle_service_next`) and changes
/// nothing here. Requests are never held back for session ends: on a full volume a client's
/// request may be what lets the service finish one. An instance keeps the mode of its first call
/// that passed those checks: a call in the other mode is `EINVAL`, so an instance asking for
/// session ends was handed no request, requeued or new, before the boot had an epoch. `None`
/// when there is nothing to hand.
pub(super) fn service_next_for(service: HolderId, flags: u64) -> Result<Option<ServiceNext>, u64> {
    let takes_session_ends = match ServiceNextArgs::decode(flags) {
        Some(args) => args.takes_session_ends,
        None => return Err(SYSCALL_EINVAL),
    };
    if takes_session_ends && reported_storage_boot_epoch().is_none() {
        return Err(STATUS_ENODATA);
    }
    let queue = queue_mut();
    if !queue.sessions.fix_mode(service, takes_session_ends) {
        return Err(SYSCALL_EINVAL);
    }
    if takes_session_ends {
        if let Some(end) = queue.sessions.take(service) {
            return Ok(Some(ServiceNext::SessionEnd(end)));
        }
    }
    Ok(queue
        .next_request(takes_session_ends, service)
        .map(|(request, staged)| ServiceNext::Request(request, staged)))
}

/// `service` asks `SERVICE_NEXT` with nothing to be handed, which fixes its mode.
#[cfg(test)]
pub(crate) fn ask_service_next_for_test(service: HolderId, takes_session_ends: bool) {
    let args = ServiceNextArgs {
        takes_session_ends,
        deadline_us: None,
    };
    assert!(matches!(service_next_for(service, args.encode()), Ok(None)));
}

/// Hands `service` its next work for `OBJECT_SUBOP_SERVICE_NEXT` (`flags` = `r9`; `out` the
/// frame, already checked writable; `staging`, `staging_len` the staging area): `Some` with
/// what the call returns, `None` when there is nothing to hand. A request whose staged input or
/// frame cannot be written goes back to pending (L3), so it is never stranded in service; a
/// session end whose frame cannot be written goes back too ([`hand_session_end`]).
pub(super) fn serve_next(
    service: HolderId,
    flags: u64,
    out: u64,
    staging: u64,
    staging_len: u64,
) -> Option<u64> {
    let next = match service_next_for(service, flags) {
        Ok(next) => next?,
        Err(status) => return Some(status),
    };
    let (request, staged) = match next {
        ServiceNext::SessionEnd(end) => return Some(hand_session_end(service, out, end)),
        ServiceNext::Request(request, staged) => (request, staged),
    };
    // #537: a v2 request's input is copied in, before any completion is written.
    let staged_write =
        staged.filter(|_| matches!(request.op, OBJECT_OP_WRITE_AT | OBJECT_OP_V2_REQUEST));
    if let Some(staged) = staged_write {
        if copy_buffer_to_staging(staged, staging, staging_len).is_err() {
            queue_mut().return_to_pending(request.request_id);
            return Some(SYSCALL_EINVAL);
        }
    }
    match copy_to_user(out, &request.encode()) {
        Ok(()) => Some(1),
        Err(_) => {
            queue_mut().return_to_pending(request.request_id);
            Some(SYSCALL_EINVAL)
        }
    }
}

/// Writes the session end `end` into `service`'s frame at `out`: what `SERVICE_NEXT` returns.
/// A frame it cannot write gives the session end back, so no instance loses one it never saw.
pub(super) fn hand_session_end(service: HolderId, out: u64, end: SessionEnd) -> u64 {
    match copy_to_user(out, &clean_slate_service_fixtures::encode_session_end(end)) {
        Ok(()) => {
            #[cfg(clean_slate_userspace_selftest = "slatefs-service")]
            crate::selftest::slatefs_service::on_session_end_handed(end.session);
            OBJECT_SERVICE_NEXT_GOT_SESSION_END
        }
        Err(_) => {
            queue_mut().sessions.give_back(service, end.session);
            SYSCALL_EINVAL
        }
    }
}

/// `OBJECT_SUBOP_SESSION_END_DONE`: `rsi` = service role handle, `rdx` = the session number.
pub(super) fn handle_session_end_done(frame: &mut SyscallContext) {
    let holder = match current_holder() {
        Ok(holder) => holder,
        Err(_) => {
            frame.rax = SYSCALL_EACCES;
            return;
        }
    };
    frame.rax = session_end_done(holder, frame.rsi, frame.rdx);
}

/// `holder` is done with the session end `session` it took, through its role handle
/// `raw_role`: the role check audited and its refusal logged as every role use's is. 0, or
/// `EINVAL` when `holder` holds no such session end.
pub(super) fn session_end_done(holder: HolderId, raw_role: u64, session: u64) -> u64 {
    if let Err(error) = authorize_role_for(holder, raw_role) {
        log_deny(holder, OBJECT_SERVICE_ROLE_ID, 0, error);
        return error.syscall_status();
    }
    #[cfg(feature = "slatefs-memory-self-test")]
    if crate::selftest::slatefs_feeder::session_end_done(session) {
        return 0;
    }
    let done = queue_mut().sessions.done(holder, session);
    #[cfg(clean_slate_userspace_selftest = "slatefs-service")]
    crate::selftest::slatefs_service::on_session_end_done(session, done);
    if done {
        0
    } else {
        SYSCALL_EINVAL
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clean_slate_capability::syscall_abi::SYSCALL_ESTALE;
    use clean_slate_capability::AuditOutcome;
    use clean_slate_native_abi::storage_session::OBJECT_SERVICE_NEXT_SESSION_ENDS;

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

    const CLIENT_A: HolderId = HolderId(81);
    const SVC_A: HolderId = HolderId(91);
    const SVC_B: HolderId = HolderId(92);

    fn end(holder: HolderId, session: u64) -> SessionEnd {
        SessionEnd {
            holder: holder.0,
            session,
        }
    }

    /// A session of `holder` the service took a request of.
    fn served(table: &mut SessionEnds, holder: HolderId, session: u64) {
        assert!(table.admit(holder, session, false));
        table.served(holder, session);
    }

    /// #710: a client that exits (or is killed: both paths run the same teardown hook) after
    /// the service took a request of its session: the session end is handed to the service
    /// once, stays the kernel's until the service is done with it, and then is gone. Nothing
    /// is handed while the session lives.
    #[test]
    fn a_session_end_is_handed_once_after_the_exit_and_kept_until_done() {
        let mut table = SessionEnds::new();
        served(&mut table, CLIENT_A, 5);
        // Another request of the same live session: the same entry.
        assert!(table.admit(CLIENT_A, 5, false));
        assert_eq!(table.occupied(), 1);
        assert_eq!(table.take(SVC_A), None, "nothing for a live session");
        assert!(table.holder_exit(CLIENT_A, None));
        assert_eq!(table.take(SVC_A), Some(end(CLIENT_A, 5)));
        assert_eq!(table.take(SVC_A), None, "at most once per instance");
        assert_eq!(table.occupied(), 1, "kept until done");
        assert!(!table.done(SVC_B, 5), "not another instance's to finish");
        assert!(!table.done(SVC_A, 6));
        assert!(table.done(SVC_A, 5));
        assert!(!table.done(SVC_A, 5), "once");
        assert_eq!(table.occupied(), 0);
        assert_eq!(table.take(SVC_A), None);
        // Its exit again (a second teardown) ends nothing.
        assert!(!table.holder_exit(CLIENT_A, None));
        #[cfg(clean_slate_system_init)]
        assert!(crate::process::domain::exit_paths_run(
            crate::process::domain::TeardownHook::ObjectQueues
        ));
    }

    /// #710: a session no instance taking session ends served (a client that never used v2
    /// has no entry; one whose requests only a service before #710 took, or none, has one
    /// until its exit) ends with nothing handed out.
    #[test]
    fn a_session_the_service_never_served_ends_with_nothing_handed_out() {
        let mut table = SessionEnds::new();
        assert!(!table.holder_exit(CLIENT_A, None), "never used v2");
        assert!(table.admit(CLIENT_A, 5, false));
        assert!(!table.holder_exit(CLIENT_A, Some((3, SVC_A))));
        assert_eq!(table.take(SVC_A), None);
        assert_eq!(table.occupied(), 0);
        // Session 0 (no registered instance) is never tracked.
        assert!(table.admit(HolderId(82), 0, false));
        table.served(HolderId(82), 0);
        assert_eq!(table.occupied(), 0);
        assert!(!table.holder_exit(HolderId(82), None));
    }

    /// #710: a session end waits for the request of the session the service had in service
    /// when the client went (it was reclaimed with the client): handed out after the service
    /// completes that request, not before, and not on another request's completion.
    #[test]
    fn a_session_end_waits_for_the_request_in_service() {
        let mut table = SessionEnds::new();
        assert!(table.fix_mode(SVC_A, true));
        served(&mut table, CLIENT_A, 5);
        assert!(!table.holder_exit(CLIENT_A, Some((40, SVC_A))));
        assert_eq!(table.take(SVC_A), None);
        table.request_done(41);
        table.request_done(0);
        assert_eq!(table.take(SVC_A), None);
        table.request_done(40);
        assert_eq!(table.take(SVC_A), Some(end(CLIENT_A, 5)));
    }

    /// L-a: the instance that had the request in service is gone (and its exit found nothing
    /// to release: the client had not exited yet) before the client exits: the end waits on
    /// nothing and is ready at once, instead of waiting for a completion that can never come.
    #[test]
    fn an_end_never_waits_on_a_request_whose_server_is_gone() {
        let mut table = SessionEnds::new();
        assert!(table.fix_mode(SVC_A, true));
        served(&mut table, CLIENT_A, 5);
        assert!(!table.holder_gone(SVC_A));
        assert!(table.holder_exit(CLIENT_A, Some((40, SVC_A))));
        assert_eq!(table.take(SVC_B), Some(end(CLIENT_A, 5)));
    }

    /// #710: the storage service restarts. A session end its first instance held and never
    /// finished goes back and is handed to the next instance (once); one waiting on a request
    /// the first instance had in service waits no longer, the request having died with it;
    /// the old instance can no longer finish it.
    #[test]
    fn a_session_end_survives_a_service_restart() {
        let mut table = SessionEnds::new();
        assert!(table.fix_mode(SVC_A, true));
        served(&mut table, CLIENT_A, 5);
        served(&mut table, HolderId(83), 6);
        assert!(table.holder_exit(CLIENT_A, None));
        assert!(!table.holder_exit(HolderId(83), Some((12, SVC_A))));
        assert_eq!(table.take(SVC_A), Some(end(CLIENT_A, 5)));
        table.holder_gone(SVC_A);
        assert!(!table.done(SVC_A, 5));
        let mut handed = [table.take(SVC_B), table.take(SVC_B)];
        handed.sort_by_key(|end| end.map(|end| end.session));
        assert_eq!(handed, [Some(end(CLIENT_A, 5)), Some(end(HolderId(83), 6))]);
        assert_eq!(table.take(SVC_B), None);
        // Another instance's exit gives back nothing of B's.
        table.holder_gone(SVC_A);
        assert_eq!(table.take(SVC_B), None);
        assert!(table.done(SVC_B, 5) && table.done(SVC_B, 6));
        assert_eq!(table.occupied(), 0);
    }

    /// #710: the table on its own (the queue-level test is
    /// `a_service_that_never_acknowledges_refuses_new_sessions_only`): the table never
    /// overflows, a new session is refused when it is full while a live one goes on, the last
    /// free entry is kept for the audit service, finished ends free entries, and a storm with
    /// the service keeping up stays small.
    #[test]
    fn the_session_table_is_bounded_under_a_start_and_end_storm() {
        let mut table = SessionEnds::new();
        // A live session first, then ended sessions to the bound.
        served(&mut table, HolderId(1000), 1);
        for session in 2..SESSION_ENDS_CAPACITY as u64 {
            served(&mut table, HolderId(1000 + session), session);
            table.holder_exit(HolderId(1000 + session), None);
        }
        // One entry short of full: the last is kept for the audit service (M3).
        assert_eq!(table.occupied(), SESSION_ENDS_CAPACITY - 1);
        assert_eq!(table.ended(), SESSION_ENDS_CAPACITY - 2);
        assert!(
            !table.admit(HolderId(5000), 5000, false),
            "a new session waits"
        );
        assert!(
            table.admit(HolderId(7000), 7000, true),
            "the audit service's"
        );
        assert_eq!(table.occupied(), SESSION_ENDS_CAPACITY);
        assert!(
            !table.admit(HolderId(7001), 7001, true),
            "nothing past full"
        );
        assert!(
            table.admit(HolderId(7000), 7000, true),
            "its live session goes on"
        );
        assert!(!table.admit(HolderId(5001), 5001, false));
        assert!(
            table.admit(HolderId(1000), 1, false),
            "the live session goes on"
        );
        assert_eq!(table.occupied(), SESSION_ENDS_CAPACITY);
        // The service takes and finishes one: one new session gets in.
        let taken = table.take(SVC_A).unwrap();
        assert!(
            !table.admit(HolderId(5000), 5000, false),
            "taken is not done"
        );
        assert!(table.done(SVC_A, taken.session));
        assert!(table.admit(HolderId(5000), 5000, false));
        assert!(!table.admit(HolderId(5001), 5001, false));
        // The audit service exits: its entry is kept for its next instance, not taken by
        // another new session.
        table.holder_exit(HolderId(7000), None);
        assert!(
            !table.admit(HolderId(5001), 5001, false),
            "kept for the audit service"
        );
        assert!(table.admit(HolderId(7001), 7001, true));
        table.holder_exit(HolderId(7001), None);
        // The rest drained, the storm: 100,000 sessions, each served, ended and finished.
        while let Some(taken) = table.take(SVC_A) {
            assert!(table.done(SVC_A, taken.session));
        }
        let mut most = 0;
        for session in 10_000..110_000u64 {
            let holder = HolderId(session);
            served(&mut table, holder, session);
            table.holder_exit(holder, None);
            most = most.max(table.occupied());
            let taken = table.take(SVC_A).unwrap();
            assert_eq!(taken, end(holder, session));
            assert!(table.done(SVC_A, session));
        }
        assert!(most <= 3, "{most}");
        assert_eq!(table.occupied(), 2, "the two live sessions");
        assert_eq!(table.ended(), 0);
    }

    /// #710: `SERVICE_NEXT` hands session ends only to a caller that asks with
    /// `OBJECT_SERVICE_NEXT_SESSION_ENDS`, only once a boot epoch was reported, and before any
    /// request; any other `r9` is refused; a caller asking with 0 never sees one.
    #[test]
    fn session_ends_go_only_to_a_caller_that_asks_and_before_requests() {
        let service = role(SERVICE);
        queue_mut().sessions.admit(CLIENT_A, 5, false);
        queue_mut().sessions.served(CLIENT_A, 5);
        queue_mut().sessions.holder_exit(CLIENT_A, None);
        queue_mut()
            .submit(HolderId(84), OBJECT_OP_READ, 0x5100_0000, 0, &[])
            .unwrap();
        for flags in [2, 3, u64::MAX] {
            assert!(matches!(
                service_next_for(HolderId(SERVICE), flags),
                Err(SYSCALL_EINVAL)
            ));
        }
        assert!(matches!(
            service_next_for(HolderId(SERVICE), OBJECT_SERVICE_NEXT_SESSION_ENDS),
            Err(STATUS_ENODATA)
        ));
        assert_eq!(report_boot_epoch(HolderId(SERVICE), service, 3), 0);
        match service_next_for(HolderId(SERVICE), OBJECT_SERVICE_NEXT_SESSION_ENDS) {
            Ok(Some(ServiceNext::SessionEnd(handed))) => assert_eq!(handed, end(CLIENT_A, 5)),
            _ => panic!("the session end first"),
        }
        // The request comes next, whether or not the service is done with the end.
        match service_next_for(HolderId(SERVICE), OBJECT_SERVICE_NEXT_SESSION_ENDS) {
            Ok(Some(ServiceNext::Request(request, _))) => assert_eq!(request.op, OBJECT_OP_READ),
            _ => panic!("then the request"),
        }
        assert!(matches!(
            service_next_for(HolderId(SERVICE), OBJECT_SERVICE_NEXT_SESSION_ENDS),
            Ok(None)
        ));
        // Another end, given back, goes to a caller asking with 0 never (another instance:
        // this one keeps its mode).
        queue_mut().sessions.admit(CLIENT_A, 6, false);
        queue_mut().sessions.served(CLIENT_A, 6);
        queue_mut().sessions.holder_exit(CLIENT_A, None);
        assert_eq!(
            queue_mut().sessions.take(HolderId(SERVICE)),
            Some(end(CLIENT_A, 6))
        );
        queue_mut().sessions.give_back(HolderId(SERVICE), 6);
        assert!(matches!(service_next_for(HolderId(RESTARTED), 0), Ok(None)));
        assert_eq!(
            queue_mut().sessions.take(HolderId(SERVICE)),
            Some(end(CLIENT_A, 6))
        );
    }

    /// #710: no client can make or take a session end. Taking needs `SERVICE_NEXT`, whose role
    /// check comes before anything is handed; finishing one needs the role (audited); a
    /// completion naming request 0 (the frame's) or any request finishes none; no submit op
    /// is the session end's.
    #[test]
    fn no_client_makes_takes_or_finishes_a_session_end() {
        let service = role(SERVICE);
        assert_eq!(report_boot_epoch(HolderId(SERVICE), service, 3), 0);
        queue_mut().sessions.admit(CLIENT_A, 5, false);
        queue_mut().sessions.served(CLIENT_A, 5);
        queue_mut().sessions.holder_exit(CLIENT_A, None);
        assert_eq!(
            queue_mut().sessions.take(HolderId(SERVICE)),
            Some(end(CLIENT_A, 5))
        );
        // A client with its own capability, or naming the service's handle: refused at the
        // role check, which is audited; the session end stays the service's.
        let client = crate::capability::grant_root(
            HolderId(CLIENT),
            ResourceRef::object(directory::HOME_DIRECTORY_ID),
            Rights::READ,
        )
        .unwrap()
        .encode();
        for (at, handle) in [client, service].into_iter().enumerate() {
            assert_ne!(session_end_done(HolderId(CLIENT), handle, 5), 0);
            assert_eq!(refused_uses(CLIENT), at as u64 + 1);
        }
        // A completion carries none: request 0 is no request.
        assert_eq!(
            queue_mut().service_complete(0, 0, &[]),
            Err(SyscallQueueError::InvalidRequest)
        );
        queue_mut().sessions.request_done(0);
        assert_eq!(queue_mut().sessions.take(HolderId(SERVICE)), None);
        assert_eq!(session_end_done(HolderId(SERVICE), service, 5), 0);
        assert_eq!(
            session_end_done(HolderId(SERVICE), service, 5),
            SYSCALL_EINVAL
        );
        // The session end's op is no op a submit authorises.
        assert_eq!(
            required_rights(clean_slate_native_abi::storage_session::OBJECT_OP_SESSION_END),
            None
        );
        // `SERVICE_NEXT` checks the role before it asks for anything to hand, and a caller
        // that is no process is refused at the done sub-operation.
        let code = include_str!("object.rs");
        let body = code
            .split("fn handle_service_next(")
            .nth(1)
            .unwrap()
            .split("fn stop_requested_for(")
            .next()
            .unwrap();
        let role_check = body.find("authorize_service_role(frame.rsi)").unwrap();
        let next = body.find("session::serve_next(holder, frame.r9").unwrap();
        assert!(role_check < next);
        let mut frame = frame(OBJECT_SUBOP_SESSION_END_DONE, service, 5, 0);
        handle_syscall(&mut frame);
        assert_eq!(frame.rax, SYSCALL_EACCES);
    }

    /// #709 ordering, as far as the kernel holds it: an instance asking for session ends (the
    /// path that serves sessions) is handed nothing, not even a request requeued from a dead
    /// instance, while the boot has no epoch, and it can never have taken one the other way
    /// first, since an instance keeps the mode of its first `SERVICE_NEXT`. A later instance,
    /// handed the epoch in its bootstrap, is served at once. A service that never asks for
    /// session ends (v4) is served as before, epoch or not.
    #[test]
    fn an_instance_serving_sessions_takes_nothing_before_the_boot_epoch() {
        let ends = OBJECT_SERVICE_NEXT_SESSION_ENDS;
        let first = queue_mut()
            .submit(HolderId(84), OBJECT_OP_READ, 0x5100_0000, 0, &[])
            .unwrap();
        // A dead instance had it in service: requeued.
        queue_mut().service_next().unwrap();
        assert_eq!(queue_mut().requeue_in_service(), 1);
        let service = role(SERVICE);
        for _ in 0..2 {
            assert!(matches!(
                service_next_for(HolderId(SERVICE), ends),
                Err(STATUS_ENODATA)
            ));
        }
        assert!(queue_mut()
            .slots
            .iter()
            .any(|slot| slot.request_id == first && slot.state == SlotState::Pending));
        assert_eq!(report_boot_epoch(HolderId(SERVICE), service, 7), 0);
        match service_next_for(HolderId(SERVICE), ends) {
            Ok(Some(ServiceNext::Request(request, _))) => assert_eq!(request.request_id, first),
            _ => panic!("the requeued request, once the epoch is reported"),
        }
        // Its mode is fixed: no request the other way.
        assert!(matches!(
            service_next_for(HolderId(SERVICE), 0),
            Err(SYSCALL_EINVAL)
        ));

        // The next instance (handed the epoch) asks for session ends at once.
        queue_mut().sessions.holder_gone(HolderId(SERVICE));
        let second = queue_mut()
            .submit(HolderId(85), OBJECT_OP_READ, 0x5100_0000, 0, &[])
            .unwrap();
        match service_next_for(HolderId(RESTARTED), ends) {
            Ok(Some(ServiceNext::Request(request, _))) => assert_eq!(request.request_id, second),
            _ => panic!("served at once"),
        }

        // A v4 instance never asks: served whatever the epoch; it cannot switch either.
        queue_mut().sessions.holder_gone(HolderId(RESTARTED));
        queue_mut().reclaim_for_holder(HolderId(84));
        queue_mut().reclaim_for_holder(HolderId(85));
        let third = queue_mut()
            .submit(HolderId(86), OBJECT_OP_READ, 0x5100_0000, 0, &[])
            .unwrap();
        match service_next_for(HolderId(SERVICE + 10), 0) {
            Ok(Some(ServiceNext::Request(request, _))) => assert_eq!(request.request_id, third),
            _ => panic!("the v4 path"),
        }
        assert!(matches!(
            service_next_for(HolderId(SERVICE + 10), ends),
            Err(SYSCALL_EINVAL)
        ));
    }

    /// #709: a v4 instance (never asks for session ends, never reports) is served before any
    /// epoch exists, exactly as before.
    #[test]
    fn the_v4_path_needs_no_boot_epoch() {
        assert_eq!(reported_storage_boot_epoch(), None);
        let request_id = queue_mut()
            .submit(HolderId(84), OBJECT_OP_READ, 0x5100_0000, 0, &[])
            .unwrap();
        match service_next_for(HolderId(SERVICE), 0) {
            Ok(Some(ServiceNext::Request(request, _))) => {
                assert_eq!(request.request_id, request_id)
            }
            _ => panic!("served"),
        }
    }

    /// An address no user pointer can have: a copy to it fails before any page walk.
    const UNWRITABLE: u64 = 0xFFFF_8000_0000_0000;

    /// M1: the `r9` wiring of `SERVICE_NEXT`, through `serve_next`, what the handler runs once
    /// it has checked the frame pointer and the role (the handler itself cannot run on the host:
    /// checking a user pointer walks the page tables, which reads `CR3`, a privileged
    /// instruction there; `handle_service_next_checks_then_serves` pins its order). `r9` = 2 is
    /// refused, `r9` = 1 before an epoch is `ENODATA`, and neither hands anything.
    #[test]
    fn serve_next_reads_r9_as_the_mode() {
        let request_id = queue_mut()
            .submit(HolderId(84), OBJECT_OP_READ, 0x5100_0000, 0, &[])
            .unwrap();
        let pending = || {
            queue_mut()
                .slots
                .iter()
                .any(|slot| slot.request_id == request_id && slot.state == SlotState::Pending)
        };
        assert_eq!(
            serve_next(HolderId(SERVICE), 2, UNWRITABLE, 0, 0),
            Some(SYSCALL_EINVAL)
        );
        assert_eq!(
            serve_next(
                HolderId(SERVICE),
                OBJECT_SERVICE_NEXT_SESSION_ENDS,
                UNWRITABLE,
                0,
                0
            ),
            Some(STATUS_ENODATA)
        );
        assert!(pending(), "nothing handed");
        assert_eq!(queue_mut().sessions.mode_of(HolderId(SERVICE)), None);
    }

    /// M1, L3: a request whose frame cannot be written goes back to pending, so it is handed
    /// again and never stranded in service; a session end whose frame cannot be written goes
    /// back too, to be handed again (to the same instance: it never saw it).
    #[test]
    fn what_serve_next_cannot_write_goes_back() {
        let service = role(SERVICE);
        assert_eq!(report_boot_epoch(HolderId(SERVICE), service, 3), 0);
        let request_id = queue_mut()
            .submit(HolderId(84), OBJECT_OP_READ, 0x5100_0000, 0, &[])
            .unwrap();
        let ends = OBJECT_SERVICE_NEXT_SESSION_ENDS;
        assert_eq!(
            serve_next(HolderId(SERVICE), ends, UNWRITABLE, 0, 0),
            Some(SYSCALL_EINVAL)
        );
        assert!(queue_mut()
            .slots
            .iter()
            .any(|slot| slot.request_id == request_id && slot.state == SlotState::Pending));
        match service_next_for(HolderId(SERVICE), ends) {
            Ok(Some(ServiceNext::Request(request, _))) => {
                assert_eq!(request.request_id, request_id)
            }
            _ => panic!("handed again"),
        }
        queue_mut().reclaim_for_holder(HolderId(84));

        queue_mut().sessions.admit(CLIENT_A, 5, false);
        queue_mut().sessions.served(CLIENT_A, 5);
        queue_mut().sessions.holder_exit(CLIENT_A, None);
        assert_eq!(
            serve_next(HolderId(SERVICE), ends, UNWRITABLE, 0, 0),
            Some(SYSCALL_EINVAL)
        );
        assert_eq!(
            queue_mut().sessions.take(HolderId(SERVICE)),
            Some(end(CLIENT_A, 5)),
            "given back"
        );
    }

    /// #550: a deadline above the mode byte changes neither the mode nor what is handed: the
    /// epoch gate, the refusal of a bad mode (which hands nothing and fixes no mode), the mode an
    /// instance keeps, and the session end that goes before the request all hold with one.
    #[test]
    fn a_deadline_above_the_mode_changes_nothing_that_is_handed() {
        let next = |service, takes_session_ends, deadline_us| {
            let args = ServiceNextArgs {
                takes_session_ends,
                deadline_us,
            };
            service_next_for(HolderId(service), args.encode())
        };
        // Past, near and far deadlines; the call never looks at the clock.
        let (past, far) = (Some(1), Some(u64::MAX));
        for bad in [0x102, 0x1FF, u64::MAX << 8 | 2] {
            assert!(matches!(
                service_next_for(HolderId(SERVICE), bad),
                Err(SYSCALL_EINVAL)
            ));
        }
        assert!(matches!(next(SERVICE, true, past), Err(STATUS_ENODATA)));
        assert_eq!(queue_mut().sessions.mode_of(HolderId(SERVICE)), None);

        assert_eq!(
            report_boot_epoch(HolderId(SERVICE), role(SERVICE), 3),
            0,
            "no refused call took work"
        );
        queue_mut().sessions.admit(CLIENT_A, 5, false);
        queue_mut().sessions.served(CLIENT_A, 5);
        queue_mut().sessions.holder_exit(CLIENT_A, None);
        queue_mut()
            .submit(HolderId(84), OBJECT_OP_READ, 0x5100_0000, 0, &[])
            .unwrap();
        assert!(matches!(
            next(SERVICE, true, past),
            Ok(Some(ServiceNext::SessionEnd(handed))) if handed == end(CLIENT_A, 5)
        ));
        assert!(matches!(
            next(SERVICE, true, past),
            Ok(Some(ServiceNext::Request(_, _)))
        ));
        for deadline in [past, far, None] {
            assert!(matches!(next(SERVICE, true, deadline), Ok(None)));
            assert!(matches!(
                next(SERVICE, false, deadline),
                Err(SYSCALL_EINVAL)
            ));
            assert!(matches!(next(RESTARTED, false, deadline), Ok(None)));
            assert!(matches!(
                next(RESTARTED, true, deadline),
                Err(SYSCALL_EINVAL)
            ));
        }
    }

    /// M1: `handle_service_next` checks the frame pointer and the role before it serves, and
    /// serves through `serve_next` with the caller's `r9`, frame and staging area; with
    /// nothing to hand it ends on a stop notice or blocks.
    #[test]
    fn handle_service_next_checks_then_serves() {
        let code = include_str!("object.rs");
        let body = code
            .split("fn handle_service_next(")
            .nth(1)
            .unwrap()
            .split("fn stop_requested_for(")
            .next()
            .unwrap();
        let at = |needle: &str| body.find(needle).unwrap_or_else(|| panic!("{needle}"));
        let pointer = at("validate_user_writable_pointer_range(frame.rdx");
        let role = at("authorize_service_role(frame.rsi)");
        let serve = at("session::serve_next(holder, frame.r9, frame.rdx, frame.r10, frame.r8)");
        assert!(pointer < role && role < serve);
        assert_eq!(
            body.matches("queue_mut()").count(),
            0,
            "it serves only through serve_next"
        );
    }

    /// M1: `handle_service_complete` checks the role, then tells the session ends the request
    /// is done, then checks the completion: so a completion the checks refuse still counts.
    /// (`a_completion_through_the_handler_releases_a_killed_clients_end` drives it.)
    #[test]
    fn handle_service_complete_counts_the_completion_before_its_checks() {
        let code = include_str!("object.rs");
        let body = code
            .split("fn handle_service_complete(")
            .nth(1)
            .unwrap()
            .split("fn handle_record_access(")
            .next()
            .unwrap();
        let at = |needle: &str| body.find(needle).unwrap_or_else(|| panic!("{needle}"));
        let role = at("authorize_service_role(frame.rsi)");
        let done = at("queue_mut().sessions.request_done(request_id);");
        let length = at("usize::try_from(frame.r9)");
        assert!(role < done && done < length);
    }

    /// L1: the mode is kept per instance. With two role holders (which the manifest no longer
    /// allows), one serving requests before any epoch cannot later switch to session ends
    /// because the other chose a mode in between.
    #[test]
    fn each_instance_keeps_its_own_mode() {
        let ends = OBJECT_SERVICE_NEXT_SESSION_ENDS;
        let (a, b) = (HolderId(SERVICE), HolderId(RESTARTED));
        assert!(matches!(service_next_for(a, 0), Ok(None)));
        let service = role(RESTARTED);
        assert_eq!(report_boot_epoch(b, service, 3), 0);
        assert!(matches!(service_next_for(b, ends), Ok(None)));
        assert!(matches!(service_next_for(a, ends), Err(SYSCALL_EINVAL)));
        assert!(matches!(service_next_for(b, 0), Err(SYSCALL_EINVAL)));
        assert_eq!(queue_mut().sessions.mode_of(a), Some(false));
        assert_eq!(queue_mut().sessions.mode_of(b), Some(true));
        // An instance's exit forgets its mode only.
        queue_mut().sessions.holder_gone(a);
        assert_eq!(queue_mut().sessions.mode_of(a), None);
        assert_eq!(queue_mut().sessions.mode_of(b), Some(true));
    }

    /// L4: an instance that asked `SERVICE_NEXT` (in either mode) has taken work and can no
    /// longer report an epoch: refused and audited, nothing kept. A refused `SERVICE_NEXT`
    /// (`ENODATA`) fixes no mode, so the instance can still report, then serve sessions. The
    /// v4 service never reports, and is served (`the_v4_path_needs_no_boot_epoch`).
    #[test]
    fn an_instance_that_took_work_cannot_report_an_epoch() {
        let ends = OBJECT_SERVICE_NEXT_SESSION_ENDS;
        let late = role(SERVICE);
        assert!(matches!(service_next_for(HolderId(SERVICE), 0), Ok(None)));
        assert_eq!(
            report_boot_epoch(HolderId(SERVICE), late, 3),
            SYSCALL_EINVAL
        );
        assert_eq!(refused_reports(SERVICE), 1);
        assert_eq!(reported_storage_boot_epoch(), None);

        let first = role(RESTARTED);
        assert!(matches!(
            service_next_for(HolderId(RESTARTED), ends),
            Err(STATUS_ENODATA)
        ));
        assert_eq!(report_boot_epoch(HolderId(RESTARTED), first, 4), 0);
        assert!(matches!(
            service_next_for(HolderId(RESTARTED), ends),
            Ok(None)
        ));
    }
}
