//! #459 open-with: the kernel's half of handing one file to an app a person starts
//! (`clean_slate_native_abi::handover`).
//!
//! A hand-over goes through three states, and the kernel holds each:
//!
//! 1. **Staged** ([`HandOvers::stage`]): the requester's `OBJECT_SUBOP_HAND_OVER` lookup was
//!    served with a file, so the storage service confirmed the file is inside the folder of
//!    the requester's capability. The kernel keeps who staged it (pid and instance
//!    generation), the capability it came through, the file, its name, the rights the person
//!    chose and the row that is to receive it. One per requester: a new stage replaces the
//!    old. No capability exists yet.
//! 2. **Armed** ([`HandOvers::arm`]): init's `Start` of a row named the requester (syscall 4,
//!    `r9`, from the launcher envelope). The kernel takes the requester's staged hand-over,
//!    whatever comes next, and arms it only when its target is the row being started and the
//!    requester is still the instance that staged it.
//! 3. **Attached** ([`attach_for_launch`]): while the new instance's launch page is written,
//!    the kernel mints the file into its table (`capability::object::mint_handed_over_in`).
//!    After the start, [`finish_start`] records the outcome: the `Delegate` audit record
//!    charged to the requester and the receiver's ledger read on success; on a failed start
//!    the capability is revoked (the teardown revokes it with the instance; this revokes it
//!    again if it somehow survived) and the refusal is recorded.
//!
//! The arm lives for one syscall: [`finish_start`] clears it, so nothing armed outlives the
//! start that armed it, and no later start of the row (a restart) carries the file.
//!
//! A stage serves one `START_WITH` at most. The arm takes it whatever comes next, and when init
//! answers a `START_WITH` without starting anything (the row is running, busy, down or has no
//! such name) it asks the kernel to discard it ([`discard_for_start`], syscall 4 with
//! `LIFECYCLE_HAND_OVER_DISCARD`), through the same check as the arm. A stage the requester
//! never follows with `START_WITH`, one whose discard fails, and one init refuses at its own
//! grant check without asking the kernel are not discarded: such a stage lasts until its
//! requester stages again or is no longer the instance that staged it.
//!
//! Every refused or discarded hand-over is a refused `Delegate` record charged to the
//! requester naming the staged file (`resource_id`) and the row it was staged for (`handle`,
//! which a refused hand-over leaves free: no capability was minted). A stage that is replaced
//! by the requester's next stage, or outlived by it, is not recorded again: the lookup that
//! staged it is the requester's own authorized object use (`authorize_object_op`), no
//! authority moved, and nothing else can use it.

use clean_slate_capability::{CapabilityError, CapabilityHandle, HolderId, Rights};
use clean_slate_native_abi::handover::{HandOverMode, HANDED_OVER_NAME_MAX};
use clean_slate_service_lifecycle::ServiceId;

use crate::sync::global_cell::GlobalCell;

/// Staged hand-overs kept at once: one for each row that holds `Grant::OpenWith` (the two
/// native shells and the file picker), and one to spare.
pub(crate) const STAGED_MAX: usize = 4;

/// One staged hand-over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Staged {
    /// The live instance that staged it.
    pub requester: HolderId,
    pub requester_generation: u64,
    /// The row that is to receive it.
    pub target: ServiceId,
    /// `READ`, or `READ | WRITE`.
    pub rights: Rights,
    /// The requester's folder capability the lookup came through (raw handle), and its folder.
    pub parent: u64,
    pub parent_resource: u64,
    /// The file the storage service found, and the name it found it under.
    pub file: u64,
    pub name: [u8; HANDED_OVER_NAME_MAX],
    pub name_len: u8,
}

impl Staged {
    /// The file's name.
    #[cfg_attr(not(clean_slate_desktop), allow(dead_code))]
    pub(crate) fn name(&self) -> &[u8] {
        &self.name[..usize::from(self.name_len).min(HANDED_OVER_NAME_MAX)]
    }
}

/// The rights a [`HandOverMode`] gives: never `DIRECTORY`, `DELEGATE` or `INSPECT`.
pub(crate) const fn mode_rights(mode: HandOverMode) -> Rights {
    match mode {
        HandOverMode::Read => Rights::READ,
        HandOverMode::ReadWrite => Rights::READ.union(Rights::WRITE),
    }
}

/// Whether `rights` are rights a hand-over may give.
pub(crate) fn is_hand_over_rights(rights: Rights) -> bool {
    rights == Rights::READ || rights == Rights::READ.union(Rights::WRITE)
}

/// Whether the row `target` takes a hand-over: Documents (#460 opens a file it did not list),
/// the only app whose launch reads one. #600: the one rule, shared with init, which answers a
/// `START_WITH` of any other row with one uniform refusal.
pub(crate) use clean_slate_service_fixtures::manifest::accepts_hand_over;

/// Why a stage was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StageRefusal {
    /// Every entry belongs to another live requester.
    Full,
}

/// Why a `Start` could not arm a hand-over; nothing is started.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ArmRefusal {
    /// The requester staged nothing.
    NothingStaged,
    /// The requester staged it for another row.
    WrongTarget,
    /// The requester is not the instance that staged it (it exited; its pid may be reused).
    RequesterGone,
}

impl ArmRefusal {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::NothingStaged => "nothing-staged",
            Self::WrongTarget => "wrong-target",
            Self::RequesterGone => "requester-gone",
        }
    }
}

/// What the launch did with the armed hand-over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// The receiver's capability was minted.
    Minted {
        staged: Staged,
        receiver: HolderId,
        handle: CapabilityHandle,
    },
    /// The mint was refused, and the launch with it.
    Refused {
        staged: Staged,
        error: CapabilityError,
    },
}

/// What a start left behind, for [`finish_start`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Finished {
    /// Armed, but the launch never reached the launch page (it failed before).
    Unreached(Staged),
    /// The launch page was written, or refused.
    Reached(Outcome),
}

/// The staged hand-overs and the one armed for the start in progress.
pub(crate) struct HandOvers {
    staged: [Option<Staged>; STAGED_MAX],
    armed: Option<Staged>,
    outcome: Option<Outcome>,
}

impl HandOvers {
    pub(crate) const fn new() -> Self {
        Self {
            staged: [None; STAGED_MAX],
            armed: None,
            outcome: None,
        }
    }

    /// Keeps `staged` as its requester's hand-over, replacing the one it staged before. An
    /// entry whose requester is no longer the instance that staged it (`live` gives a pid's
    /// live instance generation) is dropped to make room.
    pub(crate) fn stage(
        &mut self,
        staged: Staged,
        live: impl Fn(HolderId) -> Option<u64>,
    ) -> Result<(), StageRefusal> {
        let own = self
            .staged
            .iter()
            .position(|entry| entry.is_some_and(|entry| entry.requester == staged.requester));
        let slot = own
            .or_else(|| self.staged.iter().position(Option::is_none))
            .or_else(|| {
                self.staged.iter().position(|entry| {
                    entry.is_some_and(|entry| {
                        live(entry.requester) != Some(entry.requester_generation)
                    })
                })
            })
            .ok_or(StageRefusal::Full)?;
        self.staged[slot] = Some(staged);
        Ok(())
    }

    /// The `Start` of `target` names `requester`, whose live instance generation is
    /// `generation`: takes the requester's staged hand-over (it is used up whatever the
    /// answer) and arms it for this start when it was staged by this very instance for this
    /// very row. A refusal returns what was taken, if anything, for its record.
    pub(crate) fn arm(
        &mut self,
        requester: HolderId,
        generation: Option<u64>,
        target: ServiceId,
    ) -> Result<(), (ArmRefusal, Option<Staged>)> {
        self.armed = None;
        self.outcome = None;
        let staged = self
            .take_staged(requester)
            .ok_or((ArmRefusal::NothingStaged, None))?;
        if generation != Some(staged.requester_generation) {
            return Err((ArmRefusal::RequesterGone, Some(staged)));
        }
        if staged.target != target {
            return Err((ArmRefusal::WrongTarget, Some(staged)));
        }
        self.armed = Some(staged);
        Ok(())
    }

    /// The row `requester`'s staged hand-over is for, if it staged one.
    pub(crate) fn staged_target(&self, requester: HolderId) -> Option<ServiceId> {
        self.staged
            .iter()
            .flatten()
            .find(|entry| entry.requester == requester)
            .map(|entry| entry.target)
    }

    /// Takes `requester`'s staged hand-over, if it staged one.
    pub(crate) fn take_staged(&mut self, requester: HolderId) -> Option<Staged> {
        self.staged
            .iter_mut()
            .find(|entry| entry.is_some_and(|entry| entry.requester == requester))
            .and_then(Option::take)
    }

    /// The hand-over armed for the launch of `target`, taken: only the first launch page of
    /// the start gets it.
    pub(crate) fn take_armed(&mut self, target: ServiceId) -> Option<Staged> {
        if self.armed.is_some_and(|armed| armed.target == target) {
            return self.armed.take();
        }
        None
    }

    /// Records what the launch did with the hand-over it took.
    pub(crate) fn note(&mut self, outcome: Outcome) {
        self.outcome = Some(outcome);
    }

    /// The receiver `pid` was minted a hand-over by the start in progress.
    #[cfg_attr(not(clean_slate_system_init), allow(dead_code))]
    pub(crate) fn attached_to(&self, pid: u64) -> bool {
        matches!(self.outcome, Some(Outcome::Minted { receiver, .. }) if receiver.0 == pid)
    }

    /// Ends the start: clears the arm and returns what became of it.
    pub(crate) fn finish(&mut self) -> Option<Finished> {
        let armed = self.armed.take();
        let outcome = self.outcome.take();
        match (outcome, armed) {
            (Some(outcome), _) => Some(Finished::Reached(outcome)),
            (None, Some(staged)) => Some(Finished::Unreached(staged)),
            (None, None) => None,
        }
    }

    #[cfg(test)]
    pub(crate) fn staged_by(&self, requester: HolderId) -> Option<Staged> {
        self.staged
            .iter()
            .flatten()
            .find(|entry| entry.requester == requester)
            .copied()
    }
}

static HAND_OVERS: GlobalCell<HandOvers> = GlobalCell::new(HandOvers::new());

/// The kernel's hand-overs. Syscalls run with interrupts masked on one CPU, so no other
/// reference is live while a syscall holds this one.
pub(crate) fn hand_overs() -> &'static mut HandOvers {
    unsafe { &mut *HAND_OVERS.get() }
}

/// `pid`'s live instance generation.
pub(crate) fn live_generation(pid: HolderId) -> Option<u64> {
    crate::service::instance_generation::live_instance_generation_for_pid(pid.0)
        .map(|generation| u64::from(generation.0))
}

/// Whether `holder` is the live instance of a row that holds `Grant::OpenWith`. A program a
/// shell spawned is not a row's instance, so it never is.
pub(crate) fn may_hand_over(holder: HolderId) -> bool {
    use clean_slate_service_fixtures::manifest::Grant;
    crate::service::control::with_service_lifecycle_controller(|controller| {
        controller
            .live_row_for_pid(holder.0)
            .is_some_and(|row| row.grants(Grant::OpenWith))
    })
}

/// The kernel log line of a hand-over step.
fn log(step: &str, staged: &Staged, receiver: u64, result: &str) {
    crate::diagnostics::log::kernel_log_fmt(format_args!(
        "[HAND] {step} from={} to={receiver} service={:#x} object={:#x} rights={} result={result}\n",
        staged.requester.0,
        staged.target.0,
        staged.file,
        if staged.rights.contains(Rights::WRITE) {
            "read-write"
        } else {
            "read"
        },
    ));
}

/// A served hand-over lookup, polled by its requester `holder`: stages it. The parent
/// capability must still be the requester's, on the folder the lookup went through, with the
/// rights asked for. Returns the syscall status of a refusal.
pub(crate) fn stage_polled(holder: HolderId, staged: Staged) -> Result<(), u64> {
    use clean_slate_capability::syscall_abi::{SYSCALL_EACCES, SYSCALL_ENOSPC};
    use clean_slate_capability::ResourceClass;
    let parent_ok = crate::capability::with_capability_space(|table| {
        CapabilityHandle::decode(staged.parent)
            .and_then(|handle| {
                table.authorize_class(
                    holder,
                    handle,
                    ResourceClass::PersistentObject,
                    Rights::DIRECTORY.union(staged.rights),
                )
            })
            .is_ok_and(|record| record.resource.id == staged.parent_resource)
    });
    if !parent_ok || live_generation(holder) != Some(staged.requester_generation) {
        log("stage", &staged, 0, "refused");
        crate::capability::audit::record(
            clean_slate_capability::AuditEvent::new(
                clean_slate_capability::AuditKind::Delegate,
                holder,
                clean_slate_capability::ResourceRef::object(staged.file),
                Rights::empty(),
            )
            .with_result(Err(CapabilityError::MissingRight)),
        );
        return Err(SYSCALL_EACCES);
    }
    match hand_overs().stage(staged, live_generation) {
        Ok(()) => {
            log("stage", &staged, 0, "staged");
            Ok(())
        }
        Err(StageRefusal::Full) => {
            log("stage", &staged, 0, "full");
            Err(SYSCALL_ENOSPC)
        }
    }
}

/// Syscall 4 with `r9` naming `requester`: init (`supervisor_pid`, presenting `handle`) asks to
/// start `service` with the requester's staged hand-over. Checks the caller controls the row's
/// lifecycle, then arms the hand-over. Returns the syscall status of a refusal; nothing is
/// started then.
pub(crate) fn arm_for_start(
    supervisor_pid: u64,
    handle: u64,
    message: &[u8],
    requester: u64,
) -> Result<(), u64> {
    use clean_slate_capability::syscall_abi::{SYSCALL_EACCES, SYSCALL_EINVAL};
    use clean_slate_native_abi::handover::LIFECYCLE_HAND_OVER_REFUSED;
    use clean_slate_service_lifecycle::{ControlRequestKind, LifecycleMessage};
    let service = match LifecycleMessage::decode(message) {
        Ok((LifecycleMessage::ControlRequest(request), _))
            if request.kind == ControlRequestKind::Start =>
        {
            request.service
        }
        _ => return Err(SYSCALL_EINVAL),
    };
    if requester == supervisor_pid || u32::try_from(requester).is_err() {
        return Err(SYSCALL_EINVAL);
    }
    if unsafe { super::capability::lifecycle_capabilities_mut() }
        .lifecycle_control
        .authorize_lifecycle_control(supervisor_pid, handle, Some(service))
        .is_err()
    {
        return Err(SYSCALL_EACCES);
    }
    let requester = HolderId(requester);
    match hand_overs().arm(requester, live_generation(requester), service) {
        Ok(()) => Ok(()),
        Err((refusal, staged)) => {
            crate::diagnostics::log::kernel_log_fmt(format_args!(
                "[HAND] arm from={} service={:#x} result={}\n",
                requester.0,
                service.0,
                refusal.name()
            ));
            let error = match refusal {
                ArmRefusal::NothingStaged | ArmRefusal::RequesterGone => {
                    CapabilityError::UnauthorizedHolder
                }
                ArmRefusal::WrongTarget => CapabilityError::WrongResource,
            };
            // The staged file and the row it was staged for; with nothing staged, the row
            // being started.
            let (file, target) = staged.map_or((0, service), |staged| (staged.file, staged.target));
            crate::capability::audit::record(refused_record(requester, file, target, error));
            Err(LIFECYCLE_HAND_OVER_REFUSED)
        }
    }
}

/// A refused or discarded hand-over's `Delegate` record, charged to `requester`: the staged
/// `file` (`resource_id`) and the row `target` it was staged for, in `handle`, which a refused
/// hand-over leaves free (no capability was minted), as access and launch records carry an
/// app there.
fn refused_record(
    requester: HolderId,
    file: u64,
    target: ServiceId,
    error: CapabilityError,
) -> clean_slate_capability::AuditEvent {
    let mut event = clean_slate_capability::AuditEvent::new(
        clean_slate_capability::AuditKind::Delegate,
        requester,
        clean_slate_capability::ResourceRef::object(file),
        Rights::empty(),
    )
    .with_result(Err(error));
    event.handle = u64::from(target.0);
    event
}

/// Syscall 4 with `r9` = `requester | LIFECYCLE_HAND_OVER_DISCARD`: init answered the
/// requester's `START_WITH` without starting anything, so its staged hand-over is discarded.
/// Init (`supervisor_pid`, presenting `handle`) must hold lifecycle control covering the row
/// the hand-over was staged for, as for the arm; with nothing staged, any lifecycle control it
/// holds. The message must be a `Start` (of the row init was asked for). Nothing is started.
/// Returns the syscall status of a refusal; the staged hand-over is kept then.
pub(crate) fn discard_for_start(
    supervisor_pid: u64,
    handle: u64,
    message: &[u8],
    requester: u64,
) -> Result<(), u64> {
    use clean_slate_capability::syscall_abi::{SYSCALL_EACCES, SYSCALL_EINVAL};
    use clean_slate_service_lifecycle::{ControlRequestKind, LifecycleMessage};
    let asked = match LifecycleMessage::decode(message) {
        Ok((LifecycleMessage::ControlRequest(request), _))
            if request.kind == ControlRequestKind::Start =>
        {
            request.service
        }
        _ => return Err(SYSCALL_EINVAL),
    };
    if requester == supervisor_pid || u32::try_from(requester).is_err() {
        return Err(SYSCALL_EINVAL);
    }
    let requester = HolderId(requester);
    let target = hand_overs().staged_target(requester);
    if unsafe { super::capability::lifecycle_capabilities_mut() }
        .lifecycle_control
        .authorize_lifecycle_control(supervisor_pid, handle, target)
        .is_err()
    {
        return Err(SYSCALL_EACCES);
    }
    let Some(staged) = hand_overs().take_staged(requester) else {
        return Ok(());
    };
    crate::diagnostics::log::kernel_log_fmt(format_args!(
        "[HAND] discard from={} service={:#x} object={:#x} asked={:#x} result=not-started\n",
        requester.0, staged.target.0, staged.file, asked.0
    ));
    crate::capability::audit::record(refused_record(
        requester,
        staged.file,
        staged.target,
        CapabilityError::Revoked,
    ));
    Ok(())
}

/// The launch of `service`'s new instance `pid`: mints it the hand-over armed for this start,
/// if any, and returns the handle and what was staged. A refused mint fails the launch, so the
/// app never starts without the file it was started for. The requester must still be the
/// instance that staged it.
#[cfg_attr(not(clean_slate_desktop), allow(dead_code))]
pub(crate) fn attach_for_launch(
    pid: u64,
    service: ServiceId,
) -> Result<Option<(CapabilityHandle, Staged)>, &'static str> {
    let Some(staged) = hand_overs().take_armed(service) else {
        return Ok(None);
    };
    let receiver = HolderId(pid);
    let result = if live_generation(staged.requester) == Some(staged.requester_generation) {
        crate::capability::object::mint_handed_over_in(
            unsafe { crate::capability::capability_space_mut() },
            &staged,
            receiver,
        )
    } else {
        Err(CapabilityError::UnauthorizedHolder)
    };
    match result {
        Ok(handle) => {
            hand_overs().note(Outcome::Minted {
                staged,
                receiver,
                handle,
            });
            Ok(Some((handle, staged)))
        }
        Err(error) => {
            // The refused mint, charged to the requester; the launch fails with it.
            crate::capability::audit::record(
                clean_slate_capability::AuditEvent::new(
                    clean_slate_capability::AuditKind::Delegate,
                    staged.requester,
                    clean_slate_capability::ResourceRef::object(staged.file),
                    Rights::empty(),
                )
                .with_subject(receiver)
                .with_result(Err(error)),
            );
            hand_overs().note(Outcome::Refused { staged, error });
            Err("hand-over refused")
        }
    }
}

/// Whether the start in progress minted `pid` a hand-over: the launch audit counts it.
#[cfg_attr(not(clean_slate_system_init), allow(dead_code))]
pub(crate) fn attached_to(pid: u64) -> bool {
    hand_overs().attached_to(pid)
}

/// After syscall 4's `Start` with a hand-over: `started` is the new instance's pid when the
/// start succeeded. Records the hand-over, or its refusal, and clears the arm.
pub(crate) fn finish_start(started: Option<u64>) {
    use clean_slate_capability::{AuditEvent, AuditKind, ResourceRef};
    let Some(finished) = hand_overs().finish() else {
        return;
    };
    let refused = |staged: &Staged, receiver: u64, error: CapabilityError, why: &str| {
        log("give", staged, receiver, why);
        crate::capability::audit::record(
            refused_record(staged.requester, staged.file, staged.target, error)
                .with_subject(HolderId(receiver)),
        );
    };
    match finished {
        Finished::Reached(Outcome::Minted {
            staged,
            receiver,
            handle,
        }) if started == Some(receiver.0) => {
            let depth = crate::capability::with_capability_space(|table| {
                table
                    .record(handle)
                    .map_or(0, |record| record.provenance.depth)
            });
            crate::capability::audit::record(
                AuditEvent::new(
                    AuditKind::Delegate,
                    staged.requester,
                    ResourceRef::object(staged.file),
                    staged.rights,
                )
                .with_subject(receiver)
                .with_handle(handle)
                .with_depth(depth)
                .with_result(Ok(())),
            );
            crate::capability::object::record_hand_over_access(receiver, &staged);
            log("give", &staged, receiver.0, "given");
        }
        Finished::Reached(Outcome::Minted {
            staged,
            receiver,
            handle,
        }) => {
            // The launch failed after the mint: its teardown revoked the receiver's records.
            // Revoke the hand-over again in case it outlived them, so no capability outlives a
            // failed start.
            let table = unsafe { crate::capability::capability_space_mut() };
            if table
                .record(handle)
                .is_ok_and(|record| record.holder == receiver)
            {
                let _ = table.revoke(handle);
            }
            refused(
                &staged,
                receiver.0,
                CapabilityError::Revoked,
                "start-failed",
            );
        }
        Finished::Reached(Outcome::Refused { staged, .. }) => {
            // `attach_for_launch` recorded the refused mint.
            log("give", &staged, started.unwrap_or(0), "refused");
        }
        Finished::Unreached(staged) => {
            refused(
                &staged,
                started.unwrap_or(0),
                CapabilityError::UnauthorizedHolder,
                "start-failed",
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHELL: HolderId = HolderId(20);
    const PICKER: HolderId = HolderId(21);
    const DOCUMENTS: ServiceId = clean_slate_service_fixtures::DOCUMENTS_SERVICE_ID;
    const MONITOR: ServiceId = clean_slate_service_fixtures::MONITOR_SERVICE_ID;

    fn staged(requester: HolderId, generation: u64, file: u64) -> Staged {
        let mut name = [0u8; HANDED_OVER_NAME_MAX];
        name[..8].copy_from_slice(b"note.txt");
        Staged {
            requester,
            requester_generation: generation,
            target: DOCUMENTS,
            rights: Rights::READ,
            parent: 0x0001_0003,
            parent_resource: clean_slate_native_abi::directory::HOME_DIRECTORY_ID,
            file,
            name,
            name_len: 8,
        }
    }

    /// [`HandOvers::arm`], with the refusal alone.
    fn arm(
        hand_overs: &mut HandOvers,
        requester: HolderId,
        generation: Option<u64>,
        target: ServiceId,
    ) -> Result<(), ArmRefusal> {
        hand_overs
            .arm(requester, generation, target)
            .map_err(|(refusal, _)| refusal)
    }

    fn live(pairs: &'static [(u64, u64)]) -> impl Fn(HolderId) -> Option<u64> {
        move |holder| {
            pairs
                .iter()
                .find(|(pid, _)| *pid == holder.0)
                .map(|(_, generation)| *generation)
        }
    }

    #[test]
    fn modes_give_read_or_read_write_and_only_documents_takes_a_hand_over() {
        assert_eq!(mode_rights(HandOverMode::Read), Rights::READ);
        assert_eq!(
            mode_rights(HandOverMode::ReadWrite),
            Rights::READ.union(Rights::WRITE)
        );
        for rights in [
            Rights::empty(),
            Rights::WRITE,
            Rights::READ.union(Rights::DIRECTORY),
            Rights::READ.union(Rights::DELEGATE),
            Rights::READ.union(Rights::INSPECT),
        ] {
            assert!(!is_hand_over_rights(rights), "{rights:?}");
        }
        assert!(accepts_hand_over(DOCUMENTS));
        for other in [
            MONITOR,
            clean_slate_service_fixtures::PLAYGROUND_SERVICE_ID,
            clean_slate_service_fixtures::TERMINAL_SERVICE_ID,
            clean_slate_service_fixtures::HOSTILE_SERVICE_ID,
            clean_slate_service_fixtures::SETTINGS_SERVICE_ID,
        ] {
            assert!(!accepts_hand_over(other), "{other:?}");
        }
    }

    /// A new stage by the same requester replaces its old one; a full table makes room only
    /// by dropping a requester that is gone.
    #[test]
    fn one_stage_per_requester_and_room_only_from_the_gone() {
        let mut hand_overs = HandOvers::new();
        let everyone = live(&[(20, 1), (21, 1), (22, 1), (23, 1), (24, 1)]);
        hand_overs.stage(staged(SHELL, 1, 5), &everyone).unwrap();
        hand_overs.stage(staged(SHELL, 1, 6), &everyone).unwrap();
        assert_eq!(hand_overs.staged_by(SHELL).unwrap().file, 6);
        for pid in 21..24 {
            hand_overs
                .stage(staged(HolderId(pid), 1, pid), &everyone)
                .unwrap();
        }
        assert_eq!(
            hand_overs.stage(staged(HolderId(24), 1, 9), &everyone),
            Err(StageRefusal::Full)
        );
        // Pid 22's instance is gone (a later instance has generation 2): its entry makes room.
        let later = live(&[(20, 1), (21, 1), (22, 2), (23, 1), (24, 1)]);
        hand_overs
            .stage(staged(HolderId(24), 1, 9), &later)
            .unwrap();
        assert_eq!(hand_overs.staged_by(HolderId(22)), None);
        assert_eq!(hand_overs.staged_by(HolderId(24)).unwrap().file, 9);
    }

    /// L1: a `START_WITH` init answers without a start (Documents already running) discards
    /// the requester's stage, so a later `START_WITH` without a fresh stage attaches nothing.
    /// A refused arm hands back what it took, so its record names the file and the row.
    #[test]
    fn a_discarded_stage_attaches_nothing_later_and_a_refusal_names_what_it_took() {
        let everyone = live(&[(20, 1), (21, 1)]);
        let mut hand_overs = HandOvers::new();
        hand_overs.stage(staged(SHELL, 1, 5), &everyone).unwrap();
        hand_overs.stage(staged(PICKER, 1, 7), &everyone).unwrap();
        // `open a.txt` while Documents runs: init answers already-running and discards.
        assert_eq!(hand_overs.staged_target(SHELL), Some(DOCUMENTS));
        assert_eq!(hand_overs.take_staged(SHELL).map(|s| s.file), Some(5));
        assert_eq!(hand_overs.staged_target(SHELL), None);
        assert_eq!(hand_overs.take_staged(SHELL), None);
        // Another requester's stage is untouched.
        assert_eq!(hand_overs.staged_by(PICKER).map(|s| s.file), Some(7));
        // Documents has stopped; a `START_WITH` with no fresh stage attaches nothing.
        assert_eq!(
            hand_overs.arm(SHELL, Some(1), DOCUMENTS),
            Err((ArmRefusal::NothingStaged, None))
        );
        assert_eq!(hand_overs.take_armed(DOCUMENTS), None);
        assert_eq!(hand_overs.finish(), None);
        // A refused arm returns the record it used up.
        assert_eq!(
            hand_overs.arm(PICKER, Some(1), MONITOR),
            Err((ArmRefusal::WrongTarget, Some(staged(PICKER, 1, 7))))
        );
        // The refusal record carries the staged file and the row it was staged for.
        let record = refused_record(PICKER, 7, DOCUMENTS, CapabilityError::WrongResource);
        assert_eq!(
            (record.actor, record.resource_id, record.handle),
            (PICKER, 7, u64::from(DOCUMENTS.0))
        );
        assert_eq!(record.kind, clean_slate_capability::AuditKind::Delegate);
        assert!(!record.is_allowed());
    }

    /// The arm takes the requester's own staged hand-over, for the row being started, from
    /// the instance that staged it; every refusal uses it up and arms nothing.
    #[test]
    fn a_start_arms_only_the_requesters_own_hand_over_for_that_row() {
        let everyone = live(&[(20, 1), (21, 1)]);
        let mut hand_overs = HandOvers::new();
        assert_eq!(
            arm(&mut hand_overs, SHELL, Some(1), DOCUMENTS),
            Err(ArmRefusal::NothingStaged)
        );
        hand_overs.stage(staged(PICKER, 1, 7), &everyone).unwrap();
        // Another requester's hand-over is not the shell's to attach.
        assert_eq!(
            arm(&mut hand_overs, SHELL, Some(1), DOCUMENTS),
            Err(ArmRefusal::NothingStaged)
        );
        assert!(hand_overs.staged_by(PICKER).is_some());
        // A start of another row uses it up and arms nothing.
        assert_eq!(
            arm(&mut hand_overs, PICKER, Some(1), MONITOR),
            Err(ArmRefusal::WrongTarget)
        );
        assert_eq!(hand_overs.staged_by(PICKER), None);
        assert_eq!(hand_overs.take_armed(MONITOR), None);
        assert_eq!(hand_overs.finish(), None);
        // A requester that is not the instance that staged it (pid reused).
        hand_overs.stage(staged(SHELL, 1, 5), &everyone).unwrap();
        assert_eq!(
            arm(&mut hand_overs, SHELL, Some(2), DOCUMENTS),
            Err(ArmRefusal::RequesterGone)
        );
        hand_overs.stage(staged(SHELL, 1, 5), &everyone).unwrap();
        assert_eq!(
            arm(&mut hand_overs, SHELL, None, DOCUMENTS),
            Err(ArmRefusal::RequesterGone)
        );
        assert_eq!(hand_overs.finish(), None);
        // The good case: armed for this start of Documents only, taken once.
        hand_overs.stage(staged(SHELL, 1, 5), &everyone).unwrap();
        arm(&mut hand_overs, SHELL, Some(1), DOCUMENTS).unwrap();
        assert_eq!(hand_overs.staged_by(SHELL), None, "used up");
        assert_eq!(hand_overs.take_armed(MONITOR), None);
        let taken = hand_overs.take_armed(DOCUMENTS).unwrap();
        assert_eq!(taken.file, 5);
        assert_eq!(
            hand_overs.take_armed(DOCUMENTS),
            None,
            "one launch page only"
        );
    }

    /// A start ends the arm: a minted, refused or unreached hand-over is reported once and
    /// nothing stays armed for a later start of the row.
    #[test]
    fn finishing_a_start_clears_the_arm_and_reports_once() {
        let everyone = live(&[(20, 1)]);
        let mut hand_overs = HandOvers::new();
        // Armed, then the launch failed before its launch page.
        hand_overs.stage(staged(SHELL, 1, 5), &everyone).unwrap();
        arm(&mut hand_overs, SHELL, Some(1), DOCUMENTS).unwrap();
        assert_eq!(
            hand_overs.finish(),
            Some(Finished::Unreached(staged(SHELL, 1, 5)))
        );
        assert_eq!(hand_overs.take_armed(DOCUMENTS), None);
        assert_eq!(hand_overs.finish(), None);
        // Minted for pid 40.
        hand_overs.stage(staged(SHELL, 1, 5), &everyone).unwrap();
        arm(&mut hand_overs, SHELL, Some(1), DOCUMENTS).unwrap();
        let taken = hand_overs.take_armed(DOCUMENTS).unwrap();
        let handle = CapabilityHandle::decode(0x0001_0009).unwrap();
        hand_overs.note(Outcome::Minted {
            staged: taken,
            receiver: HolderId(40),
            handle,
        });
        assert!(hand_overs.attached_to(40));
        assert!(!hand_overs.attached_to(41));
        assert!(matches!(
            hand_overs.finish(),
            Some(Finished::Reached(Outcome::Minted { receiver, .. })) if receiver == HolderId(40)
        ));
        assert!(!hand_overs.attached_to(40), "cleared");
        assert_eq!(hand_overs.finish(), None);
        // A refused mint is reported as refused.
        hand_overs.stage(staged(SHELL, 1, 5), &everyone).unwrap();
        arm(&mut hand_overs, SHELL, Some(1), DOCUMENTS).unwrap();
        let taken = hand_overs.take_armed(DOCUMENTS).unwrap();
        hand_overs.note(Outcome::Refused {
            staged: taken,
            error: CapabilityError::MissingRight,
        });
        assert!(matches!(
            hand_overs.finish(),
            Some(Finished::Reached(Outcome::Refused {
                error: CapabilityError::MissingRight,
                ..
            }))
        ));
        // A new arm forgets anything a previous start left.
        hand_overs.stage(staged(SHELL, 1, 5), &everyone).unwrap();
        arm(&mut hand_overs, SHELL, Some(1), DOCUMENTS).unwrap();
        hand_overs.note(Outcome::Refused {
            staged: staged(SHELL, 1, 5),
            error: CapabilityError::MissingRight,
        });
        assert_eq!(
            arm(&mut hand_overs, SHELL, Some(1), DOCUMENTS),
            Err(ArmRefusal::NothingStaged)
        );
        assert_eq!(hand_overs.finish(), None);
    }

    #[test]
    fn a_staged_name_is_its_own_bytes() {
        assert_eq!(staged(SHELL, 1, 5).name(), b"note.txt");
    }
}
