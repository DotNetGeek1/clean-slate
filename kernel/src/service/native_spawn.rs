//! Syscall 30 `SPAWN` (#389): a native process starts a program from the kernel's program table
//! (`clean_slate_service_fixtures::native_programs`), passing on a subset of its own grants,
//! then waits for it, binds a wake to its end, or stops it. The register contract is in
//! `clean_slate_native_abi::spawn`.
//!
//! What a caller holds comes from one of two places: a service instance holds its manifest
//! row's grants ([`row_spawn_grants`]); a child holds exactly the grants its parent passed on,
//! which this table records. A start that names a grant the caller does not hold, or comes from
//! a caller without the spawn grant, is refused and audited ([`PolicyRefusal::GrantNotHeld`]),
//! so a child can never hold more than the process that started it, however deep.
//!
//! A child counts as its root row's app for policy: its network client grant falls under that
//! row's per-app network policy (#221 stage E). Its identity is its own (#478): the kernel
//! attributes it to the app word of its root row and its program number
//! (`clean_slate_native_abi::spawn::app_with_program`), whatever grants it holds, so the network
//! service's per-app tables, the file and network ledger records and every audit record charged
//! to it ([`child_program`]) name the program as well as the row. Only this table says which
//! program a process is: the number comes from the program-table entry the kernel launched,
//! never from the caller or the child.
//!
//! Installed apps (#446): a name the program table does not have is looked up in the apps
//! folder (`clean_slate_native_abi::apps`). The kernel reads the app's install record and
//! package through the storage service itself, checks them
//! (`super::package_launch::check_install`) and starts it with the grants its package's
//! manifest asks for. Each must be allowed by the installer (a grant it did not allow refuses
//! the start and is audited, [`package_refusal_event`]) and held by the caller (otherwise the
//! usual delegation refusal). Its program number is the one the installer recorded, above the
//! program table's, and the name the kernel reports for it is its manifest's.
//!
//! Lifetimes: a child's end (exit trap, fault, or `STOP`) is recorded for its parent, which
//! reads it once with `WAIT`. When any process is torn down, every child it started that is
//! still running is torn down after it, with their children ([`teardown_children_of`]), and
//! every record it would have read goes.

use clean_slate_capability::{
    AuditEvent, AuditKind, HolderId, PolicyRefusal, ResourceRef, Rights, AUDIT_FLAG_LAUNCH,
};
use clean_slate_native_abi::spawn::{
    app_program, app_row, app_with_program, validate_argv, ChildHandle, ChildStatus, SpawnGrants,
    PROGRAM_NAME_MAX, SPAWN_ARGV_MAX_BYTES,
};
use clean_slate_service_fixtures::manifest::Grant;

use crate::service::package_launch::{LOADER_QUEUE_MAX, LOADER_ROW_MAX};

/// Children alive or awaiting their parent's `WAIT` at once, across the system.
pub(crate) const MAX_NATIVE_CHILDREN: usize = 6;

// #504 H-3: the audit ring's launch lane holds every live child's launch record and still has
// an ended program's record to give up first.
const _: () = assert!(2 * MAX_NATIVE_CHILDREN < clean_slate_capability::AUDIT_LAUNCH_BUDGET);

/// The spawn grants a manifest row's instance holds.
pub(crate) fn row_spawn_grants(grants: &[Grant]) -> SpawnGrants {
    grants
        .iter()
        .fold(SpawnGrants::empty(), |held, grant| match grant {
            Grant::Console => held.union(SpawnGrants::CONSOLE),
            Grant::ConsoleClient => held.union(SpawnGrants::CONSOLE_CLIENT),
            Grant::ConsoleSession => held.union(SpawnGrants::CONSOLE_SESSION),
            Grant::NativeNetworkClient => held.union(SpawnGrants::NETWORK_CLIENT),
            Grant::NativeSpawn => held.union(SpawnGrants::SPAWN),
            _ => held,
        })
}

/// The instance grants (applied once the child is registered) that `grants` stands for. The
/// console line capability and the spawn grant are not among them: the first goes into the
/// launch page, the second is this table's.
pub(crate) fn instance_grants_for(grants: SpawnGrants) -> ([Grant; 3], usize) {
    let mut out = [Grant::Console; 3];
    let mut len = 0;
    for (bit, grant) in [
        (SpawnGrants::CONSOLE_CLIENT, Grant::ConsoleClient),
        (SpawnGrants::CONSOLE_SESSION, Grant::ConsoleSession),
        (SpawnGrants::NETWORK_CLIENT, Grant::NativeNetworkClient),
    ] {
        if grants.contains(bit) {
            out[len] = grant;
            len += 1;
        }
    }
    (out, len)
}

/// Why a start is refused before anything is launched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Delegation {
    /// The caller holds no spawn grant.
    NoSpawnGrant,
    /// These requested grants are not the caller's.
    NotHeld(SpawnGrants),
    /// A port console and a session console at once: one console port record per holder, as
    /// for a row.
    ConsoleClientAndSession,
}

/// Whether a caller holding `held` may start a child with `requested`.
pub(crate) const fn check_delegation(
    held: SpawnGrants,
    requested: SpawnGrants,
) -> Result<(), Delegation> {
    if !held.contains(SpawnGrants::SPAWN) {
        return Err(Delegation::NoSpawnGrant);
    }
    let missing = requested.missing_from(held);
    if !missing.is_empty() {
        return Err(Delegation::NotHeld(missing));
    }
    if requested.contains(SpawnGrants::CONSOLE_CLIENT)
        && requested.contains(SpawnGrants::CONSOLE_SESSION)
    {
        return Err(Delegation::ConsoleClientAndSession);
    }
    Ok(())
}

/// #448: the grants of an installed app's manifest, `wanted`, that the caller cannot give it: a
/// package gets at most what the caller holds and also named in its START (`requested`), so a
/// caller bounds what an installed app may get as it does for a program-table program. Any
/// such grant refuses the start (`GrantNotHeld`, audited); none is silently dropped.
pub(crate) const fn package_grants_missing(
    wanted: SpawnGrants,
    held: SpawnGrants,
    requested: SpawnGrants,
) -> SpawnGrants {
    wanted
        .missing_from(held)
        .union(wanted.missing_from(requested))
}

/// The audit record of a refused start: the caller's own process is the resource, and `count`
/// holds the missing grant bits.
pub(crate) fn refusal_event(
    caller: u64,
    caller_generation: u32,
    missing: SpawnGrants,
) -> AuditEvent {
    AuditEvent::new(
        AuditKind::Authorize,
        HolderId(caller),
        ResourceRef::process(caller, u64::from(caller_generation)),
        Rights::empty(),
    )
    .refused(PolicyRefusal::GrantNotHeld)
    .with_count(usize::try_from(missing.bits()).unwrap_or(usize::MAX))
}

/// #446: the audit record of a refused installed-app start
/// (`clean_slate_native_abi::spawn::package_refusal`). The shape of [`refusal_event`] (the
/// caller asked, its own process is the resource), refused `refusal`: `GrantNotHeld` with
/// `count` the package grant id bits (`clean_slate_package::GrantId`) the installer did not
/// allow or the caller does not hold, or `InvalidRequest` with `count` a `package_refusal`
/// code. `handle` is the app word the package would have run as (the caller's row and the
/// package's program number, or the row alone when no record gave one), which names the
/// package. A spawn delegation refusal's `handle` is 0.
pub(crate) fn package_refusal_event(
    caller: u64,
    caller_generation: u32,
    package_app: u64,
    refusal: PolicyRefusal,
    count: u64,
) -> AuditEvent {
    let mut event = AuditEvent::new(
        AuditKind::Authorize,
        HolderId(caller),
        ResourceRef::process(caller, u64::from(caller_generation)),
        Rights::empty(),
    )
    .refused(refusal)
    .with_count(usize::try_from(count).unwrap_or(usize::MAX));
    event.handle = package_app;
    event
}

/// A program's name as the kernel reports it (#446): its table name, or its package's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ProgramName {
    bytes: [u8; PROGRAM_NAME_MAX],
    len: u8,
}

impl ProgramName {
    /// `name`, cut at [`PROGRAM_NAME_MAX`] bytes.
    pub(crate) fn new(name: &[u8]) -> Self {
        let len = name.len().min(PROGRAM_NAME_MAX);
        let mut bytes = [0; PROGRAM_NAME_MAX];
        bytes[..len].copy_from_slice(&name[..len]);
        Self {
            bytes,
            len: len as u8,
        }
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

/// The audit record of a started program (#478), like a service's launch record: the kernel
/// granting the child process its launch, with the child's app word (its row and program) in
/// `handle`, which a launch names no capability with. The audit service maps the child's pid to
/// that app with it, so the ledger can file the program's capability refusals under it. It
/// carries [`AUDIT_FLAG_LAUNCH`], which also charges it to the kernel's ring budget, so the
/// child cannot push it out with its own records.
pub(crate) fn launch_event(pid: u64, app: u64) -> AuditEvent {
    let mut event = AuditEvent::new(
        AuditKind::Grant,
        HolderId::KERNEL,
        ResourceRef::process(pid, 0),
        Rights::empty(),
    )
    .with_subject(HolderId(pid))
    .with_program(app_program(app));
    event.handle = app;
    event.flags = AUDIT_FLAG_LAUNCH;
    event
}

/// The audit record of a started program's end (#478): the kernel revoking the child's launch,
/// in the shape of [`launch_event`]. After it the audit service forgets the pid, so its map of
/// running programs never needs to drop one that is still running.
pub(crate) fn end_event(pid: u64, app: u64) -> AuditEvent {
    let mut event = launch_event(pid, app);
    event.kind = AuditKind::Revoke;
    event
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ChildRecord<W> {
    pub(crate) parent: u64,
    pub(crate) handle: ChildHandle,
    pub(crate) grants: SpawnGrants,
    /// The child's app word: the manifest row it counts as (its root ancestor's) and its own
    /// program number (#478).
    pub(crate) app: u64,
    /// The name the program was started by: its table entry's or its package manifest's.
    pub(crate) name: ProgramName,
    pub(crate) status: ChildStatus,
    pub(crate) wake: Option<(W, u32)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TableError {
    Full,
    /// Not a handle of a child this caller started, or already released.
    NotFound,
}

pub(crate) struct ChildTable<W> {
    slots: [Option<ChildRecord<W>>; MAX_NATIVE_CHILDREN],
    next_serial: u32,
}

impl<W: Copy> ChildTable<W> {
    pub(crate) const fn new() -> Self {
        Self {
            slots: [None; MAX_NATIVE_CHILDREN],
            next_serial: 0,
        }
    }

    /// The grants and app of `pid` when it is a running child.
    pub(crate) fn running_child(&self, pid: u64) -> Option<(SpawnGrants, u64)> {
        self.slots.iter().flatten().find_map(|record| {
            (record.handle.pid() == pid && record.status == ChildStatus::Running)
                .then_some((record.grants, record.app))
        })
    }

    pub(crate) fn has_room(&self) -> bool {
        self.slots.iter().any(Option::is_none)
    }

    /// #446: whether a running program has number `program` under another name than `name`,
    /// or `name` under another number, so one number names one program among those running.
    pub(crate) fn program_in_use(&self, program: u16, name: &[u8]) -> bool {
        self.slots.iter().flatten().any(|record| {
            record.status == ChildStatus::Running
                && ((app_program(record.app) == program) != (record.name.as_bytes() == name))
        })
    }

    #[cfg(test)]
    pub(crate) fn insert(
        &mut self,
        parent: u64,
        pid: u64,
        grants: SpawnGrants,
        app: u64,
    ) -> Result<ChildHandle, TableError> {
        self.insert_named(parent, pid, grants, app, b"")
    }

    pub(crate) fn insert_named(
        &mut self,
        parent: u64,
        pid: u64,
        grants: SpawnGrants,
        app: u64,
        name: &[u8],
    ) -> Result<ChildHandle, TableError> {
        let slot = self
            .slots
            .iter()
            .position(Option::is_none)
            .ok_or(TableError::Full)?;
        self.next_serial = if self.next_serial >= ChildHandle::MAX_SERIAL {
            1
        } else {
            self.next_serial + 1
        };
        let handle = ChildHandle::new(pid, self.next_serial).ok_or(TableError::Full)?;
        self.slots[slot] = Some(ChildRecord {
            parent,
            handle,
            grants,
            app,
            name: ProgramName::new(name),
            status: ChildStatus::Running,
            wake: None,
        });
        Ok(handle)
    }

    fn index(&self, parent: u64, raw: u64) -> Result<usize, TableError> {
        self.slots
            .iter()
            .position(|slot| {
                slot.is_some_and(|record| record.parent == parent && record.handle.raw() == raw)
            })
            .ok_or(TableError::NotFound)
    }

    /// How the child is doing; an ended child's record is released.
    pub(crate) fn wait(&mut self, parent: u64, raw: u64) -> Result<ChildStatus, TableError> {
        let index = self.index(parent, raw)?;
        let status = self.slots[index].map_or(ChildStatus::Running, |record| record.status);
        if status != ChildStatus::Running {
            self.slots[index] = None;
        }
        Ok(status)
    }

    /// Binds `wake`; `true` when the child has already ended, so the caller signals at once.
    pub(crate) fn bind(
        &mut self,
        parent: u64,
        raw: u64,
        wake: W,
        bit: u32,
    ) -> Result<bool, TableError> {
        let index = self.index(parent, raw)?;
        let record = self.slots[index].as_mut().ok_or(TableError::NotFound)?;
        record.wake = Some((wake, bit));
        Ok(record.status != ChildStatus::Running)
    }

    /// The pid to tear down for `STOP`, or `None` when the child has already ended.
    pub(crate) fn stop_target(&self, parent: u64, raw: u64) -> Result<Option<u64>, TableError> {
        let index = self.index(parent, raw)?;
        Ok(self.slots[index].and_then(|record| {
            (record.status == ChildStatus::Running).then_some(record.handle.pid())
        }))
    }

    /// Records how the running child `pid` ended; returns its wake, if bound. Nothing for a pid
    /// that is not a running child.
    pub(crate) fn record_end(&mut self, pid: u64, status: ChildStatus) -> Option<(W, u32)> {
        let record =
            self.slots.iter_mut().flatten().find(|record| {
                record.handle.pid() == pid && record.status == ChildStatus::Running
            })?;
        record.status = status;
        record.wake
    }

    /// Removes every record whose parent is `parent` or one of its descendants, and writes the
    /// pids of those still running into `out` (parents before their children); returns how
    /// many. Each is torn down by the caller, and finds no record of its own left.
    #[cfg(test)]
    pub(crate) fn take_descendants(
        &mut self,
        parent: u64,
        out: &mut [u64; MAX_NATIVE_CHILDREN],
    ) -> usize {
        let mut apps = [0u64; MAX_NATIVE_CHILDREN];
        self.take_descendants_with_apps(parent, out, &mut apps)
    }

    /// [`Self::take_descendants`], also writing each running child's app word into `apps`
    /// (#478: the kernel records each one's end).
    pub(crate) fn take_descendants_with_apps(
        &mut self,
        parent: u64,
        out: &mut [u64; MAX_NATIVE_CHILDREN],
        apps: &mut [u64; MAX_NATIVE_CHILDREN],
    ) -> usize {
        let mut parents = [0u64; MAX_NATIVE_CHILDREN + 1];
        parents[0] = parent;
        let mut parent_count = 1;
        let mut running = 0;
        let mut next = 0;
        while next < parent_count {
            let current = parents[next];
            next += 1;
            for slot in &mut self.slots {
                let Some(record) = *slot else {
                    continue;
                };
                if record.parent != current {
                    continue;
                }
                *slot = None;
                if record.status == ChildStatus::Running {
                    out[running] = record.handle.pid();
                    apps[running] = record.app;
                    running += 1;
                    parents[parent_count] = record.handle.pid();
                    parent_count += 1;
                }
            }
        }
        running
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.slots.iter().flatten().count()
    }
}

/// #578: most pending tickets (queued starts not yet ended) at once, system wide: as many as
/// the loader's line has places, and as there, at most [`LOADER_ROW_MAX`] for one manifest
/// row. A ticket whose start has ended (its outcome unread) counts toward neither (review F1):
/// it holds no place in the line and no load.
pub(crate) const MAX_TICKETS: usize = LOADER_QUEUE_MAX;
/// Tickets kept at once, pending or not: one per caller at most, and a caller is a live
/// process, so never more than the scheduler has tasks. An unread outcome stays until its
/// caller reads it or ends, so a caller that never reads keeps one slot here, never a place.
pub(crate) const TICKET_SLOTS: usize = crate::limits::TASK_COUNT;
const _: () = assert!(clean_slate_native_abi::spawn::SPAWN_TICKETS_PER_CALLER == 1);
const _: () = assert!(TICKET_SLOTS >= MAX_TICKETS);

/// Where a queued start is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TicketState {
    /// Waiting in the loader's line or loading.
    Pending,
    /// What START would have returned: a child handle or a status, not yet read.
    Done(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TicketError {
    /// The caller already holds a ticket ([`SPAWN_TICKETS_PER_CALLER`](clean_slate_native_abi::spawn::SPAWN_TICKETS_PER_CALLER)).
    Held,
    /// [`MAX_TICKETS`] are outstanding, or [`LOADER_ROW_MAX`] of the caller's row.
    Full,
    /// Not a ticket of this caller's, or already read.
    NotFound,
}

/// One queued start (#578). `R` is what the kernel keeps to begin its load until it does.
pub(crate) struct Ticket<W, R> {
    owner: u64,
    row: u64,
    serial: u32,
    pub(crate) state: TicketState,
    wake: Option<(W, u32)>,
    /// The deadline of its place in the loader's line, once it has had one: past it the start
    /// times out even if the place has been taken away as stale.
    pub(crate) line_deadline: Option<u64>,
    /// #578 review round 3 (N2): when the loader freed with it first in line and its turn was
    /// kept for it. Its load must end by then and a load's time, whenever its caller takes it.
    #[cfg(clean_slate_native_spawn)]
    pub(crate) kept_at: Option<u64>,
    pub(crate) request: Option<R>,
}

/// The kernel's queued starts (#578): one per caller at most, [`MAX_TICKETS`] pending in all.
/// It holds no place in the line and no load itself (`native_spawn` keeps those), so it is
/// host-tested.
pub(crate) struct TicketTable<W, R> {
    slots: [Option<Ticket<W, R>>; TICKET_SLOTS],
    next_serial: u32,
}

impl<W: Copy, R> TicketTable<W, R> {
    pub(crate) const fn new() -> Self {
        Self {
            slots: [const { None }; TICKET_SLOTS],
            next_serial: 0,
        }
    }

    fn index(&self, owner: u64) -> Option<usize> {
        self.slots
            .iter()
            .position(|slot| slot.as_ref().is_some_and(|ticket| ticket.owner == owner))
    }

    /// A ticket for `owner`, of manifest row `row`: its serial.
    pub(crate) fn issue(&mut self, owner: u64, row: u64) -> Result<u32, TicketError> {
        if self.index(owner).is_some() {
            return Err(TicketError::Held);
        }
        let pending = || {
            self.slots
                .iter()
                .flatten()
                .filter(|t| t.state == TicketState::Pending)
        };
        if pending().count() >= MAX_TICKETS
            || pending().filter(|t| t.row == row).count() >= LOADER_ROW_MAX
        {
            return Err(TicketError::Full);
        }
        let slot = self
            .slots
            .iter()
            .position(Option::is_none)
            .ok_or(TicketError::Full)?;
        self.next_serial = self.next_serial.checked_add(1).unwrap_or(1);
        self.slots[slot] = Some(Ticket {
            owner,
            row,
            serial: self.next_serial,
            state: TicketState::Pending,
            wake: None,
            line_deadline: None,
            #[cfg(clean_slate_native_spawn)]
            kept_at: None,
            request: None,
        });
        Ok(self.next_serial)
    }

    /// `owner`'s ticket, whatever its serial.
    pub(crate) fn get_mut(&mut self, owner: u64) -> Option<&mut Ticket<W, R>> {
        let index = self.index(owner)?;
        self.slots[index].as_mut()
    }

    fn named(&mut self, owner: u64, serial: u32) -> Result<&mut Ticket<W, R>, TicketError> {
        self.get_mut(owner)
            .filter(|ticket| ticket.serial == serial)
            .ok_or(TicketError::NotFound)
    }

    /// Whether `owner` holds a ticket still pending.
    pub(crate) fn pending_of(&self, owner: u64) -> bool {
        self.index(owner)
            .and_then(|index| self.slots[index].as_ref())
            .is_some_and(|ticket| ticket.state == TicketState::Pending)
    }

    /// Whether any ticket is pending.
    pub(crate) fn any_pending(&self) -> bool {
        self.slots
            .iter()
            .flatten()
            .any(|ticket| ticket.state == TicketState::Pending)
    }

    pub(crate) fn state(&mut self, owner: u64, serial: u32) -> Result<TicketState, TicketError> {
        self.named(owner, serial).map(|ticket| ticket.state)
    }

    /// `owner`'s pending start ended with `status`; returns its wake, if bound. Nothing for a
    /// caller with no pending ticket.
    pub(crate) fn finish(&mut self, owner: u64, status: u64) -> Option<(W, u32)> {
        let ticket = self
            .get_mut(owner)
            .filter(|ticket| ticket.state == TicketState::Pending)?;
        ticket.state = TicketState::Done(status);
        ticket.request = None;
        ticket.wake
    }

    /// Binds `wake`; `true` when the outcome is already known.
    pub(crate) fn bind(
        &mut self,
        owner: u64,
        serial: u32,
        wake: W,
        bit: u32,
    ) -> Result<bool, TicketError> {
        let ticket = self.named(owner, serial)?;
        ticket.wake = Some((wake, bit));
        Ok(ticket.state != TicketState::Pending)
    }

    /// `owner`'s wake, if bound.
    pub(crate) fn wake_of(&self, owner: u64) -> Option<(W, u32)> {
        self.slots
            .iter()
            .flatten()
            .find(|ticket| ticket.owner == owner)
            .and_then(|ticket| ticket.wake)
    }

    /// The outcome, once known: the ticket is released. `None` while pending.
    pub(crate) fn take(&mut self, owner: u64, serial: u32) -> Result<Option<u64>, TicketError> {
        let TicketState::Done(status) = self.named(owner, serial)?.state else {
            return Ok(None);
        };
        if let Some(index) = self.index(owner) {
            self.slots[index] = None;
        }
        Ok(Some(status))
    }

    /// `owner` is torn down: its ticket goes, whatever its state; `true` when it held one.
    pub(crate) fn withdraw(&mut self, owner: u64) -> bool {
        match self.index(owner) {
            Some(index) => {
                self.slots[index] = None;
                true
            }
            None => false,
        }
    }

    /// The wakes of every pending ticket (at most [`MAX_TICKETS`]).
    pub(crate) fn pending_wakes(&self) -> [Option<(W, u32)>; MAX_TICKETS] {
        let mut out = [None; MAX_TICKETS];
        let pending = self
            .slots
            .iter()
            .flatten()
            .filter(|ticket| ticket.state == TicketState::Pending);
        for (to, ticket) in out.iter_mut().zip(pending) {
            *to = ticket.wake;
        }
        out
    }
}

/// A copied-in start request: the program name and argument block.
#[derive(Clone)]
pub(crate) struct StartRequest {
    pub(crate) name: [u8; PROGRAM_NAME_MAX],
    pub(crate) name_len: usize,
    pub(crate) argv: [u8; SPAWN_ARGV_MAX_BYTES],
    pub(crate) argv_len: usize,
}

impl StartRequest {
    pub(crate) fn name(&self) -> &[u8] {
        &self.name[..self.name_len]
    }

    pub(crate) fn argv(&self) -> &[u8] {
        &self.argv[..self.argv_len]
    }

    /// Whether the copied bytes are a valid name and argument block.
    pub(crate) fn is_well_formed(&self) -> bool {
        clean_slate_native_abi::spawn::valid_program_name(self.name())
            && validate_argv(self.argv()).is_ok()
    }
}

/// The app word a child started by a caller of app `parent_app` runs as (#478): the caller's
/// row, and the started program's own number. A program a spawned program starts is the new
/// program under the same row, not a program of a program.
pub(crate) const fn child_app_for(parent_app: u64, program: u16) -> u64 {
    app_with_program(app_row(parent_app), program)
}

#[cfg(clean_slate_native_spawn)]
pub(crate) use kernel::{
    child_app, child_program, handle_syscall, on_loader_request_done, on_process_ended,
    teardown_children_of,
};

/// The live kernel side: the global table, the syscall, the launch and the teardown hooks.
#[cfg(clean_slate_native_spawn)]
mod kernel {
    use super::*;
    use crate::arch::x86_64::cpu::without_interrupts;
    use crate::arch::x86_64::interrupt_context::SyscallContext;
    use crate::diagnostics::log::kernel_log_fmt;
    use crate::diagnostics::qemu::fatal_kernel_error;
    use crate::mm::frame_allocator::PageAllocator;
    #[cfg(not(test))]
    use crate::mm::user_access::copy_from_user;
    #[cfg(not(test))]
    use crate::mm::user_mapping::validate_user_pointer_range;
    use crate::process::domain::teardown_process_by_id;
    use crate::process::live_instance_generation;
    use crate::sched::work_set::{self, WorkSetBinding};
    use crate::service::package_launch::{
        load_buffers, load_deadline, loaded, other_app_name, resume_for, Answer, Load, LoadOutcome,
        LoadRequest, LoadStep, LoaderQueue, Resume, Turn,
    };
    use crate::service::service_lifecycle_controller_mut;
    use crate::sync::global_cell::GlobalCell;
    use crate::syscall::service_lifecycle_syscall_allocator_mut;
    use clean_slate_native_abi::spawn::package_refusal;
    use clean_slate_native_abi::spawn::{
        ProgramLaunchPage, PROGRAM_NO_CONSOLE, SPAWN_LOAD_PENDING, SPAWN_OP_BIND_LOAD,
        SPAWN_OP_BIND_WAKE, SPAWN_OP_LOAD_RESULT, SPAWN_OP_START, SPAWN_OP_START_QUEUED,
        SPAWN_OP_STOP, SPAWN_OP_WAIT,
    };
    use clean_slate_native_abi::status::{
        STATUS_EACCES, STATUS_EAGAIN, STATUS_EBADF, STATUS_EINVAL, STATUS_EIO, STATUS_ENOENT,
        STATUS_ETIMEDOUT,
    };
    use clean_slate_service_fixtures::native_programs::find_program;

    /// Exit status the kernel's teardown of a stopped or orphaned child records.
    const CHILD_TEARDOWN_STATUS: u64 = 0;

    static CHILDREN: GlobalCell<ChildTable<WorkSetBinding>> = GlobalCell::new(ChildTable::new());

    fn with_children<R>(f: impl FnOnce(&mut ChildTable<WorkSetBinding>) -> R) -> R {
        without_interrupts(|| f(unsafe { &mut *CHILDREN.get() }))
    }

    /// The child being started, `(pid, app word)`, from the moment its pid exists until it is
    /// in the table or rolled back (#478): the grants made to it on the way (its console line,
    /// its instance grants) are its own records too.
    static STARTING: GlobalCell<Option<(u64, u64)>> = GlobalCell::new(None);

    fn set_starting(starting: Option<(u64, u64)>) {
        without_interrupts(|| unsafe { *STARTING.get() = starting });
    }

    /// The app word of a running spawned child, or of the one being started: its row and its
    /// program (#409: its file accesses are that app's; #478).
    pub(crate) fn child_app(pid: u64) -> Option<u64> {
        with_children(|children| children.running_child(pid))
            .map(|(_, app)| app)
            .or_else(|| {
                without_interrupts(|| unsafe { *STARTING.get() })
                    .and_then(|(starting, app)| (starting == pid).then_some(app))
            })
    }

    /// The program number of `holder` when it is a running spawned child, else 0: what the
    /// audit log stamps on every record charged to it (#478).
    pub(crate) fn child_program(holder: u64) -> u16 {
        child_app(holder).map_or(0, clean_slate_native_abi::spawn::app_program)
    }

    pub(crate) fn handle_syscall(frame: &mut SyscallContext) {
        let Ok(caller) = crate::syscall::current_syscall_caller_pid() else {
            frame.rax = STATUS_EACCES;
            return;
        };
        dispatch(frame, caller);
    }

    /// Syscall 30 for `caller`.
    fn dispatch(frame: &mut SyscallContext, caller: u64) {
        // #446: a caller with a load in progress continues it, or abandons it.
        match resume_for(pending_key(), caller, frame.rdi, registers_of(frame)) {
            Resume::Fresh => {}
            Resume::Continue => {
                frame.rax = drive_package(frame, caller);
                return;
            }
            Resume::Abandon => {
                abandon_load_of(caller);
                frame.rax = STATUS_EINVAL;
                return;
            }
        }
        frame.rax = match frame.rdi {
            SPAWN_OP_START => start(frame, caller),
            SPAWN_OP_WAIT => wait(frame, caller),
            SPAWN_OP_BIND_WAKE => bind_wake(frame, caller),
            SPAWN_OP_STOP => stop(frame, caller),
            SPAWN_OP_START_QUEUED => start_queued(frame, caller),
            SPAWN_OP_BIND_LOAD => bind_load(frame, caller),
            SPAWN_OP_LOAD_RESULT => load_result(frame, caller),
            _ => STATUS_EINVAL,
        };
        // #563 review M2: a START that waits for the loader blocks and never gets here; every
        // other way a START (or any call) returns gives up the caller's place in the line, a
        // retried START refused before it reached the line included. #578: a pending queued
        // start keeps its place; only its outcome, or its caller's end, gives it up.
        if !with_tickets(|tickets| tickets.pending_of(caller)) {
            leave_line(caller);
        }
    }

    fn reserved_zero(registers: &[u64]) -> bool {
        registers.iter().all(|register| *register == 0)
    }

    /// The spawn grants and app of `pid`: a running child's own, or its live row's.
    fn held_by(pid: u64) -> Option<(SpawnGrants, u64)> {
        if let Some(child) = with_children(|children| children.running_child(pid)) {
            return Some(child);
        }
        let (service, grants) =
            crate::service::control::with_service_lifecycle_controller(|controller| {
                controller.row_for_live_pid(pid)
            })?;
        Some((row_spawn_grants(grants), u64::from(service.0)))
    }

    fn copy_request(frame: &SyscallContext) -> Option<StartRequest> {
        let name_len = usize::try_from(frame.rdx).ok()?;
        let argv_len = usize::try_from(frame.r8).ok()?;
        if name_len == 0 || name_len > PROGRAM_NAME_MAX || argv_len > SPAWN_ARGV_MAX_BYTES {
            return None;
        }
        let mut request = StartRequest {
            name: [0; PROGRAM_NAME_MAX],
            name_len,
            argv: [0; SPAWN_ARGV_MAX_BYTES],
            argv_len,
        };
        copy_in(&mut request.name[..name_len], frame.rsi)?;
        if argv_len > 0 {
            copy_in(&mut request.argv[..argv_len], frame.r10)?;
        }
        request.is_well_formed().then_some(request)
    }

    #[cfg(not(test))]
    fn copy_in(to: &mut [u8], from: u64) -> Option<()> {
        validate_user_pointer_range(from, to.len() as u64).ok()?;
        copy_from_user(to, from).ok()
    }

    /// Host tests have no user address space: a test's frame names its own buffers.
    #[cfg(test)]
    fn copy_in(to: &mut [u8], from: u64) -> Option<()> {
        to.copy_from_slice(unsafe { core::slice::from_raw_parts(from as *const u8, to.len()) });
        Some(())
    }

    /// A start request that passed the checks that need no kernel state but the caller's
    /// grants: its grant bits, its copied name and arguments, and its caller's app word.
    struct Checked {
        requested: SpawnGrants,
        request: StartRequest,
        app: u64,
    }

    /// The checks START and START_QUEUED make first, before a ticket, a place in the line or
    /// a load: grant bits known, a well-formed request copied, and (audited) the caller may
    /// pass on what it names. A refusal is the call's status.
    fn check_start(frame: &SyscallContext, caller: u64) -> Result<Checked, u64> {
        let requested = SpawnGrants::from_bits(frame.r9).ok_or(STATUS_EINVAL)?;
        let request = copy_request(frame).ok_or(STATUS_EINVAL)?;
        let (held, app) = held_by(caller).unwrap_or((SpawnGrants::empty(), 0));
        refuse_undelegated(caller, held, requested, request.name())?;
        Ok(Checked {
            requested,
            request,
            app,
        })
    }

    /// `caller`, holding `held`, may pass on `requested`; otherwise the refusal is audited,
    /// logged and answered, the same for START, a queued start and (#578 review F4) a queued
    /// start's turn at the loader.
    fn refuse_undelegated(
        caller: u64,
        held: SpawnGrants,
        requested: SpawnGrants,
        name: &[u8],
    ) -> Result<(), u64> {
        let Err(refusal) = check_delegation(held, requested) else {
            return Ok(());
        };
        let missing = match refusal {
            Delegation::NoSpawnGrant | Delegation::ConsoleClientAndSession => SpawnGrants::empty(),
            Delegation::NotHeld(missing) => missing,
        };
        if !matches!(refusal, Delegation::ConsoleClientAndSession) {
            let generation = live_instance_generation(caller).map_or(0, |g| g.0);
            crate::capability::audit::record(refusal_event(caller, generation, missing));
        }
        kernel_log_fmt(format_args!(
            "[SPWN] start refused parent={caller} program={} reason={refusal:?}\n",
            core::str::from_utf8(name).unwrap_or("?")
        ));
        Err(match refusal {
            Delegation::ConsoleClientAndSession => STATUS_EINVAL,
            _ => STATUS_EACCES,
        })
    }

    /// START.
    fn start(frame: &mut SyscallContext, caller: u64) -> u64 {
        match check_start(frame, caller) {
            Ok(checked) => start_checked(frame, caller, &checked, false),
            Err(status) => status,
        }
    }

    /// The rest of START, or (#578, `queued`) of START_QUEUED, once [`check_start`] passed:
    /// the same checks, refusals and audit records either way. A queued start never blocks:
    /// where START would wait for the loader or for a read, it answers [`SPAWN_LOAD_PENDING`].
    fn start_checked(
        frame: &mut SyscallContext,
        caller: u64,
        checked: &Checked,
        queued: bool,
    ) -> u64 {
        let Checked {
            requested,
            ref request,
            app,
        } = *checked;
        let Some(program) = find_program(request.name()) else {
            // #446: not in the program table; an installed app of that name, if any.
            return start_package(frame, caller, app, request, queued);
        };
        if !with_children(|children| children.has_room()) {
            return STATUS_EAGAIN;
        }
        let child = Child {
            name: program.name.as_bytes(),
            grants: requested,
            app: child_app_for(app, program.id),
            memory_pages: program.memory_pages,
            image: Image::Table(program),
        };
        match start_child(caller, app, &child, request.argv()) {
            Ok((handle, pid, _)) => {
                kernel_log_fmt(format_args!(
                    "[SPWN] start program={} pid={pid} parent={caller} grants={:#x}\n",
                    program.name,
                    requested.bits()
                ));
                handle.raw()
            }
            Err(status) => status,
        }
    }

    /// #446: the one installed-app start in progress, system wide. It is begun once, from a
    /// START whose request was copied and checked once, and lives in kernel memory until the
    /// start ends: the caller's restarted syscalls continue it ([`drive_package`]) and never
    /// read user memory again. Every way it ends goes through [`end_load`], which withdraws
    /// the request in flight and frees the loader.
    ///
    /// There is one loader (#563): while one caller's start loads, other installed-app starts
    /// wait in line ([`LINE`], `LoaderQueue`) for it, in arrival order, and the loader goes to
    /// the first in line once it is free, so a spawn-grant holder that starts installed apps
    /// in a loop asks again behind them. Each load is bounded by its deadline
    /// (`LOAD_TIMEOUT_NS`), each wait by `LOADER_WAIT_NS`, and the line by `LOADER_QUEUE_MAX`
    /// (one more caller gets `STATUS_EAGAIN`).
    struct PendingLoad {
        owner: u64,
        /// `rsi`, `rdx`, `r10`, `r8`, `r9` of the START that began it.
        registers: [u64; 5],
        request: StartRequest,
        /// The caller's app word when it began.
        app: u64,
        load: Load,
        /// #578: a queued start's load: its caller steps it with LOAD_RESULT (woken by the
        /// read's completion), never by a restarted START, so [`resume_for`] does not apply.
        queued: bool,
    }

    static PENDING: GlobalCell<Option<PendingLoad>> = GlobalCell::new(None);

    fn with_pending<R>(f: impl FnOnce(&mut Option<PendingLoad>) -> R) -> R {
        without_interrupts(|| f(unsafe { &mut *PENDING.get() }))
    }

    /// #563: the callers waiting for the loader.
    static LINE: GlobalCell<LoaderQueue> = GlobalCell::new(LoaderQueue::new());

    /// The pending load and the line together, so a turn is decided against the loader as it
    /// is.
    fn with_loader<R>(f: impl FnOnce(&mut Option<PendingLoad>, &mut LoaderQueue) -> R) -> R {
        without_interrupts(|| f(unsafe { &mut *PENDING.get() }, unsafe { &mut *LINE.get() }))
    }

    /// What the waiters for the loader block on: woken whenever the loader is freed or a
    /// place in the line is given up while it is free.
    const LOADER_FREE_KEY: crate::sched::wait::WaitKey = crate::sched::wait::WaitKey(0x4A << 56);

    /// Wakes the line to ask again, when the loader is free and someone waits.
    ///
    /// #578 review round 2 (H1): this runs wherever a load ends or a place is given up,
    /// teardown inside a controller method included (#521), so it takes nothing a caller's
    /// turn needs: not the controller (`held_by`), and no turn. When the first in line is a
    /// queued start, its turn is kept for it ([`keep_turn`]) and its caller is woken to take
    /// it, with the checks a turn makes ([`take_turn`]), in its own LOAD_RESULT.
    fn wake_line() {
        let first = with_loader(|pending, line| {
            if pending.is_none() {
                line.first()
            } else {
                None
            }
        });
        let Some(first) = first else {
            return;
        };
        if with_tickets(|tickets| tickets.pending_of(first)) {
            keep_turn(first);
            signal_ticket(first);
        }
        // A blocking START asks again: its own turn, or to block no later than the kept one's
        // place turns stale.
        crate::sched::wait::wake_all_registered(LOADER_FREE_KEY);
    }

    /// The loader is free and `owner`'s queued start is first in line: its place ends within a
    /// load's time (`LOAD_TIMEOUT_NS`), and (round 3 N2) so does the load it begins, counted
    /// from now ([`Ticket::kept_at`]), so one place holds the loader no longer than a load's
    /// time, as `LOADER_WAIT_NS` counts it. Should its caller not take the turn by then, the
    /// next caller to ask once the place is stale (`LOADER_STALE_NS` on) takes the place away
    /// and ends the start with `STATUS_ETIMEDOUT` ([`end_placeless_tickets`]); the ticket timer
    /// wakes the waiting callers for that.
    fn keep_turn(owner: u64) {
        use crate::service::package_launch::{LOADER_STALE_NS, LOAD_TIMEOUT_NS};
        let Some(now) = now_ns() else {
            return;
        };
        let Some(deadline) =
            with_loader(|_, line| line.end_place_by(owner, now.saturating_add(LOAD_TIMEOUT_NS)))
        else {
            return;
        };
        with_tickets(|tickets| {
            if let Some(ticket) = tickets.get_mut(owner) {
                ticket.line_deadline = Some(deadline);
                ticket.kept_at = ticket.kept_at.or(Some(now));
            }
        });
        arm_ticket_timer(deadline.saturating_add(LOADER_STALE_NS));
    }

    /// `caller` gives up its place in the line, if it has one.
    fn leave_line(caller: u64) {
        if with_loader(|_, line| line.leave(caller)) {
            wake_line();
        }
    }

    fn registers_of(frame: &SyscallContext) -> [u64; 5] {
        [frame.rsi, frame.rdx, frame.r10, frame.r8, frame.r9]
    }

    /// The pending load's owner and registers, for [`resume_for`]: a blocking START's only.
    fn pending_key() -> Option<(u64, [u64; 5])> {
        with_pending(|pending| {
            pending
                .as_ref()
                .filter(|pending| !pending.queued)
                .map(|pending| (pending.owner, pending.registers))
        })
    }

    /// Takes the pending load out if it is `caller`'s, withdrawing its request in flight.
    fn end_load(caller: u64) -> Option<PendingLoad> {
        let ended = with_pending(|pending| {
            if pending
                .as_ref()
                .is_some_and(|pending| pending.owner == caller)
            {
                pending.take()
            } else {
                None
            }
        })?;
        if let Some(request) = ended.load.outstanding() {
            crate::capability::object::cancel_kernel_load(HolderId(caller), request);
        }
        // #563: the first in line may begin.
        wake_line();
        Some(ended)
    }

    /// `caller` is being torn down, or made a call that abandons its load: its load ends with
    /// nothing started, and (#563) it gives up any place in the line. A queued start's ticket
    /// goes first on teardown ([`withdraw_ticket_of`]), so the line's next turn cannot begin a
    /// load for it.
    pub(crate) fn abandon_load_of(caller: u64) {
        leave_line(caller);
        if end_load(caller).is_some() {
            kernel_log_fmt(format_args!(
                "[SPWN] package load abandoned parent={caller}\n"
            ));
        }
    }

    #[cfg(not(test))]
    fn now_ns() -> Option<u64> {
        crate::time::tsc_hz().map(|_| crate::time::monotonic_ns())
    }

    /// Host tests set the clock per test thread (the TSC calibration is shared by all).
    #[cfg(test)]
    fn now_ns() -> Option<u64> {
        tests::CLOCK.with(core::cell::Cell::get)
    }

    /// #446: begins the start of the installed app the caller named: not in the program
    /// table. The room check is made here, before anything is read, and again once the load
    /// has ended; the request is the one `start` copied and checked, copied into the pending
    /// load when it begins and kept from there on. A start that must wait for the loader
    /// (#563) blocks and runs again from the top; `handle_syscall` gives up its place in the
    /// line whenever it returns instead.
    ///
    /// #578: a queued start (`queued`) makes the same checks in the same order. Its request is
    /// kept with its ticket; where START would block it answers [`SPAWN_LOAD_PENDING`] and
    /// keeps its place, and its caller takes each later step with LOAD_RESULT.
    fn start_package(
        frame: &mut SyscallContext,
        caller: u64,
        app: u64,
        request: &StartRequest,
        queued: bool,
    ) -> u64 {
        // One load per caller: a blocking START beside the caller's own pending queued start
        // would share its place in the line.
        if !queued && with_tickets(|tickets| tickets.pending_of(caller)) {
            kernel_log_fmt(format_args!(
                "[SPWN] package load refused parent={caller}: queued start pending\n"
            ));
            return STATUS_EAGAIN;
        }
        if let Err(status) = package_ready(request.name(), storage_has_run()) {
            return status;
        }
        // Review L-a: no calibrated clock, no deadline, so no load.
        let now = now_ns();
        let Some(deadline) = load_deadline(now) else {
            kernel_log_fmt(format_args!(
                "[SPWN] package load refused parent={caller}: no calibrated clock\n"
            ));
            return STATUS_EAGAIN;
        };
        let Some(load) = Load::new(request.name(), deadline) else {
            return STATUS_ENOENT;
        };
        let now = now.unwrap_or(0);
        // #578: a queued start's load whose caller has not stepped it past its deadline ends.
        expire_queued_load(now);
        if queued {
            with_tickets(|tickets| {
                if let Some(ticket) = tickets.get_mut(caller) {
                    ticket.request = Some(QueuedRequest {
                        registers: registers_of(frame),
                        request: request.clone(),
                        app,
                    });
                }
            });
        }
        // #563: the loader is the caller's when it is free and no one is ahead in line;
        // otherwise the caller waits its turn.
        let answer = with_loader(|pending, line| {
            let answer = line.turn(caller, app_row(app), now, pending.is_some());
            if answer.turn == Turn::Begin {
                *pending = Some(PendingLoad {
                    owner: caller,
                    registers: registers_of(frame),
                    request: request.clone(),
                    app,
                    load,
                    queued,
                });
            }
            answer
        });
        if answer.wake_line {
            end_placeless_tickets(caller);
            wake_line();
        }
        if queued && answer.turn == Turn::Begin {
            queued_load_began();
        }
        match answer.turn {
            Turn::Begin if queued => {
                with_tickets(|tickets| {
                    if let Some(ticket) = tickets.get_mut(caller) {
                        ticket.request = None;
                    }
                });
                drive_queued(caller)
            }
            Turn::Begin => drive_package(frame, caller),
            Turn::Wait { deadline_ns } if queued => queued_wait(caller, deadline_ns),
            Turn::Wait { deadline_ns } => wait_for_loader(frame, queued_load_deadline(deadline_ns)),
            Turn::Full => {
                kernel_log_fmt(format_args!(
                    "[SPWN] package load refused parent={caller}: loader line full\n"
                ));
                STATUS_EAGAIN
            }
            Turn::TimedOut => {
                kernel_log_fmt(format_args!(
                    "[SPWN] package load timed out waiting for the loader parent={caller}\n"
                ));
                STATUS_ETIMEDOUT
            }
        }
    }

    /// The checks of an installed-app start that depend on the kernel's state, made each time
    /// it asks for the loader: room in the child table (`STATUS_EAGAIN`), a name that can be
    /// installed (`STATUS_ENOENT`), and a live storage service to read it from. Without one,
    /// what is installed is not known: `STATUS_EIO` if storage has run (`storage_ran`), and
    /// `STATUS_ENOENT` on a kernel that never had it. Checked before the clock, so a kernel
    /// without storage answers an unknown name as before.
    fn package_ready(name: &[u8], storage_ran: bool) -> Result<(), u64> {
        if !with_children(|children| children.has_room()) {
            return Err(STATUS_EAGAIN);
        }
        if clean_slate_native_abi::apps::record_file_name(name).is_none() {
            return Err(STATUS_ENOENT);
        }
        if !crate::capability::object::object_service_available() {
            return Err(if storage_ran {
                STATUS_EIO
            } else {
                STATUS_ENOENT
            });
        }
        Ok(())
    }

    /// Whether the storage service has been launched since this kernel booted: its generation
    /// is 0 until its first launch succeeds and never goes back. It reads the controller, as
    /// [`held_by`] does, so only a caller's own syscall may ask.
    fn storage_has_run() -> bool {
        crate::service::instance_generation::live_instance_generation_for_service(
            clean_slate_service_fixtures::STORAGE_SERVICE_ID,
        )
        .is_some_and(|generation| generation.0 != 0)
    }

    /// #578 review F4: what a blocking START checks again each time it runs from the top to
    /// ask for the loader, for a queued start's turn: [`refuse_undelegated`] against what
    /// `owner` holds now, then [`package_ready`]. Storage has run: the start passed
    /// [`package_ready`] with the service live before it got its place.
    fn recheck_start(owner: u64, requested: SpawnGrants, name: &[u8]) -> Result<(), u64> {
        let held = held_by(owner).map_or(SpawnGrants::empty(), |(held, _)| held);
        refuse_undelegated(owner, held, requested, name)?;
        package_ready(name, true)
    }

    /// #578 review F2: a queued start's load began. A blocking START that waits for the loader
    /// blocked with a deadline that did not know of it; woken, it asks again and blocks no
    /// later than this load's deadline ([`queued_load_deadline`]), so it ends the load
    /// ([`expire_queued_load`]) should the load's caller not step it.
    fn queued_load_began() {
        crate::sched::wait::wake_all_registered(LOADER_FREE_KEY);
    }

    /// Blocks the caller until the loader is freed or `deadline_ns`; either way its START runs
    /// again from the top and asks for its turn again (#563). Returns only if the block
    /// fails, which is fatal.
    fn wait_for_loader(frame: &mut SyscallContext, deadline_ns: u64) -> u64 {
        use crate::sched::wait::{block_current_thread_with_resume, BlockedResume, Deadline};
        use clean_slate_native_abi::spawn::SYSCALL_NR_SPAWN;
        if let Err(message) = block_current_thread_with_resume(
            frame as *mut SyscallContext,
            LOADER_FREE_KEY,
            Some(Deadline::MonotonicNs(deadline_ns)),
            BlockedResume::RetrySyscall {
                nr: SYSCALL_NR_SPAWN,
            },
        ) {
            fatal_kernel_error(message);
        }
        STATUS_EAGAIN
    }

    /// Runs `caller`'s load until it ends or a request is pending (the caller then blocks
    /// and this runs again when the syscall restarts). Every return goes through
    /// [`finish_package`].
    fn drive_package(frame: &mut SyscallContext, caller: u64) -> u64 {
        match drive(caller) {
            Driven::Finished(status) => status,
            Driven::Waiting { request, deadline } => {
                block_until_done(frame, request, deadline);
                STATUS_EAGAIN
            }
        }
    }

    /// Where [`drive`] left a load.
    enum Driven {
        /// The load ended and [`finish_package`] answered this.
        Finished(u64),
        /// Request `request` is not served yet; the load's deadline is `deadline`.
        Waiting { request: u64, deadline: Option<u64> },
    }

    /// Runs `caller`'s load until it ends or a request is not served yet.
    fn drive(caller: u64) -> Driven {
        use crate::capability::object::{apps_read_poll, apps_read_submit, SyscallQueueError};
        use clean_slate_native_abi::object::{
            OBJECT_MAX_PAYLOAD_BYTES, OBJECT_OP_LIST, OBJECT_OP_LOOKUP, OBJECT_OP_READ_AT,
            OBJECT_STATUS_PENDING,
        };

        loop {
            let live = crate::capability::object::object_service_available();
            let now = now_ns().unwrap_or(0);
            let Some(step) = with_pending(|pending| {
                pending
                    .as_ref()
                    .filter(|pending| pending.owner == caller)
                    .map(|pending| pending.load.step(now, live))
            }) else {
                return Driven::Finished(STATUS_EAGAIN);
            };
            let outcome = match step {
                LoadStep::Done(outcome) => Some(outcome),
                LoadStep::Submit(request) => {
                    let ask = [0u8; OBJECT_MAX_PAYLOAD_BYTES];
                    let submitted = match request {
                        LoadRequest::Lookup(file) => apps_read_submit(
                            HolderId(caller),
                            OBJECT_OP_LOOKUP,
                            0,
                            0,
                            file.as_bytes(),
                        ),
                        LoadRequest::List { start } => {
                            apps_read_submit(HolderId(caller), OBJECT_OP_LIST, 0, start, &[])
                        }
                        LoadRequest::Read {
                            object,
                            offset,
                            len,
                        } => apps_read_submit(
                            HolderId(caller),
                            OBJECT_OP_READ_AT,
                            object,
                            offset,
                            &ask[..len.min(OBJECT_MAX_PAYLOAD_BYTES)],
                        ),
                    };
                    match submitted {
                        Ok(id) => {
                            with_pending(|pending| {
                                if let Some(pending) = pending.as_mut() {
                                    pending.load.submitted(id);
                                }
                            });
                            None
                        }
                        Err(_) => Some(LoadOutcome::QueueFull),
                    }
                }
                LoadStep::Poll(id) => {
                    let mut chunk = [0u8; OBJECT_MAX_PAYLOAD_BYTES];
                    match apps_read_poll(HolderId(caller), id, &mut chunk) {
                        Ok(OBJECT_STATUS_PENDING) => {
                            let deadline = with_pending(|pending| {
                                pending.as_ref().map(|pending| pending.load.deadline_ns())
                            });
                            return Driven::Waiting {
                                request: id,
                                deadline,
                            };
                        }
                        Ok(read) => match usize::try_from(read).ok().and_then(|n| chunk.get(..n)) {
                            Some(bytes) => with_pending(|pending| {
                                pending.as_mut().and_then(|pending| {
                                    pending.load.took(bytes, &mut load_buffers())
                                })
                            }),
                            None => Some(LoadOutcome::Unreadable("oversized read")),
                        },
                        Err(SyscallQueueError::CompletionStatus(status)) => {
                            with_pending(|pending| {
                                pending
                                    .as_mut()
                                    .and_then(|pending| pending.load.failed_with(status))
                            })
                        }
                        Err(_) => Some(LoadOutcome::QueueFull),
                    }
                }
            };
            if let Some(outcome) = outcome {
                return Driven::Finished(finish_package(caller, outcome));
            }
        }
    }

    /// Blocks the caller until request `id` completes or the load's deadline passes; either
    /// way the syscall runs again and [`drive_package`] picks the load up (or times it out).
    fn block_until_done(frame: &mut SyscallContext, id: u64, deadline: Option<u64>) {
        use crate::sched::wait::{block_current_thread_with_resume, BlockedResume, Deadline};
        use clean_slate_native_abi::spawn::SYSCALL_NR_SPAWN;
        if let Err(message) = block_current_thread_with_resume(
            frame as *mut SyscallContext,
            crate::capability::object::object_request_wait_key(id),
            deadline.map(Deadline::MonotonicNs),
            BlockedResume::RetrySyscall {
                nr: SYSCALL_NR_SPAWN,
            },
        ) {
            fatal_kernel_error(message);
        }
    }

    // --- #578: queued starts ---------------------------------------------------------------
    //
    // A queued start is START without the blocks: the same checks, refusals, audit records and
    // log lines, the same place in the loader's line and the same load, all charged to the
    // caller. Each step that would block answers `SPAWN_LOAD_PENDING`; the caller takes the
    // next step with LOAD_RESULT when its bound work-set bit says one may be due. That bit is
    // set when the load's read completes or the storage service goes away
    // ([`on_loader_request_done`]), when its turn comes ([`wake_line`], which keeps the turn for
    // it: [`keep_turn`]), and at its next deadline ([`arm_ticket_timer`]). Its turn, with the
    // checks a turn makes ([`take_turn`]), its load and the child's start all run in its
    // caller's own calls, never in another process's context (round 2 H1), so a caller torn down while its
    // start is queued leaves no half-started process: its ticket, place and load go with it
    // ([`withdraw_ticket_of`], [`abandon_load_of`]). A load nobody steps past its deadline is
    // ended by whoever next asks for the loader ([`expire_queued_load`]).

    /// What a queued start keeps until its load begins: START's registers and the request
    /// copied from them, once, and the caller's app word.
    struct QueuedRequest {
        registers: [u64; 5],
        request: StartRequest,
        app: u64,
    }

    static TICKETS: GlobalCell<TicketTable<WorkSetBinding, QueuedRequest>> =
        GlobalCell::new(TicketTable::new());

    fn with_tickets<R>(f: impl FnOnce(&mut TicketTable<WorkSetBinding, QueuedRequest>) -> R) -> R {
        without_interrupts(|| f(unsafe { &mut *TICKETS.get() }))
    }

    /// START_QUEUED: a ticket at once; the start itself as START makes it, without blocking.
    /// #578 review F1: START's first checks ([`check_start`]) come before the ticket, so a
    /// caller they refuse gets the refusal back at once and never holds a ticket.
    fn start_queued(frame: &mut SyscallContext, caller: u64) -> u64 {
        let checked = match check_start(frame, caller) {
            Ok(checked) => checked,
            Err(status) => return status,
        };
        // One load per caller: not beside a blocking START of its own (another thread's).
        let loading = with_loader(|pending, line| {
            pending
                .as_ref()
                .is_some_and(|pending| pending.owner == caller)
                || line.holds(caller)
        });
        let row = app_row(checked.app);
        let issued = if loading {
            Err(TicketError::Held)
        } else {
            with_tickets(|tickets| tickets.issue(caller, row))
        };
        let serial = match issued {
            Ok(serial) => serial,
            Err(error) => {
                kernel_log_fmt(format_args!(
                    "[SPWN] queued start refused parent={caller} reason={error:?}\n"
                ));
                return STATUS_EAGAIN;
            }
        };
        let status = start_checked(frame, caller, &checked, true);
        if status != SPAWN_LOAD_PENDING {
            finish_ticket(caller, status, false);
        }
        u64::from(serial)
    }

    /// BIND_LOAD: the ticket's bit is set at once, so an outcome already known, or a read that
    /// completed before the bind, is not missed; then whenever a step may be due.
    fn bind_load(frame: &SyscallContext, caller: u64) -> u64 {
        if !reserved_zero(&[frame.r8, frame.r9]) {
            return STATUS_EINVAL;
        }
        let Ok(serial) = u32::try_from(frame.rsi) else {
            return STATUS_EBADF;
        };
        let Ok(bit) = work_set::bind_bit(frame.r10) else {
            return STATUS_EINVAL;
        };
        let Ok(binding) = work_set::bind(HolderId(caller), frame.rdx) else {
            return STATUS_EINVAL;
        };
        match with_tickets(|tickets| tickets.bind(caller, serial, binding, bit)) {
            Ok(_) => {
                work_set::signal(binding, bit);
                0
            }
            Err(_) => STATUS_EBADF,
        }
    }

    /// LOAD_RESULT: takes the start's next step without blocking; answers its outcome (and
    /// releases the ticket) or [`SPAWN_LOAD_PENDING`].
    fn load_result(frame: &SyscallContext, caller: u64) -> u64 {
        if !reserved_zero(&[frame.rdx, frame.r10, frame.r8, frame.r9]) {
            return STATUS_EINVAL;
        }
        let Ok(serial) = u32::try_from(frame.rsi) else {
            return STATUS_EBADF;
        };
        match with_tickets(|tickets| tickets.state(caller, serial)) {
            Err(_) => return STATUS_EBADF,
            Ok(TicketState::Pending) => {
                let status = step_ticket(caller);
                if status != SPAWN_LOAD_PENDING {
                    finish_ticket(caller, status, false);
                }
            }
            Ok(TicketState::Done(_)) => {}
        }
        let answer = match with_tickets(|tickets| tickets.take(caller, serial)) {
            Ok(Some(status)) => status,
            Ok(None) => SPAWN_LOAD_PENDING,
            Err(_) => STATUS_EBADF,
        };
        cancel_ticket_timer_if_idle();
        answer
    }

    /// The next step of `caller`'s pending queued start.
    fn step_ticket(caller: u64) -> u64 {
        let Some(now) = now_ns() else {
            kernel_log_fmt(format_args!(
                "[SPWN] package load refused parent={caller}: no calibrated clock\n"
            ));
            return STATUS_EAGAIN;
        };
        let own_load =
            || with_pending(|pending| pending.as_ref().is_some_and(|p| p.owner == caller));
        if own_load() {
            return drive_queued(caller);
        }
        // Another queued start's load past its deadline ends first; the line it frees may
        // begin this caller's load.
        expire_queued_load(now);
        if own_load() {
            return drive_queued(caller);
        }
        let (status, wake) = take_turn(caller, now);
        if wake {
            end_placeless_tickets(caller);
            wake_line();
        }
        if status == SPAWN_LOAD_PENDING && own_load() {
            return drive_queued(caller);
        }
        status
    }

    /// Runs `caller`'s queued load until it ends or a read is not served yet.
    fn drive_queued(caller: u64) -> u64 {
        match drive(caller) {
            Driven::Finished(status) => status,
            Driven::Waiting { deadline, .. } => {
                if let Some(deadline) = deadline {
                    arm_ticket_timer(deadline);
                }
                SPAWN_LOAD_PENDING
            }
        }
    }

    /// A queued start waiting in line: it keeps its place's deadline and is woken by then.
    fn queued_wait(caller: u64, block_deadline_ns: u64) -> u64 {
        let own = with_loader(|_, line| line.deadline_of(caller));
        with_tickets(|tickets| {
            if let Some(ticket) = tickets.get_mut(caller) {
                ticket.line_deadline = ticket.line_deadline.or(own);
            }
        });
        arm_ticket_timer(queued_load_deadline(block_deadline_ns));
        SPAWN_LOAD_PENDING
    }

    /// A pending queued start that is not loading asks for the loader at `now`, as START's
    /// `start_package` does, without blocking: its answer ([`SPAWN_LOAD_PENDING`] while it
    /// waits, or once its load has begun) and whether places were given up. It does not drive
    /// the load. Only the owner's own call runs it (round 2 H1: [`recheck_start`] reads the
    /// controller, which a teardown that reaches [`wake_line`] may hold).
    ///
    /// #578 review F4: each time it asks it makes the checks a blocking START makes when it
    /// runs again from the top to ask, with the same refusals, audit records and log lines:
    /// the caller may still pass on the grants it named, the child table has room, and the
    /// storage service is there. A refused start gives up its place.
    fn take_turn(owner: u64, now: u64) -> (u64, bool) {
        let asked = with_tickets(|tickets| {
            let ticket = tickets.get_mut(owner)?;
            let queued = ticket.request.as_ref()?;
            Some((
                app_row(queued.app),
                ticket.line_deadline,
                ProgramName::new(queued.request.name()),
                SpawnGrants::from_bits(queued.registers[4]).unwrap_or_default(),
                ticket.kept_at,
            ))
        });
        // Round 3 (N2): a turn kept for it has used up part of the load's time already, so the
        // loader is never held longer than a load's time from when it freed.
        let load = asked.and_then(|(_, _, name, _, kept_at)| {
            load_deadline(Some(now))
                .map(|deadline| {
                    kept_at.map_or(deadline, |kept| {
                        deadline.min(
                            kept.saturating_add(crate::service::package_launch::LOAD_TIMEOUT_NS),
                        )
                    })
                })
                .and_then(|deadline| Load::new(name.as_bytes(), deadline))
        });
        let (Some((row, line_deadline, name, requested, _)), Some(load)) = (asked, load) else {
            // Nothing to begin with: it gives up its place.
            let left = with_loader(|_, line| line.leave(owner));
            return (STATUS_ENOENT, left);
        };
        let loading = with_pending(|pending| pending.as_ref().is_some_and(|p| p.owner == owner));
        if !loading {
            if let Err(status) = recheck_start(owner, requested, name.as_bytes()) {
                let left = with_loader(|_, line| line.leave(owner));
                return (status, left);
            }
        }
        let load_deadline_ns = load.deadline_ns();
        let mut began = false;
        let answer = with_loader(|pending, line| {
            if pending
                .as_ref()
                .is_some_and(|pending| pending.owner == owner)
            {
                return Answer {
                    turn: Turn::Begin,
                    wake_line: false,
                };
            }
            // Its place is gone (taken away as stale) and its deadline has passed.
            if line_deadline.is_some_and(|deadline| now >= deadline) && !line.holds(owner) {
                return Answer {
                    turn: Turn::TimedOut,
                    wake_line: false,
                };
            }
            let answer = line.turn(owner, row, now, pending.is_some());
            if answer.turn == Turn::Begin {
                let queued = with_tickets(|tickets| {
                    tickets
                        .get_mut(owner)
                        .and_then(|ticket| ticket.request.take())
                });
                if let Some(queued) = queued {
                    *pending = Some(PendingLoad {
                        owner,
                        registers: queued.registers,
                        request: queued.request,
                        app: queued.app,
                        load,
                        queued: true,
                    });
                    began = true;
                }
            }
            answer
        });
        if began {
            queued_load_began();
        }
        let status = match answer.turn {
            Turn::Begin => {
                arm_ticket_timer(load_deadline_ns);
                SPAWN_LOAD_PENDING
            }
            Turn::Wait { deadline_ns } => queued_wait(owner, deadline_ns),
            Turn::Full => {
                kernel_log_fmt(format_args!(
                    "[SPWN] package load refused parent={owner}: loader line full\n"
                ));
                STATUS_EAGAIN
            }
            Turn::TimedOut => {
                kernel_log_fmt(format_args!(
                    "[SPWN] package load timed out waiting for the loader parent={owner}\n"
                ));
                STATUS_ETIMEDOUT
            }
        };
        (status, answer.wake_line)
    }

    /// Ends a queued start's load that has passed its deadline, as its own step would have:
    /// its caller's ticket gets `STATUS_ETIMEDOUT` and the loader is freed.
    fn expire_queued_load(now: u64) {
        let expired = with_pending(|pending| {
            pending
                .as_ref()
                .filter(|pending| pending.queued && now >= pending.load.deadline_ns())
                .map(|pending| pending.owner)
        });
        if let Some(owner) = expired {
            let status = finish_package(owner, LoadOutcome::TimedOut);
            finish_ticket(owner, status, true);
        }
    }

    /// #578 review round 3 (N3): a turn at the loader took away places that stayed stale, so
    /// a queued start other than `caller`'s may be pending with no place and no load. Each
    /// such start ends here, as its own step would end it (`STATUS_ETIMEDOUT`, its bit set),
    /// and stops counting toward the pending bounds; its caller reads the outcome once. Only a
    /// caller's own turn at the loader runs this, never teardown or the ticket timer.
    fn end_placeless_tickets(caller: u64) {
        let mut ended = [0u64; TICKET_SLOTS];
        let mut count = 0;
        with_loader(|pending, line| {
            let loading = pending.as_ref().map(|pending| pending.owner);
            with_tickets(|tickets| {
                for ticket in tickets.slots.iter().flatten() {
                    if ticket.state == TicketState::Pending
                        && ticket.owner != caller
                        && Some(ticket.owner) != loading
                        && !line.holds(ticket.owner)
                    {
                        ended[count] = ticket.owner;
                        count += 1;
                    }
                }
            });
        });
        for &owner in &ended[..count] {
            kernel_log_fmt(format_args!(
                "[SPWN] package load timed out waiting for the loader parent={owner}
"
            ));
            finish_ticket(owner, STATUS_ETIMEDOUT, true);
        }
    }

    /// `deadline_ns`, or sooner when a queued start's load is in progress: a waiter wakes by
    /// that load's deadline to end it, should its caller not step it.
    fn queued_load_deadline(deadline_ns: u64) -> u64 {
        with_pending(|pending| {
            pending
                .as_ref()
                .filter(|pending| pending.queued)
                .map(|pending| pending.load.deadline_ns())
        })
        .map_or(deadline_ns, |load| deadline_ns.min(load))
    }

    /// `owner`'s pending queued start ended with `status`; its bit is set when `signal`.
    fn finish_ticket(owner: u64, status: u64, signal: bool) {
        let wake = with_tickets(|tickets| tickets.finish(owner, status));
        if let (true, Some((binding, bit))) = (signal, wake) {
            work_set::signal(binding, bit);
        }
    }

    /// Sets `owner`'s ticket bit, if bound.
    fn signal_ticket(owner: u64) {
        if let Some((binding, bit)) = with_tickets(|tickets| tickets.wake_of(owner)) {
            work_set::signal(binding, bit);
        }
    }

    /// #578: request `request` of the package loader completed, or the storage service that
    /// had it went away: a queued start whose load waits on it may take its next step.
    pub(crate) fn on_loader_request_done(request: u64) {
        let owner = with_pending(|pending| {
            pending
                .as_ref()
                .filter(|pending| pending.queued && pending.load.outstanding() == Some(request))
                .map(|pending| pending.owner)
        });
        if let Some(owner) = owner {
            signal_ticket(owner);
        }
    }

    /// `caller` is torn down: its ticket goes, whatever its state.
    fn withdraw_ticket_of(caller: u64) {
        if with_tickets(|tickets| tickets.withdraw(caller)) {
            kernel_log_fmt(format_args!(
                "[SPWN] queued start withdrawn parent={caller}\n"
            ));
            cancel_ticket_timer_if_idle();
        }
    }

    /// The one timeout (`sched::timeout`) that wakes pending queued starts at their next
    /// deadline: its handle and when it fires.
    static TICKET_TIMER: GlobalCell<Option<TicketTimer>> = GlobalCell::new(None);

    /// The armed ticket timer. `arming` is the context it was armed with, so a callback of an
    /// earlier arming (taken due but not yet run when this one was armed) leaves it be.
    #[derive(Clone, Copy)]
    struct TicketTimer {
        handle: crate::sched::timeout::TimeoutHandle,
        at: u64,
        arming: u64,
    }

    /// How many times the ticket timer has been armed: each arming's context.
    static TICKET_TIMER_ARMINGS: GlobalCell<u64> = GlobalCell::new(0);

    /// Has the ticket timer fire by `deadline_ns`. Without a free timeout a pending start's
    /// deadline is still kept, at its caller's next step or anyone's next turn.
    fn arm_ticket_timer(deadline_ns: u64) {
        use crate::sched::timeout::{arm, rearm, CancelOutcome};
        use crate::sched::wait::Deadline;
        let armed = without_interrupts(|| {
            let timer = unsafe { &mut *TICKET_TIMER.get() };
            if let Some(armed) = *timer {
                if armed.at <= deadline_ns {
                    return true;
                }
                if rearm(armed.handle, Deadline::MonotonicNs(deadline_ns))
                    == CancelOutcome::Cancelled
                {
                    *timer = Some(TicketTimer {
                        at: deadline_ns,
                        ..armed
                    });
                    return true;
                }
            }
            // #578 review F7: a new arming, which a callback of the one before cannot clear.
            let armings = unsafe { &mut *TICKET_TIMER_ARMINGS.get() };
            *armings = armings.wrapping_add(1);
            match arm(
                Deadline::MonotonicNs(deadline_ns),
                ticket_timer_fired,
                *armings,
            ) {
                Ok(handle) => {
                    *timer = Some(TicketTimer {
                        handle,
                        at: deadline_ns,
                        arming: *armings,
                    });
                    true
                }
                Err(_) => {
                    *timer = None;
                    false
                }
            }
        });
        if !armed {
            kernel_log_fmt(format_args!(
                "[SPWN] queued start has no timeout free deadline={deadline_ns}\n"
            ));
        }
    }

    /// The ticket timer fired (interrupt context: it only sets work-set bits and wakes
    /// waiters): every pending queued start steps, and each that is still pending arms it
    /// again for its own deadline. A blocking START waiting for the loader asks again too
    /// (review F2), so a queued load past its deadline is ended by whoever runs first.
    fn ticket_timer_fired(arming: u64) {
        let timer = unsafe { &mut *TICKET_TIMER.get() };
        if timer.is_some_and(|armed| armed.arming == arming) {
            *timer = None;
        }
        let wakes = unsafe { &*TICKETS.get() }.pending_wakes();
        for (binding, bit) in wakes.into_iter().flatten() {
            work_set::signal(binding, bit);
        }
        crate::sched::wait::wake_all_registered(LOADER_FREE_KEY);
    }

    /// Cancels the ticket timer once no queued start is pending.
    fn cancel_ticket_timer_if_idle() {
        if with_tickets(|tickets| tickets.any_pending()) {
            return;
        }
        let timer = without_interrupts(|| unsafe { (*TICKET_TIMER.get()).take() });
        if let Some(armed) = timer {
            let _ = crate::sched::timeout::cancel(armed.handle);
        }
    }

    /// The one way a load ends: the loader is freed and its request withdrawn first, then the
    /// outcome is answered (and an installed app checked and started).
    fn finish_package(caller: u64, outcome: LoadOutcome) -> u64 {
        let Some(ended) = end_load(caller) else {
            return STATUS_EAGAIN;
        };
        let name = core::str::from_utf8(ended.request.name()).unwrap_or("?");
        match outcome {
            LoadOutcome::Installed {
                package_len,
                other_count,
            } => {
                // The loader is already free here, yet its buffers are read below. That is
                // sound only because this syscall runs with interrupts masked on one CPU and
                // nothing from here to the end of `start_checked_package` blocks or yields: no
                // other load can begin and overwrite them until this START returns.
                let (record, others, package) = loaded(package_len, other_count);
                let installed = Installed {
                    record,
                    package,
                    others,
                };
                // #448: the grants the START named bound what the app may get.
                let requested = SpawnGrants::from_bits(ended.registers[4]).unwrap_or_default();
                start_checked_package(
                    caller,
                    ended.app,
                    &ended.request,
                    requested,
                    name,
                    &installed,
                )
            }
            LoadOutcome::NotInstalled => STATUS_ENOENT,
            LoadOutcome::QueueFull | LoadOutcome::ServiceGone | LoadOutcome::StorageFailed(_) => {
                kernel_log_fmt(format_args!(
                    "[SPWN] package load failed parent={caller} package={name} reason={outcome:?}\n"
                ));
                // Not audited as a refused package: no record was found to refuse.
                if matches!(outcome, LoadOutcome::StorageFailed(_)) {
                    STATUS_EIO
                } else {
                    STATUS_EAGAIN
                }
            }
            LoadOutcome::TimedOut => {
                kernel_log_fmt(format_args!(
                    "[SPWN] package load timed out parent={caller} package={name}\n"
                ));
                STATUS_ETIMEDOUT
            }
            LoadOutcome::Unreadable(why) => {
                audit_package_refusal(
                    caller,
                    ended.app,
                    0,
                    PolicyRefusal::InvalidRequest,
                    package_refusal::UNREADABLE,
                );
                kernel_log_fmt(format_args!(
                    "[SPWN] package refused parent={caller} package={name} reason=unreadable ({why})\n"
                ));
                STATUS_EINVAL
            }
            LoadOutcome::OtherUnreadable { index } => {
                audit_package_refusal(
                    caller,
                    ended.app,
                    0,
                    PolicyRefusal::InvalidRequest,
                    package_refusal::UNREADABLE,
                );
                // The buffer is read after the loader is freed, as [`loaded`]'s are above.
                let other = other_app_name(load_buffers().package, index);
                kernel_log_fmt(format_args!(
                    "[SPWN] package refused parent={caller} package={name} reason=unreadable (read failed) record-of={other}\n"
                ));
                STATUS_EINVAL
            }
        }
    }

    /// One audit record of a refused installed-app start, charged to the caller
    /// ([`package_refusal_event`]).
    fn audit_package_refusal(
        caller: u64,
        app: u64,
        program: u16,
        refusal: PolicyRefusal,
        count: u64,
    ) {
        let generation = live_instance_generation(caller).map_or(0, |g| g.0);
        crate::capability::audit::record(package_refusal_event(
            caller,
            generation,
            child_app_for(app, program),
            refusal,
            count,
        ));
    }

    /// The files the loader read for one installed app, in kernel memory: what is checked is
    /// what is mapped.
    struct Installed<'a> {
        record: &'a [u8],
        package: &'a [u8],
        others: &'a [[u8; clean_slate_native_abi::apps::INSTALL_RECORD_BYTES]],
    }

    /// Checks and starts a loaded app. Its grants are its manifest's; each must be one the
    /// installer allowed, one the caller holds now and may pass on, and (#448) one the caller
    /// named in its START (`requested`), so an installed app never holds more than the
    /// process that started it asked to give it.
    fn start_checked_package(
        caller: u64,
        app: u64,
        request: &StartRequest,
        requested: SpawnGrants,
        name: &str,
        installed: &Installed<'_>,
    ) -> u64 {
        use crate::service::package_launch::{check_install, grant_bits_of, PackageRefusal};

        let checked = check_install(
            installed.record,
            installed.package,
            request.name(),
            installed.others,
            |program, name| with_children(|children| children.program_in_use(program, name)),
        );
        let plan = match checked {
            Ok(plan) => plan,
            Err(refusal) => {
                // The number the record gives the app, when it decodes, names it.
                let program = clean_slate_native_abi::apps::InstallRecord::decode(installed.record)
                    .map_or(0, |record| record.program);
                let kind = match refusal {
                    PackageRefusal::GrantNotAllowed { .. } => PolicyRefusal::GrantNotHeld,
                    _ => PolicyRefusal::InvalidRequest,
                };
                audit_package_refusal(caller, app, program, kind, refusal.audit_count());
                kernel_log_fmt(format_args!(
                    "[SPWN] package refused parent={caller} package={name} reason={} detail={refusal:?}\n",
                    refusal.name()
                ));
                return match refusal {
                    PackageRefusal::GrantNotAllowed { .. } => STATUS_EACCES,
                    PackageRefusal::ProgramNumberInUse => STATUS_EAGAIN,
                    _ => STATUS_EINVAL,
                };
            }
        };
        // The caller must hold, now, and be able to pass on, every grant the app gets.
        let held = held_by(caller).map_or(SpawnGrants::empty(), |(held, _)| held);
        let missing = package_grants_missing(plan.grants, held, requested);
        if !missing.is_empty() || !held.contains(SpawnGrants::SPAWN) {
            audit_package_refusal(
                caller,
                app,
                plan.program,
                PolicyRefusal::GrantNotHeld,
                grant_bits_of(missing),
            );
            kernel_log_fmt(format_args!(
                "[SPWN] package refused parent={caller} package={name} reason=parent-lacks-grant missing={:#x}\n",
                missing.bits()
            ));
            return STATUS_EACCES;
        }
        if !with_children(|children| children.has_room()) {
            return STATUS_EAGAIN;
        }
        let child = Child {
            name: plan.name.as_bytes(),
            grants: plan.grants,
            app: child_app_for(app, plan.program),
            memory_pages: plan.heap_pages,
            image: Image::Package(&plan),
        };
        match start_child(caller, app, &child, request.argv()) {
            Ok((handle, pid, console)) => {
                // What the child holds, compared with its manifest, as a row's launch is.
                let held = with_children(|children| children.running_child(pid))
                    .map_or(SpawnGrants::empty(), |(grants, _)| grants);
                let matches = grant_bits_of(held) == plan.manifest_grants
                    && console == held.contains(SpawnGrants::CONSOLE);
                kernel_log_fmt(format_args!(
                    "[SPWN] start package={} program={} pid={pid} parent={caller} grants={:#x} matches-manifest={}\n",
                    plan.name,
                    plan.program,
                    held.bits(),
                    u8::from(matches)
                ));
                handle.raw()
            }
            Err(status) => status,
        }
    }

    /// What is being started: a program-table image or a checked package.
    enum Image<'a> {
        Table(&'static clean_slate_service_fixtures::native_programs::NativeProgram),
        Package(&'a crate::service::package_launch::PackagePlan<'a>),
    }

    struct Child<'a> {
        /// What the kernel reports the program as: its table name or its package's.
        name: &'a [u8],
        grants: SpawnGrants,
        app: u64,
        memory_pages: u64,
        image: Image<'a>,
    }

    /// Launches `child` for `caller` (of app `app`), applies its grants and records it.
    /// Returns its handle, pid and whether it was given the console line.
    fn start_child(
        caller: u64,
        app: u64,
        child: &Child<'_>,
        argv: &[u8],
    ) -> Result<(ChildHandle, u64, bool), u64> {
        let name = core::str::from_utf8(child.name).unwrap_or("?");
        let allocator = match service_lifecycle_syscall_allocator_mut().as_mut() {
            Some(allocator) => allocator,
            None => return Err(STATUS_EAGAIN),
        };
        let (pid, console) = match launch(allocator, child, argv) {
            Ok(launched) => launched,
            Err(message) => {
                set_starting(None);
                kernel_log_fmt(format_args!(
                    "[SPWN] start failed parent={caller} program={name} err={message}\n"
                ));
                return Err(STATUS_EAGAIN);
            }
        };
        let (instance_grants, count) = instance_grants_for(child.grants);
        let controller = unsafe { service_lifecycle_controller_mut() };
        // Grants under the row (its policy); then the child's own app word, which replaces the
        // row the network client grant attributed, for a child with or without that grant.
        let granted = controller
            .apply_child_grants(pid, app_row(app), &instance_grants[..count])
            .and_then(|()| crate::service::net_app::attribute(pid, child.app));
        let inserted = granted.and_then(|()| {
            with_children(|children| {
                children.insert_named(caller, pid, child.grants, child.app, child.name)
            })
            .map_err(|_| "child table full")
        });
        set_starting(None);
        match inserted {
            Ok(handle) => {
                // Recorded once the table knows the child, so the record names its program.
                crate::capability::audit::record(launch_event(pid, child.app));
                Ok((handle, pid, console))
            }
            Err(message) => {
                kernel_log_fmt(format_args!(
                    "[SPWN] start failed parent={caller} program={name} pid={pid} err={message}\n"
                ));
                let root = crate::mm::address_space::kernel_root_frame();
                if teardown_process_by_id(allocator, root, pid, CHILD_TEARDOWN_STATUS, false)
                    .is_err()
                {
                    fatal_kernel_error("[SPWN] rollback of a half-granted child failed");
                }
                Err(STATUS_EAGAIN)
            }
        }
    }

    /// What a child `pid` gets at its launch address. From here the child's records name it
    /// (#478), its console grant (when `grants` hold it) first; `console_given` says whether
    /// the line was granted.
    fn child_launch_page(
        pid: u64,
        grants: SpawnGrants,
        app: u64,
        argv: &[u8],
        console_given: &mut bool,
    ) -> Result<ProgramLaunchPage, &'static str> {
        set_starting(Some((pid, app)));
        let console = if grants.contains(SpawnGrants::CONSOLE) {
            unsafe { crate::ipc::endpoint_table_mut() }
                .grant_console_capability_for_pid(pid)
                .map_err(|_| "child console grant failed")?
        } else {
            PROGRAM_NO_CONSOLE
        };
        *console_given = console != PROGRAM_NO_CONSOLE;
        ProgramLaunchPage::new(pid, console, grants, argv).ok_or("child argument block refused")
    }

    /// Maps the program, its stack and its launch page, and registers it Ready on a free
    /// scheduler slot. The console line capability is granted while the page is written, so
    /// the child holds it before its first instruction. Returns the pid and whether the
    /// console line was granted.
    fn launch(
        allocator: &mut PageAllocator,
        child: &Child<'_>,
        argv: &[u8],
    ) -> Result<(u64, bool), &'static str> {
        let controller = unsafe { service_lifecycle_controller_mut() };
        let slot = controller.allocate_scheduler_slot()?;
        let kernel_stack_top =
            crate::service::control::ServiceLifecycleController::resolve_kernel_stack_top(slot)
                .map_err(|_| "spawn scheduler slot exceeds task stack table")?;
        let (grants, app) = (child.grants, child.app);
        let mut console_given = false;
        let launch_page_for = |pid| child_launch_page(pid, grants, app, argv, &mut console_given);
        // #599: a launch that fails after the page minted the child's console line releases
        // it (and anything else held by the pid) here; this runs in the caller's own syscall,
        // outside any controller method.
        let root = crate::mm::address_space::kernel_root_frame();
        let spawned = crate::process::domain::launch_or_release(
            allocator,
            |allocator| match child.image {
                Image::Table(program) => crate::service::spawn::launch_program(
                    allocator,
                    kernel_stack_top,
                    slot,
                    program,
                    launch_page_for,
                ),
                Image::Package(plan) => crate::service::spawn::launch_package_program(
                    allocator,
                    kernel_stack_top,
                    slot,
                    plan,
                    launch_page_for,
                ),
            },
            |allocator, pid| {
                teardown_process_by_id(allocator, root, pid, CHILD_TEARDOWN_STATUS, false)
                    .map(|_| ())
            },
        )?;
        if child.memory_pages != 0 {
            let budget = live_instance_generation(spawned.pid)
                .ok_or("child has no instance generation")
                .and_then(|generation| {
                    crate::process::native_mem::set_budget(
                        spawned.pid,
                        generation,
                        child.memory_pages,
                    )
                });
            if let Err(message) = budget {
                let root = crate::mm::address_space::kernel_root_frame();
                teardown_process_by_id(allocator, root, spawned.pid, CHILD_TEARDOWN_STATUS, false)?;
                return Err(message);
            }
        }
        Ok((spawned.pid, console_given))
    }

    fn wait(frame: &SyscallContext, caller: u64) -> u64 {
        if !reserved_zero(&[frame.rdx, frame.r10, frame.r8, frame.r9]) {
            return STATUS_EINVAL;
        }
        match with_children(|children| children.wait(caller, frame.rsi)) {
            Ok(status) => status.encode(),
            Err(_) => STATUS_EBADF,
        }
    }

    fn bind_wake(frame: &SyscallContext, caller: u64) -> u64 {
        if !reserved_zero(&[frame.r8, frame.r9]) {
            return STATUS_EINVAL;
        }
        let Ok(bit) = work_set::bind_bit(frame.r10) else {
            return STATUS_EINVAL;
        };
        let Ok(binding) = work_set::bind(HolderId(caller), frame.rdx) else {
            return STATUS_EINVAL;
        };
        match with_children(|children| children.bind(caller, frame.rsi, binding, bit)) {
            Ok(true) => {
                work_set::signal(binding, bit);
                0
            }
            Ok(false) => 0,
            Err(_) => STATUS_EBADF,
        }
    }

    fn stop(frame: &SyscallContext, caller: u64) -> u64 {
        if !reserved_zero(&[frame.rdx, frame.r10, frame.r8, frame.r9]) {
            return STATUS_EINVAL;
        }
        let pid = match with_children(|children| children.stop_target(caller, frame.rsi)) {
            Ok(Some(pid)) => pid,
            Ok(None) => return 0,
            Err(_) => return STATUS_EBADF,
        };
        let Some(allocator) = service_lifecycle_syscall_allocator_mut().as_mut() else {
            return STATUS_EAGAIN;
        };
        let root = crate::mm::address_space::kernel_root_frame();
        if teardown_process_by_id(allocator, root, pid, CHILD_TEARDOWN_STATUS, false).is_err() {
            fatal_kernel_error("[SPWN] stop teardown failed");
        }
        // The teardown hook recorded the stop and set the parent's wake.
        kernel_log_fmt(format_args!("[SPWN] stopped pid={pid} parent={caller}\n"));
        0
    }

    /// The process `pid` ended through the exit trap or a fault: if it is a running child, its
    /// parent can now read how, and its bound wake is set.
    pub(crate) fn on_process_ended(pid: u64, status: ChildStatus) {
        let Some((app, wake)) = with_children(|children| {
            let ended = children.running_child(pid).map(|(_, app)| app);
            let wake = children.record_end(pid, status);
            ended.map(|app| (app, wake))
        }) else {
            return;
        };
        crate::capability::audit::record(end_event(pid, app));
        kernel_log_fmt(format_args!("[SPWN] child pid={pid} ended {status:?}\n"));
        if let Some((binding, bit)) = wake {
            work_set::signal(binding, bit);
        }
    }

    /// Runs from both teardown paths once `parent` can no longer run. If `parent` is itself a
    /// running child (torn down by `STOP` or by anything else), its parent reads that it
    /// stopped. Then every running child of `parent`, and theirs, is torn down, and every
    /// record `parent` would have read goes.
    pub(crate) fn teardown_children_of(
        parent: u64,
        allocator: &mut PageAllocator,
        kernel_root_frame: u64,
    ) {
        // #446: an installed app `parent` was waiting to load is dropped with it; #578: so is
        // its queued start, before its place and load go.
        withdraw_ticket_of(parent);
        abandon_load_of(parent);
        let (ended, wake) = with_children(|children| {
            let ended = children.running_child(parent).map(|(_, app)| app);
            (ended, children.record_end(parent, ChildStatus::Stopped))
        });
        if let Some(app) = ended {
            crate::capability::audit::record(end_event(parent, app));
        }
        if let Some((binding, bit)) = wake {
            work_set::signal(binding, bit);
        }
        let mut pids = [0u64; MAX_NATIVE_CHILDREN];
        let mut apps = [0u64; MAX_NATIVE_CHILDREN];
        let count = with_children(|children| {
            children.take_descendants_with_apps(parent, &mut pids, &mut apps)
        });
        for (&pid, &app) in pids[..count].iter().zip(&apps[..count]) {
            // Taken from the table first, so its own teardown finds no record to end.
            crate::capability::audit::record(end_event(pid, app));
            if teardown_process_by_id(
                allocator,
                kernel_root_frame,
                pid,
                CHILD_TEARDOWN_STATUS,
                false,
            )
            .is_err()
            {
                fatal_kernel_error("[SPWN] teardown of an orphaned child failed");
            }
            kernel_log_fmt(format_args!(
                "[SPWN] child pid={pid} torn down with parent={parent}\n"
            ));
        }
        #[cfg(clean_slate_userspace_selftest = "m10-spawn")]
        if count > 0 {
            crate::selftest::m10_spawn::on_children_torn_down(parent, &pids[..count]);
        }
    }

    /// #578 review: the kernel's own syscall 30 paths, run on the host. Each test runs on its
    /// own thread, which has its own instance of every kernel table (`GlobalCell`); a test's
    /// frames name its own buffers and it sets its own clock ([`now_ns`]).
    #[cfg(test)]
    pub(super) mod tests {
        use super::*;
        use crate::capability::audit::with_audit_log;
        use crate::capability::object::serve_next_for_tests;
        use crate::diagnostics::log::{capture_test_log, take_test_log};
        use clean_slate_capability::{AuditEvent, ResourceRef, Rights};
        use clean_slate_native_abi::apps::INSTALL_RECORD_BYTES;
        use clean_slate_native_abi::directory::FOLDER_ID_BASE;
        use clean_slate_native_abi::object::{
            FolderEntryKind, FolderRecord, OBJECT_STATUS_NOT_FOUND, OBJECT_STATUS_OK,
            OBJECT_STATUS_STORE_ERROR,
        };
        use clean_slate_native_abi::spawn::SYSCALL_NR_SPAWN;
        use clean_slate_native_abi::status::is_status;
        use clean_slate_service_fixtures::OBJECT_SERVICE_ROLE_ID;
        use std::string::String;
        use std::vec::Vec;

        std::thread_local! {
            pub(in crate::service::native_spawn) static CLOCK: core::cell::Cell<Option<u64>> =
                const { core::cell::Cell::new(None) };
        }

        const SHELL_ROW: u64 = 0x5301;
        const OTHER_ROW: u64 = 0x5302;
        /// An installable name that is not in the program table.
        const NAME: &[u8] = b"notes";
        const STORAGE: u64 = 900;
        const T0: u64 = 1_000;

        fn at(now: u64) {
            CLOCK.with(|clock| clock.set(Some(now)));
        }

        fn storage_on() {
            crate::capability::grant_root(
                HolderId(STORAGE),
                ResourceRef::object(OBJECT_SERVICE_ROLE_ID),
                Rights::INSPECT,
            )
            .expect("storage role");
        }

        /// A running spawned program `pid` of manifest row `row`, holding `grants`.
        fn child(pid: u64, row: u64, grants: SpawnGrants) {
            with_children(|children| children.insert(1, pid, grants, child_app_for(row, 0x40)))
                .expect("child table room");
        }

        fn spawner(pid: u64, row: u64) {
            child(pid, row, SpawnGrants::SPAWN.union(SpawnGrants::CONSOLE));
        }

        fn frame(op: u64, rsi: u64, rdx: u64, r9: u64) -> SyscallContext {
            SyscallContext {
                rax: SYSCALL_NR_SPAWN,
                rdx,
                rbx: 0,
                rbp: 0,
                rsi,
                rdi: op,
                r8: 0,
                r9,
                r10: 0,
                r12: 0,
                r13: 0,
                r14: 0,
                r15: 0,
                user_rip: 0x40_1000,
                user_rflags: 0x202,
                user_rsp: 0x7fff_0000,
            }
        }

        /// START or START_QUEUED of `name` with grant bits `bits`, by `caller`.
        fn start_call(caller: u64, op: u64, name: &[u8], bits: u64) -> u64 {
            let mut frame = frame(op, name.as_ptr() as u64, name.len() as u64, bits);
            dispatch(&mut frame, caller);
            frame.rax
        }

        fn queue(caller: u64, name: &[u8]) -> u64 {
            start_call(caller, SPAWN_OP_START_QUEUED, name, 0)
        }

        fn read_result(caller: u64, ticket: u64) -> u64 {
            let mut frame = frame(SPAWN_OP_LOAD_RESULT, ticket, 0, 0);
            dispatch(&mut frame, caller);
            frame.rax
        }

        fn ticket_state(caller: u64, ticket: u64) -> Option<TicketState> {
            with_tickets(|tickets| tickets.state(caller, ticket as u32).ok())
        }

        fn loading() -> Option<u64> {
            with_pending(|pending| pending.as_ref().map(|pending| pending.owner))
        }

        fn load_deadline_now() -> u64 {
            with_pending(|pending| pending.as_ref().map(|p| p.load.deadline_ns())).expect("load")
        }

        fn outstanding() -> u64 {
            with_pending(|pending| pending.as_ref().and_then(|p| p.load.outstanding()))
                .expect("a read in flight")
        }

        fn in_line(caller: u64) -> bool {
            with_loader(|_, line| line.holds(caller))
        }

        fn timer() -> Option<TicketTimer> {
            unsafe { *TICKET_TIMER.get() }
        }

        /// The read `id` of `caller`'s load is still queued for the storage service.
        fn read_queued(caller: u64, id: u64) -> bool {
            let mut out = [0u8; 8];
            crate::capability::object::apps_read_poll(HolderId(caller), id, &mut out).is_ok()
        }

        /// One START or START_QUEUED, on a thread of its own (fresh kernel tables) after
        /// `setup`: its answer, the audit records it made (time stamps cleared), its log, and
        /// whether its caller then holds a ticket.
        fn observe(
            setup: fn(u64),
            op: u64,
            name: &'static [u8],
            bits: u64,
        ) -> (u64, Vec<AuditEvent>, String, bool) {
            const CALLER: u64 = 70;
            std::thread::spawn(move || {
                at(T0);
                storage_on();
                setup(CALLER);
                capture_test_log();
                let first = with_audit_log(|log| log.next_sequence());
                let status = start_call(CALLER, op, name, bits);
                let mut out = [AuditEvent::EMPTY; 4];
                let (count, _) = with_audit_log(|log| log.read_from(first, &mut out));
                let records = out[..count]
                    .iter()
                    .map(|record| AuditEvent {
                        timestamp_ns: 0,
                        ..*record
                    })
                    .collect();
                let held = with_tickets(|tickets| tickets.get_mut(CALLER).is_some());
                (status, records, take_test_log(), held)
            })
            .join()
            .expect("observed call")
        }

        /// F1: every refusal START makes before it touches the line, START_QUEUED makes the
        /// same way (status, audit record, log line) and answers at once, with no ticket.
        #[test]
        fn a_refused_queued_start_answers_as_start_does_and_holds_no_ticket() {
            fn none(_: u64) {}
            fn grantless(pid: u64) {
                child(pid, SHELL_ROW, SpawnGrants::CONSOLE);
            }
            fn spawns(pid: u64) {
                child(pid, SHELL_ROW, SpawnGrants::SPAWN);
            }
            fn console_lines(pid: u64) {
                child(
                    pid,
                    SHELL_ROW,
                    SpawnGrants::SPAWN
                        .union(SpawnGrants::CONSOLE_CLIENT)
                        .union(SpawnGrants::CONSOLE_SESSION),
                );
            }
            let both = SpawnGrants::CONSOLE_CLIENT
                .union(SpawnGrants::CONSOLE_SESSION)
                .bits();
            /// A case: what it is, its caller, name, grant bits, status, audit records.
            type Case = (&'static str, fn(u64), &'static [u8], u64, u64, usize);
            let cases: [Case; 7] = [
                ("unknown grant bit", spawns, NAME, 1 << 40, STATUS_EINVAL, 0),
                ("empty name", spawns, b"", 0, STATUS_EINVAL, 0),
                ("malformed name", spawns, b"no tes", 0, STATUS_EINVAL, 0),
                ("no spawn grant", grantless, NAME, 0, STATUS_EACCES, 1),
                ("not a spawned program", none, NAME, 0, STATUS_EACCES, 1),
                (
                    "grant not held",
                    spawns,
                    NAME,
                    SpawnGrants::NETWORK_CLIENT.bits(),
                    STATUS_EACCES,
                    1,
                ),
                (
                    "console client and session",
                    console_lines,
                    NAME,
                    both,
                    STATUS_EINVAL,
                    0,
                ),
            ];
            for (case, setup, name, bits, status, records) in cases {
                let start = observe(setup, SPAWN_OP_START, name, bits);
                let queued = observe(setup, SPAWN_OP_START_QUEUED, name, bits);
                assert_eq!(start.0, status, "{case}: START");
                assert_eq!(start.1.len(), records, "{case}: audit records");
                assert_eq!(
                    (queued.0, &queued.1, &queued.2),
                    (start.0, &start.1, &start.2),
                    "{case}: START_QUEUED as START"
                );
                assert!(!queued.3, "{case}: no ticket");
                if status == STATUS_EACCES || case.starts_with("console") {
                    assert!(start.2.contains("[SPWN] start refused"), "{case}: logged");
                }
            }
        }

        /// F1: four programs of the shell's row that may not spawn, each asking once with
        /// garbage and never reading, leave the shell's row its tickets.
        #[test]
        fn refused_programs_of_a_row_leave_it_its_tickets() {
            at(T0);
            storage_on();
            for pid in 30..30 + LOADER_ROW_MAX as u64 {
                child(pid, SHELL_ROW, SpawnGrants::CONSOLE);
                assert_eq!(queue(pid, b""), STATUS_EINVAL);
                assert_eq!(queue(pid, NAME), STATUS_EACCES);
                assert!(with_tickets(|tickets| tickets.get_mut(pid).is_none()));
            }
            spawner(40, SHELL_ROW);
            let ticket = queue(40, NAME);
            assert!(!is_status(ticket), "a ticket: {ticket:#x}");
            assert_eq!(ticket_state(40, ticket), Some(TicketState::Pending));
            assert_eq!(loading(), Some(40));
        }

        /// F1: eight callers of two rows and none that may not spawn leave the tickets usable.
        #[test]
        fn grantless_callers_leave_the_tickets_usable() {
            at(T0);
            storage_on();
            for pid in 30..34 {
                let row = if pid % 2 == 0 { SHELL_ROW } else { OTHER_ROW };
                child(pid, row, SpawnGrants::CONSOLE);
            }
            // And four that are no spawned program at all.
            for pid in 30..30 + MAX_TICKETS as u64 {
                assert_eq!(queue(pid, NAME), STATUS_EACCES, "pid {pid}");
            }
            assert!(!with_tickets(|tickets| tickets.any_pending()));
            spawner(40, OTHER_ROW);
            let ticket = queue(40, NAME);
            assert_eq!(ticket_state(40, ticket), Some(TicketState::Pending));
        }

        /// F1: a start that ended before START_QUEUED returned leaves its outcome unread with
        /// its caller, holding no place and counting toward no bound.
        #[test]
        fn unread_outcomes_hold_no_place_and_no_share_of_the_row() {
            at(T0);
            // No storage service: each start ends at once (`STATUS_ENOENT`).
            let mut tickets = Vec::new();
            for pid in 30..30 + LOADER_ROW_MAX as u64 {
                spawner(pid, SHELL_ROW);
                let ticket = queue(pid, NAME);
                assert_eq!(
                    ticket_state(pid, ticket),
                    Some(TicketState::Done(STATUS_ENOENT))
                );
                assert!(!in_line(pid));
                tickets.push((pid, ticket));
            }
            storage_on();
            spawner(40, SHELL_ROW);
            let ticket = queue(40, NAME);
            assert_eq!(ticket_state(40, ticket), Some(TicketState::Pending));
            for (pid, ticket) in tickets {
                assert_eq!(read_result(pid, ticket), STATUS_ENOENT);
            }
        }

        /// A: a queued start whose load began and whose caller then never steps it. B: queued
        /// behind it in line. Returns their tickets and A's read in flight.
        fn a_loading_b_waiting() -> (u64, u64, u64) {
            at(T0);
            storage_on();
            spawner(10, SHELL_ROW);
            spawner(11, OTHER_ROW);
            spawner(12, OTHER_ROW);
            let a = queue(10, NAME);
            assert_eq!(loading(), Some(10));
            let read = outstanding();
            assert!(read_queued(10, read));
            let b = queue(11, NAME);
            assert_eq!(ticket_state(11, b), Some(TicketState::Pending));
            assert!(in_line(11), "B waits in line");
            assert_eq!(read_result(11, b), SPAWN_LOAD_PENDING);
            (a, b, read)
        }

        /// F5: a queued start waits in line behind another load; a third caller asking past
        /// that load's deadline ends it (`expire_queued_load`), which frees the loader, and
        /// `wake_line` keeps the turn for the waiting start (round 2 H1), whose own LOAD_RESULT
        /// begins its load.
        #[test]
        fn a_queued_start_waits_in_line_and_its_load_begins_when_the_one_ahead_expires() {
            let (a, b, read) = a_loading_b_waiting();
            let a_deadline = load_deadline_now();
            // The ticket timer fires by the load's deadline.
            assert!(timer().is_some_and(|timer| timer.at <= a_deadline));
            at(a_deadline);
            capture_test_log();
            let c = queue(12, NAME);
            assert_eq!(
                ticket_state(10, a),
                Some(TicketState::Done(STATUS_ETIMEDOUT)),
                "ended by the third caller"
            );
            assert!(!read_queued(10, read), "its read withdrawn");
            assert_eq!(loading(), None, "the loader is free, kept for B");
            assert_eq!(with_loader(|_, line| line.first()), Some(11));
            assert!(in_line(12) && ticket_state(12, c) == Some(TicketState::Pending));
            assert!(take_test_log().contains("[SPWN] package load timed out parent=10"));
            assert_eq!(read_result(10, a), STATUS_ETIMEDOUT);
            // C asking again does not take B's turn.
            assert_eq!(read_result(12, c), SPAWN_LOAD_PENDING);
            assert_eq!(loading(), None);
            // B takes its turn: its load begins and its first read goes out.
            assert_eq!(read_result(11, b), SPAWN_LOAD_PENDING);
            assert_eq!(loading(), Some(11), "B's load began in B's call");
            assert!(!in_line(11));
            assert!(with_tickets(|tickets| tickets
                .get_mut(11)
                .unwrap()
                .request
                .is_none()));
            assert!(read_queued(11, outstanding()));
        }

        /// F2: a blocking START waiting for the loader is woken when a queued load begins, and
        /// asks again with a deadline no later than that load's.
        #[test]
        fn a_blocked_start_is_woken_when_a_queued_load_begins() {
            const WAITER: u64 = 13;
            let (_, b, _) = a_loading_b_waiting();
            let a_deadline = load_deadline_now();
            // WAITER blocked behind B before B's load began.
            crate::process::register_test_process(WAITER);
            let generation = live_instance_generation(WAITER).expect("registered");
            let turn = with_loader(|_, line| line.turn(WAITER, OTHER_ROW, T0 + 1, true));
            assert!(matches!(turn.turn, Turn::Wait { .. }));
            crate::sched::wait::register_waiter_for_tests(WAITER, generation, 3, LOADER_FREE_KEY);
            at(a_deadline);
            assert_eq!(read_result(11, b), SPAWN_LOAD_PENDING);
            assert_eq!(loading(), Some(11));
            assert_eq!(crate::sched::wait::waiters_of_for_tests(WAITER), 0, "woken");
            let own = with_loader(|_, line| line.deadline_of(WAITER)).expect("its place");
            assert!(queued_load_deadline(own) <= load_deadline_now());
        }

        /// F5: the ticket timer, armed for the earliest deadline, sets the pending starts going
        /// and wakes blocked STARTs; F7: a firing taken before a new arming leaves it armed.
        #[test]
        fn the_ticket_timer_fires_by_the_load_deadline_and_a_stale_firing_keeps_a_new_arming() {
            const WAITER: u64 = 13;
            let _ = a_loading_b_waiting();
            let armed = timer().expect("armed");
            crate::process::register_test_process(WAITER);
            let generation = live_instance_generation(WAITER).expect("registered");
            crate::sched::wait::register_waiter_for_tests(WAITER, generation, 3, LOADER_FREE_KEY);
            assert_eq!(crate::sched::timeout::expire_due(armed.at - 1), 0);
            assert_eq!(crate::sched::timeout::expire_due(armed.at), 1);
            assert!(timer().is_none());
            assert_eq!(crate::sched::wait::waiters_of_for_tests(WAITER), 0);
            // F7: an arming whose firing was taken but has not run yet ...
            arm_ticket_timer(T0 + 500);
            let stale = timer().expect("armed");
            let _ = crate::sched::timeout::cancel(stale.handle);
            // ... is replaced by a new one, which its late callback leaves be.
            arm_ticket_timer(T0 + 400);
            let fresh = timer().expect("armed again");
            assert_ne!(fresh.arming, stale.arming);
            ticket_timer_fired(stale.arming);
            assert!(timer().is_some_and(|timer| timer.arming == fresh.arming));
            ticket_timer_fired(fresh.arming);
            assert!(timer().is_none());
        }

        /// Round 2 H1 (#521): a controller method that tears down the loader's holder reaches
        /// `wake_line` with the controller held. With a queued start first in line, nothing
        /// there may take the controller: the turn is kept for its owner, who takes it (and the
        /// F4 checks) in its own LOAD_RESULT. Here the owner lost the spawn grant meanwhile, so
        /// what it holds now is read from the controller, in its own call.
        #[test]
        fn teardown_inside_a_controller_method_leaves_the_turn_to_its_owner() {
            let (_, b, _) = a_loading_b_waiting();
            // B is no longer a spawned program: what it holds is its row's, from the controller.
            let _ = with_children(|children| children.record_end(11, ChildStatus::Stopped));
            let mut allocator = test_allocator();
            {
                let _held = crate::service::control::hold_controller_for_tests();
                teardown_children_of(10, &mut allocator, 0);
            }
            assert_eq!(loading(), None);
            assert!(in_line(11), "B keeps its place");
            assert_eq!(ticket_state(11, b), Some(TicketState::Pending));
            let kept = with_loader(|_, line| line.deadline_of(11)).expect("its place");
            assert!(kept <= T0 + crate::service::package_launch::LOAD_TIMEOUT_NS);
            capture_test_log();
            let first = with_audit_log(|log| log.next_sequence());
            assert_eq!(read_result(11, b), STATUS_EACCES);
            let mut out = [AuditEvent::EMPTY; 4];
            let (count, _) = with_audit_log(|log| log.read_from(first, &mut out));
            let refusals = out[..count]
                .iter()
                .filter(|record| record.actor == HolderId(11) || record.subject == HolderId(11))
                .count();
            assert_eq!(refusals, 1, "audited once");
            assert!(take_test_log().contains("[SPWN] start refused parent=11"));
            assert!(!in_line(11));
            assert_eq!(loading(), None);
        }

        /// Round 2 H1: a turn kept for an owner that does not take it holds the loader no
        /// longer than a load's time; past that and `LOADER_STALE_NS`, the next caller to ask
        /// takes the place away and begins, and the owner's late step times out.
        #[test]
        fn a_turn_its_owner_does_not_take_is_given_up_by_its_deadline() {
            let (_, b, _) = a_loading_b_waiting();
            let a_deadline = load_deadline_now();
            at(a_deadline);
            let c = queue(12, NAME);
            assert_eq!(loading(), None, "A ended; B's turn is kept for B");
            let kept = with_loader(|_, line| line.deadline_of(11)).expect("B's place");
            assert!(kept <= a_deadline + crate::service::package_launch::LOAD_TIMEOUT_NS);
            assert!(in_line(12));
            let stale = kept + crate::service::package_launch::LOADER_STALE_NS;
            assert!(
                timer().is_some_and(|timer| timer.at <= stale),
                "woken to clear it"
            );
            at(stale);
            assert_eq!(read_result(12, c), SPAWN_LOAD_PENDING);
            assert_eq!(loading(), Some(12), "C begins past B's kept turn");
            assert!(!in_line(11));
            // Round 3 N3: B's start ended there, so it holds no pending share any more.
            assert_eq!(
                ticket_state(11, b),
                Some(TicketState::Done(STATUS_ETIMEDOUT))
            );
            assert!(!with_tickets(|tickets| tickets.pending_of(11)));
            assert_eq!(read_result(11, b), STATUS_ETIMEDOUT);
            assert_eq!(read_result(11, b), STATUS_EBADF, "read once");
        }

        /// Round 3 N2: a kept turn uses up the load's time. B's turn is kept when A's load
        /// ends; B takes it 9 s later, and its load must end a load's time after the loader
        /// freed, not after B took the turn.
        #[test]
        fn a_kept_turn_taken_late_ends_its_load_a_load_time_after_the_loader_freed() {
            use crate::service::package_launch::LOAD_TIMEOUT_NS;
            let (_, b, _) = a_loading_b_waiting();
            let freed = load_deadline_now();
            at(freed);
            let c = queue(12, NAME);
            assert_eq!(loading(), None);
            at(freed + LOAD_TIMEOUT_NS - 1_000_000_000);
            assert_eq!(read_result(11, b), SPAWN_LOAD_PENDING);
            assert_eq!(loading(), Some(11));
            assert_eq!(load_deadline_now(), freed + LOAD_TIMEOUT_NS);
            at(freed + LOAD_TIMEOUT_NS);
            assert_eq!(read_result(12, c), SPAWN_LOAD_PENDING);
            assert_eq!(
                ticket_state(11, b),
                Some(TicketState::Done(STATUS_ETIMEDOUT)),
                "ended by 10 s after the loader freed"
            );
            assert_eq!(loading(), Some(12));
        }

        /// Round 3 N2: a blocking START behind seven queued starts that each take their kept
        /// turn at the last moment and never finish their load still gets its turn within its
        /// own wait (`LOADER_WAIT_NS`). The blocking START's asks are made as `start_package`
        /// makes them: the queued load past its deadline ends, then its turn.
        #[test]
        fn a_blocking_start_behind_seven_full_places_gets_its_turn_in_time() {
            use crate::service::package_launch::LOAD_TIMEOUT_NS;
            const WAITER: u64 = 50;
            const WAITER_ROW: u64 = 0x5303;
            fn listed(pid: u64, row: u64) {
                with_children(|children| {
                    children.insert(
                        1000 + pid,
                        pid,
                        SpawnGrants::SPAWN.union(SpawnGrants::CONSOLE),
                        child_app_for(row, 0x40),
                    )
                })
                .expect("child table room");
            }
            fn unlisted(pid: u64) {
                let _ = with_children(|children| {
                    children.take_descendants(1000 + pid, &mut [0; MAX_NATIVE_CHILDREN])
                });
            }
            fn blocking_ask(now: u64) -> Turn {
                expire_queued_load(now);
                let answer = with_loader(|pending, line| {
                    line.turn(WAITER, WAITER_ROW, now, pending.is_some())
                });
                if answer.wake_line {
                    end_placeless_tickets(WAITER);
                    wake_line();
                }
                answer.turn
            }
            at(T0);
            storage_on();
            spawner(10, SHELL_ROW);
            let _a = queue(10, NAME);
            assert_eq!(loading(), Some(10));
            // Seven places ahead of the waiter, from two rows (the line's per-row share).
            let owners: Vec<(u64, u64)> = (20..27)
                .map(|pid| (pid, if pid < 24 { OTHER_ROW } else { SHELL_ROW }))
                .collect();
            let mut tickets = Vec::new();
            for &(pid, row) in &owners {
                listed(pid, row);
                let ticket = queue(pid, NAME);
                assert_eq!(ticket_state(pid, ticket), Some(TicketState::Pending));
                assert!(in_line(pid));
                unlisted(pid);
                tickets.push(ticket);
            }
            assert!(matches!(blocking_ask(T0), Turn::Wait { .. }));
            let waits_until = with_loader(|_, line| line.deadline_of(WAITER)).expect("placed");
            let mut now = load_deadline_now();
            for (&(pid, row), &ticket) in owners.iter().zip(&tickets) {
                // The load ahead ends at its deadline; this place's turn is kept.
                at(now);
                assert!(matches!(blocking_ask(now), Turn::Wait { .. }));
                assert_eq!(loading(), None);
                // Its caller takes the turn at the last moment and never finishes the load.
                listed(pid, row);
                at(now + LOAD_TIMEOUT_NS - 1);
                assert_eq!(read_result(pid, ticket), SPAWN_LOAD_PENDING);
                assert_eq!(loading(), Some(pid));
                unlisted(pid);
                now = load_deadline_now();
                assert!(now <= waits_until, "place {pid} ran past the waiter's wait");
            }
            at(now);
            assert_eq!(blocking_ask(now), Turn::Begin, "the waiter's turn, in time");
            assert!(now < waits_until);
        }

        /// F5: teardown through the kernel's own hook: a waiting start's ticket and place go; a
        /// loading start's ticket and load go, its read is withdrawn, and with nothing pending
        /// the timer is cancelled.
        #[test]
        fn teardown_withdraws_the_ticket_the_place_the_load_and_the_timer() {
            let (_, _, read) = a_loading_b_waiting();
            let mut allocator = test_allocator();
            capture_test_log();
            teardown_children_of(11, &mut allocator, 0);
            assert!(with_tickets(|tickets| tickets.get_mut(11).is_none()));
            assert!(!in_line(11));
            assert_eq!(loading(), Some(10), "A's load goes on");
            assert!(timer().is_some(), "A is still pending");
            teardown_children_of(10, &mut allocator, 0);
            assert!(with_tickets(|tickets| tickets.get_mut(10).is_none()));
            assert_eq!(loading(), None);
            assert!(!read_queued(10, read), "its read withdrawn");
            assert!(timer().is_none());
            assert_eq!(crate::sched::timeout::armed_count(), 0, "timer cancelled");
            let log = take_test_log();
            assert!(log.contains("[SPWN] queued start withdrawn parent=11"));
            assert!(log.contains("[SPWN] queued start withdrawn parent=10"));
            assert!(log.contains("[SPWN] package load abandoned parent=10"));
        }

        /// F4: a queued start's turn makes a blocking START's checks again: a caller that lost
        /// its spawn grant while it waited is refused as START would refuse it, audited, and
        /// gives up its place; one whose storage service went away gets `STATUS_EIO`.
        #[test]
        fn a_queued_start_is_checked_again_when_its_turn_comes() {
            let (_, b, _) = a_loading_b_waiting();
            let a_deadline = load_deadline_now();
            // B ends as a spawned program while it waits: it holds the spawn grant no more.
            let _ = with_children(|children| children.record_end(11, ChildStatus::Stopped));
            capture_test_log();
            let first = with_audit_log(|log| log.next_sequence());
            at(a_deadline);
            assert_eq!(read_result(11, b), STATUS_EACCES);
            assert!(!in_line(11));
            assert_eq!(loading(), None);
            let mut out = [AuditEvent::EMPTY; 4];
            let (count, _) = with_audit_log(|log| log.read_from(first, &mut out));
            let refusals = out[..count]
                .iter()
                .filter(|record| record.actor == HolderId(11) || record.subject == HolderId(11))
                .count();
            assert_eq!(refusals, 1, "audited once");
            assert!(take_test_log().contains("[SPWN] start refused parent=11"));

            // The storage service goes away while C waits behind D's load.
            spawner(14, SHELL_ROW);
            let _d = queue(14, NAME);
            assert_eq!(loading(), Some(14));
            let d_deadline = load_deadline_now();
            let c = queue(12, NAME);
            assert!(in_line(12));
            crate::capability::revoke_for_resource(ResourceRef::object(OBJECT_SERVICE_ROLE_ID));
            at(d_deadline);
            assert_eq!(read_result(12, c), STATUS_EIO);
            assert!(!in_line(12));
            assert_eq!(loading(), None);
        }

        /// The load of `notes` queued by pid 10, whose storage service has answered
        /// `answers`; log and audit records are kept from here on. Returns its ticket and the
        /// next audit sequence.
        fn load_after(answers: &[&[u8]]) -> (u64, u64) {
            at(T0);
            storage_on();
            spawner(10, SHELL_ROW);
            let ticket = queue(10, NAME);
            for answer in answers {
                serve_next_for_tests(OBJECT_STATUS_OK, answer);
                assert_eq!(read_result(10, ticket), SPAWN_LOAD_PENDING);
            }
            capture_test_log();
            (ticket, with_audit_log(|log| log.next_sequence()))
        }

        /// The audit records since `first`, time stamps cleared.
        fn audited_since(first: u64) -> Vec<AuditEvent> {
            let mut out = [AuditEvent::EMPTY; 4];
            let (count, _) = with_audit_log(|log| log.read_from(first, &mut out));
            out[..count]
                .iter()
                .map(|record| AuditEvent {
                    timestamp_ns: 0,
                    ..*record
                })
                .collect()
        }

        fn file(id: u64, name: &[u8]) -> Vec<u8> {
            FolderRecord::new(
                id,
                1,
                INSTALL_RECORD_BYTES as u64,
                FolderEntryKind::File,
                name,
            )
            .encode()
            .to_vec()
        }

        /// #550: a storage error while the record is looked up is `STATUS_EIO` with a log line
        /// and no audit record; only "not found" is `STATUS_ENOENT`, which says nothing.
        #[test]
        fn a_failed_record_lookup_is_a_storage_error_and_not_a_missing_program() {
            let (ticket, first) = load_after(&[]);
            serve_next_for_tests(OBJECT_STATUS_STORE_ERROR, &[]);
            assert_eq!(read_result(10, ticket), STATUS_EIO);
            assert_eq!(
                take_test_log(),
                "[SPWN] package load failed parent=10 package=notes reason=StorageFailed(2)\n"
            );
            assert_eq!(audited_since(first), []);
            assert_eq!(loading(), None, "the loader is free");

            let ticket = queue(10, NAME);
            serve_next_for_tests(OBJECT_STATUS_NOT_FOUND, &[]);
            assert_eq!(read_result(10, ticket), STATUS_ENOENT);
            assert_eq!(take_test_log(), "");
            assert_eq!(audited_since(first), []);
        }

        /// #550: another app's install record that cannot be read refuses the start, audited
        /// once as unreadable, and the log line names that app. One that is not found was
        /// removed since the listing, and the load goes on.
        #[test]
        fn another_apps_unreadable_record_refuses_the_start_and_is_named() {
            let record = [0; INSTALL_RECORD_BYTES];
            let notes = file(FOLDER_ID_BASE + 1, b"notes.app");
            let mut listing = notes.clone();
            listing.extend(file(FOLDER_ID_BASE + 2, b"greeter.app"));
            let answers: [&[u8]; 3] = [&notes, &record, &listing];

            let (ticket, first) = load_after(&answers);
            serve_next_for_tests(OBJECT_STATUS_STORE_ERROR, &[]);
            assert_eq!(read_result(10, ticket), STATUS_EINVAL);
            assert_eq!(
                take_test_log(),
                "[SPWN] package refused parent=10 package=notes reason=unreadable (read failed) record-of=greeter\n"
            );
            let records = audited_since(first);
            assert_eq!(records.len(), 1, "audited once");
            assert_eq!(
                (records[0].actor, records[0].handle, records[0].count),
                (
                    HolderId(10),
                    child_app_for(child_app_for(SHELL_ROW, 0x40), 0),
                    package_refusal::UNREADABLE as u32
                )
            );
            assert_eq!(loading(), None, "the loader is free");

            let ticket = queue(10, NAME);
            for answer in answers {
                serve_next_for_tests(OBJECT_STATUS_OK, answer);
                assert_eq!(read_result(10, ticket), SPAWN_LOAD_PENDING);
            }
            serve_next_for_tests(OBJECT_STATUS_NOT_FOUND, &[]);
            assert_eq!(read_result(10, ticket), SPAWN_LOAD_PENDING);
            assert_eq!(loading(), Some(10), "on to the package");
            assert_eq!(audited_since(first).len(), 1);
            assert_eq!(take_test_log(), "");
        }

        /// #550: with no storage service live, an app's start is `STATUS_ENOENT` on a kernel
        /// whose storage never ran (declared or not) and `STATUS_EIO` once it has; a name that
        /// cannot be installed is `STATUS_ENOENT` either way.
        #[test]
        fn a_start_without_storage_says_whether_storage_ever_ran() {
            use clean_slate_service_fixtures::STORAGE_SERVICE_ID;
            const NO_APP: &[u8] = b"no/app";
            fn starts(name: &[u8]) -> [u64; 2] {
                let ticket = queue(10, name);
                [
                    start_call(10, SPAWN_OP_START, name, 0),
                    read_result(10, ticket),
                ]
            }
            at(T0);
            spawner(10, SHELL_ROW);
            assert_eq!(starts(NAME), [STATUS_ENOENT; 2], "no storage service");
            crate::service::control::set_live_pid_for_tests(STORAGE_SERVICE_ID, None);
            assert_eq!(starts(NAME), [STATUS_ENOENT; 2], "never launched");
            assert_eq!(starts(NO_APP), [STATUS_ENOENT; 2]);

            unsafe { service_lifecycle_controller_mut() }
                .test_advance_authoritative_generation(STORAGE_SERVICE_ID)
                .expect("declared");
            assert_eq!(starts(NAME), [STATUS_EIO; 2], "launched, and gone");
            assert_eq!(starts(NO_APP), [STATUS_ENOENT; 2]);

            storage_on();
            let ticket = queue(10, NAME);
            assert_eq!(ticket_state(10, ticket), Some(TicketState::Pending));
        }

        fn test_allocator() -> PageAllocator {
            use crate::boot::uefi::normalize_memory_map_boxed;
            use uefi::mem::memory_map::{MemoryAttribute, MemoryDescriptor, MemoryType};

            let descriptors = [MemoryDescriptor {
                ty: MemoryType::CONVENTIONAL,
                phys_start: 0x10_0000,
                virt_start: 0,
                page_count: 1,
                att: MemoryAttribute::empty(),
            }];
            let map = normalize_memory_map_boxed(descriptors.iter(), &[]).expect("normalize map");
            PageAllocator::new(&map).expect("allocator")
        }

        /// #599 review: a child launch that fails after its launch page granted the console
        /// line (the program's mapping, its stack, its page or its registration failing) leaves
        /// no record for the pid that never ran: the endpoint table, the capability space and
        /// the other per-process tables end where they began. The launch runs through the same
        /// release as `launch`.
        #[test]
        fn a_child_launch_that_fails_after_its_page_releases_the_console_line() {
            use crate::process::id_allocator::id_allocator_mut;
            let pid = unsafe { id_allocator_mut() }.next_pid();
            let capability_records = crate::capability::with_capability_space(|table| {
                (0..table.capacity())
                    .filter(|slot| {
                        table.state_at(*slot) == clean_slate_capability::CapabilityState::Live
                    })
                    .count()
            });
            let mut allocator = test_allocator();
            let mut console_given = false;
            let result: Result<(), &str> = crate::process::domain::launch_or_release(
                &mut allocator,
                |_| {
                    let pid = unsafe { id_allocator_mut() }.allocate_pid()?;
                    child_launch_page(
                        pid,
                        SpawnGrants::CONSOLE,
                        child_app_for(SHELL_ROW, 0x40),
                        b"",
                        &mut console_given,
                    )?;
                    assert_eq!(
                        unsafe { crate::ipc::endpoint_table_mut() }
                            .resources_for_pid(pid)
                            .held_capabilities,
                        1,
                        "the page granted the console line"
                    );
                    Err("allocator could not provide a bootstrap page")
                },
                |_, _| panic!("no pid was registered"),
            );
            set_starting(None);
            assert_eq!(result, Err("allocator could not provide a bootstrap page"));
            assert!(console_given);
            assert_eq!(
                crate::process::domain::remaining_owned_resource_count(pid),
                0
            );
            let after = crate::capability::with_capability_space(|table| {
                (0..table.capacity())
                    .filter(|slot| {
                        table.state_at(*slot) == clean_slate_capability::CapabilityState::Live
                    })
                    .count()
            });
            assert_eq!(after, capability_records);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [SpawnGrants; 5] = [
        SpawnGrants::CONSOLE,
        SpawnGrants::CONSOLE_CLIENT,
        SpawnGrants::CONSOLE_SESSION,
        SpawnGrants::NETWORK_CLIENT,
        SpawnGrants::SPAWN,
    ];

    fn every_set() -> impl Iterator<Item = SpawnGrants> {
        (0u64..32).map(|bits| SpawnGrants::from_bits(bits).unwrap())
    }

    /// #448: an installed app gets at most what its starter holds and named in its START. The
    /// desktop shell holds the console and the spawn grant and names only the console, so a
    /// package asking for spawn is refused (missing bits audited as `grant-not-held`); a native
    /// shell naming every grant it holds still starts what it started before.
    #[test]
    fn a_package_gets_at_most_the_grants_its_start_named() {
        use clean_slate_service_fixtures::manifest::{
            DESKTOP_SHELL_SERVICE_SPEC, SYSTEM_SHELL_SPEC, TERMINAL_SHELL_SPEC,
        };
        let console_and_spawn = SpawnGrants::CONSOLE.union(SpawnGrants::SPAWN);
        let shell = row_spawn_grants(DESKTOP_SHELL_SERVICE_SPEC.grants);
        assert_eq!(shell, console_and_spawn);
        assert_eq!(
            package_grants_missing(console_and_spawn, shell, SpawnGrants::CONSOLE),
            SpawnGrants::SPAWN
        );
        assert!(
            package_grants_missing(SpawnGrants::CONSOLE, shell, SpawnGrants::CONSOLE).is_empty()
        );
        assert!(
            package_grants_missing(SpawnGrants::empty(), shell, SpawnGrants::CONSOLE).is_empty()
        );
        let event = package_refusal_event(
            7,
            1,
            child_app_for(0x5301, 0x8000),
            PolicyRefusal::GrantNotHeld,
            crate::service::package_launch::grant_bits_of(SpawnGrants::SPAWN),
        );
        assert_eq!(event.count, 1 << 9, "package grant id 9, Spawn");
        // The native shells name every grant they hold for an installed app (`nsh`'s
        // `PACKAGE_GRANTS`): whatever they could start before, they still can.
        let base = SpawnGrants::CONSOLE
            .union(SpawnGrants::NETWORK_CLIENT)
            .union(SpawnGrants::SPAWN);
        assert_eq!(
            row_spawn_grants(TERMINAL_SHELL_SPEC.grants),
            base.union(SpawnGrants::CONSOLE_SESSION),
            "nsh's PACKAGE_GRANTS"
        );
        assert_eq!(
            row_spawn_grants(SYSTEM_SHELL_SPEC.grants),
            base.union(SpawnGrants::CONSOLE_CLIENT),
            "nsh's SERIAL_PACKAGE_GRANTS"
        );
        for spec in [SYSTEM_SHELL_SPEC, TERMINAL_SHELL_SPEC] {
            let held = row_spawn_grants(spec.grants);
            for wanted in every_set() {
                assert_eq!(
                    package_grants_missing(wanted, held, held),
                    wanted.missing_from(held)
                );
            }
        }
        // A bound is never widened by naming more than is held: delegation refuses that first.
        for held in every_set() {
            for requested in every_set() {
                for wanted in every_set() {
                    let missing = package_grants_missing(wanted, held, requested);
                    assert!(wanted.missing_from(missing).missing_from(held).is_empty());
                    assert!(wanted
                        .missing_from(missing)
                        .missing_from(requested)
                        .is_empty());
                }
            }
        }
    }

    #[test]
    fn a_child_never_holds_a_grant_its_parent_lacks() {
        for held in every_set() {
            for requested in every_set() {
                match check_delegation(held, requested) {
                    Ok(()) => {
                        assert!(held.contains(SpawnGrants::SPAWN));
                        assert!(requested.missing_from(held).is_empty());
                    }
                    Err(Delegation::NotHeld(missing)) => {
                        assert_eq!(missing, requested.missing_from(held));
                        assert!(!missing.is_empty());
                    }
                    Err(Delegation::NoSpawnGrant) => assert!(!held.contains(SpawnGrants::SPAWN)),
                    Err(Delegation::ConsoleClientAndSession) => {
                        assert!(requested.contains(SpawnGrants::CONSOLE_CLIENT));
                        assert!(requested.contains(SpawnGrants::CONSOLE_SESSION));
                    }
                }
            }
        }
    }

    #[test]
    fn grants_only_shrink_down_a_chain_of_children() {
        // A row with the console session and spawn; its child is given spawn and the session,
        // and that child's child may then be given only those.
        let row = row_spawn_grants(&[
            Grant::Console,
            Grant::ConsoleSession,
            Grant::NativeSpawn,
            Grant::TmpObjects,
        ]);
        assert_eq!(
            row,
            SpawnGrants::CONSOLE
                .union(SpawnGrants::CONSOLE_SESSION)
                .union(SpawnGrants::SPAWN)
        );
        let child = SpawnGrants::CONSOLE_SESSION.union(SpawnGrants::SPAWN);
        assert_eq!(check_delegation(row, child), Ok(()));
        assert_eq!(
            check_delegation(child, SpawnGrants::CONSOLE),
            Err(Delegation::NotHeld(SpawnGrants::CONSOLE))
        );
        assert_eq!(
            check_delegation(child, SpawnGrants::NETWORK_CLIENT),
            Err(Delegation::NotHeld(SpawnGrants::NETWORK_CLIENT))
        );
        assert_eq!(
            check_delegation(child, SpawnGrants::CONSOLE_SESSION),
            Ok(())
        );
        // A grandchild without the spawn grant can start nothing.
        assert_eq!(
            check_delegation(SpawnGrants::CONSOLE_SESSION, SpawnGrants::empty()),
            Err(Delegation::NoSpawnGrant)
        );
    }

    #[test]
    fn rows_without_the_spawn_grant_hold_nothing_to_delegate_with() {
        let shell = row_spawn_grants(&[
            Grant::Console,
            Grant::ConsoleInput,
            Grant::TmpObjects,
            Grant::NetworkClient,
            Grant::ConsoleSession,
        ]);
        assert!(!shell.contains(SpawnGrants::SPAWN));
        // Linux network client authority is not the native client grant.
        assert!(!shell.contains(SpawnGrants::NETWORK_CLIENT));
        assert_eq!(
            check_delegation(shell, SpawnGrants::empty()),
            Err(Delegation::NoSpawnGrant)
        );
    }

    #[test]
    fn each_delegated_grant_maps_to_the_row_grant_it_stands_for() {
        for grant in ALL {
            let (grants, len) = instance_grants_for(grant);
            let back = row_spawn_grants(&grants[..len]);
            if grant == SpawnGrants::CONSOLE || grant == SpawnGrants::SPAWN {
                assert_eq!(len, 0, "{grant:?} is not an instance grant");
            } else {
                assert_eq!(back, grant);
            }
        }
        let (grants, len) =
            instance_grants_for(SpawnGrants::CONSOLE_SESSION.union(SpawnGrants::NETWORK_CLIENT));
        assert_eq!(
            &grants[..len],
            &[Grant::ConsoleSession, Grant::NativeNetworkClient]
        );
    }

    #[test]
    fn a_refusal_is_audited_with_the_missing_grants() {
        let event = refusal_event(12, 3, SpawnGrants::NETWORK_CLIENT);
        assert_eq!(event.actor, HolderId(12));
        assert_eq!(
            event.class,
            clean_slate_capability::ResourceClass::ProcessControl
        );
        assert_eq!(
            event.outcome,
            clean_slate_capability::AuditOutcome::refused(PolicyRefusal::GrantNotHeld)
        );
        assert_eq!(u64::from(event.count), SpawnGrants::NETWORK_CLIENT.bits());
    }

    /// #478: a child is its row and its own program; a program another program started is
    /// that program under the same row.
    #[test]
    fn a_childs_app_is_its_root_row_and_its_own_program() {
        use clean_slate_native_abi::spawn::app_program;
        let hostile = child_app_for(0x5400, 2);
        assert_eq!((app_row(hostile), app_program(hostile)), (0x5400, 2));
        let grandchild = child_app_for(hostile, 1);
        assert_eq!((app_row(grandchild), app_program(grandchild)), (0x5400, 1));
        let launch = launch_event(20, hostile);
        assert_eq!(
            (launch.kind, launch.actor),
            (AuditKind::Grant, HolderId::KERNEL)
        );
        assert_eq!((launch.subject, launch.resource_id), (HolderId(20), 20));
        assert_eq!(launch.handle, hostile);
        assert_eq!((launch.flags, launch.program), (AUDIT_FLAG_LAUNCH, 2));
        let end = end_event(20, hostile);
        assert_eq!(
            (end.kind, end.flags, end.handle),
            (AuditKind::Revoke, AUDIT_FLAG_LAUNCH, hostile)
        );
        let mut table = ChildTable::<u8>::new();
        table.insert(10, 20, SpawnGrants::SPAWN, hostile).unwrap();
        table
            .insert(20, 30, SpawnGrants::empty(), child_app_for(hostile, 1))
            .unwrap();
        let (mut pids, mut apps) = ([0; MAX_NATIVE_CHILDREN], [0; MAX_NATIVE_CHILDREN]);
        assert_eq!(
            table.take_descendants_with_apps(10, &mut pids, &mut apps),
            2
        );
        assert_eq!(
            (&pids[..2], &apps[..2]),
            (&[20, 30][..], &[hostile, child_app_for(hostile, 1)][..])
        );
        assert!(launch.is_allowed());
        let mut table = ChildTable::<u8>::new();
        table.insert(10, 20, SpawnGrants::CONSOLE, hostile).unwrap();
        assert_eq!(
            table.running_child(20),
            Some((SpawnGrants::CONSOLE, hostile))
        );
    }

    /// #446: among running programs one number names one program, and a refused package is
    /// audited as the caller's refusal, naming the package by its app word.
    #[test]
    fn a_program_number_names_one_running_program() {
        use clean_slate_native_abi::spawn::PROGRAM_BUILTIN_MAX;
        let installed = PROGRAM_BUILTIN_MAX + 1;
        let mut table = ChildTable::<u8>::new();
        table
            .insert_named(
                10,
                20,
                SpawnGrants::CONSOLE,
                child_app_for(0x5800, installed),
                b"hellopkg",
            )
            .unwrap();
        assert!(!table.program_in_use(installed, b"hellopkg"));
        assert!(table.program_in_use(installed, b"other"));
        assert!(table.program_in_use(installed + 1, b"hellopkg"));
        assert!(!table.program_in_use(installed + 1, b"other"));
        table.record_end(20, ChildStatus::Exited(0));
        assert!(!table.program_in_use(installed, b"other"));
        assert_eq!(ProgramName::new(&[b'a'; 40]).as_bytes(), &[b'a'; 32]);

        let app = child_app_for(0x5800, installed);
        let event = package_refusal_event(12, 3, app, PolicyRefusal::GrantNotHeld, 1 << 4);
        assert_eq!(event.actor, HolderId(12));
        assert_eq!(
            event.outcome,
            clean_slate_capability::AuditOutcome::refused(PolicyRefusal::GrantNotHeld)
        );
        assert_eq!((event.count, event.handle), (1 << 4, app));
        assert_eq!(refusal_event(12, 3, SpawnGrants::SPAWN).handle, 0);
        // A damaged package: `invalid-request`, its check's code, and its app word.
        let code = clean_slate_native_abi::spawn::package_refusal::PACKAGE;
        let event = package_refusal_event(12, 3, app, PolicyRefusal::InvalidRequest, code);
        assert_eq!(
            event.outcome,
            clean_slate_capability::AuditOutcome::refused(PolicyRefusal::InvalidRequest)
        );
        assert_eq!((u64::from(event.count), event.handle), (code, app));
    }

    /// #446 review rule 7: whatever grants a started program holds, the kernel gives it no
    /// directory: no home, Documents or apps folder capability is among its instance grants,
    /// and its launch page has no field for one (pid, console line, grants, arguments).
    #[test]
    fn a_started_program_is_never_given_a_directory() {
        for grants in every_set() {
            let (applied, len) = instance_grants_for(grants);
            for grant in &applied[..len] {
                assert!(
                    matches!(
                        grant,
                        Grant::ConsoleClient | Grant::ConsoleSession | Grant::NativeNetworkClient
                    ),
                    "{grants:?} gives {grant:?}"
                );
            }
        }
        assert_eq!(
            core::mem::size_of::<clean_slate_native_abi::spawn::ProgramLaunchPage>(),
            5 * 8 + clean_slate_native_abi::spawn::SPAWN_ARGV_MAX_BYTES
        );
    }

    #[test]
    fn wait_reports_the_end_once_and_only_to_the_parent() {
        let mut table = ChildTable::<u8>::new();
        let handle = table.insert(10, 20, SpawnGrants::CONSOLE, 0x5800).unwrap();
        assert_eq!(
            table.running_child(20),
            Some((SpawnGrants::CONSOLE, 0x5800))
        );
        assert_eq!(table.wait(10, handle.raw()), Ok(ChildStatus::Running));
        assert_eq!(table.wait(11, handle.raw()), Err(TableError::NotFound));
        assert_eq!(table.bind(10, handle.raw(), 7, 3), Ok(false));
        assert_eq!(table.record_end(20, ChildStatus::Exited(4)), Some((7, 3)));
        // Ended: no longer a running child, so it holds nothing to delegate with.
        assert_eq!(table.running_child(20), None);
        assert_eq!(table.record_end(20, ChildStatus::Faulted(6)), None);
        assert_eq!(table.bind(10, handle.raw(), 7, 3), Ok(true));
        assert_eq!(table.wait(10, handle.raw()), Ok(ChildStatus::Exited(4)));
        assert_eq!(table.wait(10, handle.raw()), Err(TableError::NotFound));
        assert_eq!(table.len(), 0);
    }

    #[test]
    fn stop_names_only_a_running_child() {
        let mut table = ChildTable::<u8>::new();
        let handle = table.insert(10, 20, SpawnGrants::empty(), 0).unwrap();
        assert_eq!(table.stop_target(10, handle.raw()), Ok(Some(20)));
        assert_eq!(
            table.stop_target(11, handle.raw()),
            Err(TableError::NotFound)
        );
        table.record_end(20, ChildStatus::Stopped);
        assert_eq!(table.stop_target(10, handle.raw()), Ok(None));
        assert_eq!(table.wait(10, handle.raw()), Ok(ChildStatus::Stopped));
    }

    #[test]
    fn a_parent_that_exits_first_takes_its_children_and_theirs_with_it() {
        let mut table = ChildTable::<u8>::new();
        table.insert(10, 20, SpawnGrants::SPAWN, 0).unwrap();
        table.insert(20, 30, SpawnGrants::empty(), 0).unwrap();
        let ended = table.insert(10, 21, SpawnGrants::empty(), 0).unwrap();
        table.record_end(21, ChildStatus::Exited(0));
        // Another parent's child is not touched.
        let other = table.insert(11, 40, SpawnGrants::empty(), 0).unwrap();
        let mut pids = [0; MAX_NATIVE_CHILDREN];
        let count = table.take_descendants(10, &mut pids);
        assert_eq!(&pids[..count], &[20, 30]);
        // The ended child's unread record went with its parent.
        assert_eq!(table.wait(10, ended.raw()), Err(TableError::NotFound));
        assert_eq!(table.running_child(30), None);
        assert_eq!(table.len(), 1);
        assert_eq!(table.wait(11, other.raw()), Ok(ChildStatus::Running));
        // Each torn-down child then finds nothing of its own.
        assert_eq!(table.take_descendants(20, &mut pids), 0);
    }

    #[test]
    fn the_table_refuses_a_child_past_its_capacity_and_handles_differ() {
        let mut table = ChildTable::<u8>::new();
        let mut handles = Vec::new();
        for pid in 0..MAX_NATIVE_CHILDREN as u64 {
            handles.push(table.insert(1, 100 + pid, SpawnGrants::empty(), 0).unwrap());
        }
        assert!(!table.has_room());
        assert_eq!(
            table.insert(1, 200, SpawnGrants::empty(), 0),
            Err(TableError::Full)
        );
        table.record_end(100, ChildStatus::Exited(0));
        assert_eq!(table.wait(1, handles[0].raw()), Ok(ChildStatus::Exited(0)));
        // A new child with the old pid gets a new serial, so the old handle stays dead.
        let again = table.insert(1, 100, SpawnGrants::empty(), 0).unwrap();
        assert_ne!(again, handles[0]);
        assert_eq!(table.wait(1, handles[0].raw()), Err(TableError::NotFound));
    }

    // --- #578: queued starts ---

    type Tickets = TicketTable<u8, ()>;

    /// One ticket per caller; at most `LOADER_ROW_MAX` for one row and `MAX_TICKETS` in all,
    /// the line's own bounds; each start's serial differs.
    #[test]
    fn tickets_are_one_per_caller_and_bounded_as_the_line_is() {
        let mut tickets = Tickets::new();
        let first = tickets.issue(10, 0x5301).unwrap();
        assert_eq!(tickets.issue(10, 0x5301), Err(TicketError::Held));
        assert_eq!(tickets.issue(10, 0x5400), Err(TicketError::Held));
        for caller in 11..10 + LOADER_ROW_MAX as u64 {
            assert!(tickets.issue(caller, 0x5301).is_ok());
        }
        assert_eq!(
            tickets.issue(99, 0x5301),
            Err(TicketError::Full),
            "row share"
        );
        for caller in 20..20 + (MAX_TICKETS - LOADER_ROW_MAX) as u64 {
            assert!(tickets.issue(caller, 0x5400 + caller).is_ok());
        }
        assert_eq!(
            tickets.issue(98, 0x5999),
            Err(TicketError::Full),
            "all taken"
        );
        assert!(tickets.withdraw(10));
        let again = tickets.issue(10, 0x5301).unwrap();
        assert_ne!(again, first);
        assert_eq!(tickets.state(10, first), Err(TicketError::NotFound));
    }

    /// A ticket is pending until its start ends, answers once and is then released; its wake is
    /// set when it ends and is only its own caller's to read or bind.
    #[test]
    fn a_ticket_answers_once_and_only_to_its_caller() {
        let mut tickets = Tickets::new();
        let serial = tickets.issue(10, 1).unwrap();
        assert!(tickets.pending_of(10) && tickets.any_pending());
        assert_eq!(tickets.take(10, serial), Ok(None), "pending");
        assert_eq!(tickets.bind(10, serial, 7, 4), Ok(false));
        assert_eq!(tickets.bind(11, serial, 7, 4), Err(TicketError::NotFound));
        assert_eq!(
            tickets.bind(10, serial + 1, 7, 4),
            Err(TicketError::NotFound)
        );
        assert_eq!(tickets.pending_wakes()[0], Some((7, 4)));
        assert_eq!(tickets.wake_of(10), Some((7, 4)));
        // Its start ends: the wake is returned to be set, and the outcome kept.
        assert_eq!(tickets.finish(10, 0x1_0000_0042), Some((7, 4)));
        assert_eq!(tickets.finish(10, 1), None, "ends once");
        assert!(!tickets.pending_of(10) && !tickets.any_pending());
        assert!(tickets.pending_wakes().iter().all(Option::is_none));
        assert_eq!(
            tickets.bind(10, serial, 7, 4),
            Ok(true),
            "known: set at once"
        );
        assert_eq!(tickets.take(11, serial), Err(TicketError::NotFound));
        assert_eq!(tickets.take(10, serial), Ok(Some(0x1_0000_0042)));
        assert_eq!(tickets.take(10, serial), Err(TicketError::NotFound));
        assert!(tickets.issue(10, 1).is_ok(), "released");
    }

    /// Teardown while queued: the ticket goes first, then its place in the line, so the next
    /// turn gives the loader to the caller behind it and nothing of the torn-down caller is
    /// left: no ticket, no place, no wake.
    #[test]
    fn a_caller_torn_down_while_queued_leaves_no_ticket_and_no_place() {
        use crate::service::package_launch::{LoaderQueue, Turn};
        let mut tickets = TicketTable::<u8, [u8; 4]>::new();
        let mut line = LoaderQueue::new();
        // The shell (10) queues behind a load in progress; a native shell (11) behind it.
        let serial = tickets.issue(10, 0x5301).unwrap();
        tickets.get_mut(10).unwrap().request = Some(*b"name");
        tickets.bind(10, serial, 3, 4).unwrap();
        assert!(matches!(
            line.turn(10, 0x5301, 0, true).turn,
            Turn::Wait { .. }
        ));
        tickets.get_mut(10).unwrap().line_deadline = line.deadline_of(10);
        assert!(matches!(
            line.turn(11, 0x5302, 1, true).turn,
            Turn::Wait { .. }
        ));
        assert_eq!(line.first(), Some(10));
        // 10 is torn down: `withdraw_ticket_of`, then `abandon_load_of`'s `leave`.
        assert!(tickets.withdraw(10));
        assert!(line.leave(10));
        assert!(!tickets.pending_of(10) && tickets.wake_of(10).is_none());
        assert!(!line.holds(10));
        assert_eq!(line.first(), Some(11));
        // The load in progress ends: 11 is next.
        assert_eq!(line.turn(11, 0x5302, 2, false).turn, Turn::Begin);
        assert!(line.is_empty());
        assert!(!tickets.any_pending());
        // A new process with 10's pid starts afresh.
        assert_eq!(tickets.state(10, serial), Err(TicketError::NotFound));
        assert!(!tickets.withdraw(10));
    }

    #[test]
    fn start_requests_need_a_name_and_a_terminated_block() {
        let mut request = StartRequest {
            name: [0; PROGRAM_NAME_MAX],
            name_len: 5,
            argv: [0; SPAWN_ARGV_MAX_BYTES],
            argv_len: 4,
        };
        request.name[..5].copy_from_slice(b"hello");
        request.argv[..4].copy_from_slice(b"one\0");
        assert!(request.is_well_formed());
        request.argv[3] = b'x';
        assert!(!request.is_well_formed());
        request.argv_len = 0;
        assert!(request.is_well_formed());
        request.name[0] = b' ';
        assert!(!request.is_well_formed());
    }
}
