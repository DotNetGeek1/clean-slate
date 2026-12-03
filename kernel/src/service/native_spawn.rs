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

/// A copied-in start request: the program name and argument block.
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
    child_app, child_program, handle_syscall, on_process_ended, teardown_children_of,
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
    use crate::mm::user_access::copy_from_user;
    use crate::mm::user_mapping::validate_user_pointer_range;
    use crate::process::domain::teardown_process_by_id;
    use crate::process::live_instance_generation;
    use crate::sched::work_set::{self, WorkSetBinding};
    use crate::service::package_launch::{
        load_buffers, load_deadline, loaded, resume_for, Load, LoadOutcome, LoadRequest, LoadStep,
        LoaderQueue, Resume, Turn,
    };
    use crate::service::service_lifecycle_controller_mut;
    use crate::sync::global_cell::GlobalCell;
    use crate::syscall::service_lifecycle_syscall_allocator_mut;
    use clean_slate_native_abi::spawn::package_refusal;
    use clean_slate_native_abi::spawn::{
        ProgramLaunchPage, PROGRAM_NO_CONSOLE, SPAWN_OP_BIND_WAKE, SPAWN_OP_START, SPAWN_OP_STOP,
        SPAWN_OP_WAIT,
    };
    use clean_slate_native_abi::status::{
        STATUS_EACCES, STATUS_EAGAIN, STATUS_EBADF, STATUS_EINVAL, STATUS_ENOENT, STATUS_ETIMEDOUT,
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
            _ => STATUS_EINVAL,
        };
        // #563 review M2: a START that waits for the loader blocks and never gets here; every
        // other way a START (or any call) returns gives up the caller's place in the line, a
        // retried START refused before it reached the line included.
        leave_line(caller);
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
        validate_user_pointer_range(frame.rsi, frame.rdx).ok()?;
        copy_from_user(&mut request.name[..name_len], frame.rsi).ok()?;
        if argv_len > 0 {
            validate_user_pointer_range(frame.r10, frame.r8).ok()?;
            copy_from_user(&mut request.argv[..argv_len], frame.r10).ok()?;
        }
        request.is_well_formed().then_some(request)
    }

    fn start(frame: &mut SyscallContext, caller: u64) -> u64 {
        let Some(requested) = SpawnGrants::from_bits(frame.r9) else {
            return STATUS_EINVAL;
        };
        let Some(request) = copy_request(frame) else {
            return STATUS_EINVAL;
        };
        let held = held_by(caller);
        let (held_grants, app) = held.unwrap_or((SpawnGrants::empty(), 0));
        if let Err(refusal) = check_delegation(held_grants, requested) {
            let missing = match refusal {
                Delegation::NoSpawnGrant | Delegation::ConsoleClientAndSession => {
                    SpawnGrants::empty()
                }
                Delegation::NotHeld(missing) => missing,
            };
            if !matches!(refusal, Delegation::ConsoleClientAndSession) {
                let generation = live_instance_generation(caller).map_or(0, |g| g.0);
                crate::capability::audit::record(refusal_event(caller, generation, missing));
            }
            kernel_log_fmt(format_args!(
                "[SPWN] start refused parent={caller} program={} reason={refusal:?}\n",
                core::str::from_utf8(request.name()).unwrap_or("?")
            ));
            return match refusal {
                Delegation::ConsoleClientAndSession => STATUS_EINVAL,
                _ => STATUS_EACCES,
            };
        }
        let Some(program) = find_program(request.name()) else {
            // #446: not in the program table; an installed app of that name, if any.
            return start_package(frame, caller, app, &request);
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
    fn wake_line() {
        let wake = with_loader(|pending, line| pending.is_none() && !line.is_empty());
        if wake {
            crate::sched::wait::wake_all_registered(LOADER_FREE_KEY);
        }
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

    /// The pending load's owner and registers, for [`resume_for`].
    fn pending_key() -> Option<(u64, [u64; 5])> {
        with_pending(|pending| {
            pending
                .as_ref()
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
    /// nothing started, and (#563) it gives up any place in the line.
    pub(crate) fn abandon_load_of(caller: u64) {
        leave_line(caller);
        if end_load(caller).is_some() {
            kernel_log_fmt(format_args!(
                "[SPWN] package load abandoned parent={caller}\n"
            ));
        }
    }

    fn now_ns() -> Option<u64> {
        crate::time::tsc_hz().map(|_| crate::time::monotonic_ns())
    }

    /// #446: begins the start of the installed app the caller named: not in the program
    /// table. The room check is made here, before anything is read, and again once the load
    /// has ended; the request is the one `start` copied and checked, copied into the pending
    /// load when it begins and kept from there on. A start that must wait for the loader
    /// (#563) blocks and runs again from the top; `handle_syscall` gives up its place in the
    /// line whenever it returns instead.
    fn start_package(
        frame: &mut SyscallContext,
        caller: u64,
        app: u64,
        request: &StartRequest,
    ) -> u64 {
        if !with_children(|children| children.has_room()) {
            return STATUS_EAGAIN;
        }
        // A name that cannot be installed, or no store to read, is no such program: checked
        // before the clock, so a kernel without storage answers an unknown name as before.
        if clean_slate_native_abi::apps::record_file_name(request.name()).is_none()
            || !crate::capability::object::object_service_available()
        {
            return STATUS_ENOENT;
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
        // #563: the loader is the caller's when it is free and no one is ahead in line;
        // otherwise the caller waits its turn.
        let answer = with_loader(|pending, line| {
            let answer = line.turn(caller, app_row(app), now, pending.is_some());
            if answer.turn == Turn::Begin {
                *pending = Some(PendingLoad {
                    owner: caller,
                    registers: registers_of(frame),
                    request: StartRequest {
                        name: request.name,
                        name_len: request.name_len,
                        argv: request.argv,
                        argv_len: request.argv_len,
                    },
                    app,
                    load,
                });
            }
            answer
        });
        if answer.wake_line {
            wake_line();
        }
        match answer.turn {
            Turn::Begin => drive_package(frame, caller),
            Turn::Wait { deadline_ns } => wait_for_loader(frame, deadline_ns),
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
                return STATUS_EAGAIN;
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
                            block_until_done(frame, id, deadline);
                            None
                        }
                        Ok(read) => match usize::try_from(read).ok().and_then(|n| chunk.get(..n)) {
                            Some(bytes) => with_pending(|pending| {
                                pending.as_mut().and_then(|pending| {
                                    pending.load.took(bytes, &mut load_buffers())
                                })
                            }),
                            None => Some(LoadOutcome::Unreadable("oversized read")),
                        },
                        Err(SyscallQueueError::CompletionStatus(_)) => with_pending(|pending| {
                            pending.as_mut().and_then(|pending| pending.load.failed())
                        }),
                        Err(_) => Some(LoadOutcome::QueueFull),
                    }
                }
            };
            if let Some(outcome) = outcome {
                return finish_package(caller, outcome);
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
            LoadOutcome::QueueFull | LoadOutcome::ServiceGone => {
                kernel_log_fmt(format_args!(
                    "[SPWN] package load failed parent={caller} package={name} reason={outcome:?}\n"
                ));
                STATUS_EAGAIN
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
        let launch_page_for = |pid| {
            // From here the child's records name it (#478), its console grant first.
            set_starting(Some((pid, app)));
            let console = if grants.contains(SpawnGrants::CONSOLE) {
                unsafe { crate::ipc::endpoint_table_mut() }
                    .grant_console_capability_for_pid(pid)
                    .map_err(|_| "child console grant failed")?
            } else {
                PROGRAM_NO_CONSOLE
            };
            console_given = console != PROGRAM_NO_CONSOLE;
            ProgramLaunchPage::new(pid, console, grants, argv).ok_or("child argument block refused")
        };
        let spawned = match child.image {
            Image::Table(program) => crate::service::spawn::launch_program(
                allocator,
                kernel_stack_top,
                slot,
                program,
                launch_page_for,
            )?,
            Image::Package(plan) => crate::service::spawn::launch_package_program(
                allocator,
                kernel_stack_top,
                slot,
                plan,
                launch_page_for,
            )?,
        };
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
        // #446: an installed app `parent` was waiting to load is dropped with it.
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
