//! Persistent writable `/home`: the Linux projection of the native home folder (#304, #509,
//! #440).
//!
//! Home is defined natively (`clean_slate_native_abi::directory::HOME_DIRECTORY_ID`, a store
//! folder the storage service creates); `/home` shows its files, the native shell's and the
//! Documents app's folder's neighbours, as a flat directory of up to
//! [`clean_slate_native_abi::directory::DIRECTORY_MAX_ENTRIES`] files: the files a Linux Doom
//! port writes (save games, its config, screenshots). It is not a filesystem. The kernel keeps
//! the view as a slot table ([`HomeTable`]) with each file's store id beside it; a folder in
//! home (Documents) and a file whose name `/home` cannot hold (over 27 bytes) are not shown,
//! and nothing past the first 15 files is.
//!
//! - **Durability.** Creates, renames and unlinks are the storage service's folder operations
//!   on the home folder, each committed before it completes. File writes and truncates go to
//!   the file's store id as `WRITE_AT` and `TRUNCATE`, which the service stages without
//!   committing; `close` of a writable fd, `fsync` and `fdatasync` commit them when anything
//!   changed since the last commit. A crash loses what was written since then.
//! - **Authority.** One capability, `READ`/`WRITE`/`DIRECTORY` on the home folder
//!   ([`HOME_TABLE_OBJECT_ID`]), authorises every file in it: the kernel forwards the home
//!   folder's store ids with home attested, and the storage service checks they are within
//!   it, as for a native app's folder capability. The per-holder capability quota cannot hold
//!   one capability per file.
//! - **Blocking.** Every request blocks the calling thread and restarts the syscall when the
//!   service completes it. A syscall that needs several requests (a long `write`, or a
//!   create that truncates the slot's object then commits) records its progress in a
//!   [`PendingOp`] keyed by the caller and its syscall, so the restarted handler resumes
//!   where it stopped; a `write` keeps its base there too, the fd offset at its first
//!   attempt (#690). A request the queue has no slot for waits for one (#688,
//!   [`super::busy_wait`]) with its progress kept, and fails after the bound with the errno
//!   `busy_wait::busy_errno` gives its syscall (a `write`: its short count).
//!
//! Known gaps: a file unlinked while open is gone at once (its open fds fail with `EBADF`);
//! a process that exits without closing a written file leaves the change staged, made
//! durable by the next commit from any process; concurrent writers to `/home` are not
//! ordered beyond the storage queue's order.

use clean_slate_capability::HolderId;
use clean_slate_linux_abi::{
    LinuxErrno, LinuxSyscallRequest, EACCES, EAGAIN, EEXIST, EFAULT, EFBIG, EIO, EISDIR,
    ENAMETOOLONG, ENOENT, ENOSPC, ENOTDIR,
};
use clean_slate_native_abi::directory::DIRECTORY_MAX_ENTRIES;
use clean_slate_native_abi::object::{
    encode_rename, FolderRecord, FOLDER_LIST_RECORDS, FOLDER_RECORD_BYTES, OBJECT_OP_CREATE_FILE,
    OBJECT_OP_LIST, OBJECT_OP_LOOKUP, OBJECT_OP_REMOVE, OBJECT_OP_RENAME,
    OBJECT_STATUS_IS_A_FOLDER, OBJECT_STATUS_NAME_TAKEN, OBJECT_STATUS_NAME_TOO_LONG,
    OBJECT_STATUS_NOT_A_FOLDER,
};
use clean_slate_service_fixtures::{
    OBJECT_MAX_PAYLOAD_BYTES, OBJECT_OP_COMMIT, OBJECT_OP_READ, OBJECT_OP_READ_AT,
    OBJECT_OP_TRUNCATE, OBJECT_OP_WRITE, OBJECT_OP_WRITE_AT, OBJECT_STATUS_NOT_FOUND,
    OBJECT_STATUS_NO_SPACE, OBJECT_STATUS_PENDING, OBJECT_STATUS_TOO_LARGE,
};

use super::busy_wait::{after_bound, wait_for_slot, OBJECT_SLOT_FREE_KEY};
pub(crate) use super::home_table::{
    errno, validate_name, HomeTable, HOME_MAX_FILE_BYTES, HOME_TABLE_OBJECT_ID,
};
use crate::capability::object::{
    authorize_holder_object_op, object_queue_poll, object_queue_submit_under,
    object_request_wait_key, SyscallQueueError,
};
use crate::mm::user_access::copy_from_user;
use crate::sync::global_cell::GlobalCell;
use crate::syscall::linux::block::{block_linux_syscall, LinuxTimeoutResult};
use crate::syscall::linux::table::LinuxSyscallContext;

pub(crate) const LINUX_HOME_PATH: &[u8] = b"/home";

/// Syscalls in flight on `/home` at once: one per Linux process.
const PENDING_OPS: usize = crate::process::PROCESS_REGISTRY_CAPACITY;

/// How a multi-request `/home` syscall resumes after a restart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PendingOp {
    pid: u64,
    /// The syscall: number and arguments, the same on every restart of it.
    nr: u64,
    args: [u64; 6],
    /// The request in flight, 0 for none, and what it asked for: a restart that would
    /// submit something else first drains it.
    request_id: u64,
    op: u64,
    object_id: u64,
    offset: u64,
    /// The caller's own value, returned with the completion (a commit's change count).
    tag: u64,
    /// The caller's resume point: bytes done for a write, steps done for a namespace op.
    progress: u64,
    /// #690: a write's base, the fd offset at its first attempt. Every chunk goes to
    /// `start + progress` and the fd offset ends at `start` plus the bytes written, whatever a
    /// process sharing the open file description did to that offset while this one waited.
    start: Option<u64>,
}

struct HomeState {
    loaded: bool,
    /// Children of the home folder listed so far by a load in progress.
    load_cursor: u64,
    table: HomeTable,
    /// Each slot's file: its store id in the home folder (#509).
    ids: [u64; DIRECTORY_MAX_ENTRIES],
    /// Count of changes to file bytes or lengths, and the count the last commit covered.
    changes: u64,
    committed: u64,
    ops: [Option<PendingOp>; PENDING_OPS],
}

impl HomeState {
    const fn new() -> Self {
        Self {
            loaded: false,
            load_cursor: 0,
            table: HomeTable::empty(),
            ids: [0; DIRECTORY_MAX_ENTRIES],
            changes: 0,
            committed: 0,
            ops: [None; PENDING_OPS],
        }
    }
}

static HOME: GlobalCell<HomeState> = GlobalCell::new(HomeState::new());

fn home() -> &'static mut HomeState {
    unsafe { &mut *HOME.get() }
}

/// What a `/home` step did: finished with a value, or blocked (return the value as is).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Flow<T> {
    Done(T),
    Restart(u64),
}

/// Returns early from the enclosing handler with the restart value of a blocked step.
macro_rules! step {
    ($flow:expr) => {
        match $flow {
            Flow::Done(value) => value,
            Flow::Restart(rax) => return Ok(Flow::Restart(rax)),
        }
    };
}
pub(crate) use step;

struct Completion {
    /// `Ok(())`, or the service's error status.
    status: Result<(), u64>,
    len: usize,
    payload: [u8; OBJECT_MAX_PAYLOAD_BYTES],
    tag: u64,
}

fn same_syscall(op: &PendingOp, pid: u64, request: &LinuxSyscallRequest) -> bool {
    op.pid == pid && op.nr == request.nr && op.args == request.args
}

fn op_index(pid: u64) -> Option<usize> {
    home()
        .ops
        .iter()
        .position(|op| op.is_some_and(|op| op.pid == pid))
}

/// The caller's progress in this syscall, 0 when it has none yet.
fn progress(pid: u64, request: &LinuxSyscallRequest) -> u64 {
    op_index(pid)
        .and_then(|index| home().ops[index])
        .filter(|op| same_syscall(op, pid, request))
        .map_or(0, |op| op.progress)
}

fn set_progress(pid: u64, request: &LinuxSyscallRequest, progress: u64) {
    if let Some(op) = op_index(pid).and_then(|index| home().ops[index].as_mut()) {
        if same_syscall(op, pid, request) {
            op.progress = progress;
        }
    }
}

/// Forgets the caller's syscall state. Every handler calls it when it returns anything but
/// a restart, so the next syscall, even one with the same arguments, starts afresh.
pub(crate) fn end_syscall(pid: u64) {
    if let Some(index) = op_index(pid) {
        let op = home().ops[index].take();
        // A request still here holds the caller's one queue slot (#649) until polled; a
        // completed one stays `Done` until then, so poll it once to free it. None is still in
        // flight here: a step that submits always returns its restart (`object_request`
        // blocks, and `step!` passes the restart on), and a Linux syscall is never
        // interrupted, so a syscall only ends after its request's poll took the completion.
        if let Some(op) = op.filter(|op| op.request_id != 0) {
            let mut scratch = [0u8; OBJECT_MAX_PAYLOAD_BYTES];
            let _ = object_queue_poll(HolderId(pid), op.request_id, &mut scratch);
        }
    }
}

/// #688 review S4: a row for a new syscall: a free one, or one whose process is gone (`live`
/// says no), whatever request it had in flight, since the teardown that ended the process
/// reclaimed its queue slots first. A live process's row is never taken: between its restarts
/// a syscall has a request in flight, or waits for a slot with none. Pids are never reused
/// (`process::id_allocator`), so a gone pid never comes back for its row.
fn free_op_row(ops: &[Option<PendingOp>], live: impl Fn(u64) -> bool) -> Option<usize> {
    ops.iter().position(|op| op.is_none_or(|op| !live(op.pid)))
}

/// The row of `pid`'s syscall `request`: its own, or a new one ([`free_op_row`], `ENOSPC` when
/// none is free). A row another syscall of `pid` left behind (one interrupted while blocked)
/// starts this one afresh, keeping any request it had in flight for the next step to drain.
fn syscall_row(
    ops: &mut [Option<PendingOp>],
    pid: u64,
    request: &LinuxSyscallRequest,
    live: impl Fn(u64) -> bool,
) -> Result<usize, LinuxErrno> {
    let index = match ops.iter().position(|op| op.is_some_and(|op| op.pid == pid)) {
        Some(index) => index,
        None => free_op_row(ops, live).ok_or(ENOSPC)?,
    };
    match &mut ops[index] {
        Some(op) if same_syscall(op, pid, request) => {}
        Some(op) if op.pid == pid => {
            op.nr = request.nr;
            op.args = request.args;
            op.progress = 0;
            op.start = None;
        }
        row => {
            *row = Some(PendingOp {
                pid,
                nr: request.nr,
                args: request.args,
                request_id: 0,
                op: 0,
                object_id: 0,
                offset: 0,
                tag: 0,
                progress: 0,
                start: None,
            });
        }
    }
    Ok(index)
}

fn live_syscall_row(
    ops: &mut [Option<PendingOp>],
    pid: u64,
    request: &LinuxSyscallRequest,
) -> Result<usize, LinuxErrno> {
    syscall_row(ops, pid, request, |pid| {
        crate::process::live_instance_generation(pid).is_some()
    })
}

/// #690: the base of `pid`'s write `request`: the fd offset `fd_offset` at its first attempt,
/// recorded in its row then and returned on every restart of it, never the fd offset now.
fn write_start(
    ops: &mut [Option<PendingOp>],
    index: usize,
    fd_offset: u64,
) -> Result<u64, LinuxErrno> {
    let op = ops[index].as_mut().ok_or(EIO)?;
    Ok(*op.start.get_or_insert(fd_offset))
}

/// `pid` is being torn down (exit or kill), after its queue slots were reclaimed: its syscall
/// state goes, so its row is free at once.
pub(crate) fn release_for_process(pid: u64) {
    for op in &mut home().ops {
        if op.is_some_and(|op| op.pid == pid) {
            *op = None;
        }
    }
}

/// Wraps a handler body: ends the syscall unless it blocked.
pub(crate) fn finish<T>(
    pid: u64,
    result: Result<Flow<T>, LinuxErrno>,
) -> Result<Flow<T>, LinuxErrno> {
    if !matches!(result, Ok(Flow::Restart(_))) {
        end_syscall(pid);
    }
    result
}

fn queue_errno(error: SyscallQueueError) -> LinuxErrno {
    match error {
        // #688: a refused submit waits for a slot first ([`object_request`]); never `ENOSPC`.
        SyscallQueueError::QueueFull => EAGAIN,
        SyscallQueueError::UnauthorizedHolder => EACCES,
        _ => EIO,
    }
}

fn status_errno(status: u64) -> LinuxErrno {
    match status {
        OBJECT_STATUS_NO_SPACE => ENOSPC,
        OBJECT_STATUS_TOO_LARGE => EFBIG,
        OBJECT_STATUS_NOT_FOUND => ENOENT,
        OBJECT_STATUS_NAME_TAKEN => EEXIST,
        OBJECT_STATUS_IS_A_FOLDER => EISDIR,
        OBJECT_STATUS_NOT_A_FOLDER => ENOTDIR,
        OBJECT_STATUS_NAME_TOO_LONG => ENAMETOOLONG,
        _ => EIO,
    }
}

fn block_on(
    request: &LinuxSyscallRequest,
    ctx: &mut LinuxSyscallContext<'_>,
    request_id: u64,
) -> Result<Flow<Completion>, LinuxErrno> {
    block_linux_syscall(
        request,
        ctx,
        object_request_wait_key(request_id),
        None,
        LinuxTimeoutResult::Zero,
    )
    .map(Flow::Restart)
}

/// Sends one object request for the calling syscall, or collects its completion when the
/// syscall was restarted for it. `payload` is the bytes of a write or a folder op's names;
/// for a `READ_AT` its length is the bytes asked for. Every submission is authorised by the
/// caller's directory capability on the home folder.
fn object_request(
    request: &LinuxSyscallRequest,
    ctx: &mut LinuxSyscallContext<'_>,
    op: u64,
    object_id: u64,
    offset: u64,
    payload: &[u8],
    tag: u64,
) -> Result<Flow<Completion>, LinuxErrno> {
    let pid = ctx.pid;
    let holder = HolderId(pid);
    let state = home();
    let index = live_syscall_row(&mut state.ops, pid, request)?;
    let mut entry = state.ops[index].expect("pending op present");
    if entry.request_id != 0 {
        let mut completion = Completion {
            status: Ok(()),
            len: 0,
            payload: [0; OBJECT_MAX_PAYLOAD_BYTES],
            tag: entry.tag,
        };
        let polled = object_queue_poll(holder, entry.request_id, &mut completion.payload);
        if polled == Ok(OBJECT_STATUS_PENDING) {
            state.ops[index] = Some(entry);
            return block_on(request, ctx, entry.request_id);
        }
        let matches = entry.op == op && entry.object_id == object_id && entry.offset == offset;
        entry.request_id = 0;
        state.ops[index] = Some(entry);
        match polled {
            Ok(len) if matches => {
                completion.len = len as usize;
                return Ok(Flow::Done(completion));
            }
            Err(SyscallQueueError::CompletionStatus(status)) if matches => {
                completion.status = Err(status);
                return Ok(Flow::Done(completion));
            }
            Err(error) if matches => return Err(queue_errno(error)),
            // A request this step did not ask for: drained, now submit ours.
            _ => {}
        }
    }
    let submitted =
        object_queue_submit_under(holder, HOME_TABLE_OBJECT_ID, op, object_id, offset, payload);
    let request_id = match submitted {
        Ok(request_id) => request_id,
        Err(SyscallQueueError::QueueFull) => {
            // #688: no slot now, and nothing taken: kept with no request in flight (so its
            // progress resumes), it waits for a slot and runs again, or fails after the bound.
            state.ops[index] = Some(entry);
            return wait_for_slot(request, ctx, OBJECT_SLOT_FREE_KEY).map(Flow::Restart);
        }
        Err(error) => return Err(queue_errno(error)),
    };
    entry.request_id = request_id;
    entry.op = op;
    entry.object_id = object_id;
    entry.offset = offset;
    entry.tag = tag;
    state.ops[index] = Some(entry);
    block_on(request, ctx, request_id)
}

fn authorize(pid: u64, write: bool) -> Result<(), LinuxErrno> {
    let op = if write {
        OBJECT_OP_WRITE
    } else {
        OBJECT_OP_READ
    };
    authorize_holder_object_op(HolderId(pid), HOME_TABLE_OBJECT_ID, op).map_err(|_| EACCES)
}

/// Whether `path` (normalized) is `/home` or a path inside it.
pub(crate) fn is_home_path(path: &[u8]) -> bool {
    path == LINUX_HOME_PATH
        || (path.starts_with(LINUX_HOME_PATH) && path.get(LINUX_HOME_PATH.len()) == Some(&b'/'))
}

/// The name of a file directly in `/home`, or `None` for any other path.
pub(crate) fn home_file_name(path: &[u8]) -> Option<&[u8]> {
    let name = path.strip_prefix(LINUX_HOME_PATH)?.strip_prefix(b"/")?;
    (!name.is_empty()).then_some(name)
}

/// Loads the view of the home folder on first use after boot, after checking the caller may
/// use `/home` at all (`READ`, or `WRITE` when `write`): its files, a page of the folder's
/// listing per request.
pub(crate) fn ensure_loaded(
    request: &LinuxSyscallRequest,
    ctx: &mut LinuxSyscallContext<'_>,
    write: bool,
) -> Result<Flow<()>, LinuxErrno> {
    authorize(ctx.pid, write)?;
    let state = home();
    while !state.loaded {
        let cursor = state.load_cursor;
        let completion = step!(object_request(
            request,
            ctx,
            OBJECT_OP_LIST,
            HOME_TABLE_OBJECT_ID,
            cursor,
            &[],
            0
        )?);
        // Another process's load may have got here first.
        if state.loaded || state.load_cursor != cursor {
            continue;
        }
        completion.status.map_err(status_errno)?;
        let page = &completion.payload[..completion.len.min(OBJECT_MAX_PAYLOAD_BYTES)];
        let records = page.chunks_exact(FOLDER_RECORD_BYTES);
        let count = records.len();
        for record in records.filter_map(FolderRecord::decode) {
            show(state, &record);
        }
        state.load_cursor = cursor + count as u64;
        if count < FOLDER_LIST_RECORDS {
            state.loaded = true;
            if state.table.live_count() == 0 {
                // A home with no file yet: a new store's.
                crate::diagnostics::log::kernel_log_line("[HOME] loaded files=0 bytes=0 (new)");
            } else {
                crate::diagnostics::log::kernel_log_fmt(format_args!(
                    "[HOME] loaded files={} bytes={}\n",
                    state.table.live_count(),
                    state.table.total_bytes()
                ));
            }
        }
    }
    Ok(Flow::Done(()))
}

/// Adds a child of the home folder to the view: a file whose name `/home` holds, while a slot
/// is free.
fn show(state: &mut HomeState, record: &FolderRecord) {
    if record.is_folder() || state.table.find(record.name()).is_some() {
        return;
    }
    let Ok(slot) = state.table.free_slot() else {
        return;
    };
    if state.table.create_at(slot, record.name()).is_err() {
        return;
    }
    if let Some(entry) = state.table.entry_mut(slot) {
        entry.len = record.len.min(HOME_MAX_FILE_BYTES) as u32;
    }
    state.ids[slot] = record.id;
}

/// The loaded table. Callers have run [`ensure_loaded`] in this syscall.
pub(crate) fn table() -> &'static HomeTable {
    &home().table
}

pub(crate) fn is_loaded() -> bool {
    home().loaded
}

pub(crate) fn file_len(slot: usize) -> u64 {
    home()
        .table
        .entry(slot)
        .map_or(0, |entry| u64::from(entry.len))
}

fn note_change() {
    let state = home();
    state.changes = state.changes.wrapping_add(1);
}

/// Logs a committed change of `/home`.
fn log_commit(state: &HomeState) {
    crate::diagnostics::log::kernel_log_fmt(format_args!(
        "[HOME] commit files={} bytes={}\n",
        state.table.live_count(),
        state.table.total_bytes()
    ));
}

/// Commits every staged file change when anything changed since the last commit (`close`,
/// `fsync`, `fdatasync`).
pub(crate) fn sync(
    request: &LinuxSyscallRequest,
    ctx: &mut LinuxSyscallContext<'_>,
) -> Result<Flow<()>, LinuxErrno> {
    let state = home();
    if !state.loaded || state.changes == state.committed {
        return Ok(Flow::Done(()));
    }
    let changes = state.changes;
    let completion = step!(object_request(
        request,
        ctx,
        OBJECT_OP_COMMIT,
        HOME_TABLE_OBJECT_ID,
        0,
        &[],
        changes
    )?);
    completion.status.map_err(status_errno)?;
    state.committed = completion.tag;
    log_commit(state);
    Ok(Flow::Done(()))
}

/// The store id of `slot`'s file, `ENOENT` when the slot is free.
fn file_id(slot: usize) -> Result<u64, LinuxErrno> {
    let state = home();
    match (state.table.entry(slot), state.ids.get(slot)) {
        (Some(_), Some(&id)) if id != 0 => Ok(id),
        _ => Err(ENOENT),
    }
}

/// Creates `name` in `/home`, returning its slot; an existing file is returned as is. The
/// storage service creates it in the home folder and commits.
pub(crate) fn create(
    request: &LinuxSyscallRequest,
    ctx: &mut LinuxSyscallContext<'_>,
    name: &[u8],
) -> Result<Flow<usize>, LinuxErrno> {
    validate_name(name)?;
    let state = home();
    if let Some(slot) = state.table.find(name) {
        return Ok(Flow::Done(slot));
    }
    let slot = state.table.free_slot().map_err(errno)?;
    let completion = step!(object_request(
        request,
        ctx,
        OBJECT_OP_CREATE_FILE,
        HOME_TABLE_OBJECT_ID,
        0,
        name,
        0
    )?);
    completion.status.map_err(status_errno)?;
    let record = completion
        .payload
        .get(..FOLDER_RECORD_BYTES)
        .and_then(FolderRecord::decode)
        .ok_or(EIO)?;
    state.table.create_at(slot, name).map_err(errno)?;
    state.ids[slot] = record.id;
    log_commit(state);
    Ok(Flow::Done(slot))
}

/// Cuts or extends `slot` to `len` (`O_TRUNC`, `ftruncate`). Committed with the next sync.
pub(crate) fn truncate(
    request: &LinuxSyscallRequest,
    ctx: &mut LinuxSyscallContext<'_>,
    slot: usize,
    len: u64,
) -> Result<Flow<()>, LinuxErrno> {
    if len > HOME_MAX_FILE_BYTES {
        return Err(EFBIG);
    }
    let id = file_id(slot)?;
    let completion = step!(object_request(
        request,
        ctx,
        OBJECT_OP_TRUNCATE,
        id,
        len,
        &[],
        0
    )?);
    completion.status.map_err(status_errno)?;
    if let Some(entry) = home().table.entry_mut(slot) {
        entry.len = len as u32;
    }
    note_change();
    Ok(Flow::Done(()))
}

/// Removes `name`: the storage service removes it from the home folder and commits.
pub(crate) fn unlink(
    request: &LinuxSyscallRequest,
    ctx: &mut LinuxSyscallContext<'_>,
    name: &[u8],
) -> Result<Flow<usize>, LinuxErrno> {
    let state = home();
    let slot = state.table.find(name).ok_or(ENOENT)?;
    let completion = step!(object_request(
        request,
        ctx,
        OBJECT_OP_REMOVE,
        HOME_TABLE_OBJECT_ID,
        0,
        name,
        0
    )?);
    completion.status.map_err(status_errno)?;
    state.table.remove(slot);
    state.ids[slot] = 0;
    log_commit(state);
    Ok(Flow::Done(slot))
}

/// Renames `from` to `to`, replacing `to` if it exists, in the home folder, committed.
/// Returns `from`'s slot and the slot of the file it replaced.
pub(crate) fn rename(
    request: &LinuxSyscallRequest,
    ctx: &mut LinuxSyscallContext<'_>,
    from: &[u8],
    to: &[u8],
) -> Result<Flow<(usize, Option<usize>)>, LinuxErrno> {
    validate_name(to)?;
    let state = home();
    let slot = state.table.find(from).ok_or(ENOENT)?;
    let victim = state.table.find(to).filter(|victim| *victim != slot);
    if from == to {
        return Ok(Flow::Done((slot, None)));
    }
    // #509: a target the view does not show (past its first 15 files, a name longer than it
    // holds, or made natively since it loaded) is never replaced: the rename would delete a
    // file `/home` cannot see. Looked up first, once per syscall.
    if victim.is_none() && progress(ctx.pid, request) == 0 {
        let completion = step!(object_request(
            request,
            ctx,
            OBJECT_OP_LOOKUP,
            HOME_TABLE_OBJECT_ID,
            0,
            to,
            0
        )?);
        hidden_target(completion.status)?;
        set_progress(ctx.pid, request, 1);
    }
    let (payload, len) = encode_rename(from, to).map_err(|_| EIO)?;
    let completion = step!(object_request(
        request,
        ctx,
        OBJECT_OP_RENAME,
        HOME_TABLE_OBJECT_ID,
        HOME_TABLE_OBJECT_ID,
        &payload[..len],
        0
    )?);
    completion.status.map_err(status_errno)?;
    state.table.rename(slot, to).map_err(errno)?;
    if let Some(victim) = victim {
        state.ids[victim] = 0;
    }
    log_commit(state);
    Ok(Flow::Done((slot, victim)))
}

/// What a lookup of a rename's target that the view does not show allows: going on when the
/// home folder has no such name, `EEXIST` when it has one the view hides (it would be
/// replaced unseen), the lookup's own failure otherwise.
fn hidden_target(lookup: Result<(), u64>) -> Result<(), LinuxErrno> {
    match lookup {
        Ok(()) => Err(EEXIST),
        Err(OBJECT_STATUS_NOT_FOUND) => Ok(()),
        Err(status) => Err(status_errno(status)),
    }
}

/// Reads at most one request's worth of `slot` at `offset` into `out`. A short read is
/// normal: callers that want more read again.
pub(crate) fn read(
    request: &LinuxSyscallRequest,
    ctx: &mut LinuxSyscallContext<'_>,
    slot: usize,
    offset: u64,
    out: &mut [u8],
) -> Result<Flow<usize>, LinuxErrno> {
    authorize(ctx.pid, false)?;
    let len = file_len(slot);
    if offset >= len || out.is_empty() {
        return Ok(Flow::Done(0));
    }
    let want = ((len - offset) as usize)
        .min(out.len())
        .min(OBJECT_MAX_PAYLOAD_BYTES);
    let id = file_id(slot)?;
    let completion = step!(object_request(
        request,
        ctx,
        OBJECT_OP_READ_AT,
        id,
        offset,
        &[0; OBJECT_MAX_PAYLOAD_BYTES][..want],
        0
    )?);
    completion.status.map_err(status_errno)?;
    let got = completion.len.min(want);
    out[..got].copy_from_slice(&completion.payload[..got]);
    Ok(Flow::Done(got))
}

/// Writes `count` bytes from user address `user_ptr` to `slot`, in requests of at most
/// [`OBJECT_MAX_PAYLOAD_BYTES`]. Staged, not committed: [`sync`] makes it durable. The write's
/// base is `offset`, the fd offset, at its first attempt (#690): a restart continues at that
/// base plus the bytes done, whatever `offset` it is given then. Returns the base and the
/// bytes written, fewer than `count` only when a later request failed; the caller sets the fd
/// offset to their sum.
pub(crate) fn write(
    request: &LinuxSyscallRequest,
    ctx: &mut LinuxSyscallContext<'_>,
    slot: usize,
    offset: u64,
    user_ptr: u64,
    count: usize,
) -> Result<Flow<(u64, usize)>, LinuxErrno> {
    authorize(ctx.pid, true)?;
    let id = file_id(slot)?;
    let state = home();
    let row = live_syscall_row(&mut state.ops, ctx.pid, request)?;
    let offset = write_start(&mut state.ops, row, offset)?;
    let end = offset.checked_add(count as u64).ok_or(EFBIG)?;
    if end > HOME_MAX_FILE_BYTES {
        return Err(EFBIG);
    }
    let mut done = progress(ctx.pid, request) as usize;
    while done < count {
        let chunk = (count - done).min(OBJECT_MAX_PAYLOAD_BYTES);
        let mut payload = [0u8; OBJECT_MAX_PAYLOAD_BYTES];
        let source = user_ptr.checked_add(done as u64).ok_or(EFAULT)?;
        copy_from_user(&mut payload[..chunk], source).map_err(|_| EFAULT)?;
        let at = offset + done as u64;
        let completion = match object_request(
            request,
            ctx,
            OBJECT_OP_WRITE_AT,
            id,
            at,
            &payload[..chunk],
            chunk as u64,
        ) {
            Ok(Flow::Done(completion)) => completion,
            Ok(Flow::Restart(rax)) => return Ok(Flow::Restart(rax)),
            // #688: a chunk refused past the busy bound, or failing, after earlier chunks
            // were staged: the Linux short count.
            Err(errno) => return after_bound(done, errno).map(|done| Flow::Done((offset, done))),
        };
        if let Err(status) = completion.status {
            return if done > 0 {
                Ok(Flow::Done((offset, done)))
            } else {
                Err(status_errno(status))
            };
        }
        done += completion.tag as usize;
        set_progress(ctx.pid, request, done as u64);
        if let Some(entry) = home().table.entry_mut(slot) {
            entry.len = entry.len.max((offset + done as u64) as u32);
        }
        note_change();
    }
    Ok(Flow::Done((offset, count)))
}

/// `/home` state is rebuilt from the store after every boot; host tests start clean.
#[cfg(test)]
pub(crate) fn reset_home_for_host_tests() {
    *home() = HomeState::new();
}

/// Loads `table` as if listed from the home folder (host tests of the namespace); each file
/// gets a made-up store id.
#[cfg(test)]
pub(crate) fn load_home_for_host_tests(table: HomeTable) {
    let state = home();
    state.table = table;
    for (slot, _) in table.live() {
        state.ids[slot] = clean_slate_native_abi::directory::FOLDER_ID_BASE + 1 + slot as u64;
    }
    state.loaded = true;
}

#[cfg(test)]
mod tests {
    use super::*;
    use clean_slate_native_abi::object::OBJECT_STATUS_STORE_ERROR;

    /// #509 review L2: a rename onto a name the view hides is refused, so it never deletes a
    /// file `/home` cannot see; one onto a free name goes on.
    #[test]
    fn a_rename_never_replaces_a_hidden_file() {
        assert_eq!(hidden_target(Ok(())), Err(EEXIST));
        assert_eq!(hidden_target(Err(OBJECT_STATUS_NOT_FOUND)), Ok(()));
        assert_eq!(hidden_target(Err(OBJECT_STATUS_STORE_ERROR)), Err(EIO));
    }

    /// #688 review S4: a process killed while its `/home` request is in flight leaves its row
    /// with that request; the kill reclaimed the request's queue slot, so the row is free.
    /// Killing many more such processes than there are rows never leaves `/home` without one,
    /// and a live process's row, request or not, is never taken.
    #[test]
    fn rows_of_killed_processes_are_reused() {
        let mut ops = [None; PENDING_OPS];
        let mut dead = std::collections::BTreeSet::new();
        let row = |pid: u64, request_id: u64| PendingOp {
            pid,
            nr: 1,
            args: [3, 0x40_0000, 600, 0, 0, 0],
            request_id,
            op: OBJECT_OP_WRITE_AT,
            object_id: 0x004D_0001,
            offset: 0,
            tag: 512,
            progress: 512,
            start: Some(0),
        };
        for pid in 1..=(3 * PENDING_OPS as u64) {
            let index = free_op_row(&ops, |pid| !dead.contains(&pid))
                .unwrap_or_else(|| panic!("no /home row after {} kills", pid - 1));
            // Blocked on its in-flight request, then killed.
            ops[index] = Some(row(pid, 100 + pid));
            dead.insert(pid);
        }
        // A live process blocked in flight, and one waiting for a slot: neither row is taken.
        let mut ops = [None; PENDING_OPS];
        for (index, op) in ops.iter_mut().enumerate() {
            *op = Some(row(index as u64 + 1, (index % 2) as u64 * 7));
        }
        assert_eq!(free_op_row(&ops, |_| true), None);
        assert_eq!(free_op_row(&ops, |pid| pid != 5), Some(4));
    }

    /// One attempt of `pid`'s `/home` write `request` as [`write`] makes it, against the
    /// rows and the fd offset it reads now (the open description's, shared with a fork
    /// sibling): its base, and where its next chunk goes.
    fn attempt(
        ops: &mut [Option<PendingOp>],
        pid: u64,
        request: &LinuxSyscallRequest,
        fd_offset: u64,
    ) -> (u64, u64) {
        let row = syscall_row(ops, pid, request, |_| true).expect("a row");
        let start = write_start(ops, row, fd_offset).expect("its row");
        let done = ops[row].expect("its row").progress;
        (start, start + done)
    }

    fn chunk_staged(ops: &mut [Option<PendingOp>], pid: u64, done: u64) {
        let op = ops.iter_mut().flatten().find(|op| op.pid == pid);
        op.expect("its row").progress = done;
    }

    /// #690: a 1500-byte `/home` write at fd offset 100 stages its first chunk, then waits
    /// for a slot. A fork sibling sharing the fd moves the offset (to 0, then to 4000)
    /// meanwhile; each restart reads that offset, yet the chunks still go to 100, 612 and 1124,
    /// and the fd offset ends at 1600. Refused past the bound after two chunks, the short count
    /// leaves the fd offset at the base plus 1024. Run against a `write_start` that returns the
    /// offset given (the old behaviour), the chunks go to 100, 512 and 5024 and this fails.
    #[test]
    fn a_resumed_write_continues_from_its_own_base() {
        let request = LinuxSyscallRequest {
            nr: clean_slate_linux_abi::SYS_WRITE,
            args: [3, 0x40_0000, 1500, 0, 0, 0],
        };
        let mut ops = [None; PENDING_OPS];
        let mut staged = [0u64; 3];
        let (start, at) = attempt(&mut ops, 7, &request, 100);
        assert_eq!((start, at), (100, 100));
        staged[0] = at;
        chunk_staged(&mut ops, 7, 512);
        // The sibling's lseek while 7 waits; 7 is restarted and reads the shared offset.
        let (_, at) = attempt(&mut ops, 7, &request, 0);
        staged[1] = at;
        chunk_staged(&mut ops, 7, 1024);
        let (start, at) = attempt(&mut ops, 7, &request, 4000);
        staged[2] = at;
        assert_eq!(
            staged,
            [100, 612, 1124],
            "every chunk at the base plus the bytes done"
        );
        // `fs_io` sets the fd offset to the base plus the bytes written: all of them, or the
        // short count after the bound.
        assert_eq!(start + 1500, 1600);
        let written = after_bound(1024, EAGAIN).expect("a short count");
        assert_eq!(start + written as u64, 1124);

        // The syscall ends (its row goes): the next write starts at the offset then, as does
        // another syscall that finds the row an interrupted one left behind.
        ops = [None; PENDING_OPS];
        assert_eq!(attempt(&mut ops, 7, &request, 1600), (1600, 1600));
        let other = LinuxSyscallRequest {
            args: [3, 0x40_0000, 10, 0, 0, 0],
            ..request
        };
        assert_eq!(attempt(&mut ops, 7, &other, 50), (50, 50));
        // Another process's write in the same table keeps its own base.
        assert_eq!(attempt(&mut ops, 8, &request, 9), (9, 9));
        assert_eq!(attempt(&mut ops, 7, &other, 0), (50, 50));
    }
}
