//! Writable `/tmp` files backed by M6.3 persistent objects (#101).

use clean_slate_capability::{HolderId, Rights};
use clean_slate_linux_abi::LinuxErrno;
use clean_slate_service_fixtures::{
    OBJECT_MAX_PAYLOAD_BYTES, OBJECT_OP_READ, OBJECT_OP_WRITE, OBJECT_STATUS_PENDING,
};

use super::busy_wait::{wait_for_slot, OBJECT_SLOT_FREE_KEY};
use crate::capability::object::{
    authorize_holder_object_op, grant_object_capability, object_queue_poll, object_queue_submit,
    object_request_is_queued, SyscallQueueError,
};
use crate::sched::wait::WaitKey;
use crate::sync::global_cell::GlobalCell;
use crate::syscall::linux::block::{block_linux_syscall, LinuxTimeoutResult};
use crate::syscall::linux::table::LinuxSyscallContext;
use clean_slate_linux_abi::LinuxSyscallRequest;
use clean_slate_native_abi::object::OBJECT_REQUEST_SLOTS;

pub const LINUX_TMP_OBJECT_ID_BASE: u64 = 0x004C_0000;
pub const LINUX_TMP_MAX_FILES: usize = 4;
pub const LINUX_TMP_MAX_ENTRIES: usize = 8;

#[derive(Clone, Copy)]
pub(crate) struct TmpFileState {
    pub object_id: u64,
    pub len: usize,
    pub path_len: u16,
    pub path: [u8; 128],
}

/// #649: a process's `/tmp` request in flight: the file and op it is for, and its request id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TmpRequest {
    pid: u64,
    target: (u64, u64),
    request_id: u64,
}

/// #649: the `/tmp` requests in flight, each its process's own. A Linux process has one syscall
/// at a time, so one request; only its own restarted syscall polls or forgets it, so another
/// process on the same file can neither take its completion nor make it submit again while its
/// request still holds its one queue slot. An entry is recorded only for a queued request, and
/// one whose request the queue no longer holds (its process exited) is free, so the queue's
/// slots bound the entries.
pub(crate) struct TmpRequests([Option<TmpRequest>; OBJECT_REQUEST_SLOTS]);

impl TmpRequests {
    pub(crate) const fn new() -> Self {
        Self([None; OBJECT_REQUEST_SLOTS])
    }

    /// `pid`'s request in flight: the file and op it is for, and its id.
    pub(crate) fn of(&self, pid: u64) -> Option<((u64, u64), u64)> {
        self.0
            .iter()
            .flatten()
            .find(|request| request.pid == pid)
            .map(|request| (request.target, request.request_id))
    }

    /// Whether `pid` could record a request now: it has none, and an entry is free or holds a
    /// request `queued` says the queue no longer holds.
    pub(crate) fn has_room(&self, pid: u64, queued: impl Fn(u64) -> bool) -> bool {
        self.of(pid).is_none()
            && self
                .0
                .iter()
                .any(|entry| entry.is_none_or(|request| !queued(request.request_id)))
    }

    /// Records `pid`'s new request `request_id` for `target` (file, op), in an entry
    /// [`Self::has_room`] found.
    pub(crate) fn record(
        &mut self,
        pid: u64,
        target: (u64, u64),
        request_id: u64,
        queued: impl Fn(u64) -> bool,
    ) {
        if let Some(entry) = self
            .0
            .iter_mut()
            .find(|entry| entry.is_none_or(|request| !queued(request.request_id)))
        {
            *entry = Some(TmpRequest {
                pid,
                target,
                request_id,
            });
        }
    }

    /// Forgets `pid`'s request: its poll took the completion.
    pub(crate) fn forget(&mut self, pid: u64) {
        for entry in &mut self.0 {
            if entry.is_some_and(|request| request.pid == pid) {
                *entry = None;
            }
        }
    }
}

struct TmpStore {
    files: [Option<TmpFileState>; LINUX_TMP_MAX_FILES],
    scratch: [[u8; OBJECT_MAX_PAYLOAD_BYTES]; LINUX_TMP_MAX_FILES],
    requests: TmpRequests,
}

impl TmpStore {
    const fn new() -> Self {
        Self {
            files: [None; LINUX_TMP_MAX_FILES],
            scratch: [[0; OBJECT_MAX_PAYLOAD_BYTES]; LINUX_TMP_MAX_FILES],
            requests: TmpRequests::new(),
        }
    }
}

static TMP_STORE: GlobalCell<TmpStore> = GlobalCell::new(TmpStore::new());

fn store_mut() -> &'static mut TmpStore {
    unsafe { &mut *TMP_STORE.get() }
}

#[cfg(all(test, feature = "m9-rootfs"))]
pub(crate) fn reset_tmp_store_for_host_tests() {
    *store_mut() = TmpStore::new();
}

/// Objects a Linux process holds `READ | WRITE` on for its file projections: every `/tmp`
/// backing object, and the `/home` table object, which with `DIRECTORY` authorises every
/// `/home` file (#304, #312).
pub(crate) const LINUX_FILE_OBJECT_GRANTS: usize = LINUX_TMP_MAX_FILES + 1;

pub(crate) fn grant_linux_tmp_object_capabilities(pid: u64) -> Result<(), &'static str> {
    let holder = HolderId(pid);
    for index in 0..LINUX_TMP_MAX_FILES {
        let object_id = LINUX_TMP_OBJECT_ID_BASE + index as u64;
        if grant_object_capability(holder, object_id, Rights::READ.union(Rights::WRITE)).is_err() {
            return Err("linux tmp object grant failed");
        }
    }
    if grant_object_capability(
        holder,
        super::home_table::HOME_TABLE_OBJECT_ID,
        Rights::READ.union(Rights::WRITE).union(Rights::DIRECTORY),
    )
    .is_err()
    {
        return Err("linux home object grant failed");
    }
    Ok(())
}

/// Bootstrap a writable `/tmp` file before any Linux process runs (self-test / init).
pub(crate) fn bootstrap_tmp_file_bytes(path: &[u8], data: &[u8]) -> Result<(), LinuxErrno> {
    if data.len() > OBJECT_MAX_PAYLOAD_BYTES {
        return Err(clean_slate_linux_abi::EFBIG);
    }
    let object_id = tmp_file_create(path)?;
    let state = slot_for_object_mut(object_id).ok_or(clean_slate_linux_abi::ENOENT)?;
    state.len = data.len();
    if let Some(index) = slot_index_for_object(object_id) {
        store_mut().scratch[index][..data.len()].copy_from_slice(data);
    }
    Ok(())
}

pub(crate) fn tmp_file_create(path: &[u8]) -> Result<u64, LinuxErrno> {
    let store = store_mut();
    for index in 0..LINUX_TMP_MAX_FILES {
        if store.files[index].is_none() {
            let object_id = LINUX_TMP_OBJECT_ID_BASE + index as u64;
            let mut state = TmpFileState {
                object_id,
                len: 0,
                path_len: path.len() as u16,
                path: [0; 128],
            };
            if path.len() > state.path.len() {
                return Err(clean_slate_linux_abi::ENAMETOOLONG);
            }
            state.path[..path.len()].copy_from_slice(path);
            store.files[index] = Some(state);
            return Ok(object_id);
        }
    }
    Err(clean_slate_linux_abi::ENOSPC)
}

/// Allocated `/tmp` backing-object slots.
#[cfg(feature = "m9-userspace-self-test")]
pub(crate) fn tmp_file_live_count() -> usize {
    store_mut().files.iter().flatten().count()
}

pub(crate) fn tmp_file_lookup_by_path(path: &[u8]) -> Option<u64> {
    let store = store_mut();
    for state in store.files.iter().flatten() {
        if state.path_len as usize == path.len() && &state.path[..path.len()] == path {
            return Some(state.object_id);
        }
    }
    None
}

/// Mutating the `/tmp` namespace (create, truncate, mkdir, write-intent open) requires
/// `WRITE` on every `/tmp` backing object: the projection grant, not one file's right.
pub(crate) fn authorize_tmp_namespace_write(pid: u64) -> Result<(), LinuxErrno> {
    let holder = HolderId(pid);
    for index in 0..LINUX_TMP_MAX_FILES {
        let object_id = LINUX_TMP_OBJECT_ID_BASE + index as u64;
        authorize_holder_object_op(holder, object_id, OBJECT_OP_WRITE).map_err(queue_err)?;
    }
    Ok(())
}

/// Read bytes from the in-kernel tmp scratch (authoritative after a completed write).
/// The scratch mirrors object bytes, so reading it requires the object's `READ` right.
pub(crate) fn tmp_file_read_local(
    pid: u64,
    object_id: u64,
    offset: usize,
    out: &mut [u8],
) -> Result<usize, LinuxErrno> {
    authorize_holder_object_op(HolderId(pid), object_id, OBJECT_OP_READ).map_err(queue_err)?;
    let state = tmp_file_by_object_id(object_id).ok_or(clean_slate_linux_abi::ENOENT)?;
    if offset >= state.len {
        return Ok(0);
    }
    let index = slot_index_for_object(object_id).ok_or(clean_slate_linux_abi::EINVAL)?;
    let take = (state.len - offset).min(out.len());
    out[..take].copy_from_slice(&store_mut().scratch[index][offset..offset + take]);
    Ok(take)
}

pub(crate) fn tmp_file_by_object_id(object_id: u64) -> Option<TmpFileState> {
    let store = store_mut();
    for state in store.files.iter().flatten() {
        if state.object_id == object_id {
            return Some(*state);
        }
    }
    None
}

/// Whether `object_id` is one of the objects [`grant_linux_tmp_object_capabilities`]
/// grants: a `/tmp` backing object or the `/home` table (launch-time authority audit).
#[cfg(clean_slate_system_init)]
pub(crate) fn is_tmp_object(object_id: u64) -> bool {
    slot_index_for_object(object_id).is_some()
        || object_id == super::home_table::HOME_TABLE_OBJECT_ID
}

fn slot_index_for_object(object_id: u64) -> Option<usize> {
    (object_id >= LINUX_TMP_OBJECT_ID_BASE)
        .then_some((object_id - LINUX_TMP_OBJECT_ID_BASE) as usize)
        .filter(|i| *i < LINUX_TMP_MAX_FILES)
}

#[allow(clippy::manual_flatten)]
fn slot_for_object_mut(object_id: u64) -> Option<&'static mut TmpFileState> {
    let store = store_mut();
    for slot in store.files.iter_mut() {
        if let Some(state) = slot {
            if state.object_id == object_id {
                return Some(state);
            }
        }
    }
    None
}

pub(crate) fn tmp_file_truncate_local(object_id: u64) -> Result<(), LinuxErrno> {
    let state = slot_for_object_mut(object_id).ok_or(clean_slate_linux_abi::ENOENT)?;
    state.len = 0;
    if let Some(index) = slot_index_for_object(object_id) {
        store_mut().scratch[index].fill(0);
    }
    Ok(())
}

pub(crate) fn tmp_scratch_for(
    object_id: u64,
) -> Result<&'static [u8; OBJECT_MAX_PAYLOAD_BYTES], LinuxErrno> {
    let index = slot_index_for_object(object_id).ok_or(clean_slate_linux_abi::EINVAL)?;
    Ok(&store_mut().scratch[index])
}

pub(crate) fn object_wait_key(request_id: u64) -> crate::sched::wait::WaitKey {
    crate::capability::object::object_request_wait_key(request_id)
}

/// Result of a synchronous object queue operation (may require syscall restart).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ObjectIo {
    Done(usize),
    Restart(u64),
}

fn queue_err(e: SyscallQueueError) -> LinuxErrno {
    match e {
        // #688: never `ENOSPC`; a refused submit waits ([`Submit::Busy`]) before it fails.
        SyscallQueueError::QueueFull => clean_slate_linux_abi::EAGAIN,
        SyscallQueueError::UnauthorizedHolder => clean_slate_linux_abi::EACCES,
        SyscallQueueError::CompletionStatus(_) => clean_slate_linux_abi::EIO,
        _ => clean_slate_linux_abi::EINVAL,
    }
}

pub(crate) fn object_read_sync(
    request: &LinuxSyscallRequest,
    ctx: &mut LinuxSyscallContext<'_>,
    pid: u64,
    object_id: u64,
    out: &mut [u8],
) -> Result<ObjectIo, LinuxErrno> {
    let holder = HolderId(pid);
    let state = slot_for_object_mut(object_id).ok_or(clean_slate_linux_abi::ENOENT)?;
    let request_id = match own_request(pid, object_id, OBJECT_OP_READ, &[])? {
        Submit::Queued(request_id) => request_id,
        Submit::Busy(key) => return wait_for_slot(request, ctx, key).map(ObjectIo::Restart),
    };
    let key = object_wait_key(request_id);
    let mut payload = [0u8; OBJECT_MAX_PAYLOAD_BYTES];
    let polled = object_queue_poll(holder, request_id, &mut payload);
    if polled != Ok(OBJECT_STATUS_PENDING) {
        store_mut().requests.forget(pid);
    }
    match polled {
        Ok(status) if status == OBJECT_STATUS_PENDING => {
            block_linux_syscall(request, ctx, key, None, LinuxTimeoutResult::Zero)
                .map(ObjectIo::Restart)
        }
        Ok(len) => {
            let len = len as usize;
            state.len = len;
            if let Some(index) = slot_index_for_object(object_id) {
                store_mut().scratch[index][..len].copy_from_slice(&payload[..len]);
            }
            let take = len.min(out.len());
            out[..take].copy_from_slice(&payload[..take]);
            Ok(ObjectIo::Done(take))
        }
        Err(SyscallQueueError::CompletionStatus(_)) => Err(clean_slate_linux_abi::EIO),
        Err(e) => Err(queue_err(e)),
    }
}

pub(crate) fn object_write_sync(
    request: &LinuxSyscallRequest,
    ctx: &mut LinuxSyscallContext<'_>,
    pid: u64,
    object_id: u64,
    payload: &[u8],
) -> Result<ObjectIo, LinuxErrno> {
    if payload.len() > OBJECT_MAX_PAYLOAD_BYTES {
        return Err(clean_slate_linux_abi::EFBIG);
    }
    let holder = HolderId(pid);
    let state = slot_for_object_mut(object_id).ok_or(clean_slate_linux_abi::ENOENT)?;
    let request_id = match own_request(pid, object_id, OBJECT_OP_WRITE, payload)? {
        Submit::Queued(request_id) => request_id,
        Submit::Busy(key) => return wait_for_slot(request, ctx, key).map(ObjectIo::Restart),
    };
    let key = object_wait_key(request_id);
    let mut scratch = [0u8; OBJECT_MAX_PAYLOAD_BYTES];
    let polled = object_queue_poll(holder, request_id, &mut scratch);
    if polled != Ok(OBJECT_STATUS_PENDING) {
        store_mut().requests.forget(pid);
    }
    match polled {
        Ok(status) if status == OBJECT_STATUS_PENDING => {
            block_linux_syscall(request, ctx, key, None, LinuxTimeoutResult::Zero)
                .map(ObjectIo::Restart)
        }
        Ok(_) => {
            state.len = payload.len();
            if let Some(index) = slot_index_for_object(object_id) {
                store_mut().scratch[index][..payload.len()].copy_from_slice(payload);
            }
            crate::diagnostics::log::kernel_log_fmt(format_args!(
                "[STOR] write object={object_id} bytes={}\n",
                payload.len()
            ));
            Ok(ObjectIo::Done(payload.len()))
        }
        Err(SyscallQueueError::CompletionStatus(_)) => Err(clean_slate_linux_abi::EIO),
        Err(e) => Err(queue_err(e)),
    }
}

/// What [`own_request`] got: the process's request, or no slot for one now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Submit {
    Queued(u64),
    /// #688: refused for want of a slot, with nothing taken; the key is woken when one may
    /// be free ([`wait_for_slot`]).
    Busy(WaitKey),
}

/// #649: `pid`'s request on `object_id`: the one its syscall has in flight, or `op` with
/// `payload` submitted now and recorded as its own ([`TmpRequests`]). A request left for
/// another file or op (a syscall that never came back for it) is polled once and forgotten
/// first, and one the queue no longer holds is forgotten. #688: no slot for a new request is
/// [`Submit::Busy`], never `ENOSPC`.
pub(super) fn own_request(
    pid: u64,
    object_id: u64,
    op: u64,
    payload: &[u8],
) -> Result<Submit, LinuxErrno> {
    let requests = &mut store_mut().requests;
    if let Some((target, request_id)) = requests.of(pid) {
        if target == (object_id, op) && object_request_is_queued(request_id) {
            return Ok(Submit::Queued(request_id));
        }
        let polled = object_queue_poll(
            HolderId(pid),
            request_id,
            &mut [0u8; OBJECT_MAX_PAYLOAD_BYTES],
        );
        if polled == Ok(OBJECT_STATUS_PENDING) {
            // Still in flight, and holding the process's one slot: kept, and polled again by
            // the next call, as the slot it holds would refuse a new request anyway. Its
            // completion is what may let this one in.
            return Ok(Submit::Busy(object_wait_key(request_id)));
        }
        requests.forget(pid);
    }
    if !requests.has_room(pid, object_request_is_queued) {
        return Ok(Submit::Busy(OBJECT_SLOT_FREE_KEY));
    }
    match object_queue_submit(HolderId(pid), op, object_id, payload) {
        Ok(request_id) => {
            requests.record(pid, (object_id, op), request_id, object_request_is_queued);
            Ok(Submit::Queued(request_id))
        }
        Err(SyscallQueueError::QueueFull) => Ok(Submit::Busy(OBJECT_SLOT_FREE_KEY)),
        Err(error) => Err(queue_err(error)),
    }
}
