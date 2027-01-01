//! M6.3 persistent object/file capability surface (kernel side of SYSCALL_NR_CAP_OBJECT).

use clean_slate_capability::syscall_abi::{
    SYSCALL_EACCES, SYSCALL_EINVAL, SYSCALL_ENOSPC, SYSCALL_ENOSYS, SYSCALL_NR_CAP_OBJECT,
};

use clean_slate_capability::{
    AccessRecord, AuditEvent, AuditKind, CapabilityError, CapabilityHandle, CapabilityRecord,
    CapabilityState, CapabilityTable, HolderId, Provenance, ResourceClass, ResourceRef, Rights,
    AUDIT_FLAG_INSTALL,
};
use clean_slate_native_abi::apps;
use clean_slate_native_abi::directory;
use clean_slate_native_abi::handover::OBJECT_SUBOP_HAND_OVER;
use clean_slate_native_abi::object::{
    access_file_name, file_name_words, FileNameWords, FILE_ACCESS_PHASE_NAME,
    FILE_ACCESS_PHASE_REPEATS_LOST, OBJECT_SUBOP_REPORT_REPEATS_LOST,
};
use clean_slate_native_abi::object::{
    folder_op_writes, is_folder_op, FileAccess, FolderRecord, FOLDER_RECORD_BYTES,
    OBJECT_OP_CREATE_FILE, OBJECT_OP_CREATE_FOLDER, OBJECT_OP_LIST, OBJECT_OP_LOOKUP,
    OBJECT_OP_OPEN_FOLDER, OBJECT_OP_REMOVE, OBJECT_OP_RENAME,
};
use clean_slate_native_abi::picker::{OBJECT_SUBOP_PICK, PICK_MODE_OPEN, PICK_MODE_SAVE};
use clean_slate_native_abi::status::{STATUS_EAGAIN, STATUS_ETIMEDOUT};
use clean_slate_native_abi::storage_report::OBJECT_SUBOP_SERVICE_REPORT;
use clean_slate_native_abi::storage_session::{
    ServiceNextArgs, OBJECT_SERVICE_NEXT_TIMED_OUT, OBJECT_SUBOP_REPORT_BOOT_EPOCH,
    OBJECT_SUBOP_SESSION_END_DONE,
};
use clean_slate_native_abi::storage_v2::{
    V2Attestation, OBJECT_OP_V2_REQUEST, OBJECT_REQUEST_V2, OBJECT_SUBOP_SUBMIT_V2,
    V2_FRAME_PAYLOAD_BYTES, V2_HEADER_BYTES,
};
use clean_slate_native_abi::SharedBufferId;
use clean_slate_service_fixtures::{
    object_status_to_native, ObjectServiceRequest, ObjectSubmitAt, OBJECT_MAX_BUFFER_PAYLOAD_BYTES,
    OBJECT_MAX_PAYLOAD_BYTES, OBJECT_NO_DIRECTORY, OBJECT_OP_COMMIT, OBJECT_OP_DELETE,
    OBJECT_OP_READ, OBJECT_OP_READ_AT, OBJECT_OP_TRUNCATE, OBJECT_OP_WRITE, OBJECT_OP_WRITE_AT,
    OBJECT_POLL_NO_DEADLINE, OBJECT_REQUEST_SLOTS, OBJECT_REQUEST_STAGED,
    OBJECT_SERVICE_REQUEST_BYTES, OBJECT_SERVICE_ROLE_ID, OBJECT_STATUS_PENDING,
    OBJECT_STATUS_STORE_ERROR, OBJECT_SUBMIT_AT_BYTES, OBJECT_SUBOP_CLAIM_BOOTSTRAP_GRANT,
    OBJECT_SUBOP_POLL, OBJECT_SUBOP_RECORD_ACCESS, OBJECT_SUBOP_SERVICE_COMPLETE,
    OBJECT_SUBOP_SERVICE_NEXT, OBJECT_SUBOP_SUBMIT, OBJECT_SUBOP_SUBMIT_AT,
};

use crate::arch::x86_64::interrupt_context::SyscallContext;
use crate::diagnostics::log::kernel_log_fmt;
use crate::diagnostics::qemu::fatal_kernel_error;
use crate::mm::shared_buffer::object_io;
use crate::mm::user_access::{copy_from_user, copy_to_user};
use crate::mm::user_mapping::{validate_user_pointer_range, validate_user_writable_pointer_range};
use crate::sched::wait::{
    block_current_thread_with_resume, wake_all_registered, BlockedResume, Deadline, WaitKey,
};
use crate::sync::global_cell::GlobalCell;
use crate::time::{monotonic_ns, tsc_hz};

use super::{
    authorize_current, capability_space_mut, current_holder, grant_root, with_capability_space,
};

/// #537: the v2 storage service request transport.
#[path = "object_v2.rs"]
mod v2;

/// #709, #710: the boot epoch and the session ends the kernel keeps for the storage service.
#[path = "object_session.rs"]
pub(crate) mod session;

/// #550: what the running storage service tells the person, printed by the kernel.
#[path = "object_report.rs"]
mod report;

/// #826: who relied on changes that a crash of the storage service lost.
#[path = "object_lost.rs"]
mod lost;

#[cfg(test)]
#[path = "object_lost_tests.rs"]
mod lost_tests;

/// #826: the programs' own saves, with the storage service ending at each of their requests.
#[cfg(test)]
#[path = "object_lost_saves.rs"]
mod lost_saves;

/// #826: the storage service ends with requests in service.
#[cfg(test)]
#[path = "object_service_end.rs"]
mod service_end;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SlotState {
    Free,
    Pending,
    InService,
    Done,
}

#[derive(Clone, Copy, Debug)]
struct ObjectRequestSlot {
    state: SlotState,
    client: HolderId,
    request_id: u64,
    op: u64,
    object_id: u64,
    /// The authorizing capability's object epoch, passed to the storage service.
    epoch: u64,
    /// Offset of an offset op (`READ_AT`, `WRITE_AT`), or `TRUNCATE`'s new length.
    offset: u64,
    len: usize,
    payload: [u8; OBJECT_MAX_PAYLOAD_BYTES],
    status: u64,
    /// Submitted through `OBJECT_SUBOP_SUBMIT_AT`: a failure polls as a native status
    /// ([`object_status_to_native`]), never as a small number a read length could be.
    native_statuses: bool,
    /// The bytes move through the client's shared buffer (#312): `len` is the byte count,
    /// not a payload length, and a done `READ_AT` polls its count with nothing copied.
    staged: bool,
    /// The client's pinned shared buffer and the offset in it, until completion or reclaim
    /// releases the pin.
    buffer: Option<(SharedBufferId, u64)>,
    /// The client's app, attested at submit (#409).
    app: u64,
    /// The directory whose capability authorised the request, or [`OBJECT_NO_DIRECTORY`].
    directory: u64,
    /// An `OPEN_FOLDER` request's parent capability and the rights asked for (#509): the
    /// poll that finds it done gives the caller a handle on the folder.
    open: Option<OpenFolder>,
    /// Through a names-only capability (#509, [`names_only`]): never a ledger record.
    unledgered: bool,
    /// #446: the kernel's package loader asked it ([`apps_read_submit`]). No object syscall
    /// can poll it: only the loader, through [`apps_read_poll`].
    kernel_load: bool,
    /// #665: the audit service's request, in the slot kept for it ([`SlotClass::Audit`]).
    audit: bool,
    /// #446: the loader gave it up while the storage service had it; its completion frees it.
    abandoned: bool,
    /// A file picker's pick (#458): the poll that finds it served with a file mints the
    /// session's requester a capability on that file.
    pick: Option<PickTicket>,
    /// #459: an open-with lookup: the poll that finds it served with a file stages the
    /// hand-over for the requester.
    hand_over: Option<HandOverTicket>,
    /// #561: the storage service reported this request's install or removal; it may not
    /// report another.
    app_reported: bool,
    /// #623: the storage service reported lost repeats with this request; it may not again.
    lost_reported: bool,
    /// #710: the storage-service instance that took it, while it is in service.
    server: HolderId,
}

/// What an `OPEN_FOLDER` request mints from (#509): the caller's capability it came through
/// (raw handle and its resource id, checked again at the poll) and the rights it asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct OpenFolder {
    pub parent: u64,
    pub parent_resource: u64,
    pub requested: Rights,
}

/// A done `OPEN_FOLDER` request the storage service served: what to mint, and on which folder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct OpenedFolder {
    pub open: OpenFolder,
    pub folder: u64,
}

/// A file picker's pick request (#458, `OBJECT_SUBOP_PICK`): the session it belongs to, its
/// mode, and the picker's folder capability it came through (raw handle and that capability's
/// folder, both checked again when the grant is minted).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PickTicket {
    pub session: u64,
    pub mode: u64,
    pub parent: u64,
    pub parent_resource: u64,
}

/// An open-with lookup (#459, `OBJECT_SUBOP_HAND_OVER`): the row to receive the file, the
/// rights the person chose, and the requester's folder capability it came through (raw handle
/// and its folder, both checked again when the hand-over is staged and when it is minted).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HandOverTicket {
    pub target: clean_slate_service_lifecycle::ServiceId,
    pub rights: Rights,
    pub parent: u64,
    pub parent_resource: u64,
}

/// A done open-with lookup: its ticket and, when the storage service served it with a file's
/// record, that record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DoneHandOver {
    pub ticket: HandOverTicket,
    pub file: Option<FolderRecord>,
}

/// A done pick: its ticket and, when the storage service served it with a file's record, the
/// file's store id. `file` is `None` for a refused request or a folder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DonePick {
    pub ticket: PickTicket,
    pub file: Option<u64>,
}

/// What the kernel knows about an in-service request a file access record names (#409).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AccessFacts {
    pub client: HolderId,
    pub app: u64,
    pub directory: u64,
}

/// What the storage service's next request needs from the client's shared buffer: a staged
/// request's buffer, the offset in it, and the byte count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct StagedBytes {
    pub buffer: SharedBufferId,
    pub buffer_offset: u64,
    pub len: u64,
}

impl ObjectRequestSlot {
    const fn free() -> Self {
        Self {
            state: SlotState::Free,
            client: HolderId(0),
            request_id: 0,
            op: 0,
            object_id: 0,
            epoch: 0,
            offset: 0,
            len: 0,
            payload: [0; OBJECT_MAX_PAYLOAD_BYTES],
            status: 0,
            native_statuses: false,
            staged: false,
            buffer: None,
            app: 0,
            directory: OBJECT_NO_DIRECTORY,
            open: None,
            unledgered: false,
            kernel_load: false,
            audit: false,
            abandoned: false,
            pick: None,
            hand_over: None,
            app_reported: false,
            lost_reported: false,
            server: HolderId(0),
        }
    }
}

/// #649: the slots one client may hold at once, from its submit until its poll frees the slot.
/// No storage client has more than one request outstanding: native processes have one thread,
/// and the runtime, the desktop shell's listing, the picker, hand-over and the v2 client each
/// submit, then poll before the next submit; a Linux process blocks in its syscall. A client at
/// its cap is one that has not polled, and it can only stall itself.
const OBJECT_CLIENT_SLOTS: usize = 1;

/// #649, #665: the slots every ordinary client's requests may hold together. Of the other two,
/// one is kept for the kernel package loader ([`apps_read_submit`]) and one for the audit
/// service ([`ObjectRequestQueue::set_audit_service`]), whose requests count against neither
/// cap, so no number of clients can starve an app start or the audit log's persistence. The
/// owner's decision of 2026-12-07 on #665 took the audit service's slot from the clients,
/// which had three.
const OBJECT_CLIENT_SLOTS_TOTAL: usize = OBJECT_REQUEST_SLOTS - 2;

const _: () = assert!(OBJECT_CLIENT_SLOTS_TOTAL >= OBJECT_CLIENT_SLOTS);

/// #665: who a request is admitted for ([`ObjectRequestQueue::admit`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SlotClass {
    /// An ordinary client: one slot each, [`OBJECT_CLIENT_SLOTS_TOTAL`] in all.
    Client,
    /// The audit service: one slot, its own.
    Audit,
    /// The kernel's package loader: any free slot but the audit service's.
    Loader,
}

/// #665: why a submit was refused for want of a slot. Not audited and not printed in a
/// production build (as #649 refused, like a full queue); counted, and with the
/// `system-test-hooks` feature said at each power of two of its count, so a lane shows how
/// close it ran to the limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Busy {
    /// The client holds its one slot.
    Client,
    /// The clients hold all [`OBJECT_CLIENT_SLOTS_TOTAL`] of theirs.
    Clients,
    /// The free slots are the loader's or the audit service's.
    Reserved,
    /// No slot is free.
    Full,
    /// #710: the first v2 request of a session, with every session-end entry in use
    /// ([`session::SessionEnds`]).
    Sessions,
}

impl Busy {
    const ALL: [Self; 5] = [
        Self::Client,
        Self::Clients,
        Self::Reserved,
        Self::Full,
        Self::Sessions,
    ];

    #[cfg_attr(not(feature = "system-test-hooks"), allow(dead_code))]
    const fn name(self) -> &'static str {
        match self {
            Self::Client => "client",
            Self::Clients => "clients",
            Self::Reserved => "reserved",
            Self::Full => "full",
            Self::Sessions => "sessions",
        }
    }
}

pub(crate) struct ObjectRequestQueue {
    slots: [ObjectRequestSlot; OBJECT_REQUEST_SLOTS],
    next_request_id: u64,
    /// #665: the audit service's process, the one holder of `Grant::AuditStore`: the kernel
    /// names it when it makes that grant ([`set_audit_service_holder`]) and forgets it when
    /// that process exits. Nothing a client says can name it.
    audit_service: Option<HolderId>,
    /// #665: refusals for want of a slot, by [`Busy`] reason.
    busy: [u64; 5],
    /// #710: the v2 sessions whose end the storage service is told.
    sessions: session::SessionEnds,
    /// #826: the clients that rely on changes that are not durable, or lost some.
    lost: lost::LostChanges,
}

impl ObjectRequestQueue {
    pub const fn new() -> Self {
        Self {
            slots: [ObjectRequestSlot::free(); OBJECT_REQUEST_SLOTS],
            next_request_id: 1,
            audit_service: None,
            busy: [0; 5],
            sessions: session::SessionEnds::new(),
            lost: lost::LostChanges::new(),
        }
    }

    fn alloc_request_id(&mut self) -> u64 {
        let id = self.next_request_id;
        self.next_request_id = self.next_request_id.saturating_add(1);
        id
    }

    /// #665: `holder` is the audit service, the process the kernel granted the audit store
    /// to. The grant is exclusive (one manifest row; a second is a manifest error), so there is
    /// one at a time; should the kernel ever name another, it replaces the first, and the
    /// reservation stays one slot.
    pub fn set_audit_service(&mut self, holder: HolderId) {
        self.audit_service = Some(holder);
    }

    /// #665: `holder` is exiting: if it was the audit service, no process is now.
    pub fn forget_audit_service(&mut self, holder: HolderId) {
        if self.audit_service == Some(holder) {
            self.audit_service = None;
        }
    }

    /// #649, #665: a free slot for a new request of `client`, the kernel package loader's when
    /// `kernel_load`, and whether it is the audit service's. Each of the loader and the audit
    /// service keeps one slot while it holds none, so no one else's request may take the last
    /// free slot either of them needs:
    /// - an ordinary client: refused when it holds [`OBJECT_CLIENT_SLOTS`], when the clients
    ///   hold [`OBJECT_CLIENT_SLOTS_TOTAL`], or when the free slots are the ones kept;
    /// - the audit service: one slot at most, never the loader's kept one, and never a
    ///   client's: it always uses its own, so it never counts against the clients' total;
    /// - the loader: any free slot but the audit service's kept one.
    ///
    /// A refusal is `QueueFull` (`EAGAIN` at submit), takes nothing, and is counted by reason
    /// ([`Busy`]). The counts are read from the slots themselves, so whatever frees a slot (a
    /// poll, a reclaim at exit, a withdrawn load) gives its place back.
    fn admit(
        &mut self,
        client: HolderId,
        kernel_load: bool,
    ) -> Result<(usize, bool), SyscallQueueError> {
        let class = if kernel_load {
            SlotClass::Loader
        } else if self.audit_service == Some(client) {
            SlotClass::Audit
        } else {
            SlotClass::Client
        };
        match self.admitted(client, class) {
            Ok(index) => Ok((index, class == SlotClass::Audit)),
            Err(busy) => {
                self.count_busy(busy);
                Err(SyscallQueueError::QueueFull)
            }
        }
    }

    fn admitted(&self, client: HolderId, class: SlotClass) -> Result<usize, Busy> {
        let held = |of: &dyn Fn(&ObjectRequestSlot) -> bool| {
            self.slots
                .iter()
                .filter(|slot| slot.state != SlotState::Free && of(slot))
                .count()
        };
        let free = self
            .slots
            .iter()
            .filter(|slot| slot.state == SlotState::Free)
            .count();
        let index = self
            .slots
            .iter()
            .position(|slot| slot.state == SlotState::Free)
            .ok_or(Busy::Full)?;
        let loader_kept = usize::from(held(&|slot| slot.kernel_load) == 0);
        let audit_kept = usize::from(held(&|slot| slot.audit) == 0);
        let is_client = |slot: &ObjectRequestSlot| !slot.kernel_load && !slot.audit;
        let kept = match class {
            SlotClass::Loader => audit_kept,
            SlotClass::Audit => {
                if held(&|slot| slot.audit) >= OBJECT_CLIENT_SLOTS {
                    return Err(Busy::Client);
                }
                loader_kept
            }
            SlotClass::Client => {
                if held(&|slot| is_client(slot) && slot.client == client) >= OBJECT_CLIENT_SLOTS {
                    return Err(Busy::Client);
                }
                if held(&is_client) >= OBJECT_CLIENT_SLOTS_TOTAL {
                    return Err(Busy::Clients);
                }
                loader_kept + audit_kept
            }
        };
        if free <= kept {
            return Err(Busy::Reserved);
        }
        Ok(index)
    }

    fn count_busy(&mut self, busy: Busy) {
        let Some(at) = Busy::ALL.iter().position(|reason| *reason == busy) else {
            return;
        };
        self.busy[at] = self.busy[at].saturating_add(1);
        #[cfg(feature = "system-test-hooks")]
        // A test-hook diagnostic: it leaves the submit lines' fold as it is.
        if self.busy[at].is_power_of_two() {
            kernel_log_fmt(format_args!(
                "[CAP ] object busy reason={} n={}\n",
                busy.name(),
                self.busy[at]
            ));
        }
    }

    /// Whether a request of `client` is queued and not handed to the service yet.
    #[cfg(clean_slate_userspace_selftest = "slatefs-service")]
    pub(crate) fn has_pending(&self, client: HolderId) -> bool {
        let mut slots = self.slots.iter();
        slots.any(|slot| slot.state == SlotState::Pending && slot.client == client)
    }

    /// #665: the refusals for want of a slot so far, by reason.
    #[cfg(test)]
    fn busy_count(&self, busy: Busy) -> u64 {
        Busy::ALL
            .iter()
            .position(|reason| *reason == busy)
            .map_or(0, |at| self.busy[at])
    }

    pub fn submit(
        &mut self,
        client: HolderId,
        op: u64,
        object_id: u64,
        epoch: u64,
        payload: &[u8],
    ) -> Result<u64, SyscallQueueError> {
        self.submit_at(client, op, object_id, epoch, 0, payload)
    }

    /// [`submit`](Self::submit) with an offset. A `READ_AT` asks for `payload.len()` bytes;
    /// its payload's bytes are not read.
    pub fn submit_at(
        &mut self,
        client: HolderId,
        op: u64,
        object_id: u64,
        epoch: u64,
        offset: u64,
        payload: &[u8],
    ) -> Result<u64, SyscallQueueError> {
        self.submit_slot_at(client, op, object_id, epoch, offset, payload, false)
    }

    /// #446/#649: [`submit_at`](Self::submit_at) for the kernel's package loader, starting an
    /// app for `client`: the request is the loader's alone to poll, and counts against no cap.
    #[cfg(any(test, clean_slate_native_spawn))]
    pub fn submit_kernel_load_at(
        &mut self,
        client: HolderId,
        op: u64,
        object_id: u64,
        epoch: u64,
        offset: u64,
        payload: &[u8],
    ) -> Result<u64, SyscallQueueError> {
        self.submit_slot_at(client, op, object_id, epoch, offset, payload, true)
    }

    #[allow(clippy::too_many_arguments)]
    fn submit_slot_at(
        &mut self,
        client: HolderId,
        op: u64,
        object_id: u64,
        epoch: u64,
        offset: u64,
        payload: &[u8],
        kernel_load: bool,
    ) -> Result<u64, SyscallQueueError> {
        let (slot_index, audit) = self.admit(client, kernel_load)?;
        let request_id = self.alloc_request_id();
        let len = payload.len();
        let mut slot = ObjectRequestSlot::free();
        slot.state = SlotState::Pending;
        slot.client = client;
        slot.request_id = request_id;
        slot.op = op;
        slot.object_id = object_id;
        slot.epoch = epoch;
        slot.offset = offset;
        slot.len = len;
        slot.payload[..len].copy_from_slice(payload);
        slot.kernel_load = kernel_load;
        slot.audit = audit;
        self.slots[slot_index] = slot;
        wake_all_registered(OBJECT_SERVICE_WORK_KEY);
        Ok(request_id)
    }

    /// [`submit_at`](Self::submit_at) for `OBJECT_SUBOP_SUBMIT_AT`: a failure polls as a
    /// native status.
    pub fn submit_native_at(
        &mut self,
        client: HolderId,
        op: u64,
        object_id: u64,
        epoch: u64,
        offset: u64,
        payload: &[u8],
    ) -> Result<u64, SyscallQueueError> {
        let request_id = self.submit_at(client, op, object_id, epoch, offset, payload)?;
        if let Some(slot) = self
            .slots
            .iter_mut()
            .find(|slot| slot.request_id == request_id)
        {
            slot.native_statuses = true;
        }
        Ok(request_id)
    }

    /// A `SUBMIT_AT` request whose `len` bytes move through the client's shared buffer
    /// `buffer`, which the caller pinned; the queue holds the pin until the request completes
    /// or is reclaimed.
    #[allow(clippy::too_many_arguments)]
    pub fn submit_staged(
        &mut self,
        client: HolderId,
        op: u64,
        object_id: u64,
        epoch: u64,
        offset: u64,
        len: u64,
        buffer: SharedBufferId,
        buffer_offset: u64,
    ) -> Result<u64, SyscallQueueError> {
        let len = usize::try_from(len).map_err(|_| SyscallQueueError::PayloadTooLarge)?;
        let request_id = self.submit_native_at(client, op, object_id, epoch, offset, &[])?;
        if let Some(slot) = self
            .slots
            .iter_mut()
            .find(|slot| slot.request_id == request_id)
        {
            slot.staged = true;
            slot.len = len;
            slot.buffer = Some((buffer, buffer_offset));
        }
        Ok(request_id)
    }

    /// Records who asked for `request_id` (#409): the client's attested `app`, and the
    /// directory whose capability authorised it ([`OBJECT_NO_DIRECTORY`] for none). The
    /// storage service sees both in the request frame.
    pub fn set_origin(&mut self, request_id: u64, app: u64, directory: u64) {
        if let Some(slot) = self
            .slots
            .iter_mut()
            .find(|slot| slot.request_id == request_id)
        {
            slot.app = app;
            slot.directory = directory;
        }
    }

    /// Marks `request_id` as one the storage service may record nothing of (#509): a names-only
    /// capability's listing or lookup.
    pub fn set_unledgered(&mut self, request_id: u64) {
        if let Some(slot) = self
            .slots
            .iter_mut()
            .find(|slot| slot.request_id == request_id)
        {
            slot.unledgered = true;
        }
    }

    /// Marks `request_id` as an `OPEN_FOLDER` through `open`'s capability (#509).
    pub fn set_open(&mut self, request_id: u64, open: OpenFolder) {
        if let Some(slot) = self
            .slots
            .iter_mut()
            .find(|slot| slot.request_id == request_id)
        {
            slot.open = Some(open);
        }
    }

    /// `client`'s done `OPEN_FOLDER` request `request_id`, when the storage service served it
    /// and its record names the folder the request named (#509). The service confirms the
    /// folder is within the capability's directory by serving the request; the kernel mints
    /// only on the folder the caller named, and only on a store id.
    pub fn done_open(&self, client: HolderId, request_id: u64) -> Option<OpenedFolder> {
        let slot = self.slots.iter().find(|slot| {
            slot.request_id == request_id && slot.client == client && slot.state == SlotState::Done
        })?;
        let open = slot.open?;
        if slot.status != 0 || slot.len < FOLDER_RECORD_BYTES {
            return None;
        }
        let record = FolderRecord::decode(&slot.payload[..FOLDER_RECORD_BYTES])?;
        (record.is_folder() && record.id == slot.object_id && directory::is_tree_id(record.id))
            .then_some(OpenedFolder {
                open,
                folder: record.id,
            })
    }

    /// Marks `request_id` as a file picker's pick (#458).
    pub fn set_pick(&mut self, request_id: u64, ticket: PickTicket) {
        if let Some(slot) = self
            .slots
            .iter_mut()
            .find(|slot| slot.request_id == request_id)
        {
            slot.pick = Some(ticket);
        }
    }

    /// `client`'s done pick `request_id` (#458), read before the poll frees the slot. The file
    /// is the record's id when the storage service served the request (so the object is inside
    /// the folder of the capability it came through) and the record is a file's, with a store
    /// id, that a lookup found under the name or a create just made.
    pub fn done_pick(&self, client: HolderId, request_id: u64) -> Option<DonePick> {
        let slot = self.slots.iter().find(|slot| {
            slot.request_id == request_id && slot.client == client && slot.state == SlotState::Done
        })?;
        let ticket = slot.pick?;
        let file = (slot.status == 0 && slot.len >= FOLDER_RECORD_BYTES)
            .then(|| FolderRecord::decode(&slot.payload[..FOLDER_RECORD_BYTES]))
            .flatten()
            .filter(|record| !record.is_folder() && directory::is_tree_id(record.id))
            .map(|record| record.id);
        Some(DonePick { ticket, file })
    }

    /// Marks `request_id` as an open-with lookup (#459).
    pub fn set_hand_over(&mut self, request_id: u64, ticket: HandOverTicket) {
        if let Some(slot) = self
            .slots
            .iter_mut()
            .find(|slot| slot.request_id == request_id)
        {
            slot.hand_over = Some(ticket);
        }
    }

    /// `client`'s done open-with lookup `request_id` (#459), read before the poll frees the
    /// slot. The file is the record when the storage service served the request (so the
    /// object is inside the folder of the capability it came through) and the record is a
    /// file's, with a store id and a name.
    pub fn done_hand_over(&self, client: HolderId, request_id: u64) -> Option<DoneHandOver> {
        let slot = self.slots.iter().find(|slot| {
            slot.request_id == request_id && slot.client == client && slot.state == SlotState::Done
        })?;
        let ticket = slot.hand_over?;
        let file = (slot.status == 0 && slot.len >= FOLDER_RECORD_BYTES)
            .then(|| FolderRecord::decode(&slot.payload[..FOLDER_RECORD_BYTES]))
            .flatten()
            .filter(|record| {
                !record.is_folder() && directory::is_tree_id(record.id) && !record.name().is_empty()
            });
        Some(DoneHandOver { ticket, file })
    }

    /// Whether the storage service may record a `mode` access of `object` for the in-service
    /// request `request_id` (`OBJECT_SUBOP_RECORD_ACCESS`), and the facts the record carries.
    /// Only requests through a folder directory's capability are recorded (#509: home, its
    /// Documents and the folders in them are the user's; the service knows which folders those
    /// are). The object is a store id, in the mode the request's op has: a folder op's child or
    /// folder, or a byte op's own file.
    pub fn access_facts(
        &self,
        request_id: u64,
        object: u64,
        mode: FileAccess,
    ) -> Option<AccessFacts> {
        let slot = self
            .slots
            .iter()
            .find(|slot| slot.request_id == request_id && slot.state == SlotState::InService)?;
        // #537: a v2 request records nothing yet, not even where it is served, on a SlateFS disk
        // (#550). The privacy ledger's part is #552.
        if slot.directory == OBJECT_NO_DIRECTORY
            || slot.unledgered
            || slot.op == OBJECT_OP_V2_REQUEST
        {
            return None;
        }
        let facts = AccessFacts {
            client: slot.client,
            app: slot.app,
            directory: slot.directory,
        };
        (directory::is_folder_directory(slot.directory)
            && folder_access_fits(slot.op, slot.object_id, slot.directory, object, mode))
        .then_some(facts)
    }

    /// #625: the name records that go with a `mode` access the in-service request
    /// `request_id` makes, when the request itself gave or held the file's name and came
    /// through the Documents or apps folder's own capability
    /// ([`clean_slate_native_abi::object::access_file_name`]): the name from the payload the
    /// client submitted, never one the storage service supplies. `None` for anything else, a
    /// staged request (whose bytes are no name) included. Called once
    /// [`Self::access_facts`] has accepted the access.
    pub fn access_name_words(&self, request_id: u64, mode: FileAccess) -> Option<FileNameWords> {
        let slot = self
            .slots
            .iter()
            .find(|slot| slot.request_id == request_id && slot.state == SlotState::InService)?;
        if slot.staged || slot.unledgered {
            return None;
        }
        let payload = slot.payload.get(..slot.len)?;
        let name = access_file_name(slot.op, slot.directory, payload, mode)?;
        Some(file_name_words(name))
    }

    /// #623: whether the storage service may report lost repeats with the in-service request
    /// `request_id` and its access (`object`, `mode`): the access report's own check
    /// ([`Self::access_facts`]), once per request. The request is then marked reported, so one
    /// request in service cannot be replayed for many records.
    pub fn take_lost_report(&mut self, request_id: u64, object: u64, mode: FileAccess) -> bool {
        if self.access_facts(request_id, object, mode).is_none() {
            return false;
        }
        let slot = self
            .slots
            .iter_mut()
            .find(|slot| slot.request_id == request_id && slot.state == SlotState::InService);
        match slot {
            Some(slot) if !slot.lost_reported => {
                slot.lost_reported = true;
                true
            }
            _ => false,
        }
    }

    /// #561: whether the storage service may report that the in-service request
    /// `request_id` installed (a write of store file `object` holding `bytes`) or removed (a
    /// removal of store file `object`) an app, and the facts the records carry; the request is
    /// then marked reported, so it can be reported once. Only a request through the apps
    /// folder's capability qualifies. An install's request must be a write at offset 0 (a
    /// `WRITE`, or a `WRITE_AT`), and when its bytes came in the request itself (not through a
    /// shared buffer) they must be `bytes`, so a faulty service cannot report other bytes than
    /// the client wrote.
    pub fn take_app_record_facts(
        &mut self,
        request_id: u64,
        object: u64,
        removed: bool,
        bytes: &[u8; clean_slate_native_abi::apps::INSTALL_RECORD_BYTES],
    ) -> Option<AccessFacts> {
        let slot = self
            .slots
            .iter_mut()
            .find(|slot| slot.request_id == request_id && slot.state == SlotState::InService)?;
        let fits = if removed {
            slot.op == OBJECT_OP_REMOVE
        } else {
            let written = slot.staged
                || (slot.len == bytes.len() && slot.payload.get(..bytes.len()) == Some(&bytes[..]));
            matches!(slot.op, OBJECT_OP_WRITE | OBJECT_OP_WRITE_AT)
                && slot.object_id == object
                && slot.offset == 0
                && written
        };
        let fits = fits
            && !slot.app_reported
            && slot.directory == clean_slate_native_abi::apps::APPS_DIRECTORY_ID
            && !slot.unledgered
            && directory::is_tree_id(object);
        if !fits {
            return None;
        }
        slot.app_reported = true;
        Some(AccessFacts {
            client: slot.client,
            app: slot.app,
            directory: slot.directory,
        })
    }

    /// Polls `client`'s request `request_id`. A request of the kernel's package loader is not
    /// one any caller can poll here: it answers as an unknown id does (#446).
    pub fn poll(
        &mut self,
        client: HolderId,
        request_id: u64,
        out: &mut [u8],
    ) -> Result<u64, SyscallQueueError> {
        self.poll_slot(client, request_id, out, false)
    }

    /// [`Self::poll`] for the kernel's package loader: only its own requests.
    #[cfg(any(test, clean_slate_native_spawn))]
    pub fn poll_kernel_load(
        &mut self,
        client: HolderId,
        request_id: u64,
        out: &mut [u8],
    ) -> Result<u64, SyscallQueueError> {
        self.poll_slot(client, request_id, out, true)
    }

    /// Marks `request_id` as the kernel package loader's (#446).
    #[cfg(test)]
    pub fn set_kernel_load(&mut self, request_id: u64) {
        if let Some(slot) = self
            .slots
            .iter_mut()
            .find(|slot| slot.request_id == request_id)
        {
            slot.kernel_load = true;
        }
    }

    /// Withdraws the package loader's request `request_id` of `client`: freed now unless the
    /// storage service has it, and then freed when it completes (#446).
    #[cfg(any(test, clean_slate_native_spawn))]
    pub fn cancel_kernel_load(&mut self, client: HolderId, request_id: u64) {
        let Some(slot) = self.slots.iter_mut().find(|slot| {
            slot.request_id == request_id
                && slot.kernel_load
                && slot.client == client
                && slot.state != SlotState::Free
        }) else {
            return;
        };
        if slot.state == SlotState::InService {
            slot.abandoned = true;
        } else {
            release_slot(slot);
        }
    }

    fn poll_slot(
        &mut self,
        client: HolderId,
        request_id: u64,
        out: &mut [u8],
        kernel_load: bool,
    ) -> Result<u64, SyscallQueueError> {
        let index = self
            .slots
            .iter()
            .position(|slot| {
                slot.request_id == request_id
                    && slot.state != SlotState::Free
                    && slot.kernel_load == kernel_load
                    && !slot.abandoned
            })
            .ok_or(SyscallQueueError::InvalidRequest)?;
        let slot = &self.slots[index];
        if slot.client != client {
            return Err(SyscallQueueError::UnauthorizedHolder);
        }
        match slot.state {
            SlotState::Pending | SlotState::InService => Ok(OBJECT_STATUS_PENDING),
            SlotState::Done => {
                let status = slot.status;
                if status != 0 {
                    // Error completions still consume the client's poll; free so ENOSPC cannot stick.
                    let status = if slot.native_statuses {
                        object_status_to_native(status)
                    } else {
                        status
                    };
                    release_slot(&mut self.slots[index]);
                    return Err(SyscallQueueError::CompletionStatus(status));
                }
                let len = slot.len;
                if slot.staged {
                    // The bytes went to the client's buffer at completion.
                    release_slot(&mut self.slots[index]);
                    return Ok(len as u64);
                }
                if out.len() < len {
                    // #649: an undersized buffer is EINVAL, and the poll still consumes the
                    // completion: a client holds one slot, which a poll it cannot use must
                    // not keep.
                    release_slot(&mut self.slots[index]);
                    return Err(SyscallQueueError::BufferTooSmall);
                }
                out[..len].copy_from_slice(&slot.payload[..len]);
                release_slot(&mut self.slots[index]);
                Ok(len as u64)
            }
            SlotState::Free => Err(SyscallQueueError::InvalidRequest),
        }
    }

    #[cfg(test)]
    pub fn service_next(&mut self) -> Option<ObjectServiceRequest> {
        self.service_next_staged().map(|(request, _)| request)
    }

    /// [`service_next`](Self::service_next), with the client buffer a staged request's
    /// bytes move through: what the storage service is handed asking for requests only.
    #[cfg(test)]
    pub fn service_next_staged(&mut self) -> Option<(ObjectServiceRequest, Option<StagedBytes>)> {
        self.next_request(false, HolderId(0))
    }

    /// The oldest pending request, now in service with `server`. Ids only rise and a request
    /// that goes back to pending keeps its own, so the oldest has the smallest, whatever its
    /// slot: a free slot is taken again by whoever submits next. `takes_session_ends` (#710):
    /// the storage service asking takes session ends, so a v2 request's session is one whose
    /// end it is told ([`session::SessionEnds::served`]). #826: first, the changes of clients
    /// that lost some in a crash are refused.
    fn next_request(
        &mut self,
        takes_session_ends: bool,
        server: HolderId,
    ) -> Option<(ObjectServiceRequest, Option<StagedBytes>)> {
        self.refuse_after_loss();
        let index = self
            .slots
            .iter()
            .enumerate()
            .filter(|(_, slot)| slot.state == SlotState::Pending)
            .min_by_key(|(_, slot)| slot.request_id)?
            .0;
        self.slots[index].state = SlotState::InService;
        self.slots[index].server = server;
        let slot = &self.slots[index];
        #[cfg(feature = "system-test-hooks")]
        crate::service::system_test_hooks::on_storage_request(server.0, slot.client.0, slot.op);
        if takes_session_ends && slot.op == OBJECT_OP_V2_REQUEST {
            let attested = &slot.payload[V2_HEADER_BYTES..V2_FRAME_PAYLOAD_BYTES];
            if let Some(attestation) = V2Attestation::decode(attested) {
                self.sessions.served(slot.client, attestation.session);
            }
        }
        let slot = &self.slots[index];
        let mut request =
            ObjectServiceRequest::new(slot.request_id, slot.op, slot.object_id, slot.len as u64);
        request.epoch = slot.epoch;
        request.offset = slot.offset;
        request.app = slot.app;
        request.directory = slot.directory;
        let staged = slot.buffer.map(|(buffer, buffer_offset)| StagedBytes {
            buffer,
            buffer_offset,
            len: slot.len as u64,
        });
        if slot.op == OBJECT_OP_V2_REQUEST {
            // #537: the v2 header and the kernel's attestation; the input is staged.
            request.flags = OBJECT_REQUEST_V2;
            request.payload[..V2_FRAME_PAYLOAD_BYTES]
                .copy_from_slice(&slot.payload[..V2_FRAME_PAYLOAD_BYTES]);
        } else if slot.staged {
            request.flags = OBJECT_REQUEST_STAGED;
        } else {
            request.payload[..slot.len].copy_from_slice(&slot.payload[..slot.len]);
        }
        Some((request, staged))
    }

    /// #826: completes with `OBJECT_STATUS_STORE_ERROR` every pending change whose client lost
    /// changes in a crash and must be told ([`lost::LostChanges::refuses`]): its buffer's pin is
    /// released, its client wakes, and the storage service never sees it.
    fn refuse_after_loss(&mut self) {
        for slot in &mut self.slots {
            if slot.state != SlotState::Pending
                || slot.kernel_load
                || !self.lost.refuses(slot.client, slot.op)
            {
                continue;
            }
            slot.state = SlotState::Done;
            slot.status = OBJECT_STATUS_STORE_ERROR;
            slot.len = 0;
            if let Some((buffer, _)) = slot.buffer.take() {
                object_io::unpin(buffer);
            }
            wake_all_registered(object_request_wait_key(slot.request_id));
        }
    }

    /// #826: the status `slot`'s client gets for `status`, which the storage service gave, and
    /// what it then relies on ([`lost::LostChanges::answered`]).
    fn answer(&mut self, index: usize, status: u64) -> u64 {
        let slot = &self.slots[index];
        let status = completion_status(status);
        if slot.kernel_load || self.sessions.mode_of(slot.server) == Some(true) {
            return status;
        }
        #[cfg(feature = "system-test-hooks")]
        crate::service::system_test_hooks::on_storage_answer(
            slot.server.0,
            slot.client.0,
            slot.op,
            status,
            lost::change_of(slot.op) == Some(lost::Change::Commits),
        );
        self.lost
            .answered(slot.server, slot.client, slot.op, status)
    }

    /// #826: the process `holder` ended, whatever it held: if it was the storage service, the
    /// changes that were not durable are lost. How many clients relied on them.
    pub fn service_gone(&mut self, holder: HolderId) -> usize {
        self.lost.service_gone(holder)
    }

    /// Returns an in-service request to the queue: the service could not take its bytes.
    pub fn return_to_pending(&mut self, request_id: u64) {
        if let Some(slot) = self
            .slots
            .iter_mut()
            .find(|slot| slot.request_id == request_id && slot.state == SlotState::InService)
        {
            slot.state = SlotState::Pending;
        }
    }

    /// The client buffer an in-service staged request's completion copies into.
    pub fn in_service_staged(&self, request_id: u64) -> Option<(u64, StagedBytes)> {
        let slot = self
            .slots
            .iter()
            .find(|slot| slot.request_id == request_id && slot.state == SlotState::InService)?;
        let (buffer, buffer_offset) = slot.buffer?;
        Some((
            slot.op,
            StagedBytes {
                buffer,
                buffer_offset,
                len: slot.len as u64,
            },
        ))
    }

    /// Frees every queue slot owned by `holder` (any state), passing each pinned client
    /// buffer to `release`.
    #[cfg(test)]
    pub fn reclaim_for_holder(&mut self, holder: HolderId) -> usize {
        self.reclaim_for_holder_releasing(holder, |_| {})
    }

    /// #710: `holder` is exiting, so its v2 session ends ([`session::SessionEnds::holder_exit`])
    /// after the v2 request of it the storage service has in service, if any, which is
    /// reclaimed here with the rest; and whatever it held as a storage-service instance goes
    /// back ([`session::SessionEnds::holder_gone`]), whether or not it still holds the role.
    pub fn reclaim_for_holder_releasing(
        &mut self,
        holder: HolderId,
        mut release: impl FnMut(SharedBufferId),
    ) -> usize {
        let in_service = self
            .slots
            .iter()
            .find(|slot| {
                slot.state == SlotState::InService
                    && slot.client == holder
                    && slot.op == OBJECT_OP_V2_REQUEST
            })
            .map(|slot| (slot.request_id, slot.server));
        let ended = self.sessions.holder_exit(holder, in_service);
        if self.sessions.holder_gone(holder) || ended {
            wake_all_registered(OBJECT_SERVICE_WORK_KEY);
        }
        // #826: a change of it in service is still carried out, if that instance lives (its mode
        // is kept until it exits), and answered to nobody.
        let changing = self
            .slots
            .iter()
            .find(|slot| {
                slot.state == SlotState::InService
                    && slot.client == holder
                    && lost::change_of(slot.op).is_some()
                    && self.sessions.mode_of(slot.server) == Some(false)
            })
            .map(|slot| slot.server);
        self.lost.client_gone(holder, changing);
        let mut reclaimed = 0usize;
        for slot in &mut self.slots {
            if slot.state != SlotState::Free && slot.client == holder {
                if let Some((buffer, _)) = slot.buffer {
                    release(buffer);
                }
                release_slot(slot);
                reclaimed += 1;
            }
        }
        reclaimed
    }

    /// #826: the storage-service instance `server` ended with these requests in service. A
    /// change that [`runs_once`] may have been carried out, so the next instance never gets it:
    /// it is done with `OBJECT_STATUS_STORE_ERROR`, outcome not known, its buffer goes to
    /// `release` and its client wakes. Requests of any other kind are left as they are. Called
    /// after [`Self::service_gone`]: a client that lost changes in the crash is told by the error.
    pub fn fail_unfinished_changes(
        &mut self,
        server: HolderId,
        mut release: impl FnMut(SharedBufferId),
    ) -> usize {
        let mut failed = 0usize;
        for slot in &mut self.slots {
            if slot.state != SlotState::InService || slot.server != server || !runs_once(slot.op) {
                continue;
            }
            slot.state = SlotState::Done;
            slot.status = OBJECT_STATUS_STORE_ERROR;
            slot.len = 0;
            if let Some((buffer, _)) = slot.buffer.take() {
                release(buffer);
            }
            wake_all_registered(object_request_wait_key(slot.request_id));
            self.lost.told(slot.client);
            failed += 1;
        }
        failed
    }

    /// Returns in-flight work to the pending queue after the object service holder exits.
    pub fn requeue_in_service(&mut self) -> usize {
        let mut requeued = 0usize;
        for slot in &mut self.slots {
            if slot.state == SlotState::InService && slot.abandoned {
                // #446: given up by the package loader; nothing waits for it.
                release_slot(slot);
            } else if slot.state == SlotState::InService {
                slot.state = SlotState::Pending;
                requeued += 1;
            }
        }
        if requeued > 0 {
            wake_all_registered(OBJECT_SERVICE_WORK_KEY);
        }
        requeued
    }

    pub fn service_complete(
        &mut self,
        request_id: u64,
        status: u64,
        payload: &[u8],
    ) -> Result<(), SyscallQueueError> {
        let index = self
            .slots
            .iter()
            .position(|slot| slot.request_id == request_id && slot.state == SlotState::InService)
            .ok_or(SyscallQueueError::InvalidRequest)?;
        let len = payload.len();
        if len > OBJECT_MAX_PAYLOAD_BYTES {
            return Err(SyscallQueueError::PayloadTooLarge);
        }
        let slot = &mut self.slots[index];
        if slot.staged {
            return Err(SyscallQueueError::InvalidRequest);
        }
        if slot.abandoned {
            // #446: the package loader gave it up; nobody will poll it.
            release_slot(slot);
            return Ok(());
        }
        let status = self.answer(index, status);
        let slot = &mut self.slots[index];
        slot.state = SlotState::Done;
        slot.status = status;
        slot.len = len;
        slot.payload[..len].copy_from_slice(payload);
        wake_all_registered(object_request_wait_key(request_id));
        Ok(())
    }

    /// Completes a staged request: `moved` bytes went to or came from the client's buffer,
    /// which the request polls as its count. Returns the buffer whose pin the caller
    /// releases.
    pub fn service_complete_staged(
        &mut self,
        request_id: u64,
        status: u64,
        moved: u64,
    ) -> Result<Option<SharedBufferId>, SyscallQueueError> {
        let index = self
            .slots
            .iter()
            .position(|slot| slot.request_id == request_id && slot.state == SlotState::InService)
            .ok_or(SyscallQueueError::InvalidRequest)?;
        let slot = &self.slots[index];
        // #537: a v2 request completes only with a checked completion record.
        if !slot.staged || slot.op == OBJECT_OP_V2_REQUEST || moved > slot.len as u64 {
            return Err(SyscallQueueError::InvalidRequest);
        }
        let status = self.answer(index, status);
        let slot = &mut self.slots[index];
        slot.state = SlotState::Done;
        slot.status = status;
        slot.len = if status == 0 { moved as usize } else { 0 };
        let buffer = slot.buffer.take().map(|(buffer, _)| buffer);
        wake_all_registered(object_request_wait_key(request_id));
        Ok(buffer)
    }
}

/// #665 review S2: the status a completion is kept with. A native status (`is_status`: the
/// range the kernel's own submit-time refusals use, `EAGAIN` for a busy queue among them) is
/// never the storage service's to give: a completion that names one becomes
/// `OBJECT_STATUS_STORE_ERROR` (`EIO` for a native request), so no completion can read as
/// "busy, nothing happened", as a refusal before queueing, or (`OBJECT_STATUS_PENDING`, in the
/// same range) as still pending, for a request that was carried out. The store's statuses
/// (`OBJECT_STATUS_*` other than pending) are small numbers and pass unchanged.
fn completion_status(status: u64) -> u64 {
    if clean_slate_native_abi::status::is_status(status) {
        OBJECT_STATUS_STORE_ERROR
    } else {
        status
    }
}

/// #826: whether carrying `op` out a second time gives a wrong answer: a file already renamed
/// or removed is "not found", one already created is "name taken". A file picker's save is a
/// `CREATE_FILE` too. The other v1 changes give the same answer again, and a v2 request is
/// answered from its outcome record.
fn runs_once(op: u64) -> bool {
    matches!(
        op,
        OBJECT_OP_RENAME
            | OBJECT_OP_REMOVE
            | OBJECT_OP_DELETE
            | OBJECT_OP_CREATE_FILE
            | OBJECT_OP_CREATE_FOLDER
    )
}

/// Wait key the client of `request_id` blocks on until the object service completes
/// it (native `OBJECT_SUBOP_POLL` and the Linux `/tmp` projection).
///
/// Both object queue keys are woken with `wake_all_registered`: every consumer checks the
/// queue and registers its waiter within one syscall, with interrupts masked on the single
/// CPU, so a wake with no waiter has nothing to deliver. A recorded pending wake would never
/// be consumed once the client's poll finds the request done, and request ids are never
/// reused, so each completion would leak a slot of the bounded pending-wake table.
pub(crate) fn object_request_wait_key(request_id: u64) -> WaitKey {
    WaitKey(0x46_u64 << 56 | (request_id & 0x00FF_FFFF_FFFF_FFFF))
}

/// #688: woken whenever a queue slot returns to free ([`release_slot`]): a Linux `/home` or
/// `/tmp` syscall the queue refused for want of a slot waits on it, then submits again. Woken
/// with `wake_all_registered` like the keys above: the refusal and the block happen in one
/// syscall with interrupts masked on the single CPU, so no free can fall between them.
pub(crate) const OBJECT_SLOT_FREE_KEY: WaitKey = WaitKey(0x49_u64 << 56);

/// #688: frees `slot`, and wakes the syscalls waiting for one. Every slot of the queue
/// returns to free here and nowhere else (a source-scanning test holds this). The wake takes
/// the wait table, the scheduler and the process registry, never the lifecycle controller,
/// so the teardown that reclaims a process's slots may run it inside a controller method
/// (#521, #576).
fn release_slot(slot: &mut ObjectRequestSlot) {
    *slot = ObjectRequestSlot::free();
    wake_all_registered(OBJECT_SLOT_FREE_KEY);
}

/// The right an object op needs. Deleting, truncating or committing an object needs
/// `WRITE`, like changing its bytes.
/// A folder op (#509) needs `DIRECTORY` as well: `WRITE` to change the tree, `READ` to look.
fn required_rights(op: u64) -> Option<Rights> {
    match op {
        OBJECT_OP_READ | OBJECT_OP_READ_AT => Some(Rights::READ),
        OBJECT_OP_WRITE | OBJECT_OP_DELETE | OBJECT_OP_WRITE_AT | OBJECT_OP_TRUNCATE
        | OBJECT_OP_COMMIT => Some(Rights::WRITE),
        op if folder_op_writes(op) => Some(Rights::WRITE.union(Rights::DIRECTORY)),
        op if is_folder_op(op) => Some(Rights::READ.union(Rights::DIRECTORY)),
        _ => None,
    }
}

/// Whether `op` under a capability with `rights` is a names-only use (#509): a listing or a
/// lookup through a capability with `INSPECT | DIRECTORY` and no `READ`, which sees names and
/// lengths but reads no file. The ledger's own name lookups use one, and are not ledgered.
/// `None` when the capability may not do `op` that way.
fn names_only(op: u64, rights: Rights) -> Option<bool> {
    if !matches!(op, OBJECT_OP_LIST | OBJECT_OP_LOOKUP) || rights.contains(Rights::READ) {
        return Some(false);
    }
    rights
        .contains(Rights::INSPECT.union(Rights::DIRECTORY))
        .then_some(true)
}

/// Whether a record the storage service makes for a request through folder directory
/// `directory` fits it (#509): a store id, or the directory's own id when the request names
/// it, in the mode the op has; a byte op's record names its own object.
fn folder_access_fits(
    op: u64,
    request_object: u64,
    directory: u64,
    object: u64,
    mode: FileAccess,
) -> bool {
    let store_id = directory::is_tree_id(object);
    let own = object == directory && request_object == directory;
    match op {
        OBJECT_OP_CREATE_FOLDER | OBJECT_OP_CREATE_FILE => store_id && mode == FileAccess::Create,
        OBJECT_OP_REMOVE => store_id && mode == FileAccess::Delete,
        // A rename that replaces a file also deletes it.
        OBJECT_OP_RENAME => store_id && matches!(mode, FileAccess::Rename | FileAccess::Delete),
        OBJECT_OP_LIST | OBJECT_OP_LOOKUP | OBJECT_OP_OPEN_FOLDER => {
            (store_id || own) && mode == FileAccess::Read
        }
        _ => store_id && object == request_object,
    }
}

/// The rights of a folder handle minted from a parent capability with `parent` rights for a
/// caller asking for `requested` (empty: all the parent has) (#509): `READ`, `WRITE` and
/// `DELEGATE` only as the parent has them, and always `DIRECTORY`.
pub(crate) fn folder_handle_rights(parent: Rights, requested: Rights) -> Rights {
    let wanted = if requested == Rights::empty() {
        parent
    } else {
        requested
    };
    wanted
        .attenuate(parent)
        .attenuate(Rights::READ.union(Rights::WRITE).union(Rights::DELEGATE))
        .union(Rights::DIRECTORY)
}

/// Installs `holder`'s handle on store folder `opened.folder` (#509): a child of the capability
/// the `OPEN_FOLDER` request came through, which must still be `holder`'s, still carry `READ |
/// DIRECTORY` and still name the same folder directory. The holder's quota and the delegation
/// depth bound it like any child.
pub(crate) fn mint_folder_in<const N: usize>(
    table: &mut CapabilityTable<N>,
    holder: HolderId,
    opened: OpenedFolder,
) -> Result<CapabilityHandle, CapabilityError> {
    if !directory::is_tree_id(opened.folder) {
        return Err(CapabilityError::WrongResource);
    }
    let parent_handle = CapabilityHandle::decode(opened.open.parent)?;
    let parent = table.authorize_class(
        holder,
        parent_handle,
        ResourceClass::PersistentObject,
        Rights::READ.union(Rights::DIRECTORY),
    )?;
    if parent.resource.id != opened.open.parent_resource
        || !directory::is_folder_directory(parent.resource.id)
    {
        return Err(CapabilityError::WrongResource);
    }
    let provenance = Provenance::child_of(parent_handle, &parent.provenance)?;
    table.install(CapabilityRecord {
        state: CapabilityState::Live,
        holder,
        resource: ResourceRef::object(opened.folder),
        rights: folder_handle_rights(parent.rights, opened.open.requested),
        provenance,
        generation: 0,
    })
}

/// [`mint_folder_in`] on the kernel's table, audited as a delegation to the caller itself.
fn mint_folder(holder: HolderId, opened: OpenedFolder) -> u64 {
    let table = unsafe { capability_space_mut() };
    let result = mint_folder_in(table, holder, opened);
    let rights = with_capability_space(|table| {
        result
            .as_ref()
            .ok()
            .and_then(|handle| table.record(*handle).ok())
            .map_or(Rights::empty(), |record| record.rights)
    });
    super::audit::record(
        AuditEvent::new(
            AuditKind::Delegate,
            holder,
            ResourceRef::object(opened.folder),
            rights,
        )
        .with_subject(holder)
        .with_handle(*result.as_ref().unwrap_or(&CapabilityHandle::INVALID))
        .with_result(result.map(|_| ())),
    );
    match result {
        Ok(handle) => {
            log_grant(holder, opened.folder, rights);
            handle.encode()
        }
        Err(error) => error.syscall_status(),
    }
}

/// The rights a pick in `mode` hands the requester (#458): `READ` to open, `READ | WRITE` to
/// save. Never `DIRECTORY` (it could list), `DELEGATE` (it could pass the file on) or
/// `INSPECT`.
pub(crate) const fn pick_rights(mode: u64) -> Option<Rights> {
    match mode {
        PICK_MODE_OPEN => Some(Rights::READ),
        PICK_MODE_SAVE => Some(Rights::READ.union(Rights::WRITE)),
        _ => None,
    }
}

/// Installs `requester`'s capability on the picked file `file` (#458): a child of the
/// picker's folder capability `ticket.parent`, which must still be `picker`'s, still carry
/// `READ | DIRECTORY` and still name the folder directory the pick went through. Its rights
/// are [`pick_rights`] for the ticket's mode, attenuated to the parent's: a parent that lacks
/// one of them mints nothing (`MissingRight`), so a picker never hands out more than it holds.
/// The requester's quota and the delegation depth bound it like any child, and revoking the
/// parent (the picker exiting) revokes it.
pub(crate) fn mint_picked_in<const N: usize>(
    table: &mut CapabilityTable<N>,
    picker: HolderId,
    requester: HolderId,
    ticket: PickTicket,
    file: u64,
) -> Result<CapabilityHandle, CapabilityError> {
    mint_file_child_in(
        table,
        FileChild {
            giver: picker,
            receiver: requester,
            parent: ticket.parent,
            parent_resource: ticket.parent_resource,
            file,
            wanted: pick_rights(ticket.mode),
        },
    )
}

/// One file handed from `giver`'s folder capability to `receiver` (#458, #459).
struct FileChild {
    giver: HolderId,
    receiver: HolderId,
    /// The giver's folder capability (raw handle) and the folder it must name.
    parent: u64,
    parent_resource: u64,
    file: u64,
    /// The rights to give; `None` refuses with `InvalidRights`.
    wanted: Option<Rights>,
}

/// Installs `child.receiver`'s capability on the file `child.file`: a child of the giver's
/// folder capability `child.parent`, which must still be the giver's, still carry `READ |
/// DIRECTORY` and still name the folder `child.parent_resource`. The rights are exactly
/// `child.wanted`, which the parent must hold: a parent that lacks one mints nothing
/// (`MissingRight`), so a giver never hands out more than it holds. The receiver's quota and
/// the delegation depth bound it like any child, and revoking the parent revokes it.
fn mint_file_child_in<const N: usize>(
    table: &mut CapabilityTable<N>,
    child: FileChild,
) -> Result<CapabilityHandle, CapabilityError> {
    if !directory::is_tree_id(child.file) || child.file == child.parent_resource {
        return Err(CapabilityError::WrongResource);
    }
    if child.receiver == child.giver || child.receiver == HolderId::KERNEL {
        return Err(CapabilityError::UnauthorizedHolder);
    }
    let wanted = child.wanted.ok_or(CapabilityError::InvalidRights)?;
    let parent_handle = CapabilityHandle::decode(child.parent)?;
    let parent = table.authorize_class(
        child.giver,
        parent_handle,
        ResourceClass::PersistentObject,
        Rights::READ.union(Rights::DIRECTORY),
    )?;
    if parent.resource.id != child.parent_resource
        || !directory::is_folder_directory(parent.resource.id)
    {
        return Err(CapabilityError::WrongResource);
    }
    let rights = wanted.attenuate(parent.rights);
    if rights != wanted {
        return Err(CapabilityError::MissingRight);
    }
    let provenance = Provenance::child_of(parent_handle, &parent.provenance)?;
    table.install(CapabilityRecord {
        state: CapabilityState::Live,
        holder: child.receiver,
        resource: ResourceRef::object(child.file),
        rights,
        provenance,
        generation: 0,
    })
}

/// Installs `receiver`'s capability on the file `staged` names (#459): a child of the
/// requester's folder capability the hand-over was staged through, with exactly the staged
/// rights (`READ` or `READ | WRITE`), which that capability must still hold, and never
/// `DIRECTORY`, `DELEGATE` or `INSPECT`. The receiver may not be the requester.
pub(crate) fn mint_handed_over_in<const N: usize>(
    table: &mut CapabilityTable<N>,
    staged: &crate::service::handover::Staged,
    receiver: HolderId,
) -> Result<CapabilityHandle, CapabilityError> {
    use crate::service::handover::is_hand_over_rights;
    mint_file_child_in(
        table,
        FileChild {
            giver: staged.requester,
            receiver,
            parent: staged.parent,
            parent_resource: staged.parent_resource,
            file: staged.file,
            wanted: is_hand_over_rights(staged.rights).then_some(staged.rights),
        },
    )
}

/// The receiver's privacy-ledger record of a hand-over (#459): a read of the file, charged to
/// the receiving instance and its app, under the requester's folder.
pub(crate) fn record_hand_over_access(
    receiver: HolderId,
    staged: &crate::service::handover::Staged,
) {
    let facts = AccessFacts {
        client: receiver,
        app: crate::service::net_app::app_of_live(receiver.0),
        directory: staged.parent_resource,
    };
    super::audit::record(file_access_event(facts, staged.file, FileAccess::Read, 1));
    log_grant(receiver, staged.file, staged.rights);
}

/// The folder directory a file handle's requests go through (#458): a capability on a store
/// id without `DIRECTORY` is a file a picker handed out, a child of the picker's folder
/// capability, and its requests carry that parent's folder, so the storage service checks the
/// file is still inside it and the privacy ledger records each access under it. `None` for a
/// capability that is not such a handle: it has no live parent on a folder directory.
pub(crate) fn file_handle_directory<const N: usize>(
    table: &CapabilityTable<N>,
    record: &CapabilityRecord,
) -> Option<u64> {
    if record.rights.contains(Rights::DIRECTORY) || !directory::is_tree_id(record.resource.id) {
        return None;
    }
    let parent = table.record(record.provenance.parent?).ok()?;
    (parent.state == CapabilityState::Live
        && record.resource.id != parent.resource.id
        && parent.resource.class == ResourceClass::PersistentObject
        && parent.rights.contains(Rights::DIRECTORY)
        && directory::is_folder_directory(parent.resource.id))
    .then_some(parent.resource.id)
}

/// The mint of a done pick (#458), on the kernel's table, for the picker `picker` polling
/// request `request_id`: ends the session, checks its requester is still the instance that
/// asked and its compositor the instance that began it (#632), mints, and records a `Delegate`
/// audit record (the picker hands the file to the requester) and, on success, the requester's
/// privacy-ledger file access. Returns the handle in the requester's table, or the refusal's
/// status.
fn mint_pick(picker: HolderId, request_id: u64, ticket: PickTicket, file: u64) -> u64 {
    use crate::service::file_picker;
    let Some(session) = file_picker::sessions().take(ticket.session, request_id) else {
        // The session ended (cancel, the app left, a new pick) or never held this request.
        super::audit::record(
            AuditEvent::new(
                AuditKind::Delegate,
                picker,
                ResourceRef::object(file),
                Rights::empty(),
            )
            .with_subject(picker)
            .with_result(Err(CapabilityError::UnauthorizedHolder)),
        );
        record_unminted_create(picker, ticket, file);
        return SYSCALL_EACCES;
    };
    // The poller is the session's picker instance, and the requester the instance that asked:
    // a pid reused by a later process is neither. The compositor instance that began the
    // session is still live (#632): a session does not outlive it.
    let picker_live = session.picker == picker
        && file_picker::caller_generation(picker) == Some(session.picker_generation);
    let result = if picker_live
        && file_picker::requester_live(&session)
        && file_picker::server_live(&session)
    {
        mint_picked_in(
            unsafe { capability_space_mut() },
            picker,
            session.requester,
            ticket,
            file,
        )
    } else {
        Err(CapabilityError::UnauthorizedHolder)
    };
    let (rights, depth) = with_capability_space(|table| {
        result
            .as_ref()
            .ok()
            .and_then(|handle| table.record(*handle).ok())
            .map_or((Rights::empty(), 0), |record| {
                (record.rights, record.provenance.depth)
            })
    });
    super::audit::record(
        AuditEvent::new(
            AuditKind::Delegate,
            picker,
            ResourceRef::object(file),
            rights,
        )
        .with_subject(session.requester)
        .with_handle(*result.as_ref().unwrap_or(&CapabilityHandle::INVALID))
        .with_depth(depth)
        .with_result(result.map(|_| ())),
    );
    match result {
        Ok(handle) => {
            let facts = AccessFacts {
                client: session.requester,
                app: crate::service::net_app::app_of_instance(
                    session.requester.0,
                    session.requester_generation,
                ),
                directory: ticket.parent_resource,
            };
            let mode = if ticket.mode == PICK_MODE_SAVE {
                FileAccess::Create
            } else {
                FileAccess::Read
            };
            super::audit::record(file_access_event(facts, file, mode, 1));
            log_grant(session.requester, file, rights);
            handle.encode()
        }
        Err(error) => {
            record_unminted_create(picker, ticket, file);
            error.syscall_status()
        }
    }
}

/// A save pick's `CREATE_FILE` the storage service served but no grant followed (#458): the
/// new, empty file stays in the folder, and the ledger records its creation as the picker's,
/// since the picker's request made it. A served lookup changed nothing, so it records nothing.
pub(crate) fn record_unminted_create(picker: HolderId, ticket: PickTicket, file: u64) {
    if ticket.mode != PICK_MODE_SAVE {
        return;
    }
    let facts = AccessFacts {
        client: picker,
        app: crate::service::net_app::app_of_live(picker.0),
        directory: ticket.parent_resource,
    };
    super::audit::record(file_access_event(facts, file, FileAccess::Create, 1));
}

/// Ops a native client may submit through `OBJECT_SUBOP_SUBMIT`: the whole-object ops. The
/// offset ops and the commit go through `OBJECT_SUBOP_SUBMIT_AT` (#312), whose descriptor
/// carries the offset that `SUBMIT` has no register for; [`ObjectSubmitAt::decode`] decides
/// which ops it takes.
fn native_submit_op(op: u64) -> bool {
    matches!(op, OBJECT_OP_READ | OBJECT_OP_WRITE | OBJECT_OP_DELETE)
}

/// Wait key the storage service blocks on in `OBJECT_SUBOP_SERVICE_NEXT` while no
/// request is `Pending`; woken by every submit and by a service-exit requeue.
const OBJECT_SERVICE_WORK_KEY: WaitKey = WaitKey(0x47_u64 << 56);

/// Kernel-internal authority check for a holder acting on an object without a raw
/// handle (Linux `/tmp` projection). Denials are logged like native submit denials.
#[cfg(clean_slate_linux_rootfs)]
pub(crate) fn authorize_holder_object_op(
    holder: HolderId,
    object_id: u64,
    op: u64,
) -> Result<(), SyscallQueueError> {
    let required = required_rights(op).ok_or(SyscallQueueError::InvalidRequest)?;
    if super::holder_has_resource_rights(holder, ResourceRef::object(object_id), required) {
        Ok(())
    } else {
        log_deny(holder, object_id, op, CapabilityError::UnauthorizedHolder);
        #[cfg(feature = "m9-userspace-self-test")]
        crate::selftest::m9_userspace::observe_object_denial(op != OBJECT_OP_READ);
        Err(SyscallQueueError::UnauthorizedHolder)
    }
}

#[cfg(clean_slate_linux_rootfs)]
pub(crate) fn object_queue_submit(
    client: HolderId,
    op: u64,
    object_id: u64,
    payload: &[u8],
) -> Result<u64, SyscallQueueError> {
    authorize_holder_object_op(client, object_id, op)?;
    // Holder grants to `/tmp` objects name the object id only, not an epoch.
    let request_id = queue_mut().submit(
        client,
        op,
        object_id,
        clean_slate_service_fixtures::OBJECT_EPOCH_UNBOUND,
        payload,
    )?;
    set_request_origin(request_id, client, OBJECT_NO_DIRECTORY);
    Ok(request_id)
}

/// Kernel-internal check of a holder's directory capability: `op` on `directory` itself, or
/// with `Rights::DIRECTORY` on what it reaches: a table directory's entry objects (#312,
/// `directory::covers`), a folder directory's store ids (#509, which the storage service
/// checks are within it), and a folder op only under a folder directory. The same rule as a
/// native holder's `SUBMIT_AT` through a directory capability ([`object_epoch`],
/// [`folder_op_target`]).
#[cfg(clean_slate_linux_rootfs)]
pub(crate) fn authorize_holder_directory_op(
    holder: HolderId,
    directory: u64,
    op: u64,
    object_id: u64,
    offset: u64,
) -> Result<(), SyscallQueueError> {
    let mut required = required_rights(op).ok_or(SyscallQueueError::InvalidRequest)?;
    let resource = ResourceRef::object(directory);
    if folder_op_target(resource, op, offset).is_err() {
        return Err(SyscallQueueError::UnauthorizedHolder);
    }
    if object_id != directory {
        if object_epoch(resource, Rights::DIRECTORY, object_id).is_err() {
            return Err(SyscallQueueError::UnauthorizedHolder);
        }
        required = required.union(Rights::DIRECTORY);
    }
    if super::holder_has_resource_rights(holder, ResourceRef::object(directory), required) {
        Ok(())
    } else {
        log_deny(holder, object_id, op, CapabilityError::UnauthorizedHolder);
        Err(SyscallQueueError::UnauthorizedHolder)
    }
}

/// Submits `op` on `object_id` for `holder`, authorised by the holder's directory capability
/// on `authority_id` ([`authorize_holder_directory_op`]): the Linux `/home` projection's one
/// directory capability covers every file object in it (#304), since the per-holder
/// capability quota cannot hold one capability per file.
#[cfg(clean_slate_linux_rootfs)]
pub(crate) fn object_queue_submit_under(
    client: HolderId,
    authority_id: u64,
    op: u64,
    object_id: u64,
    offset: u64,
    payload: &[u8],
) -> Result<u64, SyscallQueueError> {
    authorize_holder_directory_op(client, authority_id, op, object_id, offset)?;
    let request_id = queue_mut().submit_at(
        client,
        op,
        object_id,
        clean_slate_service_fixtures::OBJECT_EPOCH_UNBOUND,
        offset,
        payload,
    )?;
    // #409: the Linux `/home` table is the home directory's, so its files are recorded too.
    set_request_origin(request_id, client, authority_id);
    Ok(request_id)
}

/// #446: submits a read-only request in the apps folder for the kernel's package loader
/// (`service::package_launch`) starting an installed app for `client`, the caller of syscall
/// 30: a `LOOKUP` of a name or a `LIST` in the folder itself (`object_id` is ignored), or a
/// `READ_AT` of a store file (`object_id`, a store id; `payload.len()` bytes at `offset`). No
/// capability of the client authorises it, and the client never holds the installer grant:
/// the kernel reads the folder itself. The request names the apps folder as its directory, so
/// the storage service serves a store id only inside it, and it is unledgered: starting an app
/// is not the caller's file access. No op that writes can be named. The slot is the client's,
/// so the client's teardown reclaims it.
#[cfg(clean_slate_native_spawn)]
pub(crate) fn apps_read_submit(
    client: HolderId,
    op: u64,
    object_id: u64,
    offset: u64,
    payload: &[u8],
) -> Result<u64, SyscallQueueError> {
    use clean_slate_native_abi::apps::APPS_DIRECTORY_ID;
    let object_id = match op {
        OBJECT_OP_LOOKUP | OBJECT_OP_LIST => APPS_DIRECTORY_ID,
        OBJECT_OP_READ_AT if directory::is_tree_id(object_id) => object_id,
        _ => return Err(SyscallQueueError::InvalidRequest),
    };
    if payload.len() > OBJECT_MAX_PAYLOAD_BYTES {
        return Err(SyscallQueueError::PayloadTooLarge);
    }
    // The slot is the client's for teardown, but no object syscall of the client's reaches
    // it: `OBJECT_SUBOP_POLL` answers its id as an unknown one. It takes the slot no client's
    // request may (#649).
    let request_id = queue_mut().submit_kernel_load_at(
        client,
        op,
        object_id,
        clean_slate_service_fixtures::OBJECT_EPOCH_UNBOUND,
        offset,
        payload,
    )?;
    set_request_origin(request_id, client, APPS_DIRECTORY_ID);
    queue_mut().set_unledgered(request_id);
    Ok(request_id)
}

/// #446: polls a request [`apps_read_submit`] queued for `client`; nothing else.
#[cfg(clean_slate_native_spawn)]
pub(crate) fn apps_read_poll(
    client: HolderId,
    request_id: u64,
    out: &mut [u8],
) -> Result<u64, SyscallQueueError> {
    queue_mut().poll_kernel_load(client, request_id, out)
}

/// #446: withdraws a request [`apps_read_submit`] queued for `client`, when its load ends
/// before it is polled.
#[cfg(clean_slate_native_spawn)]
pub(crate) fn cancel_kernel_load(client: HolderId, request_id: u64) {
    queue_mut().cancel_kernel_load(client, request_id);
}

/// #446: whether a live process holds the storage service's role, so a request queued now
/// will be served.
#[cfg(clean_slate_native_spawn)]
pub(crate) fn object_service_available() -> bool {
    let role = ResourceRef::object(OBJECT_SERVICE_ROLE_ID);
    with_capability_space(|table| {
        (0..table.capacity()).any(|slot| {
            let record = table.record_at(slot);
            record.state == CapabilityState::Live
                && record.resource == role
                && record.rights.contains(Rights::INSPECT)
        })
    })
}

/// Object request slots not yet released by their client.
#[cfg(feature = "m9-userspace-self-test")]
pub(crate) fn object_queue_occupied_slots() -> usize {
    queue_mut()
        .slots
        .iter()
        .filter(|slot| slot.state != SlotState::Free)
        .count()
}

#[cfg(clean_slate_userspace_selftest = "m6-object")]
pub(crate) fn object_request_is_pending(request_id: u64) -> bool {
    queue_mut()
        .slots
        .iter()
        .any(|slot| slot.request_id == request_id && slot.state == SlotState::Pending)
}

/// #688, self-tests only: queues a read of no object for `holder`, a holder id
/// no process has, straight into the queue with no capability check, so that its slot stays
/// held (no one polls it) until [`reclaim_object_requests_for_holder`] frees it. The self-test
/// holds the clients' slots this way while a Linux program uses `/tmp` and `/home`. The clock
/// lane (#550) queues the storage service's work this way.
#[cfg(any(feature = "m9-userspace-self-test", feature = "m10-clock-self-test"))]
pub(crate) fn hold_client_slot_for_self_test(holder: HolderId) -> Result<u64, SyscallQueueError> {
    queue_mut().submit(holder, OBJECT_OP_READ, 0, 0, &[])
}

/// #649: whether the queue holds `request_id`, in any state: the Linux `/tmp` projection's
/// record of a process's request is stale once its process exited and the queue reclaimed it.
#[cfg(clean_slate_linux_rootfs)]
pub(crate) fn object_request_is_queued(request_id: u64) -> bool {
    queue_mut()
        .slots
        .iter()
        .any(|slot| slot.request_id == request_id && slot.state != SlotState::Free)
}

#[cfg(clean_slate_linux_rootfs)]
pub(crate) fn object_queue_poll(
    client: HolderId,
    request_id: u64,
    out: &mut [u8],
) -> Result<u64, SyscallQueueError> {
    queue_mut().poll(client, request_id, out)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyscallQueueError {
    QueueFull,
    InvalidRequest,
    UnauthorizedHolder,
    BufferTooSmall,
    PayloadTooLarge,
    CompletionStatus(u64),
}

impl SyscallQueueError {
    fn syscall_status(self) -> u64 {
        match self {
            // #665: a submit the queue has no slot for is `EAGAIN`, which no completion ever
            // is (`object_status_to_native` never gives it, `SUBMIT`'s raw object statuses
            // are small numbers), so a caller tells "busy, try again" from the store's "no
            // space" by the status alone. It was `ENOSPC` before #665.
            Self::QueueFull => STATUS_EAGAIN,
            Self::UnauthorizedHolder => SYSCALL_EACCES,
            Self::InvalidRequest | Self::BufferTooSmall | Self::PayloadTooLarge => SYSCALL_EINVAL,
            Self::CompletionStatus(status) => status,
        }
    }
}

static OBJECT_REQUEST_QUEUE: GlobalCell<ObjectRequestQueue> =
    GlobalCell::new(ObjectRequestQueue::new());

fn queue_mut() -> &'static mut ObjectRequestQueue {
    unsafe { &mut *OBJECT_REQUEST_QUEUE.get() }
}

/// The storage service's side for other modules' host tests: takes the next request and
/// completes it with `status` and `payload`.
#[cfg(test)]
#[cfg_attr(not(clean_slate_native_spawn), allow(dead_code))]
pub(crate) fn serve_next_for_tests(status: u64, payload: &[u8]) {
    let request = queue_mut().service_next().expect("pending request");
    queue_mut()
        .service_complete(request.request_id, status, payload)
        .expect("complete");
}

fn holder_holds_object_service_role(holder: HolderId) -> bool {
    let role = ResourceRef::object(OBJECT_SERVICE_ROLE_ID);
    with_capability_space(|table| {
        for slot in 0..table.capacity() {
            let record = table.record_at(slot);
            if record.state == CapabilityState::Live
                && record.holder == holder
                && record.resource == role
                && record.rights.contains(Rights::INSPECT)
            {
                return true;
            }
        }
        false
    })
}

fn rollback_installed_capability(handle: CapabilityHandle) {
    let table = unsafe { capability_space_mut() };
    let slot = usize::from(handle.slot);
    let record = table.record(handle);
    if table.revoke(handle).is_ok() {
        table.release_slot(slot);
        if let Ok(record) = record {
            super::audit::record_kernel_revoke(record.holder, record.resource, 1);
        }
    }
}

/// #826: the storage service `holder` is about to exit, and has committed everything it held.
pub(crate) fn storage_service_saved(holder: HolderId) {
    queue_mut().lost.service_saved(holder);
}

/// Requeues in-service object requests when the storage-service holder tears down. First (#826),
/// whatever the role says, since it may be revoked already: the clients that relied on changes
/// that went with `holder` are remembered, and then the changes `holder` had in service that must
/// not run twice fail, which tells those of them.
pub(crate) fn recover_object_queue_for_service_holder_exit(holder: HolderId) {
    let clients = queue_mut().service_gone(holder);
    if clients > 0 {
        flush_submit_lines();
        kernel_log_fmt(format_args!(
            "[CAP ] object queue lost staged changes clients={clients}\n",
        ));
    }
    let failed = queue_mut().fail_unfinished_changes(holder, object_io::unpin);
    if failed > 0 {
        flush_submit_lines();
        kernel_log_fmt(format_args!(
            "[CAP ] object queue failed in-service={failed}\n",
        ));
    }
    if !holder_holds_object_service_role(holder) {
        return;
    }
    let requeued = queue_mut().requeue_in_service();
    if requeued > 0 {
        flush_submit_lines();
        kernel_log_fmt(format_args!(
            "[CAP ] object queue requeued in-service={requeued}\n",
        ));
    }
    // #446 review L-a: a caller blocked on a package-loader request wakes now, so its next
    // step sees whether the service is still there instead of waiting for its deadline.
    for slot in &queue_mut().slots {
        if slot.kernel_load && slot.state != SlotState::Free {
            wake_all_registered(object_request_wait_key(slot.request_id));
            // #578: and a queued start's caller, which is not blocked, is told to step.
            #[cfg(clean_slate_native_spawn)]
            crate::service::native_spawn::on_loader_request_done(slot.request_id);
        }
    }
}

/// #665: `holder` was just granted the audit store (`Grant::AuditStore`, by the kernel at its
/// launch): its requests use the slot kept for the audit service until it exits. Called only by
/// the kernel's grant of that capability; nothing a process does reaches it.
#[cfg_attr(not(clean_slate_native_spawn), allow(dead_code))]
pub(crate) fn set_audit_service_holder(holder: HolderId) {
    queue_mut().set_audit_service(holder);
}

/// #665: the process the kernel last named the audit service, if it has not exited. Only the
/// audit grant test in `service/spawn.rs` reads it, and that test is not built for the m1 and m2
/// self-test kernels, which have no service launch.
#[cfg(all(
    test,
    not(any(
        feature = "m1-self-test",
        feature = "m2-double-fault-self-test",
        feature = "m2-timer-self-test"
    ))
))]
pub(crate) fn audit_service_holder() -> Option<HolderId> {
    queue_mut().audit_service
}

/// Drops all object request slots owned by a client holder that is tearing down.
pub(crate) fn reclaim_object_requests_for_holder(holder: HolderId) {
    submit_lines().holder_exit(holder);
    report::on_holder_exit(holder);
    // #550: before its mode, and the counts with it, are forgotten below.
    if let Some(blocks) = session::block_counts(holder) {
        crate::service::storage_refusal::log_service_block_counts(holder.0, *blocks);
    }
    queue_mut().forget_audit_service(holder);
    let reclaimed = queue_mut().reclaim_for_holder_releasing(holder, object_io::unpin);
    if reclaimed > 0 {
        flush_submit_lines();
        kernel_log_fmt(format_args!(
            "[CAP ] object queue reclaimed holder={} requests={reclaimed}\n",
            holder.0,
        ));
    }
}

fn op_name(op: u64) -> &'static str {
    match op {
        OBJECT_OP_READ => "read",
        OBJECT_OP_WRITE => "write",
        OBJECT_OP_DELETE => "delete",
        OBJECT_OP_READ_AT => "read-at",
        OBJECT_OP_WRITE_AT => "write-at",
        OBJECT_OP_TRUNCATE => "truncate",
        OBJECT_OP_COMMIT => "commit",
        _ => "unknown",
    }
}

fn deny_reason_name(error: CapabilityError) -> &'static str {
    match error {
        CapabilityError::InvalidHandle | CapabilityError::UnauthorizedHolder => "no-authority",
        other => other.error_name(),
    }
}

/// A deny line, never folded: the submit lines' pending count is printed first.
fn log_deny(holder: HolderId, object_id: u64, op: u64, error: CapabilityError) {
    flush_submit_lines();
    write_deny(holder, object_id, op, error);
}

fn write_deny(holder: HolderId, object_id: u64, op: u64, error: CapabilityError) {
    kernel_log_fmt(format_args!(
        "[CAP ] deny holder={} object={} op={} reason={}\n",
        holder.0,
        object_id,
        op_name(op),
        deny_reason_name(error),
    ));
}

/// Whether a capability check's line may be folded ([`SubmitLines`]): only a client's submit
/// (`SUBMIT`, `SUBMIT_AT`, `SUBMIT_V2`) is; a pick's and a hand-over's are printed every time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lines {
    Folded,
    Every,
}

fn log_allowed(holder: HolderId, object_id: u64, op: u64, lines: Lines) {
    let print = match lines {
        Lines::Folded => submit_lines().print(SubmitLine {
            holder,
            object_id,
            op,
            denied: None,
        }),
        Lines::Every => {
            flush_submit_lines();
            true
        }
    };
    if print {
        kernel_log_fmt(format_args!(
            "[CAP ] object allowed holder={} object={} op={}\n",
            holder.0,
            object_id,
            op_name(op),
        ));
    }
}

/// [`log_deny`] for a client's submit (`SUBMIT`, `SUBMIT_AT`, `SUBMIT_V2`), folded as
/// [`SubmitLines`] says.
fn log_submit_deny(holder: HolderId, object_id: u64, op: u64, error: CapabilityError) {
    let line = SubmitLine {
        holder,
        object_id,
        op,
        denied: Some(deny_reason_name(error)),
    };
    if submit_lines().print(line) {
        write_deny(holder, object_id, op, error);
    }
}

/// #665: prints the submit lines' pending repeat count, if any, and ends the fold, so the
/// next submit line is printed whatever it repeats. Called before every other `[CAP ]` line
/// (a deny, a grant, a delegation, a revoke or drop, a stale handle, a pick's or a
/// hand-over's line), so the console keeps the order things happened in: a repeat counted
/// before a revoke is said before the revoke, and an access after it has its own line.
pub(crate) fn flush_submit_lines() {
    submit_lines().flush();
}

/// One console line of a client's submit: its capability check's outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SubmitLine {
    holder: HolderId,
    object_id: u64,
    op: u64,
    /// The deny reason; `None` for an allowed submit.
    denied: Option<&'static str>,
}

/// The count at which a fold first says its repeats while they go on ([`SubmitLines`]).
const SUBMIT_REPEATS_FIRST_REPORT: u32 = 64;
/// The most a fold's report threshold grows to: one line per this many repeats at most.
const SUBMIT_REPEATS_MAX_REPORT: u32 = 1 << 20;

/// #665: the `[CAP ] object allowed` and `[CAP ] deny` lines of clients' submits (`SUBMIT`,
/// `SUBMIT_AT`, `SUBMIT_V2` only), folded as #638 folds the picker's deny lines. A submit line
/// exactly like the last one printed (same holder, object, op and outcome), with no other
/// `[CAP ]` line between, is not printed but counted, so a client looping one submit (a
/// refused one, or one the busy queue keeps refusing after its check passed) prints its line
/// once. The count is printed as `[CAP ] object repeated x<n> holder=<pid>`:
/// - before the next submit line that is printed, before any other `[CAP ]` line
///   ([`flush_submit_lines`]), or when that holder exits, whichever comes first;
/// - and while the repeats go on, each time they reach a threshold that starts at
///   [`SUBMIT_REPEATS_FIRST_REPORT`] and doubles after each report up to
///   [`SUBMIT_REPEATS_MAX_REPORT`], counting afresh: a flood is visible while it happens, in a
///   number of lines that grows with the logarithm of its length (then one per 2^20).
///
/// Any other line is printed, so the first occurrence of every line, and every line that
/// differs from the one before it, is on the console. The audit records are not affected:
/// every submit's capability check is recorded as before.
struct SubmitLines {
    last: Option<SubmitLine>,
    /// Lines like `last` not printed since the last report.
    folded: u32,
    /// The count at which the repeats are next said while they go on.
    report_at: u32,
}

impl SubmitLines {
    const fn new() -> Self {
        Self {
            last: None,
            folded: 0,
            report_at: SUBMIT_REPEATS_FIRST_REPORT,
        }
    }

    /// Whether to print `line`; prints the count of the lines folded before it first.
    fn print(&mut self, line: SubmitLine) -> bool {
        if self.last == Some(line) {
            self.folded = self.folded.saturating_add(1);
            if self.folded >= self.report_at {
                self.report(line.holder);
                self.report_at = self
                    .report_at
                    .saturating_mul(2)
                    .min(SUBMIT_REPEATS_MAX_REPORT);
            }
            return false;
        }
        self.flush();
        self.last = Some(line);
        true
    }

    fn report(&mut self, holder: HolderId) {
        kernel_log_fmt(format_args!(
            "[CAP ] object repeated x{} holder={}\n",
            self.folded, holder.0
        ));
        self.folded = 0;
    }

    /// Prints the count of folded lines, if any, and starts afresh.
    fn flush(&mut self) {
        if let (Some(last), 1..) = (self.last, self.folded) {
            self.report(last.holder);
        }
        self.last = None;
        self.folded = 0;
        self.report_at = SUBMIT_REPEATS_FIRST_REPORT;
    }

    /// `holder` is exiting: its folded lines are counted now, as no line of its follows.
    fn holder_exit(&mut self, holder: HolderId) {
        if self.last.is_some_and(|last| last.holder == holder) {
            self.flush();
        }
    }
}

static SUBMIT_LINES: GlobalCell<SubmitLines> = GlobalCell::new(SubmitLines::new());

fn submit_lines() -> &'static mut SubmitLines {
    unsafe { &mut *SUBMIT_LINES.get() }
}

fn log_grant(holder: HolderId, object_id: u64, rights: Rights) {
    let mut names = super::RightsNameBuf {
        bytes: [0; 64],
        len: 0,
    };
    names.format_rights(rights);
    let rights_text = core::str::from_utf8(&names.bytes[..names.len]).unwrap_or("?");
    flush_submit_lines();
    kernel_log_fmt(format_args!(
        "[CAP ] object grant holder={} object={} rights={}\n",
        holder.0, object_id, rights_text,
    ));
}

#[cfg_attr(
    not(any(
        feature = "m6-object-self-test",
        feature = "m6-capabilities-self-test",
        feature = "m9-linux-fs-self-test",
        clean_slate_linux_rootfs
    )),
    allow(dead_code)
)] // Launch-policy API; exercised by M6 self-tests and the M6.8 integration path.
pub(crate) fn grant_object_capability(
    holder: HolderId,
    object_id: u64,
    rights: Rights,
) -> Result<CapabilityHandle, CapabilityError> {
    let handle = grant_root(holder, ResourceRef::object(object_id), rights)?;
    log_grant(holder, object_id, rights);
    Ok(handle)
}

#[cfg_attr(
    not(any(feature = "m6-object-self-test", feature = "m6-capabilities-self-test")),
    allow(dead_code)
)] // Launch-policy API; exercised by M6 self-tests and the M6.8 integration path.
pub(crate) fn grant_object_service_role(
    holder: HolderId,
) -> Result<CapabilityHandle, CapabilityError> {
    let handle = grant_root(
        holder,
        ResourceRef::object(OBJECT_SERVICE_ROLE_ID),
        Rights::INSPECT,
    )?;
    log_grant(holder, OBJECT_SERVICE_ROLE_ID, Rights::INSPECT);
    Ok(handle)
}

#[cfg_attr(
    not(any(
        clean_slate_userspace_selftest = "m6-object",
        feature = "m6-capabilities-self-test",
        test
    )),
    allow(dead_code)
)] // Launch-policy API; exercised by M6 self-tests and the M6.8 integration path.
pub(crate) fn register_pending_bootstrap_grant(
    holder: HolderId,
    object_id: u64,
    rights: Rights,
) -> Result<(), CapabilityError> {
    let handle = grant_object_capability(holder, object_id, rights)?;
    if super::bootstrap_grant::register_bootstrap_grant(holder, handle).is_err() {
        rollback_installed_capability(handle);
        return Err(CapabilityError::CapacityExhausted);
    }
    Ok(())
}

/// Authorizes `op` on `object_id` and returns the object epoch the capability is bound to
/// (its resource's `instance_generation`; 0 for an unbound capability).
///
/// A directory capability (`Rights::DIRECTORY` on a directory's table object, #312) also
/// authorises the op on the directory's entry objects, and on its named folders' tables and
/// entries (`directory::covers`, #414); none of them is bound to the table's epoch, so the
/// request is unbound.
///
/// Also returns the directory the request goes through (#409): the capability's resource when
/// it carries `DIRECTORY`, else [`OBJECT_NO_DIRECTORY`]. An object outside a directory
/// capability's range is refused with `WrongResource`; a ledgered directory's refusal is also
/// an access record with the caller's app, so the ledger sees what was blocked.
fn authorize_object_op(
    raw_handle: u64,
    object_id: u64,
    op: u64,
    offset: u64,
    lines: Lines,
) -> Result<(u64, u64, bool), CapabilityError> {
    let holder = current_holder().map_err(|_| CapabilityError::UnauthorizedHolder)?;
    authorize_object_op_for(holder, raw_handle, object_id, op, offset, lines, |_, _| {
        Ok(())
    })
    .map(|(reach, _)| reach)
}

/// [`authorize_object_op`] for an explicit `holder` (#537), returning the capability record as
/// well. `also` is checked with the record and the epoch once the capability reaches the
/// object, and its refusal is handled as a reach refusal (a ledgered directory's is an access
/// record).
fn authorize_object_op_for(
    holder: HolderId,
    raw_handle: u64,
    object_id: u64,
    op: u64,
    offset: u64,
    lines: Lines,
    also: impl FnOnce(&CapabilityRecord, u64) -> Result<(), CapabilityError>,
) -> Result<((u64, u64, bool), CapabilityRecord), CapabilityError> {
    let required = object_op_rights(op).ok_or(CapabilityError::InvalidHandle)?;
    let record = super::authorize_holder_class(
        holder,
        raw_handle,
        ResourceClass::PersistentObject,
        required,
    )?;
    let reach =
        with_capability_space(|table| object_op_reach(table, &record, op, object_id, offset))
            .and_then(|(epoch, directory, unledgered)| {
                also(&record, epoch)
                    .map(|()| (epoch, directory, unledgered))
                    .map_err(|error| (error, directory))
            });
    let (epoch, directory, unledgered) = match reach {
        Ok(reach) => reach,
        Err((error, directory)) => {
            if directory != OBJECT_NO_DIRECTORY && directory::is_ledgered(directory) {
                let facts = AccessFacts {
                    client: holder,
                    app: crate::service::net_app::app_of_live(holder.0),
                    directory,
                };
                super::audit::record(refused_access_event(facts, object_id, op, error));
            }
            return Err(error);
        }
    };
    log_allowed(holder, object_id, op, lines);
    Ok(((epoch, directory, unledgered), record))
}

/// The rights the capability check of `op` asks for: a listing or a lookup needs `DIRECTORY`,
/// and `READ` or, names only, `INSPECT`, which [`object_op_reach`] checks.
fn object_op_rights(op: u64) -> Option<Rights> {
    if matches!(op, OBJECT_OP_LIST | OBJECT_OP_LOOKUP) {
        return Some(Rights::DIRECTORY);
    }
    required_rights(op)
}

/// What `op` on `object_id` reaches through `record`, a capability of `table` that passed
/// [`object_op_rights`]: the epoch the request carries, the directory it goes through, and
/// whether it is names only (unledgered). A refusal also names the directory, for its ledger
/// record ([`OBJECT_NO_DIRECTORY`] before one is known).
///
/// #448: a names-only capability on the apps folder lists and looks up in the folder itself
/// and nowhere below it.
fn object_op_reach<const N: usize>(
    table: &CapabilityTable<N>,
    record: &CapabilityRecord,
    op: u64,
    object_id: u64,
    offset: u64,
) -> Result<(u64, u64, bool), (CapabilityError, u64)> {
    let refused = |error| (error, OBJECT_NO_DIRECTORY);
    let unledgered = names_only(op, record.rights).ok_or(refused(CapabilityError::MissingRight))?;
    let directory = if record.rights.contains(Rights::DIRECTORY) {
        record.resource.id
    } else if directory::is_tree_id(record.resource.id) {
        // #458: a file a picker handed out goes through the picker's folder, and is the only
        // object it reaches (`object_epoch`). Writing it is allowed; deleting it is not.
        if op == OBJECT_OP_DELETE {
            return Err(refused(CapabilityError::MissingRight));
        }
        file_handle_directory(table, record).ok_or(refused(CapabilityError::WrongResource))?
    } else {
        OBJECT_NO_DIRECTORY
    };
    if unledgered
        && record.resource.id == clean_slate_native_abi::apps::APPS_DIRECTORY_ID
        && object_id != record.resource.id
    {
        return Err((CapabilityError::WrongResource, directory));
    }
    object_epoch(record.resource, record.rights, object_id)
        .and_then(|epoch| folder_op_target(record.resource, op, offset).map(|()| epoch))
        .map(|epoch| (epoch, directory, unledgered))
        .map_err(|error| (error, directory))
}

/// The access record of `op` on `object_id` refused with `error` through a ledgered directory.
fn refused_access_event(
    facts: AccessFacts,
    object_id: u64,
    op: u64,
    error: CapabilityError,
) -> AuditEvent {
    file_access_event(facts, object_id, op_access(op), 1).with_result(Err(error))
}

/// The mode an op's refused access is recorded with. A listing, a lookup or a folder open
/// reads (#579); it is recorded as a read, as an allowed one is ([`folder_access_fits`]).
fn op_access(op: u64) -> FileAccess {
    match op {
        OBJECT_OP_READ
        | OBJECT_OP_READ_AT
        | OBJECT_OP_LIST
        | OBJECT_OP_LOOKUP
        | OBJECT_OP_OPEN_FOLDER => FileAccess::Read,
        OBJECT_OP_DELETE => FileAccess::Delete,
        _ => FileAccess::Write,
    }
}

/// The audit record of a file access (#409): an `Access` record of class `PersistentObject`,
/// charged to the client, with the attested app and the directory (see
/// `clean_slate_capability::AccessRecord`).
fn file_access_event(facts: AccessFacts, object: u64, mode: FileAccess, count: u32) -> AuditEvent {
    let rights = if mode == FileAccess::Read {
        Rights::READ
    } else {
        Rights::WRITE
    };
    AccessRecord::new(
        facts.client,
        facts.app,
        ResourceClass::PersistentObject,
        object,
        rights,
        mode.as_u8(),
    )
    .with_detail(facts.directory)
    .with_count(count)
    .into_event()
}

/// Attests a submitted request's origin: the caller's app and the directory.
fn set_request_origin(request_id: u64, holder: HolderId, directory: u64) {
    let app = crate::service::net_app::app_of_live(holder.0);
    queue_mut().set_origin(request_id, app, directory);
}

/// The epoch a request on `object_id` carries under a capability on `resource` with
/// `rights` that passed the op's rights check: the capability's own epoch for its object,
/// unbound for an object the directory it names with `DIRECTORY` covers, and `WrongResource`
/// for anything else.
///
/// A folder directory's capability (#509) covers no fixed id; a store id
/// ([`directory::is_tree_id`]) under it goes to the storage service unbound, with the
/// capability's directory attested, and the service refuses one outside that folder. The
/// kernel never takes a directory from the caller: it is the capability's own resource.
fn object_epoch(
    resource: ResourceRef,
    rights: Rights,
    object_id: u64,
) -> Result<u64, CapabilityError> {
    let reached = if directory::is_folder_directory(resource.id) {
        directory::is_tree_id(object_id)
    } else {
        directory::covers(resource.id, object_id)
    };
    if resource.id == object_id {
        Ok(resource.instance_generation)
    } else if rights.contains(Rights::DIRECTORY) && reached {
        Ok(clean_slate_service_fixtures::OBJECT_EPOCH_UNBOUND)
    } else {
        Err(CapabilityError::WrongResource)
    }
}

/// A folder op (#509) runs only under a folder directory's capability, and a rename's target
/// folder (`offset`) is the capability's own folder or a store id, which the storage service
/// checks is within it.
fn folder_op_target(resource: ResourceRef, op: u64, offset: u64) -> Result<(), CapabilityError> {
    if !is_folder_op(op) {
        return Ok(());
    }
    if !directory::is_folder_directory(resource.id) {
        return Err(CapabilityError::WrongResource);
    }
    if op == OBJECT_OP_RENAME && offset != resource.id && !directory::is_tree_id(offset) {
        return Err(CapabilityError::WrongResource);
    }
    Ok(())
}

fn authorize_service_role(raw_handle: u64) -> Result<(), CapabilityError> {
    authorize_current(
        raw_handle,
        ResourceRef::object(OBJECT_SERVICE_ROLE_ID),
        Rights::INSPECT,
    )?;
    Ok(())
}

pub(crate) fn handle_syscall(frame: &mut SyscallContext) {
    match frame.rdi {
        OBJECT_SUBOP_SUBMIT => handle_submit(frame),
        OBJECT_SUBOP_SUBMIT_AT => handle_submit_at(frame),
        OBJECT_SUBOP_POLL => handle_poll(frame),
        OBJECT_SUBOP_SERVICE_NEXT => handle_service_next(frame),
        OBJECT_SUBOP_SERVICE_COMPLETE => handle_service_complete(frame),
        OBJECT_SUBOP_CLAIM_BOOTSTRAP_GRANT => handle_claim_bootstrap_grant(frame),
        OBJECT_SUBOP_RECORD_ACCESS => handle_record_access(frame),
        OBJECT_SUBOP_PICK => handle_pick(frame),
        OBJECT_SUBOP_HAND_OVER => handle_hand_over(frame),
        apps::OBJECT_SUBOP_RECORD_APP => handle_record_app(frame),
        OBJECT_SUBOP_REPORT_REPEATS_LOST => handle_report_repeats_lost(frame),
        OBJECT_SUBOP_SUBMIT_V2 => v2::handle_submit_v2(frame),
        OBJECT_SUBOP_REPORT_BOOT_EPOCH => session::handle_report_boot_epoch(frame),
        OBJECT_SUBOP_SESSION_END_DONE => session::handle_session_end_done(frame),
        OBJECT_SUBOP_SERVICE_REPORT => report::handle_service_report(frame),
        _ => frame.rax = SYSCALL_ENOSYS,
    }
    #[cfg(feature = "system-test-hooks")]
    crate::service::system_test_hooks::redirect_storage_service(frame);
}

fn handle_claim_bootstrap_grant(frame: &mut SyscallContext) {
    let holder = match current_holder() {
        Ok(holder) => holder,
        Err(_) => {
            frame.rax = SYSCALL_EACCES;
            return;
        }
    };
    match super::bootstrap_grant::claim_bootstrap_grant(holder) {
        Some(handle) => frame.rax = handle.encode(),
        None => frame.rax = SYSCALL_EINVAL,
    }
}

fn handle_submit(frame: &mut SyscallContext) {
    let raw_handle = frame.rsi;
    let op = frame.rdx;
    let object_id = frame.r10;
    let len = match usize::try_from(frame.r9) {
        Ok(len) => len,
        Err(_) => {
            frame.rax = SYSCALL_EINVAL;
            return;
        }
    };
    if len > OBJECT_MAX_PAYLOAD_BYTES || !native_submit_op(op) {
        frame.rax = SYSCALL_EINVAL;
        return;
    }
    if len > 0 && validate_user_pointer_range(frame.r8, frame.r9).is_err() {
        frame.rax = SYSCALL_EINVAL;
        return;
    }
    let holder = match current_holder() {
        Ok(holder) => holder,
        Err(_) => {
            frame.rax = SYSCALL_EACCES;
            return;
        }
    };
    let (epoch, directory, _) =
        match authorize_object_op(raw_handle, object_id, op, 0, Lines::Folded) {
            Ok(authorized) => authorized,
            Err(error) => {
                log_submit_deny(holder, object_id, op, error);
                frame.rax = error.syscall_status();
                return;
            }
        };
    let mut payload = [0u8; OBJECT_MAX_PAYLOAD_BYTES];
    if len > 0 && copy_from_user(&mut payload[..len], frame.r8).is_err() {
        frame.rax = SYSCALL_EINVAL;
        return;
    }
    match queue_mut().submit(holder, op, object_id, epoch, &payload[..len]) {
        Ok(request_id) => {
            set_request_origin(request_id, holder, directory);
            frame.rax = request_id;
        }
        Err(error) => frame.rax = error.syscall_status(),
    }
}

/// `OBJECT_SUBOP_SUBMIT_AT` (#312): a native holder's offset op or commit, under the same
/// rights and epoch rules as `SUBMIT`. The storage service applies the live-byte budget
/// (`NO_SPACE`) and the staging rules the Linux `/home` projection already uses.
fn handle_submit_at(frame: &mut SyscallContext) {
    let raw_handle = frame.rsi;
    if frame.r10 != OBJECT_SUBMIT_AT_BYTES as u64
        || validate_user_pointer_range(frame.rdx, frame.r10).is_err()
    {
        frame.rax = SYSCALL_EINVAL;
        return;
    }
    let mut descriptor = [0u8; OBJECT_SUBMIT_AT_BYTES];
    if copy_from_user(&mut descriptor, frame.rdx).is_err() {
        frame.rax = SYSCALL_EINVAL;
        return;
    }
    let Ok(submit) = ObjectSubmitAt::decode(&descriptor) else {
        frame.rax = SYSCALL_EINVAL;
        return;
    };
    let payload_len = submit.payload_len();
    if payload_len > 0 && validate_user_pointer_range(submit.data, submit.len).is_err() {
        frame.rax = SYSCALL_EINVAL;
        return;
    }
    let holder = match current_holder() {
        Ok(holder) => holder,
        Err(_) => {
            frame.rax = SYSCALL_EACCES;
            return;
        }
    };
    // #509: an `OPEN_FOLDER` asks for rights in `offset`.
    let open = if submit.op == OBJECT_OP_OPEN_FOLDER {
        match u32::try_from(submit.offset)
            .ok()
            .and_then(Rights::from_bits)
        {
            Some(requested) => Some(requested),
            None => {
                frame.rax = SYSCALL_EINVAL;
                return;
            }
        }
    } else {
        None
    };
    let (epoch, directory, unledgered) = match authorize_object_op(
        raw_handle,
        submit.object_id,
        submit.op,
        submit.offset,
        Lines::Folded,
    ) {
        Ok(authorized) => authorized,
        Err(error) => {
            log_submit_deny(holder, submit.object_id, submit.op, error);
            frame.rax = error.syscall_status();
            return;
        }
    };
    if submit.buffer != 0 {
        frame.rax = submit_staged(holder, &submit, epoch);
        if !clean_slate_native_abi::status::is_status(frame.rax) {
            set_request_origin(frame.rax, holder, directory);
        }
        return;
    }
    let mut payload = [0u8; OBJECT_MAX_PAYLOAD_BYTES];
    if payload_len > 0 && copy_from_user(&mut payload[..payload_len], submit.data).is_err() {
        frame.rax = SYSCALL_EINVAL;
        return;
    }
    match queue_mut().submit_native_at(
        holder,
        submit.op,
        submit.object_id,
        epoch,
        submit.offset,
        &payload[..queued_len(&submit)],
    ) {
        Ok(request_id) => {
            set_request_origin(request_id, holder, directory);
            if unledgered {
                queue_mut().set_unledgered(request_id);
            }
            if let Some(requested) = open {
                queue_mut().set_open(
                    request_id,
                    OpenFolder {
                        parent: raw_handle,
                        parent_resource: directory,
                        requested,
                    },
                );
            }
            frame.rax = request_id;
        }
        Err(error) => frame.rax = error.syscall_status(),
    }
}

/// The open pick session's decision on the submit of `op` on `object_id` for pick `serial` by
/// `holder` ([`crate::service::file_picker::Sessions::claim`]); `live` gives a pid's live
/// instance generation. A refusal returns its status, and writes a `Delegate` refusal record,
/// the picker as actor and subject, the object the submit named (the record `mint_pick`
/// writes for a pick whose session has ended), when the session's compositor instance has
/// exited (#632) or for the session's first stale submit only (#633): a picker repeating a
/// stale submit cannot push records out of the ring with it. The deny line is printed for the
/// first refusal of each kind per holder instance and period, and later ones are counted (#638,
/// [`crate::service::file_picker::Sessions::deny_line`]); the records are not affected.
fn claim_pick(
    holder: HolderId,
    op: u64,
    object_id: u64,
    serial: u64,
    live: impl Fn(u64) -> Option<u64>,
) -> Result<crate::service::file_picker::Claim, u64> {
    use crate::service::file_picker::{self, ClaimRefusal, DenyLine};
    let period = file_picker::sessions().period();
    let instance = live(holder.0);
    let claim = match instance {
        Some(generation) => file_picker::sessions().claim(holder, generation, op, serial, &live),
        None => Err(ClaimRefusal::NotThePicker),
    };
    let refusal = match claim {
        Ok(claim) => return Ok(claim),
        Err(refusal) => refusal,
    };
    let session_refusal = matches!(
        refusal,
        ClaimRefusal::StaleSession { .. } | ClaimRefusal::ServerGone
    );
    if matches!(
        refusal,
        ClaimRefusal::StaleSession { first: true } | ClaimRefusal::ServerGone
    ) {
        super::audit::record(
            AuditEvent::new(
                AuditKind::Delegate,
                holder,
                ResourceRef::object(object_id),
                Rights::empty(),
            )
            .with_subject(holder)
            .with_result(Err(CapabilityError::UnauthorizedHolder)),
        );
    }
    if let DenyLine::Print { folded } =
        file_picker::sessions().deny_line(holder, instance.unwrap_or(0), period, refusal)
    {
        if let Some((earlier, count)) = folded {
            file_picker::log_folded(earlier, count);
        }
        log_deny(
            holder,
            object_id,
            op,
            if session_refusal {
                CapabilityError::UnauthorizedHolder
            } else {
                CapabilityError::MissingRight
            },
        );
    }
    Err(match refusal {
        ClaimRefusal::WrongOp => SYSCALL_EINVAL,
        ClaimRefusal::NotThePicker
        | ClaimRefusal::StaleSession { .. }
        | ClaimRefusal::ServerGone => SYSCALL_EACCES,
    })
}

/// `OBJECT_SUBOP_PICK` (#458): the file picker submits the pick of its open session. The
/// session decides first, before the capability is looked at: only the session's picker
/// instance, once, for the pick serial in `r8` that the session was begun with (#615: the
/// compositor's serial, which the picker's `PickerBegin` quotes, so a pick answered for an
/// earlier session is refused and uses none of this session's tries), with the op of the
/// session's mode (`LOOKUP` to open, `CREATE_FILE` to save), while the compositor instance that
/// began the session is live (#632; see [`claim_pick`]). Then the op is authorised through
/// the picker's capability as any folder op is (it needs a folder directory's `DIRECTORY`), and
/// queued unledgered: the storage service records nothing of it, and the grant writes the one
/// ledger record, the requester's. A refusal at either step leaves the session open for another
/// try, except one for a session whose compositor has exited, which ends it.
fn handle_pick(frame: &mut SyscallContext) {
    use crate::service::file_picker;
    let raw_handle = frame.rsi;
    if frame.r10 != OBJECT_SUBMIT_AT_BYTES as u64
        || frame.r9 != 0
        || validate_user_pointer_range(frame.rdx, frame.r10).is_err()
    {
        frame.rax = SYSCALL_EINVAL;
        return;
    }
    let Ok(serial) = file_picker::pick_serial(frame.r8) else {
        frame.rax = SYSCALL_EINVAL;
        return;
    };
    let mut descriptor = [0u8; OBJECT_SUBMIT_AT_BYTES];
    if copy_from_user(&mut descriptor, frame.rdx).is_err() {
        frame.rax = SYSCALL_EINVAL;
        return;
    }
    let submit = match ObjectSubmitAt::decode(&descriptor) {
        Ok(submit)
            if matches!(submit.op, OBJECT_OP_LOOKUP | OBJECT_OP_CREATE_FILE)
                && submit.buffer == 0 =>
        {
            submit
        }
        _ => {
            frame.rax = SYSCALL_EINVAL;
            return;
        }
    };
    let payload_len = submit.payload_len();
    if payload_len == 0 || validate_user_pointer_range(submit.data, submit.len).is_err() {
        frame.rax = SYSCALL_EINVAL;
        return;
    }
    let holder = match current_holder() {
        Ok(holder) => holder,
        Err(_) => {
            frame.rax = SYSCALL_EACCES;
            return;
        }
    };
    let claim = match claim_pick(holder, submit.op, submit.object_id, serial, |pid| {
        file_picker::caller_generation(HolderId(pid))
    }) {
        Ok(claim) => claim,
        Err(status) => {
            frame.rax = status;
            return;
        }
    };
    let release = |frame: &mut SyscallContext, status: u64| {
        file_picker::sessions().release(claim.session);
        frame.rax = status;
    };
    let (epoch, directory, _) =
        match authorize_object_op(raw_handle, submit.object_id, submit.op, 0, Lines::Every) {
            Ok(authorized) => authorized,
            Err(error) => {
                log_deny(holder, submit.object_id, submit.op, error);
                release(frame, error.syscall_status());
                return;
            }
        };
    if !directory::is_folder_directory(directory) {
        release(frame, SYSCALL_EACCES);
        return;
    }
    let mut payload = [0u8; OBJECT_MAX_PAYLOAD_BYTES];
    if copy_from_user(&mut payload[..payload_len], submit.data).is_err() {
        release(frame, SYSCALL_EINVAL);
        return;
    }
    match queue_mut().submit_native_at(
        holder,
        submit.op,
        submit.object_id,
        epoch,
        0,
        &payload[..payload_len],
    ) {
        Ok(request_id) => {
            set_request_origin(request_id, holder, directory);
            queue_mut().set_unledgered(request_id);
            queue_mut().set_pick(
                request_id,
                PickTicket {
                    session: claim.session,
                    mode: claim.mode,
                    parent: raw_handle,
                    parent_resource: directory,
                },
            );
            file_picker::sessions().attach(claim.session, request_id);
            frame.rax = request_id;
        }
        Err(error) => release(frame, error.syscall_status()),
    }
}

/// `OBJECT_SUBOP_HAND_OVER` (#459): the requester stages an open-with. The caller is checked
/// first, before any argument: only the live instance of a row holding `Grant::OpenWith` (the
/// native shells and the file picker). Then the arguments: a `LOOKUP` with a name and no
/// buffer, a row that takes a hand-over (`r8`), a mode (`r9`). Then the lookup is authorised
/// through the caller's capability as any folder op is, which must be a folder directory's
/// capability holding the chosen rights, and queued unledgered: the hand-over writes the one
/// ledger record, the receiver's. The poll stages it ([`handle_poll`]).
fn handle_hand_over(frame: &mut SyscallContext) {
    use crate::service::handover::{accepts_hand_over, may_hand_over, mode_rights};
    use clean_slate_native_abi::handover::HandOverMode;
    let raw_handle = frame.rsi;
    let holder = match current_holder() {
        Ok(holder) => holder,
        Err(_) => {
            frame.rax = SYSCALL_EACCES;
            return;
        }
    };
    if !may_hand_over(holder) {
        log_deny(holder, 0, OBJECT_OP_LOOKUP, CapabilityError::MissingRight);
        super::audit::record(
            AuditEvent::new(
                AuditKind::Delegate,
                holder,
                ResourceRef::object(0),
                Rights::empty(),
            )
            .with_result(Err(CapabilityError::MissingRight)),
        );
        frame.rax = SYSCALL_EACCES;
        return;
    }
    if frame.r10 != OBJECT_SUBMIT_AT_BYTES as u64
        || validate_user_pointer_range(frame.rdx, frame.r10).is_err()
    {
        frame.rax = SYSCALL_EINVAL;
        return;
    }
    let target = match u32::try_from(frame.r8) {
        Ok(id) if accepts_hand_over(clean_slate_service_lifecycle::ServiceId(id)) => {
            clean_slate_service_lifecycle::ServiceId(id)
        }
        _ => {
            frame.rax = SYSCALL_EINVAL;
            return;
        }
    };
    let Some(mode) = HandOverMode::from_u64(frame.r9) else {
        frame.rax = SYSCALL_EINVAL;
        return;
    };
    let mut descriptor = [0u8; OBJECT_SUBMIT_AT_BYTES];
    if copy_from_user(&mut descriptor, frame.rdx).is_err() {
        frame.rax = SYSCALL_EINVAL;
        return;
    }
    let submit = match ObjectSubmitAt::decode(&descriptor) {
        Ok(submit) if submit.op == OBJECT_OP_LOOKUP && submit.buffer == 0 => submit,
        _ => {
            frame.rax = SYSCALL_EINVAL;
            return;
        }
    };
    let payload_len = submit.payload_len();
    if payload_len == 0 || validate_user_pointer_range(submit.data, submit.len).is_err() {
        frame.rax = SYSCALL_EINVAL;
        return;
    }
    let rights = mode_rights(mode);
    let (epoch, directory, unledgered) =
        match authorize_object_op(raw_handle, submit.object_id, submit.op, 0, Lines::Every) {
            Ok(authorized) => authorized,
            Err(error) => {
                log_deny(holder, submit.object_id, submit.op, error);
                frame.rax = error.syscall_status();
                return;
            }
        };
    // The chosen rights must be the capability's own, and it must name a folder of the
    // person's files: a names-only capability holds no `READ`.
    let holds = with_capability_space(|table| {
        CapabilityHandle::decode(raw_handle)
            .and_then(|handle| table.record(handle))
            .is_ok_and(|record| record.holder == holder && record.rights.contains(rights))
    });
    if unledgered || !holds || !directory::is_folder_directory(directory) {
        log_deny(
            holder,
            submit.object_id,
            submit.op,
            CapabilityError::MissingRight,
        );
        frame.rax = SYSCALL_EACCES;
        return;
    }
    let mut payload = [0u8; OBJECT_MAX_PAYLOAD_BYTES];
    if copy_from_user(&mut payload[..payload_len], submit.data).is_err() {
        frame.rax = SYSCALL_EINVAL;
        return;
    }
    match queue_mut().submit_native_at(
        holder,
        submit.op,
        submit.object_id,
        epoch,
        0,
        &payload[..payload_len],
    ) {
        Ok(request_id) => {
            set_request_origin(request_id, holder, directory);
            queue_mut().set_unledgered(request_id);
            queue_mut().set_hand_over(
                request_id,
                HandOverTicket {
                    target,
                    rights,
                    parent: raw_handle,
                    parent_resource: directory,
                },
            );
            frame.rax = request_id;
        }
        Err(error) => frame.rax = error.syscall_status(),
    }
}

/// A served open-with lookup polled by its requester `holder` (#459): stages the hand-over of
/// the file the record names. Returns the poll's answer: `written` once staged, else the
/// refusal's status.
fn stage_hand_over(
    holder: HolderId,
    ticket: HandOverTicket,
    file: &FolderRecord,
    written: u64,
) -> u64 {
    use clean_slate_native_abi::handover::HANDED_OVER_NAME_MAX;
    let source = file.name();
    let Some(requester_generation) = crate::service::handover::live_generation(holder) else {
        return SYSCALL_EACCES;
    };
    if source.is_empty() || source.len() > HANDED_OVER_NAME_MAX {
        return SYSCALL_EINVAL;
    }
    let mut name = [0u8; HANDED_OVER_NAME_MAX];
    name[..source.len()].copy_from_slice(source);
    let staged = crate::service::handover::Staged {
        requester: holder,
        requester_generation,
        target: ticket.target,
        rights: ticket.rights,
        parent: ticket.parent,
        parent_resource: ticket.parent_resource,
        file: file.id,
        name,
        name_len: source.len() as u8,
    };
    match crate::service::handover::stage_polled(holder, staged) {
        Ok(()) => written,
        Err(status) => status,
    }
}

/// Queues a `SUBMIT_AT` whose bytes move through the caller's shared buffer: the buffer must
/// give the right the transfer needs (`READ` to write the object from it, `WRITE` to read
/// the object into it) over the whole range, and stays pinned until the request completes.
fn submit_staged(holder: HolderId, submit: &ObjectSubmitAt, epoch: u64) -> u64 {
    let right = if submit.op == OBJECT_OP_READ_AT {
        Rights::WRITE
    } else {
        Rights::READ
    };
    let buffer = match object_io::pin_for_holder(
        holder,
        submit.buffer,
        right,
        submit.buffer_offset,
        submit.len,
    ) {
        Ok(buffer) => buffer,
        Err(status) => return status,
    };
    match queue_mut().submit_staged(
        holder,
        submit.op,
        submit.object_id,
        epoch,
        submit.offset,
        submit.len,
        buffer,
        submit.buffer_offset,
    ) {
        Ok(request_id) => request_id,
        Err(error) => {
            object_io::unpin(buffer);
            error.syscall_status()
        }
    }
}

/// The request length queued for a decoded `SUBMIT_AT`: the bytes a `READ_AT` asks for or a
/// `WRITE_AT` carries, a folder op's names (#509), 0 for the rest.
fn queued_len(submit: &ObjectSubmitAt) -> usize {
    match submit.op {
        OBJECT_OP_READ_AT | OBJECT_OP_WRITE_AT => submit.len as usize,
        _ => submit.payload_len(),
    }
}

fn handle_poll(frame: &mut SyscallContext) {
    let request_id = frame.rsi;
    let len = match usize::try_from(frame.rdx) {
        Ok(len) => len,
        Err(_) => {
            frame.rax = SYSCALL_EINVAL;
            return;
        }
    };
    if len > 0 && validate_user_writable_pointer_range(frame.r10, frame.rdx).is_err() {
        frame.rax = SYSCALL_EINVAL;
        return;
    }
    let deadline_ns = match decode_poll_deadline(frame.r8, tsc_hz().is_some()) {
        Ok(deadline_ns) => deadline_ns,
        Err(status) => {
            frame.rax = status;
            return;
        }
    };
    let holder = match current_holder() {
        Ok(holder) => holder,
        Err(_) => {
            frame.rax = SYSCALL_EACCES;
            return;
        }
    };
    let mut scratch = [0u8; OBJECT_MAX_PAYLOAD_BYTES];
    let out = &mut scratch[..len.min(OBJECT_MAX_PAYLOAD_BYTES)];
    // #509: a served `OPEN_FOLDER` polls as the new handle, its record in the output.
    let opened = queue_mut().done_open(holder, request_id);
    // #458: a done pick polls as the requester's new handle, the file's record in the output;
    // one that found no file (or whose output could not be written) leaves the session open.
    let picked = queue_mut().done_pick(holder, request_id);
    // #459: a done open-with lookup stages the hand-over, the file's record in the output.
    let handed = queue_mut().done_hand_over(holder, request_id);
    match queue_mut().poll(holder, request_id, out) {
        Ok(OBJECT_STATUS_PENDING) => {
            if deadline_passed(deadline_ns, monotonic_ns) {
                frame.rax = STATUS_ETIMEDOUT;
            } else {
                block_until_request_completes(frame, request_id, deadline_ns);
            }
        }
        Ok(written) => {
            let copied = &out[..(written as usize).min(out.len())];
            frame.rax = if copied.is_empty() || copy_to_user(frame.r10, copied).is_ok() {
                match (opened, picked) {
                    (None, None) if handed.is_some() => match handed {
                        Some(DoneHandOver {
                            ticket,
                            file: Some(file),
                        }) => stage_hand_over(holder, ticket, &file, written),
                        _ => SYSCALL_EINVAL,
                    },
                    (Some(opened), _) => mint_folder(holder, opened),
                    (
                        None,
                        Some(DonePick {
                            ticket,
                            file: Some(file),
                        }),
                    ) => mint_pick(holder, request_id, ticket, file),
                    (None, Some(DonePick { ticket, file: None })) => {
                        crate::service::file_picker::sessions().release(ticket.session);
                        SYSCALL_EINVAL
                    }
                    (None, None) => written,
                }
            } else {
                if let Some(done) = picked {
                    unminted_pick(holder, done);
                }
                SYSCALL_EINVAL
            };
        }
        Err(error) => {
            if let Some(done) = picked {
                refused_pick_poll(holder, done, error);
            }
            frame.rax = error.syscall_status();
        }
    }
}

/// A done pick a poll consumed with no grant: the session is released, so the picker may submit
/// again, and a save's served create is recorded as the picker's ([`record_unminted_create`]).
fn unminted_pick(holder: HolderId, done: DonePick) {
    crate::service::file_picker::sessions().release(done.ticket.session);
    if let Some(file) = done.file {
        record_unminted_create(holder, done.ticket, file);
    }
}

/// The poll of `holder`'s pick `done` failed with `error`. A refused pick (name taken, not
/// found) was freed by the poll, so it may be retried. #649: an output buffer too small consumed
/// the completion, as a failed copy does.
fn refused_pick_poll(holder: HolderId, done: DonePick, error: SyscallQueueError) {
    match error {
        SyscallQueueError::CompletionStatus(_) => {
            crate::service::file_picker::sessions().release(done.ticket.session);
        }
        SyscallQueueError::BufferTooSmall => unminted_pick(holder, done),
        _ => {}
    }
}

/// `r8` of `OBJECT_SUBOP_POLL`. A deadline is only meaningful on a calibrated clock.
fn decode_poll_deadline(raw: u64, is_clock_calibrated: bool) -> Result<Option<u64>, u64> {
    if raw == OBJECT_POLL_NO_DEADLINE {
        return Ok(None);
    }
    if !is_clock_calibrated {
        return Err(SYSCALL_EINVAL);
    }
    Ok(Some(raw))
}

/// The deadline is compared, never added to, so a far-future value cannot wrap early.
fn deadline_passed(deadline_ns: Option<u64>, now_ns: impl FnOnce() -> u64) -> bool {
    deadline_ns.is_some_and(|deadline_ns| now_ns() >= deadline_ns)
}

/// A poll of a pending request blocks until `service_complete` wakes the request's
/// key or the caller's deadline passes (`ETIMEDOUT`; the request stays queued). A wake
/// restarts the syscall, which polls again with the caller's original arguments; the
/// deadline is absolute, so it survives the restart unchanged. Syscalls run with
/// interrupts masked, so the completion cannot slip in between the pending check and
/// the block.
fn block_until_request_completes(
    frame: &mut SyscallContext,
    request_id: u64,
    deadline_ns: Option<u64>,
) {
    match block_current_thread_with_resume(
        frame as *mut SyscallContext,
        object_request_wait_key(request_id),
        deadline_ns.map(Deadline::MonotonicNs),
        BlockedResume::RestartSyscall {
            nr: SYSCALL_NR_CAP_OBJECT,
            timeout_rax: STATUS_ETIMEDOUT,
        },
    ) {
        Ok(_) => handle_poll(frame),
        Err(message) => fatal_kernel_error(message),
    }
}

fn handle_service_next(frame: &mut SyscallContext) {
    if validate_user_writable_pointer_range(frame.rdx, OBJECT_SERVICE_REQUEST_BYTES as u64).is_err()
    {
        frame.rax = SYSCALL_EINVAL;
        return;
    }
    let holder = match current_holder() {
        Ok(holder) => holder,
        Err(_) => {
            frame.rax = SYSCALL_EACCES;
            return;
        }
    };
    if let Err(error) = authorize_service_role(frame.rsi) {
        log_deny(holder, OBJECT_SERVICE_ROLE_ID, 0, error);
        frame.rax = error.syscall_status();
        return;
    }
    // Before anything is served, so a refused deadline takes no work and fixes no mode.
    let deadline_ns = match decode_service_deadline(frame.r9, tsc_hz().is_some()) {
        Ok(deadline_ns) => deadline_ns,
        Err(status) => {
            frame.rax = status;
            return;
        }
    };
    #[cfg(feature = "slatefs-memory-self-test")]
    if crate::selftest::slatefs_feeder::service_next(holder.0, frame) {
        return;
    }
    // #710: `r9` says whether it takes session ends too; the frame (`rdx`, checked above)
    // and the staging area (`r10`, `r8`) are written by `session::serve_next`, which gives
    // back what it could not write.
    match session::serve_next(holder, frame.r9, frame.rdx, frame.r10, frame.r8) {
        Some(rax) => frame.rax = rax,
        None => match unserved_answer(stop_requested_for(holder), deadline_ns, monotonic_ns) {
            Some(rax) => frame.rax = rax,
            None => block_until_service_work(frame, deadline_ns),
        },
    }
    #[cfg(clean_slate_userspace_selftest = "slatefs-service")]
    {
        crate::selftest::slatefs_service::on_service_next(holder.0, frame.rax);
        crate::selftest::slatefs_load::on_service_next(frame);
    }
    #[cfg(feature = "slatefs-memory-self-test")]
    crate::selftest::slatefs_programs::on_service_next(frame);
}

/// Whether init has asked the instance `holder` to stop (#374).
fn stop_requested_for(holder: HolderId) -> bool {
    crate::service::control::with_service_lifecycle_controller(|controller| {
        matches!(controller.stop_deadline_for_pid(holder.0), Ok(Some(_)))
    })
}

/// The deadline in `r9` of `OBJECT_SUBOP_SERVICE_NEXT` (#550), in `monotonic_ns` time. `EINVAL`
/// for a mode byte that is no mode, and for a deadline without a calibrated clock.
fn decode_service_deadline(raw: u64, is_clock_calibrated: bool) -> Result<Option<u64>, u64> {
    let deadline_ns = ServiceNextArgs::decode(raw)
        .ok_or(SYSCALL_EINVAL)?
        .deadline_ns();
    if deadline_ns.is_some() && !is_clock_calibrated {
        return Err(SYSCALL_EINVAL);
    }
    Ok(deadline_ns)
}

/// What `SERVICE_NEXT` returns with nothing to hand; `None` to block. #374: a stop notice ends
/// the wait, `0` telling the service to finish and exit (requests still queued are served
/// first), and goes before a deadline that has passed.
fn unserved_answer(
    is_stopping: bool,
    deadline_ns: Option<u64>,
    now_ns: impl FnOnce() -> u64,
) -> Option<u64> {
    if is_stopping {
        Some(0)
    } else if deadline_passed(deadline_ns, now_ns) {
        Some(OBJECT_SERVICE_NEXT_TIMED_OUT)
    } else {
        None
    }
}

/// Wakes the storage service if it waits in `OBJECT_SUBOP_SERVICE_NEXT`, so it sees a stop
/// notice (#374). With no notice for it, it blocks again.
pub(crate) fn wake_object_service() {
    wake_all_registered(OBJECT_SERVICE_WORK_KEY);
}

/// Completes a staged request. A successful `READ_AT`'s `len` bytes at `src` (the service's
/// memory) go into the client's pinned buffer; a successful `WRITE_AT` moved the request's
/// whole length. Either way the pin is released.
fn complete_staged(
    request_id: u64,
    status: u64,
    op: u64,
    staged: StagedBytes,
    src: u64,
    len: u64,
) -> u64 {
    let moved = match (status, op) {
        (0, OBJECT_OP_READ_AT) => {
            if len > staged.len {
                return SYSCALL_EINVAL;
            }
            let copied =
                object_io::for_each_chunk(staged.buffer, staged.buffer_offset, len, |at, bytes| {
                    copy_from_user(bytes, src + at).map_err(|_| ())
                });
            if copied.is_err() {
                return SYSCALL_EINVAL;
            }
            len
        }
        (0, _) => staged.len,
        _ => 0,
    };
    match queue_mut().service_complete_staged(request_id, status, moved) {
        Ok(buffer) => {
            if let Some(buffer) = buffer {
                object_io::unpin(buffer);
            }
            0
        }
        Err(error) => error.syscall_status(),
    }
}

/// Copies a staged `WRITE_AT`'s bytes from the client's pinned buffer into the storage
/// service's staging area at `staging` (`staging_len` bytes), in the service's own address
/// space: the service is the caller.
fn copy_buffer_to_staging(staged: StagedBytes, staging: u64, staging_len: u64) -> Result<(), ()> {
    if staged.len > staging_len
        || (staged.len > 0 && validate_user_writable_pointer_range(staging, staged.len).is_err())
    {
        return Err(());
    }
    object_io::for_each_chunk(
        staged.buffer,
        staged.buffer_offset,
        staged.len,
        |at, bytes| copy_to_user(staging + at, bytes).map_err(|_| ()),
    )
}

/// How a `SERVICE_NEXT` that blocked completes. With a deadline (#550) the timeout, too, runs
/// the syscall again: work or a stop notice that came after the deadline woke the service and
/// before it ran is answered first ([`unserved_answer`]).
const fn service_wait_resume(deadline_ns: Option<u64>) -> BlockedResume {
    match deadline_ns {
        None => BlockedResume::RestartSyscall {
            nr: SYSCALL_NR_CAP_OBJECT,
            timeout_rax: SYSCALL_EINVAL,
        },
        Some(_) => BlockedResume::RetrySyscall {
            nr: SYSCALL_NR_CAP_OBJECT,
        },
    }
}

/// An empty queue blocks the storage service on [`OBJECT_SERVICE_WORK_KEY`] until its
/// deadline, if it gave one; the restarted syscall dequeues the request that woke it, and
/// keeps the deadline, which is absolute. Syscalls run
/// with interrupts masked, so a submit cannot slip in between the empty check and
/// the block. The deadline lives in the waiter's own entry, which a wake, the expiry and the
/// service's teardown each free, so none outlasts the wait.
fn block_until_service_work(frame: &mut SyscallContext, deadline_ns: Option<u64>) {
    #[cfg(clean_slate_userspace_selftest = "slatefs-service")]
    crate::selftest::slatefs_service::on_service_wait(deadline_ns);
    match block_current_thread_with_resume(
        frame as *mut SyscallContext,
        OBJECT_SERVICE_WORK_KEY,
        deadline_ns.map(Deadline::MonotonicNs),
        service_wait_resume(deadline_ns),
    ) {
        Ok(_) => handle_service_next(frame),
        Err(message) => fatal_kernel_error(message),
    }
}

/// Whether the storage service `pid` waits in `SERVICE_NEXT` now: not one that was woken and has
/// not run yet.
#[cfg(clean_slate_userspace_selftest = "slatefs-service")]
pub(crate) fn service_waits_for_work(pid: u64) -> bool {
    crate::sched::wait::has_waiter_where(pid, |key| key == OBJECT_SERVICE_WORK_KEY)
}

/// [`ObjectRequestQueue::has_pending`] of the kernel's queue, for the process `pid`.
#[cfg(clean_slate_userspace_selftest = "slatefs-service")]
pub(crate) fn client_waits(pid: u64) -> bool {
    queue_mut().has_pending(HolderId(pid))
}

/// The submits refused so far for want of a slot, and for want of a session.
#[cfg(clean_slate_userspace_selftest = "slatefs-service")]
pub(crate) fn refused_submits() -> (u64, u64) {
    let refused = Busy::ALL.iter().zip(queue_mut().busy);
    refused.fold((0, 0), |(slots, sessions), (busy, count)| match busy {
        Busy::Sessions => (slots, sessions + count),
        _ => (slots + count, sessions),
    })
}

fn handle_service_complete(frame: &mut SyscallContext) {
    let request_id = frame.rdx;
    let status = frame.r10;
    // #710: the role is checked first, so every completion the service makes counts as done
    // for a session end waiting on it, even one the checks below refuse (the request may have
    // been reclaimed with its client, and its output be larger than a v1 payload).
    let holder = match current_holder() {
        Ok(holder) => holder,
        Err(_) => {
            frame.rax = SYSCALL_EACCES;
            return;
        }
    };
    if let Err(error) = authorize_service_role(frame.rsi) {
        log_deny(holder, OBJECT_SERVICE_ROLE_ID, 0, error);
        frame.rax = error.syscall_status();
        return;
    }
    #[cfg(feature = "slatefs-memory-self-test")]
    if crate::selftest::slatefs_feeder::service_complete(frame) {
        return;
    }
    queue_mut().sessions.request_done(request_id);
    #[cfg(clean_slate_userspace_selftest = "slatefs-service")]
    {
        crate::selftest::slatefs_service::on_service_complete();
        crate::selftest::slatefs_load::on_service_complete(frame);
    }
    let len = match usize::try_from(frame.r9) {
        Ok(len) => len,
        Err(_) => {
            frame.rax = SYSCALL_EINVAL;
            return;
        }
    };
    let staged = queue_mut().in_service_staged(request_id);
    let max = if staged.is_some() {
        OBJECT_MAX_BUFFER_PAYLOAD_BYTES
    } else {
        OBJECT_MAX_PAYLOAD_BYTES
    };
    if len > max {
        frame.rax = SYSCALL_EINVAL;
        return;
    }
    if len > 0 && validate_user_pointer_range(frame.r8, frame.r9).is_err() {
        frame.rax = SYSCALL_EINVAL;
        return;
    }
    if let Some((OBJECT_OP_V2_REQUEST, _)) = staged {
        let src = frame.r8;
        frame.rax = v2::complete_v2(request_id, status, len as u64, |at, out| {
            copy_from_user(out, src + at).map_err(|_| ())
        });
        return;
    }
    if let Some((op, staged)) = staged {
        frame.rax = complete_staged(request_id, status, op, staged, frame.r8, len as u64);
        return;
    }
    let mut payload = [0u8; OBJECT_MAX_PAYLOAD_BYTES];
    if len > 0 && copy_from_user(&mut payload[..len], frame.r8).is_err() {
        frame.rax = SYSCALL_EINVAL;
        return;
    }
    match queue_mut().service_complete(request_id, status, &payload[..len]) {
        Ok(()) => {
            frame.rax = 0;
            // #578: a queued start whose load waits on this read may take its next step.
            #[cfg(clean_slate_native_spawn)]
            crate::service::native_spawn::on_loader_request_done(request_id);
        }
        Err(error) => frame.rax = error.syscall_status(),
    }
}

/// `OBJECT_SUBOP_RECORD_ACCESS` (#409): the storage service reports the first access per
/// (app, object, mode) of the request it is serving, and (#410) with `r9` the accesses of that
/// (app, object, mode) since its last report, this one included (0 is read as 1). A repeat
/// report must come with a request of the same (app, object, mode), so the service cannot
/// report accesses no request made. The kernel checks the access fits the
/// request ([`ObjectRequestQueue::access_facts`]) and records it with the app it attested at
/// submit, charged to the client, so the client's ring budget bounds what the service can
/// make the log hold about it.
fn handle_record_access(frame: &mut SyscallContext) {
    let holder = match current_holder() {
        Ok(holder) => holder,
        Err(_) => {
            frame.rax = SYSCALL_EACCES;
            return;
        }
    };
    if let Err(error) = authorize_service_role(frame.rsi) {
        log_deny(holder, OBJECT_SERVICE_ROLE_ID, 0, error);
        frame.rax = error.syscall_status();
        return;
    }
    let (request_id, object) = (frame.rdx, frame.r10);
    let mode = u8::try_from(frame.r8).ok().and_then(FileAccess::from_u8);
    let facts = mode.and_then(|mode| queue_mut().access_facts(request_id, object, mode));
    let (Some(mode), Some(facts)) = (mode, facts) else {
        frame.rax = SYSCALL_EINVAL;
        return;
    };
    let count = u32::try_from(frame.r9.max(1)).unwrap_or(u32::MAX);
    let names = queue_mut().access_name_words(request_id, mode);
    record_access_and_name(
        file_access_event(facts, object, mode, count),
        facts,
        names.as_ref(),
        &mut super::audit::record_kept,
    );
    frame.rax = 0;
}

/// #625: writes a file access record, then (when the ring kept it) the name records `names`
/// encodes, through `record_kept`, one after another and nothing else between. A reader pairs
/// the name records with the access record by that adjacency (consecutive sequences, same
/// client and app). Nothing else can come between them: this runs inside one
/// `OBJECT_SUBOP_RECORD_ACCESS` syscall, which neither blocks nor yields, on the kernel's one
/// CPU, with interrupts masked for the whole syscall (`IA32_FMASK` clears `IF` on entry,
/// `syscall::SYSCALL_ENTRY_RFLAGS_MASK`), so no interrupt handler, other thread or other
/// syscall writes to the ring in between. A name record after an access record the ring did
/// not keep would pair with nothing, so none is written then.
fn record_access_and_name(
    access: AuditEvent,
    facts: AccessFacts,
    names: Option<&FileNameWords>,
    record_kept: &mut impl FnMut(AuditEvent) -> bool,
) {
    if !record_kept(access) {
        return;
    }
    if let Some(words) = names {
        let (events, count) = file_name_events(facts, words);
        for event in &events[..count] {
            record_kept(*event);
        }
    }
}

/// #625: the name records of a file access: access records of class `PersistentObject`
/// charged to the client, with its app and phase `FILE_ACCESS_PHASE_NAME`, each carrying a
/// chunk of the name `words` encodes. They name no file and no directory: a reader takes them
/// as the name of the file the access record right before them names.
fn file_name_events(
    facts: AccessFacts,
    words: &FileNameWords,
) -> (
    [AuditEvent; clean_slate_native_abi::object::FILE_NAME_MAX_RECORDS],
    usize,
) {
    let (words, count) = words;
    let events = words.map(|(resource, detail, chunk)| {
        AccessRecord::new(
            facts.client,
            facts.app,
            ResourceClass::PersistentObject,
            resource,
            Rights::WRITE,
            FILE_ACCESS_PHASE_NAME,
        )
        .with_detail(detail)
        .with_count(chunk)
        .into_event()
    });
    (events, *count)
}

/// `OBJECT_SUBOP_REPORT_REPEATS_LOST` (#623): the storage service reports repeat accesses its
/// full ledger gave up before reporting them. The authority is the access report's, checked
/// the same way: the object service role (the check audited, a refusal logged), and an access
/// that fits the request it is serving ([`repeats_lost_event`]). The kernel writes the record,
/// charged to the service itself: it names no app, file or directory, since the kernel cannot
/// attest whose repeats they were. `0` only when the ring kept the record (`ENOSPC` when it
/// did not), so the service reports the count again rather than lose it.
fn handle_report_repeats_lost(frame: &mut SyscallContext) {
    let holder = match current_holder() {
        Ok(holder) => holder,
        Err(_) => {
            frame.rax = SYSCALL_EACCES;
            return;
        }
    };
    if let Err(error) = authorize_service_role(frame.rsi) {
        log_deny(holder, OBJECT_SERVICE_ROLE_ID, 0, error);
        frame.rax = error.syscall_status();
        return;
    }
    let report = LostReport {
        role: frame.rsi,
        request_id: frame.rdx,
        object: frame.r10,
        mode: frame.r8,
        count: frame.r9,
    };
    let decided = super::with_capability_space(|table| {
        repeats_lost_event(table, queue_mut(), holder, report)
    });
    // `0` only when the ring kept the record.
    let event = match decided {
        Ok(event) => event,
        Err(status) => {
            frame.rax = status;
            return;
        }
    };
    frame.rax = if super::audit::record_kept(event) {
        0
    } else {
        SYSCALL_ENOSPC
    };
}

/// The registers of an `OBJECT_SUBOP_REPORT_REPEATS_LOST` call (#623).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LostReport {
    /// The caller's service role handle.
    role: u64,
    request_id: u64,
    /// An access of the request, as an access report names it.
    object: u64,
    mode: u64,
    /// Repeats lost; 0 is no report.
    count: u64,
}

/// #623: the record of `service`'s report of lost repeats, if it stands. Refused: a holder
/// without the object service role (`EACCES`); a zero count, or an access that does not fit
/// the in-service request exactly as an access report must
/// ([`ObjectRequestQueue::access_facts`]), or a second report with the same request
/// ([`ObjectRequestQueue::take_lost_report`]) (`EINVAL`). The record: a `PersistentObject` access
/// record charged to `service`, with app 0, object 0 and no directory, phase
/// `FILE_ACCESS_PHASE_REPEATS_LOST` and the count saturated at `u32::MAX`. The request's own
/// facts (its client, app and directory) are not written: the lost repeats need not be that
/// client's.
fn repeats_lost_event<const N: usize>(
    table: &CapabilityTable<N>,
    queue: &mut ObjectRequestQueue,
    service: HolderId,
    report: LostReport,
) -> Result<AuditEvent, u64> {
    let role = CapabilityHandle::decode(report.role).map_err(|_| SYSCALL_EACCES)?;
    table
        .authorize(
            service,
            role,
            ResourceRef::object(OBJECT_SERVICE_ROLE_ID),
            Rights::INSPECT,
        )
        .map_err(|_| SYSCALL_EACCES)?;
    let mode = u8::try_from(report.mode)
        .ok()
        .and_then(FileAccess::from_u8)
        .ok_or(SYSCALL_EINVAL)?;
    if report.count == 0 {
        return Err(SYSCALL_EINVAL);
    }
    if !queue.take_lost_report(report.request_id, report.object, mode) {
        return Err(SYSCALL_EINVAL);
    }
    Ok(AccessRecord::new(
        service,
        0,
        ResourceClass::PersistentObject,
        0,
        Rights::empty(),
        FILE_ACCESS_PHASE_REPEATS_LOST,
    )
    .with_count(u32::try_from(report.count).unwrap_or(u32::MAX))
    .into_event())
}

/// `OBJECT_SUBOP_RECORD_APP` (#561): the storage service reports that the request it is
/// serving installed or removed an app (`clean_slate_native_abi::apps`). The role check is
/// audited as every service-role use is; [`record_app_report`] makes the decision and builds
/// the records, which are then written charged to the client.
fn handle_record_app(frame: &mut SyscallContext) {
    let holder = match current_holder() {
        Ok(holder) => holder,
        Err(_) => {
            frame.rax = SYSCALL_EACCES;
            return;
        }
    };
    if let Err(error) = authorize_service_role(frame.rsi) {
        log_deny(holder, OBJECT_SERVICE_ROLE_ID, 0, error);
        frame.rax = error.syscall_status();
        return;
    }
    let mut bytes = [0u8; apps::INSTALL_RECORD_BYTES];
    if validate_user_pointer_range(frame.r9, bytes.len() as u64).is_err()
        || copy_from_user(&mut bytes, frame.r9).is_err()
    {
        frame.rax = SYSCALL_EINVAL;
        return;
    }
    let report = AppReport {
        role: frame.rsi,
        request_id: frame.rdx,
        object: frame.r10,
        kind: frame.r8,
    };
    let decided = super::with_capability_space(|table| {
        record_app_report(table, queue_mut(), holder, report, &bytes)
    });
    match decided {
        Ok((events, count)) => {
            for event in &events[..count] {
                super::audit::record(*event);
            }
            frame.rax = 0;
        }
        Err(status) => frame.rax = status,
    }
}

/// The registers of an `OBJECT_SUBOP_RECORD_APP` call (#561).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AppReport {
    /// The caller's service role handle.
    role: u64,
    request_id: u64,
    /// The `NAME.app` file's store id.
    object: u64,
    /// `APP_RECORD_INSTALLED` or `APP_RECORD_REMOVED`.
    kind: u64,
}

/// #561: whether `holder`'s report of an install or removal stands, and its records. Refused:
/// a holder without the object service role (`EACCES`); an unknown kind, bytes that are no
/// install record, a reserved name, an install that is not a version 2 record, or a report
/// that does not fit the request in service ([`ObjectRequestQueue::take_app_record_facts`]:
/// the apps folder's capability, the very write or a removal, once per request) (`EINVAL`).
fn record_app_report<const N: usize>(
    table: &CapabilityTable<N>,
    queue: &mut ObjectRequestQueue,
    holder: HolderId,
    report: AppReport,
    bytes: &[u8; apps::INSTALL_RECORD_BYTES],
) -> Result<([AuditEvent; apps::APP_AUDIT_MAX_RECORDS], usize), u64> {
    let role = CapabilityHandle::decode(report.role).map_err(|_| SYSCALL_EACCES)?;
    table
        .authorize(
            holder,
            role,
            ResourceRef::object(OBJECT_SERVICE_ROLE_ID),
            Rights::INSPECT,
        )
        .map_err(|_| SYSCALL_EACCES)?;
    let removed = match report.kind {
        apps::APP_RECORD_INSTALLED => false,
        apps::APP_RECORD_REMOVED => true,
        _ => return Err(SYSCALL_EINVAL),
    };
    let record = apps::InstallRecord::decode(bytes)
        .ok()
        .filter(|record| !apps::reserved_app_name(record.name()))
        // A new install is always version 2: it states the memory approved (#563).
        .filter(|_| removed || bytes[8] == apps::INSTALL_RECORD_VERSION)
        .ok_or(SYSCALL_EINVAL)?;
    let facts = queue
        .take_app_record_facts(report.request_id, report.object, removed, bytes)
        .ok_or(SYSCALL_EINVAL)?;
    Ok(app_audit_events(facts, &record, removed))
}

/// The audit records of an install or removal of `record` (#561): access records of class
/// `PersistentObject` charged to the client, in the phases and words
/// `clean_slate_native_abi::apps::app_audit_words` gives, recorded one after another.
fn app_audit_events(
    facts: AccessFacts,
    record: &apps::InstallRecord,
    removed: bool,
) -> ([AuditEvent; apps::APP_AUDIT_MAX_RECORDS], usize) {
    let (words, count) = apps::app_audit_words(record, removed);
    let mut events = [AuditEvent::new(
        AuditKind::Access,
        facts.client,
        ResourceRef::object(0),
        Rights::WRITE,
    ); apps::APP_AUDIT_MAX_RECORDS];
    for (event, (phase, resource, detail, words_count)) in events.iter_mut().zip(words) {
        *event = AccessRecord::new(
            facts.client,
            facts.app,
            ResourceClass::PersistentObject,
            resource,
            Rights::WRITE,
            phase,
        )
        .with_detail(detail)
        .with_count(words_count)
        .into_event();
        // #561 review M3: a lane of their own, which the installer's other records never
        // reach.
        event.flags = AUDIT_FLAG_INSTALL;
    }
    (events, count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clean_slate_capability::{CapabilityHandle, CapabilityTable, Provenance};
    use clean_slate_service_fixtures::{
        OBJECT_STATUS_NOT_FOUND, OBJECT_STATUS_STORE_ERROR, OBJECT_STATUS_TOO_LARGE,
    };

    fn grant_read(table: &mut CapabilityTable<8>, holder: HolderId, object_id: u64) -> u64 {
        table
            .grant(
                holder,
                ResourceRef::object(object_id),
                Rights::READ,
                Provenance::root(holder),
            )
            .expect("grant")
            .encode()
    }

    fn grant_write_read(table: &mut CapabilityTable<8>, holder: HolderId, object_id: u64) -> u64 {
        table
            .grant(
                holder,
                ResourceRef::object(object_id),
                Rights::READ.union(Rights::WRITE),
                Provenance::root(holder),
            )
            .expect("grant")
            .encode()
    }

    fn authorize_submit(
        table: &CapabilityTable<8>,
        holder: HolderId,
        handle: u64,
        object_id: u64,
        op: u64,
    ) -> Result<(), CapabilityError> {
        let required = required_rights(op).ok_or(CapabilityError::InvalidHandle)?;
        let decoded = CapabilityHandle::decode(handle)?;
        let record =
            table.authorize_class(holder, decoded, ResourceClass::PersistentObject, required)?;
        if record.resource.id != object_id {
            return Err(CapabilityError::WrongResource);
        }
        Ok(())
    }

    #[test]
    fn delete_needs_the_write_right() {
        let mut table = CapabilityTable::<8>::new();
        let client = HolderId(3);
        let read_only = grant_read(&mut table, client, 7);
        assert_eq!(
            authorize_submit(&table, client, read_only, 7, OBJECT_OP_DELETE),
            Err(CapabilityError::MissingRight)
        );
        let read_write = grant_write_read(&mut table, client, 8);
        assert!(authorize_submit(&table, client, read_write, 8, OBJECT_OP_DELETE).is_ok());
        assert_eq!(required_rights(OBJECT_OP_DELETE), Some(Rights::WRITE));
        assert_eq!(required_rights(99), None);
    }

    /// #409, #509: the service sees the attested app and directory, and may record an access
    /// only of what the request touches, through a folder directory, by store id.
    #[test]
    fn access_records_fit_the_request_in_service() {
        let home = directory::HOME_DIRECTORY_ID;
        let file = directory::FOLDER_ID_BASE + 12;
        let mut queue = ObjectRequestQueue::new();
        // #649: one request outstanding per client.
        let (client, creator) = (HolderId(3), HolderId(4));
        let read = queue.submit(client, OBJECT_OP_READ, file, 0, &[]).unwrap();
        queue.set_origin(read, 0x21, home);
        let create = queue
            .submit_native_at(creator, OBJECT_OP_CREATE_FILE, home, 0, 0, b"note")
            .unwrap();
        queue.set_origin(create, 0x21, home);
        let audit = 0x004F_0000;
        // #665: two client slots; the request through the audit store is the audit service's,
        // in the slot kept for it.
        queue.set_audit_service(HolderId(5));
        let unledgered = queue
            .submit(HolderId(5), OBJECT_OP_READ, audit + 1, 0, &[])
            .unwrap();
        queue.set_origin(unledgered, 0x30, audit);

        // Pending, not yet in service: nothing to record.
        assert_eq!(queue.access_facts(read, file, FileAccess::Read), None);
        let first = queue.service_next().unwrap();
        assert_eq!((first.app, first.directory), (0x21, home));
        let facts = AccessFacts {
            client,
            app: 0x21,
            directory: home,
        };
        assert_eq!(
            queue.access_facts(read, file, FileAccess::Read),
            Some(facts)
        );
        // Another object, even in the same folder, is not this read's.
        assert_eq!(queue.access_facts(read, file + 1, FileAccess::Read), None);

        queue.service_next().unwrap();
        // A create names the new child, a store id, as a create and nothing else.
        assert_eq!(
            queue.access_facts(create, file + 4, FileAccess::Create),
            Some(AccessFacts {
                client: creator,
                ..facts
            })
        );
        for mode in [FileAccess::Delete, FileAccess::Rename, FileAccess::Write] {
            assert_eq!(queue.access_facts(create, file + 4, mode), None);
        }
        // Never a fixed id: home's old table entries are nothing the service may name.
        assert_eq!(
            queue.access_facts(
                create,
                directory::entry_object_id(home, 0),
                FileAccess::Create
            ),
            None
        );

        // A service's own store is never recorded.
        let third = queue.service_next().unwrap();
        assert_eq!((third.app, third.directory), (0x30, audit));
        assert_eq!(
            queue.access_facts(unledgered, audit + 1, FileAccess::Read),
            None
        );

        // A request without a directory capability carries none.
        queue.service_complete(read, 0, &[]).unwrap();
        assert_eq!(queue.poll(client, read, &mut []), Ok(0));
        let plain = queue.submit(client, OBJECT_OP_READ, 9, 0, &[]).unwrap();
        let plain_request = queue.service_next().unwrap();
        assert_eq!(plain_request.request_id, plain);
        assert_eq!(plain_request.directory, OBJECT_NO_DIRECTORY);
        assert_eq!(queue.access_facts(plain, 9, FileAccess::Read), None);
    }

    /// #623: a report of lost repeats stands only from the object service role, only with an
    /// access that fits a request in service (the access report's own check), only with a
    /// count, and once per request; its record is the service's own, names no app, file or
    /// directory, and saturates.
    #[test]
    fn repeats_lost_reports_need_the_service_role_and_a_request_in_service() {
        let home = directory::HOME_DIRECTORY_ID;
        let file = directory::FOLDER_ID_BASE + 12;
        let (client, service, intruder) = (HolderId(3), HolderId(2), HolderId(9));
        let mut table = CapabilityTable::<8>::new();
        let role = table
            .grant(
                service,
                ResourceRef::object(OBJECT_SERVICE_ROLE_ID),
                Rights::INSPECT,
                Provenance::root(service),
            )
            .unwrap()
            .encode();
        let mut queue = ObjectRequestQueue::new();
        let read = queue.submit(client, OBJECT_OP_READ, file, 0, &[]).unwrap();
        queue.set_origin(read, 0x21, home);
        let audit = 0x004F_0000;
        // #649: one request outstanding per client. #665: two client slots; the request
        // through the audit store is the audit service's, in the slot kept for it.
        queue.set_audit_service(HolderId(4));
        let unledgered = queue
            .submit(HolderId(4), OBJECT_OP_READ, audit + 1, 0, &[])
            .unwrap();
        queue.set_origin(unledgered, 0x30, audit);
        let other = queue
            .submit(HolderId(5), OBJECT_OP_READ, file, 0, &[])
            .unwrap();
        queue.set_origin(other, 0x21, home);
        let report = |request_id, object, count| LostReport {
            role,
            request_id,
            object,
            mode: u64::from(FileAccess::Read.as_u8()),
            count,
        };
        // Pending, not in service: refused.
        assert_eq!(
            repeats_lost_event(&table, &mut queue, service, report(read, file, 3)),
            Err(SYSCALL_EINVAL)
        );
        queue.service_next().unwrap();
        // Not the role's holder: refused, whatever it names.
        assert_eq!(
            repeats_lost_event(&table, &mut queue, intruder, report(read, file, 3)),
            Err(SYSCALL_EACCES)
        );
        assert_eq!(
            repeats_lost_event(
                &table,
                &mut queue,
                service,
                LostReport {
                    role: 0,
                    ..report(read, file, 3)
                }
            ),
            Err(SYSCALL_EACCES)
        );
        // An access the request did not make, a mode that is none, or nothing lost: refused,
        // and none of them uses the request's one report up.
        assert_eq!(
            repeats_lost_event(&table, &mut queue, service, report(read, file + 1, 3)),
            Err(SYSCALL_EINVAL)
        );
        for mode in [5, 99, u64::MAX] {
            assert_eq!(
                repeats_lost_event(
                    &table,
                    &mut queue,
                    service,
                    LostReport {
                        mode,
                        ..report(read, file, 3)
                    }
                ),
                Err(SYSCALL_EINVAL)
            );
        }
        assert_eq!(
            repeats_lost_event(&table, &mut queue, service, report(read, file, 0)),
            Err(SYSCALL_EINVAL)
        );
        let event = repeats_lost_event(&table, &mut queue, service, report(read, file, 3)).unwrap();
        let record = AccessRecord::from_event(&event).unwrap();
        assert_eq!(
            record,
            AccessRecord::new(
                service,
                0,
                ResourceClass::PersistentObject,
                0,
                Rights::empty(),
                FILE_ACCESS_PHASE_REPEATS_LOST
            )
            .with_count(3)
        );
        assert_eq!(event.charged_holder(), service, "the service's own row");
        assert_eq!(event.flags, 0);
        // Once per request: the same request cannot be replayed for another record.
        assert_eq!(
            repeats_lost_event(&table, &mut queue, service, report(read, file, 3)),
            Err(SYSCALL_EINVAL)
        );
        // A request the ledger never records (a service's own store) carries none.
        queue.service_next().unwrap();
        assert_eq!(
            repeats_lost_event(
                &table,
                &mut queue,
                service,
                report(unledgered, audit + 1, 3)
            ),
            Err(SYSCALL_EINVAL)
        );
        // Another request in service may carry one; its count saturates.
        queue.service_next().unwrap();
        let saturated =
            repeats_lost_event(&table, &mut queue, service, report(other, file, u64::MAX));
        assert_eq!(saturated.unwrap().count, u32::MAX);
        // Completed: no longer in service.
        queue.service_complete(read, 0, &[]).unwrap();
        assert_eq!(
            repeats_lost_event(&table, &mut queue, service, report(read, file, 3)),
            Err(SYSCALL_EINVAL)
        );
    }

    /// The reports a looping storage service makes, recorded in `log` with the role check
    /// before each, as the handler does.
    fn flood_lost_reports(
        log: &mut clean_slate_capability::BoundedAuditLog<256>,
        service: HolderId,
    ) {
        use clean_slate_capability::event_for;
        let role_use = event_for(
            0,
            service,
            ResourceRef::object(OBJECT_SERVICE_ROLE_ID),
            Rights::INSPECT,
            CapabilityHandle::INVALID,
            0,
            Ok(()),
        );
        let lost = AccessRecord::new(
            service,
            0,
            ResourceClass::PersistentObject,
            0,
            Rights::empty(),
            FILE_ACCESS_PHASE_REPEATS_LOST,
        )
        .into_event();
        for _ in 0..1000 {
            log.record_event(role_use);
            log.record_event(lost);
        }
    }

    fn held_records(log: &clean_slate_capability::BoundedAuditLog<256>) -> Vec<AuditEvent> {
        let mut out = [AuditEvent::new(
            AuditKind::Lost,
            HolderId::KERNEL,
            ResourceRef::object(0),
            Rights::empty(),
        ); 256];
        let (read, _) = log.read_from(0, &mut out);
        out[..read]
            .iter()
            .filter(|event| event.kind != AuditKind::Lost)
            .copied()
            .collect()
    }

    /// #623 with #504: a looping storage service (once per request in service, but with as many
    /// requests as it likes) holds at most its own ledger budget of lost-repeats records, and
    /// with room in the ring pushes out no other holder's records; its role checks between
    /// them merge into one record (the ring looks past access records).
    #[test]
    fn a_flood_of_lost_reports_stays_in_the_services_own_budget() {
        use clean_slate_capability::{event_for, BoundedAuditLog, AUDIT_LEDGER_BUDGET};
        let (client, service, other) = (HolderId(3), HolderId(2), HolderId(5));
        let file = directory::FOLDER_ID_BASE + 12;
        let mut log = BoundedAuditLog::<256>::new();
        // Others' records first: a client's file access and another holder's use.
        let facts = AccessFacts {
            client,
            app: 0x21,
            directory: directory::HOME_DIRECTORY_ID,
        };
        log.record_event(file_access_event(facts, file, FileAccess::Read, 1));
        log.record_event(event_for(
            0,
            other,
            ResourceRef::object(7),
            Rights::READ,
            CapabilityHandle::INVALID,
            0,
            Ok(()),
        ));
        flood_lost_reports(&mut log, service);
        let held = held_records(&log);
        let lost_records = held
            .iter()
            .filter(|event| event.charged_holder() == service && event.kind == AuditKind::Access)
            .count();
        assert!(lost_records <= AUDIT_LEDGER_BUDGET, "{lost_records}");
        let role_records: Vec<_> = held
            .iter()
            .filter(|event| event.charged_holder() == service && event.kind == AuditKind::Authorize)
            .collect();
        assert_eq!(role_records.len(), 1, "the role checks merge");
        assert_eq!(role_records[0].count, 1000);
        assert!(held
            .iter()
            .any(|event| event.charged_holder() == client && event.kind == AuditKind::Access));
        assert!(held.iter().any(|event| event.charged_holder() == other));
    }

    /// #623 with #504, review L2: on a ring already full of other holders' unread records, the
    /// flood is under the same fair-share rule as any holder's: it takes at most its own ledger
    /// budget (and one merged role record) from the others, never more.
    #[test]
    fn a_flood_of_lost_reports_on_a_full_ring_takes_only_a_fair_share() {
        use clean_slate_capability::{event_for, BoundedAuditLog, AUDIT_LEDGER_BUDGET};
        let service = HolderId(2);
        let mut log = BoundedAuditLog::<256>::new();
        // Four holders, 64 distinct uses each: the ring is full.
        for holder in 10..14u64 {
            for object in 0..64u64 {
                log.record_event(event_for(
                    0,
                    HolderId(holder),
                    ResourceRef::object(1000 + object),
                    Rights::READ,
                    CapabilityHandle::INVALID,
                    0,
                    Ok(()),
                ));
            }
        }
        assert_eq!(held_records(&log).len(), 256);
        flood_lost_reports(&mut log, service);
        let held = held_records(&log);
        let others = held
            .iter()
            .filter(|event| event.charged_holder() != service)
            .count();
        let services = held.len() - others;
        assert!(services <= AUDIT_LEDGER_BUDGET + 1, "{services}");
        assert!(others >= 256 - (AUDIT_LEDGER_BUDGET + 1), "{others}");
    }

    /// #623, review L3: the sub-operation reaches its handler (a caller that is no process is
    /// refused there, not answered `ENOSYS`), and the handler checks the service role through
    /// the audited `authorize_service_role`, logging a refusal, before anything else decides,
    /// and answers from whether the ring kept the record.
    #[test]
    fn the_repeats_lost_subop_reaches_a_handler_that_audits_the_role() {
        let mut frame = poll_frame(0);
        frame.rdi = OBJECT_SUBOP_REPORT_REPEATS_LOST;
        handle_syscall(&mut frame);
        assert_eq!(frame.rax, SYSCALL_EACCES);
        let code = include_str!("object.rs");
        let body = code
            .split("fn handle_report_repeats_lost(")
            .nth(1)
            .unwrap()
            .split("struct LostReport")
            .next()
            .unwrap();
        let role = body
            .find("authorize_service_role(frame.rsi)")
            .expect("role check");
        let deny = body
            .find("log_deny(holder, OBJECT_SERVICE_ROLE_ID")
            .expect("refusal log");
        let decide = body.find("repeats_lost_event(").expect("decision");
        assert!(role < deny && deny < decide);
        assert!(body.contains("record_kept(event)"));
    }

    /// A version 2 record for `greeter` (#563), as the installer writes it.
    fn greeter_record(allowed: u64) -> [u8; apps::INSTALL_RECORD_BYTES] {
        apps::InstallRecord::new(b"greeter", 0x8001, [1, 2, 3], 0b110, allowed, 100, [7; 32])
            .unwrap()
            .with_memory(apps::ApprovedMemory {
                heap_pages: 2,
                stack_pages: 4,
            })
            .unwrap()
            .encode()
    }

    /// #561: an install or removal is reported only by the object service role, only for a
    /// request in service through the apps folder's capability that wrote exactly the reported
    /// record at offset 0 (install) or removed a file (remove), and once per request; it is
    /// written as an install's head and name records charged to the client, in the install
    /// lane.
    #[test]
    fn app_reports_need_the_service_role_and_fit_their_request_once() {
        let apps_folder = apps::APPS_DIRECTORY_ID;
        let home = directory::HOME_DIRECTORY_ID;
        let file = directory::FOLDER_ID_BASE + 20;
        let (client, service, intruder) = (HolderId(3), HolderId(2), HolderId(9));
        let record = greeter_record(1 << 1);
        let mut table = CapabilityTable::<8>::new();
        let role = table
            .grant(
                service,
                ResourceRef::object(OBJECT_SERVICE_ROLE_ID),
                Rights::INSPECT,
                Provenance::root(service),
            )
            .unwrap()
            .encode();
        let mut queue = ObjectRequestQueue::new();
        let write = queue
            .submit_native_at(client, OBJECT_OP_WRITE_AT, file, 0, 0, &record)
            .unwrap();
        queue.set_origin(write, 0x5401, apps_folder);
        // #649: one request outstanding per client.
        let remove = queue
            .submit_native_at(
                HolderId(4),
                OBJECT_OP_REMOVE,
                apps_folder,
                0,
                0,
                b"greeter.app",
            )
            .unwrap();
        queue.set_origin(remove, 0x5401, apps_folder);
        // #665: two client slots; the third request is the audit service's, in its own.
        queue.set_audit_service(HolderId(5));
        let in_home = queue
            .submit_native_at(HolderId(5), OBJECT_OP_WRITE_AT, file, 0, 0, &record)
            .unwrap();
        queue.set_origin(in_home, 0x5401, home);
        let report = |request_id, object, kind| AppReport {
            role,
            request_id,
            object,
            kind,
        };
        let installed = report(write, file, apps::APP_RECORD_INSTALLED);
        // Not in service yet.
        assert_eq!(
            record_app_report(&table, &mut queue, service, installed, &record).err(),
            Some(SYSCALL_EINVAL)
        );
        for _ in 0..3 {
            queue.service_next().unwrap();
        }
        // A holder without the object service role is refused, with its own handle or the
        // service's, and its attempt uses nothing up.
        for (holder, handle) in [(intruder, role), (intruder, 0), (client, role)] {
            assert_eq!(
                record_app_report(
                    &table,
                    &mut queue,
                    holder,
                    AppReport {
                        role: handle,
                        ..installed
                    },
                    &record
                )
                .err(),
                Some(SYSCALL_EACCES)
            );
        }
        // Other bytes than the request wrote; a version 1 record; another file.
        let mut v1 = apps::InstallRecord::decode(&record).unwrap();
        v1.memory = None;
        for (bytes, object) in [
            (greeter_record(0), file),
            (v1.encode(), file),
            (record, file + 1),
        ] {
            assert_eq!(
                record_app_report(
                    &table,
                    &mut queue,
                    service,
                    report(write, object, apps::APP_RECORD_INSTALLED),
                    &bytes
                )
                .err(),
                Some(SYSCALL_EINVAL)
            );
        }
        // Through home's capability, or as a removal of a write: no.
        assert!(record_app_report(
            &table,
            &mut queue,
            service,
            report(in_home, file, apps::APP_RECORD_INSTALLED),
            &record
        )
        .is_err());
        assert!(record_app_report(
            &table,
            &mut queue,
            service,
            report(write, file, apps::APP_RECORD_REMOVED),
            &record
        )
        .is_err());
        // The write itself: its records, once.
        let (events, count) =
            record_app_report(&table, &mut queue, service, installed, &record).unwrap();
        assert_eq!(count, 2);
        assert_eq!(
            record_app_report(&table, &mut queue, service, installed, &record).err(),
            Some(SYSCALL_EINVAL),
            "one report per request"
        );
        let head = AccessRecord::from_event(&events[0]).unwrap();
        assert_eq!((head.actor, head.app), (client, 0x5401));
        assert_eq!(head.class, ResourceClass::PersistentObject);
        let installed_record = apps::InstallRecord::decode(&record).unwrap();
        assert_eq!(
            apps::AppAudit::from_head(head.phase, head.resource_id, head.detail, head.count),
            Some(apps::AppAudit::of(&installed_record, false))
        );
        let name = AccessRecord::from_event(&events[1]).unwrap();
        assert_eq!(name.phase, apps::APP_AUDIT_PHASE_NAME);
        assert_eq!(
            &apps::app_audit_name_chunk(name.resource_id, name.detail)[..7],
            b"greeter"
        );
        assert!(events[..count]
            .iter()
            .all(|event| event.flags == AUDIT_FLAG_INSTALL && event.actor == client));
        // A removal may be of a version 1 record; never a fixed id.
        assert!(record_app_report(
            &table,
            &mut queue,
            service,
            report(remove, apps_folder, apps::APP_RECORD_REMOVED),
            &record
        )
        .is_err());
        assert!(record_app_report(
            &table,
            &mut queue,
            service,
            report(remove, file, apps::APP_RECORD_REMOVED),
            &v1.encode()
        )
        .is_ok());
        // An unknown kind.
        queue.service_complete(write, 0, &[]).unwrap();
        assert_eq!(queue.poll(client, write, &mut []), Ok(0));
        let fresh = queue
            .submit_native_at(client, OBJECT_OP_REMOVE, apps_folder, 0, 0, b"x.app")
            .unwrap();
        queue.set_origin(fresh, 0x5401, apps_folder);
        queue.service_next().unwrap();
        assert_eq!(
            record_app_report(&table, &mut queue, service, report(fresh, file, 2), &record).err(),
            Some(SYSCALL_EINVAL)
        );
    }

    /// #464: an app's access to its own state directory is never a user-file access: the
    /// storage service may record nothing for it, a table write included.
    #[test]
    fn app_state_requests_are_not_ledgered() {
        let state = directory::app_state_directory_id(0x5303);
        let entry = directory::entry_object_id(state, 0);
        let mut queue = ObjectRequestQueue::new();
        let client = HolderId(3);
        let read = queue.submit(client, OBJECT_OP_READ, entry, 0, &[]).unwrap();
        queue.set_origin(read, 0x5303, state);
        // #649: one request outstanding per client.
        let table = queue
            .submit_at(HolderId(4), OBJECT_OP_WRITE_AT, state, 0, 0, &[0; 4])
            .unwrap();
        queue.set_origin(table, 0x5303, state);
        assert_eq!(queue.service_next().unwrap().directory, state);
        assert_eq!(queue.access_facts(read, entry, FileAccess::Read), None);
        queue.service_next().unwrap();
        for mode in [FileAccess::Write, FileAccess::Create, FileAccess::Rename] {
            assert_eq!(queue.access_facts(table, state, mode), None);
            assert_eq!(queue.access_facts(table, entry, mode), None);
        }
    }

    #[test]
    fn a_file_access_event_is_an_access_record_charged_to_the_client() {
        let facts = AccessFacts {
            client: HolderId(12),
            app: 0x21,
            directory: directory::HOME_DIRECTORY_ID,
        };
        let entry = directory::HOME_DIRECTORY_ID + 2;
        let event = file_access_event(facts, entry, FileAccess::Rename, 1);
        assert_eq!(event.charged_holder(), HolderId(12));
        let record = AccessRecord::from_event(&event).unwrap();
        assert_eq!(
            (record.app, record.class, record.resource_id, record.detail),
            (
                0x21,
                ResourceClass::PersistentObject,
                entry,
                directory::HOME_DIRECTORY_ID
            )
        );
        assert_eq!(record.phase, FileAccess::Rename.as_u8());
        assert_eq!(record.requested, Rights::WRITE);
        let read = file_access_event(facts, entry, FileAccess::Read, 1);
        assert_eq!(read.requested, Rights::READ);
        // #410: a repeat report carries the accesses since the last one.
        let repeat = file_access_event(facts, entry, FileAccess::Read, 7);
        assert_eq!(AccessRecord::from_event(&repeat).unwrap().count, 7);
    }

    #[test]
    fn the_service_sees_the_capabilitys_epoch() {
        let mut queue = ObjectRequestQueue::new();
        let client = HolderId(3);
        queue
            .submit(client, OBJECT_OP_DELETE, 7, 0x42, &[])
            .unwrap();
        // #649: one request outstanding per client.
        queue
            .submit(HolderId(4), OBJECT_OP_READ, 8, 0, &[])
            .unwrap();
        let first = queue.service_next().unwrap();
        assert_eq!(
            (first.op, first.object_id, first.epoch),
            (OBJECT_OP_DELETE, 7, 0x42)
        );
        let second = queue.service_next().unwrap();
        assert_eq!((second.object_id, second.epoch), (8, 0));
    }

    #[test]
    fn the_service_sees_an_offset_ops_offset_and_length() {
        let mut queue = ObjectRequestQueue::new();
        let client = HolderId(3);
        queue
            .submit_at(client, OBJECT_OP_WRITE_AT, 7, 0, 0x2_d000, b"save")
            .unwrap();
        // #649: one request outstanding per client.
        queue
            .submit_at(HolderId(4), OBJECT_OP_READ_AT, 7, 0, 1024, &[0; 512])
            .unwrap();
        let write = queue.service_next().unwrap();
        assert_eq!(
            (write.op, write.offset, write.len, &write.payload[..4]),
            (OBJECT_OP_WRITE_AT, 0x2_d000, 4, &b"save"[..])
        );
        let read = queue.service_next().unwrap();
        assert_eq!(
            (read.op, read.offset, read.len),
            (OBJECT_OP_READ_AT, 1024, 512)
        );
    }

    #[test]
    fn offset_ops_need_the_same_rights_as_whole_object_ops() {
        assert_eq!(required_rights(OBJECT_OP_READ_AT), Some(Rights::READ));
        assert_eq!(required_rights(OBJECT_OP_WRITE_AT), Some(Rights::WRITE));
        assert_eq!(required_rights(OBJECT_OP_TRUNCATE), Some(Rights::WRITE));
        assert_eq!(required_rights(OBJECT_OP_COMMIT), Some(Rights::WRITE));
        assert!(native_submit_op(OBJECT_OP_WRITE));
        assert!(!native_submit_op(OBJECT_OP_WRITE_AT));
        assert!(!native_submit_op(OBJECT_OP_READ_AT));
        assert!(!native_submit_op(OBJECT_OP_TRUNCATE));
        assert!(!native_submit_op(OBJECT_OP_COMMIT));
    }

    fn decoded(op: u64, offset: u64, len: u64) -> ObjectSubmitAt {
        ObjectSubmitAt::decode(
            &ObjectSubmitAt {
                op,
                object_id: 7,
                offset,
                len,
                data: 0x4000_0000,
                ..Default::default()
            }
            .encode(),
        )
        .expect("decode")
    }

    #[test]
    fn native_offset_ops_need_their_rights() {
        let mut table = CapabilityTable::<8>::new();
        let client = HolderId(3);
        let read_only = grant_read(&mut table, client, 7);
        assert!(authorize_submit(&table, client, read_only, 7, OBJECT_OP_READ_AT).is_ok());
        for op in [OBJECT_OP_WRITE_AT, OBJECT_OP_TRUNCATE, OBJECT_OP_COMMIT] {
            assert_eq!(
                authorize_submit(&table, client, read_only, 7, op),
                Err(CapabilityError::MissingRight)
            );
        }
        let read_write = grant_write_read(&mut table, client, 8);
        for op in [
            OBJECT_OP_READ_AT,
            OBJECT_OP_WRITE_AT,
            OBJECT_OP_TRUNCATE,
            OBJECT_OP_COMMIT,
        ] {
            assert!(authorize_submit(&table, client, read_write, 8, op).is_ok());
            assert_eq!(
                authorize_submit(&table, client, read_write, 7, op),
                Err(CapabilityError::WrongResource)
            );
            assert_eq!(
                authorize_submit(&table, HolderId(4), read_write, 8, op),
                Err(CapabilityError::UnauthorizedHolder)
            );
        }
    }

    #[test]
    fn a_native_submit_at_queues_its_offset_length_and_epoch() {
        let mut queue = ObjectRequestQueue::new();
        let client = HolderId(3);
        for (submit, epoch) in [
            (decoded(OBJECT_OP_WRITE_AT, 0x8_0000, 4), 0x42),
            (decoded(OBJECT_OP_READ_AT, 0x8_0000, 512), 0x42),
            (decoded(OBJECT_OP_TRUNCATE, 0x10_0000, 0), 0),
            (decoded(OBJECT_OP_COMMIT, 0, 0), 0),
        ] {
            let payload = [0xAB; OBJECT_MAX_PAYLOAD_BYTES];
            queue
                .submit_native_at(
                    client,
                    submit.op,
                    submit.object_id,
                    epoch,
                    submit.offset,
                    &payload[..queued_len(&submit)],
                )
                .unwrap();
            let request = queue.service_next().unwrap();
            assert_eq!(
                (request.op, request.offset, request.len, request.epoch),
                (submit.op, submit.offset, queued_len(&submit) as u64, epoch)
            );
            queue.service_complete(request.request_id, 0, &[]).unwrap();
            assert_eq!(queue.poll(client, request.request_id, &mut []), Ok(0));
        }
        assert_eq!(decoded(OBJECT_OP_READ_AT, 0, 512).payload_len(), 0);
    }

    #[test]
    fn a_directory_capability_reaches_its_entries_only() {
        let directory_id = 0x5100_0000;
        let directory = ResourceRef::object(directory_id);
        let rw = Rights::READ.union(Rights::WRITE);
        let with_directory = rw.union(Rights::DIRECTORY);
        // Its own table, at the capability's epoch.
        let bound = ResourceRef {
            instance_generation: 9,
            ..directory
        };
        assert_eq!(object_epoch(bound, with_directory, directory_id), Ok(9));
        // Every entry, unbound.
        for slot in [0, directory::DIRECTORY_MAX_ENTRIES - 1] {
            let entry = directory::entry_object_id(directory_id, slot);
            assert_eq!(
                object_epoch(bound, with_directory, entry),
                Ok(clean_slate_service_fixtures::OBJECT_EPOCH_UNBOUND)
            );
            // A plain object capability on the table does not.
            assert_eq!(
                object_epoch(bound, rw, entry),
                Err(CapabilityError::WrongResource)
            );
        }
        // Nothing past the last entry, or before the table.
        for outside in [
            directory_id + directory::DIRECTORY_MAX_ENTRIES as u64 + 1,
            directory_id - 1,
        ] {
            assert_eq!(
                object_epoch(directory, with_directory, outside),
                Err(CapabilityError::WrongResource)
            );
        }
    }

    /// #414, #509: the home and Documents grants' capabilities (root `READ | WRITE |
    /// DIRECTORY` on the folder's fixed id) are folder directories: each reaches its own id and
    /// store ids, which the storage service checks are within it, and no fixed id, its old
    /// table entries and the other's fixed id included.
    #[test]
    fn the_home_and_documents_capabilities_reach_store_ids_only() {
        use directory::{entry_object_id, DOCUMENTS_DIRECTORY_ID, HOME_DIRECTORY_ID};
        let rights = Rights::READ.union(Rights::WRITE).union(Rights::DIRECTORY);
        let unbound = Ok(clean_slate_service_fixtures::OBJECT_EPOCH_UNBOUND);
        for id in [HOME_DIRECTORY_ID, DOCUMENTS_DIRECTORY_ID] {
            let resource = ResourceRef::object(id);
            assert_eq!(object_epoch(resource, rights, id), Ok(0));
            assert_eq!(object_epoch(resource, rights, FOLDER_A), unbound);
            for refused in [
                entry_object_id(HOME_DIRECTORY_ID, 0),
                entry_object_id(DOCUMENTS_DIRECTORY_ID, 3),
                HOME_DIRECTORY_ID ^ DOCUMENTS_DIRECTORY_ID ^ id,
                directory::app_state_directory_id(0x5303),
            ] {
                assert_eq!(
                    object_epoch(resource, rights, refused),
                    Err(CapabilityError::WrongResource),
                    "{refused:#x}"
                );
            }
            assert_eq!(folder_op_target(resource, OBJECT_OP_LIST, 0), Ok(()));
        }
    }

    /// #464: two rows holding `Grant::AppState` each get root `READ | WRITE | DIRECTORY` on
    /// their own state directory, the one their row id keys. Neither reaches the other's
    /// table or entries through its own capability, and neither can use the other's handle:
    /// the capability is the holder's, so naming the other's directory id gets nowhere.
    #[test]
    fn two_apps_state_directories_cannot_reach_each_other() {
        use clean_slate_service_fixtures::manifest::{
            Grant, DOCUMENTS_SERVICE_SPEC, MONITOR_SERVICE_SPEC,
        };
        use directory::{entry_object_id, DIRECTORY_MAX_ENTRIES};
        let rights = Rights::READ.union(Rights::WRITE).union(Rights::DIRECTORY);
        let mut monitor_row = MONITOR_SERVICE_SPEC;
        monitor_row.grants = &[Grant::Console, Grant::GraphicsAppRole, Grant::AppState];
        let documents_dir = DOCUMENTS_SERVICE_SPEC.app_state_directory().unwrap();
        let monitor_dir = monitor_row.app_state_directory().unwrap();
        assert_ne!(documents_dir, monitor_dir);

        let mut table = CapabilityTable::<8>::new();
        let (documents, monitor) = (HolderId(9), HolderId(10));
        let grant = |table: &mut CapabilityTable<8>, holder, id| {
            table
                .grant(
                    holder,
                    ResourceRef::object(id),
                    rights,
                    Provenance::root(holder),
                )
                .unwrap()
                .encode()
        };
        let documents_handle = grant(&mut table, documents, documents_dir);
        let monitor_handle = grant(&mut table, monitor, monitor_dir);
        let unbound = Ok(clean_slate_service_fixtures::OBJECT_EPOCH_UNBOUND);
        for (holder, handle, own, other) in [
            (documents, documents_handle, documents_dir, monitor_dir),
            (monitor, monitor_handle, monitor_dir, documents_dir),
        ] {
            let record = table
                .authorize_class(
                    holder,
                    CapabilityHandle::decode(handle).unwrap(),
                    ResourceClass::PersistentObject,
                    Rights::READ,
                )
                .unwrap();
            // Its own table and every entry.
            assert_eq!(
                object_epoch(record.resource, record.rights, own),
                Ok(record.resource.instance_generation)
            );
            for slot in 0..DIRECTORY_MAX_ENTRIES {
                assert_eq!(
                    object_epoch(record.resource, record.rights, entry_object_id(own, slot)),
                    unbound
                );
            }
            // Nothing of the other app's, nor of home or Documents.
            for refused in [
                other,
                entry_object_id(other, 0),
                entry_object_id(other, DIRECTORY_MAX_ENTRIES - 1),
                directory::HOME_DIRECTORY_ID,
                directory::DOCUMENTS_DIRECTORY_ID + 1,
            ] {
                assert_eq!(
                    object_epoch(record.resource, record.rights, refused),
                    Err(CapabilityError::WrongResource),
                    "{refused:#x}"
                );
            }
            assert!(directory::app_state_directory_of(other) != Some(own));
        }
        // The other app's handle is not a capability of this holder.
        for (holder, foreign) in [(documents, monitor_handle), (monitor, documents_handle)] {
            assert!(table
                .authorize_class(
                    holder,
                    CapabilityHandle::decode(foreign).unwrap(),
                    ResourceClass::PersistentObject,
                    Rights::READ,
                )
                .is_err());
        }
        // Nor does a holder without the grant reach either directory.
        let stranger = HolderId(11);
        for handle in [documents_handle, monitor_handle] {
            assert!(table
                .authorize_class(
                    stranger,
                    CapabilityHandle::decode(handle).unwrap(),
                    ResourceClass::PersistentObject,
                    Rights::READ,
                )
                .is_err());
        }
    }

    const PROBE_FOLDER: u64 = directory::STORAGE_PROBE_FOLDER_ID;
    const FOLDER_A: u64 = directory::FOLDER_ID_BASE + 5;

    fn grant_folder(
        table: &mut CapabilityTable<32>,
        holder: HolderId,
        id: u64,
        rights: Rights,
    ) -> u64 {
        table
            .grant(
                holder,
                ResourceRef::object(id),
                rights,
                Provenance::root(holder),
            )
            .unwrap()
            .encode()
    }

    fn opening(parent: u64, parent_resource: u64, requested: Rights, folder: u64) -> OpenedFolder {
        OpenedFolder {
            open: OpenFolder {
                parent,
                parent_resource,
                requested,
            },
            folder,
        }
    }

    /// #509: a folder handle is a child of the capability it was opened through: its rights
    /// never more than the parent's (`DELEGATE` only when the parent has it), always
    /// `DIRECTORY`, and the holder's quota and the delegation depth bound it.
    #[test]
    fn a_folder_handle_is_an_attenuated_child_of_its_parent() {
        let rwd = Rights::READ.union(Rights::WRITE).union(Rights::DIRECTORY);
        assert_eq!(folder_handle_rights(rwd, Rights::empty()), rwd);
        assert_eq!(
            folder_handle_rights(rwd, Rights::READ),
            Rights::READ.union(Rights::DIRECTORY)
        );
        let read_only = Rights::READ.union(Rights::DIRECTORY);
        assert_eq!(
            folder_handle_rights(
                read_only,
                Rights::READ.union(Rights::WRITE).union(Rights::DELEGATE)
            ),
            read_only
        );
        let delegable = rwd.union(Rights::DELEGATE);
        assert_eq!(folder_handle_rights(delegable, Rights::empty()), delegable);
        assert_eq!(
            folder_handle_rights(delegable, Rights::REVOKE.union(Rights::READ)),
            read_only
        );

        let mut table = CapabilityTable::<32>::new();
        let app = HolderId(9);
        let parent = grant_folder(&mut table, app, PROBE_FOLDER, rwd);
        let child = mint_folder_in(
            &mut table,
            app,
            opening(parent, PROBE_FOLDER, Rights::READ, FOLDER_A),
        )
        .unwrap();
        let record = table.record(child).unwrap();
        assert_eq!(record.resource, ResourceRef::object(FOLDER_A));
        assert_eq!(record.rights, read_only);
        assert_eq!(
            record.provenance.parent,
            Some(CapabilityHandle::decode(parent).unwrap())
        );
        assert_eq!(record.holder, app);

        // Only a store folder, through the holder's own live folder-directory capability.
        for folder in [
            PROBE_FOLDER,
            0x004F_0000,
            directory::FOLDER_ID_BASE,
            u64::MAX,
        ] {
            assert_eq!(
                mint_folder_in(
                    &mut table,
                    app,
                    opening(parent, PROBE_FOLDER, Rights::empty(), folder)
                ),
                Err(CapabilityError::WrongResource),
                "{folder:#x}"
            );
        }
        assert!(mint_folder_in(
            &mut table,
            HolderId(10),
            opening(parent, PROBE_FOLDER, Rights::empty(), FOLDER_A)
        )
        .is_err());
        assert_eq!(
            mint_folder_in(
                &mut table,
                app,
                opening(parent, 0x004E_0000, Rights::empty(), FOLDER_A)
            ),
            Err(CapabilityError::WrongResource)
        );
        let table_directory = grant_folder(&mut table, app, 0x004E_0000, rwd);
        assert_eq!(
            mint_folder_in(
                &mut table,
                app,
                opening(table_directory, 0x004E_0000, Rights::empty(), FOLDER_A)
            ),
            Err(CapabilityError::WrongResource)
        );
        let plain = grant_folder(
            &mut table,
            app,
            PROBE_FOLDER,
            Rights::READ.union(Rights::WRITE),
        );
        assert_eq!(
            mint_folder_in(
                &mut table,
                app,
                opening(plain, PROBE_FOLDER, Rights::empty(), FOLDER_A)
            ),
            Err(CapabilityError::MissingRight)
        );

        // A handle opened from a folder handle is its child, to the delegation depth.
        let mut from = child.encode();
        let mut from_resource = FOLDER_A;
        let mut depth_refused = false;
        for step in 1..8u64 {
            match mint_folder_in(
                &mut table,
                app,
                opening(from, from_resource, Rights::empty(), FOLDER_A + step),
            ) {
                Ok(next) => {
                    from = next.encode();
                    from_resource = FOLDER_A + step;
                }
                Err(error) => {
                    assert_eq!(error, CapabilityError::DelegationDepthExceeded);
                    depth_refused = true;
                    break;
                }
            }
        }
        assert!(depth_refused);

        // The holder's quota bounds how many it opens.
        let mut quota_refused = false;
        for step in 0..clean_slate_capability::HOLDER_SLOT_QUOTA as u64 {
            if let Err(error) = mint_folder_in(
                &mut table,
                app,
                opening(parent, PROBE_FOLDER, Rights::empty(), FOLDER_A + 100 + step),
            ) {
                assert_eq!(error, CapabilityError::QuotaExceeded);
                quota_refused = true;
                break;
            }
        }
        assert!(quota_refused);
    }

    /// #509: the kernel mints only once the storage service served the open, and only on the
    /// folder the request named, a store folder.
    #[test]
    fn an_open_mints_only_the_served_folder_the_request_named() {
        use clean_slate_native_abi::object::FolderEntryKind;
        let client = HolderId(3);
        let open = OpenFolder {
            parent: 0x77,
            parent_resource: PROBE_FOLDER,
            requested: Rights::empty(),
        };
        let complete = |status: u64, record: Option<FolderRecord>| {
            let mut queue = ObjectRequestQueue::new();
            let request = queue
                .submit_native_at(client, OBJECT_OP_OPEN_FOLDER, FOLDER_A, 0, 0, &[])
                .unwrap();
            queue.set_open(request, open);
            queue.service_next().unwrap();
            assert_eq!(queue.done_open(client, request), None, "not done yet");
            let bytes = record.map_or([0u8; FOLDER_RECORD_BYTES], |record| record.encode());
            queue.service_complete(request, status, &bytes).unwrap();
            queue.done_open(client, request)
        };
        let folder = |id| FolderRecord::new(id, 5, 0, FolderEntryKind::Folder, b"a");
        assert_eq!(
            complete(0, Some(folder(FOLDER_A))),
            Some(OpenedFolder {
                open,
                folder: FOLDER_A
            })
        );
        for (status, record) in [
            (
                clean_slate_service_fixtures::OBJECT_STATUS_NOT_FOUND,
                Some(folder(FOLDER_A)),
            ),
            (0, Some(folder(FOLDER_A + 1))),
            (
                0,
                Some(FolderRecord::new(
                    FOLDER_A,
                    5,
                    0,
                    FolderEntryKind::File,
                    b"a",
                )),
            ),
            (0, None),
        ] {
            assert_eq!(complete(status, record), None, "{status} {record:?}");
        }
        // Another holder never sees the request as its own.
        let mut queue = ObjectRequestQueue::new();
        let request = queue
            .submit_native_at(client, OBJECT_OP_OPEN_FOLDER, FOLDER_A, 0, 0, &[])
            .unwrap();
        queue.set_open(request, open);
        queue.service_next().unwrap();
        queue
            .service_complete(request, 0, &folder(FOLDER_A).encode())
            .unwrap();
        assert_eq!(queue.done_open(HolderId(4), request), None);
    }

    /// #509: under a folder directory's capability the kernel forwards the capability's own
    /// id and store ids, never a fixed id; a table directory never forwards a store id; and a
    /// folder op runs under a folder directory alone.
    #[test]
    fn a_folder_directory_forwards_store_ids_and_reaches_no_fixed_id() {
        let rwd = Rights::READ.union(Rights::WRITE).union(Rights::DIRECTORY);
        let unbound = Ok(clean_slate_service_fixtures::OBJECT_EPOCH_UNBOUND);
        let probe = ResourceRef::object(PROBE_FOLDER);
        assert_eq!(object_epoch(probe, rwd, FOLDER_A), unbound);
        assert_eq!(object_epoch(probe, rwd, PROBE_FOLDER), Ok(0));
        for fixed in [
            PROBE_FOLDER + 1,
            0x004E_0001,
            u64::MAX,
            directory::FOLDER_ID_BASE,
        ] {
            assert_eq!(
                object_epoch(probe, rwd, fixed),
                Err(CapabilityError::WrongResource),
                "{fixed:#x}"
            );
        }
        assert_eq!(
            object_epoch(probe, Rights::READ.union(Rights::WRITE), FOLDER_A),
            Err(CapabilityError::WrongResource)
        );
        let table = ResourceRef::object(0x004E_0000);
        assert_eq!(
            object_epoch(table, rwd, FOLDER_A),
            Err(CapabilityError::WrongResource)
        );
        assert_eq!(
            folder_op_target(table, OBJECT_OP_LIST, 0),
            Err(CapabilityError::WrongResource)
        );
        assert_eq!(folder_op_target(table, OBJECT_OP_READ_AT, 0), Ok(()));
        assert_eq!(folder_op_target(probe, OBJECT_OP_LIST, 0), Ok(()));
        assert_eq!(folder_op_target(probe, OBJECT_OP_RENAME, FOLDER_A), Ok(()));
        assert_eq!(
            folder_op_target(probe, OBJECT_OP_RENAME, PROBE_FOLDER),
            Ok(())
        );
        assert_eq!(
            folder_op_target(probe, OBJECT_OP_RENAME, 0x004E_0000),
            Err(CapabilityError::WrongResource)
        );
        assert_eq!(
            required_rights(OBJECT_OP_CREATE_FILE),
            Some(Rights::WRITE.union(Rights::DIRECTORY))
        );
        assert_eq!(
            required_rights(OBJECT_OP_OPEN_FOLDER),
            Some(Rights::READ.union(Rights::DIRECTORY))
        );
    }

    /// #509, the kernel and the storage service together: a handle opened on subfolder `a`
    /// attests `a` as its directory, and nothing it names outside `a` is served: the kernel
    /// refuses a fixed id, and the service refuses the parent, a sibling and its contents.
    #[test]
    fn a_subfolder_handle_reaches_neither_its_parent_nor_its_siblings() {
        use clean_slate_block::fake::FakeBlockDevice;
        use clean_slate_block::{BlockDeviceId, BlockGeometry};
        use clean_slate_native_abi::object::{OBJECT_OP_CREATE_FOLDER, OBJECT_STATUS_NOT_FOUND};
        use clean_slate_store::service::{
            ensure_folder_directories, resolve_folder_directory, serve,
        };
        use clean_slate_store::ObjectStore;

        let geometry = BlockGeometry::new(BlockDeviceId::new(30), 512, 1024, 8, false).unwrap();
        let mut store = ObjectStore::format(FakeBlockDevice::new(geometry).unwrap()).unwrap();
        ensure_folder_directories(&mut store).unwrap();
        let serve_as = |store: &mut ObjectStore<FakeBlockDevice>,
                        record: &CapabilityRecord,
                        op: u64,
                        object: u64,
                        payload: &[u8]|
         -> Result<(u64, Option<std::vec::Vec<u8>>), CapabilityError> {
            let required = required_rights(op).unwrap();
            if !record.rights.contains(required) {
                return Err(CapabilityError::MissingRight);
            }
            let epoch = object_epoch(record.resource, record.rights, object)?;
            folder_op_target(record.resource, op, 0)?;
            let mut request = ObjectServiceRequest::new(1, op, object, payload.len() as u64);
            request.epoch = epoch;
            // The attested directory: the capability's own resource, nothing the caller says.
            request.directory = record.resource.id;
            request.payload[..payload.len()].copy_from_slice(payload);
            Ok(serve(store, &request, payload, 1 << 20))
        };
        let mut table = CapabilityTable::<32>::new();
        let app = HolderId(9);
        let rwd = Rights::READ.union(Rights::WRITE).union(Rights::DIRECTORY);
        let parent = grant_folder(&mut table, app, PROBE_FOLDER, rwd);
        let parent_record = table
            .record(CapabilityHandle::decode(parent).unwrap())
            .unwrap();
        let created = |store: &mut ObjectStore<FakeBlockDevice>, op, folder, name: &[u8]| {
            let (status, bytes) = serve_as(store, &parent_record, op, folder, name).unwrap();
            assert_eq!(status, 0);
            FolderRecord::decode(&bytes.unwrap()).unwrap().id
        };
        let a = created(&mut store, OBJECT_OP_CREATE_FOLDER, PROBE_FOLDER, b"a");
        let b = created(&mut store, OBJECT_OP_CREATE_FOLDER, PROBE_FOLDER, b"b");
        let in_a = created(&mut store, OBJECT_OP_CREATE_FILE, a, b"mine");
        let in_b = created(&mut store, OBJECT_OP_CREATE_FILE, b, b"theirs");
        let root = resolve_folder_directory(&store, PROBE_FOLDER).unwrap();

        let handle = mint_folder_in(
            &mut table,
            app,
            opening(parent, PROBE_FOLDER, Rights::empty(), a),
        )
        .unwrap();
        let record = table.record(handle).unwrap();
        assert_eq!(record.resource.id, a);
        // Its own subtree is served.
        assert_eq!(
            serve_as(&mut store, &record, OBJECT_OP_WRITE_AT, in_a, b"ok")
                .unwrap()
                .0,
            0
        );
        assert_eq!(
            serve_as(&mut store, &record, OBJECT_OP_LIST, a, &[])
                .unwrap()
                .0,
            0
        );
        // The parent's fixed id is not forwarded at all.
        assert_eq!(
            serve_as(&mut store, &record, OBJECT_OP_LIST, PROBE_FOLDER, &[]),
            Err(CapabilityError::WrongResource)
        );
        // The parent, a sibling and its file are forwarded and refused by the service.
        for object in [root, b, in_b] {
            for (op, payload) in [
                (OBJECT_OP_LIST, &b""[..]),
                (OBJECT_OP_LOOKUP, b"theirs"),
                (OBJECT_OP_CREATE_FILE, b"planted"),
                (OBJECT_OP_READ_AT, b""),
                (OBJECT_OP_WRITE_AT, b"x"),
            ] {
                assert_eq!(
                    serve_as(&mut store, &record, op, object, payload).unwrap(),
                    (OBJECT_STATUS_NOT_FOUND, None),
                    "op {op} on {object:#x}"
                );
            }
        }
        assert_eq!(store.read_object_by_id(in_b), Ok(std::vec::Vec::new()));
    }

    /// #447, the kernel and the storage service together: only the installer grant's
    /// capability (root `READ | WRITE | DIRECTORY` on the apps folder's fixed id) reaches the
    /// apps folder. A process without it, holding home's capability and a folder handle
    /// opened under home (the most any other row has), is refused read, write, list,
    /// rename-into and remove, whether it names the folder's fixed id (the kernel refuses) or
    /// the folder's and its files' store ids (the service refuses); the installer's own handle
    /// is not its capability; and nothing in the folder changes.
    #[test]
    fn a_holder_without_the_installer_grant_reaches_nothing_in_the_apps_folder() {
        use clean_slate_block::fake::FakeBlockDevice;
        use clean_slate_block::{BlockDeviceId, BlockGeometry};
        use clean_slate_native_abi::apps::APPS_DIRECTORY_ID;
        use clean_slate_native_abi::object::{
            encode_rename, OBJECT_OP_CREATE_FOLDER, OBJECT_STATUS_NOT_FOUND,
        };
        use clean_slate_store::service::{
            ensure_folder_directories, resolve_folder_directory, serve,
        };
        use clean_slate_store::ObjectStore;

        const APPS: u64 = APPS_DIRECTORY_ID;
        const HOME: u64 = directory::HOME_DIRECTORY_ID;
        type Served = (u64, Option<std::vec::Vec<u8>>);

        let geometry = BlockGeometry::new(BlockDeviceId::new(31), 512, 1024, 8, false).unwrap();
        let mut store = ObjectStore::format(FakeBlockDevice::new(geometry).unwrap()).unwrap();
        ensure_folder_directories(&mut store).unwrap();
        let mut table = CapabilityTable::<32>::new();
        let (installer, stranger) = (HolderId(9), HolderId(10));
        let rwd = Rights::READ.union(Rights::WRITE).union(Rights::DIRECTORY);
        let apps_handle = grant_folder(&mut table, installer, APPS, rwd);
        let home_handle = grant_folder(&mut table, stranger, HOME, rwd);

        // What `SUBMIT_AT` does for `holder`'s `handle`: the rights check, the kernel's reach
        // (`object_epoch`, `folder_op_target`), then the service with the attested directory.
        let submit = |store: &mut ObjectStore<FakeBlockDevice>,
                      table: &CapabilityTable<32>,
                      holder: HolderId,
                      handle: u64,
                      op: u64,
                      object: u64,
                      offset: u64,
                      payload: &[u8]|
         -> Result<Served, CapabilityError> {
            let record = table.authorize_class(
                holder,
                CapabilityHandle::decode(handle)?,
                ResourceClass::PersistentObject,
                required_rights(op).unwrap(),
            )?;
            let epoch = object_epoch(record.resource, record.rights, object)?;
            folder_op_target(record.resource, op, offset)?;
            let mut request = ObjectServiceRequest::new(1, op, object, payload.len() as u64);
            request.epoch = epoch;
            request.offset = offset;
            request.directory = record.resource.id;
            request.payload[..payload.len()].copy_from_slice(payload);
            Ok(serve(store, &request, payload, 1 << 20))
        };
        let created = |served: Result<Served, CapabilityError>| {
            let (status, bytes) = served.unwrap();
            assert_eq!(status, 0);
            FolderRecord::decode(&bytes.unwrap()).unwrap().id
        };
        let rename = |from: &[u8], to: &[u8]| {
            let (payload, len) = encode_rename(from, to).unwrap();
            payload[..len].to_vec()
        };

        // The installer installs a package and its record.
        let package = created(submit(
            &mut store,
            &table,
            installer,
            apps_handle,
            OBJECT_OP_CREATE_FILE,
            APPS,
            0,
            b"hello.csapp",
        ));
        let record = created(submit(
            &mut store,
            &table,
            installer,
            apps_handle,
            OBJECT_OP_CREATE_FILE,
            APPS,
            0,
            b"hello.app",
        ));
        assert_eq!(
            submit(
                &mut store,
                &table,
                installer,
                apps_handle,
                OBJECT_OP_WRITE_AT,
                package,
                0,
                b"CSAPPKG"
            )
            .unwrap()
            .0,
            0
        );
        let apps = resolve_folder_directory(&store, APPS).unwrap();

        // The stranger: home's capability, a home file, and a folder handle under home.
        let note = created(submit(
            &mut store,
            &table,
            stranger,
            home_handle,
            OBJECT_OP_CREATE_FILE,
            HOME,
            0,
            b"note",
        ));
        let sub = created(submit(
            &mut store,
            &table,
            stranger,
            home_handle,
            OBJECT_OP_CREATE_FOLDER,
            HOME,
            0,
            b"sub",
        ));
        let sub_handle = mint_folder_in(
            &mut table,
            stranger,
            opening(home_handle, HOME, Rights::empty(), sub),
        )
        .unwrap()
        .encode();
        created(submit(
            &mut store,
            &table,
            stranger,
            sub_handle,
            OBJECT_OP_CREATE_FILE,
            sub,
            0,
            b"inner",
        ));

        for (handle, own, file) in [
            (home_handle, HOME, &b"note"[..]),
            (sub_handle, sub, b"inner"),
        ] {
            let into_apps = rename(file, b"evil.csapp");
            let kernel_refused = [
                (OBJECT_OP_READ_AT, APPS, 0, &b""[..]),
                (OBJECT_OP_WRITE_AT, APPS, 0, b"x"),
                (OBJECT_OP_LIST, APPS, 0, b""),
                (OBJECT_OP_LOOKUP, APPS, 0, b"hello.app"),
                (OBJECT_OP_REMOVE, APPS, 0, b"hello.csapp"),
                (OBJECT_OP_CREATE_FILE, APPS, 0, b"planted.app"),
                // Rename into the apps folder named by its fixed id.
                (OBJECT_OP_RENAME, own, APPS, &into_apps[..]),
            ];
            for (op, object, offset, payload) in kernel_refused {
                assert_eq!(
                    submit(&mut store, &table, stranger, handle, op, object, offset, payload),
                    Err(CapabilityError::WrongResource),
                    "op {op} on {object:#x} through {handle:#x}"
                );
            }
            let service_refused = [
                (OBJECT_OP_READ_AT, package, 0, &b""[..]),
                (OBJECT_OP_READ_AT, record, 0, b""),
                (OBJECT_OP_WRITE_AT, package, 0, b"x"),
                (OBJECT_OP_TRUNCATE, record, 0, b""),
                (OBJECT_OP_LIST, apps, 0, b""),
                (OBJECT_OP_LOOKUP, apps, 0, b"hello.app"),
                (OBJECT_OP_REMOVE, apps, 0, b"hello.csapp"),
                (OBJECT_OP_REMOVE, apps, 0, b"hello.app"),
                (OBJECT_OP_CREATE_FILE, apps, 0, b"planted.app"),
                (OBJECT_OP_OPEN_FOLDER, apps, 0, b""),
                // Rename into the apps folder named by its store id.
                (OBJECT_OP_RENAME, own, apps, &into_apps[..]),
            ];
            for (op, object, offset, payload) in service_refused {
                assert_eq!(
                    submit(&mut store, &table, stranger, handle, op, object, offset, payload),
                    Ok((OBJECT_STATUS_NOT_FOUND, None)),
                    "op {op} on {object:#x} through {handle:#x}"
                );
            }
        }
        // The installer's handle is not the stranger's capability, for any op.
        for (op, object) in [
            (OBJECT_OP_READ_AT, package),
            (OBJECT_OP_LIST, APPS),
            (OBJECT_OP_REMOVE, APPS),
        ] {
            assert!(submit(
                &mut store,
                &table,
                stranger,
                apps_handle,
                op,
                object,
                0,
                b"hello.app"
            )
            .is_err());
        }
        // Nothing in the apps folder changed, and the note stayed in home.
        let mut out = [0u8; 16];
        assert_eq!(store.read_object_at(package, 0, &mut out), Ok(7));
        assert_eq!(&out[..7], b"CSAPPKG");
        let names: std::vec::Vec<_> = store
            .list(apps)
            .unwrap()
            .into_iter()
            .map(|child| child.name)
            .collect();
        assert_eq!(names, ["hello.csapp", "hello.app"]);
        let home = resolve_folder_directory(&store, HOME).unwrap();
        assert_eq!(store.lookup(home, "note").unwrap().id, note);
        // The installer still reaches both files.
        assert_eq!(
            submit(
                &mut store,
                &table,
                installer,
                apps_handle,
                OBJECT_OP_LOOKUP,
                APPS,
                0,
                b"hello.app"
            )
            .unwrap()
            .0,
            0
        );
    }

    /// #448, the kernel and the storage service together: the desktop shell's `Grant::AppNames`
    /// capability (root `INSPECT | DIRECTORY` on the apps folder) lists the folder and looks up
    /// names, unledgered, and nothing else: it cannot read a package's or a record's bytes,
    /// write, truncate, create, rename, remove or open a folder, and nothing in the folder
    /// changes.
    #[test]
    fn the_rails_names_only_apps_capability_lists_and_does_nothing_else() {
        use clean_slate_block::fake::FakeBlockDevice;
        use clean_slate_block::{BlockDeviceId, BlockGeometry};
        use clean_slate_native_abi::apps::APPS_DIRECTORY_ID;
        use clean_slate_native_abi::object::{encode_rename, OBJECT_OP_CREATE_FOLDER};
        use clean_slate_store::service::{
            ensure_folder_directories, resolve_folder_directory, serve,
        };
        use clean_slate_store::ObjectStore;

        const APPS: u64 = APPS_DIRECTORY_ID;
        type Served = (u64, Option<std::vec::Vec<u8>>);

        let geometry = BlockGeometry::new(BlockDeviceId::new(32), 512, 1024, 8, false).unwrap();
        let mut store = ObjectStore::format(FakeBlockDevice::new(geometry).unwrap()).unwrap();
        ensure_folder_directories(&mut store).unwrap();
        let mut table = CapabilityTable::<32>::new();
        let (installer, shell) = (HolderId(9), HolderId(11));
        let rwd = Rights::READ.union(Rights::WRITE).union(Rights::DIRECTORY);
        let apps_handle = grant_folder(&mut table, installer, APPS, rwd);
        let names = Rights::INSPECT.union(Rights::DIRECTORY);
        let names_handle = grant_folder(&mut table, shell, APPS, names);

        // What `SUBMIT_AT` does (`authorize_object_op`, without its audit record and serial
        // line): the same rights check on `table` (`object_op_rights`,
        // `authorize_decoded_class`) and the same reach (`object_op_reach`), then the service
        // with the attested directory. Returns whether the request would be unledgered.
        let submit = |store: &mut ObjectStore<FakeBlockDevice>,
                      holder: HolderId,
                      handle: u64,
                      op: u64,
                      object: u64,
                      offset: u64,
                      payload: &[u8]|
         -> Result<(Served, bool), CapabilityError> {
            let record = super::super::authorize_decoded_class(
                &table,
                holder,
                handle,
                ResourceClass::PersistentObject,
                object_op_rights(op).unwrap(),
            )?;
            let (epoch, directory, unledgered) =
                object_op_reach(&table, &record, op, object, offset).map_err(|(error, _)| error)?;
            let mut request = ObjectServiceRequest::new(1, op, object, payload.len() as u64);
            request.epoch = epoch;
            request.offset = offset;
            request.directory = directory;
            request.payload[..payload.len()].copy_from_slice(payload);
            Ok((serve(store, &request, payload, 1 << 20), unledgered))
        };
        let created = |served: Result<(Served, bool), CapabilityError>| {
            let ((status, bytes), _) = served.unwrap();
            assert_eq!(status, 0);
            FolderRecord::decode(&bytes.unwrap()).unwrap().id
        };

        // The installer installs a package and its record.
        let package = created(submit(
            &mut store,
            installer,
            apps_handle,
            OBJECT_OP_CREATE_FILE,
            APPS,
            0,
            b"hello.csapp",
        ));
        let record = created(submit(
            &mut store,
            installer,
            apps_handle,
            OBJECT_OP_CREATE_FILE,
            APPS,
            0,
            b"hello.app",
        ));
        let ((status, _), _) = submit(
            &mut store,
            installer,
            apps_handle,
            OBJECT_OP_WRITE_AT,
            package,
            0,
            b"CSAPPKG",
        )
        .unwrap();
        assert_eq!(status, 0);
        let apps = resolve_folder_directory(&store, APPS).unwrap();

        // The rail lists the folder and looks a name up, and neither is ledgered.
        let ((status, listing), unledgered) = submit(
            &mut store,
            shell,
            names_handle,
            OBJECT_OP_LIST,
            APPS,
            0,
            b"",
        )
        .unwrap();
        assert!(unledgered && status == 0);
        let listed: std::vec::Vec<_> = listing
            .unwrap()
            .chunks_exact(FOLDER_RECORD_BYTES)
            .map(|bytes| FolderRecord::decode(bytes).unwrap())
            .collect();
        let names_listed: std::vec::Vec<&[u8]> =
            listed.iter().map(|record| record.name()).collect();
        assert_eq!(names_listed, [&b"hello.csapp"[..], b"hello.app"]);
        assert_eq!(listed[0].len, 7);
        let ((status, _), unledgered) = submit(
            &mut store,
            shell,
            names_handle,
            OBJECT_OP_LOOKUP,
            APPS,
            0,
            b"hello.app",
        )
        .unwrap();
        assert!(unledgered && status == 0);

        // Everything else is refused by the kernel before the service sees it.
        let rename = {
            let (payload, len) = encode_rename(b"hello.app", b"other.app").unwrap();
            payload[..len].to_vec()
        };
        let refused = [
            (OBJECT_OP_READ_AT, package, 0, &b""[..]),
            (OBJECT_OP_READ_AT, record, 0, b""),
            (OBJECT_OP_WRITE_AT, package, 0, b"x"),
            (OBJECT_OP_WRITE_AT, record, 0, b"x"),
            (OBJECT_OP_TRUNCATE, record, 0, b""),
            (OBJECT_OP_DELETE, package, 0, b""),
            (OBJECT_OP_COMMIT, APPS, 0, b""),
            (OBJECT_OP_CREATE_FILE, APPS, 0, b"planted.app"),
            (OBJECT_OP_CREATE_FOLDER, APPS, 0, b"planted"),
            (OBJECT_OP_REMOVE, APPS, 0, b"hello.app"),
            (OBJECT_OP_REMOVE, APPS, 0, b"hello.csapp"),
            (OBJECT_OP_RENAME, APPS, APPS, &rename[..]),
            (OBJECT_OP_OPEN_FOLDER, apps, 0, b""),
        ];
        for (op, object, offset, payload) in refused {
            assert_eq!(
                submit(&mut store, shell, names_handle, op, object, offset, payload),
                Err(CapabilityError::MissingRight),
                "op {op} on {object:#x}"
            );
        }

        // Names only on the folder itself: not on a store id inside it (a file's, or the
        // folder's own store id), which a folder below it would have.
        for object in [record, package, apps] {
            for (op, payload) in [(OBJECT_OP_LIST, &b""[..]), (OBJECT_OP_LOOKUP, b"hello.app")] {
                assert_eq!(
                    submit(&mut store, shell, names_handle, op, object, 0, payload),
                    Err(CapabilityError::WrongResource),
                    "op {op} on {object:#x}"
                );
            }
        }
        // The shell's handle is the shell's: another holder presenting it is refused.
        let stranger = HolderId(12);
        for op in [OBJECT_OP_LIST, OBJECT_OP_LOOKUP, OBJECT_OP_READ_AT] {
            assert!(
                submit(
                    &mut store,
                    stranger,
                    names_handle,
                    op,
                    APPS,
                    0,
                    b"hello.app"
                )
                .is_err(),
                "op {op}"
            );
        }

        // Nothing in the apps folder changed.
        let mut out = [0u8; 16];
        assert_eq!(store.read_object_at(package, 0, &mut out), Ok(7));
        assert_eq!(&out[..7], b"CSAPPKG");
        let after: std::vec::Vec<_> = store
            .list(apps)
            .unwrap()
            .into_iter()
            .map(|child| child.name)
            .collect();
        assert_eq!(after, ["hello.csapp", "hello.app"]);
    }

    /// #448 L3: only the apps folder's names-only capability is held to the folder itself; a
    /// names-only capability on home (the ledger's) still looks up in a folder below it.
    #[test]
    fn only_the_apps_names_capability_is_held_to_its_folder() {
        let names = Rights::INSPECT.union(Rights::DIRECTORY);
        let mut table = CapabilityTable::<32>::new();
        let ledger = HolderId(13);
        let home = directory::HOME_DIRECTORY_ID;
        let apps = clean_slate_native_abi::apps::APPS_DIRECTORY_ID;
        let home_handle = grant_folder(&mut table, ledger, home, names);
        let apps_handle = grant_folder(&mut table, ledger, apps, names);
        let below = directory::FOLDER_ID_BASE + 5;
        let reach = |handle: u64, object: u64| {
            let record = super::super::authorize_decoded_class(
                &table,
                ledger,
                handle,
                ResourceClass::PersistentObject,
                object_op_rights(OBJECT_OP_LOOKUP).unwrap(),
            )
            .unwrap();
            object_op_reach(&table, &record, OBJECT_OP_LOOKUP, object, 0)
        };
        assert!(reach(home_handle, below).is_ok());
        assert!(reach(home_handle, home).is_ok());
        assert_eq!(
            reach(apps_handle, below),
            Err((CapabilityError::WrongResource, apps))
        );
        assert!(reach(apps_handle, apps).is_ok());
    }

    /// #579: a refused listing or lookup through a ledgered folder is recorded as a refused
    /// read, not a refused write.
    #[test]
    fn a_refused_list_or_lookup_is_recorded_as_a_refused_read() {
        let names = Rights::INSPECT.union(Rights::DIRECTORY);
        let mut table = CapabilityTable::<32>::new();
        let shell = HolderId(14);
        let apps = clean_slate_native_abi::apps::APPS_DIRECTORY_ID;
        let handle = grant_folder(&mut table, shell, apps, names);
        let below = directory::FOLDER_ID_BASE + 5;
        for op in [OBJECT_OP_LIST, OBJECT_OP_LOOKUP] {
            let record = super::super::authorize_decoded_class(
                &table,
                shell,
                handle,
                ResourceClass::PersistentObject,
                object_op_rights(op).unwrap(),
            )
            .unwrap();
            let (error, directory) = object_op_reach(&table, &record, op, below, 0).unwrap_err();
            assert!(directory::is_ledgered(directory), "op {op}");
            let facts = AccessFacts {
                client: shell,
                app: 0x21,
                directory,
            };
            let event = refused_access_event(facts, below, op, error);
            assert_eq!(
                event.outcome,
                clean_slate_capability::AuditOutcome::from_result(Err(error)),
                "op {op}"
            );
            // A refused access record carries its mode where an allowed one does.
            assert_eq!(
                (event.kind, event.requested, event.depth),
                (AuditKind::Access, Rights::READ, FileAccess::Read.as_u8()),
                "op {op}"
            );
            assert_eq!(
                (event.resource_id, event.subject.0),
                (below, apps),
                "op {op}"
            );
        }
        // A folder open reads too, as an allowed one is recorded.
        assert_eq!(op_access(OBJECT_OP_OPEN_FOLDER), FileAccess::Read);
        // The other modes are unchanged.
        assert_eq!(op_access(OBJECT_OP_READ_AT), FileAccess::Read);
        assert_eq!(op_access(OBJECT_OP_WRITE_AT), FileAccess::Write);
        assert_eq!(op_access(OBJECT_OP_DELETE), FileAccess::Delete);
    }

    /// #579, through `authorize_object_op` itself: a refused lookup, listing or folder open
    /// through a ledgered folder leaves a refused read in the audit ring, with the caller and
    /// the folder.
    #[test]
    fn authorize_object_op_records_a_refused_folder_read_as_a_read() {
        const PID: u64 = 4_579;
        let scheduler = unsafe { crate::sched::scheduler_mut() };
        scheduler
            .configure_thread(
                0,
                90,
                PID,
                crate::sched::ThreadKind::User,
                crate::sched::Scheduler::user_kernel_stack_top(0),
                0x1000,
                0x1000,
            )
            .expect("thread");
        scheduler.current_thread = Some(0);
        let holder = HolderId(PID);
        let apps = clean_slate_native_abi::apps::APPS_DIRECTORY_ID;
        let home = directory::HOME_DIRECTORY_ID;
        let below = directory::FOLDER_ID_BASE + 5;
        let names = super::super::grant_root(
            holder,
            ResourceRef::object(apps),
            Rights::INSPECT.union(Rights::DIRECTORY),
        )
        .expect("names grant")
        .encode();
        let read = super::super::grant_root(
            holder,
            ResourceRef::object(home),
            Rights::READ.union(Rights::DIRECTORY),
        )
        .expect("read grant")
        .encode();
        for (handle, op, object, folder) in [
            (names, OBJECT_OP_LIST, below, apps),
            (names, OBJECT_OP_LOOKUP, below, apps),
            (read, OBJECT_OP_OPEN_FOLDER, apps, home),
        ] {
            let error =
                authorize_object_op(handle, object, op, 0, Lines::Every).expect_err("refused");
            let event = super::super::audit::with_audit_log(|log| {
                log.get(log.newest_sequence().expect("a record"))
                    .expect("newest record")
            });
            assert_eq!(
                event.outcome,
                clean_slate_capability::AuditOutcome::from_result(Err(error)),
                "op {op}"
            );
            assert_eq!(
                (event.kind, event.requested, event.depth),
                (AuditKind::Access, Rights::READ, FileAccess::Read.as_u8()),
                "op {op}"
            );
            assert_eq!(
                (event.actor, event.resource_id, event.subject.0),
                (holder, object, folder),
                "op {op}"
            );
        }
    }

    /// #509: a capability with `INSPECT | DIRECTORY` and no `READ` lists and looks up names,
    /// reads nothing, and is never ledgered: the ledger's own name lookups.
    #[test]
    fn a_names_only_capability_lists_and_is_never_ledgered() {
        let names = Rights::INSPECT.union(Rights::DIRECTORY);
        assert_eq!(names_only(OBJECT_OP_LIST, names), Some(true));
        assert_eq!(names_only(OBJECT_OP_LOOKUP, names), Some(true));
        assert_eq!(names_only(OBJECT_OP_LIST, Rights::DIRECTORY), None);
        let read = Rights::READ.union(Rights::DIRECTORY);
        assert_eq!(names_only(OBJECT_OP_LIST, read), Some(false));
        assert_eq!(names_only(OBJECT_OP_READ_AT, names), Some(false));
        // A read through it still needs `READ`, which it lacks.
        assert!(!names.contains(required_rights(OBJECT_OP_READ_AT).unwrap()));
        assert!(!names.contains(required_rights(OBJECT_OP_OPEN_FOLDER).unwrap()));

        let mut queue = ObjectRequestQueue::new();
        let client = HolderId(3);
        let list = queue
            .submit_native_at(
                client,
                OBJECT_OP_LIST,
                directory::HOME_DIRECTORY_ID,
                0,
                0,
                &[],
            )
            .unwrap();
        queue.set_origin(list, 0x40, directory::HOME_DIRECTORY_ID);
        queue.set_unledgered(list);
        queue.service_next().unwrap();
        for object in [directory::HOME_DIRECTORY_ID, FOLDER_A] {
            assert_eq!(queue.access_facts(list, object, FileAccess::Read), None);
        }
    }

    /// #509: through a folder directory the storage service may record a store id only, in
    /// the mode its op has.
    #[test]
    fn folder_access_records_name_store_ids_in_the_ops_mode() {
        assert!(folder_access_fits(
            OBJECT_OP_CREATE_FILE,
            PROBE_FOLDER,
            PROBE_FOLDER,
            FOLDER_A,
            FileAccess::Create
        ));
        assert!(!folder_access_fits(
            OBJECT_OP_CREATE_FILE,
            PROBE_FOLDER,
            PROBE_FOLDER,
            FOLDER_A,
            FileAccess::Delete
        ));
        assert!(folder_access_fits(
            OBJECT_OP_REMOVE,
            PROBE_FOLDER,
            PROBE_FOLDER,
            FOLDER_A,
            FileAccess::Delete
        ));
        assert!(folder_access_fits(
            OBJECT_OP_RENAME,
            PROBE_FOLDER,
            PROBE_FOLDER,
            FOLDER_A,
            FileAccess::Rename
        ));
        // The file a rename replaces is a delete.
        assert!(folder_access_fits(
            OBJECT_OP_RENAME,
            PROBE_FOLDER,
            PROBE_FOLDER,
            FOLDER_A + 1,
            FileAccess::Delete
        ));
        assert!(!folder_access_fits(
            OBJECT_OP_RENAME,
            PROBE_FOLDER,
            PROBE_FOLDER,
            FOLDER_A + 1,
            FileAccess::Write
        ));
        assert!(folder_access_fits(
            OBJECT_OP_LIST,
            PROBE_FOLDER,
            PROBE_FOLDER,
            FOLDER_A,
            FileAccess::Read
        ));
        assert!(folder_access_fits(
            OBJECT_OP_WRITE_AT,
            FOLDER_A,
            PROBE_FOLDER,
            FOLDER_A,
            FileAccess::Write
        ));
        assert!(!folder_access_fits(
            OBJECT_OP_WRITE_AT,
            FOLDER_A,
            PROBE_FOLDER,
            FOLDER_A + 1,
            FileAccess::Write
        ));
        assert!(!folder_access_fits(
            OBJECT_OP_READ_AT,
            PROBE_FOLDER,
            PROBE_FOLDER,
            PROBE_FOLDER,
            FileAccess::Read
        ));
        assert!(!folder_access_fits(
            OBJECT_OP_LIST,
            PROBE_FOLDER,
            PROBE_FOLDER,
            0x004D_0001,
            FileAccess::Read
        ));
        // Listing its own folder by the capability's id is recorded on that id.
        assert!(folder_access_fits(
            OBJECT_OP_LIST,
            PROBE_FOLDER,
            PROBE_FOLDER,
            PROBE_FOLDER,
            FileAccess::Read
        ));
        assert!(!folder_access_fits(
            OBJECT_OP_CREATE_FILE,
            PROBE_FOLDER,
            PROBE_FOLDER,
            PROBE_FOLDER,
            FileAccess::Create
        ));

        let mut queue = ObjectRequestQueue::new();
        let client = HolderId(3);
        let create = queue
            .submit_native_at(client, OBJECT_OP_CREATE_FILE, PROBE_FOLDER, 0, 0, b"f")
            .unwrap();
        queue.set_origin(create, 0x21, PROBE_FOLDER);
        queue.service_next().unwrap();
        assert_eq!(
            queue.access_facts(create, FOLDER_A, FileAccess::Create),
            Some(AccessFacts {
                client,
                app: 0x21,
                directory: PROBE_FOLDER
            })
        );
        assert_eq!(
            queue.access_facts(create, 0x004E_0101, FileAccess::Create),
            None
        );
    }

    /// #625: the names that go with a file access: from the request the client submitted, for
    /// a create, a removal and a rename (the renamed file's new name, the replaced file's old
    /// one), through the Documents or apps folder's own capability only. Home's capability,
    /// another folder's, a names-only use, another mode or a staged request gets none.
    #[test]
    fn file_names_come_from_the_request_through_an_own_folder_only() {
        let docs = directory::DOCUMENTS_DIRECTORY_ID;
        let named = |queue: &ObjectRequestQueue, id, mode| {
            queue.access_name_words(id, mode).map(|(words, count)| {
                let mut name = std::vec::Vec::new();
                for (resource, detail, chunk) in &words[..count] {
                    let chunk = clean_slate_native_abi::object::FileNameChunk::decode(
                        *resource, *detail, *chunk,
                    )
                    .expect("a name record");
                    name.extend_from_slice(chunk.name_bytes());
                }
                name
            })
        };
        let (rename, len) =
            clean_slate_native_abi::object::encode_rename(b".documents-saving", b"Untitled")
                .unwrap();
        // #665: the clients share two slots, so the third client submits once the first
        // client's request is done and polled.
        let done = |queue: &mut ObjectRequestQueue, client: HolderId, id: u64| {
            queue.service_complete(id, 0, &[]).unwrap();
            assert_eq!(queue.poll(client, id, &mut []), Ok(0));
        };
        let mut queue = ObjectRequestQueue::new();
        let create = queue
            .submit_native_at(HolderId(3), OBJECT_OP_CREATE_FILE, docs, 0, 0, b"Untitled")
            .unwrap();
        queue.set_origin(create, 0x5305, docs);
        let renamed = queue
            .submit_native_at(HolderId(4), OBJECT_OP_RENAME, docs, 0, docs, &rename[..len])
            .unwrap();
        queue.set_origin(renamed, 0x5305, docs);
        // Not in service yet: nothing.
        assert_eq!(named(&queue, create, FileAccess::Create), None);
        for _ in 0..2 {
            queue.service_next().unwrap();
        }
        assert_eq!(
            named(&queue, create, FileAccess::Create).as_deref(),
            Some(&b"Untitled"[..])
        );
        for mode in [FileAccess::Rename, FileAccess::Delete] {
            assert_eq!(
                named(&queue, renamed, mode).as_deref(),
                Some(&b"Untitled"[..])
            );
        }
        for (id, mode) in [
            (create, FileAccess::Read),
            (create, FileAccess::Write),
            (renamed, FileAccess::Create),
        ] {
            assert_eq!(named(&queue, id, mode), None, "{mode:?}");
        }
        done(&mut queue, HolderId(3), create);
        let removed = queue
            .submit_native_at(
                HolderId(5),
                OBJECT_OP_REMOVE,
                apps::APPS_DIRECTORY_ID,
                0,
                0,
                b"greeter.app",
            )
            .unwrap();
        queue.set_origin(removed, 0x5401, apps::APPS_DIRECTORY_ID);
        queue.service_next().unwrap();
        assert_eq!(
            named(&queue, removed, FileAccess::Delete).as_deref(),
            Some(&b"greeter.app"[..])
        );
        assert_eq!(named(&queue, removed, FileAccess::Rename), None);

        // Home's capability, another folder's, a names-only lookup, a staged write: none.
        let mut queue = ObjectRequestQueue::new();
        let in_home = queue
            .submit_native_at(
                HolderId(3),
                OBJECT_OP_CREATE_FILE,
                directory::HOME_DIRECTORY_ID,
                0,
                0,
                b"secret",
            )
            .unwrap();
        queue.set_origin(in_home, 0x5400, directory::HOME_DIRECTORY_ID);
        let in_probe = queue
            .submit_native_at(HolderId(4), OBJECT_OP_CREATE_FILE, PROBE_FOLDER, 0, 0, b"x")
            .unwrap();
        queue.set_origin(in_probe, 0x21, PROBE_FOLDER);
        for _ in 0..2 {
            queue.service_next().unwrap();
        }
        assert_eq!(named(&queue, in_home, FileAccess::Create), None);
        assert_eq!(named(&queue, in_probe, FileAccess::Create), None);
        done(&mut queue, HolderId(3), in_home);
        let lookup = queue
            .submit_native_at(HolderId(5), OBJECT_OP_LOOKUP, docs, 0, 0, b"Untitled")
            .unwrap();
        queue.set_origin(lookup, 0x2000, docs);
        queue.set_unledgered(lookup);
        queue.service_next().unwrap();
        assert_eq!(named(&queue, lookup, FileAccess::Read), None);
        let mut queue = ObjectRequestQueue::new();
        let staged = queue
            .submit_staged(
                HolderId(3),
                OBJECT_OP_WRITE_AT,
                FOLDER_A,
                0,
                0,
                5,
                buffer_id(1),
                0,
            )
            .unwrap();
        queue.set_origin(staged, 0x5305, docs);
        queue.service_next().unwrap();
        assert_eq!(named(&queue, staged, FileAccess::Write), None);
    }

    /// #625 review N3: through the handler's own path (the request in service, its facts, its
    /// name, then the records written), a create through home's capability or through a folder
    /// handle opened inside Documents, and a staged read through Documents' own capability,
    /// write the access record alone: no name record follows, so the ledger shows such a file
    /// by its id once it is gone. A create through Documents' own capability writes its name.
    #[test]
    fn only_an_own_folders_request_writes_a_name_record() {
        let docs = directory::DOCUMENTS_DIRECTORY_ID;
        let handle_folder = FOLDER_A;
        let mut queue = ObjectRequestQueue::new();
        let in_home = queue
            .submit_native_at(
                HolderId(3),
                OBJECT_OP_CREATE_FILE,
                directory::HOME_DIRECTORY_ID,
                0,
                0,
                b"secret",
            )
            .unwrap();
        queue.set_origin(in_home, 0x5400, directory::HOME_DIRECTORY_ID);
        let in_handle = queue
            .submit_native_at(
                HolderId(4),
                OBJECT_OP_CREATE_FILE,
                handle_folder,
                0,
                0,
                b"plan",
            )
            .unwrap();
        queue.set_origin(in_handle, 0x5305, handle_folder);
        for _ in 0..2 {
            queue.service_next().unwrap();
        }
        let written = |queue: &ObjectRequestQueue, id, object, mode| {
            let facts = queue
                .access_facts(id, object, mode)
                .expect("a recorded access");
            let mut records = std::vec::Vec::new();
            record_access_and_name(
                file_access_event(facts, object, mode, 1),
                facts,
                queue.access_name_words(id, mode).as_ref(),
                &mut |event| {
                    records.push(AccessRecord::from_event(&event).unwrap().phase);
                    true
                },
            );
            records
        };
        let create = FileAccess::Create.as_u8();
        assert_eq!(
            written(&queue, in_home, FOLDER_A + 7, FileAccess::Create),
            [create]
        );
        assert_eq!(
            written(&queue, in_handle, FOLDER_A + 8, FileAccess::Create),
            [create]
        );
        // #665: the clients share two slots, so the third client submits once the first
        // client's request is done and polled.
        queue.service_complete(in_home, 0, &[]).unwrap();
        assert_eq!(queue.poll(HolderId(3), in_home, &mut []), Ok(0));
        let staged = queue
            .submit_staged(
                HolderId(5),
                OBJECT_OP_READ_AT,
                FOLDER_A + 1,
                0,
                0,
                5,
                buffer_id(1),
                0,
            )
            .unwrap();
        queue.set_origin(staged, 0x5305, docs);
        queue.service_next().unwrap();
        assert_eq!(
            written(&queue, staged, FOLDER_A + 1, FileAccess::Read),
            [FileAccess::Read.as_u8()]
        );
        let mut queue = ObjectRequestQueue::new();
        let own = queue
            .submit_native_at(HolderId(3), OBJECT_OP_CREATE_FILE, docs, 0, 0, b"Untitled")
            .unwrap();
        queue.set_origin(own, 0x5305, docs);
        queue.service_next().unwrap();
        assert_eq!(
            written(&queue, own, FOLDER_A + 9, FileAccess::Create),
            [create, FILE_ACCESS_PHASE_NAME]
        );
    }

    /// #625: the name records are access records charged to the client, with its app, in the
    /// name phase, naming no file and no directory; in the ring they follow their access record
    /// with no record between, in the ledger lane, and none is merged into another.
    #[test]
    fn name_records_follow_their_access_record_in_the_ledger_lane() {
        let facts = AccessFacts {
            client: HolderId(12),
            app: 0x5305,
            directory: directory::DOCUMENTS_DIRECTORY_ID,
        };
        let file = directory::FOLDER_ID_BASE + 11;
        let mut log = clean_slate_capability::BoundedAuditLog::<256>::new();
        let words = file_name_words(b".documents-saving");
        let (events, count) = file_name_events(facts, &words);
        assert_eq!(count, 2);
        for event in &events[..count] {
            assert!(event.is_ledger_record());
            let access = AccessRecord::from_event(event).unwrap();
            assert_eq!(
                (access.actor, access.app, access.class, access.phase),
                (
                    facts.client,
                    facts.app,
                    ResourceClass::PersistentObject,
                    FILE_ACCESS_PHASE_NAME
                )
            );
        }
        // Written as the handler writes them, through one recording function.
        let mut sequences = std::vec::Vec::new();
        let mut kept = |event: AuditEvent| match log.record_event(event) {
            clean_slate_capability::Recorded::Stored(sequence) => {
                sequences.push(sequence);
                true
            }
            _ => false,
        };
        for _ in 0..2 {
            record_access_and_name(
                file_access_event(facts, file, FileAccess::Create, 1),
                facts,
                Some(&words),
                &mut kept,
            );
        }
        // The name records' sequences directly follow their access record's.
        assert_eq!(sequences.len(), 6);
        assert!(sequences.windows(2).all(|pair| pair[1] == pair[0] + 1));
        // An access record the ring does not keep gets no name records after it.
        let mut written = 0;
        record_access_and_name(
            file_access_event(facts, file, FileAccess::Create, 1),
            facts,
            Some(&words),
            &mut |_| {
                written += 1;
                false
            },
        );
        assert_eq!(written, 1, "the access record alone was tried");
        let held = held_records(&log);
        assert_eq!(
            held.len(),
            6,
            "nothing merged: two accesses, two names each"
        );
        for (index, event) in held.iter().enumerate() {
            assert_eq!(event.sequence, held[0].sequence + index as u64);
            let phase = AccessRecord::from_event(event).unwrap().phase;
            let head = index % 3 == 0;
            assert_eq!(phase == FILE_ACCESS_PHASE_NAME, !head);
        }
        assert_eq!(log.ledger_held_by(facts.client), 6);
    }

    fn buffer_id(slot: u16) -> SharedBufferId {
        SharedBufferId::new(slot, 1).expect("buffer id")
    }

    #[test]
    fn a_staged_request_carries_its_length_and_buffer_not_a_payload() {
        let mut queue = ObjectRequestQueue::new();
        let client = HolderId(3);
        let max = OBJECT_MAX_BUFFER_PAYLOAD_BYTES as u64;
        let id = queue
            .submit_staged(
                client,
                OBJECT_OP_WRITE_AT,
                7,
                0x42,
                0x8_0000,
                max,
                buffer_id(2),
                4096,
            )
            .unwrap();
        let (request, staged) = queue.service_next_staged().unwrap();
        assert_eq!(
            (
                request.op,
                request.len,
                request.offset,
                request.epoch,
                request.flags
            ),
            (
                OBJECT_OP_WRITE_AT,
                max,
                0x8_0000,
                0x42,
                OBJECT_REQUEST_STAGED
            )
        );
        assert_eq!(request.payload, [0; OBJECT_MAX_PAYLOAD_BYTES]);
        let expected = StagedBytes {
            buffer: buffer_id(2),
            buffer_offset: 4096,
            len: max,
        };
        assert_eq!(staged, Some(expected));
        assert_eq!(
            queue.in_service_staged(id),
            Some((OBJECT_OP_WRITE_AT, expected))
        );
        // A staged request completes only as staged, and never with more than it asked for.
        assert_eq!(
            queue.service_complete(id, 0, &[]),
            Err(SyscallQueueError::InvalidRequest)
        );
        assert_eq!(
            queue.service_complete_staged(id, 0, max + 1),
            Err(SyscallQueueError::InvalidRequest)
        );
        assert_eq!(
            queue.service_complete_staged(id, 0, max),
            Ok(Some(buffer_id(2)))
        );
        // The count polls without an output buffer: the bytes went through the client's buffer.
        assert_eq!(queue.poll(client, id, &mut []), Ok(max));
        assert_eq!(queue.in_service_staged(id), None);
    }

    #[test]
    fn a_staged_read_polls_the_bytes_moved_and_a_failure_releases_the_buffer() {
        use clean_slate_native_abi::status::STATUS_ENOSPC;
        use clean_slate_service_fixtures::OBJECT_STATUS_NO_SPACE;
        let mut queue = ObjectRequestQueue::new();
        let client = HolderId(3);
        let read = queue
            .submit_staged(client, OBJECT_OP_READ_AT, 7, 0, 0, 4096, buffer_id(2), 0)
            .unwrap();
        queue.service_next_staged().unwrap();
        assert_eq!(
            queue.service_complete_staged(read, 0, 100),
            Ok(Some(buffer_id(2)))
        );
        assert_eq!(queue.poll(client, read, &mut []), Ok(100));

        let write = queue
            .submit_staged(client, OBJECT_OP_WRITE_AT, 7, 0, 0, 4096, buffer_id(3), 0)
            .unwrap();
        queue.service_next_staged().unwrap();
        assert_eq!(
            queue.service_complete_staged(write, OBJECT_STATUS_NO_SPACE, 0),
            Ok(Some(buffer_id(3)))
        );
        assert_eq!(
            queue.poll(client, write, &mut []),
            Err(SyscallQueueError::CompletionStatus(STATUS_ENOSPC))
        );
    }

    #[test]
    fn reclaim_and_a_refused_staging_copy_keep_pins_accounted() {
        let mut queue = ObjectRequestQueue::new();
        let client = HolderId(3);
        let pending = queue
            .submit_staged(client, OBJECT_OP_WRITE_AT, 7, 0, 0, 16, buffer_id(2), 0)
            .unwrap();
        queue.service_next_staged().unwrap();
        // The service's staging area was unusable: the request waits for the next dequeue,
        // still holding its buffer.
        queue.return_to_pending(pending);
        let (again, staged) = queue.service_next_staged().unwrap();
        assert_eq!(again.request_id, pending);
        assert_eq!(staged.map(|staged| staged.buffer), Some(buffer_id(2)));
        // #649: another client's staged request, and a package load for this client (which
        // its teardown reclaims too): one request of its own outstanding per client.
        let other = HolderId(4);
        queue
            .submit_staged(other, OBJECT_OP_READ_AT, 7, 0, 0, 16, buffer_id(3), 0)
            .unwrap();
        queue
            .submit_kernel_load_at(client, OBJECT_OP_READ_AT, 8, 0, 0, &[0; 8])
            .unwrap();
        let mut released = std::vec::Vec::new();
        assert_eq!(
            queue.reclaim_for_holder_releasing(client, |buffer| released.push(buffer)),
            2
        );
        assert_eq!(released, [buffer_id(2)]);
        assert_eq!(
            queue.service_complete_staged(pending, 0, 16),
            Err(SyscallQueueError::InvalidRequest)
        );
        assert_eq!(
            queue.reclaim_for_holder_releasing(other, |buffer| released.push(buffer)),
            1
        );
        assert_eq!(released, [buffer_id(2), buffer_id(3)]);
    }

    #[test]
    fn a_native_submit_at_failure_polls_as_a_status_not_a_length() {
        use clean_slate_native_abi::status::{STATUS_ENOENT, STATUS_ENOSPC, STATUS_ESTALE};
        use clean_slate_service_fixtures::{OBJECT_STATUS_NO_SPACE, OBJECT_STATUS_STALE};
        let mut queue = ObjectRequestQueue::new();
        let client = HolderId(3);
        for (status, native) in [
            (OBJECT_STATUS_NOT_FOUND, STATUS_ENOENT),
            (OBJECT_STATUS_NO_SPACE, STATUS_ENOSPC),
            (OBJECT_STATUS_STALE, STATUS_ESTALE),
        ] {
            let id = queue
                .submit_native_at(client, OBJECT_OP_WRITE_AT, 7, 0, 0, b"x")
                .unwrap();
            queue.service_next().unwrap();
            queue.service_complete(id, status, &[]).unwrap();
            assert_eq!(
                queue.poll(client, id, &mut []),
                Err(SyscallQueueError::CompletionStatus(native))
            );
        }
        // `SUBMIT`'s requests keep the raw object status.
        let id = queue.submit(client, OBJECT_OP_READ, 7, 0, &[]).unwrap();
        queue.service_next().unwrap();
        queue
            .service_complete(id, OBJECT_STATUS_NOT_FOUND, &[])
            .unwrap();
        assert_eq!(
            queue.poll(client, id, &mut []),
            Err(SyscallQueueError::CompletionStatus(OBJECT_STATUS_NOT_FOUND))
        );
        assert_eq!(decoded(OBJECT_OP_WRITE_AT, 0, 4).payload_len(), 4);
    }

    /// #665 review S2: a completion never polls as a submit-time status. A storage service
    /// that completes a request with `EAGAIN` (the busy queue's), `EACCES`, `EINVAL` or any
    /// other native status has it replaced by the store-error status: `SUBMIT`'s raw poll reads
    /// `OBJECT_STATUS_STORE_ERROR`, a native request's (plain or staged) `EIO`. Without
    /// `completion_status` the `SUBMIT` poll reads `EAGAIN`, "busy, nothing happened", for a
    /// request the service carried out.
    #[test]
    fn a_completion_cannot_spoof_a_submit_time_status() {
        use clean_slate_native_abi::status::{Status, STATUS_EAGAIN, STATUS_EIO};
        let mut queue = ObjectRequestQueue::new();
        let client = HolderId(3);
        let mut spoofed: std::vec::Vec<u64> = Status::ALL.iter().map(|s| s.raw()).collect();
        // `OBJECT_STATUS_PENDING` too: a raw poll would read it as "still pending".
        spoofed.extend([
            STATUS_EAGAIN,
            SYSCALL_EACCES,
            SYSCALL_EINVAL,
            SYSCALL_ENOSPC,
            OBJECT_STATUS_PENDING,
            u64::MAX,
        ]);
        for status in spoofed {
            let id = queue.submit(client, OBJECT_OP_READ, 7, 0, &[]).unwrap();
            queue.service_next().unwrap();
            queue.service_complete(id, status, &[]).unwrap();
            assert_eq!(
                queue.poll(client, id, &mut []),
                Err(SyscallQueueError::CompletionStatus(
                    OBJECT_STATUS_STORE_ERROR
                )),
                "SUBMIT {status:#x}"
            );
            let id = queue
                .submit_native_at(client, OBJECT_OP_WRITE_AT, 7, 0, 0, b"x")
                .unwrap();
            queue.service_next().unwrap();
            queue.service_complete(id, status, &[]).unwrap();
            assert_eq!(
                queue.poll(client, id, &mut []),
                Err(SyscallQueueError::CompletionStatus(STATUS_EIO)),
                "SUBMIT_AT {status:#x}"
            );
            let id = queue
                .submit_staged(client, OBJECT_OP_READ_AT, 7, 0, 0, 16, buffer_id(9), 0)
                .unwrap();
            queue.service_next_staged().unwrap();
            queue.service_complete_staged(id, status, 0).unwrap();
            assert_eq!(
                queue.poll(client, id, &mut []),
                Err(SyscallQueueError::CompletionStatus(STATUS_EIO)),
                "staged {status:#x}"
            );
        }
        // The store's own statuses are untouched.
        assert_eq!(
            completion_status(OBJECT_STATUS_NOT_FOUND),
            OBJECT_STATUS_NOT_FOUND
        );
        assert_eq!(completion_status(0), 0);
    }

    #[test]
    fn queue_allows_read_write_when_authorized() {
        let mut table = CapabilityTable::<8>::new();
        let client = HolderId(3);
        let handle = grant_write_read(&mut table, client, 7);
        assert!(authorize_submit(&table, client, handle, 7, OBJECT_OP_WRITE).is_ok());
        let mut queue = ObjectRequestQueue::new();
        assert_eq!(
            queue
                .submit(client, OBJECT_OP_WRITE, 7, 0, b"alpha-v1")
                .unwrap(),
            1
        );
    }

    #[test]
    fn read_only_cap_rejects_write_before_enqueue() {
        let mut table = CapabilityTable::<8>::new();
        let client = HolderId(4);
        let handle = grant_read(&mut table, client, 7);
        assert_eq!(
            authorize_submit(&table, client, handle, 7, OBJECT_OP_WRITE),
            Err(CapabilityError::MissingRight)
        );
        let queue = ObjectRequestQueue::new();
        assert!(queue.slots.iter().all(|slot| slot.state == SlotState::Free));
    }

    #[test]
    fn poll_rejects_wrong_holder() {
        let mut queue = ObjectRequestQueue::new();
        let owner = HolderId(1);
        let other = HolderId(2);
        let request_id = queue.submit(owner, OBJECT_OP_READ, 7, 0, &[]).unwrap();
        let mut out = [0u8; 8];
        assert_eq!(
            queue.poll(other, request_id, &mut out),
            Err(SyscallQueueError::UnauthorizedHolder)
        );
    }

    #[test]
    fn wrong_object_id_rejected() {
        let mut table = CapabilityTable::<8>::new();
        let client = HolderId(5);
        let handle = grant_read(&mut table, client, 7);
        assert_eq!(
            authorize_submit(&table, client, handle, 9, OBJECT_OP_READ),
            Err(CapabilityError::WrongResource)
        );
    }

    #[test]
    fn stale_handle_rejected_queue_unchanged() {
        let mut table = CapabilityTable::<8>::new();
        let client = HolderId(6);
        let handle = grant_read(&mut table, client, 7);
        table.revoke_holder(client);
        assert_eq!(
            authorize_submit(&table, client, handle, 7, OBJECT_OP_READ),
            Err(CapabilityError::StaleHandle)
        );
        let queue = ObjectRequestQueue::new();
        assert!(queue.slots.iter().all(|slot| slot.state == SlotState::Free));
    }

    /// #665: a client looping one submit prints its line once; the repeats are counted and the
    /// count is printed before the next submit line printed, or at the client's exit. A line
    /// that differs from the one before it (another holder, object, op or outcome) is always
    /// printed, so an earlier line repeated after another one is printed again (as the M6.8
    /// lane expects of `holder=3 object=7 op=read`). Without the fold the first assertion sees
    /// 64 lines.
    #[test]
    fn a_looping_clients_submit_lines_are_folded_and_counted() {
        crate::diagnostics::log::capture_test_log();
        let denied = CapabilityError::MissingRight;
        for _ in 0..64 {
            log_submit_deny(HolderId(5), 7, OBJECT_OP_WRITE_AT, denied);
        }
        assert_eq!(
            crate::diagnostics::log::take_test_log(),
            "[CAP ] deny holder=5 object=7 op=write-at reason=missing-right\n",
            "one line for 64 refused submits"
        );
        let allowed = |holder| log_allowed(HolderId(holder), 7, OBJECT_OP_WRITE_AT, Lines::Folded);
        for _ in 0..3 {
            allowed(5);
        }
        log_allowed(HolderId(6), 7, OBJECT_OP_READ_AT, Lines::Folded);
        allowed(5);
        assert_eq!(
            crate::diagnostics::log::take_test_log(),
            "[CAP ] object repeated x63 holder=5\n\
             [CAP ] object allowed holder=5 object=7 op=write-at\n\
             [CAP ] object repeated x2 holder=5\n\
             [CAP ] object allowed holder=6 object=7 op=read-at\n\
             [CAP ] object allowed holder=5 object=7 op=write-at\n",
            "the counts first, and every line unlike the one before it"
        );
        // The outcome is part of the line: an allowed submit after a refused one prints.
        log_submit_deny(HolderId(5), 7, OBJECT_OP_WRITE_AT, denied);
        allowed(5);
        allowed(5);
        assert_eq!(crate::diagnostics::log::take_test_log().lines().count(), 2);
        // Another holder's exit leaves the count; the looping holder's prints it.
        reclaim_object_requests_for_holder(HolderId(6));
        assert_eq!(crate::diagnostics::log::take_test_log(), "");
        reclaim_object_requests_for_holder(HolderId(5));
        assert_eq!(
            crate::diagnostics::log::take_test_log(),
            "[CAP ] object repeated x1 holder=5\n"
        );
        // After the exit the same line is the first again.
        allowed(5);
        assert_eq!(crate::diagnostics::log::take_test_log().lines().count(), 1);
        // The count's line fits a console message at its largest.
        let mut lines = SubmitLines::new();
        let line = SubmitLine {
            holder: HolderId(u64::MAX),
            object_id: 7,
            op: OBJECT_OP_READ,
            denied: None,
        };
        assert!(lines.print(line));
        lines.report_at = u32::MAX;
        lines.folded = u32::MAX - 1;
        assert!(!lines.print(line));
        let count = crate::diagnostics::log::take_test_log();
        assert_eq!(
            count,
            format!("[CAP ] object repeated x{} holder={}\n", u32::MAX, u64::MAX)
        );
        assert!(count.len() <= 64, "{count:?}");
    }

    /// #665 review S1: a pick's and a hand-over's capability checks (`Lines::Every`) print
    /// every time, folded or not around them, and any other `[CAP ]` line (here a deny that
    /// is not a submit's, a grant, and the flush a revoke or a delegation makes) prints a
    /// pending repeat count before itself and ends the fold. So an app repeating a hand-over
    /// that passes the capability check and then fails shows every allowed line, and a client
    /// looping one allowed submit across a revoke and a re-grant of the same object shows its
    /// repeats before the revoke and its access after the re-grant, in that order.
    #[test]
    fn other_cap_lines_print_the_count_first_and_pick_lines_are_never_folded() {
        crate::diagnostics::log::capture_test_log();
        let allowed = "[CAP ] object allowed holder=5 object=7 op=write-at\n";
        let denied = "[CAP ] deny holder=5 object=7 op=write-at reason=missing-right\n";
        for _ in 0..3 {
            log_allowed(HolderId(5), 7, OBJECT_OP_WRITE_AT, Lines::Every);
            log_deny(
                HolderId(5),
                7,
                OBJECT_OP_WRITE_AT,
                CapabilityError::MissingRight,
            );
        }
        assert_eq!(
            crate::diagnostics::log::take_test_log(),
            [allowed, denied, allowed, denied, allowed, denied].concat(),
            "a repeated hand-over: every allowed line and every deny"
        );

        let submit = || log_allowed(HolderId(5), 7, OBJECT_OP_WRITE_AT, Lines::Folded);
        for _ in 0..3 {
            submit();
        }
        // The revoke's line (revocation.rs flushes before it).
        flush_submit_lines();
        submit();
        log_grant(HolderId(5), 7, Rights::WRITE);
        submit();
        submit();
        log_allowed(HolderId(5), 7, OBJECT_OP_WRITE_AT, Lines::Every);
        submit();
        assert_eq!(
            crate::diagnostics::log::take_test_log(),
            [
                allowed,
                "[CAP ] object repeated x2 holder=5\n",
                allowed,
                "[CAP ] object grant holder=5 object=7 rights=write\n",
                allowed,
                "[CAP ] object repeated x1 holder=5\n",
                allowed,
                allowed,
            ]
            .concat(),
            "the count before the revoke; an access after it and after the grant each printed"
        );
    }

    /// #665 review S1: every `[CAP ]` line of the object capability's family other than a
    /// submit's own (the object, delegation, revocation and picker lines) flushes the submit
    /// lines' count first. Read from the source, so a new line without the flush fails here.
    #[test]
    fn every_other_object_cap_line_flushes_the_submit_lines_first() {
        let sources = [
            ("object.rs", include_str!("object.rs")),
            ("object_v2.rs", include_str!("object_v2.rs")),
            ("object_session.rs", include_str!("object_session.rs")),
            ("bootstrap_grant.rs", include_str!("bootstrap_grant.rs")),
            ("delegation.rs", include_str!("delegation.rs")),
            ("revocation.rs", include_str!("revocation.rs")),
            ("file_picker.rs", include_str!("../service/file_picker.rs")),
        ];
        let mut checked = 0;
        for (name, source) in sources {
            let code = source.split("\nmod tests {").next().unwrap();
            let lines: std::vec::Vec<&str> = code.lines().collect();
            for (at, line) in lines.iter().enumerate() {
                let trimmed = line.trim_start();
                if trimmed.starts_with("//") || !line.contains("\"[CAP ] ") {
                    continue;
                }
                // The submit lines themselves, the deny line's writer behind `log_deny`, and the
                // test-hook count of busy refusals (#665), which leaves the fold alone.
                if line.contains("object allowed")
                    || line.contains("object repeated")
                    || line.contains("[CAP ] deny holder")
                    || line.contains("[CAP ] object busy")
                {
                    continue;
                }
                // The call that prints it (on this line or one of the two before), and the
                // statement right before that call: the flush, in the same block, so a flush
                // in another branch cannot stand for it.
                let call = (at.saturating_sub(2)..=at)
                    .rev()
                    .find(|&index| lines[index].contains("kernel_log_fmt("))
                    .unwrap_or_else(|| panic!("{name}:{}: no kernel_log_fmt call", at + 1));
                let previous = lines[..call]
                    .iter()
                    .rev()
                    .find(|line| !line.trim().is_empty())
                    .map_or("", |line| line.trim());
                assert!(
                    previous.ends_with("flush_submit_lines();"),
                    "{name}:{}: {line}",
                    at + 1
                );
                checked += 1;
            }
        }
        assert!(checked >= 12, "{checked}");
    }

    /// #665 review N6: a flood of one submit line is said while it goes on, at 64 repeats and
    /// then at each doubling of the threshold, counting afresh, and the rest when it ends.
    #[test]
    fn a_long_flood_is_reported_while_it_goes_on() {
        crate::diagnostics::log::capture_test_log();
        for _ in 0..201 {
            log_submit_deny(
                HolderId(5),
                7,
                OBJECT_OP_WRITE_AT,
                CapabilityError::MissingRight,
            );
        }
        flush_submit_lines();
        assert_eq!(
            crate::diagnostics::log::take_test_log(),
            "[CAP ] deny holder=5 object=7 op=write-at reason=missing-right\n\
             [CAP ] object repeated x64 holder=5\n\
             [CAP ] object repeated x128 holder=5\n\
             [CAP ] object repeated x8 holder=5\n"
        );
        let mut lines = SubmitLines::new();
        for _ in 0..40 {
            lines.report_at = lines
                .report_at
                .saturating_mul(2)
                .min(SUBMIT_REPEATS_MAX_REPORT);
        }
        assert_eq!(lines.report_at, SUBMIT_REPEATS_MAX_REPORT);
    }

    #[test]
    fn queue_full_returns_eagain_status() {
        let mut queue = ObjectRequestQueue::new();
        // #649: every client's slot and the package loader's.
        for client in 0..OBJECT_CLIENT_SLOTS_TOTAL as u64 {
            queue
                .submit(HolderId(7 + client), OBJECT_OP_READ, 1, 0, &[])
                .unwrap();
        }
        queue
            .submit_kernel_load_at(HolderId(7), OBJECT_OP_READ_AT, 1, 0, 0, &[0; 8])
            .unwrap();
        assert_eq!(
            queue.submit(HolderId(70), OBJECT_OP_READ, 1, 0, &[]),
            Err(SyscallQueueError::QueueFull)
        );
        assert_eq!(
            queue.submit_kernel_load_at(HolderId(70), OBJECT_OP_READ_AT, 1, 0, 0, &[0; 8]),
            Err(SyscallQueueError::QueueFull)
        );
        assert_eq!(SyscallQueueError::QueueFull.syscall_status(), STATUS_EAGAIN);
    }

    #[test]
    fn service_role_old_holder_rejected_after_restart() {
        let mut table = CapabilityTable::<8>::new();
        let old_holder = HolderId(10);
        let new_holder = HolderId(11);
        let role = table
            .grant(
                old_holder,
                ResourceRef::object(OBJECT_SERVICE_ROLE_ID),
                Rights::INSPECT,
                Provenance::root(old_holder),
            )
            .expect("grant");
        let raw = role.encode();
        table.revoke_holder(old_holder);
        let new_role = table
            .grant(
                new_holder,
                ResourceRef::object(OBJECT_SERVICE_ROLE_ID),
                Rights::INSPECT,
                Provenance::root(new_holder),
            )
            .expect("grant");
        assert!(table
            .authorize(
                new_holder,
                new_role,
                ResourceRef::object(OBJECT_SERVICE_ROLE_ID),
                Rights::INSPECT,
            )
            .is_ok());
        assert_eq!(
            table.authorize(
                new_holder,
                role,
                ResourceRef::object(OBJECT_SERVICE_ROLE_ID),
                Rights::INSPECT,
            ),
            Err(CapabilityError::StaleHandle)
        );
        // The old instance's handle is stale for everyone, including the old holder:
        // the slot generation was bumped on release, so it can never re-authorize.
        let stale = CapabilityHandle::decode(raw).expect("decode stale role");
        assert_eq!(
            table.authorize(
                old_holder,
                stale,
                ResourceRef::object(OBJECT_SERVICE_ROLE_ID),
                Rights::INSPECT,
            ),
            Err(CapabilityError::StaleHandle)
        );
    }

    #[test]
    fn object_handle_does_not_authorize_block_device() {
        let mut table = CapabilityTable::<8>::new();
        let holder = HolderId(12);
        let handle = grant_read(&mut table, holder, 7);
        let decoded = CapabilityHandle::decode(handle).unwrap();
        assert_eq!(
            table.authorize_class(holder, decoded, ResourceClass::BlockDevice, Rights::READ),
            Err(CapabilityError::WrongResource)
        );
    }

    fn complete_next_with_status(queue: &mut ObjectRequestQueue, status: u64) -> u64 {
        let request = queue.service_next().expect("pending request");
        queue
            .service_complete(request.request_id, status, &[])
            .expect("complete");
        request.request_id
    }

    #[test]
    fn poll_frees_slot_on_error_completion_and_allows_resubmit() {
        let mut queue = ObjectRequestQueue::new();
        let error_statuses = [
            OBJECT_STATUS_NOT_FOUND,
            OBJECT_STATUS_STORE_ERROR,
            OBJECT_STATUS_TOO_LARGE,
        ];
        // #649: one request per client, then (#665) the audit service's slot, and the last
        // slot the package loader's.
        let client = |index: usize| HolderId(30 + index as u64);
        queue.set_audit_service(client(OBJECT_CLIENT_SLOTS_TOTAL));
        let submit = |queue: &mut ObjectRequestQueue, index: usize, object_id: u64| {
            if index <= OBJECT_CLIENT_SLOTS_TOTAL {
                queue.submit(client(index), OBJECT_OP_READ, object_id, 0, &[])
            } else {
                queue.submit_kernel_load_at(client(index), OBJECT_OP_READ_AT, object_id, 0, 0, &[])
            }
        };
        let mut request_ids = [0u64; OBJECT_REQUEST_SLOTS];
        for index in 0..OBJECT_REQUEST_SLOTS {
            request_ids[index] = submit(&mut queue, index, 1).unwrap();
            let status = error_statuses[index % error_statuses.len()];
            assert_eq!(
                complete_next_with_status(&mut queue, status),
                request_ids[index]
            );
        }
        assert_eq!(
            queue.submit(HolderId(70), OBJECT_OP_READ, 1, 0, &[]),
            Err(SyscallQueueError::QueueFull)
        );
        let mut out = [0u8; 8];
        for (index, request_id) in request_ids.iter().enumerate() {
            let status = error_statuses[index % error_statuses.len()];
            let polled = if index <= OBJECT_CLIENT_SLOTS_TOTAL {
                queue.poll(client(index), *request_id, &mut out)
            } else {
                queue.poll_kernel_load(client(index), *request_id, &mut out)
            };
            assert_eq!(polled, Err(SyscallQueueError::CompletionStatus(status)));
        }
        for index in 0..OBJECT_REQUEST_SLOTS {
            submit(&mut queue, index, 2).unwrap();
        }
    }

    #[test]
    fn poll_after_consumed_error_completion_returns_invalid_request() {
        let mut queue = ObjectRequestQueue::new();
        let client = HolderId(31);
        let request_id = queue.submit(client, OBJECT_OP_READ, 1, 0, &[]).unwrap();
        complete_next_with_status(&mut queue, OBJECT_STATUS_NOT_FOUND);
        let mut out = [0u8; 8];
        assert_eq!(
            queue.poll(client, request_id, &mut out),
            Err(SyscallQueueError::CompletionStatus(OBJECT_STATUS_NOT_FOUND))
        );
        assert_eq!(
            queue.poll(client, request_id, &mut out),
            Err(SyscallQueueError::InvalidRequest)
        );
    }

    #[test]
    fn holder_exit_reclaims_pending_in_service_and_done_slots() {
        let mut queue = ObjectRequestQueue::new();
        let client = HolderId(20);
        // #649: the client's own request, and package loads for it in the other slots. #665:
        // the holder is the audit service, so its own request is in the slot kept for it and
        // the loader may take every other one.
        queue.set_audit_service(client);
        let fill = |queue: &mut ObjectRequestQueue, object_id: u64| {
            queue
                .submit(client, OBJECT_OP_READ, object_id, 0, &[])
                .unwrap();
            for _ in 1..OBJECT_REQUEST_SLOTS {
                queue
                    .submit_kernel_load_at(client, OBJECT_OP_READ_AT, object_id, 0, 0, &[0; 8])
                    .unwrap();
            }
        };
        fill(&mut queue, 1);
        queue.service_next().expect("pending request");
        let second = queue.service_next().expect("second pending");
        queue
            .service_complete(second.request_id, 0, b"done")
            .unwrap();
        assert_eq!(queue.reclaim_for_holder(client), OBJECT_REQUEST_SLOTS);
        fill(&mut queue, 2);
    }

    /// #446 review M2: a request of the kernel's package loader is not the caller's to poll.
    /// In flight or done, an `OBJECT_SUBOP_POLL` of its id gets exactly what an unknown id
    /// gets, and leaves it in place; only the loader's poll reads it. Withdrawn, it is freed
    /// at once, or when the storage service completes it.
    #[test]
    fn a_kernel_load_request_answers_a_caller_as_an_unknown_id() {
        let mut queue = ObjectRequestQueue::new();
        let caller = HolderId(30);
        let unknown = queue.poll(caller, 999, &mut [0u8; 64]);
        assert_eq!(unknown, Err(SyscallQueueError::InvalidRequest));
        let id = queue
            .submit_at(caller, OBJECT_OP_READ_AT, 1 << 63 | 5, 0, 0, &[0; 8])
            .unwrap();
        queue.set_kernel_load(id);
        let mut out = [0u8; 64];
        assert_eq!(queue.poll(caller, id, &mut out), unknown);
        assert_eq!(queue.poll(HolderId(31), id, &mut out), unknown);
        let request = queue.service_next().expect("dequeue");
        assert_eq!(queue.poll(caller, id, &mut out), unknown);
        queue
            .service_complete(request.request_id, 0, b"package")
            .unwrap();
        assert_eq!(queue.poll(caller, id, &mut out), unknown);
        assert_eq!(out, [0u8; 64]);
        assert_eq!(queue.poll_kernel_load(caller, id, &mut out), Ok(7));
        assert_eq!(&out[..7], b"package");
        // The loader's poll reaches only the loader's requests.
        let own = queue.submit(caller, OBJECT_OP_READ, 1, 0, &[]).unwrap();
        assert_eq!(queue.poll_kernel_load(caller, own, &mut out), unknown);
        queue.reclaim_for_holder(caller);

        // Withdrawn while pending: freed now.
        let id = queue
            .submit_at(caller, OBJECT_OP_READ_AT, 1 << 63 | 5, 0, 0, &[0; 8])
            .unwrap();
        queue.set_kernel_load(id);
        queue.cancel_kernel_load(caller, id);
        assert!(queue.slots.iter().all(|slot| slot.state == SlotState::Free));
        // Withdrawn in service: freed when it completes, and never readable.
        let id = queue
            .submit_at(caller, OBJECT_OP_READ_AT, 1 << 63 | 5, 0, 0, &[0; 8])
            .unwrap();
        queue.set_kernel_load(id);
        let request = queue.service_next().expect("dequeue");
        queue.cancel_kernel_load(caller, id);
        assert_eq!(queue.poll_kernel_load(caller, id, &mut out), unknown);
        queue.service_complete(request.request_id, 0, b"x").unwrap();
        assert!(queue.slots.iter().all(|slot| slot.state == SlotState::Free));
        // Withdrawn in service, then the service exits: freed, not requeued.
        let id = queue
            .submit_at(caller, OBJECT_OP_READ_AT, 1 << 63 | 5, 0, 0, &[0; 8])
            .unwrap();
        queue.set_kernel_load(id);
        queue.service_next().expect("dequeue");
        queue.cancel_kernel_load(caller, id);
        assert_eq!(queue.requeue_in_service(), 0);
        assert!(queue.slots.iter().all(|slot| slot.state == SlotState::Free));
        // Another holder cannot withdraw it.
        let id = queue
            .submit_at(caller, OBJECT_OP_READ_AT, 1 << 63 | 5, 0, 0, &[0; 8])
            .unwrap();
        queue.set_kernel_load(id);
        queue.cancel_kernel_load(HolderId(31), id);
        assert!(queue.slots.iter().any(|slot| slot.request_id == id));
    }

    #[test]
    fn service_complete_fails_after_holder_reclaim() {
        let mut queue = ObjectRequestQueue::new();
        let client = HolderId(21);
        let request_id = queue.submit(client, OBJECT_OP_READ, 1, 0, &[]).unwrap();
        queue.service_next().expect("dequeue");
        assert_eq!(queue.reclaim_for_holder(client), 1);
        assert_eq!(
            queue.service_complete(request_id, 0, &[]),
            Err(SyscallQueueError::InvalidRequest)
        );
    }

    #[test]
    fn service_holder_exit_requeues_in_service_requests() {
        let mut queue = ObjectRequestQueue::new();
        let client = HolderId(22);
        queue
            .submit(client, OBJECT_OP_WRITE, 7, 0, b"payload")
            .unwrap();
        let first = queue.service_next().expect("first dequeue");
        assert_eq!(queue.requeue_in_service(), 1);
        let second = queue.service_next().expect("requeued dequeue");
        assert_eq!(first.request_id, second.request_id);
    }

    /// #649: a client that submits as much as it can and never polls holds its one slot, and
    /// another client's request is still queued, served and polled; so are the package
    /// loader's. With every client's slot held by a different client, the loader still has
    /// its own.
    #[test]
    fn one_client_holding_its_slots_cannot_stop_another_or_the_package_loader() {
        let mut queue = ObjectRequestQueue::new();
        let (hog, other, caller) = (HolderId(50), HolderId(51), HolderId(52));
        let held = queue.submit(hog, OBJECT_OP_READ, 1, 0, &[]).unwrap();
        for _ in 1..OBJECT_REQUEST_SLOTS {
            assert_eq!(
                queue.submit(hog, OBJECT_OP_READ, 1, 0, &[]),
                Err(SyscallQueueError::QueueFull)
            );
        }
        // Its one request is served; it never polls it.
        assert_eq!(queue.service_next().unwrap().request_id, held);
        queue.service_complete(held, 0, b"hog").unwrap();

        let served = queue.submit(other, OBJECT_OP_READ, 2, 0, &[]).unwrap();
        let load = queue
            .submit_kernel_load_at(caller, OBJECT_OP_READ_AT, 3, 0, 0, &[0; 4])
            .unwrap();
        for id in [served, load] {
            assert_eq!(queue.service_next().unwrap().request_id, id);
            queue.service_complete(id, 0, b"ok").unwrap();
        }
        let mut out = [0u8; 8];
        assert_eq!(queue.poll(other, served, &mut out), Ok(2));
        assert_eq!(queue.poll_kernel_load(caller, load, &mut out), Ok(2));

        // Every client's slot held, each by another client: a further client is refused, the
        // loader is not, and (#665) nor is the audit service, each in the slot kept for it.
        let audit_service = HolderId(59);
        queue.set_audit_service(audit_service);
        for client in 1..OBJECT_CLIENT_SLOTS_TOTAL as u64 {
            queue
                .submit(HolderId(60 + client), OBJECT_OP_READ, 4, 0, &[])
                .unwrap();
        }
        assert_eq!(
            queue.submit(other, OBJECT_OP_READ, 2, 0, &[]),
            Err(SyscallQueueError::QueueFull)
        );
        let load = queue
            .submit_kernel_load_at(caller, OBJECT_OP_READ_AT, 3, 0, 0, &[0; 4])
            .unwrap();
        let persisted = queue
            .submit_native_at(audit_service, OBJECT_OP_WRITE_AT, 5, 0, 0, b"r")
            .unwrap();
        assert!(queue.slots.iter().all(|slot| slot.state != SlotState::Free));
        // The hog's completion was never lost.
        assert_eq!(queue.poll(hog, held, &mut out), Ok(3));
        assert_eq!(&out[..3], b"hog");
        queue.cancel_kernel_load(caller, load);
        queue.reclaim_for_holder(audit_service);
        assert!(!queue.slots.iter().any(|slot| slot.request_id == persisted));
    }

    /// #665 (the owner's decision of 2026-12-07): clients that submit and never poll cannot
    /// stall the audit log's persistence. Three native clients try: two take the clients' two
    /// slots and the third is refused (`EAGAIN` at submit); the audit service's submit is
    /// admitted into the slot kept for it, and the package loader's into its own; then the
    /// queue is full and a fourth client is refused too. A client never takes the audit
    /// service's or the loader's slot, the audit service never takes the loader's or a
    /// client's, and the loader never takes the audit service's. Without the audit
    /// reservation the audit service's submit is refused here like the third client's.
    #[test]
    fn clients_that_never_poll_cannot_stall_the_audit_service_or_the_loader() {
        let mut queue = ObjectRequestQueue::new();
        let audit_service = HolderId(70);
        queue.set_audit_service(audit_service);
        let clients = [HolderId(71), HolderId(72), HolderId(73), HolderId(74)];
        for client in &clients[..2] {
            queue.submit(*client, OBJECT_OP_READ, 1, 0, &[]).unwrap();
        }
        assert_eq!(
            queue.submit(clients[2], OBJECT_OP_READ, 1, 0, &[]),
            Err(SyscallQueueError::QueueFull)
        );
        assert_eq!(queue.busy_count(Busy::Clients), 1);
        assert_eq!(SyscallQueueError::QueueFull.syscall_status(), STATUS_EAGAIN);
        // The audit service: its own slot, once (its one request outstanding).
        let persisted = queue
            .submit_native_at(audit_service, OBJECT_OP_WRITE_AT, 7, 0, 0, b"record")
            .unwrap();
        assert_eq!(
            queue.submit_native_at(audit_service, OBJECT_OP_COMMIT, 7, 0, 0, &[]),
            Err(SyscallQueueError::QueueFull)
        );
        assert_eq!(queue.busy_count(Busy::Client), 1);
        // The loader: its own slot.
        let load = queue
            .submit_kernel_load_at(HolderId(75), OBJECT_OP_READ_AT, 3, 0, 0, &[0; 4])
            .unwrap();
        assert!(queue.slots.iter().all(|slot| slot.state != SlotState::Free));
        assert_eq!(
            queue.submit(clients[3], OBJECT_OP_READ, 1, 0, &[]),
            Err(SyscallQueueError::QueueFull)
        );
        // The audit service's request is served and polled while the clients still hold theirs.
        while let Some(request) = queue.service_next() {
            queue.service_complete(request.request_id, 0, &[]).unwrap();
        }
        let mut out = [0u8; 8];
        assert_eq!(queue.poll(audit_service, persisted, &mut out), Ok(0));
        // Its slot, now free, is still not a client's.
        assert_eq!(
            queue.submit(clients[2], OBJECT_OP_READ, 1, 0, &[]),
            Err(SyscallQueueError::QueueFull)
        );
        // Nor the loader's: with the loader's request withdrawn, two slots are free, and a
        // client still may not take either.
        queue.cancel_kernel_load(HolderId(75), load);
        assert_eq!(
            queue.submit(clients[2], OBJECT_OP_READ, 1, 0, &[]),
            Err(SyscallQueueError::QueueFull)
        );
        // A client's slot freed: the next client gets it.
        queue.reclaim_for_holder(clients[0]);
        queue.submit(clients[2], OBJECT_OP_READ, 1, 0, &[]).unwrap();
    }

    /// #550: requests are handed out oldest first, whatever slot each is in. Two clients that
    /// submit again as soon as they are answered, each while the service works for the other,
    /// always take back the two lowest slots; the audit service's and the package loader's
    /// requests, admitted meanwhile into the slots above, are still served before every request
    /// submitted after them.
    #[test]
    fn clients_that_submit_again_do_not_overtake_older_requests() {
        let mut queue = ObjectRequestQueue::new();
        let (audit_service, caller) = (HolderId(70), HolderId(75));
        queue.set_audit_service(audit_service);
        let clients = [HolderId(71), HolderId(72)];
        let submit = |queue: &mut ObjectRequestQueue, client| {
            queue.submit(client, OBJECT_OP_READ, 1, 0, &[]).unwrap()
        };
        let first = [
            submit(&mut queue, clients[0]),
            submit(&mut queue, clients[1]),
        ];
        let persisted = queue
            .submit_native_at(audit_service, OBJECT_OP_WRITE_AT, 7, 0, 0, b"record")
            .unwrap();
        let load = queue
            .submit_kernel_load_at(caller, OBJECT_OP_READ_AT, 3, 0, 0, &[0; 4])
            .unwrap();

        // The client answered last, which polls and submits again during the next request.
        let mut answered = None;
        let mut served = std::vec::Vec::new();
        for _ in 0..8 {
            let request_id = queue.service_next().expect("a pending request").request_id;
            if let Some((client, done)) = answered.take() {
                assert_eq!(queue.poll(client, done, &mut []), Ok(0));
                submit(&mut queue, client);
            }
            let slot = queue
                .slots
                .iter()
                .find(|slot| slot.request_id == request_id)
                .unwrap();
            if clients.contains(&slot.client) {
                answered = Some((slot.client, request_id));
            }
            queue.service_complete(request_id, 0, &[]).unwrap();
            served.push(request_id);
        }
        assert_eq!(served[..4], [first[0], first[1], persisted, load]);
        assert!(served.is_sorted(), "{served:?}");
    }

    /// #550: a request that goes back to pending keeps its id, so it is handed out again before
    /// one submitted while it was in service, even one in a lower slot: after the service exits
    /// with it, and after a frame that could not be written.
    #[test]
    fn a_request_that_goes_back_to_pending_is_handed_out_before_a_newer_one() {
        let mut queue = ObjectRequestQueue::new();
        let (first, second) = (HolderId(71), HolderId(72));
        let done = queue.submit(first, OBJECT_OP_READ, 1, 0, &[]).unwrap();
        let older = queue.submit(second, OBJECT_OP_READ, 2, 0, &[]).unwrap();
        assert_eq!(queue.service_next().unwrap().request_id, done);
        queue.service_complete(done, 0, &[]).unwrap();
        assert_eq!(queue.service_next().unwrap().request_id, older);
        assert_eq!(queue.poll(first, done, &mut []), Ok(0));
        let newer = queue.submit(first, OBJECT_OP_READ, 1, 0, &[]).unwrap();
        assert_eq!(queue.slots[0].request_id, newer, "in the lower slot");

        assert_eq!(queue.requeue_in_service(), 1);
        assert_eq!(queue.service_next().unwrap().request_id, older);
        queue.return_to_pending(older);
        assert_eq!(queue.service_next().unwrap().request_id, older);
        assert_eq!(queue.service_next().unwrap().request_id, newer);
    }

    /// #665: the loader and the audit service each keep their slot from each other. With a
    /// load withdrawn but still in service (it holds its slot until the service completes it)
    /// and the clients' two slots held, the one free slot is the audit service's: a new load
    /// waits, the audit service's request is admitted. With the audit service holding its
    /// slot, a load takes any other free one, as many as there are.
    #[test]
    fn the_loader_and_the_audit_service_keep_their_slots_from_each_other() {
        let mut queue = ObjectRequestQueue::new();
        let audit_service = HolderId(80);
        queue.set_audit_service(audit_service);
        let caller = HolderId(81);
        let abandoned = queue
            .submit_kernel_load_at(caller, OBJECT_OP_READ_AT, 3, 0, 0, &[0; 4])
            .unwrap();
        assert_eq!(queue.service_next().unwrap().request_id, abandoned);
        queue.cancel_kernel_load(caller, abandoned);
        for client in [HolderId(82), HolderId(83)] {
            queue.submit(client, OBJECT_OP_READ, 1, 0, &[]).unwrap();
        }
        assert_eq!(
            queue.submit_kernel_load_at(caller, OBJECT_OP_READ_AT, 3, 0, 0, &[0; 4]),
            Err(SyscallQueueError::QueueFull)
        );
        assert_eq!(queue.busy_count(Busy::Reserved), 1);
        queue
            .submit_native_at(audit_service, OBJECT_OP_COMMIT, 7, 0, 0, &[])
            .unwrap();
        assert!(queue.slots.iter().all(|slot| slot.state != SlotState::Free));

        // The audit service holding its slot and no client: the loader takes all the rest.
        let mut queue = ObjectRequestQueue::new();
        queue.set_audit_service(audit_service);
        queue
            .submit_native_at(audit_service, OBJECT_OP_COMMIT, 7, 0, 0, &[])
            .unwrap();
        for _ in 1..OBJECT_REQUEST_SLOTS {
            queue
                .submit_kernel_load_at(caller, OBJECT_OP_READ_AT, 3, 0, 0, &[0; 4])
                .unwrap();
        }
        // And with the loader holding one and no audit request, a client cannot take the
        // audit service's: the clients' two, then nothing.
        let mut queue = ObjectRequestQueue::new();
        queue.set_audit_service(audit_service);
        queue
            .submit_kernel_load_at(caller, OBJECT_OP_READ_AT, 3, 0, 0, &[0; 4])
            .unwrap();
        for client in [HolderId(82), HolderId(83)] {
            queue.submit(client, OBJECT_OP_READ, 1, 0, &[]).unwrap();
        }
        assert_eq!(
            queue.submit(HolderId(84), OBJECT_OP_READ, 1, 0, &[]),
            Err(SyscallQueueError::QueueFull)
        );
        assert_eq!(
            queue
                .slots
                .iter()
                .filter(|s| s.state == SlotState::Free)
                .count(),
            1
        );
    }

    /// #665: the audit service is who the kernel granted the audit store to, nothing else.
    /// Before the grant, and after that process exits, its requests are a client's. A second
    /// grant (the manifest refuses one: `Grant::AuditStore` is exclusive) would replace the
    /// first holder, never add a second slot: the first is then an ordinary client. The slot
    /// a request was admitted to keeps its class until it is freed.
    #[test]
    fn the_audit_slot_is_the_audit_store_holders_alone() {
        let mut queue = ObjectRequestQueue::new();
        let (audit_service, app, successor) = (HolderId(90), HolderId(91), HolderId(92));
        let client_holds = |queue: &ObjectRequestQueue, holder: HolderId| {
            queue
                .slots
                .iter()
                .any(|slot| slot.client == holder && slot.state != SlotState::Free && !slot.audit)
        };
        // Not named yet: a client.
        queue
            .submit(audit_service, OBJECT_OP_READ, 1, 0, &[])
            .unwrap();
        assert!(client_holds(&queue, audit_service));
        queue.reclaim_for_holder(audit_service);
        queue.set_audit_service(audit_service);
        queue
            .submit(audit_service, OBJECT_OP_READ, 1, 0, &[])
            .unwrap();
        assert!(!client_holds(&queue, audit_service), "in the kept slot");
        // Another process is a client whatever it submits through.
        queue
            .submit(app, OBJECT_OP_READ, 0x004F_0001, 0, &[])
            .unwrap();
        assert!(client_holds(&queue, app));
        // A second holder replaces the first: one kept slot, the first a client from now on.
        queue.set_audit_service(successor);
        assert_eq!(
            queue.submit(successor, OBJECT_OP_READ, 1, 0, &[]),
            Err(SyscallQueueError::QueueFull),
            "the kept slot is held: one slot, not one per holder"
        );
        queue.reclaim_for_holder(audit_service);
        queue.submit(successor, OBJECT_OP_READ, 1, 0, &[]).unwrap();
        assert!(!client_holds(&queue, successor));
        // Its exit forgets it.
        queue.forget_audit_service(app);
        assert_eq!(queue.audit_service, Some(successor));
        queue.forget_audit_service(successor);
        assert_eq!(queue.audit_service, None);
    }

    /// #649: the package loader's own submit (`apps_read_submit`) takes the slot no client's
    /// request may: with every client's slot held, a load is still queued, and a client is not.
    #[cfg(clean_slate_native_spawn)]
    #[test]
    fn the_package_loaders_submit_takes_the_slot_kept_for_it() {
        for client in 0..OBJECT_CLIENT_SLOTS_TOTAL as u64 {
            queue_mut()
                .submit(HolderId(80 + client), OBJECT_OP_READ, 1, 0, &[])
                .unwrap();
        }
        assert_eq!(
            queue_mut().submit(HolderId(90), OBJECT_OP_READ, 1, 0, &[]),
            Err(SyscallQueueError::QueueFull)
        );
        let caller = HolderId(91);
        let load = apps_read_submit(caller, OBJECT_OP_LIST, 0, 0, &[]).unwrap();
        assert!(queue_mut()
            .slots
            .iter()
            .any(|slot| slot.request_id == load && slot.kernel_load && slot.client == caller));
        cancel_kernel_load(caller, load);
        for client in 0..OBJECT_CLIENT_SLOTS_TOTAL as u64 {
            reclaim_object_requests_for_holder(HolderId(80 + client));
        }
    }

    /// #649: a client's count is its slots: a refusal at the cap takes nothing and loses no
    /// completion; whatever frees its slot (a poll of a completion or of a failure, a staged
    /// or v1 request, its reclaim at exit) gives the place back, and a restarted client under
    /// the same pid starts with none; a service exit's requeue keeps the request, still the
    /// client's; package loads for it count against nothing.
    #[test]
    fn a_clients_count_is_its_slots_on_every_path() {
        let mut queue = ObjectRequestQueue::new();
        let client = HolderId(53);
        let refused = |queue: &mut ObjectRequestQueue| {
            let before: std::vec::Vec<_> = queue
                .slots
                .iter()
                .map(|slot| (slot.state, slot.request_id, slot.buffer))
                .collect();
            assert_eq!(
                queue.submit(client, OBJECT_OP_READ, 9, 0, &[]),
                Err(SyscallQueueError::QueueFull)
            );
            assert_eq!(
                queue.submit_staged(client, OBJECT_OP_READ_AT, 9, 0, 0, 16, buffer_id(5), 0),
                Err(SyscallQueueError::QueueFull)
            );
            let after: std::vec::Vec<_> = queue
                .slots
                .iter()
                .map(|slot| (slot.state, slot.request_id, slot.buffer))
                .collect();
            assert_eq!(before, after, "a refusal takes no slot and holds no buffer");
        };
        let mut out = [0u8; 8];

        // A completion, then its poll.
        let id = queue.submit(client, OBJECT_OP_READ, 1, 0, &[]).unwrap();
        refused(&mut queue);
        queue.service_next().unwrap();
        refused(&mut queue);
        queue.service_complete(id, 0, b"kept").unwrap();
        refused(&mut queue);
        assert_eq!(queue.poll(client, id, &mut out), Ok(4));
        assert_eq!(&out[..4], b"kept");

        // A poll with a buffer too small still takes the completion: the slot is free, and the
        // request is gone.
        let id = queue.submit(client, OBJECT_OP_READ, 1, 0, &[]).unwrap();
        queue.service_next().unwrap();
        queue.service_complete(id, 0, b"kept").unwrap();
        assert_eq!(
            queue.poll(client, id, &mut out[..2]),
            Err(SyscallQueueError::BufferTooSmall)
        );
        assert_eq!(
            queue.poll(client, id, &mut out),
            Err(SyscallQueueError::InvalidRequest)
        );

        // A failure, then its poll.
        let id = queue.submit(client, OBJECT_OP_READ, 1, 0, &[]).unwrap();
        complete_next_with_status(&mut queue, OBJECT_STATUS_NOT_FOUND);
        refused(&mut queue);
        assert_eq!(
            queue.poll(client, id, &mut out),
            Err(SyscallQueueError::CompletionStatus(OBJECT_STATUS_NOT_FOUND))
        );

        // A staged request: its completion gives the buffer back, its poll the slot.
        let id = queue
            .submit_staged(client, OBJECT_OP_READ_AT, 1, 0, 0, 16, buffer_id(2), 0)
            .unwrap();
        queue.service_next_staged().unwrap();
        assert_eq!(
            queue.service_complete_staged(id, 0, 16),
            Ok(Some(buffer_id(2)))
        );
        refused(&mut queue);
        assert_eq!(queue.poll(client, id, &mut []), Ok(16));

        // The service exits with it in service: requeued, still the client's.
        let id = queue.submit(client, OBJECT_OP_READ, 1, 0, &[]).unwrap();
        queue.service_next().unwrap();
        assert_eq!(queue.requeue_in_service(), 1);
        refused(&mut queue);
        assert_eq!(queue.service_next().unwrap().request_id, id);
        queue.service_complete(id, 0, &[]).unwrap();
        assert_eq!(queue.poll(client, id, &mut out), Ok(0));

        // Package loads for the client, withdrawn or not, leave its own slot.
        let load = queue
            .submit_kernel_load_at(client, OBJECT_OP_READ_AT, 1, 0, 0, &[0; 4])
            .unwrap();
        let id = queue.submit(client, OBJECT_OP_READ, 1, 0, &[]).unwrap();
        refused(&mut queue);
        queue.cancel_kernel_load(client, load);
        refused(&mut queue);

        // The client exits with its request held; a new process under its pid starts afresh.
        assert_eq!(queue.reclaim_for_holder(client), 1);
        assert_eq!(
            queue.poll(client, id, &mut out),
            Err(SyscallQueueError::InvalidRequest)
        );
        queue
            .submit_staged(client, OBJECT_OP_WRITE_AT, 1, 0, 0, 16, buffer_id(3), 0)
            .unwrap();
        refused(&mut queue);
        // And again, holding a pin: its exit releases that pin once and frees the slot.
        let mut released = std::vec::Vec::new();
        assert_eq!(
            queue.reclaim_for_holder_releasing(client, |buffer| released.push(buffer)),
            1
        );
        assert_eq!(released, [buffer_id(3)]);
        assert!(queue.slots.iter().all(|slot| slot.state == SlotState::Free));
        queue.submit(client, OBJECT_OP_READ, 1, 0, &[]).unwrap();
    }

    #[test]
    fn poll_deadline_zero_means_none_and_others_are_absolute() {
        assert_eq!(
            decode_poll_deadline(OBJECT_POLL_NO_DEADLINE, true),
            Ok(None)
        );
        assert_eq!(
            decode_poll_deadline(OBJECT_POLL_NO_DEADLINE, false),
            Ok(None)
        );
        for deadline in [1, 5_000_000, u64::MAX] {
            assert_eq!(decode_poll_deadline(deadline, true), Ok(Some(deadline)));
            assert_eq!(decode_poll_deadline(deadline, false), Err(SYSCALL_EINVAL));
        }
    }

    #[test]
    fn poll_deadline_expires_at_or_after_the_deadline_only() {
        let no_clock = || -> u64 { panic!("the clock must not be read without a deadline") };
        assert!(!deadline_passed(None, no_clock));
        assert!(deadline_passed(Some(1), || 500));
        assert!(deadline_passed(Some(500), || 500));
        assert!(!deadline_passed(Some(501), || 500));
        assert!(!deadline_passed(Some(u64::MAX), || u64::MAX - 1));
        assert!(deadline_passed(Some(u64::MAX), || u64::MAX));
    }

    /// #550: `r9` 0 and 1 carry no deadline and need no clock, as before; a deadline is
    /// microseconds in, nanoseconds out, and refused without a calibrated clock.
    #[test]
    fn service_deadlines_are_absolute_microseconds_above_the_mode() {
        for calibrated in [false, true] {
            assert_eq!(decode_service_deadline(0, calibrated), Ok(None));
            assert_eq!(decode_service_deadline(1, calibrated), Ok(None));
            for bad in [2, 0xFF, 0x102, u64::MAX] {
                assert_eq!(
                    decode_service_deadline(bad, calibrated),
                    Err(SYSCALL_EINVAL)
                );
            }
        }
        for mode in [0, 1] {
            let raw = 7 << 8 | mode;
            assert_eq!(decode_service_deadline(raw, true), Ok(Some(7_000)));
            assert_eq!(decode_service_deadline(raw, false), Err(SYSCALL_EINVAL));
            // One the nanosecond clock cannot reach never passes early.
            assert_eq!(
                decode_service_deadline(u64::MAX << 8 | mode, true),
                Ok(Some(u64::MAX))
            );
        }
    }

    /// #550: with nothing to hand, a stop notice goes before a timeout, a past deadline is
    /// answered at once, and without a deadline the clock is never read.
    #[test]
    fn service_next_with_nothing_to_hand_answers_stop_then_timeout() {
        let no_clock = || -> u64 { panic!("the clock must not be read") };
        assert_eq!(unserved_answer(true, None, no_clock), Some(0));
        assert_eq!(unserved_answer(false, None, no_clock), None);
        assert_eq!(unserved_answer(true, Some(1), || 500), Some(0));
        for passed in [1, 499, 500] {
            assert_eq!(
                unserved_answer(false, Some(passed), || 500),
                Some(OBJECT_SERVICE_NEXT_TIMED_OUT)
            );
        }
        assert_eq!(unserved_answer(false, Some(501), || 500), None);
    }

    /// #550: a wait without a deadline completes as it did before deadlines; one with a deadline
    /// runs the syscall again on every outcome, so a timeout is answered only after the queue
    /// and the stop notice were looked at once more. The restarted call keeps `r9`, and so its
    /// absolute deadline.
    #[test]
    fn a_service_wait_that_times_out_looks_for_work_again() {
        use crate::sched::wait::{apply_blocked_resume, WaitOutcome, SYSCALL_INSTRUCTION_BYTES};
        assert_eq!(
            service_wait_resume(None),
            BlockedResume::RestartSyscall {
                nr: SYSCALL_NR_CAP_OBJECT,
                timeout_rax: SYSCALL_EINVAL,
            }
        );
        for outcome in [
            WaitOutcome::Woken,
            WaitOutcome::TimedOut,
            WaitOutcome::Cancelled,
        ] {
            let mut frame = poll_frame(0);
            frame.rdi = OBJECT_SUBOP_SERVICE_NEXT;
            frame.r9 = 7 << 8 | 1;
            let rip = frame.user_rip;
            apply_blocked_resume(&mut frame, service_wait_resume(Some(7_000)), outcome);
            assert_eq!(frame.rax, SYSCALL_NR_CAP_OBJECT);
            assert_eq!(frame.user_rip, rip - SYSCALL_INSTRUCTION_BYTES);
            assert_eq!(frame.rdi, OBJECT_SUBOP_SERVICE_NEXT);
            assert_eq!(frame.r9, 7 << 8 | 1);
        }
    }

    #[test]
    fn poll_timeout_leaves_the_request_queued_for_a_later_poll() {
        let mut queue = ObjectRequestQueue::new();
        let client = HolderId(40);
        let request_id = queue.submit(client, OBJECT_OP_READ, 7, 0, &[]).unwrap();
        let mut out = [0u8; 8];
        assert_eq!(
            queue.poll(client, request_id, &mut out),
            Ok(OBJECT_STATUS_PENDING)
        );
        let request = queue
            .service_next()
            .expect("still pending after the timeout");
        assert_eq!(request.request_id, request_id);
        queue.service_complete(request_id, 0, b"late").unwrap();
        assert_eq!(queue.poll(client, request_id, &mut out), Ok(4));
        assert_eq!(&out[..4], b"late");
    }

    /// Completions that land before the client polls must not fill the pending-wake table
    /// that `NativeOutcome` waiters (the net service) rely on.
    #[test]
    fn completions_before_poll_leave_the_pending_wake_table_free() {
        use crate::sched::wait::{
            consume_pending_wake_for_tests, pending_wake_keys_for_tests, wake_all, MAX_WAITERS,
        };
        let is_object_queue_key = |key: u64| matches!(key >> 56, 0x46 | 0x47);
        let mut queue = ObjectRequestQueue::new();
        let client = HolderId(42);
        let mut out = [0u8; 8];
        for _ in 0..2 * MAX_WAITERS {
            let request_id = queue.submit(client, OBJECT_OP_READ, 7, 0, &[]).unwrap();
            let request = queue.service_next().expect("pending");
            queue
                .service_complete(request.request_id, 0, b"ok")
                .unwrap();
            assert_eq!(queue.poll(client, request_id, &mut out), Ok(2));
        }
        assert!(!pending_wake_keys_for_tests()
            .into_iter()
            .any(is_object_queue_key));

        let native_key = WaitKey(0x54 << 56 | 0xE200_0001);
        assert_eq!(wake_all(native_key), 0);
        assert!(
            consume_pending_wake_for_tests(native_key),
            "a NativeOutcome waiter's wake was dropped"
        );
    }

    #[test]
    fn object_queue_code_never_records_pending_wakes() {
        let code = include_str!("object.rs")
            .split("mod tests {")
            .next()
            .unwrap();
        for forbidden in ["wake_all(", "wake_one("] {
            assert!(!code.contains(forbidden), "{forbidden}");
        }
    }

    fn poll_frame(deadline: u64) -> SyscallContext {
        SyscallContext {
            rax: SYSCALL_NR_CAP_OBJECT,
            rdx: 0,
            rbx: 0,
            rbp: 0,
            rsi: 1,
            rdi: OBJECT_SUBOP_POLL,
            r8: deadline,
            r9: 0,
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

    #[test]
    fn poll_handler_refuses_a_deadline_without_a_calibrated_clock() {
        crate::time::set_test_monotonic_tsc(0, 0);
        let mut frame = poll_frame(100);
        handle_syscall(&mut frame);
        assert_eq!(frame.rax, SYSCALL_EINVAL);

        crate::time::set_test_monotonic_tsc(1_000_000_000, 0);
        let mut frame = poll_frame(100);
        handle_syscall(&mut frame);
        assert_eq!(frame.rax, SYSCALL_EACCES);
        let mut frame = poll_frame(OBJECT_POLL_NO_DEADLINE);
        crate::time::set_test_monotonic_tsc(0, 0);
        handle_syscall(&mut frame);
        assert_eq!(frame.rax, SYSCALL_EACCES);
    }

    #[test]
    fn pending_bootstrap_grant_rolls_back_when_bootstrap_table_is_full() {
        use clean_slate_capability::list_holder;

        use super::register_pending_bootstrap_grant;
        use crate::capability::bootstrap_grant::{
            discard_bootstrap_grants_for_holder, register_bootstrap_grant,
        };
        use crate::capability::{grant_root, revoke_for_holder};

        let holder = HolderId(88_881);
        let target_object = 4242u64;
        // Other holders fill the bootstrap table, so `holder` stays under its slot quota.
        let filler = |object_id: u64| HolderId(88_900 + object_id);
        for object_id in 0..16u64 {
            let handle = grant_root(
                filler(object_id),
                ResourceRef::object(object_id + 10_000),
                Rights::READ,
            )
            .expect("fill bootstrap grants");
            register_bootstrap_grant(filler(object_id), handle).expect("register filler grant");
        }
        let live_before = with_capability_space(|table| table.live_count());
        let listed_before = with_capability_space(|table| {
            let mut cursor = 0usize;
            let mut found = false;
            while let Some((next, _handle, record)) = list_holder(table, holder, cursor) {
                if record.resource.id == target_object {
                    found = true;
                }
                cursor = next;
            }
            found
        });
        assert_eq!(
            register_pending_bootstrap_grant(holder, target_object, Rights::READ),
            Err(CapabilityError::CapacityExhausted)
        );
        let live_after = with_capability_space(|table| table.live_count());
        assert_eq!(live_before, live_after);
        let listed_after = with_capability_space(|table| {
            let mut cursor = 0usize;
            let mut found = false;
            while let Some((next, _handle, record)) = list_holder(table, holder, cursor) {
                if record.resource.id == target_object {
                    found = true;
                }
                cursor = next;
            }
            found
        });
        assert_eq!(listed_before, listed_after);
        assert!(!listed_after);
        for object_id in 0..16u64 {
            discard_bootstrap_grants_for_holder(filler(object_id));
            revoke_for_holder(filler(object_id));
        }
        revoke_for_holder(holder);
    }

    // ---- #458 the file picker's grant ---------------------------------------------------

    const HOME: u64 = directory::HOME_DIRECTORY_ID;
    const NOTE: u64 = directory::FOLDER_ID_BASE + 40;
    const PICKER: HolderId = HolderId(30);
    const APP: HolderId = HolderId(31);

    fn ticket(parent: u64, mode: u64) -> PickTicket {
        PickTicket {
            session: 1,
            mode,
            parent,
            parent_resource: HOME,
        }
    }

    const COMPOSITOR: HolderId = HolderId(32);
    const PICK_SERIAL: u64 = 9;
    const PICK_REQUEST: u64 = 0x633;

    fn live_generation(pid: u64) -> Option<u64> {
        crate::service::file_picker::caller_generation(HolderId(pid))
    }

    /// The pick parties on this test thread's kernel state: the picker, the app and the
    /// compositor are live processes, the picker holds `HOME` with `READ | DIRECTORY`, and
    /// the compositor has an open session for pick `PICK_SERIAL`. Returns the session id and
    /// the picker's folder handle.
    fn open_pick_session() -> (u64, u64) {
        for pid in [PICKER, APP, COMPOSITOR] {
            if live_generation(pid.0).is_none() {
                crate::process::register_test_process(pid.0);
            }
        }
        let home = grant_object_capability(PICKER, HOME, Rights::READ.union(Rights::DIRECTORY))
            .expect("picker's folder")
            .encode();
        let live = |who: HolderId| (who, live_generation(who.0).expect("registered"));
        let session = crate::service::file_picker::sessions().begin(
            live(APP),
            live(PICKER),
            live(COMPOSITOR),
            PICK_MODE_OPEN,
            PICK_SERIAL,
        );
        (session, home)
    }

    /// The compositor process exits and a new instance takes its pid.
    fn restart_compositor() {
        let process = unsafe { crate::process::process_registry_mut() }
            .get_mut(COMPOSITOR.0)
            .expect("compositor");
        process.instance_generation =
            clean_slate_service_lifecycle::InstanceGeneration(process.instance_generation.0 + 1);
    }

    fn audit_records_from(first: u64) -> std::vec::Vec<AuditEvent> {
        super::super::audit::with_audit_log(|log| {
            (first..log.next_sequence())
                .filter_map(|sequence| log.get(sequence))
                .collect()
        })
    }

    fn next_audit_sequence() -> u64 {
        super::super::audit::with_audit_log(|log| log.next_sequence())
    }

    fn refused_by(error: CapabilityError) -> clean_slate_capability::AuditOutcome {
        clean_slate_capability::AuditOutcome::from_result(Err(error))
    }

    /// The `Delegate` refusal a refused pick submit writes: the picker as actor and subject,
    /// the object the submit named.
    fn assert_pick_refusal(event: &AuditEvent, object: u64) {
        assert_eq!(event.kind, AuditKind::Delegate);
        assert_eq!(
            (event.actor, event.subject, event.resource_id),
            (PICKER, PICKER, object)
        );
        assert_eq!(
            event.outcome,
            refused_by(CapabilityError::UnauthorizedHolder)
        );
    }

    /// The picker submits `serial`'s pick, claims it, and the storage service serves it with
    /// `NOTE`: the poll's grant. Returns the claim's status and the grant's.
    fn pick_and_grant(home: u64, serial: u64) -> (Result<u64, u64>, Option<u64>) {
        let claim = match claim_pick(PICKER, OBJECT_OP_LOOKUP, HOME, serial, live_generation) {
            Ok(claim) => claim,
            Err(status) => return (Err(status), None),
        };
        crate::service::file_picker::sessions().attach(claim.session, PICK_REQUEST);
        let mut ticket = ticket(home, claim.mode);
        ticket.session = claim.session;
        (
            Ok(claim.session),
            Some(mint_pick(PICKER, PICK_REQUEST, ticket, NOTE)),
        )
    }

    /// #633: the stale submits of one session leave one `Delegate` refusal record, whatever
    /// their number, and a valid pick after them is still granted and recorded, with the stale
    /// record still in the ring.
    #[test]
    fn stale_picks_of_a_session_leave_one_record_and_a_valid_pick_is_still_recorded() {
        let (session, home) = open_pick_session();
        let first = next_audit_sequence();
        for _ in 0..64 {
            assert_eq!(
                claim_pick(
                    PICKER,
                    OBJECT_OP_LOOKUP,
                    HOME,
                    PICK_SERIAL + 1,
                    live_generation
                ),
                Err(SYSCALL_EACCES)
            );
        }
        let records = audit_records_from(first);
        assert_eq!(records.len(), 1, "one record for 64 stale submits");
        assert_pick_refusal(&records[0], HOME);
        // The session's own pick is still taken, and its grant recorded.
        let (claimed, granted) = pick_and_grant(home, PICK_SERIAL);
        assert_eq!(claimed, Ok(session));
        let handle = granted.expect("a grant");
        assert!(CapabilityHandle::decode(handle).is_ok(), "{handle:#x}");
        let records = audit_records_from(first);
        assert_pick_refusal(&records[0], HOME);
        let grant = records[1..]
            .iter()
            .find(|event| event.kind == AuditKind::Delegate)
            .expect("the grant's record");
        assert_eq!(
            (grant.actor, grant.subject, grant.resource_id),
            (PICKER, APP, NOTE)
        );
        assert_eq!(
            grant.outcome,
            clean_slate_capability::AuditOutcome::from_result(Ok(()))
        );
        assert_eq!(crate::service::file_picker::sessions().open(), None);
    }

    /// #638: a picker repeating a refused submit prints one deny line per kind in a session,
    /// and its records are what they were (one for the stale submits, one for the compositor
    /// gone); the refusals after the session ended are printed once more after the count of
    /// those folded. Without the `DenyLine` check in `claim_pick` 64 stale lines are printed
    /// and the first assertion on the log fails.
    #[test]
    fn a_looping_pickers_deny_lines_are_folded_and_its_records_unchanged() {
        open_pick_session();
        crate::diagnostics::log::capture_test_log();
        let first = next_audit_sequence();
        let submit = |serial: u64| {
            claim_pick(PICKER, OBJECT_OP_LOOKUP, HOME, serial, live_generation)
                .map(|claim| claim.session)
        };
        let deny = |reason: &str| {
            format!(
                "[CAP ] deny holder={} object={HOME} op={} reason={reason}\n",
                PICKER.0,
                op_name(OBJECT_OP_LOOKUP)
            )
        };
        for _ in 0..64 {
            assert_eq!(submit(PICK_SERIAL + 1), Err(SYSCALL_EACCES));
        }
        assert_eq!(
            crate::diagnostics::log::take_test_log(),
            deny("no-authority"),
            "one line for 64 stale submits"
        );
        restart_compositor();
        for _ in 0..8 {
            assert_eq!(submit(PICK_SERIAL), Err(SYSCALL_EACCES));
        }
        assert_eq!(
            crate::diagnostics::log::take_test_log(),
            format!(
                "[CAP ] pick deny x63 holder={}\n{}{}",
                PICKER.0,
                deny("no-authority"),
                deny("missing-right")
            ),
            "the count as the session ends, the compositor gone, then the first refusal with \
             no session"
        );
        let records = audit_records_from(first);
        assert_eq!(records.len(), 2);
        assert_pick_refusal(&records[0], HOME);
        assert_pick_refusal(&records[1], HOME);
    }

    /// The compositor's port teardown (the W5 `Port` slot), as process exit runs it.
    fn compositor_teardown() {
        let generation = live_generation(COMPOSITOR.0).expect("compositor");
        crate::service::port::on_holder_exit(
            COMPOSITOR,
            clean_slate_service_lifecycle::InstanceGeneration(
                u32::try_from(generation).expect("32-bit generation"),
            ),
        );
    }

    /// #638 (review M1): after the compositor's teardown ended a session that could still take
    /// a pick, the picker's next submit is refused and recorded as a `Delegate` refusal, once,
    /// as when the session outlived its compositor; another process's submit in between is
    /// refused without a record and does not use up that record. Without the marker
    /// `Sessions::server_exited` leaves, no record is written and the first `len` assertion
    /// fails.
    #[test]
    fn a_pick_after_the_compositors_teardown_is_still_recorded_once() {
        open_pick_session();
        compositor_teardown();
        assert_eq!(crate::service::file_picker::sessions().open(), None);
        let first = next_audit_sequence();
        assert_eq!(
            claim_pick(APP, OBJECT_OP_LOOKUP, HOME, PICK_SERIAL, live_generation).map(|_| ()),
            Err(SYSCALL_EACCES)
        );
        assert_eq!(
            next_audit_sequence(),
            first,
            "a stranger's submit: no record"
        );
        for _ in 0..2 {
            assert_eq!(pick_and_grant(0, PICK_SERIAL), (Err(SYSCALL_EACCES), None));
        }
        let records = audit_records_from(first);
        assert_eq!(records.len(), 1, "{records:?}");
        assert_pick_refusal(&records[0], HOME);
        assert_eq!(records[0].count.max(1), 1, "recorded once");
    }

    /// #638 (review 4b): a pick in flight when the compositor's teardown ends its session
    /// mints nothing when polled, and writes one `Delegate` refusal.
    #[test]
    fn a_pick_in_flight_at_the_compositors_teardown_mints_nothing() {
        let (session, home) = open_pick_session();
        let claim = claim_pick(PICKER, OBJECT_OP_LOOKUP, HOME, PICK_SERIAL, live_generation)
            .expect("claimed while the compositor is live");
        crate::service::file_picker::sessions().attach(claim.session, PICK_REQUEST);
        compositor_teardown();
        let mut ticket = ticket(home, claim.mode);
        ticket.session = session;
        let first = next_audit_sequence();
        assert_eq!(
            mint_pick(PICKER, PICK_REQUEST, ticket, NOTE),
            SYSCALL_EACCES
        );
        let records = audit_records_from(first);
        assert_eq!(records.len(), 1, "{records:?}");
        assert_eq!(records[0].kind, AuditKind::Delegate);
        assert_eq!(records[0].resource_id, NOTE);
        assert_eq!(
            records[0].outcome,
            refused_by(CapabilityError::UnauthorizedHolder)
        );
        let app_holds_note = with_capability_space(|table| {
            let mut cursor = 0usize;
            let mut found = false;
            while let Some((next, _, record)) = crate::capability::list_holder(table, APP, cursor) {
                found |= record.resource.id == NOTE;
                cursor = next;
            }
            found
        });
        assert!(!app_holds_note, "the app holds no capability on the file");
    }

    /// #638 (review 4c): another holder's refusal between a folding picker's is printed every
    /// time.
    #[test]
    fn another_holders_refusal_is_printed_between_a_folding_pickers() {
        open_pick_session();
        crate::diagnostics::log::capture_test_log();
        let line = |holder: HolderId, reason: &str| {
            format!(
                "[CAP ] deny holder={} object={HOME} op={} reason={reason}\n",
                holder.0,
                op_name(OBJECT_OP_LOOKUP)
            )
        };
        for round in 0..3 {
            for _ in 0..4 {
                let _ = claim_pick(
                    PICKER,
                    OBJECT_OP_LOOKUP,
                    HOME,
                    PICK_SERIAL + 1,
                    live_generation,
                );
            }
            let _ = claim_pick(APP, OBJECT_OP_LOOKUP, HOME, PICK_SERIAL, live_generation);
            let log = crate::diagnostics::log::take_test_log();
            assert!(
                log.ends_with(&line(APP, "missing-right")),
                "round {round}: {log}"
            );
        }
    }

    /// #632: once the compositor instance that began a session has exited, the picker's
    /// submit, even with the session's own serial, takes no pick: it is refused, audited once,
    /// and ends the session. A new compositor instance's session takes its pick.
    #[test]
    fn a_pick_after_its_compositor_exited_is_refused_and_audited() {
        open_pick_session();
        restart_compositor();
        let first = next_audit_sequence();
        assert_eq!(pick_and_grant(0, PICK_SERIAL), (Err(SYSCALL_EACCES), None));
        let records = audit_records_from(first);
        assert_eq!(records.len(), 1);
        assert_pick_refusal(&records[0], HOME);
        assert_eq!(crate::service::file_picker::sessions().open(), None);
        // No session now: a further submit is refused without a record.
        let first = next_audit_sequence();
        assert_eq!(pick_and_grant(0, PICK_SERIAL), (Err(SYSCALL_EACCES), None));
        assert_eq!(next_audit_sequence(), first);
        // The new compositor instance begins a session, and it takes its pick.
        let (session, home) = open_pick_session();
        let (claimed, granted) = pick_and_grant(home, PICK_SERIAL);
        assert_eq!(claimed, Ok(session));
        assert!(CapabilityHandle::decode(granted.expect("a grant")).is_ok());
    }

    /// #632, #633: a session that has recorded its stale submit and then loses its compositor
    /// still records the refusal that ends it: two records, the session's most.
    #[test]
    fn a_session_with_a_stale_record_still_records_its_compositor_gone() {
        open_pick_session();
        let first = next_audit_sequence();
        for serial in [PICK_SERIAL + 1, PICK_SERIAL + 1] {
            assert_eq!(
                claim_pick(PICKER, OBJECT_OP_LOOKUP, HOME, serial, live_generation),
                Err(SYSCALL_EACCES)
            );
        }
        restart_compositor();
        for _ in 0..2 {
            assert_eq!(
                claim_pick(PICKER, OBJECT_OP_LOOKUP, HOME, PICK_SERIAL, live_generation),
                Err(SYSCALL_EACCES)
            );
        }
        let records = audit_records_from(first);
        assert_eq!(
            records.len(),
            2,
            "the stale record and the compositor-gone one"
        );
        assert_pick_refusal(&records[0], HOME);
        assert_pick_refusal(&records[1], HOME);
        assert_eq!(crate::service::file_picker::sessions().open(), None);
    }

    /// #632: a pick submitted while the compositor was live, and served after it exited,
    /// grants nothing: the grant is refused and recorded as a `Delegate` refusal for the app.
    #[test]
    fn a_pick_served_after_its_compositor_exited_grants_nothing() {
        let (session, home) = open_pick_session();
        let claim = claim_pick(PICKER, OBJECT_OP_LOOKUP, HOME, PICK_SERIAL, live_generation)
            .expect("claimed while the compositor is live");
        crate::service::file_picker::sessions().attach(claim.session, PICK_REQUEST);
        restart_compositor();
        let mut ticket = ticket(home, claim.mode);
        ticket.session = session;
        let first = next_audit_sequence();
        assert_eq!(
            mint_pick(PICKER, PICK_REQUEST, ticket, NOTE),
            SYSCALL_EACCES
        );
        let records = audit_records_from(first);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].kind, AuditKind::Delegate);
        assert_eq!(
            (records[0].actor, records[0].subject, records[0].resource_id),
            (PICKER, APP, NOTE)
        );
        assert_eq!(
            records[0].outcome,
            refused_by(CapabilityError::UnauthorizedHolder)
        );
        assert_eq!(crate::service::file_picker::sessions().open(), None);
    }

    /// #458: the requester gets exactly `READ` (open) or `READ | WRITE` (save) on the one file,
    /// as a child of the picker's home capability, never `DIRECTORY` or `DELEGATE`, and only
    /// what the picker's own capability holds.
    #[test]
    fn a_pick_mints_the_requester_one_file_with_attenuated_rights() {
        let rwd = Rights::READ.union(Rights::WRITE).union(Rights::DIRECTORY);
        let mut table = CapabilityTable::<32>::new();
        let home = grant_folder(&mut table, PICKER, HOME, rwd);
        for (mode, wanted) in [
            (PICK_MODE_OPEN, Rights::READ),
            (PICK_MODE_SAVE, Rights::READ.union(Rights::WRITE)),
        ] {
            let child = mint_picked_in(&mut table, PICKER, APP, ticket(home, mode), NOTE).unwrap();
            let record = table.record(child).unwrap();
            assert_eq!(record.holder, APP);
            assert_eq!(record.resource, ResourceRef::object(NOTE));
            assert_eq!(record.rights, wanted);
            assert!(!record.rights.contains(Rights::DIRECTORY));
            assert!(!record.rights.contains(Rights::DELEGATE));
            assert_eq!(
                record.provenance.parent,
                Some(CapabilityHandle::decode(home).unwrap())
            );
            assert_eq!(file_handle_directory(&table, &record), Some(HOME));
        }
        // A picker holding read only cannot hand out write.
        let read_only = grant_folder(
            &mut table,
            PICKER,
            HOME,
            Rights::READ.union(Rights::DIRECTORY),
        );
        assert_eq!(
            mint_picked_in(
                &mut table,
                PICKER,
                APP,
                ticket(read_only, PICK_MODE_SAVE),
                NOTE
            ),
            Err(CapabilityError::MissingRight)
        );
        assert!(mint_picked_in(
            &mut table,
            PICKER,
            APP,
            ticket(read_only, PICK_MODE_OPEN),
            NOTE
        )
        .is_ok());
    }

    /// #458: only a store file, through the picker's own live folder capability for the folder
    /// the pick went through, for a requester that is another process.
    #[test]
    fn a_pick_is_refused_outside_the_pickers_own_folder_capability() {
        let rwd = Rights::READ.union(Rights::WRITE).union(Rights::DIRECTORY);
        let mut table = CapabilityTable::<32>::new();
        let home = grant_folder(&mut table, PICKER, HOME, rwd);
        // Not a store id, or the folder itself.
        for file in [HOME, 0x004E_0001, directory::FOLDER_ID_BASE, u64::MAX] {
            assert_eq!(
                mint_picked_in(&mut table, PICKER, APP, ticket(home, PICK_MODE_OPEN), file),
                Err(CapabilityError::WrongResource),
                "{file:#x}"
            );
        }
        // Another holder presenting the picker's handle; the picker handing itself a file.
        assert!(mint_picked_in(&mut table, APP, APP, ticket(home, PICK_MODE_OPEN), NOTE).is_err());
        assert!(mint_picked_in(
            &mut table,
            PICKER,
            PICKER,
            ticket(home, PICK_MODE_OPEN),
            NOTE
        )
        .is_err());
        assert!(mint_picked_in(
            &mut table,
            PICKER,
            HolderId::KERNEL,
            ticket(home, PICK_MODE_OPEN),
            NOTE
        )
        .is_err());
        // A ticket naming another folder than its capability's.
        let mut wrong = ticket(home, PICK_MODE_OPEN);
        wrong.parent_resource = directory::DOCUMENTS_DIRECTORY_ID;
        assert_eq!(
            mint_picked_in(&mut table, PICKER, APP, wrong, NOTE),
            Err(CapabilityError::WrongResource)
        );
        // A capability without `DIRECTORY`, or on a table directory.
        let plain = grant_folder(&mut table, PICKER, HOME, Rights::READ.union(Rights::WRITE));
        assert_eq!(
            mint_picked_in(&mut table, PICKER, APP, ticket(plain, PICK_MODE_OPEN), NOTE),
            Err(CapabilityError::MissingRight)
        );
        let table_dir = grant_folder(&mut table, PICKER, 0x004E_0000, rwd);
        let mut on_table = ticket(table_dir, PICK_MODE_OPEN);
        on_table.parent_resource = 0x004E_0000;
        assert_eq!(
            mint_picked_in(&mut table, PICKER, APP, on_table, NOTE),
            Err(CapabilityError::WrongResource)
        );
        // An unknown mode.
        assert_eq!(
            mint_picked_in(&mut table, PICKER, APP, ticket(home, 3), NOTE),
            Err(CapabilityError::InvalidRights)
        );
        // A revoked picker capability (the picker exited) mints nothing.
        table
            .revoke(CapabilityHandle::decode(home).unwrap())
            .unwrap();
        assert!(
            mint_picked_in(&mut table, PICKER, APP, ticket(home, PICK_MODE_OPEN), NOTE).is_err()
        );
    }

    /// #458: a picked file handle reaches its own file and nothing else: no sibling, no folder
    /// op, no listing, no delete; and only while its parent lives.
    #[test]
    fn a_file_handle_reaches_only_its_file() {
        let rwd = Rights::READ.union(Rights::WRITE).union(Rights::DIRECTORY);
        let mut table = CapabilityTable::<32>::new();
        let home = grant_folder(&mut table, PICKER, HOME, rwd);
        let child =
            mint_picked_in(&mut table, PICKER, APP, ticket(home, PICK_MODE_SAVE), NOTE).unwrap();
        let record = table.record(child).unwrap();
        assert_eq!(object_epoch(record.resource, record.rights, NOTE), Ok(0));
        for other in [
            NOTE + 1,
            HOME,
            directory::DOCUMENTS_DIRECTORY_ID,
            0x004E_0001,
        ] {
            assert_eq!(
                object_epoch(record.resource, record.rights, other),
                Err(CapabilityError::WrongResource),
                "{other:#x}"
            );
        }
        // Every folder op needs `DIRECTORY`, which the handle lacks.
        for op in [
            OBJECT_OP_LIST,
            OBJECT_OP_LOOKUP,
            OBJECT_OP_CREATE_FILE,
            OBJECT_OP_CREATE_FOLDER,
            OBJECT_OP_REMOVE,
            OBJECT_OP_RENAME,
            OBJECT_OP_OPEN_FOLDER,
        ] {
            let required = if matches!(op, OBJECT_OP_LIST | OBJECT_OP_LOOKUP) {
                Rights::DIRECTORY
            } else {
                required_rights(op).unwrap()
            };
            assert!(!record.rights.contains(required), "op {op}");
        }
        // A plain object capability (no parent) is not a file handle; neither is one whose
        // parent was revoked.
        let plain = table
            .grant(
                APP,
                ResourceRef::object(NOTE),
                Rights::READ,
                Provenance::root(APP),
            )
            .unwrap();
        assert_eq!(
            file_handle_directory(&table, &table.record(plain).unwrap()),
            None
        );
        // A child of a folder handle on that same folder, without `DIRECTORY`, is not one
        // either: it names its parent's folder, not a file in it.
        let folder = grant_folder(&mut table, PICKER, FOLDER_A, rwd);
        let folder_handle = CapabilityHandle::decode(folder).unwrap();
        let parent = table.record(folder_handle).unwrap();
        let same = table
            .install(CapabilityRecord {
                state: CapabilityState::Live,
                holder: APP,
                resource: ResourceRef::object(FOLDER_A),
                rights: Rights::READ,
                provenance: Provenance::child_of(folder_handle, &parent.provenance).unwrap(),
                generation: 0,
            })
            .unwrap();
        assert_eq!(
            file_handle_directory(&table, &table.record(same).unwrap()),
            None
        );
        table
            .revoke(CapabilityHandle::decode(home).unwrap())
            .unwrap();
        assert_eq!(file_handle_directory(&table, &record), None);
    }

    // ---- #459 open-with: the hand-over's grant -------------------------------------------

    const SHELL: HolderId = HolderId(40);
    const DOCS: HolderId = HolderId(41);
    const STRANGER: HolderId = HolderId(42);

    fn staged(parent: u64, rights: Rights) -> crate::service::handover::Staged {
        let mut name = [0u8; clean_slate_native_abi::handover::HANDED_OVER_NAME_MAX];
        name[..8].copy_from_slice(b"note.txt");
        crate::service::handover::Staged {
            requester: SHELL,
            requester_generation: 1,
            target: clean_slate_service_fixtures::DOCUMENTS_SERVICE_ID,
            rights,
            parent,
            parent_resource: HOME,
            file: NOTE,
            name,
            name_len: 8,
        }
    }

    /// #459: the receiver gets exactly the staged rights on the one file, as a child of the
    /// requester's home capability: never `DIRECTORY`, `DELEGATE` or `INSPECT`, never more
    /// than that capability holds, and only for another process.
    #[test]
    fn a_hand_over_mints_the_receiver_one_file_with_the_chosen_rights() {
        let rwd = Rights::READ.union(Rights::WRITE).union(Rights::DIRECTORY);
        let mut table = CapabilityTable::<32>::new();
        let home = grant_folder(&mut table, SHELL, HOME, rwd);
        for rights in [Rights::READ, Rights::READ.union(Rights::WRITE)] {
            let child = mint_handed_over_in(&mut table, &staged(home, rights), DOCS).unwrap();
            let record = table.record(child).unwrap();
            assert_eq!(record.holder, DOCS);
            assert_eq!(record.resource, ResourceRef::object(NOTE));
            assert_eq!(record.rights, rights);
            assert_eq!(
                record.provenance.parent,
                Some(CapabilityHandle::decode(home).unwrap())
            );
            assert_eq!(file_handle_directory(&table, &record), Some(HOME));
        }
        // Rights a hand-over never gives, even when the parent holds them.
        let all = rwd.union(Rights::DELEGATE).union(Rights::INSPECT);
        let wide = grant_folder(&mut table, SHELL, HOME, all);
        for rights in [
            Rights::WRITE,
            Rights::empty(),
            Rights::READ.union(Rights::DIRECTORY),
            Rights::READ.union(Rights::DELEGATE),
            Rights::READ.union(Rights::INSPECT),
        ] {
            assert_eq!(
                mint_handed_over_in(&mut table, &staged(wide, rights), DOCS),
                Err(CapabilityError::InvalidRights),
                "{rights:?}"
            );
        }
        // A requester holding read only cannot hand out write.
        let read_only = grant_folder(
            &mut table,
            SHELL,
            HOME,
            Rights::READ.union(Rights::DIRECTORY),
        );
        assert_eq!(
            mint_handed_over_in(
                &mut table,
                &staged(read_only, Rights::READ.union(Rights::WRITE)),
                DOCS
            ),
            Err(CapabilityError::MissingRight)
        );
        // Not to the requester itself, nor to the kernel.
        for receiver in [SHELL, HolderId::KERNEL] {
            assert_eq!(
                mint_handed_over_in(&mut table, &staged(home, Rights::READ), receiver),
                Err(CapabilityError::UnauthorizedHolder)
            );
        }
    }

    /// #459: a receiver whose capability slots are full (its allowance is set only after its
    /// launch page is written, so the mint counts against the default quota) is minted
    /// nothing: the mint is refused and the launch fails with it.
    #[test]
    fn a_hand_over_to_a_receiver_with_no_free_slot_mints_nothing() {
        let rwd = Rights::READ.union(Rights::WRITE).union(Rights::DIRECTORY);
        let mut table = CapabilityTable::<32>::with_holder_quota(2);
        let home = grant_folder(&mut table, SHELL, HOME, rwd);
        grant_folder(&mut table, DOCS, HOME, rwd);
        grant_folder(&mut table, DOCS, directory::DOCUMENTS_DIRECTORY_ID, rwd);
        let before = table.live_count();
        assert_eq!(
            mint_handed_over_in(&mut table, &staged(home, Rights::READ), DOCS),
            Err(CapabilityError::QuotaExceeded)
        );
        assert_eq!(table.live_count(), before);
    }

    /// #459: the mint goes through the requester's own capability only: another holder's
    /// handle, a capability on another folder, a names-only one, a revoked one (the requester
    /// exited) or a folder for a file mint nothing.
    #[test]
    fn a_hand_over_is_refused_outside_the_requesters_own_folder_capability() {
        let rwd = Rights::READ.union(Rights::WRITE).union(Rights::DIRECTORY);
        let mut table = CapabilityTable::<32>::new();
        let home = grant_folder(&mut table, SHELL, HOME, rwd);
        // The stranger's own home capability, named as if it were the shell's.
        let strangers = grant_folder(&mut table, STRANGER, HOME, rwd);
        assert!(mint_handed_over_in(&mut table, &staged(strangers, Rights::READ), DOCS).is_err());
        // A capability on Documents named as home's.
        let documents = grant_folder(&mut table, SHELL, directory::DOCUMENTS_DIRECTORY_ID, rwd);
        assert_eq!(
            mint_handed_over_in(&mut table, &staged(documents, Rights::READ), DOCS),
            Err(CapabilityError::WrongResource)
        );
        // Names only: no `READ`.
        let names = grant_folder(
            &mut table,
            SHELL,
            HOME,
            Rights::INSPECT.union(Rights::DIRECTORY),
        );
        assert!(mint_handed_over_in(&mut table, &staged(names, Rights::READ), DOCS).is_err());
        // The folder itself, or an id that is no store file.
        for file in [HOME, 0x004E_0001, u64::MAX] {
            let mut bad = staged(home, Rights::READ);
            bad.file = file;
            assert_eq!(
                mint_handed_over_in(&mut table, &bad, DOCS),
                Err(CapabilityError::WrongResource),
                "{file:#x}"
            );
        }
        table
            .revoke(CapabilityHandle::decode(home).unwrap())
            .unwrap();
        assert!(mint_handed_over_in(&mut table, &staged(home, Rights::READ), DOCS).is_err());
    }

    /// #459: the handed-over file reaches its file and nothing else; no other holder can use
    /// the handle, so an app that was not handed the file cannot obtain it by naming the
    /// handle or the id; and it ends with the requester's capability.
    #[test]
    fn a_handed_over_file_reaches_only_its_file_and_only_for_its_receiver() {
        let rwd = Rights::READ.union(Rights::WRITE).union(Rights::DIRECTORY);
        let mut table = CapabilityTable::<32>::new();
        let home = grant_folder(&mut table, SHELL, HOME, rwd);
        let child = mint_handed_over_in(
            &mut table,
            &staged(home, Rights::READ.union(Rights::WRITE)),
            DOCS,
        )
        .unwrap();
        let record = table.record(child).unwrap();
        assert_eq!(object_epoch(record.resource, record.rights, NOTE), Ok(0));
        for other in [NOTE + 1, NOTE - 1, HOME, directory::DOCUMENTS_DIRECTORY_ID] {
            assert_eq!(
                object_epoch(record.resource, record.rights, other),
                Err(CapabilityError::WrongResource),
                "{other:#x}"
            );
        }
        // Every folder op needs `DIRECTORY`, which the handle lacks.
        for op in [
            OBJECT_OP_LIST,
            OBJECT_OP_LOOKUP,
            OBJECT_OP_CREATE_FILE,
            OBJECT_OP_REMOVE,
            OBJECT_OP_RENAME,
            OBJECT_OP_OPEN_FOLDER,
        ] {
            let required = object_op_rights(op).unwrap();
            assert!(!record.rights.contains(required), "op {op}");
        }
        assert_eq!(
            object_op_reach(&table, &record, OBJECT_OP_DELETE, NOTE, 0).map(|_| ()),
            Err((CapabilityError::MissingRight, OBJECT_NO_DIRECTORY))
        );
        // The stranger presenting the receiver's handle.
        assert_eq!(
            table.authorize_class(
                STRANGER,
                child,
                ResourceClass::PersistentObject,
                Rights::READ
            ),
            Err(CapabilityError::UnauthorizedHolder)
        );
        // Revoking the requester's home capability (the shell exiting) ends its reach: it
        // names no folder, so every request through it is refused.
        table
            .revoke(CapabilityHandle::decode(home).unwrap())
            .unwrap();
        assert_eq!(file_handle_directory(&table, &record), None);
        assert_eq!(
            object_op_reach(&table, &record, OBJECT_OP_READ_AT, NOTE, 0).map(|_| ()),
            Err((CapabilityError::WrongResource, OBJECT_NO_DIRECTORY))
        );
    }

    /// #459: the kernel reads a done open-with lookup before the poll frees it: the ticket,
    /// and the record only for a served lookup of a store file, polled by its own client.
    #[test]
    fn a_done_hand_over_names_its_file_only_when_served_with_one() {
        use clean_slate_native_abi::object::FolderEntryKind;
        let ticket = HandOverTicket {
            target: clean_slate_service_fixtures::DOCUMENTS_SERVICE_ID,
            rights: Rights::READ,
            parent: 0x77,
            parent_resource: HOME,
        };
        let complete = |status: u64, record: Option<FolderRecord>| {
            let mut queue = ObjectRequestQueue::new();
            let request = queue
                .submit_native_at(SHELL, OBJECT_OP_LOOKUP, HOME, 0, 0, b"note.txt")
                .unwrap();
            queue.set_hand_over(request, ticket);
            queue.set_unledgered(request);
            queue.service_next().unwrap();
            assert_eq!(queue.done_hand_over(SHELL, request), None, "not done yet");
            assert_eq!(
                queue.access_facts(request, NOTE, FileAccess::Read),
                None,
                "the storage service records nothing of the lookup"
            );
            let bytes = record.map_or([0u8; FOLDER_RECORD_BYTES], |record| record.encode());
            queue.service_complete(request, status, &bytes).unwrap();
            assert_eq!(
                queue.done_hand_over(DOCS, request),
                None,
                "only the client's"
            );
            assert_eq!(queue.done_pick(SHELL, request), None, "not a pick");
            queue.done_hand_over(SHELL, request).map(|done| {
                assert_eq!(done.ticket, ticket);
                done.file.map(|file| file.id)
            })
        };
        let file = |id| FolderRecord::new(id, 5, 0, FolderEntryKind::File, b"note.txt");
        assert_eq!(complete(0, Some(file(NOTE))), Some(Some(NOTE)));
        let folder = FolderRecord::new(NOTE, 5, 0, FolderEntryKind::Folder, b"note.txt");
        for (status, record) in [
            (0, Some(folder)),
            (0, Some(file(0x004E_0001))),
            (
                clean_slate_service_fixtures::OBJECT_STATUS_NOT_FOUND,
                Some(file(NOTE)),
            ),
            (0, None),
        ] {
            assert_eq!(complete(status, record), Some(None), "{status} {record:?}");
        }
    }

    /// #458: the kernel reads a done pick before the poll frees it: the ticket, and the file
    /// only for a served request whose record is a store file.
    /// #649: a save pick polled with an output buffer too small is consumed with no grant:
    /// nothing is minted for the requester, the session is released so the picker may submit
    /// again, and the create the storage service served is recorded as the picker's.
    #[test]
    fn a_pick_polled_with_too_small_a_buffer_mints_nothing_and_releases_its_session() {
        use clean_slate_native_abi::object::FolderEntryKind;
        for pid in [PICKER, APP, COMPOSITOR] {
            if live_generation(pid.0).is_none() {
                crate::process::register_test_process(pid.0);
            }
        }
        let home = grant_object_capability(
            PICKER,
            HOME,
            Rights::READ.union(Rights::WRITE).union(Rights::DIRECTORY),
        )
        .expect("picker's folder")
        .encode();
        let live = |who: HolderId| (who, live_generation(who.0).expect("registered"));
        let session = crate::service::file_picker::sessions().begin(
            live(APP),
            live(PICKER),
            live(COMPOSITOR),
            PICK_MODE_SAVE,
            PICK_SERIAL,
        );
        let claim = claim_pick(
            PICKER,
            OBJECT_OP_CREATE_FILE,
            HOME,
            PICK_SERIAL,
            live_generation,
        )
        .expect("the session's pick");
        assert_eq!(claim.session, session);
        let request = queue_mut()
            .submit_native_at(PICKER, OBJECT_OP_CREATE_FILE, HOME, 0, 0, b"note.txt")
            .unwrap();
        crate::service::file_picker::sessions().attach(session, request);
        let mut pick = ticket(home, claim.mode);
        pick.session = session;
        queue_mut().set_pick(request, pick);
        queue_mut().service_next().unwrap();
        let record = FolderRecord::new(NOTE, 5, 0, FolderEntryKind::File, b"note.txt");
        queue_mut()
            .service_complete(request, 0, &record.encode())
            .unwrap();
        let done = queue_mut().done_pick(PICKER, request).expect("a done pick");
        assert_eq!(done.file, Some(NOTE));

        let first = next_audit_sequence();
        let error = queue_mut()
            .poll(PICKER, request, &mut [0u8; 8])
            .expect_err("too small");
        assert_eq!(error, SyscallQueueError::BufferTooSmall);
        refused_pick_poll(PICKER, done, error);
        assert_eq!(
            queue_mut().poll(PICKER, request, &mut [0u8; FOLDER_RECORD_BYTES]),
            Err(SyscallQueueError::InvalidRequest),
            "the poll consumed it"
        );
        let open = crate::service::file_picker::sessions()
            .open()
            .expect("the session is still open");
        assert_eq!(
            open.submitted, None,
            "released: the picker may submit again"
        );
        assert!(!super::super::holder_has_resource_rights(
            APP,
            ResourceRef::object(NOTE),
            Rights::READ
        ));
        let records = audit_records_from(first);
        let creates: std::vec::Vec<_> = records
            .iter()
            .filter_map(AccessRecord::from_event)
            .filter(|access| access.phase == FileAccess::Create.as_u8())
            .collect();
        assert_eq!(creates.len(), 1, "{records:?}");
        assert_eq!((creates[0].actor, creates[0].resource_id), (PICKER, NOTE));
    }
    #[test]
    fn a_done_pick_names_its_file_only_when_served_with_one() {
        use clean_slate_native_abi::object::FolderEntryKind;
        let complete = |op: u64, status: u64, record: Option<FolderRecord>| {
            let mut queue = ObjectRequestQueue::new();
            let request = queue
                .submit_native_at(PICKER, op, HOME, 0, 0, b"note.txt")
                .unwrap();
            let pick = ticket(0x77, PICK_MODE_OPEN);
            queue.set_pick(request, pick);
            queue.set_unledgered(request);
            queue.service_next().unwrap();
            assert_eq!(queue.done_pick(PICKER, request), None, "not done yet");
            assert_eq!(
                queue.access_facts(request, NOTE, FileAccess::Read),
                None,
                "the storage service records nothing of a pick"
            );
            let bytes = record.map_or([0u8; FOLDER_RECORD_BYTES], |record| record.encode());
            queue.service_complete(request, status, &bytes).unwrap();
            assert_eq!(queue.done_pick(APP, request), None, "only the picker's");
            queue.done_pick(PICKER, request).map(|done| {
                assert_eq!(done.ticket, pick);
                done.file
            })
        };
        let file = |id| FolderRecord::new(id, 5, 0, FolderEntryKind::File, b"note.txt");
        assert_eq!(
            complete(OBJECT_OP_LOOKUP, 0, Some(file(NOTE))),
            Some(Some(NOTE))
        );
        assert_eq!(
            complete(OBJECT_OP_CREATE_FILE, 0, Some(file(NOTE))),
            Some(Some(NOTE))
        );
        let folder = FolderRecord::new(NOTE, 5, 0, FolderEntryKind::Folder, b"note.txt");
        for (status, record) in [
            (0, Some(folder)),
            (0, Some(file(0x004E_0001))),
            (
                clean_slate_service_fixtures::OBJECT_STATUS_NOT_FOUND,
                Some(file(NOTE)),
            ),
            (0, None),
        ] {
            assert_eq!(
                complete(OBJECT_OP_LOOKUP, status, record),
                Some(None),
                "{status} {record:?}"
            );
        }
    }

    /// #688: every way a slot returns to free wakes [`OBJECT_SLOT_FREE_KEY`], where a Linux
    /// syscall refused for want of a slot waits: each poll that consumes a completion, a reclaim
    /// at exit, a withdrawn or abandoned load, and an abandoned load at a service exit.
    #[test]
    fn every_slot_release_wakes_the_slot_waiters() {
        const WAITER: u64 = 6_880;
        crate::process::register_test_process(WAITER);
        let generation = crate::process::live_instance_generation(WAITER).expect("registered");
        let woken_by = |label: &str, release: &mut dyn FnMut()| {
            crate::sched::wait::register_waiter_for_tests(
                WAITER,
                generation,
                7,
                OBJECT_SLOT_FREE_KEY,
            );
            release();
            assert_eq!(
                crate::sched::wait::waiters_of_for_tests(WAITER),
                0,
                "{label} freed a slot without waking its waiters"
            );
        };
        let caller = HolderId(6_881);
        let mut queue = ObjectRequestQueue::new();
        let mut out = [0u8; OBJECT_MAX_PAYLOAD_BYTES];
        let done = |queue: &mut ObjectRequestQueue, status: u64, bytes: &[u8]| {
            let id = queue.submit(caller, OBJECT_OP_READ, 1, 0, &[]).unwrap();
            let request = queue.service_next().expect("dequeue");
            queue
                .service_complete(request.request_id, status, bytes)
                .unwrap();
            id
        };
        let id = done(&mut queue, 0, b"ok");
        woken_by("a poll of a completion", &mut || {
            assert_eq!(queue.poll(caller, id, &mut out), Ok(2));
        });
        let id = done(&mut queue, OBJECT_STATUS_NOT_FOUND, &[]);
        woken_by("a poll of a failed completion", &mut || {
            assert!(queue.poll(caller, id, &mut out).is_err());
        });
        let id = done(&mut queue, 0, &[1; 8]);
        woken_by("a poll into a short buffer", &mut || {
            assert_eq!(
                queue.poll(caller, id, &mut [0u8; 2]),
                Err(SyscallQueueError::BufferTooSmall)
            );
        });
        queue.submit(caller, OBJECT_OP_READ, 1, 0, &[]).unwrap();
        woken_by("a reclaim", &mut || {
            assert_eq!(queue.reclaim_for_holder(caller), 1);
        });
        let load = |queue: &mut ObjectRequestQueue| {
            let id = queue
                .submit_at(caller, OBJECT_OP_READ_AT, 1 << 63 | 5, 0, 0, &[0; 8])
                .unwrap();
            queue.set_kernel_load(id);
            id
        };
        let id = load(&mut queue);
        woken_by("a withdrawn load", &mut || {
            queue.cancel_kernel_load(caller, id);
        });
        let id = load(&mut queue);
        let request = queue.service_next().expect("dequeue");
        queue.cancel_kernel_load(caller, id);
        woken_by("an abandoned load's completion", &mut || {
            queue.service_complete(request.request_id, 0, b"x").unwrap();
        });
        let id = load(&mut queue);
        queue.service_next().expect("dequeue");
        queue.cancel_kernel_load(caller, id);
        woken_by("an abandoned load at a service exit", &mut || {
            assert_eq!(queue.requeue_in_service(), 0);
        });
        assert!(queue.slots.iter().all(|slot| slot.state == SlotState::Free));
    }

    /// #688 (review S3): the lines of `code`, the non-test part of a source file, that could
    /// free a queue slot without waking the waiters for one: a free slot (`::free()`) anywhere
    /// but `release_slot`, a fresh slot built whole (`let mut slot = ...`) or the queue's
    /// constructor; and `SlotState::Free` anywhere but a comparison, a match pattern, or the
    /// slot's own constructor (`const fn free`): an assignment (`slot.state =
    /// SlotState::Free`) or a struct literal (`state: SlotState::Free`). Also reports whether
    /// `release_slot` was found.
    fn slot_free_violations(code: &str) -> (std::vec::Vec<std::string::String>, bool) {
        const FREE: &str = "SlotState::Free";
        let code = code.split("\nmod tests {").next().unwrap_or(code);
        // The function the line is in, by its header, and the header's indentation.
        let mut scope: Option<(&str, usize)> = None;
        let mut found = std::vec::Vec::new();
        let mut release_seen = false;
        for raw in code.lines() {
            let indent = raw.len() - raw.trim_start().len();
            let line = raw.trim();
            if scope.is_some_and(|(_, at)| at == indent && line == "}") {
                scope = None;
                continue;
            }
            if line.starts_with("//") {
                continue;
            }
            for header in ["fn release_slot(", "const fn free("] {
                if scope.is_none() && line.contains(header) {
                    scope = Some((header, indent));
                    release_seen |= header == "fn release_slot(";
                }
            }
            let within = |header: &str| scope.is_some_and(|(name, _)| name == header);
            if line.contains("::free()") {
                let built_whole = line.starts_with("let mut slot = ObjectRequestSlot::free();")
                    || line.starts_with("slots: [ObjectRequestSlot::free();");
                let released =
                    within("fn release_slot(") && line == "*slot = ObjectRequestSlot::free();";
                if !built_whole && !released {
                    found.push(line.to_owned());
                }
            }
            let mut rest = line;
            while let Some(at) = rest.find(FREE) {
                let before = rest[..at].trim_end();
                let after = rest[at + FREE.len()..].trim_start();
                let read = before.ends_with("==")
                    || before.ends_with("!=")
                    || after.starts_with("=>")
                    || after.starts_with('|')
                    || after.starts_with(')');
                if !read && !within("const fn free(") {
                    found.push(line.to_owned());
                }
                rest = &rest[at + FREE.len()..];
            }
        }
        (found, release_seen)
    }

    /// #688: a slot returns to free only through [`release_slot`], which wakes the waiters for
    /// one, so a new release path cannot forget the wake.
    #[test]
    fn a_slot_is_freed_only_through_release_slot() {
        for (file, code) in [
            ("object.rs", include_str!("object.rs")),
            ("object_v2.rs", include_str!("object_v2.rs")),
        ] {
            let (found, _) = slot_free_violations(code);
            assert!(
                found.is_empty(),
                "{file}: a slot freed without a wake: {found:?}"
            );
        }
        assert!(
            slot_free_violations(include_str!("object.rs")).1,
            "the scan no longer finds release_slot"
        );
    }

    /// #688 review S3: the scan above is not blind: it catches each way of freeing a slot, and
    /// lets the reads and the two permitted writes through.
    #[test]
    fn the_slot_free_scan_catches_every_form() {
        let wrap =
            |body: &str| std::format!("impl X {{\n    fn f() {{\n        {body}\n    }}\n}}\n");
        for bad in [
            "self.slots[i] = ObjectRequestSlot::free();",
            "*slot = Self::free();",
            "slot.state = SlotState::Free;",
            "self.slots[i].state = SlotState::Free;",
            "*slot = ObjectRequestSlot { state: SlotState::Free, ..*slot };",
            "let s = ObjectRequestSlot {",
        ] {
            let code = if bad.ends_with('{') {
                wrap(&std::format!(
                    "{bad}\n            state: SlotState::Free,\n        }};"
                ))
            } else {
                wrap(bad)
            };
            assert!(!slot_free_violations(&code).0.is_empty(), "missed `{bad}`");
        }
        for fine in [
            "if slot.state == SlotState::Free {}",
            "let busy = slot.state != SlotState::Free;",
            "SlotState::Free => Err(SyscallQueueError::InvalidRequest),",
            "let gone = matches!(slot.state, SlotState::Free);",
            "let mut slot = ObjectRequestSlot::free();",
            "// slot.state = SlotState::Free;",
        ] {
            let found = slot_free_violations(&wrap(fine)).0;
            assert!(found.is_empty(), "flagged `{fine}`: {found:?}");
        }
        let permitted = "impl ObjectRequestSlot {\n    const fn free() -> Self {\n        Self {\n            state: SlotState::Free,\n        }\n    }\n}\nfn release_slot(slot: &mut ObjectRequestSlot) {\n    *slot = ObjectRequestSlot::free();\n    wake();\n}\n";
        assert_eq!(
            slot_free_violations(permitted),
            (std::vec::Vec::new(), true)
        );
        // Outside those functions the same lines are caught.
        let outside = "fn other(slot: &mut ObjectRequestSlot) {\n    *slot = ObjectRequestSlot::free();\n    let s = Slot { state: SlotState::Free };\n}\n";
        assert_eq!(slot_free_violations(outside).0.len(), 2);
    }
}
