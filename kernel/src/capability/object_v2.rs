//! #537: the kernel transport of the v2 storage service request protocol
//! (`clean_slate_native_abi::storage_v2`, `docs/SLATEFS-CORE.md` section 7).
//!
//! A v2 request rides the object request queue as a staged request of op
//! [`OBJECT_OP_V2_REQUEST`]: the kernel authorises it through the capability it names exactly as
//! the v1 op of the same rights and reach ([`authorising_op`]), within the narrower boundary
//! [`v2_boundary`] keeps until #550, binds and pins the caller's shared-buffer slice, and
//! attests the holder, session, capability, rights and capacity in the frame after the header;
//! the frame's epoch, app and directory are attested as for v1. The service gets a copy of the
//! input in its staging area when it takes the request, and its completion is checked against
//! the request before the kernel writes it into the slice. No tree logic runs here: which
//! object a name reaches is the storage service's to decide.

use clean_slate_native_abi::storage_v2::{
    check_slice, V2Attestation, V2Completion, V2Header, V2Op, V2_ATTESTATION_BYTES,
    V2_COMPLETION_BYTES, V2_HEADER_BYTES,
};

use super::*;

/// The v1 op whose rights and reach a v2 request is authorised under: the same rights
/// (`READ`, `WRITE`, `DIRECTORY`), the same folder-directory rules, and for a rename or a link
/// the destination folder (`arg`) checked as a v1 rename's target. A refusal through a ledgered
/// directory is recorded in the mode that op has, as v1's is.
fn authorising_op(op: V2Op) -> u64 {
    match op {
        V2Op::Lookup => OBJECT_OP_LOOKUP,
        V2Op::List => OBJECT_OP_LIST,
        V2Op::CreateFile | V2Op::CreateTemporary => OBJECT_OP_CREATE_FILE,
        V2Op::CreateFolder => OBJECT_OP_CREATE_FOLDER,
        V2Op::ReadAt => OBJECT_OP_READ_AT,
        V2Op::WriteAt => OBJECT_OP_WRITE_AT,
        V2Op::Truncate => OBJECT_OP_TRUNCATE,
        V2Op::Rename | V2Op::Link => OBJECT_OP_RENAME,
        V2Op::Remove => OBJECT_OP_REMOVE,
        V2Op::Commit => OBJECT_OP_COMMIT,
        V2Op::OpenFolder => OBJECT_OP_OPEN_FOLDER,
    }
}

/// The v2 boundary until #550 widens it deliberately, checked once the capability reaches the
/// object:
///
/// - only a folder directory's capability (a fixed folder or a folder handle, with
///   `DIRECTORY`) and never the apps folder's (whose install reporting, #561, has no v2 rules
///   yet): no plain object capability (a picker's file handle, a `/tmp` object), no table
///   directory (an app state directory), no fixed id;
/// - the frame's epoch (the kernel's, from the capability) is the authority: when the
///   capability is bound to an epoch for the object, the header's epoch must be that epoch, and
///   a different one is refused as a stale handle is (`ESTALE`).
fn v2_boundary(
    header: &V2Header,
    record: &CapabilityRecord,
    epoch: u64,
) -> Result<(), CapabilityError> {
    let id = record.resource.id;
    if !record.rights.contains(Rights::DIRECTORY)
        || !directory::is_folder_directory(id)
        || id == apps::APPS_DIRECTORY_ID
    {
        return Err(CapabilityError::WrongResource);
    }
    if epoch != clean_slate_service_fixtures::OBJECT_EPOCH_UNBOUND && header.epoch != epoch {
        return Err(CapabilityError::StaleHandle);
    }
    Ok(())
}

/// `OBJECT_SUBOP_SUBMIT_V2`: `rsi` = object capability handle, `rdx`/`r10` = the 80-byte
/// header, `r8` = the caller's shared-buffer handle, `r9` = the slice's capacity. Returns the
/// request id or a native status ([`submit_v2_for`]).
pub(super) fn handle_submit_v2(frame: &mut SyscallContext) {
    if frame.r10 != V2_HEADER_BYTES as u64
        || validate_user_pointer_range(frame.rdx, frame.r10).is_err()
    {
        frame.rax = SYSCALL_EINVAL;
        return;
    }
    // The header is copied once; nothing the caller changes later reaches the service.
    let mut bytes = [0u8; V2_HEADER_BYTES];
    if copy_from_user(&mut bytes, frame.rdx).is_err() {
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
    let submit = V2Submit {
        holder,
        session: crate::service::instance_generation::live_instance_generation_for_pid(holder.0)
            .map_or(0, |generation| u64::from(generation.0)),
        raw_handle: frame.rsi,
        buffer_handle: frame.r8,
        capacity: frame.r9,
    };
    frame.rax = submit_v2_for(submit, &bytes);
}

/// The caller's side of a v2 submit, as the syscall read it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct V2Submit {
    pub holder: HolderId,
    /// The holder's live instance generation, 0 for none.
    pub session: u64,
    /// The object capability the request goes through.
    pub raw_handle: u64,
    /// The caller's shared buffer.
    pub buffer_handle: u64,
    pub capacity: u64,
}

/// A v2 submit, with the header already copied in: decode and check the header and the slice's
/// shape, authorise it ([`authorising_op`], [`v2_boundary`]; a refusal is audited and logged
/// as v1's is), attest the capability record's resource id and rights with the holder, session
/// and capacity, bind the slice ([`bind_and_queue`]) and attest the origin. Returns the request
/// id or a native status.
pub(super) fn submit_v2_for(submit: V2Submit, bytes: &[u8; V2_HEADER_BYTES]) -> u64 {
    let holder = submit.holder;
    let Ok(header) = V2Header::decode(bytes) else {
        return SYSCALL_EINVAL;
    };
    let rights_ok = header.op != V2Op::OpenFolder
        || u32::try_from(header.arg)
            .ok()
            .and_then(Rights::from_bits)
            .is_some();
    if check_slice(&header, submit.capacity, u64::MAX).is_err() || !rights_ok {
        return SYSCALL_EINVAL;
    }
    let op = authorising_op(header.op);
    let handle = CapabilityHandle::decode(submit.raw_handle).unwrap_or(CapabilityHandle::INVALID);
    let authorized = authorize_object_op_for(
        holder,
        submit.raw_handle,
        header.object_id,
        op,
        header.arg,
        Lines::Folded,
        |record, epoch| {
            v2_boundary(&header, record, epoch).inspect_err(|error| {
                super::super::audit::record_decision(
                    holder,
                    record.resource,
                    object_op_rights(op).unwrap_or(Rights::empty()),
                    handle,
                    record.provenance.depth,
                    Err(*error),
                );
            })
        },
    );
    let ((epoch, directory, unledgered), record) = match authorized {
        Ok(authorized) => authorized,
        Err(error) => {
            log_submit_deny(holder, header.object_id, op, error);
            return error.syscall_status();
        }
    };
    let attestation = V2Attestation {
        holder: holder.0,
        session: submit.session,
        capability: record.resource.id,
        rights: u64::from(record.rights.bits()),
        capacity: submit.capacity,
    };
    let request_id = bind_and_queue(holder, &header, attestation, epoch, submit.buffer_handle);
    if !clean_slate_native_abi::status::is_status(request_id) {
        set_request_origin(request_id, holder, directory);
        if unledgered {
            queue_mut().set_unledgered(request_id);
        }
    }
    request_id
}

/// Binds the slice `[header.buffer_offset, + attestation.capacity)` of `holder`'s shared
/// buffer `buffer_handle` to a new v2 request and queues it. The slice must pass
/// [`check_slice`], and the handle must be `holder`'s own live capability on a shared buffer
/// with `READ` (the input is read from it) and `WRITE` (the completion is written into it),
/// which only the buffer's owner holds, over a range inside the buffer
/// ([`object_io::pin_for_holder`]: checked arithmetic, audited). The buffer is pinned until
/// the request completes or is reclaimed, so its frames stay the request's even if the owner
/// unmaps or releases it. The queue is borrowed only after the pin, and a refused queueing
/// leaves no slot holding the buffer, so its one unpin is the pin's only release. Returns the
/// request id or a native status.
pub(super) fn bind_and_queue(
    holder: HolderId,
    header: &V2Header,
    attestation: V2Attestation,
    epoch: u64,
    buffer_handle: u64,
) -> u64 {
    if check_slice(header, attestation.capacity, u64::MAX).is_err() {
        return SYSCALL_EINVAL;
    }
    let buffer = match object_io::pin_for_holder(
        holder,
        buffer_handle,
        Rights::READ.union(Rights::WRITE),
        header.buffer_offset,
        attestation.capacity,
    ) {
        Ok(buffer) => buffer,
        Err(status) => return status,
    };
    let queued = queue_mut().submit_v2(holder, header, attestation, epoch, buffer);
    match queued {
        Ok(request_id) => request_id,
        Err(error) => {
            object_io::unpin(buffer);
            error.syscall_status()
        }
    }
}

/// An in-service v2 request: the slice its completion goes into, its sequence and capacity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct InServiceV2 {
    pub buffer: SharedBufferId,
    pub buffer_offset: u64,
    pub sequence: u64,
    pub capacity: u64,
}

impl ObjectRequestQueue {
    /// Queues a v2 request whose slice the caller pinned: a staged request of
    /// [`OBJECT_OP_V2_REQUEST`] moving the header's copy-in bytes, with the header and the
    /// attestation in its payload. Every refusal comes before a slot holds the buffer: the slot
    /// is written whole, in one step, and only then does it hold the pin.
    pub(super) fn submit_v2(
        &mut self,
        client: HolderId,
        header: &V2Header,
        attestation: V2Attestation,
        epoch: u64,
        buffer: SharedBufferId,
    ) -> Result<u64, SyscallQueueError> {
        let len = usize::try_from(header.copy_in_len())
            .map_err(|_| SyscallQueueError::PayloadTooLarge)?;
        let (index, audit) = self.admit(client, false)?;
        // #710: the session's entry for its end, made at its first admission; with none free
        // the request is refused as a busy queue's is, and nothing is taken.
        if !self.sessions.admit(client, attestation.session, audit) {
            self.count_busy(Busy::Sessions);
            return Err(SyscallQueueError::QueueFull);
        }
        let request_id = self.alloc_request_id();
        let mut slot = ObjectRequestSlot::free();
        slot.state = SlotState::Pending;
        slot.client = client;
        slot.request_id = request_id;
        slot.op = OBJECT_OP_V2_REQUEST;
        slot.object_id = header.object_id;
        slot.epoch = epoch;
        slot.len = len;
        slot.native_statuses = true;
        slot.staged = true;
        slot.audit = audit;
        slot.buffer = Some((buffer, header.buffer_offset));
        slot.payload[..V2_HEADER_BYTES].copy_from_slice(&header.encode());
        slot.payload[V2_HEADER_BYTES..V2_HEADER_BYTES + V2_ATTESTATION_BYTES]
            .copy_from_slice(&attestation.encode());
        self.slots[index] = slot;
        wake_all_registered(OBJECT_SERVICE_WORK_KEY);
        Ok(request_id)
    }

    /// The in-service v2 request `request_id`, if it is one.
    pub(super) fn in_service_v2(&self, request_id: u64) -> Option<InServiceV2> {
        let slot = self.slots.iter().find(|slot| {
            slot.request_id == request_id
                && slot.state == SlotState::InService
                && slot.op == OBJECT_OP_V2_REQUEST
        })?;
        let (buffer, buffer_offset) = slot.buffer?;
        let header = V2Header::decode(&slot.payload[..V2_HEADER_BYTES]).ok()?;
        let attestation = V2Attestation::decode(
            &slot.payload[V2_HEADER_BYTES..V2_HEADER_BYTES + V2_ATTESTATION_BYTES],
        )?;
        Some(InServiceV2 {
            buffer,
            buffer_offset,
            sequence: header.sequence,
            capacity: attestation.capacity,
        })
    }

    /// Completes the in-service v2 request `request_id`: `written` bytes of completion and
    /// output are in the client's slice (0 with a failing `status`, which polls as a native
    /// status). Returns the buffer whose pin the caller releases.
    fn service_complete_v2(
        &mut self,
        request_id: u64,
        status: u64,
        written: u64,
    ) -> Result<Option<SharedBufferId>, SyscallQueueError> {
        let slot = self
            .slots
            .iter_mut()
            .find(|slot| {
                slot.request_id == request_id
                    && slot.state == SlotState::InService
                    && slot.op == OBJECT_OP_V2_REQUEST
            })
            .ok_or(SyscallQueueError::InvalidRequest)?;
        slot.state = SlotState::Done;
        slot.status = completion_status(status);
        slot.len = if status == 0 {
            usize::try_from(written).map_err(|_| SyscallQueueError::PayloadTooLarge)?
        } else {
            0
        };
        let buffer = slot.buffer.take().map(|(buffer, _)| buffer);
        wake_all_registered(object_request_wait_key(request_id));
        Ok(buffer)
    }

    /// Fails the in-service v2 request `request_id` with `status`; returns the buffer whose
    /// pin the caller releases.
    fn fail_v2(&mut self, request_id: u64, status: u64) -> Option<SharedBufferId> {
        self.service_complete_v2(request_id, status, 0)
            .ok()
            .flatten()
    }
}

/// `OBJECT_SUBOP_SERVICE_COMPLETE` of a v2 request: `len` bytes the service wrote, read
/// through `read_service(offset, out)` (its own memory). A zero `status` must come with a
/// completion that decodes, answers the request's sequence and counts exactly the bytes after
/// it, all within the slice's capacity ([`V2Completion::check`]). The kernel copies the output
/// into the client's slice first and the completion it checked last, so a service changing its
/// bytes after the check changes nothing the client reads as the completion, and a copy that
/// fails part way leaves output bytes but never a completion. A malformed completion or a
/// failed copy fails the request (`OBJECT_STATUS_STORE_ERROR`, so the client is never left
/// waiting) and the call (`EINVAL`). A nonzero `status` fails the request with nothing
/// written. Either way the pin is released, with no borrow of the queue held across the unpin.
pub(super) fn complete_v2(
    request_id: u64,
    status: u64,
    len: u64,
    mut read_service: impl FnMut(u64, &mut [u8]) -> Result<(), ()>,
) -> u64 {
    let Some(v2) = queue_mut().in_service_v2(request_id) else {
        return SYSCALL_EINVAL;
    };
    if status != 0 {
        if let Some(buffer) = queue_mut().fail_v2(request_id, status) {
            object_io::unpin(buffer);
        }
        return 0;
    }
    let mut head = [0u8; V2_COMPLETION_BYTES];
    let checked = len >= V2_COMPLETION_BYTES as u64
        && read_service(0, &mut head).is_ok()
        && V2Completion::decode(&head)
            .is_ok_and(|completion| completion.check(v2.sequence, len, v2.capacity).is_ok());
    let written = checked
        && object_io::for_each_chunk(
            v2.buffer,
            v2.buffer_offset + V2_COMPLETION_BYTES as u64,
            len - V2_COMPLETION_BYTES as u64,
            |at, bytes| read_service(V2_COMPLETION_BYTES as u64 + at, bytes),
        )
        .is_ok()
        && object_io::for_each_chunk(
            v2.buffer,
            v2.buffer_offset,
            V2_COMPLETION_BYTES as u64,
            |at, bytes| {
                let at = at as usize;
                bytes.copy_from_slice(&head[at..at + bytes.len()]);
                Ok(())
            },
        )
        .is_ok();
    if !written {
        let failed = clean_slate_service_fixtures::OBJECT_STATUS_STORE_ERROR;
        if let Some(buffer) = queue_mut().fail_v2(request_id, failed) {
            object_io::unpin(buffer);
        }
        return SYSCALL_EINVAL;
    }
    let completed = queue_mut().service_complete_v2(request_id, 0, len);
    match completed {
        Ok(buffer) => {
            if let Some(buffer) = buffer {
                object_io::unpin(buffer);
            }
            0
        }
        Err(error) => error.syscall_status(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::revoke_for_resource;
    use crate::mm::shared_buffer::object_io::{
        allocate_for_test, for_each_chunk, is_reclaimed, test_frames,
    };
    use crate::mm::shared_buffer::{drain_pending, ArenaFrames};
    use clean_slate_capability::delegate;
    use clean_slate_native_abi::storage_v2::{
        V2Record, V2Status, V2_FRAME_PAYLOAD_BYTES, V2_MAX_SLICE_BYTES,
    };
    use clean_slate_native_abi::{STATUS_EACCES, STATUS_EINVAL};

    const CLIENT: u64 = 61;
    const OTHER: u64 = 62;
    const HOME: u64 = directory::HOME_DIRECTORY_ID;
    const PAGE: u64 = 4096;

    fn attestation(capacity: u64) -> V2Attestation {
        V2Attestation {
            holder: CLIENT,
            session: 3,
            capability: HOME,
            rights: u64::from(
                Rights::READ
                    .union(Rights::WRITE)
                    .union(Rights::DIRECTORY)
                    .bits(),
            ),
            capacity,
        }
    }

    fn create_file(sequence: u64, name_len: u64, buffer_offset: u64) -> V2Header {
        V2Header {
            sequence,
            object_id: HOME,
            input_len: name_len,
            buffer_offset,
            ..V2Header::new(V2Op::CreateFile)
        }
    }

    fn write_buffer(id: SharedBufferId, offset: u64, bytes: &[u8]) {
        for_each_chunk(id, offset, bytes.len() as u64, |at, chunk| {
            let at = at as usize;
            chunk.copy_from_slice(&bytes[at..at + chunk.len()]);
            Ok(())
        })
        .unwrap();
    }

    fn read_buffer(id: SharedBufferId, offset: u64, len: usize) -> std::vec::Vec<u8> {
        let mut out = std::vec![0u8; len];
        for_each_chunk(id, offset, len as u64, |at, chunk| {
            let at = at as usize;
            out[at..at + chunk.len()].copy_from_slice(chunk);
            Ok(())
        })
        .unwrap();
        out
    }

    /// What the storage service does with the request it takes: the kernel's copy of the
    /// input (`copy_buffer_to_staging` in the syscall), into its own staging area.
    fn service_takes() -> (ObjectServiceRequest, std::vec::Vec<u8>) {
        let (request, staged) = queue_mut().service_next_staged().expect("a request");
        let staged = staged.expect("a v2 request is staged");
        let input = read_buffer(staged.buffer, staged.buffer_offset, staged.len as usize);
        (request, input)
    }

    fn complete_from(request_id: u64, status: u64, bytes: &[u8]) -> u64 {
        complete_v2(request_id, status, bytes.len() as u64, |at, out| {
            let at = at as usize;
            out.copy_from_slice(&bytes[at..at + out.len()]);
            Ok(())
        })
    }

    fn release(id: SharedBufferId, frames: &mut ArenaFrames) {
        revoke_for_resource(id.resource_ref());
        drain_pending(frames);
    }

    /// #537 acceptance: the slice and the attestation reach a test service. The service sees
    /// the header verbatim, the kernel's attestation after it, the capability's epoch, the
    /// attested app and directory in the frame's own fields, and a copy of the input taken
    /// when it took the request; its checked completion and output land in the client's slice,
    /// the poll answers the bytes written, and the pin is released.
    #[test]
    fn a_v2_slice_and_its_attestation_reach_a_test_service() {
        let mut frames = test_frames(64);
        let (id, root) = allocate_for_test(CLIENT, 2 * PAGE, &mut frames);
        // The slice straddles a page boundary.
        let offset = PAGE - 40;
        write_buffer(id, offset, b"note.txt");
        let header = create_file(7, 8, offset);
        let attested = attestation(512);
        let request_id = bind_and_queue(HolderId(CLIENT), &header, attested, 0, root.encode());
        assert!(!clean_slate_native_abi::status::is_status(request_id));
        queue_mut().set_origin(request_id, 0x21, HOME);

        let (request, input) = service_takes();
        // The client rewrites its buffer once the service has the request: the service's copy
        // is what it was.
        write_buffer(id, offset, b"evil.txt");
        assert_eq!(input, b"note.txt");
        assert_eq!(
            (request.request_id, request.op, request.flags),
            (request_id, OBJECT_OP_V2_REQUEST, OBJECT_REQUEST_V2)
        );
        assert_eq!(
            (request.object_id, request.len, request.epoch),
            (HOME, 8, 0)
        );
        assert_eq!((request.app, request.directory), (0x21, HOME));
        assert_eq!(&request.payload[..V2_HEADER_BYTES], &header.encode());
        assert_eq!(
            V2Attestation::decode(&request.payload[V2_HEADER_BYTES..V2_FRAME_PAYLOAD_BYTES]),
            Some(attested)
        );
        assert!(request.payload[V2_FRAME_PAYLOAD_BYTES..]
            .iter()
            .all(|byte| *byte == 0));
        assert_eq!(
            ObjectServiceRequest::decode(&request.encode()),
            Ok(request),
            "the service decodes the frame"
        );

        // The service answers with a record.
        let record = V2Record {
            dataset: 1,
            id: directory::FOLDER_ID_BASE + 9,
            epoch: 9,
            size: 0,
            revision: 1,
            kind: clean_slate_native_abi::object::FolderEntryKind::File,
            name: b"note.txt",
        };
        let mut reply = [0u8; 128];
        let output = record
            .encode_into(&mut reply[V2_COMPLETION_BYTES..])
            .unwrap();
        let completion = V2Completion {
            status: V2Status::Ok,
            sequence: 7,
            generation: 42,
            returned: output as u64,
        };
        reply[..V2_COMPLETION_BYTES].copy_from_slice(&completion.encode());
        let total = V2_COMPLETION_BYTES + output;
        assert_eq!(complete_from(request_id, 0, &reply[..total]), 0);
        assert_eq!(
            queue_mut().poll(HolderId(CLIENT), request_id, &mut []),
            Ok(total as u64)
        );
        let written = read_buffer(id, offset, total);
        assert_eq!(V2Completion::decode(&written), Ok(completion));
        assert_eq!(
            V2Record::decode(&written[V2_COMPLETION_BYTES..]),
            Some((record, output))
        );
        // The pin went with the completion: releasing the buffer frees it.
        release(id, &mut frames);
        assert!(is_reclaimed(id));
    }

    /// #537 acceptance: a slice outside the caller's buffer is refused, and so is every other
    /// slice the caller does not own whole; a refusal takes no queue slot and leaves no pin.
    #[test]
    fn a_slice_outside_the_callers_buffer_is_refused() {
        let mut frames = test_frames(64);
        let (id, root) = allocate_for_test(CLIENT, PAGE, &mut frames);
        let (_, others) = allocate_for_test(OTHER, PAGE, &mut frames);
        let read_only = delegate(
            unsafe { capability_space_mut() },
            HolderId(CLIENT),
            root,
            HolderId(OTHER),
            Rights::READ,
        )
        .unwrap();
        fn submit(holder: u64, header: V2Header, capacity: u64, handle: u64) -> u64 {
            bind_and_queue(HolderId(holder), &header, attestation(capacity), 0, handle)
        }
        let root = root.encode();
        let cases = [
            (
                "past the end",
                CLIENT,
                create_file(1, 8, PAGE - 31),
                32,
                root,
                STATUS_EINVAL,
            ),
            (
                "one byte past",
                CLIENT,
                create_file(1, 8, 0),
                PAGE + 1,
                root,
                STATUS_EINVAL,
            ),
            (
                "an end that overflows",
                CLIENT,
                create_file(1, 8, u64::MAX - 16),
                32,
                root,
                STATUS_EINVAL,
            ),
            (
                "no capacity",
                CLIENT,
                create_file(1, 0, 0),
                0,
                root,
                STATUS_EINVAL,
            ),
            (
                "no room to complete",
                CLIENT,
                create_file(1, 8, 0),
                31,
                root,
                STATUS_EINVAL,
            ),
            (
                "past the largest slice",
                CLIENT,
                create_file(1, 8, 0),
                V2_MAX_SLICE_BYTES as u64 + 1,
                root,
                STATUS_EINVAL,
            ),
            (
                "input past capacity",
                CLIENT,
                create_file(1, 40, 0),
                32,
                root,
                STATUS_EINVAL,
            ),
            (
                "another holder's buffer",
                CLIENT,
                create_file(1, 8, 0),
                64,
                others.encode(),
                STATUS_EACCES,
            ),
            (
                "the owner's handle in other hands",
                OTHER,
                create_file(1, 8, 0),
                64,
                root,
                STATUS_EACCES,
            ),
            (
                "a read-only child",
                OTHER,
                create_file(1, 8, 0),
                64,
                read_only.encode(),
                STATUS_EACCES,
            ),
            (
                "no handle",
                CLIENT,
                create_file(1, 8, 0),
                64,
                0,
                STATUS_EINVAL,
            ),
        ];
        for (case, holder, header, capacity, handle, status) in cases {
            let refused = submit(holder, header, capacity, handle);
            assert!(
                clean_slate_native_abi::status::is_status(refused),
                "{case}: {refused:#x}"
            );
            assert_eq!(refused, status, "{case}");
        }
        // Not a shared buffer at all: an object capability.
        let object = crate::capability::grant_root(
            HolderId(CLIENT),
            ResourceRef::object(HOME),
            Rights::READ.union(Rights::WRITE),
        )
        .unwrap();
        assert!(clean_slate_native_abi::status::is_status(submit(
            CLIENT,
            create_file(1, 8, 0),
            64,
            object.encode()
        )));
        // A released buffer's handle is stale.
        release(id, &mut frames);
        assert!(is_reclaimed(id), "no refusal left a pin");
        assert!(clean_slate_native_abi::status::is_status(submit(
            CLIENT,
            create_file(1, 8, 0),
            64,
            root
        )));
        assert!(
            queue_mut().service_next_staged().is_none(),
            "nothing was queued"
        );
        // The whole buffer is a slice it may use.
        let (whole, whole_root) = allocate_for_test(CLIENT, PAGE, &mut frames);
        let accepted = submit(CLIENT, create_file(1, 8, 0), PAGE, whole_root.encode());
        assert!(!clean_slate_native_abi::status::is_status(accepted));
        queue_mut().reclaim_for_holder_releasing(HolderId(CLIENT), object_io::unpin);
        release(whole, &mut frames);
        assert!(is_reclaimed(whole));
    }

    /// A buffer released (so unmapped) between submit and the service's read keeps its pinned
    /// frames: the service still reads the bytes the slice held, and they are freed only when
    /// the request completes. A client that exits releases its request's pin.
    #[test]
    fn a_buffer_released_after_submit_stays_the_requests_until_it_completes() {
        let mut frames = test_frames(64);
        let (id, root) = allocate_for_test(CLIENT, PAGE, &mut frames);
        write_buffer(id, 0, b"kept");
        let request_id = bind_and_queue(
            HolderId(CLIENT),
            &create_file(3, 4, 0),
            attestation(64),
            0,
            root.encode(),
        );
        release(id, &mut frames);
        assert!(!is_reclaimed(id), "pinned by the request");
        let (_, input) = service_takes();
        assert_eq!(input, b"kept");
        let completion = V2Completion {
            status: V2Status::Unsupported,
            sequence: 3,
            generation: 0,
            returned: 0,
        };
        assert_eq!(complete_from(request_id, 0, &completion.encode()), 0);
        drain_pending(&mut frames);
        assert!(is_reclaimed(id), "freed with the completion");
        assert_eq!(
            queue_mut().poll(HolderId(CLIENT), request_id, &mut []),
            Ok(V2_COMPLETION_BYTES as u64)
        );

        // A client that exits with a request queued gives its pin back.
        let (id, root) = allocate_for_test(CLIENT, PAGE, &mut frames);
        bind_and_queue(
            HolderId(CLIENT),
            &create_file(4, 4, 0),
            attestation(64),
            0,
            root.encode(),
        );
        release(id, &mut frames);
        assert_eq!(
            queue_mut().reclaim_for_holder_releasing(HolderId(CLIENT), object_io::unpin),
            1
        );
        drain_pending(&mut frames);
        assert!(is_reclaimed(id));
    }

    /// The newest status (#550) reaches the client as the service gave it.
    #[test]
    fn a_too_many_sessions_completion_is_delivered() {
        let mut frames = test_frames(64);
        let (id, root) = allocate_for_test(CLIENT, PAGE, &mut frames);
        let request_id = bind_and_queue(
            HolderId(CLIENT),
            &create_file(5, 4, 0),
            attestation(64),
            0,
            root.encode(),
        );
        service_takes();
        let completion = V2Completion {
            status: V2Status::TooManySessions,
            sequence: 5,
            generation: 0,
            returned: 0,
        }
        .encode();
        assert_eq!(complete_from(request_id, 0, &completion), 0);
        assert_eq!(
            queue_mut().poll(HolderId(CLIENT), request_id, &mut []),
            Ok(V2_COMPLETION_BYTES as u64)
        );
        assert_eq!(read_buffer(id, 0, V2_COMPLETION_BYTES), completion);
        release(id, &mut frames);
        assert!(is_reclaimed(id));
    }

    /// A completion that does not answer the request, or that passes the slice, is never
    /// written: the request fails (so the client is not left waiting) and the pin is released.
    /// A service's failing status fails the request with nothing written.
    #[test]
    fn a_malformed_completion_fails_the_request_and_writes_nothing() {
        let good = V2Completion {
            status: V2Status::Ok,
            sequence: 5,
            generation: 0,
            returned: 0,
        };
        let mut wrong_version = good.encode();
        wrong_version[0] = 1;
        let mut unknown_status = good.encode();
        // 12 is `SequenceUsed` since #550 slice 1; 14 is the first status no version defines.
        unknown_status[2] = 14;
        let counted = V2Completion {
            returned: 4,
            ..good
        }
        .encode();
        let mut past_capacity = std::vec![0u8; 72];
        past_capacity[..32].copy_from_slice(
            &V2Completion {
                returned: 40,
                ..good
            }
            .encode(),
        );
        let wrong_sequence = V2Completion {
            sequence: 6,
            ..good
        }
        .encode();
        let good_bytes = good.encode();
        let cases: [(&str, &[u8]); 6] = [
            ("short", &good_bytes[..31]),
            ("wrong version", &wrong_version),
            ("unknown status", &unknown_status),
            ("count is not the bytes after it", &counted),
            ("past the capacity", &past_capacity),
            ("another request's sequence", &wrong_sequence),
        ];
        let mut frames = test_frames(64);
        for (case, bytes) in cases {
            let (id, root) = allocate_for_test(CLIENT, PAGE, &mut frames);
            write_buffer(id, 0, b"name");
            let request_id = bind_and_queue(
                HolderId(CLIENT),
                &create_file(5, 4, 0),
                attestation(64),
                0,
                root.encode(),
            );
            service_takes();
            assert_eq!(
                complete_from(request_id, 0, bytes),
                SYSCALL_EINVAL,
                "{case}"
            );
            assert_eq!(
                read_buffer(id, 0, 4),
                b"name",
                "{case}: nothing written over the input"
            );
            assert_eq!(
                queue_mut().poll(HolderId(CLIENT), request_id, &mut []),
                Err(SyscallQueueError::CompletionStatus(
                    object_status_to_native(
                        clean_slate_service_fixtures::OBJECT_STATUS_STORE_ERROR
                    )
                )),
                "{case}"
            );
            release(id, &mut frames);
            assert!(is_reclaimed(id), "{case}");
        }

        let (id, root) = allocate_for_test(CLIENT, PAGE, &mut frames);
        let request_id = bind_and_queue(
            HolderId(CLIENT),
            &create_file(5, 4, 0),
            attestation(64),
            0,
            root.encode(),
        );
        service_takes();
        let status = clean_slate_service_fixtures::OBJECT_STATUS_STORE_ERROR;
        assert_eq!(complete_from(request_id, status, &[]), 0);
        assert_eq!(
            queue_mut().poll(HolderId(CLIENT), request_id, &mut []),
            Err(SyscallQueueError::CompletionStatus(
                object_status_to_native(status)
            ))
        );
        release(id, &mut frames);
        assert!(is_reclaimed(id));
    }

    /// Version confusion and the ledger: a v2 request reaches no v1 path. No v1 submit takes
    /// its op, it completes only through [`complete_v2`], and the service may record no file
    /// access and report no app change for it (#550 defines its accesses).
    #[test]
    fn a_v2_request_reaches_no_v1_path_and_records_nothing() {
        assert_eq!(required_rights(OBJECT_OP_V2_REQUEST), None);
        assert_eq!(object_op_rights(OBJECT_OP_V2_REQUEST), None);
        assert!(!native_submit_op(OBJECT_OP_V2_REQUEST));
        assert_eq!(
            ObjectSubmitAt::decode(
                &ObjectSubmitAt {
                    op: OBJECT_OP_V2_REQUEST,
                    object_id: HOME,
                    ..ObjectSubmitAt::default()
                }
                .encode()
            ),
            Err(clean_slate_service_fixtures::ObjectSubmitAtError::UnsupportedOp)
        );

        let mut frames = test_frames(64);
        let (id, root) = allocate_for_test(CLIENT, PAGE, &mut frames);
        let header = V2Header {
            sequence: 9,
            object_id: directory::FOLDER_ID_BASE + 3,
            input_len: 16,
            arg: 0,
            ..V2Header::new(V2Op::WriteAt)
        };
        let request_id =
            bind_and_queue(HolderId(CLIENT), &header, attestation(64), 0, root.encode());
        queue_mut().set_origin(request_id, 0x21, HOME);
        service_takes();
        for mode in FileAccess::ALL {
            assert_eq!(
                queue_mut().access_facts(request_id, header.object_id, mode),
                None,
                "{mode:?}"
            );
            assert_eq!(
                queue_mut().access_facts(request_id, HOME, mode),
                None,
                "{mode:?}"
            );
        }
        let install = [0u8; apps::INSTALL_RECORD_BYTES];
        for removed in [false, true] {
            assert_eq!(
                queue_mut().take_app_record_facts(request_id, header.object_id, removed, &install),
                None
            );
        }
        assert_eq!(queue_mut().done_open(HolderId(CLIENT), request_id), None);
        // The v1 completions refuse it: the frame path and the staged path.
        assert_eq!(
            queue_mut().service_complete(request_id, 0, &[]),
            Err(SyscallQueueError::InvalidRequest)
        );
        assert_eq!(
            queue_mut().service_complete_staged(request_id, 0, 16),
            Err(SyscallQueueError::InvalidRequest)
        );
        // A v1 request (another client's, #649) is no v2 one.
        let v1 = queue_mut()
            .submit_native_at(HolderId(OTHER), OBJECT_OP_COMMIT, HOME, 0, 0, &[])
            .unwrap();
        queue_mut().service_next_staged();
        assert_eq!(queue_mut().in_service_v2(v1), None);
        assert_eq!(complete_from(v1, 0, &[0; 32]), SYSCALL_EINVAL);
        queue_mut().reclaim_for_holder_releasing(HolderId(OTHER), object_io::unpin);
        queue_mut().reclaim_for_holder_releasing(HolderId(CLIENT), object_io::unpin);
        release(id, &mut frames);
        assert!(is_reclaimed(id));
    }

    /// #551: a rename's longest input, two names of 255 bytes and the replaced file's revision,
    /// reaches the service whole, and one byte more is refused before anything is queued.
    #[test]
    fn a_replacing_renames_longest_input_passes_and_one_byte_more_is_refused() {
        use clean_slate_native_abi::storage_v2::{
            encode_v2_replacing_rename, V2_REPLACING_RENAME_MAX_BYTES,
        };
        let mut frames = test_frames(64);
        let (id, root) = allocate_for_test(CLIENT, PAGE, &mut frames);
        let home = grant(CLIENT, ResourceRef::object(HOME), ALL);
        let mut input = [0u8; V2_REPLACING_RENAME_MAX_BYTES];
        let len = encode_v2_replacing_rename(&[b'a'; 255], &[b'b'; 255], 7, &mut input).unwrap();
        assert_eq!(len, input.len());
        write_buffer(id, 0, &input);
        let rename = |len: usize| V2Header {
            input_len: len as u64,
            ..header_for(V2Op::Rename)
        };
        assert_eq!(
            submit_through(home, root.encode(), 1024, &rename(len + 1)),
            SYSCALL_EINVAL
        );
        assert_eq!(occupied(), 0);
        let request_id = submit_through(home, root.encode(), 1024, &rename(len));
        assert!(!clean_slate_native_abi::status::is_status(request_id));
        let (request, taken) = service_takes();
        assert_eq!((request.request_id, &taken[..]), (request_id, &input[..]));
        drop_requests();
        release(id, &mut frames);
        assert!(is_reclaimed(id));
    }

    /// Each opcode is authorised as the v1 op of the same rights and reach: through a
    /// read-only folder capability the reads pass and every change is refused; a rename's or a
    /// link's destination must be the capability's own folder or a store id; a folder op needs
    /// a folder directory; and a refusal is recorded in its op's mode.
    #[test]
    fn each_opcode_is_authorised_as_its_v1_op() {
        let mut table = CapabilityTable::<8>::new();
        let client = HolderId(CLIENT);
        let grant = |table: &mut CapabilityTable<8>, id: u64, rights: Rights| {
            let handle = table
                .grant(
                    client,
                    ResourceRef::object(id),
                    rights,
                    Provenance::root(client),
                )
                .unwrap();
            table.record(handle).unwrap()
        };
        let read_only = grant(&mut table, HOME, Rights::READ.union(Rights::DIRECTORY));
        let writable = grant(
            &mut table,
            HOME,
            Rights::READ.union(Rights::WRITE).union(Rights::DIRECTORY),
        );
        // A plain object capability: no folder directory.
        let plain = grant(&mut table, 0x5100_0000, Rights::READ.union(Rights::WRITE));
        let file = directory::FOLDER_ID_BASE + 5;
        let reach = |record: &CapabilityRecord, op: V2Op, object: u64, arg: u64| {
            let v1 = authorising_op(op);
            let required = object_op_rights(v1).unwrap();
            if !record.rights.contains(required) {
                return Err(CapabilityError::MissingRight);
            }
            object_op_reach(&table, record, v1, object, arg).map_err(|(error, _)| error)
        };
        for op in V2Op::ALL {
            let changes = !matches!(
                op,
                V2Op::Lookup | V2Op::List | V2Op::ReadAt | V2Op::OpenFolder
            );
            let object = if matches!(op, V2Op::ReadAt | V2Op::WriteAt | V2Op::Truncate) {
                file
            } else {
                HOME
            };
            let arg = if matches!(op, V2Op::Rename | V2Op::Link) {
                HOME
            } else {
                0
            };
            assert_eq!(
                reach(&read_only, op, object, arg).is_err(),
                changes,
                "{op:?} through a read-only capability"
            );
            assert!(reach(&writable, op, object, arg).is_ok(), "{op:?}");
            let mode = op_access(authorising_op(op));
            assert_eq!(
                mode == FileAccess::Read,
                !changes,
                "{op:?} is recorded as {mode:?}"
            );
        }
        for op in [V2Op::Rename, V2Op::Link] {
            assert_eq!(
                reach(&writable, op, HOME, directory::entry_object_id(HOME, 0)),
                Err(CapabilityError::WrongResource),
                "{op:?} to a fixed id"
            );
            assert!(reach(&writable, op, HOME, directory::FOLDER_ID_BASE + 8).is_ok());
        }
        // A fixed id is never reached through a folder directory.
        assert_eq!(
            reach(
                &writable,
                V2Op::Lookup,
                directory::entry_object_id(HOME, 0),
                0
            ),
            Err(CapabilityError::WrongResource)
        );
        // A folder op needs a folder directory: a plain object capability has none.
        assert!(reach(&plain, V2Op::ReadAt, 0x5100_0000, 0).is_ok());
        assert!(reach(&plain, V2Op::Lookup, 0x5100_0000, 0).is_err());
    }

    const ALL: Rights = Rights::READ.union(Rights::WRITE).union(Rights::DIRECTORY);
    const FOLDER: u64 = directory::FOLDER_ID_BASE + 20;
    const FILE: u64 = directory::FOLDER_ID_BASE + 21;

    /// `holder`'s root capability on `resource`, in the kernel's table.
    fn grant(holder: u64, resource: ResourceRef, rights: Rights) -> u64 {
        crate::capability::grant_root(HolderId(holder), resource, rights)
            .expect("grant")
            .encode()
    }

    /// The syscall's submit for `CLIENT` (session 7) through capability `handle`.
    fn submit_through(handle: u64, buffer: u64, capacity: u64, header: &V2Header) -> u64 {
        submit_v2_for(
            V2Submit {
                holder: HolderId(CLIENT),
                session: 7,
                raw_handle: handle,
                buffer_handle: buffer,
                capacity,
            },
            &header.encode(),
        )
    }

    /// A valid header for `op` on store ids under a folder directory, `sequence` 1.
    fn header_for(op: V2Op) -> V2Header {
        let mut header = V2Header::new(op);
        header.sequence = 1;
        header.object_id = FOLDER;
        match op {
            V2Op::Lookup | V2Op::CreateFile | V2Op::CreateFolder | V2Op::Remove => {
                header.input_len = 4;
            }
            V2Op::List => header.arg = 8,
            V2Op::ReadAt | V2Op::WriteAt => {
                header.object_id = FILE;
                header.input_len = 8;
            }
            V2Op::Truncate => header.object_id = FILE,
            V2Op::Rename => {
                header.input_len = 6;
                header.arg = FOLDER;
            }
            V2Op::Link => {
                header.object_id = FILE;
                header.input_len = 4;
                header.arg = FOLDER;
            }
            V2Op::Commit | V2Op::OpenFolder | V2Op::CreateTemporary => {}
        }
        header
    }

    fn occupied() -> usize {
        queue_mut()
            .slots
            .iter()
            .filter(|slot| slot.state != SlotState::Free)
            .count()
    }

    fn drop_requests() {
        queue_mut().reclaim_for_holder_releasing(HolderId(CLIENT), object_io::unpin);
    }

    fn newest_sequence() -> u64 {
        crate::capability::audit::with_audit_log(|log| log.newest_sequence().unwrap_or(0))
    }

    /// The audit records after sequence `first`.
    fn records_after(first: u64) -> std::vec::Vec<AuditEvent> {
        crate::capability::audit::with_audit_log(|log| {
            let newest = log.newest_sequence().unwrap_or(0);
            (first + 1..=newest)
                .filter_map(|seq| log.get(seq))
                .collect()
        })
    }

    fn refused_by(records: &[AuditEvent], error: CapabilityError) -> bool {
        let outcome = clean_slate_capability::AuditOutcome::from_result(Err(error));
        records
            .iter()
            .any(|event| event.kind == AuditKind::Authorize && event.outcome == outcome)
    }

    /// M3: the syscall glue attests the capability record's resource id and rights with the
    /// caller's holder, session and the capacity; the frame's directory and app are the
    /// kernel's.
    #[test]
    fn the_submit_attests_the_capability_record_and_the_caller() {
        let mut frames = test_frames(64);
        let (id, root) = allocate_for_test(CLIENT, PAGE, &mut frames);
        let home = grant(CLIENT, ResourceRef::object(HOME), ALL);
        write_buffer(id, 0, b"note");
        let request_id = submit_through(home, root.encode(), 256, &header_for(V2Op::Lookup));
        assert!(!clean_slate_native_abi::status::is_status(request_id));
        let (request, input) = service_takes();
        assert_eq!((request.request_id, &input[..]), (request_id, &b"note"[..]));
        let record = with_capability_space(|table| {
            table
                .record(CapabilityHandle::decode(home).unwrap())
                .unwrap()
        });
        assert_eq!(
            V2Attestation::decode(&request.payload[V2_HEADER_BYTES..V2_FRAME_PAYLOAD_BYTES]),
            Some(V2Attestation {
                holder: CLIENT,
                session: 7,
                capability: record.resource.id,
                rights: u64::from(record.rights.bits()),
                capacity: 256,
            })
        );
        assert_eq!(record.resource.id, HOME);
        assert_eq!(request.directory, HOME);
        assert_eq!(request.app, crate::service::net_app::app_of_live(CLIENT));
        drop_requests();
        release(id, &mut frames);
        assert!(is_reclaimed(id));
    }

    /// M3: `arg` is what authorisation sees: a rename's or a link's destination must be the
    /// capability's folder or a store id, and an open's rights must be rights bits.
    #[test]
    fn the_header_arg_reaches_authorisation() {
        let mut frames = test_frames(64);
        let (id, root) = allocate_for_test(CLIENT, PAGE, &mut frames);
        let home = grant(CLIENT, ResourceRef::object(HOME), ALL);
        let fixed = directory::entry_object_id(HOME, 0);
        for op in [V2Op::Rename, V2Op::Link] {
            let to_fixed = V2Header {
                arg: fixed,
                ..header_for(op)
            };
            assert_eq!(
                submit_through(home, root.encode(), 64, &to_fixed),
                SYSCALL_EACCES,
                "{op:?} to a fixed id"
            );
            assert_eq!(occupied(), 0);
            for to in [HOME, FOLDER] {
                let header = V2Header {
                    arg: to,
                    ..header_for(op)
                };
                let accepted = submit_through(home, root.encode(), 64, &header);
                assert!(
                    !clean_slate_native_abi::status::is_status(accepted),
                    "{op:?}"
                );
                drop_requests();
            }
        }
        let bad_rights = V2Header {
            arg: u64::from(u32::MAX),
            ..header_for(V2Op::OpenFolder)
        };
        assert_eq!(
            submit_through(home, root.encode(), 64, &bad_rights),
            SYSCALL_EINVAL
        );
        let open = V2Header {
            arg: u64::from(Rights::READ.bits()),
            ..header_for(V2Op::OpenFolder)
        };
        assert!(!clean_slate_native_abi::status::is_status(submit_through(
            home,
            root.encode(),
            64,
            &open
        )));
        drop_requests();
        release(id, &mut frames);
        assert!(is_reclaimed(id));
    }

    /// M3: a names-only capability lists and looks up unledgered; a reading one is ledgered.
    #[test]
    fn a_names_only_lookup_is_unledgered() {
        let mut frames = test_frames(64);
        let (id, root) = allocate_for_test(CLIENT, PAGE, &mut frames);
        let names = grant(
            CLIENT,
            ResourceRef::object(HOME),
            Rights::INSPECT.union(Rights::DIRECTORY),
        );
        let reading = grant(CLIENT, ResourceRef::object(HOME), ALL);
        for (handle, unledgered) in [(names, true), (reading, false)] {
            for op in [V2Op::Lookup, V2Op::List] {
                let request_id = submit_through(handle, root.encode(), 64, &header_for(op));
                let slot = queue_mut()
                    .slots
                    .iter()
                    .find(|slot| slot.request_id == request_id)
                    .copied()
                    .expect("queued");
                assert_eq!(slot.unledgered, unledgered, "{op:?}");
                drop_requests();
            }
        }
        // Names only reads nothing.
        assert_eq!(
            submit_through(names, root.encode(), 64, &header_for(V2Op::ReadAt)),
            SYSCALL_EACCES
        );
        release(id, &mut frames);
        assert!(is_reclaimed(id));
    }

    /// M3: every opcode keeps its own rights. Through a read-only capability the reads are
    /// queued and every change is refused with no slot taken: authorising every opcode as a
    /// lookup would fail here.
    #[test]
    fn a_change_through_a_read_only_capability_is_refused() {
        let mut frames = test_frames(64);
        let (id, root) = allocate_for_test(CLIENT, PAGE, &mut frames);
        let read_only = grant(
            CLIENT,
            ResourceRef::object(HOME),
            Rights::READ.union(Rights::DIRECTORY),
        );
        for op in V2Op::ALL {
            let result = submit_through(read_only, root.encode(), 64, &header_for(op));
            let reads = matches!(
                op,
                V2Op::Lookup | V2Op::List | V2Op::ReadAt | V2Op::OpenFolder
            );
            if reads {
                assert!(!clean_slate_native_abi::status::is_status(result), "{op:?}");
                drop_requests();
            } else {
                assert_eq!(result, SYSCALL_EACCES, "{op:?}");
                assert_eq!(occupied(), 0, "{op:?}");
            }
        }
        release(id, &mut frames);
        assert!(is_reclaimed(id));
    }

    /// M1: through a capability bound to an epoch, the header's epoch must be the kernel's;
    /// a different one is refused as a stale handle is, audited, with no slot and no pin. An
    /// object the capability reaches unbound, and an unbound capability, are unaffected.
    #[test]
    fn the_header_epoch_must_match_a_bound_capability() {
        let mut frames = test_frames(64);
        let (id, root) = allocate_for_test(CLIENT, PAGE, &mut frames);
        let bound = grant(
            CLIENT,
            ResourceRef {
                class: ResourceClass::PersistentObject,
                id: HOME,
                instance_generation: 5,
            },
            ALL,
        );
        let at_home = |epoch| V2Header {
            object_id: HOME,
            epoch,
            ..header_for(V2Op::Lookup)
        };
        let first = newest_sequence();
        assert_eq!(
            submit_through(bound, root.encode(), 64, &at_home(4)),
            CapabilityError::StaleHandle.syscall_status()
        );
        assert!(refused_by(
            &records_after(first),
            CapabilityError::StaleHandle
        ));
        assert_eq!(occupied(), 0);
        let accepted = submit_through(bound, root.encode(), 64, &at_home(5));
        assert!(!clean_slate_native_abi::status::is_status(accepted));
        let (request, _) = service_takes();
        assert_eq!((request.request_id, request.epoch), (accepted, 5));
        drop_requests();
        // A store id under the bound folder is reached unbound: its epoch is the service's.
        let below = V2Header {
            epoch: 9,
            ..header_for(V2Op::Lookup)
        };
        assert!(!clean_slate_native_abi::status::is_status(submit_through(
            bound,
            root.encode(),
            64,
            &below
        )));
        drop_requests();
        let unbound = grant(CLIENT, ResourceRef::object(HOME), ALL);
        assert!(!clean_slate_native_abi::status::is_status(submit_through(
            unbound,
            root.encode(),
            64,
            &at_home(9)
        )));
        drop_requests();
        release(id, &mut frames);
        assert!(is_reclaimed(id), "no refusal left a pin");
    }

    /// M2: only a folder directory's capability other than the apps folder's carries v2. A
    /// plain object capability, a table directory (an app state directory), the apps folder
    /// and a picker's file handle are each refused and audited, with no slot and no pin; a
    /// folder handle is accepted.
    #[test]
    fn v2_goes_only_through_a_folder_directory_other_than_the_apps_folder() {
        let mut frames = test_frames(64);
        let (id, root) = allocate_for_test(CLIENT, PAGE, &mut frames);
        let plain_id = 0x5100_0000;
        let plain = grant(
            CLIENT,
            ResourceRef::object(plain_id),
            Rights::READ.union(Rights::WRITE),
        );
        let state_id = directory::app_state_directory_id(0x5303);
        let state = grant(CLIENT, ResourceRef::object(state_id), ALL);
        let apps_folder = grant(CLIENT, ResourceRef::object(apps::APPS_DIRECTORY_ID), ALL);
        let picker_home = grant(OTHER, ResourceRef::object(HOME), ALL);
        let picked = mint_picked_in(
            unsafe { capability_space_mut() },
            HolderId(OTHER),
            HolderId(CLIENT),
            PickTicket {
                session: 1,
                mode: PICK_MODE_SAVE,
                parent: picker_home,
                parent_resource: HOME,
            },
            FILE,
        )
        .expect("picked file")
        .encode();
        let read_at = |object| V2Header {
            object_id: object,
            ..header_for(V2Op::ReadAt)
        };
        let lookup_in = |object| V2Header {
            object_id: object,
            ..header_for(V2Op::Lookup)
        };
        let cases = [
            ("a plain object capability", plain, read_at(plain_id)),
            (
                "an app state directory",
                state,
                read_at(directory::entry_object_id(state_id, 0)),
            ),
            (
                "the apps folder",
                apps_folder,
                lookup_in(apps::APPS_DIRECTORY_ID),
            ),
            ("a picker's file handle", picked, read_at(FILE)),
        ];
        for (case, handle, header) in cases {
            let first = newest_sequence();
            assert_eq!(
                submit_through(handle, root.encode(), 64, &header),
                SYSCALL_EACCES,
                "{case}"
            );
            assert!(
                refused_by(&records_after(first), CapabilityError::WrongResource),
                "{case} is audited"
            );
            assert_eq!(occupied(), 0, "{case}");
        }
        let home = grant(CLIENT, ResourceRef::object(HOME), ALL);
        let handle = mint_folder_in(
            unsafe { capability_space_mut() },
            HolderId(CLIENT),
            OpenedFolder {
                open: OpenFolder {
                    parent: home,
                    parent_resource: HOME,
                    requested: Rights::empty(),
                },
                folder: FOLDER,
            },
        )
        .expect("folder handle")
        .encode();
        assert!(!clean_slate_native_abi::status::is_status(submit_through(
            handle,
            root.encode(),
            64,
            &lookup_in(FOLDER)
        )));
        drop_requests();
        release(id, &mut frames);
        assert!(is_reclaimed(id));
    }

    /// A service that exits with a v2 request in service: the request goes back to pending,
    /// keeps its pin, and the next `SERVICE_NEXT` copies the slice's input again.
    #[test]
    fn a_service_exit_requeues_a_v2_request_with_its_pin() {
        let mut frames = test_frames(64);
        let (id, root) = allocate_for_test(CLIENT, PAGE, &mut frames);
        write_buffer(id, 0, b"abcd");
        let request_id = bind_and_queue(
            HolderId(CLIENT),
            &create_file(2, 4, 0),
            attestation(64),
            0,
            root.encode(),
        );
        assert_eq!(service_takes().1, b"abcd");
        write_buffer(id, 0, b"wxyz");
        assert_eq!(queue_mut().requeue_in_service(), 1);
        release(id, &mut frames);
        assert!(!is_reclaimed(id), "the pin stays");
        let (request, input) = service_takes();
        assert_eq!((request.request_id, &input[..]), (request_id, &b"wxyz"[..]));
        let done = V2Completion {
            status: V2Status::Unsupported,
            sequence: 2,
            generation: 0,
            returned: 0,
        };
        assert_eq!(complete_from(request_id, 0, &done.encode()), 0);
        drain_pending(&mut frames);
        assert!(is_reclaimed(id));
    }

    /// A full queue refuses a v2 request with exactly one unpin: the buffer is reclaimed (no
    /// pin left) and the unpin did not run twice (its count would underflow).
    #[test]
    fn a_full_queue_releases_the_pin_once() {
        let mut frames = test_frames(64);
        let (id, root) = allocate_for_test(CLIENT, PAGE, &mut frames);
        // #649: every other client's slot and the package loader's.
        let others = (0..OBJECT_CLIENT_SLOTS_TOTAL as u64).map(|n| HolderId(OTHER + 100 + n));
        for other in others.clone() {
            queue_mut()
                .submit_native_at(other, OBJECT_OP_COMMIT, HOME, 0, 0, &[])
                .unwrap();
        }
        queue_mut()
            .submit_kernel_load_at(HolderId(OTHER), OBJECT_OP_READ_AT, HOME, 0, 0, &[0; 8])
            .unwrap();
        assert_eq!(
            bind_and_queue(
                HolderId(CLIENT),
                &create_file(1, 4, 0),
                attestation(64),
                0,
                root.encode(),
            ),
            STATUS_EAGAIN
        );
        for other in others.chain([HolderId(OTHER)]) {
            queue_mut().reclaim_for_holder_releasing(other, object_io::unpin);
        }
        release(id, &mut frames);
        assert!(is_reclaimed(id));
    }

    /// #649: with every client's slot held by other clients and the loader's and the audit
    /// service's slots free (#665: two client slots, by the owner's decision of 2026-12-07), a
    /// request through the client's buffer (v2, and v1 staged) is refused: no slot taken, the
    /// pin released once.
    #[test]
    fn the_clients_total_refuses_a_pinned_request_with_a_slot_free() {
        let mut frames = test_frames(64);
        let (id, root) = allocate_for_test(CLIENT, PAGE, &mut frames);
        let others = (0..OBJECT_CLIENT_SLOTS_TOTAL as u64).map(|n| HolderId(OTHER + 200 + n));
        for other in others.clone() {
            queue_mut()
                .submit_native_at(other, OBJECT_OP_COMMIT, HOME, 0, 0, &[])
                .unwrap();
        }
        assert_eq!(
            occupied(),
            OBJECT_REQUEST_SLOTS - 2,
            "the loader's and the audit service's slots are free"
        );
        assert_eq!(
            bind_and_queue(
                HolderId(CLIENT),
                &create_file(1, 4, 0),
                attestation(64),
                0,
                root.encode(),
            ),
            STATUS_EAGAIN
        );
        let v1 = ObjectSubmitAt {
            op: OBJECT_OP_READ_AT,
            object_id: HOME,
            len: 16,
            buffer: root.encode(),
            ..ObjectSubmitAt::default()
        };
        assert_eq!(submit_staged(HolderId(CLIENT), &v1, 0), STATUS_EAGAIN);
        assert_eq!(
            occupied(),
            OBJECT_REQUEST_SLOTS - 2,
            "the refusals take no slot"
        );
        for other in others {
            queue_mut().reclaim_for_holder_releasing(other, object_io::unpin);
        }
        release(id, &mut frames);
        assert!(is_reclaimed(id), "and leave no pin");
    }

    /// #649: a client at its cap, with slots free, is refused as a full queue refuses it: no
    /// slot taken and exactly one unpin. The request it holds is still its to poll, and once
    /// polled its next v2 request is queued.
    #[test]
    fn a_client_at_its_cap_is_refused_with_its_pin_released_once() {
        let mut frames = test_frames(64);
        let (id, root) = allocate_for_test(CLIENT, PAGE, &mut frames);
        let held = queue_mut()
            .submit_native_at(HolderId(CLIENT), OBJECT_OP_COMMIT, HOME, 0, 0, &[])
            .unwrap();
        assert_eq!(
            bind_and_queue(
                HolderId(CLIENT),
                &create_file(1, 4, 0),
                attestation(64),
                0,
                root.encode(),
            ),
            STATUS_EAGAIN
        );
        // A v1 request through the buffer, the same.
        let v1 = ObjectSubmitAt {
            op: OBJECT_OP_READ_AT,
            object_id: HOME,
            len: 16,
            buffer: root.encode(),
            ..ObjectSubmitAt::default()
        };
        assert_eq!(submit_staged(HolderId(CLIENT), &v1, 0), STATUS_EAGAIN);
        assert_eq!(occupied(), 1, "the refusals take no slot");
        release(id, &mut frames);
        assert!(is_reclaimed(id), "and leave no pin");

        let (id, root) = allocate_for_test(CLIENT, PAGE, &mut frames);
        queue_mut().service_next_staged().unwrap();
        queue_mut().service_complete(held, 0, &[]).unwrap();
        assert_eq!(queue_mut().poll(HolderId(CLIENT), held, &mut []), Ok(0));
        let request_id = bind_and_queue(
            HolderId(CLIENT),
            &create_file(2, 4, 0),
            attestation(64),
            0,
            root.encode(),
        );
        assert!(!clean_slate_native_abi::status::is_status(request_id));
        drop_requests();
        release(id, &mut frames);
        assert!(is_reclaimed(id));
    }

    /// #649: a client looping submits at its cap is refused as a full queue refuses it: the
    /// refusal writes no audit record and no console line. What each attempt writes is its
    /// capability check's, as for any submit: a use record the ring merges into the one it
    /// holds, and the allowed line, which #665 folds: the first is printed, the repeats are
    /// counted, said at 64 while they go on, and the rest said when the client exits.
    #[test]
    fn a_flood_of_submits_at_the_cap_adds_no_record_or_line_of_its_own() {
        let mut frames = test_frames(64);
        let (id, root) = allocate_for_test(CLIENT, PAGE, &mut frames);
        let home = grant(CLIENT, ResourceRef::object(HOME), ALL);
        write_buffer(id, 0, b"note");
        let header = header_for(V2Op::Lookup);
        crate::diagnostics::log::capture_test_log();
        let held = submit_through(home, root.encode(), 256, &header);
        assert!(!clean_slate_native_abi::status::is_status(held));
        let first = newest_sequence();
        const FLOOD: usize = 100;
        for _ in 0..FLOOD {
            assert_eq!(
                submit_through(home, root.encode(), 256, &header),
                STATUS_EAGAIN
            );
        }
        let log = crate::diagnostics::log::take_test_log();
        let records = records_after(first);
        assert!(records.is_empty(), "{records:?}");
        // #665: a `system-test-hooks` build also counts the busy refusals at powers of two.
        let busy = log
            .lines()
            .filter(|line| line.starts_with("[CAP ] object busy reason=client n="))
            .count();
        assert_eq!(
            busy,
            if cfg!(feature = "system-test-hooks") {
                7
            } else {
                0
            },
            "{log}"
        );
        let lines: std::vec::Vec<_> = log
            .lines()
            .filter(|line| !line.starts_with("[CAP ] object busy"))
            .collect();
        assert_eq!(lines.len(), 2, "{log}");
        assert!(
            lines[0].starts_with("[CAP ] object allowed holder=61 "),
            "{log}"
        );
        assert_eq!(lines[1], "[CAP ] object repeated x64 holder=61", "{log}");
        assert_eq!(occupied(), 1);
        super::reclaim_object_requests_for_holder(HolderId(CLIENT));
        let log = crate::diagnostics::log::take_test_log();
        assert!(
            log.starts_with(&format!(
                "[CAP ] object repeated x{} holder=61\n",
                FLOOD - 64
            )),
            "{log}"
        );
        drop_requests();
        release(id, &mut frames);
        assert!(is_reclaimed(id));
    }

    /// A client that exits while its v2 request is in service gives its pin back; the
    /// service's later completion is refused and releases nothing twice. A second completion
    /// of a completed request is refused the same way.
    #[test]
    fn a_completion_after_the_client_left_or_a_second_one_is_refused() {
        let done = |sequence| V2Completion {
            status: V2Status::Unsupported,
            sequence,
            generation: 0,
            returned: 0,
        };
        let mut frames = test_frames(64);
        let (id, root) = allocate_for_test(CLIENT, PAGE, &mut frames);
        let request_id = bind_and_queue(
            HolderId(CLIENT),
            &create_file(3, 4, 0),
            attestation(64),
            0,
            root.encode(),
        );
        service_takes();
        assert_eq!(
            queue_mut().reclaim_for_holder_releasing(HolderId(CLIENT), object_io::unpin),
            1
        );
        assert_eq!(
            complete_from(request_id, 0, &done(3).encode()),
            SYSCALL_EINVAL
        );
        release(id, &mut frames);
        assert!(is_reclaimed(id));

        let (id, root) = allocate_for_test(CLIENT, PAGE, &mut frames);
        let request_id = bind_and_queue(
            HolderId(CLIENT),
            &create_file(4, 4, 0),
            attestation(64),
            0,
            root.encode(),
        );
        service_takes();
        assert_eq!(complete_from(request_id, 0, &done(4).encode()), 0);
        assert_eq!(
            complete_from(request_id, 0, &done(4).encode()),
            SYSCALL_EINVAL
        );
        assert_eq!(
            queue_mut().poll(HolderId(CLIENT), request_id, &mut []),
            Ok(V2_COMPLETION_BYTES as u64)
        );
        release(id, &mut frames);
        assert!(is_reclaimed(id));
    }

    /// L1: an output copy that faults fails the request, and the slice never holds a
    /// completion: the output goes first and the checked completion last.
    #[test]
    fn an_output_copy_that_faults_leaves_no_completion() {
        let mut frames = test_frames(64);
        let (id, root) = allocate_for_test(CLIENT, PAGE, &mut frames);
        write_buffer(id, 0, b"name");
        let request_id = bind_and_queue(
            HolderId(CLIENT),
            &create_file(6, 4, 0),
            attestation(64),
            0,
            root.encode(),
        );
        service_takes();
        let mut reply = [0u8; 40];
        reply[..V2_COMPLETION_BYTES].copy_from_slice(
            &V2Completion {
                status: V2Status::Ok,
                sequence: 6,
                generation: 1,
                returned: 8,
            }
            .encode(),
        );
        let faulted = complete_v2(request_id, 0, reply.len() as u64, |at, out| {
            if at >= V2_COMPLETION_BYTES as u64 {
                return Err(());
            }
            let at = at as usize;
            out.copy_from_slice(&reply[at..at + out.len()]);
            Ok(())
        });
        assert_eq!(faulted, SYSCALL_EINVAL);
        assert!(V2Completion::decode(&read_buffer(id, 0, V2_COMPLETION_BYTES)).is_err());
        assert_eq!(read_buffer(id, 0, 4), b"name");
        assert_eq!(
            queue_mut().poll(HolderId(CLIENT), request_id, &mut []),
            Err(SyscallQueueError::CompletionStatus(
                object_status_to_native(clean_slate_service_fixtures::OBJECT_STATUS_STORE_ERROR)
            ))
        );
        release(id, &mut frames);
        assert!(is_reclaimed(id));
    }

    /// #710: the storage service of the session tests, holding the object service role, with
    /// a boot epoch reported so it may ask for session ends. Returns its role handle.
    const SESSION_SERVICE: u64 = 63;

    fn session_service() -> u64 {
        let role = grant(
            SESSION_SERVICE,
            ResourceRef::object(clean_slate_service_fixtures::OBJECT_SERVICE_ROLE_ID),
            Rights::INSPECT,
        );
        assert_eq!(
            super::session::report_boot_epoch(HolderId(SESSION_SERVICE), role, 9),
            0
        );
        role
    }

    /// What `SERVICE_NEXT` hands `service` asking for session ends too.
    fn next_for(service: u64) -> Option<super::session::ServiceNext> {
        super::session::service_next_for(
            HolderId(service),
            clean_slate_native_abi::storage_session::OBJECT_SERVICE_NEXT_SESSION_ENDS,
        )
        .expect("asked as the protocol says")
    }

    /// The session end `SERVICE_NEXT` hands `service`, if it hands one; a request is a failure.
    fn handed_end(service: u64) -> Option<(u64, u64)> {
        match next_for(service)? {
            super::session::ServiceNext::SessionEnd(end) => Some((end.holder, end.session)),
            super::session::ServiceNext::Request(request, _) => {
                panic!("request {} where a session end was due", request.request_id)
            }
        }
    }

    /// The request `SERVICE_NEXT` hands `service`; anything else is a failure.
    fn handed_request(service: u64) -> u64 {
        match next_for(service) {
            Some(super::session::ServiceNext::Request(request, _)) => request.request_id,
            _ => panic!("no request"),
        }
    }

    /// What `OBJECT_SUBOP_SERVICE_COMPLETE` does past its role check: the session ends learn the
    /// service is done with `request_id` first, whatever the completion then returns.
    fn service_completes(request_id: u64, bytes: &[u8]) -> u64 {
        queue_mut().sessions.request_done(request_id);
        complete_from(request_id, 0, bytes)
    }

    fn completion(sequence: u64) -> [u8; V2_COMPLETION_BYTES] {
        V2Completion {
            status: V2Status::Unsupported,
            sequence,
            generation: 0,
            returned: 0,
        }
        .encode()
    }

    /// #710 acceptance: a client is killed with a v2 request in service (its earlier request
    /// completed and polled). Its slot and pin go with it at once; the service is handed the
    /// session end only once it has completed that last request (which the kernel refuses, the
    /// request being gone), with the session number attested on the requests, and once;
    /// nothing of the session is queued after it; the service's done forgets it.
    #[test]
    fn a_killed_clients_session_ends_after_its_last_request() {
        let role = session_service();
        let mut frames = test_frames(64);
        let (id, root) = allocate_for_test(CLIENT, PAGE, &mut frames);
        let first = bind_and_queue(
            HolderId(CLIENT),
            &create_file(1, 4, 0),
            attestation(64),
            0,
            root.encode(),
        );
        assert_eq!(handed_request(SESSION_SERVICE), first);
        assert_eq!(service_completes(first, &completion(1)), 0);
        assert_eq!(
            queue_mut().poll(HolderId(CLIENT), first, &mut []),
            Ok(V2_COMPLETION_BYTES as u64)
        );
        let last = bind_and_queue(
            HolderId(CLIENT),
            &create_file(2, 4, 0),
            attestation(64),
            0,
            root.encode(),
        );
        assert_eq!(handed_request(SESSION_SERVICE), last);
        assert!(
            next_for(SESSION_SERVICE).is_none(),
            "nothing for a live session"
        );

        // Killed: the teardown hook the exit and the kill paths both run.
        super::reclaim_object_requests_for_holder(HolderId(CLIENT));
        assert_eq!(occupied(), 0, "nothing of the session is queued");
        release(id, &mut frames);
        assert!(is_reclaimed(id), "the pin went with the client");
        assert!(
            next_for(SESSION_SERVICE).is_none(),
            "its last request is in service"
        );
        assert_eq!(
            service_completes(last + 100, &completion(2)),
            SYSCALL_EINVAL
        );
        assert!(
            next_for(SESSION_SERVICE).is_none(),
            "another request's completion"
        );
        assert_eq!(service_completes(last, &completion(2)), SYSCALL_EINVAL);
        assert_eq!(handed_end(SESSION_SERVICE), Some((CLIENT, 3)));
        assert!(next_for(SESSION_SERVICE).is_none(), "handed once");
        assert_eq!(
            super::session::session_end_done(HolderId(SESSION_SERVICE), role, 3),
            0
        );
        assert_eq!(queue_mut().sessions.occupied(), 0);
    }

    /// #710: a client that exits with nothing in service is told of at once; one that never
    /// made a v2 request, or whose v2 requests only a service asking for requests alone took,
    /// is never told of.
    #[test]
    fn only_a_served_v2_session_ends_and_at_once_with_nothing_in_service() {
        session_service();
        // v1 only.
        queue_mut()
            .submit(HolderId(OTHER), OBJECT_OP_READ, FILE, 0, &[])
            .unwrap();
        queue_mut().service_next().unwrap();
        super::reclaim_object_requests_for_holder(HolderId(OTHER));
        assert!(next_for(SESSION_SERVICE).is_none());
        // v2, taken only by a service asking for requests alone.
        let mut frames = test_frames(64);
        let (id, root) = allocate_for_test(CLIENT, PAGE, &mut frames);
        let request_id = bind_and_queue(
            HolderId(CLIENT),
            &create_file(1, 4, 0),
            attestation(64),
            0,
            root.encode(),
        );
        service_takes();
        assert_eq!(service_completes(request_id, &completion(1)), 0);
        super::reclaim_object_requests_for_holder(HolderId(CLIENT));
        assert!(next_for(SESSION_SERVICE).is_none());
        assert_eq!(queue_mut().sessions.occupied(), 0);
        release(id, &mut frames);

        // v2, served and completed, then the client exits: told of at once.
        let (id, root) = allocate_for_test(OTHER, PAGE, &mut frames);
        let request_id = bind_and_queue(
            HolderId(OTHER),
            &create_file(1, 4, 0),
            V2Attestation {
                holder: OTHER,
                session: 4,
                ..attestation(64)
            },
            0,
            root.encode(),
        );
        assert_eq!(handed_request(SESSION_SERVICE), request_id);
        assert_eq!(service_completes(request_id, &completion(1)), 0);
        super::reclaim_object_requests_for_holder(HolderId(OTHER));
        assert_eq!(handed_end(SESSION_SERVICE), Some((OTHER, 4)));
        release(id, &mut frames);
    }

    /// #710: the storage service dies holding a session end it never said it was done with,
    /// and the request another killed client's end waits on: the next instance is handed both,
    /// once each, and the dead instance can finish neither.
    #[test]
    fn a_session_end_survives_a_storage_service_restart() {
        let old_role = session_service();
        let mut frames = test_frames(64);
        let (id, root) = allocate_for_test(CLIENT, PAGE, &mut frames);
        let (other_id, other_root) = allocate_for_test(OTHER, PAGE, &mut frames);
        let request_id = bind_and_queue(
            HolderId(CLIENT),
            &create_file(1, 4, 0),
            attestation(64),
            0,
            root.encode(),
        );
        assert_eq!(handed_request(SESSION_SERVICE), request_id);
        assert_eq!(service_completes(request_id, &completion(1)), 0);
        let in_service = bind_and_queue(
            HolderId(OTHER),
            &create_file(1, 4, 0),
            V2Attestation {
                holder: OTHER,
                session: 4,
                ..attestation(64)
            },
            0,
            other_root.encode(),
        );
        assert_eq!(handed_request(SESSION_SERVICE), in_service);
        super::reclaim_object_requests_for_holder(HolderId(CLIENT));
        super::reclaim_object_requests_for_holder(HolderId(OTHER));
        release(id, &mut frames);
        release(other_id, &mut frames);
        assert_eq!(handed_end(SESSION_SERVICE), Some((CLIENT, 3)));
        assert!(
            next_for(SESSION_SERVICE).is_none(),
            "OTHER's waits on its request"
        );

        // L2: the service loses its role before its teardown hook runs (so the role-gated
        // recovery does nothing); the hook still gives back what it held and forgets its wait.
        revoke_for_resource(ResourceRef::object(
            clean_slate_service_fixtures::OBJECT_SERVICE_ROLE_ID,
        ));
        super::recover_object_queue_for_service_holder_exit(HolderId(SESSION_SERVICE));
        super::reclaim_object_requests_for_holder(HolderId(SESSION_SERVICE));
        assert_ne!(
            super::session::session_end_done(HolderId(SESSION_SERVICE), old_role, 3),
            0
        );
        let restarted = SESSION_SERVICE + 1;
        let role = grant(
            restarted,
            ResourceRef::object(clean_slate_service_fixtures::OBJECT_SERVICE_ROLE_ID),
            Rights::INSPECT,
        );
        let mut handed = [handed_end(restarted), handed_end(restarted)];
        handed.sort();
        assert_eq!(handed, [Some((CLIENT, 3)), Some((OTHER, 4))]);
        assert!(next_for(restarted).is_none());
        for session in [3, 4] {
            assert_eq!(
                super::session::session_end_done(HolderId(restarted), role, session),
                0
            );
        }
        assert_eq!(queue_mut().sessions.occupied(), 0);
    }

    /// #710 M2, the bound through the queue, against a storage service that takes every
    /// session end and acknowledges none, with clients churning. New sessions fill the table
    /// with ended entries (taken, never acknowledged) until the first v2 request of a new
    /// session is refused `EAGAIN` (`Busy::Sessions`), one entry short of full: that one is kept
    /// for the audit service (M3), whose new session then gets it. Meanwhile a session that has
    /// its entry is still admitted and handed out, v1 traffic is untouched, a storm of new
    /// sessions is refused without the table growing, and acknowledging one end frees one
    /// entry for one new session.
    #[test]
    fn a_service_that_never_acknowledges_refuses_new_sessions_only() {
        use super::session::SESSION_ENDS_CAPACITY as CAPACITY;
        let role = session_service();
        let buffer = SharedBufferId::new(1, 1).unwrap();
        let submit = |holder: u64, sequence: u64| {
            queue_mut().submit_v2(
                HolderId(holder),
                &create_file(sequence, 4, 0),
                V2Attestation {
                    holder,
                    session: holder,
                    ..attestation(64)
                },
                0,
                buffer,
            )
        };
        // The service refuses the request; its client polls the refusal and lives on.
        let refuse_and_poll = |holder: u64, request_id: u64| {
            queue_mut().fail_v2(request_id, 1);
            assert!(queue_mut()
                .poll(HolderId(holder), request_id, &mut [])
                .is_err());
        };
        let busy = || queue_mut().busy_count(Busy::Sessions);
        let table = || queue_mut().sessions.occupied();

        // A live session, served, that stays.
        let live = 3000;
        let request_id = submit(live, 1).unwrap();
        assert_eq!(handed_request(SESSION_SERVICE), request_id);
        refuse_and_poll(live, request_id);

        // Churn: each new session served, its client killed with the request in service, the
        // service completes it and takes the end, and never acknowledges it.
        let mut held = std::vec::Vec::new();
        let mut holder = 4000;
        let refused_at = loop {
            match submit(holder, 1) {
                Ok(request_id) => {
                    assert_eq!(handed_request(SESSION_SERVICE), request_id);
                    queue_mut().reclaim_for_holder(HolderId(holder));
                    queue_mut().sessions.request_done(request_id);
                    assert_eq!(handed_end(SESSION_SERVICE), Some((holder, holder)));
                    held.push(holder);
                    holder += 1;
                }
                Err(error) => break error,
            }
            assert!(table() <= CAPACITY);
        };
        assert_eq!(refused_at, SyscallQueueError::QueueFull);
        assert_eq!(busy(), 1);
        assert_eq!(
            held.len(),
            CAPACITY - 2,
            "one live, one kept for the audit service"
        );
        assert_eq!(table(), CAPACITY - 1);

        // The live session still goes, its request handed out; v1 traffic too.
        let request_id = submit(live, 2).unwrap();
        assert_eq!(handed_request(SESSION_SERVICE), request_id);
        refuse_and_poll(live, request_id);
        let read = queue_mut()
            .submit(HolderId(3500), OBJECT_OP_READ, FILE, 0, &[])
            .unwrap();
        assert_eq!(handed_request(SESSION_SERVICE), read);
        queue_mut().reclaim_for_holder(HolderId(3500));

        // The audit service's new session takes the entry kept for it.
        let audit = 7000;
        queue_mut().set_audit_service(HolderId(audit));
        let audit_request = submit(audit, 1).unwrap();
        assert_eq!(table(), CAPACITY);
        assert_eq!(handed_request(SESSION_SERVICE), audit_request);
        refuse_and_poll(audit, audit_request);

        // A storm of new sessions: every one refused, the table never past full.
        for storm in 10_000..10_300u64 {
            assert_eq!(submit(storm, 1), Err(SyscallQueueError::QueueFull));
            assert_eq!(table(), CAPACITY);
        }
        assert_eq!(busy(), 1 + 300);
        // The existing sessions still go.
        for (holder, sequence) in [(live, 3), (audit, 2)] {
            let request_id = submit(holder, sequence).unwrap();
            assert_eq!(handed_request(SESSION_SERVICE), request_id);
            refuse_and_poll(holder, request_id);
        }

        // Acknowledging one end frees one entry: one new session gets in, the next waits.
        assert_eq!(
            super::session::session_end_done(HolderId(SESSION_SERVICE), role, held[0]),
            0
        );
        assert!(submit(20_000, 1).is_ok());
        assert_eq!(submit(20_001, 1), Err(SyscallQueueError::QueueFull));
        queue_mut().reclaim_for_holder(HolderId(20_000));
        queue_mut().reclaim_for_holder(HolderId(live));
        queue_mut().reclaim_for_holder(HolderId(audit));
    }

    /// M1, through the real handler: the storage service is the current process and holds the
    /// role. A client is killed with a v2 request in service; the service completes it with
    /// `OBJECT_SUBOP_SERVICE_COMPLETE`, which the kernel refuses (`EINVAL`: the slot went with
    /// the client), and the session end is then ready, as it was not before.
    #[test]
    fn a_completion_through_the_handler_releases_a_killed_clients_end() {
        const SERVICE_PID: u64 = 4_710;
        let scheduler = unsafe { crate::sched::scheduler_mut() };
        scheduler
            .configure_thread(
                0,
                91,
                SERVICE_PID,
                crate::sched::ThreadKind::User,
                crate::sched::Scheduler::user_kernel_stack_top(0),
                0x1000,
                0x1000,
            )
            .expect("thread");
        scheduler.current_thread = Some(0);
        let role = grant(
            SERVICE_PID,
            ResourceRef::object(clean_slate_service_fixtures::OBJECT_SERVICE_ROLE_ID),
            Rights::INSPECT,
        );
        assert_eq!(
            super::session::report_boot_epoch(HolderId(SERVICE_PID), role, 9),
            0
        );
        let mut frames = test_frames(64);
        let (id, root) = allocate_for_test(CLIENT, PAGE, &mut frames);
        let request_id = bind_and_queue(
            HolderId(CLIENT),
            &create_file(1, 4, 0),
            attestation(64),
            0,
            root.encode(),
        );
        assert_eq!(handed_request(SERVICE_PID), request_id);
        super::reclaim_object_requests_for_holder(HolderId(CLIENT));
        release(id, &mut frames);
        assert!(next_for(SERVICE_PID).is_none(), "waiting on its request");

        let mut frame = SyscallContext {
            rax: clean_slate_capability::syscall_abi::SYSCALL_NR_CAP_OBJECT,
            rdx: request_id,
            rbx: 0,
            rbp: 0,
            rsi: role,
            rdi: OBJECT_SUBOP_SERVICE_COMPLETE,
            r8: 0,
            r9: 0,
            r10: 0,
            r12: 0,
            r13: 0,
            r14: 0,
            r15: 0,
            user_rip: 0x40_1002,
            user_rflags: 0x202,
            user_rsp: 0x7fff_0000,
        };
        handle_syscall(&mut frame);
        assert_eq!(
            frame.rax, SYSCALL_EINVAL,
            "the request went with its client"
        );
        assert_eq!(handed_end(SERVICE_PID), Some((CLIENT, 3)));
    }

    /// L-a, the ordering the review found: the storage instance's role is revoked while it is
    /// live and has a client's v2 request in service; it exits (the role-gated requeue does
    /// nothing, and its exit finds no end to release: the client is still alive); then the
    /// client exits. Its end does not wait on a request no one will complete: the next
    /// instance is handed it at once, and the request itself went with its client.
    #[test]
    fn an_end_is_not_pinned_by_a_request_of_a_service_that_lost_its_role_first() {
        session_service();
        let mut frames = test_frames(64);
        let (id, root) = allocate_for_test(CLIENT, PAGE, &mut frames);
        let request_id = bind_and_queue(
            HolderId(CLIENT),
            &create_file(1, 4, 0),
            attestation(64),
            0,
            root.encode(),
        );
        assert_eq!(handed_request(SESSION_SERVICE), request_id);
        revoke_for_resource(ResourceRef::object(
            clean_slate_service_fixtures::OBJECT_SERVICE_ROLE_ID,
        ));
        // The service's teardown hook: recovery is role-gated and does nothing.
        super::recover_object_queue_for_service_holder_exit(HolderId(SESSION_SERVICE));
        super::reclaim_object_requests_for_holder(HolderId(SESSION_SERVICE));
        assert!(queue_mut()
            .slots
            .iter()
            .any(|slot| slot.request_id == request_id && slot.state == SlotState::InService));
        // Then the client goes.
        super::reclaim_object_requests_for_holder(HolderId(CLIENT));
        release(id, &mut frames);
        assert!(is_reclaimed(id));
        assert_eq!(occupied(), 0, "the request went with its client");
        let restarted = SESSION_SERVICE + 1;
        grant(
            restarted,
            ResourceRef::object(clean_slate_service_fixtures::OBJECT_SERVICE_ROLE_ID),
            Rights::INSPECT,
        );
        assert_eq!(handed_end(restarted), Some((CLIENT, 3)));
    }
}
