//! #537: the kernel transport of the v2 storage service request protocol
//! (`clean_slate_native_abi::storage_v2`, `docs/SLATEFS-CORE.md` section 7).
//!
//! A v2 request rides the object request queue as a staged request of op
//! [`OBJECT_OP_V2_REQUEST`]: the kernel authorises it through the capability it names exactly as
//! the v1 op of the same rights and reach ([`authorising_op`]), binds and pins the caller's
//! shared-buffer slice, and attests the holder, session, capability, rights and capacity in the
//! frame after the header; the frame's epoch, app and directory are attested as for v1. The
//! service gets a copy of the input in its staging area when it takes the request, and its
//! completion is checked against the request before the kernel writes it into the slice. No
//! tree logic runs here: which object a name reaches is the storage service's to decide.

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

/// `OBJECT_SUBOP_SUBMIT_V2`: `rsi` = object capability handle, `rdx`/`r10` = the 80-byte
/// header, `r8` = the caller's shared-buffer handle, `r9` = the slice's capacity. Returns the
/// request id or a native status.
pub(super) fn handle_submit_v2(frame: &mut SyscallContext) {
    let raw_handle = frame.rsi;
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
    let Ok(header) = V2Header::decode(&bytes) else {
        frame.rax = SYSCALL_EINVAL;
        return;
    };
    let capacity = frame.r9;
    let rights_ok = header.op != V2Op::OpenFolder
        || u32::try_from(header.arg)
            .ok()
            .and_then(Rights::from_bits)
            .is_some();
    if check_slice(&header, capacity, u64::MAX).is_err() || !rights_ok {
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
    let op = authorising_op(header.op);
    let (epoch, directory, unledgered) =
        match authorize_object_op(raw_handle, header.object_id, op, header.arg) {
            Ok(authorized) => authorized,
            Err(error) => {
                log_deny(holder, header.object_id, op, error);
                frame.rax = error.syscall_status();
                return;
            }
        };
    let (capability, rights) = with_capability_space(|table| {
        CapabilityHandle::decode(raw_handle)
            .ok()
            .and_then(|handle| table.record(handle).ok())
            .map_or((0, 0), |record| {
                (record.resource.id, u64::from(record.rights.bits()))
            })
    });
    let attestation = V2Attestation {
        holder: holder.0,
        session: crate::service::instance_generation::live_instance_generation_for_pid(holder.0)
            .map_or(0, |generation| u64::from(generation.0)),
        capability,
        rights,
        capacity,
    };
    frame.rax = bind_and_queue(queue_mut(), holder, &header, attestation, epoch, frame.r8);
    if !clean_slate_native_abi::status::is_status(frame.rax) {
        set_request_origin(frame.rax, holder, directory);
        if unledgered {
            queue_mut().set_unledgered(frame.rax);
        }
    }
}

/// Binds the slice `[header.buffer_offset, + attestation.capacity)` of `holder`'s shared
/// buffer `buffer_handle` to a new v2 request and queues it. The slice must pass
/// [`check_slice`], and the handle must be `holder`'s own live capability on a shared buffer
/// with `READ` (the input is read from it) and `WRITE` (the completion is written into it),
/// which only the buffer's owner holds, over a range inside the buffer
/// ([`object_io::pin_for_holder`]: checked arithmetic, audited). The buffer is pinned until
/// the request completes or is reclaimed, so its frames stay the request's even if the owner
/// unmaps or releases it. Returns the request id or a native status.
pub(super) fn bind_and_queue(
    queue: &mut ObjectRequestQueue,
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
    match queue.submit_v2(holder, header, attestation, epoch, buffer) {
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
    /// attestation in its payload.
    pub(super) fn submit_v2(
        &mut self,
        client: HolderId,
        header: &V2Header,
        attestation: V2Attestation,
        epoch: u64,
        buffer: SharedBufferId,
    ) -> Result<u64, SyscallQueueError> {
        let request_id = self.submit_staged(
            client,
            OBJECT_OP_V2_REQUEST,
            header.object_id,
            epoch,
            0,
            header.copy_in_len(),
            buffer,
            header.buffer_offset,
        )?;
        let slot = self
            .slots
            .iter_mut()
            .find(|slot| slot.request_id == request_id)
            .ok_or(SyscallQueueError::InvalidRequest)?;
        slot.payload[..V2_HEADER_BYTES].copy_from_slice(&header.encode());
        slot.payload[V2_HEADER_BYTES..V2_HEADER_BYTES + V2_ATTESTATION_BYTES]
            .copy_from_slice(&attestation.encode());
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
        slot.status = status;
        slot.len = if status == 0 {
            usize::try_from(written).map_err(|_| SyscallQueueError::PayloadTooLarge)?
        } else {
            0
        };
        let buffer = slot.buffer.take().map(|(buffer, _)| buffer);
        wake_all_registered(object_request_wait_key(request_id));
        Ok(buffer)
    }

    /// Fails the in-service v2 request `request_id` with `status` and releases its pin.
    fn fail_v2(&mut self, request_id: u64, status: u64) {
        if let Ok(Some(buffer)) = self.service_complete_v2(request_id, status, 0) {
            object_io::unpin(buffer);
        }
    }
}

/// `OBJECT_SUBOP_SERVICE_COMPLETE` of a v2 request: `len` bytes the service wrote, read
/// through `read_service(offset, out)` (its own memory). A zero `status` must come with a
/// completion that decodes, answers the request's sequence and counts exactly the bytes after
/// it, all within the slice's capacity ([`V2Completion::check`]); the kernel writes the
/// completion it checked, then the output, into the client's slice, so a service changing its
/// bytes after the check changes nothing the client reads as the completion. A malformed
/// completion fails the request (`OBJECT_STATUS_STORE_ERROR`, so the client is never left
/// waiting) and the call (`EINVAL`). A nonzero `status` fails the request with nothing written.
/// Either way the pin is released.
pub(super) fn complete_v2(
    queue: &mut ObjectRequestQueue,
    request_id: u64,
    status: u64,
    len: u64,
    mut read_service: impl FnMut(u64, &mut [u8]) -> Result<(), ()>,
) -> u64 {
    let Some(v2) = queue.in_service_v2(request_id) else {
        return SYSCALL_EINVAL;
    };
    if status != 0 {
        queue.fail_v2(request_id, status);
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
            v2.buffer_offset,
            V2_COMPLETION_BYTES as u64,
            |at, bytes| {
                let at = at as usize;
                bytes.copy_from_slice(&head[at..at + bytes.len()]);
                Ok(())
            },
        )
        .is_ok()
        && object_io::for_each_chunk(
            v2.buffer,
            v2.buffer_offset + V2_COMPLETION_BYTES as u64,
            len - V2_COMPLETION_BYTES as u64,
            |at, bytes| read_service(V2_COMPLETION_BYTES as u64 + at, bytes),
        )
        .is_ok();
    if !written {
        queue.fail_v2(
            request_id,
            clean_slate_service_fixtures::OBJECT_STATUS_STORE_ERROR,
        );
        return SYSCALL_EINVAL;
    }
    match queue.service_complete_v2(request_id, 0, len) {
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
    fn service_takes(queue: &mut ObjectRequestQueue) -> (ObjectServiceRequest, std::vec::Vec<u8>) {
        let (request, staged) = queue.service_next_staged().expect("a request");
        let staged = staged.expect("a v2 request is staged");
        let input = read_buffer(staged.buffer, staged.buffer_offset, staged.len as usize);
        (request, input)
    }

    fn complete_from(
        queue: &mut ObjectRequestQueue,
        request_id: u64,
        status: u64,
        bytes: &[u8],
    ) -> u64 {
        complete_v2(queue, request_id, status, bytes.len() as u64, |at, out| {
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
        let mut queue = ObjectRequestQueue::new();
        let request_id = bind_and_queue(
            &mut queue,
            HolderId(CLIENT),
            &header,
            attested,
            0,
            root.encode(),
        );
        assert!(!clean_slate_native_abi::status::is_status(request_id));
        queue.set_origin(request_id, 0x21, HOME);

        let (request, input) = service_takes(&mut queue);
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
        assert_eq!(complete_from(&mut queue, request_id, 0, &reply[..total]), 0);
        assert_eq!(
            queue.poll(HolderId(CLIENT), request_id, &mut []),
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
        let mut queue = ObjectRequestQueue::new();
        fn submit(
            queue: &mut ObjectRequestQueue,
            holder: u64,
            header: V2Header,
            capacity: u64,
            handle: u64,
        ) -> u64 {
            bind_and_queue(
                queue,
                HolderId(holder),
                &header,
                attestation(capacity),
                0,
                handle,
            )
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
            let refused = submit(&mut queue, holder, header, capacity, handle);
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
            &mut queue,
            CLIENT,
            create_file(1, 8, 0),
            64,
            object.encode()
        )));
        // A released buffer's handle is stale.
        release(id, &mut frames);
        assert!(is_reclaimed(id), "no refusal left a pin");
        assert!(clean_slate_native_abi::status::is_status(submit(
            &mut queue,
            CLIENT,
            create_file(1, 8, 0),
            64,
            root
        )));
        assert!(queue.service_next_staged().is_none(), "nothing was queued");
        // The whole buffer is a slice it may use.
        let (whole, whole_root) = allocate_for_test(CLIENT, PAGE, &mut frames);
        let accepted = submit(
            &mut queue,
            CLIENT,
            create_file(1, 8, 0),
            PAGE,
            whole_root.encode(),
        );
        assert!(!clean_slate_native_abi::status::is_status(accepted));
        queue.reclaim_for_holder_releasing(HolderId(CLIENT), object_io::unpin);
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
        let mut queue = ObjectRequestQueue::new();
        let request_id = bind_and_queue(
            &mut queue,
            HolderId(CLIENT),
            &create_file(3, 4, 0),
            attestation(64),
            0,
            root.encode(),
        );
        release(id, &mut frames);
        assert!(!is_reclaimed(id), "pinned by the request");
        let (_, input) = service_takes(&mut queue);
        assert_eq!(input, b"kept");
        let completion = V2Completion {
            status: V2Status::Unsupported,
            sequence: 3,
            generation: 0,
            returned: 0,
        };
        assert_eq!(
            complete_from(&mut queue, request_id, 0, &completion.encode()),
            0
        );
        drain_pending(&mut frames);
        assert!(is_reclaimed(id), "freed with the completion");
        assert_eq!(
            queue.poll(HolderId(CLIENT), request_id, &mut []),
            Ok(V2_COMPLETION_BYTES as u64)
        );

        // A client that exits with a request queued gives its pin back.
        let (id, root) = allocate_for_test(CLIENT, PAGE, &mut frames);
        bind_and_queue(
            &mut queue,
            HolderId(CLIENT),
            &create_file(4, 4, 0),
            attestation(64),
            0,
            root.encode(),
        );
        release(id, &mut frames);
        assert_eq!(
            queue.reclaim_for_holder_releasing(HolderId(CLIENT), object_io::unpin),
            1
        );
        drain_pending(&mut frames);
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
        unknown_status[2] = 12;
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
            let mut queue = ObjectRequestQueue::new();
            let request_id = bind_and_queue(
                &mut queue,
                HolderId(CLIENT),
                &create_file(5, 4, 0),
                attestation(64),
                0,
                root.encode(),
            );
            service_takes(&mut queue);
            assert_eq!(
                complete_from(&mut queue, request_id, 0, bytes),
                SYSCALL_EINVAL,
                "{case}"
            );
            assert_eq!(
                read_buffer(id, 0, 4),
                b"name",
                "{case}: nothing written over the input"
            );
            assert_eq!(
                queue.poll(HolderId(CLIENT), request_id, &mut []),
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
        let mut queue = ObjectRequestQueue::new();
        let request_id = bind_and_queue(
            &mut queue,
            HolderId(CLIENT),
            &create_file(5, 4, 0),
            attestation(64),
            0,
            root.encode(),
        );
        service_takes(&mut queue);
        let status = clean_slate_service_fixtures::OBJECT_STATUS_STORE_ERROR;
        assert_eq!(complete_from(&mut queue, request_id, status, &[]), 0);
        assert_eq!(
            queue.poll(HolderId(CLIENT), request_id, &mut []),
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
        let mut queue = ObjectRequestQueue::new();
        let header = V2Header {
            sequence: 9,
            object_id: directory::FOLDER_ID_BASE + 3,
            input_len: 16,
            arg: 0,
            ..V2Header::new(V2Op::WriteAt)
        };
        let request_id = bind_and_queue(
            &mut queue,
            HolderId(CLIENT),
            &header,
            attestation(64),
            0,
            root.encode(),
        );
        queue.set_origin(request_id, 0x21, HOME);
        service_takes(&mut queue);
        for mode in FileAccess::ALL {
            assert_eq!(
                queue.access_facts(request_id, header.object_id, mode),
                None,
                "{mode:?}"
            );
            assert_eq!(queue.access_facts(request_id, HOME, mode), None, "{mode:?}");
        }
        let install = [0u8; apps::INSTALL_RECORD_BYTES];
        for removed in [false, true] {
            assert_eq!(
                queue.take_app_record_facts(request_id, header.object_id, removed, &install),
                None
            );
        }
        assert_eq!(queue.done_open(HolderId(CLIENT), request_id), None);
        // The v1 completions refuse it: the frame path and the staged path.
        assert_eq!(
            queue.service_complete(request_id, 0, &[]),
            Err(SyscallQueueError::InvalidRequest)
        );
        assert_eq!(
            queue.service_complete_staged(request_id, 0, 16),
            Err(SyscallQueueError::InvalidRequest)
        );
        // A v1 request is no v2 one.
        let v1 = queue
            .submit_native_at(HolderId(CLIENT), OBJECT_OP_COMMIT, HOME, 0, 0, &[])
            .unwrap();
        queue.service_next_staged();
        assert_eq!(queue.in_service_v2(v1), None);
        assert_eq!(complete_from(&mut queue, v1, 0, &[0; 32]), SYSCALL_EINVAL);
        queue.reclaim_for_holder_releasing(HolderId(CLIENT), object_io::unpin);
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
}
