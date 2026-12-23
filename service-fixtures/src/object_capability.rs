//! M6.3 object-capability request/response protocol shared by kernel, storage service, and clients.
//!
//! The client-facing wire definitions live in [`clean_slate_native_abi::object`]; this module
//! re-exports them and adds the storage service's request frame.

pub use clean_slate_native_abi::object::*;
use clean_slate_native_abi::storage_session::{
    SessionEnd, OBJECT_OP_SESSION_END, OBJECT_REQUEST_SESSION_END, SESSION_END_BYTES,
};
use clean_slate_native_abi::storage_v2::{
    OBJECT_OP_V2_REQUEST, OBJECT_REQUEST_V2, V2_MAX_DATA_BYTES,
};

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObjectServiceRequest {
    pub request_id: u64,
    pub op: u64,
    pub object_id: u64,
    pub len: u64,
    /// The object epoch the authorizing capability is bound to (its resource's
    /// `instance_generation`), or [`OBJECT_EPOCH_UNBOUND`]. Set by the kernel, never by
    /// the client.
    pub epoch: u64,
    /// Byte offset for [`OBJECT_OP_READ_AT`] and [`OBJECT_OP_WRITE_AT`], and the new length
    /// for [`OBJECT_OP_TRUNCATE`]; 0 for the whole-object ops.
    pub offset: u64,
    /// [`OBJECT_REQUEST_STAGED`] for a request whose bytes move through the client's shared
    /// buffer (#312), else 0.
    pub flags: u64,
    /// The app the kernel attested for the client when it submitted the request (#409): its
    /// manifest row, the row a spawned child counts as, or the unattributed app. Set by the
    /// kernel, never by the client.
    pub app: u64,
    /// The directory whose capability authorised the request (`Rights::DIRECTORY` on its
    /// table, #312), or [`OBJECT_NO_DIRECTORY`]. Set by the kernel, never by the client.
    pub directory: u64,
    pub payload: [u8; OBJECT_MAX_PAYLOAD_BYTES],
}

/// [`ObjectServiceRequest::directory`] for a request no directory capability authorised.
pub const OBJECT_NO_DIRECTORY: u64 = u64::MAX;

/// Bytes of the frame before its payload.
const HEADER_BYTES: usize = 72;

/// [`ObjectServiceRequest::flags`]: the request's `len` bytes (up to
/// [`OBJECT_MAX_BUFFER_PAYLOAD_BYTES`]) do not travel in `payload`. A `WRITE_AT`'s bytes are
/// in the staging area the service passed to [`OBJECT_SUBOP_SERVICE_NEXT`]; a `READ_AT`'s
/// completion passes up to `len` bytes, which the kernel copies into the client's buffer.
pub const OBJECT_REQUEST_STAGED: u64 = 1;

pub const OBJECT_SERVICE_REQUEST_BYTES: usize = core::mem::size_of::<ObjectServiceRequest>();

// The runtime's `SERVICE_NEXT` wrapper takes a frame of the size `native-abi` names.
const _: () = assert!(
    OBJECT_SERVICE_REQUEST_BYTES
        == clean_slate_native_abi::storage_session::OBJECT_SERVICE_FRAME_BYTES
);

impl ObjectServiceRequest {
    pub const fn new(request_id: u64, op: u64, object_id: u64, len: u64) -> Self {
        Self {
            request_id,
            op,
            object_id,
            len,
            epoch: OBJECT_EPOCH_UNBOUND,
            offset: 0,
            flags: 0,
            app: 0,
            directory: OBJECT_NO_DIRECTORY,
            payload: [0; OBJECT_MAX_PAYLOAD_BYTES],
        }
    }

    pub fn encode(&self) -> [u8; OBJECT_SERVICE_REQUEST_BYTES] {
        let mut bytes = [0u8; OBJECT_SERVICE_REQUEST_BYTES];
        bytes[..8].copy_from_slice(&self.request_id.to_le_bytes());
        bytes[8..16].copy_from_slice(&self.op.to_le_bytes());
        bytes[16..24].copy_from_slice(&self.object_id.to_le_bytes());
        bytes[24..32].copy_from_slice(&self.len.to_le_bytes());
        bytes[32..40].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.offset.to_le_bytes());
        bytes[48..56].copy_from_slice(&self.flags.to_le_bytes());
        bytes[56..64].copy_from_slice(&self.app.to_le_bytes());
        bytes[64..72].copy_from_slice(&self.directory.to_le_bytes());
        bytes[HEADER_BYTES..HEADER_BYTES + OBJECT_MAX_PAYLOAD_BYTES].copy_from_slice(&self.payload);
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ObjectServiceDecodeError> {
        if bytes.len() < OBJECT_SERVICE_REQUEST_BYTES {
            return Err(ObjectServiceDecodeError::TooShort);
        }
        let request_id = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
        let op = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
        let object_id = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
        let len = u64::from_le_bytes(bytes[24..32].try_into().unwrap());
        let epoch = u64::from_le_bytes(bytes[32..40].try_into().unwrap());
        let offset = u64::from_le_bytes(bytes[40..48].try_into().unwrap());
        let flags = u64::from_le_bytes(bytes[48..56].try_into().unwrap());
        let app = u64::from_le_bytes(bytes[56..64].try_into().unwrap());
        let directory = u64::from_le_bytes(bytes[64..72].try_into().unwrap());
        // #537: a v2 frame has its own op and flags, and neither is ever seen without the
        // other, so no v2 request decodes as a v1 one.
        let v2 = op == OBJECT_OP_V2_REQUEST;
        let max = match flags {
            0 if !v2 => OBJECT_MAX_PAYLOAD_BYTES,
            OBJECT_REQUEST_STAGED if !v2 => OBJECT_MAX_BUFFER_PAYLOAD_BYTES,
            OBJECT_REQUEST_V2 if v2 => V2_MAX_DATA_BYTES,
            _ => return Err(ObjectServiceDecodeError::UnknownFlags),
        };
        if len > max as u64 {
            return Err(ObjectServiceDecodeError::LengthOutOfRange);
        }
        let mut payload = [0u8; OBJECT_MAX_PAYLOAD_BYTES];
        payload.copy_from_slice(&bytes[HEADER_BYTES..HEADER_BYTES + OBJECT_MAX_PAYLOAD_BYTES]);
        Ok(Self {
            request_id,
            op,
            object_id,
            len,
            epoch,
            offset,
            flags,
            app,
            directory,
            payload,
        })
    }
}

/// #710: the frame the kernel writes for a session end
/// (`clean_slate_native_abi::storage_session::SessionEnd`): request id 0, op
/// [`OBJECT_OP_SESSION_END`], flags [`OBJECT_REQUEST_SESSION_END`], length 0, the session end at
/// the start of the payload and every other byte as [`ObjectServiceRequest::new`] leaves it.
/// [`ObjectServiceRequest::decode`] refuses it, so no request path can take it for a request.
pub fn encode_session_end(end: SessionEnd) -> [u8; OBJECT_SERVICE_REQUEST_BYTES] {
    let mut frame = ObjectServiceRequest::new(0, OBJECT_OP_SESSION_END, 0, 0);
    frame.flags = OBJECT_REQUEST_SESSION_END;
    frame.payload[..SESSION_END_BYTES].copy_from_slice(&end.encode());
    frame.encode()
}

/// #710: the session end in `bytes`, if they are exactly what [`encode_session_end`] writes
/// for one.
pub fn decode_session_end(bytes: &[u8]) -> Option<SessionEnd> {
    if bytes.len() < OBJECT_SERVICE_REQUEST_BYTES {
        return None;
    }
    let at = HEADER_BYTES..HEADER_BYTES + SESSION_END_BYTES;
    let end = SessionEnd::decode(&bytes[at])?;
    (encode_session_end(end)[..] == bytes[..OBJECT_SERVICE_REQUEST_BYTES]).then_some(end)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjectServiceDecodeError {
    TooShort,
    LengthOutOfRange,
    UnknownFlags,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn object_service_request_size_matches_repr_c() {
        assert_eq!(
            OBJECT_SERVICE_REQUEST_BYTES,
            HEADER_BYTES + OBJECT_MAX_PAYLOAD_BYTES
        );
    }

    #[test]
    fn object_subop_constants_are_stable() {
        assert_eq!(OBJECT_SUBOP_SUBMIT, 1);
        assert_eq!(OBJECT_SUBOP_POLL, 2);
        assert_eq!(OBJECT_SUBOP_SERVICE_NEXT, 3);
        assert_eq!(OBJECT_SUBOP_SERVICE_COMPLETE, 4);
        assert_eq!(OBJECT_SUBOP_CLAIM_BOOTSTRAP_GRANT, 5);
        assert_eq!(OBJECT_SUBOP_SUBMIT_AT, 6);
        assert_eq!(OBJECT_SUBOP_RECORD_ACCESS, 7);
    }

    /// #710: a session end's frame is never a request: the request decoder refuses it, and it
    /// decodes only as the session end it carries.
    #[test]
    fn a_session_end_frame_is_no_request() {
        let end = SessionEnd {
            holder: 61,
            session: 9,
        };
        let frame = encode_session_end(end);
        assert_eq!(
            ObjectServiceRequest::decode(&frame),
            Err(ObjectServiceDecodeError::UnknownFlags)
        );
        assert_eq!(decode_session_end(&frame), Some(end));
        // Any other byte changed: not a session end.
        for at in [0, 8, 16, 24, 48, HEADER_BYTES + SESSION_END_BYTES] {
            let mut changed = frame;
            changed[at] ^= 1;
            assert_eq!(decode_session_end(&changed), None, "byte {at}");
        }
        // A request's frame is none either.
        let request = ObjectServiceRequest::new(5, OBJECT_OP_READ, 9, 0).encode();
        assert_eq!(decode_session_end(&request), None);
        assert_eq!(
            decode_session_end(&frame[..OBJECT_SERVICE_REQUEST_BYTES - 1]),
            None
        );
    }

    #[test]
    fn object_service_request_round_trip() {
        let mut request = ObjectServiceRequest::new(9, OBJECT_OP_WRITE, 7, 4);
        request.epoch = 0x1234_5678_9abc;
        request.offset = 0x0002_d000;
        request.app = 0x17;
        request.directory = 0x004D_0000;
        request.payload[..4].copy_from_slice(b"test");
        let bytes = request.encode();
        let decoded = ObjectServiceRequest::decode(&bytes).expect("decode");
        assert_eq!(decoded, request);
    }

    #[test]
    fn only_a_staged_request_carries_more_than_a_frame() {
        let mut request = ObjectServiceRequest::new(9, OBJECT_OP_WRITE_AT, 7, 4096);
        assert_eq!(
            ObjectServiceRequest::decode(&request.encode()),
            Err(ObjectServiceDecodeError::LengthOutOfRange)
        );
        request.flags = OBJECT_REQUEST_STAGED;
        assert_eq!(ObjectServiceRequest::decode(&request.encode()), Ok(request));
        request.len = OBJECT_MAX_BUFFER_PAYLOAD_BYTES as u64 + 1;
        assert_eq!(
            ObjectServiceRequest::decode(&request.encode()),
            Err(ObjectServiceDecodeError::LengthOutOfRange)
        );
        request.len = 0;
        request.flags = 2;
        assert_eq!(
            ObjectServiceRequest::decode(&request.encode()),
            Err(ObjectServiceDecodeError::UnknownFlags)
        );
    }

    /// #537: a v2 frame decodes only with both its op and its flags, up to the v2 data limit;
    /// a v1 frame never carries either.
    #[test]
    fn a_v2_frame_needs_its_op_and_its_flags() {
        let mut request = ObjectServiceRequest::new(9, OBJECT_OP_V2_REQUEST, 7, 8);
        request.flags = OBJECT_REQUEST_V2;
        assert_eq!(ObjectServiceRequest::decode(&request.encode()), Ok(request));
        request.len = V2_MAX_DATA_BYTES as u64;
        assert_eq!(ObjectServiceRequest::decode(&request.encode()), Ok(request));
        request.len += 1;
        assert_eq!(
            ObjectServiceRequest::decode(&request.encode()),
            Err(ObjectServiceDecodeError::LengthOutOfRange)
        );
        request.len = 8;
        for flags in [0, OBJECT_REQUEST_STAGED] {
            request.flags = flags;
            assert_eq!(
                ObjectServiceRequest::decode(&request.encode()),
                Err(ObjectServiceDecodeError::UnknownFlags),
                "a v2 op without the v2 flags"
            );
        }
        let mut v1 = ObjectServiceRequest::new(9, OBJECT_OP_WRITE_AT, 7, 8);
        v1.flags = OBJECT_REQUEST_V2;
        assert_eq!(
            ObjectServiceRequest::decode(&v1.encode()),
            Err(ObjectServiceDecodeError::UnknownFlags),
            "the v2 flags on a v1 op"
        );
    }

    #[test]
    fn object_ops_and_statuses_are_stable() {
        assert_eq!(
            [
                OBJECT_OP_READ,
                OBJECT_OP_WRITE,
                OBJECT_OP_DELETE,
                OBJECT_OP_READ_AT,
                OBJECT_OP_WRITE_AT,
                OBJECT_OP_TRUNCATE,
                OBJECT_OP_COMMIT
            ],
            [1, 2, 3, 4, 5, 6, 7]
        );
        assert_eq!(
            [
                OBJECT_STATUS_OK,
                OBJECT_STATUS_NOT_FOUND,
                OBJECT_STATUS_STORE_ERROR,
                OBJECT_STATUS_TOO_LARGE,
                OBJECT_STATUS_STALE,
                OBJECT_STATUS_NO_SPACE
            ],
            [0, 1, 2, 3, 4, 5]
        );
        assert_eq!(OBJECT_EPOCH_UNBOUND, 0);
    }

    #[test]
    fn object_status_pending_does_not_collide_with_syscall_errors() {
        use clean_slate_capability::syscall_abi::{
            SYSCALL_EACCES, SYSCALL_EINVAL, SYSCALL_ENOSPC, SYSCALL_ESTALE,
        };
        assert_ne!(OBJECT_STATUS_PENDING, SYSCALL_EACCES);
        assert_ne!(OBJECT_STATUS_PENDING, SYSCALL_EINVAL);
        assert_ne!(OBJECT_STATUS_PENDING, SYSCALL_ENOSPC);
        assert_ne!(OBJECT_STATUS_PENDING, SYSCALL_ESTALE);
    }
}
