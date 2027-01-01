//! The v2 storage service request protocol (#537, `docs/SLATEFS-CORE.md` section 7): one
//! versioned request for range I/O, names up to 255 bytes and paged listing, carried on the
//! existing attested object service boundary (syscall 8, `SYSCALL_NR_CAP_OBJECT`) rather than a
//! new filesystem syscall.
//!
//! A client submits a fixed 80-byte little-endian [`V2Header`] with
//! [`OBJECT_SUBOP_SUBMIT_V2`]: `rsi` = the object capability handle the request goes through,
//! `rdx`/`r10` = the header and its length ([`V2_HEADER_BYTES`]), `r8` = a shared-buffer
//! capability handle of the caller's own buffer (the owner's root: `READ | WRITE`), `r9` = the
//! slice's capacity. The payload is not a pointer in the header: the kernel binds the slice
//! `[buffer_offset, buffer_offset + capacity)` of that buffer to the request, checks it with
//! checked arithmetic and pins the buffer until the request completes ([`check_slice`]). The
//! request's input (a name, a rename pair, a list cursor or the bytes of a write) is the first
//! [`V2Header::copy_in_len`] bytes of the slice; the kernel copies it into the storage service's
//! own staging area when the service takes the request, before any completion is written, so
//! the service sees a stable copy. The completion ([`V2Completion`], 32 bytes) and the bounded
//! output after it are written at the start of the same slice and never past its capacity;
//! the poll returns how many bytes were written.
//!
//! The storage service receives the request in the existing `ObjectServiceRequest` frame with
//! op [`OBJECT_OP_V2_REQUEST`] and flags [`OBJECT_REQUEST_V2`]: the header verbatim in the
//! frame's payload, then a kernel-written [`V2Attestation`] (holder, session, capability,
//! rights, capacity). The frame's own `epoch`, `app` and `directory` fields carry the
//! capability's epoch, the attested app and the directory anchor exactly as for a v1 request.
//! The client sets none of them.

use crate::object::FolderEntryKind;

/// Submits a v2 request (see the module documentation). Returns the request id, polled with
/// `OBJECT_SUBOP_POLL` like a `SUBMIT_AT` request's: the poll answers the bytes written into
/// the slice, or a native status when the request failed before a completion was written. A
/// submit the request queue has no slot for is `EAGAIN` (#665, `crate::object::OBJECT_SUBOP_SUBMIT`).
pub const OBJECT_SUBOP_SUBMIT_V2: u64 = 16;

/// `ObjectServiceRequest::op` of a v2 request in the storage service's frame. Not a v1 op: no
/// v1 submit path takes it, and no v1 service path serves it.
pub const OBJECT_OP_V2_REQUEST: u64 = 0x200;

/// `ObjectServiceRequest::flags` of a v2 request: the payload holds the [`V2Header`] then the
/// [`V2Attestation`], and the frame's `len` input bytes are in the service's staging area.
pub const OBJECT_REQUEST_V2: u64 = 2;

/// The header's version field.
pub const V2_VERSION: u16 = 2;
/// Bytes of a [`V2Header`].
pub const V2_HEADER_BYTES: usize = 80;
/// Bytes of a [`V2Completion`].
pub const V2_COMPLETION_BYTES: usize = 32;
/// Most data bytes one request moves (a read's requested bytes, a write's input).
pub const V2_MAX_DATA_BYTES: usize = 64 * 1024;
/// Largest slice capacity: a completion and the most data a request returns.
pub const V2_MAX_SLICE_BYTES: usize = V2_COMPLETION_BYTES + V2_MAX_DATA_BYTES;
/// Longest name, in bytes.
pub const V2_NAME_MAX: usize = 255;
/// Most records one list page returns.
pub const V2_LIST_MAX_RESULTS: u64 = 64;
/// [`V2Header::expected_revision`]: no revision check.
pub const V2_NO_REVISION_CHECK: u64 = u64::MAX;
/// Most bytes of a plain rename payload: two lengths and two names.
pub const V2_RENAME_MAX_BYTES: usize = 4 + 2 * V2_NAME_MAX;
/// Bytes a replacing rename's payload has after the names: the replaced file's revision, u64
/// (#551).
pub const V2_RENAME_REVISION_BYTES: usize = 8;
/// Most bytes of a replacing rename's payload, the longest a rename takes.
pub const V2_REPLACING_RENAME_MAX_BYTES: usize = V2_RENAME_MAX_BYTES + V2_RENAME_REVISION_BYTES;
/// Bytes of a [`V2Attestation`].
pub const V2_ATTESTATION_BYTES: usize = 48;
/// Bytes of a v2 frame's payload the kernel fills: the header, then the attestation.
pub const V2_FRAME_PAYLOAD_BYTES: usize = V2_HEADER_BYTES + V2_ATTESTATION_BYTES;
/// Bytes of a [`V2Record`] before its name.
pub const V2_RECORD_FIXED_BYTES: usize = 43;

const _: () = assert!(V2_FRAME_PAYLOAD_BYTES <= crate::object::OBJECT_MAX_PAYLOAD_BYTES);
const _: () = assert!(V2_REPLACING_RENAME_MAX_BYTES <= V2_MAX_DATA_BYTES);
const _: () = assert!(V2_MAX_SLICE_BYTES <= crate::object::OBJECT_MAX_BUFFER_PAYLOAD_BYTES);

/// A v2 opcode.
#[repr(u16)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum V2Op {
    /// The child named by the input in folder `object_id`.
    Lookup = 1,
    /// Up to `arg` (1 to [`V2_LIST_MAX_RESULTS`]) children of folder `object_id` after the
    /// input's name (exclusive; empty input: from the start).
    List = 2,
    /// Creates the empty file named by the input in folder `object_id`.
    CreateFile = 3,
    /// Creates the empty folder named by the input in folder `object_id`.
    CreateFolder = 4,
    /// Reads `input_len` bytes (at most [`V2_MAX_DATA_BYTES`]) of file `object_id` from
    /// offset `arg`; nothing is copied in.
    ReadAt = 5,
    /// Writes the input (at most [`V2_MAX_DATA_BYTES`]) to file `object_id` at offset `arg`.
    WriteAt = 6,
    /// Cuts or zero-extends file `object_id` to `arg` bytes.
    Truncate = 7,
    /// Renames or moves the child named first in the input, in folder `object_id`, to the
    /// second name in folder `arg` (epoch `destination_epoch`). A replacing rename
    /// ([`encode_v2_replacing_rename`]) moves it over the file there, if that has the revision
    /// at the input's end.
    Rename = 8,
    /// Removes the child named by the input from folder `object_id`.
    Remove = 9,
    /// Flushes pending work (`docs/SLATEFS-CORE.md` section 7: a no-op when none is pending).
    Commit = 10,
    /// A capability on folder `object_id`, with the rights bits in `arg` (0: all the parent
    /// capability has), as v1's `OBJECT_OP_OPEN_FOLDER`.
    OpenFolder = 11,
    /// Creates an unnamed temporary file for folder `object_id` (a streaming save).
    CreateTemporary = 12,
    /// Links temporary file `object_id` (epoch `epoch`) into folder `arg` under the input's
    /// name: a free one, or with an `expected_revision` that of the file with this revision,
    /// which it replaces.
    Link = 13,
}

impl V2Op {
    pub const ALL: [Self; 13] = [
        Self::Lookup,
        Self::List,
        Self::CreateFile,
        Self::CreateFolder,
        Self::ReadAt,
        Self::WriteAt,
        Self::Truncate,
        Self::Rename,
        Self::Remove,
        Self::Commit,
        Self::OpenFolder,
        Self::CreateTemporary,
        Self::Link,
    ];

    pub const fn from_u16(raw: u16) -> Option<Self> {
        match raw {
            1 => Some(Self::Lookup),
            2 => Some(Self::List),
            3 => Some(Self::CreateFile),
            4 => Some(Self::CreateFolder),
            5 => Some(Self::ReadAt),
            6 => Some(Self::WriteAt),
            7 => Some(Self::Truncate),
            8 => Some(Self::Rename),
            9 => Some(Self::Remove),
            10 => Some(Self::Commit),
            11 => Some(Self::OpenFolder),
            12 => Some(Self::CreateTemporary),
            13 => Some(Self::Link),
            _ => None,
        }
    }

    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    /// Whether the input is one name.
    pub const fn takes_name(self) -> bool {
        matches!(
            self,
            Self::Lookup | Self::CreateFile | Self::CreateFolder | Self::Remove | Self::Link
        )
    }

    /// Whether the request may carry an expected revision: the mutations it guards (a
    /// changed object fails with [`V2Status::Conflict`]) and a list (whose changed folder fails
    /// with [`V2Status::StaleCursor`]). Every other request carries [`V2_NO_REVISION_CHECK`].
    pub const fn takes_revision(self) -> bool {
        matches!(
            self,
            Self::List
                | Self::CreateFile
                | Self::CreateFolder
                | Self::WriteAt
                | Self::Truncate
                | Self::Rename
                | Self::Remove
                | Self::Link
        )
    }
}

/// A v2 completion status.
#[repr(u16)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum V2Status {
    Ok = 0,
    /// Absent, or outside the capability's reach: the two are indistinguishable.
    NotFound = 1,
    /// The object's epoch is not the one named.
    Stale = 2,
    /// The object changed since the expected revision.
    Conflict = 3,
    /// An invalid name or request.
    Invalid = 4,
    NoSpace = 5,
    /// Too large, or no list record fits the slice's capacity.
    TooLarge = 6,
    Corrupt = 7,
    /// The service does not serve this request (every v2 request on a v4 disk).
    Unsupported = 8,
    /// The request's outcome is not known (an I/O error after writes started).
    UnknownOutcome = 9,
    NotEmpty = 10,
    /// The listed folder changed since the expected revision.
    StaleCursor = 11,
    /// The mutation's sequence was already used by a different request, or is older than the
    /// session's latest (#550; adopted by the owner, 2026-12-08): this request did not run.
    /// The completion carries a non-zero generation, at or after the one that recorded the
    /// sequence's request, and, when the slice has room, 8 bytes of output: the session's latest
    /// recorded sequence, u64 little-endian, so the client can resynchronise. An `Invalid`
    /// answer to a mutation whose sequence leaves a gap carries the same 8 bytes (generation 0).
    SequenceUsed = 12,
    /// The storage service has room for no more sessions, so it refused this one's request (#550;
    /// adopted by the owner, 2027-01-01). Nothing ran and nothing was recorded for this sending,
    /// and the generation is 0. The disk is not what is full: that, and a session's own limit on
    /// temporary files, is [`V2Status::NoSpace`]. The same request may be sent again later; it can
    /// be served once another session has ended. As with every refusal with generation 0, it does
    /// not say what became of an earlier sending.
    TooManySessions = 13,
}

impl V2Status {
    pub const ALL: [Self; 14] = [
        Self::Ok,
        Self::NotFound,
        Self::Stale,
        Self::Conflict,
        Self::Invalid,
        Self::NoSpace,
        Self::TooLarge,
        Self::Corrupt,
        Self::Unsupported,
        Self::UnknownOutcome,
        Self::NotEmpty,
        Self::StaleCursor,
        Self::SequenceUsed,
        Self::TooManySessions,
    ];

    pub const fn from_u16(raw: u16) -> Option<Self> {
        match raw {
            0 => Some(Self::Ok),
            1 => Some(Self::NotFound),
            2 => Some(Self::Stale),
            3 => Some(Self::Conflict),
            4 => Some(Self::Invalid),
            5 => Some(Self::NoSpace),
            6 => Some(Self::TooLarge),
            7 => Some(Self::Corrupt),
            8 => Some(Self::Unsupported),
            9 => Some(Self::UnknownOutcome),
            10 => Some(Self::NotEmpty),
            11 => Some(Self::StaleCursor),
            12 => Some(Self::SequenceUsed),
            13 => Some(Self::TooManySessions),
            _ => None,
        }
    }

    pub const fn as_u16(self) -> u16 {
        self as u16
    }
}

/// A v2 request header, little-endian: version u16@0 (2), opcode u16@2, flags u32@4 (zero),
/// sequence@8, object id@16, epoch@24, expected revision@32, `arg`@40 (offset, new length,
/// destination folder, list limit or rights, by op), input length@48, buffer offset@56,
/// destination epoch@64 (a rename's, else 0), reserved zero@72.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct V2Header {
    pub op: V2Op,
    /// The client's request sequence, echoed in the completion.
    pub sequence: u64,
    /// The object, or the folder of a child op.
    pub object_id: u64,
    pub epoch: u64,
    /// [`V2_NO_REVISION_CHECK`], or the revision the object (a child op's folder; for a link, the
    /// file it replaces) must have.
    pub expected_revision: u64,
    pub arg: u64,
    /// Input bytes at the slice's start; a read's requested bytes.
    pub input_len: u64,
    /// Where the slice starts in the shared buffer.
    pub buffer_offset: u64,
    pub destination_epoch: u64,
}

/// Why a header was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum V2HeaderError {
    WrongLength,
    WrongVersion,
    UnknownOp,
    FlagsNonZero,
    ReservedNonZero,
    /// An input length the op does not take.
    BadInputLength,
    /// An `arg` the op does not take.
    BadArgument,
    /// An expected revision on an op that takes none.
    BadRevision,
    /// A destination epoch on an op other than a rename.
    BadDestinationEpoch,
}

impl V2Header {
    /// A header for `op` with no revision check and every other field zero.
    pub const fn new(op: V2Op) -> Self {
        Self {
            op,
            sequence: 0,
            object_id: 0,
            epoch: 0,
            expected_revision: V2_NO_REVISION_CHECK,
            arg: 0,
            input_len: 0,
            buffer_offset: 0,
            destination_epoch: 0,
        }
    }

    pub fn encode(&self) -> [u8; V2_HEADER_BYTES] {
        let mut out = [0u8; V2_HEADER_BYTES];
        out[0..2].copy_from_slice(&V2_VERSION.to_le_bytes());
        out[2..4].copy_from_slice(&self.op.as_u16().to_le_bytes());
        let words = [
            self.sequence,
            self.object_id,
            self.epoch,
            self.expected_revision,
            self.arg,
            self.input_len,
            self.buffer_offset,
            self.destination_epoch,
        ];
        for (chunk, word) in out[8..72].chunks_exact_mut(8).zip(words) {
            chunk.copy_from_slice(&word.to_le_bytes());
        }
        out
    }

    /// Decodes and checks a header: version 2, a known opcode, flags and reserved zero, and the
    /// fields its op takes ([`Self::validate`]).
    pub fn decode(bytes: &[u8]) -> Result<Self, V2HeaderError> {
        if bytes.len() != V2_HEADER_BYTES {
            return Err(V2HeaderError::WrongLength);
        }
        let half = |at: usize| u16::from_le_bytes([bytes[at], bytes[at + 1]]);
        let word = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
        if half(0) != V2_VERSION {
            return Err(V2HeaderError::WrongVersion);
        }
        let op = V2Op::from_u16(half(2)).ok_or(V2HeaderError::UnknownOp)?;
        if bytes[4..8] != [0; 4] {
            return Err(V2HeaderError::FlagsNonZero);
        }
        if word(72) != 0 {
            return Err(V2HeaderError::ReservedNonZero);
        }
        let header = Self {
            op,
            sequence: word(8),
            object_id: word(16),
            epoch: word(24),
            expected_revision: word(32),
            arg: word(40),
            input_len: word(48),
            buffer_offset: word(56),
            destination_epoch: word(64),
        };
        header.validate()?;
        Ok(header)
    }

    /// Checks the fields the op takes: names 1 to [`V2_NAME_MAX`] bytes, a list limit of 1 to
    /// [`V2_LIST_MAX_RESULTS`] and a cursor of at most one name, data of at most
    /// [`V2_MAX_DATA_BYTES`] whose end fits a `u64` offset, a rename payload of two names with or
    /// without a revision (which of the two it is, and its exact length, is the decoder's to say),
    /// an open's rights in 32 bits, zero where the op takes nothing, and a revision or destination
    /// epoch only where the op takes one. The bytes of a name are the service's to check.
    pub fn validate(&self) -> Result<(), V2HeaderError> {
        let len = self.input_len;
        let name = (1..=V2_NAME_MAX as u64).contains(&len);
        let (len_ok, arg_ok) = match self.op {
            V2Op::Lookup | V2Op::CreateFile | V2Op::CreateFolder | V2Op::Remove => {
                (name, self.arg == 0)
            }
            V2Op::List => (
                len <= V2_NAME_MAX as u64,
                (1..=V2_LIST_MAX_RESULTS).contains(&self.arg),
            ),
            V2Op::ReadAt | V2Op::WriteAt => (
                len <= V2_MAX_DATA_BYTES as u64,
                self.arg.checked_add(len).is_some(),
            ),
            V2Op::Truncate => (len == 0, true),
            V2Op::Rename => (
                (6..=V2_REPLACING_RENAME_MAX_BYTES as u64).contains(&len),
                true,
            ),
            V2Op::Commit | V2Op::CreateTemporary => (len == 0, self.arg == 0),
            V2Op::OpenFolder => (len == 0, self.arg <= u64::from(u32::MAX)),
            V2Op::Link => (name, true),
        };
        if !len_ok {
            return Err(V2HeaderError::BadInputLength);
        }
        if !arg_ok {
            return Err(V2HeaderError::BadArgument);
        }
        if !self.op.takes_revision() && self.expected_revision != V2_NO_REVISION_CHECK {
            return Err(V2HeaderError::BadRevision);
        }
        if self.op != V2Op::Rename && self.destination_epoch != 0 {
            return Err(V2HeaderError::BadDestinationEpoch);
        }
        Ok(())
    }

    /// Bytes copied from the slice into the service's staging area: the input, and nothing for
    /// a read, whose `input_len` is the bytes it asks for.
    pub const fn copy_in_len(&self) -> u64 {
        match self.op {
            V2Op::ReadAt => 0,
            _ => self.input_len,
        }
    }
}

/// Why a slice was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum V2SliceError {
    /// Smaller than a completion (a zero-length slice included).
    TooSmall,
    /// Larger than [`V2_MAX_SLICE_BYTES`].
    TooLarge,
    /// The input does not fit the capacity.
    InputPastCapacity,
    /// `buffer_offset + capacity` overflows or passes the buffer's `buffer_len` bytes.
    PastBuffer,
}

/// Checks the slice `[header.buffer_offset, header.buffer_offset + capacity)` of a buffer of
/// `buffer_len` bytes for a request: room for a completion, no more than
/// [`V2_MAX_SLICE_BYTES`], the input within the capacity, and the end inside the buffer with no
/// overflow. The kernel checks it at submit (with `u64::MAX` for the length it then checks
/// against the buffer itself when it pins it).
pub const fn check_slice(
    header: &V2Header,
    capacity: u64,
    buffer_len: u64,
) -> Result<(), V2SliceError> {
    if capacity < V2_COMPLETION_BYTES as u64 {
        return Err(V2SliceError::TooSmall);
    }
    if capacity > V2_MAX_SLICE_BYTES as u64 {
        return Err(V2SliceError::TooLarge);
    }
    if header.copy_in_len() > capacity {
        return Err(V2SliceError::InputPastCapacity);
    }
    match header.buffer_offset.checked_add(capacity) {
        Some(end) if end <= buffer_len => Ok(()),
        _ => Err(V2SliceError::PastBuffer),
    }
}

/// A v2 completion, little-endian: version u16@0 (2), status u16@2, reserved u32@4 (zero),
/// request sequence@8, committed or read generation@16, returned byte count@24; the returned
/// bytes follow it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct V2Completion {
    pub status: V2Status,
    pub sequence: u64,
    pub generation: u64,
    pub returned: u64,
}

/// Why a completion was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum V2CompletionError {
    WrongLength,
    WrongVersion,
    UnknownStatus,
    ReservedNonZero,
    /// Not the request's sequence.
    WrongSequence,
    /// The returned count is not the bytes after the completion, or they pass the capacity.
    WrongCount,
}

impl V2Completion {
    pub fn encode(&self) -> [u8; V2_COMPLETION_BYTES] {
        let mut out = [0u8; V2_COMPLETION_BYTES];
        out[0..2].copy_from_slice(&V2_VERSION.to_le_bytes());
        out[2..4].copy_from_slice(&self.status.as_u16().to_le_bytes());
        out[8..16].copy_from_slice(&self.sequence.to_le_bytes());
        out[16..24].copy_from_slice(&self.generation.to_le_bytes());
        out[24..32].copy_from_slice(&self.returned.to_le_bytes());
        out
    }

    /// Decodes the completion at the start of `bytes`.
    pub fn decode(bytes: &[u8]) -> Result<Self, V2CompletionError> {
        let bytes = bytes
            .get(..V2_COMPLETION_BYTES)
            .ok_or(V2CompletionError::WrongLength)?;
        let half = |at: usize| u16::from_le_bytes([bytes[at], bytes[at + 1]]);
        let word = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
        if half(0) != V2_VERSION {
            return Err(V2CompletionError::WrongVersion);
        }
        let status = V2Status::from_u16(half(2)).ok_or(V2CompletionError::UnknownStatus)?;
        if bytes[4..8] != [0; 4] {
            return Err(V2CompletionError::ReservedNonZero);
        }
        Ok(Self {
            status,
            sequence: word(8),
            generation: word(16),
            returned: word(24),
        })
    }

    /// Checks the completion answers request `sequence` and that the `total` bytes written
    /// (the completion and its output) are exactly it and its count, within `capacity`.
    pub const fn check(
        &self,
        sequence: u64,
        total: u64,
        capacity: u64,
    ) -> Result<(), V2CompletionError> {
        if self.sequence != sequence {
            return Err(V2CompletionError::WrongSequence);
        }
        match self.returned.checked_add(V2_COMPLETION_BYTES as u64) {
            Some(expected) if expected == total && total <= capacity => Ok(()),
            _ => Err(V2CompletionError::WrongCount),
        }
    }
}

/// What the kernel attests about a v2 request, written after the header in the frame's
/// payload, little-endian: holder@0 (the client's pid), session@8 (its live instance
/// generation, 0 for none), capability@16 (the resource id of the capability the request came
/// through), rights@24 (that capability's rights bits), capacity@32 (the slice's), reserved
/// zero@40.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct V2Attestation {
    pub holder: u64,
    pub session: u64,
    pub capability: u64,
    pub rights: u64,
    pub capacity: u64,
}

impl V2Attestation {
    pub fn encode(&self) -> [u8; V2_ATTESTATION_BYTES] {
        let mut out = [0u8; V2_ATTESTATION_BYTES];
        let words = [
            self.holder,
            self.session,
            self.capability,
            self.rights,
            self.capacity,
        ];
        for (chunk, word) in out.chunks_exact_mut(8).zip(words) {
            chunk.copy_from_slice(&word.to_le_bytes());
        }
        out
    }

    /// `None` for a wrong length or a reserved word that is not zero.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != V2_ATTESTATION_BYTES {
            return None;
        }
        let word =
            |index: usize| u64::from_le_bytes(bytes[index * 8..index * 8 + 8].try_into().unwrap());
        (word(5) == 0).then(|| Self {
            holder: word(0),
            session: word(1),
            capability: word(2),
            rights: word(3),
            capacity: word(4),
        })
    }
}

/// Why a name or a payload of names was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum V2NameError {
    /// Empty, `.`, `..`, not UTF-8, holding `/` or NUL, or a payload that does not decode.
    Invalid,
    /// Longer than [`V2_NAME_MAX`].
    TooLong,
}

/// A name a v2 request can carry: 1 to [`V2_NAME_MAX`] bytes of UTF-8, not `.` or `..`, with
/// no `/` or NUL. Whether it is NFC is the name rules' (#535) to say.
pub fn validate_v2_name(name: &[u8]) -> Result<(), V2NameError> {
    if name.len() > V2_NAME_MAX {
        return Err(V2NameError::TooLong);
    }
    if name.is_empty()
        || name == b"."
        || name == b".."
        || name.iter().any(|byte| *byte == b'/' || *byte == 0)
        || core::str::from_utf8(name).is_err()
    {
        return Err(V2NameError::Invalid);
    }
    Ok(())
}

/// A list cursor: empty (from the start) or the exclusive last name of the previous page.
pub fn validate_v2_cursor(cursor: &[u8]) -> Result<(), V2NameError> {
    if cursor.is_empty() {
        Ok(())
    } else {
        validate_v2_name(cursor)
    }
}

/// Writes a rename payload into `out`: `from`'s length (u16), `to`'s length (u16), `from`,
/// `to`. Returns the bytes written; `Invalid` when `out` is too small.
pub fn encode_v2_rename(from: &[u8], to: &[u8], out: &mut [u8]) -> Result<usize, V2NameError> {
    validate_v2_name(from)?;
    validate_v2_name(to)?;
    let len = 4 + from.len() + to.len();
    let out = out.get_mut(..len).ok_or(V2NameError::Invalid)?;
    out[0..2].copy_from_slice(&(from.len() as u16).to_le_bytes());
    out[2..4].copy_from_slice(&(to.len() as u16).to_le_bytes());
    out[4..4 + from.len()].copy_from_slice(from);
    out[4 + from.len()..].copy_from_slice(to);
    Ok(len)
}

/// Writes a replacing rename's payload into `out` (#551): a plain one, then `replaced_revision`
/// (u64), the revision the file at `to` must have. Returns the bytes written; `Invalid` when `out`
/// is too small or the revision is [`V2_NO_REVISION_CHECK`], which no file has.
pub fn encode_v2_replacing_rename(
    from: &[u8],
    to: &[u8],
    replaced_revision: u64,
    out: &mut [u8],
) -> Result<usize, V2NameError> {
    if replaced_revision == V2_NO_REVISION_CHECK {
        return Err(V2NameError::Invalid);
    }
    let names = encode_v2_rename(from, to, out)?;
    let len = names + V2_RENAME_REVISION_BYTES;
    out.get_mut(names..len)
        .ok_or(V2NameError::Invalid)?
        .copy_from_slice(&replaced_revision.to_le_bytes());
    Ok(len)
}

/// The two names of a rename's input and, of a replacing one, the revision the replaced file must
/// have.
pub type V2RenameInput<'a> = (&'a [u8], &'a [u8], Option<u64>);

/// Decodes either form of a rename's input. The lengths at its start say where the names end:
/// nothing follows them, or exactly the 8 bytes of a revision other than
/// [`V2_NO_REVISION_CHECK`]. Any other length is refused.
pub fn decode_v2_rename_input(input: &[u8]) -> Result<V2RenameInput<'_>, V2NameError> {
    if let Some((names, revision)) = input.split_last_chunk::<V2_RENAME_REVISION_BYTES>() {
        let revision = u64::from_le_bytes(*revision);
        if revision != V2_NO_REVISION_CHECK {
            if let Ok((from, to)) = decode_v2_rename(names) {
                return Ok((from, to, Some(revision)));
            }
        }
    }
    decode_v2_rename(input).map(|(from, to)| (from, to, None))
}

/// The two names of a plain rename payload, which must be exactly its two lengths and two valid
/// names.
pub fn decode_v2_rename(payload: &[u8]) -> Result<(&[u8], &[u8]), V2NameError> {
    if payload.len() < 4 {
        return Err(V2NameError::Invalid);
    }
    let from_len = usize::from(u16::from_le_bytes([payload[0], payload[1]]));
    let to_len = usize::from(u16::from_le_bytes([payload[2], payload[3]]));
    if 4 + from_len + to_len != payload.len() {
        return Err(V2NameError::Invalid);
    }
    let (from, to) = payload[4..].split_at(from_len);
    validate_v2_name(from)?;
    validate_v2_name(to)?;
    Ok((from, to))
}

/// One returned record (a list's children, a lookup's or a create's object), little-endian:
/// dataset@0, id@8, epoch@16, size@24, revision@32, kind u8@40, name length u16@41, name@43.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct V2Record<'a> {
    pub dataset: u64,
    pub id: u64,
    pub epoch: u64,
    pub size: u64,
    pub revision: u64,
    pub kind: FolderEntryKind,
    pub name: &'a [u8],
}

impl V2Record<'_> {
    pub const fn encoded_len(&self) -> usize {
        V2_RECORD_FIXED_BYTES + self.name.len()
    }

    /// Writes the record at the start of `out`; `None` when it does not fit (so a service
    /// returns only records that fit the capacity) or its name is longer than
    /// [`V2_NAME_MAX`].
    pub fn encode_into(&self, out: &mut [u8]) -> Option<usize> {
        if self.name.len() > V2_NAME_MAX {
            return None;
        }
        let len = self.encoded_len();
        let out = out.get_mut(..len)?;
        let words = [self.dataset, self.id, self.epoch, self.size, self.revision];
        for (chunk, word) in out[..40].chunks_exact_mut(8).zip(words) {
            chunk.copy_from_slice(&word.to_le_bytes());
        }
        out[40] = self.kind as u8;
        out[41..43].copy_from_slice(&(self.name.len() as u16).to_le_bytes());
        out[43..].copy_from_slice(self.name);
        Some(len)
    }
}

impl<'a> V2Record<'a> {
    /// Decodes the record at the start of `bytes`; returns it and its length. `None` for a
    /// short record, an unknown kind or a name no request could carry.
    pub fn decode(bytes: &'a [u8]) -> Option<(Self, usize)> {
        let fixed = bytes.get(..V2_RECORD_FIXED_BYTES)?;
        let word = |at: usize| u64::from_le_bytes(fixed[at..at + 8].try_into().unwrap());
        let kind = match fixed[40] {
            0 => FolderEntryKind::File,
            1 => FolderEntryKind::Folder,
            _ => return None,
        };
        let name_len = usize::from(u16::from_le_bytes([fixed[41], fixed[42]]));
        let name = bytes.get(V2_RECORD_FIXED_BYTES..V2_RECORD_FIXED_BYTES + name_len)?;
        validate_v2_name(name).ok()?;
        Some((
            Self {
                dataset: word(0),
                id: word(8),
                epoch: word(16),
                size: word(24),
                revision: word(32),
                kind,
                name,
            },
            V2_RECORD_FIXED_BYTES + name_len,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::object::{ObjectSubmitAt, ObjectSubmitAtError, OBJECT_SUBMIT_AT_BYTES};

    /// A valid header for each op, with every field it takes set.
    fn sample(op: V2Op) -> V2Header {
        let mut header = V2Header::new(op);
        header.sequence = 0x0102_0304;
        header.object_id = (1 << 63) + 7;
        header.epoch = 3;
        header.buffer_offset = 4096;
        if op.takes_revision() {
            header.expected_revision = 11;
        }
        match op {
            V2Op::Lookup | V2Op::CreateFile | V2Op::CreateFolder | V2Op::Remove => {
                header.input_len = 8;
            }
            V2Op::List => {
                header.arg = 64;
                header.input_len = 5;
            }
            V2Op::ReadAt | V2Op::WriteAt => {
                header.arg = 1 << 20;
                header.input_len = V2_MAX_DATA_BYTES as u64;
            }
            V2Op::Truncate => header.arg = 1 << 40,
            V2Op::Rename => {
                header.arg = (1 << 63) + 9;
                header.destination_epoch = 4;
                header.input_len = 10;
            }
            V2Op::OpenFolder => header.arg = 0b11,
            V2Op::Link => {
                header.arg = (1 << 63) + 9;
                header.input_len = 255;
            }
            V2Op::Commit | V2Op::CreateTemporary => {}
        }
        header
    }

    /// An invalid variant of each op's sample: a field the op does not take.
    fn invalid(op: V2Op) -> (V2Header, V2HeaderError) {
        let mut header = sample(op);
        let error = match op {
            V2Op::Lookup | V2Op::CreateFile | V2Op::CreateFolder | V2Op::Remove | V2Op::Link => {
                header.input_len = 256;
                V2HeaderError::BadInputLength
            }
            V2Op::List => {
                header.arg = 65;
                V2HeaderError::BadArgument
            }
            V2Op::ReadAt | V2Op::WriteAt => {
                header.input_len = V2_MAX_DATA_BYTES as u64 + 1;
                V2HeaderError::BadInputLength
            }
            V2Op::Truncate | V2Op::Commit | V2Op::OpenFolder | V2Op::CreateTemporary => {
                header.input_len = 1;
                V2HeaderError::BadInputLength
            }
            V2Op::Rename => {
                header.input_len = 5;
                V2HeaderError::BadInputLength
            }
        };
        (header, error)
    }

    #[test]
    fn opcodes_and_statuses_have_their_numbers() {
        for (index, op) in V2Op::ALL.iter().enumerate() {
            assert_eq!(op.as_u16(), index as u16 + 1);
            assert_eq!(V2Op::from_u16(op.as_u16()), Some(*op));
        }
        assert_eq!(V2Op::from_u16(0), None);
        assert_eq!(V2Op::from_u16(14), None);
        for (index, status) in V2Status::ALL.iter().enumerate() {
            assert_eq!(status.as_u16(), index as u16);
            assert_eq!(V2Status::from_u16(status.as_u16()), Some(*status));
        }
        assert_eq!(V2Status::from_u16(14), None);
        assert_eq!(V2Status::Unsupported.as_u16(), 8);
        assert_eq!(V2Status::StaleCursor.as_u16(), 11);
        assert_eq!(V2Status::SequenceUsed.as_u16(), 12);
    }

    #[test]
    fn the_header_has_its_golden_bytes() {
        let header = V2Header {
            op: V2Op::Rename,
            sequence: 0x1112_1314_1516_1718,
            object_id: 0x8000_0000_0000_0021,
            epoch: 0x22,
            expected_revision: 0x23,
            arg: 0x8000_0000_0000_0024,
            input_len: 0x0A,
            buffer_offset: 0x1000,
            destination_epoch: 0x26,
        };
        #[rustfmt::skip]
        let golden: [u8; V2_HEADER_BYTES] = [
            0x02, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x18, 0x17, 0x16, 0x15, 0x14, 0x13, 0x12, 0x11,
            0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80,
            0x22, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x23, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x24, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80,
            0x0A, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x26, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(header.encode(), golden);
        assert_eq!(V2Header::decode(&golden), Ok(header));
    }

    #[test]
    fn the_completion_has_its_golden_bytes() {
        let completion = V2Completion {
            status: V2Status::Unsupported,
            sequence: 0x1112_1314_1516_1718,
            generation: 0x0102_0304,
            returned: 0x2B,
        };
        #[rustfmt::skip]
        let golden: [u8; V2_COMPLETION_BYTES] = [
            0x02, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x18, 0x17, 0x16, 0x15, 0x14, 0x13, 0x12, 0x11,
            0x04, 0x03, 0x02, 0x01, 0x00, 0x00, 0x00, 0x00,
            0x2B, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(completion.encode(), golden);
        assert_eq!(V2Completion::decode(&golden), Ok(completion));
    }

    #[test]
    fn every_opcode_round_trips_and_refuses_what_it_does_not_take() {
        for op in V2Op::ALL {
            let header = sample(op);
            assert_eq!(V2Header::decode(&header.encode()), Ok(header), "{op:?}");
            let (bad, error) = invalid(op);
            assert_eq!(V2Header::decode(&bad.encode()), Err(error), "{op:?}");
            // A revision where the op takes none, a destination epoch off a rename.
            let mut revision = sample(op);
            revision.expected_revision = 0;
            let expected = if op.takes_revision() {
                Ok(revision)
            } else {
                Err(V2HeaderError::BadRevision)
            };
            assert_eq!(V2Header::decode(&revision.encode()), expected, "{op:?}");
            let mut destination = sample(op);
            destination.destination_epoch = 9;
            let expected = if op == V2Op::Rename {
                Ok(destination)
            } else {
                Err(V2HeaderError::BadDestinationEpoch)
            };
            assert_eq!(V2Header::decode(&destination.encode()), expected, "{op:?}");
        }
        // The bounds of the name and list fields.
        let mut lookup = sample(V2Op::Lookup);
        for (len, ok) in [(0, false), (1, true), (255, true), (256, false)] {
            lookup.input_len = len;
            assert_eq!(lookup.validate().is_ok(), ok, "{len}");
        }
        let mut list = sample(V2Op::List);
        for (limit, cursor, ok) in [
            (0, 0, false),
            (1, 0, true),
            (64, 255, true),
            (1, 256, false),
        ] {
            list.arg = limit;
            list.input_len = cursor;
            assert_eq!(list.validate().is_ok(), ok, "{limit} {cursor}");
        }
        // A range whose end passes a u64 offset.
        let mut write = sample(V2Op::WriteAt);
        write.arg = u64::MAX - 1;
        write.input_len = 2;
        assert_eq!(write.validate(), Err(V2HeaderError::BadArgument));
        for op in [V2Op::Lookup, V2Op::Commit, V2Op::CreateTemporary] {
            let mut header = sample(op);
            header.arg = 1;
            assert_eq!(header.validate(), Err(V2HeaderError::BadArgument), "{op:?}");
        }
        let mut open = sample(V2Op::OpenFolder);
        open.arg = 1 << 32;
        assert_eq!(open.validate(), Err(V2HeaderError::BadArgument));
    }

    #[test]
    fn a_header_is_refused_for_its_version_flags_reserved_and_length() {
        let bytes = sample(V2Op::Lookup).encode();
        let refused = |at: usize, value: u8, error| {
            let mut bad = bytes;
            bad[at] = value;
            assert_eq!(V2Header::decode(&bad), Err(error), "byte {at}");
        };
        refused(0, 1, V2HeaderError::WrongVersion);
        refused(1, 1, V2HeaderError::WrongVersion);
        refused(2, 0, V2HeaderError::UnknownOp);
        refused(2, 14, V2HeaderError::UnknownOp);
        refused(3, 1, V2HeaderError::UnknownOp);
        for at in 4..8 {
            refused(at, 1, V2HeaderError::FlagsNonZero);
        }
        for at in 72..80 {
            refused(at, 1, V2HeaderError::ReservedNonZero);
        }
        assert_eq!(
            V2Header::decode(&bytes[..79]),
            Err(V2HeaderError::WrongLength)
        );
        assert_eq!(
            V2Header::decode(&[0; V2_HEADER_BYTES + 1]),
            Err(V2HeaderError::WrongLength)
        );
    }

    #[test]
    fn a_read_copies_nothing_in_and_every_other_op_its_input() {
        for op in V2Op::ALL {
            let header = sample(op);
            let expected = if op == V2Op::ReadAt {
                0
            } else {
                header.input_len
            };
            assert_eq!(header.copy_in_len(), expected, "{op:?}");
        }
    }

    #[test]
    fn a_slice_needs_room_for_a_completion_and_its_input_inside_the_buffer() {
        let write = |len: u64, offset: u64| V2Header {
            input_len: len,
            buffer_offset: offset,
            ..sample(V2Op::WriteAt)
        };
        let max = V2_MAX_SLICE_BYTES as u64;
        assert_eq!(check_slice(&write(16, 0), 32, 32), Ok(()));
        assert_eq!(
            check_slice(&write(0, 0), 0, 4096),
            Err(V2SliceError::TooSmall)
        );
        assert_eq!(
            check_slice(&write(0, 0), 31, 4096),
            Err(V2SliceError::TooSmall)
        );
        assert_eq!(
            check_slice(&write(0, 0), max + 1, u64::MAX),
            Err(V2SliceError::TooLarge)
        );
        assert_eq!(check_slice(&write(0, 0), max, max), Ok(()));
        assert_eq!(
            check_slice(&write(33, 0), 32, 4096),
            Err(V2SliceError::InputPastCapacity)
        );
        assert_eq!(
            check_slice(&write(0, 4095), 32, 4096),
            Err(V2SliceError::PastBuffer)
        );
        assert_eq!(
            check_slice(&write(0, u64::MAX - 31), 32, u64::MAX),
            Err(V2SliceError::PastBuffer),
            "the end overflows"
        );
        assert_eq!(check_slice(&write(0, 4064), 32, 4096), Ok(()));
        // A read asks for more than the capacity holds, and copies nothing in.
        let read = V2Header {
            input_len: V2_MAX_DATA_BYTES as u64,
            ..sample(V2Op::ReadAt)
        };
        assert_eq!(check_slice(&read, 32, u64::MAX), Ok(()));
    }

    #[test]
    fn every_status_round_trips_and_a_completion_is_checked_against_its_request() {
        for status in V2Status::ALL {
            let completion = V2Completion {
                status,
                sequence: 5,
                generation: 6,
                returned: 7,
            };
            assert_eq!(V2Completion::decode(&completion.encode()), Ok(completion));
            assert_eq!(completion.check(5, 39, 39), Ok(()));
        }
        let completion = V2Completion {
            status: V2Status::Ok,
            sequence: 5,
            generation: 0,
            returned: 7,
        };
        assert_eq!(
            completion.check(6, 39, 64),
            Err(V2CompletionError::WrongSequence)
        );
        assert_eq!(
            completion.check(5, 40, 64),
            Err(V2CompletionError::WrongCount)
        );
        assert_eq!(
            completion.check(5, 39, 38),
            Err(V2CompletionError::WrongCount),
            "past the capacity"
        );
        let overflowing = V2Completion {
            returned: u64::MAX,
            ..completion
        };
        assert_eq!(
            overflowing.check(5, u64::MAX, u64::MAX),
            Err(V2CompletionError::WrongCount)
        );
        let bytes = completion.encode();
        let refused = |at: usize, value: u8, error| {
            let mut bad = bytes;
            bad[at] = value;
            assert_eq!(V2Completion::decode(&bad), Err(error), "byte {at}");
        };
        refused(0, 1, V2CompletionError::WrongVersion);
        refused(2, 14, V2CompletionError::UnknownStatus);
        refused(3, 1, V2CompletionError::UnknownStatus);
        for at in 4..8 {
            refused(at, 1, V2CompletionError::ReservedNonZero);
        }
        assert_eq!(
            V2Completion::decode(&bytes[..31]),
            Err(V2CompletionError::WrongLength)
        );
    }

    #[test]
    fn names_renames_and_cursors_are_checked() {
        assert_eq!(validate_v2_name(&[b'n'; V2_NAME_MAX]), Ok(()));
        assert_eq!(
            validate_v2_name(&[b'n'; V2_NAME_MAX + 1]),
            Err(V2NameError::TooLong)
        );
        for bad in [&b""[..], b".", b"..", b"a/b", b"a\0", &[0xFF]] {
            assert_eq!(validate_v2_name(bad), Err(V2NameError::Invalid), "{bad:?}");
        }
        assert_eq!(validate_v2_cursor(b""), Ok(()));
        assert_eq!(validate_v2_cursor(b"last"), Ok(()));
        assert_eq!(validate_v2_cursor(b".."), Err(V2NameError::Invalid));

        let mut out = [0u8; V2_RENAME_MAX_BYTES];
        let len = encode_v2_rename(b"a.txt", b"b.txt", &mut out).unwrap();
        assert_eq!(&out[..len], b"\x05\x00\x05\x00a.txtb.txt");
        assert_eq!(
            decode_v2_rename(&out[..len]),
            Ok((&b"a.txt"[..], &b"b.txt"[..]))
        );
        let long = [b'x'; V2_NAME_MAX];
        let len = encode_v2_rename(&long, &long, &mut out).unwrap();
        assert_eq!(len, V2_RENAME_MAX_BYTES);
        assert!(decode_v2_rename(&out[..len]).is_ok());
        assert_eq!(
            encode_v2_rename(b"a", b"b", &mut out[..5]),
            Err(V2NameError::Invalid)
        );
        for bad in [
            &b"\x01\x00"[..],
            b"\x01\x00\x01\x00a",
            b"\x01\x00\x01\x00abc",
            b"\x00\x00\x01\x00b",
            b"\x01\x00\x01\x00a/",
        ] {
            assert!(decode_v2_rename(bad).is_err(), "{bad:?}");
        }
    }

    /// #551: a replacing rename's payload is a plain one and 8 bytes, and nothing between, after
    /// or instead of them is taken for either form.
    #[test]
    fn a_replacing_rename_is_a_plain_one_and_exactly_eight_bytes() {
        let mut out = [0u8; V2_REPLACING_RENAME_MAX_BYTES + 1];
        let len = encode_v2_replacing_rename(b"a.txt", b"b.txt", 0x0102, &mut out).unwrap();
        assert_eq!(
            &out[..len],
            b"\x05\x00\x05\x00a.txtb.txt\x02\x01\0\0\0\0\0\0"
        );
        let names = (&b"a.txt"[..], &b"b.txt"[..]);
        for cut in 0..=len + 1 {
            let wanted = match len.checked_sub(cut) {
                Some(0) => Ok((names.0, names.1, Some(0x0102))),
                Some(V2_RENAME_REVISION_BYTES) => Ok((names.0, names.1, None)),
                _ => Err(V2NameError::Invalid),
            };
            assert_eq!(decode_v2_rename_input(&out[..cut]), wanted, "{cut} bytes");
        }
        assert!(decode_v2_rename(&out[..len]).is_err());
        for room in 0..len {
            assert_eq!(
                encode_v2_replacing_rename(b"a.txt", b"b.txt", 1, &mut [0; 64][..room]),
                Err(V2NameError::Invalid)
            );
        }
        // No revision to check is the plain form's to say, and only its.
        assert_eq!(
            encode_v2_replacing_rename(b"a", b"b", V2_NO_REVISION_CHECK, &mut out),
            Err(V2NameError::Invalid)
        );
        assert!(decode_v2_rename_input(b"\x01\0\x01\0ab\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF").is_err());
        assert!(decode_v2_rename_input(b"\x01\0\x01\0a/\x01\0\0\0\0\0\0\0").is_err());

        // The longest of each, and the header's bound.
        let long = [b'x'; V2_NAME_MAX];
        let len = encode_v2_replacing_rename(&long, &long, 7, &mut out).unwrap();
        assert_eq!(len, V2_REPLACING_RENAME_MAX_BYTES);
        assert_eq!(
            decode_v2_rename_input(&out[..len]),
            Ok((&long[..], &long[..], Some(7)))
        );
        let mut rename = sample(V2Op::Rename);
        for (len, ok) in [(5, false), (6, true), (522, true), (523, false)] {
            rename.input_len = len;
            assert_eq!(rename.validate().is_ok(), ok, "{len}");
        }
    }

    #[test]
    fn records_round_trip_and_never_pass_their_room() {
        let record = V2Record {
            dataset: 1,
            id: (1 << 63) + 2,
            epoch: 3,
            size: 4,
            revision: 5,
            kind: FolderEntryKind::Folder,
            name: b"Documents",
        };
        let mut out = [0u8; 64];
        let len = record.encode_into(&mut out).unwrap();
        assert_eq!(len, V2_RECORD_FIXED_BYTES + 9);
        assert_eq!(out[40], 1);
        assert_eq!(&out[41..43], &[9, 0]);
        assert_eq!(V2Record::decode(&out[..len]), Some((record, len)));
        assert_eq!(record.encode_into(&mut out[..len - 1]), None);
        let mut bad = out;
        bad[40] = 2;
        assert_eq!(V2Record::decode(&bad[..len]), None);
        assert_eq!(V2Record::decode(&out[..len - 1]), None);
        let long = [b'n'; V2_NAME_MAX + 1];
        let too_long = V2Record {
            name: &long,
            ..record
        };
        assert_eq!(too_long.encode_into(&mut [0u8; 512]), None);
    }

    #[test]
    fn the_attestation_round_trips_and_refuses_a_reserved_word() {
        let attestation = V2Attestation {
            holder: 41,
            session: 3,
            capability: 0x4D_0000,
            rights: 0b1011,
            capacity: 4096,
        };
        let bytes = attestation.encode();
        assert_eq!(V2Attestation::decode(&bytes), Some(attestation));
        let mut bad = bytes;
        bad[47] = 1;
        assert_eq!(V2Attestation::decode(&bad), None);
        assert_eq!(V2Attestation::decode(&bytes[..40]), None);
    }

    /// Version confusion: no v2 header decodes as a v1 `SUBMIT_AT` descriptor, and no v1
    /// descriptor as a v2 header, even when one is cut or padded to the other's length.
    #[test]
    fn v1_and_v2_requests_never_decode_as_each_other() {
        for op in V2Op::ALL {
            let v2 = sample(op).encode();
            assert_eq!(
                ObjectSubmitAt::decode(&v2),
                Err(ObjectSubmitAtError::WrongLength)
            );
            assert!(
                ObjectSubmitAt::decode(&v2[..OBJECT_SUBMIT_AT_BYTES]).is_err(),
                "{op:?}"
            );
            // Read as a v1 descriptor, the version and opcode make an op no v1 path takes.
            let v1_op = u64::from_le_bytes(v2[..8].try_into().unwrap());
            assert!(v1_op > 0xFFFF, "{op:?}");
            assert!(!crate::object::is_folder_op(v1_op));
        }
        for v1_op in 0..=16u64 {
            let v1 = ObjectSubmitAt {
                op: v1_op,
                object_id: 7,
                len: 4,
                ..ObjectSubmitAt::default()
            }
            .encode();
            assert!(V2Header::decode(&v1).is_err());
            let mut padded = [0u8; V2_HEADER_BYTES];
            padded[..OBJECT_SUBMIT_AT_BYTES].copy_from_slice(&v1);
            assert!(V2Header::decode(&padded).is_err(), "v1 op {v1_op}");
        }
        assert_eq!(
            ObjectSubmitAt::decode(
                &ObjectSubmitAt {
                    op: OBJECT_OP_V2_REQUEST,
                    ..ObjectSubmitAt::default()
                }
                .encode()
            ),
            Err(ObjectSubmitAtError::UnsupportedOp)
        );
        assert!(!crate::object::is_folder_op(OBJECT_OP_V2_REQUEST));
    }

    #[test]
    fn the_submit_subop_is_no_other_object_subops_number() {
        use crate::object::{
            OBJECT_SUBOP_CLAIM_BOOTSTRAP_GRANT, OBJECT_SUBOP_POLL, OBJECT_SUBOP_RECORD_ACCESS,
            OBJECT_SUBOP_SERVICE_COMPLETE, OBJECT_SUBOP_SERVICE_NEXT, OBJECT_SUBOP_SUBMIT,
            OBJECT_SUBOP_SUBMIT_AT,
        };
        let others = [
            OBJECT_SUBOP_SUBMIT,
            OBJECT_SUBOP_POLL,
            OBJECT_SUBOP_SERVICE_NEXT,
            OBJECT_SUBOP_SERVICE_COMPLETE,
            OBJECT_SUBOP_CLAIM_BOOTSTRAP_GRANT,
            OBJECT_SUBOP_SUBMIT_AT,
            OBJECT_SUBOP_RECORD_ACCESS,
            crate::picker::OBJECT_SUBOP_PICK,
            crate::apps::OBJECT_SUBOP_RECORD_APP,
            crate::handover::OBJECT_SUBOP_HAND_OVER,
        ];
        assert!(!others.contains(&OBJECT_SUBOP_SUBMIT_V2));
        assert_eq!(OBJECT_SUBOP_SUBMIT_V2, 16);
        assert_eq!(OBJECT_OP_V2_REQUEST, 0x200);
        assert_eq!(OBJECT_REQUEST_V2, 2);
    }
}
