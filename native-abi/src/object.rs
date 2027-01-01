//! The persistent-object capability (syscall 8, `SYSCALL_NR_CAP_OBJECT`): the subops, ops,
//! statuses and the `SUBMIT_AT` descriptor a native client uses (M6.3, #304, #312). The
//! storage service's request frame stays in `clean-slate-service-fixtures`.

pub use clean_slate_capability::syscall_abi::SYSCALL_NR_CAP_OBJECT;

/// A submit (this, [`OBJECT_SUBOP_SUBMIT_AT`], and `storage_v2::OBJECT_SUBOP_SUBMIT_V2`) the
/// kernel's request queue has no slot for returns `EAGAIN` (`crate::status::STATUS_EAGAIN`):
/// the caller holds its one slot, or other clients hold every slot clients may (#649): two of
/// [`OBJECT_REQUEST_SLOTS`], the others kept for the kernel's package loader and (#665) the
/// audit service, which no other client's request may take. Nothing
/// was queued, nothing changed, and no shared buffer stays pinned, so the same submit may be
/// made again later. No completion is ever `EAGAIN`, so the status alone says "busy": the
/// store's own "no space" (its live-byte budget) is `ENOSPC` at the poll. Before #665 a queue
/// refusal was `ENOSPC` too; a client built then sees `EAGAIN` where it saw `ENOSPC` (the
/// runtime has always read `EAGAIN` as `Error::WouldBlock`).
pub const OBJECT_SUBOP_SUBMIT: u64 = 1;
/// `rsi` = request id, `rdx` = output capacity, `r10` = output pointer, `r8` = deadline
/// (absolute `WORK_SET` `NOW` nanoseconds, [`OBJECT_POLL_NO_DEADLINE`] = wait until
/// completion). A pending request whose deadline has passed returns `ETIMEDOUT` and stays
/// queued, so the caller may poll it again. A done request is consumed by the poll that finds
/// it, whatever that poll returns: one whose output is larger than the capacity returns
/// `EINVAL`, and the request is gone (#649), so poll with room for the largest output the op
/// can give.
pub const OBJECT_SUBOP_POLL: u64 = 2;
/// The storage service's next request. `rsi` = service role handle, `rdx` = request frame
/// output, `r10`/`r8` = the service's staging area and its length: a staged `WRITE_AT`'s
/// bytes are copied there (#312). `r9` = the mode and an optional deadline
/// ([`ServiceNextArgs`](crate::storage_session::ServiceNextArgs)); 0 takes requests only and
/// waits without a deadline. Returns 1 with a request in the frame, 2 with a session end in it
/// ([`OBJECT_SERVICE_NEXT_GOT_SESSION_END`](crate::storage_session::OBJECT_SERVICE_NEXT_GOT_SESSION_END)),
/// 0 for a stop notice, or 3 when the deadline passed
/// ([`OBJECT_SERVICE_NEXT_TIMED_OUT`](crate::storage_session::OBJECT_SERVICE_NEXT_TIMED_OUT)).
pub const OBJECT_SUBOP_SERVICE_NEXT: u64 = 3;
/// Completes a request. `rsi` = service role handle, `rdx` = request id, `r10` = status,
/// `r8`/`r9` = completion payload: at most [`OBJECT_MAX_PAYLOAD_BYTES`], or for a staged
/// `READ_AT` up to the request's length, copied into the client's buffer.
pub const OBJECT_SUBOP_SERVICE_COMPLETE: u64 = 4;
pub const OBJECT_SUBOP_CLAIM_BOOTSTRAP_GRANT: u64 = 5;
/// A native submit of an offset op or a commit (#312). `rsi` = object capability handle,
/// `rdx` = pointer to an [`ObjectSubmitAt`] descriptor, `r10` = its length
/// ([`OBJECT_SUBMIT_AT_BYTES`]). Returns the request id, polled like
/// [`OBJECT_SUBOP_SUBMIT`]'s. [`OBJECT_SUBOP_SUBMIT`] keeps the whole-object ops: it has no
/// register left for an offset.
pub const OBJECT_SUBOP_SUBMIT_AT: u64 = 6;
/// The storage service records a file access of the request it is serving (#409). `rsi` =
/// service role handle, `rdx` = request id (in service: taken by `SERVICE_NEXT`, not yet
/// completed), `r10` = the object accessed, `r8` = the [`FileAccess`] mode. The object is the
/// request's own, or an entry of the directory whose table the request writes (a create,
/// delete or rename the table write makes). The kernel writes the record into the audit log
/// with the app it attested when the request was submitted; the service names neither the
/// app nor the directory. #625: for a create, rename or removal through the Documents or apps
/// folder's own capability the kernel then writes the file's name, from the request itself,
/// in [`FILE_ACCESS_PHASE_NAME`] records.
pub const OBJECT_SUBOP_RECORD_ACCESS: u64 = 7;
/// The storage service reports repeat accesses its full ledger gave up before reporting them
/// (#623, `AccessLedger::lost`). Registers as [`OBJECT_SUBOP_RECORD_ACCESS`]: `rsi` = service
/// role handle, `rdx` = request id in service, `r10`/`r8` = an access of that request (the
/// kernel checks it fits the request exactly as for an access report; one report per request),
/// `r9` = the repeats lost since the last accepted report (nonzero; saturated at `u32::MAX`).
/// The kernel writes one
/// `PersistentObject` access record with phase [`FILE_ACCESS_PHASE_REPEATS_LOST`], charged to
/// the storage service, naming no app (0), no file (0) and no directory: the kernel cannot
/// attest whose repeats they were, and the service's word for it is not taken. Returns 0 only
/// when the record is in the audit ring; anything else leaves the count for the service to
/// report again.
pub const OBJECT_SUBOP_REPORT_REPEATS_LOST: u64 = 11;

/// The `phase` of the kernel's repeats-lost record (#623, [`OBJECT_SUBOP_REPORT_REPEATS_LOST`]):
/// no [`FileAccess`] mode and no app-audit phase (`crate::apps`), so a reader that does not
/// know it files nothing under any app.
pub const FILE_ACCESS_PHASE_REPEATS_LOST: u8 = 32;

/// #625: the `phase` of a record carrying bytes of a file's (or a removed or renamed folder's)
/// name, right after the file access record it names the entry of. It carries no reference to
/// that record (an access record has no free field): a reader pairs it by position, the next
/// sequence after the access record or the name record before it, from the same client and
/// app. When the storage service reports ([`OBJECT_SUBOP_RECORD_ACCESS`])
/// an access whose request gave or held the file's name ([`access_file_name`]: a create, a
/// rename, a removal, or the file a rename replaced) and the request came through a folder
/// directory whose files keep their names ([`names_files`]: the Documents folder's or the apps
/// folder's own capability), the kernel writes the access record, then one record per
/// [`FILE_NAME_CHUNK_BYTES`] bytes of the name ([`file_name_words`]), charged to the client as
/// the access record is, and nothing else between. The name comes from the request the
/// client submitted and the kernel held, not from the service. No [`FileAccess`] mode, no
/// app-audit phase (`crate::apps`) and not the repeats-lost phase, so a reader that does not
/// know it files nothing under any app.
pub const FILE_ACCESS_PHASE_NAME: u8 = 33;
/// Bytes of a name one name record carries (its `resource_id` and `detail`, little-endian,
/// zero past the name).
pub const FILE_NAME_CHUNK_BYTES: usize = 16;
/// Most name records one access takes: a name is cut to
/// [`crate::ledger::LEDGER_FILE_NAME_BYTES`] first.
pub const FILE_NAME_MAX_RECORDS: usize =
    crate::ledger::LEDGER_FILE_NAME_BYTES.div_ceil(FILE_NAME_CHUNK_BYTES);
/// A name record's `count`: bits 0..8 the chunk's offset in the name, bits 8..16 the length of
/// the name the records carry (1 to `LEDGER_FILE_NAME_BYTES`), bit 16 set when the request's
/// name was longer and is cut (at a character boundary,
/// [`crate::ledger::ledger_name_len`]); every other bit zero.
const FILE_NAME_LEN_SHIFT: u32 = 8;
const FILE_NAME_CUT_BIT: u32 = 1 << 16;

const _: () = assert!(FILE_NAME_MAX_RECORDS == 2);
const _: () = assert!(crate::ledger::LEDGER_FILE_NAME_BYTES < 1 << FILE_NAME_LEN_SHIFT);

/// #625: whether a file reached through folder directory `directory`'s capability keeps its
/// name in the audit log: only through the Documents folder's or the apps folder's own
/// capability (the folders that are an app's own, #573). Never through home's, so no name of a
/// file reached through home enters a record.
pub const fn names_files(directory: u64) -> bool {
    directory == crate::directory::DOCUMENTS_DIRECTORY_ID
        || directory == crate::apps::APPS_DIRECTORY_ID
}

/// #625: the name a folder op `op` with `payload`, through `directory`'s capability, gives or
/// held the entry its `mode` access names: a `CREATE_FILE`'s new file (its payload), a
/// `REMOVE`d file or folder (its payload), a `RENAME`d file or folder (its new name) and the
/// file a rename replaced (that same name, which it held). A payload does not say file or
/// folder, so a folder removed or renamed is named too; a `CREATE_FOLDER` is not. `None` for
/// any other op or mode, for a directory whose files keep no name ([`names_files`]), and for
/// an empty name.
pub fn access_file_name(
    op: u64,
    directory: u64,
    payload: &[u8],
    mode: FileAccess,
) -> Option<&[u8]> {
    if !names_files(directory) {
        return None;
    }
    let name = match (op, mode) {
        (OBJECT_OP_CREATE_FILE, FileAccess::Create) | (OBJECT_OP_REMOVE, FileAccess::Delete) => {
            payload
        }
        (OBJECT_OP_RENAME, FileAccess::Rename | FileAccess::Delete) => {
            decode_rename(payload).ok()?.1
        }
        _ => return None,
    };
    (!name.is_empty()).then_some(name)
}

/// The name records of one access: `(resource_id, detail, count)` each, and how many.
pub type FileNameWords = ([(u64, u64, u32); FILE_NAME_MAX_RECORDS], usize);

/// #625: the name records [`FILE_ACCESS_PHASE_NAME`] for `name`, cut first to
/// [`crate::ledger::LEDGER_FILE_NAME_BYTES`] at a character boundary; no records for an empty
/// name.
pub fn file_name_words(name: &[u8]) -> FileNameWords {
    let mut out = [(0u64, 0u64, 0u32); FILE_NAME_MAX_RECORDS];
    let len = crate::ledger::ledger_name_len(name);
    let cut = if len < name.len() {
        FILE_NAME_CUT_BIT
    } else {
        0
    };
    let mut count = 0;
    for (index, chunk) in name[..len].chunks(FILE_NAME_CHUNK_BYTES).enumerate() {
        let mut bytes = [0u8; FILE_NAME_CHUNK_BYTES];
        bytes[..chunk.len()].copy_from_slice(chunk);
        let word = |part: &[u8]| {
            let mut word = [0u8; 8];
            word.copy_from_slice(part);
            u64::from_le_bytes(word)
        };
        let offset = (index * FILE_NAME_CHUNK_BYTES) as u32;
        out[count] = (
            word(&bytes[..8]),
            word(&bytes[8..]),
            offset | (len as u32) << FILE_NAME_LEN_SHIFT | cut,
        );
        count += 1;
    }
    (out, count)
}

/// One name record (#625), as a reader decodes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileNameChunk {
    /// Where its bytes start in the name.
    pub offset: usize,
    /// The length of the name the records carry.
    pub len: usize,
    /// The request's name was longer and is cut.
    pub cut: bool,
    /// The chunk's bytes; those past the name are zero.
    pub bytes: [u8; FILE_NAME_CHUNK_BYTES],
}

impl FileNameChunk {
    /// The record's `resource_id`, `detail` and `count`, checked as written: a chunk offset in
    /// the name, a length a ledger name can have, no other `count` bit, zero bytes past the
    /// name. `None` for anything else.
    pub fn decode(resource_id: u64, detail: u64, count: u32) -> Option<Self> {
        let offset = (count & 0xFF) as usize;
        let len = ((count >> FILE_NAME_LEN_SHIFT) & 0xFF) as usize;
        let cut = count & FILE_NAME_CUT_BIT != 0;
        let mut bytes = [0u8; FILE_NAME_CHUNK_BYTES];
        bytes[..8].copy_from_slice(&resource_id.to_le_bytes());
        bytes[8..].copy_from_slice(&detail.to_le_bytes());
        let fits = count & !(0xFFFF | FILE_NAME_CUT_BIT) == 0
            && (1..=crate::ledger::LEDGER_FILE_NAME_BYTES).contains(&len)
            && offset % FILE_NAME_CHUNK_BYTES == 0
            && offset < len
            && bytes[(len - offset).min(FILE_NAME_CHUNK_BYTES)..]
                .iter()
                .all(|byte| *byte == 0);
        fits.then_some(Self {
            offset,
            len,
            cut,
            bytes,
        })
    }

    /// The name bytes this chunk carries.
    pub fn name_bytes(&self) -> &[u8] {
        &self.bytes[..(self.len - self.offset).min(FILE_NAME_CHUNK_BYTES)]
    }
}

/// How an app touched a file, for the privacy ledger (#407, #409): the `phase` byte of a
/// `PersistentObject` access record. The storage service records the first access per (app,
/// object, mode) per boot.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FileAccess {
    /// Read the object's bytes (`READ`, `READ_AT`), or for a directory's table, its names.
    Read = 0,
    /// Changed the object's bytes (`WRITE`, `WRITE_AT`, a `TRUNCATE` that changes its
    /// length).
    Write = 1,
    /// A table write gave the entry a name it did not have.
    Create = 2,
    /// A table write dropped the entry's name, or the object was deleted (`DELETE`).
    Delete = 3,
    /// A table write gave the entry another name.
    Rename = 4,
}

impl FileAccess {
    pub const ALL: [Self; 5] = [
        Self::Read,
        Self::Write,
        Self::Create,
        Self::Delete,
        Self::Rename,
    ];

    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Read),
            1 => Some(Self::Write),
            2 => Some(Self::Create),
            3 => Some(Self::Delete),
            4 => Some(Self::Rename),
            _ => None,
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Create => "create",
            Self::Delete => "delete",
            Self::Rename => "rename",
        }
    }
}

pub const OBJECT_OP_READ: u64 = 1;
pub const OBJECT_OP_WRITE: u64 = 2;
/// Removes the object; it takes effect at the storage service's next commit, which the
/// service runs before completing the request. Needs `Rights::WRITE`, like a write.
pub const OBJECT_OP_DELETE: u64 = 3;
/// Reads up to `len` bytes (at most [`OBJECT_MAX_PAYLOAD_BYTES`]) from `offset`; the
/// completion's payload holds the bytes, fewer at the object's end. Needs `Rights::READ`.
pub const OBJECT_OP_READ_AT: u64 = 4;
/// Stages the payload at `offset`, creating the object when it is missing and zero-filling
/// past its end. It is not committed: `OBJECT_STATUS_OK` means staged, and the next
/// committing op ([`OBJECT_OP_WRITE`] or [`OBJECT_OP_DELETE`]) makes it durable. A crash
/// or service restart before then forgets it, and the next change is told ([`OBJECT_OP_COMMIT`]).
/// Needs `Rights::WRITE`.
pub const OBJECT_OP_WRITE_AT: u64 = 5;
/// Stages the object cut or zero-extended to `offset` bytes, creating it when it is
/// missing. Staged like [`OBJECT_OP_WRITE_AT`]. Needs `Rights::WRITE`.
pub const OBJECT_OP_TRUNCATE: u64 = 6;
/// Commits every staged change in the store, so that it survives a crash or restart:
/// `OBJECT_STATUS_OK` means durable. It carries no payload and no offset. Needs
/// `Rights::WRITE` on the object it names. The store has one commit point, so this also
/// commits other holders' staged changes, as [`OBJECT_OP_WRITE`] and [`OBJECT_OP_DELETE`]
/// always have.
///
/// #826: when the storage service crashed since the caller was given an answer and before
/// everything was durable, the caller's next change, whatever it is, fails with the store error
/// (`EIO`) and is not carried out, and so does each of its commits until a change succeeds. A
/// rename, remove, delete or create that the service had when it crashed fails so as well, and
/// is that next change: whether it was carried out is not known ([`OBJECT_STATUS_STORE_ERROR`]).
/// So after `EIO` on a change, look everything up again and begin the save from its first step;
/// never go on with other changes built on what was read before.
pub const OBJECT_OP_COMMIT: u64 = 7;

// Folder operations (#509), through [`OBJECT_SUBOP_SUBMIT_AT`] on a folder directory capability
// (`Rights::DIRECTORY` on a folder: one of `crate::directory::FOLDER_DIRECTORIES`, or a folder
// handle [`OBJECT_OP_OPEN_FOLDER`] made). `object_id` names a folder: the capability's own
// id, or a folder found in it. Names travel in the payload (`data`, `len` bytes, at most
// [`FOLDER_NAME_MAX`]); the results are [`FolderRecord`]s in the poll's output. The kernel
// forwards a request naming a folder or file id ([`crate::directory::is_tree_id`]) with the
// capability's directory attested, and the storage service refuses one outside it with
// [`OBJECT_STATUS_NOT_FOUND`], as it would a missing one. A change is committed before it
// completes, so `OBJECT_STATUS_OK` means durable, with every change staged before it.

/// Creates the empty folder named by the payload in folder `object_id`; the poll's output
/// is its [`FolderRecord`]. Needs `WRITE`.
pub const OBJECT_OP_CREATE_FOLDER: u64 = 8;
/// Creates the empty file named by the payload in folder `object_id`; the poll's output is
/// its [`FolderRecord`]. Its bytes are read and written by its id, through the same
/// capability, with the offset ops. Needs `WRITE`.
pub const OBJECT_OP_CREATE_FILE: u64 = 9;
/// The child named by the payload in folder `object_id`: the poll's output is its
/// [`FolderRecord`]. Needs `READ`.
pub const OBJECT_OP_LOOKUP: u64 = 10;
/// Up to [`FOLDER_LIST_RECORDS`] children of folder `object_id`, from the `offset`th in the
/// store's order: the poll's output is that many [`FolderRecord`]s, fewer at the end. Pages
/// are read one request each; a change between pages may move a child across the cursor.
/// Needs `READ`.
pub const OBJECT_OP_LIST: u64 = 11;
/// Renames or moves: the payload is [`encode_rename`]'s (the child's name in folder
/// `object_id`, then its new name), and `offset` is the folder it moves to (`object_id` for a
/// rename). A file replaces a file of the new name; a folder takes its subtree with it and
/// never moves into it. Needs `WRITE`.
pub const OBJECT_OP_RENAME: u64 = 12;
/// Removes the child named by the payload from folder `object_id`: a file, or an empty
/// folder ([`OBJECT_STATUS_NOT_EMPTY`] otherwise). Needs `WRITE`.
pub const OBJECT_OP_REMOVE: u64 = 13;
/// A capability on folder `object_id` (#509): once the storage service has found it within the
/// directory of the capability the request came through, the kernel gives the caller a new
/// handle on it, a child of that capability: `READ`, `WRITE` and `DELEGATE` as the caller asks
/// in `offset` (0 for all the parent has), never more than the parent has, and always
/// `DIRECTORY`. The poll returns the handle and its output is the folder's [`FolderRecord`].
/// The handle reaches the folder's subtree only: never its parent or anything beside it.
/// Needs `READ`.
pub const OBJECT_OP_OPEN_FOLDER: u64 = 14;

/// Whether `op` is a folder operation (#509).
pub const fn is_folder_op(op: u64) -> bool {
    matches!(
        op,
        OBJECT_OP_CREATE_FOLDER
            | OBJECT_OP_CREATE_FILE
            | OBJECT_OP_LOOKUP
            | OBJECT_OP_LIST
            | OBJECT_OP_RENAME
            | OBJECT_OP_REMOVE
            | OBJECT_OP_OPEN_FOLDER
    )
}

/// Whether folder op `op` carries names in its payload.
pub const fn folder_op_takes_names(op: u64) -> bool {
    matches!(
        op,
        OBJECT_OP_CREATE_FOLDER
            | OBJECT_OP_CREATE_FILE
            | OBJECT_OP_LOOKUP
            | OBJECT_OP_RENAME
            | OBJECT_OP_REMOVE
    )
}

/// Whether folder op `op` changes the tree (and needs `WRITE`).
pub const fn folder_op_writes(op: u64) -> bool {
    matches!(
        op,
        OBJECT_OP_CREATE_FOLDER | OBJECT_OP_CREATE_FILE | OBJECT_OP_RENAME | OBJECT_OP_REMOVE
    )
}

/// Longest name of a folder child, in bytes (the store's `MAX_OBJECT_NAME_BYTES`).
pub const FOLDER_NAME_MAX: usize = 32;
/// Bytes of one [`FolderRecord`].
pub const FOLDER_RECORD_BYTES: usize = 64;
/// Records one [`OBJECT_OP_LIST`] page holds.
pub const FOLDER_LIST_RECORDS: usize = OBJECT_MAX_PAYLOAD_BYTES / FOLDER_RECORD_BYTES;
/// Most payload bytes of an [`OBJECT_OP_RENAME`]: a length byte and two names.
pub const FOLDER_RENAME_MAX_BYTES: usize = 1 + 2 * FOLDER_NAME_MAX;

const _: () = assert!(FOLDER_LIST_RECORDS == 8);

/// Whether a folder child holds bytes or other children.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FolderEntryKind {
    File = 0,
    Folder = 1,
}

/// One child of a folder (#509), as the folder ops report it, little-endian: id@0, epoch@8,
/// len@16 (a file's bytes, staged changes included; 0 for a folder), kind@24, name length@25,
/// six reserved zero bytes, name@32 (zero-padded to [`FOLDER_NAME_MAX`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FolderRecord {
    pub id: u64,
    pub epoch: u64,
    pub len: u64,
    pub kind: FolderEntryKind,
    name: [u8; FOLDER_NAME_MAX],
    name_len: u8,
}

impl FolderRecord {
    /// A record named `name`, cut to [`FOLDER_NAME_MAX`] bytes.
    pub fn new(id: u64, epoch: u64, len: u64, kind: FolderEntryKind, name: &[u8]) -> Self {
        let name_len = name.len().min(FOLDER_NAME_MAX);
        let mut bytes = [0u8; FOLDER_NAME_MAX];
        bytes[..name_len].copy_from_slice(&name[..name_len]);
        Self {
            id,
            epoch,
            len,
            kind,
            name: bytes,
            name_len: name_len as u8,
        }
    }

    pub fn name(&self) -> &[u8] {
        &self.name[..self.name_len as usize]
    }

    pub fn is_folder(&self) -> bool {
        self.kind == FolderEntryKind::Folder
    }

    pub fn encode(&self) -> [u8; FOLDER_RECORD_BYTES] {
        let mut out = [0u8; FOLDER_RECORD_BYTES];
        out[0..8].copy_from_slice(&self.id.to_le_bytes());
        out[8..16].copy_from_slice(&self.epoch.to_le_bytes());
        out[16..24].copy_from_slice(&self.len.to_le_bytes());
        out[24] = self.kind as u8;
        out[25] = self.name_len;
        out[32..32 + self.name_len as usize].copy_from_slice(self.name());
        out
    }

    /// Decodes one record; `None` for a kind, length or padding no record has.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != FOLDER_RECORD_BYTES {
            return None;
        }
        let word = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
        let kind = match bytes[24] {
            0 => FolderEntryKind::File,
            1 => FolderEntryKind::Folder,
            _ => return None,
        };
        let name_len = bytes[25] as usize;
        if name_len == 0
            || name_len > FOLDER_NAME_MAX
            || bytes[26..32].iter().any(|byte| *byte != 0)
            || bytes[32 + name_len..].iter().any(|byte| *byte != 0)
        {
            return None;
        }
        Some(Self::new(
            word(0),
            word(8),
            word(16),
            kind,
            &bytes[32..32 + name_len],
        ))
    }
}

/// Why a folder child name was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FolderNameError {
    /// Empty, `.`, `..`, not UTF-8, or holding `/` or NUL.
    Invalid,
    /// Longer than [`FOLDER_NAME_MAX`].
    TooLong,
}

/// A name a folder child can have: 1 to [`FOLDER_NAME_MAX`] bytes of UTF-8, not `.` or `..`,
/// with no `/` or NUL. So a name reaches a child and nothing else.
pub fn validate_folder_name(name: &[u8]) -> Result<(), FolderNameError> {
    if name.len() > FOLDER_NAME_MAX {
        return Err(FolderNameError::TooLong);
    }
    if name.is_empty()
        || name == b"."
        || name == b".."
        || name.iter().any(|byte| *byte == b'/' || *byte == 0)
        || core::str::from_utf8(name).is_err()
    {
        return Err(FolderNameError::Invalid);
    }
    Ok(())
}

/// The payload of an [`OBJECT_OP_RENAME`]: `from`'s length, `from`, then `to`. Returns the
/// bytes and how many of them are used.
pub fn encode_rename(
    from: &[u8],
    to: &[u8],
) -> Result<([u8; FOLDER_RENAME_MAX_BYTES], usize), FolderNameError> {
    validate_folder_name(from)?;
    validate_folder_name(to)?;
    let mut out = [0u8; FOLDER_RENAME_MAX_BYTES];
    out[0] = from.len() as u8;
    out[1..1 + from.len()].copy_from_slice(from);
    out[1 + from.len()..1 + from.len() + to.len()].copy_from_slice(to);
    Ok((out, 1 + from.len() + to.len()))
}

/// The two names of an [`OBJECT_OP_RENAME`] payload, each a valid name.
pub fn decode_rename(payload: &[u8]) -> Result<(&[u8], &[u8]), FolderNameError> {
    let (&from_len, rest) = payload.split_first().ok_or(FolderNameError::Invalid)?;
    let from_len = from_len as usize;
    if from_len > rest.len() {
        return Err(FolderNameError::Invalid);
    }
    let (from, to) = rest.split_at(from_len);
    validate_folder_name(from)?;
    validate_folder_name(to)?;
    Ok((from, to))
}

pub const OBJECT_MAX_PAYLOAD_BYTES: usize = 512;
pub const OBJECT_REQUEST_SLOTS: usize = 4;

pub const OBJECT_POLL_NO_DEADLINE: u64 = 0;

pub const OBJECT_STATUS_PENDING: u64 = u64::MAX - 200;
pub const OBJECT_STATUS_OK: u64 = 0;
pub const OBJECT_STATUS_NOT_FOUND: u64 = 1;
/// The store could not do it. For an [`OBJECT_OP_RENAME`], [`OBJECT_OP_REMOVE`],
/// [`OBJECT_OP_DELETE`], [`OBJECT_OP_CREATE_FILE`] or [`OBJECT_OP_CREATE_FOLDER`] the outcome
/// is not known (`EIO` from [`OBJECT_SUBOP_SUBMIT_AT`]'s poll): it may have been done, when its
/// commit failed or when the storage service ended while it had the request, which is never
/// carried out a second time (#826). Look the names up before repeating it.
pub const OBJECT_STATUS_STORE_ERROR: u64 = 2;
pub const OBJECT_STATUS_TOO_LARGE: u64 = 3;
/// The request's capability is bound to an object epoch, and the object it names is gone
/// or was deleted and re-created under the same id with a later epoch.
pub const OBJECT_STATUS_STALE: u64 = 4;
/// The write would take the store's live bytes past the service's budget: the store is
/// full. Nothing was staged.
pub const OBJECT_STATUS_NO_SPACE: u64 = 5;
/// The folder already has a child of that name, and it cannot be replaced (#509).
pub const OBJECT_STATUS_NAME_TAKEN: u64 = 6;
/// Only an empty folder is removed (#509).
pub const OBJECT_STATUS_NOT_EMPTY: u64 = 7;
/// The object named as a folder is a file (#509).
pub const OBJECT_STATUS_NOT_A_FOLDER: u64 = 8;
/// The object named as a file is a folder (#509).
pub const OBJECT_STATUS_IS_A_FOLDER: u64 = 9;
/// A name no folder child can have, or a payload that does not decode (#509).
pub const OBJECT_STATUS_BAD_NAME: u64 = 10;
/// A name longer than [`FOLDER_NAME_MAX`] (#509).
pub const OBJECT_STATUS_NAME_TOO_LONG: u64 = 11;
/// A move into the folder's own subtree, or deeper than the store's folder depth (#509).
pub const OBJECT_STATUS_REFUSED: u64 = 12;

/// The native status a poll returns for a failed [`OBJECT_SUBOP_SUBMIT_AT`] request
/// (#312), so that a failure never reads as a byte count: `NOT_FOUND` is `ENOENT`, `NO_SPACE`
/// `ENOSPC`, `STALE` `ESTALE` (the object the capability named is gone), `TOO_LARGE` `EFBIG`,
/// the folder statuses (#509) their own (`NAME_TAKEN` `EEXIST`, `NOT_EMPTY` `ENOTEMPTY`,
/// `NOT_A_FOLDER` `ENOTDIR`, `IS_A_FOLDER` `EISDIR`, `NAME_TOO_LONG` `ENAMETOOLONG`, `BAD_NAME`
/// and `REFUSED` `EINVAL`), and a store error or any other status `EIO`.
/// [`OBJECT_SUBOP_SUBMIT`]'s requests keep the raw object status.
pub const fn object_status_to_native(status: u64) -> u64 {
    use crate::status::{
        STATUS_EEXIST, STATUS_EFBIG, STATUS_EINVAL, STATUS_EIO, STATUS_EISDIR, STATUS_ENAMETOOLONG,
        STATUS_ENOENT, STATUS_ENOSPC, STATUS_ENOTDIR, STATUS_ENOTEMPTY, STATUS_ESTALE,
    };
    match status {
        OBJECT_STATUS_NOT_FOUND => STATUS_ENOENT,
        OBJECT_STATUS_NO_SPACE => STATUS_ENOSPC,
        OBJECT_STATUS_STALE => STATUS_ESTALE,
        OBJECT_STATUS_TOO_LARGE => STATUS_EFBIG,
        OBJECT_STATUS_NAME_TAKEN => STATUS_EEXIST,
        OBJECT_STATUS_NOT_EMPTY => STATUS_ENOTEMPTY,
        OBJECT_STATUS_NOT_A_FOLDER => STATUS_ENOTDIR,
        OBJECT_STATUS_IS_A_FOLDER => STATUS_EISDIR,
        OBJECT_STATUS_NAME_TOO_LONG => STATUS_ENAMETOOLONG,
        OBJECT_STATUS_BAD_NAME | OBJECT_STATUS_REFUSED => STATUS_EINVAL,
        _ => STATUS_EIO,
    }
}

/// [`ObjectServiceRequest::epoch`] for a capability not bound to one object epoch: it
/// reaches whatever object currently has the id.
pub const OBJECT_EPOCH_UNBOUND: u64 = 0;

pub const OBJECT_SERVICE_ROLE_ID: u64 = u64::MAX;

/// Most bytes one [`OBJECT_SUBOP_SUBMIT_AT`] request moves through a shared buffer (#312):
/// a 1 MiB object is eight requests.
pub const OBJECT_MAX_BUFFER_PAYLOAD_BYTES: usize = 128 * 1024;

/// Bytes of an [`ObjectSubmitAt`] descriptor.
pub const OBJECT_SUBMIT_AT_BYTES: usize = 64;

/// What [`OBJECT_SUBOP_SUBMIT_AT`] submits, little-endian: op@0, object_id@8, offset@16,
/// len@24, data@32, buffer@40, buffer_offset@48, reserved-zero@56.
///
/// - `READ_AT`: `len` bytes from `offset`. Without a buffer, at most
///   [`OBJECT_MAX_PAYLOAD_BYTES`], and the poll copies them to its output; `data` is ignored.
/// - `WRITE_AT`: `len` bytes staged at `offset`. Without a buffer, at most
///   [`OBJECT_MAX_PAYLOAD_BYTES`] read from `data`.
/// - `TRUNCATE`: `offset` is the new length; `len` is 0.
/// - `COMMIT`: `offset` and `len` are 0.
/// - The folder ops (#509): a name-carrying op's `len` payload bytes at `data` (1 to
///   [`FOLDER_NAME_MAX`], or up to [`FOLDER_RENAME_MAX_BYTES`] for a rename); `LIST` and
///   `OPEN_FOLDER` carry none. `offset` is `LIST`'s cursor, `RENAME`'s target folder and
///   `OPEN_FOLDER`'s rights, and 0 for the rest. None takes a buffer.
///
/// With `buffer`, a shared-buffer capability handle (0 for none), a `READ_AT` or `WRITE_AT`
/// moves up to [`OBJECT_MAX_BUFFER_PAYLOAD_BYTES`] between the object and the buffer's bytes
/// at `buffer_offset`; `data` is then 0. A `WRITE_AT` needs `READ` on the buffer and a
/// `READ_AT` `WRITE`; the range must lie inside the buffer. The buffer stays pinned until the
/// request completes, and a buffered `READ_AT`'s poll returns the byte count with nothing
/// copied to its output.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ObjectSubmitAt {
    pub op: u64,
    pub object_id: u64,
    pub offset: u64,
    pub len: u64,
    pub data: u64,
    pub buffer: u64,
    pub buffer_offset: u64,
}

/// Why an [`ObjectSubmitAt`] was refused before it reached the queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjectSubmitAtError {
    WrongLength,
    ReservedNonZero,
    /// Not an op [`OBJECT_SUBOP_SUBMIT_AT`] takes.
    UnsupportedOp,
    /// A length or offset the op does not take, or a payload past
    /// [`OBJECT_MAX_PAYLOAD_BYTES`].
    BadLength,
    /// A buffer on an op that moves no bytes, a buffer offset without a buffer, or both a
    /// buffer and `data`.
    BadBuffer,
}

impl ObjectSubmitAt {
    pub fn encode(&self) -> [u8; OBJECT_SUBMIT_AT_BYTES] {
        let mut out = [0u8; OBJECT_SUBMIT_AT_BYTES];
        let fields = [
            self.op,
            self.object_id,
            self.offset,
            self.len,
            self.data,
            self.buffer,
            self.buffer_offset,
            0,
        ];
        for (chunk, value) in out.chunks_exact_mut(8).zip(fields) {
            chunk.copy_from_slice(&value.to_le_bytes());
        }
        out
    }

    /// Decodes and checks a descriptor: the op is one [`OBJECT_SUBOP_SUBMIT_AT`] takes, and
    /// its length and offset are ones that op takes.
    pub fn decode(bytes: &[u8]) -> Result<Self, ObjectSubmitAtError> {
        if bytes.len() != OBJECT_SUBMIT_AT_BYTES {
            return Err(ObjectSubmitAtError::WrongLength);
        }
        let field =
            |index: usize| u64::from_le_bytes(bytes[index * 8..index * 8 + 8].try_into().unwrap());
        if field(7) != 0 {
            return Err(ObjectSubmitAtError::ReservedNonZero);
        }
        let submit = Self {
            op: field(0),
            object_id: field(1),
            offset: field(2),
            len: field(3),
            data: field(4),
            buffer: field(5),
            buffer_offset: field(6),
        };
        let moves_bytes = matches!(submit.op, OBJECT_OP_READ_AT | OBJECT_OP_WRITE_AT);
        if submit.buffer == 0 {
            if submit.buffer_offset != 0 {
                return Err(ObjectSubmitAtError::BadBuffer);
            }
        } else if !moves_bytes || submit.data != 0 {
            return Err(ObjectSubmitAtError::BadBuffer);
        }
        let max = if submit.buffer == 0 {
            OBJECT_MAX_PAYLOAD_BYTES
        } else {
            OBJECT_MAX_BUFFER_PAYLOAD_BYTES
        };
        let len_ok = match submit.op {
            OBJECT_OP_READ_AT | OBJECT_OP_WRITE_AT => submit.len <= max as u64,
            OBJECT_OP_TRUNCATE => submit.len == 0,
            OBJECT_OP_COMMIT => submit.len == 0 && submit.offset == 0,
            OBJECT_OP_RENAME => submit.len >= 3 && submit.len <= FOLDER_RENAME_MAX_BYTES as u64,
            OBJECT_OP_LIST | OBJECT_OP_OPEN_FOLDER => submit.len == 0,
            op if folder_op_takes_names(op) => {
                submit.len >= 1 && submit.len <= FOLDER_NAME_MAX as u64 && submit.offset == 0
            }
            _ => return Err(ObjectSubmitAtError::UnsupportedOp),
        };
        if !len_ok {
            return Err(ObjectSubmitAtError::BadLength);
        }
        Ok(submit)
    }

    /// Bytes the kernel copies from `data` into the request: an unbuffered write's payload,
    /// or a folder op's names, else none.
    pub fn payload_len(&self) -> usize {
        if (self.op == OBJECT_OP_WRITE_AT && self.buffer == 0) || folder_op_takes_names(self.op) {
            self.len as usize
        } else {
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #623: the repeats-lost sub-operation takes no number in use, and its record's phase is
    /// no file access mode and no app-audit phase, so no reader files it under an app.
    #[test]
    fn the_repeats_lost_subop_and_phase_are_new() {
        use crate::apps::{
            APP_AUDIT_PHASE_INSTALLED, APP_AUDIT_PHASE_NAME, APP_AUDIT_PHASE_REMOVED,
            OBJECT_SUBOP_RECORD_APP,
        };
        use crate::handover::OBJECT_SUBOP_HAND_OVER;
        use crate::picker::OBJECT_SUBOP_PICK;
        for taken in [
            OBJECT_SUBOP_SUBMIT,
            OBJECT_SUBOP_POLL,
            OBJECT_SUBOP_SERVICE_NEXT,
            OBJECT_SUBOP_SERVICE_COMPLETE,
            OBJECT_SUBOP_CLAIM_BOOTSTRAP_GRANT,
            OBJECT_SUBOP_SUBMIT_AT,
            OBJECT_SUBOP_RECORD_ACCESS,
            OBJECT_SUBOP_PICK,
            OBJECT_SUBOP_RECORD_APP,
            OBJECT_SUBOP_HAND_OVER,
        ] {
            assert_ne!(taken, OBJECT_SUBOP_REPORT_REPEATS_LOST);
        }
        assert_eq!(FileAccess::from_u8(FILE_ACCESS_PHASE_REPEATS_LOST), None);
        for phase in [
            APP_AUDIT_PHASE_INSTALLED,
            APP_AUDIT_PHASE_REMOVED,
            APP_AUDIT_PHASE_NAME,
        ] {
            assert_ne!(phase, FILE_ACCESS_PHASE_REPEATS_LOST);
        }
    }

    /// #625: no two `PersistentObject` access-record phases are one byte: the file access
    /// modes, the app-audit phases, the repeats-lost phase and the file-name phase.
    #[test]
    fn no_two_file_record_phases_collide() {
        use crate::apps::{
            APP_AUDIT_PHASE_INSTALLED, APP_AUDIT_PHASE_NAME, APP_AUDIT_PHASE_REMOVED,
        };
        let mut taken = [false; 256];
        let phases = FileAccess::ALL.map(FileAccess::as_u8).into_iter().chain([
            APP_AUDIT_PHASE_INSTALLED,
            APP_AUDIT_PHASE_REMOVED,
            APP_AUDIT_PHASE_NAME,
            FILE_ACCESS_PHASE_REPEATS_LOST,
            FILE_ACCESS_PHASE_NAME,
        ]);
        for phase in phases {
            assert!(!taken[usize::from(phase)], "phase {phase} taken twice");
            taken[usize::from(phase)] = true;
        }
        assert_eq!(FileAccess::from_u8(FILE_ACCESS_PHASE_NAME), None);
    }

    /// #625: a name round-trips through its records; a long one is cut at a character
    /// boundary and says so; an empty one has no records.
    #[test]
    fn file_names_round_trip_through_their_records() {
        let read = |name: &[u8]| {
            let (words, count) = file_name_words(name);
            let mut out = std::vec::Vec::new();
            let mut cut = None;
            for (index, (resource, detail, word_count)) in words[..count].iter().enumerate() {
                let chunk = FileNameChunk::decode(*resource, *detail, *word_count).unwrap();
                assert_eq!(chunk.offset, index * FILE_NAME_CHUNK_BYTES);
                assert_eq!(chunk.len, crate::ledger::ledger_name_len(name));
                out.extend_from_slice(chunk.name_bytes());
                cut = Some(chunk.cut);
            }
            (out, cut, count)
        };
        assert_eq!(read(b"Untitled"), (b"Untitled".to_vec(), Some(false), 1));
        assert_eq!(
            read(b".documents-saving"),
            (b".documents-saving".to_vec(), Some(false), 2)
        );
        assert_eq!(read(&[b'x'; 16]), ([b'x'; 16].to_vec(), Some(false), 1));
        assert_eq!(read(&[b'y'; 28]), ([b'y'; 28].to_vec(), Some(false), 2));
        // 26 bytes of ASCII, then a three-byte character across byte 28: cut before it.
        let long = [&[b'l'; 26][..], "\u{20AC}x".as_bytes()].concat();
        assert_eq!(read(&long), ([b'l'; 26].to_vec(), Some(true), 2));
        assert_eq!(read(b""), (std::vec::Vec::new(), None, 0));
    }

    /// #625: a reader takes a name record only as written: any other `count` bit, a length no
    /// ledger name has, an offset that is not a chunk's inside the name, or a byte past the
    /// name, is no name record.
    #[test]
    fn a_malformed_name_record_is_refused() {
        let (words, _) = file_name_words(b"Untitled");
        let (resource, detail, count) = words[0];
        assert!(FileNameChunk::decode(resource, detail, count).is_some());
        for bad in [
            count | 1 << 17,
            count | 1 << 31,
            (count & !0xFF00) | 29 << 8,
            count & !0xFF00,
            count | 8,
            count | 16,
        ] {
            assert_eq!(
                FileNameChunk::decode(resource, detail, bad),
                None,
                "{bad:#x}"
            );
        }
        // A byte past the name's eight.
        assert_eq!(FileNameChunk::decode(resource, 1, count), None);
    }

    /// #625: names go with a create's, a removal's and a rename's records (the renamed file's
    /// new name, the replaced file's old one, which is the same), through the Documents or
    /// apps folder's own capability only; never through home's or another folder's, never
    /// for another op or mode, never empty.
    #[test]
    fn only_an_own_folders_creates_renames_and_removals_carry_a_name() {
        use crate::apps::APPS_DIRECTORY_ID;
        use crate::directory::{DOCUMENTS_DIRECTORY_ID, FOLDER_ID_BASE, HOME_DIRECTORY_ID};
        let (rename, len) = encode_rename(b"draft", b"Untitled").unwrap();
        let rename = &rename[..len];
        for directory in [DOCUMENTS_DIRECTORY_ID, APPS_DIRECTORY_ID] {
            assert!(names_files(directory));
            let name = |op, payload, mode| access_file_name(op, directory, payload, mode);
            assert_eq!(
                name(OBJECT_OP_CREATE_FILE, &b"a.txt"[..], FileAccess::Create),
                Some(&b"a.txt"[..])
            );
            assert_eq!(
                name(OBJECT_OP_REMOVE, &b"a.txt"[..], FileAccess::Delete),
                Some(&b"a.txt"[..])
            );
            for mode in [FileAccess::Rename, FileAccess::Delete] {
                assert_eq!(name(OBJECT_OP_RENAME, rename, mode), Some(&b"Untitled"[..]));
            }
            // #625 review S2, pinned: a payload does not say file or folder, so a folder
            // removed or renamed through an own folder is named too; a created one is not.
            let (moved, len) = encode_rename(b"drafts", b"old-drafts").unwrap();
            assert_eq!(
                name(OBJECT_OP_REMOVE, &b"drafts"[..], FileAccess::Delete),
                Some(&b"drafts"[..])
            );
            assert_eq!(
                name(OBJECT_OP_RENAME, &moved[..len], FileAccess::Rename),
                Some(&b"old-drafts"[..])
            );
            for (op, payload, mode) in [
                (OBJECT_OP_CREATE_FOLDER, &b"drafts"[..], FileAccess::Create),
                (OBJECT_OP_CREATE_FILE, &b"a.txt"[..], FileAccess::Delete),
                (OBJECT_OP_LOOKUP, &b"a.txt"[..], FileAccess::Read),
                (OBJECT_OP_LIST, &[][..], FileAccess::Read),
                (OBJECT_OP_WRITE_AT, &b"bytes"[..], FileAccess::Write),
                (OBJECT_OP_RENAME, rename, FileAccess::Create),
                (OBJECT_OP_RENAME, &b"\x09short"[..], FileAccess::Rename),
                (OBJECT_OP_CREATE_FILE, &[][..], FileAccess::Create),
            ] {
                assert_eq!(name(op, payload, mode), None, "{op} {mode:?}");
            }
        }
        for directory in [HOME_DIRECTORY_ID, FOLDER_ID_BASE + 7, 0] {
            assert!(!names_files(directory));
            assert_eq!(
                access_file_name(
                    OBJECT_OP_CREATE_FILE,
                    directory,
                    b"a.txt",
                    FileAccess::Create
                ),
                None
            );
        }
    }

    #[test]
    fn submit_at_round_trips_and_has_a_fixed_layout() {
        let submit = ObjectSubmitAt {
            op: OBJECT_OP_WRITE_AT,
            object_id: 0x5100_0001,
            offset: 0x0010_0000,
            len: 512,
            data: 0x4000_2000,
            buffer: 0,
            buffer_offset: 0,
        };
        let bytes = submit.encode();
        assert_eq!(bytes.len(), OBJECT_SUBMIT_AT_BYTES);
        assert_eq!(&bytes[16..24], &0x0010_0000u64.to_le_bytes());
        assert_eq!(ObjectSubmitAt::decode(&bytes), Ok(submit));
        assert_eq!(submit.payload_len(), 512);
    }

    #[test]
    fn submit_at_refuses_what_its_op_does_not_take() {
        let check = |op, offset, len| {
            ObjectSubmitAt::decode(
                &ObjectSubmitAt {
                    op,
                    object_id: 7,
                    offset,
                    len,
                    ..Default::default()
                }
                .encode(),
            )
        };
        assert!(check(OBJECT_OP_READ_AT, 4096, 512).is_ok());
        assert_eq!(
            check(OBJECT_OP_READ_AT, 0, 513),
            Err(ObjectSubmitAtError::BadLength)
        );
        assert_eq!(
            check(OBJECT_OP_WRITE_AT, 0, 513),
            Err(ObjectSubmitAtError::BadLength)
        );
        assert!(check(OBJECT_OP_TRUNCATE, 1 << 20, 0).is_ok());
        assert_eq!(
            check(OBJECT_OP_TRUNCATE, 0, 1),
            Err(ObjectSubmitAtError::BadLength)
        );
        assert!(check(OBJECT_OP_COMMIT, 0, 0).is_ok());
        assert_eq!(
            check(OBJECT_OP_COMMIT, 1, 0),
            Err(ObjectSubmitAtError::BadLength)
        );
        for op in [OBJECT_OP_READ, OBJECT_OP_WRITE, OBJECT_OP_DELETE, 0, 15, 99] {
            assert_eq!(check(op, 0, 0), Err(ObjectSubmitAtError::UnsupportedOp));
        }
        assert_eq!(
            ObjectSubmitAt::decode(&[0; OBJECT_SUBMIT_AT_BYTES - 1]),
            Err(ObjectSubmitAtError::WrongLength)
        );
        let mut reserved = check_bytes(OBJECT_OP_COMMIT);
        reserved[60] = 1;
        assert_eq!(
            ObjectSubmitAt::decode(&reserved),
            Err(ObjectSubmitAtError::ReservedNonZero)
        );
        let mut offset_only = check_bytes(OBJECT_OP_WRITE_AT);
        offset_only[48] = 3;
        assert_eq!(
            ObjectSubmitAt::decode(&offset_only),
            Err(ObjectSubmitAtError::BadBuffer)
        );
        assert_eq!(
            ObjectSubmitAt {
                op: OBJECT_OP_READ_AT,
                len: 512,
                ..Default::default()
            }
            .payload_len(),
            0
        );
    }

    /// #665: no completion polls `EAGAIN`, which a submit returns only when the queue has no
    /// slot for it: every object status maps elsewhere, and the raw ones `SUBMIT` keeps are
    /// small numbers.
    #[test]
    fn no_completion_status_is_the_queue_refusal() {
        use crate::status::STATUS_EAGAIN;
        for status in (0..=4096).chain([u64::MAX, STATUS_EAGAIN]) {
            assert_ne!(object_status_to_native(status), STATUS_EAGAIN, "{status}");
        }
        const { assert!(OBJECT_STATUS_REFUSED < 4096) };
    }

    #[test]
    fn submit_at_failures_poll_as_native_statuses() {
        use crate::status::{is_status, STATUS_ENOSPC, STATUS_ESTALE};
        for status in [
            OBJECT_STATUS_NOT_FOUND,
            OBJECT_STATUS_STORE_ERROR,
            OBJECT_STATUS_TOO_LARGE,
            OBJECT_STATUS_STALE,
            OBJECT_STATUS_NO_SPACE,
            99,
        ] {
            assert!(is_status(object_status_to_native(status)));
        }
        assert_eq!(
            object_status_to_native(OBJECT_STATUS_NO_SPACE),
            STATUS_ENOSPC
        );
        assert_eq!(object_status_to_native(OBJECT_STATUS_STALE), STATUS_ESTALE);
    }

    #[test]
    fn a_buffer_carries_larger_payloads_for_the_ops_that_move_bytes() {
        let buffered = |op, len, data| {
            ObjectSubmitAt::decode(
                &ObjectSubmitAt {
                    op,
                    object_id: 7,
                    len,
                    data,
                    buffer: 0x1234,
                    buffer_offset: 4096,
                    ..Default::default()
                }
                .encode(),
            )
        };
        let max = OBJECT_MAX_BUFFER_PAYLOAD_BYTES as u64;
        for op in [OBJECT_OP_READ_AT, OBJECT_OP_WRITE_AT] {
            let submit = buffered(op, max, 0).expect("buffered");
            assert_eq!(submit.payload_len(), 0);
            assert_eq!(
                buffered(op, max + 1, 0),
                Err(ObjectSubmitAtError::BadLength)
            );
            assert_eq!(
                buffered(op, 16, 0x4000_0000),
                Err(ObjectSubmitAtError::BadBuffer)
            );
        }
        for op in [OBJECT_OP_TRUNCATE, OBJECT_OP_COMMIT] {
            assert_eq!(buffered(op, 0, 0), Err(ObjectSubmitAtError::BadBuffer));
        }
    }

    /// #509: the folder ops take their names in the payload, no buffer, and only the offsets
    /// they use.
    #[test]
    fn folder_ops_take_names_and_no_buffer() {
        let check = |op, offset, len| {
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
        };
        for op in [
            OBJECT_OP_CREATE_FOLDER,
            OBJECT_OP_CREATE_FILE,
            OBJECT_OP_LOOKUP,
            OBJECT_OP_REMOVE,
        ] {
            let ok = check(op, 0, FOLDER_NAME_MAX as u64).unwrap();
            assert_eq!(ok.payload_len(), FOLDER_NAME_MAX);
            for (offset, len) in [(0, 0), (0, FOLDER_NAME_MAX as u64 + 1), (1, 4)] {
                assert_eq!(check(op, offset, len), Err(ObjectSubmitAtError::BadLength));
            }
        }
        assert!(check(OBJECT_OP_RENAME, 1 << 63, 3).is_ok());
        assert_eq!(
            check(OBJECT_OP_RENAME, 0, FOLDER_RENAME_MAX_BYTES as u64 + 1),
            Err(ObjectSubmitAtError::BadLength)
        );
        for op in [OBJECT_OP_LIST, OBJECT_OP_OPEN_FOLDER] {
            let ok = check(op, 16, 0).unwrap();
            assert_eq!(ok.payload_len(), 0);
            assert_eq!(check(op, 0, 1), Err(ObjectSubmitAtError::BadLength));
        }
        let buffered = ObjectSubmitAt {
            op: OBJECT_OP_LOOKUP,
            len: 4,
            buffer: 9,
            ..Default::default()
        };
        assert_eq!(
            ObjectSubmitAt::decode(&buffered.encode()),
            Err(ObjectSubmitAtError::BadBuffer)
        );
        assert!(is_folder_op(OBJECT_OP_OPEN_FOLDER) && !is_folder_op(OBJECT_OP_COMMIT));
        assert!(folder_op_writes(OBJECT_OP_RENAME) && !folder_op_writes(OBJECT_OP_LIST));
    }

    #[test]
    fn folder_records_and_renames_round_trip() {
        let record = FolderRecord::new((1 << 63) + 5, 5, 1234, FolderEntryKind::File, b"notes.txt");
        let bytes = record.encode();
        assert_eq!(&bytes[32..41], b"notes.txt");
        assert_eq!(FolderRecord::decode(&bytes), Some(record));
        let folder = FolderRecord::new(9, 1, 0, FolderEntryKind::Folder, &[b'f'; 32]);
        assert_eq!(FolderRecord::decode(&folder.encode()), Some(folder));
        let mut bad = bytes;
        bad[24] = 2;
        assert_eq!(FolderRecord::decode(&bad), None);
        let mut bad = bytes;
        bad[25] = 0;
        assert_eq!(FolderRecord::decode(&bad), None);
        let mut bad = bytes;
        bad[50] = 1;
        assert_eq!(FolderRecord::decode(&bad), None);

        let (payload, len) = encode_rename(b"a.txt", b"b.txt").unwrap();
        assert_eq!(
            decode_rename(&payload[..len]),
            Ok((&b"a.txt"[..], &b"b.txt"[..]))
        );
        for bad in [&b""[..], b"\x05ab", b"\x00x", b"\x01ab/c"] {
            assert!(decode_rename(bad).is_err(), "{bad:?}");
        }
        assert_eq!(
            encode_rename(b"..", b"x").map(|_| ()),
            Err(FolderNameError::Invalid)
        );
        assert_eq!(
            validate_folder_name(&[b'n'; FOLDER_NAME_MAX + 1]),
            Err(FolderNameError::TooLong)
        );
        assert_eq!(validate_folder_name(&[0xFF]), Err(FolderNameError::Invalid));
    }

    #[test]
    fn folder_statuses_poll_as_their_native_statuses() {
        use crate::status::{STATUS_EEXIST, STATUS_EISDIR, STATUS_ENOTDIR, STATUS_ENOTEMPTY};
        assert_eq!(
            object_status_to_native(OBJECT_STATUS_NAME_TAKEN),
            STATUS_EEXIST
        );
        assert_eq!(
            object_status_to_native(OBJECT_STATUS_NOT_EMPTY),
            STATUS_ENOTEMPTY
        );
        assert_eq!(
            object_status_to_native(OBJECT_STATUS_NOT_A_FOLDER),
            STATUS_ENOTDIR
        );
        assert_eq!(
            object_status_to_native(OBJECT_STATUS_IS_A_FOLDER),
            STATUS_EISDIR
        );
    }

    fn check_bytes(op: u64) -> [u8; OBJECT_SUBMIT_AT_BYTES] {
        ObjectSubmitAt {
            op,
            ..Default::default()
        }
        .encode()
    }
}
