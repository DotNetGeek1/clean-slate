//! The serial commit coordinator, sessions and exactly-once outcome records (FS2, #544):
//! `docs/SLATEFS-CORE.md` section 6 ("The coordinator is serial..." and the session
//! paragraph), section 4 (security tag 0x05) and the engine API's `begin()` and
//! `commit(operation_id)` of section 7.
//!
//! **One serial coordinator.** A [`Coordinator`] owns the mounted [`Volume`]: only it commits,
//! one transaction at a time, and reads ([`Coordinator::read`]) borrow it exclusively, so there
//! is one modifying transaction and one consistent read at a time and no reader stays pinned
//! across a commit. A client's request is an operation: [`Coordinator::begin`] checks its
//! session and sequence, [`Coordinator::stage`] adds its mutations and
//! [`Coordinator::commit`] validates it and queues it. [`Coordinator::run_once`] then builds
//! one transaction from as many queued operations as fit (group commit, at most
//! [`CoordinatorOptions::max_group`]) and publishes it; requests queued while it runs wait for
//! the next. Each operation keeps its own outcome and gets its own [`Completion`]:
//!
//! - an operation that fails validation before it writes anything is answered alone, its
//!   failure recorded as its outcome in the group's commit, and the group goes on;
//! - a budget refusal of an operation that is not first in the transaction may depend on what
//!   the members before it did (pages they freed or took), so it and everything after it
//!   wait for the next transaction, whether or not it wrote; only an operation that is first
//!   records such a failure. A budget refusal is one its check marked with
//!   [`ObjectWriter::refuse_for_budget`] (the client still sees `NoSpace` or `TooLarge`), or
//!   an engine `NoSpace`/`TooLarge` that poisoned the object writer mid-write; a semantic
//!   refusal (the depth limit, ID exhaustion) is recorded at once and never cuts the group.
//!   Each deferral commits the members before it and the deferred operation is first next
//!   time, so nothing loops or starves, and queue order is kept;
//! - an operation that fails after it wrote (a later mutation of the same operation, or an
//!   engine error that poisoned the transaction) cannot be cut out of a staged transaction,
//!   so the transaction is discarded (nothing was written) and rebuilt from the same base
//!   without that operation's mutations: its failure is recorded as its outcome, or, when the
//!   failure is the transaction budget (`NoSpace`, `TooLarge`) and operations came before it,
//!   it and everything after it wait for the next transaction;
//! - a commit the planner refuses before writing is retried with the first half of the group
//!   (the rest wait); a single operation it refuses is answered with the error, unrecorded;
//! - nothing is acknowledged before the selector that holds it is durable: every
//!   [`Disposition::Durable`] completion comes from a published generation. An I/O error once
//!   the writes started poisons the coordinator and answers every request in flight
//!   [`Disposition::Unknown`]; the caller reopens the volume ([`Coordinator::into_parts`],
//!   `Volume::reopen`, [`Coordinator::resume`]) and clients use [`Coordinator::inquire`].
//!
//! **Sessions.** A session ID is 16 bytes the caller supplies (the kernel attests it): the boot
//! epoch, then the kernel's session number, both big-endian ([`SessionId`]). A new boot calls
//! [`Coordinator::start_boot`], which advances the volume record's boot epoch in a commit of
//! its own before any client is accepted; a same-boot service restart calls
//! [`Coordinator::resume`] with the boot epoch it was given, which writes nothing. A session
//! of another boot epoch is never admitted ([`ObjectError::Stale`]): after a reboot old
//! sessions are invalid, and only [`Coordinator::inquire`] still answers, for the previous boot's.
//! Admission is bounded ([`CoordinatorOptions::max_sessions`], at most [`MAX_SESSIONS`]),
//! counting the current boot's sessions only (every one with an outcome record and every
//! admitted one), and refused with [`ObjectError::NoSpace`] before the bound would be passed.
//!
//! **Retention (owner decision, 2026-12-07: keep the previous boot only).** A coordinator of
//! boot epoch E keeps the records of boots E and E − 1, so a client that crashed with the
//! previous boot can still inquire. Records of older boots are removed by ordinary
//! transactions of their own, at most [`RETIRE_BATCH`] per commit (smaller if the volume
//! refuses), which [`Coordinator::run_once`] runs only when nothing is queued; a refused batch
//! waits and never fails or stalls the boot. Under a queue that never empties retirement
//! would wait for ever, so the storage service (#550) must call an idle
//! [`Coordinator::run_once`] (or [`Coordinator::run`] with nothing queued, one housekeeping
//! commit each) whenever it has no request to submit, while
//! [`Coordinator::housekeeping_pending`] and neither [`Coordinator::housekeeping_blocked`] nor
//! [`Coordinator::housekeeping_failed`]; while blocked (refused for space or budget, #545) or
//! failed (housekeeping suspended after a run of device or unclassified failures, #545) it
//! tries again after a client request has committed or on a timer, never in a loop.
//! [`Coordinator::retiring`] says how much waits.
//! Orphan cleanup (#545) runs the same way, in turn with retirement: while both have work,
//! neither takes two housekeeping commits in a row (#742). A removal commit that
//! poisons the writer is reported by [`Coordinator::is_poisoned`], never by turning
//! completions already collected into an error. The boot epoch's own commit comes first, alone,
//! so it is durable before any admission. Unfinished retirement is safe: the records waiting
//! for removal belong to sessions that are never admitted (their epoch is older), they do not
//! count against the bound, and inquiry answers [`ObjectError::UnknownOutcome`] for them
//! whether or not the record is still there. After a crash part-way, the next coordinator
//! (a same-boot [`Coordinator::resume`] or a new boot) finds the remaining old records on the
//! volume and goes on; the count is recomputed from the boot epoch, so it never covers a
//! record of the current or the previous boot. The tree holds at most two boots' bounds of
//! records plus those still waiting.
//!
//! **Bounded memory at open (#718, owner decision 2026-12-09).** No in-memory structure grows
//! with the number of outcome records on the volume. Before anything is written (in
//! [`Coordinator::start_boot`] before the boot epoch's commit, and in [`Coordinator::resume`]
//! and [`Coordinator::read_only`]) one streaming pass reads every record with one cursor and
//! a counter: besides the checks above it refuses ([`ObjectError::Corrupt`], nothing written)
//! a record of epoch 0, one of an epoch above the volume record's boot epoch, and an epoch
//! (any, the oldest included) with more than [`MAX_SESSIONS`] records, none of which this
//! engine writes. Only the current boot's recorded sessions are then held, in a sorted vector
//! reserved once at [`MAX_SESSIONS`] entries (the ended sessions likewise, at twice that), so
//! the open's memory is fixed whatever the volume holds. Records of boots older than the
//! previous one are not loaded: the pass counts them ([`Coordinator::retirement_backlog`]), and
//! each retirement batch reads the first [`RETIRE_BATCH`] of them from the volume; above
//! [`BACKLOG_NOTICE_RECORDS`] the storage service reports the backlog. Every exactly-once
//! answer reads the persistent record, as before.
//!
//! **Held client bytes (#545, #731).** Everything the coordinator holds of its clients' bytes,
//! `Write` data and the names of create, remove, rename and link mutations (counted at their
//! buffers' capacity), staged in begun operations and queued, is under one hard cap
//! ([`CoordinatorOptions::max_held_payload`], reserved at [`Coordinator::stage`], refused with
//! [`ObjectError::NoSpace`] past it and released on every exit), with at most 64 KiB of data
//! per write and per operation. A name's length is still checked at `commit`, so a staged
//! over-long name is held, and counted, until then. A requirement on the storage
//! service (#550): it runs `begin`, `stage` and `commit` for one client request in one step (a
//! v2 request arrives whole), so no client holds a begun operation across its own round-trips;
//! an operation it begins and cannot finish it drops with [`Coordinator::abandon`], which
//! releases the bytes and leaves the session usable with the same sequence still free.
//!
//! **The kernel contract (a requirement on the storage service, #550, which must meet and
//! test it).** The engine sees a session only as the 16 bytes it is given and keeps no durable
//! trace of a session beyond its outcome record, so it relies on the caller for three things:
//!
//! 1. a kernel session number is never reused within a boot epoch (a reused number would be
//!    taken for the old session: its next sequence, or its recorded outcome returned as a
//!    duplicate to another client);
//! 2. a session that was ended ([`Coordinator::end_session`]) is never presented again: one
//!    coordinator refuses it for the rest of its life, but after its record is removed and the
//!    service restarts ([`Coordinator::resume`]) nothing durable remembers it, and its
//!    sequence 1 would run again;
//! 3. every new boot calls [`Coordinator::start_boot`], never [`Coordinator::resume`], and
//!    `resume` is called only for the boot epoch whose `start_boot` succeeded on this boot.
//!
//! Clause 1 relies on uniqueness within a boot, not on any order of session numbers. The
//! coordinator keeps an ended session in memory only until its outcome record is removed
//! (#550): its set of ended sessions is bounded by the sessions with records, not by every
//! session ended in the boot.
//!
//! What the engine itself enforces: sessions of another boot epoch are refused, sequences
//! never go back against the durable record, and within one coordinator's life an ended
//! session is not admitted again while its record remains; after that, clause 2 is the
//! caller's.
//!
//! **Outcome records** (security tag 0x05, key the tag and the session ID; the layout is
//! [`Outcome::encode`]). Each session has one, holding its latest request's sequence, the
//! caller's [`RequestTag`] for that request, its status (0 or a v2 status code), up to
//! [`MAX_RESULT_BYTES`] of result and the generation that published it, written in the same
//! transaction as the request's mutations. One outstanding mutating request per session; its
//! sequence must be the latest plus one (the first is 1): the latest again with the same tag
//! returns the recorded outcome without running anything; with another tag, and for an older
//! sequence, it is [`Begun::Used`] with the record's generation (a recorded outcome answers
//! only the request it recorded, #550 owner ruling 2026-12-08); a gap is refused
//! ([`ObjectError::InvalidName`], v2 InvalidRequest). An outcome record only moves forward: a commit refuses a record whose
//! sequence or generation is not above the one it replaces ([`Outcome::rewinds`],
//! `SlateError::HighWaterRewound`). A record is removed only when the session ends
//! ([`Coordinator::end_session`], once the kernel attests it cannot replay) or when its boot is
//! older than the previous one (retention, below). Outcome records
//! are a security-tree tag, so the coordinator writes them only on a volume with the
//! incompatible feature [`INCOMPAT_OUTCOME_RECORDS`]: an engine that does not know them
//! refuses the mount.
//!
//! A record whose generation is above the volume's was written by no commit of this volume's
//! history: the coordinator refuses to open (or to read the record), [`ObjectError::Corrupt`],
//! rather than serve it. That catches an inconsistent or planted tree; it is not rollback
//! detection (a copy-on-write rollback simply lacks the newer record): mount's rule never to
//! fall back behind an acknowledged generation (#541) is what protects against rollback. A 0x05 record on a volume without
//! [`INCOMPAT_OUTCOME_RECORDS`] is refused too ([`ObjectError::Unsupported`];
//! [`check_outcome_records`] reports it).
//!
//! **Inquiry.** [`Coordinator::inquire`] reads only the durable record, never repeats a
//! request and never guesses: the recorded sequence returns its outcome, an older one is
//! `Stale`, and anything else (no record, a later sequence, a request still queued or in
//! flight) is [`ObjectError::UnknownOutcome`]. Only a writable coordinator answers: its
//! volume was mounted read-write, and a read-write mount flushes before it reads the
//! selectors, so what it reads is durable. A read-only mount neither flushes nor makes
//! anything durable (it may serve a selector a poisoned writer left unflushed, which a power
//! loss can still take away), so on a read-only coordinator every inquiry is
//! `UnknownOutcome`, never a recorded success.
//!
//! **Fixed-ID aliases (#706).** [`Coordinator::create_aliased_dataset`] makes a dataset and the
//! alias that names it in one commit of its own, for the service itself: no session, no outcome
//! record, never shared with requests, held to the space client commits are held to.
//! [`Coordinator::resolve_alias`] looks a fixed ID up. Damaged alias state fails the coordinator
//! closed whenever it is found: by the pass over every alias record when it opens, by a lookup, by
//! a request that would remove or replace an object, or by anything that meets corruption, session
//! ends and housekeeping included ([`Coordinator::cleanup_error`]).
//!
//! **Read-only.** [`Coordinator::read_only`] never writes: it does not advance the boot epoch
//! and admits no session ([`ObjectError::Unsupported`]); reads work, inquiries answer
//! `UnknownOutcome`.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::fmt;
use core::ops::Bound;

use clean_slate_block::BlockDevice;

use super::aliases::{alias_records_damaged, check_alias_state, Alias, AliasLookup};
use super::codec::{MountMode, INCOMPAT_FIXED_ALIASES, INCOMPAT_OUTCOME_RECORDS};
use super::extents::MAX_IO_BYTES;
#[cfg(feature = "test-hooks")]
use super::objects::ObjectFaults;
use super::objects::{
    read_objects, DatasetClass, NameCheck, ObjectError, ObjectInfo, ObjectKind, ObjectReader,
    ObjectWriter, Rename, Renamed, Scope, MAX_NAME_BYTES,
};
use super::orphans::{check_orphan_state, has_eligible_orphans, MAX_TEMPORARIES, ORPHAN_BATCH};
use super::planner::{
    least_reclaimable, AllocatorState, EMERGENCY_HEADROOM_PAGES, MAX_METADATA_PAGES,
    MAX_PAYLOAD_PAGES, MIN_NEXT_COMMIT_PAGES,
};
use super::scrub::RECORD_VERSION;
use super::tree::BTree;
use super::volume::{Committed, RecoveryInspection, Transaction, Volume};
use super::SlateError;

/// Security-tree tag of an outcome record.
pub const SECURITY_OUTCOME_TAG: u8 = 0x05;
/// Bytes in a session ID: boot epoch and kernel session number, u64 big-endian each.
pub const SESSION_ID_BYTES: usize = 16;
/// Bytes in an outcome key: the tag and the session ID.
pub const OUTCOME_KEY_BYTES: usize = 1 + SESSION_ID_BYTES;
/// The most result bytes an outcome record holds (section 4).
pub const MAX_RESULT_BYTES: usize = 128;
/// Bytes in an outcome value besides the result: version u8, sequence u64, request tag u64,
/// status u64, result length u16, generation u64.
pub const OUTCOME_VALUE_FIXED_BYTES: usize = 1 + 8 + 8 + 8 + 2 + 8;
// The largest outcome value fits a tree record.
const _: () = assert!(OUTCOME_VALUE_FIXED_BYTES + MAX_RESULT_BYTES <= super::tree::MAX_VALUE_BYTES);
/// The status of a request that succeeded (v2 status 0, OK).
pub const STATUS_OK: u16 = 0;
/// The highest v2 status an outcome record may hold (11, StaleCursor); a record with a higher
/// one is refused as incompatible. v2 status 12, SequenceUsed (#550), answers a request that
/// was not run and is never recorded.
const LAST_STATUS: u16 = 11;
/// The most sessions a coordinator counts at once: sessions with an outcome record on the
/// volume plus admitted ones.
pub const MAX_SESSIONS: usize = 1024;
/// The most operations one group commit holds.
pub const MAX_GROUP_OPERATIONS: usize = 64;
/// The most outcome records one retirement commit removes.
pub const RETIRE_BATCH: usize = 64;
/// Records of boots older than the previous one above which the backlog is reported (#718):
/// twice what one epoch may hold. Nothing is refused for it.
pub const BACKLOG_NOTICE_RECORDS: usize = 2 * MAX_SESSIONS;
/// Epochs an [`OutcomeReport`] lists one by one (the highest it saw); the others are totals.
pub const REPORT_EPOCHS: usize = 8;
/// Ended sessions held while their records wait for removal: this boot's, at most
/// [`MAX_SESSIONS`] (each holds a record, and the epoch has at most that many), and earlier
/// boots', at most [`MAX_SESSIONS`] ([`Coordinator::end_session`] refuses more, #718).
const MAX_ENDED: usize = 2 * MAX_SESSIONS;
/// The most mutations one operation holds.
pub const MAX_OPERATION_MUTATIONS: usize = 8;
/// Bytes of an object in a result: dataset, ID, epoch, parent, revision, length (u64 LE
/// each) and the kind code u8.
const RESULT_OBJECT_BYTES: usize = 8 * 6 + 1;

/// A session ID as the kernel attests it: 16 bytes, the boot epoch then the kernel's session
/// number, both big-endian (an ordered key component).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SessionId([u8; SESSION_ID_BYTES]);

impl SessionId {
    /// The session ID of `kernel_session` in boot epoch `boot_epoch`.
    pub fn new(boot_epoch: u64, kernel_session: u64) -> Self {
        let mut bytes = [0u8; SESSION_ID_BYTES];
        bytes[..8].copy_from_slice(&boot_epoch.to_be_bytes());
        bytes[8..].copy_from_slice(&kernel_session.to_be_bytes());
        Self(bytes)
    }

    /// The session ID the kernel attested, as bytes.
    pub const fn from_bytes(bytes: [u8; SESSION_ID_BYTES]) -> Self {
        Self(bytes)
    }

    pub const fn bytes(&self) -> [u8; SESSION_ID_BYTES] {
        self.0
    }

    pub fn boot_epoch(&self) -> u64 {
        let mut out = [0u8; 8];
        out.copy_from_slice(&self.0[..8]);
        u64::from_be_bytes(out)
    }

    pub fn kernel_session(&self) -> u64 {
        let mut out = [0u8; 8];
        out.copy_from_slice(&self.0[8..]);
        u64::from_be_bytes(out)
    }
}

/// What the caller (the storage service) says a request is, opaque to the engine: recorded
/// with the request's outcome and compared when the same sequence comes again
/// ([`Coordinator::begin`]), so a recorded outcome is returned only for the request it
/// answered. The engine never computes or interprets it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RequestTag(pub u64);

/// The outcome record key of `session`: the tag, then the session ID.
pub fn outcome_key(session: &SessionId) -> [u8; OUTCOME_KEY_BYTES] {
    let mut key = [0u8; OUTCOME_KEY_BYTES];
    key[0] = SECURITY_OUTCOME_TAG;
    key[1..].copy_from_slice(&session.0);
    key
}

/// A request's durable outcome: what its session's outcome record holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// The request's sequence (at least 1).
    pub sequence: u64,
    /// The caller's tag for the request ([`RequestTag`]): fixed for the record's sequence.
    pub tag: RequestTag,
    /// [`STATUS_OK`], or the v2 status code of its failure.
    pub status: u16,
    /// At most [`MAX_RESULT_BYTES`]: for a success, the last mutation's result
    /// ([`ResultObject`]); empty for a failure.
    pub result: Vec<u8>,
    /// The generation that published it.
    pub generation: u64,
}

impl Outcome {
    /// The record value, field by field: version u8 (1), sequence u64, request tag u64,
    /// status u64, result length u16, the result bytes, generation u64 (integers little-endian; section 4's
    /// order, u64 where section 4 states no width). Refuses a sequence or generation of 0, a
    /// status above 11 and a result longer than [`MAX_RESULT_BYTES`].
    pub fn encode(&self) -> Result<Vec<u8>, SlateError> {
        let len = u16::try_from(self.result.len())
            .ok()
            .filter(|len| usize::from(*len) <= MAX_RESULT_BYTES);
        let (Some(len), true) = (
            len,
            self.sequence != 0 && self.generation != 0 && self.status <= LAST_STATUS,
        ) else {
            return Err(SlateError::InvalidEncoding(super::Corruption::BadRecord));
        };
        let mut out = Vec::with_capacity(OUTCOME_VALUE_FIXED_BYTES + self.result.len());
        out.push(RECORD_VERSION);
        out.extend_from_slice(&self.sequence.to_le_bytes());
        out.extend_from_slice(&self.tag.0.to_le_bytes());
        out.extend_from_slice(&u64::from(self.status).to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&self.result);
        out.extend_from_slice(&self.generation.to_le_bytes());
        Ok(out)
    }

    /// Decodes a record value. Another schema version or a status code this engine does not
    /// know is incompatible ([`ObjectError::Unsupported`]); anything else out of shape (a
    /// length that disagrees, a sequence or generation of 0) is [`ObjectError::Corrupt`].
    pub fn decode(value: &[u8]) -> Result<Self, ObjectError> {
        match value.first() {
            Some(&RECORD_VERSION) => {}
            Some(_) => return Err(ObjectError::Unsupported),
            None => return Err(ObjectError::Corrupt),
        }
        let u64_at = |at: usize| -> Result<u64, ObjectError> {
            let bytes = value.get(at..at + 8).ok_or(ObjectError::Corrupt)?;
            let mut out = [0u8; 8];
            out.copy_from_slice(bytes);
            Ok(u64::from_le_bytes(out))
        };
        let sequence = u64_at(1)?;
        let tag = RequestTag(u64_at(9)?);
        let status = u64_at(17)?;
        let len_bytes = value.get(25..27).ok_or(ObjectError::Corrupt)?;
        let len = usize::from(u16::from_le_bytes([len_bytes[0], len_bytes[1]]));
        if len > MAX_RESULT_BYTES || value.len() != OUTCOME_VALUE_FIXED_BYTES + len {
            return Err(ObjectError::Corrupt);
        }
        let result = value
            .get(27..27 + len)
            .ok_or(ObjectError::Corrupt)?
            .to_vec();
        let generation = u64_at(27 + len)?;
        if sequence == 0 || generation == 0 {
            return Err(ObjectError::Corrupt);
        }
        let status = u16::try_from(status)
            .ok()
            .filter(|status| *status <= LAST_STATUS)
            .ok_or(ObjectError::Unsupported)?;
        Ok(Self {
            sequence,
            tag,
            status,
            result,
            generation,
        })
    }

    /// Whether `self` may not replace `earlier` in a session's record: every field is
    /// classified. The sequence and the generation are monotonic, strictly (each replacement
    /// is a later request in a later commit); the tag, the status and the result belong to the
    /// request and are free across sequences. Within one sequence nothing is free: a record is
    /// never replaced by one of the same sequence, so the tag is fixed for its sequence.
    pub const fn rewinds(&self, earlier: &Outcome) -> bool {
        self.sequence <= earlier.sequence || self.generation <= earlier.generation
    }

    /// The request's failure, if it failed: its v2 status code.
    pub const fn failure(&self) -> Option<u16> {
        if self.status == STATUS_OK {
            None
        } else {
            Some(self.status)
        }
    }
}

/// An object as a result carries it (no name: the client named it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResultObject {
    pub dataset: u64,
    pub id: u64,
    pub epoch: u64,
    pub parent: u64,
    pub revision: u64,
    pub length: u64,
    pub kind: ObjectKind,
}

impl ResultObject {
    fn encode(info: &ObjectInfo) -> Vec<u8> {
        let mut out = Vec::with_capacity(RESULT_OBJECT_BYTES);
        for field in [
            info.dataset,
            info.id,
            info.epoch,
            info.parent,
            info.revision,
            info.length,
        ] {
            out.extend_from_slice(&field.to_le_bytes());
        }
        out.push(info.kind.code());
        out
    }

    /// The object at the start of a result: every success's result starts with one (a
    /// rename's is followed by a replaced flag u8 and the replaced ID and epoch, u64 each).
    pub fn decode(result: &[u8]) -> Option<Self> {
        let u64_at = |at: usize| -> Option<u64> {
            let mut out = [0u8; 8];
            out.copy_from_slice(result.get(at..at + 8)?);
            Some(u64::from_le_bytes(out))
        };
        let kind = match result.get(48)? {
            1 => ObjectKind::File,
            2 => ObjectKind::Folder,
            _ => return None,
        };
        Some(Self {
            dataset: u64_at(0)?,
            id: u64_at(8)?,
            epoch: u64_at(16)?,
            parent: u64_at(24)?,
            revision: u64_at(32)?,
            length: u64_at(40)?,
            kind,
        })
    }
}

/// One mutation of an operation: the object layer's operations, owned, so a transaction can be
/// rebuilt from them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mutation {
    CreateDataset {
        class: DatasetClass,
        owner: u64,
    },
    Create {
        scope: Scope,
        folder: u64,
        name: Vec<u8>,
        kind: ObjectKind,
        expected_revision: Option<u64>,
    },
    Remove {
        scope: Scope,
        folder: u64,
        name: Vec<u8>,
        expected_revision: Option<u64>,
    },
    Rename {
        from: Scope,
        from_parent: u64,
        from_name: Vec<u8>,
        to: Scope,
        to_parent: u64,
        to_name: Vec<u8>,
        replace: bool,
        expected_revision: Option<u64>,
    },
    /// `create_temporary` (#545): a file in `folder` with no name, bound to the request's
    /// session.
    CreateTemporary {
        scope: Scope,
        folder: u64,
    },
    /// `link` (#545): publishes the request's session's temporary `(file, epoch)` as `name` in
    /// `folder`, replacing exactly `expected_replaced` when given.
    Link {
        scope: Scope,
        file: u64,
        epoch: u64,
        folder: u64,
        name: Vec<u8>,
        expected_replaced: Option<(u64, u64)>,
    },
    /// `write_at` (#545: how a session fills its temporary; any file it reaches).
    Write {
        scope: Scope,
        file: u64,
        epoch: u64,
        offset: u64,
        data: Vec<u8>,
        expected_revision: Option<u64>,
    },
    /// `truncate`, added with `Write` (#544 item 14), so a file a client grows can always
    /// be cut back.
    Truncate {
        scope: Scope,
        file: u64,
        epoch: u64,
        length: u64,
        expected_revision: Option<u64>,
    },
}

impl Mutation {
    /// Checks that need no volume state: name lengths.
    fn check(&self) -> Result<(), ObjectError> {
        let names: [&[u8]; 2] = match self {
            Self::CreateDataset { .. }
            | Self::CreateTemporary { .. }
            | Self::Write { .. }
            | Self::Truncate { .. } => [&[0], &[0]],
            Self::Create { name, .. } | Self::Remove { name, .. } | Self::Link { name, .. } => {
                [name, name]
            }
            Self::Rename {
                from_name, to_name, ..
            } => [from_name, to_name],
        };
        if names
            .iter()
            .any(|name| name.is_empty() || name.len() > MAX_NAME_BYTES)
        {
            return Err(ObjectError::InvalidName);
        }
        Ok(())
    }

    fn apply(&self, writer: &mut ObjectWriter<'_>) -> Result<Vec<u8>, ObjectError> {
        match self {
            Self::CreateDataset { class, owner } => writer
                .create_dataset(*class, *owner)
                .map(|info| ResultObject::encode(&info)),
            Self::Create {
                scope,
                folder,
                name,
                kind,
                expected_revision,
            } => writer
                .create(scope, *folder, name, *kind, *expected_revision)
                .map(|info| ResultObject::encode(&info)),
            Self::Remove {
                scope,
                folder,
                name,
                expected_revision,
            } => writer
                .remove(scope, *folder, name, *expected_revision)
                .map(|info| ResultObject::encode(&info)),
            Self::Rename {
                from,
                from_parent,
                from_name,
                to,
                to_parent,
                to_name,
                replace,
                expected_revision,
            } => writer
                .rename(&Rename {
                    from: *from,
                    from_parent: *from_parent,
                    from_name,
                    to: *to,
                    to_parent: *to_parent,
                    to_name,
                    replace: *replace,
                    expected_revision: *expected_revision,
                })
                .map(|renamed| renamed_result(&renamed)),
            Self::CreateTemporary { scope, folder } => writer
                .create_temporary(scope, *folder)
                .map(|info| ResultObject::encode(&info)),
            Self::Link {
                scope,
                file,
                epoch,
                folder,
                name,
                expected_replaced,
            } => writer
                .link(scope, *file, *epoch, *folder, name, *expected_replaced)
                .map(|linked| renamed_result(&linked)),
            Self::Write {
                scope,
                file,
                epoch,
                offset,
                data,
                expected_revision,
            } => writer
                .write_at(scope, *file, *epoch, *offset, data, *expected_revision)
                .map(|info| ResultObject::encode(&info)),
            Self::Truncate {
                scope,
                file,
                epoch,
                length,
                expected_revision,
            } => writer
                .truncate(scope, *file, *epoch, *length, *expected_revision)
                .map(|info| ResultObject::encode(&info)),
        }
    }

    /// The payload bytes the mutation carries (a `Write`'s data): what the 64 KiB limits on a
    /// write and an operation count.
    fn payload(&self) -> usize {
        match self {
            Self::Write { data, .. } => data.len(),
            _ => 0,
        }
    }

    /// The client bytes the mutation holds on the heap (#731): a `Write`'s data and the name
    /// buffers of a create, remove, link or rename, each counted at its buffer's capacity,
    /// since the coordinator keeps the caller's buffer as given.
    fn held_bytes(&self) -> usize {
        match self {
            Self::Write { data, .. } => data.capacity(),
            Self::Create { name, .. } | Self::Remove { name, .. } | Self::Link { name, .. } => {
                name.capacity()
            }
            Self::Rename {
                from_name, to_name, ..
            } => from_name.capacity() + to_name.capacity(),
            Self::CreateDataset { .. } | Self::CreateTemporary { .. } | Self::Truncate { .. } => 0,
        }
    }
}

/// A rename's or a link's result: the object, then a replaced flag u8 and the replaced ID and
/// epoch (u64 each).
fn renamed_result(renamed: &Renamed) -> Vec<u8> {
    let mut out = ResultObject::encode(&renamed.object);
    let (flag, id, epoch) = match renamed.replaced {
        Some((id, epoch)) => (1u8, id, epoch),
        None => (0, 0, 0),
    };
    out.push(flag);
    out.extend_from_slice(&id.to_le_bytes());
    out.extend_from_slice(&epoch.to_le_bytes());
    out
}

/// An operation begun by [`Coordinator::begin`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperationId(pub u64);

/// What [`Coordinator::begin`] decided.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Begun {
    /// A new request: stage its mutations and commit it.
    Operation(OperationId),
    /// The session's latest sequence again, with the recorded tag: its recorded outcome,
    /// nothing run.
    Duplicate(Outcome),
    /// The sequence is used by another request: the latest sequence with another tag, or an
    /// older sequence. Nothing run, nothing written; `generation` is the generation of the
    /// session's record (non-zero), so the caller can say the sequence is used (#550).
    Used { generation: u64 },
}

/// How a request ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Disposition {
    /// Recorded in a durable generation: the outcome is the session's record.
    Durable(Outcome),
    /// Refused without a record: nothing of it was applied and its sequence was not used
    /// (the volume could not commit even its outcome record, or the object layer could not
    /// open the transaction).
    Refused(ObjectError),
    /// The commit's outcome is unknown (the writer was poisoned): reopen and inquire.
    Unknown,
}

/// One request's completion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Completion {
    pub operation: OperationId,
    pub session: SessionId,
    pub sequence: u64,
    pub disposition: Disposition,
}

/// A coordinator's bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoordinatorOptions {
    /// The most operations one group commit holds, 1 to [`MAX_GROUP_OPERATIONS`].
    pub max_group: usize,
    /// The most sessions counted at once, 1 to [`MAX_SESSIONS`].
    pub max_sessions: usize,
    /// The hard cap on the client bytes the coordinator holds (#545; names since #731): the
    /// `Write` data and the names of create, remove, rename and link mutations, at their
    /// buffers' capacity, staged in begun operations plus queued and not yet answered, at
    /// least [`MAX_IO_BYTES`]. Reserved at `stage` (past it the stage is refused with
    /// [`ObjectError::NoSpace`] and holds nothing), released on every exit; never exceeded.
    /// Default [`DEFAULT_HELD_PAYLOAD`] (a proposal for the owner).
    pub max_held_payload: usize,
    /// The most live temporaries one session may hold (#545), 1 to
    /// [`MAX_TEMPORARIES_LIMIT`]; counted from the durable records, so it holds across a
    /// same-boot `resume`. Default [`MAX_TEMPORARIES`].
    pub max_temporaries: usize,
    /// The most operations outstanding at once (#731): begun plus queued, not yet answered,
    /// 1 to [`MAX_OUTSTANDING_OPERATIONS`]. Past it `begin` refuses a new operation with
    /// [`ObjectError::NoSpace`] before anything is held (a duplicate or a used sequence is
    /// still answered from its record). The count is the begun and queued operations
    /// themselves, so it comes back on every exit an operation leaves by. Housekeeping
    /// (retirement, orphan cleanup, session ends) is not an operation and is not limited.
    /// `max_group` is separate: it limits how many queued operations one commit takes, not
    /// how many are queued. Default [`MAX_OUTSTANDING_OPERATIONS`], which changes nothing:
    /// one operation per admitted session was already the bound.
    pub max_outstanding: usize,
}

/// The highest, and default, [`CoordinatorOptions::max_outstanding`]: [`MAX_SESSIONS`], since
/// each admitted session has at most one operation outstanding and at most `MAX_SESSIONS`
/// sessions are admitted.
pub const MAX_OUTSTANDING_OPERATIONS: usize = MAX_SESSIONS;

/// The default hard cap on client bytes (write data and names) held by begun and queued
/// operations: 1 MiB.
pub const DEFAULT_HELD_PAYLOAD: usize = 1 << 20;
/// Consecutive idle housekeeping steps that may fail (a device error before writing, or
/// anything unclassified; never a refusal for space or budget, which only waits) before
/// housekeeping is suspended and the error reported by `Coordinator::housekeeping_failed`
/// (#545). Clients are not affected; a published client group lets it try again, and so does
/// `Coordinator::retry_suspended_housekeeping`, once (#729).
pub const HOUSEKEEPING_FAILURE_BOUND: u32 = 3;
/// The highest per-session limit of live temporaries a coordinator accepts.
pub const MAX_TEMPORARIES_LIMIT: usize = 64;

/// Pages kept for session abandonment (#717) per abandonment commit, on volumes of 64 MiB
/// and up (smaller ones keep less, below): a client group commit
/// that lowers S = free + retired may not leave S below twice the live commit floor plus
/// [`abandonment_reserve`] of the coordinator's temporary limit, and on those volumes only a
/// group of one delete may go that low (#723, [`DELETE_ONLY_PAGES`]). Abandonment, retirement,
/// orphan cleanup and `start_boot` keep the planner's rules unchanged and may spend it.
///
/// Derivation. One abandonment commit handles at most [`ORPHAN_BATCH`] temporaries and,
/// like every transaction, holds at most [`MAX_METADATA_PAGES`] new metadata pages, its pool
/// included, and it allocates no payload. So it consumes at most `M` = `MAX_METADATA_PAGES`
/// pages and lowers S by at most `M`. From S(N) >= 2 * floor + `M` it passes the planner's
/// three rules when the floor of N + 1 is no higher than that of N: rule 1,
/// F(N + 1) = S(N) - consumed >= 2 * floor >= floor; rule 2 (if it grows),
/// F(N + 1) >= 2 * floor >= 2 * [`MIN_NEXT_COMMIT_PAGES`] >= [`EMERGENCY_HEADROOM_PAGES`];
/// rule 3, S(N + 1) >= 2 * floor. A session at the limit `L` needs ceil(`L` /
/// [`ORPHAN_BATCH`]) such commits, hence [`abandonment_reserve`].
///
/// Smaller volumes keep less (owner decision, 2026-12-08): the base reserve is the smaller of
/// this bound and 1/[`RESERVE_VOLUME_DIVISOR`] of the volume's pages, the same 1.56% share
/// the bound is of a [`RESERVE_FULL_VOLUME_PAGES`] (64 MiB) volume. Nothing is stored on disk;
/// it is computed from the mounted volume's page count.
///
/// **The guarantee is conditional.** With the full reserve (volumes of
/// [`RESERVE_FULL_VOLUME_PAGES`] pages, 64 MiB, and up), one worst-case session end commits
/// IF all three hold:
///
/// 1. S >= 2 * floor + reserve when the end arrives. Client commits that lower S never take
///    it below that (one that does not lower S can still drain F(N): item 2), but the exempt
///    commits do, and nothing restores it until space is freed: a previous
///    session end (its tombstones and fences are permanent); after a reboot, a cleanup batch
///    that finds nothing fenced, which only abandons the earlier boot's temporaries (the first
///    one; beside enough fenced files a batch frees as many as it abandons, or its limit of
///    pages, #747: measured to cost a page or less in all, not proved);
///    retirement of outcome records; `start_boot`'s commit. A volume filled by an engine
///    before #717 can arrive below the reserve already; the storage service says so when it
///    starts ([`session_end_space`]), and the offline migration refuses such a target
///    ([`client_commit_space`]) (#722).
/// 2. F(N) can supply the abandonment's pages. A commit takes new pages from F(N) only, and
///    the reserve is counted in S; when F(N) is short, [`Coordinator::end_session`] publishes
///    one reclaim (R(N) into F) and retries once, when R(N) is not empty and no reclaim
///    already failed to help at this generation. What remains: the reclaim itself must pass
///    rule 1, and a second shortage in the same call is not retried.
/// 3. The floor does not rise between the last client commit and the end (`commit_floor`
///    can rise on a fragmented free tree).
///
/// Below 64 MiB nothing is proved: what the smaller reserve covers is measured only. Below
/// about 5 MiB (1,280 pages) the reserve is under what one end was measured to consume (17
/// to 20 pages for temporaries made together; 36 when they were spread among other files'
/// tombstones, see `docs/SLATEFS-CORE.md`, the #717 entry), so there is no guarantee and a session end
/// on a full volume can still be refused for space as before #717 (4 pages on a 256-page
/// volume). On every size, further ends rely on the cleanup after an end returning space
/// before the next one: measured, not proved.
pub const ABANDONMENT_RESERVE_PAGES: u64 = MAX_METADATA_PAGES;
/// The volume size, in pages, from which the base reserve is the whole of
/// [`ABANDONMENT_RESERVE_PAGES`]: 16,384 pages of 4 KiB, 64 MiB.
pub const RESERVE_FULL_VOLUME_PAGES: u64 = 16_384;
/// Below [`RESERVE_FULL_VOLUME_PAGES`], the base reserve is the volume's page count divided
/// by this: 64, so that 16,384 / 64 = [`ABANDONMENT_RESERVE_PAGES`] and the share is the same
/// on both sides of the threshold.
pub const RESERVE_VOLUME_DIVISOR: u64 = 64;
const _: () = assert!(2 * MIN_NEXT_COMMIT_PAGES >= EMERGENCY_HEADROOM_PAGES);
const _: () =
    assert!(RESERVE_FULL_VOLUME_PAGES / RESERVE_VOLUME_DIVISOR == ABANDONMENT_RESERVE_PAGES);

/// Pages only deletes may use (#723, owner decision of 2026-12-22), on volumes of
/// [`RESERVE_FULL_VOLUME_PAGES`] and up; smaller ones keep none. A client group commit that
/// lowers S must leave them above [`abandonment_reserve`], unless the group is exactly one
/// request and that request is exactly one [`Mutation::Remove`]: that one stops at the
/// reserve itself, as before #723. So on a volume that writes have filled, a large file, whose
/// delete frees nothing in its own commit, can still be deleted. Session ends and
/// housekeeping may spend them, as they may spend the reserve.
///
/// Derivation (argued, not proved). One unlink needs at most 20 pages, and a commit floor
/// that steps from 32 to 40 raises the bound by 16: 36 for one worst case. 64 covers three
/// without a floor step. They can run out (`docs/SLATEFS-CORE.md`, the #723 entry).
pub const DELETE_ONLY_PAGES: u64 = 64;

/// The reserve for session ends (#717) of a coordinator on a volume of `page_count` pages,
/// with temporary limit `max_temporaries`, which no client commit may spend:
/// min([`ABANDONMENT_RESERVE_PAGES`], `page_count` / [`RESERVE_VOLUME_DIVISOR`]) for each
/// abandonment commit a session at that limit needs (on 64 MiB and up: 256 pages at the
/// default 16, 1,024 at [`MAX_TEMPORARIES_LIMIT`]).
pub const fn abandonment_reserve(page_count: u64, max_temporaries: usize) -> u64 {
    let base = page_count / RESERVE_VOLUME_DIVISOR;
    let base = if base < ABANDONMENT_RESERVE_PAGES {
        base
    } else {
        ABANDONMENT_RESERVE_PAGES
    };
    let commits = max_temporaries.div_ceil(ORPHAN_BATCH) as u64;
    commits.saturating_mul(base)
}

/// What a client commit that lowers S keeps above twice the floor, unless it is a single
/// delete: [`abandonment_reserve`], and [`DELETE_ONLY_PAGES`] on volumes of
/// [`RESERVE_FULL_VOLUME_PAGES`] and up.
pub const fn client_reserve(page_count: u64, max_temporaries: usize) -> u64 {
    let deletes = if page_count >= RESERVE_FULL_VOLUME_PAGES {
        DELETE_ONLY_PAGES
    } else {
        0
    };
    abandonment_reserve(page_count, max_temporaries).saturating_add(deletes)
}

/// A volume's space against a requirement that keeps session ends possible (#722), in pages.
/// Which requirement depends on who made it: [`session_end_space`] (condition 1 of
/// [`ABANDONMENT_RESERVE_PAGES`]; the service's start notice) or [`client_commit_space`] (that
/// and the pages for deletes; the offline migration). They differ from 64 MiB up only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionEndSpace {
    /// S: free pages plus retired ones.
    pub available: u64,
    /// Twice the live commit floor plus [`abandonment_reserve`] or [`client_reserve`].
    pub required: u64,
}

impl SessionEndSpace {
    pub const fn is_met(self) -> bool {
        self.available >= self.required
    }

    /// Pages missing; 0 when the requirement is met.
    pub const fn shortfall(self) -> u64 {
        self.required.saturating_sub(self.available)
    }
}

/// Whether `state` has the space a coordinator with temporary limit `max_temporaries` keeps
/// for session ends. Reads only what the state holds. The bound is the one the planner holds
/// that coordinator's single deletes to (`least_reclaimable`), and other client commits stop
/// no lower, so no client commit that lowers S leaves a state for which this is not met.
pub const fn session_end_space(state: &AllocatorState, max_temporaries: usize) -> SessionEndSpace {
    space_against(
        state,
        abandonment_reserve(state.page_count(), max_temporaries),
    )
}

/// Whether `state` has the space for session ends and for deletes (#723): the bound the
/// planner holds that coordinator's client commits to, single deletes excepted.
pub const fn client_commit_space(
    state: &AllocatorState,
    max_temporaries: usize,
) -> SessionEndSpace {
    space_against(state, client_reserve(state.page_count(), max_temporaries))
}

const fn space_against(state: &AllocatorState, reserve: u64) -> SessionEndSpace {
    let counters = state.counters();
    SessionEndSpace {
        available: counters.free.saturating_add(counters.retired),
        required: least_reclaimable(state.commit_floor(), reserve),
    }
}

impl Default for CoordinatorOptions {
    fn default() -> Self {
        Self {
            max_group: MAX_GROUP_OPERATIONS,
            max_sessions: MAX_SESSIONS,
            max_held_payload: DEFAULT_HELD_PAYLOAD,
            max_temporaries: MAX_TEMPORARIES,
            max_outstanding: MAX_OUTSTANDING_OPERATIONS,
        }
    }
}

/// Deliberate faults for negative controls (tests only, behind `test-hooks`).
#[cfg(feature = "test-hooks")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CoordinatorFaults {
    /// Commits write no outcome records.
    pub skip_outcome_records: bool,
    /// `start_boot` keeps the boot epoch.
    pub keep_boot_epoch: bool,
    /// An operation that fails after it wrote is not cut out: the group commits with its
    /// earlier mutations.
    pub no_rebuild: bool,
    /// Object-layer faults armed on the writer while this session's operations run (for
    /// failures after a write, such as `ObjectFaults::fail_after_fence`).
    pub object_faults: Option<(SessionId, ObjectFaults)>,
    /// This session's operation fails with `TooLarge` before writing whenever it is not first
    /// in its transaction (a budget refusal that depends on the members before it).
    pub budget_refused_unless_first: Option<SessionId>,
    /// Retirement also removes the previous boot's records.
    pub retire_previous_boot: bool,
    /// Every orphan cleanup batch is refused for space before writing, as the planner's
    /// `NoSpace` refuses a batch on a full volume (#545).
    pub cleanup_refused_for_space: bool,
    /// The same for every retirement batch (#742).
    pub retirement_refused_for_space: bool,
    /// Every orphan cleanup batch fails before writing, as a device read error makes it (#742).
    pub cleanup_fails: bool,
    /// The same for every retirement batch (#742).
    pub retirement_fails: bool,
    /// Negative control (#717): client commits keep no abandonment reserve.
    pub no_abandonment_reserve: bool,
    /// Negative control (#723): client commits keep no pages for deletes, the rule before it.
    pub no_delete_only_pages: bool,
    /// The first abandonment commit of every `end_session` call is refused for space before
    /// writing, as the planner refuses one whose pages F(N) cannot supply (#717), so the
    /// reclaim-and-retry path runs.
    pub abandonment_refused_for_space: bool,
    /// Every abandonment commit is refused for space before writing: a volume where session
    /// ends stay refused (S below twice the floor), for the bound on futile reclaims (#717).
    pub abandonment_always_refused_for_space: bool,
    /// Negative control (#718): the open-time pass accepts records of an epoch above the
    /// volume record's boot epoch.
    pub skip_outcome_epoch_check: bool,
    /// Negative control (#718): the open also reads every outcome record's session into
    /// memory, as the open before #718 did (held until the open returns).
    pub load_every_outcome_record: bool,
    /// The heap cannot give the session sets' room (#718): the open is refused `NoSpace`, as a
    /// failed reservation is.
    pub refuse_session_room: bool,
    /// Negative control (#747): cleanup abandons every temporary of earlier boots before it
    /// frees anything (`ObjectFaults::abandon_before_freeing`), the order before.
    pub abandon_before_freeing: bool,
    /// Negative control (#742): cleanup runs only when retirement has nothing to commit, the
    /// order before.
    pub retire_before_cleanup: bool,
}

#[cfg(not(feature = "test-hooks"))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct CoordinatorFaults;

#[cfg(feature = "test-hooks")]
impl CoordinatorFaults {
    const fn skips_records(self) -> bool {
        self.skip_outcome_records
    }
    const fn keeps_boot_epoch(self) -> bool {
        self.keep_boot_epoch
    }
    const fn skips_rebuild(self) -> bool {
        self.no_rebuild
    }
    fn budget_refused(self, session: &SessionId, index: usize) -> bool {
        index > 0 && self.budget_refused_unless_first.as_ref() == Some(session)
    }
    const fn retires_previous(self) -> bool {
        self.retire_previous_boot
    }
    const fn cleanup_refused_for_space(self) -> bool {
        self.cleanup_refused_for_space
    }
    const fn retirement_refused_for_space(self) -> bool {
        self.retirement_refused_for_space
    }
    const fn cleanup_fails(self) -> bool {
        self.cleanup_fails
    }
    const fn retirement_fails(self) -> bool {
        self.retirement_fails
    }
    const fn drops_abandonment_reserve(self) -> bool {
        self.no_abandonment_reserve
    }
    const fn drops_delete_only_pages(self) -> bool {
        self.no_delete_only_pages
    }
    const fn abandonment_refused_for_space(self) -> bool {
        self.abandonment_refused_for_space
    }
    const fn abandonment_always_refused_for_space(self) -> bool {
        self.abandonment_always_refused_for_space
    }
    const fn skips_epoch_check(self) -> bool {
        self.skip_outcome_epoch_check
    }
    const fn loads_every_record(self) -> bool {
        self.load_every_outcome_record
    }
    const fn refuses_session_room(self) -> bool {
        self.refuse_session_room
    }
    const fn retires_first(self) -> bool {
        self.retire_before_cleanup
    }
}

#[cfg(not(feature = "test-hooks"))]
impl CoordinatorFaults {
    const fn skips_records(self) -> bool {
        false
    }
    const fn keeps_boot_epoch(self) -> bool {
        false
    }
    const fn skips_rebuild(self) -> bool {
        false
    }
    fn budget_refused(self, _: &SessionId, _: usize) -> bool {
        false
    }
    const fn retires_previous(self) -> bool {
        false
    }
    const fn cleanup_refused_for_space(self) -> bool {
        false
    }
    const fn retirement_refused_for_space(self) -> bool {
        false
    }
    const fn cleanup_fails(self) -> bool {
        false
    }
    const fn retirement_fails(self) -> bool {
        false
    }
    const fn drops_abandonment_reserve(self) -> bool {
        false
    }
    const fn drops_delete_only_pages(self) -> bool {
        false
    }
    const fn abandonment_refused_for_space(self) -> bool {
        false
    }
    const fn abandonment_always_refused_for_space(self) -> bool {
        false
    }
    const fn skips_epoch_check(self) -> bool {
        false
    }
    const fn loads_every_record(self) -> bool {
        false
    }
    const fn refuses_session_room(self) -> bool {
        false
    }
    const fn retires_first(self) -> bool {
        false
    }
}

#[cfg_attr(
    not(feature = "test-hooks"),
    allow(clippy::default_constructed_unit_structs)
)]
fn no_faults() -> CoordinatorFaults {
    CoordinatorFaults::default()
}

/// A coordinator that could not open: why, and the volume back.
pub struct OpenError<D> {
    pub error: ObjectError,
    /// Boxed: a mounted volume is large, and the error travels in every open's `Result`.
    pub volume: Box<Volume<D>>,
}

impl<D> OpenError<D> {
    fn new(error: ObjectError, volume: Volume<D>) -> Self {
        Self {
            error,
            volume: Box::new(volume),
        }
    }
}

impl<D> fmt::Debug for OpenError<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenError")
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Session {
    /// The latest recorded sequence (0: none yet).
    latest: u64,
    outstanding: Option<OperationId>,
}

/// The admitted sessions, sorted by ID with no duplicates, found by binary search (#711): a
/// sorted `Vec` rather than a `BTreeMap`. Inserting and removing move the entries after the
/// slot, which stays cheap while the set is small. `admit` counts a new session against
/// `max_sessions` (at most [`MAX_SESSIONS`]) but lets in, without the count, a session that
/// already has a durable outcome record of this boot; so the coordinator's own bound is the
/// larger of `max_sessions` and this boot's durable sessions. The storage service caps the
/// sessions it admits at `MAX_SESSIONS` before it calls `admit` (its `holders` check). Above
/// the bound inserts only get slower; the result is the same.
#[derive(Debug, Default)]
struct Sessions(Vec<(SessionId, Session)>);

impl Sessions {
    /// The slot of `session`, or where it would go.
    fn at(&self, session: &SessionId) -> Result<usize, usize> {
        self.0.binary_search_by(|(id, _)| id.cmp(session))
    }

    fn get(&self, session: &SessionId) -> Option<&Session> {
        self.at(session).ok().map(|at| &self.0[at].1)
    }

    fn get_mut(&mut self, session: &SessionId) -> Option<&mut Session> {
        self.at(session).ok().map(|at| &mut self.0[at].1)
    }

    fn contains_key(&self, session: &SessionId) -> bool {
        self.at(session).is_ok()
    }

    /// Adds `session`, or replaces its value if present (as `BTreeMap::insert` does). The
    /// capacity grows within [`MAX_SESSIONS`] ([`grow_within`], #718).
    fn insert(&mut self, session: SessionId, value: Session) {
        match self.at(&session) {
            Ok(at) => self.0[at].1 = value,
            Err(at) => {
                grow_within(&mut self.0, MAX_SESSIONS);
                self.0.insert(at, (session, value));
            }
        }
    }

    /// Removes `session`, giving spare memory back as sessions go ([`give_back_spare`]): the
    /// removal never fails or aborts for want of memory, as a map's could not.
    fn remove(&mut self, session: &SessionId) {
        if let Ok(at) = self.at(session) {
            self.0.remove(at);
            give_back_spare(&mut self.0);
        }
    }

    /// The sessions in ID order.
    fn keys(&self) -> impl Iterator<Item = &SessionId> {
        self.0.iter().map(|(id, _)| id)
    }
}

/// Session IDs, sorted with no duplicates, found by binary search (#718, as [`Sessions`] for
/// #711): the coordinator's sets of recorded and of ended sessions, which were `BTreeSet`s.
/// Each is reserved once at its bound when the coordinator opens ([`SessionSet::reserved`])
/// and never grows or shrinks after: inserting never allocates (a full set refuses) and
/// removing never allocates or frees. A read-only coordinator's sets have no room at all. Growing and shrinking them as sessions came
/// and went left more holes in the service's first-fit heap than the sets they replace (the
/// #719 stress test's churn), so their capacity is fixed: 16 bytes an entry.
#[derive(Debug, Default)]
struct SessionSet(Vec<SessionId>);

impl SessionSet {
    /// An empty set holding room for exactly `bound` sessions, reserved fallibly: refused
    /// ([`ObjectError::NoSpace`]) when the heap cannot give it, so the coordinator does not
    /// open.
    fn reserved(bound: usize) -> Result<Self, ObjectError> {
        let mut set = Self::default();
        set.0
            .try_reserve_exact(bound)
            .map_err(|_| ObjectError::NoSpace)?;
        Ok(set)
    }

    fn contains(&self, session: &SessionId) -> bool {
        self.0.binary_search(session).is_ok()
    }

    fn len(&self) -> usize {
        self.0.len()
    }

    /// The sessions in ID order.
    fn iter(&self) -> impl Iterator<Item = &SessionId> {
        self.0.iter()
    }

    /// Adds `session` (nothing if present) into the room reserved for it; never allocates. A
    /// full set, and a set with no room (a read-only coordinator's), refuses
    /// ([`ObjectError::NoSpace`]) and is left as it was: the bound holds in every build.
    fn insert(&mut self, session: SessionId) -> Result<(), ObjectError> {
        match self.0.binary_search(&session) {
            Ok(_) => Ok(()),
            Err(_) if self.is_full() => Err(ObjectError::NoSpace),
            Err(at) => {
                self.0.insert(at, session);
                Ok(())
            }
        }
    }

    /// Whether one more session would not fit the reserved room.
    fn is_full(&self) -> bool {
        self.0.len() >= self.0.capacity()
    }

    /// Removes `session`; whether it was there. The room stays reserved: nothing is allocated
    /// or freed.
    fn remove(&mut self, session: &SessionId) -> bool {
        match self.0.binary_search(session) {
            Ok(at) => {
                self.0.remove(at);
                true
            }
            Err(_) => false,
        }
    }
}

#[derive(Clone, Debug)]
struct Pending {
    operation: OperationId,
    session: SessionId,
    sequence: u64,
    tag: RequestTag,
    mutations: Vec<Mutation>,
}

impl Pending {
    /// The `Write` payload bytes the operation carries.
    fn payload(&self) -> usize {
        self.mutations.iter().map(Mutation::payload).sum()
    }

    /// The client bytes (data and names) the operation holds, as `stage` counted them.
    fn held_bytes(&self) -> usize {
        self.mutations.iter().map(Mutation::held_bytes).sum()
    }
}

/// What one housekeeping batch came to.
enum Housework {
    /// It committed, found nothing to do, or stopped the coordinator (poisoned, failed closed):
    /// the state says why.
    Done,
    /// Every size was refused before writing, with this error (not space or budget).
    Failed(ObjectError),
    /// Every size was refused for space or the transaction budget: wait.
    Blocked(ObjectError),
    /// There was no such work.
    Idle,
}

/// What one attempt at a group's transaction came to.
enum Attempt {
    /// Published (or, only under a negative control, unchanged) as `generation`.
    Committed {
        generation: u64,
        results: Vec<Result<Vec<u8>, ObjectError>>,
        /// Whether a member wrote a kind 1 orphan record (a large unlink, #545).
        orphaned: bool,
    },
    /// The operation at `index` failed after it wrote, or was refused for the budget: discard
    /// and rebuild, deferring it and those after it when `defer`, else recording its failure.
    Rebuild {
        index: usize,
        error: ObjectError,
        defer: bool,
    },
    /// Refused before anything was written.
    Refused(ObjectError),
    /// The object layer refused to open the transaction: every member is refused.
    NotOpened(ObjectError),
    /// The alias state was found damaged (#706), before anything was written.
    AliasDamage,
    /// The writes started and failed: the outcome is unknown.
    Poisoned,
}

/// Why a coordinator failed closed.
#[derive(Clone, Copy, Debug)]
struct FailedClosed {
    error: ObjectError,
    /// The alias records are damaged or could not be read (#706); otherwise the orphan state is
    /// inconsistent (#545).
    aliases: bool,
}

impl FailedClosed {
    const ALIASES: Self = Self {
        error: ObjectError::Corrupt,
        aliases: true,
    };
}

/// The serial commit coordinator (see the module notes).
pub struct Coordinator<D, N> {
    volume: Volume<D>,
    names: N,
    boot_epoch: u64,
    writable: bool,
    options: CoordinatorOptions,
    sessions: Sessions,
    /// This boot's sessions with an outcome record in the current generation (#718: no other
    /// boot's): at most [`MAX_SESSIONS`], since the open-time pass refuses an epoch with more
    /// and `admit` counts every one of them; reserved at that bound when the coordinator opens
    /// (16,384 bytes) and never regrown or shrunk.
    durable: SessionSet,
    /// Sessions ended in this coordinator's life whose outcome record is not removed yet:
    /// never admitted again meanwhile. A session leaves when its record is removed (and one
    /// without a record never enters); after that the kernel's contract (a session number is
    /// never reused and an ended session sends nothing) is what keeps it out (#550). At most
    /// `MAX_ENDED`: this boot's are recorded sessions, and earlier boots' are capped by
    /// `end_session`; reserved at that bound when the coordinator opens (32,768 bytes).
    retired: SessionSet,
    /// Records of boots older than the kept ones still on the volume (#718): counted by the
    /// open-time pass, lowered by each published retirement batch, which reads them from the
    /// volume; never loaded.
    backlog: usize,
    /// The oldest boot epoch whose records are kept: the previous boot's (this boot's under
    /// the `retire_previous_boot` fault).
    keep_from: u64,
    /// Ended sessions whose end is complete (abandonment durable, record removed), not yet
    /// taken by [`Coordinator::take_released`].
    released: Vec<SessionId>,
    /// Begun operations, in `OperationId` order (IDs are handed out increasing and pushed at
    /// the end, as a map keyed by ID would iterate them), found linearly (#711): at most one
    /// per admitted session (`begin` refuses a session with one outstanding), so no more than
    /// the admitted sessions: the larger of `max_sessions` (at most [`MAX_SESSIONS`]) and this
    /// boot's durable sessions, which `admit` lets in without the count; the storage service
    /// caps the sessions it admits at `MAX_SESSIONS`. Above that a find only gets slower; the
    /// result is the same.
    building: Vec<Pending>,
    queue: VecDeque<Pending>,
    next_operation: u64,
    poisoned: bool,
    faults: CoordinatorFaults,
    /// Whether orphan cleanup (#545) may have work: set at open when the volume holds an
    /// eligible orphan, and whenever a commit wrote a kind 1 record (a large unlink or an
    /// abandonment); cleared when a cleanup batch finds nothing left.
    orphans_waiting: bool,
    /// The volume generation at which a session end's reclaim did not help (the retry after
    /// it, or the reclaim itself, was refused for space, #717): no end reclaims again until
    /// something else advances the generation.
    futile_reclaim: Option<u64>,
    /// Client bytes held (write data and names, #731): staged in begun operations plus queued
    /// and not yet answered.
    held_payload: usize,

    /// Set when cleanup or a session end found the orphan state inconsistent (#545), or
    /// anything the alias state damaged (#706): the coordinator then fails closed.
    cleanup_error: Option<FailedClosed>,
    /// Answers of the operations a fail-closed coordinator refused, returned by the next
    /// `run` or `run_once`.
    stranded: Vec<Completion>,
    /// Consecutive idle housekeeping steps that committed nothing while work was pending.
    housekeeping_failures: u32,
    /// Why housekeeping waits, while its last attempt was refused for space or budget.
    housekeeping_blocked: Option<ObjectError>,
    /// Why housekeeping is suspended, after a run of non-space failures.
    housekeeping_failed: Option<ObjectError>,
    /// Whose turn it is when retirement and orphan cleanup both have work (#742): cleanup's, or
    /// retirement's.
    cleanup_next: bool,
}

impl<D, N> fmt::Debug for Coordinator<D, N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Coordinator")
            .field("boot_epoch", &self.boot_epoch)
            .field("writable", &self.writable)
            .field("queued", &self.queue.len())
            .field("poisoned", &self.poisoned)
            .finish_non_exhaustive()
    }
}

impl<D: BlockDevice, N: NameCheck> Coordinator<D, N> {
    /// A new boot: advances the durable boot epoch by one in a commit of its own, before any
    /// session can be admitted. Refused on a read-only volume ([`ObjectError::Unsupported`],
    /// nothing written) and on a volume without [`INCOMPAT_OUTCOME_RECORDS`].
    pub fn start_boot(
        volume: Volume<D>,
        names: N,
        options: CoordinatorOptions,
    ) -> Result<Self, OpenError<D>> {
        Self::start_boot_inner(volume, names, options, no_faults())
    }

    /// [`Coordinator::start_boot`] with deliberate faults armed (tests only).
    #[cfg(feature = "test-hooks")]
    pub fn start_boot_with_faults(
        volume: Volume<D>,
        names: N,
        options: CoordinatorOptions,
        faults: CoordinatorFaults,
    ) -> Result<Self, OpenError<D>> {
        Self::start_boot_inner(volume, names, options, faults)
    }

    fn start_boot_inner(
        mut volume: Volume<D>,
        names: N,
        options: CoordinatorOptions,
        faults: CoordinatorFaults,
    ) -> Result<Self, OpenError<D>> {
        if let Err(error) = check_writer(&volume, &options) {
            return Err(OpenError::new(error, volume));
        }
        // The orphan and alias states are checked before anything is written (#550, #706): an
        // inconsistent one opens the coordinator failed closed at the volume's current boot
        // epoch, with no epoch commit.
        let inconsistent = match check_open_state(&mut volume, &names) {
            Ok(found) => found,
            Err(error) => return Err(OpenError::new(error, volume)),
        };
        let record = volume.volume_record();
        if inconsistent.is_some() {
            let epoch = record.boot_epoch;
            let scan = match scan_for_open(&mut volume, epoch, faults, true) {
                Ok(scan) => scan,
                Err(error) => return Err(OpenError::new(error, volume)),
            };
            return Self::open(
                volume,
                names,
                options,
                epoch,
                true,
                faults,
                inconsistent,
                scan,
            );
        }
        let next = match record.boot_epoch.checked_add(1) {
            Some(next) => next,
            None => return Err(OpenError::new(ObjectError::NoSpace, volume)),
        };
        let keep = faults.keeps_boot_epoch();
        // The outcome records are checked before the epoch's commit (#718): a refusal writes
        // nothing.
        let scan = match scan_for_open(
            &mut volume,
            if keep { record.boot_epoch } else { next },
            faults,
            true,
        ) {
            Ok(scan) => scan,
            Err(error) => return Err(OpenError::new(error, volume)),
        };
        let boot_epoch = if keep {
            record.boot_epoch
        } else {
            let advanced = volume.commit(|tx| {
                let mut record = tx.volume_record();
                record.boot_epoch = next;
                tx.set_volume_record(record)
            });
            match advanced {
                Ok(Committed::Published { .. }) => next,
                Ok(Committed::Unchanged { .. }) => {
                    return Err(OpenError::new(ObjectError::Corrupt, volume))
                }
                Err(error) => {
                    let error = if volume.is_poisoned() {
                        ObjectError::UnknownOutcome
                    } else {
                        error.into()
                    };
                    return Err(OpenError::new(error, volume));
                }
            }
        };
        Self::open(volume, names, options, boot_epoch, true, faults, None, scan)
    }

    /// A same-boot service restart: keeps the boot epoch, which must be the volume record's
    /// (else [`ObjectError::Stale`]), and writes nothing. Sessions are admitted again; their
    /// sequences continue from their outcome records.
    pub fn resume(
        volume: Volume<D>,
        names: N,
        options: CoordinatorOptions,
        boot_epoch: u64,
    ) -> Result<Self, OpenError<D>> {
        Self::resume_inner(volume, names, options, boot_epoch, no_faults())
    }

    /// [`Coordinator::resume`] with deliberate faults armed (tests only).
    #[cfg(feature = "test-hooks")]
    pub fn resume_with_faults(
        volume: Volume<D>,
        names: N,
        options: CoordinatorOptions,
        boot_epoch: u64,
        faults: CoordinatorFaults,
    ) -> Result<Self, OpenError<D>> {
        Self::resume_inner(volume, names, options, boot_epoch, faults)
    }

    fn resume_inner(
        mut volume: Volume<D>,
        names: N,
        options: CoordinatorOptions,
        boot_epoch: u64,
        faults: CoordinatorFaults,
    ) -> Result<Self, OpenError<D>> {
        if let Err(error) = check_writer(&volume, &options) {
            return Err(OpenError::new(error, volume));
        }
        let record = volume.volume_record();
        if record.boot_epoch != boot_epoch || boot_epoch == 0 {
            return Err(OpenError::new(ObjectError::Stale, volume));
        }
        let inconsistent = match check_open_state(&mut volume, &names) {
            Ok(found) => found,
            Err(error) => return Err(OpenError::new(error, volume)),
        };
        let scan = match scan_for_open(&mut volume, boot_epoch, faults, true) {
            Ok(scan) => scan,
            Err(error) => return Err(OpenError::new(error, volume)),
        };
        Self::open(
            volume,
            names,
            options,
            boot_epoch,
            true,
            faults,
            inconsistent,
            scan,
        )
    }

    /// A coordinator that never writes: no boot epoch advance, no session admitted; reads and
    /// inquiries only.
    pub fn read_only(volume: Volume<D>, names: N) -> Result<Self, OpenError<D>> {
        Self::read_only_inner(volume, names, no_faults())
    }

    /// [`Coordinator::read_only`] with deliberate faults armed (tests only).
    #[cfg(feature = "test-hooks")]
    pub fn read_only_with_faults(
        volume: Volume<D>,
        names: N,
        faults: CoordinatorFaults,
    ) -> Result<Self, OpenError<D>> {
        Self::read_only_inner(volume, names, faults)
    }

    fn read_only_inner(
        mut volume: Volume<D>,
        names: N,
        faults: CoordinatorFaults,
    ) -> Result<Self, OpenError<D>> {
        let boot_epoch = volume.volume_record().boot_epoch;
        let inconsistent = match check_open_state(&mut volume, &names) {
            Ok(found) => found,
            Err(error) => return Err(OpenError::new(error, volume)),
        };
        let scan = match scan_for_open(&mut volume, boot_epoch, faults, false) {
            Ok(scan) => scan,
            Err(error) => return Err(OpenError::new(error, volume)),
        };
        Self::open(
            volume,
            names,
            CoordinatorOptions::default(),
            boot_epoch,
            false,
            faults,
            inconsistent,
            scan,
        )
    }

    /// Opens on a volume whose orphan and alias states `check_open_state` judged (`inconsistent`
    /// opens it failed closed, [`Coordinator::cleanup_error`], before anyone is admitted) and
    /// whose outcome records `scan_for_open` passed, for `boot_epoch`, with the session sets it
    /// reserved and filled before anything was written: only this boot's recorded sessions
    /// are held (#718), at most `MAX_SESSIONS` (the pass refused more).
    #[allow(clippy::too_many_arguments)]
    fn open(
        mut volume: Volume<D>,
        names: N,
        options: CoordinatorOptions,
        boot_epoch: u64,
        writable: bool,
        faults: CoordinatorFaults,
        inconsistent: Option<FailedClosed>,
        scan: OpenScan,
    ) -> Result<Self, OpenError<D>> {
        // Negative control only: what the open before #718 held, every record's session.
        if faults.loads_every_record() {
            match every_session(&mut volume) {
                Ok(every) => drop(every),
                Err(error) => return Err(OpenError::new(error, volume)),
            }
        }
        // Mount-time cleanup (#545): every temporary of an earlier boot is abandoned, since
        // its session can never be admitted again; unlinked files are always eligible.
        let orphans_waiting = if inconsistent.is_some() {
            false
        } else {
            match has_eligible_orphans(&mut volume, boot_epoch) {
                Ok(waiting) => waiting,
                Err(error) => return Err(OpenError::new(error, volume)),
            }
        };
        Ok(Self {
            volume,
            names,
            boot_epoch,
            writable,
            options,
            sessions: Sessions::default(),
            durable: scan.durable,
            retired: scan.retired,
            backlog: scan.backlog,
            keep_from: scan.keep_from,
            released: Vec::new(),
            building: Vec::new(),
            queue: VecDeque::new(),
            next_operation: 1,
            poisoned: false,
            faults,
            orphans_waiting,
            futile_reclaim: None,
            held_payload: 0,
            cleanup_error: inconsistent,
            stranded: Vec::new(),
            housekeeping_failures: 0,
            housekeeping_blocked: None,
            housekeeping_failed: None,
            cleanup_next: false,
        })
    }

    /// Arms deliberate faults (negative controls only).
    #[cfg(feature = "test-hooks")]
    pub fn inject_faults(&mut self, faults: CoordinatorFaults) {
        self.faults = faults;
    }

    /// The volume, mutably, under a live coordinator (tests only: to plant raw records the
    /// coordinator must refuse).
    #[cfg(feature = "test-hooks")]
    pub fn volume_mut(&mut self) -> &mut Volume<D> {
        &mut self.volume
    }

    /// The boot epoch sessions must carry.
    pub const fn boot_epoch(&self) -> u64 {
        self.boot_epoch
    }

    pub const fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    pub const fn is_writable(&self) -> bool {
        self.writable
    }

    /// Operations queued and not yet answered.
    pub fn queued(&self) -> usize {
        self.queue.len()
    }

    /// Operations outstanding (#731): begun plus queued, not yet answered; never above
    /// `max_outstanding`, except transiently after the test-only `set_max_outstanding` lowers
    /// it below what is outstanding (an operation being committed is taken from the queue
    /// only within `run_once`, which answers it or puts it back before returning).
    pub fn outstanding(&self) -> usize {
        self.building.len() + self.queue.len()
    }

    /// Sets `max_outstanding` on a running coordinator (tests only: the service's stress test
    /// measures the coordinator's maximum workload on the service's own coordinator). The
    /// range is `check_writer`'s; a value below the operations outstanding now only refuses
    /// new ones.
    #[cfg(feature = "test-hooks")]
    pub fn set_max_outstanding(&mut self, max_outstanding: usize) -> Result<(), ObjectError> {
        if !(1..=MAX_OUTSTANDING_OPERATIONS).contains(&max_outstanding) {
            return Err(ObjectError::InvalidName);
        }
        self.options.max_outstanding = max_outstanding;
        Ok(())
    }

    /// Whether this coordinator admitted `session` and it has not ended: [`Coordinator::read_as`]
    /// answers for it.
    pub fn is_admitted(&self, session: &SessionId) -> bool {
        self.sessions.contains_key(session) && !self.retired.contains(session)
    }

    /// Sessions counted against the bound: with an outcome record, or admitted.
    pub fn sessions_counted(&self) -> usize {
        // Counted without collecting a set (which links a slice sort, #711): each durable
        // session (only this boot's are held, #718), then each admitted one of this boot
        // without a record.
        let current = |session: &&SessionId| session.boot_epoch() == self.boot_epoch;
        let admitted = self
            .sessions
            .keys()
            .filter(current)
            .filter(|session| !self.durable.contains(session))
            .count();
        self.durable.len() + admitted
    }

    /// Whether the bound on sessions refuses `session`: it is neither recorded nor admitted, and
    /// as many as the bound allows are. [`Coordinator::admit`] gives [`ObjectError::NoSpace`] for
    /// this alone, and a caller that must tell it from a full volume asks here.
    pub fn admission_full(&self, session: &SessionId) -> bool {
        !self.durable.contains(session)
            && !self.sessions.contains_key(session)
            && self.sessions_counted() >= self.options.max_sessions
    }

    /// Records of boots older than the previous one still on the volume (#718): counted when
    /// the coordinator opened and lowered by each published retirement batch. The storage
    /// service reports it above [`BACKLOG_NOTICE_RECORDS`].
    pub const fn retirement_backlog(&self) -> usize {
        self.backlog
    }

    /// The volume's current space against what session ends need at this coordinator's
    /// temporary limit (#722).
    pub const fn session_end_space(&self) -> SessionEndSpace {
        session_end_space(self.volume.allocator(), self.options.max_temporaries)
    }

    /// Fills the recorded set's remaining room with sessions no request uses (epoch
    /// `u64::MAX`), so the next commit finds it full (tests only, #718: no production path can
    /// fill it past the sessions `admit` counted).
    #[cfg(feature = "test-hooks")]
    pub fn fill_recorded_set(&mut self) {
        let mut number = 0;
        while !self.durable.is_full() {
            let _ = self.durable.insert(SessionId::new(u64::MAX, number));
            number += 1;
        }
    }

    /// The session vectors' lengths and capacities, `(name, length, capacity)` (tests only,
    /// #718): the admitted sessions grow within [`MAX_SESSIONS`]; the durable set holds
    /// exactly [`MAX_SESSIONS`] of room and the ended set twice that, from the open on.
    #[cfg(feature = "test-hooks")]
    pub fn session_vectors(&self) -> [(&'static str, usize, usize); 3] {
        [
            (
                "sessions",
                self.sessions.0.len(),
                self.sessions.0.capacity(),
            ),
            ("durable", self.durable.0.len(), self.durable.0.capacity()),
            ("ended", self.retired.0.len(), self.retired.0.capacity()),
        ]
    }

    pub const fn volume(&self) -> &Volume<D> {
        &self.volume
    }

    /// The volume and the name check, giving up the coordinator (to reopen a poisoned volume
    /// and [`Coordinator::resume`]).
    pub fn into_parts(self) -> (Volume<D>, N) {
        (self.volume, self.names)
    }

    fn check_live(&self) -> Result<(), ObjectError> {
        if self.poisoned {
            return Err(ObjectError::UnknownOutcome);
        }
        if !self.writable {
            return Err(ObjectError::Unsupported);
        }
        // The orphan state is inconsistent (#545), or the alias state damaged (#706): fail closed
        // for every mutation.
        if self.cleanup_error.is_some() {
            return Err(ObjectError::Corrupt);
        }
        Ok(())
    }

    /// Why the coordinator failed closed, if it found the orphan state inconsistent (#545): an
    /// orphan record that does not decode or disagrees with the namespace, a hidden object
    /// without its fence, an extent left below a cleanup cursor, a record or tree node that
    /// fails its checks, a page release the allocator refuses: all set it at once. So does damaged
    /// alias state (#706): a lookup or a request's check that fails for any reason, the device's
    /// included, and corruption met anywhere else if the alias records do not all read back.
    /// Nothing else does: a device error (or anything unclassified) before writing suspends
    /// housekeeping after [`HOUSEKEEPING_FAILURE_BOUND`] failing idle calls in a row
    /// ([`Coordinator::housekeeping_failed`], clients unaffected); a device error once writes
    /// started poisons the writer; a refusal for space or budget waits
    /// ([`Coordinator::housekeeping_blocked`]).
    ///
    /// Once set: every operation queued or begun was answered `Refused(Corrupt)` (returned by
    /// the next `run` or `run_once`; nothing of them was written); every later mutation,
    /// admission and housekeeping call is [`ObjectError::Corrupt`], and so are client reads and
    /// inquiries (owner ruling 2026-12-08, #550, superseding "reads and inquiries still
    /// answer"); [`Coordinator::read_for_inspection`] still reads, for administration only.
    /// Nothing of the failed batch was written. No repair tool exists yet: an administrator can
    /// mount the volume read-only and run `check_volume_namespace` and `check_orphan_records`,
    /// or open it with `RecoveryInspection` and run its `check_namespace` (the same scrub,
    /// read-only, also for a volume normal mount refuses); a restart or a new boot detects the
    /// same record again (at open, #550) and stops again. A repair path under administrative
    /// authority is a requirement on #550 and #553.
    pub const fn cleanup_error(&self) -> Option<ObjectError> {
        match self.cleanup_error {
            Some(closed) => Some(closed.error),
            None => None,
        }
    }

    /// Whether [`Coordinator::cleanup_error`] is set because the alias records (#706) are damaged
    /// or could not be read, and not for the orphan state: for what the person is told.
    pub const fn aliases_damaged(&self) -> bool {
        matches!(self.cleanup_error, Some(FailedClosed { aliases: true, .. }))
    }

    /// Fails closed on damaged alias state (#706), for a caller that established it without
    /// [`Coordinator::resolve_alias`], which does so itself. Keeps the first cause.
    pub fn close_on_damaged_aliases(&mut self) {
        if self.cleanup_error.is_none() {
            self.fail_closed(FailedClosed::ALIASES);
        }
    }

    /// Client bytes held: `Write` data and names (#731), at their buffers' capacity, staged in
    /// begun operations plus queued and not yet answered; never above `max_held_payload`.
    pub const fn held_payload(&self) -> usize {
        self.held_payload
    }

    /// Why housekeeping is waiting: `Some(NoSpace)` or `Some(TooLarge)` while its last attempt
    /// was refused for space or the transaction budget, before writing; `None` otherwise.
    pub const fn housekeeping_blocked(&self) -> Option<ObjectError> {
        self.housekeeping_blocked
    }

    /// Why housekeeping is suspended (#545): the real error of the last of
    /// [`HOUSEKEEPING_FAILURE_BOUND`] consecutive housekeeping steps that failed for a reason
    /// other than space or budget (a device error before writing, anything unclassified). Not
    /// fatal: admissions, mutations, reads and inquiries carry on. A published client group
    /// or [`Coordinator::retry_suspended_housekeeping`] lets the next idle call try again; a
    /// housekeeping step that commits, or finds nothing
    /// to do, clears it. `None` otherwise.
    pub const fn housekeeping_failed(&self) -> Option<ObjectError> {
        self.housekeeping_failed
    }

    /// Lets suspended housekeeping try once more, for the caller's timer (#729): the next
    /// [`Coordinator::run_once`] with nothing queued is a real attempt. One that fails suspends
    /// housekeeping again at once, and [`Coordinator::housekeeping_failed`] stays set until an
    /// attempt commits or finds nothing to do. Without this only a published client group lifts
    /// the suspension, so clients that only read would leave housekeeping suspended for ever,
    /// however healthy the device. Nothing changes while housekeeping is not suspended.
    pub fn retry_suspended_housekeeping(&mut self) {
        self.housekeeping_failures = self
            .housekeeping_failures
            .min(HOUSEKEEPING_FAILURE_BOUND - 1);
    }

    /// Whether housekeeping (retirement or orphan cleanup) has work: the service runs it with
    /// idle [`Coordinator::run_once`] calls.
    pub fn housekeeping_pending(&self) -> bool {
        self.retiring() > 0 || self.orphans_waiting
    }

    /// Whether orphan cleanup goes first in the next housekeeping step, should retirement and
    /// cleanup both have work then (#742).
    pub const fn cleanup_goes_next(&self) -> bool {
        self.cleanup_next
    }

    /// Sets whose turn it is ([`Coordinator::cleanup_goes_next`]): a coordinator starts with
    /// retirement's, so a caller that resumes one in place of another carries the turn over.
    pub fn set_cleanup_goes_next(&mut self, cleanup: bool) {
        self.cleanup_next = cleanup;
    }

    /// Admits `session` for mutating requests and returns its latest recorded sequence (0 if
    /// none). Refused: on a read-only coordinator ([`ObjectError::Unsupported`]); a session
    /// of another boot epoch, or one ended earlier ([`ObjectError::Stale`]); one more session
    /// than the bound ([`ObjectError::NoSpace`]).
    pub fn admit(&mut self, session: SessionId) -> Result<u64, ObjectError> {
        self.check_live()?;
        if session.boot_epoch() != self.boot_epoch || self.retired.contains(&session) {
            return Err(ObjectError::Stale);
        }
        if let Some(found) = self.sessions.get(&session) {
            return Ok(found.latest);
        }
        if self.admission_full(&session) {
            return Err(ObjectError::NoSpace);
        }
        let latest = self
            .read_outcome(&session)?
            .map_or(0, |outcome| outcome.sequence);
        self.sessions.insert(
            session,
            Session {
                latest,
                outstanding: None,
            },
        );
        Ok(latest)
    }

    /// Ends `session` once the kernel attests it cannot replay: its outcome record is removed
    /// by a later commit, and until then it is not admitted again. The end is complete, and
    /// [`Coordinator::take_released`] returns the session, once the abandonment is durable and
    /// the record removed (at once, when it had no record). Works for a
    /// session of an earlier boot that still has a record (after its client's inquiry), found
    /// on the volume (#718); at most [`MAX_SESSIONS`] such ends wait at once, and one more is
    /// refused ([`ObjectError::NoSpace`], nothing written) until their records are removed.
    /// Refused while it has a request outstanding, and for a session neither admitted by
    /// this coordinator nor holding a record.
    ///
    /// Its temporaries (#545) are abandoned first, durably, in a commit of their own: fenced
    /// and made kind 1 for cleanup, so no later coordinator can reach or link them whatever
    /// session is presented. Only once that commit is durable does the end take effect (and
    /// the outcome record goes later still, by retirement). A refusal of that commit leaves
    /// the session as it was; a commit that poisons the writer is
    /// [`ObjectError::UnknownOutcome`]; an inconsistent orphan state, or a damaged alias state
    /// (#706), fails closed ([`Coordinator::cleanup_error`]).
    pub fn end_session(&mut self, session: SessionId) -> Result<(), ObjectError> {
        self.check_live()?;
        let admitted = match self.sessions.get(&session) {
            Some(found) if found.outstanding.is_some() => return Err(ObjectError::InvalidName),
            Some(_) => true,
            None => false,
        };
        // This boot's records are held; an earlier boot's are read from the volume (#718).
        let current = session.boot_epoch() == self.boot_epoch;
        let recorded = if current {
            self.durable.contains(&session)
        } else {
            self.read_outcome(&session)?.is_some()
        };
        // Only a session this coordinator admitted or one holding a record can end, so the
        // ended set stays bounded by what was admitted.
        if !admitted && !recorded {
            return Err(ObjectError::InvalidName);
        }
        // Ends of earlier boots' sessions (the engine API's; the service never makes them)
        // are held until their records go, so at most `MAX_SESSIONS` at once (#718).
        if !current
            && !self.retired.contains(&session)
            && self
                .retired
                .iter()
                .filter(|ended| ended.boot_epoch() != self.boot_epoch)
                .count()
                >= MAX_SESSIONS
        {
            return Err(ObjectError::NoSpace);
        }
        // The ended set's room is checked before anything is written (#718). By the bound it
        // cannot be full: this boot's ends are recorded sessions (at most `MAX_SESSIONS`) and
        // earlier boots' are capped just above, so at most `MAX_ENDED`; a full set (or none,
        // on a read-only coordinator, which `check_live` already refused) is `NoSpace`.
        if recorded && !self.retired.contains(&session) && self.retired.is_full() {
            return Err(ObjectError::NoSpace);
        }
        if let Err(error) = self.abandon_temporaries(&session) {
            self.close_on_alias_damage(error);
            return Err(error);
        }
        if recorded {
            // Kept out until its record is removed by a later retirement commit. Room was
            // checked above and nothing since has inserted, so this cannot be refused.
            self.retired.insert(session)?;
        } else {
            self.released.push(session);
        }
        self.sessions.remove(&session);
        Ok(())
    }

    /// The durable abandonment of `session`'s temporaries (see `end_session`): commits of
    /// [`ORPHAN_BATCH`] temporaries each until none is left, however many there are (a count
    /// above the current cap is work, never corruption). A refusal (the device, the budget)
    /// leaves the session as it was, with those already fenced staying fenced; an
    /// inconsistent orphan state fails the coordinator closed.
    ///
    /// **Reclaim and retry once (#717).** The reserve client commits keep is counted in S, but
    /// a commit takes new pages from F(N) only: right after a client commit that retired many
    /// pages (a group of in-place overwrites, which does not lower S and so never meets the
    /// reserve), F(N) can be short of what an abandonment needs while S is not. So when an
    /// abandonment commit is refused for space before writing, one [`Volume::reclaim`] is
    /// published (a generation with no caller changes: R(N) joins the free tree; it keeps no
    /// reserve, writes nothing a client reads but the generation number, and nothing on a
    /// client path calls it) and the same batch is tried once more. At most one reclaim per
    /// `end_session` call; a refused retry (or a refused reclaim) stands and leaves the
    /// session as it was; a reclaim that poisons the writer is
    /// [`ObjectError::UnknownOutcome`], as any poisoned commit, and any other reclaim error
    /// is returned as it is (a device error is not reported as `NoSpace`).
    ///
    /// **Bounded.** A reclaim costs a generation, so it is published only when it can help:
    /// not when R(N) is empty (nothing to move into F), and not again at a generation where
    /// a reclaim already failed to help (its retry, or the reclaim itself, was refused for
    /// space). So repeated refused ends, of one session or many, publish at most one
    /// generation until something else (a client commit, cleanup, retirement) advances the
    /// volume; a refused end that does not reclaim writes nothing, as before #717. What it
    /// does not fix: S itself below twice the floor (a floor that rose above S / 2, a volume
    /// filled by the old rule or migrated below the reserve) still refuses the end; that
    /// stall predates #717.
    fn abandon_temporaries(&mut self, session: &SessionId) -> Result<(), ObjectError> {
        let mut reclaimed = false;
        let mut attempts = 0u32;
        loop {
            let names: &dyn NameCheck = &self.names;
            let limit = self.options.max_temporaries;
            let refuse_first = (attempts == 0 && self.faults.abandonment_refused_for_space())
                || self.faults.abandonment_always_refused_for_space();
            attempts = attempts.saturating_add(1);
            let mut failure = None;
            let mut inconsistent = false;
            let mut aliases = false;
            let mut outcome = (0, false);
            let committed = self.volume.commit(|tx: &mut Transaction<'_, _>| {
                if refuse_first {
                    return Err(SlateError::NoSpace);
                }
                let mut writer = match ObjectWriter::new(tx.parts(), names) {
                    Ok(writer) => writer,
                    Err(error) => {
                        failure = Some(error);
                        return Err(SlateError::Unsupported);
                    }
                };
                writer.set_temporary_limit(limit);
                match writer.abandon_session(session) {
                    Ok(found) => {
                        outcome = found;
                        Ok(())
                    }
                    Err(error) => {
                        inconsistent = writer.is_inconsistent();
                        aliases = writer.alias_damaged;
                        failure = Some(error);
                        Err(SlateError::Unsupported)
                    }
                }
            });
            match committed {
                Ok(_) => {
                    let (abandoned, more) = outcome;
                    if abandoned > 0 {
                        self.orphans_waiting = true;
                    }
                    if !more {
                        return Ok(());
                    }
                }
                Err(_) if self.volume.is_poisoned() => {
                    self.poisoned = true;
                    return Err(ObjectError::UnknownOutcome);
                }
                Err(_) if inconsistent => {
                    let error = failure.unwrap_or(ObjectError::Corrupt);
                    self.fail_closed(FailedClosed { error, aliases });
                    return Err(error);
                }
                // Refused for space before writing (by the planner, or a page the writer
                // could not take; on this path no other `NoSpace` exists): reclaim once and
                // retry the same batch, when a reclaim can help.
                Err(error)
                    if failure == Some(ObjectError::NoSpace)
                        || (failure.is_none() && error == SlateError::NoSpace) =>
                {
                    let generation = self.volume.generation();
                    let retired = self.volume.allocator().counters().retired;
                    if reclaimed {
                        // The retry after this call's reclaim was refused too: no more
                        // reclaims until something else advances the generation.
                        self.futile_reclaim = Some(generation);
                        return Err(ObjectError::NoSpace);
                    }
                    // Nothing retired to move into F, or a reclaim already failed to help
                    // at this generation: refused, nothing written (as before #717).
                    if retired == 0 || self.futile_reclaim == Some(generation) {
                        return Err(ObjectError::NoSpace);
                    }
                    reclaimed = true;
                    match self.volume.reclaim() {
                        Ok(_) => {}
                        Err(_) if self.volume.is_poisoned() => {
                            self.poisoned = true;
                            return Err(ObjectError::UnknownOutcome);
                        }
                        Err(error) => {
                            if error == SlateError::NoSpace {
                                self.futile_reclaim = Some(generation);
                            }
                            return Err(error.into());
                        }
                    }
                }
                Err(error) => return Err(failure.unwrap_or_else(|| error.into())),
            }
        }
    }

    /// Whether `error`, met anywhere on this volume, is corruption that reaches the alias records
    /// (#706). A device error is reported as [`ObjectError::Corrupt`] too, but damages none: the
    /// records then read back, or fail on the device again.
    fn meets_alias_damage(&mut self, error: ObjectError) -> bool {
        if error != ObjectError::Corrupt
            || self.volume.selector().features.incompatible & INCOMPAT_FIXED_ALIASES == 0
        {
            return false;
        }
        let Ok(security) = self.volume.security() else {
            return false;
        };
        self.volume
            .reader()
            .is_ok_and(|mut pages| alias_records_damaged(&mut pages, &security))
    }

    /// Fails the coordinator closed if `error` is corruption that reaches the alias records, and
    /// says whether it did.
    fn close_on_alias_damage(&mut self, error: ObjectError) -> bool {
        let damaged = self.cleanup_error.is_none() && self.meets_alias_damage(error);
        if damaged {
            self.fail_closed(FailedClosed::ALIASES);
        }
        damaged
    }

    /// Fails the coordinator closed on an inconsistent orphan state (#545) or a damaged alias
    /// state (#706): keeps the cause, and answers every queued and begun operation
    /// `Refused(Corrupt)` (nothing of them was written), releasing what they held; the answers
    /// come from the next `run` or `run_once`. Every later mutation is refused.
    fn fail_closed(&mut self, closed: FailedClosed) {
        self.cleanup_error = Some(closed);
        let queued: Vec<Pending> = self.queue.drain(..).collect();
        for member in &queued {
            self.finish(member);
            self.stranded.push(completion(
                member,
                Disposition::Refused(ObjectError::Corrupt),
            ));
        }
        let begun: Vec<Pending> = core::mem::take(&mut self.building);
        for member in &begun {
            self.finish(member);
            self.stranded.push(completion(
                member,
                Disposition::Refused(ObjectError::Corrupt),
            ));
        }
    }

    /// The engine API's `begin()`: starts `session`'s request `sequence`, which the caller
    /// tags (`tag`, recorded with its outcome). The latest sequence again with the recorded
    /// tag returns its recorded outcome ([`Begun::Duplicate`]) and runs nothing; with another
    /// tag, or an older sequence, it is [`Begun::Used`] with the record's generation, nothing
    /// run and nothing written; a gap, a sequence of 0, a session not admitted or one with a
    /// request outstanding is refused ([`ObjectError::InvalidName`], v2 InvalidRequest).
    pub fn begin(
        &mut self,
        session: SessionId,
        sequence: u64,
        tag: RequestTag,
    ) -> Result<Begun, ObjectError> {
        self.check_live()?;
        let found = *self
            .sessions
            .get(&session)
            .ok_or(ObjectError::InvalidName)?;
        if found.outstanding.is_some() || sequence == 0 {
            return Err(ObjectError::InvalidName);
        }
        if found.latest != 0 && sequence == found.latest {
            let outcome = self
                .read_outcome(&session)?
                .filter(|outcome| outcome.sequence == sequence)
                .ok_or(ObjectError::Corrupt)?;
            // The recorded outcome answers only the request it recorded: another request on
            // a used sequence is refused, with nothing run and nothing written.
            if outcome.tag != tag {
                return Ok(Begun::Used {
                    generation: outcome.generation,
                });
            }
            return Ok(Begun::Duplicate(outcome));
        }
        if sequence < found.latest {
            let outcome = self.read_outcome(&session)?.ok_or(ObjectError::Corrupt)?;
            return Ok(Begun::Used {
                generation: outcome.generation,
            });
        }
        if Some(sequence) != found.latest.checked_add(1) {
            return Err(ObjectError::InvalidName);
        }
        // At most `max_outstanding` operations begun or queued (#731), refused before anything
        // is held or the operation counter moves.
        if self.outstanding() >= self.options.max_outstanding {
            return Err(ObjectError::NoSpace);
        }
        let operation = OperationId(self.next_operation);
        self.next_operation = self
            .next_operation
            .checked_add(1)
            .ok_or(ObjectError::NoSpace)?;
        self.building.push(Pending {
            operation,
            session,
            sequence,
            tag,
            mutations: Vec::new(),
        });
        if let Some(entry) = self.sessions.get_mut(&session) {
            entry.outstanding = Some(operation);
        }
        Ok(Begun::Operation(operation))
    }

    /// Adds `mutation` to the begun operation (at most [`MAX_OPERATION_MUTATIONS`], past which
    /// [`ObjectError::TooLarge`]; its mutations apply together or not at all). A write, and an
    /// operation's writes together, carry at most 64 KiB of data ([`ObjectError::TooLarge`]).
    /// Then the mutation's client bytes, write data and names at their buffers' capacity
    /// (#731), are reserved against [`CoordinatorOptions::max_held_payload`] before it is kept:
    /// past that cap the stage is refused with [`ObjectError::NoSpace`] and nothing is held.
    pub fn stage(&mut self, operation: OperationId, mutation: Mutation) -> Result<(), ObjectError> {
        self.check_live()?;
        let pending = self
            .building
            .iter_mut()
            .find(|pending| pending.operation == operation)
            .ok_or(ObjectError::InvalidName)?;
        if pending.mutations.len() >= MAX_OPERATION_MUTATIONS {
            return Err(ObjectError::TooLarge);
        }
        // Payload is bounded where it is accepted (#545): a write and the whole operation at
        // most 64 KiB (section 7). Everything the coordinator holds of its clients' bytes,
        // staged or queued, write data and names alike (#731), is at most `max_held_payload`,
        // reserved here before the mutation is kept.
        let bytes = mutation.payload();
        if bytes > MAX_IO_BYTES || pending.payload() + bytes > MAX_IO_BYTES {
            return Err(ObjectError::TooLarge);
        }
        match self.held_payload.checked_add(mutation.held_bytes()) {
            Some(held) if held <= self.options.max_held_payload => self.held_payload = held,
            _ => return Err(ObjectError::NoSpace),
        }
        pending.mutations.push(mutation);
        Ok(())
    }

    /// The engine API's `commit(operation_id)`: validates the operation and queues it for the
    /// next group commit. Its completion comes from [`Coordinator::run_once`] once its
    /// generation is durable. An operation refused here (no mutations, a name of the wrong
    /// length) is dropped, its sequence unused and its held bytes released.
    pub fn commit(&mut self, operation: OperationId) -> Result<(), ObjectError> {
        self.check_live()?;
        let pending = self.take_begun(operation)?;
        let valid = if pending.mutations.is_empty() {
            Err(ObjectError::InvalidName)
        } else {
            pending.mutations.iter().try_for_each(Mutation::check)
        };
        if let Err(error) = valid {
            self.finish(&pending);
            return Err(error);
        }
        self.queue.push_back(pending);
        Ok(())
    }

    /// Drops a begun operation that was not committed: its staged bytes (data and names) are
    /// released, the session stays admitted with no request outstanding, and the same sequence
    /// can be begun again. The storage service's way to drop an operation without ending the session
    /// (#545; it also works on a fail-closed coordinator).
    pub fn abandon(&mut self, operation: OperationId) -> Result<(), ObjectError> {
        let pending = self.take_begun(operation)?;
        self.finish(&pending);
        Ok(())
    }

    /// Removes the begun `operation` ([`ObjectError::InvalidName`] if there is none), keeping
    /// the rest in order, giving spare memory back as operations go ([`give_back_spare`]):
    /// the removal never fails or aborts for want of memory, as a map's could not.
    fn take_begun(&mut self, operation: OperationId) -> Result<Pending, ObjectError> {
        let at = self
            .building
            .iter()
            .position(|pending| pending.operation == operation)
            .ok_or(ObjectError::InvalidName)?;
        let pending = self.building.remove(at);
        give_back_spare(&mut self.building);
        Ok(pending)
    }

    /// An operation leaves the coordinator (answered durably, refused, unknown, dropped at
    /// `commit`, abandoned or stranded by `fail_closed`): its session may begin another, and
    /// the client bytes (data and names) `stage` reserved for it are released. The accounting
    /// is exact: a release of more than is held is a bug, caught in debug builds.
    fn finish(&mut self, member: &Pending) {
        self.clear_outstanding(&member.session);
        let held = self.held_payload.checked_sub(member.held_bytes());
        debug_assert!(held.is_some(), "held bytes released twice");
        self.held_payload = held.unwrap_or(0);
    }

    fn clear_outstanding(&mut self, session: &SessionId) {
        if let Some(entry) = self.sessions.get_mut(session) {
            entry.outstanding = None;
        }
    }

    /// An explicit recovery inquiry: what the durable record says of `session`'s request
    /// `sequence`, never running it. The recorded sequence returns its outcome; an older one
    /// is [`ObjectError::Stale`]; anything else is [`ObjectError::UnknownOutcome`]. On a
    /// read-only coordinator every answer is `UnknownOutcome`: a read-only mount cannot tell
    /// what is durable (see the module notes).
    pub fn inquire(&mut self, session: SessionId, sequence: u64) -> Result<Outcome, ObjectError> {
        if self.poisoned || !self.writable {
            return Err(ObjectError::UnknownOutcome);
        }
        // A client-facing answer from the volume: refused once failed closed (owner ruling
        // 2026-12-08), like reads.
        if self.cleanup_error.is_some() {
            return Err(ObjectError::Corrupt);
        }
        // Only the current and the previous boot's records are kept: anything older may have
        // been removed, so its answer is unknown even while its record waits for removal.
        if session.boot_epoch() > self.boot_epoch
            || session.boot_epoch().saturating_add(1) < self.boot_epoch
        {
            return Err(ObjectError::UnknownOutcome);
        }
        match self.read_outcome(&session)? {
            Some(outcome) if outcome.sequence == sequence => Ok(outcome),
            Some(outcome) if outcome.sequence > sequence => Err(ObjectError::Stale),
            _ => Err(ObjectError::UnknownOutcome),
        }
    }

    /// The outcome of `session`'s request `sequence` if that is the session's latest recorded one,
    /// else `None`: for a caller about to refuse the request before [`Coordinator::admit`]. It
    /// admits and writes nothing. Refused where a mutation is (read-only, failed closed, or a
    /// poisoned writer), so `None` always means that the record was looked for. Unlike
    /// [`Coordinator::admit`] it does not refuse an ended session or one of another boot, whose
    /// record can still be there: the caller has checked both.
    pub fn recorded(
        &mut self,
        session: SessionId,
        sequence: u64,
    ) -> Result<Option<Outcome>, ObjectError> {
        self.check_live()?;
        let outcome = self.read_outcome(&session)?;
        Ok(outcome.filter(|outcome| outcome.sequence == sequence))
    }

    /// One consistent read of the current generation for a client; no commit runs while it
    /// does. Refused once the coordinator failed closed ([`Coordinator::cleanup_error`]:
    /// [`ObjectError::Corrupt`], owner ruling 2026-12-08: nothing of the volume is served to
    /// clients) and while the writer is poisoned ([`ObjectError::UnknownOutcome`]: its state may
    /// differ from what is durable until the volume is reopened).
    pub fn read<T>(
        &mut self,
        read: impl FnOnce(&mut ObjectReader<'_>) -> Result<T, ObjectError>,
    ) -> Result<T, ObjectError> {
        self.check_readable()?;
        self.read_watching(read)
    }

    /// Runs `read`; if an alias lookup in it found damage (#706), the coordinator fails closed
    /// and the answer is [`ObjectError::Corrupt`], whatever `read` made of it. It fails closed too
    /// if `read` met corruption that reaches the alias records.
    fn read_watching<T>(
        &mut self,
        read: impl FnOnce(&mut ObjectReader<'_>) -> Result<T, ObjectError>,
    ) -> Result<T, ObjectError> {
        let mut damaged = false;
        let result = read_objects(&mut self.volume, &self.names, |reader| {
            let result = read(reader);
            damaged = reader.alias_damaged;
            result
        });
        if damaged {
            self.fail_closed(FailedClosed::ALIASES);
            return Err(ObjectError::Corrupt);
        }
        if let Err(error) = &result {
            self.close_on_alias_damage(*error);
        }
        result
    }

    /// What the fixed ID `fixed` resolves to now (#706). An alias grants nothing: the caller
    /// passes only an ID the kernel attested, and builds an ordinary [`Scope`] from the answer.
    /// [`AliasLookup::Damaged`], a failed read included, has already failed the coordinator
    /// closed. An error is the coordinator's own state: [`ObjectError::Corrupt`] once it has
    /// failed closed, [`ObjectError::UnknownOutcome`] while poisoned.
    pub fn resolve_alias(&mut self, fixed: u64) -> Result<AliasLookup, ObjectError> {
        self.check_readable()?;
        match self.read_watching(|reader| Ok(reader.resolve_alias(fixed))) {
            Ok(found) => Ok(found),
            Err(_) => {
                self.fail_closed(FailedClosed::ALIASES);
                Ok(AliasLookup::Damaged)
            }
        }
    }

    /// Creates a dataset of `class`, owned by `owner`, and binds the fixed ID `fixed` to its root
    /// folder (#706), in one commit: a crash leaves both or neither. For the service itself, not
    /// for a client: it has no session, writes no outcome record and shares the commit with no
    /// request (queued ones stay queued). It is held to [`client_reserve`], like a client's.
    /// The alias is returned once durable.
    ///
    /// Refused with nothing written: as [`ObjectWriter::create_alias`] refuses it
    /// ([`ObjectError::Conflict`] when `fixed` has an alias: a second call never makes a second
    /// dataset), [`ObjectError::NoSpace`] on a full volume, and as every mutation on a coordinator
    /// that is read-only, poisoned or failed closed. An I/O error once the writes started poisons
    /// the coordinator ([`ObjectError::UnknownOutcome`]).
    pub fn create_aliased_dataset(
        &mut self,
        fixed: u64,
        class: DatasetClass,
        owner: u64,
    ) -> Result<Alias, ObjectError> {
        self.check_live()?;
        let names: &dyn NameCheck = &self.names;
        let reserve = client_reserve(
            self.volume.allocator().page_count(),
            self.options.max_temporaries,
        );
        let mut damaged = false;
        let mut built = Err(ObjectError::Corrupt);
        let committed = self.volume.commit(|tx: &mut Transaction<'_, _>| {
            tx.parts().space.keep_reserve(reserve);
            built = ObjectWriter::new(tx.parts(), names).and_then(|mut writer| {
                let alias = writer
                    .create_dataset(class, owner)
                    .and_then(|root| writer.create_alias(fixed, root.dataset, root.id, root.epoch));
                damaged = writer.alias_damaged;
                alias
            });
            // An error aborts the transaction: nothing has been written.
            built.map(|_| ()).map_err(|_| SlateError::Unsupported)
        });
        if damaged {
            self.fail_closed(FailedClosed::ALIASES);
        }
        let error = match (built, committed) {
            (Ok(alias), Ok(_)) => return Ok(alias),
            (Ok(_), Err(_)) if self.volume.is_poisoned() => {
                self.poisoned = true;
                return Err(ObjectError::UnknownOutcome);
            }
            (Ok(_), Err(error)) => error.into(),
            (Err(error), _) => error,
        };
        self.close_on_alias_damage(error);
        Err(error)
    }

    /// A read for administrative inspection only, never for a client: it answers on a
    /// coordinator that failed closed (so an administrator can look at the inconsistent state),
    /// not on a poisoned one.
    pub fn read_for_inspection<T>(
        &mut self,
        read: impl FnOnce(&mut ObjectReader<'_>) -> Result<T, ObjectError>,
    ) -> Result<T, ObjectError> {
        if self.poisoned {
            return Err(ObjectError::UnknownOutcome);
        }
        read_objects(&mut self.volume, &self.names, read)
    }

    fn check_readable(&self) -> Result<(), ObjectError> {
        if self.poisoned {
            return Err(ObjectError::UnknownOutcome);
        }
        if self.cleanup_error.is_some() {
            return Err(ObjectError::Corrupt);
        }
        Ok(())
    }

    /// Ended sessions whose end completed since the last call: their temporaries' abandonment
    /// is durable and their outcome record removed (or they had none). The caller may forget
    /// them, and acknowledge their end to the kernel (#550, #710).
    pub fn take_released(&mut self) -> Vec<SessionId> {
        core::mem::take(&mut self.released)
    }

    /// Ended sessions still waiting for their record's removal.
    pub fn ended_waiting(&self) -> usize {
        self.retired.len()
    }

    /// [`Coordinator::read`] on behalf of `session` (#545): the reads reach that session's
    /// temporaries, and no other session's. The session must be admitted by this coordinator,
    /// of its boot epoch and not ended; anything else is [`ObjectError::NotFound`].
    pub fn read_as<T>(
        &mut self,
        session: SessionId,
        read: impl FnOnce(&mut ObjectReader<'_>) -> Result<T, ObjectError>,
    ) -> Result<T, ObjectError> {
        self.check_readable()?;
        if session.boot_epoch() != self.boot_epoch
            || self.retired.contains(&session)
            || !self.sessions.contains_key(&session)
        {
            return Err(ObjectError::NotFound);
        }
        self.read_watching(|reader| {
            reader.set_session(Some(session));
            read(reader)
        })
    }

    /// Whether orphan cleanup may have work left (#545); idle [`Coordinator::run_once`] calls
    /// run it.
    pub const fn orphans_waiting(&self) -> bool {
        self.orphans_waiting
    }

    fn read_outcome(&mut self, session: &SessionId) -> Result<Option<Outcome>, ObjectError> {
        let read = self.outcome_record(session);
        if let Err(error) = &read {
            self.close_on_alias_damage(*error);
        }
        read
    }

    fn outcome_record(&mut self, session: &SessionId) -> Result<Option<Outcome>, ObjectError> {
        let generation = self.volume.generation();
        let security = self.volume.security()?;
        let mut pages = self.volume.reader()?;
        security
            .get(&mut pages, &outcome_key(session))?
            .map(|value| decode_current(&value, generation))
            .transpose()
    }

    /// Runs group commits until nothing is queued and returns every completion as soon as the
    /// queue is drained (#545: housekeeping never delays a completion). Called with nothing
    /// queued, it runs at most one housekeeping commit (a removal or cleanup batch) instead;
    /// the storage service (#550) must keep calling [`Coordinator::run_once`] or `run` while
    /// idle, while [`Coordinator::housekeeping_pending`] and neither
    /// [`Coordinator::housekeeping_blocked`] nor [`Coordinator::housekeeping_failed`]
    /// (retention needed this already); while blocked or failed, after a client request has
    /// committed or on a timer, never in a loop. It returns an
    /// error only when it collected no completion; once it has some, a
    /// later failure ends the run with what it collected, and shows in
    /// [`Coordinator::is_poisoned`].
    pub fn run(&mut self) -> Result<Vec<Completion>, ObjectError> {
        if !self.stranded.is_empty() {
            return Ok(core::mem::take(&mut self.stranded));
        }
        if self.queue.is_empty() {
            if self.housekeeping_pending() {
                self.run_once()?;
            }
            return Ok(Vec::new());
        }
        let mut all = Vec::new();
        while !self.queue.is_empty() {
            let before = self.queue.len();
            let done = match self.run_once() {
                Ok(done) => done,
                // Never an error once a completion was collected: those were reported durable
                // and stay so; a poisoning shows in `is_poisoned`.
                Err(_) if !all.is_empty() => break,
                Err(error) => return Err(error),
            };
            let stuck = done.is_empty() && before == self.queue.len();
            all.extend(done);
            if stuck {
                break;
            }
        }
        Ok(all)
    }

    /// Records waiting to be removed (ended sessions and boots older than the previous one):
    /// the backlog (#718) and the ended sessions of the kept boots (an ended session of an
    /// older boot is in the backlog already).
    pub fn retiring(&self) -> usize {
        let kept_ends = self
            .retired
            .iter()
            .filter(|session| session.boot_epoch() >= self.keep_from)
            .count();
        self.backlog + kept_ends
    }

    /// One commit: a group commit of as many queued operations as fit, in queue order; or,
    /// when nothing is queued, one housekeeping commit: a batch of record removals (at most
    /// [`RETIRE_BATCH`]) or one orphan cleanup batch (#545), in turn when both have work (#742).
    /// Housekeeping never shares a commit with requests, so it can never make a request
    /// fail; a batch the volume refuses before writing is retried smaller, then left for
    /// later.
    pub fn run_once(&mut self) -> Result<Vec<Completion>, ObjectError> {
        // The answers of operations a fail-closed coordinator refused come first.
        if !self.stranded.is_empty() {
            return Ok(core::mem::take(&mut self.stranded));
        }
        self.check_live()?;
        if self.queue.is_empty() {
            self.housekeep();
            return Ok(Vec::new());
        }
        let take = self.queue.len().min(self.options.max_group);
        let mut members: Vec<Pending> = self.queue.drain(..take).collect();
        // A member's recorded failure, by its index in `members`: at most `max_group` (at most
        // `MAX_GROUP_OPERATIONS`, checked by `check_writer`) slots. `members` only ever shrinks
        // from the end, so a slot past its length is never read again.
        let mut failed: Vec<Option<ObjectError>> = alloc::vec![None; members.len()];
        let mut completions = Vec::new();
        let bound = 2 * members.len() + 2;
        for _ in 0..bound {
            match self.attempt(&members, &failed, &[]) {
                Attempt::Committed {
                    generation,
                    results,
                    orphaned,
                } => {
                    let recorded = !self.faults.skips_records();
                    if orphaned {
                        self.orphans_waiting = true;
                    }
                    // A published client group resets the housekeeping failure count: a
                    // suspended housekeeping is tried again on the next idle call.
                    self.housekeeping_failures = 0;
                    // The commit is durable: every member is answered as committed, whatever
                    // follows. The recorded set cannot be full here: a member's session is in
                    // the set already, or `admit` let it in only while `sessions_counted` (the
                    // set's length plus the admitted sessions without a record, each of which
                    // takes at most one slot) was below `max_sessions` <= `MAX_SESSIONS`, the
                    // set's room. Were it full (an invariant broken), the set neither grows
                    // nor silently drops the session: the coordinator fails closed (#718), so
                    // no admission, end or count relies on the incomplete set; the outcome on
                    // the volume stays authoritative for every exactly-once answer.
                    let mut overfull = false;
                    for (member, result) in members.iter().zip(results) {
                        let outcome = outcome_of(member.sequence, member.tag, result, generation);
                        if recorded && self.durable.insert(member.session).is_err() {
                            overfull = true;
                        }
                        if let Some(entry) = self.sessions.get_mut(&member.session) {
                            entry.latest = member.sequence;
                        }
                        self.finish(member);
                        completions.push(completion(member, Disposition::Durable(outcome)));
                    }
                    if overfull {
                        // Operations still queued or begun are refused `Corrupt` (nothing of
                        // them was written), answered by the next `run` or `run_once`; this
                        // group's completions stay `Durable`.
                        self.fail_closed(FailedClosed {
                            error: ObjectError::Corrupt,
                            aliases: false,
                        });
                    }
                    return Ok(completions);
                }
                Attempt::Rebuild {
                    index,
                    error,
                    defer,
                } => {
                    if defer {
                        for member in members.drain(index..).rev() {
                            self.queue.push_front(member);
                        }
                    } else if let Some(slot) = failed.get_mut(index) {
                        *slot = Some(error);
                    }
                }
                Attempt::Refused(error) if members.len() > 1 => {
                    let keep = members.len().div_ceil(2);
                    for member in members.drain(keep..).rev() {
                        self.queue.push_front(member);
                    }
                    failed.truncate(keep);
                    let _ = error;
                }
                Attempt::Refused(error) | Attempt::NotOpened(error) => {
                    for (index, member) in members.iter().enumerate() {
                        let error = failed.get(index).copied().flatten().unwrap_or(error);
                        self.finish(member);
                        completions.push(completion(member, Disposition::Refused(error)));
                    }
                    return Ok(completions);
                }
                Attempt::AliasDamage => {
                    // What is queued or begun is answered by the next `run` or `run_once`.
                    self.fail_closed(FailedClosed::ALIASES);
                    for member in &members {
                        self.finish(member);
                        completions.push(completion(
                            member,
                            Disposition::Refused(ObjectError::Corrupt),
                        ));
                    }
                    return Ok(completions);
                }
                Attempt::Poisoned => {
                    self.poisoned = true;
                    let queued: Vec<Pending> = self.queue.drain(..).collect();
                    for member in members.iter().chain(queued.iter()) {
                        self.finish(member);
                        completions.push(completion(member, Disposition::Unknown));
                    }
                    return Ok(completions);
                }
            }
        }
        // Each attempt shrinks the group or answers one more member, so the bound is never
        // reached; were it, nothing was written and every member is refused.
        for member in &members {
            self.finish(member);
            completions.push(completion(
                member,
                Disposition::Refused(ObjectError::Corrupt),
            ));
        }
        Ok(completions)
    }

    /// One idle housekeeping step: a retirement batch or an orphan cleanup batch. With both
    /// waiting, the side that did not commit the last one goes first (#742), so neither takes two
    /// steps in a row; one that is refused or fails hands the same step to the other, and one
    /// that waits alone takes every step. A step that commits, or finds nothing to do, clears the
    /// count, the blocked reason and the failure. A refusal for space or the transaction budget
    /// before writing (even at the smallest size) only waits, as #544's retention always did: it
    /// is reported by [`Coordinator::housekeeping_blocked`] and never counts. Any other step that
    /// leaves housekeeping pending without committing (a device error before writing, anything
    /// unclassified) counts as a failure; after [`HOUSEKEEPING_FAILURE_BOUND`] in a row
    /// housekeeping is suspended and the error reported by [`Coordinator::housekeeping_failed`]:
    /// clients are not affected. A published client group resets the count, which lifts the
    /// suspension for the next idle call; [`Coordinator::retry_suspended_housekeeping`] allows
    /// one attempt. So housekeeping never stays pending unless
    /// `housekeeping_blocked`, `housekeeping_failed`, `cleanup_error` or `is_poisoned` says why.
    fn housekeep(&mut self) {
        if self.housekeeping_failures >= HOUSEKEEPING_FAILURE_BOUND {
            // Suspended: tried again only after a client group published, or when the caller
            // asks for one try (`retry_suspended_housekeeping`).
            return;
        }
        let mut failure = None;
        let mut blocked = None;
        let first = self.cleanup_next && !self.faults.retires_first();
        for cleanup in [first, !first] {
            let work = match (cleanup, self.orphans_waiting) {
                (false, _) => self.retire_batch(),
                (true, true) => self.cleanup_batch(),
                (true, false) => Housework::Idle,
            };
            match work {
                Housework::Done => {
                    self.cleanup_next = !cleanup;
                    self.housekeeping_succeeded();
                    return;
                }
                Housework::Failed(error) => failure = Some(error),
                Housework::Blocked(error) => blocked = Some(error),
                Housework::Idle => {}
            }
        }
        if self.poisoned || self.cleanup_error.is_some() || !self.housekeeping_pending() {
            self.housekeeping_succeeded();
            return;
        }
        self.housekeeping_blocked = blocked;
        if let Some(error) = failure {
            self.housekeeping_failures += 1;
            if self.housekeeping_failures >= HOUSEKEEPING_FAILURE_BOUND {
                self.housekeeping_failed = Some(error);
            }
        }
    }

    /// A housekeeping step committed or found nothing to do: nothing is blocked or failed.
    fn housekeeping_succeeded(&mut self) {
        self.housekeeping_failures = 0;
        self.housekeeping_blocked = None;
        self.housekeeping_failed = None;
    }

    /// Removes one batch of retiring records in a commit of its own: [`RETIRE_BATCH`] of
    /// them, or fewer when the volume refuses before writing; if even one is refused, they
    /// wait (nothing was written) and the refusal counts toward the housekeeping bound. The
    /// batch is the first records in key order of those waiting, as before #718: the backlog's
    /// read from the volume, then the kept boots' ended sessions.
    fn retire_batch(&mut self) -> Housework {
        let (batch, from_volume) = match self.retirement_batch() {
            Ok(found) => found,
            Err(error) if self.close_on_alias_damage(error) => return Housework::Done,
            Err(error) => return Housework::Failed(error),
        };
        if !batch.is_empty() && self.faults.retirement_refused_for_space() {
            return Housework::Blocked(ObjectError::NoSpace);
        }
        if !batch.is_empty() && self.faults.retirement_fails() {
            return Housework::Failed(ObjectError::Corrupt);
        }
        let mut size = RETIRE_BATCH;
        while !batch.is_empty() {
            let batch = &batch[..size.min(batch.len())];
            match self.attempt(&[], &[], batch) {
                Attempt::Committed { .. } => {
                    self.backlog = self.backlog.saturating_sub(from_volume.min(batch.len()));
                    for session in batch {
                        self.durable.remove(session);
                        if self.retired.remove(session) {
                            self.released.push(*session);
                        }
                    }
                    return Housework::Done;
                }
                // Housekeeping never turns into an error for the caller (it may already hold
                // durable completions from the same `run`): the poisoning shows in
                // `is_poisoned`, and every later call fails as poisoned.
                Attempt::Poisoned => {
                    self.poisoned = true;
                    return Housework::Done;
                }
                Attempt::AliasDamage => {
                    self.fail_closed(FailedClosed::ALIASES);
                    return Housework::Done;
                }
                _ if size > 1 => size /= 4,
                Attempt::Refused(error @ (ObjectError::NoSpace | ObjectError::TooLarge)) => {
                    return Housework::Blocked(error)
                }
                Attempt::Refused(error) | Attempt::NotOpened(error) => {
                    return Housework::Failed(error)
                }
                Attempt::Rebuild { error, .. } => return Housework::Failed(error),
            }
        }
        Housework::Idle
    }

    /// The next retirement batch, at most [`RETIRE_BATCH`] sessions in key order, and how many
    /// of them (its first ones) came from the volume: the backlog's records, read from the
    /// current generation with one cursor (the coordinator is the only writer, so they are
    /// still there when the batch commits), then the ended sessions of the kept boots. When the
    /// volume holds fewer backlog records than a batch, the count is corrected to what it holds.
    fn retirement_batch(&mut self) -> Result<(Vec<SessionId>, usize), ObjectError> {
        // Nothing to retire: no batch, and nothing allocated for one.
        if self.retiring() == 0 {
            return Ok((Vec::new(), 0));
        }
        let mut batch = Vec::with_capacity(RETIRE_BATCH);
        if self.backlog > 0 {
            let security = self.volume.security()?;
            let mut pages = self.volume.reader()?;
            let start = [SECURITY_OUTCOME_TAG];
            let end = outcome_key(&SessionId::new(self.keep_from, 0));
            let mut cursor = security.range(
                &mut pages,
                Bound::Included(&start[..]),
                Bound::Excluded(&end[..]),
            )?;
            while batch.len() < RETIRE_BATCH {
                let Some(record) = cursor.next(&mut pages)? else {
                    self.backlog = batch.len();
                    break;
                };
                batch.push(session_of(&record.key).ok_or(ObjectError::Corrupt)?);
            }
        }
        let from_volume = batch.len();
        for session in self
            .retired
            .iter()
            .filter(|session| session.boot_epoch() >= self.keep_from)
        {
            if batch.len() >= RETIRE_BATCH {
                break;
            }
            batch.push(*session);
        }
        Ok((batch, from_volume))
    }

    /// One orphan cleanup batch (#545) in a commit of its own, never with requests: unlinked
    /// files' extents freed from their cursors, and the temporaries of earlier boots fenced
    /// for reclaiming (session ends abandon theirs themselves). An inconsistent orphan state
    /// (found by the orphan checks, a record or node that fails to decode or check, a page
    /// release the allocator refuses) fails the coordinator closed at once. Anything else
    /// refused before writing (the budget, the device) is retried smaller, then reported as a
    /// failure for the housekeeping bound; a poisoned writer shows in `is_poisoned`.
    fn cleanup_batch(&mut self) -> Housework {
        let boot_epoch = self.boot_epoch;
        let limit = self.options.max_temporaries;
        let mut last = ObjectError::Corrupt;
        let refused_for_space = self.faults.cleanup_refused_for_space();
        let fails = self.faults.cleanup_fails();
        for (orphans, pages) in [(ORPHAN_BATCH, MAX_PAYLOAD_PAGES), (4, 16), (1, 1)] {
            let names: &dyn NameCheck = &self.names;
            let mut batch = None;
            let mut failure = None;
            let mut inconsistent = false;
            let mut aliases = false;
            let committed = self.volume.commit(|tx: &mut Transaction<'_, _>| {
                if refused_for_space {
                    return Err(SlateError::NoSpace);
                }
                if fails {
                    failure = Some(ObjectError::Corrupt);
                    return Err(SlateError::Unsupported);
                }

                let mut writer = match ObjectWriter::new(tx.parts(), names) {
                    Ok(writer) => writer,
                    Err(error) => {
                        failure = Some(error);
                        return Err(SlateError::Unsupported);
                    }
                };
                writer.set_temporary_limit(limit);
                #[cfg(feature = "test-hooks")]
                writer.inject_faults(ObjectFaults {
                    abandon_before_freeing: self.faults.abandon_before_freeing,
                    ..ObjectFaults::default()
                });
                match writer.reclaim_orphans(boot_epoch, orphans, pages) {
                    Ok(done) => {
                        batch = Some(done);
                        Ok(())
                    }
                    Err(error) => {
                        inconsistent = writer.is_inconsistent();
                        aliases = writer.alias_damaged;
                        failure = Some(error);
                        Err(SlateError::Unsupported)
                    }
                }
            });
            match committed {
                Ok(Committed::Published { .. }) => {
                    self.orphans_waiting = batch.is_some_and(|batch| batch.more);
                    return Housework::Done;
                }
                Ok(Committed::Unchanged { .. }) => {
                    self.orphans_waiting = false;
                    return Housework::Done;
                }
                Err(_) if self.volume.is_poisoned() => {
                    self.poisoned = true;
                    return Housework::Done;
                }
                Err(_) if inconsistent => {
                    let error = failure.unwrap_or(ObjectError::Corrupt);
                    self.fail_closed(FailedClosed { error, aliases });
                    return Housework::Done;
                }
                Err(error) => last = failure.unwrap_or_else(|| error.into()),
            }
        }
        // Refused for space or the budget even at one orphan and one page: wait.
        match last {
            ObjectError::NoSpace | ObjectError::TooLarge => Housework::Blocked(last),
            _ if self.close_on_alias_damage(last) => Housework::Done,
            _ => Housework::Failed(last),
        }
    }

    /// Builds and commits one transaction: every member's mutations (those in `failed`
    /// contribute only their failure), then every member's outcome record and every retiring
    /// session's removal.
    fn attempt(
        &mut self,
        members: &[Pending],
        failed: &[Option<ObjectError>],
        retiring: &[SessionId],
    ) -> Attempt {
        let names: &dyn NameCheck = &self.names;
        let faults = self.faults;
        let limit = self.options.max_temporaries;
        let mut results: Vec<Result<Vec<u8>, ObjectError>> = Vec::new();
        let mut rebuild = None;
        let mut not_opened = None;
        let mut alias_damage = false;
        let mut orphaned = false;
        let mut generation = 0;
        // Client groups keep the abandonment reserve (#717); retirement (no members) does not.
        // It covers the whole group commit, the outcome records included: between 2 * floor
        // and 2 * floor + reserve, a member whose only effect is recording its failure can be
        // answered `Refused` unrecorded (nothing written, its sequence unused, safe to re-send)
        // where a volume above the band records it, and a new session's first outcome record
        // can refuse an operation that would otherwise commit (a remove of an empty file).
        // Above it they keep the pages only deletes may use (#723), unless this very group is
        // one request of one remove. Decided per attempt, so a delete refused in a larger
        // group gets the lower bound once halving has left it alone.
        let pages = self.volume.allocator().page_count();
        let one_remove = matches!(
            members,
            [member] if matches!(member.mutations[..], [Mutation::Remove { .. }])
        );
        let reserve = if members.is_empty() || faults.drops_abandonment_reserve() {
            0
        } else if one_remove || faults.drops_delete_only_pages() {
            abandonment_reserve(pages, limit)
        } else {
            client_reserve(pages, limit)
        };
        let committed = self.volume.commit(|tx: &mut Transaction<'_, _>| {
            generation = tx.generation();
            tx.parts().space.keep_reserve(reserve);
            {
                let mut writer = match ObjectWriter::new(tx.parts(), names) {
                    Ok(writer) => writer,
                    Err(error) => {
                        not_opened = Some(error);
                        return Err(SlateError::Unsupported);
                    }
                };
                writer.set_temporary_limit(limit);
                for (index, member) in members.iter().enumerate() {
                    if let Some(error) = failed.get(index).and_then(Option::as_ref) {
                        results.push(Err(*error));
                        continue;
                    }
                    writer.set_session(Some(member.session));
                    #[cfg(feature = "test-hooks")]
                    if let Some((session, armed)) = faults.object_faults {
                        writer.inject_faults(if session == member.session {
                            armed
                        } else {
                            ObjectFaults::default()
                        });
                    }
                    writer.take_budget_refusal();
                    let ran = if faults.budget_refused(&member.session, index) {
                        Err((0, writer.refuse_for_budget(ObjectError::TooLarge)))
                    } else {
                        run_operation(&mut writer, &member.mutations)
                    };
                    match ran {
                        Ok(result) => results.push(Ok(result)),
                        Err(_) if writer.alias_damaged => {
                            alias_damage = true;
                            return Err(SlateError::Unsupported);
                        }
                        Err((at, error)) => {
                            let poisoned = writer.poisoned().is_some();
                            let wrote = poisoned || (at > 0 && !faults.skips_rebuild());
                            // A budget refusal can depend on what earlier members of the
                            // transaction did (pages they freed or took): one that is not
                            // first waits for the next transaction, whether or not it wrote,
                            // and only a member that is first records it. A budget refusal is
                            // one its check marked (`refuse_for_budget`), or an engine
                            // `NoSpace`/`TooLarge` that poisoned the writer mid-write.
                            // Semantic refusals (depth, ID exhaustion) are recorded at once.
                            let budget = writer.take_budget_refusal()
                                || (poisoned
                                    && matches!(
                                        error,
                                        ObjectError::NoSpace | ObjectError::TooLarge
                                    ));
                            let defer = budget && index > 0;
                            if wrote || defer {
                                rebuild = Some((index, error, defer));
                                return Err(SlateError::Unsupported);
                            }
                            results.push(Err(error));
                        }
                    }
                }
                orphaned = writer.orphans_written() > 0;
            }
            let parts = tx.parts();
            if !faults.skips_records() {
                for (member, result) in members.iter().zip(&results) {
                    let outcome = outcome_of(
                        member.sequence,
                        member.tag,
                        result.clone(),
                        parts.generation,
                    );
                    let key = outcome_key(&member.session);
                    if let Some(old) = parts.security.get(parts.store, &key)? {
                        let old = Outcome::decode(&old).map_err(|_| {
                            SlateError::InvalidEncoding(super::Corruption::BadRecord)
                        })?;
                        if outcome.rewinds(&old) {
                            return Err(SlateError::HighWaterRewound);
                        }
                    }
                    parts.security.insert(
                        parts.store,
                        parts.space,
                        parts.generation,
                        &key,
                        &outcome.encode()?,
                    )?;
                }
            }
            for session in retiring {
                parts.security.remove(
                    parts.store,
                    parts.space,
                    parts.generation,
                    &outcome_key(session),
                )?;
            }
            Ok(())
        });
        if alias_damage {
            return Attempt::AliasDamage;
        }
        if let Some((index, error, defer)) = rebuild {
            return Attempt::Rebuild {
                index,
                error,
                defer,
            };
        }
        if let Some(error) = not_opened {
            if self.meets_alias_damage(error) {
                return Attempt::AliasDamage;
            }
            return Attempt::NotOpened(error);
        }
        match committed {
            Ok(Committed::Published { generation, .. }) => Attempt::Committed {
                generation,
                results,
                orphaned,
            },
            // Only when no record was written (a negative control): nothing new is durable,
            // the generation stays.
            Ok(Committed::Unchanged { generation }) => Attempt::Committed {
                generation,
                results,
                orphaned,
            },
            Err(_) if self.volume.is_poisoned() => Attempt::Poisoned,
            Err(error) => {
                let error = error.into();
                if self.meets_alias_damage(error) {
                    return Attempt::AliasDamage;
                }
                Attempt::Refused(error)
            }
        }
    }
}

/// The open-time passes over the security state a coordinator serves by, before it admits anyone
/// or writes anything: the orphan records (#550), then the alias records (#706). `Ok(Some(_))` is
/// a state it opens failed closed on.
fn check_open_state<D: BlockDevice>(
    volume: &mut Volume<D>,
    names: &dyn NameCheck,
) -> Result<Option<FailedClosed>, ObjectError> {
    Ok(match check_orphan_state(volume, names)? {
        Some(error) => Some(FailedClosed {
            error,
            aliases: false,
        }),
        None => check_alias_state(volume, names).map(|error| FailedClosed {
            error,
            aliases: true,
        }),
    })
}

/// The volume must be writable, mounted read-write and carry [`INCOMPAT_OUTCOME_RECORDS`];
/// the options in range.
fn check_writer<D: BlockDevice>(
    volume: &Volume<D>,
    options: &CoordinatorOptions,
) -> Result<(), ObjectError> {
    if !(1..=MAX_GROUP_OPERATIONS).contains(&options.max_group)
        || !(1..=MAX_SESSIONS).contains(&options.max_sessions)
        || options.max_held_payload < MAX_IO_BYTES
        || !(1..=MAX_TEMPORARIES_LIMIT).contains(&options.max_temporaries)
        || !(1..=MAX_OUTSTANDING_OPERATIONS).contains(&options.max_outstanding)
    {
        return Err(ObjectError::InvalidName);
    }
    if volume.is_poisoned() {
        return Err(ObjectError::UnknownOutcome);
    }
    if volume.mode() != MountMode::ReadWrite
        || volume.selector().features.incompatible & INCOMPAT_OUTCOME_RECORDS == 0
    {
        return Err(ObjectError::Unsupported);
    }
    Ok(())
}

/// Why an outcome record cannot be served (#718: the open-time pass and the outcome report).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutcomeFault {
    /// The key is not the tag and a 16-byte session ID ([`ObjectError::Corrupt`]).
    KeyLength,
    /// The volume's features do not announce outcome records: an engine that does not know
    /// them would have served around it ([`ObjectError::Unsupported`]).
    NotAnnounced,
    /// The value does not decode ([`Outcome::decode`]'s error).
    Undecodable(ObjectError),
    /// Published after the volume's generation ([`ObjectError::Corrupt`]).
    NewerThanVolume,
    /// Epoch 0, which no boot has: `start_boot` makes epoch 1 or later
    /// ([`ObjectError::Corrupt`]).
    EpochZero,
    /// An epoch above the volume record's boot epoch, which no boot of this volume has had
    /// ([`ObjectError::Corrupt`]).
    FutureEpoch,
    /// The record past [`MAX_SESSIONS`] in its epoch, more than admission allows
    /// ([`ObjectError::Corrupt`]).
    EpochOverfull,
}

impl OutcomeFault {
    /// The error the coordinator refuses to open with.
    pub const fn error(self) -> ObjectError {
        match self {
            Self::NotAnnounced => ObjectError::Unsupported,
            Self::Undecodable(error) => error,
            Self::KeyLength
            | Self::NewerThanVolume
            | Self::EpochZero
            | Self::FutureEpoch
            | Self::EpochOverfull => ObjectError::Corrupt,
        }
    }
}

/// The first outcome record, in key order, that cannot be served.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutcomeProblem {
    /// Its session (epoch and kernel session number), `None` when the key has the wrong length.
    pub session: Option<SessionId>,
    pub fault: OutcomeFault,
}

/// One epoch's outcome records.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EpochCount {
    pub epoch: u64,
    pub records: u64,
}

/// What the outcome records of a generation are (#718), from one streaming pass whose memory
/// does not depend on how many there are: for administration ([`inspect_outcome_records`],
/// [`RecoveryInspection::outcome_report`]). Read-only; it repairs nothing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OutcomeReport {
    /// The volume record's boot epoch: no record may be of a later epoch.
    pub volume_boot_epoch: u64,
    /// The generation read.
    pub generation: u64,
    /// Records, every one counted, those with a problem included.
    pub records: u64,
    /// Epochs with at least one record.
    pub epochs: u64,
    /// The highest epochs seen, at most [`REPORT_EPOCHS`], ascending; `listed` are filled.
    pub highest: [EpochCount; REPORT_EPOCHS],
    pub listed: usize,
    /// Records and epochs below the listed ones.
    pub older_records: u64,
    pub older_epochs: u64,
    /// The most records any one epoch holds.
    pub fullest: u64,
    /// Records whose key is not a session (counted in `records`, in no epoch).
    pub unkeyed: u64,
    /// The first record that cannot be served, and why; `None` when every record can be.
    pub first_problem: Option<OutcomeProblem>,
}

impl OutcomeReport {
    /// The epochs listed, ascending.
    pub fn listed(&self) -> &[EpochCount] {
        &self.highest[..self.listed]
    }

    /// Adds a finished epoch: kept among the highest, the lowest listed one moved to the totals.
    fn finish_epoch(&mut self, epoch: EpochCount) {
        self.epochs += 1;
        self.fullest = self.fullest.max(epoch.records);
        if self.listed == REPORT_EPOCHS {
            self.older_records += self.highest[0].records;
            self.older_epochs += 1;
            self.highest.copy_within(1.., 0);
            self.highest[REPORT_EPOCHS - 1] = epoch;
        } else {
            self.highest[self.listed] = epoch;
            self.listed += 1;
        }
    }
}

/// What the pass found besides the report: records of epochs below `keep_from`, and of
/// epoch `current`.
struct Scanned {
    report: OutcomeReport,
    below: usize,
    current: usize,
}

/// The one pass over the outcome records of the current generation (#718): one cursor, one
/// decoded leaf, one counter per epoch (records are in key order, so by epoch). Each record
/// is checked in the order the open always checked it (key length, features, decode,
/// generation), then for epoch 0, an epoch above the volume record's (unless
/// `check_epochs` is false: a negative control) and the bound per epoch. With `stop`, it
/// stops at the first problem.
fn scan_outcomes<D: BlockDevice>(
    volume: &mut Volume<D>,
    keep_from: u64,
    current: u64,
    check_epochs: bool,
    stop: bool,
) -> Result<Scanned, ObjectError> {
    let generation = volume.generation();
    let volume_boot_epoch = volume.volume_record().boot_epoch;
    let featured = volume.selector().features.incompatible & INCOMPAT_OUTCOME_RECORDS != 0;
    let security: BTree = volume.security()?;
    let mut pages = volume.reader()?;
    let start = [SECURITY_OUTCOME_TAG];
    let end = [SECURITY_OUTCOME_TAG + 1];
    let mut cursor = security.range(
        &mut pages,
        Bound::Included(&start[..]),
        Bound::Excluded(&end[..]),
    )?;
    let mut scanned = Scanned {
        report: OutcomeReport {
            volume_boot_epoch,
            generation,
            ..OutcomeReport::default()
        },
        below: 0,
        current: 0,
    };
    let report = &mut scanned.report;
    let mut epoch: Option<EpochCount> = None;
    while let Some(record) = cursor.next(&mut pages)? {
        report.records += 1;
        let session = session_of(&record.key);
        let fault = match session {
            Some(session) => {
                let id = session.boot_epoch();
                match &mut epoch {
                    Some(open) if open.epoch == id => open.records += 1,
                    _ => {
                        if let Some(done) = epoch.take() {
                            report.finish_epoch(done);
                        }
                        epoch = Some(EpochCount {
                            epoch: id,
                            records: 1,
                        });
                    }
                }
                if id < keep_from {
                    scanned.below += 1;
                }
                if id == current {
                    scanned.current += 1;
                }
                if !featured {
                    Some(OutcomeFault::NotAnnounced)
                } else {
                    // `decode_current`'s two checks, told apart for the report.
                    match Outcome::decode(&record.value) {
                        Err(error) => Some(OutcomeFault::Undecodable(error)),
                        Ok(outcome) if outcome.generation > generation => {
                            Some(OutcomeFault::NewerThanVolume)
                        }
                        Ok(_) if id == 0 => Some(OutcomeFault::EpochZero),
                        Ok(_) if check_epochs && id > volume_boot_epoch => {
                            Some(OutcomeFault::FutureEpoch)
                        }
                        Ok(_) if epoch.is_some_and(|open| open.records > MAX_SESSIONS as u64) => {
                            Some(OutcomeFault::EpochOverfull)
                        }
                        Ok(_) => None,
                    }
                }
            }
            None => {
                report.unkeyed += 1;
                Some(OutcomeFault::KeyLength)
            }
        };
        if let Some(fault) = fault {
            if report.first_problem.is_none() {
                report.first_problem = Some(OutcomeProblem { session, fault });
                if stop {
                    break;
                }
            }
        }
    }
    if let Some(done) = epoch {
        report.finish_epoch(done);
    }
    Ok(scanned)
}

/// What the open needs, all of it found or reserved before anything is written.
struct OpenScan {
    /// Records below `keep_from`: the retirement backlog.
    backlog: usize,
    keep_from: u64,
    /// The current boot's recorded sessions, in their reserved room (no room when read-only).
    durable: SessionSet,
    /// The ended sessions' room (none when read-only).
    retired: SessionSet,
}

/// The open-time pass for a coordinator of `boot_epoch` (#718), before anything is written:
/// a record that cannot be served refuses the open with its error. A writable coordinator's
/// two session sets are reserved here too, and the current boot's recorded sessions read into
/// the first, so a heap that cannot give the room refuses the open ([`ObjectError::NoSpace`])
/// before `start_boot`'s epoch commit. A read-only coordinator admits and ends nothing: its
/// sets have no room and nothing is read into them.
fn scan_for_open<D: BlockDevice>(
    volume: &mut Volume<D>,
    boot_epoch: u64,
    faults: CoordinatorFaults,
    writable: bool,
) -> Result<OpenScan, ObjectError> {
    // Owner decision (2026-12-07): keep the previous boot's records only. Older ones are
    // removed in batches by later commits; until then they are refused like any session of
    // an earlier boot and inquiry does not answer for them.
    let keep_from = if faults.retires_previous() {
        boot_epoch
    } else {
        boot_epoch.saturating_sub(1)
    };
    let scanned = scan_outcomes(
        volume,
        keep_from,
        boot_epoch,
        !faults.skips_epoch_check(),
        true,
    )?;
    if let Some(problem) = scanned.report.first_problem {
        return Err(problem.fault.error());
    }
    let (durable, retired) = if writable {
        if faults.refuses_session_room() {
            return Err(ObjectError::NoSpace);
        }
        let durable = current_sessions(volume, boot_epoch, scanned.current)?;
        (durable, SessionSet::reserved(MAX_ENDED)?)
    } else {
        (SessionSet::default(), SessionSet::default())
    };
    Ok(OpenScan {
        backlog: scanned.below,
        keep_from,
        durable,
        retired,
    })
}

/// The session an outcome key names, if it has the right length.
fn session_of(key: &[u8]) -> Option<SessionId> {
    key.get(1..)
        .and_then(|body| <[u8; SESSION_ID_BYTES]>::try_from(body).ok())
        .map(SessionId)
}

/// The recorded sessions of `epoch`, `count` of them as the pass found (at most
/// [`MAX_SESSIONS`]), read in key order into a set reserved at [`MAX_SESSIONS`].
fn current_sessions<D: BlockDevice>(
    volume: &mut Volume<D>,
    epoch: u64,
    count: usize,
) -> Result<SessionSet, ObjectError> {
    let mut found = SessionSet::reserved(MAX_SESSIONS)?;
    if count == 0 {
        return Ok(found);
    }
    let security: BTree = volume.security()?;
    let mut pages = volume.reader()?;
    let start = outcome_key(&SessionId::new(epoch, 0));
    let next = epoch
        .checked_add(1)
        .map(|next| outcome_key(&SessionId::new(next, 0)));
    let past_tag = [SECURITY_OUTCOME_TAG + 1];
    let end: &[u8] = match &next {
        Some(next) => next,
        None => &past_tag,
    };
    let mut cursor = security.range(
        &mut pages,
        Bound::Included(&start[..]),
        Bound::Excluded(end),
    )?;
    while let Some(record) = cursor.next(&mut pages)? {
        // The generation the pass read: the same records, so never more than it counted.
        if found.0.len() == count {
            return Err(ObjectError::Corrupt);
        }
        found
            .0
            .push(session_of(&record.key).ok_or(ObjectError::Corrupt)?);
    }
    Ok(found)
}

/// Every recorded session, as the open before #718 held them (a negative control only).
fn every_session<D: BlockDevice>(volume: &mut Volume<D>) -> Result<Vec<SessionId>, ObjectError> {
    let security: BTree = volume.security()?;
    let mut pages = volume.reader()?;
    let start = [SECURITY_OUTCOME_TAG];
    let end = [SECURITY_OUTCOME_TAG + 1];
    let mut cursor = security.range(
        &mut pages,
        Bound::Included(&start[..]),
        Bound::Excluded(&end[..]),
    )?;
    let mut every = Vec::new();
    while let Some(record) = cursor.next(&mut pages)? {
        every.push(session_of(&record.key).ok_or(ObjectError::Corrupt)?);
    }
    Ok(every)
}

/// Decodes an outcome record of a volume at `generation`. A record published after that
/// generation belongs to no commit of this volume's history (an inconsistent or planted tree,
/// not a rollback, which would lack the record): refused ([`ObjectError::Corrupt`]), as an
/// object record whose revision is after the generation being read is (#542).
fn decode_current(value: &[u8], generation: u64) -> Result<Outcome, ObjectError> {
    let outcome = Outcome::decode(value)?;
    if outcome.generation > generation {
        return Err(ObjectError::Corrupt);
    }
    Ok(outcome)
}

/// Checks every outcome record of the current generation (host and administrative, beside
/// `check_volume_namespace`, which does not decode outcome records) with the coordinator's
/// open-time pass (#718): a 0x05 record on a volume without [`INCOMPAT_OUTCOME_RECORDS`] is
/// [`ObjectError::Unsupported`]; a record that does not decode, or whose generation is above
/// the volume's, is refused as the decoder refuses it; a record of epoch 0 or of an epoch
/// above the volume record's boot epoch, and an epoch with more than [`MAX_SESSIONS`]
/// records, are [`ObjectError::Corrupt`]. Returns how many records there are.
pub fn check_outcome_records<D: BlockDevice>(volume: &mut Volume<D>) -> Result<usize, ObjectError> {
    let scanned = scan_outcomes(volume, 0, 0, true, true)?;
    match scanned.report.first_problem {
        Some(problem) => Err(problem.fault.error()),
        None => Ok(scanned.report.records as usize),
    }
}

/// The outcome report of the current generation (#718): the same pass as
/// [`check_outcome_records`], run to the end, in memory that does not grow with the records.
/// Only a device or tree error is an error; what is wrong with the records is in the report.
pub fn inspect_outcome_records<D: BlockDevice>(
    volume: &mut Volume<D>,
) -> Result<OutcomeReport, ObjectError> {
    scan_outcomes(volume, 0, 0, true, false).map(|scanned| scanned.report)
}

impl<D: BlockDevice> RecoveryInspection<D> {
    /// The outcome report of the inspected generation (#718, [`inspect_outcome_records`]):
    /// for an administrator after the coordinator refused to open. Read-only, and it repairs
    /// nothing.
    pub fn outcome_report(&mut self) -> Result<OutcomeReport, ObjectError> {
        inspect_outcome_records(self.inspected())
    }
}

/// Makes room for one more item without letting the capacity pass `bound` (#718): when full,
/// the capacity doubles (at least 4), capped at `bound`, reserved exactly. Past the bound (a
/// caller's invariant broken) it grows by one rather than fail.
fn grow_within<T>(items: &mut Vec<T>, bound: usize) {
    if items.len() < items.capacity() {
        return;
    }
    let target = (items.capacity() * 2)
        .max(4)
        .min(bound)
        .max(items.len() + 1);
    items.reserve_exact(target - items.len());
}

/// Gives a vector's spare memory back after a removal, as a map's nodes would be (#711): once
/// a quarter or less of the capacity is in use, it comes down to twice the length, the
/// entries in the same order; an empty vector is freed outright. It never fails or aborts for
/// want of memory: the smaller block is reserved fallibly (the service's allocator has no
/// `realloc`, so shrinking in place would allocate), and when it cannot be had the vector and
/// its capacity are simply kept.
fn give_back_spare<T>(items: &mut Vec<T>) {
    if items.len() > items.capacity() / 4 {
        return;
    }
    if items.is_empty() {
        *items = Vec::new();
        return;
    }
    let mut smaller = Vec::new();
    if smaller.try_reserve_exact(items.len() * 2).is_ok() {
        smaller.append(items);
        *items = smaller;
    }
}

/// Applies an operation's mutations in order; on failure, the index of the one that failed.
fn run_operation(
    writer: &mut ObjectWriter<'_>,
    mutations: &[Mutation],
) -> Result<Vec<u8>, (usize, ObjectError)> {
    let mut last = Vec::new();
    for (at, mutation) in mutations.iter().enumerate() {
        last = mutation.apply(writer).map_err(|error| (at, error))?;
    }
    Ok(last)
}

fn outcome_of(
    sequence: u64,
    tag: RequestTag,
    result: Result<Vec<u8>, ObjectError>,
    generation: u64,
) -> Outcome {
    match result {
        Ok(result) => Outcome {
            sequence,
            tag,
            status: STATUS_OK,
            result,
            generation,
        },
        Err(error) => Outcome {
            sequence,
            tag,
            status: error.status(),
            result: Vec::new(),
            generation,
        },
    }
}

fn completion(member: &Pending, disposition: Disposition) -> Completion {
    Completion {
        operation: member.operation,
        session: member.session,
        sequence: member.sequence,
        disposition,
    }
}

#[cfg(test)]
mod tests {
    //! The sorted session vector (#711) against `BTreeMap`, the map it replaces.
    use super::*;
    use std::collections::BTreeMap;

    /// A small deterministic generator (xorshift64), so the random runs repeat.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    fn value(latest: u64) -> Session {
        Session {
            latest,
            outstanding: (latest % 3 == 0).then_some(OperationId(latest)),
        }
    }

    fn same(sessions: &Sessions, model: &BTreeMap<SessionId, Session>) {
        assert_eq!(sessions.0.len(), model.len());
        assert!(
            sessions.keys().eq(model.keys()),
            "same IDs in the same order"
        );
        for (id, session) in model {
            assert_eq!(sessions.get(id), Some(session));
            assert!(sessions.contains_key(id));
        }
    }

    #[test]
    fn sessions_stay_sorted_without_duplicates() {
        let mut sessions = Sessions::default();
        for number in [5, 1, 9, 1, 3, 9, 7] {
            sessions.insert(SessionId::new(2, number), value(number));
        }
        let numbers: Vec<u64> = sessions
            .keys()
            .map(|id| u64::from_be_bytes(id.bytes()[8..].try_into().unwrap()))
            .collect();
        assert_eq!(numbers, [1, 3, 5, 7, 9]);
        // An earlier boot epoch sorts first, as the big-endian ID bytes order it.
        sessions.insert(SessionId::new(1, 100), value(100));
        assert_eq!(sessions.keys().next(), Some(&SessionId::new(1, 100)));
    }

    #[test]
    fn inserting_a_present_session_replaces_its_value() {
        let mut sessions = Sessions::default();
        let id = SessionId::new(1, 4);
        sessions.insert(id, value(1));
        sessions.insert(id, value(6));
        assert_eq!(sessions.0.len(), 1);
        assert_eq!(sessions.get(&id), Some(&value(6)));
        sessions.get_mut(&id).unwrap().latest = 8;
        assert_eq!(sessions.get(&id).map(|found| found.latest), Some(8));
    }

    #[test]
    fn removal_takes_only_the_named_session() {
        let mut sessions = Sessions::default();
        for number in 0..8 {
            sessions.insert(SessionId::new(1, number), value(number));
        }
        sessions.remove(&SessionId::new(1, 3));
        sessions.remove(&SessionId::new(1, 3));
        sessions.remove(&SessionId::new(2, 3));
        assert_eq!(sessions.0.len(), 7);
        assert!(!sessions.contains_key(&SessionId::new(1, 3)));
        assert!(sessions.get(&SessionId::new(1, 3)).is_none());
        assert!(sessions.get_mut(&SessionId::new(1, 3)).is_none());
        for number in (0..8).filter(|number| *number != 3) {
            assert!(sessions.contains_key(&SessionId::new(1, number)));
        }
    }

    #[test]
    fn sessions_hold_the_bound() {
        // MAX_SESSIONS entries, inserted in descending order (every insert at the front).
        let mut sessions = Sessions::default();
        let mut model = BTreeMap::new();
        for number in (0..MAX_SESSIONS as u64).rev() {
            let id = SessionId::new(3, number * 7);
            sessions.insert(id, value(number));
            model.insert(id, value(number));
        }
        same(&sessions, &model);
        for number in (0..MAX_SESSIONS as u64).step_by(2) {
            let id = SessionId::new(3, number * 7);
            sessions.remove(&id);
            model.remove(&id);
        }
        same(&sessions, &model);
    }

    #[test]
    fn removing_sessions_gives_their_memory_back() {
        let mut sessions = Sessions::default();
        for number in 0..MAX_SESSIONS as u64 {
            sessions.insert(SessionId::new(1, number), value(number));
        }
        for number in 0..MAX_SESSIONS as u64 - 10 {
            sessions.remove(&SessionId::new(1, number));
            assert!(sessions.0.capacity() < 4 * (sessions.0.len() + 1));
            // The sessions left are still in order after each shrink.
            assert!(sessions.keys().eq((number + 1..MAX_SESSIONS as u64)
                .map(|left| SessionId::new(1, left))
                .collect::<Vec<_>>()
                .iter()));
        }
        for number in MAX_SESSIONS as u64 - 10..MAX_SESSIONS as u64 {
            sessions.remove(&SessionId::new(1, number));
        }
        assert_eq!(
            sessions.0.capacity(),
            0,
            "nothing kept once every session has gone"
        );
    }

    #[test]
    fn sessions_match_a_btree_map_on_random_operations() {
        for seed in 1..=16u64 {
            let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
            let mut sessions = Sessions::default();
            let mut model: BTreeMap<SessionId, Session> = BTreeMap::new();
            for _ in 0..4_000 {
                let roll = rng.next();
                // A small ID space, so inserts hit present IDs and removals hit absent ones.
                let id = SessionId::new(roll % 3, (roll >> 8) % 300);
                let latest = rng.next() % 1_000;
                match roll >> 60 {
                    0..=7 => {
                        sessions.insert(id, value(latest));
                        model.insert(id, value(latest));
                    }
                    8..=12 => {
                        sessions.remove(&id);
                        model.remove(&id);
                    }
                    _ => {
                        if let Some(found) = sessions.get_mut(&id) {
                            found.latest = latest;
                        }
                        if let Some(found) = model.get_mut(&id) {
                            found.latest = latest;
                        }
                    }
                }
                assert_eq!(sessions.contains_key(&id), model.contains_key(&id));
                assert_eq!(sessions.get(&id), model.get(&id));
            }
            same(&sessions, &model);
        }
    }

    /// #718: the session sets match `BTreeSet`, the set they replace, and keep exactly the room
    /// reserved at their bound, filled to it and emptied again.
    #[test]
    fn session_sets_match_a_btree_set_and_keep_their_reserved_capacity() {
        const BOUND: usize = 300;
        for seed in 1..=16u64 {
            let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
            let mut set = SessionSet::reserved(BOUND).unwrap();
            let mut model = std::collections::BTreeSet::new();
            for _ in 0..6_000 {
                let roll = rng.next();
                // At most `BOUND` distinct IDs, so the callers' bound holds.
                let id = SessionId::new(roll % 3, (roll >> 8) % 100);
                // Inserts dominate in bursts, so the set fills to the bound and empties again.
                if (roll >> 59) < 18 || (model.contains(&id) && (roll >> 59) < 22) {
                    set.insert(id).unwrap();
                    model.insert(id);
                } else {
                    assert_eq!(set.remove(&id), model.remove(&id));
                }
                assert!(set.len() <= BOUND);
                assert_eq!(set.0.capacity(), BOUND);
                assert_eq!(set.contains(&id), model.contains(&id));
            }
            assert!(set.iter().eq(model.iter()));
        }
    }

    /// #718 review L1 and L3: a full set refuses a new session and stays as it was, in every
    /// build (no reallocation past its room); a present session is still accepted; a set with
    /// no room (a read-only coordinator's) refuses every session.
    #[test]
    fn a_full_session_set_refuses_and_never_grows() {
        let mut set = SessionSet::reserved(4).unwrap();
        for number in 0..4 {
            set.insert(SessionId::new(1, number)).unwrap();
        }
        assert!(set.is_full());
        assert_eq!(set.insert(SessionId::new(1, 99)), Err(ObjectError::NoSpace));
        assert_eq!(set.0.capacity(), 4);
        assert_eq!(set.len(), 4);
        assert!(!set.contains(&SessionId::new(1, 99)));
        assert_eq!(set.insert(SessionId::new(1, 2)), Ok(()), "already present");
        assert!(set.remove(&SessionId::new(1, 0)));
        assert_eq!(set.insert(SessionId::new(1, 99)), Ok(()));
        assert_eq!(set.0.capacity(), 4);
        let mut none = SessionSet::default();
        assert_eq!(none.insert(SessionId::new(1, 1)), Err(ObjectError::NoSpace));
        assert_eq!(none.0.capacity(), 0);
    }

    #[test]
    fn growing_within_a_bound_doubles_up_to_it_and_never_past() {
        let mut items: Vec<u64> = Vec::new();
        let mut capacities = Vec::new();
        for item in 0..MAX_SESSIONS as u64 {
            grow_within(&mut items, MAX_SESSIONS);
            items.push(item);
            if capacities.last() != Some(&items.capacity()) {
                capacities.push(items.capacity());
            }
        }
        assert_eq!(
            capacities,
            [4, 8, 16, 32, 64, 128, 256, 512, 1024],
            "doubling from 4 to the bound"
        );
        // After a shrink to an odd capacity, growth stops at the bound.
        items.truncate(300);
        give_back_spare(&mut items);
        items.truncate(150);
        give_back_spare(&mut items);
        assert_eq!(items.capacity(), 300);
        while items.len() < MAX_SESSIONS {
            grow_within(&mut items, MAX_SESSIONS);
            items.push(0);
            assert!(items.capacity() <= MAX_SESSIONS, "{}", items.capacity());
        }
        assert_eq!(items.capacity(), MAX_SESSIONS);
    }
}
