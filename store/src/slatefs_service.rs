//! The storage service on a SlateFS volume, slice 1 of FS3 (#550): `docs/SLATEFS-CORE.md`
//! section 7 and the #550 slice 1 entry of its amendment log.
//!
//! Everything here runs on the host too and is tested against the real engine; the storage
//! service program runs it through `slatefs_loop`. The module exists only with the store's
//! `slatefs-service` feature, which the program turns on. It lives outside the engine
//! (`slatefs/`), so it may use the native ABI's v2 types; the engine is reached only through
//! its public API.
//!
//! **What a disk looks like** ([`detect`]). The v4 superblock magic in either superblock block is
//! v4; the SlateFS selector magic in the first sector of any of the four selector copies is
//! SlateFS; v4 superblock blocks and SlateFS genesis pages (0 to 6) that are all zero are blank;
//! anything else is unknown. Neither "blank" nor "unknown" says that the v4 engine may open the
//! disk: it looks at the two superblock blocks only and formats when both are zero, so it would
//! erase a SlateFS volume whose selector sectors were destroyed (unknown here), and one whose first
//! 28 KiB were (blank here). `slatefs_loop::choose_engine` decides what serves a disk and what is
//! refused. Detection only reads. Nothing in this module ever formats (`slatefs_probe_disk` does,
//! for the test lanes, on the host).
//!
//! **Mount** ([`SlateService::start`]). Every check that can refuse (normal mount itself, the
//! record features, the boot plan) runs on a read-only mount, which never writes; only then is
//! the volume mounted read-write (which may restore degraded selector redundancy) with the
//! 4 MiB page cache. A volume normal mount refuses is reported as such
//! ([`Notice::MountRefused`]) and nothing is served: no older generation is mounted, and the
//! read-only administrative inspection is offered, not opened
//! ([`SlateService::into_recovery_inspection`] is the explicit entry point).
//!
//! **Boot or restart** ([`boot_plan`]). A pure function of what the kernel hands the instance
//! (#709) and the volume record's boot epoch: nothing handed over is a new boot
//! (`start_boot`); an epoch equal to the volume's is a same-boot restart (`resume`); a
//! handed-over 0, or one that differs from the volume's, is refused and nothing is served.
//!
//! **Requests** ([`SlateService::serve`]). The kernel-attested values ([`Attested`], from the
//! kernel-written part of the frame, never from the client's header) give the session, the
//! holder and the capability; a session number is bound to the holder of its first
//! authorised request (#725: the scope is resolved first, so a request whose capability
//! reaches nothing binds nothing). A session is bound in one of two tables (#725, owner
//! decision 2026-12-09): the writer table (`MAX_SESSIONS`) once a mutation of it has passed
//! the refusals and the scope, the reader table ([`MAX_READER_SESSIONS`]) while its authorised
//! requests have been reads and `COMMIT`s only; a reader moves to the writer table at its first
//! such mutation. A number is in at most one of them, and a number bound in either to another
//! holder is refused.
//! Once the volume has failed closed (an inconsistent orphan state, found by cleanup or, for a
//! record already there, when the coordinator opens, or damaged alias records, found by either or
//! by a request), every client request, reads included, answers `Corrupt` (owner ruling
//! 2026-12-08), from the first request on. Reads take no admission slot in the
//! coordinator and no writer slot: an authorised read binds its session in the reader table
//! (one of [`MAX_READER_SESSIONS`]) until the session ends or makes a mutation, so readers can
//! refuse a new reader (`TooManySessions`) but never a writer: an admitted
//! session reads as itself through `read_as` (its temporaries), any other plainly. A mutation
//! runs `admit`, then `begin` (with the [`request_tag`]), its targets opened through `read_as`
//! with the capability's scope (both folders of a rename), `stage`, `commit` and `run`, in one
//! step; anything that fails before `commit` is `abandon`ed. `Denied` and out of scope answer
//! `NotFound` with the same status, generation and length as absence; the time taken can
//! differ (an out-of-scope object costs an ancestry walk).
//!
//! **Replacing a file** (#551). A link with an expected revision, and a rename with one at its
//! payload's end, replace the file at the new name only if it has that revision. The look at it
//! (`check_targets`) comes after the record, so that a re-send of one that succeeded is answered
//! from it, and in the same step as the mutation, so that nothing changes the file in between.
//!
//! **v1 requests** ([`SlateService::serve_v1`], `slatefs_v1`): three reads through the folders with
//! fixed IDs, which bind no session and change nothing; every other one is a store error.
//!
//! **Already recorded** (#761). A mutation about to be refused because its capability reaches
//! nothing, a fixed ID in its header is refused, or the writer table is full is first looked for in
//! its session's record: an earlier instance may have applied it and exited before completing it.
//! If the session's latest record has its sequence and its tag, the recorded outcome is the
//! answer, whole, with nothing run, bound or written. This is the one exception to the `NotFound`,
//! `Stale` and `TooManySessions` of those three (owner decision 2026-12-30); every other request
//! gets the plain refusal, which says nothing of the record. If the record cannot be read the
//! answer is that error, never the refusal.
//!
//! **Permissions** (#706). The capability becomes the engine scope it reaches through
//! [`CapabilityScopes::resolve`], before the session is bound: [`AliasScopes`] reads the alias
//! record of its fixed ID ([`NoAliases`] resolves nothing). Absent is `NotFound`, but for a request
//! already recorded (above): no session slot is taken, nothing is written and no outcome is
//! recorded. Damaged, a read the device failed included, closes the volume to every client
//! ([`Notice::AliasesDamaged`]) and is never answered as absent. The same capability's fixed ID in
//! the header, as the object or as the folder a rename or link goes to, means that folder, with
//! epoch 0 or the folder's own (else `Stale`); any other fixed ID is `NotFound`, whether or not it
//! has an alias (both with the same exception); an object ID goes to the scope check unchanged
//! (`named_object`). Nothing here names a fixed launch ID or maps one by name.
//!
//! **Sequences and re-sends** (owner ruling 2026-12-08). Reads and `COMMIT` echo their
//! sequence. A mutation's sequence is its session's mutation sequence (the latest recorded
//! plus one), and its outcome is recorded with the request's tag. The completion's generation
//! is the one that recorded the outcome, or 0 when the answer is not from a record: a non-zero
//! generation means the sequence is used, without exception. Generation 0 does not say that the
//! sequence is free: a `NotFound`, `Stale` or `TooManySessions` given before `begin` says only that
//! the session's latest record is not this request (another request, or a later one, may have used
//! the sequence), and `Corrupt`, `UnknownOutcome` and an `Invalid` without a latest number say nothing
//! of it. The same sequence with the identical request (through the same capability) returns the
//! recorded outcome (or, if nothing was recorded, runs once); with a different request, or for an
//! older sequence, it is [`V2Status::SequenceUsed`] with the record's generation, nothing run. v2
//! has no inquiry operation: after `UnknownOutcome` the client re-sends the identical request with
//! the same sequence, and that re-send is the inquiry.
//!
//! **Unknown outcomes.** Answered [`V2Status::UnknownOutcome`]; the volume is reopened and the
//! coordinator resumed with the same boot epoch. The service never runs the operation again
//! on its own; only the client's identical re-send can, and only if it was not recorded.
//!
//! **Sessions end** ([`SlateService::session_ended`]) when the kernel says so (#710): the end
//! is queued and presented at once, by itself; if it cannot complete then, it stays queued and
//! the scheduled steps below present it, a few per step. The coordinator abandons the session's
//! temporaries and retires its record, and the session is refused meanwhile. The end is offered
//! for acknowledgement to the kernel ([`SlateService::take_acknowledgeable`]) only once both are
//! durable; then the service forgets the session. After a reopen, every end still waiting for
//! retirement is presented again.
//!
//! **Scheduled maintenance** ([`SlateService::idle`], [`SlateService::after_completion`]; owner
//! decision 2026-12-22, #729): one step per idle call, and under sustained requests one step
//! every [`HOUSEKEEPING_EVERY`] completions. A step is either up to [`ENDS_PER_STEP`] queued
//! session ends or one housekeeping `run_once`. It never loops on its own.
//!
//! - *Runnable.* Housekeeping is runnable when [`housekeeping_may_run`] says so: while
//!   `housekeeping_pending()` and neither `housekeeping_blocked()` nor `housekeeping_failed()`;
//!   while either is set, once after a client commit or a timer tick, which arm one try (in an
//!   idle step or under requests alike). Only a housekeeping step uses an armed try up: an ends
//!   step taken first leaves it armed, and any number of commits and ticks arm one. That step is
//!   a real try even while housekeeping is suspended
//!   ([`Coordinator::retry_suspended_housekeeping`]); a try that fails leaves housekeeping
//!   waiting for the next commit or tick. Armed or not, housekeeping keeps to its turn, so tries
//!   that keep failing cost the ends every other step at most.
//!   Session ends are runnable when at least one queued end is eligible: not presented yet,
//!   refused for something other than space, refused for space with more room now than then
//!   (next item), or re-armed by a timer tick.
//! - *Turns.* `idle` and `after_completion` share one turn. When both sides are runnable the
//!   side that did not take the last scheduled step takes this one, so neither takes two in a
//!   row; when one is runnable it takes every step, and the other is owed one step, not
//!   more, once it becomes runnable. The presentation of an end on delivery is not a
//!   scheduled step and leaves the turn alone.
//! - *Ends refused for space.* Such an end waits, remembering the room it was refused in:
//!   F (the free pages), S = F + R (R the retired pages) and the commit floor, the values the
//!   planner's space rules compare. It is eligible again when F, S or S - 2 x floor is
//!   higher than remembered. The generation alone does not count, nor does R alone: a
//!   reclaim can bring F no higher than S, and `end_session` publishes one itself when it can
//!   help. Two things those values do not show can also let an end pass (the shape of the trees
//!   its commit rewrites, and a reclaim the coordinator suppressed at that generation), so
//!   each timer tick makes every waiting end eligible once: one round of them a tick. A
//!   waiting end is passed over, so it never hides an eligible one behind it.
//! - *Ends refused for anything else* (the transaction budget, a device error before
//!   writing) go to the back of the queue and stay eligible, but do not by themselves keep
//!   `idle` asking for another step. An unknown outcome reopens the volume, after which every
//!   queued end is eligible; an idle step that reopened it asks for no further step, so a device
//!   that keeps failing costs one reopened step per wake-up. A session with a request
//!   outstanding cannot be met here: the service answers each request in one step.
//!
//! **Encrypted volumes** (#713): a volume with encrypted extents (incompatible bit 0) is
//! refused on the read-only probe mount with [`Notice::UnservableFeatures`]: not served, nothing
//! written. Key attachment, a real key provider and an entropy source are slice 4 / #555.
//!
//! **Slice 4 blockers** (`docs/SLATEFS-CORE.md`, this slice's entry, item 16): a session end
//! whose abandonment is refused for space on a full volume cannot be acknowledged, so the
//! kernel's 48 pending ends fill and new v2 sessions get `EAGAIN`; and a double `start_boot` in
//! one kernel boot retires the previous boot's outcome records one boot early.
//!
//! **Memory** ([`memory_budget`]): the 8 MiB heap split by checked arithmetic over the real
//! constants, the session tables at `MAX_SESSIONS` (the reader table at
//! [`MAX_READER_SESSIONS`] within that line, by measurement) and a transaction's working memory
//! ([`TRANSACTION_WORKING_BYTES`]) included. An ended session is kept only
//! until its outcome record is retired, so nothing grows with the sessions ended in a boot;
//! and since #718 nothing grows with the outcome records of earlier boots, which stay on the
//! volume ([`Notice::OutcomeBacklog`] reports more than [`BACKLOG_NOTICE_RECORDS`] of them).
//!
//! **Open refusals** (#718). A coordinator that refuses to open (an impossible set of outcome
//! records is `Corrupt`, refused before anything is written) is reported
//! ([`Notice::OpenFailed`]) and nothing is served; read-only inspection is offered as for a
//! mount refusal ([`SlateService::into_recovery_inspection`]), with an outcome-record report.
//! Nothing repairs the volume.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use core::fmt;

use clean_slate_block::{
    BlockDevice, BlockIoError, BlockRequestError, BlockTransportError, BlockUnsupportedError,
};
use clean_slate_native_abi::object::{FolderEntryKind, SYSCALL_NR_CAP_OBJECT};
use clean_slate_native_abi::storage_report::{
    StorageErrorCode, StorageReport, StorageReportCode, STORAGE_CLOSED_BY_ALIASES,
    STORAGE_FEATURE_ENCRYPTED,
};
use clean_slate_native_abi::storage_v2::{
    decode_v2_rename_input, validate_v2_cursor, validate_v2_name, V2Attestation, V2Completion,
    V2Header, V2Op, V2Record, V2Status, OBJECT_OP_V2_REQUEST, OBJECT_REQUEST_V2,
    V2_ATTESTATION_BYTES, V2_COMPLETION_BYTES, V2_FRAME_PAYLOAD_BYTES, V2_HEADER_BYTES,
    V2_MAX_SLICE_BYTES, V2_NO_REVISION_CHECK,
};
use clean_slate_service_fixtures::{
    ObjectServiceRequest, OBJECT_MAX_BUFFER_PAYLOAD_BYTES, OBJECT_SERVICE_REQUEST_BYTES,
    STORAGE_SERVICE_HEAP_BYTES,
};

use crate::heap::HeapStats;
use crate::slatefs::crypto::CryptoError;
use crate::slatefs::BACKLOG_NOTICE_RECORDS;
use crate::slatefs::{
    AliasLookup, Begun, Coordinator, CoordinatorOptions, Corruption, Disposition, Features,
    FormatRequest, GeometryError, MountError, MountOptions, Mutation, NameCheck, ObjectError,
    ObjectInfo, ObjectKind, Outcome, Overwrite, RecoveryInspection, RequestTag, ResultObject,
    Scope, SessionEndSpace, SessionId, SlateError, Volume, DEFAULT_CACHE_BYTES, DIRTY_PLAN_BYTES,
    GENESIS_RESERVED_PAGES, INCOMPAT_ENCRYPTED_EXTENTS, INCOMPAT_FIXED_ALIASES,
    INCOMPAT_ORPHAN_RECORDS, INCOMPAT_OUTCOME_RECORDS, MAX_IO_BYTES, MAX_LIST_ENTRIES,
    MAX_SESSIONS, OBJECT_ID_BASE, PAGE_SIZE, RESERVE_FULL_VOLUME_PAGES, RETIRE_BATCH,
    SELECTOR_MAGIC, TEMPORARY_NAME,
};
use crate::slatefs_v1::ListPlaces;
use crate::{superblock_format_version, SLATEFS_SERVICE_MAX_TEMPORARIES, SUPERBLOCK_SLOTS};

// --- Memory -------------------------------------------------------------------------------

/// The service's heap: what the kernel maps for the object service.
pub const SERVICE_HEAP_BYTES: usize = STORAGE_SERVICE_HEAP_BYTES as usize;
/// The clean page cache (section 9: 4 MiB).
pub const SERVICE_CACHE_BYTES: usize = DEFAULT_CACHE_BYTES;
/// The most client bytes the coordinator may hold: write data and names together (#731). One
/// request runs at a time and is begun, staged and committed in one step (and the coordinator
/// holds one operation at most, [`SERVICE_MAX_OUTSTANDING`]), so it never holds more than one
/// request's bytes: the 64 KiB a request carries, the least the coordinator accepts.
pub const SERVICE_HELD_PAYLOAD_BYTES: usize = MAX_IO_BYTES;
/// The bound on the cache's index per cached page that the #557 tests pin (125 bytes
/// measured; 160 allowed).
pub const CACHE_INDEX_BYTES_PER_PAGE: usize = 160;
/// The bound on what one session costs in the session tables: the coordinator's admitted
/// sessions (16-byte ID, 24-byte state), its durable set (16) and its set of ended sessions
/// awaiting retirement (16), sorted vectors; this module's holder binding (16), ended map
/// (16), queued end (16), why that end was refused (40, only while it is, #729) and
/// acknowledgeable end (16), with ordered-map node overhead. Each
/// holds at most `MAX_SESSIONS` entries through this module, whose sessions are all of the
/// current boot. It does not cover the reader table (#725, [`MAX_READER_SESSIONS`] entries of
/// 16 bytes, measured at about 35 bytes each with node overhead): that table is covered by
/// the `session_tables` line as a whole, by measurement (see [`MemoryBudget::session_tables`]). That is true of the durable set only since #718 (corrected then): before, it
/// held every outcome record on the volume, the previous boot's and every unretired older
/// boot's included; now it holds this boot's recorded sessions only and older records stay
/// on the volume. (The engine's own bound on the ended set is twice `MAX_SESSIONS`: ends of
/// earlier boots' sessions, which this module never makes, have their own `MAX_SESSIONS`.)
/// The host measurement checks the per-session figure.
pub const SESSION_TABLE_BYTES_PER_SESSION: usize = 256;
/// Completed requests, of any kind, between two scheduled maintenance steps under sustained load
/// ([`SlateService::after_completion`]).
pub const HOUSEKEEPING_EVERY: u64 = 16;
/// Session ends attempted per step.
pub const ENDS_PER_STEP: usize = 4;
/// The most sessions bound in the reader table at once (#725, owner decision 2026-12-09):
/// sessions whose authorised requests so far were reads and `COMMIT`s only. Its own bound, not
/// counted against the `MAX_SESSIONS` writers: at most 1,024 readers plus 1,024 writers. Kernel
/// sessions are process instances, and the process registry is far smaller than either. A
/// full reader table refuses a new reader (`TooManySessions`), never a mutation: a session whose
/// first authorised request is a mutation is bound in the writer table directly.
pub const MAX_READER_SESSIONS: usize = MAX_SESSIONS;
/// A committing transaction's working memory, a line of [`memory_budget`] of its own and a
/// standalone allowance (owner decisions of 2026-12-09, #719: added at 128 KiB, then made
/// 192 KiB and standalone on PR #728, the extra 64 KiB taken from the remainder).
///
/// It covers, on its own, everything a transaction holds at its peak other than its dirty
/// page buffers and its write payload: the queued operations, the ordered maps of page
/// numbers (the free-tree rebuild's records, the planner's page sets), the dirty page map's
/// own nodes, vector buffers (the service allocator has no `realloc`, so a growing vector is
/// briefly held twice) and small allocations. It does not rely on unused dirty-plan capacity.
///
/// No byte is counted twice: the dirty page buffers are the `dirty_plan` line's
/// ([`DIRTY_PLAN_BYTES`]), the write data the `held_payload` line's, and the cache's frames
/// and index nodes the cache's lines; the stress test measures each apart, by the owner of
/// each heap block (the engine marks those allocations under `test-hooks`), and checks each
/// against its own line and against per-group regression pins.
///
/// **The line for the service as configured** (#731, owner decision 2026-12-09):
/// [`service_options`] lets its coordinator hold at most one operation outstanding
/// ([`SERVICE_MAX_OUTSTANDING`]), of at most eight mutations, with its write data and names
/// together within [`SERVICE_HELD_PAYLOAD_BYTES`]; so everything the service's coordinator can
/// hold, through `serve` or its engine API, is one such operation. Measured by
/// `slatefs_service_memory_stress.rs` (the service coordinator maximum: fifteen shapes, each
/// at the cap where it carries data or names, alone and in the combined state of a full
/// cache, both outcome-record backlogs and 1,024 recorded sessions), the highest working
/// memory of the shapes measured, including shapes that spread one operation across folders
/// and extents: 108,041 B (a write at the cap beside seven 255-byte creates in one folder,
/// combined), 88,567 B under the line; the service-reachable workload's largest request
/// reaches 110,108 B at its high. That is a measurement, not a proof; what bounds an
/// operation structurally is its at most eight mutations, the held cap on its data and names,
/// and the planner's per-transaction page budgets (`MAX_METADATA_PAGES`,
/// `MAX_PAYLOAD_PAGES`), which refuse a transaction that would dirty more, so no shape far
/// beyond the measured ones is expected. Names are counted twice over, conservatively: in the
/// held cap and, as the test classifies them, in this line.
///
/// **What it does not cover**: the coordinator's larger configurations, which the service
/// does not use: 64-member groups (the stress test's maximum coordinator workload, run with
/// the coordinator's default outstanding cap: writes and truncates up to a 182,404 B high,
/// and, measured once and not asserted, 64 operations of eight 255-byte renames at
/// 430,948 B) and a full queue of 1,024 operations (1,354,338 B for eight truncates each).
/// Those are documented headroom, to be re-derived when group commit or queued operations
/// are wired into the service.
pub const TRANSACTION_WORKING_BYTES: usize = 192 * 1024;
/// The least of the heap that must stay untouched above the service's high-water mark: the
/// headroom gate (owner decision 1, 2026-12-09, #719: 1 MiB, adopted subject to production
/// QEMU validation). The host stress test applies it now; the QEMU gate of the wiring slice
/// is to use this same constant.
pub const HEADROOM_FLOOR_BYTES: usize = 1024 * 1024;

const _: () = assert!(SERVICE_CACHE_BYTES == 4 * 1024 * 1024);
const _: () = assert!(DIRTY_PLAN_BYTES == 5 * 256 * 1024);
const _: () = assert!(SERVICE_HEAP_BYTES == 8 * 1024 * 1024);
// The frame's payload is the header, then the attestation, as `decode_v2_frame` reads it.
const _: () = assert!(V2_HEADER_BYTES + V2_ATTESTATION_BYTES == V2_FRAME_PAYLOAD_BYTES);

/// How the service's heap is spent, in bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryBudget {
    pub heap: usize,
    pub cache: usize,
    /// [`DIRTY_PLAN_BYTES`]: sized for the maximum coordinator workload, a 64-member group at
    /// both planner budgets (owner decision 3, 2026-12-09, #719: kept although the service
    /// commits one operation a transaction and does not reach it). Since #731 the service's
    /// coordinator holds one operation at most (at most 184,320 B of page buffers in the
    /// shapes measured); the rest is documented headroom, to be re-derived when group commit
    /// is wired in.
    pub dirty_plan: usize,
    /// [`SERVICE_HELD_PAYLOAD_BYTES`] in the service: the client bytes its coordinator holds,
    /// write data and names together (#731), one request's 64 KiB; also the most a 64-member
    /// group may hold in the coordinator's larger configuration.
    pub held_payload: usize,
    /// The cache's index at its full page count.
    pub cache_index: usize,
    /// The request frame, the kernel's staging copy of a request's input and the buffer the
    /// completion and its output are built in.
    pub ipc: usize,
    /// The session tables at `MAX_SESSIONS` ([`SESSION_TABLE_BYTES_PER_SESSION`] each). Since
    /// #725 it also covers the reader table at [`MAX_READER_SESSIONS`], by measurement rather
    /// than by the per-session bound: the stress test (`slatefs_service_memory_stress.rs`)
    /// asserts that the session structures at 1,024 recorded sessions plus a full reader table
    /// stay within this line with at least 16 KiB to spare.
    pub session_tables: usize,
    /// [`TRANSACTION_WORKING_BYTES`]: what a committing transaction holds beyond its dirty
    /// pages and its held payload; for the service as configured it covers the highest of the
    /// shapes measured with room to spare, not the coordinator's larger configurations (that
    /// constant's comment, #731).
    pub transaction_working: usize,
    /// What is left for the engine's other indexes, decoded nodes, scratch and the heap's own
    /// overhead. Nothing here grows with the number of sessions ended in a boot.
    pub remainder: usize,
}

/// Why the budget does not add up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BudgetError {
    /// The fixed parts overflow or exceed the heap.
    Exceeded,
}

/// The heap's split for a cache of `cache` bytes and a coordinator holding at most
/// `held_payload` bytes of write payload, by checked arithmetic.
pub fn memory_budget(cache: usize, held_payload: usize) -> Result<MemoryBudget, BudgetError> {
    let cache_index = (cache / PAGE_SIZE)
        .checked_mul(CACHE_INDEX_BYTES_PER_PAGE)
        .ok_or(BudgetError::Exceeded)?;
    let ipc = [
        OBJECT_SERVICE_REQUEST_BYTES,
        OBJECT_MAX_BUFFER_PAYLOAD_BYTES,
        V2_MAX_SLICE_BYTES,
    ]
    .iter()
    .try_fold(0usize, |sum, part| sum.checked_add(*part))
    .ok_or(BudgetError::Exceeded)?;
    let session_tables = MAX_SESSIONS
        .checked_mul(SESSION_TABLE_BYTES_PER_SESSION)
        .ok_or(BudgetError::Exceeded)?;
    let fixed = [
        cache,
        DIRTY_PLAN_BYTES,
        held_payload,
        cache_index,
        ipc,
        session_tables,
        TRANSACTION_WORKING_BYTES,
    ]
    .iter()
    .try_fold(0usize, |sum, part| sum.checked_add(*part))
    .ok_or(BudgetError::Exceeded)?;
    let remainder = SERVICE_HEAP_BYTES
        .checked_sub(fixed)
        .ok_or(BudgetError::Exceeded)?;
    Ok(MemoryBudget {
        heap: SERVICE_HEAP_BYTES,
        cache,
        dirty_plan: DIRTY_PLAN_BYTES,
        held_payload,
        cache_index,
        ipc,
        session_tables,
        transaction_working: TRANSACTION_WORKING_BYTES,
        remainder,
    })
}

/// The most operations the service's coordinator holds outstanding at once (#731, owner
/// decision 2026-12-09): one. The service begins, stages, commits and runs each request in one
/// step, so it never has more; the cap makes that a bound on the coordinator itself, so that
/// everything it can hold is one operation of at most `MAX_OPERATION_MUTATIONS` mutations
/// within [`SERVICE_HELD_PAYLOAD_BYTES`] of data and names: the workload
/// [`TRANSACTION_WORKING_BYTES`] is measured against. `max_group` is left at its default: with
/// one operation outstanding a group never has more than one member.
pub const SERVICE_MAX_OUTSTANDING: usize = 1;

/// The coordinator's bounds in the service. The temporary limit is the constant the offline
/// migration checks its target against (#722).
pub fn service_options() -> CoordinatorOptions {
    CoordinatorOptions {
        max_held_payload: SERVICE_HELD_PAYLOAD_BYTES,
        max_temporaries: SLATEFS_SERVICE_MAX_TEMPORARIES,
        max_outstanding: SERVICE_MAX_OUTSTANDING,
        ..CoordinatorOptions::default()
    }
}

// --- Format -------------------------------------------------------------------------------

/// The incompatible features a volume the service serves must have: outcome records
/// (#544), orphan records (#545) and fixed-ID aliases (#706).
pub const SERVICE_INCOMPATIBLE: u64 =
    INCOMPAT_OUTCOME_RECORDS | INCOMPAT_ORPHAN_RECORDS | INCOMPAT_FIXED_ALIASES;

/// The format request for a volume this service will serve, for an explicit formatter (the
/// lane's, on the host; later the authorised user interface). The service itself never
/// formats. Only a blank target is accepted.
pub fn service_format_request(
    sector_size: u32,
    page_count: u64,
    volume_uuid: [u8; 16],
) -> FormatRequest {
    FormatRequest {
        sector_size,
        page_count,
        volume_uuid,
        features: Features {
            incompatible: SERVICE_INCOMPATIBLE,
            ..Features::default()
        },
        unicode_version: clean_slate_names::UNICODE_VERSION,
        overwrite: Overwrite::BlankOnly,
    }
}

// --- Request tags -------------------------------------------------------------------------

/// The tag the coordinator records with a mutation's outcome (#550 owner ruling 2026-12-08):
/// 64-bit FNV-1a over a versioned, length-delimited encoding of everything that makes the
/// request what it is: the op, object ID, epoch, expected revision, `arg`, destination epoch,
/// the capability's resource ID and the whole input (names and payload). The sequence is not in
/// it: the record is keyed by the session and holds the sequence.
///
/// Its only job is to tell an identical re-send from a different request on the same sequence.
/// The only party that can choose requests on a session is that session's client, which can at
/// most get back its own earlier outcome, so collision resistance against an adversary is not
/// needed and FNV gives none; accidental collisions between two different requests are about
/// 2^-64 for unstructured inputs. Not CRC-32C twice with different prefixes: CRC is linear, so
/// for inputs of one length two prefixed CRCs collide together, which leaves 32 bits.
pub fn request_tag(header: &V2Header, input: &[u8], capability: u64) -> RequestTag {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut hash = OFFSET;
    let mut feed = |bytes: &[u8]| {
        for byte in bytes {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(PRIME);
        }
    };
    feed(b"clean-slate v2 request tag 1\0");
    feed(&header.op.as_u16().to_le_bytes());
    for word in [
        header.object_id,
        header.epoch,
        header.expected_revision,
        header.arg,
        header.destination_epoch,
        capability,
        input.len() as u64,
    ] {
        feed(&word.to_le_bytes());
    }
    feed(input);
    RequestTag(hash)
}

// --- Detection ----------------------------------------------------------------------------

/// What the first sectors of a disk say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiskKind {
    /// A v4 store's superblock magic.
    V4,
    /// A SlateFS selector copy's magic: this module.
    SlateFs,
    /// Every byte of the two v4 superblock blocks and of the pages SlateFS genesis writes
    /// (pages 0 to 6) is zero. There can be data behind them.
    Blank,
    /// Something neither knows. The v4 engine would format it if its two superblock blocks are
    /// zero.
    Unknown,
}

impl DiskKind {
    /// Whether the disk is not SlateFS. Not whether the v4 engine may open it:
    /// `slatefs_loop::choose_engine` decides that.
    pub const fn is_v4_path(self) -> bool {
        !matches!(self, Self::SlateFs)
    }
}

/// Reads the two v4 superblock blocks and the pages SlateFS genesis writes (pages 0 to 6: the
/// four selector copies and the first tree roots) and says what the disk looks like. "Blank" is
/// precise: every one of those bytes zero. A SlateFS volume whose selector sectors were all
/// destroyed still has tree pages there, so it is `Unknown`; one whose first 28 KiB were is
/// `Blank`, with its data still behind them. With sectors of neither 512 nor 4,096 bytes, which
/// SlateFS does not support, only the two superblock blocks are read. Reads only.
pub fn detect<D: BlockDevice>(device: &mut D) -> Result<DiskKind, BlockIoError> {
    let geometry = device.geometry();
    let sector = geometry.logical_block_size() as usize;
    let mut bytes = alloc::vec![0u8; sector];
    let mut v4 = false;
    let mut all_zero = true;
    for lba in 0..SUPERBLOCK_SLOTS.min(geometry.block_count()) {
        device.read_blocks(lba, 1, &mut bytes)?;
        v4 |= superblock_format_version(&bytes).is_some();
        all_zero &= bytes.iter().all(|byte| *byte == 0);
    }
    if v4 {
        return Ok(DiskKind::V4);
    }
    let mut slatefs = false;
    if sector == 512 || sector == PAGE_SIZE {
        let per_page = (PAGE_SIZE / sector) as u64;
        for page in 0..GENESIS_RESERVED_PAGES {
            for index in 0..per_page {
                let lba = page * per_page + index;
                if lba >= geometry.block_count() {
                    break;
                }
                device.read_blocks(lba, 1, &mut bytes)?;
                if page < 4 && index == 0 {
                    slatefs |= bytes.starts_with(&SELECTOR_MAGIC);
                }
                all_zero &= bytes.iter().all(|byte| *byte == 0);
            }
        }
    }
    Ok(if slatefs {
        DiskKind::SlateFs
    } else if all_zero {
        DiskKind::Blank
    } else {
        DiskKind::Unknown
    })
}

// --- Boot ---------------------------------------------------------------------------------

/// What an instance does with the volume's boot epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootPlan {
    /// A new boot: `start_boot`.
    StartBoot,
    /// A same-boot restart: `resume` with this epoch.
    Resume(u64),
    /// Neither is safe: serve nothing.
    Refuse(BootRefusal),
}

/// Why the boot plan refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootRefusal {
    /// The kernel handed over epoch 0, which no `start_boot` produces.
    ZeroEpoch,
    /// The kernel handed over an epoch the volume does not hold: another instance moved the
    /// volume on, or this is not the volume the boot started on.
    EpochMismatch { handed_over: u64, volume: u64 },
}

/// The boot plan for an instance the kernel handed `handed_over` (#709: the epoch an earlier
/// instance of this boot reported after its `start_boot` succeeded, or `None` for the boot's
/// first instance) on a volume whose record holds `volume_epoch`.
pub const fn boot_plan(handed_over: Option<u64>, volume_epoch: u64) -> BootPlan {
    match handed_over {
        None => BootPlan::StartBoot,
        Some(0) => BootPlan::Refuse(BootRefusal::ZeroEpoch),
        Some(epoch) if epoch == volume_epoch => BootPlan::Resume(epoch),
        Some(epoch) => BootPlan::Refuse(BootRefusal::EpochMismatch {
            handed_over: epoch,
            volume: volume_epoch,
        }),
    }
}

// --- Housekeeping -------------------------------------------------------------------------

/// Whether a scheduled step may run one housekeeping commit: work is pending, and housekeeping
/// is neither blocked nor failed, or a client commit or a timer tick armed one more try.
pub const fn housekeeping_may_run(pending: bool, blocked: bool, failed: bool, armed: bool) -> bool {
    pending && (!(blocked || failed) || armed)
}

// --- Attestation and scope ----------------------------------------------------------------

/// What the kernel attests about a v2 request: the frame's kernel-written fields. Nothing in it
/// comes from the client's header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attested {
    /// The client's pid.
    pub holder: u64,
    /// The client's kernel session number (its live instance generation; 0 for none).
    pub session: u64,
    /// The resource ID of the capability the request came through.
    pub capability: u64,
    /// That capability's rights bits.
    pub rights: u64,
    /// The slice's capacity.
    pub capacity: u64,
    /// The frame's epoch: the capability's when the request names the capability's own
    /// object, else unbound.
    pub epoch: u64,
}

/// A v2 request as the kernel hands it to the service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct V2Request {
    pub header: V2Header,
    pub attested: Attested,
}

/// The header and the attestation of a v2 frame (`OBJECT_OP_V2_REQUEST`), or `None` for a
/// frame that is not one or does not decode.
pub fn decode_v2_frame(frame: &ObjectServiceRequest) -> Option<V2Request> {
    if frame.op != OBJECT_OP_V2_REQUEST || frame.flags != OBJECT_REQUEST_V2 {
        return None;
    }
    let header = V2Header::decode(&frame.payload[..V2_HEADER_BYTES]).ok()?;
    let attestation: V2Attestation = V2Attestation::decode(
        &frame.payload[V2_HEADER_BYTES..V2_HEADER_BYTES + V2_ATTESTATION_BYTES],
    )?;
    Some(V2Request {
        header,
        attested: Attested {
            holder: attestation.holder,
            session: attestation.session,
            capability: attestation.capability,
            rights: attestation.rights,
            capacity: attestation.capacity,
            epoch: frame.epoch,
        },
    })
}

/// What a capability reaches on the volume.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScopeLookup {
    /// This scope. Its anchor is the folder the capability names.
    Found(Scope),
    /// Nothing: the request is `NotFound`.
    Absent,
    /// It could not be established: the volume closes to every client.
    Damaged,
}

/// Turns a kernel capability into the engine scope it reaches. The production one is
/// [`AliasScopes`].
pub trait CapabilityScopes {
    /// The scope capability `capability` (frame epoch `epoch`, rights `rights`) reaches for
    /// `holder`, or `None`, without the volume. All four are the kernel's.
    fn scope(&mut self, capability: u64, epoch: u64, rights: u64, holder: u64) -> Option<Scope>;

    /// The scope the attested capability reaches on the volume. `aliases` looks a fixed ID up in
    /// its alias records; damage it finds closes the volume whatever is answered here. By default
    /// [`CapabilityScopes::scope`] answers and the volume is not read.
    fn resolve(
        &mut self,
        attested: &Attested,
        _aliases: &mut dyn FnMut(u64) -> AliasLookup,
    ) -> ScopeLookup {
        match self.scope(
            attested.capability,
            attested.epoch,
            attested.rights,
            attested.holder,
        ) {
            Some(scope) => ScopeLookup::Found(scope),
            None => ScopeLookup::Absent,
        }
    }
}

/// Resolves a capability on a fixed ID through the volume's alias record of that ID (#706), to the
/// folder it names and everything below it. An alias carries no rights: the kernel has checked the
/// capability's. A capability on anything else reaches nothing: an object ID (the service mints no
/// folder handle yet) and a fixed ID aliased to a file (left to #554) included.
#[derive(Clone, Copy, Debug, Default)]
pub struct AliasScopes;

impl CapabilityScopes for AliasScopes {
    fn scope(&mut self, _: u64, _: u64, _: u64, _: u64) -> Option<Scope> {
        None
    }

    fn resolve(
        &mut self,
        attested: &Attested,
        aliases: &mut dyn FnMut(u64) -> AliasLookup,
    ) -> ScopeLookup {
        match aliases(attested.capability) {
            AliasLookup::Found(alias) if alias.kind == ObjectKind::Folder => {
                ScopeLookup::Found(Scope::folder(alias.dataset, alias.object, alias.epoch))
            }
            AliasLookup::Found(_) | AliasLookup::Absent => ScopeLookup::Absent,
            AliasLookup::Damaged => ScopeLookup::Damaged,
        }
    }
}

/// The object ID and epoch that `(id, epoch)` in a request's header means through `capability`,
/// which reaches `scope` (#706). An object ID, and 0, which names nothing, are themselves. The
/// capability's own fixed ID is the folder it names, with epoch 0 or the folder's own. Every other
/// fixed ID is `NotFound` with nothing looked up, so the answer does not say whether it has an alias.
fn named_object(
    id: u64,
    epoch: u64,
    capability: u64,
    scope: &Scope,
) -> Result<(u64, u64), V2Status> {
    if id == 0 || id >= OBJECT_ID_BASE {
        return Ok((id, epoch));
    }
    match scope.anchor {
        Some((folder, current)) if id == capability => {
            if epoch == 0 || epoch == current {
                Ok((folder, current))
            } else {
                Err(V2Status::Stale)
            }
        }
        _ => Err(V2Status::NotFound),
    }
}

/// Resolves no capability, whatever aliases the volume has, so every request is `NotFound`.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoAliases;

impl CapabilityScopes for NoAliases {
    fn scope(&mut self, _: u64, _: u64, _: u64, _: u64) -> Option<Scope> {
        None
    }
}

/// The service's name check: the names crate's `validate` (NFC and the structural rules),
/// pinned to its Unicode version. It never normalises.
#[derive(Clone, Copy, Debug, Default)]
pub struct ServiceNames;

impl NameCheck for ServiceNames {
    fn unicode_version(&self) -> u32 {
        clean_slate_names::UNICODE_VERSION
    }

    fn is_nfc(&self, name: &str) -> bool {
        clean_slate_names::validate(name.as_bytes()).is_ok()
    }
}

// --- Notices ------------------------------------------------------------------------------

/// What the service tells the person (on the console): the service sends [`Notice::report`]'s
/// code and values, and the kernel prints its own text for them. `Display` is for host tools; it
/// is kept out of the service's image, where text costs pages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Notice {
    /// Normal mount refused the volume: nothing is served and no older state is mounted.
    MountRefused(SlateError),
    /// The boot plan refused.
    BootRefused(BootRefusal),
    /// The volume lacks incompatible features the service needs (these bits).
    MissingFeatures { missing: u64 },
    /// The volume has features this build of the service cannot serve (these bits): today
    /// only encrypted extents (bit 0), for which it would need keys it cannot attach yet.
    UnservableFeatures { present: u64 },
    /// The coordinator could not open (read-only inspection is offered, #718).
    OpenFailed(ObjectError),
    /// More outcome records of earlier boots wait for retirement than
    /// [`BACKLOG_NOTICE_RECORDS`] (#718): this many. They are retired in the background, as
    /// before; nothing is refused.
    OutcomeBacklog { records: usize },
    /// The volume started with less space than session ends need (#722): it is served as
    /// usual, but session ends may stall until space is freed. The rule that keeps the reserve
    /// (#717) can refuse client writes here, and deletes that add records before they free
    /// pages; a refused delete can succeed once other sessions' ends give space back. The
    /// figures are the session-end reserve's alone, without the pages kept for deletes (#723):
    /// a volume that is short of those only gets no notice.
    BelowSessionEndReserve(SessionEndSpace),
    /// The volume has fewer pages (`pages`) than [`RESERVE_FULL_VOLUME_PAGES`] (#722): at that
    /// size it is not proved that the reserve covers a worst-case session end.
    SmallVolume { pages: u64 },
    /// Serving, with this boot epoch (for the kernel's handover, #709).
    Serving { boot_epoch: u64, resumed: bool },
    /// The mount found the selector copies degraded; `restored` says whether the mount put
    /// full redundancy back.
    DegradedRedundancy { restored: bool },
    /// The coordinator failed closed on an inconsistent orphan state.
    CleanupFailedClosed(ObjectError),
    /// The coordinator failed closed on its alias records, damaged or not readable (#706). It has
    /// the code, and so the kind, of [`Notice::CleanupFailedClosed`]: a volume closes for one of
    /// the two, and the report's second value says which.
    AliasesDamaged(ObjectError),
    /// Housekeeping suspended after repeated failures.
    HousekeepingSuspended(ObjectError),
    /// A commit's outcome was unknown; the volume was reopened and the coordinator resumed.
    Reopened,
    /// Notices of `kind` dropped while one of that kind waited to be taken (this many).
    Dropped { kind: &'static str, count: u64 },
}

impl Notice {
    /// The notice's kind, as `Dropped` names it.
    pub const fn kind(&self) -> &'static str {
        kind_name(self.code())
    }

    /// The code the kernel prints the notice by. Exhaustive: a new notice does not compile
    /// without one.
    pub const fn code(&self) -> StorageReportCode {
        match self {
            Self::MountRefused(_) => StorageReportCode::MountRefused,
            Self::BootRefused(_) => StorageReportCode::BootRefused,
            Self::MissingFeatures { .. } => StorageReportCode::MissingFeatures,
            Self::UnservableFeatures { .. } => StorageReportCode::UnservableFeatures,
            Self::OpenFailed(_) => StorageReportCode::OpenFailed,
            Self::OutcomeBacklog { .. } => StorageReportCode::OutcomeBacklog,
            Self::BelowSessionEndReserve(_) => StorageReportCode::BelowSessionEndReserve,
            Self::SmallVolume { .. } => StorageReportCode::SmallVolume,
            Self::Serving { .. } => StorageReportCode::Serving,
            Self::DegradedRedundancy { .. } => StorageReportCode::DegradedRedundancy,
            Self::CleanupFailedClosed(_) | Self::AliasesDamaged(_) => {
                StorageReportCode::CleanupFailedClosed
            }
            Self::HousekeepingSuspended(_) => StorageReportCode::HousekeepingSuspended,
            Self::Reopened => StorageReportCode::Reopened,
            Self::Dropped { .. } => StorageReportCode::NoticesDropped,
        }
    }

    /// The notice as the kernel is told it: its code and at most two values. The values are
    /// counts, page and block numbers, versions, epochs, feature bits, flags and codes; never a
    /// name, contents or key material. The error of a refusal is named exactly
    /// ([`slate_error_code`]).
    pub fn report(&self) -> StorageReport {
        let (first, second) = match *self {
            Self::MountRefused(error) => {
                let (code, detail) = slate_error_code(error);
                (code.as_u64(), detail)
            }
            Self::BootRefused(BootRefusal::ZeroEpoch) => (0, 0),
            Self::BootRefused(BootRefusal::EpochMismatch {
                handed_over,
                volume,
            }) => (handed_over, volume),
            Self::MissingFeatures { missing } => (missing, 0),
            Self::UnservableFeatures { present } => (present, 0),
            Self::OpenFailed(error)
            | Self::CleanupFailedClosed(error)
            | Self::HousekeepingSuspended(error) => (object_error_code(error).as_u64(), 0),
            Self::AliasesDamaged(error) => {
                (object_error_code(error).as_u64(), STORAGE_CLOSED_BY_ALIASES)
            }
            Self::OutcomeBacklog { records } => (records as u64, 0),
            Self::BelowSessionEndReserve(space) => (space.available, space.required),
            Self::SmallVolume { pages } => (pages, 0),
            Self::Serving {
                boot_epoch,
                resumed,
            } => (boot_epoch, u64::from(resumed)),
            Self::DegradedRedundancy { restored } => (u64::from(restored), 0),
            Self::Reopened => (0, 0),
            Self::Dropped { kind, count } => {
                let repeated = StorageReportCode::ALL
                    .iter()
                    .find(|code| kind_name(**code) == kind);
                (repeated.map_or(0, |code| code.as_u64()), count)
            }
        };
        StorageReport::new(self.code(), first, second)
    }
}

/// The name of a report code, as [`Notice::kind`] gives it.
const fn kind_name(code: StorageReportCode) -> &'static str {
    match code {
        StorageReportCode::MountRefused => "mount-refused",
        StorageReportCode::BootRefused => "boot-refused",
        StorageReportCode::MissingFeatures => "missing-features",
        StorageReportCode::UnservableFeatures => "unservable-features",
        StorageReportCode::OpenFailed => "open-failed",
        StorageReportCode::OutcomeBacklog => "outcome-backlog",
        StorageReportCode::BelowSessionEndReserve => "below-session-end-reserve",
        StorageReportCode::SmallVolume => "small-volume",
        StorageReportCode::Serving => "serving",
        StorageReportCode::DegradedRedundancy => "degraded-redundancy",
        StorageReportCode::CleanupFailedClosed => "cleanup-failed-closed",
        StorageReportCode::HousekeepingSuspended => "housekeeping-suspended",
        StorageReportCode::Reopened => "reopened",
        StorageReportCode::NoticesDropped => "dropped",
        // No notice has these: they are the heap's figures and the page cache's.
        StorageReportCode::HeapAllocations
        | StorageReportCode::HeapInUse
        | StorageReportCode::HeapPeak
        | StorageReportCode::HeapHighWater
        | StorageReportCode::PageCacheHeld => "heap",
    }
}

// The kernel names the encrypted extents by this bit.
const _: () = assert!(STORAGE_FEATURE_ENCRYPTED == INCOMPAT_ENCRYPTED_EXTENTS);

/// The code of an engine error and the one number that helps with it, 0 where there is none.
/// Exhaustive at every level. Bytes read from the disk are not passed on, except a version, which
/// is read only behind the right magic, and the feature bits of an intact selector.
pub const fn slate_error_code(error: SlateError) -> (StorageErrorCode, u64) {
    use StorageErrorCode as Code;
    match error {
        SlateError::Io(error) => block_error_code(error),
        SlateError::Geometry(error) => geometry_error_code(error),
        SlateError::Corrupt(error) => corruption_code(error),
        SlateError::Crypto(error) => crypto_error_code(error),
        SlateError::InvalidEncoding(error) => {
            (Code::InvalidEncoding, corruption_code(error).0.as_u64())
        }
        SlateError::UnknownIncompatibleFeatures {
            generation: _,
            unknown,
        } => (Code::UnknownIncompatibleFeatures, unknown),
        SlateError::UnsupportedFeatures(bits) => (Code::UnsupportedFeatures, bits),
        SlateError::InvalidKey { len } => (Code::InvalidKey, len as u64),
        SlateError::InvalidValue { len } => (Code::InvalidValue, len as u64),
        SlateError::HeightLimit => (Code::HeightLimit, 0),
        SlateError::InvalidBuffer { len } => (Code::InvalidBuffer, len as u64),
        SlateError::InvalidAllocation { page } => (Code::InvalidAllocation, page),
        SlateError::NoSpace => (Code::NoSpace, 0),
        SlateError::TransactionTooLarge => (Code::TransactionTooLarge, 0),
        SlateError::InvalidRetirement { page } => (Code::InvalidRetirement, page),
        SlateError::InternalInvariant => (Code::InternalInvariant, 0),
        SlateError::NodeOverflow => (Code::NodeOverflow, 0),
        SlateError::Unsupported => (Code::ReadOnly, 0),
        SlateError::Poisoned => (Code::Poisoned, 0),
        SlateError::NotBlank => (Code::NotBlank, 0),
        SlateError::LatestStateNotEstablished => (Code::LatestStateNotEstablished, 0),
        SlateError::PublicationIncomplete => (Code::PublicationIncomplete, 0),
        SlateError::TransactionFailed => (Code::TransactionFailed, 0),
        SlateError::HighWaterRewound => (Code::HighWaterRewound, 0),
        SlateError::KeyEpochChange => (Code::KeyEpochChange, 0),
    }
}

const fn block_error_code(error: BlockIoError) -> (StorageErrorCode, u64) {
    use StorageErrorCode as Code;
    match error {
        BlockIoError::InvalidRequest(error) => match error {
            BlockRequestError::ZeroBlocks => (Code::ZeroBlocks, 0),
            BlockRequestError::TransferTooLarge {
                requested_blocks,
                max_blocks: _,
            } => (Code::TransferTooLarge, requested_blocks as u64),
            BlockRequestError::BufferLengthNotAligned {
                buffer_len,
                block_size: _,
            } => (Code::BufferLengthNotAligned, buffer_len as u64),
            BlockRequestError::BufferLengthMismatch {
                buffer_len,
                expected_len: _,
            } => (Code::BufferLengthMismatch, buffer_len as u64),
            BlockRequestError::RangeOutOfBounds {
                lba,
                blocks: _,
                block_count: _,
            } => (Code::RangeOutOfBounds, lba),
            BlockRequestError::BufferLengthOverflow => (Code::BufferLengthOverflow, 0),
        },
        BlockIoError::Unsupported(error) => match error {
            BlockUnsupportedError::WriteProtected => (Code::WriteProtected, 0),
            BlockUnsupportedError::FlushUnsupported => (Code::FlushUnsupported, 0),
        },
        BlockIoError::Transport(error) => match error {
            BlockTransportError::DeviceFault => (Code::DeviceFault, 0),
            BlockTransportError::Timeout => (Code::DeviceTimeout, 0),
            BlockTransportError::ResetRequired => (Code::DeviceResetRequired, 0),
        },
    }
}

const fn geometry_error_code(error: GeometryError) -> (StorageErrorCode, u64) {
    use StorageErrorCode as Code;
    match error {
        GeometryError::UnsupportedSectorSize(bytes) => (Code::UnsupportedSectorSize, bytes as u64),
        GeometryError::TooFewPages(pages) => (Code::TooFewPages, pages),
        GeometryError::VolumeExceedsDevice => (Code::VolumeExceedsDevice, 0),
        GeometryError::AddressOverflow => (Code::AddressOverflow, 0),
        GeometryError::PageOutsideVolume(page) => (Code::PageOutsideVolume, page),
        GeometryError::SelectorPage(page) => (Code::SelectorPage, page),
        GeometryError::InvalidSlot(slot) => (Code::InvalidSlot, slot as u64),
        GeometryError::InvalidCopy(copy) => (Code::InvalidCopy, copy as u64),
        GeometryError::TargetMismatch => (Code::TargetMismatch, 0),
    }
}

const fn corruption_code(error: Corruption) -> (StorageErrorCode, u64) {
    use StorageErrorCode as Code;
    let code = match error {
        Corruption::UnsupportedVersion(version) => {
            return (Code::UnsupportedVersion, version as u64)
        }
        Corruption::Truncated => Code::Truncated,
        Corruption::BadMagic => Code::BadMagic,
        Corruption::BadHeaderLength(_) => Code::BadHeaderLength,
        Corruption::SectorSizeMismatch => Code::SectorSizeMismatch,
        Corruption::PageCountMismatch => Code::PageCountMismatch,
        Corruption::SelectorChecksum => Code::SelectorChecksum,
        Corruption::SlotMismatch => Code::SlotMismatch,
        Corruption::CopyMismatch => Code::CopyMismatch,
        Corruption::ParentGeneration => Code::ParentGeneration,
        Corruption::NonzeroReserved => Code::NonzeroReserved,
        Corruption::NullPageRef => Code::NullPageRef,
        Corruption::PageRefToSelector => Code::PageRefToSelector,
        Corruption::PageRefOutsideVolume => Code::PageRefOutsideVolume,
        Corruption::PageChecksum => Code::PageChecksum,
        Corruption::ChildChecksum => Code::ChildChecksum,
        Corruption::ChildGeneration => Code::ChildGeneration,
        Corruption::WrongPageNumber => Code::WrongPageNumber,
        Corruption::UnknownNodeType(_) => Code::UnknownNodeType,
        Corruption::WrongNodeType => Code::WrongNodeType,
        Corruption::UnknownTree(_) => Code::UnknownTree,
        Corruption::WrongTree => Code::WrongTree,
        Corruption::WrongOwner => Code::WrongOwner,
        Corruption::WrongLevel => Code::WrongLevel,
        Corruption::LevelTooHigh => Code::LevelTooHigh,
        Corruption::BadSlotArrayEnd => Code::BadSlotArrayEnd,
        Corruption::BadRecordStart => Code::BadRecordStart,
        Corruption::BadSlotOffset => Code::BadSlotOffset,
        Corruption::BadRecordLength => Code::BadRecordLength,
        Corruption::BadKeyLength => Code::BadKeyLength,
        Corruption::BadValueLength => Code::BadValueLength,
        Corruption::KeysNotIncreasing => Code::KeysNotIncreasing,
        Corruption::EmptyNode => Code::EmptyNode,
        Corruption::SingletonRoot => Code::SingletonRoot,
        Corruption::ContextViolation => Code::ContextViolation,
        Corruption::BadFreeRange => Code::BadFreeRange,
        Corruption::OverlappingFreeRanges => Code::OverlappingFreeRanges,
        Corruption::DuplicatePage => Code::DuplicatePage,
        Corruption::BadFreeRecord => Code::BadFreeRecord,
        Corruption::UnmergedFreeRanges => Code::UnmergedFreeRanges,
        Corruption::DeferredFreeCycle => Code::DeferredFreeCycle,
        Corruption::StaleDeferredList => Code::StaleDeferredList,
        Corruption::BadRecord => Code::BadRecord,
        Corruption::SpaceAccounting => Code::SpaceAccounting,
        Corruption::NoValidSelector => Code::NoValidSelector,
        Corruption::EqualGenerations => Code::EqualGenerations,
        Corruption::VolumeMismatch => Code::VolumeMismatch,
        Corruption::MirrorMismatch => Code::MirrorMismatch,
        Corruption::MissingVolumeRecord => Code::MissingVolumeRecord,
    };
    (code, 0)
}

const fn crypto_error_code(error: CryptoError) -> (StorageErrorCode, u64) {
    use StorageErrorCode as Code;
    match error {
        CryptoError::EntropyUnavailable => (Code::EntropyUnavailable, 0),
        CryptoError::UnknownEpoch(epoch) => (Code::UnknownKeyEpoch, epoch as u64),
        CryptoError::EpochDestroyed(epoch) => (Code::KeyEpochDestroyed, epoch as u64),
        CryptoError::EpochExists(epoch) => (Code::KeyEpochExists, epoch as u64),
        CryptoError::ProviderUnavailable => (Code::KeyProviderUnavailable, 0),
        CryptoError::AuthenticationFailed => (Code::AuthenticationFailed, 0),
        CryptoError::EncryptionFailed => (Code::EncryptionFailed, 0),
        CryptoError::KeyDerivation => (Code::KeyDerivation, 0),
        CryptoError::RecordLength(len) => (Code::KeyRecordLength, len as u64),
        // The two bytes are a key record's own: not passed on.
        CryptoError::UnsupportedRecordVersion(_) => (Code::UnsupportedKeyRecordVersion, 0),
        CryptoError::UnsupportedAlgorithm(_) => (Code::UnsupportedAlgorithm, 0),
    }
}

/// The code of a coordinator's error.
pub const fn object_error_code(error: ObjectError) -> StorageErrorCode {
    match error {
        ObjectError::NotFound => StorageErrorCode::ObjectNotFound,
        ObjectError::Denied => StorageErrorCode::ObjectDenied,
        ObjectError::Stale => StorageErrorCode::ObjectStale,
        ObjectError::Conflict => StorageErrorCode::ObjectConflict,
        ObjectError::InvalidName => StorageErrorCode::ObjectInvalidName,
        ObjectError::NoSpace => StorageErrorCode::ObjectNoSpace,
        ObjectError::TooLarge => StorageErrorCode::ObjectTooLarge,
        ObjectError::Corrupt => StorageErrorCode::ObjectCorrupt,
        ObjectError::Unsupported => StorageErrorCode::ObjectUnsupported,
        ObjectError::UnknownOutcome => StorageErrorCode::ObjectUnknownOutcome,
        ObjectError::NotEmpty => StorageErrorCode::ObjectNotEmpty,
        ObjectError::StaleCursor => StorageErrorCode::ObjectStaleCursor,
    }
}

/// The heap's figures over the instance's life, for the memory gate (#719).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HeapFigures {
    /// Allocations made.
    pub allocations: u64,
    /// Bytes in use now: the heap's `live_bytes`, never its `block_bytes`, which move with where
    /// blocks land.
    pub in_use: u64,
    /// The most bytes in use at once: the heap's `peak_block_bytes`.
    pub peak: u64,
    /// The furthest byte of the heap ever used.
    pub high_water: u64,
}

impl From<HeapStats> for HeapFigures {
    fn from(stats: HeapStats) -> Self {
        Self {
            allocations: stats.allocations,
            in_use: stats.live_bytes as u64,
            peak: stats.peak_block_bytes as u64,
            high_water: stats.high_water as u64,
        }
    }
}

impl HeapFigures {
    pub const fn reports(self) -> [StorageReport; 4] {
        [
            StorageReport::new(StorageReportCode::HeapAllocations, self.allocations, 0),
            StorageReport::new(StorageReportCode::HeapInUse, self.in_use, 0),
            StorageReport::new(StorageReportCode::HeapPeak, self.peak, 0),
            StorageReport::new(StorageReportCode::HeapHighWater, self.high_water, 0),
        ]
    }
}

/// Sends `reports` to the kernel under the service role handle `role`, in order and each once,
/// through `syscall` (number and arguments). The answers are not looked at: a report the kernel
/// did not print is counted there, and none changes what the service does.
pub fn send_reports(
    role: u64,
    reports: impl IntoIterator<Item = StorageReport>,
    mut syscall: impl FnMut(u64, [u64; 6]) -> u64,
) {
    for report in reports {
        syscall(SYSCALL_NR_CAP_OBJECT, report.syscall_args(role));
    }
}

/// A session end the service may acknowledge to the kernel (#710): its temporaries'
/// abandonment is durable and its outcome record removed, or it had nothing to end.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SessionEnd {
    pub holder: u64,
    pub session: u64,
}

impl fmt::Display for Notice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MountRefused(error) => write!(
                f,
                "storage: the SlateFS volume refused normal mount ({error:?}); nothing is \
                 served and no older state is mounted. Administrative recovery (read-only \
                 inspection) is available on request."
            ),
            Self::BootRefused(refusal) => write!(
                f,
                "storage: the SlateFS volume was not opened ({refusal:?}); nothing is served."
            ),
            Self::MissingFeatures { missing } => write!(
                f,
                "storage: the SlateFS volume lacks incompatible features {missing:#x} the \
                 service needs; nothing is served."
            ),
            Self::UnservableFeatures { present } => write!(
                f,
                "storage: the SlateFS volume has features {present:#x}{}; this build cannot open \
                 it (it attaches no extent keys), so nothing is served and nothing is written.",
                if present & INCOMPAT_ENCRYPTED_EXTENTS != 0 {
                    " (its extents are encrypted)"
                } else {
                    ""
                }
            ),
            Self::OpenFailed(error) => write!(
                f,
                "storage: the SlateFS volume could not be opened for writing ({error:?}); \
                 nothing is served. Administrative recovery \
                 (read-only inspection, with an outcome-record report) is available on request."
            ),
            Self::OutcomeBacklog { records } => write!(
                f,
                "storage: {records} outcome records of earlier boots wait for retirement (more \
                 than {BACKLOG_NOTICE_RECORDS}); they are removed in the background, \
                 {RETIRE_BATCH} per housekeeping commit."
            ),
            Self::BelowSessionEndReserve(space) => write!(
                f,
                "storage: WARNING: the SlateFS volume is too full: {} pages are available and \
                 {} are needed to end sessions reliably ({} short). It is served, but session \
                 ends may stall, and then new sessions can be refused. New writes, and sometimes \
                 deletes, can be refused for lack of space; a refused delete can succeed after \
                 other sessions end. Free that much space (delete files) to clear this; the \
                 volume is checked again at the next start.",
                space.available,
                space.required,
                space.shortfall()
            ),
            Self::SmallVolume { pages } => write!(
                f,
                "storage: WARNING: the SlateFS volume has {pages} pages, under the \
                 {RESERVE_FULL_VOLUME_PAGES} (64 MiB) that the guarantee for session ends on a \
                 full volume needs. It is served, but at this size the guarantee is not proved: \
                 if the volume fills up, session ends may stall until space is freed."
            ),
            Self::Serving {
                boot_epoch,
                resumed,
            } => write!(
                f,
                "storage: SlateFS volume serving, boot epoch {boot_epoch}{}",
                if *resumed { " (resumed)" } else { "" }
            ),
            Self::DegradedRedundancy { restored } => write!(
                f,
                "storage: the SlateFS volume's selector copies were degraded{}",
                if *restored {
                    "; full redundancy was restored"
                } else {
                    " and redundancy could not be restored"
                }
            ),
            Self::CleanupFailedClosed(error) => write!(
                f,
                "storage: orphan cleanup found an inconsistent state ({error:?}); the volume \
                 refuses every change. No repair tool exists: an administrator can inspect \
                 it but not repair it, and a restart stops again."
            ),
            Self::AliasesDamaged(error) => write!(
                f,
                "storage: the records of which folder a program's permission names are damaged or \
                 could not be read ({error:?}); every request is refused. No repair tool exists: \
                 an administrator can inspect the volume but not repair it. A restart checks the \
                 records again and serves only if all of them are sound."
            ),
            Self::HousekeepingSuspended(error) => write!(
                f,
                "storage: housekeeping suspended after repeated failures ({error:?})"
            ),
            Self::Reopened => write!(
                f,
                "storage: a commit's outcome was unknown; the volume was reopened"
            ),
            Self::Dropped { kind, count } => {
                write!(f, "storage: {count} repeated {kind} notices dropped")
            }
        }
    }
}

// --- The service --------------------------------------------------------------------------

/// Counts kept for the service's measurements.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ServiceStats {
    pub requests: u64,
    pub reads: u64,
    pub mutations: u64,
    /// Housekeeping `run_once` calls: the scheduled steps housekeeping took.
    pub housekeeping_runs: u64,
    /// The scheduled steps queued session ends took (#729); an end presented on delivery is
    /// not one.
    pub end_steps: u64,
    /// Session ends presented to the coordinator, on delivery and in scheduled steps (#729).
    pub end_attempts: u64,
    pub sessions_ended: u64,
    /// Session ends dropped unacknowledged: the queue was full, or the volume was not serving
    /// or failed closed (the kernel redelivers them to the next instance, #710).
    pub ends_dropped: u64,
}

/// The two kinds of scheduled maintenance step (#729).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Side {
    Ends,
    Housekeeping,
}

/// What decides whether an abandonment refused for space can pass now (#729), read from the
/// volume's allocator: the planner's space rules compare F and S with the commit floor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Room {
    /// F: the pages a commit can take.
    free: u64,
    /// S: F and the retired pages, which the next commit moves into F.
    reclaimable: u64,
    /// What the smallest next commit consumes.
    floor: u64,
}

impl Room {
    /// Whether this room is better than `refused` in any of the terms the planner's rules
    /// compare: F (what a commit takes its pages from), S (rules 1 and 2), or S less twice the
    /// floor (rule 3). S less one floor (rule 1) cannot rise unless one of the last two does.
    fn improves_on(&self, refused: &Self) -> bool {
        self.free > refused.free
            || self.reclaimable > refused.reclaimable
            || self
                .reclaimable
                .saturating_add(refused.floor.saturating_mul(2))
                > refused
                    .reclaimable
                    .saturating_add(self.floor.saturating_mul(2))
    }
}

/// Why a queued end that was presented is still queued (#729).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Refusal {
    /// Refused for space in this room: it waits for a better one or a timer tick.
    NoRoom(Room),
    /// Refused for something else: every ends step may present it again.
    Other,
}

enum State<D> {
    Serving(Box<Coordinator<D, ServiceNames>>),
    /// Mount refused: the device, untouched by this module after the refusal.
    MountRefused(D),
    /// Mounted but not opened (the boot plan or the volume's features refused).
    Closed(Box<Volume<D>>),
    /// Mounted, and the coordinator refused to open (#718: read-only inspection is offered).
    OpenRefused(Box<Volume<D>>),
    /// Reopening failed after an unknown outcome.
    Lost,
}

/// The storage service's SlateFS side (see the module notes).
pub struct SlateService<D, R> {
    state: State<D>,
    scopes: R,
    boot_epoch: u64,
    /// Whether this is the boot's first instance: no epoch was handed over.
    opened_boot: bool,
    /// Sessions whose end the coordinator took and whose outcome record waits for retirement
    /// (session number to holder): refused meanwhile, presented again to a reopened
    /// coordinator, and forgotten once retired. At most `MAX_SESSIONS` (they hold records).
    ended: BTreeMap<u64, u64>,
    /// Ends still to present, `(holder, session)`, at most `MAX_SESSIONS`.
    pending_ends: VecDeque<(u64, u64)>,
    /// Why the queued ends that were presented are still queued, by session number (#729); one
    /// not here is to be presented as soon as a step can: it is new, or a timer tick or a
    /// reopen made it eligible again. Empty, and nothing allocated, while no end is refused.
    refusals: BTreeMap<u64, Refusal>,
    /// Ends complete and not yet taken for acknowledgement.
    acknowledgeable: Vec<SessionEnd>,
    /// The writer table: the holder of each session number's first authorised request (a
    /// request whose capability reaches nothing binds nothing) for sessions of which a
    /// mutation has passed the refusals and the scope (#725), until its end completes; at most
    /// `MAX_SESSIONS`. Every session the coordinator admits through this module is here.
    holders: BTreeMap<u64, u64>,
    /// The reader table (#725): the same binding for sessions whose authorised requests so far
    /// were reads and `COMMIT`s only, until the session ends or moves to `holders` at its first
    /// mutation; at most [`MAX_READER_SESSIONS`]. Invariants: a session number is in at most
    /// one of `readers` and `holders`; no number here is admitted by the coordinator.
    readers: BTreeMap<u64, u64>,
    /// One housekeeping try armed by a client commit or a timer tick; only a housekeeping step
    /// clears it.
    armed: bool,
    /// The side that takes the next scheduled step if both are runnable: the one that did not
    /// take the last (#729).
    turn: Side,
    /// Whether the volume was reopened since the current idle step began.
    reopened: bool,
    /// Completions since the last step of `after_completion` or housekeeping.
    completed_since_housekeeping: u64,
    /// At most one notice of each kind waits; repeats are counted per kind.
    notices: Vec<Notice>,
    dropped_notices: Vec<(&'static str, u64)>,
    cleanup_reported: bool,
    suspension_reported: bool,
    stats: ServiceStats,
    /// Where the last v1 listings stopped (`slatefs_v1`).
    pub(crate) list_places: ListPlaces,
}

impl<D: BlockDevice, R: CapabilityScopes> SlateService<D, R> {
    /// Mounts the SlateFS volume on `device` (which [`detect`] classified as SlateFS) and opens
    /// it per [`boot_plan`] with the epoch the kernel handed over.
    pub fn start(device: D, handed_over: Option<u64>, scopes: R) -> Self {
        let mut service = Self {
            state: State::Lost,
            scopes,
            boot_epoch: 0,
            opened_boot: handed_over.is_none(),
            ended: BTreeMap::new(),
            pending_ends: VecDeque::new(),
            refusals: BTreeMap::new(),
            acknowledgeable: Vec::new(),
            holders: BTreeMap::new(),
            readers: BTreeMap::new(),
            armed: false,
            turn: Side::Ends,
            reopened: false,
            completed_since_housekeeping: 0,
            notices: Vec::new(),
            dropped_notices: Vec::new(),
            cleanup_reported: false,
            suspension_reported: false,
            stats: ServiceStats::default(),
            list_places: Default::default(),
        };
        // Every check that can refuse runs on a read-only mount first, which never writes: a
        // read-write mount may write (it restores degraded selector redundancy) before anything
        // else could refuse.
        let probe = match Volume::mount_with_cache(device, MountOptions { read_only: true }, 0) {
            Ok(volume) => volume,
            Err(MountError { error, device }) => {
                service.notice(Notice::MountRefused(error));
                service.state = State::MountRefused(device);
                return service;
            }
        };
        // A volume without the record features would be refused by `start_boot` (outcome
        // records), would refuse every temporary (orphan records) or could hold no fixed folder
        // (aliases, #706): refused here, whole.
        let missing = SERVICE_INCOMPATIBLE & !probe.selector().features.incompatible;
        if missing != 0 {
            service.notice(Notice::MissingFeatures { missing });
            service.state = State::Closed(Box::new(probe));
            return service;
        }
        // Encrypted extents need keys this service cannot attach yet (key plumbing, a key
        // provider and an entropy source are slice 4 / #555): refused here, before the
        // read-write mount, rather than served as names whose every read fails.
        let unservable = probe.selector().features.incompatible & INCOMPAT_ENCRYPTED_EXTENTS;
        if unservable != 0 {
            service.notice(Notice::UnservableFeatures {
                present: unservable,
            });
            service.state = State::Closed(Box::new(probe));
            return service;
        }
        let plan = boot_plan(handed_over, probe.volume_record().boot_epoch);
        if let BootPlan::Refuse(refusal) = plan {
            service.notice(Notice::BootRefused(refusal));
            service.state = State::Closed(Box::new(probe));
            return service;
        }
        let volume = match Volume::mount_with_cache(
            probe.into_device(),
            MountOptions::default(),
            SERVICE_CACHE_BYTES,
        ) {
            Ok(volume) => volume,
            Err(MountError { error, device }) => {
                service.notice(Notice::MountRefused(error));
                service.state = State::MountRefused(device);
                return service;
            }
        };
        if !volume.mount_report().is_fully_redundant() {
            service.notice(Notice::DegradedRedundancy {
                restored: volume.redundancy_restore_error().is_none()
                    && volume.selector_report().is_fully_redundant(),
            });
        }
        let opened = match plan {
            BootPlan::Resume(epoch) => {
                Coordinator::resume(volume, ServiceNames, service_options(), epoch)
            }
            _ => Coordinator::start_boot(volume, ServiceNames, service_options()),
        };
        match opened {
            Ok(coordinator) => {
                service.boot_epoch = coordinator.boot_epoch();
                service.notice(Notice::Serving {
                    boot_epoch: service.boot_epoch,
                    resumed: handed_over.is_some(),
                });
                service.state = State::Serving(Box::new(coordinator));
                service.check_backlog();
                service.check_space();
                service.check_health();
            }
            Err(error) => {
                service.notice(Notice::OpenFailed(error.error));
                service.state = State::OpenRefused(error.volume);
            }
        }
        service
    }

    /// Reports a backlog of earlier boots' outcome records above [`BACKLOG_NOTICE_RECORDS`]
    /// (#718), once per open: it only shrinks while the coordinator lives.
    fn check_backlog(&mut self) {
        let State::Serving(coordinator) = &self.state else {
            return;
        };
        let records = coordinator.retirement_backlog();
        if records > BACKLOG_NOTICE_RECORDS {
            self.notice(Notice::OutcomeBacklog { records });
        }
    }

    /// Reports a volume below the session-end reserve, and one too small for the reserve to be
    /// proved (#722). Notices only: nothing is refused. Read from the open coordinator (after
    /// `start_boot`'s commit), so it is the state, floor included, that clients and session
    /// ends meet, against that coordinator's own limit.
    ///
    /// Called by [`SlateService::start`] only, not after a reopen, so each is said at most once
    /// per start: a reopen changes neither the volume's size nor its space, and a running
    /// volume dips below the reserve whenever a session end uses it, as it is meant to.
    fn check_space(&mut self) {
        let State::Serving(coordinator) = &self.state else {
            return;
        };
        let space = coordinator.session_end_space();
        let pages = coordinator.volume().allocator().page_count();
        if !space.is_met() {
            self.notice(Notice::BelowSessionEndReserve(space));
        }
        if pages < RESERVE_FULL_VOLUME_PAGES {
            self.notice(Notice::SmallVolume { pages });
        }
    }

    /// Queues a notice: at most one of each kind waits; a repeat is counted.
    fn notice(&mut self, notice: Notice) {
        let kind = notice.kind();
        if self.notices.iter().any(|waiting| waiting.kind() == kind) {
            match self.dropped_notices.iter_mut().find(|(k, _)| *k == kind) {
                Some((_, count)) => *count = count.saturating_add(1),
                None => self.dropped_notices.push((kind, 1)),
            }
        } else {
            self.notices.push(notice);
        }
    }

    /// Whether requests are served.
    pub fn is_serving(&self) -> bool {
        matches!(self.state, State::Serving(_))
    }

    /// Whether clients are served: [`SlateService::is_serving`], and the volume has not failed
    /// closed. Otherwise every request is answered `Corrupt`.
    pub fn is_open(&self) -> bool {
        self.coordinator()
            .is_some_and(|coordinator| coordinator.cleanup_error().is_none())
    }

    /// Whether session `session` certainly left nothing on the volume to clean up, so that its end
    /// may be acknowledged even when nothing can be written any more: this instance opened the boot
    /// and never bound the session as a writer, which every mutation does before it runs. Of a
    /// session an earlier instance of the boot may have served nothing is certain.
    pub fn left_nothing(&self, session: u64) -> bool {
        self.opened_boot
            && !self.holders.contains_key(&session)
            && !self.ended.contains_key(&session)
    }

    /// The boot epoch the service serves with (for the kernel's handover, #709); 0 when not
    /// serving.
    pub fn boot_epoch(&self) -> u64 {
        if self.is_serving() {
            self.boot_epoch
        } else {
            0
        }
    }

    /// Tells the kernel what the person must be told since the last call ([`send_reports`]).
    pub fn report_notices(&mut self, role: u64, syscall: impl FnMut(u64, [u64; 6]) -> u64) {
        send_reports(
            role,
            self.take_notices().iter().map(Notice::report),
            syscall,
        );
    }

    /// What the person must be told, in order, since the last call: the first notice of each
    /// kind, and how many repeats of each kind were dropped.
    pub fn take_notices(&mut self) -> Vec<Notice> {
        let mut notices = core::mem::take(&mut self.notices);
        for (kind, count) in core::mem::take(&mut self.dropped_notices) {
            notices.push(Notice::Dropped { kind, count });
        }
        notices
    }

    /// Ended sessions whose record waits for retirement, and ends still queued.
    pub fn ended_sessions(&self) -> (usize, usize) {
        (self.ended.len(), self.pending_ends.len())
    }

    /// Holder bindings kept, in both tables (readers and writers).
    pub fn holder_bindings(&self) -> usize {
        self.holders.len() + self.readers.len()
    }

    /// Bindings in the reader table (#725), at most [`MAX_READER_SESSIONS`].
    pub fn reader_bindings(&self) -> usize {
        self.readers.len()
    }

    /// Bindings in the writer table (#725), at most `MAX_SESSIONS`.
    pub fn writer_bindings(&self) -> usize {
        self.holders.len()
    }

    /// Session number `session`'s holder in the reader table and in the writer table (#725;
    /// for tests and inspection: at most one of the two is ever `Some`).
    pub fn bindings_of(&self, session: u64) -> (Option<u64>, Option<u64>) {
        (
            self.readers.get(&session).copied(),
            self.holders.get(&session).copied(),
        )
    }

    /// The ends that are complete since the last call, for the service to acknowledge to the
    /// kernel (#710): each session's temporaries' abandonment is durable and its outcome record
    /// removed (or it had neither). The kernel forgets an end at its acknowledgement, so an
    /// end is never offered before then.
    pub fn take_acknowledgeable(&mut self) -> Vec<SessionEnd> {
        core::mem::take(&mut self.acknowledgeable)
    }

    pub fn stats(&self) -> ServiceStats {
        self.stats
    }

    /// The coordinator, for inspection (tests and measurements).
    pub fn coordinator(&self) -> Option<&Coordinator<D, ServiceNames>> {
        match &self.state {
            State::Serving(coordinator) => Some(coordinator),
            _ => None,
        }
    }

    /// The coordinator, mutably (tests only: to arm faults).
    #[cfg(feature = "test-hooks")]
    pub fn coordinator_mut(&mut self) -> Option<&mut Coordinator<D, ServiceNames>> {
        match &mut self.state {
            State::Serving(coordinator) => Some(coordinator),
            _ => None,
        }
    }

    /// The device, giving up the service (a stop, or a restart in tests).
    pub fn into_device(self) -> Option<D> {
        match self.state {
            State::Serving(coordinator) => Some(coordinator.into_parts().0.into_device()),
            State::MountRefused(device) => Some(device),
            State::Closed(volume) | State::OpenRefused(volume) => Some(volume.into_device()),
            State::Lost => None,
        }
    }

    /// The administrative path for a volume normal mount refused, or whose coordinator refused
    /// to open (#718): read-only inspection, which never writes; its
    /// [`RecoveryInspection::outcome_report`] says what is wrong with the outcome records. An
    /// explicit call; the service never makes it on its own, and nothing repairs. `None` when
    /// neither was refused; `Some(Err)` when not even inspection can open a generation.
    #[allow(clippy::type_complexity)]
    pub fn into_recovery_inspection(self) -> Option<Result<RecoveryInspection<D>, MountError<D>>> {
        match self.state {
            State::MountRefused(device) => Some(RecoveryInspection::open_for_recovery(device)),
            // Giving up the read-write volume writes nothing: its cache holds clean pages only.
            State::OpenRefused(volume) => {
                Some(RecoveryInspection::open_for_recovery(volume.into_device()))
            }
            _ => None,
        }
    }

    /// Serves one v2 request: `input` is the kernel's staging copy of its input, and the
    /// completion and its output are written to the start of `out`, never past the slice's
    /// attested capacity. Returns the bytes written.
    pub fn serve(&mut self, request: &V2Request, input: &[u8], out: &mut [u8]) -> usize {
        self.stats.requests = self.stats.requests.saturating_add(1);
        let capacity = usize::try_from(request.attested.capacity)
            .unwrap_or(usize::MAX)
            .min(out.len())
            .min(V2_MAX_SLICE_BYTES);
        if capacity < V2_COMPLETION_BYTES {
            return 0;
        }
        let body = &mut out[V2_COMPLETION_BYTES..capacity];
        let answer = self.answer(request, input, body);
        // Here and not in `answer`, so that none of its early returns leaves a closed or poisoned
        // coordinator unseen: every later request would stop before anything looked again.
        self.check_health();
        let (status, generation, returned) = match answer {
            Ok((generation, returned)) => (V2Status::Ok, generation, returned),
            Err(Answer {
                status,
                generation,
                latest,
            }) => match (latest, body.get_mut(..LATEST_SEQUENCE_BYTES)) {
                (Some(latest), Some(output)) => {
                    output.copy_from_slice(&latest.to_le_bytes());
                    (status, generation, LATEST_SEQUENCE_BYTES)
                }
                _ => (status, generation, 0),
            },
        };
        let completion = V2Completion {
            status,
            sequence: request.header.sequence,
            generation,
            returned: returned as u64,
        };
        out[..V2_COMPLETION_BYTES].copy_from_slice(&completion.encode());
        V2_COMPLETION_BYTES + returned
    }

    /// The kernel says session `session` of `holder` ended (#710): its end is queued and
    /// presented at once, by itself; if it cannot complete now it stays queued for the
    /// scheduled steps ([`ENDS_PER_STEP`] at most per step). The coordinator abandons its
    /// temporaries and later retires its record; the session is refused meanwhile, and once
    /// the record is retired the end is acknowledgeable ([`SlateService::take_acknowledgeable`])
    /// and the service forgets the session (the kernel's contract keeps it out from then on).
    /// A number the coordinator never admitted and holds no record for is acknowledgeable at
    /// once. Not serving, or failed closed, nothing can run: the end is dropped
    /// unacknowledged, for the kernel to redeliver to the next instance.
    ///
    /// This is not a scheduled maintenance step (#729): it presents no other end, spends no try
    /// on one waiting for space (this one included, if it is delivered again), and leaves the
    /// turn as it was.
    pub fn session_ended(&mut self, holder: u64, session: u64) {
        let failed_closed = match &self.state {
            State::Serving(coordinator) => coordinator.cleanup_error().is_some(),
            _ => true,
        };
        if session == 0 || self.ended.contains_key(&session) {
            return;
        }
        if failed_closed || self.pending_ends.len() >= MAX_SESSIONS {
            self.stats.ends_dropped = self.stats.ends_dropped.saturating_add(1);
            return;
        }
        let at = match self
            .pending_ends
            .iter()
            .position(|(_, queued)| *queued == session)
        {
            Some(at) => at,
            None => {
                self.pending_ends.push_back((holder, session));
                self.pending_ends.len() - 1
            }
        };
        if self
            .room()
            .is_some_and(|room| self.is_eligible(session, &room))
        {
            self.present_end(at);
            self.check_health();
        }
    }

    /// A timer tick: arms one more housekeeping try while housekeeping is blocked or failed,
    /// and makes every end waiting for space eligible once (#729).
    pub fn timer_tick(&mut self) {
        self.armed = true;
        self.refusals
            .retain(|_, refusal| *refusal == Refusal::Other);
    }

    /// One idle step, when no request waits: queued session ends or at most one housekeeping
    /// commit, whichever is runnable, in turn when both are (#729, the module notes). Returns
    /// whether another idle step may do more now; the caller calls again only while it does,
    /// and otherwise waits for a request, a session end or a timer tick. It never loops on its
    /// own.
    pub fn idle(&mut self) -> bool {
        self.reopened = false;
        let more = match self.next_side() {
            Some(Side::Ends) => {
                let progressed = self.ends_step();
                (progressed && self.ends_runnable()) || self.housekeeping_runnable()
            }
            // The step used the armed try up, so one that failed is not asked for again.
            Some(Side::Housekeeping) => self.housekeeping_step() && self.housekeeping_runnable(),
            None => false,
        };
        // Ends not tried since they became eligible: each try leaves one fewer. A step that
        // reopened the volume asks for no other, whatever is left: were the device to fail
        // every commit, the caller would otherwise never sleep.
        (more || self.untried_ends()) && !self.reopened
    }

    /// Called after each completion has been handed back (slice 4: after
    /// `OBJECT_SUBOP_SERVICE_COMPLETE`), so it never delays an answer already made: every
    /// [`HOUSEKEEPING_EVERY`] completions, one scheduled step, chosen as in
    /// [`SlateService::idle`] and on the same turn, housekeeping's armed try included. Under
    /// requests that never let the queue empty, `idle` never runs; this keeps session ends,
    /// retirement and cleanup moving, and lets housekeeping that was blocked or suspended go on
    /// once it can. A request refused without [`SlateService::serve`] counts as any other: enough
    /// of those hold `idle` back too. Returns whether a step was due (with nothing runnable it
    /// does nothing).
    pub fn after_completion(&mut self) -> bool {
        self.completed_since_housekeeping = self.completed_since_housekeeping.saturating_add(1);
        if self.completed_since_housekeeping < HOUSEKEEPING_EVERY {
            return false;
        }
        self.completed_since_housekeeping = 0;
        match self.next_side() {
            Some(Side::Ends) => {
                self.ends_step();
            }
            Some(Side::Housekeeping) => {
                self.housekeeping_step();
            }
            None => {}
        }
        true
    }

    /// Which side takes this scheduled step (#729): the runnable one, or with both runnable the
    /// one whose turn it is. The turn passes to the other side as the step begins.
    fn next_side(&self) -> Option<Side> {
        match (self.ends_runnable(), self.housekeeping_runnable()) {
            (true, true) => Some(self.turn),
            (true, false) => Some(Side::Ends),
            (false, true) => Some(Side::Housekeeping),
            (false, false) => None,
        }
    }

    /// The volume's room for an abandonment; `None` when no end can be presented (not serving,
    /// or failed closed).
    fn room(&self) -> Option<Room> {
        match &self.state {
            State::Serving(coordinator) if coordinator.cleanup_error().is_none() => {
                Some(room_of(coordinator))
            }
            _ => None,
        }
    }

    /// Whether an ends step may present the queued end of `session` with the volume in `room`.
    fn is_eligible(&self, session: u64, room: &Room) -> bool {
        match self.refusals.get(&session) {
            None | Some(Refusal::Other) => true,
            Some(Refusal::NoRoom(refused)) => room.improves_on(refused),
        }
    }

    /// Whether an ends step has an end to present.
    fn ends_runnable(&self) -> bool {
        self.room().is_some_and(|room| {
            self.pending_ends
                .iter()
                .any(|(_, session)| self.is_eligible(*session, &room))
        })
    }

    /// Whether an eligible end has not been tried since it became so: any but those refused for
    /// something other than space, which are always eligible.
    fn untried_ends(&self) -> bool {
        self.room().is_some_and(|room| {
            self.pending_ends.iter().any(|(_, session)| {
                self.refusals.get(session) != Some(&Refusal::Other)
                    && self.is_eligible(*session, &room)
            })
        })
    }

    /// Whether [`housekeeping_may_run`] now.
    fn housekeeping_runnable(&self) -> bool {
        match &self.state {
            State::Serving(coordinator) => housekeeping_may_run(
                coordinator.housekeeping_pending(),
                coordinator.housekeeping_blocked().is_some(),
                coordinator.housekeeping_failed().is_some(),
                self.armed,
            ),
            _ => false,
        }
    }

    /// Housekeeping's scheduled step: one `run_once`, which uses the armed try up. Returns
    /// whether it ran.
    fn housekeeping_step(&mut self) -> bool {
        self.turn = Side::Ends;
        let armed = core::mem::take(&mut self.armed);
        let State::Serving(coordinator) = &mut self.state else {
            return false;
        };
        if armed {
            coordinator.retry_suspended_housekeeping();
        }
        self.completed_since_housekeeping = 0;
        self.stats.housekeeping_runs = self.stats.housekeeping_runs.saturating_add(1);
        let ran = coordinator.run_once().is_ok();
        self.check_health();
        ran
    }

    /// The ends' scheduled step: presents at most [`ENDS_PER_STEP`] eligible ends, the queue's
    /// first ones, passing over those that wait for space. Returns whether any completed or was
    /// taken.
    fn ends_step(&mut self) -> bool {
        self.turn = Side::Housekeeping;
        self.stats.end_steps = self.stats.end_steps.saturating_add(1);
        let mut progressed = false;
        for _ in 0..ENDS_PER_STEP {
            // Read again for each: every end taken, and every reclaim, moves it.
            let Some(room) = self.room() else {
                break;
            };
            let Some(at) = self
                .pending_ends
                .iter()
                .position(|(_, session)| self.is_eligible(*session, &room))
            else {
                break;
            };
            progressed |= self.present_end(at);
        }
        self.check_health();
        progressed
    }

    /// Presents the queued end at `at` to the coordinator. One that cannot run now goes to the
    /// back of the queue. Returns whether it was taken.
    fn present_end(&mut self, at: usize) -> bool {
        let State::Serving(coordinator) = &mut self.state else {
            return false;
        };
        let Some((holder, session)) = self.pending_ends.remove(at) else {
            return false;
        };
        self.refusals.remove(&session);
        self.stats.end_attempts = self.stats.end_attempts.saturating_add(1);
        let id = SessionId::new(coordinator.boot_epoch(), session);
        match coordinator.end_session(id) {
            Ok(()) => {
                // Complete once the coordinator releases it (`release_ended`).
                self.ended.insert(session, holder);
                self.stats.sessions_ended = self.stats.sessions_ended.saturating_add(1);
                true
            }
            // Never admitted here and holding no record (or, re-presented after a reopen,
            // its record already removed): nothing to end. A reader's end lands here and
            // frees its reader slot; the binding goes from whichever table holds it.
            Err(ObjectError::InvalidName) => {
                self.ended.remove(&session);
                self.holders.remove(&session);
                self.readers.remove(&session);
                self.acknowledgeable.push(SessionEnd { holder, session });
                true
            }
            Err(error) => {
                let refusal = match error {
                    // The room as the refusal left it: `end_session` may have published a
                    // reclaim first.
                    ObjectError::NoSpace => Refusal::NoRoom(room_of(coordinator)),
                    _ => Refusal::Other,
                };
                self.pending_ends.push_back((holder, session));
                self.refusals.insert(session, refusal);
                if coordinator.is_poisoned() {
                    self.check_health();
                }
                false
            }
        }
    }

    fn drop_pending_ends(&mut self) {
        let dropped = self.pending_ends.len() as u64;
        self.stats.ends_dropped = self.stats.ends_dropped.saturating_add(dropped);
        self.pending_ends.clear();
        self.refusals.clear();
    }

    /// Reports a coordinator that failed closed, or suspended housekeeping, once, and reopens
    /// after a poisoned commit. Whatever may have closed or poisoned the coordinator is followed
    /// by this: a request (v1 or v2), a session end, a scheduled step, a start and a reopen.
    pub(crate) fn check_health(&mut self) {
        let State::Serving(coordinator) = &mut self.state else {
            return;
        };
        let released = coordinator.take_released();
        let cleanup = coordinator.cleanup_error();
        let failed = coordinator.housekeeping_failed();
        let poisoned = coordinator.is_poisoned();
        let aliases = coordinator.aliases_damaged();
        if let Some(error) = cleanup {
            if !self.cleanup_reported {
                self.cleanup_reported = true;
                self.notice(if aliases {
                    Notice::AliasesDamaged(error)
                } else {
                    Notice::CleanupFailedClosed(error)
                });
            }
            // Nothing can be ended any more.
            self.drop_pending_ends();
        }
        match failed {
            Some(error) if !self.suspension_reported => {
                self.suspension_reported = true;
                self.notice(Notice::HousekeepingSuspended(error));
            }
            None => self.suspension_reported = false,
            Some(_) => {}
        }
        for id in released {
            let session = id.kernel_session();
            if let Some(holder) = self.ended.remove(&session) {
                // An admitted session is a writer; the reader table is cleared too so that no
                // path can leave a binding behind.
                self.holders.remove(&session);
                self.readers.remove(&session);
                self.acknowledgeable.push(SessionEnd { holder, session });
            }
        }
        if poisoned {
            self.reopen();
        }
    }

    /// After a poisoned commit: reopen the volume and resume with the same boot epoch. The
    /// coordinator's operations are gone and the service runs none of them again; a client's
    /// identical re-send is what finds out (its recorded outcome, or one run if it was not
    /// durable). The resumed coordinator has forgotten which sessions ended, so every ended
    /// session still waiting for retirement is presented again, and every end still queued is
    /// eligible at once (#729: what it was refused for was the old coordinator's state); the
    /// turn stays as it was, and so does the one between retirement and cleanup inside
    /// housekeeping (#742). Holder bindings stay, in both the writer and the reader table (kernel
    /// session numbers do not change when the coordinator reopens).
    fn reopen(&mut self) {
        let State::Serving(coordinator) = core::mem::replace(&mut self.state, State::Lost) else {
            return;
        };
        self.reopened = true;
        let cleanup_next = coordinator.cleanup_goes_next();
        let (volume, names) = coordinator.into_parts();
        let volume = match volume.reopen() {
            Ok(volume) => volume,
            Err(MountError { error, device }) => {
                self.notice(Notice::MountRefused(error));
                self.state = State::MountRefused(device);
                self.drop_pending_ends();
                return;
            }
        };
        match Coordinator::resume(volume, names, service_options(), self.boot_epoch) {
            Ok(mut coordinator) => {
                coordinator.set_cleanup_goes_next(cleanup_next);
                self.notice(Notice::Reopened);
                // Copied, not taken: the sessions stay refused until their ends complete again.
                self.refusals.clear();
                for (session, holder) in self.ended.clone() {
                    if !self
                        .pending_ends
                        .iter()
                        .any(|(_, queued)| *queued == session)
                    {
                        self.pending_ends.push_front((holder, session));
                    }
                }
                self.state = State::Serving(Box::new(coordinator));
                self.check_backlog();
                // The resumed coordinator may have found the volume damaged and be closed. It is
                // not poisoned, so this does not come back here.
                self.check_health();
            }
            Err(error) => {
                self.notice(Notice::OpenFailed(error.error));
                self.state = State::OpenRefused(error.volume);
                self.drop_pending_ends();
            }
        }
    }

    /// The scope the attested capability reaches (#706). Damage, found by the lookup or answered
    /// by the resolver, closes the volume here, before anything is answered.
    fn resolve(&mut self, attested: &Attested) -> Result<Scope, Answer> {
        let State::Serving(coordinator) = &mut self.state else {
            return Err(Answer::status(V2Status::Corrupt));
        };
        // An error is the coordinator's own state, which `answer` and `answer_v1` have checked:
        // were it one, what the ID means would not be known.
        let found = self.scopes.resolve(attested, &mut |fixed| {
            coordinator
                .resolve_alias(fixed)
                .unwrap_or(AliasLookup::Damaged)
        });
        if found == ScopeLookup::Damaged {
            coordinator.close_on_damaged_aliases();
        }
        if coordinator.cleanup_error().is_some() {
            return Err(Answer::status(V2Status::Corrupt));
        }
        match found {
            ScopeLookup::Found(scope) => Ok(scope),
            _ => Err(Answer::status(V2Status::NotFound)),
        }
    }

    /// The folder fixed ID `directory` names for a v1 request (`slatefs_v1`), found, and the volume
    /// closed on damage, as [`SlateService::resolve`] does for v2. `None` if it is not known or
    /// there is none.
    pub(crate) fn folder_scope(&mut self, directory: u64) -> Option<Scope> {
        let attested = Attested {
            holder: 0,
            session: 0,
            capability: directory,
            rights: 0,
            capacity: 0,
            epoch: 0,
        };
        self.resolve(&attested).ok()
    }

    /// The coordinator, while requests are served.
    pub(crate) fn serving_mut(&mut self) -> Option<&mut Coordinator<D, ServiceNames>> {
        match &mut self.state {
            State::Serving(coordinator) => Some(coordinator),
            _ => None,
        }
    }

    /// The answer to a request refused before its session's record is looked for: `refusal`, unless
    /// the record is this very request's (its session's latest sequence, with the same tag), which
    /// is then answered as recorded (#761). An earlier instance can have applied a request the
    /// kernel queued again, so [`SlateService::answer`] refuses nothing that can differ from one
    /// instance to the next, from resolving the capability on, without coming here. The caller has
    /// checked the session and its holder. Nothing is bound, admitted or written, and any other
    /// request is told nothing of the record.
    fn refuse(
        &mut self,
        request: &V2Request,
        input: &[u8],
        refusal: Answer,
        out: &mut [u8],
    ) -> Result<(u64, usize), Answer> {
        let (header, attested) = (&request.header, &request.attested);
        // The name the record goes back under, as `mutation_of` gives it.
        let name = match header.op {
            V2Op::Commit | V2Op::Lookup | V2Op::List | V2Op::ReadAt => return Err(refusal),
            V2Op::CreateFile | V2Op::CreateFolder | V2Op::Link => input,
            V2Op::Rename => decode_v2_rename_input(input).map_or(&[][..], |(_, to, _)| to),
            V2Op::CreateTemporary => TEMPORARY_NAME,
            V2Op::Remove | V2Op::WriteAt | V2Op::Truncate | V2Op::OpenFolder => &[],
        };
        let State::Serving(coordinator) = &mut self.state else {
            return Err(refusal);
        };
        let session = SessionId::new(coordinator.boot_epoch(), attested.session);
        match coordinator.recorded(session, header.sequence) {
            Ok(Some(outcome)) if outcome.tag == request_tag(header, input, attested.capability) => {
                answer_outcome(&outcome, name, out)
            }
            Ok(_) => Err(refusal),
            // Whether it was recorded is not known: never the refusal.
            Err(error) => Err(Answer::error(error)),
        }
    }

    fn answer(
        &mut self,
        request: &V2Request,
        input: &[u8],
        out: &mut [u8],
    ) -> Result<(u64, usize), Answer> {
        let header = &request.header;
        let attested = &request.attested;
        // Not serving, or failed closed (owner ruling 2026-12-08): nothing of the volume is
        // served to clients, reads included; the same answer for every request.
        match &self.state {
            State::Serving(coordinator) if coordinator.cleanup_error().is_none() => {}
            _ => return Err(Answer::status(V2Status::Corrupt)),
        }
        if header.validate().is_err() || input.len() as u64 != header.copy_in_len() {
            return Err(Answer::status(V2Status::Invalid));
        }
        // The kernel mints no capability from a v2 completion yet.
        if header.op == V2Op::OpenFolder {
            return Err(Answer::status(V2Status::Unsupported));
        }
        // The session is the kernel's; an ended one is not presented again while its record
        // waits, and a number bound to another holder (its first authorised request's, bound
        // below once the scope resolves) is refused, whichever table binds it (#725: the
        // writer table, else the reader table; a number is in at most one).
        if attested.session == 0
            || self.ended.contains_key(&attested.session)
            || self
                .holders
                .get(&attested.session)
                .or_else(|| self.readers.get(&attested.session))
                .is_some_and(|holder| *holder != attested.holder)
        {
            return Err(Answer::status(V2Status::Invalid));
        }
        // The scope is resolved before the session is bound (#725): a request whose capability
        // reaches nothing binds nothing and takes no slot in either table. From here to the tables
        // a refusal goes through `refuse` (#761).
        let scope = match self.resolve(attested) {
            Ok(scope) => scope,
            Err(refusal) => return self.refuse(request, input, refusal, out),
        };
        // What the header's fixed IDs mean through the capability (#706). The request's tag is of
        // the header as the client sent it.
        let sent = header;
        let mut header = *sent;
        let named = |id, epoch| {
            named_object(id, epoch, attested.capability, &scope).map_err(Answer::status)
        };
        match named(header.object_id, header.epoch) {
            Ok(object) => (header.object_id, header.epoch) = object,
            Err(refusal) => return self.refuse(request, input, refusal, out),
        }
        // Of every other op `arg` is no object.
        if matches!(header.op, V2Op::Rename | V2Op::Link) {
            match named(header.arg, header.destination_epoch) {
                Ok(folder) => (header.arg, header.destination_epoch) = folder,
                Err(refusal) => return self.refuse(request, input, refusal, out),
            }
        }
        let header = &header;
        // An authorised request of any kind (a read and a `COMMIT` included) binds its session
        // to its holder (#725, owner decision 2026-12-09). A mutation binds it in the writer
        // table, at most `MAX_SESSIONS`: a session's first mutation, whether the session is
        // new or a reader, takes a writer slot here, before the coordinator is asked, so a
        // mutation the coordinator or the operation then refuses still holds that slot until
        // the session ends, as a new session's first mutation always has. A reader moves:
        // with the writer table full it stays a bound reader and the mutation is
        // `TooManySessions` (or its own recorded outcome, which binds nothing either);
        // otherwise its entry leaves the reader table and enters the writer table in this one
        // step, so the number is never in neither or both. Reads and `COMMIT` bind a session
        // that is in neither table in the reader table, at most `MAX_READER_SESSIONS`: a full
        // reader table refuses a new reader (`TooManySessions`), never a mutation or a bound
        // session.
        // The match on `header.op` below runs a mutation for exactly the ops not listed here.
        let session_number = attested.session;
        let mutation = !matches!(
            header.op,
            V2Op::Commit | V2Op::Lookup | V2Op::List | V2Op::ReadAt
        );
        if mutation {
            if !self.holders.contains_key(&session_number) {
                if self.holders.len() >= MAX_SESSIONS {
                    let refusal = Answer::status(V2Status::TooManySessions);
                    return self.refuse(request, input, refusal, out);
                }
                self.readers.remove(&session_number);
                self.holders.insert(session_number, attested.holder);
            }
        } else if !self.holders.contains_key(&session_number)
            && !self.readers.contains_key(&session_number)
        {
            if self.readers.len() >= MAX_READER_SESSIONS {
                return Err(Answer::status(V2Status::TooManySessions));
            }
            self.readers.insert(session_number, attested.holder);
        }
        let State::Serving(coordinator) = &mut self.state else {
            return Err(Answer::status(V2Status::Corrupt));
        };
        let session = SessionId::new(coordinator.boot_epoch(), attested.session);
        let revision =
            (header.expected_revision != V2_NO_REVISION_CHECK).then_some(header.expected_revision);
        match header.op {
            // Every mutation is durable when it completes: nothing is pending.
            V2Op::Commit => Ok((coordinator.volume().generation(), 0)),
            V2Op::Lookup | V2Op::List | V2Op::ReadAt => {
                self.stats.reads = self.stats.reads.saturating_add(1);
                // Reads take no admission slot in the coordinator and no writer slot (an
                // unbound session takes a reader slot above). An admitted session reads as itself (its
                // temporaries); any other reads plainly, which reaches no temporary.
                let as_session = coordinator.is_admitted(&session).then_some(session);
                read(
                    coordinator,
                    as_session,
                    &scope,
                    header,
                    input,
                    revision,
                    out,
                )
            }
            _ => {
                self.stats.mutations = self.stats.mutations.saturating_add(1);
                let latest = match coordinator.admit(session) {
                    Ok(latest) => latest,
                    // The coordinator's own bound, which also counts sessions recorded before
                    // this instance started. Such a session is admitted, so the one refused has
                    // no record.
                    Err(ObjectError::NoSpace) if coordinator.admission_full(&session) => {
                        return Err(Answer::status(V2Status::TooManySessions));
                    }
                    Err(error) => return Err(Answer::error(error)),
                };
                let tag = request_tag(sent, input, attested.capability);
                let result = mutate(
                    coordinator,
                    latest,
                    session,
                    &scope,
                    header,
                    input,
                    revision,
                    tag,
                    out,
                );
                if result
                    .as_ref()
                    .is_ok_and(|(generation, _)| *generation != 0)
                {
                    // A client commit published: housekeeping may try again.
                    self.armed = true;
                }
                result
            }
        }
    }
}

/// The volume's room now (#729).
fn room_of<D: BlockDevice>(coordinator: &Coordinator<D, ServiceNames>) -> Room {
    let allocator = coordinator.volume().allocator();
    let counters = allocator.counters();
    Room {
        free: counters.free,
        reclaimable: counters.free.saturating_add(counters.retired),
        floor: allocator.commit_floor(),
    }
}

/// A failed request's answer: its status, and the generation that recorded the failure (0:
/// not recorded).
#[derive(Clone, Copy, Debug)]
struct Answer {
    status: V2Status,
    generation: u64,
    /// The session's latest recorded sequence, returned as the output (8 bytes, little
    /// endian) of a gap (`Invalid`) and of `SequenceUsed`, so the client can resynchronise.
    latest: Option<u64>,
}

/// Bytes of the output of a gap or `SequenceUsed`: the session's latest recorded sequence,
/// u64 little-endian.
pub const LATEST_SEQUENCE_BYTES: usize = 8;

impl Answer {
    const fn status(status: V2Status) -> Self {
        Self {
            status,
            generation: 0,
            latest: None,
        }
    }

    fn error(error: ObjectError) -> Self {
        Self::status(status_of(error))
    }
}

/// The v2 status of an engine error: `Denied` is `NotFound`, indistinguishable from absence.
pub fn status_of(error: ObjectError) -> V2Status {
    V2Status::from_u16(error.status()).unwrap_or(V2Status::Corrupt)
}

pub(crate) fn kind_of(kind: ObjectKind) -> FolderEntryKind {
    match kind {
        ObjectKind::File => FolderEntryKind::File,
        ObjectKind::Folder => FolderEntryKind::Folder,
    }
}

/// Writes one record at the start of `out`; `TooLarge` when it does not fit.
fn put_record(out: &mut [u8], object: &ResultObject, name: &[u8]) -> Result<usize, Answer> {
    V2Record {
        dataset: object.dataset,
        id: object.id,
        epoch: object.epoch,
        size: object.length,
        revision: object.revision,
        kind: kind_of(object.kind),
        name,
    }
    .encode_into(out)
    .ok_or(Answer::status(V2Status::TooLarge))
}

fn result_of(info: &ObjectInfo) -> ResultObject {
    ResultObject {
        dataset: info.dataset,
        id: info.id,
        epoch: info.epoch,
        parent: info.parent,
        revision: info.revision,
        length: info.length,
        kind: info.kind,
    }
}

/// One read: as `session` when given (it reaches that session's temporaries), else plainly.
fn read_with<D: BlockDevice, T>(
    coordinator: &mut Coordinator<D, ServiceNames>,
    session: Option<SessionId>,
    read: impl FnOnce(&mut crate::slatefs::ObjectReader<'_>) -> Result<T, ObjectError>,
) -> Result<T, ObjectError> {
    match session {
        Some(session) => coordinator.read_as(session, read),
        None => coordinator.read(read),
    }
}

fn read<D: BlockDevice>(
    coordinator: &mut Coordinator<D, ServiceNames>,
    session: Option<SessionId>,
    scope: &Scope,
    header: &V2Header,
    input: &[u8],
    revision: Option<u64>,
    out: &mut [u8],
) -> Result<(u64, usize), Answer> {
    let generation = coordinator.volume().generation();
    let written = match header.op {
        V2Op::Lookup => {
            validate_v2_name(input).map_err(|_| Answer::status(V2Status::Invalid))?;
            let info = read_with(coordinator, session, |reader| {
                reader.open(scope, header.object_id, header.epoch)?;
                reader.lookup(scope, header.object_id, input)
            })
            .map_err(Answer::error)?;
            put_record(out, &result_of(&info), &info.name)?
        }
        V2Op::List => {
            validate_v2_cursor(input).map_err(|_| Answer::status(V2Status::Invalid))?;
            let limit = usize::try_from(header.arg)
                .unwrap_or(MAX_LIST_ENTRIES)
                .min(MAX_LIST_ENTRIES);
            let after = (!input.is_empty()).then_some(input);
            let entries = read_with(coordinator, session, |reader| {
                reader.open(scope, header.object_id, header.epoch)?;
                reader.list(scope, header.object_id, after, limit, revision)
            })
            .map_err(Answer::error)?;
            // Only whole records that fit; a name is never cut short.
            let mut at = 0;
            for info in &entries {
                match put_record(&mut out[at..], &result_of(info), &info.name) {
                    Ok(len) => at += len,
                    Err(_) => break,
                }
            }
            if at == 0 && !entries.is_empty() {
                return Err(Answer::status(V2Status::TooLarge));
            }
            at
        }
        V2Op::ReadAt => {
            let wanted = usize::try_from(header.input_len)
                .map_err(|_| Answer::status(V2Status::TooLarge))?;
            if wanted > out.len() {
                return Err(Answer::status(V2Status::TooLarge));
            }
            let buffer = &mut out[..wanted];
            read_with(coordinator, session, |reader| {
                reader.read_at(scope, header.object_id, header.epoch, header.arg, buffer)
            })
            .map_err(Answer::error)?
        }
        _ => return Err(Answer::status(V2Status::Invalid)),
    };
    Ok((generation, written))
}

/// The mutation a request asks for, the name its record carries, and for a request that replaces a
/// file (#551) the revision that file must have, which [`check_targets`] sees to.
fn mutation_of<'a>(
    scope: &Scope,
    header: &V2Header,
    input: &'a [u8],
    revision: Option<u64>,
) -> Result<(Mutation, &'a [u8], Option<u64>), Answer> {
    let invalid = || Answer::status(V2Status::Invalid);
    let name = || -> Result<&'a [u8], Answer> {
        validate_v2_name(input).map_err(|_| invalid())?;
        Ok(input)
    };
    let mut replaced = None;
    let (mutation, name): (_, &[u8]) = match header.op {
        V2Op::CreateFile | V2Op::CreateFolder => {
            let name = name()?;
            let kind = if header.op == V2Op::CreateFile {
                ObjectKind::File
            } else {
                ObjectKind::Folder
            };
            (
                Mutation::Create {
                    scope: *scope,
                    folder: header.object_id,
                    name: name.to_vec(),
                    kind,
                    expected_revision: revision,
                },
                name,
            )
        }
        V2Op::Remove => {
            let name = name()?;
            (
                Mutation::Remove {
                    scope: *scope,
                    folder: header.object_id,
                    name: name.to_vec(),
                    expected_revision: revision,
                },
                &[],
            )
        }
        V2Op::Rename => {
            let (from, to, target) = decode_v2_rename_input(input).map_err(|_| invalid())?;
            replaced = target;
            (
                Mutation::Rename {
                    from: *scope,
                    from_parent: header.object_id,
                    from_name: from.to_vec(),
                    to: *scope,
                    to_parent: header.arg,
                    to_name: to.to_vec(),
                    replace: replaced.is_some(),
                    expected_revision: revision,
                },
                to,
            )
        }
        V2Op::WriteAt => (
            Mutation::Write {
                scope: *scope,
                file: header.object_id,
                epoch: header.epoch,
                offset: header.arg,
                #[cfg(feature = "test-hooks")]
                data: crate::slatefs::alloc_purpose::during(
                    crate::slatefs::alloc_purpose::PAYLOAD,
                    || input.to_vec(),
                ),
                #[cfg(not(feature = "test-hooks"))]
                data: input.to_vec(),
                expected_revision: revision,
            },
            &[],
        ),
        V2Op::Truncate => (
            Mutation::Truncate {
                scope: *scope,
                file: header.object_id,
                epoch: header.epoch,
                length: header.arg,
                expected_revision: revision,
            },
            &[],
        ),
        V2Op::CreateTemporary => (
            Mutation::CreateTemporary {
                scope: *scope,
                folder: header.object_id,
            },
            TEMPORARY_NAME,
        ),
        V2Op::Link => {
            let name = name()?;
            replaced = revision;
            (
                Mutation::Link {
                    scope: *scope,
                    file: header.object_id,
                    epoch: header.epoch,
                    folder: header.arg,
                    name: name.to_vec(),
                    expected_replaced: None,
                },
                name,
            )
        }
        _ => return Err(invalid()),
    };
    Ok((mutation, name, replaced))
}

/// Opens every object the mutation names through the capability's scope: the folder (and its
/// epoch) of a child op, both folders of a rename, the file of a write, truncate or link and a
/// link's folder. `Denied` comes back as `NotFound`.
///
/// Then, for a link or rename that replaces the file with revision `replaced` (#551), binds
/// `mutation` to the file that has `name` now, if its revision is that one. If it is not, or there
/// is none, or a folder (which the engine would let move onto itself), the mutation becomes one the
/// engine refuses with `Conflict`, so that the refusal is recorded as the engine's others are and
/// answers a re-send. Such a link of anything but the session's own temporary is `Unsupported`. This
/// holds only because the service runs nothing between this look and the mutation
/// (`docs/SLATEFS-CORE.md` section 7).
fn check_targets<D: BlockDevice>(
    coordinator: &mut Coordinator<D, ServiceNames>,
    session: SessionId,
    scope: &Scope,
    header: &V2Header,
    name: &[u8],
    replaced: Option<u64>,
    mutation: &mut Mutation,
) -> Result<(), ObjectError> {
    /// The ID, epoch and revision of no object.
    const NONE: u64 = u64::MAX;
    let found = coordinator.read_as(session, |reader| {
        if header.op == V2Op::Link
            && replaced.is_some()
            && !reader.is_own_temporary(scope.dataset, header.object_id)?
        {
            return Err(ObjectError::Unsupported);
        }
        reader.open(scope, header.object_id, header.epoch)?;
        match header.op {
            V2Op::Rename => {
                reader.open(scope, header.arg, header.destination_epoch)?;
            }
            V2Op::Link => {
                reader.inspect(scope, header.arg)?;
            }
            _ => {}
        }
        let Some(revision) = replaced else {
            return Ok(None);
        };
        match reader.lookup(scope, header.arg, name) {
            Ok(found) if found.kind == ObjectKind::File && found.revision == revision => {
                Ok(Some((found.id, found.epoch)))
            }
            // `InvalidName`: the folder or the name is not one, which the engine refuses itself.
            Ok(_) | Err(ObjectError::NotFound | ObjectError::InvalidName) => Ok(None),
            Err(error) => Err(error),
        }
    })?;
    if replaced.is_some() {
        match mutation {
            Mutation::Link {
                expected_replaced, ..
            } => *expected_replaced = Some(found.unwrap_or((NONE, NONE))),
            Mutation::Rename {
                expected_revision, ..
            } if found.is_none() => *expected_revision = Some(NONE),
            _ => {}
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn mutate<D: BlockDevice>(
    coordinator: &mut Coordinator<D, ServiceNames>,
    latest: u64,
    session: SessionId,
    scope: &Scope,
    header: &V2Header,
    input: &[u8],
    revision: Option<u64>,
    tag: RequestTag,
    out: &mut [u8],
) -> Result<(u64, usize), Answer> {
    let (mut mutation, name, replaced) = mutation_of(scope, header, input, revision)?;
    let resynchronise = |status, generation| Answer {
        status,
        generation,
        latest: Some(latest),
    };
    // The same sequence again is answered from its record only if it is the same request
    // (the tag); a different request on it is refused, nothing run.
    let begun = match coordinator.begin(session, header.sequence, tag) {
        Ok(begun) => begun,
        // A gap (or sequence 0): nothing recorded; the latest recorded sequence comes back.
        Err(ObjectError::InvalidName) => {
            return Err(resynchronise(V2Status::Invalid, 0));
        }
        Err(error) => return Err(Answer::error(error)),
    };
    let operation = match begun {
        Begun::Duplicate(outcome) => return answer_outcome(&outcome, name, out),
        // Used by another request (or older than the latest): this one did not run; the
        // non-zero generation says the sequence is used, and the latest comes back.
        Begun::Used { generation } => {
            return Err(resynchronise(V2Status::SequenceUsed, generation));
        }
        Begun::Operation(operation) => operation,
    };
    // Everything before `commit` either succeeds or abandons the operation, so no operation
    // outlives this request.
    if let Err(error) = check_targets(
        coordinator,
        session,
        scope,
        header,
        name,
        replaced,
        &mut mutation,
    ) {
        let _ = coordinator.abandon(operation);
        return Err(Answer::error(error));
    }
    if let Err(error) = coordinator.stage(operation, mutation) {
        let _ = coordinator.abandon(operation);
        return Err(Answer::error(error));
    }
    // A refused commit drops the operation itself.
    coordinator.commit(operation).map_err(Answer::error)?;
    // Only this operation is queued (or answers a fail-closed coordinator stranded): a few
    // runs find it. Anything else is an unknown outcome, never a retry.
    for _ in 0..3 {
        let done = match coordinator.run() {
            Ok(done) => done,
            Err(_) => return Err(Answer::status(V2Status::UnknownOutcome)),
        };
        if let Some(completion) = done.into_iter().find(|c| c.operation == operation) {
            return match completion.disposition {
                Disposition::Durable(outcome) => answer_outcome(&outcome, name, out),
                Disposition::Refused(error) => Err(Answer::error(error)),
                Disposition::Unknown => Err(Answer::status(V2Status::UnknownOutcome)),
            };
        }
        if coordinator.queued() == 0 {
            break;
        }
    }
    Err(Answer::status(V2Status::UnknownOutcome))
}

/// A recorded outcome as the client's answer: its status and generation, and for a success
/// whose request named something, the object's record under that name.
fn answer_outcome(outcome: &Outcome, name: &[u8], out: &mut [u8]) -> Result<(u64, usize), Answer> {
    if let Some(status) = outcome.failure() {
        return Err(Answer {
            status: V2Status::from_u16(status).unwrap_or(V2Status::Corrupt),
            generation: outcome.generation,
            latest: None,
        });
    }
    if name.is_empty() {
        return Ok((outcome.generation, 0));
    }
    let object = ResultObject::decode(&outcome.result).ok_or(Answer {
        status: V2Status::Corrupt,
        generation: outcome.generation,
        latest: None,
    })?;
    let written = put_record(out, &object, name).map_err(|answer| Answer {
        generation: outcome.generation,
        ..answer
    })?;
    Ok((outcome.generation, written))
}

#[cfg(test)]
mod tests {
    //! The budget's arithmetic with the transaction working-memory line (#719), and the heap's
    //! figures.
    use super::*;

    /// The memory gate's leak rule for the shipped program rests on `in_use` being `live_bytes`.
    #[test]
    fn each_heap_figure_is_its_own_field_of_the_heap() {
        let stats = HeapStats {
            allocations: 1,
            live_bytes: 2,
            block_bytes: 3,
            peak_block_bytes: 4,
            high_water: 5,
        };
        let figures = HeapFigures {
            allocations: 1,
            in_use: 2,
            peak: 4,
            high_water: 5,
        };
        assert_eq!(HeapFigures::from(stats), figures);
    }

    /// The new line is taken from the remainder, nothing else moves, and every line plus the
    /// remainder is still the whole heap.
    #[test]
    fn transaction_working_memory_is_its_own_line_out_of_the_remainder() {
        let budget = memory_budget(SERVICE_CACHE_BYTES, SERVICE_HELD_PAYLOAD_BYTES).unwrap();
        assert_eq!(budget.transaction_working, TRANSACTION_WORKING_BYTES);
        assert_eq!(TRANSACTION_WORKING_BYTES, 192 * 1024);
        assert_eq!(
            [
                budget.cache,
                budget.dirty_plan,
                budget.held_payload,
                budget.cache_index,
                budget.ipc,
                budget.session_tables,
                budget.transaction_working,
                budget.remainder,
            ]
            .iter()
            .sum::<usize>(),
            SERVICE_HEAP_BYTES
        );
        // The other lines are as before #719's decision; the remainder is 192 KiB smaller, and
        // the line plus the remainder are what the remainder was.
        assert_eq!(budget.heap, 8 * 1024 * 1024);
        assert_eq!(budget.cache, 4_194_304);
        assert_eq!(budget.dirty_plan, 1_310_720);
        assert_eq!(budget.held_payload, 65_536);
        assert_eq!(budget.cache_index, 163_840);
        assert_eq!(budget.ipc, 197_224);
        assert_eq!(budget.session_tables, 262_144);
        assert_eq!(budget.remainder, 1_998_232);
        assert_eq!(budget.remainder + budget.transaction_working, 2_194_840);
        // The headroom floor fits in what no named line claims.
        assert!(HEADROOM_FLOOR_BYTES <= budget.remainder);
    }

    /// Each of the three terms makes a room better on its own (#729): F, S, and S less twice
    /// the floor; and nothing else does.
    #[test]
    fn a_room_improves_by_any_one_term_and_by_nothing_else() {
        const REFUSED: Room = Room {
            free: 100,
            reclaimable: 200,
            floor: 30,
        };
        let spare = |room: &Room| room.reclaimable as i64 - 2 * room.floor as i64;
        for (label, free, reclaimable, floor, terms) in [
            (
                "F alone: retired pages became free",
                101,
                200,
                30,
                [true, false, false],
            ),
            (
                "S alone: the floor rose with it",
                100,
                202,
                31,
                [false, true, false],
            ),
            (
                "S less two floors alone: the floor fell",
                100,
                200,
                29,
                [false, false, true],
            ),
            ("the same with S lower", 100, 199, 29, [false, false, true]),
            ("unchanged", 100, 200, 30, [false, false, false]),
            ("the floor rose", 100, 200, 31, [false, false, false]),
            ("F fell", 99, 200, 30, [false, false, false]),
            (
                "S fell with twice the floor",
                100,
                198,
                29,
                [false, false, false],
            ),
            ("all worse", 99, 199, 31, [false, false, false]),
        ] {
            let now = Room {
                free,
                reclaimable,
                floor,
            };
            let better = [
                now.free > REFUSED.free,
                now.reclaimable > REFUSED.reclaimable,
                spare(&now) > spare(&REFUSED),
            ];
            assert_eq!(better, terms, "{label}: the row itself");
            assert_eq!(now.improves_on(&REFUSED), terms.contains(&true), "{label}");
        }
    }
}
