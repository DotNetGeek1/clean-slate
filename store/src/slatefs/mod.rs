//! SlateFS format v1: page geometry, on-disk codecs and the paged copy-on-write B+ tree
//! (FS1b, #533). The contract is `docs/SLATEFS-CORE.md` section 3.
//!
//! This module is the bottom of the SlateFS engine: the allocator and the commit protocol
//! (below) are its only filesystem policy; there is no object or name here. A tree takes its page
//! allocation through [`PageAllocator`] and its page I/O through [`PageStore`], so the
//! free-extent tree and transaction planner (#538), the commit protocol (#541) and the
//! page cache (#557) plug in from above without changing the tree.
//!
//! - [`VolumeGeometry`] and [`PageIo`]: 4096-byte pages over 512- or 4096-byte logical
//!   sectors, page `p` at LBA `p * (4096 / sector size)` with checked arithmetic, every
//!   page transfer split into sector-aligned requests of at most
//!   `BlockGeometry::max_transfer_blocks` sectors, and no request outside the volume.
//! - [`Selector`]: the 192-byte selector header with its CRC-32C at offset 184 over the
//!   whole logical sector, and [`Features`] with the decode rules for the compatible,
//!   read-only-compatible and incompatible flag words.
//! - [`PageRef`]: page number, birth generation and expected CRC-32C of a node.
//! - [`encode_node`] and [`decode_node`]: the 64-byte `SLN1` header and the slotted page
//!   body, checked field by field on every read before any record is interpreted.
//! - [`BTree`]: one B+ tree with copy-on-write insert, update and delete, byte-balanced
//!   split, sibling merge, root split and collapse, a height limit of
//!   [`MAX_TREE_HEIGHT`], and [`Cursor`] range scans over a bounded ancestor stack.
//!
//!
//! The allocator (FS1c, #538, section 6 up to "Commit and mount") sits on top:
//!
//! - [`PageRanges`]: merged page-range sets with checked arithmetic.
//! - The free-extent tree (tree 3): [`read_free_tree`], [`genesis_free_root`] and the
//!   record codec.
//! - The deferred-free list (tree 4): [`read_deferred_list`] with cycle and duplicate
//!   checks, and [`encode_deferred_list`].
//! - [`AllocatorState`], [`SpaceTransaction`] and [`StagedStore`]: the five-step planner,
//!   the generation rule, the budgets and the counters; see `planner.rs`.
//! - [`scrub`]: walks every root and compares an independent reachability model with the
//!   free tree and the list.
//!
//! Format, commit and mount (FS1c, #541, section 6 "Commit and mount") sit on top of that:
//!
//! - [`format`]: the explicit genesis of a volume on a blank (or authorised) target.
//! - [`Volume`]: mount (all four mirrored selector copies checked, the latest acknowledged
//!   state established or the mount refused, every root it names validated, never a splice
//!   of two selectors, never a fallback behind it), read-only mounts that never write, and
//!   the three-flush commit of one [`Transaction`]; an I/O error after the writes start
//!   poisons the writer until [`Volume::reopen`].
//! - [`RecoveryInspection`]: administrative recovery, read-only, for a volume normal mount
//!   refuses.
//! - [`VolumeRecord`]: the security tree's volume record (tag 0x01).
//!
//! The serial commit coordinator (FS2, #544, section 6) sits above the object layer:
//!
//! - [`Coordinator`]: group commit of queued requests, sessions bound to the durable boot
//!   epoch, and exactly-once [`Outcome`] records (security tag 0x05) published in the same
//!   commit as each request's mutation; the engine API's `begin()` and `commit(operation_id)`.
//!
//! The page cache and the dirty page plan (FS2, #557, section 9) bound the engine's memory:
//!
//! - [`PageCache`]: a clean cache of validated node pages under a fixed byte budget
//!   ([`DEFAULT_CACHE_BYTES`]), which every mounted [`Volume`] reads through.
//! - [`DIRTY_PLAN_BYTES`]: the most a transaction's [`StagedStore`] holds; past it a write is
//!   refused with [`SlateError::TransactionTooLarge`] before anything reaches the device.
//!
//! Files hold data in extents (FS2, #543, `extents.rs`): one 4 KiB page per extent record,
//! [`ObjectReader::read_at`], [`ObjectWriter::write_at`] and [`ObjectWriter::truncate`].
//!
//! Orphans (FS2, #545, `orphans.rs`): [`Orphan`] records (security tag 0x08) for files too
//! large to free in one transaction and for temporaries, [`ObjectWriter::create_temporary`],
//! [`ObjectWriter::link`] and batched cleanup ([`reclaim_orphans`]).
//!
//! Fixed-ID aliases (#706, `aliases.rs`): on a volume with [`INCOMPAT_FIXED_ALIASES`] an
//! [`Alias`] (a pair of security records, tag 0x06) binds a fixed ID to one object for the
//! volume's life. [`ObjectWriter::create_alias`] and [`Coordinator::create_aliased_dataset`] write
//! one, [`Coordinator::resolve_alias`] looks one up, and damage closes the volume.
//!
//! Encrypted extents (FS2, #546, `keys.rs`): on a volume with [`INCOMPAT_ENCRYPTED_EXTENTS`]
//! every extent is sealed under its own key by [`crypto`], with a key record (security tag
//! 0x03) written and removed in the same transaction as the extent; [`Volume::attach_keys`]
//! takes the [`ExtentKeys`] (a key provider and an entropy source) and, like
//! [`Volume::finish_epoch_retirement`], asks the provider to destroy every epoch below the
//! current one. Behind `test-hooks` only: key rotation (`rotate_key_epoch_step`), and
//! `rollback.rs`, which holds synthetic grant records (tag 0x09) and the test-only import of an
//! older data state (`ObjectWriter::import_older_state`).
//!
//! Every integer is encoded field by field in little-endian order (big-endian only for
//! ordered key parts); nothing relies on Rust struct layout. Corrupt input returns
//! [`SlateError::Corrupt`] and never panics.
//!
//! The engine stays independent of the native ABI and of all platform-specific
//! infrastructure (section 7 of the specification). It uses only `alloc`, this crate's
//! CRC-32C and exactly two in-tree crates: `clean-slate-block`, the block contract, and
//! `clean-slate-store-crypto`, the RustCrypto AEAD and HKDF calls behind [`crypto`] (extent
//! encryption, #536; a separate crate since #660 so it builds at the default optimisation
//! level). `store/tests/slatefs_tree.rs` checks the sources under `slatefs/` name no other
//! in-tree crate; `cargo xtask check-slatefs-deps` checks the resolved dependency graph keeps
//! the crypto crate a `no_std` leaf with no in-tree dependency.

#![forbid(unsafe_code)]

mod aliases;
#[cfg(feature = "test-hooks")]
pub mod alloc_purpose;
mod banks;
mod cache;
mod codec;
mod coordinator;
pub mod crypto;
mod deferred;
mod extents;
mod free_tree;
mod geometry;
mod keys;
mod node;
mod objects;
mod orphans;
mod planner;
#[cfg(feature = "test-hooks")]
mod rollback;
mod scrub;
mod selector;
mod space;
mod tree;
mod volume;

use clean_slate_block::BlockIoError;

pub use aliases::{
    alias_forward_key, alias_reverse_key, decode_alias_record, Alias, AliasLookup, AliasRecord,
    ALIAS_FORWARD, ALIAS_FORWARD_KEY_BYTES, ALIAS_FORWARD_VALUE_BYTES, ALIAS_REVERSE,
    ALIAS_REVERSE_KEY_BYTES, ALIAS_REVERSE_VALUE_BYTES, SECURITY_ALIAS_TAG,
};
pub use banks::{CopyFinding, SelectorReport};
#[cfg(feature = "test-hooks")]
pub use cache::CacheFault;
pub use cache::{CacheStats, PageCache, DEFAULT_CACHE_BYTES};
pub use codec::{
    Features, MountMode, PageRef, INCOMPAT_ENCRYPTED_EXTENTS, INCOMPAT_FIXED_ALIASES,
    INCOMPAT_ORPHAN_RECORDS, INCOMPAT_OUTCOME_RECORDS, KNOWN_COMPATIBLE, KNOWN_INCOMPATIBLE,
    KNOWN_READ_ONLY_COMPATIBLE, PAGE_REF_BYTES, UNMOUNTABLE_INCOMPATIBLE,
};
#[cfg(feature = "test-hooks")]
pub use coordinator::CoordinatorFaults;
pub use coordinator::{
    abandonment_reserve, check_outcome_records, client_commit_space, client_reserve,
    inspect_outcome_records, outcome_key, session_end_space, Begun, Completion, Coordinator,
    CoordinatorOptions, Disposition, EpochCount, Mutation, OpenError, OperationId, Outcome,
    OutcomeFault, OutcomeProblem, OutcomeReport, RequestTag, ResultObject, SessionEndSpace,
    SessionId, ABANDONMENT_RESERVE_PAGES, BACKLOG_NOTICE_RECORDS, DEFAULT_HELD_PAYLOAD,
    DELETE_ONLY_PAGES, HOUSEKEEPING_FAILURE_BOUND, MAX_GROUP_OPERATIONS, MAX_OPERATION_MUTATIONS,
    MAX_OUTSTANDING_OPERATIONS, MAX_RESULT_BYTES, MAX_SESSIONS, MAX_TEMPORARIES_LIMIT,
    OUTCOME_KEY_BYTES, OUTCOME_VALUE_FIXED_BYTES, REPORT_EPOCHS, RESERVE_FULL_VOLUME_PAGES,
    RESERVE_VOLUME_DIVISOR, RETIRE_BATCH, SECURITY_OUTCOME_TAG, SESSION_ID_BYTES, STATUS_OK,
};
pub use deferred::{
    deferred_nodes_needed, encode_deferred_list, read_deferred_list, DeferredList, EncodedPage,
    DEFERRED_RANGES_PER_NODE,
};
pub use extents::{
    encode_extent, extent_key, Extent, EXTENT_PAGE_COUNT, MAX_EXTENT_ID, MAX_EXTENT_MAP_ENTRIES,
    MAX_IO_BYTES,
};
pub use free_tree::{
    decode_free_record, free_range_at_or_below, free_range_key, free_range_value,
    free_tree_identity, free_tree_overlaps, genesis_free_root, read_free_tree, FreeTreeContents,
    FREE_KEY_BYTES, FREE_RANGE_TAG, FREE_RECORD_VERSION, FREE_VALUE_BYTES, GENESIS_FIRST_FREE_PAGE,
    GENESIS_FREE_ROOT_PAGE,
};
pub use geometry::{
    selector_page, PageIo, PageStore, VolumeGeometry, FIRST_TREE_PAGE, MIN_VOLUME_PAGES, PAGE_SIZE,
    SELECTOR_COPIES, SELECTOR_PAGES, SELECTOR_SLOTS,
};
#[cfg(feature = "test-fixtures")]
pub use keys::{fixture_keys, fixture_secret, FixtureEntropy};
pub use keys::{key_record_key, ExtentKeys, KEY_RECORD_KEY_BYTES, SECURITY_KEY_TAG};
#[cfg(feature = "test-hooks")]
pub use keys::{
    rotate_key_epoch, rotate_key_epoch_step, Rotation, RotationStep, MAX_ROTATION_BATCH,
    ROTATION_SCAN_LIMIT,
};
pub use node::{
    decode_node, encode_node, ChildEntry, FreeRange, Node, NodeBody, NodeExpectation, NodeHeader,
    NodeType, Record, TreeId, DEFERRED_FREE_NEXT_OFFSET, MAX_LEVEL, NODE_CRC_OFFSET,
    NODE_HEADER_BYTES, NODE_MAGIC,
};
#[cfg(feature = "test-hooks")]
pub use objects::ObjectFaults;
pub use objects::{
    check_volume_namespace, commit_objects, read_objects, DatasetClass, DatasetInfo, NameCheck,
    NamespaceFinding, NamespaceReport, NotChecked, ObjectError, ObjectInfo, ObjectKind,
    ObjectReader, ObjectWriter, Rename, Renamed, Scope, CHILD_VALUE_BYTES, CLASS_KEY_BYTES,
    CLASS_VALUE_BYTES, LAST_DEFINED_SECURITY_TAG, MAX_DEPTH_WALK_ENTRIES, MAX_FOLDER_DEPTH,
    MAX_LIST_ENTRIES, MAX_NAME_BYTES, MAX_OBJECT_EPOCH, OBJECT_ID_BASE, OBJECT_KEY_BYTES,
    OBJECT_VALUE_FIXED_BYTES, SECURITY_CLASS_TAG, SECURITY_TOMBSTONE_TAG, TOMBSTONE_DELETED,
    TOMBSTONE_KEY_BYTES, TOMBSTONE_PURGE_FENCE, TOMBSTONE_VALUE_BYTES,
};
pub use orphans::{
    check_orphan_records, decode_orphan_record, reclaim_orphans, temporary_key, unlinked_key,
    Orphan, OrphanBatch, OrphanKind, MAX_TEMPORARIES, ORPHAN_BATCH, ORPHAN_TEMPORARY,
    ORPHAN_UNLINKED, ORPHAN_VALUE_BYTES, SECURITY_ORPHAN_TAG, TEMPORARY_KEY_BYTES, TEMPORARY_NAME,
    UNLINKED_KEY_BYTES,
};
#[cfg(feature = "test-hooks")]
pub use planner::PlannerFault;
pub use planner::{
    AllocatorState, CommitPlan, PlanSummary, SpaceCounters, SpaceTransaction, StagedStore,
    TransactionCounters, CANDIDATE_PAGES, DIRTY_PLAN_BYTES, DIRTY_PLAN_PAGES,
    EMERGENCY_HEADROOM_PAGES, HEADROOM_GROWTH_SLACK_NODES, INITIAL_POOL_PAGES, MAX_METADATA_PAGES,
    MAX_PAYLOAD_PAGES, MIN_NEXT_COMMIT_PAGES,
};
#[cfg(feature = "test-hooks")]
pub use rollback::{
    grant_key, SyntheticGrant, GRANT_KEY_BYTES, GRANT_VALUE_BYTES, SECURITY_GRANT_TAG,
};
pub use scrub::{
    scrub, ScrubReport, VolumeRoots, DATA_CHILD_TAG, DATA_EXTENT_TAG, DATA_OBJECT_TAG,
    DIRECTORY_DATASET_TAG, DIRECTORY_KEY_BYTES, DIRECTORY_VALUE_BYTES, EXTENT_KEY_BYTES,
    EXTENT_VALUE_BYTES, RECORD_VERSION,
};
pub use selector::{
    Selector, FORMAT_VERSION, SELECTOR_CRC_OFFSET, SELECTOR_HEADER_BYTES, SELECTOR_MAGIC,
};
pub use space::PageRanges;
pub use tree::{
    BTree, Cursor, PageAllocator, TreeIdentity, TreeStats, MAX_KEY_BYTES, MAX_TREE_HEIGHT,
    MAX_VALUE_BYTES, MIN_KEY_BYTES,
};
#[cfg(feature = "test-hooks")]
pub use volume::VolumeFaults;
pub use volume::{
    format, Committed, FailureMark, FormatRequest, MountError, MountOptions, Overwrite, ReadPages,
    RecoveryInspection, RecoveryReport, Transaction, TransactionParts, Volume, VolumeRecord,
    GENESIS_DIRECTORY_ROOT_PAGE, GENESIS_RESERVED_PAGES, GENESIS_SECURITY_ROOT_PAGE,
    MAX_SELECTOR_WRITES, VOLUME_RECORD_BYTES, VOLUME_RECORD_KEY, VOLUME_RECORD_TAG,
};

/// CRC-32C (Castagnoli) of `bytes`, the checksum every SlateFS structure uses.
pub fn crc32c(bytes: &[u8]) -> u32 {
    let mut crc = crate::crc32c::Crc32c::new();
    crc.update(bytes);
    crc.finish()
}

/// CRC-32C of `bytes` with the four bytes at `field` treated as zero.
fn crc32c_with_zeroed_field(bytes: &[u8], field: usize) -> Result<u32, SlateError> {
    let end = field
        .checked_add(4)
        .filter(|end| *end <= bytes.len())
        .ok_or(SlateError::Corrupt(Corruption::Truncated))?;
    let mut crc = crate::crc32c::Crc32c::new();
    crc.update(bytes.get(..field).unwrap_or_default());
    crc.update(&[0; 4]);
    crc.update(bytes.get(end..).unwrap_or_default());
    Ok(crc.finish())
}

/// Everything a SlateFS codec, geometry or tree operation can fail with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlateError {
    /// The block device failed the request.
    Io(BlockIoError),
    /// The device or the request does not fit the volume geometry.
    Geometry(GeometryError),
    /// On-disk bytes failed validation.
    Corrupt(Corruption),
    /// An intact selector (magic, CRC, version, header length and slot all good) names
    /// incompatible features this reader does not know. Nothing else in it was checked or
    /// interpreted. It is still a selector of `generation`: if that is the newest
    /// generation on the volume, mount must refuse rather than fall back to the older
    /// slot.
    UnknownIncompatibleFeatures { generation: u64, unknown: u64 },
    /// The volume uses incompatible features this engine cannot mount (yet): see
    /// [`UNMOUNTABLE_INCOMPATIBLE`].
    UnsupportedFeatures(u64),
    /// A key is shorter than [`MIN_KEY_BYTES`] or longer than [`MAX_KEY_BYTES`].
    InvalidKey { len: usize },
    /// A value is longer than [`MAX_VALUE_BYTES`].
    InvalidValue { len: usize },
    /// The operation would make the tree taller than [`MAX_TREE_HEIGHT`].
    HeightLimit,
    /// A page buffer is not exactly the size the call needs.
    InvalidBuffer { len: usize },
    /// A value handed to an encoder breaks the format's rules (the encoder refuses to
    /// write bytes the decoder would reject).
    InvalidEncoding(Corruption),
    /// The allocator returned a page the tree may not write (a selector page).
    InvalidAllocation { page: u64 },
    /// The allocator has no page to give.
    NoSpace,
    /// The transaction would pass a per-transaction budget: [`MAX_PAYLOAD_PAGES`] payload
    /// pages allocated or freed, or [`MAX_METADATA_PAGES`] new metadata pages including the
    /// allocator's pool. Reported before anything is written.
    TransactionTooLarge,
    /// A page handed to the allocator to retire or free is not one it may release: outside
    /// the volume, a selector, free, already released, or with the wrong birth generation.
    InvalidRetirement { page: u64 },
    /// One of the planner's own consistency checks failed: a bug in this engine, not
    /// damage on disk. Poison the writer; the durable state is untouched.
    InternalInvariant,
    /// Records could not be packed into two nodes. Unreachable within the key and value
    /// bounds; reported rather than assumed.
    NodeOverflow,
    /// The volume is mounted read-only (an unknown read-only-compatible feature, or an
    /// inspection mount): every mutating call is refused and nothing is written.
    Unsupported,
    /// An I/O error after the writes of a commit started, or a failed planner self-check,
    /// poisoned this writer. Its outcome is not guessed: reopen the volume from its durable
    /// selectors ([`Volume::reopen`]) to learn which generation is current.
    Poisoned,
    /// Format refused: the target is not blank (see [`format`]) and overwriting it was not
    /// authorised.
    NotBlank,
    /// Mount refused, failing closed: a selector slot holds no valid copy, so a newer
    /// acknowledged generation may have been destroyed and the latest state cannot be
    /// established. Only [`RecoveryInspection`] opens such a volume, read-only.
    LatestStateNotEstablished,
    /// A publication could not make both selector copies hold the new generation within
    /// its bound of writes: the device is not keeping what it acknowledges. The writer
    /// stays poisoned and the commit was not acknowledged.
    PublicationIncomplete,
    /// An operation of the transaction failed after it started writing (#542), so the
    /// transaction is half applied: the commit refuses it and nothing is written.
    TransactionFailed,
    /// A volume record would lower a monotonic field (a high-water, the boot epoch, the key
    /// epoch, the change-feed cursor) or change one fixed at format (the Unicode version)
    /// (#542; see `VolumeRecord::rewinds`), or a transaction would change or remove a fixed-ID
    /// alias record or add half a pair (#706): refused before anything is written.
    HighWaterRewound,
    /// Extent encryption failed (#546): an authentication failure, a key provider that does
    /// not hand out (or destroyed) an epoch, or an entropy source that failed. Carries no key
    /// bytes.
    Crypto(crypto::CryptoError),
    /// A transaction would change the volume record's key epoch (#546). Only a key rotation
    /// moves it, by exactly one, through the engine's own path; the public setter and a raw
    /// write of the record are refused, nothing written.
    KeyEpochChange,
}

/// Why the volume geometry or a request against it was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GeometryError {
    /// Logical sectors must be 512 or 4096 bytes.
    UnsupportedSectorSize(u32),
    /// A volume has at least [`MIN_VOLUME_PAGES`] pages.
    TooFewPages(u64),
    /// The volume needs more sectors than the device has.
    VolumeExceedsDevice,
    /// An address computation overflowed.
    AddressOverflow,
    /// A page number at or past the volume's page count.
    PageOutsideVolume(u64),
    /// A node read or write named a selector page (0 to 3).
    SelectorPage(u64),
    /// A selector slot other than 0 or 1.
    InvalidSlot(u8),
    /// A selector copy other than 0 or 1.
    InvalidCopy(u8),
    /// Format refused: the device's logical sector size is not the one the caller
    /// authorised.
    TargetMismatch,
}

/// The specific on-disk check that failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Corruption {
    /// A field lies past the end of the bytes.
    Truncated,
    /// The magic bytes are wrong (an all-zero, never-written slot also fails here).
    BadMagic,
    UnsupportedVersion(u16),
    BadHeaderLength(u16),
    /// The selector's logical sector size disagrees with the device.
    SectorSizeMismatch,
    /// The selector's page count disagrees with the volume geometry.
    PageCountMismatch,
    /// The selector's own CRC-32C does not match its bytes.
    SelectorChecksum,
    /// The slot field is not 0 or 1, disagrees with the generation's parity, or names the
    /// other slot than the one it was read from.
    SlotMismatch,
    /// The copy field is not 0 or 1, or names the other copy than the one it was read
    /// from (a selector written to the wrong copy's page).
    CopyMismatch,
    /// The parent generation is not the previous generation (0 in genesis).
    ParentGeneration,
    /// A reserved or slack byte is not zero.
    NonzeroReserved,
    /// A null PageRef where only a real page is allowed.
    NullPageRef,
    /// A PageRef names a selector page.
    PageRefToSelector,
    /// A PageRef names a page outside the volume.
    PageRefOutsideVolume,
    /// A node's in-page CRC-32C does not match its bytes.
    PageChecksum,
    /// A node is intact but its CRC is not the one its parent expects (stale, lost or
    /// misdirected write).
    ChildChecksum,
    /// A node's birth generation is not the one its parent expects.
    ChildGeneration,
    /// A node records a different physical page number than the one it was read from.
    WrongPageNumber,
    UnknownNodeType(u8),
    WrongNodeType,
    UnknownTree(u32),
    WrongTree,
    WrongOwner,
    WrongLevel,
    /// The level is above [`MAX_LEVEL`].
    LevelTooHigh,
    /// The end of the slot array disagrees with the item count.
    BadSlotArrayEnd,
    /// The start of the packed records is outside the page body.
    BadRecordStart,
    /// A slot offset is not where deterministic packing puts that record.
    BadSlotOffset,
    /// A record's lengths run past the record area, or the records do not end exactly at
    /// the end of the record area.
    BadRecordLength,
    BadKeyLength,
    BadValueLength,
    /// Keys are not strictly increasing.
    KeysNotIncreasing,
    /// A node has no records where it must have some.
    EmptyNode,
    /// An internal root with a single child (a singleton root is always collapsed).
    SingletonRoot,
    /// A node's keys lie outside the key range its parent gives it.
    ContextViolation,
    /// A deferred-free range is empty, starts in the selector pages or overflows.
    BadFreeRange,
    /// Two deferred-free ranges in one node overlap or are out of order.
    OverlappingFreeRanges,
    /// The same page is reachable twice in one tree, or claimed twice by the allocator's
    /// structures (free and retired, or a free-tree or list node that is free or retired).
    DuplicatePage,
    /// A free-tree record is not tag 0x01 with a 9-byte key and a version-1 9-byte value.
    BadFreeRecord,
    /// Two free-tree ranges touch; the free tree always merges adjacent ranges.
    UnmergedFreeRanges,
    /// A deferred-free list node links back to a node already visited.
    DeferredFreeCycle,
    /// A deferred-free list node was not born in the generation whose list it is in.
    StaleDeferredList,
    /// A directory or data-tree record the scrub follows does not match its schema.
    BadRecord,
    /// The free tree's and the list's page counts do not fit the volume.
    SpaceAccounting,
    /// Neither selector slot holds a valid selector: a blank device, a torn first format or
    /// a damaged volume. Mount never formats.
    NoValidSelector,
    /// Two valid selectors of the same generation in different slots. Mount no longer
    /// produces it: a generation decodes only in its own slot, and a copy in the wrong slot
    /// is `SlotMismatch`.
    EqualGenerations,
    /// The valid selector copies disagree on the volume (UUID, sector size or page count).
    VolumeMismatch,
    /// The two copies of the newest generation's selector are both valid but differ.
    MirrorMismatch,
    /// The security tree has no volume record (tag 0x01).
    MissingVolumeRecord,
}

impl From<BlockIoError> for SlateError {
    fn from(error: BlockIoError) -> Self {
        Self::Io(error)
    }
}

impl From<GeometryError> for SlateError {
    fn from(error: GeometryError) -> Self {
        Self::Geometry(error)
    }
}

impl From<Corruption> for SlateError {
    fn from(error: Corruption) -> Self {
        Self::Corrupt(error)
    }
}
