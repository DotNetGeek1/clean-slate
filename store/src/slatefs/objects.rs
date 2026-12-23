//! Datasets, objects, folders and names (FS2, #542): `docs/SLATEFS-CORE.md` section 4 (all but
//! extents and orphans) and the object half of the section 7 engine API.
//!
//! **Records.** The dataset directory (tree 5, tag 0x01) maps a dataset to its own data tree,
//! its root folder and the parent-data-generation hook (0). A data tree (tree 1) holds object
//! records (tag 0x02: epoch, parent ID, revision generation, logical length, kind, name) and
//! child entries (tag 0x03, keyed by parent ID and name: child ID and epoch). The security
//! tree holds the dataset class (tag 0x02: class, attested owner, reserved policy flags) and
//! object tombstones (tag 0x04, keyed by dataset, ID and epoch: generation, last parent,
//! flags). Every leaf value starts with schema version 1; a reader refuses any other version,
//! an unknown kind, class, tombstone flag or nonzero reserved policy flag, and (in
//! [`check_volume_namespace`]) any record tag it does not know, as incompatible
//! ([`ObjectError::Unsupported`]), never guessing at it.
//!
//! **Identity.** Object ID = [`OBJECT_ID_BASE`] + epoch, with the epoch taken strictly above
//! the volume record's object-epoch high-water in the security tree, never from data history.
//! An epoch whose ID already has an object record or a tombstone in any dataset (an imported
//! object) is skipped; `u64::MAX` and the base itself are never produced; exhaustion is
//! [`ObjectError::NoSpace`]. The high-water is written in the same transaction as the object,
//! and [`commit_objects`] hands an operation's result (and so any new ID) back only after
//! that transaction is durable: no ID escapes an unpublished transaction.
//!
//! **Namespace.** Folders have no payload; every object but a dataset's root folder has
//! exactly one parent folder and one child entry under it; the root's parent is 0 and its
//! name is empty. Create writes the object and its entry together. Rename and move update
//! both entries and the object's parent and name, refuse a cycle and a depth past
//! [`MAX_FOLDER_DEPTH`], check the source and destination folders against their own scopes,
//! and refuse a move to another dataset. Replacing a file removes the old object and fences
//! its incarnation with a tombstone (so does remove); replacing a folder, or replacing with
//! a folder, is refused. A folder is removed only when empty ([`ObjectError::NotEmpty`]).
//!
//! **Revisions.** An object's revision is the generation of the last commit that changed its
//! record: a file's name, parent or length, a folder's name, parent or set of children. An
//! optimistic check compares the caller's expected revision of one folder with that folder's
//! revision ([`ObjectError::Conflict`], or [`ObjectError::StaleCursor`] for a list); nothing
//! binds to the volume generation, so commits elsewhere never fail a check.
//!
//! **Authorisation.** A [`Scope`] names a dataset and the folder a capability is anchored at;
//! an object is within it when the walk up its current parents reaches the anchor. The walk
//! is indexed lookups, at most [`MAX_FOLDER_DEPTH`] steps, never a scan.
//!
//! **Names.** The engine refuses a name that is empty, longer than [`MAX_NAME_BYTES`], not
//! UTF-8, `.` or `..`, or that holds NUL or `/`, and asks the caller's [`NameCheck`] whether it
//! is in NFC: the engine links no Unicode tables. The check must be pinned to the Unicode
//! version in the volume record, or every operation is refused.
//!
//! Reads go through an [`ObjectReader`] of one generation; mutations through an
//! [`ObjectWriter`] inside one [`Transaction`]. Neither is generic over the page store or the
//! allocator (#668).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec;
use alloc::vec::Vec;
use core::ops::Bound;

use clean_slate_block::BlockDevice;

use super::aliases::{decode_alias_record, Alias, AliasRecord, SECURITY_ALIAS_TAG};
use super::codec::{
    read_array, read_u16, read_u64, read_u8, PageRef, INCOMPAT_ENCRYPTED_EXTENTS,
    INCOMPAT_FIXED_ALIASES, INCOMPAT_ORPHAN_RECORDS, PAGE_REF_BYTES,
};
use super::coordinator::SessionId;
use super::extents::{check_extents, decode_extent, pages_for, Extent};
use super::geometry::PageStore;
use super::keys::{
    decode_key_record, decode_key_record_key, ExtentKeys, Sealing, SECURITY_KEY_TAG,
};
use super::node::TreeId;
use super::orphans::{
    below_cursor, decode_orphan_record, Orphan, OrphanKind, MAX_TEMPORARIES, SECURITY_ORPHAN_TAG,
};
use super::planner::SpaceTransaction;
use super::scrub::{
    decode_directory_record, DATA_CHILD_TAG, DATA_EXTENT_TAG, DATA_OBJECT_TAG,
    DIRECTORY_DATASET_TAG, DIRECTORY_KEY_BYTES, DIRECTORY_VALUE_BYTES, RECORD_VERSION,
};
use super::space::PageSet;
use super::tree::{BTree, TreeIdentity};
use super::volume::{
    write_volume_record, Committed, FailureMark, RecoveryInspection, Transaction, TransactionParts,
    Volume, VolumeRecord, VOLUME_RECORD_KEY, VOLUME_RECORD_TAG,
};
use super::{Corruption, SlateError};

/// New object IDs are this base plus the object's epoch. It equals the store's
/// `TREE_ID_BASE` (asserted in the store's crate root), which the wire calls the folder ID
/// base; the base itself (epoch 0) is never produced.
pub const OBJECT_ID_BASE: u64 = 1 << 63;
/// The highest epoch: epochs stay below 2^63 − 1, so no ID reaches `u64::MAX`, which is
/// reserved.
pub const MAX_OBJECT_EPOCH: u64 = (1 << 63) - 2;
/// The longest name, in bytes of NFC UTF-8.
pub const MAX_NAME_BYTES: usize = 255;
/// The deepest an object may sit: the number of folders from the dataset's root folder to
/// it, the object included (a child of the root is at depth 1).
pub const MAX_FOLDER_DEPTH: usize = 64;
/// The most entries one list call returns.
pub const MAX_LIST_ENTRIES: usize = 64;
/// The most child entries the depth walk of one move that deepens a folder may visit (owner
/// decision, #542): a full list page at each of the [`MAX_FOLDER_DEPTH`] levels a subtree can
/// have, 4,096. Each visited entry costs one child-range probe, so one request can force at
/// most that many probes, the reads of 64 full list calls, and no more however large the
/// subtree; a bigger subtree is refused with [`ObjectError::TooLarge`] and is moved in
/// parts.
pub const MAX_DEPTH_WALK_ENTRIES: usize = MAX_LIST_ENTRIES * MAX_FOLDER_DEPTH;
/// Security-tree tag of a dataset's class record.
pub const SECURITY_CLASS_TAG: u8 = 0x02;
/// Security-tree tag of an object tombstone.
pub const SECURITY_TOMBSTONE_TAG: u8 = 0x04;
/// The highest security-tree tag section 4 defines (0x09, the grant, is reserved for #487).
pub const LAST_DEFINED_SECURITY_TAG: u8 = 0x09;
/// Bytes in an object key: tag and object ID.
pub const OBJECT_KEY_BYTES: usize = 9;
/// Bytes in an object value before the name: version, epoch, parent, revision, length,
/// kind, name length u16.
pub const OBJECT_VALUE_FIXED_BYTES: usize = 1 + 8 * 4 + 1 + 2;
/// Bytes in a child value: version, child ID, epoch.
pub const CHILD_VALUE_BYTES: usize = 1 + 8 + 8;
/// Bytes in a class key: tag and dataset ID.
pub const CLASS_KEY_BYTES: usize = 9;
/// Bytes in a class value: version, class u8, attested owner ID, reserved policy flags.
pub const CLASS_VALUE_BYTES: usize = 1 + 1 + 8 + 8;
/// Bytes in a tombstone key: tag, dataset, object ID, epoch.
pub const TOMBSTONE_KEY_BYTES: usize = 1 + 8 * 3;
/// Bytes in a tombstone value: version, delete/purge generation, last parent ID, flags u8.
pub const TOMBSTONE_VALUE_BYTES: usize = 1 + 8 + 8 + 1;
/// Tombstone flag: an ordinary deletion (remove, or a file replaced by a rename).
pub const TOMBSTONE_DELETED: u8 = 1;
/// Tombstone flag: a purge fence (written by later history work; recognised here).
pub const TOMBSTONE_PURGE_FENCE: u8 = 2;

/// An object operation's failure, aligned with the v2 service status codes (section 7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjectError {
    /// No such dataset, object or name.
    NotFound,
    /// The object exists outside the caller's scope. The service answers it as `NotFound`
    /// at the capability boundary, indistinguishable from absence.
    Denied,
    /// A handle names an incarnation that is gone: its epoch is not the object's, or it is
    /// fenced by a tombstone.
    Stale,
    /// An expected revision did not match, or the destination name is taken.
    Conflict,
    /// An invalid name, or an invalid request (a cycle, a parent that is not a folder, a
    /// list limit out of range): v2 status 4, InvalidName/InvalidRequest.
    InvalidName,
    /// The volume or the ID space is full.
    NoSpace,
    /// A depth or transaction limit was reached.
    TooLarge,
    /// On-disk records disagree with their schema or with each other, or could not be read.
    Corrupt,
    /// The volume holds a record, version or flag this engine does not know (incompatible),
    /// or the volume is read-only.
    Unsupported,
    /// The commit's outcome is unknown: reopen the volume and reconcile.
    UnknownOutcome,
    /// The folder still has children.
    NotEmpty,
    /// A list bound to a folder revision found the folder's children changed.
    StaleCursor,
}

impl ObjectError {
    /// The v2 status code (`docs/SLATEFS-CORE.md` section 7); [`ObjectError::Denied`] is 1,
    /// `NotFound`, as the capability boundary answers it.
    pub const fn status(self) -> u16 {
        match self {
            Self::NotFound | Self::Denied => 1,
            Self::Stale => 2,
            Self::Conflict => 3,
            Self::InvalidName => 4,
            Self::NoSpace => 5,
            Self::TooLarge => 6,
            Self::Corrupt => 7,
            Self::Unsupported => 8,
            Self::UnknownOutcome => 9,
            Self::NotEmpty => 10,
            Self::StaleCursor => 11,
        }
    }
}

impl From<SlateError> for ObjectError {
    fn from(error: SlateError) -> Self {
        match error {
            SlateError::NoSpace => Self::NoSpace,
            SlateError::TransactionTooLarge | SlateError::HeightLimit => Self::TooLarge,
            SlateError::Unsupported
            | SlateError::UnsupportedFeatures(_)
            | SlateError::UnknownIncompatibleFeatures { .. } => Self::Unsupported,
            SlateError::Poisoned | SlateError::PublicationIncomplete => Self::UnknownOutcome,
            SlateError::InvalidKey { .. } | SlateError::InvalidValue { .. } => Self::InvalidName,
            _ => Self::Corrupt,
        }
    }
}

impl From<Corruption> for ObjectError {
    fn from(_: Corruption) -> Self {
        Self::Corrupt
    }
}

/// The NFC half of the name rule, supplied by the caller (the storage service links the
/// names crate, #535; the engine links no Unicode tables).
pub trait NameCheck {
    /// The Unicode version the check is pinned to (`major << 16 | minor << 8 | update`). It
    /// must equal the volume record's, or readers and writers refuse to open.
    fn unicode_version(&self) -> u32;

    /// Whether `name` (valid UTF-8, 1 to 255 bytes, not `.` or `..`, no NUL or `/`) is in
    /// Normalization Form C.
    fn is_nfc(&self, name: &str) -> bool;
}

/// What an object is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ObjectKind {
    File,
    Folder,
}

impl ObjectKind {
    /// The kind byte of an object record.
    pub const fn code(self) -> u8 {
        match self {
            Self::File => 1,
            Self::Folder => 2,
        }
    }

    pub(super) fn decode(code: u8) -> Result<Self, ObjectError> {
        match code {
            1 => Ok(Self::File),
            2 => Ok(Self::Folder),
            _ => Err(ObjectError::Unsupported),
        }
    }
}

/// A dataset's class (security tag 0x02).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DatasetClass {
    User,
    App,
    System,
    Scratch,
    Audit,
}

impl DatasetClass {
    /// The class byte of a class record.
    pub const fn code(self) -> u8 {
        match self {
            Self::User => 1,
            Self::App => 2,
            Self::System => 3,
            Self::Scratch => 4,
            Self::Audit => 5,
        }
    }

    fn decode(code: u8) -> Result<Self, ObjectError> {
        match code {
            1 => Ok(Self::User),
            2 => Ok(Self::App),
            3 => Ok(Self::System),
            4 => Ok(Self::Scratch),
            5 => Ok(Self::Audit),
            _ => Err(ObjectError::Unsupported),
        }
    }
}

/// One object as its record holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectInfo {
    pub dataset: u64,
    pub id: u64,
    pub epoch: u64,
    /// The parent folder's ID; 0 for a dataset's root folder.
    pub parent: u64,
    /// The generation of the last commit that changed this object's record.
    pub revision: u64,
    pub length: u64,
    pub kind: ObjectKind,
    /// NFC UTF-8; empty only for a dataset's root folder.
    pub name: Vec<u8>,
}

/// A dataset as the directory and its class record describe it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DatasetInfo {
    pub dataset: u64,
    /// The data tree's root page.
    pub data_root: PageRef,
    /// The dataset's root folder.
    pub root_object: u64,
    pub class: DatasetClass,
    pub owner: u64,
}

/// The part of a dataset a caller may reach: everything below `anchor` (the incarnation, ID
/// and epoch, of the folder its capability names), or the whole dataset when `anchor` is
/// `None`. The anchor must be live and unfenced, and so must every folder above it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scope {
    pub dataset: u64,
    /// The anchor folder's (ID, epoch).
    pub anchor: Option<(u64, u64)>,
}

impl Scope {
    /// The whole of `dataset`.
    pub const fn dataset(dataset: u64) -> Self {
        Self {
            dataset,
            anchor: None,
        }
    }

    /// The incarnation `(folder, epoch)` and everything below it, in `dataset`.
    pub const fn folder(dataset: u64, folder: u64, epoch: u64) -> Self {
        Self {
            dataset,
            anchor: Some((folder, epoch)),
        }
    }
}

/// A rename or move: the entry `from_name` in `from_parent` becomes `to_name` in
/// `to_parent`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rename<'n> {
    /// The scope the source folder must lie in (the caller's source capability).
    pub from: Scope,
    pub from_parent: u64,
    pub from_name: &'n [u8],
    /// The scope the destination folder must lie in. A different dataset is refused.
    pub to: Scope,
    pub to_parent: u64,
    pub to_name: &'n [u8],
    /// Replace a file already at the destination (fencing it); otherwise a taken destination
    /// is a [`ObjectError::Conflict`].
    pub replace: bool,
    /// The source folder's expected revision.
    pub expected_revision: Option<u64>,
}

/// What a rename did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Renamed {
    /// The moved object, as it is now.
    pub object: ObjectInfo,
    /// The ID and epoch of the file it replaced, now fenced.
    pub replaced: Option<(u64, u64)>,
}

/// Deliberate faults for the negative controls (tests only, behind `test-hooks`). Each
/// breaks one rule so a test can show it notices.
#[cfg(feature = "test-hooks")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ObjectFaults {
    /// Remove and replace write no tombstone.
    pub skip_tombstone: bool,
    /// New IDs follow the highest object ID in the dataset's data tree instead of the
    /// volume record's high-water.
    pub ids_from_data_history: bool,
    /// A folder may move into its own subtree.
    pub skip_cycle_check: bool,
    /// Create and move ignore [`MAX_FOLDER_DEPTH`].
    pub skip_depth_check: bool,
    /// Names skip the caller's NFC check.
    pub skip_name_check: bool,
    /// Scopes are not checked.
    pub skip_scope_check: bool,
    /// Expected revisions are compared with the volume generation read, not the folder's.
    pub bind_volume_generation: bool,
    /// Remove fails with `NoSpace` right after writing its tombstone (a mid-operation engine
    /// error, for the half-applied-transaction tests).
    pub fail_after_fence: bool,
    /// New extent IDs follow the highest extent ID among the file's own extent records
    /// instead of the volume record's extent-ID high-water (#543).
    pub extent_ids_from_data_history: bool,
    /// A file too large for one transaction is unlinked (entry removed, tombstone written)
    /// without its orphan record (#545), so nothing ever reclaims it.
    pub skip_orphan_record: bool,
    /// Orphan cleanup records its cursor one page past the first extent it left (#545), so
    /// the next batch resumes past an extent it never reclaimed.
    pub orphan_cursor_skips_ahead: bool,
    /// Orphan cleanup writes a cursor of 0 after a batch: a rewind the orphan record's
    /// monotonic check must refuse (#545).
    pub orphan_cursor_rewound: bool,
    /// The final cleanup batch of an orphan also removes its incarnation's tombstone (#545).
    pub cleanup_drops_tombstone: bool,
    /// A cleanup batch frees an abandoned temporary's pages in the same commit that fences it
    /// (#545), instead of in a later one.
    pub free_with_abandonment: bool,
    /// A cleanup batch abandons earlier boots' temporaries before it frees anything already
    /// fenced, the order before #747.
    pub abandon_before_freeing: bool,
    /// An alias's target may be removed, replaced and fenced (#706).
    pub alias_unpinned: bool,
}

#[cfg(feature = "test-hooks")]
impl ObjectFaults {
    pub(super) const fn orphan_record_skipped(self) -> bool {
        self.skip_orphan_record
    }
    pub(super) const fn cursor_skips_ahead(self) -> bool {
        self.orphan_cursor_skips_ahead
    }
    pub(super) const fn cursor_rewound(self) -> bool {
        self.orphan_cursor_rewound
    }
    pub(super) const fn drops_tombstone(self) -> bool {
        self.cleanup_drops_tombstone
    }
    pub(super) const fn frees_with_abandonment(self) -> bool {
        self.free_with_abandonment
    }
    pub(super) const fn abandons_first(self) -> bool {
        self.abandon_before_freeing
    }
    pub(super) const fn targets_unpinned(self) -> bool {
        self.alias_unpinned
    }
    const fn tombstone_skipped(self) -> bool {
        self.skip_tombstone
    }
    const fn ids_from_history(self) -> bool {
        self.ids_from_data_history
    }
    const fn cycle_unchecked(self) -> bool {
        self.skip_cycle_check
    }
    const fn depth_unchecked(self) -> bool {
        self.skip_depth_check
    }
    const fn names_unchecked(self) -> bool {
        self.skip_name_check
    }
    const fn scope_unchecked(self) -> bool {
        self.skip_scope_check
    }
    const fn volume_bound(self) -> bool {
        self.bind_volume_generation
    }
    const fn fails_after_fence(self) -> bool {
        self.fail_after_fence
    }
    pub(super) const fn extent_ids_from_history(self) -> bool {
        self.extent_ids_from_data_history
    }
}

/// Without `test-hooks` no fault can be armed and every fault test is a constant `false`.
#[cfg(not(feature = "test-hooks"))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct ObjectFaults;

#[cfg(not(feature = "test-hooks"))]
impl ObjectFaults {
    pub(super) const fn orphan_record_skipped(self) -> bool {
        false
    }
    pub(super) const fn cursor_skips_ahead(self) -> bool {
        false
    }
    pub(super) const fn cursor_rewound(self) -> bool {
        false
    }
    pub(super) const fn drops_tombstone(self) -> bool {
        false
    }
    pub(super) const fn frees_with_abandonment(self) -> bool {
        false
    }
    pub(super) const fn abandons_first(self) -> bool {
        false
    }
    pub(super) const fn targets_unpinned(self) -> bool {
        false
    }

    const fn tombstone_skipped(self) -> bool {
        false
    }
    const fn ids_from_history(self) -> bool {
        false
    }
    const fn cycle_unchecked(self) -> bool {
        false
    }
    const fn depth_unchecked(self) -> bool {
        false
    }
    const fn names_unchecked(self) -> bool {
        false
    }
    const fn scope_unchecked(self) -> bool {
        false
    }
    const fn volume_bound(self) -> bool {
        false
    }
    const fn fails_after_fence(self) -> bool {
        false
    }
    pub(super) const fn extent_ids_from_history(self) -> bool {
        false
    }
}

#[cfg_attr(
    not(feature = "test-hooks"),
    allow(clippy::default_constructed_unit_structs)
)]
fn no_faults() -> ObjectFaults {
    ObjectFaults::default()
}

// ---------------------------------------------------------------------------------------
// Record codecs.
// ---------------------------------------------------------------------------------------

fn tagged_u64(tag: u8, value: u64) -> [u8; 9] {
    let mut key = [0u8; 9];
    key[0] = tag;
    key[1..].copy_from_slice(&value.to_be_bytes());
    key
}

pub(super) fn object_key(id: u64) -> [u8; OBJECT_KEY_BYTES] {
    tagged_u64(DATA_OBJECT_TAG, id)
}

/// The key prefix every child entry of `parent` shares.
fn child_prefix(parent: u64) -> [u8; 9] {
    tagged_u64(DATA_CHILD_TAG, parent)
}

pub(super) fn child_key(parent: u64, name: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(9 + name.len());
    key.extend_from_slice(&child_prefix(parent));
    key.extend_from_slice(name);
    key
}

fn directory_key(dataset: u64) -> [u8; DIRECTORY_KEY_BYTES] {
    tagged_u64(DIRECTORY_DATASET_TAG, dataset)
}

fn class_key(dataset: u64) -> [u8; CLASS_KEY_BYTES] {
    tagged_u64(SECURITY_CLASS_TAG, dataset)
}

fn tombstone_prefix(dataset: u64, id: u64) -> [u8; 17] {
    let mut key = [0u8; 17];
    key[0] = SECURITY_TOMBSTONE_TAG;
    key[1..9].copy_from_slice(&dataset.to_be_bytes());
    key[9..17].copy_from_slice(&id.to_be_bytes());
    key
}

pub(super) fn tombstone_key(dataset: u64, id: u64, epoch: u64) -> [u8; TOMBSTONE_KEY_BYTES] {
    let mut key = [0u8; TOMBSTONE_KEY_BYTES];
    key[..17].copy_from_slice(&tombstone_prefix(dataset, id));
    key[17..].copy_from_slice(&epoch.to_be_bytes());
    key
}

/// The exclusive end of every key that starts with `prefix` (a numeric prefix whose last
/// eight bytes are a big-endian ID below `u64::MAX`).
fn prefix_end(prefix: &[u8]) -> Result<Vec<u8>, ObjectError> {
    let split = prefix.len().checked_sub(8).ok_or(ObjectError::Corrupt)?;
    let id = u64::from_be_bytes(read_array(prefix, split).map_err(|_| ObjectError::Corrupt)?);
    let next = id.checked_add(1).ok_or(ObjectError::Corrupt)?;
    let mut end = prefix.to_vec();
    end[split..].copy_from_slice(&next.to_be_bytes());
    Ok(end)
}

fn encode_object(info: &ObjectInfo) -> Result<Vec<u8>, ObjectError> {
    let name_len = u16::try_from(info.name.len()).map_err(|_| ObjectError::InvalidName)?;
    let mut value = Vec::with_capacity(OBJECT_VALUE_FIXED_BYTES + info.name.len());
    value.push(RECORD_VERSION);
    value.extend_from_slice(&info.epoch.to_le_bytes());
    value.extend_from_slice(&info.parent.to_le_bytes());
    value.extend_from_slice(&info.revision.to_le_bytes());
    value.extend_from_slice(&info.length.to_le_bytes());
    value.push(info.kind.code());
    value.extend_from_slice(&name_len.to_le_bytes());
    value.extend_from_slice(&info.name);
    Ok(value)
}

/// Decodes the object record `id` of `dataset`, read in a state no newer than generation
/// `newest`. A version other than 1 or an unknown kind is incompatible; anything else out of
/// shape (a stored name breaking the engine's own name rules, a revision after `newest`) is
/// corrupt.
pub(super) fn decode_object(
    dataset: u64,
    id: u64,
    value: &[u8],
    newest: u64,
) -> Result<ObjectInfo, ObjectError> {
    if value.first() != Some(&RECORD_VERSION) {
        return Err(if value.is_empty() {
            ObjectError::Corrupt
        } else {
            ObjectError::Unsupported
        });
    }
    if value.len() < OBJECT_VALUE_FIXED_BYTES {
        return Err(ObjectError::Corrupt);
    }
    let epoch = read_u64(value, 1)?;
    let parent = read_u64(value, 9)?;
    let revision = read_u64(value, 17)?;
    let length = read_u64(value, 25)?;
    let kind = ObjectKind::decode(read_u8(value, 33)?)?;
    let name_len = usize::from(read_u16(value, 34)?);
    let name = value
        .get(OBJECT_VALUE_FIXED_BYTES..)
        .filter(|name| name.len() == name_len && name_len <= MAX_NAME_BYTES)
        .ok_or(ObjectError::Corrupt)?;
    // Only a root folder has parent 0, and only it has no name.
    if (parent == 0) != name.is_empty()
        || (parent == 0 && kind != ObjectKind::Folder)
        || (kind == ObjectKind::Folder && length != 0)
        || parent == id
        || revision > newest
        || (!name.is_empty() && !structurally_valid(name))
    {
        return Err(ObjectError::Corrupt);
    }
    Ok(ObjectInfo {
        dataset,
        id,
        epoch,
        parent,
        revision,
        length,
        kind,
        name: name.to_vec(),
    })
}

pub(super) fn encode_child(id: u64, epoch: u64) -> [u8; CHILD_VALUE_BYTES] {
    let mut value = [0u8; CHILD_VALUE_BYTES];
    value[0] = RECORD_VERSION;
    value[1..9].copy_from_slice(&id.to_le_bytes());
    value[9..17].copy_from_slice(&epoch.to_le_bytes());
    value
}

/// A child entry's (ID, epoch).
pub(super) fn decode_child(value: &[u8]) -> Result<(u64, u64), ObjectError> {
    match value.first() {
        Some(&RECORD_VERSION) if value.len() == CHILD_VALUE_BYTES => {
            Ok((read_u64(value, 1)?, read_u64(value, 9)?))
        }
        Some(&RECORD_VERSION) | None => Err(ObjectError::Corrupt),
        Some(_) => Err(ObjectError::Unsupported),
    }
}

fn directory_value(data_root: PageRef, root_object: u64, hook: u64) -> Vec<u8> {
    let mut value = Vec::with_capacity(DIRECTORY_VALUE_BYTES);
    value.push(RECORD_VERSION);
    value.extend_from_slice(&data_root.encode());
    value.extend_from_slice(&root_object.to_le_bytes());
    value.extend_from_slice(&hook.to_le_bytes());
    value
}

fn encode_class(class: DatasetClass, owner: u64) -> [u8; CLASS_VALUE_BYTES] {
    let mut value = [0u8; CLASS_VALUE_BYTES];
    value[0] = RECORD_VERSION;
    value[1] = class.code();
    value[2..10].copy_from_slice(&owner.to_le_bytes());
    // Reserved policy flags (bytes 10 to 17) stay zero.
    value
}

/// A class record's (class, owner). Nonzero reserved policy flags are flags this engine does
/// not know: incompatible.
fn decode_class(value: &[u8]) -> Result<(DatasetClass, u64), ObjectError> {
    match value.first() {
        Some(&RECORD_VERSION) if value.len() == CLASS_VALUE_BYTES => {}
        Some(&RECORD_VERSION) | None => return Err(ObjectError::Corrupt),
        Some(_) => return Err(ObjectError::Unsupported),
    }
    let class = DatasetClass::decode(read_u8(value, 1)?)?;
    let owner = read_u64(value, 2)?;
    if read_u64(value, 10)? != 0 {
        return Err(ObjectError::Unsupported);
    }
    Ok((class, owner))
}

pub(super) fn encode_tombstone(
    generation: u64,
    parent: u64,
    flags: u8,
) -> [u8; TOMBSTONE_VALUE_BYTES] {
    let mut value = [0u8; TOMBSTONE_VALUE_BYTES];
    value[0] = RECORD_VERSION;
    value[1..9].copy_from_slice(&generation.to_le_bytes());
    value[9..17].copy_from_slice(&parent.to_le_bytes());
    value[17] = flags;
    value
}

/// A tombstone's flags (exactly an ordinary deletion or a purge fence) and last parent ID.
fn decode_tombstone(value: &[u8]) -> Result<(u8, u64), ObjectError> {
    match value.first() {
        Some(&RECORD_VERSION) if value.len() == TOMBSTONE_VALUE_BYTES => {}
        Some(&RECORD_VERSION) | None => return Err(ObjectError::Corrupt),
        Some(_) => return Err(ObjectError::Unsupported),
    }
    match read_u8(value, 17)? {
        flags @ (TOMBSTONE_DELETED | TOMBSTONE_PURGE_FENCE) => Ok((flags, read_u64(value, 9)?)),
        _ => Err(ObjectError::Unsupported),
    }
}

/// The name rule of section 1: the engine's own checks, then the caller's NFC check.
pub(super) fn check_name(
    names: &dyn NameCheck,
    faults: ObjectFaults,
    name: &[u8],
) -> Result<(), ObjectError> {
    if !structurally_valid(name) {
        return Err(ObjectError::InvalidName);
    }
    let text = core::str::from_utf8(name).map_err(|_| ObjectError::InvalidName)?;
    if !faults.names_unchecked() && !names.is_nfc(text) {
        return Err(ObjectError::InvalidName);
    }
    Ok(())
}

/// The part of the name rule that needs no Unicode data: 1 to 255 bytes of UTF-8, not `.`
/// or `..`, no NUL or `/`.
fn structurally_valid(name: &[u8]) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_BYTES
        && core::str::from_utf8(name).is_ok()
        && name != b"."
        && name != b".."
        && !name.iter().any(|byte| *byte == 0 || *byte == b'/')
}

pub(super) fn data_identity(dataset: u64) -> Result<TreeIdentity, ObjectError> {
    TreeIdentity::new(TreeId::DatasetData, dataset).map_err(|_| ObjectError::NotFound)
}

fn read_volume_record(
    store: &mut dyn PageStore,
    security: &BTree,
) -> Result<VolumeRecord, ObjectError> {
    let value = security
        .get(store, &VOLUME_RECORD_KEY)?
        .ok_or(ObjectError::Corrupt)?;
    Ok(VolumeRecord::decode(&value)?)
}

// ---------------------------------------------------------------------------------------
// Reading.
// ---------------------------------------------------------------------------------------

/// What a walk up from an object found: its dataset, the data tree, the object and the
/// incarnations (ID, epoch) from it up to the root.
pub(super) type Reached = (DatasetInfo, BTree, ObjectInfo, Vec<(u64, u64)>);

/// Read access to the namespace of one generation (or, from [`ObjectWriter::reader`], of
/// the transaction being built).
pub struct ObjectReader<'r> {
    pub(super) store: &'r mut dyn PageStore,
    directory: BTree,
    pub(super) security: BTree,
    generation: u64,
    /// The newest revision a record may carry: the generation read, or the one a
    /// transaction forms.
    pub(super) newest: u64,
    names: &'r dyn NameCheck,
    faults: ObjectFaults,
    /// The session the caller acts for: only it reaches its own temporaries (#545).
    pub(super) session: Option<SessionId>,
    /// Whether the volume carries `INCOMPAT_ORPHAN_RECORDS`; an orphan record found without
    /// it is refused as incompatible.
    pub(super) orphan_records: bool,
    /// Whether the volume carries `INCOMPAT_FIXED_ALIASES` (#706).
    pub(super) fixed_aliases: bool,
    /// Set when a lookup of this reader found the alias state damaged (#706): the coordinator
    /// fails closed on it.
    pub(super) alias_damaged: bool,
    /// How this volume's extents are opened (#546): plaintext, or ciphertext with key records
    /// and the attached provider.
    pub(super) sealing: Sealing<'r>,
}

impl<'r> ObjectReader<'r> {
    /// A reader of the generation `generation` whose directory and security trees are
    /// `directory` and `security`. Refused ([`ObjectError::Unsupported`]) when `names` is
    /// pinned to another Unicode version than the volume record's.
    ///
    /// Crate-private (#545 review): every reader knows the volume's incompatible feature
    /// words by construction, so whether files without an entry are checked for a session is
    /// never left to the caller. Outside the engine a reader comes from [`read_objects`],
    /// `Coordinator::read` and `read_as`, or [`ObjectWriter::reader`], each of which takes the
    /// words from the volume's selector.
    pub(super) fn new(
        store: &'r mut dyn PageStore,
        directory: BTree,
        security: BTree,
        generation: u64,
        incompatible: u64,
        names: &'r dyn NameCheck,
        sealing: Sealing<'r>,
    ) -> Result<Self, ObjectError> {
        if sealing.encrypted != (incompatible & INCOMPAT_ENCRYPTED_EXTENTS != 0) {
            return Err(ObjectError::Corrupt);
        }
        if directory.identity().tree() != TreeId::DatasetDirectory
            || security.identity().tree() != TreeId::Security
        {
            return Err(ObjectError::Corrupt);
        }
        let record = read_volume_record(store, &security)?;
        if record.unicode_version != names.unicode_version() {
            return Err(ObjectError::Unsupported);
        }
        Ok(Self {
            store,
            directory,
            security,
            generation,
            newest: generation,
            names,
            faults: no_faults(),
            session: None,
            orphan_records: incompatible & INCOMPAT_ORPHAN_RECORDS != 0,
            fixed_aliases: incompatible & INCOMPAT_FIXED_ALIASES != 0,
            alias_damaged: false,
            sealing,
        })
    }

    /// Arms deliberate faults (negative controls only).
    #[cfg(feature = "test-hooks")]
    pub fn inject_faults(&mut self, faults: ObjectFaults) {
        self.faults = faults;
    }

    /// Reads on behalf of `session` (#545): only the session that created a temporary reaches
    /// it; without a session no temporary is reachable. Crate-private: outside the engine only
    /// `Coordinator::read_as`, after its admission checks, sets a reader's session, so no
    /// caller can present another session.
    pub(super) fn set_session(&mut self, session: Option<SessionId>) {
        self.session = session;
    }

    /// [`ObjectReader::set_session`] for tests below the coordinator (tests only).
    #[cfg(feature = "test-hooks")]
    pub fn set_session_for_test(&mut self, session: Option<SessionId>) {
        self.set_session(session);
    }

    /// The generation every read of this reader sees.
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// The volume record of this generation.
    pub fn volume_record(&mut self) -> Result<VolumeRecord, ObjectError> {
        read_volume_record(self.store, &self.security)
    }

    /// The directory and class records of `dataset`.
    pub fn dataset(&mut self, dataset: u64) -> Result<DatasetInfo, ObjectError> {
        let value = self
            .directory
            .get(self.store, &directory_key(dataset))?
            .ok_or(ObjectError::NotFound)?;
        match value.first() {
            Some(&RECORD_VERSION) => {}
            Some(_) => return Err(ObjectError::Unsupported),
            None => return Err(ObjectError::Corrupt),
        }
        let (_, data_root) = decode_directory_record(&directory_key(dataset), &value)?;
        let root_object = read_u64(&value, 1 + PAGE_REF_BYTES)?;
        let class_value = self
            .security
            .get(self.store, &class_key(dataset))?
            .ok_or(ObjectError::Corrupt)?;
        let (class, owner) = decode_class(&class_value)?;
        Ok(DatasetInfo {
            dataset,
            data_root,
            root_object,
            class,
            owner,
        })
    }

    pub(super) fn data(&mut self, dataset: u64) -> Result<(DatasetInfo, BTree), ObjectError> {
        let info = self.dataset(dataset)?;
        let tree = BTree::open(data_identity(dataset)?, info.data_root)?;
        Ok((info, tree))
    }

    /// The object record of `id`, without any check beyond its schema.
    pub(super) fn record(
        &mut self,
        data: &BTree,
        id: u64,
    ) -> Result<Option<ObjectInfo>, ObjectError> {
        let dataset = data.identity().owner();
        match data.get(self.store, &object_key(id))? {
            Some(value) => Ok(Some(decode_object(dataset, id, &value, self.newest)?)),
            None => Ok(None),
        }
    }

    /// The tombstone of `(id, epoch)` of `dataset`, if there is one: its last parent ID.
    pub(super) fn fence(
        &mut self,
        dataset: u64,
        id: u64,
        epoch: u64,
    ) -> Result<Option<u64>, ObjectError> {
        match self
            .security
            .get(self.store, &tombstone_key(dataset, id, epoch))?
        {
            Some(value) => decode_tombstone(&value).map(|(_, parent)| Some(parent)),

            None => Ok(None),
        }
    }

    /// The record of `id`, refused as [`ObjectError::Stale`] if its incarnation is fenced.
    /// Only for objects already known to lie inside the caller's scope (a child entry of a
    /// reached folder).
    fn live(&mut self, data: &BTree, id: u64) -> Result<Option<ObjectInfo>, ObjectError> {
        match self.record(data, id)? {
            Some(info) if self.fence(info.dataset, info.id, info.epoch)?.is_some() => {
                Err(ObjectError::Stale)
            }
            found => Ok(found),
        }
    }

    /// The incarnations (ID, epoch) from `start` up to the dataset's root folder, `start`
    /// first: at most [`MAX_FOLDER_DEPTH`] steps, through indexed lookups.
    fn ancestry(
        &mut self,
        dataset: &DatasetInfo,
        data: &BTree,
        start: &ObjectInfo,
    ) -> Result<Vec<(u64, u64)>, ObjectError> {
        let mut chain = vec![(start.id, start.epoch)];
        let mut parent = start.parent;
        while parent != 0 {
            if chain.len() > MAX_FOLDER_DEPTH {
                return Err(ObjectError::Corrupt);
            }
            let up = self.record(data, parent)?.ok_or(ObjectError::Corrupt)?;
            if up.kind != ObjectKind::Folder {
                return Err(ObjectError::Corrupt);
            }
            chain.push((up.id, up.epoch));
            parent = up.parent;
        }
        if chain.last().map(|(id, _)| *id) != Some(dataset.root_object) {
            return Err(ObjectError::Corrupt);
        }
        Ok(chain)
    }

    /// The object `id` of the scope's dataset, its ancestry and the data tree. The scope's
    /// anchor incarnation must be on the walk up from `id` ([`ObjectError::Denied`]
    /// otherwise), and every incarnation on the walk must be unfenced: one at or above the
    /// anchor is `Denied` (the grant no longer stands), one below it, or any one for an
    /// unscoped caller, is [`ObjectError::Stale`].
    ///
    /// On a volume with the orphan feature (#545) a file is reached only through its own child
    /// entry, or, without one, by the session a kind 2 record under that session's key names
    /// (its temporary). Every other file without an entry (an unlinked file's hidden object,
    /// another session's temporary, a temporary seen by a caller with no session) is
    /// [`ObjectError::NotFound`]: a kind 1 record never makes anything reachable, and a kind 2
    /// record only for its one session, through the checks below. A temporary whose folder is
    /// gone is [`ObjectError::Stale`]. A volume without the feature holds no orphan, and its
    /// walk is #542's unchanged.
    pub(super) fn reach(&mut self, scope: &Scope, id: u64) -> Result<Reached, ObjectError> {
        let (dataset, data) = self.data(scope.dataset)?;
        let info = self.record(&data, id)?.ok_or(ObjectError::NotFound)?;
        // Only a volume with the orphan feature can hold a file without an entry by design; on
        // any other one the walk is #542's unchanged (an imported fenced record stays `Stale`).
        if self.orphan_records && info.kind == ObjectKind::File && !self.is_named(&data, &info)? {
            let session = self.session.ok_or(ObjectError::NotFound)?;
            match self.temporary_of(&session, scope.dataset, id)? {
                Some(orphan) if orphan.epoch == info.epoch => {}
                Some(_) => return Err(ObjectError::Corrupt),
                None => return Err(ObjectError::NotFound),
            }
            if self.record(&data, info.parent)?.is_none() {
                return Err(ObjectError::Stale);
            }
        }
        let chain = self.ancestry(&dataset, &data, &info)?;
        // Chain positions from `inside` up are the anchor and the folders above it.
        let inside = match scope.anchor {
            Some(anchor) if !self.faults.scope_unchecked() => chain
                .iter()
                .position(|step| *step == anchor)
                .ok_or(ObjectError::Denied)?,
            _ => chain.len(),
        };
        for (index, (step, epoch)) in chain.iter().enumerate().rev() {
            if self.fence(scope.dataset, *step, *epoch)?.is_some() {
                return Err(if index >= inside {
                    ObjectError::Denied
                } else {
                    ObjectError::Stale
                });
            }
        }
        Ok((dataset, data, info, chain))
    }

    /// Fails with `mismatch` unless `folder` is at `expected` (when one is given).
    pub(super) fn check_revision(
        &self,
        folder: &ObjectInfo,
        expected: Option<u64>,
        mismatch: ObjectError,
    ) -> Result<(), ObjectError> {
        let current = if self.faults.volume_bound() {
            self.generation
        } else {
            folder.revision
        };
        match expected {
            Some(expected) if expected != current => Err(mismatch),
            _ => Ok(()),
        }
    }

    /// Whether `id` lies within `scope` (the anchor or below it).
    pub fn within(&mut self, scope: &Scope, id: u64) -> Result<bool, ObjectError> {
        match self.reach(scope, id) {
            Ok(_) => Ok(true),
            Err(ObjectError::Denied) => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// The current record of `id`, whatever its epoch.
    pub fn inspect(&mut self, scope: &Scope, id: u64) -> Result<ObjectInfo, ObjectError> {
        Ok(self.reach(scope, id)?.2)
    }

    /// The object behind the handle `(id, epoch)`: [`ObjectError::Stale`] if the ID now
    /// holds another epoch, or if that incarnation is fenced and its tombstone's last parent
    /// is a live folder inside the scope (always, for an unscoped caller). A fenced
    /// incarnation that cannot be placed inside the scope is [`ObjectError::NotFound`], so a
    /// scoped caller learns nothing about what was removed outside it.
    pub fn open(&mut self, scope: &Scope, id: u64, epoch: u64) -> Result<ObjectInfo, ObjectError> {
        if let Some(last_parent) = self.fence(scope.dataset, id, epoch)? {
            // Last parent 0: an abandoned temporary (#545), never visible, so no caller can
            // place it and every caller learns only absence.
            if last_parent == 0 {
                return Err(ObjectError::NotFound);
            }
            let placed = scope.anchor.is_none()
                || self.faults.scope_unchecked()
                || match self.reach(scope, last_parent) {
                    Ok(_) => true,
                    Err(ObjectError::Denied | ObjectError::NotFound | ObjectError::Stale) => false,
                    Err(error) => return Err(error),
                };
            return Err(if placed {
                ObjectError::Stale
            } else {
                ObjectError::NotFound
            });
        }
        let info = self.inspect(scope, id)?;
        if info.epoch != epoch {
            return Err(ObjectError::Stale);
        }
        Ok(info)
    }

    /// The child `name` of `folder`.
    pub fn lookup(
        &mut self,
        scope: &Scope,
        folder: u64,
        name: &[u8],
    ) -> Result<ObjectInfo, ObjectError> {
        check_name(self.names, self.faults, name)?;
        let (_, data, parent, _) = self.reach(scope, folder)?;
        if parent.kind != ObjectKind::Folder {
            return Err(ObjectError::InvalidName);
        }
        self.child(&data, &parent, name)?
            .ok_or(ObjectError::NotFound)
    }

    /// The object a child entry names, checked against the entry.
    pub(super) fn child(
        &mut self,
        data: &BTree,
        parent: &ObjectInfo,
        name: &[u8],
    ) -> Result<Option<ObjectInfo>, ObjectError> {
        let Some(value) = data.get(self.store, &child_key(parent.id, name))? else {
            return Ok(None);
        };
        let (id, epoch) = decode_child(&value)?;
        let info = self.live(data, id)?.ok_or(ObjectError::Corrupt)?;
        if info.epoch != epoch || info.parent != parent.id || info.name != name {
            return Err(ObjectError::Corrupt);
        }
        Ok(Some(info))
    }

    /// Up to `limit` (1 to [`MAX_LIST_ENTRIES`]) children of `folder` with names after
    /// `after` in byte order (from the first without it). With `expected_revision`, a
    /// folder whose children changed since is [`ObjectError::StaleCursor`].
    pub fn list(
        &mut self,
        scope: &Scope,
        folder: u64,
        after: Option<&[u8]>,
        limit: usize,
        expected_revision: Option<u64>,
    ) -> Result<Vec<ObjectInfo>, ObjectError> {
        if limit == 0 || limit > MAX_LIST_ENTRIES {
            return Err(ObjectError::InvalidName);
        }
        if let Some(after) = after {
            check_name(self.names, self.faults, after)?;
        }
        let (_, data, parent, _) = self.reach(scope, folder)?;
        if parent.kind != ObjectKind::Folder {
            return Err(ObjectError::InvalidName);
        }
        self.check_revision(&parent, expected_revision, ObjectError::StaleCursor)?;
        let prefix = child_prefix(parent.id);
        let end = prefix_end(&prefix)?;
        let start_key = after.map(|after| child_key(parent.id, after));
        let start = match &start_key {
            Some(key) => Bound::Excluded(key.as_slice()),
            None => Bound::Included(prefix.as_slice()),
        };
        let mut cursor = data.range(self.store, start, Bound::Excluded(end.as_slice()))?;
        let mut names = Vec::new();
        while names.len() < limit {
            let Some(record) = cursor.next(self.store)? else {
                break;
            };
            let name = record.key.get(prefix.len()..).ok_or(ObjectError::Corrupt)?;
            names.push(name.to_vec());
        }
        let mut entries = Vec::with_capacity(names.len());
        for name in names {
            entries.push(
                self.child(&data, &parent, &name)?
                    .ok_or(ObjectError::Corrupt)?,
            );
        }
        Ok(entries)
    }

    /// Whether `folder` has any child entry.
    fn has_children(&mut self, data: &BTree, folder: u64) -> Result<bool, ObjectError> {
        let prefix = child_prefix(folder);
        let end = prefix_end(&prefix)?;
        let mut cursor = data.range(
            self.store,
            Bound::Included(prefix.as_slice()),
            Bound::Excluded(end.as_slice()),
        )?;
        Ok(cursor.next(self.store)?.is_some())
    }

    /// Whether some object below `folder` lies more than `allowance` levels under it. Child
    /// values carry no kind, so every child entry visited costs a child-range probe of its
    /// own, a file's included (its range is empty); the walk visits every entry within the
    /// allowance and refuses with [`ObjectError::TooLarge`] once it has visited more than
    /// [`MAX_DEPTH_WALK_ENTRIES`]. It only reads.
    fn deeper_than(
        &mut self,
        data: &BTree,
        folder: u64,
        allowance: usize,
    ) -> Result<bool, ObjectError> {
        let mut stack = vec![(folder, 0usize)];
        let mut visited = 0usize;
        while let Some((at, level)) = stack.pop() {
            let prefix = child_prefix(at);
            let end = prefix_end(&prefix)?;
            let mut cursor = data.range(
                self.store,
                Bound::Included(prefix.as_slice()),
                Bound::Excluded(end.as_slice()),
            )?;
            while let Some(record) = cursor.next(self.store)? {
                if level + 1 > allowance {
                    return Ok(true);
                }
                visited += 1;
                if visited > MAX_DEPTH_WALK_ENTRIES {
                    return Err(ObjectError::TooLarge);
                }
                let (child, _) = decode_child(&record.value)?;
                stack.push((child, level + 1));
            }
        }
        Ok(false)
    }

    /// Whether `id` has an object record in any of the data trees `roots` or a tombstone in
    /// any of their datasets.
    fn id_in_use(&mut self, roots: &[(u64, PageRef)], id: u64) -> Result<bool, ObjectError> {
        for &(dataset, root) in roots {
            let data = BTree::open(data_identity(dataset)?, root)?;
            if data.get(self.store, &object_key(id))?.is_some() {
                return Ok(true);
            }
            let prefix = tombstone_prefix(dataset, id);
            let end = prefix_end(&prefix)?;
            let mut fences = self.security.range(
                self.store,
                Bound::Included(prefix.as_slice()),
                Bound::Excluded(end.as_slice()),
            )?;
            if fences.next(self.store)?.is_some() {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

// ---------------------------------------------------------------------------------------
// Writing.
// ---------------------------------------------------------------------------------------

/// The namespace operations of one transaction. Every operation stages its records and
/// updates the dataset's directory record before it returns, so the transaction always
/// names the data tree it wrote. An operation that fails before its first write leaves the
/// transaction as it was; one that fails after it poisons the writer (every later operation
/// returns that error) and marks the transaction failed, so no commit can publish it
/// ([`SlateError::TransactionFailed`]).
pub struct ObjectWriter<'w> {
    pub(super) store: &'w mut dyn PageStore,
    pub(super) space: &'w mut SpaceTransaction,
    directory: &'w mut BTree,
    pub(super) security: &'w mut BTree,
    /// The transaction's one copy of the volume record, kept in step with S(N + 1).
    pub(super) record: &'w mut VolumeRecord,
    /// The transaction's failure mark.
    failed: FailureMark<'w>,
    generation: u64,
    pub(super) names: &'w dyn NameCheck,
    pub(super) faults: ObjectFaults,
    /// Writes issued so far: tree writes and payload pages taken or released (an operation
    /// that fails after one has poisoned the writer).
    pub(super) writes: u64,
    poisoned: Option<ObjectError>,
    /// Every dataset's data-tree root in D(N + 1), read once per transaction and kept in step
    /// with the writer's own changes.
    roots: Option<Vec<(u64, PageRef)>>,
    /// Set when an operation was refused for the transaction's budget (#544): see
    /// [`ObjectWriter::refuse_for_budget`].
    budget_refused: bool,
    /// The session the operations act for (#545): see [`ObjectWriter::set_session`].
    pub(super) session: Option<SessionId>,
    /// Whether the volume carries `INCOMPAT_ORPHAN_RECORDS` (#545).
    pub(super) orphan_records: bool,
    /// The most live temporaries one session may hold (#545).
    pub(super) temporary_limit: usize,
    /// Kind 1 orphan records written so far (#545): the coordinator schedules cleanup on it.
    pub(super) orphans_written: u64,
    /// Set when an orphan operation found the orphan state inconsistent (#545 review): the
    /// coordinator fails closed on it, and only on it (a device error is retried).
    pub(super) inconsistent: bool,
    /// Whether the volume carries `INCOMPAT_FIXED_ALIASES` (#706).
    pub(super) fixed_aliases: bool,
    /// Set when an operation found the alias state damaged (#706): the coordinator fails closed
    /// on it.
    pub(super) alias_damaged: bool,
    /// Whether the volume carries `INCOMPAT_ENCRYPTED_EXTENTS` (#546).
    pub(super) encrypted: bool,
    /// The volume UUID, which every extent AAD binds (#546).
    pub(super) volume_uuid: [u8; 16],
    /// The volume's attached keys (#546), if any.
    pub(super) keys: Option<&'w mut ExtentKeys>,
    /// The key epoch new extents are sealed under (#546): the volume record's, or the next one
    /// while a rotation is under way.
    pub(super) seal_epoch: u32,
    /// S(N), the base generation's security tree (#546).
    pub(super) base_security: BTree,
}

impl<'w> ObjectWriter<'w> {
    /// The object operations of the transaction whose parts are `parts`. Refused
    /// ([`ObjectError::Unsupported`]) when `names` is pinned to another Unicode version than
    /// the volume record's.
    pub fn new<S: PageStore>(
        parts: TransactionParts<'w, '_, S>,
        names: &'w dyn NameCheck,
    ) -> Result<Self, ObjectError> {
        let parts_features = parts.features();
        let TransactionParts {
            store,
            space,
            directory,
            security,
            generation,
            record,
            failed,
            volume_uuid,
            keys,
            seal_epoch,
            base_security,
            ..
        } = parts;
        let encrypted = parts_features.encrypted_extents();
        // Checks the trees and the Unicode version, as a reader does.
        ObjectReader::new(
            &mut *store,
            *directory,
            *security,
            0,
            parts_features.incompatible,
            names,
            Sealing {
                encrypted,
                volume_uuid,
                provider: None,
            },
        )?;
        Ok(Self {
            store,
            space,
            directory,
            security,
            record,
            failed,
            generation,
            names,
            faults: no_faults(),
            writes: 0,
            poisoned: None,
            roots: None,
            budget_refused: false,
            session: None,
            orphan_records: parts_features.incompatible & INCOMPAT_ORPHAN_RECORDS != 0,
            temporary_limit: MAX_TEMPORARIES,
            orphans_written: 0,
            inconsistent: false,
            fixed_aliases: parts_features.incompatible & INCOMPAT_FIXED_ALIASES != 0,
            alias_damaged: false,
            encrypted,
            volume_uuid,
            keys,
            seal_epoch,
            base_security,
        })
    }

    /// Acts for `session` (#545): a temporary is created bound to it, and only it reaches,
    /// writes or links its temporaries. Crate-private: only the coordinator sets it, to each
    /// request's admitted session; without one, `create_temporary` and `link` are refused and
    /// no temporary is reachable.
    pub(super) fn set_session(&mut self, session: Option<SessionId>) {
        self.session = session;
    }

    /// [`ObjectWriter::set_session`] for tests below the coordinator (tests only).
    #[cfg(feature = "test-hooks")]
    pub fn set_session_for_test(&mut self, session: Option<SessionId>) {
        self.set_session(session);
    }

    /// Whether an operation failed after it started writing (see the type's notes).
    pub const fn poisoned(&self) -> Option<ObjectError> {
        self.poisoned
    }

    /// Marks `error` (`NoSpace` or `TooLarge`) as a refusal for the transaction's budget,
    /// which depends on what earlier operations of the transaction did, rather than a
    /// permanent property of the request (#544): the coordinator retries such an operation
    /// in the next transaction instead of recording it. The error the client sees is
    /// unchanged. Every budget check that refuses before writing returns through this.
    pub fn refuse_for_budget(&mut self, error: ObjectError) -> ObjectError {
        self.budget_refused = true;
        error
    }

    /// Whether an operation was refused for the budget since the last call; clears the mark.
    pub fn take_budget_refusal(&mut self) -> bool {
        core::mem::take(&mut self.budget_refused)
    }

    /// Runs one operation: refused if the writer is poisoned, and poisons it (and marks the
    /// transaction failed) if the operation fails after its first write. One that fails on
    /// corruption has the alias records checked (#706).
    pub(super) fn guarded<T>(
        &mut self,
        operation: impl FnOnce(&mut Self) -> Result<T, ObjectError>,
    ) -> Result<T, ObjectError> {
        if let Some(error) = self.poisoned {
            return Err(error);
        }
        let before = self.writes;
        let result = operation(self);
        if let Err(error) = result {
            self.note_alias_damage(error);
            if self.writes != before {
                self.poisoned = Some(error);
                self.failed.mark();
            }
        }
        result
    }

    /// Arms deliberate faults (negative controls only).
    #[cfg(feature = "test-hooks")]
    pub fn inject_faults(&mut self, faults: ObjectFaults) {
        self.faults = faults;
    }

    /// The generation this transaction forms: every record it writes carries it as its
    /// revision.
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// A reader of the transaction as built so far. Its generation is the base generation.
    pub fn reader(&mut self) -> ObjectReader<'_> {
        ObjectReader {
            store: &mut *self.store,
            directory: *self.directory,
            security: *self.security,
            generation: self.generation.saturating_sub(1),
            newest: self.generation,
            names: self.names,
            faults: self.faults,
            session: self.session,
            orphan_records: self.orphan_records,
            fixed_aliases: self.fixed_aliases,
            alias_damaged: false,
            sealing: Sealing {
                encrypted: self.encrypted,
                volume_uuid: self.volume_uuid,
                provider: self.keys.as_deref().map(ExtentKeys::provider),
            },
        }
    }

    pub(super) fn put(
        &mut self,
        tree: &mut BTree,
        key: &[u8],
        value: &[u8],
    ) -> Result<(), ObjectError> {
        self.writes += 1;
        tree.insert(self.store, self.space, self.generation, key, value)?;
        Ok(())
    }

    pub(super) fn delete(&mut self, tree: &mut BTree, key: &[u8]) -> Result<(), ObjectError> {
        self.writes += 1;
        tree.remove(self.store, self.space, self.generation, key)?
            .ok_or(ObjectError::Corrupt)?;
        Ok(())
    }

    pub(super) fn put_object(
        &mut self,
        data: &mut BTree,
        info: &ObjectInfo,
    ) -> Result<(), ObjectError> {
        let value = encode_object(info)?;
        self.put(data, &object_key(info.id), &value)
    }

    /// Records `data` as the data tree of `dataset` in D(N + 1).
    pub(super) fn store_data(
        &mut self,
        dataset: &DatasetInfo,
        data: &BTree,
    ) -> Result<(), ObjectError> {
        if data.root() == dataset.data_root {
            return Ok(());
        }
        let key = directory_key(dataset.dataset);
        let old = self
            .directory
            .get(self.store, &key)?
            .ok_or(ObjectError::Corrupt)?;
        let hook = read_u64(&old, 1 + PAGE_REF_BYTES + 8)?;
        let value = directory_value(data.root(), dataset.root_object, hook);
        let mut directory = *self.directory;
        self.put(&mut directory, &key, &value)?;
        *self.directory = directory;
        if let Some(roots) = &mut self.roots {
            for (cached, root) in roots.iter_mut() {
                if *cached == dataset.dataset {
                    *root = data.root();
                }
            }
        }
        Ok(())
    }

    /// Every dataset's data-tree root, read from the directory once per transaction.
    fn dataset_roots(&mut self) -> Result<Vec<(u64, PageRef)>, ObjectError> {
        if let Some(roots) = &self.roots {
            return Ok(roots.clone());
        }
        let mut cursor = self
            .directory
            .range(self.store, Bound::Unbounded, Bound::Unbounded)?;
        let mut roots = Vec::new();
        while let Some(record) = cursor.next(self.store)? {
            roots.push(decode_directory_record(&record.key, &record.value)?);
        }
        self.roots = Some(roots.clone());
        Ok(roots)
    }

    /// Writes `next` as the volume record, in the tree and in the transaction's copy.
    pub(super) fn set_record(&mut self, next: VolumeRecord) -> Result<(), ObjectError> {
        self.writes += 1;
        write_volume_record(
            self.store,
            self.space,
            self.security,
            self.generation,
            self.record,
            next,
        )
        .map_err(|error| match error {
            SlateError::HighWaterRewound => ObjectError::Corrupt,
            other => other.into(),
        })
    }

    /// Sets `folder`'s revision to this generation.
    pub(super) fn touch(&mut self, data: &mut BTree, folder: u64) -> Result<(), ObjectError> {
        let mut info = self
            .reader()
            .record(data, folder)?
            .ok_or(ObjectError::Corrupt)?;
        info.revision = self.generation;
        self.put_object(data, &info)
    }

    /// Takes the next object ID above the volume record's high-water (skipping any ID an
    /// imported object or a tombstone holds) and raises the high-water to it in S(N + 1).
    /// `history` is read only by the `ids_from_data_history` negative control.
    pub(super) fn allocate_id(
        &mut self,
        history: Option<&BTree>,
    ) -> Result<(u64, u64), ObjectError> {
        let mut record = *self.record;
        let mut epoch = record.object_epoch_high_water;
        if self.faults.ids_from_history() {
            epoch = match history {
                Some(data) => match data.floor(self.store, &object_key(u64::MAX))? {
                    Some(found) if found.key.first() == Some(&DATA_OBJECT_TAG) => {
                        u64::from_be_bytes(read_array(&found.key, 1)?)
                            .saturating_sub(OBJECT_ID_BASE)
                    }
                    _ => 0,
                },
                None => epoch,
            };
        }
        let roots = self.dataset_roots()?;
        let id = loop {
            epoch = epoch
                .checked_add(1)
                .filter(|epoch| *epoch <= MAX_OBJECT_EPOCH)
                .ok_or(ObjectError::NoSpace)?;
            let id = OBJECT_ID_BASE + epoch;
            if self.faults.ids_from_history() || !self.reader().id_in_use(&roots, id)? {
                break id;
            }
        };
        // The fault may hand out an epoch below the high-water; the record never goes down.
        record.object_epoch_high_water = record.object_epoch_high_water.max(epoch);
        self.set_record(record)?;
        Ok((id, epoch))
    }

    /// Checks an identity an import keeps (#548, [`ObjectWriter::import_object`]). Refused,
    /// before anything is written and without touching the high-water:
    /// [`ObjectError::Unsupported`] on a volume holding any tombstone (one range probe of the
    /// security tree: a volume that ever removed an object is not an import target, so an
    /// import can never take an ID whose fence a later collection might drop, #683);
    /// [`ObjectError::InvalidName`] unless `id` is [`OBJECT_ID_BASE`] + `epoch` with a valid
    /// epoch at or below the volume record's object-epoch high-water (raised over the imported
    /// range beforehand, so no allocation can ever issue it); [`ObjectError::Conflict`] when
    /// an object record of the ID exists in any dataset.
    #[cfg(feature = "slatefs-migration")]
    fn claim_imported_id(&mut self, id: u64, epoch: u64) -> Result<(u64, u64), ObjectError> {
        let start = [SECURITY_TOMBSTONE_TAG];
        let end = [SECURITY_TOMBSTONE_TAG + 1];
        let mut fences = self.security.range(
            self.store,
            Bound::Included(start.as_slice()),
            Bound::Excluded(end.as_slice()),
        )?;
        if fences.next(self.store)?.is_some() {
            return Err(ObjectError::Unsupported);
        }
        if epoch == 0
            || epoch > MAX_OBJECT_EPOCH
            || OBJECT_ID_BASE.checked_add(epoch) != Some(id)
            || epoch > self.record.object_epoch_high_water
        {
            return Err(ObjectError::InvalidName);
        }
        let roots = self.dataset_roots()?;
        if self.reader().id_in_use(&roots, id)? {
            return Err(ObjectError::Conflict);
        }
        Ok((id, epoch))
    }

    /// Fences the incarnation `(info.id, info.epoch)` in S(N + 1).
    /// Its last parent is `info.parent`, which must be a real folder: parent 0 is refused
    /// ([`ObjectError::Corrupt`], before writing), since a tombstone with last parent 0 answers
    /// `NotFound` to every caller and only an abandoned temporary may have one
    /// ([`ObjectWriter::fence_unplaceable`], #545).
    pub(super) fn fence(&mut self, info: &ObjectInfo) -> Result<(), ObjectError> {
        if info.parent == 0 {
            return Err(ObjectError::Corrupt);
        }
        self.write_fence(info, info.parent)
    }

    /// Fences an abandoned temporary (#545) with last parent 0: it was never visible, so no
    /// caller can place it and every open answers `NotFound`. Only abandonment calls it.
    pub(super) fn fence_unplaceable(&mut self, info: &ObjectInfo) -> Result<(), ObjectError> {
        self.write_fence(info, 0)
    }

    /// [`ObjectWriter::fence`] on any object, as a test would reach it (tests only): shows that
    /// a fence with last parent 0 is refused outside abandonment.
    #[cfg(feature = "test-hooks")]
    pub fn fence_for_test(&mut self, info: &ObjectInfo) -> Result<(), ObjectError> {
        self.guarded(|w| w.fence(info))
    }

    fn write_fence(&mut self, info: &ObjectInfo, last_parent: u64) -> Result<(), ObjectError> {
        if self.faults.tombstone_skipped() {
            return Ok(());
        }
        self.fence_no_alias_target(info)?;
        let key = tombstone_key(info.dataset, info.id, info.epoch);
        let value = encode_tombstone(self.generation, last_parent, TOMBSTONE_DELETED);
        let mut security = *self.security;
        self.put(&mut security, &key, &value)?;
        *self.security = security;
        if self.faults.fails_after_fence() {
            return Err(ObjectError::NoSpace);
        }
        Ok(())
    }

    /// Creates a dataset of `class`, owned by `owner`, with an empty root folder, and returns
    /// the root folder. The dataset's ID is its root folder's object ID (owner decision,
    /// #542): drawn from the volume record's object-epoch high-water like every object ID, so
    /// it is never handed out again.
    pub fn create_dataset(
        &mut self,
        class: DatasetClass,
        owner: u64,
    ) -> Result<ObjectInfo, ObjectError> {
        self.guarded(|w| w.create_dataset_inner(class, owner))
    }

    /// Creates `name` of `kind` in `folder`. `expected_revision` is the folder's.
    pub fn create(
        &mut self,
        scope: &Scope,
        folder: u64,
        name: &[u8],
        kind: ObjectKind,
        expected_revision: Option<u64>,
    ) -> Result<ObjectInfo, ObjectError> {
        self.guarded(|w| {
            w.create_inner(scope, folder, name, kind, expected_revision, |w, data| {
                w.allocate_id(Some(data))
            })
        })
    }

    /// Migration only (#548, feature `slatefs-migration`): creates `name` of `kind` in
    /// `folder` as [`ObjectWriter::create`] does, but keeping the identity `(id, epoch)` it
    /// had in the source store instead of allocating one. The identity must be
    /// [`OBJECT_ID_BASE`] + `epoch`, at or below the object-epoch high-water (the caller
    /// raises it over every imported epoch first, through
    /// [`Transaction::set_volume_record`], so no allocation can issue an imported ID), and
    /// held by no object record in any dataset, and the volume must hold no tombstone at all:
    /// otherwise [`ObjectError::InvalidName`] (v2 InvalidRequest), [`ObjectError::Conflict`]
    /// or [`ObjectError::Unsupported`], before anything is written. Its revision is this
    /// transaction's generation: an import is a baseline, not history.
    #[cfg(feature = "slatefs-migration")]
    pub fn import_object(
        &mut self,
        scope: &Scope,
        folder: u64,
        name: &[u8],
        kind: ObjectKind,
        id: u64,
        epoch: u64,
    ) -> Result<ObjectInfo, ObjectError> {
        self.guarded(|w| {
            w.create_inner(scope, folder, name, kind, None, |w, _| {
                w.claim_imported_id(id, epoch)
            })
        })
    }

    /// Removes the child `name` of `folder` and fences its incarnation. A folder must be
    /// empty. `expected_revision` is the folder's.
    pub fn remove(
        &mut self,
        scope: &Scope,
        folder: u64,
        name: &[u8],
        expected_revision: Option<u64>,
    ) -> Result<ObjectInfo, ObjectError> {
        self.guarded(|w| w.remove_inner(scope, folder, name, expected_revision))
    }

    /// Renames or moves one entry (see [`Rename`]).
    pub fn rename(&mut self, request: &Rename<'_>) -> Result<Renamed, ObjectError> {
        self.guarded(|w| w.rename_inner(request))
    }

    fn create_dataset_inner(
        &mut self,
        class: DatasetClass,
        owner: u64,
    ) -> Result<ObjectInfo, ObjectError> {
        let (id, epoch) = self.allocate_id(None)?;
        let dataset = id;
        let key = directory_key(dataset);
        // A fresh ID cannot name a dataset already: both would be records of a reused ID.
        if self.directory.get(self.store, &key)?.is_some()
            || self
                .security
                .get(self.store, &class_key(dataset))?
                .is_some()
        {
            return Err(ObjectError::Corrupt);
        }
        self.writes += 1;
        let mut data = BTree::create(
            self.store,
            self.space,
            data_identity(dataset)?,
            self.generation,
        )?;
        let root = ObjectInfo {
            dataset,
            id,
            epoch,
            parent: 0,
            revision: self.generation,
            length: 0,
            kind: ObjectKind::Folder,
            name: Vec::new(),
        };
        self.put_object(&mut data, &root)?;
        let mut directory = *self.directory;
        self.put(&mut directory, &key, &directory_value(data.root(), id, 0))?;
        *self.directory = directory;
        if let Some(roots) = &mut self.roots {
            roots.push((dataset, data.root()));
        }
        let mut security = *self.security;
        self.put(
            &mut security,
            &class_key(dataset),
            &encode_class(class, owner),
        )?;
        *self.security = security;
        Ok(root)
    }

    /// Creates `name` of `kind` in `folder`. `expected_revision` is the folder's. `identity`
    /// gives the new object's ID and epoch once every check has passed: an allocation, or
    /// (migration only, #548) the identity an import keeps.
    fn create_inner(
        &mut self,
        scope: &Scope,
        folder: u64,
        name: &[u8],
        kind: ObjectKind,
        expected_revision: Option<u64>,
        identity: impl FnOnce(&mut Self, &BTree) -> Result<(u64, u64), ObjectError>,
    ) -> Result<ObjectInfo, ObjectError> {
        let faults = self.faults;
        check_name(self.names, faults, name)?;
        let (dataset, mut data, parent, chain) = self.reader().reach(scope, folder)?;
        if parent.kind != ObjectKind::Folder {
            return Err(ObjectError::InvalidName);
        }
        let reader = self.reader();
        reader.check_revision(&parent, expected_revision, ObjectError::Conflict)?;
        if data
            .get(reader.store, &child_key(parent.id, name))?
            .is_some()
        {
            return Err(ObjectError::Conflict);
        }
        // The new object sits one below the folder, whose depth is its chain's length − 1.
        if chain.len() > MAX_FOLDER_DEPTH && !faults.depth_unchecked() {
            return Err(ObjectError::TooLarge);
        }
        let (id, epoch) = identity(self, &data)?;
        let info = ObjectInfo {
            dataset: dataset.dataset,
            id,
            epoch,
            parent: parent.id,
            revision: self.generation,
            length: 0,
            kind,
            name: name.to_vec(),
        };
        self.put_object(&mut data, &info)?;
        self.put(
            &mut data,
            &child_key(parent.id, name),
            &encode_child(id, epoch),
        )?;
        self.touch(&mut data, parent.id)?;
        self.store_data(&dataset, &data)?;
        Ok(info)
    }

    /// Removes the child `name` of `folder` and fences its incarnation. A folder must be
    /// empty; a file's extents go with it (#543). `expected_revision` is the folder's.
    fn remove_inner(
        &mut self,
        scope: &Scope,
        folder: u64,
        name: &[u8],
        expected_revision: Option<u64>,
    ) -> Result<ObjectInfo, ObjectError> {
        check_name(self.names, self.faults, name)?;
        let (dataset, mut data, parent, _) = self.reader().reach(scope, folder)?;
        if parent.kind != ObjectKind::Folder {
            return Err(ObjectError::InvalidName);
        }
        let mut reader = self.reader();
        reader.check_revision(&parent, expected_revision, ObjectError::Conflict)?;
        let target = reader
            .child(&data, &parent, name)?
            .ok_or(ObjectError::NotFound)?;
        if target.kind == ObjectKind::Folder && reader.has_children(&data, target.id)? {
            return Err(ObjectError::NotEmpty);
        }
        let unlink = self.plan_unlink(&data, &target)?;
        self.delete(&mut data, &child_key(parent.id, name))?;
        self.apply_unlink(&mut data, &target, unlink)?;
        self.touch(&mut data, parent.id)?;
        self.store_data(&dataset, &data)?;
        Ok(target)
    }

    /// Renames or moves one entry (see [`Rename`]).
    fn rename_inner(&mut self, request: &Rename<'_>) -> Result<Renamed, ObjectError> {
        let faults = self.faults;
        check_name(self.names, faults, request.from_name)?;
        check_name(self.names, faults, request.to_name)?;
        if request.from.dataset != request.to.dataset {
            return Err(ObjectError::Unsupported);
        }
        let (dataset, mut data, source, source_chain) =
            self.reader().reach(&request.from, request.from_parent)?;
        let (_, _, target, target_chain) = self.reader().reach(&request.to, request.to_parent)?;
        if source.kind != ObjectKind::Folder || target.kind != ObjectKind::Folder {
            return Err(ObjectError::InvalidName);
        }
        let mut reader = self.reader();
        reader.check_revision(&source, request.expected_revision, ObjectError::Conflict)?;
        let moving = reader
            .child(&data, &source, request.from_name)?
            .ok_or(ObjectError::NotFound)?;
        if source.id == target.id && request.from_name == request.to_name {
            return Ok(Renamed {
                object: moving,
                replaced: None,
            });
        }
        let existing = reader.child(&data, &target, request.to_name)?;
        if let Some(existing) = &existing {
            if !request.replace
                || existing.kind == ObjectKind::Folder
                || moving.kind == ObjectKind::Folder
            {
                return Err(ObjectError::Conflict);
            }
        }
        if moving.kind == ObjectKind::Folder && source.id != target.id {
            // The destination may not be the moved folder or lie below it.
            if target_chain.iter().any(|(id, _)| *id == moving.id) && !faults.cycle_unchecked() {
                return Err(ObjectError::InvalidName);
            }
            // The moved folder's depth is its new parent's chain length; its subtree may
            // not end up past the limit. Only a move that deepens it needs the walk.
            let new_depth = target_chain.len();
            let old_depth = source_chain.len();
            if !faults.depth_unchecked() {
                if new_depth > MAX_FOLDER_DEPTH {
                    return Err(ObjectError::TooLarge);
                }
                if new_depth > old_depth
                    && reader.deeper_than(&data, moving.id, MAX_FOLDER_DEPTH - new_depth)?
                {
                    return Err(ObjectError::TooLarge);
                }
            }
        } else if target_chain.len() > MAX_FOLDER_DEPTH && !faults.depth_unchecked() {
            return Err(ObjectError::TooLarge);
        }
        let unlink = match &existing {
            Some(existing) => Some(self.plan_unlink(&data, existing)?),
            None => None,
        };
        let replaced = match (existing, unlink) {
            (Some(existing), Some(unlink)) => {
                self.apply_unlink(&mut data, &existing, unlink)?;
                Some((existing.id, existing.epoch))
            }
            _ => None,
        };
        self.delete(&mut data, &child_key(source.id, request.from_name))?;
        self.put(
            &mut data,
            &child_key(target.id, request.to_name),
            &encode_child(moving.id, moving.epoch),
        )?;
        let moved = ObjectInfo {
            parent: target.id,
            name: request.to_name.to_vec(),
            revision: self.generation,
            ..moving
        };
        self.put_object(&mut data, &moved)?;
        self.touch(&mut data, source.id)?;
        if target.id != source.id {
            self.touch(&mut data, target.id)?;
        }
        self.store_data(&dataset, &data)?;
        Ok(Renamed {
            object: moved,
            replaced,
        })
    }
}

/// Runs `build` as the object operations of one transaction of `volume` and commits it. Its
/// result (and any ID it holds) is returned only once the transaction is durable: if `build`
/// fails, or an operation inside it failed after it started writing (even one `build`
/// caught), nothing is written and that error is returned; if the commit fails after its
/// writes started, the outcome is [`ObjectError::UnknownOutcome`] (reopen and reconcile).
pub fn commit_objects<D: BlockDevice, T>(
    volume: &mut Volume<D>,
    names: &dyn NameCheck,
    build: impl FnOnce(&mut ObjectWriter<'_>) -> Result<T, ObjectError>,
) -> Result<(T, Committed), ObjectError> {
    let mut output = None;
    let mut failure = None;
    let result = volume.commit(|tx: &mut Transaction<'_, _>| {
        let built = ObjectWriter::new(tx.parts(), names).and_then(|mut writer| {
            let value = build(&mut writer)?;
            match writer.poisoned() {
                Some(error) => Err(error),
                None => Ok(value),
            }
        });
        match built {
            Ok(value) => {
                output = Some(value);
                Ok(())
            }
            Err(error) => {
                failure = Some(error);
                // Aborts the transaction; nothing has been written.
                Err(SlateError::Unsupported)
            }
        }
    });
    if let Some(error) = failure {
        return Err(error);
    }
    match result {
        Ok(committed) => Ok((output.ok_or(ObjectError::Corrupt)?, committed)),
        Err(_) if volume.is_poisoned() => Err(ObjectError::UnknownOutcome),
        Err(error) => Err(error.into()),
    }
}

/// Runs `read` on an [`ObjectReader`] of `volume`'s current generation.
pub fn read_objects<D: BlockDevice, T>(
    volume: &mut Volume<D>,
    names: &dyn NameCheck,
    read: impl FnOnce(&mut ObjectReader<'_>) -> Result<T, ObjectError>,
) -> Result<T, ObjectError> {
    let directory = volume.directory()?;
    let security = volume.security()?;
    let generation = volume.generation();
    let features = volume.selector().features.incompatible;
    let (mut pages, sealing) = volume.sealed_reader()?;
    let mut reader = ObjectReader::new(
        &mut pages, directory, security, generation, features, names, sealing,
    )?;
    read(&mut reader)
}

// ---------------------------------------------------------------------------------------
// Structural scrub.
// ---------------------------------------------------------------------------------------

/// A disagreement [`check_volume_namespace`] found between objects, child entries and parent IDs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NamespaceFinding {
    /// A child entry under a parent that is not a folder of the dataset, or naming an object
    /// that does not exist.
    OrphanChild {
        dataset: u64,
        parent: u64,
        name: Vec<u8>,
    },
    /// A child entry under `entry_parent` names an object whose record says its parent is
    /// `recorded_parent`.
    WrongParent {
        dataset: u64,
        object: u64,
        recorded_parent: u64,
        entry_parent: u64,
    },
    /// A child entry whose name or epoch differs from its object's record.
    EntryMismatch {
        dataset: u64,
        parent: u64,
        name: Vec<u8>,
    },
    /// An object (not a root folder) with no child entry under its parent naming it.
    MissingEntry { dataset: u64, object: u64 },
    /// An object whose parent does not exist or is not a folder.
    BadParent { dataset: u64, object: u64 },
    /// The directory's root object is missing or is not a root folder, or another object
    /// claims to be a root.
    BadRoot { dataset: u64, object: u64 },
    /// An object whose parent chain does not reach the root within [`MAX_FOLDER_DEPTH`] (a
    /// cycle or too deep).
    Unreachable { dataset: u64, object: u64 },
    /// An extent record of an object that is not a file of the dataset.
    StrayExtent { dataset: u64, object: u64 },
    /// A live object whose incarnation a tombstone fences.
    FencedLive { dataset: u64, object: u64 },
    /// A dataset without a class record, or a class record without a dataset.
    ClassMismatch { dataset: u64 },
    /// An object ID at or above the base whose epoch is above the volume record's high-water.
    AboveHighWater { dataset: u64, object: u64 },
    /// An extent record of a file at or past the page its length ends in (#543).
    ExtentPastLength {
        dataset: u64,
        object: u64,
        index: u64,
    },
    /// An extent ID above the volume record's extent-ID high-water (#543).
    ExtentAboveHighWater {
        dataset: u64,
        object: u64,
        index: u64,
    },
    /// An extent ID another extent on the volume already holds; reported at every holder
    /// after the first the scrub reads (#543).
    DuplicateExtentId {
        id: u64,
        dataset: u64,
        object: u64,
        index: u64,
    },
    /// An extent born after the generation scrubbed (#543).
    ExtentBornLater {
        dataset: u64,
        object: u64,
        index: u64,
    },
    /// A file's last, partial page holds a non-zero byte past the file's length, which a
    /// later extend would reveal (#543).
    ExtentTailNotZero {
        dataset: u64,
        object: u64,
        index: u64,
    },
    /// An orphan record (#545) that names no file of that incarnation in its dataset.
    OrphanMismatch { dataset: u64, object: u64 },
    /// An object with an orphan record that a child entry names (#545).
    NamedOrphan { dataset: u64, object: u64 },
    /// An unlinked file's hidden object (kind 1 orphan) whose incarnation has no tombstone
    /// (#545).
    UnfencedOrphan { dataset: u64, object: u64 },
    /// An extent of an unlinked file below its orphan record's cleanup cursor, which cleanup
    /// already passed (#545).
    ExtentBelowCursor {
        dataset: u64,
        object: u64,
        index: u64,
    },
    /// An extent of an encrypted volume with no key record (#546): it can never be opened.
    MissingKey {
        dataset: u64,
        object: u64,
        index: u64,
    },
    /// A key record no extent of its dataset names (#546): a key that should have been
    /// removed with its extent.
    StrayKey { dataset: u64, extent: u64 },
    /// A key record wrapped under an epoch other than the volume record's current one or the
    /// next (a rotation under way) (#546).
    KeyEpochOutOfRange {
        dataset: u64,
        extent: u64,
        epoch: u32,
    },
    /// An alias (#706) whose dataset is gone, or holds no object of that ID, epoch and kind.
    AliasDangling { fixed: u64 },
    /// An alias whose target, or a folder above it, is fenced (#706).
    AliasFenced { fixed: u64 },
    /// An alias whose target is not reached from its dataset's root through child entries, or has
    /// an orphan record (#706).
    AliasHidden { fixed: u64 },
    /// A fixed ID whose forward and reverse alias records are not both there and in agreement
    /// (#706).
    AliasMismatch { fixed: u64 },
    /// An alias created after the generation scrubbed (#706).
    AliasAfterGeneration { fixed: u64 },
}

/// What [`check_volume_namespace`] found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NamespaceReport {
    pub datasets: u64,
    pub objects: u64,
    pub entries: u64,
    pub tombstones: u64,
    pub findings: Vec<NamespaceFinding>,
    /// Checks the scrub could not make (#546): on an encrypted volume without keys (an
    /// administrative inspection), the tail check of a file's partial last page needs the page
    /// opened. Listed, never counted as clean.
    pub not_checked: Vec<NotChecked>,
}

/// A check the structural scrub could not make, and why (#546).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NotChecked {
    /// The tail of the file's partial last page (logical page `index`) needs the page opened,
    /// and no keys are attached.
    TailNeedsKeys {
        dataset: u64,
        object: u64,
        index: u64,
    },
}

impl NamespaceReport {
    /// No finding, and every check made.
    pub fn is_clean(&self) -> bool {
        self.findings.is_empty() && self.not_checked.is_empty()
    }
}

/// One dataset's records, read whole for the scrub.
struct DatasetRecords {
    root_object: u64,
    objects: BTreeMap<u64, ObjectInfo>,
    /// (parent, name) -> (child, epoch).
    entries: Vec<(u64, Vec<u8>, u64, u64)>,
    /// (object, extent).
    extents: Vec<(u64, Extent)>,
}

/// The structural scrub (host and administrative use) of a mounted volume's current
/// generation: reads every directory, data and security record and checks that objects, child
/// entries and parent IDs agree, that every object reaches its dataset's root folder within
/// [`MAX_FOLDER_DEPTH`], that no live incarnation is fenced, and that class records match
/// datasets. It reads the whole namespace into memory. A record tag, version or flag it does
/// not know is refused as incompatible ([`ObjectError::Unsupported`]); other unreadable records
/// are [`ObjectError::Corrupt`]. Disagreements are reported, not returned as errors.
///
/// It takes the volume, not its trees (#546 review: a scrub given only trees could not tell an
/// encrypted volume whose key records are all gone from a clean plain one), so it knows the
/// feature words and the keys: on a volume with feature bit 0 every extent must have exactly
/// one key record and every key record an extent ([`NamespaceFinding::MissingKey`],
/// [`NamespaceFinding::StrayKey`]), each key record's epoch must be the volume record's current
/// key epoch or the next one (a rotation in progress, [`NamespaceFinding::KeyEpochOutOfRange`]),
/// and the tail check of a file's last page opens the page first, so it needs the attached keys
/// (without them it is refused with [`ObjectError::Unsupported`]). On a volume without the bit
/// a key record is refused as incompatible, and so is an alias record on one without feature
/// bit 3 (#706).
pub fn check_volume_namespace<D: BlockDevice>(
    volume: &mut Volume<D>,
) -> Result<NamespaceReport, ObjectError> {
    let directory = volume.directory()?;
    let security = volume.security()?;
    let generation = volume.generation();
    let fixed_aliases = volume.selector().features.incompatible & INCOMPAT_FIXED_ALIASES != 0;
    let (mut pages, sealing) = volume.sealed_reader()?;
    check_sealed_namespace(
        &mut pages,
        directory,
        security,
        generation,
        fixed_aliases,
        &sealing,
    )
}

impl<D: BlockDevice> RecoveryInspection<D> {
    /// The structural scrub of the inspected generation (#546 re-review): administrative
    /// recovery's view of a volume that normal mount refuses, read-only. It is
    /// [`check_volume_namespace`] with the sealing mode taken from the inspection's selector and
    /// no keys, so on an encrypted volume the checks that need a page opened (the tail check of
    /// a partial last page) are listed in [`NamespaceReport::not_checked`], never reported clean
    /// and never failing the scrub; key pairing and key epochs need no key and are checked.
    pub fn check_namespace(&mut self) -> Result<NamespaceReport, ObjectError> {
        check_volume_namespace(self.inspected())
    }
}

fn check_sealed_namespace(
    store: &mut dyn PageStore,
    directory: BTree,
    security: BTree,
    generation: u64,
    fixed_aliases: bool,
    sealing: &Sealing<'_>,
) -> Result<NamespaceReport, ObjectError> {
    let mut report = NamespaceReport::default();
    let mut datasets: BTreeMap<u64, DatasetRecords> = BTreeMap::new();
    let mut cursor = directory.range(store, Bound::Unbounded, Bound::Unbounded)?;
    let mut roots = Vec::new();
    while let Some(record) = cursor.next(store)? {
        if record.key.first() != Some(&DIRECTORY_DATASET_TAG) {
            return Err(ObjectError::Unsupported);
        }
        if record.value.first() != Some(&RECORD_VERSION) {
            return Err(ObjectError::Unsupported);
        }
        let (dataset, root) = decode_directory_record(&record.key, &record.value)?;
        let root_object = read_u64(&record.value, 1 + PAGE_REF_BYTES)?;
        roots.push((dataset, root, root_object));
    }
    for (dataset, root, root_object) in roots {
        report.datasets += 1;
        let data = BTree::open(data_identity(dataset)?, root)?;
        let mut records = DatasetRecords {
            root_object,
            objects: BTreeMap::new(),
            entries: Vec::new(),
            extents: Vec::new(),
        };
        let mut cursor = data.range(store, Bound::Unbounded, Bound::Unbounded)?;
        while let Some(record) = cursor.next(store)? {
            match record.key.first() {
                Some(&DATA_OBJECT_TAG) => {
                    if record.key.len() != OBJECT_KEY_BYTES {
                        return Err(ObjectError::Corrupt);
                    }
                    let id = u64::from_be_bytes(read_array(&record.key, 1)?);
                    let info = decode_object(dataset, id, &record.value, generation)?;
                    records.objects.insert(id, info);
                    report.objects += 1;
                }
                Some(&DATA_CHILD_TAG) => {
                    let parent = u64::from_be_bytes(read_array(&record.key, 1)?);
                    let name = record.key.get(9..).unwrap_or_default().to_vec();
                    let (child, epoch) = decode_child(&record.value)?;
                    records.entries.push((parent, name, child, epoch));
                    report.entries += 1;
                }
                Some(&DATA_EXTENT_TAG) => {
                    records
                        .extents
                        .push(decode_extent(&record.key, &record.value)?);
                }
                _ => return Err(ObjectError::Unsupported),
            }
        }
        datasets.insert(dataset, records);
    }

    // The security tree: the volume record, classes and tombstones are read; the other
    // tags section 4 defines belong to later issues and are only counted as known.
    let mut record_found = None;
    let mut classes = PageSet::new();
    let mut fences = BTreeSet::new();
    let mut orphans: BTreeMap<(u64, u64), Orphan> = BTreeMap::new();
    // (dataset, extent ID) -> the key epoch that wrapped it (#546).
    let mut keyed: BTreeMap<(u64, u64), u32> = BTreeMap::new();
    let mut aliases = Vec::new();
    // (dataset, object, epoch) -> the fixed ID its reverse alias record names (#706).
    let mut reverse = BTreeMap::new();
    let mut cursor = security.range(store, Bound::Unbounded, Bound::Unbounded)?;
    while let Some(record) = cursor.next(store)? {
        match record.key.first().copied() {
            Some(SECURITY_KEY_TAG) => {
                if !sealing.encrypted {
                    return Err(ObjectError::Unsupported);
                }
                let at = decode_key_record_key(&record.key).ok_or(ObjectError::Corrupt)?;
                let key_record = decode_key_record(&record.value)?;
                keyed.insert(at, key_record.wrapped.epoch);
            }
            Some(VOLUME_RECORD_TAG) => {
                if record.key != VOLUME_RECORD_KEY {
                    return Err(ObjectError::Corrupt);
                }
                if record.value.first() != Some(&RECORD_VERSION) {
                    return Err(ObjectError::Unsupported);
                }
                record_found = Some(VolumeRecord::decode(&record.value)?);
            }
            Some(SECURITY_CLASS_TAG) => {
                if record.key.len() != CLASS_KEY_BYTES {
                    return Err(ObjectError::Corrupt);
                }
                decode_class(&record.value)?;
                classes.insert(u64::from_be_bytes(read_array(&record.key, 1)?));
            }
            Some(SECURITY_TOMBSTONE_TAG) => {
                if record.key.len() != TOMBSTONE_KEY_BYTES {
                    return Err(ObjectError::Corrupt);
                }
                decode_tombstone(&record.value)?;
                fences.insert((
                    u64::from_be_bytes(read_array(&record.key, 1)?),
                    u64::from_be_bytes(read_array(&record.key, 9)?),
                    u64::from_be_bytes(read_array(&record.key, 17)?),
                ));
                report.tombstones += 1;
            }
            Some(SECURITY_ORPHAN_TAG) => {
                let orphan = decode_orphan_record(&record.key, &record.value)?;
                // Two records for one object (both kinds, or two sessions'): inconsistent.
                if orphans
                    .insert((orphan.dataset, orphan.object), orphan)
                    .is_some()
                {
                    report.findings.push(NamespaceFinding::OrphanMismatch {
                        dataset: orphan.dataset,
                        object: orphan.object,
                    });
                }
            }
            Some(SECURITY_ALIAS_TAG) => {
                if !fixed_aliases {
                    return Err(ObjectError::Unsupported);
                }
                match decode_alias_record(&record.key, &record.value)? {
                    AliasRecord::Forward(alias) => aliases.push(alias),
                    AliasRecord::Reverse {
                        dataset,
                        object,
                        epoch,
                        fixed,
                    } => {
                        reverse.insert((dataset, object, epoch), fixed);
                    }
                }
            }
            Some(tag) if tag != 0 && tag <= LAST_DEFINED_SECURITY_TAG => {}
            _ => return Err(ObjectError::Unsupported),
        }
    }
    let volume = record_found.ok_or(ObjectError::Corrupt)?;

    for dataset in classes.iter() {
        if !datasets.contains_key(dataset) {
            report
                .findings
                .push(NamespaceFinding::ClassMismatch { dataset: *dataset });
        }
    }
    for (&(dataset, object), orphan) in &orphans {
        let names_a_file = datasets
            .get(&dataset)
            .and_then(|records| records.objects.get(&object))
            .is_some_and(|info| info.kind == ObjectKind::File && info.epoch == orphan.epoch);
        if !names_a_file {
            report
                .findings
                .push(NamespaceFinding::OrphanMismatch { dataset, object });
        }
    }
    for &(dataset, id, _) in &fences {
        if id >= OBJECT_ID_BASE && id - OBJECT_ID_BASE > volume.object_epoch_high_water {
            report.findings.push(NamespaceFinding::AboveHighWater {
                dataset,
                object: id,
            });
        }
    }
    check_aliases(
        &aliases,
        &reverse,
        &datasets,
        &fences,
        &orphans,
        generation,
        &mut report.findings,
    );
    // Extent ID -> its first (dataset, object, index): extent IDs are volume-wide (#543).
    let mut extent_owners = BTreeMap::new();
    // (dataset, extent ID) of key records already matched to an extent (#546).
    let mut matched = BTreeSet::new();
    for (&dataset, records) in &datasets {
        if !classes.contains(&dataset) {
            report
                .findings
                .push(NamespaceFinding::ClassMismatch { dataset });
        }
        check_dataset(
            dataset,
            records,
            &fences,
            &orphans,
            &volume,
            &mut report.findings,
        );
        check_extents(
            store,
            sealing,
            &security,
            dataset,
            &records.objects,
            &records.extents,
            generation,
            &mut extent_owners,
            &mut report.findings,
            &mut report.not_checked,
        )?;
        if sealing.encrypted {
            for (object, extent) in &records.extents {
                match keyed.remove(&(dataset, extent.id)) {
                    // A second extent of one ID (already `DuplicateExtentId`) matched its key.
                    None if matched.contains(&(dataset, extent.id)) => {}
                    None => report.findings.push(NamespaceFinding::MissingKey {
                        dataset,
                        object: *object,
                        index: extent.index,
                    }),
                    // The current epoch, or the next one while a rotation is under way.
                    Some(epoch)
                        if epoch != volume.key_epoch
                            && Some(epoch) != volume.key_epoch.checked_add(1) =>
                    {
                        report.findings.push(NamespaceFinding::KeyEpochOutOfRange {
                            dataset,
                            extent: extent.id,
                            epoch,
                        })
                    }
                    Some(_) => {}
                }
                matched.insert((dataset, extent.id));
            }
        }
    }
    // Key records no extent of their dataset names (#546). A duplicate extent ID already
    // reported above leaves its record matched once.
    for (dataset, extent) in keyed.keys() {
        report.findings.push(NamespaceFinding::StrayKey {
            dataset: *dataset,
            extent: *extent,
        });
    }
    Ok(report)
}

/// The scrub's checks of the alias records (#706): everything a lookup calls damage that decodes.
fn check_aliases(
    aliases: &[Alias],
    reverse: &BTreeMap<(u64, u64, u64), u64>,
    datasets: &BTreeMap<u64, DatasetRecords>,
    fences: &BTreeSet<(u64, u64, u64)>,
    orphans: &BTreeMap<(u64, u64), Orphan>,
    generation: u64,
    findings: &mut Vec<NamespaceFinding>,
) {
    let mut paired = BTreeSet::new();
    let mut mismatched = BTreeSet::new();
    for alias in aliases {
        let fixed = alias.fixed;
        let target = (alias.dataset, alias.object, alias.epoch);
        if reverse.get(&target) == Some(&fixed) {
            paired.insert(target);
        } else {
            mismatched.insert(fixed);
        }
        if alias.created > generation {
            findings.push(NamespaceFinding::AliasAfterGeneration { fixed });
        }
        let found = datasets.get(&alias.dataset).and_then(|records| {
            let info = records.objects.get(&alias.object)?;
            (info.epoch == alias.epoch && info.kind == alias.kind).then_some((records, info))
        });
        let Some((records, info)) = found else {
            findings.push(NamespaceFinding::AliasDangling { fixed });
            continue;
        };
        let mut fenced = false;
        let mut hidden = orphans
            .get(&(alias.dataset, alias.object))
            .is_some_and(|orphan| orphan.epoch == alias.epoch);
        // The walk up to the root folder, as a lookup makes it.
        let mut at = info;
        let mut depth = 0;
        loop {
            fenced |= fences.contains(&(alias.dataset, at.id, at.epoch));
            if at.parent == 0 {
                hidden |= at.id != records.root_object;
                break;
            }
            // The entries are in key order: by parent, then by name.
            let named = records
                .entries
                .binary_search_by(|(parent, name, _, _)| {
                    (*parent, name.as_slice()).cmp(&(at.parent, at.name.as_slice()))
                })
                .ok()
                .and_then(|index| records.entries.get(index))
                .is_some_and(|(_, _, child, epoch)| (*child, *epoch) == (at.id, at.epoch));
            match records.objects.get(&at.parent) {
                Some(up) if named && up.kind == ObjectKind::Folder && depth < MAX_FOLDER_DEPTH => {
                    at = up;
                    depth += 1;
                }
                _ => {
                    hidden = true;
                    break;
                }
            }
        }
        if fenced {
            findings.push(NamespaceFinding::AliasFenced { fixed });
        }
        if hidden {
            findings.push(NamespaceFinding::AliasHidden { fixed });
        }
    }
    mismatched.extend(
        reverse
            .iter()
            .filter(|(target, _)| !paired.contains(*target))
            .map(|(_, fixed)| *fixed),
    );
    for fixed in mismatched {
        findings.push(NamespaceFinding::AliasMismatch { fixed });
    }
}

fn check_dataset(
    dataset: u64,
    records: &DatasetRecords,
    fences: &BTreeSet<(u64, u64, u64)>,
    orphans: &BTreeMap<(u64, u64), Orphan>,
    volume: &VolumeRecord,
    findings: &mut Vec<NamespaceFinding>,
) {
    let objects = &records.objects;
    match objects.get(&records.root_object) {
        Some(root) if root.parent == 0 => {}
        _ => findings.push(NamespaceFinding::BadRoot {
            dataset,
            object: records.root_object,
        }),
    }
    let mut named = PageSet::new();
    for (parent, name, child, epoch) in &records.entries {
        let parent_is_folder = objects
            .get(parent)
            .is_some_and(|info| info.kind == ObjectKind::Folder);
        let Some(info) = objects.get(child).filter(|_| parent_is_folder) else {
            findings.push(NamespaceFinding::OrphanChild {
                dataset,
                parent: *parent,
                name: name.clone(),
            });
            continue;
        };
        if info.parent != *parent {
            findings.push(NamespaceFinding::WrongParent {
                dataset,
                object: *child,
                recorded_parent: info.parent,
                entry_parent: *parent,
            });
        } else if info.name != *name || info.epoch != *epoch {
            findings.push(NamespaceFinding::EntryMismatch {
                dataset,
                parent: *parent,
                name: name.clone(),
            });
        } else {
            named.insert(*child);
        }
    }
    for (id, info) in objects {
        let fenced = fences.contains(&(dataset, *id, info.epoch));
        // An object with an orphan record has no entry by design (#545): a kind 1 record's
        // hidden object is fenced and kept only for cleanup, so a fenced live record is
        // accepted exactly when such a record names its incarnation.
        let orphan = orphans
            .get(&(dataset, *id))
            .filter(|orphan| orphan.epoch == info.epoch);
        let unlinked = orphan.is_some_and(|orphan| orphan.kind == OrphanKind::Unlinked);
        if fenced && !unlinked {
            findings.push(NamespaceFinding::FencedLive {
                dataset,
                object: *id,
            });
        }
        if unlinked && !fenced {
            findings.push(NamespaceFinding::UnfencedOrphan {
                dataset,
                object: *id,
            });
        }
        if orphan.is_some() {
            if named.contains(id) {
                findings.push(NamespaceFinding::NamedOrphan {
                    dataset,
                    object: *id,
                });
            }
            if *id >= OBJECT_ID_BASE && *id - OBJECT_ID_BASE > volume.object_epoch_high_water {
                findings.push(NamespaceFinding::AboveHighWater {
                    dataset,
                    object: *id,
                });
            }
            // No entry, and its folder may be gone: nothing else to walk.
            continue;
        }
        if *id >= OBJECT_ID_BASE && *id - OBJECT_ID_BASE > volume.object_epoch_high_water {
            findings.push(NamespaceFinding::AboveHighWater {
                dataset,
                object: *id,
            });
        }
        if info.parent == 0 {
            if *id != records.root_object {
                findings.push(NamespaceFinding::BadRoot {
                    dataset,
                    object: *id,
                });
            }
            continue;
        }
        if objects
            .get(&info.parent)
            .is_none_or(|parent| parent.kind != ObjectKind::Folder)
        {
            findings.push(NamespaceFinding::BadParent {
                dataset,
                object: *id,
            });
        }
        if !named.contains(id) {
            findings.push(NamespaceFinding::MissingEntry {
                dataset,
                object: *id,
            });
        }
        // The walk up must reach the root folder within the depth limit.
        let mut at = info.parent;
        let mut depth = 1;
        while at != records.root_object {
            match objects.get(&at) {
                Some(up) if depth < MAX_FOLDER_DEPTH && up.parent != 0 => {
                    at = up.parent;
                    depth += 1;
                }
                _ => {
                    findings.push(NamespaceFinding::Unreachable {
                        dataset,
                        object: *id,
                    });
                    break;
                }
            }
        }
    }
    for (object, extent) in &records.extents {
        if orphans
            .get(&(dataset, *object))
            .is_some_and(|orphan| below_cursor(orphan, extent))
        {
            findings.push(NamespaceFinding::ExtentBelowCursor {
                dataset,
                object: *object,
                index: extent.index,
            });
        }
        match objects.get(object) {
            Some(info) if info.kind == ObjectKind::File => {
                if extent.index >= pages_for(info.length) {
                    findings.push(NamespaceFinding::ExtentPastLength {
                        dataset,
                        object: *object,
                        index: extent.index,
                    });
                }
            }
            _ => findings.push(NamespaceFinding::StrayExtent {
                dataset,
                object: *object,
            }),
        }
        if extent.id > volume.extent_id_high_water {
            findings.push(NamespaceFinding::ExtentAboveHighWater {
                dataset,
                object: *object,
                index: extent.index,
            });
        }
    }
}

const _: () = assert!(DIRECTORY_VALUE_BYTES == 1 + PAGE_REF_BYTES + 16);
// Keys fit the tree: the longest child key is 9 + 255 bytes.
const _: () = assert!(9 + MAX_NAME_BYTES <= super::tree::MAX_KEY_BYTES);
const _: () = assert!(OBJECT_VALUE_FIXED_BYTES + MAX_NAME_BYTES <= super::tree::MAX_VALUE_BYTES);
const _: () = assert!(OBJECT_ID_BASE + MAX_OBJECT_EPOCH == u64::MAX - 1);
