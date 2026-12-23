//! Offline migration from store v4 to a SlateFS volume (FS3, #548): `docs/SLATEFS-CORE.md`
//! section 8 and the #548 entry of its amendment log.
//!
//! This module knows the v4 store and the native ABI's fixed IDs, so it lives outside the
//! SlateFS engine (`slatefs/`, which names neither) and uses only the engine's public API,
//! including the identity-keeping [`ObjectWriter::import_object`]. Both exist only with the
//! store's `slatefs-migration` feature, which the storage service does not turn on; so does
//! this module's one extra dependency, `sha2`, for the manifest's digests (owner decision:
//! not in the extent crypto crate).
//!
//! **Source.** The v4 device is read through the existing validating reader
//! ([`ObjectStore::mount`]) behind a [`SourceOverlay`]: every read goes to the source, every
//! write lands in memory, and a flush does nothing, so the source receives reads and nothing
//! else, and may be attached read-only. The existing conversions run on the overlay: a
//! version 3 store's mount-time commit and the pre-#509 home conversion
//! ([`migrate_home_tables`]). Unknown, blank or corrupt input is refused by that reader
//! before anything is planned; nothing formats.
//!
//! **Plan.** Every v4 object is mapped by section 8's table, or listed as skipped with its
//! reason; nothing is dropped unlisted, and every skip blocks activation. An entry object
//! of a known table directory that no live slot names is still reachable in v4 (a
//! directory capability covers its whole ID range, `directory::covers`), so it is copied
//! into its directory's dataset or folder as `recovered-<hex id>`, as the home conversion
//! recovers. Names are normalised to NFC by the caller's [`MigrationNames`] and the result
//! checked: UTF-8, the engine's structural rules, NFC by the target's own check, and a fixed
//! point of the normaliser. A name that fails, two names one folder would hold after
//! normalisation, a table directory that does not decode and a tree ID that is not
//! `TREE_ID_BASE + epoch` are each a [`Conflict`]: the migration is refused before the target
//! is written. Nothing is renamed to make room.
//!
//! **Target.** A separately provisioned, explicitly formatted, empty volume (a second
//! device). The first commit raises the object-epoch high-water over every epoch the source
//! issued; tree objects then keep their v4 ID and epoch, and everything else (dataset roots,
//! table entries, recovered entries, `/tmp` objects, the folders this migration makes) gets a
//! new ID above it. Every revision is the import's generation: a baseline, not history. A
//! failure after the first commit leaves a partial target, which must be formatted again.
//!
//! **Verification.** [`verify`] reads the target back against the [`Manifest`]: exactly the
//! manifest's datasets and, in each, exactly its objects; every dataset's class and owner;
//! every object's identity, kind, parent, name, length and SHA-256; every folder's exact set
//! of children; the high-water; the structural scrub and the page scrub. [`migrate`] returns
//! only after it passes.
//!
//! **Space for session ends and deletes** (#722, #723). Last, [`verify`] requires the target
//! to hold what the storage service's client commits keep: the session-end reserve and, on
//! targets of 64 MiB and up, the pages only deletes may use ([`target_space`]: the engine's own
//! calculation, at the service's own temporary limit). The migration's commits keep neither, so
//! a source can fit and still fail here ([`MigrationError::BelowSessionEndReserve`], with the
//! figures). The target then holds the full import: no verdict exists for it, a second
//! migration refuses it and [`verify`] keeps failing on it. Nothing on the disk marks it, as
//! for any refused target (**Activation**, below): mounted by the storage service regardless,
//! it is served, with the service's notice when it is below the session-end reserve itself (one
//! short of the pages for deletes alone gets no notice).
//!
//! **Activation.** This migration writes neither the engine's security aliases (tag 0x06, #706;
//! writing them is #554's) nor grant records (tag 0x09), which have no production API. Every
//! [`Blocker`] is data; [`Activation::Ready`] carries a [`Verified`] token that only [`migrate`] and a successful
//! [`verify`] can make. **The verdict is advisory**: nothing durable on the target records
//! it, so a caller can ignore it and mount the target anyway, refused, partial or never
//! verified. Until a durable verified-cutover marker exists (#554), the cutover must refuse
//! for production use any volume without that marker.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::vec::Vec;
use core::fmt::{self, Write as _};
use core::ops::Bound;

use clean_slate_block::{BlockDevice, BlockGeometry, BlockIoError};
use clean_slate_native_abi::apps::APPS_DIRECTORY_ID;
use clean_slate_native_abi::directory::{
    app_state_directory_id, app_state_directory_of, entry_object_id, DirectoryTable,
    APP_STATE_DIRECTORY_BASE, DIRECTORY_MAX_ENTRIES, DIRECTORY_TABLE_BYTES, DOCUMENTS_DIRECTORY_ID,
    DOCUMENTS_FOLDER_NAME, FOLDER_DIRECTORIES, HOME_DIRECTORY_ID, STORAGE_PROBE_FOLDER_ID,
};
use clean_slate_service_fixtures::audit_service::AUDIT_STORE_DIRECTORY_ID;
use clean_slate_service_fixtures::storage_probe::STORAGE_PROBE_DIRECTORY_ID;
use sha2::{Digest, Sha256};

use crate::home_migration::migrate_home_tables;
use crate::service::resolve_folder_directory;
use crate::slatefs::{
    check_volume_namespace, client_commit_space, commit_objects, read_objects, BTree, DatasetClass,
    NameCheck, ObjectError, ObjectInfo, ObjectKind, ObjectWriter, PageRef, Scope, SessionEndSpace,
    SlateError, TreeId, TreeIdentity, Volume, DATA_OBJECT_TAG, DIRECTORY_DATASET_TAG, MAX_IO_BYTES,
    MAX_LIST_ENTRIES, MAX_NAME_BYTES, PAGE_REF_BYTES,
};
use crate::{
    ObjectKind as V4Kind, ObjectStore, StoreError, ROOT_FOLDER_ID, SLATEFS_SERVICE_MAX_TEMPORARIES,
    TREE_ID_BASE,
};

/// The Linux personality's `/tmp` objects (#101): `LINUX_TMP_OBJECT_ID_BASE` and
/// `LINUX_TMP_MAX_FILES` in the kernel's `linux_fs/object_backend.rs`, which the store does
/// not link.
pub const LINUX_TMP_FIRST_ID: u64 = 0x004C_0000;
/// How many `/tmp` objects there are.
pub const LINUX_TMP_OBJECTS: u64 = 4;
/// The folder the `/tmp` objects move to, in their own scratch dataset.
pub const TMP_FOLDER_NAME: &[u8] = b"tmp";
/// The folder the storage probe's table directory's files move to, in the probe's scratch
/// dataset, beside the probe's own folder (which keeps its v4 name, `storage-probe`).
pub const PROBE_TABLE_FOLDER_NAME: &[u8] = b"storage-probe-table";
/// Most object creations and imports in one transaction.
const IMPORTS_PER_TRANSACTION: usize = 16;
/// Most payload pages written in one transaction (the engine allows 64).
const PAGES_PER_TRANSACTION: u64 = 48;
const PAGE_BYTES: u64 = 4096;

/// SHA-256 of `bytes` (FIPS 180-4): the manifest's digest of each object.
pub fn manifest_digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// The names a migration writes: the target's NFC check, and the normaliser that makes a
/// legacy name NFC (the names crate's runtime normaliser, #535; the store links no Unicode
/// tables of its own). The migration does not trust the normaliser: its output must be
/// UTF-8, pass the engine's structural rules and [`NameCheck::is_nfc`], and normalise to
/// itself.
pub trait MigrationNames: NameCheck {
    /// `raw` in NFC, or `None` when it cannot be a SlateFS name (not UTF-8, empty or too
    /// long after normalisation, `.` or `..`, or holding NUL or `/`).
    fn normalise(&self, raw: &[u8]) -> Option<Vec<u8>>;
}

/// `raw` normalised and checked (see [`MigrationNames`]), or `None`.
fn normalised(names: &dyn MigrationNames, raw: &[u8]) -> Option<Vec<u8>> {
    let name = names.normalise(raw)?;
    let text = core::str::from_utf8(&name).ok()?;
    let structural = !name.is_empty()
        && name.len() <= MAX_NAME_BYTES
        && text != "."
        && text != ".."
        && !name.iter().any(|&byte| byte == 0 || byte == b'/');
    (structural && names.is_nfc(text) && names.normalise(&name).as_deref() == Some(&name[..]))
        .then_some(name)
}

/// The source device as the migration's v4 reader sees it: reads go to the source, writes
/// stay in memory and win over the source's blocks on later reads, and a flush does
/// nothing. The source itself is only ever read, so it may be read-only: the overlay
/// reports the source's geometry as writable, since its writes never reach the source.
pub struct SourceOverlay<'s, D> {
    source: &'s mut D,
    geometry: BlockGeometry,
    written: BTreeMap<u64, Vec<u8>>,
}

impl<'s, D: BlockDevice> SourceOverlay<'s, D> {
    /// Refused ([`StoreError::UnsupportedGeometry`]) when the source's geometry cannot be
    /// restated as a writable one: never a silent fallback to a read-only overlay.
    pub fn new(source: &'s mut D) -> Result<Self, StoreError> {
        let source_geometry = source.geometry();
        let geometry = BlockGeometry::new(
            source_geometry.device_id(),
            source_geometry.logical_block_size(),
            source_geometry.block_count(),
            source_geometry.max_transfer_blocks(),
            false,
        )
        .map_err(|_| StoreError::UnsupportedGeometry {
            logical_block_size: source_geometry.logical_block_size(),
            block_count: source_geometry.block_count(),
        })?;
        Ok(Self {
            source,
            geometry,
            written: BTreeMap::new(),
        })
    }

    /// Blocks written to the overlay (never to the source).
    pub fn overlay_blocks(&self) -> usize {
        self.written.len()
    }

    fn block_bytes(&self) -> usize {
        usize::try_from(self.geometry.logical_block_size()).unwrap_or(usize::MAX)
    }
}

impl<D: BlockDevice> BlockDevice for SourceOverlay<'_, D> {
    fn geometry(&self) -> BlockGeometry {
        self.geometry
    }

    fn read_blocks(
        &mut self,
        lba: u64,
        blocks: u32,
        buffer: &mut [u8],
    ) -> Result<(), BlockIoError> {
        self.source.read_blocks(lba, blocks, buffer)?;
        let size = self.block_bytes();
        for (index, chunk) in buffer.chunks_mut(size).enumerate() {
            if let Some(block) = self.written.get(&(lba + index as u64)) {
                chunk.copy_from_slice(block);
            }
        }
        Ok(())
    }

    fn write_blocks(&mut self, lba: u64, blocks: u32, buffer: &[u8]) -> Result<(), BlockIoError> {
        self.geometry.validate_write(lba, blocks, buffer.len())?;
        let size = self.block_bytes();
        for (index, chunk) in buffer.chunks(size).enumerate() {
            self.written.insert(lba + index as u64, chunk.to_vec());
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), BlockIoError> {
        Ok(())
    }
}

/// Why a migration was refused before the target was written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Conflict {
    /// A name with no valid NFC form, or one the normaliser got wrong.
    MalformedName { source: u64, name: Vec<u8> },
    /// Two source objects one target folder would hold under the same NFC name.
    NameCollision {
        first: u64,
        second: u64,
        name: Vec<u8>,
    },
    /// A table directory in a range this migration maps that does not decode.
    MalformedTable { table: u64 },
    /// A tree object whose ID is not `TREE_ID_BASE + epoch`, so its identity cannot be kept.
    IdentityNotPreservable { source: u64, epoch: u64 },
}

/// A migration that did not complete.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MigrationError {
    /// The v4 reader refused the source (blank, unknown, corrupt or unreadable). Nothing was
    /// written anywhere.
    Source(StoreError),
    /// The source cannot be mapped without guessing. Nothing was written anywhere.
    Conflicts(Vec<Conflict>),
    /// The target is not an empty, freshly formatted volume. Nothing was written.
    TargetNotEmpty,
    /// The target is encrypted (feature bit 0, #546) and has no keys attached, so no file's
    /// bytes could be written or verified. Nothing was written.
    TargetKeysMissing,
    /// The target failed, on a read before anything was written or on any later step: it may
    /// hold a partial import (its high-water already raised, so a second migration refuses it)
    /// and must then be formatted again. The source is untouched.
    Target(ObjectError),
    /// The target refused a commit for space before the whole source was copied (#722). The
    /// figures are those its last commit left ([`target_space`]), not a measure of what is
    /// missing: the space may even meet the requirement here, because the refused commit's own
    /// needs and the rest of the source are not in them. How much more the source needs is not
    /// known. The target must be formatted again, larger; the source is untouched. (The engine
    /// gives the same error when a volume's object or extent IDs run out.)
    OutOfSpace(SessionEndSpace),
    /// The whole source was copied and reads back as the manifest records, but the target is
    /// left with less space than session ends (#722) and deletes (#723) need: these are the
    /// figures ([`target_space`]). No verdict is given. The target holds the full import, a
    /// second migration refuses it ([`MigrationError::TargetNotEmpty`]) and [`verify`] keeps
    /// failing on it; it must be formatted again, larger. The source is untouched.
    BelowSessionEndReserve(SessionEndSpace),
    /// The target does not hold what the manifest records.
    Verification(VerifyFailure),
}

impl fmt::Display for MigrationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Source(error) => write!(
                f,
                "migration failed: the source was refused ({error:?}); nothing was written"
            ),
            Self::Conflicts(conflicts) => write!(
                f,
                "migration failed: {} conflicts in the source; nothing was written",
                conflicts.len()
            ),
            Self::TargetNotEmpty => f.write_str(
                "migration failed: the target is not an empty volume; nothing was written",
            ),
            Self::TargetKeysMissing => f.write_str(
                "migration failed: the target is encrypted and has no keys attached; nothing \
                 was written",
            ),
            Self::Target(error) => write!(
                f,
                "migration failed: the target failed ({error:?}). It may hold a partial import, \
                 and must then be formatted again. The source is unchanged"
            ),
            Self::OutOfSpace(space) => write!(
                f,
                "migration failed: the target ran out of space before the whole source was \
                 copied. At its last commit {} pages were available; {} are required for session \
                 ends and deletes after the copy. The next part of the source did not fit in the \
                 space the volume can give to new data; how much larger the target must be is \
                 not known. The target must be formatted again, larger. The source is unchanged",
                space.available, space.required
            ),
            Self::BelowSessionEndReserve(space) => write!(
                f,
                "migration failed: the source fits on the target but leaves too little space \
                 for session ends and deletes: {} pages available, {} required, {} short. \
                 The target must not be used and must be formatted again, larger. The source is \
                 unchanged",
                space.available,
                space.required,
                space.shortfall()
            ),
            Self::Verification(failure) => write!(
                f,
                "migration failed: the target does not hold what was copied ({}; source object \
                 {:#x}, target object {:#x}). The source is unchanged",
                failure.check, failure.source_id, failure.target_id
            ),
        }
    }
}

/// `target`'s space against what session ends and deletes will need when the storage service
/// serves it: the bound of its client commits ([`client_commit_space`]: from 64 MiB up,
/// `DELETE_ONLY_PAGES` more than the service's start notice asks for), at the service's own
/// temporary limit ([`SLATEFS_SERVICE_MAX_TEMPORARIES`]). What [`verify`] requires to be met.
pub fn target_space<T: BlockDevice>(target: &Volume<T>) -> SessionEndSpace {
    client_commit_space(target.allocator(), SLATEFS_SERVICE_MAX_TEMPORARIES)
}

/// Why a migrated target may not become the active store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Blocker {
    /// Fixed IDs need security aliases (tag 0x06, #706), which this migration does not write yet.
    AliasesUnsupported { aliases: usize },
    /// App state needs folder grants (tag 0x09, reserved), which have no production API.
    FolderGrantsUnsupported { apps: Vec<u32> },
    /// Source objects nobody is known to own (not migrated).
    UnknownOwnership { sources: Vec<u64> },
    /// Source objects not migrated for another reason (a retired home table): their bytes
    /// are not on the target.
    NotMigrated { sources: Vec<u64> },
    /// App state of manifest row 0: its dataset's attested owner would be 0, the value the
    /// user, scratch, audit and system datasets carry.
    AppOwnerZero,
    /// Table entries whose v4 object held bytes past the entry's recorded length: those
    /// bytes are not on the target ([`ManifestEntry::dropped_tail`]).
    DroppedTails { sources: Vec<u64> },
}

/// Proof that the verdict came from [`migrate`] or a successful [`verify`]: it cannot be
/// made anywhere else.
/// Not `Clone`: one verification's token cannot be copied to stand for another's.
#[derive(Debug, PartialEq, Eq)]
pub struct Verified(());

/// Whether the target may be activated. Advisory only: see the module notes.
#[derive(Debug, PartialEq, Eq)]
pub enum Activation {
    Ready(Verified),
    Refused(Vec<Blocker>),
}

impl Activation {
    pub fn is_ready(&self) -> bool {
        matches!(self, Self::Ready(_))
    }
}

/// What a dataset of the target holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DatasetRole {
    /// Home and Documents (#509).
    User,
    /// The Linux `/tmp` objects.
    Tmp,
    /// The storage probe's folder and its table directory.
    Probe,
    /// The audit store's table directory.
    Audit,
    /// The apps folder (#447).
    Apps,
    /// One app's state table directory (#464), by manifest row id.
    AppState(u32),
}

impl DatasetRole {
    /// The class and attested owner this migration gives the dataset.
    pub const fn class(self) -> (DatasetClass, u64) {
        match self {
            Self::User => (DatasetClass::User, 0),
            Self::Tmp | Self::Probe => (DatasetClass::Scratch, 0),
            Self::Audit => (DatasetClass::Audit, 0),
            Self::Apps => (DatasetClass::System, 0),
            Self::AppState(app) => (DatasetClass::App, app as u64),
        }
    }
}

/// Where a migrated object came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    /// A v4 folder or file of the tree (#463): its ID and epoch are kept.
    Tree,
    /// A v4 object created by fixed ID (a `/tmp` object): a new ID.
    Fixed,
    /// Entry `slot` of v4 table directory `table`: a new ID.
    TableEntry { table: u64, slot: u8 },
    /// An entry object of v4 table directory `table` that no live slot names (or whose
    /// table is absent), copied whole as `recovered-<hex id>`: a new ID.
    Recovered { table: u64 },
    /// A table directory that became a folder (the probe's; source epoch 0 when the table
    /// object is absent): a new ID.
    Table,
    /// A folder this migration made (`tmp`): no source object.
    Made,
}

/// One dataset of the target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DatasetEntry {
    pub role: DatasetRole,
    pub dataset: u64,
    pub epoch: u64,
    pub class: DatasetClass,
    pub owner: u64,
}

/// One migrated object: original to target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestEntry {
    /// The v4 object (0 for [`Origin::Made`]; for a named table entry whose object was never
    /// written, the entry object's ID with epoch 0).
    pub source_id: u64,
    pub source_epoch: u64,
    pub origin: Origin,
    pub dataset: u64,
    pub target_id: u64,
    pub target_epoch: u64,
    /// The target parent folder.
    pub parent: u64,
    pub kind: ObjectKind,
    /// NFC.
    pub name: Vec<u8>,
    pub size: u64,
    /// SHA-256 of the bytes (of no bytes for a folder).
    pub sha256: [u8; 32],
    /// Bytes of the v4 object past its table entry's recorded length, which are not copied
    /// (the home conversion's length rule) but were readable in v4 by the entry's ID. Any
    /// non-zero tail blocks activation.
    pub dropped_tail: u64,
}

/// A fixed ID and what it resolves to on the target. Recorded here only: the migration writes no
/// alias record yet ([`Blocker::AliasesUnsupported`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Alias {
    pub fixed: u64,
    pub dataset: u64,
    pub target_id: u64,
    pub target_epoch: u64,
}

/// Why a v4 object was not migrated. Every skip blocks activation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SkipReason {
    /// No mapping names an owner for it.
    UnknownOwnership,
    /// The pre-#509 home or Documents table object or entry left after home became a folder:
    /// never decoded again (`home_migration`). Its bytes are not on the target.
    RetiredHomeTable,
}

/// A v4 object not migrated, with its reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Skipped {
    pub source_id: u64,
    pub source_epoch: u64,
    pub size: u64,
    pub reason: SkipReason,
}

/// The record of a migration: every source object migrated or skipped, every dataset and
/// every alias the target needs. A caller can edit it: a verdict computed over an edited
/// manifest (see [`verify`]) is only as good as the manifest.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Manifest {
    /// The v4 generation read (after the conversions, which only the overlay holds).
    pub source_generation: u64,
    /// The object-epoch high-water the import started at: every epoch the source issued.
    pub high_water: u64,
    pub datasets: Vec<DatasetEntry>,
    pub entries: Vec<ManifestEntry>,
    pub aliases: Vec<Alias>,
    pub skipped: Vec<Skipped>,
}

impl Manifest {
    /// One line per record, UTF-8, names in hex: `dataset`, `object`, `alias` and `skipped`
    /// lines after a `slatefs-migration 1` header.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = alloc::string::String::new();
        let _ = writeln!(
            out,
            "slatefs-migration 1 source-generation {} high-water {}",
            self.source_generation, self.high_water
        );
        for d in &self.datasets {
            let _ = writeln!(
                out,
                "dataset {:?} {:#x} epoch {} class {} owner {}",
                d.role,
                d.dataset,
                d.epoch,
                d.class.code(),
                d.owner
            );
        }
        for e in &self.entries {
            let _ = write!(
                out,
                "object {:#x}/{} {:?} -> {:#x} {:#x}/{} parent {:#x} kind {} size {} tail {} sha256 ",
                e.source_id,
                e.source_epoch,
                e.origin,
                e.dataset,
                e.target_id,
                e.target_epoch,
                e.parent,
                e.kind.code(),
                e.size,
                e.dropped_tail
            );
            hex(&mut out, &e.sha256);
            out.push_str(" name ");
            hex(&mut out, &e.name);
            out.push('\n');
        }
        for a in &self.aliases {
            let _ = writeln!(
                out,
                "alias {:#x} -> {:#x} {:#x}/{}",
                a.fixed, a.dataset, a.target_id, a.target_epoch
            );
        }
        for s in &self.skipped {
            let _ = writeln!(
                out,
                "skipped {:#x}/{} size {} {:?}",
                s.source_id, s.source_epoch, s.size, s.reason
            );
        }
        out.into_bytes()
    }
}

fn hex(out: &mut alloc::string::String, bytes: &[u8]) {
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
}

/// A completed, verified migration.
#[derive(Debug, PartialEq, Eq)]
pub struct Migration {
    pub manifest: Manifest,
    pub activation: Activation,
}

/// What [`verify`] found wrong: the source object (or dataset) and the check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyFailure {
    pub source_id: u64,
    pub target_id: u64,
    pub check: &'static str,
    /// The figures ([`target_space`]), when the check that failed is the space (#722).
    pub space: Option<SessionEndSpace>,
}

// ---------------------------------------------------------------------------------------
// Planning.
// ---------------------------------------------------------------------------------------

/// A v4 object as read.
struct SourceObject {
    id: u64,
    epoch: u64,
    kind: V4Kind,
    parent: u64,
    name: Vec<u8>,
    bytes: Vec<u8>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Parent {
    Root,
    Node(usize),
}

struct Node {
    source_id: u64,
    source_epoch: u64,
    origin: Origin,
    kind: ObjectKind,
    parent: Parent,
    name: Vec<u8>,
    bytes: Vec<u8>,
    /// The fixed ID this node answers for, if any (an alias).
    alias: Option<u64>,
    /// Source bytes past a table entry's length, not copied.
    dropped_tail: u64,
}

struct PlannedDataset {
    role: DatasetRole,
    nodes: Vec<Node>,
    /// Fixed IDs that resolve to the dataset's root folder.
    root_aliases: Vec<u64>,
}

struct Plan {
    datasets: Vec<PlannedDataset>,
    skipped: Vec<Skipped>,
    conflicts: Vec<Conflict>,
    /// (dataset index, parent, NFC name) -> source of the first holder.
    names: BTreeMap<(usize, Option<usize>, Vec<u8>), u64>,
}

impl Plan {
    fn dataset(&mut self, role: DatasetRole) -> usize {
        if let Some(index) = self.datasets.iter().position(|d| d.role == role) {
            return index;
        }
        self.datasets.push(PlannedDataset {
            role,
            nodes: Vec::new(),
            root_aliases: Vec::new(),
        });
        self.datasets.len() - 1
    }

    /// Adds a node under `parent`, its name normalised and checked; a malformed or colliding
    /// name is recorded as a conflict (and the node still added, so later checks see it).
    fn add(
        &mut self,
        names: &dyn MigrationNames,
        dataset: usize,
        parent: Parent,
        raw_name: &[u8],
        node: Node,
    ) -> usize {
        let name = match normalised(names, raw_name) {
            Some(name) => name,
            None => {
                self.conflicts.push(Conflict::MalformedName {
                    source: node.source_id,
                    name: raw_name.to_vec(),
                });
                raw_name.to_vec()
            }
        };
        let key = (
            dataset,
            match parent {
                Parent::Root => None,
                Parent::Node(index) => Some(index),
            },
            name.clone(),
        );
        if let Some(&first) = self.names.get(&key) {
            self.conflicts.push(Conflict::NameCollision {
                first,
                second: node.source_id,
                name: name.clone(),
            });
        } else {
            self.names.insert(key, node.source_id);
        }
        let nodes = &mut self.datasets[dataset].nodes;
        nodes.push(Node {
            parent,
            name,
            ..node
        });
        nodes.len() - 1
    }

    fn skip(&mut self, object: &SourceObject, reason: SkipReason) {
        self.skipped.push(Skipped {
            source_id: object.id,
            source_epoch: object.epoch,
            size: object.bytes.len() as u64,
            reason,
        });
    }
}

fn kind_of(kind: V4Kind) -> ObjectKind {
    match kind {
        V4Kind::File => ObjectKind::File,
        V4Kind::Folder => ObjectKind::Folder,
    }
}

/// The table directory whose table or entry `id` is, among the ranges this migration maps
/// as tables: the storage probe's, the audit store's and the per-app state tables.
fn table_of(id: u64) -> Option<u64> {
    if let Some(table) = app_state_directory_of(id) {
        return Some(table);
    }
    [STORAGE_PROBE_DIRECTORY_ID, AUDIT_STORE_DIRECTORY_ID]
        .into_iter()
        .find(|&table| id >= table && id - table <= DIRECTORY_MAX_ENTRIES as u64)
}

/// Whether `id` is the pre-#509 home or Documents table or one of its entries.
fn home_table_of(id: u64) -> bool {
    [HOME_DIRECTORY_ID, DOCUMENTS_DIRECTORY_ID]
        .into_iter()
        .any(|table| id >= table && id - table <= DIRECTORY_MAX_ENTRIES as u64)
}

fn plan(objects: &[SourceObject], names: &dyn MigrationNames) -> Plan {
    let mut plan = Plan {
        datasets: Vec::new(),
        skipped: Vec::new(),
        conflicts: Vec::new(),
        names: BTreeMap::new(),
    };
    let by_id: BTreeMap<u64, &SourceObject> = objects.iter().map(|o| (o.id, o)).collect();
    let mut children: BTreeMap<u64, Vec<&SourceObject>> = BTreeMap::new();
    for object in objects {
        children.entry(object.parent).or_default().push(object);
    }

    // The tree: each child of the v4 root that is a fixed folder maps by its role; the rest
    // of the root's tree objects are of unknown ownership.
    let mut tables: BTreeMap<u64, Vec<&SourceObject>> = BTreeMap::new();
    for object in children
        .get(&ROOT_FOLDER_ID)
        .map(Vec::as_slice)
        .unwrap_or_default()
    {
        if object.id < TREE_ID_BASE {
            plan_fixed(&mut plan, names, object, &mut tables);
            continue;
        }
        let role = FOLDER_DIRECTORIES
            .iter()
            .find(|fixed| fixed.parent.is_none() && fixed.name.as_bytes() == object.name)
            .filter(|_| object.kind == V4Kind::Folder)
            .and_then(|fixed| match fixed.id {
                HOME_DIRECTORY_ID => Some((DatasetRole::User, fixed.id)),
                STORAGE_PROBE_FOLDER_ID => Some((DatasetRole::Probe, fixed.id)),
                APPS_DIRECTORY_ID => Some((DatasetRole::Apps, fixed.id)),
                _ => None,
            });
        match role {
            Some((role, fixed)) => {
                let dataset = plan.dataset(role);
                plan_subtree(&mut plan, names, &children, dataset, object, fixed);
            }
            None => skip_subtree(&mut plan, &children, object),
        }
    }
    // Objects whose folder is neither the root nor a tree folder cannot exist in a store the
    // reader accepted; anything not reached above is listed, not dropped.
    let reached: BTreeSet<u64> = plan
        .datasets
        .iter()
        .flat_map(|d| d.nodes.iter().map(|n| n.source_id))
        .chain(plan.skipped.iter().map(|s| s.source_id))
        .chain(tables.values().flatten().map(|o| o.id))
        .collect();
    for object in objects {
        if !reached.contains(&object.id) {
            plan.skip(object, SkipReason::UnknownOwnership);
        }
    }
    for (table, members) in tables {
        plan_table(&mut plan, names, &by_id, table, &members);
    }
    plan
}

fn plan_fixed<'a>(
    plan: &mut Plan,
    names: &dyn MigrationNames,
    object: &'a SourceObject,
    tables: &mut BTreeMap<u64, Vec<&'a SourceObject>>,
) {
    if let Some(table) = table_of(object.id) {
        tables.entry(table).or_default().push(object);
    } else if (LINUX_TMP_FIRST_ID..LINUX_TMP_FIRST_ID + LINUX_TMP_OBJECTS).contains(&object.id)
        && object.kind == V4Kind::File
    {
        let dataset = plan.dataset(DatasetRole::Tmp);
        let folder = tmp_folder(plan, names, dataset);
        plan.add(
            names,
            dataset,
            Parent::Node(folder),
            &object.name,
            Node {
                source_id: object.id,
                source_epoch: object.epoch,
                origin: Origin::Fixed,
                kind: ObjectKind::File,
                parent: Parent::Root,
                name: Vec::new(),
                bytes: object.bytes.clone(),
                alias: Some(object.id),
                dropped_tail: 0,
            },
        );
    } else if home_table_of(object.id) {
        plan.skip(object, SkipReason::RetiredHomeTable);
    } else {
        plan.skip(object, SkipReason::UnknownOwnership);
    }
}

/// The `/tmp` dataset's `tmp` folder, made on first use.
fn tmp_folder(plan: &mut Plan, names: &dyn MigrationNames, dataset: usize) -> usize {
    if let Some(index) = plan.datasets[dataset]
        .nodes
        .iter()
        .position(|n| n.origin == Origin::Made && n.name == TMP_FOLDER_NAME)
    {
        return index;
    }
    plan.add(
        names,
        dataset,
        Parent::Root,
        TMP_FOLDER_NAME,
        folder_node(0, 0, Origin::Made, None),
    )
}

fn folder_node(source_id: u64, source_epoch: u64, origin: Origin, alias: Option<u64>) -> Node {
    Node {
        source_id,
        source_epoch,
        origin,
        kind: ObjectKind::Folder,
        parent: Parent::Root,
        name: Vec::new(),
        bytes: Vec::new(),
        alias,
        dropped_tail: 0,
    }
}

/// `top` (a fixed folder `fixed` in the v4 root) and everything below it, parents first,
/// keeping identities.
fn plan_subtree(
    plan: &mut Plan,
    names: &dyn MigrationNames,
    children: &BTreeMap<u64, Vec<&SourceObject>>,
    dataset: usize,
    top: &SourceObject,
    fixed: u64,
) {
    let mut queue = alloc::collections::VecDeque::new();
    queue.push_back((top, Parent::Root));
    while let Some((object, parent)) = queue.pop_front() {
        if TREE_ID_BASE.checked_add(object.epoch) != Some(object.id) {
            plan.conflicts.push(Conflict::IdentityNotPreservable {
                source: object.id,
                epoch: object.epoch,
            });
        }
        let alias = if object.id == top.id {
            Some(fixed)
        } else {
            FOLDER_DIRECTORIES
                .iter()
                .find(|f| f.parent == Some(fixed) && f.name.as_bytes() == object.name)
                .filter(|_| object.kind == V4Kind::Folder)
                .map(|f| f.id)
        };
        let index = plan.add(
            names,
            dataset,
            parent,
            &object.name,
            Node {
                source_id: object.id,
                source_epoch: object.epoch,
                origin: Origin::Tree,
                kind: kind_of(object.kind),
                parent,
                name: Vec::new(),
                bytes: object.bytes.clone(),
                alias,
                dropped_tail: 0,
            },
        );
        let mut below: Vec<&SourceObject> = children.get(&object.id).cloned().unwrap_or_default();
        below.sort_by_key(|o| o.id);
        for child in below {
            queue.push_back((child, Parent::Node(index)));
        }
    }
}

fn skip_subtree(plan: &mut Plan, children: &BTreeMap<u64, Vec<&SourceObject>>, top: &SourceObject) {
    let mut stack = alloc::vec![top];
    while let Some(object) = stack.pop() {
        plan.skip(object, SkipReason::UnknownOwnership);
        if let Some(below) = children.get(&object.id) {
            stack.extend(below.iter().copied());
        }
    }
}

/// A table directory and the objects of its range that exist. Its named entries become
/// files of their names; every other entry object of the range, reachable in v4 through the
/// directory's capability whether or not a slot names it, is recovered whole.
fn plan_table(
    plan: &mut Plan,
    names: &dyn MigrationNames,
    by_id: &BTreeMap<u64, &SourceObject>,
    table: u64,
    members: &[&SourceObject],
) {
    let source_table = by_id.get(&table);
    let decoded = match source_table {
        None => None,
        Some(object) => {
            match (object.bytes.len() == DIRECTORY_TABLE_BYTES && object.kind == V4Kind::File)
                .then(|| DirectoryTable::decode(&object.bytes).ok())
                .flatten()
            {
                Some(decoded) => Some(decoded),
                None => {
                    plan.conflicts.push(Conflict::MalformedTable { table });
                    return;
                }
            }
        }
    };
    let (dataset, parent) = if table == STORAGE_PROBE_DIRECTORY_ID {
        let dataset = plan.dataset(DatasetRole::Probe);
        let folder = plan.add(
            names,
            dataset,
            Parent::Root,
            PROBE_TABLE_FOLDER_NAME,
            folder_node(
                table,
                source_table.map_or(0, |object| object.epoch),
                Origin::Table,
                Some(table),
            ),
        );
        (dataset, Parent::Node(folder))
    } else {
        let role = if table == AUDIT_STORE_DIRECTORY_ID {
            DatasetRole::Audit
        } else {
            DatasetRole::AppState(((table - APP_STATE_DIRECTORY_BASE) / 16) as u32)
        };
        let dataset = plan.dataset(role);
        plan.datasets[dataset].root_aliases.push(table);
        (dataset, Parent::Root)
    };
    let mut named = BTreeSet::new();
    for (slot, entry) in decoded.iter().flat_map(DirectoryTable::live) {
        let object_id = entry_object_id(table, slot);
        named.insert(object_id);
        let (epoch, bytes, dropped_tail) = match by_id.get(&object_id) {
            Some(object) => {
                let len = (entry.len as usize).min(object.bytes.len());
                (
                    object.epoch,
                    object.bytes[..len].to_vec(),
                    (object.bytes.len() - len) as u64,
                )
            }
            None => (0, Vec::new(), 0),
        };
        plan.add(
            names,
            dataset,
            parent,
            entry.name(),
            Node {
                source_id: object_id,
                source_epoch: epoch,
                origin: Origin::TableEntry {
                    table,
                    slot: slot as u8,
                },
                kind: ObjectKind::File,
                parent,
                name: Vec::new(),
                bytes,
                alias: None,
                dropped_tail,
            },
        );
    }
    for object in members {
        if object.id != table && !named.contains(&object.id) {
            plan.add(
                names,
                dataset,
                parent,
                format!("recovered-{:x}", object.id).as_bytes(),
                Node {
                    source_id: object.id,
                    source_epoch: object.epoch,
                    origin: Origin::Recovered { table },
                    kind: ObjectKind::File,
                    parent,
                    name: Vec::new(),
                    bytes: object.bytes.clone(),
                    alias: None,
                    dropped_tail: 0,
                },
            );
        }
    }
}

// ---------------------------------------------------------------------------------------
// Writing.
// ---------------------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum Op {
    Dataset(usize),
    Node(usize, usize),
    Write(usize, usize, u64),
}

/// Migrates the v4 store on `source` to `target`, an empty volume the caller formatted
/// explicitly and mounted read-write, then verifies it. `source` receives reads only.
pub fn migrate<S: BlockDevice, T: BlockDevice>(
    source: &mut S,
    target: &mut Volume<T>,
    names: &dyn MigrationNames,
) -> Result<Migration, MigrationError> {
    // Read: the validating reader over the overlay, then the existing conversions.
    let overlay = SourceOverlay::new(source).map_err(MigrationError::Source)?;
    let mut store = ObjectStore::mount(overlay).map_err(MigrationError::Source)?;
    migrate_home_tables(&mut store).map_err(MigrationError::Source)?;
    let mut objects = Vec::new();
    for object in store.objects() {
        let bytes = match object.kind() {
            V4Kind::File => store
                .read_object_by_id(object.id())
                .map_err(MigrationError::Source)?,
            V4Kind::Folder => Vec::new(),
        };
        objects.push(SourceObject {
            id: object.id(),
            epoch: object.epoch(),
            kind: object.kind(),
            parent: store.parent(object.id()).unwrap_or(ROOT_FOLDER_ID),
            name: object.name().as_bytes().to_vec(),
            bytes,
        });
    }
    let documents = resolve_folder_directory(&store, DOCUMENTS_DIRECTORY_ID);
    let high_water = objects
        .iter()
        .map(|o| o.epoch)
        .chain([store.next_epoch().saturating_sub(1)])
        .max()
        .unwrap_or(0);
    let source_generation = store.committed_generation();
    drop(store);

    let mut plan = plan(&objects, names);
    if !plan.conflicts.is_empty() {
        return Err(MigrationError::Conflicts(plan.conflicts));
    }
    // A tree folder below home other than Documents is not a fixed folder.
    for dataset in &mut plan.datasets {
        for node in &mut dataset.nodes {
            if node.alias == Some(DOCUMENTS_DIRECTORY_ID) && Some(node.source_id) != documents {
                node.alias = None;
            }
        }
    }

    // The target: empty, then the high-water over every source epoch.
    let empty =
        target.volume_record().object_epoch_high_water == 0 && target_directory_is_empty(target)?;
    if !empty {
        return Err(MigrationError::TargetNotEmpty);
    }
    if target.selector().features.encrypted_extents() && !target.has_keys() {
        return Err(MigrationError::TargetKeysMissing);
    }
    if high_water > 0 {
        target
            .commit(|tx| {
                let mut record = tx.volume_record();
                record.object_epoch_high_water = high_water;
                tx.set_volume_record(record)
            })
            .map_err(|error| commit_refused(target, error.into()))?;
    }

    let mut ops = Vec::new();
    for (d, dataset) in plan.datasets.iter().enumerate() {
        ops.push(Op::Dataset(d));
        for (n, node) in dataset.nodes.iter().enumerate() {
            ops.push(Op::Node(d, n));
            let len = node.bytes.len() as u64;
            let mut offset = 0;
            while offset < len {
                ops.push(Op::Write(d, n, offset));
                offset += MAX_IO_BYTES as u64;
            }
        }
    }
    let mut roots: Vec<Option<ObjectInfo>> = alloc::vec![None; plan.datasets.len()];
    let mut made: BTreeMap<(usize, usize), ObjectInfo> = BTreeMap::new();
    let mut next = 0;
    while next < ops.len() {
        let mut end = next;
        let (mut creations, mut pages) = (0, 0);
        while end < ops.len() {
            let (c, p) = match ops[end] {
                Op::Dataset(_) | Op::Node(..) => (1, 0),
                Op::Write(d, n, offset) => {
                    let len = (plan.datasets[d].nodes[n].bytes.len() as u64 - offset)
                        .min(MAX_IO_BYTES as u64);
                    (0, len.div_ceil(PAGE_BYTES))
                }
            };
            if end > next
                && (creations + c > IMPORTS_PER_TRANSACTION || pages + p > PAGES_PER_TRANSACTION)
            {
                break;
            }
            creations += c;
            pages += p;
            end += 1;
        }
        let batch = &ops[next..end];
        let (new_roots, new_made) = commit_objects(target, names, |writer| {
            let mut new_roots = Vec::new();
            let mut new_made = Vec::new();
            for op in batch {
                run_op(
                    writer,
                    &plan,
                    *op,
                    &roots,
                    &made,
                    &mut new_roots,
                    &mut new_made,
                )?;
            }
            Ok((new_roots, new_made))
        })
        .map_err(|error| commit_refused(target, error))?
        .0;
        for (d, info) in new_roots {
            roots[d] = Some(info);
        }
        made.extend(new_made);
        next = end;
    }

    let manifest = build_manifest(&plan, &roots, &made, high_water, source_generation)?;
    // The last commit is made: `verify` checks the final target, its space included.
    let activation = verify(target, &manifest, names).map_err(|failure| match failure.space {
        Some(space) => MigrationError::BelowSessionEndReserve(space),
        None => MigrationError::Verification(failure),
    })?;
    Ok(Migration {
        manifest,
        activation,
    })
}

/// The error for a commit `target` did not make: out of space with the figures of the last one
/// it did.
fn commit_refused<T: BlockDevice>(target: &Volume<T>, error: ObjectError) -> MigrationError {
    match error {
        ObjectError::NoSpace => MigrationError::OutOfSpace(target_space(target)),
        error => MigrationError::Target(error),
    }
}

fn target_directory_is_empty<T: BlockDevice>(
    target: &mut Volume<T>,
) -> Result<bool, MigrationError> {
    let directory = target
        .directory()
        .map_err(|error| MigrationError::Target(error.into()))?;
    let mut pages = target
        .reader()
        .map_err(|error| MigrationError::Target(error.into()))?;
    let mut cursor = directory
        .range(&mut pages, Bound::Unbounded, Bound::Unbounded)
        .map_err(|error| MigrationError::Target(error.into()))?;
    Ok(cursor
        .next(&mut pages)
        .map_err(|error| MigrationError::Target(error.into()))?
        .is_none())
}

/// The target object a node's parent is, looking at this transaction's creations first.
fn parent_of(
    d: usize,
    parent: Parent,
    roots: &[Option<ObjectInfo>],
    made: &BTreeMap<(usize, usize), ObjectInfo>,
    new_roots: &[(usize, ObjectInfo)],
    new_made: &[((usize, usize), ObjectInfo)],
) -> Result<ObjectInfo, ObjectError> {
    let found = match parent {
        Parent::Root => roots[d].as_ref().or_else(|| {
            new_roots
                .iter()
                .find(|(i, _)| *i == d)
                .map(|(_, info)| info)
        }),
        Parent::Node(n) => made.get(&(d, n)).or_else(|| {
            new_made
                .iter()
                .find(|(k, _)| *k == (d, n))
                .map(|(_, info)| info)
        }),
    };
    found.cloned().ok_or(ObjectError::Corrupt)
}

fn run_op(
    writer: &mut ObjectWriter<'_>,
    plan: &Plan,
    op: Op,
    roots: &[Option<ObjectInfo>],
    made: &BTreeMap<(usize, usize), ObjectInfo>,
    new_roots: &mut Vec<(usize, ObjectInfo)>,
    new_made: &mut Vec<((usize, usize), ObjectInfo)>,
) -> Result<(), ObjectError> {
    match op {
        Op::Dataset(d) => {
            let (class, owner) = plan.datasets[d].role.class();
            let root = writer.create_dataset(class, owner)?;
            new_roots.push((d, root));
        }
        Op::Node(d, n) => {
            let node = &plan.datasets[d].nodes[n];
            let parent = parent_of(d, node.parent, roots, made, new_roots, new_made)?;
            let scope = Scope::dataset(parent.dataset);
            let info = match node.origin {
                Origin::Tree => writer.import_object(
                    &scope,
                    parent.id,
                    &node.name,
                    node.kind,
                    node.source_id,
                    node.source_epoch,
                )?,
                _ => writer.create(&scope, parent.id, &node.name, node.kind, None)?,
            };
            new_made.push(((d, n), info));
        }
        Op::Write(d, n, offset) => {
            let node = &plan.datasets[d].nodes[n];
            let info = made
                .get(&(d, n))
                .or_else(|| new_made.iter().find(|(k, _)| *k == (d, n)).map(|(_, i)| i))
                .cloned()
                .ok_or(ObjectError::Corrupt)?;
            let start = offset as usize;
            let end = (start + MAX_IO_BYTES).min(node.bytes.len());
            writer.write_at(
                &Scope::dataset(info.dataset),
                info.id,
                info.epoch,
                offset,
                &node.bytes[start..end],
                None,
            )?;
        }
    }
    Ok(())
}

fn build_manifest(
    plan: &Plan,
    roots: &[Option<ObjectInfo>],
    made: &BTreeMap<(usize, usize), ObjectInfo>,
    high_water: u64,
    source_generation: u64,
) -> Result<Manifest, MigrationError> {
    let missing = MigrationError::Target(ObjectError::Corrupt);
    let mut manifest = Manifest {
        source_generation,
        high_water,
        skipped: plan.skipped.clone(),
        ..Manifest::default()
    };
    manifest.skipped.sort_by_key(|s| s.source_id);
    for (d, dataset) in plan.datasets.iter().enumerate() {
        let root = roots[d].as_ref().ok_or(missing.clone())?;
        let (class, owner) = dataset.role.class();
        manifest.datasets.push(DatasetEntry {
            role: dataset.role,
            dataset: root.dataset,
            epoch: root.epoch,
            class,
            owner,
        });
        for &fixed in &dataset.root_aliases {
            manifest.aliases.push(Alias {
                fixed,
                dataset: root.dataset,
                target_id: root.id,
                target_epoch: root.epoch,
            });
        }
        for (n, node) in dataset.nodes.iter().enumerate() {
            let info = made.get(&(d, n)).ok_or(missing.clone())?;
            manifest.entries.push(ManifestEntry {
                source_id: node.source_id,
                source_epoch: node.source_epoch,
                origin: node.origin,
                dataset: info.dataset,
                target_id: info.id,
                target_epoch: info.epoch,
                parent: info.parent,
                kind: node.kind,
                name: node.name.clone(),
                size: node.bytes.len() as u64,
                sha256: manifest_digest(&node.bytes),
                dropped_tail: node.dropped_tail,
            });
            if let Some(fixed) = node.alias {
                manifest.aliases.push(Alias {
                    fixed,
                    dataset: info.dataset,
                    target_id: info.id,
                    target_epoch: info.epoch,
                });
            }
        }
    }
    manifest.aliases.sort_by_key(|a| a.fixed);
    Ok(manifest)
}

/// Every reason `manifest`'s target may not become the active store (empty: none). Data
/// only: [`Activation::Ready`] comes from [`migrate`] and [`verify`].
pub fn blockers(manifest: &Manifest) -> Vec<Blocker> {
    let mut blockers = Vec::new();
    if !manifest.aliases.is_empty() {
        blockers.push(Blocker::AliasesUnsupported {
            aliases: manifest.aliases.len(),
        });
    }
    let apps: Vec<u32> = manifest
        .datasets
        .iter()
        .filter_map(|d| match d.role {
            DatasetRole::AppState(app) => Some(app),
            _ => None,
        })
        .collect();
    if apps.contains(&0) {
        blockers.push(Blocker::AppOwnerZero);
    }
    if !apps.is_empty() {
        blockers.push(Blocker::FolderGrantsUnsupported { apps });
    }
    let skipped = |reason: SkipReason| -> Vec<u64> {
        manifest
            .skipped
            .iter()
            .filter(|s| s.reason == reason)
            .map(|s| s.source_id)
            .collect()
    };
    let unknown = skipped(SkipReason::UnknownOwnership);
    if !unknown.is_empty() {
        blockers.push(Blocker::UnknownOwnership { sources: unknown });
    }
    let retired = skipped(SkipReason::RetiredHomeTable);
    if !retired.is_empty() {
        blockers.push(Blocker::NotMigrated { sources: retired });
    }
    let tails: Vec<u64> = manifest
        .entries
        .iter()
        .filter(|e| e.dropped_tail > 0)
        .map(|e| e.source_id)
        .collect();
    if !tails.is_empty() {
        blockers.push(Blocker::DroppedTails { sources: tails });
    }
    blockers
}

/// The aliases `manifest`'s entries, origins and dataset roles imply, sorted by fixed ID:
/// what [`verify`] requires the manifest's own list to equal.
fn derived_aliases(manifest: &Manifest) -> Vec<Alias> {
    let alias = |fixed: u64, e: &ManifestEntry| Alias {
        fixed,
        dataset: e.dataset,
        target_id: e.target_id,
        target_epoch: e.target_epoch,
    };
    let mut out = Vec::new();
    for d in &manifest.datasets {
        let root_fixed = match d.role {
            DatasetRole::Audit => Some(AUDIT_STORE_DIRECTORY_ID),
            DatasetRole::AppState(app) => Some(app_state_directory_id(app)),
            _ => None,
        };
        if let Some(fixed) = root_fixed {
            out.push(Alias {
                fixed,
                dataset: d.dataset,
                target_id: d.dataset,
                target_epoch: d.epoch,
            });
        }
    }
    let role_of = |dataset: u64| {
        manifest
            .datasets
            .iter()
            .find(|d| d.dataset == dataset)
            .map(|d| d.role)
    };
    let home = manifest.entries.iter().find(|e| {
        e.origin == Origin::Tree
            && e.parent == e.dataset
            && role_of(e.dataset) == Some(DatasetRole::User)
    });
    for e in &manifest.entries {
        match e.origin {
            Origin::Fixed | Origin::Table => out.push(alias(e.source_id, e)),
            Origin::Tree if e.parent == e.dataset => {
                let fixed = match role_of(e.dataset) {
                    Some(DatasetRole::User) => Some(HOME_DIRECTORY_ID),
                    Some(DatasetRole::Probe) => Some(STORAGE_PROBE_FOLDER_ID),
                    Some(DatasetRole::Apps) => Some(APPS_DIRECTORY_ID),
                    _ => None,
                };
                if let Some(fixed) = fixed {
                    out.push(alias(fixed, e));
                }
            }
            Origin::Tree
                if e.kind == ObjectKind::Folder
                    && e.name == DOCUMENTS_FOLDER_NAME
                    && home.is_some_and(|home| home.target_id == e.parent) =>
            {
                out.push(alias(DOCUMENTS_DIRECTORY_ID, e));
            }
            _ => {}
        }
    }
    out.sort_by_key(|a| a.fixed);
    out
}

// ---------------------------------------------------------------------------------------
// Verification.
// ---------------------------------------------------------------------------------------

/// Every dataset of `volume`'s directory, with the IDs of its object records.
fn target_objects<T: BlockDevice>(
    volume: &mut Volume<T>,
) -> Result<BTreeMap<u64, BTreeSet<u64>>, SlateError> {
    let directory = volume.directory()?;
    let mut pages = volume.reader()?;
    let mut datasets = Vec::new();
    let mut cursor = directory.range(&mut pages, Bound::Unbounded, Bound::Unbounded)?;
    while let Some(record) = cursor.next(&mut pages)? {
        let key: [u8; 9] = record
            .key
            .as_slice()
            .try_into()
            .map_err(|_| SlateError::Unsupported)?;
        if key[0] != DIRECTORY_DATASET_TAG {
            return Err(SlateError::Unsupported);
        }
        let dataset = u64::from_be_bytes(key[1..].try_into().map_err(|_| SlateError::Unsupported)?);
        let root = PageRef::decode(
            record
                .value
                .get(1..1 + PAGE_REF_BYTES)
                .ok_or(SlateError::Unsupported)?,
        )?;
        datasets.push((dataset, root));
    }
    let mut out = BTreeMap::new();
    for (dataset, root) in datasets {
        let data = BTree::open(TreeIdentity::new(TreeId::DatasetData, dataset)?, root)?;
        let start = [DATA_OBJECT_TAG];
        let end = [DATA_OBJECT_TAG + 1];
        let mut records = data.range(
            &mut pages,
            Bound::Included(start.as_slice()),
            Bound::Excluded(end.as_slice()),
        )?;
        let mut ids = BTreeSet::new();
        while let Some(record) = records.next(&mut pages)? {
            let id = record
                .key
                .get(1..9)
                .and_then(|bytes| bytes.try_into().ok())
                .map(u64::from_be_bytes)
                .ok_or(SlateError::Unsupported)?;
            ids.insert(id);
        }
        out.insert(dataset, ids);
    }
    Ok(out)
}

/// Reads `volume`'s current generation back against `manifest`: exactly its datasets and,
/// in each, exactly its objects; every object and its bytes; every folder's exact children;
/// the high-water, the structural scrub, the page scrub and the space session ends and deletes
/// need ([`target_space`], #722, #723). On success, the activation verdict over `manifest`
/// (advisory: see the module notes). The manifest is the caller's: a verdict over an edited
/// one is only as good as the edit.
pub fn verify<T: BlockDevice>(
    volume: &mut Volume<T>,
    manifest: &Manifest,
    names: &dyn MigrationNames,
) -> Result<Activation, VerifyFailure> {
    let fail = |source_id: u64, target_id: u64, check: &'static str| VerifyFailure {
        source_id,
        target_id,
        check,
        space: None,
    };
    let record = volume.volume_record();
    if record.object_epoch_high_water < manifest.high_water {
        return Err(fail(0, 0, "high-water below the source's epochs"));
    }
    // Each role once, with the class and owner it implies; the aliases the entries imply.
    let mut roles = BTreeSet::new();
    for d in &manifest.datasets {
        if !roles.insert(d.role) || d.role.class() != (d.class, d.owner) {
            return Err(fail(0, d.dataset, "dataset role"));
        }
    }
    let mut aliases = manifest.aliases.clone();
    aliases.sort_by_key(|a| a.fixed);
    if aliases != derived_aliases(manifest) {
        return Err(fail(0, 0, "aliases"));
    }
    // Exactly the manifest's datasets, each holding exactly its objects.
    let mut wanted: BTreeMap<u64, BTreeSet<u64>> = manifest
        .datasets
        .iter()
        .map(|d| (d.dataset, BTreeSet::from([d.dataset])))
        .collect();
    for entry in &manifest.entries {
        let Some(ids) = wanted.get_mut(&entry.dataset) else {
            return Err(fail(
                entry.source_id,
                entry.target_id,
                "dataset not in the manifest",
            ));
        };
        ids.insert(entry.target_id);
    }
    let found = target_objects(volume).map_err(|_| fail(0, 0, "target directory"))?;
    if found.keys().ne(wanted.keys()) {
        return Err(fail(0, 0, "datasets"));
    }
    if let Some((dataset, _)) = found.iter().find(|(d, ids)| wanted.get(d) != Some(ids)) {
        return Err(fail(0, *dataset, "dataset objects"));
    }
    // Expected children of every folder: dataset roots and folder entries.
    let mut expected: BTreeMap<u64, BTreeMap<Vec<u8>, (u64, u64)>> = BTreeMap::new();
    for dataset in &manifest.datasets {
        expected.entry(dataset.dataset).or_default();
    }
    for entry in &manifest.entries {
        if entry.kind == ObjectKind::Folder {
            expected.entry(entry.target_id).or_default();
        }
        let previous = expected
            .entry(entry.parent)
            .or_default()
            .insert(entry.name.clone(), (entry.target_id, entry.target_epoch));
        if previous.is_some() {
            return Err(fail(
                entry.source_id,
                entry.target_id,
                "two entries share a name",
            ));
        }
        if entry.target_epoch > record.object_epoch_high_water {
            return Err(fail(
                entry.source_id,
                entry.target_id,
                "ID above the high-water",
            ));
        }
        if entry.origin == Origin::Tree
            && (entry.target_id != entry.source_id || entry.target_epoch != entry.source_epoch)
        {
            return Err(fail(
                entry.source_id,
                entry.target_id,
                "tree identity not kept",
            ));
        }
        if entry.origin != Origin::Tree && entry.target_epoch <= manifest.high_water {
            return Err(fail(
                entry.source_id,
                entry.target_id,
                "new ID not above the import",
            ));
        }
    }
    let folder_scope: BTreeMap<u64, u64> = manifest
        .datasets
        .iter()
        .map(|d| (d.dataset, d.dataset))
        .chain(manifest.entries.iter().map(|e| (e.target_id, e.dataset)))
        .collect();
    let result = read_objects(volume, names, |reader| {
        for dataset in &manifest.datasets {
            let info = reader.dataset(dataset.dataset)?;
            if info.class != dataset.class
                || info.owner != dataset.owner
                || info.root_object != dataset.dataset
            {
                return Ok(Err(fail(
                    0,
                    dataset.dataset,
                    "dataset class, owner or root",
                )));
            }
            if dataset.epoch <= manifest.high_water {
                return Ok(Err(fail(
                    0,
                    dataset.dataset,
                    "dataset ID not above the import",
                )));
            }
        }
        for entry in &manifest.entries {
            let scope = Scope::dataset(entry.dataset);
            let info = reader.open(&scope, entry.target_id, entry.target_epoch)?;
            if info.kind != entry.kind
                || info.parent != entry.parent
                || info.name != entry.name
                || info.length != entry.size
            {
                return Ok(Err(fail(entry.source_id, entry.target_id, "object record")));
            }
            if entry.kind == ObjectKind::File {
                let mut bytes = Vec::with_capacity(entry.size as usize);
                let mut chunk = alloc::vec![0u8; MAX_IO_BYTES];
                loop {
                    let Ok(read) = reader.read_at(
                        &scope,
                        entry.target_id,
                        entry.target_epoch,
                        bytes.len() as u64,
                        &mut chunk,
                    ) else {
                        return Ok(Err(fail(
                            entry.source_id,
                            entry.target_id,
                            "bytes unreadable",
                        )));
                    };
                    if read == 0 {
                        break;
                    }
                    bytes.extend_from_slice(&chunk[..read]);
                }
                if bytes.len() as u64 != entry.size || manifest_digest(&bytes) != entry.sha256 {
                    return Ok(Err(fail(entry.source_id, entry.target_id, "bytes")));
                }
            }
        }
        for (folder, children) in &expected {
            let Some(&dataset) = folder_scope.get(folder) else {
                return Ok(Err(fail(0, *folder, "parent not in the manifest")));
            };
            let scope = Scope::dataset(dataset);
            let mut found = BTreeMap::new();
            let mut after: Option<Vec<u8>> = None;
            loop {
                let page =
                    reader.list(&scope, *folder, after.as_deref(), MAX_LIST_ENTRIES, None)?;
                let Some(last) = page.last() else { break };
                after = Some(last.name.clone());
                for child in page {
                    found.insert(child.name, (child.id, child.epoch));
                }
            }
            if &found != children {
                return Ok(Err(fail(0, *folder, "folder children")));
            }
        }
        Ok(Ok(()))
    });
    match result {
        Ok(Ok(())) => {}
        Ok(Err(failure)) => return Err(failure),
        Err(_) => return Err(fail(0, 0, "target read")),
    }
    // The volume-aware scrub (#546): on an encrypted target it also pairs every extent with
    // its key record and opens the pages its tail check reads.
    let report = check_volume_namespace(volume).map_err(|_| fail(0, 0, "structural scrub"))?;
    if !report.is_clean() {
        return Err(fail(0, 0, "structural scrub findings"));
    }
    let scrub = volume
        .scrub()
        .map_err(|_: SlateError| fail(0, 0, "page scrub"))?;
    if !scrub.is_clean() {
        return Err(fail(0, 0, "page scrub findings"));
    }
    // Room for session ends and deletes (#722, #723), last: this failure says everything else
    // is as recorded.
    let space = target_space(volume);
    if !space.is_met() {
        return Err(VerifyFailure {
            space: Some(space),
            ..fail(0, 0, "session-end reserve")
        });
    }
    let blockers = blockers(manifest);
    Ok(if blockers.is_empty() {
        Activation::Ready(Verified(()))
    } else {
        Activation::Refused(blockers)
    })
}
