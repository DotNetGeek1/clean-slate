//! Format, the three-flush commit with mirrored selectors, mount and administrative
//! recovery (FS1c, #541, with the owner's ruling on #664): `docs/SLATEFS-CORE.md` section 3
//! ("Selector") and section 6 ("Commit and mount").
//!
//! **Invariant.** No automatic recovery operation may silently reverse an acknowledged
//! security decision. If the current security state cannot be established, the volume must
//! fail closed. A normal mount therefore never returns a generation older than the last
//! acknowledged one: it returns that generation, or the one in flight, or refuses.
//!
//! **Selectors.** Each of the two selector slots is a bank of two copies on separate
//! pages: slot 0 on pages 0 and 2, slot 1 on pages 1 and 3 (`banks.rs` has the layout, the
//! fault model and the mount rule with its table). Generation g is published in slot
//! g mod 2.
//!
//! **Format** is explicit and never happens at mount. [`format`] checks the target the
//! caller authorised (its logical sector size and the page count, which must fit the
//! device), refuses a target that is not blank unless overwriting it was authorised
//! ([`Overwrite`]), and writes genesis: pages 0 to 6 reserved (the four selector copies
//! and three roots), an empty dataset-directory root leaf at page 4, a security root leaf
//! at page 5 holding the volume record (zero high-waters and cursors, key epoch 0, the
//! Unicode version the caller passes), the free root at page 6 holding `[7, page_count)`
//! and an empty retirement list. It zeroes the four selector pages and flushes, writes the
//! roots and flushes, then writes both copies of generation 0 (slot 0) and both copies of
//! generation 1 (slot 1, the same roots, parent 0) and flushes. From then on every slot
//! holds a valid copy, so mount can treat a slot without one as lost rather than as "not
//! written yet". A crash before the last flush leaves a volume mount refuses: a torn first
//! format is never reinitialised by mount.
//!
//! **Commit.** [`Volume::commit`] runs one [`Transaction`] that builds the dataset
//! directory D(N + 1) and the security tree S(N + 1) on a [`StagedStore`]; the planner
//! builds F(N + 1) and R(N + 1) from it in memory, so all four roots come from one plan
//! and nothing is written until the plan is complete and checked. Then, in this order:
//!
//! 1. write every page of the plan. Each comes from F(N), which holds no page N reaches,
//!    and no page of R(N) (pages N − 1 reaches and N does not), so no page either slot's
//!    selector names is overwritten;
//! 2. flush, so the pages are durable before any selector names them;
//! 3. publish the selector of generation N + 1 (all four roots, parent N) into slot
//!    (N + 1) mod 2, the slot of N − 1, one copy at a time, driven by what the device holds
//!    (`Volume::publish_selector`): before each write read both copies of the slot; write a
//!    copy that does not yet hold N + 1, one with no valid selector first, never the
//!    slot's only valid copy; flush; repeat until both copies hold N + 1;
//! 4. the commit is acknowledged (the call returns `Ok`).
//!
//! A clean publication is three flushes in all (pages, first copy, second copy), two
//! selector writes and six selector sector reads. At most one selector write is ever
//! unflushed, so one power loss damages at most one copy of the slot being published,
//! however many sectors it tears, and the slot's other copy stays valid; this holds also
//! when a copy was destroyed after mount, which no in-memory report would know. A copy
//! found damaged after its own flush (corrupted before acknowledgement) is rewritten before
//! the other copy is touched. The loop is bounded ([`MAX_SELECTOR_WRITES`]); a device that
//! does not keep what it acknowledges past that leaves the writer poisoned and the commit
//! unacknowledged ([`SlateError::PublicationIncomplete`]).
//!
//! The generation increment is checked. A transaction with no pending work (no root
//! changed and no page taken or released) publishes nothing ([`Committed::Unchanged`]),
//! as section 7 asks of COMMIT; [`Volume::reclaim`] publishes one anyway, which moves
//! R(N) into the free tree. Before anything is written the commit also refuses a changed
//! root it did not write, a root it retired, a tree handle of the wrong tree and a security
//! tree without a readable volume record.
//!
//! **Poisoning.** Any error once step 1 has started poisons the writer: every later call
//! returns [`SlateError::Poisoned`] until [`Volume::reopen`], which mounts again from the
//! selectors on the device after a flush, so the caller learns from the generation it finds
//! whether the commit landed, never from a guess. A failed planner self-check
//! ([`SlateError::InternalInvariant`]) poisons too, though nothing was written. Any other
//! error before step 1 leaves the volume exactly as it was. While poisoned, the accessors
//! ([`Volume::generation`], [`Volume::selector`], [`Volume::allocator`] and the rest) still
//! describe the generation before the failed commit, which may no longer be the durable
//! one; only reopen says which is.
//!
//! **Mount.** [`Volume::mount`] reads all four copies (a read error on any refuses the
//! mount) and applies the rule of `banks.rs`: the newest generation any intact copy claims
//! must be valid in every copy that claims it, both slots must hold a valid copy, and then
//! it is the latest state; otherwise the mount refuses
//! ([`SlateError::LatestStateNotEstablished`] when a slot has no valid copy; the copy's own
//! error when it is malformed or has unknown incompatible features). A newest valid
//! selector with an unmountable feature, a geometry that does not fit or any root that fails
//! validation refuses the mount: it never falls back to an older selector and never takes a
//! root from one. Validation reads the free tree and the list whole
//! ([`AllocatorState::open`]), the directory tree whole with the root node of every
//! dataset's data tree, and the security root's volume record. [`Volume::mount_report`]
//! says what mount found in each copy: full redundancy, or which copies are degraded, and
//! whether a publication was interrupted. Nothing is reported as healthy while a copy is
//! damaged. On failure the device comes back in [`MountError`].
//!
//! **Page cache (#557).** Every mount makes a new [`PageCache`] ([`DEFAULT_CACHE_BYTES`], or
//! [`Volume::mount_with_cache`]'s budget, which [`Volume::reopen`] keeps) and reads every node
//! page through it: validation, commits and [`Volume::reader`]. The scrub does not: it reads
//! the device, so a cached copy cannot hide damage from it, and drops the cache's copy of
//! any page it finds damaged. Mount validates
//! through it, so each page it validates is read from the device once. Selectors are never
//! cached; a page a commit writes is dropped from the cache before the write. Administrative
//! recovery makes a new cache for each selector it tries. A cache never outlives its mount,
//! so a poisoned writer's pages are gone once it reopens.
//!
//! **Interrupted publication.** A power loss between the second and third flush leaves the
//! new generation in one copy and the slot's older selector in the other. Mount takes the
//! new generation (it is the newest, and every mount decides the same). A read-write mount
//! first flushes, and then completes the publication: it writes the missing copy and
//! flushes before it returns, because until then losing that one copy would let a later
//! mount land on the older generation, behind one this mount served. A crash during that
//! write leaves the same state, and the next read-write mount repeats it. A read-write mount
//! then restores full redundancy before it returns, by publishing one or two empty
//! generations through the same loop (a damaged copy is never rewritten in place with the
//! same generation), so degraded redundancy does not persist until someone asks. If that is
//! refused before anything is written (no space), the volume is mounted at its
//! established generation, degraded, and says why ([`Volume::redundancy_restore_error`]);
//! an error once writes started fails the mount and hands the device back.
//!
//! **Read-only mounts** (an unknown read-only-compatible feature, a read-only device, or
//! [`MountOptions::read_only`]) never write or flush, and so never complete an interrupted
//! publication; mutating calls return [`SlateError::Unsupported`]. Because a read-only
//! mount neither flushes nor makes anything durable, on a device taken from a poisoned
//! writer it may report a cached generation that a crash can still lose: a read-write mount
//! or [`Volume::reopen`] is how to learn a failed commit's outcome.
//!
//! **Administrative recovery.** [`RecoveryInspection::open_for_recovery`] is a separate
//! entry point that no mount, reopen or automatic path reaches. It opens the newest
//! generation it can establish, read-only, never writes or flushes, cannot become a
//! writer, and reports what normal mount decided and what it could not open. If recovery
//! ever resumes writing it must not continue from the old generation number or the old
//! high-waters (the layers above, #667). User-requested historical restore is a later
//! layer's feature, not this one.
//!
//! **For the storage service (#550).** The mount report ([`Volume::mount_report`]) must be
//! surfaced: a read-write mount restores redundancy itself, and when it could not
//! ([`Volume::redundancy_restore_error`]) the service should say so and retry
//! [`Volume::restore_redundancy`] once space is freed; and [`SlateError::LatestStateNotEstablished`] means the volume refuses
//! normal mount and must be offered to the person for administrative recovery, never
//! mounted older. Call [`Volume::reopen`] (or mount a device again) only once every request
//! given to the device has reached a terminal completion or the device was reset: with the
//! queued block interface a timed-out selector write could land after the mount read the
//! selectors. When a commit after a delete is refused with [`SlateError::NoSpace`], call
//! [`Volume::reclaim`] once and retry: the freed pages are free in the reclaim's generation
//! and allocatable from the one after. [`format`] treats pages 0 to 6 reading as zero as
//! blank; the user interface must still ask for explicit authorisation before formatting any
//! device. Benchmark commit throughput with group commit on the real device: each published
//! generation costs three flushes.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::ops::Bound;

use clean_slate_block::{BlockDevice, BlockGeometry, BlockIoError};

use super::aliases::{check_alias_commit, SECURITY_ALIAS_TAG};
use super::banks::{establish, CopyFinding, Established, SelectorCopy, SelectorReport};
#[cfg(feature = "test-hooks")]
use super::cache::CacheFault;
use super::cache::{CacheStats, PageCache, DEFAULT_CACHE_BYTES};
use super::codec::{
    Features, MountMode, PageRef, INCOMPAT_ENCRYPTED_EXTENTS, INCOMPAT_FIXED_ALIASES,
    INCOMPAT_ORPHAN_RECORDS, INCOMPAT_OUTCOME_RECORDS, KNOWN_COMPATIBLE,
    KNOWN_READ_ONLY_COMPATIBLE,
};
/// Security-tree tag of an orphan record (`orphans.rs`, #545); only its range is probed here.
const ORPHAN_TAG: u8 = 0x08;
/// Security-tree tag of an outcome record (`coordinator.rs`, #544); only its range is probed
/// here.
const OUTCOME_TAG: u8 = 0x05;
/// Security-tree tag of a grant record (section 4, reserved for #487). Only the store's own
/// tests (`test-hooks`) write synthetic ones (#546); a commit of any other build refuses one.
#[cfg(not(feature = "test-hooks"))]
const GRANT_TAG: u8 = 0x09;

use super::keys::{
    probe_before_retirement, retire_epochs_below, ExtentKeys, RotationState, Sealing,
    SECURITY_KEY_TAG,
};

use super::free_tree::{genesis_free_root, GENESIS_FIRST_FREE_PAGE, GENESIS_FREE_ROOT_PAGE};
use super::geometry::{
    selector_page, PageIo, PageStore, VolumeGeometry, PAGE_SIZE, SELECTOR_COPIES, SELECTOR_PAGES,
};
use super::node::{encode_node, NodeBody, NodeExpectation, Record, TreeId};
#[cfg(feature = "test-hooks")]
use super::planner::PlannerFault;
use super::planner::{AllocatorState, PlanSummary, SpaceTransaction, StagedStore};
use super::scrub::{decode_directory_record, scrub, ScrubReport, VolumeRoots, RECORD_VERSION};
use super::selector::Selector;
use super::tree::{BTree, PageAllocator, TreeIdentity};
use super::{Corruption, GeometryError, SlateError};

/// Security-tree record tag of the volume record.
pub const VOLUME_RECORD_TAG: u8 = 0x01;
/// The volume record's key: the tag and an empty key body.
pub const VOLUME_RECORD_KEY: [u8; 1] = [VOLUME_RECORD_TAG];
/// Bytes in the volume record's value: version u8, object epoch, extent ID, grant ID
/// high-waters and boot epoch (u64 each), change-feed oldest generation u64 and ordinal u32,
/// current key epoch u32, Unicode version u32.
pub const VOLUME_RECORD_BYTES: usize = 1 + 8 * 4 + 8 + 4 + 4 + 4;
/// The most selector writes one publication makes before it gives up (see
/// `Volume::publish_selector`): two, plus one rewrite of each copy found damaged after its
/// flush.
pub const MAX_SELECTOR_WRITES: u32 = 4;
/// Where genesis puts the empty dataset-directory root: the first page after the four
/// selector copies.
pub const GENESIS_DIRECTORY_ROOT_PAGE: u64 = SELECTOR_PAGES;
/// Where genesis puts the security root with the volume record.
pub const GENESIS_SECURITY_ROOT_PAGE: u64 = SELECTOR_PAGES + 1;
/// Pages genesis writes: the four selector pages and the three roots.
pub const GENESIS_RESERVED_PAGES: u64 = GENESIS_FIRST_FREE_PAGE;

const _: () = assert!(
    GENESIS_DIRECTORY_ROOT_PAGE == 4
        && GENESIS_SECURITY_ROOT_PAGE == 5
        && GENESIS_FREE_ROOT_PAGE == 6
        && GENESIS_RESERVED_PAGES == 7
);

/// The security tree's volume record (section 4, security tag 0x01): the volume-wide
/// high-waters and cursors. It is current-only state and never rewinds with data.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VolumeRecord {
    pub object_epoch_high_water: u64,
    pub extent_id_high_water: u64,
    pub grant_id_high_water: u64,
    pub boot_epoch: u64,
    pub change_feed_oldest_generation: u64,
    pub change_feed_oldest_ordinal: u32,
    pub key_epoch: u32,
    /// `major << 16 | minor << 8 | update`.
    pub unicode_version: u32,
}

impl VolumeRecord {
    /// The record genesis writes: zero high-waters and cursors, key epoch 0, and
    /// `unicode_version`, the Unicode version the names crate is pinned to (#535; the
    /// caller passes the crate's `UNICODE_VERSION`, the engine does not link it).
    pub const fn genesis(unicode_version: u32) -> Self {
        Self {
            object_epoch_high_water: 0,
            extent_id_high_water: 0,
            grant_id_high_water: 0,
            boot_epoch: 0,
            change_feed_oldest_generation: 0,
            change_feed_oldest_ordinal: 0,
            key_epoch: 0,
            unicode_version,
        }
    }

    pub fn encode(&self) -> [u8; VOLUME_RECORD_BYTES] {
        let mut out = [0u8; VOLUME_RECORD_BYTES];
        out[0] = RECORD_VERSION;
        out[1..9].copy_from_slice(&self.object_epoch_high_water.to_le_bytes());
        out[9..17].copy_from_slice(&self.extent_id_high_water.to_le_bytes());
        out[17..25].copy_from_slice(&self.grant_id_high_water.to_le_bytes());
        out[25..33].copy_from_slice(&self.boot_epoch.to_le_bytes());
        out[33..41].copy_from_slice(&self.change_feed_oldest_generation.to_le_bytes());
        out[41..45].copy_from_slice(&self.change_feed_oldest_ordinal.to_le_bytes());
        out[45..49].copy_from_slice(&self.key_epoch.to_le_bytes());
        out[49..53].copy_from_slice(&self.unicode_version.to_le_bytes());
        out
    }

    /// Whether `self` may not follow `earlier` (#542). Every field, classified:
    ///
    /// - `object_epoch_high_water`, `extent_id_high_water`, `grant_id_high_water`:
    ///   monotonic (section 4: allocate strictly above, never reuse).
    /// - `boot_epoch`: monotonic (section 6: advanced before accepting clients on a new
    ///   boot, kept on a same-boot restart).
    /// - `(change_feed_oldest_generation, change_feed_oldest_ordinal)`: monotonic as an
    ///   ordered pair (section 8: the oldest cursor of the bounded ring only moves forward;
    ///   the ordinal may fall when the generation rises).
    /// - `key_epoch`: monotonic (section 5: the provider may destroy epoch e only after the
    ///   current epoch moved to e + 1, so lowering it would wrap new keys under an epoch that
    ///   may be destroyed).
    /// - `unicode_version`: fixed at format (sections 1 and 4: pinned in the volume record).
    ///
    /// There is no free field.
    pub const fn rewinds(&self, earlier: &VolumeRecord) -> bool {
        let feed_back = self.change_feed_oldest_generation < earlier.change_feed_oldest_generation
            || (self.change_feed_oldest_generation == earlier.change_feed_oldest_generation
                && self.change_feed_oldest_ordinal < earlier.change_feed_oldest_ordinal);
        self.object_epoch_high_water < earlier.object_epoch_high_water
            || self.extent_id_high_water < earlier.extent_id_high_water
            || self.grant_id_high_water < earlier.grant_id_high_water
            || self.boot_epoch < earlier.boot_epoch
            || feed_back
            || self.key_epoch < earlier.key_epoch
            || self.unicode_version != earlier.unicode_version
    }

    /// Decodes a volume record value: exactly [`VOLUME_RECORD_BYTES`], schema version 1.
    pub fn decode(value: &[u8]) -> Result<Self, SlateError> {
        if value.len() != VOLUME_RECORD_BYTES || value.first() != Some(&RECORD_VERSION) {
            return Err(Corruption::BadRecord.into());
        }
        let u64_at = |at: usize| -> Result<u64, SlateError> {
            let bytes = value.get(at..at + 8).ok_or(Corruption::BadRecord)?;
            let mut out = [0u8; 8];
            out.copy_from_slice(bytes);
            Ok(u64::from_le_bytes(out))
        };
        let u32_at = |at: usize| -> Result<u32, SlateError> {
            let bytes = value.get(at..at + 4).ok_or(Corruption::BadRecord)?;
            let mut out = [0u8; 4];
            out.copy_from_slice(bytes);
            Ok(u32::from_le_bytes(out))
        };
        Ok(Self {
            object_epoch_high_water: u64_at(1)?,
            extent_id_high_water: u64_at(9)?,
            grant_id_high_water: u64_at(17)?,
            boot_epoch: u64_at(25)?,
            change_feed_oldest_generation: u64_at(33)?,
            change_feed_oldest_ordinal: u32_at(41)?,
            key_epoch: u32_at(45)?,
            unicode_version: u32_at(49)?,
        })
    }
}

/// Whether [`format`] may overwrite a target that is not blank.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Overwrite {
    /// Refuse unless every page format writes (pages 0 to 6) reads as zero.
    BlankOnly,
    /// The caller separately authorised destroying what the target holds.
    Authorised,
}

/// What the caller authorised [`format`] to create.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FormatRequest {
    /// The device's logical sector size the caller expects (512 or 4096).
    pub sector_size: u32,
    /// Volume pages, at least 256, at the start of the device.
    pub page_count: u64,
    pub volume_uuid: [u8; 16],
    /// Every bit must be one this engine knows and can mount.
    pub features: Features,
    /// The Unicode version the volume record pins (`major << 16 | minor << 8 | update`,
    /// nonzero): the names crate's `UNICODE_VERSION` (#535), which the caller links.
    pub unicode_version: u32,
    pub overwrite: Overwrite,
}

/// Forwards to a borrowed device, so [`format`] leaves the caller its device.
struct Borrowed<'a, D>(&'a mut D);

impl<D: BlockDevice> BlockDevice for Borrowed<'_, D> {
    fn geometry(&self) -> BlockGeometry {
        self.0.geometry()
    }

    fn read_blocks(
        &mut self,
        lba: u64,
        blocks: u32,
        buffer: &mut [u8],
    ) -> Result<(), BlockIoError> {
        self.0.read_blocks(lba, blocks, buffer)
    }

    fn write_blocks(&mut self, lba: u64, blocks: u32, buffer: &[u8]) -> Result<(), BlockIoError> {
        self.0.write_blocks(lba, blocks, buffer)
    }

    fn flush(&mut self) -> Result<(), BlockIoError> {
        self.0.flush()
    }
}

/// Reads or writes the whole of `page`, selector pages included, in sector-aligned requests
/// of at most `max_transfer_blocks` sectors.
fn raw_page<D: BlockDevice>(
    device: &mut D,
    geometry: &VolumeGeometry,
    page: u64,
    buffer: &mut [u8],
    write: bool,
) -> Result<(), SlateError> {
    if buffer.len() != PAGE_SIZE {
        return Err(SlateError::InvalidBuffer { len: buffer.len() });
    }
    let first = geometry.page_lba(page)?;
    let sector =
        usize::try_from(geometry.sector_size()).map_err(|_| GeometryError::AddressOverflow)?;
    let per_page = geometry.sectors_per_page();
    let mut done = 0u32;
    while done < per_page {
        let blocks = (per_page - done).min(geometry.max_transfer_blocks().max(1));
        let lba = first
            .checked_add(u64::from(done))
            .ok_or(GeometryError::AddressOverflow)?;
        let start = usize::try_from(done)
            .ok()
            .and_then(|done| done.checked_mul(sector))
            .ok_or(GeometryError::AddressOverflow)?;
        let end = usize::try_from(blocks)
            .ok()
            .and_then(|blocks| blocks.checked_mul(sector))
            .and_then(|bytes| bytes.checked_add(start))
            .ok_or(GeometryError::AddressOverflow)?;
        let chunk = buffer
            .get_mut(start..end)
            .ok_or(SlateError::InvalidBuffer { len: PAGE_SIZE })?;
        if write {
            device.write_blocks(lba, blocks, chunk)?;
        } else {
            device.read_blocks(lba, blocks, chunk)?;
        }
        done = done
            .checked_add(blocks)
            .ok_or(GeometryError::AddressOverflow)?;
    }
    Ok(())
}

fn directory_identity() -> Result<TreeIdentity, SlateError> {
    TreeIdentity::new(TreeId::DatasetDirectory, 0)
}

fn security_identity() -> Result<TreeIdentity, SlateError> {
    TreeIdentity::new(TreeId::Security, 0)
}

/// Feature bits this engine knows and can mount read-write: what [`format`] may write.
fn check_format_features(features: &Features) -> Result<(), SlateError> {
    let unknown = (features.compatible & !KNOWN_COMPATIBLE)
        | (features.read_only_compatible & !KNOWN_READ_ONLY_COMPATIBLE);
    if unknown != 0 {
        return Err(SlateError::UnsupportedFeatures(unknown));
    }
    match features.mount_mode()? {
        MountMode::ReadWrite => Ok(()),
        MountMode::ReadOnly => Err(SlateError::UnsupportedFeatures(
            features.read_only_compatible,
        )),
    }
}

/// Formats a SlateFS volume on `device` as `request` authorises (section 3). Nothing is
/// written unless the target checks pass: the device's sector size is the authorised one,
/// the volume fits it, every feature is known and mountable, and, unless
/// [`Overwrite::Authorised`], pages 0 to 6 read as zero. Then: zero the four selector
/// pages, flush, write the three genesis roots, flush, write both copies of generation 0
/// (slot 0) and both copies of generation 1 (slot 1, the same roots, parent 0), flush. Both
/// slots hold a valid selector from then on, so a slot without one is never "not written
/// yet": mount can treat it as lost and fail closed.
///
/// On an error after the first write the target is left without every selector copy or with
/// genesis complete; mount refuses the first, and only another explicit format repairs it.
pub fn format<D: BlockDevice>(device: &mut D, request: &FormatRequest) -> Result<(), SlateError> {
    let device_geometry = device.geometry();
    if device_geometry.logical_block_size() != request.sector_size {
        return Err(GeometryError::TargetMismatch.into());
    }
    let geometry = VolumeGeometry::new(device_geometry, request.page_count)?;
    check_format_features(&request.features)?;
    if request.unicode_version == 0 {
        return Err(SlateError::InvalidEncoding(Corruption::BadRecord));
    }

    let mut page = vec![0u8; PAGE_SIZE];
    if request.overwrite == Overwrite::BlankOnly {
        for at in 0..GENESIS_RESERVED_PAGES {
            raw_page(device, &geometry, at, &mut page, false)?;
            if page.iter().any(|byte| *byte != 0) {
                return Err(SlateError::NotBlank);
            }
        }
    }

    // Everything genesis writes, encoded before the first write.
    let (directory_bytes, directory) = encode_node(
        TreeId::DatasetDirectory,
        0,
        GENESIS_DIRECTORY_ROOT_PAGE,
        0,
        0,
        &NodeBody::Leaf(Vec::new()),
    )?;
    let (security_bytes, security) = encode_node(
        TreeId::Security,
        0,
        GENESIS_SECURITY_ROOT_PAGE,
        0,
        0,
        &NodeBody::Leaf(vec![Record {
            key: VOLUME_RECORD_KEY.to_vec(),
            value: VolumeRecord::genesis(request.unicode_version)
                .encode()
                .to_vec(),
        }]),
    )?;
    let (free_bytes, free) = genesis_free_root(request.page_count)?;
    let selector = Selector {
        sector_size: request.sector_size,
        page_count: request.page_count,
        volume_uuid: request.volume_uuid,
        generation: 0,
        features: request.features,
        dataset_directory_root: directory,
        security_root: security,
        free_root: free,
        deferred_free_head: PageRef::NULL,
        parent_generation: 0,
    };
    let second = Selector {
        generation: 1,
        ..selector
    };
    let mut sectors = Vec::new();
    for generation in [selector, second] {
        for copy in 0..SELECTOR_COPIES {
            let copy = u8::try_from(copy).map_err(|_| GeometryError::InvalidCopy(u8::MAX))?;
            sectors.push((generation.slot(), copy, generation.encode_copy(copy)?));
        }
    }

    // Old selectors are gone, durably, before any genesis root lands: a crash from here
    // on leaves no valid selector of whatever the target held before.
    page.fill(0);
    for at in 0..SELECTOR_PAGES {
        raw_page(device, &geometry, at, &mut page, true)?;
    }
    device.flush()?;
    let mut io = PageIo::new(Borrowed(device), request.page_count)?;
    io.write_page(GENESIS_DIRECTORY_ROOT_PAGE, &directory_bytes)?;
    io.write_page(GENESIS_SECURITY_ROOT_PAGE, &security_bytes)?;
    io.write_page(GENESIS_FREE_ROOT_PAGE, &free_bytes)?;
    io.flush()?;
    for (slot, copy, sector) in &sectors {
        io.write_selector(*slot, *copy, sector)?;
    }
    io.flush()
}

/// How [`Volume::mount`] mounts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MountOptions {
    /// Mount read-only (an inspector or a migration source) even if the features allow
    /// writing.
    pub read_only: bool,
}

/// Deliberate faults for the crash matrix's negative controls (tests only, behind the
/// store's `test-hooks` feature). Each breaks one rule of section 6 so a test can show the
/// matrix notices.
#[cfg(feature = "test-hooks")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VolumeFaults {
    /// Commit skips the flush between its pages and its selector.
    pub omit_first_flush: bool,
    /// Mount splices: it takes the security root from the other slot's newest valid
    /// selector.
    pub splice_security_root: bool,
    /// Commit writes both selector copies before one flush (the two-flush protocol the
    /// three flushes replaced).
    pub both_copies_one_flush: bool,
    /// Commit writes only the first selector copy before acknowledging.
    pub single_copy: bool,
    /// Armed on every transaction's planner.
    pub planner: Option<PlannerFault>,
    /// Armed on the page cache (#557).
    pub cache: Option<CacheFault>,
    /// A page-cache budget other than [`DEFAULT_CACHE_BYTES`] (0 turns the cache off), so
    /// the crash matrix runs with the cache and without it. Not a fault.
    pub cache_bytes: Option<usize>,
    /// Commit does not compare the alias records with the base generation's (#706), so a test can
    /// plant damaged ones.
    pub skip_alias_check: bool,
}

/// Without `test-hooks` no fault can be armed, and the fault paths compile away (#660).
#[cfg(not(feature = "test-hooks"))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct VolumeFaults;

impl VolumeFaults {
    #[cfg(feature = "test-hooks")]
    const fn aliases_unchecked(&self) -> bool {
        self.skip_alias_check
    }
    #[cfg(not(feature = "test-hooks"))]
    const fn aliases_unchecked(&self) -> bool {
        false
    }
}

// The same call for both shapes of `VolumeFaults`.
#[cfg_attr(
    not(feature = "test-hooks"),
    allow(clippy::default_constructed_unit_structs)
)]
fn no_faults() -> VolumeFaults {
    VolumeFaults::default()
}

/// A commit's result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Committed {
    /// Generation `generation` is durable and current.
    Published {
        generation: u64,
        summary: Box<PlanSummary>,
    },
    /// The transaction had no pending work: nothing was written and `generation` is still
    /// current.
    Unchanged { generation: u64 },
}

impl Committed {
    /// The current generation after the commit.
    pub const fn generation(&self) -> u64 {
        match self {
            Self::Published { generation, .. } | Self::Unchanged { generation } => *generation,
        }
    }
}

/// The page cache a mount reads through: `bytes` of budget, with any cache fault armed.
fn page_cache<D: BlockDevice>(
    io: PageIo<D>,
    bytes: usize,
    faults: &VolumeFaults,
) -> PageCache<PageIo<D>> {
    #[allow(unused_mut)]
    let mut cache = PageCache::new(io, bytes);
    #[cfg(feature = "test-hooks")]
    if let Some(fault) = faults.cache {
        cache.inject_fault(fault);
    }
    #[cfg(not(feature = "test-hooks"))]
    let _ = faults;
    cache
}

/// A mounted SlateFS volume: the selector of the current generation, its allocator state
/// and its volume record, over page I/O on the device. Node pages are read through a
/// bounded clean page cache ([`PageCache`], #557), made new at every mount.
pub struct Volume<D> {
    io: PageCache<PageIo<D>>,
    selector: Selector,
    allocator: AllocatorState,
    record: VolumeRecord,
    mode: MountMode,
    options: MountOptions,
    poisoned: bool,
    /// What mount found in the selector copies.
    found: SelectorReport,
    /// Why a read-write mount could not restore full redundancy, if it could not.
    restore_error: Option<SlateError>,
    /// Selector writes of the publication in progress (see [`MAX_SELECTOR_WRITES`]).
    selector_writes: u32,
    /// The selector copies now (updated by a completed publication and each commit).
    report: SelectorReport,
    faults: VolumeFaults,
    /// The key provider and entropy source of an encrypted volume (#546), if attached.
    keys: Option<ExtentKeys>,
    /// A key rotation under way on this mount (#546, in memory only: a new mount starts with
    /// none, and a rotation interrupted by a crash starts its sweep again).
    pub(super) rotation: Option<RotationState>,
}

impl<D> fmt::Debug for Volume<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Volume")
            .field("generation", &self.selector.generation)
            .field("mode", &self.mode)
            .field("poisoned", &self.poisoned)
            .finish_non_exhaustive()
    }
}

/// A failed [`Volume::mount`] or [`Volume::reopen`]: why, and the device back, so the caller
/// can retry, inspect it or mount it read-only. It does not convert into a [`SlateError`] on its
/// own, so `?` cannot drop the device by accident: take `error` and `device` out.
pub struct MountError<D> {
    pub error: SlateError,
    pub device: D,
}

impl<D> fmt::Debug for MountError<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MountError")
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

/// Reads and decodes the four selector copies, `[slot][copy]`. A read error fails.
fn read_copies<D: BlockDevice>(device: &mut D) -> Result<[[SelectorCopy; 2]; 2], SlateError> {
    let results = read_copy_results(device)?;
    let mut copies = [[SelectorCopy::Damaged; 2]; 2];
    for (slot, pair) in results.iter().enumerate() {
        for (copy, result) in pair.iter().enumerate() {
            copies[slot][copy] = (*result)?;
        }
    }
    Ok(copies)
}

/// Reads and decodes each of the four copies on its own, `[slot][copy]`: a copy that
/// cannot be read, or holds a selector of an unknown format version, is that copy's error
/// and does not stop the others.
fn read_copy_results<D: BlockDevice>(
    device: &mut D,
) -> Result<[[Result<SelectorCopy, SlateError>; 2]; 2], SlateError> {
    let device_geometry = device.geometry();
    let sector_size = device_geometry.logical_block_size();
    if sector_size != 512 && sector_size != 4096 {
        return Err(GeometryError::UnsupportedSectorSize(sector_size).into());
    }
    let sector_bytes = usize::try_from(sector_size).map_err(|_| GeometryError::AddressOverflow)?;
    let sectors_per_page = u64::from(4096 / sector_size);
    let mut sector = vec![0u8; sector_bytes];
    let mut copies = [[Ok(SelectorCopy::Damaged); 2]; 2];
    for (slot, pair) in (0u8..).zip(copies.iter_mut()) {
        for (copy, found) in (0u8..).zip(pair.iter_mut()) {
            let lba = selector_page(u64::from(slot), u64::from(copy))
                .and_then(|page| page.checked_mul(sectors_per_page))
                .ok_or(GeometryError::AddressOverflow)?;
            if lba >= device_geometry.block_count() {
                return Err(GeometryError::VolumeExceedsDevice.into());
            }
            // A read error is not a damaged copy: it fails a mount.
            *found = device
                .read_blocks(lba, 1, &mut sector)
                .map_err(SlateError::from)
                .and_then(|()| SelectorCopy::decode(&sector, slot, copy));
        }
    }
    Ok(copies)
}

/// What reading the selector copies decided for a mount.
struct Chosen {
    established: Established,
    mode: MountMode,
}

/// Reads the four copies and applies the rule of `banks.rs`, then the geometry and feature
/// checks of the selector it establishes.
fn choose_selector<D: BlockDevice>(
    device: &mut D,
    options: &MountOptions,
) -> Result<Chosen, SlateError> {
    let established = establish(&read_copies(device)?)?;
    let device_geometry = device.geometry();
    let selector = established.selector;
    let geometry = VolumeGeometry::new(device_geometry, selector.page_count)
        .map_err(|_| SlateError::Corrupt(Corruption::PageCountMismatch))?;
    selector.check_geometry(&geometry)?;
    let mut mode = selector.features.mount_mode()?;
    if options.read_only || device_geometry.is_read_only() {
        mode = MountMode::ReadOnly;
    }
    Ok(Chosen { established, mode })
}

impl<D: BlockDevice> Volume<D> {
    /// Mounts the volume on `device` (see the module notes). A read-write mount flushes the
    /// device before it reads the selectors, so the generation it finds is durable, and
    /// writes only to complete an interrupted publication; a read-only mount neither writes
    /// nor flushes. On failure the device comes back with the error.
    pub fn mount(device: D, options: MountOptions) -> Result<Self, MountError<D>> {
        Self::mount_inner(device, options, no_faults(), DEFAULT_CACHE_BYTES)
    }

    /// [`Volume::mount`] with a page-cache budget of `cache_bytes` instead of
    /// [`DEFAULT_CACHE_BYTES`] (whole pages; under one page turns the cache off).
    /// [`Volume::reopen`] keeps it.
    pub fn mount_with_cache(
        device: D,
        options: MountOptions,
        cache_bytes: usize,
    ) -> Result<Self, MountError<D>> {
        Self::mount_inner(device, options, no_faults(), cache_bytes)
    }

    /// [`Volume::mount`] with deliberate faults armed (tests only).
    #[cfg(feature = "test-hooks")]
    pub fn mount_with_faults(
        device: D,
        options: MountOptions,
        faults: VolumeFaults,
    ) -> Result<Self, MountError<D>> {
        let cache_bytes = faults.cache_bytes.unwrap_or(DEFAULT_CACHE_BYTES);
        Self::mount_inner(device, options, faults, cache_bytes)
    }

    fn mount_inner(
        mut device: D,
        options: MountOptions,
        faults: VolumeFaults,
        cache_bytes: usize,
    ) -> Result<Self, MountError<D>> {
        let mut chosen = match choose_selector(&mut device, &options) {
            Ok(chosen) => chosen,
            Err(error) => return Err(MountError { error, device }),
        };
        if chosen.mode == MountMode::ReadWrite {
            // What a poisoned writer left in the device's cache becomes durable, or the
            // flush fails: never report a cached generation that a crash could still lose.
            // The selectors are read again after the flush.
            let flushed = device
                .flush()
                .map_err(SlateError::from)
                .and_then(|()| choose_selector(&mut device, &options));
            chosen = match flushed {
                Ok(chosen) => chosen,
                Err(error) => return Err(MountError { error, device }),
            };
        }
        let Chosen { established, mode } = chosen;
        let Established {
            selector,
            other,
            report,
        } = established;

        #[cfg(feature = "test-hooks")]
        let selector = if faults.splice_security_root {
            Selector {
                security_root: other.security_root,
                ..selector
            }
        } else {
            selector
        };
        #[cfg(not(feature = "test-hooks"))]
        let _ = other;

        let geometry = match VolumeGeometry::new(device.geometry(), selector.page_count) {
            Ok(geometry) => geometry,
            Err(error) => return Err(MountError { error, device }),
        };
        let mut io = page_cache(
            PageIo::with_geometry(device, geometry),
            cache_bytes,
            &faults,
        );
        let validated = validate_roots(&mut io, &selector)
            .and_then(|found| check_gated_tags(&mut io, &selector).map(|()| found));
        let (allocator, record) = match validated {
            Ok(found) => found,
            Err(error) => {
                return Err(MountError {
                    error,
                    device: io.into_base().into_inner(),
                })
            }
        };
        let mut volume = Self {
            io,
            selector,
            allocator,
            record,
            mode,
            options,
            poisoned: false,
            found: report,
            restore_error: None,
            selector_writes: 0,
            report,
            faults,
            keys: None,
            rotation: None,
        };
        if mode == MountMode::ReadWrite {
            let restored = if report.interrupted_publication() {
                volume.complete_publication()
            } else {
                Ok(())
            }
            .and_then(|()| volume.restore_at_mount());
            if let Err(error) = restored {
                return Err(MountError {
                    error,
                    device: volume.io.into_base().into_inner(),
                });
            }
        }
        Ok(volume)
    }

    /// A read-write mount does not leave redundancy degraded until someone asks: it
    /// publishes the empty generations [`Volume::restore_redundancy`] would. If that is
    /// refused before anything is written (no space for the empty commit, the generation
    /// increment exhausted), the volume is still mounted at its established generation,
    /// degraded, with the reason in [`Volume::redundancy_restore_error`]: nothing changed on
    /// disk, and refusing the mount would turn a volume the fault model still protects into
    /// one that needs administrative recovery. Any error once writes started (or a failed
    /// planner self-check) fails the mount and hands the device back, never a
    /// half-published volume; the next mount starts again from the disk.
    fn restore_at_mount(&mut self) -> Result<(), SlateError> {
        match self.restore_redundancy() {
            Ok(_) => Ok(()),
            Err(error) if !self.poisoned => {
                self.restore_error = Some(error);
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    /// Completes an interrupted publication found by a read-write mount: the mounted
    /// generation is durable in one copy of its slot and the other copy still holds an
    /// older selector, so it writes the mounted selector to that copy and flushes. Until it
    /// does, losing the one copy would leave the older selector to win a later mount,
    /// behind a generation this mount served. A crash during it leaves the same state
    /// again (the write is the only one unflushed), and the next read-write mount repeats
    /// it.
    fn complete_publication(&mut self) -> Result<(), SlateError> {
        let selector = self.selector;
        self.selector_writes = 0;
        self.poisoned = true;
        self.publish_selector(&selector)?;
        self.poisoned = false;
        let current = usize::from(selector.slot());
        self.report.copies[current] = [CopyFinding::Current; 2];
        Ok(())
    }

    /// Mounts again from the selectors on the device with the same options (a read-write
    /// mount flushes first). After a poisoning error this is how the caller learns the
    /// outcome: the generation it finds is durable, so a commit landed exactly when that
    /// generation is the one it formed. Only call it once every request the device was
    /// given has reached a terminal completion or the device was reset: a queued write that
    /// lands late (a timed-out selector write) would change what the mount reads.
    /// Attached keys (#546) are kept by a successful reopen; a failed one drops them with the
    /// volume, and the caller attaches them again after mounting.
    pub fn reopen(mut self) -> Result<Self, MountError<D>> {
        let options = self.options;
        let faults = self.faults;
        let cache_bytes = self.io.budget_bytes();
        let keys = self.keys.take();
        let mut volume = Self::mount_inner(
            self.io.into_base().into_inner(),
            options,
            faults,
            cache_bytes,
        )?;
        if volume.selector.features.encrypted_extents() {
            volume.keys = keys;
        }
        Ok(volume)
    }

    /// Attaches the key provider and entropy source of an encrypted volume (feature bit 0,
    /// #546), replacing any attached before. Refused ([`SlateError::Unsupported`]) on a volume
    /// without the bit, and ([`SlateError::Crypto`]) when the provider does not hand out the
    /// volume record's current key epoch: the current security state could not be used.
    /// Without keys an encrypted volume still mounts and serves its namespace, but every
    /// payload read or write of an extent is refused with `Unsupported` (never zeroes).
    ///
    /// Attaching also asks the provider to destroy every epoch below the current one
    /// ([`Volume::finish_epoch_retirement`]), so an epoch whose destruction a crash or a
    /// provider failure interrupted after its successor was published is retired at the next
    /// attach; if the provider refuses, the attach fails and nothing is attached.
    pub fn attach_keys(&mut self, mut keys: ExtentKeys) -> Result<(), SlateError> {
        if !self.selector.features.encrypted_extents() {
            return Err(SlateError::Unsupported);
        }
        keys.has_epoch(self.record.key_epoch)
            .map_err(SlateError::Crypto)?;
        if let Some(rotation) = &self.rotation {
            keys.has_epoch(rotation.to).map_err(SlateError::Crypto)?;
        }
        let security = self.security()?;
        let current = self.record.key_epoch;
        probe_before_retirement(&mut self.reader()?, &security, current)?;
        retire_epochs_below(&mut keys, self.record.key_epoch).map_err(SlateError::Crypto)?;
        self.keys = Some(keys);
        Ok(())
    }

    /// Asks the attached provider to destroy every key epoch below the volume record's
    /// current one (#546). Destruction is idempotent: an epoch already destroyed, or one the
    /// provider never held, counts as retired. This is how a destruction that a power loss or a
    /// provider failure interrupted after a rotation published its new epoch is completed; it
    /// is also done by [`Volume::attach_keys`] and at the start of every rotation.
    ///
    /// What the engine can and cannot know: the volume records only the current epoch, so the
    /// engine knows every epoch below it must be gone (a rotation publishes epoch e + 1 only
    /// once no key record is under e), and asks for exactly those, one provider call each. It
    /// cannot see whether the provider really forgot a secret, kept a copy, or holds epochs
    /// above the current one; only the provider's answer is reported. Verified destruction is a
    /// later hardware and key-provider gate (section 5).
    pub fn finish_epoch_retirement(&mut self) -> Result<(), SlateError> {
        if !self.selector.features.encrypted_extents() {
            return Err(SlateError::Unsupported);
        }
        let current = self.record.key_epoch;
        if self.keys.is_none() {
            return Err(SlateError::Unsupported);
        }
        let security = self.security()?;
        probe_before_retirement(&mut self.reader()?, &security, current)?;
        let keys = self.keys.as_mut().ok_or(SlateError::Unsupported)?;
        retire_epochs_below(keys, current).map_err(SlateError::Crypto)
    }

    /// Takes the attached keys back, if any.
    pub fn detach_keys(&mut self) -> Option<ExtentKeys> {
        self.keys.take()
    }

    /// Whether keys are attached.
    pub const fn has_keys(&self) -> bool {
        self.keys.is_some()
    }

    #[cfg(feature = "test-hooks")]
    pub(super) fn keys_mut(&mut self) -> Option<&mut ExtentKeys> {
        self.keys.as_mut()
    }

    /// Read access to the volume's pages through its cache, with what a reader needs to open
    /// its extents (#546).
    pub(super) fn sealed_reader(&mut self) -> Result<(ReadPages<'_, D>, Sealing<'_>), SlateError> {
        if self.poisoned {
            return Err(SlateError::Poisoned);
        }
        let sealing = Sealing {
            encrypted: self.selector.features.encrypted_extents(),
            volume_uuid: self.selector.volume_uuid,
            provider: self.keys.as_ref().map(ExtentKeys::provider),
        };
        Ok((ReadPages { io: &mut self.io }, sealing))
    }

    /// What the mount found in the four selector copies: full redundancy, which copies
    /// are degraded, and whether it found an interrupted publication (which a read-write
    /// mount completed before it returned). Nothing is reported as fully redundant while a
    /// copy is damaged.
    pub const fn mount_report(&self) -> &SelectorReport {
        &self.found
    }

    /// The four selector copies as this volume believes them now: the mount's findings,
    /// updated by its own writes (a completed publication, every commit since). It is an
    /// in-memory model: damage to a copy after mount does not show here. Publication does
    /// not rely on it: it reads both copies of the slot from the device before every
    /// selector write.
    pub const fn selector_report(&self) -> &SelectorReport {
        &self.report
    }

    /// Why this read-write mount could not restore full redundancy (it was refused before
    /// writing anything, for want of space), or `None`. The volume is then mounted at its
    /// established generation with a degraded [`Volume::selector_report`].
    pub const fn redundancy_restore_error(&self) -> Option<SlateError> {
        self.restore_error
    }

    /// Publishes empty generations until the selector copies are fully redundant again
    /// (none if they are, at most two: one rewrites the other slot, the second the slot
    /// that held the damaged copy). Returns how many it published.
    pub fn restore_redundancy(&mut self) -> Result<u32, SlateError> {
        let mut published = 0;
        while !self.report.is_fully_redundant() {
            if published == 2 {
                self.poisoned = true;
                return Err(SlateError::InternalInvariant);
            }
            self.reclaim()?;
            published += 1;
        }
        Ok(published)
    }

    /// The device, giving up the mount.
    pub fn into_device(self) -> D {
        self.io.into_base().into_inner()
    }

    /// The device, for inspection.
    pub const fn device(&self) -> &D {
        self.io.base().device()
    }

    pub const fn mode(&self) -> MountMode {
        self.mode
    }

    pub const fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// The current generation's selector.
    pub const fn selector(&self) -> &Selector {
        &self.selector
    }

    pub const fn generation(&self) -> u64 {
        self.selector.generation
    }

    pub const fn allocator(&self) -> &AllocatorState {
        &self.allocator
    }

    pub const fn volume_record(&self) -> VolumeRecord {
        self.record
    }

    /// The roots of the current generation.
    pub const fn roots(&self) -> VolumeRoots {
        VolumeRoots {
            page_count: self.selector.page_count,
            generation: self.selector.generation,
            directory: self.selector.dataset_directory_root,
            security: self.selector.security_root,
            free: self.selector.free_root,
            deferred: self.selector.deferred_free_head,
        }
    }

    /// The current dataset-directory tree.
    pub fn directory(&self) -> Result<BTree, SlateError> {
        BTree::open(directory_identity()?, self.selector.dataset_directory_root)
    }

    /// The current security tree.
    pub fn security(&self) -> Result<BTree, SlateError> {
        BTree::open(security_identity()?, self.selector.security_root)
    }

    /// Read-only page access to the current generation's pages, through the page cache.
    pub fn reader(&mut self) -> Result<ReadPages<'_, D>, SlateError> {
        if self.poisoned {
            return Err(SlateError::Poisoned);
        }
        Ok(ReadPages { io: &mut self.io })
    }

    /// What the page cache did since mount: hits, misses, evictions and peak bytes.
    pub const fn cache_stats(&self) -> CacheStats {
        self.io.stats()
    }

    /// Whether node page `page` is in the page cache now.
    pub fn is_cached(&self, page: u64) -> bool {
        self.io.is_resident(page)
    }

    /// Scrubs the current generation (section 6, step 5). It reads every page from the
    /// device, never from the page cache, so it sees damage a cached copy would hide; it
    /// neither fills the cache nor moves its hit and miss counters. A page it finds damaged
    /// is dropped from the cache if held there (the volume is not poisoned: the next ordinary
    /// read of that page reads the device and fails).
    pub fn scrub(&mut self) -> Result<ScrubReport, SlateError> {
        if self.poisoned {
            return Err(SlateError::Poisoned);
        }
        let roots = self.roots();
        let mut reader = DevicePages { io: &mut self.io };
        scrub(&mut reader, &roots)
    }

    fn check_writable(&self) -> Result<(), SlateError> {
        if self.poisoned {
            return Err(SlateError::Poisoned);
        }
        if self.mode == MountMode::ReadOnly {
            return Err(SlateError::Unsupported);
        }
        Ok(())
    }

    /// Runs `build` as the transaction forming generation N + 1 and commits it (see the
    /// module notes). If `build` or the planner fails, nothing is written and the volume is
    /// unchanged (poisoned only by [`SlateError::InternalInvariant`]); an error after the
    /// first write poisons the writer.
    pub fn commit<F>(&mut self, build: F) -> Result<Committed, SlateError>
    where
        F: FnOnce(&mut Transaction<'_, PageCache<PageIo<D>>>) -> Result<(), SlateError>,
    {
        self.commit_inner(build, false)
    }

    /// Publishes a generation with no caller changes: R(N) joins the free tree, so the
    /// pages it holds can be allocated from the generation after. For a caller that freed
    /// space and needs it before its next change.
    pub fn reclaim(&mut self) -> Result<Committed, SlateError> {
        self.commit_inner(|_| Ok(()), true)
    }

    fn commit_inner<F>(&mut self, build: F, force: bool) -> Result<Committed, SlateError>
    where
        F: FnOnce(&mut Transaction<'_, PageCache<PageIo<D>>>) -> Result<(), SlateError>,
    {
        self.check_writable()?;
        let result = self.try_commit(build, force);
        if result == Err(SlateError::InternalInvariant) {
            self.poisoned = true;
        }
        result
    }

    fn try_commit<F>(&mut self, build: F, force: bool) -> Result<Committed, SlateError>
    where
        F: FnOnce(&mut Transaction<'_, PageCache<PageIo<D>>>) -> Result<(), SlateError>,
    {
        let base = self.selector;
        let generation = base
            .generation
            .checked_add(1)
            .ok_or(GeometryError::AddressOverflow)?;
        let mut store = StagedStore::new(&mut self.io);
        #[allow(unused_mut)]
        let mut space = SpaceTransaction::begin(&mut store, &self.allocator)?;
        #[cfg(feature = "test-hooks")]
        if let Some(fault) = self.faults.planner {
            space.inject_planner_fault(fault);
        }
        let mut transaction = Transaction {
            store,
            space,
            directory: BTree::open(directory_identity()?, base.dataset_directory_root)?,
            security: BTree::open(security_identity()?, base.security_root)?,
            generation,
            record: self.record,
            failed: false,
            features: base.features,
            volume_uuid: base.volume_uuid,
            keys: self.keys.as_mut(),
            base_security: BTree::open(security_identity()?, base.security_root)?,
            seal_epoch: self
                .rotation
                .as_ref()
                .map_or(self.record.key_epoch, |r| r.to),
            key_epoch_step: false,
        };
        build(&mut transaction)?;
        let Transaction {
            mut store,
            space,
            directory,
            security,
            failed,
            key_epoch_step,
            ..
        } = transaction;
        // An operation failed after it started writing (#542): the transaction is half applied.
        if failed {
            return Err(SlateError::TransactionFailed);
        }
        if directory.identity() != directory_identity()?
            || security.identity() != security_identity()?
        {
            return Err(SlateError::InvalidEncoding(Corruption::WrongTree));
        }
        let counters = space.counters()?;
        let unchanged = directory.root() == base.dataset_directory_root
            && security.root() == base.security_root
            && counters.taken == 0
            && counters.retired == 0;
        if unchanged && !force {
            return Ok(Committed::Unchanged {
                generation: base.generation,
            });
        }
        // A security tree without a readable volume record would not mount.
        let record = security
            .get(&mut store, &VOLUME_RECORD_KEY)?
            .ok_or(SlateError::InvalidEncoding(Corruption::MissingVolumeRecord))
            .and_then(|value| {
                VolumeRecord::decode(&value)
                    .map_err(|_| SlateError::InvalidEncoding(Corruption::BadRecord))
            })?;
        // No high-water goes down, however the record was written (#542).
        if record.rewinds(&self.record) {
            return Err(SlateError::HighWaterRewound);
        }
        // The key epoch moves only through a rotation's publication, by exactly one, however
        // the record was written (#546).
        if record.key_epoch != self.record.key_epoch
            && !(key_epoch_step && Some(record.key_epoch) == self.record.key_epoch.checked_add(1))
        {
            return Err(SlateError::KeyEpochChange);
        }
        // No orphan record (security tag 0x08, #545) on a volume whose selector does not
        // announce them, however it was written: one probe of the tag's range, no decoding.
        if base.features.incompatible & INCOMPAT_ORPHAN_RECORDS == 0 {
            let start = [ORPHAN_TAG];
            let end = [ORPHAN_TAG + 1];
            let mut cursor = security.range(
                &mut store,
                Bound::Included(&start[..]),
                Bound::Excluded(&end[..]),
            )?;
            if cursor.next(&mut store)?.is_some() {
                return Err(SlateError::UnsupportedFeatures(INCOMPAT_ORPHAN_RECORDS));
            }
        }
        // No key record (security tag 0x03, #546) on a volume whose selector does not announce
        // encrypted extents, however it was written: one probe, no decoding.
        if base.features.incompatible & INCOMPAT_ENCRYPTED_EXTENTS == 0 {
            let start = [SECURITY_KEY_TAG];
            let end = [SECURITY_KEY_TAG + 1];
            let mut cursor = security.range(
                &mut store,
                Bound::Included(&start[..]),
                Bound::Excluded(&end[..]),
            )?;
            if cursor.next(&mut store)?.is_some() {
                return Err(SlateError::UnsupportedFeatures(INCOMPAT_ENCRYPTED_EXTENTS));
            }
        }
        // No fixed-ID alias record (security tag 0x06, #706) on a volume whose selector does not
        // announce them; with the bit, the base generation's stay as they are and only whole new
        // pairs join them. However the tree was written.
        if base.features.incompatible & INCOMPAT_FIXED_ALIASES == 0 {
            let start = [SECURITY_ALIAS_TAG];
            let end = [SECURITY_ALIAS_TAG + 1];
            let mut cursor = security.range(
                &mut store,
                Bound::Included(&start[..]),
                Bound::Excluded(&end[..]),
            )?;
            if cursor.next(&mut store)?.is_some() {
                return Err(SlateError::UnsupportedFeatures(INCOMPAT_FIXED_ALIASES));
            }
        } else if !self.faults.aliases_unchecked() {
            let before = BTree::open(security_identity()?, base.security_root)?;
            check_alias_commit(&mut store, &before, &security, generation)?;
        }
        // Grant records (tag 0x09) are reserved for #487 and have no feature bit: only the
        // store's own tests write synthetic ones (#546), so any other build refuses a
        // transaction holding one, however it was written.
        #[cfg(not(feature = "test-hooks"))]
        {
            let start = [GRANT_TAG];
            let end = [GRANT_TAG + 1];
            let mut cursor = security.range(
                &mut store,
                Bound::Included(&start[..]),
                Bound::Excluded(&end[..]),
            )?;
            if cursor.next(&mut store)?.is_some() {
                return Err(SlateError::Unsupported);
            }
        }
        let plan = space.plan(store)?;
        // Each root the selector will name must be reachable in N + 1: a changed root is a
        // page this transaction wrote and kept, and no root is a page it retired (a builder
        // that edited a tree and then put the old root handle back).
        for (root, before) in [
            (directory.root(), base.dataset_directory_root),
            (security.root(), base.security_root),
        ] {
            if root != before
                && (root.generation != generation
                    || !plan.staged_pages().any(|page| page == root.page))
            {
                return Err(SlateError::InvalidAllocation { page: root.page });
            }
            if plan.summary.retired.contains(root.page) {
                return Err(SlateError::InvalidRetirement { page: root.page });
            }
        }
        let next = Selector {
            generation,
            parent_generation: base.generation,
            dataset_directory_root: directory.root(),
            security_root: security.root(),
            free_root: plan.summary.state.free_root(),
            deferred_free_head: plan.summary.state.deferred_head(),
            ..base
        };
        // Both copies are encoded before the first write.
        next.encode_copy(0)?;
        next.encode_copy(1)?;

        // The writes start: any error from here on poisons the writer. The pages, a flush,
        // then the selector copies one at a time, each flushed ([`Volume::publish_selector`]).
        self.poisoned = true;
        self.selector_writes = 0;
        let summary = plan.publish(&mut self.io)?;
        if !self.omit_first_flush_fault() {
            self.io.base_mut().flush()?;
        }
        self.publish_selector(&next)?;
        self.poisoned = false;

        self.selector = next;
        self.allocator = summary.state.clone();
        self.record = record;
        self.report = self.report.published(generation);
        Ok(Committed::Published {
            generation,
            summary: Box::new(summary),
        })
    }

    /// Reads and decodes both copies of selector slot `slot` from the device.
    fn read_slot(&mut self, slot: u8) -> Result<[SelectorCopy; 2], SlateError> {
        let len = usize::try_from(self.io.base().geometry().sector_size())
            .map_err(|_| GeometryError::AddressOverflow)?;
        let mut sector = vec![0u8; len];
        let mut copies = [SelectorCopy::Damaged; 2];
        for (copy, found) in (0u8..).zip(copies.iter_mut()) {
            self.io.base_mut().read_selector(slot, copy, &mut sector)?;
            *found = SelectorCopy::decode(&sector, slot, copy)?;
        }
        Ok(copies)
    }

    /// Makes both copies of `next`'s slot hold `next`, one durable write at a time, driven
    /// by what the device holds rather than by any report: before each write it reads both
    /// copies; it never writes over the slot's only valid copy while the other copy does
    /// not yet hold a valid selector; it writes next a copy that does not hold `next`,
    /// preferring one that holds no valid selector (copy 0 when both are equally good), and
    /// flushes. So at most one selector write is ever unflushed, and a power loss, however
    /// many sectors it tears, can damage at most the copy being written while the slot's
    /// other copy stays valid. A copy that was written and flushed but is found damaged
    /// before the other is written (corrupted after its flush) is rewritten first, before
    /// the copy still holding the older valid selector is touched.
    ///
    /// Bound: [`MAX_SELECTOR_WRITES`] writes. On an honest device each write and flush makes
    /// one more copy hold `next`, so a clean publication takes two writes, three reads of
    /// the slot (six sector reads) and two flushes; each copy found damaged after its flush
    /// costs one more write. Past the bound the device is not keeping what it acknowledges:
    /// the writer stays poisoned and the commit is never acknowledged
    /// ([`SlateError::PublicationIncomplete`]).
    fn publish_selector(&mut self, next: &Selector) -> Result<(), SlateError> {
        let slot = next.slot();
        #[cfg(feature = "test-hooks")]
        if self.faults.both_copies_one_flush || self.faults.single_copy {
            return self.publish_selector_with_fault(next);
        }
        for _ in 0..=MAX_SELECTOR_WRITES {
            let copies = self.read_slot(slot)?;
            let holds =
                |copy: &SelectorCopy| matches!(copy, SelectorCopy::Valid(found) if found == next);
            let valid = |copy: &SelectorCopy| matches!(copy, SelectorCopy::Valid(_));
            let pending: Vec<usize> = (0..2).filter(|copy| !holds(&copies[*copy])).collect();
            let Some(first) = pending.first().copied() else {
                return Ok(());
            };
            let target = pending
                .iter()
                .copied()
                .find(|copy| !valid(&copies[*copy]))
                .unwrap_or(first);
            // Never the slot's only valid copy while the other holds no valid selector.
            let other = 1 - target;
            if valid(&copies[target]) && !valid(&copies[other]) {
                return Err(SlateError::InternalInvariant);
            }
            let copy = u8::try_from(target).map_err(|_| GeometryError::InvalidCopy(u8::MAX))?;
            self.selector_writes = self.selector_writes.saturating_add(1);
            if self.selector_writes > MAX_SELECTOR_WRITES {
                return Err(SlateError::PublicationIncomplete);
            }
            self.io
                .base_mut()
                .write_selector(slot, copy, &next.encode_copy(copy)?)?;
            self.io.base_mut().flush()?;
        }
        Err(SlateError::PublicationIncomplete)
    }

    /// Whether a negative control skips the flush between the pages and the selector
    /// (always false without `test-hooks`).
    fn omit_first_flush_fault(&self) -> bool {
        #[cfg(feature = "test-hooks")]
        {
            self.faults.omit_first_flush
        }
        #[cfg(not(feature = "test-hooks"))]
        {
            false
        }
    }

    /// The negative controls' broken publications (tests only): both copies before one
    /// flush, or one copy only.
    #[cfg(feature = "test-hooks")]
    fn publish_selector_with_fault(&mut self, next: &Selector) -> Result<(), SlateError> {
        let slot = next.slot();
        self.io
            .base_mut()
            .write_selector(slot, 0, &next.encode_copy(0)?)?;
        if !self.faults.both_copies_one_flush {
            return self.io.base_mut().flush();
        }
        if !self.faults.single_copy {
            self.io
                .base_mut()
                .write_selector(slot, 1, &next.encode_copy(1)?)?;
        }
        self.io.base_mut().flush()
    }
}

/// Administrative recovery: restricted, read-only inspection and salvage of a volume that
/// normal mount refuses (or of any volume). It is a separate entry point that no mount,
/// reopen or other automatic path reaches. It never writes and never flushes, and it
/// cannot become a writer: it has no commit, no reopen and no way to the [`Volume`] it reads
/// through.
///
/// It opens the newest generation it can establish on its own terms: every valid selector
/// copy is a candidate, newest first, and the first whose roots validate is opened, whether
/// or not normal mount would accept it. The report says what normal mount decided, and
/// which newer generations were seen and could not be opened, and why.
///
/// What it opens may be older than the last acknowledged generation. If recovery ever
/// resumes writing (the layers above, #667), it must not continue from that generation
/// number or its high-waters.
pub struct RecoveryInspection<D> {
    volume: Volume<D>,
    report: RecoveryReport,
}

/// What [`RecoveryInspection`] found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryReport {
    /// Why normal mount refuses this volume, or `None` if it would mount it (and then the
    /// generation it would mount is the one opened here).
    pub normal_mount: Option<SlateError>,
    /// The generation each copy claims, `[slot][copy]`: `None` for a damaged copy or one
    /// in `unreadable`.
    pub claimed: [[Option<u64>; 2]; 2],
    /// Copies that could not be read or decoded at all (a read error, an unknown format
    /// version), `(slot, copy, why)`; the other copies are still inspected.
    pub unreadable: Vec<(usize, usize, SlateError)>,
    /// Generations newer than the one opened that were seen in a valid copy and could not
    /// be opened, newest first, with the reason.
    pub skipped: Vec<(u64, SlateError)>,
    /// Valid copies, `(slot, copy)`, that disagree with the opened selector on the volume
    /// UUID, sector size or page count.
    pub disagreeing: Vec<(usize, usize)>,
    /// The generation opened.
    pub generation: u64,
    /// What is opened may be older than the last acknowledged generation: normal mount
    /// refuses this volume, or some copy claims a newer generation than the one opened.
    /// Salvage from it must not be taken for the current state.
    pub may_be_older_than_acknowledged: bool,
}

impl<D: BlockDevice> RecoveryInspection<D> {
    /// Opens `device` for administrative inspection (see the type notes). On failure the
    /// device comes back with the last reason no generation could be opened.
    pub fn open_for_recovery(mut device: D) -> Result<Self, MountError<D>> {
        let results = match read_copy_results(&mut device) {
            Ok(results) => results,
            Err(error) => return Err(MountError { error, device }),
        };
        let mut copies = [[SelectorCopy::Damaged; 2]; 2];
        let mut unreadable = Vec::new();
        let mut claimed = [[None; 2]; 2];
        let mut valid: Vec<(usize, usize, Selector)> = Vec::new();
        let mut candidates: Vec<Selector> = Vec::new();
        for (slot, pair) in results.iter().enumerate() {
            for (copy, result) in pair.iter().enumerate() {
                let found = match result {
                    Ok(found) => *found,
                    Err(error) => {
                        unreadable.push((slot, copy, *error));
                        continue;
                    }
                };
                copies[slot][copy] = found;
                claimed[slot][copy] = match found {
                    SelectorCopy::Valid(selector) => {
                        if !candidates.contains(&selector) {
                            candidates.push(selector);
                        }
                        valid.push((slot, copy, selector));
                        Some(selector.generation)
                    }
                    SelectorCopy::Refused { generation, .. } => Some(generation),
                    SelectorCopy::Damaged => None,
                };
            }
        }
        let normal_mount = match unreadable.first() {
            Some((_, _, error)) => Some(*error),
            None => establish(&copies).err(),
        };
        let newest_claimed = claimed.iter().flatten().flatten().copied().max();
        // Newest first. A stable insertion sort of at most four candidates: selectors of the
        // same generation keep the order they were found in, as `sort_by` would keep them,
        // without linking a general slice sort (#660).
        for index in 1..candidates.len() {
            let mut at = index;
            while at > 0 && candidates[at - 1].generation < candidates[at].generation {
                candidates.swap(at - 1, at);
                at -= 1;
            }
        }
        let mut skipped = Vec::new();
        let mut last = SlateError::Corrupt(Corruption::NoValidSelector);
        for selector in candidates {
            let opened = VolumeGeometry::new(device.geometry(), selector.page_count)
                .map_err(|_| SlateError::Corrupt(Corruption::PageCountMismatch))
                .and_then(|geometry| {
                    selector.check_geometry(&geometry)?;
                    selector.features.mount_mode()?;
                    Ok(geometry)
                });
            let geometry = match opened {
                Ok(geometry) => geometry,
                Err(error) => {
                    skipped.push((selector.generation, error));
                    last = error;
                    continue;
                }
            };
            // A new cache for each candidate: nothing read for one candidate serves another.
            let mut io = page_cache(
                PageIo::with_geometry(device, geometry),
                DEFAULT_CACHE_BYTES,
                &no_faults(),
            );
            match validate_roots(&mut io, &selector) {
                Ok((allocator, record)) => {
                    let mut normal_mount = normal_mount;
                    if normal_mount.is_none() && !skipped.is_empty() {
                        normal_mount = skipped.first().map(|(_, error)| *error);
                    }
                    let report = SelectorReport {
                        generation: selector.generation,
                        copies: [[CopyFinding::Damaged; 2]; 2],
                    };
                    let disagreeing = valid
                        .iter()
                        .filter(|(_, _, other)| {
                            other.volume_uuid != selector.volume_uuid
                                || other.sector_size != selector.sector_size
                                || other.page_count != selector.page_count
                        })
                        .map(|(slot, copy, _)| (*slot, *copy))
                        .collect();
                    let may_be_older_than_acknowledged = normal_mount.is_some()
                        || newest_claimed.is_some_and(|newest| newest > selector.generation)
                        || !unreadable.is_empty();
                    return Ok(Self {
                        volume: Volume {
                            io,
                            selector,
                            allocator,
                            record,
                            mode: MountMode::ReadOnly,
                            options: MountOptions { read_only: true },
                            poisoned: false,
                            found: report,
                            restore_error: None,
                            selector_writes: 0,
                            report,
                            faults: no_faults(),
                            keys: None,
                            rotation: None,
                        },
                        report: RecoveryReport {
                            normal_mount,
                            claimed,
                            unreadable,
                            skipped,
                            disagreeing,
                            generation: selector.generation,
                            may_be_older_than_acknowledged,
                        },
                    });
                }
                Err(error) => {
                    skipped.push((selector.generation, error));
                    last = error;
                    device = io.into_base().into_inner();
                }
            }
        }
        Err(MountError {
            error: last,
            device,
        })
    }

    pub const fn report(&self) -> &RecoveryReport {
        &self.report
    }

    /// The inspected volume, read-only (the scrub's entry, `objects.rs`, #546).
    pub(super) fn inspected(&mut self) -> &mut Volume<D> {
        &mut self.volume
    }

    pub const fn generation(&self) -> u64 {
        self.volume.generation()
    }

    /// The inspection's page cache counters (#718: what its reads hold).
    pub const fn cache_stats(&self) -> CacheStats {
        self.volume.cache_stats()
    }

    pub const fn selector(&self) -> &Selector {
        self.volume.selector()
    }

    pub const fn roots(&self) -> VolumeRoots {
        self.volume.roots()
    }

    pub const fn volume_record(&self) -> VolumeRecord {
        self.volume.volume_record()
    }

    pub fn directory(&self) -> Result<BTree, SlateError> {
        self.volume.directory()
    }

    pub fn security(&self) -> Result<BTree, SlateError> {
        self.volume.security()
    }

    /// Read-only page access: writes are refused.
    pub fn reader(&mut self) -> Result<ReadPages<'_, D>, SlateError> {
        self.volume.reader()
    }

    pub fn scrub(&mut self) -> Result<ScrubReport, SlateError> {
        self.volume.scrub()
    }

    /// The device, ending the inspection.
    pub fn into_device(self) -> D {
        self.volume.into_device()
    }
}

/// Checks every root `selector` names before a mount accepts it, and returns the allocator
/// state and the volume record.
/// Refuses a mount (#546) whose security tree holds a record of a gated tag the selector's
/// feature words do not announce: a key record (0x03) without bit 0, an outcome record (0x05)
/// without bit 1, an orphan record (0x08) without bit 2, an alias record (0x06) without bit 3. Such
/// a tree was written outside the engine (`Volume::commit` refuses them all), for
/// example by clearing a bit in both selector copies, after which the engine would serve
/// ciphertext as file bytes. One range probe per tag, nothing decoded.
fn check_gated_tags(store: &mut dyn PageStore, selector: &Selector) -> Result<(), SlateError> {
    let security = BTree::open(security_identity()?, selector.security_root)?;
    for (tag, bit) in [
        (SECURITY_KEY_TAG, INCOMPAT_ENCRYPTED_EXTENTS),
        (OUTCOME_TAG, INCOMPAT_OUTCOME_RECORDS),
        (ORPHAN_TAG, INCOMPAT_ORPHAN_RECORDS),
        (SECURITY_ALIAS_TAG, INCOMPAT_FIXED_ALIASES),
    ] {
        if selector.features.incompatible & bit != 0 {
            continue;
        }
        let start = [tag];
        let end = [tag + 1];
        let mut cursor = security.range(
            store,
            Bound::Included(&start[..]),
            Bound::Excluded(&end[..]),
        )?;
        if cursor.next(store)?.is_some() {
            return Err(SlateError::UnsupportedFeatures(bit));
        }
    }
    Ok(())
}

fn validate_roots(
    store: &mut dyn PageStore,
    selector: &Selector,
) -> Result<(AllocatorState, VolumeRecord), SlateError> {
    let page_count = selector.page_count;
    // No root can be born after the generation that names it.
    for root in [
        selector.dataset_directory_root,
        selector.security_root,
        selector.free_root,
        selector.deferred_free_head,
    ] {
        if root.generation > selector.generation {
            return Err(Corruption::ChildGeneration.into());
        }
    }
    let allocator = AllocatorState::open(
        store,
        page_count,
        selector.generation,
        selector.free_root,
        selector.deferred_free_head,
    )?;

    let directory = BTree::open(directory_identity()?, selector.dataset_directory_root)?;
    directory.verify(store)?;
    let mut datasets = directory.range(store, Bound::Unbounded, Bound::Unbounded)?;
    while let Some(record) = datasets.next(store)? {
        let (dataset, root) = decode_directory_record(&record.key, &record.value)?;
        if root.generation > selector.generation {
            return Err(Corruption::ChildGeneration.into());
        }
        let identity =
            TreeIdentity::new(TreeId::DatasetData, dataset).map_err(|_| Corruption::BadRecord)?;
        // Reads and checks the data tree's root (and its leftmost path).
        BTree::open(identity, root)?.range(store, Bound::Unbounded, Bound::Unbounded)?;
    }

    let security = BTree::open(security_identity()?, selector.security_root)?;
    let value = security
        .get(store, &VOLUME_RECORD_KEY)?
        .ok_or(Corruption::MissingVolumeRecord)?;
    let record = VolumeRecord::decode(&value)?;
    Ok((allocator, record))
}

/// The scrub's page access: every read from the device below the page cache, never from
/// it, and writes refused.
struct DevicePages<'a, D> {
    io: &'a mut PageCache<PageIo<D>>,
}

impl<D: BlockDevice> PageStore for DevicePages<'_, D> {
    fn read_page(&mut self, page: u64, buffer: &mut [u8]) -> Result<(), SlateError> {
        self.io.base_mut().read_page(page, buffer)
    }

    fn read_node(
        &mut self,
        at: PageRef,
        expect: &NodeExpectation,
        buffer: &mut [u8],
    ) -> Result<(), SlateError> {
        self.io.read_node_from_device(at, expect, buffer)
    }

    fn write_page(&mut self, _page: u64, _buffer: &[u8]) -> Result<(), SlateError> {
        Err(SlateError::Unsupported)
    }
}

/// Read-only page access to a mounted volume, through its page cache: writes are refused.
pub struct ReadPages<'a, D> {
    io: &'a mut PageCache<PageIo<D>>,
}

impl<D: BlockDevice> PageStore for ReadPages<'_, D> {
    fn read_page(&mut self, page: u64, buffer: &mut [u8]) -> Result<(), SlateError> {
        self.io.read_page(page, buffer)
    }

    fn read_node(
        &mut self,
        at: PageRef,
        expect: &NodeExpectation,
        buffer: &mut [u8],
    ) -> Result<(), SlateError> {
        self.io.read_node(at, expect, buffer)
    }

    fn write_page(&mut self, _page: u64, _buffer: &[u8]) -> Result<(), SlateError> {
        Err(SlateError::Unsupported)
    }
}

/// The transaction forming generation N + 1: the staged store every write goes through,
/// the allocator, and the directory and security trees being built. Payload pages come
/// from [`SpaceTransaction::allocate_payload_page`] and are written to the store.
pub struct Transaction<'a, S> {
    store: StagedStore<'a, S>,
    space: SpaceTransaction,
    directory: BTree,
    security: BTree,
    generation: u64,
    record: VolumeRecord,
    /// Set when an operation failed after it started writing; the commit then refuses.
    failed: bool,
    /// The base selector's feature words (the commit never changes them).
    features: Features,
    /// The volume UUID (the AADs of encrypted extents bind it, #546).
    volume_uuid: [u8; 16],
    /// The volume's attached keys, if any (#546).
    keys: Option<&'a mut ExtentKeys>,
    /// The base generation's security tree S(N) (#546: cleanup frees an orphan only if its
    /// record, and so its fence, is already durable there).
    base_security: BTree,
    /// The key epoch new extents are sealed under: the volume record's, or the next one while
    /// a rotation is under way on this volume (#546).
    seal_epoch: u32,
    /// Set only by the rotation's engine-private publication: the commit then accepts a key
    /// epoch one above the base generation's, and no other change of it (#546).
    key_epoch_step: bool,
}

/// Everything a transaction's tree operations need at once.
pub struct TransactionParts<'t, 'a, S> {
    pub store: &'t mut StagedStore<'a, S>,
    pub space: &'t mut SpaceTransaction,
    /// D(N + 1) so far; replace it with the tree an operation returns.
    pub directory: &'t mut BTree,
    /// S(N + 1) so far.
    pub security: &'t mut BTree,
    /// N + 1: the birth generation of every node this transaction writes.
    pub generation: u64,
    /// The volume record as S(N + 1) holds it. Write it only through
    /// [`Transaction::set_volume_record`] or the object layer, which keep the tree and this
    /// copy in step.
    pub record: &'t mut VolumeRecord,
    /// Mark it when an operation failed after it started writing: the commit then refuses
    /// ([`SlateError::TransactionFailed`]). The mark cannot be cleared.
    pub failed: FailureMark<'t>,
    /// The volume's feature words, which say which record types this transaction may write
    /// (#545: orphan records only with `INCOMPAT_ORPHAN_RECORDS`). Read-only: a builder
    /// cannot widen them ([`TransactionParts::features`]).
    pub(super) features: Features,
    /// The volume UUID, which every extent AAD binds (#546).
    pub(super) volume_uuid: [u8; 16],
    /// The volume's attached keys (#546): the object layer seals and opens extents with them
    /// on an encrypted volume. Engine-private, so no builder outside the engine sees them.
    pub(super) keys: Option<&'t mut ExtentKeys>,
    /// S(N), the base generation's security tree (#546).
    pub(super) base_security: BTree,
    /// The key epoch new extents are sealed under (#546).
    pub(super) seal_epoch: u32,
    /// See [`Transaction`]'s field: only the rotation's publication sets it (#546).
    #[cfg_attr(not(feature = "test-hooks"), allow(dead_code))]
    pub(super) key_epoch_step: &'t mut bool,
}

/// A transaction's failure mark, set-only: once marked, the transaction cannot be committed
/// whatever its builder does afterwards (#542).
pub struct FailureMark<'t>(&'t mut bool);

impl FailureMark<'_> {
    /// Marks the transaction failed, for good.
    pub fn mark(&mut self) {
        *self.0 = true;
    }

    /// Whether the transaction is marked failed.
    pub fn is_marked(&self) -> bool {
        *self.0
    }
}

impl<S> TransactionParts<'_, '_, S> {
    /// The base selector's feature words. A transaction never changes them, and
    /// `Volume::commit` refuses one that holds a record type they do not announce (#545: a
    /// security record tagged 0x08 without `INCOMPAT_ORPHAN_RECORDS`).
    pub const fn features(&self) -> Features {
        self.features
    }
}

impl<'a, S: PageStore> Transaction<'a, S> {
    /// The generation this transaction forms.
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    pub const fn directory(&self) -> BTree {
        self.directory
    }

    pub const fn security(&self) -> BTree {
        self.security
    }

    /// The store, the allocator and both trees, borrowed together.
    pub fn parts(&mut self) -> TransactionParts<'_, 'a, S> {
        TransactionParts {
            store: &mut self.store,
            space: &mut self.space,
            directory: &mut self.directory,
            security: &mut self.security,
            generation: self.generation,
            record: &mut self.record,
            failed: FailureMark(&mut self.failed),
            features: self.features,
            volume_uuid: self.volume_uuid,
            keys: self.keys.as_deref_mut(),
            base_security: self.base_security,
            seal_epoch: self.seal_epoch,
            key_epoch_step: &mut self.key_epoch_step,
        }
    }

    /// The volume record as of the start of the transaction, or as last set.
    pub const fn volume_record(&self) -> VolumeRecord {
        self.record
    }

    /// Replaces the volume record in S(N + 1).
    pub fn set_volume_record(&mut self, record: VolumeRecord) -> Result<(), SlateError> {
        let parts = self.parts();
        write_volume_record(
            parts.store,
            parts.space,
            parts.security,
            parts.generation,
            parts.record,
            record,
        )
    }
}

/// Writes `next` as the volume record of S(N + 1) and as the transaction's copy `current`.
/// Refused ([`SlateError::HighWaterRewound`]) if it would lower a high-water or the boot
/// epoch below `current`: within a transaction or across one, they only rise (#542). Refused
/// ([`SlateError::KeyEpochChange`]) if it would change the key epoch at all: only the
/// rotation's publication moves it (`step_key_epoch`, #546).
pub(super) fn write_volume_record(
    store: &mut dyn PageStore,
    space: &mut dyn PageAllocator,
    security: &mut BTree,
    generation: u64,
    current: &mut VolumeRecord,
    next: VolumeRecord,
) -> Result<(), SlateError> {
    if next.rewinds(current) {
        return Err(SlateError::HighWaterRewound);
    }
    if next.key_epoch != current.key_epoch {
        return Err(SlateError::KeyEpochChange);
    }
    security.insert(store, space, generation, &VOLUME_RECORD_KEY, &next.encode())?;
    *current = next;
    Ok(())
}

/// The rotation's publication (#546, engine-private): raises the key epoch of S(N + 1) by
/// exactly one, and marks the transaction so its commit accepts that one change. Nothing else
/// writes the key epoch: [`write_volume_record`] refuses any change of it, and the commit
/// refuses any other key epoch than the base generation's however the record was written.
#[cfg(feature = "test-hooks")]
pub(super) fn step_key_epoch<S: PageStore>(
    parts: TransactionParts<'_, '_, S>,
) -> Result<u32, SlateError> {
    let TransactionParts {
        store,
        space,
        security,
        generation,
        record,
        key_epoch_step,
        ..
    } = parts;
    let to = record
        .key_epoch
        .checked_add(1)
        .ok_or(SlateError::KeyEpochChange)?;
    let next = VolumeRecord {
        key_epoch: to,
        ..*record
    };
    security.insert(store, space, generation, &VOLUME_RECORD_KEY, &next.encode())?;
    *record = next;
    *key_epoch_step = true;
    Ok(to)
}
