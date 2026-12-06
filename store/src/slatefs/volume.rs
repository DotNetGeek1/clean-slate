//! Format, two-selector commit and mount (FS1c, #541): `docs/SLATEFS-CORE.md` section 3
//! ("Selector") and section 6 ("Commit and mount").
//!
//! **Format** is explicit and never happens at mount. [`format`] checks the target the
//! caller authorised (its logical sector size and the page count, which must fit the
//! device), refuses a target that is not blank unless overwriting it was authorised
//! ([`Overwrite`]), and writes genesis: pages 0 to 4 reserved, an empty dataset-directory
//! root leaf at page 2, a security root leaf at page 3 holding the volume record (zero
//! high-waters and cursors, key epoch 0, the names crate's Unicode version), the free root
//! at page 4 holding `[5, page_count)` and an empty retirement list. It zeroes both selector
//! pages and flushes, writes the roots and flushes, then publishes generation 0 in slot 0
//! and flushes. Slot 1 stays zero until generation 1. A crash before the last flush leaves
//! no valid selector, which mount refuses ([`Corruption::NoValidSelector`]): a torn first
//! format is never reinitialised by mount.
//!
//! **Commit.** [`Volume::commit`] runs one [`Transaction`] that builds the dataset
//! directory D(N + 1) and the security tree S(N + 1) on a [`StagedStore`]; the planner
//! builds F(N + 1) and R(N + 1) from it in memory, so all four roots come from one plan
//! and nothing is written until the plan is complete and checked. Then, in this order:
//!
//! 1. write every page of the plan. Each comes from F(N), which holds no page N reaches,
//!    and no page of R(N) (pages N − 1 reaches and N does not), so no page either selector
//!    on disk names is overwritten;
//! 2. flush, so the pages are durable before any selector names them (a write-back cache
//!    may otherwise persist the selector first);
//! 3. write the selector of generation N + 1, carrying all four roots and the parent
//!    generation N, into slot (N + 1) mod 2: the slot of N − 1, which no recovery needs once
//!    N is durable;
//! 4. flush, after which the commit is acknowledged (the call returns `Ok`).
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
//! **Mount.** [`Volume::mount`] decodes both selectors independently and takes the highest
//! generation. A slot is invalid (a torn write or never written) only when it lacks the
//! magic or fails its CRC-32C. An intact selector that breaks any other format v1 rule
//! (header length, slot parity, sector size, reserved bytes, PageRefs, parent generation)
//! still counts for the newest generation and, if it is the newest, refuses the mount, as
//! does one with an unknown incompatible feature; an intact selector of an unknown format
//! version refuses the mount outright. Two selectors of equal generation, or a valid older
//! one of another UUID, sector size or page count, refuse too; the older selector is checked
//! for nothing else. A newest valid selector with an unmountable feature, a geometry that
//! does not fit or any root that fails validation refuses the mount: it never falls back to
//! the older selector and never takes a root from it. A read error refuses the mount.
//! Validation reads the free tree and the list whole ([`AllocatorState::open`]), the
//! directory tree whole with the root node of every dataset's data tree, and the security
//! root's volume record. A read-write mount flushes before it reads the selectors, so a
//! device taken from a poisoned writer cannot show a cached, non-durable generation.
//! [`Volume::other_selector_damaged`] reports a mount whose other slot holds a damaged
//! selector. On failure the device comes back in [`MountError`].
//!
//! **Read-only mounts** (an unknown read-only-compatible feature, a read-only device, or
//! [`MountOptions::read_only`]) never write or flush; mutating calls return
//! [`SlateError::Unsupported`]. Because a read-only mount neither flushes nor makes anything
//! durable, on a device taken from a poisoned writer it may report a cached generation that
//! a crash can still lose: a read-write mount or [`Volume::reopen`] is how to learn a failed
//! commit's outcome. A read-write mount writes nothing until the first commit.
//!
//! **For the storage service (#550).** Call [`Volume::reopen`] (or mount a device again)
//! only once every request given to the device has reached a terminal completion or the
//! device was reset: with the queued block interface a timed-out selector write could land
//! after the mount read the selectors. When a commit after a delete is refused with
//! [`SlateError::NoSpace`], call [`Volume::reclaim`] once and retry: the freed pages are free
//! in the reclaim's generation and allocatable from the one after. [`format`] treats pages
//! 0 to 4 reading as zero as blank; the user interface must still ask for explicit
//! authorisation before formatting any device.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::ops::Bound;

use clean_slate_block::{BlockDevice, BlockGeometry, BlockIoError};

use super::codec::{Features, MountMode, PageRef, KNOWN_COMPATIBLE, KNOWN_READ_ONLY_COMPATIBLE};
use super::free_tree::{genesis_free_root, GENESIS_FIRST_FREE_PAGE, GENESIS_FREE_ROOT_PAGE};
use super::geometry::{PageIo, PageStore, VolumeGeometry, PAGE_SIZE, SELECTOR_SLOTS};
use super::node::{encode_node, NodeBody, Record, TreeId};
#[cfg(feature = "test-hooks")]
use super::planner::PlannerFault;
use super::planner::{AllocatorState, PlanSummary, SpaceTransaction, StagedStore};
use super::scrub::{decode_directory_record, scrub, ScrubReport, VolumeRoots, RECORD_VERSION};
use super::selector::{Selector, SELECTOR_GENERATION_OFFSET, SELECTOR_MAGIC};
use super::tree::{BTree, TreeIdentity};
use super::{Corruption, GeometryError, SlateError};

/// Security-tree record tag of the volume record.
pub const VOLUME_RECORD_TAG: u8 = 0x01;
/// The volume record's key: the tag and an empty key body.
pub const VOLUME_RECORD_KEY: [u8; 1] = [VOLUME_RECORD_TAG];
/// Bytes in the volume record's value: version u8, object epoch, extent ID, grant ID
/// high-waters and boot epoch (u64 each), change-feed oldest generation u64 and ordinal u32,
/// current key epoch u32, Unicode version u32.
pub const VOLUME_RECORD_BYTES: usize = 1 + 8 * 4 + 8 + 4 + 4 + 4;
/// Where genesis puts the empty dataset-directory root.
pub const GENESIS_DIRECTORY_ROOT_PAGE: u64 = 2;
/// Where genesis puts the security root with the volume record.
pub const GENESIS_SECURITY_ROOT_PAGE: u64 = 3;
/// Pages genesis writes: the two selector pages and the three roots.
pub const GENESIS_RESERVED_PAGES: u64 = GENESIS_FIRST_FREE_PAGE;

const _: () = assert!(GENESIS_FREE_ROOT_PAGE == 4 && GENESIS_RESERVED_PAGES == 5);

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
    /// Refuse unless every page format writes (pages 0 to 4) reads as zero.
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
/// [`Overwrite::Authorised`], pages 0 to 4 read as zero. Then: zero both selector pages,
/// flush, write the three genesis roots, flush, write generation 0 to slot 0, flush.
///
/// On an error after the first write the target is left without a valid selector or with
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
    let sector = selector.encode()?;

    // Old selectors are gone, durably, before any genesis root lands: a crash from here
    // on leaves no valid selector of whatever the target held before.
    page.fill(0);
    for slot in 0..SELECTOR_SLOTS {
        raw_page(device, &geometry, slot, &mut page, true)?;
    }
    device.flush()?;
    let mut io = PageIo::new(Borrowed(device), request.page_count)?;
    io.write_page(GENESIS_DIRECTORY_ROOT_PAGE, &directory_bytes)?;
    io.write_page(GENESIS_SECURITY_ROOT_PAGE, &security_bytes)?;
    io.write_page(GENESIS_FREE_ROOT_PAGE, &free_bytes)?;
    io.flush()?;
    io.write_selector(selector.slot(), &sector)?;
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
    /// Mount splices: it takes the security root from the older valid selector.
    pub splice_security_root: bool,
    /// Armed on every transaction's planner.
    pub planner: Option<PlannerFault>,
}

/// Without `test-hooks` there is no fault to arm.
#[cfg(not(feature = "test-hooks"))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct VolumeFaults;

#[cfg(not(feature = "test-hooks"))]
const fn no_faults() -> VolumeFaults {
    VolumeFaults
}

#[cfg(feature = "test-hooks")]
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

/// A mounted SlateFS volume: the selector of the current generation, its allocator state
/// and its volume record, over page I/O on the device.
pub struct Volume<D> {
    io: PageIo<D>,
    selector: Selector,
    allocator: AllocatorState,
    record: VolumeRecord,
    mode: MountMode,
    options: MountOptions,
    poisoned: bool,
    fell_back: bool,
    faults: VolumeFaults,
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

/// One decoded selector slot.
enum Slot {
    Valid(Selector),
    /// Intact (its CRC-32C holds), but with incompatible features this reader does not
    /// know.
    Unknown {
        generation: u64,
        unknown: u64,
    },
    /// Intact, but breaking a format v1 rule: a selector no torn write produced. It counts
    /// for the newest generation and refuses the mount if it is the newest.
    Malformed {
        generation: u64,
        error: SlateError,
    },
    /// Not a selector: never written (all zero), or torn (its CRC-32C fails). `damaged` is
    /// set when the slot is not all zero and starts with the selector magic.
    Invalid {
        damaged: bool,
    },
}

impl Slot {
    /// Classifies the sector read from slot `read_slot`. Only a missing magic, a failed
    /// CRC-32C or a wrong buffer make a slot invalid; any other refusal comes from an intact
    /// selector. An intact selector of a format version this reader does not know refuses the
    /// mount outright: its generation cannot be compared.
    fn decode(sector: &[u8], read_slot: u8) -> Result<Self, SlateError> {
        Ok(match Selector::decode_header(sector, read_slot) {
            Ok(selector) => Self::Valid(selector),
            Err(SlateError::UnknownIncompatibleFeatures {
                generation,
                unknown,
            }) => Self::Unknown {
                generation,
                unknown,
            },
            Err(SlateError::Corrupt(Corruption::BadMagic | Corruption::SelectorChecksum))
            | Err(SlateError::InvalidBuffer { .. }) => Self::Invalid {
                damaged: sector.starts_with(&SELECTOR_MAGIC)
                    && sector.iter().any(|byte| *byte != 0),
            },
            Err(error @ SlateError::Corrupt(Corruption::UnsupportedVersion(_))) => {
                return Err(error)
            }
            Err(error) => {
                let mut generation = [0u8; 8];
                generation.copy_from_slice(
                    sector
                        .get(SELECTOR_GENERATION_OFFSET..SELECTOR_GENERATION_OFFSET + 8)
                        .ok_or(Corruption::Truncated)?,
                );
                Self::Malformed {
                    generation: u64::from_le_bytes(generation),
                    error,
                }
            }
        })
    }

    fn generation(&self) -> Option<u64> {
        match self {
            Self::Valid(selector) => Some(selector.generation),
            Self::Unknown { generation, .. } | Self::Malformed { generation, .. } => {
                Some(*generation)
            }
            Self::Invalid { .. } => None,
        }
    }
}

/// What reading both selector slots decided.
struct Chosen {
    selector: Selector,
    older: Option<Selector>,
    /// The other slot holds a damaged selector (see [`Volume::other_selector_damaged`]).
    fell_back: bool,
    mode: MountMode,
}

/// Reads both selector slots and chooses (see the module notes).
fn choose_selector<D: BlockDevice>(
    device: &mut D,
    options: &MountOptions,
) -> Result<Chosen, SlateError> {
    let device_geometry = device.geometry();
    let sector_size = device_geometry.logical_block_size();
    if sector_size != 512 && sector_size != 4096 {
        return Err(GeometryError::UnsupportedSectorSize(sector_size).into());
    }
    let sector_bytes = usize::try_from(sector_size).map_err(|_| GeometryError::AddressOverflow)?;
    let sectors_per_page = u64::from(4096 / sector_size);
    let mut slots = Vec::with_capacity(2);
    for slot in 0..SELECTOR_SLOTS {
        let lba = slot
            .checked_mul(sectors_per_page)
            .ok_or(GeometryError::AddressOverflow)?;
        if lba >= device_geometry.block_count() {
            return Err(GeometryError::VolumeExceedsDevice.into());
        }
        let mut sector = vec![0u8; sector_bytes];
        // A read error is not an invalid slot: it fails the mount.
        device.read_blocks(lba, 1, &mut sector)?;
        let read_slot = u8::try_from(slot).map_err(|_| GeometryError::InvalidSlot(u8::MAX))?;
        slots.push(Slot::decode(&sector, read_slot)?);
    }
    let (newest, older) = match (slots[0].generation(), slots[1].generation()) {
        (None, None) => return Err(Corruption::NoValidSelector.into()),
        (Some(a), Some(b)) if a == b => return Err(Corruption::EqualGenerations.into()),
        (Some(a), Some(b)) if a > b => (&slots[0], &slots[1]),
        (Some(_), Some(_)) | (None, Some(_)) => (&slots[1], &slots[0]),
        (Some(_), None) => (&slots[0], &slots[1]),
    };
    let selector = match newest {
        Slot::Valid(selector) => *selector,
        Slot::Unknown {
            generation,
            unknown,
        } => {
            return Err(SlateError::UnknownIncompatibleFeatures {
                generation: *generation,
                unknown: *unknown,
            })
        }
        Slot::Malformed { error, .. } => return Err(*error),
        Slot::Invalid { .. } => return Err(Corruption::NoValidSelector.into()),
    };
    let (older, fell_back) = match older {
        Slot::Valid(older) => (Some(*older), false),
        Slot::Invalid { damaged } => (None, *damaged),
        Slot::Unknown { .. } | Slot::Malformed { .. } => (None, false),
    };
    if let Some(older) = older {
        if older.volume_uuid != selector.volume_uuid
            || older.page_count != selector.page_count
            || older.sector_size != selector.sector_size
        {
            return Err(Corruption::VolumeMismatch.into());
        }
    }
    let geometry = VolumeGeometry::new(device_geometry, selector.page_count)
        .map_err(|_| SlateError::Corrupt(Corruption::PageCountMismatch))?;
    selector.check_geometry(&geometry)?;
    let mut mode = selector.features.mount_mode()?;
    if options.read_only || device_geometry.is_read_only() {
        mode = MountMode::ReadOnly;
    }
    Ok(Chosen {
        selector,
        older,
        fell_back,
        mode,
    })
}

impl<D: BlockDevice> Volume<D> {
    /// Mounts the volume on `device` (see the module notes). A read-write mount flushes the
    /// device before it reads the selectors, so the generation it finds is durable, and
    /// writes nothing else; a read-only mount neither writes nor flushes. On failure the
    /// device comes back with the error.
    pub fn mount(device: D, options: MountOptions) -> Result<Self, MountError<D>> {
        Self::mount_inner(device, options, no_faults())
    }

    /// [`Volume::mount`] with deliberate faults armed (tests only).
    #[cfg(feature = "test-hooks")]
    pub fn mount_with_faults(
        device: D,
        options: MountOptions,
        faults: VolumeFaults,
    ) -> Result<Self, MountError<D>> {
        Self::mount_inner(device, options, faults)
    }

    fn mount_inner(
        mut device: D,
        options: MountOptions,
        faults: VolumeFaults,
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
        let Chosen {
            selector,
            older,
            fell_back,
            mode,
        } = chosen;

        #[cfg(feature = "test-hooks")]
        let selector = match older {
            Some(older) if faults.splice_security_root => Selector {
                security_root: older.security_root,
                ..selector
            },
            _ => selector,
        };
        #[cfg(not(feature = "test-hooks"))]
        let _ = older;

        let geometry = match VolumeGeometry::new(device.geometry(), selector.page_count) {
            Ok(geometry) => geometry,
            Err(error) => return Err(MountError { error, device }),
        };
        let mut io = PageIo::with_geometry(device, geometry);
        match validate_roots(&mut io, &selector) {
            Ok((allocator, record)) => Ok(Self {
                io,
                selector,
                allocator,
                record,
                mode,
                options,
                poisoned: false,
                fell_back,
                faults,
            }),
            Err(error) => Err(MountError {
                error,
                device: io.into_inner(),
            }),
        }
    }

    /// Mounts again from the selectors on the device with the same options (a read-write
    /// mount flushes first). After a poisoning error this is how the caller learns the
    /// outcome: the generation it finds is durable, so a commit landed exactly when that
    /// generation is the one it formed. Only call it once every request the device was
    /// given has reached a terminal completion or the device was reset: a queued write that
    /// lands late (a timed-out selector write) would change what the mount reads.
    pub fn reopen(self) -> Result<Self, MountError<D>> {
        let options = self.options;
        let faults = self.faults;
        Self::mount_inner(self.io.into_inner(), options, faults)
    }

    /// Whether the slot this mount did not choose holds a damaged selector (not all zero,
    /// starting with the selector magic, failing its CRC-32C). Never set for genesis's
    /// zeroed slot 1. It covers three situations this reader cannot tell apart: the older
    /// selector was damaged (nothing is lost), the newest commit's selector write was
    /// interrupted (that commit was never acknowledged, nothing is lost), or the newest,
    /// acknowledged selector was damaged afterwards (one acknowledged commit is lost). Slot
    /// parity does not help: the damaged slot is always the one the next commit writes, and
    /// a damaged selector's generation field cannot be trusted. Report a possible loss, not
    /// a certain one.
    pub const fn other_selector_damaged(&self) -> bool {
        self.fell_back
    }

    /// The device, giving up the mount.
    pub fn into_device(self) -> D {
        self.io.into_inner()
    }

    /// The device, for inspection.
    pub const fn device(&self) -> &D {
        self.io.device()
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

    /// Read-only page access to the current generation's pages.
    pub fn reader(&mut self) -> Result<ReadPages<'_, D>, SlateError> {
        if self.poisoned {
            return Err(SlateError::Poisoned);
        }
        Ok(ReadPages { io: &mut self.io })
    }

    /// Scrubs the current generation (section 6, step 5).
    pub fn scrub(&mut self) -> Result<ScrubReport, SlateError> {
        let roots = self.roots();
        let mut reader = self.reader()?;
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
        F: FnOnce(&mut Transaction<'_, PageIo<D>>) -> Result<(), SlateError>,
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
        F: FnOnce(&mut Transaction<'_, PageIo<D>>) -> Result<(), SlateError>,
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
        F: FnOnce(&mut Transaction<'_, PageIo<D>>) -> Result<(), SlateError>,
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
        };
        build(&mut transaction)?;
        let Transaction {
            mut store,
            space,
            directory,
            security,
            ..
        } = transaction;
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
        let sector = next.encode()?;

        // The writes start: any error from here on poisons the writer.
        self.poisoned = true;
        let summary = plan.publish(&mut self.io)?;
        if !self.omit_first_flush() {
            self.io.flush()?;
        }
        self.io.write_selector(next.slot(), &sector)?;
        self.io.flush()?;
        self.poisoned = false;

        self.selector = next;
        self.allocator = summary.state.clone();
        self.record = record;
        Ok(Committed::Published {
            generation,
            summary: Box::new(summary),
        })
    }

    fn omit_first_flush(&self) -> bool {
        #[cfg(feature = "test-hooks")]
        {
            self.faults.omit_first_flush
        }
        #[cfg(not(feature = "test-hooks"))]
        {
            false
        }
    }
}

/// Checks every root `selector` names before a mount accepts it, and returns the allocator
/// state and the volume record.
fn validate_roots<S: PageStore>(
    store: &mut S,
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

/// Read-only page access to a mounted volume: writes are refused.
pub struct ReadPages<'a, D> {
    io: &'a mut PageIo<D>,
}

impl<D: BlockDevice> PageStore for ReadPages<'_, D> {
    fn read_page(&mut self, page: u64, buffer: &mut [u8]) -> Result<(), SlateError> {
        self.io.read_page(page, buffer)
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
        }
    }

    /// The volume record as of the start of the transaction, or as last set.
    pub const fn volume_record(&self) -> VolumeRecord {
        self.record
    }

    /// Replaces the volume record in S(N + 1).
    pub fn set_volume_record(&mut self, record: VolumeRecord) -> Result<(), SlateError> {
        self.security.insert(
            &mut self.store,
            &mut self.space,
            self.generation,
            &VOLUME_RECORD_KEY,
            &record.encode(),
        )?;
        self.record = record;
        Ok(())
    }
}
