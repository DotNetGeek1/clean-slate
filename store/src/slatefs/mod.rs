//! SlateFS format v1: page geometry, on-disk codecs and the paged copy-on-write B+ tree
//! (FS1b, #533). The contract is `docs/SLATEFS-CORE.md` section 3.
//!
//! This module is the bottom of the SlateFS engine. It holds no filesystem policy: there
//! is no allocator, commit protocol, mount, object or name here. A tree takes its page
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
//! Every integer is encoded field by field in little-endian order (big-endian only for
//! ordered key parts); nothing relies on Rust struct layout. Corrupt input returns
//! [`SlateError::Corrupt`] and never panics.
//!
//! The engine does not depend on `native-abi` (section 7 of the specification): nothing
//! under `slatefs/` names it, and it uses only `alloc`, `clean-slate-block` and this
//! crate's CRC-32C, plus the RustCrypto AEAD and HKDF crates in [`crypto`] (extent
//! encryption, #536). `store/tests/slatefs_tree.rs` checks that by reading these sources.

#![forbid(unsafe_code)]

mod codec;
pub mod crypto;
mod geometry;
mod node;
mod selector;
mod tree;

use clean_slate_block::BlockIoError;

pub use codec::{
    Features, MountMode, PageRef, INCOMPAT_ENCRYPTED_EXTENTS, KNOWN_COMPATIBLE, KNOWN_INCOMPATIBLE,
    KNOWN_READ_ONLY_COMPATIBLE, PAGE_REF_BYTES, UNMOUNTABLE_INCOMPATIBLE,
};
pub use geometry::{
    PageIo, PageStore, VolumeGeometry, FIRST_TREE_PAGE, MIN_VOLUME_PAGES, PAGE_SIZE, SELECTOR_SLOTS,
};
pub use node::{
    decode_node, encode_node, ChildEntry, FreeRange, Node, NodeBody, NodeExpectation, NodeHeader,
    NodeType, Record, TreeId, DEFERRED_FREE_NEXT_OFFSET, MAX_LEVEL, NODE_CRC_OFFSET,
    NODE_HEADER_BYTES, NODE_MAGIC,
};
pub use selector::{
    Selector, FORMAT_VERSION, SELECTOR_CRC_OFFSET, SELECTOR_HEADER_BYTES, SELECTOR_MAGIC,
};
pub use tree::{
    BTree, Cursor, PageAllocator, TreeIdentity, TreeStats, MAX_KEY_BYTES, MAX_TREE_HEIGHT,
    MAX_VALUE_BYTES, MIN_KEY_BYTES,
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
    /// Records could not be packed into two nodes. Unreachable within the key and value
    /// bounds; reported rather than assumed.
    NodeOverflow,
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
    /// A node read or write named a selector page (0 or 1).
    SelectorPage(u64),
    /// A selector slot other than 0 or 1.
    InvalidSlot(u8),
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
    /// The same page is reachable twice in one tree.
    DuplicatePage,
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
