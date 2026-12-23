//! Field-level byte codecs, [`PageRef`] and the feature-flag words.

use super::geometry::FIRST_TREE_PAGE;
use super::{Corruption, SlateError};

/// Reads `N` bytes at `offset`, or fails with [`Corruption::Truncated`].
pub(crate) fn read_array<const N: usize>(
    bytes: &[u8],
    offset: usize,
) -> Result<[u8; N], SlateError> {
    let end = offset.checked_add(N).ok_or(Corruption::Truncated)?;
    let slice = bytes.get(offset..end).ok_or(Corruption::Truncated)?;
    let mut out = [0u8; N];
    out.copy_from_slice(slice);
    Ok(out)
}

pub(crate) fn read_u8(bytes: &[u8], offset: usize) -> Result<u8, SlateError> {
    Ok(read_array::<1>(bytes, offset)?[0])
}

pub(crate) fn read_u16(bytes: &[u8], offset: usize) -> Result<u16, SlateError> {
    Ok(u16::from_le_bytes(read_array(bytes, offset)?))
}

pub(crate) fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, SlateError> {
    Ok(u32::from_le_bytes(read_array(bytes, offset)?))
}

pub(crate) fn read_u64(bytes: &[u8], offset: usize) -> Result<u64, SlateError> {
    Ok(u64::from_le_bytes(read_array(bytes, offset)?))
}

/// Borrows `len` bytes at `offset`, or fails with [`Corruption::Truncated`].
pub(crate) fn read_slice(bytes: &[u8], offset: usize, len: usize) -> Result<&[u8], SlateError> {
    let end = offset.checked_add(len).ok_or(Corruption::Truncated)?;
    Ok(bytes.get(offset..end).ok_or(Corruption::Truncated)?)
}

/// True when every byte in `range` of `bytes` is zero (and the range exists).
pub(crate) fn is_zero(bytes: &[u8], start: usize, end: usize) -> Result<bool, SlateError> {
    let slice = bytes.get(start..end).ok_or(Corruption::Truncated)?;
    Ok(slice.iter().all(|byte| *byte == 0))
}

/// Copies `src` into `bytes` at `offset`. Encoders size their buffers first, so a failure
/// here is a broken encoder, reported as [`SlateError::InvalidEncoding`].
pub(crate) fn write_bytes(bytes: &mut [u8], offset: usize, src: &[u8]) -> Result<(), SlateError> {
    let end = offset
        .checked_add(src.len())
        .ok_or(SlateError::InvalidEncoding(Corruption::Truncated))?;
    bytes
        .get_mut(offset..end)
        .ok_or(SlateError::InvalidEncoding(Corruption::Truncated))?
        .copy_from_slice(src);
    Ok(())
}

/// Bytes in an encoded [`PageRef`].
pub const PAGE_REF_BYTES: usize = 24;

/// A reference to an immutable metadata node: page number u64, birth generation u64,
/// expected CRC-32C u32 and a zero u32, little-endian.
///
/// A reader checks the node it finds at `page` against `generation` and `checksum`, so a
/// valid but stale or misdirected node cannot stand in for the one the parent named. The
/// all-zero reference is null; it is allowed only as the head of an empty deferred-free
/// list (and as the end of that list), never as a tree root or child. No reference may
/// name a selector page.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PageRef {
    pub page: u64,
    pub generation: u64,
    pub checksum: u32,
}

impl PageRef {
    pub const NULL: Self = Self {
        page: 0,
        generation: 0,
        checksum: 0,
    };

    pub const fn is_null(&self) -> bool {
        self.page == 0 && self.generation == 0 && self.checksum == 0
    }

    pub fn encode(&self) -> [u8; PAGE_REF_BYTES] {
        let mut out = [0u8; PAGE_REF_BYTES];
        out[..8].copy_from_slice(&self.page.to_le_bytes());
        out[8..16].copy_from_slice(&self.generation.to_le_bytes());
        out[16..20].copy_from_slice(&self.checksum.to_le_bytes());
        out
    }

    /// Decodes exactly [`PAGE_REF_BYTES`] bytes. The reserved word must be zero; the
    /// result may be null, which the caller accepts only where null is allowed.
    pub fn decode(bytes: &[u8]) -> Result<Self, SlateError> {
        if bytes.len() != PAGE_REF_BYTES {
            return Err(Corruption::Truncated.into());
        }
        if read_u32(bytes, 20)? != 0 {
            return Err(Corruption::NonzeroReserved.into());
        }
        Ok(Self {
            page: read_u64(bytes, 0)?,
            generation: read_u64(bytes, 8)?,
            checksum: read_u32(bytes, 16)?,
        })
    }

    /// Checks a reference that must name a real node: not null and not a selector page.
    /// The volume bound is checked by the geometry when the page is read, and by
    /// [`PageRef::check_within`] where the page count is known.
    pub fn check_node(&self) -> Result<(), SlateError> {
        if self.is_null() {
            return Err(Corruption::NullPageRef.into());
        }
        if self.page < FIRST_TREE_PAGE {
            return Err(Corruption::PageRefToSelector.into());
        }
        Ok(())
    }

    /// [`PageRef::check_node`] plus the volume bound `page < page_count`.
    pub fn check_within(&self, page_count: u64) -> Result<(), SlateError> {
        self.check_node()?;
        if self.page >= page_count {
            return Err(Corruption::PageRefOutsideVolume.into());
        }
        Ok(())
    }
}

/// Incompatible feature bit 0: extents are encrypted (section 5). Without it the volume is
/// an unencrypted experimental fixture.
pub const INCOMPAT_ENCRYPTED_EXTENTS: u64 = 1 << 0;
/// Incompatible feature bit 1: the security tree may hold outcome records (tag 0x05, #544).
/// Outcome records are a security-tree tag, so an engine that does not know them must
/// refuse the mount rather than serve around them (section 4). The serial coordinator
/// writes them only on a volume that carries this bit.
pub const INCOMPAT_OUTCOME_RECORDS: u64 = 1 << 1;
/// Incompatible feature bit 2: the security tree may hold orphan records (tag 0x08, #545),
/// and data trees may hold objects with no child entry that only those records explain.
/// An engine that does not know them would serve a temporary to any caller or report hidden
/// objects as damage, so it must refuse the mount (section 4). The object layer writes orphan
/// records, and so creates temporaries and unlinks files too large for one transaction, only
/// on a volume that carries this bit.
pub const INCOMPAT_ORPHAN_RECORDS: u64 = 1 << 2;
/// Incompatible feature bit 3: the security tree may hold fixed-ID alias records (tag 0x06,
/// #706). An engine that does not know them would let an alias's target be removed, or resolve a
/// fixed ID some other way, so it must refuse the mount (section 4). Set only at format: without
/// it no alias is ever written.
pub const INCOMPAT_FIXED_ALIASES: u64 = 1 << 3;
/// Every incompatible feature whose on-disk meaning this reader knows. A selector with any
/// other incompatible bit is refused at decode.
pub const KNOWN_INCOMPATIBLE: u64 = INCOMPAT_ENCRYPTED_EXTENTS
    | INCOMPAT_OUTCOME_RECORDS
    | INCOMPAT_ORPHAN_RECORDS
    | INCOMPAT_FIXED_ALIASES;
/// Known incompatible features the engine cannot mount yet. Empty since #546 implemented
/// encrypted extents (bit 0): every known incompatible feature mounts. A feature the format
/// defines before the engine implements it goes here, so [`Features::mount_mode`] refuses it
/// rather than misread it.
pub const UNMOUNTABLE_INCOMPATIBLE: u64 = 0;
/// Every read-only-compatible feature this reader understands (none in format v1).
pub const KNOWN_READ_ONLY_COMPATIBLE: u64 = 0;
/// Every compatible feature this reader understands (none in format v1).
pub const KNOWN_COMPATIBLE: u64 = 0;

/// The three feature-flag words of a selector.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Features {
    /// Unknown bits may be ignored.
    pub compatible: u64,
    /// Unknown bits permit only a read-only mount.
    pub read_only_compatible: u64,
    /// Unknown bits refuse the mount.
    pub incompatible: u64,
}

/// What the feature words allow a mount to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MountMode {
    ReadWrite,
    ReadOnly,
}

impl Features {
    /// Incompatible bits this reader does not know.
    pub const fn unknown_incompatible(&self) -> u64 {
        self.incompatible & !KNOWN_INCOMPATIBLE
    }

    /// Applies the decode rules: an incompatible bit the engine cannot mount refuses the
    /// mount (an unknown one, which selector decoding already refuses, or one in
    /// [`UNMOUNTABLE_INCOMPATIBLE`]), an unknown read-only-compatible bit allows only a
    /// read-only mount, and unknown compatible bits are ignored.
    pub fn mount_mode(&self) -> Result<MountMode, SlateError> {
        let refused = self.unknown_incompatible() | (self.incompatible & UNMOUNTABLE_INCOMPATIBLE);
        if refused != 0 {
            return Err(SlateError::UnsupportedFeatures(refused));
        }
        if self.read_only_compatible & !KNOWN_READ_ONLY_COMPATIBLE != 0 {
            return Ok(MountMode::ReadOnly);
        }
        Ok(MountMode::ReadWrite)
    }

    /// Whether extents on this volume are encrypted.
    pub const fn encrypted_extents(&self) -> bool {
        self.incompatible & INCOMPAT_ENCRYPTED_EXTENTS != 0
    }
}
