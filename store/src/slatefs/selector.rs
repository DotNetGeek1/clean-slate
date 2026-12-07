//! The selector: one logical sector at the start of page 0 or 1 naming the roots of one
//! generation.

use alloc::vec;
use alloc::vec::Vec;

use super::codec::{
    is_zero, read_array, read_u16, read_u32, read_u64, read_u8, write_bytes, Features, PageRef,
};
use super::geometry::{VolumeGeometry, MIN_VOLUME_PAGES, SELECTOR_COPIES, SELECTOR_SLOTS};
use super::{crc32c_with_zeroed_field, Corruption, SlateError};

pub const SELECTOR_MAGIC: [u8; 8] = *b"SLATEFS1";
pub const FORMAT_VERSION: u16 = 1;
pub const SELECTOR_HEADER_BYTES: usize = 192;
pub const SELECTOR_CRC_OFFSET: usize = 184;

const OFF_VERSION: usize = 8;
const OFF_HEADER_LEN: usize = 10;
const OFF_SECTOR_SIZE: usize = 12;
const OFF_PAGE_COUNT: usize = 16;
const OFF_UUID: usize = 24;
const OFF_GENERATION: usize = 40;
/// Where a selector holds its generation (format v1).
pub(crate) const SELECTOR_GENERATION_OFFSET: usize = OFF_GENERATION;
const OFF_SLOT: usize = 48;
const OFF_COPY: usize = 49;
const OFF_COMPATIBLE: usize = 56;
const OFF_RO_COMPATIBLE: usize = 64;
const OFF_INCOMPATIBLE: usize = 72;
const OFF_DIRECTORY_ROOT: usize = 80;
const OFF_SECURITY_ROOT: usize = 104;
const OFF_FREE_ROOT: usize = 128;
const OFF_DEFERRED_FREE: usize = 152;
const OFF_PARENT_GENERATION: usize = 176;
const OFF_TRAILING_ZERO: usize = 188;

/// One generation's selector header (format v1). Generation `g` always lives in slot
/// `g mod 2`, so the slot is derived, not stored separately.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Selector {
    /// Logical sector bytes of the device the volume was formatted on (512 or 4096).
    pub sector_size: u32,
    pub page_count: u64,
    pub volume_uuid: [u8; 16],
    pub generation: u64,
    pub features: Features,
    pub dataset_directory_root: PageRef,
    pub security_root: PageRef,
    pub free_root: PageRef,
    /// Null only when the deferred-free list is empty.
    pub deferred_free_head: PageRef,
    /// The previous generation of the linear commit chain (0 in genesis).
    pub parent_generation: u64,
}

impl Selector {
    /// The slot this generation is written to.
    pub const fn slot(&self) -> u8 {
        (self.generation % SELECTOR_SLOTS) as u8
    }

    /// [`Selector::encode_copy`] for copy 0.
    pub fn encode(&self) -> Result<Vec<u8>, SlateError> {
        self.encode_copy(0)
    }

    /// Encodes the selector as copy `copy` (0 or 1) of its slot, one logical sector of
    /// `sector_size` bytes: the header (the copy number at offset 49), then zeros, with the
    /// CRC-32C at offset 184 over the whole sector. Refuses a selector the decoder would
    /// reject.
    pub fn encode_copy(&self, copy: u8) -> Result<Vec<u8>, SlateError> {
        if u64::from(copy) >= SELECTOR_COPIES {
            return Err(SlateError::InvalidEncoding(Corruption::CopyMismatch));
        }
        self.validate().map_err(|error| match error {
            SlateError::Corrupt(reason) => SlateError::InvalidEncoding(reason),
            other => other,
        })?;
        let len = usize::try_from(self.sector_size)
            .map_err(|_| SlateError::InvalidEncoding(Corruption::SectorSizeMismatch))?;
        let mut sector = vec![0u8; len];
        write_bytes(&mut sector, 0, &SELECTOR_MAGIC)?;
        write_bytes(&mut sector, OFF_VERSION, &FORMAT_VERSION.to_le_bytes())?;
        write_bytes(
            &mut sector,
            OFF_HEADER_LEN,
            &(SELECTOR_HEADER_BYTES as u16).to_le_bytes(),
        )?;
        write_bytes(
            &mut sector,
            OFF_SECTOR_SIZE,
            &self.sector_size.to_le_bytes(),
        )?;
        write_bytes(&mut sector, OFF_PAGE_COUNT, &self.page_count.to_le_bytes())?;
        write_bytes(&mut sector, OFF_UUID, &self.volume_uuid)?;
        write_bytes(&mut sector, OFF_GENERATION, &self.generation.to_le_bytes())?;
        write_bytes(&mut sector, OFF_SLOT, &[self.slot(), copy])?;
        write_bytes(
            &mut sector,
            OFF_COMPATIBLE,
            &self.features.compatible.to_le_bytes(),
        )?;
        write_bytes(
            &mut sector,
            OFF_RO_COMPATIBLE,
            &self.features.read_only_compatible.to_le_bytes(),
        )?;
        write_bytes(
            &mut sector,
            OFF_INCOMPATIBLE,
            &self.features.incompatible.to_le_bytes(),
        )?;
        write_bytes(
            &mut sector,
            OFF_DIRECTORY_ROOT,
            &self.dataset_directory_root.encode(),
        )?;
        write_bytes(&mut sector, OFF_SECURITY_ROOT, &self.security_root.encode())?;
        write_bytes(&mut sector, OFF_FREE_ROOT, &self.free_root.encode())?;
        write_bytes(
            &mut sector,
            OFF_DEFERRED_FREE,
            &self.deferred_free_head.encode(),
        )?;
        write_bytes(
            &mut sector,
            OFF_PARENT_GENERATION,
            &self.parent_generation.to_le_bytes(),
        )?;
        let crc = crc32c_with_zeroed_field(&sector, SELECTOR_CRC_OFFSET)?;
        write_bytes(&mut sector, SELECTOR_CRC_OFFSET, &crc.to_le_bytes())?;
        Ok(sector)
    }

    /// Decodes and checks copy 0 of the selector read from slot `read_slot` of a volume
    /// with `geometry`: [`Selector::decode_header`] then [`Selector::check_geometry`].
    pub fn decode(
        sector: &[u8],
        read_slot: u8,
        geometry: &VolumeGeometry,
    ) -> Result<Self, SlateError> {
        if usize::try_from(geometry.sector_size()).ok() != Some(sector.len()) {
            return Err(SlateError::InvalidBuffer { len: sector.len() });
        }
        let selector = Self::decode_header(sector, read_slot)?;
        selector.check_geometry(geometry)?;
        Ok(selector)
    }

    /// Decodes and checks the selector in `sector`, a whole logical sector (512 or 4096
    /// bytes) read from copy 0 of slot `read_slot`, knowing nothing of the device but its sector
    /// size.
    ///
    /// The checks run in this order. Integrity first: the magic, the CRC-32C (so a torn
    /// sector reports [`Corruption::SelectorChecksum`] whatever bytes it holds), the format
    /// version (so an intact selector of a newer format reports
    /// [`Corruption::UnsupportedVersion`]), the header length, and the slot (0 or 1,
    /// matching the generation's parity and the slot it was read from). Then the
    /// incompatible feature word: an unknown bit returns
    /// [`SlateError::UnknownIncompatibleFeatures`] with the generation, before any other
    /// field is checked, because such a selector may follow rules this reader does not
    /// know and must still count as the newest selector. Only then the format v1 rules:
    /// sector size, reserved bytes, PageRefs and the parent generation.
    pub fn decode_header(sector: &[u8], read_slot: u8) -> Result<Self, SlateError> {
        Self::decode_copy(sector, read_slot, 0)
    }

    /// [`Selector::decode_header`] for the sector read from copy `read_copy` of slot
    /// `read_slot`: the copy field must name that copy, as the slot field must name the
    /// slot (both before the incompatible features).
    pub fn decode_copy(sector: &[u8], read_slot: u8, read_copy: u8) -> Result<Self, SlateError> {
        if sector.len() != 512 && sector.len() != 4096 {
            return Err(SlateError::InvalidBuffer { len: sector.len() });
        }
        if read_array::<8>(sector, 0)? != SELECTOR_MAGIC {
            return Err(Corruption::BadMagic.into());
        }
        if read_u32(sector, SELECTOR_CRC_OFFSET)?
            != crc32c_with_zeroed_field(sector, SELECTOR_CRC_OFFSET)?
        {
            return Err(Corruption::SelectorChecksum.into());
        }
        let version = read_u16(sector, OFF_VERSION)?;
        if version != FORMAT_VERSION {
            return Err(Corruption::UnsupportedVersion(version).into());
        }
        let header_len = read_u16(sector, OFF_HEADER_LEN)?;
        if usize::from(header_len) != SELECTOR_HEADER_BYTES {
            return Err(Corruption::BadHeaderLength(header_len).into());
        }
        let generation = read_u64(sector, OFF_GENERATION)?;
        let slot = read_u8(sector, OFF_SLOT)?;
        if u64::from(slot) != generation % SELECTOR_SLOTS || slot != read_slot {
            return Err(Corruption::SlotMismatch.into());
        }
        if read_u8(sector, OFF_COPY)? != read_copy || u64::from(read_copy) >= SELECTOR_COPIES {
            return Err(Corruption::CopyMismatch.into());
        }
        let features = Features {
            compatible: read_u64(sector, OFF_COMPATIBLE)?,
            read_only_compatible: read_u64(sector, OFF_RO_COMPATIBLE)?,
            incompatible: read_u64(sector, OFF_INCOMPATIBLE)?,
        };
        let unknown = features.unknown_incompatible();
        if unknown != 0 {
            return Err(SlateError::UnknownIncompatibleFeatures {
                generation,
                unknown,
            });
        }

        let sector_size = read_u32(sector, OFF_SECTOR_SIZE)?;
        if usize::try_from(sector_size).ok() != Some(sector.len()) {
            return Err(Corruption::SectorSizeMismatch.into());
        }
        if !is_zero(sector, OFF_COPY + 1, OFF_COMPATIBLE)?
            || !is_zero(sector, OFF_TRAILING_ZERO, sector.len())?
        {
            return Err(Corruption::NonzeroReserved.into());
        }
        let selector = Self {
            sector_size,
            page_count: read_u64(sector, OFF_PAGE_COUNT)?,
            volume_uuid: read_array(sector, OFF_UUID)?,
            generation,
            features,
            dataset_directory_root: PageRef::decode(&read_array::<24>(
                sector,
                OFF_DIRECTORY_ROOT,
            )?)?,
            security_root: PageRef::decode(&read_array::<24>(sector, OFF_SECURITY_ROOT)?)?,
            free_root: PageRef::decode(&read_array::<24>(sector, OFF_FREE_ROOT)?)?,
            deferred_free_head: PageRef::decode(&read_array::<24>(sector, OFF_DEFERRED_FREE)?)?,
            parent_generation: read_u64(sector, OFF_PARENT_GENERATION)?,
        };
        selector.validate()?;
        Ok(selector)
    }

    /// Checks that a decoded selector describes the volume `geometry` it was read from:
    /// the same logical sector size and page count.
    pub fn check_geometry(&self, geometry: &VolumeGeometry) -> Result<(), SlateError> {
        if self.sector_size != geometry.sector_size() {
            return Err(Corruption::SectorSizeMismatch.into());
        }
        if self.page_count != geometry.page_count() {
            return Err(Corruption::PageCountMismatch.into());
        }
        Ok(())
    }

    /// The rules every selector satisfies whatever device it is read from.
    fn validate(&self) -> Result<(), SlateError> {
        let unknown = self.features.unknown_incompatible();
        if unknown != 0 {
            return Err(SlateError::UnknownIncompatibleFeatures {
                generation: self.generation,
                unknown,
            });
        }
        if self.sector_size != 512 && self.sector_size != 4096 {
            return Err(Corruption::SectorSizeMismatch.into());
        }
        if self.page_count < MIN_VOLUME_PAGES {
            return Err(Corruption::PageCountMismatch.into());
        }
        for root in [
            self.dataset_directory_root,
            self.security_root,
            self.free_root,
        ] {
            root.check_within(self.page_count)?;
        }
        if !self.deferred_free_head.is_null() {
            self.deferred_free_head.check_within(self.page_count)?;
        }
        let expected_parent = self.generation.saturating_sub(1);
        if self.parent_generation != expected_parent {
            return Err(Corruption::ParentGeneration.into());
        }
        Ok(())
    }
}
