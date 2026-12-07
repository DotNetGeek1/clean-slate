//! Page geometry and page I/O over a [`BlockDevice`].

use alloc::vec::Vec;
use core::ops::Range;

use clean_slate_block::{BlockDevice, BlockGeometry};

use super::codec::PageRef;
use super::node::NodeExpectation;
use super::{GeometryError, SlateError};

/// Bytes in a page; every metadata node is exactly one page.
pub const PAGE_SIZE: usize = 4096;
const PAGE_BYTES: u32 = 4096;
/// The smallest volume, in pages.
pub const MIN_VOLUME_PAGES: u64 = 256;
/// Selector slots (banks): generation g is published in slot g mod 2.
pub const SELECTOR_SLOTS: u64 = 2;
/// Independently stored copies of each slot's selector (mirrored selectors, #541).
pub const SELECTOR_COPIES: u64 = 2;
/// Pages 0 to 3 hold the selector copies (copy c of slot s on page s + 2c: slot 0 on
/// pages 0 and 2, slot 1 on pages 1 and 3) and are never allocated.
pub const SELECTOR_PAGES: u64 = SELECTOR_SLOTS * SELECTOR_COPIES;
/// The first page a node may live in.
pub const FIRST_TREE_PAGE: u64 = SELECTOR_PAGES;

/// The page holding copy `copy` of selector slot `slot`, or `None` past the four copies.
pub const fn selector_page(slot: u64, copy: u64) -> Option<u64> {
    if slot >= SELECTOR_SLOTS || copy >= SELECTOR_COPIES {
        return None;
    }
    Some(slot + SELECTOR_SLOTS * copy)
}

/// The volume's page geometry over its device: 4096-byte pages over 512- or 4096-byte
/// logical sectors, page `p` at LBA `p * (4096 / sector size)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VolumeGeometry {
    sector_size: u32,
    sectors_per_page: u32,
    page_count: u64,
    max_transfer_blocks: u32,
}

impl VolumeGeometry {
    /// A volume of `page_count` pages at the start of `device`.
    pub fn new(device: BlockGeometry, page_count: u64) -> Result<Self, SlateError> {
        let sector_size = device.logical_block_size();
        if sector_size != 512 && sector_size != 4096 {
            return Err(GeometryError::UnsupportedSectorSize(sector_size).into());
        }
        if page_count < MIN_VOLUME_PAGES {
            return Err(GeometryError::TooFewPages(page_count).into());
        }
        let sectors_per_page = PAGE_BYTES / sector_size;
        let sectors = page_count
            .checked_mul(u64::from(sectors_per_page))
            .ok_or(GeometryError::AddressOverflow)?;
        if sectors > device.block_count() {
            return Err(GeometryError::VolumeExceedsDevice.into());
        }
        Ok(Self {
            sector_size,
            sectors_per_page,
            page_count,
            max_transfer_blocks: device.max_transfer_blocks(),
        })
    }

    /// The largest whole-page volume on `device`; trailing sectors that do not make a
    /// whole page are never touched.
    pub fn whole_device(device: BlockGeometry) -> Result<Self, SlateError> {
        let sector_size = device.logical_block_size();
        if sector_size != 512 && sector_size != 4096 {
            return Err(GeometryError::UnsupportedSectorSize(sector_size).into());
        }
        Self::new(
            device,
            device.block_count() / u64::from(PAGE_BYTES / sector_size),
        )
    }

    pub const fn sector_size(&self) -> u32 {
        self.sector_size
    }

    pub const fn sectors_per_page(&self) -> u32 {
        self.sectors_per_page
    }

    pub const fn page_count(&self) -> u64 {
        self.page_count
    }

    pub const fn max_transfer_blocks(&self) -> u32 {
        self.max_transfer_blocks
    }

    /// The first LBA of `page`, which must lie inside the volume.
    pub fn page_lba(&self, page: u64) -> Result<u64, SlateError> {
        if page >= self.page_count {
            return Err(GeometryError::PageOutsideVolume(page).into());
        }
        Ok(page
            .checked_mul(u64::from(self.sectors_per_page))
            .ok_or(GeometryError::AddressOverflow)?)
    }

    /// Checks that `page` may hold a node: inside the volume and not a selector page
    /// (pages 0 to 3).
    pub fn check_node_page(&self, page: u64) -> Result<(), SlateError> {
        if page < FIRST_TREE_PAGE {
            return Err(GeometryError::SelectorPage(page).into());
        }
        self.page_lba(page).map(|_| ())
    }
}

/// Whole-page reads and writes of node pages. [`PageIo`] implements it over a block
/// device; the page cache (`PageCache`, #557) implements it over its buffers.
///
/// The tree, the allocator, the scrub and mount take it as `&mut dyn PageStore`, so their code
/// is compiled once whatever store they run on (#660): one indirect call per page, next to
/// the page's CRC and decode.
pub trait PageStore {
    /// Reads node page `page` into `buffer`, which is [`PAGE_SIZE`] bytes.
    fn read_page(&mut self, page: u64, buffer: &mut [u8]) -> Result<(), SlateError>;

    /// Reads the node `at` names, which the caller will decode against `at` and `expect`,
    /// into `buffer`. The default reads the page; a store that keeps pages (the page cache,
    /// #557) uses the reference to validate what it keeps and to refuse a kept page that
    /// is not the one `at` names.
    fn read_node(
        &mut self,
        at: PageRef,
        expect: &NodeExpectation,
        buffer: &mut [u8],
    ) -> Result<(), SlateError> {
        let _ = expect;
        self.read_page(at.page, buffer)
    }

    /// Writes [`PAGE_SIZE`] bytes from `buffer` to node page `page`. A page is written
    /// once after allocation and never edited in place.
    fn write_page(&mut self, page: u64, buffer: &[u8]) -> Result<(), SlateError>;
}

/// Page and selector I/O against a block device, inside one [`VolumeGeometry`].
///
/// Node I/O refuses the selector pages and every page at or past the page count before
/// issuing a request, and every transfer is split into whole-sector requests of at most
/// `max_transfer_blocks` sectors, so no request leaves the volume or exceeds what the
/// device accepts.
pub struct PageIo<D> {
    device: D,
    geometry: VolumeGeometry,
}

impl<D: BlockDevice> PageIo<D> {
    /// Page I/O for a volume of `page_count` pages at the start of `device`.
    pub fn new(device: D, page_count: u64) -> Result<Self, SlateError> {
        let geometry = VolumeGeometry::new(device.geometry(), page_count)?;
        Ok(Self { device, geometry })
    }

    /// Page I/O over `device` with a geometry already checked against it
    /// ([`VolumeGeometry::new`] on `device.geometry()`).
    pub(crate) const fn with_geometry(device: D, geometry: VolumeGeometry) -> Self {
        Self { device, geometry }
    }

    pub const fn geometry(&self) -> VolumeGeometry {
        self.geometry
    }

    pub const fn device(&self) -> &D {
        &self.device
    }

    pub fn device_mut(&mut self) -> &mut D {
        &mut self.device
    }

    pub fn into_inner(self) -> D {
        self.device
    }

    /// Reads copy `copy` of selector `slot`, the first logical sector of its page
    /// ([`selector_page`]), into `sector`.
    pub fn read_selector(
        &mut self,
        slot: u8,
        copy: u8,
        sector: &mut [u8],
    ) -> Result<(), SlateError> {
        let lba = selector_lba(&self.geometry, slot, copy)?;
        check_len(sector.len(), self.geometry.sector_size)?;
        read_blocks(&mut self.device, lba, 1, sector)
    }

    /// Writes copy `copy` of selector `slot`; the rest of the selector page is never
    /// written.
    pub fn write_selector(&mut self, slot: u8, copy: u8, sector: &[u8]) -> Result<(), SlateError> {
        let lba = selector_lba(&self.geometry, slot, copy)?;
        check_len(sector.len(), self.geometry.sector_size)?;
        write_blocks(&mut self.device, lba, 1, sector)
    }

    pub fn flush(&mut self) -> Result<(), SlateError> {
        Ok(self.device.flush()?)
    }
}

// The device-facing work of [`PageIo`] is written once over `dyn BlockDevice`, so a second
// device type (`format`'s borrowed device) adds only the thin generic wrappers (#660). The
// dispatch is one indirect call per device request.

fn read_blocks(
    device: &mut dyn BlockDevice,
    lba: u64,
    blocks: u32,
    buffer: &mut [u8],
) -> Result<(), SlateError> {
    device.read_blocks(lba, blocks, buffer)?;
    Ok(())
}

fn write_blocks(
    device: &mut dyn BlockDevice,
    lba: u64,
    blocks: u32,
    buffer: &[u8],
) -> Result<(), SlateError> {
    device.write_blocks(lba, blocks, buffer)?;
    Ok(())
}

fn selector_lba(geometry: &VolumeGeometry, slot: u8, copy: u8) -> Result<u64, SlateError> {
    if u64::from(slot) >= SELECTOR_SLOTS {
        return Err(GeometryError::InvalidSlot(slot).into());
    }
    let page =
        selector_page(u64::from(slot), u64::from(copy)).ok_or(GeometryError::InvalidCopy(copy))?;
    geometry.page_lba(page)
}

fn check_len(len: usize, expected: u32) -> Result<(), SlateError> {
    if usize::try_from(expected).ok() != Some(len) {
        return Err(SlateError::InvalidBuffer { len });
    }
    Ok(())
}

/// Splits one page transfer into sector-aligned requests of at most
/// `max_transfer_blocks` sectors: (first LBA, sectors, byte range of the page).
fn requests(geometry: &VolumeGeometry, page: u64, len: usize) -> Result<Vec<Request>, SlateError> {
    geometry.check_node_page(page)?;
    check_len(len, PAGE_BYTES)?;
    let first_lba = geometry.page_lba(page)?;
    let sector_bytes =
        usize::try_from(geometry.sector_size).map_err(|_| GeometryError::AddressOverflow)?;
    let mut requests = Vec::new();
    let mut done: u32 = 0;
    while done < geometry.sectors_per_page {
        let blocks = (geometry.sectors_per_page - done).min(geometry.max_transfer_blocks);
        let lba = first_lba
            .checked_add(u64::from(done))
            .ok_or(GeometryError::AddressOverflow)?;
        let start = usize::try_from(done)
            .ok()
            .and_then(|done| done.checked_mul(sector_bytes))
            .ok_or(GeometryError::AddressOverflow)?;
        let end = usize::try_from(blocks)
            .ok()
            .and_then(|blocks| blocks.checked_mul(sector_bytes))
            .and_then(|bytes| bytes.checked_add(start))
            .ok_or(GeometryError::AddressOverflow)?;
        requests.push(Request {
            lba,
            blocks,
            bytes: start..end,
        });
        done = done
            .checked_add(blocks)
            .ok_or(GeometryError::AddressOverflow)?;
    }
    Ok(requests)
}

/// One device request of a page transfer.
struct Request {
    lba: u64,
    blocks: u32,
    bytes: Range<usize>,
}

impl<D: BlockDevice> PageStore for PageIo<D> {
    fn read_page(&mut self, page: u64, buffer: &mut [u8]) -> Result<(), SlateError> {
        read_node_page(&mut self.device, &self.geometry, page, buffer)
    }

    fn write_page(&mut self, page: u64, buffer: &[u8]) -> Result<(), SlateError> {
        write_node_page(&mut self.device, &self.geometry, page, buffer)
    }
}

fn read_node_page(
    device: &mut dyn BlockDevice,
    geometry: &VolumeGeometry,
    page: u64,
    buffer: &mut [u8],
) -> Result<(), SlateError> {
    for request in requests(geometry, page, buffer.len())? {
        let chunk = buffer
            .get_mut(request.bytes)
            .ok_or(SlateError::InvalidBuffer { len: PAGE_SIZE })?;
        read_blocks(device, request.lba, request.blocks, chunk)?;
    }
    Ok(())
}

fn write_node_page(
    device: &mut dyn BlockDevice,
    geometry: &VolumeGeometry,
    page: u64,
    buffer: &[u8],
) -> Result<(), SlateError> {
    for request in requests(geometry, page, buffer.len())? {
        let chunk = buffer
            .get(request.bytes)
            .ok_or(SlateError::InvalidBuffer { len: PAGE_SIZE })?;
        write_blocks(device, request.lba, request.blocks, chunk)?;
    }
    Ok(())
}
