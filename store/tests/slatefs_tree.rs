//! SlateFS FS1b (#533): page geometry, the selector, PageRef and node codecs, and the
//! paged copy-on-write B+ tree, checked against golden bytes, an independent `BTreeMap`
//! model and hand-built corrupt pages. `docs/SLATEFS-CORE.md` section 3 is the contract.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;

use clean_slate_block::fake::FakeBlockDevice;
use clean_slate_block::{
    BlockDevice, BlockDeviceId, BlockGeometry, BlockIoError, BlockTransportError,
};
use clean_slate_store::slatefs::{
    crc32c, decode_node, encode_node, BTree, ChildEntry, Corruption, Features, FreeRange,
    GeometryError, MountMode, NodeBody, NodeExpectation, NodeType, PageAllocator, PageIo, PageRef,
    PageStore, Record, Selector, SlateError, TreeId, TreeIdentity, VolumeGeometry, FIRST_TREE_PAGE,
    MAX_KEY_BYTES, MAX_TREE_HEIGHT, MAX_VALUE_BYTES, NODE_CRC_OFFSET, PAGE_SIZE,
    SELECTOR_CRC_OFFSET, UNMOUNTABLE_INCOMPATIBLE,
};

const SELECTOR_GOLDEN: &[u8] = include_bytes!("fixtures/slatefs/selector_512.bin");
const LEAF_GOLDEN: &[u8] = include_bytes!("fixtures/slatefs/leaf.bin");
const INTERNAL_GOLDEN: &[u8] = include_bytes!("fixtures/slatefs/internal.bin");
const SELECTOR_4096_GOLDEN: &[u8] = include_bytes!("fixtures/slatefs/selector_4096.bin");
const EMPTY_ROOT_GOLDEN: &[u8] = include_bytes!("fixtures/slatefs/empty_root.bin");
const DEFERRED_FREE_GOLDEN: &[u8] = include_bytes!("fixtures/slatefs/deferred_free.bin");

const PAGES: u64 = 1024;
const OWNER: u64 = 7;

// ---------------------------------------------------------------------------------------
// Test support: a deterministic generator, a recording device and a test allocator.
// ---------------------------------------------------------------------------------------

/// xorshift64*: deterministic and seedable.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }
}

/// One request the device saw.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Request {
    write: bool,
    lba: u64,
    blocks: u32,
}

/// A fake device that records every request and every request outside `limit` sectors.
struct RecordingDevice {
    inner: FakeBlockDevice,
    limit: u64,
    requests: Vec<Request>,
    outside: Vec<Request>,
}

impl RecordingDevice {
    fn new(geometry: BlockGeometry, limit: u64) -> Self {
        Self {
            inner: FakeBlockDevice::new(geometry).unwrap(),
            limit,
            requests: Vec::new(),
            outside: Vec::new(),
        }
    }

    fn record(&mut self, write: bool, lba: u64, blocks: u32) {
        let request = Request { write, lba, blocks };
        if lba + u64::from(blocks) > self.limit {
            self.outside.push(request);
        }
        self.requests.push(request);
    }
}

impl BlockDevice for RecordingDevice {
    fn geometry(&self) -> BlockGeometry {
        self.inner.geometry()
    }

    fn read_blocks(
        &mut self,
        lba: u64,
        blocks: u32,
        buffer: &mut [u8],
    ) -> Result<(), BlockIoError> {
        self.record(false, lba, blocks);
        self.inner.read_blocks(lba, blocks, buffer)
    }

    fn write_blocks(&mut self, lba: u64, blocks: u32, buffer: &[u8]) -> Result<(), BlockIoError> {
        self.record(true, lba, blocks);
        self.inner.write_blocks(lba, blocks, buffer)
    }

    fn flush(&mut self) -> Result<(), BlockIoError> {
        self.inner.flush()
    }
}

/// Hands out pages from 2 upward. With `reuse`, a retired page goes back on the free list
/// at once (fine here: no crash model, and the old root is dropped after each operation);
/// without it, nothing is ever reused, so old roots stay readable. It can be told to fail
/// its Nth allocation or its retire call.
struct TestAllocator {
    next: u64,
    limit: u64,
    reuse: bool,
    free: Vec<u64>,
    allocations: usize,
    retired: Vec<PageRef>,
    fail_allocation: Option<usize>,
    fail_retire: bool,
}

impl TestAllocator {
    fn new(limit: u64, reuse: bool) -> Self {
        Self {
            next: FIRST_TREE_PAGE,
            limit,
            reuse,
            free: Vec::new(),
            allocations: 0,
            retired: Vec::new(),
            fail_allocation: None,
            fail_retire: false,
        }
    }
}

impl PageAllocator for TestAllocator {
    fn allocate_page(&mut self) -> Result<u64, SlateError> {
        self.allocations += 1;
        if self.fail_allocation == Some(self.allocations) {
            return Err(SlateError::NoSpace);
        }
        if let Some(page) = self.free.pop() {
            return Ok(page);
        }
        if self.next >= self.limit {
            return Err(SlateError::NoSpace);
        }
        self.next += 1;
        Ok(self.next - 1)
    }

    fn retire_pages(&mut self, pages: &[PageRef]) -> Result<(), SlateError> {
        if self.fail_retire {
            return Err(SlateError::NoSpace);
        }
        self.retired.extend_from_slice(pages);
        if self.reuse {
            self.free.extend(pages.iter().map(|page| page.page));
        }
        Ok(())
    }
}

/// A page store that fails its Nth write.
struct FailingStore<'a> {
    inner: &'a mut PageIo<FakeBlockDevice>,
    fail_write: Option<usize>,
    writes: usize,
}

impl PageStore for FailingStore<'_> {
    fn read_page(&mut self, page: u64, buffer: &mut [u8]) -> Result<(), SlateError> {
        self.inner.read_page(page, buffer)
    }

    fn write_page(&mut self, page: u64, buffer: &[u8]) -> Result<(), SlateError> {
        self.writes += 1;
        if self.fail_write == Some(self.writes) {
            return Err(SlateError::Io(BlockIoError::Transport(
                BlockTransportError::DeviceFault,
            )));
        }
        self.inner.write_page(page, buffer)
    }
}

fn block_geometry(sector_size: u32, blocks: u64, max_transfer: u32) -> BlockGeometry {
    BlockGeometry::new(
        BlockDeviceId::new(533),
        sector_size,
        blocks,
        max_transfer,
        false,
    )
    .unwrap()
}

fn volume(sector_size: u32, max_transfer: u32) -> PageIo<FakeBlockDevice> {
    let sectors = PAGES * u64::from(4096 / sector_size);
    let device = FakeBlockDevice::new(block_geometry(sector_size, sectors, max_transfer)).unwrap();
    PageIo::new(device, PAGES).unwrap()
}

fn identity() -> TreeIdentity {
    TreeIdentity::new(TreeId::DatasetData, OWNER).unwrap()
}

fn expectation(level: Option<u8>) -> NodeExpectation {
    NodeExpectation {
        tree: TreeId::DatasetData,
        owner: OWNER,
        level,
    }
}

fn corrupt(reason: Corruption) -> SlateError {
    SlateError::Corrupt(reason)
}

/// Recomputes a node's in-page CRC after a patch and returns the reference to it.
fn reseal_node(bytes: &mut [u8], page: u64, generation: u64) -> PageRef {
    bytes[NODE_CRC_OFFSET..NODE_CRC_OFFSET + 4].fill(0);
    let checksum = crc32c(bytes);
    bytes[NODE_CRC_OFFSET..NODE_CRC_OFFSET + 4].copy_from_slice(&checksum.to_le_bytes());
    PageRef {
        page,
        generation,
        checksum,
    }
}

/// Recomputes a selector's CRC after a patch.
fn reseal_selector(sector: &mut [u8]) {
    sector[SELECTOR_CRC_OFFSET..SELECTOR_CRC_OFFSET + 4].fill(0);
    let checksum = crc32c(sector);
    sector[SELECTOR_CRC_OFFSET..SELECTOR_CRC_OFFSET + 4].copy_from_slice(&checksum.to_le_bytes());
}

fn record(key: &[u8], value: &[u8]) -> Record {
    Record {
        key: key.to_vec(),
        value: value.to_vec(),
    }
}

fn leaf(records: &[(&[u8], &[u8])]) -> NodeBody {
    NodeBody::Leaf(
        records
            .iter()
            .map(|(key, value)| record(key, value))
            .collect(),
    )
}

/// Encodes `body` at `page` for the test tree and writes it.
fn put(
    store: &mut PageIo<FakeBlockDevice>,
    page: u64,
    generation: u64,
    level: u8,
    body: &NodeBody,
) -> PageRef {
    let (bytes, at) =
        encode_node(TreeId::DatasetData, OWNER, page, generation, level, body).unwrap();
    store.write_page(page, &bytes).unwrap();
    at
}

fn read(store: &mut PageIo<FakeBlockDevice>, page: u64) -> Vec<u8> {
    let mut bytes = vec![0u8; PAGE_SIZE];
    store.read_page(page, &mut bytes).unwrap();
    bytes
}

fn all(tree: &BTree, store: &mut PageIo<FakeBlockDevice>) -> Vec<(Vec<u8>, Vec<u8>)> {
    collect(tree, store, Bound::Unbounded, Bound::Unbounded)
}

fn collect(
    tree: &BTree,
    store: &mut PageIo<FakeBlockDevice>,
    start: Bound<&[u8]>,
    end: Bound<&[u8]>,
) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut cursor = tree.range(store, start, end).unwrap();
    let mut out = Vec::new();
    while let Some(record) = cursor.next(store).unwrap() {
        out.push((record.key, record.value));
    }
    out
}

/// An 8-byte big-endian key with a tag byte, as the record schemas build them.
fn numbered(n: u64) -> Vec<u8> {
    let mut key = vec![0x02];
    key.extend_from_slice(&n.to_be_bytes());
    key
}

// ---------------------------------------------------------------------------------------
// Geometry and page I/O.
// ---------------------------------------------------------------------------------------

#[test]
fn crc32c_matches_published_check_value() {
    assert_eq!(crc32c(b"123456789"), 0xE306_9283);
    assert_eq!(crc32c(&[]), 0);
}

#[test]
fn geometry_maps_pages_to_lbas_with_checked_arithmetic() {
    let small = VolumeGeometry::new(block_geometry(512, 256 * 8, 8), 256).unwrap();
    assert_eq!(small.sectors_per_page(), 8);
    assert_eq!(small.page_lba(0).unwrap(), 0);
    assert_eq!(small.page_lba(3).unwrap(), 24);
    assert_eq!(small.page_lba(255).unwrap(), 2040);
    assert_eq!(
        small.page_lba(256),
        Err(SlateError::Geometry(GeometryError::PageOutsideVolume(256)))
    );
    assert_eq!(
        small.page_lba(u64::MAX),
        Err(SlateError::Geometry(GeometryError::PageOutsideVolume(
            u64::MAX
        )))
    );
    assert_eq!(
        small.check_node_page(1),
        Err(SlateError::Geometry(GeometryError::SelectorPage(1)))
    );

    let large = VolumeGeometry::new(block_geometry(4096, 300, 1), 300).unwrap();
    assert_eq!(large.sectors_per_page(), 1);
    assert_eq!(large.page_lba(299).unwrap(), 299);

    assert_eq!(
        VolumeGeometry::new(block_geometry(1024, 4096, 8), 256),
        Err(SlateError::Geometry(GeometryError::UnsupportedSectorSize(
            1024
        )))
    );
    assert_eq!(
        VolumeGeometry::new(block_geometry(512, 4096, 8), 255),
        Err(SlateError::Geometry(GeometryError::TooFewPages(255)))
    );
    assert_eq!(
        VolumeGeometry::new(block_geometry(512, 256 * 8 - 1, 8), 256),
        Err(SlateError::Geometry(GeometryError::VolumeExceedsDevice))
    );
    // A page count whose sector count overflows u64 is refused, not wrapped.
    assert_eq!(
        VolumeGeometry::new(block_geometry(512, u64::MAX / 512, 8), u64::MAX / 4),
        Err(SlateError::Geometry(GeometryError::AddressOverflow))
    );
    // A device with a trailing partial page: the volume stops at the last whole page.
    let trailing = VolumeGeometry::whole_device(block_geometry(512, 300 * 8 + 5, 8)).unwrap();
    assert_eq!(trailing.page_count(), 300);
}

#[test]
fn page_io_splits_every_transfer_into_bounded_sector_aligned_requests() {
    for (sector_size, max_transfer, expected) in [
        (512, 1, vec![1; 8]),
        (512, 3, vec![3, 3, 2]),
        (512, 7, vec![7, 1]),
        (512, 8, vec![8]),
        (512, 64, vec![8]),
        (4096, 1, vec![1]),
        (4096, 4, vec![1]),
    ] {
        let spp = u64::from(4096 / sector_size);
        let device = RecordingDevice::new(
            block_geometry(sector_size, 256 * spp, max_transfer),
            256 * spp,
        );
        let mut io = PageIo::new(device, 256).unwrap();
        let page: Vec<u8> = (0..PAGE_SIZE).map(|i| (i * 31 % 251) as u8).collect();
        io.write_page(5, &page).unwrap();
        let mut back = vec![0u8; PAGE_SIZE];
        io.read_page(5, &mut back).unwrap();
        assert_eq!(back, page, "{sector_size}/{max_transfer}");

        let requests = &io.device().requests;
        for write in [true, false] {
            let ours: Vec<_> = requests.iter().filter(|r| r.write == write).collect();
            assert_eq!(
                ours.iter().map(|r| r.blocks).collect::<Vec<_>>(),
                expected,
                "{sector_size}/{max_transfer}"
            );
            let mut lba = 5 * spp;
            for request in ours {
                assert_eq!(request.lba, lba);
                assert!(request.blocks <= max_transfer);
                lba += u64::from(request.blocks);
            }
            assert_eq!(lba, 6 * spp);
        }
    }
}

#[test]
fn page_io_issues_no_request_outside_the_volume_or_to_selector_pages() {
    // The device is larger than the volume; nothing may touch the sectors past it.
    let volume_sectors = 256 * 8;
    let device = RecordingDevice::new(
        block_geometry(512, volume_sectors + 8 * 9 + 3, 3),
        volume_sectors,
    );
    let mut io = PageIo::new(device, 256).unwrap();
    let mut buffer = vec![0u8; PAGE_SIZE];
    assert_eq!(
        io.read_page(256, &mut buffer),
        Err(SlateError::Geometry(GeometryError::PageOutsideVolume(256)))
    );
    assert_eq!(
        io.write_page(u64::MAX, &buffer),
        Err(SlateError::Geometry(GeometryError::PageOutsideVolume(
            u64::MAX
        )))
    );
    for page in [0, 1, 2, 3] {
        assert_eq!(
            io.read_page(page, &mut buffer),
            Err(SlateError::Geometry(GeometryError::SelectorPage(page)))
        );
        assert_eq!(
            io.write_page(page, &buffer),
            Err(SlateError::Geometry(GeometryError::SelectorPage(page)))
        );
    }
    assert_eq!(
        io.read_page(5, &mut buffer[..512]),
        Err(SlateError::InvalidBuffer { len: 512 })
    );
    let mut sector = vec![0u8; 512];
    assert_eq!(
        io.read_selector(2, 0, &mut sector),
        Err(SlateError::Geometry(GeometryError::InvalidSlot(2)))
    );
    assert_eq!(
        io.read_selector(0, 2, &mut sector),
        Err(SlateError::Geometry(GeometryError::InvalidCopy(2)))
    );
    assert!(io.device().requests.is_empty());

    // Selector copies are one sector at the start of pages 0 to 3: copy c of slot s on
    // page s + 2c.
    io.write_selector(1, 0, &sector).unwrap();
    io.read_selector(0, 0, &mut sector).unwrap();
    io.write_selector(0, 1, &sector).unwrap();
    io.read_selector(1, 1, &mut sector).unwrap();
    assert_eq!(
        io.device().requests,
        [
            Request {
                write: true,
                lba: 8,
                blocks: 1
            },
            Request {
                write: false,
                lba: 0,
                blocks: 1
            },
            Request {
                write: true,
                lba: 16,
                blocks: 1
            },
            Request {
                write: false,
                lba: 24,
                blocks: 1
            },
        ]
    );

    // A whole tree workload stays inside the volume, with an allocator that hands out
    // every page up to the last one.
    let mut allocator = TestAllocator::new(256, true);
    let mut tree = BTree::create(&mut io, &mut allocator, identity(), 1).unwrap();
    let mut rng = Rng::new(9);
    for generation in 2..400 {
        let key = numbered(rng.next() % 300);
        if rng.below(4) == 0 {
            tree.remove(&mut io, &mut allocator, generation, &key)
                .unwrap();
        } else {
            let value = {
                let len = rng.below(MAX_VALUE_BYTES + 1);
                rng.bytes(len)
            };
            tree.insert(&mut io, &mut allocator, generation, &key, &value)
                .unwrap();
        }
    }
    tree.verify(&mut io).unwrap();
    assert!(io.device().outside.is_empty(), "{:?}", io.device().outside);
    assert!(io.device().requests.iter().all(|r| r.blocks <= 3));
}

// ---------------------------------------------------------------------------------------
// Golden fixtures. `fixtures/slatefs/make_golden.py` builds them from the specification
// with its own encoder.
// ---------------------------------------------------------------------------------------

fn golden_selector() -> Selector {
    Selector {
        sector_size: 512,
        page_count: 256,
        volume_uuid: core::array::from_fn(|i| 0x10 + i as u8),
        generation: 5,
        features: Features {
            compatible: 0,
            read_only_compatible: 0,
            incompatible: 1,
        },
        dataset_directory_root: PageRef {
            page: 4,
            generation: 5,
            checksum: 0x1122_3344,
        },
        security_root: PageRef {
            page: 5,
            generation: 4,
            checksum: 0x5566_7788,
        },
        free_root: PageRef {
            page: 6,
            generation: 5,
            checksum: 0x99AA_BBCC,
        },
        deferred_free_head: PageRef {
            page: 9,
            generation: 5,
            checksum: 0x0D0E_0F10,
        },
        parent_generation: 4,
    }
}

fn geometry_512() -> VolumeGeometry {
    VolumeGeometry::new(block_geometry(512, 256 * 8, 8), 256).unwrap()
}

#[test]
fn golden_selector_bytes() {
    let encoded = golden_selector().encode().unwrap();
    assert_eq!(encoded, SELECTOR_GOLDEN);
    // A few fields by offset, independent of either encoder.
    assert_eq!(&encoded[0..8], b"SLATEFS1");
    assert_eq!(encoded[48], 1, "generation 5 lives in slot 1");
    assert_eq!(u64::from_le_bytes(encoded[72..80].try_into().unwrap()), 1);
    assert_eq!(u64::from_le_bytes(encoded[152..160].try_into().unwrap()), 9);
    assert!(encoded[192..].iter().all(|b| *b == 0));

    let decoded = Selector::decode(SELECTOR_GOLDEN, 1, &geometry_512()).unwrap();
    assert_eq!(decoded, golden_selector());
    assert_eq!(decoded.slot(), 1);
    assert!(decoded.features.encrypted_extents());
}

#[test]
fn golden_leaf_and_internal_node_bytes() {
    let body = leaf(&[(b"alpha", b"1"), (b"beta", b""), (b"gamma", &[0, 1, 2])]);
    let (bytes, leaf_ref) = encode_node(TreeId::DatasetData, 7, 10, 3, 0, &body).unwrap();
    assert_eq!(bytes, LEAF_GOLDEN);
    assert_eq!(&bytes[0..4], b"SLN1");
    assert_eq!(
        u16::from_le_bytes([bytes[44], bytes[45]]),
        64 + 6,
        "end of slot array"
    );
    assert_eq!(
        u16::from_le_bytes([bytes[46], bytes[47]]),
        4096 - 30,
        "start of records"
    );
    assert!(bytes[70..4066].iter().all(|b| *b == 0), "slack is zero");
    assert_eq!(leaf_ref.page, 10);
    assert_eq!(leaf_ref.generation, 3);
    let node = decode_node(LEAF_GOLDEN, leaf_ref, &expectation(Some(0))).unwrap();
    assert_eq!(node.body, body);
    assert_eq!(node.header.node_type, NodeType::Leaf);
    assert_eq!(node.header.item_count, 3);

    let internal = NodeBody::Internal(vec![
        ChildEntry {
            key: b"alpha".to_vec(),
            child: leaf_ref,
        },
        ChildEntry {
            key: b"m".to_vec(),
            child: PageRef {
                page: 12,
                generation: 2,
                checksum: 0xDEAD_BEEF,
            },
        },
    ]);
    let (bytes, internal_ref) = encode_node(TreeId::Security, 0, 11, 3, 1, &internal).unwrap();
    assert_eq!(bytes, INTERNAL_GOLDEN);
    let expect = NodeExpectation {
        tree: TreeId::Security,
        owner: 0,
        level: Some(1),
    };
    assert_eq!(
        decode_node(INTERNAL_GOLDEN, internal_ref, &expect)
            .unwrap()
            .body,
        internal
    );
}

// ---------------------------------------------------------------------------------------
// Selector, PageRef and feature-flag rules.
// ---------------------------------------------------------------------------------------

fn decode_patched(patch: impl FnOnce(&mut Vec<u8>), slot: u8) -> Result<Selector, SlateError> {
    let mut sector = SELECTOR_GOLDEN.to_vec();
    patch(&mut sector);
    reseal_selector(&mut sector);
    Selector::decode(&sector, slot, &geometry_512())
}

#[test]
fn selector_decode_rules() {
    // Read from the wrong slot, or a slot field that disagrees with the generation.
    assert_eq!(
        Selector::decode(SELECTOR_GOLDEN, 0, &geometry_512()),
        Err(corrupt(Corruption::SlotMismatch))
    );
    assert_eq!(
        decode_patched(|s| s[48] = 0, 0),
        Err(corrupt(Corruption::SlotMismatch))
    );
    assert_eq!(
        decode_patched(|s| s[48] = 2, 1),
        Err(corrupt(Corruption::SlotMismatch))
    );

    // Checksum, magic, version, header length.
    let mut torn = SELECTOR_GOLDEN.to_vec();
    torn[100] ^= 0x40;
    assert_eq!(
        Selector::decode(&torn, 1, &geometry_512()),
        Err(corrupt(Corruption::SelectorChecksum))
    );
    let mut tail = SELECTOR_GOLDEN.to_vec();
    tail[511] = 1;
    assert_eq!(
        Selector::decode(&tail, 1, &geometry_512()),
        Err(corrupt(Corruption::SelectorChecksum)),
        "the CRC covers the whole sector"
    );
    assert_eq!(
        Selector::decode(&[0u8; 512], 0, &geometry_512()),
        Err(corrupt(Corruption::BadMagic))
    );
    assert_eq!(
        decode_patched(|s| s[8] = 2, 1),
        Err(corrupt(Corruption::UnsupportedVersion(2))),
        "an intact selector of a newer format reports its version"
    );
    // A torn sector with garbage where the version lives reports the checksum, not a
    // version: the CRC is checked first.
    let mut torn_version = SELECTOR_GOLDEN.to_vec();
    torn_version[8..12].copy_from_slice(&[0xA7, 0x3C, 0x00, 0x91]);
    assert_eq!(
        Selector::decode(&torn_version, 1, &geometry_512()),
        Err(corrupt(Corruption::SelectorChecksum))
    );
    assert_eq!(
        decode_patched(|s| s[10] = 191, 1),
        Err(corrupt(Corruption::BadHeaderLength(191)))
    );

    // The copy number (offset 49) names the copy the sector was read from: 0 here.
    assert_eq!(
        decode_patched(|s| s[49] = 1, 1),
        Err(corrupt(Corruption::CopyMismatch))
    );
    // Reserved bytes: after the copy number, after the CRC, and past the header.
    for offset in [50, 55, 188, 191, 192, 300, 511] {
        assert_eq!(
            decode_patched(|s| s[offset] = 1, 1),
            Err(corrupt(Corruption::NonzeroReserved)),
            "offset {offset}"
        );
    }

    // Geometry agreement. The header alone knows only the sector it was read from; the
    // page count is checked against the device as a separate step.
    assert_eq!(
        decode_patched(|s| s[12..16].copy_from_slice(&4096u32.to_le_bytes()), 1),
        Err(corrupt(Corruption::SectorSizeMismatch))
    );
    assert_eq!(
        decode_patched(|s| s[16..24].copy_from_slice(&257u64.to_le_bytes()), 1),
        Err(corrupt(Corruption::PageCountMismatch))
    );
    let mut bigger = SELECTOR_GOLDEN.to_vec();
    bigger[16..24].copy_from_slice(&257u64.to_le_bytes());
    reseal_selector(&mut bigger);
    let header = Selector::decode_header(&bigger, 1).unwrap();
    assert_eq!(header.page_count, 257);
    assert_eq!(
        header.check_geometry(&geometry_512()),
        Err(corrupt(Corruption::PageCountMismatch))
    );
    let geometry_257 = VolumeGeometry::new(block_geometry(512, 257 * 8, 8), 257).unwrap();
    assert_eq!(header.check_geometry(&geometry_257), Ok(()));
    assert_eq!(
        Selector::decode_header(&SELECTOR_GOLDEN[..500], 1),
        Err(SlateError::InvalidBuffer { len: 500 })
    );
    assert_eq!(
        Selector::decode(&SELECTOR_GOLDEN[..256], 1, &geometry_512()),
        Err(SlateError::InvalidBuffer { len: 256 })
    );

    // Linear parent generation.
    assert_eq!(
        decode_patched(|s| s[176] = 3, 1),
        Err(corrupt(Corruption::ParentGeneration))
    );
}

#[test]
fn selector_page_refs_are_never_null_except_an_empty_deferred_free_list() {
    // A null deferred-free head is an empty list.
    let empty_list = decode_patched(|s| s[152..176].fill(0), 1).unwrap();
    assert!(empty_list.deferred_free_head.is_null());

    // Every tree root must be a real page.
    for root in [80, 104, 128] {
        assert_eq!(
            decode_patched(|s| s[root..root + 24].fill(0), 1),
            Err(corrupt(Corruption::NullPageRef)),
            "root at {root}"
        );
    }
    let mut no_root = golden_selector();
    no_root.free_root = PageRef::NULL;
    assert_eq!(
        no_root.encode(),
        Err(SlateError::InvalidEncoding(Corruption::NullPageRef))
    );
}

#[test]
fn no_page_ref_may_name_a_selector_page_or_leave_the_volume() {
    for root in [80, 104, 128, 152] {
        for page in [0u64, 1] {
            assert_eq!(
                decode_patched(
                    |s| s[root..root + 8].copy_from_slice(&page.to_le_bytes()),
                    1
                ),
                Err(corrupt(Corruption::PageRefToSelector)),
                "root at {root} -> page {page}"
            );
        }
        assert_eq!(
            decode_patched(
                |s| s[root..root + 8].copy_from_slice(&256u64.to_le_bytes()),
                1
            ),
            Err(corrupt(Corruption::PageRefOutsideVolume))
        );
        assert_eq!(
            decode_patched(|s| s[root + 20] = 1, 1),
            Err(corrupt(Corruption::NonzeroReserved)),
            "PageRef reserved word"
        );
    }
    let mut to_selector = golden_selector();
    to_selector.security_root.page = 1;
    assert_eq!(
        to_selector.encode(),
        Err(SlateError::InvalidEncoding(Corruption::PageRefToSelector))
    );

    // An internal entry naming a selector page, or null, is corrupt.
    let mut store = volume(512, 8);
    for child in [
        PageRef {
            page: 1,
            generation: 3,
            checksum: 9,
        },
        PageRef::NULL,
    ] {
        let body = NodeBody::Internal(vec![ChildEntry {
            key: b"k".to_vec(),
            child: PageRef {
                page: 9,
                generation: 1,
                checksum: 1,
            },
        }]);
        let (mut bytes, _) = encode_node(TreeId::DatasetData, OWNER, 10, 3, 1, &body).unwrap();
        let value_at = 4096 - 24;
        bytes[value_at..].copy_from_slice(&child.encode());
        let at = reseal_node(&mut bytes, 10, 3);
        let expected = if child.is_null() {
            Corruption::NullPageRef
        } else {
            Corruption::PageRefToSelector
        };
        assert_eq!(
            decode_node(&bytes, at, &expectation(Some(1))),
            Err(corrupt(expected))
        );
        assert_eq!(
            encode_node(
                TreeId::DatasetData,
                OWNER,
                10,
                3,
                1,
                &NodeBody::Internal(vec![ChildEntry {
                    key: b"k".to_vec(),
                    child
                }])
            )
            .map(|_| ()),
            Err(SlateError::InvalidEncoding(expected))
        );
    }
    // A tree cannot be opened on, nor write to, a selector page.
    assert_eq!(
        BTree::open(
            identity(),
            PageRef {
                page: 0,
                generation: 1,
                checksum: 1
            }
        ),
        Err(corrupt(Corruption::PageRefToSelector))
    );
    let mut bad_allocator = TestAllocator::new(PAGES, false);
    bad_allocator.next = 1;
    assert_eq!(
        BTree::create(&mut store, &mut bad_allocator, identity(), 1),
        Err(SlateError::InvalidAllocation { page: 1 })
    );
}

#[test]
fn feature_flag_decode_rules() {
    // No incompatible features: read-write.
    assert_eq!(Features::default().mount_mode(), Ok(MountMode::ReadWrite));
    assert!(!Features::default().encrypted_extents());

    // Encrypted extents are a known feature (the selector decodes) that this engine
    // cannot mount until FS2 implements them, so the mount refuses.
    let encrypted = decode_patched(|_| {}, 1).unwrap();
    assert!(encrypted.features.encrypted_extents());
    assert_eq!(
        encrypted.features.mount_mode(),
        Err(SlateError::UnsupportedFeatures(1))
    );
    assert_eq!(UNMOUNTABLE_INCOMPATIBLE, 1);

    // An unknown incompatible bit: decoding stops right after the integrity checks and
    // reports the generation, so a mount can tell this is the newest selector and refuse
    // rather than fall back to the older slot.
    assert_eq!(
        decode_patched(|s| s[72] = 0b10_0001, 1),
        Err(SlateError::UnknownIncompatibleFeatures {
            generation: 5,
            unknown: 0b10_0000
        })
    );
    let high = Features {
        compatible: 0,
        read_only_compatible: 0,
        incompatible: 1 << 63,
    };
    assert_eq!(high.unknown_incompatible(), 1 << 63);
    assert_eq!(
        high.mount_mode(),
        Err(SlateError::UnsupportedFeatures(1 << 63))
    );
    // A writer refuses to encode a feature it does not know.
    let unknown_encode = Selector {
        features: high,
        ..golden_selector()
    };
    assert_eq!(
        unknown_encode.encode(),
        Err(SlateError::UnknownIncompatibleFeatures {
            generation: 5,
            unknown: 1 << 63
        })
    );

    // Unknown read-only-compatible bits allow a read-only mount; unknown compatible bits
    // are ignored.
    let read_only = decode_patched(
        |s| {
            s[64] = 4;
            s[72] = 0;
        },
        1,
    )
    .unwrap();
    assert_eq!(read_only.features.mount_mode(), Ok(MountMode::ReadOnly));
    let compatible = decode_patched(
        |s| {
            s[56..64].fill(0xFF);
            s[72] = 0;
        },
        1,
    )
    .unwrap();
    assert_eq!(compatible.features.mount_mode(), Ok(MountMode::ReadWrite));
}

#[test]
fn an_unknown_incompatible_feature_is_reported_before_any_format_rule() {
    // An intact selector of a newer feature set may follow rules this reader does not
    // know. Whatever else it holds, it must come back as UnknownIncompatibleFeatures with
    // its generation, never as Corrupt (which would let a mount fall back to the older
    // slot).
    let unknown = |s: &mut Vec<u8>| s[79] = 0x40;
    let refused = Err(SlateError::UnknownIncompatibleFeatures {
        generation: 5,
        unknown: 0x40 << 56,
    });
    type Patch = fn(&mut Vec<u8>);
    let cases: [(&str, Patch); 6] = [
        ("broken parent generation", |s| s[176] = 3),
        ("nonzero reserved byte after the slot", |s| s[50] = 1),
        ("nonzero byte past the header", |s| s[400] = 7),
        ("null dataset-directory root", |s| s[80..104].fill(0)),
        ("security root at a selector page", |s| s[104..112].fill(0)),
        ("other sector size and page count", |s| {
            s[12..24].fill(0xEE);
        }),
    ];
    for (name, patch) in cases {
        assert_eq!(
            decode_patched(
                |s| {
                    unknown(s);
                    patch(s);
                },
                1
            ),
            refused,
            "{name}"
        );
        // Without the unknown feature the same bytes are corrupt.
        assert!(
            matches!(decode_patched(patch, 1), Err(SlateError::Corrupt(_))),
            "{name}"
        );
    }
    // The integrity checks still come first: a torn or misplaced selector is corrupt.
    let mut torn = SELECTOR_GOLDEN.to_vec();
    unknown(&mut torn);
    assert_eq!(
        Selector::decode_header(&torn, 1),
        Err(corrupt(Corruption::SelectorChecksum))
    );
    assert_eq!(
        decode_patched(unknown, 0),
        Err(corrupt(Corruption::SlotMismatch))
    );
}

#[test]
fn selector_round_trips_on_both_sector_sizes() {
    for sector_size in [512u32, 4096] {
        let geometry = VolumeGeometry::new(
            block_geometry(sector_size, 300 * u64::from(4096 / sector_size), 8),
            300,
        )
        .unwrap();
        for generation in [0u64, 1, 2, u64::MAX] {
            let selector = Selector {
                sector_size,
                page_count: 300,
                generation,
                parent_generation: generation.saturating_sub(1),
                deferred_free_head: PageRef::NULL,
                ..golden_selector()
            };
            let sector = selector.encode().unwrap();
            assert_eq!(sector.len(), sector_size as usize);
            assert_eq!(
                Selector::decode(&sector, selector.slot(), &geometry),
                Ok(selector)
            );
            assert_eq!(selector.slot(), (generation % 2) as u8);
        }
    }
    let genesis_with_parent = Selector {
        generation: 0,
        parent_generation: 1,
        ..golden_selector()
    };
    assert_eq!(
        genesis_with_parent.encode(),
        Err(SlateError::InvalidEncoding(Corruption::ParentGeneration))
    );
}

// ---------------------------------------------------------------------------------------
// Node validation negatives.
// ---------------------------------------------------------------------------------------

/// A valid three-record leaf at page 10, generation 3.
fn sample_leaf() -> (Vec<u8>, PageRef) {
    encode_node(
        TreeId::DatasetData,
        OWNER,
        10,
        3,
        0,
        &leaf(&[(b"alpha", b"1"), (b"beta", b""), (b"gamma", &[0, 1, 2])]),
    )
    .unwrap()
}

/// Patches the sample leaf, reseals it and decodes it as a leaf of the test tree.
fn decode_leaf_patched(patch: impl FnOnce(&mut Vec<u8>)) -> Result<NodeBody, SlateError> {
    let (mut bytes, _) = sample_leaf();
    patch(&mut bytes);
    let at = reseal_node(&mut bytes, 10, 3);
    decode_node(&bytes, at, &expectation(Some(0))).map(|node| node.body)
}

#[test]
fn node_read_checks_the_parent_reference_and_the_in_page_crc() {
    let (bytes, at) = sample_leaf();
    assert!(decode_node(&bytes, at, &expectation(Some(0))).is_ok());

    // Wrong child generation: an intact node, but not the generation the parent names.
    let (stale_bytes, stale_at) = encode_node(
        TreeId::DatasetData,
        OWNER,
        10,
        2,
        0,
        &leaf(&[(b"alpha", b"1")]),
    )
    .unwrap();
    assert_eq!(
        decode_node(
            &stale_bytes,
            PageRef {
                checksum: stale_at.checksum,
                ..at
            },
            &expectation(Some(0))
        ),
        Err(corrupt(Corruption::ChildGeneration))
    );
    // Wrong child CRC: a valid node that is not the one the parent wrote.
    assert_eq!(
        decode_node(&stale_bytes, at, &expectation(Some(0))),
        Err(corrupt(Corruption::ChildChecksum))
    );
    assert_eq!(
        decode_node(
            &bytes,
            PageRef {
                checksum: at.checksum ^ 1,
                ..at
            },
            &expectation(Some(0))
        ),
        Err(corrupt(Corruption::ChildChecksum))
    );

    // A torn or flipped page fails its own CRC.
    for offset in [0, 41, 64, 2000, 4095] {
        let mut torn = bytes.clone();
        torn[offset] ^= 0x01;
        assert_eq!(
            decode_node(&torn, at, &expectation(Some(0))),
            Err(corrupt(Corruption::PageChecksum)),
            "offset {offset}"
        );
    }

    // Wrong page number: the node at page 10 read through a reference to page 11.
    assert_eq!(
        decode_node(&bytes, PageRef { page: 11, ..at }, &expectation(Some(0))),
        Err(corrupt(Corruption::WrongPageNumber))
    );
}

#[test]
fn node_read_checks_type_tree_owner_and_level() {
    let (bytes, at) = sample_leaf();
    let wrong_tree = NodeExpectation {
        tree: TreeId::Free,
        owner: 0,
        level: Some(0),
    };
    assert_eq!(
        decode_node(&bytes, at, &wrong_tree),
        Err(corrupt(Corruption::WrongTree))
    );
    let wrong_owner = NodeExpectation {
        owner: OWNER + 1,
        ..expectation(Some(0))
    };
    assert_eq!(
        decode_node(&bytes, at, &wrong_owner),
        Err(corrupt(Corruption::WrongOwner))
    );
    assert_eq!(
        decode_node(&bytes, at, &expectation(Some(1))),
        Err(corrupt(Corruption::WrongLevel))
    );

    assert_eq!(
        decode_leaf_patched(|b| b[4] = 9),
        Err(corrupt(Corruption::UnknownNodeType(9)))
    );
    assert_eq!(
        decode_leaf_patched(|b| b[4] = 2),
        Err(corrupt(Corruption::WrongLevel)),
        "internal at level 0"
    );
    assert_eq!(
        decode_leaf_patched(|b| b[4] = 3),
        Err(corrupt(Corruption::WrongNodeType)),
        "list node outside tree 4"
    );
    assert_eq!(
        decode_leaf_patched(|b| b[5] = 1),
        Err(corrupt(Corruption::WrongLevel)),
        "leaf above level 0"
    );
    assert_eq!(
        decode_leaf_patched(|b| b[8] = 9),
        Err(corrupt(Corruption::UnknownTree(9)))
    );
    assert_eq!(
        decode_leaf_patched(|b| b[0] = b'X'),
        Err(corrupt(Corruption::BadMagic))
    );
    for offset in [12, 15, 48, 63] {
        assert_eq!(
            decode_leaf_patched(|b| b[offset] = 1),
            Err(corrupt(Corruption::NonzeroReserved)),
            "offset {offset}"
        );
    }

    // Level above 15 (an encoder refuses to write one).
    let (mut high, _) = encode_node(
        TreeId::DatasetData,
        OWNER,
        10,
        3,
        1,
        &NodeBody::Internal(vec![ChildEntry {
            key: b"k".to_vec(),
            child: PageRef {
                page: 9,
                generation: 1,
                checksum: 1,
            },
        }]),
    )
    .unwrap();
    high[5] = 16;
    let at = reseal_node(&mut high, 10, 3);
    assert_eq!(
        decode_node(&high, at, &expectation(None)),
        Err(corrupt(Corruption::LevelTooHigh))
    );
    assert_eq!(
        encode_node(
            TreeId::DatasetData,
            OWNER,
            10,
            3,
            16,
            &NodeBody::Leaf(Vec::new())
        )
        .map(|_| ()),
        Err(SlateError::InvalidEncoding(Corruption::LevelTooHigh))
    );
    // A global tree has owner 0.
    assert_eq!(
        encode_node(TreeId::Free, 5, 10, 3, 0, &NodeBody::Leaf(Vec::new())).map(|_| ()),
        Err(SlateError::InvalidEncoding(Corruption::WrongOwner))
    );
}

#[test]
fn node_read_rejects_corrupt_slot_offsets_and_record_layout() {
    // Sample leaf: slots at 64, 66, 68 hold 4066, 4076, 4084; slot array ends at 70.
    let slot = |b: &mut Vec<u8>, index: usize, value: u16| {
        b[64 + 2 * index..66 + 2 * index].copy_from_slice(&value.to_le_bytes())
    };
    assert_eq!(
        decode_leaf_patched(|b| slot(b, 1, 4077)),
        Err(corrupt(Corruption::BadSlotOffset))
    );
    assert_eq!(
        decode_leaf_patched(|b| slot(b, 0, 4084)),
        Err(corrupt(Corruption::BadSlotOffset))
    );
    assert_eq!(
        decode_leaf_patched(|b| slot(b, 2, 0xFFFF)),
        Err(corrupt(Corruption::BadSlotOffset))
    );
    assert_eq!(
        decode_leaf_patched(|b| slot(b, 2, 3)),
        Err(corrupt(Corruption::BadSlotOffset))
    );
    // Item count and slot-array end disagree.
    assert_eq!(
        decode_leaf_patched(|b| b[6] = 4),
        Err(corrupt(Corruption::BadSlotArrayEnd))
    );
    assert_eq!(
        decode_leaf_patched(|b| b[6] = 0xFF),
        Err(corrupt(Corruption::BadSlotArrayEnd))
    );
    assert_eq!(
        decode_leaf_patched(|b| b[44] = 72),
        Err(corrupt(Corruption::BadSlotArrayEnd))
    );
    // Record start outside the body.
    assert_eq!(
        decode_leaf_patched(|b| b[46..48].copy_from_slice(&5000u16.to_le_bytes())),
        Err(corrupt(Corruption::BadRecordStart))
    );
    assert_eq!(
        decode_leaf_patched(|b| b[46..48].copy_from_slice(&68u16.to_le_bytes())),
        Err(corrupt(Corruption::BadRecordStart))
    );
    // Nonzero slack between the slots and the records.
    assert_eq!(
        decode_leaf_patched(|b| b[2000] = 1),
        Err(corrupt(Corruption::NonzeroReserved))
    );
    // Record lengths that overrun the page, or leave a gap at the end.
    assert_eq!(
        decode_leaf_patched(|b| b[4084..4086].copy_from_slice(&600u16.to_le_bytes())),
        Err(corrupt(Corruption::BadRecordLength))
    );
    assert_eq!(
        decode_leaf_patched(|b| b[4086] = 2),
        Err(corrupt(Corruption::BadRecordLength))
    );
    // Zero-length key, and keys out of order ("beta" -> "alpa", below "alpha").
    assert_eq!(
        decode_leaf_patched(|b| b[4076] = 0),
        Err(corrupt(Corruption::BadKeyLength))
    );
    assert_eq!(
        decode_leaf_patched(|b| b[4080..4084].copy_from_slice(b"alpa")),
        Err(corrupt(Corruption::KeysNotIncreasing))
    );
    assert_eq!(
        decode_leaf_patched(|b| b[4080..4084].copy_from_slice(b"alph")),
        Err(corrupt(Corruption::KeysNotIncreasing))
    );

    // Lengths outside the record rules, built by hand.
    let mut empty_key = vec![0u8; PAGE_SIZE];
    empty_key[0..4].copy_from_slice(b"SLN1");
    empty_key[4] = 1;
    empty_key[6] = 1;
    empty_key[8] = 1;
    empty_key[16] = OWNER as u8;
    empty_key[24] = 3;
    empty_key[32] = 10;
    empty_key[44..46].copy_from_slice(&66u16.to_le_bytes());
    empty_key[46..48].copy_from_slice(&4092u16.to_le_bytes());
    empty_key[64..66].copy_from_slice(&4092u16.to_le_bytes());
    let at = reseal_node(&mut empty_key, 10, 3);
    assert_eq!(
        decode_node(&empty_key, at, &expectation(Some(0))),
        Err(corrupt(Corruption::BadKeyLength))
    );

    // Encoder bounds on keys and values.
    let long_key = vec![1u8; MAX_KEY_BYTES + 1];
    assert_eq!(
        encode_node(
            TreeId::DatasetData,
            OWNER,
            10,
            3,
            0,
            &NodeBody::Leaf(vec![record(&long_key, b"")])
        )
        .map(|_| ()),
        Err(SlateError::InvalidEncoding(Corruption::BadKeyLength))
    );
    let long_value = vec![1u8; MAX_VALUE_BYTES + 1];
    assert_eq!(
        encode_node(
            TreeId::DatasetData,
            OWNER,
            10,
            3,
            0,
            &NodeBody::Leaf(vec![record(b"k", &long_value)])
        )
        .map(|_| ()),
        Err(SlateError::InvalidEncoding(Corruption::BadValueLength))
    );
    assert_eq!(
        encode_node(
            TreeId::DatasetData,
            OWNER,
            10,
            3,
            0,
            &leaf(&[(b"b", b""), (b"a", b"")])
        )
        .map(|_| ()),
        Err(SlateError::InvalidEncoding(Corruption::KeysNotIncreasing))
    );
}

#[test]
fn deferred_free_list_nodes_reserve_their_tail_for_the_next_reference() {
    let expect = NodeExpectation {
        tree: TreeId::Retirement,
        owner: 0,
        level: Some(0),
    };
    let next = PageRef {
        page: 40,
        generation: 6,
        checksum: 0xABCD,
    };
    let body = NodeBody::DeferredFree {
        ranges: vec![
            FreeRange { start: 5, count: 3 },
            FreeRange {
                start: 300,
                count: 1,
            },
        ],
        next,
    };
    let (bytes, at) = encode_node(TreeId::Retirement, 0, 20, 6, 0, &body).unwrap();
    assert_eq!(bytes[4], 3);
    // Records end where the next reference starts; keys are big-endian, values little.
    assert_eq!(&bytes[4096 - 24..], &next.encode());
    assert_eq!(&bytes[4096 - 24 - 16..4096 - 24 - 8], &300u64.to_be_bytes());
    assert_eq!(&bytes[4096 - 24 - 8..4096 - 24], &1u64.to_le_bytes());
    assert_eq!(decode_node(&bytes, at, &expect).unwrap().body, body);

    // The end of the list is a null next reference.
    let last = NodeBody::DeferredFree {
        ranges: vec![FreeRange { start: 5, count: 3 }],
        next: PageRef::NULL,
    };
    let (bytes, at) = encode_node(TreeId::Retirement, 0, 20, 6, 0, &last).unwrap();
    assert_eq!(decode_node(&bytes, at, &expect).unwrap().body, last);

    let mut empty_range = bytes.clone();
    empty_range[4096 - 24 - 8] = 0;
    let at = reseal_node(&mut empty_range, 20, 6);
    assert_eq!(
        decode_node(&empty_range, at, &expect),
        Err(corrupt(Corruption::BadFreeRange))
    );
    let mut next_to_selector = bytes.clone();
    next_to_selector[4096 - 24] = 1;
    let at = reseal_node(&mut next_to_selector, 20, 6);
    assert_eq!(
        decode_node(&next_to_selector, at, &expect),
        Err(corrupt(Corruption::PageRefToSelector))
    );
    assert_eq!(
        encode_node(
            TreeId::Retirement,
            0,
            20,
            6,
            0,
            &NodeBody::DeferredFree {
                ranges: vec![FreeRange { start: 1, count: 3 }],
                next: PageRef::NULL
            }
        )
        .map(|_| ()),
        Err(SlateError::InvalidEncoding(Corruption::BadFreeRange))
    );
    assert_eq!(
        encode_node(TreeId::DatasetData, OWNER, 20, 6, 0, &last).map(|_| ()),
        Err(SlateError::InvalidEncoding(Corruption::WrongNodeType))
    );
    assert_eq!(
        TreeIdentity::new(TreeId::Retirement, 0),
        Err(SlateError::InvalidEncoding(Corruption::WrongTree))
    );
}

#[test]
fn decoders_never_panic_on_random_or_mutated_input() {
    let mut rng = Rng::new(533);
    let expectations = [
        expectation(None),
        expectation(Some(0)),
        expectation(Some(1)),
        NodeExpectation {
            tree: TreeId::Retirement,
            owner: 0,
            level: Some(0),
        },
        NodeExpectation {
            tree: TreeId::Security,
            owner: 0,
            level: None,
        },
    ];
    let samples: Vec<(Vec<u8>, NodeExpectation)> = vec![
        (sample_leaf().0, expectation(Some(0))),
        (
            INTERNAL_GOLDEN.to_vec(),
            NodeExpectation {
                tree: TreeId::Security,
                owner: 0,
                level: Some(1),
            },
        ),
        (
            encode_node(
                TreeId::Retirement,
                0,
                10,
                3,
                0,
                &NodeBody::DeferredFree {
                    ranges: vec![
                        FreeRange { start: 5, count: 3 },
                        FreeRange { start: 9, count: 1 },
                    ],
                    next: PageRef {
                        page: 40,
                        generation: 2,
                        checksum: 1,
                    },
                },
            )
            .unwrap()
            .0,
            NodeExpectation {
                tree: TreeId::Retirement,
                owner: 0,
                level: Some(0),
            },
        ),
    ];

    let mut accepted = 0;
    for round in 0..3000 {
        // Wholly random pages, read through a reference that matches their CRC so that the
        // decoder gets past the checksum to the structural checks.
        let mut page = rng.bytes(PAGE_SIZE);
        if round % 2 == 0 {
            page[0..4].copy_from_slice(b"SLN1");
        }
        let number = u64::from_le_bytes(page[32..40].try_into().unwrap());
        let generation = u64::from_le_bytes(page[24..32].try_into().unwrap());
        let at = reseal_node(&mut page, number, generation);
        let _ = decode_node(&page, at, &expectations[rng.below(expectations.len())]);

        // Valid pages with a few bytes changed, resealed.
        let (sample, expect) = &samples[rng.below(samples.len())];
        let mut mutated = sample.clone();
        for _ in 0..1 + rng.below(6) {
            let offset = rng.below(PAGE_SIZE);
            mutated[offset] = rng.next() as u8;
        }
        let at = reseal_node(&mut mutated, 10, 3);
        let at = PageRef {
            page: u64::from_le_bytes(mutated[32..40].try_into().unwrap()),
            generation: u64::from_le_bytes(mutated[24..32].try_into().unwrap()),
            ..at
        };
        if decode_node(&mutated, at, expect).is_ok() {
            accepted += 1;
        }

        // Selectors: random sectors and mutated, resealed golden ones.
        let _ = Selector::decode(&rng.bytes(512), (round % 2) as u8, &geometry_512());
        let mut sector = SELECTOR_GOLDEN.to_vec();
        for _ in 0..1 + rng.below(4) {
            let offset = rng.below(192);
            sector[offset] = rng.next() as u8;
        }
        reseal_selector(&mut sector);
        let _ = Selector::decode(&sector, 1, &geometry_512());
    }
    // Some mutations land in record bytes and still decode; most are refused.
    assert!(accepted < 3000);

    // Odd buffer sizes are refused, not indexed.
    for len in [0, 1, 63, 64, 4095, 4097] {
        let bytes = vec![0u8; len];
        assert_eq!(
            decode_node(&bytes, PageRef::NULL, &expectation(None)),
            Err(SlateError::InvalidBuffer { len })
        );
    }
    assert!(PageRef::decode(&[0u8; 23]).is_err());
}

// ---------------------------------------------------------------------------------------
// The B+ tree.
// ---------------------------------------------------------------------------------------

fn new_tree(store: &mut PageIo<FakeBlockDevice>, allocator: &mut TestAllocator) -> BTree {
    BTree::create(store, allocator, identity(), 1).unwrap()
}

#[test]
fn empty_root_reads_and_writes() {
    let mut store = volume(512, 8);
    let mut allocator = TestAllocator::new(PAGES, false);
    let mut tree = new_tree(&mut store, &mut allocator);
    assert_eq!(tree.get(&mut store, b"missing"), Ok(None));
    assert!(all(&tree, &mut store).is_empty());
    assert!(tree.page_after(&mut store, None, 10).unwrap().is_empty());
    let stats = tree.verify(&mut store).unwrap();
    assert_eq!((stats.height, stats.nodes, stats.records), (1, 1, 0));

    // Removing from an empty tree changes nothing and writes nothing.
    let root = tree.root();
    let allocations = allocator.allocations;
    assert_eq!(
        tree.remove(&mut store, &mut allocator, 2, b"missing"),
        Ok(None)
    );
    assert_eq!(tree.root(), root);
    assert_eq!(allocator.allocations, allocations);
    assert!(allocator.retired.is_empty());

    // Removing the last key leaves a real, empty root leaf.
    tree.insert(&mut store, &mut allocator, 2, b"only", b"value")
        .unwrap();
    assert_eq!(
        tree.remove(&mut store, &mut allocator, 3, b"only"),
        Ok(Some(b"value".to_vec()))
    );
    assert!(!tree.root().is_null());
    assert_eq!(tree.get(&mut store, b"only"), Ok(None));
    assert_eq!(tree.verify(&mut store).unwrap().records, 0);
    let node = decode_node(
        &read(&mut store, tree.root().page),
        tree.root(),
        &expectation(Some(0)),
    )
    .unwrap();
    assert_eq!(node.body, NodeBody::Leaf(Vec::new()));

    // Key and value bounds.
    assert_eq!(
        tree.insert(&mut store, &mut allocator, 4, b"", b""),
        Err(SlateError::InvalidKey { len: 0 })
    );
    assert_eq!(
        tree.insert(&mut store, &mut allocator, 4, &[1; MAX_KEY_BYTES + 1], b""),
        Err(SlateError::InvalidKey {
            len: MAX_KEY_BYTES + 1
        })
    );
    assert_eq!(
        tree.insert(
            &mut store,
            &mut allocator,
            4,
            b"k",
            &[1; MAX_VALUE_BYTES + 1]
        ),
        Err(SlateError::InvalidValue {
            len: MAX_VALUE_BYTES + 1
        })
    );
    tree.insert(
        &mut store,
        &mut allocator,
        4,
        &[0xFF; MAX_KEY_BYTES],
        &[0xEE; MAX_VALUE_BYTES],
    )
    .unwrap();
    tree.insert(&mut store, &mut allocator, 4, &[0x00], b"")
        .unwrap();
    assert_eq!(tree.get(&mut store, &[0x00]), Ok(Some(Vec::new())));
}

/// Eight records of exactly 504 bytes each (2 slot + 4 lengths + 8 key + 490 value) fill
/// a node's 4032 bytes with no slack.
fn full_leaf_records() -> Vec<(Vec<u8>, Vec<u8>)> {
    (0..8u64)
        .map(|i| (numbered(i * 10)[1..].to_vec(), vec![i as u8; 490]))
        .collect()
}

#[test]
fn a_full_node_fits_exactly_and_one_more_record_splits_it() {
    let mut store = volume(4096, 1);
    let mut allocator = TestAllocator::new(PAGES, false);
    let mut tree = new_tree(&mut store, &mut allocator);
    for (generation, (key, value)) in full_leaf_records().iter().enumerate() {
        tree.insert(
            &mut store,
            &mut allocator,
            generation as u64 + 2,
            key,
            value,
        )
        .unwrap();
    }
    let stats = tree.verify(&mut store).unwrap();
    assert_eq!((stats.height, stats.leaves, stats.records), (1, 1, 8));
    let page = read(&mut store, tree.root().page);
    assert_eq!(u16::from_le_bytes([page[44], page[45]]), 80);
    assert_eq!(
        u16::from_le_bytes([page[46], page[47]]),
        80,
        "no slack left in a full node"
    );

    // One more record does not fit: the root leaf splits into two and a new root appears.
    tree.insert(&mut store, &mut allocator, 20, &numbered(35)[1..], b"x")
        .unwrap();
    let stats = tree.verify(&mut store).unwrap();
    assert_eq!((stats.height, stats.leaves, stats.records), (2, 2, 9));
    let root = decode_node(
        &read(&mut store, tree.root().page),
        tree.root(),
        &expectation(Some(1)),
    )
    .unwrap();
    let NodeBody::Internal(entries) = root.body else {
        panic!("root is internal")
    };
    assert_eq!(entries.len(), 2);
    assert_eq!(
        entries[0].key,
        numbered(0)[1..].to_vec(),
        "the first minimum is the smallest key"
    );
    // Byte-balanced: 4 full records left (2016 bytes), 4 full and the small one right.
    let left = decode_node(
        &read(&mut store, entries[0].child.page),
        entries[0].child,
        &expectation(Some(0)),
    )
    .unwrap();
    let NodeBody::Leaf(left) = left.body else {
        panic!()
    };
    assert_eq!(left.len(), 4);
    assert_eq!(entries[1].key, numbered(35)[1..].to_vec());
    let want: Vec<_> = {
        let mut model: BTreeMap<Vec<u8>, Vec<u8>> = full_leaf_records().into_iter().collect();
        model.insert(numbered(35)[1..].to_vec(), b"x".to_vec());
        model.into_iter().collect()
    };
    assert_eq!(all(&tree, &mut store), want);
}

#[test]
fn split_chooses_the_most_byte_balanced_legal_boundary() {
    let mut store = volume(512, 8);
    let mut allocator = TestAllocator::new(PAGES, false);
    let mut tree = new_tree(&mut store, &mut allocator);
    // Uneven record sizes: three big records then many small ones.
    let mut model = BTreeMap::new();
    let mut generation = 2;
    for i in 0..3u64 {
        let key = numbered(i);
        model.insert(key.clone(), vec![1u8; 512]);
        tree.insert(&mut store, &mut allocator, generation, &key, &[1u8; 512])
            .unwrap();
        generation += 1;
    }
    let mut i = 3;
    while tree.verify(&mut store).unwrap().height == 1 {
        let key = numbered(i);
        model.insert(key.clone(), vec![2u8; 20]);
        tree.insert(&mut store, &mut allocator, generation, &key, &[2u8; 20])
            .unwrap();
        generation += 1;
        i += 1;
    }
    let root = decode_node(
        &read(&mut store, tree.root().page),
        tree.root(),
        &expectation(Some(1)),
    )
    .unwrap();
    let NodeBody::Internal(entries) = root.body else {
        panic!()
    };
    let sizes: Vec<usize> = entries
        .iter()
        .map(|entry| {
            let node = decode_node(
                &read(&mut store, entry.child.page),
                entry.child,
                &expectation(Some(0)),
            )
            .unwrap();
            let NodeBody::Leaf(records) = node.body else {
                panic!()
            };
            records
                .iter()
                .map(|r| 6 + r.key.len() + r.value.len())
                .sum()
        })
        .collect();
    assert_eq!(sizes.len(), 2);
    // No boundary one record to either side balances better.
    let small = 6 + 9 + 20;
    assert!(sizes[0].abs_diff(sizes[1]) <= small, "{sizes:?}");
    assert_eq!(
        all(&tree, &mut store),
        model.into_iter().collect::<Vec<_>>()
    );
}

#[test]
fn deletes_merge_siblings_remove_empty_children_and_collapse_the_root() {
    let mut store = volume(512, 8);
    let mut allocator = TestAllocator::new(PAGES, true);
    let mut tree = new_tree(&mut store, &mut allocator);
    let records = full_leaf_records();
    let mut generation = 2;
    for (key, value) in &records {
        tree.insert(&mut store, &mut allocator, generation, key, value)
            .unwrap();
        generation += 1;
    }
    tree.insert(
        &mut store,
        &mut allocator,
        generation,
        &numbered(35)[1..],
        b"x",
    )
    .unwrap();
    assert_eq!(tree.verify(&mut store).unwrap().leaves, 2);

    // Removing one full record makes the two leaves fit in one: they merge, the root is
    // left with one child and collapses to that leaf.
    generation += 1;
    tree.remove(&mut store, &mut allocator, generation, &records[7].0)
        .unwrap();
    let stats = tree.verify(&mut store).unwrap();
    assert_eq!((stats.height, stats.leaves, stats.records), (1, 1, 8));

    // Grow to three levels, then delete everything: empty children go, roots collapse,
    // and the tree ends as one empty leaf.
    let mut model = BTreeMap::new();
    for (key, value) in &records {
        model.insert(key.clone(), value.clone());
    }
    model.insert(numbered(35)[1..].to_vec(), b"x".to_vec());
    model.remove(&records[7].0);
    for i in 0..400u64 {
        generation += 1;
        let mut key = numbered(1000 + i);
        key.resize(200, 0x5A);
        let value = vec![(i % 251) as u8; 300];
        tree.insert(&mut store, &mut allocator, generation, &key, &value)
            .unwrap();
        model.insert(key, value);
    }
    assert_eq!(tree.verify(&mut store).unwrap().height, 3);
    let mut heights_seen = BTreeSet::new();
    for (index, key) in model
        .keys()
        .cloned()
        .collect::<Vec<_>>()
        .into_iter()
        .enumerate()
    {
        generation += 1;
        assert_eq!(
            tree.remove(&mut store, &mut allocator, generation, &key)
                .unwrap(),
            model.remove(&key)
        );
        if index % 8 == 0 || model.len() < 16 {
            let stats = tree.verify(&mut store).unwrap();
            heights_seen.insert(stats.height);
            assert_eq!(stats.records, model.len());
        }
    }
    let stats = tree.verify(&mut store).unwrap();
    assert_eq!((stats.height, stats.nodes, stats.records), (1, 1, 0));
    assert!(
        heights_seen.contains(&2),
        "passed through a two-level tree on the way down"
    );
}

#[test]
fn boundary_search_at_below_and_between_minima() {
    let mut store = volume(512, 8);
    let mut allocator = TestAllocator::new(PAGES, false);
    let mut tree = new_tree(&mut store, &mut allocator);
    let mut model = BTreeMap::new();
    for i in 0..60u64 {
        let key = numbered(i * 10 + 100);
        let value = vec![i as u8; 200];
        tree.insert(&mut store, &mut allocator, i + 2, &key, &value)
            .unwrap();
        model.insert(key, value);
    }
    assert!(tree.verify(&mut store).unwrap().leaves > 2);
    let root = decode_node(
        &read(&mut store, tree.root().page),
        tree.root(),
        &expectation(None),
    )
    .unwrap();
    let NodeBody::Internal(entries) = root.body else {
        panic!()
    };
    for entry in &entries {
        // Exactly at a minimum, just below it (in the previous child) and just above it.
        assert_eq!(
            tree.get(&mut store, &entry.key).unwrap().as_ref(),
            model.get(&entry.key)
        );
        let mut below = entry.key.clone();
        *below.last_mut().unwrap() -= 1;
        assert_eq!(tree.get(&mut store, &below).unwrap(), None);
        let mut above = entry.key.clone();
        above.push(0);
        assert_eq!(tree.get(&mut store, &above).unwrap(), None);
        let from: Vec<_> = collect(&tree, &mut store, Bound::Included(&below), Bound::Unbounded);
        assert_eq!(from.first().map(|(k, _)| k), Some(&entry.key));
    }
    // Below every minimum, then above every key.
    assert_eq!(tree.get(&mut store, &[0x01]), Ok(None));
    tree.insert(&mut store, &mut allocator, 100, &[0x01], b"low")
        .unwrap();
    assert_eq!(tree.get(&mut store, &[0x01]), Ok(Some(b"low".to_vec())));
    let root = decode_node(
        &read(&mut store, tree.root().page),
        tree.root(),
        &expectation(None),
    )
    .unwrap();
    let NodeBody::Internal(entries) = root.body else {
        panic!()
    };
    assert_eq!(
        entries[0].key,
        vec![0x01],
        "a new smallest key becomes the first minimum"
    );
    tree.insert(&mut store, &mut allocator, 101, &[0xFF; 3], b"high")
        .unwrap();
    assert_eq!(tree.get(&mut store, &[0xFF; 3]), Ok(Some(b"high".to_vec())));
    assert_eq!(tree.get(&mut store, &[0xFF; 4]), Ok(None));
    // Removing the smallest key moves the first minimum up again.
    tree.remove(&mut store, &mut allocator, 102, &[0x01])
        .unwrap();
    let root = decode_node(
        &read(&mut store, tree.root().page),
        tree.root(),
        &expectation(None),
    )
    .unwrap();
    let NodeBody::Internal(entries) = root.body else {
        panic!()
    };
    assert_eq!(entries[0].key, numbered(100));
    tree.verify(&mut store).unwrap();
}

#[test]
fn sorted_range_scans_and_pagination() {
    let mut store = volume(512, 3);
    let mut allocator = TestAllocator::new(PAGES, false);
    let mut tree = new_tree(&mut store, &mut allocator);
    let mut model = BTreeMap::new();
    let mut rng = Rng::new(77);
    for i in 0..500u64 {
        let key = {
            let len = 1 + rng.below(40);
            rng.bytes(len)
        };
        let value = {
            let len = rng.below(120);
            rng.bytes(len)
        };
        tree.insert(&mut store, &mut allocator, i + 2, &key, &value)
            .unwrap();
        model.insert(key, value);
    }
    assert!(tree.verify(&mut store).unwrap().height >= 2);
    let everything: Vec<_> = model.clone().into_iter().collect();
    assert_eq!(all(&tree, &mut store), everything);

    let keys: Vec<Vec<u8>> = model.keys().cloned().collect();
    for _ in 0..200 {
        let a = {
            let len = 1 + rng.below(3);
            rng.bytes(len)
        };
        let b = if rng.below(3) == 0 {
            keys[rng.below(keys.len())].clone()
        } else {
            {
                let len = 1 + rng.below(3);
                rng.bytes(len)
            }
        };
        let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
        let bounds = [
            (
                Bound::Included(lo.as_slice()),
                Bound::Included(hi.as_slice()),
            ),
            (
                Bound::Excluded(lo.as_slice()),
                Bound::Excluded(hi.as_slice()),
            ),
            (Bound::Included(lo.as_slice()), Bound::Unbounded),
            (Bound::Unbounded, Bound::Excluded(hi.as_slice())),
        ];
        for (start, end) in bounds {
            if matches!((start, end), (Bound::Excluded(s), Bound::Excluded(e)) if s == e) {
                continue;
            }
            let want: Vec<_> = model
                .range::<[u8], _>((start, end))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            assert_eq!(collect(&tree, &mut store, start, end), want);
        }
    }

    // Pages of 7 resume after the last key and never repeat or skip one.
    let mut paged = Vec::new();
    let mut after: Option<Vec<u8>> = None;
    loop {
        let page = tree.page_after(&mut store, after.as_deref(), 7).unwrap();
        if page.is_empty() {
            break;
        }
        assert!(page.len() <= 7);
        after = page.last().map(|r| r.key.clone());
        paged.extend(page.into_iter().map(|r| (r.key, r.value)));
    }
    assert_eq!(paged, everything);
}

#[test]
fn copy_on_write_never_edits_a_page_and_keeps_old_roots_readable() {
    let mut store = volume(512, 8);
    let mut allocator = TestAllocator::new(PAGES, false);
    let mut tree = new_tree(&mut store, &mut allocator);
    for i in 0..200u64 {
        tree.insert(
            &mut store,
            &mut allocator,
            i + 2,
            &numbered(i),
            &[i as u8; 100],
        )
        .unwrap();
    }
    let before = tree;
    let before_pages: BTreeSet<u64> = before
        .verify(&mut store)
        .unwrap()
        .pages
        .into_iter()
        .collect();
    let before_contents = all(&before, &mut store);
    let live_before: Vec<Vec<u8>> = before_pages
        .iter()
        .map(|page| read(&mut store, *page))
        .collect();
    allocator.retired.clear();

    tree.insert(&mut store, &mut allocator, 500, &numbered(77), b"changed")
        .unwrap();
    tree.remove(&mut store, &mut allocator, 501, &numbered(5))
        .unwrap();

    // Every old page still holds its old bytes, and the old root still reads as before.
    for (page, bytes) in before_pages.iter().zip(&live_before) {
        assert_eq!(
            &read(&mut store, *page),
            bytes,
            "page {page} was edited in place"
        );
    }
    assert_eq!(all(&before, &mut store), before_contents);
    assert_eq!(
        tree.get(&mut store, &numbered(77)).unwrap(),
        Some(b"changed".to_vec())
    );
    assert_eq!(
        before.get(&mut store, &numbered(77)).unwrap(),
        Some(vec![77; 100])
    );

    // The new tree shares only untouched pages; each replaced page was retired once, and
    // every retired page is unreachable from the new root.
    let after_pages: BTreeSet<u64> = tree.verify(&mut store).unwrap().pages.into_iter().collect();
    let retired: BTreeSet<u64> = allocator.retired.iter().map(|r| r.page).collect();
    assert_eq!(retired.len(), allocator.retired.len());
    assert!(retired.is_disjoint(&after_pages));
    let dropped: BTreeSet<u64> = before_pages.difference(&after_pages).copied().collect();
    assert!(
        dropped.is_subset(&retired),
        "every old page the new tree dropped was retired"
    );
    assert!(!after_pages.is_subset(&before_pages));
    // Each retired reference is exactly what the old tree pointed at.
    for r in &allocator.retired {
        let mut bytes = vec![0u8; PAGE_SIZE];
        store.read_page(r.page, &mut bytes).unwrap();
        assert_eq!(
            crc32c(&{
                let mut b = bytes.clone();
                b[NODE_CRC_OFFSET..NODE_CRC_OFFSET + 4].fill(0);
                b
            }),
            r.checksum
        );
    }
}

/// A 272-byte key that sorts by `n`.
fn wide_key(n: u16) -> Vec<u8> {
    let mut key = vec![0u8; MAX_KEY_BYTES];
    key[..2].copy_from_slice(&n.to_be_bytes());
    key
}

#[test]
fn an_insert_that_needs_a_seventeenth_level_fails_without_writing() {
    // Hand-build the path of a 16-level tree in which every node is full: each internal
    // node holds 13 entries of 302 bytes (one more does not fit), the leaf 5 records of
    // 790 bytes, and the search key goes down the last child at every level. Nodes off the
    // path are never read, so their references only need to be well formed.
    let mut store = volume(512, 8);
    let filler = PageRef {
        page: FIRST_TREE_PAGE,
        generation: 1,
        checksum: 1,
    };
    let leaf_first = 15 * 12;
    let leaf_body = NodeBody::Leaf(
        (0..5)
            .map(|i| record(&wide_key(leaf_first + i), &[0xAB; 512]))
            .collect(),
    );
    let mut page = 100;
    let mut child = put(&mut store, page, 1, 0, &leaf_body);
    for level in 1..=15u8 {
        page += 1;
        let first = (15 - u16::from(level)) * 12;
        let mut entries: Vec<ChildEntry> = (0..12)
            .map(|i| ChildEntry {
                key: wide_key(first + i),
                child: filler,
            })
            .collect();
        entries.push(ChildEntry {
            key: wide_key(first + 12),
            child,
        });
        child = put(&mut store, page, 1, level, &NodeBody::Internal(entries));
    }
    let mut tree = BTree::open(identity(), child).unwrap();
    assert_eq!(
        tree.get(&mut store, &wide_key(leaf_first + 2)),
        Ok(Some(vec![0xAB; 512]))
    );
    let mut cursor = tree
        .range(
            &mut store,
            Bound::Included(&wide_key(leaf_first)),
            Bound::Unbounded,
        )
        .unwrap();
    assert_eq!(
        cursor.next(&mut store).unwrap().map(|r| r.key),
        Some(wide_key(leaf_first))
    );
    assert_eq!(MAX_TREE_HEIGHT, 16);

    let mut allocator = TestAllocator::new(PAGES, false);
    let image = store.device().durable_bytes().to_vec();
    assert_eq!(
        tree.insert(&mut store, &mut allocator, 2, &wide_key(9999), &[1; 512]),
        Err(SlateError::HeightLimit)
    );
    assert_eq!(tree.root(), child, "the root is unchanged");
    assert_eq!(allocator.allocations, 0, "nothing was allocated");
    assert!(allocator.retired.is_empty());
    assert_eq!(
        store.device().durable_bytes(),
        image.as_slice(),
        "nothing was written"
    );

    // A smaller record still fits in the leaf and succeeds at full height.
    tree.insert(
        &mut store,
        &mut allocator,
        2,
        &wide_key(leaf_first + 1),
        &[2; 512],
    )
    .unwrap();
    assert_eq!(
        tree.get(&mut store, &wide_key(leaf_first + 1)),
        Ok(Some(vec![2; 512]))
    );
    assert_eq!(allocator.allocations, 16);
}

/// Hand-builds a two-leaf tree: root ["b" -> left, "m" -> right].
fn two_leaf_tree(
    store: &mut PageIo<FakeBlockDevice>,
    left: &[(&[u8], &[u8])],
    right: &[(&[u8], &[u8])],
) -> BTree {
    let left = put(store, 20, 1, 0, &leaf(left));
    let right = put(store, 21, 1, 0, &leaf(right));
    let root = put(
        store,
        22,
        1,
        1,
        &NodeBody::Internal(vec![
            ChildEntry {
                key: b"b".to_vec(),
                child: left,
            },
            ChildEntry {
                key: b"m".to_vec(),
                child: right,
            },
        ]),
    );
    BTree::open(identity(), root).unwrap()
}

#[test]
fn key_range_context_is_revalidated_on_every_descent() {
    let mut store = volume(512, 8);
    let good = two_leaf_tree(
        &mut store,
        &[(b"b", b"1"), (b"c", b"2")],
        &[(b"m", b"3"), (b"z", b"4")],
    );
    assert_eq!(good.get(&mut store, b"c"), Ok(Some(b"2".to_vec())));
    good.verify(&mut store).unwrap();

    // The left leaf holds a key at or past the next minimum.
    let high = two_leaf_tree(
        &mut store,
        &[(b"b", b"1"), (b"q", b"2")],
        &[(b"m", b"3"), (b"z", b"4")],
    );
    assert_eq!(
        high.get(&mut store, b"b"),
        Err(corrupt(Corruption::ContextViolation))
    );
    // The right leaf's first key is not the minimum its parent records.
    let low = two_leaf_tree(
        &mut store,
        &[(b"b", b"1"), (b"c", b"2")],
        &[(b"n", b"3"), (b"z", b"4")],
    );
    assert_eq!(
        low.get(&mut store, b"c"),
        Ok(Some(b"2".to_vec())),
        "the left path is intact"
    );
    assert_eq!(
        low.get(&mut store, b"z"),
        Err(corrupt(Corruption::ContextViolation))
    );
    // A scan checks each leaf as it reaches it: the first leaf reads, the second fails.
    let mut cursor = low
        .range(&mut store, Bound::Unbounded, Bound::Unbounded)
        .unwrap();
    assert_eq!(
        cursor.next(&mut store).unwrap().map(|r| r.key),
        Some(b"b".to_vec())
    );
    assert_eq!(
        cursor.next(&mut store).unwrap().map(|r| r.key),
        Some(b"c".to_vec())
    );
    assert_eq!(
        cursor.next(&mut store),
        Err(corrupt(Corruption::ContextViolation))
    );
    // A mutation descends the same way.
    let mut allocator = TestAllocator::new(PAGES, false);
    let mut mutable = low;
    assert_eq!(
        mutable.insert(&mut store, &mut allocator, 5, b"y", b""),
        Err(corrupt(Corruption::ContextViolation))
    );
    assert_eq!(allocator.allocations, 0);
    let mut low_after_merge = two_leaf_tree(
        &mut store,
        &[(b"b", b"1"), (b"c", b"2")],
        &[(b"n", b"3"), (b"z", b"4")],
    );
    assert_eq!(
        low_after_merge.remove(&mut store, &mut allocator, 5, b"c"),
        Err(corrupt(Corruption::ContextViolation)),
        "the merge reads the sibling with its context"
    );

    // An empty non-root leaf and a singleton internal root are both refused.
    let empty_child = two_leaf_tree(&mut store, &[(b"b", b"1")], &[]);
    assert_eq!(
        empty_child.get(&mut store, b"z"),
        Err(corrupt(Corruption::EmptyNode))
    );
    let only = put(&mut store, 30, 1, 0, &leaf(&[(b"b", b"1")]));
    let singleton = put(
        &mut store,
        31,
        1,
        1,
        &NodeBody::Internal(vec![ChildEntry {
            key: b"b".to_vec(),
            child: only,
        }]),
    );
    assert_eq!(
        BTree::open(identity(), singleton)
            .unwrap()
            .get(&mut store, b"b"),
        Err(corrupt(Corruption::SingletonRoot))
    );
}

#[test]
fn tree_reads_refuse_wrong_child_references_and_foreign_nodes() {
    let mut store = volume(512, 8);
    let left = put(&mut store, 20, 4, 0, &leaf(&[(b"b", b"1"), (b"c", b"2")]));
    let right = put(&mut store, 21, 4, 0, &leaf(&[(b"m", b"3")]));
    let with_left = |store: &mut PageIo<FakeBlockDevice>, child: PageRef, level: u8| {
        let root = put(
            store,
            22,
            5,
            level,
            &NodeBody::Internal(vec![
                ChildEntry {
                    key: b"b".to_vec(),
                    child,
                },
                ChildEntry {
                    key: b"m".to_vec(),
                    child: right,
                },
            ]),
        );
        BTree::open(identity(), root).unwrap()
    };
    assert_eq!(
        with_left(&mut store, left, 1).get(&mut store, b"c"),
        Ok(Some(b"2".to_vec()))
    );

    let cases = [
        (
            PageRef {
                generation: 3,
                ..left
            },
            Corruption::ChildGeneration,
        ),
        (
            PageRef {
                checksum: left.checksum ^ 0x100,
                ..left
            },
            Corruption::ChildChecksum,
        ),
        (PageRef { page: 21, ..left }, Corruption::ChildChecksum),
    ];
    for (child, reason) in cases {
        assert_eq!(
            with_left(&mut store, child, 1).get(&mut store, b"c"),
            Err(corrupt(reason))
        );
    }
    // The left leaf's bytes copied to another page: intact, but not at the page it names.
    let bytes = read(&mut store, 20);
    store.write_page(40, &bytes).unwrap();
    assert_eq!(
        with_left(&mut store, PageRef { page: 40, ..left }, 1).get(&mut store, b"c"),
        Err(corrupt(Corruption::WrongPageNumber))
    );
    // A child outside the volume is refused before any I/O.
    assert_eq!(
        with_left(
            &mut store,
            PageRef {
                page: PAGES,
                ..left
            },
            1
        )
        .get(&mut store, b"c"),
        Err(SlateError::Geometry(GeometryError::PageOutsideVolume(
            PAGES
        )))
    );
    // A level-2 root whose child is a leaf: the level skips one.
    assert_eq!(
        with_left(&mut store, left, 2).get(&mut store, b"c"),
        Err(corrupt(Corruption::WrongLevel))
    );

    // The same root opened as another tree or another dataset's tree.
    let tree = with_left(&mut store, left, 1);
    let security =
        BTree::open(TreeIdentity::new(TreeId::Security, 0).unwrap(), tree.root()).unwrap();
    assert_eq!(
        security.get(&mut store, b"c"),
        Err(corrupt(Corruption::WrongTree))
    );
    let other = BTree::open(
        TreeIdentity::new(TreeId::DatasetData, OWNER + 1).unwrap(),
        tree.root(),
    )
    .unwrap();
    assert_eq!(
        other.get(&mut store, b"c"),
        Err(corrupt(Corruption::WrongOwner))
    );

    // A leaf with a corrupt slot offset, resealed so only the structure is wrong.
    let mut corrupt_leaf = read(&mut store, 20);
    corrupt_leaf[66] ^= 1;
    let resealed = reseal_node(&mut corrupt_leaf, 20, 4);
    store.write_page(20, &corrupt_leaf).unwrap();
    assert_eq!(
        with_left(&mut store, resealed, 1).get(&mut store, b"c"),
        Err(corrupt(Corruption::BadSlotOffset))
    );
}

#[test]
fn random_damage_to_tree_pages_is_reported_never_panics() {
    let mut rng = Rng::new(4242);
    for round in 0..40 {
        let mut store = volume(512, 8);
        let mut allocator = TestAllocator::new(PAGES, false);
        let mut tree = new_tree(&mut store, &mut allocator);
        for i in 0..150u64 {
            tree.insert(
                &mut store,
                &mut allocator,
                i + 2,
                &numbered(rng.next() % 1000),
                &{
                    let len = rng.below(200);
                    rng.bytes(len)
                },
            )
            .unwrap();
        }
        let pages = tree.verify(&mut store).unwrap().pages;
        let victim = pages[rng.below(pages.len())];
        let mut bytes = read(&mut store, victim);
        let offsets: BTreeSet<usize> = (0..1 + rng.below(8))
            .map(|_| rng.below(PAGE_SIZE))
            .collect();
        for offset in offsets {
            bytes[offset] ^= 1 << rng.below(8);
        }
        store.write_page(victim, &bytes).unwrap();
        assert!(tree.verify(&mut store).is_err(), "round {round}");
        for _ in 0..20 {
            let key = numbered(rng.next() % 1000);
            let _ = tree.get(&mut store, &key);
            let _ = tree
                .range(&mut store, Bound::Included(&key), Bound::Unbounded)
                .and_then(|mut c| {
                    while c.next(&mut store)?.is_some() {}
                    Ok(())
                });
            let mut copy = tree;
            let _ = copy.insert(&mut store, &mut allocator, 9999, &key, b"v");
            let mut copy = tree;
            let _ = copy.remove(&mut store, &mut allocator, 9999, &key);
        }
    }
}

/// The independent model: random inserts, updates, deletes and range scans against a
/// `BTreeMap`, with a full structural check of the tree along the way.
#[test]
fn random_operations_match_a_btreemap_model() {
    for (seed, sector_size, max_transfer) in [(1u64, 512u32, 8u32), (2, 4096, 1), (3, 512, 3)] {
        let mut rng = Rng::new(seed);
        let mut store = volume(sector_size, max_transfer);
        let mut allocator = TestAllocator::new(PAGES, true);
        let mut tree = new_tree(&mut store, &mut allocator);
        let mut model: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
        let mut max_height = 0;
        let random_key = |rng: &mut Rng| -> Vec<u8> {
            let n = rng.next() % 4000;
            // Mostly 8-byte keys, some one byte, some long, some at the maximum length.
            let len = match n % 10 {
                0 | 1 => MAX_KEY_BYTES,
                2 | 3 => 40 + (n as usize % 200),
                4 => 1,
                _ => 8,
            };
            let mut key = n.to_be_bytes().to_vec();
            key.resize(len.max(8), (n % 251) as u8);
            key.truncate(len);
            key
        };
        for step in 0..2500u64 {
            let generation = step + 2;
            let key = random_key(&mut rng);
            match rng.below(10) {
                0..=5 => {
                    let len = if rng.below(8) == 0 {
                        MAX_VALUE_BYTES
                    } else {
                        rng.below(160)
                    };
                    let value = rng.bytes(len);
                    let previous = tree
                        .insert(&mut store, &mut allocator, generation, &key, &value)
                        .unwrap();
                    assert_eq!(
                        previous,
                        model.insert(key, value),
                        "seed {seed} step {step}"
                    );
                }
                6 | 7 => {
                    let removed = tree
                        .remove(&mut store, &mut allocator, generation, &key)
                        .unwrap();
                    assert_eq!(removed, model.remove(&key), "seed {seed} step {step}");
                }
                8 => assert_eq!(
                    tree.get(&mut store, &key).unwrap().as_ref(),
                    model.get(&key)
                ),
                _ => {
                    let other = random_key(&mut rng);
                    let (lo, hi) = if key <= other {
                        (key, other)
                    } else {
                        (other, key)
                    };
                    let want: Vec<_> = model
                        .range::<[u8], _>((
                            Bound::Included(lo.as_slice()),
                            Bound::Excluded(hi.as_slice()),
                        ))
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect();
                    if lo != hi {
                        assert_eq!(
                            collect(
                                &tree,
                                &mut store,
                                Bound::Included(&lo),
                                Bound::Excluded(&hi)
                            ),
                            want
                        );
                    }
                }
            }
            if step % 250 == 249 {
                let stats = tree.verify(&mut store).unwrap();
                assert_eq!(stats.records, model.len());
                max_height = max_height.max(stats.height);
                assert_eq!(
                    all(&tree, &mut store),
                    model.clone().into_iter().collect::<Vec<_>>()
                );
                // Every page the allocator handed out is either in the tree or retired.
                let live: BTreeSet<u64> = stats.pages.into_iter().collect();
                let free: BTreeSet<u64> = allocator.free.iter().copied().collect();
                assert!(live.is_disjoint(&free));
                assert_eq!(
                    live.len() + free.len(),
                    (allocator.next - FIRST_TREE_PAGE) as usize
                );
            }
        }
        assert!(
            max_height >= 3,
            "seed {seed}: the workload reached height {max_height}"
        );
        // Drain the tree completely.
        for key in model.keys().cloned().collect::<Vec<_>>() {
            assert!(tree
                .remove(&mut store, &mut allocator, 9000, &key)
                .unwrap()
                .is_some());
        }
        let stats = tree.verify(&mut store).unwrap();
        assert_eq!((stats.height, stats.nodes, stats.records), (1, 1, 0));
    }
}

#[test]
fn golden_4096_selector_empty_root_and_deferred_free_node_bytes() {
    // A genesis selector on a 4096-byte-sector device: slot 0, parent 0, an empty
    // deferred-free list.
    let genesis = Selector {
        sector_size: 4096,
        page_count: 300,
        generation: 0,
        parent_generation: 0,
        deferred_free_head: PageRef::NULL,
        ..golden_selector()
    };
    assert_eq!(genesis.encode().unwrap(), SELECTOR_4096_GOLDEN);
    let geometry = VolumeGeometry::new(block_geometry(4096, 300, 8), 300).unwrap();
    assert_eq!(
        Selector::decode(SELECTOR_4096_GOLDEN, 0, &geometry),
        Ok(genesis)
    );
    assert!(SELECTOR_4096_GOLDEN[192..].iter().all(|b| *b == 0));

    // The empty dataset-directory root leaf of genesis (page 4, after the four selector
    // copies; generation 0).
    let (bytes, at) = encode_node(
        TreeId::DatasetDirectory,
        0,
        4,
        0,
        0,
        &NodeBody::Leaf(Vec::new()),
    )
    .unwrap();
    assert_eq!(bytes, EMPTY_ROOT_GOLDEN);
    assert_eq!(u16::from_le_bytes([bytes[44], bytes[45]]), 64);
    assert_eq!(u16::from_le_bytes([bytes[46], bytes[47]]), 4096);
    let identity = TreeIdentity::new(TreeId::DatasetDirectory, 0).unwrap();
    let mut store = volume(4096, 1);
    store.write_page(4, EMPTY_ROOT_GOLDEN).unwrap();
    let tree = BTree::open(identity, at).unwrap();
    assert_eq!(tree.verify(&mut store).unwrap().records, 0);

    // A deferred-free list node: records end at 4072, the next reference fills the rest.
    let body = NodeBody::DeferredFree {
        ranges: vec![
            FreeRange { start: 5, count: 3 },
            FreeRange {
                start: 300,
                count: 1,
            },
        ],
        next: PageRef {
            page: 40,
            generation: 6,
            checksum: 0xABCD,
        },
    };
    let (bytes, at) = encode_node(TreeId::Retirement, 0, 20, 6, 0, &body).unwrap();
    assert_eq!(bytes, DEFERRED_FREE_GOLDEN);
    assert_eq!(
        u16::from_le_bytes([bytes[46], bytes[47]]),
        4072 - 2 * 20,
        "start of records"
    );
    let expect = NodeExpectation {
        tree: TreeId::Retirement,
        owner: 0,
        level: Some(0),
    };
    assert_eq!(
        decode_node(DEFERRED_FREE_GOLDEN, at, &expect).unwrap().body,
        body
    );
}

#[test]
fn deferred_free_ranges_in_one_node_may_not_overlap() {
    let expect = NodeExpectation {
        tree: TreeId::Retirement,
        owner: 0,
        level: Some(0),
    };
    let list = |ranges: Vec<FreeRange>| NodeBody::DeferredFree {
        ranges,
        next: PageRef::NULL,
    };
    // Touching ranges are fine; overlapping ones are not.
    let touching = list(vec![
        FreeRange { start: 5, count: 3 },
        FreeRange { start: 8, count: 2 },
    ]);
    let (bytes, at) = encode_node(TreeId::Retirement, 0, 20, 6, 0, &touching).unwrap();
    assert_eq!(decode_node(&bytes, at, &expect).unwrap().body, touching);
    let overlapping = list(vec![
        FreeRange { start: 5, count: 4 },
        FreeRange { start: 8, count: 2 },
    ]);
    assert_eq!(
        encode_node(TreeId::Retirement, 0, 20, 6, 0, &overlapping).map(|_| ()),
        Err(SlateError::InvalidEncoding(
            Corruption::OverlappingFreeRanges
        ))
    );
    // The same overlap written by hand: the first count grows from 3 to 4.
    let mut patched = bytes.clone();
    let first_value = 4072 - 2 * 20 + 4 + 8;
    assert_eq!(patched[first_value], 3);
    patched[first_value] = 4;
    let at = reseal_node(&mut patched, 20, 6);
    assert_eq!(
        decode_node(&patched, at, &expect),
        Err(corrupt(Corruption::OverlappingFreeRanges))
    );
}

#[test]
fn a_dataset_data_tree_has_a_nonzero_owner() {
    assert_eq!(
        TreeIdentity::new(TreeId::DatasetData, 0),
        Err(SlateError::InvalidEncoding(Corruption::WrongOwner))
    );
    assert!(TreeIdentity::new(TreeId::DatasetData, 1).is_ok());
    for tree in [TreeId::Security, TreeId::Free, TreeId::DatasetDirectory] {
        assert!(TreeIdentity::new(tree, 0).is_ok());
        assert_eq!(
            TreeIdentity::new(tree, 1),
            Err(SlateError::InvalidEncoding(Corruption::WrongOwner))
        );
    }
    assert_eq!(
        encode_node(
            TreeId::DatasetData,
            0,
            10,
            3,
            0,
            &NodeBody::Leaf(Vec::new())
        )
        .map(|_| ()),
        Err(SlateError::InvalidEncoding(Corruption::WrongOwner))
    );
    // A data-tree node on disk claiming owner 0 is refused even when the reader expects 0.
    let (mut bytes, _) = sample_leaf();
    bytes[16..24].fill(0);
    let at = reseal_node(&mut bytes, 10, 3);
    let expect = NodeExpectation {
        tree: TreeId::DatasetData,
        owner: 0,
        level: Some(0),
    };
    assert_eq!(
        decode_node(&bytes, at, &expect),
        Err(corrupt(Corruption::WrongOwner))
    );
}

type Model = BTreeMap<Vec<u8>, Vec<u8>>;
type Operation = dyn Fn(
    &mut BTree,
    &mut FailingStore,
    &mut TestAllocator,
) -> Result<Option<Vec<u8>>, SlateError>;

/// Runs `op` against `tree` with a failure injected at every allocation, then at every
/// page write, then at the retire call, until the operation succeeds. After each failure
/// the tree must keep its old root, which still verifies and reads exactly as `model`,
/// and nothing may have been retired. New pages come from `first_free` upward so the
/// failed attempts never touch a live page. Returns the tree after the successful run
/// and the operation's result.
fn assert_atomic_under_failures(
    store: &mut PageIo<FakeBlockDevice>,
    tree: BTree,
    model: &Model,
    first_free: u64,
    op: &Operation,
) -> (BTree, Option<Vec<u8>>) {
    let expected: Vec<_> = model.clone().into_iter().collect();
    let attempt = |store: &mut PageIo<FakeBlockDevice>,
                   fail_allocation: Option<usize>,
                   fail_write: Option<usize>,
                   fail_retire: bool| {
        let mut allocator = TestAllocator::new(PAGES, false);
        allocator.next = first_free;
        allocator.fail_allocation = fail_allocation;
        allocator.fail_retire = fail_retire;
        let mut failing = FailingStore {
            inner: store,
            fail_write,
            writes: 0,
        };
        let mut copy = tree;
        let result = op(&mut copy, &mut failing, &mut allocator);
        (copy, result, allocator)
    };
    let check_unchanged = |store: &mut PageIo<FakeBlockDevice>,
                           copy: BTree,
                           allocator: &TestAllocator,
                           what: &str| {
        assert_eq!(copy.root(), tree.root(), "{what}: root changed");
        assert!(allocator.retired.is_empty(), "{what}: pages retired");
        tree.verify(store).unwrap();
        assert_eq!(all(&tree, store), expected, "{what}: contents changed");
    };

    let mut failures = 0;
    for n in 1.. {
        let (copy, result, allocator) = attempt(store, Some(n), None, false);
        match result {
            Err(error) => {
                assert_eq!(error, SlateError::NoSpace);
                check_unchanged(store, copy, &allocator, &format!("allocation {n}"));
                failures += 1;
            }
            Ok(_) => {
                assert_eq!(allocator.allocations, n - 1, "every allocation was tried");
                break;
            }
        }
    }
    for n in 1.. {
        let (copy, result, allocator) = attempt(store, None, Some(n), false);
        match result {
            Err(error) => {
                assert!(matches!(error, SlateError::Io(_)), "{error:?}");
                check_unchanged(store, copy, &allocator, &format!("write {n}"));
                failures += 1;
            }
            Ok(_) => break,
        }
    }
    let (copy, result, allocator) = attempt(store, None, None, true);
    assert_eq!(result, Err(SlateError::NoSpace));
    check_unchanged(store, copy, &allocator, "retire");

    let (after, result, allocator) = attempt(store, None, None, false);
    assert!(!allocator.retired.is_empty());
    assert!(failures >= 2, "only {failures} failure points");
    (after, result.unwrap())
}

#[test]
fn failed_operations_leave_the_tree_unchanged_and_retire_nothing() {
    let mut store = volume(512, 8);
    let mut allocator = TestAllocator::new(PAGES, false);
    let mut tree = new_tree(&mut store, &mut allocator);
    let mut model = Model::new();
    for (generation, (key, value)) in full_leaf_records().into_iter().enumerate() {
        tree.insert(
            &mut store,
            &mut allocator,
            generation as u64 + 2,
            &key,
            &value,
        )
        .unwrap();
        model.insert(key, value);
    }
    assert_eq!(tree.verify(&mut store).unwrap().leaves, 1);

    // An insert that splits the full root leaf: three new pages, three writes.
    let key = numbered(35)[1..].to_vec();
    let insert_key = key.clone();
    let (tree, previous) = assert_atomic_under_failures(
        &mut store,
        tree,
        &model,
        allocator.next,
        &move |tree, store, allocator| tree.insert(store, allocator, 20, &insert_key, b"x"),
    );
    assert_eq!(previous, None);
    model.insert(key, b"x".to_vec());
    assert_eq!(tree.verify(&mut store).unwrap().leaves, 2);
    assert_eq!(
        all(&tree, &mut store),
        model.clone().into_iter().collect::<Vec<_>>()
    );

    // A remove that merges the two leaves and collapses the root. The insert above wrote
    // its pages from the old high-water mark; start past them.
    let removed_key = full_leaf_records()[7].0.clone();
    let remove_key = removed_key.clone();
    let (tree, previous) = assert_atomic_under_failures(
        &mut store,
        tree,
        &model,
        allocator.next + 64,
        &move |tree, store, allocator| tree.remove(store, allocator, 21, &remove_key),
    );
    assert_eq!(previous, model.remove(&removed_key));
    let stats = tree.verify(&mut store).unwrap();
    assert_eq!((stats.height, stats.leaves), (1, 1));
    assert_eq!(
        all(&tree, &mut store),
        model.into_iter().collect::<Vec<_>>()
    );
}

// ---------------------------------------------------------------------------------------
// Independence from native-abi (section 7).
// ---------------------------------------------------------------------------------------

#[test]
fn the_slatefs_engine_does_not_depend_on_native_abi() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src")
        .join("slatefs");
    let mut files = 0;
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        let source = std::fs::read_to_string(&path).unwrap();
        files += 1;
        assert!(!source.contains("native_abi"), "{path:?} names native-abi");
        // Outside its own module the engine reaches only this crate's CRC-32C ...
        assert!(
            !source.contains("super::super"),
            "{path:?} reaches out of the module through super::super"
        );
        for (index, _) in source.match_indices("crate::") {
            assert!(
                source[index..].starts_with("crate::crc32c"),
                "{path:?} uses {}",
                &source[index..source.len().min(index + 40)]
            );
        }
        // ... and of other in-tree crates only these two, named in full: the block contract
        // and the extent crypto primitives (#660; owner decision). `cargo xtask
        // check-slatefs-deps` holds the crypto crate to a leaf of the resolved dependency
        // graph.
        for (index, _) in source.match_indices("clean_slate_") {
            let name: String = source[index..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            assert!(
                name == "clean_slate_block" || name == "clean_slate_store_crypto",
                "{path:?} uses {}",
                &source[index..source.len().min(index + 40)]
            );
        }
        // The same paths written with spaces (`crate :: x`, `super :: super`) are the same
        // paths: check them again with all whitespace removed.
        let compact: String = source.chars().filter(|c| !c.is_whitespace()).collect();
        assert!(
            !compact.contains("super::super"),
            "{path:?} reaches out of the module through super::super"
        );
        for (index, _) in compact.match_indices("crate::") {
            assert!(
                compact[index..].starts_with("crate::crc32c"),
                "{path:?} uses {}",
                &compact[index..compact.len().min(index + 40)]
            );
        }
        // No code from outside the module: no `#[path]` module and no `include!`-family
        // macro.
        for forbidden in ["#[path", "include!(", "include_str!(", "include_bytes!("] {
            assert!(
                !compact.contains(forbidden),
                "{path:?} uses {forbidden}, which brings in code from outside slatefs/"
            );
        }
        // `mod.rs` is the module root: its `super::` is the crate root.
        if path.file_name().is_some_and(|name| name == "mod.rs") {
            assert!(
                !compact.contains("super::"),
                "{path:?} reaches the crate root through super::"
            );
        }
    }
    assert!(files >= 6, "found {files} source files in {dir:?}");
    // A renamed dependency (`package = "..."`) would let an in-tree crate be named without
    // `clean_slate_`; the store renames none.
    let manifest_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let manifest: String = std::fs::read_to_string(&manifest_path)
        .unwrap()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    assert!(
        !manifest.contains("package="),
        "{manifest_path:?} renames a dependency with `package =`"
    );
}
