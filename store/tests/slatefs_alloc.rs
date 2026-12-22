//! SlateFS FS1c (#538): the free-extent tree, the deferred-free list, the generation rule,
//! the five-step transaction planner, its budgets and counters, and the host scrub.
//! `docs/SLATEFS-CORE.md` section 6 (up to "Commit and mount") is the contract.
//!
//! The tests stand in for the commit protocol (#541): a transaction's pages are published
//! by writing the staged pages, and the "selector" is the set of roots the test keeps.
//! After every commit the scrub must find each page exactly once (reachable, free or
//! retired), the counters must agree with it, and the two previous generations must still
//! read back intact: the newest because a commit never writes over a reachable page, the
//! one before because the generation rule keeps R(N) out of N + 1's allocations.
//!
//! `SLATEFS_ALLOC_SCALE=<n>` multiplies the random workload's seeds and commits.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use clean_slate_block::fake::FakeBlockDevice;
use clean_slate_block::{BlockDeviceId, BlockGeometry};
use clean_slate_store::slatefs::{
    decode_node, encode_deferred_list, encode_node, free_range_key, free_range_value,
    free_tree_identity, genesis_free_root, read_deferred_list, read_free_tree, scrub,
    session_end_space, AllocatorState, BTree, ChildEntry, Corruption, FreeRange, NodeBody,
    NodeExpectation, PageAllocator, PageIo, PageRanges, PageRef, PageStore, PlanSummary,
    PlannerFault, Record, ScrubReport, SlateError, SpaceTransaction, StagedStore, TreeId,
    TreeIdentity, VolumeRoots, DEFERRED_RANGES_PER_NODE, EMERGENCY_HEADROOM_PAGES, FIRST_TREE_PAGE,
    GENESIS_DIRECTORY_ROOT_PAGE, GENESIS_FREE_ROOT_PAGE, GENESIS_SECURITY_ROOT_PAGE,
    INITIAL_POOL_PAGES, MAX_METADATA_PAGES, MAX_PAYLOAD_PAGES, MIN_NEXT_COMMIT_PAGES, PAGE_SIZE,
};

const DATASET: u64 = 1;

// ---------------------------------------------------------------------------------------
// Test support.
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

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }
}

fn scale() -> u64 {
    std::env::var("SLATEFS_ALLOC_SCALE")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(1)
        .max(1)
}

/// The device: page I/O over a fake block device, counting every page write that reaches
/// it, so a test can prove a failed transaction wrote nothing.
struct Device {
    io: PageIo<FakeBlockDevice>,
    writes: usize,
}

impl Device {
    fn new(pages: u64) -> Self {
        let geometry =
            BlockGeometry::new(BlockDeviceId::new(538), 512, pages * 8, 64, false).unwrap();
        Self {
            io: PageIo::new(FakeBlockDevice::new(geometry).unwrap(), pages).unwrap(),
            writes: 0,
        }
    }

    fn read(&mut self, page: u64) -> Vec<u8> {
        let mut bytes = vec![0u8; PAGE_SIZE];
        self.io.read_page(page, &mut bytes).unwrap();
        bytes
    }
}

impl PageStore for Device {
    fn read_page(&mut self, page: u64, buffer: &mut [u8]) -> Result<(), SlateError> {
        self.io.read_page(page, buffer)
    }

    fn write_page(&mut self, page: u64, buffer: &[u8]) -> Result<(), SlateError> {
        self.writes += 1;
        self.io.write_page(page, buffer)
    }
}

fn directory_identity() -> TreeIdentity {
    TreeIdentity::new(TreeId::DatasetDirectory, 0).unwrap()
}

fn security_identity() -> TreeIdentity {
    TreeIdentity::new(TreeId::Security, 0).unwrap()
}

fn data_identity() -> TreeIdentity {
    TreeIdentity::new(TreeId::DatasetData, DATASET).unwrap()
}

/// Directory record (section 4): tag 0x01 + dataset; version, root, root object, hook.
fn directory_key(dataset: u64) -> Vec<u8> {
    let mut key = vec![0x01];
    key.extend_from_slice(&dataset.to_be_bytes());
    key
}

fn directory_value(root: PageRef) -> Vec<u8> {
    let mut value = vec![1];
    value.extend_from_slice(&root.encode());
    value.extend_from_slice(&0u64.to_le_bytes());
    value.extend_from_slice(&0u64.to_le_bytes());
    value
}

/// Extent record (section 4): tag 0x04 + object + logical page; version, extent ID,
/// physical page, page count u32, birth generation, payload CRC.
fn extent_key(object: u64, index: u64) -> Vec<u8> {
    let mut key = vec![0x04];
    key.extend_from_slice(&object.to_be_bytes());
    key.extend_from_slice(&index.to_be_bytes());
    key
}

fn extent_value(extent: u64, page: u64, generation: u64) -> Vec<u8> {
    let mut value = vec![1];
    value.extend_from_slice(&extent.to_le_bytes());
    value.extend_from_slice(&page.to_le_bytes());
    value.extend_from_slice(&1u32.to_le_bytes());
    value.extend_from_slice(&generation.to_le_bytes());
    value.extend_from_slice(&0u32.to_le_bytes());
    value
}

fn extent_page(value: &[u8]) -> u64 {
    u64::from_le_bytes(value[9..17].try_into().unwrap())
}

fn security_key(key: u64) -> Vec<u8> {
    let mut out = vec![0x07];
    out.extend_from_slice(&key.to_be_bytes());
    out
}

/// A payload page stamped with its extent and page, so a stray write over it shows.
fn payload(stamp: u64, page: u64) -> Vec<u8> {
    let mut bytes = vec![stamp as u8; PAGE_SIZE];
    bytes[..8].copy_from_slice(&stamp.to_le_bytes());
    bytes[8..16].copy_from_slice(&page.to_le_bytes());
    bytes
}

/// A stamp that marks a planted record whose page holds no known payload.
const UNKNOWN_STAMP: u64 = u64::MAX;

/// One published generation: what a selector would name, and the model of its contents.
#[derive(Clone, Debug)]
struct Generation {
    state: AllocatorState,
    directory: PageRef,
    security: PageRef,
    data: Option<PageRef>,
    /// (object, logical page) -> (physical page, stamp).
    extents: BTreeMap<(u64, u64), (u64, u64)>,
    /// security key -> value length.
    secure: BTreeMap<u64, usize>,
}

impl Generation {
    fn roots(&self) -> VolumeRoots {
        VolumeRoots {
            page_count: self.state.page_count(),
            generation: self.state.generation(),
            directory: self.directory,
            security: self.security,
            free: self.state.free_root(),
            deferred: self.state.deferred_head(),
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Op {
    Write {
        object: u64,
        index: u64,
    },
    Delete {
        object: u64,
        index: u64,
    },
    Secure {
        key: u64,
        len: usize,
    },
    Unsecure {
        key: u64,
    },
    /// Planted fault: a payload page allocated and written but referenced by nothing.
    Leak,
    /// Planted fault: an extent record naming `page` without allocating it.
    Alias {
        object: u64,
        index: u64,
        page: u64,
    },
    /// Planted fault: the payload page of a live extent freed while the extent stays.
    RetireLive {
        object: u64,
        index: u64,
    },
}

/// A volume and its last three published generations (newest last).
struct Volume {
    device: Device,
    history: VecDeque<Generation>,
    next_stamp: u64,
}

impl Volume {
    /// Formats `pages` pages as genesis would (roots at pages 4, 5 and 6, after the four
    /// selector copies), then creates the dataset in generation 1.
    fn new(pages: u64) -> Self {
        let mut device = Device::new(pages);
        let (bytes, directory) = encode_node(
            TreeId::DatasetDirectory,
            0,
            GENESIS_DIRECTORY_ROOT_PAGE,
            0,
            0,
            &NodeBody::Leaf(Vec::new()),
        )
        .unwrap();
        device
            .write_page(GENESIS_DIRECTORY_ROOT_PAGE, &bytes)
            .unwrap();
        let (bytes, security) = encode_node(
            TreeId::Security,
            0,
            GENESIS_SECURITY_ROOT_PAGE,
            0,
            0,
            &NodeBody::Leaf(Vec::new()),
        )
        .unwrap();
        device
            .write_page(GENESIS_SECURITY_ROOT_PAGE, &bytes)
            .unwrap();
        let (bytes, free) = genesis_free_root(pages).unwrap();
        device.write_page(GENESIS_FREE_ROOT_PAGE, &bytes).unwrap();
        let state = AllocatorState::open(&mut device, pages, 0, free, PageRef::NULL).unwrap();
        let counters = state.counters();
        assert_eq!(
            (counters.free, counters.retired, counters.used),
            (pages - 7, 0, 3)
        );
        let mut volume = Self {
            device,
            history: VecDeque::from([Generation {
                state,
                directory,
                security,
                data: None,
                extents: BTreeMap::new(),
                secure: BTreeMap::new(),
            }]),
            next_stamp: 1,
        };
        volume.check();
        volume.commit(&[]).unwrap();
        volume.check();
        volume
    }

    fn current(&self) -> &Generation {
        self.history.back().unwrap()
    }

    /// Commits `ops` as one transaction. A failed transaction must not have written a page.
    fn commit(&mut self, ops: &[Op]) -> Result<PlanSummary, SlateError> {
        let writes = self.device.writes;
        let result = self.try_commit(ops);
        if result.is_err() {
            assert_eq!(
                self.device.writes, writes,
                "a failed transaction wrote to the device"
            );
        }
        result
    }

    fn try_commit(&mut self, ops: &[Op]) -> Result<PlanSummary, SlateError> {
        let current = self.current().clone();
        let pages = current.state.page_count();
        // R(N), read independently of the planner.
        let released = read_deferred_list(
            &mut self.device,
            current.state.deferred_head(),
            current.state.generation(),
            pages,
        )?;
        let mut staged = StagedStore::new(&mut self.device);
        let mut tx = SpaceTransaction::begin(&mut staged, &current.state)?;
        let generation = tx.generation();
        let mut directory = BTree::open(directory_identity(), current.directory)?;
        let mut security = BTree::open(security_identity(), current.security)?;
        let mut data = match current.data {
            Some(root) => BTree::open(data_identity(), root)?,
            None => BTree::create(&mut staged, &mut tx, data_identity(), generation)?,
        };
        let mut extents = current.extents.clone();
        let mut secure = current.secure.clone();
        for op in ops {
            match *op {
                Op::Write { object, index } => {
                    let page = tx.allocate_payload_page()?;
                    let stamp = self.next_stamp;
                    self.next_stamp += 1;
                    staged.write_page(page, &payload(stamp, page))?;
                    let old = data.insert(
                        &mut staged,
                        &mut tx,
                        generation,
                        &extent_key(object, index),
                        &extent_value(stamp, page, generation),
                    )?;
                    if let Some(old) = old {
                        tx.free_payload_page(extent_page(&old))?;
                    }
                    extents.insert((object, index), (page, stamp));
                }
                Op::Delete { object, index } => {
                    let key = extent_key(object, index);
                    if let Some(old) = data.remove(&mut staged, &mut tx, generation, &key)? {
                        tx.free_payload_page(extent_page(&old))?;
                        extents.remove(&(object, index));
                    }
                }
                Op::Secure { key, len } => {
                    security.insert(
                        &mut staged,
                        &mut tx,
                        generation,
                        &security_key(key),
                        &vec![key as u8; len],
                    )?;
                    secure.insert(key, len);
                }
                Op::Unsecure { key } => {
                    security.remove(&mut staged, &mut tx, generation, &security_key(key))?;
                    secure.remove(&key);
                }
                Op::Leak => {
                    let page = tx.allocate_payload_page()?;
                    staged.write_page(page, &payload(0, page))?;
                }
                Op::Alias {
                    object,
                    index,
                    page,
                } => {
                    data.insert(
                        &mut staged,
                        &mut tx,
                        generation,
                        &extent_key(object, index),
                        &extent_value(0, page, generation),
                    )?;
                    extents.insert((object, index), (page, UNKNOWN_STAMP));
                }
                Op::RetireLive { object, index } => {
                    tx.free_payload_page(extents[&(object, index)].0)?;
                }
            }
        }
        directory.insert(
            &mut staged,
            &mut tx,
            generation,
            &directory_key(DATASET),
            &directory_value(data.root()),
        )?;
        let planned = tx.plan(staged)?;
        let staged_count = planned.staged_pages().count() as u64;
        let plan = planned.publish(&mut self.device)?;

        // The generation rule, from R(N) as read above: nothing it holds is reused in N + 1,
        // all of it is free in F(N + 1), and R(N)'s own nodes retire into R(N + 1).
        for range in released.ranges.ranges() {
            assert!(!plan.allocated.overlaps(range.start, range.count).unwrap());
            assert!(!plan.retired.overlaps(range.start, range.count).unwrap());
        }
        assert_eq!(plan.released, released.ranges);
        for node in &released.nodes {
            assert!(
                plan.retired.contains(node.page),
                "old list page not retired"
            );
        }
        // No recursion: the free tree and the list are built from the pool alone, and the
        // pool holds nothing else that was allocated.
        assert_subset(&plan.free_tree_pages, &plan.pool);
        assert_subset(&plan.list_pages, &plan.pool);
        assert!(plan.pool.pages() >= INITIAL_POOL_PAGES);

        // Every page this generation holds is staged (every payload page here is written),
        // and nothing else is.
        assert_eq!(staged_count, plan.allocated.pages());
        self.history.push_back(Generation {
            state: plan.state.clone(),
            directory: directory.root(),
            security: security.root(),
            data: Some(data.root()),
            extents,
            secure,
        });
        if self.history.len() > 3 {
            self.history.pop_front();
        }
        Ok(plan)
    }

    /// The scrub of the newest generation is clean and agrees with the counters, and the
    /// newest three generations read back intact.
    /// Scrubs the newest generation.
    fn scrub(&mut self) -> ScrubReport {
        let roots = self.current().roots();
        scrub(&mut self.device, &roots).unwrap()
    }

    fn check(&mut self) {
        let current = self.current().clone();
        let report = self.scrub();
        assert!(
            report.is_clean(),
            "generation {}: leaked {:?}, doubly claimed {:?}",
            current.state.generation(),
            report.leaked,
            report.doubly_claimed
        );
        assert!(report.matches(&current.state.counters()));
        let counters = current.state.counters();
        assert_eq!(
            counters.free + counters.retired + counters.used + FIRST_TREE_PAGE,
            counters.page_count
        );
        assert_eq!(
            counters.reserve,
            counters.free.min(EMERGENCY_HEADROOM_PAGES)
        );
        for generation in self.history.clone() {
            verify_generation(&mut self.device, &generation).unwrap();
        }
    }
}

fn assert_subset(inner: &PageRanges, outer: &PageRanges) {
    for range in inner.ranges() {
        let inside: u64 = outer
            .intersection(range.start, range.count)
            .unwrap()
            .iter()
            .map(|piece| piece.count)
            .sum();
        assert_eq!(inside, range.count, "{range:?} is not inside {outer:?}");
    }
}

/// Reads every tree, the free tree and the list of `generation`, and every payload page
/// its model names; says what is damaged.
fn verify_generation(device: &mut Device, generation: &Generation) -> Result<(), String> {
    let pages = generation.state.page_count();
    let at = generation.state.generation();
    let fail = |what: &str, error: SlateError| format!("generation {at}: {what}: {error:?}");
    BTree::open(directory_identity(), generation.directory)
        .and_then(|tree| tree.verify(device))
        .map_err(|error| fail("directory", error))?;
    let security = BTree::open(security_identity(), generation.security).unwrap();
    let records = security
        .verify(device)
        .and_then(|_| security.page_after(device, None, usize::MAX))
        .map_err(|error| fail("security", error))?;
    if records.len() != generation.secure.len() {
        return Err(format!("generation {at}: security records differ"));
    }
    read_free_tree(device, generation.state.free_root(), pages)
        .map_err(|error| fail("free tree", error))?;
    read_deferred_list(device, generation.state.deferred_head(), at, pages)
        .map_err(|error| fail("deferred list", error))?;
    let Some(root) = generation.data else {
        return Ok(());
    };
    let data = BTree::open(data_identity(), root).unwrap();
    let records = data
        .verify(device)
        .and_then(|_| data.page_after(device, None, usize::MAX))
        .map_err(|error| fail("data", error))?;
    if records.len() != generation.extents.len() {
        return Err(format!("generation {at}: extent records differ"));
    }
    for ((object, index), (page, stamp)) in &generation.extents {
        let value = data
            .get(device, &extent_key(*object, *index))
            .map_err(|error| fail("extent", error))?;
        if value.map(|value| extent_page(&value)) != Some(*page) {
            return Err(format!("generation {at}: extent ({object}, {index}) moved"));
        }
        if *stamp != UNKNOWN_STAMP && device.read(*page) != payload(*stamp, *page) {
            return Err(format!(
                "generation {at}: payload page {page} was overwritten"
            ));
        }
    }
    Ok(())
}

fn ranges(list: &[(u64, u64)]) -> PageRanges {
    let mut set = PageRanges::new();
    for (start, count) in list {
        set.insert(*start, *count).unwrap();
    }
    set
}

fn free_leaf(page: u64, generation: u64, list: &[(u64, u64)]) -> (Vec<u8>, PageRef) {
    free_leaf_raw(
        page,
        generation,
        list.iter()
            .map(|(start, count)| Record {
                key: free_range_key(*start).to_vec(),
                value: free_range_value(*count).to_vec(),
            })
            .collect(),
    )
}

fn free_leaf_raw(page: u64, generation: u64, records: Vec<Record>) -> (Vec<u8>, PageRef) {
    encode_node(
        TreeId::Free,
        0,
        page,
        generation,
        0,
        &NodeBody::Leaf(records),
    )
    .unwrap()
}

fn list_node(page: u64, generation: u64, list: &[(u64, u64)], next: PageRef) -> (Vec<u8>, PageRef) {
    encode_node(
        TreeId::Retirement,
        0,
        page,
        generation,
        0,
        &NodeBody::DeferredFree {
            ranges: list
                .iter()
                .map(|(start, count)| FreeRange {
                    start: *start,
                    count: *count,
                })
                .collect(),
            next,
        },
    )
    .unwrap()
}

fn corrupt(reason: Corruption) -> SlateError {
    SlateError::Corrupt(reason)
}

// ---------------------------------------------------------------------------------------
// Page-range sets and the tree's floor search.
// ---------------------------------------------------------------------------------------

#[test]
fn page_ranges_match_a_set_model_and_stay_merged() {
    let mut rng = Rng::new(538);
    let mut set = PageRanges::new();
    let mut model = BTreeSet::new();
    for _ in 0..4000 {
        let start = 2 + rng.below(300);
        let count = 1 + rng.below(6);
        let pages: Vec<u64> = (start..start + count).collect();
        let present = pages.iter().filter(|page| model.contains(*page)).count();
        match rng.below(4) {
            0 | 1 => {
                let result = set.insert(start, count);
                if present == 0 {
                    result.unwrap();
                    model.extend(pages);
                } else {
                    assert_eq!(result, Err(corrupt(Corruption::OverlappingFreeRanges)));
                }
            }
            2 => {
                let result = set.remove(start, count);
                if present == pages.len() {
                    result.unwrap();
                    for page in pages {
                        model.remove(&page);
                    }
                } else {
                    assert_eq!(result, Err(corrupt(Corruption::BadFreeRange)));
                }
            }
            _ => {
                set.union(start, count).unwrap();
                model.extend(pages);
            }
        }
        assert_eq!(set.pages(), model.len() as u64);
        assert_eq!(set.iter_pages().collect::<BTreeSet<_>>(), model);
        let all: Vec<FreeRange> = set.ranges().collect();
        for pair in all.windows(2) {
            assert!(pair[0].start + pair[0].count < pair[1].start, "{all:?}");
        }
        let probe = 2 + rng.below(310);
        assert_eq!(set.contains(probe), model.contains(&probe));
    }
    assert_eq!(set.insert(5, 0), Err(corrupt(Corruption::BadFreeRange)));
    assert_eq!(
        set.insert(u64::MAX, 2),
        Err(corrupt(Corruption::BadFreeRange))
    );
}

#[test]
fn floor_finds_the_greatest_key_at_or_below() {
    let mut device = Device::new(1024);
    let mut allocator = BumpAllocator::new(100, 1000);
    let identity = free_tree_identity().unwrap();
    let mut tree = BTree::create(&mut device, &mut allocator, identity, 1).unwrap();
    assert_eq!(tree.floor(&mut device, &free_range_key(50)).unwrap(), None);
    for start in (10..3000).step_by(4) {
        tree.insert(
            &mut device,
            &mut allocator,
            1,
            &free_range_key(start),
            &free_range_value(1),
        )
        .unwrap();
    }
    assert!(tree.verify(&mut device).unwrap().height >= 2);
    let floor = |device: &mut Device, page: u64| {
        tree.floor(device, &free_range_key(page))
            .unwrap()
            .map(|record| u64::from_be_bytes(record.key[1..].try_into().unwrap()))
    };
    assert_eq!(floor(&mut device, 9), None);
    assert_eq!(floor(&mut device, 10), Some(10));
    assert_eq!(floor(&mut device, 13), Some(10));
    assert_eq!(floor(&mut device, 14), Some(14));
    for page in [1000, 1001, 2345, 2998, 5000] {
        assert_eq!(
            floor(&mut device, page),
            Some(10 + (page.min(2998) - 10) / 4 * 4)
        );
    }
}

/// Hands out pages from a fixed area, reusing retired ones at once (no crash model).
struct BumpAllocator {
    next: u64,
    limit: u64,
    free: Vec<u64>,
}

impl BumpAllocator {
    fn new(first: u64, limit: u64) -> Self {
        Self {
            next: first,
            limit,
            free: Vec::new(),
        }
    }
}

impl PageAllocator for BumpAllocator {
    fn allocate_page(&mut self) -> Result<u64, SlateError> {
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
        self.free.extend(pages.iter().map(|at| at.page));
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------
// The free-extent tree and the deferred-free list on disk.
// ---------------------------------------------------------------------------------------

#[test]
fn genesis_free_root_holds_everything_after_the_format_pages() {
    let (bytes, at) = genesis_free_root(1000).unwrap();
    assert_eq!((at.page, at.generation), (6, 0));
    let node = decode_node(
        &bytes,
        at,
        &NodeExpectation {
            tree: TreeId::Free,
            owner: 0,
            level: None,
        },
    )
    .unwrap();
    assert_eq!(
        node.body,
        NodeBody::Leaf(vec![Record {
            key: vec![0x01, 0, 0, 0, 0, 0, 0, 0, 7],
            value: vec![1, 0xE1, 0x03, 0, 0, 0, 0, 0, 0],
        }])
    );
    assert!(genesis_free_root(255).is_err());
}

#[test]
fn free_tree_reads_refuse_unmerged_overlapping_or_misplaced_ranges() {
    let pages = 512;
    let mut device = Device::new(pages);
    let read = |device: &mut Device, list: &[(u64, u64)]| {
        let (bytes, at) = free_leaf(4, 1, list);
        device.write_page(4, &bytes).unwrap();
        read_free_tree(device, at, pages).map(|contents| contents.ranges)
    };
    assert_eq!(
        read(&mut device, &[(10, 2), (20, 5)]).unwrap(),
        ranges(&[(10, 2), (20, 5)])
    );
    assert_eq!(
        read(&mut device, &[(10, 2), (12, 1)]),
        Err(corrupt(Corruption::UnmergedFreeRanges))
    );
    assert_eq!(
        read(&mut device, &[(10, 5), (12, 1)]),
        Err(corrupt(Corruption::OverlappingFreeRanges))
    );
    assert_eq!(
        read(&mut device, &[(1, 3)]),
        Err(corrupt(Corruption::BadFreeRange))
    );
    // Pages 2 and 3 hold selector copies too.
    assert_eq!(
        read(&mut device, &[(3, 1)]),
        Err(corrupt(Corruption::BadFreeRange))
    );
    assert_eq!(
        read(&mut device, &[(10, 0)]),
        Err(corrupt(Corruption::BadFreeRange))
    );
    assert_eq!(
        read(&mut device, &[(pages - 2, 3)]),
        Err(corrupt(Corruption::BadFreeRange))
    );
    assert_eq!(
        read(&mut device, &[(10, u64::MAX)]),
        Err(corrupt(Corruption::BadFreeRange))
    );
    for (key, value) in [
        (
            vec![0x02, 0, 0, 0, 0, 0, 0, 0, 10],
            free_range_value(1).to_vec(),
        ),
        (free_range_key(10).to_vec(), vec![2, 1, 0, 0, 0, 0, 0, 0, 0]),
        (free_range_key(10).to_vec(), vec![1, 1, 0, 0, 0, 0, 0, 0]),
        (
            free_range_key(10)[..8].to_vec(),
            free_range_value(1).to_vec(),
        ),
    ] {
        let (bytes, at) = free_leaf_raw(4, 1, vec![Record { key, value }]);
        device.write_page(4, &bytes).unwrap();
        assert_eq!(
            read_free_tree(&mut device, at, pages),
            Err(corrupt(Corruption::BadFreeRecord))
        );
    }
}

#[test]
fn opening_the_allocator_refuses_pages_claimed_twice() {
    let pages = 512;
    let mut device = Device::new(pages);
    // The free root at page 4 lists its own page as free.
    let (bytes, free) = free_leaf(4, 2, &[(4, 10)]);
    device.write_page(4, &bytes).unwrap();
    assert_eq!(
        AllocatorState::open(&mut device, pages, 2, free, PageRef::NULL),
        Err(corrupt(Corruption::DuplicatePage))
    );
    let (bytes, free) = free_leaf(4, 2, &[(10, 10)]);
    device.write_page(4, &bytes).unwrap();
    // A retired range that is also free.
    let (bytes, head) = list_node(5, 2, &[(15, 2)], PageRef::NULL);
    device.write_page(5, &bytes).unwrap();
    assert_eq!(
        AllocatorState::open(&mut device, pages, 2, free, head),
        Err(corrupt(Corruption::DuplicatePage))
    );
    // A list node that is free.
    let (bytes, head) = list_node(12, 2, &[(30, 2)], PageRef::NULL);
    device.write_page(12, &bytes).unwrap();
    assert_eq!(
        AllocatorState::open(&mut device, pages, 2, free, head),
        Err(corrupt(Corruption::DuplicatePage))
    );
    // A free-tree node that is retired.
    let (bytes, head) = list_node(5, 2, &[(4, 1)], PageRef::NULL);
    device.write_page(5, &bytes).unwrap();
    assert_eq!(
        AllocatorState::open(&mut device, pages, 2, free, head),
        Err(corrupt(Corruption::DuplicatePage))
    );
    // Consistent: counters add up.
    let (bytes, head) = list_node(5, 2, &[(30, 3)], PageRef::NULL);
    device.write_page(5, &bytes).unwrap();
    let counters = AllocatorState::open(&mut device, pages, 2, free, head)
        .unwrap()
        .counters();
    assert_eq!(
        (counters.free, counters.retired, counters.used),
        (10, 3, pages - 4 - 13)
    );
    assert_eq!((counters.reserve, counters.payload_available), (10, 0));
}

#[test]
fn deferred_list_walks_refuse_cycles_duplicates_and_foreign_nodes() {
    let pages = 512;
    let generation = 9;
    let mut device = Device::new(pages);
    let put = |device: &mut Device, page: u64, list: &[(u64, u64)], next: PageRef| {
        let (bytes, at) = list_node(page, generation, list, next);
        device.write_page(page, &bytes).unwrap();
        at
    };
    let read =
        |device: &mut Device, head: PageRef| read_deferred_list(device, head, generation, pages);

    // A good three-node list.
    let c = put(&mut device, 30, &[(100, 5)], PageRef::NULL);
    let b = put(&mut device, 31, &[(110, 1), (120, 2)], c);
    let a = put(&mut device, 32, &[(90, 3)], b);
    let list = read(&mut device, a).unwrap();
    assert_eq!(
        list.ranges,
        ranges(&[(90, 3), (100, 5), (110, 1), (120, 2)])
    );
    assert_eq!(list.nodes, vec![a, b, c]);
    assert_eq!(read(&mut device, PageRef::NULL).unwrap().ranges.pages(), 0);

    // A node that links to itself, and a longer cycle back to the head.
    let self_loop = PageRef {
        page: 40,
        generation,
        checksum: 0x1234_5678,
    };
    let looped = put(&mut device, 40, &[(200, 1)], self_loop);
    assert_eq!(
        read(&mut device, looped),
        Err(corrupt(Corruption::DeferredFreeCycle))
    );
    let back_to_head = PageRef {
        page: 42,
        generation,
        checksum: 7,
    };
    let tail = put(&mut device, 41, &[(210, 1)], back_to_head);
    let head = put(&mut device, 42, &[(220, 1)], tail);
    assert_eq!(
        read(&mut device, head),
        Err(corrupt(Corruption::DeferredFreeCycle))
    );

    // The same range in two nodes, and overlapping ranges in two nodes.
    let tail = put(&mut device, 50, &[(300, 4)], PageRef::NULL);
    let head = put(&mut device, 51, &[(300, 4)], tail);
    assert_eq!(
        read(&mut device, head),
        Err(corrupt(Corruption::OverlappingFreeRanges))
    );
    let head = put(&mut device, 51, &[(302, 9)], tail);
    assert_eq!(
        read(&mut device, head),
        Err(corrupt(Corruption::OverlappingFreeRanges))
    );

    // A node retiring its own page, a range past the volume, a node from another
    // generation and a page that is not a list node.
    let head = put(&mut device, 52, &[(50, 5)], PageRef::NULL);
    assert_eq!(
        read(&mut device, head),
        Err(corrupt(Corruption::DuplicatePage))
    );
    let head = put(&mut device, 53, &[(pages - 1, 2)], PageRef::NULL);
    assert_eq!(
        read(&mut device, head),
        Err(corrupt(Corruption::BadFreeRange))
    );
    let (bytes, stale) = list_node(54, generation - 1, &[(400, 1)], PageRef::NULL);
    device.write_page(54, &bytes).unwrap();
    assert_eq!(
        read(&mut device, stale),
        Err(corrupt(Corruption::StaleDeferredList))
    );
    let head = put(&mut device, 55, &[(410, 1)], stale);
    assert_eq!(
        read(&mut device, head),
        Err(corrupt(Corruption::StaleDeferredList))
    );
    let (bytes, leaf) = free_leaf(56, generation, &[(420, 1)]);
    device.write_page(56, &bytes).unwrap();
    assert_eq!(read(&mut device, leaf), Err(corrupt(Corruption::WrongTree)));
    let outside = PageRef {
        page: pages,
        generation,
        checksum: 1,
    };
    assert_eq!(
        read(&mut device, outside),
        Err(corrupt(Corruption::PageRefOutsideVolume))
    );
}

#[test]
fn deferred_list_encoding_fills_nodes_and_round_trips() {
    let pages = 4096;
    let mut device = Device::new(pages);
    let mut set = PageRanges::new();
    for index in 0..(DEFERRED_RANGES_PER_NODE as u64 * 2 + 5) {
        set.insert(100 + index * 3, 2).unwrap();
    }
    assert!(encode_deferred_list(&set, &[10, 11], 4).is_err());
    assert!(encode_deferred_list(&set, &[10, 11, 12, 13], 4).is_err());
    let (head, nodes) = encode_deferred_list(&set, &[10, 11, 12], 4).unwrap();
    for (page, bytes) in &nodes {
        device.write_page(*page, bytes).unwrap();
    }
    let list = read_deferred_list(&mut device, head, 4, pages).unwrap();
    assert_eq!(list.ranges, set);
    assert_eq!(
        list.nodes.iter().map(|at| at.page).collect::<Vec<_>>(),
        vec![10, 11, 12]
    );
    let (empty, none) = encode_deferred_list(&PageRanges::new(), &[], 4).unwrap();
    assert!(empty.is_null() && none.is_empty());
}

#[test]
fn deferred_list_walks_never_panic_on_damaged_nodes() {
    let pages = 512;
    let mut rng = Rng::new(0x538);
    let mut device = Device::new(pages);
    let (tail, _) = list_node(20, 3, &[(100, 2), (200, 1)], PageRef::NULL);
    for _ in 0..400 {
        let mut bytes = tail.clone();
        for _ in 0..1 + rng.below(4) {
            let at = rng.below(PAGE_SIZE as u64) as usize;
            bytes[at] ^= 1 << rng.below(8);
        }
        device.write_page(20, &bytes).unwrap();
        // With the right CRC in the reference the damage is still caught by the node checks;
        // with the stored CRC it is caught by the parent check.
        let resealed = PageRef {
            page: 20,
            generation: 3,
            checksum: u32::from_le_bytes(bytes[40..44].try_into().unwrap()),
        };
        let _ = read_deferred_list(&mut device, resealed, 3, pages);
    }
}

// ---------------------------------------------------------------------------------------
// Transactions on a working volume.
// ---------------------------------------------------------------------------------------

fn random_ops(rng: &mut Rng, volume: &Volume) -> Vec<Op> {
    let mut ops = Vec::new();
    for _ in 0..1 + rng.below(12) {
        let object = rng.below(6);
        let index = rng.below(24);
        ops.push(match rng.below(10) {
            0..=4 => Op::Write { object, index },
            5 | 6 => {
                // Delete something that exists most of the time.
                let extents = &volume.current().extents;
                match extents
                    .keys()
                    .nth(rng.below(extents.len().max(1) as u64) as usize)
                {
                    Some((object, index)) => Op::Delete {
                        object: *object,
                        index: *index,
                    },
                    None => Op::Delete { object, index },
                }
            }
            7 | 8 => Op::Secure {
                key: rng.below(64),
                len: 64 + rng.below(448) as usize,
            },
            _ => Op::Unsecure { key: rng.below(64) },
        });
    }
    ops
}

#[test]
fn random_workload_never_frees_or_retires_a_reachable_page() {
    for seed in 0..3 * scale() {
        let mut rng = Rng::new(seed);
        let mut volume = Volume::new(2048);
        for _ in 0..40 * scale() {
            let ops = random_ops(&mut rng, &volume);
            volume.commit(&ops).unwrap();
            volume.check();
        }
        let counters = volume.current().state.counters();
        assert!(counters.used > 50, "{counters:?}");
        assert!(counters.retired > 0, "{counters:?}");
    }
}

#[test]
fn deferred_frees_are_reused_only_from_the_second_generation_on() {
    let mut volume = Volume::new(1024);
    // Generation A writes twenty extents.
    let writes: Vec<Op> = (0..20)
        .map(|index| Op::Write { object: 1, index })
        .collect();
    volume.commit(&writes).unwrap();
    volume.check();
    let freed: PageRanges = {
        let mut set = PageRanges::new();
        for (page, _) in volume.current().extents.values() {
            set.insert(*page, 1).unwrap();
        }
        set
    };
    // Generation B deletes them: their pages go to R(B).
    let deletes: Vec<Op> = (0..20)
        .map(|index| Op::Delete { object: 1, index })
        .collect();
    let b = volume.commit(&deletes).unwrap();
    volume.check();
    assert_subset(&freed, &b.retired);
    let b_list = read_deferred_list(
        &mut volume.device,
        b.state.deferred_head(),
        b.state.generation(),
        1024,
    )
    .unwrap();
    assert!(!b_list.nodes.is_empty());

    // Generation C takes as many payload pages as it may. It goes past the freed pages, so
    // lowest-fit would have taken them first if the rule did not keep them out.
    let writes: Vec<Op> = (0..MAX_PAYLOAD_PAGES)
        .map(|index| Op::Write { object: 2, index })
        .collect();
    let c = volume.commit(&writes).unwrap();
    volume.check();
    let first_freed = freed.iter_pages().next().unwrap();
    assert!(c.allocated.iter_pages().any(|page| page > first_freed));
    for range in freed.ranges() {
        assert!(!c.allocated.overlaps(range.start, range.count).unwrap());
    }
    // They are free in F(C), and R(B)'s list nodes retired into R(C).
    let free_c = read_free_tree(&mut volume.device, c.state.free_root(), 1024).unwrap();
    assert_subset(&freed, &free_c.ranges);
    for node in &b_list.nodes {
        assert!(c.retired.contains(node.page));
    }

    // Generation D reuses them, lowest first: it takes more pages than F(C) holds below the
    // first freed page.
    let below = free_c
        .ranges
        .iter_pages()
        .take_while(|page| *page < first_freed)
        .count() as u64;
    assert!(below + 1 < MAX_PAYLOAD_PAGES);
    let writes: Vec<Op> = (0..MAX_PAYLOAD_PAGES)
        .map(|index| Op::Write { object: 3, index })
        .collect();
    let d = volume.commit(&writes).unwrap();
    volume.check();
    assert!(d.allocated.contains(first_freed) || d.pool.contains(first_freed));
    assert_eq!(
        d.allocated.iter_pages().next(),
        free_c.ranges.iter_pages().next()
    );
}

#[test]
fn negative_control_reusing_released_pages_a_generation_early_damages_the_older_root() {
    // Build the same history as above, then replace the allocator state of B by one that
    // breaks the rule: R(B) merged straight into the free tree. C then reuses R(B)'s pages,
    // which generation A (the other crash selector while C is formed) still reaches.
    let pages = 1024;
    let mut volume = Volume::new(pages);
    let writes: Vec<Op> = (0..20)
        .map(|index| Op::Write { object: 1, index })
        .collect();
    volume.commit(&writes).unwrap();
    let deletes: Vec<Op> = (0..20)
        .map(|index| Op::Delete { object: 1, index })
        .collect();
    volume.commit(&deletes).unwrap();
    volume.check();
    let honest = volume.current().state.clone();
    let free = read_free_tree(&mut volume.device, honest.free_root(), pages).unwrap();
    let released = read_deferred_list(
        &mut volume.device,
        honest.deferred_head(),
        honest.generation(),
        pages,
    )
    .unwrap();
    // The broken free tree lives in [pages - 40, pages), out of everyone's way.
    let mut broken_set = free.ranges.clone();
    for range in released.ranges.ranges() {
        broken_set.insert(range.start, range.count).unwrap();
    }
    broken_set.subtract(pages - 40, 40).unwrap();
    let mut area = BumpAllocator::new(pages - 40, pages);
    let mut tree = BTree::create(
        &mut volume.device,
        &mut area,
        free_tree_identity().unwrap(),
        honest.generation(),
    )
    .unwrap();
    for range in broken_set.ranges() {
        tree.insert(
            &mut volume.device,
            &mut area,
            honest.generation(),
            &free_range_key(range.start),
            &free_range_value(range.count),
        )
        .unwrap();
    }
    let broken = AllocatorState::open(
        &mut volume.device,
        pages,
        honest.generation(),
        tree.root(),
        PageRef::NULL,
    )
    .unwrap();
    let a = volume.history[volume.history.len() - 2].clone();
    verify_generation(&mut volume.device, &a).unwrap();
    // Twenty writes from the honest state leave A intact ...
    let writes: Vec<Op> = (0..20)
        .map(|index| Op::Write { object: 2, index })
        .collect();
    let saved = volume.history.clone();
    volume.commit(&writes).unwrap();
    verify_generation(&mut volume.device, &a).unwrap();
    // ... and the same writes from the broken state do not. (The honest run only wrote
    // pages of F(B), which neither A nor B reaches.)
    volume.history = saved;
    volume.history.back_mut().unwrap().state = broken;
    volume.commit(&writes).unwrap();
    // A's payload pages, released in R(B), now hold generation C's payload.
    let overwritten = a
        .extents
        .values()
        .filter(|(page, stamp)| volume.device.read(*page) != payload(*stamp, *page))
        .count();
    assert!(
        overwritten > 0,
        "without the generation rule A's payload pages should have been overwritten"
    );
    let damage = verify_generation(&mut volume.device, &a).unwrap_err();
    assert!(
        damage.contains("was overwritten") || damage.contains("data"),
        "{damage}"
    );
}

#[test]
fn pages_released_in_their_own_transaction_go_straight_back_to_the_free_tree() {
    let mut volume = Volume::new(1024);
    // Write and overwrite one extent in one transaction: the first page never reaches a
    // root, so it is free in the next generation rather than retired.
    volume
        .commit(&[
            Op::Write {
                object: 1,
                index: 0,
            },
            Op::Write {
                object: 1,
                index: 0,
            },
        ])
        .unwrap();
    volume.check();

    // By hand, where the pages are known: twenty pages taken and released again. The pool
    // takes its sixteen from them first (they are valid pages of F(N)); the other four were
    // never reachable from any root and are free again in F(N + 1), neither retired nor
    // written.
    let state = volume.current().state.clone();
    let mut staged = StagedStore::new(&mut volume.device);
    let mut tx = SpaceTransaction::begin(&mut staged, &state).unwrap();
    let mut released = PageRanges::new();
    let pages: Vec<u64> = (0..20)
        .map(|_| tx.allocate_payload_page().unwrap())
        .collect();
    for page in &pages {
        staged.write_page(*page, &payload(1, *page)).unwrap();
        tx.free_payload_page(*page).unwrap();
        released.insert(*page, 1).unwrap();
    }
    assert_eq!(tx.counters().unwrap().transient, 20);
    let plan_planned = tx.plan(staged).unwrap();
    let plan = plan_planned.summary.clone();
    assert_subset(&plan.pool, &released);
    let leftover: Vec<u64> = released
        .iter_pages()
        .filter(|page| !plan.pool.contains(*page))
        .collect();
    assert_eq!(leftover.len(), 4);
    for page in &leftover {
        assert!(plan_planned.staged_pages().all(|staged| staged != *page));
    }
    plan_planned.publish(&mut volume.device).unwrap();
    let free = read_free_tree(&mut volume.device, plan.state.free_root(), 1024).unwrap();
    for page in leftover {
        assert!(!plan.allocated.contains(page) && !plan.retired.contains(page));
        assert!(free.ranges.contains(page));
        assert_ne!(volume.device.read(page), payload(1, page));
    }
}

#[test]
fn many_pages_released_in_one_transaction_do_not_exhaust_the_read_ahead() {
    // 240 metadata nodes created and dropped again, then a pool that must grow to 128: the
    // pool draws on the released pages and reads further into F(N) as needed, so a volume
    // with thousands of free pages never reports NoSpace.
    let (mut device, state, _, _, _) = fragmented();
    let mut staged = StagedStore::new(&mut device);
    let mut tx = SpaceTransaction::begin(&mut staged, &state).unwrap();
    let mut created = Vec::new();
    for _ in 0..MAX_METADATA_PAGES - INITIAL_POOL_PAGES {
        let page = tx.allocate_page().unwrap();
        staged.write_page(page, &vec![0x5A; PAGE_SIZE]).unwrap();
        created.push(PageRef {
            page,
            generation: tx.generation(),
            checksum: 0,
        });
    }
    tx.retire_pages(&created).unwrap();
    for _ in 0..MAX_PAYLOAD_PAGES {
        let page = tx.allocate_payload_page().unwrap();
        staged.write_page(page, &vec![0xA5; PAGE_SIZE]).unwrap();
    }
    let counters = tx.counters().unwrap();
    assert_eq!(counters.taken, MAX_METADATA_PAGES - INITIAL_POOL_PAGES);
    let plan_planned = tx.plan(staged).unwrap();
    let plan = plan_planned.summary.clone();
    assert_eq!(plan.attempts, 4);
    assert_eq!(plan.pool.pages(), 128);
    assert_eq!(
        plan.allocated.pages(),
        MAX_PAYLOAD_PAGES + plan.free_tree_pages.pages() + plan.list_pages.pages()
    );
}

#[test]
fn transactions_refuse_to_release_pages_they_may_not() {
    let mut volume = Volume::new(1024);
    volume
        .commit(&[Op::Write {
            object: 1,
            index: 0,
        }])
        .unwrap();
    let live = volume.current().extents[&(1, 0)].0;
    let state = volume.current().state.clone();
    let lowest_free = read_free_tree(&mut volume.device, state.free_root(), 1024)
        .unwrap()
        .ranges
        .iter_pages()
        .next()
        .unwrap();
    let mut staged = StagedStore::new(&mut volume.device);
    let mut tx = SpaceTransaction::begin(&mut staged, &state).unwrap();
    // Selector pages, pages past the volume and free pages.
    for page in [0, 1, 1024, 2000, lowest_free] {
        assert_eq!(
            tx.free_payload_page(page),
            Err(SlateError::InvalidRetirement { page })
        );
    }
    // A double free.
    tx.free_payload_page(live).unwrap();
    assert_eq!(
        tx.free_payload_page(live),
        Err(SlateError::InvalidRetirement { page: live })
    );
    // retire_pages is all or nothing: one bad entry records none of them.
    let counters = tx.counters().unwrap();
    let older = PageRef {
        page: GENESIS_SECURITY_ROOT_PAGE,
        generation: 0,
        checksum: 0,
    };
    let duplicate = [older, older];
    assert_eq!(
        tx.retire_pages(&duplicate),
        Err(SlateError::InvalidRetirement {
            page: GENESIS_SECURITY_ROOT_PAGE
        })
    );
    let wrong_generation = [
        older,
        PageRef {
            page: GENESIS_DIRECTORY_ROOT_PAGE,
            generation: tx.generation(),
            checksum: 0,
        },
    ];
    assert_eq!(
        tx.retire_pages(&wrong_generation),
        Err(SlateError::InvalidRetirement {
            page: GENESIS_DIRECTORY_ROOT_PAGE
        })
    );
    assert_eq!(tx.counters().unwrap(), counters);
    // A node of the free tree itself, as payload or as a replaced node.
    let free_node = state.free_tree_nodes().iter_pages().next().unwrap();
    assert_eq!(
        tx.free_payload_page(free_node),
        Err(SlateError::InvalidRetirement { page: free_node })
    );
    let as_node = [PageRef {
        page: free_node,
        generation: state.free_root().generation,
        checksum: 0,
    }];
    assert_eq!(
        tx.retire_pages(&as_node),
        Err(SlateError::InvalidRetirement { page: free_node })
    );
    assert_eq!(tx.counters().unwrap(), counters);
    drop(tx);
    drop(staged);

    // A page that is free beyond the pages the transaction looked at is caught by plan.
    let mut staged = StagedStore::new(&mut volume.device);
    let mut tx = SpaceTransaction::begin(&mut staged, &state).unwrap();
    tx.free_payload_page(1000).unwrap();
    assert_eq!(
        tx.plan(staged),
        Err(SlateError::InvalidRetirement { page: 1000 })
    );
    // A staged page the transaction never allocated.
    let mut staged = StagedStore::new(&mut volume.device);
    let tx = SpaceTransaction::begin(&mut staged, &state).unwrap();
    staged.write_page(700, &vec![1; PAGE_SIZE]).unwrap();
    assert_eq!(
        tx.plan(staged),
        Err(SlateError::InvalidAllocation { page: 700 })
    );
    // A payload page allocated but never written through the staged store.
    let mut staged = StagedStore::new(&mut volume.device);
    let mut tx = SpaceTransaction::begin(&mut staged, &state).unwrap();
    let unwritten = tx.allocate_payload_page().unwrap();
    assert_eq!(
        tx.plan(staged),
        Err(SlateError::InvalidAllocation { page: unwritten })
    );
    assert_eq!(volume.device.read(700), vec![0; PAGE_SIZE]);
}

#[test]
fn a_page_retired_twice_across_generations_is_refused() {
    let mut volume = Volume::new(1024);
    volume
        .commit(&[Op::Write {
            object: 1,
            index: 0,
        }])
        .unwrap();
    let page = volume.current().extents[&(1, 0)].0;
    volume
        .commit(&[Op::Delete {
            object: 1,
            index: 0,
        }])
        .unwrap();
    volume.check();
    // The page is in R(N) now; freeing it again in N + 1 is a double free, and R(N)'s own
    // list node may not be released either.
    let state = volume.current().state.clone();
    let mut staged = StagedStore::new(&mut volume.device);
    let mut tx = SpaceTransaction::begin(&mut staged, &state).unwrap();
    assert_eq!(
        tx.free_payload_page(page),
        Err(SlateError::InvalidRetirement { page })
    );
    let list_node = state.deferred_head().page;
    assert_eq!(
        tx.free_payload_page(list_node),
        Err(SlateError::InvalidRetirement { page: list_node })
    );
}

// ---------------------------------------------------------------------------------------
// Budgets and a near-full volume.
// ---------------------------------------------------------------------------------------

#[test]
fn budgets_refuse_oversized_transactions_before_any_write() {
    let mut volume = Volume::new(2048);
    // Payload allocation: 64 pages fit, 65 do not.
    let writes: Vec<Op> = (0..=MAX_PAYLOAD_PAGES)
        .map(|index| Op::Write { object: 1, index })
        .collect();
    assert_eq!(
        volume.commit(&writes).map(|_| ()),
        Err(SlateError::TransactionTooLarge)
    );
    volume.commit(&writes[..64]).unwrap();
    volume.commit(&writes[64..]).unwrap();
    volume.check();
    // Payload frees: 65 old pages in one transaction are too many.
    let deletes: Vec<Op> = (0..=MAX_PAYLOAD_PAGES)
        .map(|index| Op::Delete { object: 1, index })
        .collect();
    assert_eq!(
        volume.commit(&deletes).map(|_| ()),
        Err(SlateError::TransactionTooLarge)
    );
    volume.check();
    // Metadata: a transaction that would hold more than 256 new metadata pages with its
    // pool is refused at the allocation that would pass the budget.
    let big: Vec<Op> = (0..2000)
        .map(|key| Op::Secure {
            key: 1_000 + key,
            len: 512,
        })
        .collect();
    assert_eq!(
        volume.commit(&big).map(|_| ()),
        Err(SlateError::TransactionTooLarge)
    );
    volume.check();
    // Everything above left the volume as it was.
    assert_eq!(volume.current().extents.len(), 65);
}

/// Commits `ops` and checks the space rule on the result: F never below the floor (the
/// smallest next commit's cost, at least 32), and below the headroom only after a
/// transaction that does not grow. An empty commit consumes no more than its base state's
/// floor estimated.
fn commit_keeping_floors(volume: &mut Volume, ops: &[Op]) -> Result<PlanSummary, SlateError> {
    let base_floor = volume.current().state.commit_floor();
    let plan = volume.commit(ops)?;
    let counters = plan.state.counters();
    assert!(
        counters.free >= MIN_NEXT_COMMIT_PAGES && counters.free >= plan.state.commit_floor(),
        "F fell to {} under the floor {}",
        counters.free,
        plan.state.commit_floor()
    );
    assert!(
        !plan.grows || counters.free >= EMERGENCY_HEADROOM_PAGES,
        "a growing transaction left {} free pages",
        counters.free
    );
    if ops.is_empty() {
        assert!(
            plan.consumed <= base_floor,
            "{} > {base_floor}",
            plan.consumed
        );
    }
    Ok(plan)
}

/// Payload, sixteen pages a transaction and then one, until even one page is refused.
/// Every refusal leaves the volume exactly as it was.
fn fill_with_payload(volume: &mut Volume) {
    let mut object = 0;
    let mut batch = 16;
    loop {
        let writes: Vec<Op> = (0..batch)
            .map(|index| Op::Write { object, index })
            .collect();
        match commit_keeping_floors(volume, &writes) {
            Ok(_) => object += 1,
            Err(SlateError::NoSpace) if batch > 1 => batch = 1,
            Err(error) => {
                assert_eq!(error, SlateError::NoSpace);
                break;
            }
        }
        if object % 4 == 0 {
            volume.check();
        }
    }
    volume.check();
}

/// Metadata-only growth, seven 512-byte security records a transaction, until refused.
fn fill_with_metadata(volume: &mut Volume, first_key: u64) -> u64 {
    let mut key = first_key;
    let mut batch = 42;
    loop {
        let records: Vec<Op> = (0..batch)
            .map(|offset| Op::Secure {
                key: key + offset,
                len: 512,
            })
            .collect();
        match commit_keeping_floors(volume, &records) {
            Ok(_) => key += batch,
            Err(SlateError::NoSpace) if batch > 7 => batch = 7,
            Err(error) => {
                assert_eq!(error, SlateError::NoSpace);
                break;
            }
        }
    }
    volume.check();
    key
}

#[test]
fn near_full_volume_keeps_its_headroom_for_freeing() {
    let mut volume = Volume::new(512);
    // Every extent has a security key record (section 4, tag 0x03, about 150 bytes), and a
    // delete removes both: the worst case the headroom has to cover.
    let keys: Vec<Op> = (0..64).map(|key| Op::Secure { key, len: 150 }).collect();
    commit_keeping_floors(&mut volume, &keys).unwrap();
    // 1. Payload until refused, then 2. metadata growth until refused.
    fill_with_payload(&mut volume);
    let last_key = fill_with_metadata(&mut volume, 10_000);
    assert!(last_key > 10_000);
    // Growth stopped at the headroom; non-growing commits within the slack may have dipped
    // below it, never below the floor.
    let stuck = volume.current().state.counters();
    assert!(stuck.free >= MIN_NEXT_COMMIT_PAGES, "{stuck:?}");
    // A commit that only copies (no growth) is still allowed.
    let empty = commit_keeping_floors(&mut volume, &[]).unwrap();
    assert!(!empty.grows);
    let stuck = volume.current().state.counters();

    // 3. A 64-extent delete, with the extents' 64 key records, commits out of the headroom.
    let mut deletes: Vec<Op> = volume
        .current()
        .extents
        .keys()
        .take(64)
        .map(|(object, index)| Op::Delete {
            object: *object,
            index: *index,
        })
        .collect();
    deletes.extend((0..64).map(|key| Op::Unsecure { key }));
    let freed = commit_keeping_floors(&mut volume, &deletes).unwrap();
    assert!(!freed.grows);
    volume.check();
    // 4. The space comes back: free in F a generation on, and payload fits again.
    let next = commit_keeping_floors(&mut volume, &[]).unwrap();
    assert!(next.state.counters().free >= stuck.free + 64);
    volume.check();
    let writes: Vec<Op> = (0..16)
        .map(|index| Op::Write { object: 999, index })
        .collect();
    commit_keeping_floors(&mut volume, &writes).unwrap();
    volume.check();
}

#[test]
fn a_volume_full_of_metadata_can_remove_it_again() {
    let mut volume = Volume::new(384);
    let last_key = fill_with_metadata(&mut volume, 0);
    assert!(last_key >= 14);
    // Removals copy the same paths they shrink: they do not grow, so they may use the
    // headroom, and every batch commits.
    let mut key = 0;
    while key < last_key {
        let removals: Vec<Op> = (key..(key + 56).min(last_key))
            .map(|key| Op::Unsecure { key })
            .collect();
        let plan = commit_keeping_floors(&mut volume, &removals).unwrap();
        assert!(!plan.grows);
        key += 56;
    }
    volume.check();
    // The space returns: after one more commit, creating records works again.
    commit_keeping_floors(&mut volume, &[]).unwrap();
    let records: Vec<Op> = (0..7)
        .map(|offset| Op::Secure {
            key: 50_000 + offset,
            len: 512,
        })
        .collect();
    commit_keeping_floors(&mut volume, &records).unwrap();
    volume.check();
}

#[test]
fn freeing_one_page_does_not_unlock_metadata_growth() {
    // On a full volume, grow metadata by about three leaves a transaction while freeing one
    // payload page in each: the transaction grows, so it may not touch the headroom.
    let mut volume = Volume::new(512);
    fill_with_payload(&mut volume);
    let extents: Vec<(u64, u64)> = volume.current().extents.keys().copied().collect();
    let mut key = 0;
    let mut commits = 0;
    let refused = loop {
        let mut ops: Vec<Op> = (0..21)
            .map(|offset| Op::Secure {
                key: key + offset,
                len: 512,
            })
            .collect();
        let (object, index) = extents[commits];
        ops.push(Op::Delete { object, index });
        match commit_keeping_floors(&mut volume, &ops) {
            Ok(plan) => {
                assert!(plan.grows);
                key += 21;
                commits += 1;
                assert!(commits < 32, "growth was never refused");
            }
            Err(error) => break error,
        }
    };
    assert_eq!(refused, SlateError::NoSpace);
    volume.check();
    assert!(volume.current().state.counters().free >= EMERGENCY_HEADROOM_PAGES);
}

#[test]
fn copying_many_nodes_cannot_strand_the_next_commit() {
    // F(N) holds room for one freed payload page plus a copy of many security leaves, but
    // not for that and the next commit's pool: the floor refuses it, and a smaller copy
    // that leaves the floor commits and is followed by an empty commit and a delete.
    let mut volume = Volume::new(512);
    for batch in 0..5u64 {
        let records: Vec<Op> = (0..60)
            .map(|offset| Op::Secure {
                key: batch * 60 + offset,
                len: 512,
            })
            .collect();
        commit_keeping_floors(&mut volume, &records).unwrap();
    }
    let security_leaves = BTree::open(security_identity(), volume.current().security)
        .unwrap()
        .verify(&mut volume.device)
        .unwrap()
        .leaves as u64;
    // Payload until S = free + retired is about forty pages above the leaf count.
    let mut object = 0;
    loop {
        let counters = volume.current().state.counters();
        let reclaimable = counters.free + counters.retired;
        let target = security_leaves + 40;
        if reclaimable <= target {
            break;
        }
        let batch = if reclaimable > target + 64 { 32 } else { 2 };
        let writes: Vec<Op> = (0..batch)
            .map(|index| Op::Write { object, index })
            .collect();
        commit_keeping_floors(&mut volume, &writes).unwrap();
        object += 1;
    }
    commit_keeping_floors(&mut volume, &[]).unwrap();
    volume.check();

    // The security keys, grouped by the leaf that holds them.
    let current = volume.current().clone();
    let security = BTree::open(security_identity(), current.security).unwrap();
    let mut by_leaf: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    for key in current.secure.keys() {
        let leaf = *security
            .path(&mut volume.device, &security_key(*key))
            .unwrap()
            .last()
            .unwrap();
        by_leaf.entry(leaf).or_default().push(*key);
    }
    let free = current.state.counters().free;
    let reclaimable = free
        + read_deferred_list(
            &mut volume.device,
            current.state.deferred_head(),
            current.state.generation(),
            1024,
        )
        .unwrap()
        .ranges
        .pages();
    // Rewrite enough leaves that F(N + 1) = S - consumed lands just under the floor, while
    // the copy itself still fits in F(N).
    let overhead = INITIAL_POOL_PAGES + 6;
    let leaves = (reclaimable + 4).saturating_sub(MIN_NEXT_COMMIT_PAGES + overhead) as usize;
    assert!(
        leaves + (overhead as usize) <= free as usize,
        "{leaves} {free}"
    );
    assert!(leaves <= by_leaf.len(), "{leaves} > {}", by_leaf.len());
    let rewrite = |leaves: usize| -> Vec<Op> {
        let (object, index) = *current.extents.keys().next().unwrap();
        let mut ops = vec![Op::Delete { object, index }];
        for keys in by_leaf.values().take(leaves) {
            ops.extend(keys.iter().map(|key| Op::Secure {
                key: *key,
                len: current.secure[key],
            }));
        }
        ops
    };
    assert_eq!(
        volume.commit(&rewrite(leaves)).map(|_| ()),
        Err(SlateError::NoSpace)
    );
    // Bounded: a smaller copy commits, and leaves room for what follows.
    let smaller = commit_keeping_floors(&mut volume, &rewrite(leaves - 16)).unwrap();
    assert!(!smaller.grows);
    commit_keeping_floors(&mut volume, &[]).unwrap();
    let (object, index) = *volume.current().extents.keys().nth(1).unwrap();
    commit_keeping_floors(&mut volume, &[Op::Delete { object, index }]).unwrap();
    volume.check();
}

// ---------------------------------------------------------------------------------------
// The planner under pool pressure: a fragmented free tree.
// ---------------------------------------------------------------------------------------

const FRAGMENTED_PAGES: u64 = 16384;
/// More than half a leaf (168 ranges fit), so no two neighbouring leaves can merge.
const RANGES_PER_LEAF: usize = 90;
const FRAGMENTED_LEAVES: usize = 70;
const TREE_AREA: u64 = 13000;
const LIST_PAGE: u64 = 13100;

/// A generation-3 allocator state by hand: F holds 6300 even pages from 10 on as
/// single-page ranges, 90 to a leaf, in 70 leaves under one internal root at pages 13000
/// onward; R holds one odd page in the middle of every leaf, so step 3 rewrites every leaf.
fn fragmented() -> (Device, AllocatorState, PageRanges, PageRanges, usize) {
    fragmented_releasing(FRAGMENTED_LEAVES)
}

/// The fragmented fixture, with R holding a page in only the first `released_leaves` leaves.
fn fragmented_releasing(
    released_leaves: usize,
) -> (Device, AllocatorState, PageRanges, PageRanges, usize) {
    let generation = 3;
    let mut device = Device::new(FRAGMENTED_PAGES);
    let evens: Vec<u64> = (0..(RANGES_PER_LEAF * FRAGMENTED_LEAVES) as u64)
        .map(|index| 10 + 2 * index)
        .collect();
    let mut free = PageRanges::new();
    let mut released = PageRanges::new();
    let mut entries = Vec::new();
    for (leaf, chunk) in evens.chunks(RANGES_PER_LEAF).enumerate() {
        let page = TREE_AREA + leaf as u64;
        let list: Vec<(u64, u64)> = chunk.iter().map(|start| (*start, 1)).collect();
        let (bytes, at) = free_leaf(page, generation, &list);
        device.write_page(page, &bytes).unwrap();
        entries.push(ChildEntry {
            key: free_range_key(chunk[0]).to_vec(),
            child: at,
        });
        for start in chunk {
            free.insert(*start, 1).unwrap();
        }
        if leaf < released_leaves {
            released.insert(chunk[RANGES_PER_LEAF / 2] + 1, 1).unwrap();
        }
    }
    let leaves = entries.len();
    let root_page = TREE_AREA + leaves as u64;
    let (bytes, root) = encode_node(
        TreeId::Free,
        0,
        root_page,
        generation,
        1,
        &NodeBody::Internal(entries),
    )
    .unwrap();
    device.write_page(root_page, &bytes).unwrap();
    let (head, nodes) = encode_deferred_list(&released, &[LIST_PAGE], generation).unwrap();
    for (page, bytes) in nodes {
        device.write_page(page, &bytes).unwrap();
    }
    let state =
        AllocatorState::open(&mut device, FRAGMENTED_PAGES, generation, root, head).unwrap();
    assert_eq!(state.counters().free, evens.len() as u64);
    (device, state, free, released, leaves)
}

/// The space session ends need (#722) follows the state's live commit floor, not the least one:
/// a fragmented free tree needs more.
#[test]
fn the_session_end_requirement_counts_the_live_commit_floor() {
    let (_, state, free, released, _) = fragmented();
    let floor = state.commit_floor();
    assert!(floor > MIN_NEXT_COMMIT_PAGES, "{floor}");
    let space = session_end_space(&state, 16);
    assert_eq!(space.available, free.pages() + released.pages());
    // Twice the floor, and 16,384 / 64 pages for one abandonment commit.
    assert_eq!(space.required, 2 * floor + 256);
    assert!(space.required > 2 * MIN_NEXT_COMMIT_PAGES + 256);
}

#[test]
fn pool_exhaustion_replans_with_a_doubled_pool_built_only_from_the_pool() {
    let (mut device, state, free, released, leaves) = fragmented();
    let writes = device.writes;
    let mut staged = StagedStore::new(&mut device);
    let tx = SpaceTransaction::begin(&mut staged, &state).unwrap();
    let plan_planned = tx.plan(staged).unwrap();
    let plan = plan_planned.summary.clone();
    // Every leaf changes, plus the root: 16, 32 and 64 pool pages are too few.
    assert!(leaves as u64 + 1 > 64);
    assert_eq!(plan.attempts, 4);
    assert_eq!(plan.pool.pages(), 128);
    assert!(plan.free_tree_pages.pages() > 64);
    // On a fragmented tree the next-commit estimate is far above 32, and it covers what
    // this empty commit actually consumed.
    assert!(state.commit_floor() > MIN_NEXT_COMMIT_PAGES);
    assert!(
        plan.consumed <= state.commit_floor(),
        "{} > {}",
        plan.consumed,
        state.commit_floor()
    );
    assert_subset(&plan.free_tree_pages, &plan.pool);
    assert_subset(&plan.list_pages, &plan.pool);
    // The pool came lowest-first out of F(N); R(N) was not touched.
    assert_eq!(
        plan.pool.iter_pages().collect::<Vec<_>>(),
        free.iter_pages().take(128).collect::<Vec<_>>()
    );
    for range in released.ranges() {
        assert!(!plan.pool.overlaps(range.start, range.count).unwrap());
    }
    // Nothing reached the device while planning, through all four attempts.
    assert_eq!(device.writes, writes);

    // Run it again and publish: F(N + 1) is F(N) minus the pool plus R(N), merged.
    let mut staged = StagedStore::new(&mut device);
    let tx = SpaceTransaction::begin(&mut staged, &state).unwrap();
    let plan_planned = tx.plan(staged).unwrap();
    let plan = plan_planned.summary.clone();
    plan_planned.publish(&mut device).unwrap();
    let mut expected = free.clone();
    for page in plan.pool.iter_pages() {
        expected.remove(page, 1).unwrap();
    }
    for range in released.ranges() {
        expected.insert(range.start, range.count).unwrap();
    }
    let contents = read_free_tree(&mut device, plan.state.free_root(), FRAGMENTED_PAGES).unwrap();
    assert_eq!(contents.ranges, expected);
    // The new tree's nodes are exactly the pool pages it used, none of them free.
    assert_eq!(contents.nodes, plan.free_tree_pages);
    for node in contents.nodes.ranges() {
        assert!(!contents.ranges.overlaps(node.start, node.count).unwrap());
    }
    // R(N + 1): the replaced tree, the old list node and the unused pool.
    let list = read_deferred_list(
        &mut device,
        plan.state.deferred_head(),
        plan.state.generation(),
        FRAGMENTED_PAGES,
    )
    .unwrap();
    let mut retired = ranges(&[(TREE_AREA, leaves as u64 + 1), (LIST_PAGE, 1)]);
    for page in plan.pool.iter_pages() {
        if !plan.free_tree_pages.contains(page) && !plan.list_pages.contains(page) {
            retired.insert(page, 1).unwrap();
        }
    }
    assert_eq!(list.ranges, retired);
    assert_eq!(plan.retired, retired);
    let counters = plan.state.counters();
    assert_eq!(counters.free, expected.pages());
    assert_eq!(counters.retired, retired.pages());
    // The reopened state agrees with the plan's.
    let reopened = AllocatorState::open(
        &mut device,
        FRAGMENTED_PAGES,
        plan.state.generation(),
        plan.state.free_root(),
        plan.state.deferred_head(),
    )
    .unwrap();
    assert_eq!(reopened, plan.state);
}

#[test]
fn a_plan_that_needs_more_than_the_metadata_budget_fails_without_writing() {
    let (mut device, state, _, _, _) = fragmented();
    let writes = device.writes;
    let mut staged = StagedStore::new(&mut device);
    let mut tx = SpaceTransaction::begin(&mut staged, &state).unwrap();
    // 220 metadata pages leave room for a pool of 36, and the free tree needs more.
    for _ in 0..220 {
        let page = tx.allocate_page().unwrap();
        staged.write_page(page, &vec![0xA5; PAGE_SIZE]).unwrap();
    }
    assert_eq!(MAX_METADATA_PAGES - 220, 36);
    assert_eq!(tx.plan(staged), Err(SlateError::TransactionTooLarge));
    assert_eq!(device.writes, writes);

    // The budget check at allocation: 240 pages in use plus the smallest pool is the limit.
    let mut staged = StagedStore::new(&mut device);
    let mut tx = SpaceTransaction::begin(&mut staged, &state).unwrap();
    for _ in 0..MAX_METADATA_PAGES - INITIAL_POOL_PAGES {
        tx.allocate_page().unwrap();
    }
    assert_eq!(tx.allocate_page(), Err(SlateError::TransactionTooLarge));
}

#[test]
fn a_volume_without_room_for_the_pool_reports_no_space_without_writing() {
    let pages = 256;
    let mut device = Device::new(pages);
    // Only ten pages are free: not enough for the smallest pool.
    let (bytes, free) = free_leaf(4, 1, &[(100, 10)]);
    device.write_page(4, &bytes).unwrap();
    let state = AllocatorState::open(&mut device, pages, 1, free, PageRef::NULL).unwrap();
    let writes = device.writes;
    let mut staged = StagedStore::new(&mut device);
    let mut tx = SpaceTransaction::begin(&mut staged, &state).unwrap();
    assert_eq!(tx.allocate_payload_page(), Err(SlateError::NoSpace));
    assert_eq!(tx.plan(staged), Err(SlateError::NoSpace));
    assert_eq!(device.writes, writes);
}

// ---------------------------------------------------------------------------------------
// The scrub.
// ---------------------------------------------------------------------------------------

fn worked_volume() -> Volume {
    let mut volume = Volume::new(1024);
    let mut rng = Rng::new(77);
    for _ in 0..8 {
        let ops = random_ops(&mut rng, &volume);
        volume.commit(&ops).unwrap();
    }
    volume
        .commit(&[
            Op::Write {
                object: 7,
                index: 0,
            },
            Op::Write {
                object: 7,
                index: 1,
            },
        ])
        .unwrap();
    volume.check();
    volume
}

#[test]
fn scrub_catches_a_planted_leak() {
    let mut volume = worked_volume();
    let plan = volume.commit(&[Op::Leak]).unwrap();
    let report = volume.scrub();
    assert!(!report.is_clean());
    assert!(report.doubly_claimed.is_empty());
    assert_eq!(report.leaked.pages(), 1);
    let leaked = report.leaked.iter_pages().next().unwrap();
    assert!(plan.allocated.contains(leaked));
    assert!(!report.matches(&plan.state.counters()));
}

#[test]
fn scrub_catches_planted_double_allocations() {
    // An extent naming a free page.
    let mut volume = worked_volume();
    let free_page = 1023;
    volume
        .commit(&[Op::Alias {
            object: 8,
            index: 0,
            page: free_page,
        }])
        .unwrap();
    let report = volume.scrub();
    assert_eq!(report.doubly_claimed, ranges(&[(free_page, 1)]));
    assert!(report.free.contains(free_page) && report.reachable.contains(free_page));

    // Two extents naming one page.
    let mut volume = worked_volume();
    let (shared, _) = volume.current().extents[&(7, 0)];
    volume
        .commit(&[Op::Alias {
            object: 8,
            index: 0,
            page: shared,
        }])
        .unwrap();
    let report = volume.scrub();
    assert_eq!(report.doubly_claimed, ranges(&[(shared, 1)]));
    assert!(report.leaked.is_empty());

    // A live extent's page retired while the extent still names it.
    let mut volume = worked_volume();
    let (live, _) = volume.current().extents[&(7, 1)];
    volume
        .commit(&[Op::RetireLive {
            object: 7,
            index: 1,
        }])
        .unwrap();
    let report = volume.scrub();
    assert_eq!(report.doubly_claimed, ranges(&[(live, 1)]));
    assert!(report.retired.contains(live));
}

#[test]
fn scrub_refuses_records_that_break_the_schema() {
    let mut volume = worked_volume();
    let current = volume.current().clone();
    let mut staged = StagedStore::new(&mut volume.device);
    let mut tx = SpaceTransaction::begin(&mut staged, &current.state).unwrap();
    let generation = tx.generation();
    let mut data = BTree::open(data_identity(), current.data.unwrap()).unwrap();
    let mut value = extent_value(1, 600, generation);
    value[17] = 2; // a two-page extent: not in v1
    data.insert(&mut staged, &mut tx, generation, &extent_key(9, 9), &value)
        .unwrap();
    let mut directory = BTree::open(directory_identity(), current.directory).unwrap();
    directory
        .insert(
            &mut staged,
            &mut tx,
            generation,
            &directory_key(DATASET),
            &directory_value(data.root()),
        )
        .unwrap();
    let plan_planned = tx.plan(staged).unwrap();
    let plan = plan_planned.summary.clone();
    plan_planned.publish(&mut volume.device).unwrap();
    let roots = VolumeRoots {
        directory: directory.root(),
        free: plan.state.free_root(),
        deferred: plan.state.deferred_head(),
        generation,
        ..current.roots()
    };
    assert_eq!(
        scrub(&mut volume.device, &roots),
        Err(corrupt(Corruption::BadRecord))
    );
}

// ---------------------------------------------------------------------------------------
// The allocator source stays inside the engine's rules.
// ---------------------------------------------------------------------------------------

#[test]
fn every_list_capacity_and_budget_constant_is_what_section_6_says() {
    assert_eq!(DEFERRED_RANGES_PER_NODE, 182);
    assert_eq!(EMERGENCY_HEADROOM_PAGES, 64);
    assert_eq!(MAX_PAYLOAD_PAGES, 64);
    assert_eq!(MAX_METADATA_PAGES, 256);
    assert_eq!(INITIAL_POOL_PAGES, 16);
}

// ---------------------------------------------------------------------------------------
// Planner self-checks, the list path of a replan, and damaged input at begin.
// ---------------------------------------------------------------------------------------

#[test]
fn a_rebuild_that_loses_a_free_range_fails_before_publication() {
    let mut volume = worked_volume();
    let state = volume.current().state.clone();
    let writes = volume.device.writes;
    let mut staged = StagedStore::new(&mut volume.device);
    let mut tx = SpaceTransaction::begin(&mut staged, &state).unwrap();
    tx.inject_planner_fault(PlannerFault::DropFreeRange);
    assert_eq!(
        tx.plan(staged).map(|_| ()),
        Err(SlateError::InternalInvariant)
    );
    assert_eq!(volume.device.writes, writes);
    // Without the fault the same transaction plans.
    let mut staged = StagedStore::new(&mut volume.device);
    let tx = SpaceTransaction::begin(&mut staged, &state).unwrap();
    tx.plan(staged).unwrap();
}

#[test]
fn a_pool_too_small_for_the_list_replans_and_a_multi_node_list_round_trips() {
    // R(N) touches 14 leaves of a fragmented free tree, so the free tree's new paths take
    // 15 of a 16-page pool. 200 scattered older pages retired in the transaction need a
    // 2-node list, more than the one page left: the plan grows the pool and tries again.
    let (mut device, state, free, released, _) = fragmented_releasing(15);
    let scattered: Vec<PageRef> = (0..200u64)
        .map(|index| PageRef {
            page: 13_201 + 2 * index,
            generation: 1,
            checksum: 0,
        })
        .collect();
    let mut staged = StagedStore::new(&mut device);
    let mut tx = SpaceTransaction::begin(&mut staged, &state).unwrap();
    tx.retire_pages(&scattered).unwrap();
    assert!(!tx.counters().unwrap().grows);
    let plan_planned = tx.plan(staged).unwrap();
    let plan = plan_planned.summary.clone();
    assert_eq!(plan.attempts, 2);
    assert_eq!(plan.pool.pages(), 32);
    assert_eq!(plan.free_tree_pages.pages(), 15);
    assert_eq!(plan.list_pages.pages(), 2);
    assert_subset(&plan.list_pages, &plan.pool);
    plan_planned.publish(&mut device).unwrap();
    let generation = plan.state.generation();
    let list = read_deferred_list(
        &mut device,
        plan.state.deferred_head(),
        generation,
        FRAGMENTED_PAGES,
    )
    .unwrap();
    assert_eq!(list.nodes.len(), 2);
    assert_eq!(list.ranges, plan.retired);
    for at in &scattered {
        assert!(list.ranges.contains(at.page));
    }
    let mut expected = free.clone();
    for page in plan.pool.iter_pages() {
        expected.remove(page, 1).unwrap();
    }
    for range in released.ranges() {
        expected.insert(range.start, range.count).unwrap();
    }
    let contents = read_free_tree(&mut device, plan.state.free_root(), FRAGMENTED_PAGES).unwrap();
    assert_eq!(contents.ranges, expected);
    let reopened = AllocatorState::open(
        &mut device,
        FRAGMENTED_PAGES,
        generation,
        plan.state.free_root(),
        plan.state.deferred_head(),
    )
    .unwrap();
    assert_eq!(reopened, plan.state);

    // The next generation takes the 2-node R(N) into its free tree and retires its nodes.
    let mut staged = StagedStore::new(&mut device);
    let tx = SpaceTransaction::begin(&mut staged, &plan.state).unwrap();
    let next_planned = tx.plan(staged).unwrap();
    let next = next_planned.summary.clone();
    assert_eq!(next.released, list.ranges);
    for node in &list.nodes {
        assert!(next.retired.contains(node.page));
    }
    next_planned.publish(&mut device).unwrap();
    let free = read_free_tree(&mut device, next.state.free_root(), FRAGMENTED_PAGES).unwrap();
    assert_subset(&list.ranges, &free.ranges);
    assert_eq!(free.nodes, *next.state.free_tree_nodes());
}
#[test]
fn a_damaged_free_tree_reaching_begin_is_reported() {
    let mut volume = Volume::new(1024);
    let state = volume.current().state.clone();
    let root = state.free_root().page;
    let mut bytes = volume.device.read(root);
    bytes[200] ^= 0x40;
    volume.device.write_page(root, &bytes).unwrap();
    let mut staged = StagedStore::new(&mut volume.device);
    assert_eq!(
        SpaceTransaction::begin(&mut staged, &state).map(|_| ()),
        Err(corrupt(Corruption::PageChecksum))
    );
}

#[test]
fn floor_matches_a_btreemap_model_after_random_deletes() {
    let mut device = Device::new(4096);
    let mut allocator = BumpAllocator::new(100, 4000);
    let identity = TreeIdentity::new(TreeId::DatasetData, DATASET).unwrap();
    let mut tree = BTree::create(&mut device, &mut allocator, identity, 1).unwrap();
    let key = |n: u64| {
        let mut key = vec![0x02];
        key.extend_from_slice(&n.to_be_bytes());
        key
    };
    let mut model = BTreeMap::new();
    let mut rng = Rng::new(0xF100);
    for index in 0..1500u64 {
        let n = 3 * index + 1;
        tree.insert(&mut device, &mut allocator, 1, &key(n), &[n as u8; 40])
            .unwrap();
        model.insert(n, ());
    }
    for _ in 0..900 {
        let n = 3 * rng.below(1500) + 1;
        tree.remove(&mut device, &mut allocator, 1, &key(n))
            .unwrap();
        model.remove(&n);
    }
    assert!(tree.verify(&mut device).unwrap().leaves > 4);
    // Every probe from below the first key to past the last, which includes one below the
    // first key of every leaf.
    for probe in 0..3 * 1500 + 3 {
        let expected = model.range(..=probe).next_back().map(|(n, _)| *n);
        let found = tree
            .floor(&mut device, &key(probe))
            .unwrap()
            .map(|record| u64::from_be_bytes(record.key[1..].try_into().unwrap()));
        assert_eq!(found, expected, "floor({probe})");
    }
}

#[test]
fn near_full_random_workload_keeps_every_invariant() {
    for seed in 0..scale() {
        let mut rng = Rng::new(0x538_0000 + seed);
        let mut volume = Volume::new(384);
        let mut refused = 0;
        for _ in 0..60 * scale() {
            let mut ops = random_ops(&mut rng, &volume);
            for _ in 0..8 + rng.below(16) {
                ops.push(Op::Write {
                    object: 10 + rng.below(4),
                    index: rng.below(128),
                });
            }
            match commit_keeping_floors(&mut volume, &ops) {
                Ok(_) => volume.check(),
                Err(SlateError::NoSpace) | Err(SlateError::TransactionTooLarge) => refused += 1,
                Err(error) => panic!("{error:?}"),
            }
        }
        assert!(refused > 0, "the volume never filled");
        volume.check();
    }
}

// ---------------------------------------------------------------------------------------
// The commit floor (#541): an adversarial checker. Every transaction must leave
// `commit_floor` pages free, an estimate of what the smallest next commit consumes; an
// under-estimate could strand a volume. Each case builds an allocator state by hand (a free
// tree of a chosen shape, a retirement list R placed around it, a dataset of extents) and
// checks that an empty commit and a one-extent delete from it both commit and consume no
// more than the state's floor.
// ---------------------------------------------------------------------------------------

/// Where a shape puts the retired ranges, relative to the free ranges.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Placement {
    /// R is empty.
    Empty,
    /// One isolated page just before each leaf's first range and one just after its last
    /// (touching neither): an insert on both sides of every leaf boundary.
    LeafEdges,
    /// Between the first leaf's ranges, touching none: every one is a new record of one
    /// leaf, the most splits a leaf can take.
    InsideFirstLeaf(usize),
    /// Pages between ranges anywhere in the tree, touching none.
    Scattered(usize),
    /// Pages below the first free range.
    BelowFirst(usize),
    /// Ranges that coalesce with free ranges, spread over the tree: `left` pages just
    /// before a free range (which takes it over: its record is removed and put back under
    /// a new key), `right` pages just after one (its record grows in place), and `both`
    /// ranges filling the whole gap between two free ranges (one record grows, the next is
    /// removed).
    Coalesce {
        left: usize,
        right: usize,
        both: usize,
    },
    /// In every other leaf, one page that takes over the middle range (a removal, so the
    /// leaf may merge with a sibling no edit reached) and `inside` isolated pages between
    /// its other ranges (inserts into whatever the merge made).
    MergeThenFill(usize),
}

#[derive(Clone, Copy, Debug)]
struct FloorShape {
    leaves: usize,
    /// Free ranges per leaf (a last leaf holds one large tail range besides).
    per_leaf: usize,
    /// Pages in each of those ranges.
    range_pages: u64,
    /// Children per internal node of the free tree (at most 103).
    fanout: usize,
    placement: Placement,
    /// Extent records in the dataset: the length of the delete's own path.
    extents: u64,
}

/// Free ranges start here.
const SHAPE_FIRST_FREE: u64 = 64;

/// Encodes internal levels over `level` (each child's minimum key and reference) until one
/// root is left, and returns the root.
fn encode_levels(
    device: &mut Device,
    next_page: &mut u64,
    mut level: Vec<(Vec<u8>, PageRef)>,
    fanout: usize,
    generation: u64,
) -> PageRef {
    let mut height = 0u8;
    while level.len() > 1 {
        height += 1;
        let mut parents = Vec::new();
        for chunk in level.chunks(fanout) {
            let page = *next_page;
            *next_page += 1;
            let entries = chunk
                .iter()
                .map(|(key, child)| ChildEntry {
                    key: key.clone(),
                    child: *child,
                })
                .collect();
            let (bytes, at) = encode_node(
                TreeId::Free,
                0,
                page,
                generation,
                height,
                &NodeBody::Internal(entries),
            )
            .unwrap();
            device.write_page(page, &bytes).unwrap();
            parents.push((chunk[0].0.clone(), at));
        }
        level = parents;
    }
    level[0].1
}

/// The state of `shape` at generation 3: (device, state, directory root, data root, the
/// payload page of the extent the delete removes).
fn floor_state(
    shape: &FloorShape,
    rng: &mut Rng,
) -> (Device, AllocatorState, PageRef, PageRef, u64) {
    let generation = 3;
    // Two pages between ranges: one for R, one used, so R never touches a free range.
    let stride = shape.range_pages + 3;
    let mut leaves: Vec<Vec<(u64, u64)>> = Vec::new();
    let mut at = SHAPE_FIRST_FREE;
    for _ in 0..shape.leaves {
        let mut leaf = Vec::new();
        for _ in 0..shape.per_leaf {
            leaf.push((at, shape.range_pages));
            at += stride;
        }
        leaves.push(leaf);
    }
    // A tail range with room for every pool.
    let tail = (at + 8, 1200);
    leaves.push(vec![tail]);
    let area = tail.0 + tail.1 + 8;
    let page_count = area + 3072;
    let mut device = Device::new(page_count);

    let gap = |start: u64| start + shape.range_pages + 1;
    let mut retired = PageRanges::new();
    match shape.placement {
        Placement::Empty => {}
        Placement::LeafEdges => {
            for leaf in &leaves[..shape.leaves] {
                retired.union(leaf[0].0 - 2, 1).unwrap();
                let (last, count) = *leaf.last().unwrap();
                retired.union(last + count + 1, 1).unwrap();
            }
        }
        Placement::InsideFirstLeaf(count) => {
            for (start, _) in leaves[0].iter().take(count) {
                retired.insert(gap(*start), 1).unwrap();
            }
        }
        Placement::Scattered(count) => {
            let all: Vec<u64> = leaves[..shape.leaves]
                .iter()
                .flatten()
                .map(|(start, _)| gap(*start))
                .collect();
            let mut chosen = BTreeSet::new();
            while chosen.len() < count.min(all.len()) {
                chosen.insert(all[rng.below(all.len() as u64) as usize]);
            }
            for page in chosen {
                retired.insert(page, 1).unwrap();
            }
        }
        Placement::BelowFirst(count) => {
            for index in 0..count.min(20) as u64 {
                retired.insert(10 + 2 * index, 1).unwrap();
            }
        }
        Placement::Coalesce { left, right, both } => {
            let all: Vec<u64> = leaves[..shape.leaves]
                .iter()
                .flatten()
                .map(|(start, _)| *start)
                .collect();
            let mut used = BTreeSet::new();
            for (kind, wanted) in [(0, left), (1, right), (2, both)] {
                let mut placed = 0;
                while placed < wanted.min(all.len() / 4) {
                    let index = rng.below(all.len() as u64) as usize;
                    // Neighbouring picks would join into one range: keep them apart.
                    if !(index.saturating_sub(1)..=index + 1).all(|near| !used.contains(&near)) {
                        continue;
                    }
                    used.insert(index);
                    placed += 1;
                    let start = all[index];
                    match kind {
                        0 => retired.union(start - 1, 1).unwrap(),
                        1 => retired.union(start + shape.range_pages, 1).unwrap(),
                        _ => retired.union(start + shape.range_pages, 3).unwrap(),
                    }
                }
            }
        }
        Placement::MergeThenFill(inside) => {
            // Every other leaf, so the sibling a removal merges with is one no edit reached.
            for leaf in leaves[..shape.leaves].iter().skip(1).step_by(2) {
                let middle = leaf.len() / 2;
                retired.union(leaf[middle].0 - 1, 1).unwrap();
                for (index, (start, _)) in leaf.iter().enumerate().take(inside + 2) {
                    if index + 1 != middle && index != middle {
                        retired.union(gap(*start), 1).unwrap();
                    }
                }
            }
        }
    }

    // The free tree, its nodes from `area` on.
    let mut next_page = area;
    let mut level = Vec::new();
    for leaf in &leaves {
        let page = next_page;
        next_page += 1;
        let (bytes, at) = free_leaf(page, generation, leaf);
        device.write_page(page, &bytes).unwrap();
        level.push((free_range_key(leaf[0].0).to_vec(), at));
    }
    let free_root = encode_levels(&mut device, &mut next_page, level, shape.fanout, generation);

    // The dataset, a page apart from everything above.
    let first_data = next_page + 64;
    let mut bump = BumpAllocator::new(first_data, first_data + 1024);
    let mut data = BTree::create(&mut device, &mut bump, data_identity(), generation).unwrap();
    let payload_page = first_data + 2000;
    for index in 0..shape.extents {
        let page = payload_page + index;
        data.insert(
            &mut device,
            &mut bump,
            generation,
            &extent_key(1, index),
            &extent_value(index, page, generation),
        )
        .unwrap();
    }
    let mut directory =
        BTree::create(&mut device, &mut bump, directory_identity(), generation).unwrap();
    directory
        .insert(
            &mut device,
            &mut bump,
            generation,
            &directory_key(DATASET),
            &directory_value(data.root()),
        )
        .unwrap();
    let list_pages: Vec<u64> = (0..retired.len().div_ceil(DEFERRED_RANGES_PER_NODE))
        .map(|index| next_page + 8 + index as u64)
        .collect();
    let (head, nodes) = encode_deferred_list(&retired, &list_pages, generation).unwrap();
    for (page, bytes) in nodes {
        device.write_page(page, &bytes).unwrap();
    }
    let state = AllocatorState::open(&mut device, page_count, generation, free_root, head)
        .unwrap_or_else(|error| panic!("{shape:?}: {error:?}"));
    (device, state, directory.root(), data.root(), payload_page)
}

/// The floor of `shape`'s state, and what an empty commit and a one-extent delete from it
/// consumed. Each commit's free-tree and list pages must also fit the bound behind the
/// floor, which shows a shortfall the pool's rounding would hide.
fn floor_case(shape: &FloorShape, rng: &mut Rng) -> (u64, u64, u64) {
    let (mut device, state, directory_root, data_root, payload_page) = floor_state(shape, rng);
    let floor = state.commit_floor();

    let mut staged = StagedStore::new(&mut device);
    let tx = SpaceTransaction::begin(&mut staged, &state).unwrap();
    let empty = tx
        .plan(staged)
        .unwrap_or_else(|error| panic!("{shape:?}: empty commit: {error:?}"))
        .summary;
    let bound = state.next_rebuild_bound();
    let rebuilt =
        |summary: &PlanSummary| summary.free_tree_pages.pages() + summary.list_pages.pages();
    assert!(
        rebuilt(&empty) <= bound,
        "under-estimate: {shape:?}: the empty commit's rebuild wrote {} pages, bound {bound}",
        rebuilt(&empty)
    );

    let mut staged = StagedStore::new(&mut device);
    let mut tx = SpaceTransaction::begin(&mut staged, &state).unwrap();
    let generation = tx.generation();
    let mut data = BTree::open(data_identity(), data_root).unwrap();
    let old = data
        .remove(&mut staged, &mut tx, generation, &extent_key(1, 0))
        .unwrap()
        .unwrap();
    assert_eq!(extent_page(&old), payload_page);
    tx.free_payload_page(payload_page).unwrap();
    let mut directory = BTree::open(directory_identity(), directory_root).unwrap();
    directory
        .insert(
            &mut staged,
            &mut tx,
            generation,
            &directory_key(DATASET),
            &directory_value(data.root()),
        )
        .unwrap();
    let delete = tx
        .plan(staged)
        .unwrap_or_else(|error| panic!("{shape:?}: one-extent delete: {error:?}"))
        .summary;
    assert!(
        rebuilt(&delete) <= bound,
        "under-estimate: {shape:?}: the delete's rebuild wrote {} pages, bound {bound}",
        rebuilt(&delete)
    );
    (floor, empty.consumed, delete.consumed)
}

/// The fixed worst cases, then `random` seeded shapes.
fn floor_shapes(rng: &mut Rng, random: usize) -> Vec<FloorShape> {
    let base = FloorShape {
        leaves: 1,
        per_leaf: 1,
        range_pages: 1,
        fanout: 103,
        placement: Placement::Empty,
        extents: 1,
    };
    let mut shapes = vec![
        base,
        // Full leaves taking the most inserts one leaf can.
        FloorShape {
            per_leaf: 167,
            placement: Placement::InsideFirstLeaf(128),
            ..base
        },
        FloorShape {
            leaves: 3,
            per_leaf: 167,
            placement: Placement::InsideFirstLeaf(128),
            ..base
        },
        // More than 128 ranges: the coarse bound.
        FloorShape {
            leaves: 3,
            per_leaf: 167,
            placement: Placement::Scattered(400),
            ..base
        },
        // Sparse leaves: the prefix the next commit takes spans many leaves.
        FloorShape {
            leaves: 120,
            per_leaf: 1,
            ..base
        },
        // A deep, narrow tree with a merge at every leaf boundary.
        FloorShape {
            leaves: 120,
            per_leaf: 2,
            fanout: 4,
            placement: Placement::LeafEdges,
            ..base
        },
        FloorShape {
            leaves: 60,
            per_leaf: 84,
            placement: Placement::LeafEdges,
            ..base
        },
        // Either side of the 128-range threshold.
        FloorShape {
            leaves: 60,
            per_leaf: 84,
            placement: Placement::Scattered(128),
            ..base
        },
        FloorShape {
            leaves: 60,
            per_leaf: 84,
            placement: Placement::Scattered(129),
            ..base
        },
        // Coalescing ranges: removals that can merge a leaf with an unreached sibling before
        // the inserts land, on leaves near half full and on narrow trees.
        FloorShape {
            leaves: 20,
            per_leaf: 84,
            placement: Placement::MergeThenFill(5),
            ..base
        },
        FloorShape {
            leaves: 30,
            per_leaf: 80,
            fanout: 4,
            placement: Placement::MergeThenFill(8),
            ..base
        },
        FloorShape {
            leaves: 12,
            per_leaf: 85,
            fanout: 2,
            placement: Placement::MergeThenFill(3),
            ..base
        },
        FloorShape {
            leaves: 40,
            per_leaf: 60,
            fanout: 3,
            placement: Placement::Coalesce {
                left: 30,
                right: 30,
                both: 30,
            },
            ..base
        },
        FloorShape {
            leaves: 25,
            per_leaf: 84,
            placement: Placement::Coalesce {
                left: 60,
                right: 0,
                both: 20,
            },
            ..base
        },
        // Takeovers of one-record leaves: the leaf empties and is removed, its parent
        // shrinks, and the record's new key lands in a neighbour.
        FloorShape {
            leaves: 60,
            per_leaf: 1,
            fanout: 4,
            placement: Placement::Coalesce {
                left: 15,
                right: 0,
                both: 10,
            },
            ..base
        },
        // Over 128 coalescing ranges (the coarse bound) on leaves near half full under a
        // narrow fanout.
        FloorShape {
            leaves: 40,
            per_leaf: 84,
            fanout: 3,
            placement: Placement::Coalesce {
                left: 60,
                right: 40,
                both: 40,
            },
            ..base
        },
        // A deep dataset path, R below the first range.
        FloorShape {
            leaves: 5,
            per_leaf: 40,
            range_pages: 9,
            placement: Placement::BelowFirst(20),
            extents: 500,
            ..base
        },
    ];
    // Slow (hundreds of inserts into the tree): only at a wider scale.
    if scale() > 1 {
        shapes.push(FloorShape {
            leaves: 20,
            per_leaf: 167,
            fanout: 3,
            placement: Placement::Scattered(600),
            ..base
        });
    }
    let most_scattered = if scale() > 1 { 700 } else { 160 };
    for _ in 0..random {
        let leaves = 1 + rng.below(80) as usize;
        let per_leaf = 1 + rng.below(if leaves > 20 { 84 } else { 167 }) as usize;
        let ranges = leaves * per_leaf;
        shapes.push(FloorShape {
            leaves,
            per_leaf,
            range_pages: 1 + rng.below(3),
            fanout: [2, 3, 8, 103][rng.below(4) as usize],
            placement: match rng.below(7) {
                5 => Placement::Coalesce {
                    left: rng.below(40) as usize,
                    right: rng.below(40) as usize,
                    both: rng.below(40) as usize,
                },
                6 => Placement::MergeThenFill(rng.below(per_leaf.min(12) as u64) as usize),
                0 => Placement::Empty,
                1 => Placement::LeafEdges,
                2 => Placement::InsideFirstLeaf(1 + rng.below(per_leaf as u64) as usize),
                3 => {
                    Placement::Scattered(1 + rng.below(ranges.min(most_scattered) as u64) as usize)
                }
                _ => Placement::BelowFirst(1 + rng.below(20) as usize),
            },
            extents: 1 + rng.below(300),
        });
    }
    shapes
}

#[test]
fn the_commit_floor_covers_the_smallest_next_commit_on_adversarial_free_trees() {
    let mut rng = Rng::new(0x541_f100);
    let shapes = floor_shapes(&mut rng, 4 * scale() as usize);
    let mut tightest = (0.0f64, String::new());
    for shape in &shapes {
        let (floor, empty, delete) = floor_case(shape, &mut rng);
        assert!(floor >= MIN_NEXT_COMMIT_PAGES);
        assert!(
            empty <= floor && delete <= floor,
            "under-estimate: {shape:?}: floor {floor}, empty commit {empty}, delete {delete}"
        );
        let ratio = delete.max(empty) as f64 / floor as f64;
        if ratio > tightest.0 {
            tightest = (
                ratio,
                format!("{shape:?}: floor {floor}, consumed {empty} and {delete}"),
            );
        }
    }
    eprintln!(
        "{} shapes; tightest {:.2} of the floor: {}",
        shapes.len(),
        tightest.0,
        tightest.1
    );
}

/// #541 follow-up 2: with more than 128 retired ranges the floor used to be pinned to the
/// largest pool, 264 pages, though the next commit needs about 32. A delete of 64 scattered
/// extents, each the only record of its data leaf, retires more than 128 ranges; on a
/// volume with fewer than 264 free pages it was refused with `NoSpace`. It commits now,
/// and the floor it leaves is what the next commit needs.
#[test]
fn a_large_scattered_delete_near_full_commits() {
    let generation = 3;
    let pages = 4096;
    let mut device = Device::new(pages);
    // 64 data leaves of one extent each; leaves and payload pages never adjacent.
    let mut entries = Vec::new();
    let mut payload_pages = Vec::new();
    for index in 0..64u64 {
        let leaf_page = 100 + 4 * index;
        let payload_page = leaf_page + 2;
        let key = extent_key(1, index);
        let (bytes, at) = encode_node(
            TreeId::DatasetData,
            DATASET,
            leaf_page,
            generation,
            0,
            &NodeBody::Leaf(vec![Record {
                key: key.clone(),
                value: extent_value(index, payload_page, generation),
            }]),
        )
        .unwrap();
        device.write_page(leaf_page, &bytes).unwrap();
        device
            .write_page(payload_page, &payload(index, payload_page))
            .unwrap();
        entries.push(ChildEntry { key, child: at });
        payload_pages.push(payload_page);
    }
    let (bytes, data_root) = encode_node(
        TreeId::DatasetData,
        DATASET,
        400,
        generation,
        1,
        &NodeBody::Internal(entries),
    )
    .unwrap();
    device.write_page(400, &bytes).unwrap();
    let mut bump = BumpAllocator::new(402, 410);
    let mut directory =
        BTree::create(&mut device, &mut bump, directory_identity(), generation).unwrap();
    directory
        .insert(
            &mut device,
            &mut bump,
            generation,
            &directory_key(DATASET),
            &directory_value(data_root),
        )
        .unwrap();
    // 160 free pages: near full, and under the old 264.
    let (bytes, free_root) = free_leaf(4, generation, &[(1000, 160)]);
    device.write_page(4, &bytes).unwrap();
    let state =
        AllocatorState::open(&mut device, pages, generation, free_root, PageRef::NULL).unwrap();

    let mut staged = StagedStore::new(&mut device);
    let mut tx = SpaceTransaction::begin(&mut staged, &state).unwrap();
    let next = tx.generation();
    let mut data = BTree::open(data_identity(), data_root).unwrap();
    for (index, page) in payload_pages.iter().enumerate() {
        data.remove(&mut staged, &mut tx, next, &extent_key(1, index as u64))
            .unwrap()
            .unwrap();
        tx.free_payload_page(*page).unwrap();
    }
    directory
        .insert(
            &mut staged,
            &mut tx,
            next,
            &directory_key(DATASET),
            &directory_value(data.root()),
        )
        .unwrap();
    let plan = tx.plan(staged).unwrap().summary;
    assert!(!plan.grows);
    assert!(plan.retired.len() > 128, "{} ranges", plan.retired.len());
    let free = plan.state.counters().free;
    assert!(free < MAX_METADATA_PAGES + 8, "{free} free pages");
    let floor = plan.state.commit_floor();
    assert!(floor <= free && floor < 64, "floor {floor}, {free} free");
}
