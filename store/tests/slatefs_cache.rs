//! SlateFS page cache, demand loading and the dirty page plan (FS2, #557).
//! `docs/SLATEFS-CORE.md` section 9 (the service memory budget) and its amendment log are
//! the contract.
//!
//! - A seeded workload over a volume 128 times the cache budget stays within the budget
//!   after every commit and read pass, gives exactly the contents an uncached run gives, and
//!   keeps the engine's measured heap within the section 9 service budget, not growing with
//!   the data.
//! - Mount reads the selectors and exactly the pages it validates (the free tree, the list,
//!   the directory, each data tree's leftmost path and the volume record's path), however
//!   much data the volume holds.
//! - A transaction past the payload, metadata or dirty-page budget is refused before any
//!   write.
//! - A page that fails its checks in a cache fill is reported with the reader's error and
//!   not cached; once repaired it reads. A page replaced by a commit is never served from
//!   the cache, even with a cache of one page.
//! - The cache's index beside its pages is measured at the default budget.
//! - Negative controls: a cache that keeps a page across the write that replaced it, and
//!   one that caches a page that failed its checks, each make these checks fail.
//!
//! Seeds are fixed and printed with every failure. `SLATEFS_CACHE_SCALE=N` scales the
//! bounded workload (see [`LARGE_PAGES`]).
//!
//! This binary counts heap bytes with its own global allocator; its tests take one lock so
//! no other test of the binary allocates while one measures.

mod slatefs_testkit;

use std::alloc::{GlobalAlloc, Layout, System};
use std::ops::Bound;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard};

use clean_slate_block::fault_device::{FaultConfig, FaultDevice, SplitMix64 as Rng};
use clean_slate_block::{BlockDevice, BlockGeometry, BlockIoError, BlockTransportError};
use clean_slate_store::slatefs::{
    decode_node, encode_node, free_tree_identity, read_deferred_list, BTree, CacheFault, Committed,
    Corruption, MountOptions, NodeBody, NodeExpectation, PageCache, PageRef, PageStore, Record,
    RecoveryInspection, SlateError, StagedStore, TreeId, Volume, VolumeFaults, DEFAULT_CACHE_BYTES,
    DIRTY_PLAN_BYTES, DIRTY_PLAN_PAGES, FIRST_TREE_PAGE, MAX_PAYLOAD_PAGES, PAGE_REF_BYTES,
    PAGE_SIZE,
};
use slatefs_testkit::{
    apply, check_scrub, data_identity, format_device, read_model, read_trees, run_step, Disk,
    Model, Op, Step,
};

// ---------------------------------------------------------------------------------------
// Heap accounting.

static CURRENT: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

/// The system allocator, counting live bytes and their peak.
struct Counting;

fn note_alloc(size: usize) {
    let now = CURRENT.fetch_add(size, Ordering::Relaxed) + size;
    PEAK.fetch_max(now, Ordering::Relaxed);
}

// SAFETY: every call is forwarded unchanged to `System`; the counters only observe sizes.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's contract for `alloc` is passed through.
        let pointer = unsafe { System.alloc(layout) };
        if !pointer.is_null() {
            note_alloc(layout.size());
        }
        pointer
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's contract for `alloc_zeroed` is passed through.
        let pointer = unsafe { System.alloc_zeroed(layout) };
        if !pointer.is_null() {
            note_alloc(layout.size());
        }
        pointer
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        // SAFETY: the caller's contract for `dealloc` is passed through.
        unsafe { System.dealloc(pointer, layout) };
        CURRENT.fetch_sub(layout.size(), Ordering::Relaxed);
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: the caller's contract for `realloc` is passed through.
        let moved = unsafe { System.realloc(pointer, layout, new_size) };
        if !moved.is_null() {
            if new_size >= layout.size() {
                note_alloc(new_size - layout.size());
            } else {
                CURRENT.fetch_sub(layout.size() - new_size, Ordering::Relaxed);
            }
        }
        moved
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

static SERIAL: Mutex<()> = Mutex::new(());

/// One test of this binary at a time, so a measurement sees only its own allocations.
fn serial() -> MutexGuard<'static, ()> {
    SERIAL
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Starts a measurement: the peak becomes the bytes live now, which are returned.
fn start_measuring() -> usize {
    let now = CURRENT.load(Ordering::Relaxed);
    PEAK.store(now, Ordering::Relaxed);
    now
}

fn peak_since(base: usize) -> usize {
    PEAK.load(Ordering::Relaxed).saturating_sub(base)
}

// ---------------------------------------------------------------------------------------
// Devices and workloads.

const SEED: u64 = 0x557_0000;
/// Section 9: the service budget, and what is left of it for indexes, scratch and IPC once
/// the 4 MiB clean cache and the 1.25 MiB dirty page plan are taken.
const SERVICE_BUDGET_BYTES: usize = 8 * 1024 * 1024;
const SERVICE_REST_BYTES: usize = SERVICE_BUDGET_BYTES - DEFAULT_CACHE_BYTES - DIRTY_PLAN_BYTES;
/// The engine's heap beside the cache's pages and the dirty plan (the cache's index,
/// decoded nodes, allocator state, mount scratch) in the bounded workload: under a tenth
/// of [`SERVICE_REST_BYTES`].
const SCRATCH_ALLOWANCE_BYTES: usize = 256 * 1024;

/// A device that counts the requests it is given.
struct Counted<D> {
    inner: D,
    reads: Vec<u64>,
    writes: u64,
}

impl<D> Counted<D> {
    fn new(inner: D) -> Self {
        Self {
            inner,
            reads: Vec::new(),
            writes: 0,
        }
    }
}

impl<D: BlockDevice> BlockDevice for Counted<D> {
    fn geometry(&self) -> BlockGeometry {
        self.inner.geometry()
    }

    fn read_blocks(
        &mut self,
        lba: u64,
        blocks: u32,
        buffer: &mut [u8],
    ) -> Result<(), BlockIoError> {
        self.reads.push(lba);
        self.inner.read_blocks(lba, blocks, buffer)
    }

    fn write_blocks(&mut self, lba: u64, blocks: u32, buffer: &[u8]) -> Result<(), BlockIoError> {
        self.writes += 1;
        self.inner.write_blocks(lba, blocks, buffer)
    }

    fn flush(&mut self) -> Result<(), BlockIoError> {
        self.inner.flush()
    }
}

/// `commits` commits of 40 new objects (300 to 499 bytes, spread over two datasets) and 8
/// payload pages each; with `rewrite`, every commit also rewrites 8 earlier objects and 2
/// earlier payload pages, so pages are retired and reused while they are cached.
fn bulk(rng: &mut Rng, commits: usize, rewrite: bool) -> Vec<Step> {
    let mut steps = Vec::new();
    for commit in 0..commits as u64 {
        let mut ops = Vec::new();
        for index in 0..40u64 {
            ops.push(Op::PutObject {
                dataset: 1 + index % 2,
                object: commit * 40 + index,
                len: 300 + rng.below(200),
            });
        }
        for index in 0..8u64 {
            ops.push(Op::WriteExtent {
                dataset: 1,
                object: 100_000 + commit,
                index,
            });
        }
        if rewrite && commit > 0 {
            for _ in 0..8 {
                let object = rng.below(commit as usize * 40) as u64;
                ops.push(Op::PutObject {
                    dataset: 1 + object % 2,
                    object,
                    len: 300 + rng.below(200),
                });
            }
            for _ in 0..2 {
                ops.push(Op::WriteExtent {
                    dataset: 1,
                    object: 100_000 + rng.below(commit as usize) as u64,
                    index: rng.below(8) as u64,
                });
            }
        }
        steps.push(Step::Commit(ops));
    }
    steps
}

/// Reads every record of the current generation through the volume's reader and keeps
/// none of them: the read pass of the bounded workload.
fn walk<D: BlockDevice>(volume: &mut Volume<D>) -> Result<usize, SlateError> {
    let directory = volume.directory()?;
    let security = volume.security()?;
    let mut reader = volume.reader()?;
    let mut records = 0;
    let mut datasets = directory.range(&mut reader, Bound::Unbounded, Bound::Unbounded)?;
    while let Some(record) = datasets.next(&mut reader)? {
        let dataset = u64::from_be_bytes(record.key[1..9].try_into().unwrap());
        let root = PageRef::decode(&record.value[1..1 + PAGE_REF_BYTES])?;
        let data = BTree::open(data_identity(dataset), root)?;
        let mut cursor = data.range(&mut reader, Bound::Unbounded, Bound::Unbounded)?;
        while cursor.next(&mut reader)?.is_some() {
            records += 1;
        }
    }
    let mut cursor = security.range(&mut reader, Bound::Unbounded, Bound::Unbounded)?;
    while cursor.next(&mut reader)?.is_some() {
        records += 1;
    }
    Ok(records)
}

fn formatted_fault_device(disk: &Disk) -> FaultDevice {
    let device = disk.device(FaultConfig::default());
    format_device(&mut device.clone(), disk).expect("format");
    device
}

/// Runs `steps` on a fresh volume mounted with `cache_bytes`, keeping the model.
fn run_with_model(disk: &Disk, steps: &[Step], cache_bytes: usize) -> (Volume<FaultDevice>, Model) {
    let device = formatted_fault_device(disk);
    let mut volume =
        Volume::mount_with_cache(device, MountOptions::default(), cache_bytes).expect("mount");
    let mut model = Model::genesis();
    for (index, step) in steps.iter().enumerate() {
        run_step(&mut volume, step, &mut model)
            .unwrap_or_else(|error| panic!("seed {SEED:#x} step {index}: {error:?}"));
    }
    (volume, model)
}

// ---------------------------------------------------------------------------------------
// The bounded workload.

/// The bounded workload at scale 1: a 16 MiB volume, 128 times the 32-page cache, and 24
/// commits. `SLATEFS_CACHE_SCALE=N` multiplies the cache and the commits by N and grows the
/// volume with the data (scale 32 is the default 4 MiB cache over 768 commits and a 72 MiB
/// volume, 18 times the cache; run it in release).
const LARGE_PAGES: u64 = 4096;
const SMALL_CACHE_PAGES: usize = 32;
const BULK_COMMITS: usize = 24;
const SCALE_ENV: &str = "SLATEFS_CACHE_SCALE";

fn scale() -> usize {
    std::env::var(SCALE_ENV)
        .ok()
        .and_then(|value| value.parse().ok())
        .filter(|scale| *scale >= 1)
        .unwrap_or(1)
}

/// A RAM disk whose flush is free and which allocates nothing after it is made.
struct MemDevice {
    geometry: BlockGeometry,
    bytes: Vec<u8>,
}

impl BlockDevice for MemDevice {
    fn geometry(&self) -> BlockGeometry {
        self.geometry
    }

    fn read_blocks(
        &mut self,
        lba: u64,
        _blocks: u32,
        buffer: &mut [u8],
    ) -> Result<(), BlockIoError> {
        let start = lba as usize * PAGE_SIZE;
        buffer.copy_from_slice(&self.bytes[start..start + buffer.len()]);
        Ok(())
    }

    fn write_blocks(&mut self, lba: u64, _blocks: u32, buffer: &[u8]) -> Result<(), BlockIoError> {
        let start = lba as usize * PAGE_SIZE;
        self.bytes[start..start + buffer.len()].copy_from_slice(buffer);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), BlockIoError> {
        Ok(())
    }
}

#[test]
fn a_workload_over_a_volume_many_times_the_cache_stays_within_the_budget() {
    let _serial = serial();
    let scale = scale();
    let commits = BULK_COMMITS * scale;
    let pages = LARGE_PAGES.max(commits as u64 * 24);
    let disk = Disk::new(4096, 4096, pages);
    let budget = SMALL_CACHE_PAGES * scale * PAGE_SIZE;
    assert!(pages as usize * PAGE_SIZE >= 16 * budget);
    let steps = bulk(&mut Rng(SEED), commits, true);

    // The measured run keeps no model (its records would grow with the data) and runs on a
    // 4096-byte-sector device that allocates nothing after it is made.
    let mut device = MemDevice {
        geometry: disk.geometry(),
        bytes: vec![0; pages as usize * PAGE_SIZE],
    };
    format_device(&mut device, &disk).expect("format");
    // Measured from before the mount: the mount's cache, allocator state and validation
    // are the engine's too.
    let base = start_measuring();
    let mut volume =
        Volume::mount_with_cache(device, MountOptions::default(), budget).expect("mount");
    let mut half_peak = 0;
    let mut largest_plan = 0;
    for (index, step) in steps.iter().enumerate() {
        let Step::Commit(ops) = step else {
            unreachable!("the bulk workload only commits")
        };
        let committed = volume
            .commit(|tx| {
                apply(tx, ops, &mut Model::genesis())?;
                largest_plan = largest_plan.max(tx.parts().store.staged_bytes());
                Ok(())
            })
            .unwrap_or_else(|error| panic!("seed {SEED:#x} commit {index}: {error:?}"));
        assert!(matches!(committed, Committed::Published { .. }));
        if index % 4 == 3 {
            walk(&mut volume)
                .unwrap_or_else(|error| panic!("seed {SEED:#x} walk {index}: {error:?}"));
        }
        let stats = volume.cache_stats();
        assert!(
            stats.resident_bytes <= budget && stats.peak_bytes <= budget,
            "seed {SEED:#x} commit {index}: cache holds {} (peak {}) of {budget}",
            stats.resident_bytes,
            stats.peak_bytes
        );
        if index + 1 == commits / 2 {
            half_peak = peak_since(base);
        }
    }
    let records = walk(&mut volume).expect("walk");
    let peak = peak_since(base);
    let stats = volume.cache_stats();
    let nodes = volume.allocator().counters().used;
    eprintln!(
        "bounded workload, scale {scale}: {pages} pages ({} MiB), {nodes} pages in use, cache \
         budget {budget} B, {commits} commits, {records} records; cache {stats:?}; largest dirty \
         plan {largest_plan} B; engine heap peak {peak} B (first half {half_peak} B)",
        pages as usize * PAGE_SIZE / (1024 * 1024)
    );
    assert!(
        stats.evictions > 0 && stats.hits > 0,
        "seed {SEED:#x}: {stats:?}"
    );
    assert!(
        stats.misses > 4 * (budget / PAGE_SIZE) as u64,
        "seed {SEED:#x}: the workload must read far more pages than the cache holds: {stats:?}"
    );
    assert!(largest_plan <= DIRTY_PLAN_BYTES);
    // The engine's whole heap (cache, plan, decoded nodes, allocator state, the cache's
    // index): the cache budget plus the largest dirty plan plus at most
    // `SCRATCH_ALLOWANCE_BYTES` of everything else, at whatever budget this run uses, so
    // the check means something at the PR-time 128 KiB configuration too. The 8 MiB
    // service figure at the default 4 MiB cache rests on the scale-32 run, which is run by
    // hand in release, not in CI. And not growing with the data: the second half of the
    // workload doubles the records but not the peak.
    assert!(
        peak <= budget + largest_plan + SCRATCH_ALLOWANCE_BYTES,
        "seed {SEED:#x}: engine heap peak {peak} B against a cache of {budget} B and a plan \
         of {largest_plan} B"
    );
    assert!(peak <= SERVICE_BUDGET_BYTES);
    assert!(
        peak <= half_peak + half_peak / 4,
        "seed {SEED:#x}: engine heap peak grew with the data: {half_peak} B -> {peak} B"
    );

    // The same steps uncached, with the model: the cached volume reads back exactly what
    // the uncached one and the model hold, and scrubs clean.
    let (mut uncached, model) = run_with_model(&disk, &steps, 0);
    assert_eq!(uncached.cache_stats().hits, 0);
    assert_eq!(read_model(&mut uncached).expect("uncached read"), model);
    assert_eq!(
        read_model(&mut volume).expect("cached read"),
        model,
        "seed {SEED:#x}: the cached volume differs from the model"
    );
    check_scrub(&mut volume).expect("scrub");
    assert!(volume.cache_stats().resident_bytes <= budget);
}

// ---------------------------------------------------------------------------------------
// Mount reads.

/// What a mount read: node pages (requests past the selector pages; one request per page
/// at 4096-byte sectors) and selector sector reads.
fn mount_reads(device: FaultDevice, cache_bytes: usize) -> (usize, usize, usize) {
    let volume =
        Volume::mount_with_cache(Counted::new(device), MountOptions::default(), cache_bytes)
            .expect("mount");
    let reads = &volume.device().reads;
    let selectors = reads.iter().filter(|lba| **lba < FIRST_TREE_PAGE).count();
    let nodes = reads.len() - selectors;
    let misses = volume.cache_stats().misses as usize;
    (nodes, selectors, misses)
}

/// What mount must validate, read through an uncached mount: the free tree's and the list's
/// nodes, the directory's nodes, every data tree's leftmost path (its height) and the
/// security tree's path to the volume record (its height). Also the volume's node count.
fn validated_pages(device: FaultDevice) -> (usize, usize) {
    let mut volume = Volume::mount_with_cache(device, MountOptions::default(), 0).expect("mount");
    let roots = volume.roots();
    let directory = volume.directory().unwrap();
    let security = volume.security().unwrap();
    let mut reader = volume.reader().unwrap();
    let free = BTree::open(free_tree_identity().unwrap(), roots.free)
        .unwrap()
        .verify(&mut reader)
        .unwrap();
    let list = read_deferred_list(
        &mut reader,
        roots.deferred,
        roots.generation,
        roots.page_count,
    )
    .unwrap();
    let directory_stats = directory.verify(&mut reader).unwrap();
    let security_stats = security.verify(&mut reader).unwrap();
    let mut validated =
        free.nodes + list.nodes.len() + directory_stats.nodes + security_stats.height;
    let mut nodes = free.nodes + list.nodes.len() + directory_stats.nodes + security_stats.nodes;
    let mut datasets = directory
        .range(&mut reader, Bound::Unbounded, Bound::Unbounded)
        .unwrap();
    while let Some(record) = datasets.next(&mut reader).unwrap() {
        let dataset = u64::from_be_bytes(record.key[1..9].try_into().unwrap());
        let root = PageRef::decode(&record.value[1..1 + PAGE_REF_BYTES]).unwrap();
        let stats = BTree::open(data_identity(dataset), root)
            .unwrap()
            .verify(&mut reader)
            .unwrap();
        validated += stats.height;
        nodes += stats.nodes;
    }
    (validated, nodes)
}

#[test]
fn mount_page_reads_are_bounded_and_independent_of_data_size() {
    let _serial = serial();
    let disk = Disk::new(4096, 4096, 2048);
    let mut rows = Vec::new();
    for commits in [1usize, 24] {
        let steps = bulk(&mut Rng(SEED + 1), commits, false);
        let (volume, _) = run_with_model(&disk, &steps, DEFAULT_CACHE_BYTES);
        let payload = volume.allocator().counters().used;
        let device = volume.into_device();
        let (validated, nodes) = validated_pages(device.clone());
        let (node_reads, selector_reads, misses) = mount_reads(device.clone(), DEFAULT_CACHE_BYTES);
        let (uncached_reads, _, _) = mount_reads(device.clone(), 0);
        eprintln!(
            "mount after {commits} commits: {nodes} node pages and {payload} pages in use, \
             {node_reads} node page reads ({validated} validated pages; {uncached_reads} without \
             the cache), {selector_reads} selector reads"
        );
        // Exactly the pages mount validates, each read once through the cache, and the
        // four selector copies before and after the read-write mount's flush.
        assert_eq!(node_reads, validated, "seed {:#x}", SEED + 1);
        assert_eq!(misses, validated);
        assert_eq!(selector_reads, 8);
        rows.push((nodes, node_reads));
    }
    let (small_nodes, small_reads) = rows[0];
    let (large_nodes, large_reads) = rows[1];
    assert!(
        large_nodes >= 8 * small_nodes,
        "{small_nodes} -> {large_nodes}"
    );
    // Many times the data costs at most one more level of each of the two data trees.
    assert!(
        large_reads <= small_reads + 2,
        "mount reads grew with the data: {small_reads} -> {large_reads}"
    );
}

// ---------------------------------------------------------------------------------------
// The dirty page plan.

/// Pages in memory that count writes, under a staged store.
struct Pages {
    writes: usize,
}

impl PageStore for Pages {
    fn read_page(&mut self, _page: u64, buffer: &mut [u8]) -> Result<(), SlateError> {
        buffer.fill(0);
        Ok(())
    }

    fn write_page(&mut self, _page: u64, _buffer: &[u8]) -> Result<(), SlateError> {
        self.writes += 1;
        Ok(())
    }
}

#[test]
fn the_dirty_page_plan_is_bounded_at_one_and_a_quarter_mebibytes() {
    let _serial = serial();
    assert_eq!(DIRTY_PLAN_BYTES, 1280 * 1024);
    assert_eq!(DIRTY_PLAN_PAGES as usize * PAGE_SIZE, DIRTY_PLAN_BYTES);
    let mut base = Pages { writes: 0 };
    let mut staged = StagedStore::new(&mut base);
    let page = vec![0x5A; PAGE_SIZE];
    for index in 0..DIRTY_PLAN_PAGES {
        staged.write_page(FIRST_TREE_PAGE + index, &page).unwrap();
    }
    assert_eq!(staged.staged_bytes(), DIRTY_PLAN_BYTES);
    assert_eq!(
        staged.write_page(FIRST_TREE_PAGE + DIRTY_PLAN_PAGES, &page),
        Err(SlateError::TransactionTooLarge)
    );
    // A page already staged may be written again.
    staged.write_page(FIRST_TREE_PAGE, &page).unwrap();
    assert_eq!(staged.staged_bytes(), DIRTY_PLAN_BYTES);
    drop(staged);
    assert_eq!(base.writes, 0, "the staged store wrote through");
}

#[test]
fn an_oversized_transaction_is_refused_before_writing() {
    let _serial = serial();
    let disk = Disk::new(4096, 4096, 2048);
    let device = formatted_fault_device(&disk);
    let mut volume = Volume::mount(device.clone(), MountOptions::default()).unwrap();
    let mut model = Model::genesis();
    run_step(
        &mut volume,
        &Step::Commit(vec![Op::PutObject {
            dataset: 1,
            object: 1,
            len: 100,
        }]),
        &mut model,
    )
    .unwrap();
    let (writes, flushes, generation) = (
        device.write_count(),
        device.flush_count(),
        volume.generation(),
    );

    // Payload: one page past the budget.
    let mut largest = 0;
    let refused = volume.commit(|tx| {
        let parts = tx.parts();
        for _ in 0..=MAX_PAYLOAD_PAGES {
            let page = parts.space.allocate_payload_page()?;
            parts.store.write_page(page, &[1; PAGE_SIZE])?;
            largest = largest.max(parts.store.staged_bytes());
        }
        Ok(())
    });
    assert_eq!(refused, Err(SlateError::TransactionTooLarge));
    assert!(largest <= DIRTY_PLAN_BYTES);

    // Metadata: 512-byte records until the metadata budget refuses one.
    let mut inserted = 0u64;
    let refused = volume.commit(|tx| {
        let generation = tx.generation();
        loop {
            let parts = tx.parts();
            let mut key = vec![0x07];
            key.extend_from_slice(&inserted.to_be_bytes());
            parts
                .security
                .insert(parts.store, parts.space, generation, &key, &[0xA5; 512])?;
            inserted += 1;
            largest = largest.max(parts.store.staged_bytes());
        }
    });
    assert_eq!(refused, Err(SlateError::TransactionTooLarge));
    // Refused at the metadata budget, near the dirty plan's bound, not on the first record.
    assert!(inserted > 500, "refused after {inserted} records");
    assert!(largest > DIRTY_PLAN_BYTES / 2, "largest plan {largest} B");
    assert!(largest <= DIRTY_PLAN_BYTES);

    // The dirty plan's own guard, reached through a real transaction: distinct pages staged
    // straight into its store (no allocator budget stops them first) are refused at page
    // 321, before the planner or the device sees anything.
    let mut staged = 0u64;
    let refused = volume.commit(|tx| {
        let parts = tx.parts();
        for index in 0..=DIRTY_PLAN_PAGES {
            parts.store.write_page(1000 + index, &[2; PAGE_SIZE])?;
            staged += 1;
            largest = largest.max(parts.store.staged_bytes());
        }
        Ok(())
    });
    assert_eq!(refused, Err(SlateError::TransactionTooLarge));
    assert_eq!(staged, DIRTY_PLAN_PAGES);
    assert_eq!(largest, DIRTY_PLAN_BYTES);

    // Nothing was written or flushed, the volume is not poisoned and still commits.
    assert_eq!(device.write_count(), writes);
    assert_eq!(device.flush_count(), flushes);
    assert_eq!(volume.generation(), generation);
    assert!(!volume.is_poisoned());
    run_step(
        &mut volume,
        &Step::Commit(vec![Op::PutObject {
            dataset: 1,
            object: 2,
            len: 100,
        }]),
        &mut model,
    )
    .unwrap();
    assert_eq!(read_model(&mut volume).unwrap(), model);
}

// ---------------------------------------------------------------------------------------
// Corrupt fills.

const DISK: Disk = Disk::new(4096, 4096, 1024);

/// A volume with a data tree of several leaves, and the first and last leaves of dataset
/// 1's tree; a mount reads the first and not the last.
fn volume_with_leaves() -> (FaultDevice, Model, u64, u64) {
    let steps = bulk(&mut Rng(SEED + 2), 4, false);
    let (volume, model) = run_with_model(&DISK, &steps, DEFAULT_CACHE_BYTES);
    let device = volume.into_device();
    let mut uncached =
        Volume::mount_with_cache(device.clone(), MountOptions::default(), 0).unwrap();
    let directory = uncached.directory().unwrap();
    let mut reader = uncached.reader().unwrap();
    let mut key = vec![0x01];
    key.extend_from_slice(&1u64.to_be_bytes());
    let value = directory.get(&mut reader, &key).unwrap().unwrap();
    let root = PageRef::decode(&value[1..1 + PAGE_REF_BYTES]).unwrap();
    let data = BTree::open(data_identity(1), root).unwrap();
    let first = data.path(&mut reader, &[0x00]).unwrap();
    let last = data.path(&mut reader, &[0xFF; 9]).unwrap();
    assert!(last.len() >= 2, "the data tree has one leaf");
    (device, model, *first.last().unwrap(), *last.last().unwrap())
}

fn read_page(device: &mut FaultDevice, page: u64) -> Vec<u8> {
    let mut bytes = vec![0u8; PAGE_SIZE];
    device.read_blocks(page, 1, &mut bytes).unwrap();
    bytes
}

fn write_page(device: &mut FaultDevice, page: u64, bytes: &[u8]) {
    device.write_blocks(page, 1, bytes).unwrap();
    device.flush().unwrap();
}

/// Damages `leaf` behind a mounted volume, reads, repairs, reads again; returns the two
/// read outcomes and the cache's view.
fn corrupt_fill(
    faults: Option<CacheFault>,
    damage: impl FnOnce(&mut FaultDevice, &[u8], u64) -> Vec<u8>,
) -> (
    Result<Model, String>,
    bool,
    u64,
    Result<Model, String>,
    Model,
) {
    let (mut device, model, first, leaf) = volume_with_leaves();
    let mut volume = Volume::mount_with_faults(
        device.clone(),
        MountOptions::default(),
        VolumeFaults {
            cache: faults,
            ..VolumeFaults::default()
        },
    )
    .unwrap();
    assert!(!volume.is_cached(leaf), "mount read the last leaf");
    let good = read_page(&mut device, leaf);
    let bad = damage(&mut device, &good, first);
    write_page(&mut device, leaf, &bad);
    let damaged = read_model(&mut volume);
    let cached = volume.is_cached(leaf);
    let rejected = volume.cache_stats().rejected_fills;
    write_page(&mut device, leaf, &good);
    let repaired = read_model(&mut volume);
    (damaged, cached, rejected, repaired, model)
}

fn flip(_device: &mut FaultDevice, good: &[u8], _first: u64) -> Vec<u8> {
    let mut bad = good.to_vec();
    bad[3000] ^= 0x10;
    bad
}

#[test]
fn a_corrupt_page_in_a_cache_fill_is_reported_not_cached() {
    let _serial = serial();
    let (damaged, cached, rejected, repaired, model) = corrupt_fill(None, flip);
    let error = damaged.expect_err("a flipped bit was read as good");
    assert!(
        error.contains(&format!("{:?}", Corruption::PageChecksum)),
        "{error}"
    );
    assert!(!cached, "the corrupt page was cached");
    assert_eq!(rejected, 1);
    assert_eq!(repaired.expect("the repaired page reads"), model);

    // A misdirected write: another valid leaf's bytes in the leaf's page. Its own CRC is
    // good; the parent's reference refuses it.
    let misdirect = |device: &mut FaultDevice, _good: &[u8], first: u64| read_page(device, first);
    let (damaged, cached, rejected, repaired, model) = corrupt_fill(None, misdirect);
    let error = damaged.expect_err("a misdirected page was read as good");
    assert!(
        error.contains(&format!("{:?}", Corruption::ChildChecksum)),
        "{error}"
    );
    assert!(!cached);
    assert_eq!(rejected, 1);
    assert_eq!(repaired.expect("the repaired page reads"), model);
}

#[test]
fn negative_control_a_cache_that_keeps_a_failed_fill_fails_the_corrupt_fill_check() {
    let _serial = serial();
    let (damaged, cached, _, repaired, _) = corrupt_fill(Some(CacheFault::CacheFailedFill), flip);
    assert!(damaged.is_err());
    assert!(cached, "the control did not cache the corrupt page");
    let error = repaired.expect_err("the control served the repaired page");
    assert!(
        error.contains(&format!("{:?}", Corruption::PageChecksum)),
        "{error}"
    );
}

/// One page, or a read failure, for fills checked against the uncached path.
struct Scripted {
    page: Vec<u8>,
    fail: Option<SlateError>,
}

impl PageStore for Scripted {
    fn read_page(&mut self, _page: u64, buffer: &mut [u8]) -> Result<(), SlateError> {
        if let Some(error) = self.fail {
            return Err(error);
        }
        if buffer.len() != PAGE_SIZE {
            return Err(SlateError::InvalidBuffer { len: buffer.len() });
        }
        buffer.copy_from_slice(&self.page);
        Ok(())
    }

    fn write_page(&mut self, _page: u64, _buffer: &[u8]) -> Result<(), SlateError> {
        Err(SlateError::Unsupported)
    }
}

/// A leaf on page 40 born in `generation`, holding `byte`.
fn leaf(generation: u64, byte: u8) -> (Vec<u8>, PageRef) {
    let body = NodeBody::Leaf(vec![Record {
        key: vec![0x07, byte],
        value: vec![byte; 16],
    }]);
    encode_node(TreeId::Security, 0, 40, generation, 0, &body).unwrap()
}

#[test]
fn a_stale_zeroed_failed_or_short_fill_gives_the_uncached_error_and_caches_nothing() {
    let _serial = serial();
    let expect = NodeExpectation {
        tree: TreeId::Security,
        owner: 0,
        level: None,
    };
    let (_, current) = leaf(2, 0xB2);
    let (older, _) = leaf(1, 0xB1);
    let device_fault = SlateError::Io(BlockIoError::Transport(BlockTransportError::DeviceFault));
    let cases = [
        ("stale page of an older generation", older, None, PAGE_SIZE),
        ("zeroed page", vec![0u8; PAGE_SIZE], None, PAGE_SIZE),
        (
            "failed read",
            vec![0u8; PAGE_SIZE],
            Some(device_fault),
            PAGE_SIZE,
        ),
        (
            "short read buffer",
            vec![0u8; PAGE_SIZE],
            None,
            PAGE_SIZE - 1,
        ),
    ];
    for (what, page, fail, len) in cases {
        let mut uncached = Scripted {
            page: page.clone(),
            fail,
        };
        let mut buffer = vec![0u8; len];
        let expected = uncached
            .read_node(current, &expect, &mut buffer)
            .and_then(|()| decode_node(&buffer, current, &expect).map(|_| ()));
        let expected = expected.expect_err(what);
        let mut cache = PageCache::new(Scripted { page, fail }, DEFAULT_CACHE_BYTES);
        let mut buffer = vec![0u8; len];
        assert_eq!(
            cache.read_node(current, &expect, &mut buffer),
            Err(expected),
            "{what}"
        );
        assert!(!cache.is_resident(current.page), "{what} was cached");
        assert_eq!(cache.stats().resident_bytes, 0, "{what}");
    }
}

/// A scrub reads the device, not the cache: damage behind a cached page is reported, the
/// cache's hit and miss counters do not move, and the cached copy is dropped, so the next
/// ordinary read reads the device and fails closed.
#[test]
fn a_scrub_reads_the_device_not_the_cache() {
    let _serial = serial();
    let mut device = formatted_fault_device(&DISK);
    let mut volume = Volume::mount(device.clone(), MountOptions::default()).unwrap();
    let mut model = Model::genesis();
    let step = Step::Commit(vec![
        Op::PutObject {
            dataset: 1,
            object: 1,
            len: 100,
        },
        Op::Secure { key: 3, len: 50 },
    ]);
    run_step(&mut volume, &step, &mut model).unwrap();
    assert_eq!(read_model(&mut volume).unwrap(), model);
    let security = volume.roots().security.page;
    assert!(volume.is_cached(security));
    check_scrub(&mut volume).unwrap();

    let good = read_page(&mut device, security);
    let bad = flip(&mut device.clone(), &good, 0);
    write_page(&mut device, security, &bad);
    let before = volume.cache_stats();
    let error = volume.scrub().expect_err("the scrub read the cached copy");
    assert_eq!(error, SlateError::Corrupt(Corruption::PageChecksum));
    let after = volume.cache_stats();
    assert_eq!((after.hits, after.misses), (before.hits, before.misses));
    assert_eq!(after.dropped_by_scrub, 1);
    assert!(
        !volume.is_cached(security),
        "the damaged page's copy was kept"
    );
    assert!(!volume.is_poisoned());
    let read = read_model(&mut volume).expect_err("an ordinary read used the dropped copy");
    assert!(
        read.contains(&format!("{:?}", Corruption::PageChecksum)),
        "{read}"
    );
    drop(volume);

    // Administrative recovery's scrub, the same way.
    write_page(&mut device, security, &good);
    let mut inspection = RecoveryInspection::open_for_recovery(device.clone()).unwrap();
    let (directory, security_tree) = (
        inspection.directory().unwrap(),
        inspection.security().unwrap(),
    );
    let mut reader = inspection.reader().unwrap();
    assert_eq!(
        read_trees(directory, security_tree, &mut reader).unwrap(),
        model
    );
    assert!(inspection.scrub().unwrap().is_clean());
    let bad = flip(&mut device.clone(), &good, 0);
    write_page(&mut device, security, &bad);
    assert_eq!(
        inspection.scrub().map(|_| ()),
        Err(SlateError::Corrupt(Corruption::PageChecksum))
    );
}

// ---------------------------------------------------------------------------------------
// Coherence across commits.

/// Commits that rewrite the same objects and payload pages on a small volume, so retired
/// pages are reused within two generations, with every generation read back in full
/// between commits. Returns the first failure.
fn churn(cache_bytes: usize, faults: Option<CacheFault>) -> Result<Volume<FaultDevice>, String> {
    let disk = Disk::new(4096, 4096, 512);
    let mut volume = Volume::mount_with_faults(
        formatted_fault_device(&disk),
        MountOptions::default(),
        VolumeFaults {
            cache: faults,
            cache_bytes: Some(cache_bytes),
            ..VolumeFaults::default()
        },
    )
    .map_err(|failure| format!("mount: {:?}", failure.error))?;
    let mut model = Model::genesis();
    let mut rng = Rng(SEED + 3);
    for commit in 0..24 {
        let mut ops = Vec::new();
        for _ in 0..12 {
            ops.push(Op::PutObject {
                dataset: 1,
                object: rng.below(60) as u64,
                len: 200 + rng.below(300),
            });
        }
        for _ in 0..3 {
            ops.push(Op::WriteExtent {
                dataset: 1,
                object: 7,
                index: rng.below(6) as u64,
            });
        }
        ops.push(Op::Secure {
            key: rng.below(20) as u64,
            len: 100,
        });
        run_step(&mut volume, &Step::Commit(ops), &mut model)
            .map_err(|error| format!("seed {:#x} commit {commit}: {error:?}", SEED + 3))?;
        let read = read_model(&mut volume)
            .map_err(|error| format!("seed {:#x} read {commit}: {error}", SEED + 3))?;
        if read != model {
            return Err(format!(
                "seed {:#x} read {commit}: contents differ",
                SEED + 3
            ));
        }
    }
    Ok(volume)
}

#[test]
fn a_page_replaced_by_a_commit_is_never_served_from_the_cache() {
    let _serial = serial();
    for cache_bytes in [PAGE_SIZE, 8 * PAGE_SIZE, DEFAULT_CACHE_BYTES] {
        let mut volume = churn(cache_bytes, None).unwrap_or_else(|failure| panic!("{failure}"));
        let stats = volume.cache_stats();
        eprintln!("churn, cache {cache_bytes} B: {stats:?}");
        assert!(stats.peak_bytes <= cache_bytes);
        assert_eq!(
            stats.stale_entries, 0,
            "a write did not invalidate: {stats:?}"
        );
        assert!(stats.hits > 0);
        if cache_bytes == DEFAULT_CACHE_BYTES {
            // Pages were retired, reused and rewritten while cached.
            assert!(stats.invalidations > 0, "{stats:?}");
            assert_eq!(stats.evictions, 0);
        } else {
            assert!(stats.evictions > 0);
        }
        check_scrub(&mut volume).unwrap();
    }
}

#[test]
fn negative_control_a_cache_that_keeps_a_page_across_a_commit_fails_the_coherence_check() {
    let _serial = serial();
    let failure = churn(DEFAULT_CACHE_BYTES, Some(CacheFault::KeepAcrossWrite))
        .expect_err("the control kept replaced pages and nothing noticed");
    eprintln!("control failed as expected: {failure}");
    // The kept copy is an older, intact node of the reused page: its own CRC passes and the
    // parent's reference refuses it, on a read of the generation (deterministic seed).
    assert!(
        failure.contains(" read ")
            && failure.contains(&format!("Corrupt({:?})", Corruption::ChildChecksum)),
        "{failure}"
    );
}

// ---------------------------------------------------------------------------------------
// The cache's own heap.

/// Valid leaves on pages 4 onwards.
struct Leaves(Vec<Vec<u8>>);

impl PageStore for Leaves {
    fn read_page(&mut self, page: u64, buffer: &mut [u8]) -> Result<(), SlateError> {
        buffer.copy_from_slice(&self.0[(page - FIRST_TREE_PAGE) as usize]);
        Ok(())
    }

    fn write_page(&mut self, _page: u64, _buffer: &[u8]) -> Result<(), SlateError> {
        Err(SlateError::Unsupported)
    }
}

/// The page budget counts page bytes; the index beside them (two ordered maps) is measured
/// here, at the default budget full, against the section 9 remainder it is charged to.
#[test]
fn the_cache_index_costs_little_beside_its_pages() {
    let _serial = serial();
    let capacity = DEFAULT_CACHE_BYTES / PAGE_SIZE;
    let expect = NodeExpectation {
        tree: TreeId::Security,
        owner: 0,
        level: None,
    };
    let mut refs = Vec::new();
    let mut pages = Vec::new();
    for index in 0..2 * capacity as u64 {
        let body = NodeBody::Leaf(vec![Record {
            key: vec![0x07, index as u8],
            value: Vec::new(),
        }]);
        let (bytes, at) =
            encode_node(TreeId::Security, 0, FIRST_TREE_PAGE + index, 1, 0, &body).unwrap();
        pages.push(bytes);
        refs.push(at);
    }
    let mut buffer = vec![0u8; PAGE_SIZE];
    let base = start_measuring();
    let mut cache = PageCache::new(Leaves(pages), DEFAULT_CACHE_BYTES);
    // Twice the capacity: full, then every entry evicted once.
    for at in &refs {
        cache.read_node(*at, &expect, &mut buffer).unwrap();
    }
    let held = CURRENT.load(Ordering::Relaxed) - base;
    let peak = peak_since(base);
    let stats = cache.stats();
    assert_eq!(stats.resident_bytes, DEFAULT_CACHE_BYTES);
    assert_eq!(stats.evictions, capacity as u64);
    let index = held - stats.resident_bytes;
    eprintln!(
        "cache of {capacity} pages: {held} B held ({index} B index, {} B per entry), peak {peak} B",
        index / capacity
    );
    assert!(
        peak <= held + PAGE_SIZE,
        "an eviction allocated a second frame"
    );
    // Pinned: the index is charged outside the 4 MiB page budget, so it may not grow
    // unnoticed (measured 125 B per entry when this was written).
    assert!(
        index / capacity <= 160,
        "{} B of index per entry",
        index / capacity
    );
    assert!(index <= SERVICE_REST_BYTES / 8);
}

// ---------------------------------------------------------------------------------------
// Configuration and counters.

#[test]
fn the_default_cache_is_four_mebibytes_and_a_budget_under_one_page_is_off() {
    let _serial = serial();
    let device = formatted_fault_device(&DISK);
    let volume = Volume::mount(device.clone(), MountOptions::default()).unwrap();
    assert_eq!(volume.cache_stats().budget_bytes, 4 * 1024 * 1024);
    // Mount filled it with what it validated.
    assert!(volume.cache_stats().resident_bytes > 0);
    drop(volume);
    let volume = Volume::mount_with_cache(device.clone(), MountOptions::default(), 4095).unwrap();
    let stats = volume.cache_stats();
    assert_eq!((stats.budget_bytes, stats.resident_bytes), (0, 0));
    // Reopen keeps the budget.
    let volume = Volume::mount_with_cache(device, MountOptions::default(), 3 * PAGE_SIZE)
        .unwrap()
        .reopen()
        .unwrap();
    assert_eq!(volume.cache_stats().budget_bytes, 3 * PAGE_SIZE);
}
