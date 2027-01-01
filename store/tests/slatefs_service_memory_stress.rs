//! The SlateFS storage service's worst-case heap at full capacity, on the host (#719, parts 1
//! to 5; part 6, the same workload in QEMU on the bare-metal allocator, needs the wiring slice
//! and is designed in `docs/SLATEFS-CORE.md`, the #719 entry). `slatefs_service_memory.rs` is
//! the representative workload; this is the stress: the five conditions below are each reached
//! for real and proved by the engine's own counters, alone and all at once.
//!
//! 1. **A full page cache**: every directory page of a volume with far more metadata than the
//!    4 MiB cache holds is listed through the service; `resident_bytes == budget_bytes` with
//!    evictions.
//! 2. **`MAX_SESSIONS` admitted, each with a durable outcome record**: 1,024 sessions each run
//!    a create through the service; the coordinator counts 1,024, an inquiry finds every
//!    record on the volume, the coordinator's own bound refuses one more, and so does the
//!    service's writer cap (`TooManySessions`). In the "2 sessions" and "all five" runs the
//!    reader table (#725) is then filled too: `MAX_READER_SESSIONS` further sessions each send
//!    an authorised `COMMIT` and are bound as readers, one more is refused (`TooManySessions`),
//!    and the table's growth is measured against the `session_tables` line beside the 1,024
//!    recorded sessions'.
//! 3. **A retirement backlog**: two earlier boots of 1,024 recorded sessions each, so the
//!    measured boot opens with 1,024 records of boot E − 2 waiting for retirement and 1,024 of
//!    E − 1 kept; then this boot's 1,024 sessions are ended with no housekeeping between, so
//!    2,048 records wait (`retiring`), 1,024 of them ended sessions of this boot. In the
//!    combined run 64 of those sessions hold `MAX_TEMPORARIES` temporaries each when they end,
//!    so abandonment and orphan cleanup run under the full cache and both backlogs.
//! 4. **A transaction at the budgets**: 64 operations (`MAX_GROUP_OPERATIONS`) queued at once
//!    holding exactly the service's 64 KiB write payload (`held_payload`), committed as one
//!    transaction of 64 payload pages allocated and 64 freed (`MAX_PAYLOAD_PAGES`); a control
//!    whose writes straddle two pages is cut by the planner at 32 operations (64 pages); a
//!    group whose operations carry 8 mutations each is cut by the metadata budget
//!    (`MAX_METADATA_PAGES`); and the joint group, 64 one-page writes with as many extra
//!    truncates as still fit one transaction (found by bisection, one more cuts it), at both
//!    budgets at once. The service itself never queues more than one operation (it runs
//!    `begin`, `stage`, `commit` and `run` per request), so the groups are built under it, on
//!    the service's own coordinator (`coordinator_mut`, test hooks), with the service's
//!    coordinator options except its outstanding cap: since #731 the service's coordinator
//!    holds one operation at most, so for the groups it is set to the coordinator's default
//!    (`maximum_options`, `set_max_outstanding`) and back after them. These groups are the
//!    coordinator's maximum, NOT the service's configuration: documented headroom.
//! 5. **Churn**: thousands of sessions, 64 at a time, each admitted with a recorded outcome,
//!    ended, retired and acknowledged. Both figures are taken with the cache full and compared
//!    on heap block bytes less the cache's page frames, within a stated margin; free blocks do
//!    not grow past a stated bound, and churn's own high-water mark does not creep.
//!
//! Two workloads are measured and reported apart (owner decision 3, 2026-12-09, #719):
//!
//! - **Service-reachable**: everything driven through `SlateService::serve`, its idle steps and
//!   its session ends, which is all the service as built can produce (one operation a
//!   transaction). Conditions 1, 2, 3 and 5 at once, with condition 4 replaced by the largest
//!   single requests the service accepts (`service_max_requests`); every service call's own
//!   transient is measured and the largest reported.
//! - **Service coordinator maximum** (#731): the largest single operations the service's
//!   coordinator accepts through its engine API under the service's options (one operation
//!   outstanding, eight mutations, data and names within the held cap), alone and in the
//!   combined state (`service_coordinator_maximum`). `TRANSACTION_WORKING_BYTES`'s claim
//!   rests on this workload: each shape's working-memory high must leave a working pin's slack
//!   under the line.
//! - **Maximum coordinator workload**: all five at once, the 64-member groups of condition 4
//!   built on the service's coordinator in the coordinator's larger configuration. The
//!   service's `DIRTY_PLAN_BYTES` was sized for this one; it is documented headroom, not the
//!   service's configuration (owner decision on #731). The coordinator's other maxima measured
//!   for #731 (64 operations of eight 255-byte renames; 1,024 queued operations) are not run
//!   here: their figures are in `docs/SLATEFS-CORE.md`, the #731 entry.
//!
//! Every run, every workload included, must leave the service's `HEADROOM_FLOOR_BYTES` (1 MiB,
//! adopted by the owner 2026-12-09) of the heap above its high-water mark, and in the
//! maximum coordinator workload each group's transient must stay within
//! `GROUP_TRANSIENT_BOUND_BYTES`.
//!
//! **The allocator.** During a measurement every allocation on the test's thread is served by
//! the storage service's own heap, `clean_slate_store::heap::FreeListHeap` (the first-fit
//! free-list `ServiceAllocator` uses in `store/src/bin/userspace.rs`), over a region of
//! exactly `SERVICE_HEAP_BYTES`. Like `ServiceAllocator` this global allocator overrides
//! neither `realloc` nor `alloc_zeroed`, so growth and shrink allocate, copy and free, and the
//! transient double holding is in the peak. Three figures are kept: the bytes the engine asked
//! for (as `slatefs_service_memory.rs` counts them), the heap's blocks in use (each request
//! rounded up to 16 bytes plus a 16-byte header, at least 32), and the high-water mark (the
//! highest byte any block reached above the region's start: with first-fit, the smallest heap
//! this exact sequence of requests fits, fragmentation included). An allocation the heap
//! cannot satisfy is counted as a failure (the service would stop with `AUX_HEAP_EXHAUSTED`)
//! and served from the system allocator so the run can report it; the test then fails.
//! Allocations on other threads (the test harness) and before a measurement (the RAM disks,
//! the test's own tables) go to the system allocator and are not counted.
//!
//! The default run reaches every condition at its cap, alone and together, with 4,096 churn
//! cycles in each churn; `SLATEFS_SERVICE_STRESS=full` makes that 16,384 (see [`Size`]).
//! One test in this binary, so nothing else allocates on the measured thread.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::{Cell, UnsafeCell};
use std::collections::BTreeSet;
use std::io::Write as _;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Instant;

use clean_slate_block::{BlockDevice, BlockDeviceId, BlockGeometry, BlockIoError};
use clean_slate_native_abi::storage_v2::{
    encode_v2_rename, V2Completion, V2Header, V2Op, V2Record, V2Status, V2_COMPLETION_BYTES,
    V2_MAX_DATA_BYTES, V2_MAX_SLICE_BYTES,
};
use clean_slate_service_fixtures::{OBJECT_MAX_BUFFER_PAYLOAD_BYTES, OBJECT_SERVICE_REQUEST_BYTES};
use clean_slate_store::heap::{FreeListHeap, HEAP_ALIGN};
use clean_slate_store::slatefs::{
    alloc_purpose, commit_objects, format, BTree, Begun, Coordinator, CoordinatorOptions,
    DatasetClass, Disposition, MountOptions, Mutation, ObjectError, ObjectKind, RequestTag,
    ResultObject, Scope, SessionId, TreeId, TreeIdentity, Volume, DATA_CHILD_TAG, DIRTY_PLAN_BYTES,
    MAX_GROUP_OPERATIONS, MAX_OUTSTANDING_OPERATIONS, MAX_PAYLOAD_PAGES, MAX_SESSIONS,
    MAX_TEMPORARIES, PAGE_SIZE,
};
use clean_slate_store::slatefs_service::{
    memory_budget, service_format_request, service_options, Attested, CapabilityScopes,
    ServiceNames, SlateService, V2Request, CACHE_INDEX_BYTES_PER_PAGE, HEADROOM_FLOOR_BYTES,
    MAX_READER_SESSIONS, SERVICE_CACHE_BYTES, SERVICE_HEAP_BYTES, SERVICE_HELD_PAYLOAD_BYTES,
    SESSION_TABLE_BYTES_PER_SESSION, TRANSACTION_WORKING_BYTES,
};

// ---------------------------------------------------------------------------------------
// The service's heap, on the host.

/// `FreeListHeap`'s block header: one alignment unit before each allocation, holding the
/// block's size (header included). Private in `heap.rs`; equal to `HEAP_ALIGN` there.
const HEADER: usize = HEAP_ALIGN;
/// The heap's region: the service's whole heap.
const HEAP_REGION_BYTES: usize = SERVICE_HEAP_BYTES;

#[repr(C, align(16))]
struct Region(UnsafeCell<[u8; HEAP_REGION_BYTES]>);
// SAFETY: the region is touched only through `HEAP`, under `LOCK`.
unsafe impl Sync for Region {}
static REGION: Region = Region(UnsafeCell::new([0; HEAP_REGION_BYTES]));

struct HeapCell(UnsafeCell<FreeListHeap>);
// SAFETY: used only under `LOCK`.
unsafe impl Sync for HeapCell {}
static HEAP: HeapCell = HeapCell(UnsafeCell::new(FreeListHeap::empty()));
static LOCK: AtomicBool = AtomicBool::new(false);

/// Bytes the engine asked for, live and at their peak (heap-served allocations only).
static REQUESTED: AtomicUsize = AtomicUsize::new(0);
static REQUESTED_PEAK: AtomicUsize = AtomicUsize::new(0);
/// The peak since the last `start_phase`.
static PHASE_PEAK: AtomicUsize = AtomicUsize::new(0);
/// The peak since the last `start_call`: one service call's, apart from the phases.
static CALL_PEAK: AtomicUsize = AtomicUsize::new(0);
/// Heap blocks in use (headers and rounding included), and their peak.
static BLOCKS: AtomicUsize = AtomicUsize::new(0);
static BLOCKS_PEAK: AtomicUsize = AtomicUsize::new(0);
/// The highest byte above the region's start any block reached.
static HIGH_WATER: AtomicUsize = AtomicUsize::new(0);
/// The same, for blocks allocated since the last `start_phase`.
static PHASE_HIGH_WATER: AtomicUsize = AtomicUsize::new(0);
static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);
/// Requests the heap could not satisfy (served by the system allocator instead), and the
/// size of the first.
static FAILURES: AtomicUsize = AtomicUsize::new(0);
static FIRST_FAILURE: AtomicUsize = AtomicUsize::new(0);

// ---------------------------------------------------------------------------------------
// Who owns each heap block (owner decisions on PR #728: a transaction's memory is measured in
// three categories, each from its owner, not from allocation sizes).
//
// When a block is allocated its owner is recorded in `OWNER_OF`, one byte per 16-byte unit
// of the region, and its requested bytes are added to `OWNED[owner]`; when it is freed they
// are taken off again. The owner comes from markers, never from the size:
// - `Owner::Payload`: the test is building a group member's write data (`payload`), or the
//   service is copying a write request's data (`alloc_purpose::PAYLOAD`): the data the
//   coordinator holds (it moves the buffer in; `held_payload` counts it).
// - `Owner::DirtyPage`, `Owner::CacheFrame`, `Owner::CacheIndex` and `Owner::NodeEncode`: the
//   engine says so through `slatefs::alloc_purpose` (`test-hooks` only), which it sets around
//   exactly those allocations: a dirty page in `StagedStore::write_page`, a frame in
//   `PageCache::insert`, the cache's three index insertions, a node's encode buffer in
//   `encode_node`.
// - `Owner::Other`: anything else, the transaction's working memory among it.
// A transaction's working memory is `Owner::Other` and `Owner::NodeEncode` together; the
// cache's frames and index belong to the cache's own budget lines, not to the transaction.
// Sizes are kept only as cross-checks: every dirty page and cache frame must be exactly
// `PAGE_SIZE` (`MISSIZED` counts any that is not), and page-sized `Owner::Other` blocks are
// counted apart (`OTHER_PAGE_SIZED`) so that a page buffer the markers miss is visible.

/// The owner of a heap block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum Owner {
    Other = 0,
    DirtyPage = 1,
    CacheFrame = 2,
    Payload = 3,
    CacheIndex = 4,
    NodeEncode = 5,
}

const OWNERS: usize = 6;

impl Owner {
    fn from_byte(byte: u8) -> Self {
        match byte {
            1 => Self::DirtyPage,
            2 => Self::CacheFrame,
            3 => Self::Payload,
            4 => Self::CacheIndex,
            5 => Self::NodeEncode,
            _ => Self::Other,
        }
    }

    /// The owner of a block allocated now.
    fn now() -> Self {
        if BUILDING_PAYLOAD.try_with(Cell::get).unwrap_or(false) {
            return Self::Payload;
        }
        match alloc_purpose::current() {
            alloc_purpose::DIRTY_PAGE => Self::DirtyPage,
            alloc_purpose::CACHE_FRAME => Self::CacheFrame,
            alloc_purpose::CACHE_INDEX => Self::CacheIndex,
            alloc_purpose::NODE_ENCODE => Self::NodeEncode,
            alloc_purpose::PAYLOAD => Self::Payload,
            _ => Self::Other,
        }
    }
}

/// One owner byte per `HEAP_ALIGN` unit of the region, at the unit where a block's data
/// starts.
struct OwnerTable(UnsafeCell<[u8; HEAP_REGION_BYTES / HEAP_ALIGN]>);
// SAFETY: used only under `LOCK`.
unsafe impl Sync for OwnerTable {}
static OWNER_OF: OwnerTable = OwnerTable(UnsafeCell::new([0; HEAP_REGION_BYTES / HEAP_ALIGN]));

/// Requested bytes live per owner.
static OWNED: [AtomicUsize; OWNERS] = [const { AtomicUsize::new(0) }; OWNERS];
/// Requested bytes live in `PAGE_SIZE` blocks owned by `Owner::Other`.
static OTHER_PAGE_SIZED: AtomicUsize = AtomicUsize::new(0);
/// Dirty pages and cache frames allocated with a size other than `PAGE_SIZE` (must stay 0).
static MISSIZED: AtomicUsize = AtomicUsize::new(0);
/// The highest dirty-page, payload and working-memory bytes (owned, absolute) since the last
/// `start_phase`, whenever they occurred, not only at the phase's peak.
static PHASE_MAX: [AtomicUsize; 3] = [const { AtomicUsize::new(0) }; 3];

/// What each owner holds: requested bytes live. The owners partition the live bytes, so
/// `total` is the live figure at the same instant.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Owned {
    other: usize,
    dirty: usize,
    cache: usize,
    payload: usize,
    cache_index: usize,
    node_encode: usize,
    other_page_sized: usize,
}

impl Owned {
    const ZERO: Self = Self {
        other: 0,
        dirty: 0,
        cache: 0,
        payload: 0,
        cache_index: 0,
        node_encode: 0,
        other_page_sized: 0,
    };

    fn load() -> Self {
        let owned = |owner: Owner| OWNED[owner as usize].load(Ordering::Relaxed);
        Self {
            other: owned(Owner::Other),
            dirty: owned(Owner::DirtyPage),
            cache: owned(Owner::CacheFrame),
            payload: owned(Owner::Payload),
            cache_index: owned(Owner::CacheIndex),
            node_encode: owned(Owner::NodeEncode),
            other_page_sized: OTHER_PAGE_SIZED.load(Ordering::Relaxed),
        }
    }

    /// The live bytes: every owner's.
    fn total(&self) -> usize {
        self.other + self.dirty + self.cache + self.payload + self.cache_index + self.node_encode
    }
}

/// The owners' figures when the phase started and at the phase's peak, taken by the
/// allocator under `LOCK` at the allocation that set each new phase peak: the peak's live
/// bytes are the peak snapshot's `total`, the same instant as its categories.
struct OwnedCell(UnsafeCell<(Owned, Owned)>);
// SAFETY: used only under `LOCK`.
unsafe impl Sync for OwnedCell {}
static PHASE_OWNED: OwnedCell = OwnedCell(UnsafeCell::new((Owned::ZERO, Owned::ZERO)));

/// The owners' figures now.
fn owned_now() -> Owned {
    lock();
    let owned = Owned::load();
    unlock();
    owned
}

/// The owners' figures at the phase's start and at its peak.
fn phase_owned() -> (Owned, Owned) {
    lock();
    // SAFETY: under `LOCK`.
    let owned = unsafe { *PHASE_OWNED.0.get() };
    unlock();
    owned
}

/// A write's payload: the buffer is the test's, marked `Owner::Payload`.
fn payload(byte: u8, len: usize) -> Vec<u8> {
    BUILDING_PAYLOAD.with(|building| building.set(true));
    let data = vec![byte; len];
    BUILDING_PAYLOAD.with(|building| building.set(false));
    data
}

thread_local! {
    /// Whether this thread's allocations go to the service heap.
    static MEASURED: Cell<bool> = const { Cell::new(false) };
    /// Whether the test is building a write's payload (`payload`).
    static BUILDING_PAYLOAD: Cell<bool> = const { Cell::new(false) };
}

fn measured() -> bool {
    MEASURED.try_with(Cell::get).unwrap_or(false)
}

fn lock() {
    while LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        std::hint::spin_loop();
    }
}

fn unlock() {
    LOCK.store(false, Ordering::Release);
}

fn region_start() -> usize {
    REGION.0.get() as usize
}

fn in_region(pointer: *mut u8) -> bool {
    let at = pointer as usize;
    at >= region_start() && at < region_start() + HEAP_REGION_BYTES
}

/// The size `FreeListHeap` keeps in the header before `pointer`.
///
/// # Safety
/// `pointer` must be a live allocation of `HEAP`.
unsafe fn block_size(pointer: *mut u8) -> usize {
    // SAFETY: the heap writes the block's size `HEADER` bytes before every allocation.
    unsafe { (pointer.sub(HEADER) as *const usize).read() }
}

struct ServiceHeap;

// SAFETY: allocations are served by `FreeListHeap` (whose contract the service binary relies
// on) or by `System`, and each is freed by the one that served it, told apart by address.
// `realloc` and `alloc_zeroed` are the trait's defaults, as in `ServiceAllocator`.
unsafe impl GlobalAlloc for ServiceHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if !measured() {
            // SAFETY: the caller's contract is passed through.
            return unsafe { System.alloc(layout) };
        }
        lock();
        // SAFETY: under `LOCK`.
        let heap = unsafe { &mut *HEAP.0.get() };
        let served = heap.allocate(layout).map(|block| block.as_ptr());
        if let Some(pointer) = served {
            // SAFETY: `pointer` was just allocated by the heap.
            let size = unsafe { block_size(pointer) };
            let blocks = BLOCKS.fetch_add(size, Ordering::Relaxed) + size;
            BLOCKS_PEAK.fetch_max(blocks, Ordering::Relaxed);
            let end = pointer as usize - HEADER + size - region_start();
            HIGH_WATER.fetch_max(end, Ordering::Relaxed);
            PHASE_HIGH_WATER.fetch_max(end, Ordering::Relaxed);
            let owner = Owner::now();
            // SAFETY: under `LOCK`; `pointer` is in the region and `HEAP_ALIGN`-aligned.
            unsafe {
                (*OWNER_OF.0.get())[(pointer as usize - region_start()) / HEAP_ALIGN] = owner as u8;
            }
            OWNED[owner as usize].fetch_add(layout.size(), Ordering::Relaxed);
            match owner {
                Owner::Other if layout.size() == PAGE_SIZE => {
                    OTHER_PAGE_SIZED.fetch_add(layout.size(), Ordering::Relaxed);
                }
                Owner::DirtyPage | Owner::CacheFrame if layout.size() != PAGE_SIZE => {
                    MISSIZED.fetch_add(1, Ordering::Relaxed);
                }
                _ => {}
            }
            // The categories' own highest figures in the phase: a category grows only when
            // one of its blocks is allocated, so taking the maximum here sees every high.
            match owner {
                Owner::DirtyPage => PHASE_MAX[0].fetch_max(
                    OWNED[Owner::DirtyPage as usize].load(Ordering::Relaxed),
                    Ordering::Relaxed,
                ),
                Owner::Payload => PHASE_MAX[1].fetch_max(
                    OWNED[Owner::Payload as usize].load(Ordering::Relaxed),
                    Ordering::Relaxed,
                ),
                Owner::Other | Owner::NodeEncode => PHASE_MAX[2].fetch_max(
                    OWNED[Owner::Other as usize].load(Ordering::Relaxed)
                        + OWNED[Owner::NodeEncode as usize].load(Ordering::Relaxed),
                    Ordering::Relaxed,
                ),
                Owner::CacheFrame | Owner::CacheIndex => 0,
            };
            let live = REQUESTED.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            REQUESTED_PEAK.fetch_max(live, Ordering::Relaxed);
            if PHASE_PEAK.fetch_max(live, Ordering::Relaxed) < live {
                // SAFETY: under `LOCK`.
                unsafe { (*PHASE_OWNED.0.get()).1 = Owned::load() };
            }
            CALL_PEAK.fetch_max(live, Ordering::Relaxed);
            ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        }
        unlock();
        match served {
            Some(pointer) => pointer,
            None => {
                if FAILURES.fetch_add(1, Ordering::Relaxed) == 0 {
                    FIRST_FAILURE.store(layout.size(), Ordering::Relaxed);
                }
                // SAFETY: the caller's contract is passed through.
                unsafe { System.alloc(layout) }
            }
        }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        if !in_region(pointer) {
            // SAFETY: not the heap's, so the system allocator's; the contract is passed on.
            unsafe { System.dealloc(pointer, layout) };
            return;
        }
        lock();
        // SAFETY: a live allocation of the heap, under `LOCK`.
        let owner = unsafe {
            let size = block_size(pointer);
            (*HEAP.0.get()).free(std::ptr::NonNull::new_unchecked(pointer));
            BLOCKS.fetch_sub(size, Ordering::Relaxed);
            Owner::from_byte((*OWNER_OF.0.get())[(pointer as usize - region_start()) / HEAP_ALIGN])
        };
        OWNED[owner as usize].fetch_sub(layout.size(), Ordering::Relaxed);
        if owner == Owner::Other && layout.size() == PAGE_SIZE {
            OTHER_PAGE_SIZED.fetch_sub(layout.size(), Ordering::Relaxed);
        }
        REQUESTED.fetch_sub(layout.size(), Ordering::Relaxed);
        unlock();
    }
}

#[global_allocator]
static ALLOCATOR: ServiceHeap = ServiceHeap;

/// What the heap shows now.
#[derive(Clone, Copy, Debug, Default)]
struct HeapNow {
    requested: usize,
    blocks: usize,
    free_blocks: usize,
}

fn heap_now() -> HeapNow {
    lock();
    // SAFETY: under `LOCK`.
    let free_blocks = unsafe { (*HEAP.0.get()).free_blocks() };
    let now = HeapNow {
        requested: REQUESTED.load(Ordering::Relaxed),
        blocks: BLOCKS.load(Ordering::Relaxed),
        free_blocks,
    };
    unlock();
    now
}

/// A fresh service heap over the whole region; nothing of the last may be live.
fn reset_heap() {
    lock();
    assert_eq!(
        BLOCKS.load(Ordering::Relaxed),
        0,
        "the last measurement left blocks"
    );
    // SAFETY: under `LOCK`, with nothing allocated in the region.
    unsafe {
        let heap = &mut *HEAP.0.get();
        *heap = FreeListHeap::empty();
        heap.init(REGION.0.get().cast::<u8>(), HEAP_REGION_BYTES);
    }
    for counter in [
        &REQUESTED,
        &REQUESTED_PEAK,
        &PHASE_PEAK,
        &CALL_PEAK,
        &BLOCKS_PEAK,
        &HIGH_WATER,
        &PHASE_HIGH_WATER,
        &ALLOCATIONS,
        &FAILURES,
        &FIRST_FAILURE,
    ] {
        counter.store(0, Ordering::Relaxed);
    }
    assert_eq!(
        Owned::load(),
        Owned::default(),
        "the last measurement left owned bytes"
    );
    unlock();
}

/// Restarts the phase peak (at the bytes live now) and the phase high-water mark (at 0), and
/// takes the owners' figures at the start (also the peak's until a new peak).
fn start_phase() {
    lock();
    PHASE_PEAK.store(REQUESTED.load(Ordering::Relaxed), Ordering::Relaxed);
    PHASE_HIGH_WATER.store(0, Ordering::Relaxed);
    let owned = Owned::load();
    // SAFETY: under `LOCK`.
    unsafe { *PHASE_OWNED.0.get() = (owned, owned) };
    PHASE_MAX[0].store(owned.dirty, Ordering::Relaxed);
    PHASE_MAX[1].store(owned.payload, Ordering::Relaxed);
    PHASE_MAX[2].store(owned.other + owned.node_encode, Ordering::Relaxed);
    unlock();
}

fn phase_peak() -> usize {
    PHASE_PEAK.load(Ordering::Relaxed)
}

/// Restarts the call peak at the bytes live now, and returns them.
fn start_call() -> usize {
    let live = REQUESTED.load(Ordering::Relaxed);
    CALL_PEAK.store(live, Ordering::Relaxed);
    live
}

/// What the call started at `before` added at its peak.
fn call_transient(before: usize) -> usize {
    CALL_PEAK.load(Ordering::Relaxed) - before
}

/// Runs `f` with this thread's allocations served by the service heap.
fn on_service_heap<T>(f: impl FnOnce() -> T) -> T {
    MEASURED.with(|m| m.set(true));
    let value = f();
    MEASURED.with(|m| m.set(false));
    value
}

// ---------------------------------------------------------------------------------------
// The disk and the scopes.

/// A RAM disk that allocates only when made (or cloned, before a measurement).
#[derive(Clone)]
struct Ram {
    bytes: Vec<u8>,
    geometry: BlockGeometry,
}

impl Ram {
    fn new(pages: u64) -> Self {
        let sectors = pages * 8;
        Self {
            bytes: vec![0; (sectors * 512) as usize],
            geometry: BlockGeometry::new(BlockDeviceId::new(719), 512, sectors, 8, false).unwrap(),
        }
    }
}

impl BlockDevice for Ram {
    fn geometry(&self) -> BlockGeometry {
        self.geometry
    }

    fn read_blocks(
        &mut self,
        lba: u64,
        blocks: u32,
        buffer: &mut [u8],
    ) -> Result<(), BlockIoError> {
        self.geometry.validate_read(lba, blocks, buffer.len())?;
        let at = lba as usize * 512;
        buffer.copy_from_slice(&self.bytes[at..at + buffer.len()]);
        Ok(())
    }

    fn write_blocks(&mut self, lba: u64, blocks: u32, buffer: &[u8]) -> Result<(), BlockIoError> {
        self.geometry.validate_write(lba, blocks, buffer.len())?;
        let at = lba as usize * 512;
        self.bytes[at..at + buffer.len()].copy_from_slice(buffer);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), BlockIoError> {
        Ok(())
    }
}

/// One capability reaching the home folder. A fixed-size table: it never allocates.
#[derive(Clone, Copy)]
struct Scopes(u64, Scope);

impl CapabilityScopes for Scopes {
    fn scope(&mut self, capability: u64, _: u64, _: u64, _: u64) -> Option<Scope> {
        (capability == self.0).then_some(self.1)
    }
}

type Service = SlateService<Ram, Scopes>;

const CAP: u64 = 0x7190_0001;
/// 64 MiB: the full abandonment reserve (#717) and room for the metadata.
const PAGES: u64 = 16_384;
/// Files made in the home folder before anything is measured, with long names: their
/// directory pages are more than the 1,024 the cache holds.
const POPULATION: usize = 16_000;
/// Population names: this prefix and a six-figure number.
const LONG_PREFIX: &str =
    "a-long-name-so-that-few-fit-a-directory-page-and-the-folder-spans-many-pages-";
const POPULATION_BATCH: usize = 250;
/// The operations of a group, each with its own session.
const GROUP: usize = MAX_GROUP_OPERATIONS;
/// Each operation's write in the group: 64 of them are exactly the held-payload cap.
const GROUP_WRITE_BYTES: usize = SERVICE_HELD_PAYLOAD_BYTES / GROUP;
/// Mutations per operation in the metadata group (`MAX_OPERATION_MUTATIONS`).
const METADATA_MUTATIONS: usize = 8;
/// Sessions per churn batch.
const CHURN_BATCH: usize = 64;
/// How far heap block bytes outside the cache's page frames may rise over a churn, both
/// figures taken with the cache full: 4,096 cycles leaking one smallest block (32 B) each
/// would add 131,072 B.
const CHURN_BLOCK_MARGIN_BYTES: usize = 4 * 1024;
/// How many more free blocks the heap may hold after a churn than before it.
const CHURN_FREE_BLOCK_MARGIN: usize = 16;
/// How far churn's own high-water mark may rise from its first quarter to its end.
const CREEP_MARGIN_BYTES: usize = 4 * 1024;
/// The most a group may add to live memory while it is staged and run, the cache full
/// before it: `memory_budget`'s three transaction lines, the dirty plan, the held payload and
/// the transaction working memory (the group's operations, decoded nodes, planner sets,
/// scratch and completions): 1,572,864 B. Kept as the aggregate check; with the 192 KiB line it
/// no longer catches one more copy of the held payload on its own (the joint group's transient
/// is 1,485,447 B), so each category is also checked against its own line (`Categories`).
const GROUP_TRANSIENT_BOUND_BYTES: usize =
    DIRTY_PLAN_BYTES + SERVICE_HELD_PAYLOAD_BYTES + TRANSACTION_WORKING_BYTES;
/// The bound on one reader-table entry (#725): a 16-byte binding in an ordered map's nodes.
/// MEASURED about 35 B (the map's nodes at 1,024 entries, nearly sequential keys); 48 allowed.
const READER_BINDING_BYTES_MAX: usize = 48;
/// What the `session_tables` line must keep to spare with the session structures at 1,024
/// recorded sessions and a full reader table (owner decision on #725, 2026-12-09: the reader
/// table is covered inside that line, by measurement, with at least this much left).
const SESSION_TABLES_SPARE_MIN_BYTES: usize = 16 * 1024;

const STRESS_ENV: &str = "SLATEFS_SERVICE_STRESS";

/// The coordinator's maximum configuration on the service's other bounds: the service's
/// options with the coordinator's default outstanding cap (`MAX_OUTSTANDING_OPERATIONS`,
/// one operation per admitted session) in place of the service's one (#731). The
/// 64-member groups (condition 4, the maximum coordinator workload) need it: they are the
/// coordinator's maximum, NOT the service's configuration, and are kept as documented
/// headroom until group commit is wired into the service (owner decision on #731,
/// 2026-12-09).
fn maximum_options() -> CoordinatorOptions {
    CoordinatorOptions {
        max_outstanding: MAX_OUTSTANDING_OPERATIONS,
        ..service_options()
    }
}

#[derive(Clone, Copy, Debug)]
struct Size {
    /// Admit-and-end cycles of the churn, alone and in the combined run.
    churn_cycles: usize,
    full: bool,
}

impl Size {
    fn from_env() -> Self {
        let full = std::env::var(STRESS_ENV).is_ok_and(|value| value == "full");
        Self {
            churn_cycles: if full { 16_384 } else { 4_096 },
            full,
        }
    }
}

// ---------------------------------------------------------------------------------------
// The volume, made before anything is measured.

#[derive(Clone, Copy, Debug)]
struct File {
    id: u64,
    epoch: u64,
}

struct Fixture {
    /// The volume after population, boot epoch 0.
    plain: Ram,
    /// After two earlier boots of `MAX_SESSIONS` recorded sessions each.
    backlog: Ram,
    home: File,
    scope: Scope,
    population: Vec<File>,
    /// The files the groups write, each holding one page: spread over the namespace.
    targets: Vec<File>,
}

fn name(buffer: &mut Vec<u8>, prefix: &str, n: usize) {
    buffer.clear();
    write!(buffer, "{prefix}{n:06}").unwrap();
}

/// The populated volume; then two boots of `MAX_SESSIONS` sessions each with a create
/// recorded, built on the coordinator in groups of 64 (setup, not measured: the service runs
/// one request a commit, which would take 2,048 commits to build the same records).
fn fixture() -> Fixture {
    let mut device = Ram::new(PAGES);
    format(
        &mut device,
        &service_format_request(512, PAGES, *b"service-stress!!"),
    )
    .unwrap();
    let mut volume = Volume::mount(device, MountOptions::default()).unwrap();
    let (home, _) = commit_objects(&mut volume, &ServiceNames, |w| {
        let root = w.create_dataset(DatasetClass::User, 1)?;
        w.create(
            &Scope::dataset(root.dataset),
            root.id,
            b"home",
            ObjectKind::Folder,
            None,
        )
    })
    .unwrap();
    let scope = Scope::folder(home.dataset, home.id, home.epoch);
    let mut population = Vec::with_capacity(POPULATION);
    let mut buffer = Vec::with_capacity(32);
    for batch in 0..POPULATION / POPULATION_BATCH {
        let (made, _) = commit_objects(&mut volume, &ServiceNames, |w| {
            let mut made = Vec::with_capacity(POPULATION_BATCH);
            for i in 0..POPULATION_BATCH {
                name(&mut buffer, LONG_PREFIX, batch * POPULATION_BATCH + i);
                let file = w.create(&scope, home.id, &buffer, ObjectKind::File, None)?;
                made.push(File {
                    id: file.id,
                    epoch: file.epoch,
                });
            }
            Ok(made)
        })
        .unwrap();
        population.extend(made);
    }
    // One page in each target, spread evenly over the population (and so over the directory
    // and data trees); odd indices, as the stride is even.
    let stride = POPULATION / GROUP;
    assert_eq!(stride % 2, 0);
    let targets: Vec<File> = (0..GROUP).map(|i| population[i * stride + 1]).collect();
    let page = vec![0x5A; PAGE_SIZE];
    commit_objects(&mut volume, &ServiceNames, |w| {
        for target in &targets {
            w.write_at(&scope, target.id, target.epoch, 0, &page, None)?;
        }
        Ok(())
    })
    .unwrap();
    let plain = volume.into_device();

    let mut device = plain.clone();
    for boot in 0..2 {
        let volume = Volume::mount(device, MountOptions::default()).unwrap();
        // The service's options with the coordinator's own outstanding cap: these boots
        // queue 64 operations at a time, which the service's configuration does not allow.
        let mut coordinator =
            Coordinator::start_boot(volume, ServiceNames, maximum_options()).unwrap();
        let epoch = coordinator.boot_epoch();
        for chunk in 0..MAX_SESSIONS / GROUP {
            for i in 0..GROUP {
                let n = chunk * GROUP + i;
                let session = SessionId::new(epoch, 1 + n as u64);
                coordinator.admit(session).unwrap();
                let Begun::Operation(operation) =
                    coordinator.begin(session, 1, RequestTag(n as u64)).unwrap()
                else {
                    panic!("a fresh session's first request");
                };
                name(&mut buffer, if boot == 0 { "a" } else { "b" }, n);
                coordinator
                    .stage(
                        operation,
                        Mutation::Create {
                            scope,
                            folder: home.id,
                            name: buffer.clone(),
                            kind: ObjectKind::File,
                            expected_revision: None,
                        },
                    )
                    .unwrap();
                coordinator.commit(operation).unwrap();
            }
            let done = coordinator.run().unwrap();
            assert_eq!(done.len(), GROUP);
            assert!(done.iter().all(
                |c| matches!(&c.disposition, Disposition::Durable(o) if o.failure().is_none())
            ));
        }
        assert_eq!(coordinator.sessions_counted(), MAX_SESSIONS);
        device = coordinator.into_parts().0.into_device();
    }
    Fixture {
        plain,
        backlog: device,
        home: File {
            id: home.id,
            epoch: home.epoch,
        },
        scope,
        population,
        targets,
    }
}

// ---------------------------------------------------------------------------------------
// Driving the service.

/// A call into the service.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Call {
    #[default]
    None,
    Serve(V2Op),
    Idle,
    End,
}

/// The service call that added the most to live memory at its peak in a run.
#[derive(Clone, Copy, Debug, Default)]
struct LargestCall {
    transient: usize,
    call: Call,
    /// Live bytes before it, and the cache's resident page bytes then (a call that starts
    /// with the cache below full may grow it, and that growth is in its transient).
    before: usize,
    cache_before: usize,
}

/// The service and what a real instance keeps beside it: the request frame, the kernel's
/// staging copy of a request's input and the completion buffer (`memory_budget`'s `ipc`),
/// allocated inside the measurement.
struct Rig {
    service: Service,
    frame: Vec<u8>,
    staging: Vec<u8>,
    out: Vec<u8>,
    home: File,
    /// A name buffer that never grows.
    name: Vec<u8>,
    /// The largest service call so far: every `serve`, idle step and session end.
    largest: LargestCall,
    /// The last call's transient.
    last: usize,
}

impl Rig {
    fn start(device: Ram, scopes: Scopes, home: File) -> Self {
        let service = SlateService::start(device, None, scopes);
        assert!(service.is_serving());
        Self {
            service,
            frame: vec![0; OBJECT_SERVICE_REQUEST_BYTES],
            staging: vec![0; OBJECT_MAX_BUFFER_PAYLOAD_BYTES],
            out: vec![0; V2_MAX_SLICE_BYTES],
            home,
            name: Vec::with_capacity(32),
            largest: LargestCall::default(),
            last: 0,
        }
    }

    /// Runs one service call, keeping it if it is the largest so far.
    fn call<T>(&mut self, call: Call, f: impl FnOnce(&mut Service) -> T) -> T {
        let cache_before = self.coordinator().volume().cache_stats().resident_bytes;
        let before = start_call();
        let value = f(&mut self.service);
        let transient = call_transient(before);
        self.last = transient;
        if transient > self.largest.transient {
            self.largest = LargestCall {
                transient,
                call,
                before,
                cache_before,
            };
        }
        value
    }

    /// Serves one request from `session` (its own holder); the input goes through the
    /// staging buffer as the kernel's copy would.
    fn serve(&mut self, session: u64, header: V2Header, input: &[u8]) -> (V2Status, usize) {
        self.frame[0] = header.op.as_u16() as u8;
        self.staging[..input.len()].copy_from_slice(input);
        let attested = Attested {
            holder: session,
            session,
            capability: CAP,
            rights: 0,
            capacity: V2_MAX_SLICE_BYTES as u64,
            epoch: 0,
        };
        // Moved out and back (no allocation) so that `call` can borrow the rig.
        let staging = std::mem::take(&mut self.staging);
        let mut out = std::mem::take(&mut self.out);
        let written = self.call(Call::Serve(header.op), |service| {
            service.serve(
                &V2Request { header, attested },
                &staging[..input.len()],
                &mut out,
            )
        });
        self.staging = staging;
        self.out = out;
        let completion = V2Completion::decode(&self.out[..written]).unwrap();
        (completion.status, written)
    }

    /// `session`'s first request: a create in home, recorded.
    fn create(&mut self, session: u64, prefix: &str) -> V2Status {
        let mut name = std::mem::take(&mut self.name);
        name.clear();
        write!(name, "{prefix}{session:08}").unwrap();
        let header = V2Header {
            sequence: 1,
            object_id: self.home.id,
            epoch: self.home.epoch,
            input_len: name.len() as u64,
            ..V2Header::new(V2Op::CreateFile)
        };
        let status = self.serve(session, header, &name).0;
        self.name = name;
        status
    }

    /// Lists the whole home folder page by page as `session`; returns the entries listed.
    fn list_home(&mut self, session: u64) -> usize {
        let mut cursor = [0u8; 255];
        let mut cursor_len = 0;
        let mut listed = 0;
        loop {
            let header = V2Header {
                object_id: self.home.id,
                epoch: self.home.epoch,
                arg: 64,
                input_len: cursor_len as u64,
                ..V2Header::new(V2Op::List)
            };
            let input = cursor;
            let (status, written) = self.serve(session, header, &input[..cursor_len]);
            assert_eq!(status, V2Status::Ok);
            if written == V2_COMPLETION_BYTES {
                return listed;
            }
            let mut at = V2_COMPLETION_BYTES;
            while at < written {
                let (record, len) = V2Record::decode(&self.out[at..written]).unwrap();
                cursor[..record.name.len()].copy_from_slice(record.name);
                cursor_len = record.name.len();
                listed += 1;
                at += len;
            }
        }
    }

    fn coordinator(&self) -> &Coordinator<Ram, ServiceNames> {
        self.service.coordinator().unwrap()
    }

    /// Idle steps until the service says there is nothing more to do now.
    fn drain(&mut self) -> usize {
        let mut steps = 0;
        while self.call(Call::Idle, |service| service.idle()) {
            steps += 1;
        }
        steps
    }

    /// Ends kernel session `session` (its own holder).
    fn end(&mut self, session: u64) {
        self.call(Call::End, |service| service.session_ended(session, session));
    }

    fn into_device(self) -> Ram {
        self.service.into_device().unwrap()
    }
}

/// The 1,024 recorded sessions of the measured boot: kernel session numbers `first..`.
fn admit_all(rig: &mut Rig, first: u64, count: usize) {
    for n in 0..count as u64 {
        assert_eq!(rig.create(first + n, "c"), V2Status::Ok, "session {n}");
    }
}

/// Proof of condition 2: the coordinator counts `MAX_SESSIONS`, every one has its record on
/// the volume, the coordinator's own bound refuses one more, and so does the service's
/// holder cap.
fn prove_sessions(rig: &mut Rig, first: u64) {
    let coordinator = rig.service.coordinator_mut().unwrap();
    assert_eq!(coordinator.sessions_counted(), MAX_SESSIONS);
    let epoch = coordinator.boot_epoch();
    for n in 0..MAX_SESSIONS as u64 {
        let outcome = coordinator
            .inquire(SessionId::new(epoch, first + n), 1)
            .unwrap_or_else(|error| panic!("session {n}'s record: {error:?}"));
        assert!(outcome.failure().is_none());
    }
    // The coordinator's own bound (a refused admission changes nothing).
    assert_eq!(
        coordinator.admit(SessionId::new(epoch, first + 2 * MAX_SESSIONS as u64)),
        Err(ObjectError::NoSpace)
    );
    // The service's writer cap, which refuses before the coordinator is asked (#725: the
    // writer table counted on its own; a session that only read is in the reader table).
    assert_eq!(rig.service.writer_bindings(), MAX_SESSIONS);
    assert_eq!(
        rig.create(first + MAX_SESSIONS as u64, "x"),
        V2Status::TooManySessions
    );
}

/// The reader table at its cap (#725): each of `sessions` (`MAX_READER_SESSIONS` numbers no
/// other request has used, or a lister's) sends an authorised `COMMIT`, which binds it as a
/// reader and reads no page; then one more new reader is refused, and the writer table is
/// unchanged.
fn bind_readers(rig: &mut Rig, sessions: impl Iterator<Item = u64>, refused: u64) {
    let writers = rig.service.writer_bindings();
    let mut bound = 0;
    for session in sessions {
        assert_eq!(
            rig.serve(session, V2Header::new(V2Op::Commit), &[]).0,
            V2Status::Ok,
            "reader {session}"
        );
        bound += 1;
    }
    assert_eq!(bound, MAX_READER_SESSIONS);
    assert_eq!(rig.service.reader_bindings(), MAX_READER_SESSIONS);
    assert_eq!(
        rig.serve(refused, V2Header::new(V2Op::Commit), &[]).0,
        V2Status::TooManySessions
    );
    assert_eq!(rig.service.reader_bindings(), MAX_READER_SESSIONS);
    assert_eq!(rig.service.writer_bindings(), writers);
}

/// One group of `MAX_GROUP_OPERATIONS` operations: what it came to.
#[derive(Clone, Copy, Debug, Default)]
struct GroupRun {
    /// Generations the group took, and the members of the first.
    generations: usize,
    first: usize,
    /// `held_payload` with every member queued.
    held: usize,
    /// Live before the group was staged, and the peak until its completions were dropped.
    before: usize,
    peak: usize,
    /// The cache's resident page bytes before the group and after its run.
    cache_before: usize,
    cache_after: usize,
    /// For a group of one generation: the pages that generation newly holds, from the
    /// allocator's counters (used pages gained plus the pages it retired).
    new_pages: Option<u64>,
    /// Its memory at the peak, by owner.
    categories: Categories,
    /// Payload bytes live with every member queued (before `run`), by owner: must equal
    /// `held`, the coordinator's own count.
    payload_queued: usize,
    /// Cache frames by owner before the group and after its run: must equal `cache_before`
    /// and `cache_after`, the cache's own count.
    cache_owned_before: usize,
    cache_owned_after: usize,
    /// Dirty pages and payload by owner once the run returned and its completions were
    /// dropped: both must be 0.
    left: (usize, usize),
}

impl GroupRun {
    fn transient(&self) -> usize {
        self.peak - self.before
    }
}

/// A transaction's memory at its peak (the phase's peak), in the owner decision's three
/// categories and the cache's two lines, each the owner's bytes at the peak less at the
/// phase's start, all from one snapshot taken at the allocation that set the peak; and the
/// three categories' own highest figures in the phase, whenever they occurred.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Categories {
    /// The transient: the snapshot's live bytes at the peak less at the start.
    transient: isize,
    /// Dirty page buffers (`Owner::DirtyPage`): the `dirty_plan` line's.
    pages: isize,
    /// Write payload (`Owner::Payload`): the `held_payload` line's.
    payload: isize,
    /// Working memory measured directly (`Owner::Other` and `Owner::NodeEncode`): the
    /// `transaction_working` line's.
    working: isize,
    /// Of `working`: node encode buffers (`Owner::NodeEncode`).
    node_encode: isize,
    /// Of `working`: page-sized blocks no marker claims (a cross-check: a page buffer the
    /// markers miss would show here; bounded by `UNCLAIMED_PAGE_BLOCKS_MAX`).
    unclaimed_page_sized: isize,
    /// Cache frames (`Owner::CacheFrame`) and the cache's index (`Owner::CacheIndex`): the
    /// cache's lines; negative when the commit evicted entries it had not refilled.
    cache: isize,
    cache_index: isize,
    /// The highest page buffers, payload and working memory at any moment of the phase (less
    /// at the start), for every generation a group took: what the budget lines are checked
    /// against. At least the figures at the peak.
    max_pages: isize,
    max_payload: isize,
    max_working: isize,
}

impl Categories {
    /// From the phase's start and peak snapshots and its maxima.
    fn of_phase() -> Self {
        let (start, peak) = phase_owned();
        let max = |n: usize| PHASE_MAX[n].load(Ordering::Relaxed) as isize;
        let delta = |at: fn(&Owned) -> usize| at(&peak) as isize - at(&start) as isize;
        Self {
            transient: delta(Owned::total),
            pages: delta(|o| o.dirty),
            payload: delta(|o| o.payload),
            working: delta(|o| o.other + o.node_encode),
            node_encode: delta(|o| o.node_encode),
            unclaimed_page_sized: delta(|o| o.other_page_sized),
            cache: delta(|o| o.cache),
            cache_index: delta(|o| o.cache_index),
            max_pages: max(0) - start.dirty as isize,
            max_payload: max(1) - start.payload as isize,
            max_working: max(2) - (start.other + start.node_encode) as isize,
        }
    }

    /// The transient less pages and payload: working memory by difference. By the partition
    /// it is `working + cache + cache_index` exactly (`partition_holds`), so it differs from
    /// `working` by the cache's change at the peak.
    fn working_by_difference(&self) -> isize {
        self.transient - self.pages - self.payload
    }

    /// The owners add up to the transient, from the same snapshot, and the maxima are at
    /// least the figures at the peak.
    fn partition_holds(&self) -> bool {
        self.working_by_difference() == self.working + self.cache + self.cache_index
            && self.max_pages >= self.pages
            && self.max_payload >= self.payload
            && self.max_working >= self.working
    }
}

/// A regression pin: a group's or a request's own measured figures, at its peak and at the
/// highs of its run (memory that rises and is freed before the peak is seen only in the
/// highs). Pins are not budgets (the budget lines are checked separately): they make the test
/// sensitive to changes far smaller than the margins to the lines. They are two-sided: a
/// figure that rises past its slack is a regression; one that falls past it is not a defect
/// but a re-baseline trigger, since a lower figure would silently widen what the pin lets
/// through. The runs are deterministic (identical figures run to run). To re-baseline,
/// re-measure (the test prints every figure in the pins' form), change the measured figures
/// and justify the change in the PR. Never widen a slack to make a run pass.
///
/// PR #730 (#718, bounded outcome-record open; not merged when these were measured) changes
/// the allocation patterns these depend on: it replaces the coordinator's session B-tree
/// sets with reserved vectors (recorded sessions cost 73 B each against 108, and the
/// combined peak moves). Whichever of #728 and #730 merges second must re-measure and
/// re-baseline these pins explicitly in that PR, with the figures and the reason.
#[derive(Clone, Copy, Debug)]
struct Pin {
    what: &'static str,
    /// At the peak.
    transient: isize,
    pages: isize,
    payload: isize,
    working: isize,
    /// The highs of the run (`Categories::max_pages`, `max_working`).
    max_pages: isize,
    max_working: isize,
}

/// How far a pinned transient may move: 16 KiB.
const PIN_TRANSIENT_SLACK: isize = 16 * 1024;
/// How far pinned page buffers (at the peak or the high) may move: 4 pages (5 fail).
const PIN_PAGES_SLACK: isize = 4 * PAGE_SIZE as isize;
/// How far pinned working memory (at the peak or the high) may move: 16 KiB.
const PIN_WORKING_SLACK: isize = 16 * 1024;
/// How far the largest service call's pinned transient may move.
const PIN_CALL_SLACK: usize = 16 * 1024;
/// The most page-sized blocks no marker claims at a transaction's peak (the measured
/// maximum).
const UNCLAIMED_PAGE_BLOCKS_MAX: isize = 4;

impl Pin {
    /// Each pinned figure with its measured value, its slack and its name.
    fn figures(&self, c: &Categories) -> [(isize, isize, isize, &'static str); 5] {
        [
            (
                c.transient,
                self.transient,
                PIN_TRANSIENT_SLACK,
                "transient",
            ),
            (
                c.pages,
                self.pages,
                PIN_PAGES_SLACK,
                "page buffers at the peak",
            ),
            (
                c.working,
                self.working,
                PIN_WORKING_SLACK,
                "working memory at the peak",
            ),
            (
                c.max_pages,
                self.max_pages,
                PIN_PAGES_SLACK,
                "page buffers' high",
            ),
            (
                c.max_working,
                self.max_working,
                PIN_WORKING_SLACK,
                "working memory's high",
            ),
        ]
    }

    /// The figures that rose past this pin (payload: any difference).
    fn exceeded(&self, categories: &Categories) -> Vec<&'static str> {
        let mut rose: Vec<&'static str> = self
            .figures(categories)
            .into_iter()
            .filter(|(measured, pinned, slack, _)| measured > &(pinned + slack))
            .map(|(_, _, _, name)| name)
            .collect();
        if categories.payload != self.payload {
            rose.push("payload");
        }
        rose
    }

    /// The figures that fell below this pin past the slack: a re-baseline trigger.
    fn undershot(&self, categories: &Categories) -> Vec<&'static str> {
        self.figures(categories)
            .into_iter()
            .filter(|(measured, pinned, slack, _)| measured < &(pinned - slack))
            .map(|(_, _, _, name)| name)
            .collect()
    }
}

/// The groups' pins, alone and in the combined run (the maximum coordinator workload), in
/// the order of `Groups::each`: bytes by owner, measured 2026-12-09 in release (identical in
/// two release runs and in debug), and re-baselined after #730 merged (identical in two
/// release runs): only the combined run's transients and the service requests' moved, each
/// by exactly the cache index's change at the peak.
#[rustfmt::skip]
const GROUP_PINS: [Pin; 8] = [
    Pin { what: "alone, one-page", transient: 1_715_682, pages: 659_456, payload: 65_536, working: 96_802, max_pages: 663_552, max_working: 99_755 },
    Pin { what: "alone, straddling", transient: 970_274, pages: 491_520, payload: 32_768, working: 69_602, max_pages: 495_616, max_working: 97_383 },
    Pin { what: "alone, 8 mutations", transient: 4_541_021, pages: 1_089_536, payload: 36_864, working: 152_349, max_pages: 1_105_920, max_working: 164_532 },
    Pin { what: "alone, joint", transient: 2_508_535, pages: 1_257_472, payload: 65_536, working: 171_767, max_pages: 1_261_568, max_working: 171_767 },
    Pin { what: "all five, one-page", transient: 1_052_040, pages: 884_736, payload: 65_536, working: 99_976, max_pages: 888_832, max_working: 99_976 },
    Pin { what: "all five, straddling", transient: 755_542, pages: 598_016, payload: 65_536, working: 90_902, max_pages: 606_208, max_working: 98_067 },
    Pin { what: "all five, 8 mutations", transient: 1_304_525, pages: 1_101_824, payload: 65_536, working: 138_253, max_pages: 1_105_920, max_working: 146_653 },
    Pin { what: "all five, joint", transient: 1_485_383, pages: 1_253_376, payload: 65_536, working: 163_271, max_pages: 1_257_472, max_working: 163_271 },
];

/// The service-reachable workload's largest requests' pins, in the order of
/// `service_max_requests`, measured as `GROUP_PINS`.
#[rustfmt::skip]
const REQUEST_PINS: [Pin; SERVICE_MAX_REQUESTS] = [
    Pin { what: "write 64 KiB, 17 new pages", transient: 225_604, pages: 131_072, payload: 65_536, working: 29_188, max_pages: 135_168, max_working: 106_440 },
    Pin { what: "overwrite 64 KiB, 17 pages", transient: 224_378, pages: 131_072, payload: 65_536, working: 28_506, max_pages: 135_168, max_working: 107_961 },
    Pin { what: "write 64 KiB at 1 GiB", transient: 227_864, pages: 135_168, payload: 65_536, working: 27_352, max_pages: 139_264, max_working: 110_108 },
    Pin { what: "truncate to 0", transient: 80_330, pages: 57_344, payload: 0, working: 23_722, max_pages: 61_440, max_working: 39_864 },
    Pin { what: "create, 255-byte name", transient: 98_211, pages: 73_728, payload: 0, working: 24_675, max_pages: 77_824, max_working: 42_033 },
    Pin { what: "rename, 255-byte names", transient: 91_727, pages: 65_536, payload: 0, working: 25_359, max_pages: 69_632, max_working: 42_612 },
    Pin { what: "remove", transient: 93_897, pages: 69_632, payload: 0, working: 23_977, max_pages: 73_728, max_working: 35_428 },
];

/// The largest service call's transient (a session end in both), pinned two-sided, in the
/// service-reachable run and the combined run, measured as `GROUP_PINS`.
const LARGEST_CALL_PINS: [usize; 2] = [324_997, 342_562];

/// The service coordinator maximum's pins (#731), alone then in the combined state, in the
/// order of `service_coordinator_maximum`: bytes by owner, measured 2026-12-09 in release.
#[rustfmt::skip]
const OPERATION_PINS: [Pin; 2 * SERVICE_OPERATIONS] = [
    Pin { what: "alone, 8 creates", transient: 165_209, pages: 77_824, payload: 0, working: 33_401, max_pages: 77_824, max_working: 44_565 },
    Pin { what: "alone, 8 renames", transient: 189_784, pages: 69_632, payload: 0, working: 36_216, max_pages: 69_632, max_working: 39_324 },
    Pin { what: "alone, write at the cap beside 7 renames", transient: 301_144, pages: 139_264, payload: 61_966, working: 37_002, max_pages: 139_264, max_working: 100_592 },
    Pin { what: "alone, write at the cap beside 7 creates", transient: 298_918, pages: 139_264, payload: 63_751, working: 41_919, max_pages: 143_360, max_working: 101_629 },
    Pin { what: "alone, 8 removes", transient: 195_747, pages: 65_536, payload: 0, working: 38_083, max_pages: 69_632, max_working: 38_431 },
    Pin { what: "alone, 8 truncates to 0", transient: 262_194, pages: 86_016, payload: 0, working: 30_418, max_pages: 90_112, max_working: 33_624 },
    Pin { what: "alone, 64 KiB write and 7 truncates to 0", transient: 405_328, pages: 163_840, payload: 65_536, working: 27_440, max_pages: 163_840, max_working: 101_101 },
    Pin { what: "alone, 8 create-temporaries", transient: 108_176, pages: 40_960, payload: 0, working: 34_256, max_pages: 45_056, max_working: 34_256 },
    Pin { what: "alone, write at the cap into a temporary beside 7 links", transient: 292_164, pages: 147_456, payload: 63_751, working: 38_173, max_pages: 151_552, max_working: 106_148 },
    Pin { what: "alone, 8 create-datasets", transient: 105_374, pages: 49_152, payload: 0, working: 22_718, max_pages: 53_248, max_working: 22_718 },
    Pin { what: "alone, write at the cap beside 7 creates in 7 folders", transient: 293_974, pages: 172_032, payload: 63_751, working: 34_383, max_pages: 176_128, max_working: 103_118 },
    Pin { what: "alone, write at the cap into a fragmented file beside 7 creates in 7 folders", transient: 308_521, pages: 167_936, payload: 63_751, working: 34_914, max_pages: 172_032, max_working: 102_489 },
    Pin { what: "alone, 8 renames between folders", transient: 225_827, pages: 94_208, payload: 0, working: 33_155, max_pages: 94_208, max_working: 36_378 },
    Pin { what: "alone, 8 renames between folders replacing files with data", transient: 208_565, pages: 110_592, payload: 0, working: 33_973, max_pages: 110_592, max_working: 39_759 },
    Pin { what: "alone, 8 removes in 8 folders", transient: 179_820, pages: 98_304, payload: 0, working: 31_276, max_pages: 98_304, max_working: 36_674 },
    Pin { what: "combined, 8 creates", transient: 117_796, pages: 77_824, payload: 0, working: 39_972, max_pages: 81_920, max_working: 45_095 },
    Pin { what: "combined, 8 renames", transient: 112_394, pages: 69_632, payload: 0, working: 42_762, max_pages: 77_824, max_working: 44_735 },
    Pin { what: "combined, write at the cap beside 7 renames", transient: 249_214, pages: 143_360, payload: 61_966, working: 44_624, max_pages: 147_456, max_working: 106_562 },
    Pin { what: "combined, write at the cap beside 7 creates", transient: 251_635, pages: 151_552, payload: 63_751, working: 36_524, max_pages: 155_648, max_working: 108_041 },
    Pin { what: "combined, 8 removes", transient: 115_941, pages: 77_824, payload: 0, working: 38_597, max_pages: 86_016, max_working: 39_065 },
    Pin { what: "combined, 8 truncates to 0", transient: 121_542, pages: 94_208, payload: 0, working: 26_822, max_pages: 98_304, max_working: 33_330 },
    Pin { what: "combined, 64 KiB write and 7 truncates to 0", transient: 267_918, pages: 172_032, payload: 65_536, working: 30_446, max_pages: 176_128, max_working: 102_707 },
    Pin { what: "combined, 8 create-temporaries", transient: 93_088, pages: 61_440, payload: 0, working: 31_840, max_pages: 65_536, max_working: 34_671 },
    Pin { what: "combined, write at the cap into a temporary beside 7 links", transient: 261_127, pages: 159_744, payload: 63_751, working: 37_568, max_pages: 163_840, max_working: 107_826 },
    Pin { what: "combined, 8 create-datasets", transient: 89_682, pages: 65_536, payload: 0, working: 24_530, max_pages: 69_632, max_working: 25_759 },
    Pin { what: "combined, write at the cap beside 7 creates in 7 folders", transient: 274_201, pages: 180_224, payload: 63_751, working: 32_626, max_pages: 184_320, max_working: 105_304 },
    Pin { what: "combined, write at the cap into a fragmented file beside 7 creates in 7 folders", transient: 272_684, pages: 176_128, payload: 63_751, working: 33_253, max_pages: 180_224, max_working: 103_499 },
    Pin { what: "combined, 8 renames between folders", transient: 128_660, pages: 90_112, payload: 0, working: 39_220, max_pages: 98_304, max_working: 39_220 },
    Pin { what: "combined, 8 renames between folders replacing files with data", transient: 149_125, pages: 118_784, payload: 0, working: 32_997, max_pages: 118_784, max_working: 42_905 },
    Pin { what: "combined, 8 removes in 8 folders", transient: 134_447, pages: 106_496, payload: 0, working: 29_423, max_pages: 106_496, max_working: 35_859 },
];

/// The joint group: at the payload budget and as near the metadata budget as one more
/// mutation allows.
#[derive(Clone, Copy, Debug, Default)]
struct Joint {
    /// The measured group, with `extra` truncates besides its 64 writes.
    group: GroupRun,
    extra: usize,
    /// The least number of extra truncates found to cut the group, and the members of the
    /// first generation then.
    cut_at: usize,
    cut_first: usize,
    /// Groups run to find the boundary, and each of them (the measured one last), so that
    /// page buffers and payload are checked for every attempt, not only the measured one.
    attempts: usize,
    tries: [GroupRun; JOINT_TRIES_MAX],
}

/// The most joint groups one search runs (it bisects 0 to 448 extra truncates: 9 or 10
/// tries, then the measured group and any step down).
const JOINT_TRIES_MAX: usize = 16;

impl Joint {
    /// Keeps one attempt.
    fn tried(&mut self, group: GroupRun) {
        self.tries[self.attempts] = group;
        self.attempts += 1;
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct Groups {
    /// 64 in-page 1 KiB overwrites.
    one_page: GroupRun,
    /// 64 1 KiB writes straddling two pages (the payload-budget control).
    straddling: GroupRun,
    /// 64 operations of 8 mutations (the metadata budget).
    metadata: GroupRun,
    /// Both budgets at once.
    joint: Joint,
}

impl Groups {
    /// The four measured groups, named.
    fn each(&self) -> [(&'static str, &GroupRun); 4] {
        [
            ("one-page", &self.one_page),
            ("straddling", &self.straddling),
            ("8 mutations", &self.metadata),
            ("joint", &self.joint.group),
        ]
    }
}

/// Queues one operation per session of `sessions` (each at `sequence`), then runs them on
/// the service's coordinator.
fn run_group(
    rig: &mut Rig,
    sessions: &[u64],
    sequence: u64,
    mutations: &mut dyn FnMut(usize) -> Vec<Mutation>,
) -> GroupRun {
    let cache_before = rig.coordinator().volume().cache_stats().resident_bytes;
    let before = heap_now().requested;
    start_phase();
    let (start, _) = phase_owned();
    let coordinator = rig.service.coordinator_mut().unwrap();
    let counters = coordinator.volume().allocator().counters();
    let epoch = coordinator.boot_epoch();
    for (i, session) in sessions.iter().enumerate() {
        let session = SessionId::new(epoch, *session);
        let Begun::Operation(operation) = coordinator
            .begin(session, sequence, RequestTag(sequence << 32 | i as u64))
            .unwrap()
        else {
            panic!("a group member was not a new operation");
        };
        for mutation in mutations(i) {
            coordinator.stage(operation, mutation).unwrap();
        }
        coordinator.commit(operation).unwrap();
    }
    assert_eq!(coordinator.queued(), GROUP, "MAX_GROUP_OPERATIONS queued");
    let held = coordinator.held_payload();
    let payload_queued = owned_now().payload - start.payload;
    let generation = coordinator.volume().generation();
    let done = coordinator.run().unwrap();
    let categories = Categories::of_phase();
    // The snapshot's transient is the phase peak's (the same instant), and its owners add up.
    assert_eq!(categories.transient as usize, phase_peak() - before);
    assert!(categories.partition_holds(), "{categories:?}");
    assert_eq!(done.len(), GROUP);
    assert_eq!(coordinator.held_payload(), 0);
    // Members by generation, counted in a fixed array: at most one generation a member.
    let mut generations = [(0u64, 0usize); GROUP];
    let mut used = 0;
    for completion in &done {
        let Disposition::Durable(outcome) = &completion.disposition else {
            panic!("{completion:?}");
        };
        assert!(outcome.failure().is_none(), "{completion:?}");
        match generations[..used]
            .iter_mut()
            .find(|(generation, _)| *generation == outcome.generation)
        {
            Some((_, members)) => *members += 1,
            None => {
                generations[used] = (outcome.generation, 1);
                used += 1;
            }
        }
    }
    drop(done);
    generations[..used].sort_unstable();
    let after = coordinator.volume().allocator().counters();
    // One generation published by this run and nothing else: what it newly holds is the
    // used pages it gained plus R(N + 1), the pages it retired.
    let new_pages = (used == 1 && coordinator.volume().generation() == generation + 1).then(|| {
        (after.used + after.retired)
            .checked_sub(counters.used)
            .unwrap()
    });
    let owned = owned_now();
    GroupRun {
        generations: used,
        first: generations[0].1,
        held,
        before,
        peak: phase_peak(),
        cache_before,
        cache_after: rig.coordinator().volume().cache_stats().resident_bytes,
        new_pages,
        categories,
        payload_queued,
        cache_owned_before: start.cache,
        cache_owned_after: owned.cache,
        left: (owned.dirty - start.dirty, owned.payload - start.payload),
    }
}

/// The joint group's mutations for member `i` with `extra` truncates spread over the
/// members: one 1 KiB in-page overwrite of target `i` and up to seven extending truncates.
fn joint_mutations(fixture: &Fixture, i: usize, extra: usize, sequence: u64) -> Vec<Mutation> {
    let scope = fixture.scope;
    let target = fixture.targets[i];
    let population = &fixture.population;
    let stride = population.len() / (GROUP * METADATA_MUTATIONS);
    let truncates = extra / GROUP + usize::from(i < extra % GROUP);
    let mut mutations = Vec::with_capacity(1 + truncates);
    mutations.push(Mutation::Write {
        scope,
        file: target.id,
        epoch: target.epoch,
        offset: 2048,
        data: payload(0xD4, GROUP_WRITE_BYTES),
        expected_revision: None,
    });
    for j in 1..=truncates {
        // Even indices; the targets are odd ones.
        let file = population[(i * METADATA_MUTATIONS + j) * stride / 2 * 2];
        mutations.push(Mutation::Truncate {
            scope,
            file: file.id,
            epoch: file.epoch,
            length: 1 + sequence,
            expected_revision: None,
        });
    }
    mutations
}

/// Condition 4: the groups of `MAX_GROUP_OPERATIONS` from `sessions`, at sequences from
/// `*sequence` on (advanced past the last used). With `refill`, that session lists home
/// before each measured group, so it starts with the cache full and its transient is not
/// the cache filling.
fn groups(
    rig: &mut Rig,
    fixture: &Fixture,
    sessions: &[u64],
    sequence: &mut u64,
    refill: Option<u64>,
) -> Groups {
    // The maximum coordinator workload, NOT the service's configuration (#731): the service's
    // coordinator is reconfigured for 64 outstanding operations for the groups (allocating
    // nothing) and set back to the service's cap after them.
    let coordinator = rig.service.coordinator_mut().unwrap();
    coordinator
        .set_max_outstanding(maximum_options().max_outstanding)
        .unwrap();
    let fill = |rig: &mut Rig| {
        if let Some(reader) = refill {
            rig.list_home(reader);
            prove_cache_full(rig);
        }
    };
    let mut next = || {
        let used = *sequence;
        *sequence += 1;
        used
    };
    let scope = fixture.scope;
    let targets = &fixture.targets;
    let population = &fixture.population;
    // 64 in-page overwrites of 1 KiB, one per target: 64 payload pages allocated and 64 freed
    // (MAX_PAYLOAD_PAGES each way), 64 KiB held.
    fill(rig);
    let one_page = run_group(rig, sessions, next(), &mut |i| {
        vec![Mutation::Write {
            scope,
            file: targets[i].id,
            epoch: targets[i].epoch,
            offset: 1024,
            data: payload(0xA1, GROUP_WRITE_BYTES),
            expected_revision: None,
        }]
    });
    // The control: each 1 KiB write straddles pages 0 and 1, so two payload pages each; the
    // planner refuses the 33rd member (66 pages) and the group takes two transactions.
    fill(rig);
    let straddling = run_group(rig, sessions, next(), &mut |i| {
        vec![Mutation::Write {
            scope,
            file: targets[i].id,
            epoch: targets[i].epoch,
            offset: (PAGE_SIZE - GROUP_WRITE_BYTES / 2) as u64,
            data: payload(0xB2, GROUP_WRITE_BYTES),
            expected_revision: None,
        }]
    });
    // Eight mutations an operation: the 1 KiB write and seven extending truncates of files
    // spread over the namespace (a directory record each), so the metadata budget binds.
    let stride = population.len() / (GROUP * METADATA_MUTATIONS);
    fill(rig);
    let at = next();
    let metadata = run_group(rig, sessions, at, &mut |i| {
        let mut mutations = Vec::with_capacity(METADATA_MUTATIONS);
        mutations.push(Mutation::Write {
            scope,
            file: targets[i].id,
            epoch: targets[i].epoch,
            offset: 0,
            data: payload(0xC3, GROUP_WRITE_BYTES),
            expected_revision: None,
        });
        for j in 1..METADATA_MUTATIONS {
            // Even indices; the targets are odd ones.
            let file = population[(i * METADATA_MUTATIONS + j) * stride / 2 * 2];
            mutations.push(Mutation::Truncate {
                scope,
                file: file.id,
                epoch: file.epoch,
                length: 1 + at,
                expected_revision: None,
            });
        }
        mutations
    });
    // Both budgets: 64 one-page writes (64 payload pages each way) and as many extra
    // truncates as still fit one transaction. The boundary is found by bisection between 0
    // (the one-page group: one generation) and 7 a member (the metadata group: cut); every
    // try is a real group, so it counts in the peak.
    let mut joint = Joint::default();
    let (mut fits, mut cut) = (0, GROUP * (METADATA_MUTATIONS - 1));
    joint.cut_first = metadata.first;
    while cut - fits > 1 {
        let extra = (fits + cut) / 2;
        let at = next();
        let tried = run_group(rig, sessions, at, &mut |i| {
            joint_mutations(fixture, i, extra, at)
        });
        joint.tried(tried);
        if tried.generations == 1 {
            fits = extra;
        } else {
            cut = extra;
            joint.cut_first = tried.first;
        }
    }
    // The measured joint group, from a full cache. The volume moved on during the search,
    // so a cut here steps down one truncate at a time.
    loop {
        fill(rig);
        let at = next();
        let group = run_group(rig, sessions, at, &mut |i| {
            joint_mutations(fixture, i, fits, at)
        });
        joint.tried(group);
        if group.generations == 1 {
            joint.group = group;
            break;
        }
        cut = fits;
        joint.cut_first = group.first;
        fits = fits
            .checked_sub(1)
            .expect("not even the one-page shape fits");
    }
    joint.extra = fits;
    joint.cut_at = cut;
    rig.service
        .coordinator_mut()
        .unwrap()
        .set_max_outstanding(service_options().max_outstanding)
        .unwrap();
    Groups {
        one_page,
        straddling,
        metadata,
        joint,
    }
}

/// Proves the groups reached the budgets.
fn prove_groups(groups: &Groups) {
    let joint = &groups.joint;
    for group in [
        &groups.one_page,
        &groups.straddling,
        &groups.metadata,
        &joint.group,
    ] {
        assert_eq!(group.held, SERVICE_HELD_PAYLOAD_BYTES, "{groups:?}");
    }
    // One transaction of all 64 members, a payload page each way per member.
    assert_eq!(
        (groups.one_page.generations, groups.one_page.first),
        (1, GROUP),
        "{groups:?}"
    );
    assert_eq!(GROUP as u64, MAX_PAYLOAD_PAGES);
    // Two payload pages a member: the planner cut the group at exactly MAX_PAYLOAD_PAGES.
    assert_eq!(
        (
            groups.straddling.generations,
            groups.straddling.first as u64 * 2
        ),
        (2, MAX_PAYLOAD_PAGES),
        "{groups:?}"
    );
    // One payload page a member, cut below 64 members: the metadata budget bound.
    assert!(
        groups.metadata.generations > 1 && groups.metadata.first < GROUP,
        "{groups:?}"
    );
    // The joint group: one transaction of 64 members at 64 payload pages, and one truncate
    // more cut it (the metadata budget, as the payload is the same).
    assert_eq!(
        (joint.group.generations, joint.group.first),
        (1, GROUP),
        "{groups:?}"
    );
    assert_eq!(joint.cut_at, joint.extra + 1, "{groups:?}");
    assert!(joint.cut_first < GROUP, "{groups:?}");
    let new_pages = joint.group.new_pages.expect("one generation");
    assert!(new_pages > MAX_PAYLOAD_PAGES, "{groups:?}");
}

/// One request at the service's limits, served from a full cache.
#[derive(Clone, Copy, Debug)]
struct ServiceMax {
    what: &'static str,
    /// What the request added to live memory at its peak, and live before it.
    transient: usize,
    before: usize,
    /// The pages its one generation newly holds (as `GroupRun::new_pages`).
    new_pages: u64,
    /// Its memory at the peak, by owner. The service's copy of a write's data is marked
    /// (`alloc_purpose::PAYLOAD`), so `payload` must equal `data_len`.
    categories: Categories,
    /// The request's write data length (0 for a request that writes no data).
    data_len: usize,
}

/// The requests the service runs as its largest single transactions.
const SERVICE_MAX_REQUESTS: usize = 7;

/// The service-reachable stand-in for condition 4: the largest requests the service accepts,
/// one operation a transaction, each from `session` (at sequences from `*sequence` on) with
/// the cache listed full by `reader` first. A write carries `V2_MAX_DATA_BYTES` (the held
/// payload's 64 KiB) at an offset that straddles 17 pages, new and then overwritten (17
/// payload pages each way), and again far out (a sparse extent); a truncate frees them; names
/// are the longest the service takes (255 bytes).
fn service_max_requests(
    rig: &mut Rig,
    fixture: &Fixture,
    session: u64,
    sequence: &mut u64,
    reader: u64,
) -> [ServiceMax; SERVICE_MAX_REQUESTS] {
    // Even index, so none of the groups' targets or truncates; untouched in this run.
    let file = fixture.population[2];
    let home = fixture.home;
    let data = vec![0x3C; V2_MAX_DATA_BYTES];
    let from = [b'q'; 255];
    let to = [b'r'; 255];
    let mut rename = [0u8; 4 + 2 * 255];
    let rename_len = encode_v2_rename(&from, &to, &mut rename).unwrap();
    let write = |offset: u64| V2Header {
        object_id: file.id,
        epoch: file.epoch,
        arg: offset,
        input_len: V2_MAX_DATA_BYTES as u64,
        ..V2Header::new(V2Op::WriteAt)
    };
    let child = |op: V2Op, len: usize| V2Header {
        object_id: home.id,
        epoch: home.epoch,
        input_len: len as u64,
        ..V2Header::new(op)
    };
    let requests: [(&'static str, V2Header, &[u8]); SERVICE_MAX_REQUESTS] = [
        ("write 64 KiB, 17 new pages", write(2048), &data),
        ("overwrite 64 KiB, 17 pages", write(2048), &data),
        ("write 64 KiB at 1 GiB", write((1 << 30) + 2048), &data),
        (
            "truncate to 0",
            V2Header {
                object_id: file.id,
                epoch: file.epoch,
                arg: 0,
                ..V2Header::new(V2Op::Truncate)
            },
            &[],
        ),
        ("create, 255-byte name", child(V2Op::CreateFile, 255), &from),
        (
            "rename, 255-byte names",
            V2Header {
                arg: home.id,
                destination_epoch: home.epoch,
                ..child(V2Op::Rename, rename_len)
            },
            &rename[..rename_len],
        ),
        ("remove", child(V2Op::Remove, 255), &to),
    ];
    requests.map(|(what, header, input)| {
        rig.list_home(reader);
        prove_cache_full(rig);
        let volume = rig.coordinator().volume();
        let (counters, generation) = (volume.allocator().counters(), volume.generation());
        let before = heap_now().requested;
        let header = V2Header {
            sequence: *sequence,
            ..header
        };
        *sequence += 1;
        start_phase();
        assert_eq!(rig.serve(session, header, input).0, V2Status::Ok, "{what}");
        let categories = Categories::of_phase();
        assert_eq!(categories.transient as usize, rig.last, "{what}");
        assert!(categories.partition_holds(), "{what}: {categories:?}");
        let volume = rig.coordinator().volume();
        assert_eq!(
            volume.generation(),
            generation + 1,
            "{what}: one transaction"
        );
        let after = volume.allocator().counters();
        ServiceMax {
            what,
            transient: rig.last,
            before,
            new_pages: (after.used + after.retired)
                .checked_sub(counters.used)
                .unwrap(),
            categories,
            data_len: if header.op == V2Op::WriteAt {
                input.len()
            } else {
                0
            },
        }
    })
}

/// One operation at the service coordinator's limits: what it came to.
#[derive(Clone, Copy, Debug, Default)]
struct OperationMax {
    what: &'static str,
    /// What the operation added to live memory at its peak.
    transient: usize,
    /// Its memory at the peak, by owner. The write data the test builds is marked as payload
    /// (`payload`); the names it builds are not, so they are working memory.
    categories: Categories,
    /// The write data and the name bytes (at capacity) staged.
    data: usize,
    names: usize,
    /// `held_payload()` with the operation queued, which must be `data + names` exactly (#731:
    /// the coordinator counts data and names together); and the payload by owner then, which
    /// must be `data` exactly.
    held: usize,
    payload_queued: usize,
    /// For a spread shape: its entries, and the distinct leaves of the dataset's tree they fall
    /// in, read before it ran (0 for the others).
    leaves: (usize, usize),
}

/// The shapes of the service coordinator maximum.
const SERVICE_OPERATIONS: usize = 15;

/// A 255-byte name: `tag`, padding and `n`, built with its exact capacity.
fn long_name(tag: u8, n: usize) -> Vec<u8> {
    let mut name = Vec::with_capacity(255);
    name.resize(255 - 6, tag);
    write!(name, "{n:06}").unwrap();
    name
}

/// The name bytes a mutation carries, at capacity (as the coordinator counts them).
fn name_bytes(mutation: &Mutation) -> usize {
    match mutation {
        Mutation::Create { name, .. }
        | Mutation::Remove { name, .. }
        | Mutation::Link { name, .. } => name.capacity(),
        Mutation::Rename {
            from_name, to_name, ..
        } => from_name.capacity() + to_name.capacity(),
        _ => 0,
    }
}

/// The write data a mutation carries.
fn data_bytes(mutation: &Mutation) -> usize {
    match mutation {
        Mutation::Write { data, .. } => data.len(),
        _ => 0,
    }
}

/// One operation of `session` at `*sequence` (advanced) on the service's coordinator,
/// unmeasured; its result object.
fn operation(
    rig: &mut Rig,
    session: u64,
    sequence: &mut u64,
    mutations: Vec<Mutation>,
) -> ResultObject {
    let coordinator = rig.service.coordinator_mut().unwrap();
    let id = SessionId::new(coordinator.boot_epoch(), session);
    let Begun::Operation(operation) = coordinator
        .begin(id, *sequence, RequestTag(*sequence))
        .unwrap()
    else {
        panic!("a new operation");
    };
    *sequence += 1;
    for mutation in mutations {
        coordinator.stage(operation, mutation).unwrap();
    }
    coordinator.commit(operation).unwrap();
    let done = coordinator.run().unwrap();
    let Disposition::Durable(outcome) = &done[0].disposition else {
        panic!("{done:?}");
    };
    assert!(outcome.failure().is_none(), "{done:?}");
    ResultObject::decode(&outcome.result).unwrap()
}

/// The service's own cap (#731): with one operation outstanding, its coordinator refuses to
/// begin another (`NoSpace`), holding nothing.
fn prove_service_cap(rig: &mut Rig, (one, one_at): (u64, u64), (two, two_at): (u64, u64)) {
    let coordinator = rig.service.coordinator_mut().unwrap();
    let epoch = coordinator.boot_epoch();
    let Begun::Operation(operation) = coordinator
        .begin(SessionId::new(epoch, one), one_at, RequestTag(0))
        .unwrap()
    else {
        panic!("a new operation");
    };
    assert_eq!(coordinator.outstanding(), 1);
    assert_eq!(
        coordinator.begin(SessionId::new(epoch, two), two_at, RequestTag(0)),
        Err(ObjectError::NoSpace),
        "the service's coordinator holds one operation at a time (#731)"
    );
    coordinator.abandon(operation).unwrap();
    assert_eq!(coordinator.outstanding(), 0);
}

/// Runs one measured operation of `session` at `*sequence` (advanced), the cache listed full
/// by `refill` first when given.
fn run_operation(
    rig: &mut Rig,
    session: u64,
    sequence: &mut u64,
    refill: Option<u64>,
    what: &'static str,
    make: &dyn Fn() -> Vec<Mutation>,
) -> OperationMax {
    if let Some(reader) = refill {
        rig.list_home(reader);
        prove_cache_full(rig);
    }
    let generation = rig.coordinator().volume().generation();
    let before = heap_now().requested;
    start_phase();
    let (start, _) = phase_owned();
    let coordinator = rig.service.coordinator_mut().unwrap();
    let id = SessionId::new(coordinator.boot_epoch(), session);
    let Begun::Operation(operation) = coordinator
        .begin(id, *sequence, RequestTag(*sequence))
        .unwrap()
    else {
        panic!("{what}: a new operation");
    };
    *sequence += 1;
    let mutations = make();
    let names = mutations.iter().map(name_bytes).sum();
    let data = mutations.iter().map(data_bytes).sum();
    for mutation in mutations {
        coordinator.stage(operation, mutation).unwrap();
    }
    coordinator.commit(operation).unwrap();
    let held = coordinator.held_payload();
    let payload_queued = owned_now().payload - start.payload;
    let done = coordinator.run().unwrap();
    let categories = Categories::of_phase();
    assert_eq!(
        categories.transient as usize,
        phase_peak() - before,
        "{what}"
    );
    assert!(categories.partition_holds(), "{what}: {categories:?}");
    let Disposition::Durable(outcome) = &done[0].disposition else {
        panic!("{what}: {done:?}");
    };
    assert!(outcome.failure().is_none(), "{what}: {done:?}");
    drop(done);
    assert_eq!(coordinator.held_payload(), 0, "{what}");
    assert_eq!(
        coordinator.volume().generation(),
        generation + 1,
        "{what}: one transaction"
    );
    OperationMax {
        what,
        transient: phase_peak() - before,
        categories,
        data,
        names,
        held,
        payload_queued,
        leaves: (0, 0),
    }
}

/// The service coordinator maximum (#731, owner decision 2026-12-09): the largest single
/// operations the service's coordinator accepts through the engine API under the service's
/// options (one operation outstanding, at most `MAX_OPERATION_MUTATIONS` mutations, data and
/// names within `SERVICE_HELD_PAYLOAD_BYTES`), each from `session` (at sequences from
/// `*sequence` on), with the cache listed full by `refill` first when given. This is the
/// workload `TRANSACTION_WORKING_BYTES`'s claim rests on. Names are 255 bytes; a write beside
/// names carries exactly what the cap leaves.
fn service_coordinator_maximum(
    rig: &mut Rig,
    fixture: &Fixture,
    session: u64,
    sequence: &mut u64,
    refill: Option<u64>,
) -> [OperationMax; SERVICE_OPERATIONS] {
    let scope = fixture.scope;
    let home = fixture.home.id;
    let population = &fixture.population;
    let targets = &fixture.targets;
    // The most data beside `names` 255-byte names: the cap exactly.
    let data_beside = |names: usize| SERVICE_HELD_PAYLOAD_BYTES - names * 255;
    let rename = |from: Vec<u8>, to: Vec<u8>| Mutation::Rename {
        from: scope,
        from_parent: home,
        from_name: from,
        to: scope,
        to_parent: home,
        to_name: to,
        replace: false,
        expected_revision: None,
    };
    let create = |name: Vec<u8>| Mutation::Create {
        scope,
        folder: home,
        name,
        kind: ObjectKind::File,
        expected_revision: None,
    };
    let remove = |name: Vec<u8>| Mutation::Remove {
        scope,
        folder: home,
        name,
        expected_revision: None,
    };
    let write = |file: File, len: usize| Mutation::Write {
        scope,
        file: file.id,
        epoch: file.epoch,
        offset: 2048,
        data: payload(0x7B, len),
        expected_revision: None,
    };
    let truncate = |file: &File| Mutation::Truncate {
        scope,
        file: file.id,
        epoch: file.epoch,
        length: 0,
        expected_revision: None,
    };
    // Even indices of the population: not targets, and untouched elsewhere in the run.
    let file = |n: usize| population[2 * n + 2];
    let mut results = [OperationMax::default(); SERVICE_OPERATIONS];
    let mut run =
        |n: usize, rig: &mut Rig, what: &'static str, make: &dyn Fn() -> Vec<Mutation>| {
            results[n] = run_operation(rig, session, sequence, refill, what, make);
        };
    run(0, rig, "8 creates", &|| {
        (0..8).map(|k| create(long_name(b'a', k))).collect()
    });
    run(1, rig, "8 renames", &|| {
        (0..8)
            .map(|k| rename(long_name(b'a', k), long_name(b'b', k)))
            .collect()
    });
    run(2, rig, "write at the cap beside 7 renames", &|| {
        let mut m = vec![write(file(0), data_beside(14))];
        m.extend((0..7).map(|k| rename(long_name(b'b', k), long_name(b'c', k))));
        m
    });
    run(3, rig, "write at the cap beside 7 creates", &|| {
        let mut m = vec![write(file(1), data_beside(7))];
        m.extend((0..7).map(|k| create(long_name(b'd', k))));
        m
    });
    run(4, rig, "8 removes", &|| {
        let mut m: Vec<Mutation> = (0..7).map(|k| remove(long_name(b'c', k))).collect();
        m.push(remove(long_name(b'b', 7)));
        m
    });
    run(5, rig, "8 truncates to 0", &|| {
        targets[..8].iter().map(truncate).collect()
    });
    run(6, rig, "64 KiB write and 7 truncates to 0", &|| {
        let mut m = vec![write(file(2), SERVICE_HELD_PAYLOAD_BYTES)];
        m.extend(targets[8..15].iter().map(truncate));
        m
    });
    run(7, rig, "8 create-temporaries", &|| {
        (0..8)
            .map(|_| Mutation::CreateTemporary {
                scope,
                folder: home,
            })
            .collect()
    });
    // Seven more temporaries (the session then holds 15 of its `MAX_TEMPORARIES`), one an
    // operation so that each one's ID is known, unmeasured: the next shape fills and links them.
    let temporaries: Vec<ResultObject> = (0..7)
        .map(|_| {
            operation(
                rig,
                session,
                sequence,
                vec![Mutation::CreateTemporary {
                    scope,
                    folder: home,
                }],
            )
        })
        .collect();
    results[8] = run_operation(
        rig,
        session,
        sequence,
        refill,
        "write at the cap into a temporary beside 7 links",
        &|| {
            let filled = &temporaries[0];
            let mut m = vec![Mutation::Write {
                scope,
                file: filled.id,
                epoch: filled.epoch,
                offset: 2048,
                data: payload(0x7C, data_beside(7)),
                expected_revision: None,
            }];
            m.extend(temporaries.iter().enumerate().map(|(k, t)| Mutation::Link {
                scope,
                file: t.id,
                epoch: t.epoch,
                folder: home,
                name: long_name(b'l', k),
                expected_replaced: None,
            }));
            m
        },
    );
    results[9] = run_operation(rig, session, sequence, refill, "8 create-datasets", &|| {
        (0..8)
            .map(|_| Mutation::CreateDataset {
                class: DatasetClass::User,
                owner: 7,
            })
            .collect()
    });
    // Spread shapes (#731 review, L1): one operation acting across folders whose entries sit
    // in different leaves of the dataset's tree, and across a fragmented file's extents.
    let spread = spread_setup(rig, fixture, session, sequence);
    let folders = &spread.folders;
    let dataset = fixture.scope.dataset;
    let in_folder = |folder: &File, name: Vec<u8>| Mutation::Create {
        scope,
        folder: folder.id,
        name,
        kind: ObjectKind::File,
        expected_revision: None,
    };
    let between = |k: usize, from: Vec<u8>, to: Vec<u8>, replace: bool| Mutation::Rename {
        from: scope,
        from_parent: folders[k].id,
        from_name: from,
        to: scope,
        to_parent: folders[(k + 1) % SPREAD_FOLDERS].id,
        to_name: to,
        replace,
        expected_revision: None,
    };
    // Before each shape runs, its entries are proved to fall in at least `least` distinct
    // leaves of the dataset's tree (one a folder: entries of the same folder may share one).
    let distinct = |rig: &mut Rig, keys: &[(usize, Vec<u8>)], least: usize| {
        let keys: Vec<Vec<u8>> = keys
            .iter()
            .map(|(k, name)| child_key(folders[*k].id, name))
            .collect();
        let leaves = leaves_of(rig, dataset, &keys);
        assert!(
            leaves.len() >= least,
            "{} distinct leaves for {} entries",
            leaves.len(),
            keys.len()
        );
        (keys.len(), leaves.len())
    };
    let leaves = distinct(
        rig,
        &(0..7).map(|k| (k, long_name(b'e', k))).collect::<Vec<_>>(),
        7,
    );
    results[10] = run_operation(
        rig,
        session,
        sequence,
        refill,
        "write at the cap beside 7 creates in 7 folders",
        &|| {
            let mut m = vec![write(file(3), data_beside(7))];
            m.extend((0..7).map(|k| in_folder(&folders[k], long_name(b'e', k))));
            m
        },
    );
    results[10].leaves = leaves;
    let leaves = distinct(
        rig,
        &(0..7).map(|k| (k, long_name(b'f', k))).collect::<Vec<_>>(),
        7,
    );
    results[11] = run_operation(
        rig,
        session,
        sequence,
        refill,
        "write at the cap into a fragmented file beside 7 creates in 7 folders",
        &|| {
            let fragmented = spread.fragmented;
            let mut m = vec![Mutation::Write {
                scope,
                file: fragmented.id,
                epoch: fragmented.epoch,
                offset: SPREAD_WRITE_PAGE * PAGE_SIZE as u64 + 2048,
                data: payload(0x7D, data_beside(7)),
                expected_revision: None,
            }];
            m.extend((0..7).map(|k| in_folder(&folders[k], long_name(b'f', k))));
            m
        },
    );
    results[11].leaves = leaves;
    let ends = |tag: u8| -> Vec<(usize, Vec<u8>)> {
        (0..SPREAD_FOLDERS)
            .flat_map(|k| {
                [
                    (k, long_name(tag, k)),
                    ((k + 1) % SPREAD_FOLDERS, long_name(tag + 1, k)),
                ]
            })
            .collect()
    };
    let leaves = distinct(rig, &ends(b's'), SPREAD_FOLDERS);
    results[12] = run_operation(
        rig,
        session,
        sequence,
        refill,
        "8 renames between folders",
        &|| {
            (0..SPREAD_FOLDERS)
                .map(|k| between(k, long_name(b's', k), long_name(b't', k), false))
                .collect()
        },
    );
    results[12].leaves = leaves;
    let leaves = distinct(rig, &ends(b'u'), SPREAD_FOLDERS);
    results[13] = run_operation(
        rig,
        session,
        sequence,
        refill,
        "8 renames between folders replacing files with data",
        &|| {
            (0..SPREAD_FOLDERS)
                .map(|k| between(k, long_name(b'u', k), long_name(b'v', k), true))
                .collect()
        },
    );
    results[13].leaves = leaves;
    let moved: Vec<(usize, Vec<u8>)> = (0..SPREAD_FOLDERS)
        .map(|k| ((k + 1) % SPREAD_FOLDERS, long_name(b't', k)))
        .collect();
    let leaves = distinct(rig, &moved, SPREAD_FOLDERS);
    results[14] = run_operation(
        rig,
        session,
        sequence,
        refill,
        "8 removes in 8 folders",
        &|| {
            moved
                .iter()
                .map(|(k, name)| Mutation::Remove {
                    scope,
                    folder: folders[*k].id,
                    name: name.clone(),
                    expected_revision: None,
                })
                .collect()
        },
    );
    results[14].leaves = leaves;
    results
}

/// Folders of the spread shapes.
const SPREAD_FOLDERS: usize = 8;
/// Files each spread folder is populated with, with long names, so that each folder's entries
/// fill leaves of their own.
const SPREAD_POPULATION: usize = 64;
/// Pages of the fragmented file, written one page a mutation in an interleaved order.
const SPREAD_FRAGMENTED_PAGES: u64 = 600;
/// The first page the write into the fragmented file touches (17 pages from here).
const SPREAD_WRITE_PAGE: u64 = 300;

/// What the spread shapes act on.
struct Spread {
    folders: [File; SPREAD_FOLDERS],
    fragmented: File,
}

/// A child entry's key in a dataset's tree: the child tag, the parent's ID, the name (as
/// `objects.rs` builds it).
fn child_key(parent: u64, name: &[u8]) -> Vec<u8> {
    let mut key = vec![DATA_CHILD_TAG];
    key.extend_from_slice(&parent.to_be_bytes());
    key.extend_from_slice(name);
    key
}

/// The distinct leaves of `dataset`'s tree that `keys` fall in (where each is, or would be
/// inserted).
fn leaves_of(rig: &mut Rig, dataset: u64, keys: &[Vec<u8>]) -> BTreeSet<u64> {
    let coordinator = rig.service.coordinator_mut().unwrap();
    let root = coordinator.read(|r| r.dataset(dataset)).unwrap().data_root;
    let tree = BTree::open(
        TreeIdentity::new(TreeId::DatasetData, dataset).unwrap(),
        root,
    )
    .unwrap();
    let mut reader = coordinator.volume_mut().reader().unwrap();
    keys.iter()
        .map(|key| *tree.path(&mut reader, key).unwrap().last().unwrap())
        .collect()
}

/// The spread shapes' setup, unmeasured, by operations of `session` within the service's
/// options: `SPREAD_FOLDERS` folders in home, each populated with `SPREAD_POPULATION` files
/// of long names and holding the renames' sources (255-byte names) and, in the next folder,
/// the replaced targets (one page each); and a file of `SPREAD_FRAGMENTED_PAGES` pages
/// written one page a mutation, eight pages 75 apart an operation, so that neighbouring
/// pages were allocated by different commits.
fn spread_setup(rig: &mut Rig, fixture: &Fixture, session: u64, sequence: &mut u64) -> Spread {
    let scope = fixture.scope;
    let home = fixture.home.id;
    let create = |folder: u64, name: Vec<u8>, kind: ObjectKind| Mutation::Create {
        scope,
        folder,
        name,
        kind,
        expected_revision: None,
    };
    let folders: [File; SPREAD_FOLDERS] = core::array::from_fn(|k| {
        let mut name = Vec::new();
        write!(name, "spread-folder-{k}").unwrap();
        let made = operation(
            rig,
            session,
            sequence,
            vec![create(home, name, ObjectKind::Folder)],
        );
        File {
            id: made.id,
            epoch: made.epoch,
        }
    });
    let mut buffer = Vec::new();
    for folder in &folders {
        for batch in 0..SPREAD_POPULATION / 8 {
            let mutations = (0..8)
                .map(|i| {
                    name(&mut buffer, LONG_PREFIX, batch * 8 + i);
                    create(folder.id, buffer.clone(), ObjectKind::File)
                })
                .collect();
            operation(rig, session, sequence, mutations);
        }
    }
    // Sources of both rename shapes, and the replaced targets, which get a page each.
    for tag in [b's', b'u'] {
        let mutations = (0..SPREAD_FOLDERS)
            .map(|k| create(folders[k].id, long_name(tag, k), ObjectKind::File))
            .collect();
        operation(rig, session, sequence, mutations);
    }
    let targets: Vec<(usize, Vec<u8>)> = (0..SPREAD_FOLDERS)
        .map(|k| ((k + 1) % SPREAD_FOLDERS, long_name(b'v', k)))
        .collect();
    operation(
        rig,
        session,
        sequence,
        targets
            .iter()
            .map(|(k, name)| create(folders[*k].id, name.clone(), ObjectKind::File))
            .collect(),
    );
    let page = vec![0x5B; PAGE_SIZE];
    let writes = targets
        .iter()
        .map(|(k, name)| {
            let target = rig
                .service
                .coordinator_mut()
                .unwrap()
                .read(|r| r.lookup(&scope, folders[*k].id, name))
                .unwrap();
            Mutation::Write {
                scope,
                file: target.id,
                epoch: target.epoch,
                offset: 0,
                data: page.clone(),
                expected_revision: None,
            }
        })
        .collect();
    operation(rig, session, sequence, writes);
    let made = operation(
        rig,
        session,
        sequence,
        vec![create(
            home,
            b"spread-fragmented".to_vec(),
            ObjectKind::File,
        )],
    );
    let fragmented = File {
        id: made.id,
        epoch: made.epoch,
    };
    let stride = SPREAD_FRAGMENTED_PAGES / 8;
    for first in 0..stride {
        let writes = (0..8)
            .map(|m| Mutation::Write {
                scope,
                file: fragmented.id,
                epoch: fragmented.epoch,
                offset: (first + m * stride) * PAGE_SIZE as u64,
                data: page.clone(),
                expected_revision: None,
            })
            .collect();
        operation(rig, session, sequence, writes);
    }
    Spread {
        folders,
        fragmented,
    }
}

/// `count` temporaries for each of `sessions` (at sequences from `*sequence` on), then one
/// more for each, refused at the limit.
fn temporaries(rig: &mut Rig, sessions: &[u64], sequence: &mut u64, count: usize) {
    for at in 0..=count {
        for session in sessions {
            let header = V2Header {
                sequence: *sequence,
                object_id: rig.home.id,
                epoch: rig.home.epoch,
                ..V2Header::new(V2Op::CreateTemporary)
            };
            let status = rig.serve(*session, header, &[]).0;
            let expected = if at < count {
                V2Status::Ok
            } else {
                V2Status::NoSpace
            };
            assert_eq!(status, expected, "temporary {at} of session {session}");
        }
        *sequence += 1;
    }
}

/// Ends `count` sessions from `first`.
fn end_all(rig: &mut Rig, first: u64, count: usize) {
    for n in 0..count as u64 {
        rig.end(first + n);
    }
}

/// Drains housekeeping and takes the acknowledgements; returns how many.
fn settle(rig: &mut Rig) -> usize {
    rig.drain();
    rig.service.take_acknowledgeable().len()
}

/// Bytes in heap blocks of one cached page (its 4 KiB frame and the heap's header).
const CACHE_PAGE_BLOCK_BYTES: usize = PAGE_SIZE + HEADER;

/// Heap block bytes other than the cache's page frames.
fn blocks_less_cache(blocks: usize, cache: usize) -> usize {
    blocks
        .checked_sub(cache / PAGE_SIZE * CACHE_PAGE_BLOCK_BYTES)
        .unwrap()
}

#[derive(Clone, Copy, Debug, Default)]
struct Churn {
    cycles: usize,
    /// The heap before churn and after it (the cache listed full again), and the cache's
    /// resident bytes then; `cache_churned` is the cache's figure when churn stopped.
    before: HeapNow,
    after: HeapNow,
    cache_before: usize,
    cache_churned: usize,
    cache_after: usize,
    /// The churn's own high-water mark (blocks allocated during churn only) after the first
    /// quarter and at the end.
    quarter_high_water: usize,
    end_high_water: usize,
    peak: usize,
    allocations: usize,
}

impl Churn {
    /// Heap block bytes outside the cache's page frames, before and after.
    fn blocks_less_cache(&self) -> (usize, usize) {
        (
            blocks_less_cache(self.before.blocks, self.cache_before),
            blocks_less_cache(self.after.blocks, self.cache_after),
        )
    }
}

/// Condition 5: `cycles` sessions, `CHURN_BATCH` at a time, from `first`: each recorded (a
/// truncate of `file` to its length), ended, retired and acknowledged. `reader` lists home
/// before (the caller) and after, so both figures are taken with the cache full.
fn churn(rig: &mut Rig, first: u64, cycles: usize, file: File, reader: u64) -> Churn {
    prove_cache_full(rig);
    let mut result = Churn {
        cycles,
        before: heap_now(),
        cache_before: rig.coordinator().volume().cache_stats().resident_bytes,
        allocations: ALLOCATIONS.load(Ordering::Relaxed),
        ..Churn::default()
    };
    // Sessions that only read (the lister, and in "all five" the full reader table) keep
    // their reader binding, and no writer is bound when churn starts or between batches: each
    // table is checked on its own (#725).
    let readers = rig.service.reader_bindings();
    let writers = rig.service.writer_bindings();
    start_phase();
    let batches = cycles / CHURN_BATCH;
    for batch in 0..batches {
        let base = first + (batch * CHURN_BATCH) as u64;
        for n in 0..CHURN_BATCH as u64 {
            let header = V2Header {
                sequence: 1,
                object_id: file.id,
                epoch: file.epoch,
                arg: 0,
                ..V2Header::new(V2Op::Truncate)
            };
            assert_eq!(rig.serve(base + n, header, &[]).0, V2Status::Ok);
        }
        assert_eq!(rig.coordinator().sessions_counted(), CHURN_BATCH);
        end_all(rig, base, CHURN_BATCH);
        assert_eq!(settle(rig), CHURN_BATCH, "batch {batch}");
        assert_eq!(rig.coordinator().sessions_counted(), 0);
        assert_eq!(rig.service.reader_bindings(), readers);
        assert_eq!(rig.service.writer_bindings(), writers);
        if batch + 1 == batches / 4 {
            result.quarter_high_water = PHASE_HIGH_WATER.load(Ordering::Relaxed);
        }
    }
    result.end_high_water = PHASE_HIGH_WATER.load(Ordering::Relaxed);
    result.peak = phase_peak();
    result.allocations = ALLOCATIONS.load(Ordering::Relaxed) - result.allocations;
    result.cache_churned = rig.coordinator().volume().cache_stats().resident_bytes;
    rig.list_home(reader);
    prove_cache_full(rig);
    result.after = heap_now();
    result.cache_after = rig.coordinator().volume().cache_stats().resident_bytes;
    result
}

// ---------------------------------------------------------------------------------------
// The measurements.

/// A named point in a run.
#[derive(Clone, Copy, Debug)]
struct Checkpoint {
    name: &'static str,
    /// Requested bytes live, bytes in heap blocks, the cache's resident page bytes and the
    /// allocations made so far in the run.
    live: usize,
    blocks: usize,
    cache: usize,
    allocations: usize,
    /// The owners' figures: cache frames by owner must equal `cache`, the cache's own count,
    /// and nothing may be held as a dirty page outside a transaction.
    owned: Owned,
}

impl Checkpoint {
    fn live_less_cache(&self) -> usize {
        self.live.checked_sub(self.cache).unwrap()
    }

    /// Requested bytes live outside the cache's page frames and its index, by owner: a figure
    /// the cache's resident page count does not move (#725 review L1).
    fn live_less_cache_and_index(&self) -> usize {
        self.owned.other + self.owned.node_encode + self.owned.dirty + self.owned.payload
    }
}

/// One measured run.
#[derive(Clone, Debug, Default)]
struct Run {
    name: &'static str,
    requested_peak: usize,
    blocks_peak: usize,
    high_water: usize,
    allocations: usize,
    failures: usize,
    first_failure: usize,
    checkpoints: Vec<Checkpoint>,
    /// What the heap held once everything was dropped.
    left: HeapNow,
    seconds: f64,
}

impl Run {
    /// The checkpoint named `name` (the first of that name).
    fn at(&self, name: &str) -> &Checkpoint {
        self.checkpoints
            .iter()
            .find(|point| point.name == name)
            .unwrap_or_else(|| panic!("{}: no checkpoint {name}", self.name))
    }

    fn headroom(&self) -> usize {
        HEAP_REGION_BYTES.saturating_sub(self.high_water)
    }
}

/// `later - earlier`, which must not be negative.
fn grew(earlier: usize, later: usize, what: &str) -> usize {
    later
        .checked_sub(earlier)
        .unwrap_or_else(|| panic!("{what}: {later} B is below {earlier} B"))
}

fn measure(name: &'static str, body: impl FnOnce(&mut Vec<Checkpoint>)) -> Run {
    let mut checkpoints = Vec::with_capacity(24);
    reset_heap();
    let started = Instant::now();
    on_service_heap(|| body(&mut checkpoints));
    Run {
        name,
        requested_peak: REQUESTED_PEAK.load(Ordering::Relaxed),
        blocks_peak: BLOCKS_PEAK.load(Ordering::Relaxed),
        high_water: HIGH_WATER.load(Ordering::Relaxed),
        allocations: ALLOCATIONS.load(Ordering::Relaxed),
        failures: FAILURES.load(Ordering::Relaxed),
        first_failure: FIRST_FAILURE.load(Ordering::Relaxed),
        checkpoints,
        left: heap_now(),
        seconds: started.elapsed().as_secs_f64(),
    }
}

fn checkpoint(checkpoints: &mut Vec<Checkpoint>, name: &'static str, rig: &Rig) {
    assert!(checkpoints.len() < checkpoints.capacity());
    let now = heap_now();
    checkpoints.push(Checkpoint {
        name,
        live: now.requested,
        blocks: now.blocks,
        cache: rig.coordinator().volume().cache_stats().resident_bytes,
        allocations: ALLOCATIONS.load(Ordering::Relaxed),
        owned: owned_now(),
    });
}

/// Proof of condition 1, on the service's own cache counters.
fn prove_cache_full(rig: &Rig) {
    let cache = rig.coordinator().volume().cache_stats();
    assert_eq!(cache.budget_bytes, SERVICE_CACHE_BYTES);
    assert_eq!(cache.resident_bytes, cache.budget_bytes, "{cache:?}");
    assert!(cache.evictions > 0, "{cache:?}");
}

/// Proof of condition 3 at open: one boot's bound of records of boot E − 2 waits for
/// retirement, and boot E − 1's are kept (an inquiry still answers for them).
fn prove_backlog_at_open(rig: &mut Rig) {
    assert_eq!(rig.coordinator().retiring(), MAX_SESSIONS);
    assert!(rig.coordinator().housekeeping_pending());
    let coordinator = rig.service.coordinator_mut().unwrap();
    let previous = coordinator.boot_epoch() - 1;
    for n in [0, MAX_SESSIONS as u64 - 1] {
        assert!(coordinator
            .inquire(SessionId::new(previous, 1 + n), 1)
            .is_ok());
    }
}

/// Proof of condition 3 after this boot's sessions ended with no housekeeping: both
/// backlogs wait together.
fn prove_ended_backlog(rig: &Rig) {
    assert_eq!(rig.service.ended_sessions(), (MAX_SESSIONS, 0));
    assert_eq!(rig.coordinator().ended_waiting(), MAX_SESSIONS);
    assert_eq!(rig.coordinator().retiring(), 2 * MAX_SESSIONS);
}

/// Collects a failed check instead of stopping at the first, so one run reports them all.
fn check(failed: &mut Vec<String>, holds: bool, what: impl FnOnce() -> String) {
    if !holds {
        failed.push(what());
    }
}

#[test]
fn service_heap_at_full_capacity_fits_eight_mib_on_the_service_allocator() {
    let size = Size::from_env();
    let setup = Instant::now();
    let fixture = fixture();
    let setup_seconds = setup.elapsed().as_secs_f64();
    let scopes = Scopes(CAP, fixture.scope);
    let home = fixture.home;
    // Kernel session numbers, never reused within a boot.
    const SESSIONS: u64 = 1_000_000;
    const CHURN: u64 = 5_000_000;
    /// The reader table's sessions (#725), bound by an authorised `COMMIT` each.
    const READERS: u64 = 2_000_000;
    let group_sessions: Vec<u64> = (0..GROUP as u64)
        .map(|i| SESSIONS + i * (MAX_SESSIONS / GROUP) as u64)
        .collect();
    let churn_file = fixture.population[POPULATION - 1];
    let mut runs = Vec::with_capacity(10);
    let mut operations_alone = [OperationMax::default(); SERVICE_OPERATIONS];
    let mut operations_combined = [OperationMax::default(); SERVICE_OPERATIONS];
    let mut groups_alone = Groups::default();
    let mut groups_combined = Groups::default();
    let mut churn_alone = Churn::default();
    let mut churn_combined = Churn::default();
    let mut churn_service = Churn::default();
    let mut service_max = None;
    let mut largest_service = LargestCall::default();
    let mut largest_combined = LargestCall::default();
    let mut listed = [0usize; 3];

    // The service started and nothing else: the floor every figure below includes.
    let device = fixture.plain.clone();
    runs.push(measure("started only", |cp| {
        let rig = Rig::start(device, scopes, home);
        checkpoint(cp, "started", &rig);
        drop(rig.into_device());
    }));

    // Each condition alone.
    let device = fixture.plain.clone();
    runs.push(measure("1 full cache", |cp| {
        let mut rig = Rig::start(device, scopes, home);
        checkpoint(cp, "started", &rig);
        listed[0] = rig.list_home(SESSIONS);
        assert_eq!(listed[0], POPULATION);
        prove_cache_full(&rig);
        checkpoint(cp, "cache full", &rig);
        drop(rig.into_device());
    }));

    let device = fixture.plain.clone();
    runs.push(measure("2 sessions", |cp| {
        let mut rig = Rig::start(device, scopes, home);
        checkpoint(cp, "started", &rig);
        admit_all(&mut rig, SESSIONS, MAX_SESSIONS);
        prove_sessions(&mut rig, SESSIONS);
        checkpoint(cp, "1,024 recorded", &rig);
        let readers = READERS..READERS + MAX_READER_SESSIONS as u64;
        bind_readers(&mut rig, readers, READERS + MAX_READER_SESSIONS as u64);
        checkpoint(cp, "1,024 readers bound", &rig);
        drop(rig.into_device());
    }));

    let device = fixture.backlog.clone();
    runs.push(measure("3 backlog", |cp| {
        let mut rig = Rig::start(device, scopes, home);
        prove_backlog_at_open(&mut rig);
        checkpoint(cp, "opened, 1,024 earlier-boot records waiting", &rig);
        admit_all(&mut rig, SESSIONS, MAX_SESSIONS);
        checkpoint(cp, "1,024 recorded", &rig);
        end_all(&mut rig, SESSIONS, MAX_SESSIONS);
        prove_ended_backlog(&rig);
        checkpoint(cp, "1,024 ended, 2,048 waiting", &rig);
        assert_eq!(settle(&mut rig), MAX_SESSIONS);
        assert_eq!(rig.coordinator().retiring(), 0);
        checkpoint(cp, "retired", &rig);
        drop(rig.into_device());
    }));

    let device = fixture.plain.clone();
    runs.push(measure("4 transaction", |cp| {
        let mut rig = Rig::start(device, scopes, home);
        for session in &group_sessions {
            assert_eq!(rig.create(*session, "c"), V2Status::Ok);
        }
        checkpoint(cp, "64 sessions", &rig);
        let mut sequence = 2;
        groups_alone = groups(&mut rig, &fixture, &group_sessions, &mut sequence, None);
        prove_groups(&groups_alone);
        checkpoint(cp, "groups run", &rig);
        drop(rig.into_device());
    }));

    let device = fixture.plain.clone();
    runs.push(measure("5 churn", |cp| {
        let mut rig = Rig::start(device, scopes, home);
        // The cache is filled first, so that its own growth is not read as churn's.
        rig.list_home(CHURN - 1);
        checkpoint(cp, "cache full", &rig);
        churn_alone = churn(&mut rig, CHURN, size.churn_cycles, churn_file, CHURN - 1);
        checkpoint(cp, "churned, cache full again", &rig);
        drop(rig.into_device());
    }));

    // The service coordinator maximum (#731): the largest single operations the service's
    // coordinator accepts under the service's options, alone, then in the combined run's state
    // when its groups start (backlog, full cache, 1,024 recorded sessions).
    let device = fixture.plain.clone();
    runs.push(measure("service maximum, alone", |cp| {
        let mut rig = Rig::start(device, scopes, home);
        checkpoint(cp, "started", &rig);
        for session in [SESSIONS, SESSIONS + 1] {
            assert_eq!(rig.create(session, "c"), V2Status::Ok);
        }
        prove_service_cap(&mut rig, (SESSIONS, 2), (SESSIONS + 1, 2));
        checkpoint(cp, "2 sessions", &rig);
        operations_alone = service_coordinator_maximum(&mut rig, &fixture, SESSIONS, &mut 2, None);
        checkpoint(cp, "largest operations run", &rig);
        drop(rig.into_device());
    }));
    let device = fixture.backlog.clone();
    runs.push(measure("service maximum, combined", |cp| {
        let mut rig = Rig::start(device, scopes, home);
        prove_backlog_at_open(&mut rig);
        checkpoint(cp, "opened with the backlog", &rig);
        rig.list_home(SESSIONS);
        prove_cache_full(&rig);
        admit_all(&mut rig, SESSIONS, MAX_SESSIONS);
        prove_sessions(&mut rig, SESSIONS);
        checkpoint(cp, "1,024 recorded", &rig);
        prove_service_cap(&mut rig, (SESSIONS + 1, 2), (SESSIONS + 2, 2));
        operations_combined =
            service_coordinator_maximum(&mut rig, &fixture, SESSIONS + 1, &mut 2, Some(SESSIONS));
        checkpoint(cp, "largest operations run", &rig);
        drop(rig.into_device());
    }));

    // The service-reachable workload: the combined run below with the groups (which only the
    // coordinator can form) replaced by the largest requests the service accepts.
    let device = fixture.backlog.clone();
    runs.push(measure("service-reachable", |cp| {
        let mut rig = Rig::start(device, scopes, home);
        prove_backlog_at_open(&mut rig);
        checkpoint(cp, "opened with the backlog", &rig);
        listed[2] = rig.list_home(SESSIONS);
        prove_cache_full(&rig);
        checkpoint(cp, "cache full", &rig);
        admit_all(&mut rig, SESSIONS, MAX_SESSIONS);
        prove_sessions(&mut rig, SESSIONS);
        assert_eq!(rig.coordinator().retiring(), MAX_SESSIONS);
        checkpoint(cp, "1,024 recorded", &rig);
        // A recorded session that is not one of the 64 below, at its next sequence.
        assert!(!group_sessions.contains(&(SESSIONS + 1)));
        service_max = Some(service_max_requests(
            &mut rig,
            &fixture,
            SESSIONS + 1,
            &mut 2,
            SESSIONS,
        ));
        checkpoint(cp, "largest requests served", &rig);
        let mut sequence = 2;
        temporaries(&mut rig, &group_sessions, &mut sequence, MAX_TEMPORARIES);
        checkpoint(cp, "64 sessions at the temporary limit", &rig);
        rig.list_home(SESSIONS);
        prove_cache_full(&rig);
        checkpoint(cp, "cache full before the ends", &rig);
        end_all(&mut rig, SESSIONS, MAX_SESSIONS);
        prove_ended_backlog(&rig);
        assert!(rig.coordinator().orphans_waiting());
        checkpoint(cp, "1,024 ended, 2,048 waiting", &rig);
        assert_eq!(settle(&mut rig), MAX_SESSIONS);
        assert_eq!(rig.coordinator().retiring(), 0);
        assert!(!rig.coordinator().housekeeping_pending());
        checkpoint(cp, "retired, cleaned, acknowledged", &rig);
        rig.list_home(CHURN - 1);
        checkpoint(cp, "cache full before churn", &rig);
        churn_service = churn(&mut rig, CHURN, size.churn_cycles, churn_file, CHURN - 1);
        checkpoint(cp, "churned, cache full again", &rig);
        largest_service = rig.largest;
        drop(rig.into_device());
    }));
    let service_max = service_max.expect("the service-reachable run");

    // All five at once: the maximum coordinator workload.
    let device = fixture.backlog.clone();
    runs.push(measure("all five", |cp| {
        let mut rig = Rig::start(device, scopes, home);
        prove_backlog_at_open(&mut rig);
        checkpoint(cp, "opened with the backlog", &rig);
        listed[1] = rig.list_home(SESSIONS);
        prove_cache_full(&rig);
        checkpoint(cp, "cache full", &rig);
        admit_all(&mut rig, SESSIONS, MAX_SESSIONS);
        prove_sessions(&mut rig, SESSIONS);
        assert_eq!(rig.coordinator().retiring(), MAX_SESSIONS);
        checkpoint(cp, "1,024 recorded", &rig);
        // The reader table full too, kept to the end of the run (#725): the churn's lister is
        // one of its readers, so it stays bound and is served.
        let readers =
            std::iter::once(CHURN - 1).chain(READERS..READERS + MAX_READER_SESSIONS as u64 - 1);
        bind_readers(&mut rig, readers, READERS + MAX_READER_SESSIONS as u64);
        checkpoint(cp, "1,024 readers bound", &rig);
        // Writes invalidate cached pages: listed again, the cache is full before each group.
        let mut sequence = 2;
        groups_combined = groups(
            &mut rig,
            &fixture,
            &group_sessions,
            &mut sequence,
            Some(SESSIONS),
        );
        prove_groups(&groups_combined);
        checkpoint(cp, "groups run", &rig);
        // The group's 64 sessions each make temporaries up to the limit, so their ends
        // abandon them and orphan cleanup runs, under the full cache and both backlogs.
        temporaries(&mut rig, &group_sessions, &mut sequence, MAX_TEMPORARIES);
        checkpoint(cp, "64 sessions at the temporary limit", &rig);
        rig.list_home(SESSIONS);
        prove_cache_full(&rig);
        checkpoint(cp, "cache full before the ends", &rig);
        end_all(&mut rig, SESSIONS, MAX_SESSIONS);
        prove_ended_backlog(&rig);
        assert!(rig.coordinator().orphans_waiting());
        checkpoint(cp, "1,024 ended, 2,048 waiting", &rig);
        assert_eq!(settle(&mut rig), MAX_SESSIONS);
        assert_eq!(rig.coordinator().retiring(), 0);
        assert!(!rig.coordinator().housekeeping_pending());
        checkpoint(cp, "retired, cleaned, acknowledged", &rig);
        // A different reader: the ended sessions are not presented again.
        rig.list_home(CHURN - 1);
        checkpoint(cp, "cache full before churn", &rig);
        churn_combined = churn(&mut rig, CHURN, size.churn_cycles, churn_file, CHURN - 1);
        checkpoint(cp, "churned, cache full again", &rig);
        largest_combined = rig.largest;
        drop(rig.into_device());
    }));

    // The report, outside the measurement.
    let budget = memory_budget(SERVICE_CACHE_BYTES, SERVICE_HELD_PAYLOAD_BYTES).unwrap();
    eprintln!(
        "HOST STRESS (#719; not the QEMU gate), every figure MEASURED on the service's FreeListHeap \
         over {HEAP_REGION_BYTES} B: {} churn cycles{}; setup {setup_seconds:.1} s; listed {listed:?}. \
         memory_budget's split (not a prediction of the peak): cache {}, dirty plan {}, held payload {}, \
         cache index {}, ipc {}, session tables {}, transaction working {}, remainder {} B",
        size.churn_cycles,
        if size.full { " (full)" } else { "" },
        budget.cache,
        budget.dirty_plan,
        budget.held_payload,
        budget.cache_index,
        budget.ipc,
        budget.session_tables,
        budget.transaction_working,
        budget.remainder,
    );
    for run in &runs {
        eprintln!(
            "  {:<13} requested peak {:>9} B, blocks peak {:>9} B, high-water {:>9} B ({:.1}% of the \
             heap, {} B to spare); {} allocations, {} the heap could not serve (first {} B); after \
             the drop {} B in {} free block(s); {:.1} s",
            run.name,
            run.requested_peak,
            run.blocks_peak,
            run.high_water,
            run.high_water as f64 * 100.0 / HEAP_REGION_BYTES as f64,
            run.headroom(),
            run.allocations,
            run.failures,
            run.first_failure,
            run.left.blocks,
            run.left.free_blocks,
            run.seconds,
        );
        let mut allocations = 0;
        for point in &run.checkpoints {
            eprintln!(
                "      {:<40} {:>9} B live, {:>9} B blocks, cache {:>9} B, live less cache {:>9} B, \
                 {:>10} allocations since the last point",
                point.name,
                point.live,
                point.blocks,
                point.cache,
                point.live_less_cache(),
                point.allocations - allocations,
            );
            allocations = point.allocations;
        }
    }
    for (label, groups) in [("alone", &groups_alone), ("all five", &groups_combined)] {
        for (kind, group) in groups.each() {
            let categories = &group.categories;
            eprintln!(
                "  group {label}, {kind}: {} generation(s), {} members in the first; held {} B; \
                 transient {} B over {} B; cache {} -> {} B; pages newly held {:?}; at the peak \
                 by owner: page buffers {} B ({} pages), payload {} B, working {} B (of it node \
                 encode buffers {} B, unclaimed page-sized {} B; {} B by difference), cache \
                 frames {:+} B, cache index {:+} B",
                group.generations,
                group.first,
                group.held,
                group.transient(),
                group.before,
                group.cache_before,
                group.cache_after,
                group.new_pages,
                categories.pages,
                categories.pages / PAGE_SIZE as isize,
                categories.payload,
                categories.working,
                categories.node_encode,
                categories.unclaimed_page_sized,
                categories.working_by_difference(),
                categories.cache,
                categories.cache_index,
            );
        }
        let joint = &groups.joint;
        let tries = &joint.tries[..joint.attempts];
        eprintln!(
            "  group {label}, joint: {} extra truncates fit one transaction, {} cut it ({} members \
             in the first); {} groups run to find it, page buffers at most {} B and payload at \
             most {} B in any of them",
            joint.extra,
            joint.cut_at,
            joint.cut_first,
            joint.attempts,
            tries.iter().map(|t| t.categories.pages).max().unwrap_or(0),
            tries.iter().map(|t| t.categories.payload).max().unwrap_or(0),
        );
    }
    for max in &service_max {
        let categories = &max.categories;
        eprintln!(
            "  service-reachable, {}: transient {} B over {} B; pages newly held {}; at the peak \
             by owner: page buffers {} B ({} pages), payload {} B, working {} B (of it node \
             encode buffers {} B, unclaimed page-sized {} B; {} B by difference), cache frames \
             {:+} B, cache index {:+} B",
            max.what,
            max.transient,
            max.before,
            max.new_pages,
            categories.pages,
            categories.pages / PAGE_SIZE as isize,
            categories.payload,
            categories.working,
            categories.node_encode,
            categories.unclaimed_page_sized,
            categories.working_by_difference(),
            categories.cache,
            categories.cache_index,
        );
    }
    // The measured figures in the pins' own form, for a legitimate re-baseline.
    for (pin, (label, kind, group)) in GROUP_PINS.iter().zip(
        [("alone", &groups_alone), ("all five", &groups_combined)]
            .into_iter()
            .flat_map(|(label, groups)| groups.each().map(|(kind, group)| (label, kind, group))),
    ) {
        let c = &group.categories;
        eprintln!(
            "  measured for the pin \"{}\" (group {label}, {kind}): transient {}, pages {}, payload \
             {}, working {}; highest in the phase: pages {}, payload {}, working {}",
            pin.what,
            c.transient,
            c.pages,
            c.payload,
            c.working,
            c.max_pages,
            c.max_payload,
            c.max_working
        );
    }
    for (pin, max) in REQUEST_PINS.iter().zip(&service_max) {
        let c = &max.categories;
        eprintln!(
            "  measured for the pin \"{}\" ({}): transient {}, pages {}, payload {}, working {}; \
             highest in the phase: pages {}, payload {}, working {}",
            pin.what,
            max.what,
            c.transient,
            c.pages,
            c.payload,
            c.working,
            c.max_pages,
            c.max_payload,
            c.max_working
        );
    }
    let operations = operations_alone
        .iter()
        .map(|op| ("alone", op))
        .chain(operations_combined.iter().map(|op| ("combined", op)));
    for (pin, (label, op)) in OPERATION_PINS.iter().zip(operations.clone()) {
        let c = &op.categories;
        eprintln!(
            "  service coordinator maximum, {label}, {}: data {} B, names {} B, held {} B; entries              in distinct leaves {:?}; transient \
             {} B; at the peak: page buffers {} B ({} pages), payload {} B, working {} B (of it \
             node encode buffers {} B, unclaimed page-sized {} B), cache frames {:+} B, cache \
             index {:+} B; highest: page buffers {} B, working {} B ({} B under the line)",
            op.what,
            op.data,
            op.names,
            op.held,
            op.leaves,
            op.transient,
            c.pages,
            c.pages / PAGE_SIZE as isize,
            c.payload,
            c.working,
            c.node_encode,
            c.unclaimed_page_sized,
            c.cache,
            c.cache_index,
            c.max_pages,
            c.max_working,
            TRANSACTION_WORKING_BYTES as isize - c.max_working,
        );
        eprintln!(
            "  measured for the pin \"{}\" ({label}, {}): Pin {{ what: \"{label}, {}\", transient: {}, \
             pages: {}, payload: {}, working: {}, max_pages: {}, max_working: {} }}",
            pin.what,
            op.what,
            op.what,
            c.transient,
            c.pages,
            c.payload,
            c.working,
            c.max_pages,
            c.max_working
        );
    }
    for (label, groups) in [("alone", &groups_alone), ("all five", &groups_combined)] {
        for (n, tried) in groups.joint.tries[..groups.joint.attempts]
            .iter()
            .enumerate()
        {
            let c = &tried.categories;
            eprintln!(
                "  joint try {n} ({label}): {} generation(s); highest in the try: pages {}, \
                 payload {}, working {}",
                tried.generations, c.max_pages, c.max_payload, c.max_working
            );
        }
    }
    let churns = [
        ("alone", &churn_alone),
        ("service-reachable", &churn_service),
        ("all five", &churn_combined),
    ];
    for (label, churn) in churns {
        let (before, after) = churn.blocks_less_cache();
        eprintln!(
            "  churn {label}: {} cycles; blocks less cache pages {before} -> {after} B ({:+} B); \
             live {} -> {} B; free blocks {} -> {}; cache {} -> {} (churned) -> {} B; churn \
             high-water {} B after a quarter, {} B at the end; peak {} B; {} allocations ({} a cycle)",
            churn.cycles,
            after as isize - before as isize,
            churn.before.requested,
            churn.after.requested,
            churn.before.free_blocks,
            churn.after.free_blocks,
            churn.cache_before,
            churn.cache_churned,
            churn.cache_after,
            churn.quarter_high_water,
            churn.end_high_water,
            churn.peak,
            churn.allocations,
            churn.allocations / churn.cycles,
        );
    }
    let combined = runs.iter().find(|run| run.name == "all five").unwrap();
    // Per-item figures against their bounds, from one run each.
    let cache_run = &runs[1];
    let cache_index = grew(
        cache_run.at("started").live_less_cache(),
        cache_run.at("cache full").live_less_cache(),
        "the cache's index",
    );
    let index_entries = (SERVICE_CACHE_BYTES - cache_run.at("started").cache) / PAGE_SIZE;
    let sessions = grew(
        combined.at("cache full").live_less_cache(),
        combined.at("1,024 recorded").live_less_cache(),
        "the session tables",
    );
    let waiting = grew(
        combined
            .at("retired, cleaned, acknowledged")
            .live_less_cache(),
        combined.at("1,024 ended, 2,048 waiting").live_less_cache(),
        "the backlog",
    );
    // The reader table at its cap (#725), by run: its growth from 1,024 recorded sessions to
    // 1,024 readers bound besides them.
    let sessions_run = runs.iter().find(|run| run.name == "2 sessions").unwrap();
    let reader_tables =
        [("2 sessions", sessions_run), ("all five", combined)].map(|(label, run)| {
            let bytes = grew(
                run.at("1,024 recorded").live_less_cache(),
                run.at("1,024 readers bound").live_less_cache(),
                "the reader table",
            );
            (label, bytes)
        });
    let reader_table = reader_tables.iter().map(|(_, bytes)| *bytes).max().unwrap();
    // The heaviest state of the session structures (#725 review L1): the backlog, measured
    // directly in "all five", where the reader table is full (bound after "1,024 recorded")
    // and stays so through the ends: the growth from the full cache, before any session of
    // this boot, to 1,024 ended with 2,048 records waiting and no housekeeping between, outside
    // the cache's frames and index. The ends only add entries until housekeeping runs, so this
    // checkpoint is the phase's highest for these structures. It also counts anything else
    // still live then (the groups' and temporaries' leftovers), so it overstates them.
    let backlog_state = grew(
        combined.at("cache full").live_less_cache_and_index(),
        combined
            .at("1,024 ended, 2,048 waiting")
            .live_less_cache_and_index(),
        "the backlog with the reader table full",
    );
    // A cross-check by parts (the review's composition), each measured at its own state: the
    // 1,024 recorded sessions, what retirement frees (the backlog beyond the retired state,
    // outside the cache's index) and a full reader table. Their sum is not itself a proof of
    // a bound, so it is asserted against the line too, and the direct measurement above must
    // not exceed it: if the parts ever stop covering the real state, that check fails.
    let backlog_freed = grew(
        combined
            .at("retired, cleaned, acknowledged")
            .live_less_cache_and_index(),
        combined
            .at("1,024 ended, 2,048 waiting")
            .live_less_cache_and_index(),
        "the backlog freed by retirement",
    );
    let parts = sessions + backlog_freed + reader_table;
    eprintln!(
        "  cache index: {cache_index} B for {index_entries} more entries, {} B each (bound \
         {CACHE_INDEX_BYTES_PER_PAGE}); 1,024 recorded sessions: {sessions} B, {} B each (bound \
         {SESSION_TABLE_BYTES_PER_SESSION}); freed when 2,048 waiting records were retired and 1,024 \
         ends acknowledged: {waiting} B",
        cache_index / index_entries,
        sessions / MAX_SESSIONS,
    );
    for (label, bytes) in reader_tables {
        eprintln!(
            "  reader table ({label}): {bytes} B for {MAX_READER_SESSIONS} readers, {:.1} B each \
             (bound {READER_BINDING_BYTES_MAX})",
            bytes as f64 / MAX_READER_SESSIONS as f64,
        );
    }
    eprintln!(
        "  session_tables line {} B: 1,024 recorded sessions {sessions} B + a full reader table \
         {reader_table} B = {} B, {} B to spare (at least {SESSION_TABLES_SPARE_MIN_BYTES})",
        budget.session_tables,
        sessions + reader_table,
        budget.session_tables as isize - (sessions + reader_table) as isize,
    );
    eprintln!(
        "  session_tables line, the heaviest state (all five: 1,024 ended, 2,048 records \
         waiting, reader table full), measured directly: {backlog_state} B, {} B to spare; by \
         parts: recorded {sessions} + retirement frees {backlog_freed} + reader table \
         {reader_table} = {parts} B, {} B to spare (at least {SESSION_TABLES_SPARE_MIN_BYTES})",
        budget.session_tables as isize - backlog_state as isize,
        budget.session_tables as isize - parts as isize,
    );
    eprintln!(
        "HOST STRESS SUMMARY: all five at once, peak {} B requested, {} B in heap blocks, heap \
         high-water {} B of {HEAP_REGION_BYTES} B ({} B to spare); {} allocations; {} the heap could \
         not serve",
        combined.requested_peak,
        combined.blocks_peak,
        combined.high_water,
        combined.headroom(),
        combined.allocations,
        combined.failures,
    );

    // The two workloads (owner decision 3): what the service can be sent, and the maximum its
    // coordinator can form, which the budget lines are sized for.
    let service = runs
        .iter()
        .find(|run| run.name == "service-reachable")
        .unwrap();
    let named_lines = budget.heap - budget.remainder;
    for (workload, run, largest) in [
        ("service-reachable", service, &largest_service),
        (
            "maximum coordinator workload (all five)",
            combined,
            &largest_combined,
        ),
    ] {
        eprintln!(
            "WORKLOAD {workload}: peak {} B requested, high-water {} B ({} B to spare, floor \
             {HEADROOM_FLOOR_BYTES} B); peak against memory_budget's named lines ({named_lines} B): \
             {:+} B; largest service call {} B ({:?}, over {} B live, cache {} B before it)",
            run.requested_peak,
            run.high_water,
            run.headroom(),
            run.requested_peak as isize - named_lines as isize,
            largest.transient,
            largest.call,
            largest.before,
            largest.cache_before,
        );
    }
    eprintln!(
        "  the largest transaction: service-reachable {} B (a service call); maximum coordinator \
         workload {} B (the joint group); bound for a group (dirty plan + held payload + \
         transaction working) {GROUP_TRANSIENT_BOUND_BYTES} B",
        largest_service.transient,
        groups_combined.joint.group.transient(),
    );

    let mut failed = Vec::new();
    for churn in [&churn_alone, &churn_service, &churn_combined] {
        check(&mut failed, churn.cycles >= 4_096, || {
            format!("{} churn cycles", churn.cycles)
        });
        let (before, after) = churn.blocks_less_cache();
        check(
            &mut failed,
            after <= before + CHURN_BLOCK_MARGIN_BYTES,
            || format!("churn did not return its blocks: {before} -> {after} B: {churn:?}"),
        );
        check(
            &mut failed,
            churn.after.free_blocks <= churn.before.free_blocks + CHURN_FREE_BLOCK_MARGIN,
            || format!("free blocks grew during churn: {churn:?}"),
        );
        check(
            &mut failed,
            churn.cache_churned <= churn.cache_before && churn.cache_after == churn.cache_before,
            || format!("the cache: {churn:?}"),
        );
        check(
            &mut failed,
            churn.end_high_water <= churn.quarter_high_water + CREEP_MARGIN_BYTES,
            || format!("churn's high-water mark crept: {churn:?}"),
        );
    }
    // The classification's own cross-checks: the owners agree with the engine's and the
    // coordinator's counts.
    check(&mut failed, MISSIZED.load(Ordering::Relaxed) == 0, || {
        format!(
            "{} dirty pages or cache frames were not PAGE_SIZE",
            MISSIZED.load(Ordering::Relaxed)
        )
    });
    let every_group = [("alone", &groups_alone), ("all five", &groups_combined)]
        .into_iter()
        .flat_map(|(label, groups)| groups.each().map(move |(kind, group)| (label, kind, group)));
    for (label, kind, group) in every_group.clone() {
        check(&mut failed, group.payload_queued == group.held, || {
            format!("group {label}, {kind}: payload by owner is not what the coordinator holds: {group:?}")
        });
        check(
            &mut failed,
            group.cache_owned_before == group.cache_before
                && group.cache_owned_after == group.cache_after,
            || {
                format!("group {label}, {kind}: cache frames by owner are not the cache's count: {group:?}")
            },
        );
        check(&mut failed, group.left == (0, 0), || {
            format!("group {label}, {kind}: dirty pages or payload left after the run: {group:?}")
        });
    }
    for run in &runs {
        for point in &run.checkpoints {
            let owned = &point.owned;
            let entries = point.cache / PAGE_SIZE;
            check(
                &mut failed,
                owned.total() == point.live
                    && owned.cache == point.cache
                    && owned.dirty == 0
                    && owned.payload == 0
                    && owned.cache_index <= entries * CACHE_INDEX_BYTES_PER_PAGE
                    && (owned.cache_index > 0) == (entries > 0),
                || {
                    format!(
                        "{} at {}: owners {owned:?}, cache {} B ({entries} entries)",
                        run.name, point.name, point.cache
                    )
                },
            );
        }
    }
    // Each category against its own budget line (owner decision on PR #728), every group alone
    // and in the combined run and every try of the joint group's search: each category's
    // highest figure in the phase (whatever generation it fell in), and the unclaimed
    // page-sized blocks at the peak. The aggregate against the three lines together only where
    // the cache was full before each group (the combined run, the maximum coordinator
    // workload): alone, the transient is mostly the cache filling from the group's reads (the
    // cache's own lines).
    let within_lines = |categories: &Categories, held: usize| {
        categories.max_pages <= DIRTY_PLAN_BYTES as isize
            && categories.max_payload <= held as isize
            && held <= SERVICE_HELD_PAYLOAD_BYTES
            && categories.max_working <= TRANSACTION_WORKING_BYTES as isize
            && categories.unclaimed_page_sized <= UNCLAIMED_PAGE_BLOCKS_MAX * PAGE_SIZE as isize
    };
    for (label, kind, group) in every_group.clone() {
        check(
            &mut failed,
            within_lines(&group.categories, group.held),
            || format!("group {label}, {kind}: a category over its line: {group:?}"),
        );
    }
    // Every try of each joint search, cut ones (two generations) included: all three
    // categories at their highest in the try.
    for (label, groups) in [("alone", &groups_alone), ("all five", &groups_combined)] {
        for (n, tried) in groups.joint.tries[..groups.joint.attempts]
            .iter()
            .enumerate()
        {
            check(
                &mut failed,
                within_lines(&tried.categories, tried.held) && tried.payload_queued == tried.held,
                || format!("group {label}, joint try {n}: a category over its line: {tried:?}"),
            );
        }
    }
    for (_, kind, group) in every_group
        .clone()
        .filter(|(label, _, _)| *label == "all five")
    {
        check(
            &mut failed,
            group.transient() <= GROUP_TRANSIENT_BOUND_BYTES,
            || {
                format!("group all five, {kind}: transient {} B over the bound {GROUP_TRANSIENT_BOUND_BYTES} B: {group:?}", group.transient())
            },
        );
    }
    // The regression pins, two-sided: each group's own figures (`GROUP_PINS`), then the
    // service-reachable workload's largest requests (`REQUEST_PINS`; also against the lines,
    // with the payload exactly the request's data).
    let rebaseline = "fell below its pin by more than the slack: not a defect but a re-baseline \
                      trigger (a lower figure widens what the pin lets through); re-measure and \
                      update the pin in the PR, with the reason";
    let pinned = GROUP_PINS
        .iter()
        .zip(every_group)
        .map(|(pin, (label, kind, group))| {
            (pin, format!("group {label}, {kind}"), &group.categories)
        })
        .chain(REQUEST_PINS.iter().zip(&service_max).map(|(pin, max)| {
            (
                pin,
                format!("service-reachable, {}", max.what),
                &max.categories,
            )
        }));
    for (pin, what, categories) in pinned {
        let rose = pin.exceeded(categories);
        check(&mut failed, rose.is_empty(), || {
            format!("{what}: {rose:?} rose past its pin {pin:?}: {categories:?}")
        });
        let fell = pin.undershot(categories);
        check(&mut failed, fell.is_empty(), || {
            format!("{what}: {fell:?} {rebaseline}: pin {pin:?}: {categories:?}")
        });
    }
    for max in &service_max {
        let categories = &max.categories;
        check(
            &mut failed,
            within_lines(categories, max.data_len) && categories.payload == max.data_len as isize,
            || format!("service-reachable, {}: categories {categories:?}", max.what),
        );
    }
    // The service coordinator maximum (#731): the workload the working-memory line's claim
    // rests on. Each shape's own pins (two-sided, the same slacks), its categories against
    // their lines on the highs, the working-memory high with at least a working pin's slack
    // (16 KiB) to spare, and the held count exact: data and names, with the payload by owner
    // the data alone.
    for (pin, (label, op)) in OPERATION_PINS.iter().zip(operations) {
        let what = format!("service coordinator maximum, {label}, {}", op.what);
        let categories = &op.categories;
        let rose = pin.exceeded(categories);
        check(&mut failed, rose.is_empty(), || {
            format!("{what}: {rose:?} rose past its pin {pin:?}: {categories:?}")
        });
        let fell = pin.undershot(categories);
        check(&mut failed, fell.is_empty(), || {
            format!("{what}: {fell:?} {rebaseline}: pin {pin:?}: {categories:?}")
        });
        check(
            &mut failed,
            within_lines(categories, op.held)
                && categories.max_working + PIN_WORKING_SLACK <= TRANSACTION_WORKING_BYTES as isize
                && op.held == op.data + op.names
                && op.payload_queued == op.data
                && categories.payload == op.data as isize,
            || format!("{what}: {op:?}"),
        );
    }
    // The largest service call of each run that sends them, pinned two-sided.
    for (pin, (label, largest)) in LARGEST_CALL_PINS.iter().zip([
        ("service-reachable", &largest_service),
        ("all five", &largest_combined),
    ]) {
        check(
            &mut failed,
            largest.transient <= pin + PIN_CALL_SLACK,
            || format!("{label}: largest call rose past its pin {pin} B: {largest:?}"),
        );
        check(
            &mut failed,
            largest.transient + PIN_CALL_SLACK >= *pin,
            || format!("{label}: largest call {rebaseline}: pin {pin} B: {largest:?}"),
        );
    }
    // The budget lines sized for the maximum also cover every call the service can be sent.
    check(
        &mut failed,
        largest_service.transient <= GROUP_TRANSIENT_BOUND_BYTES,
        || format!("service-reachable: largest call {largest_service:?}"),
    );
    check(
        &mut failed,
        cache_index / index_entries <= CACHE_INDEX_BYTES_PER_PAGE,
        || format!("cache index {cache_index} B for {index_entries} entries"),
    );
    check(
        &mut failed,
        sessions / MAX_SESSIONS <= SESSION_TABLE_BYTES_PER_SESSION,
        || format!("{sessions} B for the session tables"),
    );
    // #725: each reader-table entry within its bound, and the session structures plus a full
    // reader table within the `session_tables` line with the stated spare.
    for (label, bytes) in reader_tables {
        check(
            &mut failed,
            bytes / MAX_READER_SESSIONS <= READER_BINDING_BYTES_MAX,
            || format!("{label}: {bytes} B for the reader table"),
        );
    }
    check(
        &mut failed,
        sessions + reader_table + SESSION_TABLES_SPARE_MIN_BYTES <= budget.session_tables,
        || {
            format!(
                "{sessions} B of session structures and {reader_table} B of reader table \
                 against the {} B session_tables line",
                budget.session_tables
            )
        },
    );
    // #725 review L1: the heaviest state too, directly and by parts, with the same spare.
    check(
        &mut failed,
        backlog_state + SESSION_TABLES_SPARE_MIN_BYTES <= budget.session_tables
            && parts + SESSION_TABLES_SPARE_MIN_BYTES <= budget.session_tables
            && backlog_state <= parts,
        || {
            format!(
                "the backlog with the reader table full: {backlog_state} B measured, {parts} B \
                 by parts, against the {} B session_tables line",
                budget.session_tables
            )
        },
    );
    for run in &runs {
        check(&mut failed, run.failures == 0, || {
            format!(
                "{}: the service heap could not serve {} allocations (first {} B)",
                run.name, run.failures, run.first_failure
            )
        });
        check(&mut failed, run.headroom() >= HEADROOM_FLOOR_BYTES, || {
            format!(
                "{}: {} B of the heap left above the high-water, under the floor \
                 {HEADROOM_FLOOR_BYTES} B",
                run.name,
                run.headroom()
            )
        });
        check(&mut failed, run.requested_peak < SERVICE_HEAP_BYTES, || {
            format!("{}: peak {} B", run.name, run.requested_peak)
        });
        // Everything returned, and the heap is one free block again.
        check(
            &mut failed,
            run.left.blocks == 0 && run.left.free_blocks == 1,
            || format!("{}: left {:?} after the drop", run.name, run.left),
        );
    }
    assert!(failed.is_empty(), "{failed:#?}");
}
