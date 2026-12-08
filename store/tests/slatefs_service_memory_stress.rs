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
//!    record on the volume, and a 1,025th session is refused (`NoSpace`).
//! 3. **A retirement backlog**: two earlier boots of 1,024 recorded sessions each, so the
//!    measured boot opens with 1,024 records of boot E − 2 waiting for retirement and 1,024 of
//!    E − 1 kept; then this boot's 1,024 sessions are ended with no housekeeping between, so
//!    2,048 records wait (`retiring`), 1,024 of them ended sessions of this boot.
//! 4. **A transaction at the budgets**: 64 operations (`MAX_GROUP_OPERATIONS`) queued at once
//!    holding exactly the service's 64 KiB write payload (`held_payload`), committed as one
//!    transaction of 64 payload pages allocated and 64 freed (`MAX_PAYLOAD_PAGES`); a control
//!    whose writes straddle two pages is cut by the planner at 32 operations (64 pages); and a
//!    group whose operations carry 8 mutations each is cut by the metadata budget
//!    (`MAX_METADATA_PAGES`). The service itself never queues more than one operation (it
//!    runs `begin`, `stage`, `commit` and `run` per request), so the groups are built under it,
//!    on the service's own coordinator (`coordinator_mut`, test hooks), with the service's
//!    coordinator options (`service_options`).
//! 5. **Churn**: thousands of sessions, 64 at a time, each admitted with a recorded outcome,
//!    ended, retired and acknowledged; live memory afterwards is within a stated margin of the
//!    figure before, and the heap's high-water mark does not creep.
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
use std::io::Write as _;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Instant;

use clean_slate_block::{BlockDevice, BlockDeviceId, BlockGeometry, BlockIoError};
use clean_slate_native_abi::storage_v2::{
    V2Completion, V2Header, V2Op, V2Record, V2Status, V2_COMPLETION_BYTES, V2_MAX_SLICE_BYTES,
};
use clean_slate_service_fixtures::{OBJECT_MAX_BUFFER_PAYLOAD_BYTES, OBJECT_SERVICE_REQUEST_BYTES};
use clean_slate_store::heap::{FreeListHeap, HEAP_ALIGN};
use clean_slate_store::slatefs::{
    commit_objects, format, Begun, Coordinator, DatasetClass, Disposition, MountOptions, Mutation,
    ObjectKind, RequestTag, Scope, SessionId, Volume, MAX_GROUP_OPERATIONS, MAX_PAYLOAD_PAGES,
    MAX_SESSIONS, PAGE_SIZE,
};
use clean_slate_store::slatefs_service::{
    memory_budget, service_format_request, service_options, Attested, CapabilityScopes,
    ServiceNames, SlateService, V2Request, SERVICE_CACHE_BYTES, SERVICE_HEAP_BYTES,
    SERVICE_HELD_PAYLOAD_BYTES, SESSION_TABLE_BYTES_PER_SESSION,
};

// ---------------------------------------------------------------------------------------
// The service's heap, on the host.

/// `FreeListHeap`'s block header: one alignment unit before each allocation, holding the
/// block's size (header included). Private in `heap.rs`; equal to `HEAP_ALIGN` there.
const HEADER: usize = HEAP_ALIGN;

#[repr(C, align(16))]
struct Region(UnsafeCell<[u8; SERVICE_HEAP_BYTES]>);
// SAFETY: the region is touched only through `HEAP`, under `LOCK`.
unsafe impl Sync for Region {}
static REGION: Region = Region(UnsafeCell::new([0; SERVICE_HEAP_BYTES]));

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
/// Heap blocks in use (headers and rounding included), and their peak.
static BLOCKS: AtomicUsize = AtomicUsize::new(0);
static BLOCKS_PEAK: AtomicUsize = AtomicUsize::new(0);
/// The highest byte above the region's start any block reached.
static HIGH_WATER: AtomicUsize = AtomicUsize::new(0);
static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);
/// Requests the heap could not satisfy (served by the system allocator instead), and the
/// size of the first.
static FAILURES: AtomicUsize = AtomicUsize::new(0);
static FIRST_FAILURE: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Whether this thread's allocations go to the service heap.
    static MEASURED: Cell<bool> = const { Cell::new(false) };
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
    at >= region_start() && at < region_start() + SERVICE_HEAP_BYTES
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
            HIGH_WATER.fetch_max(
                pointer as usize - HEADER + size - region_start(),
                Ordering::Relaxed,
            );
            let live = REQUESTED.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            REQUESTED_PEAK.fetch_max(live, Ordering::Relaxed);
            PHASE_PEAK.fetch_max(live, Ordering::Relaxed);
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
        unsafe {
            let size = block_size(pointer);
            (*HEAP.0.get()).free(std::ptr::NonNull::new_unchecked(pointer));
            BLOCKS.fetch_sub(size, Ordering::Relaxed);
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
        heap.init(REGION.0.get().cast::<u8>(), SERVICE_HEAP_BYTES);
    }
    for counter in [
        &REQUESTED,
        &REQUESTED_PEAK,
        &PHASE_PEAK,
        &BLOCKS_PEAK,
        &HIGH_WATER,
        &ALLOCATIONS,
        &FAILURES,
        &FIRST_FAILURE,
    ] {
        counter.store(0, Ordering::Relaxed);
    }
    unlock();
}

fn start_phase() {
    PHASE_PEAK.store(REQUESTED.load(Ordering::Relaxed), Ordering::Relaxed);
}

fn phase_peak() -> usize {
    PHASE_PEAK.load(Ordering::Relaxed)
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
/// How far live memory after churn may be from the figure before it: a few allocator-sized
/// slack blocks, never per session (64 KiB is under one session per 16 cycles at the bound).
const CHURN_MARGIN_BYTES: usize = 16 * 1024;
/// How far the heap's high-water mark may rise from the first quarter of churn to its end.
const CREEP_MARGIN_BYTES: usize = 16 * 1024;

const STRESS_ENV: &str = "SLATEFS_SERVICE_STRESS";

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
        let mut coordinator =
            Coordinator::start_boot(volume, ServiceNames, service_options()).unwrap();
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
        }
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
        let written = self.service.serve(
            &V2Request { header, attested },
            &self.staging[..input.len()],
            &mut self.out,
        );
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
        while self.service.idle() {
            steps += 1;
        }
        steps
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
/// the volume, and one more session is refused.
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
    assert_eq!(rig.service.holder_bindings(), MAX_SESSIONS);
    assert_eq!(
        rig.create(first + MAX_SESSIONS as u64, "x"),
        V2Status::NoSpace
    );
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
    /// The cache's resident page bytes before the group.
    cache_before: usize,
}

impl GroupRun {
    fn transient(&self) -> usize {
        self.peak - self.before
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
    let coordinator = rig.service.coordinator_mut().unwrap();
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
    let done = coordinator.run().unwrap();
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
    GroupRun {
        generations: used,
        first: generations[0].1,
        held,
        before,
        peak: phase_peak(),
        cache_before,
    }
}

/// Condition 4: three groups of `MAX_GROUP_OPERATIONS` from `sessions` (each recorded at
/// sequence `latest`). With `refill`, that session lists home before each group, so every
/// group starts with the cache full and its transient is not the cache filling.
fn groups(
    rig: &mut Rig,
    fixture: &Fixture,
    sessions: &[u64],
    latest: u64,
    refill: Option<u64>,
) -> Groups {
    let fill = |rig: &mut Rig| {
        if let Some(reader) = refill {
            rig.list_home(reader);
            prove_cache_full(rig);
        }
    };
    let scope = fixture.scope;
    let targets = &fixture.targets;
    let population = &fixture.population;
    // 64 in-page overwrites of 1 KiB, one per target: 64 payload pages allocated and 64 freed
    // (MAX_PAYLOAD_PAGES each way), 64 KiB held.
    fill(rig);
    let one_page = run_group(rig, sessions, latest + 1, &mut |i| {
        vec![Mutation::Write {
            scope,
            file: targets[i].id,
            epoch: targets[i].epoch,
            offset: 1024,
            data: vec![0xA1; GROUP_WRITE_BYTES],
            expected_revision: None,
        }]
    });
    // The control: each 1 KiB write straddles pages 0 and 1, so two payload pages each; the
    // planner refuses the 33rd member (66 pages) and the group takes two transactions.
    fill(rig);
    let straddling = run_group(rig, sessions, latest + 2, &mut |i| {
        vec![Mutation::Write {
            scope,
            file: targets[i].id,
            epoch: targets[i].epoch,
            offset: (PAGE_SIZE - GROUP_WRITE_BYTES / 2) as u64,
            data: vec![0xB2; GROUP_WRITE_BYTES],
            expected_revision: None,
        }]
    });
    // Eight mutations an operation: the 1 KiB write and seven extending truncates of files
    // spread over the namespace (a directory record each), so the metadata budget binds.
    let stride = population.len() / (GROUP * METADATA_MUTATIONS);
    fill(rig);
    let metadata = run_group(rig, sessions, latest + 3, &mut |i| {
        let mut mutations = Vec::with_capacity(METADATA_MUTATIONS);
        mutations.push(Mutation::Write {
            scope,
            file: targets[i].id,
            epoch: targets[i].epoch,
            offset: 0,
            data: vec![0xC3; GROUP_WRITE_BYTES],
            expected_revision: None,
        });
        for j in 1..METADATA_MUTATIONS {
            // Even indices; the targets are odd ones.
            let file = population[(i * METADATA_MUTATIONS + j) * stride / 2 * 2];
            mutations.push(Mutation::Truncate {
                scope,
                file: file.id,
                epoch: file.epoch,
                length: 1 + latest,
                expected_revision: None,
            });
        }
        mutations
    });
    Groups {
        one_page,
        straddling,
        metadata,
    }
}

/// Proves the groups reached the budgets.
fn prove_groups(groups: &Groups) {
    for group in [&groups.one_page, &groups.straddling, &groups.metadata] {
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
}

/// Ends `count` sessions from `first`.
fn end_all(rig: &mut Rig, first: u64, count: usize) {
    for n in 0..count as u64 {
        rig.service.session_ended(first + n, first + n);
    }
}

/// Drains housekeeping and takes the acknowledgements; returns how many.
fn settle(rig: &mut Rig) -> usize {
    rig.drain();
    rig.service.take_acknowledgeable().len()
}

#[derive(Clone, Copy, Debug, Default)]
struct Churn {
    cycles: usize,
    /// Live before and after, and the cache's resident bytes then.
    before: HeapNow,
    after: HeapNow,
    cache_before: usize,
    cache_after: usize,
    /// The high-water mark after the first quarter and at the end.
    quarter_high_water: usize,
    end_high_water: usize,
    peak: usize,
}

/// Condition 5: `cycles` sessions, `CHURN_BATCH` at a time, from `first`: each recorded (a
/// truncate of `file` to its length), ended, retired and acknowledged.
fn churn(rig: &mut Rig, first: u64, cycles: usize, file: File) -> Churn {
    let mut result = Churn {
        cycles,
        before: heap_now(),
        cache_before: rig.coordinator().volume().cache_stats().resident_bytes,
        ..Churn::default()
    };
    // Sessions that only read (the lister) keep their holder binding.
    let readers = rig.service.holder_bindings();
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
        assert_eq!(rig.service.holder_bindings(), readers);
        if batch + 1 == batches / 4 {
            result.quarter_high_water = HIGH_WATER.load(Ordering::Relaxed);
        }
    }
    result.end_high_water = HIGH_WATER.load(Ordering::Relaxed);
    result.after = heap_now();
    result.cache_after = rig.coordinator().volume().cache_stats().resident_bytes;
    result.peak = phase_peak();
    result
}

// ---------------------------------------------------------------------------------------
// The measurements.

/// A named point in a run: requested bytes live, and the cache's resident page bytes.
#[derive(Clone, Copy, Debug)]
struct Checkpoint {
    name: &'static str,
    live: usize,
    cache: usize,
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

fn measure(name: &'static str, body: impl FnOnce(&mut Vec<Checkpoint>)) -> Run {
    let mut checkpoints = Vec::with_capacity(16);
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
    checkpoints.push(Checkpoint {
        name,
        live: REQUESTED.load(Ordering::Relaxed),
        cache: rig.coordinator().volume().cache_stats().resident_bytes,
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
    let group_sessions: Vec<u64> = (0..GROUP as u64)
        .map(|i| SESSIONS + i * (MAX_SESSIONS / GROUP) as u64)
        .collect();
    let churn_file = fixture.population[POPULATION - 1];
    let mut runs = Vec::with_capacity(8);
    let mut groups_alone = Groups::default();
    let mut groups_combined = Groups::default();
    let mut churn_alone = None;
    let mut churn_combined = Churn::default();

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
        assert_eq!(rig.list_home(SESSIONS), POPULATION);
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
        groups_alone = groups(&mut rig, &fixture, &group_sessions, 1, None);
        prove_groups(&groups_alone);
        checkpoint(cp, "groups run", &rig);
        drop(rig.into_device());
    }));

    let device = fixture.plain.clone();
    runs.push(measure("5 churn", |cp| {
        let mut rig = Rig::start(device, scopes, home);
        // The cache is filled first, so that its own growth is not read as churn's.
        rig.list_home(CHURN - 1);
        prove_cache_full(&rig);
        checkpoint(cp, "cache full", &rig);
        churn_alone = Some(churn(&mut rig, CHURN, size.churn_cycles, churn_file));
        checkpoint(cp, "churned", &rig);
        drop(rig.into_device());
    }));

    // All five at once.
    let device = fixture.backlog.clone();
    runs.push(measure("all five", |cp| {
        let mut rig = Rig::start(device, scopes, home);
        prove_backlog_at_open(&mut rig);
        checkpoint(cp, "opened with the backlog", &rig);
        rig.list_home(SESSIONS);
        prove_cache_full(&rig);
        checkpoint(cp, "cache full", &rig);
        admit_all(&mut rig, SESSIONS, MAX_SESSIONS);
        prove_sessions(&mut rig, SESSIONS);
        assert_eq!(rig.coordinator().retiring(), MAX_SESSIONS);
        checkpoint(cp, "1,024 recorded", &rig);
        // Writes invalidate cached pages: listed again, the cache is full before each group.
        groups_combined = groups(&mut rig, &fixture, &group_sessions, 1, Some(SESSIONS));
        prove_groups(&groups_combined);
        checkpoint(cp, "groups run", &rig);
        rig.list_home(SESSIONS);
        prove_cache_full(&rig);
        checkpoint(cp, "cache full again", &rig);
        end_all(&mut rig, SESSIONS, MAX_SESSIONS);
        prove_ended_backlog(&rig);
        checkpoint(cp, "1,024 ended, 2,048 waiting", &rig);
        assert_eq!(settle(&mut rig), MAX_SESSIONS);
        assert_eq!(rig.coordinator().retiring(), 0);
        checkpoint(cp, "retired, acknowledged", &rig);
        // A different reader: the ended sessions are not presented again.
        rig.list_home(CHURN - 1);
        prove_cache_full(&rig);
        checkpoint(cp, "cache full again", &rig);
        churn_combined = churn(&mut rig, CHURN, size.churn_cycles, churn_file);
        checkpoint(cp, "churned", &rig);
        drop(rig.into_device());
    }));

    // The report, outside the measurement.
    let budget = memory_budget(SERVICE_CACHE_BYTES, SERVICE_HELD_PAYLOAD_BYTES).unwrap();
    let predicted = budget.heap - budget.remainder;
    eprintln!(
        "HOST STRESS (#719; not the QEMU gate), every figure MEASURED on the service's FreeListHeap \
         over {SERVICE_HEAP_BYTES} B: {} churn cycles{}; setup {setup_seconds:.1} s. memory_budget \
         ESTIMATE: fixed parts {predicted} B (cache {}, dirty plan {}, held payload {}, cache index {}, \
         ipc {}, session tables {}), remainder {} B",
        size.churn_cycles,
        if size.full { " (full)" } else { "" },
        budget.cache,
        budget.dirty_plan,
        budget.held_payload,
        budget.cache_index,
        budget.ipc,
        budget.session_tables,
        budget.remainder,
    );
    for run in &runs {
        eprintln!(
            "  {:<13} requested peak {:>9} B ({:+} B against the fixed parts), blocks peak {:>9} B, \
             high-water {:>9} B ({:.1}% of the heap, {} B to spare); {} allocations, {} the heap \
             could not serve (first {} B); after the drop {} B in {} free block(s); {:.1} s",
            run.name,
            run.requested_peak,
            run.requested_peak as isize - predicted as isize,
            run.blocks_peak,
            run.high_water,
            run.high_water as f64 * 100.0 / SERVICE_HEAP_BYTES as f64,
            SERVICE_HEAP_BYTES as isize - run.high_water as isize,
            run.allocations,
            run.failures,
            run.first_failure,
            run.left.blocks,
            run.left.free_blocks,
            run.seconds,
        );
        for point in &run.checkpoints {
            eprintln!(
                "      {:<44} {:>9} B live, cache {:>9} B, live less cache pages {:>9} B",
                point.name,
                point.live,
                point.cache,
                point.live - point.cache
            );
        }
    }
    for (label, groups) in [("alone", &groups_alone), ("all five", &groups_combined)] {
        for (kind, group) in [
            ("one-page", &groups.one_page),
            ("straddling", &groups.straddling),
            ("8 mutations", &groups.metadata),
        ] {
            eprintln!(
                "  group {label}, {kind}: {} generation(s), {} members in the first; held {} B; \
                 transient {} B over {} B, cache {} B before",
                group.generations,
                group.first,
                group.held,
                group.transient(),
                group.before,
                group.cache_before,
            );
        }
    }
    for (label, churn) in [
        ("alone", churn_alone.as_ref()),
        ("all five", Some(&churn_combined)),
    ] {
        if let Some(churn) = churn {
            eprintln!(
                "  churn {label}: {} cycles; live {} -> {} B ({:+} B), blocks {} -> {} B, free blocks \
                 {} -> {}, cache {} -> {} B; high-water {} B after a quarter, {} B at the end; peak {} B",
                churn.cycles,
                churn.before.requested,
                churn.after.requested,
                churn.after.requested as isize - churn.before.requested as isize,
                churn.before.blocks,
                churn.after.blocks,
                churn.before.free_blocks,
                churn.after.free_blocks,
                churn.cache_before,
                churn.cache_after,
                churn.quarter_high_water,
                churn.end_high_water,
                churn.peak,
            );
        }
    }
    let combined = runs.last().unwrap();
    eprintln!(
        "HOST STRESS SUMMARY: all five at once, peak {} B requested, {} B in heap blocks, heap \
         high-water {} B of {SERVICE_HEAP_BYTES} B ({} B to spare); memory_budget's fixed parts {predicted} B; \
         {} allocations; {} the heap could not serve",
        combined.requested_peak,
        combined.blocks_peak,
        combined.high_water,
        SERVICE_HEAP_BYTES - combined.high_water.min(SERVICE_HEAP_BYTES),
        combined.allocations,
        combined.failures,
    );

    for run in &runs {
        assert_eq!(
            run.failures, 0,
            "{}: the service heap could not serve an allocation",
            run.name
        );
        assert!(run.high_water < SERVICE_HEAP_BYTES, "{run:?}");
        assert!(run.requested_peak < SERVICE_HEAP_BYTES, "{run:?}");
        // Everything returned, and the heap is one free block again.
        assert_eq!(
            run.left.blocks, 0,
            "{}: blocks left after the drop",
            run.name
        );
        assert_eq!(
            run.left.free_blocks, 1,
            "{}: the heap did not coalesce",
            run.name
        );
    }
    // The session tables at `MAX_SESSIONS`, recorded, against their bound (the cache full and
    // its pages taken out on both sides).
    let points = &combined.checkpoints;
    let sessions =
        (points[2].live - points[2].cache).saturating_sub(points[1].live - points[1].cache);
    eprintln!(
        "  1,024 recorded sessions: {sessions} B, {} B each (bound {SESSION_TABLE_BYTES_PER_SESSION})",
        sessions / MAX_SESSIONS
    );
    assert!(
        sessions / MAX_SESSIONS <= SESSION_TABLE_BYTES_PER_SESSION,
        "{sessions} B for the session tables"
    );
    for churn in churn_alone.iter().chain([&churn_combined]) {
        assert!(churn.cycles >= 4_096);
        assert!(
            churn.after.requested <= churn.before.requested + CHURN_MARGIN_BYTES,
            "memory not returned after churn: {churn:?}"
        );
        assert!(
            churn.end_high_water <= churn.quarter_high_water + CREEP_MARGIN_BYTES,
            "the heap's high-water mark crept during churn: {churn:?}"
        );
    }
}
