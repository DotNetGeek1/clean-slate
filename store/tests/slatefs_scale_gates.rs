//! SlateFS FS3 scale and budget gates (#549). `docs/SLATEFS-CORE.md` section 9 ("Scale
//! gates" and the 8 MiB service budget) is the contract; the amendment log entry for #549
//! records the measured figures and how to run the full variant.
//!
//! One workload runs on two volumes of different sizes (the larger holds four times the
//! objects on a larger volume, see [`Size`]), each on a RAM disk with 4096-byte sectors that
//! counts its requests and allocates nothing after it is made:
//!
//! 1. Generated objects: one folder of 250 files per commit through the object layer
//!    (#542), up to the size's object count.
//! 2. A file of many pages (#543), then 4 KiB overwrites in it at seeded pages: each
//!    overwrite's device writes, flushes and pages allocated are recorded.
//! 3. Single-object creates, one per commit, and groups of 64 requests from 64 sessions
//!    through the commit coordinator (#544): latency and flushes.
//! 4. A remount: the pages mount reads, against the pages it validates.
//!
//! The engine's heap is counted from before the first mount to the end of the coordinator
//! phase by this binary's global allocator (the device's image is allocated before
//! measuring and never grows; see [`MemDevice`]).
//!
//! Two kinds of result, kept apart:
//!
//! - Correctness and structural gates
//!   (`correctness_and_structural_gates_hold_at_two_volume_sizes`): every commit publishes,
//!   reads return what was written, the scrubs are clean, mount reads exactly the pages it
//!   validates and no more at the larger size, an overwrite writes only its pages' paths,
//!   commits take three flushes, and the engine's heap does not grow with the volume. A
//!   failure here is a broken engine (or a finding against the spec), never "just slow".
//! - Benchmark thresholds (`benchmark_thresholds_are_reported_apart_from_correctness`):
//!   p95 latencies and mount time against generous limits. A failure here says the run was
//!   slow, not that the engine is wrong; if the workload itself failed, this test says so
//!   and leaves the failure to the correctness test.
//!
//! The figures against the 8 MiB service budget are reported, not gated: the pass/fail
//! memory gate belongs to the storage service in QEMU (#550).
//!
//! Bounded by default (1,000 and 4,000 objects, a 128 KiB cache), which is what PR checks
//! run. `SLATEFS_SCALE_GATES=N` multiplies the object counts, the large file and the cache
//! (the cache up to the default 4 MiB); `SLATEFS_SCALE_GATES=250` is the full variant, a
//! million objects at the larger size and the default cache: run it by hand in release,
//! `cargo test -p clean-slate-store --release --test slatefs_scale_gates -- --nocapture`.

mod slatefs_testkit;

use std::alloc::{GlobalAlloc, Layout, System};
use std::io::Write as _;
use std::ops::Bound;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use clean_slate_block::fault_device::SplitMix64 as Rng;
use clean_slate_block::{BlockDevice, BlockGeometry, BlockIoError};
use clean_slate_store::slatefs::RequestTag;
use clean_slate_store::slatefs::{
    check_volume_namespace, commit_objects, extent_key, format, free_tree_identity,
    read_deferred_list, read_free_tree, read_objects, BTree, Begun, CacheStats, Committed,
    Coordinator, CoordinatorOptions, DatasetClass, Disposition, Features, MountOptions, Mutation,
    NameCheck, ObjectError, ObjectKind, ObjectWriter, PageRef, PlanSummary, Scope, SessionId,
    Volume, DEFAULT_CACHE_BYTES, DIRECTORY_DATASET_TAG, DIRTY_PLAN_BYTES, FIRST_TREE_PAGE,
    INCOMPAT_OUTCOME_RECORDS, MAX_GROUP_OPERATIONS, MAX_IO_BYTES, MAX_LIST_ENTRIES,
    MAX_PAYLOAD_PAGES, PAGE_REF_BYTES, PAGE_SIZE, STATUS_OK, VOLUME_RECORD_KEY,
};
use clean_slate_store::slatefs::{PageStore, SlateError};
use slatefs_testkit::{check_scrub, data_identity, Disk};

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

/// Starts a measurement: the peak becomes the bytes live now, which are returned.
fn start_measuring() -> usize {
    let now = CURRENT.load(Ordering::Relaxed);
    PEAK.store(now, Ordering::Relaxed);
    now
}

fn peak_since(base: usize) -> usize {
    PEAK.load(Ordering::Relaxed).saturating_sub(base)
}

/// Starts a phase of a measurement from `base`: the peak restarts at the bytes live now, so
/// [`peak_since`] at the phase's end is that phase's peak. The whole measurement's peak is
/// the largest phase peak.
fn start_phase() {
    PEAK.store(CURRENT.load(Ordering::Relaxed), Ordering::Relaxed);
}

fn live_since(base: usize) -> usize {
    CURRENT.load(Ordering::Relaxed).saturating_sub(base)
}

// ---------------------------------------------------------------------------------------
// Sizes and limits.

const SCALE_ENV: &str = "SLATEFS_SCALE_GATES";
/// The scale of the full variant: a million objects at the larger size.
const FULL_SCALE: u64 = 250;
const SMALL_OBJECTS: u64 = 1_000;
const LARGE_OBJECTS: u64 = 4_000;
/// Files per folder, and per build commit (with their folder).
const FOLDER_FILES: u64 = 250;
/// The cache at scale 1; it grows with the scale up to the default.
const SMALL_CACHE_BYTES: usize = 32 * PAGE_SIZE;
const OVERWRITES: usize = 20;
const CREATE_SAMPLES: usize = 40;
const GROUP_SESSIONS: u64 = MAX_GROUP_OPERATIONS as u64;
const GROUP_ROUNDS: usize = 8;
/// The engine's heap besides its cache and one dirty plan (decoded nodes, allocator state,
/// the cache's index, the coordinator's state, mount scratch): an eighth of the service
/// budget, a bound on scratch, not a tuned figure.
const SCRATCH_ALLOWANCE_BYTES: usize = SERVICE_BUDGET_BYTES / 8;
const SEED: u64 = 0x549_0000;
const PAGE: u64 = PAGE_SIZE as u64;

/// Section 9's service budget, which the measured heap is reported against.
const SERVICE_BUDGET_BYTES: usize = 8 * 1024 * 1024;

/// Benchmark thresholds: generous for an unoptimised build on a shared CI host. Exceeding
/// one is a performance report, never a correctness failure.
const CREATE_P95_LIMIT: Duration = Duration::from_millis(250);
const OVERWRITE_P95_LIMIT: Duration = Duration::from_millis(250);
const GROUP_P95_LIMIT: Duration = Duration::from_millis(4_000);
const MOUNT_LIMIT: Duration = Duration::from_millis(1_000);

fn scale() -> u64 {
    std::env::var(SCALE_ENV)
        .ok()
        .and_then(|value| value.parse().ok())
        .filter(|scale| *scale >= 1)
        .unwrap_or(1)
}

#[derive(Clone, Copy, Debug)]
struct Size {
    /// Files, besides one folder per [`FOLDER_FILES`] of them.
    objects: u64,
    /// The overwritten file's pages: 2.56 per hundred objects (25,600, 100 MiB, at a
    /// million), and at least two full transactions of payload, so every size's fill holds
    /// the largest payload plan (a smaller file would make a smaller volume's heap peak look
    /// lower for a reason that has nothing to do with its size).
    file_pages: u64,
    /// Volume pages: room for the metadata (about one page per 20 objects measured), the
    /// file and the deferred-free churn, growing with the objects.
    pages: u64,
    cache_bytes: usize,
}

impl Size {
    fn new(objects: u64, scale: u64) -> Self {
        let file_pages = (objects * 256 / 10_000).max(2 * MAX_PAYLOAD_PAGES);
        Self {
            objects,
            file_pages,
            pages: 1_024 + objects / 6 + 2 * file_pages,
            cache_bytes: DEFAULT_CACHE_BYTES
                .min(SMALL_CACHE_BYTES * usize::try_from(scale).unwrap_or(usize::MAX)),
        }
    }
}

// ---------------------------------------------------------------------------------------
// The device.

/// A RAM disk with 4096-byte sectors (one request per page) that counts its requests. Its
/// image is allocated when it is made, before any measurement, and nothing after.
struct MemDevice {
    geometry: BlockGeometry,
    bytes: Vec<u8>,
    /// Reads past the selector pages: node and payload pages.
    page_reads: u64,
    selector_reads: u64,
    writes: u64,
    flushes: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Counts {
    page_reads: u64,
    selector_reads: u64,
    writes: u64,
    flushes: u64,
}

impl Counts {
    fn since(self, earlier: Self) -> Self {
        Self {
            page_reads: self.page_reads - earlier.page_reads,
            selector_reads: self.selector_reads - earlier.selector_reads,
            writes: self.writes - earlier.writes,
            flushes: self.flushes - earlier.flushes,
        }
    }
}

impl MemDevice {
    fn new(geometry: BlockGeometry, pages: u64) -> Self {
        Self {
            geometry,
            bytes: vec![0; usize::try_from(pages).expect("pages fit usize") * PAGE_SIZE],
            page_reads: 0,
            selector_reads: 0,
            writes: 0,
            flushes: 0,
        }
    }

    const fn counts(&self) -> Counts {
        Counts {
            page_reads: self.page_reads,
            selector_reads: self.selector_reads,
            writes: self.writes,
            flushes: self.flushes,
        }
    }

    fn reset_counts(&mut self) {
        self.page_reads = 0;
        self.selector_reads = 0;
        self.writes = 0;
        self.flushes = 0;
    }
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
        if lba < FIRST_TREE_PAGE {
            self.selector_reads += 1;
        } else {
            self.page_reads += 1;
        }
        let start = lba as usize * PAGE_SIZE;
        buffer.copy_from_slice(&self.bytes[start..start + buffer.len()]);
        Ok(())
    }

    fn write_blocks(&mut self, lba: u64, _blocks: u32, buffer: &[u8]) -> Result<(), BlockIoError> {
        self.writes += 1;
        let start = lba as usize * PAGE_SIZE;
        self.bytes[start..start + buffer.len()].copy_from_slice(buffer);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), BlockIoError> {
        self.flushes += 1;
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------
// The workload.

struct Nfc;

impl NameCheck for Nfc {
    fn unicode_version(&self) -> u32 {
        clean_slate_names::UNICODE_VERSION
    }

    fn is_nfc(&self, name: &str) -> bool {
        clean_slate_names::validate(name.as_bytes()).is_ok()
    }
}

/// Commits `build` and returns its value and the plan summary; anything but a published
/// generation is a correctness failure.
fn commit<T>(
    volume: &mut Volume<MemDevice>,
    what: &str,
    build: impl FnOnce(&mut ObjectWriter<'_>) -> Result<T, ObjectError>,
) -> Result<(T, PlanSummary), String> {
    let (value, committed) =
        commit_objects(volume, &Nfc, build).map_err(|error| format!("{what}: {error:?}"))?;
    match committed {
        Committed::Published { summary, .. } => Ok((value, *summary)),
        other => Err(format!("{what}: nothing published: {other:?}")),
    }
}

fn ensure(condition: bool, failure: impl FnOnce() -> String) -> Result<(), String> {
    if condition {
        Ok(())
    } else {
        Err(failure())
    }
}

/// The 95th percentile (nearest rank) of `samples`.
fn p95(samples: &[Duration]) -> Duration {
    let mut sorted = samples.to_vec();
    sorted.sort();
    let rank = (sorted.len() * 95).div_ceil(100).max(1);
    sorted.get(rank - 1).copied().unwrap_or_default()
}

fn median(samples: &[Duration]) -> Duration {
    let mut sorted = samples.to_vec();
    sorted.sort();
    sorted.get(sorted.len() / 2).copied().unwrap_or_default()
}

fn max(samples: &[Duration]) -> Duration {
    samples.iter().copied().max().unwrap_or_default()
}

fn ms(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1000.0
}

/// What one size measured.
#[derive(Clone, Debug, Default)]
struct Report {
    objects: u64,
    folders: u64,
    volume_pages: u64,
    cache_bytes: usize,
    /// Pages held by the current roots at the end (metadata, payload, allocator nodes).
    pages_in_use: u64,

    build_commits: u64,
    build_time: Duration,
    build_counts: Counts,
    build_commit_p95: Duration,

    file_pages: u64,
    /// Height of the dataset's data tree after the overwrites.
    data_height: usize,
    /// Device writes of each overwrite's commit (pages and selector copies).
    overwrite_writes_max: u64,
    overwrite_writes_min: u64,
    overwrite_flushes_max: u64,
    overwrite_flushes_min: u64,
    /// Pages the overwrite's generation newly holds besides the allocator's own nodes.
    overwrite_pages_max: u64,
    /// The allocator's own new nodes (free tree and deferred list).
    overwrite_allocator_max: u64,
    /// The sum of the paths an overwrite may rewrite: the payload page, the data-tree paths
    /// to the extent and to the file's record, the directory path and the security path.
    overwrite_path_bound: u64,
    overwrite_p95: Duration,
    overwrite_median: Duration,

    create_p95: Duration,
    create_median: Duration,
    create_max: Duration,
    create_flushes_max: u64,
    create_flushes_min: u64,
    create_writes_max: u64,

    group_requests: u64,
    group_generations_max: u64,
    group_flushes_max: u64,
    group_p95: Duration,
    group_median: Duration,

    /// Engine heap peak from before the first mount to the end of the coordinator phase.
    engine_peak: usize,
    /// The same at the end of the first half of the build, and of the whole build.
    engine_half_peak: usize,
    engine_build_peak: usize,
    /// The peak of each phase (mount and build, file fill, overwrites, single creates,
    /// coordinator groups), each from the same base.
    phase_peaks: [usize; 5],
    engine_live_at_end: usize,
    cache: CacheStats,

    mount_time: Duration,
    mount_heap_peak: usize,
    mount_page_reads: u64,
    mount_selector_reads: u64,
    mount_writes: u64,
    mount_misses: u64,
    /// The pages mount must validate (the free tree and list whole, the directory whole,
    /// each data tree's leftmost path, the security tree's path to the volume record).
    mount_validated: u64,
    free_ranges: usize,
    free_leaves: usize,
    free_nodes: usize,
    data_tree_nodes: usize,
}

/// Runs the workload on one size.
fn run_size(size: Size, seed: u64) -> Result<Report, String> {
    let disk = Disk::new(4096, 4096, size.pages);
    let mut request = disk.format_request();
    request.features = Features {
        incompatible: INCOMPAT_OUTCOME_RECORDS,
        ..Features::default()
    };
    let mut device = MemDevice::new(disk.geometry(), size.pages);
    format(&mut device, &request).map_err(|error| format!("format: {error:?}"))?;
    device.reset_counts();
    let folders = size.objects / FOLDER_FILES;
    let mut report = Report {
        objects: size.objects,
        folders,
        volume_pages: size.pages,
        cache_bytes: size.cache_bytes,
        file_pages: size.file_pages,
        ..Report::default()
    };

    // Everything the test itself keeps is allocated before measuring, so the measured
    // heap is the engine's (plus transient names and mutation lists of a few bytes each).
    let mut batch_times = Vec::with_capacity(usize::try_from(folders).unwrap_or(0));
    let mut overwrite_times = Vec::with_capacity(OVERWRITES);
    let mut create_times = Vec::with_capacity(CREATE_SAMPLES);
    let mut group_times = Vec::with_capacity(GROUP_ROUNDS);
    let mut targets = [0u64; OVERWRITES];
    let chunk = vec![0x77u8; MAX_IO_BYTES];
    let new_page = vec![0x99u8; PAGE_SIZE];
    let mut read_back = vec![0u8; PAGE_SIZE];
    let mut name: Vec<u8> = Vec::with_capacity(32);
    let mut folder_name: Vec<u8> = Vec::with_capacity(32);

    let base = start_measuring();
    let mut volume = Volume::mount_with_cache(device, MountOptions::default(), size.cache_bytes)
        .map_err(|failure| format!("mount: {:?}", failure.error))?;
    let (dataset, _) = commit(&mut volume, "dataset", |w| {
        w.create_dataset(DatasetClass::User, 1)
    })?;
    let a = dataset.dataset;
    let scope = Scope::dataset(a);

    // 1. Generated objects: a folder and its files per commit.
    let before = volume.device().counts();
    let started = Instant::now();
    for folder in 0..folders {
        let at = Instant::now();
        commit(&mut volume, "build", |w| {
            folder_name.clear();
            write!(folder_name, "d{folder:05}").expect("a name fits");
            let parent = w.create(&scope, a, &folder_name, ObjectKind::Folder, None)?;
            for file in 0..FOLDER_FILES {
                name.clear();
                write!(name, "f{:07}", folder * FOLDER_FILES + file).expect("a name fits");
                w.create(&scope, parent.id, &name, ObjectKind::File, None)?;
            }
            Ok(())
        })?;
        batch_times.push(at.elapsed());
        let cache = volume.cache_stats();
        ensure(cache.resident_bytes <= size.cache_bytes, || {
            format!("build commit {folder}: the cache holds {cache:?}")
        })?;
        if folder + 1 == folders / 2 {
            report.engine_half_peak = peak_since(base);
        }
    }
    report.build_time = started.elapsed();
    report.engine_build_peak = peak_since(base);
    report.phase_peaks[0] = report.engine_build_peak;
    report.build_commits = folders;
    report.build_counts = volume.device().counts().since(before);
    report.build_commit_p95 = p95(&batch_times);

    // 2. A large file, then 4 KiB overwrites in it.
    start_phase();
    let (file, _) = commit(&mut volume, "large file", |w| {
        w.create(&scope, a, b"large", ObjectKind::File, None)
    })?;
    let per_call = (MAX_IO_BYTES / PAGE_SIZE) as u64;
    let mut at = 0;
    while at < size.file_pages {
        commit(&mut volume, "fill", |w| {
            for call in 0..MAX_PAYLOAD_PAGES / per_call {
                let page = at + call * per_call;
                if page >= size.file_pages {
                    break;
                }
                let bytes = ((size.file_pages - page).min(per_call) * PAGE) as usize;
                w.write_at(
                    &scope,
                    file.id,
                    file.epoch,
                    page * PAGE,
                    &chunk[..bytes],
                    None,
                )?;
            }
            Ok(())
        })?;
        at += MAX_PAYLOAD_PAGES;
    }
    report.phase_peaks[1] = peak_since(base);
    start_phase();
    let mut rng = Rng(seed);
    report.overwrite_writes_min = u64::MAX;
    report.overwrite_flushes_min = u64::MAX;
    for target in &mut targets {
        *target = rng.below(size.file_pages as usize) as u64;
        let before = volume.device().counts();
        let started = Instant::now();
        let (_, summary) = commit(&mut volume, "overwrite", |w| {
            w.write_at(&scope, file.id, file.epoch, *target * PAGE, &new_page, None)
        })?;
        overwrite_times.push(started.elapsed());
        let counts = volume.device().counts().since(before);
        let own = summary.free_tree_pages.pages() + summary.list_pages.pages();
        report.overwrite_writes_max = report.overwrite_writes_max.max(counts.writes);
        report.overwrite_writes_min = report.overwrite_writes_min.min(counts.writes);
        report.overwrite_flushes_max = report.overwrite_flushes_max.max(counts.flushes);
        report.overwrite_flushes_min = report.overwrite_flushes_min.min(counts.flushes);
        report.overwrite_pages_max = report
            .overwrite_pages_max
            .max(summary.allocated.pages() - own);
        report.overwrite_allocator_max = report.overwrite_allocator_max.max(own);
        let got = read_objects(&mut volume, &Nfc, |r| {
            r.read_at(&scope, file.id, file.epoch, *target * PAGE, &mut read_back)
        })
        .map_err(|error| format!("read back page {target}: {error:?}"))?;
        ensure(got == PAGE_SIZE && read_back == new_page, || {
            format!("page {target} does not read back as overwritten")
        })?;
    }
    report.overwrite_p95 = p95(&overwrite_times);
    report.overwrite_median = median(&overwrite_times);
    let untouched = (0..size.file_pages)
        .find(|page| !targets.contains(page))
        .expect("more pages than overwrites");
    read_objects(&mut volume, &Nfc, |r| {
        r.read_at(
            &scope,
            file.id,
            file.epoch,
            untouched * PAGE,
            &mut read_back,
        )
    })
    .map_err(|error| format!("read page {untouched}: {error:?}"))?;
    ensure(read_back.iter().all(|byte| *byte == 0x77), || {
        format!("page {untouched} changed without being written")
    })?;
    let data_root = read_objects(&mut volume, &Nfc, |r| r.dataset(a))
        .map_err(|error| format!("dataset: {error:?}"))?
        .data_root;
    {
        let data = BTree::open(data_identity(a), data_root).map_err(|e| format!("{e:?}"))?;
        let directory = volume.directory().map_err(|e| format!("{e:?}"))?;
        let security = volume.security().map_err(|e| format!("{e:?}"))?;
        let mut reader = volume.reader().map_err(|e| format!("{e:?}"))?;
        let mut object_key = vec![0x02];
        object_key.extend_from_slice(&file.id.to_be_bytes());
        let mut directory_key = vec![DIRECTORY_DATASET_TAG];
        directory_key.extend_from_slice(&a.to_be_bytes());
        let paths = [
            data.path(&mut reader, &extent_key(file.id, targets[0])),
            data.path(&mut reader, &object_key),
            directory.path(&mut reader, &directory_key),
            security.path(&mut reader, &VOLUME_RECORD_KEY),
        ];
        let mut bound = 1;
        for path in paths {
            bound += path.map_err(|e| format!("path: {e:?}"))?.len() as u64;
        }
        report.overwrite_path_bound = bound;
        report.data_height = data
            .path(&mut reader, &object_key)
            .map_err(|e| format!("path: {e:?}"))?
            .len();
    }

    report.phase_peaks[2] = peak_since(base);

    // 3a. Single creates, one commit each.
    start_phase();
    let (latency, _) = commit(&mut volume, "latency folder", |w| {
        w.create(&scope, a, b"latency", ObjectKind::Folder, None)
    })?;
    report.create_flushes_min = u64::MAX;
    for index in 0..CREATE_SAMPLES {
        name.clear();
        write!(name, "l{index:05}").expect("a name fits");
        let before = volume.device().counts();
        let started = Instant::now();
        commit(&mut volume, "create", |w| {
            w.create(&scope, latency.id, &name, ObjectKind::File, None)
        })?;
        create_times.push(started.elapsed());
        let counts = volume.device().counts().since(before);
        report.create_flushes_max = report.create_flushes_max.max(counts.flushes);
        report.create_flushes_min = report.create_flushes_min.min(counts.flushes);
        report.create_writes_max = report.create_writes_max.max(counts.writes);
    }
    report.create_p95 = p95(&create_times);
    report.create_median = median(&create_times);
    report.create_max = max(&create_times);
    report.phase_peaks[3] = peak_since(base);

    // 3b. Groups of requests through the coordinator.
    start_phase();
    let (grouped, _) = commit(&mut volume, "group folder", |w| {
        w.create(&scope, a, b"grouped", ObjectKind::Folder, None)
    })?;
    let mut coordinator = Coordinator::start_boot(volume, Nfc, CoordinatorOptions::default())
        .map_err(|failure| format!("start boot: {:?}", failure.error))?;
    let epoch = coordinator.boot_epoch();
    for session in 0..GROUP_SESSIONS {
        coordinator
            .admit(SessionId::new(epoch, 1_000 + session))
            .map_err(|error| format!("admit {session}: {error:?}"))?;
    }
    for round in 0..GROUP_ROUNDS {
        for session in 0..GROUP_SESSIONS {
            let id = SessionId::new(epoch, 1_000 + session);
            let begun = coordinator
                .begin(id, round as u64 + 1, RequestTag::default())
                .map_err(|error| format!("begin: {error:?}"))?;
            let Begun::Operation(operation) = begun else {
                return Err(format!("round {round} session {session}: a duplicate"));
            };
            name.clear();
            write!(name, "g{round:03}-{session:03}").expect("a name fits");
            let mutation = Mutation::Create {
                scope,
                folder: grouped.id,
                name: name.clone(),
                kind: ObjectKind::File,
                expected_revision: None,
            };
            coordinator
                .stage(operation, mutation)
                .and_then(|()| coordinator.commit(operation))
                .map_err(|error| format!("submit: {error:?}"))?;
        }
        let before = coordinator.volume().device().counts();
        let started = Instant::now();
        let done = coordinator
            .run()
            .map_err(|error| format!("run: {error:?}"))?;
        group_times.push(started.elapsed());
        let counts = coordinator.volume().device().counts().since(before);
        ensure(done.len() as u64 == GROUP_SESSIONS, || {
            format!("round {round}: {} completions", done.len())
        })?;
        let mut generations = Vec::with_capacity(done.len());
        for completion in &done {
            match &completion.disposition {
                Disposition::Durable(outcome) if outcome.status == STATUS_OK => {
                    if !generations.contains(&outcome.generation) {
                        generations.push(outcome.generation);
                    }
                }
                other => return Err(format!("round {round}: {completion:?}: {other:?}")),
            }
        }
        report.group_generations_max = report.group_generations_max.max(generations.len() as u64);
        report.group_flushes_max = report.group_flushes_max.max(counts.flushes);
    }
    report.group_requests = GROUP_SESSIONS;
    report.group_p95 = p95(&group_times);
    report.group_median = median(&group_times);
    let (mut volume, _) = coordinator.into_parts();
    report.phase_peaks[4] = peak_since(base);

    report.engine_peak = report.phase_peaks.iter().copied().max().unwrap_or(0);
    report.engine_live_at_end = live_since(base);
    report.cache = volume.cache_stats();
    report.pages_in_use = volume.allocator().counters().used;

    // Correctness reads (not measured): sampled folders list their files in order, the
    // structural and page scrubs are clean.
    for folder in [0, folders / 2, folders - 1] {
        let names = read_objects(&mut volume, &Nfc, |r| {
            folder_name.clear();
            write!(folder_name, "d{folder:05}").expect("a name fits");
            let parent = r.lookup(&scope, a, &folder_name)?;
            let mut names = Vec::new();
            loop {
                let page = r.list(
                    &scope,
                    parent.id,
                    names.last().map(Vec::as_slice),
                    MAX_LIST_ENTRIES,
                    None,
                )?;
                let done = page.len() < MAX_LIST_ENTRIES;
                names.extend(page.into_iter().map(|info| info.name));
                if done {
                    return Ok(names);
                }
            }
        })
        .map_err(|error| format!("list folder {folder}: {error:?}"))?;
        let expected: Vec<Vec<u8>> = (0..FOLDER_FILES)
            .map(|file| format!("f{:07}", folder * FOLDER_FILES + file).into_bytes())
            .collect();
        ensure(names == expected, || {
            format!("folder {folder} lists {} names, not its files", names.len())
        })?;
    }
    {
        let namespace = check_volume_namespace(&mut volume)
            .map_err(|error| format!("namespace scrub: {error:?}"))?;
        ensure(namespace.is_clean(), || {
            format!("namespace findings: {:?}", namespace.findings)
        })?;
    }
    check_scrub(&mut volume)?;

    // 4. Remount: what mount reads, against what it validates.
    let mut device = volume.into_device();
    device.reset_counts();
    let base = start_measuring();
    let started = Instant::now();
    let mut volume = Volume::mount_with_cache(device, MountOptions::default(), size.cache_bytes)
        .map_err(|failure| format!("remount: {:?}", failure.error))?;
    report.mount_time = started.elapsed();
    report.mount_heap_peak = peak_since(base);
    let counts = volume.device().counts();
    report.mount_page_reads = counts.page_reads;
    report.mount_selector_reads = counts.selector_reads;
    report.mount_writes = counts.writes;
    report.mount_misses = volume.cache_stats().misses;
    let roots = volume.roots();
    let roots_features = volume.selector().features.incompatible;
    let directory = volume.directory().map_err(|e| format!("{e:?}"))?;
    let security = volume.security().map_err(|e| format!("{e:?}"))?;
    {
        let mut reader = volume.reader().map_err(|e| format!("{e:?}"))?;
        let free = BTree::open(
            free_tree_identity().map_err(|e| format!("{e:?}"))?,
            roots.free,
        )
        .and_then(|tree| tree.verify(&mut reader))
        .map_err(|error| format!("free tree: {error:?}"))?;
        let ranges = read_free_tree(&mut reader, roots.free, roots.page_count)
            .map_err(|error| format!("free tree: {error:?}"))?;
        let list = read_deferred_list(
            &mut reader,
            roots.deferred,
            roots.generation,
            roots.page_count,
        )
        .map_err(|error| format!("list: {error:?}"))?;
        let directory_stats = directory
            .verify(&mut reader)
            .map_err(|error| format!("directory: {error:?}"))?;
        security
            .verify(&mut reader)
            .map_err(|error| format!("security: {error:?}"))?;
        // The security tree's leftmost path (the volume record), and the pages mount's probes of
        // the gated tags read (#546: a key, outcome or orphan record on a volume without its
        // feature bit refuses the mount), counted once each.
        let mut security_pages = Recording {
            inner: &mut reader,
            pages: std::collections::BTreeSet::new(),
        };
        security
            .get(&mut security_pages, &[0x01])
            .map_err(|error| format!("security: {error:?}"))?;
        let features = roots_features;
        for (tag, bit) in [(0x03u8, 1u64), (0x05, 1 << 1), (0x08, 1 << 2)] {
            if features & bit != 0 {
                continue;
            }
            let (start, end) = ([tag], [tag + 1]);
            security
                .range(
                    &mut security_pages,
                    Bound::Included(&start[..]),
                    Bound::Excluded(&end[..]),
                )
                .and_then(|mut cursor| cursor.next(&mut security_pages))
                .map_err(|error| format!("security probe: {error:?}"))?;
        }
        let security_read = security_pages.pages.len();
        let mut validated = free.nodes + list.nodes.len() + directory_stats.nodes + security_read;
        let mut datasets = directory
            .range(&mut reader, Bound::Unbounded, Bound::Unbounded)
            .map_err(|e| format!("{e:?}"))?;
        while let Some(record) = datasets.next(&mut reader).map_err(|e| format!("{e:?}"))? {
            let id = u64::from_be_bytes(record.key[1..9].try_into().expect("a dataset key"));
            let root = PageRef::decode(&record.value[1..1 + PAGE_REF_BYTES])
                .map_err(|e| format!("{e:?}"))?;
            let stats = BTree::open(data_identity(id), root)
                .and_then(|tree| tree.verify(&mut reader))
                .map_err(|error| format!("data tree {id:#x}: {error:?}"))?;
            validated += stats.height;
            report.data_tree_nodes += stats.nodes;
        }
        report.mount_validated = validated as u64;
        report.free_ranges = ranges.ranges.len();
        report.free_leaves = free.leaves;
        report.free_nodes = free.nodes;
    }
    // The overwritten pages survived the remount.
    read_objects(&mut volume, &Nfc, |r| {
        r.read_at(
            &scope,
            file.id,
            file.epoch,
            targets[0] * PAGE,
            &mut read_back,
        )
    })
    .map_err(|error| format!("read after remount: {error:?}"))?;
    ensure(read_back == new_page, || {
        "an overwritten page changed across the remount".to_string()
    })?;
    Ok(report)
}

/// Both sizes, once per test binary: both tests read the same run.
fn reports() -> &'static Result<[Report; 2], String> {
    static REPORTS: OnceLock<Result<[Report; 2], String>> = OnceLock::new();
    REPORTS.get_or_init(|| {
        let scale = scale();
        let started = Instant::now();
        let small = run_size(Size::new(SMALL_OBJECTS * scale, scale), SEED)
            .map_err(|failure| format!("{} objects: {failure}", SMALL_OBJECTS * scale))?;
        let large = run_size(Size::new(LARGE_OBJECTS * scale, scale), SEED + 1)
            .map_err(|failure| format!("{} objects: {failure}", LARGE_OBJECTS * scale))?;
        eprintln!(
            "scale gates: scale {scale} ({}), {} build, workload {:.1} s",
            if scale >= FULL_SCALE {
                "full variant"
            } else {
                "bounded variant"
            },
            if cfg!(debug_assertions) {
                "debug"
            } else {
                "release"
            },
            started.elapsed().as_secs_f64()
        );
        Ok([small, large])
    })
}

fn kib(bytes: usize) -> f64 {
    bytes as f64 / 1024.0
}

fn print_report(report: &Report) {
    let peak = report.engine_peak;
    eprintln!(
        "scale gate, {} objects in {} folders, {} MiB volume, {} KiB cache:\n\
         \x20 build: {} commits in {:.2} s ({:.1} us per object), p95 commit {:.2} ms; device \
         {} page writes, {} flushes ({:.2} writes per object)\n\
         \x20 pages in use at the end: {} ({} MiB); data-tree nodes {}, height {}\n\
         \x20 4 KiB overwrite in a {}-page file: {}..{} device writes, {}..{} flushes, {} pages \
         besides the allocator's {} (path bound {}); p95 {:.3} ms, median {:.3} ms\n\
         \x20 single create per commit: {} flushes ({} min), up to {} device writes; p95 {:.3} \
         ms, median {:.3} ms, max {:.3} ms\n\
         \x20 coordinator group of {} requests: up to {} generations and {} flushes per run; \
         p95 {:.2} ms, median {:.2} ms per run\n\
         \x20 engine heap peak {} B ({:.1} KiB, {:.1}% of the 8 MiB service budget; build {} B, \
         its first half {} B); by phase (build, fill, overwrite, create, group) {:?} B; live at \
         the end {} B; cache {:?}\n\
         \x20 mount: {} page reads ({} validated, {} cache misses), {} selector reads, {} writes, \
         {:.3} ms, heap peak {} B; free tree {} ranges in {} leaves ({} nodes)",
        report.objects,
        report.folders,
        report.volume_pages * PAGE / (1024 * 1024),
        report.cache_bytes / 1024,
        report.build_commits,
        report.build_time.as_secs_f64(),
        report.build_time.as_secs_f64() * 1e6 / report.objects as f64,
        ms(report.build_commit_p95),
        report.build_counts.writes,
        report.build_counts.flushes,
        report.build_counts.writes as f64 / report.objects as f64,
        report.pages_in_use,
        report.pages_in_use * PAGE / (1024 * 1024),
        report.data_tree_nodes,
        report.data_height,
        report.file_pages,
        report.overwrite_writes_min,
        report.overwrite_writes_max,
        report.overwrite_flushes_min,
        report.overwrite_flushes_max,
        report.overwrite_pages_max,
        report.overwrite_allocator_max,
        report.overwrite_path_bound,
        ms(report.overwrite_p95),
        ms(report.overwrite_median),
        report.create_flushes_max,
        report.create_flushes_min,
        report.create_writes_max,
        ms(report.create_p95),
        ms(report.create_median),
        ms(report.create_max),
        report.group_requests,
        report.group_generations_max,
        report.group_flushes_max,
        ms(report.group_p95),
        ms(report.group_median),
        peak,
        kib(peak),
        peak as f64 * 100.0 / SERVICE_BUDGET_BYTES as f64,
        report.engine_build_peak,
        report.engine_half_peak,
        report.phase_peaks,
        report.engine_live_at_end,
        report.cache,
        report.mount_page_reads,
        report.mount_validated,
        report.mount_misses,
        report.mount_selector_reads,
        report.mount_writes,
        ms(report.mount_time),
        report.mount_heap_peak,
        report.free_ranges,
        report.free_leaves,
        report.free_nodes,
    );
    if report.cache.peak_bytes < DEFAULT_CACHE_BYTES {
        // Not measured: the cache never held the default 4 MiB here (a small budget, or a
        // workload whose writes invalidate more than it reads back), so add the difference.
        let estimate = peak - report.cache.peak_bytes.min(peak) + DEFAULT_CACHE_BYTES;
        eprintln!(
            "\x20 estimate, not measured: with the default {} KiB cache full instead of a {} KiB \
             cache peak, about {:.1} KiB ({:.1}% of the service budget)",
            DEFAULT_CACHE_BYTES / 1024,
            report.cache.peak_bytes / 1024,
            kib(estimate),
            estimate as f64 * 100.0 / SERVICE_BUDGET_BYTES as f64
        );
    }
}

// ---------------------------------------------------------------------------------------
// Correctness and structural gates.

#[test]
fn correctness_and_structural_gates_hold_at_two_volume_sizes() {
    let [small, large] = match reports() {
        Ok(reports) => reports,
        Err(failure) => panic!("CORRECTNESS FAILURE (not a benchmark): {failure}"),
    };
    for report in [small, large] {
        print_report(report);
    }
    let mut failures = Vec::new();
    let mut gate = |holds: bool, what: String| {
        if !holds {
            failures.push(what);
        }
    };

    // The two sizes really differ: four times the objects, a larger volume, more pages in
    // use and at least two and a half times the data-tree nodes (the file, the same size at
    // the bounded scale, dilutes the pages in use).
    gate(
        large.objects == 4 * small.objects
            && large.volume_pages > small.volume_pages
            && large.pages_in_use > small.pages_in_use
            && 2 * large.data_tree_nodes >= 5 * small.data_tree_nodes,
        format!(
            "the sizes do not differ enough: {} -> {} pages in use, {} -> {} data-tree nodes",
            small.pages_in_use, large.pages_in_use, small.data_tree_nodes, large.data_tree_nodes
        ),
    );
    for report in [small, large] {
        let at = report.objects;
        // Mount reads exactly what it validates, each page once, and nowhere near the data.
        gate(
            report.mount_page_reads == report.mount_validated
                && report.mount_misses == report.mount_validated,
            format!(
                "{at} objects: mount read {} pages ({} misses) but validates {}",
                report.mount_page_reads, report.mount_misses, report.mount_validated
            ),
        );
        gate(
            report.mount_selector_reads == 8,
            format!(
                "{at} objects: mount read {} selector sectors, not 8",
                report.mount_selector_reads
            ),
        );
        gate(
            report.mount_page_reads * 10 <= report.pages_in_use,
            format!(
                "{at} objects: mount read {} of {} pages in use",
                report.mount_page_reads, report.pages_in_use
            ),
        );
        // A commit is three flushes: pages, then each selector copy.
        gate(
            (report.overwrite_flushes_min, report.overwrite_flushes_max) == (3, 3)
                && (report.create_flushes_min, report.create_flushes_max) == (3, 3),
            format!(
                "{at} objects: overwrite flushes {}..{}, create flushes {}..{}",
                report.overwrite_flushes_min,
                report.overwrite_flushes_max,
                report.create_flushes_min,
                report.create_flushes_max
            ),
        );
        // A group of 64 queued requests is one commit.
        gate(
            report.group_generations_max == 1 && report.group_flushes_max == 3,
            format!(
                "{at} objects: a group of {} took up to {} generations and {} flushes",
                report.group_requests, report.group_generations_max, report.group_flushes_max
            ),
        );
        // An overwrite writes its page and the paths above it, and nothing else of the file.
        gate(
            report.overwrite_pages_max <= report.overwrite_path_bound,
            format!(
                "{at} objects: an overwrite wrote {} pages besides the allocator's, past its \
                 paths' {}",
                report.overwrite_pages_max, report.overwrite_path_bound
            ),
        );
        // The cache stays within its budget.
        gate(
            report.cache.peak_bytes <= report.cache_bytes,
            format!("{at} objects: cache {:?}", report.cache),
        );
        // The engine's heap: its cache, a dirty plan and bounded scratch, whatever the data.
        gate(
            report.engine_peak <= report.cache_bytes + DIRTY_PLAN_BYTES + SCRATCH_ALLOWANCE_BYTES,
            format!(
                "{at} objects: engine heap peak {} B over a {} B cache",
                report.engine_peak, report.cache_bytes
            ),
        );
    }
    // Growth with the data is judged across the two sizes below, not within one build: the
    // cache is still filling during a build's first half, so that comparison would measure
    // the cache warming up (the halves are reported).
    // No growth with the volume: four times the objects on a larger volume.
    gate(
        large.mount_page_reads <= small.mount_page_reads + 2,
        format!(
            "mount reads grew with the volume: {} -> {}",
            small.mount_page_reads, large.mount_page_reads
        ),
    );
    gate(
        large.mount_heap_peak <= small.mount_heap_peak + small.mount_heap_peak / 4,
        format!(
            "mount heap grew with the volume: {} B -> {} B",
            small.mount_heap_peak, large.mount_heap_peak
        ),
    );
    gate(
        large.engine_peak <= small.engine_peak + small.engine_peak / 4,
        format!(
            "engine heap grew with the volume: {} B -> {} B",
            small.engine_peak, large.engine_peak
        ),
    );
    let height_growth = (large.data_height - small.data_height.min(large.data_height)) as u64;
    gate(
        large.overwrite_pages_max <= small.overwrite_pages_max + 2 * height_growth,
        format!(
            "an overwrite's pages grew with the volume: {} -> {} (data-tree height {} -> {})",
            small.overwrite_pages_max,
            large.overwrite_pages_max,
            small.data_height,
            large.data_height
        ),
    );
    assert!(
        failures.is_empty(),
        "STRUCTURAL GATE FAILED (not a benchmark):\n  {}",
        failures.join("\n  ")
    );
}

// ---------------------------------------------------------------------------------------
// Benchmark thresholds.

#[test]
fn benchmark_thresholds_are_reported_apart_from_correctness() {
    let reports = match reports() {
        Ok(reports) => reports,
        Err(failure) => {
            // Not a pass: the correctness test fails the run with this failure.
            eprintln!(
                "no benchmark figures: the workload failed (see the correctness test): {failure}"
            );
            return;
        }
    };
    let mut slow = Vec::new();
    for report in reports {
        let at = report.objects;
        let checks = [
            (
                "p95 single-create commit",
                report.create_p95,
                CREATE_P95_LIMIT,
            ),
            (
                "p95 4 KiB overwrite commit",
                report.overwrite_p95,
                OVERWRITE_P95_LIMIT,
            ),
            (
                "p95 group run of 64 requests",
                report.group_p95,
                GROUP_P95_LIMIT,
            ),
            ("mount", report.mount_time, MOUNT_LIMIT),
        ];
        for (what, measured, limit) in checks {
            let verdict = if measured <= limit { "within" } else { "OVER" };
            eprintln!(
                "benchmark, {at} objects: {what} {:.3} ms, {verdict} the {:.0} ms threshold",
                ms(measured),
                ms(limit)
            );
            if measured > limit {
                slow.push(format!(
                    "{at} objects: {what} {:.3} ms over {:.0} ms",
                    ms(measured),
                    ms(limit)
                ));
            }
        }
    }
    assert!(
        slow.is_empty(),
        "BENCHMARK THRESHOLD EXCEEDED (performance, not correctness; the correctness test \
         judges the engine):\n  {}",
        slow.join("\n  ")
    );
}

/// Records the pages a read touches (the mount model above).
struct Recording<'a> {
    inner: &'a mut dyn PageStore,
    pages: std::collections::BTreeSet<u64>,
}

impl PageStore for Recording<'_> {
    fn read_page(&mut self, page: u64, buffer: &mut [u8]) -> Result<(), SlateError> {
        self.pages.insert(page);
        self.inner.read_page(page, buffer)
    }

    fn write_page(&mut self, _page: u64, _buffer: &[u8]) -> Result<(), SlateError> {
        Err(SlateError::Unsupported)
    }
}
