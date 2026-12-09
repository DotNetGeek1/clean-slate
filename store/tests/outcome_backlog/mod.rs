//! Shared by the #718 tests (bounded memory for outcome records at coordinator open): a
//! preallocated RAM disk that counts its I/O, and volumes whose outcome records are built
//! through the engine, one boot after another, with retirement held back.
//!
//! Retirement is held back by never making an idle housekeeping call: the coordinator retires
//! only in an idle `run_once` (or `run` with nothing queued), and the builder calls `run` only
//! with requests queued, so every earlier boot's records stay on the volume.

#![allow(dead_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use clean_slate_block::{BlockDevice, BlockDeviceId, BlockGeometry, BlockIoError};
use clean_slate_store::slatefs::{
    format, outcome_key, Begun, Coordinator, CoordinatorOptions, Disposition, MountOptions,
    Mutation, ObjectError, Outcome, RequestTag, Scope, SessionId, Volume, MAX_GROUP_OPERATIONS,
    MAX_SESSIONS, STATUS_OK,
};
use clean_slate_store::slatefs_service::{service_format_request, ServiceNames};

/// 32 MiB: 43,008 outcome records (42 boots of 1,024) take about a tenth of it.
pub const PAGES: u64 = 8192;
/// A dataset no volume here has: every request's truncate fails `NotFound` before it writes,
/// and the failure is recorded as its outcome (the cheapest request that leaves a record).
pub const MISSING: u64 = 0x7_0000;

/// The system allocator, counting the bytes requested on a thread while that thread measures
/// ([`measure`]); other threads (tests running beside it) are not counted. A binary that
/// measures registers it as its `#[global_allocator]`.
pub struct Counting;

thread_local! {
    static MEASURING: Cell<bool> = const { Cell::new(false) };
    /// Bytes requested less bytes released since the measurement started (blocks made before
    /// it and freed during it make it negative).
    static LIVE: Cell<isize> = const { Cell::new(0) };
    static PEAK: Cell<isize> = const { Cell::new(0) };
}

fn count(delta: isize) {
    let _ = MEASURING.try_with(|measuring| {
        if measuring.get() {
            let live = LIVE.with(|live| {
                live.set(live.get() + delta);
                live.get()
            });
            PEAK.with(|peak| peak.set(peak.get().max(live)));
        }
    });
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            count(layout.size() as isize);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
        count(-(layout.size() as isize));
    }
}

/// What a measured call held: its peak above what was live when it started, and what it
/// still held when it returned (its result included), both in bytes requested.
#[derive(Clone, Copy, Debug)]
pub struct Heap {
    pub peak: usize,
    pub kept: isize,
}

/// Runs `f`, counting this thread's allocations (requires [`Counting`] as the binary's global
/// allocator).
pub fn measure<T>(f: impl FnOnce() -> T) -> (T, Heap) {
    LIVE.with(|live| live.set(0));
    PEAK.with(|peak| peak.set(0));
    MEASURING.with(|measuring| measuring.set(true));
    let result = f();
    MEASURING.with(|measuring| measuring.set(false));
    let heap = Heap {
        peak: PEAK.with(Cell::get).max(0) as usize,
        kept: LIVE.with(Cell::get),
    };
    (result, heap)
}

/// A RAM disk of 512-byte sectors that allocates only when made or cloned, counting its I/O.
pub struct Ram {
    pub bytes: Vec<u8>,
    geometry: BlockGeometry,
    pub reads: u64,
    pub read_bytes: u64,
    pub writes: u64,
    pub flushes: u64,
}

impl Ram {
    pub fn new(pages: u64) -> Self {
        let sectors = pages * 8;
        Self {
            bytes: vec![0; (sectors * 512) as usize],
            geometry: BlockGeometry::new(BlockDeviceId::new(718), 512, sectors, 8, false).unwrap(),
            reads: 0,
            read_bytes: 0,
            writes: 0,
            flushes: 0,
        }
    }

    /// A formatted volume for the service (outcome and orphan records).
    pub fn formatted() -> Self {
        let mut device = Self::new(PAGES);
        format(
            &mut device,
            &service_format_request(512, PAGES, *b"outcome-backlog!"),
        )
        .unwrap();
        device
    }

    /// Clears the I/O counters.
    pub fn reset_counts(&mut self) {
        self.reads = 0;
        self.read_bytes = 0;
        self.writes = 0;
        self.flushes = 0;
    }
}

impl Clone for Ram {
    /// A copy of the disk's bytes, with fresh counters.
    fn clone(&self) -> Self {
        Self {
            bytes: self.bytes.clone(),
            geometry: self.geometry,
            reads: 0,
            read_bytes: 0,
            writes: 0,
            flushes: 0,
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
        self.reads += 1;
        self.read_bytes += buffer.len() as u64;
        Ok(())
    }

    fn write_blocks(&mut self, lba: u64, blocks: u32, buffer: &[u8]) -> Result<(), BlockIoError> {
        self.geometry.validate_write(lba, blocks, buffer.len())?;
        let at = lba as usize * 512;
        self.bytes[at..at + buffer.len()].copy_from_slice(buffer);
        self.writes += 1;
        Ok(())
    }

    fn flush(&mut self) -> Result<(), BlockIoError> {
        self.flushes += 1;
        Ok(())
    }
}

pub type Coord<D> = Coordinator<D, ServiceNames>;

/// The request every built session sends as its sequence 1: a truncate of a file in a dataset
/// that does not exist, refused `NotFound` before it writes and recorded.
pub fn missing_truncate() -> Mutation {
    Mutation::Truncate {
        scope: Scope::dataset(MISSING),
        file: MISSING,
        epoch: 1,
        length: 0,
        expected_revision: None,
    }
}

/// Sessions `first..first + count` of the coordinator's boot each send one recorded request,
/// in groups of [`MAX_GROUP_OPERATIONS`]. Never an idle call, so nothing is retired.
pub fn record_sessions<D: BlockDevice>(coord: &mut Coord<D>, first: u64, count: u64) {
    let epoch = coord.boot_epoch();
    let mut number = first;
    let end = first + count;
    while number < end {
        let group = (end - number).min(MAX_GROUP_OPERATIONS as u64);
        for session in number..number + group {
            let id = SessionId::new(epoch, session);
            coord.admit(id).unwrap();
            let Begun::Operation(operation) = coord.begin(id, 1, RequestTag(session)).unwrap()
            else {
                panic!("session {session} is new");
            };
            coord.stage(operation, missing_truncate()).unwrap();
            coord.commit(operation).unwrap();
        }
        let done = coord.run().unwrap();
        assert_eq!(done.len() as u64, group);
        for completion in done {
            match &completion.disposition {
                Disposition::Durable(outcome) => {
                    assert_eq!(outcome.status, ObjectError::NotFound.status())
                }
                other => panic!("{completion:?}: {other:?}"),
            }
        }
        number += group;
    }
}

/// A new boot of `device` with `per_boot` recorded sessions (numbers 1 to `per_boot`).
pub fn boot_with_records<D: BlockDevice>(device: D, per_boot: u64) -> D {
    let volume = Volume::mount(device, MountOptions::default()).unwrap();
    let mut coord =
        Coordinator::start_boot(volume, ServiceNames, CoordinatorOptions::default()).unwrap();
    record_sessions(&mut coord, 1, per_boot);
    coord.into_parts().0.into_device()
}

/// A fresh volume booted once per entry of `per_boot`, each boot with that many recorded
/// sessions (numbers 1 up; each answered `NotFound`, tag = its number).
pub fn boots(per_boot: &[u64]) -> Ram {
    let mut disk = Ram::formatted();
    for count in per_boot {
        disk = boot_with_records(disk, *count);
    }
    disk
}

/// A record value the volume could hold: sequence 1, `generation` as given.
pub fn outcome(generation: u64) -> Outcome {
    Outcome {
        sequence: 1,
        tag: RequestTag(1),
        status: STATUS_OK,
        result: Vec::new(),
        generation,
    }
}

/// Raw security-tree writes below the coordinator (the hostile-volume tests' method): each
/// `(key, value)` inserted, in commits of at most 256.
pub fn plant_raw(disk: Ram, records: &[(Vec<u8>, Vec<u8>)]) -> Ram {
    let mut volume = Volume::mount(disk, MountOptions::default()).unwrap();
    for chunk in records.chunks(256) {
        volume
            .commit(|tx| {
                let parts = tx.parts();
                for (key, value) in chunk {
                    parts.security.insert(
                        parts.store,
                        parts.space,
                        parts.generation,
                        key,
                        value,
                    )?;
                }
                Ok(())
            })
            .unwrap();
    }
    volume.into_device()
}

/// Plants a well-formed record (of the volume's current generation) for each session.
pub fn plant(disk: &Ram, sessions: &[SessionId]) -> Ram {
    let generation = Volume::mount(disk.clone(), MountOptions { read_only: true })
        .unwrap()
        .generation();
    let value = outcome(generation).encode().unwrap();
    let records: Vec<(Vec<u8>, Vec<u8>)> = sessions
        .iter()
        .map(|session| (outcome_key(session).to_vec(), value.clone()))
        .collect();
    plant_raw(disk.clone(), &records)
}

/// Boots a fresh volume up to the largest of `epochs`, each boot with [`MAX_SESSIONS`]
/// recorded sessions, and returns a copy of the disk after each boot named in `epochs`
/// (ascending): after boot k the volume's boot epoch is k and it holds k × 1,024 records, of
/// which (k − 2) × 1,024 are older than the previous boot for a `resume` or `read_only` at
/// epoch k, and (k − 1) × 1,024 for the `start_boot` that makes epoch k + 1.
pub fn backlog_volumes(epochs: &[u64]) -> Vec<(u64, Ram)> {
    let mut device = Ram::formatted();
    let mut out = Vec::new();
    let last = epochs.iter().copied().max().unwrap_or(0);
    for epoch in 1..=last {
        device = boot_with_records(device, MAX_SESSIONS as u64);
        if epochs.contains(&epoch) {
            out.push((epoch, device.clone()));
        }
    }
    out
}
