//! The storage service's program on a SlateFS disk (#550, `clean_slate_store::slatefs_loop`): which
//! engine a disk gets and what may be formatted, then the start order, the timer, session ends and
//! the answers of the loop, against a kernel that keeps the real one's rules.

mod slatefs_testkit;

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::rc::Rc;

use clean_slate_block::fault_device::{FaultConfig, FaultDevice};
use clean_slate_block::{BlockDevice, BlockGeometry, BlockIoError, BlockTransportError};
use clean_slate_native_abi::clock::SYSCALL_NR_CLOCK;
use clean_slate_native_abi::directory::{HOME_DIRECTORY_ID, STORAGE_PROBE_FOLDER_ID};
use clean_slate_native_abi::object::{
    OBJECT_OP_CREATE_FOLDER, OBJECT_OP_OPEN_FOLDER, OBJECT_OP_READ, OBJECT_OP_WRITE_AT,
    OBJECT_STATUS_OK, OBJECT_STATUS_STORE_ERROR, SYSCALL_NR_CAP_OBJECT,
};
use clean_slate_native_abi::service_ready::SYSCALL_NR_SERVICE_READY;
use clean_slate_native_abi::status::{STATUS_EACCES, STATUS_EEXIST, STATUS_EINVAL, STATUS_ENODATA};
use clean_slate_native_abi::storage_report::{StorageReportCode, OBJECT_SUBOP_SERVICE_REPORT};
use clean_slate_native_abi::storage_session::{
    ServiceNextArgs, SessionEnd, OBJECT_SERVICE_NEXT_GOT_SESSION_END,
    OBJECT_SERVICE_NEXT_TIMED_OUT, OBJECT_SUBOP_REPORT_BOOT_EPOCH, OBJECT_SUBOP_SESSION_END_DONE,
};
use clean_slate_native_abi::storage_v2::{
    V2Attestation, V2Completion, V2Header, V2Op, V2Record, V2Status, OBJECT_OP_V2_REQUEST,
    OBJECT_REQUEST_V2, V2_ATTESTATION_BYTES, V2_COMPLETION_BYTES, V2_HEADER_BYTES,
    V2_MAX_DATA_BYTES, V2_MAX_SLICE_BYTES,
};
use clean_slate_service_fixtures::ready_detail::StorageReadyDetail;
use clean_slate_service_fixtures::{
    encode_session_end, ObjectServiceRequest, OBJECT_MAX_BUFFER_PAYLOAD_BYTES,
    OBJECT_MAX_PAYLOAD_BYTES, OBJECT_REQUEST_STAGED, OBJECT_SERVICE_REQUEST_BYTES,
};
use clean_slate_store::slatefs::{
    check_outcome_records, CoordinatorFaults, MountOptions, Orphan, OrphanKind, SessionId, Volume,
    MAX_PAYLOAD_PAGES, PAGE_SIZE,
};
use clean_slate_store::slatefs_loop::{
    choose_engine, run, Engine, ServiceKernel, ServiceLoop, IDLE_STEPS_WITHOUT_CLOCK,
    NEW_DISK_ZERO_BYTES, TICK_US,
};
use clean_slate_store::slatefs_probe_disk::{format_probe_disk, ProbeDisk};
use clean_slate_store::slatefs_service::{detect, DiskKind, HeapFigures, HOUSEKEEPING_EVERY};
use clean_slate_store::{ObjectStore, OpenError, Opened, Probe, Refusal, StoreError};
use slatefs_testkit::{Disk, UUID};

const DISK: Disk = Disk::new(512, 512, 2048);
const PROBE: u64 = STORAGE_PROBE_FOLDER_ID;
const MIB: usize = NEW_DISK_ZERO_BYTES as usize;
const FAULT: BlockIoError = BlockIoError::Transport(BlockTransportError::DeviceFault);

// --- Disks -------------------------------------------------------------------------------------

/// A disk that counts what is read of it, can fail reads, and can answer a sector's later reads
/// from another disk.
#[derive(Clone)]
struct Dev {
    inner: FaultDevice,
    reads: Rc<Cell<u64>>,
    /// Bytes from the disk's start that were read, and the largest single read.
    read_to: Rc<Cell<u64>>,
    largest: Rc<Cell<usize>>,
    /// The read after this many good ones fails, and so does every later one unless only `once`.
    fail_after: Rc<Cell<Option<u64>>>,
    once: Rc<Cell<bool>>,
    /// The disk that answers from a sector's read of this number (from 0) on.
    later: Option<(u32, FaultDevice)>,
    seen: Rc<RefCell<BTreeMap<u64, u32>>>,
}

impl Dev {
    fn new(inner: FaultDevice) -> Self {
        Self {
            inner,
            reads: Rc::default(),
            read_to: Rc::default(),
            largest: Rc::default(),
            fail_after: Rc::default(),
            once: Rc::default(),
            later: None,
            seen: Rc::default(),
        }
    }

    /// `first` at each sector's first `reads` reads, `later` from then on.
    fn changing(first: FaultDevice, reads: u32, later: FaultDevice) -> Self {
        Self {
            later: Some((reads, later)),
            ..Self::new(first)
        }
    }
}

impl BlockDevice for Dev {
    fn geometry(&self) -> BlockGeometry {
        self.inner.geometry()
    }

    fn read_blocks(&mut self, lba: u64, blocks: u32, out: &mut [u8]) -> Result<(), BlockIoError> {
        if self
            .fail_after
            .get()
            .is_some_and(|good| self.reads.get() >= good)
        {
            if self.once.get() {
                self.fail_after.set(None);
            }
            return Err(FAULT);
        }
        self.reads.set(self.reads.get() + 1);
        let end = (lba + u64::from(blocks)) * u64::from(self.geometry().logical_block_size());
        self.read_to.set(self.read_to.get().max(end));
        self.largest.set(self.largest.get().max(out.len()));
        let Some((reads, later)) = &mut self.later else {
            return self.inner.read_blocks(lba, blocks, out);
        };
        let sector = out.len() / blocks as usize;
        let mut seen = self.seen.borrow_mut();
        for (lba, out) in (lba..).zip(out.chunks_exact_mut(sector)) {
            let before = seen.entry(lba).or_default();
            let disk = match *before >= *reads {
                true => &mut *later,
                false => &mut self.inner,
            };
            disk.read_blocks(lba, 1, out)?;
            *before += 1;
        }
        Ok(())
    }

    fn write_blocks(&mut self, lba: u64, blocks: u32, bytes: &[u8]) -> Result<(), BlockIoError> {
        self.inner.write_blocks(lba, blocks, bytes)
    }

    fn flush(&mut self) -> Result<(), BlockIoError> {
        self.inner.flush()
    }
}

/// One request over a sector read before and one that was not gets each from its own disk.
#[test]
fn the_changing_disk_changes_each_sector_by_itself() {
    let later = altered(&blank(), |image| image.fill(2));
    let mut device = Dev::changing(altered(&blank(), |image| image.fill(1)), 1, later);
    let mut bytes = [0; 3 * 512];
    device.read_blocks(1, 1, &mut bytes[..512]).unwrap();
    assert_eq!(bytes[..512], [1; 512]);
    device.read_blocks(0, 3, &mut bytes).unwrap();
    let sectors = [bytes[0], bytes[512], bytes[1024]];
    assert_eq!(sectors, [1, 2, 1]);
}

fn blank() -> FaultDevice {
    DISK.device(FaultConfig::default())
}

/// A v4 store with one object.
fn v4() -> FaultDevice {
    let (mut store, opened) = ObjectStore::open(blank()).unwrap();
    assert_eq!(opened, Opened::Formatted);
    store.write_object(1, "a", b"bytes").unwrap();
    store.commit().unwrap();
    DISK.device_from_image(&store.into_inner().durable_image())
}

/// Something neither engine knows, from the first sector on.
fn unknown() -> FaultDevice {
    altered(&blank(), |image| image[..4096].fill(0xA5))
}

fn probe_disk() -> (FaultDevice, ProbeDisk) {
    format_probe_disk(blank(), 512, DISK.pages, UUID).unwrap()
}

/// A SlateFS volume a boot has served and written a file to.
fn used() -> FaultDevice {
    let (device, _) = probe_disk();
    let mut kernel = Kernel::new(None);
    kernel.request(7, create(1, b"kept"), b"kept");
    kernel.stop = true;
    run(device.clone(), None, ROLE, &mut kernel).unwrap();
    assert_eq!(kernel.statuses(), [V2Status::Ok]);
    DISK.device_from_image(&device.durable_image())
}

/// A copy of `device` with its image changed.
fn altered(device: &FaultDevice, change: impl FnOnce(&mut [u8])) -> FaultDevice {
    let mut image = device.durable_image();
    change(&mut image);
    DISK.device_from_image(&image)
}

/// The four selector copies zeroed; their pages' other bytes are zero anyway.
fn without_selectors(image: &mut [u8]) {
    image[..4 * 4096].fill(0);
}

fn without_genesis(image: &mut [u8]) {
    image[..7 * 4096].fill(0);
}

// --- Engine choice -----------------------------------------------------------------------------

/// The disk is refused with `expected`, and is byte for byte what it was.
fn assert_refused(device: Dev, expected: OpenError, what: &str) {
    let disk = device.inner.clone();
    let (before, writes) = (disk.durable_image(), disk.write_count());
    match choose_engine(device, None) {
        Err(refused) => assert_eq!(refused, expected, "{what}"),
        Ok(Engine::SlateFs(_)) => panic!("{what}: taken for SlateFS"),
        Ok(Engine::V4(_, opened)) => panic!("{what}: {opened:?} by the v4 engine"),
    }
    assert_eq!(disk.write_count(), writes, "{what}: written to");
    assert_eq!(disk.flush_count(), 0, "{what}: flushed");
    assert!(disk.durable_image() == before, "{what}: changed");
}

const NOT_A_STORE: OpenError = OpenError::Refused(Refusal::NotAStore);

#[test]
fn each_known_disk_gets_its_engine_and_a_blank_one_is_formatted() {
    let device = blank();
    let Ok(Engine::V4(store, Opened::Formatted)) = choose_engine(Dev::new(device.clone()), None)
    else {
        panic!("a blank disk is formatted");
    };
    drop(store);
    assert_eq!(detect(&mut device.clone()).unwrap(), DiskKind::V4);

    let device = v4();
    let Ok(Engine::V4(store, Opened::Mounted)) = choose_engine(Dev::new(device.clone()), None)
    else {
        panic!("a v4 disk is mounted");
    };
    assert_eq!(store.read_object_by_id(1).unwrap(), b"bytes");
    assert_eq!(device.write_count(), 0);

    let device = used();
    assert!(matches!(
        choose_engine(Dev::new(device.clone()), None),
        Ok(Engine::SlateFs(_))
    ));
    assert_eq!(device.write_count(), 0);
}

/// The v4 engine alone looks at two sectors, and would format every one of these but the whole volume.
#[test]
fn a_damaged_slatefs_volume_is_refused_and_not_changed() {
    let used = used();
    let selectors = altered(&used, without_selectors);
    assert_eq!(detect(&mut selectors.clone()).unwrap(), DiskKind::Unknown);
    let genesis = altered(&used, without_genesis);
    assert_eq!(detect(&mut genesis.clone()).unwrap(), DiskKind::Blank);
    for (device, what) in [(selectors, "no selectors"), (genesis, "no genesis pages")] {
        assert_eq!(
            clean_slate_store::probe(&mut device.clone()).unwrap(),
            Probe::Blank,
            "the hazard"
        );
        assert_refused(Dev::new(device), NOT_A_STORE, what);
    }
    // Seen through a disk of 2,048-byte sectors, which SlateFS does not support.
    let wide = Disk::new(2048, 2048, DISK.pages);
    let whole = wide.device_from_image(&used.durable_image());
    assert_refused(Dev::new(whole), NOT_A_STORE, "2,048-byte sectors");
    let image = altered(&used, |image| image[..4096].fill(0)).durable_image();
    let device = wide.device_from_image(&image);
    assert_eq!(detect(&mut device.clone()).unwrap(), DiskKind::Blank);
    assert_refused(
        Dev::new(device),
        NOT_A_STORE,
        "2,048-byte sectors without page 0",
    );
}

/// The first 1 MiB, to its last byte and no further, in whole blocks of any size, at most a page a
/// request where a block is no larger.
#[test]
fn a_disk_is_new_only_if_its_first_mib_is_zero() {
    for sector in [512, 2048, 4096, 8192] {
        let sectors = (2 * MIB / sector as usize) as u64;
        let geometry = |most| {
            BlockGeometry::new(DISK.geometry().device_id(), sector, sectors, most, false).unwrap()
        };
        for most in [1, 3, 64] {
            let what = format!("sector {sector}, {most} a request");
            let with = |byte: Option<usize>| {
                let mut image = vec![0u8; 2 * MIB];
                if let Some(byte) = byte {
                    image[byte] = 1;
                }
                Dev::new(FaultDevice::from_image(geometry(most), &image))
            };
            for byte in [28 * 1024, 300_000, MIB - 1] {
                let what = format!("{what}, byte {byte}");
                assert_refused(with(Some(byte)), NOT_A_STORE, &what);
            }
            // The limit that remains: data further on is not seen.
            for byte in [None, Some(MIB)] {
                let device = with(byte);
                let opened = choose_engine(device.clone(), None);
                assert!(
                    matches!(opened, Ok(Engine::V4(_, Opened::Formatted))),
                    "{what}, byte {byte:?}"
                );
                assert_eq!(device.read_to.get(), MIB as u64, "{what}");
                assert!(
                    device.largest.get() <= (sector as usize).max(4096),
                    "{what}"
                );
            }
        }
    }
    // A block the first 1 MiB ends inside of is read whole.
    let geometry = BlockGeometry::new(DISK.geometry().device_id(), 3000, 700, 8, false).unwrap();
    let mut image = vec![0u8; 700 * 3000];
    image[MIB + 1] = 1;
    let device = Dev::new(FaultDevice::from_image(geometry, &image));
    assert_refused(device, NOT_A_STORE, "sector 3000");
}

#[test]
fn a_disk_smaller_than_a_mib_is_read_whole() {
    let small = Disk::new(512, 512, 100);
    let len = 100 * 4096;
    let device = Dev::new(small.device(FaultConfig::default()));
    let opened = choose_engine(device.clone(), None);
    assert!(matches!(opened, Ok(Engine::V4(_, Opened::Formatted))));
    assert_eq!(device.read_to.get(), len as u64);
    let mut image = vec![0u8; len];
    image[len - 1] = 1;
    let device = Dev::new(small.device_from_image(&image));
    assert_refused(device, NOT_A_STORE, "its last byte");
}

/// A v4 refusal keeps its own reason, whichever row it comes from.
#[test]
fn a_disk_v4_refuses_keeps_the_v4_reason() {
    let store = v4();
    let foreign = altered(&unknown(), |_| {});
    // The first two bytes of a fresh superblock: a format torn inside a sector.
    let torn = altered(&blank(), |image| {
        image[..2].copy_from_slice(&store.durable_image()[..2]);
    });
    let damaged = altered(&store, |image| {
        image[20] ^= 1;
        image[512 + 20] ^= 1;
    });
    for (device, kind, refusal) in [
        (foreign, DiskKind::Unknown, Refusal::NotAStore),
        (torn, DiskKind::Unknown, Refusal::InterruptedFormat),
        (damaged, DiskKind::V4, Refusal::SuperblocksInvalid),
    ] {
        assert_eq!(detect(&mut device.clone()).unwrap(), kind);
        assert!(matches!(
            ObjectStore::open(device.clone()),
            Err(OpenError::Refused(today)) if today == refusal
        ));
        assert_refused(
            Dev::new(device),
            OpenError::Refused(refusal),
            &format!("{refusal:?}"),
        );
    }
}

/// Whichever read fails, the error is returned as it is and nothing is written, though the disk
/// would answer the next read. (On a v4 disk every later read fails too: after one error alone the
/// v4 mount can go on with the other superblock, as `ObjectStore::open` does.)
#[test]
fn a_read_that_fails_is_returned_and_never_taken_for_a_blank_disk() {
    for (disk, what) in [
        (blank(), "blank"),
        (v4(), "v4"),
        (unknown(), "unknown"),
        (altered(&used(), without_selectors), "no selectors"),
        (altered(&used(), without_genesis), "no genesis pages"),
    ] {
        let mut failed = 0;
        for good in 0.. {
            let device = Dev::new(disk.clone());
            device.fail_after.set(Some(good));
            let once = what != "v4";
            device.once.set(once);
            let chosen = choose_engine(device.clone(), None);
            let all_read = match once {
                true => device.fail_after.get().is_some(),
                false => chosen.is_ok(),
            };
            if all_read {
                break;
            }
            assert!(
                matches!(chosen, Err(OpenError::Store(StoreError::Block(FAULT)))),
                "{what} after {good} reads"
            );
            assert_eq!(disk.write_count(), 0, "{what} after {good} reads");
            failed += 1;
        }
        assert!(failed >= 3, "{what}: {failed}");
    }
    let device = Dev::new(used());
    device.fail_after.set(Some(1));
    let error = OpenError::Store(StoreError::Block(FAULT));
    assert_refused(device, error, "SlateFS");
}

/// Only a disk read as blank throughout reaches the code that formats, whatever it says later.
#[test]
fn a_second_different_reading_never_formats() {
    let selectors = altered(&used(), without_selectors);
    for (first, later, what) in [
        (v4(), blank(), "v4, then zeros"),
        (unknown(), blank(), "unknown, then zeros"),
        (selectors, blank(), "no selectors, then zeros"),
        (unknown(), v4(), "unknown, then v4"),
        (blank(), unknown(), "blank, then unknown"),
    ] {
        assert_refused(Dev::changing(first, 1, later), NOT_A_STORE, what);
    }
    // From whichever read the disk turns blank.
    let selectors = altered(&used(), without_selectors);
    for first in [
        v4(),
        unknown(),
        selectors,
        altered(&used(), without_genesis),
    ] {
        for reads in 1..8 {
            let device = Dev::changing(first.clone(), reads, blank());
            let formatted = matches!(
                choose_engine(device.clone(), None),
                Ok(Engine::V4(_, Opened::Formatted))
            );
            assert!(!formatted, "after {reads} reads");
            assert_eq!(first.write_count(), 0, "after {reads} reads");
        }
    }
}

/// A restarted instance's disk is never looked at to choose the engine, and one that is no longer
/// the volume the boot serves is refused with nothing written, the service staying up.
#[test]
fn an_epoch_handed_over_always_means_slatefs() {
    let mut wiped = used();
    let epoch = 1;
    wiped = altered(&wiped, |image| image[..MIB].fill(0));
    let dead = Dev::new(used());
    dead.fail_after.set(Some(0));
    for (device, what) in [
        (Dev::new(blank()), "blank"),
        (Dev::new(v4()), "v4"),
        (Dev::new(unknown()), "unknown"),
        (Dev::new(wiped), "wiped"),
        (dead, "unreadable"),
    ] {
        let Ok(Engine::SlateFs(chosen)) = choose_engine(device.clone(), Some(epoch)) else {
            panic!("{what}: not SlateFS");
        };
        assert_eq!(device.reads.get(), 0, "{what}: the disk was asked");
        let before = device.inner.durable_image();
        let mut kernel = Kernel::new(Some(epoch));
        kernel.request(7, create(1, b"a"), b"a");
        kernel.request(7, list(), b"");
        kernel.stop = true;
        run(chosen, Some(epoch), ROLE, &mut kernel).unwrap();
        assert_eq!(kernel.statuses(), [V2Status::Corrupt; 2], "{what}");
        assert_eq!(
            kernel.reports()[0].0,
            StorageReportCode::MountRefused,
            "{what}"
        );
        assert_eq!(device.inner.write_count(), 0, "{what}");
        assert!(device.inner.durable_image() == before, "{what}");
    }
}

#[test]
fn an_existing_store_opens_as_before_and_a_blank_device_does_not() {
    let device = v4();
    let store = ObjectStore::open_existing(device.clone()).unwrap();
    let (today, _) = ObjectStore::open(device.clone()).unwrap();
    assert_eq!(store.objects(), today.objects());
    assert_eq!(store.committed_generation(), today.committed_generation());
    let device = blank();
    let refused = ObjectStore::open_existing(device.clone()).unwrap_err();
    assert_eq!(refused, NOT_A_STORE);
    assert_eq!(device.write_count(), 0);
}

// --- The kernel --------------------------------------------------------------------------------

const ROLE: u64 = 0x77;
/// What the test's kernel answers instead of blocking for ever.
const QUIET: u64 = 0x51E3;
const FIGURES: HeapFigures = HeapFigures {
    allocations: 11,
    in_use: 22,
    peak: 33,
    high_water: 44,
};

#[derive(Clone, Debug, PartialEq, Eq)]
enum Event {
    Epoch(u64),
    Report(StorageReportCode, u64, u64),
    Ready(StorageReadyDetail),
    /// Whether it takes session ends, its deadline in microseconds and the answer.
    Next(bool, Option<u64>, u64),
    Complete(u64, u64, Vec<u8>),
    /// A session end acknowledged.
    Done(u64),
}

/// The kernel's side of the service's calls: ends go before requests, then the stop notice, then
/// the deadline; the mode is fixed by the first call; an end is acknowledged only by whom it was
/// handed to, once.
struct Kernel {
    now_ns: u64,
    has_clock: bool,
    /// How far the clock moves at each call for work.
    step_ns: u64,
    epoch: Option<u64>,
    epoch_status: u64,
    complete_status: u64,
    next_number: u64,
    requests: VecDeque<([u8; OBJECT_SERVICE_REQUEST_BYTES], Vec<u8>)>,
    ends: VecDeque<SessionEnd>,
    held: BTreeSet<u64>,
    mode: Option<bool>,
    stop: bool,
    events: Vec<Event>,
}

impl Kernel {
    fn new(epoch: Option<u64>) -> Self {
        Self {
            now_ns: 5_000_000_000,
            has_clock: true,
            step_ns: 0,
            epoch,
            epoch_status: 0,
            complete_status: 0,
            next_number: 100,
            requests: VecDeque::new(),
            ends: VecDeque::new(),
            held: BTreeSet::new(),
            mode: None,
            stop: false,
            events: Vec::new(),
        }
    }

    fn now_us(&self) -> u64 {
        self.now_ns / 1_000
    }

    /// Queues `frame` with a number of its own, which is returned.
    fn queue(&mut self, mut frame: ObjectServiceRequest, input: &[u8]) -> u64 {
        self.next_number += 1;
        frame.request_id = self.next_number;
        self.requests.push_back((frame.encode(), input.to_vec()));
        self.next_number
    }

    /// Queues session `session`'s v2 request.
    fn request(&mut self, session: u64, header: V2Header, input: &[u8]) -> u64 {
        self.queue(v2_frame(session, header, input), input)
    }

    fn end(&mut self, session: u64) {
        let holder = 40 + session;
        self.ends.push_back(SessionEnd { holder, session });
    }

    fn take(&mut self) -> Vec<Event> {
        std::mem::take(&mut self.events)
    }

    /// The v2 statuses answered so far.
    fn statuses(&self) -> Vec<V2Status> {
        self.completions()
            .into_iter()
            .map(|(_, status, output)| {
                assert_eq!(status, OBJECT_STATUS_OK);
                V2Completion::decode(&output).unwrap().status
            })
            .collect()
    }

    fn completions(&self) -> Vec<(u64, u64, Vec<u8>)> {
        let mut done = Vec::new();
        for event in &self.events {
            if let Event::Complete(number, status, output) = event {
                done.push((*number, *status, output.clone()));
            }
        }
        done
    }

    fn reports(&self) -> Vec<(StorageReportCode, u64, u64)> {
        let mut reports = Vec::new();
        for event in &self.events {
            if let Event::Report(code, first, second) = event {
                reports.push((*code, *first, *second));
            }
        }
        reports
    }

    fn acknowledged(&self) -> Vec<u64> {
        let mut sessions = Vec::new();
        for event in &self.events {
            if let Event::Done(session) = event {
                sessions.push(*session);
            }
        }
        sessions
    }

    /// The deadlines and answers of the calls for work.
    fn waits(&self) -> Vec<(Option<u64>, u64)> {
        let mut waits = Vec::new();
        for event in &self.events {
            if let Event::Next(_, deadline, answer) = event {
                waits.push((*deadline, *answer));
            }
        }
        waits
    }

    fn work(&mut self, args: ServiceNextArgs, frame: &mut [u8], staging: &mut [u8]) -> u64 {
        if args.deadline_us.is_some() && !self.has_clock {
            return STATUS_EINVAL;
        }
        if args.takes_session_ends && self.epoch.is_none() {
            return STATUS_ENODATA;
        }
        assert_eq!(
            *self.mode.get_or_insert(args.takes_session_ends),
            args.takes_session_ends,
            "the mode changed"
        );
        if args.takes_session_ends {
            if let Some(end) = self.ends.pop_front() {
                assert!(self.held.insert(end.session));
                frame.copy_from_slice(&encode_session_end(end));
                return OBJECT_SERVICE_NEXT_GOT_SESSION_END;
            }
        }
        if let Some((request, input)) = self.requests.pop_front() {
            frame.copy_from_slice(&request);
            staging[..input.len()].copy_from_slice(&input);
            return 1;
        }
        if self.stop {
            return 0;
        }
        match args.deadline_us {
            Some(at) => {
                self.now_ns = self.now_ns.max(at * 1_000);
                OBJECT_SERVICE_NEXT_TIMED_OUT
            }
            None => QUIET,
        }
    }
}

impl ServiceKernel for Kernel {
    fn call(&mut self, nr: u64, args: [u64; 6]) -> u64 {
        match (nr, args[0]) {
            (SYSCALL_NR_CLOCK, 0) if self.has_clock => self.now_ns,
            (SYSCALL_NR_CLOCK, 0) => STATUS_EINVAL,
            (SYSCALL_NR_SERVICE_READY, detail) => {
                assert_eq!(args[1..], [0; 5]);
                self.events
                    .push(Event::Ready(StorageReadyDetail::decode(detail)));
                0
            }
            (SYSCALL_NR_CAP_OBJECT, OBJECT_SUBOP_REPORT_BOOT_EPOCH) => {
                assert_eq!((args[1], self.mode), (ROLE, None));
                self.events.push(Event::Epoch(args[2]));
                if self.epoch_status == 0 {
                    assert_eq!(self.epoch.replace(args[2]), None, "reported twice");
                }
                self.epoch_status
            }
            (SYSCALL_NR_CAP_OBJECT, OBJECT_SUBOP_SERVICE_REPORT) => {
                assert_eq!(args[1], ROLE);
                let code = StorageReportCode::from_u64(args[2]).unwrap();
                self.events.push(Event::Report(code, args[3], args[4]));
                0
            }
            (SYSCALL_NR_CAP_OBJECT, OBJECT_SUBOP_SESSION_END_DONE) => {
                assert_eq!(args[1], ROLE);
                assert!(self.held.remove(&args[2]), "session {} not held", args[2]);
                self.events.push(Event::Done(args[2]));
                0
            }
            _ => panic!("syscall {nr} {args:?}"),
        }
    }

    fn service_next(&mut self, role: u64, r9: u64, frame: &mut [u8], staging: &mut [u8]) -> u64 {
        assert_eq!(role, ROLE);
        assert_eq!(frame.len(), OBJECT_SERVICE_REQUEST_BYTES);
        assert_eq!(staging.len(), OBJECT_MAX_BUFFER_PAYLOAD_BYTES);
        let args = ServiceNextArgs::decode(r9).unwrap();
        self.now_ns += self.step_ns;
        let answer = self.work(args, frame, staging);
        self.events.push(Event::Next(
            args.takes_session_ends,
            args.deadline_us,
            answer,
        ));
        answer
    }

    fn service_complete(&mut self, role: u64, request: u64, status: u64, output: &[u8]) -> u64 {
        assert_eq!(role, ROLE);
        self.events
            .push(Event::Complete(request, status, output.to_vec()));
        self.complete_status
    }

    fn heap_figures(&self) -> HeapFigures {
        FIGURES
    }
}

/// A header on the probe's folder by its fixed ID.
fn on(op: V2Op, sequence: u64) -> V2Header {
    V2Header {
        sequence,
        object_id: PROBE,
        ..V2Header::new(op)
    }
}

fn create(sequence: u64, name: &[u8]) -> V2Header {
    V2Header {
        input_len: name.len() as u64,
        ..on(V2Op::CreateFile, sequence)
    }
}

fn list() -> V2Header {
    V2Header {
        arg: 64,
        ..on(V2Op::List, 0)
    }
}

/// The frame of a v2 request of kernel session `session` through the probe's capability.
fn v2_frame(session: u64, header: V2Header, input: &[u8]) -> ObjectServiceRequest {
    header.validate().expect("a header the kernel forwards");
    let attestation = V2Attestation {
        holder: 40 + session,
        session,
        capability: PROBE,
        rights: 0,
        capacity: V2_MAX_SLICE_BYTES as u64,
    };
    let len = input.len() as u64;
    let mut frame = ObjectServiceRequest::new(0, OBJECT_OP_V2_REQUEST, header.object_id, len);
    frame.flags = OBJECT_REQUEST_V2;
    frame.payload[..V2_HEADER_BYTES].copy_from_slice(&header.encode());
    frame.payload[V2_HEADER_BYTES..V2_HEADER_BYTES + V2_ATTESTATION_BYTES]
        .copy_from_slice(&attestation.encode());
    frame
}

type Loop = ServiceLoop<FaultDevice>;

fn start(device: &FaultDevice, epoch: Option<u64>) -> (Loop, Kernel) {
    let mut kernel = Kernel::new(epoch);
    let service = ServiceLoop::start(device.clone(), epoch, ROLE, &mut kernel).unwrap();
    (service, kernel)
}

/// Passes until the service waits with no deadline.
fn settle(service: &mut Loop, kernel: &mut Kernel) {
    for _ in 0..10_000 {
        match service.pass(kernel) {
            Ok(going) => assert!(going),
            Err(status) => return assert_eq!(status, QUIET),
        }
    }
    panic!("never quiet");
}

/// Exactly `passes` passes, none of which ends the service.
fn passes(service: &mut Loop, kernel: &mut Kernel, passes: usize) {
    for _ in 0..passes {
        assert_eq!(service.pass(kernel), Ok(true));
    }
}

fn inject(service: &mut Loop, faults: CoordinatorFaults) {
    let coordinator = service.service_mut().coordinator_mut().unwrap();
    coordinator.inject_faults(faults);
}

/// Closes the volume as a damaged alias record does.
fn close(service: &mut Loop) {
    let coordinator = service.service_mut().coordinator_mut().unwrap();
    coordinator.close_on_damaged_aliases();
    assert!(!service.service_mut().is_open());
}

/// The scheduled steps, of either kind, taken so far.
fn scheduled_steps(service: &mut Loop) -> u64 {
    let stats = service.service_mut().stats();
    stats.end_steps + stats.housekeeping_runs
}

fn generation(service: &mut Loop) -> u64 {
    let coordinator = service.service_mut().coordinator().unwrap();
    coordinator.volume().generation()
}

/// The outcome records `device` durably holds.
fn durable_records(device: &FaultDevice) -> usize {
    let copy = DISK.device_from_image(&device.durable_image());
    let mut volume = Volume::mount(copy, MountOptions { read_only: true }).unwrap();
    check_outcome_records(&mut volume).unwrap()
}

/// A volume whose orphan state is inconsistent: it opens, and is closed at once.
fn with_inconsistent_orphan(device: FaultDevice, made: &ProbeDisk) -> FaultDevice {
    let orphan = Orphan {
        dataset: made.other_file.dataset,
        object: made.other_file.id,
        epoch: made.other_file.epoch,
        kind: OrphanKind::Unlinked,
        session: SessionId::from_bytes([0; 16]),
        cursor: 0,
    };
    let mut volume = Volume::mount(device, MountOptions::default()).unwrap();
    volume
        .commit(|tx| {
            let parts = tx.parts();
            let (key, value) = (orphan.key(), orphan.encode());
            let security = parts.security;
            security.insert(parts.store, parts.space, parts.generation, &key, &value)?;
            Ok(())
        })
        .unwrap();
    volume.into_device()
}

// --- Start -------------------------------------------------------------------------------------

#[test]
fn the_boots_first_instance_reports_its_epoch_before_everything_else() {
    let (device, _) = probe_disk();
    let (mut service, mut kernel) = start(&device, None);
    let detail = StorageReadyDetail {
        formatted: false,
        generation: generation(&mut service),
        home_pending: 0,
    };
    assert_ne!(detail.generation, 0);
    settle(&mut service, &mut kernel);
    assert_eq!(
        kernel.take(),
        [
            Event::Epoch(1),
            Event::Report(StorageReportCode::Serving, 1, 0),
            Event::Report(StorageReportCode::SmallVolume, DISK.pages, 0),
            Event::Ready(detail),
            Event::Next(true, None, QUIET),
        ]
    );
}

#[test]
fn a_restarted_instance_resumes_and_does_not_report() {
    let device = used();
    let (mut service, mut kernel) = start(&device, Some(1));
    settle(&mut service, &mut kernel);
    let events = kernel.take();
    assert_eq!(
        events[0],
        Event::Report(StorageReportCode::Serving, 1, 1),
        "{events:?}"
    );
    assert!(!events.iter().any(|event| matches!(event, Event::Epoch(_))));
    assert_eq!(events.last(), Some(&Event::Next(true, None, QUIET)));
    assert_eq!(device.write_count(), 0, "resuming writes nothing");
    // The next boot does report, the epoch after.
    let (_, mut kernel) = start(&device, None);
    assert_eq!(kernel.take()[0], Event::Epoch(2));
}

#[test]
fn an_epoch_the_kernel_refuses_ends_the_service_before_it_takes_work() {
    let (device, _) = probe_disk();
    for status in [STATUS_EEXIST, STATUS_EINVAL, STATUS_EACCES] {
        let mut kernel = Kernel::new(None);
        kernel.epoch_status = status;
        kernel.request(7, create(1, b"a"), b"a");
        assert_eq!(run(device.clone(), None, ROLE, &mut kernel), Err(status));
        assert!(
            matches!(kernel.take()[..], [Event::Epoch(_)]),
            "nothing else"
        );
    }
}

/// Both kinds of volume that serve nobody: refused, and closed as it opened. The reason comes
/// before the ready line, no session end is asked for, and every request is `Corrupt`.
#[test]
fn a_volume_that_serves_nobody_asks_for_no_session_ends() {
    let refused = altered(&used(), |image| image[..MIB].fill(0));
    let (device, made) = probe_disk();
    let closed = with_inconsistent_orphan(device, &made);
    let (mut service, mut kernel) = start(&refused, Some(1));
    assert!(matches!(
        kernel.take()[..],
        [
            Event::Report(StorageReportCode::MountRefused, _, _),
            Event::Ready(StorageReadyDetail { generation: 0, .. })
        ]
    ));
    asks_in_mode_0(&mut service, &mut kernel);

    let (mut service, mut kernel) = start(&closed, None);
    let events = kernel.take();
    assert!(
        !events.iter().any(|event| matches!(event, Event::Epoch(_))),
        "it started no boot"
    );
    let reason = events
        .iter()
        .position(|event| {
            matches!(
                event,
                Event::Report(StorageReportCode::CleanupFailedClosed, ..)
            )
        })
        .unwrap();
    assert_eq!(reason, events.len() - 2);
    assert!(matches!(events[reason + 1], Event::Ready(_)));
    asks_in_mode_0(&mut service, &mut kernel);
}

/// The epoch a volume that closed as it opened holds is the last kernel boot's, whose sessions had
/// the numbers this boot's have: the kernel is not told it, and an instance that finds the volume
/// sound starts the boot.
#[test]
fn a_volume_closed_as_it_opens_never_hands_on_the_last_boots_epoch() {
    let (device, made) = probe_disk();
    let mut kernel = Kernel::new(None);
    kernel.stop = true;
    run(device.clone(), None, ROLE, &mut kernel).unwrap();
    assert_eq!(kernel.epoch, Some(1));
    let sound = DISK.device_from_image(&device.durable_image());
    let (mut service, kernel) = start(&with_inconsistent_orphan(device, &made), None);
    let service = service.service_mut();
    assert_eq!((service.is_serving(), service.is_open()), (true, false));
    assert_eq!(service.boot_epoch(), 1, "the last boot's");
    assert_eq!(kernel.epoch, None);
    let (_, kernel) = start(&sound, kernel.epoch);
    assert_eq!(kernel.epoch, Some(2));
}

fn asks_in_mode_0(service: &mut Loop, kernel: &mut Kernel) {
    kernel.request(7, create(1, b"a"), b"a");
    kernel.request(7, create(1, b"a"), b"a");
    kernel.request(8, list(), b"");
    kernel.end(7);
    settle(service, kernel);
    assert_eq!(kernel.statuses(), [V2Status::Corrupt; 3]);
    assert_eq!(kernel.reports(), [], "said once, at the start");
    for event in kernel.take() {
        assert!(!matches!(event, Event::Next(true, _, _) | Event::Done(_)));
        assert!(!matches!(event, Event::Next(_, Some(_), _)), "a deadline");
    }
}

// --- Requests ----------------------------------------------------------------------------------

/// Every v1 operation, small, large and staged, on an open, a closed and a refused volume.
#[test]
fn every_v1_request_is_a_store_error_and_reaches_nothing() {
    let refused = altered(&used(), |image| image[..MIB].fill(0));
    for state in ["open", "closed", "refused"] {
        let (device, _) = probe_disk();
        let (device, epoch) = match state {
            "refused" => (refused.clone(), Some(1)),
            _ => (device, None),
        };
        let (mut service, mut kernel) = start(&device, epoch);
        if state == "closed" {
            close(&mut service);
        }
        kernel.take();
        let writes = device.write_count();
        let stats = service.service_mut().stats();
        let mut numbers = Vec::new();
        assert_eq!((OBJECT_OP_READ, OBJECT_OP_OPEN_FOLDER), (1, 14));
        for op in OBJECT_OP_READ..=OBJECT_OP_OPEN_FOLDER {
            for object in [1, HOME_DIRECTORY_ID, PROBE] {
                for (flags, len) in [
                    (0, 0),
                    (0, OBJECT_MAX_PAYLOAD_BYTES),
                    (OBJECT_REQUEST_STAGED, OBJECT_MAX_BUFFER_PAYLOAD_BYTES),
                ] {
                    let mut frame = ObjectServiceRequest::new(0, op, object, len as u64);
                    frame.flags = flags;
                    numbers.push(kernel.queue(frame, &vec![1; len]));
                }
            }
        }
        settle(&mut service, &mut kernel);
        let expected: Vec<_> = numbers
            .into_iter()
            .map(|number| (number, OBJECT_STATUS_STORE_ERROR, Vec::new()))
            .collect();
        assert_eq!(expected.len(), 14 * 9);
        assert_eq!(kernel.completions(), expected, "{state}");
        assert_eq!(service.service_mut().stats(), stats, "{state}: served");
        assert_eq!(device.write_count(), writes, "{state}: written");
    }
}

/// A frame that is no request is failed by its number, and the next request is served.
#[test]
fn a_frame_that_does_not_decode_is_failed_and_the_service_goes_on() {
    let (device, _) = probe_disk();
    let (mut service, mut kernel) = start(&device, None);
    let good = || v2_frame(7, create(1, b"a"), b"a");
    let mut only_the_op = good();
    only_the_op.flags = 0;
    let mut op_and_v1_flag = good();
    op_and_v1_flag.flags = OBJECT_REQUEST_STAGED;
    let mut only_the_flag = good();
    only_the_flag.op = OBJECT_OP_WRITE_AT;
    let mut both_and_more = good();
    both_and_more.flags |= 0x100;
    let mut bad_header = good();
    bad_header.payload[0] = 0xFF;
    let mut bad_attestation = good();
    bad_attestation.payload[V2_HEADER_BYTES + V2_ATTESTATION_BYTES - 1] = 1;
    let mut too_long = good();
    too_long.len = V2_MAX_DATA_BYTES as u64 + 1;
    let mut far_too_long = good();
    far_too_long.len = u64::MAX;
    let mut not_an_op = good();
    not_an_op.op = u64::MAX;
    let bad = [
        only_the_op,
        op_and_v1_flag,
        only_the_flag,
        both_and_more,
        bad_header,
        bad_attestation,
        too_long,
        far_too_long,
        not_an_op,
        ObjectServiceRequest::new(0, 0, 0, 0),
    ];
    let numbers = bad.map(|frame| kernel.queue(frame, b""));
    // A session end's frame handed over as a request.
    let end = SessionEnd {
        holder: 47,
        session: 7,
    };
    let frame = encode_session_end(end);
    kernel.requests.push_back((frame, Vec::new()));
    settle(&mut service, &mut kernel);
    let mut expected = numbers.to_vec();
    expected.push(0);
    let answered: Vec<_> = kernel
        .completions()
        .into_iter()
        .map(|(number, status, output)| {
            assert_eq!((status, output.len()), (OBJECT_STATUS_STORE_ERROR, 0));
            number
        })
        .collect();
    assert_eq!(answered, expected);
    assert_eq!(service.service_mut().stats().requests, 0);
    kernel.take();
    let number = kernel.queue(good(), b"a");
    settle(&mut service, &mut kernel);
    assert_eq!(kernel.statuses(), [V2Status::Ok]);
    assert_eq!(kernel.completions()[0].0, number);
}

/// The input is the staged one, whole, and the output is only what the service wrote.
#[test]
fn a_v2_request_gets_its_staged_input_and_only_its_own_output() {
    let (device, _) = probe_disk();
    let (mut service, mut kernel) = start(&device, None);
    kernel.request(7, create(1, b"a-name"), b"a-name");
    settle(&mut service, &mut kernel);
    let (_, _, output) = kernel.completions().remove(0);
    let record = V2Record::decode(&output[32..]).unwrap();
    assert_eq!(record.0.name, b"a-name");
    let file = (record.0.id, record.0.epoch);
    let bytes: Vec<u8> = (0..V2_MAX_DATA_BYTES).map(|at| (at % 251) as u8).collect();
    let write = V2Header {
        object_id: file.0,
        epoch: file.1,
        input_len: bytes.len() as u64,
        ..on(V2Op::WriteAt, 2)
    };
    let read = V2Header {
        object_id: file.0,
        epoch: file.1,
        input_len: bytes.len() as u64,
        ..on(V2Op::ReadAt, 0)
    };
    kernel.take();
    kernel.request(7, write, &bytes);
    kernel.request(7, read, b"");
    kernel.request(7, on(V2Op::Commit, 0), b"");
    settle(&mut service, &mut kernel);
    assert_eq!(kernel.statuses(), [V2Status::Ok; 3]);
    let done = kernel.completions();
    assert_eq!(done[0].2.len(), V2_COMPLETION_BYTES);
    assert!(done[1].2[V2_COMPLETION_BYTES..] == bytes[..]);
    assert_eq!(done[2].2.len(), V2_COMPLETION_BYTES);
}

/// An `EINVAL` completion was the kernel's to settle; any other refusal, and any answer to the call
/// for work that is none, ends the service with that status.
#[test]
fn only_a_status_of_the_kernel_ends_the_service() {
    let (device, _) = probe_disk();
    let (mut service, mut kernel) = start(&device, None);
    kernel.complete_status = STATUS_EINVAL;
    kernel.request(7, create(1, b"a"), b"a");
    kernel.queue(
        ObjectServiceRequest::new(0, OBJECT_OP_CREATE_FOLDER, 1, 0),
        b"",
    );
    settle(&mut service, &mut kernel);
    assert_eq!(kernel.completions().len(), 2);
    kernel.complete_status = STATUS_EACCES;
    kernel.request(7, list(), b"");
    assert_eq!(service.pass(&mut kernel), Err(STATUS_EACCES));
    // The kernel takes no session ends without an epoch.
    kernel.complete_status = 0;
    kernel.epoch = None;
    assert_eq!(service.pass(&mut kernel), Err(STATUS_ENODATA));
}

// --- The timer ---------------------------------------------------------------------------------

/// Session 7 writes a file and ends, with nothing yet done about what it leaves.
fn an_end_to_clean_up(service: &mut Loop, kernel: &mut Kernel) {
    kernel.request(7, create(1, b"a"), b"a");
    kernel.request(7, on(V2Op::CreateTemporary, 2), b"");
    settle(service, kernel);
    kernel.take();
    kernel.end(7);
    passes(service, kernel, 1);
    assert!(!kernel.take().is_empty());
}

#[test]
fn with_nothing_pending_the_service_is_never_woken() {
    let (device, _) = probe_disk();
    let (mut service, mut kernel) = start(&device, None);
    kernel.request(7, create(1, b"a"), b"a");
    kernel.request(8, list(), b"");
    settle(&mut service, &mut kernel);
    settle(&mut service, &mut kernel);
    // No call had a deadline, those right after a request included.
    let waits = [(None, 1), (None, 1), (None, QUIET), (None, QUIET)];
    assert_eq!(kernel.waits(), waits);
}

/// After work comes an idle step for as long as one is due, without waiting; then the tick, one
/// second from when the work was first seen; then no deadline at all.
#[test]
fn the_deadline_follows_the_work() {
    let (device, _) = probe_disk();
    let (mut service, mut kernel) = start(&device, None);
    let blocked = CoordinatorFaults {
        cleanup_refused_for_space: true,
        retirement_refused_for_space: true,
        ..CoordinatorFaults::default()
    };
    inject(&mut service, blocked);
    an_end_to_clean_up(&mut service, &mut kernel);
    let first = kernel.now_us();
    // One try fails; then it waits a second, tries once more and waits a second again.
    passes(&mut service, &mut kernel, 6);
    let timed_out = |deadline| (Some(deadline), OBJECT_SERVICE_NEXT_TIMED_OUT);
    assert_eq!(
        kernel.waits(),
        [
            timed_out(1),
            timed_out(first + TICK_US),
            timed_out(1),
            timed_out(first + 2 * TICK_US),
            timed_out(1),
            timed_out(first + 3 * TICK_US),
        ]
    );
    let runs = service.service_mut().stats().housekeeping_runs;
    assert_eq!(runs, 3, "one try a tick");
    assert_eq!(kernel.acknowledged(), []);
    // A tick that comes late is followed by a whole second too.
    kernel.now_ns += 10_300_000_000;
    kernel.take();
    let late = kernel.now_us();
    passes(&mut service, &mut kernel, 2);
    assert_eq!(kernel.waits(), [timed_out(1), timed_out(late + TICK_US)]);
    inject(&mut service, CoordinatorFaults::default());
    settle(&mut service, &mut kernel);
    assert_eq!(kernel.acknowledged(), [7]);
    assert_eq!(kernel.waits().last(), Some(&(None, QUIET)));
}

/// An end refused for space keeps the timer armed by itself, with no housekeeping pending: it is
/// tried once a second, and acknowledged once there is space.
#[test]
fn a_queued_end_alone_keeps_the_timer_armed() {
    let (device, _) = probe_disk();
    let (mut service, mut kernel) = start(&device, None);
    kernel.request(7, on(V2Op::CreateTemporary, 1), b"");
    settle(&mut service, &mut kernel);
    let refused = CoordinatorFaults {
        abandonment_always_refused_for_space: true,
        ..CoordinatorFaults::default()
    };
    inject(&mut service, refused);
    kernel.end(7);
    passes(&mut service, &mut kernel, 1);
    kernel.take();
    let first = kernel.now_us();
    for second in 1..4 {
        assert_eq!(service.service_mut().ended_sessions(), (0, 1));
        let coordinator = service.service_mut().coordinator().unwrap();
        assert!(!coordinator.housekeeping_pending());
        passes(&mut service, &mut kernel, 2);
        let waits = [1, first + second * TICK_US]
            .map(|deadline| (Some(deadline), OBJECT_SERVICE_NEXT_TIMED_OUT));
        assert_eq!(kernel.waits(), waits);
        assert_eq!(kernel.acknowledged(), []);
        kernel.take();
    }
    inject(&mut service, CoordinatorFaults::default());
    settle(&mut service, &mut kernel);
    assert_eq!(kernel.acknowledged(), [7]);
    assert_eq!(kernel.waits().last(), Some(&(None, QUIET)));
}

/// Session 7 writes a file of `batches` times the pages one clean-up step frees, and its removal
/// is queued.
fn a_large_file_to_remove(service: &mut Loop, kernel: &mut Kernel, batches: u64) {
    kernel.request(7, create(1, b"a"), b"a");
    settle(service, kernel);
    let (_, _, output) = kernel.completions().remove(0);
    let file = V2Record::decode(&output[V2_COMPLETION_BYTES..]).unwrap().0;
    let bytes = vec![1; V2_MAX_DATA_BYTES];
    let writes = batches * MAX_PAYLOAD_PAGES * PAGE_SIZE as u64 / bytes.len() as u64;
    for write in 0..writes {
        let write = V2Header {
            object_id: file.id,
            epoch: file.epoch,
            arg: write * bytes.len() as u64,
            input_len: bytes.len() as u64,
            ..on(V2Op::WriteAt, 2 + write)
        };
        kernel.request(7, write, &bytes);
    }
    settle(service, kernel);
    let done = kernel.statuses();
    assert!(done.iter().all(|status| *status == V2Status::Ok));
    kernel.take();
    let remove = V2Header {
        input_len: 1,
        ..on(V2Op::Remove, 2 + writes)
    };
    kernel.request(7, remove, b"a");
}

/// Housekeeping that a request made runnable starts at once and does not wait for the tick.
#[test]
fn an_idle_step_follows_a_request_at_once() {
    let (device, _) = probe_disk();
    let (mut service, mut kernel) = start(&device, None);
    a_large_file_to_remove(&mut service, &mut kernel, 2);
    let steps = scheduled_steps(&mut service);
    passes(&mut service, &mut kernel, 1);
    assert_eq!(kernel.statuses(), [V2Status::Ok]);
    let coordinator = service.service_mut().coordinator().unwrap();
    assert!(coordinator.housekeeping_pending());
    assert_eq!(scheduled_steps(&mut service), steps);
    kernel.take();
    passes(&mut service, &mut kernel, 1);
    assert_eq!(kernel.waits(), [(Some(1), OBJECT_SERVICE_NEXT_TIMED_OUT)]);
    assert_eq!(scheduled_steps(&mut service), steps + 1);
}

/// Frames that never reach `serve` count too: a queue they keep full still gets one step every
/// `HOUSEKEEPING_EVERY` completions, and a waiting end is finished.
#[test]
fn a_flood_of_refused_frames_does_not_hold_clean_up_back() {
    let v1 = ObjectServiceRequest::new(0, OBJECT_OP_READ, 1, 0);
    let undecodable = ObjectServiceRequest::new(0, 0, 0, 0);
    for (frame, what) in [(v1, "v1"), (undecodable, "undecodable")] {
        let (device, _) = probe_disk();
        let (mut service, mut kernel) = start(&device, None);
        an_end_to_clean_up(&mut service, &mut kernel);
        let steps = scheduled_steps(&mut service);
        let served = service.service_mut().stats().requests;
        let every = HOUSEKEEPING_EVERY as usize;
        for _ in 0..20 * every {
            kernel.queue(frame, b"");
        }
        passes(&mut service, &mut kernel, every);
        assert_eq!(scheduled_steps(&mut service), steps + 1, "{what}");
        passes(&mut service, &mut kernel, 19 * every);
        assert_eq!(kernel.acknowledged(), [7], "{what}");
        assert!(kernel.waits().iter().all(|(_, answer)| *answer == 1));
        assert_eq!(service.service_mut().stats().requests, served, "{what}");
    }
}

/// Requests that never let the queue empty do not hold the tick back: housekeeping that is blocked
/// still gets its try, one a second.
#[test]
fn the_timer_ticks_under_load_too() {
    let (device, _) = probe_disk();
    let (mut service, mut kernel) = start(&device, None);
    let blocked = CoordinatorFaults {
        cleanup_refused_for_space: true,
        retirement_refused_for_space: true,
        ..CoordinatorFaults::default()
    };
    inject(&mut service, blocked);
    an_end_to_clean_up(&mut service, &mut kernel);
    // The one try the commits armed.
    passes(&mut service, &mut kernel, 1);
    assert_eq!(service.service_mut().stats().housekeeping_runs, 1);
    kernel.take();
    let seconds = 5;
    let requests = seconds * 4 * HOUSEKEEPING_EVERY as usize;
    kernel.step_ns = 1_000_000_000 / (4 * HOUSEKEEPING_EVERY);
    for _ in 0..=requests {
        kernel.request(8, list(), b"");
    }
    passes(&mut service, &mut kernel, requests);
    assert!(kernel.waits().iter().all(|(_, answer)| *answer == 1));
    let tries = service.service_mut().stats().housekeeping_runs - 1;
    assert!((4..=5).contains(&tries), "{tries} tries in {seconds} s");
}

/// Without a clock the kernel refuses every deadline, so the service gives none and still serves.
#[test]
fn without_a_clock_no_deadline_is_asked_for() {
    let (device, _) = probe_disk();
    let (mut service, mut kernel) = start(&device, None);
    kernel.has_clock = false;
    kernel.request(7, create(1, b"a"), b"a");
    kernel.end(8);
    settle(&mut service, &mut kernel);
    kernel.end(7);
    settle(&mut service, &mut kernel);
    // What the ends left was cleaned up all the same, and told before the call that blocks.
    assert_eq!(kernel.acknowledged(), [8, 7]);
    assert_eq!(durable_records(&device), 0);
    kernel.request(9, list(), b"");
    settle(&mut service, &mut kernel);
    assert_eq!(kernel.statuses(), [V2Status::Ok; 2]);
    assert!(kernel
        .waits()
        .iter()
        .all(|(deadline, _)| deadline.is_none()));
}

/// Without a clock the idle steps before one call are bounded, and the next call's go on.
#[test]
fn without_a_clock_the_steps_before_a_call_are_bounded() {
    let (device, _) = probe_disk();
    let (mut service, mut kernel) = start(&device, None);
    let bound = IDLE_STEPS_WITHOUT_CLOCK as u64;
    a_large_file_to_remove(&mut service, &mut kernel, bound + 2);
    kernel.has_clock = false;
    let steps = scheduled_steps(&mut service);
    settle(&mut service, &mut kernel);
    assert_eq!(kernel.statuses(), [V2Status::Ok]);
    assert_eq!(scheduled_steps(&mut service), steps + bound);
    let pending = |service: &mut Loop| {
        let coordinator = service.service_mut().coordinator().unwrap();
        coordinator.housekeeping_pending()
    };
    assert!(pending(&mut service));
    kernel.request(8, list(), b"");
    settle(&mut service, &mut kernel);
    assert_eq!(scheduled_steps(&mut service), steps + bound + 2);
    assert!(!pending(&mut service));
}

// --- Session ends ------------------------------------------------------------------------------

/// An end is acknowledged once, and only when the disk durably holds nothing of the session.
#[test]
fn an_end_is_acknowledged_once_its_clean_up_is_durable() {
    let (device, _) = probe_disk();
    let (mut service, mut kernel) = start(&device, None);
    an_end_to_clean_up(&mut service, &mut kernel);
    assert_eq!(durable_records(&device), 1);
    // Sessions that never wrote have nothing to wait for.
    kernel.request(8, list(), b"");
    kernel.end(9);
    passes(&mut service, &mut kernel, 2);
    kernel.end(8);
    passes(&mut service, &mut kernel, 1);
    assert_eq!(kernel.acknowledged(), [9, 8]);
    kernel.take();
    while kernel.acknowledged().is_empty() {
        assert_eq!(durable_records(&device), 1);
        passes(&mut service, &mut kernel, 1);
    }
    assert_eq!(kernel.acknowledged(), [7]);
    assert_eq!(durable_records(&device), 0);
    settle(&mut service, &mut kernel);
    assert_eq!(kernel.acknowledged(), [7], "once");
    assert!(kernel.held.is_empty());
}

/// A [`Dev`] that also counts the reads that failed.
struct Failing {
    dev: Dev,
    failed: Rc<Cell<u64>>,
}

impl BlockDevice for Failing {
    fn geometry(&self) -> BlockGeometry {
        self.dev.geometry()
    }

    fn read_blocks(&mut self, lba: u64, blocks: u32, out: &mut [u8]) -> Result<(), BlockIoError> {
        let read = self.dev.read_blocks(lba, blocks, out);
        self.failed
            .set(self.failed.get() + u64::from(read.is_err()));
        read
    }

    fn write_blocks(&mut self, lba: u64, blocks: u32, bytes: &[u8]) -> Result<(), BlockIoError> {
        self.dev.write_blocks(lba, blocks, bytes)
    }

    fn flush(&mut self) -> Result<(), BlockIoError> {
        self.dev.flush()
    }
}

/// Passes until `done`, at most 100 times.
fn pass_until(
    service: &mut ServiceLoop<Failing>,
    kernel: &mut Kernel,
    what: &str,
    done: impl Fn(&Kernel) -> bool,
) {
    for _ in 0..100 {
        if done(kernel) {
            return;
        }
        match service.pass(kernel) {
            Ok(going) => assert!(going),
            Err(status) => assert_eq!(status, QUIET),
        }
    }
    panic!("{what}: {:?}", kernel.events);
}

/// The last call for work had no deadline and nothing was handed out.
fn is_quiet(kernel: &Kernel) -> bool {
    kernel.waits().last() == Some(&(None, QUIET))
}

/// The calls for work that waited for a tick, not those that only asked what is ready.
fn real_waits(kernel: &Kernel) -> usize {
    let waits = kernel.waits();
    let timed_out = waits
        .iter()
        .filter(|(at, answer)| *at > Some(1) && *answer == OBJECT_SERVICE_NEXT_TIMED_OUT);
    timed_out.count()
}

/// Every read fails from right after an end's own commit: housekeeping is suspended at once and
/// nothing is written, so the volume is never reopened. Ends that come meanwhile wait too. Once
/// reads work, the timer alone, with no client commit, gets all of them finished.
#[test]
fn ends_held_back_by_failing_reads_are_finished_by_the_timer() {
    let device = Dev::new(probe_disk().0);
    let failed = Rc::new(Cell::new(0));
    let failing = Failing {
        dev: device.clone(),
        failed: failed.clone(),
    };
    let mut kernel = Kernel::new(None);
    let mut service = ServiceLoop::start(failing, None, ROLE, &mut kernel).unwrap();
    // Four sessions with four temporaries of a page each.
    let sessions = [1, 2, 3, 4];
    for session in sessions {
        for sequence in 1..=4 {
            kernel.request(session, on(V2Op::CreateTemporary, sequence), b"");
        }
    }
    pass_until(&mut service, &mut kernel, "temporaries", is_quiet);
    assert_eq!(kernel.statuses(), [V2Status::Ok; 16]);
    let created = kernel.completions();
    kernel.take();
    let bytes = [1; PAGE_SIZE];
    for (at, (_, _, output)) in (0..).zip(created) {
        let file = V2Record::decode(&output[V2_COMPLETION_BYTES..]).unwrap().0;
        let write = V2Header {
            object_id: file.id,
            epoch: file.epoch,
            input_len: bytes.len() as u64,
            ..on(V2Op::WriteAt, 5 + at % 4)
        };
        kernel.request(1 + at / 4, write, &bytes);
    }
    pass_until(&mut service, &mut kernel, "their contents", is_quiet);
    assert_eq!(kernel.statuses(), [V2Status::Ok; 16]);
    assert_eq!(durable_records(&device.inner), 4);

    // The first end is taken on delivery, in a commit of its own.
    let generation = |service: &mut ServiceLoop<Failing>| {
        let coordinator = service.service_mut().coordinator().unwrap();
        coordinator.volume().generation()
    };
    let before = generation(&mut service);
    kernel.take();
    kernel.end(1);
    assert_eq!(service.pass(&mut kernel), Ok(true));
    assert_eq!(service.service_mut().ended_sessions(), (1, 0));
    assert_eq!(generation(&mut service), before + 1);
    assert_eq!(kernel.acknowledged(), []);

    device.fail_after.set(Some(0));
    let written = |device: &Dev| (device.inner.write_count(), device.inner.flush_count());
    let (at_fault, writes) = (generation(&mut service), written(&device));
    let runs = service.service_mut().stats().housekeeping_runs;
    pass_until(&mut service, &mut kernel, "no suspension", |kernel| {
        !kernel.reports().is_empty()
    });
    let suspended = kernel.reports();
    assert_eq!(suspended.len(), 1);
    assert_eq!(suspended[0].0, StorageReportCode::HousekeepingSuspended);
    assert_eq!(service.service_mut().stats().housekeeping_runs - runs, 3);
    // 12 a step: two for each of retirement's four batch sizes, one for each of cleanup's three
    // and one for the alias check after them.
    assert_eq!(failed.get(), 3 * 12, "failed before the suspension");
    assert_eq!(real_waits(&kernel), 0, "suspended before any sleep");

    for session in [2, 3, 4] {
        kernel.end(session);
    }
    pass_until(&mut service, &mut kernel, "ends not handed out", |kernel| {
        kernel.ends.is_empty()
    });
    assert_eq!(service.service_mut().ended_sessions(), (1, 3));
    let waited = real_waits(&kernel);
    pass_until(&mut service, &mut kernel, "no three waits", |kernel| {
        real_waits(kernel) == waited + 3
    });
    assert!(failed.get() >= 3 * 12 + 3, "{} failed", failed.get());
    assert_eq!(generation(&mut service), at_fault);
    assert_eq!(written(&device), writes, "written while reads fail");
    assert_eq!(kernel.acknowledged(), []);
    assert_eq!(kernel.held, BTreeSet::from(sessions));
    assert_eq!(
        kernel.reports(),
        suspended,
        "no reopen and no refused mount"
    );

    device.fail_after.set(None);
    pass_until(&mut service, &mut kernel, "ends not finished", is_quiet);
    let mut acknowledged = kernel.acknowledged();
    acknowledged.sort_unstable();
    assert_eq!(acknowledged, sessions, "each once");
    assert!(kernel.held.is_empty());
    assert_eq!(kernel.reports(), suspended);
    assert_eq!(durable_records(&device.inner), 0);
}

/// Once the volume is closed, more sessions than the kernel's table holds end without filling it;
/// a session that wrote is kept, and so is one whose end waited when the volume closed.
#[test]
fn a_closed_volume_lets_go_of_sessions_that_never_wrote() {
    let (device, _) = probe_disk();
    let (mut service, mut kernel) = start(&device, None);
    kernel.request(1, create(1, b"a"), b"a");
    kernel.request(2, list(), b"");
    // Refused, but bound as a writer all the same.
    kernel.request(3, create(1, b"a"), b"a");
    settle(&mut service, &mut kernel);
    let blocked = CoordinatorFaults {
        retirement_refused_for_space: true,
        ..CoordinatorFaults::default()
    };
    inject(&mut service, blocked);
    kernel.request(4, create(1, b"b"), b"b");
    passes(&mut service, &mut kernel, 1);
    kernel.end(4);
    passes(&mut service, &mut kernel, 2);
    close(&mut service);
    settle(&mut service, &mut kernel);
    kernel.request(2, list(), b"");
    settle(&mut service, &mut kernel);
    assert_eq!(
        kernel.reports().last().unwrap().0,
        StorageReportCode::CleanupFailedClosed
    );
    kernel.take();
    let writes = device.write_count();
    for session in 100..160 {
        kernel.request(session, list(), b"");
        kernel.request(session, create(1, b"c"), b"c");
        settle(&mut service, &mut kernel);
        kernel.end(session);
        settle(&mut service, &mut kernel);
        assert!(kernel.held.len() <= 1, "the kernel's table fills");
    }
    assert_eq!(kernel.statuses(), [V2Status::Corrupt; 120]);
    assert_eq!(kernel.acknowledged(), (100..160).collect::<Vec<_>>());
    for session in [1, 2, 3] {
        kernel.end(session);
    }
    settle(&mut service, &mut kernel);
    assert_eq!(kernel.acknowledged().last(), Some(&2));
    assert_eq!(kernel.held, BTreeSet::from([1, 3, 4]));
    assert_eq!(kernel.reports(), [], "why it closed was said once");
    assert!(kernel
        .waits()
        .iter()
        .all(|(deadline, _)| deadline.is_none()));
    assert_eq!(device.write_count(), writes);
}

/// A restarted instance cannot tell which sessions an earlier one served, so it keeps every end.
#[test]
fn after_a_restart_a_closed_volume_lets_go_of_none() {
    let device = used();
    let (mut service, mut kernel) = start(&device, Some(1));
    // While it is open, a session it does not know is done.
    kernel.end(50);
    settle(&mut service, &mut kernel);
    assert_eq!(kernel.acknowledged(), [50]);
    close(&mut service);
    kernel.take();
    for session in 100..160 {
        kernel.end(session);
    }
    // One that wrote before the restart.
    kernel.end(7);
    settle(&mut service, &mut kernel);
    assert_eq!(kernel.acknowledged(), []);
    assert_eq!(kernel.held.len(), 61);
}

// --- Notices and the stop ----------------------------------------------------------------------

#[test]
fn a_notice_is_reported_after_the_pass_it_came_in_and_not_again() {
    let (device, _) = probe_disk();
    let (mut service, mut kernel) = start(&device, None);
    settle(&mut service, &mut kernel);
    kernel.take();
    close(&mut service);
    for session in 1..4 {
        kernel.request(session, list(), b"");
    }
    settle(&mut service, &mut kernel);
    let events = kernel.take();
    let [Event::Next(_, _, 1), Event::Complete(..), Event::Report(code, ..), Event::Next(..), ..] =
        &events[..]
    else {
        panic!("{events:?}");
    };
    assert_eq!(*code, StorageReportCode::CleanupFailedClosed);
    let reports = events
        .iter()
        .filter(|event| matches!(event, Event::Report(..)));
    assert_eq!(reports.count(), 1);
}

/// What is queued is served first. An end not finished is not acknowledged and nothing is written
/// for it, and the heap's figures are the last thing sent.
#[test]
fn a_stop_leaves_an_unfinished_end_to_the_next_instance() {
    let (device, _) = probe_disk();
    let (mut service, mut kernel) = start(&device, None);
    let refused = CoordinatorFaults {
        abandonment_always_refused_for_space: true,
        ..CoordinatorFaults::default()
    };
    kernel.request(7, on(V2Op::CreateTemporary, 1), b"");
    settle(&mut service, &mut kernel);
    inject(&mut service, refused);
    kernel.end(7);
    passes(&mut service, &mut kernel, 1);
    assert_eq!(service.service_mut().ended_sessions(), (0, 1));
    kernel.request(8, create(1, b"last"), b"last");
    kernel.stop = true;
    kernel.take();
    passes(&mut service, &mut kernel, 1);
    assert_eq!(kernel.statuses(), [V2Status::Ok]);
    kernel.take();
    let writes = device.write_count();
    assert_eq!(service.pass(&mut kernel), Ok(false));
    assert_eq!(device.write_count(), writes);
    assert_eq!(kernel.held, BTreeSet::from([7]));
    let events = kernel.take();
    assert_eq!(
        events[1..],
        [
            Event::Report(StorageReportCode::HeapAllocations, 11, 0),
            Event::Report(StorageReportCode::HeapInUse, 22, 0),
            Event::Report(StorageReportCode::HeapPeak, 33, 0),
            Event::Report(StorageReportCode::HeapHighWater, 44, 0),
        ]
    );
    // The next instance is handed it again and finishes it.
    drop(service);
    let (mut service, mut kernel) = start(&device, Some(1));
    kernel.end(7);
    settle(&mut service, &mut kernel);
    assert_eq!(kernel.acknowledged(), [7]);
    assert_eq!(durable_records(&device), 1, "session 8's");
}

/// A clean stop ends with the page cache's bytes, after the heap's figures: 0 where no volume is
/// served.
#[test]
fn a_clean_stop_reports_the_page_cache_last() {
    for (device, serves) in [(probe_disk().0, true), (blank(), false)] {
        let epoch = (!serves).then_some(1);
        let mut kernel = Kernel::new(epoch);
        if serves {
            kernel.request(7, list(), b"");
        }
        kernel.stop = true;
        run(device, epoch, ROLE, &mut kernel).unwrap();
        let reports = kernel.reports();
        let (code, held, second) = reports[reports.len() - 1];
        assert_eq!((code, second), (StorageReportCode::PageCacheHeld, 0));
        assert_eq!(held > 0, serves);
        assert_eq!(
            reports[reports.len() - 5..reports.len() - 1],
            [
                (StorageReportCode::HeapAllocations, 11, 0),
                (StorageReportCode::HeapInUse, 22, 0),
                (StorageReportCode::HeapPeak, 33, 0),
                (StorageReportCode::HeapHighWater, 44, 0),
            ]
        );
    }
}
