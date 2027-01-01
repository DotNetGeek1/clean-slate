//! Old-protocol (v1) reads on a SlateFS volume (#550, piece P10c; `docs/SLATEFS-CORE.md`, the entry
//! of that name). What must hold: a healthy file reads and lists exactly, though the kernel sends
//! epoch 0; nothing that is there, damaged or unreadable is ever answered as absent; nothing but the
//! three reads is served, and none of them changes the volume or takes a session; and the kernel is
//! told of the same file accesses as by the v4 service.

mod outcome_backlog;
mod slatefs_testkit;

use std::cell::Cell;
use std::collections::VecDeque;
use std::rc::Rc;

use clean_slate_block::fake::FakeBlockDevice;
use clean_slate_block::fault_device::{FaultConfig, FaultDevice};
use clean_slate_block::{BlockDevice, BlockGeometry, BlockIoError, BlockTransportError};
use clean_slate_native_abi::apps::APPS_DIRECTORY_ID;
use clean_slate_native_abi::clock::SYSCALL_NR_CLOCK;
use clean_slate_native_abi::directory::{
    DOCUMENTS_DIRECTORY_ID, DOCUMENTS_SAVE_TEMP_NAME, HOME_DIRECTORY_ID, STORAGE_PROBE_FOLDER_ID,
};
use clean_slate_native_abi::object::{
    FileAccess, FolderEntryKind, FolderRecord, OBJECT_OP_LIST, OBJECT_OP_LOOKUP,
    OBJECT_OP_OPEN_FOLDER, OBJECT_OP_READ, OBJECT_OP_READ_AT, OBJECT_STATUS_BAD_NAME,
    OBJECT_STATUS_IS_A_FOLDER, OBJECT_STATUS_NAME_TOO_LONG, OBJECT_STATUS_NOT_A_FOLDER,
    OBJECT_STATUS_NOT_FOUND, OBJECT_STATUS_OK, OBJECT_STATUS_REFUSED, OBJECT_STATUS_STALE,
    OBJECT_STATUS_STORE_ERROR, OBJECT_STATUS_TOO_LARGE, OBJECT_SUBOP_RECORD_ACCESS,
    OBJECT_SUBOP_REPORT_REPEATS_LOST, SYSCALL_NR_CAP_OBJECT,
};
use clean_slate_native_abi::service_ready::SYSCALL_NR_SERVICE_READY;
use clean_slate_native_abi::status::STATUS_EINVAL;
use clean_slate_native_abi::storage_report::{
    StorageReportCode, OBJECT_SUBOP_SERVICE_REPORT, STORAGE_CLOSED_BY_ALIASES,
};
use clean_slate_native_abi::storage_session::{
    OBJECT_SERVICE_NEXT_TIMED_OUT, OBJECT_SUBOP_REPORT_BOOT_EPOCH,
};
use clean_slate_native_abi::storage_v2::{
    V2Attestation, V2Completion, V2Header, V2Op, V2Record, V2Status, OBJECT_OP_V2_REQUEST,
    OBJECT_REQUEST_V2, V2_ATTESTATION_BYTES, V2_COMPLETION_BYTES, V2_HEADER_BYTES,
    V2_MAX_SLICE_BYTES,
};
use clean_slate_service_fixtures::{
    ObjectServiceRequest, DOCUMENTS_SERVICE_ID, OBJECT_MAX_BUFFER_PAYLOAD_BYTES,
    OBJECT_MAX_PAYLOAD_BYTES, OBJECT_NO_DIRECTORY, OBJECT_REQUEST_STAGED,
};
use clean_slate_store::access::{AccessLedger, ACCESS_LEDGER_CAPACITY, REPEAT_REPORT_INTERVAL_MS};
use clean_slate_store::service::{
    ensure_folder_directories, resolve_folder_directory, serve_recorded,
};
use clean_slate_store::slatefs::{
    alias_forward_key, commit_objects, format, DatasetClass, MountOptions, ObjectError, ObjectInfo,
    ObjectKind, ObjectWriter, Scope, Volume, MAX_IO_BYTES, MAX_PAYLOAD_PAGES, PAGE_SIZE,
};
use clean_slate_store::slatefs_loop::{ServiceKernel, ServiceLoop};
use clean_slate_store::slatefs_service::{
    decode_v2_frame, service_format_request, AliasScopes, HeapFigures, Notice, ServiceNames,
    SlateService,
};
use clean_slate_store::ObjectStore;
use outcome_backlog::{measure, Counting};
use slatefs_testkit::{Disk, UUID};

#[global_allocator]
static ALLOCATOR: Counting = Counting;

const DISK: Disk = Disk::new(512, 512, 2048);
const HOME: u64 = HOME_DIRECTORY_ID;
const DOCS: u64 = DOCUMENTS_DIRECTORY_ID;
const PROBE: u64 = STORAGE_PROBE_FOLDER_ID;
const SHELL: u64 = 0x5303;
const EDITOR: u64 = DOCUMENTS_SERVICE_ID.0 as u64;
/// A store ID nothing has.
const NOBODY: u64 = (1 << 63) + 999_999;
const PAGE: usize = 8;
const READS: [u64; 3] = [OBJECT_OP_LOOKUP, OBJECT_OP_LIST, OBJECT_OP_READ_AT];

// --- The disk ----------------------------------------------------------------------------------

/// A disk whose reads are counted and can fail: the one after `fail_after` good ones.
#[derive(Clone)]
struct Dev {
    inner: FaultDevice,
    reads: Rc<Cell<u64>>,
    fail_after: Rc<Cell<Option<u64>>>,
}

impl Dev {
    /// Changes one byte of page `page` on the disk; a second call puts it back.
    fn flip(&self, page: u64) {
        let mut device = self.inner.clone();
        let lba = page * (PAGE_SIZE as u64 / 512);
        let mut sector = vec![0u8; 512];
        device.read_blocks(lba, 1, &mut sector).unwrap();
        sector[100] ^= 0x55;
        device.write_blocks(lba, 1, &sector).unwrap();
        device.flush().unwrap();
    }
}

impl BlockDevice for Dev {
    fn geometry(&self) -> BlockGeometry {
        self.inner.geometry()
    }

    fn read_blocks(&mut self, lba: u64, blocks: u32, out: &mut [u8]) -> Result<(), BlockIoError> {
        self.reads.set(self.reads.get() + 1);
        match self.fail_after.get() {
            Some(0) => {
                self.fail_after.set(None);
                return Err(BlockIoError::Transport(BlockTransportError::DeviceFault));
            }
            left => self.fail_after.set(left.map(|left| left - 1)),
        }
        self.inner.read_blocks(lba, blocks, out)
    }

    fn write_blocks(&mut self, lba: u64, blocks: u32, bytes: &[u8]) -> Result<(), BlockIoError> {
        self.inner.write_blocks(lba, blocks, bytes)
    }

    fn flush(&mut self) -> Result<(), BlockIoError> {
        self.inner.flush()
    }
}

/// A new volume holding what `build` makes.
fn volume_on<T>(
    disk: Disk,
    build: impl FnOnce(&mut ObjectWriter<'_>) -> Result<T, ObjectError>,
) -> (Dev, T) {
    let mut inner = disk.device(FaultConfig::default());
    format(&mut inner, &service_format_request(512, disk.pages, UUID)).unwrap();
    let device = Dev {
        inner,
        reads: Rc::default(),
        fail_after: Rc::default(),
    };
    let made = change(&device, build);
    (device, made)
}

fn volume<T>(build: impl FnOnce(&mut ObjectWriter<'_>) -> Result<T, ObjectError>) -> (Dev, T) {
    volume_on(DISK, build)
}

/// One commit on a volume no service has open.
fn change<T>(
    device: &Dev,
    build: impl FnOnce(&mut ObjectWriter<'_>) -> Result<T, ObjectError>,
) -> T {
    let mut volume = Volume::mount(device.clone(), MountOptions::default()).unwrap();
    commit_objects(&mut volume, &ServiceNames, build).unwrap().0
}

/// A folder and the dataset it is in, which the makers below write through.
#[derive(Clone, Copy)]
struct Dir {
    all: Scope,
    id: u64,
    epoch: u64,
}

/// A new dataset's root.
fn root(w: &mut ObjectWriter<'_>) -> Result<Dir, ObjectError> {
    let made = w.create_dataset(DatasetClass::User, 0)?;
    Ok(Dir {
        all: Scope::dataset(made.dataset),
        id: made.id,
        epoch: made.epoch,
    })
}

fn alias(w: &mut ObjectWriter<'_>, fixed: u64, dir: Dir) -> Result<Dir, ObjectError> {
    w.create_alias(fixed, dir.all.dataset, dir.id, dir.epoch)?;
    Ok(dir)
}

/// A new dataset's root that `fixed` names.
fn alias_root(w: &mut ObjectWriter<'_>, fixed: u64) -> Result<Dir, ObjectError> {
    let made = root(w)?;
    alias(w, fixed, made)
}

fn folder(w: &mut ObjectWriter<'_>, dir: Dir, name: &[u8]) -> Result<Dir, ObjectError> {
    let made = w.create(&dir.all, dir.id, name, ObjectKind::Folder, None)?;
    Ok(Dir {
        all: dir.all,
        id: made.id,
        epoch: made.epoch,
    })
}

fn file(
    w: &mut ObjectWriter<'_>,
    dir: Dir,
    name: &[u8],
    bytes: &[u8],
) -> Result<ObjectInfo, ObjectError> {
    let mut made = w.create(&dir.all, dir.id, name, ObjectKind::File, None)?;
    for (part, bytes) in bytes.chunks(MAX_IO_BYTES).enumerate() {
        let at = (part * MAX_IO_BYTES) as u64;
        made = w.write_at(&dir.all, made.id, made.epoch, at, bytes, None)?;
    }
    Ok(made)
}

/// Bytes whose every position is told from the ones near it and a page or 64 KiB away.
fn pattern(len: usize) -> Vec<u8> {
    (0..len)
        .map(|at| (at % 251) as u8 ^ (at / 4096) as u8)
        .collect()
}

/// The record v1 must give for `file`.
fn record(file: &ObjectInfo) -> FolderRecord {
    let kind = match file.kind {
        ObjectKind::File => FolderEntryKind::File,
        ObjectKind::Folder => FolderEntryKind::Folder,
    };
    FolderRecord::new(file.id, file.epoch, file.length, kind, &file.name)
}

// --- Requests ----------------------------------------------------------------------------------

type Service = SlateService<Dev, AliasScopes>;
type Answer = Result<Vec<u8>, u64>;

fn start(device: &Dev, epoch: Option<u64>) -> Service {
    let mut service = SlateService::start(device.clone(), epoch, AliasScopes);
    let notices = service.take_notices();
    assert!(service.is_open(), "{notices:?}");
    service
}

/// A v1 request's frame as the kernel makes it: with epoch 0.
fn frame(directory: u64, op: u64, object: u64, payload: &[u8]) -> ObjectServiceRequest {
    let mut frame = ObjectServiceRequest::new(0, op, object, payload.len() as u64);
    frame.directory = directory;
    frame.app = SHELL;
    frame.payload[..payload.len()].copy_from_slice(payload);
    frame
}

fn lookup(directory: u64, folder: u64, name: &[u8]) -> ObjectServiceRequest {
    frame(directory, OBJECT_OP_LOOKUP, folder, name)
}

fn list(directory: u64, folder: u64, start: usize) -> ObjectServiceRequest {
    ObjectServiceRequest {
        offset: start as u64,
        ..frame(directory, OBJECT_OP_LIST, folder, b"")
    }
}

/// A read of `len` bytes: through a shared buffer if they do not fit the frame.
fn read(directory: u64, file: u64, offset: u64, len: usize) -> ObjectServiceRequest {
    let staged = len > OBJECT_MAX_PAYLOAD_BYTES;
    ObjectServiceRequest {
        offset,
        len: len as u64,
        flags: if staged { OBJECT_REQUEST_STAGED } else { 0 },
        ..frame(directory, OBJECT_OP_READ_AT, file, b"")
    }
}

fn ask(service: &mut Service, request: &ObjectServiceRequest) -> Answer {
    // A frame the service program would get.
    let request = ObjectServiceRequest::decode(&request.encode()).unwrap();
    let mut out = vec![0xEE; OBJECT_MAX_BUFFER_PAYLOAD_BYTES];
    let (status, len) = service.serve_v1(&request, &mut out);
    assert!(out[len..].iter().all(|byte| *byte == 0xEE) || status != OBJECT_STATUS_OK);
    if status == OBJECT_STATUS_OK {
        out.truncate(len);
        Ok(out)
    } else {
        assert_eq!(len, 0, "status {status}");
        Err(status)
    }
}

fn records(answer: Answer) -> Result<Vec<FolderRecord>, u64> {
    let bytes = answer?;
    assert_eq!(bytes.len() % 64, 0);
    let decode = |bytes| FolderRecord::decode(bytes).expect("a record");
    Ok(bytes.chunks(64).map(decode).collect())
}

/// A whole listing, a page at a time, as every client makes it.
fn listing(service: &mut Service, directory: u64, folder: u64) -> Result<Vec<FolderRecord>, u64> {
    let mut all = Vec::new();
    loop {
        let page = records(ask(service, &list(directory, folder, all.len())))?;
        assert!(page.len() <= PAGE);
        let ended = page.len() < PAGE;
        all.extend(page);
        if ended {
            return Ok(all);
        }
    }
}

/// A v2 request of kernel session 7 through `capability`.
fn v2_frame(capability: u64, header: V2Header, input: &[u8]) -> ObjectServiceRequest {
    header.validate().expect("a header the kernel forwards");
    let attestation = V2Attestation {
        holder: 47,
        session: 7,
        capability,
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

fn v2_header(op: V2Op, sequence: u64, object: (u64, u64), input: &[u8]) -> V2Header {
    V2Header {
        sequence,
        object_id: object.0,
        epoch: object.1,
        input_len: input.len() as u64,
        ..V2Header::new(op)
    }
}

/// A v2 request served, and its output.
fn v2(
    service: &mut Service,
    capability: u64,
    op: V2Op,
    sequence: u64,
    object: (u64, u64),
    input: &[u8],
) -> Vec<u8> {
    let frame = v2_frame(capability, v2_header(op, sequence, object, input), input);
    let mut out = vec![0; V2_MAX_SLICE_BYTES];
    let len = service.serve(&decode_v2_frame(&frame).unwrap(), input, &mut out);
    assert_eq!(V2Completion::decode(&out).unwrap().status, V2Status::Ok);
    out[V2_COMPLETION_BYTES..len].to_vec()
}

/// What no v1 request may change.
fn traces(service: &Service) -> (usize, usize, u64, usize) {
    let coordinator = service.coordinator().unwrap();
    (
        service.holder_bindings(),
        coordinator.sessions_counted(),
        coordinator.volume().generation(),
        coordinator.volume().device().inner.write_count(),
    )
}

/// Drops the current generation's pages from the cache, so that the next read of each goes to the
/// disk: a scrub that finds a page damaged drops it.
fn empty_cache(service: &mut Service, device: &Dev) {
    let volume = service.coordinator_mut().unwrap().volume_mut();
    for page in 0..DISK.pages {
        if volume.is_cached(page) {
            device.flip(page);
            let _ = volume.scrub();
            device.flip(page);
        }
    }
}

// --- Files and folders -------------------------------------------------------------------------

/// Home with a file, a folder and a file in that, all reached by their store IDs.
struct Home {
    home: Dir,
    file: ObjectInfo,
    sub: Dir,
    inner: ObjectInfo,
    /// Beside home's folder, in home's dataset.
    beside: Option<(Dir, ObjectInfo)>,
    /// In another dataset.
    elsewhere: ObjectInfo,
}

/// Home as the root of its dataset, or as a folder in one.
fn home_disk(as_child: bool) -> (Dev, Home) {
    volume(|w| {
        let top = root(w)?;
        let (home, beside) = match as_child {
            false => (top, None),
            true => {
                let home = folder(w, top, b"home")?;
                (home, Some((top, file(w, top, b"beside", b"secret")?)))
            }
        };
        alias(w, HOME, home)?;
        let other = root(w)?;
        alias(w, PROBE, other)?;
        let sub = folder(w, home, b"sub")?;
        Ok(Home {
            home,
            file: file(w, home, b"notes.txt", b"the notes")?,
            sub,
            inner: file(w, sub, b"inner", b"the inner file")?,
            beside,
            elsewhere: file(w, other, b"elsewhere", b"secret too")?,
        })
    })
}

/// The kernel sends epoch 0 for everything, and every object here has another.
#[test]
fn a_frame_with_epoch_0_reads_looks_up_and_lists_objects_of_any_epoch() {
    for as_child in [false, true] {
        let (device, made) = home_disk(as_child);
        let mut service = start(&device, None);
        let before = traces(&service);
        assert!(made.file.epoch != 0 && made.sub.epoch != 0);
        let sub = FolderRecord::new(
            made.sub.id,
            made.sub.epoch,
            0,
            FolderEntryKind::Folder,
            b"sub",
        );
        for folder in [HOME, made.home.id] {
            let listed = listing(&mut service, HOME, folder);
            assert_eq!(listed, Ok(vec![record(&made.file), sub]));
            let found = ask(&mut service, &lookup(HOME, folder, b"notes.txt"));
            assert_eq!(found, Ok(record(&made.file).encode().to_vec()));
        }
        let listed = listing(&mut service, HOME, made.sub.id);
        assert_eq!(listed, Ok(vec![record(&made.inner)]));
        let found = ask(&mut service, &lookup(HOME, made.sub.id, b"inner"));
        assert_eq!(found, Ok(record(&made.inner).encode().to_vec()));
        for (file, bytes) in [
            (&made.file, &b"the notes"[..]),
            (&made.inner, b"the inner file"),
        ] {
            let answer = ask(&mut service, &read(HOME, file.id, 0, 512));
            assert_eq!(answer.as_deref(), Ok(bytes));
        }
        // No capability carries an epoch today. One that did would be checked, as on v4.
        for (epoch, expected) in [
            (made.file.epoch, Ok(b"the notes".to_vec())),
            (made.file.epoch + 1, Err(OBJECT_STATUS_STALE)),
        ] {
            let request = ObjectServiceRequest {
                epoch,
                ..read(HOME, made.file.id, 0, 512)
            };
            assert_eq!(ask(&mut service, &request), expected);
        }
        assert_eq!(traces(&service), before, "a read changed something");
        assert_eq!(service.take_notices(), vec![]);
    }
}

#[test]
fn a_read_of_128_kib_is_whole_and_short_only_at_the_files_end() {
    const MOST: usize = OBJECT_MAX_BUFFER_PAYLOAD_BYTES;
    assert_eq!(MOST, 2 * MAX_IO_BYTES);
    let bytes = pattern(MOST + 100);
    let (device, id) = volume(|w| {
        let home = alias_root(w, HOME)?;
        Ok(file(w, home, b"large", &bytes)?.id)
    });
    let mut service = start(&device, None);
    for (offset, len) in [
        (0, MOST),
        (1, MOST),
        (99, MOST),
        // Exactly to the end, then a byte and 64 KiB past it.
        (100, MOST),
        (101, MOST),
        (100 + MAX_IO_BYTES, MOST),
        (101 + MAX_IO_BYTES, MOST),
        (0, MAX_IO_BYTES + 1),
        (MAX_IO_BYTES - 256, 512),
        (MOST + 99, 512),
        (MOST + 100, 512),
        (MOST + 101, MOST),
        (5, 0),
    ] {
        let start = offset.min(bytes.len());
        let end = (start + len).min(bytes.len());
        let answer = ask(&mut service, &read(HOME, id, offset as u64, len)).unwrap();
        assert!(answer == bytes[start..end], "{len} at {offset}");
    }
    for offset in [u64::MAX, u64::MAX - MOST as u64] {
        assert_eq!(ask(&mut service, &read(HOME, id, offset, MOST)), Ok(vec![]));
    }
}

/// Only an object that is not there, or not below the capability's folder, is absent.
#[test]
fn what_is_absent_or_outside_the_folder_is_not_found_and_the_wrong_kind_says_so() {
    for as_child in [false, true] {
        let (device, made) = home_disk(as_child);
        let mut service = start(&device, None);
        let mut absent = vec![NOBODY, made.elsewhere.id, made.elsewhere.parent];
        if let Some((top, file)) = &made.beside {
            absent.extend([top.id, file.id]);
        }
        for id in absent {
            for request in [
                lookup(HOME, id, b"a"),
                list(HOME, id, 0),
                read(HOME, id, 0, 9),
            ] {
                let op = request.op;
                let answer = ask(&mut service, &request);
                assert_eq!(answer, Err(OBJECT_STATUS_NOT_FOUND), "op {op} on {id:#x}");
            }
        }
        for name in [&b"absent"[..], b"beside", b"elsewhere", b"Notes.txt"] {
            let answer = ask(&mut service, &lookup(HOME, HOME, name));
            assert_eq!(answer, Err(OBJECT_STATUS_NOT_FOUND));
        }
        for folder in [HOME, made.home.id, made.sub.id] {
            let answer = ask(&mut service, &read(HOME, folder, 0, 9));
            assert_eq!(answer, Err(OBJECT_STATUS_IS_A_FOLDER));
        }
        for request in [
            lookup(HOME, made.file.id, b"a"),
            list(HOME, made.file.id, 0),
        ] {
            let answer = ask(&mut service, &request);
            assert_eq!(answer, Err(OBJECT_STATUS_NOT_A_FOLDER));
        }
        // What is another capability's is reached through that one.
        let answer = ask(&mut service, &read(PROBE, made.elsewhere.id, 0, 99));
        assert_eq!(answer, Ok(b"secret too".to_vec()));
    }
}

/// A large file leaves its hidden object behind for clean-up, and is as absent as the others.
#[test]
fn a_removed_file_large_file_or_folder_is_not_found() {
    let bytes = pattern(2 * MAX_PAYLOAD_PAGES as usize * PAGE_SIZE);
    let (device, home) = volume(|w| alias_root(w, HOME));
    let sub = change(&device, |w| folder(w, home, b"folder")).id;
    let small = change(&device, |w| file(w, home, b"small", b"x")).id;
    let large = change(&device, |w| {
        w.create(&home.all, home.id, b"large", ObjectKind::File, None)
    });
    for (part, bytes) in bytes.chunks(MAX_IO_BYTES).enumerate() {
        let at = (part * MAX_IO_BYTES) as u64;
        change(&device, |w| {
            w.write_at(&home.all, large.id, large.epoch, at, bytes, None)
        });
    }
    let mut service = start(&device, None);
    let names = [&b"folder"[..], b"small", b"large"];
    for name in names {
        assert!(ask(&mut service, &lookup(HOME, HOME, name)).is_ok());
    }
    for (sequence, name) in (1..).zip(names) {
        v2(&mut service, HOME, V2Op::Remove, sequence, (HOME, 0), name);
    }
    assert!(service.coordinator().unwrap().orphans_waiting());
    for (id, name) in [(sub, names[0]), (small, names[1]), (large.id, names[2])] {
        for request in [
            lookup(HOME, HOME, name),
            lookup(HOME, id, b"a"),
            list(HOME, id, 0),
            read(HOME, id, 0, 9),
        ] {
            let answer = ask(&mut service, &request);
            assert_eq!(answer, Err(OBJECT_STATUS_NOT_FOUND), "{name:?}");
        }
    }
    assert_eq!(listing(&mut service, HOME, HOME), Ok(vec![]));
}

/// A fence on an object an entry still leads to is damage: the engine says `Stale`, and a program
/// told "no such file" would take the file for gone.
#[test]
fn a_fenced_child_is_never_answered_as_absent() {
    let (device, (fenced, sound)) = volume(|w| {
        let home = alias_root(w, HOME)?;
        let fenced = [
            file(w, home, b"file", b"bytes")?,
            w.create(&home.all, home.id, b"folder", ObjectKind::Folder, None)?,
        ];
        Ok((fenced, file(w, home, b"sound", b"more bytes")?))
    });
    let [fenced_file, fenced_folder] = &fenced;
    for object in &fenced {
        change(&device, |w| w.fence_for_test(object));
    }
    let mut service = start(&device, None);
    for request in [
        lookup(HOME, HOME, b"file"),
        lookup(HOME, HOME, b"folder"),
        list(HOME, HOME, 0),
        read(HOME, fenced_file.id, 0, 9),
        list(HOME, fenced_folder.id, 0),
        lookup(HOME, fenced_folder.id, b"a"),
    ] {
        let op = request.op;
        let answer = ask(&mut service, &request);
        assert_eq!(answer, Err(OBJECT_STATUS_STORE_ERROR), "op {op}");
    }
    let answer = ask(&mut service, &read(HOME, sound.id, 0, 99));
    assert_eq!(answer, Ok(b"more bytes".to_vec()));
}

// --- Listing -----------------------------------------------------------------------------------

fn numbered(at: usize) -> Vec<u8> {
    format!("entry-{at:05}").into_bytes()
}

/// `count` files in `dir`, made in reverse order, so that the order of their IDs is another.
/// Only the first hold bytes: one commit writes no more than 64 pages of them.
fn fill(
    w: &mut ObjectWriter<'_>,
    dir: Dir,
    count: usize,
) -> Result<Vec<FolderRecord>, ObjectError> {
    let mut made = Vec::new();
    for at in (0..count).rev() {
        made.push(record(&file(
            w,
            dir,
            &numbered(at),
            &pattern(if at < 60 { at % 3 } else { 0 }),
        )?));
    }
    made.reverse();
    Ok(made)
}

#[test]
fn a_listing_gives_every_entry_once_in_name_order_however_many_there_are() {
    const COUNTS: [usize; 7] = [0, 1, 7, 8, 9, 16, 200];
    let (device, home) = volume(|w| alias_root(w, HOME));
    let folders = COUNTS.map(|count| {
        change(&device, |w| {
            let dir = folder(w, home, &numbered(count))?;
            Ok((dir, fill(w, dir, count)?))
        })
    });
    let mut service = start(&device, None);
    for (dir, entries) in &folders {
        assert_eq!(listing(&mut service, HOME, dir.id).as_ref(), Ok(entries));
        // From any place, in no order, and past the end.
        for start in (0..entries.len() + 20).rev().step_by(3) {
            let page = records(ask(&mut service, &list(HOME, dir.id, start)));
            let wanted: Vec<_> = entries.iter().skip(start).take(PAGE).copied().collect();
            assert_eq!(page, Ok(wanted), "{} from {start}", entries.len());
        }
        let request = ObjectServiceRequest {
            offset: u64::MAX,
            ..list(HOME, dir.id, 0)
        };
        assert_eq!(ask(&mut service, &request), Ok(vec![]));
    }
    // All of them at once, a page each in turn.
    let mut listed = vec![Vec::new(); folders.len()];
    for _ in 0..=200 / PAGE {
        for ((dir, _), listed) in folders.iter().zip(&mut listed) {
            let request = list(HOME, dir.id, listed.len());
            listed.extend(records(ask(&mut service, &request)).unwrap());
        }
    }
    for ((_, entries), listed) in folders.iter().zip(&listed) {
        assert_eq!(listed, entries);
    }
}

/// The tree nodes read so far, from the cache or the disk.
fn nodes_read(service: &Service) -> u64 {
    let stats = service.coordinator().unwrap().volume().cache_stats();
    stats.hits + stats.misses
}

/// `count` files in home and `in_folders` in each of `folders` folders of it.
fn large_folders(count: usize, folders: usize, in_folders: usize) -> (Dev, Dir, Vec<Dir>) {
    let (device, home) = volume(|w| alias_root(w, HOME));
    let fill = |dir: Dir, count: usize| {
        for first in (0..count).step_by(200) {
            change(&device, |w| {
                for at in first..count.min(first + 200) {
                    file(w, dir, &numbered(at), b"")?;
                }
                Ok(())
            });
        }
    };
    fill(home, count);
    let mut made = Vec::new();
    for at in 0..folders {
        let name = format!("folder-{at}");
        made.push(change(&device, |w| folder(w, home, name.as_bytes())));
        fill(made[at], in_folders);
    }
    (device, home, made)
}

/// What the kept place saves: with nothing cached, a page that follows another reads only its own
/// part of the folder, whatever else is asked in between.
#[test]
fn a_page_that_follows_another_reads_far_less_than_a_walk_to_it() {
    const START: usize = 792;
    let (device, ..) = large_folders(1_000, 0, 0);
    let reads_of = |follows: bool| {
        let mut service = start(&device, None);
        if follows {
            ask(&mut service, &list(HOME, HOME, START - PAGE)).unwrap();
            ask(&mut service, &lookup(HOME, HOME, &numbered(3))).unwrap();
            let refused = ask(&mut service, &frame(HOME, OBJECT_OP_READ, HOME, b""));
            assert_eq!(refused, Err(OBJECT_STATUS_STORE_ERROR));
            // Another that only jumps ahead from the place does not take it along.
            ask(&mut service, &list(HOME, HOME, START + 100)).unwrap();
            // Nor is the nearest place the one used last.
            ask(&mut service, &list(HOME, HOME, 0)).unwrap();
        }
        empty_cache(&mut service, &device);
        let before = device.reads.get();
        let page = records(ask(&mut service, &list(HOME, HOME, START))).unwrap();
        assert_eq!(page[0].name(), numbered(START));
        device.reads.get() - before
    };
    let (walk, follows) = (reads_of(false), reads_of(true));
    println!("MEASURED: to entry {START}: {walk} disk reads for a walk, {follows} for a page that follows");
    assert!(follows * 3 < walk, "{follows} and {walk}");
}

/// Two programs, then four, each listing a large folder of its own, and programs that list the same
/// one, a page each in turn: none takes another's place, so no page after the first walks.
#[test]
fn listings_that_take_turns_never_walk_again() {
    const COUNT: usize = 240;
    let (device, _, folders) = large_folders(0, 4, COUNT);
    let [a, b, c, d] = [0, 1, 2, 3].map(|at| folders[at].id);
    // The tree nodes one page reads.
    let page = |service: &mut Service, folder, start| {
        let before = nodes_read(service);
        let page = records(ask(service, &list(HOME, folder, start))).unwrap();
        let names: Vec<_> = page.iter().map(|entry| entry.name().to_vec()).collect();
        let wanted: Vec<_> = (start..COUNT.min(start + PAGE)).map(numbered).collect();
        assert_eq!(names, wanted);
        nodes_read(service) - before
    };
    // With no place kept: a first page, and the shortest walk there is, over the page before.
    let first = page(&mut start(&device, None), a, 0);
    let walk = page(&mut start(&device, None), a, PAGE);
    let between = (first + walk) / 2;
    assert!(first + 10 < walk, "{first} and {walk} are not told apart");
    for listed in [&[a][..], &[a, b], &[a, b, c, d], &[a, a], &[a, a, b, b]] {
        let mut service = start(&device, None);
        let mut most = 0;
        for start in (0..=COUNT).step_by(PAGE) {
            for folder in listed {
                most = most.max(page(&mut service, *folder, start));
            }
        }
        assert!(
            most < between,
            "{} listings: {most} nodes for a page; a first page reads {first}, a walk {walk}",
            listed.len()
        );
    }
}

/// More listings than there are places: some walk again, and every page is right.
#[test]
fn a_fifth_listing_and_a_jump_ahead_still_give_the_right_pages() {
    const COUNT: usize = 100;
    let (device, _, folders) = large_folders(0, 5, COUNT);
    let mut service = start(&device, None);
    let mut page = |dir: &Dir, start: usize| {
        let page = records(ask(&mut service, &list(HOME, dir.id, start))).unwrap();
        let names: Vec<_> = page.iter().map(|entry| entry.name().to_vec()).collect();
        let wanted: Vec<_> = (start..COUNT.min(start + PAGE)).map(numbered).collect();
        assert_eq!(names, wanted, "from {start}");
    };
    for start in (0..=COUNT + PAGE).step_by(PAGE) {
        let start = start.min(COUNT);
        for dir in &folders {
            page(dir, start);
        }
        // Ahead of every place, back again, and no multiple of a page.
        page(&folders[start % 5], (start + 41).min(COUNT));
        page(&folders[start % 5], start / 3);
    }
}

/// A page is the folder's entries from that number on as the folder is now, as on v4: after a
/// removal a listing misses an entry, after an insertion it repeats one, and it never ends early.
#[test]
fn a_listing_follows_a_folder_that_changes_between_pages() {
    let (device, entries) = volume(|w| {
        let home = alias_root(w, HOME)?;
        fill(w, home, 30)
    });
    let mut service = start(&device, None);
    let mut now: Vec<Vec<u8>> = entries.iter().map(|entry| entry.name().to_vec()).collect();
    let mut sequence = 0;
    for start in [0, 8, 16, 8, 24] {
        let page = records(ask(&mut service, &list(HOME, HOME, start))).unwrap();
        let names: Vec<_> = page.iter().map(|entry| entry.name().to_vec()).collect();
        assert_eq!(names, now[start..now.len().min(start + PAGE)], "{start}");
        sequence += 1;
        if sequence % 2 == 1 {
            let gone = now.remove(0);
            v2(&mut service, HOME, V2Op::Remove, sequence, (HOME, 0), &gone);
        } else {
            let name = format!("a-new-{sequence}").into_bytes();
            v2(
                &mut service,
                HOME,
                V2Op::CreateFile,
                sequence,
                (HOME, 0),
                &name,
            );
            now.push(name);
            now.sort();
        }
    }
}

/// v1 has room for 32 bytes of a name. One that is longer is neither cut nor left out.
#[test]
fn a_listing_that_meets_a_longer_name_fails_and_the_rest_stays_reachable() {
    for len in [32, 33, 255] {
        let (device, (first, last)) = volume(|w| {
            let home = alias_root(w, HOME)?;
            let (first, last) = (folder(w, home, b"first")?, folder(w, home, b"last")?);
            for dir in [first, last] {
                fill(w, dir, 20)?;
            }
            file(w, first, &vec![b'a'; len], b"bytes")?;
            file(w, last, &vec![b'z'; len], b"bytes")?;
            Ok((first, last))
        });
        let mut service = start(&device, None);
        let mut page = |dir: Dir, start| {
            let page = records(ask(&mut service, &list(HOME, dir.id, start)))?;
            Ok(page.iter().map(|entry| entry.name().len()).collect())
        };
        let fits = |lens: &[usize]| match len {
            32 => Ok(lens.to_vec()),
            _ => Err(OBJECT_STATUS_NAME_TOO_LONG),
        };
        assert_eq!(page(first, 0), fits(&[32, 11, 11, 11, 11, 11, 11, 11]));
        assert_eq!(page(first, 8), fits(&[11; PAGE]), "past it");
        assert_eq!(page(last, 0), Ok(vec![11; PAGE]), "before it");
        assert_eq!(page(last, 8), Ok(vec![11; PAGE]), "before it");
        assert_eq!(page(last, 16), fits(&[11, 11, 11, 11, 32]));
        for dir in [first, last] {
            let found = ask(&mut service, &lookup(HOME, dir.id, &numbered(3)));
            assert!(found.is_ok(), "{found:?}");
        }
    }
}

#[test]
fn a_name_slatefs_refuses_is_a_bad_name_and_one_too_long_for_v1_too_large() {
    let (device, composed) = volume(|w| {
        let home = alias_root(w, HOME)?;
        file(w, home, "caf\u{e9}".as_bytes(), b"x")
    });
    let mut service = start(&device, None);
    let found = ask(&mut service, &lookup(HOME, HOME, "caf\u{e9}".as_bytes()));
    assert_eq!(found, Ok(record(&composed).encode().to_vec()));
    for name in [
        "cafe\u{301}".as_bytes(),
        b"",
        b".",
        b"..",
        b"a/b",
        b"a\0b",
        b"\xff",
    ] {
        let answer = ask(&mut service, &lookup(HOME, HOME, name));
        assert_eq!(answer, Err(OBJECT_STATUS_BAD_NAME), "{name:?}");
    }
    for (len, expected) in [(32, OBJECT_STATUS_NOT_FOUND), (33, OBJECT_STATUS_TOO_LARGE)] {
        let answer = ask(&mut service, &lookup(HOME, HOME, &vec![b'n'; len]));
        assert_eq!(answer, Err(expected), "{len}");
    }
}

/// What one request allocates does not grow with the folder or the file, and nothing of it is kept.
/// The figures it prints are MEASURED on the host, in bytes requested, with every page cached.
#[test]
fn one_request_holds_the_same_memory_in_a_folder_of_any_size() {
    let walk = |count: usize| {
        let (device, home) = volume(|w| alias_root(w, HOME));
        for first in (0..count).step_by(150) {
            change(&device, |w| {
                for at in first..first + 150 {
                    file(w, home, &numbered(at), b"")?;
                }
                Ok(())
            });
        }
        let mut service = start(&device, None);
        let (last, mut out) = (list(HOME, HOME, count - PAGE), vec![0; 512]);
        let mut peak = 0;
        // The first time pages are read into the cache.
        for _ in 0..2 {
            ask(&mut service, &list(HOME, HOME, 0)).unwrap();
            let (answer, heap) = measure(|| service.serve_v1(&last, &mut out));
            assert_eq!(answer, (OBJECT_STATUS_OK, 512));
            peak = heap.peak;
        }
        println!("MEASURED: a walk to entry {count} holds at most {peak} bytes");
        peak
    };
    let (small, large) = (walk(150), walk(1_500));
    // A level more in the volume's trees, not ten times the entries.
    assert!(large < small + 8 * 1024, "{small} and {large}");

    let (device, file) = volume(|w| {
        let home = alias_root(w, HOME)?;
        let bytes = pattern(OBJECT_MAX_BUFFER_PAYLOAD_BYTES);
        file(w, home, b"large", &bytes)
    });
    let mut service = start(&device, None);
    let mut out = vec![0; OBJECT_MAX_BUFFER_PAYLOAD_BYTES];
    let request = read(HOME, file.id, 0, out.len());
    service.serve_v1(&request, &mut out);
    let (answer, heap) = measure(|| service.serve_v1(&request, &mut out));
    assert_eq!(answer, (OBJECT_STATUS_OK, out.len()));
    assert_eq!(heap.kept, 0);
    println!(
        "MEASURED: a read of 128 KiB holds at most {} bytes",
        heap.peak
    );
    assert!(heap.peak < 64 * 1024, "{}", heap.peak);
}

// --- What is refused ---------------------------------------------------------------------------

/// Every v1 operation but the three, on objects that are there: refused before anything is looked
/// up, with nothing written and no session taken.
#[test]
fn every_other_operation_is_a_store_error_and_reads_and_writes_nothing() {
    let (device, made) = home_disk(false);
    let mut service = start(&device, None);
    empty_cache(&mut service, &device);
    let (before, reads) = (traces(&service), device.reads.get());
    let mut refused = 0;
    for op in OBJECT_OP_READ..=OBJECT_OP_OPEN_FOLDER {
        if READS.contains(&op) {
            continue;
        }
        refused += 1;
        for (object, payload) in [
            (HOME, &b"notes.txt"[..]),
            (HOME, b"new"),
            (made.file.id, b"bytes"),
            (made.sub.id, b""),
        ] {
            let answer = ask(&mut service, &frame(HOME, op, object, payload));
            assert_eq!(answer, Err(OBJECT_STATUS_STORE_ERROR), "op {op}");
        }
    }
    assert_eq!(refused, 11);
    assert_eq!(traces(&service), before);
    assert_eq!(device.reads.get(), reads, "something was looked up");
}

/// Everything that is no fixed folder, or names one the volume has no folder for, is a store error:
/// "no such file" would say of a real file that it is gone.
#[test]
fn a_directory_without_a_folder_on_the_volume_is_a_store_error() {
    let (device, (home, file)) = volume(|w| {
        let home = alias_root(w, HOME)?;
        let file = file(w, home, b"notes.txt", b"x")?;
        w.create_alias(APPS_DIRECTORY_ID, home.all.dataset, file.id, file.epoch)?;
        Ok((home, file))
    });
    let mut service = start(&device, None);
    for directory in [
        // No alias, then a file's.
        DOCS,
        APPS_DIRECTORY_ID,
        OBJECT_NO_DIRECTORY,
        // A folder handle, the audit store, an app's state and Linux `/tmp`.
        home.id,
        0x004F_0000,
        clean_slate_native_abi::directory::app_state_directory_id(SHELL as u32),
        0x004C_0000,
    ] {
        for object in [directory, home.id, file.id, NOBODY] {
            for request in [
                lookup(directory, object, b"notes.txt"),
                list(directory, object, 0),
                read(directory, object, 0, 9),
            ] {
                let answer = ask(&mut service, &request);
                let what = format!("{object:#x} through {directory:#x}");
                assert_eq!(answer, Err(OBJECT_STATUS_STORE_ERROR), "{what}");
            }
        }
    }
    // Nor does home's capability mean anything by another fixed ID.
    for object in [0, 1, PROBE, DOCS, HOME + 1, 1 << 63, u64::MAX] {
        for request in [
            lookup(HOME, object, b"notes.txt"),
            list(HOME, object, 0),
            read(HOME, object, 0, 9),
        ] {
            let answer = ask(&mut service, &request);
            assert_eq!(answer, Err(OBJECT_STATUS_STORE_ERROR), "{object:#x}");
        }
    }
    assert!(service.is_open());
    assert!(ask(&mut service, &read(HOME, file.id, 0, 9)).is_ok());
}

/// Each read, of things that are there and things that are not, with each of its disk reads failing
/// in turn: a store error, whatever could not be read.
#[test]
fn a_disk_read_that_fails_is_never_answered_as_absence() {
    let (device, (home, docs, letter, saving)) = volume(|w| {
        let home = alias_root(w, HOME)?;
        alias_root(w, DOCS)?;
        let docs = folder(w, home, b"Documents")?;
        let letter = file(w, docs, b"letter", &pattern(70_000))?;
        let saving = file(w, docs, DOCUMENTS_SAVE_TEMP_NAME, b"x")?;
        Ok((home, docs, letter, saving))
    });
    // So many that home's entry of Documents is on a page that nothing else here reads.
    change(&device, |w| fill(w, home, 200));
    let epoch = start(&device, None).boot_epoch();
    for (request, sound) in [
        (lookup(HOME, docs.id, b"letter"), OBJECT_STATUS_OK),
        (lookup(HOME, docs.id, b"absent"), OBJECT_STATUS_NOT_FOUND),
        (list(HOME, docs.id, 0), OBJECT_STATUS_OK),
        (list(HOME, NOBODY, 0), OBJECT_STATUS_NOT_FOUND),
        (read(HOME, letter.id, 0, 70_000), OBJECT_STATUS_OK),
        (read(HOME, NOBODY, 0, 9), OBJECT_STATUS_NOT_FOUND),
        // The Documents folder is looked for, by its alias and then in home.
        (read(HOME, saving.id, 0, 9), OBJECT_STATUS_REFUSED),
        (
            lookup(APPS_DIRECTORY_ID, APPS_DIRECTORY_ID, b"a"),
            OBJECT_STATUS_STORE_ERROR,
        ),
    ] {
        let mut closed = 0;
        for good in 0.. {
            assert!(good < 200, "never answered");
            let mut service = start(&device, Some(epoch));
            empty_cache(&mut service, &device);
            device.fail_after.set(Some(good));
            let answer = ask(&mut service, &request);
            let status = answer.err().unwrap_or(OBJECT_STATUS_OK);
            let what = format!("op {} after {good} reads", request.op);
            if device.fail_after.take().is_some() {
                assert_eq!(status, sound, "{what}");
                assert!(good > 0, "{what}: nothing was read");
                break;
            }
            assert_eq!(status, OBJECT_STATUS_STORE_ERROR, "{what}");
            // One that fails while an alias is looked up closes the volume, as for v2, and is told.
            let notices = service.take_notices();
            assert_eq!(notices.len(), usize::from(!service.is_open()), "{what}");
            closed += notices.len();
        }
        assert!(closed > 0, "op {}", request.op);
    }
}

#[test]
fn a_volume_that_is_closed_or_refused_answers_every_read_with_a_store_error() {
    let (device, made) = home_disk(false);
    let mut closed = start(&device, None);
    closed.coordinator_mut().unwrap().close_on_damaged_aliases();
    let mut blank = device.clone();
    blank.inner = DISK.device(FaultConfig::default());
    let refused = SlateService::start(blank, None, AliasScopes);
    for mut service in [closed, refused] {
        for request in [
            lookup(HOME, HOME, b"notes.txt"),
            lookup(HOME, HOME, b"absent"),
            lookup(HOME, HOME, &[b'n'; 33]),
            list(HOME, HOME, 0),
            list(HOME, NOBODY, 0),
            read(HOME, made.file.id, 0, 9),
            read(HOME, NOBODY, 0, 9),
        ] {
            let answer = ask(&mut service, &request);
            assert_eq!(answer, Err(OBJECT_STATUS_STORE_ERROR));
        }
    }
}

// --- The Documents app's save file -------------------------------------------------------------

/// Reads `file` through `directory` for `app`.
fn read_as(service: &mut Service, app: u64, directory: u64, file: &ObjectInfo) -> Answer {
    let request = ObjectServiceRequest {
        app,
        ..read(directory, file.id, 0, 99)
    };
    ask(service, &request)
}

/// #573: only the Documents app, and only through its folder, reads the save file there. The folder
/// is found by its alias and by its name in home, each without the other.
#[test]
fn the_save_file_in_documents_is_its_apps_own() {
    const NAME: &[u8] = DOCUMENTS_SAVE_TEMP_NAME;
    for (aliased, in_home) in [(true, true), (true, false), (false, true)] {
        let what = format!("aliased {aliased}, in home {in_home}");
        let (device, (folders, free)) = volume(|w| {
            let home = alias_root(w, HOME)?;
            let apps = alias_root(w, APPS_DIRECTORY_ID)?;
            let mut folders = Vec::new();
            if in_home {
                folders.push(folder(w, home, b"Documents")?);
            }
            if aliased {
                // Beside the one in home, if there is one: then there are two, both kept.
                let docs = folder(w, home, b"Papers")?;
                folders.push(alias(w, DOCS, docs)?);
            }
            // The name is no one's own in any other folder, one in Documents included.
            let mut free = Vec::new();
            for dir in [home, apps, folder(w, folders[0], b"sub")?] {
                let through = if dir.id == apps.id {
                    APPS_DIRECTORY_ID
                } else {
                    HOME
                };
                free.push((through, file(w, dir, NAME, b"free")?));
            }
            let mut held = Vec::new();
            for dir in &folders {
                held.push((*dir, file(w, *dir, NAME, b"own")?));
                free.push((HOME, file(w, *dir, b".documents-savinh", b"free")?));
            }
            Ok((held, free))
        });
        let mut service = start(&device, None);
        for (dir, file) in &folders {
            for app in [SHELL, EDITOR] {
                let answer = read_as(&mut service, app, HOME, file);
                assert_eq!(answer, Err(OBJECT_STATUS_REFUSED), "{what}, {app:#x}");
            }
            // A name is no authority: it can be seen.
            let found = ask(&mut service, &lookup(HOME, dir.id, NAME));
            assert_eq!(found, Ok(record(file).encode().to_vec()), "{what}");
            let listed = listing(&mut service, HOME, dir.id).unwrap();
            assert!(listed.contains(&record(file)), "{what}");
        }
        if aliased {
            let file = &folders.last().unwrap().1;
            let answer = read_as(&mut service, SHELL, DOCS, file);
            assert_eq!(answer, Err(OBJECT_STATUS_REFUSED), "{what}");
            let answer = read_as(&mut service, EDITOR, DOCS, file);
            assert_eq!(answer, Ok(b"own".to_vec()), "{what}");
        }
        for (through, file) in &free {
            let answer = read_as(&mut service, SHELL, *through, file);
            assert_eq!(answer, Ok(b"free".to_vec()), "{what}");
        }
        assert!(service.is_open());
    }
}

/// Without home and Documents there is no such folder, and with a file in its place neither.
#[test]
fn without_a_documents_folder_the_name_is_any_other() {
    for with_home in [false, true] {
        let (device, free) = volume(|w| {
            let probe = alias_root(w, PROBE)?;
            if with_home {
                let home = alias_root(w, HOME)?;
                let docs = file(w, home, b"Documents", b"a file")?;
                w.create_alias(DOCS, home.all.dataset, docs.id, docs.epoch)?;
            }
            file(w, probe, DOCUMENTS_SAVE_TEMP_NAME, b"free")
        });
        let mut service = start(&device, None);
        let answer = read_as(&mut service, SHELL, PROBE, &free);
        assert_eq!(answer, Ok(b"free".to_vec()));
    }
}

// --- Beside v2 ---------------------------------------------------------------------------------

/// One program's v2 write, then its v1 read; its unnamed file is not reached; and a read the kernel
/// queues again, in the same instance or the next, says the same.
#[test]
fn a_v1_read_sees_what_v2_wrote_and_can_be_asked_again() {
    let (device, _) = volume(|w| alias_root(w, PROBE));
    let mut service = start(&device, None);
    let made = v2(&mut service, PROBE, V2Op::CreateFile, 1, (PROBE, 0), b"a");
    let made = V2Record::decode(&made).unwrap().0;
    let file = (made.id, made.epoch);
    v2(&mut service, PROBE, V2Op::WriteAt, 2, file, b"just written");
    let temporary = v2(
        &mut service,
        PROBE,
        V2Op::CreateTemporary,
        3,
        (PROBE, 0),
        b"",
    );
    let temporary = V2Record::decode(&temporary).unwrap().0.id;
    let bound = traces(&service);
    let requests = [
        (read(PROBE, file.0, 0, 99), Ok(b"just written".to_vec())),
        (
            lookup(PROBE, PROBE, b"a"),
            Ok(
                FolderRecord::new(file.0, file.1, 12, FolderEntryKind::File, b"a")
                    .encode()
                    .to_vec(),
            ),
        ),
        (read(PROBE, temporary, 0, 99), Err(OBJECT_STATUS_NOT_FOUND)),
    ];
    for (request, expected) in &requests {
        for _ in 0..2 {
            assert_eq!(&ask(&mut service, request), expected);
        }
    }
    assert_eq!(traces(&service), bound, "a v1 read took a session");
    let epoch = service.boot_epoch();
    drop(service);
    let mut service = start(&device, Some(epoch));
    for (request, expected) in &requests {
        assert_eq!(&ask(&mut service, request), expected);
    }
    assert_eq!(service.holder_bindings(), 0);
}

// --- Through the program's loop ----------------------------------------------------------------

const ROLE: u64 = 0x77;
const QUIET: u64 = 0x51E3;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Event {
    Complete(u64, u64, Vec<u8>),
    /// A report on the volume: its code and values.
    Report(StorageReportCode, u64, u64),
    /// An access report: its sub-operation, request, object, mode and count.
    Access(u64, u64, u64, u64, u64),
}

/// The kernel's side of the loop's calls.
#[derive(Default)]
struct Kernel {
    now_ms: u64,
    requests: VecDeque<(ObjectServiceRequest, Vec<u8>)>,
    /// The answers to the next completions; 0 after them.
    completing: VecDeque<u64>,
    /// How the kernel answers a report of lost repeats.
    lost_status: u64,
    events: Vec<Event>,
}

impl ServiceKernel for Kernel {
    fn call(&mut self, nr: u64, args: [u64; 6]) -> u64 {
        let [_, role, first, second, third, fourth] = args;
        match (nr, args[0]) {
            (SYSCALL_NR_CLOCK, 0) => self.now_ms * 1_000_000,
            (SYSCALL_NR_SERVICE_READY, _) => 0,
            (SYSCALL_NR_CAP_OBJECT, kind) => {
                assert_eq!(role, ROLE);
                match kind {
                    OBJECT_SUBOP_REPORT_BOOT_EPOCH => {}
                    OBJECT_SUBOP_SERVICE_REPORT => {
                        let code = StorageReportCode::from_u64(first).unwrap();
                        self.events.push(Event::Report(code, second, third));
                    }
                    OBJECT_SUBOP_RECORD_ACCESS | OBJECT_SUBOP_REPORT_REPEATS_LOST => {
                        let access = Event::Access(kind, first, second, third, fourth);
                        self.events.push(access);
                        if kind == OBJECT_SUBOP_REPORT_REPEATS_LOST {
                            return self.lost_status;
                        }
                    }
                    _ => panic!("sub-operation {kind}"),
                }
                0
            }
            _ => panic!("syscall {nr} {args:?}"),
        }
    }

    fn service_next(&mut self, _: u64, _: u64, frame: &mut [u8], staging: &mut [u8]) -> u64 {
        let Some((request, input)) = self.requests.pop_front() else {
            return OBJECT_SERVICE_NEXT_TIMED_OUT;
        };
        frame.copy_from_slice(&request.encode());
        staging[..input.len()].copy_from_slice(&input);
        1
    }

    fn service_complete(&mut self, role: u64, request: u64, status: u64, output: &[u8]) -> u64 {
        assert_eq!(role, ROLE);
        let done = Event::Complete(request, status, output.to_vec());
        self.events.push(done);
        self.completing.pop_front().unwrap_or(0)
    }

    fn heap_figures(&self) -> HeapFigures {
        HeapFigures::default()
    }
}

type Loop = ServiceLoop<Dev>;

fn start_loop(device: &Dev) -> (Loop, Kernel) {
    let mut kernel = Kernel::default();
    let service = ServiceLoop::start(device.clone(), None, ROLE, &mut kernel).unwrap();
    kernel.events.clear();
    (service, kernel)
}

/// What the kernel is told in the one pass that serves `request`, whose number is [`QUIET`].
fn pass(
    service: &mut Loop,
    kernel: &mut Kernel,
    request: &ObjectServiceRequest,
    input: &[u8],
) -> Vec<Event> {
    let request = ObjectServiceRequest {
        request_id: QUIET,
        ..*request
    };
    kernel.requests.push_back((request, input.to_vec()));
    assert_eq!(service.pass(kernel), Ok(true));
    std::mem::take(&mut kernel.events)
}

/// Damage that no request met before: the volume closes and the person is told at once, not when a
/// later request or the next clean-up happens to look.
#[test]
fn damage_first_met_by_a_v1_read_is_told_once_and_in_the_same_pass() {
    for request in [
        lookup(HOME, HOME, b"notes.txt"),
        list(HOME, HOME, 0),
        read(HOME, NOBODY, 0, 9),
    ] {
        let (device, _) = home_disk(false);
        let (mut service, mut kernel) = start_loop(&device);
        let volume = service
            .service_mut()
            .coordinator_mut()
            .unwrap()
            .volume_mut();
        let security = volume.security().unwrap();
        let path = security.path(&mut volume.reader().unwrap(), &alias_forward_key(HOME));
        let leaf = *path.unwrap().last().unwrap();
        empty_cache(service.service_mut(), &device);
        device.flip(leaf);
        let events = pass(&mut service, &mut kernel, &request, b"");
        let [Event::Complete(QUIET, OBJECT_STATUS_STORE_ERROR, output), Event::Report(code, _, why)] =
            &events[..]
        else {
            panic!("{events:?}");
        };
        assert!(output.is_empty());
        assert_eq!(
            (*code, *why),
            (
                StorageReportCode::CleanupFailedClosed,
                STORAGE_CLOSED_BY_ALIASES
            )
        );
        let header = V2Header {
            arg: 1,
            ..v2_header(V2Op::List, 0, (HOME, 0), b"")
        };
        let events = pass(&mut service, &mut kernel, &v2_frame(HOME, header, b""), b"");
        let [Event::Complete(QUIET, OBJECT_STATUS_OK, output)] = &events[..] else {
            panic!("told again: {events:?}");
        };
        let answer = V2Completion::decode(output).unwrap();
        assert_eq!(answer.status, V2Status::Corrupt);
        assert_eq!(service.service_mut().take_notices(), Vec::<Notice>::new());
    }
}

/// The kernel keeps a v1 request whose answer it refuses, and its client waits. So it is failed,
/// once; a v2 request and one already failed are not answered twice.
#[test]
fn a_completion_the_kernel_refuses_is_failed_so_that_no_client_waits_for_ever() {
    let (device, made) = home_disk(false);
    let (mut service, mut kernel) = start_loop(&device);
    let failed = Event::Complete(QUIET, OBJECT_STATUS_STORE_ERROR, Vec::new());
    for (request, first) in [
        (
            read(HOME, made.file.id, 0, 99),
            Event::Complete(QUIET, OBJECT_STATUS_OK, b"the notes".to_vec()),
        ),
        (
            lookup(HOME, HOME, b"absent"),
            Event::Complete(QUIET, OBJECT_STATUS_NOT_FOUND, Vec::new()),
        ),
    ] {
        // The second answer is taken, or the request is gone.
        for second in [0, STATUS_EINVAL] {
            kernel.completing = [STATUS_EINVAL, second].into();
            let mut events = pass(&mut service, &mut kernel, &request, b"");
            events.retain(|event| matches!(event, Event::Complete(..)));
            assert_eq!(events, [first.clone(), failed.clone()]);
            assert!(kernel.completing.is_empty());
        }
    }
    kernel.completing = [STATUS_EINVAL].into();
    let refused = frame(HOME, OBJECT_OP_READ, HOME, b"");
    let events = pass(&mut service, &mut kernel, &refused, b"");
    assert_eq!(events, [failed]);
    kernel.completing = [STATUS_EINVAL].into();
    let header = V2Header {
        arg: 1,
        ..v2_header(V2Op::List, 0, (HOME, 0), b"")
    };
    let events = pass(&mut service, &mut kernel, &v2_frame(HOME, header, b""), b"");
    assert_eq!(events.len(), 1, "{events:?}");
}

/// The largest read goes through the program's own buffer, and leaves the next request's alone.
#[test]
fn the_program_has_room_for_the_largest_read() {
    let bytes = pattern(OBJECT_MAX_BUFFER_PAYLOAD_BYTES);
    let (device, id) = volume(|w| {
        let home = alias_root(w, HOME)?;
        Ok(file(w, home, b"large", &bytes)?.id)
    });
    let (mut service, mut kernel) = start_loop(&device);
    let request = read(HOME, id, 0, bytes.len());
    for _ in 0..2 {
        let events = pass(&mut service, &mut kernel, &request, b"");
        let Some(Event::Complete(QUIET, OBJECT_STATUS_OK, output)) = events.last() else {
            panic!("not served");
        };
        assert!(*output == bytes);
        let write = v2_header(V2Op::CreateFile, 1, (HOME, 0), b"made");
        let events = pass(
            &mut service,
            &mut kernel,
            &v2_frame(HOME, write, b"made"),
            b"made",
        );
        let [Event::Complete(_, _, output)] = &events[..] else {
            panic!("{events:?}");
        };
        let record = V2Record::decode(&output[V2_COMPLETION_BYTES..]).unwrap().0;
        assert_eq!(record.name, b"made");
    }
}

// --- Access reports ----------------------------------------------------------------------------

/// A v1 read of the object numbered `object` in the list both services are given, at `at_ms`.
#[derive(Clone, Copy)]
struct Use {
    at_ms: u64,
    app: u64,
    directory: u64,
    op: u64,
    object: usize,
    name: &'static [u8],
}

/// What a service told the kernel of `uses`: for each its status, and the reports before its
/// completion with the objects by number.
type Told = Vec<(u64, Vec<(u64, usize, u64, u64)>)>;

fn use_frame(uses: &Use, objects: &[u64]) -> ObjectServiceRequest {
    let object = objects[uses.object];
    let request = match uses.op {
        OBJECT_OP_READ_AT => read(uses.directory, object, 0, 9),
        op => frame(uses.directory, op, object, uses.name),
    };
    ObjectServiceRequest {
        app: uses.app,
        ..request
    }
}

fn number(objects: &[u64], id: u64) -> usize {
    objects.iter().position(|object| *object == id).unwrap()
}

fn told_by_v4(
    store: &mut ObjectStore<FakeBlockDevice>,
    objects: &[u64],
    uses: &[Use],
    keeps_lost: bool,
) -> Told {
    let mut ledger = AccessLedger::new();
    let mut told = Vec::new();
    for one in uses {
        let request = use_frame(one, objects);
        let payload = request.payload[..one.name.len()].to_vec();
        let reports = std::cell::RefCell::new(Vec::new());
        let report = |kind, object, mode: FileAccess, count| {
            let object = number(objects, object);
            reports
                .borrow_mut()
                .push((kind, object, u64::from(mode.as_u8()), count));
        };
        let (status, _) = serve_recorded(
            store,
            &mut ledger,
            &request,
            &payload,
            1 << 20,
            one.at_ms,
            |object, mode, count| report(OBJECT_SUBOP_RECORD_ACCESS, object, mode, count),
            |_| panic!("no app changes"),
            |object, mode, count| {
                report(OBJECT_SUBOP_REPORT_REPEATS_LOST, object, mode, count);
                keeps_lost
            },
        );
        told.push((status, reports.into_inner()));
    }
    told
}

fn told_by_slatefs(device: &Dev, objects: &[u64], uses: &[Use], keeps_lost: bool) -> Told {
    let (mut service, mut kernel) = start_loop(device);
    kernel.lost_status = if keeps_lost { 0 } else { STATUS_EINVAL };
    let mut told = Vec::new();
    for one in uses {
        kernel.now_ms = one.at_ms;
        let mut events = pass(&mut service, &mut kernel, &use_frame(one, objects), b"");
        // The completion is last: the kernel takes reports only for a request it still has.
        let Some(Event::Complete(QUIET, status, _)) = events.pop() else {
            panic!("no completion at the end");
        };
        let reports = events.into_iter().map(|event| match event {
            Event::Access(kind, QUIET, object, mode, count) => {
                (kind, number(objects, object), mode, count)
            }
            other => panic!("{other:?}"),
        });
        told.push((status, reports.collect()));
    }
    told
}

/// The same reads on a v4 and a SlateFS disk of the same files, at the same times: the same reports,
/// repeats and lost repeats included, and none for a read that failed or that is not of a user's.
#[test]
fn the_kernel_is_told_of_the_same_accesses_as_by_v4() {
    /// Enough to push entries out of a full ledger.
    const FILES: usize = ACCESS_LEDGER_CAPACITY + 20;
    let name = |at: usize| String::from_utf8(numbered(at)).unwrap();
    // The fixed folders by their own IDs, home's Documents by its store ID, an ID nothing has, a
    // file of the probe's, then home's files.
    const FIXED: [u64; 4] = [HOME, DOCS, PROBE, APPS_DIRECTORY_ID];
    let [home_dir, docs_dir, probe_dir, apps_dir, documents, nobody, probe_file, first] =
        [0, 1, 2, 3, 4, 5, 6, 7];

    let geometry = BlockGeometry::new(DISK.geometry().device_id(), 512, 65_536, 64, false).unwrap();
    let mut store = ObjectStore::format(FakeBlockDevice::new(geometry).unwrap()).unwrap();
    ensure_folder_directories(&mut store).unwrap();
    let [home, docs, probe, _] =
        FIXED.map(|fixed| resolve_folder_directory(&store, fixed).unwrap());
    let mut v4 = FIXED.to_vec();
    v4.extend([docs, NOBODY, store.create_file(probe, "file").unwrap()]);
    v4.extend((0..FILES).map(|at| store.create_file(home, &name(at)).unwrap()));
    store.commit().unwrap();

    let (device, (made, home)) = volume(|w| {
        let home = alias_root(w, HOME)?;
        let docs = folder(w, home, b"Documents")?;
        alias(w, DOCS, docs)?;
        let probe = alias_root(w, PROBE)?;
        alias_root(w, APPS_DIRECTORY_ID)?;
        let mut made = FIXED.to_vec();
        made.extend([docs.id, NOBODY, file(w, probe, b"file", b"")?.id]);
        Ok((made, home))
    });
    let mut slatefs = made;
    for part in (0..FILES).collect::<Vec<_>>().chunks(200) {
        slatefs.extend(change(&device, |w| {
            part.iter()
                .map(|at| Ok(file(w, home, &numbered(*at), b"")?.id))
                .collect::<Result<Vec<_>, _>>()
        }));
    }

    let mut uses = Vec::new();
    let mut at_ms = 1_000;
    let mut then = |after, app, directory, op, object, name| {
        at_ms += after;
        uses.push(Use {
            at_ms,
            app,
            directory,
            op,
            object,
            name,
        });
    };
    let (look, listing, bytes) = (OBJECT_OP_LOOKUP, OBJECT_OP_LIST, OBJECT_OP_READ_AT);
    for app in [SHELL, EDITOR] {
        then(1, app, HOME, listing, home_dir, b"");
        then(1, app, HOME, look, home_dir, b"entry-00000");
        then(1, app, HOME, listing, documents, b"");
        then(1, app, DOCS, listing, docs_dir, b"");
        then(1, app, HOME, bytes, first, b"");
        then(1, app, HOME, bytes, first, b"");
    }
    // Nothing of these.
    then(1, SHELL, PROBE, listing, probe_dir, b"");
    then(1, SHELL, PROBE, bytes, probe_file, b"");
    then(1, SHELL, HOME, look, home_dir, b"absent");
    then(1, SHELL, HOME, bytes, nobody, b"");
    then(1, SHELL, HOME, bytes, home_dir, b"");
    then(1, SHELL, HOME, listing, first, b"");
    then(1, SHELL, APPS_DIRECTORY_ID, listing, apps_dir, b"");
    // The repeats since the last report, once 10 s have passed and not before.
    let interval = REPEAT_REPORT_INTERVAL_MS;
    then(interval - 10, SHELL, HOME, listing, home_dir, b"");
    then(interval, SHELL, HOME, listing, home_dir, b"");
    // Each twice, so that every entry pushed out after the ledger is full loses a repeat.
    for _ in 0..2 {
        for at in 0..FILES {
            then(1, SHELL, HOME, bytes, first + at, b"");
            then(0, SHELL, HOME, bytes, first + at, b"");
        }
        then(interval, EDITOR, HOME, listing, home_dir, b"");
    }

    for keeps_lost in [true, false] {
        let expected = told_by_v4(&mut store, &v4, &uses, keeps_lost);
        let told = told_by_slatefs(&device, &slatefs, &uses, keeps_lost);
        for (at, (expected, told)) in expected.iter().zip(&told).enumerate() {
            assert_eq!(told, expected, "use {at}, op {}", uses[at].op);
        }
        let reports: Vec<_> = told.iter().flat_map(|(_, reports)| reports).collect();
        let lost = |report: &&&(u64, usize, u64, u64)| report.0 == OBJECT_SUBOP_REPORT_REPEATS_LOST;
        assert!(reports.iter().filter(lost).count() >= 2);
        assert!(reports.iter().any(|report| !lost(&report) && report.3 > 1));
        assert!(reports.len() > FILES && reports.len() < uses.len());
    }
}
