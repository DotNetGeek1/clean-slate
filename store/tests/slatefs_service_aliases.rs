//! How the storage service turns a permission on a fixed ID into a SlateFS folder (#706, the
//! service part): `docs/SLATEFS-CORE.md`, the entry of that name, is the contract.
//!
//! What must hold: a capability's own fixed ID means its aliased folder, as the object and as the
//! folder a rename or link goes to; an absent alias binds, writes and records nothing; damage, a
//! failed read included, closes the volume to every client and is never `NotFound`; and no answer
//! tells an object that is absent from one outside the capability's scope.

mod slatefs_testkit;

use std::cell::Cell;
use std::rc::Rc;

use clean_slate_block::fault_device::{FailedFlush, FaultConfig, FaultDevice};
use clean_slate_block::{BlockDevice, BlockGeometry, BlockIoError, BlockTransportError};
use clean_slate_native_abi::directory::{
    DOCUMENTS_DIRECTORY_ID, HOME_DIRECTORY_ID, STORAGE_PROBE_FOLDER_ID,
};
use clean_slate_native_abi::storage_v2::{
    encode_v2_rename, encode_v2_replacing_rename, V2Completion, V2Header, V2Op, V2Record, V2Status,
    V2_COMPLETION_BYTES, V2_MAX_SLICE_BYTES,
};
use clean_slate_store::slatefs::{
    alias_forward_key, check_outcome_records, check_volume_namespace, commit_objects, format,
    outcome_key, Alias, AliasLookup, DatasetClass, Features, MountOptions, ObjectError, ObjectInfo,
    ObjectKind, ObjectWriter, Orphan, OrphanKind, Scope, SessionId, Volume, INCOMPAT_FIXED_ALIASES,
    MAX_SESSIONS, OBJECT_ID_BASE, PAGE_SIZE, RECORD_VERSION, SECURITY_ALIAS_TAG,
    SECURITY_TOMBSTONE_TAG, TOMBSTONE_DELETED,
};
use clean_slate_store::slatefs_probe_disk::{format_probe_disk, ProbeDisk, OTHER_FILE_BYTES};
use clean_slate_store::slatefs_service::{
    detect, service_format_request, AliasScopes, Attested, CapabilityScopes, DiskKind, Notice,
    ScopeLookup, ServiceNames, SlateService, V2Request, SERVICE_INCOMPATIBLE,
};
use slatefs_testkit::{check_scrub, Disk, UUID};

const DISK: Disk = Disk::new(512, 512, 2048);
const PROBE: u64 = STORAGE_PROBE_FOLDER_ID;
const SECTORS_PER_PAGE: u64 = PAGE_SIZE as u64 / 512;

/// A fault device whose reads are counted and can fail: the one after `fail_after` good ones, or
/// all of them while it is `down`.
#[derive(Clone)]
struct Dev {
    inner: FaultDevice,
    reads: Rc<Cell<u64>>,
    fail_after: Rc<Cell<Option<u64>>>,
    down: Rc<Cell<bool>>,
}

impl Dev {
    fn new(inner: FaultDevice) -> Self {
        Self {
            inner,
            reads: Rc::default(),
            fail_after: Rc::default(),
            down: Rc::default(),
        }
    }

    /// Changes one byte of page `page` on the device; a second call puts it back.
    fn flip(&self, page: u64) {
        let mut device = self.inner.clone();
        let lba = page * SECTORS_PER_PAGE;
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
        let fails = match self.fail_after.get() {
            Some(0) => {
                self.fail_after.set(None);
                true
            }
            Some(left) => {
                self.fail_after.set(Some(left - 1));
                false
            }
            None => false,
        };
        if fails || self.down.get() {
            return Err(BlockIoError::Transport(BlockTransportError::DeviceFault));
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

type Service<R = AliasScopes> = SlateService<Dev, R>;

fn probe_disk() -> (Dev, ProbeDisk) {
    let device = Dev::new(DISK.device(FaultConfig::default()));
    format_probe_disk(device, 512, DISK.pages, UUID).unwrap()
}

/// A blank volume with `incompatible` features, and what `build` makes on it.
fn disk_with<T>(
    incompatible: u64,
    build: impl FnOnce(&mut ObjectWriter<'_>) -> Result<T, ObjectError>,
) -> (Dev, T) {
    let device = Dev::new(DISK.device(FaultConfig::default()));
    let mut request = service_format_request(512, DISK.pages, UUID);
    request.features = Features {
        incompatible,
        ..Features::default()
    };
    format(&mut device.clone(), &request).unwrap();
    let mut volume = Volume::mount(device.clone(), MountOptions::default()).unwrap();
    let (made, _) = commit_objects(&mut volume, &ServiceNames, build).unwrap();
    (device, made)
}

fn start_with<R: CapabilityScopes>(device: &Dev, epoch: Option<u64>, scopes: R) -> Service<R> {
    let mut service = SlateService::start(device.clone(), epoch, scopes);
    let notices = service.take_notices();
    assert!(service.is_serving(), "{notices:?}");
    assert_eq!(service.coordinator().unwrap().cleanup_error(), None);
    service
}

fn start(device: &Dev, epoch: Option<u64>) -> Service {
    start_with(device, epoch, AliasScopes)
}

/// What the kernel attests for kernel session `session` through a capability on `capability`.
fn through(capability: u64, session: u64) -> Attested {
    Attested {
        holder: 40 + session,
        session,
        capability,
        rights: 0,
        capacity: V2_MAX_SLICE_BYTES as u64,
        epoch: 0,
    }
}

struct Reply {
    completion: V2Completion,
    bytes: Vec<u8>,
}

impl Reply {
    fn status(&self) -> V2Status {
        self.completion.status
    }

    fn output(&self) -> &[u8] {
        &self.bytes[V2_COMPLETION_BYTES..]
    }

    fn record(&self) -> V2Record<'_> {
        V2Record::decode(self.output()).expect("a record").0
    }

    /// The object of the record.
    fn handle(&self) -> (u64, u64) {
        assert_eq!(self.status(), V2Status::Ok);
        (self.record().id, self.record().epoch)
    }
}

fn send<R: CapabilityScopes>(
    service: &mut Service<R>,
    attested: Attested,
    mut header: V2Header,
    input: &[u8],
) -> Reply {
    if header.op != V2Op::ReadAt {
        header.input_len = input.len() as u64;
    }
    header.validate().expect("a header the kernel forwards");
    let mut out = vec![0u8; V2_MAX_SLICE_BYTES];
    let written = service.serve(&V2Request { header, attested }, input, &mut out);
    out.truncate(written);
    Reply {
        completion: V2Completion::decode(&out).unwrap(),
        bytes: out,
    }
}

/// A request on `(object, epoch)` with every other field the op's least.
fn on(op: V2Op, sequence: u64, object: (u64, u64)) -> V2Header {
    V2Header {
        sequence,
        object_id: object.0,
        epoch: object.1,
        arg: u64::from(op == V2Op::List),
        input_len: u64::from(op == V2Op::ReadAt),
        ..V2Header::new(op)
    }
}

fn names(from: &[u8], to: &[u8]) -> Vec<u8> {
    let mut input = vec![0u8; 600];
    let len = encode_v2_rename(from, to, &mut input).unwrap();
    input.truncate(len);
    input
}

/// A rename of `a` in `from` to `b` in `to`.
fn rename(sequence: u64, from: (u64, u64), to: (u64, u64)) -> (V2Header, Vec<u8>) {
    let header = V2Header {
        arg: to.0,
        destination_epoch: to.1,
        ..on(V2Op::Rename, sequence, from)
    };
    (header, names(b"a", b"b"))
}

/// A link of the temporary `file` into `folder` as `linked`.
fn link(sequence: u64, file: (u64, u64), folder: u64) -> (V2Header, Vec<u8>) {
    let header = V2Header {
        arg: folder,
        ..on(V2Op::Link, sequence, file)
    };
    (header, b"linked".to_vec())
}

/// Every op the service serves on `(object, epoch)`; a rename and a link go to the folder `home`.
fn every_op(sequence: u64, object: (u64, u64), home: (u64, u64)) -> Vec<(V2Header, Vec<u8>)> {
    let mut requests: Vec<_> = V2Op::ALL
        .into_iter()
        .filter(|op| !matches!(op, V2Op::OpenFolder | V2Op::Rename | V2Op::Link))
        .map(|op| {
            let input = if op.takes_name() || op == V2Op::WriteAt {
                b"a".to_vec()
            } else {
                Vec::new()
            };
            (on(op, sequence, object), input)
        })
        .collect();
    requests.push(rename(sequence, object, home));
    requests.push(link(sequence, object, home.0));
    requests
}

fn refused(reply: &Reply, status: V2Status, what: &str) {
    assert_eq!(reply.status(), status, "{what}");
    assert_eq!(reply.completion.generation, 0, "{what}");
    assert_eq!(reply.output(), b"", "{what}");
}

/// What a request that binds, writes and records nothing leaves unchanged.
fn traces<R: CapabilityScopes>(service: &Service<R>) -> (usize, usize, u64, usize) {
    let coordinator = service.coordinator().unwrap();
    (
        service.holder_bindings(),
        coordinator.sessions_counted(),
        coordinator.volume().generation(),
        coordinator.volume().device().inner.write_count(),
    )
}

// --- The host helper ---------------------------------------------------------------------------

#[test]
fn the_probe_disk_is_a_sound_volume_no_boot_has_started_on() {
    let (mut device, made) = probe_disk();
    assert_eq!(detect(&mut device).unwrap(), DiskKind::SlateFs);
    assert_eq!(
        (made.probe.fixed, made.probe.kind),
        (PROBE, ObjectKind::Folder)
    );
    assert_eq!(made.other.fixed, HOME_DIRECTORY_ID);
    assert_ne!(made.probe.dataset, made.other.dataset);
    assert_eq!(made.other_file.length, OTHER_FILE_BYTES.len() as u64);
    let mut volume = Volume::mount(device.clone(), MountOptions { read_only: true }).unwrap();
    assert_eq!(volume.volume_record().boot_epoch, 0);
    assert_eq!(
        volume.selector().features.incompatible,
        SERVICE_INCOMPATIBLE
    );
    check_scrub(&mut volume).unwrap();
    let report = check_volume_namespace(&mut volume).unwrap();
    assert_eq!(report.findings, vec![]);
    // Only a blank device is formatted.
    let writes = device.inner.write_count();
    assert!(format_probe_disk(device.clone(), 512, DISK.pages, UUID).is_err());
    assert_eq!(device.inner.write_count(), writes);
    // The other capability reaches what the helper put there.
    let mut service = start(&device, None);
    let home = through(HOME_DIRECTORY_ID, 7);
    let file = (made.other_file.id, made.other_file.epoch);
    let read = V2Header {
        input_len: 100,
        ..on(V2Op::ReadAt, 0, file)
    };
    assert_eq!(
        send(&mut service, home, read, &[]).output(),
        OTHER_FILE_BYTES
    );
}

// --- What a header means -----------------------------------------------------------------------

/// Everything a program does in its folder, naming the folder only by the fixed ID it was given,
/// with epoch 0 or the folder's own.
#[test]
fn a_program_works_in_its_aliased_folder_by_the_fixed_id() {
    let (device, made) = probe_disk();
    let mut service = start(&device, None);
    let probe = through(PROBE, 7);
    let own = (PROBE, made.probe.epoch);
    let file = send(
        &mut service,
        probe,
        on(V2Op::CreateFile, 1, (PROBE, 0)),
        b"a",
    )
    .handle();
    let sub = send(&mut service, probe, on(V2Op::CreateFolder, 2, own), b"sub").handle();
    let write = on(V2Op::WriteAt, 3, file);
    assert_eq!(
        send(&mut service, probe, write, b"hello").status(),
        V2Status::Ok
    );
    for folder in [(PROBE, 0), own, (made.probe.object, made.probe.epoch)] {
        let found = send(&mut service, probe, on(V2Op::Lookup, 0, folder), b"a");
        assert_eq!(found.handle(), file);
        assert_eq!(found.record().size, 5);
    }
    // Both ends of a rename, and of a move into a folder below and back.
    let (header, input) = rename(4, (PROBE, 0), own);
    assert_eq!(send(&mut service, probe, header, &input).handle(), file);
    let (header, _) = rename(5, own, sub);
    let moved = send(&mut service, probe, header, &names(b"b", b"b"));
    assert_eq!(moved.handle(), file);
    let (header, _) = rename(6, sub, (PROBE, 0));
    let back = send(&mut service, probe, header, &names(b"b", b"c"));
    assert_eq!(back.handle(), file);
    // A temporary made for the folder and linked into it.
    let temporary = on(V2Op::CreateTemporary, 7, (PROBE, 0));
    let temporary = send(&mut service, probe, temporary, &[]).handle();
    let (header, input) = link(8, temporary, PROBE);
    assert_eq!(
        send(&mut service, probe, header, &input).handle(),
        temporary
    );
    // The sequence's record answers the identical re-send.
    let again = send(&mut service, probe, header, &input);
    assert_eq!(again.handle(), temporary);
    let removed = send(&mut service, probe, on(V2Op::Remove, 9, own), b"c");
    assert_eq!(removed.status(), V2Status::Ok);
    // The tag is of the header as sent: the same folder named by its object ID is another request.
    let direct = on(V2Op::Remove, 9, (made.probe.object, made.probe.epoch));
    let used = send(&mut service, probe, direct, b"c");
    assert_eq!(used.status(), V2Status::SequenceUsed);
    let list = V2Header {
        arg: 64,
        ..on(V2Op::List, 0, (PROBE, 0))
    };
    let listed = send(&mut service, probe, list, &[]);
    let (first, len) = V2Record::decode(listed.output()).unwrap();
    let (second, rest) = V2Record::decode(&listed.output()[len..]).unwrap();
    assert_eq!((first.name, second.name), (&b"linked"[..], &b"sub"[..]));
    assert_eq!(len + rest, listed.output().len());
    let commit = send(&mut service, probe, on(V2Op::Commit, 0, own), &[]);
    assert_eq!(commit.status(), V2Status::Ok);
    // The same after a restart in the same boot, and in the next one.
    let epoch = service.boot_epoch();
    drop(service);
    for epoch in [Some(epoch), None] {
        let mut service = start(&device, epoch);
        let found = send(
            &mut service,
            probe,
            on(V2Op::Lookup, 0, (PROBE, 0)),
            b"linked",
        );
        assert_eq!(found.handle(), temporary);
    }
}

/// The capability's own ID with an epoch that is neither 0 nor the folder's is `Stale`, as the
/// object of every op and as where a rename goes; nothing is bound, written or recorded.
#[test]
fn another_epoch_of_the_capabilitys_own_id_is_stale() {
    let (device, made) = probe_disk();
    let mut service = start(&device, None);
    let probe = through(PROBE, 7);
    let before = traces(&service);
    for epoch in [made.probe.epoch + 1, made.other.epoch, u64::MAX] {
        for (header, input) in every_op(1, (PROBE, epoch), (PROBE, 0)) {
            let what = format!("{:?} epoch {epoch}", header.op);
            refused(
                &send(&mut service, probe, header, &input),
                V2Status::Stale,
                &what,
            );
        }
        let (header, input) = rename(1, (PROBE, 0), (PROBE, epoch));
        refused(
            &send(&mut service, probe, header, &input),
            V2Status::Stale,
            "to",
        );
    }
    assert_eq!(traces(&service), before);
    // An object ID takes no epoch 0: only a fixed ID may leave it out.
    let direct = on(V2Op::Lookup, 0, (made.probe.object, 0));
    refused(
        &send(&mut service, probe, direct, b"a"),
        V2Status::Stale,
        "direct",
    );
    assert_eq!(
        send(
            &mut service,
            probe,
            on(V2Op::CreateFile, 1, (PROBE, 0)),
            b"a"
        )
        .status(),
        V2Status::Ok
    );
}

/// Any other fixed ID is `NotFound`, as the object and as where a rename or link goes, and the
/// answer is the same whether or not it has an alias, and whatever epoch comes with it.
#[test]
fn another_fixed_id_is_not_found_with_an_alias_or_without() {
    let (device, made) = probe_disk();
    let mut service = start(&device, None);
    let probe = through(PROBE, 7);
    let file = send(
        &mut service,
        probe,
        on(V2Op::CreateFile, 1, (PROBE, 0)),
        b"a",
    )
    .handle();
    let before = traces(&service);
    let others = [
        (HOME_DIRECTORY_ID, 0),
        (HOME_DIRECTORY_ID, made.other.epoch),
        (DOCUMENTS_DIRECTORY_ID, 0),
        (PROBE + 1, made.probe.epoch),
        (1, 0),
        (OBJECT_ID_BASE - 1, 0),
    ];
    for other in others {
        let mut requests = every_op(2, other, (PROBE, 0));
        requests.push(rename(2, (PROBE, 0), other));
        requests.push(link(2, file, other.0));
        for (header, input) in requests {
            let what = format!("{:?} {other:x?}", header.op);
            refused(
                &send(&mut service, probe, header, &input),
                V2Status::NotFound,
                &what,
            );
        }
    }
    assert_eq!(traces(&service), before);
    // Nothing moved, and the sequence is still free.
    let (header, input) = rename(2, (PROBE, 0), (PROBE, 0));
    assert_eq!(send(&mut service, probe, header, &input).handle(), file);
}

/// A scope without an anchor (a whole dataset) names no folder, so not even the capability's own
/// fixed ID means anything through it.
#[test]
fn a_scope_without_a_folder_gives_the_capabilitys_id_no_meaning() {
    struct Whole(u64);
    impl CapabilityScopes for Whole {
        fn scope(&mut self, _: u64, _: u64, _: u64, _: u64) -> Option<Scope> {
            Some(Scope::dataset(self.0))
        }
    }
    let (device, made) = probe_disk();
    let mut service = start_with(&device, None, Whole(made.probe.dataset));
    let probe = through(PROBE, 7);
    let by_id = on(V2Op::List, 0, (PROBE, 0));
    refused(
        &send(&mut service, probe, by_id, &[]),
        V2Status::NotFound,
        "own ID",
    );
    let direct = on(V2Op::List, 0, (made.probe.object, made.probe.epoch));
    assert_eq!(
        send(&mut service, probe, direct, &[]).status(),
        V2Status::Ok
    );
}

// --- Absent and out of scope --------------------------------------------------------------------

/// Object IDs pass to the scope check. Whatever the op, the end of a rename or link and the epoch,
/// an object that exists outside the capability's folder is answered byte for byte as one that
/// never did, and leaves the same behind.
#[test]
fn an_object_outside_the_scope_is_answered_as_one_that_never_existed() {
    let handle = |info: &ObjectInfo| (info.id, info.epoch);
    // The capability's folder is below its dataset's root, so the dataset holds objects outside it.
    let (device, (inside, parent, outside)) = disk_with(SERVICE_INCOMPATIBLE, |w| {
        let root = w.create_dataset(DatasetClass::Scratch, 0)?;
        let scope = Scope::dataset(root.dataset);
        let probe = w.create(&scope, root.id, b"probe", ObjectKind::Folder, None)?;
        w.create_alias(PROBE, root.dataset, probe.id, probe.epoch)?;
        let sibling = w.create(&scope, root.id, b"sibling", ObjectKind::Folder, None)?;
        let file = w.create(&scope, sibling.id, b"a", ObjectKind::File, None)?;
        let gone = w.create(&scope, sibling.id, b"gone", ObjectKind::File, None)?;
        w.remove(&scope, sibling.id, b"gone", None)?;
        let other = w.create_dataset(DatasetClass::User, 0)?;
        w.create_alias(HOME_DIRECTORY_ID, other.dataset, other.id, other.epoch)?;
        let elsewhere = Scope::dataset(other.dataset);
        let theirs = w.create(&elsewhere, other.id, b"a", ObjectKind::File, None)?;
        Ok((
            handle(&probe),
            handle(&root),
            [&sibling, &file, &gone, &other, &theirs].map(handle),
        ))
    });
    let mut service = start(&device, None);
    let probe = through(PROBE, 7);
    let file = send(
        &mut service,
        probe,
        on(V2Op::CreateFile, 1, (PROBE, 0)),
        b"a",
    )
    .handle();
    let before = traces(&service);
    let never = OBJECT_ID_BASE + 100_000;
    let requests = |id: u64, epoch: u64| {
        let mut requests = every_op(2, (id, epoch), (PROBE, 0));
        requests.push(rename(2, (PROBE, 0), (id, epoch)));
        requests.push(link(2, file, id));
        requests
    };
    for (id, current) in outside.into_iter().chain([parent]) {
        for epoch in [current, 0, current + 1, inside.1] {
            let pairs = requests(id, epoch).into_iter().zip(requests(never, epoch));
            for ((header, input), (absent, _)) in pairs {
                let what = format!("{:?} {id:#x} epoch {epoch}", header.op);
                let answer = send(&mut service, probe, header, &input);
                assert_eq!(
                    answer.bytes,
                    send(&mut service, probe, absent, &input).bytes,
                    "{what}"
                );
                // A `COMMIT` opens nothing.
                if header.op != V2Op::Commit {
                    refused(&answer, V2Status::NotFound, &what);
                }
            }
        }
    }
    assert_eq!(traces(&service), before);
    // The sequence is still free, and the folder itself is reached by its object ID as well.
    let (header, input) = rename(2, inside, (PROBE, 0));
    assert_eq!(send(&mut service, probe, header, &input).handle(), file);
}

// --- Absent aliases -----------------------------------------------------------------------------

/// A capability whose fixed ID has no alias: `NotFound` for every op, however many sessions ask,
/// and none takes a slot, writes or is recorded, so the number and its first sequence stay free.
#[test]
fn an_absent_alias_binds_writes_and_records_nothing() {
    let (device, _) = probe_disk();
    let mut service = start(&device, None);
    let before = traces(&service);
    for session in 1..=MAX_SESSIONS as u64 + 10 {
        let asked = through(DOCUMENTS_DIRECTORY_ID, session);
        for (header, input) in [
            (
                on(V2Op::CreateFile, 1, (DOCUMENTS_DIRECTORY_ID, 0)),
                &b"a"[..],
            ),
            (on(V2Op::List, 0, (DOCUMENTS_DIRECTORY_ID, 0)), b""),
        ] {
            refused(
                &send(&mut service, asked, header, input),
                V2Status::NotFound,
                "absent",
            );
        }
    }
    let asked = through(DOCUMENTS_DIRECTORY_ID, 7);
    for (header, input) in every_op(1, (DOCUMENTS_DIRECTORY_ID, 0), (DOCUMENTS_DIRECTORY_ID, 0)) {
        refused(
            &send(&mut service, asked, header, &input),
            V2Status::NotFound,
            "absent",
        );
    }
    assert_eq!(traces(&service), before);
    assert_eq!(service.take_notices(), vec![]);
    let outcomes = check_outcome_records(service.coordinator_mut().unwrap().volume_mut());
    assert_eq!(outcomes.unwrap(), 0);
    let another = Attested {
        holder: 999,
        ..through(PROBE, 7)
    };
    let created = send(
        &mut service,
        another,
        on(V2Op::CreateFile, 1, (PROBE, 0)),
        b"a",
    );
    assert_eq!(created.status(), V2Status::Ok);
    assert_eq!(service.bindings_of(7), (None, Some(999)));
}

/// What else reaches nothing through the real resolver: a capability on an object ID, on the ID 0,
/// and on a fixed ID whose alias names a file.
#[test]
fn a_capability_on_anything_but_an_aliased_folder_reaches_nothing() {
    const FILE: u64 = 0x4C_0001;
    let (device, (root, file)) = disk_with(SERVICE_INCOMPATIBLE, |w| {
        let root = w.create_dataset(DatasetClass::Scratch, 0)?;
        let scope = Scope::dataset(root.dataset);
        let file = w.create(&scope, root.id, b"a", ObjectKind::File, None)?;
        w.create_alias(PROBE, root.dataset, root.id, root.epoch)?;
        w.create_alias(FILE, root.dataset, file.id, file.epoch)?;
        Ok((root, file))
    });
    let mut service = start(&device, None);
    let before = traces(&service);
    for capability in [root.id, file.id, 0, FILE] {
        for object in [
            (capability, 0),
            (root.id, root.epoch),
            (file.id, file.epoch),
        ] {
            for (header, input) in every_op(1, object, (root.id, root.epoch)) {
                let reply = send(&mut service, through(capability, 7), header, &input);
                refused(
                    &reply,
                    V2Status::NotFound,
                    &format!("{capability:#x} {:?}", header.op),
                );
            }
        }
    }
    assert_eq!(traces(&service), before);
    assert_eq!(service.coordinator().unwrap().cleanup_error(), None);
}

/// A volume formatted without the alias feature is refused at start, as one without the other
/// records is: said why, nothing served and nothing written.
#[test]
fn a_volume_without_the_alias_feature_is_refused_and_not_written() {
    let without = SERVICE_INCOMPATIBLE & !INCOMPAT_FIXED_ALIASES;
    let (device, root) = disk_with(without, |w| w.create_dataset(DatasetClass::Scratch, 0));
    let writes = device.inner.write_count();
    let mut service = SlateService::start(device.clone(), None, AliasScopes);
    assert!(!service.is_serving());
    assert_eq!(
        service.take_notices(),
        vec![Notice::MissingFeatures {
            missing: INCOMPAT_FIXED_ALIASES
        }]
    );
    for (header, input) in every_op(1, (PROBE, 0), (root.id, root.epoch)) {
        let reply = send(&mut service, through(PROBE, 7), header, &input);
        refused(&reply, V2Status::Corrupt, "refused");
    }
    assert_eq!(device.inner.write_count(), writes);
}

// --- Damage ------------------------------------------------------------------------------------

/// The volume is closed to every client, said once, with the alias records as the reason; the ends
/// that waited (`dropped` so far) are the kernel's to deliver again, and nothing is written.
fn assert_closed<R: CapabilityScopes>(service: &mut Service<R>, dropped: u64, what: &str) {
    let told = [Notice::AliasesDamaged(ObjectError::Corrupt)];
    assert_closed_telling(service, &told, dropped, what);
}

/// [`assert_closed`], with everything the person is told: the last of `told` is the reason.
fn assert_closed_telling<R: CapabilityScopes>(
    service: &mut Service<R>,
    told: &[Notice],
    dropped: u64,
    what: &str,
) {
    let coordinator = service.coordinator().unwrap();
    assert_eq!(
        coordinator.cleanup_error(),
        Some(ObjectError::Corrupt),
        "{what}"
    );
    let aliases = matches!(told.last(), Some(Notice::AliasesDamaged(_)));
    assert_eq!(coordinator.aliases_damaged(), aliases, "{what}");
    let before = traces(service);
    assert_eq!(service.take_notices(), told, "{what}");
    // Those that asked before and those that never did, through every capability.
    for capability in [PROBE, HOME_DIRECTORY_ID, DOCUMENTS_DIRECTORY_ID] {
        for session in [7, 8, 70] {
            for (header, input) in every_op(5, (capability, 0), (capability, 0)) {
                let reply = send(service, through(capability, session), header, &input);
                refused(&reply, V2Status::Corrupt, what);
            }
        }
    }
    assert_eq!(service.ended_sessions().1, 0, "{what}");
    assert_eq!(service.stats().ends_dropped, dropped, "{what}");
    service.session_ended(47, 7);
    assert_eq!(service.stats().ends_dropped, dropped + 1, "{what}");
    assert_eq!(service.take_acknowledgeable(), vec![], "{what}");
    service.timer_tick();
    assert!(!service.idle(), "{what}");
    assert_eq!(service.take_notices(), vec![], "{what}");
    assert_eq!(traces(service), before, "{what}");
}

/// Drops the current generation's pages from the cache, so that the next read of each goes to the
/// device. Only a scrub drops one, when it finds it damaged: each is damaged for as long as that
/// takes. A page of an older generation stays, which nothing reads.
fn empty_cache<R: CapabilityScopes>(service: &mut Service<R>, device: &Dev) {
    let volume = service.coordinator_mut().unwrap().volume_mut();
    for page in 0..DISK.pages {
        if volume.is_cached(page) {
            device.flip(page);
            let _ = volume.scrub();
            device.flip(page);
        }
    }
}

/// Corrupts, on the device and not in the cache, the leaf of the probe folder's alias record.
fn damage_alias_leaf(service: &mut Service, device: &Dev) {
    let volume = service.coordinator_mut().unwrap().volume_mut();
    let security = volume.security().unwrap();
    let key = alias_forward_key(PROBE);
    let path = security.path(&mut volume.reader().unwrap(), &key);
    let leaf = *path.unwrap().last().unwrap();
    empty_cache(service, device);
    device.flip(leaf);
}

/// Session 7 a writer, with the file it wrote; 8 a reader; and the end of session 9, which holds a
/// temporary, waiting because the device could not be read when it came.
fn busy(device: &Dev) -> (Service, (u64, u64)) {
    let mut service = start(device, None);
    let (writer, ending) = (through(PROBE, 7), through(PROBE, 9));
    let create = on(V2Op::CreateFile, 1, (PROBE, 0));
    let file = send(&mut service, writer, create, b"file").handle();
    let written = send(&mut service, writer, on(V2Op::WriteAt, 2, file), b"bytes");
    assert_eq!(written.status(), V2Status::Ok);
    let temporary = on(V2Op::CreateTemporary, 1, (PROBE, 0));
    let temporary = send(&mut service, ending, temporary, &[]);
    assert_eq!(temporary.status(), V2Status::Ok);
    let list = on(V2Op::List, 0, (PROBE, 0));
    let reply = send(&mut service, through(PROBE, 8), list, &[]);
    assert_eq!(reply.status(), V2Status::Ok);
    empty_cache(&mut service, device);
    device.down.set(true);
    service.session_ended(49, 9);
    device.down.set(false);
    assert_eq!(service.ended_sessions(), (0, 1));
    assert_eq!(service.coordinator().unwrap().cleanup_error(), None);
    assert_eq!(service.take_notices(), vec![]);
    (service, file)
}

/// Every read of a request failing in turn, after a clean open. One that fails while the capability
/// is resolved closes the volume, for a capability with an alias and one without; one that fails
/// later is that request's own. None is ever answered as absent, and a restart, with the device
/// working again, serves.
#[test]
fn a_read_error_while_resolving_closes_the_volume() {
    for capability in [PROBE, DOCUMENTS_DIRECTORY_ID] {
        // How many reads resolving takes with nothing cached.
        let (device, _) = probe_disk();
        let (mut service, _) = busy(&device);
        empty_cache(&mut service, &device);
        let before = device.reads.get();
        let coordinator = service.coordinator_mut().unwrap();
        assert_ne!(
            coordinator.resolve_alias(capability),
            Ok(AliasLookup::Damaged)
        );
        let resolving = device.reads.get() - before;
        assert!(resolving > 0);

        let mut later = 0;
        for reads in 0.. {
            let (device, _) = probe_disk();
            let (mut service, file) = busy(&device);
            empty_cache(&mut service, &device);
            let what = format!("{capability:#x} after {reads} good reads");
            device.fail_after.set(Some(reads));
            let read = V2Header {
                input_len: 5,
                ..on(V2Op::ReadAt, 0, file)
            };
            let reply = send(&mut service, through(capability, 7), read, &[]);
            let failed = device.fail_after.replace(None).is_none();
            if !failed {
                assert!(reads >= resolving, "{what}");
                if capability == PROBE {
                    assert_eq!(reply.output(), b"bytes");
                } else {
                    refused(&reply, V2Status::NotFound, &what);
                }
                break;
            }
            refused(&reply, V2Status::Corrupt, &what);
            if reads >= resolving {
                assert_eq!(
                    service.coordinator().unwrap().cleanup_error(),
                    None,
                    "{what}"
                );
                later += 1;
                continue;
            }
            assert_closed(&mut service, 1, &what);
            let epoch = service.boot_epoch();
            drop(service);
            let mut service = start(&device, Some(epoch));
            let reply = send(
                &mut service,
                through(PROBE, 8),
                on(V2Op::List, 0, (PROBE, 0)),
                &[],
            );
            assert_eq!(reply.status(), V2Status::Ok, "{what}");
        }
        assert_eq!(later > 0, capability == PROBE, "{later}");
    }
}

/// Damage that appears after a clean open: the leaf of the alias record, and a fence on the folder
/// it names. The next request through that capability closes the volume to every client, and a
/// restart serves nothing either.
#[test]
fn damage_after_a_clean_open_closes_the_volume_for_every_client() {
    for fence in [false, true] {
        let what = format!("fence {fence}");
        let (device, made) = probe_disk();
        let (mut service, _) = busy(&device);
        if fence {
            plant_fence(&mut service, &made.probe);
        } else {
            damage_alias_leaf(&mut service, &device);
        }
        let request = on(V2Op::CreateFile, 2, (PROBE, 0));
        let reply = send(&mut service, through(PROBE, 7), request, b"a");
        refused(&reply, V2Status::Corrupt, &what);
        assert_closed(&mut service, 1, &what);
        let epoch = service.boot_epoch();
        drop(service);
        let writes = device.inner.write_count();
        for epoch in [Some(epoch), None] {
            let mut service = SlateService::start(device.clone(), epoch, AliasScopes);
            let notices = service.take_notices();
            if fence {
                assert!(notices.contains(&Notice::AliasesDamaged(ObjectError::Corrupt)));
            } else {
                assert!(
                    matches!(notices[..], [Notice::MountRefused(_)]),
                    "{notices:?}"
                );
            }
            let list = on(V2Op::List, 0, (HOME_DIRECTORY_ID, 0));
            let reply = send(&mut service, through(HOME_DIRECTORY_ID, 8), list, &[]);
            refused(&reply, V2Status::Corrupt, &what);
            assert_eq!(device.inner.write_count(), writes, "{what}");
        }
    }
}

/// A corrupt alias leaf that a session's end or a scheduled step meets, not a request: the person is
/// told of the alias records then too.
#[test]
fn damage_met_by_a_session_end_or_a_step_is_reported_as_the_alias_records() {
    for step in [false, true] {
        let (device, _) = probe_disk();
        let (mut service, _) = busy(&device);
        damage_alias_leaf(&mut service, &device);
        if step {
            assert!(!service.idle());
        } else {
            service.session_ended(47, 7);
        }
        assert_closed(&mut service, 1 + u64::from(!step), &format!("step {step}"));
    }
}

/// Damage that is on the volume, but not yet met, when a client's commit through another folder's
/// capability has an unknown outcome: the volume opened again after it is closed, which the person
/// is told with the reason, and the ends that waited are dropped, one the old coordinator had
/// taken included.
#[test]
fn damage_met_by_the_reopen_after_an_unknown_outcome_is_reported_too() {
    for orphan in [false, true] {
        let what = format!("orphan {orphan}");
        let (device, made) = probe_disk();
        let (mut service, _) = busy(&device);
        let home = |session| through(HOME_DIRECTORY_ID, session);
        let create = |sequence| on(V2Op::CreateFile, sequence, (HOME_DIRECTORY_ID, 0));
        for session in [10, 11] {
            let name = format!("of{session}");
            let reply = send(&mut service, home(session), create(1), name.as_bytes());
            assert_eq!(reply.status(), V2Status::Ok);
        }
        service.session_ended(50, 10);
        assert_eq!(service.ended_sessions(), (1, 1));
        let reason = if orphan {
            plant_orphan(&mut service, &made.other_file);
            Notice::CleanupFailedClosed(ObjectError::Corrupt)
        } else {
            plant_fence(&mut service, &made.probe);
            Notice::AliasesDamaged(ObjectError::Corrupt)
        };
        let flush = device.inner.flush_count();
        device.inner.configure(|config| {
            config.failed_flushes = vec![FailedFlush {
                flush,
                error: BlockIoError::Transport(BlockTransportError::DeviceFault),
            }];
        });
        let reply = send(&mut service, home(11), create(2), b"a");
        refused(&reply, V2Status::UnknownOutcome, &what);
        assert_closed_telling(&mut service, &[Notice::Reopened, reason], 2, &what);
        assert_eq!(service.ended_sessions(), (1, 0), "{what}");
    }
}

/// Damage a request meets after its capability resolved, where a session's first mutation looks for
/// the session's outcome record: that record's leaf holds the first alias records as well, and the
/// probe's own are in another.
#[test]
fn damage_met_by_an_admission_closes_the_volume_and_is_reported() {
    let (device, made) = probe_disk();
    let mut volume = Volume::mount(device.clone(), MountOptions::default()).unwrap();
    let other = Scope::dataset(made.other.dataset);
    for batch in 0..10 {
        commit_objects(&mut volume, &ServiceNames, |w| {
            for n in batch * 20..(batch + 1) * 20 {
                let name = format!("f{n:03}");
                let file = w.create(
                    &other,
                    made.other.object,
                    name.as_bytes(),
                    ObjectKind::File,
                    None,
                )?;
                w.create_alias(0x10_0000 + n, other.dataset, file.id, file.epoch)?;
            }
            Ok(())
        })
        .unwrap();
    }
    drop(volume);
    let (mut service, _) = busy(&device);
    // Fences of nothing, between the records that resolving reads and the outcome records.
    let fences: Vec<_> = (0..100).map(|n| [u64::MAX, n, 1]).collect();
    plant_fences(&mut service, &fences);
    let coordinator = service.coordinator_mut().unwrap();
    let session = SessionId::new(coordinator.boot_epoch(), 5000);
    let volume = coordinator.volume_mut();
    let security = volume.security().unwrap();
    let mut leaf = |key: &[u8]| {
        let path = security.path(&mut volume.reader().unwrap(), key);
        *path.unwrap().last().unwrap()
    };
    let shared = leaf(&outcome_key(&session));
    assert_eq!(shared, leaf(&alias_forward_key(0x10_0000)));
    assert_eq!(shared, leaf(&[SECURITY_ALIAS_TAG]));
    empty_cache(&mut service, &device);
    device.flip(shared);
    let coordinator = service.coordinator_mut().unwrap();
    assert_eq!(
        coordinator.resolve_alias(PROBE),
        Ok(AliasLookup::Found(made.probe))
    );
    assert_eq!(service.take_notices(), vec![]);
    let create = on(V2Op::CreateFile, 1, (PROBE, 0));
    let reply = send(&mut service, through(PROBE, 5000), create, b"a");
    refused(&reply, V2Status::Corrupt, "admission");
    // Resolved and bound: what refused it came after.
    assert_eq!(service.bindings_of(5000), (None, Some(5040)));
    assert_closed(&mut service, 1, "admission");
}

/// Fences the folder `alias` names, which no writer does, below every check of the object layer.
fn plant_fence(service: &mut Service, alias: &Alias) {
    plant_fences(service, &[[alias.dataset, alias.object, alias.epoch]]);
}

/// Fences each `[dataset, object, epoch]` in one commit.
fn plant_fences(service: &mut Service, fenced: &[[u64; 3]]) {
    let volume = service.coordinator_mut().unwrap().volume_mut();
    volume
        .commit(|tx| {
            let parts = tx.parts();
            let mut value = vec![RECORD_VERSION];
            value.extend_from_slice(&parts.generation.to_le_bytes());
            value.extend_from_slice(&0u64.to_le_bytes());
            value.push(TOMBSTONE_DELETED);
            for words in fenced {
                let mut key = vec![SECURITY_TOMBSTONE_TAG];
                for word in words {
                    key.extend_from_slice(&word.to_be_bytes());
                }
                parts
                    .security
                    .insert(parts.store, parts.space, parts.generation, &key, &value)?;
            }
            Ok(())
        })
        .unwrap();
}

/// An orphan record that says the live, named `file` is unlinked: an inconsistent orphan state.
fn plant_orphan(service: &mut Service, file: &ObjectInfo) {
    let orphan = Orphan {
        dataset: file.dataset,
        object: file.id,
        epoch: file.epoch,
        kind: OrphanKind::Unlinked,
        session: SessionId::from_bytes([0; 16]),
        cursor: 0,
    };
    let (key, value) = (orphan.key(), orphan.encode());
    let volume = service.coordinator_mut().unwrap().volume_mut();
    volume
        .commit(|tx| {
            let parts = tx.parts();
            parts
                .security
                .insert(parts.store, parts.space, parts.generation, &key, &value)
                .map(|_| ())
        })
        .unwrap();
}

/// The rule does not rest on the resolver: damage its lookup found closes the volume even if it
/// answers that there is nothing, and so does its own word for it.
#[test]
fn no_resolver_can_answer_damage_as_absence() {
    /// Looks the capability up if `looks`, and answers `says` whatever came back.
    struct Resolver {
        looks: bool,
        says: ScopeLookup,
    }
    impl CapabilityScopes for Resolver {
        fn scope(&mut self, _: u64, _: u64, _: u64, _: u64) -> Option<Scope> {
            None
        }

        fn resolve(
            &mut self,
            attested: &Attested,
            aliases: &mut dyn FnMut(u64) -> AliasLookup,
        ) -> ScopeLookup {
            if self.looks {
                assert_eq!(aliases(attested.capability), AliasLookup::Damaged);
            }
            self.says
        }
    }
    let (_, made) = probe_disk();
    let folder = Scope::folder(made.probe.dataset, made.probe.object, made.probe.epoch);
    for (looks, says) in [
        (true, ScopeLookup::Absent),
        (true, ScopeLookup::Found(folder)),
        (false, ScopeLookup::Damaged),
    ] {
        let (device, _) = probe_disk();
        let mut service = start_with(&device, None, Resolver { looks, says });
        if looks {
            empty_cache(&mut service, &device);
            device.fail_after.set(Some(0));
        }
        let list = on(V2Op::List, 0, (PROBE, 0));
        let reply = send(&mut service, through(PROBE, 7), list, &[]);
        refused(&reply, V2Status::Corrupt, &format!("{says:?}"));
        assert_eq!(service.holder_bindings(), 0);
        assert_closed(&mut service, 0, &format!("{says:?}"));
    }
}

// --- Already recorded (#761) ---------------------------------------------------------------------

/// Answers what the test last put in it, whatever the capability, and reads nothing.
#[derive(Clone)]
struct Changing(Rc<Cell<ScopeLookup>>);

impl CapabilityScopes for Changing {
    fn scope(&mut self, _: u64, _: u64, _: u64, _: u64) -> Option<Scope> {
        None
    }

    fn resolve(&mut self, _: &Attested, _: &mut dyn FnMut(u64) -> AliasLookup) -> ScopeLookup {
        self.0.get()
    }
}

/// Session 7 of a first instance made the file `a` in the probe folder (sequence 1) and the
/// temporary (sequence 2), and then sent what `request` builds from the folder, the file and the
/// temporary, as sequence 3.
struct Recorded {
    device: Dev,
    epoch: u64,
    /// The folder the first instance resolved the capability to.
    folder: Alias,
    header: V2Header,
    input: Vec<u8>,
    answer: Vec<u8>,
}

type Request = (V2Header, Vec<u8>);

fn record(request: impl FnOnce(&Alias, (u64, u64), (u64, u64)) -> Request) -> Recorded {
    let (device, made) = probe_disk();
    let mut service = start(&device, None);
    let probe = through(PROBE, 7);
    let create = on(V2Op::CreateFile, 1, (PROBE, 0));
    let file = send(&mut service, probe, create, b"a").handle();
    let temporary = on(V2Op::CreateTemporary, 2, (PROBE, 0));
    let temporary = send(&mut service, probe, temporary, &[]).handle();
    let (header, input) = request(&made.probe, file, temporary);
    let reply = send(&mut service, probe, header, &input);
    assert_ne!(reply.completion.generation, 0, "recorded: {:?}", header.op);
    Recorded {
        device,
        epoch: service.boot_epoch(),
        folder: made.probe,
        header,
        input,
        answer: reply.bytes,
    }
}

impl Recorded {
    /// The next instance of the same boot, whose resolver answers `says`.
    fn restart(&self, says: ScopeLookup) -> Service<Changing> {
        start_with(
            &self.device,
            Some(self.epoch),
            Changing(Rc::new(Cell::new(says))),
        )
    }

    /// The next instance answers the identical request as recorded, and every other one of the
    /// session, and the same one of another session, with the plain `refusal`; none leaves a trace.
    fn answered_only_for_itself(&self, says: ScopeLookup, refusal: V2Status, what: &str) {
        let mut service = self.restart(says);
        let before = traces(&service);
        let probe = through(PROBE, 7);
        for _ in 0..2 {
            let again = send(&mut service, probe, self.header, &self.input);
            assert_eq!(again.bytes, self.answer, "{what}");
        }
        for sequence in [0, 1, 2, 4, 9] {
            let header = V2Header {
                sequence,
                ..self.header
            };
            let reply = send(&mut service, probe, header, &self.input);
            refused(&reply, refusal, &format!("{what}: sequence {sequence}"));
        }
        // Another request under the recorded sequence, by its header alone.
        let other = V2Header {
            op: match self.header.op {
                V2Op::CreateFile => V2Op::CreateFolder,
                V2Op::CreateFolder | V2Op::Remove => V2Op::CreateFile,
                op => op,
            },
            object_id: match self.header.op {
                V2Op::Link => self.header.object_id + 1,
                _ => self.header.object_id,
            },
            expected_revision: match self.header.op {
                V2Op::Rename => 5,
                _ => self.header.expected_revision,
            },
            arg: match self.header.op {
                V2Op::WriteAt | V2Op::Truncate => self.header.arg + 1,
                _ => self.header.arg,
            },
            ..self.header
        };
        if other != self.header {
            let reply = send(&mut service, probe, other, &self.input);
            refused(&reply, refusal, &format!("{what}: another header"));
        }
        // And by its input alone.
        if let Some(last) = self.input.len().checked_sub(1) {
            let mut input = self.input.clone();
            input[last] ^= 1;
            let reply = send(&mut service, probe, self.header, &input);
            refused(&reply, refusal, &format!("{what}: another input"));
        }
        // Through another capability the same bytes are another request.
        let elsewhere = send(
            &mut service,
            through(HOME_DIRECTORY_ID, 7),
            self.header,
            &self.input,
        );
        assert_eq!(elsewhere.completion.generation, 0, "{what}");
        assert_eq!(elsewhere.output(), b"", "{what}");
        assert_ne!(elsewhere.status(), V2Status::Ok, "{what}");
        let session = send(&mut service, through(PROBE, 8), self.header, &self.input);
        refused(&session, refusal, &format!("{what}: another session"));
        assert_eq!(traces(&service), before, "{what}");
        assert_eq!(service.take_notices(), vec![], "{what}");
    }

    /// The folder at another epoch.
    fn moved(&self) -> ScopeLookup {
        let Alias {
            dataset,
            object,
            epoch,
            ..
        } = self.folder;
        ScopeLookup::Found(Scope::folder(dataset, object, epoch + 1))
    }

    /// The folder's dataset, without the folder.
    fn unanchored(&self) -> ScopeLookup {
        ScopeLookup::Found(Scope::dataset(self.folder.dataset))
    }
}

/// The capability reaches nothing: each of the eight recorded operations, two recorded failures
/// among them, comes back as recorded with the name it was asked for under.
#[test]
fn a_recorded_request_is_answered_though_its_capability_reaches_nothing() {
    let on_folder = |op, name: &'static [u8]| {
        move |_: &Alias, _: (u64, u64), _: (u64, u64)| (on(op, 3, (PROBE, 0)), name.to_vec())
    };
    let all = [
        (
            record(on_folder(V2Op::CreateFile, b"new")),
            V2Status::Ok,
            &b"new"[..],
        ),
        (
            record(on_folder(V2Op::CreateFolder, b"sub")),
            V2Status::Ok,
            b"sub",
        ),
        (
            record(on_folder(V2Op::CreateTemporary, b"")),
            V2Status::Ok,
            b"temporary",
        ),
        (record(on_folder(V2Op::Remove, b"a")), V2Status::Ok, b""),
        (
            record(|_, _, _| rename(3, (PROBE, 0), (PROBE, 0))),
            V2Status::Ok,
            b"b",
        ),
        (
            record(|_, _, temporary| link(3, temporary, PROBE)),
            V2Status::Ok,
            b"linked",
        ),
        (
            record(|_, file, _| (on(V2Op::WriteAt, 3, file), b"data".to_vec())),
            V2Status::Ok,
            b"",
        ),
        (
            record(|_, file, _| {
                let header = V2Header {
                    arg: 9,
                    ..on(V2Op::Truncate, 3, file)
                };
                (header, Vec::new())
            }),
            V2Status::Ok,
            b"",
        ),
        // Recorded failures: a taken name, and a name that is not there.
        (
            record(on_folder(V2Op::CreateFile, b"a")),
            V2Status::Conflict,
            b"",
        ),
        (
            record(on_folder(V2Op::Remove, b"none")),
            V2Status::NotFound,
            b"",
        ),
    ];
    for (recorded, status, name) in &all {
        let what = format!("{:?} {status:?}", recorded.header.op);
        let completion = V2Completion::decode(&recorded.answer).unwrap();
        assert_eq!(completion.status, *status, "{what}");
        let output = &recorded.answer[V2_COMPLETION_BYTES..];
        if name.is_empty() {
            assert_eq!(output, b"", "{what}");
        } else {
            assert_eq!(V2Record::decode(output).unwrap().0.name, *name, "{what}");
        }
        recorded.answered_only_for_itself(ScopeLookup::Absent, V2Status::NotFound, &what);
    }
}

/// The capability's own fixed ID as the request's object no longer means its folder: at another
/// epoch (`Stale`), or because the scope has no folder (`NotFound`).
#[test]
fn a_recorded_request_is_answered_though_its_object_is_refused() {
    let recorded = [
        record(|folder, _, _| {
            (
                on(V2Op::CreateFile, 3, (PROBE, folder.epoch)),
                b"new".to_vec(),
            )
        }),
        record(|folder, _, _| {
            (
                on(V2Op::CreateFile, 3, (PROBE, folder.epoch)),
                b"a".to_vec(),
            )
        }),
        // Out of the folder by its fixed ID, into it by its object ID: only the object is refused.
        record(|folder, _, _| rename(3, (PROBE, folder.epoch), (folder.object, folder.epoch))),
    ];
    for recorded in &recorded {
        let what = format!("{:?}", recorded.header.op);
        recorded.answered_only_for_itself(recorded.moved(), V2Status::Stale, &what);
        recorded.answered_only_for_itself(recorded.unanchored(), V2Status::NotFound, &what);
    }
}

/// The same with the fixed ID only as where a rename or a link goes. A link carries no epoch for
/// its folder, so it is never `Stale`.
#[test]
fn a_recorded_request_is_answered_though_its_destination_is_refused() {
    let renamed =
        record(|folder, _, _| rename(3, (folder.object, folder.epoch), (PROBE, folder.epoch)));
    renamed.answered_only_for_itself(renamed.moved(), V2Status::Stale, "rename");
    renamed.answered_only_for_itself(renamed.unanchored(), V2Status::NotFound, "rename");
    let linked = record(|_, _, temporary| link(3, temporary, PROBE));
    linked.answered_only_for_itself(linked.unanchored(), V2Status::NotFound, "link");
}

/// A recorded answer that does not fit the slice is `TooLarge` with the generation that recorded
/// it, as for any re-send; one that just fits is whole.
#[test]
fn a_recorded_answer_without_a_capability_needs_room_for_its_record() {
    let recorded = record(|_, _, _| (on(V2Op::CreateTemporary, 3, (PROBE, 0)), Vec::new()));
    let generation = V2Completion::decode(&recorded.answer).unwrap().generation;
    let mut service = recorded.restart(ScopeLookup::Absent);
    let room = recorded.answer.len() as u64;
    for capacity in [V2_COMPLETION_BYTES as u64, room - 1, room] {
        let attested = Attested {
            capacity,
            ..through(PROBE, 7)
        };
        let reply = send(&mut service, attested, recorded.header, &[]);
        if capacity == room {
            assert_eq!(reply.bytes, recorded.answer);
        } else {
            assert_eq!(reply.status(), V2Status::TooLarge);
            assert_eq!(reply.completion.generation, generation);
            assert_eq!(reply.output(), b"");
        }
    }
}

/// Requests that record nothing are refused without looking: a read, a list and a `COMMIT` through
/// a capability that reaches nothing read nothing from the device. A write does.
#[test]
fn only_a_write_is_looked_for_in_the_record() {
    let recorded = record(|_, _, _| (on(V2Op::CreateFile, 3, (PROBE, 0)), b"new".to_vec()));
    let mut service = recorded.restart(ScopeLookup::Absent);
    empty_cache(&mut service, &recorded.device);
    let reads = recorded.device.reads.get();
    for op in [V2Op::Lookup, V2Op::List, V2Op::ReadAt, V2Op::Commit] {
        let input = if op.takes_name() { &b"new"[..] } else { b"" };
        let header = on(op, 3, (PROBE, 0));
        let reply = send(&mut service, through(PROBE, 7), header, input);
        refused(&reply, V2Status::NotFound, &format!("{op:?}"));
    }
    assert_eq!(recorded.device.reads.get(), reads);
    let again = send(
        &mut service,
        through(PROBE, 7),
        recorded.header,
        &recorded.input,
    );
    assert_eq!(again.bytes, recorded.answer);
    assert!(recorded.device.reads.get() > reads);
}

/// The record cannot be read: the answer is `Corrupt` with generation 0, which a client takes as
/// unknown, and never the refusal; the volume stays open, and the next try finds the record.
#[test]
fn a_read_error_while_looking_for_the_record_is_never_the_refusal() {
    let recorded = record(|_, _, _| (on(V2Op::CreateFile, 3, (PROBE, 0)), b"new".to_vec()));
    for says in [ScopeLookup::Absent, recorded.unanchored()] {
        let mut service = recorded.restart(says);
        empty_cache(&mut service, &recorded.device);
        let before = traces(&service);
        recorded.device.fail_after.set(Some(0));
        let probe = through(PROBE, 7);
        let reply = send(&mut service, probe, recorded.header, &recorded.input);
        assert_eq!(recorded.device.fail_after.replace(None), None, "it failed");
        refused(&reply, V2Status::Corrupt, "read error");
        assert_eq!(service.coordinator().unwrap().cleanup_error(), None);
        assert_eq!(service.take_notices(), vec![]);
        let again = send(&mut service, probe, recorded.header, &recorded.input);
        assert_eq!(again.bytes, recorded.answer);
        assert_eq!(traces(&service), before);
    }
}

/// The record's leaf is corrupt, and here holds the alias records too: the volume closes to every
/// client, and that is reported once.
#[test]
fn corruption_met_while_looking_for_the_record_closes_the_volume() {
    let recorded = record(|_, _, _| (on(V2Op::CreateFile, 3, (PROBE, 0)), b"new".to_vec()));
    let mut service = recorded.restart(ScopeLookup::Absent);
    let coordinator = service.coordinator_mut().unwrap();
    let key = outcome_key(&SessionId::new(coordinator.boot_epoch(), 7));
    let volume = coordinator.volume_mut();
    let security = volume.security().unwrap();
    let path = security.path(&mut volume.reader().unwrap(), &key);
    let leaf = *path.unwrap().last().unwrap();
    empty_cache(&mut service, &recorded.device);
    recorded.device.flip(leaf);
    let probe = through(PROBE, 7);
    let reply = send(&mut service, probe, recorded.header, &recorded.input);
    refused(&reply, V2Status::Corrupt, "corrupt leaf");
    assert_eq!(service.holder_bindings(), 0);
    assert_closed(&mut service, 0, "corrupt leaf");
}

/// #551: a disk read that fails at any point of a replacing link or rename is never answered
/// "changed", "gone" or "not your temporary", with every page read from the disk again. Where the
/// failure was before the commit nothing is recorded, and the same request then replaces the file.
#[test]
fn a_disk_read_that_fails_while_a_file_is_replaced_is_never_a_refusal() {
    for by_link in [true, false] {
        let (device, _) = probe_disk();
        let probe = through(PROBE, 7);
        let mut service = start(&device, None);
        let create = on(V2Op::CreateFile, 1, (PROBE, 0));
        let old = send(&mut service, probe, create, b"m");
        let revision = old.record().revision;
        // So many names and temporaries that what the look needs is on pages of its own.
        for number in 1..=200 {
            let first = if number % 2 == 0 { "b" } else { "n" };
            let name = format!("{first}{number:0>200}");
            let create = on(V2Op::CreateFile, number, (PROBE, 0));
            send(&mut service, through(PROBE, 8), create, name.as_bytes()).handle();
        }
        for session in (1..=6).chain(9..=14) {
            for sequence in 1..=16 {
                let temporary = on(V2Op::CreateTemporary, sequence, (PROBE, 0));
                send(&mut service, through(PROBE, session), temporary, &[]).handle();
            }
        }
        let (source, header, input) = if by_link {
            let temporary = on(V2Op::CreateTemporary, 2, (PROBE, 0));
            let source = send(&mut service, probe, temporary, &[]).handle();
            let (mut header, _) = link(3, source, PROBE);
            header.expected_revision = revision;
            (source, header, b"m".to_vec())
        } else {
            let create = on(V2Op::CreateFile, 2, (PROBE, 0));
            let source = send(&mut service, probe, create, b"a").handle();
            let (header, _) = rename(3, (PROBE, 0), (PROBE, 0));
            let mut input = vec![0u8; 64];
            let len = encode_v2_replacing_rename(b"a", b"m", revision, &mut input).unwrap();
            input.truncate(len);
            (source, header, input)
        };
        let epoch = Some(service.boot_epoch());
        drop(service);
        let image = device.inner.durable_image();
        let (mut before_commit, mut read) = (0, 0);
        loop {
            let device = Dev::new(DISK.device_from_image(&image));
            let mut service = start(&device, epoch);
            empty_cache(&mut service, &device);
            device.fail_after.set(Some(read));
            let reply = send(&mut service, probe, header, &input);
            let what = format!("link {by_link}, read {read}: {:?}", reply.status());
            // No read was left to fail.
            if device.fail_after.take().is_some() {
                assert_eq!(reply.handle(), source, "{what}");
                break;
            }
            match reply.status() {
                V2Status::Corrupt if reply.completion.generation == 0 => {
                    refused(&reply, V2Status::Corrupt, &what);
                    before_commit += 1;
                    drop(service);
                    let mut service = start(&device, epoch);
                    let replaced = send(&mut service, probe, header, &input);
                    assert_eq!(replaced.handle(), source, "{what}");
                }
                // The commit's own reads.
                V2Status::Ok | V2Status::Corrupt | V2Status::UnknownOutcome => {}
                _ => panic!("{what}"),
            }
            read += 1;
        }
        eprintln!("link {by_link}: {read} reads, {before_commit} of them before the commit");
        assert!(before_commit > 2, "{before_commit}");
    }
}
