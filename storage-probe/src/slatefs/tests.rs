//! Every role against the runtime's fake kernel, with a model of the SlateFS service behind its v2
//! requests and of the lane's test kernel behind its asks. Each role passes against the right ones
//! and fails, at the step that names the fault, against one that is wrong in one way ([`Wrong`]).

use super::*;
use clean_slate_native_abi::directory::{HOME_DIRECTORY_ID, STORAGE_PROBE_FOLDER_ID};
use clean_slate_native_abi::object::{
    ObjectSubmitAt, OBJECT_OP_CREATE_FILE, OBJECT_OP_LIST, OBJECT_OP_LOOKUP, OBJECT_OP_READ_AT,
    OBJECT_OP_REMOVE, OBJECT_OP_WRITE_AT, OBJECT_SUBOP_POLL, OBJECT_SUBOP_SUBMIT_AT,
    SYSCALL_NR_CAP_OBJECT,
};
use clean_slate_native_abi::status::STATUS_ENOENT;
use clean_slate_native_abi::storage_v2::{
    decode_v2_rename_input, V2Completion, V2Header, V2Op, OBJECT_SUBOP_SUBMIT_V2,
};
use clean_slate_native_abi::work_set::{
    SYSCALL_NR_WORK_SET, WORK_SET_OP_CREATE, WORK_SET_OP_NOW, WORK_SET_OP_WAIT,
};
use clean_slate_runtime::fake::FakeKernel;
use clean_slate_service_fixtures::storage_probe::StorageProbeBootstrap;
use std::cell::RefCell;
use std::collections::BTreeMap;

const HANDLE: u64 = 0x72;
/// What the fake's own request numbers never reach.
const V1_REQUEST: u64 = 1 << 40;
/// Block writes of one commit, and the one from which on it is durable.
const COMMIT_WRITES: u64 = 4;
const DURABLE_FROM: u64 = 3;

/// One fault of the service, the kernel or the disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wrong {
    /// Offset 70,000 of the large file is stored wrong.
    StoredByte,
    /// A truncate that extends brings back what an earlier one cut.
    CutBytesComeBack,
    /// A list leaves out the first child.
    ListSkips,
    /// A stale epoch is not refused.
    EpochIgnored,
    /// A file is replaced whatever its revision.
    RevisionIgnored,
    /// The capability reaches the other dataset.
    OtherDataset,
    /// An object outside the folder is `Stale` for a wrong epoch, not `NotFound`.
    ForeignStale,
    /// The kernel hands requests on other fixed IDs to the service.
    FixedIdsForwarded,
    /// One request more than the role sent, or one block write, is counted.
    ExtraRequest,
    ExtraBlockWrite,
    /// A restarted service forgets the boot's records.
    RecordsForgotten,
    /// A held create is durable at every restart, at none, or never finishes first.
    AlwaysDurable,
    NeverDurable,
    /// Only the first held create is durable at its restart.
    DurableOnce,
    NeverFinishes,
    /// A create that the boot's first instance made durable is refused as used by the next one.
    FirstRecordUnknown,
    /// A disk that is not the volume any more, or a refused or damaged one, is served.
    Served,
    /// A closed volume answers `NotFound`.
    ClosedNotFound,
    /// The queue is never free.
    AlwaysBusy,
    /// Data writes find no space.
    NoSpace,
    /// The v1 changes are served, or a v1 request changes the volume.
    V1Served,
    V1Commits,
    /// The role's v1 request of this number, from 1, is answered as absent.
    V1NotFound(u64),
    /// Its v1 read of this number is answered `EIO`, or with one byte wrong.
    V1Refused(u64),
    V1WrongByte(u64),
    /// Report tokens never come back, or are never used up.
    NoRefill,
    NothingDropped,
    /// A failed write takes 0.7 s, or 1.5 s.
    SlowerFaults,
    SlowFaults,
    /// A failed block write is not noticed.
    FaultUnseen,
    /// The kernel never does what is asked last.
    NeverReleased,
}

#[derive(Clone, Debug)]
struct Object {
    epoch: u64,
    /// `None` for a dataset's root and for a temporary.
    parent: Option<u64>,
    name: Vec<u8>,
    /// `None` for a folder.
    bytes: Option<Vec<u8>>,
    dataset: u64,
    /// The generation that made, wrote or placed it last. (A folder's is not kept up.)
    revision: u64,
    cut: Vec<u8>,
}

/// The volume, the service on it and what the test kernel keeps.
struct World {
    wrong: Option<Wrong>,
    now: u64,
    objects: BTreeMap<u64, Object>,
    /// The probe folder's object.
    root: u64,
    /// Objects removed from the probe's folder: `Stale`, as the engine's tombstones make them.
    removed: Vec<u64>,
    epoch: u64,
    generation: u64,
    open: bool,
    /// The session's latest number, its request and its answer.
    latest: (u64, Vec<u8>, Vec<u8>),
    busy: u64,
    handed: u64,
    block_writes: u64,
    window: (u64, u64),
    hold: Option<u64>,
    held: u64,
    restarts: u64,
    damaged: bool,
    fail_next: bool,
    reopens: u64,
    tokens: u64,
    refilled_at: u64,
    dropped: u64,
    last_printed: bool,
    calls: Vec<SlateCall>,
    /// The answer to the last v1 request, for its poll.
    v1_answer: (u64, Vec<u8>),
}

const ROOT: u64 = FOLDER_ID_BASE + 1;
const OTHER_ROOT: u64 = FOLDER_ID_BASE + 2;
const OTHER_FILE: u64 = FOLDER_ID_BASE + 3;

impl World {
    /// What `format_probe_disk` makes.
    fn new() -> Self {
        let object = |epoch, parent, dataset, bytes: Option<&[u8]>| Object {
            epoch,
            parent,
            name: b"not-for-the-probe".to_vec(),
            bytes: bytes.map(<[u8]>::to_vec),
            dataset,
            revision: 0,
            cut: Vec::new(),
        };
        Self {
            wrong: None,
            now: 1_000,
            objects: BTreeMap::from([
                (ROOT, object(1, None, 1, None)),
                (OTHER_ROOT, object(2, None, 2, None)),
                (OTHER_FILE, object(3, Some(OTHER_ROOT), 2, Some(b"secret"))),
            ]),
            root: ROOT,
            removed: Vec::new(),
            epoch: 3,
            generation: 2,
            open: true,
            latest: (0, Vec::new(), Vec::new()),
            busy: 0,
            handed: 0,
            block_writes: 0,
            window: (0, 0),
            hold: None,
            held: 0,
            restarts: 0,
            damaged: false,
            fail_next: false,
            reopens: 0,
            tokens: 16,
            refilled_at: 0,
            dropped: 0,
            last_printed: false,
            calls: Vec::new(),
            v1_answer: (STATUS_EIO, Vec::new()),
        }
    }

    fn is(&self, wrong: Wrong) -> bool {
        self.wrong == Some(wrong)
    }

    // --- The service ----------------------------------------------------------------------

    fn serve(&mut self, header: &V2Header, input: &[u8]) -> Vec<u8> {
        self.handed += 1;
        let tag = [
            &V2Header {
                sequence: 0,
                buffer_offset: 0,
                ..*header
            }
            .encode()[..],
            input,
        ]
        .concat();
        let reads = matches!(
            header.op,
            V2Op::Lookup | V2Op::List | V2Op::ReadAt | V2Op::Commit
        );
        let refused = |status, output: &[u8]| (status, 0, output.to_vec());
        let (status, generation, output) = if !self.open {
            let status = match self.is(Wrong::ClosedNotFound) {
                true => V2Status::NotFound,
                false => V2Status::Corrupt,
            };
            refused(status, &[])
        } else if !reads && header.sequence == self.latest.0 && tag == self.latest.1 {
            return self.latest.2.clone();
        } else if !reads && header.sequence != self.latest.0 + 1 {
            let latest = self.latest.0.to_le_bytes();
            match header.sequence <= self.latest.0 {
                true => (V2Status::SequenceUsed, self.generation, latest.to_vec()),
                false => refused(V2Status::Invalid, &latest),
            }
        } else if !reads && core::mem::take(&mut self.fail_next) && !self.is(Wrong::FaultUnseen) {
            self.reopens += 1;
            self.now += match self.wrong {
                Some(Wrong::SlowFaults) => 1_500_000_000,
                Some(Wrong::SlowerFaults) => 700_000_000,
                _ => 20_000_000,
            };
            self.reopened_report();
            refused(V2Status::UnknownOutcome, &[])
        } else {
            match self.run(header, input) {
                // Refused before it is recorded: the number stays free.
                Err(status @ (V2Status::NotFound | V2Status::Stale | V2Status::NoSpace)) => {
                    refused(status, &[])
                }
                ran => {
                    if !reads {
                        self.commit();
                    }
                    match ran {
                        Ok(_)
                            if self.is(Wrong::FirstRecordUnknown)
                                && self.restarts == 1
                                && self.held == SLATE_HOLD_DURABLE =>
                        {
                            refused(V2Status::SequenceUsed, &header.sequence.to_le_bytes())
                        }
                        Ok(output) => (V2Status::Ok, self.generation, output),
                        Err(status) => (status, self.generation, Vec::new()),
                    }
                }
            }
        };
        let mut reply = V2Completion {
            status,
            sequence: header.sequence,
            generation,
            returned: output.len() as u64,
        }
        .encode()
        .to_vec();
        reply.extend(output);
        if !reads && generation != 0 && status != V2Status::SequenceUsed {
            self.latest = (header.sequence, tag, reply.clone());
        }
        reply
    }

    fn commit(&mut self) {
        self.generation += 1;
        self.block_writes += COMMIT_WRITES;
        if let Some(at) = self.hold {
            if at <= COMMIT_WRITES || self.is(Wrong::NeverFinishes) {
                let durable = (at >= DURABLE_FROM || self.is(Wrong::AlwaysDurable))
                    && !self.is(Wrong::NeverDurable)
                    && !(self.is(Wrong::DurableOnce) && self.restarts > 0);
                self.held = match durable {
                    true => SLATE_HOLD_DURABLE,
                    false => SLATE_HOLD_REDONE,
                };
                self.restarts += 1;
            }
        }
        // The damaged record's page is read again after a commit wrote it.
        if self.damaged && !self.is(Wrong::Served) {
            self.open = false;
        }
    }

    /// The object `(id, epoch)` names through the probe folder's capability.
    fn named(&self, id: u64, epoch: u64) -> Result<u64, V2Status> {
        let (id, epoch) = match id {
            STORAGE_PROBE_FOLDER_ID if epoch == 0 => (self.root, self.objects[&self.root].epoch),
            id => (id, epoch),
        };
        let absent = match self.removed.contains(&id) {
            true => V2Status::Stale,
            false => V2Status::NotFound,
        };
        let object = self.objects.get(&id).ok_or(absent)?;
        let stale = object.epoch != epoch && !self.is(Wrong::EpochIgnored);
        if object.dataset != 1 && !self.is(Wrong::OtherDataset) {
            return Err(match stale && self.is(Wrong::ForeignStale) {
                true => V2Status::Stale,
                false => V2Status::NotFound,
            });
        }
        match stale {
            true => Err(V2Status::Stale),
            false => Ok(id),
        }
    }

    fn folder(&self, id: u64, epoch: u64) -> Result<u64, V2Status> {
        let id = self.named(id, epoch)?;
        match self.objects[&id].bytes {
            None => Ok(id),
            Some(_) => Err(V2Status::NotFound),
        }
    }

    fn file(&mut self, id: u64, epoch: u64) -> Result<&mut Object, V2Status> {
        let id = self.named(id, epoch)?;
        self.objects
            .get_mut(&id)
            .filter(|object| object.bytes.is_some())
            .ok_or(V2Status::NotFound)
    }

    fn child(&self, folder: u64, name: &[u8]) -> Option<u64> {
        self.objects
            .iter()
            .find(|(_, object)| object.parent == Some(folder) && object.name == name)
            .map(|(id, _)| *id)
    }

    fn free_name(&self, folder: u64, name: &[u8]) -> Result<(), V2Status> {
        match self.child(folder, name) {
            None => Ok(()),
            Some(_) => Err(V2Status::Conflict),
        }
    }

    /// Makes room at the name: it must be free, or with `replaced` the file of that revision,
    /// which is removed.
    fn clear_name(
        &mut self,
        folder: u64,
        name: &[u8],
        replaced: Option<u64>,
    ) -> Result<(), V2Status> {
        let Some(revision) = replaced else {
            return self.free_name(folder, name);
        };
        let old = self.child(folder, name).ok_or(V2Status::Conflict)?;
        let object = &self.objects[&old];
        let other = object.revision != revision && !self.is(Wrong::RevisionIgnored);
        if other || object.bytes.is_none() {
            return Err(V2Status::Conflict);
        }
        self.objects.remove(&old);
        self.removed.push(old);
        Ok(())
    }

    fn record(&self, id: u64) -> Vec<u8> {
        let object = &self.objects[&id];
        let mut out = vec![0; 512];
        let len = V2Record {
            dataset: object.dataset,
            id,
            epoch: object.epoch,
            size: object.bytes.as_ref().map_or(0, Vec::len) as u64,
            revision: object.revision,
            kind: match object.bytes {
                Some(_) => FILE,
                None => FOLDER,
            },
            name: &object.name,
        }
        .encode_into(&mut out)
        .unwrap();
        out.truncate(len);
        out
    }

    fn insert(&mut self, parent: Option<u64>, name: &[u8], bytes: Option<Vec<u8>>) -> Vec<u8> {
        self.epoch += 1;
        let id = FOLDER_ID_BASE + self.epoch;
        self.objects.insert(
            id,
            Object {
                epoch: self.epoch,
                parent,
                name: name.to_vec(),
                bytes,
                dataset: 1,
                revision: self.generation + 1,
                cut: Vec::new(),
            },
        );
        self.record(id)
    }

    fn run(&mut self, header: &V2Header, input: &[u8]) -> Result<Vec<u8>, V2Status> {
        let (id, epoch, arg) = (header.object_id, header.epoch, header.arg);
        Ok(match header.op {
            V2Op::Lookup => {
                let folder = self.folder(id, epoch)?;
                self.record(self.child(folder, input).ok_or(V2Status::NotFound)?)
            }
            V2Op::List => {
                let folder = self.folder(id, epoch)?;
                let mut children: Vec<_> = self
                    .objects
                    .iter()
                    .filter(|(_, object)| object.parent == Some(folder))
                    .map(|(id, object)| (object.name.clone(), *id))
                    .collect();
                children.sort();
                children
                    .into_iter()
                    .skip(usize::from(self.is(Wrong::ListSkips)))
                    .filter(|(name, _)| name.as_slice() > input)
                    .take(arg as usize)
                    .flat_map(|(_, id)| self.record(id))
                    .collect()
            }
            V2Op::ReadAt => {
                let bytes = self.file(id, epoch)?.bytes.as_ref().unwrap();
                let start = bytes.len().min(arg as usize);
                let end = bytes.len().min(start + header.input_len as usize);
                bytes[start..end].to_vec()
            }
            V2Op::CreateFile | V2Op::CreateFolder => {
                let folder = self.folder(id, epoch)?;
                self.free_name(folder, input)?;
                let bytes = (header.op == V2Op::CreateFile).then(Vec::new);
                self.insert(Some(folder), input, bytes)
            }
            V2Op::WriteAt => {
                if self.is(Wrong::NoSpace) {
                    return Err(V2Status::NoSpace);
                }
                let flips = self.is(Wrong::StoredByte);
                let revision = self.generation + 1;
                let object = self.file(id, epoch)?;
                object.revision = revision;
                let bytes = object.bytes.as_mut().unwrap();
                let end = arg as usize + input.len();
                bytes.resize(bytes.len().max(end), 0);
                bytes[arg as usize..end].copy_from_slice(input);
                if flips && (arg as usize..end).contains(&70_000) {
                    bytes[70_000] ^= 1;
                }
                Vec::new()
            }
            V2Op::Truncate => {
                let comes_back = self.is(Wrong::CutBytesComeBack);
                let revision = self.generation + 1;
                let object = self.file(id, epoch)?;
                object.revision = revision;
                let bytes = object.bytes.as_mut().unwrap();
                let len = arg as usize;
                if len < bytes.len() {
                    object.cut = bytes.split_off(len);
                } else {
                    let grown = len - bytes.len();
                    if comes_back {
                        bytes.extend(&object.cut[..grown]);
                    }
                    bytes.resize(len, 0);
                }
                Vec::new()
            }
            V2Op::Rename => {
                let folder = self.folder(id, epoch)?;
                let to = self.folder(arg, header.destination_epoch)?;
                let (from_name, to_name, replaced) = decode_v2_rename_input(input).unwrap();
                let object = self.child(folder, from_name).ok_or(V2Status::NotFound)?;
                self.clear_name(to, to_name, replaced)?;
                self.place(object, to, to_name)
            }
            V2Op::Remove => {
                let folder = self.folder(id, epoch)?;
                let object = self.child(folder, input).ok_or(V2Status::NotFound)?;
                if self.objects.values().any(|o| o.parent == Some(object)) {
                    return Err(V2Status::NotEmpty);
                }
                self.objects.remove(&object);
                self.removed.push(object);
                Vec::new()
            }
            V2Op::Commit => {
                self.named(id, epoch)?;
                Vec::new()
            }
            V2Op::CreateTemporary => {
                self.folder(id, epoch)?;
                self.insert(None, b"temporary", Some(Vec::new()))
            }
            V2Op::Link => {
                let object = self.named(id, epoch)?;
                let folder = self.folder(arg, self.objects.get(&arg).map_or(0, |o| o.epoch))?;
                let replaced = header.expected_revision;
                self.clear_name(folder, input, (replaced != ANY).then_some(replaced))?;
                self.place(object, folder, input)
            }
            V2Op::OpenFolder => return Err(V2Status::Unsupported),
        })
    }

    /// What a v1 request's poll answers: the reads are served, and every change is `EIO`.
    fn serve_v1(&mut self, submit: &ObjectSubmitAt, name: &[u8]) -> (u64, Vec<u8>) {
        let id = match submit.object_id {
            STORAGE_PROBE_FOLDER_ID => self.root,
            id => id,
        };
        let mut children: Vec<_> = self
            .objects
            .iter()
            .filter(|(_, object)| object.parent == Some(id))
            .map(|(id, object)| {
                let (kind, len) = match &object.bytes {
                    Some(bytes) => (FILE, bytes.len() as u64),
                    None => (FOLDER, 0),
                };
                FolderRecord::new(*id, object.epoch, len, kind, &object.name)
            })
            .collect();
        children.sort_by_key(|child| child.name().to_vec());
        let served = |output: Vec<u8>| (output.len() as u64, output);
        let refused = (STATUS_EIO, Vec::new());
        let (number, mut answer) = match submit.op {
            OBJECT_OP_LIST => {
                let page = children.iter().skip(submit.offset as usize);
                let page = page.take(FOLDER_LIST_RECORDS);
                (1, served(page.flat_map(FolderRecord::encode).collect()))
            }
            OBJECT_OP_LOOKUP => {
                let child = children.iter().find(|child| child.name() == name);
                (2, served(child.expect("a child").encode().to_vec()))
            }
            OBJECT_OP_READ_AT => {
                let bytes = self.objects[&id].bytes.as_ref().expect("a file");
                let start = bytes.len().min(submit.offset as usize);
                let end = bytes.len().min(start + submit.len as usize);
                (3, served(bytes[start..end].to_vec()))
            }
            OBJECT_OP_CREATE_FILE => (4, refused),
            OBJECT_OP_WRITE_AT => (5, refused),
            OBJECT_OP_REMOVE => (6, refused),
            op => panic!("v1 op {op}"),
        };
        match self.wrong {
            Some(Wrong::V1Served) if number == 4 => {
                answer = served(FolderRecord::new(9, 9, 0, FILE, name).encode().to_vec());
            }
            Some(Wrong::V1Served) if number > 4 => answer = served(Vec::new()),
            Some(Wrong::V1NotFound(at)) if at == number => answer = (STATUS_ENOENT, Vec::new()),
            Some(Wrong::V1Refused(at)) if at == number => answer = (STATUS_EIO, Vec::new()),
            // In a record, its epoch.
            Some(Wrong::V1WrongByte(at)) if at == number => answer.1[8] ^= 1,
            Some(Wrong::V1Commits) => self.generation += 1,
            _ => {}
        }
        answer
    }

    fn place(&mut self, id: u64, folder: u64, name: &[u8]) -> Vec<u8> {
        let object = self.objects.get_mut(&id).unwrap();
        object.revision = self.generation + 1;
        object.parent = Some(folder);
        object.name = name.to_vec();
        self.record(id)
    }

    // --- The test kernel --------------------------------------------------------------------

    /// The kernel's limit on the service's reports: 16 tokens, one back a second.
    fn reopened_report(&mut self) {
        let back = (self.now - self.refilled_at) / 1_000_000_000;
        self.refilled_at += back * 1_000_000_000;
        if !self.is(Wrong::NoRefill) {
            self.tokens = 16.min(self.tokens + back);
        }
        self.last_printed = self.tokens > 0;
        if self.last_printed {
            if !self.is(Wrong::NothingDropped) {
                self.tokens -= 1;
            }
        } else {
            self.dropped += 1;
        }
    }

    fn ask(&mut self, ask: SlateAsk, argument: u64) -> u64 {
        match ask {
            SlateAsk::Quiet | SlateAsk::HoldResult | SlateAsk::ReportsDropped => {
                assert_eq!(argument, 0);
            }
            _ => {}
        }
        match ask {
            // Not at the first call: the role asks again.
            SlateAsk::Quiet => {
                let asked = SlateCall::Ask(ask, argument);
                match self.calls[..self.calls.len() - 1].last() == Some(&asked) {
                    true => 0,
                    false => STATUS_EAGAIN,
                }
            }
            SlateAsk::WindowOpen => {
                self.window = (self.handed, self.block_writes);
                0
            }
            SlateAsk::WindowClose => {
                let handed = self.handed + u64::from(self.is(Wrong::ExtraRequest));
                let written = self.block_writes + u64::from(self.is(Wrong::ExtraBlockWrite));
                match (handed, written) == (self.window.0 + argument, self.window.1) {
                    true => 0,
                    false => STATUS_EIO,
                }
            }
            SlateAsk::HoldWrite => {
                self.hold = Some(argument);
                self.held = SLATE_HOLD_NOT_REACHED;
                0
            }
            SlateAsk::HoldResult => {
                self.hold = None;
                if self.held != SLATE_HOLD_NOT_REACHED && self.is(Wrong::RecordsForgotten) {
                    self.latest = (0, Vec::new(), Vec::new());
                }
                self.held
            }
            SlateAsk::ChangeDisk => {
                self.open = self.is(Wrong::Served);
                0
            }
            SlateAsk::DamageAlias => {
                self.damaged = true;
                0
            }
            SlateAsk::FailNextWrite => {
                self.fail_next = true;
                0
            }
            SlateAsk::ReportsDropped => self.dropped,
            SlateAsk::LimitHeld => match self.reopens == argument && self.last_printed {
                true => 0,
                false => STATUS_EIO,
            },
            SlateAsk::Release if self.is(Wrong::NeverReleased) => STATUS_EAGAIN,
            SlateAsk::Release => 0,
            // One write more than fill the file, so the stream starts again once.
            SlateAsk::StreamNext => match asked(&self.calls, ask) <= SLATE_STREAM_WRITES {
                true => SLATE_STREAM_GOES_ON,
                false => SLATE_STREAM_OVER,
            },
            // The second call is told to wait.
            SlateAsk::StreamRuns => match asked(&self.calls, ask) {
                1 => SLATE_TURN_CREATE,
                2 => STATUS_EAGAIN,
                3 => SLATE_TURN_OVERWRITE,
                _ => SLATE_STREAM_OVER,
            },
            SlateAsk::HoldersReady | SlateAsk::EndWave => {
                let asked = SlateCall::Ask(ask, argument);
                match self.calls[..self.calls.len() - 1].last() == Some(&asked) {
                    true => 0,
                    false => STATUS_EAGAIN,
                }
            }
        }
    }
}

thread_local! {
    /// The fake kernel takes the service as a plain function, so its state is here.
    static WORLD: RefCell<World> = RefCell::new(World::new());
}

fn world<T>(with: impl FnOnce(&mut World) -> T) -> T {
    WORLD.with(|world| with(&mut world.borrow_mut()))
}

/// The fake kernel, and what the lane's kernel answers in its place.
struct Kernel(FakeKernel);

impl Syscalls for Kernel {
    fn syscall(&mut self, nr: u64, args: [u64; 6]) -> u64 {
        match (nr, args[0]) {
            (SYSCALL_NR_CAP_GRANT, sub_operation) => {
                assert_eq!(sub_operation, SLATE_SUBOP_LANE_CHECK);
                let call = SlateCall::decode(args[1], args[2]).expect("a call of the contract");
                world(|world| {
                    world.calls.push(call);
                    match call {
                        SlateCall::Report(_) => 0,
                        SlateCall::Ask(ask, argument) => world.ask(ask, argument),
                    }
                })
            }
            (SYSCALL_NR_WORK_SET, op) => world(|world| match op {
                WORK_SET_OP_CREATE => 1,
                WORK_SET_OP_NOW => {
                    world.now += 1_000;
                    world.now
                }
                WORK_SET_OP_WAIT => {
                    assert_ne!(args[3], 0, "a sleep for ever");
                    world.now = world.now.max(args[3]);
                    STATUS_ETIMEDOUT
                }
                _ => 0,
            }),
            (SYSCALL_NR_CAP_OBJECT, OBJECT_SUBOP_SUBMIT_V2)
                if world(|world| {
                    world.busy = world.busy.saturating_sub(1);
                    world.busy > 0 || world.is(Wrong::AlwaysBusy)
                }) =>
            {
                STATUS_EAGAIN
            }
            (SYSCALL_NR_CAP_OBJECT, OBJECT_SUBOP_SUBMIT_AT) => {
                // SAFETY: the client passes `args[3]` readable bytes at `args[2]`.
                let descriptor =
                    unsafe { std::slice::from_raw_parts(args[2] as *const u8, args[3] as usize) };
                let submit = ObjectSubmitAt::decode(descriptor).expect("a descriptor");
                let mut name = vec![0; submit.payload_len()];
                let (from, len) = (submit.data as *const u8, name.len());
                // SAFETY: and the payload at `data`.
                unsafe { std::ptr::copy_nonoverlapping(from, name.as_mut_ptr(), len) };
                world(|world| {
                    world.handed += 1;
                    world.v1_answer = world.serve_v1(&submit, &name);
                });
                V1_REQUEST
            }
            (SYSCALL_NR_CAP_OBJECT, OBJECT_SUBOP_POLL) if args[1] == V1_REQUEST => {
                let (status, output) = world(|world| world.v1_answer.clone());
                let (to, len) = (args[3] as *mut u8, output.len());
                assert!(len as u64 <= args[2], "no room for the answer");
                // SAFETY: the client passes `args[2]` writable bytes at `args[3]`.
                unsafe { std::ptr::copy_nonoverlapping(output.as_ptr(), to, len) };
                status
            }
            _ => {
                let status = self.0.syscall(nr, args);
                if status == STATUS_EACCES && world(|world| world.is(Wrong::FixedIdsForwarded)) {
                    return 1;
                }
                status
            }
        }
    }
}

/// A process with `role` on the volume as it is.
fn launch(role: SlateRole, pid: u64) -> (bool, Vec<SlateCall>) {
    let mut kernel = Kernel(FakeKernel::new());
    kernel.0.grant_directory(HANDLE, STORAGE_PROBE_FOLDER_ID);
    kernel
        .0
        .v2_answer(|header, input| world(|world| world.serve(header, input)));
    world(|world| {
        world.latest = (0, Vec::new(), Vec::new());
        world.calls.clear();
    });
    let page = SlateProbeBootstrap {
        probe: StorageProbeBootstrap {
            self_pid: pid,
            directory_handle: 0,
            directory_id: 0,
            folder_handle: HANDLE,
            folder_id: STORAGE_PROBE_FOLDER_ID,
        },
        role: role.code(),
    };
    let passed = run(&mut kernel, &page);
    assert_eq!(kernel.0.live_buffers(), 0, "{role:?} kept a buffer");
    (passed, world(|world| world.calls.clone()))
}

/// The role's verdict, which is its last call and its only one.
fn verdict(role: SlateRole) -> Result<(), SlateFailure> {
    let (passed, calls) = launch(role, 7);
    let is_verdict = |call: &&SlateCall| {
        matches!(
            call,
            SlateCall::Report(SlateReport::Passed(_) | SlateReport::Failed(_))
        )
    };
    assert_eq!(calls.iter().filter(is_verdict).count(), 1, "{role:?}");
    match calls.last() {
        Some(SlateCall::Report(SlateReport::Passed(said))) => {
            assert!(passed && *said == role);
            Ok(())
        }
        Some(SlateCall::Report(SlateReport::Failed(failure))) => {
            assert!(!passed);
            Err(*failure)
        }
        other => panic!("{role:?} ended with {other:?}"),
    }
}

/// A fresh volume with one fault.
fn fresh(wrong: impl Into<Option<Wrong>>) {
    world(|world| {
        *world = World::new();
        world.wrong = wrong.into();
    });
}

/// The failure of `role` on a fresh volume with `wrong`.
fn fails(role: SlateRole, wrong: Wrong) -> SlateFailure {
    fresh(wrong);
    verdict(role).expect_err(&format!("{role:?} passed with {wrong:?}"))
}

fn value(step: SlateStep, value: u64) -> SlateFailure {
    SlateFailure {
        step,
        detail: SlateDetail::Value(value),
    }
}

fn status(step: SlateStep, status: u64) -> SlateFailure {
    SlateFailure {
        step,
        detail: SlateDetail::Status(status),
    }
}

fn answered(step: SlateStep, got: V2Status, wanted: V2Status) -> SlateFailure {
    SlateFailure {
        step,
        detail: SlateDetail::Answer { got, wanted },
    }
}

fn figure(wanted: SlateFigure) -> Option<u64> {
    world(|world| {
        world.calls.iter().find_map(|call| match call {
            SlateCall::Report(SlateReport::Figure(figure, value)) if *figure == wanted => {
                Some(*value)
            }
            _ => None,
        })
    })
}

/// Q2, Q1, Q11 and Q5 one after another, as the lane runs them: neither of the two in the middle
/// leaves anything behind.
#[test]
fn the_first_boot_and_the_reread_pass_on_one_disk() {
    fresh(None);
    for role in [
        SlateRole::Scope,
        SlateRole::Basic,
        SlateRole::V1,
        SlateRole::Reread,
        SlateRole::Reread,
    ] {
        assert_eq!(verdict(role), Ok(()), "{role:?}");
        if role == SlateRole::Scope {
            // All but the probe folder's root and the role's own file.
            assert_eq!(
                figure(SlateFigure::ForeignIds),
                Some(SLATE_FOREIGN_EPOCHS - 2)
            );
        }
    }
    world(|world| {
        assert_eq!(
            world.objects[&OTHER_FILE].bytes.as_deref(),
            Some(&b"secret"[..])
        )
    });
}

#[test]
fn basic_fails_on_a_wrong_byte_name_or_status() {
    assert_eq!(
        fails(SlateRole::Basic, Wrong::StoredByte),
        value(SlateStep::ReadBack, 70_000)
    );
    assert_eq!(
        fails(SlateRole::Basic, Wrong::ListSkips),
        value(SlateStep::CreateFolder, 0)
    );
    assert_eq!(
        fails(SlateRole::Basic, Wrong::CutBytesComeBack),
        value(SlateStep::Truncate, SLATE_CUT_BYTES)
    );
    assert_eq!(
        fails(SlateRole::Basic, Wrong::EpochIgnored),
        answered(SlateStep::Refusals, V2Status::Ok, V2Status::Stale)
    );
    // It is the first role on its disk.
    fresh(None);
    assert_eq!(verdict(SlateRole::Basic), Ok(()));
    assert_eq!(verdict(SlateRole::Basic), Err(value(SlateStep::List, 0)));
}

/// #551: a service that replaces a file whatever its revision.
#[test]
fn basic_fails_when_a_file_is_replaced_at_another_revision() {
    assert_eq!(
        fails(SlateRole::Basic, Wrong::RevisionIgnored),
        answered(SlateStep::Replace, V2Status::Ok, V2Status::Conflict)
    );
}

/// Q5: a byte that changed between the boots, and a file that is gone.
#[test]
fn reread_fails_on_what_the_reboot_changed() {
    let changed = |change: fn(&mut World, u64)| {
        fresh(None);
        assert_eq!(verdict(SlateRole::Basic), Ok(()));
        world(|world| {
            let folder = world.child(ROOT, SLATE_BASIC_FOLDER).unwrap();
            let file = world.child(folder, SLATE_LINKED_FILE).unwrap();
            change(world, file);
        });
        verdict(SlateRole::Reread).unwrap_err()
    };
    assert_eq!(
        changed(|world, file| {
            world
                .objects
                .get_mut(&file)
                .unwrap()
                .bytes
                .as_mut()
                .unwrap()[4321] ^= 1;
        }),
        value(SlateStep::Tree, 4321)
    );
    assert_eq!(
        changed(|world, file| drop(world.objects.remove(&file))),
        value(SlateStep::Tree, 0)
    );
}

#[test]
fn scope_fails_when_another_dataset_shows() {
    // Its first object there is the root, epoch 2.
    assert_eq!(
        fails(SlateRole::Scope, Wrong::OtherDataset),
        value(SlateStep::ForeignIds, 2)
    );
    assert_eq!(
        fails(SlateRole::Scope, Wrong::ForeignStale),
        value(SlateStep::ForeignIds, 2)
    );
    assert_eq!(
        fails(SlateRole::Scope, Wrong::ExtraRequest),
        status(SlateStep::Window, STATUS_EIO)
    );
    let forwarded = fails(SlateRole::Scope, Wrong::FixedIdsForwarded);
    assert_eq!(forwarded.step, SlateStep::OtherFixedIds);
}

/// With a volume whose root is past the IDs it tries, `scope` proves nothing and says so.
#[test]
fn scope_fails_if_its_own_root_was_not_among_the_ids() {
    fresh(None);
    world(|world| {
        let root = world.objects.remove(&ROOT).unwrap();
        world.root = FOLDER_ID_BASE + 100;
        world
            .objects
            .insert(world.root, Object { epoch: 100, ..root });
        world.epoch = 100;
    });
    assert_eq!(verdict(SlateRole::Scope), Err(value(SlateStep::OwnRoot, 0)));
}

#[test]
fn restart_passes_with_both_outcomes_and_finds_each_file_once() {
    fresh(None);
    assert_eq!(verdict(SlateRole::Restart), Ok(()));
    // The first instance's, after the last write, and one after each.
    assert_eq!(figure(SlateFigure::Restarts), Some(1 + COMMIT_WRITES));
    assert_eq!(
        figure(SlateFigure::DurableAtRestart),
        Some(1 + COMMIT_WRITES + 1 - DURABLE_FROM)
    );
    let holds: Vec<u64> = world(|world| {
        let asked = world.calls.iter().filter_map(|call| match call {
            SlateCall::Ask(SlateAsk::HoldWrite, at) => Some(*at),
            _ => None,
        });
        asked.collect()
    });
    let down = (COMMIT_WRITES..=SLATE_FIRST_HOLD).rev();
    assert!(holds.into_iter().eq(down.chain(1..=COMMIT_WRITES + 1)));
}

#[test]
fn restart_fails_without_the_record_or_one_of_the_outcomes() {
    // The re-send, a new request to a service that forgot, is a gap or finds the name taken.
    let forgotten = fails(SlateRole::Restart, Wrong::RecordsForgotten);
    assert_eq!(
        forgotten,
        answered(SlateStep::ResentCreate, V2Status::Invalid, V2Status::Ok)
    );
    assert_eq!(
        fails(SlateRole::Restart, Wrong::FirstRecordUnknown),
        answered(SlateStep::HeldCreate, V2Status::SequenceUsed, V2Status::Ok)
    );
    for (wrong, what) in [
        (Wrong::NeverDurable, 4),
        (Wrong::DurableOnce, 1),
        (Wrong::AlwaysDurable, 2),
        (Wrong::NeverFinishes, 3),
    ] {
        assert_eq!(
            fails(SlateRole::Restart, wrong),
            value(SlateStep::BothOutcomes, what)
        );
    }
}

#[test]
fn a_volume_that_serves_nothing_is_corrupt_to_every_request() {
    fresh(None);
    assert_eq!(verdict(SlateRole::ChangedDisk), Ok(()));
    fresh(None);
    world(|world| world.open = false);
    assert_eq!(verdict(SlateRole::Refused), Ok(()));
    assert_eq!(verdict(SlateRole::OneRequest), Ok(()));
}

#[test]
fn a_volume_that_serves_something_fails_them() {
    assert_eq!(
        fails(SlateRole::ChangedDisk, Wrong::Served),
        answered(SlateStep::Corrupt, V2Status::Ok, V2Status::Corrupt)
    );
    assert_eq!(
        fails(SlateRole::ChangedDisk, Wrong::ExtraBlockWrite),
        status(SlateStep::Window, STATUS_EIO)
    );
    for role in [SlateRole::Refused, SlateRole::OneRequest] {
        fresh(None);
        assert_eq!(
            verdict(role),
            Err(answered(
                SlateStep::Corrupt,
                V2Status::NotFound,
                V2Status::Corrupt
            ))
        );
    }
}

/// Q8c with its programs: what the closed volume must answer them, also when the queue is busy for
/// a while, and the lasting `EAGAIN` that the case is about.
#[test]
fn damage_closes_the_volume_for_every_program_after_it() {
    fresh(None);
    assert_eq!(verdict(SlateRole::Damage), Ok(()));
    assert_eq!(figure(SlateFigure::WritesToClose), Some(1));
    for pid in 0..SLATE_CLOSED_PROGRAMS as u64 {
        world(|world| world.busy = pid);
        assert!(launch(SlateRole::OneRequest, pid).0);
        assert_eq!(
            figure(SlateFigure::BusyRetries),
            Some(pid.saturating_sub(1))
        );
    }
    world(|world| world.wrong = Some(Wrong::AlwaysBusy));
    let before = world(|world| world.now);
    assert_eq!(
        verdict(SlateRole::OneRequest),
        Err(status(SlateStep::Corrupt, STATUS_EAGAIN))
    );
    let waited = world(|world| world.now) - before;
    assert!((SLATE_RETRY_LIMIT_NS..SLATE_RETRY_LIMIT_NS + 1_000_000_000).contains(&waited));
}

#[test]
fn damage_fails_if_the_volume_stays_open_or_says_absent() {
    assert_eq!(
        fails(SlateRole::Damage, Wrong::Served),
        value(SlateStep::VolumeClosed, SLATE_DAMAGE_WRITES_MAX)
    );
    assert_eq!(
        fails(SlateRole::Damage, Wrong::ClosedNotFound),
        answered(SlateStep::VolumeClosed, V2Status::NotFound, V2Status::Ok)
    );
}

#[test]
fn leave_temporary_leaves_one_that_no_name_reaches() {
    fresh(None);
    assert_eq!(verdict(SlateRole::LeaveTemporary), Ok(()));
    world(|world| {
        let left: Vec<_> = world
            .objects
            .values()
            .filter(|object| object.name == b"temporary")
            .collect();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].parent, None);
        assert_eq!(
            left[0].bytes.as_ref().map(Vec::len),
            Some(SLATE_LEFT_BYTES as usize)
        );
    });
    assert_eq!(
        fails(SlateRole::LeaveTemporary, Wrong::NoSpace),
        answered(SlateStep::Temporary, V2Status::NoSpace, V2Status::Ok)
    );
}

#[test]
fn v1_fails_on_any_answer_but_eio_and_on_any_change() {
    for request in 1..=6 {
        assert_eq!(
            fails(SlateRole::V1, Wrong::V1NotFound(request)),
            status(SlateStep::V1Requests, STATUS_ENOENT),
            "request {request}"
        );
    }
    assert_eq!(
        fails(SlateRole::V1, Wrong::V1Served),
        value(SlateStep::V1Requests, 4)
    );
    for wrong in [Wrong::ExtraRequest, Wrong::ExtraBlockWrite] {
        assert_eq!(
            fails(SlateRole::V1, wrong),
            status(SlateStep::Window, STATUS_EIO)
        );
    }
    assert_eq!(
        fails(SlateRole::V1, Wrong::V1Commits).step,
        SlateStep::V1Unchanged
    );
}

/// The list, the look-up and the read must be served, and say what the v2 reads say.
#[test]
fn v1_fails_on_a_read_that_is_refused_or_wrong() {
    for request in 1..=3 {
        assert_eq!(
            fails(SlateRole::V1, Wrong::V1Refused(request)),
            status(SlateStep::V1Requests, STATUS_EIO),
            "request {request}"
        );
        assert_eq!(
            fails(SlateRole::V1, Wrong::V1WrongByte(request)),
            value(SlateStep::V1Requests, request)
        );
    }
}

#[test]
fn faults_pass_when_the_limit_drops_and_then_prints_again() {
    fresh(None);
    assert_eq!(verdict(SlateRole::Faults), Ok(()));
    // 16 tokens, one failure of 20 ms each, two dropped, and the last.
    let failed = figure(SlateFigure::FailedWrites).unwrap();
    assert_eq!(failed, 19);
    world(|world| {
        assert_eq!(world.reopens, failed);
        assert_eq!(world.dropped, 2);
    });
    assert!((20_000..30_000).contains(&figure(SlateFigure::FailureMicros).unwrap()));
}

/// At 0.7 s a failure no two drops come in a row, and correct code still passes.
#[test]
fn faults_pass_on_a_slow_machine() {
    fresh(Wrong::SlowerFaults);
    assert_eq!(verdict(SlateRole::Faults), Ok(()));
    assert_eq!(world(|world| world.dropped), SLATE_REPORTS_DROPPED);
    assert!(figure(SlateFigure::FailureMicros).unwrap() > 700_000);
}

#[test]
fn faults_fail_without_a_refill_a_limit_or_a_fault() {
    assert_eq!(
        fails(SlateRole::Faults, Wrong::NoRefill),
        status(SlateStep::LimitHeld, STATUS_EIO)
    );
    assert_eq!(
        fails(SlateRole::Faults, Wrong::NothingDropped),
        value(SlateStep::ReportsDropped, SLATE_FAULTS_MAX)
    );
    assert_eq!(
        fails(SlateRole::Faults, Wrong::FaultUnseen),
        answered(
            SlateStep::FailedWrite,
            V2Status::Ok,
            V2Status::UnknownOutcome
        )
    );
    let slow = fails(SlateRole::Faults, Wrong::SlowFaults);
    assert_eq!(slow.step, SlateStep::TooSlow);
}

/// Q9c: programs one after another leave a temporary each and no file.
#[test]
fn sessions_leave_the_folder_as_it_was() {
    fresh(None);
    for pid in [7, 0xFEDC_BA98_7654_3210] {
        assert!(launch(SlateRole::Session, pid).0);
    }
    world(|world| {
        assert!(world
            .objects
            .values()
            .all(|object| object.parent != Some(ROOT)));
        assert_eq!(world.objects.len(), 3 + 2);
    });
}

#[test]
fn a_session_fails_on_a_refused_write_and_if_it_is_never_released() {
    assert_eq!(
        fails(SlateRole::Session, Wrong::NoSpace),
        answered(SlateStep::Write, V2Status::NoSpace, V2Status::Ok)
    );
    assert_eq!(
        fails(SlateRole::Session, Wrong::NeverReleased),
        status(SlateStep::Release, STATUS_ETIMEDOUT)
    );
}

/// Q9c: it says how many names the folder holds, over more than two pages, and a name that a page
/// leaves out is missing from the number. Whether the number is right is the host's to say.
#[test]
fn a_whole_listing_counts_the_names_it_was_given() {
    const NAMES: u64 = 2 * V2_LIST_MAX_RESULTS + 22;
    for (wrong, names) in [(None, NAMES), (Some(Wrong::ListSkips), NAMES - 1)] {
        fresh(wrong);
        world(|world| {
            for n in 0..NAMES {
                let name = format!("name-{n:03}");
                world.insert(Some(ROOT), name.as_bytes(), Some(Vec::new()));
            }
        });
        let before = world(|world| world.objects.len());
        assert_eq!(verdict(SlateRole::ListAll), Ok(()));
        assert_eq!(figure(SlateFigure::Names), Some(names));
        assert_eq!(world(|world| world.objects.len()), before);
    }
    world(|world| world.open = false);
    assert_eq!(
        verdict(SlateRole::ListAll),
        Err(answered(SlateStep::List, V2Status::Corrupt, V2Status::Ok))
    );
}

/// Q9c with more programs than buffers: one that gets its first buffer and not its second gives the
/// first back and tries again.
#[test]
fn a_program_that_gets_one_buffer_of_two_keeps_none() {
    use clean_slate_native_abi::{SHARED_BUFFER_SUBOP_ALLOCATE, SYSCALL_NR_SHARED_BUFFER};
    /// Refuses the second allocation, once.
    struct Full(Kernel, u64);
    impl Syscalls for Full {
        fn syscall(&mut self, nr: u64, args: [u64; 6]) -> u64 {
            if (nr, args[0]) == (SYSCALL_NR_SHARED_BUFFER, SHARED_BUFFER_SUBOP_ALLOCATE) {
                self.1 += 1;
                if self.1 == 2 {
                    return STATUS_ENOSPC;
                }
                if self.1 == 3 {
                    assert_eq!(self.0 .0.live_buffers(), 0);
                }
            }
            self.0.syscall(nr, args)
        }
    }
    fresh(None);
    let mut kernel = Full(Kernel(FakeKernel::new()), 0);
    let mut lane = Lane {
        sys: &mut kernel,
        step: SlateStep::Setup,
        busy: 0,
    };
    let buffers = lane.buffers().unwrap();
    assert_eq!(lane.busy, 1);
    lane.release(buffers);
    assert_eq!((kernel.1, kernel.0 .0.live_buffers()), (4, 0));
}

/// A page with a role this image does not know is a failure, not the v4 probe.
#[test]
fn an_unknown_role_fails() {
    fresh(None);
    let mut kernel = Kernel(FakeKernel::new());
    let page = SlateProbeBootstrap {
        probe: StorageProbeBootstrap {
            self_pid: 7,
            directory_handle: 0,
            directory_id: 0,
            folder_handle: HANDLE,
            folder_id: STORAGE_PROBE_FOLDER_ID,
        },
        role: 99,
    };
    assert!(!run(&mut kernel, &page));
    let last = world(|world| *world.calls.last().unwrap());
    let failure = value(SlateStep::Setup, 99);
    assert_eq!(last, SlateCall::Report(SlateReport::Failed(failure)));
}

/// The other dataset's folder is one the fixed-ID check asks for by its alias.
#[test]
fn the_fixed_ids_include_the_other_datasets() {
    assert!(slate_other_fixed_ids().contains(&HOME_DIRECTORY_ID));
}

// --- Q3, Q7 and Q6 ------------------------------------------------------------------------

/// How often `ask` is among the `calls` of a role.
fn asked(calls: &[SlateCall], ask: SlateAsk) -> u64 {
    let same = |call: &&SlateCall| matches!(call, SlateCall::Ask(is, _) if *is == ask);
    calls.iter().filter(same).count() as u64
}

/// One fault of the load cases' service or kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LoadFault {
    /// The byte at this offset of every file is stored wrong.
    StoredByte(usize),
    /// The kernel always answers this ask so.
    Asked(SlateAsk, u64),
    /// Nothing is ever refused for want of space.
    NeverFull,
    /// The full disk refuses a delete.
    DeleteRefused,
    /// The deletes are done and the holders end, and neither frees anything.
    NothingFreed,
    /// The disk has room again after the deletes, and then without end.
    EndlessRoom,
    /// A `NoSpace` uses its number and says that it does not.
    NumberUsedInSecret,
}

/// What [`World`] has no notion of: the space on the disk, and what was asked of the service.
struct LoadDisk {
    fault: Option<LoadFault>,
    /// The bytes that files can still grow by; `None` for a disk that never fills.
    room: Option<u64>,
    /// A `NoSpace` is recorded and uses its write number. The service may do either.
    records_no_space: bool,
    /// Every request, with its answer.
    requests: Vec<(V2Header, V2Status)>,
}

thread_local! {
    static LOAD: RefCell<LoadDisk> = const {
        RefCell::new(LoadDisk {
            fault: None,
            room: None,
            records_no_space: false,
            requests: Vec::new(),
        })
    };
}

fn load<T>(with: impl FnOnce(&mut LoadDisk) -> T) -> T {
    LOAD.with(|load| with(&mut load.borrow_mut()))
}

/// The service, on a disk with an end.
fn serve_load(header: &V2Header, input: &[u8]) -> Vec<u8> {
    let (fault, room, records) = load(|load| (load.fault, load.room, load.records_no_space));
    let size_of = |world: &World, id| {
        let bytes = world.objects.get(&id).and_then(|o| o.bytes.as_ref());
        bytes.map_or(0, Vec::len) as u64
    };
    let size = world(|world| size_of(world, header.object_id));
    let growth = match header.op {
        V2Op::WriteAt => (header.arg + input.len() as u64).saturating_sub(size),
        _ => 0,
    };
    let freed = match header.op {
        V2Op::Remove => world(|world| {
            let child = world.child(world.root, input);
            child.map_or(0, |id| size_of(world, id))
        }),
        _ => 0,
    };
    let full = room.is_some_and(|room| growth > room)
        || header.op == V2Op::Remove && fault == Some(LoadFault::DeleteRefused);
    if full {
        // In its turn, or the service would have said so.
        assert_eq!(header.sequence, world(|world| world.latest.0) + 1);
        let generation = world(|world| {
            world.handed += 1;
            if records {
                world.commit();
                world.latest = (header.sequence, Vec::new(), Vec::new());
            }
            match records && fault != Some(LoadFault::NumberUsedInSecret) {
                true => world.generation,
                false => 0,
            }
        });
        load(|load| load.requests.push((*header, V2Status::NoSpace)));
        return V2Completion {
            status: V2Status::NoSpace,
            sequence: header.sequence,
            generation,
            returned: 0,
        }
        .encode()
        .to_vec();
    }
    let reply = world(|world| world.serve(header, input));
    let status = V2Completion::decode(&reply).unwrap().status;
    if let (V2Op::WriteAt, Some(LoadFault::StoredByte(at))) = (header.op, fault) {
        world(|world| {
            let bytes = world.objects.get_mut(&header.object_id).unwrap();
            if let Some(byte) = bytes.bytes.as_mut().unwrap().get_mut(at) {
                *byte ^= 1;
            }
        });
    }
    load(|load| {
        load.requests.push((*header, status));
        if let Some(room) = load.room.as_mut().filter(|_| status == V2Status::Ok) {
            *room -= growth;
            if fault != Some(LoadFault::NothingFreed) {
                *room += freed;
            }
        }
        if fault == Some(LoadFault::EndlessRoom) && freed > 0 {
            load.room = None;
        }
    });
    reply
}

/// [`Kernel`] with the faults of the load cases, and with holders whose end frees space.
struct LoadKernel(Kernel);

impl Syscalls for LoadKernel {
    fn syscall(&mut self, nr: u64, args: [u64; 6]) -> u64 {
        let call = match nr {
            SYSCALL_NR_CAP_GRANT => SlateCall::decode(args[1], args[2]),
            _ => None,
        };
        let Some(SlateCall::Ask(ask, argument)) = call else {
            return self.0.syscall(nr, args);
        };
        if ask == SlateAsk::Release {
            assert_eq!(self.0 .0.live_buffers(), 0, "a waiting program has buffers");
        }
        let fault = load(|load| load.fault);
        match fault {
            Some(LoadFault::Asked(wrong, answer)) if wrong == ask => {
                world(|world| world.calls.push(SlateCall::Ask(ask, argument)));
                return answer;
            }
            _ => {}
        }
        let answer = self.0.syscall(nr, args);
        if (ask, answer) == (SlateAsk::EndWave, 0) && fault != Some(LoadFault::NothingFreed) {
            let held = SLATE_WAVE_PROGRAMS * SLATE_HOLDER_TEMPORARIES * SLATE_HOLDER_BYTES;
            load(|load| load.room = load.room.map(|room| room + held));
        }
        answer
    }
}

/// The verdict of one process with `role` on the volume as it is, with `fault`.
fn load_verdict(
    role: SlateRole,
    pid: u64,
    fault: impl Into<Option<LoadFault>>,
) -> Result<(), SlateFailure> {
    let mut kernel = LoadKernel(Kernel(FakeKernel::new()));
    kernel.0 .0.grant_directory(HANDLE, STORAGE_PROBE_FOLDER_ID);
    kernel.0 .0.v2_answer(serve_load);
    world(|world| {
        world.latest = (0, Vec::new(), Vec::new());
        world.calls.clear();
    });
    load(|load| {
        load.fault = fault.into();
        load.requests.clear();
    });
    let page = SlateProbeBootstrap {
        probe: StorageProbeBootstrap {
            self_pid: pid,
            directory_handle: 0,
            directory_id: 0,
            folder_handle: HANDLE,
            folder_id: STORAGE_PROBE_FOLDER_ID,
        },
        role: role.code(),
    };
    let passed = run(&mut kernel, &page);
    assert_eq!(kernel.0 .0.live_buffers(), 0, "{role:?} kept a buffer");
    match world(|world| *world.calls.last().unwrap()) {
        SlateCall::Report(SlateReport::Passed(said)) => {
            assert!(passed && said == role);
            Ok(())
        }
        SlateCall::Report(SlateReport::Failed(failure)) => {
            assert!(!passed);
            Err(failure)
        }
        other => panic!("{role:?} ended with {other:?}"),
    }
}

/// A fresh volume on a disk that never fills, and the failure of `role` there.
fn load_fails(role: SlateRole, fault: LoadFault) -> SlateFailure {
    fresh(None);
    load(|load| load.room = None);
    load_verdict(role, 7, fault).expect_err(&format!("{role:?} passed with {fault:?}"))
}

/// The bytes of the file `name` in the probe's folder.
fn stored(name: &[u8]) -> Option<Vec<u8>> {
    world(|world| {
        let id = world.child(world.root, name)?;
        world.objects[&id].bytes.clone()
    })
}

fn content(number: u8, len: u64) -> Vec<u8> {
    (0..len).map(|at| slate_byte(number, at)).collect()
}

/// Q3 and Q7 each start one, on the same disk.
#[test]
fn a_stream_fills_its_file_and_starts_again() {
    fresh(None);
    for pid in [7, 0x1F] {
        assert_eq!(load_verdict(SlateRole::Stream, pid, None), Ok(()));
        let offsets: Vec<u64> = load(|load| {
            let writes = load
                .requests
                .iter()
                .filter(|(header, _)| header.op == V2Op::WriteAt);
            writes
                .map(|(header, status)| {
                    assert_eq!(*status, V2Status::Ok);
                    assert_eq!(header.input_len, SLATE_REQUEST_BYTES as u64);
                    header.arg
                })
                .collect()
        });
        let file = (0..SLATE_STREAM_WRITES).map(|n| n * SLATE_REQUEST_BYTES as u64);
        assert!(offsets.into_iter().eq(file.chain([0])));
        let name = format!("stream-{pid:016x}");
        assert!(stored(name.as_bytes()).unwrap() == content(STREAMED, SLATE_STREAM_BYTES));
    }
}

#[test]
fn a_stream_fails_on_a_refused_write_and_an_unknown_answer() {
    assert_eq!(
        fails(SlateRole::Stream, Wrong::NoSpace),
        answered(SlateStep::Write, V2Status::NoSpace, V2Status::Ok)
    );
    let asked = |answer| {
        let fault = LoadFault::Asked(SlateAsk::StreamNext, answer);
        load_fails(SlateRole::Stream, fault)
    };
    assert_eq!(asked(2), value(SlateStep::Write, 2));
    assert_eq!(asked(STATUS_EIO), status(SlateStep::Write, STATUS_EIO));
}

/// Two on one disk, as in Q3 and Q7. Each is told to create, to wait, to overwrite and to end.
#[test]
fn a_peer_creates_reads_and_overwrites_as_it_is_told() {
    fresh(None);
    for pid in [7, 8] {
        assert_eq!(load_verdict(SlateRole::Peer, pid, None), Ok(()));
        for name in [format!("peer-{pid:016x}"), format!("peer-{pid:016x}-001")] {
            let bytes = stored(name.as_bytes());
            assert!(bytes == Some(content(OWN, SLATE_PEER_BYTES)), "{name}");
        }
        let ops: Vec<V2Op> = load(|load| load.requests.iter().map(|sent| sent.0.op).collect());
        let turns = [V2Op::CreateFile, V2Op::WriteAt, V2Op::ReadAt, V2Op::WriteAt];
        assert_eq!(ops, [&[V2Op::CreateFile][..], &turns].concat());
    }
    // Its names are its pid's, and one that is taken is not written over.
    assert_eq!(
        load_verdict(SlateRole::Peer, 7, None),
        Err(answered(
            SlateStep::CreateFile,
            V2Status::Conflict,
            V2Status::Ok
        ))
    );
}

#[test]
fn a_peer_fails_on_a_wrong_byte_a_refused_write_and_an_unknown_answer() {
    assert_eq!(
        load_fails(SlateRole::Peer, LoadFault::StoredByte(1234)),
        value(SlateStep::ReadBack, 1234)
    );
    assert_eq!(
        fails(SlateRole::Peer, Wrong::NoSpace),
        answered(SlateStep::CreateFile, V2Status::NoSpace, V2Status::Ok)
    );
    let asked = |answer| {
        let fault = LoadFault::Asked(SlateAsk::StreamRuns, answer);
        load_fails(SlateRole::Peer, fault)
    };
    assert_eq!(asked(3), value(SlateStep::CreateFile, 3));
    assert_eq!(
        asked(STATUS_EAGAIN),
        status(SlateStep::CreateFile, STATUS_ETIMEDOUT)
    );
    // Only overwrites, on a disk with no room for the first.
    fresh(None);
    load(|load| load.room = Some(SLATE_PEER_BYTES - 1));
    let overwrite = LoadFault::Asked(SlateAsk::StreamRuns, SLATE_TURN_OVERWRITE);
    assert_eq!(
        load_verdict(SlateRole::Peer, 7, overwrite),
        Err(answered(SlateStep::Write, V2Status::NoSpace, V2Status::Ok))
    );
}

#[test]
fn compute_asks_after_each_unit_and_sends_the_service_nothing() {
    fresh(None);
    assert_eq!(load_verdict(SlateRole::Compute, 7, None), Ok(()));
    world(|world| {
        assert_eq!(asked(&world.calls, SlateAsk::StreamRuns), 4);
        assert_eq!(world.handed, 0);
    });
    for (answer, failed_with) in [(STATUS_EIO, STATUS_EIO), (STATUS_EAGAIN, STATUS_ETIMEDOUT)] {
        let fault = LoadFault::Asked(SlateAsk::StreamRuns, answer);
        assert_eq!(
            load_fails(SlateRole::Compute, fault),
            status(SlateStep::Setup, failed_with)
        );
    }
}

#[test]
fn a_holder_leaves_its_temporaries_and_waits_without_buffers() {
    fresh(None);
    assert_eq!(load_verdict(SlateRole::Holder, 7, None), Ok(()));
    world(|world| {
        assert_eq!(asked(&world.calls, SlateAsk::Release), 1);
        let left: Vec<_> = world
            .objects
            .values()
            .filter(|object| object.name == b"temporary")
            .collect();
        assert_eq!(left.len() as u64, SLATE_HOLDER_TEMPORARIES);
        for object in left {
            assert_eq!(object.parent, None);
            assert!(object.bytes == Some(content(OWN, SLATE_HOLDER_BYTES)));
        }
    });
    assert_eq!(
        fails(SlateRole::Holder, Wrong::NoSpace),
        answered(SlateStep::Temporary, V2Status::NoSpace, V2Status::Ok)
    );
    assert_eq!(
        fails(SlateRole::Holder, Wrong::NeverReleased),
        status(SlateStep::Release, STATUS_ETIMEDOUT)
    );
}

/// Q6's disk: the spare files, the filler, and less room than one request needs.
fn nearly_full(records_no_space: bool) {
    fresh(None);
    world(|world| {
        let mut name = [0; 16];
        for number in 1..=SLATE_SPARE_FILES as u64 {
            let name = slate_numbered(SLATE_SPARE_PREFIX, number, &mut name);
            world.insert(Some(ROOT), name, Some(vec![1; SLATE_REQUEST_BYTES]));
        }
        world.insert(Some(ROOT), SLATE_FILLER_FILE, Some(vec![2; 300_000]));
    });
    load(|load| {
        load.room = Some(40_000);
        load.records_no_space = records_no_space;
    });
}

/// Whether a `NoSpace` used its write number or not, the next write has the right one.
#[test]
fn fill_finds_the_disk_full_in_each_wave_and_has_room_at_the_end() {
    for records_no_space in [false, true] {
        nearly_full(records_no_space);
        assert_eq!(load_verdict(SlateRole::Fill, 7, None), Ok(()));
        load(|load| {
            let refused: Vec<u64> = load
                .requests
                .iter()
                .filter(|(_, status)| *status == V2Status::NoSpace)
                .map(|(header, _)| header.arg)
                .collect();
            // The append, then the fill file's end: the spares' room, and what wave 1 gave back.
            let spares = (SLATE_SPARE_FILES * SLATE_REQUEST_BYTES) as u64;
            let second = spares + SLATE_REQUEST_BYTES as u64;
            assert_eq!(refused, [300_000, spares, second]);
        });
        world(|world| {
            let waves: Vec<u64> = world
                .calls
                .iter()
                .filter_map(|call| match call {
                    SlateCall::Ask(SlateAsk::EndWave, wave) => Some(*wave),
                    _ => None,
                })
                .collect();
            // Each twice, as the stand-in's first answer is to wait.
            assert_eq!(waves, [1, 1, 2, 2]);
        });
        let own = stored(SLATE_OWN_FILE);
        assert!(own == Some(content(OWN, SLATE_REQUEST_BYTES as u64)));
        assert_eq!(
            stored(SLATE_FILLER_FILE).map(|bytes| bytes.len()),
            Some(300_000)
        );
        let names = world(|world| {
            let children = world.objects.values().filter(|o| o.parent == Some(ROOT));
            children.count()
        });
        assert_eq!(names, 2, "the spare files and the fill file are gone");
    }
}

#[test]
fn fill_fails_on_a_disk_that_is_not_full_or_stays_full() {
    let fails = |records_no_space, fault| {
        nearly_full(records_no_space);
        if fault == LoadFault::NeverFull {
            load(|load| load.room = None);
        }
        load_verdict(SlateRole::Fill, 7, fault).expect_err(&format!("passed with {fault:?}"))
    };
    let no_space = |step| answered(step, V2Status::NoSpace, V2Status::Ok);
    assert_eq!(
        fails(false, LoadFault::NeverFull),
        answered(SlateStep::Refusals, V2Status::Ok, V2Status::NoSpace)
    );
    assert_eq!(
        fails(false, LoadFault::DeleteRefused),
        no_space(SlateStep::Remove)
    );
    assert_eq!(
        fails(false, LoadFault::EndlessRoom),
        value(SlateStep::Write, FILL_BYTES_MAX)
    );
    // The fill file never gets a byte, and there is none for the last file either.
    assert_eq!(
        fails(false, LoadFault::NothingFreed),
        no_space(SlateStep::Write)
    );
    assert_eq!(
        fails(false, LoadFault::StoredByte(50_000)),
        value(SlateStep::ReadBack, 50_000)
    );
    assert_eq!(
        fails(true, LoadFault::NumberUsedInSecret),
        answered(SlateStep::Remove, V2Status::SequenceUsed, V2Status::Ok)
    );
    for ask in [SlateAsk::HoldersReady, SlateAsk::EndWave] {
        for (answer, failed_with) in [(STATUS_EIO, STATUS_EIO), (STATUS_EAGAIN, STATUS_ETIMEDOUT)] {
            assert_eq!(
                fails(false, LoadFault::Asked(ask, answer)),
                status(SlateStep::Release, failed_with)
            );
        }
    }
}
