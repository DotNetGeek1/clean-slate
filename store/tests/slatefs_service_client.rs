//! #550: the runtime's v2 client (`clean_slate_runtime::storage::StorageV2`) with its write
//! counter, against the real SlateFS service adapter: what the client takes for a used number
//! is what the service recorded.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use clean_slate_block::fault_device::{FailedFlush, FaultConfig, FaultDevice};
use clean_slate_block::{BlockIoError, BlockTransportError};
use clean_slate_native_abi::object::{OBJECT_SUBOP_POLL, SYSCALL_NR_CAP_OBJECT};
use clean_slate_native_abi::status::{Status, STATUS_EAGAIN, STATUS_EINVAL, STATUS_EIO};
use clean_slate_native_abi::storage_v2::{
    V2Completion, V2Header, V2Op, V2Record, V2Status, OBJECT_SUBOP_SUBMIT_V2, V2_COMPLETION_BYTES,
    V2_HEADER_BYTES, V2_NO_REVISION_CHECK, V2_RECORD_FIXED_BYTES,
};
use clean_slate_native_abi::{
    SHARED_BUFFER_SUBOP_ALLOCATE, SHARED_BUFFER_SUBOP_MAP, SYSCALL_NR_SHARED_BUFFER,
};
use clean_slate_runtime::buffer::SharedBuffer;
use clean_slate_runtime::storage::{StorageV2, V2Reply, V2Target, WriteCounter};
use clean_slate_runtime::{Error, Syscalls};
use clean_slate_store::slatefs::{
    commit_objects, format, DatasetClass, MountOptions, ObjectInfo, ObjectKind, Scope, Volume,
    MAX_SESSIONS,
};
use clean_slate_store::slatefs_service::{
    service_format_request, Attested, CapabilityScopes, ServiceNames, SlateService, V2Request,
};
use slatefs_testkit::{Disk, UUID};

mod slatefs_testkit;

const DISK: Disk = Disk::new(512, 512, 2048);
/// Two handles of the client process, on folders `home` and `work`.
const HOME: u64 = 0x5550_0001;
const WORK: u64 = 0x5550_0002;
const SLICE: usize = 4096;
const ANY: u64 = V2_NO_REVISION_CHECK;

/// What each capability reaches, shared with the test so it can take one away.
#[derive(Clone)]
struct Scopes(Rc<RefCell<BTreeMap<u64, Scope>>>);

impl CapabilityScopes for Scopes {
    fn scope(&mut self, capability: u64, _: u64, _: u64, _: u64) -> Option<Scope> {
        self.0.borrow().get(&capability).copied()
    }
}

/// What happens to one request on its way.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fate {
    /// The kernel's queue has no slot: nothing reaches the service (#665).
    Busy,
    /// The service serves it, and the answer never reaches the client.
    AnswerLost,
    /// The service serves it and exits before completing it; the kernel gives it to the next
    /// instance, which serves nothing.
    RequeuedToNonServing,
    /// The same, and the next instance serves but no longer finds what the capability reaches.
    RequeuedWithoutScope,
    /// The client's poll fails while the request is still on its way: [`Kernel::deliver_late`]
    /// gives it to the service.
    Late,
}

/// One request as the kernel hands it to the service.
#[derive(Clone)]
struct Sent {
    handle: u64,
    header: V2Header,
    input: Vec<u8>,
    capacity: usize,
}

/// The kernel's side of one client process (one session) with the real service behind it.
struct Kernel {
    device: FaultDevice,
    service: SlateService<FaultDevice, Scopes>,
    /// The boot epoch the kernel hands the next instance.
    epoch: u64,
    scopes: Scopes,
    /// The process's shared buffers; a buffer's handle is its index plus 1.
    buffers: Vec<Vec<u8>>,
    /// The answer the poll returns: the bytes written, or a status.
    done: Option<u64>,
    fate: Option<Fate>,
    late: Option<Sent>,
    /// Each request the service was given.
    served: Vec<(V2Op, u64)>,
}

impl Kernel {
    /// The service's answer to one request.
    fn serve(&mut self, sent: &Sent) -> Vec<u8> {
        let attested = Attested {
            holder: 40,
            session: 7,
            capability: sent.handle,
            rights: 0,
            capacity: sent.capacity as u64,
            epoch: 0,
        };
        let header = sent.header;
        self.served.push((header.op, header.sequence));
        let mut out = vec![0; sent.capacity];
        let request = V2Request { header, attested };
        let written = self.service.serve(&request, &sent.input, &mut out);
        out.truncate(written);
        out
    }

    /// Gives the service the request whose poll failed; nobody waits for its answer.
    fn deliver_late(&mut self) -> V2Status {
        let sent = self.late.take().unwrap();
        V2Completion::decode(&self.serve(&sent)).unwrap().status
    }

    /// The service restarts in the same boot.
    fn restart(&mut self) {
        self.start_with(self.epoch);
        let notices = self.service.take_notices();
        assert!(self.service.is_serving(), "{notices:?}");
    }

    fn start_with(&mut self, epoch: u64) {
        self.service = SlateService::start(self.device.clone(), Some(epoch), self.scopes.clone());
    }

    fn generation(&self) -> u64 {
        self.service.coordinator().unwrap().volume().generation()
    }

    /// Fails one flush of the next commit: its pages' (nothing durable), or the first selector
    /// copy's (durable). Either way the service answers `UnknownOutcome`.
    fn fail_next_commit(&self, durable: bool) {
        let flush = self.device.flush_count() + usize::from(durable);
        self.device.configure(|config| {
            config.failed_flushes = vec![FailedFlush {
                flush,
                error: BlockIoError::Transport(BlockTransportError::DeviceFault),
            }];
        });
    }

    /// The writes the service was given since the last call, by number.
    fn writes(&mut self) -> Vec<u64> {
        self.served
            .drain(..)
            .filter(|(op, _)| {
                !matches!(op, V2Op::Lookup | V2Op::List | V2Op::ReadAt | V2Op::Commit)
            })
            .map(|(_, sequence)| sequence)
            .collect()
    }
}

impl Syscalls for Kernel {
    fn syscall(&mut self, nr: u64, args: [u64; 6]) -> u64 {
        match (nr, args[0]) {
            (SYSCALL_NR_SHARED_BUFFER, SHARED_BUFFER_SUBOP_ALLOCATE) => {
                self.buffers.push(vec![0; args[2] as usize]);
                self.buffers.len() as u64
            }
            (SYSCALL_NR_SHARED_BUFFER, SHARED_BUFFER_SUBOP_MAP) => {
                self.buffers[args[1] as usize - 1].as_mut_ptr() as u64
            }
            (SYSCALL_NR_CAP_OBJECT, OBJECT_SUBOP_SUBMIT_V2) => {
                assert_eq!(args[3], V2_HEADER_BYTES as u64);
                let fate = self.fate.take();
                if fate == Some(Fate::Busy) {
                    return STATUS_EAGAIN;
                }
                // SAFETY: the client passes its live header.
                let bytes =
                    unsafe { std::slice::from_raw_parts(args[2] as *const u8, V2_HEADER_BYTES) };
                let Ok(header) = V2Header::decode(bytes) else {
                    return STATUS_EINVAL;
                };
                let (start, capacity) = (header.buffer_offset as usize, args[5] as usize);
                let buffer = args[4] as usize - 1;
                let sent = Sent {
                    handle: args[1],
                    header,
                    input: self.buffers[buffer][start..start + header.copy_in_len() as usize]
                        .to_vec(),
                    capacity,
                };
                if fate == Some(Fate::Late) {
                    self.late = Some(sent);
                    self.done = Some(STATUS_EIO);
                    return 1;
                }
                let mut answer = self.serve(&sent);
                match fate {
                    Some(Fate::RequeuedToNonServing) => {
                        // An epoch the volume does not hold: the instance refuses to serve.
                        self.start_with(self.epoch + 1);
                        assert!(!self.service.is_serving());
                        answer = self.serve(&sent);
                    }
                    Some(Fate::RequeuedWithoutScope) => {
                        self.scopes.0.borrow_mut().remove(&sent.handle);
                        self.restart();
                        answer = self.serve(&sent);
                    }
                    _ => {}
                }
                self.buffers[buffer][start..start + answer.len()].copy_from_slice(&answer);
                self.done = Some(match fate {
                    Some(Fate::AnswerLost) => STATUS_EIO,
                    _ => answer.len() as u64,
                });
                1
            }
            (SYSCALL_NR_CAP_OBJECT, OBJECT_SUBOP_POLL) => self.done.take().unwrap_or(STATUS_EINVAL),
            _ => panic!("syscall {nr} {args:x?}"),
        }
    }
}

/// A served volume with folders `home` and `work`, each reached by its own capability.
fn start() -> (Kernel, V2Target, V2Target) {
    let mut device = DISK.device(FaultConfig::default());
    format(&mut device, &service_format_request(512, DISK.pages, UUID)).unwrap();
    let mut volume = Volume::mount(device.clone(), MountOptions::default()).unwrap();
    let ((home, work), _) = commit_objects(&mut volume, &ServiceNames, |w| {
        let root = w.create_dataset(DatasetClass::User, 1)?;
        let scope = Scope::dataset(root.dataset);
        let home = w.create(&scope, root.id, b"home", ObjectKind::Folder, None)?;
        let work = w.create(&scope, root.id, b"work", ObjectKind::Folder, None)?;
        Ok((home, work))
    })
    .unwrap();
    drop(volume);
    let scope = |folder: &ObjectInfo| Scope::folder(folder.dataset, folder.id, folder.epoch);
    let scopes = Scopes(Rc::new(RefCell::new(BTreeMap::from([
        (HOME, scope(&home)),
        (WORK, scope(&work)),
    ]))));
    let mut service = SlateService::start(device.clone(), None, scopes.clone());
    let notices = service.take_notices();
    assert!(service.is_serving(), "{notices:?}");
    let kernel = Kernel {
        device,
        epoch: service.boot_epoch(),
        service,
        scopes,
        buffers: Vec::new(),
        done: None,
        fate: None,
        late: None,
        served: Vec::new(),
    };
    let target = |folder: &ObjectInfo| V2Target {
        id: folder.id,
        epoch: folder.epoch,
    };
    (kernel, target(&home), target(&work))
}

fn buffer(sys: &mut Kernel) -> SharedBuffer {
    SharedBuffer::allocate(sys, SLICE).unwrap()
}

fn status(reply: Result<V2Reply<'_>, Error>) -> Result<V2Status, Error> {
    reply.map(|reply| reply.status)
}

/// The object a successful create answers with.
fn made(reply: Result<V2Reply<'_>, Error>) -> V2Target {
    let reply = reply.unwrap();
    assert_eq!(reply.status, V2Status::Ok);
    let record = V2Record::decode(reply.output).unwrap().0;
    V2Target {
        id: record.id,
        epoch: record.epoch,
    }
}

const OK: Result<V2Status, Error> = Ok(V2Status::Ok);
const PENDING: Result<V2Status, Error> = Err(Error::Failed(Status::Pending.raw()));

/// Listing and then creating is refused as a gap when reads and writes share one sequence, and
/// works with the write counter.
#[test]
fn a_read_before_a_write_leaves_no_gap() {
    let (mut sys, home, _) = start();
    let mut slice = buffer(&mut sys);
    let mut plain = StorageV2::new(HOME, &mut slice, 0, SLICE).unwrap();
    assert_eq!(status(plain.list(&mut sys, home, b"", 64, ANY)), OK);
    assert_eq!(
        status(plain.create_file(&mut sys, home, b"a", ANY)),
        Ok(V2Status::Invalid)
    );
    sys.writes();

    let writes = WriteCounter::new();
    let mut client = StorageV2::with_write_counter(HOME, &mut slice, 0, SLICE, &writes).unwrap();
    assert_eq!(status(client.list(&mut sys, home, b"", 64, ANY)), OK);
    let file = made(client.create_file(&mut sys, home, b"a", ANY));
    assert_eq!(
        status(client.lookup(&mut sys, home, b"none")),
        Ok(V2Status::NotFound)
    );
    assert_eq!(status(client.write_at(&mut sys, file, 0, b"text", ANY)), OK);
    let read = client.read_at(&mut sys, file, 0, 16).unwrap();
    assert_eq!(read.output, b"text");
    assert_eq!(status(client.commit(&mut sys, file)), OK);
    assert_eq!(
        status(client.rename(&mut sys, home, b"a", home, b"b", ANY)),
        OK
    );
    assert_eq!(sys.writes(), [1, 2, 3]);
}

/// Every operation the service records takes a number, and no other does: after each one the
/// next write is the session's next.
#[test]
fn the_client_and_the_service_agree_on_what_is_a_write() {
    let (mut sys, home, _) = start();
    let mut slice = buffer(&mut sys);
    let writes = WriteCounter::new();
    let mut client = StorageV2::with_write_counter(HOME, &mut slice, 0, SLICE, &writes).unwrap();
    let file = made(client.create_file(&mut sys, home, b"f", ANY));
    let temporary = made(client.create_temporary(&mut sys, home));
    for (step, op) in V2Op::ALL.into_iter().enumerate() {
        let before = sys.generation();
        let done = match op {
            V2Op::Lookup => client.lookup(&mut sys, home, b"f"),
            V2Op::List => client.list(&mut sys, home, b"", 64, ANY),
            V2Op::CreateFile => client.create_file(&mut sys, home, b"g", ANY),
            V2Op::CreateFolder => client.create_folder(&mut sys, home, b"d", ANY),
            V2Op::ReadAt => client.read_at(&mut sys, file, 0, 8),
            V2Op::WriteAt => client.write_at(&mut sys, file, 0, b"x", ANY),
            V2Op::Truncate => client.truncate(&mut sys, file, 0, ANY),
            V2Op::Rename => client.rename(&mut sys, home, b"g", home, b"h", ANY),
            V2Op::Remove => client.remove(&mut sys, home, b"h", ANY),
            V2Op::Commit => client.commit(&mut sys, file),
            V2Op::OpenFolder => {
                client.open_folder(&mut sys, home, clean_slate_capability::Rights::READ)
            }
            V2Op::CreateTemporary => client.create_temporary(&mut sys, home),
            V2Op::Link => client.link(&mut sys, temporary, home.id, b"saved", ANY),
        };
        let expected = match op {
            V2Op::OpenFolder => V2Status::Unsupported,
            _ => V2Status::Ok,
        };
        assert_eq!(status(done), Ok(expected), "{op:?}");
        let recorded = sys.generation() != before;
        let (_, sequence) = *sys.served.last().unwrap();
        let name = format!("n{step}");
        assert_eq!(
            status(client.create_file(&mut sys, home, name.as_bytes(), ANY)),
            OK,
            "after {op:?}"
        );
        let (_, next) = *sys.served.last().unwrap();
        if recorded {
            assert_eq!(next, sequence + 1, "{op:?}");
        }
    }
}

/// Two clients of one process, on two capabilities and two buffers, interleave their writes on
/// one counter.
#[test]
fn two_clients_share_one_counter() {
    let (mut sys, home, work) = start();
    let (mut a, mut b) = (buffer(&mut sys), buffer(&mut sys));
    let writes = WriteCounter::new();
    let mut a = StorageV2::with_write_counter(HOME, &mut a, 0, SLICE, &writes).unwrap();
    let mut b = StorageV2::with_write_counter(WORK, &mut b, 0, SLICE, &writes).unwrap();
    for round in 0..4u8 {
        let name = [b'a' + round];
        assert_eq!(status(a.list(&mut sys, home, b"", 64, ANY)), OK);
        let in_home = made(a.create_file(&mut sys, home, &name, ANY));
        let in_work = made(b.create_file(&mut sys, work, &name, ANY));
        assert_eq!(status(b.write_at(&mut sys, in_work, 0, b"w", ANY)), OK);
        assert_eq!(status(a.write_at(&mut sys, in_home, 0, b"h", ANY)), OK);
    }
    assert_eq!(sys.writes(), (1..=16).collect::<Vec<u64>>());

    // A counter each: the second client's first number is used.
    let mut slice = buffer(&mut sys);
    let other = WriteCounter::new();
    let mut c = StorageV2::with_write_counter(WORK, &mut slice, 0, SLICE, &other).unwrap();
    assert_eq!(
        status(c.create_file(&mut sys, work, b"c2", ANY)),
        Ok(V2Status::SequenceUsed)
    );
    // The answer carried the latest number: the same call now goes out after it.
    assert_eq!(status(c.create_file(&mut sys, work, b"c2", ANY)), OK);
    assert_eq!(sys.writes(), [1, 17]);
}

/// After an unknown outcome the identical write is sent again with its number and applies once,
/// whether the first was durable or not, and also after the service restarts; meanwhile no other
/// write of either client reaches the service.
#[test]
fn an_unknown_outcome_keeps_its_number_for_the_identical_resend() {
    for durable in [true, false] {
        for restarted in [true, false] {
            let (mut sys, home, work) = start();
            let (mut a, mut b) = (buffer(&mut sys), buffer(&mut sys));
            let writes = WriteCounter::new();
            let mut a = StorageV2::with_write_counter(HOME, &mut a, 0, SLICE, &writes).unwrap();
            let mut b = StorageV2::with_write_counter(WORK, &mut b, 0, SLICE, &writes).unwrap();
            let file = made(a.create_file(&mut sys, home, b"f", ANY));
            let before = sys.generation();
            sys.fail_next_commit(durable);
            assert_eq!(
                status(a.write_at(&mut sys, file, 0, b"data", ANY)),
                Ok(V2Status::UnknownOutcome)
            );
            assert!(writes.is_unsettled());
            assert_eq!(sys.writes(), [1, 2]);

            assert_eq!(status(a.write_at(&mut sys, file, 0, b"Data", ANY)), PENDING);
            assert_eq!(status(b.create_file(&mut sys, work, b"g", ANY)), PENDING);
            assert_eq!(sys.writes(), [], "no other write went out");
            assert_eq!(
                status(b.lookup(&mut sys, work, b"g")),
                Ok(V2Status::NotFound)
            );
            if restarted {
                sys.restart();
            }

            assert_eq!(status(a.write_at(&mut sys, file, 0, b"data", ANY)), OK);
            assert!(!writes.is_unsettled());
            assert_eq!(sys.generation(), before + 1, "one commit");
            assert_eq!(a.read_at(&mut sys, file, 0, 16).unwrap().output, b"data");
            assert_eq!(status(b.create_file(&mut sys, work, b"g", ANY)), OK);
            assert_eq!(sys.writes(), [2, 3]);
        }
    }
}

/// A write the service recorded but whose answer was lost: the re-send, itself refused once by a
/// busy queue, returns the recorded outcome. A second create of the same name would be
/// `Conflict`.
#[test]
fn a_lost_answer_is_asked_for_again() {
    let (mut sys, home, _) = start();
    let mut slice = buffer(&mut sys);
    let writes = WriteCounter::new();
    let mut client = StorageV2::with_write_counter(HOME, &mut slice, 0, SLICE, &writes).unwrap();
    sys.fate = Some(Fate::AnswerLost);
    assert_eq!(
        status(client.create_file(&mut sys, home, b"f", ANY)),
        Err(Error::Failed(STATUS_EIO))
    );
    assert!(writes.is_unsettled());
    let generation = sys.generation();
    sys.fate = Some(Fate::Busy);
    assert_eq!(
        status(client.create_file(&mut sys, home, b"f", ANY)),
        Err(Error::WouldBlock)
    );
    assert!(writes.is_unsettled());
    assert_eq!(status(client.remove(&mut sys, home, b"f", ANY)), PENDING);
    assert_eq!(status(client.create_file(&mut sys, home, b"f", ANY)), OK);
    assert_eq!(sys.generation(), generation, "nothing ran");
    // Settled: the same call is now a new write.
    assert_eq!(
        status(client.create_file(&mut sys, home, b"f", ANY)),
        Ok(V2Status::Conflict)
    );
    assert_eq!(sys.writes(), [1, 1, 2]);
}

/// A refusal before recording leaves its number to the next write, a recorded failure uses it,
/// and a request the kernel had no slot for uses none.
#[test]
fn refusals_neither_burn_nor_skip_a_number() {
    let (mut sys, home, work) = start();
    let mut slice = buffer(&mut sys);
    let writes = WriteCounter::new();
    let mut client = StorageV2::with_write_counter(HOME, &mut slice, 0, SLICE, &writes).unwrap();
    let file = made(client.create_file(&mut sys, home, b"f", ANY));
    let stale = V2Target {
        epoch: file.epoch + 1,
        ..file
    };

    sys.fate = Some(Fate::Busy);
    assert_eq!(
        status(client.remove(&mut sys, home, b"f", ANY)),
        Err(Error::WouldBlock)
    );
    // Out of the capability's reach, and an epoch that is not the file's: not recorded.
    assert_eq!(
        status(client.create_file(&mut sys, work, b"x", ANY)),
        Ok(V2Status::NotFound)
    );
    assert_eq!(
        status(client.write_at(&mut sys, stale, 0, b"x", ANY)),
        Ok(V2Status::Stale)
    );
    // A replacing link the service does not serve: not recorded.
    assert_eq!(
        status(client.link(&mut sys, file, home.id, b"x", 1)),
        Ok(V2Status::Unsupported)
    );
    // A taken name: recorded.
    assert_eq!(
        status(client.create_file(&mut sys, home, b"f", ANY)),
        Ok(V2Status::Conflict)
    );
    assert_eq!(status(client.write_at(&mut sys, file, 0, b"x", ANY)), OK);
    assert!(!writes.is_unsettled());
    assert_eq!(sys.writes(), [1, 2, 2, 2, 2, 3]);
}

/// A write that was not recorded, and whose capability then stops reaching its folder: `NotFound`
/// to the re-send does not say that no later write was recorded, so it settles nothing. No other
/// write goes out, and the write made again once the capability works runs, once.
#[test]
fn a_resend_refused_with_nothing_recorded_stays_unsettled() {
    let (mut sys, home, work) = start();
    let (mut a, mut b) = (buffer(&mut sys), buffer(&mut sys));
    let writes = WriteCounter::new();
    let mut a = StorageV2::with_write_counter(HOME, &mut a, 0, SLICE, &writes).unwrap();
    let mut b = StorageV2::with_write_counter(WORK, &mut b, 0, SLICE, &writes).unwrap();
    let file = made(a.create_file(&mut sys, home, b"f", ANY));
    let generation = sys.generation();
    sys.fail_next_commit(false);
    assert_eq!(
        status(a.write_at(&mut sys, file, 0, b"data", ANY)),
        Ok(V2Status::UnknownOutcome)
    );
    assert_eq!(sys.generation(), generation, "it was not applied");
    let scope = sys.scopes.0.borrow_mut().remove(&HOME).unwrap();
    assert_eq!(
        status(a.write_at(&mut sys, file, 0, b"data", ANY)),
        Ok(V2Status::NotFound)
    );
    assert!(writes.is_unsettled());
    assert_eq!(status(b.create_file(&mut sys, work, b"g", ANY)), PENDING);

    sys.scopes.0.borrow_mut().insert(HOME, scope);
    assert_eq!(status(a.write_at(&mut sys, file, 0, b"data", ANY)), OK);
    assert_eq!(sys.generation(), generation + 1, "ran once");
    assert_eq!(status(b.create_file(&mut sys, work, b"g", ANY)), OK);
    assert_eq!(sys.writes(), [1, 2, 2, 2, 3]);
}

/// The same with a write that was recorded (#761): the re-send gets its recorded outcome although
/// its capability no longer reaches the folder, which settles it, and other writes go out again.
/// The capability gives nothing else back: the next call through it is `NotFound`.
#[test]
fn a_recorded_write_is_settled_without_its_capability() {
    let (mut sys, home, work) = start();
    let (mut a, mut b) = (buffer(&mut sys), buffer(&mut sys));
    let writes = WriteCounter::new();
    let mut a = StorageV2::with_write_counter(HOME, &mut a, 0, SLICE, &writes).unwrap();
    let mut b = StorageV2::with_write_counter(WORK, &mut b, 0, SLICE, &writes).unwrap();
    let file = made(a.create_file(&mut sys, home, b"f", ANY));
    sys.fate = Some(Fate::AnswerLost);
    assert!(a.write_at(&mut sys, file, 0, b"data", ANY).is_err());
    assert!(writes.is_unsettled());
    let generation = sys.generation();
    let scope = sys.scopes.0.borrow_mut().remove(&HOME).unwrap();
    assert_eq!(status(b.create_file(&mut sys, work, b"g", ANY)), PENDING);
    assert_eq!(status(a.write_at(&mut sys, file, 0, b"data", ANY)), OK);
    assert!(!writes.is_unsettled());
    assert_eq!(sys.generation(), generation, "nothing ran again");
    assert_eq!(
        status(a.write_at(&mut sys, file, 0, b"more", ANY)),
        Ok(V2Status::NotFound)
    );
    assert_eq!(status(b.create_file(&mut sys, work, b"g", ANY)), OK);
    assert_eq!(sys.generation(), generation + 1);
    assert_eq!(sys.writes(), [1, 2, 2, 3, 3]);
    sys.scopes.0.borrow_mut().insert(HOME, scope);
    assert_eq!(a.read_at(&mut sys, file, 0, 16).unwrap().output, b"data");
}

/// A truncate is applied by an instance that exits before it completes it, and the next instance,
/// which serves nothing, answers the requeued request `Corrupt`. The client sent it once, but the
/// answer settles nothing: made again when an instance serves, it gets its recorded outcome.
#[test]
fn a_requeued_write_answered_corrupt_stays_unsettled() {
    let (mut sys, home, _) = start();
    let mut slice = buffer(&mut sys);
    let writes = WriteCounter::new();
    let mut client = StorageV2::with_write_counter(HOME, &mut slice, 0, SLICE, &writes).unwrap();
    let file = made(client.create_file(&mut sys, home, b"f", ANY));
    let before = sys.generation();
    sys.fate = Some(Fate::RequeuedToNonServing);
    assert_eq!(
        status(client.truncate(&mut sys, file, 9, ANY)),
        Ok(V2Status::Corrupt)
    );
    assert!(writes.is_unsettled());
    sys.restart();
    assert_eq!(sys.generation(), before + 1, "it was applied");
    assert_eq!(
        status(client.create_file(&mut sys, home, b"g", ANY)),
        PENDING
    );
    assert_eq!(status(client.truncate(&mut sys, file, 9, ANY)), OK);
    assert_eq!(sys.generation(), before + 1, "nothing ran again");
    assert_eq!(status(client.create_file(&mut sys, home, b"g", ANY)), OK);
    assert_eq!(sys.writes(), [1, 2, 2, 2, 3]);
}

/// The instance that takes over a request already applied no longer finds what its capability
/// reaches (#761). It answers the recorded outcome, so the client's first send settles as applied:
/// the next write of another client has the next number, and the first ran once. The same call made
/// again is a new write, refused while the capability reaches nothing.
#[test]
fn a_requeued_write_gets_its_recorded_outcome_without_its_capability() {
    let (mut sys, home, work) = start();
    let (mut a, mut b) = (buffer(&mut sys), buffer(&mut sys));
    let writes = WriteCounter::new();
    let mut a = StorageV2::with_write_counter(HOME, &mut a, 0, SLICE, &writes).unwrap();
    let mut b = StorageV2::with_write_counter(WORK, &mut b, 0, SLICE, &writes).unwrap();
    let file = made(a.create_file(&mut sys, home, b"f", ANY));
    let before = sys.generation();
    let scope = sys.scopes.0.borrow()[&HOME];
    sys.fate = Some(Fate::RequeuedWithoutScope);
    assert_eq!(status(a.write_at(&mut sys, file, 0, b"data", ANY)), OK);
    assert_eq!(sys.generation(), before + 1, "it was applied, once");
    assert!(!writes.is_unsettled());
    assert_eq!(
        status(a.write_at(&mut sys, file, 0, b"data", ANY)),
        Ok(V2Status::NotFound)
    );
    assert_eq!(status(b.create_file(&mut sys, work, b"g", ANY)), OK);
    assert_eq!(sys.generation(), before + 2, "only the other write");
    sys.scopes.0.borrow_mut().insert(HOME, scope);
    assert_eq!(status(a.write_at(&mut sys, file, 0, b"data", ANY)), OK);
    assert_eq!(sys.generation(), before + 3, "a new write");
    assert_eq!(sys.writes(), [1, 2, 2, 3, 3, 4]);
}

/// Giving up a write whose re-send cannot be settled lets the next one out with its number,
/// whether the abandoned one was recorded or not. A different write is refused if it was, and
/// sent again runs under the next number; the abandoned call made again then is a new write. Before
/// that a re-send that is refused, at submit or by the service, settles nothing.
#[test]
fn an_abandoned_write_leaves_its_number_to_the_next_one() {
    for recorded in [true, false] {
        let (mut sys, home, work) = start();
        let (mut a, mut b) = (buffer(&mut sys), buffer(&mut sys));
        let writes = WriteCounter::new();
        let mut a = StorageV2::with_write_counter(HOME, &mut a, 0, SLICE, &writes).unwrap();
        let mut b = StorageV2::with_write_counter(WORK, &mut b, 0, SLICE, &writes).unwrap();
        let file = made(a.create_file(&mut sys, home, b"f", ANY));
        let before = sys.generation();
        sys.fail_next_commit(recorded);
        assert_eq!(
            status(a.write_at(&mut sys, file, 0, b"data", ANY)),
            Ok(V2Status::UnknownOutcome)
        );
        let applied = before + u64::from(recorded);
        assert_eq!(sys.generation(), applied);
        let scope = sys.scopes.0.borrow_mut().remove(&HOME).unwrap();
        sys.fate = Some(Fate::Busy);
        assert_eq!(
            status(a.write_at(&mut sys, file, 0, b"data", ANY)),
            Err(Error::WouldBlock)
        );
        assert!(writes.is_unsettled());
        assert_eq!(status(b.create_file(&mut sys, work, b"g", ANY)), PENDING);
        // The service would answer a recorded one with its outcome, which settles it.
        if !recorded {
            assert_eq!(
                status(a.write_at(&mut sys, file, 0, b"data", ANY)),
                Ok(V2Status::NotFound)
            );
            assert!(writes.is_unsettled());
            assert_eq!(status(b.create_file(&mut sys, work, b"g", ANY)), PENDING);
        }

        writes.abandon_unsettled();
        assert!(!writes.is_unsettled());
        if recorded {
            assert_eq!(
                status(b.create_file(&mut sys, work, b"g", ANY)),
                Ok(V2Status::SequenceUsed)
            );
            assert_eq!(sys.generation(), applied, "nothing ran");
        }
        assert_eq!(status(b.create_file(&mut sys, work, b"g", ANY)), OK);
        assert_eq!(sys.generation(), applied + 1);

        sys.scopes.0.borrow_mut().insert(HOME, scope);
        assert_eq!(status(a.write_at(&mut sys, file, 0, b"data", ANY)), OK);
        assert_eq!(sys.generation(), applied + 2, "a new write");
        let numbers: &[u64] = if recorded {
            &[1, 2, 2, 3, 4]
        } else {
            &[1, 2, 2, 2, 3]
        };
        assert_eq!(sys.writes(), numbers);
    }
}

/// The abandoned call made again as the very next write gets the recorded outcome.
#[test]
fn an_abandoned_write_made_again_at_once_gets_its_recorded_outcome() {
    let (mut sys, home, _) = start();
    let mut slice = buffer(&mut sys);
    let writes = WriteCounter::new();
    let mut client = StorageV2::with_write_counter(HOME, &mut slice, 0, SLICE, &writes).unwrap();
    sys.fate = Some(Fate::AnswerLost);
    assert!(client.create_file(&mut sys, home, b"f", ANY).is_err());
    let generation = sys.generation();
    writes.abandon_unsettled();
    made(client.create_file(&mut sys, home, b"f", ANY));
    assert_eq!(sys.generation(), generation, "nothing ran");
    assert_eq!(status(client.remove(&mut sys, home, b"f", ANY)), OK);
    assert_eq!(sys.writes(), [1, 1, 2]);
}

/// An abandoned request still on its way when the next write is sent: whichever the service
/// takes first, one of the two runs under the number. (The kernel keeps a process to one queued
/// request, so its queue never holds both; here the service is given them in either order.)
#[test]
fn an_abandoned_request_still_on_its_way_never_shares_its_number() {
    for abandoned_first in [true, false] {
        let (mut sys, home, _) = start();
        let mut slice = buffer(&mut sys);
        let writes = WriteCounter::new();
        let mut client =
            StorageV2::with_write_counter(HOME, &mut slice, 0, SLICE, &writes).unwrap();
        let before = sys.generation();
        sys.fate = Some(Fate::Late);
        assert!(client.create_file(&mut sys, home, b"old", ANY).is_err());
        writes.abandon_unsettled();
        if abandoned_first {
            assert_eq!(sys.deliver_late(), V2Status::Ok);
        }
        let next = status(client.create_file(&mut sys, home, b"new", ANY));
        if abandoned_first {
            assert_eq!(next, Ok(V2Status::SequenceUsed));
        } else {
            assert_eq!(next, OK);
            assert_eq!(sys.deliver_late(), V2Status::SequenceUsed);
        }
        assert_eq!(sys.generation(), before + 1, "one of them ran");
        let ran: [&[u8]; 2] = if abandoned_first {
            [b"old", b"new"]
        } else {
            [b"new", b"old"]
        };
        assert_eq!(status(client.lookup(&mut sys, home, ran[0])), OK);
        assert_eq!(
            status(client.lookup(&mut sys, home, ran[1])),
            Ok(V2Status::NotFound)
        );
        // The counter goes on after the number either way.
        assert_eq!(status(client.create_file(&mut sys, home, b"z", ANY)), OK);
        assert_eq!(sys.writes(), [1, 1, 2]);
    }

    // The next write is refused unrecorded, and the abandoned one then runs under the number.
    let (mut sys, home, work) = start();
    let mut slice = buffer(&mut sys);
    let writes = WriteCounter::new();
    let mut client = StorageV2::with_write_counter(HOME, &mut slice, 0, SLICE, &writes).unwrap();
    let before = sys.generation();
    sys.fate = Some(Fate::Late);
    assert!(client.create_file(&mut sys, home, b"old", ANY).is_err());
    writes.abandon_unsettled();
    assert_eq!(
        status(client.create_file(&mut sys, work, b"new", ANY)),
        Ok(V2Status::NotFound)
    );
    assert_eq!(sys.deliver_late(), V2Status::Ok);
    assert_eq!(
        status(client.create_file(&mut sys, home, b"new", ANY)),
        Ok(V2Status::SequenceUsed)
    );
    assert_eq!(sys.generation(), before + 1);
    assert_eq!(status(client.create_file(&mut sys, home, b"new", ANY)), OK);
    assert_eq!(sys.writes(), [1, 1, 1, 2]);
}

/// A second counter, or a client without one that writes, records a later write while this
/// counter's is unsettled. The re-send is then answered `SequenceUsed` with a later number, which
/// does not say that the write did not run, and here it did: it stays unsettled, and only giving
/// up lets the counter go on. The abandoned call made again after that is a new write.
#[test]
fn a_write_behind_another_counters_stays_unsettled() {
    for counted in [true, false] {
        let (mut sys, home, work) = start();
        let (mut a, mut b) = (buffer(&mut sys), buffer(&mut sys));
        let (writes, other) = (WriteCounter::new(), WriteCounter::new());
        let mut a = StorageV2::with_write_counter(HOME, &mut a, 0, SLICE, &writes).unwrap();
        let mut b = if counted {
            StorageV2::with_write_counter(WORK, &mut b, 0, SLICE, &other).unwrap()
        } else {
            StorageV2::new(WORK, &mut b, 0, SLICE).unwrap()
        };
        let file = made(a.create_file(&mut sys, home, b"f", ANY));
        sys.fate = Some(Fate::AnswerLost);
        assert!(a.write_at(&mut sys, file, 0, b"data", ANY).is_err());
        let applied = sys.generation();
        // The other counts from 1: a counter goes on after the latest number, a client without
        // one takes the next of its own.
        let refused = if counted { 1 } else { 2 };
        for _ in 0..refused {
            assert_eq!(
                status(b.create_file(&mut sys, work, b"g", ANY)),
                Ok(V2Status::SequenceUsed)
            );
        }
        assert_eq!(status(b.create_file(&mut sys, work, b"g", ANY)), OK);
        assert_eq!(sys.generation(), applied + 1);
        sys.writes();

        for _ in 0..2 {
            assert_eq!(
                status(a.write_at(&mut sys, file, 0, b"data", ANY)),
                Ok(V2Status::SequenceUsed)
            );
            assert!(writes.is_unsettled());
            assert_eq!(
                status(a.create_file(&mut sys, home, b"h", ANY)),
                PENDING,
                "no other write goes out"
            );
        }
        assert_eq!(sys.generation(), applied + 1, "nothing ran again");

        writes.abandon_unsettled();
        assert_eq!(
            status(a.create_file(&mut sys, home, b"h", ANY)),
            Ok(V2Status::SequenceUsed)
        );
        assert_eq!(status(a.create_file(&mut sys, home, b"h", ANY)), OK);
        assert_eq!(sys.generation(), applied + 2);
        assert_eq!(status(a.write_at(&mut sys, file, 0, b"data", ANY)), OK);
        assert_eq!(sys.generation(), applied + 3, "a new write");
        assert_eq!(sys.writes(), [2, 2, 2, 4, 5]);
    }
}

/// The same, with the abandoned call itself as the next write: it is not the latest recorded one,
/// so it is answered `SequenceUsed` and not with its outcome, and the call after that is a new
/// write.
#[test]
fn an_abandoned_write_behind_another_counters_does_not_get_its_outcome() {
    let (mut sys, home, work) = start();
    let (mut a, mut b) = (buffer(&mut sys), buffer(&mut sys));
    let (writes, other) = (WriteCounter::new(), WriteCounter::new());
    let mut a = StorageV2::with_write_counter(HOME, &mut a, 0, SLICE, &writes).unwrap();
    let mut b = StorageV2::with_write_counter(WORK, &mut b, 0, SLICE, &other).unwrap();
    sys.fate = Some(Fate::AnswerLost);
    assert!(a.create_temporary(&mut sys, home).is_err());
    assert_eq!(
        status(b.create_file(&mut sys, work, b"g", ANY)),
        Ok(V2Status::SequenceUsed)
    );
    assert_eq!(status(b.create_file(&mut sys, work, b"g", ANY)), OK);
    let generation = sys.generation();
    writes.abandon_unsettled();
    assert_eq!(
        status(a.create_temporary(&mut sys, home)),
        Ok(V2Status::SequenceUsed)
    );
    assert!(!writes.is_unsettled());
    assert_eq!(sys.generation(), generation, "nothing ran");
    made(a.create_temporary(&mut sys, home));
    assert_eq!(sys.generation(), generation + 1, "a second one");
    assert_eq!(sys.writes(), [1, 1, 2, 1, 3]);
}

/// Another counter's write under the unsettled one's own number. A different one is proof that
/// the unsettled one did not run, and it goes out again as a new write; an identical one gives
/// the re-send its outcome. Either way the write ran once.
#[test]
fn a_number_another_counter_took_settles_the_resend() {
    for identical in [true, false] {
        let (mut sys, home, _) = start();
        let (mut a, mut b) = (buffer(&mut sys), buffer(&mut sys));
        let (writes, other) = (WriteCounter::new(), WriteCounter::new());
        let mut a = StorageV2::with_write_counter(HOME, &mut a, 0, SLICE, &writes).unwrap();
        let mut b = StorageV2::with_write_counter(HOME, &mut b, 0, SLICE, &other).unwrap();
        let file = made(a.create_file(&mut sys, home, b"f", ANY));
        // The second counter's first write is the recorded one: it gets the old outcome.
        let before = sys.generation();
        assert_eq!(made(b.create_file(&mut sys, home, b"f", ANY)), file);
        assert_eq!(sys.generation(), before, "nothing ran");
        sys.fail_next_commit(false);
        assert_eq!(
            status(a.write_at(&mut sys, file, 0, b"data", ANY)),
            Ok(V2Status::UnknownOutcome)
        );
        assert_eq!(sys.generation(), before, "it was not applied");
        let data: &[u8] = if identical { b"data" } else { b"else" };
        assert_eq!(status(b.write_at(&mut sys, file, 0, data, ANY)), OK);
        assert_eq!(sys.generation(), before + 1);
        sys.writes();

        let resent = status(a.write_at(&mut sys, file, 0, b"data", ANY));
        assert!(!writes.is_unsettled());
        assert_eq!(sys.generation(), before + 1, "nothing ran");
        if identical {
            assert_eq!(resent, OK);
            assert_eq!(sys.writes(), [2]);
        } else {
            assert_eq!(resent, Ok(V2Status::SequenceUsed));
            assert_eq!(status(a.write_at(&mut sys, file, 0, b"data", ANY)), OK);
            assert_eq!(sys.generation(), before + 2);
            assert_eq!(sys.writes(), [2, 3]);
        }
        assert_eq!(a.read_at(&mut sys, file, 0, 16).unwrap().output, b"data");
    }
}

/// A re-send through a slice with no room for the record is answered `TooLarge` with the
/// generation that recorded the write: it was applied and is settled, and its record is lost. One
/// with just enough room gets the record.
#[test]
fn a_resend_needs_room_for_the_record() {
    let room = V2_COMPLETION_BYTES + V2_RECORD_FIXED_BYTES + b"temporary".len();
    for (capacity, fits) in [(40, false), (room - 1, false), (room, true)] {
        let (mut sys, home, _) = start();
        let (mut large, mut small) = (buffer(&mut sys), buffer(&mut sys));
        let writes = WriteCounter::new();
        let mut large = StorageV2::with_write_counter(HOME, &mut large, 0, SLICE, &writes).unwrap();
        let mut small =
            StorageV2::with_write_counter(HOME, &mut small, 0, capacity, &writes).unwrap();
        sys.fate = Some(Fate::AnswerLost);
        assert!(large.create_temporary(&mut sys, home).is_err());
        let applied = sys.generation();
        if fits {
            made(small.create_temporary(&mut sys, home));
        } else {
            let reply = small.create_temporary(&mut sys, home).unwrap();
            assert_eq!(reply.status, V2Status::TooLarge);
            assert_eq!(reply.generation, applied, "the write that was applied");
        }
        assert!(!writes.is_unsettled());
        assert_eq!(sys.generation(), applied, "nothing ran");
        // Settled: the call made again is another temporary.
        made(large.create_temporary(&mut sys, home));
        assert_eq!(sys.generation(), applied + 1);
        assert_eq!(sys.writes(), [1, 1, 2]);
    }
}

/// The first of the other programs' sessions; a session's holder is its number too.
const OTHERS: u64 = 1000;

/// Other programs' sessions fill the service's writer table. Each asks for a name no create takes,
/// so none has a record.
fn fill_writer_table(sys: &mut Kernel, home: V2Target) {
    for session in OTHERS..OTHERS + MAX_SESSIONS as u64 {
        let header = V2Header {
            sequence: 1,
            object_id: home.id,
            epoch: home.epoch,
            input_len: 3,
            ..V2Header::new(V2Op::CreateFile)
        };
        let attested = Attested {
            holder: session,
            session,
            capability: HOME,
            rights: 0,
            capacity: SLICE as u64,
            epoch: 0,
        };
        let mut out = [0; SLICE];
        sys.service
            .serve(&V2Request { header, attested }, b"a/b", &mut out);
    }
    assert_eq!(sys.service.writer_bindings(), MAX_SESSIONS);
}

/// P10d: a first write refused with `TooManySessions` keeps its number, and no other write waits
/// for it.
#[test]
fn a_write_refused_for_too_many_sessions_keeps_its_number() {
    let (mut sys, home, _) = start();
    let mut slice = buffer(&mut sys);
    let writes = WriteCounter::new();
    let mut client = StorageV2::with_write_counter(HOME, &mut slice, 0, SLICE, &writes).unwrap();
    fill_writer_table(&mut sys, home);
    let before = sys.generation();
    for name in [b"a", b"b"] {
        assert_eq!(
            status(client.create_file(&mut sys, home, name, ANY)),
            Ok(V2Status::TooManySessions)
        );
        assert!(!writes.is_unsettled());
    }
    assert_eq!(sys.generation(), before, "nothing ran");
    sys.service.session_ended(OTHERS, OTHERS);
    assert_eq!(status(client.create_file(&mut sys, home, b"b", ANY)), OK);
    assert_eq!(status(client.create_file(&mut sys, home, b"a", ANY)), OK);
    assert_eq!(sys.writes(), [1, 1, 1, 2]);
}

/// P10d: a write of unknown outcome, sent again to a restarted service whose writer table is full.
/// If it was recorded it gets its outcome (#761). If not, `TooManySessions` leaves it unsettled, and
/// it runs once when a session has ended.
#[test]
fn a_resend_with_too_many_sessions_gets_its_record_or_stays_unsettled() {
    for recorded in [true, false] {
        let (mut sys, home, _) = start();
        let mut slice = buffer(&mut sys);
        let writes = WriteCounter::new();
        let mut client =
            StorageV2::with_write_counter(HOME, &mut slice, 0, SLICE, &writes).unwrap();
        let before = sys.generation();
        sys.fail_next_commit(recorded);
        assert_eq!(
            status(client.create_file(&mut sys, home, b"f", ANY)),
            Ok(V2Status::UnknownOutcome)
        );
        sys.restart();
        fill_writer_table(&mut sys, home);
        if !recorded {
            assert_eq!(
                status(client.create_file(&mut sys, home, b"f", ANY)),
                Ok(V2Status::TooManySessions)
            );
            assert!(writes.is_unsettled());
            assert_eq!(
                status(client.create_file(&mut sys, home, b"g", ANY)),
                PENDING
            );
            assert_eq!(sys.generation(), before, "nothing ran");
            sys.service.session_ended(OTHERS, OTHERS);
        }
        made(client.create_file(&mut sys, home, b"f", ANY));
        assert!(!writes.is_unsettled());
        assert_eq!(sys.generation(), before + 1, "it ran once");
    }
}

/// #551: a save and a move over a file whose answers are lost, through the client. Made again, each
/// gets its recorded outcome, a success or a refusal, which settles it, also from a restarted
/// service; and the revision of each answer is the one the next replace names.
#[test]
fn a_replace_whose_answer_is_lost_is_settled_by_its_resend() {
    let (mut sys, home, _) = start();
    let mut slice = buffer(&mut sys);
    let writes = WriteCounter::new();
    let mut client = StorageV2::with_write_counter(HOME, &mut slice, 0, SLICE, &writes).unwrap();
    let revision = |reply: Result<V2Reply<'_>, Error>| {
        let reply = reply.unwrap();
        assert_eq!(reply.status, V2Status::Ok);
        V2Record::decode(reply.output).unwrap().0.revision
    };
    let doc = revision(client.create_file(&mut sys, home, b"doc", ANY));
    let temporary = made(client.create_temporary(&mut sys, home));
    assert_eq!(
        status(client.write_at(&mut sys, temporary, 0, b"saved", ANY)),
        OK
    );
    for (replaced, wanted) in [(doc - 1, V2Status::Conflict), (doc, V2Status::Ok)] {
        sys.fate = Some(Fate::AnswerLost);
        assert!(client
            .link(&mut sys, temporary, home.id, b"doc", replaced)
            .is_err());
        assert!(writes.is_unsettled());
        sys.restart();
        let before = sys.generation();
        assert_eq!(
            status(client.link(&mut sys, temporary, home.id, b"doc", replaced)),
            Ok(wanted)
        );
        assert!(!writes.is_unsettled());
        assert_eq!(sys.generation(), before, "nothing ran again");
    }
    let doc = revision(client.lookup(&mut sys, home, b"doc"));

    let other = made(client.create_file(&mut sys, home, b"other", ANY));
    for (replaced, wanted) in [(doc - 1, V2Status::Conflict), (doc, V2Status::Ok)] {
        sys.fate = Some(Fate::AnswerLost);
        assert!(client
            .rename_replacing(&mut sys, home, b"other", home, b"doc", replaced, ANY)
            .is_err());
        assert!(writes.is_unsettled());
        let before = sys.generation();
        assert_eq!(
            status(client.rename_replacing(&mut sys, home, b"other", home, b"doc", replaced, ANY)),
            Ok(wanted)
        );
        assert!(!writes.is_unsettled());
        assert_eq!(sys.generation(), before, "nothing ran again");
    }
    assert_eq!(made(client.lookup(&mut sys, home, b"doc")), other);
    assert_eq!(
        status(client.lookup(&mut sys, home, b"other")),
        Ok(V2Status::NotFound)
    );
}
