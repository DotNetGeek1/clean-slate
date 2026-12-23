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
    V2Header, V2Op, V2Record, V2Status, OBJECT_SUBOP_SUBMIT_V2, V2_HEADER_BYTES,
    V2_NO_REVISION_CHECK,
};
use clean_slate_native_abi::{
    SHARED_BUFFER_SUBOP_ALLOCATE, SHARED_BUFFER_SUBOP_MAP, SYSCALL_NR_SHARED_BUFFER,
};
use clean_slate_runtime::buffer::SharedBuffer;
use clean_slate_runtime::storage::{StorageV2, V2Reply, V2Target, WriteCounter};
use clean_slate_runtime::{Error, Syscalls};
use clean_slate_store::slatefs::{
    commit_objects, format, DatasetClass, MountOptions, ObjectInfo, ObjectKind, Scope, Volume,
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
}

/// The kernel's side of one client process (one session) with the real service behind it.
struct Kernel {
    device: FaultDevice,
    service: SlateService<FaultDevice, Scopes>,
    scopes: Scopes,
    /// The process's shared buffers; a buffer's handle is its index plus 1.
    buffers: Vec<Vec<u8>>,
    /// The answer the poll returns: the bytes written, or a status.
    done: Option<u64>,
    fate: Option<Fate>,
    /// Each request the service was given.
    served: Vec<(V2Op, u64)>,
}

impl Kernel {
    fn serve(&mut self, handle: u64, header: V2Header, buffer: u64, capacity: usize) -> u64 {
        let start = header.buffer_offset as usize;
        let slice = &mut self.buffers[buffer as usize - 1][start..start + capacity];
        let input = slice[..header.copy_in_len() as usize].to_vec();
        let attested = Attested {
            holder: 40,
            session: 7,
            capability: handle,
            rights: 0,
            capacity: capacity as u64,
            epoch: 0,
        };
        self.served.push((header.op, header.sequence));
        self.service
            .serve(&V2Request { header, attested }, &input, slice) as u64
    }

    /// The service restarts in the same boot.
    fn restart(&mut self) {
        let epoch = self.service.boot_epoch();
        self.service = SlateService::start(self.device.clone(), Some(epoch), self.scopes.clone());
        let notices = self.service.take_notices();
        assert!(self.service.is_serving(), "{notices:?}");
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
                let written = self.serve(args[1], header, args[4], args[5] as usize);
                self.done = Some(match fate {
                    Some(Fate::AnswerLost) => STATUS_EIO,
                    _ => written,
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
        service,
        scopes,
        buffers: Vec::new(),
        done: None,
        fate: None,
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

/// A capability that stops reaching its folder answers `NotFound` before the service looks for
/// a record, so a re-send can be told its number is free when it was recorded. The next write is
/// then refused `SequenceUsed` and does not run; the same call after that is the next number.
#[test]
fn a_number_wrongly_thought_free_never_runs_a_second_write() {
    let (mut sys, home, work) = start();
    let (mut a, mut b) = (buffer(&mut sys), buffer(&mut sys));
    let writes = WriteCounter::new();
    let mut a = StorageV2::with_write_counter(HOME, &mut a, 0, SLICE, &writes).unwrap();
    let mut b = StorageV2::with_write_counter(WORK, &mut b, 0, SLICE, &writes).unwrap();
    sys.fate = Some(Fate::AnswerLost);
    assert!(a.create_file(&mut sys, home, b"f", ANY).is_err());
    let generation = sys.generation();
    sys.scopes.0.borrow_mut().remove(&HOME);
    assert_eq!(
        status(a.create_file(&mut sys, home, b"f", ANY)),
        Ok(V2Status::NotFound)
    );
    assert!(!writes.is_unsettled());
    assert_eq!(
        status(b.create_file(&mut sys, work, b"g", ANY)),
        Ok(V2Status::SequenceUsed)
    );
    assert_eq!(sys.generation(), generation, "nothing ran");
    assert_eq!(status(b.create_file(&mut sys, work, b"g", ANY)), OK);
    assert_eq!(sys.writes(), [1, 1, 1, 2]);
}
