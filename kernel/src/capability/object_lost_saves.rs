//! #826, joined host tests: the programs' own saves, with the storage service crashing at each of
//! their requests. Real: the save code of Documents, the native shell, Settings, the audit
//! service and `runtime::storage`; the kernel's queue, its hand-over and the teardown hook; the
//! storage service's request handling on the v4 store. A crash leaves the durable bytes alone.
//! Not here: the capability checks, the syscall entry and the service's own loop.
//!
//! What is checked for every save: a program that is told "saved" has every byte on the disk, one
//! more reboot later; one that is told of an error finds its old bytes whole, or the new ones
//! when only the answer was lost; and saving again works. Old bytes are `o`, new ones `n`.

use super::*;

use std::boxed::Box;
use std::format;
use std::string::{String, ToString};
use std::vec::Vec;

use clean_slate_block::fake::FakeBlockDevice;
use clean_slate_block::fault::{FaultAction, FaultInjectingBlockDevice, FaultPlan, FaultTrigger};
use clean_slate_block::{BlockDeviceId, BlockGeometry, BlockIoError, BlockTransportError};
use clean_slate_capability::syscall_abi::SYSCALL_NR_CAP_DELEGATE;
use clean_slate_documents::store::{DocStore, Store, SAVE_TEMP, SAVE_UNCONFIRMED};
use clean_slate_native_abi::clock::SYSCALL_NR_CLOCK;
use clean_slate_native_abi::directory::{
    app_state_directory_id, DOCUMENTS_DIRECTORY_ID, HOME_DIRECTORY_ID,
};
use clean_slate_native_abi::ledger::{ClearNamesRequest, ClearScope};
use clean_slate_native_abi::status::STATUS_EIO;
use clean_slate_native_abi::{
    SharedBufferId, SHARED_BUFFER_SUBOP_ALLOCATE, SHARED_BUFFER_SUBOP_MAP,
    SHARED_BUFFER_SUBOP_RELEASE, SHARED_BUFFER_SUBOP_UNMAP, SYSCALL_NR_SHARED_BUFFER,
};
use clean_slate_nsh::Shell;
use clean_slate_runtime::picker::PickedFile;
use clean_slate_runtime::storage::{Directory, Folder, Object};
use clean_slate_runtime::{Error, Syscalls};
use clean_slate_service_fixtures::STORAGE_SERVICE_LIVE_BYTES_BUDGET;
use clean_slate_settings::store::{StateDir, StateWrite};
use clean_slate_store::access::AccessLedger;
use clean_slate_store::home_migration::start;
use clean_slate_store::service::serve_recorded;
use clean_slate_store::ObjectStore;
use clean_slate_supervisor::audit_store::AuditStore;
use clean_slate_supervisor::ledger::LedgerIndex;
use clean_slate_supervisor::ledger_store::{serve_clear, LedgerStore};

use crate::capability::revoke_for_resource;
use crate::mm::shared_buffer::object_io::{
    allocate_for_test, for_each_chunk, pin_for_holder, test_frames,
};
use crate::mm::shared_buffer::{drain_pending, ArenaFrames};

/// #828: `cp`, `>`, `>>` and Settings replace a file whole or keep it.
#[path = "object_whole_saves.rs"]
mod whole;

const CLIENT: HolderId = HolderId(8_401);
const OTHER: HolderId = HolderId(8_402);
/// The one who looks at the disk afterwards.
const READER: HolderId = HolderId(8_403);
/// The Documents row (`DOCUMENTS_SERVICE_ID`), so its save file is its own.
const APP: u64 = 0x5305;
const HOME: Folder = Folder::new(HOME_DIRECTORY_ID, HOME_DIRECTORY_ID);
const DOCUMENTS: Directory = Directory::new(DOCUMENTS_DIRECTORY_ID, DOCUMENTS_DIRECTORY_ID);
const DOCUMENTS_FOLDER: Folder = Folder::new(DOCUMENTS_DIRECTORY_ID, DOCUMENTS_DIRECTORY_ID);
const STATE_ID: u64 = app_state_directory_id(0x5305);
const STATE: Directory = Directory::new(STATE_ID, STATE_ID);
const AUDIT_ID: u64 = 0x004F_0000;
const AUDIT: Directory = Directory::new(AUDIT_ID, AUDIT_ID);

type Disk = FaultInjectingBlockDevice;

/// Where in a request's life the storage service crashes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum When {
    /// Before the request was sent: the service had nothing to do.
    Idle,
    /// It had taken the request, and done nothing of it.
    Before,
    /// It had carried the request out, and not answered.
    After,
}

const WHENS: [When; 3] = [When::Idle, When::Before, When::After];

/// A program's shared buffer. The bytes it sees are copied into the kernel's at each request.
struct Buffer {
    handle: u64,
    id: SharedBufferId,
    bytes: Vec<u8>,
}

/// The storage service that runs, on its disk.
struct Machine {
    store: Option<ObjectStore<Disk>>,
    service: HolderId,
    /// The ops [`CLIENT`] sent since [`Self::arm`].
    ops: Vec<u64>,
    crashes: Vec<(usize, When)>,
    /// [`OTHER`] commits before this request of [`CLIENT`]'s.
    other_commits: Option<usize>,
    /// [`OTHER`], another shell, runs a line before this request of [`CLIENT`]'s.
    other_line: Option<(usize, String)>,
    buffers: Vec<Buffer>,
    frames: Option<ArenaFrames>,
}

fn launch(service: HolderId) {
    let role = ResourceRef::object(OBJECT_SERVICE_ROLE_ID);
    revoke_for_resource(role);
    grant_root(service, role, Rights::INSPECT).expect("role");
}

/// What the teardown hook `ObjectQueues` runs for a process that ends.
fn ends(holder: HolderId) {
    recover_object_queue_for_service_holder_exit(holder);
    reclaim_object_requests_for_holder(holder);
}

fn mounted(disk: &Disk) -> ObjectStore<Disk> {
    let disk = disk.rebooted_from_durable().unwrap();
    start(ObjectStore::mount(disk).unwrap()).unwrap().0
}

impl Machine {
    fn empty() -> Self {
        Self::with_blocks(512)
    }

    fn with_blocks(blocks: u64) -> Self {
        let geometry = BlockGeometry::new(BlockDeviceId::new(26), 512, blocks, 8, false).unwrap();
        let disk = Disk::new(FakeBlockDevice::new(geometry).unwrap());
        Self::boot(start(ObjectStore::format(disk).unwrap()).unwrap().0)
    }

    /// The system starts on `store`'s disk: no program of before is left.
    fn boot(store: ObjectStore<Disk>) -> Self {
        *queue_mut() = ObjectRequestQueue::new();
        let service = HolderId(8_500);
        launch(service);
        Self {
            store: Some(store),
            service,
            ops: Vec::new(),
            crashes: Vec::new(),
            other_commits: None,
            other_line: None,
            buffers: Vec::new(),
            frames: None,
        }
    }

    /// A machine whose disk is as `setup` left it, for many runs.
    fn disk(setup: impl Fn(&mut Self)) -> Disk {
        Self::empty().left_by(setup)
    }

    fn left_by(self, setup: impl Fn(&mut Self)) -> Disk {
        let mut machine = self;
        setup(&mut machine);
        // What the setup staged is durable: a save starts from a clean store.
        machine.store.as_mut().unwrap().commit().unwrap();
        machine.store.unwrap().into_inner()
    }

    fn from(disk: &Disk) -> Self {
        Self::boot(mounted(disk))
    }

    fn arm(&mut self, crashes: &[(usize, When)]) {
        self.ops.clear();
        self.crashes = crashes.to_vec();
    }

    /// The storage service crashes and init starts it again.
    fn crash(&mut self) {
        let disk = self.store.take().unwrap().into_inner();
        ends(self.service);
        self.service = HolderId(self.service.0 + 1);
        launch(self.service);
        self.store = Some(mounted(&disk));
    }

    /// The service does everything asked of it, and crashes at its first request if `when`.
    fn serve(&mut self, mut when: Option<When>) {
        loop {
            let next = session::service_next_for(self.service, 0).unwrap();
            let Some(session::ServiceNext::Request(request, buffer)) = next else {
                assert!(next.is_none());
                return;
            };
            let when = when.take();
            if when == Some(When::Before) {
                self.crash();
                continue;
            }
            let mut moved = Vec::new();
            if let Some(buffer) = buffer {
                let add = |_, chunk: &mut [u8]| {
                    moved.extend_from_slice(chunk);
                    Ok(())
                };
                for_each_chunk(buffer.buffer, buffer.buffer_offset, buffer.len, add).unwrap();
            }
            let payload: &[u8] = match request.op {
                OBJECT_OP_READ_AT => &[],
                _ if buffer.is_some() => &moved,
                _ => &request.payload[..request.len as usize],
            };
            let (status, read) = serve_recorded(
                self.store.as_mut().unwrap(),
                &mut AccessLedger::new(),
                &request,
                payload,
                STORAGE_SERVICE_LIVE_BYTES_BUDGET,
                0,
                |_, _, _| {},
                |_| {},
                |_, _, _| true,
            );
            if when == Some(When::After) {
                self.crash();
                continue;
            }
            if let Some(buffer) = buffer {
                assert_eq!(
                    complete_staged(request.request_id, status, request.op, buffer, 0, 0),
                    0
                );
                continue;
            }
            queue_mut()
                .service_complete(request.request_id, status, read.as_deref().unwrap_or(&[]))
                .unwrap();
        }
    }

    fn submit(&mut self, client: HolderId, handle: u64, descriptor: &[u8]) -> u64 {
        let submit = ObjectSubmitAt::decode(descriptor).unwrap();
        let mut payload = [0u8; OBJECT_MAX_PAYLOAD_BYTES];
        let len = submit.payload_len();
        if len > 0 {
            // SAFETY: the program's own bytes, alive for the call.
            payload[..len].copy_from_slice(unsafe {
                core::slice::from_raw_parts(submit.data as *const u8, len)
            });
        }
        let mut when = None;
        if client == CLIENT {
            let at = self.ops.len();
            self.ops.push(submit.op);
            if self.other_commits == Some(at) {
                HOME.commit(&mut self.other()).unwrap();
            }
            if let Some((_, other)) = self.other_line.take_if(|(before, _)| *before == at) {
                line(&mut self.other(), &other).unwrap();
            }
            when = self.crashes.iter().find(|crash| crash.0 == at).map(|c| c.1);
        }
        if when == Some(When::Idle) {
            self.crash();
            when = None;
        }
        let id = if submit.buffer == 0 {
            queue_mut()
                .submit_native_at(
                    client,
                    submit.op,
                    submit.object_id,
                    0,
                    submit.offset,
                    &payload[..queued_len(&submit)],
                )
                .unwrap()
        } else {
            self.pinned(client, &submit);
            super::submit_staged(client, &submit, 0)
        };
        // Each handle here is its directory's id.
        queue_mut().set_origin(id, APP, handle);
        self.serve(when);
        id
    }

    /// What the program `client` has in the buffer of `submit` is in the kernel's.
    fn pinned(&mut self, client: HolderId, submit: &ObjectSubmitAt) {
        assert_eq!(submit.op, OBJECT_OP_WRITE_AT);
        let mut buffers = self.buffers.iter();
        let buffer = buffers.find(|buffer| buffer.handle == submit.buffer);
        let Buffer { handle, id, bytes } = buffer.unwrap();
        let (from, len) = (submit.buffer_offset, submit.len);
        let pinned = pin_for_holder(client, *handle, Rights::READ, from, len);
        assert_eq!(pinned, Ok(*id));
        for_each_chunk(*id, from, len, |at, chunk| {
            let at = (from + at) as usize;
            chunk.copy_from_slice(&bytes[at..at + chunk.len()]);
            Ok(())
        })
        .unwrap();
        object_io::unpin(*id);
    }

    /// `SHARED_BUFFER` of the program `pid`.
    fn buffer_call(&mut self, pid: HolderId, args: [u64; 6]) -> u64 {
        let frames = self.frames.get_or_insert_with(|| test_frames(64));
        let at = |buffers: &[Buffer]| buffers.iter().position(|b| b.handle == args[1]).unwrap();
        match args[0] {
            SHARED_BUFFER_SUBOP_ALLOCATE => {
                let (id, root) = allocate_for_test(pid.0, args[2], frames);
                let (handle, bytes) = (root.encode(), std::vec![0; args[2] as usize]);
                self.buffers.push(Buffer { handle, id, bytes });
                handle
            }
            SHARED_BUFFER_SUBOP_MAP => {
                let at = at(&self.buffers);
                self.buffers[at].bytes.as_mut_ptr() as u64
            }
            SHARED_BUFFER_SUBOP_UNMAP => 0,
            SHARED_BUFFER_SUBOP_RELEASE => {
                let buffer = self.buffers.remove(at(&self.buffers));
                revoke_for_resource(buffer.id.resource_ref());
                drain_pending(frames);
                0
            }
            other => panic!("{other}"),
        }
    }

    fn client(&mut self) -> Process<'_> {
        Process::new(self, CLIENT)
    }

    fn other(&mut self) -> Process<'_> {
        Process::new(self, OTHER)
    }

    /// The machine is rebooted: what `look` sees is durable.
    fn durable(mut self, look: impl Fn(&mut Process<'_>) -> String) -> String {
        self.crashes.clear();
        self.crash();
        look(&mut Process::new(&mut self, READER))
    }
}

/// A program's system calls.
struct Process<'a> {
    machine: &'a mut Machine,
    pid: HolderId,
    /// It ends after this many more requests: those after them are never sent.
    left: Option<usize>,
}

impl<'a> Process<'a> {
    fn new(machine: &'a mut Machine, pid: HolderId) -> Self {
        Self {
            machine,
            pid,
            left: None,
        }
    }
}

impl Syscalls for Process<'_> {
    fn syscall(&mut self, nr: u64, args: [u64; 6]) -> u64 {
        match (nr, args[0]) {
            (SYSCALL_NR_CLOCK, _) => 1,
            (SYSCALL_NR_SHARED_BUFFER, _) => self.machine.buffer_call(self.pid, args),
            // Its own table, for `verified_file`: the picked file's handle is home's here.
            (SYSCALL_NR_CAP_DELEGATE, _) => {
                let class = u64::from(ResourceClass::PersistentObject.as_u8());
                let rights = Rights::READ.union(Rights::WRITE);
                let row = [HOME_DIRECTORY_ID, class, u64::from(rights.bits()), 1];
                // SAFETY: the caller passes four live words.
                unsafe { *(args[2] as *mut [u64; 4]) = row };
                args[1] + 1
            }
            (SYSCALL_NR_CAP_OBJECT, OBJECT_SUBOP_SUBMIT_AT) => {
                if let Some(left) = &mut self.left {
                    if *left == 0 {
                        return STATUS_EIO;
                    }
                    *left -= 1;
                }
                // SAFETY: the descriptor the runtime encoded, alive for the call.
                let bytes = unsafe {
                    core::slice::from_raw_parts(args[2] as *const u8, OBJECT_SUBMIT_AT_BYTES)
                };
                self.machine.submit(self.pid, args[1], bytes)
            }
            (SYSCALL_NR_CAP_OBJECT, OBJECT_SUBOP_POLL) => {
                let mut out = [0u8; OBJECT_MAX_PAYLOAD_BYTES];
                let room = args[2] as usize;
                match queue_mut().poll(self.pid, args[1], &mut out[..room]) {
                    Ok(read) => {
                        assert_ne!(read, OBJECT_STATUS_PENDING, "answered by now");
                        if room > 0 {
                            // SAFETY: the program's own buffer of `room` bytes.
                            unsafe {
                                core::ptr::copy_nonoverlapping(
                                    out.as_ptr(),
                                    args[3] as *mut u8,
                                    read as usize,
                                );
                            }
                        }
                        read
                    }
                    Err(error) => error.syscall_status(),
                }
            }
            other => panic!("{other:?}"),
        }
    }
}

impl Syscalls for &mut Process<'_> {
    fn syscall(&mut self, nr: u64, args: [u64; 6]) -> u64 {
        (**self).syscall(nr, args)
    }
}

fn bytes(byte: u8, len: usize) -> Vec<u8> {
    std::vec![byte; len]
}

/// Run lengths: `512x0 788xn`.
fn shape(bytes: &[u8]) -> String {
    let runs: Vec<String> = bytes
        .chunk_by(|a, b| a == b)
        .map(|run| {
            let byte = if run[0] == 0 { '0' } else { run[0] as char };
            format!("{}x{byte}", run.len())
        })
        .collect();
    runs.join(" ")
}

fn read_all(sys: &mut Process<'_>, object: Object) -> String {
    let mut out = [0u8; 4096];
    match object.read_at(sys, 0, &mut out) {
        Ok(read) => shape(&out[..read]),
        Err(error) => format!("{error:?}"),
    }
}

fn holds(sys: &mut Process<'_>, folder: Folder, name: &[u8]) -> String {
    match folder.lookup(sys, name) {
        Ok(record) => read_all(sys, folder.file(&record)),
        Err(_) => "no file".to_string(),
    }
}

fn seed(sys: &mut Process<'_>, folder: Folder, name: &[u8], data: &[u8]) {
    let file = folder.create_file(sys, name).unwrap();
    folder.file(&file).write_at(sys, 0, data).unwrap();
    folder.commit(sys).unwrap();
}

/// What the program tells the person: saved, or what went wrong.
type Told = Result<(), String>;

fn told<T>(result: Result<T, Error>) -> Told {
    result.map(drop).map_err(|error| format!("{error:?}"))
}

/// What a program does to save.
type SaveFn<'a> = &'a dyn Fn(&mut Process<'_>) -> Told;

/// One save of one program.
struct Save<'a> {
    case: String,
    setup: &'a dyn Fn(&mut Process<'_>),
    save: SaveFn<'a>,
    look: &'a dyn Fn(&mut Process<'_>) -> String,
    /// The save may be made again after it is done (not a rename: its source is gone).
    again: bool,
}

/// A [`Save`], what the disk holds before it and after it, and its requests.
struct Known<'a> {
    save: Save<'a>,
    disk: Disk,
    old: String,
    new: String,
    ops: Vec<u64>,
}

impl<'a> Known<'a> {
    fn of(save: Save<'a>) -> Self {
        let disk = Machine::disk(|machine| (save.setup)(&mut machine.client()));
        let old = Machine::from(&disk).durable(save.look);
        let mut machine = Machine::from(&disk);
        assert_eq!((save.save)(&mut machine.client()), Ok(()), "{}", save.case);
        let ops = machine.ops.clone();
        let new = machine.durable(save.look);
        assert_ne!(old, new, "{}", save.case);
        Self {
            save,
            disk,
            old,
            new,
            ops,
        }
    }

    /// The save with `crashes`: what was said, and what is durable.
    fn run(&self, crashes: &[(usize, When)], other_commits: Option<usize>) -> (Told, String) {
        let mut machine = Machine::from(&self.disk);
        machine.arm(crashes);
        machine.other_commits = other_commits;
        let told = (self.save.save)(&mut machine.client());
        (told, machine.durable(self.save.look))
    }

    /// "Saved" only with every byte there; after an error the old bytes are whole, or the new.
    fn judge(&self, crashes: &[(usize, When)], (told, file): &(Told, String)) {
        let what = format!(
            "{} {:?} {crashes:?}: {told:?} {file}",
            self.save.case, self.ops
        );
        match told {
            Ok(()) => assert_eq!(file, &self.new, "{what}"),
            Err(_) => assert!(
                file == &self.old
                    || (file == &self.new && crashes.iter().any(|c| c.1 == When::After)),
                "{what}"
            ),
        }
    }

    /// Whether something is staged when request `at` is sent.
    fn staged_before(&self, at: usize) -> bool {
        let changes = self.ops[..at]
            .iter()
            .rev()
            .copied()
            .filter_map(lost::change_of);
        changes.clone().next() == Some(lost::Change::Stages)
    }
}

/// `save`, with one crash at each of its requests, and then once more.
fn sweep(save: Save<'_>) {
    let known = Known::of(save);
    let mut refused = 0;
    for at in 0..known.ops.len() {
        for when in WHENS {
            let crashes = [(at, when)];
            let seen = known.run(&crashes, None);
            known.judge(&crashes, &seen);
            if when == When::Idle {
                // Nothing was lost, nothing is refused; something was, it is always said.
                let case = &known.save.case;
                let lost = known.staged_before(at);
                assert_eq!(seen.0.is_err(), lost, "{case} {at}: {seen:?}");
                refused += usize::from(lost);
            }
            if !known.save.again {
                continue;
            }
            let mut machine = Machine::from(&known.disk);
            machine.arm(&crashes);
            let _ = (known.save.save)(&mut machine.client());
            machine.arm(&[]);
            let again = (known.save.save)(&mut machine.client());
            let case = &known.save.case;
            assert_eq!(again, Ok(()), "{case} {crashes:?}: saving again");
            assert_eq!(machine.durable(known.save.look), known.new, "{case}");
        }
    }
    let staged = known.ops.iter().any(|op| STAGING.contains(op));
    assert_eq!(refused > 0, staged, "{}", known.save.case);
}

const STAGING: [u64; 2] = [OBJECT_OP_WRITE_AT, OBJECT_OP_TRUNCATE];

fn note(sys: &mut Process<'_>) -> String {
    holds(sys, DOCUMENTS_FOLDER, b"note")
}

fn with_note(sys: &mut Process<'_>) {
    seed(sys, DOCUMENTS_FOLDER, b"note", &bytes(b'o', 700));
}

fn save_note(sys: &mut Process<'_>, len: usize) -> Told {
    told(DocStore::new(sys, DOCUMENTS).write(b"note", &bytes(b'n', len)))
}

/// One line of the native shell, and what it says when it fails.
fn line(sys: &mut Process<'_>, line: &str) -> Told {
    let mut shell = Shell::new(7);
    shell.state.home = Some(HOME);
    let mut out: Vec<u8> = Vec::new();
    match shell.run_line(line, sys, &mut out) {
        0 => Ok(()),
        _ => Err(String::from_utf8(out).unwrap().trim_end().to_string()),
    }
}

fn with_files(sys: &mut Process<'_>) {
    seed(sys, HOME, b"file", &bytes(b'o', 700));
    seed(sys, HOME, b"source", &bytes(b'n', 1300));
}

fn file_and_source(sys: &mut Process<'_>) -> String {
    let file = holds(sys, HOME, b"file");
    format!("{file}; {}", holds(sys, HOME, b"source"))
}

fn save_settings(sys: &mut Process<'_>, len: usize) -> Told {
    told(StateDir::new(sys, STATE).write(&bytes(b'n', len)))
}

fn settings(sys: &mut Process<'_>) -> String {
    match STATE.open(sys, clean_slate_settings::record::STATE_FILE) {
        Ok(entry) => format!("len {} {}", entry.len, read_all(sys, entry.object)),
        // A record made and never written counts as none, as Settings reads it.
        Err(_) => "len 0 ".to_string(),
    }
}

/// What the state directory's names reach.
fn names(sys: &mut Process<'_>) -> String {
    let table = STATE.table(sys).unwrap();
    let mut out = String::new();
    for name in ["last-open", "other"] {
        if table.find(name.as_bytes()).is_some() {
            let entry = STATE.open(sys, name.as_bytes()).unwrap();
            let held = read_all(sys, entry.object);
            out += &format!("{name} len {} {held}; ", entry.len);
        }
    }
    out
}

fn with_names(sys: &mut Process<'_>) {
    STATE.ensure(sys).unwrap();
    for (name, byte, len) in [(&b"last-open"[..], b'o', 40), (b"other", b'x', 20)] {
        STATE.replace(sys, name, &bytes(byte, len)).unwrap();
    }
}

#[test]
fn documents_saves_whole_or_says_so() {
    for len in [300, 1300] {
        sweep(Save {
            case: format!("documents {len}"),
            setup: &with_note,
            save: &|sys| save_note(sys, len),
            look: &note,
            again: true,
        });
    }
}

/// Storage crashed with the save's rename waiting or in service: Documents removes its temporary
/// file, whose text is gone. When the rename was done and only its answer was lost there is none,
/// and the save is not confirmed.
#[test]
fn documents_cleans_up_after_a_rename_that_storage_crashed_in() {
    let disk = Machine::disk(|machine| with_note(&mut machine.client()));
    let save = |crash: Option<(usize, When)>| {
        let mut machine = Machine::from(&disk);
        machine.arm(crash.as_slice());
        let result = DocStore::new(machine.client(), DOCUMENTS).write(b"note", &bytes(b'n', 1300));
        let ops = machine.ops.clone();
        let look = |sys: &mut Process<'_>| {
            let temp = holds(sys, DOCUMENTS_FOLDER, SAVE_TEMP);
            format!("{}; {temp}", note(sys))
        };
        (result, ops, machine.durable(look))
    };
    let (_, ops, _) = save(None);
    let rename = ops.iter().position(|op| *op == OBJECT_OP_RENAME).unwrap();
    for when in WHENS {
        let (result, _, files) = save(Some((rename, when)));
        let (error, left) = match when {
            When::Idle | When::Before => (Error::Failed(STATUS_EIO), "700xo; no file"),
            When::After => (SAVE_UNCONFIRMED, "1300xn; no file"),
        };
        assert_eq!((result, files.as_str()), (Err(error), left), "{when:?}");
    }
}

#[test]
fn the_documents_last_open_entry_is_kept_or_replaced_whole() {
    sweep(Save {
        case: "last-open".to_string(),
        setup: &with_names,
        save: &|sys| told(DocStore::new(sys, STATE).write(b"last-open", &bytes(b'n', 60))),
        look: &names,
        again: true,
    });
}

#[test]
fn the_shells_file_commands_are_whole_or_say_so() {
    let (long, short) = ("n".repeat(1300), "n".repeat(300));
    for (command, again) in [
        ("cp source file".to_string(), true),
        (format!("echo -n {long} > file"), true),
        (format!("echo -n {short} > file"), true),
        ("echo -n > file".to_string(), true),
        ("touch made".to_string(), true),
        // Once they are done, a second time is another thing.
        (format!("echo -n {long} >> file"), false),
        (format!("echo -n {short} >> file"), false),
        ("mv source file".to_string(), false),
        ("rm source".to_string(), false),
    ] {
        sweep(Save {
            case: command.chars().take(30).collect(),
            setup: &with_files,
            save: &|sys| line(sys, &command),
            look: &|sys| format!("{} {}", file_and_source(sys), holds(sys, HOME, b"made")),
            again,
        });
    }
}

#[test]
fn settings_saves_whole_or_says_so() {
    for (old, new) in [(Some(40), 60), (Some(60), 40), (None, 40)] {
        sweep(Save {
            case: format!("settings {old:?} {new}"),
            setup: &|sys| {
                STATE.ensure(sys).unwrap();
                if let Some(old) = old {
                    let mut state = StateDir::new(sys, STATE);
                    state.write(&bytes(b'o', old)).unwrap();
                }
            },
            save: &|sys| save_settings(sys, new),
            look: &settings,
            again: true,
        });
    }
}

#[test]
fn a_name_tables_changes_are_whole_or_say_so() {
    sweep(Save {
        case: "rename".to_string(),
        setup: &with_names,
        save: &|sys| told(STATE.rename(sys, b"other", b"last-open")),
        look: &names,
        again: false,
    });
    sweep(Save {
        case: "unlink".to_string(),
        setup: &with_names,
        save: &|sys| told(STATE.unlink(sys, b"last-open")),
        look: &names,
        again: false,
    });
    sweep(Save {
        case: "create".to_string(),
        setup: &|sys| {
            STATE.ensure(sys).unwrap();
        },
        save: &|sys| told(STATE.create(sys, b"last-open")),
        look: &names,
        again: false,
    });
}

/// Save copy, to a new empty file the person picked.
fn save_copy(sys: &mut Process<'_>) -> Told {
    let id = HOME.lookup(sys, b"copy").map_err(|e| format!("{e:?}"))?.id;
    let file = PickedFile::new(HOME_DIRECTORY_ID, id, true, b"copy").unwrap();
    told(DocStore::new(sys, DOCUMENTS).write_picked(&file, &bytes(b'n', 1300)))
}

fn with_copy(sys: &mut Process<'_>) {
    HOME.create_file(sys, b"copy").unwrap();
}

#[test]
fn a_save_copy_is_whole_or_says_so_and_leaves_the_file_empty() {
    sweep(Save {
        case: "save copy".to_string(),
        setup: &with_copy,
        save: &save_copy,
        look: &|sys| holds(sys, HOME, b"copy"),
        again: true,
    });
}

/// The requests of the shell's `app install` (`nsh::app`), in their order, each step stopping at
/// its first error: the claim, the mark, the package and the record. Its own code needs a whole
/// package.
#[test]
fn an_install_is_whole_or_says_so() {
    fn fill(sys: &mut Process<'_>, name: &[u8], data: &[u8]) -> Result<(), Error> {
        let record = match HOME.lookup(sys, name) {
            Ok(record) => record,
            Err(_) => HOME.create_file(sys, name)?,
        };
        let file = HOME.file(&record);
        file.write_at(sys, 0, data)?;
        file.truncate(sys, data.len() as u64)?;
        HOME.commit(sys)
    }
    fn install(sys: &mut Process<'_>) -> Told {
        told(
            HOME.create_file(sys, b"record")
                .and_then(|_| fill(sys, b"mark", &bytes(b'm', 16)))
                .and_then(|()| fill(sys, b"package", &bytes(b'n', 1300)))
                .and_then(|()| fill(sys, b"record", &bytes(b'r', 128))),
        )
    }
    let known = Known::of(Save {
        case: "install".to_string(),
        setup: &|_| {},
        save: &install,
        look: &|sys| holds(sys, HOME, b"record") + "; " + &holds(sys, HOME, b"package"),
        again: false,
    });
    for at in 0..known.ops.len() {
        for when in WHENS {
            let (told, files) = known.run(&[(at, when)], None);
            // An app is installed by its record: one that is not whole is refused as none.
            if told.is_ok() || files.starts_with("128xr") {
                assert_eq!(files, known.new, "{at} {when:?}: {told:?}");
            }
            if when == When::Idle {
                assert_eq!(told.is_err(), known.staged_before(at), "{at}");
            }
        }
    }
}

/// A second crash, at any later request: of the save, or of what follows its error.
#[test]
fn two_crashes_in_one_save_end_as_one_does() {
    let text = "n".repeat(1300);
    let cases: [(&str, SaveFn<'_>); 4] = [
        ("documents", &|sys| save_note(sys, 1300)),
        ("cp", &|sys| line(sys, "cp source file")),
        (">>", &|sys| line(sys, &format!("echo -n {text} >> file"))),
        ("settings", &|sys| save_settings(sys, 60)),
    ];
    for (case, save) in cases {
        let known = Known::of(Save {
            case: case.to_string(),
            setup: &|sys| {
                with_note(sys);
                with_files(sys);
                STATE.ensure(sys).unwrap();
                let mut state = StateDir::new(sys, STATE);
                state.write(&bytes(b'o', 40)).unwrap();
            },
            save,
            look: &|sys| {
                let other = (file_and_source(sys), settings(sys));
                format!("{} {other:?}", note(sys))
            },
            again: false,
        });
        // What follows an error takes at most four requests more. `Idle` ends as `Before` does
        // ([`sweep`]).
        for first in 0..known.ops.len() {
            for second in first + 1..known.ops.len() + 4 {
                for when in [When::Before, When::After] {
                    for then in [When::Before, When::After] {
                        let crashes = [(first, when), (second, then)];
                        known.judge(&crashes, &known.run(&crashes, None));
                    }
                }
            }
        }
    }
}

/// Another program commits between two requests of a save, and storage crashes later. What was
/// staged by then is durable, half of a save or not. "Saved" is still never false, and after an
/// error a file is the old one or the new one, never a part of each (#828). Save copy writes
/// into the new, empty file that the picker made, and empties it again after an error.
#[test]
fn beside_another_programs_commit_a_failure_is_told_and_no_save_is_mixed() {
    let text = "n".repeat(1300);
    let append = format!("echo -n {text} >> file");
    let write = format!("echo -n {text} > file");
    let cases: [(&str, SaveFn<'_>); 7] = [
        ("documents", &|sys| save_note(sys, 1300)),
        ("last-open", &|sys| {
            told(DocStore::new(sys, STATE).write(b"last-open", &bytes(b'n', 60)))
        }),
        ("cp", &|sys| line(sys, "cp source file")),
        (">", &|sys| line(sys, &write)),
        (">>", &|sys| line(sys, &append)),
        ("settings", &|sys| save_settings(sys, 60)),
        ("save copy", &save_copy),
    ];
    for (case, save) in cases {
        let known = Known::of(Save {
            case: case.to_string(),
            setup: &|sys| {
                with_note(sys);
                with_files(sys);
                with_copy(sys);
                with_names(sys);
                let mut state = StateDir::new(sys, STATE);
                state.write(&bytes(b'o', 40)).unwrap();
            },
            save,
            look: &|sys| {
                let other = (holds(sys, HOME, b"copy"), settings(sys), names(sys));
                format!("{} {} {other:?}", note(sys), file_and_source(sys))
            },
            again: false,
        });
        for commit in 1..known.ops.len() {
            for at in commit..known.ops.len() {
                for when in WHENS {
                    let (told, files) = known.run(&[(at, when)], Some(commit));
                    let what = format!("{case} {commit} {at} {when:?}: {told:?} {files}");
                    assert!(
                        files == known.new || (told.is_err() && files == known.old),
                        "{what}"
                    );
                }
            }
        }
    }
}

/// The other program's remove failed at its commit, so its file is gone for everyone until a
/// crash brings it back. Documents, told "no such file" before the crash, must not rename another
/// file over it.
#[test]
fn a_rename_onto_a_name_that_a_crash_brought_back_is_refused() {
    let disk = Machine::disk(|machine| {
        let sys = &mut machine.client();
        with_note(sys);
        seed(sys, DOCUMENTS_FOLDER, b"draft", &bytes(b'n', 300));
    });
    let run = |crash: Option<(usize, When)>| {
        let mut machine = Machine::from(&disk);
        let store = machine.store.take().unwrap();
        let disk = store.into_inner();
        let faults = disk.controller();
        machine.store = Some(ObjectStore::mount(disk).unwrap());
        faults.arm(FaultPlan {
            trigger: FaultTrigger::AfterFlush(faults.flush_count() + 1),
            action: FaultAction::IoError(BlockIoError::Transport(
                BlockTransportError::ResetRequired,
            )),
        });
        let removed = DOCUMENTS_FOLDER.remove(&mut machine.other(), b"note");
        assert_eq!(removed, Err(Error::Failed(STATUS_EIO)));
        machine.arm(crash.as_slice());
        let told = told(DocStore::new(machine.client(), DOCUMENTS).rename(b"draft", b"note"));
        (told, machine.ops.clone(), machine.durable(note))
    };
    let (renamed, ops, file) = run(None);
    assert_eq!((renamed, file.as_str()), (Ok(()), "300xn"));
    for at in 0..ops.len() {
        for when in WHENS {
            let (told, _, file) = run(Some((at, when)));
            let first = at == 0 && when != When::After;
            if first {
                // The look-up finds the name taken again.
                assert!(told.is_err());
            }
            let done = told.is_ok() || (when == When::After && at == ops.len() - 1);
            assert_eq!(file, if done { "300xn" } else { "700xo" }, "{at} {when:?}");
        }
    }
}

/// `touch a >> log`, while another shell's longer `log` is not durable and is lost before the
/// command runs: `touch` has the one error, and `>>` must not go on from the length that is gone.
#[test]
fn an_append_looks_the_file_up_again_after_its_command() {
    let grown = |machine: &mut Machine| {
        let sys = &mut machine.other();
        let log = HOME.lookup(sys, b"log").unwrap();
        HOME.file(&log)
            .write_at(sys, 100, &bytes(b'x', 50))
            .unwrap();
    };
    let disk = Machine::disk(|machine| {
        seed(&mut machine.client(), HOME, b"log", &bytes(b'o', 100));
    });
    let log = |sys: &mut Process<'_>| holds(sys, HOME, b"log");
    for (command, added) in [("touch a >> log", ""), ("echo -n nnn >> log", " 3xn")] {
        let run = |crash: Option<(usize, When)>| {
            let mut machine = Machine::from(&disk);
            grown(&mut machine);
            machine.arm(crash.as_slice());
            let told = line(&mut machine.client(), command);
            (told, machine.ops.clone(), machine.durable(log))
        };
        let (told, ops, file) = run(None);
        assert_eq!((told, file), (Ok(()), format!("100xo 50xx{added}")));
        for at in 0..ops.len() {
            for when in WHENS {
                let (told, _, file) = run(Some((at, when)));
                let what = format!("{command} {at} {when:?}: {told:?} {file}");
                assert!(!file.contains("x0"), "{what}");
                let whole = ["100xo", "100xo 50xx"].map(|log| format!("{log}{added}"));
                if told.is_ok() {
                    assert!(whole.contains(&file), "{what}");
                } else {
                    let same = ["100xo", "100xo 50xx"].contains(&file.as_str());
                    assert!(
                        same || (when == When::After && whole.contains(&file)),
                        "{what}"
                    );
                }
            }
        }
    }
}

/// #826, decision 5a: Documents read while something was not durable, storage crashed, and
/// later the system stops. Without the commit that takes the old error the rescue has it.
#[test]
fn a_rescue_is_not_refused_for_a_crash_before_the_stop() {
    for takes_it in [false, true] {
        let disk = Machine::disk(|machine| with_note(&mut machine.client()));
        let mut machine = Machine::from(&disk);
        let sys = &mut machine.other();
        let file = DOCUMENTS_FOLDER.lookup(sys, b"note").unwrap();
        DOCUMENTS_FOLDER.file(&file).truncate(sys, 650).unwrap();
        assert!(note(&mut machine.client()).starts_with("650"));
        machine.crash();
        let mut store = DocStore::new(machine.client(), DOCUMENTS);
        if takes_it {
            store.take_old_refusal(Some(u64::MAX));
        }
        let saved = store.write(b"note.unsaved", &bytes(b'n', 1300));
        assert_eq!(saved.is_ok(), takes_it);
        let rescued = machine.durable(|sys| holds(sys, DOCUMENTS_FOLDER, b"note.unsaved"));
        assert_eq!(rescued, if takes_it { "1300xn" } else { "no file" });
    }
}

// ---- the audit service -------------------------------------------------------------------

const READERS: [u64; 4] = [8_410, 8_411, 8_412, 8_413];

fn events(from: u8, count: u8) -> Vec<[u8; 64]> {
    (from..from + count).map(|byte| [byte; 64]).collect()
}

/// What the audit service does from its start to its next drain (`supervisor/src/bin/audit.rs`):
/// it opens its log and its index, a person clears the ledger's names, and a drain is kept.
/// It ends at the errors it ends at there. The records the log then holds.
fn audit_service(sys: &mut Process<'_>, index: &mut LedgerIndex) -> Result<u64, Error> {
    let (mut log, report) = AuditStore::open_at_start(sys, AUDIT, |_, _, _| Ok(()))?;
    assert_eq!(report.log_damage, None, "no false sign of tampering");
    index.clear();
    let mut ledger = LedgerStore::open(sys, AUDIT, log.header(), index)
        .ok()
        .map(|opened| opened.0);
    let clear = ClearNamesRequest {
        scope: ClearScope::All,
        app: 0,
        object: 0,
    }
    .encode();
    let rights = Rights::LEDGER_READ.union(Rights::LEDGER_CLEAR).bits();
    let _ = serve_clear(sys, ledger.as_mut(), index, log.header(), &clear, rights);
    log.append(sys, &events(50, 5), |_| true, None, 60)?;
    if let Some(ledger) = &mut ledger {
        ledger.after_drain(sys, index, log.header(), false)?;
    }
    Ok(log.header().records)
}

/// The audit service ends after any request of an append, and its next instance meets a storage
/// crash at any request of its start, a first clear of names, and a drain. Init starts it again
/// when it ends, three times at most. The records it then counts are the log's, whole.
#[test]
fn the_audit_log_is_whole_whatever_ends_when() {
    let mut index = Box::new(LedgerIndex::new());
    let disk = Machine::disk(|machine| {
        let sys = &mut machine.client();
        AUDIT.ensure(sys).unwrap();
        let (mut log, _) = AuditStore::open(sys, AUDIT).unwrap();
        log.begin_boot(sys).unwrap();
        log.append(sys, &events(1, 2), |_| true, None, 3).unwrap();
        LedgerStore::open(sys, AUDIT, log.header(), &mut LedgerIndex::new()).unwrap();
    });
    // The predecessor: its append of 8 records, all but the last of its requests answered.
    let begun = |left: usize| {
        let mut machine = Machine::from(&disk);
        let mut sys = Process::new(&mut machine, HolderId(READERS[0]));
        let (mut log, _) = AuditStore::open(&mut sys, AUDIT).unwrap();
        sys.left = Some(left);
        let kept = log.append(&mut sys, &events(9, 8), |_| true, None, 11);
        ends(HolderId(READERS[0]));
        (machine, kept.is_ok())
    };
    let requests = (0..).find(|left| begun(*left).1).unwrap();
    assert!(requests > 4);
    let mut most_starts = 0;
    for left in 0..=requests {
        let mut counted = 0;
        for at in 0.. {
            let mut past_the_end = false;
            for when in WHENS {
                let (mut machine, _) = begun(left);
                machine.arm(&[(at, when)]);
                let mut starts = 0;
                let records = loop {
                    starts += 1;
                    assert!(starts <= 4, "{left} {at} {when:?}: three restarts");
                    let result = audit_service(&mut machine.client(), &mut index);
                    ends(CLIENT);
                    if let Ok(records) = result {
                        break records;
                    }
                };
                most_starts = most_starts.max(starts);
                past_the_end |= machine.ops.len() <= at;
                machine.crashes.clear();
                machine.crash();
                let sys = &mut Process::new(&mut machine, READER);
                let (log, report) = AuditStore::open(sys, AUDIT).unwrap();
                let what = format!("{left} {at} {when:?}");
                assert_eq!(report.log_damage, None, "{what}");
                assert_eq!(log.header().records, records, "{what}");
                // The two before, what the predecessor made durable, and the last drain's.
                assert!(records >= 7, "{what}");
            }
            counted += 1;
            if past_the_end {
                break;
            }
        }
        assert!(counted > 10, "{left}: {counted}");
    }
    assert_eq!(most_starts, 2, "one crash ends it once at most");
}
