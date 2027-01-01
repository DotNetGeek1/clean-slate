//! A host stand-in for the kernel, for host tests of runtime clients: syscall 17 runs on the
//! real port engine through `clean-slate-port`'s `fake` feature, syscall 16 keeps buffers in
//! host memory, console messages are recorded, and any call can be given a canned answer.
//!
//! **Unstable**, feature `fake`: what it records and how a test drives the server end follow the
//! clients' tests. The sample apps' host tests use [`FakeKernel::new`] and its port.

extern crate std;

use std::collections::VecDeque;
use std::string::String;
use std::vec;
use std::vec::Vec;

use clean_slate_capability::{HolderId, Rights};
use clean_slate_native_abi::desktop::SYSCALL_NR_IPC_SEND;
use clean_slate_native_abi::directory::{
    covers, folder_directory, is_folder_directory, is_tree_id, FOLDER_ID_BASE,
};
use clean_slate_native_abi::net::{
    NetAddr, SYSCALL_NR_NETWORK_CAPABILITY, SYSCALL_NR_NETWORK_REQUEST,
};
use clean_slate_native_abi::object::{
    decode_rename, is_folder_op, validate_folder_name, FolderEntryKind, FolderNameError,
    FolderRecord, ObjectSubmitAt, FOLDER_LIST_RECORDS, OBJECT_OP_COMMIT, OBJECT_OP_CREATE_FILE,
    OBJECT_OP_CREATE_FOLDER, OBJECT_OP_LIST, OBJECT_OP_LOOKUP, OBJECT_OP_OPEN_FOLDER,
    OBJECT_OP_READ_AT, OBJECT_OP_REMOVE, OBJECT_OP_RENAME, OBJECT_OP_TRUNCATE, OBJECT_OP_WRITE_AT,
    OBJECT_SUBMIT_AT_BYTES, OBJECT_SUBOP_POLL, OBJECT_SUBOP_SUBMIT_AT, SYSCALL_NR_CAP_OBJECT,
};
use clean_slate_native_abi::port::{
    PORT_FRAME_BYTES, PORT_OP_BIND_EVENTS, PORT_OP_CLOSE, PORT_OP_CONNECT, PORT_OP_FIND_HANDLE,
    PORT_OP_RECV_EVENT, PORT_OP_SEND, PORT_RECV_NONBLOCK,
};
use clean_slate_native_abi::status::{
    STATUS_EACCES, STATUS_EAGAIN, STATUS_EEXIST, STATUS_EINVAL, STATUS_EIO, STATUS_EISDIR,
    STATUS_ENAMETOOLONG, STATUS_ENOENT, STATUS_ENOSPC, STATUS_ENOSYS, STATUS_ENOTDIR,
    STATUS_ENOTEMPTY, STATUS_ESTALE,
};
use clean_slate_native_abi::storage_v2::{
    check_slice, V2Completion, V2Header, V2Op, V2Status, OBJECT_SUBOP_SUBMIT_V2, V2_HEADER_BYTES,
};
use clean_slate_native_abi::work_set::{SYSCALL_NR_WORK_SET, WORK_SET_OP_WAIT};
use clean_slate_native_abi::{
    ConnectionId, PortEventRecord, PortParams, SharedBufferId, SHARED_BUFFER_SUBOP_ALLOCATE,
    SHARED_BUFFER_SUBOP_MAP, SHARED_BUFFER_SUBOP_RELEASE, SHARED_BUFFER_SUBOP_UNMAP,
    SYSCALL_NR_SERVICE_PORT, SYSCALL_NR_SHARED_BUFFER,
};
use clean_slate_port::fake::{FakeConnection, FakePort, FAKE_RESOURCE, FAKE_SERVER};

use crate::Syscalls;

/// The client process under test.
pub const CLIENT: HolderId = HolderId(2);

/// The first pid [`FakeKernel::connect_other`] gives other clients.
pub const OTHER_CLIENTS: u64 = 100;

/// Whether the v1 request `op` changes the store.
fn changes(op: u64) -> bool {
    !matches!(
        op,
        OBJECT_OP_READ_AT | OBJECT_OP_LIST | OBJECT_OP_LOOKUP | OBJECT_OP_OPEN_FOLDER
    )
}

struct Buffer {
    handle: u64,
    bytes: Vec<u8>,
    mapped: bool,
}

/// A persistent object the fake keeps: its staged bytes, and the bytes of the last commit.
struct FakeObject {
    id: u64,
    staged: Option<Vec<u8>>,
    committed: Option<Vec<u8>>,
    /// A store folder or file (#509): where it is, what it is and its name. A folder op
    /// commits at once, as the storage service does, so this is never only staged.
    tree: Option<TreeEntry>,
}

#[derive(Clone)]
struct TreeEntry {
    parent: u64,
    kind: FolderEntryKind,
    name: Vec<u8>,
    epoch: u64,
}

/// Whether the caller lost staged changes, and was told by an `EIO` (#826).
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum FakeLost {
    #[default]
    No,
    Untold,
    Told,
}

/// The fake's object capability (syscall 8): grants, objects and completed requests.
#[derive(Default)]
struct FakeObjects {
    /// `(handle, object id, write right)`.
    grants: Vec<(u64, u64, bool)>,
    /// `(handle, directory id)`: read-write on the table and its entries, or on a folder
    /// directory's subtree (#509).
    directories: Vec<(u64, u64)>,
    /// Folder handles [`OBJECT_OP_OPEN_FOLDER`] made without `WRITE` (#509).
    read_only: Vec<u64>,
    /// The fixed-id folders the fake has made: `(fixed id, store id)`.
    fixed_folders: Vec<(u64, u64)>,
    next_epoch: u64,
    next_handle: u64,
    objects: Vec<FakeObject>,
    /// Objects whose epoch-bound capability is stale: every request polls `ESTALE`.
    gone: Vec<u64>,
    budget: Option<usize>,
    /// Writes still to fail with `EIO`, from the next one on (#624).
    failing_writes: usize,
    /// #826: the caller was given an answer since something was staged and not committed.
    unsaved: bool,
    /// #826: whether the caller lost changes in a crash ([`FakeKernel::crash_storage`]).
    lost: FakeLost,
    next_request: u64,
    /// `(request id, poll result, bytes read)`.
    done: Vec<(u64, u64, Vec<u8>)>,
    /// `(op, object id, offset, len)` of every submitted request.
    requests: Vec<(u64, u64, u64, u64)>,
    /// #459: whether the caller holds `Grant::OpenWith`; without it a hand-over is `EACCES`.
    may_hand_over: bool,
    /// #459: the hand-overs the caller staged: `(file id, row, mode)`, newest last.
    hand_overs: Vec<(u64, u64, u64)>,
    /// #656: the storage service's answer to a v2 request; `None`: the one on a v4 disk.
    v2_answer: Option<V2Answer>,
    /// #656: every v2 request the service was given: its header and the input it got.
    v2_requests: Vec<(V2Header, Vec<u8>)>,
}

/// A scripted storage service's answer to a v2 request (#656): from the request's header and
/// its input, the bytes it writes into the slice (a completion and its output).
pub type V2Answer = fn(&V2Header, &[u8]) -> Vec<u8>;

/// The storage service on a v4 disk (#537, `service::answer_v2`): every request `Unsupported`,
/// for its own sequence, with nothing returned and generation 0.
pub fn v2_unsupported(header: &V2Header, _input: &[u8]) -> Vec<u8> {
    V2Completion {
        status: V2Status::Unsupported,
        sequence: header.sequence,
        generation: 0,
        returned: 0,
    }
    .encode()
    .to_vec()
}

/// A host stand-in for the kernel: a fake port with one connection and its server end, plus the
/// calls every client here makes, recorded for tests to check.
pub struct FakeKernel {
    port: FakePort,
    client_cap: Option<u64>,
    connection: Option<FakeConnection>,
    /// The server's answers to the client's next requests, one per request (`None`: take the
    /// request without answering); see [`FakeKernel::server_answer`].
    answers: VecDeque<Vec<[u8; PORT_FRAME_BYTES]>>,
    /// Requests taken by [`Self::answers`], in order.
    answered: Vec<[u8; PORT_FRAME_BYTES]>,
    buffers: Vec<Buffer>,
    next_buffer_slot: u16,
    canned: VecDeque<(u64, u64)>,
    calls: Vec<(u64, [u64; 6])>,
    console: Vec<Vec<u8>>,
    objects: FakeObjects,
    net: crate::fake_net::FakeNet,
    spawn: crate::fake_spawn::FakeSpawn,
    resources: FakeResources,
    /// #644: work-set waits left before the server takes every record its port holds (the
    /// close notices that keep closed connections held); `None`: it never does.
    server_takes_after_waits: Option<usize>,
}

/// What syscall 28 `RESOURCES` answers (#379).
#[derive(Clone, Debug, Default)]
struct FakeResources {
    caller: u64,
    observer: bool,
    now_ns: u64,
    rows: Vec<clean_slate_native_abi::resources::ProcessRow>,
}

impl FakeResources {
    fn call(&self, args: [u64; 6]) -> u64 {
        use clean_slate_native_abi::resources::{
            rows_that_fit, snapshot_len, SnapshotHeader, RESOURCES_OP_SELF, RESOURCES_OP_SYSTEM,
            SNAPSHOT_FLAG_SYSTEM, SNAPSHOT_HEADER_BYTES,
        };
        use clean_slate_native_abi::status::{STATUS_EACCES, STATUS_EINVAL};

        if args[3..].iter().any(|arg| *arg != 0) {
            return STATUS_EINVAL;
        }
        let Some(max_rows) = rows_that_fit(args[2] as usize) else {
            return STATUS_EINVAL;
        };
        let system = match args[0] {
            RESOURCES_OP_SELF => false,
            RESOURCES_OP_SYSTEM if self.observer => true,
            RESOURCES_OP_SYSTEM => return STATUS_EACCES,
            _ => return STATUS_EINVAL,
        };
        let visible: Vec<_> = self
            .rows
            .iter()
            .filter(|row| system || row.pid == self.caller)
            .collect();
        let written = visible.len().min(max_rows);
        let busy: u64 = self.rows.iter().map(|row| row.cpu_ns).sum();
        let header = SnapshotHeader {
            flags: if system { SNAPSHOT_FLAG_SYSTEM } else { 0 },
            rows: written as u32,
            total_rows: visible.len() as u32,
            snapshot_ns: self.now_ns,
            elapsed_ns: if system { self.now_ns.max(busy) } else { 0 },
            busy_ns: if system { busy } else { 0 },
            idle_ns: if system {
                self.now_ns.max(busy) - busy
            } else {
                0
            },
            unattributed_ns: 0,
        };
        let mut bytes = Vec::from(header.encode());
        for row in visible.iter().take(written) {
            bytes.extend_from_slice(&row.encode());
        }
        debug_assert_eq!(bytes.len(), snapshot_len(written));
        debug_assert!(bytes.len() >= SNAPSHOT_HEADER_BYTES);
        // SAFETY: the client passes a live buffer of `args[2]` bytes, and `bytes` fits in it.
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), args[1] as *mut u8, bytes.len());
        }
        bytes.len() as u64
    }
}

impl FakeKernel {
    /// A fake kernel that holds the client capability on its port.
    pub fn new() -> Self {
        let mut kernel = Self::without_client_capability();
        kernel.client_cap = Some(kernel.port.add_client(CLIENT).expect("client capability"));
        kernel
    }

    /// A fake kernel whose port finds no client capability, so a connect is refused.
    pub fn without_client_capability() -> Self {
        Self {
            port: FakePort::new(PortParams {
                event_depth: 16,
                request_depth: 16,
                max_connections: 4,
                max_outstanding: 16,
                max_connections_per_holder: 1,
            })
            .expect("port"),
            client_cap: None,
            connection: None,
            answers: VecDeque::new(),
            answered: Vec::new(),
            buffers: Vec::new(),
            next_buffer_slot: 1,
            canned: VecDeque::new(),
            calls: Vec::new(),
            console: Vec::new(),
            objects: FakeObjects::default(),
            net: crate::fake_net::FakeNet::default(),
            spawn: crate::fake_spawn::FakeSpawn::default(),
            resources: FakeResources::default(),
            server_takes_after_waits: None,
        }
    }

    /// #379: the processes `RESOURCES` reports. The caller is `caller`; with `observer` it
    /// holds the system observer grant and may read every row.
    pub fn resources(
        &mut self,
        caller: u64,
        observer: bool,
        rows: &[clean_slate_native_abi::resources::ProcessRow],
    ) {
        self.resources.caller = caller;
        self.resources.observer = observer;
        self.resources.rows = rows.to_vec();
    }

    /// The monotonic time the next snapshots are taken at.
    pub fn resources_at(&mut self, now_ns: u64) {
        self.resources.now_ns = now_ns;
    }

    /// Process `pid` has now run `cpu_ns` in all.
    pub fn resources_cpu(&mut self, pid: u64, cpu_ns: u64) {
        for row in self.resources.rows.iter_mut().filter(|row| row.pid == pid) {
            row.cpu_ns = cpu_ns;
        }
    }

    /// The grants the fake's caller holds for spawn (#389); none by default, so every start
    /// is refused until a test gives it [`SpawnGrants::SPAWN`](clean_slate_native_abi::spawn::SpawnGrants::SPAWN).
    pub fn spawn_hold(&mut self, grants: clean_slate_native_abi::spawn::SpawnGrants) {
        self.spawn.hold(grants);
    }

    /// Adds `name` to the fake's program table; `program` says how each child of it ends.
    pub fn spawn_program(&mut self, name: &str, program: crate::fake_spawn::FakeProgram) {
        self.spawn.program(name, program);
    }

    /// `(name, arguments, grants)` of every child started.
    pub fn spawned(
        &self,
    ) -> &[(
        String,
        Vec<Vec<u8>>,
        clean_slate_native_abi::spawn::SpawnGrants,
    )] {
        self.spawn.spawned()
    }

    /// The missing grant bits of every refused start.
    pub fn spawn_refusals(&self) -> &[clean_slate_native_abi::spawn::SpawnGrants] {
        self.spawn.refusals()
    }

    /// #578: a queued start stays pending, as while the kernel loads a package, until
    /// [`Self::spawn_finish_loads`].
    pub fn spawn_hold_loads(&mut self) {
        self.spawn.hold_loads();
    }

    /// #578: queued starts get their answers from now on.
    pub fn spawn_finish_loads(&mut self) {
        self.spawn.finish_loads();
    }

    /// Gives the client the network client capability `handle` (#353); without it every
    /// network call is refused with `EACCES`. The fake's service may resolve names until
    /// [`Self::net_forbid_resolve`].
    pub fn net_grant(&mut self, handle: u64) {
        self.net.grant(handle);
    }

    /// The service's resolver answers `name` with `ip`.
    pub fn net_name(&mut self, name: &str, ip: [u8; 4]) {
        self.net.name(name, ip);
    }

    /// The client's policy may not resolve names.
    pub fn net_forbid_resolve(&mut self) {
        self.net.forbid_resolve();
    }

    /// The client's policy refuses `addr` (`NET_ERROR_DESTINATION_DENIED`).
    pub fn net_deny(&mut self, addr: NetAddr) {
        self.net.deny(addr);
    }

    /// A TCP peer at `addr` that sends `answer` once it has received `after` bytes, then closes
    /// its side when `close`. Streams to any other address fail to connect (`ETIMEDOUT`).
    pub fn net_tcp_peer(&mut self, addr: NetAddr, after: usize, answer: &[u8], close: bool) {
        self.net.tcp_peer(addr, after, answer, close);
    }

    /// A TLS peer at `addr` that answers any request with `answer`. An exchange with any other
    /// address fails (`ETIMEDOUT`).
    pub fn net_tls_peer(&mut self, addr: NetAddr, answer: &[u8]) {
        self.net.tls_peer(addr, answer);
    }

    /// A UDP peer at `addr` that echoes every datagram.
    pub fn net_udp_echo(&mut self, addr: NetAddr) {
        self.net.udp_echo(addr);
    }

    /// `addr` sends `bytes` on every stream connected to it.
    pub fn net_push(&mut self, addr: NetAddr, bytes: &[u8]) {
        self.net.push(addr, bytes);
    }

    /// The client's policy may not listen on `port` (#359).
    pub fn net_forbid_listen(&mut self, port: u16) {
        self.net.forbid_listen(port);
    }

    /// A peer at `peer` connects to local `port` (#359) and sends `bytes`; when `close`, it
    /// closes its side once the client has sent it as many bytes, as an echo client does (at once
    /// when `bytes` is empty). A
    /// listener on `port` takes it on its next accept.
    pub fn net_connect_in(&mut self, port: u16, peer: NetAddr, bytes: &[u8], close: bool) {
        self.net.connect_in(port, peer, bytes, close);
    }

    /// The network service restarts: its sessions go stale and the client capability becomes
    /// `new_handle`.
    pub fn net_restart(&mut self, new_handle: u64) {
        self.net.restart(new_handle);
    }

    /// The network service instance goes away during the next network wait that blocks (on a
    /// receive or accept), and none has replaced it yet (#405).
    pub fn net_lose_instance_during_next_wait(&mut self) {
        self.net.lose_instance_during_next_wait();
    }

    /// The network service instance goes away now, and none has replaced it yet (#419).
    pub fn net_lose_instance(&mut self) {
        self.net.lose_instance_now();
    }

    /// #378: the client capability carries `NET_STATS`, and `STATS` answers `rows` with
    /// `untracked` requests from apps the table had no room for.
    pub fn net_stats(&mut self, rows: &[clean_slate_native_abi::net::NetAppStats], untracked: u32) {
        self.net.stats(rows, untracked);
    }

    /// Every byte the client sent to `addr`.
    pub fn net_sent_to(&self, addr: NetAddr) -> Vec<u8> {
        self.net.sent_to(addr)
    }

    /// Sessions the client has open with the service.
    pub fn net_open_sessions(&self) -> usize {
        self.net.open_sessions()
    }

    /// Requests the client submitted and has neither polled nor discarded.
    pub fn net_outstanding_requests(&self) -> usize {
        self.net.outstanding_requests()
    }

    /// What the policy refused, in order: a destination, or `None` for a name resolution.
    pub fn net_refusals(&self) -> &[Option<NetAddr>] {
        self.net.refusals()
    }

    /// Gives the client `handle`, authorising object `id` (`READ`, and `WRITE` when `write`).
    pub fn grant_object(&mut self, handle: u64, id: u64, write: bool) {
        self.objects.grants.retain(|grant| grant.0 != handle);
        self.objects.grants.push((handle, id, write));
    }

    /// Gives the client `handle` with `READ | WRITE | DIRECTORY` on directory `id`: the table,
    /// every entry object, and its named folders' tables and entries (#414).
    pub fn grant_directory(&mut self, handle: u64, id: u64) {
        self.objects.grants.retain(|grant| grant.0 != handle);
        self.objects.directories.push((handle, id));
    }

    /// #459: the caller holds `Grant::OpenWith`, so its hand-overs are staged.
    pub fn allow_hand_over(&mut self) {
        self.objects.may_hand_over = true;
    }

    /// #459: the hand-overs the caller staged, `(file id, row, mode)`, oldest first.
    pub fn hand_overs(&self) -> &[(u64, u64, u64)] {
        &self.objects.hand_overs
    }

    /// #656: the storage service answers v2 requests with `answer` from now on, in place of
    /// the service on a v4 disk ([`v2_unsupported`]). The kernel's checks stay: a completion
    /// that does not answer the request or fit its slice still fails it with `EIO`.
    pub fn v2_answer(&mut self, answer: V2Answer) {
        self.objects.v2_answer = Some(answer);
    }

    /// #656: every v2 request that reached the service, oldest first: its header and the
    /// input the kernel copied from the slice.
    pub fn v2_requests(&self) -> &[(V2Header, Vec<u8>)] {
        &self.objects.v2_requests
    }

    /// Object `id`'s bytes as staged, if it exists.
    pub fn object_staged(&self, id: u64) -> Option<&[u8]> {
        self.find_object(id)
            .and_then(|object| object.staged.as_deref())
    }

    /// Object `id`'s bytes as of the last commit, if it existed then.
    pub fn object_committed(&self, id: u64) -> Option<&[u8]> {
        self.find_object(id)
            .and_then(|object| object.committed.as_deref())
    }

    /// The store's live-byte budget: a write past it polls `ENOSPC`.
    pub fn set_object_budget(&mut self, bytes: usize) {
        self.objects.budget = Some(bytes);
    }

    /// The next `count` object writes (`WRITE_AT`) poll `EIO` and change nothing, as a store
    /// that failed them would (#624).
    pub fn fail_object_writes(&mut self, count: usize) {
        self.objects.failing_writes = count;
    }

    /// Object `id` was deleted under the client's epoch-bound capability.
    pub fn object_gone(&mut self, id: u64) {
        self.objects.gone.push(id);
    }

    /// The machine rebooted, or a program is newly started after the storage service was:
    /// everything staged since the last commit is forgotten, and buffers and requests are gone with
    /// the old process, as is an error the kernel owed it for lost changes (#826). A storage crash
    /// under a program that lives on is [`Self::crash_storage`].
    pub fn restart_storage(&mut self) {
        for object in &mut self.objects.objects {
            object.staged = object.committed.clone();
        }
        self.objects.done.clear();
        self.buffers.clear();
        self.objects.unsaved = false;
        self.objects.lost = FakeLost::No;
    }

    /// The storage service crashed and was started again, and the caller lives on (#826):
    /// everything staged since the last commit is forgotten. When the caller had been answered
    /// since, the kernel refuses its next change with `EIO`, and then its commits until a change
    /// succeeds, as for a real one (`native-abi/src/object.rs`). A request is served when it is
    /// submitted here, so none is ever in service at the crash.
    pub fn crash_storage(&mut self) {
        for object in &mut self.objects.objects {
            object.staged = object.committed.clone();
        }
        if std::mem::take(&mut self.objects.unsaved) {
            self.objects.lost = FakeLost::Untold;
        }
    }

    /// Whether the kernel refuses the caller's request `op`, telling it of a loss (#826).
    fn refused_after_loss(&mut self, op: u64) -> bool {
        let refused = match self.objects.lost {
            FakeLost::No => false,
            FakeLost::Untold => changes(op),
            FakeLost::Told => op == OBJECT_OP_COMMIT,
        };
        if refused {
            self.objects.lost = FakeLost::Told;
        }
        refused
    }

    /// What the caller relies on once its request `op` was answered with `result` (#826).
    fn answered(&mut self, op: u64, result: u64) {
        let ok = !clean_slate_native_abi::is_status(result);
        let stages = matches!(op, OBJECT_OP_WRITE_AT | OBJECT_OP_TRUNCATE);
        if changes(op) && !stages && ok {
            self.objects.unsaved = false;
        } else if (stages && ok) || (changes(op) && !stages && result == STATUS_EIO) {
            self.objects.unsaved = true;
        }
        if changes(op) && op != OBJECT_OP_COMMIT && ok && self.objects.lost == FakeLost::Told {
            self.objects.lost = FakeLost::No;
        }
    }

    /// `(op, object id, offset, len)` of every object request submitted.
    pub fn object_requests(&self) -> &[(u64, u64, u64, u64)] {
        &self.objects.requests
    }

    /// The store id of the folder fixed-id folder directory `fixed` names (#509), made empty
    /// the first time it is asked for, as the storage service makes it when it starts.
    pub fn fixed_folder(&mut self, fixed: u64) -> u64 {
        // The storage service makes every fixed-id folder when it starts.
        if self.objects.fixed_folders.is_empty() {
            for folder in clean_slate_native_abi::directory::FOLDER_DIRECTORIES {
                self.make_fixed_folder(folder.id);
            }
        }
        self.make_fixed_folder(fixed)
    }

    fn make_fixed_folder(&mut self, fixed: u64) -> u64 {
        if let Some(&(_, id)) = self.objects.fixed_folders.iter().find(|f| f.0 == fixed) {
            return id;
        }
        let parent = folder_directory(fixed)
            .and_then(|folder| folder.parent)
            .map_or(FOLDER_ID_BASE, |parent| self.make_fixed_folder(parent));
        let name = folder_directory(fixed).map_or(&b"folder"[..], |f| f.name.as_bytes());
        let id = self.tree_insert(parent, FolderEntryKind::Folder, name);
        self.objects.fixed_folders.push((fixed, id));
        id
    }

    /// The children of store folder `folder`, in creation order.
    pub fn folder_children(&self, folder: u64) -> Vec<FolderRecord> {
        self.objects
            .objects
            .iter()
            .filter(|object| object.tree.as_ref().is_some_and(|t| t.parent == folder))
            .map(Self::record)
            .collect()
    }

    fn tree_insert(&mut self, parent: u64, kind: FolderEntryKind, name: &[u8]) -> u64 {
        self.objects.next_epoch += 1;
        let epoch = self.objects.next_epoch;
        let id = FOLDER_ID_BASE + epoch;
        let bytes = (kind == FolderEntryKind::File).then(Vec::new);
        self.objects.objects.push(FakeObject {
            id,
            staged: bytes.clone(),
            committed: None,
            tree: Some(TreeEntry {
                parent,
                kind,
                name: name.to_vec(),
                epoch,
            }),
        });
        id
    }

    fn record(object: &FakeObject) -> FolderRecord {
        let tree = object.tree.as_ref().expect("a tree object");
        FolderRecord::new(
            object.id,
            tree.epoch,
            object.staged.as_ref().map_or(0, Vec::len) as u64,
            tree.kind,
            &tree.name,
        )
    }

    fn tree_entry(&self, id: u64) -> Option<&TreeEntry> {
        self.find_object(id).and_then(|object| object.tree.as_ref())
    }

    fn is_folder(&self, id: u64) -> bool {
        self.tree_entry(id)
            .is_some_and(|tree| tree.kind == FolderEntryKind::Folder)
    }

    /// Whether `id` is `folder` or in its subtree.
    fn within(&self, folder: u64, id: u64) -> bool {
        let mut current = id;
        for _ in 0..32 {
            if current == folder {
                return true;
            }
            match self.tree_entry(current) {
                Some(tree) => current = tree.parent,
                None => return false,
            }
        }
        false
    }

    fn child_of(&self, folder: u64, name: &[u8]) -> Option<usize> {
        self.objects.objects.iter().position(|object| {
            object
                .tree
                .as_ref()
                .is_some_and(|tree| tree.parent == folder && tree.name == name)
        })
    }

    fn commit_all(&mut self) {
        for object in &mut self.objects.objects {
            object.committed = object.staged.clone();
        }
    }

    /// What the storage service makes of `id` through folder directory `directory` (#509):
    /// the directory's folder for its own id, a store id in its subtree, else `ENOENT`.
    fn folder_target(&mut self, directory: u64, id: u64) -> Result<u64, u64> {
        let root = if is_tree_id(directory) {
            if !self.is_folder(directory) {
                return Err(STATUS_ENOENT);
            }
            directory
        } else {
            self.fixed_folder(directory)
        };
        if id == directory || id == root {
            return Ok(root);
        }
        if is_tree_id(id) && self.within(root, id) {
            Ok(id)
        } else {
            Err(STATUS_ENOENT)
        }
    }

    /// Serves a folder op on admitted folder `folder` (#509), as the storage service does.
    fn serve_folder(
        &mut self,
        handle: u64,
        directory: u64,
        submit: &ObjectSubmitAt,
        folder: u64,
        payload: &[u8],
    ) -> (u64, Vec<u8>) {
        if !self.is_folder(folder) {
            return (STATUS_ENOTDIR, Vec::new());
        }
        let name_status = |error| match error {
            FolderNameError::TooLong => STATUS_ENAMETOOLONG,
            FolderNameError::Invalid => STATUS_EINVAL,
        };
        if submit.op != OBJECT_OP_RENAME
            && clean_slate_native_abi::object::folder_op_takes_names(submit.op)
        {
            if let Err(error) = validate_folder_name(payload) {
                return (name_status(error), Vec::new());
            }
        }
        match submit.op {
            OBJECT_OP_CREATE_FOLDER | OBJECT_OP_CREATE_FILE => {
                if self.child_of(folder, payload).is_some() {
                    return (STATUS_EEXIST, Vec::new());
                }
                let kind = if submit.op == OBJECT_OP_CREATE_FOLDER {
                    FolderEntryKind::Folder
                } else {
                    FolderEntryKind::File
                };
                let id = self.tree_insert(folder, kind, payload);
                self.commit_all();
                let record = Self::record(self.find_object(id).expect("created"));
                (0, record.encode().to_vec())
            }
            OBJECT_OP_LOOKUP => match self.child_of(folder, payload) {
                Some(index) => {
                    let record = Self::record(&self.objects.objects[index]);
                    (0, record.encode().to_vec())
                }
                None => (STATUS_ENOENT, Vec::new()),
            },
            OBJECT_OP_LIST => {
                let bytes: Vec<u8> = self
                    .folder_children(folder)
                    .iter()
                    .skip(submit.offset as usize)
                    .take(FOLDER_LIST_RECORDS)
                    .flat_map(FolderRecord::encode)
                    .collect();
                (0, bytes)
            }
            OBJECT_OP_REMOVE => {
                let Some(index) = self.child_of(folder, payload) else {
                    return (STATUS_ENOENT, Vec::new());
                };
                let id = self.objects.objects[index].id;
                if !self.folder_children(id).is_empty() {
                    return (STATUS_ENOTEMPTY, Vec::new());
                }
                self.objects.objects.remove(index);
                self.commit_all();
                (0, Vec::new())
            }
            OBJECT_OP_RENAME => {
                let Ok((from, to)) = decode_rename(payload) else {
                    return (STATUS_EINVAL, Vec::new());
                };
                let target = match self.folder_target(directory, submit.offset) {
                    Ok(target) if self.is_folder(target) => target,
                    Ok(_) => return (STATUS_ENOTDIR, Vec::new()),
                    Err(status) => return (status, Vec::new()),
                };
                let Some(index) = self.child_of(folder, from) else {
                    return (STATUS_ENOENT, Vec::new());
                };
                let moving = self.objects.objects[index].id;
                if self.is_folder(moving) && self.within(moving, target) {
                    return (STATUS_EINVAL, Vec::new());
                }
                if let Some(victim) = self.child_of(target, to).filter(|v| *v != index) {
                    let both_files =
                        !self.is_folder(moving) && !self.is_folder(self.objects.objects[victim].id);
                    if !both_files {
                        return (STATUS_EEXIST, Vec::new());
                    }
                    self.objects.objects.remove(victim);
                }
                let index = self.child_of(folder, from).expect("still there");
                let tree = self.objects.objects[index].tree.as_mut().expect("tree");
                tree.parent = target;
                tree.name = to.to_vec();
                self.commit_all();
                (0, Vec::new())
            }
            OBJECT_OP_OPEN_FOLDER => {
                // The kernel mints only on a store id it can name.
                if !is_tree_id(submit.object_id) {
                    return (STATUS_EINVAL, Vec::new());
                }
                self.objects.next_handle += 1;
                let new_handle = 0x7000 + self.objects.next_handle;
                self.objects.directories.push((new_handle, folder));
                let wants_write = submit.offset == 0
                    || Rights::from_bits(submit.offset as u32)
                        .is_some_and(|rights| rights.contains(Rights::WRITE));
                if !wants_write || self.objects.read_only.contains(&handle) {
                    self.objects.read_only.push(new_handle);
                }
                let record = Self::record(self.find_object(folder).expect("folder"));
                (new_handle, record.encode().to_vec())
            }
            _ => (STATUS_EINVAL, Vec::new()),
        }
    }

    fn find_object(&self, id: u64) -> Option<&FakeObject> {
        self.objects.objects.iter().find(|object| object.id == id)
    }

    fn object_call(&mut self, args: [u64; 6]) -> u64 {
        match args[0] {
            OBJECT_SUBOP_SUBMIT_AT => {
                if args[3] != OBJECT_SUBMIT_AT_BYTES as u64 {
                    return STATUS_EINVAL;
                }
                // SAFETY: the client passes a pointer to a live descriptor.
                let bytes = unsafe {
                    std::slice::from_raw_parts(args[2] as *const u8, OBJECT_SUBMIT_AT_BYTES)
                };
                let Ok(submit) = ObjectSubmitAt::decode(bytes) else {
                    return STATUS_EINVAL;
                };
                let directory = self
                    .objects
                    .directories
                    .iter()
                    .find(|grant| grant.0 == args[1])
                    .map(|&(_, directory)| directory);
                let id = submit.object_id;
                if let Some(directory) = directory {
                    // The kernel's part (#509): a folder directory forwards its own id and
                    // store ids, a table directory its fixed range; a folder op needs a
                    // folder directory, and a change needs `WRITE`.
                    let folder = is_folder_directory(directory);
                    let reaches = id == directory
                        || if folder {
                            is_tree_id(id)
                        } else {
                            covers(directory, id)
                        };
                    let writes = changes(submit.op);
                    if !reaches
                        || (is_folder_op(submit.op) && !folder)
                        || (writes && self.objects.read_only.contains(&args[1]))
                    {
                        return STATUS_EACCES;
                    }
                } else {
                    let Some(&(_, granted, write)) =
                        self.objects.grants.iter().find(|grant| grant.0 == args[1])
                    else {
                        return STATUS_EACCES;
                    };
                    if granted != id || (submit.op != OBJECT_OP_READ_AT && !write) {
                        return STATUS_EACCES;
                    }
                }
                let staged = if submit.buffer == 0 {
                    None
                } else {
                    let Some(index) = self.buffers.iter().position(|b| b.handle == submit.buffer)
                    else {
                        return STATUS_EACCES;
                    };
                    let start = submit.buffer_offset as usize;
                    let end = start + submit.len as usize;
                    if end > self.buffers[index].bytes.len() {
                        return STATUS_EINVAL;
                    }
                    Some((index, start, end))
                };
                let payload = if let Some((index, start, end)) = staged {
                    if submit.op == OBJECT_OP_WRITE_AT {
                        self.buffers[index].bytes[start..end].to_vec()
                    } else {
                        Vec::new()
                    }
                } else if submit.payload_len() > 0 {
                    // SAFETY: the client passes `len` live bytes at `data`.
                    unsafe {
                        std::slice::from_raw_parts(submit.data as *const u8, submit.len as usize)
                    }
                    .to_vec()
                } else {
                    Vec::new()
                };
                self.objects
                    .requests
                    .push((submit.op, id, submit.offset, submit.len));
                let (mut result, mut read) = if self.refused_after_loss(submit.op) {
                    (STATUS_EIO, Vec::new())
                } else {
                    let served = match directory.filter(|d| is_folder_directory(*d)) {
                        Some(directory) => {
                            self.serve_in_folder(args[1], directory, &submit, &payload)
                        }
                        None => self.serve_object(&submit, &payload),
                    };
                    self.answered(submit.op, served.0);
                    served
                };
                if let Some((index, start, _)) = staged {
                    // The bytes moved through the buffer: the poll returns their count.
                    if submit.op == OBJECT_OP_READ_AT {
                        self.buffers[index].bytes[start..start + read.len()].copy_from_slice(&read);
                    } else if result == 0 {
                        result = submit.len;
                    }
                    read = Vec::new();
                }
                self.objects.next_request += 1;
                let request_id = self.objects.next_request;
                self.objects.done.push((request_id, result, read));
                request_id
            }
            // #459: a lookup through the caller's folder that the kernel stages for the row in
            // `args[4]` with the mode in `args[5]`, when the caller may hand over at all.
            clean_slate_native_abi::handover::OBJECT_SUBOP_HAND_OVER => {
                if !self.objects.may_hand_over {
                    return STATUS_EACCES;
                }
                if clean_slate_native_abi::handover::HandOverMode::from_u64(args[5]).is_none() {
                    return STATUS_EINVAL;
                }
                let request =
                    self.object_call([OBJECT_SUBOP_SUBMIT_AT, args[1], args[2], args[3], 0, 0]);
                let served = self
                    .objects
                    .done
                    .iter()
                    .find(|done| done.0 == request && !clean_slate_native_abi::is_status(done.1))
                    .and_then(|done| FolderRecord::decode(&done.2))
                    .filter(|record| !record.is_folder());
                match served {
                    Some(record) => self.objects.hand_overs.push((record.id, args[4], args[5])),
                    None => {
                        if let Some(done) = self.objects.done.iter_mut().find(|d| d.0 == request) {
                            if !clean_slate_native_abi::is_status(done.1) {
                                done.1 = STATUS_EINVAL;
                            }
                        }
                    }
                }
                request
            }
            OBJECT_SUBOP_SUBMIT_V2 => self.submit_v2(args),
            OBJECT_SUBOP_POLL => {
                let Some(index) = self.objects.done.iter().position(|d| d.0 == args[1]) else {
                    return STATUS_EINVAL;
                };
                let (_, result, read) = self.objects.done.remove(index);
                if read.len() > args[2] as usize {
                    return STATUS_EINVAL;
                }
                // SAFETY: the client passes `args[2]` writable bytes at `args[3]`.
                unsafe {
                    std::ptr::copy_nonoverlapping(read.as_ptr(), args[3] as *mut u8, read.len());
                }
                result
            }
            _ => STATUS_EINVAL,
        }
    }

    /// `OBJECT_SUBOP_SUBMIT_V2` (#537, #656), as the kernel takes it (`capability::object_v2`):
    /// the 80-byte header is decoded and the slice's shape checked (`EINVAL`), the request is
    /// authorised ([`Self::v2_authorise`]), and the slice must lie in one of the caller's own
    /// buffers (`EACCES` for another handle, `EINVAL` past its end). The service gets a copy of
    /// the input and answers ([`Self::v2_answer`]); its completion is checked against the
    /// request before anything is written into the slice, and one that does not answer the
    /// request's sequence or count exactly the bytes after it within the capacity polls `EIO`
    /// with nothing written. A served request polls as the bytes written.
    fn submit_v2(&mut self, args: [u64; 6]) -> u64 {
        if args[3] != V2_HEADER_BYTES as u64 {
            return STATUS_EINVAL;
        }
        // SAFETY: the client passes a pointer to its live header.
        let bytes = unsafe { std::slice::from_raw_parts(args[2] as *const u8, V2_HEADER_BYTES) };
        let Ok(header) = V2Header::decode(bytes) else {
            return STATUS_EINVAL;
        };
        let capacity = args[5];
        let rights_ok = header.op != V2Op::OpenFolder
            || u32::try_from(header.arg)
                .ok()
                .and_then(Rights::from_bits)
                .is_some();
        if check_slice(&header, capacity, u64::MAX).is_err() || !rights_ok {
            return STATUS_EINVAL;
        }
        if let Err(status) = self.v2_authorise(args[1], &header) {
            return status;
        }
        let Some(index) = self.buffers.iter().position(|b| b.handle == args[4]) else {
            return STATUS_EACCES;
        };
        if check_slice(&header, capacity, self.buffers[index].bytes.len() as u64).is_err() {
            return STATUS_EINVAL;
        }
        let start = header.buffer_offset as usize;
        let input =
            self.buffers[index].bytes[start..start + header.copy_in_len() as usize].to_vec();
        let answer = self.objects.v2_answer.unwrap_or(v2_unsupported);
        let reply = answer(&header, &input);
        self.objects.v2_requests.push((header, input));
        let answers = V2Completion::decode(&reply).is_ok_and(|done| {
            done.check(header.sequence, reply.len() as u64, capacity)
                .is_ok()
        });
        let result = if answers {
            self.buffers[index].bytes[start..start + reply.len()].copy_from_slice(&reply);
            reply.len() as u64
        } else {
            STATUS_EIO
        };
        self.objects.next_request += 1;
        let request_id = self.objects.next_request;
        self.objects.done.push((request_id, result, Vec::new()));
        request_id
    }

    /// The kernel's v2 authorisation (`object_v2::v2_boundary`, #537): only a folder
    /// directory's capability (a fixed folder or a folder handle) other than the apps folder's
    /// carries v2, so a plain object capability, a table directory and an unknown handle are
    /// refused `EACCES`. Within it, the request reaches what the v1 op of the same rights
    /// reaches: the folder's own id or a store id (a rename's or a link's destination folder
    /// too), and a change needs a handle with `WRITE`. The capabilities the fake grants are
    /// not bound to an epoch (`ResourceRef::object`), as the kernel's folder grants and folder
    /// handles are not, so no header epoch is refused.
    fn v2_authorise(&self, handle: u64, header: &V2Header) -> Result<(), u64> {
        let directory = self
            .objects
            .directories
            .iter()
            .find(|grant| grant.0 == handle)
            .map(|&(_, directory)| directory)
            .ok_or(STATUS_EACCES)?;
        if !is_folder_directory(directory)
            || directory == clean_slate_native_abi::apps::APPS_DIRECTORY_ID
        {
            return Err(STATUS_EACCES);
        }
        let reaches = |id: u64| id == directory || is_tree_id(id);
        let destination = matches!(header.op, V2Op::Rename | V2Op::Link);
        let reads = matches!(
            header.op,
            V2Op::Lookup | V2Op::List | V2Op::ReadAt | V2Op::OpenFolder
        );
        if !reaches(header.object_id)
            || (destination && !reaches(header.arg))
            || (!reads && self.objects.read_only.contains(&handle))
        {
            return Err(STATUS_EACCES);
        }
        Ok(())
    }

    /// Runs one request through folder directory `directory` (#509): the target is admitted
    /// as the storage service admits it, then served as a folder op or a byte op on a file.
    fn serve_in_folder(
        &mut self,
        handle: u64,
        directory: u64,
        submit: &ObjectSubmitAt,
        payload: &[u8],
    ) -> (u64, Vec<u8>) {
        let target = match self.folder_target(directory, submit.object_id) {
            Ok(target) => target,
            Err(status) => return (status, Vec::new()),
        };
        if is_folder_op(submit.op) {
            // A served op polls as its output's length; an open as the new handle.
            return match self.serve_folder(handle, directory, submit, target, payload) {
                (0, bytes) => (bytes.len() as u64, bytes),
                other => other,
            };
        }
        if submit.op != OBJECT_OP_COMMIT && self.is_folder(target) {
            return (STATUS_EISDIR, Vec::new());
        }
        let resolved = ObjectSubmitAt {
            object_id: target,
            ..*submit
        };
        self.serve_object(&resolved, payload)
    }

    /// Runs one request like the storage service: the poll result and the bytes read.
    fn serve_object(&mut self, submit: &ObjectSubmitAt, payload: &[u8]) -> (u64, Vec<u8>) {
        let id = submit.object_id;
        if self.objects.gone.contains(&id) {
            return (STATUS_ESTALE, Vec::new());
        }
        if submit.op == OBJECT_OP_WRITE_AT && self.objects.failing_writes > 0 {
            self.objects.failing_writes -= 1;
            return (STATUS_EIO, Vec::new());
        }
        let live: usize = self
            .objects
            .objects
            .iter()
            .filter_map(|object| object.staged.as_ref().map(Vec::len))
            .sum();
        let index = match self.objects.objects.iter().position(|o| o.id == id) {
            Some(index) => index,
            None => {
                self.objects.objects.push(FakeObject {
                    id,
                    staged: None,
                    committed: None,
                    tree: None,
                });
                self.objects.objects.len() - 1
            }
        };
        let object = &mut self.objects.objects[index];
        let offset = submit.offset as usize;
        let current = object.staged.as_ref().map_or(0, Vec::len);
        let new_len = match submit.op {
            OBJECT_OP_WRITE_AT => current.max(offset + payload.len()),
            OBJECT_OP_TRUNCATE => offset,
            _ => current,
        };
        if new_len > current
            && self
                .objects
                .budget
                .is_some_and(|budget| live + new_len - current > budget)
        {
            return (STATUS_ENOSPC, Vec::new());
        }
        let object = &mut self.objects.objects[index];
        match submit.op {
            OBJECT_OP_READ_AT => match &object.staged {
                Some(bytes) => {
                    let start = offset.min(bytes.len());
                    let end = (start + submit.len as usize).min(bytes.len());
                    let read = bytes[start..end].to_vec();
                    (read.len() as u64, read)
                }
                None => (STATUS_ENOENT, Vec::new()),
            },
            OBJECT_OP_WRITE_AT | OBJECT_OP_TRUNCATE => {
                let bytes = object.staged.get_or_insert_with(Vec::new);
                bytes.resize(new_len, 0);
                if submit.op == OBJECT_OP_WRITE_AT {
                    bytes[offset..offset + payload.len()].copy_from_slice(payload);
                }
                (0, Vec::new())
            }
            OBJECT_OP_COMMIT => {
                for object in &mut self.objects.objects {
                    object.committed = object.staged.clone();
                }
                (0, Vec::new())
            }
            _ => (STATUS_EINVAL, Vec::new()),
        }
    }

    /// The fake port's resource id, to connect to.
    pub fn resource_id(&self) -> u64 {
        FAKE_RESOURCE.id
    }

    /// The next call to `nr` returns `value` instead of running.
    pub fn answer_next(&mut self, nr: u64, value: u64) {
        self.canned.push_back((nr, value));
    }

    /// The last syscall made: its number and arguments.
    pub fn last_call(&self) -> (u64, [u64; 6]) {
        *self.calls.last().expect("a call")
    }

    /// Every syscall made, in order.
    pub fn calls(&self) -> &[(u64, [u64; 6])] {
        &self.calls
    }

    /// The console lines written, in order.
    pub fn console(&self) -> &[Vec<u8>] {
        &self.console
    }

    fn connection_id(&self) -> ConnectionId {
        self.connection.expect("connected").id()
    }

    /// The server's next request frame, if one is queued.
    pub fn server_recv_frame(&mut self) -> Option<[u8; PORT_FRAME_BYTES]> {
        self.port.server_recv().ok().map(|record| record.frame)
    }

    /// The server posts `frame` to the client.
    pub fn server_post(&mut self, frame: &[u8; PORT_FRAME_BYTES]) {
        let id = self.connection_id();
        self.port.server_post(id, frame).expect("post");
    }

    /// A server that answers as the client asks: each of the client's next requests is taken
    /// off the queue and answered with the next of `answers` (`None`: no answer), so a client
    /// may make more round trips than the queues hold. The taken requests are
    /// [`Self::server_answered`], then whatever [`Self::server_recv_frame`] still finds.
    pub fn server_answer(&mut self, answers: &[Option<[u8; PORT_FRAME_BYTES]>]) {
        self.answers.extend(
            answers
                .iter()
                .map(|answer| answer.iter().copied().collect()),
        );
    }

    /// [`Self::server_answer`] with several frames for each request: a reply that comes in
    /// rows and an end, as the ledger port's do (#411).
    pub fn server_answer_frames(&mut self, answers: &[&[[u8; PORT_FRAME_BYTES]]]) {
        self.answers
            .extend(answers.iter().map(|frames| frames.to_vec()));
    }

    /// The requests [`Self::server_answer`] has taken, in order.
    pub fn server_answered(&self) -> &[[u8; PORT_FRAME_BYTES]] {
        &self.answered
    }

    /// The server closes the connection with `reason`.
    pub fn server_disconnect(&mut self, reason: u32) {
        let id = self.connection_id();
        self.port.server_disconnect(id, reason).expect("disconnect");
    }

    /// The server process exits.
    pub fn server_exit(&mut self) {
        self.port.exit_holder(FAKE_SERVER.holder);
    }

    /// The server restarts at once: the port comes back with the same quota, and every
    /// client's connection is left gone until it closes it.
    pub fn server_restart(&mut self) {
        self.port.restart_server().expect("restart");
    }

    /// #644: the server is busy for `waits` of the client's work-set waits, then takes every
    /// record its port holds, so a connection the client closed is let go of.
    pub fn server_takes_notices_after_waits(&mut self, waits: usize) {
        self.server_takes_after_waits = Some(waits);
    }

    /// The client's work-set waits so far, with each one's deadline.
    pub fn work_set_waits(&self) -> Vec<u64> {
        self.calls
            .iter()
            .filter(|(nr, args)| *nr == SYSCALL_NR_WORK_SET && args[0] == WORK_SET_OP_WAIT)
            .map(|(_, args)| args[3])
            .collect()
    }

    /// The port's `max_connections`.
    pub fn port_quota(&self) -> u16 {
        self.port.quota()
    }

    /// Another client process, pid `holder`, connects to the port and keeps the connection.
    pub fn connect_other(&mut self, holder: u64) {
        let cap = self
            .port
            .add_client(HolderId(holder))
            .expect("client capability");
        self.port.connect(HolderId(holder), cap).expect("connect");
    }

    /// Buffers allocated and not yet released.
    pub fn live_buffers(&self) -> usize {
        self.buffers.len()
    }

    /// Buffers mapped and not yet unmapped.
    pub fn mapped_buffers(&self) -> usize {
        self.buffers.iter().filter(|buffer| buffer.mapped).count()
    }

    fn port_call(&mut self, args: [u64; 6]) -> u64 {
        match args[0] {
            PORT_OP_FIND_HANDLE => self.client_cap.unwrap_or(STATUS_EINVAL),
            PORT_OP_CONNECT => match self.port.connect(CLIENT, args[1]) {
                Ok(connection) => {
                    self.connection = Some(connection);
                    connection.id().encode()
                }
                Err(status) => status,
            },
            PORT_OP_SEND => {
                let Some(connection) = self.connection.filter(|c| c.id().encode() == args[2])
                else {
                    return STATUS_EINVAL;
                };
                // SAFETY: the client passes a pointer to a live 64-byte frame.
                let frame = unsafe { *(args[3] as *const [u8; PORT_FRAME_BYTES]) };
                let transfer = (args[4] != 0).then_some(args[4]);
                let status = status_or_zero(connection.send(&mut self.port, &frame, transfer));
                if status == 0 {
                    if let Some(answer) = self.answers.pop_front() {
                        let record = self.port.server_recv().expect("the request just sent");
                        self.answered.push(record.frame);
                        for frame in &answer {
                            self.server_post(frame);
                        }
                    }
                }
                status
            }
            PORT_OP_RECV_EVENT => {
                let Some(connection) = self.connection.filter(|c| c.id().encode() == args[2])
                else {
                    return STATUS_EINVAL;
                };
                if args[4] != PortEventRecord::BYTES as u64 {
                    return STATUS_EINVAL;
                }
                match connection.recv_event(&mut self.port) {
                    Ok(record) => {
                        // SAFETY: the client passes a pointer to a live 80-byte record.
                        unsafe {
                            *(args[3] as *mut [u8; PortEventRecord::BYTES]) = record.encode();
                        }
                        record.kind as u64
                    }
                    // The fake never blocks: an empty queue on a waiting receive is a test bug.
                    Err(STATUS_EAGAIN) if args[1] & PORT_RECV_NONBLOCK == 0 => {
                        panic!("blocking receive on an empty queue")
                    }
                    Err(status) => status,
                }
            }
            PORT_OP_CLOSE => {
                let Some(connection) = self.connection.filter(|c| c.id().encode() == args[2])
                else {
                    return STATUS_EINVAL;
                };
                status_or_zero(connection.close(&mut self.port, args[3] as u32))
            }
            // The fake has no work sets: a bind on the open connection is accepted and seen
            // only in `calls`.
            PORT_OP_BIND_EVENTS => match self.connection {
                Some(c) if c.id().encode() == args[2] && args[4] < 32 => 0,
                _ => STATUS_EINVAL,
            },
            _ => STATUS_EINVAL,
        }
    }

    fn buffer_call(&mut self, args: [u64; 6]) -> u64 {
        match args[0] {
            SHARED_BUFFER_SUBOP_ALLOCATE => {
                let len = args[2] as usize;
                let id = SharedBufferId::new(self.next_buffer_slot, 1).expect("buffer id");
                self.next_buffer_slot += 1;
                let handle = match self.port.grant_shared_buffer(
                    CLIENT,
                    id,
                    len as u64,
                    Rights::READ.union(Rights::DELEGATE),
                ) {
                    Ok(handle) => handle,
                    Err(status) => return status,
                };
                self.buffers.push(Buffer {
                    handle,
                    bytes: vec![0; len],
                    mapped: false,
                });
                handle
            }
            SHARED_BUFFER_SUBOP_MAP => {
                let Some(buffer) = self.buffers.iter_mut().find(|b| b.handle == args[1]) else {
                    return STATUS_EINVAL;
                };
                buffer.mapped = true;
                buffer.bytes.as_mut_ptr() as u64
            }
            SHARED_BUFFER_SUBOP_UNMAP => {
                let Some(buffer) = self
                    .buffers
                    .iter_mut()
                    .find(|b| b.mapped && b.bytes.as_ptr() as u64 == args[2])
                else {
                    return STATUS_EINVAL;
                };
                buffer.mapped = false;
                0
            }
            SHARED_BUFFER_SUBOP_RELEASE => {
                let Some(index) = self.buffers.iter().position(|b| b.handle == args[1]) else {
                    return STATUS_EINVAL;
                };
                if self.buffers[index].mapped {
                    return STATUS_EINVAL;
                }
                self.buffers.remove(index);
                0
            }
            _ => STATUS_EINVAL,
        }
    }
}

impl Default for FakeKernel {
    fn default() -> Self {
        Self::new()
    }
}

impl Syscalls for FakeKernel {
    fn syscall(&mut self, nr: u64, args: [u64; 6]) -> u64 {
        self.calls.push((nr, args));
        if let Some(&(canned_nr, value)) = self.canned.front() {
            if canned_nr == nr {
                self.canned.pop_front();
                return value;
            }
        }
        match nr {
            SYSCALL_NR_SERVICE_PORT => self.port_call(args),
            SYSCALL_NR_SHARED_BUFFER => self.buffer_call(args),
            SYSCALL_NR_CAP_OBJECT => self.object_call(args),
            SYSCALL_NR_NETWORK_CAPABILITY => self.net.capability_call(args),
            SYSCALL_NR_NETWORK_REQUEST => self.net.request_call(args),
            SYSCALL_NR_WORK_SET => {
                if args[0] == WORK_SET_OP_WAIT {
                    self.server_takes_after_wait();
                }
                1
            }
            clean_slate_native_abi::spawn::SYSCALL_NR_SPAWN => self.spawn.call(args),
            clean_slate_native_abi::resources::SYSCALL_NR_RESOURCES => self.resources.call(args),
            SYSCALL_NR_IPC_SEND => {
                // SAFETY: the client passes a live slice.
                let bytes =
                    unsafe { std::slice::from_raw_parts(args[1] as *const u8, args[2] as usize) };
                self.console.push(bytes.to_vec());
                args[2]
            }
            _ => STATUS_ENOSYS,
        }
    }
}

impl FakeKernel {
    fn server_takes_after_wait(&mut self) {
        match self.server_takes_after_waits {
            Some(0 | 1) => {
                self.server_takes_after_waits = None;
                while self.port.server_recv().is_ok() {}
            }
            Some(left) => self.server_takes_after_waits = Some(left - 1),
            None => {}
        }
    }
}

fn status_or_zero(result: Result<(), u64>) -> u64 {
    match result {
        Ok(()) => 0,
        Err(status) => status,
    }
}

/// #656: the fake's v2 submit, through the runtime's client.
#[cfg(test)]
mod v2_tests {
    use super::*;
    use crate::buffer::SharedBuffer;
    use crate::storage::{Folder, StorageV2, V2Target};
    use crate::Error;
    use clean_slate_native_abi::apps::APPS_DIRECTORY_ID;
    use clean_slate_native_abi::directory::{app_state_directory_id, HOME_DIRECTORY_ID};

    const FOLDER: u64 = HOME_DIRECTORY_ID;
    const FOLDER_HANDLE: u64 = 0x72;
    const SLICE: usize = 4096;

    fn kernel() -> (FakeKernel, SharedBuffer) {
        let mut sys = FakeKernel::new();
        sys.grant_directory(FOLDER_HANDLE, FOLDER);
        let buffer = SharedBuffer::allocate(&mut sys, SLICE).unwrap();
        (sys, buffer)
    }

    /// A v2 `lookup` of `note` in `id` through `handle`: the reply's status, generation and
    /// output length.
    fn lookup(
        sys: &mut FakeKernel,
        buffer: &mut SharedBuffer,
        handle: u64,
        id: u64,
    ) -> Result<(V2Status, u64, usize), Error> {
        let mut client = StorageV2::new(handle, buffer, 0, SLICE)?;
        let reply = client.lookup(sys, V2Target { id, epoch: 0 }, b"note")?;
        Ok((reply.status, reply.generation, reply.output.len()))
    }

    #[test]
    fn a_folder_directory_reaches_todays_service() {
        let (mut sys, mut buffer) = kernel();
        assert_eq!(
            lookup(&mut sys, &mut buffer, FOLDER_HANDLE, FOLDER),
            Ok((V2Status::Unsupported, 0, 0))
        );
        let [(header, input)] = sys.v2_requests() else {
            panic!("one request: {:?}", sys.v2_requests());
        };
        assert_eq!(header.op, V2Op::Lookup);
        assert_eq!(header.object_id, FOLDER);
        assert_eq!(header.sequence, 1);
        assert_eq!(input, b"note");
        // The poll took the request: nothing is left done.
        assert!(sys.objects.done.is_empty());
    }

    /// Every capability the kernel's v2 boundary refuses is refused `EACCES` at submit, and
    /// nothing reaches the service.
    #[test]
    fn only_a_folder_directory_other_than_the_apps_folder_carries_v2() {
        let (mut sys, mut buffer) = kernel();
        let table = 0x004E_0000;
        let state = app_state_directory_id(7);
        sys.grant_directory(0x80, table);
        sys.grant_directory(0x81, state);
        sys.grant_directory(0x82, APPS_DIRECTORY_ID);
        sys.grant_object(0x83, 0x5100_0001, true);
        for (handle, id) in [
            (0x80, table),
            (0x81, state),
            (0x82, APPS_DIRECTORY_ID),
            (0x83, 0x5100_0001),
            (0x99, FOLDER),
            // A fixed id outside the folder's reach, through the folder's own capability.
            (FOLDER_HANDLE, table),
        ] {
            assert_eq!(
                lookup(&mut sys, &mut buffer, handle, id),
                Err(Error::Failed(STATUS_EACCES)),
                "{handle:#x} {id:#x}"
            );
        }
        assert!(sys.v2_requests().is_empty());
    }

    /// A folder handle opened without `WRITE` carries a v2 read but not a change.
    #[test]
    fn a_read_only_folder_handle_carries_no_change() {
        let (mut sys, mut buffer) = kernel();
        let home = Folder::new(FOLDER_HANDLE, FOLDER);
        let a = home.create_folder(&mut sys, b"a").unwrap();
        let opened = home.open(&mut sys, &a, Rights::READ).unwrap();
        let target = V2Target {
            id: opened.id(),
            epoch: 0,
        };
        let mut client = StorageV2::new(opened.handle(), &mut buffer, 0, SLICE).unwrap();
        assert_eq!(
            client
                .lookup(&mut sys, target, b"x")
                .map(|reply| reply.status),
            Ok(V2Status::Unsupported)
        );
        assert_eq!(
            client.commit(&mut sys, target).map(|reply| reply.status),
            Err(Error::Failed(STATUS_EACCES))
        );
    }

    /// The kernel checks the service's completion before it writes it: one for another
    /// sequence fails the request `EIO` and leaves the slice as the client left it.
    #[test]
    fn a_completion_that_does_not_answer_the_request_is_eio() {
        let (mut sys, mut buffer) = kernel();
        sys.v2_answer(|header, input| {
            let mut reply = v2_unsupported(header, input);
            reply[8] ^= 1;
            reply
        });
        assert_eq!(
            lookup(&mut sys, &mut buffer, FOLDER_HANDLE, FOLDER),
            Err(Error::Failed(STATUS_EIO))
        );
        // The input is still there, and no completion was written over it.
        assert_eq!(&buffer.bytes()[..4], b"note");
        assert_eq!(sys.v2_requests().len(), 1);
    }

    /// A scripted answer with output reaches the client as written.
    #[test]
    fn a_scripted_answer_reaches_the_client() {
        let (mut sys, mut buffer) = kernel();
        sys.v2_answer(|header, input| {
            let mut reply = V2Completion {
                status: V2Status::NotFound,
                sequence: header.sequence,
                generation: 3,
                returned: input.len() as u64,
            }
            .encode()
            .to_vec();
            reply.extend_from_slice(input);
            reply
        });
        assert_eq!(
            lookup(&mut sys, &mut buffer, FOLDER_HANDLE, FOLDER),
            Ok((V2Status::NotFound, 3, 4))
        );
    }
}

#[cfg(test)]
mod crash_tests {
    use super::*;
    use crate::storage::{Directory, Folder};
    use crate::Error;

    const HOME: Folder = Folder::new(0x48, 0x004D_0000);
    const STATE: Directory = Directory::new(0x4A, 0x0052_0000);
    const EIO: Result<(), Error> = Err(Error::Failed(STATUS_EIO));

    fn kernel() -> FakeKernel {
        let mut sys = FakeKernel::new();
        sys.grant_directory(HOME.handle(), HOME.id());
        sys.grant_directory(STATE.handle(), STATE.id());
        sys
    }

    /// #826: as the kernel does it (`kernel/src/capability/object_lost.rs`): the next change is
    /// refused, whatever it is, then every commit until a change succeeds; reads pass.
    #[test]
    fn a_crash_refuses_the_next_change_and_then_commits() {
        let mut sys = kernel();
        let file = HOME.create_file(&mut sys, b"a").unwrap();
        HOME.file(&file).write_at(&mut sys, 0, b"staged").unwrap();
        sys.crash_storage();
        assert_eq!(HOME.lookup(&mut sys, b"a").unwrap().len, 0, "gone");
        assert_eq!(HOME.remove(&mut sys, b"a"), EIO);
        assert_eq!(HOME.commit(&mut sys), EIO);
        // A second crash, with nothing new lost, changes nothing of it.
        sys.crash_storage();
        assert_eq!(HOME.commit(&mut sys), EIO);
        HOME.file(&file).write_at(&mut sys, 0, b"again").unwrap();
        HOME.commit(&mut sys).unwrap();
        HOME.commit(&mut sys).unwrap();
        assert_eq!(sys.object_committed(file.id), Some(&b"again"[..]));
    }

    #[test]
    fn a_crash_with_everything_committed_and_a_reboot_refuse_nothing() {
        let mut sys = kernel();
        let file = HOME.create_file(&mut sys, b"a").unwrap();
        HOME.file(&file).write_at(&mut sys, 0, b"kept").unwrap();
        HOME.commit(&mut sys).unwrap();
        sys.crash_storage();
        HOME.commit(&mut sys).unwrap();
        HOME.file(&file).write_at(&mut sys, 0, b"lost").unwrap();
        sys.restart_storage();
        HOME.commit(&mut sys).unwrap();
        assert_eq!(sys.object_committed(file.id), Some(&b"kept"[..]));
    }

    /// What the kernel owed the old program, told of its loss or not, is not the new one's; nor
    /// is what the old one had staged a loss of the new one's at a later crash.
    #[test]
    fn a_reboot_forgets_what_was_owed_for_a_crash() {
        for told in [false, true] {
            let mut sys = kernel();
            let file = HOME.create_file(&mut sys, b"a").unwrap();
            HOME.file(&file).write_at(&mut sys, 0, b"lost").unwrap();
            sys.crash_storage();
            if told {
                assert_eq!(HOME.commit(&mut sys), EIO);
            }
            sys.restart_storage();
            HOME.commit(&mut sys).unwrap();
            HOME.file(&file).write_at(&mut sys, 0, b"lost").unwrap();
            sys.restart_storage();
            sys.crash_storage();
            HOME.commit(&mut sys).unwrap();
        }
    }

    /// `Directory::replace` and `rename` go on after the refusal of their last but one step, and
    /// must still fail: the commit is refused too.
    #[test]
    fn a_step_whose_error_is_ignored_cannot_use_up_the_refusal() {
        let mut sys = kernel();
        STATE.ensure(&mut sys).unwrap();
        for name in [&b"one"[..], b"two"] {
            STATE.replace(&mut sys, name, name).unwrap();
        }
        struct Crashes<'a>(&'a mut FakeKernel, usize);
        impl Syscalls for Crashes<'_> {
            fn syscall(&mut self, nr: u64, args: [u64; 6]) -> u64 {
                if nr == SYSCALL_NR_CAP_OBJECT && args[0] == OBJECT_SUBOP_SUBMIT_AT {
                    if self.1 == 0 {
                        self.0.crash_storage();
                    }
                    self.1 = self.1.wrapping_sub(1);
                }
                self.0.syscall(nr, args)
            }
        }
        // The table's read, its write, then the emptying of the slot that was replaced.
        let renamed = STATE.rename(&mut Crashes(&mut sys, 2), b"one", b"two");
        assert_eq!(renamed, EIO);
        let table = STATE.table(&mut sys).unwrap();
        assert!(table.find(b"one").is_some() && table.find(b"two").is_some());
    }
}
