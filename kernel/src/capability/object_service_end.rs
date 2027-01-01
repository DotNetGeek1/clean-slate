//! #826, host tests: the storage service ends with requests in service. A rename, remove,
//! delete or create is never carried out twice: its client gets a storage error, outcome not
//! known. Every other request goes to the next instance, as does every request still waiting.

use super::*;

use std::collections::BTreeMap;
use std::format;
use std::string::String;
use std::vec::Vec;

use clean_slate_block::fake::FakeBlockDevice;
use clean_slate_block::{BlockDevice, BlockDeviceId, BlockGeometry};
use clean_slate_native_abi::directory::HOME_DIRECTORY_ID;
use clean_slate_native_abi::status::STATUS_EIO;
use clean_slate_nsh::Shell;
use clean_slate_runtime::storage::Folder;
use clean_slate_runtime::{Error, Syscalls};
use clean_slate_service_fixtures::STORAGE_SERVICE_LIVE_BYTES_BUDGET;
use clean_slate_store::access::AccessLedger;
use clean_slate_store::home_migration::start;
use clean_slate_store::service::serve_recorded;
use clean_slate_store::ObjectStore;

use crate::capability::revoke_for_resource;
use crate::diagnostics::log::{capture_test_log, take_test_log};
use crate::mm::shared_buffer::drain_pending;
use crate::mm::shared_buffer::object_io::{
    allocate_for_test, is_reclaimed, pin_for_holder, test_frames,
};
use crate::sched::wait::{
    pending_wake_keys_for_tests, register_waiter_for_tests, waiters_of_for_tests,
};

const CLIENT: HolderId = HolderId(8_260);
const OTHER: HolderId = HolderId(8_261);
const SERVICE: HolderId = HolderId(8_270);
const NEXT: HolderId = HolderId(8_271);

const FAILED: [u64; 5] = [
    OBJECT_OP_RENAME,
    OBJECT_OP_REMOVE,
    OBJECT_OP_DELETE,
    OBJECT_OP_CREATE_FILE,
    OBJECT_OP_CREATE_FOLDER,
];
const SENT_AGAIN: [u64; 10] = [
    OBJECT_OP_READ,
    OBJECT_OP_READ_AT,
    OBJECT_OP_LOOKUP,
    OBJECT_OP_LIST,
    OBJECT_OP_OPEN_FOLDER,
    OBJECT_OP_WRITE,
    OBJECT_OP_WRITE_AT,
    OBJECT_OP_TRUNCATE,
    OBJECT_OP_COMMIT,
    OBJECT_OP_V2_REQUEST,
];

fn role() -> ResourceRef {
    ResourceRef::object(OBJECT_SERVICE_ROLE_ID)
}

fn launch(service: HolderId) {
    grant_root(service, role(), Rights::INSPECT).expect("role");
}

/// What the teardown hook `ObjectQueues` runs for a process that ends.
fn ends(holder: HolderId) {
    recover_object_queue_for_service_holder_exit(holder);
    reclaim_object_requests_for_holder(holder);
}

fn submit(client: HolderId, op: u64) -> u64 {
    let bytes = [b'a'; V2_FRAME_PAYLOAD_BYTES];
    queue_mut()
        .submit_native_at(client, op, 7, 0, 0, &bytes)
        .expect("a slot")
}

fn taken_by(service: HolderId) -> Option<u64> {
    let (request, _) = queue_mut().next_request(false, service)?;
    Some(request.request_id)
}

fn poll(client: HolderId, request: u64) -> Result<u64, SyscallQueueError> {
    queue_mut().poll(client, request, &mut [0u8; OBJECT_MAX_PAYLOAD_BYTES])
}

const PENDING: Result<u64, SyscallQueueError> = Ok(OBJECT_STATUS_PENDING);
const EIO: Result<u64, SyscallQueueError> = Err(SyscallQueueError::CompletionStatus(STATUS_EIO));

#[test]
fn a_change_in_service_fails_and_is_never_handed_out_again() {
    launch(SERVICE);
    for op in FAILED {
        let request = submit(CLIENT, op);
        assert_eq!(taken_by(SERVICE), Some(request), "{op}");
        capture_test_log();
        ends(SERVICE);
        assert!(
            take_test_log().contains("[CAP ] object queue failed in-service=1\n"),
            "{op}"
        );
        assert_eq!(taken_by(NEXT), None, "{op}");
        assert_eq!(
            queue_mut().service_complete(request, 0, &[]),
            Err(SyscallQueueError::InvalidRequest),
            "{op}: no completion changes the answer"
        );
        assert_eq!(poll(CLIENT, request), EIO, "{op}");
        assert_eq!(
            poll(CLIENT, request),
            Err(SyscallQueueError::InvalidRequest),
            "{op}: the poll freed the slot"
        );
    }
    // `OBJECT_SUBOP_SUBMIT`'s delete polls the object status itself.
    let delete = queue_mut()
        .submit(CLIENT, OBJECT_OP_DELETE, 7, 0, &[])
        .unwrap();
    assert_eq!(taken_by(SERVICE), Some(delete));
    ends(SERVICE);
    assert_eq!(
        poll(CLIENT, delete),
        Err(SyscallQueueError::CompletionStatus(
            OBJECT_STATUS_STORE_ERROR
        ))
    );
}

#[test]
fn every_other_request_in_service_goes_to_the_next_instance() {
    launch(SERVICE);
    for op in SENT_AGAIN {
        let request = submit(CLIENT, op);
        assert_eq!(taken_by(SERVICE), Some(request), "{op}");
        ends(SERVICE);
        assert_eq!(poll(CLIENT, request), PENDING, "{op}");
        assert_eq!(taken_by(NEXT), Some(request), "{op}");
        reclaim_object_requests_for_holder(CLIENT);
    }
}

#[test]
fn a_request_still_waiting_goes_to_the_next_instance_whatever_its_kind() {
    launch(SERVICE);
    for op in FAILED.into_iter().chain(SENT_AGAIN) {
        let in_service = submit(OTHER, OBJECT_OP_RENAME);
        assert_eq!(taken_by(SERVICE), Some(in_service));
        let waiting = submit(CLIENT, op);
        ends(SERVICE);
        assert_eq!(poll(OTHER, in_service), EIO, "{op}");
        assert_eq!(poll(CLIENT, waiting), PENDING, "{op}");
        assert_eq!(taken_by(NEXT), Some(waiting), "{op}");
        reclaim_object_requests_for_holder(CLIENT);
    }
}

/// A service that lost its role before its teardown still took the change. What it had of other
/// kinds stays in service, as before #826. Another process's end touches neither.
#[test]
fn a_change_fails_when_the_role_was_revoked_first() {
    launch(SERVICE);
    let change = submit(CLIENT, OBJECT_OP_REMOVE);
    let read = submit(OTHER, OBJECT_OP_READ_AT);
    assert_eq!(taken_by(SERVICE), Some(change));
    assert_eq!(taken_by(SERVICE), Some(read));
    ends(NEXT);
    assert_eq!(poll(CLIENT, change), PENDING);
    revoke_for_resource(role());
    ends(SERVICE);
    assert_eq!(poll(CLIENT, change), EIO);
    assert_eq!(poll(OTHER, read), PENDING);
    assert_eq!(taken_by(NEXT), None);
}

/// No v1 change takes a shared buffer today; one that did would give its pin back once.
#[test]
fn a_failed_change_gives_its_buffer_back_once() {
    launch(SERVICE);
    let mut frames = test_frames(64);
    for client_first in [false, true] {
        let (buffer, root) = allocate_for_test(CLIENT.0, 4096, &mut frames);
        pin_for_holder(CLIENT, root.encode(), Rights::READ, 0, 16).expect("pin");
        let request = queue_mut()
            .submit_staged(CLIENT, OBJECT_OP_RENAME, 7, 0, 0, 16, buffer, 0)
            .unwrap();
        assert_eq!(taken_by(SERVICE), Some(request));
        revoke_for_resource(buffer.resource_ref());
        drain_pending(&mut frames);
        assert!(!is_reclaimed(buffer), "pinned while in service");
        // The client ends at the same time, before or after the service: a second unpin
        // would underflow the count.
        if client_first {
            ends(CLIENT);
            ends(SERVICE);
        } else {
            ends(SERVICE);
            ends(CLIENT);
        }
        drain_pending(&mut frames);
        assert!(is_reclaimed(buffer), "client first: {client_first}");
        assert_eq!(
            poll(CLIENT, request),
            Err(SyscallQueueError::InvalidRequest)
        );
        assert_eq!(taken_by(NEXT), None);
    }
}

#[test]
fn a_failed_changes_client_is_woken_once() {
    launch(SERVICE);
    crate::process::register_test_process(CLIENT.0);
    let generation = crate::process::live_instance_generation(CLIENT.0).expect("registered");
    let request = submit(CLIENT, OBJECT_OP_CREATE_FILE);
    assert_eq!(taken_by(SERVICE), Some(request));
    let waits = || {
        register_waiter_for_tests(CLIENT.0, generation, 7, object_request_wait_key(request));
    };
    waits();
    recover_object_queue_for_service_holder_exit(SERVICE);
    assert_eq!(waiters_of_for_tests(CLIENT.0), 0, "woken");
    waits();
    recover_object_queue_for_service_holder_exit(SERVICE);
    assert_eq!(waiters_of_for_tests(CLIENT.0), 1, "not a second time");
    assert!(!pending_wake_keys_for_tests().contains(&object_request_wait_key(request).0));
}

/// A file picker's save names no file, so nothing is granted.
#[test]
fn a_picks_create_in_service_grants_nothing() {
    launch(SERVICE);
    let request = submit(CLIENT, OBJECT_OP_CREATE_FILE);
    let ticket = PickTicket {
        session: 1,
        mode: PICK_MODE_SAVE,
        parent: 0,
        parent_resource: HOME_DIRECTORY_ID,
    };
    queue_mut().set_pick(request, ticket);
    assert_eq!(taken_by(SERVICE), Some(request));
    ends(SERVICE);
    assert_eq!(
        queue_mut().done_pick(CLIENT, request),
        Some(DonePick { ticket, file: None })
    );
    assert_eq!(poll(CLIENT, request), EIO);
}

/// Where in a request's life the storage service ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    /// Queued, not handed out.
    Waiting,
    /// Handed out, nothing done.
    Before,
    /// Carried out, not answered.
    After,
}

/// The kernel's queue, and the real storage service's request handling on a real store. An end
/// of the service leaves only the durable bytes; the next instance mounts them.
struct Machine {
    store: Option<ObjectStore<FakeBlockDevice>>,
    service: HolderId,
    ops: Vec<u64>,
    end: Option<(usize, End)>,
}

impl Machine {
    fn new() -> Self {
        let geometry = BlockGeometry::new(BlockDeviceId::new(26), 512, 2048, 8, false).unwrap();
        let store = ObjectStore::format(FakeBlockDevice::new(geometry).unwrap()).unwrap();
        revoke_for_resource(role());
        launch(SERVICE);
        Self {
            store: Some(start(store).unwrap().0),
            service: SERVICE,
            ops: Vec::new(),
            end: None,
        }
    }

    fn restart(&mut self) {
        let device = self.store.take().unwrap().into_inner();
        let device =
            FakeBlockDevice::from_durable_bytes(device.geometry(), device.durable_bytes()).unwrap();
        self.store = Some(start(ObjectStore::mount(device).unwrap()).unwrap().0);
        ends(self.service);
        revoke_for_resource(role());
        self.service = HolderId(self.service.0 + 1);
        launch(self.service);
    }

    fn serve(&mut self, end: Option<End>) {
        if end == Some(End::Waiting) {
            return self.restart();
        }
        let Some((request, _)) = queue_mut().next_request(false, self.service) else {
            return;
        };
        if end == Some(End::Before) {
            return self.restart();
        }
        let payload: &[u8] = match request.op {
            OBJECT_OP_READ_AT => &[],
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
        if end == Some(End::After) {
            return self.restart();
        }
        queue_mut()
            .service_complete(request.request_id, status, read.as_deref().unwrap_or(&[]))
            .unwrap();
    }
}

impl Syscalls for Machine {
    fn syscall(&mut self, nr: u64, args: [u64; 6]) -> u64 {
        assert_eq!(nr, SYSCALL_NR_CAP_OBJECT);
        if args[0] == OBJECT_SUBOP_SUBMIT_AT {
            // SAFETY: the descriptor the runtime encoded, alive for the call.
            let descriptor = unsafe {
                core::slice::from_raw_parts(args[2] as *const u8, OBJECT_SUBMIT_AT_BYTES)
            };
            let submit = ObjectSubmitAt::decode(descriptor).unwrap();
            let mut payload = [0u8; OBJECT_MAX_PAYLOAD_BYTES];
            let len = submit.payload_len();
            if len > 0 {
                // SAFETY: the program's own bytes, alive for the call.
                payload[..len].copy_from_slice(unsafe {
                    core::slice::from_raw_parts(submit.data as *const u8, len)
                });
            }
            let id = queue_mut()
                .submit_native_at(
                    CLIENT,
                    submit.op,
                    submit.object_id,
                    0,
                    submit.offset,
                    &payload[..queued_len(&submit)],
                )
                .unwrap();
            // The handle is the home folder's id.
            queue_mut().set_origin(id, 0, args[1]);
            let at = self.ops.len();
            self.ops.push(submit.op);
            let end = self.end.filter(|end| end.0 == at).map(|end| end.1);
            self.serve(end);
            return id;
        }
        assert_eq!(args[0], OBJECT_SUBOP_POLL);
        let mut out = [0u8; OBJECT_MAX_PAYLOAD_BYTES];
        let room = args[2] as usize;
        let mut polled = queue_mut().poll(CLIENT, args[1], &mut out[..room]);
        if polled == PENDING {
            // The program sleeps; the new instance takes what it was given.
            self.serve(None);
            polled = queue_mut().poll(CLIENT, args[1], &mut out[..room]);
        }
        match polled {
            Ok(read) => {
                if read > 0 && room > 0 {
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
}

const HOME: Folder = Folder::new(HOME_DIRECTORY_ID, HOME_DIRECTORY_ID);

/// The files of `names` in home, with their bytes.
fn files(machine: &mut Machine, names: &[&str]) -> BTreeMap<String, Vec<u8>> {
    let mut found = BTreeMap::new();
    for name in names {
        let record = match HOME.lookup(machine, name.as_bytes()) {
            Ok(record) => record,
            Err(error) => {
                let absent = clean_slate_native_abi::status::STATUS_ENOENT;
                assert_eq!(error, Error::Failed(absent));
                continue;
            }
        };
        let mut out = [0u8; 64];
        let read = HOME.file(&record).read_at(machine, 0, &mut out).unwrap();
        found.insert((*name).into(), out[..read].to_vec());
    }
    found
}

/// Runs `line` in the native shell, over the files `from` and `to` in home, with the service
/// ending at each of its requests in each way. Only its one change (`op`) may fail, and then
/// only when it was in service; the disk then holds `undone` or `done`, by what was carried out.
fn shell_line(line: &str, op: u64, undone: &[(&str, &[u8])], done: &[(&str, &[u8])]) {
    let run = |end: Option<(usize, End)>| {
        let mut machine = Machine::new();
        for (name, bytes) in [("from", b"new"), ("to", b"old")] {
            let file = HOME.create_file(&mut machine, name.as_bytes()).unwrap();
            HOME.file(&file).write_at(&mut machine, 0, bytes).unwrap();
            HOME.commit(&mut machine).unwrap();
        }
        machine.ops.clear();
        machine.end = end;
        let mut shell = Shell::new(7);
        shell.state.home = Some(HOME);
        let mut out: Vec<u8> = Vec::new();
        let status = shell.run_line(line, &mut machine, &mut out);
        let ops = core::mem::take(&mut machine.ops);
        machine.end = None;
        // What is durable: read by one more instance.
        machine.restart();
        let files = files(&mut machine, &["from", "to", "fresh"]);
        (status, String::from_utf8(out).unwrap(), files, ops)
    };
    let holds = |files: &[(&str, &[u8])]| -> BTreeMap<String, Vec<u8>> {
        files
            .iter()
            .map(|(name, bytes)| ((*name).into(), bytes.to_vec()))
            .collect()
    };
    let (status, said, files, ops) = run(None);
    assert_eq!((status, said.as_str()), (0, ""), "{line}");
    assert_eq!(files, holds(done), "{line}");
    assert_eq!(ops.iter().filter(|each| **each == op).count(), 1, "{line}");
    for (at, each) in ops.iter().enumerate() {
        for end in [End::Waiting, End::Before, End::After] {
            let (status, said, files, repeated) = run(Some((at, end)));
            let case = format!("{line}: request {at} (op {each}) {end:?}");
            assert_eq!(repeated, ops, "{case}: the program repeats nothing");
            if *each == op && end != End::Waiting {
                assert_eq!(status, 1, "{case}");
                assert!(said.ends_with(": storage I/O error\n"), "{case}: {said}");
                let on_disk = if end == End::After { done } else { undone };
                assert_eq!(files, holds(on_disk), "{case}");
            } else {
                assert_eq!((status, said.as_str()), (0, ""), "{case}");
                assert_eq!(files, holds(done), "{case}");
            }
        }
    }
}

const BOTH: &[(&str, &[u8])] = &[("from", b"new"), ("to", b"old")];

#[test]
fn mv_says_an_error_when_storage_ends_in_its_rename() {
    shell_line("mv from to", OBJECT_OP_RENAME, BOTH, &[("to", b"new")]);
}

#[test]
fn rm_says_an_error_when_storage_ends_in_its_remove() {
    shell_line("rm from", OBJECT_OP_REMOVE, BOTH, &[("to", b"old")]);
}

#[test]
fn touch_says_an_error_when_storage_ends_in_its_create() {
    let done: &[(&str, &[u8])] = &[("from", b"new"), ("to", b"old"), ("fresh", b"")];
    shell_line("touch fresh", OBJECT_OP_CREATE_FILE, BOTH, done);
}

/// The two kinds no command of the shell sends, against the store: what was done is not undone,
/// and what was not done is not done later.
#[test]
fn a_create_folder_and_a_delete_are_done_once_or_not_at_all() {
    for end in [End::Before, End::After] {
        let mut machine = Machine::new();
        let file = HOME.create_file(&mut machine, b"from").unwrap();
        machine.ops.clear();
        machine.end = Some((0, end));
        assert_eq!(
            HOME.create_folder(&mut machine, b"to").unwrap_err(),
            Error::Failed(STATUS_EIO)
        );
        machine.end = None;
        let made = HOME.lookup(&mut machine, b"to").is_ok();
        assert_eq!(made, end == End::After, "{end:?}");

        let delete = queue_mut()
            .submit_native_at(CLIENT, OBJECT_OP_DELETE, file.id, 0, 0, &[])
            .unwrap();
        queue_mut().set_origin(delete, 0, HOME_DIRECTORY_ID);
        machine.serve(Some(end));
        machine.serve(None);
        assert_eq!(poll(CLIENT, delete), EIO);
        let gone = HOME.lookup(&mut machine, b"from").is_err();
        assert_eq!(gone, end == End::After, "{end:?}");
    }
}

/// An app's removal (#561) is reported while its remove is in service. One reported before the
/// service ended is on record once: nothing may report it again.
#[test]
fn a_removal_is_reported_by_the_instance_that_did_it_only() {
    use clean_slate_native_abi::apps::{APPS_DIRECTORY_ID, INSTALL_RECORD_BYTES};
    const RECORD: u64 = 1 << 63 | 5;
    launch(SERVICE);
    let request = queue_mut()
        .submit_native_at(CLIENT, OBJECT_OP_REMOVE, APPS_DIRECTORY_ID, 0, 0, b"a.app")
        .unwrap();
    queue_mut().set_origin(request, 3, APPS_DIRECTORY_ID);
    assert_eq!(taken_by(SERVICE), Some(request));
    let report = || {
        queue_mut()
            .take_app_record_facts(request, RECORD, true, &[0; INSTALL_RECORD_BYTES])
            .is_some()
    };
    assert!(report());
    ends(SERVICE);
    assert!(!report());
    assert_eq!(taken_by(NEXT), None);
    assert!(!report());
}
