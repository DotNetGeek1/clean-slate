//! #826, host tests of the rule ([`super::lost`]) on the kernel's queue: what each event does to
//! the clients that rely on changes that are not durable. The storage service's answers are given
//! by the tests; `object_lost_saves.rs` has the real ones.

use super::*;

use std::collections::{BTreeMap, BTreeSet};
use std::vec::Vec;

use clean_slate_native_abi::status::STATUS_EIO;
use clean_slate_service_fixtures::{OBJECT_STATUS_NOT_FOUND, OBJECT_STATUS_OK};

use crate::capability::revoke_for_resource;
use crate::diagnostics::log::{capture_test_log, take_test_log};
use crate::limits::PROCESS_REGISTRY_CAPACITY;
use crate::mm::shared_buffer::drain_pending;
use crate::mm::shared_buffer::object_io::{
    allocate_for_test, is_reclaimed, pin_for_holder, test_frames,
};
use crate::sched::wait::{register_waiter_for_tests, waiters_of_for_tests};

const A: HolderId = HolderId(8_301);
const B: HolderId = HolderId(8_302);
const C: HolderId = HolderId(8_303);
/// The storage service's instances, one after the other.
const S1: HolderId = HolderId(8_311);
const S2: HolderId = HolderId(8_312);
const S3: HolderId = HolderId(8_313);

const OK: u64 = OBJECT_STATUS_OK;
const FAILED: u64 = OBJECT_STATUS_STORE_ERROR;
const NOT_FOUND: u64 = OBJECT_STATUS_NOT_FOUND;

const STAGING: [u64; 2] = [OBJECT_OP_WRITE_AT, OBJECT_OP_TRUNCATE];
/// Every committing request but the commit itself.
const COMMITTING: [u64; 6] = [
    OBJECT_OP_WRITE,
    OBJECT_OP_DELETE,
    OBJECT_OP_CREATE_FILE,
    OBJECT_OP_CREATE_FOLDER,
    OBJECT_OP_RENAME,
    OBJECT_OP_REMOVE,
];
const READS: [u64; 5] = [
    OBJECT_OP_READ,
    OBJECT_OP_READ_AT,
    OBJECT_OP_LOOKUP,
    OBJECT_OP_LIST,
    OBJECT_OP_OPEN_FOLDER,
];

const EIO: Result<u64, SyscallQueueError> = Err(SyscallQueueError::CompletionStatus(STATUS_EIO));

/// `service` starts as the storage service: its handle on the role.
fn launch(service: HolderId) -> u64 {
    let role = ResourceRef::object(OBJECT_SERVICE_ROLE_ID);
    revoke_for_resource(role);
    grant_root(service, role, Rights::INSPECT)
        .expect("role")
        .encode()
}

/// What the teardown hook `ObjectQueues` runs for a process that ends.
fn ends(holder: HolderId) {
    recover_object_queue_for_service_holder_exit(holder);
    reclaim_object_requests_for_holder(holder);
}

fn submit(client: HolderId, op: u64) -> u64 {
    queue_mut()
        .submit_native_at(client, op, 7, 0, 0, b"abc")
        .expect("a slot")
}

/// The request `service` is handed, as `SERVICE_NEXT` hands it.
fn taken_by(service: HolderId) -> Option<u64> {
    match session::service_next_for(service, 0).expect("an instance of a v4 disk") {
        Some(session::ServiceNext::Request(request, _)) => Some(request.request_id),
        _ => None,
    }
}

fn poll(client: HolderId, request: u64) -> Result<u64, SyscallQueueError> {
    queue_mut().poll(client, request, &mut [0u8; OBJECT_MAX_PAYLOAD_BYTES])
}

fn complete(request: u64, status: u64) {
    queue_mut().service_complete(request, status, &[]).unwrap();
}

/// `client` asks `op`, and `service` answers it with `status` if it is handed the request.
fn ask(
    service: HolderId,
    client: HolderId,
    op: u64,
    status: u64,
) -> Result<u64, SyscallQueueError> {
    let request = submit(client, op);
    if let Some(taken) = taken_by(service) {
        assert_eq!(taken, request);
        complete(request, status);
    }
    poll(client, request)
}

/// Whether the kernel refuses `client`'s `op` itself. Otherwise `service` does it.
fn refused(service: HolderId, client: HolderId, op: u64) -> bool {
    let request = submit(client, op);
    let taken = taken_by(service);
    if taken.is_some() {
        complete(request, OK);
        assert_eq!(poll(client, request), Ok(0));
    } else {
        assert_eq!(poll(client, request), EIO);
    }
    taken.is_none()
}

/// A crash of `service`, after which `next` runs: the clients that lost something.
fn crash(service: HolderId, next: HolderId) -> usize {
    capture_test_log();
    ends(service);
    launch(next);
    let log = take_test_log();
    let Some(at) = log.find("object queue lost staged changes clients=") else {
        return 0;
    };
    assert_eq!(log.matches("lost staged changes").count(), 1);
    let count = log[at..].lines().next().unwrap().rsplit('=').next();
    count.unwrap().parse().unwrap()
}

#[test]
fn every_op_that_needs_write_is_a_change_and_no_other() {
    for op in 0..64 {
        let writes = required_rights(op).is_some_and(|rights| rights.contains(Rights::WRITE));
        assert_eq!(lost::change_of(op).is_some(), writes, "{op}");
    }
    assert_eq!(lost::change_of(OBJECT_OP_V2_REQUEST), None);
}

#[test]
fn after_a_staged_change_the_next_change_of_any_kind_is_refused_once() {
    for staged in STAGING {
        for next in STAGING.into_iter().chain(COMMITTING) {
            launch(S1);
            assert_eq!(ask(S1, A, staged, OK), Ok(0));
            assert_eq!(crash(S1, S2), 1);
            for read in READS {
                assert!(!refused(S2, A, read), "{read}: a read passes");
            }
            assert!(refused(S2, A, next), "{staged} {next}");
            assert!(!refused(S2, A, next), "{staged} {next}: once");
            assert!(!refused(S2, A, OBJECT_OP_COMMIT), "it changed something");
            ends(S2);
            ends(A);
        }
    }
}

#[test]
fn commits_stay_refused_until_a_change_succeeds() {
    launch(S1);
    assert_eq!(ask(S1, A, OBJECT_OP_WRITE_AT, OK), Ok(0));
    assert_eq!(crash(S1, S2), 1);
    for _ in 0..3 {
        assert!(refused(S2, A, OBJECT_OP_COMMIT));
    }
    // A change that fails is none, and a read is none.
    assert_eq!(ask(S2, A, OBJECT_OP_WRITE_AT, NOT_FOUND), {
        let status = object_status_to_native(NOT_FOUND);
        Err(SyscallQueueError::CompletionStatus(status))
    });
    assert!(!refused(S2, A, OBJECT_OP_READ_AT));
    assert!(refused(S2, A, OBJECT_OP_COMMIT));
    assert!(!refused(S2, A, OBJECT_OP_TRUNCATE));
    assert!(!refused(S2, A, OBJECT_OP_COMMIT));
    assert!(!refused(S2, A, OBJECT_OP_COMMIT));
}

#[test]
fn a_crash_with_everything_durable_marks_no_one() {
    for commit in COMMITTING.into_iter().chain([OBJECT_OP_COMMIT]) {
        launch(S1);
        assert_eq!(ask(S1, A, OBJECT_OP_WRITE_AT, OK), Ok(0));
        assert_eq!(ask(S1, B, OBJECT_OP_READ_AT, OK), Ok(0));
        // Anyone's good commit makes everything durable.
        assert_eq!(ask(S1, C, commit, OK), Ok(0), "{commit}");
        assert_eq!(crash(S1, S2), 0, "{commit}");
        for client in [A, B, C] {
            assert!(!refused(S2, client, OBJECT_OP_COMMIT), "{commit}");
        }
        ends(S2);
    }
    assert_eq!(queue_mut().lost.in_use(), 0);
}

/// A staged change that was not answered is sent to the next instance, which does it: with
/// nothing else lost, the client goes on as if nothing had happened.
#[test]
fn a_first_change_in_service_or_waiting_is_done_by_the_next_instance() {
    for in_service in [false, true] {
        launch(S1);
        let request = submit(A, OBJECT_OP_WRITE_AT);
        if in_service {
            assert_eq!(taken_by(S1), Some(request));
        }
        assert_eq!(crash(S1, S2), 0);
        assert_eq!(taken_by(S2), Some(request));
        complete(request, OK);
        assert_eq!(poll(A, request), Ok(0));
        assert!(!refused(S2, A, OBJECT_OP_COMMIT));
        ends(S2);
    }
}

#[test]
fn a_change_waiting_or_in_service_at_the_crash_is_refused_at_the_hand_over() {
    for op in STAGING.into_iter().chain([OBJECT_OP_COMMIT]) {
        for in_service in [false, true] {
            launch(S1);
            assert_eq!(ask(S1, A, OBJECT_OP_WRITE_AT, OK), Ok(0));
            let request = submit(A, op);
            if in_service {
                assert_eq!(taken_by(S1), Some(request));
            }
            assert_eq!(crash(S1, S2), 1);
            assert_eq!(
                poll(A, request),
                Ok(OBJECT_STATUS_PENDING),
                "until it starts"
            );
            assert_eq!(taken_by(S2), None, "{op}: the service never sees it");
            assert_eq!(poll(A, request), EIO);
            ends(S2);
            ends(A);
        }
    }
}

/// A change that must not run twice, in service at the crash, is answered with the error at once.
/// For a client that lost something it is the one error: the next change passes, its commits do
/// not before that. A client that lost nothing gains no refusal by it, commits included.
#[test]
fn the_error_of_a_change_in_service_tells_its_client_of_a_loss() {
    for op in COMMITTING.into_iter().filter(|op| runs_once(*op)) {
        for (lost, commits_first) in [(false, true), (true, true), (true, false)] {
            launch(S1);
            if lost {
                assert_eq!(ask(S1, A, OBJECT_OP_WRITE_AT, OK), Ok(0));
            }
            let request = submit(A, op);
            assert_eq!(taken_by(S1), Some(request));
            assert_eq!(crash(S1, S2), usize::from(lost), "{op}");
            assert_eq!(poll(A, request), EIO, "{op}: before any instance asks");
            if commits_first {
                assert_eq!(refused(S2, A, OBJECT_OP_COMMIT), lost, "{op}");
            }
            assert!(!refused(S2, A, OBJECT_OP_REMOVE), "{op}: told once");
            assert!(!refused(S2, A, OBJECT_OP_COMMIT), "{op}");
            ends(S2);
            ends(A);
        }
    }
}

/// It tells its own client alone, also when the role was revoked first.
#[test]
fn the_error_of_a_change_in_service_tells_no_other_client() {
    launch(S1);
    assert_eq!(ask(S1, A, OBJECT_OP_WRITE_AT, OK), Ok(0));
    assert!(!refused(S1, B, OBJECT_OP_READ_AT));
    let request = submit(A, OBJECT_OP_RENAME);
    assert_eq!(taken_by(S1), Some(request));
    revoke_for_resource(ResourceRef::object(OBJECT_SERVICE_ROLE_ID));
    assert_eq!(crash(S1, S2), 2);
    assert_eq!(poll(A, request), EIO);
    assert!(!refused(S2, A, OBJECT_OP_REMOVE));
    assert!(refused(S2, B, OBJECT_OP_REMOVE));
}

/// The others' requests go on, oldest first, and a refused one is not in their way.
#[test]
fn a_refusal_holds_up_no_one() {
    launch(S1);
    assert_eq!(ask(S1, A, OBJECT_OP_WRITE_AT, OK), Ok(0));
    assert_eq!(crash(S1, S2), 1);
    let refused = submit(A, OBJECT_OP_RENAME);
    let other = submit(B, OBJECT_OP_RENAME);
    assert_eq!(taken_by(S2), Some(other));
    assert_eq!(poll(A, refused), EIO);
}

/// `B` only read, but what it read is gone.
#[test]
fn a_client_that_was_answered_while_something_was_not_durable_is_told_too() {
    for (op, status) in [
        (OBJECT_OP_READ_AT, OK),
        (OBJECT_OP_LOOKUP, NOT_FOUND),
        (OBJECT_OP_CREATE_FILE, NOT_FOUND),
    ] {
        launch(S1);
        assert_eq!(ask(S1, A, OBJECT_OP_WRITE_AT, OK), Ok(0));
        let _ = ask(S1, B, op, status);
        assert_eq!(crash(S1, S2), 2);
        assert!(refused(S2, B, OBJECT_OP_RENAME), "{op}");
        assert!(refused(S2, A, OBJECT_OP_RENAME), "{op}");
        assert!(!refused(S2, C, OBJECT_OP_RENAME), "{op}");
        ends(S2);
        ends(A);
        ends(B);
    }
}

/// `A`'s remove failed at its commit, so it is staged: `B` is told "not found" of a file that is
/// back after the crash, and would rename another file over it.
#[test]
fn not_found_from_anothers_failed_remove_is_not_relied_on_after_a_crash() {
    for op in COMMITTING.into_iter().chain([OBJECT_OP_COMMIT]) {
        launch(S1);
        assert_eq!(ask(S1, A, op, FAILED), EIO, "{op}");
        assert!(ask(S1, B, OBJECT_OP_LOOKUP, NOT_FOUND).is_err());
        assert_eq!(crash(S1, S2), 2, "{op}");
        assert!(refused(S2, B, OBJECT_OP_RENAME), "{op}");
        ends(S2);
        ends(A);
        ends(B);
    }
}

#[test]
fn anothers_commit_after_the_crash_clears_neither_state() {
    launch(S1);
    assert_eq!(ask(S1, A, OBJECT_OP_WRITE_AT, OK), Ok(0));
    assert!(!refused(S1, B, OBJECT_OP_READ_AT));
    assert_eq!(crash(S1, S2), 2);
    assert!(refused(S2, A, OBJECT_OP_COMMIT));
    for _ in 0..2 {
        assert!(!refused(S2, C, OBJECT_OP_RENAME));
        assert!(!refused(S2, C, OBJECT_OP_COMMIT));
    }
    assert!(refused(S2, A, OBJECT_OP_COMMIT), "told, and no change yet");
    assert!(refused(S2, B, OBJECT_OP_REMOVE), "not told yet");
}

#[test]
fn a_second_crash_keeps_what_the_first_left_and_adds_its_own() {
    launch(S1);
    for client in [A, B, C] {
        assert_eq!(ask(S1, client, OBJECT_OP_WRITE_AT, OK), Ok(0));
    }
    assert_eq!(crash(S1, S2), 3);
    // A stays untold, B is told, C is told and staged again.
    assert!(refused(S2, B, OBJECT_OP_COMMIT));
    assert!(refused(S2, C, OBJECT_OP_WRITE_AT));
    assert!(!refused(S2, C, OBJECT_OP_WRITE_AT));
    assert_eq!(crash(S2, S3), 1);
    assert!(refused(S3, A, OBJECT_OP_WRITE_AT));
    assert!(!refused(S3, B, OBJECT_OP_READ_AT));
    assert!(refused(S3, B, OBJECT_OP_COMMIT));
    assert!(!refused(S3, B, OBJECT_OP_WRITE_AT));
    assert!(refused(S3, C, OBJECT_OP_WRITE_AT));
}

#[test]
fn a_client_that_ends_leaves_no_mark_to_the_next_holder_of_its_id() {
    launch(S1);
    for told in [false, true] {
        assert_eq!(ask(S1, A, OBJECT_OP_WRITE_AT, OK), Ok(0));
        assert_eq!(crash(S1, S2), 1);
        if told {
            assert!(refused(S2, A, OBJECT_OP_COMMIT));
        }
        ends(A);
        assert_eq!(queue_mut().lost.in_use(), 0);
        assert!(!refused(S2, A, OBJECT_OP_COMMIT));
        ends(S2);
        launch(S1);
    }
}

/// The service does what it had in service for a client that ended, and nobody is answered: what
/// others read from then on may be lost.
#[test]
fn a_change_in_service_whose_client_ended_counts_as_not_durable() {
    for op in STAGING.into_iter().chain(COMMITTING) {
        launch(S1);
        let change = submit(A, op);
        assert_eq!(taken_by(S1), Some(change));
        ends(A);
        assert_eq!(
            queue_mut().service_complete(change, OK, &[]),
            Err(SyscallQueueError::InvalidRequest)
        );
        assert!(!refused(S1, B, OBJECT_OP_READ_AT));
        assert_eq!(crash(S1, S2), 1, "{op}");
        assert!(refused(S2, B, OBJECT_OP_WRITE_AT), "{op}");
        ends(S2);
        ends(B);
    }
    // Not when it had a read there, nor when that instance is gone.
    launch(S1);
    let read = submit(A, OBJECT_OP_READ_AT);
    assert_eq!(taken_by(S1), Some(read));
    ends(A);
    assert!(!refused(S1, B, OBJECT_OP_READ_AT));
    let change = submit(A, OBJECT_OP_WRITE_AT);
    assert_eq!(taken_by(S1), Some(change));
    revoke_for_resource(ResourceRef::object(OBJECT_SERVICE_ROLE_ID));
    assert_eq!(crash(S1, S2), 0);
    ends(A);
    assert!(!refused(S2, B, OBJECT_OP_READ_AT));
    assert_eq!(crash(S2, S3), 0);
}

#[test]
fn a_service_whose_role_was_revoked_first_still_lost_what_it_held() {
    launch(S1);
    assert_eq!(ask(S1, A, OBJECT_OP_WRITE_AT, OK), Ok(0));
    revoke_for_resource(ResourceRef::object(OBJECT_SERVICE_ROLE_ID));
    assert_eq!(crash(S1, S2), 1);
    assert!(refused(S2, A, OBJECT_OP_COMMIT));
}

/// Another process's end is no crash, whatever it is.
#[test]
fn only_the_end_of_the_instance_that_holds_the_changes_loses_them() {
    launch(S1);
    assert_eq!(ask(S1, A, OBJECT_OP_WRITE_AT, OK), Ok(0));
    capture_test_log();
    ends(B);
    ends(S2);
    assert!(!take_test_log().contains("lost staged changes"));
    assert!(!refused(S1, A, OBJECT_OP_COMMIT));
}

#[test]
fn an_orderly_stop_loses_nothing() {
    launch(S1);
    assert_eq!(ask(S1, A, OBJECT_OP_WRITE_AT, OK), Ok(0));
    storage_service_saved(B);
    storage_service_saved(S1);
    assert_eq!(crash(S1, S2), 0);
    assert!(!refused(S2, A, OBJECT_OP_COMMIT));
}

/// An instance that takes session ends (a SlateFS disk) refuses every v1 change, and nothing is
/// staged by that.
#[test]
fn a_slatefs_instance_makes_no_mark() {
    let role = launch(S1);
    assert_eq!(session::report_boot_epoch(S1, role, 5), 0);
    let flags = ServiceNextArgs {
        takes_session_ends: true,
        deadline_us: None,
    }
    .encode();
    for op in STAGING.into_iter().chain(COMMITTING) {
        let request = submit(A, op);
        let next = session::service_next_for(S1, flags).unwrap();
        assert!(matches!(next, Some(session::ServiceNext::Request(..))));
        complete(request, FAILED);
        assert_eq!(poll(A, request), EIO);
        assert_eq!(queue_mut().lost.in_use(), 0, "{op}");
    }
    // Nor does a change whose client ended.
    submit(A, OBJECT_OP_WRITE_AT);
    session::service_next_for(S1, flags).unwrap();
    ends(A);
    let request = submit(B, OBJECT_OP_READ_AT);
    session::service_next_for(S1, flags).unwrap();
    complete(request, OK);
    assert_eq!(poll(B, request), Ok(0));
    assert_eq!(queue_mut().lost.in_use(), 0);
    assert_eq!(crash(S1, S2), 0);
}

/// The package loader reads for its caller, who is not answered by it; and its own request is
/// never refused.
#[test]
fn the_package_loader_makes_no_mark_and_is_never_refused() {
    launch(S1);
    assert_eq!(ask(S1, A, OBJECT_OP_WRITE_AT, OK), Ok(0));
    let load = |service| {
        let request = queue_mut()
            .submit_kernel_load_at(B, OBJECT_OP_READ_AT, 7, 0, 0, &[])
            .unwrap();
        assert_eq!(taken_by(service), Some(request));
        complete(request, OK);
        assert_eq!(queue_mut().poll_kernel_load(B, request, &mut []), Ok(0));
    };
    load(S1);
    assert_eq!(crash(S1, S2), 1, "its caller did not read");
    load(S2);
    assert!(!refused(S2, B, OBJECT_OP_COMMIT));
}

#[test]
fn a_refused_write_gives_its_buffer_back_once_and_wakes_its_client_once() {
    let mut frames = test_frames(64);
    crate::process::register_test_process(A.0);
    let generation = crate::process::live_instance_generation(A.0).expect("registered");
    for in_service in [false, true] {
        launch(S1);
        assert_eq!(ask(S1, A, OBJECT_OP_WRITE_AT, OK), Ok(0));
        let (buffer, root) = allocate_for_test(A.0, 4096, &mut frames);
        pin_for_holder(A, root.encode(), Rights::READ, 0, 16).expect("pin");
        let request = queue_mut()
            .submit_staged(A, OBJECT_OP_WRITE_AT, 7, 0, 0, 16, buffer, 0)
            .unwrap();
        if in_service {
            assert_eq!(taken_by(S1), Some(request));
        }
        revoke_for_resource(buffer.resource_ref());
        assert_eq!(crash(S1, S2), 1);
        drain_pending(&mut frames);
        assert!(!is_reclaimed(buffer), "pinned while it waits");
        let waits = || {
            register_waiter_for_tests(A.0, generation, 7, object_request_wait_key(request));
        };
        waits();
        assert_eq!(taken_by(S2), None);
        assert_eq!(waiters_of_for_tests(A.0), 0, "woken");
        drain_pending(&mut frames);
        assert!(is_reclaimed(buffer));
        waits();
        assert_eq!(taken_by(S2), None);
        assert_eq!(waiters_of_for_tests(A.0), 1, "not a second time");
        wake_all_registered(object_request_wait_key(request));
        assert_eq!(poll(A, request), EIO);
        // A second unpin would underflow the count.
        ends(S2);
        ends(A);
    }
}

/// A file picker's refused save names no file, so nothing is granted; a refused open-with is a
/// read, and passes. Nothing is recorded of a request the service never got.
#[test]
fn a_refused_pick_names_no_file_and_is_not_recorded() {
    launch(S1);
    assert_eq!(ask(S1, A, OBJECT_OP_WRITE_AT, OK), Ok(0));
    assert_eq!(crash(S1, S2), 1);
    let request = submit(A, OBJECT_OP_CREATE_FILE);
    let home = clean_slate_native_abi::directory::HOME_DIRECTORY_ID;
    queue_mut().set_origin(request, 1, home);
    let ticket = PickTicket {
        session: 1,
        mode: PICK_MODE_SAVE,
        parent: 0,
        parent_resource: home,
    };
    queue_mut().set_pick(request, ticket);
    assert_eq!(taken_by(S2), None);
    let file = 1 << 63 | 5;
    assert_eq!(
        queue_mut().access_facts(request, file, FileAccess::Create),
        None
    );
    assert_eq!(
        queue_mut().done_pick(A, request),
        Some(DonePick { ticket, file: None })
    );
    assert_eq!(poll(A, request), EIO);
}

/// An install or a removal that the kernel refuses can be reported by no one (#561).
#[test]
fn a_refused_install_or_removal_is_not_reported() {
    let bytes = [1u8; apps::INSTALL_RECORD_BYTES];
    let file = 1 << 63 | 5;
    for op in [OBJECT_OP_WRITE_AT, OBJECT_OP_REMOVE] {
        launch(S1);
        assert_eq!(ask(S1, A, OBJECT_OP_WRITE_AT, OK), Ok(0));
        assert_eq!(crash(S1, S2), 1);
        let request = queue_mut()
            .submit_native_at(A, op, file, 0, 0, &bytes)
            .unwrap();
        queue_mut().set_origin(request, 1, apps::APPS_DIRECTORY_ID);
        assert_eq!(taken_by(S2), None);
        let removed = op == OBJECT_OP_REMOVE;
        assert_eq!(
            queue_mut().take_app_record_facts(request, file, removed, &bytes),
            None
        );
        assert_eq!(poll(A, request), EIO);
        ends(A);
        ends(S2);
    }
}

/// As many clients as there can be processes, and one more: it gets an error, never an answer
/// that the kernel would not remember. A commit frees every mark.
#[test]
fn every_process_can_be_marked_and_one_more_gets_an_error() {
    launch(S1);
    let clients: Vec<HolderId> = (0..PROCESS_REGISTRY_CAPACITY as u64)
        .map(|client| HolderId(9_000 + client))
        .collect();
    for client in &clients {
        assert_eq!(ask(S1, *client, OBJECT_OP_WRITE_AT, OK), Ok(0));
    }
    assert_eq!(queue_mut().lost.in_use(), clients.len());
    for op in [OBJECT_OP_WRITE_AT, OBJECT_OP_READ_AT] {
        assert_eq!(ask(S1, A, op, OK), EIO, "{op}");
    }
    assert_eq!(ask(S1, A, OBJECT_OP_COMMIT, OK), Ok(0));
    assert_eq!(queue_mut().lost.in_use(), 0);
    for client in &clients {
        assert_eq!(ask(S1, *client, OBJECT_OP_WRITE_AT, OK), Ok(0));
    }
    assert_eq!(crash(S1, S2), clients.len());
    for client in &clients {
        assert!(refused(S2, *client, OBJECT_OP_RENAME));
        ends(*client);
    }
    assert_eq!(queue_mut().lost.in_use(), 0);
}

/// A small store beside the queue: each change is a number, staged or durable.
#[derive(Default)]
struct Store {
    staged: BTreeSet<u64>,
    durable: BTreeSet<u64>,
}

/// Three clients, each stopping its save at its first error and beginning a new one, with random
/// requests, answers and crashes. Whenever a client is told that a commit or a committing change
/// is good, every change of that save is durable, and so is every change it had read of.
#[test]
fn a_good_commit_is_never_told_of_a_lost_change() {
    let clients = [A, B, C];
    let (mut crashes, mut refusals, mut commits) = (0, 0, 0);
    for seed in 1..=400u64 {
        let mut random = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let mut below = |bound: u64| {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            random % bound
        };
        let mut service = HolderId(10_000);
        launch(service);
        let mut store = Store::default();
        // It does one request at a time: with one it never answers, it ends.
        let mut stuck = false;
        let mut next_change = 1;
        // What each client's save rests on, and its request: the op and its change.
        let mut rests: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
        let mut asked: BTreeMap<u64, (u64, u64, u64)> = BTreeMap::new();
        for _ in 0..200 {
            let client = clients[below(3) as usize];
            match below(20) {
                0 => {
                    crash(service, HolderId(service.0 + 1));
                    service = HolderId(service.0 + 1);
                    store.staged.clear();
                    stuck = false;
                    crashes += 1;
                }
                1..=9 if !asked.contains_key(&client.0) => {
                    let op = match below(10) {
                        0..=3 => OBJECT_OP_WRITE_AT,
                        4..=5 => OBJECT_OP_READ_AT,
                        6 => OBJECT_OP_RENAME,
                        _ => OBJECT_OP_COMMIT,
                    };
                    let Ok(request) = queue_mut().submit_native_at(client, op, 7, 0, 0, &[]) else {
                        continue;
                    };
                    asked.insert(client.0, (request, op, next_change));
                    next_change += 1;
                }
                _ if stuck => {}
                _ => {
                    // The service takes a request, and may never do or answer it.
                    if let Some(request) = taken_by(service) {
                        let (_, op, change) =
                            *asked.values().find(|asked| asked.0 == request).unwrap();
                        if below(6) == 0 {
                            stuck = true;
                            continue;
                        }
                        if matches!(op, OBJECT_OP_WRITE_AT | OBJECT_OP_RENAME) {
                            store.staged.insert(change);
                        }
                        let mut status = OK;
                        if matches!(op, OBJECT_OP_RENAME | OBJECT_OP_COMMIT) {
                            if below(5) == 0 {
                                status = FAILED;
                            } else {
                                store.durable.append(&mut store.staged);
                            }
                        }
                        if below(6) == 0 {
                            stuck = true;
                            continue;
                        }
                        complete(request, status);
                    }
                }
            }
            for client in clients {
                let Some(&(request, op, change)) = asked.get(&client.0) else {
                    continue;
                };
                let rests = rests.entry(client.0).or_default();
                match poll(client, request) {
                    Ok(OBJECT_STATUS_PENDING) => continue,
                    Ok(_) => {
                        // It may have seen everything staged.
                        rests.extend(&store.staged);
                        if op != OBJECT_OP_READ_AT && op != OBJECT_OP_COMMIT {
                            rests.insert(change);
                        }
                        if op == OBJECT_OP_COMMIT || op == OBJECT_OP_RENAME {
                            let lost: Vec<_> = rests.difference(&store.durable).collect();
                            assert!(lost.is_empty(), "seed {seed}: {client:?} {op} {lost:?}");
                            rests.clear();
                            commits += 1;
                        }
                    }
                    Err(error) => {
                        assert_eq!(Err(error), EIO);
                        rests.clear();
                        refusals += 1;
                    }
                }
                asked.remove(&client.0);
            }
        }
        for client in clients {
            ends(client);
        }
        ends(service);
    }
    assert!(
        crashes > 1000 && refusals > 500 && commits > 1000,
        "{crashes} {refusals} {commits}"
    );
}
