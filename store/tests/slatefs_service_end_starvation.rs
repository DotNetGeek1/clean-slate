//! A scheduling case found during #718 and fixed by #729: under a steady stream of client
//! requests (no idle step), `after_completion` gave every `HOUSEKEEPING_EVERY`-th step to queued
//! session ends before housekeeping. Ends that keep failing stay queued, and each new end the
//! kernel delivers is queued behind them. When at least `ENDS_PER_STEP` (4) ends kept failing and
//! one new end arrived per `HOUSEKEEPING_EVERY` requests, the new end made the step "progress"
//! and housekeeping never ran, so retirement was starved for as long as the stream lasted.
//!
//! The failing ends are made with the coordinator's test fault
//! `abandonment_always_refused_for_space` (every abandonment commit refused for space, as on a
//! volume below twice the commit floor, #717): four sessions hold a temporary each and end.
//! Retirement batches are not affected by that fault, so housekeeping could run.
//!
//! Since #729 the two sides take the steps in turn: with the stream of new ends the same
//! requests retire the whole backlog, as they do without it (the control), and the stuck ends
//! complete once the fault is lifted. The scheduling itself is tested in
//! `slatefs_service_fair_maintenance.rs`.

mod outcome_backlog;

use std::collections::BTreeMap;

use clean_slate_native_abi::storage_v2::{
    V2Completion, V2Header, V2Op, V2Status, V2_MAX_SLICE_BYTES,
};
use clean_slate_store::slatefs::{
    commit_objects, CoordinatorFaults, DatasetClass, MountOptions, ObjectInfo, ObjectKind, Scope,
    Volume, MAX_SESSIONS,
};
use clean_slate_store::slatefs_service::{
    Attested, CapabilityScopes, ServiceNames, SlateService, V2Request, ENDS_PER_STEP,
    HOUSEKEEPING_EVERY,
};
use outcome_backlog::{boot_with_records, Ram};

const CAP: u64 = 0x718_0002;

struct Scopes(BTreeMap<u64, Scope>);

impl CapabilityScopes for Scopes {
    fn scope(&mut self, capability: u64, _: u64, _: u64, _: u64) -> Option<Scope> {
        self.0.get(&capability).copied()
    }
}

type Service = SlateService<Ram, Scopes>;

fn serve(service: &mut Service, home: &ObjectInfo, session: u64, op: V2Op, sequence: u64) {
    let header = V2Header {
        sequence,
        object_id: home.id,
        epoch: home.epoch,
        input_len: if op == V2Op::Lookup { 1 } else { 0 },
        ..V2Header::new(op)
    };
    let attested = Attested {
        holder: session,
        session,
        capability: CAP,
        rights: 0,
        capacity: V2_MAX_SLICE_BYTES as u64,
        epoch: 0,
    };
    let mut out = vec![0u8; V2_MAX_SLICE_BYTES];
    let input: &[u8] = if op == V2Op::Lookup { b"x" } else { &[] };
    let written = service.serve(&V2Request { header, attested }, input, &mut out);
    let status = V2Completion::decode(&out[..written]).unwrap().status;
    let expected = if op == V2Op::Lookup {
        V2Status::NotFound
    } else {
        V2Status::Ok
    };
    assert_eq!(status, expected, "{op:?} of session {session}");
}

/// A served volume (home reached by `CAP`) whose new boot has 2,048 records to retire, with
/// `ENDS_PER_STEP` sessions whose ends keep failing, queued.
fn with_failing_ends() -> (Service, ObjectInfo) {
    let mut volume = Volume::mount(Ram::formatted(), MountOptions::default()).unwrap();
    let (home, _) = commit_objects(&mut volume, &ServiceNames, |w| {
        let root = w.create_dataset(DatasetClass::User, 1)?;
        w.create(
            &Scope::dataset(root.dataset),
            root.id,
            b"home",
            ObjectKind::Folder,
            None,
        )
    })
    .unwrap();
    let mut disk = volume.into_device();
    for _ in 0..3 {
        disk = boot_with_records(disk, MAX_SESSIONS as u64);
    }
    let scopes = Scopes(BTreeMap::from([(
        CAP,
        Scope::folder(home.dataset, home.id, home.epoch),
    )]));
    let mut service = SlateService::start(disk, None, scopes);
    assert!(service.is_serving());
    assert_eq!(service.coordinator().unwrap().retiring(), 2 * MAX_SESSIONS);
    let stuck: Vec<u64> = (101..101 + ENDS_PER_STEP as u64).collect();
    for session in &stuck {
        serve(&mut service, &home, *session, V2Op::CreateTemporary, 1);
    }
    service
        .coordinator_mut()
        .unwrap()
        .inject_faults(CoordinatorFaults {
            abandonment_always_refused_for_space: true,
            ..CoordinatorFaults::default()
        });
    for session in &stuck {
        service.session_ended(*session, *session);
    }
    assert_eq!(
        service.ended_sessions(),
        (0, ENDS_PER_STEP),
        "the ends keep failing and stay queued"
    );
    (service, home)
}

/// Serves `requests` lookups as session 1, `after_completion` after each; with `new_ends`, the
/// kernel delivers the end of a fresh (never admitted) session every `HOUSEKEEPING_EVERY`
/// requests. Returns the records still to retire.
fn stream(requests: u64, new_ends: bool) -> (usize, Service) {
    let (mut service, home) = with_failing_ends();
    for served in 0..requests {
        if new_ends && served % HOUSEKEEPING_EVERY == 0 {
            let session = 10_000 + served;
            service.session_ended(session, session);
        }
        serve(&mut service, &home, 1, V2Op::Lookup, 0);
        service.after_completion();
    }
    (service.coordinator().unwrap().retiring(), service)
}

/// Enough requests for the backlog's 32 batches twice over.
const REQUESTS: u64 = 2 * 32 * HOUSEKEEPING_EVERY;

#[test]
fn failing_ends_and_a_stream_of_new_ends_do_not_starve_retirement_under_requests() {
    let (left, mut service) = stream(REQUESTS, true);
    eprintln!(
        "with new ends: {left} records still to retire after {REQUESTS} requests; housekeeping \
         runs {}; ends queued {}",
        service.stats().housekeeping_runs,
        service.ended_sessions().1
    );
    assert_eq!(left, 0, "retirement is starved");
    assert_eq!(service.ended_sessions(), (0, ENDS_PER_STEP));
    // The fault lifted, the next tick lets the stuck ends complete.
    service.take_acknowledgeable();
    service
        .coordinator_mut()
        .unwrap()
        .inject_faults(CoordinatorFaults::default());
    service.timer_tick();
    while service.idle() {}
    let mut done: Vec<u64> = service
        .take_acknowledgeable()
        .iter()
        .map(|end| end.session)
        .collect();
    done.sort_unstable();
    let stuck: Vec<u64> = (101..101 + ENDS_PER_STEP as u64).collect();
    assert_eq!(done, stuck);
    assert_eq!(service.ended_sessions(), (0, 0));
}

#[test]
fn control_failing_ends_alone_do_not_starve_retirement() {
    let (left, service) = stream(REQUESTS, false);
    eprintln!(
        "without new ends: {left} records still to retire after {REQUESTS} requests; \
         housekeeping runs {}",
        service.stats().housekeeping_runs
    );
    assert_eq!(left, 0);
}
