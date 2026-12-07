use clean_slate_native_abi::spawn::{encode_argv, Args, ChildStatus, SpawnGrants};
use clean_slate_runtime::console::Console;
use clean_slate_runtime::fake::FakeKernel;
use clean_slate_service_fixtures::spawn_probe::{
    SpawnProbeStep, SPAWN_PROBE_CHECK_ORPHAN, SPAWN_PROBE_CHECK_REFUSED, SPAWN_PROBE_CHECK_STEP,
    SPAWN_PROBE_CHILD_GRANTS, SPAWN_PROBE_DENIED_GRANTS, SPAWN_PROBE_EXIT_CODE,
    SPAWN_PROBE_HELLO_LINE,
};

use crate::hello::{self, Hello};
use crate::spawn_probe;

fn block(args: &[&str]) -> Vec<u8> {
    let mut out = [0u8; 1024];
    let len = encode_argv(args, &mut out).unwrap();
    out[..len].to_vec()
}

#[test]
fn hello_writes_its_arguments_and_exits_as_asked() {
    let mut kernel = FakeKernel::new();
    let args = block(&["one", "two"]);
    let outcome = hello::run(
        &mut kernel,
        Args::new(&args),
        Some(Console::new(9)),
        SpawnGrants::CONSOLE,
    );
    assert_eq!(outcome, Hello::Exit(0));
    assert_eq!(
        kernel.console(),
        &[SPAWN_PROBE_HELLO_LINE.as_bytes().to_vec()]
    );
    for (args, want) in [
        (&["--exit", "7"][..], Hello::Exit(7)),
        (&["--exit", "x"][..], Hello::Exit(0)),
        (&["--exit"][..], Hello::Exit(0)),
        (&["--fault"][..], Hello::Fault),
        (&["--hang"][..], Hello::Hang),
        (&["--spin", "8000"][..], Hello::Spin(8000)),
        (&["--spin", "999999"][..], Hello::Spin(60_000)),
        (&["--spin"][..], Hello::Spin(0)),
        (&[][..], Hello::Exit(0)),
    ] {
        assert_eq!(hello::mode(Args::new(&block(args))), want, "{args:?}");
    }
}

/// A clock that moves on 1 ms each time it is read, or refuses every read.
struct Clock {
    now_ns: Option<u64>,
    reads: u64,
}

impl clean_slate_runtime::Syscalls for Clock {
    fn syscall(&mut self, nr: u64, _args: [u64; 6]) -> u64 {
        assert_eq!(nr, clean_slate_native_abi::SYSCALL_NR_WORK_SET);
        self.reads += 1;
        match &mut self.now_ns {
            Some(now) => {
                *now += 1_000_000;
                *now
            }
            None => clean_slate_native_abi::status::STATUS_ENOSYS,
        }
    }
}

#[test]
fn hello_spins_until_the_clock_has_moved_on() {
    let mut clock = Clock {
        now_ns: Some(0),
        reads: 0,
    };
    hello::spin(&mut clock, 5);
    // The first read (1 ms) sets the end at 6 ms; the loop spins at 2..=5 ms and 6 ms ends it.
    assert_eq!(clock.now_ns, Some(6_000_000));
    assert_eq!(clock.reads, 6);
    let mut broken = Clock {
        now_ns: None,
        reads: 0,
    };
    hello::spin(&mut broken, 5);
    assert_eq!(broken.reads, 2);
}

#[test]
fn hello_without_a_console_writes_nothing() {
    let mut kernel = FakeKernel::new();
    let args = block(&["quiet"]);
    hello::run(&mut kernel, Args::new(&args), None, SpawnGrants::empty());
    assert!(kernel.console().is_empty());
    assert!(kernel.calls().is_empty());
}

#[test]
fn hello_cuts_a_long_line() {
    let long = "x".repeat(300);
    let args = block(&[&long]);
    let mut out = [0u8; hello::HELLO_LINE_MAX];
    assert_eq!(
        hello::line(Args::new(&args), &mut out),
        hello::HELLO_LINE_MAX
    );
}

/// The fake's `hello`: ends the way the real one does for the probe's arguments.
fn fake_hello(args: &[Vec<u8>]) -> ChildStatus {
    let block: Vec<u8> = args
        .iter()
        .flat_map(|arg| arg.iter().copied().chain([0]))
        .collect();
    match hello::mode(Args::new(&block)) {
        Hello::Exit(code) => ChildStatus::Exited(code),
        Hello::Fault => ChildStatus::Faulted(6),
        Hello::Hang => ChildStatus::Running,
        Hello::Spin(_) => ChildStatus::Exited(0),
    }
}

thread_local! {
    static CHECKS: std::cell::RefCell<Vec<(u64, u64)>> = const { std::cell::RefCell::new(Vec::new()) };
}

fn record(_: &mut FakeKernel, check: u64, arg: u64) -> u64 {
    CHECKS.with(|checks| checks.borrow_mut().push((check, arg)));
    0
}

#[test]
fn the_probe_runs_every_step_and_ends_with_a_running_child() {
    let mut kernel = FakeKernel::new();
    kernel.spawn_program("hello", fake_hello);
    kernel.spawn_hold(SpawnGrants::CONSOLE.union(SpawnGrants::SPAWN));
    CHECKS.with(|checks| checks.borrow_mut().clear());
    let orphan = spawn_probe::run(&mut kernel, record).unwrap();
    assert_eq!(orphan.try_wait(&mut kernel), Ok(ChildStatus::Running));

    let code = spawn_probe::format_for_test(SPAWN_PROBE_EXIT_CODE);
    let started: Vec<(String, Vec<Vec<u8>>, SpawnGrants)> = kernel.spawned().to_vec();
    let want = |args: &[&str]| {
        (
            "hello".to_owned(),
            args.iter()
                .map(|a| a.as_bytes().to_vec())
                .collect::<Vec<_>>(),
            SPAWN_PROBE_CHILD_GRANTS,
        )
    };
    assert_eq!(
        started,
        vec![
            want(&["one", "two"]),
            want(&["--exit", &code]),
            want(&["--fault"]),
            want(&["--hang"]),
            want(&["--hang"]),
        ]
    );
    assert_eq!(kernel.spawn_refusals(), &[SPAWN_PROBE_DENIED_GRANTS]);

    let checks = CHECKS.with(|checks| checks.borrow().clone());
    let mut want = Vec::new();
    for step in &SpawnProbeStep::ALL[..4] {
        want.push((SPAWN_PROBE_CHECK_STEP, step.code()));
    }
    want.push((SPAWN_PROBE_CHECK_REFUSED, SPAWN_PROBE_DENIED_GRANTS.bits()));
    want.push((SPAWN_PROBE_CHECK_STEP, SpawnProbeStep::Refused.code()));
    want.push((SPAWN_PROBE_CHECK_STEP, SpawnProbeStep::Unknown.code()));
    want.push((SPAWN_PROBE_CHECK_ORPHAN, orphan.pid()));
    assert_eq!(checks, want);
}

/// #446: the package steps start the installed hello and need each bad package refused with
/// its own status; a kernel that does not know them fails the first refusal step.
#[test]
fn the_package_steps_start_hellopkg_and_need_each_refusal() {
    use clean_slate_service_fixtures::spawn_probe::PACKAGE_HELLO;
    let mut kernel = FakeKernel::new();
    kernel.spawn_program(PACKAGE_HELLO, fake_hello);
    kernel.spawn_hold(SpawnGrants::CONSOLE.union(SpawnGrants::SPAWN));
    CHECKS.with(|checks| checks.borrow_mut().clear());
    let failure = spawn_probe::run_packages(&mut kernel, record).unwrap_err();
    assert_eq!(failure.step, SpawnProbeStep::PackageGrant);
    assert_eq!(failure.got, clean_slate_native_abi::status::STATUS_ENOENT);
    let started: Vec<(String, Vec<Vec<u8>>, SpawnGrants)> = kernel.spawned().to_vec();
    assert_eq!(
        started,
        vec![(
            PACKAGE_HELLO.to_owned(),
            vec![b"pkg".to_vec()],
            SPAWN_PROBE_CHILD_GRANTS
        )]
    );
    let checks = CHECKS.with(|checks| checks.borrow().clone());
    assert_eq!(
        checks,
        vec![(SPAWN_PROBE_CHECK_STEP, SpawnProbeStep::PackageStart.code())]
    );
}

/// #578: the queued steps start the installed hello and the table's with queued starts, then
/// repeat each refusal queued, asking the kernel to compare audit records after each; a kernel
/// that does not know the refused packages fails the queued refusal step.
#[test]
fn the_queued_steps_start_both_programs_and_repeat_each_refusal() {
    use clean_slate_runtime::port::WorkSet;
    use clean_slate_service_fixtures::spawn_probe::{PACKAGE_HELLO, SPAWN_PROBE_CHECK_QUEUED_SAME};
    let mut kernel = FakeKernel::new();
    kernel.spawn_program(PACKAGE_HELLO, fake_hello);
    kernel.spawn_program("hello", fake_hello);
    kernel.spawn_hold(SpawnGrants::CONSOLE.union(SpawnGrants::SPAWN));
    CHECKS.with(|checks| checks.borrow_mut().clear());
    let work_set = WorkSet::create(&mut kernel).unwrap();
    let failure = spawn_probe::run_queued(&mut kernel, record, work_set).unwrap_err();
    assert_eq!(failure.step, SpawnProbeStep::PackageQueuedRefused);
    assert_eq!(failure.got, clean_slate_native_abi::status::STATUS_ENOENT);
    let started: Vec<(String, Vec<Vec<u8>>, SpawnGrants)> = kernel.spawned().to_vec();
    assert_eq!(
        started,
        vec![
            (
                PACKAGE_HELLO.to_owned(),
                vec![b"pkg".to_vec()],
                SPAWN_PROBE_CHILD_GRANTS
            ),
            (
                "hello".to_owned(),
                vec![b"queued".to_vec()],
                SPAWN_PROBE_CHILD_GRANTS
            ),
        ]
    );
    // The blocking and the queued start with the denied grant were both refused.
    assert_eq!(
        kernel.spawn_refusals(),
        &[SPAWN_PROBE_DENIED_GRANTS, SPAWN_PROBE_DENIED_GRANTS]
    );
    assert!(kernel.calls().iter().any(|(_, args)| args[0]
        == clean_slate_native_abi::spawn::SPAWN_OP_BIND_LOAD
        && args[3] == u64::from(spawn_probe::LOAD_BIT)));
    let checks = CHECKS.with(|checks| checks.borrow().clone());
    assert_eq!(
        checks,
        vec![
            (
                SPAWN_PROBE_CHECK_STEP,
                SpawnProbeStep::PackageQueuedStart.code()
            ),
            (SPAWN_PROBE_CHECK_QUEUED_SAME, 0),
        ]
    );
}

#[test]
fn the_probe_fails_the_step_whose_answer_is_wrong() {
    let mut kernel = FakeKernel::new();
    // A kernel that lets the denied grant through.
    kernel.spawn_program("hello", fake_hello);
    kernel.spawn_hold(
        SpawnGrants::CONSOLE
            .union(SpawnGrants::SPAWN)
            .union(SpawnGrants::NETWORK_CLIENT),
    );
    let failure = spawn_probe::run(&mut kernel, record).unwrap_err();
    assert_eq!(failure.step, SpawnProbeStep::Refused);
}

/// #449: the sample app greets, is refused the network it was never given and exits 0; one
/// that gets the network says so and exits 1, which the lane would see as a finding.
#[test]
fn greeter_greets_and_reports_the_network_refused() {
    use crate::greeter::{self, GREETING, NETWORK_ALLOWED, NETWORK_REFUSED};
    let mut refused = FakeKernel::without_client_capability();
    assert_eq!(greeter::run(&mut refused, Some(Console::new(9))), 0);
    assert_eq!(
        refused.console(),
        &[
            GREETING.as_bytes().to_vec(),
            NETWORK_REFUSED.as_bytes().to_vec()
        ]
    );
    let mut allowed = FakeKernel::new();
    assert_eq!(greeter::run(&mut allowed, Some(Console::new(9))), 1);
    assert_eq!(allowed.console()[1], NETWORK_ALLOWED.as_bytes());
    // Without a console it says nothing and still exits by what it got.
    let mut silent = FakeKernel::without_client_capability();
    assert_eq!(greeter::run(&mut silent, None), 0);
    assert!(silent.console().is_empty());
}
