//! The `m10-spawn` lane's caller (`clean_slate_service_fixtures::spawn_probe`).

use clean_slate_native_abi::spawn::{ChildStatus, SpawnGrants};
use clean_slate_native_abi::status::{STATUS_EACCES, STATUS_EINVAL};
use clean_slate_runtime::port::{Wait, WorkSet};
use clean_slate_runtime::process::{self, Child};
use clean_slate_runtime::{Error, Syscalls};
use clean_slate_service_fixtures::spawn_probe::{
    SpawnProbeFailure, SpawnProbeStep, PACKAGE_CORRUPT, PACKAGE_CORRUPT_PROGRAM, PACKAGE_HELLO,
    PACKAGE_MEMORY, PACKAGE_MEMORY_PROGRAM, PACKAGE_TRUNCATED, PACKAGE_TRUNCATED_PROGRAM,
    PACKAGE_UNDECLARED, PACKAGE_UNDECLARED_MISSING, PACKAGE_UNDECLARED_PROGRAM,
    SPAWN_PROBE_CHECK_ORPHAN, SPAWN_PROBE_CHECK_PACKAGE_DAMAGED, SPAWN_PROBE_CHECK_PACKAGE_MEMORY,
    SPAWN_PROBE_CHECK_PACKAGE_REFUSED, SPAWN_PROBE_CHECK_QUEUED_SAME, SPAWN_PROBE_CHECK_REFUSED,
    SPAWN_PROBE_CHECK_STEP, SPAWN_PROBE_CHILD_GRANTS, SPAWN_PROBE_DENIED_GRANTS,
    SPAWN_PROBE_EXIT_CODE,
};

/// The work-set bit the probe waits for its children on.
pub const CHILD_BIT: u32 = 0;

/// A lane check: `(check, argument) -> answer`.
pub type LaneCheck<S> = fn(&mut S, u64, u64) -> u64;

fn fail(step: SpawnProbeStep, got: u64) -> SpawnProbeFailure {
    SpawnProbeFailure { step, got }
}

fn status_word(error: Error) -> u64 {
    match error {
        Error::Failed(status) => status,
        Error::Gone => clean_slate_native_abi::status::STATUS_ESTALE,
        Error::TimedOut => clean_slate_native_abi::status::STATUS_ETIMEDOUT,
        Error::WouldBlock => clean_slate_native_abi::status::STATUS_EAGAIN,
    }
}

fn start<S: Syscalls>(
    sys: &mut S,
    step: SpawnProbeStep,
    args: &[&str],
) -> Result<Child, SpawnProbeFailure> {
    process::spawn(sys, "hello", args, SPAWN_PROBE_CHILD_GRANTS)
        .map_err(|error| fail(step, status_word(error)))
}

fn expect_end<S: Syscalls>(
    sys: &mut S,
    work_set: WorkSet,
    step: SpawnProbeStep,
    args: &[&str],
    want: ChildStatus,
) -> Result<(), SpawnProbeFailure> {
    let child = start(sys, step, args)?;
    match child.wait(sys, work_set, CHILD_BIT) {
        Ok(got) if got == want => Ok(()),
        Ok(got) => Err(fail(step, got.encode())),
        Err(error) => Err(fail(step, status_word(error))),
    }
}

/// Every step but the last; returns the still-running child the probe exits with. The caller
/// reports the orphan check and exits.
pub fn run<S: Syscalls>(sys: &mut S, check: LaneCheck<S>) -> Result<Child, SpawnProbeFailure> {
    let step = |sys: &mut S, step: SpawnProbeStep| {
        check(sys, SPAWN_PROBE_CHECK_STEP, step.code());
    };
    let work_set = WorkSet::create(sys).map_err(|e| fail(SpawnProbeStep::Exit, status_word(e)))?;

    expect_end(
        sys,
        work_set,
        SpawnProbeStep::Exit,
        &["one", "two"],
        ChildStatus::Exited(0),
    )?;
    step(sys, SpawnProbeStep::Exit);

    let mut code = [0u8; 10];
    let code = format_u32(SPAWN_PROBE_EXIT_CODE, &mut code);
    expect_end(
        sys,
        work_set,
        SpawnProbeStep::ExitCode,
        &["--exit", code],
        ChildStatus::Exited(SPAWN_PROBE_EXIT_CODE),
    )?;
    step(sys, SpawnProbeStep::ExitCode);

    expect_end(
        sys,
        work_set,
        SpawnProbeStep::Fault,
        &["--fault"],
        ChildStatus::Faulted(6),
    )?;
    step(sys, SpawnProbeStep::Fault);

    let hung = start(sys, SpawnProbeStep::Stop, &["--hang"])?;
    match hung.try_wait(sys) {
        Ok(ChildStatus::Running) => {}
        Ok(other) => return Err(fail(SpawnProbeStep::Stop, other.encode())),
        Err(error) => return Err(fail(SpawnProbeStep::Stop, status_word(error))),
    }
    hung.stop(sys)
        .map_err(|error| fail(SpawnProbeStep::Stop, status_word(error)))?;
    match hung.wait(sys, work_set, CHILD_BIT) {
        Ok(ChildStatus::Stopped) => {}
        Ok(other) => return Err(fail(SpawnProbeStep::Stop, other.encode())),
        Err(error) => return Err(fail(SpawnProbeStep::Stop, status_word(error))),
    }
    step(sys, SpawnProbeStep::Stop);

    match process::spawn(sys, "hello", &["denied"], SPAWN_PROBE_DENIED_GRANTS) {
        Err(Error::Failed(STATUS_EACCES)) => {}
        Err(error) => return Err(fail(SpawnProbeStep::Refused, status_word(error))),
        Ok(child) => return Err(fail(SpawnProbeStep::Refused, child.handle().raw())),
    }
    check(
        sys,
        SPAWN_PROBE_CHECK_REFUSED,
        SPAWN_PROBE_DENIED_GRANTS.bits(),
    );
    step(sys, SpawnProbeStep::Refused);

    match process::spawn(sys, "no-such-program", &[] as &[&str], SpawnGrants::empty()) {
        Err(error) if process::is_no_such_program(&error) => {}
        Err(error) => return Err(fail(SpawnProbeStep::Unknown, status_word(error))),
        Ok(child) => return Err(fail(SpawnProbeStep::Unknown, child.handle().raw())),
    }
    step(sys, SpawnProbeStep::Unknown);

    let orphan = start(sys, SpawnProbeStep::Orphan, &["--hang"])?;
    check(sys, SPAWN_PROBE_CHECK_ORPHAN, orphan.pid());
    Ok(orphan)
}

/// #446: the package steps ([`SpawnProbeStep::PACKAGE_STEPS`]). The probe passes its usual
/// child grants; an installed app gets its manifest's instead.
pub fn run_packages<S: Syscalls>(
    sys: &mut S,
    check: LaneCheck<S>,
) -> Result<(), SpawnProbeFailure> {
    let step = |sys: &mut S, step: SpawnProbeStep| {
        check(sys, SPAWN_PROBE_CHECK_STEP, step.code());
    };
    let work_set =
        WorkSet::create(sys).map_err(|e| fail(SpawnProbeStep::PackageStart, status_word(e)))?;
    let started = process::spawn(sys, PACKAGE_HELLO, &["pkg"], SPAWN_PROBE_CHILD_GRANTS)
        .map_err(|error| fail(SpawnProbeStep::PackageStart, status_word(error)))?;
    match started.wait(sys, work_set, CHILD_BIT) {
        Ok(ChildStatus::Exited(0)) => {}
        Ok(got) => return Err(fail(SpawnProbeStep::PackageStart, got.encode())),
        Err(error) => return Err(fail(SpawnProbeStep::PackageStart, status_word(error))),
    }
    step(sys, SpawnProbeStep::PackageStart);

    for (name, want, which) in [
        (
            PACKAGE_UNDECLARED,
            STATUS_EACCES,
            SpawnProbeStep::PackageGrant,
        ),
        (
            PACKAGE_CORRUPT,
            STATUS_EINVAL,
            SpawnProbeStep::PackageCorrupt,
        ),
        (
            PACKAGE_TRUNCATED,
            STATUS_EINVAL,
            SpawnProbeStep::PackageTruncated,
        ),
        (PACKAGE_MEMORY, STATUS_EINVAL, SpawnProbeStep::PackageMemory),
    ] {
        match process::spawn(sys, name, &[] as &[&str], SPAWN_PROBE_CHILD_GRANTS) {
            Err(Error::Failed(status)) if status == want => {}
            Err(error) => return Err(fail(which, status_word(error))),
            Ok(child) => return Err(fail(which, child.handle().raw())),
        }
        match which {
            SpawnProbeStep::PackageGrant => {
                check(
                    sys,
                    SPAWN_PROBE_CHECK_PACKAGE_REFUSED,
                    PACKAGE_UNDECLARED_MISSING,
                );
            }
            SpawnProbeStep::PackageMemory => {
                check(
                    sys,
                    SPAWN_PROBE_CHECK_PACKAGE_MEMORY,
                    u64::from(PACKAGE_MEMORY_PROGRAM),
                );
            }
            SpawnProbeStep::PackageCorrupt => {
                check(
                    sys,
                    SPAWN_PROBE_CHECK_PACKAGE_DAMAGED,
                    u64::from(PACKAGE_CORRUPT_PROGRAM),
                );
            }
            _ => {
                check(
                    sys,
                    SPAWN_PROBE_CHECK_PACKAGE_DAMAGED,
                    u64::from(PACKAGE_TRUNCATED_PROGRAM),
                );
            }
        }
        step(sys, which);
    }
    run_queued(sys, check, work_set)
}

/// The work-set bit a queued start (#578) sets when it may have moved on.
pub const LOAD_BIT: u32 = 1;

/// #578: a queued start, asked for and stepped as the desktop shell does: on its bit, never
/// blocking in syscall 30. What [`process::spawn`] would have returned.
fn start_queued<S: Syscalls>(
    sys: &mut S,
    work_set: WorkSet,
    name: &str,
    args: &[&str],
    grants: SpawnGrants,
) -> Result<Child, Error> {
    let start = process::spawn_queued(sys, name, args, grants)?;
    start.bind_wake(sys, work_set, LOAD_BIT)?;
    loop {
        if let Some(child) = start.result(sys)? {
            return Ok(child);
        }
        work_set.wait(sys, 1 << LOAD_BIT, Wait::FOREVER)?;
    }
}

/// #578: the package steps again with queued starts. The good package and a program-table
/// program start and exit 0; each refused start is refused with the status of its blocking
/// start, and the kernel checks each left the same audit record as the blocking one did.
pub(crate) fn run_queued<S: Syscalls>(
    sys: &mut S,
    check: LaneCheck<S>,
    work_set: WorkSet,
) -> Result<(), SpawnProbeFailure> {
    let queued = SpawnProbeStep::PackageQueuedStart;
    for (name, args) in [(PACKAGE_HELLO, ["pkg"]), ("hello", ["queued"])] {
        let child = start_queued(sys, work_set, name, &args, SPAWN_PROBE_CHILD_GRANTS)
            .map_err(|error| fail(queued, status_word(error)))?;
        match child.wait(sys, work_set, CHILD_BIT) {
            Ok(ChildStatus::Exited(0)) => {}
            Ok(got) => return Err(fail(queued, got.encode())),
            Err(error) => return Err(fail(queued, status_word(error))),
        }
    }
    check(sys, SPAWN_PROBE_CHECK_STEP, queued.code());

    let refused = SpawnProbeStep::PackageQueuedRefused;
    // The blocking start with a grant the probe does not hold, which the queued one repeats.
    match process::spawn(
        sys,
        PACKAGE_HELLO,
        &[] as &[&str],
        SPAWN_PROBE_DENIED_GRANTS,
    ) {
        Err(Error::Failed(STATUS_EACCES)) => {}
        Err(error) => return Err(fail(refused, status_word(error))),
        Ok(child) => return Err(fail(refused, child.handle().raw())),
    }
    for (name, grants, want, case) in [
        (PACKAGE_HELLO, SPAWN_PROBE_DENIED_GRANTS, STATUS_EACCES, 0),
        (
            PACKAGE_UNDECLARED,
            SPAWN_PROBE_CHILD_GRANTS,
            STATUS_EACCES,
            PACKAGE_UNDECLARED_PROGRAM,
        ),
        (
            PACKAGE_CORRUPT,
            SPAWN_PROBE_CHILD_GRANTS,
            STATUS_EINVAL,
            PACKAGE_CORRUPT_PROGRAM,
        ),
        (
            PACKAGE_TRUNCATED,
            SPAWN_PROBE_CHILD_GRANTS,
            STATUS_EINVAL,
            PACKAGE_TRUNCATED_PROGRAM,
        ),
        (
            PACKAGE_MEMORY,
            SPAWN_PROBE_CHILD_GRANTS,
            STATUS_EINVAL,
            PACKAGE_MEMORY_PROGRAM,
        ),
    ] {
        match start_queued(sys, work_set, name, &[], grants) {
            Err(Error::Failed(status)) if status == want => {}
            Err(error) => return Err(fail(refused, status_word(error))),
            Ok(child) => return Err(fail(refused, child.handle().raw())),
        }
        check(sys, SPAWN_PROBE_CHECK_QUEUED_SAME, u64::from(case));
    }
    check(sys, SPAWN_PROBE_CHECK_STEP, refused.code());
    Ok(())
}

fn format_u32(mut value: u32, out: &mut [u8; 10]) -> &str {
    let mut start = out.len();
    loop {
        start -= 1;
        out[start] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    core::str::from_utf8(&out[start..]).unwrap_or("0")
}

#[cfg(test)]
pub(crate) fn format_for_test(value: u32) -> std::string::String {
    let mut out = [0u8; 10];
    format_u32(value, &mut out).into()
}
