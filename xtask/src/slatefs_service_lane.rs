//! #550 (P8) the SlateFS storage service's lane (`cargo xtask test-slatefs-service`).
//!
//! One release kernel with `slatefs-service-self-test` boots once for each row of [`CASES`]: the
//! shipped storage service on a disk the host made (`slatefs_disks`), and the storage probe in the
//! roles the row names, which QEMU's `fw_cfg` hands the kernel. What a role checks, and the lines the
//! kernel prints for it, are in `service-fixtures/src/slatefs_lane.rs`; a new case is a row here, and
//! where it needs one a role there.
//!
//! The kernel ends each boot through the debug-exit device after one verdict line. The host then
//! judges what the guest cannot say about itself ([`judge`]): that the verdict is there and each role
//! passed, the boot epochs and restarts, that every session end was acknowledged once, the
//! service's heap, stack and block requests, and with its own scrub that the disk is sound.
//!
//! **Two kinds of failure**, as in the memory gate: "no verdict, the transcript is incomplete" (the
//! guest hung, or QEMU died) and "rule failed". Both fail the lane, and nothing is tried again.
//!
//! Each boot's transcript is kept in `target/slatefs-service`, beside the disk.

use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use std::{fs, thread};

use clean_slate_native_abi::storage_report::StorageReportCode;
use clean_slate_service_fixtures::slatefs_gate_lines::{Ends, GateLine, HeapScan, GATE_TAG};
use clean_slate_service_fixtures::slatefs_lane::{
    slate_role_letter, SlateRole, SLATE_BLOCK_HOOK_MARKER, SLATE_BOOT_FAIL, SLATE_BOOT_PASS,
    SLATE_COUNTS_LINE, SLATE_LAUNCHER_MARKER, SLATE_NO_ROLES, SLATE_RESTART_LINE, SLATE_ROLES_FILE,
};
use clean_slate_service_fixtures::STORAGE_SERVICE_RESULT_OK;

use crate::marker_spec::guest_failure;
use crate::slatefs_disks::{scrub, LaneDisk, ScrubFigures};
use crate::slatefs_gate_rules::{Findings, GateFailure, HEADROOM, HEAP, MOST_STACK, SCAN_SLACK};
use crate::storage_stack::{stack_used, ENDED, EXITED};
use crate::system_shell::kernel_lines;
use crate::{
    announce_qemu_version, build_kernel, build_native_userspace_bin, join_output_reader,
    kernel_artifact, prepare_built_vm, push_echoed, spawn_output_reader, workspace_root,
    OutputEvent, ReapOnDrop, VmLaunchConfig, XtaskError,
};

const FEATURE: &str = "slatefs-service-self-test";
/// Longer than a role waits for anything it asked, so a role's own failure is seen.
const BOOT_TIMEOUT: Duration = Duration::from_secs(180);
/// QEMU's status when the kernel ends a boot that passed: `QEMU_EXIT_SUCCESS << 1 | 1`.
pub(crate) const PASSED_STATUS: i32 = 0x10 << 1 | 1;

const EPOCH_LINE: &str = "[CAP ] storage boot epoch reported ";
const SERVING_TEXT: &str = "SlateFS volume serving, ";
const BLOCKS_LINE: &str = "[STOR] storage service blocks ";
const REPORT_LINE: &str = "[STOR] service report ";

/// The disk a boot starts from.
#[derive(Clone, Copy, Debug)]
enum Disk {
    Fresh(LaneDisk),
    /// The one the boot before it left.
    Same,
}

/// How often the kernel must have restarted a held service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Restarts {
    None,
    /// Twice at least: a request that was durable at the restart and one that was not.
    Some,
}

/// One boot. Each serves its disk; a case whose disk is refused or closed adds what it expects
/// instead of that.
struct Case {
    /// The design's numbers of what this boot shows.
    id: &'static str,
    what: &'static str,
    disk: Disk,
    /// Run one after another, each when the last one's process is gone.
    roles: &'static [SlateRole],
    restarts: Restarts,
}

const CASES: [Case; 3] = [
    Case {
        id: "Q1 Q11",
        what: "every operation once, then six v1 requests that are refused and change nothing",
        disk: Disk::Fresh(LaneDisk::Clean),
        roles: &[SlateRole::Basic, SlateRole::V1],
        restarts: Restarts::None,
    },
    Case {
        id: "Q5",
        what: "a reboot: the next boot epoch, and every name and byte as it was",
        disk: Disk::Same,
        roles: &[SlateRole::Reread],
        restarts: Restarts::None,
    },
    Case {
        id: "Q4",
        what: "the service is held and restarted after block write 1, 2, ... of a create",
        disk: Disk::Fresh(LaneDisk::Clean),
        roles: &[SlateRole::Restart],
        restarts: Restarts::Some,
    },
];

pub(crate) fn run() -> Result<(), XtaskError> {
    build_native_userspace_bin(
        "clean-slate-storage-probe",
        "clean-slate-storage-probe-userspace",
    )?;
    build_kernel(true, false, &[FEATURE])?;
    check_markers(&fs::read(kernel_artifact(true))?).map_err(XtaskError::Validation)?;

    let folder = workspace_root().join("target").join("slatefs-service");
    fs::create_dir_all(&folder)?;
    let disk = folder.join("data.img");
    let mut last_epoch = 0;
    for (index, case) in CASES.iter().enumerate() {
        let title = format!("[SLT ] boot {}/{} {}", index + 1, CASES.len(), case.id);
        println!("{title}: {}", case.what);
        if let Disk::Fresh(image) = case.disk {
            fs::write(&disk, image.image().map_err(XtaskError::Validation)?)?;
            last_epoch = on_disk(&disk).map_err(XtaskError::Validation)?.boot_epoch;
        }
        let started = Instant::now();
        let guest = boot(case, &disk)?;
        let transcript = folder.join(format!("boot-{}.log", index + 1));
        fs::write(&transcript, &guest.serial)?;
        let scrubbed = on_disk(&disk);
        match judge(case, last_epoch + 1, &guest, &scrubbed) {
            Ok(figures) => {
                println!("{title} PASS in {:?}: {figures:?}", started.elapsed());
                last_epoch = figures.boot_epoch;
            }
            Err(failure) => {
                return Err(XtaskError::Validation(format!(
                    "{title}: {failure}; transcript: {}",
                    transcript.display()
                )));
            }
        }
    }
    println!("[SLT ] test-slatefs-service PASS");
    Ok(())
}

/// The host's scrub of the disk image at `path`.
fn on_disk(path: &Path) -> Result<ScrubFigures, String> {
    let bytes = fs::read(path).map_err(|error| format!("{}: {error}", path.display()))?;
    scrub(bytes)
}

/// The kernel holds the texts of its test-only parts, so a search that finds none in a shipped one
/// shows something.
fn check_markers(kernel: &[u8]) -> Result<(), String> {
    for marker in [SLATE_BLOCK_HOOK_MARKER, SLATE_LAUNCHER_MARKER] {
        let marker_bytes = marker.as_bytes();
        if !kernel
            .windows(marker_bytes.len())
            .any(|window| window == marker_bytes)
        {
            return Err(format!("the lane's kernel does not hold {marker:?}"));
        }
    }
    Ok(())
}

// --- One boot --------------------------------------------------------------------------------------

/// What a boot left behind.
struct Guest {
    serial: String,
    /// How QEMU ended; `None` if it was still running at [`BOOT_TIMEOUT`].
    status: Option<i32>,
}

fn vm_config(case: &Case, disk: PathBuf) -> VmLaunchConfig {
    let letters = case.roles.iter().map(|role| slate_role_letter(*role));
    let mut roles: String = letters.map(char::from).collect();
    if roles.is_empty() {
        roles.push_str(SLATE_NO_ROLES);
    }
    VmLaunchConfig {
        m5_data_disk: Some(disk),
        reset_ovmf_vars: true,
        kernel_release: true,
        extra_args: vec![
            "-fw_cfg".to_owned(),
            format!("name={SLATE_ROLES_FILE},string={roles}"),
        ],
        ..VmLaunchConfig::default()
    }
}

/// Boots the kernel that was built and reads its serial line until QEMU ends or the time is over.
fn boot(case: &Case, disk: &Path) -> Result<Guest, XtaskError> {
    let mut vm = prepare_built_vm(false, &vm_config(case, disk.to_path_buf()))?;
    announce_qemu_version(&vm.qemu);
    let (serial, status) = run_to_its_end(&mut vm.qemu, BOOT_TIMEOUT)?;
    Ok(Guest {
        serial,
        status: status.map(|status| status.code().unwrap_or(-1)),
    })
}

pub(crate) fn run_to_its_end(
    command: &mut Command,
    timeout: Duration,
) -> Result<(String, Option<ExitStatus>), XtaskError> {
    let deadline = Instant::now() + timeout;
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = ReapOnDrop(command.spawn()?);
    let pipes = "a child's output was not piped";
    let stdout = child.stdout.take().ok_or(std::io::Error::other(pipes))?;
    let stderr = child.stderr.take().ok_or(std::io::Error::other(pipes))?;
    let (sender, events) = mpsc::channel();
    let readers = [
        spawn_output_reader(stdout, false, sender.clone()),
        spawn_output_reader(stderr, true, sender),
    ];
    let mut output = String::new();
    // Ends once both readers have: QEMU is gone, and everything it wrote is here.
    let ended = loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match events.recv_timeout(left) {
            Ok(OutputEvent::Chunk(chunk)) => push_echoed(&chunk, &mut output),
            Ok(OutputEvent::ReadError(error)) => return Err(XtaskError::Io(error)),
            Ok(OutputEvent::Finished | OutputEvent::DriverWake) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break true,
            Err(mpsc::RecvTimeoutError::Timeout) => break false,
        }
    };
    let status = if ended {
        Some(child.wait()?)
    } else {
        child.kill()?;
        child.wait()?;
        None
    };
    let _: [(); 2] = readers.map(join_output_reader as fn(thread::JoinHandle<()>));
    while let Ok(event) = events.try_recv() {
        if let OutputEvent::Chunk(chunk) = event {
            push_echoed(&chunk, &mut output);
        }
    }
    Ok((output, status))
}

// --- The verdict --------------------------------------------------------------------------------------

/// The figures of a boot that passed, for the record.
#[derive(Debug, PartialEq, Eq)]
#[allow(dead_code)] // Printed whole.
struct Figures {
    boot_epoch: u64,
    /// Storage service instances.
    launches: u64,
    requests: u64,
    real_waits: u64,
    allocations: u64,
    high_water: u64,
    cache_held: u64,
    deepest_stack: u64,
    reads: u64,
    writes: u64,
    flushes: u64,
    disk: ScrubFigures,
}

/// Judges one boot of `case`: `epoch` is the boot epoch it must have started, `disk` the host's
/// scrub afterwards.
fn judge(
    case: &Case,
    epoch: u64,
    guest: &Guest,
    disk: &Result<ScrubFigures, String>,
) -> Result<Figures, GateFailure> {
    let mut found = Findings::default();
    let serial = guest.serial.as_str();
    for fault in serial.lines().filter_map(guest_failure) {
        found.broken(format!("the guest reports a failure: {fault}"));
    }
    for fault in kernel_lines(serial, "[EXC ] ") {
        found.broken(format!("an exception in the kernel: {fault}"));
    }
    match guest.status {
        None => found.missing(format!("the end of the boot in {BOOT_TIMEOUT:?}")),
        Some(PASSED_STATUS) => {}
        Some(status) if serial.contains(SLATE_BOOT_FAIL) => {
            found.broken(format!("QEMU's status is {status}"));
        }
        Some(status) => found.missing(format!(
            "QEMU's status {PASSED_STATUS} of a passed boot, it is {status}"
        )),
    }
    let verdicts = kernel_lines(serial, SLATE_BOOT_PASS).count();
    found.once(&format!("{SLATE_BOOT_PASS:?}"), verdicts);
    if kernel_lines(serial, "[STOR] refusing data disk: ").count() > 0 {
        found.broken("the service refused the disk".to_owned());
    }
    check_roles(case, serial, &mut found);
    let launches = check_epochs(case, epoch, serial, &mut found);
    let counts = check_counts(case, serial, &mut found);
    let figures = check_service(serial, launches, &mut found);
    let disk = match disk {
        Err(why) => {
            found.broken(format!("the disk is not sound: {why}"));
            None
        }
        Ok(disk) => {
            found.require(disk.boot_epoch == epoch, || {
                format!("the disk's boot epoch is {}, not {epoch}", disk.boot_epoch)
            });
            // The service was quiet when it was stopped, so its clean-up was done.
            found.require(disk.orphans == 0, || {
                format!("{} temporaries or removed files are left", disk.orphans)
            });
            Some(*disk)
        }
    };
    let figures = (|| {
        let (requests, real_waits) = counts?;
        let service = figures?;
        Some(Figures {
            boot_epoch: epoch,
            launches,
            requests,
            real_waits,
            allocations: service.allocations,
            high_water: service.high_water,
            cache_held: service.cache_held,
            deepest_stack: service.deepest_stack,
            reads: service.reads,
            writes: service.writes,
            flushes: service.flushes,
            disk: disk?,
        })
    })();
    found.finish(figures)
}

/// Every role passed, in the case's order and once.
fn check_roles(case: &Case, serial: &str, found: &mut Findings) {
    let passed: Vec<&str> = kernel_lines(serial, "[SLATE] ")
        .filter(|line| *line != SLATE_BOOT_PASS)
        .filter_map(|line| line.strip_suffix(" PASS")?.split(' ').nth(1))
        .collect();
    let expected: Vec<&str> = case.roles.iter().map(|role| role.name()).collect();
    if passed == expected {
        return;
    }
    let what = format!("the verdicts of {expected:?}, only {passed:?} passed");
    if expected.starts_with(&passed) {
        found.missing(what);
    } else {
        found.broken(what);
    }
}

/// The boot epoch was reported once, by the first instance, and every later one resumed it. How
/// many instances said that they serve the volume.
fn check_epochs(case: &Case, epoch: u64, serial: &str, found: &mut Findings) -> u64 {
    let reported: Vec<_> = kernel_lines(serial, EPOCH_LINE).collect();
    found.once("the boot epoch's report", reported.len());
    for line in reported {
        found.require(field(line, "epoch=") == Some(epoch), || {
            format!("not boot epoch {epoch}: {line}")
        });
    }
    let serving: Vec<&str> = kernel_lines(serial, REPORT_LINE)
        .filter(|line| line.contains(SERVING_TEXT))
        .collect();
    if serving.is_empty() {
        found.missing("a line of the service that it serves the volume".to_owned());
    }
    for (index, line) in serving.iter().enumerate() {
        let resumed = u64::from(index > 0);
        found.require(
            field(line, "epoch=") == Some(epoch) && field(line, "resumed=") == Some(resumed),
            || format!("instance {index} of boot epoch {epoch}: {line}"),
        );
    }
    let restarts = kernel_lines(serial, SLATE_RESTART_LINE).count();
    let expected = match case.restarts {
        Restarts::None => restarts == 0,
        Restarts::Some => restarts >= 2,
    };
    // Of a boot that was cut off, how many there are says nothing yet.
    if !is_whole(serial) {
        return serving.len() as u64;
    }
    found.require(serving.len() == restarts + 1, || {
        format!(
            "{} instances served the volume, with {restarts} restarts",
            serving.len()
        )
    });
    found.require(expected, || {
        format!("{restarts} restarts, and {:?} belong here", case.restarts)
    });
    serving.len() as u64
}

/// The kernel's counts: every program was one session, and the end of each was acknowledged once.
/// The requests handed out, and the waits that expired.
fn check_counts(case: &Case, serial: &str, found: &mut Findings) -> Option<(u64, u64)> {
    let ends: Vec<Ends> = gate_lines(serial, |line| match line {
        GateLine::Ends(ends) => Some(ends),
        _ => None,
    });
    found.once("the session ends' line", ends.len());
    for ends in ends {
        let sessions = case.roles.len() as u64;
        let once = Ends {
            handed: sessions,
            acknowledged: sessions,
            twice: 0,
            unknown: 0,
        };
        found.require(ends == once, || {
            format!("not every session end was acknowledged once, {once}: {ends}")
        });
    }
    let counts: Vec<&str> = kernel_lines(serial, SLATE_COUNTS_LINE).collect();
    found.once("the kernel's counts", counts.len());
    let [line] = counts.as_slice() else {
        return None;
    };
    let figures = (|| {
        found.require(field(line, "tracked=")? == 0, || {
            format!("the kernel still keeps a session: {line}")
        });
        found.require(field(line, "refused=")? == 0, || {
            format!("a call of the service for work was refused: {line}")
        });
        Some((field(line, "requests=")?, field(line, "real-waits=")?))
    })();
    if figures.is_none() {
        found.missing(format!("readable counts: {line:?}"));
    }
    figures
}

/// What the service's own lines and the kernel's about it say.
struct Service {
    allocations: u64,
    high_water: u64,
    cache_held: u64,
    deepest_stack: u64,
    reads: u64,
    writes: u64,
    flushes: u64,
}

/// The last instance stopped cleanly with its heap and stack within their bounds, and no block
/// request of any of the `launches` failed.
fn check_service(serial: &str, launches: u64, found: &mut Findings) -> Option<Service> {
    let mut figure = |code: StorageReportCode, key: &str| {
        let report = format!("{REPORT_LINE}{}: ", code.as_u64());
        let values: Vec<u64> = kernel_lines(serial, &report)
            .filter_map(|line| line[report.len()..].strip_prefix(key)?.parse().ok())
            .collect();
        found.once(&format!("the service's report {key:?}"), values.len());
        values.first().copied()
    };
    let allocations = figure(StorageReportCode::HeapAllocations, "heap allocations=");
    let high_water = figure(StorageReportCode::HeapHighWater, "heap high-water=");
    let cache_held = figure(StorageReportCode::PageCacheHeld, "page cache held=");
    let scans: Vec<HeapScan> = gate_lines(serial, |line| match line {
        GateLine::HeapScan(scan) => Some(scan),
        _ => None,
    });
    found.once("the kernel's scan of the heap", scans.len());
    if let (Some(high_water), Some(scan)) = (high_water, scans.first()) {
        found.require(high_water <= HEAP - HEADROOM, || {
            format!("a high-water mark of {high_water} leaves less than {HEADROOM} of {HEAP}")
        });
        let past = scan.end.checked_sub(high_water);
        found.require(
            scan.of == HEAP && past.is_some_and(|past| past <= SCAN_SLACK),
            || format!("the kernel's scan does not fit a high-water mark of {high_water}: {scan}"),
        );
    }
    let exits: Vec<&str> = kernel_lines(serial, EXITED).collect();
    found.once("the service's exit line", exits.len());
    let clean = format!("{EXITED}result={STORAGE_SERVICE_RESULT_OK} aux=0x0 ");
    for line in &exits {
        found.require(line.starts_with(&clean), || {
            format!("the service did not stop cleanly: {line}")
        });
    }
    let mut deepest_stack = 0;
    let ended: Vec<&str> = kernel_lines(serial, ENDED).collect();
    let gone = (ended.len() + exits.len()) as u64;
    found.require(gone == launches || !is_whole(serial), || {
        format!(
            "{} instances were killed and {} stopped, and {launches} served",
            ended.len(),
            exits.len()
        )
    });
    for line in exits.iter().chain(&ended) {
        match stack_used(line) {
            Ok(used) => deepest_stack = deepest_stack.max(used),
            Err(why) => found.missing(why),
        }
    }
    found.require(deepest_stack <= MOST_STACK, || {
        format!("the service used {deepest_stack} of its stack, over {MOST_STACK}")
    });
    let blocks: Vec<&str> = kernel_lines(serial, BLOCKS_LINE).collect();
    if (blocks.len() as u64) < launches {
        found.missing(format!("{} of {launches} block count lines", blocks.len()));
    }
    let mut sum = |key: &str| {
        let values = blocks.iter().map(|line| field(line, key));
        let sum: Option<u64> = values.sum();
        if sum.is_none() {
            found.missing(format!("a readable {key:?} of {blocks:?}"));
        }
        sum
    };
    let (reads, writes) = (sum("reads="), sum("writes="));
    let (flushes, failures) = (sum("flushes="), sum("failures="));
    if let Some(failures) = failures {
        found.require(failures == 0, || {
            format!("{failures} block requests of the service failed")
        });
    }
    Some(Service {
        allocations: allocations?,
        high_water: high_water?,
        cache_held: cache_held?,
        deepest_stack,
        reads: reads?,
        writes: writes?,
        flushes: flushes?,
    })
}

/// Whether the kernel came to the end of its script, which it says in the last line.
fn is_whole(serial: &str) -> bool {
    kernel_lines(serial, SLATE_BOOT_PASS).count() > 0
}

/// The number of `key` in a line of `key=value` fields.
fn field(line: &str, key: &str) -> Option<u64> {
    line.split(' ')
        .find_map(|field| field.strip_prefix(key)?.parse().ok())
}

fn gate_lines<T>(serial: &str, of: impl Fn(GateLine) -> Option<T>) -> Vec<T> {
    kernel_lines(serial, GATE_TAG)
        .filter_map(GateLine::parse)
        .filter_map(of)
        .collect()
}

#[cfg(test)]
mod tests {
    use clean_slate_service_fixtures::slatefs_lane::SLATE_ROLES_MAX;

    use super::*;

    /// The lines the verdict needs of a boot with one restart, as a guest printed them.
    const RESTARTED: &str = "\
[SVC ] launch service=20736 pid=1 gen=1\r
[CAP ] storage boot epoch reported holder=1 epoch=1\r
[STOR] service report 9: SlateFS volume serving, boot epoch=1 resumed=0\r
[SLATE] restart pid=2 step held create\r
[SLATE] restart after-write=1\r
[STOR] storage service ended pid=1 stack>=25000/65536\r
[STOR] storage service blocks pid=1 reads=2 writes=3 flushes=1 bytes=4096 failures=0\r
[STOR] service report 9: SlateFS volume serving, boot epoch=1 resumed=1\r
[SLATE] request handed out again block-writes=7\r
[SLATE] restart after-write=6\r
[STOR] storage service ended pid=3 stack>=26000/65536\r
[STOR] storage service blocks pid=3 reads=2 writes=3 flushes=1 bytes=4096 failures=0\r
[STOR] service report 9: SlateFS volume serving, boot epoch=1 resumed=1\r
[SLATE] request handed out again block-writes=0\r
[SLATE] restart pid=2 PASS\r
[STOR] service report 257: heap allocations=9814\r
[STOR] service report 258: heap in-use=295008\r
[STOR] service report 259: heap peak=326048\r
[STOR] service report 260: heap high-water=327104\r
[STOR] service report 262: page cache held=45056\r
[STOR] storage service exited result=1 aux=0x0 heap=0x400001000000+0x800000 stack>=26600/65536\r
[STOR] storage service blocks pid=4 reads=17 writes=12 flushes=6 bytes=61440 failures=0\r
[SLATE] counts requests=76 ends=1 timed-out=1 stopped=1 refused=0 real-waits=0 block-writes=88 failed-writes=0 most-tracked=1 tracked=0\r
[GATE] ends handed=1 acknowledged=1 twice=0 unknown=0\r
[GATE] heap-scan end=327112 of=8388608\r
[SLATE] boot PASS\r
";

    const RESTART: Case = Case {
        id: "test",
        what: "",
        disk: Disk::Same,
        roles: &[SlateRole::Restart],
        restarts: Restarts::Some,
    };

    const SOUND: ScrubFigures = ScrubFigures {
        generation: 13,
        boot_epoch: 1,
        used_pages: 7,
        free_pages: 16356,
        outcome_records: 0,
        orphans: 0,
    };

    fn verdict(serial: &str, status: Option<i32>) -> Result<Figures, GateFailure> {
        let serial = serial.to_owned();
        judge(&RESTART, 1, &Guest { serial, status }, &Ok(SOUND))
    }

    fn is_broken(result: Result<Figures, GateFailure>) -> bool {
        matches!(result, Err(GateFailure::RuleFailed { .. }))
    }

    fn is_unknown(result: Result<Figures, GateFailure>) -> bool {
        matches!(result, Err(GateFailure::NoVerdict { .. }))
    }

    #[test]
    fn a_whole_boot_passes_with_its_figures() {
        let figures = verdict(RESTARTED, Some(33)).unwrap();
        assert_eq!((figures.launches, figures.requests), (3, 76));
        assert_eq!(
            (figures.reads, figures.writes, figures.flushes),
            (21, 18, 8)
        );
        assert_eq!(figures.deepest_stack, 26_600);
    }

    /// Whatever line a boot stops at, it has no verdict: it is never a rule that failed.
    #[test]
    fn a_boot_cut_off_anywhere_has_no_verdict() {
        for (end, _) in RESTARTED.match_indices('\n') {
            let serial = &RESTARTED[..end - 1];
            if serial.ends_with(SLATE_BOOT_PASS) {
                continue;
            }
            let cut = verdict(serial, None);
            assert!(is_unknown(cut), "{:?}", serial.lines().last());
        }
        assert!(is_unknown(verdict("", None)));
        assert!(is_unknown(verdict(RESTARTED, None)), "QEMU did not end");
        assert!(is_unknown(verdict(RESTARTED, Some(1))), "QEMU's own end");
    }

    #[test]
    fn a_line_that_says_something_else_fails_the_boot() {
        for (line, wrong) in [
            ("holder=1 epoch=1", "holder=1 epoch=2"),
            ("epoch=1 resumed=0", "epoch=1 resumed=1"),
            ("epoch=1 resumed=1", "epoch=2 resumed=0"),
            (
                "[SLATE] restart pid=2 PASS",
                "[SLATE] FAIL restart pid=2 step hold: value 0x1",
            ),
            ("[SLATE] restart pid=2 PASS", "[SLATE] basic pid=2 PASS"),
            ("[SLATE] boot PASS", "[SLATE] FAIL boot"),
            ("handed=1 acknowledged=1", "handed=1 acknowledged=0"),
            ("handed=1 acknowledged=1", "handed=0 acknowledged=0"),
            ("twice=0", "twice=1"),
            ("unknown=0", "unknown=1"),
            ("tracked=0\r", "tracked=1\r"),
            ("refused=0", "refused=1"),
            (
                "writes=12 flushes=6 bytes=61440 failures=0",
                "writes=12 flushes=6 bytes=1 failures=1",
            ),
            ("result=1 aux=0x0", "result=3 aux=0x5"),
            ("stack>=26600", "stack>=49153"),
            ("stack>=25000", "stack>=49153"),
            ("end=327112", "end=327121"),
            ("end=327112", "end=327096"),
            (
                "[GATE] heap-scan end=327112 of=8388608",
                "[GATE] heap-scan end=327112 of=4194304",
            ),
            ("[SLATE] restart after-write=6\r\n", ""),
        ] {
            assert!(RESTARTED.contains(line), "{line}");
            let serial = RESTARTED.replacen(line, wrong, 1);
            assert!(is_broken(verdict(&serial, Some(33))), "{wrong:?}");
        }
        for line in ["[EXC ] vector=14", "[FAIL] out of pages", RESTARTED] {
            let serial = format!("{line}\n{RESTARTED}");
            assert!(is_broken(verdict(&serial, Some(33))), "{line:?}");
        }
    }

    #[test]
    fn restarts_are_judged_by_the_case() {
        let none = Case {
            restarts: Restarts::None,
            ..RESTART
        };
        let guest = Guest {
            serial: RESTARTED.to_owned(),
            status: Some(33),
        };
        assert!(is_broken(judge(&none, 1, &guest, &Ok(SOUND))));
    }

    #[test]
    fn the_disk_is_judged_too() {
        let guest = Guest {
            serial: RESTARTED.to_owned(),
            status: Some(33),
        };
        let on = |disk| judge(&RESTART, 1, &guest, &disk);
        assert!(is_broken(on(Err("leaked".to_owned()))));
        let boot_epoch = 2;
        assert!(is_broken(on(Ok(ScrubFigures {
            boot_epoch,
            ..SOUND
        }))));
        assert!(is_broken(on(Ok(ScrubFigures {
            orphans: 1,
            ..SOUND
        }))));
        assert!(on(Ok(SOUND)).is_ok());
    }

    /// The rows are bootable: the kernel takes that many roles, a boot on the last one's disk has
    /// one before it, and the numbers are the design's.
    #[test]
    fn the_cases_can_be_booted() {
        assert!(matches!(CASES[0].disk, Disk::Fresh(_)));
        for case in &CASES {
            assert!(case.roles.len() <= SLATE_ROLES_MAX);
            let config = vm_config(case, PathBuf::from("disk"));
            assert!(config.kernel_release && config.reset_ovmf_vars);
        }
        let first = vm_config(&CASES[0], PathBuf::from("disk")).extra_args;
        assert_eq!(
            first,
            ["-fw_cfg", "name=opt/clean-slate/slatefs-roles,string=aj"]
        );
        let none = Case {
            roles: &[],
            ..RESTART
        };
        let none = vm_config(&none, PathBuf::from("disk")).extra_args;
        assert_eq!(none[1], "name=opt/clean-slate/slatefs-roles,string=-");
    }

    #[test]
    fn a_kernel_without_a_marker_is_refused() {
        let both = format!("..{SLATE_LAUNCHER_MARKER}..{SLATE_BLOCK_HOOK_MARKER}..");
        assert_eq!(check_markers(both.as_bytes()), Ok(()));
        for marker in [SLATE_LAUNCHER_MARKER, SLATE_BLOCK_HOOK_MARKER] {
            assert!(check_markers(both.replace(marker, "").as_bytes()).is_err());
        }
    }

    /// The texts this file reads are the kernel's own.
    #[test]
    fn the_lines_are_the_kernels() {
        for (source, text) in [
            (
                include_str!("../../kernel/src/capability/object_session.rs"),
                "[CAP ] storage boot epoch reported holder={} epoch={epoch}\\n",
            ),
            (
                include_str!("../../kernel/src/capability/object_report.rs"),
                "SlateFS volume serving, boot epoch={first} resumed={second}",
            ),
            (
                include_str!("../../kernel/src/service/storage_refusal.rs"),
                "[STOR] storage service blocks pid={pid} {blocks}\\n",
            ),
            (
                include_str!("../../kernel/src/service/storage_refusal.rs"),
                "[STOR] refusing data disk: {reason}\\n",
            ),
        ] {
            assert!(source.contains(text), "{text}");
        }
    }
}
