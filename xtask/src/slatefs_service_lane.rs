//! #550 (P8) the SlateFS storage service's lane (`cargo xtask test-slatefs-service`).
//!
//! One release kernel with `slatefs-service-self-test` boots once for each row of [`CASES`]: the
//! shipped storage service on a disk the host made (`slatefs_disks`), and the storage probe in the
//! roles the row names, which QEMU's `fw_cfg` hands the kernel. What a role checks, and the lines the
//! kernel prints for it, are in `service-fixtures/src/slatefs_lane.rs`; a new case is a row here, and
//! where it needs one a role there. The last three boots are the default image's, with its own init and
//! services: on a disk the storage service refuses (Q12), and on two that it serves, where the host
//! types into the serial shell (Q14 and Q14b, `slatefs_service_lane/programs.rs`).
//!
//! Two boots (Q3 with Q7, and Q6) run many programs at once. They name no roles but a script of the
//! test kernel, in a second `fw_cfg` file ([`Expect::scripts`]). The kernel prints what it counted,
//! and the host judges the figures ([`check_load`]).
//!
//! The test kernel ends each boot through the debug-exit device after one verdict line. The host then
//! judges what the guest cannot say about itself ([`judge`]) by what the row expects ([`Expect`]):
//! that the verdict is there and each role passed, the boot epochs, launches and restarts, which
//! session ends were acknowledged, the service's heap, stack and block requests, and with its own
//! scrub that the disk is sound, or by its hash that a refused one has not changed.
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
    SLATE_CLEANUP_LINE, SLATE_CLOSED_PROGRAMS, SLATE_COUNTS_LINE,
    SLATE_ENDING_PROGRAMS as ENDING_PROGRAMS, SLATE_ENDING_ROUNDS,
    SLATE_FULL_DISK_LINE as FULL_DISK_LINE, SLATE_LAUNCHER_MARKER,
    SLATE_MANY_ENDS_LINE as MANY_ENDS_LINE, SLATE_NO_ROLES, SLATE_PROGRESS_LINE as PROGRESS_LINE,
    SLATE_RESTART_LINE, SLATE_ROLES_FILE, SLATE_SCRIPTS_FILE, SLATE_SCRIPT_FULL_DISK,
    SLATE_SCRIPT_MANY_ENDS, SLATE_SCRIPT_PROGRESS, SLATE_STREAM_WRITES as STREAM_WRITES,
    SLATE_WAVE_PROGRAMS as WAVE_PROGRAMS,
};
use clean_slate_service_fixtures::{DiskRefusal, STORAGE_SERVICE_RESULT_OK};

use crate::marker_spec::guest_failure;
use crate::slatefs_disks::{scrub, whole_disk_hash, LaneDisk, ScrubFigures};
use crate::slatefs_gate_rules::{Findings, GateFailure, HEADROOM, HEAP, MOST_STACK, SCAN_SLACK};
use crate::storage_stack::{stack_used, ENDED, EXITED};
use crate::system_boot::{start_fixture_peer, system_vm_config};
use crate::system_shell::kernel_lines;
use crate::{
    announce_qemu_version, build_kernel, build_native_userspace_bin, join_output_reader,
    kernel_artifact, prepare_built_vm, prepare_vm, push_echoed, rescan_from, spawn_output_reader,
    workspace_root, OutputEvent, ReapOnDrop, VmLaunchConfig, XtaskError,
};

mod programs;

const FEATURE: &str = "slatefs-service-self-test";
/// Longer than a role waits for anything it asked, so a role's own failure is seen.
const BOOT_TIMEOUT: Duration = Duration::from_secs(180);
/// QEMU's status when the kernel ends a boot that passed: `QEMU_EXIT_SUCCESS << 1 | 1`.
pub(crate) const PASSED_STATUS: i32 = 0x10 << 1 | 1;
/// Q10: the clean-ups with one failed write, at least.
const FAULTS_MIN: u64 = 10;

const LAUNCH_LINE: &str = "[SVC ] launch service=20736 ";
const READY_LINE: &str = "[SVC ] ready service=20736 ";
const EPOCH_LINE: &str = "[CAP ] storage boot epoch reported ";
const REFUSING_LINE: &str = "[STOR] refusing data disk: ";
const BLOCKS_LINE: &str = "[STOR] storage service blocks ";
const REPORT_LINE: &str = "[STOR] service report ";
const TOO_FAST_LINE: &str = "[STOR] service reports come too fast";
const DROPPED_LINE: &str = "[STOR] service reports dropped: ";

/// How often each role passes in the boot of Q3 and Q7. Each of the two has a stream and a peer.
const LOAD_PASSES: [(&str, usize); 4] = [
    (SlateRole::Stream.name(), 2),
    (SlateRole::Peer.name(), 2),
    (SlateRole::Compute.name(), 1),
    (SlateRole::Holder.name(), 60),
];
/// Its sessions: `compute` makes no storage request.
const LOAD_SESSIONS: usize = 64;
/// The same of Q6.
const FULL_DISK_PASSES: [(&str, usize); 2] =
    [(SlateRole::Fill.name(), 1), (SlateRole::Holder.name(), 8)];
const FULL_DISK_SESSIONS: usize = 9;

/// Q3: the peer's requests answered during the stream, at least.
const PEER_REQUESTS_MIN: u64 = 32;
/// Q3: the writer's requests handed out while one of the peer's waited, at most.
const OVERTAKEN_MAX: u64 = 1;
/// Q7: the completions between an end's hand-out and its acknowledgement, at most: four steps of
/// housekeeping, one every 16 completions (`docs/SLATEFS-CORE.md`, #747, item 5).
const LONGEST_WAIT_MAX: u64 = 64;
/// Q7: the flushes outside a request that an end needs: two commits of three each.
const FLUSHES_MIN: u64 = 6;
/// Q7: 15 programs waiting to end, the writer and the peer.
const MOST_TRACKED_MIN: u64 = 17;
/// Q7: the peer's writes while ends were waited for, in all rounds together. That alone does not say
/// that there was one in each.
const PEER_WRITES_MIN: u64 = SLATE_ENDING_ROUNDS;
/// Q7: the same in the round that has the fewest: with none its clean-up was not under the peer's load.
const FEWEST_PEER_MIN: u64 = 1;
/// Q6: three housekeeping steps before the suspension and three idle steps after it, each with one
/// failed read at least. On the host a step had 12.
const FAILED_READS_MIN: u64 = 6;
/// Q6: the waits that the kernel lets end while reads fail.
const WAITS_WHILE_FAILING: u64 = 3;

/// The service's reports that nothing is served, or no longer. A boot has the one its case expects.
const NOTHING_SERVED: [StorageReportCode; 6] = [
    StorageReportCode::MountRefused,
    StorageReportCode::BootRefused,
    StorageReportCode::MissingFeatures,
    StorageReportCode::UnservableFeatures,
    StorageReportCode::OpenFailed,
    StorageReportCode::CleanupFailedClosed,
];

/// The disk a boot starts from.
#[derive(Clone, Copy, Debug)]
enum Disk {
    Fresh(LaneDisk),
    /// The one the boot before it left.
    Same,
}

/// What becomes of the volume in a boot, and so what its transcript and disk must show.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Expect {
    /// One instance serves it until the stop.
    Served,
    /// The kernel restarts a held service, twice at least: a request that was durable at the restart
    /// and one that was not.
    Restarts,
    /// It is served, then the disk reads as blank to the next instance, which refuses it for the
    /// reason given and stays up.
    ChangedDisk(StorageReportCode),
    /// The service exits before it is ready, for a disk that is neither empty nor a volume.
    NotAStore,
    /// The service refuses it for this reason and stays up.
    Refused(StorageReportCode),
    /// It is served until an alias record is damaged, then closed.
    Closed,
    /// It is served, and block writes of the clean-up after a program fail.
    CleanUpFaults,
    /// It is served, and the first block write of many requests fails.
    RequestFaults,
    /// It is served to programs that run beside a large write, and to many that end during one.
    Load,
    /// It is served nearly full, and block reads fail while programs end.
    FullDisk,
}

impl Expect {
    /// Whether a volume is opened: only then has the boot an epoch, and may the disk change.
    fn opens(self) -> bool {
        !matches!(self, Self::NotAStore | Self::Refused(_))
    }

    /// The report that nothing is served, or no longer.
    fn reason(self) -> Option<StorageReportCode> {
        match self {
            Self::ChangedDisk(reason) | Self::Refused(reason) => Some(reason),
            Self::Closed => Some(StorageReportCode::CleanupFailedClosed),
            _ => None,
        }
    }

    fn has_faults(self) -> bool {
        matches!(self, Self::CleanUpFaults | Self::RequestFaults)
    }

    /// What [`SLATE_SCRIPTS_FILE`] names.
    fn scripts(self) -> &'static [&'static str] {
        match self {
            Self::Load => &[SLATE_SCRIPT_PROGRESS, SLATE_SCRIPT_MANY_ENDS],
            Self::FullDisk => &[SLATE_SCRIPT_FULL_DISK],
            _ => &[],
        }
    }
}

/// One boot.
struct Case {
    /// The design's numbers of what this boot shows.
    id: &'static str,
    what: &'static str,
    disk: Disk,
    /// Run one after another, each when the last one's process is gone.
    roles: &'static [SlateRole],
    expect: Expect,
}

/// Q8c: the program that meets the damage, then more programs than the kernel tracks sessions.
const CLOSED_ROLES: [SlateRole; 1 + SLATE_CLOSED_PROGRAMS] = {
    let mut roles = [SlateRole::OneRequest; 1 + SLATE_CLOSED_PROGRAMS];
    roles[0] = SlateRole::Damage;
    roles
};

const CASES: [Case; 14] = [
    Case {
        id: "Q2 Q1 Q11",
        what:
            "nothing outside the folder is reached or told apart; every operation once; then six \
               v1 requests: three reads that say what v2 says, three changes that are refused",
        disk: Disk::Fresh(LaneDisk::Clean),
        // Q2 first: it needs a disk on which the probe has removed nothing.
        roles: &[SlateRole::Scope, SlateRole::Basic, SlateRole::V1],
        expect: Expect::Served,
    },
    Case {
        id: "Q5",
        what: "a reboot: the next boot epoch, and every name and byte as it was",
        disk: Disk::Same,
        roles: &[SlateRole::Reread],
        expect: Expect::Served,
    },
    Case {
        id: "Q4",
        what:
            "the service is held and restarted after the last block write of a create, then after \
               write 1, 2, ... of one",
        disk: Disk::Fresh(LaneDisk::Clean),
        roles: &[SlateRole::Restart],
        expect: Expect::Restarts,
    },
    Case {
        id: "Q4b",
        what: "the disk reads as blank after a restart: refused, not formatted",
        disk: Disk::Fresh(LaneDisk::Clean),
        roles: &[SlateRole::ChangedDisk],
        expect: Expect::ChangedDisk(StorageReportCode::MountRefused),
    },
    Case {
        id: "Q8a selectors",
        what: "a used volume without its selectors is refused and not changed",
        disk: Disk::Fresh(LaneDisk::SelectorsZeroed),
        roles: &[],
        expect: Expect::NotAStore,
    },
    Case {
        id: "Q8a start",
        what: "a used volume whose first 28 KiB are zero is refused and not changed",
        disk: Disk::Fresh(LaneDisk::StartZeroed),
        roles: &[],
        expect: Expect::NotAStore,
    },
    Case {
        id: "Q8a other data",
        what: "another system's data after two zero sectors is refused and not changed",
        disk: Disk::Fresh(LaneDisk::OtherData),
        roles: &[],
        expect: Expect::NotAStore,
    },
    Case {
        id: "Q8b encrypted",
        what: "a volume with encrypted extents is refused, says so, and is not changed",
        disk: Disk::Fresh(LaneDisk::Encrypted),
        roles: &[SlateRole::Refused],
        expect: Expect::Refused(StorageReportCode::UnservableFeatures),
    },
    Case {
        id: "Q8b newest selector",
        what: "a volume that lost its newest state is refused, says so, and is not changed",
        disk: Disk::Fresh(LaneDisk::NewestSelectorLost),
        roles: &[SlateRole::Refused],
        expect: Expect::Refused(StorageReportCode::MountRefused),
    },
    Case {
        id: "Q8c",
        what: "a volume closed while it is served answers 60 more programs, and none waits",
        disk: Disk::Fresh(LaneDisk::Clean),
        roles: &CLOSED_ROLES,
        expect: Expect::Closed,
    },
    Case {
        id: "Q10",
        what: "each block write of the clean-up after a program fails once; no request helps it on",
        disk: Disk::Fresh(LaneDisk::Clean),
        roles: &[SlateRole::LeaveTemporary],
        expect: Expect::CleanUpFaults,
    },
    Case {
        id: "Q13",
        what: "more reports than the kernel prints: every one is printed or counted",
        disk: Disk::Fresh(LaneDisk::Clean),
        roles: &[SlateRole::Faults],
        expect: Expect::RequestFaults,
    },
    Case {
        id: "Q3 Q7",
        what: "two programs get on beside an 8 MiB write; then 60 programs end during one",
        disk: Disk::Fresh(LaneDisk::Clean),
        roles: &[],
        expect: Expect::Load,
    },
    Case {
        id: "Q6",
        what: "programs end on a full disk, also while every block read fails",
        disk: Disk::Fresh(LaneDisk::NearlyFull),
        roles: &[],
        expect: Expect::FullDisk,
    },
];

pub(crate) fn run() -> Result<(), XtaskError> {
    crate::slatefs_memory_gate::refuse_another_target_dir()?;
    build_native_userspace_bin(
        "clean-slate-storage-probe",
        "clean-slate-storage-probe-userspace",
    )?;
    build_kernel(true, false, &[FEATURE])?;
    check_markers(&fs::read(kernel_artifact(true))?).map_err(XtaskError::Validation)?;

    let folder = workspace_root().join("target").join("slatefs-service");
    fs::create_dir_all(&folder)?;
    programs::remove_logs(&folder)?;
    let disk = folder.join("data.img");
    let system = CASES.len() + 1;
    let boots = system + programs::CASES.len();
    let title = |number: usize, id: &str| format!("[SLT ] boot {number}/{boots} {id}");
    let mut last_epoch = 0;
    for (index, case) in CASES.iter().enumerate() {
        let title = title(index + 1, case.id);
        println!("{title}: {}", case.what);
        let mut before = None;
        if let Disk::Fresh(image) = case.disk {
            let image = image.image().map_err(XtaskError::Validation)?;
            fs::write(&disk, &image)?;
            if case.expect.opens() {
                let fresh = scrub(image).map_err(XtaskError::Validation)?;
                if !fresh.redundant {
                    let why = format!("{title}: the fresh disk has lost a selector copy");
                    return Err(XtaskError::Validation(why));
                }
                last_epoch = fresh.boot_epoch;
            } else {
                before = Some(whole_disk_hash(&image));
            }
        }
        let started = Instant::now();
        let guest = boot(case, &disk)?;
        let took = started.elapsed();
        let transcript = folder.join(format!("boot-{}.log", index + 1));
        fs::write(&transcript, &guest.serial)?;
        let after = fs::read(&disk)?;
        let after = match before {
            Some(before) => After::Hashes([before, whole_disk_hash(&after)]),
            None => After::Scrubbed(scrub(after)),
        };
        let figures = judge(case, last_epoch + 1, &guest, &after)
            .map_err(|failure| failed(&title, &failure, &transcript))?;
        println!("{title} PASS in {took:?}: {figures:?}");
        if let Some(disk) = figures.disk {
            last_epoch = disk.boot_epoch;
        }
    }
    let system_title = title(system, "Q12");
    println!("{system_title}: the ordinary system image on an encrypted disk");
    system_image(&system_title, &folder, &disk)?;
    for (number, case) in (system + 1..).zip(&programs::CASES) {
        programs::run(&title(number, case.id), case, &folder, &disk)?;
    }
    println!("[SLT ] test-slatefs-service PASS");
    Ok(())
}

fn failed(title: &str, failure: &GateFailure, transcript: &Path) -> XtaskError {
    XtaskError::Validation(format!(
        "{title}: {failure}; transcript: {}",
        transcript.display()
    ))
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
pub(crate) struct Guest {
    pub(crate) serial: String,
    /// How QEMU ended; `None` if the host stopped it.
    pub(crate) status: Option<i32>,
}

/// The disk after a boot.
enum After {
    /// The host's scrub of a disk that was served.
    Scrubbed(Result<ScrubFigures, String>),
    /// The hashes before and after of one that must not change.
    Hashes([[u8; 32]; 2]),
}

fn vm_config(case: &Case, disk: PathBuf) -> VmLaunchConfig {
    let letters = case.roles.iter().map(|role| slate_role_letter(*role));
    let mut roles: String = letters.map(char::from).collect();
    if roles.is_empty() {
        roles.push_str(SLATE_NO_ROLES);
    }
    let mut extra_args = vec![
        "-fw_cfg".to_owned(),
        format!("name={SLATE_ROLES_FILE},string={roles}"),
    ];
    let scripts = case.expect.scripts();
    if !scripts.is_empty() {
        // QEMU takes a doubled comma for one in the value.
        let scripts = scripts.join(",,");
        extra_args.push("-fw_cfg".to_owned());
        extra_args.push(format!("name={SLATE_SCRIPTS_FILE},string={scripts}"));
    }
    VmLaunchConfig {
        m5_data_disk: Some(disk),
        reset_ovmf_vars: true,
        kernel_release: true,
        extra_args,
        ..VmLaunchConfig::default()
    }
}

/// Boots the kernel that was built and reads its serial line until QEMU ends or the time is over.
fn boot(case: &Case, disk: &Path) -> Result<Guest, XtaskError> {
    let mut vm = prepare_built_vm(false, &vm_config(case, disk.to_path_buf()))?;
    announce_qemu_version(&vm.qemu);
    run_guest(&mut vm.qemu, BOOT_TIMEOUT, None)
}

/// Runs QEMU until it ends, until its serial line has shown `last`, or for `timeout`.
pub(crate) fn run_guest(
    command: &mut Command,
    timeout: Duration,
    last: Option<&str>,
) -> Result<Guest, XtaskError> {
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
    let mut serial = String::new();
    // Ends by itself once both readers have: QEMU is gone, and everything it wrote is here.
    let ended = loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match events.recv_timeout(left) {
            Ok(OutputEvent::Chunk(chunk)) => {
                let scanned = serial.len();
                push_echoed(&chunk, &mut serial);
                let shown =
                    |last: &str| serial[rescan_from(&serial, scanned, last.len())..].contains(last);
                if last.is_some_and(shown) {
                    break false;
                }
            }
            Ok(OutputEvent::ReadError(error)) => return Err(XtaskError::Io(error)),
            Ok(OutputEvent::Finished | OutputEvent::DriverWake) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break true,
            Err(mpsc::RecvTimeoutError::Timeout) => break false,
        }
    };
    if !ended {
        child.kill()?;
    }
    let status: ExitStatus = child.wait()?;
    let _: [(); 2] = readers.map(join_output_reader as fn(thread::JoinHandle<()>));
    while let Ok(event) = events.try_recv() {
        if let OutputEvent::Chunk(chunk) = event {
            push_echoed(&chunk, &mut serial);
        }
    }
    Ok(Guest {
        serial,
        status: ended.then(|| status.code().unwrap_or(-1)),
    })
}

// --- The verdict --------------------------------------------------------------------------------------

/// The figures of a boot that passed, for the record.
#[derive(Debug, PartialEq, Eq)]
#[allow(dead_code)] // Printed whole.
struct Figures {
    /// Storage service instances.
    launches: u64,
    counts: Counts,
    service: Service,
    /// The figures the roles printed, times among them.
    roles: Vec<String>,
    clean_ups: Vec<CleanUp>,
    load: Load,
    /// The scrub of a disk that was served.
    disk: Option<ScrubFigures>,
}

/// The kernel's counts of the whole boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Counts {
    requests: u64,
    real_waits: u64,
    block_writes: u64,
    failed_writes: u64,
    most_tracked: u64,
}

/// What the service's own lines and the kernel's about it say, of all instances together; the heap's
/// of the last one that stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Service {
    deepest_stack: u64,
    heap: Option<Heap>,
    /// Of the instances that opened the volume.
    blocks: Option<Blocks>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)] // Printed whole.
struct Heap {
    allocations: u64,
    high_water: u64,
    cache_held: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Blocks {
    reads: u64,
    writes: u64,
    flushes: u64,
    bytes: u64,
    failures: u64,
}

/// One clean-up of Q10, as the kernel's line has it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CleanUp {
    fail_at: u64,
    tries: u64,
    failed: u64,
    block_writes: u64,
    requests: u64,
    real_waits: u64,
    us: u64,
}

/// The figures of the load scripts that could be read.
#[derive(Debug, Default, PartialEq, Eq)]
struct Load {
    progress: Option<Progress>,
    many_ends: Option<ManyEnds>,
    waves: Vec<Wave>,
}

/// Q3, as the kernel's line has it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)] // Printed whole.
struct Progress {
    /// Writes of the stream answered `Ok`.
    stream: u64,
    /// Requests of the peer answered `Ok` between the stream's first and last write.
    peer_creates: u64,
    peer_reads: u64,
    /// Those answered otherwise.
    peer_failed: u64,
    overtaken: u64,
    /// What `compute` finished in each quarter of the stream.
    units: [u64; 4],
    refused_clients: u64,
    refused_sessions: u64,
    compute_ticks: u64,
    us: u64,
}

/// Q7, as the kernel's line has it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)] // Printed whole.
struct ManyEnds {
    programs: u64,
    handed: u64,
    acknowledged: u64,
    /// Completions from an end's hand-out to its acknowledgement.
    longest_wait: u64,
    /// Flushes between the two while no request was in service.
    fewest_flushes: u64,
    /// Ends acknowledged with no wait of the service that timed out in between.
    under_load: u64,
    stream: u64,
    /// Writes of the peer answered `Ok` while ends were waited for: in all, and in the round that has
    /// the fewest.
    peer: u64,
    fewest_peer: u64,
    most_tracked: u64,
    refused_clients: u64,
    refused_sessions: u64,
    us: u64,
}

/// One wave of Q6, as the kernel's line has it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)] // Printed whole.
struct Wave {
    wave: u64,
    programs: u64,
    /// Writes answered `NoSpace` since the last wave.
    refused_writes: u64,
    handed: u64,
    acknowledged: u64,
    requests: u64,
    failed_reads: u64,
    writes_while_failing: u64,
    acknowledged_while_failing: u64,
    suspended: u64,
    waits_while_failing: u64,
    real_waits: u64,
    us: u64,
}

/// A boot's serial text and what is found in it.
struct Boot<'a> {
    expect: Expect,
    serial: &'a str,
    /// The kernel came to the end of its script, which it says in the last line. Without that a line
    /// that is not there was perhaps never reached.
    whole: bool,
    found: Findings,
}

impl<'a> Boot<'a> {
    fn lines(&self, prefix: &'a str) -> Vec<&'a str> {
        kernel_lines(self.serial, prefix).collect()
    }

    /// `count` of `what` were seen and `wanted` belong there.
    fn exactly(&mut self, what: &str, count: usize, wanted: usize) {
        let says = format!("{count} times, not {wanted}: {what}");
        if count < wanted && !self.whole {
            self.found.missing(says);
        } else if count != wanted {
            self.found.broken(says);
        }
    }

    /// `prefix` is in the text `wanted` times. The lines.
    fn exact_lines(&mut self, prefix: &'a str, wanted: usize) -> Vec<&'a str> {
        let lines = self.lines(prefix);
        self.exactly(&format!("{prefix:?}"), lines.len(), wanted);
        lines
    }

    /// The reason that nothing is served came once and, unless the volume was closed later, before
    /// the instance that gave it said that it is ready.
    fn check_reason(&mut self) {
        let expected = self.expect.reason();
        for code in NOTHING_SERVED {
            let lines = self.reports(code);
            let wanted = usize::from(expected == Some(code));
            self.exactly(&format!("the report {code:?}"), lines.len(), wanted);
        }
        let at_start = matches!(self.expect, Expect::ChangedDisk(_) | Expect::Refused(_));
        let Some(reason) = expected.filter(|_| at_start) else {
            return;
        };
        let reason = format!("{REPORT_LINE}{}: ", reason.as_u64());
        if let Some(at) = self.serial.find(&reason) {
            let before = &self.serial[..at];
            let instance = &before[before.rfind(LAUNCH_LINE).unwrap_or(0)..];
            self.found.require(!instance.contains(READY_LINE), || {
                "the service was ready before it said why nothing is served".to_owned()
            });
        }
    }

    /// The service's reports of `code`, from the report's text on.
    fn reports(&self, code: StorageReportCode) -> Vec<&'a str> {
        let prefix = format!("{REPORT_LINE}{}: ", code.as_u64());
        self.serial
            .lines()
            .filter_map(|line| line.split_once(&prefix).map(|(_, text)| text.trim_end()))
            .collect()
    }
}

/// Judges one boot of `case`: `epoch` is the boot epoch it must start if it opens the volume,
/// `after` the disk it left.
fn judge(case: &Case, epoch: u64, guest: &Guest, after: &After) -> Result<Figures, GateFailure> {
    let serial = guest.serial.as_str();
    let expect = case.expect;
    let mut boot = Boot {
        expect,
        serial,
        whole: kernel_lines(serial, SLATE_BOOT_PASS).count() > 0,
        found: Findings::default(),
    };
    for fault in serial.lines().filter_map(guest_failure) {
        boot.found
            .broken(format!("the guest reports a failure: {fault}"));
    }
    for fault in kernel_lines(serial, "[EXC ] ") {
        boot.found
            .broken(format!("an exception in the kernel: {fault}"));
    }
    match guest.status {
        None => boot
            .found
            .missing(format!("the end of the boot in {BOOT_TIMEOUT:?}")),
        Some(PASSED_STATUS) => {}
        Some(status) if serial.contains(SLATE_BOOT_FAIL) => {
            boot.found.broken(format!("QEMU's status is {status}"));
        }
        Some(status) => boot.found.missing(format!(
            "QEMU's status {PASSED_STATUS} of a passed boot, it is {status}"
        )),
    }
    boot.exact_lines(SLATE_BOOT_PASS, 1);
    let refusals = boot.exact_lines(REFUSING_LINE, usize::from(expect == Expect::NotAStore));
    for line in refusals {
        let reason = DiskRefusal::NotAStore.to_string();
        boot.found
            .require(line.strip_prefix(REFUSING_LINE) == Some(&reason), || {
                format!("not for the reason {reason:?}: {line}")
            });
    }
    boot.check_reason();
    // Only a hold between the two copies of a selector leaves the next instance one to restore.
    if expect != Expect::Restarts {
        let degraded = boot.reports(StorageReportCode::DegradedRedundancy).len();
        boot.exactly("the report DegradedRedundancy", degraded, 0);
    }
    let clean_ups = check_clean_ups(&mut boot);
    // The kernel runs Q10's one role again for each clean-up.
    let runs = match expect {
        Expect::CleanUpFaults => clean_ups.len(),
        _ => 1,
    };
    let sessions = match expect {
        Expect::Load => {
            check_passes(&LOAD_PASSES, &mut boot);
            LOAD_SESSIONS
        }
        Expect::FullDisk => {
            check_passes(&FULL_DISK_PASSES, &mut boot);
            FULL_DISK_SESSIONS
        }
        _ => {
            check_roles(&case.roles.repeat(runs), &mut boot);
            case.roles.len() * runs
        }
    };
    let load = check_load(&mut boot);
    let launches = check_epochs(epoch, &mut boot);
    let counts = check_counts(sessions, &mut boot);
    let service = check_service(launches, &mut boot);
    if let (Some(counts), Some(service)) = (counts, service) {
        check_faults(&counts, &service, &clean_ups, &load.waves, &mut boot);
    }
    let found = &mut boot.found;
    let disk = match after {
        After::Scrubbed(Err(why)) => {
            found.broken(format!("the disk is not sound: {why}"));
            None
        }
        After::Scrubbed(Ok(disk)) => {
            // Of a boot that was cut off these three say nothing yet.
            found.require(disk.boot_epoch == epoch || !boot.whole, || {
                format!("the disk's boot epoch is {}, not {epoch}", disk.boot_epoch)
            });
            // The service was quiet when it was stopped, so its clean-up was done.
            found.require(disk.orphans == 0 || !boot.whole, || {
                format!("{} temporaries or removed files are left", disk.orphans)
            });
            found.require(disk.redundant || !boot.whole, || {
                "a selector copy is lost".to_owned()
            });
            Some(*disk)
        }
        After::Hashes(hashes) => {
            check_unchanged(hashes, found);
            None
        }
    };
    let figures = counts.zip(service).map(|(counts, service)| Figures {
        launches,
        counts,
        service,
        roles: role_figures(serial),
        clean_ups,
        load,
        disk,
    });
    boot.found.finish(figures)
}

fn check_unchanged([before, after]: &[[u8; 32]; 2], found: &mut Findings) {
    found.require(before == after, || {
        "the disk was refused, and its hash is another one".to_owned()
    });
}

/// The name of each role that passed, in the order of the lines.
fn passed_roles(serial: &str) -> Vec<&str> {
    kernel_lines(serial, "[SLATE] ")
        .filter(|line| *line != SLATE_BOOT_PASS)
        .filter_map(|line| line.strip_suffix(" PASS")?.split(' ').nth(1))
        .collect()
}

/// Each role of `passes` passed that often, in any order, and no other did.
fn check_passes(passes: &[(&str, usize)], boot: &mut Boot<'_>) {
    let passed = passed_roles(boot.serial);
    for (role, wanted) in passes {
        let count = passed.iter().filter(|name| *name == role).count();
        boot.exactly(&format!("the role {role} passed"), count, *wanted);
    }
    for name in passed {
        let known = passes.iter().any(|(role, _)| *role == name);
        boot.found.require(known, || {
            format!("the role {name} does not belong to this boot")
        });
    }
}

/// Every one of `roles` passed, in this order and once.
fn check_roles(roles: &[SlateRole], boot: &mut Boot<'_>) {
    let passed = passed_roles(boot.serial);
    let expected: Vec<&str> = roles.iter().map(|role| role.name()).collect();
    if passed == expected {
        return;
    }
    let right = passed
        .iter()
        .zip(&expected)
        .take_while(|(is, was)| is == was);
    let right = right.count();
    let what = format!(
        "{} roles passed, not {}; after {right} of them {:?}, not {:?}",
        passed.len(),
        expected.len(),
        passed.get(right),
        expected.get(right)
    );
    // A clean-up that has no line yet is of a program that has passed.
    if !boot.whole && (expected.starts_with(&passed) || passed.starts_with(&expected)) {
        boot.found.missing(what);
    } else {
        boot.found.broken(what);
    }
}

/// `role figure=value` of each figure a role printed.
fn role_figures(serial: &str) -> Vec<String> {
    let figure = |line: &str| {
        let mut words = line.strip_prefix("[SLATE] ")?.split(' ');
        let (role, pid, figure) = (words.next()?, words.next()?, words.next()?);
        let whole = pid.starts_with("pid=") && words.next().is_none();
        // Without the retries of a program that made none: Q8c has 60.
        let said = figure.contains('=') && figure != "busy-retries=0";
        (whole && said).then(|| format!("{role} {figure}"))
    };
    kernel_lines(serial, "[SLATE] ")
        .filter_map(figure)
        .collect()
}

/// The service was launched, and said that it serves the volume, as often as belongs to the case;
/// the boot epoch was reported once, by the first instance, and every later one resumed it. How many
/// instances there were.
fn check_epochs(epoch: u64, boot: &mut Boot<'_>) -> u64 {
    let expect = boot.expect;
    let restarts = boot.lines(SLATE_RESTART_LINE).len();
    let (launches, serving) = match expect {
        Expect::Restarts => (restarts + 1, restarts + 1),
        Expect::ChangedDisk(_) => (2, 1),
        Expect::NotAStore | Expect::Refused(_) => (1, 0),
        _ => (1, 1),
    };
    if boot.whole {
        let some = expect == Expect::Restarts && restarts >= 2;
        boot.found
            .require(some || expect != Expect::Restarts && restarts == 0, || {
                format!("{restarts} restarts do not belong to {expect:?}")
            });
    }
    // Cut off after a restart, the line of the instance after it may not be there.
    boot.exact_lines(LAUNCH_LINE, launches);
    let ready = match expect {
        Expect::NotAStore => 0,
        _ => launches,
    };
    boot.exact_lines(READY_LINE, ready);
    for line in boot.exact_lines(EPOCH_LINE, usize::from(expect.opens())) {
        boot.found
            .require(field(line, "epoch=") == Some(epoch), || {
                format!("not boot epoch {epoch}: {line}")
            });
    }
    let lines = boot.reports(StorageReportCode::Serving);
    boot.exactly("an instance that serves the volume", lines.len(), serving);
    for (index, line) in lines.iter().enumerate() {
        let resumed = u64::from(index > 0);
        boot.found.require(
            field(line, "epoch=") == Some(epoch) && field(line, "resumed=") == Some(resumed),
            || format!("instance {index} of boot epoch {epoch}: {line}"),
        );
    }
    launches as u64
}

/// The kernel's counts, and the ends of the `sessions` of the boot: each was acknowledged once, but
/// for one whose program wrote before the volume was closed or refused, which the kernel keeps. An
/// instance that opened no volume is handed none.
fn check_counts(sessions: usize, boot: &mut Boot<'_>) -> Option<Counts> {
    let sessions = sessions as u64;
    let (handed, acknowledged, kept) = match boot.expect {
        Expect::ChangedDisk(_) => (0, 0, 1),
        Expect::NotAStore | Expect::Refused(_) => (0, 0, 0),
        Expect::Closed => (sessions, sessions - 1, 1),
        _ => (sessions, sessions, 0),
    };
    let ends: Vec<Ends> = gate_lines(boot.serial, |line| match line {
        GateLine::Ends(ends) => Some(ends),
        _ => None,
    });
    boot.exactly("the session ends' line", ends.len(), 1);
    // Q10's sessions are known only once each clean-up has its line.
    for ends in ends {
        let wanted = Ends {
            handed,
            acknowledged,
            twice: 0,
            unknown: 0,
        };
        boot.found.require(ends == wanted, || {
            format!("not the session ends of this boot, {wanted}: {ends}")
        });
    }
    let lines = boot.exact_lines(SLATE_COUNTS_LINE, 1);
    let [line] = lines.as_slice() else {
        return None;
    };
    let counts = (|| {
        boot.found.require(field(line, "tracked=")? == kept, || {
            format!("the kernel keeps not {kept} sessions: {line}")
        });
        boot.found.require(field(line, "refused=")? == 0, || {
            format!("a call of the service for work was refused: {line}")
        });
        Some(Counts {
            requests: field(line, "requests=")?,
            real_waits: field(line, "real-waits=")?,
            block_writes: field(line, "block-writes=")?,
            failed_writes: field(line, "failed-writes=")?,
            most_tracked: field(line, "most-tracked=")?,
        })
    })();
    let Some(counts) = counts else {
        boot.found.missing(format!("readable counts: {line:?}"));
        return None;
    };
    if !boot.expect.opens() {
        boot.found.require(counts.block_writes == 0, || {
            format!("the service wrote to a disk it refused: {line}")
        });
    }
    if let Expect::Refused(_) = boot.expect {
        boot.found.require(counts.requests >= 2, || {
            format!("fewer than two requests were answered: {line}")
        });
    }
    Some(counts)
}

/// The instances ended as they must, each within its stack and heap: killed at a restart, gone at once
/// from a disk that is no store, and otherwise stopped cleanly.
fn check_service(launches: u64, boot: &mut Boot<'_>) -> Option<Service> {
    let launches = launches as usize;
    let (stopped, opened) = match boot.expect {
        Expect::Restarts => (1, launches),
        Expect::ChangedDisk(_) => (2, 1),
        Expect::NotAStore => (0, 0),
        Expect::Refused(_) => (1, 0),
        _ => (1, 1),
    };
    let exits = boot.exact_lines(EXITED, stopped);
    let clean = format!("{EXITED}result={STORAGE_SERVICE_RESULT_OK} aux=0x0 ");
    for line in &exits {
        boot.found.require(line.starts_with(&clean), || {
            format!("the service did not stop cleanly: {line}")
        });
    }
    let ended = boot.exact_lines(ENDED, launches.saturating_sub(stopped));
    let mut deepest_stack = 0;
    for line in exits.iter().chain(&ended) {
        match stack_used(line) {
            Ok(used) => deepest_stack = deepest_stack.max(used),
            Err(why) => boot.found.missing(why),
        }
    }
    boot.found.require(deepest_stack <= MOST_STACK, || {
        format!("the service used {deepest_stack} of its stack, over {MOST_STACK}")
    });
    let heap = check_heap(stopped, boot);
    let blocks = check_blocks(opened, boot);
    if (stopped > 0 && heap.is_none()) || (opened > 0 && blocks.is_none()) {
        return None;
    }
    Some(Service {
        deepest_stack,
        heap,
        blocks,
    })
}

/// Each of the `stopped` instances reported its heap, within its bounds, and the kernel's scan of the
/// last one fits. The last one's figures.
fn check_heap(stopped: usize, boot: &mut Boot<'_>) -> Option<Heap> {
    let mut figure = |code: StorageReportCode, key: &str| {
        let reports = boot.reports(code);
        let values: Vec<u64> = reports
            .iter()
            .filter_map(|text| text.strip_prefix(key)?.parse().ok())
            .collect();
        boot.exactly(
            &format!("the service's report {key:?}"),
            values.len(),
            stopped,
        );
        if code == StorageReportCode::HeapHighWater {
            for high_water in &values {
                boot.found.require(*high_water <= HEAP - HEADROOM, || {
                    format!(
                        "a high-water mark of {high_water} leaves less than {HEADROOM} of {HEAP}"
                    )
                });
            }
        }
        values.last().copied()
    };
    let allocations = figure(StorageReportCode::HeapAllocations, "heap allocations=");
    let high_water = figure(StorageReportCode::HeapHighWater, "heap high-water=");
    let cache_held = figure(StorageReportCode::PageCacheHeld, "page cache held=");
    let scans: Vec<HeapScan> = gate_lines(boot.serial, |line| match line {
        GateLine::HeapScan(scan) => Some(scan),
        _ => None,
    });
    boot.exactly("the kernel's scan of the heap", scans.len(), 1);
    if let (Some(high_water), Some(scan)) = (high_water, scans.first()) {
        let past = scan.end.checked_sub(high_water);
        boot.found.require(
            scan.of == HEAP && past.is_some_and(|past| past <= SCAN_SLACK),
            || format!("the kernel's scan does not fit a high-water mark of {high_water}: {scan}"),
        );
    }
    Some(Heap {
        allocations: allocations?,
        high_water: high_water?,
        cache_held: cache_held?,
    })
}

/// The sum of the block requests of the `opened` instances. The kernel counts those of an instance
/// that opened the volume, and prints every single one of another. A boot that wrote also flushed;
/// one instance that was held after a write may not have.
fn check_blocks(opened: usize, boot: &mut Boot<'_>) -> Option<Blocks> {
    let lines = boot.exact_lines(BLOCKS_LINE, opened);
    let mut sum = |key: &str| {
        let values = lines.iter().map(|line| field(line, key));
        let sum: Option<u64> = values.sum();
        if sum.is_none() {
            boot.found
                .missing(format!("a readable {key:?} of {lines:?}"));
        }
        sum
    };
    let blocks = Blocks {
        reads: sum("reads=")?,
        writes: sum("writes=")?,
        flushes: sum("flushes=")?,
        bytes: sum("bytes=")?,
        failures: sum("failures=")?,
    };
    let flushed = blocks.writes == 0 || blocks.flushes > 0;
    boot.found.require(flushed || !boot.whole, || {
        format!("{} block writes and no flush", blocks.writes)
    });
    (!lines.is_empty()).then_some(blocks)
}

/// Only the block writes failed on purpose failed, and only in a boot that has some. Each reopened the
/// volume once, every one of those reports was printed or counted, and housekeeping went on. Q6 fails
/// reads and has rules of its own.
fn check_faults(
    counts: &Counts,
    service: &Service,
    clean_ups: &[CleanUp],
    waves: &[Wave],
    boot: &mut Boot<'_>,
) {
    let failed = counts.failed_writes;
    let failures = service.blocks.map_or(0, |blocks| blocks.failures);
    if boot.expect == Expect::FullDisk {
        check_full_disk(failed, failures, waves, boot);
        return;
    }
    boot.found.require(failures == failed, || {
        format!("{failures} block requests of the service failed, {failed} on purpose")
    });
    let suspended = boot.reports(StorageReportCode::HousekeepingSuspended).len();
    let reopened = boot.reports(StorageReportCode::Reopened).len() as u64;
    let too_fast = boot.lines(TOO_FAST_LINE).len();
    let dropped = boot.lines(DROPPED_LINE);
    if !boot.expect.has_faults() {
        let trouble = suspended + dropped.len() + too_fast;
        boot.found
            .require(failed == 0 && reopened == 0 && trouble == 0, || {
                format!(
                    "faults in a boot without: failed={failed} reopened={reopened} \
                     others={trouble}"
                )
            });
        return;
    }
    boot.found.require(suspended == 0, || {
        format!("housekeeping was suspended {suspended} times")
    });
    let counts_said = dropped.len();
    let dropped: Option<u64> = dropped
        .iter()
        .map(|line| line.strip_prefix(DROPPED_LINE)?.parse::<u64>().ok())
        .sum();
    let Some(dropped) = dropped else {
        boot.found
            .missing("a readable count of dropped reports".to_owned());
        return;
    };
    boot.found.require(reopened + dropped == failed, || {
        format!("{failed} failed writes, {reopened} reports printed and {dropped} dropped")
    });
    if boot.expect == Expect::CleanUpFaults {
        let sum: u64 = clean_ups.iter().map(|clean_up| clean_up.failed).sum();
        boot.found.require(sum == failed, || {
            format!("{failed} writes failed, {sum} of them in a clean-up")
        });
        return;
    }
    // Where failures are slow a token comes back between two drops, and the kernel says both
    // again: each time that reports come too fast, and then how many were dropped.
    boot.found.require(
        too_fast >= 1 && too_fast == counts_said && dropped >= 2 && reopened > 0,
        || {
            format!(
                "the limit was not met as it must be: {too_fast} times, {dropped} dropped in \
                 {counts_said} counts"
            )
        },
    );
}

/// Q6: the disk was below the reserve at the start, which the service said once. Only the reads the
/// kernel failed did fail, housekeeping was suspended once, and the volume was never reopened.
fn check_full_disk(failed_writes: u64, failures: u64, waves: &[Wave], boot: &mut Boot<'_>) {
    let warnings = boot.reports(StorageReportCode::BelowSessionEndReserve);
    boot.exactly("the warning of the reserve", warnings.len(), 1);
    for warning in warnings {
        match reserve_warning(warning) {
            Some((available, required)) => boot.found.require(available < required, || {
                format!("the disk was not below the reserve: {warning}")
            }),
            None => boot.found.missing(format!("a readable {warning:?}")),
        }
    }
    let suspended = boot.reports(StorageReportCode::HousekeepingSuspended).len();
    boot.exactly("the report HousekeepingSuspended", suspended, 1);
    let reopened = boot.reports(StorageReportCode::Reopened).len();
    boot.exactly("the report Reopened", reopened, 0);
    let dropped = boot.lines(DROPPED_LINE).len()
        + boot.lines(TOO_FAST_LINE).len()
        + boot.reports(StorageReportCode::NoticesDropped).len();
    boot.exactly("a line about dropped reports", dropped, 0);
    boot.found.require(failed_writes == 0, || {
        format!("{failed_writes} block writes failed, and only reads were to")
    });
    // Without both lines the sum is not known, which is already said.
    if waves.len() == 2 {
        let reads: u128 = waves.iter().map(|wave| u128::from(wave.failed_reads)).sum();
        boot.found.require(u128::from(failures) == reads, || {
            format!("{failures} block requests of the service failed, {reads} reads on purpose")
        });
    }
}

/// The pages available and the pages required in the service's warning.
fn reserve_warning(text: &str) -> Option<(u64, u64)> {
    let text = text.strip_prefix("WARNING: the volume is too full, ")?;
    let (available, text) = text.split_once(" pages available of ")?;
    let (required, _) = text.split_once(" needed to end sessions reliably;")?;
    Some((number(available)?, number(required)?))
}

/// The lines of the load scripts are there as often as belongs to the case, and their figures hold.
fn check_load(boot: &mut Boot<'_>) -> Load {
    let loads = usize::from(boot.expect == Expect::Load);
    let waves = 2 * usize::from(boot.expect == Expect::FullDisk);
    let mut load = Load::default();
    for line in boot.exact_lines(PROGRESS_LINE, loads) {
        load.progress = read_or_missing(line, progress(line), &mut boot.found);
        if let Some(progress) = &load.progress {
            check_progress(progress, &mut boot.found);
        }
    }
    for line in boot.exact_lines(MANY_ENDS_LINE, loads) {
        load.many_ends = read_or_missing(line, many_ends(line), &mut boot.found);
        if let Some(ends) = &load.many_ends {
            check_many_ends(ends, &mut boot.found);
        }
    }
    for (number, line) in (1..).zip(boot.exact_lines(FULL_DISK_LINE, waves)) {
        if let Some(wave) = read_or_missing(line, wave(line), &mut boot.found) {
            check_wave(number, &wave, &mut boot.found);
            load.waves.push(wave);
        }
    }
    load
}

fn read_or_missing<T>(line: &str, read: Option<T>, found: &mut Findings) -> Option<T> {
    if read.is_none() {
        found.missing(format!("a readable {line:?}"));
    }
    read
}

fn progress(line: &str) -> Option<Progress> {
    let keys = [
        "stream",
        "peer-creates",
        "peer-reads",
        "peer-failed",
        "overtaken",
        "units",
        "refused-clients",
        "refused-sessions",
        "compute-ticks",
        "us",
    ];
    let [stream, creates, reads, failed, overtaken, units, clients, sessions, ticks, us] =
        values(line, PROGRESS_LINE, keys)?;
    let units: Option<Vec<u64>> = units.split(',').map(number).collect();
    Some(Progress {
        stream: number(stream)?,
        peer_creates: number(creates)?,
        peer_reads: number(reads)?,
        peer_failed: number(failed)?,
        overtaken: number(overtaken)?,
        units: units?.try_into().ok()?,
        refused_clients: number(clients)?,
        refused_sessions: number(sessions)?,
        compute_ticks: number(ticks)?,
        us: number(us)?,
    })
}

/// Q3: the peer and `compute` got on while the stream ran, and the peer was not overtaken twice.
fn check_progress(progress: &Progress, found: &mut Findings) {
    let Progress {
        stream,
        peer_creates: creates,
        peer_reads: reads,
        peer_failed: failed,
        overtaken,
        units,
        refused_clients,
        refused_sessions,
        ..
    } = *progress;
    found.require(stream == STREAM_WRITES, || {
        format!("Q3: {stream} writes of the stream, not {STREAM_WRITES}")
    });
    found.require(creates >= 1 && reads >= 1, || {
        format!("Q3: {creates} creates and {reads} reads of the peer, not one of each")
    });
    found.require(creates.saturating_add(reads) >= PEER_REQUESTS_MIN, || {
        format!("Q3: {creates} creates and {reads} reads of the peer, under {PEER_REQUESTS_MIN}")
    });
    found.require(failed == 0, || {
        format!("Q3: {failed} requests of the peer were not answered Ok")
    });
    found.require(overtaken <= OVERTAKEN_MAX, || {
        format!("Q3: a request of the peer was overtaken {overtaken} times")
    });
    found.require(!units.contains(&0), || {
        format!("Q3: no unit of compute in a quarter of the stream: {units:?}")
    });
    found.require(refused_clients == 0, || {
        format!("Q3: {refused_clients} submits were refused for want of a slot")
    });
    found.require(refused_sessions == 0, || {
        format!("Q3: {refused_sessions} submits were refused for want of a session")
    });
}

fn many_ends(line: &str) -> Option<ManyEnds> {
    let keys = [
        "programs",
        "handed",
        "acknowledged",
        "longest-wait",
        "fewest-flushes",
        "under-load",
        "stream",
        "peer",
        "fewest-peer",
        "most-tracked",
        "refused-clients",
        "refused-sessions",
        "us",
    ];
    // The fields below are in the order of the keys.
    let mut numbers = values(line, MANY_ENDS_LINE, keys)?.into_iter().map(number);
    let mut next = || numbers.next().flatten();
    Some(ManyEnds {
        programs: next()?,
        handed: next()?,
        acknowledged: next()?,
        longest_wait: next()?,
        fewest_flushes: next()?,
        under_load: next()?,
        stream: next()?,
        peer: next()?,
        fewest_peer: next()?,
        most_tracked: next()?,
        refused_clients: next()?,
        refused_sessions: next()?,
        us: next()?,
    })
}

/// Q7: each end was finished in time, and not before two commits outside a request. Which commits they
/// were is not known here. That no end was acknowledged twice, and none unknown, is in the line of the
/// boot's session ends.
fn check_many_ends(ends: &ManyEnds, found: &mut Findings) {
    for (what, count) in [
        ("programs passed", ends.programs),
        ("ends were handed out", ends.handed),
        ("ends were acknowledged", ends.acknowledged),
    ] {
        found.require(count == ENDING_PROGRAMS, || {
            format!("Q7: {count} {what}, not {ENDING_PROGRAMS}")
        });
    }
    found.require(ends.longest_wait <= LONGEST_WAIT_MAX, || {
        let wait = ends.longest_wait;
        format!("Q7: an end waited {wait} completions, over {LONGEST_WAIT_MAX}")
    });
    found.require(ends.fewest_flushes >= FLUSHES_MIN, || {
        let flushes = ends.fewest_flushes;
        format!("Q7: an end was acknowledged after {flushes} flushes, under {FLUSHES_MIN}")
    });
    found.require(ends.stream >= STREAM_WRITES, || {
        let stream = ends.stream;
        format!("Q7: {stream} writes of the stream, under {STREAM_WRITES}")
    });
    found.require(ends.peer >= PEER_WRITES_MIN, || {
        let peer = ends.peer;
        format!("Q7: {peer} writes of the peer, under {PEER_WRITES_MIN}")
    });
    found.require(ends.fewest_peer >= FEWEST_PEER_MIN, || {
        let fewest = ends.fewest_peer;
        format!("Q7: {fewest} writes of the peer in a round, under {FEWEST_PEER_MIN}")
    });
    found.require(ends.most_tracked >= MOST_TRACKED_MIN, || {
        let tracked = ends.most_tracked;
        format!("Q7: {tracked} sessions at once, under {MOST_TRACKED_MIN}")
    });
}

fn wave(line: &str) -> Option<Wave> {
    let keys = [
        "wave",
        "programs",
        "refused-writes",
        "handed",
        "acknowledged",
        "requests",
        "failed-reads",
        "writes-while-failing",
        "acknowledged-while-failing",
        "suspended",
        "waits-while-failing",
        "real-waits",
        "us",
    ];
    // The fields below are in the order of the keys.
    let mut numbers = values(line, FULL_DISK_LINE, keys)?.into_iter().map(number);
    let mut next = || numbers.next().flatten();
    Some(Wave {
        wave: next()?,
        programs: next()?,
        refused_writes: next()?,
        handed: next()?,
        acknowledged: next()?,
        requests: next()?,
        failed_reads: next()?,
        writes_while_failing: next()?,
        acknowledged_while_failing: next()?,
        suspended: next()?,
        waits_while_failing: next()?,
        real_waits: next()?,
        us: next()?,
    })
}

/// Q6: wave `number`, the first without a fault and the second with one. All four ends were finished
/// without a request, and while reads failed nothing was written or acknowledged.
fn check_wave(number: u64, wave: &Wave, found: &mut Findings) {
    let faulty = number == 2;
    let refused_min = if faulty { 1 } else { 2 };
    let (reads_min, reads_max) = if faulty {
        (FAILED_READS_MIN, u64::MAX)
    } else {
        (0, 0)
    };
    let waits = if faulty { WAITS_WHILE_FAILING } else { 0 };
    for (what, is, least, most) in [
        ("wave", wave.wave, number, number),
        ("programs", wave.programs, WAVE_PROGRAMS, WAVE_PROGRAMS),
        ("refused-writes", wave.refused_writes, refused_min, u64::MAX),
        ("handed", wave.handed, WAVE_PROGRAMS, WAVE_PROGRAMS),
        (
            "acknowledged",
            wave.acknowledged,
            WAVE_PROGRAMS,
            WAVE_PROGRAMS,
        ),
        ("requests", wave.requests, 0, 0),
        ("failed-reads", wave.failed_reads, reads_min, reads_max),
        ("writes-while-failing", wave.writes_while_failing, 0, 0),
        (
            "acknowledged-while-failing",
            wave.acknowledged_while_failing,
            0,
            0,
        ),
        (
            "suspended",
            wave.suspended,
            u64::from(faulty),
            u64::from(faulty),
        ),
        (
            "waits-while-failing",
            wave.waits_while_failing,
            waits,
            waits,
        ),
    ] {
        found.require((least..=most).contains(&is), || {
            let limit = match (least, most) {
                (least, u64::MAX) => format!("at least {least}"),
                (least, _) => least.to_string(),
            };
            format!("Q6, wave {number}: {what}={is}, not {limit}")
        });
    }
}

/// Q10: write N of a clean-up failed for N from 1 until a clean-up made fewer, then two tries in a row;
/// no request was handed out meanwhile, and one recovery at least needed a wait that blocked and
/// expired. That each end was acknowledged the kernel has seen before it prints a line.
fn check_clean_ups(boot: &mut Boot<'_>) -> Vec<CleanUp> {
    let lines = boot.lines(SLATE_CLEANUP_LINE);
    let mut rounds = Vec::new();
    for line in &lines {
        let round = (|| {
            Some(CleanUp {
                fail_at: field(line, "fail-at=")?,
                tries: field(line, "tries=")?,
                failed: field(line, "failed=")?,
                block_writes: field(line, "block-writes=")?,
                requests: field(line, "requests=")?,
                real_waits: field(line, "real-waits=")?,
                us: field(line, "us=")?,
            })
        })();
        match round {
            Some(round) => rounds.push(round),
            None => boot.found.missing(format!("a readable {line:?}")),
        }
    }
    let found = &mut boot.found;
    if boot.expect != Expect::CleanUpFaults {
        found.require(lines.is_empty(), || {
            "clean-ups that do not belong here".to_owned()
        });
        return rounds;
    }
    for round in &rounds {
        found.require(round.requests == 0, || {
            format!("a request was handed out during the clean-up: {round:?}")
        });
    }
    if !boot.whole {
        return rounds;
    }
    let Some(([single @ .., fewer], twice)) =
        rounds.split_last().map(|(twice, rest)| (rest, twice))
    else {
        found.broken("fewer than two clean-ups".to_owned());
        return rounds;
    };
    for (n, round) in (1..).zip(single) {
        found.require(
            (round.fail_at, round.tries, round.failed) == (n, 1, 1),
            || format!("not write {n} failing once: {round:?}"),
        );
    }
    let faults = single.len() as u64;
    found.require(faults >= FAULTS_MIN, || {
        format!("only {faults} clean-ups had a failed write, not {FAULTS_MIN}")
    });
    found.require(
        (fewer.fail_at, fewer.tries, fewer.failed) == (faults + 1, 1, 0)
            && fewer.block_writes <= faults,
        || {
            format!(
                "not a clean-up of fewer than {} writes: {fewer:?}",
                faults + 1
            )
        },
    );
    found.require((twice.tries, twice.failed) == (2, 2), || {
        format!("not two tries failing in a row: {twice:?}")
    });
    let waited = single.iter().chain([twice]);
    found.require(
        waited.map(|round| round.real_waits).sum::<u64>() > 0,
        || "no recovery needed a wait that blocked and expired".to_owned(),
    );
    rounds
}

/// The number of `key` in a line of `key=value` fields.
fn field(line: &str, key: &str) -> Option<u64> {
    line.split(' ')
        .find_map(|field| field.strip_prefix(key)?.parse().ok())
}

/// The values of a line that is `prefix` and then `key=value` for each of `keys`, in this order and
/// nothing else. `None` for a field that is missing, repeated or not known.
fn values<'a, const N: usize>(
    line: &'a str,
    prefix: &str,
    keys: [&str; N],
) -> Option<[&'a str; N]> {
    let mut fields = line.strip_prefix(prefix)?.split(' ');
    let mut values = [""; N];
    for (value, key) in values.iter_mut().zip(keys) {
        *value = fields.next()?.strip_prefix(key)?.strip_prefix('=')?;
    }
    fields.next().is_none().then_some(values)
}

/// A number in digits only: `parse` alone would take a sign.
fn number(text: &str) -> Option<u64> {
    let digits = text.bytes().all(|byte| byte.is_ascii_digit());
    digits.then(|| text.parse().ok())?
}

fn gate_lines<T>(serial: &str, of: impl Fn(GateLine) -> Option<T>) -> Vec<T> {
    kernel_lines(serial, GATE_TAG)
        .filter_map(GateLine::parse)
        .filter_map(of)
        .collect()
}

// --- Q12: the ordinary system image --------------------------------------------------------------------

/// What init says once every service runs or is given up: all but the audit service run.
const SYSTEM_SETTLED: &str = "[INIT] boot settled ";
const SYSTEM_SETTLED_FIELDS: &str = "running=4 down=1; waiting, no deadline";
/// The default kernel's line some time after that, with nothing left to run. The host stops QEMU here.
const SYSTEM_IDLE: &str = "[KERN] idle thread halted 16 times in a row while init pid=";
/// The audit service at a storage service that answers `Corrupt`. It is the one failure that belongs
/// to this boot.
const AUDIT_FAILED: &str = "[ADT ] FAIL store open status=";
const AUDIT_LAUNCH: &str = "[SVC ] launch service=21760 ";
const AUDIT_GIVEN_UP: &str = "[INIT] gave up service=21760 restarts=3; init carries on";
/// The first launch and init's three restarts.
const AUDIT_LAUNCHES: usize = 4;

fn system_image(title: &str, folder: &Path, disk: &Path) -> Result<(), XtaskError> {
    let image = LaneDisk::Encrypted
        .image()
        .map_err(XtaskError::Validation)?;
    fs::write(disk, &image)?;
    let before = whole_disk_hash(&image);
    let peer = start_fixture_peer()?;
    let config = system_vm_config(disk.to_path_buf(), Some(peer.port()));
    let mut vm = prepare_vm(false, false, &[], config)?;
    announce_qemu_version(&vm.qemu);
    let started = Instant::now();
    let guest = run_guest(&mut vm.qemu, BOOT_TIMEOUT, Some(SYSTEM_IDLE));
    let took = started.elapsed();
    peer.shutdown();
    let guest = guest?;
    let transcript = folder.join("boot-system.log");
    fs::write(&transcript, &guest.serial)?;
    let after = whole_disk_hash(&fs::read(disk)?);
    judge_system(&guest.serial, &[before, after])
        .map_err(|failure| failed(title, &failure, &transcript))?;
    println!("{title} PASS in {took:?}: one storage launch, {AUDIT_LAUNCHES} audit launches");
    Ok(())
}

/// The storage service refuses the volume and stays up, so init never restarts it, and of the others
/// gives up only the audit service, which cannot open its store.
fn judge_system(serial: &str, hashes: &[[u8; 32]; 2]) -> Result<(), GateFailure> {
    let settled = serial.find(SYSTEM_SETTLED);
    let mut boot = Boot {
        expect: Expect::Refused(StorageReportCode::UnservableFeatures),
        serial,
        whole: settled.is_some_and(|at| serial[at..].contains(SYSTEM_IDLE)),
        found: Findings::default(),
    };
    if !boot.whole {
        boot.found
            .missing(format!("{SYSTEM_IDLE:?} after {SYSTEM_SETTLED:?}"));
    }
    check_settled(&mut boot);
    boot.exact_lines(LAUNCH_LINE, 1);
    boot.exact_lines(EPOCH_LINE, 0);
    for line in boot.exact_lines(READY_LINE, 1) {
        boot.found
            .require(field(line, "block-write-requests=") == Some(0), || {
                format!("the service wrote to a disk it refused: {line}")
            });
    }
    boot.check_reason();
    check_unchanged(hashes, &mut boot.found);
    boot.found.finish(Some(()))
}

/// The default image settled without the audit service, which cannot open its store on any SlateFS
/// disk. Nothing else failed, and the storage service still runs.
fn check_settled(boot: &mut Boot<'_>) {
    for fault in boot.serial.lines().filter_map(guest_failure) {
        boot.found.require(fault.starts_with(AUDIT_FAILED), || {
            format!("the guest reports a failure: {fault}")
        });
    }
    for (line, wanted) in [
        ("[EXC ] ", 0),
        (AUDIT_LAUNCH, AUDIT_LAUNCHES),
        (AUDIT_FAILED, AUDIT_LAUNCHES),
        (AUDIT_GIVEN_UP, 1),
        (REFUSING_LINE, 0),
        // It still runs.
        (ENDED, 0),
        (EXITED, 0),
    ] {
        boot.exact_lines(line, wanted);
    }
    for line in boot.exact_lines(SYSTEM_SETTLED, 1) {
        boot.found
            .require(line.ends_with(SYSTEM_SETTLED_FIELDS), || {
                format!("not {SYSTEM_SETTLED_FIELDS:?}: {line}")
            });
    }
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
[SVC ] ready service=20736 pid=1 gen=1 source=live-instance kernel-observed block-write-requests=5\r
[SLATE] restart pid=2 step held create\r
[SLATE] restart after-write=1\r
[STOR] storage service ended pid=1 stack>=25000/65536\r
[STOR] storage service blocks pid=1 reads=2 writes=3 flushes=1 bytes=4096 failures=0\r
[SVC ] launch service=20736 pid=3 gen=2\r
[STOR] service report 9: SlateFS volume serving, boot epoch=1 resumed=1\r
[SVC ] ready service=20736 pid=3 gen=2 source=live-instance kernel-observed block-write-requests=0\r
[SLATE] request handed out again block-writes=7\r
[SLATE] restart after-write=6\r
[STOR] storage service ended pid=3 stack>=26000/65536\r
[STOR] storage service blocks pid=3 reads=2 writes=3 flushes=1 bytes=4096 failures=0\r
[SVC ] launch service=20736 pid=4 gen=3\r
[STOR] service report 9: SlateFS volume serving, boot epoch=1 resumed=1\r
[SVC ] ready service=20736 pid=4 gen=3 source=live-instance kernel-observed block-write-requests=0\r
[SLATE] request handed out again block-writes=0\r
[SLATE] restart pid=2 restarts=2\r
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
        expect: Expect::Restarts,
    };

    /// One instance that opens the volume.
    const OPENED: &str = "\
[SVC ] launch service=20736 pid=1 gen=1\r
[CAP ] storage boot epoch reported holder=1 epoch=1\r
[STOR] service report 9: SlateFS volume serving, boot epoch=1 resumed=0\r
[SVC ] ready service=20736 pid=1 gen=1 source=live-instance kernel-observed block-write-requests=5\r
";
    /// Its clean stop, without the line of its block requests.
    const STOPPED: &str = "\
[STOR] service report 257: heap allocations=2549\r
[STOR] service report 260: heap high-water=326480\r
[STOR] service report 262: page cache held=49152\r
[STOR] storage service exited result=1 aux=0x0 heap=0x400001000000+0x800000 stack>=26600/65536\r
";
    const REOPENED: &str =
        "[STOR] service report 13: a commit's outcome was unknown; the volume was reopened\r\n";

    fn blocks(failures: u64) -> String {
        format!(
            "{BLOCKS_LINE}pid=1 reads=11 writes=7 flushes=3 bytes=45056 failures={failures}\r\n"
        )
    }

    /// The kernel's last lines.
    fn closing(
        requests: u64,
        failed: u64,
        (handed, acknowledged, kept): (u64, u64, u64),
    ) -> String {
        format!(
            "{SLATE_COUNTS_LINE}requests={requests} ends={handed} timed-out=0 stopped=1 refused=0 \
             real-waits=0 block-writes={} failed-writes={failed} most-tracked=1 tracked={kept}\r\n\
             [GATE] ends handed={handed} acknowledged={acknowledged} twice=0 unknown=0\r\n\
             [GATE] heap-scan end=326488 of=8388608\r\n{SLATE_BOOT_PASS}\r\n",
            requests.min(1) * 12
        )
    }

    fn case(id: &str) -> &'static Case {
        CASES.iter().find(|case| case.id == id).unwrap()
    }

    /// A good transcript of each kind of boot but the one with restarts.
    fn good() -> Vec<(&'static Case, String)> {
        let refused = "[STOR] service report 1: SlateFS volume refused, reason=x detail=0x0\r\n";
        let ready = "[SVC ] ready service=20736 pid=3 gen=2 block-write-requests=0\r\n";
        let encrypted = "[STOR] service report 4: SlateFS volume refused, (encrypted)\r\n";
        let closed = "[STOR] service report 11: the records of which folder a program\r\n";
        let launch = "[SVC ] launch service=20736 pid=3 gen=2\r\n";
        let one = "[SLATE] one-request pid=3 PASS\r\n".repeat(SLATE_CLOSED_PROGRAMS);
        let clean_up = |at, tries, failed: u64, writes, waits| {
            let reopened = REOPENED.repeat(failed as usize);
            format!(
                "[SLATE] leave-temporary pid=9 PASS\r\n{reopened}{SLATE_CLEANUP_LINE}fail-at={at} \
                 tries={tries} failed={failed} block-writes={writes} requests=0 \
                 real-waits={waits} us=1042021\r\n"
            )
        };
        let mut clean_ups: String = (1..=10).map(|n| clean_up(n, 1, 1, 18, n / 10)).collect();
        clean_ups += &clean_up(11, 1, 0, 10, 0);
        clean_ups += &clean_up(1, 2, 2, 19, 1);
        let served = "[SLATE] basic pid=3 write-us=684208\r\n[SLATE] scope pid=2 PASS\r\n\
                      [SLATE] basic pid=3 PASS\r\n[SLATE] v1 pid=4 PASS\r\n";
        let dropped = format!("{TOO_FAST_LINE}: dropping\r\n{DROPPED_LINE}2\r\n{REOPENED}");
        let not_a_store = DiskRefusal::NotAStore;
        vec![
            (
                case("Q2 Q1 Q11"),
                [
                    OPENED,
                    served,
                    STOPPED,
                    &blocks(0),
                    &closing(1056, 0, (3, 3, 0)),
                ]
                .concat(),
            ),
            (
                case("Q4b"),
                [
                    OPENED,
                    STOPPED,
                    &blocks(0),
                    launch,
                    refused,
                    ready,
                    "[SLATE] changed-disk pid=2 PASS\r\n",
                    STOPPED,
                    &closing(5, 0, (0, 0, 1)),
                ]
                .concat(),
            ),
            (
                case("Q8a start"),
                format!(
                    "{LAUNCH_LINE}pid=1 gen=1\r\n{REFUSING_LINE}{not_a_store}\r\n\
                     {ENDED}1 stack>=2760/65536\r\n{}",
                    closing(0, 0, (0, 0, 0))
                ),
            ),
            (
                case("Q8b encrypted"),
                [
                    launch,
                    encrypted,
                    ready,
                    "[SLATE] refused pid=2 PASS\r\n",
                    STOPPED,
                    &closing(3, 0, (0, 0, 0)).replace("block-writes=12", "block-writes=0"),
                ]
                .concat(),
            ),
            (
                case("Q8c"),
                [
                    OPENED,
                    closed,
                    "[SLATE] damage pid=2 PASS\r\n",
                    &one,
                    STOPPED,
                    &blocks(0),
                    &closing(96, 0, (61, 60, 1)),
                ]
                .concat(),
            ),
            (
                case("Q10"),
                [
                    OPENED,
                    &clean_ups,
                    STOPPED,
                    &blocks(12),
                    &closing(76, 12, (12, 12, 0)),
                ]
                .concat(),
            ),
            (
                case("Q13"),
                [
                    OPENED,
                    &REOPENED.repeat(16),
                    &dropped,
                    "[SLATE] faults pid=2 PASS\r\n",
                    STOPPED,
                    &blocks(19),
                    &closing(37, 19, (1, 1, 0)),
                ]
                .concat(),
            ),
        ]
    }

    const SOUND: ScrubFigures = ScrubFigures {
        generation: 13,
        boot_epoch: 1,
        used_pages: 7,
        free_pages: 16356,
        outcome_records: 0,
        orphans: 0,
        redundant: true,
    };

    /// The verdict on `serial` with the disk as the case leaves it.
    fn verdict_of(case: &Case, serial: &str, status: Option<i32>) -> Result<Figures, GateFailure> {
        let serial = serial.to_owned();
        let after = match case.expect.opens() {
            true => After::Scrubbed(Ok(SOUND)),
            false => After::Hashes([[7; 32]; 2]),
        };
        judge(case, 1, &Guest { serial, status }, &after)
    }

    fn verdict(serial: &str, status: Option<i32>) -> Result<Figures, GateFailure> {
        verdict_of(&RESTART, serial, status)
    }

    fn is_broken<T>(result: Result<T, GateFailure>) -> bool {
        matches!(result, Err(GateFailure::RuleFailed { .. }))
    }

    fn is_unknown<T>(result: Result<T, GateFailure>) -> bool {
        matches!(result, Err(GateFailure::NoVerdict { .. }))
    }

    #[test]
    fn a_whole_boot_passes_with_its_figures() {
        let figures = verdict(RESTARTED, Some(33)).unwrap();
        assert_eq!((figures.launches, figures.counts.requests), (3, 76));
        let blocks = figures.service.blocks.unwrap();
        assert_eq!((blocks.reads, blocks.writes, blocks.flushes), (21, 18, 8));
        assert_eq!(figures.service.deepest_stack, 26_600);
        assert_eq!(figures.roles, ["restart restarts=2"]);
    }

    #[test]
    fn each_kind_of_boot_passes_with_its_own_lines_and_no_other_does() {
        let good = good();
        for (case, serial) in &good {
            if let Err(why) = verdict_of(case, serial, Some(33)) {
                panic!("{}: {why}", case.id);
            }
            for (other, _) in good.iter().filter(|(other, _)| other.id != case.id) {
                let result = verdict_of(other, serial, Some(33));
                assert!(is_broken(result), "{} as {}", case.id, other.id);
            }
            assert!(is_broken(verdict(serial, Some(33))), "{}", case.id);
        }
    }

    /// Whatever line a boot stops at, it has no verdict: it is never a rule that failed.
    #[test]
    fn a_boot_cut_off_anywhere_has_no_verdict() {
        let mut boots = good();
        boots.push((&RESTART, RESTARTED.to_owned()));
        for (case, whole) in &boots {
            for (end, _) in whole.match_indices('\n') {
                let serial = &whole[..end - 1];
                if serial.ends_with(SLATE_BOOT_PASS) {
                    continue;
                }
                let cut = verdict_of(case, serial, None);
                let last = serial.lines().last();
                if let Err(GateFailure::RuleFailed { broken, .. }) = &cut {
                    panic!("{} cut at {last:?}: {broken:?}", case.id);
                }
                assert!(is_unknown(cut), "{} cut at {last:?}", case.id);
            }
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
            ("failed-writes=0", "failed-writes=1"),
            (
                "[SLATE] counts ",
                "[STOR] service report 12: suspended\r\n[SLATE] counts ",
            ),
            ("result=1 aux=0x0", "result=3 aux=0x5"),
            ("stack>=26600", "stack>=49153"),
            ("stack>=25000", "stack>=49153"),
            ("high-water=327104", "high-water=8000000"),
            ("end=327112", "end=327121"),
            ("end=327112", "end=327096"),
            (
                "[GATE] heap-scan end=327112 of=8388608",
                "[GATE] heap-scan end=327112 of=4194304",
            ),
            ("[SLATE] restart after-write=6\r\n", ""),
            ("[SVC ] launch service=20736 pid=4 gen=3\r\n", ""),
        ] {
            assert!(RESTARTED.contains(line), "{line}");
            let serial = RESTARTED.replacen(line, wrong, 1);
            assert!(is_broken(verdict(&serial, Some(33))), "{wrong:?}");
        }
        for line in [
            "[EXC ] vector=14",
            "[FAIL] out of pages",
            REOPENED,
            RESTARTED,
        ] {
            let serial = format!("{line}\n{RESTARTED}");
            assert!(is_broken(verdict(&serial, Some(33))), "{line:?}");
        }
    }

    /// What each negative control of the design would leave in a transcript, and more.
    #[test]
    fn each_kind_of_boot_fails_by_its_own_rule() {
        let good = good();
        let reason = "[STOR] service report 1: SlateFS volume refused, reason=x detail=0x0\r\n";
        let last_ready = "[SVC ] ready service=20736 pid=3 gen=2 block-write-requests=0\r\n";
        let late = format!("{last_ready}{reason}");
        let early = format!("{reason}{last_ready}");
        let suspended = format!("{REOPENED}[STOR] service report 12: suspended\r\n");
        let ready = "[SVC ] ready service=20736 pid=1 gen=1 ";
        let degraded = format!("[STOR] service report 10: degraded\r\n{ready}");
        for (id, line, wrong) in [
            // The new instance formats the disk and serves it, or is not there, or says why late.
            ("Q4b", reason, ""),
            ("Q4b", early.as_str(), late.as_str()),
            ("Q4b", "service report 1:", "service report 5:"),
            ("Q4b", " tracked=1", " tracked=0"),
            // The service formats, stays up, writes, or starts again.
            ("Q8a start", REFUSING_LINE, "[STOR] "),
            ("Q8a start", "not a store", "corrupt"),
            ("Q8a start", ENDED, "[STOR] "),
            ("Q8a start", "block-writes=0", "block-writes=1"),
            ("Q8a start", LAUNCH_LINE, "[SVC ] ready service=20736 "),
            ("Q8b encrypted", "service report 4:", "service report 1:"),
            ("Q8b encrypted", "block-writes=0", "block-writes=1"),
            ("Q8b encrypted", "requests=3", "requests=1"),
            ("Q8b encrypted", "handed=0", "handed=1"),
            // The kernel keeps every session, or lets go of the one that wrote.
            ("Q8c", "acknowledged=60", "acknowledged=0"),
            ("Q8c", "acknowledged=60", "acknowledged=61"),
            ("Q8c", " tracked=1", " tracked=0"),
            ("Q8c", "service report 11:", "service report 14:"),
            ("Q8c", "[SLATE] one-request pid=3 PASS\r\n", ""),
            // No wait was real, a request helped, a write did not fail, a round is missing.
            ("Q10", "real-waits=1 us", "real-waits=0 us"),
            ("Q10", "requests=0", "requests=1"),
            ("Q10", "fail-at=7", "fail-at=8"),
            (
                "Q10",
                "fail-at=11 tries=1 failed=0",
                "fail-at=11 tries=1 failed=1",
            ),
            ("Q10", "tries=2 failed=2", "tries=2 failed=1"),
            ("Q10", "tries=2 failed=2", "tries=1 failed=2"),
            ("Q10", "failures=12", "failures=13"),
            // A reopen that nobody reported, and housekeeping that gave up for a while.
            ("Q10", REOPENED, ""),
            ("Q10", REOPENED, suspended.as_str()),
            // A selector copy was lost, and the disk never flushed.
            ("Q2 Q1 Q11", ready, degraded.as_str()),
            ("Q10", ready, degraded.as_str()),
            ("Q2 Q1 Q11", "flushes=3", "flushes=0"),
            ("Q13", "flushes=3", "flushes=0"),
            // A report is lost, or none was dropped.
            ("Q13", "dropped: 2", "dropped: 1"),
            ("Q13", REOPENED, ""),
            ("Q13", TOO_FAST_LINE, "[STOR] "),
            ("Q13", "failures=19", "failures=18"),
        ] {
            let (case, serial) = good.iter().find(|(case, _)| case.id == id).unwrap();
            assert!(serial.contains(line), "{id}: {line:?}");
            let serial = match line.starts_with("real-waits") {
                true => serial.replace(line, wrong),
                false => serial.replacen(line, wrong, 1),
            };
            let result = verdict_of(case, &serial, Some(33));
            assert!(is_broken(result), "{id}: {line:?} as {wrong:?}");
        }
    }

    /// Q4's instances are held between a write and its flush, and between two selector copies.
    #[test]
    fn a_held_instance_need_not_flush_and_its_successor_may_restore_a_copy() {
        let once = RESTARTED.replacen("flushes=1", "flushes=0", 1);
        assert!(verdict(&once, Some(33)).is_ok());
        let none = RESTARTED
            .replace("flushes=1", "flushes=0")
            .replace("flushes=6", "flushes=0");
        assert!(is_broken(verdict(&none, Some(33))));
        let ready = "[SVC ] ready service=20736 pid=4";
        assert!(RESTARTED.contains(ready));
        let restored = format!("[STOR] service report 10: degraded\r\n{ready}");
        let restored = RESTARTED.replacen(ready, &restored, 1);
        assert!(verdict(&restored, Some(33)).is_ok());
    }

    /// Q10's reports may meet the limit too: each is then printed or in a count.
    #[test]
    fn reports_dropped_in_the_clean_ups_are_counted() {
        let good = good();
        let (case, serial) = good.iter().find(|(case, _)| case.id == "Q10").unwrap();
        let dropped = |count: u64| {
            let lines = format!("{TOO_FAST_LINE}: dropping\r\n{DROPPED_LINE}{count}\r\n");
            verdict_of(case, &serial.replacen(REOPENED, &lines, 1), Some(33))
        };
        assert!(dropped(1).is_ok());
        assert!(is_broken(dropped(2)));
    }

    /// Q13 with a token that came back between the drops: two counts of one. One drop is too few.
    #[test]
    fn two_reports_are_dropped_together_or_apart() {
        let good = good();
        let (case, serial) = good.iter().find(|(case, _)| case.id == "Q13").unwrap();
        let limit = |count| format!("{TOO_FAST_LINE}: dropping\r\n{DROPPED_LINE}{count}\r\n");
        let both = limit(2);
        assert!(serial.contains(&both));
        let apart = format!("{}{REOPENED}{}", limit(1), limit(1));
        let apart = serial.replacen(&both, &apart, 1).replacen(REOPENED, "", 1);
        assert!(verdict_of(case, &apart, Some(33)).is_ok());
        let unsaid = apart.replacen(TOO_FAST_LINE, "[STOR] ", 1);
        assert!(is_broken(verdict_of(case, &unsaid, Some(33))));
        let one = serial.replacen(&both, &format!("{REOPENED}{}", limit(1)), 1);
        assert!(is_broken(verdict_of(case, &one, Some(33))));
    }

    /// Ten failed writes at least: nine and everything else right is too few.
    #[test]
    fn too_few_failed_clean_ups_fail() {
        let good = good();
        let (case, serial) = good.iter().find(|(case, _)| case.id == "Q10").unwrap();
        let start = serial.find("[SLATE] leave-temporary").unwrap();
        let first = start
            + serial[start..]
                .find("[SLATE] leave-temporary pid=9 PASS\r\n[STOR] service report 13")
                .unwrap();
        let second = first + 1 + serial[first + 1..].find("[SLATE] leave-temporary").unwrap();
        let mut fewer = format!("{}{}", &serial[..first], &serial[second..]);
        for n in 2..=11 {
            fewer = fewer.replacen(&format!("fail-at={n} "), &format!("fail-at={} ", n - 1), 1);
        }
        let fewer = fewer
            .replace("block-writes=10 ", "block-writes=9 ")
            .replace("failures=12", "failures=11")
            .replace("failed-writes=12", "failed-writes=11")
            .replace("handed=12 acknowledged=12", "handed=11 acknowledged=11");
        match verdict_of(case, &fewer, Some(33)) {
            Err(GateFailure::RuleFailed { broken, .. }) => {
                assert!(
                    matches!(broken.as_slice(), [only] if only.contains("only 9 clean-ups")),
                    "{broken:?}"
                );
            }
            _ => panic!("nine are enough"),
        }
    }

    #[test]
    fn the_disk_is_judged_too() {
        let guest = Guest {
            serial: RESTARTED.to_owned(),
            status: Some(33),
        };
        let on = |disk| judge(&RESTART, 1, &guest, &After::Scrubbed(disk));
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
        assert!(is_broken(on(Ok(ScrubFigures {
            redundant: false,
            ..SOUND
        }))));
        assert!(on(Ok(SOUND)).is_ok());

        // QEMU was stopped before the volume was opened, with a program's temporary on it, or
        // between a commit's two writes of its selector.
        let cut = Guest {
            serial: String::new(),
            status: None,
        };
        let on = |disk| judge(&RESTART, 1, &cut, &After::Scrubbed(disk));
        assert!(is_unknown(on(Ok(ScrubFigures {
            boot_epoch: 0,
            orphans: 1,
            redundant: false,
            ..SOUND
        }))));
        assert!(is_broken(on(Err("leaked".to_owned()))));
    }

    #[test]
    fn a_refused_disk_that_changed_fails() {
        for (case, serial) in good().iter().filter(|(case, _)| !case.expect.opens()) {
            let guest = Guest {
                serial: serial.clone(),
                status: Some(33),
            };
            let on = |after| judge(case, 1, &guest, &After::Hashes([[7; 32], after]));
            assert!(on([7; 32]).is_ok());
            assert!(is_broken(on([8; 32])), "{}", case.id);
        }
    }

    /// Q12's lines, as the default image printed them.
    fn system() -> String {
        let mut text = String::from(
            "[SVC ] launch service=20736 pid=2 gen=1\r\n\
             [STOR] service report 4: SlateFS volume refused, (encrypted)\r\n\
             [SVC ] ready service=20736 pid=2 gen=1 block-write-requests=0\r\n",
        );
        for gen in 1..=AUDIT_LAUNCHES {
            text += &format!(
                "{AUDIT_LAUNCH}pid=6 gen={gen}\r\n\
                 [IPC ] console pid=6: {AUDIT_FAILED}0xfffffffffffffffb\r\n"
            );
        }
        text + &format!(
            "[IPC ] console pid=1: {AUDIT_GIVEN_UP}\r\n\
             [IPC ] console pid=1: {SYSTEM_SETTLED}{SYSTEM_SETTLED_FIELDS}\r\n\
             {SYSTEM_IDLE}1 waited with only a watch deadline\r\n"
        )
    }

    #[test]
    fn the_system_image_is_judged_by_its_own_lines() {
        let system = system();
        let same = [[7; 32]; 2];
        assert!(judge_system(&system, &same).is_ok());
        assert!(is_broken(judge_system(&system, &[[7; 32], [8; 32]])));
        for (end, _) in system.match_indices('\n').take(system.lines().count() - 1) {
            let cut = &system[..end];
            assert!(is_unknown(judge_system(cut, &same)), "{cut}");
        }
        let launch = "[SVC ] launch service=20736 pid=2 gen=1\r\n";
        let twice = launch.repeat(2);
        for (line, wrong) in [
            (launch, twice.as_str()),
            ("report 4: ", "report 1: "),
            ("block-write-requests=0", "block-write-requests=1"),
            (AUDIT_LAUNCH, "[SVC ] launch service=21504 "),
            (AUDIT_FAILED, "[ADT ] FAIL store read status="),
            (AUDIT_GIVEN_UP, "[INIT] gave up service=20736"),
            ("running=4 down=1", "running=5 down=0"),
            (
                launch,
                "[FAIL] out of pages\r\n[SVC ] launch service=20736 pid=2 gen=1\r\n",
            ),
        ] {
            assert!(system.contains(line), "{line}");
            let serial = system.replacen(line, wrong, 1);
            assert!(is_broken(judge_system(&serial, &same)), "{wrong:?}");
        }
    }

    /// The rows are bootable: the kernel takes that many roles, a boot on the last one's disk has
    /// one before it that served the disk, and the numbers are the design's.
    #[test]
    fn the_cases_can_be_booted() {
        assert!(matches!(CASES[0].disk, Disk::Fresh(_)));
        for (index, case) in CASES.iter().enumerate() {
            assert!(case.roles.len() <= SLATE_ROLES_MAX);
            if let Disk::Same = case.disk {
                assert_eq!(CASES[index - 1].expect, Expect::Served);
            }
            let config = vm_config(case, PathBuf::from("disk"));
            assert!(config.kernel_release && config.reset_ovmf_vars);
        }
        let first = vm_config(&CASES[0], PathBuf::from("disk")).extra_args;
        assert_eq!(
            first,
            ["-fw_cfg", "name=opt/clean-slate/slatefs-roles,string=baj"]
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

    /// The texts this file reads are the kernel's and the programs' own.
    #[test]
    fn the_lines_are_the_kernels() {
        let report = include_str!("../../kernel/src/capability/object_report.rs");
        let refusal = include_str!("../../kernel/src/service/storage_refusal.rs");
        for (source, text) in [
            (
                include_str!("../../kernel/src/capability/object_session.rs"),
                "[CAP ] storage boot epoch reported holder={} epoch={epoch}\\n",
            ),
            (
                report,
                "SlateFS volume serving, boot epoch={first} resumed={second}",
            ),
            (report, TOO_FAST_LINE),
            (report, "[STOR] service reports dropped: {dropped}\\n"),
            (
                refusal,
                "[STOR] storage service blocks pid={pid} {blocks}\\n",
            ),
            (refusal, "[STOR] refusing data disk: {reason}\\n"),
            (
                include_str!("../../kernel/src/service/control.rs"),
                "[SVC ] launch service={} pid={} gen={}\\n",
            ),
            (
                include_str!("../../kernel/src/service/service_ready.rs"),
                "[SVC ] ready service={service} pid={pid} gen={generation} source=live-instance \
                 kernel-observed block-write-requests={block_write_requests} ",
            ),
            (
                include_str!("../../supervisor/src/bin/audit.rs"),
                "[ADT ] FAIL store open status=",
            ),
        ] {
            assert!(source.contains(text), "{text}");
        }
    }

    /// Each figure that has a limit is at it.
    const PROGRESS: &str =
        "[SLATE] progress stream=128 peer-creates=1 peer-reads=31 peer-failed=0 \
         overtaken=1 units=1,1,1,1 refused-clients=0 refused-sessions=0 compute-ticks=700 \
         us=4100200";
    const MANY_ENDS: &str = "[SLATE] many-ends programs=60 handed=60 acknowledged=60 \
         longest-wait=64 fewest-flushes=6 under-load=0 stream=128 peer=90 fewest-peer=1 \
         most-tracked=17 refused-clients=0 refused-sessions=0 us=30100200";
    const WAVES: [&str; 2] = [
        "[SLATE] full-disk wave=1 programs=4 refused-writes=2 handed=4 acknowledged=4 requests=0 \
         failed-reads=0 writes-while-failing=0 acknowledged-while-failing=0 suspended=0 \
         waits-while-failing=0 real-waits=1 us=1100200",
        "[SLATE] full-disk wave=2 programs=4 refused-writes=1 handed=4 acknowledged=4 requests=0 \
         failed-reads=6 writes-while-failing=0 acknowledged-while-failing=0 suspended=1 \
         waits-while-failing=3 real-waits=5 us=6100200",
    ];
    const RESERVE: &str = "[STOR] service report 7: WARNING: the volume is too full, 319 pages \
         available of 320 needed to end sessions reliably; delete files to free space";

    fn passes(role: &str, count: usize) -> String {
        format!("[SLATE] {role} pid=3 PASS\r\n").repeat(count)
    }

    /// The boot of Q3 and Q7.
    fn load() -> String {
        [
            OPENED,
            &passes("compute", 1),
            &passes("peer", 1),
            &passes("stream", 1),
            PROGRESS,
            "\r\n",
            &passes("holder", 60),
            &passes("stream", 1),
            &passes("peer", 1),
            MANY_ENDS,
            "\r\n",
            STOPPED,
            &blocks(0),
            &closing(1056, 0, (64, 64, 0)),
        ]
        .concat()
    }

    /// The boot of Q6.
    fn full_disk() -> String {
        [
            OPENED,
            RESERVE,
            "\r\n",
            &passes("holder", 4),
            WAVES[0],
            "\r\n[STOR] service report 12: housekeeping suspended after repeated failures, \
             reason=x\r\n",
            &passes("holder", 4),
            WAVES[1],
            "\r\n",
            &passes("fill", 1),
            STOPPED,
            &blocks(6),
            &closing(1056, 0, (9, 9, 0)),
        ]
        .concat()
    }

    fn load_boots() -> [(&'static Case, String); 2] {
        [(case("Q3 Q7"), load()), (case("Q6"), full_disk())]
    }

    /// `serial` with `from` as `to` in the first line that has `start`.
    fn changed(serial: &str, start: &str, from: &str, to: &str) -> String {
        let at = serial.find(start).unwrap_or_else(|| panic!("no {start:?}"));
        let end = at + serial[at..].find("\r\n").unwrap();
        let line = &serial[at..end];
        assert_eq!(line.matches(from).count(), 1, "{from:?} in {line:?}");
        [&serial[..at], &line.replacen(from, to, 1), &serial[end..]].concat()
    }

    /// Exactly one rule failed, nothing is missing, and the rule's text has `says`.
    fn breaks_only(case: &Case, serial: &str, says: &str) {
        match verdict_of(case, serial, Some(33)) {
            Err(GateFailure::RuleFailed { broken, missing }) => {
                let only = matches!(broken.as_slice(), [only] if only.contains(says));
                assert!(
                    only && missing.is_empty(),
                    "{says:?}: {broken:?} {missing:?}"
                );
            }
            other => panic!("{says:?}: {other:?}"),
        }
    }

    #[test]
    fn the_load_boots_pass_with_their_figures_and_as_no_other() {
        let [(case, serial), _] = load_boots();
        let figures = verdict_of(case, &serial, Some(33)).unwrap();
        let progress = figures.load.progress.unwrap();
        assert_eq!((progress.peer_creates, progress.peer_reads), (1, 31));
        assert_eq!((progress.units, progress.us), ([1; 4], 4_100_200));
        let ends = figures.load.many_ends.unwrap();
        assert_eq!((ends.under_load, ends.peer, ends.us), (0, 90, 30_100_200));
        assert!(figures.load.waves.is_empty());

        let [_, (case, serial)] = load_boots();
        let figures = verdict_of(case, &serial, Some(33)).unwrap();
        let waves = figures.load.waves;
        let real_waits: Vec<u64> = waves.iter().map(|wave| wave.real_waits).collect();
        assert_eq!((real_waits, waves[1].us), (vec![1, 5], 6_100_200));

        let mut boots = good();
        boots.extend(load_boots());
        for (case, serial) in &load_boots() {
            for (other, other_serial) in boots.iter().filter(|(other, _)| other.id != case.id) {
                let as_other = verdict_of(other, serial, Some(33));
                assert!(is_broken(as_other), "{} as {}", case.id, other.id);
                let other_as = verdict_of(case, other_serial, Some(33));
                assert!(is_broken(other_as), "{} as {}", other.id, case.id);
            }
        }
    }

    #[test]
    fn a_load_boot_cut_off_anywhere_has_no_verdict() {
        for (case, whole) in &load_boots() {
            // Inside a line too, but not inside the last one, whose start says nothing yet.
            let lines = [PROGRESS, MANY_ENDS, WAVES[0], WAVES[1]];
            let inside = lines.iter().filter_map(|line| {
                let at = whole.find(line)?;
                Some(at + 1..at + line.len())
            });
            let ends = whole.match_indices("\r\n").map(|(end, _)| end);
            for end in ends.chain(inside.flatten()) {
                let serial = &whole[..end];
                if serial.ends_with(SLATE_BOOT_PASS) {
                    continue;
                }
                let cut = verdict_of(case, serial, None);
                let last = serial.lines().last();
                if let Err(GateFailure::RuleFailed { broken, .. }) = &cut {
                    panic!("{} cut at {last:?}: {broken:?}", case.id);
                }
                assert!(is_unknown(cut), "{} cut at {last:?}", case.id);
            }
        }
    }

    /// Q3 and Q7: each limit, passed by one.
    #[test]
    fn each_load_rule_fails_by_one_value() {
        let [(case, serial), _] = load_boots();
        for (line, from, to, says) in [
            (PROGRESS_LINE, "stream=128", "stream=127", "Q3: 127 writes"),
            (PROGRESS_LINE, "stream=128", "stream=129", "Q3: 129 writes"),
            (PROGRESS_LINE, "peer-reads=31", "peer-reads=30", "under 32"),
            (
                PROGRESS_LINE,
                "peer-creates=1 peer-reads=31",
                "peer-creates=0 peer-reads=32",
                "not one of each",
            ),
            (
                PROGRESS_LINE,
                "peer-creates=1 peer-reads=31",
                "peer-creates=32 peer-reads=0",
                "not one of each",
            ),
            (
                PROGRESS_LINE,
                "peer-failed=0",
                "peer-failed=1",
                "not answered Ok",
            ),
            (PROGRESS_LINE, "overtaken=1", "overtaken=2", "overtaken 2"),
            (PROGRESS_LINE, "1,1,1,1", "0,1,1,1", "no unit"),
            (PROGRESS_LINE, "1,1,1,1", "1,0,1,1", "no unit"),
            (PROGRESS_LINE, "1,1,1,1", "1,1,0,1", "no unit"),
            (PROGRESS_LINE, "1,1,1,1", "1,1,1,0", "no unit"),
            (
                PROGRESS_LINE,
                "refused-clients=0",
                "refused-clients=1",
                "want of a slot",
            ),
            (
                PROGRESS_LINE,
                "refused-sessions=0",
                "refused-sessions=1",
                "want of a session",
            ),
            (MANY_ENDS_LINE, "programs=60", "programs=59", "59 programs"),
            (MANY_ENDS_LINE, "programs=60", "programs=61", "61 programs"),
            (MANY_ENDS_LINE, "handed=60", "handed=59", "59 ends were h"),
            (MANY_ENDS_LINE, "handed=60", "handed=61", "61 ends were h"),
            (
                MANY_ENDS_LINE,
                "acknowledged=60",
                "acknowledged=59",
                "59 ends were a",
            ),
            (
                MANY_ENDS_LINE,
                "acknowledged=60",
                "acknowledged=61",
                "61 ends were a",
            ),
            (
                MANY_ENDS_LINE,
                "longest-wait=64",
                "longest-wait=65",
                "waited 65",
            ),
            (
                MANY_ENDS_LINE,
                "fewest-flushes=6",
                "fewest-flushes=5",
                "after 5 flushes",
            ),
            (MANY_ENDS_LINE, "stream=128", "stream=127", "Q7: 127 writes"),
            (
                MANY_ENDS_LINE,
                "most-tracked=17",
                "most-tracked=16",
                "16 sessions",
            ),
            ("[GATE] ends ", "handed=64", "handed=63", "session ends"),
            ("[GATE] ends ", "twice=0", "twice=1", "session ends"),
            ("[GATE] ends ", "unknown=0", "unknown=1", "session ends"),
        ] {
            breaks_only(case, &changed(&serial, line, from, to), says);
        }
        // What is printed and not judged.
        for (line, from, to) in [
            (PROGRESS_LINE, "compute-ticks=700", "compute-ticks=0"),
            (PROGRESS_LINE, "us=4100200", "us=0"),
            (MANY_ENDS_LINE, "under-load=0", "under-load=60"),
            (MANY_ENDS_LINE, "stream=128", "stream=900"),
            (MANY_ENDS_LINE, "refused-clients=0", "refused-clients=3"),
            (MANY_ENDS_LINE, "refused-sessions=0", "refused-sessions=3"),
        ] {
            let serial = changed(&serial, line, from, to);
            assert!(verdict_of(case, &serial, Some(33)).is_ok(), "{to:?}");
        }
    }

    /// Q7: the peer wrote while ends were waited for, in all rounds together and in each.
    #[test]
    fn a_peer_that_misses_a_round_fails() {
        let [(case, serial), _] = load_boots();
        let with = |peer| changed(&serial, MANY_ENDS_LINE, " peer=90", peer);
        assert!(verdict_of(case, &with(" peer=4"), Some(33)).is_ok());
        breaks_only(case, &with(" peer=3"), "Q7: 3 writes of the peer");
        let none = changed(&serial, MANY_ENDS_LINE, "fewest-peer=1", "fewest-peer=0");
        breaks_only(case, &none, "Q7: 0 writes of the peer in a round");
    }

    /// Q6: each limit, passed by one.
    #[test]
    fn each_full_disk_rule_fails_by_one_value() {
        let [_, (case, serial)] = load_boots();
        for (start, rows) in [
            (
                "[SLATE] full-disk wave=1 ",
                [
                    ("wave=1", "wave=2"),
                    ("programs=4", "programs=3"),
                    ("refused-writes=2", "refused-writes=1"),
                    (" handed=4", " handed=3"),
                    (" acknowledged=4", " acknowledged=3"),
                    ("requests=0", "requests=1"),
                    ("writes-while-failing=0", "writes-while-failing=1"),
                    (
                        "acknowledged-while-failing=0",
                        "acknowledged-while-failing=1",
                    ),
                    ("suspended=0", "suspended=1"),
                    ("waits-while-failing=0", "waits-while-failing=1"),
                ]
                .as_slice(),
            ),
            (
                "[SLATE] full-disk wave=2 ",
                [
                    ("wave=2", "wave=1"),
                    ("programs=4", "programs=5"),
                    ("refused-writes=1", "refused-writes=0"),
                    (" handed=4", " handed=5"),
                    (" acknowledged=4", " acknowledged=5"),
                    ("requests=0", "requests=1"),
                    ("writes-while-failing=0", "writes-while-failing=1"),
                    (
                        "acknowledged-while-failing=0",
                        "acknowledged-while-failing=1",
                    ),
                    ("suspended=1", "suspended=0"),
                    ("suspended=1", "suspended=2"),
                    ("waits-while-failing=3", "waits-while-failing=2"),
                    ("waits-while-failing=3", "waits-while-failing=4"),
                ]
                .as_slice(),
            ),
        ] {
            for (from, to) in rows {
                breaks_only(case, &changed(&serial, start, from, to), to.trim_start());
            }
        }
        // The service's own count of failures goes with the reads, so that one rule breaks.
        for (wave, from, reads, failures) in [
            ("wave=1 ", "failed-reads=0", 1, 7),
            ("wave=2 ", "failed-reads=6", 5, 5),
        ] {
            let to = format!("failed-reads={reads}");
            let start = format!("{FULL_DISK_LINE}{wave}");
            let serial = changed(&serial, &start, from, &to);
            let failures = format!("failures={failures}");
            let serial = changed(&serial, BLOCKS_LINE, "failures=6", &failures);
            breaks_only(case, &serial, &to);
        }
        let more = changed(&serial, WAVES[1], "failed-reads=6", "failed-reads=82");
        let more = changed(&more, BLOCKS_LINE, "failures=6", "failures=82");
        assert!(verdict_of(case, &more, Some(33)).is_ok());

        for (line, from, to, says) in [
            (BLOCKS_LINE, "failures=6", "failures=7", "on purpose"),
            (BLOCKS_LINE, "failures=6", "failures=5", "on purpose"),
            (
                SLATE_COUNTS_LINE,
                "failed-writes=0",
                "failed-writes=1",
                "block writes failed",
            ),
            (RESERVE, "319 pages", "320 pages", "not below the reserve"),
            (RESERVE, "report 7:", "report 8:", "0 times, not 1"),
            (
                "[STOR] service report 12:",
                "report 12:",
                "report 8:",
                "0 times, not 1",
            ),
            ("[GATE] ends ", "handed=9", "handed=8", "session ends"),
        ] {
            breaks_only(case, &changed(&serial, line, from, to), says);
        }
        for line in [
            RESERVE,
            "[STOR] service report 12: suspended",
            REOPENED.trim_end(),
            "[STOR] service report 1: SlateFS volume refused",
            "[STOR] service report 14: notices dropped",
            TOO_FAST_LINE,
            "[STOR] service reports dropped: 1",
        ] {
            let serial = serial.replacen(READY_LINE, &format!("{line}\r\n{READY_LINE}"), 1);
            breaks_only(case, &serial, "times, not ");
        }
        // The scrub finds a temporary.
        let (serial, status) = (serial, Some(33));
        let left = ScrubFigures {
            orphans: 1,
            ..SOUND
        };
        let after = After::Scrubbed(Ok(left));
        assert!(is_broken(judge(case, 1, &Guest { serial, status }, &after)));
    }

    /// Each role passes as often as it must, in any order, and no other does.
    #[test]
    fn the_passes_of_a_load_boot_are_counted() {
        for (case, serial) in &load_boots() {
            let passes = match case.expect {
                Expect::Load => LOAD_PASSES.as_slice(),
                _ => FULL_DISK_PASSES.as_slice(),
            };
            for (role, _) in passes {
                let line = format!("[SLATE] {role} pid=3 PASS\r\n");
                let says = format!("the role {role} passed");
                breaks_only(case, &serial.replacen(&line, "", 1), &says);
                breaks_only(case, &serial.replacen(&line, &line.repeat(2), 1), &says);
            }
            let other = format!("[SLATE] basic pid=3 PASS\r\n{serial}");
            breaks_only(case, &other, "the role basic");
            let holder = "[SLATE] holder pid=3 PASS\r\n";
            let moved = format!("{holder}{}", serial.replacen(holder, "", 1));
            assert!(verdict_of(case, &moved, Some(33)).is_ok());
        }
    }

    /// A line of the load scripts that is missing, doubled or not as it must be is never a pass.
    #[test]
    fn a_load_line_that_cannot_be_read_is_no_pass() {
        let boots = load_boots();
        for (boot, line) in [(0, PROGRESS), (0, MANY_ENDS), (1, WAVES[0]), (1, WAVES[1])] {
            let (case, serial) = &boots[boot];
            let with = |other: &str| verdict_of(case, &serial.replacen(line, other, 1), Some(33));
            assert!(with(line).is_ok());
            assert!(is_broken(with("")), "{line}");
            assert!(is_broken(with(&format!("{line}\r\n{line}"))), "{line}");
            for field in line.split(' ').skip(2) {
                let (key, value) = field.split_once('=').unwrap();
                let swap = |other: &str| {
                    let fields = line
                        .split(' ')
                        .map(|is| if is == field { other } else { is });
                    fields.collect::<Vec<_>>().join(" ")
                };
                for other in [
                    String::new(),
                    key.to_owned(),
                    format!("{key}="),
                    format!("{key}=x"),
                    format!("{key}=+{value}"),
                    format!("{key}=-{value}"),
                    format!("{key}={value}x"),
                    format!("{key}={value},1"),
                    format!("{key}=99999999999999999999"),
                    format!("x{field}"),
                    format!("{field} {field}"),
                    format!("{field} other=1"),
                ] {
                    let result = with(&swap(&other));
                    assert!(is_unknown(result), "{field:?} as {other:?}");
                }
                let without = line.replacen(&format!(" {field}"), "", 1);
                assert!(is_unknown(with(&without)), "without {field:?}");
                let again = format!("{line} {field}");
                assert!(is_unknown(with(&again)), "{field:?} again at the end");
            }
        }
        let (case, serial) = &boots[0];
        for units in ["1,1,1", "1,1,1,", "1,,1,1", "1,1,1,1,1"] {
            let serial = changed(serial, PROGRESS_LINE, "1,1,1,1", units);
            assert!(is_unknown(verdict_of(case, &serial, Some(33))), "{units}");
        }
        let (case, serial) = &boots[1];
        for (from, to) in [("319", "x"), ("320", ""), ("WARNING: ", "")] {
            let serial = changed(serial, RESERVE, from, to);
            assert!(is_unknown(verdict_of(case, &serial, Some(33))), "{to:?}");
        }
    }

    /// Only the two load boots have the second file, and the comma in it is doubled for QEMU.
    #[test]
    fn only_the_load_boots_name_a_script() {
        let args = |case: &Case| vm_config(case, PathBuf::from("disk")).extra_args;
        let roles = "name=opt/clean-slate/slatefs-roles,string=-";
        assert_eq!(
            args(case("Q3 Q7")),
            [
                "-fw_cfg",
                roles,
                "-fw_cfg",
                "name=opt/clean-slate/slatefs-load,string=progress,,many-ends"
            ]
        );
        assert_eq!(
            args(case("Q6")),
            [
                "-fw_cfg",
                roles,
                "-fw_cfg",
                "name=opt/clean-slate/slatefs-load,string=full-disk"
            ]
        );
        for case in &CASES {
            let scripted = matches!(case.expect, Expect::Load | Expect::FullDisk);
            assert_eq!(
                args(case).len(),
                if scripted { 4 } else { 2 },
                "{}",
                case.id
            );
        }
    }

    /// The warning that the judge of Q6 reads is the kernel's.
    #[test]
    fn the_reserve_warning_is_the_kernels() {
        let report = include_str!("../../kernel/src/capability/object_report.rs");
        for text in [
            "WARNING: the volume is too full, {first} pages available of {second} needed to \\",
            "end sessions reliably; delete files to free space",
        ] {
            assert!(report.contains(text), "{text}");
        }
    }
}
