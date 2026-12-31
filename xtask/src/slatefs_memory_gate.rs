//! `cargo xtask slatefs-memory-gate --run shipped|real-programs|labelled` (#550, #719): the storage
//! service's heap at full capacity in a real guest, on a release kernel. Each run is long, so this is
//! no `test-*` command: the suites and CI's shards leave it out.
//!
//! Every boot starts from a fresh copy of the same disk (`slatefs_disks::memory`: 16,000 files and
//! the records of two boots). The kernels are the lane's with `slatefs-memory-self-test`:
//!
//! - **shipped** (Q9a): the shipped storage program under the feeder's script, twice: 256 churn
//!   sessions, which only the memory in use is compared with, and 4,096.
//! - **real-programs** (Q9c): the same kernel and program, with as many probe programs at once as the
//!   process table takes, round after round.
//! - **labelled** (Q9b): the same script and 4,096 sessions with the store's `memory-gate` build in
//!   the shipped program's place, which is read by owner of its bytes and runs the largest groups.
//!
//! What each run is judged by is in `slatefs_gate_rules`. The transcript of every boot and
//! `<run>-figures.txt`, also of a run that failed, are kept in `target/slatefs-memory-gate`.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use clean_slate_service_fixtures::memory_gate::MEMORY_GATE_MARKER;
use clean_slate_service_fixtures::slatefs_gate_lines::{
    GateLine, GateScript, Line, Operations, Programs, BASELINE_SESSIONS, CHURN_SESSIONS,
    GATE_SCRIPT_FILE, GATE_TAG, LISTED_NAMES, PROGRAM_LISTINGS,
};
use clean_slate_service_fixtures::slatefs_lane::{
    SLATE_KERNEL_MARKERS, SLATE_NO_ROLES, SLATE_ROLES_FILE,
};

use crate::slatefs_disks::{memory, scrub, ScrubFigures};
use crate::slatefs_gate_rules::{
    check_labelled, check_programs, check_shipped, known_figures, Boot, FeederRules, GateFailure,
    HighWaterFloor, ListedNames, ProgramRules,
};
use crate::slatefs_service_lane::{run_guest, PASSED_STATUS};
use crate::slatefs_test_code::holds;
use crate::system_shell::kernel_lines;
use crate::{
    announce_qemu_version, build_kernel, build_native_userspace_bin, cargo_target_dir,
    kernel_artifact, native_storage_program, prepare_built_vm, workspace_root, VmLaunchConfig,
    XtaskError, LABELLED_STORAGE_TARGET,
};

const USAGE: &str = "usage: cargo xtask slatefs-memory-gate --run shipped|real-programs|labelled";

/// How long one boot may take: a guest that hangs ends here, and its transcript is written. The
/// builds and every boot of a run must fit in the run's job in `.github/workflows/storage-memory.yml`
/// (90 minutes, 240 for `labelled`), or GitHub ends it first and nothing is kept. MEASURED on a loaded
/// developer PC: 14 to 29 minutes for the shipped program's full run, 5 for its short one, under 2 for
/// the real programs, 72 to 113 for the labelled one, which makes four times the allocations.
const fn boot_limit(kind: Kind) -> Duration {
    let minutes = match kind {
        Kind::Shipped => 38,
        Kind::RealPrograms => 60,
        Kind::Labelled => 210,
    };
    Duration::from_secs(minutes * 60)
}

/// Nothing the feeder does changes the folder for good, so every listing has the disk's names.
const NAMES: ListedNames = ListedNames {
    start: LISTED_NAMES,
    m1: LISTED_NAMES,
    after_m2: LISTED_NAMES,
    after_churn: LISTED_NAMES,
    last: LISTED_NAMES,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Shipped,
    RealPrograms,
    Labelled,
}

impl Kind {
    fn of(args: &[OsString]) -> Result<Self, XtaskError> {
        let name = match args {
            [flag, name] if flag == "--run" => name.to_str(),
            _ => None,
        };
        match name {
            Some("shipped") => Ok(Self::Shipped),
            Some("real-programs") => Ok(Self::RealPrograms),
            Some("labelled") => Ok(Self::Labelled),
            _ => Err(XtaskError::InvalidOption(USAGE.to_owned())),
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Shipped => "shipped",
            Self::RealPrograms => "real-programs",
            Self::Labelled => "labelled",
        }
    }
}

/// The high-water mark a full run of each kind measured in a guest, and how far below it a later one
/// may stay. `None`: never measured, and the run cannot pass. The mark follows from the allocations
/// alone, which the script fixes: every full run of a build gave the same one. Real programs take
/// turns as they come, and six runs lay within 14 KiB. [`TOLERANCE`] is for that and for another
/// compiler's or program's small differences.
const fn measured(kind: Kind) -> Option<(u64, u64)> {
    match kind {
        Kind::Shipped => Some((5_049_168, TOLERANCE)),
        Kind::RealPrograms => Some((4_878_720, TOLERANCE)),
        Kind::Labelled => Some((6_244_528, TOLERANCE)),
    }
}

const TOLERANCE: u64 = 64 * 1024;

pub(crate) fn run(args: &[OsString]) -> Result<(), XtaskError> {
    let kind = Kind::of(args)?;
    refuse_another_target_dir()?;
    build(kind)?;
    let folder = workspace_root().join("target").join("slatefs-memory-gate");
    fs::create_dir_all(&folder)?;
    let mut record = Record::start(&folder, kind)?;
    let image = memory().map_err(XtaskError::Validation)?;
    if image.names != LISTED_NAMES {
        return Err(XtaskError::Validation(format!(
            "the disk holds {} names, and the script expects {LISTED_NAMES}",
            image.names
        )));
    }
    let floor = measured(kind)
        .map(|(high_water, tolerance)| HighWaterFloor::from_measured(high_water, tolerance))
        .transpose()
        .map_err(XtaskError::Validation)?;
    let feeder = FeederRules {
        names: NAMES,
        high_water: floor,
    };
    let mut boot = |script| Guest::run(kind, script, &image.bytes, &folder, &mut record);
    let judged = match kind {
        Kind::Shipped => {
            let short = boot(GateScript::Feeder {
                sessions: BASELINE_SESSIONS,
            })?;
            let full = boot(GateScript::Feeder {
                sessions: CHURN_SESSIONS,
            })?;
            check_shipped(&short.judged(), &full.judged(), &feeder)
                .map(|(short, full)| format!("short {short:?}; full {full:?}"))
                .and_then(|figures| short.ended().and(full.ended()).map(|()| figures))
        }
        Kind::Labelled => {
            let guest = boot(GateScript::Feeder {
                sessions: CHURN_SESSIONS,
            })?;
            check_labelled(&guest.judged(), &feeder)
                .and_then(|figures| guest.ended().map(|()| format!("{figures:?}")))
        }
        Kind::RealPrograms => {
            let guest = boot(GateScript::Programs)?;
            let rules = ProgramRules {
                listings: PROGRAM_LISTINGS,
                names: LISTED_NAMES,
                operations: operations_of(&guest.serial),
                high_water: floor,
            };
            check_programs(&guest.judged(), &rules)
                .and_then(|figures| guest.ended().map(|()| format!("{figures:?}")))
        }
    };
    let name = kind.name();
    match judged {
        Ok(figures) => {
            record.line(&format!("[GATE] {name} figures: {figures}"))?;
            record.line(&format!("[GATE] slatefs-memory-gate --run {name} PASS"))
        }
        Err(failure) => {
            record.line(&format!(
                "[GATE] slatefs-memory-gate --run {name}: {failure}"
            ))?;
            Err(XtaskError::Validation(format!(
                "slatefs-memory-gate --run {name}: {failure}; transcripts: {}",
                folder.display()
            )))
        }
    }
}

/// Refuses to start where the kernel would not hold the storage program that was just built:
/// `kernel/build.rs` embeds the one in the workspace's `target/`, and cargo puts the new one where
/// `CARGO_TARGET_DIR` says. An old program would be tested, and pass or fail for it.
pub(crate) fn refuse_another_target_dir() -> Result<(), XtaskError> {
    check_target_dir(&cargo_target_dir(), &workspace_root().join("target"))
        .map_err(XtaskError::Validation)
}

fn check_target_dir(target: &Path, embedded_from: &Path) -> Result<(), String> {
    // A relative one means two things: the nested builds run in the workspace, and this program
    // looks for what they made from the folder it was started in. Both must be the right folder.
    let nested = embedded_from.parent().unwrap_or(embedded_from).join(target);
    // A folder that is not there yet has no canonical name.
    let whole = |path: &Path| {
        let path = std::path::absolute(path).unwrap_or_else(|_| path.to_owned());
        fs::canonicalize(&path).unwrap_or(path)
    };
    let right = whole(embedded_from);
    if whole(target) == right && whole(&nested) == right {
        return Ok(());
    }
    Err(format!(
        "CARGO_TARGET_DIR is {}, but the kernel embeds the storage program in {}: an old one there \
         would be tested instead of this build's. Unset CARGO_TARGET_DIR and run again",
        target.display(),
        embedded_from.display()
    ))
}

/// What a run came to, printed and kept beside its transcripts, line by line: so it is there also
/// for a run that failed, as far as that came.
struct Record {
    path: PathBuf,
    text: String,
}

impl Record {
    /// An earlier run's is replaced.
    fn start(folder: &Path, kind: Kind) -> Result<Self, XtaskError> {
        let path = folder.join(format!("{}-figures.txt", kind.name()));
        fs::write(&path, "")?;
        Ok(Self {
            path,
            text: String::new(),
        })
    }

    fn line(&mut self, line: &str) -> Result<(), XtaskError> {
        println!("{line}");
        self.text.push_str(line);
        self.text.push('\n');
        Ok(fs::write(&self.path, &self.text)?)
    }
}

/// What the programs of a run ask for, all together: each `session` creates, writes and reads back a
/// file (the second read finds its end), lists a page, writes a temporary and removes its file. The
/// others list the folder, whose end an empty page tells.
fn operations_of(serial: &str) -> Operations {
    let programs = kernel_lines(serial, GATE_TAG)
        .filter_map(GateLine::parse)
        .find_map(|line| Programs::of(&line));
    // Without the line the run has no verdict, whatever is expected here.
    let sessions = programs.map_or(0, |programs| {
        programs.sessions.saturating_sub(PROGRAM_LISTINGS)
    });
    let pages = LISTED_NAMES.div_ceil(clean_slate_native_abi::storage_v2::V2_LIST_MAX_RESULTS);
    Operations {
        creates: sessions,
        writes: 2 * sessions,
        renames: 0,
        truncates: 0,
        links: 0,
        removes: sessions,
        temporaries: sessions,
        lists: sessions + PROGRAM_LISTINGS * (pages + 1),
        lookups: 0,
        reads: 2 * sessions,
    }
}

// --- The build -----------------------------------------------------------------------------------

/// Builds the kernel of the run, and shows that it and the storage program in it are the right ones:
/// a search that finds no test code in a shipped kernel must be able to find it in these.
fn build(kind: Kind) -> Result<(), XtaskError> {
    build_native_userspace_bin(
        "clean-slate-storage-probe",
        "clean-slate-storage-probe-userspace",
    )?;
    let labelled = kind == Kind::Labelled;
    if labelled {
        build_labelled_storage()?;
        build_kernel(true, false, &["slatefs-memory-labelled-self-test"])?;
    } else {
        build_kernel(true, false, &["slatefs-memory-self-test"])?;
    }
    let kernel = fs::read(kernel_artifact(true))?;
    for marker in SLATE_KERNEL_MARKERS {
        if !holds(&kernel, marker.as_bytes()) {
            return Err(XtaskError::Validation(format!(
                "the gate's kernel does not hold {marker:?}"
            )));
        }
    }
    let program = storage_program(labelled);
    if holds(&fs::read(&program)?, MEMORY_GATE_MARKER) != labelled {
        return Err(XtaskError::Validation(format!(
            "{} is not the {} storage program",
            program.display(),
            kind.name()
        )));
    }
    Ok(())
}

/// The storage program with the store's `memory-gate`, in a target folder of its own, from where
/// `kernel/build.rs` embeds it for the labelled kernel alone.
pub(crate) fn build_labelled_storage() -> Result<(), XtaskError> {
    let build = clean_slate_sdk_build::NativeBuild {
        features: &["memory-gate"],
        ..native_storage_program()
    };
    let mut command = build.command("cargo");
    command
        .current_dir(workspace_root())
        .arg("--target-dir")
        .arg(LABELLED_STORAGE_TARGET);
    crate::run_build_command(&mut command)
}

/// Where cargo puts the storage program that a kernel embeds.
pub(crate) fn storage_program(labelled: bool) -> PathBuf {
    let build = native_storage_program();
    let target = if labelled {
        LABELLED_STORAGE_TARGET
    } else {
        "target"
    };
    build.elf_path(&workspace_root().join(target), build.bins[0])
}

// --- One boot --------------------------------------------------------------------------------------

struct Guest {
    serial: String,
    /// How QEMU ended; `None` if it was still running at its [`boot_limit`].
    status: Option<i32>,
    scrub: Result<ScrubFigures, String>,
}

impl Guest {
    /// Boots the kernel that was built on a fresh copy of `image`, and scrubs the disk it leaves.
    /// The transcript and the figures are kept whatever they say, also of a boot that was cut off.
    fn run(
        kind: Kind,
        script: GateScript,
        image: &[u8],
        folder: &Path,
        record: &mut Record,
    ) -> Result<Self, XtaskError> {
        let disk = folder.join("data.img");
        fs::write(&disk, image)?;
        let title = format!("[GATE] {} {script}", kind.name());
        println!("{title}: started");
        let started = Instant::now();
        let mut vm = prepare_built_vm(false, &vm_config(script, disk.clone()))?;
        announce_qemu_version(&vm.qemu);
        let guest = run_guest(&mut vm.qemu, boot_limit(kind), None)?;
        fs::write(
            folder.join(format!("{}-{script}.log", kind.name())),
            &guest.serial,
        )?;
        record.line(&format!(
            "{title}: ended after {:?}, QEMU's status {:?}",
            started.elapsed(),
            guest.status
        ))?;
        let guest = Self {
            serial: guest.serial,
            status: guest.status,
            scrub: scrub(fs::read(&disk)?),
        };
        record.line(&format!("{title}: disk {:?}", guest.scrub))?;
        record.line(&match known_figures(&guest.judged()) {
            Some(figures) => format!("{title}: {figures:?}"),
            None => format!("{title}: the service did not stop with all its figures"),
        })?;
        Ok(guest)
    }

    fn judged(&self) -> Boot<'_> {
        Boot {
            serial: &self.serial,
            scrub: Some(self.scrub.as_ref().copied().map_err(String::as_str)),
        }
    }

    /// The kernel ended QEMU after its verdict, which nothing in the transcript says.
    fn ended(&self) -> Result<(), GateFailure> {
        if self.status == Some(PASSED_STATUS) {
            return Ok(());
        }
        Err(GateFailure::NoVerdict {
            missing: vec![format!(
                "QEMU's status {PASSED_STATUS} of a passed boot, it is {:?}",
                self.status
            )],
        })
    }
}

fn vm_config(script: GateScript, disk: PathBuf) -> VmLaunchConfig {
    let file =
        |name: &str, text: &str| ["-fw_cfg".to_owned(), format!("name={name},string={text}")];
    let files = [
        file(SLATE_ROLES_FILE, SLATE_NO_ROLES),
        file(GATE_SCRIPT_FILE, &script.to_string()),
    ];
    VmLaunchConfig {
        m5_data_disk: Some(disk),
        reset_ovmf_vars: true,
        kernel_release: true,
        extra_args: files.into_iter().flatten().collect(),
        ..VmLaunchConfig::default()
    }
}

#[cfg(test)]
mod tests {
    use clean_slate_service_fixtures::slatefs_gate_lines::LOADED_FILES;
    use clean_slate_store::slatefs::MAX_SESSIONS;
    use clean_slate_store::slatefs_probe_disk::ProbeLoad;

    use super::*;

    #[test]
    fn a_run_is_named_and_nothing_else_is_taken() {
        let kind = |args: &[&str]| {
            let args: Vec<OsString> = args.iter().map(OsString::from).collect();
            Kind::of(&args).ok()
        };
        for expected in [Kind::Shipped, Kind::RealPrograms, Kind::Labelled] {
            assert_eq!(kind(&["--run", expected.name()]), Some(expected));
        }
        for bad in [&[][..], &["--run"], &["shipped"], &["--run", "all"]] {
            assert_eq!(kind(bad), None, "{bad:?}");
        }
    }

    /// The kernel's script has the disk's numbers without the store, which it does not depend on.
    #[test]
    fn the_script_expects_the_disk_that_is_made() {
        let load = ProbeLoad::MEMORY;
        assert_eq!(load.probe_files as u64, LOADED_FILES);
        let names = load.probe_files + load.earlier_boots * MAX_SESSIONS;
        assert_eq!(names as u64, LISTED_NAMES);
    }

    #[test]
    fn a_boot_names_its_script_and_no_role() {
        let script = GateScript::Feeder {
            sessions: CHURN_SESSIONS,
        };
        let config = vm_config(script, PathBuf::from("disk"));
        assert!(config.kernel_release && config.reset_ovmf_vars);
        assert_eq!(
            config.extra_args,
            [
                "-fw_cfg",
                "name=opt/clean-slate/slatefs-roles,string=-",
                "-fw_cfg",
                "name=opt/clean-slate/slatefs-gate,string=feeder-4096"
            ]
        );
    }

    /// A transcript that passes is no pass if QEMU was killed or ended by itself.
    #[test]
    fn a_boot_that_the_kernel_did_not_end_has_no_verdict() {
        let ended = |status| {
            let guest = Guest {
                serial: String::new(),
                status,
                scrub: Err("not made".to_owned()),
            };
            guest.ended()
        };
        assert_eq!(ended(Some(PASSED_STATUS)), Ok(()));
        for status in [None, Some(0), Some(1), Some(0x11 << 1 | 1)] {
            assert!(matches!(ended(status), Err(GateFailure::NoVerdict { .. })));
        }
    }

    /// The job limits of the workflow, with what is left for the builds.
    #[test]
    fn a_hung_boot_ends_before_its_ci_job_does() {
        let workflow = include_str!("../../.github/workflows/storage-memory.yml");
        let limits = "timeout-minutes: ${{ matrix.run == 'labelled' && 240 || 90 }}";
        assert!(workflow.contains(limits));
        for (kind, boots, job) in [
            (Kind::Shipped, 2, 90),
            (Kind::RealPrograms, 1, 90),
            (Kind::Labelled, 1, 240),
        ] {
            let left = (job * 60_u64).checked_sub(boots * boot_limit(kind).as_secs());
            assert!(left.is_some_and(|left| left >= 14 * 60), "{kind:?}");
        }
    }

    #[test]
    fn only_the_workspaces_target_folder_is_built_into() {
        let target = workspace_root().join("target");
        assert_eq!(check_target_dir(&target, &target), Ok(()));
        // The same folder by another way.
        let folder = workspace_root().join("xtask");
        let round = folder.join("src").join("..");
        assert_eq!(check_target_dir(&round, &folder), Ok(()));
        // Tests run in `xtask/`, so "src" is right from here and "xtask/src" from the workspace.
        let src = folder.join("src");
        let from_here = Path::new("src");
        assert_eq!(
            fs::canonicalize(from_here).unwrap(),
            fs::canonicalize(&src).unwrap()
        );
        assert_eq!(check_target_dir(from_here, &src), Ok(()));
        // Right from here only: the nested builds would put the program in another folder.
        assert!(check_target_dir(Path::new("../target"), &target).is_err());
        // Right for the nested builds only.
        assert!(check_target_dir(Path::new("target"), &target).is_err());
        for other in [target.join("memory-gate"), PathBuf::from("elsewhere")] {
            let why = check_target_dir(&other, &target).unwrap_err();
            assert!(why.contains(&other.display().to_string()), "{why}");
            assert!(why.contains("Unset CARGO_TARGET_DIR"), "{why}");
        }
    }

    /// Whatever stops a run, what it had found is in the file.
    #[test]
    fn the_record_is_on_the_disk_after_every_line() {
        let folder = std::env::temp_dir().join(format!("slatefs-gate-{}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join("shipped-figures.txt"), "an earlier run's\n").unwrap();
        let mut record = Record::start(&folder, Kind::Shipped).unwrap();
        let read = |record: &Record| fs::read_to_string(&record.path).unwrap();
        assert_eq!(read(&record), "");
        record.line("one").unwrap();
        assert_eq!(read(&record), "one\n");
        record.line("two").unwrap();
        assert_eq!(read(&record), "one\ntwo\n");
        fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn the_programs_operations_are_those_of_the_sessions_that_ran() {
        let serial =
            "[GATE] programs sessions=71 finished=71 rounds=3 most-live=23 most-tracked=30\r\n";
        let operations = operations_of(serial);
        assert_eq!((operations.creates, operations.writes), (69, 138));
        assert_eq!(operations.lists, 69 + 2 * 283);
    }
}
