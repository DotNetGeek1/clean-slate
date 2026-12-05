//! #454 acceptance: `cs run` on a fresh `cs new` app, in a directory outside the repository
//! whose path has a space, prints the app's line and exits 0; a build failure, a refused grant
//! and a guest that does not boot each end with exit code 125 and an error of their own. #627: a
//! `cs` killed outright leaves no QEMU, and the next run removes its files.
//!
//! These boot QEMU, so each test first looks for QEMU and OVMF the way `cs run` does and, only
//! when either is not installed, prints why and returns (or fails, with `CS_RUN_REQUIRE_QEMU`
//! set, as in the PR workflow's `cs-run` job). The default image is built once with
//! `cargo xtask build` in this checkout (the image `cs run` boots is this checkout's, and the
//! tests pass it with `--image`), so a test kernel left in `target/` by a lane is never booted.
//! The apps share one target directory under the scratch directory, with a name each, so the
//! runtime is compiled once.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::OnceLock;

use clean_slate_cs::doctor::System;
use clean_slate_cs::guest::{find_ovmf, find_qemu, ToolEnv};

/// Removes its directory when the test ends, passed or not.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("cs run {tag} {}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn repo() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap()
}

/// Set (to anything) where QEMU must be there, as in the PR workflow's `cs-run` job: a missing
/// QEMU or OVMF fails the test instead of skipping it.
const REQUIRE_QEMU: &str = "CS_RUN_REQUIRE_QEMU";

/// Whether QEMU and OVMF are installed; says why not when they are not.
fn qemu_present(test: &str) -> bool {
    let env = ToolEnv::from_process();
    let missing = find_qemu(&System)
        .err()
        .or_else(|| find_ovmf(&System, &env).err());
    match missing {
        Some(why) if std::env::var_os(REQUIRE_QEMU).is_some() => {
            panic!("{test}: {REQUIRE_QEMU} is set and QEMU or OVMF is not installed: {why}")
        }
        Some(why) => {
            eprintln!("{test}: skipped, QEMU or OVMF is not installed: {why}");
            false
        }
        None => true,
    }
}

/// The default image, built once per test run with `cargo xtask build`.
fn default_image() -> PathBuf {
    static IMAGE: OnceLock<PathBuf> = OnceLock::new();
    IMAGE
        .get_or_init(|| {
            let output = Command::new("cargo")
                .args(["xtask", "build"])
                .current_dir(repo())
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "cargo xtask build failed:\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let target = std::env::var_os("CARGO_TARGET_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|| repo().join("target"));
            let image = target
                .join("x86_64-unknown-uefi")
                .join("debug")
                .join("clean-slate-kernel.efi");
            assert!(image.is_file(), "{} was not built", image.display());
            image
        })
        .clone()
}

fn cs(cwd: &Path, target: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_cs"))
        .args(args)
        .current_dir(cwd)
        .env_remove("CLEAN_SLATE_SDK")
        .env_remove("CLEAN_SLATE_IMAGE")
        .env("CARGO_TARGET_DIR", target)
        .output()
        .unwrap()
}

/// `cs new <name>` in `scratch`; returns the app directory.
fn new_app(scratch: &Scratch, name: &str) -> PathBuf {
    let output = cs(&scratch.0, &scratch.0.join("target"), &["new", name]);
    assert!(
        output.status.success(),
        "cs new {name}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    scratch.0.join(name)
}

/// `cs run` in `app`; returns its exit code, stdout and stderr.
fn cs_run(scratch: &Scratch, app: &Path, args: &[&str]) -> (Option<i32>, String, String) {
    let mut all = vec!["run"];
    all.extend_from_slice(args);
    let output = cs(app, &scratch.0.join("target"), &all);
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    (output.status.code(), stdout, stderr)
}

/// The boot directory `cs run` named on stderr is gone again.
fn boot_files_removed(stderr: &str) {
    let dir = stderr
        .lines()
        .find_map(|line| line.strip_prefix("cs run: boot files in "))
        .unwrap_or_else(|| panic!("no boot files line in\n{stderr}"));
    let dir = dir.trim_end_matches(" (removed when the run ends)");
    assert!(!Path::new(dir).exists(), "{dir} is still there");
}

#[test]
fn run_prints_the_apps_line_and_exits_0() {
    if !qemu_present("run_prints_the_apps_line_and_exits_0") {
        return;
    }
    let image = default_image();
    let scratch = Scratch::new("hello");
    assert!(!scratch.0.starts_with(repo()));
    let app = new_app(&scratch, "demo");
    let image = image.to_str().unwrap();
    let (code, stdout, stderr) = cs_run(
        &scratch,
        &app,
        &["--image", image, "--allow", "Console", "--timeout", "120"],
    );
    assert_eq!(code, Some(0), "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert_eq!(stdout, "demo: hello\n", "stderr:\n{stderr}");
    assert!(
        stderr.contains("cs run: installed demo; starting it\n"),
        "{stderr}"
    );
    boot_files_removed(&stderr);
    let log = scratch
        .0
        .join("target")
        .join("cs-run")
        .join("demo")
        .join("serial.log");
    let log = fs::read_to_string(log).unwrap();
    assert!(log.contains("[SPWN] start package=demo "), "{log}");
}

#[test]
fn a_refused_grant_is_its_own_error() {
    if !qemu_present("a_refused_grant_is_its_own_error") {
        return;
    }
    let image = default_image();
    let scratch = Scratch::new("refused");
    let app = new_app(&scratch, "denied");
    let image = image.to_str().unwrap();
    let (code, stdout, stderr) = cs_run(
        &scratch,
        &app,
        &["--image", image, "--allow", "none", "--timeout", "120"],
    );
    assert_eq!(code, Some(125), "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert_eq!(stdout, "", "the app must not have run");
    assert!(
        stderr.contains(
            "error: cs run: grant refused: denied asks for Console and the install denied Console, so the kernel refused to start it (reason=grant-not-allowed"
        ),
        "{stderr}"
    );
    boot_files_removed(&stderr);
}

#[test]
fn a_guest_that_does_not_boot_is_its_own_error() {
    if !qemu_present("a_guest_that_does_not_boot_is_its_own_error") {
        return;
    }
    let scratch = Scratch::new("no boot");
    let app = new_app(&scratch, "noboot");
    let image = scratch.0.join("not-an-image.efi");
    fs::write(&image, b"this is not a UEFI application").unwrap();
    let (code, stdout, stderr) = cs_run(
        &scratch,
        &app,
        &[
            "--image",
            image.to_str().unwrap(),
            "--allow",
            "Console",
            "--boot-timeout",
            "30",
        ],
    );
    assert_eq!(code, Some(125), "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert!(
        stderr.contains("error: cs run: the guest did not boot: no serial shell after 30 s"),
        "{stderr}"
    );
    boot_files_removed(&stderr);
}

#[test]
fn a_build_failure_is_its_own_error() {
    if !qemu_present("a_build_failure_is_its_own_error") {
        return;
    }
    let scratch = Scratch::new("broken");
    let app = new_app(&scratch, "broken");
    let main = app.join("src").join("main.rs");
    let source = fs::read_to_string(&main).unwrap();
    fs::write(
        &main,
        format!("{source}\ncompile_error!(\"broken on purpose\");\n"),
    )
    .unwrap();
    let image = scratch.0.join("unused.efi");
    fs::write(&image, b"never booted").unwrap();
    let (code, _, stderr) = cs_run(
        &scratch,
        &app,
        &["--image", image.to_str().unwrap(), "--allow", "Console"],
    );
    assert_eq!(code, Some(125), "{stderr}");
    assert!(
        stderr.contains("broken on purpose"),
        "cargo's output: {stderr}"
    );
    assert!(
        stderr.contains("error: cs run: build failed: step 1 of 2 (cargo build of broken for x86_64-unknown-none) failed"),
        "{stderr}"
    );
    assert!(!stderr.contains("cs run: booting"), "{stderr}");
}

/// Whether a process with `pid` is still running.
#[cfg(any(windows, target_os = "linux"))]
fn running(pid: u32) -> bool {
    if cfg!(windows) {
        let output = Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/NH", "/FO", "CSV"])
            .output()
            .unwrap();
        String::from_utf8_lossy(&output.stdout).contains(&format!("\"{pid}\""))
    } else {
        // A zombie or a gone process has no `/proc/PID/exe` target; a running process has.
        fs::read_link(format!("/proc/{pid}/exe")).is_ok()
    }
}

/// #627: `cs` killed outright (no handler of its own runs) takes its QEMU with it, and the next
/// run removes the boot directory it left. Only where the host can tie QEMU to `cs` (Windows,
/// Linux).
#[cfg(any(windows, target_os = "linux"))]
#[test]
fn a_killed_run_leaves_no_qemu_and_its_files_go_with_the_next_run() {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;
    use std::time::{Duration, Instant, SystemTime};

    use clean_slate_cs::orphan::{sweep_stale, LOCK_FILE, STALE_AFTER};

    if !qemu_present("a_killed_run_leaves_no_qemu_and_its_files_go_with_the_next_run") {
        return;
    }
    let image = default_image();
    let scratch = Scratch::new("killed");
    let app = new_app(&scratch, "killed");
    let mut child = Command::new(env!("CARGO_BIN_EXE_cs"))
        .args([
            "run",
            "--image",
            image.to_str().unwrap(),
            "--allow",
            "Console",
        ])
        .current_dir(&app)
        .env_remove("CLEAN_SLATE_SDK")
        .env_remove("CLEAN_SLATE_IMAGE")
        .env("CARGO_TARGET_DIR", scratch.0.join("target"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut boot_dir = None;
    let mut qemu = None;
    let mut seen = String::new();
    let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
    while qemu.is_none() {
        let Some(Ok(line)) = lines.next() else {
            let _ = child.kill();
            panic!("cs ended before QEMU started:\n{seen}");
        };
        if let Some(dir) = line.strip_prefix("cs run: boot files in ") {
            boot_dir = Some(PathBuf::from(
                dir.trim_end_matches(" (removed when the run ends)"),
            ));
        }
        if let Some(pid) = line
            .strip_prefix("cs run: QEMU started (pid ")
            .and_then(|rest| rest.strip_suffix(')'))
        {
            qemu = Some(pid.parse::<u32>().unwrap());
        }
        seen.push_str(&line);
        seen.push('\n');
    }
    let qemu = qemu.unwrap();
    let boot_dir = boot_dir.unwrap_or_else(|| panic!("no boot files line in\n{seen}"));
    // SIGKILL on Linux, TerminateProcess on Windows: no handler of `cs` runs.
    child.kill().unwrap();
    child.wait().unwrap();
    // Not read to its end: had QEMU inherited the pipe, that would wait for QEMU.
    drop(lines);

    let deadline = Instant::now() + Duration::from_secs(20);
    while running(qemu) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(!running(qemu), "QEMU (pid {qemu}) outlived the killed cs");
    let lock = boot_dir.join(LOCK_FILE);
    assert!(
        lock.exists(),
        "a killed cs cannot have removed {}",
        boot_dir.display()
    );

    // What the next `cs run` does first. The lock file is aged past `STALE_AFTER` rather than
    // waited out; another test's run may sweep it first, which is as good.
    if let Ok(file) = fs::OpenOptions::new().write(true).open(&lock) {
        file.set_modified(SystemTime::now() - 2 * STALE_AFTER)
            .unwrap();
    }
    sweep_stale(&std::env::temp_dir(), STALE_AFTER);
    assert!(!boot_dir.exists(), "{} was not removed", boot_dir.display());
}
