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
//!
//! #698: every `cs` and the image build run under a deadline ([`CS_DEADLINE`],
//! [`IMAGE_DEADLINE`]), so one that hangs fails its test by name, well inside the `cs-run` job's
//! limit. The failure says what is needed to tell a slow runner from a hang: how long each phase
//! took, `cs`'s stderr with the time of each line, the guest's serial output so far and whether
//! QEMU still ran; `cs` is then killed, which takes its QEMU with it, and its boot files are
//! removed as the next run would remove them (#627).

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{mpsc, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use clean_slate_cs::doctor::System;
use clean_slate_cs::guest::{find_ovmf, find_qemu, ToolEnv};
use clean_slate_cs::orphan::{sweep_stale, LOCK_FILE, STALE_AFTER};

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

/// How long one `cs` may take before its test fails as hung: past `cs run`'s own bounds for a
/// guest that is only slow (30 s for QEMU to connect COM1, 120 s to boot, 60 s to install, 150 s
/// to start, then the tests' `--timeout 120`), so `cs`'s own error comes first when it has one,
/// and well under the `cs-run` job's 20 minutes.
const CS_DEADLINE: Duration = Duration::from_secs(8 * 60);
/// How long `cargo xtask build` of the default image may take; about a minute on the runner.
const IMAGE_DEADLINE: Duration = Duration::from_secs(4 * 60);
/// How long a process's pipes may stay open after it exited (a child of it holding them).
const PIPE_GRACE: Duration = Duration::from_secs(10);
/// How long QEMU may take to die once its `cs` is killed.
const QEMU_GONE: Duration = Duration::from_secs(20);
/// How much of the guest's serial output a hang report shows: its end.
const SERIAL_TAIL: usize = 4096;

/// How long `cargo xtask build` of the default image took, once it has run.
static IMAGE_TIME: OnceLock<Duration> = OnceLock::new();

/// What a process printed before it ended.
struct Captured {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

/// A process stopped at its deadline: what was found, and the report the test fails with.
struct Hung {
    /// The phase it was stopped in (for `cs run`: build, boot, install, start or run).
    phase: &'static str,
    /// QEMU's pid, from `cs run`'s stderr.
    qemu: Option<u32>,
    /// Whether QEMU ran at the deadline, and once `cs` was killed; `None` where this host cannot
    /// tell.
    qemu_running: (Option<bool>, Option<bool>),
    /// The boot directory `cs run` named, if it named one.
    boot_dir: Option<PathBuf>,
    report: String,
}

/// The phase of `cs run` a line of its stderr starts, if it starts one.
fn phase_started_by(line: &str) -> Option<&'static str> {
    if line.starts_with("cs run: packaged ") {
        Some("boot")
    } else if line.starts_with("cs run: the serial shell is ready") {
        Some("install")
    } else if line.starts_with("cs run: installed ") {
        Some("start")
    } else if line.starts_with("cs run: ") && line.contains(" is running as pid ") {
        Some("run")
    } else {
        None
    }
}

/// The phases `lines` (stderr, each with when it came) show `cs run` went through, each with
/// when it started; the first is the build, which starts with `cs`.
fn phases(lines: &[(Duration, String)]) -> Vec<(&'static str, Duration)> {
    let mut found = vec![("build", Duration::ZERO)];
    found.extend(
        lines
            .iter()
            .filter_map(|(at, line)| Some((phase_started_by(line)?, *at))),
    );
    found
}

/// What follows `prefix` on the first of `lines` that starts with it, up to `end`.
fn after<'a>(lines: &'a [(Duration, String)], prefix: &str, end: &str) -> Option<&'a str> {
    lines.iter().find_map(|(_, line)| {
        let rest = line.trim_end().strip_prefix(prefix)?;
        Some(rest.strip_suffix(end).unwrap_or(rest))
    })
}

/// Runs `command`, with `input` on its stdin, to its end; past `deadline`, stops it and returns
/// why it is called hung ([`stop_hung`]). `what` names it in the report.
fn run_bounded(
    what: &str,
    mut command: Command,
    input: Option<&[u8]>,
    deadline: Duration,
) -> Result<Captured, Box<Hung>> {
    let start = Instant::now();
    let mut child = command
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(input) = input {
        // Written and closed before the output is read: `cs` reads its input to its end first.
        let mut stdin = child.stdin.take().unwrap();
        // A `cs` that stops reading early closes the pipe: that is its answer, not an error here.
        let _ = stdin.write_all(input);
    }
    // Each piece is a line (or the last bytes) of stdout or stderr, with when it came.
    let (tx, rx) = mpsc::channel::<(bool, Duration, Vec<u8>)>();
    let pump = |pipe: Box<dyn Read + Send>, is_stderr: bool, tx: mpsc::Sender<_>| {
        thread::spawn(move || {
            let mut reader = BufReader::new(pipe);
            loop {
                let mut piece = Vec::new();
                match reader.read_until(b'\n', &mut piece) {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {
                        if tx.send((is_stderr, start.elapsed(), piece)).is_err() {
                            return;
                        }
                    }
                }
            }
        })
    };
    pump(Box::new(child.stdout.take().unwrap()), false, tx.clone());
    pump(Box::new(child.stderr.take().unwrap()), true, tx);

    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let mut lines: Vec<(Duration, String)> = Vec::new();
    let mut open = true;
    let mut exited = None;
    loop {
        if open {
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok((true, at, piece)) => {
                    lines.push((at, String::from_utf8_lossy(&piece).into_owned()));
                    stderr.extend_from_slice(&piece);
                }
                Ok((false, _, piece)) => stdout.extend_from_slice(&piece),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => open = false,
            }
        } else {
            thread::sleep(Duration::from_millis(100));
        }
        let now = Instant::now();
        if exited.is_none() {
            exited = child.try_wait().unwrap().map(|status| (status, now));
        }
        match exited {
            Some((status, at)) if !open || now >= at + PIPE_GRACE => {
                // Reaped by `try_wait` already; this returns at once.
                let _ = child.wait();
                return Ok(Captured {
                    code: status.code(),
                    stdout: String::from_utf8_lossy(&stdout).into_owned(),
                    stderr: String::from_utf8_lossy(&stderr).into_owned(),
                });
            }
            None if now >= start + deadline => {
                return Err(Box::new(stop_hung(
                    what, &mut child, deadline, &lines, &stdout,
                )));
            }
            _ => {}
        }
    }
}

/// Stops `child`, which is still running at its `deadline`, and says what it was doing: the
/// phase, how long each took, its stderr with the time of each line, the guest's serial output so
/// far and whether QEMU still ran. Killing `cs` outright takes its QEMU with it (#627); its boot
/// directory is then removed as the next `cs run` removes it.
fn stop_hung(
    what: &str,
    child: &mut std::process::Child,
    deadline: Duration,
    lines: &[(Duration, String)],
    stdout: &[u8],
) -> Hung {
    let test = thread::current().name().unwrap_or("this test").to_owned();
    let is_run = what.starts_with("cs run");
    let qemu = after(lines, "cs run: QEMU started (pid ", ")").and_then(|pid| pid.parse().ok());
    let boot_dir = after(
        lines,
        "cs run: boot files in ",
        " (removed when the run ends)",
    )
    .map(PathBuf::from);
    let serial_log = lines
        .iter()
        .find_map(|(_, line)| line.trim_end().split_once("(serial output in "))
        .map(|(_, rest)| PathBuf::from(rest.strip_suffix(')').unwrap_or(rest)));
    let serial = serial_log.as_ref().map(|path| (path, fs::read(path)));
    let at_deadline = qemu.and_then(running);

    let _ = child.kill();
    let _ = child.wait();
    let mut after_kill = qemu.and_then(running);
    if let Some(pid) = qemu {
        let gone_by = Instant::now() + QEMU_GONE;
        while after_kill == Some(true) && Instant::now() < gone_by {
            thread::sleep(Duration::from_millis(100));
            after_kill = running(pid);
        }
    }
    let mut boot_files = "none named".to_owned();
    if let Some(dir) = &boot_dir {
        // Its lock went with `cs`; aged past `STALE_AFTER` rather than waited out.
        if let Ok(file) = fs::OpenOptions::new().write(true).open(dir.join(LOCK_FILE)) {
            let _ = file.set_modified(SystemTime::now() - 2 * STALE_AFTER);
        }
        sweep_stale(&std::env::temp_dir(), STALE_AFTER);
        boot_files = if dir.exists() {
            format!("{}: still there", dir.display())
        } else {
            format!("{}: removed", dir.display())
        };
    }

    let found = if is_run {
        phases(lines)
    } else {
        vec![("all", Duration::ZERO)]
    };
    let phase = found.last().map_or("build", |(phase, _)| *phase);
    let secs = |time: Duration| format!("{:.1} s", time.as_secs_f64());
    let mut report = format!(
        "{test}: `{what}` did not end within {}; stopped in its {phase} phase\n",
        secs(deadline)
    );
    report.push_str("phases:\n");
    let image = match IMAGE_TIME.get() {
        Some(time) => format!("{} (cargo xtask build, once for every test)", secs(*time)),
        None => "not built by this run of the tests".to_owned(),
    };
    report.push_str(&format!("  image    {image}\n"));
    for (index, (name, started)) in found.iter().enumerate() {
        let (ended, open) = found
            .get(index + 1)
            .map_or((deadline, ", unfinished at the deadline"), |(_, next)| {
                (*next, "")
            });
        report.push_str(&format!(
            "  {name:<8} {}{open}\n",
            secs(ended.saturating_sub(*started))
        ));
    }
    let state = |running: Option<bool>| match running {
        Some(true) => "running",
        Some(false) => "not running",
        None => "unknown on this host",
    };
    report.push_str(&match qemu {
        Some(pid) => format!(
            "QEMU (pid {pid}): {} at the deadline; {} once cs was killed\n",
            state(at_deadline),
            state(after_kill)
        ),
        None => "QEMU: not started\n".to_owned(),
    });
    report.push_str(&format!("boot files: {boot_files}\n"));
    report.push_str("stderr, each line with the seconds since the start:\n");
    for (at, line) in lines {
        report.push_str(&format!(
            "  [{:7.1}] {}\n",
            at.as_secs_f64(),
            line.trim_end()
        ));
    }
    if !stdout.is_empty() {
        report.push_str(&format!(
            "stdout:\n{}\n",
            String::from_utf8_lossy(stdout).trim_end()
        ));
    }
    match serial {
        Some((path, Ok(bytes))) => {
            let tail = &bytes[bytes.len().saturating_sub(SERIAL_TAIL)..];
            // The firmware's terminal codes, shown rather than acted on by the log viewer.
            let text: String = String::from_utf8_lossy(tail)
                .chars()
                .flat_map(|c| match c {
                    '\n' => vec![c],
                    '\r' => Vec::new(),
                    c if c.is_control() => c.escape_default().collect(),
                    c => vec![c],
                })
                .collect();
            report.push_str(&format!(
                "guest serial output so far ({}, {} bytes{}):\n{}\n",
                path.display(),
                bytes.len(),
                if tail.len() < bytes.len() {
                    format!("; the last {SERIAL_TAIL}")
                } else {
                    String::new()
                },
                text.trim_end()
            ));
        }
        Some((path, Err(err))) => {
            report.push_str(&format!(
                "guest serial output: cannot read {}: {err}\n",
                path.display()
            ));
        }
        None => report.push_str("guest serial output: none yet (the guest was not booted)\n"),
    }
    Hung {
        phase,
        qemu,
        qemu_running: (at_deadline, after_kill),
        boot_dir,
        report,
    }
}

/// The default image, built once per test run with `cargo xtask build`.
fn default_image() -> PathBuf {
    static IMAGE: OnceLock<PathBuf> = OnceLock::new();
    IMAGE
        .get_or_init(|| {
            let started = Instant::now();
            let mut build = Command::new("cargo");
            build.args(["xtask", "build"]).current_dir(repo());
            let output = run_bounded("cargo xtask build", build, None, IMAGE_DEADLINE)
                .unwrap_or_else(|hung| panic!("{}", hung.report));
            let _ = IMAGE_TIME.set(started.elapsed());
            assert_eq!(
                output.code,
                Some(0),
                "cargo xtask build failed:\n{}",
                output.stderr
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

/// `cs <args>` in `cwd`, building into `target`.
fn cs_command(cwd: &Path, target: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_cs"));
    command
        .args(args)
        .current_dir(cwd)
        .env_remove("CLEAN_SLATE_SDK")
        .env_remove("CLEAN_SLATE_IMAGE")
        .env("CARGO_TARGET_DIR", target);
    command
}

/// `cs <args>` in `cwd`, with `input` on its stdin; returns its exit code, stdout and stderr.
/// Fails the test, saying what `cs` was doing, if it has not ended by [`CS_DEADLINE`].
fn cs(
    cwd: &Path,
    target: &Path,
    args: &[&str],
    input: Option<&[u8]>,
) -> (Option<i32>, String, String) {
    let what = format!("cs {}", args.join(" "));
    let output = run_bounded(&what, cs_command(cwd, target, args), input, CS_DEADLINE)
        .unwrap_or_else(|hung| panic!("{}", hung.report));
    (output.code, output.stdout, output.stderr)
}

/// `cs new <name>` in `scratch`; returns the app directory.
fn new_app(scratch: &Scratch, name: &str) -> PathBuf {
    let (code, _, stderr) = cs(&scratch.0, &scratch.0.join("target"), &["new", name], None);
    assert_eq!(code, Some(0), "cs new {name}: {stderr}");
    scratch.0.join(name)
}

/// `cs run` in `app`; returns its exit code, stdout and stderr.
fn cs_run(scratch: &Scratch, app: &Path, args: &[&str]) -> (Option<i32>, String, String) {
    let mut all = vec!["run"];
    all.extend_from_slice(args);
    cs(app, &scratch.0.join("target"), &all, None)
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

/// An app that prints each line it reads from its console stream as `stdin: <line>`, then
/// `stdin: end` at the end of its input, and exits with the number of lines it read.
const ECHO_APP: &str = r#"#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use clean_slate_native_abi::spawn::ProgramLaunchPage;
use clean_slate_runtime::console::{Console, ConsoleStream, Input};
use clean_slate_runtime::Kernel;

clean_slate_runtime::entry!(main);

fn main(page: &ProgramLaunchPage) -> u32 {
    let Some(console) = page.console() else {
        return 100;
    };
    let console = Console::new(console);
    let Ok(stream) = ConsoleStream::connect(&mut Kernel) else {
        console.write(&mut Kernel, b"echo: no console stream");
        return 101;
    };
    let mut lines = 0;
    let mut read = [0u8; 96];
    let mut out = [0u8; 104];
    loop {
        match stream.read(&mut Kernel, &mut read) {
            Ok(Input::Bytes(count)) => {
                let chunk = read[..count].strip_suffix(b"\n").unwrap_or(&read[..count]);
                for line in chunk.split(|&byte| byte == b'\n') {
                    out[..7].copy_from_slice(b"stdin: ");
                    out[7..7 + line.len()].copy_from_slice(line);
                    console.write(&mut Kernel, &out[..7 + line.len()]);
                    lines += 1;
                }
            }
            Ok(Input::End) => {
                console.write(&mut Kernel, b"stdin: end");
                return lines;
            }
            Ok(Input::Empty) => {}
            Err(_) => {
                console.write(&mut Kernel, b"echo: read failed");
                return 102;
            }
        }
    }
}
"#;

/// `cs new <name>` turned into [`ECHO_APP`], which also asks for `ConsoleClient` to read.
fn new_echo_app(scratch: &Scratch, name: &str) -> PathBuf {
    let app = new_app(scratch, name);
    fs::write(app.join("src").join("main.rs"), ECHO_APP).unwrap();
    let manifest = app.join("Cargo.toml");
    let text = fs::read_to_string(&manifest).unwrap();
    assert!(text.contains("grants = [\"Console\"]\n"), "{text}");
    fs::write(
        &manifest,
        text.replace(
            "grants = [\"Console\"]\n",
            "grants = [\"Console\", \"ConsoleClient\"]\n",
        ),
    )
    .unwrap();
    app
}

/// `cs run` in `app` with `input` on its stdin.
fn cs_run_with_input(
    scratch: &Scratch,
    app: &Path,
    args: &[&str],
    input: &[u8],
) -> (Option<i32>, String, String) {
    let mut all = vec!["run"];
    all.extend_from_slice(args);
    cs(app, &scratch.0.join("target"), &all, Some(input))
}

/// #627: `--stdin` types `cs`'s input into the guest once the app has started and ends it; the
/// app reads each line, the last one without a newline, and then the end of its input.
#[test]
fn stdin_reaches_the_app_and_ends() {
    if !qemu_present("stdin_reaches_the_app_and_ends") {
        return;
    }
    let image = default_image();
    let scratch = Scratch::new("stdin");
    let app = new_echo_app(&scratch, "echoer");
    let (code, stdout, stderr) = cs_run_with_input(
        &scratch,
        &app,
        &[
            "--image",
            image.to_str().unwrap(),
            "--allow",
            "Console,ConsoleClient",
            "--timeout",
            "120",
            "--stdin",
        ],
        b"first line\r\n\nthird: 3 words\nlast",
    );
    assert_eq!(code, Some(4), "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert_eq!(
        stdout, "stdin: first line\nstdin: \nstdin: third: 3 words\nstdin: last\nstdin: end\n",
        "stderr:\n{stderr}"
    );
    assert!(
        stderr.contains("cs run: typed the input (33 keys) and its end\n"),
        "{stderr}"
    );
    boot_files_removed(&stderr);
}

/// #627: input the guest's serial line would change or lose is refused before anything is built
/// or booted. Needs no QEMU.
#[test]
fn stdin_the_serial_line_cannot_carry_is_refused_first() {
    let scratch = Scratch::new("stdin refused");
    let app = new_app(&scratch, "refusing");
    let (code, stdout, stderr) = cs_run_with_input(
        &scratch,
        &app,
        &["--allow", "Console", "--stdin"],
        b"a\tb\n",
    );
    assert_eq!(code, Some(125), "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert!(
        stderr.contains(
            "error: cs run: --stdin: line 1 has the byte 0x09; the guest's serial line takes printable ASCII (0x20-0x7e) and newlines only"
        ),
        "{stderr}"
    );
    assert!(!stderr.contains("cs run: packaged"), "{stderr}");
    // #705: a `\r` at the very end is refused, not dropped.
    let (code, _, stderr) = cs_run_with_input(
        &scratch,
        &app,
        &["--allow", "Console", "--stdin"],
        b"abc\x0d",
    );
    assert_eq!(code, Some(125), "{stderr}");
    assert!(
        stderr.contains("error: cs run: --stdin: line 1 has the byte 0x0d"),
        "{stderr}"
    );
    let big = vec![b'x'; 5000];
    let (code, _, stderr) =
        cs_run_with_input(&scratch, &app, &["--allow", "Console", "--stdin"], &big);
    assert_eq!(code, Some(125), "{stderr}");
    assert!(
        stderr.contains("error: cs run: --stdin: more than 4096 bytes of input"),
        "{stderr}"
    );
}

/// Whether a process with `pid` is still running; `None` where this host cannot tell (other than
/// Windows and Linux).
fn running(pid: u32) -> Option<bool> {
    if cfg!(windows) {
        let output = Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/NH", "/FO", "CSV"])
            .output()
            .ok()?;
        Some(String::from_utf8_lossy(&output.stdout).contains(&format!("\"{pid}\"")))
    } else if cfg!(target_os = "linux") {
        // A zombie or a gone process has no `/proc/PID/exe` target; a running process has.
        Some(fs::read_link(format!("/proc/{pid}/exe")).is_ok())
    } else {
        None
    }
}

/// #627: `cs` killed outright (no handler of its own runs) takes its QEMU with it, and the next
/// run removes the boot directory it left. Only where the host can tie QEMU to `cs` (Windows,
/// Linux).
#[cfg(any(windows, target_os = "linux"))]
#[test]
fn a_killed_run_leaves_no_qemu_and_its_files_go_with_the_next_run() {
    if !qemu_present("a_killed_run_leaves_no_qemu_and_its_files_go_with_the_next_run") {
        return;
    }
    let image = default_image();
    let scratch = Scratch::new("killed");
    let app = new_app(&scratch, "killed");
    let started = Instant::now();
    let mut child = cs_command(
        &app,
        &scratch.0.join("target"),
        &[
            "run",
            "--image",
            image.to_str().unwrap(),
            "--allow",
            "Console",
        ],
    )
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::piped())
    .spawn()
    .unwrap();
    // Read on a thread of its own, so the wait for QEMU has a deadline (#698).
    let (tx, lines) = mpsc::channel();
    let stderr = BufReader::new(child.stderr.take().unwrap());
    thread::spawn(move || {
        for line in stderr.lines() {
            let Ok(line) = line else { return };
            if tx.send(line).is_err() {
                return;
            }
        }
    });
    let mut boot_dir = None;
    let mut qemu = None;
    let mut seen = String::new();
    while qemu.is_none() {
        let left = CS_DEADLINE.saturating_sub(started.elapsed());
        let line = match lines.recv_timeout(left) {
            Ok(line) => line,
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                let _ = child.kill();
                panic!("cs ended before QEMU started:\n{seen}");
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let _ = child.kill();
                let _ = child.wait();
                panic!(
                    "QEMU had not started {} s after cs run did:\n{seen}",
                    CS_DEADLINE.as_secs()
                );
            }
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

    let deadline = Instant::now() + QEMU_GONE;
    while running(qemu) == Some(true) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(
        running(qemu),
        Some(false),
        "QEMU (pid {qemu}) outlived the killed cs"
    );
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

/// #698: a `cs run` that hangs fails at its deadline with the phase it hung in, how long each
/// phase took, the guest's serial output so far and whether QEMU ran, and leaves no QEMU and no
/// boot files. The hang is OVMF with a file that is not a UEFI application and a boot timeout far
/// past the deadline, so `cs` waits in its boot phase until the deadline stops it. Only where the
/// host can tie QEMU to `cs` (Windows, Linux).
#[cfg(any(windows, target_os = "linux"))]
#[test]
fn a_hung_run_fails_at_its_deadline_and_leaves_no_qemu() {
    /// Long enough for `cs run` to rebuild nothing and start QEMU, short against its boot timeout.
    const HANG_DEADLINE: Duration = Duration::from_secs(25);
    let test = "a_hung_run_fails_at_its_deadline_and_leaves_no_qemu";
    if !qemu_present(test) {
        return;
    }
    let scratch = Scratch::new("hung");
    let app = new_app(&scratch, "hung");
    let target = scratch.0.join("target");
    // Built first, so the deadline is spent in the boot rather than the build.
    let (code, _, stderr) = cs(&app, &target, &["build"], None);
    assert_eq!(code, Some(0), "cs build: {stderr}");
    let image = scratch.0.join("not-an-image.efi");
    fs::write(&image, b"this is not a UEFI application").unwrap();
    let args = [
        "run",
        "--image",
        image.to_str().unwrap(),
        "--allow",
        "Console",
        "--boot-timeout",
        "3600",
    ];
    let Err(hung) = run_bounded(
        "cs run",
        cs_command(&app, &target, &args),
        None,
        HANG_DEADLINE,
    ) else {
        panic!("cs run ended within {} s", HANG_DEADLINE.as_secs());
    };
    // What a hung test prints, shown here on purpose.
    eprintln!("{}", hung.report);
    let report = &hung.report;
    assert!(
        report.starts_with(&format!(
            "{test}: `cs run` did not end within 25.0 s; stopped in its boot phase\n"
        )),
        "{report}"
    );
    assert_eq!(hung.phase, "boot", "{report}");
    assert!(report.contains("\n  build    "), "{report}");
    assert!(
        report.contains("\n  boot     ") && report.contains(", unfinished at the deadline\n"),
        "{report}"
    );
    assert!(report.contains("guest serial output so far ("), "{report}");
    let qemu = hung
        .qemu
        .unwrap_or_else(|| panic!("no QEMU pid in\n{report}"));
    assert_eq!(hung.qemu_running, (Some(true), Some(false)), "{report}");
    assert_eq!(running(qemu), Some(false), "{report}");
    let dir = hung
        .boot_dir
        .unwrap_or_else(|| panic!("no boot files line in\n{report}"));
    assert!(!dir.exists(), "{report}");
}
