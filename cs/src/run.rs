//! `cs run` (#454): build the app, package it, boot the default image under QEMU with the
//! package in home on a fresh data disk, install and start it through the serial console's
//! native shell, and print the app's console lines until it exits or the person stops it.
//!
//! 1. **Checks first.** The manifest must describe an app the guest can install and start
//!    ([`package::check_runnable`]); the grants to allow are decided ([`decide_grants`]); QEMU,
//!    OVMF and the system image are found ([`guest`]). None of this needs a build or a boot.
//! 2. **Build** with `cs build`'s recipe, then **package** the ELF ([`package::package_app`]).
//! 3. **Disk.** A temporary directory holds this boot's EFI system partition (the image as
//!    `EFI/BOOT/BOOTX64.EFI`), its copy of the OVMF variable store and its data disk, formatted
//!    on the host with the package in home ([`disk::seed_disk`]). It is removed when the run
//!    ends, once QEMU has been stopped and reaped; after a `cs` killed outright, by the next
//!    run ([`orphan`]).
//! 4. **Boot.** QEMU runs in a process group of its own, so Ctrl-C reaches `cs` only; `cs`
//!    then stops QEMU. Where the host allows it, QEMU also dies with a `cs` killed outright
//!    ([`orphan`]). COM1 is a loopback socket `cs` listens on. Everything the guest prints
//!    is written to `<target>/cs-run/serial.log`.
//! 5. **Install and start** by typing into the serial shell, as a person would
//!    ([`transcript`]): `app install NAME.csapp --allow <decided> --sha256 <hash>`, then
//!    `NAME`. The installer and the kernel decide; `cs` never writes an install record. With
//!    `--stdin`, `cs`'s input, read and checked before the build ([`input`]), is typed once
//!    the kernel has started the app, and then ended.
//! 6. **Exit code**: the app's, as the shell's `$?` reads it ([`transcript::exit_code`]);
//!    [`FAILURE`] when `cs run` itself failed, with one `error:` line saying why; 130 after
//!    Ctrl-C.

use std::fs::{self, File};
use std::io::{self, BufRead, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use std::{fmt, thread};

use crate::app::{build_app, load_app};
use crate::doctor::Host;
use crate::guest::{self, Launch, ToolEnv};
use crate::manifest::{AppManifest, GRANTS};
use crate::orphan::{self, Tie};
use crate::package::{check_runnable, package_app};
use crate::sdk::{built_in_sdk, check_sdk, resolve_sdk};
use crate::transcript::{install_line, run_line, Event, Outcome, Watch};
use crate::{disk, input, interrupt};

/// `cs run`'s exit code when it failed before or around the app, as `docker run` uses it.
pub const FAILURE: u8 = 125;
/// `cs run`'s exit code after Ctrl-C.
pub const INTERRUPTED: u8 = 130;
/// How long the guest may take to reach the serial shell.
pub const BOOT_TIMEOUT: Duration = Duration::from_secs(120);
/// How long `app install` may take to answer.
const INSTALL_TIMEOUT: Duration = Duration::from_secs(60);
/// How long the shell may take to start the app or say it could not: the kernel's loader
/// waits at most 106 s for its turn and 10 s for the load.
const START_TIMEOUT: Duration = Duration::from_secs(150);
/// How long QEMU may take to connect COM1 to `cs`.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// The most `--stdin` reads: well past any input [`input::keys`] takes (each committed byte is at
/// most two read, a `\r\n`), so a stream that does not end is not read without bound.
const MAX_STDIN_READ: u64 = 4 * input::UNREAD_MAX as u64;
/// How often the loop looks at Ctrl-C and the deadlines while the guest is quiet.
const TICK: Duration = Duration::from_millis(100);

/// What `cs run` was asked to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunOptions {
    pub path: Option<PathBuf>,
    pub debug: bool,
    /// `--allow`: `none`, or grant names separated by commas.
    pub allow: Option<String>,
    pub image: Option<PathBuf>,
    pub sdk: Option<PathBuf>,
    pub boot_timeout: Duration,
    /// `--timeout`: how long the app may run; `None` waits until it exits.
    pub timeout: Option<Duration>,
    /// `--stdin`: type `cs`'s input into the guest once the app has started ([`input`]).
    pub stdin: bool,
}

/// Why `cs run` failed. Each has a message a person can act on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RunError {
    /// An option does not fit the app.
    Usage(String),
    /// The manifest describes an app the guest cannot install or start.
    NotRunnable(String),
    /// The person did not allow the grants the app asks for.
    GrantNotAllowed(String),
    /// QEMU, OVMF, the image or the temporary files.
    Setup(String),
    Build(String),
    NoBoot(String),
    Install(String),
    /// The kernel refused to start the app for its grants.
    GrantRefused(String),
    /// The kernel refused to start the app for another reason.
    StartRefused(String),
    /// The shell started nothing.
    NotStarted(String),
    /// The guest failed after it booted.
    GuestFailed(String),
    TimedOut(String),
    Interrupted,
}

impl RunError {
    /// `cs run`'s exit code for this error.
    pub const fn exit_code(&self) -> u8 {
        match self {
            Self::Interrupted => INTERRUPTED,
            _ => FAILURE,
        }
    }
}

impl fmt::Display for RunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(message) | Self::Setup(message) => f.write_str(message),
            Self::NotRunnable(message) => write!(f, "cannot run this app: {message}"),
            Self::GrantNotAllowed(message) => write!(f, "grant not allowed: {message}"),
            Self::Build(message) => write!(f, "build failed: {message}"),
            Self::NoBoot(message) => write!(f, "the guest did not boot: {message}"),
            Self::Install(message) => write!(f, "the guest did not install the app: {message}"),
            Self::GrantRefused(message) => write!(f, "grant refused: {message}"),
            Self::StartRefused(message) => {
                write!(f, "the guest refused to start the app: {message}")
            }
            Self::NotStarted(message) => write!(f, "the app did not start: {message}"),
            Self::GuestFailed(message) => write!(f, "the guest failed: {message}"),
            Self::TimedOut(message) => write!(f, "timed out: {message}"),
            Self::Interrupted => f.write_str("stopped (Ctrl-C); QEMU stopped"),
        }
    }
}

/// `names` joined for a message, or `none`.
fn list(names: &[String]) -> String {
    if names.is_empty() {
        "none".to_owned()
    } else {
        names.join(", ")
    }
}

/// Asks the person a yes-or-no question.
pub type Ask<'a> = &'a mut dyn FnMut(&str) -> io::Result<bool>;

/// The grants to allow: what `--allow` names (each one the app asks for), or with no `--allow`
/// all the app asks for once `ask` (the person, on a terminal) says yes. Never more than the
/// manifest declares; with no terminal and no `--allow`, nothing is decided for the person.
pub fn decide_grants(
    manifest: &AppManifest,
    allow: Option<&str>,
    ask: Option<Ask<'_>>,
) -> Result<Vec<String>, RunError> {
    let name = &manifest.name;
    let declared = &manifest.grants;
    if let Some(allow) = allow {
        if allow == "none" {
            return Ok(Vec::new());
        }
        let mut allowed = Vec::new();
        for grant in allow.split(',') {
            if !GRANTS.contains(&grant) {
                return Err(RunError::Usage(format!(
                    "--allow: no grant named `{grant}`; grants: {}",
                    GRANTS.join(", ")
                )));
            }
            if !declared.iter().any(|g| g == grant) {
                return Err(RunError::Usage(format!(
                    "--allow: {name} does not ask for {grant}; it asks for {}",
                    list(declared)
                )));
            }
            if !allowed.iter().any(|g| g == grant) {
                allowed.push(grant.to_owned());
            }
        }
        return Ok(declared
            .iter()
            .filter(|grant| allowed.contains(grant))
            .cloned()
            .collect());
    }
    if declared.is_empty() {
        return Ok(Vec::new());
    }
    let joined = declared.join(",");
    let Some(ask) = ask else {
        return Err(RunError::GrantNotAllowed(format!(
            "{name} asks for {}; pass --allow {joined} to allow it for this run (or --allow none to see the guest refuse it)",
            list(declared)
        )));
    };
    let question = format!(
        "{name} asks for {}. Allow for this run? [y/N] ",
        list(declared)
    );
    match ask(&question) {
        Ok(true) => Ok(declared.clone()),
        Ok(false) => Err(RunError::GrantNotAllowed(format!(
            "not run: {name} cannot start without the grants it asks for ({}); answer y, pass --allow {joined}, or remove the ones it does not need from [package.metadata.clean-slate] grants",
            list(declared)
        ))),
        Err(err) => Err(RunError::Usage(format!("cannot read the answer: {err}"))),
    }
}

/// Asks `question` on the terminal; yes is `y` or `yes`.
fn ask_terminal(question: &str) -> io::Result<bool> {
    eprint!("{question}");
    io::stderr().flush()?;
    let mut answer = String::new();
    io::stdin().lock().read_line(&mut answer)?;
    let answer = answer.trim().to_ascii_lowercase();
    Ok(answer == "y" || answer == "yes")
}

/// The message for a start the kernel refused for its grants.
fn grant_refused(manifest: &AppManifest, allowed: &[String], detail: &str) -> String {
    let name = &manifest.name;
    if allowed.len() < manifest.grants.len() {
        let denied: Vec<String> = manifest
            .grants
            .iter()
            .filter(|grant| !allowed.contains(grant))
            .cloned()
            .collect();
        format!(
            "{name} asks for {} and the install denied {}, so the kernel refused to start it ({detail}); allow them with --allow {}, or remove what it does not need from [package.metadata.clean-slate] grants",
            list(&manifest.grants),
            list(&denied),
            manifest.grants.join(",")
        )
    } else {
        format!(
            "the kernel refused to start {name} with {} ({detail}); the serial console's shell can pass Console, ConsoleClient, NetworkClient and Spawn",
            list(&manifest.grants)
        )
    }
}

/// This boot's files, and QEMU once it runs. Dropping it stops and reaps QEMU, then removes
/// the files.
struct Guest {
    dir: PathBuf,
    /// Held while the run lives, so a later run knows the directory is in use ([`orphan`]).
    lock: Option<File>,
    qemu: Option<Child>,
    tie: Option<Tie>,
}

impl Guest {
    /// Removes the boot directories of runs that were killed, then makes this run's.
    fn new() -> Result<Self, RunError> {
        let temp = std::env::temp_dir();
        for stale in orphan::sweep_stale(&temp, orphan::STALE_AFTER) {
            eprintln!(
                "cs run: removed {}, left by a run that was killed",
                stale.display()
            );
        }
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.subsec_nanos());
        let dir = temp.join(format!(
            "{}{}-{nanos:08x}",
            orphan::DIR_PREFIX,
            std::process::id()
        ));
        fs::create_dir_all(&dir)
            .map_err(|err| RunError::Setup(format!("cannot create {}: {err}", dir.display())))?;
        let mut guest = Self {
            dir,
            lock: None,
            qemu: None,
            tie: None,
        };
        guest.lock = Some(orphan::hold_lock(&guest.dir).map_err(|err| {
            RunError::Setup(format!(
                "cannot lock {}: {err}",
                guest.dir.join(orphan::LOCK_FILE).display()
            ))
        })?);
        Ok(guest)
    }

    /// How QEMU ended, if it has; what it wrote on stderr, at most its last lines.
    fn qemu_exit(&mut self) -> Option<String> {
        let status = self.qemu.as_mut()?.try_wait().ok()??;
        let stderr = fs::read_to_string(self.dir.join("qemu-stderr.log")).unwrap_or_default();
        let tail: Vec<&str> = stderr.lines().rev().take(5).collect();
        let tail: Vec<&str> = tail.into_iter().rev().collect();
        Some(if tail.is_empty() {
            format!("QEMU exited ({status})")
        } else {
            format!("QEMU exited ({status}): {}", tail.join(" / "))
        })
    }
}

impl Drop for Guest {
    fn drop(&mut self) {
        if let Some(mut qemu) = self.qemu.take() {
            let _ = qemu.kill();
            let _ = qemu.wait();
        }
        self.tie = None;
        self.lock = None;
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// What the serial reader thread hands over.
enum Serial {
    Bytes(Vec<u8>),
    Closed,
}

/// Waits for QEMU to connect COM1, while it still runs and Ctrl-C has not been pressed.
fn accept_serial(listener: &TcpListener, guest: &mut Guest) -> Result<TcpStream, RunError> {
    listener
        .set_nonblocking(true)
        .map_err(|err| RunError::Setup(format!("serial socket: {err}")))?;
    let deadline = Instant::now() + CONNECT_TIMEOUT;
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream
                    .set_nonblocking(false)
                    .map_err(|err| RunError::Setup(format!("serial socket: {err}")))?;
                return Ok(stream);
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
            Err(err) => return Err(RunError::Setup(format!("serial socket: {err}"))),
        }
        if interrupt::interrupted() {
            return Err(RunError::Interrupted);
        }
        if let Some(exit) = guest.qemu_exit() {
            return Err(RunError::NoBoot(exit));
        }
        if Instant::now() >= deadline {
            return Err(RunError::NoBoot(format!(
                "QEMU did not connect its serial port within {} s",
                CONNECT_TIMEOUT.as_secs()
            )));
        }
        thread::sleep(Duration::from_millis(50));
    }
}

/// Starts QEMU for `launch` with its stderr in the guest's directory, in a process group of its
/// own so the terminal's Ctrl-C reaches `cs` alone, tied to `cs` so it dies with a `cs` killed
/// outright where the host allows it ([`orphan`]).
fn start_qemu(qemu: &str, launch: &Launch, guest: &mut Guest) -> Result<(), RunError> {
    let stderr = File::create(guest.dir.join("qemu-stderr.log"))
        .map_err(|err| RunError::Setup(format!("QEMU log: {err}")))?;
    let mut command = Command::new(qemu);
    command
        .args(guest::qemu_args(launch))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(stderr);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        /// `CREATE_NEW_PROCESS_GROUP`: the console's Ctrl-C is not sent to QEMU.
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        command.creation_flags(CREATE_NEW_PROCESS_GROUP);
    }
    orphan::die_with_cs(&mut command);
    let child = command
        .spawn()
        .map_err(|err| RunError::Setup(format!("cannot start {qemu}: {err}")))?;
    eprintln!("cs run: QEMU started (pid {})", child.id());
    match orphan::tie(&child) {
        Ok(tie) => guest.tie = Some(tie),
        Err(err) => eprintln!(
            "cs run: warning: QEMU is not tied to cs ({err}); if cs is killed outright, stop QEMU (pid {}) by hand",
            child.id()
        ),
    }
    guest.qemu = Some(child);
    Ok(())
}

/// Lays out this boot's files in `guest`'s directory: the ESP with `image`, the variable store
/// copy, and the data disk with `package` in home as `NAME.csapp`.
fn prepare(
    guest: &Guest,
    image: &Path,
    ovmf: &guest::Ovmf,
    name: &str,
    package: &[u8],
) -> Result<Launch, RunError> {
    let setup = |what: &str, err: io::Error| RunError::Setup(format!("{what}: {err}"));
    let esp = guest.dir.join("esp");
    let boot = esp.join("EFI").join("BOOT");
    fs::create_dir_all(&boot).map_err(|err| setup("EFI system partition", err))?;
    fs::copy(image, boot.join("BOOTX64.EFI"))
        .map_err(|err| setup(&format!("copy {}", image.display()), err))?;
    let vars = guest.dir.join("vars.fd");
    fs::copy(&ovmf.vars, &vars)
        .map_err(|err| setup(&format!("copy {}", ovmf.vars.display()), err))?;
    let disk = guest.dir.join("data.img");
    disk::seed_disk(&disk, &format!("{name}.csapp"), package).map_err(RunError::Setup)?;
    Ok(Launch {
        esp,
        ovmf_code: ovmf.code.clone(),
        vars,
        disk,
        serial_port: 0,
    })
}

/// Which step the run is in, and until when it may take.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Boot,
    Install,
    Start,
    App,
}

/// The whole of `cs run`. Returns the app's exit code.
pub fn run(options: &RunOptions, host: &dyn Host, env: &ToolEnv) -> Result<u8, RunError> {
    let dir = options.path.clone().unwrap_or_else(|| PathBuf::from("."));
    let (manifest, _) = load_app(&dir).map_err(RunError::NotRunnable)?;
    check_runnable(&manifest).map_err(RunError::NotRunnable)?;
    let mut ask = ask_terminal;
    let interactive = std::io::IsTerminal::is_terminal(&io::stdin());
    let allowed = decide_grants(
        &manifest,
        options.allow.as_deref(),
        if interactive { Some(&mut ask) } else { None },
    )?;
    let keys = if options.stdin {
        if interactive {
            eprintln!(
                "cs run: --stdin: reading the app's input until its end (Ctrl-D; on Windows Ctrl-Z, Enter)"
            );
        }
        let mut raw = Vec::new();
        io::stdin()
            .lock()
            .take(MAX_STDIN_READ)
            .read_to_end(&mut raw)
            .map_err(|err| RunError::Usage(format!("--stdin: cannot read the input: {err}")))?;
        if raw.len() as u64 == MAX_STDIN_READ {
            return Err(RunError::Usage(format!(
                "--stdin: more than {MAX_STDIN_READ} bytes of input; the guest's serial line holds at most {} the app has not read",
                input::UNREAD_MAX
            )));
        }
        Some(input::keys(&raw).map_err(|why| RunError::Usage(format!("--stdin: {why}")))?)
    } else {
        None
    };

    let (qemu, qemu_version) = guest::find_qemu(host).map_err(RunError::Setup)?;
    let ovmf = guest::find_ovmf(host, env).map_err(RunError::Setup)?;
    let sdk_env = std::env::var_os(crate::sdk::SDK_ENV);
    let sdk = check_sdk(&resolve_sdk(
        options.sdk.as_deref(),
        sdk_env.as_deref(),
        &built_in_sdk(),
    ));
    // The SDK checkout matters only when neither --image nor CLEAN_SLATE_IMAGE names the image.
    let image = if options.image.is_none() && env.image.is_none() {
        let sdk = sdk.map_err(RunError::Setup)?;
        guest::find_image(host, None, env, &sdk)
    } else {
        guest::find_image(host, options.image.as_deref(), env, Path::new("."))
    }
    .map_err(RunError::Setup)?;

    let built = build_app(&dir, !options.debug, host).map_err(RunError::Build)?;
    let elf = fs::read(&built.elf)
        .map_err(|err| RunError::Build(format!("cannot read {}: {err}", built.elf.display())))?;
    let (package, sha256) = package_app(&manifest, &elf).map_err(RunError::NotRunnable)?;
    eprintln!(
        "cs run: packaged {} ({} bytes, sha256 {}); allowing {}",
        manifest.name,
        package.len(),
        &sha256[..16],
        list(&allowed)
    );

    let log_dir = built.target.join("cs-run").join(&manifest.name);
    fs::create_dir_all(&log_dir)
        .map_err(|err| RunError::Setup(format!("cannot create {}: {err}", log_dir.display())))?;
    let log_path = log_dir.join("serial.log");
    let mut log = File::create(&log_path)
        .map_err(|err| RunError::Setup(format!("cannot create {}: {err}", log_path.display())))?;
    eprintln!(
        "cs run: booting {} with {qemu_version} (serial output in {})",
        image.display(),
        log_path.display()
    );

    interrupt::install();
    let mut guest = Guest::new()?;
    eprintln!(
        "cs run: boot files in {} (removed when the run ends)",
        guest.dir.display()
    );
    let boot = Boot {
        manifest: &manifest,
        allowed: &allowed,
        sha256: &sha256,
        package: &package,
        image: &image,
        ovmf: &ovmf,
        qemu: &qemu,
        keys: keys.as_deref(),
    };
    let result = boot.run(options, &mut guest, &mut log);
    let _ = log.flush();
    // QEMU is stopped and reaped, and the boot's files removed, before `cs` says anything more.
    drop(guest);
    interrupt::finished();
    result.map_err(|err| match err {
        RunError::Interrupted => err,
        other => {
            eprintln!("cs run: serial output: {}", log_path.display());
            other
        }
    })
}

/// What one boot needs, once everything is built and found.
struct Boot<'a> {
    manifest: &'a AppManifest,
    allowed: &'a [String],
    sha256: &'a str,
    package: &'a [u8],
    image: &'a Path,
    ovmf: &'a guest::Ovmf,
    qemu: &'a str,
    /// What `--stdin` types once the app has started.
    keys: Option<&'a [u8]>,
}

impl Boot<'_> {
    /// Lays out the files in `guest`, starts QEMU, and follows the guest to the app's end.
    fn run(&self, options: &RunOptions, guest: &mut Guest, log: &mut File) -> Result<u8, RunError> {
        let mut launch = prepare(
            guest,
            self.image,
            self.ovmf,
            &self.manifest.name,
            self.package,
        )?;
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .map_err(|err| RunError::Setup(format!("serial socket: {err}")))?;
        launch.serial_port = listener
            .local_addr()
            .map_err(|err| RunError::Setup(format!("serial socket: {err}")))?
            .port();
        start_qemu(self.qemu, &launch, guest)?;
        let stream = accept_serial(&listener, guest)?;
        let mut typing = stream
            .try_clone()
            .map_err(|err| RunError::Setup(format!("serial socket: {err}")))?;
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || read_serial(stream, tx));
        follow(
            self.manifest,
            self.allowed,
            self.sha256,
            options,
            guest,
            Wire {
                rx: &rx,
                typing: &mut typing,
                log,
                keys: self.keys,
            },
        )
    }
}

fn read_serial(mut stream: TcpStream, tx: mpsc::Sender<Serial>) {
    let mut buffer = [0u8; 4096];
    loop {
        match stream.read(&mut buffer) {
            Ok(0) | Err(_) => {
                let _ = tx.send(Serial::Closed);
                return;
            }
            Ok(count) => {
                if tx.send(Serial::Bytes(buffer[..count].to_vec())).is_err() {
                    return;
                }
            }
        }
    }
}

/// Types `line` and Enter into the serial shell.
fn type_line(typing: &mut TcpStream, line: &str) -> Result<(), RunError> {
    typing
        .write_all(format!("{line}\r").as_bytes())
        .and_then(|()| typing.flush())
        .map_err(|err| RunError::GuestFailed(format!("typing into the serial console: {err}")))
}

/// COM1: what the reader thread received, the socket to type into, the serial log, and what to
/// type for the app once it has started.
struct Wire<'a> {
    rx: &'a mpsc::Receiver<Serial>,
    typing: &'a mut TcpStream,
    log: &'a mut File,
    keys: Option<&'a [u8]>,
}

/// Follows the boot, the install and the app until the shell is back or something fails.
fn follow(
    manifest: &AppManifest,
    allowed: &[String],
    sha256: &str,
    options: &RunOptions,
    guest: &mut Guest,
    wire: Wire<'_>,
) -> Result<u8, RunError> {
    let Wire {
        rx,
        typing,
        log,
        keys,
    } = wire;
    let name = &manifest.name;
    let mut watch = Watch::new(name);
    let mut step = Step::Boot;
    let mut deadline = Some(Instant::now() + options.boot_timeout);
    let mut partial: Vec<u8> = Vec::new();
    let stdout = io::stdout();
    loop {
        if interrupt::interrupted() {
            return Err(RunError::Interrupted);
        }
        let closed = match rx.recv_timeout(TICK) {
            Ok(Serial::Bytes(bytes)) => {
                let _ = log.write_all(&bytes);
                partial.extend_from_slice(&bytes);
                false
            }
            Ok(Serial::Closed) | Err(mpsc::RecvTimeoutError::Disconnected) => true,
            Err(mpsc::RecvTimeoutError::Timeout) => false,
        };
        while let Some(end) = partial.iter().position(|&byte| byte == b'\n') {
            let line: Vec<u8> = partial.drain(..=end).collect();
            let line = String::from_utf8_lossy(&line);
            for event in watch.line(&line) {
                match event {
                    Event::ShellReady { pid } => {
                        eprintln!("cs run: the serial shell is ready (pid {pid}); installing");
                        type_line(typing, &install_line(name, &allowed_word(allowed), sha256))?;
                        step = Step::Install;
                        deadline = Some(Instant::now() + INSTALL_TIMEOUT);
                    }
                    Event::ShellWithoutHome { pid } => {
                        return Err(RunError::NoBoot(format!(
                            "the serial shell (pid {pid}) has no home directory, so the storage service did not come up"
                        )));
                    }
                    Event::Installed => {
                        eprintln!("cs run: installed {name}; starting it");
                        type_line(typing, &run_line(name))?;
                        step = Step::Start;
                        deadline = Some(Instant::now() + START_TIMEOUT);
                    }
                    Event::InstallFailed { status, said } => {
                        let said = if said.is_empty() {
                            format!("app install ended with status {status}")
                        } else {
                            said.join("; ")
                        };
                        return Err(RunError::Install(said));
                    }
                    Event::AppStarted { pid } => {
                        eprintln!("cs run: {name} is running as pid {pid}");
                        if let Some(keys) = keys {
                            typing
                                .write_all(keys)
                                .and_then(|()| typing.flush())
                                .map_err(|err| {
                                    RunError::GuestFailed(format!(
                                        "typing the input into the serial console: {err}"
                                    ))
                                })?;
                            eprintln!("cs run: typed the input ({} keys) and its end", keys.len());
                        }
                        step = Step::App;
                        deadline = options.timeout.map(|timeout| Instant::now() + timeout);
                    }
                    Event::AppLine(text) => {
                        let mut out = stdout.lock();
                        let _ = writeln!(out, "{text}");
                        let _ = out.flush();
                    }
                    Event::AppEnded(status) => {
                        eprintln!("cs run: {name} ended: {status:?}");
                    }
                    Event::RunDone { status } => {
                        return match watch.outcome(status) {
                            Outcome::Ran(code) => Ok(code),
                            Outcome::GrantRefused(detail) => Err(RunError::GrantRefused(
                                grant_refused(manifest, allowed, &detail),
                            )),
                            Outcome::StartRefused(detail) => {
                                Err(RunError::StartRefused(format!("{name}: {detail}")))
                            }
                            Outcome::NotStarted(said) if said.is_empty() => {
                                Err(RunError::NotStarted(format!(
                                    "the shell ran its own `{name}` command instead (a shell command has the app's name); rename the app in [package.metadata.clean-slate] name"
                                )))
                            }
                            Outcome::NotStarted(said) => {
                                Err(RunError::NotStarted(said.join("; ")))
                            }
                        };
                    }
                    Event::GuestFailed(line) if step == Step::Boot => {
                        return Err(RunError::NoBoot(line));
                    }
                    Event::GuestFailed(line) => return Err(RunError::GuestFailed(line)),
                }
            }
        }
        if closed {
            let exit = guest
                .qemu_exit()
                .unwrap_or_else(|| "QEMU closed the serial port".to_owned());
            return Err(match step {
                Step::Boot => RunError::NoBoot(exit),
                _ => RunError::GuestFailed(exit),
            });
        }
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return Err(match step {
                Step::Boot => RunError::NoBoot(format!(
                    "no serial shell after {} s; is the image the default image (cargo xtask build in the SDK checkout)? A slow host can pass --boot-timeout <secs>",
                    options.boot_timeout.as_secs()
                )),
                Step::Install => RunError::Install(format!(
                    "no answer to app install after {} s",
                    INSTALL_TIMEOUT.as_secs()
                )),
                Step::Start => RunError::TimedOut(format!(
                    "the shell neither started {name} nor said why within {} s",
                    START_TIMEOUT.as_secs()
                )),
                Step::App => RunError::TimedOut(format!(
                    "{name} was still running after --timeout {} s; QEMU stopped",
                    options.timeout.map_or(0, |timeout| timeout.as_secs())
                )),
            });
        }
    }
}

/// `--allow`'s word in the typed install line.
fn allowed_word(allowed: &[String]) -> String {
    if allowed.is_empty() {
        "none".to_owned()
    } else {
        allowed.join(",")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(grants: &[&str]) -> AppManifest {
        AppManifest {
            package: "demo".into(),
            name: "demo".into(),
            version: "0.1.0".into(),
            grants: grants.iter().map(|g| (*g).to_owned()).collect(),
            heap_pages: 0,
            window: false,
        }
    }

    fn strings(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn allow_names_only_what_the_app_asks_for() {
        let app = manifest(&["Console", "NetworkClient"]);
        assert_eq!(decide_grants(&app, Some("none"), None), Ok(Vec::new()));
        assert_eq!(
            decide_grants(&app, Some("NetworkClient,Console,Console"), None),
            Ok(strings(&["Console", "NetworkClient"]))
        );
        assert_eq!(
            decide_grants(&app, Some("Console"), None),
            Ok(strings(&["Console"]))
        );
        assert_eq!(
            decide_grants(&app, Some("Spawn"), None),
            Err(RunError::Usage(
                "--allow: demo does not ask for Spawn; it asks for Console, NetworkClient".into()
            ))
        );
        assert!(matches!(
            decide_grants(&app, Some("all"), None),
            Err(RunError::Usage(message)) if message.starts_with("--allow: no grant named `all`")
        ));
    }

    #[test]
    fn without_allow_the_person_decides_or_nothing_runs() {
        let app = manifest(&["Console"]);
        assert_eq!(decide_grants(&manifest(&[]), None, None), Ok(Vec::new()));
        assert_eq!(
            decide_grants(&app, None, None),
            Err(RunError::GrantNotAllowed(
                "demo asks for Console; pass --allow Console to allow it for this run (or --allow none to see the guest refuse it)".into()
            ))
        );
        let mut asked = String::new();
        let mut yes = |question: &str| {
            asked = question.to_owned();
            Ok(true)
        };
        assert_eq!(
            decide_grants(&app, None, Some(&mut yes)),
            Ok(strings(&["Console"]))
        );
        assert_eq!(asked, "demo asks for Console. Allow for this run? [y/N] ");
        let mut no = |_: &str| Ok(false);
        let err = decide_grants(&app, None, Some(&mut no)).unwrap_err();
        assert!(
            err.to_string()
                .starts_with("grant not allowed: not run: demo cannot start without the grants it asks for (Console)"),
            "{err}"
        );
    }

    #[test]
    fn each_failure_reads_differently_and_exits_125() {
        let errors = [
            RunError::Build("step 1 of 2 (cargo build of demo) failed".into()),
            RunError::GrantRefused("x".into()),
            RunError::NoBoot("no serial shell after 120 s".into()),
        ];
        let shown: Vec<String> = errors.iter().map(ToString::to_string).collect();
        assert_eq!(
            shown,
            [
                "build failed: step 1 of 2 (cargo build of demo) failed",
                "grant refused: x",
                "the guest did not boot: no serial shell after 120 s",
            ]
        );
        assert!(errors.iter().all(|err| err.exit_code() == FAILURE));
        assert_eq!(RunError::Interrupted.exit_code(), 130);
    }

    #[test]
    fn a_refused_grant_says_what_was_denied() {
        let app = manifest(&["Console", "Spawn"]);
        let message = grant_refused(
            &app,
            &strings(&["Console"]),
            "reason=grant-not-allowed detail=GrantNotAllowed",
        );
        assert_eq!(
            message,
            "demo asks for Console, Spawn and the install denied Spawn, so the kernel refused to start it (reason=grant-not-allowed detail=GrantNotAllowed); allow them with --allow Console,Spawn, or remove what it does not need from [package.metadata.clean-slate] grants"
        );
        let message = grant_refused(
            &manifest(&["ConsoleSession"]),
            &strings(&["ConsoleSession"]),
            "reason=parent-lacks-grant missing=0x4",
        );
        assert!(
            message.starts_with("the kernel refused to start demo with ConsoleSession (reason=parent-lacks-grant missing=0x4)"),
            "{message}"
        );
        assert_eq!(allowed_word(&[]), "none");
        assert_eq!(
            allowed_word(&strings(&["Console", "Spawn"])),
            "Console,Spawn"
        );
    }
}
