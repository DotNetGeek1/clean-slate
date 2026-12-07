//! System and network commands (#391): the clocks, init's launcher rows, the resource
//! snapshot and the native network client.
//!
//! Each command uses only what the shell's manifest row grants. A call the kernel or a service
//! refuses is reported as `nsh: <command>: <reason>` with status 1, never a crash: the shell
//! row may hold some grants and not others (the serial and test rows differ), so every command
//! must be refused cleanly without its grant.
//!
//! - `date`: the wall clock, or `unknown` when this boot has none (#308 fails closed).
//! - `uptime`: the monotonic clock.
//! - `apps`, `start <app>`: init's launcher port (#237), with `Grant::LauncherClient`.
//! - `open <file> [app]` (#459): starts the app (Documents unless named) with one home file
//!   handed to it read only, with `Grant::OpenWith` and `Grant::LauncherClient`. There is no
//!   writable hand-over from the shell yet: Documents cannot save a handed file in place
//!   (#573), so `open -w` is a usage error and the shell never asks for `WRITE`. The shell
//!   stages the file with the kernel through its own home capability
//!   (`runtime::handover::stage`), then asks init for `START_WITH`; the app gets that one
//!   file and nothing else of home. An app that is already running gets nothing.
//! - `ps`, `mem`: the resource snapshot (#379), with `Grant::SystemObserver`; without it `ps`
//!   shows the shell's own row only.
//! - `resolve`, `fetch`, `listen`: the network service (#353, #359), with
//!   `Grant::NativeNetworkClient` and what the row's network policy allows.
//!
//! - `shutdown`, `reboot`: init's system stop (#373) and then power off or reset (#375), over
//!   the launcher port, with `Grant::LauncherPower` on top of `Grant::LauncherClient`. Init
//!   stops this shell along with every other service, so its answer is the last thing it
//!   prints.
//!
//! Output is gathered while a line runs (see [`crate::session`]), so `listen` prints its
//! "listening" line together with what arrived, once the connection ends.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use clean_slate_native_abi::launcher::{
    AppEntry, AppState, LauncherEvent, StartResult, StopAction, StopResult,
};
use clean_slate_native_abi::resources::{Personality, ProcessRow, ProcessRunState};
use clean_slate_native_abi::status::{
    Status as NativeStatus, STATUS_EACCES, STATUS_EADDRINUSE, STATUS_ECONNREFUSED,
    STATUS_ECONNRESET, STATUS_EHOSTUNREACH, STATUS_EINVAL, STATUS_ENODATA, STATUS_ENOENT,
    STATUS_ENOSYS,
};
use clean_slate_runtime::launcher::Launcher;
use clean_slate_runtime::net::{self, NetAddr, TcpListener, TcpStream, NET_MAX_HOSTNAME_BYTES};
use clean_slate_runtime::port::{self, Deadline, Wait};
use clean_slate_runtime::{clock, resources, Error, Syscalls};

use crate::shell::{Command, Context, Status, STATUS_USAGE};

/// How long a network step (resolve, connect, a read) may take before the command gives up.
pub const NET_TIMEOUT_NS: u64 = 10_000_000_000;
/// How long `listen` waits for a connection unless told otherwise.
pub const LISTEN_DEFAULT_SECONDS: u64 = 60;
/// How long the launcher may take to answer.
pub const LAUNCHER_TIMEOUT_NS: u64 = 5_000_000_000;
/// The most of a response `fetch` keeps, head included, and the most `listen` prints.
pub const BODY_MAX: usize = 16 * 1024;
/// Bytes in a page, for `ps` and `mem`.
const PAGE_BYTES: u64 = 4096;

pub static SYSTEM: &[Command] = &[
    Command {
        name: "date",
        usage: "",
        summary: "print the UTC date and time, or unknown",
        run: date,
    },
    Command {
        name: "uptime",
        usage: "",
        summary: "print the time since boot",
        run: uptime,
    },
    Command {
        name: "apps",
        usage: "",
        summary: "list the apps init can start, and their state",
        run: apps,
    },
    Command {
        name: "start",
        usage: "APP",
        summary: "ask init to start an app",
        run: start,
    },
    Command {
        name: "open",
        usage: "FILE [APP]",
        summary: "start an app (documents if none is named) with one file handed to it, read only",
        run: open,
    },
    Command {
        name: "shutdown",
        usage: "",
        summary: "stop every service, then power the machine off",
        run: shutdown,
    },
    Command {
        name: "reboot",
        usage: "",
        summary: "stop every service, then restart the machine",
        run: reboot,
    },
    Command {
        name: "ps",
        usage: "",
        summary: "list the processes, their CPU time and memory",
        run: ps,
    },
    Command {
        name: "mem",
        usage: "",
        summary: "print the memory the processes hold",
        run: mem,
    },
    Command {
        name: "resolve",
        usage: "NAME",
        summary: "look a host name up",
        run: resolve,
    },
    Command {
        name: "fetch",
        usage: "http://HOST[:PORT]/PATH",
        summary: "HTTP GET a URL and print the body",
        run: fetch,
    },
    Command {
        name: "listen",
        usage: "PORT [SECONDS]",
        summary: "accept one TCP connection and print what it sends",
        run: listen,
    },
];

/// A runtime error as a few words.
pub fn describe(error: Error) -> String {
    match error {
        Error::Gone => "the service went away".into(),
        Error::TimedOut => "timed out".into(),
        Error::WouldBlock => "busy, try again".into(),
        Error::Failed(STATUS_EACCES) => "not permitted".into(),
        Error::Failed(STATUS_ENOENT) => "not found".into(),
        Error::Failed(STATUS_ENOSYS) => "not supported".into(),
        Error::Failed(STATUS_EINVAL) => "invalid request".into(),
        Error::Failed(STATUS_ECONNREFUSED) => "connection refused".into(),
        Error::Failed(STATUS_ECONNRESET) => "connection reset".into(),
        Error::Failed(STATUS_EHOSTUNREACH) => "host unreachable".into(),
        Error::Failed(STATUS_EADDRINUSE) => "port in use".into(),
        Error::Failed(STATUS_ENODATA) => "no data".into(),
        Error::Failed(status) => match NativeStatus::from_raw(status) {
            Some(status) => status.message().into(),
            None => format!("failed (status {:#x})", status),
        },
    }
}

fn fail(cx: &mut Context<'_>, name: &str, message: &str) -> Status {
    cx.error(name, message);
    1
}

fn usage(cx: &mut Context<'_>, name: &str, message: &str) -> Status {
    cx.error(name, message);
    STATUS_USAGE
}

/// `args` must be exactly the command name plus `count` operands.
fn operands<'a>(
    cx: &mut Context<'_>,
    args: &'a [String],
    min: usize,
    max: usize,
) -> Option<&'a [String]> {
    let operands = &args[1..];
    if operands.len() < min || operands.len() > max {
        let command = cx.state.commands.find(&args[0]);
        let synopsis = command.map_or("", |command| command.usage);
        cx.error(&args[0], &format!("usage: {} {synopsis}", args[0]));
        return None;
    }
    Some(operands)
}

fn deadline_after<S: Syscalls>(sys: &mut S, delay_ns: u64) -> Result<Deadline, Error> {
    Ok(Deadline::after(port::now(sys)?, delay_ns))
}

// --- time ---------------------------------------------------------------------------------

/// `2026-11-28 16:01:35 UTC`.
pub fn format_civil(time: clock::CivilTime) -> String {
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
        time.year, time.month, time.day, time.hour, time.minute, time.second
    )
}

/// `3d 04:05:06`, or `04:05:06` under a day.
pub fn format_duration(ns: u64) -> String {
    let seconds = ns / 1_000_000_000;
    let (days, rest) = (seconds / 86_400, seconds % 86_400);
    let clock = format!(
        "{:02}:{:02}:{:02}",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    );
    if days > 0 {
        format!("{days}d {clock}")
    } else {
        clock
    }
}

fn date(cx: &mut Context<'_>, args: &[String]) -> Status {
    if operands(cx, args, 0, 0).is_none() {
        return STATUS_USAGE;
    }
    match clock::wall(&mut cx.sys()) {
        Ok(Some(time)) => {
            cx.out
                .write_str(&format!("{}\n", format_civil(time.civil())));
            0
        }
        // Fail closed (#308): no trusted wall clock, so no guess.
        Ok(None) => {
            cx.out.write_str("unknown\n");
            1
        }
        Err(error) => fail(cx, "date", &describe(error)),
    }
}

fn uptime(cx: &mut Context<'_>, args: &[String]) -> Status {
    if operands(cx, args, 0, 0).is_none() {
        return STATUS_USAGE;
    }
    match clock::monotonic(&mut cx.sys()) {
        Ok(ns) => {
            cx.out.write_str(&format!("up {}\n", format_duration(ns)));
            0
        }
        Err(error) => fail(cx, "uptime", &describe(error)),
    }
}

// --- apps ---------------------------------------------------------------------------------

pub const fn app_state_name(state: AppState) -> &'static str {
    match state {
        AppState::Idle => "idle",
        AppState::Starting => "starting",
        AppState::Running => "running",
        AppState::Restarting => "restarting",
        AppState::Down => "down",
    }
}

/// Lists the rows over `launcher`, which is already connected: the entries until the end.
/// `Changed` events that arrive meanwhile are skipped; the list has the newest state.
pub fn list_apps<S: Syscalls>(
    sys: &mut S,
    launcher: Launcher,
    deadline: Deadline,
) -> Result<Vec<AppEntry>, Error> {
    launcher.request_list(sys)?;
    let mut entries = Vec::new();
    loop {
        match launcher.next_event(sys, Wait::Until(deadline))? {
            LauncherEvent::Entry(entry) => entries.push(entry),
            LauncherEvent::ListEnd { .. } => return Ok(entries),
            _ => {}
        }
    }
}

/// Asks init over `launcher` to start `name` and waits for its answer.
pub fn start_app<S: Syscalls>(
    sys: &mut S,
    launcher: Launcher,
    name: &str,
    deadline: Deadline,
) -> Result<StartResult, Error> {
    launcher.request_start(sys, name)?;
    loop {
        if let LauncherEvent::StartResult { result, .. } =
            launcher.next_event(sys, Wait::Until(deadline))?
        {
            return Ok(result);
        }
    }
}

/// Asks init over `launcher` to stop the system and then do `action`, and waits for its
/// answer (#375).
pub fn stop_system<S: Syscalls>(
    sys: &mut S,
    launcher: Launcher,
    action: StopAction,
    deadline: Deadline,
) -> Result<StopResult, Error> {
    launcher.request_system_stop(sys, action)?;
    loop {
        if let LauncherEvent::StopResult(result) =
            launcher.next_event(sys, Wait::Until(deadline))?
        {
            return Ok(result);
        }
    }
}

pub fn format_apps(entries: &[AppEntry]) -> String {
    let mut text = format!("{:<16} {:<10} {:>5} {:>4}\n", "APP", "STATE", "PID", "GEN");
    for entry in entries {
        let pid = if entry.pid == 0 {
            String::from("-")
        } else {
            format!("{}", entry.pid)
        };
        text.push_str(&format!(
            "{:<16} {:<10} {:>5} {:>4}\n",
            entry.name.as_str(),
            app_state_name(entry.state),
            pid,
            entry.generation
        ));
    }
    text
}

/// Connects to the launcher, runs `body` and closes the connection, so the shell never holds
/// one of init's few launcher slots between commands.
fn with_launcher<T>(
    cx: &mut Context<'_>,
    body: impl FnOnce(&mut crate::shell::Sys<'_>, Launcher, Deadline) -> Result<T, Error>,
) -> Result<T, Error> {
    let mut sys = cx.sys();
    let launcher = Launcher::connect(&mut sys)?;
    let result = deadline_after(&mut sys, LAUNCHER_TIMEOUT_NS)
        .and_then(|deadline| body(&mut sys, launcher, deadline));
    let _ = launcher.connection().close(&mut sys, 0);
    result
}

fn apps(cx: &mut Context<'_>, args: &[String]) -> Status {
    if operands(cx, args, 0, 0).is_none() {
        return STATUS_USAGE;
    }
    match with_launcher(cx, |sys, launcher, deadline| {
        list_apps(sys, launcher, deadline)
    }) {
        Ok(entries) => {
            cx.out.write_str(&format_apps(&entries));
            0
        }
        Err(error) => fail(cx, "apps", &launcher_error(error)),
    }
}

fn launcher_error(error: Error) -> String {
    match error {
        Error::Failed(STATUS_EACCES | STATUS_EINVAL | STATUS_ENOENT) => {
            "not permitted (this shell has no launcher grant)".into()
        }
        other => describe(other),
    }
}

fn start(cx: &mut Context<'_>, args: &[String]) -> Status {
    let Some(operands) = operands(cx, args, 1, 1) else {
        return STATUS_USAGE;
    };
    let name = operands[0].clone();
    match with_launcher(cx, |sys, launcher, deadline| {
        start_app(sys, launcher, &name, deadline)
    }) {
        Ok(StartResult::Started) => {
            cx.out.write_str(&format!("started {name}\n"));
            0
        }
        Ok(StartResult::AlreadyRunning) => {
            cx.out.write_str(&format!("{name} is already running\n"));
            0
        }
        Ok(StartResult::UnknownName) => fail(cx, "start", &format!("no app {name}")),
        Ok(StartResult::Busy) => fail(cx, "start", &format!("{name} is busy, try again")),
        Ok(StartResult::Refused) => fail(cx, "start", &format!("init refused to start {name}")),
        Ok(StartResult::HandOverRefused) => {
            fail(cx, "start", &format!("init refused to start {name}"))
        }
        Err(Error::Failed(STATUS_EINVAL)) if !valid_app_name(&name) => {
            usage(cx, "start", &format!("not an app name: {name}"))
        }
        Err(error) => fail(cx, "start", &launcher_error(error)),
    }
}

/// The app `open` starts when none is named (#459).
pub const OPEN_DEFAULT_APP: &str = "documents";

/// How `open` went once the launcher answered.
enum Opened {
    /// No listed app has the name.
    NoApp,
    /// The kernel would not stage the file.
    NotStaged(Error),
    /// Init's answer to the start.
    Started(StartResult),
}

/// Stages `name` in `folder` for `app`, read only, then asks init over `launcher` to start
/// `app` with it attached, and waits for the answer (#459).
pub fn open_with<S: Syscalls>(
    sys: &mut S,
    launcher: Launcher,
    file: (clean_slate_runtime::storage::Folder, &str),
    app: &str,
    deadline: Deadline,
) -> Result<Result<StartResult, Option<Error>>, Error> {
    let entries = list_apps(sys, launcher, deadline)?;
    let Some(entry) = entries.iter().find(|entry| entry.name.as_str() == app) else {
        return Ok(Err(None));
    };
    let (folder, name) = file;
    if let Err(error) = clean_slate_runtime::handover::stage(
        sys,
        folder,
        folder.id(),
        name.as_bytes(),
        entry.service,
        clean_slate_runtime::handover::HandOverMode::Read,
    ) {
        return Ok(Err(Some(error)));
    }
    launcher.request_start_with(sys, app)?;
    loop {
        if let LauncherEvent::StartResult { result, .. } =
            launcher.next_event(sys, Wait::Until(deadline))?
        {
            return Ok(Ok(result));
        }
    }
}

fn open(cx: &mut Context<'_>, args: &[String]) -> Status {
    if args.get(1).is_some_and(|arg| arg == "-w") {
        return usage(
            cx,
            "open",
            "-w: documents cannot save a handed file in place yet; open hands it read only",
        );
    }
    let rest = &args[1..];
    if rest.is_empty() || rest.len() > 2 {
        return usage(cx, "open", "usage: open FILE [APP]");
    }
    let path = rest[0].clone();
    let app = rest
        .get(1)
        .cloned()
        .unwrap_or_else(|| OPEN_DEFAULT_APP.into());
    if !valid_app_name(&app) {
        return usage(cx, "open", &format!("not an app name: {app}"));
    }
    let Some(home) = cx.state.home else {
        return fail(
            cx,
            "open",
            "no home directory (the shell was started without one)",
        );
    };
    let resolved = crate::files::resolve(home, &mut cx.sys(), &path)
        .map(|(folder, name)| (folder, String::from(name)));
    let (folder, name) = match resolved {
        Ok(resolved) => resolved,
        Err(message) => return fail(cx, "open", &format!("{path}: {message}")),
    };
    let answer = with_launcher(cx, |sys, launcher, deadline| {
        open_with(sys, launcher, (folder, &name), &app, deadline)
    });
    let opened = match answer {
        Ok(Ok(result)) => Opened::Started(result),
        Ok(Err(None)) => Opened::NoApp,
        Ok(Err(Some(error))) => Opened::NotStaged(error),
        Err(error) => return fail(cx, "open", &launcher_error(error)),
    };
    match opened {
        Opened::Started(StartResult::Started) => {
            cx.out.write_str(&format!(
                "opened {path} in {app} (read only)
"
            ));
            0
        }
        Opened::Started(StartResult::AlreadyRunning) => fail(
            cx,
            "open",
            &format!("{app} is already running; close it, then open {path} again"),
        ),
        Opened::Started(StartResult::HandOverRefused) => {
            fail(cx, "open", &format!("{app} was not handed {path}"))
        }
        Opened::Started(StartResult::UnknownName) | Opened::NoApp => {
            fail(cx, "open", &format!("no app {app}"))
        }
        Opened::Started(StartResult::Busy) => {
            fail(cx, "open", &format!("{app} is busy, try again"))
        }
        Opened::Started(StartResult::Refused) => {
            fail(cx, "open", &format!("init refused to start {app}"))
        }
        Opened::NotStaged(Error::Failed(STATUS_EACCES)) => fail(
            cx,
            "open",
            "not permitted (this shell cannot hand files over)",
        ),
        Opened::NotStaged(Error::Failed(STATUS_EINVAL)) => {
            fail(cx, "open", &format!("{app} cannot be handed a file"))
        }
        Opened::NotStaged(error) => fail(
            cx,
            "open",
            &format!("{path}: {}", crate::files::describe(error)),
        ),
    }
}

fn shutdown(cx: &mut Context<'_>, args: &[String]) -> Status {
    power(cx, args, "shutdown", StopAction::PowerOff)
}

fn reboot(cx: &mut Context<'_>, args: &[String]) -> Status {
    power(cx, args, "reboot", StopAction::Restart)
}

fn power(cx: &mut Context<'_>, args: &[String], name: &str, action: StopAction) -> Status {
    if operands(cx, args, 0, 0).is_none() {
        return STATUS_USAGE;
    }
    match with_launcher(cx, |sys, launcher, deadline| {
        stop_system(sys, launcher, action, deadline)
    }) {
        Ok(result) => match stop_answer(action, result) {
            Ok(line) => {
                cx.out.write_str(line);
                0
            }
            Err(message) => fail(cx, name, message),
        },
        Err(error) => fail(cx, name, &launcher_error(error)),
    }
}

/// What `shutdown` or `reboot` says for init's answer: `Ok` the line it prints, `Err` why it
/// failed.
pub const fn stop_answer(
    action: StopAction,
    result: StopResult,
) -> Result<&'static str, &'static str> {
    match (result, action) {
        (StopResult::Accepted, StopAction::Restart) => {
            Ok("stopping every service, then restarting\n")
        }
        (StopResult::Accepted, StopAction::PowerOff) => {
            Ok("stopping every service, then powering off\n")
        }
        (StopResult::Accepted, StopAction::Stay) => Ok("stopping every service\n"),
        (StopResult::AlreadyStopping, _) => Ok("the system is already stopping\n"),
        (StopResult::Refused, _) => Err("not permitted (this shell has no power grant)"),
    }
}

fn valid_app_name(name: &str) -> bool {
    clean_slate_native_abi::launcher::AppName::new(name.as_bytes()).is_some()
}

// --- processes ----------------------------------------------------------------------------

pub const fn run_state_name(state: ProcessRunState) -> &'static str {
    match state {
        ProcessRunState::Starting => "start",
        ProcessRunState::Running => "run",
        ProcessRunState::Exiting => "exit",
        ProcessRunState::Faulted => "fault",
        ProcessRunState::Exited => "done",
    }
}

fn kib(pages: u64) -> u64 {
    pages.saturating_mul(PAGE_BYTES) / 1024
}

pub fn format_processes<'a>(rows: impl Iterator<Item = ProcessRow> + 'a) -> String {
    let mut text = format!(
        "{:>5} {:<5} {:<6} {:>10} {:>8} {:>8} NAME\n",
        "PID", "STATE", "KIND", "CPU-MS", "MEM-KIB", "KERN-KIB"
    );
    for row in rows {
        let kind = match row.personality {
            Personality::Native => "native",
            Personality::Linux => "linux",
        };
        text.push_str(&format!(
            "{:>5} {:<5} {:<6} {:>10} {:>8} {:>8} {}\n",
            row.pid,
            run_state_name(row.state),
            kind,
            row.cpu_ns / 1_000_000,
            kib(row.private_pages.saturating_add(row.shared_pages)),
            kib(row.kernel_pages),
            row.name.as_str()
        ));
    }
    text
}

fn ps(cx: &mut Context<'_>, args: &[String]) -> Status {
    if operands(cx, args, 0, 0).is_none() {
        return STATUS_USAGE;
    }
    match resources::snapshot(&mut cx.sys()) {
        Ok(snapshot) => {
            cx.out.write_str(&format_processes(snapshot.rows()));
            0
        }
        // Without the observer grant the kernel still answers with the caller's own row.
        Err(Error::Failed(STATUS_EACCES)) => match resources::own_usage(&mut cx.sys()) {
            Ok((_, row)) => {
                cx.out.write_str(&format_processes(core::iter::once(row)));
                cx.out
                    .write_str("(this shell's own row only: it has no system observer grant)\n");
                0
            }
            Err(error) => fail(cx, "ps", &describe(error)),
        },
        Err(error) => fail(cx, "ps", &describe(error)),
    }
}

/// The memory totals over `rows`: private, shared and kernel KiB, and the process count.
pub fn memory_totals(rows: impl Iterator<Item = ProcessRow>) -> (u64, u64, u64, usize) {
    rows.fold((0, 0, 0, 0), |(private, shared, kernel, count), row| {
        (
            private + kib(row.private_pages),
            shared + kib(row.shared_pages),
            kernel + kib(row.kernel_pages),
            count + 1,
        )
    })
}

fn mem(cx: &mut Context<'_>, args: &[String]) -> Status {
    if operands(cx, args, 0, 0).is_none() {
        return STATUS_USAGE;
    }
    match resources::snapshot(&mut cx.sys()) {
        Ok(snapshot) => {
            let (private, shared, kernel, count) = memory_totals(snapshot.rows());
            cx.out.write_str(&format!(
                "processes {count}\nprivate {private} KiB\nshared {shared} KiB\nkernel {kernel} KiB\ntotal {} KiB\n",
                private + shared + kernel
            ));
            0
        }
        Err(Error::Failed(STATUS_EACCES)) => fail(
            cx,
            "mem",
            "not permitted (this shell has no system observer grant)",
        ),
        Err(error) => fail(cx, "mem", &describe(error)),
    }
}

// --- network ------------------------------------------------------------------------------

/// `a.b.c.d`.
pub fn format_ip(ip: [u8; 4]) -> String {
    format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
}

/// A dotted-quad IPv4 literal.
pub fn parse_ip(text: &str) -> Option<[u8; 4]> {
    let mut ip = [0u8; 4];
    let mut parts = text.split('.');
    for octet in &mut ip {
        let part = parts.next()?;
        if part.is_empty() || part.len() > 3 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        *octet = part.parse().ok()?;
    }
    parts.next().is_none().then_some(ip)
}

fn net_error(error: Error) -> String {
    match error {
        Error::Failed(STATUS_EACCES) => {
            "not permitted (no network grant, or this shell's policy refuses it)".into()
        }
        // The network service instance went away mid-call (#405); init restarts it.
        Error::Gone => "the network service went away".into(),
        other => describe(other),
    }
}

/// `name` as an address: a literal, or through the resolver.
fn lookup<S: Syscalls>(sys: &mut S, name: &str, deadline: Deadline) -> Result<[u8; 4], Error> {
    match parse_ip(name) {
        Some(ip) => Ok(ip),
        None => net::resolve(sys, name, deadline),
    }
}

fn resolve(cx: &mut Context<'_>, args: &[String]) -> Status {
    let Some(operands) = operands(cx, args, 1, 1) else {
        return STATUS_USAGE;
    };
    let name = &operands[0];
    if name.is_empty() || name.len() > NET_MAX_HOSTNAME_BYTES || !name.is_ascii() {
        return usage(cx, "resolve", &format!("not a host name: {name}"));
    }
    let mut sys = cx.sys();
    let result = deadline_after(&mut sys, NET_TIMEOUT_NS)
        .and_then(|deadline| net::resolve(&mut sys, name, deadline));
    match result {
        Ok(ip) => {
            cx.out.write_str(&format!("{name} {}\n", format_ip(ip)));
            0
        }
        Err(Error::Failed(STATUS_ENOENT)) => fail(cx, "resolve", &format!("{name}: unknown host")),
        Err(error) => fail(cx, "resolve", &net_error(error)),
    }
}

/// An `http://` URL, split.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpUrl {
    pub host: String,
    pub port: u16,
    /// Starts with `/`.
    pub path: String,
}

/// `http://host[:port][/path]`. Only plain HTTP: `fetch` has no TLS.
pub fn parse_url(url: &str) -> Result<HttpUrl, &'static str> {
    let rest = url
        .strip_prefix("http://")
        .ok_or("only http:// URLs (no TLS here)")?;
    let (authority, path) = match rest.find('/') {
        Some(slash) => (&rest[..slash], &rest[slash..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (
            host,
            // Port 0 parses: the shell's network policy refuses it, and audits that (#405).
            port.parse::<u16>().ok().ok_or("bad port")?,
        ),
        None => (authority, 80),
    };
    let host_ok = !host.is_empty()
        && host.len() <= NET_MAX_HOSTNAME_BYTES
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
    if !host_ok {
        return Err("bad host");
    }
    if path.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return Err("bad path");
    }
    Ok(HttpUrl {
        host: host.into(),
        port,
        path: path.into(),
    })
}

/// The request `fetch` sends: HTTP/1.0, so the server ends the body by closing.
pub fn http_request(url: &HttpUrl) -> String {
    let host = if url.port == 80 {
        url.host.clone()
    } else {
        format!("{}:{}", url.host, url.port)
    };
    format!(
        "GET {} HTTP/1.0\r\nHost: {host}\r\nUser-Agent: nsh\r\nConnection: close\r\n\r\n",
        url.path
    )
}

/// A response split into its status code, status line and body.
#[derive(Debug, PartialEq, Eq)]
pub struct HttpResponse<'a> {
    pub code: u16,
    pub status_line: &'a str,
    pub body: &'a [u8],
}

pub fn parse_response(bytes: &[u8]) -> Result<HttpResponse<'_>, &'static str> {
    let end = bytes
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or("no complete response head")?;
    let head = core::str::from_utf8(&bytes[..end]).map_err(|_| "response head is not text")?;
    let status_line = head.split("\r\n").next().unwrap_or("");
    let mut fields = status_line.splitn(3, ' ');
    let version = fields.next().unwrap_or("");
    if !version.starts_with("HTTP/1.") {
        return Err("not an HTTP/1 response");
    }
    let code = fields
        .next()
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or("no status code")?;
    let mut body = &bytes[end + 4..];
    // Trust a Content-Length that is shorter than what arrived; never wait for more.
    for line in head.split("\r\n").skip(1) {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                if let Ok(length) = value.trim().parse::<usize>() {
                    body = &body[..length.min(body.len())];
                }
            }
        }
    }
    Ok(HttpResponse {
        code,
        status_line,
        body,
    })
}

/// Reads until the peer closes, the buffer fills or the deadline passes. Returns the bytes and
/// whether they were cut at [`BODY_MAX`].
fn read_all<S: Syscalls>(
    sys: &mut S,
    stream: &mut TcpStream,
    deadline: Deadline,
) -> Result<(Vec<u8>, bool), Error> {
    let mut bytes = alloc::vec![0u8; BODY_MAX];
    let mut done = 0;
    while done < bytes.len() {
        match stream.read(sys, &mut bytes[done..], deadline) {
            Ok(0) => break,
            Ok(read) => done += read,
            Err(Error::TimedOut) if done > 0 => break,
            Err(error) => return Err(error),
        }
    }
    let full = done == bytes.len();
    bytes.truncate(done);
    Ok((bytes, full))
}

fn fetch(cx: &mut Context<'_>, args: &[String]) -> Status {
    let Some(operands) = operands(cx, args, 1, 1) else {
        return STATUS_USAGE;
    };
    let url = match parse_url(&operands[0]) {
        Ok(url) => url,
        Err(reason) => return usage(cx, "fetch", &format!("{}: {reason}", operands[0])),
    };
    let mut sys = cx.sys();
    let result = (|| {
        let deadline = deadline_after(&mut sys, NET_TIMEOUT_NS)?;
        let ip = lookup(&mut sys, &url.host, deadline).map_err(|error| match error {
            Error::Failed(STATUS_ENOENT) => Fetch::UnknownHost,
            other => Fetch::Net(other),
        })?;
        let mut stream = TcpStream::connect(&mut sys, NetAddr::new(ip, url.port), deadline)?;
        let sent = stream.write_all(&mut sys, http_request(&url).as_bytes(), deadline);
        let read = sent.and_then(|()| read_all(&mut sys, &mut stream, deadline));
        stream.close(&mut sys);
        Ok::<_, Fetch>(read?)
    })();
    let (bytes, cut) = match result {
        Ok(read) => read,
        Err(Fetch::UnknownHost) => {
            return fail(cx, "fetch", &format!("{}: unknown host", url.host))
        }
        Err(Fetch::Net(error)) => return fail(cx, "fetch", &net_error(error)),
    };
    let response = match parse_response(&bytes) {
        Ok(response) => response,
        Err(reason) => return fail(cx, "fetch", reason),
    };
    if !(200..300).contains(&response.code) {
        let line = String::from(response.status_line);
        return fail(cx, "fetch", &line);
    }
    cx.out.write(response.body);
    if cut {
        cx.out
            .write_str(&format!("\nnsh: fetch: cut at {BODY_MAX} bytes\n"));
    }
    0
}

enum Fetch {
    UnknownHost,
    Net(Error),
}

impl From<Error> for Fetch {
    fn from(error: Error) -> Self {
        Self::Net(error)
    }
}

fn listen(cx: &mut Context<'_>, args: &[String]) -> Status {
    let Some(operands) = operands(cx, args, 1, 2) else {
        return STATUS_USAGE;
    };
    let Some(port) = operands[0].parse::<u16>().ok().filter(|port| *port != 0) else {
        return usage(cx, "listen", &format!("bad port {}", operands[0]));
    };
    let seconds = match operands.get(1) {
        None => LISTEN_DEFAULT_SECONDS,
        Some(text) => match text.parse::<u64>() {
            Ok(seconds) if (1..=3600).contains(&seconds) => seconds,
            _ => return usage(cx, "listen", &format!("bad seconds {text} (want 1-3600)")),
        },
    };
    let mut sys = cx.sys();
    let result = (|| {
        let mut listener = TcpListener::bind(&mut sys, port)?;
        let accepted = deadline_after(&mut sys, seconds * 1_000_000_000)
            .and_then(|deadline| listener.accept(&mut sys, deadline));
        listener.close(&mut sys);
        let (mut stream, peer) = accepted?;
        let read = deadline_after(&mut sys, NET_TIMEOUT_NS)
            .and_then(|deadline| read_all(&mut sys, &mut stream, deadline));
        stream.close(&mut sys);
        let (bytes, cut) = read?;
        Ok::<_, Error>((peer, bytes, cut))
    })();
    match result {
        Ok((peer, bytes, cut)) => {
            cx.out.write_str(&format!(
                "listening on port {port}\nconnection from {}:{}\n",
                format_ip(peer.ip),
                peer.port
            ));
            cx.out.write(&bytes);
            if !bytes.is_empty() && !bytes.ends_with(b"\n") {
                cx.out.write_str("\n");
            }
            cx.out.write_str(&format!(
                "closed after {} bytes{}\n",
                bytes.len(),
                if cut { " (cut)" } else { "" }
            ));
            0
        }
        Err(Error::TimedOut) => fail(
            cx,
            "listen",
            &format!("no connection on port {port} within {seconds}s"),
        ),
        Err(error) => fail(cx, "listen", &net_error(error)),
    }
}
