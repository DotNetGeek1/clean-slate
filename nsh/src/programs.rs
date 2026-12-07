//! The shell's programs (#389): a name no builtin has is started from the kernel's program
//! table with syscall 30, in the shell's console session, and the shell waits for it.
//!
//! **Redirection (#401).** A child writes to its own console stream; the shell never hands it
//! anything but [`CHILD_GRANTS`] (or, from the serial shell, [`SERIAL_CHILD_GRANTS`]). For `hello > h1` the shell asks the console service to
//! capture the session's other writers before it starts the child (`CAPTURE` on its own
//! stream), reads what the child writes while waiting for it to end, then ends the capture and
//! reads the rest. The port keeps requests in order across connections, so nothing the child
//! wrote before it ended is missed or shown on the terminal.

use alloc::format;
use alloc::string::String;

use clean_slate_native_abi::console::CONSOLE_FRAME_PAYLOAD;
use clean_slate_native_abi::spawn::{ChildStatus, SpawnGrants};
use clean_slate_native_abi::status::STATUS_EACCES;
use clean_slate_runtime::console::{Captured, ConsoleStream};
use clean_slate_runtime::port::{Wait, WorkSet};
use clean_slate_runtime::process::{self, Child};
use clean_slate_runtime::{Error, Syscalls};

use crate::shell::{Output, Programs, Status};

/// The work-set bit the shell waits for its child on.
pub const CHILD_BIT: u32 = 0;
/// The work-set bit the shell's console stream sets while a redirected child runs (#401).
pub const CONSOLE_BIT: u32 = 1;
/// A work-set bit nothing binds: a builtin's sleep (#644, [`Programs::work_set`]) waits on it.
pub const IDLE_BIT: u32 = 31;
const _: () = assert!(IDLE_BIT != CHILD_BIT && IDLE_BIT != CONSOLE_BIT && IDLE_BIT < 32);
/// `$?` when a program could not be started (refused, or no room for it).
pub const STATUS_CANNOT_RUN: Status = 126;
/// `$?` of a stopped program: `128 + 15`, as for a terminated one elsewhere.
pub const STATUS_STOPPED: Status = 143;

/// What a child of a session shell (the terminal's) gets: the shell's console session, so its
/// output and input are the terminal's.
pub const CHILD_GRANTS: SpawnGrants = SpawnGrants::CONSOLE_SESSION;
/// What a child of the serial shell gets (#392): the kernel console line, as the shell's row
/// holds it. That shell is a console client, not a session, so it has no session to share, and
/// it has no console stream to capture a child's output through: `name > file` is refused there.
pub const SERIAL_CHILD_GRANTS: SpawnGrants = SpawnGrants::CONSOLE;
/// #448: what the terminal's shell names for an installed app: every grant its row holds that a
/// program can be given. The kernel gives an installed app its manifest's grants only within
/// what the START names, so the shell names all it may pass on, as an app got before. A
/// program-table program (its name is reserved) still gets [`CHILD_GRANTS`] only.
pub const PACKAGE_GRANTS: SpawnGrants = SpawnGrants::CONSOLE
    .union(SpawnGrants::CONSOLE_SESSION)
    .union(SpawnGrants::NETWORK_CLIENT)
    .union(SpawnGrants::SPAWN);
/// [`PACKAGE_GRANTS`] for the serial shell, whose row holds a plain console stream.
pub const SERIAL_PACKAGE_GRANTS: SpawnGrants = SpawnGrants::CONSOLE
    .union(SpawnGrants::CONSOLE_CLIENT)
    .union(SpawnGrants::NETWORK_CLIENT)
    .union(SpawnGrants::SPAWN);

/// `$?` of an ended child: its exit code's low byte, or `128 + vector` (at most 255) for a
/// fault.
pub const fn status_of(status: ChildStatus) -> Status {
    match status {
        ChildStatus::Running => 0,
        ChildStatus::Exited(code) => (code & 0xff) as Status,
        ChildStatus::Faulted(vector) => {
            let status = 128 + vector as u16;
            if status > 255 {
                255
            } else {
                status as Status
            }
        }
        ChildStatus::Stopped => STATUS_STOPPED,
    }
}

/// Starts programs through `sys` and waits for each on one work set, made on first use.
/// With the shell's console stream, it can also redirect a program's output (#401).
pub struct SpawnPrograms<S: Syscalls> {
    pub sys: S,
    work_set: Option<WorkSet>,
    console: Option<ConsoleStream>,
    /// The console stream's events are bound to [`CONSOLE_BIT`].
    console_bound: bool,
    grants: SpawnGrants,
    /// What an installed app's START names (#448).
    package_grants: SpawnGrants,
}

impl<S: Syscalls> SpawnPrograms<S> {
    pub const fn new(sys: S) -> Self {
        Self {
            sys,
            work_set: None,
            console: None,
            console_bound: false,
            grants: CHILD_GRANTS,
            package_grants: PACKAGE_GRANTS,
        }
    }

    /// Children get `grants` instead of [`CHILD_GRANTS`]; they must be the shell's own.
    pub const fn with_grants(mut self, grants: SpawnGrants) -> Self {
        self.grants = grants;
        self
    }

    /// An installed app's START names `grants` instead of [`PACKAGE_GRANTS`] (#448).
    pub const fn with_package_grants(mut self, grants: SpawnGrants) -> Self {
        self.package_grants = grants;
        self
    }

    /// The grants a START of `name` names: a reserved name (every program-table name is one)
    /// gets the child grants, any other can only be an installed app.
    fn grants_for(&self, name: &str) -> SpawnGrants {
        if clean_slate_native_abi::apps::reserved_app_name(name.as_bytes()) {
            self.grants
        } else {
            self.package_grants
        }
    }

    /// The shell's console stream, through which `>` captures a program's output.
    pub const fn with_console(mut self, console: ConsoleStream) -> Self {
        self.console = Some(console);
        self
    }

    fn work_set(&mut self) -> Result<WorkSet, Error> {
        if let Some(work_set) = self.work_set {
            return Ok(work_set);
        }
        let work_set = WorkSet::create(&mut self.sys)?;
        self.work_set = Some(work_set);
        Ok(work_set)
    }
}

fn cannot_run(err: &mut dyn Output, name: &str, why: &str) -> Option<Status> {
    err.write_str(&format!("nsh: {name}: {why}\n"));
    Some(STATUS_CANNOT_RUN)
}

/// Why a program was not started, or `None` when there is no such program.
fn spawn_refused(error: &Error) -> Option<&'static str> {
    match error {
        error if process::is_no_such_program(error) => None,
        Error::Failed(STATUS_EACCES) => Some("permission denied"),
        Error::WouldBlock => Some("too many programs running"),
        _ => Some("cannot start"),
    }
}

/// Where a redirected child's capture stands. Exactly one answer comes for each
/// `READ_CAPTURED`, and the shell takes it, so nothing is left on its stream for the session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Capture {
    /// Running, with a `READ_CAPTURED` outstanding.
    Reading,
    /// Running, with no read outstanding.
    Idle,
    /// The service said it is over; `lost` when it had to drop some output.
    Over { lost: bool },
    /// The console stream failed: the rest is lost.
    Broken,
}

impl<S: Syscalls> SpawnPrograms<S> {
    fn run_to_terminal(
        &mut self,
        work_set: WorkSet,
        name: &str,
        args: &[String],
        err: &mut dyn Output,
    ) -> Option<Status> {
        let grants = self.grants_for(name);
        let child = match process::spawn(&mut self.sys, name, args, grants) {
            Ok(child) => child,
            Err(error) => return cannot_run(err, name, spawn_refused(&error)?),
        };
        match child.wait(&mut self.sys, work_set, CHILD_BIT) {
            Ok(status) => Some(status_of(status)),
            Err(_) => cannot_run(err, name, "lost track of the program"),
        }
    }

    /// `name > file` (#401): the child's output goes to `out` through a console capture.
    fn run_captured(
        &mut self,
        work_set: WorkSet,
        name: &str,
        args: &[String],
        out: &mut dyn Output,
        err: &mut dyn Output,
    ) -> Option<Status> {
        const CANNOT_REDIRECT: &str = "cannot redirect its output";
        let Some(console) = self.console else {
            return cannot_run(err, name, CANNOT_REDIRECT);
        };
        if !self.console_bound {
            if console
                .connection()
                .bind_events(&mut self.sys, work_set, CONSOLE_BIT)
                .is_err()
            {
                return cannot_run(err, name, CANNOT_REDIRECT);
            }
            self.console_bound = true;
        }
        match console.capture(&mut self.sys) {
            Ok(true) => {}
            Ok(false) | Err(_) => return cannot_run(err, name, CANNOT_REDIRECT),
        }
        let grants = self.grants_for(name);
        let child = match process::spawn(&mut self.sys, name, args, grants) {
            Ok(child) => child,
            Err(error) => {
                self.end_capture(console, out, Capture::Idle);
                return cannot_run(err, name, spawn_refused(&error)?);
            }
        };
        let (ended, capture) = self.drain_while_running(console, child, work_set, out);
        if ended.is_none() {
            // It can no longer be waited for: it must not go on writing into a capture.
            let _ = child.stop(&mut self.sys);
            let _ = child.try_wait(&mut self.sys);
        }
        if self.end_capture(console, out, capture) != (Capture::Over { lost: false }) {
            err.write_str(&format!("nsh: {name}: some of its output was lost\n"));
        }
        match ended {
            Some(status) => Some(status_of(status)),
            None => cannot_run(err, name, "lost track of the program"),
        }
    }

    /// Asks for the next captured bytes.
    fn read_captured(&mut self, console: ConsoleStream) -> Capture {
        match console.request_captured(&mut self.sys, CONSOLE_FRAME_PAYLOAD) {
            Ok(()) => Capture::Reading,
            Err(_) => Capture::Broken,
        }
    }

    /// Takes one answer to the outstanding read, if `wait` finds one.
    fn take_captured(
        &mut self,
        console: ConsoleStream,
        out: &mut dyn Output,
        wait: Wait,
    ) -> Option<Capture> {
        let mut bytes = [0u8; CONSOLE_FRAME_PAYLOAD];
        match console.receive_captured(&mut self.sys, &mut bytes, wait) {
            Ok(Captured::Bytes(count)) => {
                out.write(&bytes[..count]);
                Some(self.read_captured(console))
            }
            Ok(Captured::End { lost }) => Some(Capture::Over { lost }),
            Err(Error::WouldBlock) => None,
            Err(_) => Some(Capture::Broken),
        }
    }

    /// Takes the child's output until it ends. Returns how it ended (`None` when it could not
    /// be waited for) and where the capture stands.
    fn drain_while_running(
        &mut self,
        console: ConsoleStream,
        child: Child,
        work_set: WorkSet,
        out: &mut dyn Output,
    ) -> (Option<ChildStatus>, Capture) {
        if child.bind_wake(&mut self.sys, work_set, CHILD_BIT).is_err() {
            return (None, Capture::Idle);
        }
        let mut capture = self.read_captured(console);
        loop {
            while capture == Capture::Reading {
                match self.take_captured(console, out, Wait::No) {
                    Some(next) => capture = next,
                    None => break,
                }
            }
            match child.try_wait(&mut self.sys) {
                Ok(ChildStatus::Running) => {}
                Ok(ended) => return (Some(ended), capture),
                Err(_) => return (None, capture),
            }
            let console_bit = if capture == Capture::Reading {
                1 << CONSOLE_BIT
            } else {
                0
            };
            if work_set
                .wait(&mut self.sys, (1 << CHILD_BIT) | console_bit, Wait::FOREVER)
                .is_err()
            {
                return (None, capture);
            }
        }
    }

    /// Ends a running capture and takes what is left; returns how it ended.
    fn end_capture(
        &mut self,
        console: ConsoleStream,
        out: &mut dyn Output,
        mut capture: Capture,
    ) -> Capture {
        if matches!(capture, Capture::Over { .. } | Capture::Broken) {
            return capture;
        }
        if console.end_capture(&mut self.sys).is_err() {
            return Capture::Broken;
        }
        if capture == Capture::Idle {
            capture = self.read_captured(console);
        }
        while capture == Capture::Reading {
            capture = self
                .take_captured(console, out, Wait::FOREVER)
                .unwrap_or(Capture::Broken);
        }
        capture
    }
}

impl<S: Syscalls> Programs for SpawnPrograms<S> {
    fn run(
        &mut self,
        name: &str,
        args: &[String],
        out: Option<&mut dyn Output>,
        err: &mut dyn Output,
    ) -> Option<Status> {
        let work_set = match self.work_set() {
            Ok(work_set) => work_set,
            Err(_) => return cannot_run(err, name, "cannot wait for programs"),
        };
        match out {
            Some(out) => self.run_captured(work_set, name, args, out, err),
            None => self.run_to_terminal(work_set, name, args, err),
        }
    }

    fn work_set(&mut self) -> Option<WorkSet> {
        SpawnPrograms::work_set(self).ok()
    }
}
