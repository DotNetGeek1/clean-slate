//! The shell's programs (#389): a name no builtin has is started from the kernel's program
//! table with syscall 30, in the shell's console session, and the shell waits for it.

use alloc::format;
use alloc::string::String;

use clean_slate_native_abi::spawn::{ChildStatus, SpawnGrants};
use clean_slate_native_abi::status::STATUS_EACCES;
use clean_slate_runtime::port::WorkSet;
use clean_slate_runtime::process;
use clean_slate_runtime::{Error, Syscalls};

use crate::shell::{Output, Programs, Status};

/// The work-set bit the shell waits for its child on.
pub const CHILD_BIT: u32 = 0;
/// `$?` when a program could not be started (refused, or no room for it).
pub const STATUS_CANNOT_RUN: Status = 126;
/// `$?` of a stopped program: `128 + 15`, as for a terminated one elsewhere.
pub const STATUS_STOPPED: Status = 143;

/// What a child of a session shell (the terminal's) gets: the shell's console session, so its
/// output and input are the terminal's.
pub const CHILD_GRANTS: SpawnGrants = SpawnGrants::CONSOLE_SESSION;
/// What a child of the serial shell gets (#392): the kernel console line, as the shell's row
/// holds it. That shell is a console client, not a session, so it has no session to share.
pub const SERIAL_CHILD_GRANTS: SpawnGrants = SpawnGrants::CONSOLE;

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
pub struct SpawnPrograms<S: Syscalls> {
    pub sys: S,
    work_set: Option<WorkSet>,
    grants: SpawnGrants,
}

impl<S: Syscalls> SpawnPrograms<S> {
    /// Children get [`CHILD_GRANTS`].
    pub const fn new(sys: S) -> Self {
        Self::with_grants(sys, CHILD_GRANTS)
    }

    /// Children get `grants`, which must be the shell's own.
    pub const fn with_grants(sys: S, grants: SpawnGrants) -> Self {
        Self {
            sys,
            work_set: None,
            grants,
        }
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

fn cannot_run(out: &mut dyn Output, name: &str, why: &str) -> Option<Status> {
    out.write_str(&format!("nsh: {name}: {why}\n"));
    Some(STATUS_CANNOT_RUN)
}

impl<S: Syscalls> Programs for SpawnPrograms<S> {
    fn run(&mut self, name: &str, args: &[String], out: &mut dyn Output) -> Option<Status> {
        let work_set = match self.work_set() {
            Ok(work_set) => work_set,
            Err(_) => return cannot_run(out, name, "cannot wait for programs"),
        };
        let child = match process::spawn(&mut self.sys, name, args, self.grants) {
            Ok(child) => child,
            Err(error) if process::is_no_such_program(&error) => return None,
            Err(Error::Failed(STATUS_EACCES)) => return cannot_run(out, name, "permission denied"),
            Err(Error::WouldBlock) => return cannot_run(out, name, "too many programs running"),
            Err(_) => return cannot_run(out, name, "cannot start"),
        };
        match child.wait(&mut self.sys, work_set, CHILD_BIT) {
            Ok(status) => Some(status_of(status)),
            Err(_) => cannot_run(out, name, "lost track of the program"),
        }
    }
}
