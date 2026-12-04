//! The fake kernel's program table and children (#389): syscall 30 against programs a test
//! registers, each with a function that says how a child given some arguments ends.
//!
//! **Unstable**, feature `fake`.

extern crate std;

use std::borrow::ToOwned;
use std::string::String;
use std::vec::Vec;

use clean_slate_native_abi::spawn::{
    validate_argv, Args, ChildHandle, ChildStatus, SpawnGrants, SPAWN_ARGV_MAX_BYTES,
    SPAWN_LOAD_PENDING, SPAWN_OP_BIND_LOAD, SPAWN_OP_BIND_WAKE, SPAWN_OP_LOAD_RESULT,
    SPAWN_OP_START, SPAWN_OP_START_QUEUED, SPAWN_OP_STOP, SPAWN_OP_WAIT,
};
use clean_slate_native_abi::status::{
    STATUS_EACCES, STATUS_EAGAIN, STATUS_EBADF, STATUS_EINVAL, STATUS_ENOENT,
};

/// How a child started with these arguments ends: [`ChildStatus::Running`] for one that runs
/// until it is stopped.
pub type FakeProgram = fn(&[Vec<u8>]) -> ChildStatus;

struct FakeChild {
    handle: ChildHandle,
    status: ChildStatus,
}

#[derive(Default)]
pub(crate) struct FakeSpawn {
    held: SpawnGrants,
    programs: Vec<(String, FakeProgram)>,
    children: Vec<FakeChild>,
    spawned: Vec<(String, Vec<Vec<u8>>, SpawnGrants)>,
    refusals: Vec<SpawnGrants>,
    next_pid: u64,
    /// #578: queued starts stay pending until [`Self::finish_loads`].
    hold_loads: bool,
    /// The one queued start: its ticket, and its answer once known.
    queued: Option<(u64, Result<u64, PendingStart>)>,
    next_ticket: u64,
}

/// A queued start not yet answered: its name, argument block and grant bits.
type PendingStart = (Vec<u8>, Vec<u8>, u64);

impl FakeSpawn {
    pub(crate) fn hold_loads(&mut self) {
        self.hold_loads = true;
    }

    pub(crate) fn finish_loads(&mut self) {
        self.hold_loads = false;
    }

    /// START_QUEUED, BIND_LOAD and LOAD_RESULT (#578): one queued start at a time; its
    /// answer is what START gives once loads are not held. As the kernel, START's first
    /// checks (grant bits, argument block, delegation) answer START_QUEUED itself.
    fn queued_call(&mut self, args: [u64; 6]) -> u64 {
        match args[0] {
            SPAWN_OP_START_QUEUED => {
                if args[4] as usize > SPAWN_ARGV_MAX_BYTES {
                    return STATUS_EINVAL;
                }
                // SAFETY: the client passes live slices for the name and the argument block.
                let (name, block) = unsafe {
                    (
                        std::slice::from_raw_parts(args[1] as *const u8, args[2] as usize),
                        std::slice::from_raw_parts(args[3] as *const u8, args[4] as usize),
                    )
                };
                if let Err(status) = self.check_start(block, args[5]) {
                    return status;
                }
                if self.queued.is_some() {
                    return STATUS_EAGAIN;
                }
                self.next_ticket += 1;
                let answer = if self.hold_loads {
                    Err((name.to_vec(), block.to_vec(), args[5]))
                } else {
                    Ok(self.start_named(name, block, args[5]))
                };
                self.queued = Some((self.next_ticket, answer));
                self.next_ticket
            }
            SPAWN_OP_BIND_LOAD => match self.queued {
                Some((ticket, _)) if ticket == args[1] && args[3] < 32 => 0,
                Some((ticket, _)) if ticket == args[1] => STATUS_EINVAL,
                _ => STATUS_EBADF,
            },
            _ => {
                let Some((ticket, answer)) = self.queued.take() else {
                    return STATUS_EBADF;
                };
                if ticket != args[1] {
                    self.queued = Some((ticket, answer));
                    return STATUS_EBADF;
                }
                match answer {
                    Ok(raw) => raw,
                    Err(pending) if self.hold_loads => {
                        self.queued = Some((ticket, Err(pending)));
                        SPAWN_LOAD_PENDING
                    }
                    Err((name, block, grants)) => self.start_named(&name, &block, grants),
                }
            }
        }
    }

    pub(crate) fn hold(&mut self, grants: SpawnGrants) {
        self.held = grants;
    }

    pub(crate) fn program(&mut self, name: &str, program: FakeProgram) {
        self.programs.push((name.to_owned(), program));
    }

    pub(crate) fn spawned(&self) -> &[(String, Vec<Vec<u8>>, SpawnGrants)] {
        &self.spawned
    }

    pub(crate) fn refusals(&self) -> &[SpawnGrants] {
        &self.refusals
    }

    pub(crate) fn call(&mut self, args: [u64; 6]) -> u64 {
        match args[0] {
            SPAWN_OP_START => self.start(args),
            SPAWN_OP_WAIT => {
                let Some(index) = self.child(args[1]) else {
                    return STATUS_EBADF;
                };
                let status = self.children[index].status;
                if status != ChildStatus::Running {
                    self.children.remove(index);
                }
                status.encode()
            }
            SPAWN_OP_BIND_WAKE => match self.child(args[1]) {
                Some(_) if args[3] < 32 => 0,
                Some(_) => STATUS_EINVAL,
                None => STATUS_EBADF,
            },
            SPAWN_OP_STOP => {
                let Some(index) = self.child(args[1]) else {
                    return STATUS_EBADF;
                };
                if self.children[index].status == ChildStatus::Running {
                    self.children[index].status = ChildStatus::Stopped;
                }
                0
            }
            SPAWN_OP_START_QUEUED | SPAWN_OP_BIND_LOAD | SPAWN_OP_LOAD_RESULT => {
                self.queued_call(args)
            }
            _ => STATUS_EINVAL,
        }
    }

    fn child(&self, raw: u64) -> Option<usize> {
        self.children
            .iter()
            .position(|child| child.handle.raw() == raw)
    }

    fn start(&mut self, args: [u64; 6]) -> u64 {
        let len = args[4] as usize;
        if len > SPAWN_ARGV_MAX_BYTES {
            return STATUS_EINVAL;
        }
        // SAFETY: the client passes live slices for the name and the argument block.
        let (name, block) = unsafe {
            (
                std::slice::from_raw_parts(args[1] as *const u8, args[2] as usize),
                std::slice::from_raw_parts(args[3] as *const u8, len),
            )
        };
        self.start_named(name, block, args[5])
    }

    /// START's checks before any lookup: grant bits, argument block, delegation (recorded).
    fn check_start(&mut self, block: &[u8], grants: u64) -> Result<SpawnGrants, u64> {
        let grants = SpawnGrants::from_bits(grants).ok_or(STATUS_EINVAL)?;
        if validate_argv(block).is_err() {
            return Err(STATUS_EINVAL);
        }
        if !self.held.contains(SpawnGrants::SPAWN) || !grants.missing_from(self.held).is_empty() {
            self.refusals.push(grants.missing_from(self.held));
            return Err(STATUS_EACCES);
        }
        Ok(grants)
    }

    fn start_named(&mut self, name: &[u8], block: &[u8], grants: u64) -> u64 {
        let grants = match self.check_start(block, grants) {
            Ok(grants) => grants,
            Err(status) => return status,
        };
        let Some(&(ref name, program)) = self
            .programs
            .iter()
            .find(|(program, _)| program.as_bytes() == name)
        else {
            return STATUS_ENOENT;
        };
        let argv: Vec<Vec<u8>> = Args::new(block).map(<[u8]>::to_vec).collect();
        self.next_pid += 1;
        let handle = ChildHandle::new(100 + self.next_pid, self.next_pid as u32).expect("handle");
        self.children.push(FakeChild {
            handle,
            status: program(&argv),
        });
        self.spawned.push((name.clone(), argv, grants));
        handle.raw()
    }
}
