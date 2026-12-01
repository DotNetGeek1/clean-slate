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
    SPAWN_OP_BIND_WAKE, SPAWN_OP_START, SPAWN_OP_STOP, SPAWN_OP_WAIT,
};
use clean_slate_native_abi::status::{STATUS_EACCES, STATUS_EBADF, STATUS_EINVAL, STATUS_ENOENT};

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
}

impl FakeSpawn {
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
            _ => STATUS_EINVAL,
        }
    }

    fn child(&self, raw: u64) -> Option<usize> {
        self.children
            .iter()
            .position(|child| child.handle.raw() == raw)
    }

    fn start(&mut self, args: [u64; 6]) -> u64 {
        let Some(grants) = SpawnGrants::from_bits(args[5]) else {
            return STATUS_EINVAL;
        };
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
        if validate_argv(block).is_err() {
            return STATUS_EINVAL;
        }
        if !self.held.contains(SpawnGrants::SPAWN) || !grants.missing_from(self.held).is_empty() {
            self.refusals.push(grants.missing_from(self.held));
            return STATUS_EACCES;
        }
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
