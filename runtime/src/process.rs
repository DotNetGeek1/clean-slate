//! Ending the process, the service ready report (syscall 22), the stop notice (syscall 27,
//! #373), and starting native programs and waiting for them (syscall 30, #389).
//!
//! A service that has work to finish before it goes (a lease to release, a log to flush) binds
//! a bit of its work set with [`bind_stop_wake`] once, and on that bit, or whenever it likes,
//! asks [`stop_requested`]. When a stop has been asked for it finishes and calls [`exit`]; the
//! kernel terminates it at the deadline otherwise. A service that does neither is simply
//! terminated at the deadline.
//!
//! **Stable.** A program's own launch page comes from [`entry!`](crate::entry)'s `main`.

use clean_slate_native_abi::service_ready::{ServiceReadyResult, SYSCALL_NR_SERVICE_READY};
use clean_slate_native_abi::service_stop::{
    StopQuery, SERVICE_STOP_OP_BIND_WAKE, SERVICE_STOP_OP_QUERY, SYSCALL_NR_SERVICE_STOP,
};

use clean_slate_native_abi::spawn::{
    encode_argv, ChildHandle, ChildStatus, LoadTicket, SpawnGrants, SPAWN_ARGV_MAX_BYTES,
    SPAWN_LOAD_PENDING, SPAWN_OP_BIND_LOAD, SPAWN_OP_BIND_WAKE, SPAWN_OP_LOAD_RESULT,
    SPAWN_OP_START, SPAWN_OP_START_QUEUED, SPAWN_OP_STOP, SPAWN_OP_WAIT, SYSCALL_NR_SPAWN,
};
use clean_slate_native_abi::status::{STATUS_EINVAL, STATUS_ENOENT};

use crate::port::{Wait, WorkSet};
use crate::{Error, Syscalls};

/// Ends the process normally (`int 0x80`) with exit code 0.
pub fn exit() -> ! {
    exit_with(0)
}

/// Ends the process normally (`int 0x80`) with `code`, which the process that started it reads
/// from [`Child::wait`] (#389). For a service row the kernel reads only whether it is 0, and
/// only for a one-shot boot row (#568): its running instance's exit with code 0 is its job done,
/// any other code a failure. Every other row's exit is a failure whatever the code, unless init
/// asked it to stop.
pub fn exit_with(code: u32) -> ! {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    // SAFETY: the kernel's exit gate never returns to this process; it reads the code in rdi.
    unsafe {
        core::arch::asm!("int 0x80", in("rdi") u64::from(code), options(noreturn));
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    panic!("process exit code={code}");
}

/// Ends the process with a fault (`ud2`), which the service's restart policy handles like any
/// other crash.
pub fn abort() -> ! {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    // SAFETY: an invalid opcode faults; the kernel tears the process down.
    unsafe {
        core::arch::asm!("ud2", options(noreturn));
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    panic!("process abort");
}

/// Reports this service instance ready. `detail` is the service's own number (the audit
/// service passes how many records its first drain read); most pass 0.
pub fn report_ready<S: Syscalls>(sys: &mut S, detail: u64) -> ServiceReadyResult {
    ServiceReadyResult::decode(sys.syscall(SYSCALL_NR_SERVICE_READY, [detail, 0, 0, 0, 0, 0]))
}

/// Whether init has asked this service instance to stop: `Some(deadline)` (monotonic ns, the
/// clock `port::now` reads) once it has. The kernel terminates the instance at the deadline.
pub fn stop_requested<S: Syscalls>(sys: &mut S) -> Result<Option<u64>, Error> {
    let raw = sys.syscall(
        SYSCALL_NR_SERVICE_STOP,
        [SERVICE_STOP_OP_QUERY, 0, 0, 0, 0, 0],
    );
    match StopQuery::decode(raw) {
        StopQuery::Running => Ok(None),
        StopQuery::StopRequested { deadline_ns } => Ok(Some(deadline_ns)),
        StopQuery::NotAServiceInstance | StopQuery::Malformed | StopQuery::Unknown(_) => {
            Err(Error::from_status(raw))
        }
    }
}

/// From now on the kernel sets `bit` of `work_set` when init asks this instance to stop, and
/// sets it at once if it already has. A later call replaces the binding.
pub fn bind_stop_wake<S: Syscalls>(sys: &mut S, work_set: WorkSet, bit: u32) -> Result<(), Error> {
    sys.call(
        SYSCALL_NR_SERVICE_STOP,
        [
            SERVICE_STOP_OP_BIND_WAKE,
            work_set.raw(),
            u64::from(bit),
            0,
            0,
            0,
        ],
    )
    .map(|_| ())
}

/// How a child ended.
pub type ExitStatus = ChildStatus;

/// A program this process started with [`spawn`]. Its handle is this process's alone; the
/// child is torn down when this process ends, if it is still running then.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Child {
    handle: ChildHandle,
}

/// Starts the program `name` from the kernel's program table with `args` and `grants`, a subset
/// of this process's own grants. The child's console output goes where `grants` says: with
/// [`SpawnGrants::CONSOLE_SESSION`] it joins this process's console session.
///
/// Errors: no program by that name is `Error::Failed(STATUS_ENOENT)` (see
/// [`is_no_such_program`]); a grant this process does not hold, or no spawn grant at all, is
/// `Error::Failed(STATUS_EACCES)`, and the kernel audits it; a full child table is
/// [`Error::WouldBlock`]; too many or too long arguments, or one holding a NUL, are
/// `Error::Failed(STATUS_EINVAL)`.
pub fn spawn<S: Syscalls, A: AsRef<[u8]>>(
    sys: &mut S,
    name: &str,
    args: &[A],
    grants: SpawnGrants,
) -> Result<Child, Error> {
    let mut block = [0u8; SPAWN_ARGV_MAX_BYTES];
    let len = encode_argv(args, &mut block).map_err(|_| Error::Failed(STATUS_EINVAL))?;
    let raw = sys.call(
        SYSCALL_NR_SPAWN,
        [
            SPAWN_OP_START,
            name.as_ptr() as u64,
            name.len() as u64,
            block.as_ptr() as u64,
            len as u64,
            grants.bits(),
        ],
    )?;
    ChildHandle::from_raw(raw)
        .map(|handle| Child { handle })
        .ok_or(Error::Failed(raw))
}

/// Whether a [`spawn`] error says there is no program by that name.
pub const fn is_no_such_program(error: &Error) -> bool {
    matches!(error, Error::Failed(STATUS_ENOENT))
}

/// A start the kernel has queued (#578) with [`spawn_queued`]: this process's alone, released
/// once [`Self::result`] has answered anything but pending.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueuedStart {
    ticket: LoadTicket,
}

/// Starts `name` as [`spawn`] does, without blocking (#578): the kernel makes the same checks,
/// refusals and audit records, and the start goes on while this process does other work. Bind
/// a work-set bit with [`QueuedStart::bind_wake`] and call [`QueuedStart::result`] when it is
/// set. One queued start per process at a time; another is [`Error::WouldBlock`], as is a
/// kernel with no room for one. Bad arguments (`STATUS_EINVAL`) and a grant this process may
/// not pass on (`STATUS_EACCES`) are refused at once; every other refusal comes from
/// [`QueuedStart::result`], as [`spawn`] would have returned it.
pub fn spawn_queued<S: Syscalls, A: AsRef<[u8]>>(
    sys: &mut S,
    name: &str,
    args: &[A],
    grants: SpawnGrants,
) -> Result<QueuedStart, Error> {
    let mut block = [0u8; SPAWN_ARGV_MAX_BYTES];
    let len = encode_argv(args, &mut block).map_err(|_| Error::Failed(STATUS_EINVAL))?;
    let raw = sys.call(
        SYSCALL_NR_SPAWN,
        [
            SPAWN_OP_START_QUEUED,
            name.as_ptr() as u64,
            name.len() as u64,
            block.as_ptr() as u64,
            len as u64,
            grants.bits(),
        ],
    )?;
    LoadTicket::from_raw(raw)
        .map(|ticket| QueuedStart { ticket })
        .ok_or(Error::Failed(raw))
}

impl QueuedStart {
    /// The kernel sets `bit` of `work_set` once now and again whenever the start may have
    /// moved on; call [`Self::result`] then.
    pub fn bind_wake<S: Syscalls>(
        self,
        sys: &mut S,
        work_set: WorkSet,
        bit: u32,
    ) -> Result<(), Error> {
        sys.call(
            SYSCALL_NR_SPAWN,
            [
                SPAWN_OP_BIND_LOAD,
                self.ticket.raw(),
                work_set.raw(),
                u64::from(bit),
                0,
                0,
            ],
        )
        .map(|_| ())
    }

    /// Takes the start's next step without blocking: `Ok(None)` while it is still pending,
    /// otherwise what [`spawn`] would have returned, and the start is released.
    pub fn result<S: Syscalls>(self, sys: &mut S) -> Result<Option<Child>, Error> {
        let raw = match sys.call(
            SYSCALL_NR_SPAWN,
            [SPAWN_OP_LOAD_RESULT, self.ticket.raw(), 0, 0, 0, 0],
        ) {
            Ok(raw) => raw,
            Err(Error::Failed(SPAWN_LOAD_PENDING)) => return Ok(None),
            Err(error) => return Err(error),
        };
        ChildHandle::from_raw(raw)
            .map(|handle| Some(Child { handle }))
            .ok_or(Error::Failed(raw))
    }
}

impl Child {
    /// The kernel's handle on the child.
    pub const fn handle(self) -> ChildHandle {
        self.handle
    }

    /// The child's pid.
    pub const fn pid(self) -> u64 {
        self.handle.pid()
    }

    /// How the child is doing. Once it has ended, the first call that says so releases the
    /// handle, and later calls fail with `EBADF`.
    pub fn try_wait<S: Syscalls>(self, sys: &mut S) -> Result<ExitStatus, Error> {
        let raw = sys.call(
            SYSCALL_NR_SPAWN,
            [SPAWN_OP_WAIT, self.handle.raw(), 0, 0, 0, 0],
        )?;
        ChildStatus::decode(raw).ok_or(Error::Failed(raw))
    }

    /// From now on the kernel sets `bit` of `work_set` when the child ends, and at once if it
    /// already has.
    pub fn bind_wake<S: Syscalls>(
        self,
        sys: &mut S,
        work_set: WorkSet,
        bit: u32,
    ) -> Result<(), Error> {
        sys.call(
            SYSCALL_NR_SPAWN,
            [
                SPAWN_OP_BIND_WAKE,
                self.handle.raw(),
                work_set.raw(),
                u64::from(bit),
                0,
                0,
            ],
        )
        .map(|_| ())
    }

    /// Blocks until the child ends, on `bit` of `work_set` (this process's own), and returns how
    /// it ended. The handle is released.
    pub fn wait<S: Syscalls>(
        self,
        sys: &mut S,
        work_set: WorkSet,
        bit: u32,
    ) -> Result<ExitStatus, Error> {
        self.bind_wake(sys, work_set, bit)?;
        loop {
            match self.try_wait(sys)? {
                ChildStatus::Running => {
                    work_set.wait(sys, 1 << bit, Wait::FOREVER)?;
                }
                ended => return Ok(ended),
            }
        }
    }

    /// Ends the child if it is still running. [`Self::try_wait`] then reports
    /// [`ChildStatus::Stopped`], or how it ended if it had already.
    pub fn stop<S: Syscalls>(self, sys: &mut S) -> Result<(), Error> {
        sys.call(
            SYSCALL_NR_SPAWN,
            [SPAWN_OP_STOP, self.handle.raw(), 0, 0, 0, 0],
        )
        .map(|_| ())
    }
}

/// A service's stop notice on one bit of its work set (#374): bind it once, add [`Self::mask`]
/// to every wait, and stop when [`Self::asked`] says so.
///
/// Binding fails for a process that is no declared service instance (a lane's fixture, an
/// app run by hand); its mask is then empty and it is never asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StopNotice {
    mask: u32,
}

impl StopNotice {
    /// A notice that is never given, for a process that has nothing to bind.
    pub const NONE: Self = Self { mask: 0 };

    /// Binds `bit` of `work_set` to the stop notice. The bit is set at once if a stop was
    /// already asked for.
    pub fn bind<S: Syscalls>(sys: &mut S, work_set: WorkSet, bit: u32) -> Self {
        let Some(mask) = 1u32.checked_shl(bit) else {
            return Self::NONE;
        };
        match bind_stop_wake(sys, work_set, bit) {
            Ok(()) => Self { mask },
            Err(_) => Self::NONE,
        }
    }

    /// The bit to add to every wait mask; 0 when nothing is bound.
    pub const fn mask(self) -> u32 {
        self.mask
    }

    /// Whether the ready bits a wait returned include the stop notice. Only the kernel's stop
    /// notice sets the bound bit, so the bit alone answers.
    pub const fn asked(self, ready: u32) -> bool {
        ready & self.mask != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::FakeKernel;
    use clean_slate_native_abi::status::{STATUS_EACCES, STATUS_EBADF, STATUS_ENOSYS};

    #[test]
    fn stop_requested_reads_the_deadline() {
        let mut kernel = FakeKernel::new();
        kernel.answer_next(SYSCALL_NR_SERVICE_STOP, 0);
        kernel.answer_next(SYSCALL_NR_SERVICE_STOP, 7_000_000_000);
        kernel.answer_next(SYSCALL_NR_SERVICE_STOP, STATUS_EACCES);
        assert_eq!(stop_requested(&mut kernel), Ok(None));
        assert_eq!(stop_requested(&mut kernel), Ok(Some(7_000_000_000)));
        assert_eq!(
            stop_requested(&mut kernel),
            Err(Error::Failed(STATUS_EACCES))
        );
        // A kernel without the call answers ENOSYS, which is an error, not "running".
        assert_eq!(
            stop_requested(&mut kernel),
            Err(Error::Failed(STATUS_ENOSYS))
        );
    }

    #[test]
    fn a_bound_notice_names_its_bit_and_a_refused_one_is_never_asked() {
        let mut kernel = FakeKernel::new();
        let work_set = WorkSet::create(&mut kernel).unwrap();
        kernel.answer_next(SYSCALL_NR_SERVICE_STOP, 0);
        let notice = StopNotice::bind(&mut kernel, work_set, 3);
        assert_eq!(notice.mask(), 1 << 3);
        assert!(notice.asked(1 << 3 | 1));
        assert!(!notice.asked(1));

        // Not a service instance: the kernel refuses the bind.
        kernel.answer_next(SYSCALL_NR_SERVICE_STOP, STATUS_EACCES);
        let refused = StopNotice::bind(&mut kernel, work_set, 3);
        assert_eq!(refused, StopNotice::NONE);
        assert_eq!(refused.mask(), 0);
        assert!(!refused.asked(u32::MAX));

        // A bit past the work set's 32 is never bound.
        let calls = kernel.calls().len();
        assert_eq!(
            StopNotice::bind(&mut kernel, work_set, 32),
            StopNotice::NONE
        );
        assert_eq!(kernel.calls().len(), calls);
    }

    #[test]
    fn bind_stop_wake_names_the_work_set_and_bit() {
        let mut kernel = FakeKernel::new();
        let work_set = WorkSet::create(&mut kernel).unwrap();
        kernel.answer_next(SYSCALL_NR_SERVICE_STOP, 0);
        assert_eq!(bind_stop_wake(&mut kernel, work_set, 5), Ok(()));
        assert_eq!(
            kernel.calls().last(),
            Some(&(
                SYSCALL_NR_SERVICE_STOP,
                [SERVICE_STOP_OP_BIND_WAKE, work_set.raw(), 5, 0, 0, 0]
            ))
        );
    }

    #[test]
    fn spawn_sends_the_name_arguments_and_grants() {
        let mut kernel = FakeKernel::new();
        kernel.spawn_program("hello", |_| ChildStatus::Exited(0));
        kernel.spawn_hold(SpawnGrants::CONSOLE.union(SpawnGrants::SPAWN));
        let child = spawn(&mut kernel, "hello", &["one", "two"], SpawnGrants::CONSOLE).unwrap();
        let (nr, args) = kernel.last_call();
        assert_eq!(nr, SYSCALL_NR_SPAWN);
        assert_eq!(args[0], SPAWN_OP_START);
        assert_eq!(args[2], 5);
        assert_eq!(args[4], 8);
        assert_eq!(args[5], SpawnGrants::CONSOLE.bits());
        assert_eq!(
            kernel.spawned(),
            &[(
                "hello".to_owned(),
                vec![b"one".to_vec(), b"two".to_vec()],
                SpawnGrants::CONSOLE
            )]
        );
        assert_eq!(child.try_wait(&mut kernel), Ok(ChildStatus::Exited(0)));
        // The handle was released with the status.
        assert_eq!(
            child.try_wait(&mut kernel),
            Err(Error::Failed(STATUS_EBADF))
        );
    }

    #[test]
    fn spawn_errors_name_the_missing_program_and_the_refused_grant() {
        let mut kernel = FakeKernel::new();
        kernel.spawn_program("hello", |_| ChildStatus::Exited(0));
        kernel.spawn_hold(SpawnGrants::CONSOLE.union(SpawnGrants::SPAWN));
        let missing = spawn(&mut kernel, "nope", &[] as &[&str], SpawnGrants::empty()).unwrap_err();
        assert!(is_no_such_program(&missing));
        let refused = spawn(
            &mut kernel,
            "hello",
            &[] as &[&str],
            SpawnGrants::NETWORK_CLIENT,
        )
        .unwrap_err();
        assert_eq!(refused, Error::Failed(STATUS_EACCES));
        assert!(!is_no_such_program(&refused));
        assert_eq!(kernel.spawn_refusals(), &[SpawnGrants::NETWORK_CLIENT]);
        // An argument the block cannot carry never reaches the kernel.
        let calls = kernel.calls().len();
        assert_eq!(
            spawn(&mut kernel, "hello", &["a\0b"], SpawnGrants::empty()),
            Err(Error::Failed(STATUS_EINVAL))
        );
        assert_eq!(kernel.calls().len(), calls);
    }

    /// #578: a queued start answers at once with a ticket, stays pending while the kernel
    /// loads, then gives what START would have: a child, or the same refusal. One at a time.
    #[test]
    fn a_queued_start_is_pending_until_the_load_ends_then_answers_as_spawn() {
        let mut kernel = FakeKernel::new();
        kernel.spawn_program("hello", |_| ChildStatus::Running);
        kernel.spawn_hold(SpawnGrants::CONSOLE.union(SpawnGrants::SPAWN));
        kernel.spawn_hold_loads();
        let work_set = WorkSet::create(&mut kernel).unwrap();
        let start = spawn_queued(&mut kernel, "hello", &["one"], SpawnGrants::CONSOLE).unwrap();
        let (_, args) = kernel.last_call();
        assert_eq!((args[0], args[2], args[4]), (SPAWN_OP_START_QUEUED, 5, 4));
        assert_eq!(start.bind_wake(&mut kernel, work_set, 4), Ok(()));
        let (_, args) = kernel.last_call();
        assert_eq!(
            args,
            [
                SPAWN_OP_BIND_LOAD,
                start.ticket.raw(),
                work_set.raw(),
                4,
                0,
                0
            ]
        );
        assert_eq!(
            spawn_queued(&mut kernel, "hello", &[] as &[&str], SpawnGrants::CONSOLE),
            Err(Error::WouldBlock),
            "one queued start at a time"
        );
        for _ in 0..3 {
            assert_eq!(start.result(&mut kernel), Ok(None));
        }
        assert!(kernel.spawned().is_empty());
        kernel.spawn_finish_loads();
        let child = start.result(&mut kernel).unwrap().unwrap();
        assert_eq!(kernel.spawned().len(), 1);
        assert_eq!(child.try_wait(&mut kernel), Ok(ChildStatus::Running));
        // Answered: the ticket is released.
        assert_eq!(start.result(&mut kernel), Err(Error::Failed(STATUS_EBADF)));
        // Refusals come back as spawn's: from the result, once there was something to look up.
        let missing = spawn_queued(&mut kernel, "nope", &[] as &[&str], SpawnGrants::empty())
            .unwrap()
            .result(&mut kernel)
            .unwrap_err();
        assert!(is_no_such_program(&missing));
        // A grant this process may not pass on is refused at once, with no ticket (#578 F1).
        let refused = spawn_queued(
            &mut kernel,
            "hello",
            &[] as &[&str],
            SpawnGrants::NETWORK_CLIENT,
        );
        assert_eq!(refused, Err(Error::Failed(STATUS_EACCES)));
        assert!(spawn_queued(&mut kernel, "hello", &[] as &[&str], SpawnGrants::empty()).is_ok());
    }

    #[test]
    fn wait_blocks_until_the_child_ends_and_stop_ends_it() {
        let mut kernel = FakeKernel::new();
        kernel.spawn_program("hello", |args| {
            if args.first().is_some_and(|arg| arg == b"--hang") {
                ChildStatus::Running
            } else {
                ChildStatus::Exited(3)
            }
        });
        kernel.spawn_hold(SpawnGrants::SPAWN);
        let work_set = WorkSet::create(&mut kernel).unwrap();
        let child = spawn(&mut kernel, "hello", &["x"], SpawnGrants::empty()).unwrap();
        assert_eq!(
            child.wait(&mut kernel, work_set, 2),
            Ok(ChildStatus::Exited(3))
        );
        let hung = spawn(&mut kernel, "hello", &["--hang"], SpawnGrants::empty()).unwrap();
        assert_eq!(hung.try_wait(&mut kernel), Ok(ChildStatus::Running));
        assert_eq!(hung.stop(&mut kernel), Ok(()));
        assert_eq!(
            hung.wait(&mut kernel, work_set, 2),
            Ok(ChildStatus::Stopped)
        );
        assert!(kernel
            .calls()
            .iter()
            .any(|(nr, args)| *nr == SYSCALL_NR_SPAWN
                && args[0] == SPAWN_OP_BIND_WAKE
                && args[2] == work_set.raw()
                && args[3] == 2));
    }
}
