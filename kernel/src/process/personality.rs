//! Trusted execution personality metadata for process dispatch (#91 / #93).
//!
//! Personality is assigned only by trusted process creation/loading code and
//! stored on [`crate::process::Process`]. Userspace cannot select or switch it
//! through a syscall argument — no API in this module accepts a personality
//! value decoded from user registers.
//!
//! #93 will call [`dispatch_target_for`] after resolving
//! [`current_execution_personality`] so overlapping native/Linux syscall
//! numbers (e.g. native `READ_U64 = 1` vs Linux `write = 1`) stay unambiguous.

use core::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

use clean_slate_service_lifecycle::InstanceGeneration;

use super::current_process_id;
use super::process_registry_mut;
use crate::sched::wait::WaitOutcome;

/// Trusted ABI personality for a userspace process.
///
/// Default is [`Native`]. Assigned at process creation; never taken from
/// syscall arguments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ExecutionPersonality {
    /// Clean-Slate native syscall ABI (sentinel errno encoding).
    Native,
    /// Linux x86-64 syscall ABI (negative errno encoding).
    /// Constructed by the #92 loader and the M8.3 dispatch self-test.
    #[allow(dead_code)]
    LinuxX86_64,
}

impl Default for ExecutionPersonality {
    fn default() -> Self {
        Self::Native
    }
}

/// Pure dispatch target derived from trusted personality (host-testable).
///
/// Separated from [`ExecutionPersonality`] so syscall dispatch can route before
/// decoding RAX without pulling process-table types into unit tests of the
/// routing table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SyscallDispatchTarget {
    Native,
    LinuxX86_64,
}

/// Map trusted personality → dispatch target. Does not accept raw register values.
pub(crate) const fn dispatch_target_for(
    personality: ExecutionPersonality,
) -> SyscallDispatchTarget {
    match personality {
        ExecutionPersonality::Native => SyscallDispatchTarget::Native,
        ExecutionPersonality::LinuxX86_64 => SyscallDispatchTarget::LinuxX86_64,
    }
}

/// Trusted write of personality for a live registry entry (loader / self-test).
///
/// Userspace cannot invoke this; only trusted kernel code may assign personality.
#[cfg_attr(not(feature = "m8-linux-dispatch-self-test"), allow(dead_code))]
pub(crate) fn set_execution_personality(
    pid: u64,
    personality: ExecutionPersonality,
) -> Result<(), &'static str> {
    let process = unsafe { process_registry_mut().get_mut(pid) }
        .ok_or("process was not present in registry")?;
    process.execution_personality = personality;
    Ok(())
}

/// Read trusted personality for a known process id from the registry.
///
/// Syscall dispatch should obtain `pid` via
/// [`crate::syscall::current_syscall_caller_pid`] (scheduler + CR3 cross-check)
/// before calling this — not via the weaker [`current_process_id`] path alone.
pub(crate) fn execution_personality_for_pid(
    pid: u64,
) -> Result<ExecutionPersonality, &'static str> {
    let process =
        unsafe { process_registry_mut().get(pid) }.ok_or("process was not present in registry")?;
    Ok(process.execution_personality)
}

/// Resolve the current process personality via the trusted scheduler/registry path.
///
/// Uses [`current_process_id`] (scheduler thread → owner pid) then the process
/// registry. Prefer [`execution_personality_for_pid`] after
/// `current_syscall_caller_pid` at the syscall boundary (#93).
#[allow(dead_code)] // Non-syscall call sites / diagnostics.
pub(crate) fn current_execution_personality() -> Result<ExecutionPersonality, &'static str> {
    let pid = current_process_id()?;
    execution_personality_for_pid(pid)
}

/// What generic kernel code asks of a syscall personality (#439). The scheduler, the port
/// engine and the dispatcher call the `on_*` functions below and never name a personality;
/// a personality registers one table at boot with [`register_personality_hooks`].
///
/// With no table registered each call does nothing: then no process of another personality
/// exists, so there is no per-process state to restore, no restartable wait of its own to
/// complete and no waiter to wake.
///
/// **FS base (#508).** Every user thread runs with the FS base its process should have: 0 for
/// a native process, never a value left by another thread. Boot clears `IA32_FS_BASE` on each
/// CPU and keeps CR4.FSGSBASE clear (`arch::x86_64::cpu::enable_kernel_guards`), so user code
/// cannot write it, and no generic kernel code writes it. Only a registered personality may:
/// its `user_dispatch` must then load the dispatched process's own base on every user
/// dispatch, 0 for a native one (the Linux personality's `apply_fs_base_for_process` does).
/// Without a table the base stays 0, which [`on_user_dispatch`] checks once.
pub(crate) struct PersonalityHooks {
    /// A user thread of `pid` (live instance `generation`) is about to run: make its
    /// per-process CPU state live. Called on every user dispatch, native ones included.
    pub(crate) user_dispatch: fn(pid: u64, generation: InstanceGeneration),
    /// A thread of `pid` blocked in syscall `nr` with a restart resume (`retry`: one whose
    /// timeout, too, runs the syscall again, `BlockedResume::RetrySyscall`, #688) is leaving
    /// its wait with `outcome`. Called for every such resume, native ones included.
    pub(crate) restartable_wait_resumed: fn(pid: u64, nr: u64, outcome: WaitOutcome, retry: bool),
    /// A port connection got an event, so a stream may have become ready: waiters that watch
    /// stream readiness check again. Over-waking is harmless.
    pub(crate) stream_event: fn(),
}

/// The registered table; null until [`register_personality_hooks`].
static PERSONALITY_HOOKS: AtomicPtr<PersonalityHooks> = AtomicPtr::new(core::ptr::null_mut());

/// Installs `hooks` for the rest of the boot. Called once, before any process runs.
#[cfg_attr(any(test, not(clean_slate_linux)), allow(dead_code))]
pub(crate) fn register_personality_hooks(hooks: &'static PersonalityHooks) {
    PERSONALITY_HOOKS.store(core::ptr::from_ref(hooks).cast_mut(), Ordering::Release);
}

fn personality_hooks() -> Option<&'static PersonalityHooks> {
    // SAFETY: the pointer is null or came from a `&'static PersonalityHooks`, never written
    // through.
    unsafe { PERSONALITY_HOOKS.load(Ordering::Acquire).as_ref() }
}

/// See [`PersonalityHooks::user_dispatch`].
#[cfg_attr(
    any(
        feature = "m1-self-test",
        feature = "m2-double-fault-self-test",
        feature = "m2-timer-self-test"
    ),
    allow(dead_code)
)]
pub(crate) fn on_user_dispatch(pid: u64, generation: InstanceGeneration) {
    if let Some(hooks) = personality_hooks() {
        (hooks.user_dispatch)(pid, generation);
    } else if !FS_BASE_CHECKED.swap(true, Ordering::Relaxed) {
        check_native_fs_base(pid);
    }
}

/// Set once the first hook-less user dispatch has checked the FS base.
static FS_BASE_CHECKED: AtomicBool = AtomicBool::new(false);

/// The FS base rule above, checked at the first user dispatch of a kernel without a
/// personality table: a nonzero base means something wrote it, and the kernel stops.
fn check_native_fs_base(pid: u64) {
    let fs_base = crate::arch::x86_64::msr::read_msr(crate::arch::x86_64::IA32_FS_BASE_MSR);
    if fs_base != 0 {
        crate::diagnostics::log::kernel_log_fmt(format_args!(
            "[FAIL] native user dispatch pid={pid} fs-base={fs_base:#x}, expected 0\n"
        ));
        crate::diagnostics::qemu::fatal_kernel_error("FS base was not 0 at a native dispatch");
    }
    crate::diagnostics::log::kernel_log_fmt(format_args!(
        "[KERN] first user dispatch pid={pid} fs-base=0x0 personality-hooks=none\n"
    ));
}

/// See [`PersonalityHooks::restartable_wait_resumed`].
#[cfg_attr(
    any(
        feature = "m1-self-test",
        feature = "m2-double-fault-self-test",
        feature = "m2-timer-self-test"
    ),
    allow(dead_code)
)]
pub(crate) fn on_restartable_wait_resumed(pid: u64, nr: u64, outcome: WaitOutcome, retry: bool) {
    if let Some(hooks) = personality_hooks() {
        (hooks.restartable_wait_resumed)(pid, nr, outcome, retry);
    }
}

/// See [`PersonalityHooks::stream_event`].
#[cfg_attr(not(clean_slate_system_init), allow(dead_code))]
pub(crate) fn on_stream_event() {
    if let Some(hooks) = personality_hooks() {
        (hooks.stream_event)();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Native M3 ABI: `SYSCALL_NR_READ_U64 = 1` (kernel/src/syscall/mod.rs).
    const NATIVE_NR_READ_U64: u64 = 1;

    #[test]
    fn overlapping_syscall_number_one_is_routed_by_personality_only() {
        #[cfg(clean_slate_linux)]
        assert_eq!(NATIVE_NR_READ_U64, clean_slate_linux_abi::SYS_WRITE);

        let native_target = dispatch_target_for(ExecutionPersonality::Native);
        let linux_target = dispatch_target_for(ExecutionPersonality::LinuxX86_64);
        assert_eq!(native_target, SyscallDispatchTarget::Native);
        assert_eq!(linux_target, SyscallDispatchTarget::LinuxX86_64);
        assert_ne!(native_target, linux_target);

        // Interpretation of RAX=1 depends on the trusted personality tag, not
        // on the number alone. `dispatch_target_for` takes ExecutionPersonality
        // (process metadata), never a u64 decoded from user registers.
        match (native_target, NATIVE_NR_READ_U64) {
            (SyscallDispatchTarget::Native, 1) => {}
            _ => panic!("native personality must own native nr 1"),
        }
        // Linux `write` is 1 (`clean_slate_linux_abi::SYS_WRITE`, checked above when the
        // personality is built).
        match (linux_target, 1) {
            (SyscallDispatchTarget::LinuxX86_64, 1) => {}
            _ => panic!("linux personality must own linux nr 1"),
        }
    }

    #[test]
    fn default_personality_is_native() {
        assert_eq!(
            ExecutionPersonality::default(),
            ExecutionPersonality::Native
        );
    }
}
