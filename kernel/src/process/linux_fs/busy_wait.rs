//! #688: a Linux `/home` or `/tmp` syscall that the object request queue refuses for want of
//! a slot waits for one, for at most [`BUSY_WAIT_BOUND_NS`] in all, then fails with `EAGAIN`.
//!
//! The refusal takes nothing (no slot, no request), so a waiting process holds no slot. It
//! blocks on [`OBJECT_SLOT_FREE_KEY`], which every slot release wakes, and the wake runs the
//! syscall again from the top (`RetrySyscall`), where it competes for the clients' slots like
//! any other client: the queue's admission rules, the clients' total and the audit service's
//! and the loader's slots are unchanged. Every waiter is woken and they race; whoever loses
//! waits again with the deadline of its first refusal, which is kept per process here
//! ([`BusyWaits`]) because the syscall re-executes from scratch, so no number of lost races
//! extends a wait past the bound. The deadline also runs the syscall again: past it, a refusal
//! fails with `EAGAIN`, or (a `/home` write that already staged chunks) returns the bytes
//! written so far, through the handler's own result path, which moves the fd offset too.
//!
//! An entry lives from a syscall's first refusal until that syscall completes
//! ([`end_syscall`], from the Linux dispatcher) or its process exits ([`release_for_process`]);
//! an entry whose process is no longer that live instance is free, so a reused pid or a killed
//! process can never inherit a deadline.

use clean_slate_linux_abi::{LinuxErrno, LinuxSyscallRequest, EAGAIN};
use clean_slate_service_lifecycle::InstanceGeneration;

use crate::sched::wait::WaitKey;
use crate::sync::global_cell::GlobalCell;
use crate::syscall::linux::table::LinuxSyscallContext;

pub(crate) use crate::capability::object::OBJECT_SLOT_FREE_KEY;

/// The longest a syscall waits for queue slots, in all, from its first refusal (owner to
/// confirm, #688). Storage requests complete in milliseconds; a slot held this long means a
/// client holds it without polling.
pub(crate) const BUSY_WAIT_BOUND_NS: u64 = 2_000_000_000;

/// One entry per Linux process at most: a process has one syscall at a time.
const BUSY_WAITS: usize = crate::process::PROCESS_REGISTRY_CAPACITY;

/// A syscall that was refused a slot: whose, which syscall, and until when it may wait.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BusyWait {
    pid: u64,
    generation: InstanceGeneration,
    nr: u64,
    args: [u64; 6],
    deadline_ns: u64,
}

/// What a refused syscall does now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BusyVerdict {
    /// Block until a slot frees or `deadline_ns`, then run the syscall again.
    Wait { deadline_ns: u64 },
    /// The bound is spent: the syscall fails ([`after_bound`]).
    Fail,
}

/// The syscalls waiting for a slot, by process.
pub(crate) struct BusyWaits([Option<BusyWait>; BUSY_WAITS]);

impl BusyWaits {
    pub(crate) const fn new() -> Self {
        Self([None; BUSY_WAITS])
    }

    /// `pid` (live instance `generation`) was refused a slot at `now_ns` in `request`. The
    /// deadline is set at the syscall's first refusal and kept across its restarts; any other
    /// entry of `pid` (another syscall, another instance) is replaced. `is_live` says whether an
    /// entry's process is still that instance; an entry that is not is free.
    pub(crate) fn refused(
        &mut self,
        pid: u64,
        generation: InstanceGeneration,
        request: &LinuxSyscallRequest,
        now_ns: u64,
        is_live: impl Fn(u64, InstanceGeneration) -> bool,
    ) -> BusyVerdict {
        let this = |wait: &BusyWait| {
            wait.pid == pid
                && wait.generation == generation
                && wait.nr == request.nr
                && wait.args == request.args
        };
        let index = match self
            .0
            .iter()
            .position(|entry| entry.is_some_and(|w| this(&w)))
        {
            Some(index) => index,
            None => {
                let free = self.0.iter().position(|entry| {
                    entry.is_none_or(|wait| wait.pid == pid || !is_live(wait.pid, wait.generation))
                });
                let Some(index) = free else {
                    // Unreachable while the table has a row per process; failing is bounded.
                    return BusyVerdict::Fail;
                };
                self.forget(pid);
                self.0[index] = Some(BusyWait {
                    pid,
                    generation,
                    nr: request.nr,
                    args: request.args,
                    deadline_ns: now_ns.saturating_add(BUSY_WAIT_BOUND_NS),
                });
                index
            }
        };
        let deadline_ns = self.0[index].map_or(0, |wait| wait.deadline_ns);
        if now_ns >= deadline_ns {
            self.0[index] = None;
            BusyVerdict::Fail
        } else {
            BusyVerdict::Wait { deadline_ns }
        }
    }

    /// `pid`'s syscall completed, or `pid` exited: its wait, if any, is over.
    pub(crate) fn forget(&mut self, pid: u64) {
        for entry in &mut self.0 {
            if entry.is_some_and(|wait| wait.pid == pid) {
                *entry = None;
            }
        }
    }

    /// Entries held, live or not (host tests).
    #[cfg(test)]
    fn held(&self) -> usize {
        self.0.iter().flatten().count()
    }
}

/// A syscall's result once its wait is spent with `done` bytes already written: the Linux
/// short count when there are any, `EAGAIN` otherwise (owner to confirm, #688).
pub(crate) fn after_bound(done: usize) -> Result<usize, LinuxErrno> {
    if done > 0 {
        Ok(done)
    } else {
        Err(EAGAIN)
    }
}

static BUSY: GlobalCell<BusyWaits> = GlobalCell::new(BusyWaits::new());

fn busy() -> &'static mut BusyWaits {
    unsafe { &mut *BUSY.get() }
}

/// Refusals that waited, and syscalls that failed after the bound (`m9-userspace-self-test`
/// evidence).
#[cfg(feature = "m9-userspace-self-test")]
static WAITS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
#[cfg(feature = "m9-userspace-self-test")]
static FAILS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// `(waits, fails)` so far.
#[cfg(feature = "m9-userspace-self-test")]
pub(crate) fn counts() -> (u32, u32) {
    use core::sync::atomic::Ordering;
    (WAITS.load(Ordering::Relaxed), FAILS.load(Ordering::Relaxed))
}

/// The calling syscall was refused a slot: blocks it until `key` wakes (a slot frees, or for
/// `/tmp` the process's own earlier request completes) or its deadline, and runs it again;
/// `Err(EAGAIN)` once the bound is spent. Without a calibrated clock there is no deadline to
/// bound a wait, so it fails at once. The block never returns here (the handler's frame is
/// abandoned), so callers return the result as it is.
pub(crate) fn wait_for_slot(
    request: &LinuxSyscallRequest,
    ctx: &mut LinuxSyscallContext<'_>,
    key: WaitKey,
) -> Result<u64, LinuxErrno> {
    let verdict = if crate::time::tsc_hz().is_some() {
        busy().refused(
            ctx.pid,
            ctx.instance_generation,
            request,
            crate::time::monotonic_ns(),
            |pid, generation| crate::process::live_instance_generation(pid) == Some(generation),
        )
    } else {
        BusyVerdict::Fail
    };
    match verdict {
        BusyVerdict::Wait { deadline_ns } => {
            #[cfg(feature = "m9-userspace-self-test")]
            WAITS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            crate::syscall::linux::block::block_linux_syscall_retry(
                request,
                ctx,
                key,
                crate::sched::wait::Deadline::MonotonicNs(deadline_ns),
            )
        }
        BusyVerdict::Fail => {
            #[cfg(feature = "m9-userspace-self-test")]
            FAILS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            crate::diagnostics::log::kernel_log_fmt(format_args!(
                "[LNX ] storage busy pid={} nr={} errno=EAGAIN\n",
                ctx.pid, request.nr
            ));
            Err(EAGAIN)
        }
    }
}

/// The Linux dispatcher completed a syscall of `pid`: a wait it had is over.
pub(crate) fn end_syscall(pid: u64) {
    busy().forget(pid);
}

/// `pid` is exiting.
pub(crate) fn release_for_process(pid: u64) {
    busy().forget(pid);
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECOND: u64 = 1_000_000_000;
    const LIVE: InstanceGeneration = InstanceGeneration(3);

    fn write(fd: u64, count: u64) -> LinuxSyscallRequest {
        LinuxSyscallRequest {
            nr: clean_slate_linux_abi::SYS_WRITE,
            args: [fd, 0x40_0000, count, 0, 0, 0],
        }
    }

    fn live(pid: u64, generation: InstanceGeneration) -> bool {
        pid < 100 && generation == LIVE
    }

    /// Refused, it waits until the bound; a slot freeing before then lets the syscall run
    /// (the caller submits and completes it), and its completion leaves nothing behind.
    #[test]
    fn a_refused_syscall_waits_then_succeeds_when_a_slot_frees() {
        let mut waits = BusyWaits::new();
        let request = write(3, 10);
        assert_eq!(
            waits.refused(1, LIVE, &request, 5 * SECOND, live),
            BusyVerdict::Wait {
                deadline_ns: 7 * SECOND
            }
        );
        // Woken by a free slot; the submit succeeds and the syscall completes.
        waits.forget(1);
        assert_eq!(waits.held(), 0);
        // The same syscall again (a loop writing the same buffer) starts a new bound.
        assert_eq!(
            waits.refused(1, LIVE, &request, 9 * SECOND, live),
            BusyVerdict::Wait {
                deadline_ns: 11 * SECOND
            }
        );
    }

    /// Past the bound it fails with `EAGAIN` and keeps nothing, so nothing further is
    /// submitted for it.
    #[test]
    fn a_wait_past_the_bound_fails_with_eagain() {
        let mut waits = BusyWaits::new();
        let request = write(3, 10);
        assert!(matches!(
            waits.refused(1, LIVE, &request, SECOND, live),
            BusyVerdict::Wait { .. }
        ));
        assert_eq!(
            waits.refused(1, LIVE, &request, 3 * SECOND, live),
            BusyVerdict::Fail
        );
        assert_eq!(after_bound(0), Err(EAGAIN));
        assert_eq!(waits.held(), 0);
    }

    /// Woken over and over and losing every race, a syscall keeps its first deadline: the
    /// verdict at the bound is a failure, however many times it was woken.
    #[test]
    fn repeated_wakes_never_extend_the_bound() {
        let mut waits = BusyWaits::new();
        let request = write(4, 600);
        let first = SECOND;
        let mut now = first;
        while now < first + BUSY_WAIT_BOUND_NS {
            assert_eq!(
                waits.refused(1, LIVE, &request, now, live),
                BusyVerdict::Wait {
                    deadline_ns: first + BUSY_WAIT_BOUND_NS
                }
            );
            now += 7_000_000;
        }
        assert_eq!(
            waits.refused(1, LIVE, &request, now, live),
            BusyVerdict::Fail
        );
    }

    /// A `/home` write refused on a later chunk, past the bound: the bytes already staged are
    /// the result (a short count), never an error that hides them.
    #[test]
    fn a_multi_chunk_write_returns_its_short_count() {
        let mut waits = BusyWaits::new();
        let request = write(5, 1500);
        // The second chunk (bytes 512..) is refused, then again at the bound.
        assert!(matches!(
            waits.refused(1, LIVE, &request, SECOND, live),
            BusyVerdict::Wait { .. }
        ));
        assert_eq!(
            waits.refused(1, LIVE, &request, SECOND + BUSY_WAIT_BOUND_NS, live),
            BusyVerdict::Fail
        );
        assert_eq!(after_bound(512), Ok(512));
    }

    /// A process that exits (or is killed) while waiting leaves nothing: its entry goes at
    /// exit, and one left by a killed instance is free to any other process.
    #[test]
    fn exit_while_waiting_leaves_nothing() {
        let mut waits = BusyWaits::new();
        let request = write(3, 10);
        waits.refused(1, LIVE, &request, SECOND, live);
        waits.forget(1);
        assert_eq!(waits.held(), 0);
        // Killed: never forgotten, but no longer live, so its row is reused.
        let mut full = BusyWaits::new();
        for pid in 0..BUSY_WAITS as u64 {
            full.refused(200 + pid, LIVE, &request, SECOND, |_, _| true);
        }
        assert_eq!(
            full.refused(1, LIVE, &request, SECOND, |_, _| true),
            BusyVerdict::Fail,
            "a table of live waits has no row"
        );
        assert_eq!(
            full.refused(1, LIVE, &request, SECOND, live),
            BusyVerdict::Wait {
                deadline_ns: 3 * SECOND
            },
            "a dead process's row is free"
        );
    }

    /// Two processes waiting on one freed slot: both are woken and race; the winner's syscall
    /// completes, the loser waits again with its own first deadline and fails at it.
    #[test]
    fn two_waiters_on_one_freed_slot_each_keep_their_own_bound() {
        let mut waits = BusyWaits::new();
        let (a, b) = (write(3, 10), write(3, 10));
        assert!(matches!(
            waits.refused(1, LIVE, &a, SECOND, live),
            BusyVerdict::Wait { .. }
        ));
        assert!(matches!(
            waits.refused(2, LIVE, &b, SECOND + SECOND / 2, live),
            BusyVerdict::Wait { .. }
        ));
        // One slot frees: 1 wins and completes, 2 loses and waits on.
        waits.forget(1);
        assert_eq!(
            waits.refused(2, LIVE, &b, 2 * SECOND, live),
            BusyVerdict::Wait {
                deadline_ns: SECOND + SECOND / 2 + BUSY_WAIT_BOUND_NS
            }
        );
        assert_eq!(
            waits.refused(2, LIVE, &b, SECOND / 2 + 3 * SECOND, live),
            BusyVerdict::Fail
        );
        assert_eq!(waits.held(), 0);
    }

    /// No process inherits another's deadline: not a reused pid's new instance, not another
    /// syscall of the same process, not another process with the same syscall.
    #[test]
    fn a_deadline_belongs_to_one_syscall_of_one_instance() {
        let mut waits = BusyWaits::new();
        let request = write(3, 10);
        waits.refused(1, LIVE, &request, SECOND, live);
        // Long after 1's deadline, each of these starts its own bound.
        let late = 10 * SECOND;
        let fresh = BusyVerdict::Wait {
            deadline_ns: late + BUSY_WAIT_BOUND_NS,
        };
        assert_eq!(waits.refused(2, LIVE, &request, late, live), fresh);
        assert_eq!(
            waits.refused(1, InstanceGeneration(4), &request, late, |_, _| true),
            fresh
        );
        assert_eq!(waits.refused(1, LIVE, &write(3, 11), late, live), fresh);
        // One row per process: each replacement took the process's old row.
        assert_eq!(waits.held(), 2);
    }
}
