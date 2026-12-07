//! #688: a Linux `/home` or `/tmp` syscall that the object request queue refuses for want of
//! a slot waits for one, for at most [`BUSY_WAIT_BOUND_NS`] in all, then fails with the errno
//! [`busy_errno`] gives its syscall (`EIO` for reads, commits and lookups, `EAGAIN` for changes).
//!
//! The refusal takes nothing (no slot, no request), so a waiting process holds no slot. It
//! blocks on [`OBJECT_SLOT_FREE_KEY`], which every slot release wakes, and the wake runs the
//! syscall again from the top (`RetrySyscall`), where it competes for the clients' slots like
//! any other client: the queue's admission rules, the clients' total and the audit service's
//! and the loader's slots are unchanged. Every waiter is woken and they race; whoever loses
//! waits again with the deadline of its first refusal, which is kept per process here
//! ([`BusyWaits`]) because the syscall re-executes from scratch, so no number of lost races
//! extends a wait past the bound. The deadline also runs the syscall again: past it, a refusal
//! fails with that errno, or (a `/home` write that already staged chunks) returns the bytes
//! written so far, through the handler's own result path, which moves the fd offset too.
//!
//! An entry lives from a syscall's first refusal until that syscall completes
//! ([`end_syscall`], from the Linux dispatcher) or its process is torn down
//! ([`release_for_process`], from the object-queue teardown hook, exit and kill alike). Pids
//! are never reused (`process::id_allocator`); as defence in depth an entry also names its
//! process's instance generation, and one whose process is no longer that live instance counts
//! as free, so no process can ever inherit another's deadline.
//!
//! A syscall that fails because its bound was spent is reported on the console when the
//! dispatcher completes it with an error (not for a `/home` write's short count), rate-limited
//! ([`report_due`]): `[LNX ] busy fail pid=P nr=N errno=E n=C`, `C` the failures so far.

use clean_slate_linux_abi::{LinuxErrno, LinuxSyscallRequest, EAGAIN, EIO};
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
    /// The bound is spent and the syscall was told to fail; kept until it completes, so the
    /// dispatcher can report it if it does complete with an error.
    failed: bool,
}

/// What a refused syscall does now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BusyVerdict {
    /// Block until a slot frees or `deadline_ns`, then run the syscall again.
    Wait { deadline_ns: u64 },
    /// The bound is spent: the syscall fails ([`after_bound`]).
    Fail,
}

/// The syscalls waiting for a slot, by process, and how many rows are held, so the
/// dispatcher's call on every Linux syscall returns at once when none is.
pub(crate) struct BusyWaits {
    rows: [Option<BusyWait>; BUSY_WAITS],
    held: usize,
}

impl BusyWaits {
    pub(crate) const fn new() -> Self {
        Self {
            rows: [None; BUSY_WAITS],
            held: 0,
        }
    }

    fn set(&mut self, index: usize, wait: BusyWait) {
        if self.rows[index].is_none() {
            self.held += 1;
        }
        self.rows[index] = Some(wait);
    }

    fn clear(&mut self, index: usize) -> Option<BusyWait> {
        let wait = self.rows[index].take();
        if wait.is_some() {
            self.held -= 1;
        }
        wait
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
            .rows
            .iter()
            .position(|entry| entry.is_some_and(|w| this(&w)))
        {
            Some(index) => index,
            None => {
                let free = self.rows.iter().position(|entry| {
                    entry.is_none_or(|wait| wait.pid == pid || !is_live(wait.pid, wait.generation))
                });
                let Some(index) = free else {
                    // Unreachable while the table has a row per process; failing is bounded.
                    return BusyVerdict::Fail;
                };
                self.forget(pid);
                self.set(
                    index,
                    BusyWait {
                        pid,
                        generation,
                        nr: request.nr,
                        args: request.args,
                        deadline_ns: now_ns.saturating_add(BUSY_WAIT_BOUND_NS),
                        failed: false,
                    },
                );
                index
            }
        };
        let Some(mut wait) = self.rows[index] else {
            return BusyVerdict::Fail;
        };
        if now_ns >= wait.deadline_ns {
            wait.failed = true;
            self.rows[index] = Some(wait);
            BusyVerdict::Fail
        } else {
            BusyVerdict::Wait {
                deadline_ns: wait.deadline_ns,
            }
        }
    }

    /// `pid`'s syscall completed: its wait, if any, is over. Returns the syscall number of a
    /// wait whose bound was spent ([`BusyVerdict::Fail`]), for the caller to report.
    pub(crate) fn end(&mut self, pid: u64) -> Option<u64> {
        if self.held == 0 {
            return None;
        }
        let mut failed = None;
        for index in 0..BUSY_WAITS {
            if self.rows[index].is_some_and(|wait| wait.pid == pid) {
                failed = self
                    .clear(index)
                    .filter(|wait| wait.failed)
                    .map(|wait| wait.nr);
            }
        }
        failed
    }

    /// `pid` exited or another syscall of its replaced this one: its wait, if any, is over.
    pub(crate) fn forget(&mut self, pid: u64) {
        let _ = self.end(pid);
    }

    /// Rows held, live or not (host tests).
    #[cfg(test)]
    fn held(&self) -> usize {
        assert_eq!(self.held, self.rows.iter().flatten().count());
        self.held
    }
}

/// #688 review S2: whether the `count`th bound failure is printed: the first four, then each
/// power of two, so a program looping on a busy queue cannot flood the console.
pub(crate) const fn report_due(count: u64) -> bool {
    count <= 4 || count.is_power_of_two()
}

/// #688, the owner's decision of 2026-12-07: the errno a syscall `nr` fails with once its wait
/// for a slot is spent. `EIO` for reading (`read`), for the commits that make writes durable
/// (`fsync`, `fdatasync`, and the one `close` of a written `/home` fd performs), and for
/// looking (`stat`, `lstat`: `EAGAIN` is not among their errors, and a caller testing a file's
/// existence would read it as "no such file"); `EAGAIN` for changing (`open`, which may create
/// or truncate, `write`, `writev`, `ftruncate`, `rename`, `unlink`, `mkdir`). Any other
/// syscall gets `EIO`: no other reaches the queue today (`fstat`, `lseek` and `getdents64` are
/// answered from the kernel's view).
pub(crate) const fn busy_errno(nr: u64) -> LinuxErrno {
    use clean_slate_linux_abi::{
        SYS_CLOSE, SYS_FDATASYNC, SYS_FSYNC, SYS_FTRUNCATE, SYS_LSTAT, SYS_MKDIR, SYS_OPEN,
        SYS_READ, SYS_RENAME, SYS_STAT, SYS_UNLINK, SYS_WRITE, SYS_WRITEV,
    };
    match nr {
        SYS_OPEN | SYS_WRITE | SYS_WRITEV | SYS_FTRUNCATE | SYS_RENAME | SYS_UNLINK | SYS_MKDIR => {
            EAGAIN
        }
        SYS_READ | SYS_FSYNC | SYS_FDATASYNC | SYS_CLOSE | SYS_STAT | SYS_LSTAT => EIO,
        _ => EIO,
    }
}

/// A syscall's result once its wait is spent with `done` bytes already written: the Linux
/// short count when there are any, `errno` ([`busy_errno`]) otherwise.
pub(crate) fn after_bound(done: usize, errno: LinuxErrno) -> Result<usize, LinuxErrno> {
    if done > 0 {
        Ok(done)
    } else {
        Err(errno)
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
/// `Err(busy_errno(nr))` once the bound is spent. Without a calibrated clock there is no deadline to
/// bound a wait, so it fails at once. The block never returns here (the handler's frame is
/// abandoned), so callers return the result as it is.
pub(crate) fn wait_for_slot(
    request: &LinuxSyscallRequest,
    ctx: &mut LinuxSyscallContext<'_>,
    key: WaitKey,
) -> Result<u64, LinuxErrno> {
    // Without a calibrated clock "now" is the end of time: the first refusal is already past
    // its bound, and the row records the failure for the dispatcher to report.
    let now_ns = if crate::time::tsc_hz().is_some() {
        crate::time::monotonic_ns()
    } else {
        u64::MAX
    };
    let verdict = busy().refused(
        ctx.pid,
        ctx.instance_generation,
        request,
        now_ns,
        |pid, generation| crate::process::live_instance_generation(pid) == Some(generation),
    );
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
            Err(busy_errno(request.nr))
        }
    }
}

/// Bound failures completed with an error so far (all of them, printed or not).
static FAILURES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// The Linux dispatcher completed a syscall of `pid` with `result`: a wait it had is over. One
/// whose bound was spent and that failed is reported, rate-limited ([`report_due`]); a
/// `/home` write that returned its short count is not a failure and is not reported. The
/// errno is printed as its number, whatever it is.
pub(crate) fn end_syscall(pid: u64, result: Result<u64, LinuxErrno>) {
    let (Some(nr), Err(errno)) = (busy().end(pid), result) else {
        return;
    };
    let count = FAILURES.fetch_add(1, core::sync::atomic::Ordering::Relaxed) + 1;
    if report_due(count) {
        report_line(
            pid,
            nr,
            errno,
            count,
            crate::diagnostics::log::kernel_log_fmt,
        );
    }
}

/// The report of a bound failure: `[LNX ] busy fail pid=P nr=N errno=E n=C`, at most 63 bytes
/// with its newline for a pid and count of up to 10 digits, a Linux syscall number (3) and an
/// errno (4).
fn report_line(
    pid: u64,
    nr: u64,
    errno: LinuxErrno,
    count: u64,
    emit: impl FnOnce(core::fmt::Arguments<'_>),
) {
    emit(format_args!(
        "[LNX ] busy fail pid={pid} nr={nr} errno={} n={count}\n",
        errno.0
    ));
}

/// `pid` is being torn down (exit or kill).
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
        // Woken by a free slot; the submit succeeds and the syscall completes, unreported.
        assert_eq!(waits.end(1), None);
        assert_eq!(waits.held(), 0);
        // The same syscall again (a loop writing the same buffer) starts a new bound.
        assert_eq!(
            waits.refused(1, LIVE, &request, 9 * SECOND, live),
            BusyVerdict::Wait {
                deadline_ns: 11 * SECOND
            }
        );
    }

    /// Past the bound it fails with `EAGAIN`, and again if asked again in that run (nothing
    /// further is submitted for it); its completion is reported once and keeps nothing.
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
        assert_eq!(
            waits.refused(1, LIVE, &request, 3 * SECOND, live),
            BusyVerdict::Fail
        );
        assert_eq!(after_bound(0, busy_errno(request.nr)), Err(EAGAIN));
        assert_eq!(waits.end(1), Some(clean_slate_linux_abi::SYS_WRITE));
        assert_eq!(waits.end(1), None);
        assert_eq!(waits.held(), 0);
    }

    /// #688, the owner's decision: the errno after the bound, per syscall. Pinned: a change
    /// here is a change to the ABI the docs' table states.
    #[test]
    fn the_errno_after_the_bound_is_eio_for_reads_commits_and_lookups() {
        use clean_slate_linux_abi::{
            SYS_CLOSE, SYS_FDATASYNC, SYS_FSYNC, SYS_FTRUNCATE, SYS_LSTAT, SYS_MKDIR, SYS_OPEN,
            SYS_READ, SYS_RENAME, SYS_STAT, SYS_UNLINK, SYS_WRITE, SYS_WRITEV,
        };
        let table = [
            (SYS_READ, EIO),
            (SYS_FSYNC, EIO),
            (SYS_FDATASYNC, EIO),
            (SYS_CLOSE, EIO),
            (SYS_STAT, EIO),
            (SYS_LSTAT, EIO),
            (SYS_OPEN, EAGAIN),
            (SYS_WRITE, EAGAIN),
            (SYS_WRITEV, EAGAIN),
            (SYS_FTRUNCATE, EAGAIN),
            (SYS_RENAME, EAGAIN),
            (SYS_UNLINK, EAGAIN),
            (SYS_MKDIR, EAGAIN),
            // Any other syscall (none reaches the queue today).
            (clean_slate_linux_abi::SYS_LSEEK, EIO),
        ];
        for (nr, errno) in table {
            assert_eq!(busy_errno(nr), errno, "syscall {nr}");
        }
        // The short count rule is the same for every errno.
        assert_eq!(after_bound(512, EIO), Ok(512));
        assert_eq!(after_bound(0, EIO), Err(EIO));
    }

    /// #688 review S2: without a clock every refusal fails at once (the glue passes the end of
    /// time as "now"), and is still a failure the dispatcher reports.
    #[test]
    fn with_no_clock_a_refusal_fails_at_once() {
        let mut waits = BusyWaits::new();
        assert_eq!(
            waits.refused(1, LIVE, &write(3, 10), u64::MAX, live),
            BusyVerdict::Fail
        );
        assert_eq!(waits.end(1), Some(clean_slate_linux_abi::SYS_WRITE));
    }

    /// #688 review S2: the failure reports are bounded: the first four, then one per power of
    /// two, so a million failures print 21 lines; each fits a 64-byte console line, its errno
    /// printed as a number.
    #[test]
    fn failure_reports_are_rate_limited_and_short() {
        let printed = (1..=1_000_000u64).filter(|n| report_due(*n)).count();
        assert_eq!(printed, 4 + 17, "1..=4, then 8, 16, .., 2^19");
        assert!(report_due(1) && report_due(4) && report_due(8) && !report_due(5));
        let mut line = std::string::String::new();
        report_line(
            9_999_999_999,
            999,
            LinuxErrno(4095),
            9_999_999_999,
            |args| line = std::format!("{args}"),
        );
        assert!(line.len() <= 64, "{} bytes: {line:?}", line.len());
        let mut line = std::string::String::new();
        report_line(66, 1, EAGAIN, 3, |args| line = std::format!("{args}"));
        assert_eq!(line, "[LNX ] busy fail pid=66 nr=1 errno=11 n=3\n");
    }

    /// The table's count of held rows matches its rows through every change, so the
    /// dispatcher's per-syscall call returns at once when none is held.
    #[test]
    fn the_held_count_follows_the_rows() {
        let mut waits = BusyWaits::new();
        assert_eq!((waits.held(), waits.end(9)), (0, None));
        waits.refused(1, LIVE, &write(3, 10), SECOND, live);
        waits.refused(2, LIVE, &write(3, 10), SECOND, live);
        // Another syscall of 1 replaces its row; a dead process's row is reused.
        waits.refused(1, LIVE, &write(4, 10), SECOND, live);
        waits.refused(3, LIVE, &write(3, 10), SECOND, |pid, _| pid != 2);
        assert_eq!(waits.held(), 2);
        waits.forget(1);
        waits.forget(3);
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
        assert_eq!(waits.end(1), Some(clean_slate_linux_abi::SYS_WRITE));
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
        assert_eq!(after_bound(512, busy_errno(request.nr)), Ok(512));
        // The short count is a success: `end_syscall` reports only an error completion, and
        // the row goes either way.
        assert_eq!(waits.end(1), Some(clean_slate_linux_abi::SYS_WRITE));
        assert_eq!(waits.held(), 0);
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
        assert_eq!(waits.end(2), Some(clean_slate_linux_abi::SYS_WRITE));
        assert_eq!(waits.held(), 0);
    }

    /// No process inherits another's deadline: not another syscall of the same process, not
    /// another process with the same syscall, and (defence in depth: pids are never reused)
    /// not a new instance under the same pid.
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
