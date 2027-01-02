//! A stop's rescue save while other programs keep storage busy (#823).
//!
//! The kernel refuses a storage request with `EAGAIN` when its queue has no place for it. Nothing
//! was queued then, so the same request can be sent again. `StopCalls` does that while the app
//! is being stopped: every [`RETRY_NS`], asleep in between, until shortly before the deadline at
//! which the kernel ends the app. Every other answer is passed on once and never repeated, one
//! that leaves open whether the request was carried out included. Before a stop it changes
//! nothing.
//!
//! A window lost with text not saved (`crate::run`) gets the same rescue. Nothing ends the app at
//! a given time then, so its deadline is one the app sets itself (`run::LOST_GRACE_NS`), until a
//! stop is asked for: `StopCalls` looks for one whenever it compares the time, and from then on
//! the earlier of the two deadlines counts, with all the margins below. There is time then for what
//! a stop has none for: a save that failed for another reason than a busy queue is made once more,
//! unless the text was kept or may have been saved, or [`REFUSAL_MARGIN_NS`] or less is left. That
//! helps when storage crashed during the save: requests wait while it starts again (2 s after its
//! first crash), one change is refused to tell the app of the loss (#826), and the next are done.
//!
//! How long before the deadline each part of a save gives up. The times are from 200 measured
//! saves on a busy PC (#823):
//!
//! - Work before the rename: [`RENAME_MARGIN_NS`]. A rename needed 58 ms (median) and 163 ms (9 of
//!   10) when it found a place at once, and 65 ms and 147 ms with its waits beside two programs
//!   that never pause. So it gets 200 ms to find a place and then 200 ms to finish.
//! - The rename: [`CLEANUP_MARGIN_NS`], what it needs to finish. No new work starts after this
//!   moment either, so that a save too slow to finish can still remove its file.
//! - What follows a failure: [`EXIT_MARGIN_NS`], for a request just sent and the app's last lines.
//!
//! Once every write is done the temporary file holds the whole text, and it is never removed at a
//! stop: a save whose rename was given up on, or failed, commits it, and the next start keeps it
//! under a name the person sees (`store::SAVE_KEPT`). That is one request, sent first, and each
//! request waited 57 ms (median) for a place: 150 ms are mostly enough. Without a place the text
//! is durable at the next commit, anyone's. All this holds unless a crash of the storage service
//! loses staged text: the commit then fails (#826), the save says that the text was not kept, and
//! the temporary file can be left. It is empty then, or, when another program committed during the
//! save, it holds what was staged by that commit: zeros, or part of the text with zeros after it.
//! For a file from elsewhere two more requests remove the empty file made for it, which often do
//! not fit in.
//!
//! **An old refusal is taken first (#826).** After a crash of the storage service the kernel
//! refuses the next change of a program that was given an answer while something was not durable.
//! When that crash was before the stop, the refused change would be the rescue's first, and the
//! text would be lost for a crash it had nothing to do with. So with a text to save, and before
//! the rescue begins, `DocStore::take_old_refusal` sends one commit and ignores its answer. It is
//! sent once, a busy queue's refusal included, and not when less than [`REFUSAL_MARGIN_NS`] is
//! left: where nothing is to be refused it costs what any commit does, the time of one of the
//! rescue's own two (58 ms median, 163 ms for 9 of 10).
//!
//! A save given up on during its writes removes the temporary file, which holds part of the text:
//! 350 ms for two requests, or four for a file from elsewhere, mostly enough. Both removals are
//! best effort; the next start keeps a temporary file left here as well.

use clean_slate_native_abi::object::{OBJECT_SUBOP_SUBMIT_AT, SYSCALL_NR_CAP_OBJECT};
use clean_slate_native_abi::service_stop::SERVICE_STOP_GRACE_NS;
use clean_slate_native_abi::status::STATUS_EAGAIN;
use clean_slate_runtime::port::{Deadline, WorkSet};
use clean_slate_runtime::{clock, process, Syscalls};

/// The sleep before a refused request is sent again. With 10 ms only 3 of 40 saves beside two
/// programs that never pause were done in time, with 1 ms 24 of 40.
pub const RETRY_NS: u64 = 1_000_000;
pub const RENAME_MARGIN_NS: u64 = 400_000_000;
pub const CLEANUP_MARGIN_NS: u64 = 200_000_000;
pub const EXIT_MARGIN_NS: u64 = 50_000_000;
/// With less time than this left, the commit that takes an old refusal is not sent: the rescue
/// needs it. Nor is a failed save made once more at a lost window.
pub const REFUSAL_MARGIN_NS: u64 = SERVICE_STOP_GRACE_NS * 3 / 4;
const _: () = assert!(
    EXIT_MARGIN_NS < CLEANUP_MARGIN_NS
        && CLEANUP_MARGIN_NS < RENAME_MARGIN_NS
        && RENAME_MARGIN_NS < SERVICE_STOP_GRACE_NS / 2
        && RENAME_MARGIN_NS < REFUSAL_MARGIN_NS
);

/// What a save is doing, which decides how long a refused request is sent again.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Step {
    /// Everything up to the rename.
    Write,
    Rename,
    /// What follows a failure: finding out how the rename went, keeping the whole text, and
    /// removing the files made.
    Cleanup,
}

impl Step {
    const fn margin_ns(self) -> u64 {
        match self {
            Self::Write => RENAME_MARGIN_NS,
            Self::Rename => CLEANUP_MARGIN_NS,
            Self::Cleanup => EXIT_MARGIN_NS,
        }
    }
}

/// A stop under way.
struct Stop {
    /// When the kernel ends the app, or when the app means to end itself.
    deadline_ns: u64,
    work: WorkSet,
    /// A work-set mask nothing sets, to sleep on.
    idle: u32,
    /// A request was given up on: no further save is begun.
    given_up: bool,
    /// The deadline is the app's own, and a stop may still be asked for.
    heeds_stop: bool,
}

impl Stop {
    /// Whether less than `margin_ns` is left, or the time is not known.
    fn passed<S: Syscalls>(&mut self, sys: &mut S, margin_ns: u64) -> bool {
        if self.heeds_stop {
            if let Ok(Some(asked_ns)) = process::stop_requested(sys) {
                self.deadline_ns = self.deadline_ns.min(asked_ns);
                self.heeds_stop = false;
            }
        }
        clock::monotonic(sys).map_or(true, |now| {
            now >= self.deadline_ns.saturating_sub(margin_ns)
        })
    }
}

/// The system calls of a store, with the retries of a stop.
pub(crate) struct StopCalls<S> {
    pub(crate) sys: S,
    pub(crate) step: Step,
    /// The app is ending, at a stop or a lost window, whether or not requests are sent again.
    pub(crate) stopping: bool,
    /// See [`crate::store::DocStore::heed_stop`].
    pub(crate) heeds_stop: bool,
    stop: Option<Stop>,
}

impl<S: Syscalls> StopCalls<S> {
    pub(crate) const fn new(sys: S) -> Self {
        Self {
            sys,
            step: Step::Write,
            stopping: false,
            heeds_stop: false,
            stop: None,
        }
    }

    /// See [`crate::store::DocStore::stop_by`].
    pub(crate) fn stop_by(
        &mut self,
        deadline_ns: Option<u64>,
        work: WorkSet,
        idle_bit: u32,
    ) -> bool {
        self.stopping = true;
        let Some(deadline_ns) = deadline_ns else {
            return false;
        };
        let in_time = clock::monotonic(&mut self.sys)
            .is_ok_and(|now| now < deadline_ns.saturating_sub(RENAME_MARGIN_NS));
        self.stop = in_time.then_some(Stop {
            deadline_ns,
            work,
            idle: 1 << idle_bit,
            given_up: false,
            heeds_stop: self.heeds_stop,
        });
        in_time
    }

    /// Whether requests are sent again and more than `margin_ns` is left.
    pub(crate) fn has_left(&mut self, margin_ns: u64) -> bool {
        let Self { sys, stop, .. } = self;
        stop.as_mut()
            .is_some_and(|stop| !stop.passed(sys, margin_ns))
    }
}

impl<S: Syscalls> Syscalls for StopCalls<S> {
    fn syscall(&mut self, nr: u64, args: [u64; 6]) -> u64 {
        let Self {
            sys, step, stop, ..
        } = self;
        let Some(stop) = stop
            .as_mut()
            .filter(|_| nr == SYSCALL_NR_CAP_OBJECT && args[0] == OBJECT_SUBOP_SUBMIT_AT)
        else {
            return sys.syscall(nr, args);
        };
        if *step == Step::Write && (stop.given_up || stop.passed(sys, CLEANUP_MARGIN_NS)) {
            stop.given_up = true;
            return STATUS_EAGAIN;
        }
        loop {
            let answer = sys.syscall(nr, args);
            if answer != STATUS_EAGAIN {
                return answer;
            }
            let slept = !stop.passed(sys, step.margin_ns())
                && clock::monotonic(sys)
                    .and_then(|now| {
                        let until = Deadline::after(now, RETRY_NS);
                        stop.work.sleep_until(sys, stop.idle, until)
                    })
                    .is_ok();
            if !slept {
                stop.given_up = true;
                return answer;
            }
        }
    }
}
