//! Round-robin thread scheduler: thread descriptors, the scheduler table and
//! the kernel task stacks. Owns `SCHEDULER` and `TASK_STACKS`.

pub(crate) mod cpu_time;
pub(crate) mod demo_tasks;
pub(crate) mod dispatch;
pub(crate) mod fpu;
pub(crate) mod idle;
pub(crate) mod timeout;
pub(crate) mod wait;
pub(crate) mod work_set;

/// Includes one dedicated idle thread slot at `IDLE_THREAD_INDEX`.
pub(super) use crate::limits::SCHEDULER_THREAD_SLOTS;
/// Application / userspace thread slots (`MAX_WAITERS` matches this count).
pub(super) use crate::limits::TASK_COUNT;
pub(super) const IDLE_THREAD_INDEX: usize = TASK_COUNT;
use crate::arch::x86_64::context_switch::set_next_task;
use crate::arch::x86_64::context_switch::TaskStack;
use crate::arch::x86_64::context_switch::FRESH_TASK_SENTINEL;
use crate::arch::x86_64::context_switch::SYSCALL_BLOCKED_RESUME_SENTINEL;
use crate::arch::x86_64::context_switch::TASK_STACK_SIZE;
use crate::process::KERNEL_PROCESS_ID;
use crate::sync::global_cell::GlobalCell;
use crate::sync::held::HeldCount;
pub(super) const TASK_REQUIRED_PREEMPTIONS: u64 = 2;
const TASK_PROGRESS_CHUNK: u64 = 4_096;

#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ThreadState {
    Empty,
    Ready,
    Running,
    Blocked,
    Exiting,
    Exited,
    Reaped,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ThreadKind {
    Kernel,
    User,
}

#[derive(Clone, Copy)]
pub(super) struct Thread {
    pub(crate) id: u64,
    pub(crate) owner_process_id: u64,
    pub(crate) kind: ThreadKind,
    pub(crate) kernel_stack_top: u64,
    pub(crate) saved_stack_pointer: u64,
    pub(crate) launch_entry: u64,
    pub(crate) started: bool,
    pub(crate) state: ThreadState,
    pub(crate) progress_logged: bool,
    pub(crate) preemptions: u64,
    pub(crate) observed_progress: u64,
    /// Syscall `SyscallContext` pointer while blocked inside a syscall handler.
    pub(crate) blocked_syscall_frame: u64,
    pub(crate) wait_resume_outcome: wait::WaitOutcome,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ThreadProcessResources {
    pub(crate) threads: usize,
    pub(crate) runnable_threads: usize,
    pub(crate) kernel_stacks: usize,
}

/// What [`Scheduler::reap_threads_for_process`] cleared.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ReapedThreads {
    pub(crate) threads: usize,
    /// CPU ticks the reaped threads had been charged (#377).
    pub(crate) cpu_ticks: u64,
}

impl Thread {
    pub(super) const EMPTY: Self = Self {
        id: 0,
        owner_process_id: 0,
        kind: ThreadKind::Kernel,
        kernel_stack_top: 0,
        saved_stack_pointer: 0,
        launch_entry: 0,
        started: false,
        state: ThreadState::Empty,
        progress_logged: false,
        preemptions: 0,
        observed_progress: 0,
        blocked_syscall_frame: 0,
        wait_resume_outcome: wait::WaitOutcome::Woken,
    };
}

pub(crate) struct Scheduler {
    pub(super) threads: [Thread; SCHEDULER_THREAD_SLOTS],
    pub(super) current_thread: Option<usize>,
    /// Per-slot run time (#377); charged by every change of `current_thread`.
    cpu: cpu_time::CpuClock,
    preemption_observed: bool,
    preemption_logged: bool,
    pass_emitted: bool,
}

#[allow(dead_code)]
impl Scheduler {
    pub(super) const fn new() -> Self {
        Self {
            threads: [Thread::EMPTY; SCHEDULER_THREAD_SLOTS],
            current_thread: None,
            cpu: cpu_time::CpuClock::new(),
            preemption_observed: false,
            preemption_logged: false,
            pass_emitted: false,
        }
    }

    fn configure_kernel_thread(
        &mut self,
        slot: usize,
        id: u64,
        saved_stack_pointer: u64,
        launch_entry: u64,
    ) -> Result<(), &'static str> {
        self.configure_thread(
            slot,
            id,
            KERNEL_PROCESS_ID,
            ThreadKind::Kernel,
            saved_stack_pointer,
            saved_stack_pointer,
            launch_entry,
        )
    }

    /// Kernel stack top a user thread in `slot` must be configured with.
    #[cfg(test)]
    pub(crate) fn user_kernel_stack_top(slot: usize) -> u64 {
        crate::arch::x86_64::context_switch::task_stack_top(&unsafe { task_stacks_mut() }[slot])
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn configure_thread(
        &mut self,
        slot: usize,
        id: u64,
        owner_process_id: u64,
        kind: ThreadKind,
        kernel_stack_top: u64,
        saved_stack_pointer: u64,
        launch_entry: u64,
    ) -> Result<(), &'static str> {
        if slot >= self.threads.len() {
            return Err("thread slot exceeded fixed scheduler capacity");
        }
        if kind == ThreadKind::User {
            let expected = crate::arch::x86_64::context_switch::task_stack_top(
                &unsafe { crate::sched::task_stacks_mut() }[slot],
            );
            if kernel_stack_top != expected {
                return Err("kernel stack top must match scheduler slot task stack");
            }
        }
        fpu::reset_slot(slot);
        // A new thread starts at zero; anything left in the slot stays in the totals.
        self.cpu.retire_slot(slot);
        self.threads[slot] = Thread {
            id,
            owner_process_id,
            kind,
            kernel_stack_top,
            saved_stack_pointer,
            launch_entry,
            started: false,
            state: ThreadState::Ready,
            progress_logged: false,
            preemptions: 0,
            observed_progress: 0,
            blocked_syscall_frame: 0,
            wait_resume_outcome: wait::WaitOutcome::Woken,
        };
        Ok(())
    }

    /// Mid-run callers (a self-test harness after a teardown) can pick a woken thread
    /// whose syscall is still blocked; it has no interrupt frame to `iretq` through
    /// and must resume via [`SYSCALL_BLOCKED_RESUME_SENTINEL`] like every other switch.
    fn start(&mut self) -> Result<u64, &'static str> {
        let _held = HELD.enter();
        let next = self
            .next_runnable_from(None)
            .ok_or("scheduler had no runnable threads")?;
        self.make_current(next);
        self.threads[next].started = true;
        self.threads[next].state = ThreadState::Running;
        if self.threads[next].blocked_syscall_frame != 0 {
            return Ok(SYSCALL_BLOCKED_RESUME_SENTINEL);
        }
        Ok(self.threads[next].saved_stack_pointer)
    }

    /// Every switch of the running thread goes through here so a user thread never
    /// resumes with another thread's FPU/SSE registers.
    pub(super) fn make_current(&mut self, next: usize) {
        self.set_current(Some(next));
        if self.threads[next].kind == ThreadKind::User {
            fpu::activate_user_slot(next);
        }
    }

    /// Charges the running time so far to the outgoing thread, then changes the current
    /// thread. Every change of `current_thread` outside test fixtures goes through here.
    pub(super) fn set_current(&mut self, next: Option<usize>) {
        self.charge_current();
        self.current_thread = next;
    }

    /// Charges the time since the last switch to whatever is current, so a reader sees
    /// totals up to now.
    pub(crate) fn charge_current(&mut self) {
        let target = match self.current_thread {
            Some(IDLE_THREAD_INDEX) => cpu_time::ChargeTarget::Idle,
            Some(slot) => cpu_time::ChargeTarget::Slot(slot),
            None => cpu_time::ChargeTarget::Nobody,
        };
        self.cpu.charge(cpu_time::now_ticks(), target);
    }

    /// TSC ticks charged to `process_id`'s threads still in a slot (Ready, Running,
    /// Blocked or Exited but not yet reaped). Call [`Self::charge_current`] first for a
    /// figure that includes the running thread's current slice.
    pub(crate) fn cpu_ticks_for_process(&self, process_id: u64) -> u64 {
        self.threads
            .iter()
            .enumerate()
            .filter(|(index, thread)| {
                *index != IDLE_THREAD_INDEX
                    && thread.state != ThreadState::Empty
                    && thread.owner_process_id == process_id
            })
            .fold(0u64, |sum, (index, _)| {
                sum.saturating_add(self.cpu.slot_ticks(index))
            })
    }

    /// System-wide CPU totals up to now.
    pub(crate) fn cpu_totals(&mut self) -> cpu_time::CpuTotals {
        self.charge_current();
        self.cpu.totals()
    }

    pub(crate) fn current_slot(&self) -> Option<usize> {
        self.current_thread
    }

    pub(super) fn current_thread_descriptor(&self) -> Result<Thread, &'static str> {
        let index = self
            .current_thread
            .ok_or("scheduler had no current thread to dispatch")?;
        Ok(self.threads[index])
    }

    pub(super) fn set_thread_state(
        &mut self,
        thread_id: u64,
        state: ThreadState,
    ) -> Result<(), &'static str> {
        let thread = self
            .threads
            .iter_mut()
            .find(|thread| thread.id == thread_id)
            .ok_or("thread id did not exist in scheduler")?;
        thread.state = state;
        Ok(())
    }

    pub(super) fn update_thread_saved_stack(
        &mut self,
        thread_id: u64,
        saved_stack_pointer: u64,
    ) -> Result<(), &'static str> {
        let thread = self
            .threads
            .iter_mut()
            .find(|thread| thread.id == thread_id)
            .ok_or("thread id did not exist while updating saved stack")?;
        thread.saved_stack_pointer = saved_stack_pointer;
        Ok(())
    }

    pub(super) fn mark_current_thread_exiting(&mut self) -> Result<u64, &'static str> {
        let index = self
            .current_thread
            .ok_or("scheduler had no current thread to mark exiting")?;
        let thread = &mut self.threads[index];
        thread.state = ThreadState::Exiting;
        Ok(thread.id)
    }

    pub(super) fn retire_sibling_threads_for_process(
        &mut self,
        process_id: u64,
        keep_thread_id: u64,
    ) -> usize {
        let mut retired = 0usize;
        for thread in &mut self.threads {
            if thread.owner_process_id != process_id || thread.id == keep_thread_id {
                continue;
            }
            if matches!(
                thread.state,
                ThreadState::Ready | ThreadState::Running | ThreadState::Blocked
            ) {
                thread.state = ThreadState::Exited;
                retired += 1;
            }
        }
        retired
    }

    pub(crate) fn force_exit_all_threads_for_process(
        &mut self,
        process_id: u64,
    ) -> Result<usize, &'static str> {
        let mut exited = 0usize;
        for thread in &mut self.threads {
            if thread.owner_process_id != process_id || thread.state == ThreadState::Empty {
                continue;
            }
            if matches!(
                thread.state,
                ThreadState::Ready
                    | ThreadState::Running
                    | ThreadState::Blocked
                    | ThreadState::Exiting
            ) {
                thread.state = ThreadState::Exited;
                exited += 1;
            }
        }
        if exited == 0 {
            return Err("process had no live threads to force-exit");
        }
        Ok(exited)
    }

    pub(crate) fn current_userspace_process_id(&self) -> Result<u64, &'static str> {
        let index = self
            .current_thread
            .ok_or("scheduler had no current thread")?;
        let thread = &self.threads[index];
        if thread.kind != ThreadKind::User {
            return Err("current thread was not userspace");
        }
        Ok(thread.owner_process_id)
    }

    pub(crate) fn resources_for_process(&self, process_id: u64) -> ThreadProcessResources {
        let mut resources = ThreadProcessResources::default();
        for thread in &self.threads {
            if thread.owner_process_id != process_id || thread.state == ThreadState::Empty {
                continue;
            }
            resources.threads += 1;
            resources.kernel_stacks += 1;
            if matches!(thread.state, ThreadState::Ready | ThreadState::Running) {
                resources.runnable_threads += 1;
            }
        }
        resources
    }

    pub(crate) fn occupied_thread_slots(&self) -> usize {
        self.threads
            .iter()
            .filter(|thread| thread.state != ThreadState::Empty)
            .count()
    }

    pub(crate) fn thread_capacity(&self) -> usize {
        TASK_COUNT
    }

    pub(crate) fn first_empty_slot_from(&self, start: usize) -> Option<usize> {
        if TASK_COUNT == 0 {
            return None;
        }
        let start = start % TASK_COUNT;
        for offset in 0..TASK_COUNT {
            let index = (start + offset) % TASK_COUNT;
            if self.threads[index].state == ThreadState::Empty {
                return Some(index);
            }
        }
        None
    }

    /// Clears the process's exited threads. The caller cancels the process's waits first
    /// (`wait::cancel_waiters_for_process`): that wakes threads through the scheduler global,
    /// so it must not run while this method holds `&mut self` (#521).
    pub(crate) fn reap_threads_for_process(
        &mut self,
        process_id: u64,
    ) -> Result<ReapedThreads, &'static str> {
        let _held = HELD.enter();
        for thread in &self.threads {
            if thread.owner_process_id != process_id || thread.state == ThreadState::Empty {
                continue;
            }
            if matches!(
                thread.state,
                ThreadState::Ready
                    | ThreadState::Running
                    | ThreadState::Blocked
                    | ThreadState::Exiting
            ) {
                return Err("thread remained runnable during process teardown");
            }
        }

        // The exiting thread is usually current: close its last slice before its slot goes.
        self.charge_current();
        let mut reaped = ReapedThreads::default();
        for (index, thread) in self.threads.iter_mut().enumerate() {
            if index == IDLE_THREAD_INDEX {
                continue;
            }
            if thread.owner_process_id != process_id || thread.state == ThreadState::Empty {
                continue;
            }
            *thread = Thread::EMPTY;
            reaped.cpu_ticks = reaped.cpu_ticks.saturating_add(self.cpu.retire_slot(index));
            if self.current_thread == Some(index) {
                self.current_thread = None;
            }
            reaped.threads += 1;
        }
        Ok(reaped)
    }

    pub(super) fn on_timer_interrupt(
        &mut self,
        current_stack_pointer: u64,
    ) -> Result<u64, &'static str> {
        let _held = HELD.enter();
        let current = self
            .current_thread
            .ok_or("timer interrupt arrived before a current thread existed")?;

        if current == IDLE_THREAD_INDEX {
            return self.on_timer_interrupt_while_idle(current_stack_pointer);
        }

        {
            let thread = &mut self.threads[current];
            if thread.state != ThreadState::Blocked {
                thread.saved_stack_pointer = current_stack_pointer;
                thread.preemptions += 1;
                if thread.state == ThreadState::Running {
                    thread.state = ThreadState::Ready;
                }
            }
        }

        let Some(next) = self.next_runnable_from(Some(current)) else {
            if self.has_blocked_threads() {
                return self.handoff_to_idle();
            }
            return Err("scheduler lost all runnable threads during timer interrupt");
        };
        self.make_current(next);
        self.threads[next].state = ThreadState::Running;
        if next != current && !self.preemption_observed {
            self.preemption_observed = true;
        }

        if !self.threads[next].started {
            self.threads[next].started = true;
            if self.threads[next].kind == ThreadKind::Kernel {
                unsafe {
                    set_next_task(
                        self.threads[next].saved_stack_pointer,
                        self.threads[next].launch_entry,
                    );
                }
                return Ok(FRESH_TASK_SENTINEL);
            }
        }

        self.dispatch_handoff_stack_pointer(self.threads[next].saved_stack_pointer, next)
    }

    pub(super) fn has_blocked_threads(&self) -> bool {
        self.threads
            .iter()
            .any(|thread| thread.state == ThreadState::Blocked)
    }

    pub(super) fn yield_from_blocked_thread(&mut self) -> Result<u64, &'static str> {
        let _held = HELD.enter();
        let current = self
            .current_thread
            .ok_or("block yield required a current thread")?;
        if self.threads[current].state != ThreadState::Blocked {
            return Err("block yield required blocked thread state");
        }
        let Some(next) = self.next_runnable_from(Some(current)) else {
            if self.has_blocked_threads() {
                return self.handoff_to_idle();
            }
            return Err("scheduler lost all runnable threads during block yield");
        };
        self.make_current(next);
        self.threads[next].state = ThreadState::Running;
        if !self.threads[next].started {
            self.threads[next].started = true;
            if self.threads[next].kind == ThreadKind::Kernel {
                unsafe {
                    set_next_task(
                        self.threads[next].saved_stack_pointer,
                        self.threads[next].launch_entry,
                    );
                }
                return Ok(FRESH_TASK_SENTINEL);
            }
        }
        self.dispatch_handoff_stack_pointer(self.threads[next].saved_stack_pointer, next)
    }

    fn dispatch_handoff_stack_pointer(
        &mut self,
        next_stack_pointer: u64,
        thread_index: usize,
    ) -> Result<u64, &'static str> {
        // A woken blocked thread hands back `SYSCALL_BLOCKED_RESUME_SENTINEL`, which
        // the interrupt/yield return asm routes to
        // `clean_slate_blocked_syscall_resume_from_schedule`. Bouncing that case to
        // idle instead (as this once did) starved the woken thread: the idle wake
        // round-robin re-picked the lower slot every time it blocked again.
        Ok(self.handoff_stack_pointer(next_stack_pointer, thread_index))
    }

    /// The stack pointer a handoff to `thread_index` resumes: the blocked-syscall sentinel
    /// for a thread whose syscall is still blocked, else `next_stack_pointer`. It reads
    /// `self`, which the dispatching method holds, not the scheduler global (#576).
    fn handoff_stack_pointer(&self, next_stack_pointer: u64, thread_index: usize) -> u64 {
        if self.threads[thread_index].blocked_syscall_frame != 0 {
            return SYSCALL_BLOCKED_RESUME_SENTINEL;
        }
        next_stack_pointer
    }

    pub(super) fn on_timer_interrupt_while_idle(
        &mut self,
        current_stack_pointer: u64,
    ) -> Result<u64, &'static str> {
        let idle = IDLE_THREAD_INDEX;
        self.threads[idle].saved_stack_pointer = current_stack_pointer;
        // Stay in the idle loop across the interrupt return; it runs deadline expiry
        // and blocked-syscall resume with the correct dispatch preparation.
        Ok(current_stack_pointer)
    }

    /// Whether a thread other than the idle thread could be dispatched now.
    #[cfg(clean_slate_desktop_snapshot)]
    pub(crate) fn has_runnable_threads(&self) -> bool {
        self.next_runnable_from(Some(IDLE_THREAD_INDEX)).is_some()
    }

    pub(super) fn wake_from_idle_loop(&mut self) -> Result<u64, &'static str> {
        let _held = HELD.enter();
        let idle = IDLE_THREAD_INDEX;
        if let Some(next) = self.next_runnable_from(Some(idle)) {
            self.threads[idle].state = ThreadState::Ready;
            self.make_current(next);
            self.threads[next].state = ThreadState::Running;
            return Ok(self.handoff_stack_pointer(self.threads[next].saved_stack_pointer, next));
        }
        Err("idle woke without a runnable thread")
    }

    pub(super) fn pick_next_runnable_stack_pointer(&mut self) -> Result<u64, &'static str> {
        let _held = HELD.enter();
        let current = self.current_thread;
        let Some(next) = self.next_runnable_from(current) else {
            if self.has_blocked_threads() {
                return Err("idle woke without a runnable thread");
            }
            return Err("scheduler lost all runnable threads during idle wake");
        };
        self.make_current(next);
        self.threads[next].state = ThreadState::Running;
        Ok(self.handoff_stack_pointer(self.threads[next].saved_stack_pointer, next))
    }

    fn note_progress(&mut self, thread_id: u64, progress: u64) {
        if let Some(thread) = self
            .threads
            .iter_mut()
            .find(|thread| thread.id == thread_id)
        {
            if progress > thread.observed_progress {
                thread.observed_progress = progress;
            }
        }
    }

    fn thread_should_exit(&self, thread_id: u64) -> bool {
        self.threads
            .iter()
            .find(|thread| thread.id == thread_id)
            .is_some_and(|thread| thread.preemptions >= TASK_REQUIRED_PREEMPTIONS)
    }

    pub(super) fn finish_current_thread(&mut self) -> Result<Option<u64>, &'static str> {
        let _held = HELD.enter();
        let current = self
            .current_thread
            .ok_or("thread exit occurred without a current thread")?;

        self.threads[current].state = ThreadState::Exited;

        let Some(next) = self.next_runnable_from(Some(current)) else {
            if self.has_blocked_threads() {
                return self.handoff_to_idle().map(Some);
            }
            self.set_current(None);
            return Ok(None);
        };

        self.make_current(next);
        self.threads[next].state = ThreadState::Running;
        if !self.threads[next].started {
            self.threads[next].started = true;
            if self.threads[next].kind == ThreadKind::Kernel {
                unsafe {
                    set_next_task(
                        self.threads[next].saved_stack_pointer,
                        self.threads[next].launch_entry,
                    );
                }
                Ok(Some(FRESH_TASK_SENTINEL))
            } else {
                Ok(Some(self.handoff_stack_pointer(
                    self.threads[next].saved_stack_pointer,
                    next,
                )))
            }
        } else {
            Ok(Some(self.handoff_stack_pointer(
                self.threads[next].saved_stack_pointer,
                next,
            )))
        }
    }

    fn all_finished(&self) -> bool {
        // Unused slots stay Empty; reaped userspace slots are cleared to Empty
        // (or briefly Reaped). Treat those as finished so demo-task boot tails
        // still emit `[M2  ] PASS` when a Linux process has already exited.
        self.threads.iter().enumerate().all(|(index, thread)| {
            if index == IDLE_THREAD_INDEX {
                return matches!(thread.state, ThreadState::Empty | ThreadState::Ready);
            }
            matches!(
                thread.state,
                ThreadState::Exited | ThreadState::Empty | ThreadState::Reaped
            )
        })
    }

    fn next_runnable_from(&self, current: Option<usize>) -> Option<usize> {
        let start = current.map_or(0, |index| (index + 1) % self.threads.len());
        for offset in 0..self.threads.len() {
            let index = (start + offset) % self.threads.len();
            if index == IDLE_THREAD_INDEX {
                continue;
            }
            if matches!(
                self.threads[index].state,
                ThreadState::Ready | ThreadState::Running
            ) {
                return Some(index);
            }
        }
        None
    }
}

static SCHEDULER: GlobalCell<Scheduler> = GlobalCell::new(Scheduler::new());

/// Runs `f` with exclusive access to the scheduler.
///
/// Thin wrapper over the existing `GlobalCell` access pattern: callers remain
/// responsible for ensuring no other live reference exists (interrupts are
/// disabled where the original call site required it).
pub(crate) fn with_scheduler<R>(f: impl FnOnce(&mut Scheduler) -> R) -> R {
    f(unsafe { scheduler_mut() })
}

/// Returns the scheduler for call sites that hold the reference across other calls.
///
/// # Safety
/// The caller must ensure no other live reference to the scheduler exists for the
/// lifetime of the returned borrow.
pub(crate) unsafe fn scheduler_mut() -> &'static mut Scheduler {
    HELD.assert_free();
    unsafe { &mut *SCHEDULER.get() }
}

/// #576: a scheduler method that dispatches (it picks the next thread, hands off to idle or
/// reaps) holds `&mut self` until it returns, so nothing it reaches may take the scheduler
/// again: what it needs it reads from `self`. Host tests and `system-test-hooks` kernels count
/// those methods here, and [`scheduler_mut`], and so [`with_scheduler`], refuse the scheduler
/// while the count is not zero. It does not see a `scheduler_mut()` reference that an ordinary
/// caller keeps across a call that takes the scheduler again. Other kernels compile none of it.
static HELD: HeldCount = HeldCount::new("scheduler taken again inside a scheduler method (#576)");

static TASK_STACKS: GlobalCell<[TaskStack; SCHEDULER_THREAD_SLOTS]> =
    GlobalCell::new([const { TaskStack::new() }; SCHEDULER_THREAD_SLOTS]);

/// Returns the kernel task stacks for call sites that hold the reference across other calls.
///
/// # Safety
/// The caller must ensure no other live reference to the kernel task stacks exists for the
/// lifetime of the returned borrow.
pub(crate) unsafe fn task_stacks_mut() -> &'static mut [TaskStack; SCHEDULER_THREAD_SLOTS] {
    unsafe { &mut *TASK_STACKS.get() }
}

/// Deepest byte ever written in `stack`. Stacks start zeroed in `.bss`, so the
/// lowest non-zero byte bounds the high-water mark (reads only usable bytes,
/// never the unmapped guard page).
/// Fault diagnostics: logs each task stack's range and deepest touched byte.
pub(crate) fn log_task_stack_high_water() {
    let stacks = unsafe { &*TASK_STACKS.get() };
    for (slot, stack) in stacks.iter().enumerate() {
        crate::diagnostics::log::kernel_log_fmt(format_args!(
            "[PF  ] task_stack[{}] base={:#x} used={:#x}/{:#x}\n",
            slot,
            stack.base(),
            stack.high_water_bytes(),
            TASK_STACK_SIZE
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_timer_ticks_stay_on_idle_stack_until_app_wake() {
        let mut scheduler = Scheduler::new();
        scheduler
            .configure_kernel_thread(0, 1, 0x1000, 0x1000)
            .expect("task 1");
        scheduler
            .configure_kernel_thread(1, 2, 0x2000, 0x2000)
            .expect("task 2");
        scheduler
            .configure_kernel_thread(IDLE_THREAD_INDEX, 9_999, 0x3000, 0x3000)
            .expect("idle");
        scheduler.threads[0].state = ThreadState::Blocked;
        scheduler.threads[1].state = ThreadState::Blocked;
        scheduler.threads[IDLE_THREAD_INDEX].started = true;
        scheduler.threads[IDLE_THREAD_INDEX].state = ThreadState::Running;
        scheduler.current_thread = Some(IDLE_THREAD_INDEX);
        const IDLE_RSP: u64 = 0x3010;
        for tick in 0..200 {
            let result = scheduler
                .on_timer_interrupt(IDLE_RSP)
                .unwrap_or_else(|_| panic!("tick {tick}"));
            assert_eq!(result, IDLE_RSP, "tick {tick}");
            if tick == 150 {
                scheduler.threads[0].state = ThreadState::Ready;
                assert_eq!(
                    scheduler.wake_from_idle_loop().expect("wake"),
                    0x1000,
                    "tick {tick}"
                );
                break;
            }
        }
    }

    #[test]
    fn timer_tick_runs_unrelated_ready_thread_while_peer_blocked() {
        let mut scheduler = Scheduler::new();
        scheduler
            .configure_kernel_thread(0, 1, 0x1000, 0x1000)
            .expect("task 1");
        scheduler
            .configure_kernel_thread(1, 2, 0x2000, 0x2000)
            .expect("task 2");
        scheduler.current_thread = Some(0);
        scheduler.threads[0].state = ThreadState::Blocked;
        scheduler.threads[1].state = ThreadState::Ready;
        scheduler.threads[1].started = true;
        assert_eq!(scheduler.on_timer_interrupt(0x1110).expect("tick"), 0x2000);
        assert_eq!(scheduler.current_thread, Some(1));
        assert_eq!(scheduler.threads[1].state, ThreadState::Running);
    }

    #[test]
    fn scheduler_round_robins_and_tracks_preemption_progress() {
        let mut scheduler = Scheduler::new();
        scheduler
            .configure_kernel_thread(0, 1, 0x1000, 0x1000)
            .expect("task 1");
        scheduler
            .configure_kernel_thread(1, 2, 0x2000, 0x2000)
            .expect("task 2");

        assert_eq!(scheduler.start().expect("start"), 0x1000);
        scheduler.note_progress(1, 10);
        assert_eq!(
            scheduler.on_timer_interrupt(0x1110).expect("tick 1"),
            FRESH_TASK_SENTINEL
        );
        scheduler.note_progress(2, 20);
        assert_eq!(
            scheduler.on_timer_interrupt(0x2220).expect("tick 2"),
            0x1110
        );
        scheduler.note_progress(1, 30);
        assert_eq!(
            scheduler.on_timer_interrupt(0x1130).expect("tick 3"),
            0x2220
        );

        assert!(scheduler.preemption_observed);
        assert!(scheduler.thread_should_exit(1));
        assert!(!scheduler.thread_should_exit(2));
    }

    #[test]
    fn start_resumes_a_woken_blocked_syscall_through_the_sentinel() {
        let mut scheduler = Scheduler::new();
        scheduler
            .configure_kernel_thread(0, 1, 0x1000, 0x1000)
            .expect("task 1");
        scheduler.threads[0].started = true;
        scheduler.threads[0].blocked_syscall_frame = 0x1f00;
        assert_eq!(
            scheduler.start().expect("start"),
            SYSCALL_BLOCKED_RESUME_SENTINEL
        );
        assert_eq!(scheduler.current_thread, Some(0));
    }

    #[test]
    fn scheduler_removes_finished_tasks_without_losing_remaining_work() {
        let mut scheduler = Scheduler::new();
        scheduler
            .configure_kernel_thread(0, 1, 0x1000, 0x1000)
            .expect("task 1");
        scheduler
            .configure_kernel_thread(1, 2, 0x2000, 0x2000)
            .expect("task 2");

        scheduler.start().expect("start");
        scheduler.current_thread = Some(0);
        scheduler.threads[0].state = ThreadState::Running;
        scheduler.threads[0].observed_progress = 7;
        assert_eq!(
            scheduler.finish_current_thread().expect("finish"),
            Some(FRESH_TASK_SENTINEL)
        );
        assert_eq!(scheduler.current_thread, Some(1));
        assert_eq!(scheduler.threads[0].state, ThreadState::Exited);
        assert!(scheduler.threads[1].started);

        scheduler.threads[1].state = ThreadState::Running;
        scheduler.current_thread = Some(1);
        scheduler.threads[1].observed_progress = 9;
        assert_eq!(scheduler.finish_current_thread().expect("finish"), None);
        assert!(scheduler.all_finished());
    }

    #[test]
    fn all_finished_treats_empty_and_reaped_slots_as_done() {
        // Demo-task boot tails call all_finished only after finish_current_thread
        // finds no Ready/Running peer. Empty (never configured / reaped) slots
        // must count as finished so a Linux process that already exited does not
        // turn `[M2  ] PASS` into `[FAIL] scheduler had no runnable thread…`.
        let mut scheduler = Scheduler::new();
        scheduler
            .configure_kernel_thread(0, 1, 0x1000, 0x1000)
            .expect("task 1");
        scheduler.threads[0].state = ThreadState::Exited;
        assert!(scheduler.all_finished());
        scheduler.threads[0].state = ThreadState::Reaped;
        assert!(scheduler.all_finished());
        // Leave every slot Empty and confirm Empty-only tables also finish.
        let empty = Scheduler::new();
        assert!(empty.all_finished());
        let mut ready = Scheduler::new();
        ready
            .configure_kernel_thread(0, 1, 0x1000, 0x1000)
            .expect("ready again");
        assert!(!ready.all_finished());
    }

    #[test]
    fn scheduler_can_track_user_and_kernel_thread_ownership_independently() {
        let mut scheduler = Scheduler::new();
        scheduler
            .configure_thread(0, 11, 0, ThreadKind::Kernel, 0x1000, 0x1000, 0x1000)
            .expect("kernel thread");
        scheduler
            .configure_thread(
                1,
                22,
                7,
                ThreadKind::User,
                Scheduler::user_kernel_stack_top(1),
                0x2000,
                0x2000,
            )
            .expect("user thread");

        assert_eq!(scheduler.threads[0].kind, ThreadKind::Kernel);
        assert_eq!(scheduler.threads[0].owner_process_id, 0);
        assert_eq!(scheduler.threads[1].kind, ThreadKind::User);
        assert_eq!(scheduler.threads[1].owner_process_id, 7);
        assert_eq!(scheduler.start().expect("start"), 0x1000);
        assert_eq!(scheduler.on_timer_interrupt(0x1010).expect("tick"), 0x2000);
    }

    #[test]
    fn switches_charge_run_time_to_the_outgoing_thread_and_idle() {
        let mut scheduler = Scheduler::new();
        scheduler
            .configure_thread(
                0,
                11,
                7,
                ThreadKind::User,
                Scheduler::user_kernel_stack_top(0),
                0x1000,
                0x1000,
            )
            .expect("process 7 thread");
        scheduler
            .configure_thread(
                1,
                21,
                8,
                ThreadKind::User,
                Scheduler::user_kernel_stack_top(1),
                0x2000,
                0x2000,
            )
            .expect("process 8 thread");
        scheduler
            .configure_kernel_thread(IDLE_THREAD_INDEX, 9_999, 0x3000, 0x3000)
            .expect("idle");
        scheduler.threads[IDLE_THREAD_INDEX].state = ThreadState::Empty;

        cpu_time::set_test_ticks(1_000);
        scheduler.start().expect("start");
        // 7 runs 300 ticks, 8 runs 500, 7 runs 200 more.
        cpu_time::set_test_ticks(1_300);
        scheduler.on_timer_interrupt(0x1010).expect("tick to 8");
        cpu_time::set_test_ticks(1_800);
        scheduler.on_timer_interrupt(0x2010).expect("tick to 7");
        cpu_time::set_test_ticks(2_000);
        // Both block; 400 ticks of idle follow.
        scheduler.threads[0].state = ThreadState::Blocked;
        scheduler.threads[1].state = ThreadState::Blocked;
        scheduler.set_current(Some(IDLE_THREAD_INDEX));
        cpu_time::set_test_ticks(2_400);
        scheduler.threads[1].state = ThreadState::Ready;
        scheduler.wake_from_idle_loop().expect("wake 8");
        cpu_time::set_test_ticks(2_450);

        assert_eq!(scheduler.cpu_ticks_for_process(7), 500);
        assert_eq!(scheduler.cpu_ticks_for_process(8), 500);
        let totals = scheduler.cpu_totals();
        assert_eq!(
            scheduler.cpu_ticks_for_process(8),
            550,
            "read charges the running slice"
        );
        assert_eq!(totals.idle_ticks, 400);
        assert_eq!(totals.elapsed_ticks, 1_450);
        assert_eq!(
            totals.busy_ticks() + totals.idle_ticks + totals.unattributed_ticks,
            totals.elapsed_ticks
        );
    }

    #[test]
    fn reaping_hands_back_run_time_and_returns_the_totals_to_baseline() {
        let mut scheduler = Scheduler::new();
        cpu_time::set_test_ticks(0);
        scheduler.set_current(None);
        for cycle in 0..8u64 {
            let pid = 100 + cycle;
            scheduler
                .configure_thread(
                    0,
                    1_000 + cycle,
                    pid,
                    ThreadKind::User,
                    Scheduler::user_kernel_stack_top(0),
                    0x1000,
                    0x1000,
                )
                .expect("thread");
            let start = cycle * 100;
            cpu_time::set_test_ticks(start + 10);
            scheduler.make_current(0);
            scheduler.threads[0].state = ThreadState::Running;
            cpu_time::set_test_ticks(start + 10 + 25 + cycle);
            scheduler.threads[0].state = ThreadState::Exited;
            let reaped = scheduler.reap_threads_for_process(pid).expect("reap");
            assert_eq!(reaped.threads, 1);
            assert_eq!(reaped.cpu_ticks, 25 + cycle, "cycle {cycle}");
            assert_eq!(scheduler.cpu_ticks_for_process(pid), 0);
            assert_eq!(scheduler.current_thread, None);
            cpu_time::set_test_ticks(start + 100);
            let totals = scheduler.cpu_totals();
            assert_eq!(totals.live_thread_ticks, 0, "cycle {cycle}");
            assert_eq!(
                totals.busy_ticks() + totals.idle_ticks + totals.unattributed_ticks,
                totals.elapsed_ticks,
                "cycle {cycle}"
            );
        }
        let totals = scheduler.cpu_totals();
        assert_eq!(
            totals.retired_ticks,
            (0..8).map(|cycle| 25 + cycle).sum::<u64>()
        );
    }

    #[test]
    fn process_resource_helpers_count_and_reap_owned_threads() {
        let mut scheduler = Scheduler::new();
        scheduler
            .configure_thread(
                0,
                11,
                7,
                ThreadKind::User,
                Scheduler::user_kernel_stack_top(0),
                0x1000,
                0x1000,
            )
            .expect("thread one");
        scheduler
            .configure_thread(
                1,
                12,
                7,
                ThreadKind::User,
                Scheduler::user_kernel_stack_top(1),
                0x2000,
                0x2000,
            )
            .expect("thread two");
        scheduler.threads[0].state = ThreadState::Exited;
        scheduler.threads[1].state = ThreadState::Ready;
        scheduler.current_thread = Some(1);

        let resources = scheduler.resources_for_process(7);
        assert_eq!(resources.threads, 2);
        assert_eq!(resources.runnable_threads, 1);
        assert_eq!(resources.kernel_stacks, 2);
        assert_eq!(
            scheduler.reap_threads_for_process(7),
            Err("thread remained runnable during process teardown")
        );

        scheduler.threads[1].state = ThreadState::Exited;
        assert_eq!(
            scheduler.reap_threads_for_process(7).expect("reap").threads,
            2
        );
        assert!(scheduler.current_thread.is_none());
        assert_eq!(
            scheduler.resources_for_process(7),
            ThreadProcessResources::default()
        );
    }

    /// #576's probe: the scheduler global taken at the clock read each dispatching method
    /// makes when it changes the current thread, as a second borrow reached from there would.
    fn take_the_scheduler_at_the_clock() {
        crate::sync::held::set_probe(|| {
            let _ = unsafe { scheduler_mut() };
        });
    }

    /// Two Ready kernel threads in slots 0 and 1, and the idle thread configured.
    fn two_ready_threads() -> Scheduler {
        let mut scheduler = Scheduler::new();
        scheduler
            .configure_kernel_thread(0, 1, 0x1000, 0x1000)
            .expect("task 1");
        scheduler
            .configure_kernel_thread(1, 2, 0x2000, 0x2000)
            .expect("task 2");
        scheduler
            .configure_kernel_thread(IDLE_THREAD_INDEX, 9_999, 0x3000, 0x3000)
            .expect("idle");
        scheduler.threads[IDLE_THREAD_INDEX].state = ThreadState::Ready;
        scheduler
    }

    #[test]
    #[should_panic(expected = "scheduler taken again inside a scheduler method (#576)")]
    fn start_refuses_the_scheduler_while_it_runs() {
        let mut scheduler = two_ready_threads();
        take_the_scheduler_at_the_clock();
        let _ = scheduler.start();
    }

    #[test]
    #[should_panic(expected = "scheduler taken again inside a scheduler method (#576)")]
    fn a_timer_interrupt_refuses_the_scheduler_while_it_runs() {
        let mut scheduler = two_ready_threads();
        scheduler.start().expect("start");
        take_the_scheduler_at_the_clock();
        let _ = scheduler.on_timer_interrupt(0x1010);
    }

    #[test]
    #[should_panic(expected = "scheduler taken again inside a scheduler method (#576)")]
    fn a_block_yield_refuses_the_scheduler_while_it_runs() {
        let mut scheduler = two_ready_threads();
        scheduler.start().expect("start");
        scheduler.threads[0].state = ThreadState::Blocked;
        take_the_scheduler_at_the_clock();
        let _ = scheduler.yield_from_blocked_thread();
    }

    #[test]
    #[should_panic(expected = "scheduler taken again inside a scheduler method (#576)")]
    fn a_thread_exit_refuses_the_scheduler_while_it_runs() {
        let mut scheduler = two_ready_threads();
        scheduler.start().expect("start");
        take_the_scheduler_at_the_clock();
        let _ = scheduler.finish_current_thread();
    }

    #[test]
    #[should_panic(expected = "scheduler taken again inside a scheduler method (#576)")]
    fn an_idle_wake_refuses_the_scheduler_while_it_runs() {
        let mut scheduler = two_ready_threads();
        scheduler.current_thread = Some(IDLE_THREAD_INDEX);
        take_the_scheduler_at_the_clock();
        let _ = scheduler.wake_from_idle_loop();
    }

    #[test]
    #[should_panic(expected = "scheduler taken again inside a scheduler method (#576)")]
    fn a_voluntary_yield_refuses_the_scheduler_while_it_runs() {
        let mut scheduler = two_ready_threads();
        scheduler.start().expect("start");
        scheduler.threads[0].state = ThreadState::Ready;
        take_the_scheduler_at_the_clock();
        let _ = scheduler.pick_next_runnable_stack_pointer();
    }

    #[test]
    #[should_panic(expected = "scheduler taken again inside a scheduler method (#576)")]
    fn a_handoff_to_idle_refuses_the_scheduler_while_it_runs() {
        let mut scheduler = two_ready_threads();
        scheduler.start().expect("start");
        take_the_scheduler_at_the_clock();
        let _ = scheduler.handoff_to_idle();
    }

    #[test]
    #[should_panic(expected = "scheduler taken again inside a scheduler method (#576)")]
    fn a_reap_refuses_the_scheduler_while_it_runs() {
        let mut scheduler = two_ready_threads();
        scheduler.threads[0].state = ThreadState::Exited;
        scheduler.threads[0].owner_process_id = 7;
        take_the_scheduler_at_the_clock();
        let _ = scheduler.reap_threads_for_process(7);
    }

    /// #576: a handoff resumes a thread whose syscall is still blocked through the sentinel,
    /// read from the scheduler doing the handoff.
    #[test]
    fn a_handoff_reads_the_blocked_syscall_from_its_own_scheduler() {
        let mut scheduler = two_ready_threads();
        scheduler.start().expect("start");
        scheduler.threads[1].started = true;
        scheduler.threads[1].blocked_syscall_frame = 0x2f00;
        assert_eq!(
            scheduler.on_timer_interrupt(0x1010).expect("tick"),
            SYSCALL_BLOCKED_RESUME_SENTINEL
        );
    }

    /// Thread 0 current in `current_state`, thread 1 Blocked: nothing else is runnable, so a
    /// counted method falls through to its idle handoff.
    fn only_blocked_threads_remain(current_state: ThreadState) -> Scheduler {
        let mut scheduler = two_ready_threads();
        scheduler.current_thread = Some(0);
        scheduler.threads[0].started = true;
        scheduler.threads[0].state = current_state;
        scheduler.threads[1].state = ThreadState::Blocked;
        scheduler
    }

    /// #576: the idle handoffs below run on the scheduler doing them. The free
    /// `handoff_to_idle_thread` they once called took the scheduler global while the method
    /// held `&mut self`.
    #[test]
    fn a_thread_exit_with_only_blocked_threads_hands_off_to_idle_on_itself() {
        let mut scheduler = only_blocked_threads_remain(ThreadState::Running);
        assert_eq!(
            scheduler.finish_current_thread(),
            Ok(Some(FRESH_TASK_SENTINEL))
        );
        assert_eq!(scheduler.current_thread, Some(IDLE_THREAD_INDEX));
    }

    #[test]
    fn a_timer_interrupt_with_only_blocked_threads_hands_off_to_idle_on_itself() {
        let mut scheduler = only_blocked_threads_remain(ThreadState::Blocked);
        assert_eq!(
            scheduler.on_timer_interrupt(0x1010),
            Ok(FRESH_TASK_SENTINEL)
        );
        assert_eq!(scheduler.current_thread, Some(IDLE_THREAD_INDEX));
    }

    #[test]
    fn a_block_yield_with_only_blocked_threads_hands_off_to_idle_on_itself() {
        let mut scheduler = only_blocked_threads_remain(ThreadState::Blocked);
        assert_eq!(
            scheduler.yield_from_blocked_thread(),
            Ok(FRESH_TASK_SENTINEL)
        );
        assert_eq!(scheduler.current_thread, Some(IDLE_THREAD_INDEX));
    }

    /// Outside a counted method the same probe takes the scheduler.
    #[test]
    fn the_probe_takes_the_scheduler_outside_a_scheduler_method() {
        let mut scheduler = two_ready_threads();
        take_the_scheduler_at_the_clock();
        let _ = scheduler.cpu_totals();
    }
}
