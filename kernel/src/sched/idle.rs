//! Dedicated kernel idle thread: `hlt` with interrupts enabled while all app threads are blocked.

use crate::arch::x86_64::asm::clean_slate_idle_thread_bootstrap_entry;
use crate::arch::x86_64::context_switch::resume_after_scheduler_handoff;
use crate::arch::x86_64::context_switch::set_next_task;
use crate::arch::x86_64::context_switch::task_stack_top;
use crate::arch::x86_64::context_switch::FRESH_TASK_SENTINEL;
use crate::arch::x86_64::cpu::disable_interrupts;
use crate::arch::x86_64::cpu::enable_interrupts_and_halt;
use crate::arch::x86_64::cpu::without_interrupts;
use crate::diagnostics::qemu::fatal_kernel_error;
use crate::process::id_allocator::id_allocator_mut;
use crate::process::KERNEL_PROCESS_ID;
use crate::sched::dispatch::prepare_current_scheduler_thread_dispatch;
use crate::sched::scheduler_mut;
use crate::sched::task_stacks_mut;
use crate::sched::wait;
use crate::sched::Scheduler;
use crate::sched::ThreadState;
use crate::sched::IDLE_THREAD_INDEX;
use core::sync::atomic::{AtomicBool, Ordering};

#[cfg(not(test))]
static IDLE_THREAD_CONFIGURED: AtomicBool = AtomicBool::new(false);
#[cfg(test)]
static IDLE_THREAD_CONFIGURED: crate::sync::per_test_thread::PerTestThread<AtomicBool> =
    crate::sync::per_test_thread::PerTestThread::new(AtomicBool::new(false));

const IDLE_STACK_GUARD_BYTES: u64 = 1024;

#[unsafe(no_mangle)]
extern "C" fn clean_slate_idle_thread() -> ! {
    loop {
        idle_thread_one_wait();
    }
}

fn idle_thread_one_wait() {
    assert_idle_stack_within_guard();
    #[cfg(feature = "m9-block-wake-self-test")]
    crate::selftest::m9_block_wake::on_idle_loop_wake();
    #[cfg(feature = "m4-service-lifecycle-self-test")]
    crate::selftest::m4_lifecycle_wait::on_idle_loop_wake();
    #[cfg(feature = "m9-syscall-fail-closed-self-test")]
    crate::selftest::m9_syscall_fail_closed::on_idle_loop_wake();
    #[cfg(feature = "m9-linux-runtime-self-test")]
    crate::selftest::wait_latency::observe_idle_halt();
    #[cfg(feature = "system-test-hooks")]
    without_interrupts(crate::service::system_test_hooks::on_idle);
    #[cfg(clean_slate_userspace_selftest = "slatefs-service")]
    without_interrupts(crate::selftest::slatefs_service::on_idle);
    enable_interrupts_and_halt();
    // Interrupts stay masked from the scheduler decision through the stack
    // switch. `wake_from_idle_loop` moves `current_thread` to the selected
    // thread; if a timer IRQ landed between that and `restore_task_context`,
    // `on_timer_interrupt` would record this idle-stack kernel frame as the
    // selected thread's `saved_stack_pointer` and corrupt its context. The
    // restored frame's RFLAGS (or `sysretq` r11) re-enables interrupts; the
    // no-runnable path re-enables them at the top of the next wait.
    disable_interrupts();
    #[cfg(clean_slate_system_init)]
    crate::service::system_init::on_idle_halt();
    #[cfg(feature = "m9-linux-runtime-self-test")]
    crate::selftest::wait_latency::observe_idle_resumed();
    let next_stack = {
        let _ = wait::expire_deadlines();
        unsafe { scheduler_mut().wake_from_idle_loop() }
    };
    match next_stack {
        Ok(stack_pointer) => {
            #[cfg(feature = "system-test-hooks")]
            crate::service::system_test_hooks::on_idle_exit();
            if let Err(message) = prepare_current_scheduler_thread_dispatch() {
                fatal_kernel_error(message);
            }
            resume_after_scheduler_handoff(
                Some(stack_pointer),
                "idle handoff lost runnable thread",
            );
        }
        Err("idle woke without a runnable thread") => {}
        Err(message) => fatal_kernel_error(message),
    }
}

fn assert_idle_stack_within_guard() {
    let stack_top = idle_kernel_stack_top();
    let rsp: u64;
    unsafe {
        core::arch::asm!("mov {}, rsp", out(reg) rsp, options(nomem, nostack));
    }
    let floor = stack_top.saturating_sub(IDLE_STACK_GUARD_BYTES);
    if rsp < floor || rsp > stack_top {
        fatal_kernel_error("idle thread stack depth exceeded guard");
    }
}

pub(crate) fn idle_kernel_stack_top() -> u64 {
    unsafe {
        let stacks = &*task_stacks_mut();
        task_stack_top(&stacks[IDLE_THREAD_INDEX])
    }
}

impl Scheduler {
    /// Configures the idle thread's slot once. Takes no scheduler global (#576): the scheduler
    /// methods that hand off to idle call it on `self`.
    fn configure_idle_thread(&mut self) -> Result<(), &'static str> {
        if IDLE_THREAD_CONFIGURED.load(Ordering::Acquire) {
            return Ok(());
        }
        without_interrupts(|| {
            if self.threads[IDLE_THREAD_INDEX].state != ThreadState::Empty {
                IDLE_THREAD_CONFIGURED.store(true, Ordering::Release);
                return Ok(());
            }
            let stack_top = idle_kernel_stack_top();
            let tid = unsafe { id_allocator_mut().allocate_tid()? };
            self.configure_thread(
                IDLE_THREAD_INDEX,
                tid,
                KERNEL_PROCESS_ID,
                crate::sched::ThreadKind::Kernel,
                stack_top,
                stack_top,
                clean_slate_idle_thread_bootstrap_entry as usize as u64,
            )?;
            self.threads[IDLE_THREAD_INDEX].state = ThreadState::Empty;
            IDLE_THREAD_CONFIGURED.store(true, Ordering::Release);
            Ok(())
        })
    }

    /// Makes the idle thread current on a fresh idle stack. The scheduler methods that find
    /// nothing runnable call it on `self`: [`handoff_to_idle_thread`] takes the scheduler
    /// global, which they hold (#576).
    pub(super) fn handoff_to_idle(&mut self) -> Result<u64, &'static str> {
        let _held = super::HELD.enter();
        self.configure_idle_thread()?;
        let idle = IDLE_THREAD_INDEX;
        self.set_current(Some(idle));
        self.threads[idle].state = ThreadState::Running;
        self.threads[idle].started = true;
        // Always bootstrap a clean idle stack. Reusing `saved_stack_pointer` here would
        // return through `restore_context`/`iretq` from the syscall path after timer
        // preemption, which corrupts the stack.
        let stack_top = idle_kernel_stack_top();
        unsafe {
            set_next_task(
                stack_top,
                clean_slate_idle_thread_bootstrap_entry as usize as u64,
            );
        }
        Ok(FRESH_TASK_SENTINEL)
    }
}

/// Thread exit found nothing runnable. While other threads are still blocked on an
/// interrupt, deadline, or wake key, that is not lost work: park in the idle thread
/// until one of them wakes. Returns `None` only when no thread remains blocked.
// Used by the m6, m7 and m10 self-test fixtures that drive their own teardown.
#[allow(dead_code)]
pub(crate) fn idle_handoff_while_threads_blocked() -> Result<Option<u64>, &'static str> {
    without_interrupts(|| {
        if unsafe { scheduler_mut() }.has_blocked_threads() {
            handoff_to_idle_thread().map(Some)
        } else {
            Ok(None)
        }
    })
}

/// The last user thread is gone and nothing is blocked (#215). A user process dying,
/// however it died, is not a kernel failure: log once and park in the idle thread, which
/// keeps taking interrupts, instead of halting the machine. Builds that launch init never
/// get here while init lives, because init is itself a thread; init's own death is fatal
/// on its own path (`service::system_init`).
pub(crate) fn idle_after_last_thread(after: &'static str) -> Result<u64, &'static str> {
    without_interrupts(|| {
        if unsafe { scheduler_mut() }.has_blocked_threads() {
            return handoff_to_idle_thread();
        }
        crate::diagnostics::log::kernel_log_fmt(format_args!(
            "[KERN] no runnable thread remained after {after}; idling\n"
        ));
        handoff_to_idle_thread()
    })
}

pub(crate) fn handoff_to_idle_thread() -> Result<u64, &'static str> {
    unsafe { scheduler_mut() }.handoff_to_idle()
}
