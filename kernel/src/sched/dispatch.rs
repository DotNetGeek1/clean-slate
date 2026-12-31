//! Scheduler bring-up and thread dispatch: seeding the demo tasks, starting the
//! first thread, and switching address-space roots and kernel stacks before a
//! thread runs.

use crate::arch::x86_64::context_switch::restore_task_context;
use crate::arch::x86_64::context_switch::start_first_task;
use crate::arch::x86_64::cpu::without_interrupts;
use crate::arch::x86_64::gdt::set_privilege_stack;
use crate::arch::x86_64::gdt::set_syscall_kernel_stack;
use crate::diagnostics::qemu::fatal_kernel_error;
use crate::mm::address_space::activate_address_space_root;
use crate::mm::address_space::kernel_root_frame;
use crate::mm::paging::current_root_frame_address;
use crate::process::userspace_process_root_frame;
use crate::sched::scheduler_mut;
use crate::sched::with_scheduler;
use crate::sched::Thread;
use crate::sched::ThreadKind;

// Boot-tail entry point: those self-test builds compile the boot tail out.
#[cfg_attr(
    any(
        feature = "m1-self-test",
        feature = "m2-double-fault-self-test",
        feature = "m2-timer-self-test",
        feature = "m3-address-space-self-test",
        feature = "m3-resources-self-test",
        feature = "m4-crash-service-self-test",
        feature = "m4-recovery-self-test",
        feature = "m3-entry-self-test",
        feature = "m3-syscall-self-test",
        feature = "m3-ipc-self-test",
        feature = "m5-block-self-test",
        feature = "m10-framebuffer-self-test",
        feature = "m7-net-device-self-test",
        feature = "m10-virtio-modern-self-test",
        feature = "m10-virtio-gpu-self-test",
        feature = "m7-tls-self-test",
        feature = "m7-tls-fail-closed-self-test",
        feature = "m7-dns-self-test",
        feature = "m8-linux-hello-self-test",
        feature = "m9-stack-guard-self-test"
    ),
    allow(dead_code)
)]
///
/// Seeds the two demo kernel tasks. The build that launches init (`clean_slate_system_init`)
/// does not run them: init is the first thread there.
#[cfg(not(clean_slate_system_init))]
pub(crate) fn initialize_scheduler() -> Result<(), &'static str> {
    use crate::arch::x86_64::asm::clean_slate_task_one_bootstrap_entry;
    use crate::arch::x86_64::asm::clean_slate_task_two_bootstrap_entry;
    use crate::arch::x86_64::context_switch::task_stack_top;
    use crate::process::id_allocator::id_allocator_mut;
    use crate::sched::task_stacks_mut;
    use crate::sched::Scheduler;

    let task_stacks = unsafe { task_stacks_mut() };
    let task_stack_pointers = [
        task_stack_top(&task_stacks[0]),
        task_stack_top(&task_stacks[1]),
    ];

    let scheduler = unsafe { scheduler_mut() };
    *scheduler = Scheduler::new();
    let id_allocator = unsafe { id_allocator_mut() };
    let thread_one = id_allocator.allocate_tid()?;
    let thread_two = id_allocator.allocate_tid()?;
    scheduler.configure_kernel_thread(
        0,
        thread_one,
        task_stack_pointers[0],
        clean_slate_task_one_bootstrap_entry as usize as u64,
    )?;
    scheduler.configure_kernel_thread(
        1,
        thread_two,
        task_stack_pointers[1],
        clean_slate_task_two_bootstrap_entry as usize as u64,
    )?;
    Ok(())
}

// Boot-tail entry point: those self-test builds compile the boot tail out.
#[cfg_attr(
    any(
        feature = "m1-self-test",
        feature = "m2-double-fault-self-test",
        feature = "m2-timer-self-test",
        feature = "m3-address-space-self-test",
        feature = "m3-resources-self-test",
        feature = "m4-crash-service-self-test",
        feature = "m4-recovery-self-test",
        feature = "m3-entry-self-test",
        feature = "m3-syscall-self-test",
        feature = "m3-ipc-self-test",
        feature = "m5-block-self-test",
        feature = "m10-framebuffer-self-test",
        feature = "m7-net-device-self-test",
        feature = "m10-virtio-modern-self-test",
        feature = "m10-virtio-gpu-self-test",
        feature = "m7-tls-self-test",
        feature = "m7-tls-fail-closed-self-test",
        feature = "m7-dns-self-test",
        feature = "m8-linux-hello-self-test"
    ),
    allow(dead_code)
)]
pub(crate) fn start_scheduler() -> ! {
    // #609: the boot path clears IF after `ExitBootServices`; the counted scheduler methods
    // below assume nothing interrupts them. Hooks kernels check it rather than trust it.
    #[cfg(all(feature = "system-test-hooks", not(test)))]
    assert!(
        !crate::arch::x86_64::cpu::interrupts_enabled(),
        "start_scheduler entered with interrupts on (#609)"
    );
    let (stack_pointer, first) = match with_scheduler(|scheduler| scheduler.start()) {
        Ok(stack_pointer) => {
            let scheduler = unsafe { &*scheduler_mut() };
            let current = scheduler.current_thread.expect("started thread must exist");
            (stack_pointer, scheduler.threads[current])
        }
        Err(message) => fatal_kernel_error(message),
    };
    if let Err(message) = prepare_current_scheduler_thread_dispatch() {
        fatal_kernel_error(message);
    }
    match first.kind {
        ThreadKind::Kernel => unsafe { start_first_task(stack_pointer, first.launch_entry) },
        // A fresh user thread's saved stack pointer is the entry frame built at spawn; it is
        // entered through `iretq`, as the timer path does, so it starts at CPL3.
        ThreadKind::User => unsafe { restore_task_context(stack_pointer) },
    }
}

fn prepare_thread_dispatch(thread: Thread) -> Result<(), &'static str> {
    let root_frame = match thread.kind {
        ThreadKind::Kernel => {
            let frame = kernel_root_frame();
            if frame == 0 {
                return Err("kernel address-space root was not initialized");
            }
            frame
        }
        ThreadKind::User => userspace_process_root_frame(thread.owner_process_id)?,
    };

    activate_address_space_root(root_frame);
    if current_root_frame_address() != root_frame {
        return Err("CR3 root mismatch after address-space activate");
    }
    set_privilege_stack(thread.kernel_stack_top)?;
    set_syscall_kernel_stack(thread.kernel_stack_top)?;
    if thread.kind == ThreadKind::User {
        #[cfg(not(any(
            feature = "m1-self-test",
            feature = "m2-double-fault-self-test",
            feature = "m2-timer-self-test"
        )))]
        if let Some(generation) = crate::process::live_instance_generation(thread.owner_process_id)
        {
            crate::process::personality::on_user_dispatch(thread.owner_process_id, generation);
        }
    }
    Ok(())
}

pub(crate) fn prepare_current_scheduler_thread_dispatch() -> Result<(), &'static str> {
    let thread =
        without_interrupts(|| with_scheduler(|scheduler| scheduler.current_thread_descriptor()))?;
    prepare_thread_dispatch(thread)
}

#[cfg(any(
    feature = "m3-address-space-self-test",
    feature = "m3-resources-self-test",
    feature = "m4-crash-service-self-test",
    feature = "m4-recovery-self-test",
    feature = "m3-ipc-self-test",
    feature = "m4-supervisor-self-test",
    feature = "m5-storage-self-test",
    feature = "m5-persistence-self-test",
    feature = "m5-crash-early-self-test",
    feature = "m5-crash-late-self-test",
    feature = "m5-crash-recovery-self-test"
))]
#[allow(dead_code)]
pub(crate) fn schedule_next_thread(current_stack_pointer: u64) -> Result<u64, &'static str> {
    let next_stack_pointer = without_interrupts(|| unsafe {
        scheduler_mut().on_timer_interrupt(current_stack_pointer)
    })?;
    prepare_current_scheduler_thread_dispatch()?;
    Ok(next_stack_pointer)
}

#[cfg(any(
    feature = "m3-address-space-self-test",
    feature = "m3-resources-self-test",
    feature = "m4-crash-service-self-test",
    feature = "m4-recovery-self-test",
    feature = "m3-ipc-self-test",
    feature = "m3-syscall-self-test",
    feature = "m8-linux-dispatch-self-test",
    feature = "m9-syscall-fail-closed-self-test",
    feature = "m9-block-wake-self-test",
    feature = "m4-supervisor-self-test",
    feature = "m5-storage-self-test",
    feature = "m5-persistence-self-test",
    feature = "m5-crash-early-self-test",
    feature = "m5-crash-late-self-test",
    feature = "m5-crash-recovery-self-test",
    feature = "m6-fixture-smoke-self-test",
    feature = "m10-native-memory-self-test",
    feature = "m10-clock-self-test",
    feature = "m6-object-self-test",
    feature = "m6-process-control-self-test",
    feature = "m6-delegation-self-test",
    feature = "m6-revocation-self-test",
    feature = "m6-audit-self-test",
    feature = "m6-capabilities-self-test",
    feature = "m10-port-self-test",
    feature = "m10-shared-buffer-self-test",
    feature = "m7-net-service-self-test",
    feature = "m8-linux-image-self-test",
    feature = "m8-linux-hello-self-test",
    feature = "m9-low-va-self-test",
    feature = "m9-linux-exec-self-test",
    feature = "m9-linux-runtime-self-test",
    feature = "m9-linux-proc-self-test",
    feature = "m9-fd-core-self-test",
    feature = "m9-linux-trace-self-test",
    feature = "m9-syscall-fail-closed-self-test",
    feature = "m9-block-wake-self-test",
    feature = "m10-nxe-self-test",
    feature = "m10-input-self-test",
    feature = "m10-net-client-self-test",
    feature = "m10-spawn-self-test",
    feature = "slatefs-service-self-test",
    feature = "m4-service-lifecycle-self-test"
))]
pub(crate) fn start_current_scheduler_thread() -> Result<u64, &'static str> {
    let stack_pointer = without_interrupts(|| with_scheduler(|scheduler| scheduler.start()))?;
    prepare_current_scheduler_thread_dispatch()?;
    Ok(stack_pointer)
}
