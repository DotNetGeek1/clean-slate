//! Interrupt and exception dispatch entered from the assembly stubs in
//! `arch/x86_64/asm.rs`: timer handling, exception reporting and the
//! feature-gated hand-offs into the self-tests.

pub(crate) mod acpi;
pub(crate) mod irq;
pub(crate) mod timer;
use crate::arch::x86_64::apic::acknowledge_interrupt;
use crate::arch::x86_64::apic::acknowledge_timer_interrupt;
use crate::arch::x86_64::bit;
use crate::arch::x86_64::cpu::without_interrupts;
use crate::arch::x86_64::idt::exception_name;
use crate::arch::x86_64::interrupt_context::InterruptContext;
use crate::arch::x86_64::DOUBLE_FAULT_VECTOR;
#[cfg(feature = "m3-entry-self-test")]
use crate::arch::x86_64::GENERAL_PROTECTION_VECTOR;
use crate::arch::x86_64::PAGE_FAULT_VECTOR;
use crate::arch::x86_64::SPURIOUS_VECTOR;
use crate::arch::x86_64::TIMER_VECTOR;
#[cfg(any(
    feature = "m3-address-space-self-test",
    feature = "m3-resources-self-test",
    feature = "m4-crash-service-self-test",
    feature = "m4-recovery-self-test",
    feature = "m3-entry-self-test"
))]
use crate::arch::x86_64::USER_TEST_VECTOR;
use crate::diagnostics::log::kernel_log_fmt;
use crate::diagnostics::log::kernel_log_line;
use crate::diagnostics::qemu::fatal_kernel_error;
use crate::diagnostics::qemu::qemu_exit;
use crate::diagnostics::qemu::QEMU_EXIT_FAILURE;
use crate::diagnostics::qemu::QEMU_EXIT_SUCCESS;
use crate::interrupt::timer::increment_kernel_ticks;
use crate::mm::address_space::kernel_root_frame;
use crate::mm::identity_holes::{identity_hole_for_address, IdentityHole};
use crate::mm::paging::current_root_frame_address;
use crate::mm::stack_guard::guarded_stack_for_fault;
use crate::mm::stack_guard::{GuardedStackRecord, SlotLabel};
#[cfg(any(
    feature = "m6-object-self-test",
    feature = "m6-process-control-self-test",
    feature = "m6-delegation-self-test",
    feature = "m7-net-caps-self-test",
    feature = "m10-port-self-test",
    feature = "m10-shared-buffer-self-test",
    feature = "m6-revocation-self-test",
    feature = "m6-audit-self-test",
    feature = "m6-capabilities-self-test",
    feature = "m6-fixture-smoke-self-test",
    feature = "m10-native-memory-self-test",
    feature = "m10-clock-self-test"
))]
use crate::process::current_process_id;
use crate::process::domain::teardown_current_process;
use crate::process::process_registry_mut;
#[cfg(not(any(
    feature = "m2-timer-self-test",
    feature = "m3-syscall-self-test",
    feature = "m5-block-self-test",
    feature = "m10-framebuffer-self-test"
)))]
use crate::sched::dispatch::prepare_current_scheduler_thread_dispatch;
use crate::sched::scheduler_mut;
#[cfg(not(any(
    feature = "m2-timer-self-test",
    feature = "m3-syscall-self-test",
    feature = "m5-block-self-test",
    feature = "m10-framebuffer-self-test"
)))]
use crate::sched::with_scheduler;
#[cfg(feature = "m2-double-fault-self-test")]
use crate::selftest::m2_double_fault::double_fault_stack_contains;
#[cfg(feature = "m2-double-fault-self-test")]
use crate::selftest::m2_double_fault::trigger_nested_double_fault;
#[cfg(any(
    feature = "m2-double-fault-self-test",
    feature = "m3-address-space-self-test",
    feature = "m3-resources-self-test",
    feature = "m3-entry-self-test"
))]
#[cfg(not(any(
    feature = "m3-address-space-self-test",
    feature = "m3-resources-self-test",
    feature = "m3-entry-self-test",
    feature = "m3-ipc-self-test",
    feature = "m3-syscall-self-test"
)))]
use crate::selftest::m2_double_fault::DOUBLE_FAULT_TEST_ACTIVE;
#[cfg(feature = "m3-address-space-self-test")]
use crate::selftest::m3_address_space::handle_userspace_address_space_entry;
#[cfg(feature = "m3-address-space-self-test")]
use crate::selftest::m3_address_space::handle_userspace_address_space_page_fault;
#[cfg(feature = "m3-entry-self-test")]
use crate::selftest::m3_entry::handle_userspace_entry_trap;
#[cfg(feature = "m3-entry-self-test")]
use crate::selftest::m3_entry::handle_userspace_privileged_fault;
#[cfg(feature = "m3-ipc-self-test")]
use crate::selftest::m3_ipc::handle_userspace_ipc_entry;
#[cfg(feature = "m3-resources-self-test")]
use crate::selftest::m3_resources::handle_userspace_resource_entry;
#[cfg(feature = "m3-resources-self-test")]
use crate::selftest::m3_resources::handle_userspace_resource_page_fault;
#[cfg(feature = "m4-crash-service-self-test")]
use crate::selftest::m4_crash_service::handle_crash_service_page_fault;
#[cfg(feature = "m4-crash-service-self-test")]
use crate::selftest::m4_crash_service::handle_crash_service_userspace_entry;
#[cfg(feature = "m4-recovery-self-test")]
use crate::selftest::m4_recovery::handle_recovery_userspace_entry;
#[cfg(feature = "m4-recovery-self-test")]
use crate::selftest::m4_recovery::observe_recovery_fault_after_containment;
#[cfg(feature = "m4-recovery-self-test")]
use crate::selftest::m4_recovery::observe_recovery_fault_before_containment;
#[cfg(feature = "m4-supervisor-self-test")]
use crate::selftest::m4_supervisor::handle_userspace_supervisor_entry;
#[cfg(any(
    feature = "m5-storage-self-test",
    feature = "m5-persistence-self-test",
    feature = "m5-crash-early-self-test",
    feature = "m5-crash-late-self-test",
    feature = "m5-crash-recovery-self-test"
))]
use crate::selftest::m5_storage::handle_userspace_storage_entry;
#[cfg(any(
    feature = "m6-object-self-test",
    feature = "m6-process-control-self-test",
    feature = "m6-delegation-self-test",
    feature = "m7-net-caps-self-test",
    feature = "m10-port-self-test",
    feature = "m10-shared-buffer-self-test",
    feature = "m6-revocation-self-test",
    feature = "m6-audit-self-test",
    feature = "m6-capabilities-self-test",
    feature = "m6-fixture-smoke-self-test",
    feature = "m10-native-memory-self-test",
    feature = "m10-clock-self-test"
))]
use crate::selftest::m6_fixture::handle_fixture_report;
#[cfg(any(
    feature = "m6-object-self-test",
    feature = "m6-process-control-self-test",
    feature = "m6-delegation-self-test",
    feature = "m7-net-caps-self-test",
    feature = "m10-port-self-test",
    feature = "m10-shared-buffer-self-test",
    feature = "m6-revocation-self-test",
    feature = "m6-audit-self-test",
    feature = "m6-capabilities-self-test",
    feature = "m6-fixture-smoke-self-test",
    feature = "m10-native-memory-self-test",
    feature = "m10-clock-self-test"
))]
use crate::selftest::m6_fixture::is_fixture_pid;
use crate::service::service_lifecycle_controller_mut;
use crate::service::system_init::ProcessDeath;
use crate::syscall::service_lifecycle_syscall_allocator_mut;
#[cfg(feature = "m2-double-fault-self-test")]
use core::sync::atomic::Ordering;
use x86_64::registers::control::Cr2;
use x86_64::registers::control::Cr3;

/// Set only by the M1 self-test. `None` otherwise, so a kernel fault on address 0 (the unmapped
/// null page) is never mistaken for the expected M1 probe.
static mut EXPECTED_PAGE_FAULT_ADDRESS: Option<u64> = None;

#[cfg(feature = "m1-self-test")]
/// Publishes the address the next page fault is expected to report.
///
/// # Safety
/// Must not race with a page fault that reads the value; the M1 self-test calls
/// it immediately before probing the address.
pub(crate) unsafe fn set_expected_page_fault_address(address: u64) {
    unsafe { EXPECTED_PAGE_FAULT_ADDRESS = Some(address) }
}

// Consumed by arch/x86_64/asm.rs (every interrupt stub calls this with the saved frame).
#[unsafe(no_mangle)]
extern "C" fn clean_slate_interrupt_dispatch(context: *mut InterruptContext) -> u64 {
    let stack_pointer = context as u64;
    let context = unsafe { &*context };
    if context.vector as usize == TIMER_VECTOR {
        #[cfg(feature = "m3-syscall-self-test")]
        {
            increment_kernel_ticks();
            acknowledge_timer_interrupt();
            return stack_pointer;
        }

        // Boot-context lanes without a scheduler thread: the timer only counts ticks.
        #[cfg(not(feature = "m3-syscall-self-test"))]
        #[cfg(any(
            feature = "m2-timer-self-test",
            feature = "m5-block-self-test",
            feature = "m10-framebuffer-self-test"
        ))]
        {
            increment_kernel_ticks();
            acknowledge_timer_interrupt();
            return stack_pointer;
        }

        #[cfg(any(
            feature = "m7-dns-self-test",
            feature = "m7-net-device-self-test",
            feature = "m7-tls-self-test"
        ))]
        if crate::selftest::boot_wait::is_halted() {
            increment_kernel_ticks();
            acknowledge_timer_interrupt();
            return stack_pointer;
        }

        // Boot-context device timeouts (W3) expire here; there are no waiters to wake.
        #[cfg(clean_slate_selftest_timer_wait)]
        if crate::selftest::boot_wait::is_halted() {
            increment_kernel_ticks();
            crate::sched::wait::expire_deadlines();
            acknowledge_timer_interrupt();
            return stack_pointer;
        }

        #[cfg(not(feature = "m3-syscall-self-test"))]
        #[cfg(not(any(
            feature = "m2-timer-self-test",
            feature = "m5-block-self-test",
            feature = "m10-framebuffer-self-test"
        )))]
        {
            increment_kernel_ticks();
            #[cfg(feature = "m9-linux-runtime-self-test")]
            crate::selftest::m9_linux_runtime_latency::observe_timer_irq();
            crate::sched::wait::expire_deadlines();
            #[cfg(feature = "system-test-hooks")]
            crate::service::system_test_hooks::run_pending();
            #[cfg(feature = "m9-block-wake-self-test")]
            crate::selftest::m9_block_wake::observe_timer_while_consumer_blocked();
            let next_stack_pointer =
                match with_scheduler(|scheduler| scheduler.on_timer_interrupt(stack_pointer)) {
                    Ok(next_stack_pointer) => next_stack_pointer,
                    Err(message) => fatal_kernel_error(message),
                };
            if let Err(message) = prepare_current_scheduler_thread_dispatch() {
                fatal_kernel_error(message);
            }
            acknowledge_timer_interrupt();
            return next_stack_pointer;
        }
    }

    if irq::is_device_vector(context.vector as usize) {
        irq::dispatch_device_interrupt(context.vector as u8);
        acknowledge_interrupt();
        return stack_pointer;
    }

    if context.vector as usize == SPURIOUS_VECTOR {
        return stack_pointer;
    }

    #[cfg(feature = "m4-supervisor-self-test")]
    if context.vector as usize == USER_TEST_VECTOR {
        return match handle_userspace_supervisor_entry(context) {
            Ok(next_stack_pointer) => next_stack_pointer,
            Err(message) => fatal_kernel_error(message),
        };
    }

    #[cfg(any(
        feature = "m6-object-self-test",
        feature = "m6-process-control-self-test",
        feature = "m6-delegation-self-test",
        feature = "m7-net-caps-self-test",
        feature = "m10-port-self-test",
        feature = "m10-shared-buffer-self-test",
        feature = "m6-revocation-self-test",
        feature = "m6-audit-self-test",
        feature = "m6-capabilities-self-test",
        feature = "m6-fixture-smoke-self-test",
        feature = "m10-native-memory-self-test",
        feature = "m10-clock-self-test"
    ))]
    if context.vector as usize == USER_TEST_VECTOR {
        if let Ok(pid) = current_process_id() {
            if is_fixture_pid(pid) {
                let allocator = service_lifecycle_syscall_allocator_mut()
                    .as_mut()
                    .unwrap_or_else(|| fatal_kernel_error("fixture report allocator missing"));
                return handle_fixture_report(allocator);
            }
        }
    }

    #[cfg(all(
        any(
            feature = "m5-storage-self-test",
            feature = "m5-persistence-self-test",
            feature = "m5-crash-early-self-test",
            feature = "m5-crash-late-self-test",
            feature = "m5-crash-recovery-self-test"
        ),
        not(feature = "m4-supervisor-self-test"),
        not(feature = "m3-ipc-self-test"),
        not(feature = "m3-address-space-self-test"),
        not(feature = "m3-resources-self-test"),
        not(feature = "m4-crash-service-self-test"),
        not(feature = "m4-recovery-self-test")
    ))]
    if context.vector as usize == USER_TEST_VECTOR {
        return handle_userspace_storage_entry();
    }

    #[cfg(any(feature = "m6-object-self-test", feature = "m6-capabilities-self-test"))]
    if context.vector as usize == USER_TEST_VECTOR {
        if let Ok(pid) = current_process_id() {
            crate::service::storage_refusal::log_storage_service_exit(pid);
        }
        fatal_kernel_error("object storage service issued an unexpected phase trap");
    }

    #[cfg(feature = "m7-net-service-self-test")]
    if context.vector as usize == USER_TEST_VECTOR {
        return crate::selftest::m7_net_service::handle_userspace_network_entry();
    }

    #[cfg(feature = "m3-ipc-self-test")]
    if context.vector as usize == USER_TEST_VECTOR {
        return match handle_userspace_ipc_entry(context) {
            Ok(next_stack_pointer) => next_stack_pointer,
            Err(message) => fatal_kernel_error(message),
        };
    }

    #[cfg(feature = "m3-address-space-self-test")]
    if context.vector as usize == USER_TEST_VECTOR {
        return match handle_userspace_address_space_entry(context) {
            Ok(next_stack_pointer) => next_stack_pointer,
            Err(message) => fatal_kernel_error(message),
        };
    }

    #[cfg(feature = "m3-resources-self-test")]
    if context.vector as usize == USER_TEST_VECTOR {
        return match handle_userspace_resource_entry(context) {
            Ok(next_stack_pointer) => next_stack_pointer,
            Err(message) => fatal_kernel_error(message),
        };
    }

    #[cfg(feature = "m4-crash-service-self-test")]
    if context.vector as usize == USER_TEST_VECTOR {
        return match handle_crash_service_userspace_entry(context) {
            Ok(next_stack_pointer) => next_stack_pointer,
            Err(message) => fatal_kernel_error(message),
        };
    }

    #[cfg(feature = "m4-recovery-self-test")]
    if context.vector as usize == USER_TEST_VECTOR {
        return match handle_recovery_userspace_entry(context) {
            Ok(next_stack_pointer) => next_stack_pointer,
            Err(message) => fatal_kernel_error(message),
        };
    }

    // #389: the spawn lane's processes exit through the native exit trap, as in the system
    // image, so their parent reads the exit code.
    #[cfg(clean_slate_userspace_selftest = "m10-spawn")]
    if context.vector as usize == USER_TEST_VECTOR && selector_rpl(context.cs) == 3 {
        return handle_faulted_userspace_exception(context);
    }

    // #550: the same for the SlateFS lane's storage service and probes. The service's heap is
    // looked at first, while its address space is active.
    #[cfg(clean_slate_userspace_selftest = "slatefs-service")]
    if context.vector as usize == USER_TEST_VECTOR && selector_rpl(context.cs) == 3 {
        if let Ok(pid) = crate::process::current_process_id() {
            crate::selftest::slatefs_service::on_exit_trap(pid);
        }
        return handle_faulted_userspace_exception(context);
    }

    #[cfg(feature = "m3-entry-self-test")]
    if context.vector as usize == USER_TEST_VECTOR {
        return match handle_userspace_entry_trap(context) {
            Ok(next_stack_pointer) => next_stack_pointer,
            Err(message) => fatal_kernel_error(message),
        };
    }

    handle_exception(context)
}

fn handle_exception(context: &InterruptContext) -> u64 {
    #[cfg(feature = "m2-kernel-guards-self-test")]
    if let Some(resume_frame) = crate::selftest::m2_kernel_guards::on_exception(context) {
        return resume_frame;
    }

    if context.vector as usize == DOUBLE_FAULT_VECTOR {
        handle_double_fault(context)
    }

    #[cfg(feature = "m3-entry-self-test")]
    if context.vector as usize == GENERAL_PROTECTION_VECTOR && selector_rpl(context.cs) == 3 {
        handle_userspace_privileged_fault(context)
    }

    if context.vector as usize == PAGE_FAULT_VECTOR {
        #[cfg(feature = "m3-address-space-self-test")]
        if selector_rpl(context.cs) == 3 {
            handle_userspace_address_space_page_fault(context)
        }

        #[cfg(feature = "m3-resources-self-test")]
        if selector_rpl(context.cs) == 3 {
            handle_userspace_resource_page_fault(context)
        }

        #[cfg(feature = "m4-crash-service-self-test")]
        if selector_rpl(context.cs) == 3 {
            handle_crash_service_page_fault(context)
        }

        #[cfg(feature = "m9-low-va-self-test")]
        if selector_rpl(context.cs) == 3 {
            if let Some(next_stack_pointer) = crate::selftest::m9_low_va::handle_page_fault(context)
            {
                return next_stack_pointer;
            }
        }

        #[cfg(feature = "m10-nxe-self-test")]
        if selector_rpl(context.cs) == 3 {
            crate::selftest::m10_nxe::observe_page_fault(context);
        }

        #[cfg(feature = "m10-shared-buffer-self-test")]
        if selector_rpl(context.cs) == 3 {
            crate::selftest::m10_shared_buffer::record_page_fault(context);
        }

        if selector_rpl(context.cs) == 3 {
            return handle_faulted_userspace_exception(context);
        }

        let fault_address = Cr2::read()
            .expect("CR2 must contain a canonical fault address")
            .as_u64();
        let interrupted_rsp = interrupted_stack_pointer(context);
        if let Some(stack) = guarded_stack_for_fault(fault_address, interrupted_rsp) {
            report_kernel_stack_overflow(context, stack, fault_address, "page-fault")
        }
        let cr3 = Cr3::read().0.start_address().as_u64();
        let expected = unsafe { EXPECTED_PAGE_FAULT_ADDRESS };

        kernel_log_line("[PF  ] page fault");
        kernel_log_fmt(format_args!(
            "[PF  ] rip={:#018x} cs={:#06x} rflags={:#018x}\n",
            context.rip, context.cs, context.rflags
        ));
        kernel_log_fmt(format_args!(
            "[PF  ] cr2={:#018x} cr3={:#018x} err={:#x} present={} write={} user={} instruction_fetch={}\n",
            fault_address,
            cr3,
            context.error_code,
            bit(context.error_code, 0),
            bit(context.error_code, 1),
            bit(context.error_code, 2),
            bit(context.error_code, 4),
        ));

        if expected == Some(fault_address) {
            kernel_log_line("[M1  ] PASS");
            qemu_exit(QEMU_EXIT_SUCCESS)
        }

        #[cfg(feature = "m2-double-fault-self-test")]
        if DOUBLE_FAULT_TEST_ACTIVE.load(Ordering::Relaxed) {
            trigger_nested_double_fault();
        }

        log_unexpected_kernel_fault_context(context);
        if let Some(hole) = identity_hole_for_address(fault_address) {
            report_identity_hole_fault(context, hole, fault_address)
        }
        kernel_log_line("[PF  ] unexpected page fault");
        kernel_log_fmt(format_args!(
            "[FAIL] kernel page fault cr2={:#018x} rip={:#018x} err={:#x}\n",
            fault_address, context.rip, context.error_code
        ));
        qemu_exit(QEMU_EXIT_FAILURE)
    }

    /// Dumps enough state to symbolize a kernel-mode fault offline: an image
    /// anchor (this function's runtime address) and a bounded scan of the
    /// interrupted stack. Long-mode interrupt frames always carry RSP/SS after
    /// RFLAGS, even without a privilege change.
    fn log_unexpected_kernel_fault_context(context: &InterruptContext) {
        const STACK_SCAN_QWORDS: usize = 128;
        let anchor = log_unexpected_kernel_fault_context as usize as u64;
        kernel_log_fmt(format_args!("[PF  ] image_anchor={:#018x}\n", anchor));
        kernel_log_fmt(format_args!(
            "[PF  ] rax={:#x} rbx={:#x} rcx={:#x} rdx={:#x} rsi={:#x} rdi={:#x} rbp={:#x}\n",
            context.rax,
            context.rbx,
            context.rcx,
            context.rdx,
            context.rsi,
            context.rdi,
            context.rbp
        ));
        kernel_log_fmt(format_args!(
            "[PF  ] r8={:#x} r9={:#x} r10={:#x} r11={:#x} r12={:#x} r13={:#x} r14={:#x} r15={:#x}\n",
            context.r8,
            context.r9,
            context.r10,
            context.r11,
            context.r12,
            context.r13,
            context.r14,
            context.r15
        ));
        let interrupted_rsp = interrupted_stack_pointer(context);
        kernel_log_fmt(format_args!("[PF  ] rsp={:#018x}\n", interrupted_rsp));
        kernel_log_fmt(format_args!(
            "[PF  ] kernel_root_frame={:#x} storage={:#x}\n",
            crate::mm::address_space::kernel_root_frame(),
            crate::mm::address_space::kernel_root_frame_storage_address()
        ));
        crate::sched::log_task_stack_high_water();
        let image_window = anchor.saturating_sub(0x40_0000)..anchor.saturating_add(0x40_0000);
        let scan_end = crate::mm::stack_guard::stack_scan_end(interrupted_rsp);
        for index in 0..STACK_SCAN_QWORDS {
            let slot = interrupted_rsp.wrapping_add((index * 8) as u64);
            if slot.saturating_add(8) > scan_end {
                break;
            }
            let value = unsafe { core::ptr::read_volatile(slot as *const u64) };
            if image_window.contains(&value) {
                kernel_log_fmt(format_args!(
                    "[PF  ] stack[{:#x}]={:#018x}\n",
                    index * 8,
                    value
                ));
            }
        }
    }

    fn handle_double_fault(context: &InterruptContext) -> ! {
        kernel_log_line("[DF  ] double fault");
        kernel_log_fmt(format_args!(
            "[DF  ] rip={:#018x} cs={:#06x} rflags={:#018x} err={:#x}\n",
            context.rip, context.cs, context.rflags, context.error_code
        ));

        // The M2 self-test's nested #PF recursion exhausts the boot stack on
        // purpose, so its #DF lands on the boot-stack guard by design.
        #[cfg(feature = "m2-double-fault-self-test")]
        if DOUBLE_FAULT_TEST_ACTIVE.load(Ordering::Relaxed) {
            if double_fault_stack_contains(context as *const _ as u64) {
                kernel_log_line("[DF  ] emergency stack OK");
                kernel_log_line("[DF  ] PASS");
                qemu_exit(QEMU_EXIT_SUCCESS)
            }
            kernel_log_line("[DF  ] emergency stack missing");
            qemu_exit(QEMU_EXIT_FAILURE)
        }

        // A #PF that cannot be delivered because the stack it would be pushed
        // onto is a guard page escalates to #DF; CR2 still names that page.
        let fault_address = Cr2::read_raw();
        let interrupted_rsp = interrupted_stack_pointer(context);
        if let Some(stack) = guarded_stack_for_fault(fault_address, interrupted_rsp) {
            report_kernel_stack_overflow(context, stack, fault_address, "double-fault")
        }

        qemu_exit(QEMU_EXIT_FAILURE)
    }

    if selector_rpl(context.cs) == 3 {
        return handle_faulted_userspace_exception(context);
    }

    kernel_log_fmt(format_args!(
        "[EXC ] vector={} name={} err={:#x}\n",
        context.vector,
        exception_name(context.vector as usize),
        context.error_code
    ));
    kernel_log_fmt(format_args!(
        "[EXC ] rip={:#018x} cs={:#06x} rflags={:#018x}\n",
        context.rip, context.cs, context.rflags
    ));
    kernel_log_fmt(format_args!(
        "[EXC ] rax={:#018x} rbx={:#018x} rcx={:#018x} rdx={:#018x}\n",
        context.rax, context.rbx, context.rcx, context.rdx
    ));
    qemu_exit(QEMU_EXIT_FAILURE)
}

/// Long-mode exception frames always carry the interrupted RSP after RFLAGS,
/// even without a privilege change.
fn interrupted_stack_pointer(context: &InterruptContext) -> u64 {
    let frame_end = (context as *const InterruptContext).wrapping_add(1) as *const u64;
    unsafe { core::ptr::read(frame_end) }
}

/// The interrupted SS, which long mode always pushes after RSP.
fn interrupted_stack_segment(context: &InterruptContext) -> u64 {
    let frame_end = (context as *const InterruptContext).wrapping_add(1) as *const u64;
    unsafe { core::ptr::read(frame_end.wrapping_add(1)) }
}

/// Dumps every general register of a user-mode process that faulted (#584). The lines start
/// with `[PROC] regs`, not `[PROC] fault`, so lanes that find or count the fault lines see
/// the same ones. Every value is the faulting process's own: the entry stub pushes the GPRs
/// before it changes any of them, and `user_rsp`/`user_ss` come from the CPU's frame.
fn log_user_fault_registers(pid: u64, context: &InterruptContext, user_rsp: u64, user_ss: u64) {
    kernel_log_fmt(format_args!(
        "[PROC] regs pid={} rax={:#x} rbx={:#x} rcx={:#x} rdx={:#x}\n",
        pid, context.rax, context.rbx, context.rcx, context.rdx
    ));
    kernel_log_fmt(format_args!(
        "[PROC] regs pid={} rsi={:#x} rdi={:#x} rbp={:#x} rsp={:#x}\n",
        pid, context.rsi, context.rdi, context.rbp, user_rsp
    ));
    kernel_log_fmt(format_args!(
        "[PROC] regs pid={} r8={:#x} r9={:#x} r10={:#x} r11={:#x}\n",
        pid, context.r8, context.r9, context.r10, context.r11
    ));
    kernel_log_fmt(format_args!(
        "[PROC] regs pid={} r12={:#x} r13={:#x} r14={:#x} r15={:#x}\n",
        pid, context.r12, context.r13, context.r14, context.r15
    ));
    kernel_log_fmt(format_args!(
        "[PROC] regs pid={} rip={:#x} cs={:#x} ss={:#x} rflags={:#x}\n",
        pid, context.rip, context.cs, user_ss, context.rflags
    ));
}

/// Fail-closed report for a fault on a kernel stack guard page (#162). Runs on
/// the double-fault IST stack when the overflow escalated to #DF.
fn report_kernel_stack_overflow(
    context: &InterruptContext,
    stack: GuardedStackRecord,
    fault_address: u64,
    via: &'static str,
) -> ! {
    kernel_log_fmt(format_args!(
        "[FAIL] kernel stack overflow slot={} kind={} guard=[{:#x},{:#x}) stack=[{:#x},{:#x}) cr2={:#x} rsp={:#x} rip={:#x} via={}\n",
        SlotLabel(stack.kind),
        stack.kind_label(),
        stack.guard_start,
        stack.base,
        stack.base,
        stack.top,
        fault_address,
        interrupted_stack_pointer(context),
        context.rip,
        via
    ));
    #[cfg(feature = "m9-stack-guard-self-test")]
    {
        crate::selftest::m9_stack_guard::on_kernel_stack_overflow(
            stack,
            via,
            crate::arch::x86_64::cpu::read_stack_pointer(),
        )
    }
    #[cfg(not(feature = "m9-stack-guard-self-test"))]
    {
        qemu_exit(QEMU_EXIT_FAILURE)
    }
}

/// Fail-closed report for a kernel access to a page cut from the identity map (#253); the `[PF  ]`
/// dump before it carries what is needed to symbolize `rip`.
fn report_identity_hole_fault(
    context: &InterruptContext,
    hole: IdentityHole,
    fault_address: u64,
) -> ! {
    kernel_log_fmt(format_args!(
        "[FAIL] kernel page fault in identity hole={} cr2={:#018x} rip={:#018x} write={}\n",
        hole.label(),
        fault_address,
        context.rip,
        bit(context.error_code, 1)
    ));
    #[cfg(feature = "m2-identity-guard-self-test")]
    crate::selftest::m2_identity_guard::on_identity_hole_fault(
        hole,
        fault_address,
        bit(context.error_code, 1) != 0,
    );
    #[cfg(not(feature = "m2-identity-guard-self-test"))]
    qemu_exit(QEMU_EXIT_FAILURE)
}

/// Tears down the CPL3 process that faulted and returns the next thread to run.
///
/// The `fatal_kernel_error` calls here are kernel invariants, not outcomes the faulting
/// process chose (#215): resolving the faulting pid reads scheduler and registry state the
/// kernel set at dispatch, the lifecycle controller and process table are the kernel's own
/// records, and a teardown error is its own accounting disagreeing. The process is already
/// being failed, so there is nothing smaller to fail. When it was the last thread, the
/// kernel idles instead of halting.
pub(crate) fn handle_faulted_userspace_exception(context: &InterruptContext) -> u64 {
    let pid = current_userspace_fault_pid().unwrap_or_else(|message| fatal_kernel_error(message));
    #[cfg(feature = "m4-recovery-self-test")]
    observe_recovery_fault_before_containment(context, pid)
        .unwrap_or_else(|message| fatal_kernel_error(message));
    // #506: the native exit trap (`int 0x80`) shares this teardown path but is an exit, not a
    // fault. No code is logged: only the runtime's exit sets `rdi`, and a spawned child's code
    // is on its parent's `[SPWN]` line.
    let exit_trap = context.vector as usize == crate::arch::x86_64::USER_TEST_VECTOR;
    if exit_trap {
        kernel_log_fmt(format_args!("[PROC] exit pid={pid}\n"));
    } else {
        kernel_log_fmt(format_args!(
            "[PROC] fault pid={} vector={} err={:#x}\n",
            pid, context.vector, context.error_code
        ));
    }
    if context.vector as usize == PAGE_FAULT_VECTOR {
        let fault_address = Cr2::read()
            .expect("CR2 must contain a canonical fault address")
            .as_u64();
        kernel_log_fmt(format_args!(
            "[PROC] fault rip={:#018x} cr2={:#018x} instruction_fetch={}\n",
            context.rip,
            fault_address,
            bit(context.error_code, 4)
        ));
    }
    if !exit_trap {
        log_user_fault_registers(
            pid,
            context,
            interrupted_stack_pointer(context),
            interrupted_stack_segment(context),
        );
    }
    if exit_trap {
        crate::service::net_bridge::on_exit_trap(pid);
        crate::service::storage_refusal::log_storage_service_exit(pid);
    }
    crate::service::system_init::on_process_death(
        pid,
        if exit_trap {
            ProcessDeath::ExitTrap
        } else {
            ProcessDeath::Fault {
                vector: context.vector,
                error_code: context.error_code,
            }
        },
    );

    // #389: a native child's parent reads how it ended: the exit trap's code is in `rdi`.
    #[cfg(clean_slate_native_spawn)]
    crate::service::native_spawn::on_process_ended(
        pid,
        if exit_trap {
            clean_slate_native_abi::spawn::ChildStatus::Exited(
                crate::service::control::exit_code_of(context.rdi),
            )
        } else {
            clean_slate_native_abi::spawn::ChildStatus::Faulted(context.vector as u8)
        },
    );

    let controller = unsafe { service_lifecycle_controller_mut() };
    // #373: the exit trap of an instance that was asked to stop is its answer, not a failure.
    let published = if exit_trap {
        controller.notify_exit_trap_live_process(pid, context.error_code as u32, context.rdi)
    } else {
        controller.notify_faulted_live_process(pid, context.error_code as u32)
    };
    let maybe_fault_event = match published {
        Ok(event) => event,
        Err(error) => {
            kernel_log_fmt(format_args!(
                "[FAIL] supervised fault publication failed pid={} err={:?}\n",
                pid, error
            ));
            fatal_kernel_error("failed to publish supervised fault event")
        }
    };
    if maybe_fault_event.is_none() && !exit_trap {
        kernel_log_fmt(format_args!(
            "[PROC] unsupervised fault pid={} proceeding with teardown\n",
            pid
        ));
    }
    #[cfg(clean_slate_linux_proc)]
    crate::process::linux_proc::fault::publish_linux_fault_exit(pid, context.vector);
    #[cfg(feature = "m9-userspace-self-test")]
    crate::selftest::m9_userspace::on_checklist_command_fault(pid, context);

    let allocator = service_lifecycle_syscall_allocator_mut()
        .as_mut()
        .unwrap_or_else(|| fatal_kernel_error("service lifecycle allocator was unavailable"));
    #[cfg(any(
        feature = "m6-object-self-test",
        feature = "m6-process-control-self-test",
        feature = "m6-delegation-self-test",
        feature = "m6-revocation-self-test",
        feature = "m6-audit-self-test",
        feature = "m6-capabilities-self-test",
        feature = "m6-fixture-smoke-self-test",
        feature = "m10-native-memory-self-test",
        feature = "m10-clock-self-test",
        feature = "m7-net-caps-self-test",
        feature = "m10-port-self-test",
        feature = "m10-shared-buffer-self-test"
    ))]
    crate::selftest::m6_fixture::on_fixture_exiting(pid);
    let teardown = teardown_current_process(allocator, kernel_root_frame(), 1, true)
        .unwrap_or_else(|message| fatal_kernel_error(message));
    if let Some(event) = maybe_fault_event {
        unsafe { service_lifecycle_controller_mut() }.log_reaped(event.instance.service, pid);
    }
    #[cfg(feature = "m9-userspace-self-test")]
    if crate::selftest::m9_userspace::checklist_fault_pending() {
        crate::diagnostics::serial::serial_write_line(
            "[FAIL] m9 userspace checklist command faulted",
        );
        crate::diagnostics::qemu::qemu_exit(crate::diagnostics::qemu::QEMU_EXIT_FAILURE);
    }
    #[cfg(feature = "m4-recovery-self-test")]
    observe_recovery_fault_after_containment(pid, maybe_fault_event)
        .unwrap_or_else(|message| fatal_kernel_error(message));
    teardown.next_stack_pointer.unwrap_or_else(|| {
        #[cfg(feature = "m6-fixture-smoke-self-test")]
        {
            crate::selftest::m6_fixture_smoke::maybe_pass_after_fixture_fault(pid);
        }
        #[cfg(all(
            feature = "m6-revocation-self-test",
            not(feature = "m6-fixture-smoke-self-test")
        ))]
        {
            crate::selftest::m6_revocation::maybe_continue_after_fixture_fault(pid);
        }
        #[cfg(all(
            feature = "m6-object-self-test",
            not(feature = "m9-userspace-self-test"),
            not(any(
                feature = "m6-fixture-smoke-self-test",
                feature = "m6-revocation-self-test"
            ))
        ))]
        {
            crate::selftest::m6_object::maybe_continue_after_fixture_fault(pid);
        }
        #[cfg(feature = "m10-nxe-self-test")]
        {
            crate::selftest::m10_nxe::finish_after_probe_fault(pid);
        }
        #[cfg(feature = "m10-shared-buffer-self-test")]
        {
            crate::selftest::m10_shared_buffer::maybe_continue_after_fixture_fault(pid);
        }
        #[cfg(feature = "m10-native-memory-self-test")]
        {
            crate::selftest::m10_native_memory::finish_after_fixture_fault(pid);
        }
        #[cfg(not(any(
            feature = "m10-native-memory-self-test",
            feature = "m6-fixture-smoke-self-test",
            feature = "m6-revocation-self-test",
            feature = "m6-object-self-test",
            feature = "m9-userspace-self-test",
            feature = "m10-nxe-self-test",
            feature = "m10-shared-buffer-self-test"
        )))]
        {
            // The faulting process was the last thread (#215). Its death is contained, not a
            // kernel failure: park in the idle thread instead of halting the machine.
            let idle_stack_pointer = crate::sched::idle::idle_after_last_thread("userspace fault")
                .unwrap_or_else(|message| fatal_kernel_error(message));
            crate::sched::dispatch::prepare_current_scheduler_thread_dispatch()
                .unwrap_or_else(|message| fatal_kernel_error(message));
            idle_stack_pointer
        }
        // The checklist kernel expects its shell to outlive every command it runs, so an
        // empty run queue there is a self-test failure, not a contained fault.
        #[cfg(feature = "m9-userspace-self-test")]
        {
            fatal_kernel_error("no runnable thread remained after userspace fault");
        }
    })
}

fn current_userspace_fault_pid() -> Result<u64, &'static str> {
    let pid = without_interrupts(|| unsafe { scheduler_mut().current_userspace_process_id() })?;
    let registry = unsafe { &*process_registry_mut() };
    let process = registry
        .get(pid)
        .ok_or("faulted userspace process was missing from process registry")?;
    let active_root = current_root_frame_address();
    if process.address_space_root() != active_root {
        return Err("faulted userspace process did not match active address space");
    }
    let process_for_root = registry
        .find_by_address_space_root(active_root)
        .ok_or("active address space did not map to a registered process")?;
    if process_for_root.id != process.id {
        return Err("faulted userspace process did not match active root owner");
    }
    Ok(process.id)
}

const fn selector_rpl(selector: u64) -> u64 {
    selector & 0b11
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diagnostics::log::{capture_test_log, take_test_log};

    #[test]
    fn a_user_fault_logs_every_register_of_the_saved_frame() {
        let context = InterruptContext {
            r15: 0xf15,
            r14: 0xf14,
            r13: 0xc0,
            r12: 0xf12,
            r11: 0x246,
            r10: 0xf10,
            r9: 0xf09,
            r8: 0xf08,
            rdi: 0xd1,
            rsi: 0x51,
            rbp: 0xb9,
            rbx: 0xb1,
            rdx: 0xd0,
            rcx: 0xc1,
            rax: 0xa0,
            vector: 14,
            error_code: 0x4,
            rip: 0x4000_0010_e7e5,
            cs: 0x2b,
            rflags: 0x10246,
        };
        capture_test_log();
        log_user_fault_registers(9, &context, 0x7fff_f000, 0x23);
        assert_eq!(
            take_test_log(),
            "[PROC] regs pid=9 rax=0xa0 rbx=0xb1 rcx=0xc1 rdx=0xd0\n\
             [PROC] regs pid=9 rsi=0x51 rdi=0xd1 rbp=0xb9 rsp=0x7ffff000\n\
             [PROC] regs pid=9 r8=0xf08 r9=0xf09 r10=0xf10 r11=0x246\n\
             [PROC] regs pid=9 r12=0xf12 r13=0xc0 r14=0xf14 r15=0xf15\n\
             [PROC] regs pid=9 rip=0x40000010e7e5 cs=0x2b ss=0x23 rflags=0x10246\n"
        );
    }

    #[test]
    fn the_user_rsp_and_ss_are_read_after_the_saved_frame() {
        // A CPL3 exception's stack: the stub's saved block, then the CPU's RSP and SS.
        #[repr(C)]
        struct Frame {
            context: InterruptContext,
            rsp: u64,
            ss: u64,
        }
        let frame = Frame {
            context: InterruptContext::ZERO,
            rsp: 0x7fff_e008,
            ss: 0x23,
        };
        assert_eq!(interrupted_stack_pointer(&frame.context), 0x7fff_e008);
        assert_eq!(interrupted_stack_segment(&frame.context), 0x23);
    }
}
