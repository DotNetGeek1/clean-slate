//! Linux `fork` — bounded eager address-space copy (#102).

#![cfg_attr(not(feature = "m9-linux-proc-self-test"), allow(dead_code))]

use super::table::{table, table_mut, ProcId, LINUX_MAX_PROC_ENTRIES};
use crate::arch::x86_64::context_switch::build_fork_child_userspace_frame;
use crate::arch::x86_64::cpu::without_interrupts;
use crate::arch::x86_64::interrupt_context::SyscallContext;
use crate::capability::inherit_capabilities_for_fork;
use crate::mm::address_space::destroy_process_address_space;
use crate::mm::fork_clone::{fork_child_address_space, LINUX_FORK_MAX_PAGES};
use crate::mm::frame_allocator::PageAllocator;
use crate::process::domain::{rollback_registered_process, RegistrationRollback};
use crate::process::id_allocator::id_allocator_mut;
use crate::process::linux_fd;
use crate::process::linux_image::{LINUX_LAUNCH_ROLLBACK, LINUX_USER_WINDOW_BASE};
use crate::process::linux_mem;
use crate::process::linux_signal;
use crate::process::{
    personality::ExecutionPersonality, process_registry_mut, Process, ProcessState, ResourceDomain,
    PROCESS_REGISTRY_CAPACITY,
};
use crate::sched::{scheduler_mut, Thread, ThreadKind, ThreadState};
use clean_slate_capability::HolderId;
use clean_slate_linux_abi::{EAGAIN, ENOMEM, ESRCH};
use clean_slate_service_lifecycle::InstanceGeneration;
use x86_64::VirtAddr;

struct ForkChildCleanup {
    child_gen: InstanceGeneration,
    registry_committed: bool,
    proc_registered: bool,
    fd_inherited: bool,
}

pub(crate) fn linux_fork(
    parent_pid: u64,
    parent_gen: InstanceGeneration,
    parent_frame: &SyscallContext,
    allocator: &mut PageAllocator,
    kernel_stack_top: u64,
    scheduler_slot: usize,
) -> Result<u64, clean_slate_linux_abi::LinuxErrno> {
    if table().occupied() >= LINUX_MAX_PROC_ENTRIES {
        return Err(EAGAIN);
    }
    let child_space = match without_interrupts(|| unsafe {
        let parent = process_registry_mut().get(parent_pid).ok_or(ESRCH)?;
        let parent_space = parent
            .resource_domain
            .address_space()
            .ok_or(clean_slate_linux_abi::EINVAL)?;
        fork_child_address_space(
            parent_space,
            allocator,
            VirtAddr::new(LINUX_USER_WINDOW_BASE),
            LINUX_FORK_MAX_PAGES,
        )
        .map_err(|_| ENOMEM)
    }) {
        Ok(space) => space,
        Err(ESRCH) => return Err(ESRCH),
        Err(ENOMEM) => {
            return Err(ENOMEM);
        }
        Err(_) => {
            return Err(EAGAIN);
        }
    };

    let (child_pid, child_tid) = match without_interrupts(|| -> Result<(u64, u64), &'static str> {
        let ids = unsafe { id_allocator_mut() };
        Ok((ids.allocate_pid()?, ids.allocate_tid()?))
    }) {
        Ok(ids) => ids,
        Err(_) => {
            let _ = destroy_process_address_space(&child_space, allocator);
            return Err(EAGAIN);
        }
    };

    let child_frame_ptr = match build_fork_child_userspace_frame(kernel_stack_top, parent_frame) {
        Ok(ptr) => ptr,
        Err(_) => {
            let _ = destroy_process_address_space(&child_space, allocator);
            return Err(EAGAIN);
        }
    };

    let child_gen = match without_interrupts(|| -> Result<InstanceGeneration, &'static str> {
        unsafe {
            if scheduler_slot >= scheduler_mut().thread_capacity() {
                let _ = destroy_process_address_space(&child_space, allocator);
                return Err("scheduler-slot-range");
            }
            let Some(parent_slot) = scheduler_mut().current_slot() else {
                let _ = destroy_process_address_space(&child_space, allocator);
                return Err("parent-thread");
            };
            if scheduler_mut().threads[scheduler_slot].state != ThreadState::Empty {
                let _ = destroy_process_address_space(&child_space, allocator);
                return Err("scheduler-slot-occupied");
            }
            // Same precondition as spawn and `linux_image`: refuse while we still own
            // `child_space`, before `insert` takes it (#212).
            if process_registry_mut().occupied_slots() >= PROCESS_REGISTRY_CAPACITY {
                let _ = destroy_process_address_space(&child_space, allocator);
                return Err("registry-full");
            }
            let process = Process {
                id: child_pid,
                instance_generation: InstanceGeneration(0),
                state: ProcessState::Ready,
                resource_domain: ResourceDomain::with_address_space(child_pid, child_space),
                live_threads: 1,
                exit_status: None,
                execution_personality: ExecutionPersonality::LinuxX86_64,
            };
            // No record was inserted, so there is nothing to roll back through the
            // registry: free the address space the refused record still owns.
            if let Err(rejected) = process_registry_mut().insert_or_return(process) {
                if let Some(space) = rejected.process.resource_domain.address_space() {
                    let _ = destroy_process_address_space(space, allocator);
                }
                return Err("registry-insert");
            }
            let Some(generation) = process_registry_mut().instance_generation(child_pid) else {
                let _ = rollback_registered_process(child_pid, allocator, LINUX_LAUNCH_ROLLBACK);
                return Err("registry-generation");
            };
            if scheduler_mut()
                .configure_thread(
                    scheduler_slot,
                    child_tid,
                    child_pid,
                    ThreadKind::User,
                    kernel_stack_top,
                    child_frame_ptr,
                    parent_frame.user_rip,
                )
                .is_err()
            {
                let _ = rollback_registered_process(child_pid, allocator, LINUX_LAUNCH_ROLLBACK);
                return Err("scheduler-configure");
            }
            crate::sched::fpu::inherit_for_fork(parent_slot, scheduler_slot);
            Ok(generation)
        }
    }) {
        Ok(gen) => gen,
        Err(_) => return Err(EAGAIN),
    };

    let mut cleanup = ForkChildCleanup {
        child_gen,
        registry_committed: true,
        proc_registered: false,
        fd_inherited: false,
    };

    // #504 M-1: the child counts against its parent's row from its first record (the
    // inherited grants below) until the registry releases it; the rollback forgets it.
    if crate::capability::audit::register_fork(parent_pid, child_pid).is_err() {
        abort_fork_child(child_pid, &cleanup, allocator);
        return Err(EAGAIN);
    }

    if linux_fd::inherit_for_child(parent_pid, parent_gen, child_pid, child_gen).is_err() {
        abort_fork_child(child_pid, &cleanup, allocator);
        return Err(EAGAIN);
    }
    cleanup.fd_inherited = true;

    if inherit_capabilities_for_fork(HolderId(parent_pid), HolderId(child_pid)).is_err() {
        abort_fork_child(child_pid, &cleanup, allocator);
        return Err(EAGAIN);
    }
    crate::service::net_app::inherit(parent_pid, child_pid);

    if table_mut()
        .register(
            ProcId {
                pid: child_pid,
                generation: child_gen,
            },
            ProcId {
                pid: parent_pid,
                generation: parent_gen,
            },
        )
        .is_err()
    {
        abort_fork_child(child_pid, &cleanup, allocator);
        return Err(EAGAIN);
    }
    cleanup.proc_registered = true;
    let runtime_state = linux_mem::clone_for_fork(parent_pid, parent_gen, child_pid, child_gen)
        .and_then(|()| linux_signal::clone_for_fork(parent_pid, parent_gen, child_pid, child_gen));
    if let Err(errno) = runtime_state {
        linux_mem::release_for_process(child_pid, child_gen, allocator);
        linux_signal::release_for_process(child_pid, child_gen);
        abort_fork_child(child_pid, &cleanup, allocator);
        return Err(errno);
    }

    Ok(child_pid)
}

fn abort_fork_child(child_pid: u64, cleanup: &ForkChildCleanup, allocator: &mut PageAllocator) {
    if cleanup.fd_inherited {
        linux_fd::release_for_process(child_pid, cleanup.child_gen);
    }
    if cleanup.proc_registered {
        table_mut().reap_zombie(ProcId {
            pid: child_pid,
            generation: cleanup.child_gen,
        });
    }
    if cleanup.registry_committed {
        without_interrupts(|| {
            let _ = rollback_registered_process(
                child_pid,
                allocator,
                // Revokes the child's whole capability tree even when inheritance
                // failed part-way: no copy can outlive the rollback (#212).
                RegistrationRollback {
                    best_effort: true,
                    process_missing: "fork rollback: child missing from registry",
                    address_space_missing: "fork rollback: child had no address space",
                },
            );
            for thread in unsafe { scheduler_mut() }.threads.iter_mut() {
                if thread.owner_process_id == child_pid {
                    *thread = Thread::EMPTY;
                }
            }
        });
    }
    // The registry release forgets it; this covers a rollback that could not get that far.
    crate::capability::audit::forget_member(child_pid);
}
