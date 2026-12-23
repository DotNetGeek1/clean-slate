use super::begin_thread_exit;
use super::finalize_process_exit;
#[cfg(clean_slate_linux)]
use super::linux_fd;
use super::process_registry_mut;
use super::reap_process_record;
use super::ProcessState;
use super::KERNEL_PROCESS_ID;
use crate::arch::x86_64::cpu::without_interrupts;
use clean_slate_capability::HolderId;
use clean_slate_service_lifecycle::InstanceGeneration;

use crate::capability::bootstrap_grant::discard_bootstrap_grants_for_holder;
use crate::capability::object::{
    reclaim_object_requests_for_holder, recover_object_queue_for_service_holder_exit,
};
use crate::capability::{revoke_for_holder, revoke_for_process_resource};
use crate::device::input;
use crate::ipc::endpoint_table_mut;
use crate::ipc::IpcProcessResources;
use crate::mm::address_space::activate_address_space_root;
use crate::mm::address_space::destroy_process_address_space;
use crate::mm::address_space::ProcessAddressSpace;
use crate::mm::frame_allocator::PageAllocator;
use crate::mm::paging::current_root_frame_address;
use crate::sched::dispatch::prepare_current_scheduler_thread_dispatch;
use crate::sched::scheduler_mut;
use crate::sched::with_scheduler;
use crate::sched::work_set;
use crate::sched::ThreadKind;
use crate::sched::ThreadProcessResources;
use crate::service::capability as lifecycle_capabilities;
use crate::service::net_bridge::{
    notify_holder_exit_for_process, reclaim_net_requests_for_holder,
    recover_net_queue_for_service_holder_exit,
};
use crate::service::port;

// Process teardown and resource accounting are only exercised end-to-end by
// the M3 self-test features today; the normal boot path picks them up later.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ResourceSnapshot {
    pub(crate) user_pages: usize,
    pub(crate) page_table_frames: usize,
    pub(crate) kernel_stacks: usize,
    pub(crate) ipc_endpoints: usize,
    pub(crate) ipc_handles: usize,
    pub(crate) threads: usize,
    pub(crate) runnable_threads: usize,
    pub(crate) work_sets: usize,
    pub(crate) ports_served: usize,
    pub(crate) port_connections: usize,
    /// #195 shared-window rows (Live or orphaned): presenter release removes its scanout
    /// kernel-grant rows and teardown step 5 every other one.
    pub(crate) shared_mappings: usize,
    /// Lifecycle-control and block-device capabilities held in the lifecycle controller's tables.
    pub(crate) lifecycle_capabilities: usize,
}

/// What the holder teardown slots released; both exit paths compare it with the snapshot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct HolderReleaseCounts {
    work_sets: usize,
    ports: clean_slate_port::PortReleaseCounts,
    /// Scanout kernel-grant rows the presenter slot unmapped; step 5 removes the rest.
    presenter_grant_rows: usize,
    shared_mappings: usize,
    lifecycle_capabilities: usize,
}

impl HolderReleaseCounts {
    fn matches(self, snapshot: &ResourceSnapshot) -> Result<(), &'static str> {
        if self.work_sets != snapshot.work_sets {
            return Err("work-set teardown count diverged from the recorded process snapshot");
        }
        if self.lifecycle_capabilities != snapshot.lifecycle_capabilities {
            return Err(
                "lifecycle-capability teardown count diverged from the recorded process snapshot",
            );
        }
        if self.ports.served_ports != snapshot.ports_served
            || self.ports.client_connections != snapshot.port_connections
        {
            return Err("port teardown count diverged from the recorded process snapshot");
        }
        if self
            .presenter_grant_rows
            .saturating_add(self.shared_mappings)
            != snapshot.shared_mappings
        {
            return Err(
                "shared-mapping teardown count diverged from the recorded process snapshot",
            );
        }
        Ok(())
    }
}

#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DomainTeardownResult {
    pub(crate) process_id: u64,
    pub(crate) exit_status: u64,
    pub(crate) released_resources: ResourceSnapshot,
    pub(crate) next_stack_pointer: Option<u64>,
}

#[allow(dead_code)]
/// Counts scheduler/IPC ownership still attributed to `process_id` after teardown.
pub(crate) fn remaining_owned_resource_count(process_id: u64) -> usize {
    if unsafe { process_registry_mut().get(process_id) }.is_some() {
        return usize::MAX;
    }
    let thread_resources =
        without_interrupts(|| unsafe { scheduler_mut().resources_for_process(process_id) });
    let ipc_resources = unsafe { endpoint_table_mut().resources_for_pid(process_id) };
    thread_resources.threads
        + thread_resources.kernel_stacks
        + thread_resources.runnable_threads
        + ipc_resources.owned_endpoints
        + ipc_resources.held_capabilities
        + work_set::count_for(HolderId(process_id))
        + port_resource_count(HolderId(process_id))
        + crate::mm::shared_buffer::mapping_count(process_id)
        + lifecycle_capability_count(process_id)
        + usize::from(crate::service::net_bridge::net_bridge_mut().is_live_service(process_id))
}

fn lifecycle_capability_count(process_id: u64) -> usize {
    let (lifecycle_control, block_device) =
        unsafe { lifecycle_capabilities::lifecycle_capabilities_mut() }.held_by(process_id);
    lifecycle_control + block_device
}

fn port_resource_count(holder: HolderId) -> usize {
    let counts = port::counts_for(holder);
    counts.ports_served + counts.port_connections
}

pub(crate) fn resource_snapshot(process_id: u64) -> Result<ResourceSnapshot, &'static str> {
    let address_space = unsafe {
        process_registry_mut()
            .get(process_id)
            .ok_or("resource snapshot process was not registered")?
            .resource_domain
            .address_space_resource_counts()
    };
    let thread_resources =
        without_interrupts(|| unsafe { scheduler_mut().resources_for_process(process_id) });
    let ipc_resources = unsafe { endpoint_table_mut().resources_for_pid(process_id) };
    let ports = port::counts_for(HolderId(process_id));
    Ok(ResourceSnapshot {
        user_pages: address_space.user_pages,
        page_table_frames: address_space.page_table_frames,
        kernel_stacks: thread_resources.kernel_stacks,
        ipc_endpoints: ipc_resources.owned_endpoints,
        ipc_handles: ipc_resources.held_capabilities,
        threads: thread_resources.threads,
        runnable_threads: thread_resources.runnable_threads,
        work_sets: work_set::count_for(HolderId(process_id)),
        ports_served: ports.ports_served,
        port_connections: ports.port_connections,
        shared_mappings: crate::mm::shared_buffer::mapping_count(process_id),
        lifecycle_capabilities: lifecycle_capability_count(process_id),
    })
}

/// System-wide counters the #118 desktop compares against its baseline after an app closes or
/// crashes and after a compositor restart: every M10 resource a desktop process can own.
#[cfg(clean_slate_desktop_snapshot)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct DesktopResourceSnapshot {
    pub(crate) processes: usize,
    pub(crate) capabilities: usize,
    /// Lifecycle-control and block-device capabilities, which live outside the capability space.
    pub(crate) lifecycle_capabilities: usize,
    pub(crate) work_sets: usize,
    pub(crate) ports: usize,
    pub(crate) port_connections: usize,
    pub(crate) port_queued_requests: usize,
    pub(crate) port_queued_events: usize,
    pub(crate) port_undelivered_transfers: usize,
    pub(crate) shared_buffers: usize,
    pub(crate) shared_buffer_pages: u64,
    pub(crate) shared_mappings: usize,
    pub(crate) presenter_bound: bool,
    pub(crate) presenter_wake_bound: bool,
    pub(crate) input_consumer_bound: bool,
    pub(crate) scanout_buffers: usize,
    pub(crate) gpu_resources: usize,
}

#[cfg(clean_slate_desktop_snapshot)]
pub(crate) fn desktop_resource_snapshot() -> DesktopResourceSnapshot {
    let ports = port::global_counts();
    let buffers = crate::mm::shared_buffer::desktop_stats();
    let display = crate::device::display::with_active_display(|display| {
        display.map(|display| display.desktop_counters())
    })
    .unwrap_or_default();
    DesktopResourceSnapshot {
        processes: unsafe { process_registry_mut().occupied_slots() },
        capabilities: crate::capability::live_capability_count(),
        lifecycle_capabilities: unsafe { lifecycle_capabilities::lifecycle_capabilities_mut() }
            .live_count(),
        work_sets: work_set::live_count(),
        ports: ports.ports,
        port_connections: ports.connections,
        port_queued_requests: ports.queued_requests,
        port_queued_events: ports.queued_events,
        port_undelivered_transfers: ports.undelivered_transfers,
        shared_buffers: buffers.live_buffers + buffers.dying_buffers,
        shared_buffer_pages: buffers.pages_held,
        shared_mappings: buffers.mappings,
        presenter_bound: display.presenter,
        presenter_wake_bound: display.wake,
        input_consumer_bound: input::consumer_bound(),
        scanout_buffers: display.scanout_buffers,
        gpu_resources: display.gpu_resources,
    }
}

const TEARDOWN_HOOK_COUNT: usize = 16;

/// One step of the teardown sequence shared by every path that dismantles a
/// registered process, declared in execution order. The port through address
/// space steps follow the kernel ordering (P4) in `docs/GRAPHICS.md`.
///
/// The discriminants end at `u8::MAX`, so a new variant overflows them until
/// `TEARDOWN_HOOK_COUNT` grows, and the assertion below then fails the build
/// until [`TEARDOWN_HOOK_ORDER`] lists the variant at its declared position.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TeardownHook {
    IpcEndpoints = (u8::MAX as usize + 1 - TEARDOWN_HOOK_COUNT) as u8,
    ObjectQueues,
    NetQueues,
    NetworkCapabilities,
    NetHolderExitNotice,
    /// P4 step 1: service ports the holder serves or is connected to.
    Port,
    /// P4 step 2: the display presenter binding.
    DisplayPresenter,
    /// P4 step 3: the raw-input consumer binding.
    InputConsumer,
    /// The holder's work set; after every wake source is unbound.
    WorkSet,
    /// P4 step 4.
    RevokeHolderCapabilities,
    /// The lifecycle controller's lifecycle-control and block-device capabilities.
    LifecycleCapabilities,
    RevokeProcessResource,
    DiscardBootstrapGrants,
    /// P4 step 5: shared-buffer mappings.
    SharedMappings,
    ThreadReap,
    /// P4 step 6: the private address space and the process record.
    AddressSpace,
}

pub(crate) const TEARDOWN_HOOK_ORDER: [TeardownHook; TEARDOWN_HOOK_COUNT] = [
    TeardownHook::IpcEndpoints,
    TeardownHook::ObjectQueues,
    TeardownHook::NetQueues,
    TeardownHook::NetworkCapabilities,
    TeardownHook::NetHolderExitNotice,
    TeardownHook::Port,
    TeardownHook::DisplayPresenter,
    TeardownHook::InputConsumer,
    TeardownHook::WorkSet,
    TeardownHook::RevokeHolderCapabilities,
    TeardownHook::LifecycleCapabilities,
    TeardownHook::RevokeProcessResource,
    TeardownHook::DiscardBootstrapGrants,
    TeardownHook::SharedMappings,
    TeardownHook::ThreadReap,
    TeardownHook::AddressSpace,
];

const _: () = {
    let mut slot = 0;
    while slot < TEARDOWN_HOOK_COUNT {
        assert!(
            TEARDOWN_HOOK_ORDER[slot] as usize == TeardownHook::IpcEndpoints as usize + slot,
            "TEARDOWN_HOOK_ORDER must list every TeardownHook once, in declaration order"
        );
        slot += 1;
    }
    assert!((TeardownHook::Port as u8) < (TeardownHook::DisplayPresenter as u8));
    assert!((TeardownHook::DisplayPresenter as u8) < (TeardownHook::InputConsumer as u8));
    assert!((TeardownHook::InputConsumer as u8) < (TeardownHook::WorkSet as u8));
    assert!((TeardownHook::WorkSet as u8) < (TeardownHook::RevokeHolderCapabilities as u8));
    assert!((TeardownHook::RevokeHolderCapabilities as u8) < (TeardownHook::SharedMappings as u8));
    assert!((TeardownHook::ThreadReap as u8) < (TeardownHook::AddressSpace as u8));
    assert!(
        TeardownHook::AddressSpace as u8 == u8::MAX,
        "the address-space step frees the root every earlier hook borrows, so it runs last"
    );
};

/// What every teardown hook receives. Hooks borrow the private address space
/// through `address_space_root`; only the last hook takes and frees it.
pub(crate) struct TeardownContext<'a> {
    pub(crate) process_id: u64,
    pub(crate) instance_generation: InstanceGeneration,
    pub(crate) address_space_root: u64,
    pub(crate) allocator: &'a mut PageAllocator,
}

impl<'a> TeardownContext<'a> {
    fn for_registered(process_id: u64, allocator: &'a mut PageAllocator) -> Option<Self> {
        let process = unsafe { process_registry_mut().get(process_id)? };
        Some(Self {
            process_id,
            instance_generation: process.instance_generation,
            address_space_root: process.resource_domain.dispatch_root_frame(),
            allocator,
        })
    }
}

/// How one dismantle runs the shared hooks.
struct TeardownPath {
    /// The process has been dispatched, so the holder-exit bookkeeping hooks apply.
    process_ran: bool,
    /// Keep running after a failed hook and report the first failure.
    best_effort: bool,
    record_missing: &'static str,
    address_space_missing: &'static str,
}

/// `teardown_current_process`: the exiting thread is the caller.
const CURRENT_TEARDOWN: TeardownPath = TeardownPath {
    process_ran: true,
    best_effort: false,
    record_missing: "process missing from registry during resource teardown",
    address_space_missing: "process address space was missing during teardown",
};

/// `teardown_process_by_id`: supervisor-initiated, target is not running.
const EXTERNAL_TEARDOWN: TeardownPath = TeardownPath {
    process_ran: true,
    best_effort: false,
    record_missing: "process missing from registry during external resource teardown",
    address_space_missing: "process address space was missing during external teardown",
};

impl TeardownPath {
    const fn runs(&self, hook: TeardownHook) -> bool {
        match hook {
            TeardownHook::IpcEndpoints
            | TeardownHook::ObjectQueues
            | TeardownHook::NetQueues
            | TeardownHook::NetworkCapabilities
            | TeardownHook::NetHolderExitNotice
            | TeardownHook::RevokeProcessResource
            | TeardownHook::DiscardBootstrapGrants
            | TeardownHook::ThreadReap => self.process_ran,
            // Every path revokes the holder's tree. PIDs are never reused, so on a
            // rollback that installed nothing this finds nothing (#212).
            TeardownHook::RevokeHolderCapabilities
            | TeardownHook::Port
            | TeardownHook::DisplayPresenter
            | TeardownHook::InputConsumer
            | TeardownHook::WorkSet
            | TeardownHook::LifecycleCapabilities
            | TeardownHook::SharedMappings
            | TeardownHook::AddressSpace => true,
        }
    }
}

/// Whether both exit paths run `hook`, so a table it releases cannot outlive an exit.
#[cfg(all(test, clean_slate_system_init))]
pub(crate) fn exit_paths_run(hook: TeardownHook) -> bool {
    CURRENT_TEARDOWN.runs(hook) && EXTERNAL_TEARDOWN.runs(hook)
}

/// Runs every hook `path` applies, in [`TEARDOWN_HOOK_ORDER`]. The dying
/// process's root must not be the active one.
fn run_teardown_hooks(
    ctx: &mut TeardownContext<'_>,
    path: &TeardownPath,
    mut run_hook: impl FnMut(TeardownHook, &mut TeardownContext<'_>) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    let mut first_failure = None;
    for hook in TEARDOWN_HOOK_ORDER {
        if !path.runs(hook) {
            continue;
        }
        if let Err(message) = run_hook(hook, ctx) {
            if !path.best_effort {
                return Err(message);
            }
            first_failure.get_or_insert(message);
        }
    }
    first_failure.map_or(Ok(()), Err)
}

#[derive(Default)]
struct ReleasedResources {
    ipc: Option<IpcProcessResources>,
    threads: Option<ThreadProcessResources>,
    holder: HolderReleaseCounts,
}

fn run_teardown_hook(
    hook: TeardownHook,
    ctx: &mut TeardownContext<'_>,
    path: &TeardownPath,
    released: &mut ReleasedResources,
) -> Result<(), &'static str> {
    let holder = HolderId(ctx.process_id);
    #[cfg(feature = "m10-port-self-test")]
    crate::selftest::m10_port::trace_teardown_hook(holder, hook);
    match hook {
        TeardownHook::IpcEndpoints => {
            released.ipc =
                Some(unsafe { endpoint_table_mut().teardown_resources_for_pid(ctx.process_id)? });
        }
        TeardownHook::ObjectQueues => {
            recover_object_queue_for_service_holder_exit(holder);
            reclaim_object_requests_for_holder(holder);
            // #688: with its queue slots reclaimed, a Linux process's wait for a slot and its
            // `/home` syscall state go too, at an exit and a kill alike.
            #[cfg(clean_slate_linux_rootfs)]
            {
                crate::process::linux_fs::busy_wait::release_for_process(ctx.process_id);
                crate::process::linux_fs::home_backend::release_for_process(ctx.process_id);
            }
        }
        TeardownHook::NetQueues => {
            recover_net_queue_for_service_holder_exit(holder.0);
            reclaim_net_requests_for_holder(holder.0);
        }
        TeardownHook::NetworkCapabilities => {
            crate::capability::network::on_holder_exit(holder);
        }
        TeardownHook::NetHolderExitNotice => {
            notify_holder_exit_for_process(holder.0);
        }
        TeardownHook::Port => released.holder.ports = release_ports(ctx),
        TeardownHook::DisplayPresenter => {
            released.holder.presenter_grant_rows = release_display_presenter(ctx);
        }
        TeardownHook::InputConsumer => release_input_consumer(ctx),
        TeardownHook::WorkSet => released.holder.work_sets = release_work_set(ctx),
        TeardownHook::RevokeHolderCapabilities => {
            revoke_for_holder(holder);
        }
        TeardownHook::LifecycleCapabilities => {
            released.holder.lifecycle_capabilities = release_lifecycle_capabilities(ctx);
        }
        TeardownHook::RevokeProcessResource => {
            revoke_for_process_resource(ctx.process_id);
        }
        TeardownHook::DiscardBootstrapGrants => {
            discard_bootstrap_grants_for_holder(holder);
        }
        TeardownHook::SharedMappings => {
            released.holder.shared_mappings = release_shared_mappings(ctx)?;
        }
        TeardownHook::ThreadReap => {
            released.threads = Some(without_interrupts(|| unsafe {
                let resources = scheduler_mut().resources_for_process(ctx.process_id);
                // #521: cancelling the waits wakes threads through the scheduler global, so it
                // runs before the scheduler is borrowed for the reap, not inside it.
                if let Some(generation) = crate::process::live_instance_generation(ctx.process_id) {
                    crate::sched::wait::cancel_waiters_for_process(ctx.process_id, generation);
                }
                let scheduler = scheduler_mut();
                let reaped = scheduler.reap_threads_for_process(ctx.process_id)?;
                if reaped.threads != resources.threads {
                    return Err("scheduler thread cleanup count diverged from teardown snapshot");
                }
                // Keep the reaped threads' run time with the process until its record goes.
                if let Some(process) = process_registry_mut().get_mut(ctx.process_id) {
                    process
                        .resource_domain
                        .credit_retired_cpu_ticks(reaped.cpu_ticks);
                }
                Ok::<ThreadProcessResources, &'static str>(resources)
            })?);
        }
        TeardownHook::AddressSpace => release_address_space(ctx, path)?,
    }
    Ok(())
}

fn release_ports(ctx: &mut TeardownContext<'_>) -> clean_slate_port::PortReleaseCounts {
    port::on_holder_exit(HolderId(ctx.process_id), ctx.instance_generation)
}

fn release_display_presenter(ctx: &mut TeardownContext<'_>) -> usize {
    crate::device::display::release_presenter_for_holder(HolderId(ctx.process_id), ctx.allocator)
}

fn release_input_consumer(ctx: &mut TeardownContext<'_>) {
    input::release_consumer_for_holder(HolderId(ctx.process_id));
}

fn release_work_set(ctx: &mut TeardownContext<'_>) -> usize {
    work_set::on_holder_exit(HolderId(ctx.process_id))
}

fn release_lifecycle_capabilities(ctx: &mut TeardownContext<'_>) -> usize {
    lifecycle_capabilities::on_holder_exit(ctx.process_id)
}

fn release_shared_mappings(ctx: &mut TeardownContext<'_>) -> Result<usize, &'static str> {
    debug_assert!(
        crate::mm::shared_buffer::window_root(ctx.process_id)
            .is_none_or(|root| root == ctx.address_space_root),
        "shared window was built in a different root than the one being torn down"
    );
    let removed = crate::mm::shared_buffer::teardown_process(ctx.process_id, ctx.allocator);
    if crate::mm::shared_buffer::mapping_count(ctx.process_id) != 0 {
        return Err("shared-mapping teardown left rows for the exiting process");
    }
    Ok(removed)
}

fn release_address_space(
    ctx: &mut TeardownContext<'_>,
    path: &TeardownPath,
) -> Result<(), &'static str> {
    let process_record = unsafe {
        process_registry_mut()
            .get_mut(ctx.process_id)
            .ok_or(path.record_missing)?
    };
    if process_record.resource_domain.dispatch_root_frame() != ctx.address_space_root {
        return Err("process address space was replaced while teardown hooks held its root");
    }
    if current_root_frame_address() == ctx.address_space_root {
        return Err("teardown would free the active address-space root");
    }
    // Every way a registered process ends comes through here. A clean stop's own exit line has
    // taken the reading already.
    if let Some(stack) = process_record
        .resource_domain
        .address_space_mut()
        .and_then(ProcessAddressSpace::take_stack_use)
    {
        crate::service::storage_refusal::log_ended_service_stack(ctx.process_id, stack);
    }
    let destroyed = match process_record.resource_domain.take_address_space() {
        Some(address_space) => destroy_process_address_space(&address_space, ctx.allocator),
        None => Err(path.address_space_missing),
    };
    // The address space freed every native memory page it tracked; drop the record of them.
    crate::process::native_mem::release_for_process(ctx.process_id, ctx.instance_generation);
    if !path.best_effort {
        destroyed?;
    }
    if !path.process_ran {
        process_record.live_threads = 0;
    }
    let reaped = reap_process_record(process_record);
    destroyed.and(reaped)
}

fn run_exit_teardown_hooks(
    ctx: &mut TeardownContext<'_>,
    path: &TeardownPath,
) -> Result<
    (
        IpcProcessResources,
        ThreadProcessResources,
        HolderReleaseCounts,
    ),
    &'static str,
> {
    let mut released = ReleasedResources::default();
    run_teardown_hooks(ctx, path, |hook, ctx| {
        run_teardown_hook(hook, ctx, path, &mut released)
    })?;
    Ok((
        released
            .ipc
            .ok_or("teardown hook order omitted IPC endpoint release")?,
        released
            .threads
            .ok_or("teardown hook order omitted thread reap")?,
        released.holder,
    ))
}

/// How [`rollback_registered_process`] dismantles a process whose record was
/// inserted but which was never dispatched.
#[cfg(not(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
)))]
pub(crate) struct RegistrationRollback {
    /// Run every step and report the first failure instead of stopping at it.
    pub(crate) best_effort: bool,
    pub(crate) process_missing: &'static str,
    pub(crate) address_space_missing: &'static str,
}

/// Dismantles a registered, never-dispatched process through the shared hooks,
/// then releases its registry slot. Holder-exit bookkeeping hooks are skipped
/// because the process never ran; the caller discards any scheduler thread.
#[cfg(not(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
)))]
pub(crate) fn rollback_registered_process(
    process_id: u64,
    allocator: &mut PageAllocator,
    rollback: RegistrationRollback,
) -> Result<(), &'static str> {
    let path = TeardownPath {
        process_ran: false,
        best_effort: rollback.best_effort,
        record_missing: rollback.process_missing,
        address_space_missing: rollback.address_space_missing,
    };
    let mut ctx =
        TeardownContext::for_registered(process_id, allocator).ok_or(rollback.process_missing)?;
    let mut released = ReleasedResources::default();
    let hooks = run_teardown_hooks(&mut ctx, &path, |hook, ctx| {
        run_teardown_hook(hook, ctx, &path, &mut released)
    });
    if !rollback.best_effort {
        hooks?;
    }
    let slot_released = unsafe { process_registry_mut().release_reaped(process_id) };
    hooks.and(slot_released)
}

/// #599: runs `launch`, and when it fails releases what it minted for every pid it took from
/// the pid allocator: a launch that failed after its launch page was written (or while
/// writing it) leaves no record held by a pid that never ran. Every launcher takes its pid from
/// the one monotonic allocator, so those are the pids from its next pid before the launch to
/// its next pid after. Nothing else can take one in between: launches run in a syscall or in
/// boot before the scheduler starts, with interrupts off throughout (hooks kernels check it),
/// so no other thread runs. A pid the failed launch left registered (no launcher does: each
/// rolls back its own registration) goes to `tear_down_registered`, which callers point at
/// [`teardown_process_by_id`]; any other gets [`release_unregistered_process`]. A failed
/// release is reported in place of the launch's error.
///
/// It takes the process registry and the id allocator only between counted methods, and no
/// lifecycle controller accessor, so a controller method may call it (#521, #576).
pub(crate) fn launch_or_release<T>(
    allocator: &mut PageAllocator,
    launch: impl FnOnce(&mut PageAllocator) -> Result<T, &'static str>,
    mut tear_down_registered: impl FnMut(&mut PageAllocator, u64) -> Result<(), &'static str>,
) -> Result<T, &'static str> {
    use crate::process::id_allocator::id_allocator_mut;
    #[cfg(all(feature = "system-test-hooks", not(test)))]
    assert!(
        !crate::arch::x86_64::cpu::interrupts_enabled(),
        "a launch ran with interrupts on (#599)"
    );
    let first = unsafe { id_allocator_mut() }.next_pid();
    let message = match launch(allocator) {
        Ok(launched) => return Ok(launched),
        Err(message) => message,
    };
    let end = unsafe { id_allocator_mut() }.next_pid();
    let mut release_failure = None;
    for pid in first..end {
        let released = if unsafe { process_registry_mut().get(pid) }.is_some() {
            tear_down_registered(allocator, pid)
        } else {
            release_unregistered_process(pid, allocator)
        };
        if let Err(failure) = released {
            release_failure.get_or_insert(failure);
        }
    }
    Err(release_failure.unwrap_or(message))
}

/// The hooks [`release_unregistered_process`] runs, in [`TEARDOWN_HOOK_ORDER`]: those keyed by
/// the pid alone. The rest need the registry record (its generation, its address space or its
/// threads), and a process that was never registered, or whose registration was rolled back,
/// has none: its address space was destroyed with the failed launch.
const UNREGISTERED_HOOKS: [TeardownHook; 6] = [
    TeardownHook::IpcEndpoints,
    TeardownHook::WorkSet,
    TeardownHook::RevokeHolderCapabilities,
    TeardownHook::LifecycleCapabilities,
    TeardownHook::RevokeProcessResource,
    TeardownHook::DiscardBootstrapGrants,
];

/// #599: releases what a failed launch minted for `process_id` before the process could be
/// registered, or after its registration was rolled back: the console line and the folder
/// roots its launch page names, and a hand-over minted to it. Runs the shared teardown hooks
/// that need no registry record, reporting the first failure after running them all. Pids are
/// never reused, so on a pid that holds nothing this releases nothing.
pub(crate) fn release_unregistered_process(
    process_id: u64,
    allocator: &mut PageAllocator,
) -> Result<(), &'static str> {
    const PATH: TeardownPath = TeardownPath {
        process_ran: false,
        best_effort: true,
        record_missing: "failed launch release: process was registered",
        address_space_missing: "failed launch release: process had no address space",
    };
    if unsafe { process_registry_mut().get(process_id) }.is_some() {
        return Err(PATH.record_missing);
    }
    let mut ctx = TeardownContext {
        process_id,
        instance_generation: InstanceGeneration(0),
        address_space_root: 0,
        allocator,
    };
    let mut released = ReleasedResources::default();
    let mut first_failure = None;
    for hook in UNREGISTERED_HOOKS {
        if let Err(message) = run_teardown_hook(hook, &mut ctx, &PATH, &mut released) {
            first_failure.get_or_insert(message);
        }
    }
    crate::capability::audit::forget_member(process_id);
    first_failure.map_or(Ok(()), Err)
}

#[allow(dead_code)]
pub(crate) fn teardown_current_process(
    allocator: &mut PageAllocator,
    kernel_root_frame: u64,
    status: u64,
    faulted: bool,
) -> Result<DomainTeardownResult, &'static str> {
    let (process_id, instance_generation) = without_interrupts(|| unsafe {
        let scheduler = scheduler_mut();
        let current_index = scheduler
            .current_thread
            .ok_or("process teardown required a current scheduler thread")?;
        let current = *scheduler
            .threads
            .get(current_index)
            .ok_or("scheduler current thread slot exceeded fixed scheduler capacity")?;
        if current.kind != ThreadKind::User {
            return Err("process teardown required a userspace current thread");
        }
        let retired_siblings =
            scheduler.retire_sibling_threads_for_process(current.owner_process_id, current.id);
        let process_record = process_registry_mut()
            .get_mut(current.owner_process_id)
            .ok_or("teardown process was missing from registry")?;
        let instance_generation = process_record.instance_generation;
        let current_thread = scheduler
            .threads
            .get_mut(current_index)
            .ok_or("scheduler current thread slot exceeded fixed scheduler capacity")?;
        let should_destroy = begin_thread_exit(process_record, current_thread, status, faulted)?;
        let retired_siblings_u16 = u16::try_from(retired_siblings)
            .map_err(|_| "retired sibling thread count overflowed process accounting")?;
        if process_record.live_threads < retired_siblings_u16 {
            return Err("process thread accounting underflow during teardown");
        }
        process_record.live_threads -= retired_siblings_u16;
        if process_record.live_threads == 0 && !should_destroy {
            finalize_process_exit(process_record, status)?;
        }
        if process_record.live_threads != 0 {
            return Err("process teardown left live threads after sibling retirement");
        }
        Ok::<(u64, InstanceGeneration), &'static str>((
            current.owner_process_id,
            instance_generation,
        ))
    })?;
    crate::service::system_init::on_process_death(
        process_id,
        crate::service::system_init::ProcessDeath::TornDown("current-process teardown"),
    );
    // #389: its native children go with it, while it is still the current process, so none of
    // them can be the next thread to run.
    #[cfg(clean_slate_native_spawn)]
    crate::service::native_spawn::teardown_children_of(process_id, allocator, kernel_root_frame);

    let next_stack_pointer =
        without_interrupts(|| with_scheduler(|scheduler| scheduler.finish_current_thread()))?;
    let released_resources = resource_snapshot(process_id)?;
    activate_address_space_root(kernel_root_frame);
    // Drop Linux fd projections before IPC capability teardown so a replacement
    // process (same pid, new generation) cannot observe a stale table (#95). Only a build with
    // the Linux personality has any (#441).
    #[cfg(clean_slate_linux)]
    {
        linux_fd::release_for_process(process_id, instance_generation);
        #[cfg(feature = "m9-linux-trace")]
        crate::syscall::linux::trace::release_process(process_id, instance_generation);
        crate::process::linux_mem::release_for_process(process_id, instance_generation, allocator);
        crate::process::linux_signal::release_for_process(process_id, instance_generation);
        crate::syscall::linux::poll::clear_poll_interest_for_pid(process_id);
        linux_fd::release_for_process_by_pid(process_id);
        let registry_live =
            |check_pid: u64| unsafe { process_registry_mut().get(check_pid).is_some() };
        linux_fd::release_stale_registry_slots(&registry_live);
        #[cfg(clean_slate_linux_proc)]
        crate::process::linux_proc::table::table_mut().retire_stale_live_slots(&registry_live);
    }
    #[cfg(not(clean_slate_linux))]
    let _ = instance_generation;
    let mut ctx = TeardownContext::for_registered(process_id, allocator)
        .ok_or(CURRENT_TEARDOWN.record_missing)?;
    let (released_ipc, reaped_threads, released_holder) =
        run_exit_teardown_hooks(&mut ctx, &CURRENT_TEARDOWN)?;
    if next_stack_pointer.is_some() {
        prepare_current_scheduler_thread_dispatch()?;
    }
    unsafe { process_registry_mut().release_reaped(process_id)? };
    if released_ipc.owned_endpoints != released_resources.ipc_endpoints
        || released_ipc.held_capabilities != released_resources.ipc_handles
    {
        return Err("IPC teardown counts diverged from the recorded process snapshot");
    }
    if reaped_threads.threads != released_resources.threads
        || reaped_threads.kernel_stacks != released_resources.kernel_stacks
    {
        return Err("scheduler teardown counts diverged from the recorded process snapshot");
    }
    released_holder.matches(&released_resources)?;
    Ok(DomainTeardownResult {
        process_id,
        exit_status: status,
        released_resources,
        next_stack_pointer,
    })
}

#[allow(dead_code)]
pub(crate) fn teardown_process_by_id(
    allocator: &mut PageAllocator,
    kernel_root_frame: u64,
    process_id: u64,
    status: u64,
    faulted: bool,
) -> Result<DomainTeardownResult, &'static str> {
    if process_id == KERNEL_PROCESS_ID {
        return Err("kernel process cannot be torn down through lifecycle control");
    }
    if faulted {
        return Err("supervisor-initiated teardown does not model faulted exit yet");
    }
    crate::service::system_init::on_process_death(
        process_id,
        crate::service::system_init::ProcessDeath::TornDown("teardown by pid"),
    );

    without_interrupts(|| unsafe {
        let scheduler = scheduler_mut();
        let current_process = match scheduler.current_userspace_process_id() {
            Ok(pid) => Some(pid),
            Err("scheduler had no current thread") | Err("current thread was not userspace") => {
                None
            }
            Err(message) => return Err(message),
        };
        if current_process == Some(process_id) {
            return Err("cannot externally teardown the currently running userspace process");
        }
        let process_record = process_registry_mut()
            .get_mut(process_id)
            .ok_or("teardown target process was missing from registry")?;
        if !matches!(
            process_record.state,
            ProcessState::Ready
                | ProcessState::Running
                | ProcessState::Faulted
                | ProcessState::Exiting
        ) {
            return Err("teardown target process was not live");
        }
        let exited_threads = scheduler.force_exit_all_threads_for_process(process_id)?;
        if process_record.live_threads
            < u16::try_from(exited_threads)
                .map_err(|_| "force-exit thread count overflowed process live thread accounting")?
        {
            return Err("process thread accounting underflow during external teardown");
        }
        process_record.live_threads -= u16::try_from(exited_threads)
            .map_err(|_| "force-exit thread count overflowed process live thread accounting")?;
        if process_record.live_threads != 0 {
            return Err("external teardown left live threads after force-exit");
        }
        finalize_process_exit(process_record, status)?;
        Ok::<(), &'static str>(())
    })?;

    let caller_root = current_root_frame_address();
    let released_resources = resource_snapshot(process_id)?;
    let mut ctx = TeardownContext::for_registered(process_id, allocator)
        .ok_or(EXTERNAL_TEARDOWN.record_missing)?;
    activate_address_space_root(kernel_root_frame);
    #[cfg(clean_slate_linux)]
    linux_fd::release_for_process(process_id, ctx.instance_generation);
    let teardown_result = run_exit_teardown_hooks(&mut ctx, &EXTERNAL_TEARDOWN);
    activate_address_space_root(caller_root);
    let (released_ipc, reaped_threads, released_holder) = teardown_result?;
    unsafe { process_registry_mut().release_reaped(process_id)? };
    if released_ipc.owned_endpoints != released_resources.ipc_endpoints
        || released_ipc.held_capabilities != released_resources.ipc_handles
    {
        return Err("IPC teardown counts diverged from the recorded external teardown snapshot");
    }
    if reaped_threads.threads != released_resources.threads
        || reaped_threads.kernel_stacks != released_resources.kernel_stacks
    {
        return Err(
            "scheduler teardown counts diverged from the recorded external teardown snapshot",
        );
    }
    released_holder.matches(&released_resources)?;
    // #389: a stopped child's parent reads that it stopped; its own children go with it.
    #[cfg(clean_slate_native_spawn)]
    crate::service::native_spawn::teardown_children_of(process_id, allocator, kernel_root_frame);
    Ok(DomainTeardownResult {
        process_id,
        exit_status: status,
        released_resources,
        next_stack_pointer: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;
    use std::string::{String, ToString};
    use std::vec::Vec;

    fn test_allocator() -> PageAllocator {
        use crate::boot::uefi::normalize_memory_map_boxed;
        use uefi::mem::memory_map::{MemoryAttribute, MemoryDescriptor, MemoryType};

        let descriptors = [MemoryDescriptor {
            ty: MemoryType::CONVENTIONAL,
            phys_start: 0x10_0000,
            virt_start: 0,
            page_count: 1,
            att: MemoryAttribute::empty(),
        }];
        let map = normalize_memory_map_boxed(descriptors.iter(), &[]).expect("normalize map");
        PageAllocator::new(&map).expect("allocator")
    }

    /// Runs `path` against a recording hook that fails at each hook in `failing`.
    fn hooks_run_by(
        path: &TeardownPath,
        failing: &[TeardownHook],
    ) -> (Vec<TeardownHook>, Result<(), &'static str>) {
        let mut allocator = test_allocator();
        let mut ctx = TeardownContext {
            process_id: 41,
            instance_generation: InstanceGeneration(7),
            address_space_root: 0x20_0000,
            allocator: &mut allocator,
        };
        let mut ran = Vec::new();
        let result = run_teardown_hooks(&mut ctx, path, |hook, ctx| {
            assert_eq!(
                (
                    ctx.process_id,
                    ctx.instance_generation,
                    ctx.address_space_root
                ),
                (41, InstanceGeneration(7), 0x20_0000),
                "{hook:?} did not receive the teardown context"
            );
            ran.push(hook);
            if failing.contains(&hook) {
                Err(hook_failure(hook))
            } else {
                Ok(())
            }
        });
        (ran, result)
    }

    /// #521: the thread-reap hook cancels the process's waits itself, before it borrows the
    /// scheduler for the reap, so no waiter of the process outlives its teardown. The M10 port
    /// self-test traces every hook and fails a hook run out of the full order, as this one is.
    #[cfg(not(feature = "m10-port-self-test"))]
    #[test]
    fn the_thread_reap_hook_cancels_the_process_waits() {
        const PID: u64 = 4_522;
        crate::process::register_test_process(PID);
        let generation = crate::process::live_instance_generation(PID).expect("registered");
        crate::sched::wait::register_waiter_for_tests(
            PID,
            generation,
            5,
            crate::sched::wait::WaitKey(0x5B << 56 | 1),
        );
        assert_eq!(crate::sched::wait::waiters_of_for_tests(PID), 1);
        let mut allocator = test_allocator();
        let mut ctx = TeardownContext {
            process_id: PID,
            instance_generation: generation,
            address_space_root: 0,
            allocator: &mut allocator,
        };
        let mut released = ReleasedResources::default();
        run_teardown_hook(
            TeardownHook::ThreadReap,
            &mut ctx,
            &EXTERNAL_TEARDOWN,
            &mut released,
        )
        .expect("thread reap");
        assert_eq!(crate::sched::wait::waiters_of_for_tests(PID), 0);
    }

    fn hook_failure(hook: TeardownHook) -> &'static str {
        match hook {
            TeardownHook::Port => "port hook failed",
            TeardownHook::SharedMappings => "shared-mapping hook failed",
            _ => "hook failed",
        }
    }

    fn assert_runs_once_each_in_order(ran: &[TeardownHook]) {
        for pair in ran.windows(2) {
            assert!(
                (pair[0] as u8) < (pair[1] as u8),
                "{:?} ran before {:?}, or twice",
                pair[0],
                pair[1]
            );
        }
    }

    #[cfg(not(any(
        feature = "m1-self-test",
        feature = "m2-double-fault-self-test",
        feature = "m2-timer-self-test"
    )))]
    fn rollback_path(best_effort: bool) -> TeardownPath {
        TeardownPath {
            process_ran: false,
            best_effort,
            record_missing: "rollback record missing",
            address_space_missing: "rollback address space missing",
        }
    }

    #[test]
    fn exit_teardown_runs_every_hook_once_in_order() {
        for path in [&CURRENT_TEARDOWN, &EXTERNAL_TEARDOWN] {
            let (ran, result) = hooks_run_by(path, &[]);
            assert_eq!(result, Ok(()));
            assert_eq!(ran.len(), TEARDOWN_HOOK_COUNT);
            assert_runs_once_each_in_order(&ran);
        }
        assert_eq!(
            hooks_run_by(&CURRENT_TEARDOWN, &[]).0,
            hooks_run_by(&EXTERNAL_TEARDOWN, &[]).0
        );
    }

    /// Fills the per-pid tables a host test can reach for a pid that never registered, runs
    /// every hook that releases authority (all but the thread reap and the address space, which
    /// need a dispatched process), and checks `HeldAuthority` then counts nothing. With
    /// `every_counted_table_names_the_teardown_hook_that_releases_it` in `system_init`, a
    /// table that teardown forgets fails here or does not compile there.
    #[cfg(clean_slate_system_init)]
    #[test]
    fn teardown_releases_every_counted_table() {
        use crate::service::system_init::{HeldAuthority, OutsideCapabilitySpace};
        use clean_slate_service_fixtures::STORAGE_BLOCK_DEVICE_ID;

        let pid = 0x151;
        let tables = unsafe { lifecycle_capabilities::lifecycle_capabilities_mut() };
        tables
            .lifecycle_control
            .grant_lifecycle_control_capability(pid, lifecycle_capabilities::LifecycleScope::EMPTY)
            .expect("grant lifecycle control");
        tables
            .block_device
            .grant_block_device_capability(pid, STORAGE_BLOCK_DEVICE_ID)
            .expect("grant block device");
        unsafe { endpoint_table_mut() }
            .grant_console_capability_for_pid(pid)
            .expect("grant console");
        crate::service::net_bridge::net_bridge_mut().register_service_instance(pid, pid, 1);
        assert_eq!(input::bind_consumer(HolderId(pid)), Ok(()));
        // A record another holder revoked keeps its slot, and the pid's quota charge, until
        // teardown releases it.
        let revoked = crate::capability::grant_root(
            HolderId(pid),
            clean_slate_capability::ResourceRef::object(0x151),
            clean_slate_capability::Rights::READ,
        )
        .expect("grant object");
        assert_eq!(
            unsafe { crate::capability::capability_space_mut() }.revoke(revoked),
            Ok(true)
        );

        let held = HeldAuthority::of(pid);
        assert_eq!(
            (
                held.lifecycle_control,
                held.block_device,
                held.console,
                held.outside.raw_network_link,
                held.outside.input_consumer,
                held.revoked_records,
            ),
            (1, 1, 1, 1, 1, 1),
            "{held}"
        );

        let mut allocator = test_allocator();
        let mut ctx = TeardownContext {
            process_id: pid,
            instance_generation: InstanceGeneration(1),
            address_space_root: 0x20_0000,
            allocator: &mut allocator,
        };
        let mut released = ReleasedResources::default();
        for hook in TEARDOWN_HOOK_ORDER {
            if matches!(hook, TeardownHook::ThreadReap | TeardownHook::AddressSpace) {
                continue;
            }
            assert_eq!(
                run_teardown_hook(hook, &mut ctx, &EXTERNAL_TEARDOWN, &mut released),
                Ok(()),
                "{hook:?}"
            );
        }

        let held = HeldAuthority::of(pid);
        // An unregistered pid reads as non-native; the address-space hook reaps the record.
        let expected = HeldAuthority {
            outside: OutsideCapabilitySpace {
                linux_personality: held.outside.linux_personality,
                ..OutsideCapabilitySpace::default()
            },
            ..HeldAuthority::default()
        };
        assert_eq!(held, expected, "teardown left authority behind: {held}");
        assert_eq!(remaining_owned_resource_count(pid), 0);
        assert_eq!(
            crate::capability::with_capability_space(|table| table.charged_to(HolderId(pid))),
            0,
            "teardown left slots charged to the pid's quota"
        );
    }

    #[test]
    fn exit_teardown_stops_at_the_first_failed_hook() {
        let (ran, result) = hooks_run_by(
            &CURRENT_TEARDOWN,
            &[TeardownHook::Port, TeardownHook::SharedMappings],
        );
        assert_eq!(result, Err("port hook failed"));
        assert_eq!(ran.last(), Some(&TeardownHook::Port));
        assert!(!ran.contains(&TeardownHook::RevokeHolderCapabilities));
        assert!(!ran.contains(&TeardownHook::AddressSpace));
    }

    #[cfg(not(any(
        feature = "m1-self-test",
        feature = "m2-double-fault-self-test",
        feature = "m2-timer-self-test"
    )))]
    #[test]
    fn rollback_runs_only_the_p4_hooks_once_in_order() {
        let (ran, result) = hooks_run_by(&rollback_path(false), &[]);
        assert_eq!(result, Ok(()));
        assert_runs_once_each_in_order(&ran);
        assert_eq!(
            ran,
            [
                TeardownHook::Port,
                TeardownHook::DisplayPresenter,
                TeardownHook::InputConsumer,
                TeardownHook::WorkSet,
                TeardownHook::RevokeHolderCapabilities,
                TeardownHook::LifecycleCapabilities,
                TeardownHook::SharedMappings,
                TeardownHook::AddressSpace,
            ]
        );
    }

    #[cfg(not(any(
        feature = "m1-self-test",
        feature = "m2-double-fault-self-test",
        feature = "m2-timer-self-test"
    )))]
    #[test]
    fn best_effort_rollback_runs_every_hook_and_reports_the_first_failure() {
        let (all, _) = hooks_run_by(&rollback_path(true), &[]);
        let (ran, result) = hooks_run_by(
            &rollback_path(true),
            &[TeardownHook::Port, TeardownHook::SharedMappings],
        );
        assert_eq!(result, Err("port hook failed"));
        assert_eq!(ran, all);

        let (stopped, result) = hooks_run_by(
            &rollback_path(false),
            &[TeardownHook::Port, TeardownHook::SharedMappings],
        );
        assert_eq!(result, Err("port hook failed"));
        assert_eq!(stopped, [TeardownHook::Port]);
    }

    #[test]
    fn input_consumer_hook_hands_the_seat_to_the_next_holder() {
        let exiting = HolderId(0x113);
        let next = HolderId(0x114);
        assert_eq!(input::bind_consumer(exiting), Ok(()));
        assert!(input::bind_consumer(next).is_err());

        let mut allocator = test_allocator();
        let mut ctx = TeardownContext {
            process_id: exiting.0,
            instance_generation: InstanceGeneration(1),
            address_space_root: 0x20_0000,
            allocator: &mut allocator,
        };
        // The slot functions, not `run_teardown_hook`: the port lane's hook trace requires every
        // teardown to start at the first hook.
        for _ in 0..2 {
            release_input_consumer(&mut ctx);
            assert_eq!(release_shared_mappings(&mut ctx), Ok(0));
            assert_eq!(input::consumer_bindings_for(exiting), 0);
        }
        assert_eq!(input::bind_consumer(next), Ok(()));
        assert_eq!(input::release_consumer_for_holder(next), 1);
    }

    #[test]
    fn shared_mapping_release_accounts_for_every_snapshot_row() {
        let snapshot = ResourceSnapshot {
            shared_mappings: 3,
            ..ResourceSnapshot::default()
        };
        let released = |presenter_grant_rows, shared_mappings| HolderReleaseCounts {
            presenter_grant_rows,
            shared_mappings,
            ..HolderReleaseCounts::default()
        };
        assert_eq!(released(0, 3).matches(&snapshot), Ok(()));
        assert_eq!(
            released(2, 1).matches(&snapshot),
            Ok(()),
            "presenter release unmaps its scanout grant rows before step 5"
        );
        assert!(
            released(0, 2).matches(&snapshot).is_err(),
            "a row unaccounted for"
        );
        assert!(
            released(2, 2).matches(&snapshot).is_err(),
            "a row created during teardown"
        );
    }

    /// Calls that dismantle part of a registered process. Outside the teardown
    /// block they are allowed only where no registered process is dismantled.
    const DIRECT_TEARDOWN_CALLS: [&str; 6] = [
        concat!("revoke_for_holder", "("),
        concat!("revoke_holder_tree", "("),
        concat!("revoke_holder_tree_visiting", "("),
        concat!("take_address_space", "("),
        concat!("destroy_process_address_space", "("),
        concat!("run_teardown_hooks", "("),
    ];

    /// `(file under kernel/src, enclosing function, call)`.
    const DIRECT_TEARDOWN_ALLOWLIST: &[(&str, &str, &str)] = &[
        // #599 review: the record the registry refused is handed back unregistered; its
        // address space is taken out and destroyed like a failed precondition's.
        (
            "service/spawn.rs",
            "register_spawned_process_checked",
            "take_address_space",
        ),
        // The shared teardown block and its entry points.
        (
            "process/domain.rs",
            "run_teardown_hook",
            "revoke_for_holder",
        ),
        (
            "process/domain.rs",
            "release_address_space",
            "take_address_space",
        ),
        (
            "process/domain.rs",
            "release_address_space",
            "destroy_process_address_space",
        ),
        (
            "process/domain.rs",
            "run_exit_teardown_hooks",
            "run_teardown_hooks",
        ),
        (
            "process/domain.rs",
            "rollback_registered_process",
            "run_teardown_hooks",
        ),
        ("process/domain.rs", "hooks_run_by", "run_teardown_hooks"),
        (
            "capability/mod.rs",
            "revoke_for_holder",
            "revoke_holder_tree_visiting",
        ),
        // Grant tests on bare holders that never registered a process.
        (
            "capability/mod.rs",
            "a_fork_child_is_charged_for_what_it_inherits",
            "revoke_for_holder",
        ),
        (
            "capability/mod.rs",
            "a_fork_over_the_child_quota_is_refused_and_releases_what_it_installed",
            "revoke_for_holder",
        ),
        (
            "capability/mod.rs",
            "one_holder_cannot_take_more_than_its_quota_of_the_global_table",
            "revoke_for_holder",
        ),
        (
            "capability/mod.rs",
            "a_slot_allowance_lasts_until_teardown",
            "revoke_for_holder",
        ),
        (
            "capability/mod.rs",
            "a_fork_child_does_not_inherit_its_parents_slot_allowance",
            "revoke_for_holder",
        ),
        (
            "capability/graphics.rs",
            "grants_land_on_one_holder_and_teardown_revokes_them",
            "revoke_for_holder",
        ),
        (
            "capability/console.rs",
            "the_service_grants_end_with_the_holder",
            "revoke_for_holder",
        ),
        // Address spaces built before any process record exists.
        (
            "mm/fork_clone.rs",
            "fork_child_address_space",
            "destroy_process_address_space",
        ),
        (
            "process/linux_proc/fork.rs",
            "linux_fork",
            "destroy_process_address_space",
        ),
        (
            "process/linux_image.rs",
            "discard_address_space",
            "destroy_process_address_space",
        ),
        // #297: the probe's fork child is never registered as a process.
        (
            "selftest/m9_syscall_fail_closed.rs",
            "prove_large_space_forks",
            "destroy_process_address_space",
        ),
        (
            "service/spawn.rs",
            "discard_address_space",
            "destroy_process_address_space",
        ),
        (
            "mm/address_space.rs",
            "verify_carve_out_attach_at_boot",
            "destroy_process_address_space",
        ),
        (
            "selftest/m10_nxe.rs",
            "launch_nx_fetch_probe",
            "destroy_process_address_space",
        ),
        (
            "selftest/m8_linux_hello.rs",
            "launch_native_sibling",
            "destroy_process_address_space",
        ),
        (
            "selftest/m8_linux_image.rs",
            "launch_native_sibling",
            "destroy_process_address_space",
        ),
        (
            "selftest/m9_linux_exec.rs",
            "maybe_finish",
            "destroy_process_address_space",
        ),
        (
            "selftest/m9_linux_exec.rs",
            "start_m9_linux_exec_self_test",
            "destroy_process_address_space",
        ),
        (
            "selftest/m9_low_va.rs",
            "launch_native_sibling",
            "destroy_process_address_space",
        ),
        (
            "selftest/m9_low_va.rs",
            "launch_fault_probe",
            "destroy_process_address_space",
        ),
        (
            "selftest/m9_low_va.rs",
            "maybe_finish",
            "destroy_process_address_space",
        ),
        (
            "selftest/m9_low_va.rs",
            "prove_two_low_roots",
            "destroy_process_address_space",
        ),
        (
            "selftest/m9_low_va.rs",
            "start_m9_low_va_self_test",
            "destroy_process_address_space",
        ),
        // Exec frees the image it replaced; the process stays registered.
        (
            "process/linux_exec.rs",
            "destroy_old_exec_address_space",
            "destroy_process_address_space",
        ),
        // Capability-table host tests; no process exists.
        (
            "capability/object.rs",
            "pending_bootstrap_grant_rolls_back_when_bootstrap_table_is_full",
            "revoke_for_holder",
        ),
        (
            "capability/input.rs",
            "root_grant_carries_exactly_the_requested_seat_zero_rights",
            "revoke_for_holder",
        ),
        (
            "capability/audit.rs",
            "teardown_records_how_many_capabilities_the_holder_lost",
            "revoke_for_holder",
        ),
        (
            "capability/audit.rs",
            "teardown_of_a_holder_with_nothing_records_nothing",
            "revoke_for_holder",
        ),
        // Shared-buffer host tests replay step 4 on a bare capability table.
        (
            "mm/shared_buffer/tests.rs",
            "teardown_both",
            "revoke_for_holder",
        ),
        (
            "mm/shared_buffer/tests.rs",
            "shared_buffer_owner_exit_orphans_reader_to_zero_page_and_reclaims_once",
            "revoke_for_holder",
        ),
        (
            "mm/shared_buffer/tests.rs",
            "shared_buffer_reader_exit_leaves_owner_mapping_live",
            "revoke_for_holder",
        ),
    ];

    fn is_identifier_byte(byte: u8) -> bool {
        byte.is_ascii_alphanumeric() || byte == b'_'
    }

    /// The function a `fn` item on `line` declares, if any.
    fn declared_function(line: &str) -> Option<&str> {
        let bytes = line.as_bytes();
        let mut search_from = 0;
        while let Some(offset) = line[search_from..].find("fn ") {
            let start = search_from + offset;
            search_from = start + 3;
            if start > 0 && is_identifier_byte(bytes[start - 1]) {
                continue;
            }
            let name = &line[start + 3..];
            let len = name
                .bytes()
                .take_while(|byte| is_identifier_byte(*byte))
                .count();
            if len > 0 && matches!(name.as_bytes().get(len), Some(b'(' | b'<')) {
                return Some(&name[..len]);
            }
        }
        None
    }

    /// Every `(file, enclosing function, call)` for the calls in `DIRECT_TEARDOWN_CALLS`,
    /// with the `file:line` of each.
    fn direct_teardown_calls(root: &Path) -> Vec<((String, String, String), String)> {
        let mut files = Vec::new();
        let mut directories = std::vec![root.to_path_buf()];
        while let Some(directory) = directories.pop() {
            for entry in std::fs::read_dir(&directory).expect("read kernel source directory") {
                let path = entry.expect("kernel source entry").path();
                if path.is_dir() {
                    directories.push(path);
                } else if path.extension().is_some_and(|extension| extension == "rs") {
                    files.push(path);
                }
            }
        }
        files.sort();

        let mut calls = Vec::new();
        for file in files {
            let relative = file
                .strip_prefix(root)
                .expect("source file under kernel/src")
                .to_string_lossy()
                .replace('\\', "/");
            let source = std::fs::read_to_string(&file).expect("read kernel source file");
            let mut function = String::from("<module>");
            for (index, line) in source.lines().enumerate() {
                let code = line.split("//").next().unwrap_or_default();
                if let Some(name) = declared_function(code) {
                    function = name.to_string();
                }
                for call in DIRECT_TEARDOWN_CALLS {
                    let name = &call[..call.len() - 1];
                    for (offset, _) in code.match_indices(call) {
                        let prefix = code[..offset].trim_end();
                        let starts_identifier =
                            offset == 0 || !is_identifier_byte(code.as_bytes()[offset - 1]);
                        if starts_identifier && !prefix.ends_with("fn") {
                            calls.push((
                                (relative.clone(), function.clone(), name.to_string()),
                                std::format!("{relative}:{}", index + 1),
                            ));
                        }
                    }
                }
            }
        }
        calls
    }

    #[test]
    fn only_the_teardown_block_dismantles_registered_processes() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let calls = direct_teardown_calls(&root);
        let allowed: BTreeSet<(String, String, String)> = DIRECT_TEARDOWN_ALLOWLIST
            .iter()
            .map(|(file, function, call)| {
                (file.to_string(), function.to_string(), call.to_string())
            })
            .collect();
        let found: BTreeSet<(String, String, String)> =
            calls.iter().map(|(site, _)| site.clone()).collect();

        let unexpected: Vec<String> = calls
            .iter()
            .filter(|(site, _)| !allowed.contains(site))
            .map(|((_, function, call), location)| {
                std::format!("{location}: `{call}` in `{function}`")
            })
            .collect();
        assert!(
            unexpected.is_empty(),
            "direct teardown calls outside the shared hook block:\n  {}\nDismantle a registered \
             process with `domain::rollback_registered_process` or a teardown path. Only a path \
             that never registered a process may call these directly; name it in \
             DIRECT_TEARDOWN_ALLOWLIST.",
            unexpected.join("\n  ")
        );
        let stale: Vec<String> = allowed
            .difference(&found)
            .map(|(file, function, call)| std::format!("{file}: `{call}` in `{function}`"))
            .collect();
        assert!(
            stale.is_empty(),
            "DIRECT_TEARDOWN_ALLOWLIST names calls that no longer exist:\n  {}",
            stale.join("\n  ")
        );
    }
}
