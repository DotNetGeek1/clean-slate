//! Capability-gated lifecycle control dispatch and service registry.

use crate::diagnostics::log::kernel_log_fmt;
use crate::mm::frame_allocator::PageAllocator;
use crate::process::domain::teardown_process_by_id;
use crate::process::process_registry_mut;
use crate::sched::work_set::{self, WorkSetBinding};
use crate::service::capability::{lifecycle_capabilities_mut, BlockDeviceCapabilityError};
use crate::service::capability::{LifecycleControlCapabilityError, LifecycleScope};
use crate::service::grants::{apply_instance_grants, GraphicsRole, InstanceGrantAuthority};
use crate::service::lifecycle_wait::wake_lifecycle_waiters;
use crate::service::spawn::{launch_builtin_service, LaunchContext};
use crate::sync::global_cell::GlobalCell;
use crate::sync::held::HeldCount;
use clean_slate_native_abi::service_health::{encode_event_status, HEALTH_STATUS_UNHEALTHY};
use clean_slate_native_abi::service_stop::{
    stop_deadline_after, SERVICE_STOP_GRACE_NS, STOP_EXIT_STATUS_DEADLINE,
};
#[cfg(clean_slate_desktop)]
use clean_slate_service_fixtures::manifest::graphics_port_row;
use clean_slate_service_fixtures::manifest::{
    find_service, Grant, ServiceSpec, Start, SYSTEM_DESKTOP_MANIFEST, SYSTEM_MANIFEST,
    SYSTEM_TERMINAL_DESKTOP_MANIFEST,
};
use clean_slate_service_fixtures::{
    NETWORK_DEVICE_ID, NETWORK_SERVICE_ID, STORAGE_BLOCK_DEVICE_ID,
};
use clean_slate_service_lifecycle::apply_transition;
use clean_slate_service_lifecycle::ControlRequest;
use clean_slate_service_lifecycle::ControlRequestKind;
use clean_slate_service_lifecycle::DecodeError;
use clean_slate_service_lifecycle::DomainId;
use clean_slate_service_lifecycle::InstanceGeneration;
use clean_slate_service_lifecycle::LifecycleEvent;
use clean_slate_service_lifecycle::LifecycleEventKind;
use clean_slate_service_lifecycle::LifecycleMessage;
use clean_slate_service_lifecycle::ProcessId;
use clean_slate_service_lifecycle::ServiceId;
use clean_slate_service_lifecycle::ServiceInstanceId;
use clean_slate_service_lifecycle::ServiceLifecycleState;
use clean_slate_service_lifecycle::TransitionError;
use clean_slate_service_lifecycle::TransitionInput;

use crate::limits::SERVICE_REGISTRY_CAPACITY;

/// The exit code a native exit trap carries: the low 32 bits of `rdi`, as the runtime's
/// `process::exit_with` puts a `u32` there. Native spawn reports a child's code (#389) and the
/// lifecycle controller judges a one-shot row's exit (#568) through this one reading.
pub(crate) const fn exit_code_of(rdi: u64) -> u32 {
    rdi as u32
}

const SERVICE_PENDING_EVENTS: usize = 16;
const SERVICE_TERMINATE_STATUS: u64 = 0;

// Init declares every system service, so the registry must hold the whole manifest.
const _: () = assert!(SYSTEM_MANIFEST.len() <= SERVICE_REGISTRY_CAPACITY);
const _: () = assert!(SYSTEM_DESKTOP_MANIFEST.len() <= SERVICE_REGISTRY_CAPACITY);
const _: () = assert!(SYSTEM_TERMINAL_DESKTOP_MANIFEST.len() <= SERVICE_REGISTRY_CAPACITY);
#[cfg(feature = "linux-personality")]
const _: () = assert!(
    clean_slate_service_fixtures::manifest::BUSYBOX_TERMINAL_DESKTOP_MANIFEST.len()
        <= SERVICE_REGISTRY_CAPACITY
);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LiveServiceInstance {
    pid: u64,
    tid: u64,
    domain_id: u64,
    generation: InstanceGeneration,
    scheduler_slot: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ServiceRecord {
    service: ServiceId,
    state: ServiceLifecycleState,
    authoritative_generation: InstanceGeneration,
    live: Option<LiveServiceInstance>,
}

impl ServiceRecord {
    const fn empty() -> Self {
        Self {
            service: ServiceId(0),
            state: ServiceLifecycleState::Declared,
            authoritative_generation: InstanceGeneration(0),
            live: None,
        }
    }
}

/// #373: one instance's stop state, kept beside its service record. It belongs to the instance
/// `pid` names, so an entry left from an earlier instance is never read for a later one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StopNotice {
    pid: u64,
    /// When the kernel terminates the instance; `None` until a stop is asked for.
    deadline_ns: Option<u64>,
    /// The work-set bit the instance bound with `SERVICE_STOP` `BIND_WAKE`.
    wake: Option<(WorkSetBinding, u32)>,
}

impl StopNotice {
    const NONE: Self = Self {
        pid: 0,
        deadline_ns: None,
        wake: None,
    };
}

/// Why a `SERVICE_STOP` call was refused. A refusal changes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StopNoticeRefusal {
    /// The caller is not the live instance of a declared service.
    NotAServiceInstance,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LifecycleControlError {
    Unauthorized,
    StaleHandle,
    InvalidHandle,
    InvalidMessage(DecodeError),
    InvalidTransition(TransitionError),
    UnknownService,
    ServiceAlreadyLive,
    ServiceNotLive,
    StaleInstance(ServiceInstanceId),
    SpawnFailed(&'static str),
    TeardownFailed(&'static str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LifecycleControlResult {
    pub(crate) event: Option<LifecycleEvent>,
}

/// Why a `SERVICE_READY` report was refused. A refusal changes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ServiceReadyRefusal {
    /// The caller is not the live instance of a declared service.
    NotAServiceInstance,
    /// The caller's instance is no longer starting.
    NotStarting,
}

/// Why a `SERVICE_HEALTH` report was refused. A refusal changes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ServiceHealthRefusal {
    /// The caller is not the live instance of a declared service.
    NotAServiceInstance,
    /// The caller's instance is not running.
    NotRunning,
}

pub(crate) struct ServiceLifecycleController {
    services: [ServiceRecord; SERVICE_REGISTRY_CAPACITY],
    pending: [Option<LifecycleEvent>; SERVICE_PENDING_EVENTS],
    pending_count: usize,
    /// One `SERVICE_READY` message per service, indexed like `services` and kept out of
    /// `pending` so an accepted report never depends on queue space. A newer instance's
    /// report replaces an older one still unpolled.
    ready_pending: [Option<LifecycleEvent>; SERVICE_REGISTRY_CAPACITY],
    /// #376: the latest `SERVICE_HEALTH` message per service, indexed like `services` and kept
    /// out of `pending` like the ready messages. A newer report replaces one still unpolled.
    /// `status_code` holds the bare status until the poll packs the report's age in.
    health_pending: [Option<LifecycleEvent>; SERVICE_REGISTRY_CAPACITY],
    /// When each held health report was made, monotonic ns (0 without a clock).
    health_reported_ns: [u64; SERVICE_REGISTRY_CAPACITY],
    /// #373 stop notices, indexed like `services`.
    stops: [StopNotice; SERVICE_REGISTRY_CAPACITY],
    next_scheduler_slot: usize,
    kernel_root_frame: u64,
    /// Rows that decide each started service's bootstrap mode and launch grants.
    manifest: &'static [ServiceSpec],
    /// Handle a restarted scenario instance resumes from; init will own this state (#218 S3).
    scenario_previous_handle: u64,
    /// #406: whether init has begun a system stop. Set by init's first `Stop` request: init
    /// sends `Stop` only in a system stop (anything else it ends with `Terminate`), and a system
    /// stop is for good (#373), so nothing clears it before the next boot.
    system_stopping: bool,
}

impl ServiceLifecycleController {
    const fn new() -> Self {
        Self {
            services: [ServiceRecord::empty(); SERVICE_REGISTRY_CAPACITY],
            pending: [None; SERVICE_PENDING_EVENTS],
            pending_count: 0,
            ready_pending: [None; SERVICE_REGISTRY_CAPACITY],
            health_pending: [None; SERVICE_REGISTRY_CAPACITY],
            health_reported_ns: [0; SERVICE_REGISTRY_CAPACITY],
            stops: [StopNotice::NONE; SERVICE_REGISTRY_CAPACITY],
            next_scheduler_slot: 0,
            kernel_root_frame: 0,
            manifest: SYSTEM_MANIFEST,
            scenario_previous_handle: 0,
            system_stopping: false,
        }
    }

    pub(crate) fn clear(&mut self) {
        self.manifest = SYSTEM_MANIFEST;
        self.scenario_previous_handle = 0;
        unsafe { lifecycle_capabilities_mut() }.clear();
        self.services = [ServiceRecord::empty(); SERVICE_REGISTRY_CAPACITY];
        self.pending = [None; SERVICE_PENDING_EVENTS];
        self.pending_count = 0;
        self.ready_pending = [None; SERVICE_REGISTRY_CAPACITY];
        self.health_pending = [None; SERVICE_REGISTRY_CAPACITY];
        self.health_reported_ns = [0; SERVICE_REGISTRY_CAPACITY];
        self.stops = [StopNotice::NONE; SERVICE_REGISTRY_CAPACITY];
        self.next_scheduler_slot = 0;
        self.system_stopping = false;
    }

    /// First scheduler slot a later service launch may take. Recovery occupies
    /// slots 0 and 1 itself and sets this to 2 after [`Self::clear`].
    #[cfg(feature = "m4-recovery-self-test")]
    pub(crate) fn set_scheduler_slot_start(&mut self, slot: usize) {
        self.next_scheduler_slot = slot;
    }

    /// Queues `event` and wakes the lifecycle waiters. It and [`Self::push_terminal_pending`]
    /// count themselves in [`HELD`] (#576) for the wake, the only call out of the controller the
    /// `notify_*` methods make that can reach code taking the controller.
    #[allow(dead_code)]
    fn push_pending(&mut self, event: LifecycleEvent) -> Result<(), LifecycleControlError> {
        let _held = HELD.enter();
        if self.pending_count >= SERVICE_PENDING_EVENTS {
            return Err(Self::event_queue_full_error());
        }
        let slot = self
            .pending
            .iter_mut()
            .find(|entry| entry.is_none())
            .ok_or(Self::event_queue_full_error())?;
        *slot = Some(event);
        self.pending_count += 1;
        wake_lifecycle_waiters();
        Ok(())
    }

    fn push_terminal_pending(
        &mut self,
        event: LifecycleEvent,
    ) -> Result<(), LifecycleControlError> {
        let _held = HELD.enter();
        debug_assert!(matches!(
            event.kind,
            LifecycleEventKind::Faulted | LifecycleEventKind::Exited
        ));
        if self.push_pending(event).is_ok() {
            return Ok(());
        }
        for pending in &mut self.pending {
            let Some(queued) = *pending else {
                continue;
            };
            if queued.instance.service == event.instance.service
                || !matches!(
                    queued.kind,
                    LifecycleEventKind::Faulted | LifecycleEventKind::Exited
                )
            {
                *pending = Some(event);
                wake_lifecycle_waiters();
                return Ok(());
            }
        }
        if let Some(slot) = self.pending.iter_mut().find(|entry| entry.is_none()) {
            *slot = Some(event);
            self.pending_count = self.pending_count.saturating_add(1);
            wake_lifecycle_waiters();
            return Ok(());
        }
        if let Some(slot) = self.pending.first_mut() {
            *slot = Some(event);
            self.pending_count = SERVICE_PENDING_EVENTS;
            wake_lifecycle_waiters();
            return Ok(());
        }
        Ok(())
    }

    const fn event_queue_full_error() -> LifecycleControlError {
        LifecycleControlError::InvalidMessage(
            clean_slate_service_lifecycle::DecodeError::BufferTooShort {
                actual: 0,
                required: 1,
            },
        )
    }

    #[allow(dead_code)]
    pub(crate) fn replay_pending_lifecycle_event(
        &mut self,
        event: LifecycleEvent,
    ) -> Result<(), LifecycleControlError> {
        self.push_pending(event)
    }

    /// The next message for `service`: its queued event, its ready message or its health
    /// message, whichever names the oldest instance. For the same instance the ready message
    /// goes first and the health message second: an instance reports ready before it may report
    /// health (only a running instance may), and both before it can exit or fault.
    pub(crate) fn poll_pending_event(
        &mut self,
        service: ServiceId,
    ) -> Result<Option<LifecycleEvent>, LifecycleControlError> {
        let queued = self
            .pending
            .iter()
            .position(|entry| entry.is_some_and(|event| event.instance.service == service));
        let index = self.service_index(service);
        let generation_of =
            |entry: Option<LifecycleEvent>| entry.map(|event| event.instance.generation);
        // Lower sorts first: (generation, rank).
        let mut candidates = [
            index
                .and_then(|index| generation_of(self.ready_pending[index]))
                .map(|generation| (generation, 0u8)),
            index
                .and_then(|index| generation_of(self.health_pending[index]))
                .map(|generation| (generation, 1u8)),
            queued
                .and_then(|queued| generation_of(self.pending[queued]))
                .map(|generation| (generation, 2u8)),
        ];
        candidates.sort_unstable_by(|a, b| match (a, b) {
            (Some(a), Some(b)) => a.cmp(b),
            (Some(_), None) => core::cmp::Ordering::Less,
            (None, Some(_)) => core::cmp::Ordering::Greater,
            (None, None) => core::cmp::Ordering::Equal,
        });
        match (candidates[0].map(|(_, rank)| rank), index, queued) {
            (Some(0), Some(index), _) => Ok(self.ready_pending[index].take()),
            (Some(1), Some(index), _) => {
                let now_ns = crate::time::tsc_hz().map(|_| crate::time::monotonic_ns());
                Ok(self.take_health_report(index, now_ns))
            }
            (Some(2), _, Some(queued)) => {
                self.pending_count = self.pending_count.saturating_sub(1);
                Ok(self.pending[queued].take())
            }
            _ => Ok(None),
        }
    }

    /// Not counted in [`HELD`] (#576): it calls out of the controller only to the M4 recovery
    /// self-test's observer, which reads and writes that self-test's own state and never the
    /// controller.
    pub(crate) fn poll_pending_event_authorized(
        &mut self,
        supervisor_pid: u64,
        capability_handle: u64,
        service: ServiceId,
    ) -> Result<Option<LifecycleEvent>, LifecycleControlError> {
        self.authorize_lifecycle_control(supervisor_pid, capability_handle, Some(service))?;
        let event = self.poll_pending_event(service)?;
        #[cfg(feature = "m4-recovery-self-test")]
        if let Some(event) = event {
            crate::selftest::m4_recovery::observe_recovery_lifecycle_delivery(
                supervisor_pid,
                event,
            );
        }
        Ok(event)
    }

    /// The service of some pending message within the capability's scope, left queued for
    /// [`Self::poll_pending_event`]. Messages for services outside the scope are not seen.
    pub(crate) fn pending_service_authorized(
        &self,
        supervisor_pid: u64,
        capability_handle: u64,
    ) -> Result<Option<ServiceId>, LifecycleControlError> {
        let scope = self.authorize_lifecycle_control(supervisor_pid, capability_handle, None)?;
        Ok(self
            .pending
            .iter()
            .chain(self.ready_pending.iter())
            .copied()
            .chain(self.health_pending.iter().map(|entry| {
                // Only an unhealthy report makes init wake; the rest wait for its next wake.
                entry.filter(|event| u64::from(event.status_code) == HEALTH_STATUS_UNHEALTHY)
            }))
            .flatten()
            .map(|event| event.instance.service)
            .find(|service| service.0 != 0 && scope.covers(*service)))
    }

    /// `SERVICE_READY` from `pid`. Accepted only from the live instance of a declared service
    /// that is still starting: the service moves to running, its ready message is stored and lifecycle waiters are woken.
    /// A refusal (no live instance, as with init's own probe, or an instance that has left
    /// starting) changes nothing and wakes nobody.
    pub(crate) fn report_ready_from_pid(
        &mut self,
        pid: u64,
    ) -> Result<ServiceInstanceId, ServiceReadyRefusal> {
        let _held = HELD.enter();
        let service_index = self
            .services
            .iter()
            .position(|entry| {
                entry.service.0 != 0 && entry.live.is_some_and(|live| live.pid == pid)
            })
            .ok_or(ServiceReadyRefusal::NotAServiceInstance)?;
        let record = self.services[service_index];
        let live = record
            .live
            .ok_or(ServiceReadyRefusal::NotAServiceInstance)?;
        if record.state != ServiceLifecycleState::Starting {
            return Err(ServiceReadyRefusal::NotStarting);
        }
        let instance = ServiceInstanceId::new(
            record.service,
            live.generation,
            ProcessId(live.pid),
            DomainId(live.domain_id),
        );
        let (next_state, _) = apply_transition(
            record.state,
            record.authoritative_generation,
            TransitionInput::Event(LifecycleEventKind::Ready),
            Some(instance),
        )
        .map_err(|_| ServiceReadyRefusal::NotStarting)?;
        self.services[service_index].state = next_state;
        self.ready_pending[service_index] =
            Some(LifecycleEvent::new(instance, LifecycleEventKind::Ready));
        wake_lifecycle_waiters();
        Ok(instance)
    }

    /// #376 `SERVICE_HEALTH` from `pid`: the live instance it is, when that instance may report.
    /// Only a running instance may; the check changes nothing.
    pub(crate) fn health_report_instance(
        &self,
        pid: u64,
    ) -> Result<ServiceInstanceId, ServiceHealthRefusal> {
        let index = self
            .live_index_for_pid(pid)
            .ok_or(ServiceHealthRefusal::NotAServiceInstance)?;
        let record = self.services[index];
        let live = record
            .live
            .ok_or(ServiceHealthRefusal::NotAServiceInstance)?;
        if record.state != ServiceLifecycleState::Running {
            return Err(ServiceHealthRefusal::NotRunning);
        }
        Ok(ServiceInstanceId::new(
            record.service,
            live.generation,
            ProcessId(live.pid),
            DomainId(live.domain_id),
        ))
    }

    /// Stores `instance`'s health report, made at `now_ns`, replacing any still unpolled.
    /// Only an unhealthy report wakes lifecycle waiters (see `native_abi::service_health`).
    /// `instance` comes from [`Self::health_report_instance`].
    pub(crate) fn store_health_report(
        &mut self,
        instance: ServiceInstanceId,
        status: u64,
        now_ns: u64,
    ) {
        let _held = HELD.enter();
        let Some(index) = self.service_index(instance.service) else {
            return;
        };
        let mut event = LifecycleEvent::new(instance, LifecycleEventKind::HealthReported);
        event.status_code = status as u32;
        self.health_pending[index] = Some(event);
        self.health_reported_ns[index] = now_ns;
        if status == HEALTH_STATUS_UNHEALTHY {
            wake_lifecycle_waiters();
        }
    }

    /// Takes `services[index]`'s held report with its age at `now_ns` packed in.
    fn take_health_report(&mut self, index: usize, now_ns: Option<u64>) -> Option<LifecycleEvent> {
        let mut event = self.health_pending[index].take()?;
        let age_ns = now_ns.map_or(0, |now| now.saturating_sub(self.health_reported_ns[index]));
        event.status_code = encode_event_status(u64::from(event.status_code), age_ns / 1_000_000);
        Some(event)
    }

    #[allow(dead_code)]
    pub(crate) fn notify_instance_ready(
        &mut self,
        service_id: ServiceId,
    ) -> Result<(), LifecycleControlError> {
        let service_index = self
            .service_index(service_id)
            .ok_or(LifecycleControlError::UnknownService)?;
        let record = self.services[service_index];
        let live = record.live.ok_or(LifecycleControlError::ServiceNotLive)?;
        let instance = ServiceInstanceId::new(
            service_id,
            live.generation,
            ProcessId(live.pid),
            DomainId(live.domain_id),
        );
        let (next_state, _) = apply_transition(
            record.state,
            record.authoritative_generation,
            TransitionInput::Event(LifecycleEventKind::Ready),
            Some(instance),
        )
        .map_err(LifecycleControlError::InvalidTransition)?;
        self.push_pending(LifecycleEvent::new(instance, LifecycleEventKind::Ready))?;
        self.services[service_index].state = next_state;
        Ok(())
    }

    #[allow(dead_code)]
    pub(crate) fn notify_instance_faulted(
        &mut self,
        service_id: ServiceId,
        pid: u64,
    ) -> Result<LifecycleEvent, LifecycleControlError> {
        self.notify_instance_faulted_with_status(service_id, pid, 0)
    }

    pub(crate) fn notify_faulted_live_process(
        &mut self,
        pid: u64,
        status_code: u32,
    ) -> Result<Option<LifecycleEvent>, LifecycleControlError> {
        let Some(service_index) = self
            .services
            .iter()
            .position(|entry| entry.live.is_some_and(|live| live.pid == pid))
        else {
            return Ok(None);
        };
        let service_id = self.services[service_index].service;
        let event = self.notify_instance_faulted_with_status(service_id, pid, status_code)?;
        Ok(Some(event))
    }

    #[cfg(any(
        feature = "m5-storage-self-test",
        feature = "m5-persistence-self-test",
        feature = "m5-crash-early-self-test",
        feature = "m5-crash-late-self-test",
        feature = "m5-crash-recovery-self-test",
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
        feature = "m10-clock-self-test",
        feature = "m7-net-service-self-test",
        feature = "m8-linux-hello",
        clean_slate_system_init
    ))]
    pub(crate) fn notify_exited_live_process(
        &mut self,
        pid: u64,
    ) -> Result<Option<LifecycleEvent>, LifecycleControlError> {
        let Some(service_index) = self
            .services
            .iter()
            .position(|entry| entry.live.is_some_and(|live| live.pid == pid))
        else {
            return Ok(None);
        };
        let record = self.services[service_index];
        let live = record.live.ok_or(LifecycleControlError::ServiceNotLive)?;
        let instance = ServiceInstanceId::new(
            record.service,
            live.generation,
            ProcessId(live.pid),
            DomainId(live.domain_id),
        );
        let (next_state, _) = apply_transition(
            record.state,
            record.authoritative_generation,
            TransitionInput::Event(LifecycleEventKind::Exited),
            Some(instance),
        )
        .map_err(LifecycleControlError::InvalidTransition)?;
        let event = LifecycleEvent::new(instance, LifecycleEventKind::Exited);
        self.push_terminal_pending(event)?;
        self.services[service_index].state = next_state;
        self.services[service_index].live = None;
        Ok(Some(event))
    }

    pub(crate) fn configure_launch_context(&mut self, kernel_root_frame: u64) {
        self.kernel_root_frame = kernel_root_frame;
    }

    pub(crate) fn declare_service(&mut self, service: ServiceId) -> Result<(), &'static str> {
        if self.find_service(service).is_some() {
            return Err("service was already declared");
        }
        let slot = self
            .services
            .iter_mut()
            .find(|entry| entry.service.0 == 0)
            .ok_or("service registry capacity exceeded")?;
        *slot = ServiceRecord {
            service,
            state: ServiceLifecycleState::Declared,
            authoritative_generation: InstanceGeneration(0),
            live: None,
        };
        kernel_log_fmt(format_args!("[SVC ] declared service={}\n", service.0));
        Ok(())
    }

    /// Grants `holder_pid` lifecycle control of `services` and of no other service.
    pub(crate) fn grant_lifecycle_control_capability<'a>(
        &mut self,
        holder_pid: u64,
        services: impl IntoIterator<Item = &'a ServiceId>,
    ) -> Result<u64, &'static str> {
        let scope = LifecycleScope::of(services)?;
        unsafe { lifecycle_capabilities_mut() }
            .lifecycle_control
            .grant_lifecycle_control_capability(holder_pid, scope)
    }

    /// A capability of another kind for the lifecycle-wait refusal check.
    #[cfg(feature = "m4-service-lifecycle-self-test")]
    pub(crate) fn grant_block_device_capability_for_self_test(
        &mut self,
        holder_pid: u64,
    ) -> Result<u64, &'static str> {
        unsafe { lifecycle_capabilities_mut() }
            .block_device
            .grant_block_device_capability(holder_pid, STORAGE_BLOCK_DEVICE_ID)
    }

    pub(crate) fn acquire_block_device_capability(
        &self,
        holder_pid: u64,
        device_id: u64,
    ) -> Result<u64, LifecycleControlError> {
        unsafe { lifecycle_capabilities_mut() }
            .block_device
            .block_device_handle_for(holder_pid, device_id)
            .map_err(|error| match error {
                BlockDeviceCapabilityError::Unauthorized => LifecycleControlError::Unauthorized,
                BlockDeviceCapabilityError::InvalidHandle => LifecycleControlError::InvalidHandle,
                BlockDeviceCapabilityError::StaleHandle => LifecycleControlError::StaleHandle,
                BlockDeviceCapabilityError::WrongDevice => LifecycleControlError::InvalidHandle,
            })
    }

    pub(crate) fn authorize_block_device_request(
        &self,
        holder_pid: u64,
        capability_handle: u64,
        device_id: u64,
    ) -> Result<(), LifecycleControlError> {
        unsafe { lifecycle_capabilities_mut() }
            .block_device
            .authorize_block_device_access(holder_pid, capability_handle, device_id)
            .map_err(|error| match error {
                BlockDeviceCapabilityError::Unauthorized => LifecycleControlError::Unauthorized,
                BlockDeviceCapabilityError::StaleHandle => LifecycleControlError::StaleHandle,
                BlockDeviceCapabilityError::InvalidHandle
                | BlockDeviceCapabilityError::WrongDevice => LifecycleControlError::InvalidHandle,
            })
    }

    #[allow(dead_code)]
    pub(crate) fn authoritative_generation(
        &self,
        service: ServiceId,
    ) -> Option<InstanceGeneration> {
        self.find_service(service)
            .map(|record| record.authoritative_generation)
    }

    /// The rows of this boot's manifest (#582: what init's launch refusal reports name).
    pub(crate) fn manifest(&self) -> &'static [ServiceSpec] {
        self.manifest
    }

    /// Whether init has begun a system stop (#582: a launch refused for that reason is
    /// recorded only while this holds).
    pub(crate) fn system_stopping(&self) -> bool {
        self.system_stopping
    }

    #[allow(dead_code)]
    pub(crate) fn live_pid(&self, service: ServiceId) -> Option<u64> {
        self.find_service(service)
            .and_then(|record| record.live.map(|live| live.pid))
    }

    /// The row whose live instance is `pid`, with that row's grants (#389: what a spawn caller
    /// holds).
    #[cfg(clean_slate_native_spawn)]
    pub(crate) fn row_for_live_pid(&self, pid: u64) -> Option<(ServiceId, &'static [Grant])> {
        self.services.iter().find_map(|entry| {
            (entry.service.0 != 0 && entry.live.is_some_and(|live| live.pid == pid)).then(|| {
                (
                    entry.service,
                    clean_slate_service_fixtures::manifest::grants_for(
                        self.manifest,
                        entry.service,
                    ),
                )
            })
        })
    }

    /// #389: the instance grants a spawned child was given, attributed to `app`, the row the
    /// child counts as (its network client grant falls under that row's per-app policy). The
    /// caller tears the child down when this fails.
    #[cfg(clean_slate_native_spawn)]
    pub(crate) fn apply_child_grants(
        &mut self,
        pid: u64,
        app: u64,
        grants: &[Grant],
    ) -> Result<(), &'static str> {
        let _held = HELD.enter();
        let service_id = ServiceId(u32::try_from(app).map_err(|_| "child app row out of range")?);
        let generation = crate::process::live_instance_generation(pid)
            .ok_or("spawned child has no instance generation")?;
        #[cfg(clean_slate_desktop)]
        let live_graphics_port = self.live_graphics_port();
        #[cfg(clean_slate_desktop)]
        let live_console_port = self.live_console_port();
        let mut authority = KernelInstanceGrants {
            service_id,
            live_network_generation: self.live_network_generation(),
            #[cfg(clean_slate_desktop)]
            live_graphics_port,
            #[cfg(clean_slate_desktop)]
            live_console_port,
        };
        apply_instance_grants(grants, pid, generation, &mut authority)
            .map_err(|failure| failure.message)
    }

    /// The generation of the network instance that is live now, if one is: `None` before the
    /// first start and between an instance's death and its replacement. The `NetworkClient` and
    /// `NativeNetworkClient` grants (#353) and the launch audit use it; the methods that launch
    /// read it from `self` and pass it down, since nothing they reach may take the controller
    /// again (#521).
    fn live_network_generation(&self) -> Option<InstanceGeneration> {
        self.live_service_instance_id(NETWORK_SERVICE_ID)
            .map(|instance| instance.generation)
    }

    /// The manifest row whose live instance is `pid` (#379: the resource snapshot's names).
    pub(crate) fn live_row_for_pid(&self, pid: u64) -> Option<&'static ServiceSpec> {
        let record = self
            .services
            .iter()
            .find(|entry| entry.service.0 != 0 && entry.live.is_some_and(|live| live.pid == pid))?;
        find_service(self.manifest, record.service)
    }

    #[cfg(feature = "m8-linux-hello")]
    pub(crate) fn live_service_id_for_pid(&self, pid: u64) -> Option<ServiceId> {
        self.services.iter().find_map(|entry| {
            if entry.service.0 != 0 && entry.live.is_some_and(|live| live.pid == pid) {
                Some(entry.service)
            } else {
                None
            }
        })
    }

    #[cfg(any(test, feature = "m7-net-caps-self-test"))]
    #[cfg_attr(not(clean_slate_native_spawn), allow(dead_code))]
    pub(crate) fn test_advance_authoritative_generation(
        &mut self,
        service: ServiceId,
    ) -> Result<InstanceGeneration, &'static str> {
        let index = self
            .service_index(service)
            .ok_or("unknown service for generation bump")?;
        let next = InstanceGeneration(self.services[index].authoritative_generation.0 + 1);
        self.services[index].authoritative_generation = next;
        Ok(next)
    }

    #[allow(dead_code)]
    pub(crate) fn live_service_instance_id(&self, service: ServiceId) -> Option<ServiceInstanceId> {
        let record = self.find_service(service)?;
        let live = record.live?;
        Some(ServiceInstanceId::new(
            service,
            record.authoritative_generation,
            ProcessId(live.pid),
            DomainId(live.domain_id),
        ))
    }

    /// Whether init declared `service` in this boot's manifest.
    #[cfg(feature = "system-test-hooks")]
    pub(crate) fn is_declared(&self, service: ServiceId) -> bool {
        self.find_service(service).is_some()
    }

    /// `service`'s lifecycle state as the kernel records it, `None` if init did not declare it
    /// (#619: the boot settle gate reads every at-boot row).
    #[cfg(feature = "system-test-hooks")]
    pub(crate) fn service_state(&self, service: ServiceId) -> Option<ServiceLifecycleState> {
        self.find_service(service).map(|record| record.state)
    }

    fn find_service(&self, service: ServiceId) -> Option<&ServiceRecord> {
        self.services
            .iter()
            .find(|entry| entry.service == service && entry.service.0 != 0)
    }

    pub(crate) fn allocate_scheduler_slot(&mut self) -> Result<usize, &'static str> {
        let scheduler = unsafe { crate::sched::scheduler_mut() };
        let slot = scheduler
            .first_empty_slot_from(self.next_scheduler_slot)
            .ok_or("thread slot exceeded fixed scheduler capacity")?;
        self.next_scheduler_slot = (slot + 1) % scheduler.thread_capacity();
        Ok(slot)
    }

    /// Every service thread runs on its own scheduler slot's task stack: dispatch loads
    /// `Thread::kernel_stack_top` into the TSS and SYSCALL stack on each switch, and
    /// `Scheduler::configure_thread` rejects a user thread bound to any other stack.
    pub(crate) fn resolve_kernel_stack_top(
        scheduler_slot: usize,
    ) -> Result<u64, LifecycleControlError> {
        use crate::arch::x86_64::context_switch::task_stack_top;
        use crate::sched::task_stacks_mut;
        let stacks = unsafe { task_stacks_mut() };
        if scheduler_slot >= stacks.len() {
            return Err(LifecycleControlError::SpawnFailed(
                "service scheduler slot exceeds task stack table",
            ));
        }
        Ok(task_stack_top(&stacks[scheduler_slot]))
    }

    fn service_index(&self, service_id: ServiceId) -> Option<usize> {
        self.services
            .iter()
            .position(|entry| entry.service == service_id && entry.service.0 != 0)
    }

    fn start_service(
        &mut self,
        allocator: &mut PageAllocator,
        service_id: ServiceId,
        generation: InstanceGeneration,
    ) -> Result<LifecycleControlResult, LifecycleControlError> {
        let _held = HELD.enter();
        let service_index = self
            .service_index(service_id)
            .ok_or(LifecycleControlError::UnknownService)?;
        if self.services[service_index].live.is_some() {
            return Err(LifecycleControlError::ServiceAlreadyLive);
        }
        if self.kernel_root_frame == 0 {
            return Err(LifecycleControlError::SpawnFailed(
                "service launch context was not configured",
            ));
        }
        let scheduler_slot = self
            .allocate_scheduler_slot()
            .map_err(LifecycleControlError::SpawnFailed)?;
        let kernel_stack_top = Self::resolve_kernel_stack_top(scheduler_slot)?;
        let context = self.launch_context(service_id, generation);
        let grants = context.grants();
        #[cfg(not(feature = "m4-recovery-self-test"))]
        if service_id.0 == 0x0000_4100 {
            return Err(LifecycleControlError::SpawnFailed(
                "crash service launch requires m4-recovery-self-test",
            ));
        }
        let spawned = launch_or_release(allocator, self.kernel_root_frame, |allocator| {
            #[cfg(feature = "m4-recovery-self-test")]
            if service_id.0 == 0x0000_4100 {
                return super::recovery_launch::spawn_crash_service(
                    allocator,
                    kernel_stack_top,
                    scheduler_slot,
                    service_id,
                    generation,
                );
            }
            launch_builtin_service(
                allocator,
                kernel_stack_top,
                scheduler_slot,
                service_id,
                context,
            )
            .inspect_err(|message| {
                #[cfg(feature = "m8-linux-hello")]
                if service_id == crate::service::linux_launch::LINUX_HELLO_SERVICE_ID {
                    // `launch_linux_hello` already logged `[LNX ] load failed: â€¦`.
                    return;
                }
                kernel_log_fmt(format_args!(
                    "[SVC ] builtin service spawn failed service={} slot={} err={message}\n",
                    service_id.0, scheduler_slot
                ));
            })
        })?;
        let instance = ServiceInstanceId::new(
            service_id,
            generation,
            ProcessId(spawned.pid),
            DomainId(spawned.domain_id),
        );
        // #504: the instance's records, and its descendants', count against its row's
        // audit budget; registered before its grants are recorded.
        crate::capability::audit::register_row_instance(spawned.pid, u64::from(service_id.0));
        let kernel_root_frame = self.kernel_root_frame;
        if let Some(allowance) = context.spec.and_then(|spec| spec.slot_allowance) {
            let holder = clean_slate_capability::HolderId(spawned.pid);
            if crate::capability::set_slot_allowance(holder, allowance).is_err() {
                kernel_log_fmt(format_args!(
                    "[FAIL] service={} pid={} slot allowance={allowance} refused\n",
                    service_id.0, spawned.pid
                ));
                teardown_process_by_id(
                    allocator,
                    kernel_root_frame,
                    spawned.pid,
                    SERVICE_TERMINATE_STATUS,
                    false,
                )
                .map_err(LifecycleControlError::SpawnFailed)?;
                return Err(LifecycleControlError::SpawnFailed(
                    "service slot allowance refused",
                ));
            }
        }
        let memory_pages = context.spec.map_or(0, |spec| spec.memory_pages);
        if memory_pages != 0 {
            // The record is keyed by the process's own instance generation, which syscall 23
            // and teardown look up; the service generation above is a different counter.
            let budget = crate::process::live_instance_generation(spawned.pid)
                .ok_or("native memory budget: process has no instance generation")
                .and_then(|process_generation| {
                    crate::process::native_mem::set_budget(
                        spawned.pid,
                        process_generation,
                        memory_pages,
                    )
                });
            if let Err(message) = budget {
                kernel_log_fmt(format_args!(
                    "[FAIL] service={} pid={} memory budget={memory_pages} refused\n",
                    service_id.0, spawned.pid
                ));
                teardown_process_by_id(
                    allocator,
                    kernel_root_frame,
                    spawned.pid,
                    SERVICE_TERMINATE_STATUS,
                    false,
                )
                .map_err(LifecycleControlError::SpawnFailed)?;
                return Err(LifecycleControlError::SpawnFailed(message));
            }
        }
        self.apply_instance_grants_with_rollback(
            spawned.pid,
            service_id,
            grants,
            generation,
            |pid| {
                teardown_process_by_id(
                    allocator,
                    kernel_root_frame,
                    pid,
                    SERVICE_TERMINATE_STATUS,
                    false,
                )
                .map(|_| ())
            },
        )?;
        #[cfg(clean_slate_system_init)]
        if let Err(message) = super::system_init::audit_service_authority(
            service_id,
            spawned.pid,
            context.spec,
            self.live_network_generation().is_some(),
        ) {
            teardown_process_by_id(
                allocator,
                kernel_root_frame,
                spawned.pid,
                SERVICE_TERMINATE_STATUS,
                false,
            )
            .map_err(LifecycleControlError::SpawnFailed)?;
            return Err(LifecycleControlError::SpawnFailed(message));
        }
        self.services[service_index].live = Some(LiveServiceInstance {
            pid: spawned.pid,
            tid: spawned.tid,
            domain_id: spawned.domain_id,
            generation,
            scheduler_slot,
        });
        if service_id == NETWORK_SERVICE_ID {
            crate::capability::network::on_network_instance_registered(u64::from(generation.0));
        }
        self.log_launch(instance);
        #[cfg(feature = "system-test-hooks")]
        super::system_test_hooks::on_service_launched(service_id, spawned.pid);
        Ok(LifecycleControlResult {
            event: Some(LifecycleEvent::new(
                instance,
                LifecycleEventKind::InstanceSpawned,
            )),
        })
    }

    /// Applies the post-spawn grants of `service_id`'s manifest row. A failed grant tears the
    /// spawned instance down so the controller never records a live instance missing authority.
    fn apply_instance_grants_with_rollback<F>(
        &mut self,
        pid: u64,
        service_id: ServiceId,
        grants: &[Grant],
        instance_generation: InstanceGeneration,
        mut rollback_spawn: F,
    ) -> Result<(), LifecycleControlError>
    where
        F: FnMut(u64) -> Result<(), &'static str>,
    {
        let _held = HELD.enter();
        #[cfg(clean_slate_desktop)]
        let live_graphics_port = self.live_graphics_port();
        #[cfg(clean_slate_desktop)]
        let live_console_port = self.live_console_port();
        let mut authority = KernelInstanceGrants {
            service_id,
            live_network_generation: self.live_network_generation(),
            #[cfg(clean_slate_desktop)]
            live_graphics_port,
            #[cfg(clean_slate_desktop)]
            live_console_port,
        };
        if let Err(failure) =
            apply_instance_grants(grants, pid, instance_generation, &mut authority)
        {
            rollback_spawn(pid).map_err(|_| {
                LifecycleControlError::SpawnFailed(rollback_failure_message(failure.grant))
            })?;
            return Err(LifecycleControlError::SpawnFailed(failure.message));
        }
        Ok(())
    }

    /// The graphics port of the live instance of the active manifest's `Grant::GraphicsPort`
    /// row, when that instance has registered one: what the graphics role grants name.
    #[cfg(clean_slate_desktop)]
    fn live_graphics_port(&self) -> Option<LiveGraphicsPort> {
        let row = graphics_port_row(self.manifest)?;
        let pid = self.live_pid(row.id)?;
        let generation = crate::process::live_instance_generation(pid)?;
        let port = crate::service::port::counts_for(clean_slate_capability::HolderId(pid));
        (port.ports_served > 0).then_some(LiveGraphicsPort {
            service: row.id,
            generation,
        })
    }

    /// The console port of the live instance of the active manifest's `Grant::ConsoleService`
    /// row, when that instance has registered one: what the console client grants name.
    #[cfg(clean_slate_desktop)]
    fn live_console_port(&self) -> Option<LiveGraphicsPort> {
        let row = clean_slate_service_fixtures::manifest::console_service_row(self.manifest)?;
        let pid = self.live_pid(row.id)?;
        let generation = crate::process::live_instance_generation(pid)?;
        let port = crate::service::port::counts_for(clean_slate_capability::HolderId(pid));
        (port.ports_served > 0).then_some(LiveGraphicsPort {
            service: row.id,
            generation,
        })
    }

    /// Replaces the system manifest until the next [`Self::clear`]. Self-tests whose services need
    /// rows different from [`SYSTEM_MANIFEST`] install their scenario here. The build that
    /// launches init installs the manifest its boot option selects.
    #[cfg_attr(
        not(any(
            test,
            clean_slate_system_init,
            feature = "m5-storage-self-test",
            feature = "m5-persistence-self-test",
            feature = "m5-crash-early-self-test",
            feature = "m5-crash-late-self-test",
            feature = "m5-crash-recovery-self-test"
        )),
        allow(dead_code)
    )]
    pub(crate) fn use_scenario_manifest(&mut self, manifest: &'static [ServiceSpec]) {
        self.manifest = manifest;
    }

    /// Sets the handle the next started storage instance resumes from, until the next
    /// [`Self::clear`]. Only the M5 integration restart phase needs one.
    #[cfg_attr(
        not(any(
            test,
            feature = "m5-storage-self-test",
            feature = "m5-persistence-self-test",
            feature = "m5-crash-early-self-test",
            feature = "m5-crash-late-self-test",
            feature = "m5-crash-recovery-self-test"
        )),
        allow(dead_code)
    )]
    pub(crate) fn set_scenario_previous_handle(&mut self, handle: u64) {
        self.scenario_previous_handle = handle;
    }

    /// The active manifest row and scenario state an instance of `service_id` launches with.
    fn launch_context(
        &self,
        service_id: ServiceId,
        generation: InstanceGeneration,
    ) -> LaunchContext {
        LaunchContext {
            spec: find_service(self.manifest, service_id),
            generation,
            previous_handle: self.scenario_previous_handle,
            network_generation: self.live_network_generation(),
            #[cfg(feature = "m8-linux-hello")]
            network_service_generation: self.authoritative_generation(NETWORK_SERVICE_ID),
        }
    }

    #[cfg(test)]
    pub(crate) fn launch_grants(&self, service_id: ServiceId) -> &'static [Grant] {
        self.launch_context(service_id, InstanceGeneration(0))
            .grants()
    }

    #[cfg(feature = "m7-net-service-self-test")]
    pub(crate) fn grant_network_client_capability(
        &mut self,
        pid: u64,
    ) -> Result<u64, &'static str> {
        use crate::capability::network::{
            grant_network_authority, revoke_network_capabilities_for_holder, NetworkGrantPolicy,
        };
        use clean_slate_capability::{HolderId, Rights};
        let _held = HELD.enter();
        revoke_network_capabilities_for_holder(HolderId(pid));
        let rights = Rights::NET_RESOLVE
            .union(Rights::NET_CONNECT)
            .union(Rights::NET_SEND)
            .union(Rights::NET_RECEIVE);
        // #521: the network service's generation from `self`, not looked up through the
        // controller again. These rights always pass the application check, so a missing
        // generation fails the grant as the lookup's refusal did.
        let generation = self
            .authoritative_generation(NETWORK_SERVICE_ID)
            .map(|generation| u64::from(generation.0))
            .ok_or("network client capability grant failed")?;
        let handle = grant_network_authority(
            HolderId(pid),
            rights,
            NetworkGrantPolicy::Application,
            Some(generation),
        )
        .map_err(|_| "network client capability grant failed")?;
        Ok(handle.encode())
    }

    fn terminate_service(
        &mut self,
        allocator: &mut PageAllocator,
        service_id: ServiceId,
    ) -> Result<LifecycleControlResult, LifecycleControlError> {
        let _held = HELD.enter();
        let service_index = self
            .service_index(service_id)
            .ok_or(LifecycleControlError::UnknownService)?;
        let live = self.services[service_index]
            .live
            .ok_or(LifecycleControlError::ServiceNotLive)?;
        self.log_terminate(service_id, live.pid);
        if service_id == NETWORK_SERVICE_ID {
            let _ = crate::service::net_bridge::shutdown_net_service_instance();
        }
        teardown_process_by_id(
            allocator,
            self.kernel_root_frame,
            live.pid,
            SERVICE_TERMINATE_STATUS,
            false,
        )
        .map_err(LifecycleControlError::TeardownFailed)?;
        self.log_reaped(service_id, live.pid);
        if unsafe { process_registry_mut().get(live.pid) }.is_some() {
            return Err(LifecycleControlError::TeardownFailed(
                "process registry retained a reaped supervised service",
            ));
        }
        #[cfg(feature = "m8-linux-hello")]
        if service_id == crate::service::linux_launch::LINUX_HELLO_SERVICE_ID {
            crate::service::linux_launch::clear_linux_hello_live_for_pid(live.pid);
        }
        self.services[service_index].live = None;
        self.services[service_index].state = ServiceLifecycleState::Exited;
        let instance = ServiceInstanceId::new(
            service_id,
            live.generation,
            ProcessId(live.pid),
            DomainId(live.domain_id),
        );
        Ok(LifecycleControlResult {
            event: Some(LifecycleEvent::new(instance, LifecycleEventKind::Exited)),
        })
    }

    fn log_launch(&self, instance: ServiceInstanceId) {
        kernel_log_fmt(format_args!(
            "[SVC ] launch service={} pid={} gen={}\n",
            instance.service.0, instance.pid.0, instance.generation.0
        ));
    }

    fn log_terminate(&self, service: ServiceId, pid: u64) {
        kernel_log_fmt(format_args!(
            "[SVC ] terminate service={} pid={}\n",
            service.0, pid
        ));
    }

    /// `residue` is what `remaining_owned_resource_count` still attributes to the pid after
    /// teardown, which must be 0.
    pub(crate) fn log_reaped(&self, service: ServiceId, pid: u64) {
        kernel_log_fmt(format_args!(
            "[SVC ] reaped service={} pid={} residue={}\n",
            service.0,
            pid,
            crate::process::domain::remaining_owned_resource_count(pid)
        ));
    }

    fn authorize_lifecycle_control(
        &self,
        supervisor_pid: u64,
        capability_handle: u64,
        service: Option<ServiceId>,
    ) -> Result<LifecycleScope, LifecycleControlError> {
        unsafe { lifecycle_capabilities_mut() }
            .lifecycle_control
            .authorize_lifecycle_control(supervisor_pid, capability_handle, service)
            .map_err(|error| match error {
                LifecycleControlCapabilityError::Unauthorized
                | LifecycleControlCapabilityError::OutOfScope => {
                    LifecycleControlError::Unauthorized
                }
                LifecycleControlCapabilityError::StaleHandle => LifecycleControlError::StaleHandle,
                LifecycleControlCapabilityError::InvalidHandle => {
                    LifecycleControlError::InvalidHandle
                }
            })
    }

    pub(crate) fn handle_control_message(
        &mut self,
        allocator: &mut PageAllocator,
        supervisor_pid: u64,
        capability_handle: u64,
        message: &[u8],
    ) -> Result<LifecycleControlResult, LifecycleControlError> {
        let decoded = LifecycleMessage::decode(message);
        let service = match &decoded {
            Ok((LifecycleMessage::ControlRequest(request), _)) => Some(request.service),
            _ => None,
        };
        self.authorize_lifecycle_control(supervisor_pid, capability_handle, service)?;
        let (decoded, _) = decoded.map_err(LifecycleControlError::InvalidMessage)?;
        let LifecycleMessage::ControlRequest(request) = decoded else {
            return Err(LifecycleControlError::InvalidMessage(
                DecodeError::UnknownMessageKind(0),
            ));
        };
        self.handle_control_request(allocator, supervisor_pid, request)
    }

    pub(crate) fn handle_control_request(
        &mut self,
        allocator: &mut PageAllocator,
        supervisor_pid: u64,
        request: ControlRequest,
    ) -> Result<LifecycleControlResult, LifecycleControlError> {
        let now_ns = crate::time::tsc_hz().map(|_| crate::time::monotonic_ns());
        self.handle_control_request_at(allocator, supervisor_pid, request, now_ns)
    }

    /// [`Self::handle_control_request`] at `now_ns`, the monotonic clock, or `None` before the
    /// clock is calibrated. Without a clock no stop deadline can be kept, so `Stop` terminates
    /// at once, as it did before #373.
    pub(crate) fn handle_control_request_at(
        &mut self,
        allocator: &mut PageAllocator,
        _supervisor_pid: u64,
        request: ControlRequest,
        now_ns: Option<u64>,
    ) -> Result<LifecycleControlResult, LifecycleControlError> {
        let _held = HELD.enter();
        let service_id = request.service;
        let kind = request.kind;
        if kind == ControlRequestKind::Stop {
            self.system_stopping = true;
        }
        let service_index = self
            .service_index(service_id)
            .ok_or(LifecycleControlError::UnknownService)?;
        let record = self.services[service_index];
        let (next_state, next_generation) = apply_transition(
            record.state,
            record.authoritative_generation,
            TransitionInput::Control(kind),
            None,
        )
        .map_err(LifecycleControlError::InvalidTransition)?;

        match kind {
            ControlRequestKind::Start => {
                let result = self.start_service(allocator, service_id, next_generation)?;
                self.services[service_index].authoritative_generation = next_generation;
                self.services[service_index].state = next_state;
                Ok(result)
            }
            ControlRequestKind::Stop if now_ns.is_some() && self.hears_stop_notice(service_id) => {
                let now_ns = now_ns.unwrap_or(0);
                self.request_stop(service_index, now_ns)?;
                self.services[service_index].state = next_state;
                self.services[service_index].authoritative_generation = next_generation;
                Ok(LifecycleControlResult { event: None })
            }
            ControlRequestKind::Terminate | ControlRequestKind::Stop => {
                let result = self.terminate_service(allocator, service_id)?;
                self.services[service_index].authoritative_generation = next_generation;
                Ok(result)
            }
            ControlRequestKind::Restart => {
                let live_instance = self.services[service_index].live;
                if let Some(live) = live_instance {
                    self.log_terminate(service_id, live.pid);
                    teardown_process_by_id(
                        allocator,
                        self.kernel_root_frame,
                        live.pid,
                        SERVICE_TERMINATE_STATUS,
                        false,
                    )
                    .map_err(LifecycleControlError::TeardownFailed)?;
                    self.log_reaped(service_id, live.pid);
                    if unsafe { process_registry_mut().get(live.pid) }.is_some() {
                        return Err(LifecycleControlError::TeardownFailed(
                            "process registry retained a reaped supervised service",
                        ));
                    }
                    #[cfg(feature = "m8-linux-hello")]
                    if service_id == crate::service::linux_launch::LINUX_HELLO_SERVICE_ID {
                        crate::service::linux_launch::clear_linux_hello_live_for_pid(live.pid);
                    }
                }
                self.services[service_index].state = next_state;
                self.services[service_index].authoritative_generation = next_generation;
                self.services[service_index].live = None;
                Ok(LifecycleControlResult { event: None })
            }
        }
    }

    /// Whether an instance of `service_id` can hear the stop notice (#374). A Linux-personality
    /// image has no call for it (BusyBox has no signals here), so its `Stop` ends it at once, as
    /// without a clock, instead of holding the ordered stop for the whole grace period. The
    /// native shell (#392) is ended the same way: it waits for input in a blocking console read
    /// and keeps nothing to save (each file command commits before it returns). A row outside
    /// the active manifest (a self-test's) is assumed to hear it.
    fn hears_stop_notice(&self, service_id: ServiceId) -> bool {
        find_service(self.manifest, service_id).is_none_or(|spec| {
            !spec.image.is_linux()
                && spec.image != clean_slate_service_fixtures::manifest::ServiceImage::NativeShell
        })
    }

    /// #373 graceful stop: records the deadline and sets the instance's bound bit. The
    /// instance keeps running until it exits or [`Self::terminate_overdue_stops`] ends it.
    fn request_stop(
        &mut self,
        service_index: usize,
        now_ns: u64,
    ) -> Result<(), LifecycleControlError> {
        let _held = HELD.enter();
        let record = self.services[service_index];
        let live = record.live.ok_or(LifecycleControlError::ServiceNotLive)?;
        let deadline_ns = stop_deadline_after(now_ns);
        let notice = self.stop_notice_mut(service_index, live.pid);
        notice.deadline_ns = Some(deadline_ns);
        let wake = notice.wake;
        kernel_log_fmt(format_args!(
            "[SVC ] stop notice service={} pid={} grace-ms={} woken={}\n",
            record.service.0,
            live.pid,
            SERVICE_STOP_GRACE_NS / 1_000_000,
            u8::from(wake.is_some())
        ));
        if let Some((binding, bit)) = wake {
            work_set::signal(binding, bit);
        }
        // #374: the storage and network services block in their own service calls, not a work
        // set. Waking those waiters lets the call see the notice and return; any other waiter
        // just blocks again.
        wake_service_calls_for_stop();
        Ok(())
    }

    /// The stop notice of the live instance `pid` of `services[index]`, reset when the entry
    /// belonged to an earlier instance.
    fn stop_notice_mut(&mut self, index: usize, pid: u64) -> &mut StopNotice {
        let notice = &mut self.stops[index];
        if notice.pid != pid {
            *notice = StopNotice {
                pid,
                ..StopNotice::NONE
            };
        }
        notice
    }

    fn live_index_for_pid(&self, pid: u64) -> Option<usize> {
        self.services.iter().position(|entry| {
            entry.service.0 != 0 && entry.live.is_some_and(|live| live.pid == pid)
        })
    }

    /// `SERVICE_STOP` `QUERY` from `pid`: the stop deadline of its instance, `None` while no
    /// stop was asked for.
    pub(crate) fn stop_deadline_for_pid(&self, pid: u64) -> Result<Option<u64>, StopNoticeRefusal> {
        let index = self
            .live_index_for_pid(pid)
            .ok_or(StopNoticeRefusal::NotAServiceInstance)?;
        let notice = self.stops[index];
        Ok(if notice.pid == pid {
            notice.deadline_ns
        } else {
            None
        })
    }

    /// `SERVICE_STOP` `BIND_WAKE` from `pid`. Returns whether a stop was already asked for, in
    /// which case the caller sets the bit at once.
    pub(crate) fn bind_stop_wake(
        &mut self,
        pid: u64,
        binding: WorkSetBinding,
        bit: u32,
    ) -> Result<bool, StopNoticeRefusal> {
        let index = self
            .live_index_for_pid(pid)
            .ok_or(StopNoticeRefusal::NotAServiceInstance)?;
        let notice = self.stop_notice_mut(index, pid);
        notice.wake = Some((binding, bit));
        Ok(notice.deadline_ns.is_some())
    }

    /// #373: terminates every stopping instance whose deadline is at or before `now_ns` and
    /// queues its `Exited` with [`STOP_EXIT_STATUS_DEADLINE`]. Returns how many were ended.
    /// Called on init's `LIFECYCLE_WAIT`, which init makes for each deadline it waits on.
    pub(crate) fn terminate_overdue_stops(
        &mut self,
        allocator: &mut PageAllocator,
        now_ns: u64,
    ) -> usize {
        let _held = HELD.enter();
        let mut ended = 0;
        for index in 0..SERVICE_REGISTRY_CAPACITY {
            let record = self.services[index];
            if record.service.0 == 0 || record.state != ServiceLifecycleState::Stopping {
                continue;
            }
            let Some(live) = record.live else {
                continue;
            };
            let notice = self.stops[index];
            let overdue = notice.pid == live.pid
                && notice
                    .deadline_ns
                    .is_some_and(|deadline_ns| now_ns >= deadline_ns);
            if !overdue {
                continue;
            }
            kernel_log_fmt(format_args!(
                "[SVC ] stop deadline passed service={} pid={}; terminating\n",
                record.service.0, live.pid
            ));
            match self.terminate_service(allocator, record.service) {
                Ok(LifecycleControlResult {
                    event: Some(mut event),
                }) => {
                    event.status_code = STOP_EXIT_STATUS_DEADLINE;
                    let _ = self.push_terminal_pending(event);
                    ended += 1;
                }
                Ok(LifecycleControlResult { event: None }) => {}
                Err(error) => kernel_log_fmt(format_args!(
                    "[SVC ] stop deadline terminate failed service={} pid={} err={error:?}\n",
                    record.service.0, live.pid
                )),
            }
        }
        ended
    }

    /// The live instance `pid` took the native exit trap. An instance that is stopping has
    /// answered its stop notice, so it is reported `Exited`. Once a system stop has begun, so is
    /// any other live instance's exit (#406): an app that ends because a service it uses stopped
    /// ahead of it (the terminal's shell, when the terminal goes) is ending with the system, not
    /// failing. #568: so is the exit with code 0 ([`exit_code_of`] the trap's `rdi`) of a running
    /// instance of a `Start::AtBootOnce` row in the active manifest: it reported ready and its
    /// job is done. At any other time the exit trap is a failure like a fault, as before #373,
    /// so restart policies count it. A fault is a fault at all times.
    pub(crate) fn notify_exit_trap_live_process(
        &mut self,
        pid: u64,
        status_code: u32,
        rdi: u64,
    ) -> Result<Option<LifecycleEvent>, LifecycleControlError> {
        let Some(service_index) = self
            .services
            .iter()
            .position(|entry| entry.live.is_some_and(|live| live.pid == pid))
        else {
            return Ok(None);
        };
        let record = self.services[service_index];
        let asked = record.state == ServiceLifecycleState::Stopping;
        let done = exit_code_of(rdi) == 0
            && record.state == ServiceLifecycleState::Running
            && find_service(self.manifest, record.service)
                .is_some_and(|spec| spec.start == Start::AtBootOnce);
        if !asked && !self.system_stopping && !done {
            return self.notify_faulted_live_process(pid, status_code);
        }
        let live = record.live.ok_or(LifecycleControlError::ServiceNotLive)?;
        let instance = ServiceInstanceId::new(
            record.service,
            live.generation,
            ProcessId(live.pid),
            DomainId(live.domain_id),
        );
        let (next_state, _) = apply_transition(
            record.state,
            record.authoritative_generation,
            TransitionInput::Event(LifecycleEventKind::Exited),
            Some(instance),
        )
        .map_err(LifecycleControlError::InvalidTransition)?;
        let event = LifecycleEvent::new(instance, LifecycleEventKind::Exited);
        self.push_terminal_pending(event)?;
        self.services[service_index].state = next_state;
        self.services[service_index].live = None;
        if asked || self.system_stopping {
            kernel_log_fmt(format_args!(
                "[SVC ] stopped service={} pid={} on its own{}\n",
                record.service.0,
                live.pid,
                if asked { "" } else { " in system stop" }
            ));
        } else {
            kernel_log_fmt(format_args!(
                "[SVC ] done service={} pid={}\n",
                record.service.0, live.pid
            ));
        }
        Ok(Some(event))
    }

    #[allow(dead_code)]
    pub(crate) fn validate_instance_handle(
        &self,
        instance: ServiceInstanceId,
    ) -> Result<(), LifecycleControlError> {
        let record = self
            .find_service(instance.service)
            .ok_or(LifecycleControlError::UnknownService)?;
        if instance.generation != record.authoritative_generation {
            return Err(LifecycleControlError::StaleInstance(instance));
        }
        let Some(live) = record.live else {
            return Err(LifecycleControlError::StaleInstance(instance));
        };
        if live.pid != instance.pid.0 || live.domain_id != instance.domain.0 {
            return Err(LifecycleControlError::StaleInstance(instance));
        }
        Ok(())
    }

    fn notify_instance_faulted_with_status(
        &mut self,
        service_id: ServiceId,
        pid: u64,
        status_code: u32,
    ) -> Result<LifecycleEvent, LifecycleControlError> {
        let service_index = self
            .service_index(service_id)
            .ok_or(LifecycleControlError::UnknownService)?;
        let record = self.services[service_index];
        let live = record.live.ok_or(LifecycleControlError::ServiceNotLive)?;
        if live.pid != pid {
            return Err(LifecycleControlError::StaleInstance(
                ServiceInstanceId::new(
                    service_id,
                    live.generation,
                    ProcessId(pid),
                    DomainId(live.domain_id),
                ),
            ));
        }
        let instance = ServiceInstanceId::new(
            service_id,
            live.generation,
            ProcessId(live.pid),
            DomainId(live.domain_id),
        );
        let (next_state, _) = apply_transition(
            record.state,
            record.authoritative_generation,
            TransitionInput::Event(LifecycleEventKind::Faulted),
            Some(instance),
        )
        .map_err(LifecycleControlError::InvalidTransition)?;
        let mut event = LifecycleEvent::new(instance, LifecycleEventKind::Faulted);
        event.status_code = status_code;
        self.push_terminal_pending(event)?;
        self.services[service_index].state = next_state;
        self.services[service_index].live = None;
        Ok(event)
    }
}

/// The graphics port `graphics(service, generation)` of a live compositor instance.
#[cfg(clean_slate_desktop)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LiveGraphicsPort {
    service: ServiceId,
    generation: InstanceGeneration,
}

struct KernelInstanceGrants {
    service_id: ServiceId,
    /// The live network instance's generation, for the network client grant: the grants run
    /// inside a controller method, which must not be taken again to look it up (#521).
    live_network_generation: Option<InstanceGeneration>,
    #[cfg(clean_slate_desktop)]
    live_graphics_port: Option<LiveGraphicsPort>,
    /// The console port of the live `Grant::ConsoleService` instance, as for graphics.
    #[cfg(clean_slate_desktop)]
    live_console_port: Option<LiveGraphicsPort>,
}

impl KernelInstanceGrants {
    fn grant_failed(&self, pid: u64, what: &str, message: &'static str) -> &'static str {
        kernel_log_fmt(format_args!(
            "[SVC ] {what} grant failed pid={pid} service={} err={message}\n",
            self.service_id.0
        ));
        message
    }
}

impl InstanceGrantAuthority for KernelInstanceGrants {
    fn grant_block_device(&mut self, pid: u64) -> Result<(), &'static str> {
        if let Err(message) = unsafe { lifecycle_capabilities_mut() }
            .block_device
            .grant_block_device_capability(pid, STORAGE_BLOCK_DEVICE_ID)
        {
            kernel_log_fmt(format_args!(
                "[BLK ] block capability grant failed pid={} service={} err={message}\n",
                pid, self.service_id.0
            ));
            return Err(message);
        }
        kernel_log_fmt(format_args!(
            "[BLK ] authority granted pid={} device={}\n",
            pid, STORAGE_BLOCK_DEVICE_ID
        ));
        Ok(())
    }

    fn grant_network_service(
        &mut self,
        pid: u64,
        generation: InstanceGeneration,
    ) -> Result<(), &'static str> {
        use crate::capability::network::{grant_network_authority, NetworkGrantPolicy};
        use clean_slate_capability::{HolderId, ResourceClass, Rights};
        let rights = Rights::valid_for(ResourceClass::Network);
        if grant_network_authority(
            HolderId(pid),
            rights,
            NetworkGrantPolicy::NetworkService,
            Some(u64::from(generation.0)),
        )
        .is_err()
        {
            kernel_log_fmt(format_args!(
                "[NET ] network capability grant failed pid={} service={}\n",
                pid, self.service_id.0
            ));
            return Err("network service capability grant failed");
        }
        crate::service::net_bridge::net_bridge_mut().register_service_instance(
            pid,
            pid,
            u64::from(generation.0),
        );
        kernel_log_fmt(format_args!(
            "[NET ] authority granted pid={} device={}\n",
            pid, NETWORK_DEVICE_ID
        ));
        Ok(())
    }

    /// `graphics(service id, process instance generation)`: the generation `register_port`
    /// checks is the process registry's.
    #[cfg(clean_slate_desktop)]
    fn grant_graphics_port(&mut self, pid: u64) -> Result<(), &'static str> {
        use super::desktop_image::COMPOSITOR_PORT_PARAMS;
        use crate::capability::graphics::{grant_graphics, COMPOSITOR_GRAPHICS_RIGHTS};
        use clean_slate_capability::{HolderId, ResourceRef};

        let Some(generation) = crate::process::live_instance_generation(pid) else {
            return Err(self.grant_failed(pid, "graphics port", "instance has no generation"));
        };
        let resource = ResourceRef::graphics(u64::from(self.service_id.0), u64::from(generation.0));
        if crate::service::port::register_port(
            resource,
            HolderId(pid),
            generation,
            COMPOSITOR_PORT_PARAMS,
        )
        .is_err()
        {
            return Err(self.grant_failed(pid, "graphics port", "port registration refused"));
        }
        // From here a failure leaves the port registered; the caller's rollback teardown
        // unregisters it with the process.
        grant_graphics(HolderId(pid), resource, COMPOSITOR_GRAPHICS_RIGHTS)
            .map_err(|_| self.grant_failed(pid, "graphics port", "serve capability refused"))?;
        kernel_log_fmt(format_args!(
            "[GFX ] authority granted pid={pid} port={}:{} rights=serve registered=1\n",
            self.service_id.0, generation.0
        ));
        Ok(())
    }

    #[cfg(clean_slate_desktop)]
    fn grant_display_presenter(&mut self, pid: u64) -> Result<(), &'static str> {
        crate::capability::graphics::grant_display_presenter(clean_slate_capability::HolderId(pid))
            .map_err(|_| self.grant_failed(pid, "display presenter", "capability refused"))?;
        kernel_log_fmt(format_args!(
            "[DISP] authority granted pid={pid} output=0 rights=present,inspect\n"
        ));
        Ok(())
    }

    #[cfg(clean_slate_desktop)]
    fn grant_input_seat(&mut self, pid: u64) -> Result<(), &'static str> {
        crate::capability::graphics::grant_input_seat(clean_slate_capability::HolderId(pid))
            .map_err(|_| self.grant_failed(pid, "input seat", "capability refused"))?;
        kernel_log_fmt(format_args!(
            "[SEAT] authority granted pid={pid} seat=0 rights=consume,inspect\n"
        ));
        Ok(())
    }

    #[cfg(clean_slate_desktop)]
    fn grant_graphics_role(&mut self, pid: u64, role: GraphicsRole) -> Result<(), &'static str> {
        use crate::capability::graphics::{
            grant_graphics, APP_GRAPHICS_RIGHTS, SETTINGS_GRAPHICS_RIGHTS, SHELL_GRAPHICS_RIGHTS,
        };
        use clean_slate_capability::{HolderId, ResourceRef};

        let Some(port) = self.live_graphics_port else {
            return Err(self.grant_failed(pid, "graphics role", "no live graphics port"));
        };
        let (rights, names) = match role {
            GraphicsRole::Shell => (SHELL_GRAPHICS_RIGHTS, "connect,shell"),
            GraphicsRole::App => (APP_GRAPHICS_RIGHTS, "connect"),
            GraphicsRole::Settings => (SETTINGS_GRAPHICS_RIGHTS, "connect,settings"),
        };
        let resource =
            ResourceRef::graphics(u64::from(port.service.0), u64::from(port.generation.0));
        grant_graphics(HolderId(pid), resource, rights)
            .map_err(|_| self.grant_failed(pid, "graphics role", "capability refused"))?;
        kernel_log_fmt(format_args!(
            "[GFX ] authority granted pid={pid} port={}:{} rights={names}\n",
            port.service.0, port.generation.0
        ));
        Ok(())
    }

    /// `console_port(service id, process instance generation)`, as the graphics port.
    #[cfg(clean_slate_desktop)]
    fn grant_console_service(&mut self, pid: u64) -> Result<(), &'static str> {
        use crate::capability::console::{
            grant_console_port, grant_serial_console_device, CONSOLE_PORT_PARAMS,
            CONSOLE_SERVICE_PORT_RIGHTS,
        };
        use clean_slate_capability::{HolderId, ResourceRef};

        let Some(generation) = crate::process::live_instance_generation(pid) else {
            return Err(self.grant_failed(pid, "console port", "instance has no generation"));
        };
        let resource =
            ResourceRef::console_port(u64::from(self.service_id.0), u64::from(generation.0));
        if crate::service::port::register_port(
            resource,
            HolderId(pid),
            generation,
            CONSOLE_PORT_PARAMS,
        )
        .is_err()
        {
            return Err(self.grant_failed(pid, "console port", "port registration refused"));
        }
        // From here a failure leaves the port registered; the caller's rollback teardown
        // unregisters it with the process.
        grant_console_port(HolderId(pid), resource, CONSOLE_SERVICE_PORT_RIGHTS)
            .map_err(|_| self.grant_failed(pid, "console port", "serve capability refused"))?;
        grant_serial_console_device(HolderId(pid))
            .map_err(|_| self.grant_failed(pid, "console device", "capability refused"))?;
        kernel_log_fmt(format_args!(
            "[CONS] authority granted pid={pid} port={}:{} rights=serve registered=1 device=read|write\n",
            self.service_id.0, generation.0
        ));
        // A restart: the Linux processes whose console the kernel connects move to this port.
        crate::capability::console::reissue_kernel_console_clients(resource);
        Ok(())
    }

    #[cfg(clean_slate_desktop)]
    fn grant_console_client(
        &mut self,
        pid: u64,
        role: super::grants::ConsoleClientRole,
    ) -> Result<(), &'static str> {
        use super::grants::ConsoleClientRole;
        use crate::capability::console::{
            grant_console_port, CONSOLE_CLIENT_RIGHTS, CONSOLE_FRONT_END_RIGHTS,
            CONSOLE_SESSION_CLIENT_RIGHTS,
        };
        use clean_slate_capability::{HolderId, ResourceRef};

        let (rights, label) = match role {
            ConsoleClientRole::Plain => (CONSOLE_CLIENT_RIGHTS, "connect"),
            ConsoleClientRole::Session => (CONSOLE_SESSION_CLIENT_RIGHTS, "connect|session"),
            ConsoleClientRole::FrontEnd => (CONSOLE_FRONT_END_RIGHTS, "connect|attach"),
        };

        let Some(port) = self.live_console_port else {
            return Err(self.grant_failed(pid, "console client", "no live console port"));
        };
        let resource =
            ResourceRef::console_port(u64::from(port.service.0), u64::from(port.generation.0));
        grant_console_port(HolderId(pid), resource, rights)
            .map_err(|_| self.grant_failed(pid, "console client", "capability refused"))?;
        kernel_log_fmt(format_args!(
            "[CONS] authority granted pid={pid} port={}:{} rights={label}\n",
            port.service.0, port.generation.0
        ));
        Ok(())
    }

    /// Init serves the launcher port from boot on and never restarts, so there is no live
    /// instance to look up.
    #[cfg(clean_slate_desktop)]
    fn grant_launcher_client(
        &mut self,
        pid: u64,
        role: super::grants::LauncherRole,
    ) -> Result<(), &'static str> {
        use super::grants::LauncherRole;
        use crate::capability::launcher::{
            grant_launcher_port, LAUNCHER_CLIENT_RIGHTS, LAUNCHER_POWER_CLIENT_RIGHTS,
            LAUNCHER_START_WITH_RIGHTS,
        };
        use clean_slate_capability::HolderId;

        // `connect` is the full client right (list and start) as it always was; #600's
        // `START_WITH`-only right is `start_with`.
        let (rights, label) = match role {
            LauncherRole::Power => (LAUNCHER_POWER_CLIENT_RIGHTS, "connect|launch_power"),
            LauncherRole::Client => (LAUNCHER_CLIENT_RIGHTS, "connect"),
            LauncherRole::StartWith => (LAUNCHER_START_WITH_RIGHTS, "start_with"),
        };
        grant_launcher_port(HolderId(pid), rights)
            .map_err(|_| self.grant_failed(pid, "launcher client", "capability refused"))?;
        kernel_log_fmt(format_args!(
            "[KERN] launcher authority granted pid={pid} rights={label}\n"
        ));
        Ok(())
    }

    #[cfg(not(clean_slate_desktop))]
    fn grant_launcher_client(
        &mut self,
        pid: u64,
        _role: super::grants::LauncherRole,
    ) -> Result<(), &'static str> {
        Err(self.grant_failed(pid, "launcher client", DESKTOP_NOT_COMPILED))
    }

    /// #353: the row's instance is its app for the network policy, as a Linux network client's
    /// is (`system_shell::apply_linux_grants`), then it gets the client entitlement and, with a
    /// network instance live, the capability derived from it, with `NET_STATS` when `stats`
    /// (#378).
    fn grant_native_network_client(&mut self, pid: u64, stats: bool) -> Result<(), &'static str> {
        use clean_slate_capability::HolderId;

        crate::service::net_app::attribute(pid, u64::from(self.service_id.0))
            .map_err(|message| self.grant_failed(pid, "network client", message))?;
        crate::capability::network::grant_network_client_entitlement(
            HolderId(pid),
            stats,
            self.live_network_generation,
        )
        .map_err(|_| self.grant_failed(pid, "network client", "entitlement refused"))?;
        Ok(())
    }

    /// #379: root `OBSERVE` on the system usage view, which the resource snapshot finds.
    fn grant_system_observer(&mut self, pid: u64) -> Result<(), &'static str> {
        use clean_slate_capability::HolderId;

        crate::process::snapshot::grant_system_observer(HolderId(pid))
            .map_err(|_| self.grant_failed(pid, "system observer", "capability refused"))?;
        kernel_log_fmt(format_args!(
            "[KERN] system observer granted pid={pid} rights=observe\n"
        ));
        Ok(())
    }

    /// #410: registers the privacy-ledger port with the audit instance as its server, and
    /// grants it the port's serve right. The port has no instance generation: each instance
    /// registers the same port once the last one's teardown unregistered it, so a reader's
    /// capability works against every instance.
    #[cfg(clean_slate_desktop)]
    fn grant_ledger_service(&mut self, pid: u64) -> Result<(), &'static str> {
        use crate::capability::ledger::{
            grant_ledger_port, LEDGER_PORT_PARAMS, LEDGER_SERVE_RIGHTS,
        };
        use clean_slate_capability::{HolderId, ResourceRef};

        let Some(generation) = crate::process::live_instance_generation(pid) else {
            return Err(self.grant_failed(pid, "ledger port", "instance has no generation"));
        };
        if crate::service::port::register_port(
            ResourceRef::ledger_port(),
            HolderId(pid),
            generation,
            LEDGER_PORT_PARAMS,
        )
        .is_err()
        {
            return Err(self.grant_failed(pid, "ledger port", "port registration refused"));
        }
        // From here a failure leaves the port registered; the caller's rollback teardown
        // unregisters it with the process.
        grant_ledger_port(HolderId(pid), LEDGER_SERVE_RIGHTS)
            .map_err(|_| self.grant_failed(pid, "ledger port", "serve capability refused"))?;
        kernel_log_fmt(format_args!(
            "[KERN] ledger port registered pid={pid} rights=serve\n"
        ));
        Ok(())
    }

    /// #410: `LEDGER_READ` on the ledger port, whether or not an audit instance serves it now;
    /// with `clear` (#624, `Grant::LedgerClearer`) also `LEDGER_CLEAR`.
    #[cfg(clean_slate_desktop)]
    fn grant_ledger_reader(&mut self, pid: u64, clear: bool) -> Result<(), &'static str> {
        use crate::capability::ledger::{
            grant_ledger_port, LEDGER_CLEARER_RIGHTS, LEDGER_READER_RIGHTS,
        };
        use clean_slate_capability::HolderId;

        let rights = if clear {
            LEDGER_CLEARER_RIGHTS
        } else {
            LEDGER_READER_RIGHTS
        };
        grant_ledger_port(HolderId(pid), rights)
            .map_err(|_| self.grant_failed(pid, "ledger reader", "capability refused"))?;
        let names = if clear {
            "ledger_read|ledger_clear"
        } else {
            "ledger_read"
        };
        kernel_log_fmt(format_args!(
            "[KERN] ledger reader granted pid={pid} rights={names}\n"
        ));
        Ok(())
    }

    #[cfg(not(clean_slate_desktop))]
    fn grant_ledger_service(&mut self, pid: u64) -> Result<(), &'static str> {
        Err(self.grant_failed(pid, "ledger port", DESKTOP_NOT_COMPILED))
    }

    #[cfg(not(clean_slate_desktop))]
    fn grant_ledger_reader(&mut self, pid: u64, _clear: bool) -> Result<(), &'static str> {
        Err(self.grant_failed(pid, "ledger reader", DESKTOP_NOT_COMPILED))
    }

    #[cfg(not(clean_slate_desktop))]
    fn grant_console_service(&mut self, pid: u64) -> Result<(), &'static str> {
        Err(self.grant_failed(pid, "console port", DESKTOP_NOT_COMPILED))
    }

    #[cfg(not(clean_slate_desktop))]
    fn grant_console_client(
        &mut self,
        pid: u64,
        _role: super::grants::ConsoleClientRole,
    ) -> Result<(), &'static str> {
        Err(self.grant_failed(pid, "console client", DESKTOP_NOT_COMPILED))
    }

    #[cfg(not(clean_slate_desktop))]
    fn grant_graphics_port(&mut self, pid: u64) -> Result<(), &'static str> {
        Err(self.grant_failed(pid, "graphics port", DESKTOP_NOT_COMPILED))
    }

    #[cfg(not(clean_slate_desktop))]
    fn grant_display_presenter(&mut self, pid: u64) -> Result<(), &'static str> {
        Err(self.grant_failed(pid, "display presenter", DESKTOP_NOT_COMPILED))
    }

    #[cfg(not(clean_slate_desktop))]
    fn grant_input_seat(&mut self, pid: u64) -> Result<(), &'static str> {
        Err(self.grant_failed(pid, "input seat", DESKTOP_NOT_COMPILED))
    }

    #[cfg(not(clean_slate_desktop))]
    fn grant_graphics_role(&mut self, pid: u64, _role: GraphicsRole) -> Result<(), &'static str> {
        Err(self.grant_failed(pid, "graphics role", DESKTOP_NOT_COMPILED))
    }
}

#[cfg(not(clean_slate_desktop))]
const DESKTOP_NOT_COMPILED: &str = "desktop grants are not compiled into this kernel";

const fn rollback_failure_message(grant: Grant) -> &'static str {
    match grant {
        Grant::BlockDevice => "storage service block-capability rollback teardown failed",
        Grant::NetworkService => "network service capability rollback teardown failed",
        Grant::ObjectServiceRole => "object service role rollback teardown failed",
        Grant::AuditReader => "audit reader rollback teardown failed",
        Grant::AuditStore => "audit store rollback teardown failed",
        Grant::Console | Grant::ConsoleInput | Grant::TmpObjects | Grant::NetworkClient => {
            "linux process grant rollback teardown failed"
        }
        Grant::GraphicsPort
        | Grant::DisplayPresenter
        | Grant::InputSeat
        | Grant::GraphicsShellRole
        | Grant::GraphicsAppRole
        | Grant::GraphicsSettings => "desktop grant rollback teardown failed",
        Grant::ConsoleService
        | Grant::ConsoleClient
        | Grant::ConsoleSession
        | Grant::ConsoleFrontEnd => "console grant rollback teardown failed",
        Grant::LauncherClient | Grant::LauncherPower | Grant::LauncherStartWith => {
            "launcher grant rollback teardown failed"
        }
        Grant::NativeNetworkClient | Grant::NetworkStats => {
            "network client grant rollback teardown failed"
        }
        Grant::NativeSpawn => "native spawn grant rollback teardown failed",
        Grant::SystemObserver => "system observer grant rollback teardown failed",
        Grant::HomeDirectory => "home directory grant rollback teardown failed",
        Grant::DocumentsDirectory => "documents directory grant rollback teardown failed",
        Grant::AppState => "app state grant rollback teardown failed",
        Grant::SettingsReader => "settings reader grant rollback teardown failed",
        Grant::AppInstaller => "apps folder grant rollback teardown failed",
        Grant::AppNames => "apps folder names grant rollback teardown failed",
        Grant::LedgerService => "ledger port rollback teardown failed",
        Grant::LedgerReader | Grant::LedgerClearer => {
            "ledger reader grant rollback teardown failed"
        }
        // #459: no record of its own; nothing to roll back.
        Grant::OpenWith => "open-with grant rollback teardown failed",
    }
}

static SERVICE_LIFECYCLE_CONTROLLER: GlobalCell<ServiceLifecycleController> =
    GlobalCell::new(ServiceLifecycleController::new());

/// Returns the service lifecycle controller for call sites that hold the reference across other calls.
///
/// # Safety
/// The caller must ensure no other live reference to the controller exists for the lifetime of the
/// returned borrow.
pub(crate) unsafe fn service_lifecycle_controller_mut() -> &'static mut ServiceLifecycleController {
    HELD.assert_free();
    unsafe { &mut *SERVICE_LIFECYCLE_CONTROLLER.get() }
}

/// Runs `f` on the controller for a lookup that only reads it (#521).
///
/// It must not be reached while a `&mut` controller is live: from inside a controller method,
/// or while a caller still uses a reference it took from [`service_lifecycle_controller_mut`].
/// Shipped kernels do not check this. In host tests and `system-test-hooks` kernels the
/// [`HELD`] count below catches it inside the controller methods counted there, which are the
/// ones whose calls out can reach code that takes the controller. It does not see a
/// `let controller = service_lifecycle_controller_mut()` binding held by any other caller
/// across a call that reaches here. The scheduler and the process registry have counts of
/// their own (#576).
///
/// It stays a safe fn, like `audit::with_audit_log`: an overlap is always created by a holder of
/// [`service_lifecycle_controller_mut`]'s reference keeping it live across the call, which
/// breaks that unsafe accessor's own contract, so the obligation sits with that caller.
pub(crate) fn with_service_lifecycle_controller<R>(
    f: impl FnOnce(&ServiceLifecycleController) -> R,
) -> R {
    HELD.assert_free();
    f(unsafe { &*SERVICE_LIFECYCLE_CONTROLLER.get() })
}

/// #521: a controller method that calls out of the controller (to launch, grant, tear down or
/// wake a service) holds `&mut self` until it returns, so nothing it reaches may take the
/// controller again, not even to read it: what it needs is passed down instead. Host tests and
/// `system-test-hooks` kernels count here, while they run, the methods whose calls out can reach
/// code that takes the controller, and both accessors above refuse the controller while the
/// count is not zero. Other kernels compile none of it.
///
/// Counted (#521, #576): `start_service`, `terminate_service`, `request_stop`,
/// `terminate_overdue_stops`, `handle_control_request_at`, `apply_instance_grants_with_rollback`,
/// `apply_child_grants`, `grant_network_client_capability`, `report_ready_from_pid`,
/// `store_health_report`, and `push_pending` / `push_terminal_pending`, whose lifecycle wakes
/// are the only call out the `notify_*` methods make.
///
/// Not counted, because nothing they call out to takes the controller: the methods whose only
/// calls out are the serial log (`declare_service`, `log_*`, and the logging in
/// `notify_exit_trap_live_process`, whose wake goes through `push_terminal_pending`), the TSC
/// clock (`poll_pending_event`), or the lifecycle capability table and the audit ring it records
/// to (`clear`, `grant_lifecycle_control_capability`, `acquire_block_device_capability`,
/// `authorize_block_device_request`, `authorize_lifecycle_control`); and
/// `poll_pending_event_authorized`, whose one other call out is the M4 recovery self-test's
/// observer, which touches only that self-test's state.
static HELD: HeldCount =
    HeldCount::new("lifecycle controller taken again inside a controller method (#521)");

/// #596: host tests of paths that read which pid is a row's live instance: declares `service`
/// in this thread's controller if it is not yet, and makes `pid` its live instance (or none).
#[cfg(test)]
pub(crate) fn set_live_pid_for_tests(service: ServiceId, pid: Option<u64>) {
    let controller = unsafe { service_lifecycle_controller_mut() };
    if controller.find_service(service).is_none() {
        controller
            .declare_service(service)
            .expect("test service declared");
    }
    let record = controller
        .services
        .iter_mut()
        .find(|entry| entry.service == service)
        .expect("declared");
    record.live = pid.map(|pid| LiveServiceInstance {
        pid,
        tid: pid,
        domain_id: pid,
        generation: InstanceGeneration(1),
        scheduler_slot: 0,
    });
}

/// What a controller method that calls out holds while it runs (#521), for other modules' host
/// tests of paths a controller method reaches.
#[cfg(test)]
#[cfg_attr(not(clean_slate_native_spawn), allow(dead_code))]
pub(crate) fn hold_controller_for_tests() -> impl Drop {
    HELD.enter()
}

/// #599: `start_service`'s launch through [`crate::process::domain::launch_or_release`], so a
/// launch that failed after its launch page was written (or while writing it) leaves no
/// capability record, console line or hand-over held by a pid that never ran.
///
/// Called with the controller's count held: it takes neither the controller nor, inside a
/// counted method, the scheduler or the registry.
fn launch_or_release(
    allocator: &mut PageAllocator,
    kernel_root_frame: u64,
    launch: impl FnOnce(
        &mut PageAllocator,
    ) -> Result<crate::service::spawn::SpawnedServiceInstance, &'static str>,
) -> Result<crate::service::spawn::SpawnedServiceInstance, LifecycleControlError> {
    crate::process::domain::launch_or_release(allocator, launch, |allocator, pid| {
        teardown_process_by_id(
            allocator,
            kernel_root_frame,
            pid,
            SERVICE_TERMINATE_STATUS,
            false,
        )
        .map(|_| ())
    })
    .map_err(LifecycleControlError::SpawnFailed)
}

/// #374: wakes the service calls that block outside a work set, the storage service's
/// `OBJECT_SUBOP_SERVICE_NEXT` and the network service's `NET_SUBOP_WAIT_WORK`, so the one
/// being stopped sees its notice. Each checks for its own notice and otherwise waits again.
fn wake_service_calls_for_stop() {
    crate::capability::object::wake_object_service();
    crate::service::net_request_wake::wake_net_service_work();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mm::frame_allocator::PageAllocator;
    use clean_slate_service_fixtures::{
        CONSOLE_SERVICE_ID, STORAGE_SERVICE_ID, STORAGE_UNAUTHORIZED_SERVICE_ID,
    };

    fn test_allocator() -> PageAllocator {
        use crate::boot::uefi::normalize_memory_map_boxed;
        use uefi::mem::memory_map::{MemoryAttribute, MemoryDescriptor, MemoryType};

        #[repr(align(4096))]
        struct AlignedPages([u8; crate::mm::PAGE_SIZE as usize * 4]);
        let mut pages = AlignedPages([0; crate::mm::PAGE_SIZE as usize * 4]);
        let base = pages.0.as_mut_ptr() as u64;
        let descriptors = [MemoryDescriptor {
            ty: MemoryType::CONVENTIONAL,
            phys_start: base,
            virt_start: 0,
            page_count: 4,
            att: MemoryAttribute::empty(),
        }];
        let map = normalize_memory_map_boxed(descriptors.iter(), &[]).expect("normalize map");
        PageAllocator::new(&map).expect("allocator")
    }

    #[test]
    fn unauthorized_supervisor_cannot_control_services() {
        let mut controller = ServiceLifecycleController::new();
        controller
            .declare_service(ServiceId(7))
            .expect("declare service");
        let capability = controller
            .grant_lifecycle_control_capability(100, &[ServiceId(7)])
            .expect("grant capability");
        let mut allocator = test_allocator();
        controller.configure_launch_context(0x1000);
        let request = ControlRequest::new(ServiceId(7), ControlRequestKind::Start);
        let message = LifecycleMessage::ControlRequest(request).encode();
        let err = controller
            .handle_control_message(&mut allocator, 101, capability, &message)
            .unwrap_err();
        assert_eq!(err, LifecycleControlError::Unauthorized);
    }

    /// #220: a lifecycle-control capability for service A starts, stops, polls and peeks at A
    /// only. Requests for B, declared and live-able, are refused and change nothing.
    #[test]
    fn lifecycle_control_for_one_service_is_refused_for_another() {
        const SERVICE_A: ServiceId = ServiceId(7);
        const SERVICE_B: ServiceId = ServiceId(8);
        let mut controller = ServiceLifecycleController::new();
        controller.declare_service(SERVICE_A).expect("declare A");
        controller.declare_service(SERVICE_B).expect("declare B");
        let capability = controller
            .grant_lifecycle_control_capability(100, &[SERVICE_A])
            .expect("grant capability");
        let mut allocator = test_allocator();
        controller.configure_launch_context(0x1000);
        let services_before = controller.services;
        for kind in [
            ControlRequestKind::Start,
            ControlRequestKind::Stop,
            ControlRequestKind::Terminate,
            ControlRequestKind::Restart,
        ] {
            let message =
                LifecycleMessage::ControlRequest(ControlRequest::new(SERVICE_B, kind)).encode();
            assert_eq!(
                controller
                    .handle_control_message(&mut allocator, 100, capability, &message)
                    .unwrap_err(),
                LifecycleControlError::Unauthorized,
                "{kind:?}"
            );
        }
        assert_eq!(controller.services, services_before);

        controller
            .replay_pending_lifecycle_event(event_for(SERVICE_B, 66, LifecycleEventKind::Exited))
            .unwrap();
        assert_eq!(
            controller.pending_service_authorized(100, capability),
            Ok(None),
            "the peek does not see an out-of-scope service's message"
        );
        assert_eq!(
            controller.poll_pending_event_authorized(100, capability, SERVICE_B),
            Err(LifecycleControlError::Unauthorized)
        );
        controller
            .replay_pending_lifecycle_event(event_for(SERVICE_A, 65, LifecycleEventKind::Exited))
            .unwrap();
        assert_eq!(
            controller.pending_service_authorized(100, capability),
            Ok(Some(SERVICE_A))
        );
        assert_eq!(
            controller
                .poll_pending_event_authorized(100, capability, SERVICE_A)
                .expect("poll A")
                .map(|event| event.instance.service),
            Some(SERVICE_A)
        );
    }

    /// Init holds the lifecycle-control capability for its manifest rows. A control request
    /// names a service and an action only, so the grants of a started instance are the
    /// manifest row's; and a request for an id outside the manifest changes nothing.
    #[test]
    fn init_cannot_start_an_undeclared_service_or_choose_its_grants() {
        use clean_slate_service_fixtures::manifest::SYSTEM_MANIFEST;
        const INIT_PID: u64 = 1;

        let mut controller = ServiceLifecycleController::new();
        for spec in SYSTEM_MANIFEST {
            controller.declare_service(spec.id).expect("declare row");
        }
        let capability = controller
            .grant_lifecycle_control_capability(
                INIT_PID,
                SYSTEM_MANIFEST.iter().map(|spec| &spec.id),
            )
            .expect("grant capability");
        let mut allocator = test_allocator();
        controller.configure_launch_context(0x1000);
        let services_before = controller.services;
        for undeclared in [ServiceId(0x5300), ServiceId(0), ServiceId(u32::MAX)] {
            for kind in [
                ControlRequestKind::Start,
                ControlRequestKind::Stop,
                ControlRequestKind::Terminate,
                ControlRequestKind::Restart,
            ] {
                let message =
                    LifecycleMessage::ControlRequest(ControlRequest::new(undeclared, kind))
                        .encode();
                assert_eq!(
                    controller
                        .handle_control_message(&mut allocator, INIT_PID, capability, &message)
                        .unwrap_err(),
                    LifecycleControlError::Unauthorized,
                    "{undeclared:?} {kind:?}"
                );
            }
        }
        assert_eq!(controller.services, services_before);
        assert_eq!(controller.pending_count, 0);
        assert!(controller.ready_pending.iter().all(Option::is_none));
        for spec in SYSTEM_MANIFEST {
            assert_eq!(
                controller.launch_grants(spec.id),
                spec.grants,
                "{:?}",
                spec.id
            );
        }
    }

    #[test]
    fn stale_instance_handle_fails_after_restart() {
        let mut controller = ServiceLifecycleController::new();
        controller.services[0] = ServiceRecord {
            service: ServiceId(1),
            state: ServiceLifecycleState::Running,
            authoritative_generation: InstanceGeneration(2),
            live: Some(LiveServiceInstance {
                pid: 42,
                tid: 7,
                domain_id: 42,
                generation: InstanceGeneration(2),
                scheduler_slot: 3,
            }),
        };
        let stale = ServiceInstanceId::new(
            ServiceId(1),
            InstanceGeneration(1),
            ProcessId(10),
            DomainId(10),
        );
        assert_eq!(
            controller.validate_instance_handle(stale),
            Err(LifecycleControlError::StaleInstance(stale))
        );
    }

    #[test]
    fn restart_transition_bumps_generation_before_spawn() {
        let mut controller = ServiceLifecycleController::new();
        controller.services[0] = ServiceRecord {
            service: ServiceId(4),
            state: ServiceLifecycleState::Running,
            authoritative_generation: InstanceGeneration(3),
            live: None,
        };
        let (next_state, next_generation) = apply_transition(
            ServiceLifecycleState::Running,
            InstanceGeneration(3),
            TransitionInput::Control(ControlRequestKind::Restart),
            None,
        )
        .expect("restart transition");
        assert_eq!(next_state, ServiceLifecycleState::RestartPending);
        assert_eq!(next_generation, InstanceGeneration(3));
        let (starting, bumped) = apply_transition(
            ServiceLifecycleState::Exited,
            InstanceGeneration(3),
            TransitionInput::Control(ControlRequestKind::Start),
            None,
        )
        .expect("start after exit");
        assert_eq!(starting, ServiceLifecycleState::Starting);
        assert_eq!(bumped, InstanceGeneration(4));
        let _ = &mut controller;
    }

    #[cfg(not(feature = "m4-recovery-self-test"))]
    #[test]
    fn allocate_scheduler_slot_wraps_and_finds_empty_slot() {
        use crate::sched::ThreadKind;
        unsafe {
            *crate::sched::scheduler_mut() = crate::sched::Scheduler::new();
            crate::sched::scheduler_mut()
                .configure_thread(
                    0,
                    1,
                    1,
                    ThreadKind::User,
                    crate::sched::Scheduler::user_kernel_stack_top(0),
                    0x1000,
                    0x1000,
                )
                .expect("occupy slot zero");
            // Occupy every slot from 2 up so the search from
            // next_scheduler_slot=2 must wrap to empty slot 1.
            let capacity = crate::sched::scheduler_mut().thread_capacity();
            for slot in 2..capacity {
                let id = slot as u64 + 1;
                crate::sched::scheduler_mut()
                    .configure_thread(
                        slot,
                        id,
                        id,
                        ThreadKind::User,
                        crate::sched::Scheduler::user_kernel_stack_top(slot),
                        id * 0x1000,
                        id * 0x1000,
                    )
                    .expect("occupy slots from two");
            }
        }

        let mut controller = ServiceLifecycleController::new();
        controller.next_scheduler_slot = 2;
        assert_eq!(controller.allocate_scheduler_slot().expect("allocate"), 1);
    }

    #[test]
    fn start_failure_rolls_back_transition_and_generation() {
        let mut controller = ServiceLifecycleController::new();
        controller
            .declare_service(ServiceId(2))
            .expect("declare service");
        let mut allocator = test_allocator();
        let err = controller
            .handle_control_request(
                &mut allocator,
                0,
                ControlRequest::new(ServiceId(2), ControlRequestKind::Start),
            )
            .unwrap_err();
        assert!(matches!(err, LifecycleControlError::SpawnFailed(_)));
        let record = controller.find_service(ServiceId(2)).expect("record");
        assert_eq!(record.state, ServiceLifecycleState::Declared);
        assert_eq!(record.authoritative_generation, InstanceGeneration(0));
        assert!(record.live.is_none());
    }

    #[cfg(not(feature = "m4-recovery-self-test"))]
    #[test]
    fn storage_grant_capacity_failure_rolls_back_spawned_instance() {
        let mut controller = ServiceLifecycleController::new();
        let mut pid = 100_u64;
        loop {
            if unsafe { lifecycle_capabilities_mut() }
                .block_device
                .grant_block_device_capability(pid, STORAGE_BLOCK_DEVICE_ID)
                .is_err()
            {
                break;
            }
            pid += 1;
        }

        let mut rollback_pid = 0_u64;
        let grants = controller.launch_grants(STORAGE_SERVICE_ID);
        let err = controller
            .apply_instance_grants_with_rollback(
                77,
                STORAGE_SERVICE_ID,
                grants,
                InstanceGeneration(1),
                |pid| {
                    rollback_pid = pid;
                    Ok(())
                },
            )
            .unwrap_err();
        assert!(matches!(err, LifecycleControlError::SpawnFailed(_)));
        assert_eq!(rollback_pid, 77);
    }

    #[cfg(not(feature = "m4-recovery-self-test"))]
    #[test]
    fn storage_grant_rollback_error_is_reported() {
        let mut controller = ServiceLifecycleController::new();
        let mut pid = 100_u64;
        loop {
            if unsafe { lifecycle_capabilities_mut() }
                .block_device
                .grant_block_device_capability(pid, STORAGE_BLOCK_DEVICE_ID)
                .is_err()
            {
                break;
            }
            pid += 1;
        }

        let grants = controller.launch_grants(STORAGE_SERVICE_ID);
        let err = controller
            .apply_instance_grants_with_rollback(
                77,
                STORAGE_SERVICE_ID,
                grants,
                InstanceGeneration(1),
                |_| Err("teardown failed"),
            )
            .unwrap_err();
        assert_eq!(
            err,
            LifecycleControlError::SpawnFailed(
                "storage service block-capability rollback teardown failed"
            )
        );
    }

    #[test]
    fn launch_grants_come_from_the_active_manifest() {
        use clean_slate_service_fixtures::manifest::{Liveness, RestartSpec, ServiceImage, Start};
        static SCENARIO: &[ServiceSpec] = &[ServiceSpec {
            id: STORAGE_SERVICE_ID,
            image: ServiceImage::Storage,
            mode: 0,
            grants: &[Grant::BlockDevice],
            restart: RestartSpec::Never,
            depends_on: &[],
            slot_allowance: None,
            memory_pages: 0,
            launch_name: None,
            start: Start::AtBoot,
            liveness: Liveness::Off,
        }];

        let mut controller = ServiceLifecycleController::new();
        assert_eq!(
            controller.launch_grants(STORAGE_SERVICE_ID),
            [Grant::BlockDevice, Grant::ObjectServiceRole]
        );
        assert_eq!(
            controller.launch_grants(NETWORK_SERVICE_ID),
            [Grant::NetworkService]
        );
        assert!(controller
            .launch_grants(STORAGE_UNAUTHORIZED_SERVICE_ID)
            .is_empty());

        controller.use_scenario_manifest(SCENARIO);
        assert_eq!(
            controller.launch_grants(STORAGE_SERVICE_ID),
            [Grant::BlockDevice]
        );
        assert!(controller.launch_grants(NETWORK_SERVICE_ID).is_empty());

        controller.clear();
        assert_eq!(
            controller.launch_grants(NETWORK_SERVICE_ID),
            [Grant::NetworkService]
        );
    }

    #[test]
    fn launch_context_carries_the_row_generation_and_scenario_handle() {
        use clean_slate_service_fixtures::manifest::STORAGE_SERVICE_SPEC;
        use clean_slate_service_fixtures::STORAGE_SERVICE_MODE_OBJECT_SERVICE;

        let mut controller = ServiceLifecycleController::new();
        let context = controller.launch_context(STORAGE_SERVICE_ID, InstanceGeneration(3));
        assert_eq!(context.spec, Some(&STORAGE_SERVICE_SPEC));
        assert_eq!(
            context.spec.map(|spec| spec.mode),
            Some(STORAGE_SERVICE_MODE_OBJECT_SERVICE)
        );
        assert_eq!(context.generation, InstanceGeneration(3));
        assert_eq!(context.previous_handle, 0);
        assert_eq!(
            controller
                .launch_context(STORAGE_UNAUTHORIZED_SERVICE_ID, InstanceGeneration(1))
                .spec,
            None
        );

        controller.set_scenario_previous_handle(0x55);
        assert_eq!(
            controller
                .launch_context(STORAGE_SERVICE_ID, InstanceGeneration(2))
                .previous_handle,
            0x55
        );
        controller.clear();
        assert_eq!(
            controller
                .launch_context(STORAGE_SERVICE_ID, InstanceGeneration(2))
                .previous_handle,
            0
        );
    }

    #[test]
    fn rows_without_post_spawn_grants_succeed_without_rollback() {
        let mut controller = ServiceLifecycleController::new();
        let mut rolled_back = false;
        for grants in [&[][..], &[Grant::ObjectServiceRole][..]] {
            controller
                .apply_instance_grants_with_rollback(
                    77,
                    STORAGE_UNAUTHORIZED_SERVICE_ID,
                    grants,
                    InstanceGeneration(1),
                    |_| {
                        rolled_back = true;
                        Ok(())
                    },
                )
                .unwrap();
        }
        assert!(!rolled_back);
    }

    #[test]
    fn terminate_failure_preserves_live_instance() {
        let mut controller = ServiceLifecycleController::new();
        controller.services[0] = ServiceRecord {
            service: ServiceId(9),
            state: ServiceLifecycleState::Running,
            authoritative_generation: InstanceGeneration(1),
            live: Some(LiveServiceInstance {
                pid: 0,
                tid: 7,
                domain_id: 0,
                generation: InstanceGeneration(1),
                scheduler_slot: 1,
            }),
        };
        let mut allocator = test_allocator();
        let err = controller
            .handle_control_request(
                &mut allocator,
                0,
                ControlRequest::new(ServiceId(9), ControlRequestKind::Terminate),
            )
            .unwrap_err();
        assert!(matches!(err, LifecycleControlError::TeardownFailed(_)));
        let record = controller.find_service(ServiceId(9)).expect("record");
        assert_eq!(record.state, ServiceLifecycleState::Running);
        assert_eq!(record.live.expect("live").pid, 0);
    }

    #[test]
    fn restart_failure_preserves_live_instance_and_state() {
        let mut controller = ServiceLifecycleController::new();
        controller.services[0] = ServiceRecord {
            service: ServiceId(10),
            state: ServiceLifecycleState::Running,
            authoritative_generation: InstanceGeneration(2),
            live: Some(LiveServiceInstance {
                pid: 0,
                tid: 7,
                domain_id: 0,
                generation: InstanceGeneration(2),
                scheduler_slot: 2,
            }),
        };
        let mut allocator = test_allocator();
        let err = controller
            .handle_control_request(
                &mut allocator,
                0,
                ControlRequest::new(ServiceId(10), ControlRequestKind::Restart),
            )
            .unwrap_err();
        assert!(matches!(err, LifecycleControlError::TeardownFailed(_)));
        let record = controller.find_service(ServiceId(10)).expect("record");
        assert_eq!(record.state, ServiceLifecycleState::Running);
        assert_eq!(record.live.expect("live").pid, 0);
    }

    #[test]
    fn ready_notification_queue_failure_does_not_commit_state() {
        let mut controller = ServiceLifecycleController::new();
        controller.services[0] = ServiceRecord {
            service: ServiceId(11),
            state: ServiceLifecycleState::Starting,
            authoritative_generation: InstanceGeneration(1),
            live: Some(LiveServiceInstance {
                pid: 44,
                tid: 5,
                domain_id: 44,
                generation: InstanceGeneration(1),
                scheduler_slot: 0,
            }),
        };
        let full_event = LifecycleEvent::new(
            ServiceInstanceId::new(
                ServiceId(11),
                InstanceGeneration(1),
                ProcessId(44),
                DomainId(44),
            ),
            LifecycleEventKind::Ready,
        );
        controller.pending = [Some(full_event); SERVICE_PENDING_EVENTS];
        controller.pending_count = SERVICE_PENDING_EVENTS;

        let err = controller.notify_instance_ready(ServiceId(11)).unwrap_err();
        assert!(matches!(err, LifecycleControlError::InvalidMessage(_)));
        let record = controller.find_service(ServiceId(11)).expect("record");
        assert_eq!(record.state, ServiceLifecycleState::Starting);
    }

    #[test]
    fn stale_pid_fault_notification_cannot_clear_live_instance() {
        let mut controller = ServiceLifecycleController::new();
        controller.services[0] = ServiceRecord {
            service: ServiceId(12),
            state: ServiceLifecycleState::Running,
            authoritative_generation: InstanceGeneration(4),
            live: Some(LiveServiceInstance {
                pid: 123,
                tid: 9,
                domain_id: 123,
                generation: InstanceGeneration(4),
                scheduler_slot: 2,
            }),
        };

        let err = controller
            .notify_instance_faulted(ServiceId(12), 777)
            .unwrap_err();
        assert!(matches!(err, LifecycleControlError::StaleInstance(_)));
        let record = controller.find_service(ServiceId(12)).expect("record");
        assert_eq!(record.state, ServiceLifecycleState::Running);
        assert_eq!(record.live.expect("live").pid, 123);
    }

    #[test]
    fn fault_notification_queue_full_still_commits_terminal_fault_event() {
        let mut controller = ServiceLifecycleController::new();
        controller.services[0] = ServiceRecord {
            service: ServiceId(13),
            state: ServiceLifecycleState::Running,
            authoritative_generation: InstanceGeneration(1),
            live: Some(LiveServiceInstance {
                pid: 55,
                tid: 5,
                domain_id: 55,
                generation: InstanceGeneration(1),
                scheduler_slot: 0,
            }),
        };
        let full_event = LifecycleEvent::new(
            ServiceInstanceId::new(
                ServiceId(13),
                InstanceGeneration(1),
                ProcessId(55),
                DomainId(55),
            ),
            LifecycleEventKind::Ready,
        );
        controller.pending = [Some(full_event); SERVICE_PENDING_EVENTS];
        controller.pending_count = SERVICE_PENDING_EVENTS;

        let event = controller
            .notify_instance_faulted(ServiceId(13), 55)
            .expect("faulted event");
        assert_eq!(event.kind, LifecycleEventKind::Faulted);
        assert_eq!(event.instance.pid.0, 55);
        let record = controller.find_service(ServiceId(13)).expect("record");
        assert_eq!(record.state, ServiceLifecycleState::Faulted);
        assert!(record.live.is_none());
        assert!(controller.pending.iter().flatten().any(|queued| queued.kind
            == LifecycleEventKind::Faulted
            && queued.instance.pid.0 == 55));
    }

    #[test]
    fn faulting_live_process_lookup_returns_supervised_fault_event() {
        let mut controller = ServiceLifecycleController::new();
        controller.services[0] = ServiceRecord {
            service: ServiceId(14),
            state: ServiceLifecycleState::Running,
            authoritative_generation: InstanceGeneration(3),
            live: Some(LiveServiceInstance {
                pid: 300,
                tid: 1,
                domain_id: 300,
                generation: InstanceGeneration(3),
                scheduler_slot: 0,
            }),
        };
        let event = controller
            .notify_faulted_live_process(300, 17)
            .expect("notify")
            .expect("event");
        assert_eq!(event.kind, LifecycleEventKind::Faulted);
        assert_eq!(event.status_code, 17);
        assert_eq!(controller.live_pid(ServiceId(14)), None);
    }

    /// The fault notice only retires the live record; the teardown that follows it revokes.
    #[test]
    fn block_capability_is_revoked_by_the_teardown_after_a_fault() {
        let mut controller = ServiceLifecycleController::new();
        controller.services[0] = ServiceRecord {
            service: STORAGE_SERVICE_ID,
            state: ServiceLifecycleState::Running,
            authoritative_generation: InstanceGeneration(1),
            live: Some(LiveServiceInstance {
                pid: 77,
                tid: 1,
                domain_id: 77,
                generation: InstanceGeneration(1),
                scheduler_slot: 0,
            }),
        };
        unsafe { lifecycle_capabilities_mut() }
            .block_device
            .grant_block_device_capability(77, STORAGE_BLOCK_DEVICE_ID)
            .expect("grant");
        let handle = controller
            .acquire_block_device_capability(77, STORAGE_BLOCK_DEVICE_ID)
            .expect("acquire");
        controller
            .notify_faulted_live_process(77, 0)
            .expect("faulted lookup")
            .expect("event");
        assert_eq!(
            controller.authorize_block_device_request(77, handle, STORAGE_BLOCK_DEVICE_ID),
            Ok(())
        );
        assert_eq!(crate::service::capability::on_holder_exit(77), 1);
        assert_eq!(
            controller.authorize_block_device_request(77, handle, STORAGE_BLOCK_DEVICE_ID),
            Err(LifecycleControlError::StaleHandle)
        );
    }

    #[test]
    fn registry_holds_sixteen_services_and_refuses_the_seventeenth() {
        assert_eq!(SERVICE_REGISTRY_CAPACITY, 16);
        let mut controller = ServiceLifecycleController::new();
        for id in 1..=16 {
            controller
                .declare_service(ServiceId(id))
                .expect("declare within capacity");
        }
        assert_eq!(
            controller.declare_service(ServiceId(17)),
            Err("service registry capacity exceeded")
        );
        assert!(controller.find_service(ServiceId(17)).is_none());
        for id in 1..=16 {
            assert!(controller.find_service(ServiceId(id)).is_some());
        }
        assert_eq!(
            controller.declare_service(ServiceId(8)),
            Err("service was already declared")
        );
    }

    /// Slot 7 at the last generation is never issued by the host tests' work-set table, so
    /// signalling it is a no-op there.
    fn stop_wake_binding() -> WorkSetBinding {
        let id = clean_slate_native_abi::WorkSetId::new(7, u32::MAX).expect("work-set id");
        WorkSetBinding::for_test(id)
    }

    #[test]
    fn stop_is_a_notice_with_a_deadline_and_the_instance_keeps_running() {
        let mut controller = ServiceLifecycleController::new();
        controller.services[0] = live_record(ServiceId(40), 140);
        assert_eq!(controller.stop_deadline_for_pid(140), Ok(None));
        assert_eq!(
            controller.bind_stop_wake(140, stop_wake_binding(), 3),
            Ok(false)
        );
        let mut allocator = test_allocator();
        let result = controller
            .handle_control_request_at(
                &mut allocator,
                0,
                ControlRequest::new(ServiceId(40), ControlRequestKind::Stop),
                Some(1_000),
            )
            .expect("stop");
        assert_eq!(result.event, None);
        let record = controller.find_service(ServiceId(40)).expect("record");
        assert_eq!(record.state, ServiceLifecycleState::Stopping);
        assert_eq!(record.live.expect("still live").pid, 140);
        assert_eq!(
            controller.stop_deadline_for_pid(140),
            Ok(Some(1_000 + SERVICE_STOP_GRACE_NS))
        );
        assert_eq!(controller.stops[0].wake, Some((stop_wake_binding(), 3)));
        // Binding again once the notice is out asks the caller to set the bit at once.
        assert_eq!(
            controller.bind_stop_wake(140, stop_wake_binding(), 4),
            Ok(true)
        );
        // Nobody else learns of it, and a second stop is refused.
        assert_eq!(
            controller.stop_deadline_for_pid(141),
            Err(StopNoticeRefusal::NotAServiceInstance)
        );
        assert!(matches!(
            controller.handle_control_request_at(
                &mut allocator,
                0,
                ControlRequest::new(ServiceId(40), ControlRequestKind::Stop),
                Some(2_000),
            ),
            Err(LifecycleControlError::InvalidTransition(_))
        ));
        assert_eq!(
            controller.stop_deadline_for_pid(140),
            Ok(Some(1_000 + SERVICE_STOP_GRACE_NS))
        );
    }

    #[test]
    fn without_a_clock_stop_terminates_at_once() {
        let mut controller = ServiceLifecycleController::new();
        // pid 0 cannot be torn down on the host, which shows the terminate was attempted.
        controller.services[0] = live_record(ServiceId(41), 0);
        let mut allocator = test_allocator();
        let error = controller
            .handle_control_request_at(
                &mut allocator,
                0,
                ControlRequest::new(ServiceId(41), ControlRequestKind::Stop),
                None,
            )
            .unwrap_err();
        assert!(matches!(error, LifecycleControlError::TeardownFailed(_)));
        assert_eq!(controller.stop_deadline_for_pid(0), Ok(None));
    }

    /// #374: BusyBox cannot hear the notice, so a Linux row's `Stop` ends it at once even with
    /// a clock, rather than holding the ordered stop for the whole grace period.
    #[test]
    fn a_linux_row_is_stopped_at_once_and_a_native_row_gets_the_notice() {
        use clean_slate_service_fixtures::manifest::SYSTEM_SHELL_SPEC;
        use clean_slate_service_fixtures::STORAGE_SERVICE_ID;

        // #392: the default shell row is native, and is ended at once as BusyBox is.
        let default = ServiceLifecycleController::new();
        assert!(SYSTEM_MANIFEST.contains(&SYSTEM_SHELL_SPEC));
        assert!(!default.hears_stop_notice(SYSTEM_SHELL_SPEC.id));
        assert!(default.hears_stop_notice(STORAGE_SERVICE_ID));
        // The BusyBox rows exist only with the Linux personality (#441).
        #[cfg(clean_slate_linux)]
        a_busybox_row_is_stopped_at_once();
    }

    #[cfg(clean_slate_linux)]
    fn a_busybox_row_is_stopped_at_once() {
        use clean_slate_service_fixtures::manifest::{BUSYBOX_SHELL_SPEC, BUSYBOX_SYSTEM_MANIFEST};
        use clean_slate_service_fixtures::STORAGE_SERVICE_ID;

        let mut controller = ServiceLifecycleController::new();
        controller.use_scenario_manifest(BUSYBOX_SYSTEM_MANIFEST);
        assert!(!controller.hears_stop_notice(BUSYBOX_SHELL_SPEC.id));
        assert!(controller.hears_stop_notice(STORAGE_SERVICE_ID));
        assert!(
            controller.hears_stop_notice(ServiceId(40)),
            "a row outside the manifest hears it"
        );
        // pid 0 cannot be torn down on the host, which shows the terminate was attempted.
        controller.services[0] = live_record(BUSYBOX_SHELL_SPEC.id, 0);
        let mut allocator = test_allocator();
        let error = controller
            .handle_control_request_at(
                &mut allocator,
                0,
                ControlRequest::new(BUSYBOX_SHELL_SPEC.id, ControlRequestKind::Stop),
                Some(1_000),
            )
            .unwrap_err();
        assert!(matches!(error, LifecycleControlError::TeardownFailed(_)));
        assert_eq!(controller.stop_deadline_for_pid(0), Ok(None));
    }

    #[test]
    fn a_stop_deadline_is_kept_only_once_it_has_passed() {
        let mut controller = ServiceLifecycleController::new();
        controller.services[0] = live_record(ServiceId(42), 0);
        controller.services[1] = live_record(ServiceId(43), 143);
        let mut allocator = test_allocator();
        controller
            .handle_control_request_at(
                &mut allocator,
                0,
                ControlRequest::new(ServiceId(42), ControlRequestKind::Stop),
                Some(10),
            )
            .expect("stop");
        let deadline = 10 + SERVICE_STOP_GRACE_NS;
        assert_eq!(
            controller.terminate_overdue_stops(&mut allocator, deadline - 1),
            0
        );
        assert_eq!(
            controller
                .find_service(ServiceId(42))
                .expect("record")
                .state,
            ServiceLifecycleState::Stopping
        );
        // At the deadline the kernel terminates it (pid 0 cannot be torn down on the host,
        // so the instance stays and nothing is queued). The running service is untouched.
        assert_eq!(
            controller.terminate_overdue_stops(&mut allocator, deadline),
            0
        );
        assert_eq!(controller.pending_count, 0);
        assert_eq!(
            controller
                .find_service(ServiceId(43))
                .expect("record")
                .state,
            ServiceLifecycleState::Running
        );
    }

    #[test]
    fn a_notice_from_an_earlier_instance_does_not_reach_the_next() {
        let mut controller = ServiceLifecycleController::new();
        controller.services[0] = live_record(ServiceId(44), 144);
        controller.stops[0] = StopNotice {
            pid: 99,
            deadline_ns: Some(5),
            wake: Some((stop_wake_binding(), 1)),
        };
        assert_eq!(controller.stop_deadline_for_pid(144), Ok(None));
        let mut allocator = test_allocator();
        assert_eq!(
            controller.terminate_overdue_stops(&mut allocator, u64::MAX),
            0
        );
        assert_eq!(
            controller.bind_stop_wake(144, stop_wake_binding(), 2),
            Ok(false)
        );
        assert_eq!(controller.stops[0].pid, 144);
        assert_eq!(controller.stops[0].deadline_ns, None);
    }

    #[test]
    fn the_exit_trap_answers_a_stop_and_is_a_failure_otherwise() {
        let mut controller = ServiceLifecycleController::new();
        controller.services[0] = live_record(ServiceId(45), 145);
        controller.services[1] = live_record(ServiceId(46), 146);
        controller.services[0].state = ServiceLifecycleState::Stopping;
        let stopped = controller
            .notify_exit_trap_live_process(145, 0, 0)
            .expect("published")
            .expect("event");
        assert_eq!(stopped.kind, LifecycleEventKind::Exited);
        assert_eq!(stopped.status_code, 0);
        assert_eq!(
            controller
                .find_service(ServiceId(45))
                .expect("record")
                .state,
            ServiceLifecycleState::Exited
        );
        let failed = controller
            .notify_exit_trap_live_process(146, 0, 0)
            .expect("published")
            .expect("event");
        assert_eq!(failed.kind, LifecycleEventKind::Faulted);
        assert_eq!(
            controller.notify_exit_trap_live_process(999, 0, 0),
            Ok(None)
        );
        // A real fault while stopping is still a fault.
        controller.services[2] = live_record(ServiceId(47), 147);
        controller.services[2].state = ServiceLifecycleState::Stopping;
        let crashed = controller
            .notify_faulted_live_process(147, 14)
            .expect("published")
            .expect("event");
        assert_eq!(crashed.kind, LifecycleEventKind::Faulted);
    }

    /// #568: a one-shot row's running instance that exits with code 0 is done (`Exited`); a
    /// nonzero code, an exit before its ready report, and the same exit from any other row are
    /// failures.
    #[test]
    fn a_one_shot_rows_clean_exit_after_ready_is_done_and_anything_else_a_failure() {
        use clean_slate_service_fixtures::{FILE_PICKER_SERVICE_ID, SETTINGS_APPLY_SERVICE_ID};

        let exit = |state: ServiceLifecycleState, service: ServiceId, code: u64| {
            let mut controller = ServiceLifecycleController::new();
            controller.use_scenario_manifest(SYSTEM_TERMINAL_DESKTOP_MANIFEST);
            controller.services[0] = live_record(service, 160);
            controller.services[0].state = state;
            let event = controller
                .notify_exit_trap_live_process(160, 0, code)
                .expect("published")
                .expect("event");
            assert_eq!(
                controller.services[0].live, None,
                "the instance is gone either way"
            );
            event.kind
        };
        let running = ServiceLifecycleState::Running;
        assert_eq!(
            exit(running, SETTINGS_APPLY_SERVICE_ID, 0),
            LifecycleEventKind::Exited
        );
        // Only the low 32 bits are the code, as native spawn reads them.
        assert_eq!(exit_code_of(1 << 32), 0);
        assert_eq!(
            exit(running, SETTINGS_APPLY_SERVICE_ID, 1 << 32),
            LifecycleEventKind::Exited
        );
        assert_eq!(
            exit(running, SETTINGS_APPLY_SERVICE_ID, (1 << 32) | 1),
            LifecycleEventKind::Faulted
        );
        assert_eq!(
            exit(running, SETTINGS_APPLY_SERVICE_ID, 1),
            LifecycleEventKind::Faulted
        );
        assert_eq!(
            exit(
                ServiceLifecycleState::Starting,
                SETTINGS_APPLY_SERVICE_ID,
                0
            ),
            LifecycleEventKind::Faulted
        );
        assert_eq!(
            exit(running, FILE_PICKER_SERVICE_ID, 0),
            LifecycleEventKind::Faulted
        );
        // Once a system stop has begun every exit is `Exited`, a one-shot row's failed one
        // too (#406): nothing restarts in a stop, and init logs it `stop … ok`.
        let mut controller = ServiceLifecycleController::new();
        controller.use_scenario_manifest(SYSTEM_TERMINAL_DESKTOP_MANIFEST);
        controller.services[0] = live_record(SETTINGS_APPLY_SERVICE_ID, 161);
        controller.system_stopping = true;
        assert_eq!(
            controller
                .notify_exit_trap_live_process(161, 0, 1)
                .expect("published")
                .expect("event")
                .kind,
            LifecycleEventKind::Exited
        );
    }

    /// #406: once init has begun a system stop, a row that exits before its own `Stop` (the
    /// terminal's shell, hung up when the terminal stops first) has stopped cleanly; a fault in
    /// a system stop is still a fault.
    #[test]
    fn an_exit_during_a_system_stop_is_a_clean_stop_and_a_fault_is_not() {
        let mut controller = ServiceLifecycleController::new();
        controller.services[0] = live_record(ServiceId(48), 148);
        controller.services[1] = live_record(ServiceId(49), 149);
        controller.services[2] = live_record(ServiceId(50), 150);
        assert!(!controller.system_stopping);
        // Init's first `Stop` begins the system stop; row 48 gets its notice.
        let mut allocator = test_allocator();
        controller
            .handle_control_request_at(
                &mut allocator,
                1,
                ControlRequest::new(ServiceId(48), ControlRequestKind::Stop),
                Some(1_000),
            )
            .expect("stop");
        assert!(controller.system_stopping);
        let hung_up = controller
            .notify_exit_trap_live_process(149, 0, 0)
            .expect("published")
            .expect("event");
        assert_eq!(hung_up.kind, LifecycleEventKind::Exited);
        assert_eq!(hung_up.status_code, 0);
        assert_eq!(
            controller
                .find_service(ServiceId(49))
                .expect("record")
                .state,
            ServiceLifecycleState::Exited
        );
        let crashed = controller
            .notify_faulted_live_process(150, 14)
            .expect("published")
            .expect("event");
        assert_eq!(crashed.kind, LifecycleEventKind::Faulted);
        controller.clear();
        assert!(!controller.system_stopping);
    }

    fn live_record(service: ServiceId, pid: u64) -> ServiceRecord {
        ServiceRecord {
            service,
            state: ServiceLifecycleState::Running,
            authoritative_generation: InstanceGeneration(1),
            live: Some(LiveServiceInstance {
                pid,
                tid: 1,
                domain_id: pid,
                generation: InstanceGeneration(1),
                scheduler_slot: 0,
            }),
        }
    }

    fn event_for(service: ServiceId, pid: u64, kind: LifecycleEventKind) -> LifecycleEvent {
        LifecycleEvent::new(
            ServiceInstanceId::new(
                service,
                InstanceGeneration(1),
                ProcessId(pid),
                DomainId(pid),
            ),
            kind,
        )
    }

    /// Runs `queue` and returns how many lifecycle wakes it requested.
    fn wakes_during(queue: impl FnOnce()) -> u64 {
        let before = crate::service::lifecycle_wait::test_wake_count();
        queue();
        crate::service::lifecycle_wait::test_wake_count() - before
    }

    #[test]
    fn every_queued_message_wakes_lifecycle_waiters() {
        let mut controller = ServiceLifecycleController::new();
        controller.services[0] = ServiceRecord {
            state: ServiceLifecycleState::Starting,
            ..live_record(ServiceId(20), 60)
        };
        assert_eq!(
            wakes_during(|| controller.notify_instance_ready(ServiceId(20)).unwrap()),
            1
        );
        assert_eq!(
            wakes_during(|| controller
                .replay_pending_lifecycle_event(event_for(
                    ServiceId(21),
                    61,
                    LifecycleEventKind::Ready
                ))
                .unwrap()),
            1
        );
        assert_eq!(
            wakes_during(|| {
                controller.notify_faulted_live_process(60, 3).unwrap();
            }),
            1
        );
    }

    #[test]
    fn a_full_queue_wakes_only_when_a_message_is_stored() {
        // Full of non-terminal events: a ready notification is refused and wakes nobody.
        let mut controller = ServiceLifecycleController::new();
        controller.services[0] = ServiceRecord {
            state: ServiceLifecycleState::Starting,
            ..live_record(ServiceId(22), 62)
        };
        controller.pending =
            [Some(event_for(ServiceId(30), 1, LifecycleEventKind::Ready)); SERVICE_PENDING_EVENTS];
        controller.pending_count = SERVICE_PENDING_EVENTS;
        assert_eq!(
            wakes_during(|| {
                controller.notify_instance_ready(ServiceId(22)).unwrap_err();
            }),
            0
        );
        // A terminal event replaces a non-terminal one.
        controller.services[0].state = ServiceLifecycleState::Running;
        assert_eq!(
            wakes_during(|| {
                controller.notify_faulted_live_process(62, 0).unwrap();
            }),
            1
        );

        // Full of other services' terminal events: the first slot is overwritten.
        let mut controller = ServiceLifecycleController::new();
        controller.services[0] = live_record(ServiceId(23), 63);
        controller.pending =
            [Some(event_for(ServiceId(31), 2, LifecycleEventKind::Exited)); SERVICE_PENDING_EVENTS];
        controller.pending_count = SERVICE_PENDING_EVENTS;
        assert_eq!(
            wakes_during(|| {
                controller.notify_faulted_live_process(63, 0).unwrap();
            }),
            1
        );
        assert_eq!(
            controller.pending[0].map(|event| event.instance.service),
            Some(ServiceId(23))
        );

        // A count that says full over an empty slot still stores and wakes.
        let mut controller = ServiceLifecycleController::new();
        controller.services[0] = live_record(ServiceId(24), 64);
        controller.pending_count = SERVICE_PENDING_EVENTS;
        assert_eq!(
            wakes_during(|| {
                controller.notify_faulted_live_process(64, 0).unwrap();
            }),
            1
        );
    }

    #[test]
    fn pending_service_peek_is_authorized_like_a_poll_and_consumes_nothing() {
        let mut controller = ServiceLifecycleController::new();
        let capability = controller
            .grant_lifecycle_control_capability(100, &[ServiceId(25)])
            .expect("grant capability");
        assert_eq!(
            controller.pending_service_authorized(100, capability),
            Ok(None)
        );

        controller
            .replay_pending_lifecycle_event(event_for(
                ServiceId(25),
                65,
                LifecycleEventKind::Exited,
            ))
            .unwrap();
        assert_eq!(
            controller.pending_service_authorized(100, capability),
            Ok(Some(ServiceId(25)))
        );
        assert_eq!(
            controller.pending_service_authorized(100, capability),
            Ok(Some(ServiceId(25)))
        );

        // Another process holding the same handle value, a handle of the wrong slot or
        // generation, and a revoked capability are all refused.
        assert_eq!(
            controller.pending_service_authorized(101, capability),
            Err(LifecycleControlError::Unauthorized)
        );
        use crate::service::capability::LifecycleControlHandleParts;
        let parts = LifecycleControlHandleParts::decode(capability).expect("lifecycle handle");
        let wrong_generation = LifecycleControlHandleParts {
            capability_generation: parts.capability_generation + 1,
            ..parts
        }
        .encode();
        assert_eq!(
            controller.pending_service_authorized(100, wrong_generation),
            Err(LifecycleControlError::StaleHandle)
        );
        assert_eq!(
            controller.pending_service_authorized(100, 0xffff),
            Err(LifecycleControlError::InvalidHandle)
        );
        let block_handle = unsafe { lifecycle_capabilities_mut() }
            .block_device
            .grant_block_device_capability(101, STORAGE_BLOCK_DEVICE_ID)
            .expect("grant block capability");
        assert_eq!(
            controller.pending_service_authorized(101, block_handle),
            Err(LifecycleControlError::InvalidHandle),
            "a block-device handle is not a lifecycle handle, whoever holds it (#288)"
        );
        let holder_block_handle = unsafe { lifecycle_capabilities_mut() }
            .block_device
            .grant_block_device_capability(100, STORAGE_BLOCK_DEVICE_ID)
            .expect("grant block capability to the lifecycle holder");
        assert_eq!(
            controller.pending_service_authorized(100, holder_block_handle),
            Err(LifecycleControlError::InvalidHandle),
            "the lifecycle holder's own block-device handle does not alias its lifecycle handle"
        );
        assert_eq!(
            controller.pending_service_authorized(100, capability & 0xffff_ffff),
            Err(LifecycleControlError::InvalidHandle),
            "the lifecycle handle without its family tag is refused"
        );
        assert_eq!(
            controller.pending_service_authorized(100, capability | (1 << 40)),
            Err(LifecycleControlError::InvalidHandle),
            "a reserved bit set on the lifecycle handle is refused"
        );

        let event = controller
            .poll_pending_event_authorized(100, capability, ServiceId(25))
            .expect("poll")
            .expect("event");
        assert_eq!(event.instance.service, ServiceId(25));
        assert_eq!(
            controller.pending_service_authorized(100, capability),
            Ok(None)
        );

        unsafe { lifecycle_capabilities_mut() }
            .lifecycle_control
            .revoke_capabilities_for_pid(100);
        assert_eq!(
            controller.pending_service_authorized(100, capability),
            Err(LifecycleControlError::StaleHandle)
        );
    }

    fn starting_record(service: ServiceId, pid: u64, generation: u32) -> ServiceRecord {
        ServiceRecord {
            state: ServiceLifecycleState::Starting,
            authoritative_generation: InstanceGeneration(generation),
            live: Some(LiveServiceInstance {
                generation: InstanceGeneration(generation),
                ..live_record(service, pid).live.expect("live")
            }),
            ..live_record(service, pid)
        }
    }

    type ReadyObservable = (
        [ServiceRecord; SERVICE_REGISTRY_CAPACITY],
        [Option<LifecycleEvent>; SERVICE_PENDING_EVENTS],
        usize,
        [Option<LifecycleEvent>; SERVICE_REGISTRY_CAPACITY],
    );

    /// Everything a `SERVICE_READY` report may change.
    fn ready_observable(controller: &ServiceLifecycleController) -> ReadyObservable {
        (
            controller.services,
            controller.pending,
            controller.pending_count,
            controller.ready_pending,
        )
    }

    #[test]
    fn service_ready_from_a_starting_desktop_service_is_accepted() {
        // The report keys only on the live Starting instance of 0x5300, 0x5301 or 0x5302, so it
        // is accepted. Terminate from the resulting Running state is the path that stops a client
        // when the compositor exits, and it stays valid.
        for (id, pid) in [(0x5300u32, 80u64), (0x5301, 81), (0x5302, 82)] {
            let mut controller = ServiceLifecycleController::new();
            controller.services[0] = starting_record(ServiceId(id), pid, 1);
            let before_pending = controller.pending_count;
            let instance = controller
                .report_ready_from_pid(pid)
                .expect("desktop service ready is accepted");
            assert_eq!(instance.service, ServiceId(id));
            assert_eq!(controller.services[0].state, ServiceLifecycleState::Running);
            assert_eq!(controller.pending_count, before_pending);
            assert!(controller.ready_pending[0].is_some());
            let (next, generation) = apply_transition(
                ServiceLifecycleState::Running,
                InstanceGeneration(1),
                TransitionInput::Control(ControlRequestKind::Terminate),
                None,
            )
            .expect("terminate from running");
            assert_eq!(next, ServiceLifecycleState::Stopping);
            assert_eq!(generation, InstanceGeneration(1));
            let (faulted, _) = apply_transition(
                ServiceLifecycleState::Running,
                InstanceGeneration(1),
                TransitionInput::Event(LifecycleEventKind::Faulted),
                Some(instance),
            )
            .expect("fault from running");
            assert_eq!(faulted, ServiceLifecycleState::Faulted);
        }
    }

    #[test]
    fn service_ready_from_the_starting_live_instance_is_accepted_once() {
        let mut controller = ServiceLifecycleController::new();
        controller.services[1] = starting_record(STORAGE_SERVICE_ID, 70, 1);
        let mut accepted = None;
        assert_eq!(
            wakes_during(|| accepted = Some(controller.report_ready_from_pid(70))),
            1
        );
        let instance = accepted.unwrap().expect("accepted");
        assert_eq!(instance.service, STORAGE_SERVICE_ID);
        assert_eq!(instance.pid, ProcessId(70));
        assert_eq!(instance.generation, InstanceGeneration(1));
        assert_eq!(controller.services[1].state, ServiceLifecycleState::Running);
        assert_eq!(controller.pending_count, 0, "the shared queue is not used");

        // The same instance again, before and after its message is polled: refused, inert.
        for poll_first in [false, true] {
            if poll_first {
                let event = controller
                    .poll_pending_event(STORAGE_SERVICE_ID)
                    .unwrap()
                    .expect("ready message");
                assert_eq!(event.kind, LifecycleEventKind::Ready);
                assert_eq!(event.instance, instance);
                assert_eq!(controller.poll_pending_event(STORAGE_SERVICE_ID), Ok(None));
            }
            let before = ready_observable(&controller);
            let mut result = None;
            assert_eq!(
                wakes_during(|| result = Some(controller.report_ready_from_pid(70))),
                0
            );
            assert_eq!(result.unwrap(), Err(ServiceReadyRefusal::NotStarting));
            assert_eq!(ready_observable(&controller), before);
        }
    }

    #[test]
    fn service_ready_from_anything_but_a_live_service_instance_is_refused_inertly() {
        let mut controller = ServiceLifecycleController::new();
        controller.services[0] = starting_record(STORAGE_SERVICE_ID, 70, 1);
        // A lifecycle-control holder (init), and pids with no live instance at all.
        controller
            .grant_lifecycle_control_capability(100, &[STORAGE_SERVICE_ID])
            .expect("grant capability");
        // A faulted instance keeps its record but has no live pid.
        controller.services[1] = ServiceRecord {
            state: ServiceLifecycleState::Faulted,
            live: None,
            ..live_record(NETWORK_SERVICE_ID, 71)
        };
        for pid in [100, 71, 0, 9999] {
            let before = ready_observable(&controller);
            let mut result = None;
            assert_eq!(
                wakes_during(|| result = Some(controller.report_ready_from_pid(pid))),
                0
            );
            assert_eq!(
                result.unwrap(),
                Err(ServiceReadyRefusal::NotAServiceInstance),
                "pid {pid}"
            );
            assert_eq!(ready_observable(&controller), before);
        }
    }

    #[test]
    fn service_ready_outside_starting_is_refused_inertly() {
        for state in [
            ServiceLifecycleState::Running,
            ServiceLifecycleState::Stopping,
        ] {
            let mut controller = ServiceLifecycleController::new();
            controller.services[0] = ServiceRecord {
                state,
                ..starting_record(STORAGE_SERVICE_ID, 70, 1)
            };
            let before = ready_observable(&controller);
            let mut result = None;
            assert_eq!(
                wakes_during(|| result = Some(controller.report_ready_from_pid(70))),
                0
            );
            assert_eq!(result.unwrap(), Err(ServiceReadyRefusal::NotStarting));
            assert_eq!(ready_observable(&controller), before);
        }
    }

    #[test]
    fn service_ready_is_accepted_with_the_shared_queue_full() {
        let mut controller = ServiceLifecycleController::new();
        controller.services[0] = starting_record(NETWORK_SERVICE_ID, 72, 1);
        let full =
            [Some(event_for(ServiceId(30), 1, LifecycleEventKind::Exited)); SERVICE_PENDING_EVENTS];
        controller.pending = full;
        controller.pending_count = SERVICE_PENDING_EVENTS;
        assert_eq!(
            wakes_during(|| {
                controller.report_ready_from_pid(72).expect("accepted");
            }),
            1
        );
        assert_eq!(controller.services[0].state, ServiceLifecycleState::Running);
        assert_eq!(controller.pending, full, "queued messages are untouched");
        assert_eq!(controller.pending_count, SERVICE_PENDING_EVENTS);
        assert_eq!(
            controller
                .poll_pending_event(NETWORK_SERVICE_ID)
                .unwrap()
                .map(|event| event.kind),
            Some(LifecycleEventKind::Ready)
        );
    }

    #[test]
    fn at_most_one_ready_message_is_held_per_service_and_the_newest_wins() {
        let mut controller = ServiceLifecycleController::new();
        controller.services[0] = starting_record(STORAGE_SERVICE_ID, 70, 1);
        controller.report_ready_from_pid(70).expect("gen 1");
        // Replaced before anyone polled gen 1's message.
        controller.services[0] = starting_record(STORAGE_SERVICE_ID, 80, 2);
        controller.report_ready_from_pid(80).expect("gen 2");
        assert_eq!(
            controller.ready_pending.iter().flatten().count(),
            1,
            "one slot per service"
        );
        let event = controller
            .poll_pending_event(STORAGE_SERVICE_ID)
            .unwrap()
            .expect("ready");
        assert_eq!(event.instance.generation, InstanceGeneration(2));
        assert_eq!(event.instance.pid, ProcessId(80));
        assert_eq!(controller.poll_pending_event(STORAGE_SERVICE_ID), Ok(None));
    }

    #[test]
    fn ready_and_queued_messages_are_delivered_oldest_instance_first() {
        // Same instance: ready before its fault.
        let mut controller = ServiceLifecycleController::new();
        controller.services[0] = starting_record(STORAGE_SERVICE_ID, 70, 1);
        controller.report_ready_from_pid(70).expect("ready");
        controller
            .notify_faulted_live_process(70, 3)
            .expect("fault")
            .expect("event");
        let kinds: Vec<_> = core::iter::from_fn(|| {
            controller
                .poll_pending_event(STORAGE_SERVICE_ID)
                .unwrap()
                .map(|event| event.kind)
        })
        .collect();
        assert_eq!(
            kinds,
            [LifecycleEventKind::Ready, LifecycleEventKind::Faulted]
        );

        // An older instance's unpolled fault goes before the replacement's ready.
        let mut controller = ServiceLifecycleController::new();
        controller.services[0] = starting_record(STORAGE_SERVICE_ID, 70, 1);
        controller
            .notify_faulted_live_process(70, 3)
            .expect("fault")
            .expect("event");
        controller.services[0] = starting_record(STORAGE_SERVICE_ID, 80, 2);
        controller.report_ready_from_pid(80).expect("ready");
        let order: Vec<_> = core::iter::from_fn(|| {
            controller
                .poll_pending_event(STORAGE_SERVICE_ID)
                .unwrap()
                .map(|event| (event.kind, event.instance.generation.0))
        })
        .collect();
        assert_eq!(
            order,
            [
                (LifecycleEventKind::Faulted, 1),
                (LifecycleEventKind::Ready, 2)
            ]
        );
        assert_eq!(controller.pending_count, 0);
    }

    /// Report `status` as the live instance `pid`, the way the syscall handler does.
    fn report_health(
        controller: &mut ServiceLifecycleController,
        pid: u64,
        status: u32,
    ) -> Result<ServiceInstanceId, ServiceHealthRefusal> {
        let instance = controller.health_report_instance(pid)?;
        controller.store_health_report(instance, u64::from(status), 0);
        Ok(instance)
    }

    #[test]
    fn health_from_a_running_instance_is_held_once_per_service_and_the_newest_wins() {
        let mut controller = ServiceLifecycleController::new();
        controller.services[0] = starting_record(CONSOLE_SERVICE_ID, 70, 1);
        controller.report_ready_from_pid(70).expect("ready");
        let full =
            [Some(event_for(ServiceId(30), 1, LifecycleEventKind::Exited)); SERVICE_PENDING_EVENTS];
        controller.pending = full;
        controller.pending_count = SERVICE_PENDING_EVENTS;
        // Reports wake nobody and are not what a lifecycle wait returns for, unless unhealthy.
        let capability = controller
            .grant_lifecycle_control_capability(100, &[CONSOLE_SERVICE_ID])
            .expect("grant capability");
        assert_eq!(
            controller
                .poll_pending_event(CONSOLE_SERVICE_ID)
                .unwrap()
                .map(|e| e.kind),
            Some(LifecycleEventKind::Ready)
        );
        for status in [1, 2, 1] {
            assert_eq!(
                wakes_during(|| {
                    report_health(&mut controller, 70, status).expect("accepted");
                }),
                0
            );
            assert_eq!(
                controller.pending_service_authorized(100, capability),
                Ok(None)
            );
        }
        assert_eq!(controller.pending, full, "the shared queue is not used");
        assert_eq!(controller.health_pending.iter().flatten().count(), 1);
        let order: Vec<_> = core::iter::from_fn(|| {
            controller
                .poll_pending_event(CONSOLE_SERVICE_ID)
                .unwrap()
                .map(|event| (event.kind, event.status_code))
        })
        .collect();
        assert_eq!(order, [(LifecycleEventKind::HealthReported, 1)]);
        assert_eq!(
            wakes_during(|| {
                report_health(&mut controller, 70, 3).expect("accepted");
            }),
            1
        );
        assert_eq!(
            controller.pending_service_authorized(100, capability),
            Ok(Some(CONSOLE_SERVICE_ID))
        );
    }

    #[test]
    fn a_polled_report_carries_its_age() {
        let mut controller = ServiceLifecycleController::new();
        controller.services[0] = ServiceRecord {
            state: ServiceLifecycleState::Running,
            ..starting_record(CONSOLE_SERVICE_ID, 70, 1)
        };
        let instance = controller.health_report_instance(70).expect("running");
        controller.store_health_report(instance, 2, 5_000_000_000);
        let event = controller
            .take_health_report(0, Some(5_750_000_000))
            .expect("held");
        assert_eq!(
            clean_slate_native_abi::service_health::decode_event_status(event.status_code),
            (2, 750)
        );
        controller.store_health_report(instance, 1, 5_000_000_000);
        let event = controller.take_health_report(0, None).expect("held");
        assert_eq!(event.status_code, 1, "no clock: no age");
    }

    #[test]
    fn health_is_refused_inertly_unless_the_caller_is_a_running_instance() {
        for state in [
            ServiceLifecycleState::Starting,
            ServiceLifecycleState::Stopping,
        ] {
            let mut controller = ServiceLifecycleController::new();
            controller.services[0] = ServiceRecord {
                state,
                ..starting_record(CONSOLE_SERVICE_ID, 70, 1)
            };
            assert_eq!(
                controller.health_report_instance(70),
                Err(ServiceHealthRefusal::NotRunning),
                "{state:?}"
            );
        }
        let mut controller = ServiceLifecycleController::new();
        controller.services[0] = ServiceRecord {
            state: ServiceLifecycleState::Running,
            ..starting_record(CONSOLE_SERVICE_ID, 70, 1)
        };
        controller
            .grant_lifecycle_control_capability(100, &[CONSOLE_SERVICE_ID])
            .expect("grant capability");
        for pid in [100, 0, 9999] {
            assert_eq!(
                controller.health_report_instance(pid),
                Err(ServiceHealthRefusal::NotAServiceInstance),
                "pid {pid}"
            );
        }
        assert!(controller.health_pending.iter().all(Option::is_none));
    }

    #[test]
    fn health_goes_after_ready_and_before_the_same_instances_exit() {
        let mut controller = ServiceLifecycleController::new();
        let capability = controller
            .grant_lifecycle_control_capability(100, &[CONSOLE_SERVICE_ID])
            .expect("grant capability");
        controller.services[0] = starting_record(CONSOLE_SERVICE_ID, 70, 1);
        controller.report_ready_from_pid(70).expect("ready");
        report_health(&mut controller, 70, 3).expect("health");
        assert_eq!(
            controller.pending_service_authorized(100, capability),
            Ok(Some(CONSOLE_SERVICE_ID))
        );
        controller
            .notify_faulted_live_process(70, 3)
            .expect("fault")
            .expect("event");
        // The replacement's report goes after the old instance's fault.
        controller.services[0] = starting_record(CONSOLE_SERVICE_ID, 80, 2);
        controller.report_ready_from_pid(80).expect("ready gen 2");
        let order: Vec<_> = core::iter::from_fn(|| {
            controller
                .poll_pending_event(CONSOLE_SERVICE_ID)
                .unwrap()
                .map(|event| (event.kind, event.instance.generation.0))
        })
        .collect();
        // Gen 1's ready was replaced by gen 2's before anyone polled it.
        assert_eq!(
            order,
            [
                (LifecycleEventKind::HealthReported, 1),
                (LifecycleEventKind::Faulted, 1),
                (LifecycleEventKind::Ready, 2)
            ]
        );
        report_health(&mut controller, 80, 1).expect("health gen 2");
        controller.clear();
        assert!(controller.health_pending.iter().all(Option::is_none));
    }

    #[test]
    fn a_pending_ready_message_is_visible_to_an_authorized_peek_and_cleared_with_the_registry() {
        let mut controller = ServiceLifecycleController::new();
        let capability = controller
            .grant_lifecycle_control_capability(100, &[NETWORK_SERVICE_ID])
            .expect("grant capability");
        controller.services[2] = starting_record(NETWORK_SERVICE_ID, 72, 1);
        controller.report_ready_from_pid(72).expect("ready");
        assert_eq!(
            controller.pending_service_authorized(100, capability),
            Ok(Some(NETWORK_SERVICE_ID))
        );
        assert_eq!(
            controller.pending_service_authorized(101, capability),
            Err(LifecycleControlError::Unauthorized)
        );
        controller.clear();
        assert!(controller.ready_pending.iter().all(Option::is_none));
    }

    #[test]
    fn block_capability_does_not_transfer_to_replacement_instance() {
        let mut controller = ServiceLifecycleController::new();
        controller.services[0] = ServiceRecord {
            service: STORAGE_SERVICE_ID,
            state: ServiceLifecycleState::Running,
            authoritative_generation: InstanceGeneration(2),
            live: Some(LiveServiceInstance {
                pid: 80,
                tid: 1,
                domain_id: 80,
                generation: InstanceGeneration(2),
                scheduler_slot: 0,
            }),
        };
        let handle = unsafe { lifecycle_capabilities_mut() }
            .block_device
            .grant_block_device_capability(80, STORAGE_BLOCK_DEVICE_ID)
            .expect("grant");
        unsafe { lifecycle_capabilities_mut() }
            .block_device
            .revoke_capabilities_for_pid(80);
        controller.services[0].live = Some(LiveServiceInstance {
            pid: 81,
            tid: 2,
            domain_id: 81,
            generation: InstanceGeneration(3),
            scheduler_slot: 1,
        });
        unsafe { lifecycle_capabilities_mut() }
            .block_device
            .grant_block_device_capability(81, STORAGE_BLOCK_DEVICE_ID)
            .expect("grant replacement");
        assert_eq!(
            controller.authorize_block_device_request(81, handle, STORAGE_BLOCK_DEVICE_ID),
            Err(LifecycleControlError::StaleHandle)
        );
    }

    /// #521: while a controller method that calls out runs, the controller global is refused,
    /// to readers too.
    #[test]
    #[should_panic(expected = "taken again inside a controller method (#521)")]
    fn the_controller_is_refused_inside_a_controller_method() {
        let _held = HELD.enter();
        with_service_lifecycle_controller(|controller| controller.live_pid(NETWORK_SERVICE_ID));
    }

    /// A controller whose storage row has a live instance, pid 80, in `state`.
    fn controller_with_live_storage(state: ServiceLifecycleState) -> ServiceLifecycleController {
        let mut controller = ServiceLifecycleController::new();
        controller.services[0] = ServiceRecord {
            service: STORAGE_SERVICE_ID,
            state,
            authoritative_generation: InstanceGeneration(2),
            live: Some(LiveServiceInstance {
                pid: 80,
                tid: 1,
                domain_id: 80,
                generation: InstanceGeneration(2),
                scheduler_slot: 0,
            }),
        };
        controller
    }

    /// #576's probe: a read of the controller global, run at the lifecycle wake a counted
    /// method calls out to, as a second borrow reached from there would be.
    fn read_the_controller_at_the_wake() {
        crate::sync::held::set_probe(|| {
            with_service_lifecycle_controller(|controller| controller.live_pid(NETWORK_SERVICE_ID));
        });
    }

    #[test]
    #[should_panic(expected = "taken again inside a controller method (#521)")]
    fn push_pending_refuses_the_controller_at_its_wake() {
        let mut controller = ServiceLifecycleController::new();
        read_the_controller_at_the_wake();
        let _ = controller.replay_pending_lifecycle_event(event_for(
            STORAGE_SERVICE_ID,
            80,
            LifecycleEventKind::Ready,
        ));
    }

    /// A full queue, so [`ServiceLifecycleController::push_pending`] refuses before its own
    /// wake and [`ServiceLifecycleController::push_terminal_pending`]'s fallback wakes run under
    /// its count alone.
    fn controller_with_full_queue(kind: LifecycleEventKind) -> ServiceLifecycleController {
        let mut controller = ServiceLifecycleController::new();
        controller.pending = [Some(event_for(ServiceId(31), 2, kind)); SERVICE_PENDING_EVENTS];
        controller.pending_count = SERVICE_PENDING_EVENTS;
        controller
    }

    /// The fallback that replaces a queued event that is not terminal.
    #[test]
    #[should_panic(expected = "taken again inside a controller method (#521)")]
    fn push_terminal_pending_refuses_the_controller_at_its_replacing_wake() {
        let mut controller = controller_with_full_queue(LifecycleEventKind::Ready);
        read_the_controller_at_the_wake();
        let _ = controller.push_terminal_pending(event_for(
            STORAGE_SERVICE_ID,
            80,
            LifecycleEventKind::Faulted,
        ));
    }

    /// The fallback that takes an empty slot the count did not account for.
    #[test]
    #[should_panic(expected = "taken again inside a controller method (#521)")]
    fn push_terminal_pending_refuses_the_controller_at_its_empty_slot_wake() {
        let mut controller = controller_with_full_queue(LifecycleEventKind::Exited);
        controller.pending[SERVICE_PENDING_EVENTS - 1] = None;
        read_the_controller_at_the_wake();
        let _ = controller.push_terminal_pending(event_for(
            STORAGE_SERVICE_ID,
            80,
            LifecycleEventKind::Faulted,
        ));
    }

    /// The fallback that overwrites the first slot of a queue of other services' terminal events.
    #[test]
    #[should_panic(expected = "taken again inside a controller method (#521)")]
    fn push_terminal_pending_refuses_the_controller_at_its_overwriting_wake() {
        let mut controller = controller_with_full_queue(LifecycleEventKind::Exited);
        read_the_controller_at_the_wake();
        let _ = controller.push_terminal_pending(event_for(
            STORAGE_SERVICE_ID,
            80,
            LifecycleEventKind::Faulted,
        ));
    }

    /// The three fallbacks above store the event where the comments say, so each test reaches
    /// the wake it names.
    #[test]
    fn push_terminal_pending_fallbacks_store_the_event_where_expected() {
        let event = event_for(STORAGE_SERVICE_ID, 80, LifecycleEventKind::Faulted);

        let mut replacing = controller_with_full_queue(LifecycleEventKind::Ready);
        replacing.push_terminal_pending(event).expect("replace");
        assert_eq!(replacing.pending[0], Some(event));

        let mut empty_slot = controller_with_full_queue(LifecycleEventKind::Exited);
        empty_slot.pending[SERVICE_PENDING_EVENTS - 1] = None;
        empty_slot.push_terminal_pending(event).expect("empty slot");
        assert_eq!(empty_slot.pending[SERVICE_PENDING_EVENTS - 1], Some(event));
        assert_eq!(
            empty_slot.pending[0].map(|queued| queued.kind),
            Some(LifecycleEventKind::Exited)
        );

        let mut overwriting = controller_with_full_queue(LifecycleEventKind::Exited);
        overwriting.push_terminal_pending(event).expect("overwrite");
        assert_eq!(overwriting.pending[0], Some(event));
        assert_eq!(overwriting.pending_count, SERVICE_PENDING_EVENTS);
    }

    #[test]
    #[should_panic(expected = "taken again inside a controller method (#521)")]
    fn report_ready_from_pid_refuses_the_controller_at_its_wake() {
        let mut controller = controller_with_live_storage(ServiceLifecycleState::Starting);
        read_the_controller_at_the_wake();
        let _ = controller.report_ready_from_pid(80);
    }

    #[test]
    #[should_panic(expected = "taken again inside a controller method (#521)")]
    fn store_health_report_refuses_the_controller_at_its_wake() {
        let mut controller = controller_with_live_storage(ServiceLifecycleState::Running);
        let instance = controller.health_report_instance(80).expect("running");
        read_the_controller_at_the_wake();
        controller.store_health_report(instance, HEALTH_STATUS_UNHEALTHY, 0);
    }

    /// Without a counted method running, the same probe reads the controller.
    #[test]
    fn the_probe_reads_the_controller_outside_a_controller_method() {
        read_the_controller_at_the_wake();
        crate::service::lifecycle_wait::wake_lifecycle_waiters();
    }

    /// #459 with #576: the hand-over steps `start_service` reaches while it holds the
    /// controller (the launch page's mint, its refusal record, the launch audit's count) take
    /// neither the controller nor the registry. `finish_start` and the arm run outside it.
    #[test]
    fn the_hand_over_steps_inside_a_start_take_no_controller() {
        use crate::service::handover::{attach_for_launch, attached_to, hand_overs, Staged};
        use clean_slate_capability::{HolderId, Rights};
        let documents = clean_slate_service_fixtures::DOCUMENTS_SERVICE_ID;
        let requester = HolderId(0x7_0459);
        let staged = Staged {
            requester,
            requester_generation: 1,
            target: documents,
            rights: Rights::READ,
            parent: 0x0001_0003,
            parent_resource: clean_slate_native_abi::directory::HOME_DIRECTORY_ID,
            file: (1 << 63) + 9,
            name: [b'a'; clean_slate_native_abi::handover::HANDED_OVER_NAME_MAX],
            name_len: 1,
        };
        hand_overs().stage(staged, |_| Some(1)).unwrap();
        hand_overs()
            .arm(requester, Some(1), documents)
            .expect("armed");
        {
            let _held = HELD.enter();
            // The requester is no live instance here, so the mint is refused and recorded.
            assert!(attach_for_launch(0x7_0460, documents).is_err());
            assert!(!attached_to(0x7_0460));
        }
        assert!(hand_overs().finish().is_some());
    }

    #[test]
    fn the_controller_is_handed_out_again_once_the_method_returns() {
        {
            let _outer = HELD.enter();
            let _nested = HELD.enter();
        }
        assert_eq!(
            with_service_lifecycle_controller(|controller| controller.live_pid(NETWORK_SERVICE_ID)),
            None
        );
        let _ = unsafe { service_lifecycle_controller_mut() };
    }

    /// #521: a row's network client grant is applied inside the controller's launch, so it is
    /// given the live network instance's generation instead of looking it up through the
    /// controller global, which the launch holds.
    #[test]
    fn a_network_client_grant_at_launch_does_not_take_the_controller_again() {
        const PID: u64 = 4_521;
        const ROW: ServiceId = ServiceId(0x0000_5400);
        crate::process::register_test_process(PID);
        let mut controller = ServiceLifecycleController::new();
        controller
            .apply_instance_grants_with_rollback(
                PID,
                ROW,
                &[Grant::NativeNetworkClient],
                InstanceGeneration(1),
                |_| panic!("the grant must not roll back"),
            )
            .expect("network client grant");
        assert_eq!(
            crate::service::net_app::app_of_live(PID),
            u64::from(ROW.0),
            "the grant attributed the instance to its row"
        );
    }

    /// #576: a Linux launch's network grant is bound to the network service generation its
    /// caller passes, so a launch inside a controller method makes it without taking the
    /// controller again; with none it fails, as the lookup's refusal did.
    #[cfg(clean_slate_linux_socket)]
    #[test]
    fn a_linux_network_grant_at_launch_does_not_take_the_controller_again() {
        use crate::process::linux_socket::grant_linux_network_capabilities;
        use clean_slate_capability::{HolderId, ResourceClass};
        const PID: u64 = 4_576;
        let _held = HELD.enter();
        assert!(grant_linux_network_capabilities(PID, None).is_err());
        grant_linux_network_capabilities(PID, Some(InstanceGeneration(3))).expect("grant");
        let generations: std::vec::Vec<u64> = crate::capability::with_capability_space(|table| {
            (0..table.capacity())
                .map(|slot| table.record_at(slot))
                .filter(|record| {
                    record.state == clean_slate_capability::CapabilityState::Live
                        && record.holder == HolderId(PID)
                        && record.resource.class == ResourceClass::Network
                })
                .map(|record| record.resource.instance_generation)
                .collect()
        });
        assert_eq!(generations, [3]);
    }

    /// #599: the points after `launch_page_for` (and inside it) at which a desktop launch fails.
    #[cfg(clean_slate_desktop)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum LaunchFailure {
        /// The hand-over is refused, after the console line and the folders were minted.
        LaunchPageHandOver,
        AllocatePage,
        MapProcessPage,
        EntryFrame,
        AddressSpaceTake,
        Registration,
    }

    /// #599: an allocator over `pages` leaked pages of host memory, which host tests address
    /// as physical.
    #[cfg(clean_slate_desktop)]
    fn leaked_allocator(pages: usize) -> PageAllocator {
        use crate::boot::uefi::normalize_memory_map_boxed;
        use uefi::mem::memory_map::{MemoryAttribute, MemoryDescriptor, MemoryType};
        #[repr(align(4096))]
        struct Page([u8; crate::mm::PAGE_SIZE as usize]);
        let memory: &'static mut [Page] = std::boxed::Box::leak(
            (0..pages)
                .map(|_| Page([0; crate::mm::PAGE_SIZE as usize]))
                .collect::<std::vec::Vec<_>>()
                .into_boxed_slice(),
        );
        let descriptors = [MemoryDescriptor {
            ty: MemoryType::CONVENTIONAL,
            phys_start: memory.as_mut_ptr() as u64,
            virt_start: 0,
            page_count: pages as u64,
            att: MemoryAttribute::empty(),
        }];
        let map = normalize_memory_map_boxed(descriptors.iter(), &[]).expect("normalize map");
        PageAllocator::new(&map).expect("allocator")
    }

    /// #599: does what `launch_desktop_image` does from the pid on, with the kernel's own calls,
    /// and fails at `failure` (the host has no kernel root to clone, so the address space is a
    /// bare one). Checks the launch page had minted records before the failure.
    #[cfg(clean_slate_desktop)]
    fn launch_failing_at(
        failure: LaunchFailure,
        spec: &'static ServiceSpec,
        allocator: &mut PageAllocator,
        minted_from: usize,
    ) -> Result<crate::service::spawn::SpawnedServiceInstance, &'static str> {
        use crate::mm::address_space::ProcessAddressSpace;
        use crate::process::id_allocator::id_allocator_mut;
        let (pid, tid) = {
            let ids = unsafe { id_allocator_mut() };
            (ids.allocate_pid()?, ids.allocate_tid()?)
        };
        let root = allocator.allocate_page().expect("root page");
        crate::mm::paging::zero_page(root);
        let mut slot = Some(ProcessAddressSpace::new_for_tests(root)?);
        let page = crate::service::desktop_image::launch_page_for(pid, spec);
        assert!(
            crate::capability::live_capability_count() > minted_from,
            "{failure:?}: the launch page minted nothing"
        );
        let page = match (failure, page) {
            (LaunchFailure::LaunchPageHandOver, page) => return page.map(|_| unreachable!()),
            (_, page) => page?,
        };
        assert_eq!(page.self_pid, pid);
        match failure {
            LaunchFailure::LaunchPageHandOver => unreachable!(),
            LaunchFailure::AllocatePage => {
                while allocator.allocate_page().is_some() {}
                allocator
                    .allocate_page()
                    .ok_or("allocator could not provide a desktop launch page")?;
            }
            LaunchFailure::MapProcessPage => {
                // The host cannot run `map_process_page` (it toggles CR0.WP around the
                // page-table write), so this returns its refusal. Like every point here it
                // leaves the launch page's records and an unregistered pid.
                let _data_frame = allocator.allocate_page().expect("launch page frame");
                return Err("failed to map an address-space page");
            }
            LaunchFailure::EntryFrame => {
                // The host has no GDT, so the frame is refused as a kernel without one would be.
                crate::arch::x86_64::context_switch::build_userspace_entry_frame(
                    crate::sched::Scheduler::user_kernel_stack_top(1),
                    0x40_0000,
                    0x30_0000,
                )?;
            }
            LaunchFailure::AddressSpaceTake => {
                slot = None;
                slot.take().ok_or("desktop service address space missing")?;
            }
            LaunchFailure::Registration => {
                // The scheduler slot is already taken, as when two starts race for it.
                unsafe {
                    crate::sched::scheduler_mut()
                        .configure_thread(
                            1,
                            tid + 1_000,
                            pid + 1_000,
                            crate::sched::ThreadKind::User,
                            crate::sched::Scheduler::user_kernel_stack_top(1),
                            0x1000,
                            0x1000,
                        )
                        .expect("occupy slot one");
                }
                crate::service::spawn::register_spawned_process_checked(
                    allocator,
                    slot.take().expect("address space"),
                    pid,
                    tid,
                    crate::sched::Scheduler::user_kernel_stack_top(1),
                    0x1000,
                    0x40_0000,
                    1,
                )?;
            }
        }
        panic!("{failure:?}: the launch did not fail");
    }

    /// #599: a requester that staged `note.txt` from its home for the Documents row, armed for
    /// the next start. With `stale`, the stage names an instance that is not live, so the
    /// launch page's mint of it is refused.
    #[cfg(clean_slate_desktop)]
    fn arm_hand_over(requester: u64, stale: bool) {
        use crate::service::handover::{hand_overs, live_generation, Staged};
        use clean_slate_capability::{HolderId, Rights};
        use clean_slate_native_abi::directory::HOME_DIRECTORY_ID;
        crate::process::register_test_process(requester);
        let holder = HolderId(requester);
        let live = live_generation(holder).expect("requester generation");
        let generation = if stale { live + 1 } else { live };
        let parent = crate::capability::object::grant_object_capability(
            holder,
            HOME_DIRECTORY_ID,
            Rights::READ.union(Rights::WRITE).union(Rights::DIRECTORY),
        )
        .expect("requester home");
        let mut name = [0u8; clean_slate_native_abi::handover::HANDED_OVER_NAME_MAX];
        name[..8].copy_from_slice(b"note.txt");
        let staged = Staged {
            requester: holder,
            requester_generation: generation,
            target: clean_slate_service_fixtures::DOCUMENTS_SERVICE_ID,
            rights: Rights::READ,
            parent: parent.encode(),
            parent_resource: HOME_DIRECTORY_ID,
            file: 0x5990,
            name,
            name_len: 8,
        };
        hand_overs()
            .stage(staged, |_| Some(generation))
            .expect("staged");
        hand_overs()
            .arm(
                holder,
                Some(generation),
                clean_slate_service_fixtures::DOCUMENTS_SERVICE_ID,
            )
            .expect("armed");
    }

    /// #599 review: a pid the failed launch left registered goes to the teardown the caller
    /// names (in the kernel `teardown_process_by_id`, which the host cannot run: it switches
    /// CR3), not to the unregistered release; the other pids of the launch still get theirs,
    /// and a failed teardown is reported in place of the launch's error.
    #[cfg(clean_slate_desktop)]
    #[test]
    fn a_pid_a_failed_launch_left_registered_is_torn_down() {
        use crate::process::id_allocator::id_allocator_mut;
        use clean_slate_capability::{HolderId, Rights};
        let mut allocator = leaked_allocator(1);
        let capabilities = crate::capability::live_capability_count();
        let mut torn_down = std::vec::Vec::new();
        let (earlier, last_before) = {
            let ids = unsafe { id_allocator_mut() };
            (ids.allocate_pid().unwrap(), ids.allocate_pid().unwrap())
        };
        // The launch under test takes two more pids: one it registers, one it does not.
        let result: Result<(), &str> = crate::process::domain::launch_or_release(
            &mut allocator,
            |_| {
                let ids = unsafe { id_allocator_mut() };
                let (kept, dropped) = (ids.allocate_pid()?, ids.allocate_pid()?);
                crate::process::register_test_process(kept);
                for pid in [kept, dropped] {
                    crate::capability::object::grant_object_capability(
                        HolderId(pid),
                        clean_slate_native_abi::directory::HOME_DIRECTORY_ID,
                        Rights::READ.union(Rights::DIRECTORY),
                    )
                    .expect("minted");
                }
                Err("launch failed")
            },
            |_, pid| {
                torn_down.push(pid);
                Err("teardown failed")
            },
        );
        assert_eq!(result, Err("teardown failed"));
        assert_eq!(torn_down, [last_before + 1]);
        // The unregistered pid's record went; the registered one's is its teardown's to free.
        assert_eq!(crate::capability::live_capability_count(), capabilities + 1);
        // Pids taken before the launch are not the launch's: they kept nothing released.
        for pid in [earlier, last_before] {
            assert!(!torn_down.contains(&pid));
        }
    }

    /// #599 review: `start_service`'s release runs with the controller's count held, as in the
    /// kernel; it reaches no controller accessor, or the count would panic here (#521).
    #[cfg(clean_slate_desktop)]
    #[test]
    fn the_failed_launch_release_runs_with_the_controller_held() {
        use clean_slate_service_fixtures::manifest::SYSTEM_SHELL_SPEC;
        unsafe { *crate::sched::scheduler_mut() = crate::sched::Scheduler::new() };
        let capabilities = crate::capability::live_capability_count();
        let mut allocator = leaked_allocator(4);
        let _held = hold_controller_for_tests();
        let result = launch_or_release(&mut allocator, 0x1000, |allocator| {
            launch_failing_at(
                LaunchFailure::Registration,
                &SYSTEM_SHELL_SPEC,
                allocator,
                capabilities,
            )
        });
        assert!(matches!(result, Err(LifecycleControlError::SpawnFailed(_))));
        assert_eq!(crate::capability::live_capability_count(), capabilities);
    }

    /// #599: a desktop launch that fails after its launch page minted the row's console line,
    /// folder roots and hand-over, or while minting them, leaves the capability table, the IPC
    /// table, the registry and every other per-process table where they were, and the
    /// hand-over's own `finish_start` still runs without revoking anything twice.
    #[cfg(clean_slate_desktop)]
    #[test]
    fn a_failed_launch_releases_what_its_launch_page_minted() {
        use clean_slate_service_fixtures::manifest::{DOCUMENTS_SERVICE_SPEC, SYSTEM_SHELL_SPEC};
        const REQUESTER: u64 = 5_990;
        let failures = [
            LaunchFailure::LaunchPageHandOver,
            LaunchFailure::AllocatePage,
            LaunchFailure::MapProcessPage,
            LaunchFailure::EntryFrame,
            LaunchFailure::AddressSpaceTake,
            LaunchFailure::Registration,
        ];
        for (index, failure) in failures.into_iter().enumerate() {
            for spec in [&DOCUMENTS_SERVICE_SPEC, &SYSTEM_SHELL_SPEC] {
                let documents = spec.id == DOCUMENTS_SERVICE_SPEC.id;
                if documents {
                    arm_hand_over(
                        REQUESTER + index as u64,
                        failure == LaunchFailure::LaunchPageHandOver,
                    );
                } else if failure == LaunchFailure::LaunchPageHandOver {
                    // Only the Documents row takes a hand-over.
                    continue;
                }
                unsafe { *crate::sched::scheduler_mut() = crate::sched::Scheduler::new() };
                let capabilities = crate::capability::live_capability_count();
                let processes = unsafe { process_registry_mut() }.occupied_slots();
                let pid = unsafe { crate::process::id_allocator::id_allocator_mut() }.next_pid();
                let mut allocator = leaked_allocator(4);
                let result = launch_or_release(&mut allocator, 0x1000, |allocator| {
                    launch_failing_at(failure, spec, allocator, capabilities)
                });
                assert!(
                    matches!(result, Err(LifecycleControlError::SpawnFailed(_))),
                    "{failure:?} {:#x}: {result:?}",
                    spec.id.0
                );
                assert_eq!(
                    crate::capability::live_capability_count(),
                    capabilities,
                    "{failure:?} {:#x}: capability records left live",
                    spec.id.0
                );
                assert_eq!(
                    unsafe { process_registry_mut() }.occupied_slots(),
                    processes
                );
                assert_eq!(
                    crate::process::domain::remaining_owned_resource_count(pid),
                    0,
                    "{failure:?} {:#x}: per-process resources left",
                    spec.id.0
                );
                if documents {
                    // The start's own end: it finds the hand-over already revoked.
                    crate::service::handover::finish_start(None);
                    assert_eq!(crate::capability::live_capability_count(), capabilities);
                }
            }
        }
    }
}
