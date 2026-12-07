//! M4 Wave 2 convergence: registry + health + dependencies + restart policy (#40).

use core::fmt::Write;

use clean_slate_service_lifecycle::{
    format_dependency_blocked_line, format_dependency_ready_line, format_health_healthy_line,
    format_health_unhealthy_line, ticks_reached, ControlRequest, ControlRequestKind,
    DependencyGraph, DependencyGraphError, DependencyHealthSnapshot, DependencyMetadata,
    HealthFailureEvent, HealthReport, HealthReportOutcome, HealthStatus, HealthTrackerError,
    InstanceGeneration, LifecycleEvent, LifecycleEventKind, LifecycleFailureOutcome,
    LivenessConfig, MonotonicTicks, ServiceHealthTracker, ServiceId, ServiceLifecycleState,
    StartBlockReason, StartReadiness,
};

use crate::control::LifecycleControl;
use crate::diagnostics::{
    format_failure_line, format_restart_failed_line, format_restart_line,
    format_restart_suppressed_line, format_restarted_line,
};
use crate::registry::{ServiceRegistry, ServiceRegistryError};
use crate::restart_policy::{
    RecoveryRuntime, RestartDecision, RestartPolicy, RestartSuppressedReason,
};
use crate::runtime::{DiagnosticSink, Supervisor, SupervisorError};

const STABLE_HEALTH_REPORTS_REQUIRED: u32 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConvergedSupervisorError {
    Supervisor(SupervisorError),
    Registry(ServiceRegistryError),
    Health(HealthTrackerError),
    Dependencies(DependencyGraphError),
    StartBlocked(StartBlockReason),
    UnknownService,
}

pub struct ServiceConvergenceConfig {
    pub restart: RestartPolicy,
    pub liveness: LivenessConfig,
}

impl ServiceConvergenceConfig {
    pub const fn new(restart: RestartPolicy, liveness: LivenessConfig) -> Self {
        Self { restart, liveness }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RecoverySlot {
    service: ServiceId,
    runtime: RecoveryRuntime,
    scheduled_attempt: u32,
    restart_old_pid: Option<u64>,
    last_healthy_gen_emitted: u32,
    healthy_reports_since_spawn: u32,
    /// #597: the kernel took a `Start` of this service, and the call that issued it failed
    /// after that: an instance may run that the registry does not show.
    /// #631: `Some(g)`, where `g` is the registry's generation before that `Start`. The kernel
    /// gives each instance a generation above every earlier one, so the instance it started is
    /// past `g` and any instance at or below `g` is older.
    start_unconfirmed: Option<u32>,
    /// #597: the caller gave the service up ([`ConvergedSupervisor::retire`]): no failure of it
    /// schedules a restart any more.
    retired: bool,
    /// #597: the kernel took a `Terminate` of the retired service's instance: it has none.
    instance_ended: bool,
}

/// #597: whether the give-up [`ConvergedSupervisor::retire`] completes already tried a
/// `Terminate` of the instance (init's own terminate failing is a reason to give a row up).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PriorTerminate {
    /// None was tried.
    None,
    /// The kernel took it; only reading the instance's messages or logging failed after.
    Taken,
    /// The kernel refused it.
    Refused,
}

/// #597: what [`ConvergedSupervisor::retire`] did about the service's instance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetiredInstance {
    /// Init had no evidence of a live instance, so nothing was terminated.
    NoneLive,
    /// The kernel took the `Terminate` of the live instance.
    Terminated,
    /// The kernel refused the `Terminate`; an instance may still run.
    TerminateRefused,
}

/// Userspace supervisor with health, dependency readiness, and bounded restart policy.
pub struct ConvergedSupervisor<C, D, const N: usize> {
    supervisor: Supervisor<C, D, N>,
    health: ServiceHealthTracker<N>,
    dependencies: DependencyGraph<N>,
    recovery: [Option<RecoverySlot>; N],
    default_liveness: LivenessConfig,
    now: MonotonicTicks,
    dep_health: DependencyHealthSnapshot<N>,
    /// #373: set for a system stop. No failure schedules a restart, and none that was
    /// scheduled runs.
    restarts_suspended: bool,
    /// #575: services whose due restart failed in a pass, until [`Self::take_failed_restarts`]
    /// takes them. A failure is its own row's, never the caller's.
    failed_restarts: [Option<ServiceId>; N],
}

impl<C, D, const N: usize> ConvergedSupervisor<C, D, N>
where
    C: LifecycleControl,
    D: DiagnosticSink,
{
    pub fn new(
        self_pid: clean_slate_service_lifecycle::ProcessId,
        control: C,
        diagnostics: D,
        default_liveness: LivenessConfig,
    ) -> Self {
        Self {
            supervisor: Supervisor::new(self_pid, control, diagnostics),
            health: ServiceHealthTracker::new(),
            dependencies: DependencyGraph::new(),
            recovery: [None; N],
            default_liveness,
            now: 0,
            dep_health: DependencyHealthSnapshot::empty(),
            restarts_suspended: false,
            failed_restarts: [None; N],
        }
    }

    /// #575: the services whose due restart failed since the last call, for the caller to give
    /// up. Each one's retry is dropped; the restarts of other services due in the same pass ran.
    pub fn take_failed_restarts(&mut self) -> [Option<ServiceId>; N] {
        core::mem::replace(&mut self.failed_restarts, [None; N])
    }

    /// #373: from now on no restart policy fires, for failures already seen or to come. There
    /// is no way back: a system stop ends with the machine off.
    pub fn suspend_restarts(&mut self) {
        self.restarts_suspended = true;
    }

    pub fn restarts_suspended(&self) -> bool {
        self.restarts_suspended
    }

    pub fn registry(&self) -> &ServiceRegistry<N> {
        self.supervisor.registry()
    }

    pub fn now(&self) -> MonotonicTicks {
        self.now
    }

    pub fn set_virtual_ticks(&mut self, now: MonotonicTicks) {
        self.now = now;
    }

    pub fn start(&mut self) -> Result<(), ConvergedSupervisorError> {
        self.supervisor
            .start()
            .map_err(ConvergedSupervisorError::Supervisor)
    }

    pub fn register_service(
        &mut self,
        service: ServiceId,
        config: ServiceConvergenceConfig,
    ) -> Result<(), ConvergedSupervisorError> {
        self.supervisor
            .register_service(service)
            .map_err(ConvergedSupervisorError::Supervisor)?;
        self.health
            .register(service)
            .map_err(ConvergedSupervisorError::Health)?;
        self.dependencies
            .declare(service)
            .map_err(ConvergedSupervisorError::Dependencies)?;
        let slot = self
            .recovery
            .iter()
            .position(|entry| entry.is_none())
            .ok_or(ConvergedSupervisorError::UnknownService)?;
        self.recovery[slot] = Some(RecoverySlot {
            service,
            runtime: RecoveryRuntime::new(config.restart),
            scheduled_attempt: 0,
            restart_old_pid: None,
            last_healthy_gen_emitted: 0,
            healthy_reports_since_spawn: 0,
            start_unconfirmed: None,
            retired: false,
            instance_ended: false,
        });
        Ok(())
    }

    pub fn set_dependencies(
        &mut self,
        metadata: DependencyMetadata,
    ) -> Result<(), ConvergedSupervisorError> {
        self.dependencies
            .set_dependencies(metadata)
            .map_err(ConvergedSupervisorError::Dependencies)
    }

    pub fn advance_ticks(&mut self, now: MonotonicTicks) -> Result<(), ConvergedSupervisorError> {
        self.now = now;
        self.refresh_dependency_health();
        let mut failures = [None; N];
        let mut failure_count = 0usize;
        self.health.poll_timeouts(now, |event| {
            if failure_count < N {
                failures[failure_count] = Some(event);
                failure_count += 1;
            }
        });
        for event in failures.iter().take(failure_count).flatten() {
            self.on_health_failure(*event, None)?;
        }
        self.drive_pending_restarts()?;
        Ok(())
    }

    pub fn apply_health_report(
        &mut self,
        report: HealthReport,
    ) -> Result<(), ConvergedSupervisorError> {
        let service = report.service;
        let outcome = self
            .health
            .record_mut(service)
            .map_err(ConvergedSupervisorError::Health)?
            .apply_report(report, self.now, self.default_liveness);
        match outcome {
            HealthReportOutcome::MarkedUnhealthy { reason, .. } => {
                self.emit_health_unhealthy(service, reason)?;
                self.on_health_failure(
                    HealthFailureEvent {
                        service,
                        generation: report.generation,
                        reason,
                        observed_at: self.now,
                    },
                    None,
                )?;
            }
            HealthReportOutcome::AcceptedHealthy { generation } => {
                self.emit_health_healthy(service, generation)?;
                if let Ok(slot) = self.recovery_slot_mut(service) {
                    slot.healthy_reports_since_spawn =
                        slot.healthy_reports_since_spawn.saturating_add(1);
                    if slot.healthy_reports_since_spawn >= STABLE_HEALTH_REPORTS_REQUIRED {
                        slot.runtime.on_healthy_instance();
                        slot.scheduled_attempt = 0;
                    }
                }
            }
            HealthReportOutcome::AcceptedDegraded { generation } => {
                self.emit_health_healthy(service, generation)?;
                if let Ok(slot) = self.recovery_slot_mut(service) {
                    slot.healthy_reports_since_spawn =
                        slot.healthy_reports_since_spawn.saturating_add(1);
                    if slot.healthy_reports_since_spawn >= STABLE_HEALTH_REPORTS_REQUIRED {
                        slot.runtime.on_healthy_instance();
                        slot.scheduled_attempt = 0;
                    }
                }
            }
            HealthReportOutcome::IgnoredStale { .. }
            | HealthReportOutcome::IgnoredNoActiveInstance
            | HealthReportOutcome::IgnoredUnknownService => {}
        }
        Ok(())
    }

    pub fn poll_lifecycle_event(
        &mut self,
        service: ServiceId,
    ) -> Result<Option<LifecycleEvent>, ConvergedSupervisorError> {
        self.supervisor
            .poll_event(service)
            .map_err(ConvergedSupervisorError::Supervisor)
    }

    /// Restart bookkeeping of `service` (attempts, pending retry and its earliest tick), for a
    /// caller that schedules its own wake-ups.
    pub fn recovery_runtime(&self, service: ServiceId) -> Option<RecoveryRuntime> {
        self.recovery
            .iter()
            .flatten()
            .find(|slot| slot.service == service)
            .map(|slot| slot.runtime)
    }

    /// Counts `service`'s current instance as healthy for its restart policy: the next failure
    /// is retried as the first attempt again. For callers whose policy resets on ready rather
    /// than on health reports.
    pub fn reset_restart_attempts(
        &mut self,
        service: ServiceId,
    ) -> Result<(), ConvergedSupervisorError> {
        let slot = self.recovery_slot_mut(service)?;
        slot.runtime.on_healthy_instance();
        slot.scheduled_attempt = 0;
        Ok(())
    }

    /// Terminates `service`'s live instance. The resulting exit is a failure like any other, so
    /// the service's restart policy applies to it.
    /// On failure it says whether the kernel took the `Terminate` (reading the instance's
    /// messages or logging its state failed after it, or the registry could not follow) or
    /// refused it.
    pub fn terminate(&mut self, service: ServiceId) -> Result<(), PriorTerminate> {
        let issued = self
            .supervisor
            .issue_control(ControlRequest::new(service, ControlRequestKind::Terminate));
        if let Err(SupervisorError::Control(_)) = issued {
            return Err(PriorTerminate::Refused);
        }
        // #597: the instance is gone whatever the registry makes of it; a retired service never
        // gets another.
        if let Ok(slot) = self.recovery_slot_mut(service) {
            slot.start_unconfirmed = None;
            if slot.retired {
                slot.instance_ended = true;
            }
        }
        issued.map_err(|_| PriorTerminate::Taken)?;
        self.drain_events(service)
            .map_err(|_| PriorTerminate::Taken)?;
        self.supervisor
            .log_service_state_public(service)
            .map_err(|_| PriorTerminate::Taken)
    }

    /// #373: asks `service`'s live instance to stop. The kernel answers with nothing at once;
    /// the instance's `Exited` (or `Faulted`) arrives later as a lifecycle message, which the
    /// caller polls.
    pub fn stop(&mut self, service: ServiceId) -> Result<(), ConvergedSupervisorError> {
        self.supervisor
            .issue_control(ControlRequest::new(service, ControlRequestKind::Stop))
            .map_err(ConvergedSupervisorError::Supervisor)
    }

    /// Writes one line to the supervisor's diagnostic sink.
    pub fn emit_diagnostic(&mut self, line: &str) -> Result<(), ConvergedSupervisorError> {
        self.emit_line(line)
    }

    pub fn request_start(&mut self, service: ServiceId) -> Result<(), ConvergedSupervisorError> {
        self.ensure_start_ready(service)?;
        let before = self.registry_generation(service);
        let issued = self
            .supervisor
            .issue_control(ControlRequest::new(service, ControlRequestKind::Start));
        self.follow_start(service, before, issued)
    }

    /// #459: [`Self::request_start`] with the hand-over `requester` staged for `service`
    /// attached by the kernel.
    pub fn request_start_with_hand_over(
        &mut self,
        service: ServiceId,
        requester: u64,
    ) -> Result<(), ConvergedSupervisorError> {
        self.ensure_start_ready(service)?;
        let before = self.registry_generation(service);
        let issued = self
            .supervisor
            .issue_start_with_hand_over(service, requester);
        self.follow_start(service, before, issued)
    }

    /// The registry's generation of `service` (0 for a service it does not know).
    fn registry_generation(&self, service: ServiceId) -> u32 {
        self.registry()
            .query(service)
            .map_or(0, |snapshot| snapshot.generation)
    }

    /// The rest of a start whose `Start` control was `issued` while the registry's generation
    /// of `service` was `before`: reads the new instance's messages and logs its state. #597: a
    /// control error is the kernel's refusal, so nothing started; any other error comes after
    /// the kernel took the `Start`, so until this returns `Ok` the service is marked as possibly
    /// running an instance its registry may not show.
    fn follow_start(
        &mut self,
        service: ServiceId,
        before: u32,
        issued: Result<(), SupervisorError>,
    ) -> Result<(), ConvergedSupervisorError> {
        if !matches!(issued, Err(SupervisorError::Control(_))) {
            self.recovery_slot_mut(service)?.start_unconfirmed = Some(before);
        }
        issued.map_err(ConvergedSupervisorError::Supervisor)?;
        self.drain_events(service)?;
        self.supervisor
            .log_service_state_public(service)
            .map_err(ConvergedSupervisorError::Supervisor)?;
        self.recovery_slot_mut(service)?.start_unconfirmed = None;
        Ok(())
    }

    /// #597: the caller gives `service` up for good. Its pending retry is dropped and no later
    /// failure of it schedules one; its attempt count is left as it is. When init has evidence
    /// of a live instance (the registry shows one spawned, running or stopping, or the kernel
    /// took a `Start` whose call then failed) and `prior` says no `Terminate` was tried for
    /// this give-up, that instance is terminated, so no instance outlives a row the launcher
    /// reports down. Without evidence nothing is terminated. The instance's messages are left
    /// queued for the caller to read, so its end reaches whatever the caller does with it (a
    /// system stop's outcome, say).
    pub fn retire(
        &mut self,
        service: ServiceId,
        prior: PriorTerminate,
    ) -> Result<RetiredInstance, ConvergedSupervisorError> {
        let live = self.may_run_instance(service);
        let slot = self.recovery_slot_mut(service)?;
        slot.retired = true;
        slot.runtime.clear_pending_after_attempt();
        match prior {
            // The kernel ended the instance already; asking again would only be refused.
            PriorTerminate::Taken => {
                slot.instance_ended = true;
                slot.start_unconfirmed = None;
                return Ok(RetiredInstance::Terminated);
            }
            PriorTerminate::Refused => return Ok(RetiredInstance::TerminateRefused),
            PriorTerminate::None => {}
        }
        if !live {
            return Ok(RetiredInstance::NoneLive);
        }
        let terminated = self
            .supervisor
            .issue_control(ControlRequest::new(service, ControlRequestKind::Terminate));
        if let Err(SupervisorError::Control(_)) = terminated {
            // Still the evidence it was: a system stop ends the instance in its turn.
            return Ok(RetiredInstance::TerminateRefused);
        }
        // The kernel took it, whether or not the registry could follow: the row has no
        // instance from here on, and none is started again.
        let slot = self.recovery_slot_mut(service)?;
        slot.instance_ended = true;
        slot.start_unconfirmed = None;
        Ok(RetiredInstance::Terminated)
    }

    /// #597: whether init has evidence that `service` may have a live instance: the registry
    /// shows one spawned (it has a pid), running or stopping, or the kernel took a `Start` of it
    /// whose call then failed and no message of that service has been read since. A retired
    /// service whose instance the kernel terminated has none.
    pub fn may_run_instance(&self, service: ServiceId) -> bool {
        let slot = self
            .recovery
            .iter()
            .flatten()
            .find(|slot| slot.service == service);
        if slot.is_some_and(|slot| slot.retired && slot.instance_ended) {
            return false;
        }
        let unconfirmed = slot.is_some_and(|slot| slot.start_unconfirmed.is_some());
        unconfirmed
            || self.registry().query(service).is_some_and(|snapshot| {
                snapshot.active_pid.is_some()
                    || matches!(
                        snapshot.state,
                        ServiceLifecycleState::Running | ServiceLifecycleState::Stopping
                    )
            })
    }

    /// #459: [`SupervisorRuntime::discard_hand_over`].
    pub fn discard_hand_over(
        &mut self,
        service: ServiceId,
        requester: u64,
    ) -> Result<(), ConvergedSupervisorError> {
        self.supervisor
            .discard_hand_over(service, requester)
            .map_err(ConvergedSupervisorError::Supervisor)
    }

    /// #619: [`SupervisorRuntime::report_boot_settled`].
    pub fn report_boot_settled(&mut self) -> Result<(), ConvergedSupervisorError> {
        self.supervisor
            .report_boot_settled()
            .map_err(ConvergedSupervisorError::Supervisor)
    }

    pub fn handle_lifecycle_event(
        &mut self,
        event: LifecycleEvent,
    ) -> Result<(), ConvergedSupervisorError> {
        let service = event.instance.service;
        let generation = event.instance.generation;
        let pid = event.instance.pid.0;
        let kind = event.kind;

        // #376: health reports change no lifecycle state. `SystemInit` reads them before they
        // get here; one drained here while another call waits on the service is dropped, and
        // the next report a second later stands in for it.
        if kind == LifecycleEventKind::HealthReported {
            return Ok(());
        }

        if kind == LifecycleEventKind::Ready {
            self.maybe_emit_acceptance_health(service, generation)?;
        }

        match self.supervisor.handle_lifecycle_event(event) {
            Ok(()) => {}
            Err(SupervisorError::Registry(ServiceRegistryError::Transition(_))) => {
                if kind == LifecycleEventKind::Ready
                    && self.registry().query(service).is_some_and(|snapshot| {
                        snapshot.generation == generation.0 && snapshot.active_pid == Some(pid)
                    })
                {
                    self.maybe_emit_acceptance_health(service, generation)?;
                }
                // #626: the end of an instance whose `Start` the registry never followed (its
                // generation is past the registry's) is discarded here, but it still ends that
                // instance. One live instance per service: an instance past the registry's
                // generation is the unconfirmed start's, so its end clears the unconfirmed start.
                // #631: and only an instance past the generation the registry had before that
                // `Start` is the unconfirmed start's.
                if matches!(
                    kind,
                    LifecycleEventKind::Exited | LifecycleEventKind::Faulted
                ) {
                    let authoritative = self
                        .registry()
                        .query(service)
                        .map(|snapshot| snapshot.generation);
                    if let Ok(slot) = self.recovery_slot_mut(service) {
                        if slot
                            .start_unconfirmed
                            .is_some_and(|before| generation.0 > before)
                            && authoritative
                                .is_some_and(|authoritative| generation.0 > authoritative)
                        {
                            slot.start_unconfirmed = None;
                            if slot.retired {
                                slot.instance_ended = true;
                            }
                        }
                    }
                }
                return Ok(());
            }
            Err(error) => return Err(ConvergedSupervisorError::Supervisor(error)),
        }
        // #597: the registry now shows the instance, or its end. #631: only when that instance
        // is the unconfirmed start's (past the generation the registry had before it): an
        // older instance's spawn or end says nothing of a newer one the kernel may still run.
        if matches!(
            kind,
            LifecycleEventKind::InstanceSpawned
                | LifecycleEventKind::Exited
                | LifecycleEventKind::Faulted
        ) {
            if let Ok(slot) = self.recovery_slot_mut(service) {
                if slot
                    .start_unconfirmed
                    .is_some_and(|before| generation.0 > before)
                {
                    slot.start_unconfirmed = None;
                }
            }
        }

        match kind {
            LifecycleEventKind::InstanceSpawned => {
                self.health
                    .record_mut(service)
                    .map_err(ConvergedSupervisorError::Health)?
                    .begin_instance(generation, self.now, self.default_liveness);
                if let Ok(slot) = self.recovery_slot_mut(service) {
                    slot.healthy_reports_since_spawn = 0;
                    if let Some(old_pid) = slot.restart_old_pid.take() {
                        if old_pid != pid {
                            self.emit_restarted(service, old_pid, pid)?;
                        }
                    }
                }
                self.drain_events(service)?;
            }
            LifecycleEventKind::Ready => {
                if generation.0 != 1 && generation.0 != 2 {
                    self.emit_health_healthy(service, generation)?;
                }
            }
            LifecycleEventKind::Exited | LifecycleEventKind::Faulted => {
                if let Ok(slot) = self.recovery_slot_mut(service) {
                    slot.healthy_reports_since_spawn = 0;
                }
                let outcome = self
                    .health
                    .record_mut(service)
                    .map_err(ConvergedSupervisorError::Health)?
                    .notify_lifecycle_failure(generation, kind, 0, self.now);
                if let LifecycleFailureOutcome::MarkedUnhealthy(event) = outcome {
                    self.emit_health_unhealthy(service, event.reason)?;
                    self.on_health_failure(event, Some(pid))?;
                }
            }
            _ => {}
        }
        self.drive_pending_restarts()?;
        Ok(())
    }

    /// #568: `event` is the `Exited` of an instance whose job was done (a one-shot row's): the
    /// registry records the exit, and it is no failure, so no failure line and no restart.
    pub fn finish_instance(
        &mut self,
        event: LifecycleEvent,
    ) -> Result<(), ConvergedSupervisorError> {
        let service = event.instance.service;
        self.supervisor
            .handle_lifecycle_event(event)
            .map_err(ConvergedSupervisorError::Supervisor)?;
        self.health
            .record_mut(service)
            .map_err(ConvergedSupervisorError::Health)?
            .clear_active_instance();
        if let Ok(slot) = self.recovery_slot_mut(service) {
            slot.healthy_reports_since_spawn = 0;
        }
        Ok(())
    }

    fn on_health_failure(
        &mut self,
        event: HealthFailureEvent,
        explicit_pid: Option<u64>,
    ) -> Result<(), ConvergedSupervisorError> {
        let service = event.service;
        let failed_pid = explicit_pid.or_else(|| {
            self.registry()
                .query(service)
                .and_then(|snapshot| snapshot.active_pid)
        });
        if let Some(pid) = failed_pid {
            self.emit_failure(service, pid)?;
        }
        if self.restarts_suspended || self.recovery_slot_mut(service)?.retired {
            return Ok(());
        }
        let now = self.now;
        let decision = self
            .recovery_slot_mut(service)?
            .runtime
            .on_failure(failed_pid, now);
        match decision {
            RestartDecision::Suppressed(reason) => self.emit_restart_suppressed(service, reason)?,
            RestartDecision::Scheduled { attempt, .. } => {
                self.recovery_slot_mut(service)?.scheduled_attempt = attempt;
            }
        }
        self.drive_pending_restarts()?;
        Ok(())
    }

    fn drive_pending_restarts(&mut self) -> Result<(), ConvergedSupervisorError> {
        if self.restarts_suspended {
            return Ok(());
        }
        for index in 0..N {
            let Some(slot) = self.recovery[index].as_ref() else {
                continue;
            };
            if !slot.runtime.pending() {
                continue;
            }
            if !ticks_reached(self.now, slot.runtime.not_before()) {
                continue;
            }
            let service = slot.service;
            let attempt = slot.scheduled_attempt;
            // #575: an error is this service's own: its retry is dropped and the caller is
            // told which service failed, and the other services due in this pass still run.
            if self.try_execute_restart(service, attempt).is_err() {
                if let Some(slot) = self.recovery[index].as_mut() {
                    slot.runtime.clear_pending_after_attempt();
                }
                self.failed_restarts[index] = Some(service);
            }
        }
        Ok(())
    }

    fn try_execute_restart(
        &mut self,
        service: ServiceId,
        attempt: u32,
    ) -> Result<(), ConvergedSupervisorError> {
        self.refresh_dependency_health();
        let readiness = self
            .dependencies
            .evaluate_start_readiness(
                service,
                self.registry().lifecycle_tracker(),
                Some(&self.dep_health),
            )
            .map_err(ConvergedSupervisorError::Dependencies)?;
        if let StartReadiness::Blocked(reason) = readiness {
            self.emit_dependency_blocked(service, reason)?;
            return Ok(());
        }
        self.emit_dependency_ready(service)?;

        let old_pid = self
            .recovery_slot_mut(service)?
            .runtime
            .failed_pid()
            .unwrap_or(0);
        self.emit_restart(service, attempt)?;
        if let Ok(slot) = self.recovery_slot_mut(service) {
            slot.restart_old_pid = Some(old_pid);
            slot.runtime.record_attempt_started(attempt);
        }

        // #575: the pending retry is cleared only once the kernel has taken the restart. A
        // control the kernel refused (`Restart`, or `Start` with the process table full, say)
        // spends the attempt and is retried after the next back-off, or the restart policy is
        // exhausted. A registry that cannot follow a control the kernel took is out of step
        // with the kernel: no retry is issued on its word (a lone `Start` against an instance
        // that may run), and the error is the service's own (see `drive_pending_restarts`).
        let before = self.registry_generation(service);
        let ended = self.supervisor.issue_restart_end(service);
        let start_issued = ended.is_ok();
        let issued = ended.and_then(|()| {
            self.supervisor
                .issue_control(ControlRequest::new(service, ControlRequestKind::Start))
        });
        if let Err(SupervisorError::Control(_)) = issued {
            return self.on_restart_failed(service, attempt);
        }
        if let Ok(slot) = self.recovery_slot_mut(service) {
            slot.runtime.clear_pending_after_attempt();
        }
        if !start_issued {
            // The registry could not follow the `Restart`; no `Start` went to the kernel.
            return issued.map_err(ConvergedSupervisorError::Supervisor);
        }
        self.follow_start(service, before, issued)
    }

    /// #575: attempt `attempt` of `service`'s restart was refused by the kernel. The attempt
    /// counts against the policy: the next one is scheduled with its back-off, or, with none
    /// left, the retry is dropped and the suppressed line logged, so the caller can see the
    /// service exhausted.
    fn on_restart_failed(
        &mut self,
        service: ServiceId,
        attempt: u32,
    ) -> Result<(), ConvergedSupervisorError> {
        let mut buffer = LineBuffer::new();
        format_restart_failed_line(&mut buffer, service, attempt)
            .map_err(|_| ConvergedSupervisorError::Supervisor(SupervisorError::UnknownService))?;
        self.emit_line(buffer.as_str())?;
        let now = self.now;
        let slot = self.recovery_slot_mut(service)?;
        let failed_pid = slot.runtime.failed_pid();
        match slot.runtime.on_failure(failed_pid, now) {
            RestartDecision::Suppressed(reason) => self.emit_restart_suppressed(service, reason),
            RestartDecision::Scheduled { attempt, .. } => {
                slot.scheduled_attempt = attempt;
                Ok(())
            }
        }
    }

    fn drain_events(&mut self, service: ServiceId) -> Result<(), ConvergedSupervisorError> {
        for _ in 0..8 {
            let event = self
                .supervisor
                .poll_event(service)
                .map_err(ConvergedSupervisorError::Supervisor)?;
            let Some(event) = event else {
                break;
            };
            self.handle_lifecycle_event(event)?;
            if self
                .registry()
                .query(service)
                .is_some_and(|snapshot| snapshot.state == ServiceLifecycleState::Running)
            {
                break;
            }
        }
        Ok(())
    }

    fn ensure_start_ready(&mut self, service: ServiceId) -> Result<(), ConvergedSupervisorError> {
        self.refresh_dependency_health();
        let readiness = self
            .dependencies
            .evaluate_start_readiness(
                service,
                self.registry().lifecycle_tracker(),
                Some(&self.dep_health),
            )
            .map_err(ConvergedSupervisorError::Dependencies)?;
        match readiness {
            StartReadiness::Ready => {
                if self.dependencies.has_dependencies(service) {
                    self.emit_dependency_ready(service)?;
                }
                Ok(())
            }
            StartReadiness::Blocked(reason) => {
                self.emit_dependency_blocked(service, reason)?;
                Err(ConvergedSupervisorError::StartBlocked(reason))
            }
        }
    }

    fn recovery_slot_mut(
        &mut self,
        service: ServiceId,
    ) -> Result<&mut RecoverySlot, ConvergedSupervisorError> {
        self.recovery
            .iter_mut()
            .find_map(|entry| entry.as_mut().filter(|slot| slot.service == service))
            .ok_or(ConvergedSupervisorError::UnknownService)
    }

    fn refresh_dependency_health(&mut self) {
        self.dep_health = DependencyHealthSnapshot::empty();
        for slot in &self.recovery {
            let Some(entry) = slot else {
                continue;
            };
            let service = entry.service;
            let Ok(record) = self.health.record_mut(service) else {
                continue;
            };
            let status = if record.is_healthy() {
                HealthStatus::Ok
            } else if record.failure_reason().is_some() {
                HealthStatus::Unhealthy
            } else {
                HealthStatus::Unknown
            };
            let _ = self.dep_health.set(service, status);
        }
    }

    fn emit_line(&mut self, line: &str) -> Result<(), ConvergedSupervisorError> {
        self.supervisor
            .emit_diagnostic(line)
            .map_err(ConvergedSupervisorError::Supervisor)
    }

    fn emit_failure(
        &mut self,
        service: ServiceId,
        pid: u64,
    ) -> Result<(), ConvergedSupervisorError> {
        let mut buffer = LineBuffer::new();
        format_failure_line(&mut buffer, service, pid)
            .map_err(|_| ConvergedSupervisorError::Supervisor(SupervisorError::UnknownService))?;
        self.emit_line(buffer.as_str())
    }

    fn emit_restart(
        &mut self,
        service: ServiceId,
        attempt: u32,
    ) -> Result<(), ConvergedSupervisorError> {
        let mut buffer = LineBuffer::new();
        format_restart_line(&mut buffer, service, attempt)
            .map_err(|_| ConvergedSupervisorError::Supervisor(SupervisorError::UnknownService))?;
        self.emit_line(buffer.as_str())
    }

    fn emit_restarted(
        &mut self,
        service: ServiceId,
        old_pid: u64,
        new_pid: u64,
    ) -> Result<(), ConvergedSupervisorError> {
        let mut buffer = LineBuffer::new();
        format_restarted_line(&mut buffer, service, old_pid, new_pid)
            .map_err(|_| ConvergedSupervisorError::Supervisor(SupervisorError::UnknownService))?;
        self.emit_line(buffer.as_str())
    }

    fn emit_restart_suppressed(
        &mut self,
        service: ServiceId,
        reason: RestartSuppressedReason,
    ) -> Result<(), ConvergedSupervisorError> {
        let mut buffer = LineBuffer::new();
        format_restart_suppressed_line(&mut buffer, service, reason)
            .map_err(|_| ConvergedSupervisorError::Supervisor(SupervisorError::UnknownService))?;
        self.emit_line(buffer.as_str())
    }

    fn maybe_emit_acceptance_health(
        &mut self,
        service: ServiceId,
        generation: InstanceGeneration,
    ) -> Result<(), ConvergedSupervisorError> {
        if generation.0 != 1 && generation.0 != 2 {
            return Ok(());
        }
        if self.recovery_slot_mut(service)?.last_healthy_gen_emitted == generation.0 {
            return Ok(());
        }
        self.emit_health_healthy(service, generation)?;
        self.recovery_slot_mut(service)?.last_healthy_gen_emitted = generation.0;
        Ok(())
    }

    fn emit_health_healthy(
        &mut self,
        service: ServiceId,
        generation: InstanceGeneration,
    ) -> Result<(), ConvergedSupervisorError> {
        let mut buffer = LineBuffer::new();
        format_health_healthy_line(&mut buffer, service, generation)
            .map_err(|_| ConvergedSupervisorError::Supervisor(SupervisorError::UnknownService))?;
        self.emit_line(buffer.as_str())
    }

    fn emit_health_unhealthy(
        &mut self,
        service: ServiceId,
        reason: clean_slate_service_lifecycle::HealthFailureReason,
    ) -> Result<(), ConvergedSupervisorError> {
        let mut buffer = LineBuffer::new();
        format_health_unhealthy_line(&mut buffer, service, reason)
            .map_err(|_| ConvergedSupervisorError::Supervisor(SupervisorError::UnknownService))?;
        self.emit_line(buffer.as_str())
    }

    fn emit_dependency_ready(
        &mut self,
        service: ServiceId,
    ) -> Result<(), ConvergedSupervisorError> {
        let mut buffer = LineBuffer::new();
        format_dependency_ready_line(&mut buffer, service)
            .map_err(|_| ConvergedSupervisorError::Supervisor(SupervisorError::UnknownService))?;
        self.emit_line(buffer.as_str())
    }

    fn emit_dependency_blocked(
        &mut self,
        service: ServiceId,
        reason: StartBlockReason,
    ) -> Result<(), ConvergedSupervisorError> {
        let mut buffer = LineBuffer::new();
        format_dependency_blocked_line(&mut buffer, service, reason)
            .map_err(|_| ConvergedSupervisorError::Supervisor(SupervisorError::UnknownService))?;
        self.emit_line(buffer.as_str())
    }
}

pub(crate) struct LineBuffer {
    bytes: [u8; 128],
    len: usize,
}

impl LineBuffer {
    pub(crate) const fn new() -> Self {
        Self {
            bytes: [0; 128],
            len: 0,
        }
    }

    pub(crate) fn as_str(&self) -> &str {
        core::str::from_utf8(&self.bytes[..self.len]).unwrap_or("")
    }
}

impl Write for LineBuffer {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let next = self.len + s.len();
        if next > self.bytes.len() {
            return Err(core::fmt::Error);
        }
        self.bytes[self.len..next].copy_from_slice(s.as_bytes());
        self.len = next;
        Ok(())
    }
}

#[cfg(test)]
impl<C, D, const N: usize> ConvergedSupervisor<C, D, N>
where
    C: LifecycleControl,
    D: DiagnosticSink,
{
    pub fn set_now(&mut self, now: MonotonicTicks) {
        self.set_virtual_ticks(now);
    }

    pub(crate) fn supervisor_mut(&mut self) -> &mut Supervisor<C, D, N> {
        &mut self.supervisor
    }
}
