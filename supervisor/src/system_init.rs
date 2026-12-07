//! #218 S3b userspace init: starts the system manifest's services in row order, each only after
//! every service it depends on has reported ready, and applies each row's restart policy.
//!
//! Host-testable. `bin/init.rs` drives it with `LIFECYCLE_WAIT` (21) and `WORK_SET` op `NOW`:
//! it blocks until a lifecycle message is pending or [`SystemInit::next_deadline`] passes, then
//! calls [`SystemInit::on_wake`]. Once every service is running or given up and no retry is
//! due, the deadline is `None`, so init blocks until the kernel has a message for it.
//!
//! Ticks are monotonic nanoseconds throughout.
//!
//! #373 system stop: [`SystemInit::request_system_stop`] (a launcher client holding
//! `LAUNCH_POWER` asks for it) turns restart policies off for good and stops the running rows
//! one at a time in reverse manifest order. Every row comes after the rows it depends on, so
//! each service stops before anything it needs. #430: the row draining the audit log waits
//! until every other running row it does not need has stopped (just before storage on the
//! default manifests), so reports services send while stopping still reach the audit store
//! ([`next_to_stop`]). Init sends `Stop`, which gives the instance a
//! stop notice and [`SERVICE_STOP_GRACE_NS`]; it waits for the instance's end and logs
//! `[INIT] stop <name> ok|timeout|fault service=<id>`: `ok` when it exited by itself,
//! `timeout` when the kernel (or, as a fallback, init) terminated it at the deadline, `fault`
//! when it crashed. A crash of any service during the stop is not restarted. After the last row
//! init logs `[INIT] system stopped`. The request line counts the rows running when the stop
//! began and the stopped line the rows it ended, so the two can differ: a row that ends by
//! itself after the stop began and before the stop reaches it, with its end read first, is not
//! stopped and not counted. A running one-shot row (#568) that ends that way is the exception:
//! it is counted and logged `stop <name> ok`, since a one-shot row's job is to end, and once a
//! stop has begun the kernel reports every exit `Exited`, so a one-shot that fails then (a
//! nonzero code, out of memory) is logged `ok` too. #375: the request carries a [`StopAction`]. With
//! `Stay` init then waits with no deadline; with `PowerOff` or `Restart` the line names the
//! action and [`SystemInit::power_action`] tells `bin/init.rs` to call the kernel's `POWER`
//! (#372). Should that call return, init logs why and waits as for `Stay`.
//!
//! #376 liveness: a row whose manifest declares a liveness period is watched from the wake that
//! sees its instance running. Each health report (a `HealthReported` lifecycle message, from
//! syscall 29) restarts the period from when it was made. Reports do not wake init (only an
//! unhealthy one does): when a watched row's period is up, init polls that row's messages for
//! the latest report before it judges it, so it wakes about once a period per row. An instance that sends none for a whole period, or that
//! reports itself unhealthy, is logged `[INIT] unhealthy <name> reason=timeout|self_reported
//! gen=<g> quiet-ms=<ms>` (`quiet-ms`: since init last heard from it) and terminated, and its
//! end goes through the row's restart policy like any exit. A system stop suspends liveness for
//! good: no row is watched and no report is read once it has begun.

use core::fmt::{self, Write};

use clean_slate_native_abi::launcher::{
    AppEntry, AppName, AppState, LaunchRefusal, StartResult, StopAction, StopResult,
};
use clean_slate_native_abi::service_health::decode_event_status;
use clean_slate_native_abi::service_stop::{SERVICE_STOP_GRACE_NS, STOP_EXIT_STATUS_DEADLINE};
use clean_slate_service_fixtures::manifest::{
    accepts_hand_over, next_to_stop, refused_not_listed, spec_named, Grant, RestartSpec,
    ServiceSpec, Start,
};
use clean_slate_service_lifecycle::{
    ticks_add, ticks_reached, DependencyEdge, DependencyMetadata, HealthFailureReason,
    HealthReport, HealthReportOutcome, HealthStatus, InstanceGeneration, LifecycleEvent,
    LifecycleEventKind, LivenessConfig, MonotonicTicks, ProcessId, ServiceHealthRecord, ServiceId,
    ServiceLifecycleState,
};

use crate::control::{LifecycleControl, LifecycleControlError};
use crate::convergence::{
    ConvergedSupervisor, ConvergedSupervisorError, LineBuffer, PriorTerminate, RetiredInstance,
    ServiceConvergenceConfig,
};
use crate::restart_policy::{BoundedRestart, RestartPolicy};
use crate::runtime::{DiagnosticSink, SupervisorError};

/// How long a started instance may stay starting before init stops it and applies its restart
/// policy (provisional, #218 S3b open question).
pub const INIT_READY_TIMEOUT_NS: u64 = 10_000_000_000;

/// The converged supervisor's own health tracker stays off: init watches each row's reports
/// itself, with the row's period (#376), and ends a silent instance through the same terminate
/// a ready timeout uses. With a finite period here every row would also be timed out from its
/// spawn. `ticks_add` saturates, so this deadline is never reached.
const LIVENESS_OFF: LivenessConfig = LivenessConfig::new(u64::MAX);

/// How long after the kernel's stop deadline init terminates a stopping instance itself. The
/// kernel ends it at its deadline on init's next `LIFECYCLE_WAIT`, so this only matters if
/// that did not happen.
pub const INIT_STOP_SLACK_NS: u64 = 250_000_000;

/// Messages handled per wake at most, so one wake cannot turn into a loop.
const MAX_EVENTS_PER_WAKE: usize = 16;

/// The supervisor policy for a manifest row's restart spec. Init's unit is nanoseconds on the
/// `WORK_SET` `NOW` clock, the clock it passes to [`SystemInit::on_wake`].
pub const fn restart_policy(spec: RestartSpec) -> RestartPolicy {
    match spec {
        RestartSpec::Never => RestartPolicy::Never,
        RestartSpec::OnFailure {
            max_attempts,
            backoff_base_ns,
            initial_delay_ns,
        }
        | RestartSpec::OnExitUntilUnready {
            max_attempts,
            backoff_base_ns,
            initial_delay_ns,
        } => RestartPolicy::OnFailure(
            BoundedRestart::new(max_attempts, backoff_base_ns).with_initial_delay(initial_delay_ns),
        ),
    }
}

/// Whether a row's restart count goes back to zero when an instance reports ready.
const fn resets_on_ready(spec: RestartSpec) -> bool {
    matches!(spec, RestartSpec::OnExitUntilUnready { .. })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Progress {
    NotStarted,
    /// A `Start::OnRequest` row with no instance: started only by [`SystemInit::launch`].
    Idle,
    Started,
    /// No retry left (or none allowed); init leaves the service down.
    GaveUp,
    /// A dependency gave up, so init never starts this service.
    Blocked,
    /// #568: a `Start::AtBootOnce` row whose instance reported ready and then exited cleanly.
    /// Settled, never started again, and not down.
    Done,
}

#[derive(Clone, Copy, Debug)]
struct ServiceSlot {
    spec: &'static ServiceSpec,
    progress: Progress,
    /// Generation whose ready deadline is armed, and that deadline.
    ready_deadline: Option<(u32, MonotonicTicks)>,
    announced_ready_generation: u32,
    /// #376: the row's liveness watch; its active generation is the instance watched.
    health: ServiceHealthRecord,
    /// When init last heard from the watched instance: its last report, or the wake that began
    /// the watch.
    last_heard: MonotonicTicks,
}

/// How a stopped row's instance ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StopOutcome {
    /// It exited by itself after the notice.
    Ok,
    /// It was terminated at the deadline.
    Timeout,
    /// It crashed.
    Fault,
}

impl StopOutcome {
    const fn name(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Timeout => "timeout",
            Self::Fault => "fault",
        }
    }
}

/// The row init is stopping.
#[derive(Clone, Copy, Debug)]
struct Stopping {
    index: usize,
    /// When init terminates the instance itself if it is still live.
    deadline: MonotonicTicks,
    /// The instance's end, as its lifecycle message reported it.
    ended: Option<StopOutcome>,
    /// Init terminated it after the deadline.
    forced: bool,
}

/// #373: a system stop under way.
#[derive(Clone, Copy, Debug)]
struct SystemStop<const N: usize> {
    current: Option<Stopping>,
    /// Rows already asked to stop; each is stopped once.
    begun: [bool; N],
    stopped: usize,
    finished: bool,
    /// What to do once every row is down (#375).
    action: StopAction,
}

pub struct SystemInit<C, D, const N: usize> {
    supervisor: ConvergedSupervisor<C, D, N>,
    slots: [Option<ServiceSlot>; N],
    ready_timeout_ns: u64,
    settled_announced: bool,
    /// #619: init has told the kernel its boot settled. Set the first time boot settles and
    /// never cleared, so the report is sent once.
    boot_settled_reported: bool,
    system_stop: Option<SystemStop<N>>,
    /// #582: why the last launch was refused, until [`Self::take_launch_refusal`] takes it.
    /// Only a refusal init reports itself: the kernel records a not-listed refusal (#596).
    launch_refusal: Option<LaunchRefusal>,
    /// How many times init has looked a requested name up (#596 tests).
    #[cfg(test)]
    name_looks: core::cell::Cell<usize>,
}

impl<C, D, const N: usize> SystemInit<C, D, N>
where
    C: LifecycleControl,
    D: DiagnosticSink,
{
    /// Registers every row of `manifest` with its restart policy and dependencies. Starts
    /// nothing until [`Self::boot`].
    pub fn new(
        self_pid: u64,
        control: C,
        diagnostics: D,
        manifest: &'static [ServiceSpec],
        ready_timeout_ns: u64,
    ) -> Result<Self, ConvergedSupervisorError> {
        if manifest.len() > N {
            return Err(ConvergedSupervisorError::UnknownService);
        }
        let mut supervisor =
            ConvergedSupervisor::new(ProcessId(self_pid), control, diagnostics, LIVENESS_OFF);
        supervisor.start()?;
        let mut init = Self {
            supervisor,
            slots: [None; N],
            ready_timeout_ns,
            settled_announced: false,
            boot_settled_reported: false,
            system_stop: None,
            launch_refusal: None,
            #[cfg(test)]
            name_looks: core::cell::Cell::new(0),
        };
        init.emit(format_args!(
            "[INIT] started pid={self_pid} services={}",
            manifest.len()
        ))?;
        for (index, spec) in manifest.iter().enumerate() {
            init.supervisor.register_service(
                spec.id,
                ServiceConvergenceConfig::new(restart_policy(spec.restart), LIVENESS_OFF),
            )?;
            let mut metadata = DependencyMetadata::empty(spec.id);
            for dependency in spec.depends_on {
                let pushed = metadata.push_edge(DependencyEdge {
                    depends_on: *dependency,
                    required_state: ServiceLifecycleState::Running,
                });
                if !pushed {
                    return Err(ConvergedSupervisorError::UnknownService);
                }
            }
            init.supervisor.set_dependencies(metadata)?;
            init.slots[index] = Some(ServiceSlot {
                spec,
                progress: match spec.start {
                    Start::AtBoot | Start::AtBootOnce => Progress::NotStarted,
                    Start::OnRequest => Progress::Idle,
                },
                ready_deadline: None,
                announced_ready_generation: 0,
                health: ServiceHealthRecord::new(spec.id),
                last_heard: 0,
            });
        }
        Ok(init)
    }

    pub fn supervisor(&self) -> &ConvergedSupervisor<C, D, N> {
        &self.supervisor
    }

    /// Starts every row whose dependencies are already met (at boot: those with none).
    pub fn boot(&mut self, now: MonotonicTicks) {
        self.on_wake(now, None);
    }

    /// One wake: `pending` is the service `LIFECYCLE_WAIT` reported, or `None` after a timeout.
    /// Handles that service's messages, runs retries that are due, enforces ready deadlines and
    /// starts rows whose dependencies became ready.
    pub fn on_wake(&mut self, now: MonotonicTicks, pending: Option<ServiceId>) {
        if self.system_stop.is_some() {
            let _ = self.supervisor.advance_ticks(now);
            if let Some(service) = pending {
                self.handle_messages(service, now);
            }
            self.advance_system_stop(now);
            return;
        }
        if self.supervisor.advance_ticks(now).is_err() {
            self.give_up_on_due_retries(now);
        }
        if let Some(service) = pending {
            self.handle_messages(service, now);
        }
        self.collect_due_health_reports(now);
        self.reconcile(now);
        self.start_eligible(now);
        self.announce_settled();
    }

    /// When init must wake without a message: the earliest ready deadline, due retry or (#376)
    /// liveness deadline. `None` once every service is running or given up and no running row
    /// is watched for liveness.
    pub fn next_deadline(&self) -> Option<MonotonicTicks> {
        self.next_deadline_of(true)
    }

    /// Whether [`Self::next_deadline`] is only a liveness watch's: no start, retry or stop
    /// deadline is due before it, so a wait until it is an idle wait (#376).
    pub fn next_deadline_only_watches(&self) -> bool {
        self.next_deadline_of(false).is_none() && self.next_deadline_of(true).is_some()
    }

    /// [`Self::next_deadline`], with or without the liveness deadlines. Boot has settled when
    /// nothing but liveness is left to wake for: watching a running row is not boot work.
    fn next_deadline_of(&self, liveness: bool) -> Option<MonotonicTicks> {
        if let Some(stop) = self.system_stop {
            return stop
                .current
                .filter(|stopping| !stopping.forced)
                .map(|stopping| stopping.deadline);
        }
        let mut earliest: Option<MonotonicTicks> = None;
        let mut consider = |deadline: MonotonicTicks| {
            earliest = Some(earliest.map_or(deadline, |current| current.min(deadline)));
        };
        for slot in self.slots.iter().flatten() {
            if slot.progress != Progress::Started {
                continue;
            }
            if let Some((_, deadline)) = slot.ready_deadline {
                consider(deadline);
            }
            if let Some(deadline) = self.liveness_deadline(slot).filter(|_| liveness) {
                consider(deadline);
            }
            let Some(runtime) = self.supervisor.recovery_runtime(slot.spec.id) else {
                continue;
            };
            // A retry still waiting on a dependency runs when that dependency's next message
            // wakes init, not on a timer that has already expired.
            if runtime.pending() && self.dependencies_running(slot.spec) {
                consider(runtime.not_before());
            }
        }
        earliest
    }

    fn handle_messages(&mut self, service: ServiceId, now: MonotonicTicks) {
        let known = self.slot_index(service).is_some();
        for _ in 0..MAX_EVENTS_PER_WAKE {
            let event = match self.supervisor.poll_lifecycle_event(service) {
                Ok(Some(event)) => event,
                Ok(None) => return,
                Err(_) => {
                    self.give_up(service, "poll failed");
                    return;
                }
            };
            if event.kind == LifecycleEventKind::HealthReported {
                self.on_health_report(event, now);
                continue;
            }
            self.note_stop_outcome(service, event.kind, event.status_code);
            if known && self.finishes_one_shot(event) {
                if self.supervisor.finish_instance(event).is_err() {
                    self.give_up(service, "bad lifecycle message");
                    return;
                }
                self.mark_done(service, event.instance.generation.0);
                continue;
            }
            // A message for a service init does not run is consumed so it cannot wake init
            // again; there is nothing to apply it to.
            if known && self.supervisor.handle_lifecycle_event(event).is_err() {
                self.give_up(service, "bad lifecycle message");
                self.give_up_on_due_retries(now);
                return;
            }
        }
    }

    /// #568: whether `event` is a one-shot row's instance ending its job: an `Exited` of the
    /// running instance (it reported ready first), unless a system stop is stopping that row
    /// now, whose end is the stop's. The kernel reports such an instance's exit `Exited` only
    /// for code 0 after its ready (and, once a system stop has begun, any exit, as for every
    /// row); anything else is `Faulted`, a failure as for any row. Init's own terminate never
    /// comes through here.
    fn finishes_one_shot(&self, event: LifecycleEvent) -> bool {
        let service = event.instance.service;
        let index = self.slot_index(service);
        let being_stopped = self
            .system_stop
            .and_then(|stop| stop.current)
            .is_some_and(|stopping| Some(stopping.index) == index);
        event.kind == LifecycleEventKind::Exited
            && !being_stopped
            && self
                .slot_index(service)
                .and_then(|index| self.slots[index])
                .is_some_and(|slot| {
                    slot.spec.start == Start::AtBootOnce && slot.progress == Progress::Started
                })
            && self
                .supervisor
                .registry()
                .query(service)
                .is_some_and(|snapshot| {
                    snapshot.state == ServiceLifecycleState::Running
                        && snapshot.generation == event.instance.generation.0
                })
    }

    /// #568: the one-shot row `service` did its job; it is settled and starts no more. Once a
    /// system stop has begun, a row that ends this way before the stop reaches it has stopped
    /// by itself: it is counted and logged with the rows the stop ended, `ok`.
    fn mark_done(&mut self, service: ServiceId, generation: u32) {
        let Some(index) = self.slot_index(service) else {
            return;
        };
        let Some(slot) = self.slots[index] else {
            return;
        };
        if let Some(slot) = self.slots[index].as_mut() {
            slot.progress = Progress::Done;
            slot.ready_deadline = None;
        }
        self.stop_watching(index);
        let counted = match self.system_stop.as_mut() {
            Some(stop) if !stop.begun[index] => {
                stop.begun[index] = true;
                stop.stopped += 1;
                true
            }
            _ => false,
        };
        let _ = if counted {
            self.emit(format_args!(
                "[INIT] stop {} {} service={}",
                slot.spec.name(),
                StopOutcome::Ok.name(),
                service.0
            ))
        } else {
            self.emit(format_args!(
                "[INIT] service={} done gen={generation}",
                service.0
            ))
        };
    }

    fn reconcile(&mut self, now: MonotonicTicks) {
        // #575: a due restart that failed other than by the kernel refusing it (the registry
        // out of step with the kernel, say) gives up that row, not the row whose message ran it.
        for service in self.supervisor.take_failed_restarts().into_iter().flatten() {
            self.give_up(service, "restart failed");
        }
        for index in 0..N {
            if self.slots[index].is_some_and(|slot| {
                slot.spec.start == Start::AtBootOnce
                    && slot.progress == Progress::Started
                    && slot
                        .ready_deadline
                        .is_some_and(|(_, deadline)| ticks_reached(now, deadline))
            }) {
                // #568: a one-shot row may have reported ready and exited just before its
                // deadline, with the messages still queued while init woke for something else:
                // read them before judging it.
                if let Some(service) = self.slots[index].map(|slot| slot.spec.id) {
                    self.handle_messages(service, now);
                }
            }
            let Some(slot) = self.slots[index] else {
                continue;
            };
            if slot.progress != Progress::Started {
                continue;
            }
            let service = slot.spec.id;
            let Some(snapshot) = self.supervisor.registry().query(service) else {
                continue;
            };
            match snapshot.state {
                ServiceLifecycleState::Starting => {
                    let armed = slot
                        .ready_deadline
                        .filter(|(generation, _)| *generation == snapshot.generation);
                    let Some((_, deadline)) = armed else {
                        self.set_ready_deadline(
                            index,
                            Some((snapshot.generation, ticks_add(now, self.ready_timeout_ns))),
                        );
                        continue;
                    };
                    if ticks_reached(now, deadline) {
                        self.set_ready_deadline(index, None);
                        let timeout_ms = self.ready_timeout_ns / 1_000_000;
                        let _ = self.emit(format_args!(
                            "[INIT] service={} not ready in {timeout_ms} ms; stopping it",
                            service.0
                        ));
                        if let Err(error) = self.supervisor.terminate(service) {
                            self.give_up_after_terminate(service, error);
                        }
                    }
                }
                ServiceLifecycleState::Running if slot.spec.start == Start::AtBootOnce => {
                    // #568: ready is not the end of a one-shot row: the deadline from its start
                    // stands until it exits, so boot does not settle before it is done.
                    self.announce_ready(index, snapshot.generation);
                    let due = slot.ready_deadline.filter(|(generation, deadline)| {
                        *generation == snapshot.generation && ticks_reached(now, *deadline)
                    });
                    if due.is_some() {
                        self.set_ready_deadline(index, None);
                        let timeout_ms = self.ready_timeout_ns / 1_000_000;
                        let _ = self.emit(format_args!(
                            "[INIT] service={} not done in {timeout_ms} ms; stopping it",
                            service.0
                        ));
                        if let Err(error) = self.supervisor.terminate(service) {
                            self.give_up_after_terminate(service, error);
                        }
                    }
                }
                ServiceLifecycleState::Running => {
                    self.set_ready_deadline(index, None);
                    self.watch_liveness(index, snapshot.generation, now);
                    self.announce_ready(index, snapshot.generation);
                }
                ServiceLifecycleState::Faulted | ServiceLifecycleState::Exited => {
                    self.set_ready_deadline(index, None);
                    self.stop_watching(index);
                    if !self.idle_if_on_request(index, snapshot.state) {
                        self.give_up_if_exhausted(index);
                    }
                }
                // #575: the kernel refused the start of a restart. The supervisor has either
                // scheduled the next attempt (init wakes for it) or run out of attempts.
                ServiceLifecycleState::RestartPending => {
                    self.set_ready_deadline(index, None);
                    self.stop_watching(index);
                    self.give_up_if_exhausted(index);
                }
                _ => {}
            }
        }
        // Re-check after a terminate above turned an instance into a failure.
        for index in 0..N {
            if self.slots[index].is_some_and(|slot| slot.progress == Progress::Started) {
                let failed = self.slots[index]
                    .and_then(|slot| self.supervisor.registry().query(slot.spec.id))
                    .is_some_and(|snapshot| {
                        matches!(
                            snapshot.state,
                            ServiceLifecycleState::Faulted | ServiceLifecycleState::Exited
                        )
                    });
                if failed && !self.idle_if_on_request(index, ServiceLifecycleState::Exited) {
                    self.give_up_if_exhausted(index);
                }
            }
        }
    }

    /// Logs row `index`'s instance `generation` ready, once, and resets its restart count when
    /// its policy says so.
    fn announce_ready(&mut self, index: usize, generation: u32) {
        let Some(slot) = self.slots[index] else {
            return;
        };
        if generation == slot.announced_ready_generation {
            return;
        }
        if let Some(slot) = self.slots[index].as_mut() {
            slot.announced_ready_generation = generation;
        }
        let service = slot.spec.id;
        let _ = self.emit(format_args!(
            "[INIT] service={} ready gen={generation}",
            service.0
        ));
        if resets_on_ready(slot.spec.restart)
            && self.supervisor.reset_restart_attempts(service).is_err()
        {
            self.give_up(service, "restart reset failed");
        }
    }

    /// #376: begins watching row `index`'s running instance `generation`, once, if the row
    /// declares a liveness period; then ends it if it has been silent for a whole period.
    fn watch_liveness(&mut self, index: usize, generation: u32, now: MonotonicTicks) {
        if self.arm_liveness(index, generation, now) {
            return;
        }
        let timed_out = self.slots[index]
            .as_mut()
            .and_then(|slot| slot.health.poll_timeout(now));
        if let Some(event) = timed_out {
            self.end_unhealthy(index, event.generation, event.reason, now);
        }
    }

    /// Begins watching `generation` of row `index` unless it is watched already. Returns
    /// whether it began now, or whether the row is not watched at all.
    fn arm_liveness(&mut self, index: usize, generation: u32, now: MonotonicTicks) -> bool {
        let Some(slot) = self.slots[index] else {
            return true;
        };
        let Some(period_ns) = slot.spec.liveness.period_ns() else {
            return true;
        };
        if self.system_stop.is_some() {
            return true;
        }
        if slot.health.active_generation() == Some(InstanceGeneration(generation)) {
            return false;
        }
        if let Some(slot) = self.slots[index].as_mut() {
            slot.health.begin_instance(
                InstanceGeneration(generation),
                now,
                LivenessConfig::new(period_ns),
            );
            slot.last_heard = now;
        }
        true
    }

    /// Reads the held messages of every watched row whose period is up: the kernel does not
    /// wake init for a report, so its latest one is read here before the row is judged.
    fn collect_due_health_reports(&mut self, now: MonotonicTicks) {
        for index in 0..N {
            let Some(slot) = self.slots[index] else {
                continue;
            };
            if slot.progress != Progress::Started {
                continue;
            }
            if self
                .liveness_deadline(&slot)
                .is_some_and(|deadline| ticks_reached(now, deadline))
            {
                self.handle_messages(slot.spec.id, now);
            }
        }
    }

    fn stop_watching(&mut self, index: usize) {
        if let Some(slot) = self.slots[index].as_mut() {
            slot.health.clear_active_instance();
        }
    }

    /// When row `slot`'s watched instance is next due to have reported.
    fn liveness_deadline(&self, slot: &ServiceSlot) -> Option<MonotonicTicks> {
        slot.health.active_generation()?;
        if slot.health.failure_reason().is_some() {
            return None;
        }
        slot.health.deadline_ticks()
    }

    /// A `HealthReported` message. Read only for a running instance of a row init watches;
    /// a report from an instance that has gone, or after a system stop began, is dropped.
    fn on_health_report(&mut self, event: LifecycleEvent, now: MonotonicTicks) {
        if self.system_stop.is_some() {
            return;
        }
        let service = event.instance.service;
        let Some(index) = self.slot_index(service) else {
            return;
        };
        let Some(slot) = self.slots[index] else {
            return;
        };
        let Some(period_ns) = slot.spec.liveness.period_ns() else {
            return;
        };
        let running = self
            .supervisor
            .registry()
            .query(service)
            .is_some_and(|snapshot| {
                snapshot.state == ServiceLifecycleState::Running
                    && snapshot.generation == event.instance.generation.0
            });
        if slot.progress != Progress::Started || !running {
            return;
        }
        // The ready message and the first report can arrive in one wake, before the watch began.
        self.arm_liveness(index, event.instance.generation.0, now);
        let (status, age_ms) = decode_event_status(event.status_code);
        let Some(status) = HealthStatus::from_repr(status) else {
            return;
        };
        let report = HealthReport::new(service, event.instance.generation, status);
        let outcome = self.slots[index].as_mut().map(|slot| {
            // The period runs from when the report was made, not from when init read it; never
            // from before init last heard from the instance (or began watching it).
            let made_at = now
                .saturating_sub(u64::from(age_ms) * 1_000_000)
                .max(slot.last_heard);
            let outcome = slot
                .health
                .apply_report(report, made_at, LivenessConfig::new(period_ns));
            if !matches!(
                outcome,
                HealthReportOutcome::IgnoredStale { .. }
                    | HealthReportOutcome::IgnoredNoActiveInstance
                    | HealthReportOutcome::IgnoredUnknownService
            ) {
                slot.last_heard = made_at;
            }
            outcome
        });
        if let Some(HealthReportOutcome::MarkedUnhealthy { generation, reason }) = outcome {
            self.end_unhealthy(index, generation, reason, now);
        }
    }

    /// Logs why row `index`'s instance is unhealthy and terminates it. Its exit is a failure
    /// like any other, so the row's restart policy decides what comes next.
    fn end_unhealthy(
        &mut self,
        index: usize,
        generation: InstanceGeneration,
        reason: HealthFailureReason,
        now: MonotonicTicks,
    ) {
        let Some(slot) = self.slots[index] else {
            return;
        };
        let quiet_ms = now.saturating_sub(slot.last_heard) / 1_000_000;
        self.stop_watching(index);
        let service = slot.spec.id;
        // One console message: the kernel's terminate line names the service id and pid.
        let _ = self.emit(format_args!(
            "[INIT] unhealthy {} reason={} gen={} quiet-ms={quiet_ms}",
            slot.spec.name(),
            reason.diagnostic_token(),
            generation.0
        ));
        if let Err(error) = self.supervisor.terminate(service) {
            self.give_up_after_terminate(service, error);
        }
    }

    fn give_up_if_exhausted(&mut self, index: usize) {
        let Some(slot) = self.slots[index] else {
            return;
        };
        let Some(runtime) = self.supervisor.recovery_runtime(slot.spec.id) else {
            return;
        };
        if runtime.pending() {
            if let Some(dependency) = slot
                .spec
                .depends_on
                .iter()
                .copied()
                .find(|dependency| self.has_given_up(*dependency))
            {
                let _ = self.emit(format_args!(
                    "[INIT] gave up service={}: service={} is down",
                    slot.spec.id.0, dependency.0
                ));
                if let Some(slot) = self.slots[index].as_mut() {
                    slot.progress = Progress::GaveUp;
                }
                self.retire(index, PriorTerminate::None);
            }
            return;
        }
        let exhausted = match runtime.policy() {
            RestartPolicy::Never => true,
            RestartPolicy::OnFailure(limits) => runtime.attempts() >= limits.max_attempts,
        };
        if !exhausted {
            return;
        }
        if let Some(slot) = self.slots[index].as_mut() {
            slot.progress = Progress::GaveUp;
        }
        let start_refused = self
            .supervisor
            .registry()
            .query(slot.spec.id)
            .is_some_and(|snapshot| snapshot.state == ServiceLifecycleState::RestartPending);
        let _ = if start_refused {
            self.emit(format_args!(
                "[INIT] gave up service={} restarts={}: start refused",
                slot.spec.id.0,
                runtime.attempts()
            ))
        } else {
            self.emit(format_args!(
                "[INIT] gave up service={} restarts={}; init carries on",
                slot.spec.id.0,
                runtime.attempts()
            ))
        };
        self.retire(index, PriorTerminate::None);
    }

    fn start_eligible(&mut self, now: MonotonicTicks) {
        for index in 0..N {
            let Some(slot) = self.slots[index] else {
                continue;
            };
            if slot.progress != Progress::NotStarted {
                continue;
            }
            if let Some(dependency) = slot
                .spec
                .depends_on
                .iter()
                .copied()
                .find(|dependency| self.has_given_up(*dependency))
            {
                if let Some(slot) = self.slots[index].as_mut() {
                    slot.progress = Progress::Blocked;
                }
                let _ = self.emit(format_args!(
                    "[INIT] not starting service={}: service={} is down",
                    slot.spec.id.0, dependency.0
                ));
                continue;
            }
            if !self.dependencies_running(slot.spec) {
                continue;
            }
            let _ = self.emit_start_line(slot.spec);
            match self.supervisor.request_start(slot.spec.id) {
                Ok(()) => {
                    if let Some(slot) = self.slots[index].as_mut() {
                        slot.progress = Progress::Started;
                    }
                    let generation = self
                        .supervisor
                        .registry()
                        .query(slot.spec.id)
                        .map_or(0, |snapshot| snapshot.generation);
                    self.set_ready_deadline(
                        index,
                        Some((generation, ticks_add(now, self.ready_timeout_ns))),
                    );
                }
                Err(_) => self.give_up(slot.spec.id, "start request failed"),
            }
        }
    }

    fn announce_settled(&mut self) {
        let mut running = 0;
        let mut down = 0;
        let mut idle = 0;
        let mut done = 0;
        for slot in self.slots.iter().flatten() {
            match slot.progress {
                Progress::GaveUp | Progress::Blocked => down += 1,
                Progress::Idle => idle += 1,
                Progress::Done => done += 1,
                Progress::Started
                    if self
                        .supervisor
                        .registry()
                        .query(slot.spec.id)
                        .is_some_and(|snapshot| {
                            snapshot.state == ServiceLifecycleState::Running
                        }) =>
                {
                    running += 1
                }
                _ => {}
            }
        }
        let total = self.slots.iter().flatten().count();
        // `no deadline` in the line means no boot work: a row watched for liveness still wakes
        // init once a period.
        let settled =
            running + down + idle + done == total && self.next_deadline_of(false).is_none();
        if settled && !self.settled_announced {
            if let Ok(line) = settled_line(running, down, idle, done) {
                let _ = self.supervisor.emit_diagnostic(line.as_str());
            }
        }
        // #619: the kernel's test baseline waits for this. Its answer changes nothing here.
        if settled && !self.boot_settled_reported {
            self.boot_settled_reported = true;
            let _ = self.supervisor.report_boot_settled();
        }
        self.settled_announced = settled;
    }

    /// An on-request row whose instance ended goes back to [`Progress::Idle`]: it restarts
    /// `Never` and starts again only when asked. Returns whether `index` was such a row.
    fn idle_if_on_request(&mut self, index: usize, state: ServiceLifecycleState) -> bool {
        let Some(slot) = self.slots[index] else {
            return false;
        };
        if slot.spec.start != Start::OnRequest || slot.progress != Progress::Started {
            return slot.spec.start == Start::OnRequest;
        }
        if let Some(slot) = self.slots[index].as_mut() {
            slot.progress = Progress::Idle;
            slot.ready_deadline = None;
        }
        let how = if state == ServiceLifecycleState::Faulted {
            "faulted"
        } else {
            "exited"
        };
        let _ = self.emit(format_args!(
            "[INIT] service={} {how}; starts again on request",
            slot.spec.id.0
        ));
        true
    }

    /// #237: a launcher client asks for the row named `name`. Starts it when it is idle (an
    /// on-request row with no instance) and every row it depends on is running. Returns the
    /// answer and the row's service id (0 when no row has that name).
    ///
    /// `requester` is the client's pid from the kernel's envelope on its request (#480). A row
    /// that is not listed ([`ServiceSpec::listed`], the hostile fixture's window) is started
    /// only for the live instance of `UNLISTED_STARTER`, the serial shell's row, which
    /// `from_starter` says: the kernel's stamp on the request
    /// (`LAUNCHER_FROM_UNLISTED_STARTER`), set when init received it, never init's own view of
    /// which instance is live. Anyone else is answered as for a name no row has, by the rule
    /// (`refused_not_listed`) the kernel recorded the refusal by at that receive (#596), so the
    /// two cannot disagree.
    ///
    /// Both refusals take the same path (#596): one look for the name ([`Self::slot_named`],
    /// every slot, every byte), then the one `UnknownName` exit, which writes the same line.
    /// Nothing after the look compares a name again, and nothing before it depends on the name,
    /// so init does the same work for an unlisted row as for a name no row has; what still
    /// differs is the kernel's one audit-ring append at the receive.
    ///
    /// #582: a refusal because a system stop is under way is left for
    /// [`Self::take_launch_refusal`], which the caller calls once it has posted the answer and
    /// reports to the kernel for the audit chain.
    pub fn launch(
        &mut self,
        now: MonotonicTicks,
        name: &[u8],
        requester: u64,
        from_starter: bool,
    ) -> (StartResult, u32) {
        // A refusal a caller did not take belongs to an earlier request, never this one.
        self.launch_refusal = None;
        let index = self.slot_named(name);
        let row = index
            .and_then(|index| self.slots[index])
            .map(|slot| slot.spec);
        match index.filter(|_| !refused_not_listed(row, from_starter)) {
            Some(index) => self.launch_slot(now, index, None),
            None => {
                let _ = self.emit(format_args!(
                    "[INIT] launch result=unknown-name pid={requester}"
                ));
                (StartResult::UnknownName, 0)
            }
        }
    }

    /// #459: a launcher client asks for the row named `name` with the file it staged for that
    /// row attached (`START_WITH`). Only for a requester that is the live instance of a row
    /// holding `Grant::OpenWith` (else `HandOverRefused`, logged), and (#600) only for a row
    /// that takes a hand-over (`accepts_hand_over`, Documents) and, as for [`Self::launch`], is
    /// not an unlisted row asked for by anyone but the serial shell. Every other name, whether
    /// no row has it, its row takes no hand-over, or its row is not listed, gets one answer,
    /// `HandOverRefused` with service 0, and one line, decided by the one name look before
    /// any row's state is read and without a start control to the kernel: so a `START_WITH`
    /// tells a client nothing about which rows exist or what state they are in. For the row
    /// that takes it the answer says that row's state (`AlreadyRunning`, `Busy`, `Refused`), as
    /// a client needs to tell the person, and the start passes `requester` to the kernel, which
    /// attaches the hand-over only if that very instance staged it for this very row; a refusal
    /// there starts nothing (`HandOverRefused` with the row's id).
    ///
    /// Any answer that came without the kernel seeing the stage (all but `Started` and the
    /// kernel's own `HandOverRefused`) has init ask the kernel to discard it, for row 0 when
    /// the name was refused: a stage serves one `START_WITH` at most. The grant check
    /// (`no open-with grant`) stays a console line and discards nothing, as before.
    pub fn launch_with_hand_over(
        &mut self,
        now: MonotonicTicks,
        name: &[u8],
        requester: u64,
        from_starter: bool,
    ) -> (StartResult, u32) {
        // A refusal a caller did not take belongs to an earlier request, never this one.
        self.launch_refusal = None;
        let holds = requester != 0
            && self.slots.iter().flatten().any(|slot| {
                slot.spec.grants(Grant::OpenWith)
                    && self
                        .supervisor
                        .registry()
                        .query(slot.spec.id)
                        .and_then(|snapshot| snapshot.active_pid)
                        == Some(requester)
            });
        if !holds {
            let _ = self.emit(format_args!(
                "[INIT] launch result=hand-over-refused: no open-with grant, pid={requester}"
            ));
            return (StartResult::HandOverRefused, 0);
        }
        let index = self.slot_named(name);
        let row = index
            .and_then(|index| self.slots[index])
            .map(|slot| slot.spec);
        let takes = row.is_some_and(|row| accepts_hand_over(row.id))
            && !refused_not_listed(row, from_starter);
        let (result, service) = match index.filter(|_| takes) {
            Some(index) => self.launch_slot(now, index, Some(requester)),
            None => {
                let _ = self.emit(format_args!("[INIT] start-with refused pid={requester}"));
                (StartResult::HandOverRefused, 0)
            }
        };
        if service == 0 || !matches!(result, StartResult::Started | StartResult::HandOverRefused) {
            let discarded = self
                .supervisor
                .discard_hand_over(ServiceId(service), requester);
            if discarded.is_err() {
                let _ = self.emit(format_args!(
                    "[INIT] hand-over from={requester} not discarded"
                ));
            }
        }
        (result, service)
    }

    /// #596: the slot whose row's launch name is `name`: every slot is looked at and every
    /// name compared over all its bytes (`spec_named`), whatever `name` is and wherever (or
    /// whether) a row has it. The only place init compares a requested name.
    fn slot_named(&self, name: &[u8]) -> Option<usize> {
        #[cfg(test)]
        self.name_looks.set(self.name_looks.get() + 1);
        let mut found = None;
        for (index, slot) in self.slots.iter().enumerate() {
            let named = slot.is_some_and(|slot| spec_named(slot.spec, name));
            if named & found.is_none() {
                found = Some(index);
            }
        }
        found
    }

    /// How many times [`Self::slot_named`] has looked for a name.
    #[cfg(test)]
    pub(crate) fn name_looks(&self) -> usize {
        self.name_looks.get()
    }

    /// Starts slot `index`'s row on request, attaching the hand-over `hand_over_from` staged
    /// for it (#459), unless a system stop is under way or its state answers otherwise.
    fn launch_slot(
        &mut self,
        now: MonotonicTicks,
        index: usize,
        hand_over_from: Option<u64>,
    ) -> (StartResult, u32) {
        let Some(slot) = self.slots[index] else {
            return (StartResult::UnknownName, 0);
        };
        let service = slot.spec.id.0;
        if self.system_stop.is_some() {
            let _ = self.emit(format_args!(
                "[INIT] launch service={service} result=refused: system stopping"
            ));
            self.launch_refusal = Some(LaunchRefusal::SystemStopping);
            return (StartResult::Refused, service);
        }
        let result = match self.app_state(&slot) {
            AppState::Starting | AppState::Running => StartResult::AlreadyRunning,
            AppState::Restarting => StartResult::Busy,
            AppState::Down => StartResult::Refused,
            AppState::Idle if slot.progress != Progress::Idle => StartResult::Busy,
            AppState::Idle => self.start_on_request(index, now, hand_over_from),
        };
        let _ = self.emit(format_args!(
            "[INIT] launch name={} service={service} result={}",
            slot.spec.launch_name.unwrap_or(""),
            result.name()
        ));
        if let Some(requester) = hand_over_from {
            // A line of its own: one console message holds 64 bytes.
            let _ = self.emit(format_args!(
                "[INIT] hand-over from={requester} service={service}"
            ));
        }
        (result, service)
    }

    /// #582: why the last [`Self::launch`] was refused, when init reports the refusal for the
    /// audit chain (a system stop under way); taken once, after the answer is posted. A
    /// not-listed refusal is never here: the kernel recorded it when init received the request
    /// (#596).
    pub fn take_launch_refusal(&mut self) -> Option<LaunchRefusal> {
        self.launch_refusal.take()
    }

    /// #582: the kernel wrote no audit record for a launch refusal init reported; `status` is
    /// its answer. One console line, so the gap in the audit chain is at least in init's log.
    pub fn launch_refusal_report_failed(&mut self, reason: LaunchRefusal, status: u64) {
        let reason = match reason {
            LaunchRefusal::SystemStopping => "stopping",
            LaunchRefusal::NotListed => "unlisted",
        };
        let _ = self.emit(format_args!(
            "[INIT] refusal not audited reason={reason} status={}",
            status as i64
        ));
    }

    /// Starts row `index`, attaching the hand-over `hand_over_from` staged for it (#459).
    fn start_on_request(
        &mut self,
        index: usize,
        now: MonotonicTicks,
        hand_over_from: Option<u64>,
    ) -> StartResult {
        let Some(slot) = self.slots[index] else {
            return StartResult::Refused;
        };
        if slot
            .spec
            .depends_on
            .iter()
            .any(|dependency| self.has_given_up(*dependency))
        {
            return StartResult::Refused;
        }
        if !self.dependencies_running(slot.spec) {
            return StartResult::Busy;
        }
        let _ = self.emit_start_line(slot.spec);
        let started = match hand_over_from {
            None => self.supervisor.request_start(slot.spec.id),
            Some(requester) => self
                .supervisor
                .request_start_with_hand_over(slot.spec.id, requester),
        };
        match started {
            Ok(()) => {}
            Err(ConvergedSupervisorError::Supervisor(SupervisorError::Control(
                LifecycleControlError::HandOverRefused,
            ))) => return StartResult::HandOverRefused,
            // #597: the kernel took the `Start` and a step after it failed. The row is given
            // up, which terminates that instance, rather than left idle with an instance init
            // no longer manages.
            Err(_) if self.supervisor.may_run_instance(slot.spec.id) => {
                self.give_up(slot.spec.id, "start request failed");
                return StartResult::Refused;
            }
            Err(_) => return StartResult::Refused,
        }
        let generation = self
            .supervisor
            .registry()
            .query(slot.spec.id)
            .map_or(0, |snapshot| snapshot.generation);
        if let Some(slot) = self.slots[index].as_mut() {
            slot.progress = Progress::Started;
        }
        self.set_ready_deadline(
            index,
            Some((generation, ticks_add(now, self.ready_timeout_ns))),
        );
        self.settled_announced = false;
        StartResult::Started
    }

    /// The rows a launcher client may list and start, in manifest order. A row that is not
    /// listed (`ServiceSpec::listed`, the hostile fixture's window, #480) is left out, though
    /// [`Self::launch`] still starts it by name.
    pub fn launch_entries(&self) -> impl Iterator<Item = AppEntry> + '_ {
        self.slots.iter().flatten().filter_map(|slot| {
            if !slot.spec.listed() {
                return None;
            }
            let name = AppName::new(slot.spec.launch_name?.as_bytes())?;
            let snapshot = self.supervisor.registry().query(slot.spec.id);
            let state = self.app_state(slot);
            let live = matches!(state, AppState::Starting | AppState::Running);
            Some(AppEntry {
                service: slot.spec.id.0,
                state,
                generation: snapshot.map_or(0, |snapshot| snapshot.generation),
                pid: snapshot
                    .and_then(|snapshot| snapshot.active_pid)
                    .filter(|_| live)
                    .unwrap_or(0),
                name,
            })
        })
    }

    fn app_state(&self, slot: &ServiceSlot) -> AppState {
        match slot.progress {
            Progress::GaveUp | Progress::Blocked => return AppState::Down,
            // A done one-shot row has no launch name, so no client sees it listed.
            Progress::Idle | Progress::NotStarted | Progress::Done => return AppState::Idle,
            Progress::Started => {}
        }
        let Some(snapshot) = self.supervisor.registry().query(slot.spec.id) else {
            return AppState::Idle;
        };
        match snapshot.state {
            ServiceLifecycleState::Declared => AppState::Idle,
            ServiceLifecycleState::Starting => AppState::Starting,
            ServiceLifecycleState::Running | ServiceLifecycleState::Stopping => AppState::Running,
            ServiceLifecycleState::Exited
            | ServiceLifecycleState::Faulted
            | ServiceLifecycleState::RestartPending => AppState::Restarting,
        }
    }

    /// #373: whether a system stop has been asked for.
    pub fn system_stopping(&self) -> bool {
        self.system_stop.is_some()
    }

    /// #373: whether every row a system stop had to stop is down.
    pub fn system_stopped(&self) -> bool {
        self.system_stop.is_some_and(|stop| stop.finished)
    }

    /// #375: what init is to do now that a system stop has finished: `Some` only once every
    /// row is down, and never for [`StopAction::Stay`].
    pub fn power_action(&self) -> Option<StopAction> {
        self.system_stop
            .filter(|stop| stop.finished)
            .map(|stop| stop.action)
            .filter(|action| *action != StopAction::Stay)
    }

    /// #375: the kernel's `POWER` returned, so the machine is still up; init stays, as after a
    /// `Stay` stop.
    pub fn power_failed(&mut self, action: StopAction, status: i64) {
        if let Some(stop) = self.system_stop.as_mut() {
            stop.action = StopAction::Stay;
        }
        let _ = self.emit(format_args!(
            "[INIT] {} failed status={status}; waiting, no deadline",
            action.name()
        ));
    }

    /// #373: stops the system, once. From here on no restart policy fires and no row starts;
    /// the running rows are stopped in reverse manifest order, one at a time, the audit reader
    /// after every row it does not need (#430). Once they are all down init does `action`
    /// (#375).
    pub fn request_system_stop(&mut self, now: MonotonicTicks, action: StopAction) -> StopResult {
        if self.system_stop.is_some() {
            let _ = self.emit(format_args!(
                "[INIT] system stop requested again; already stopping"
            ));
            return StopResult::AlreadyStopping;
        }
        self.supervisor.suspend_restarts();
        for index in 0..N {
            self.stop_watching(index);
        }
        let live = (0..N).filter(|index| self.stoppable(*index)).count();
        self.system_stop = Some(SystemStop {
            current: None,
            begun: [false; N],
            stopped: 0,
            finished: false,
            action,
        });
        let _ = self.emit(format_args!(
            "[INIT] system stop requested action={} services={live}",
            action.name()
        ));
        self.advance_system_stop(now);
        StopResult::Accepted
    }

    /// #373: a `SYSTEM_STOP` from a client without `LAUNCH_POWER`. Nothing changes.
    pub fn refuse_system_stop(&mut self) {
        let _ = self.emit(format_args!("{STOP_REFUSED_LINE}"));
    }

    /// #600: a `LIST` or `START` from `requester` on a connection without `LAUNCH_START` (the
    /// file picker's, which may only `START_WITH`) was refused. One line, the same whatever
    /// the request named; the kernel recorded the refusal when init received it.
    pub fn refuse_without_start_right(&mut self, requester: u64) {
        let _ = self.emit(format_args!(
            "[INIT] launch refused: no start right, pid={requester}"
        ));
    }

    /// Whether row `index` has an instance a system stop must end. #597: a given-up row's
    /// instance is terminated when it is given up, but one the kernel refused to terminate is
    /// still stopped here, in its row's place in the order.
    fn stoppable(&self, index: usize) -> bool {
        let Some(slot) = self.slots[index] else {
            return false;
        };
        if slot.progress == Progress::GaveUp {
            return self.supervisor.may_run_instance(slot.spec.id);
        }
        slot.progress == Progress::Started
            && self
                .supervisor
                .registry()
                .query(slot.spec.id)
                .is_some_and(|snapshot| {
                    matches!(
                        snapshot.state,
                        ServiceLifecycleState::Starting
                            | ServiceLifecycleState::Running
                            | ServiceLifecycleState::Stopping
                    )
                })
    }

    /// Records how the instance being stopped ended, from its lifecycle message.
    fn note_stop_outcome(&mut self, service: ServiceId, kind: LifecycleEventKind, status: u32) {
        let Some(stop) = self.system_stop.as_mut() else {
            return;
        };
        let Some(stopping) = stop.current.as_mut() else {
            return;
        };
        let current = self.slots[stopping.index].map(|slot| slot.spec.id);
        if current != Some(service) || stopping.ended.is_some() {
            return;
        }
        stopping.ended = match kind {
            LifecycleEventKind::Exited if status == STOP_EXIT_STATUS_DEADLINE => {
                Some(StopOutcome::Timeout)
            }
            LifecycleEventKind::Exited if stopping.forced => Some(StopOutcome::Timeout),
            LifecycleEventKind::Exited => Some(StopOutcome::Ok),
            LifecycleEventKind::Faulted => Some(StopOutcome::Fault),
            _ => None,
        };
    }

    /// Moves the system stop on as far as it can without waiting: logs the end of the row being
    /// stopped, then stops the next running row ([`next_to_stop`]), until one is left to wait
    /// for.
    fn advance_system_stop(&mut self, now: MonotonicTicks) {
        for _ in 0..=N {
            let Some(stop) = self.system_stop else {
                return;
            };
            if stop.finished {
                return;
            }
            if let Some(stopping) = stop.current {
                if !self.finish_stopping(stopping, now) {
                    return;
                }
                continue;
            }
            let rows = self.slots.map(|slot| slot.map(|slot| slot.spec));
            let next = next_to_stop(&rows, |index| !stop.begun[index] && self.stoppable(index));
            let Some(index) = next else {
                if let Some(stop) = self.system_stop.as_mut() {
                    stop.finished = true;
                }
                let _ = match stop.action {
                    StopAction::Stay => self.emit(format_args!(
                        "[INIT] system stopped services={}; waiting, no deadline",
                        stop.stopped
                    )),
                    action => self.emit(format_args!(
                        "[INIT] system stopped services={}; {}",
                        stop.stopped,
                        action.name()
                    )),
                };
                return;
            };
            self.begin_stopping(index, now);
        }
    }

    fn begin_stopping(&mut self, index: usize, now: MonotonicTicks) {
        let Some(slot) = self.slots[index] else {
            return;
        };
        if let Some(stop) = self.system_stop.as_mut() {
            stop.begun[index] = true;
            stop.current = Some(Stopping {
                index,
                deadline: ticks_add(
                    now,
                    SERVICE_STOP_GRACE_NS.saturating_add(INIT_STOP_SLACK_NS),
                ),
                ended: None,
                forced: false,
            });
        }
        let service = slot.spec.id;
        let _ = self.emit(format_args!(
            "[INIT] stopping {} service={}",
            slot.spec.name(),
            service.0
        ));
        if self.supervisor.stop(service).is_err() {
            // #375: the instance may have ended on its own just before the stop (the terminal's
            // shell hangs up once the terminal is gone), with its lifecycle message still
            // queued. Then it is down already, and how it ended is its stop outcome.
            self.handle_messages(service, now);
            if !self.stoppable(index) {
                return;
            }
            let _ = self.emit(format_args!(
                "[INIT] stop {} refused service={}; terminating",
                slot.spec.name(),
                service.0
            ));
            self.force_stop(index);
        }
        // A kernel without a clock ends the instance at once; its message may be queued.
        self.handle_messages(service, now);
    }

    /// Init's fallback: the instance outlived its deadline, so terminate it.
    fn force_stop(&mut self, index: usize) {
        if let Some(stopping) = self
            .system_stop
            .as_mut()
            .and_then(|stop| stop.current.as_mut())
            .filter(|stopping| stopping.index == index)
        {
            stopping.forced = true;
        }
        let Some(slot) = self.slots[index] else {
            return;
        };
        if self.supervisor.terminate(slot.spec.id).is_err() {
            let _ = self.emit(format_args!(
                "[INIT] terminate failed service={}; carrying on",
                slot.spec.id.0
            ));
        }
    }

    /// Handles the row being stopped. Returns whether it is done with, so the next row can go.
    fn finish_stopping(&mut self, stopping: Stopping, now: MonotonicTicks) -> bool {
        let Some(slot) = self.slots[stopping.index] else {
            return true;
        };
        let state = self
            .supervisor
            .registry()
            .query(slot.spec.id)
            .map(|snapshot| snapshot.state);
        // #597: a given-up row stopped on evidence its registry may not show (a `Start` the
        // kernel took whose call then failed) has ended only once that evidence is gone.
        // #626: for a given-up row that evidence, not the registry (which may not have followed
        // the instance's end), says whether an instance is left.
        let unseen_instance =
            slot.progress == Progress::GaveUp && self.supervisor.may_run_instance(slot.spec.id);
        let ended = if slot.progress == Progress::GaveUp {
            !unseen_instance
        } else {
            matches!(
                state,
                None | Some(ServiceLifecycleState::Exited)
                    | Some(ServiceLifecycleState::Faulted)
                    | Some(ServiceLifecycleState::Declared)
            )
        };
        if !ended {
            if unseen_instance && stopping.forced {
                // Init's `Terminate` was refused and no message will end the wait: nothing
                // more init can do for it.
                let _ = self.emit(format_args!(
                    "[INIT] stop {} timeout service={}; left behind",
                    slot.spec.name(),
                    slot.spec.id.0
                ));
                self.end_current();
                return true;
            }
            if stopping.forced || !ticks_reached(now, stopping.deadline) {
                return false;
            }
            let _ = self.emit(format_args!(
                "[INIT] service={} still live after its stop deadline; terminating",
                slot.spec.id.0
            ));
            self.force_stop(stopping.index);
            // #626: a given-up row's evidence decides, as above: its registry may not show the
            // end its `Terminate` (which the kernel may have taken) brought.
            let still_live = if slot.progress == Progress::GaveUp {
                self.supervisor.may_run_instance(slot.spec.id)
            } else {
                self.supervisor
                    .registry()
                    .query(slot.spec.id)
                    .is_some_and(|snapshot| {
                        !matches!(
                            snapshot.state,
                            ServiceLifecycleState::Exited | ServiceLifecycleState::Faulted
                        )
                    })
            };
            if still_live {
                // Nothing more init can do for it; do not hold up the rest.
                let _ = self.emit(format_args!(
                    "[INIT] stop {} timeout service={}; left behind",
                    slot.spec.name(),
                    slot.spec.id.0
                ));
                self.end_current();
                return true;
            }
        }
        let outcome = self
            .system_stop
            .and_then(|stop| stop.current)
            .and_then(|current| {
                current.ended.or(if current.forced {
                    Some(StopOutcome::Timeout)
                } else {
                    None
                })
            })
            .unwrap_or(match state {
                Some(ServiceLifecycleState::Faulted) => StopOutcome::Fault,
                _ => StopOutcome::Ok,
            });
        let _ = self.emit(format_args!(
            "[INIT] stop {} {} service={}",
            slot.spec.name(),
            outcome.name(),
            slot.spec.id.0
        ));
        self.end_current();
        true
    }

    fn end_current(&mut self) {
        if let Some(stop) = self.system_stop.as_mut() {
            stop.current = None;
            stop.stopped += 1;
        }
    }

    fn emit_start_line(&mut self, spec: &ServiceSpec) -> Result<(), ConvergedSupervisorError> {
        let mut line = LineBuffer::new();
        let mut result = write!(line, "[INIT] ");
        // `service=A,B ready; starting service=C`: one line names every dependency and still
        // fits one console message.
        for (index, dependency) in spec.depends_on.iter().enumerate() {
            let separator = if index == 0 { "service=" } else { "," };
            result = result.and(write!(line, "{separator}{}", dependency.0));
        }
        let separator = if spec.depends_on.is_empty() {
            ""
        } else {
            " ready; "
        };
        result = result.and(writeln!(line, "{separator}starting service={}", spec.id.0));
        result.map_err(|_| ConvergedSupervisorError::UnknownService)?;
        self.supervisor.emit_diagnostic(line.as_str())
    }

    fn give_up(&mut self, service: ServiceId, reason: &str) {
        self.give_up_after(service, reason, PriorTerminate::None);
    }

    /// [`Self::give_up`] when init's own `Terminate` of the row's instance failed, the kernel
    /// having taken or refused it (`prior`): the give-up does not ask the kernel again (#597).
    fn give_up_after_terminate(&mut self, service: ServiceId, prior: PriorTerminate) {
        self.give_up_after(service, "terminate failed", prior);
    }

    fn give_up_after(&mut self, service: ServiceId, reason: &str, prior: PriorTerminate) {
        let Some(index) = self.slot_index(service) else {
            return;
        };
        if let Some(slot) = self.slots[index].as_mut() {
            slot.progress = Progress::GaveUp;
            slot.ready_deadline = None;
        }
        let _ = self.emit(format_args!(
            "[INIT] gave up service={}: {reason}",
            service.0
        ));
        self.retire(index, prior);
    }

    /// #597: row `index` has just been given up. No restart of it runs again, and an instance
    /// init has evidence of is terminated, so none outlives a row the launcher reports down,
    /// unless the kernel refuses the `Terminate` (then a system stop still stops it). Every
    /// give-up comes through here. The instance's end is read from its messages by the next
    /// [`Self::handle_messages`] of the row, like any end.
    fn retire(&mut self, index: usize, prior: PriorTerminate) {
        let Some(slot) = self.slots[index] else {
            return;
        };
        self.stop_watching(index);
        let service = slot.spec.id;
        let _ = match self.supervisor.retire(service, prior) {
            Ok(RetiredInstance::Terminated) if prior == PriorTerminate::None => self.emit(
                format_args!("[INIT] terminated given-up service={}", service.0),
            ),
            Ok(RetiredInstance::TerminateRefused) => self.emit(format_args!(
                "[INIT] terminate failed service={}; carrying on",
                service.0
            )),
            Ok(RetiredInstance::Terminated | RetiredInstance::NoneLive) | Err(_) => Ok(()),
        };
    }

    /// A supervisor call that drives due retries failed; each service with a retry due is the
    /// one that may have failed, and is left down rather than retried in a loop.
    fn give_up_on_due_retries(&mut self, now: MonotonicTicks) {
        for index in 0..N {
            let Some(slot) = self.slots[index] else {
                continue;
            };
            let due = self
                .supervisor
                .recovery_runtime(slot.spec.id)
                .is_some_and(|runtime| {
                    runtime.pending() && ticks_reached(now, runtime.not_before())
                });
            if slot.progress == Progress::Started && due {
                self.give_up(slot.spec.id, "restart failed");
            }
        }
    }

    fn set_ready_deadline(&mut self, index: usize, deadline: Option<(u32, MonotonicTicks)>) {
        if let Some(slot) = self.slots[index].as_mut() {
            slot.ready_deadline = deadline;
        }
    }

    fn dependencies_running(&self, spec: &ServiceSpec) -> bool {
        spec.depends_on.iter().all(|dependency| {
            self.supervisor
                .registry()
                .query(*dependency)
                .is_some_and(|snapshot| snapshot.state == ServiceLifecycleState::Running)
        })
    }

    fn has_given_up(&self, service: ServiceId) -> bool {
        self.slot_index(service)
            .and_then(|index| self.slots[index])
            .is_some_and(|slot| matches!(slot.progress, Progress::GaveUp | Progress::Blocked))
    }

    fn slot_index(&self, service: ServiceId) -> Option<usize> {
        self.slots
            .iter()
            .position(|slot| slot.is_some_and(|slot| slot.spec.id == service))
    }

    /// Whether boot has settled: every row is running, idle or given up, and nothing is due.
    pub fn is_settled(&self) -> bool {
        self.settled_announced
    }

    /// #379: two lines about the resource snapshot, each one console message. The boot lanes
    /// check the first.
    pub fn report_usage(&mut self, summary: &crate::usage::UsageSummary) {
        let _ = self.emit(format_args!(
            "[INIT] usage rows={} init={} compositor={} init-cpu-grew={}",
            summary.rows,
            u8::from(summary.lists_init),
            u8::from(summary.lists_compositor),
            u8::from(summary.init_cpu_grew),
        ));
        let _ = self.emit(format_args!(
            "[INIT] usage busy-permille={} init-cpu-us={}",
            summary.busy_permille, summary.init_cpu_us
        ));
    }

    /// #379: the snapshot could not be read.
    pub fn report_usage_unavailable(&mut self, status: u64) {
        let _ = self.emit(format_args!("[INIT] usage unavailable status={status:#x}"));
    }

    fn emit(&mut self, args: fmt::Arguments<'_>) -> Result<(), ConvergedSupervisorError> {
        let mut line = LineBuffer::new();
        writeln!(line, "{args}").map_err(|_| ConvergedSupervisorError::UnknownService)?;
        self.supervisor.emit_diagnostic(line.as_str())
    }
}

/// #628: init's answer to a `SYSTEM_STOP` from a client without `LAUNCH_POWER`. Within one
/// 64-byte console message with its newline, so the console shows it whole.
pub const STOP_REFUSED_LINE: &str = "[INIT] system stop refused: the client lacks launch_power";

/// The settle line for these counts, newline included. `idle=` appears only with on-request
/// rows, so manifests without any keep the line. The line with `idle=` drops `waiting,` to stay
/// within one 64-byte console message with two-digit counts (#380: the default desktop's task
/// monitor), and the line with `done=` (#568: one-shot rows) drops `; no deadline` too.
fn settled_line(
    running: usize,
    down: usize,
    idle: usize,
    done: usize,
) -> Result<LineBuffer, fmt::Error> {
    let mut line = LineBuffer::new();
    if done != 0 {
        writeln!(
            line,
            "[INIT] boot settled running={running} down={down} idle={idle} done={done}"
        )?;
    } else if idle == 0 {
        writeln!(
            line,
            "[INIT] boot settled running={running} down={down}; waiting, no deadline"
        )?;
    } else {
        writeln!(
            line,
            "[INIT] boot settled running={running} down={down} idle={idle}; no deadline"
        )?;
    }
    Ok(line)
}

#[cfg(test)]
pub(crate) mod tests {
    extern crate std;

    use std::cell::RefCell;
    use std::rc::Rc;
    use std::string::{String, ToString};
    use std::vec::Vec;

    use clean_slate_service_fixtures::manifest::SYSTEM_MANIFEST;
    use clean_slate_service_fixtures::{
        AUDIT_SERVICE_ID, CONSOLE_SERVICE_ID, NETWORK_SERVICE_ID, STORAGE_SERVICE_ID,
        SYSTEM_SHELL_SERVICE_ID,
    };
    use clean_slate_service_lifecycle::{
        ControlRequest, ControlRequestKind, DomainId, InstanceGeneration, LifecycleEvent,
        LifecycleEventKind, ServiceInstanceId,
    };

    use super::*;
    use crate::control::{FakeLifecycleControl, LifecycleControlError};
    use crate::runtime::SupervisorError;

    const SECOND: u64 = 1_000_000_000;
    const INIT_PID: u64 = 3;

    /// Answers control requests the way the kernel does: Start spawns a new instance,
    /// Terminate reports it exited. Requests are recorded by the wrapped fake.
    #[derive(Default)]
    pub(crate) struct KernelModel {
        pub(crate) fake: FakeLifecycleControl<64>,
        next_pid: u64,
        live: Vec<(ServiceId, ServiceInstanceId)>,
        generations: Vec<(ServiceId, u32)>,
        polls: usize,
        /// #459: the hand-overs the model kernel would attach, as (requester, row): what a
        /// requester staged. A start with a hand-over uses its entry up.
        pub(crate) staged: Vec<(u64, ServiceId)>,
        /// #459: the starts that attached a hand-over, as (row, requester).
        pub(crate) handed: Vec<(ServiceId, u64)>,
        /// The discards init asked for: the row it was asked for (0 for no row) and the
        /// requester whose stage went.
        pub(crate) discarded: Vec<(ServiceId, u64)>,
        /// #575: how many more controls of each kind for each service the kernel refuses (a
        /// `Start` with its process table full, say). A refused control is not recorded and
        /// changes nothing.
        refuse: Vec<(ServiceId, ControlRequestKind, usize)>,
        /// #597: the services with an instance running in the model kernel: started and not
        /// yet ended by `Restart`, `Terminate` or a reported exit.
        running: Vec<ServiceId>,
        /// #597: each entry fails the next poll of that service's messages once.
        fail_polls: Vec<ServiceId>,
        /// #596: when set, every call init makes on the kernel is also a line here, in order
        /// with init's own lines.
        pub(crate) trace: Option<SharedLog>,
        /// #619: how many boot-settled reports init sent.
        pub(crate) settle_reports: usize,
    }

    impl KernelModel {
        /// The pid of `service`'s live instance, if it has one.
        pub(crate) fn live_pid(&self, service: ServiceId) -> Option<u64> {
            self.live
                .iter()
                .find(|(id, _)| *id == service)
                .map(|(_, instance)| instance.pid.0)
        }

        fn traced(&self, call: std::fmt::Arguments<'_>) {
            if let Some(trace) = &self.trace {
                trace.push(format!("kernel: {call}"));
            }
        }

        pub(crate) fn instance(&self, service: ServiceId) -> ServiceInstanceId {
            self.live
                .iter()
                .find(|(id, _)| *id == service)
                .map(|(_, instance)| *instance)
                .expect("service has a live instance")
        }

        pub(crate) fn report(&mut self, service: ServiceId, kind: LifecycleEventKind) {
            let event = LifecycleEvent::new(self.instance(service), kind);
            self.fake.push_pending(event).expect("queue event");
            if matches!(
                kind,
                LifecycleEventKind::Exited | LifecycleEventKind::Faulted
            ) {
                self.running.retain(|id| *id != service);
            }
        }
    }

    #[derive(Clone, Default)]
    pub(crate) struct SharedKernel(pub(crate) Rc<RefCell<KernelModel>>);

    impl LifecycleControl for SharedKernel {
        fn issue_control(&mut self, request: ControlRequest) -> Result<(), LifecycleControlError> {
            let mut model = self.0.borrow_mut();
            model.traced(format_args!("control {request:?}"));
            if let Some((_, _, left)) = model.refuse.iter_mut().find(|(id, kind, left)| {
                *id == request.service && *kind == request.kind && *left > 0
            }) {
                *left -= 1;
                return Err(LifecycleControlError::TransportFailed);
            }
            model.fake.issue_control(request)?;
            match request.kind {
                ControlRequestKind::Start => {
                    let generation = match model
                        .generations
                        .iter_mut()
                        .find(|(id, _)| *id == request.service)
                    {
                        Some((_, generation)) => {
                            *generation += 1;
                            *generation
                        }
                        None => {
                            model.generations.push((request.service, 1));
                            1
                        }
                    };
                    model.next_pid += 1;
                    let instance = ServiceInstanceId::new(
                        request.service,
                        InstanceGeneration(generation),
                        ProcessId(100 + model.next_pid),
                        DomainId(100 + model.next_pid),
                    );
                    model.live.retain(|(id, _)| *id != request.service);
                    model.live.push((request.service, instance));
                    model.running.retain(|id| *id != request.service);
                    model.running.push(request.service);
                    model
                        .fake
                        .push_pending(LifecycleEvent::new(
                            instance,
                            LifecycleEventKind::InstanceSpawned,
                        ))
                        .expect("queue spawn");
                }
                ControlRequestKind::Terminate => {
                    model.report(request.service, LifecycleEventKind::Exited);
                }
                ControlRequestKind::Restart => {
                    model.running.retain(|id| *id != request.service);
                }
                _ => {}
            }
            Ok(())
        }

        fn poll_event(
            &mut self,
            service: ServiceId,
        ) -> Result<Option<LifecycleEvent>, LifecycleControlError> {
            let mut model = self.0.borrow_mut();
            model.traced(format_args!("poll {service:?}"));
            model.polls += 1;
            if let Some(at) = model.fail_polls.iter().position(|id| *id == service) {
                model.fail_polls.remove(at);
                return Err(LifecycleControlError::TransportFailed);
            }
            model.fake.poll_event(service)
        }

        /// As a `system-test-hooks` kernel: the first report is taken, later ones are refused.
        fn report_boot_settled(&mut self) -> Result<(), LifecycleControlError> {
            let mut model = self.0.borrow_mut();
            model.traced(format_args!("boot settled report"));
            model.settle_reports += 1;
            if model.settle_reports == 1 {
                Ok(())
            } else {
                Err(LifecycleControlError::Unsupported)
            }
        }

        /// As the kernel: the requester's staged hand-over goes, and nothing starts.
        fn discard_hand_over(
            &mut self,
            service: ServiceId,
            requester: u64,
        ) -> Result<(), LifecycleControlError> {
            let mut model = self.0.borrow_mut();
            model.traced(format_args!("discard {service:?} from={requester}"));
            model.staged.retain(|(pid, _)| *pid != requester);
            model.discarded.push((service, requester));
            Ok(())
        }

        /// As the kernel: the requester's staged hand-over is used up; it attaches only when
        /// it was staged for this row, and otherwise nothing starts.
        fn issue_start_with_hand_over(
            &mut self,
            service: ServiceId,
            requester: u64,
        ) -> Result<(), LifecycleControlError> {
            {
                let mut model = self.0.borrow_mut();
                model.traced(format_args!("start {service:?} with from={requester}"));
                let Some(at) = model.staged.iter().position(|(pid, _)| *pid == requester) else {
                    return Err(LifecycleControlError::HandOverRefused);
                };
                let (_, target) = model.staged.remove(at);
                if target != service {
                    return Err(LifecycleControlError::HandOverRefused);
                }
                model.handed.push((service, requester));
            }
            self.issue_control(ControlRequest::new(service, ControlRequestKind::Start))
        }
    }

    #[derive(Clone, Default)]
    pub(crate) struct SharedLog(Rc<RefCell<Vec<String>>>);

    impl SharedLog {
        /// A line from a test double, in order with init's own lines.
        pub(crate) fn push(&self, line: String) {
            self.0.borrow_mut().push(line);
        }

        pub(crate) fn lines(&self) -> Vec<String> {
            self.0.borrow().clone()
        }
    }

    impl DiagnosticSink for SharedLog {
        fn emit_line(&mut self, line: &str) -> Result<(), SupervisorError> {
            self.0.borrow_mut().push(line.trim_end().to_string());
            Ok(())
        }
    }

    /// Init's `SERVICE_SLOTS`.
    const SLOTS: usize = 16;

    /// `manifest` with every row's liveness off.
    fn without_liveness(manifest: &'static [ServiceSpec]) -> &'static [ServiceSpec] {
        use clean_slate_service_fixtures::manifest::Liveness;
        std::boxed::Box::leak(
            manifest
                .iter()
                .map(|spec| ServiceSpec {
                    liveness: Liveness::Off,
                    ..*spec
                })
                .collect::<Vec<_>>()
                .into_boxed_slice(),
        )
    }

    pub(crate) struct Harness {
        pub(crate) init: SystemInit<SharedKernel, SharedLog, SLOTS>,
        pub(crate) kernel: SharedKernel,
        log: SharedLog,
        /// A started audit instance reports ready at once.
        audit_ready_at_once: bool,
    }

    impl Harness {
        /// Init's log, for a test double to interleave its own actions with init's lines.
        pub(crate) fn log(&self) -> SharedLog {
            self.log.clone()
        }

        fn boot() -> Self {
            Self::boot_manifest(SYSTEM_MANIFEST)
        }

        /// Boots `manifest`; its console service, which depends on nothing, reports ready at
        /// once, and its audit service as soon as it is started after storage's ready, so that
        /// the tests below follow the other rows.
        pub(crate) fn boot_manifest(manifest: &'static [ServiceSpec]) -> Self {
            let mut harness = Self::boot_manifest_unready(manifest);
            harness.audit_ready_at_once = true;
            harness.report(0, CONSOLE_SERVICE_ID, LifecycleEventKind::Ready);
            harness
        }

        pub(crate) fn boot_manifest_unready(manifest: &'static [ServiceSpec]) -> Self {
            Self::boot_watched_unready(without_liveness(manifest))
        }

        /// [`Self::boot_manifest`] with the manifest's liveness periods kept (#376): the tests
        /// above leave hours between wakes and no service of theirs reports health.
        pub(crate) fn boot_watched(manifest: &'static [ServiceSpec]) -> Self {
            let mut harness = Self::boot_watched_unready(manifest);
            harness.audit_ready_at_once = true;
            harness.report(0, CONSOLE_SERVICE_ID, LifecycleEventKind::Ready);
            harness
        }

        fn boot_watched_unready(manifest: &'static [ServiceSpec]) -> Self {
            let kernel = SharedKernel::default();
            let log = SharedLog::default();
            let mut init = SystemInit::new(
                INIT_PID,
                kernel.clone(),
                log.clone(),
                manifest,
                INIT_READY_TIMEOUT_NS,
            )
            .expect("init registers the manifest");
            init.boot(0);
            Self {
                init,
                kernel,
                log,
                audit_ready_at_once: false,
            }
        }

        pub(crate) fn report(&mut self, now: u64, service: ServiceId, kind: LifecycleEventKind) {
            let audit_starts = self.starts_of(AUDIT_SERVICE_ID);
            self.kernel.0.borrow_mut().report(service, kind);
            self.init.on_wake(now, Some(service));
            if self.audit_ready_at_once && self.starts_of(AUDIT_SERVICE_ID) > audit_starts {
                self.report(now, AUDIT_SERVICE_ID, LifecycleEventKind::Ready);
            }
        }

        pub(crate) fn requests(&self) -> Vec<(ServiceId, ControlRequestKind)> {
            self.kernel
                .0
                .borrow()
                .fake
                .issued_requests()
                .map(|request| (request.service, request.kind))
                .collect()
        }

        pub(crate) fn starts_of(&self, service: ServiceId) -> usize {
            self.requests()
                .iter()
                .filter(|request| **request == (service, ControlRequestKind::Start))
                .count()
        }

        pub(crate) fn lines_with(&self, needle: &str) -> Vec<String> {
            self.log
                .0
                .borrow()
                .iter()
                .filter(|line| line.contains(needle))
                .cloned()
                .collect()
        }

        fn position_of(&self, needle: &str) -> usize {
            self.log
                .0
                .borrow()
                .iter()
                .position(|line| line.contains(needle))
                .unwrap_or_else(|| panic!("no line contains {needle:?}: {:#?}", self.log.0))
        }

        fn state(&self, service: ServiceId) -> ServiceLifecycleState {
            self.init
                .supervisor()
                .registry()
                .query(service)
                .expect("registered")
                .state
        }

        /// Fails the current storage instance at `now` and wakes init at each due deadline
        /// until the next storage instance is launched.
        fn fail_storage_and_run_retry(&mut self, now: u64) -> u64 {
            let starts = self.starts_of(STORAGE_SERVICE_ID);
            self.report(now, STORAGE_SERVICE_ID, LifecycleEventKind::Faulted);
            let deadline = self.init.next_deadline().expect("a retry is scheduled");
            self.init.on_wake(deadline - 1, None);
            assert_eq!(
                self.starts_of(STORAGE_SERVICE_ID),
                starts,
                "retry ran early"
            );
            self.init.on_wake(deadline, None);
            assert_eq!(self.starts_of(STORAGE_SERVICE_ID), starts + 1);
            deadline
        }
    }

    #[test]
    fn boot_starts_storage_and_the_console_service_and_announces_itself() {
        let harness = Harness::boot_manifest_unready(SYSTEM_MANIFEST);
        assert_eq!(
            harness.requests(),
            [
                (STORAGE_SERVICE_ID, ControlRequestKind::Start),
                (CONSOLE_SERVICE_ID, ControlRequestKind::Start),
            ]
        );
        assert_eq!(
            harness.lines_with("[INIT] started pid=3 services=5").len(),
            1
        );
        assert_eq!(harness.lines_with("[INIT] starting service=20736").len(), 1);
        assert_eq!(harness.lines_with("[INIT] starting service=22016").len(), 1);
        for service in [STORAGE_SERVICE_ID, CONSOLE_SERVICE_ID] {
            assert_eq!(harness.state(service), ServiceLifecycleState::Starting);
        }
        // The audit service persists through the storage service, so it waits with the
        // network service for storage's ready (#219 stage D).
        for service in [NETWORK_SERVICE_ID, AUDIT_SERVICE_ID] {
            assert_eq!(harness.state(service), ServiceLifecycleState::Declared);
        }
    }

    #[test]
    fn network_and_shell_start_only_after_storage_reports_ready() {
        let mut harness = Harness::boot();
        harness.init.on_wake(SECOND, None);
        assert_eq!(harness.starts_of(NETWORK_SERVICE_ID), 0);
        assert_eq!(harness.starts_of(SYSTEM_SHELL_SERVICE_ID), 0);

        harness.report(2 * SECOND, STORAGE_SERVICE_ID, LifecycleEventKind::Ready);
        assert_eq!(
            harness.requests(),
            [
                (STORAGE_SERVICE_ID, ControlRequestKind::Start),
                (CONSOLE_SERVICE_ID, ControlRequestKind::Start),
                (NETWORK_SERVICE_ID, ControlRequestKind::Start),
                (SYSTEM_SHELL_SERVICE_ID, ControlRequestKind::Start),
                (AUDIT_SERVICE_ID, ControlRequestKind::Start),
            ]
        );
        let storage_ready = harness.position_of("[INIT] service=20736 ready gen=1");
        let network_start =
            harness.position_of("[INIT] service=20736 ready; starting service=20992");
        let shell_start =
            harness.position_of("[INIT] service=20736,22016 ready; starting service=21504");
        assert!(storage_ready < network_start);
        assert!(network_start < shell_start);
    }

    /// The compositor starts at boot beside storage and the console service; the desktop shell
    /// waits for the compositor's ready, the app for the shell's; the serial shell still waits
    /// for storage and the console service only.
    #[test]
    fn the_desktop_rows_start_in_dependency_order_and_settle_at_eight() {
        use clean_slate_service_fixtures::manifest::SYSTEM_DESKTOP_MANIFEST;
        use clean_slate_service_fixtures::{
            COMPOSITOR_SERVICE_ID, DESKTOP_SHELL_SERVICE_ID, PLAYGROUND_SERVICE_ID,
        };

        let mut harness = Harness::boot_manifest(SYSTEM_DESKTOP_MANIFEST);
        assert_eq!(
            harness.requests(),
            [
                (STORAGE_SERVICE_ID, ControlRequestKind::Start),
                (CONSOLE_SERVICE_ID, ControlRequestKind::Start),
                (COMPOSITOR_SERVICE_ID, ControlRequestKind::Start),
            ]
        );
        assert_eq!(
            harness.lines_with("[INIT] started pid=3 services=8").len(),
            1
        );
        harness.report(SECOND, COMPOSITOR_SERVICE_ID, LifecycleEventKind::Ready);
        assert_eq!(harness.starts_of(DESKTOP_SHELL_SERVICE_ID), 1);
        assert_eq!(harness.starts_of(PLAYGROUND_SERVICE_ID), 0);
        assert_eq!(harness.starts_of(SYSTEM_SHELL_SERVICE_ID), 0);
        harness.report(
            2 * SECOND,
            DESKTOP_SHELL_SERVICE_ID,
            LifecycleEventKind::Ready,
        );
        assert_eq!(harness.starts_of(PLAYGROUND_SERVICE_ID), 1);
        harness.position_of("[INIT] service=21248,21249,22016 ready; starting service=21250");
        for (service, at) in [
            (PLAYGROUND_SERVICE_ID, 3),
            (STORAGE_SERVICE_ID, 3),
            (NETWORK_SERVICE_ID, 4),
            (SYSTEM_SHELL_SERVICE_ID, 4),
        ] {
            harness.report(at * SECOND, service, LifecycleEventKind::Ready);
        }
        assert_eq!(
            harness.lines_with("[INIT] boot settled running=8 down=0; waiting, no deadline"),
            ["[INIT] boot settled running=8 down=0; waiting, no deadline"]
        );
        assert_eq!(harness.init.next_deadline(), None);
    }

    #[test]
    fn the_shell_does_not_wait_for_the_network() {
        let mut harness = Harness::boot();
        harness.report(SECOND, STORAGE_SERVICE_ID, LifecycleEventKind::Ready);
        harness.report(
            2 * SECOND,
            SYSTEM_SHELL_SERVICE_ID,
            LifecycleEventKind::Ready,
        );
        assert_eq!(
            harness.state(NETWORK_SERVICE_ID),
            ServiceLifecycleState::Starting
        );
        assert_eq!(
            harness.lines_with("[INIT] service=21504 ready gen=1").len(),
            1
        );
    }

    #[test]
    fn once_every_service_is_ready_init_waits_with_no_deadline_and_does_no_work() {
        let mut harness = Harness::boot();
        harness.report(SECOND, STORAGE_SERVICE_ID, LifecycleEventKind::Ready);
        assert!(
            harness.init.next_deadline().is_some(),
            "network ready deadline"
        );
        harness.report(2 * SECOND, NETWORK_SERVICE_ID, LifecycleEventKind::Ready);
        assert!(
            harness.init.next_deadline().is_some(),
            "shell ready deadline"
        );
        harness.report(
            2 * SECOND,
            SYSTEM_SHELL_SERVICE_ID,
            LifecycleEventKind::Ready,
        );

        assert_eq!(harness.init.next_deadline(), None);
        assert_eq!(
            harness.lines_with("[INIT] boot settled running=5 down=0; waiting, no deadline"),
            ["[INIT] boot settled running=5 down=0; waiting, no deadline"]
        );

        let requests = harness.requests().len();
        let polls = harness.kernel.0.borrow().polls;
        let lines = harness.log.0.borrow().len();
        harness.init.on_wake(1_000 * SECOND, None);
        assert_eq!(harness.requests().len(), requests, "no control request");
        assert_eq!(harness.kernel.0.borrow().polls, polls, "no lifecycle poll");
        assert_eq!(
            harness.log.0.borrow().len(),
            lines,
            "settled line printed once"
        );
        assert_eq!(harness.init.next_deadline(), None);
    }

    #[test]
    fn failed_storage_is_retried_three_times_with_growing_delay_then_given_up() {
        let mut harness = Harness::boot();
        let mut now = SECOND;
        let mut retry_delays = Vec::new();
        for _ in 0..3 {
            let launched = harness.fail_storage_and_run_retry(now);
            retry_delays.push(launched - now);
            now = launched + SECOND;
        }
        assert_eq!(retry_delays, [2 * SECOND, 4 * SECOND, 6 * SECOND]);
        assert_eq!(harness.starts_of(STORAGE_SERVICE_ID), 4);

        harness.report(now, STORAGE_SERVICE_ID, LifecycleEventKind::Faulted);
        assert_eq!(harness.starts_of(STORAGE_SERVICE_ID), 4, "no fifth launch");
        assert_eq!(
            harness.lines_with("[INIT] gave up service=20736"),
            ["[INIT] gave up service=20736 restarts=3; init carries on"]
        );
        assert_eq!(
            harness.lines_with("[INIT] not starting service="),
            [
                "[INIT] not starting service=20992: service=20736 is down",
                "[INIT] not starting service=21504: service=20736 is down",
                "[INIT] not starting service=21760: service=20736 is down",
            ]
        );
        assert_eq!(harness.starts_of(NETWORK_SERVICE_ID), 0);
        assert_eq!(harness.starts_of(AUDIT_SERVICE_ID), 0);
        assert_eq!(harness.starts_of(SYSTEM_SHELL_SERVICE_ID), 0);
        assert_eq!(
            harness.init.next_deadline(),
            None,
            "init blocks instead of looping"
        );
        assert_eq!(
            harness.lines_with("[INIT] boot settled"),
            ["[INIT] boot settled running=1 down=4; waiting, no deadline"]
        );

        let requests = harness.requests().len();
        harness.init.on_wake(now + 3_600 * SECOND, None);
        assert_eq!(harness.requests().len(), requests);
    }

    #[test]
    fn a_retry_waits_for_its_delay_even_when_init_is_woken_early() {
        let mut harness = Harness::boot();
        harness.report(SECOND, STORAGE_SERVICE_ID, LifecycleEventKind::Faulted);
        assert_eq!(harness.init.next_deadline(), Some(3 * SECOND));
        for now in [SECOND + 1, 2 * SECOND, 3 * SECOND - 1] {
            harness.init.on_wake(now, None);
        }
        assert_eq!(harness.starts_of(STORAGE_SERVICE_ID), 1);
        harness.init.on_wake(3 * SECOND, None);
        assert_eq!(
            harness.requests()[2..],
            [
                (STORAGE_SERVICE_ID, ControlRequestKind::Restart),
                (STORAGE_SERVICE_ID, ControlRequestKind::Start),
            ]
        );
    }

    #[test]
    fn storage_that_never_reports_ready_is_stopped_at_the_deadline_and_retried() {
        let mut harness = Harness::boot();
        assert_eq!(harness.init.next_deadline(), Some(INIT_READY_TIMEOUT_NS));
        harness.init.on_wake(INIT_READY_TIMEOUT_NS - 1, None);
        assert!(!harness
            .requests()
            .contains(&(STORAGE_SERVICE_ID, ControlRequestKind::Terminate)));

        harness.init.on_wake(INIT_READY_TIMEOUT_NS, None);
        assert!(harness
            .requests()
            .contains(&(STORAGE_SERVICE_ID, ControlRequestKind::Terminate)));
        assert_eq!(
            harness.lines_with("not ready in"),
            ["[INIT] service=20736 not ready in 10000 ms; stopping it"]
        );
        assert_eq!(harness.starts_of(NETWORK_SERVICE_ID), 0);
        assert_eq!(
            harness.init.next_deadline(),
            Some(INIT_READY_TIMEOUT_NS + 2 * SECOND)
        );
        harness
            .init
            .on_wake(INIT_READY_TIMEOUT_NS + 2 * SECOND, None);
        assert_eq!(harness.starts_of(STORAGE_SERVICE_ID), 2);

        harness.report(
            INIT_READY_TIMEOUT_NS + 3 * SECOND,
            STORAGE_SERVICE_ID,
            LifecycleEventKind::Ready,
        );
        assert_eq!(
            harness.lines_with("[INIT] service=20736 ready gen=2").len(),
            1
        );
        assert_eq!(harness.starts_of(NETWORK_SERVICE_ID), 1);
    }

    #[test]
    fn a_running_service_that_faults_is_restarted_and_announced_ready_again() {
        let mut harness = Harness::boot();
        harness.report(SECOND, STORAGE_SERVICE_ID, LifecycleEventKind::Ready);
        harness.report(2 * SECOND, NETWORK_SERVICE_ID, LifecycleEventKind::Ready);
        harness.report(
            2 * SECOND,
            SYSTEM_SHELL_SERVICE_ID,
            LifecycleEventKind::Ready,
        );

        harness.report(10 * SECOND, NETWORK_SERVICE_ID, LifecycleEventKind::Faulted);
        assert_eq!(harness.init.next_deadline(), Some(12 * SECOND));
        harness.init.on_wake(12 * SECOND, None);
        assert_eq!(harness.starts_of(NETWORK_SERVICE_ID), 2);
        harness.report(13 * SECOND, NETWORK_SERVICE_ID, LifecycleEventKind::Ready);
        assert_eq!(
            harness.lines_with("[INIT] service=20992 ready gen=2").len(),
            1
        );
        assert_eq!(harness.init.next_deadline(), None);
        assert_eq!(harness.lines_with("[INIT] boot settled").len(), 2);
        assert_eq!(
            harness.starts_of(STORAGE_SERVICE_ID),
            1,
            "storage untouched"
        );
    }

    #[test]
    fn a_network_retry_waits_while_storage_is_down_and_no_timer_spins_for_it() {
        let mut harness = Harness::boot();
        harness.report(SECOND, STORAGE_SERVICE_ID, LifecycleEventKind::Ready);
        harness.report(2 * SECOND, NETWORK_SERVICE_ID, LifecycleEventKind::Ready);
        harness.report(
            2 * SECOND,
            SYSTEM_SHELL_SERVICE_ID,
            LifecycleEventKind::Ready,
        );
        harness.report(10 * SECOND, STORAGE_SERVICE_ID, LifecycleEventKind::Faulted);
        harness.report(10 * SECOND, NETWORK_SERVICE_ID, LifecycleEventKind::Faulted);

        harness.init.on_wake(12 * SECOND, None);
        assert_eq!(harness.starts_of(STORAGE_SERVICE_ID), 2);
        assert_eq!(
            harness.starts_of(NETWORK_SERVICE_ID),
            1,
            "storage not ready yet"
        );
        assert_eq!(
            harness.init.next_deadline(),
            Some(12 * SECOND + INIT_READY_TIMEOUT_NS),
            "only storage's ready deadline is armed"
        );

        harness.report(13 * SECOND, STORAGE_SERVICE_ID, LifecycleEventKind::Ready);
        assert_eq!(harness.starts_of(NETWORK_SERVICE_ID), 2);
    }

    #[test]
    fn a_message_for_a_service_init_does_not_run_is_consumed() {
        let mut harness = Harness::boot();
        let stray = ServiceInstanceId::new(
            ServiceId(0x9999),
            InstanceGeneration(1),
            ProcessId(77),
            DomainId(77),
        );
        harness
            .kernel
            .0
            .borrow_mut()
            .fake
            .push_pending(LifecycleEvent::new(stray, LifecycleEventKind::Faulted))
            .unwrap();
        harness.init.on_wake(SECOND, Some(ServiceId(0x9999)));
        assert_eq!(
            harness
                .kernel
                .0
                .borrow_mut()
                .fake
                .poll_event(ServiceId(0x9999)),
            Ok(None)
        );
        assert_eq!(
            harness.state(STORAGE_SERVICE_ID),
            ServiceLifecycleState::Starting
        );
    }

    /// The kernel console takes at most 64 bytes per IPC message; a longer line would be split
    /// across several console lines.
    #[test]
    fn every_init_line_fits_one_console_message() {
        let mut harness = Harness::boot();
        harness.init.on_wake(INIT_READY_TIMEOUT_NS, None);
        let mut now = INIT_READY_TIMEOUT_NS;
        for _ in 0..3 {
            now = harness.fail_storage_and_run_retry(now + SECOND) + SECOND;
        }
        harness.report(now, STORAGE_SERVICE_ID, LifecycleEventKind::Faulted);

        let mut ready = Harness::boot();
        ready.report(SECOND, STORAGE_SERVICE_ID, LifecycleEventKind::Ready);
        ready.report(2 * SECOND, NETWORK_SERVICE_ID, LifecycleEventKind::Ready);
        ready.report(
            2 * SECOND,
            SYSTEM_SHELL_SERVICE_ID,
            LifecycleEventKind::Ready,
        );
        ready.report(
            3 * SECOND,
            SYSTEM_SHELL_SERVICE_ID,
            LifecycleEventKind::Exited,
        );

        let lines: Vec<String> = [harness, ready]
            .iter()
            .flat_map(|harness| harness.log.0.borrow().clone())
            .filter(|line| line.starts_with("[INIT]"))
            .collect();
        for needle in [
            "not ready in",
            "gave up",
            "not starting",
            "boot settled",
            "ready;",
        ] {
            assert!(
                lines.iter().any(|line| line.contains(needle)),
                "{needle:?} not exercised"
            );
        }
        for line in lines {
            assert!(line.len() < 64, "{line:?} is {} bytes", line.len());
        }
    }

    #[test]
    fn manifest_restart_specs_map_to_bounded_restart_with_initial_delay() {
        assert_eq!(restart_policy(RestartSpec::Never), RestartPolicy::Never);
        assert_eq!(
            restart_policy(RestartSpec::OnFailure {
                max_attempts: 3,
                backoff_base_ns: 2 * SECOND,
                initial_delay_ns: 2 * SECOND,
            }),
            RestartPolicy::OnFailure(
                BoundedRestart::new(3, 2 * SECOND).with_initial_delay(2 * SECOND)
            )
        );
        assert_eq!(
            restart_policy(RestartSpec::OnExitUntilUnready {
                max_attempts: 3,
                backoff_base_ns: SECOND,
                initial_delay_ns: SECOND / 2,
            }),
            RestartPolicy::OnFailure(BoundedRestart::new(3, SECOND).with_initial_delay(SECOND / 2))
        );
    }

    impl Harness {
        /// Every service ready; the shell's ready report means it read stdin.
        fn boot_to_shell_prompt() -> Self {
            let mut harness = Self::boot();
            harness.report(SECOND, STORAGE_SERVICE_ID, LifecycleEventKind::Ready);
            harness.report(SECOND, NETWORK_SERVICE_ID, LifecycleEventKind::Ready);
            harness.report(SECOND, SYSTEM_SHELL_SERVICE_ID, LifecycleEventKind::Ready);
            harness
        }

        /// The current shell exits at `now`; init is woken at the retry deadline. Returns the
        /// deadline.
        fn shell_exits_and_is_retried(&mut self, now: u64) -> u64 {
            let starts = self.starts_of(SYSTEM_SHELL_SERVICE_ID);
            self.report(now, SYSTEM_SHELL_SERVICE_ID, LifecycleEventKind::Exited);
            let deadline = self
                .init
                .next_deadline()
                .expect("a shell retry is scheduled");
            self.init.on_wake(deadline, None);
            assert_eq!(self.starts_of(SYSTEM_SHELL_SERVICE_ID), starts + 1);
            deadline
        }
    }

    #[test]
    fn a_shell_that_reached_its_prompt_is_restarted_after_every_exit() {
        let mut harness = Harness::boot_to_shell_prompt();
        let mut now = 2 * SECOND;
        for generation in 2..=8 {
            let launched = harness.shell_exits_and_is_retried(now);
            assert_eq!(launched - now, SECOND / 2, "always the first retry's delay");
            harness.report(launched, SYSTEM_SHELL_SERVICE_ID, LifecycleEventKind::Ready);
            assert_eq!(
                harness
                    .lines_with(&std::format!("[INIT] service=21504 ready gen={generation}"))
                    .len(),
                1
            );
            now = launched + SECOND;
        }
        assert_eq!(harness.starts_of(SYSTEM_SHELL_SERVICE_ID), 8);
        assert!(harness.lines_with("[INIT] gave up").is_empty());
        assert_eq!(
            harness.starts_of(STORAGE_SERVICE_ID),
            1,
            "storage untouched"
        );
    }

    #[test]
    fn a_shell_that_exits_before_its_prompt_three_times_in_a_row_is_given_up() {
        let mut harness = Harness::boot_to_shell_prompt();
        let mut now = 2 * SECOND;
        let mut retry_delays = Vec::new();
        for _ in 0..3 {
            let launched = harness.shell_exits_and_is_retried(now);
            retry_delays.push(launched - now);
            now = launched + SECOND;
        }
        assert_eq!(
            retry_delays,
            [SECOND / 2, SECOND / 2 + SECOND, SECOND / 2 + 2 * SECOND]
        );
        harness.report(now, SYSTEM_SHELL_SERVICE_ID, LifecycleEventKind::Exited);
        assert_eq!(
            harness.starts_of(SYSTEM_SHELL_SERVICE_ID),
            4,
            "no fifth launch"
        );
        assert_eq!(
            harness.lines_with("[INIT] gave up service=21504"),
            ["[INIT] gave up service=21504 restarts=3; init carries on"]
        );
        assert_eq!(
            harness.state(STORAGE_SERVICE_ID),
            ServiceLifecycleState::Running
        );
    }

    #[test]
    fn a_ready_report_between_early_exits_starts_the_count_again() {
        let mut harness = Harness::boot_to_shell_prompt();
        let mut now = 2 * SECOND;
        for _ in 0..2 {
            now = harness.shell_exits_and_is_retried(now) + SECOND;
        }
        harness.report(now, SYSTEM_SHELL_SERVICE_ID, LifecycleEventKind::Ready);
        for _ in 0..3 {
            now = harness.shell_exits_and_is_retried(now) + SECOND;
        }
        assert!(harness.lines_with("[INIT] gave up").is_empty());
        assert_eq!(harness.starts_of(SYSTEM_SHELL_SERVICE_ID), 6);
    }

    use clean_slate_service_fixtures::{
        COMPOSITOR_SERVICE_ID, DESKTOP_SHELL_SERVICE_ID, PLAYGROUND_SERVICE_ID,
    };

    const SETTLED_EIGHT: &str = "[INIT] boot settled running=8 down=0; waiting, no deadline";

    /// #379: init settles first, then logs the usage summary in two console-sized lines.
    #[test]
    fn the_usage_summary_follows_the_settled_boot() {
        let mut harness = Harness::boot_desktop_settled();
        assert!(harness.init.is_settled());
        harness.init.report_usage(&crate::usage::UsageSummary {
            rows: 9,
            lists_init: true,
            lists_compositor: true,
            init_cpu_grew: true,
            busy_permille: 412,
            init_cpu_us: 18_250,
        });
        harness
            .init
            .report_usage_unavailable(STATUS_EACCES_FOR_TEST);
        let lines = harness.owned_lines_with("[INIT] usage ");
        assert_eq!(
            lines,
            [
                "[INIT] usage rows=9 init=1 compositor=1 init-cpu-grew=1",
                "[INIT] usage busy-permille=412 init-cpu-us=18250",
                "[INIT] usage unavailable status=0xfffffffffffffff3",
            ]
        );
        for line in &lines {
            assert!(line.len() < 63, "{line:?} must fit one console message");
        }
        assert!(harness.position_of(SETTLED_EIGHT) < harness.position_of("[INIT] usage rows="));
    }

    const STATUS_EACCES_FOR_TEST: u64 = clean_slate_native_abi::status::STATUS_EACCES;

    impl Harness {
        /// The desktop manifest booted with all seven rows ready and init settled, at 4 s.
        fn boot_desktop_settled() -> Self {
            use clean_slate_service_fixtures::manifest::SYSTEM_DESKTOP_MANIFEST;
            let mut harness = Self::boot_manifest(SYSTEM_DESKTOP_MANIFEST);
            for (service, at) in [
                (COMPOSITOR_SERVICE_ID, 1),
                (DESKTOP_SHELL_SERVICE_ID, 2),
                (PLAYGROUND_SERVICE_ID, 3),
                (STORAGE_SERVICE_ID, 3),
                (NETWORK_SERVICE_ID, 4),
                (SYSTEM_SHELL_SERVICE_ID, 4),
            ] {
                harness.report(at * SECOND, service, LifecycleEventKind::Ready);
            }
            assert_eq!(harness.lines_with(SETTLED_EIGHT).len(), 1);
            harness
        }

        /// The lines init logged that contain `needle`, as owned strings.
        fn owned_lines_with(&self, needle: &str) -> Vec<std::string::String> {
            self.lines_with(needle)
                .iter()
                .map(std::string::ToString::to_string)
                .collect()
        }

        /// The services init asked the kernel to start since request `from`, in order.
        fn starts_since(&self, from: usize) -> Vec<ServiceId> {
            self.requests()[from..]
                .iter()
                .filter(|(_, kind)| *kind == ControlRequestKind::Start)
                .map(|(service, _)| *service)
                .collect()
        }

        /// Wakes init at every due deadline up to and including `until`.
        fn run_until(&mut self, until: u64) {
            while let Some(deadline) = self.init.next_deadline().filter(|at| *at <= until) {
                self.init.on_wake(deadline, None);
            }
            self.init.on_wake(until, None);
        }

        fn assert_terminated_nothing(&self) {
            assert!(
                !self
                    .requests()
                    .iter()
                    .any(|(_, kind)| *kind == ControlRequestKind::Terminate),
                "init terminated a service"
            );
        }
    }

    /// S6d: the compositor dies and its clients exit with `compositor-gone`. Init relaunches the
    /// compositor after the half-second delay, the desktop shell only once the new compositor
    /// is ready, and the app only once the new shell is ready, however long readiness takes.
    #[test]
    fn after_a_compositor_fault_the_desktop_restarts_in_dependency_order() {
        let mut harness = Harness::boot_desktop_settled();
        let from = harness.requests().len();
        let fault = 10 * SECOND;
        harness.report(fault, COMPOSITOR_SERVICE_ID, LifecycleEventKind::Faulted);
        harness.report(fault, DESKTOP_SHELL_SERVICE_ID, LifecycleEventKind::Exited);
        harness.report(fault, PLAYGROUND_SERVICE_ID, LifecycleEventKind::Exited);
        harness.run_until(fault + SECOND / 2 - 1);
        assert!(harness.starts_since(from).is_empty(), "restarted early");
        harness.run_until(fault + SECOND / 2);
        assert_eq!(harness.starts_since(from), [COMPOSITOR_SERVICE_ID]);

        // The new compositor is slow to report ready; its clients' delays pass meanwhile.
        harness.run_until(fault + 5 * SECOND);
        assert_eq!(
            harness.starts_since(from),
            [COMPOSITOR_SERVICE_ID],
            "a client started before the new compositor was ready"
        );
        harness.report(
            fault + 5 * SECOND,
            COMPOSITOR_SERVICE_ID,
            LifecycleEventKind::Ready,
        );
        assert_eq!(
            harness.starts_since(from),
            [COMPOSITOR_SERVICE_ID, DESKTOP_SHELL_SERVICE_ID]
        );
        harness.run_until(fault + 9 * SECOND);
        assert_eq!(
            harness.starts_since(from),
            [COMPOSITOR_SERVICE_ID, DESKTOP_SHELL_SERVICE_ID],
            "the app started before the new desktop shell was ready"
        );
        harness.report(
            fault + 9 * SECOND,
            DESKTOP_SHELL_SERVICE_ID,
            LifecycleEventKind::Ready,
        );
        assert_eq!(
            harness.starts_since(from),
            [
                COMPOSITOR_SERVICE_ID,
                DESKTOP_SHELL_SERVICE_ID,
                PLAYGROUND_SERVICE_ID
            ]
        );
        harness.report(
            fault + 10 * SECOND,
            PLAYGROUND_SERVICE_ID,
            LifecycleEventKind::Ready,
        );
        for generation_line in [
            "[INIT] service=21248 ready gen=2",
            "[INIT] service=21249 ready gen=2",
            "[INIT] service=21250 ready gen=2",
        ] {
            assert_eq!(
                harness.lines_with(generation_line).len(),
                1,
                "{generation_line}"
            );
        }
        assert_eq!(harness.lines_with(SETTLED_EIGHT).len(), 2);
        assert_terminated_nothing_and_base_untouched(&harness);
    }

    /// S6d: a desktop shell crash restarts the shell only; the app keeps its instance.
    #[test]
    fn a_desktop_shell_fault_restarts_the_shell_and_leaves_the_app_running() {
        let mut harness = Harness::boot_desktop_settled();
        let from = harness.requests().len();
        let fault = 10 * SECOND;
        harness.report(fault, DESKTOP_SHELL_SERVICE_ID, LifecycleEventKind::Faulted);
        harness.run_until(fault + SECOND / 2);
        assert_eq!(harness.starts_since(from), [DESKTOP_SHELL_SERVICE_ID]);
        harness.report(
            fault + SECOND,
            DESKTOP_SHELL_SERVICE_ID,
            LifecycleEventKind::Ready,
        );
        harness.run_until(fault + 10 * SECOND);
        assert_eq!(harness.starts_since(from), [DESKTOP_SHELL_SERVICE_ID]);
        assert_eq!(
            harness.state(PLAYGROUND_SERVICE_ID),
            ServiceLifecycleState::Running
        );
        assert_eq!(harness.lines_with(SETTLED_EIGHT).len(), 2);
        assert_terminated_nothing_and_base_untouched(&harness);
    }

    /// #356: an app whose heap runs out logs and exits with code 1 (`exit_out_of_memory`), and that
    /// exit is restarted like any other: every time while it keeps reaching ready, with the
    /// row's heap budget each time.
    #[test]
    fn an_app_that_exits_out_of_memory_is_restarted_with_its_budget() {
        for service in [DESKTOP_SHELL_SERVICE_ID, PLAYGROUND_SERVICE_ID] {
            let spec = clean_slate_service_fixtures::manifest::SYSTEM_DESKTOP_MANIFEST
                .iter()
                .find(|spec| spec.id == service)
                .expect("desktop row");
            assert!(spec.memory_pages >= 16, "{service:?} has a heap chunk");
            let mut harness = Harness::boot_desktop_settled();
            let mut now = 10 * SECOND;
            for _ in 0..5 {
                let from = harness.requests().len();
                harness.report(now, service, LifecycleEventKind::Exited);
                harness.run_until(now + SECOND / 2);
                assert_eq!(harness.starts_since(from), [service], "{service:?}");
                harness.report(now + SECOND, service, LifecycleEventKind::Ready);
                now += 10 * SECOND;
            }
            assert!(harness.lines_with("[INIT] gave up").is_empty());
            assert_terminated_nothing_and_base_untouched(&harness);
        }
    }

    /// S6d: a compositor that keeps dying before it is ready is given up after its three
    /// restarts; its clients are given up with it, and the base rows carry on untouched.
    #[test]
    fn a_crash_looping_compositor_is_given_up_and_the_rest_of_the_system_carries_on() {
        let mut harness = Harness::boot_desktop_settled();
        let from = harness.requests().len();
        let mut now = 10 * SECOND;
        harness.report(now, COMPOSITOR_SERVICE_ID, LifecycleEventKind::Faulted);
        harness.report(now, DESKTOP_SHELL_SERVICE_ID, LifecycleEventKind::Exited);
        harness.report(now, PLAYGROUND_SERVICE_ID, LifecycleEventKind::Exited);
        for restart in 1..=3 {
            now += 10 * SECOND;
            harness.run_until(now);
            assert_eq!(harness.starts_of(COMPOSITOR_SERVICE_ID), 1 + restart);
            harness.report(now, COMPOSITOR_SERVICE_ID, LifecycleEventKind::Faulted);
        }
        harness.run_until(now + 60 * SECOND);
        assert_eq!(
            harness.starts_since(from),
            [COMPOSITOR_SERVICE_ID; 3],
            "no fourth restart, and no client started"
        );
        assert_eq!(
            harness.lines_with("[INIT] gave up service=21248"),
            ["[INIT] gave up service=21248 restarts=3; init carries on"]
        );
        for client in ["21249", "21250"] {
            assert_eq!(
                harness
                    .lines_with(&std::format!(
                        "[INIT] gave up service={client}: service=21248 is down"
                    ))
                    .len(),
                1,
                "{client}"
            );
        }
        assert_terminated_nothing_and_base_untouched(&harness);
    }

    fn assert_terminated_nothing_and_base_untouched(harness: &Harness) {
        harness.assert_terminated_nothing();
        for service in [
            STORAGE_SERVICE_ID,
            NETWORK_SERVICE_ID,
            SYSTEM_SHELL_SERVICE_ID,
        ] {
            assert_eq!(harness.starts_of(service), 1);
            assert_eq!(harness.state(service), ServiceLifecycleState::Running);
        }
    }

    /// #373 system stop.
    mod system_stop {
        use super::*;
        use clean_slate_native_abi::service_stop::{
            SERVICE_STOP_GRACE_NS, STOP_EXIT_STATUS_DEADLINE,
        };
        use clean_slate_service_fixtures::{
            COMPOSITOR_SERVICE_ID, DESKTOP_SHELL_SERVICE_ID, PLAYGROUND_SERVICE_ID,
        };

        /// The desktop rows in the order a system stop ends them: last first, except the audit
        /// reader, which waits for every row but storage (#430).
        const REVERSE_DESKTOP: [ServiceId; 8] = [
            PLAYGROUND_SERVICE_ID,
            DESKTOP_SHELL_SERVICE_ID,
            COMPOSITOR_SERVICE_ID,
            SYSTEM_SHELL_SERVICE_ID,
            CONSOLE_SERVICE_ID,
            NETWORK_SERVICE_ID,
            AUDIT_SERVICE_ID,
            STORAGE_SERVICE_ID,
        ];

        const STOP_AT: u64 = 100 * SECOND;

        impl Harness {
            /// The control requests of `kind` since request `from`.
            fn requests_since(&self, from: usize, kind: ControlRequestKind) -> Vec<ServiceId> {
                self.requests()[from..]
                    .iter()
                    .filter(|(_, issued)| *issued == kind)
                    .map(|(service, _)| *service)
                    .collect()
            }

            /// The live instance of `service` ends with `kind` and `status`.
            fn end_with(
                &mut self,
                now: u64,
                service: ServiceId,
                kind: LifecycleEventKind,
                status: u32,
            ) {
                {
                    let mut model = self.kernel.0.borrow_mut();
                    let mut event = LifecycleEvent::new(model.instance(service), kind);
                    event.status_code = status;
                    model.fake.push_pending(event).expect("queue event");
                }
                self.init.on_wake(now, Some(service));
            }

            fn stop_lines(&self) -> Vec<String> {
                self.lines_with("[INIT] stop ")
            }
        }

        #[test]
        fn services_stop_one_at_a_time_last_started_first() {
            let mut harness = Harness::boot_desktop_settled();
            let from = harness.requests().len();
            assert_eq!(
                harness.init.request_system_stop(STOP_AT, StopAction::Stay),
                StopResult::Accepted
            );
            assert_eq!(
                harness.lines_with("[INIT] system stop requested"),
                ["[INIT] system stop requested action=stay services=8"]
            );
            for (step, service) in REVERSE_DESKTOP.iter().enumerate() {
                // Init waits for each service before it asks the next one.
                assert_eq!(
                    harness.requests_since(from, ControlRequestKind::Stop),
                    REVERSE_DESKTOP[..=step],
                    "step {step}"
                );
                assert_eq!(
                    harness.init.next_deadline(),
                    Some(
                        STOP_AT + step as u64 * SECOND + SERVICE_STOP_GRACE_NS + INIT_STOP_SLACK_NS
                    )
                );
                harness.end_with(
                    STOP_AT + (step as u64 + 1) * SECOND,
                    *service,
                    LifecycleEventKind::Exited,
                    0,
                );
            }
            let expected: Vec<String> = REVERSE_DESKTOP
                .iter()
                .map(|service| {
                    let spec = clean_slate_service_fixtures::manifest::SYSTEM_DESKTOP_MANIFEST
                        .iter()
                        .find(|spec| spec.id == *service)
                        .unwrap();
                    std::format!("[INIT] stop {} ok service={}", spec.name(), service.0)
                })
                .collect();
            assert_eq!(harness.stop_lines(), expected);
            assert_eq!(
                expected[0],
                std::format!(
                    "[INIT] stop playground ok service={}",
                    PLAYGROUND_SERVICE_ID.0
                )
            );
            assert_eq!(
                harness.lines_with("[INIT] system stopped"),
                ["[INIT] system stopped services=8; waiting, no deadline"]
            );
            assert!(harness.init.system_stopped());
            assert_eq!(harness.init.next_deadline(), None);
            // Nothing was terminated, started or restarted.
            assert!(harness
                .requests_since(from, ControlRequestKind::Terminate)
                .is_empty());
            assert!(harness
                .requests_since(from, ControlRequestKind::Start)
                .is_empty());
            harness.run_until(STOP_AT + 600 * SECOND);
            assert!(harness
                .requests_since(from, ControlRequestKind::Start)
                .is_empty());
        }

        #[test]
        fn a_power_stop_hands_init_its_action_once_every_service_is_down() {
            for (action, line) in [
                (
                    StopAction::PowerOff,
                    "[INIT] system stopped services=8; power-off",
                ),
                (
                    StopAction::Restart,
                    "[INIT] system stopped services=8; restart",
                ),
            ] {
                let mut harness = Harness::boot_desktop_settled();
                assert_eq!(
                    harness.init.request_system_stop(STOP_AT, action),
                    StopResult::Accepted
                );
                for (step, service) in REVERSE_DESKTOP.iter().enumerate() {
                    assert_eq!(harness.init.power_action(), None, "step {step}");
                    harness.end_with(
                        STOP_AT + (step as u64 + 1) * SECOND,
                        *service,
                        LifecycleEventKind::Exited,
                        0,
                    );
                }
                assert_eq!(harness.lines_with("[INIT] system stopped"), [line]);
                assert_eq!(harness.init.power_action(), Some(action));
                // The kernel's `POWER` came back: init stays up.
                harness.init.power_failed(action, -5);
                assert_eq!(harness.init.power_action(), None);
                assert_eq!(
                    harness.lines_with("failed status=-5"),
                    [std::format!(
                        "[INIT] {} failed status=-5; waiting, no deadline",
                        action.name()
                    )]
                );
                assert_eq!(harness.init.next_deadline(), None);
            }
        }

        #[test]
        fn a_stay_stop_has_no_power_action() {
            let mut harness = Harness::boot_desktop_settled();
            harness.init.request_system_stop(STOP_AT, StopAction::Stay);
            for (step, service) in REVERSE_DESKTOP.iter().enumerate() {
                harness.end_with(
                    STOP_AT + (step as u64 + 1) * SECOND,
                    *service,
                    LifecycleEventKind::Exited,
                    0,
                );
            }
            assert!(harness.init.system_stopped());
            assert_eq!(harness.init.power_action(), None);
        }

        #[test]
        fn a_service_that_ignores_the_notice_is_logged_as_a_timeout() {
            let mut harness = Harness::boot_desktop_settled();
            harness.init.request_system_stop(STOP_AT, StopAction::Stay);
            // The kernel ended the playground at its deadline.
            let deadline = harness.init.next_deadline().expect("a stop deadline");
            harness.end_with(
                deadline - INIT_STOP_SLACK_NS,
                PLAYGROUND_SERVICE_ID,
                LifecycleEventKind::Exited,
                STOP_EXIT_STATUS_DEADLINE,
            );
            assert_eq!(
                harness.stop_lines(),
                [std::format!(
                    "[INIT] stop playground timeout service={}",
                    PLAYGROUND_SERVICE_ID.0
                )]
            );
            // If the kernel did not end the desktop shell, init terminates it at its own deadline.
            let from = harness.requests().len();
            let deadline = harness.init.next_deadline().expect("a stop deadline");
            harness.init.on_wake(deadline - 1, None);
            assert!(harness
                .requests_since(from, ControlRequestKind::Terminate)
                .is_empty());
            harness.init.on_wake(deadline, None);
            assert_eq!(
                harness.requests_since(from, ControlRequestKind::Terminate),
                [DESKTOP_SHELL_SERVICE_ID]
            );
            assert_eq!(
                harness.stop_lines()[1],
                std::format!(
                    "[INIT] stop desktop-shell timeout service={}",
                    DESKTOP_SHELL_SERVICE_ID.0
                )
            );
            // The stop carried on with the compositor.
            assert_eq!(
                harness.requests_since(from, ControlRequestKind::Stop),
                [COMPOSITOR_SERVICE_ID]
            );
        }

        #[test]
        fn a_crash_during_the_system_stop_is_not_restarted() {
            let mut harness = Harness::boot_desktop_settled();
            let from = harness.requests().len();
            harness.init.request_system_stop(STOP_AT, StopAction::Stay);
            // The playground crashes while it finishes; storage crashes before its turn.
            harness.end_with(
                STOP_AT + 1,
                PLAYGROUND_SERVICE_ID,
                LifecycleEventKind::Faulted,
                0,
            );
            harness.end_with(
                STOP_AT + 2,
                STORAGE_SERVICE_ID,
                LifecycleEventKind::Faulted,
                0,
            );
            assert_eq!(
                harness.stop_lines(),
                [std::format!(
                    "[INIT] stop playground fault service={}",
                    PLAYGROUND_SERVICE_ID.0
                )]
            );
            for service in &REVERSE_DESKTOP[1..7] {
                harness.end_with(STOP_AT + 3, *service, LifecycleEventKind::Exited, 0);
            }
            // Storage had already gone, so there was nothing left to stop.
            assert_eq!(
                harness.requests_since(from, ControlRequestKind::Stop),
                REVERSE_DESKTOP[..7]
            );
            assert_eq!(harness.stop_lines().len(), 7);
            assert!(harness.init.system_stopped());
            harness.run_until(STOP_AT + 600 * SECOND);
            assert!(harness
                .requests_since(from, ControlRequestKind::Start)
                .is_empty());
            assert!(harness
                .requests_since(from, ControlRequestKind::Restart)
                .is_empty());
        }

        #[test]
        fn a_second_request_and_launches_during_the_stop_are_refused() {
            let mut harness = Harness::boot_desktop_settled();
            assert_eq!(
                harness.init.request_system_stop(STOP_AT, StopAction::Stay),
                StopResult::Accepted
            );
            assert_eq!(
                harness
                    .init
                    .request_system_stop(STOP_AT + 1, StopAction::Stay),
                StopResult::AlreadyStopping
            );
            harness.end_with(
                STOP_AT + 2,
                PLAYGROUND_SERVICE_ID,
                LifecycleEventKind::Exited,
                0,
            );
            let from = harness.requests().len();
            assert_eq!(
                harness.init.launch(STOP_AT + 3, b"playground", 0, false),
                (StartResult::Refused, PLAYGROUND_SERVICE_ID.0)
            );
            assert_eq!(
                harness.init.launch(STOP_AT + 3, b"nope", 0, false),
                (StartResult::UnknownName, 0)
            );
            assert!(harness
                .requests_since(from, ControlRequestKind::Start)
                .is_empty());
        }

        #[test]
        fn a_service_still_starting_is_stopped_too_and_idle_rows_are_skipped() {
            // Storage never reports ready, so only storage and the console service run.
            let mut harness = Harness::boot_manifest_unready(SYSTEM_MANIFEST);
            harness.report(0, CONSOLE_SERVICE_ID, LifecycleEventKind::Ready);
            let from = harness.requests().len();
            assert_eq!(
                harness.init.request_system_stop(SECOND, StopAction::Stay),
                StopResult::Accepted
            );
            assert_eq!(
                harness.lines_with("[INIT] system stop requested"),
                ["[INIT] system stop requested action=stay services=2"]
            );
            harness.end_with(
                2 * SECOND,
                CONSOLE_SERVICE_ID,
                LifecycleEventKind::Exited,
                0,
            );
            harness.end_with(
                3 * SECOND,
                STORAGE_SERVICE_ID,
                LifecycleEventKind::Exited,
                0,
            );
            assert_eq!(
                harness.requests_since(from, ControlRequestKind::Stop),
                [CONSOLE_SERVICE_ID, STORAGE_SERVICE_ID]
            );
            assert!(harness.init.system_stopped());
            // Its ready deadline passing changes nothing now.
            harness.run_until(60 * SECOND);
            assert!(harness
                .requests_since(from, ControlRequestKind::Start)
                .is_empty());
            assert!(harness
                .requests_since(from, ControlRequestKind::Terminate)
                .is_empty());
        }
    }

    /// #376: init watches the console row, the one row with a liveness period.
    mod liveness {
        use super::*;
        use clean_slate_service_fixtures::manifest::CONSOLE_LIVENESS_PERIOD_NS;
        use clean_slate_service_lifecycle::HealthStatus;

        const PERIOD: u64 = CONSOLE_LIVENESS_PERIOD_NS;

        impl Harness {
            /// The live instance of `service` reports `status` at `now`, and init is woken for
            /// it (as the kernel wakes it for an unhealthy report).
            fn health(&mut self, now: u64, service: ServiceId, status: HealthStatus) {
                self.hold_health(service, status, 0);
                self.init.on_wake(now, Some(service));
            }

            /// The kernel holds a report from `service`'s live instance that was `age_ms` old
            /// when init polls it, and wakes nobody.
            fn hold_health(&mut self, service: ServiceId, status: HealthStatus, age_ms: u64) {
                let mut model = self.kernel.0.borrow_mut();
                let mut event = LifecycleEvent::new(
                    model.instance(service),
                    LifecycleEventKind::HealthReported,
                );
                event.status_code = clean_slate_native_abi::service_health::encode_event_status(
                    u64::from(status as u8),
                    age_ms,
                );
                model.fake.push_pending(event).expect("queue event");
            }

            /// The base system booted with liveness on and settled at 2 s; the console
            /// service, ready at 0, is watched from then.
            fn boot_watched_settled() -> Self {
                let mut harness = Harness::boot_watched(SYSTEM_MANIFEST);
                harness.report(SECOND, STORAGE_SERVICE_ID, LifecycleEventKind::Ready);
                harness.report(2 * SECOND, NETWORK_SERVICE_ID, LifecycleEventKind::Ready);
                harness.report(
                    2 * SECOND,
                    SYSTEM_SHELL_SERVICE_ID,
                    LifecycleEventKind::Ready,
                );
                harness
            }

            fn terminates_of(&self, service: ServiceId) -> usize {
                self.requests()
                    .iter()
                    .filter(|request| **request == (service, ControlRequestKind::Terminate))
                    .count()
            }

            fn generation(&self, service: ServiceId) -> u32 {
                self.init
                    .supervisor()
                    .registry()
                    .query(service)
                    .expect("registered")
                    .generation
            }
        }

        #[test]
        fn boot_settles_and_init_wakes_once_a_period_for_a_row_that_keeps_reporting() {
            let mut harness = Harness::boot_watched_settled();
            // Watching the console is not boot work: boot still settles.
            assert_eq!(
                harness.lines_with("[INIT] boot settled"),
                ["[INIT] boot settled running=5 down=0; waiting, no deadline"]
            );
            assert_eq!(harness.init.next_deadline(), Some(PERIOD));
            let mut now = 2 * SECOND;
            for _ in 0..30 {
                now += SECOND;
                harness.health(now, CONSOLE_SERVICE_ID, HealthStatus::Ok);
                assert_eq!(harness.init.next_deadline(), Some(now + PERIOD));
            }
            // A report short of the deadline, then a wake at the deadline it set: still fine.
            harness.init.on_wake(now + PERIOD - 1, None);
            harness.health(now + PERIOD - 1, CONSOLE_SERVICE_ID, HealthStatus::Degraded);
            harness.init.on_wake(now + PERIOD, None);
            assert_eq!(harness.terminates_of(CONSOLE_SERVICE_ID), 0);
            assert!(harness.lines_with("[INIT] unhealthy").is_empty());
            assert_eq!(harness.starts_of(CONSOLE_SERVICE_ID), 1);
        }

        #[test]
        fn a_row_that_stops_reporting_is_terminated_after_its_period_and_restarted() {
            let mut harness = Harness::boot_watched_settled();
            harness.health(3 * SECOND, CONSOLE_SERVICE_ID, HealthStatus::Ok);
            harness.health(4 * SECOND, CONSOLE_SERVICE_ID, HealthStatus::Ok);
            // Silent from 4 s: not yet one tick before the period ends.
            let deadline = harness.init.next_deadline().expect("liveness deadline");
            assert_eq!(deadline, 4 * SECOND + PERIOD);
            harness.init.on_wake(deadline - 1, None);
            assert_eq!(harness.terminates_of(CONSOLE_SERVICE_ID), 0);

            harness.init.on_wake(deadline, None);
            assert_eq!(
                harness.lines_with("[INIT] unhealthy"),
                ["[INIT] unhealthy console reason=timeout gen=1 quiet-ms=10000"]
            );
            assert_eq!(harness.terminates_of(CONSOLE_SERVICE_ID), 1);
            // The terminated instance is a failure like a fault: the row's first retry is due
            // 2 s later, and nothing else is touched.
            assert_eq!(harness.init.next_deadline(), Some(deadline + 2 * SECOND));
            harness.init.on_wake(deadline + 2 * SECOND, None);
            assert_eq!(harness.starts_of(CONSOLE_SERVICE_ID), 2);
            assert_eq!(harness.generation(CONSOLE_SERVICE_ID), 2);
            assert_eq!(
                harness
                    .lines_with("[SUP ] restart service=22016 attempt=1")
                    .len(),
                1
            );
            for service in [STORAGE_SERVICE_ID, NETWORK_SERVICE_ID, AUDIT_SERVICE_ID] {
                assert_eq!(harness.starts_of(service), 1, "{service:?}");
                assert_eq!(harness.terminates_of(service), 0, "{service:?}");
            }

            // Generation 2 is watched from its ready, not from the old instance's reports.
            let ready_at = deadline + 3 * SECOND;
            harness.report(ready_at, CONSOLE_SERVICE_ID, LifecycleEventKind::Ready);
            assert_eq!(harness.init.next_deadline(), Some(ready_at + PERIOD));
            harness.health(ready_at + SECOND, CONSOLE_SERVICE_ID, HealthStatus::Ok);
            assert_eq!(
                harness.init.next_deadline(),
                Some(ready_at + SECOND + PERIOD)
            );
            harness.init.on_wake(ready_at + SECOND + PERIOD - 1, None);
            assert_eq!(harness.terminates_of(CONSOLE_SERVICE_ID), 1);
        }

        #[test]
        fn a_held_report_is_read_when_the_period_is_up_and_counts_from_when_it_was_made() {
            let mut harness = Harness::boot_watched_settled();
            // Reported 0.5 s before init's wake at the period's end, which nothing else woke.
            harness.hold_health(CONSOLE_SERVICE_ID, HealthStatus::Ok, 500);
            harness.init.on_wake(PERIOD, None);
            assert_eq!(harness.terminates_of(CONSOLE_SERVICE_ID), 0);
            assert!(harness.lines_with("[INIT] unhealthy").is_empty());
            assert_eq!(
                harness.init.next_deadline(),
                Some(PERIOD - 500_000_000 + PERIOD)
            );
            // The next is read at that deadline, fresh: the period starts again from it.
            let next = PERIOD - 500_000_000 + PERIOD;
            harness.hold_health(CONSOLE_SERVICE_ID, HealthStatus::Ok, 0);
            harness.init.on_wake(next, None);
            assert_eq!(harness.terminates_of(CONSOLE_SERVICE_ID), 0);
            // Silent since: ended at the next period's end, timed from that report.
            harness.init.on_wake(next + PERIOD, None);
            assert_eq!(
                harness.lines_with("[INIT] unhealthy"),
                ["[INIT] unhealthy console reason=timeout gen=1 quiet-ms=10000"]
            );
        }

        #[test]
        fn a_report_older_than_the_period_does_not_save_the_instance() {
            let mut harness = Harness::boot_watched_settled();
            harness.hold_health(CONSOLE_SERVICE_ID, HealthStatus::Ok, 2 * PERIOD / 1_000_000);
            harness.init.on_wake(PERIOD, None);
            assert_eq!(harness.terminates_of(CONSOLE_SERVICE_ID), 1);
        }

        #[test]
        fn a_row_silent_from_its_ready_on_is_ended_one_period_after_it() {
            let mut harness = Harness::boot_watched_settled();
            harness.init.on_wake(PERIOD, None);
            assert_eq!(
                harness.lines_with("[INIT] unhealthy"),
                ["[INIT] unhealthy console reason=timeout gen=1 quiet-ms=10000"]
            );
            assert_eq!(harness.terminates_of(CONSOLE_SERVICE_ID), 1);
        }

        #[test]
        fn a_self_reported_unhealthy_instance_is_terminated_at_once() {
            let mut harness = Harness::boot_watched_settled();
            harness.health(3 * SECOND, CONSOLE_SERVICE_ID, HealthStatus::Ok);
            harness.health(5 * SECOND, CONSOLE_SERVICE_ID, HealthStatus::Unhealthy);
            assert_eq!(
                harness.lines_with("[INIT] unhealthy"),
                ["[INIT] unhealthy console reason=self_reported gen=1 quiet-ms=0"]
            );
            assert_eq!(harness.terminates_of(CONSOLE_SERVICE_ID), 1);
            assert_eq!(harness.init.next_deadline(), Some(7 * SECOND));
        }

        #[test]
        fn repeated_silence_uses_up_the_restart_policy_and_init_gives_up() {
            let mut harness = Harness::boot_watched_settled();
            let mut ready_at = 0;
            // The console row retries three times; each instance reports ready and then
            // nothing.
            for attempt in 1..=4u64 {
                let silent_until = ready_at + PERIOD;
                harness.init.on_wake(silent_until, None);
                assert_eq!(
                    harness.terminates_of(CONSOLE_SERVICE_ID),
                    attempt as usize,
                    "attempt {attempt}"
                );
                if attempt == 4 {
                    break;
                }
                let retry = harness.init.next_deadline().expect("a retry is due");
                harness.init.on_wake(retry, None);
                ready_at = retry;
                harness.report(ready_at, CONSOLE_SERVICE_ID, LifecycleEventKind::Ready);
            }
            assert_eq!(harness.lines_with("[INIT] unhealthy").len(), 4);
            assert_eq!(
                harness.lines_with("[INIT] gave up service=22016 restarts=3"),
                ["[INIT] gave up service=22016 restarts=3; init carries on"]
            );
            assert_eq!(harness.init.next_deadline(), None);
        }

        #[test]
        fn stale_and_unwatched_reports_change_nothing() {
            let mut harness = Harness::boot_watched_settled();
            // Rows without a period are never watched, whatever they report.
            harness.health(3 * SECOND, NETWORK_SERVICE_ID, HealthStatus::Unhealthy);
            assert_eq!(harness.terminates_of(NETWORK_SERVICE_ID), 0);
            // A report from the console's ended generation 1, read after generation 2 runs.
            harness.init.on_wake(PERIOD, None);
            let old = harness.kernel.0.borrow().instance(CONSOLE_SERVICE_ID);
            let retry = harness.init.next_deadline().expect("retry");
            harness.init.on_wake(retry, None);
            harness.report(retry, CONSOLE_SERVICE_ID, LifecycleEventKind::Ready);
            let mut stale = LifecycleEvent::new(old, LifecycleEventKind::HealthReported);
            stale.status_code = HealthStatus::Unhealthy as u32;
            harness
                .kernel
                .0
                .borrow_mut()
                .fake
                .push_pending(stale)
                .expect("queue event");
            harness
                .init
                .on_wake(retry + SECOND, Some(CONSOLE_SERVICE_ID));
            assert_eq!(harness.terminates_of(CONSOLE_SERVICE_ID), 1);
            assert_eq!(harness.init.next_deadline(), Some(retry + PERIOD));
            assert_eq!(harness.lines_with("[INIT] gave up").len(), 0);
        }

        #[test]
        fn liveness_is_suspended_during_a_system_stop() {
            let mut harness = Harness::boot_watched_settled();
            harness.health(3 * SECOND, CONSOLE_SERVICE_ID, HealthStatus::Ok);
            let stop_at = 4 * SECOND;
            assert_eq!(
                harness.init.request_system_stop(stop_at, StopAction::Stay),
                StopResult::Accepted
            );
            // The serial shell, stopped first, takes its whole grace; the console's period
            // passes meanwhile, and the stop deadline is the only one init waits for.
            let stop_deadline = stop_at + SERVICE_STOP_GRACE_NS + INIT_STOP_SLACK_NS;
            assert_eq!(harness.init.next_deadline(), Some(stop_deadline));
            harness.health(5 * SECOND, CONSOLE_SERVICE_ID, HealthStatus::Unhealthy);
            // The shell is terminated at 13 s and the console asked to stop; a second later
            // its period is long past, but it is still within its own stop grace.
            harness.init.on_wake(3 * SECOND + PERIOD, None);
            harness.init.on_wake(3 * SECOND + PERIOD + SECOND, None);
            assert!(harness.lines_with("[INIT] unhealthy").is_empty());
            assert_eq!(harness.terminates_of(CONSOLE_SERVICE_ID), 0);
        }

        #[test]
        fn the_unhealthy_lines_fit_one_console_message() {
            let mut timeout = Harness::boot_watched_settled();
            timeout.init.on_wake(PERIOD, None);
            let mut reported = Harness::boot_watched_settled();
            reported.health(3 * SECOND, CONSOLE_SERVICE_ID, HealthStatus::Unhealthy);
            for harness in [timeout, reported] {
                let lines = harness.lines_with("[INIT] unhealthy");
                assert_eq!(lines.len(), 1);
                assert!(lines[0].len() < 64, "{:?}", lines[0]);
            }
        }
    }

    /// #568: one-shot rows (`Start::AtBootOnce`).
    mod one_shot {
        use clean_slate_native_abi::launcher::{StopAction, StopResult};
        use clean_slate_service_fixtures::manifest::SETTINGS_APPLY_SERVICE_SPEC;
        use clean_slate_service_fixtures::SETTINGS_APPLY_SERVICE_ID;

        use super::*;

        /// The base rows and a one-shot row after storage, as `settings-apply` follows the
        /// compositor and storage on the default desktop.
        const MANIFEST: &[ServiceSpec] = &[
            SYSTEM_MANIFEST[0],
            SYSTEM_MANIFEST[1],
            SYSTEM_MANIFEST[2],
            SYSTEM_MANIFEST[3],
            SYSTEM_MANIFEST[4],
            ServiceSpec {
                depends_on: &[STORAGE_SERVICE_ID],
                ..SETTINGS_APPLY_SERVICE_SPEC
            },
        ];
        /// [`MANIFEST`] with the one-shot row right after storage, so a system stop reaches it
        /// after every other row but storage.
        const EARLY: &[ServiceSpec] = &[
            SYSTEM_MANIFEST[0],
            MANIFEST[5],
            SYSTEM_MANIFEST[1],
            SYSTEM_MANIFEST[2],
            SYSTEM_MANIFEST[3],
            SYSTEM_MANIFEST[4],
        ];
        const ONE_SHOT: ServiceId = SETTINGS_APPLY_SERVICE_ID;

        fn booted() -> Harness {
            booted_with(MANIFEST)
        }

        /// Boots `manifest` with every other row ready by 2 s; the one-shot row was started
        /// at 1 s, with storage's ready.
        fn booted_with(manifest: &'static [ServiceSpec]) -> Harness {
            let mut harness = Harness::boot_manifest(manifest);
            harness.report(SECOND, STORAGE_SERVICE_ID, LifecycleEventKind::Ready);
            assert_eq!(harness.starts_of(ONE_SHOT), 1);
            harness.report(2 * SECOND, NETWORK_SERVICE_ID, LifecycleEventKind::Ready);
            harness.report(
                2 * SECOND,
                SYSTEM_SHELL_SERVICE_ID,
                LifecycleEventKind::Ready,
            );
            assert!(
                harness.lines_with("[INIT] boot settled").is_empty(),
                "not before the one-shot row is done"
            );
            harness
        }

        #[test]
        fn a_clean_exit_after_ready_is_done_settles_and_is_never_restarted_or_stopped() {
            let mut harness = booted();
            harness.report(3 * SECOND, ONE_SHOT, LifecycleEventKind::Ready);
            assert!(
                harness.lines_with("[INIT] boot settled").is_empty(),
                "ready is not done"
            );
            assert!(harness.init.next_deadline().is_some(), "the done deadline");
            harness.report(3 * SECOND, ONE_SHOT, LifecycleEventKind::Exited);
            assert_eq!(
                harness.lines_with("[INIT] service=21256 done"),
                ["[INIT] service=21256 done gen=1"]
            );
            assert_eq!(
                harness.lines_with("[INIT] boot settled"),
                ["[INIT] boot settled running=5 down=0 idle=0 done=1"]
            );
            assert_eq!(harness.init.next_deadline(), None);
            assert!(harness.lines_with("[INIT] gave up").is_empty());
            assert!(harness.lines_with("failure").is_empty(), "no failure line");
            harness.init.on_wake(3_600 * SECOND, None);
            assert_eq!(harness.starts_of(ONE_SHOT), 1, "never started again");

            assert_eq!(
                harness
                    .init
                    .request_system_stop(4_000 * SECOND, StopAction::Stay),
                StopResult::Accepted
            );
            assert_eq!(
                harness.lines_with("[INIT] system stop requested"),
                ["[INIT] system stop requested action=stay services=5"]
            );
            assert!(
                !harness
                    .requests()
                    .contains(&(ONE_SHOT, ControlRequestKind::Stop)),
                "a done row is not stopped"
            );
        }

        /// The kernel reports a nonzero code, or an exit before the ready report, as a fault.
        #[test]
        fn a_fault_after_ready_is_a_failure_and_the_row_is_down() {
            let mut harness = booted();
            harness.report(3 * SECOND, ONE_SHOT, LifecycleEventKind::Ready);
            harness.report(3 * SECOND, ONE_SHOT, LifecycleEventKind::Faulted);
            assert_eq!(
                harness.lines_with("[INIT] gave up service=21256"),
                ["[INIT] gave up service=21256 restarts=0; init carries on"]
            );
            assert!(harness.lines_with("done gen=").is_empty());
            assert_eq!(
                harness.lines_with("[INIT] boot settled"),
                ["[INIT] boot settled running=5 down=1; waiting, no deadline"]
            );
            assert_eq!(harness.starts_of(ONE_SHOT), 1);
        }

        /// Only an instance that reported ready can be done: an `Exited` before its ready
        /// report is a failure.
        #[test]
        fn an_exit_before_ready_is_a_failure_and_the_row_is_down() {
            let mut harness = booted();
            harness.report(3 * SECOND, ONE_SHOT, LifecycleEventKind::Exited);
            assert_eq!(
                harness.lines_with("[INIT] gave up service=21256"),
                ["[INIT] gave up service=21256 restarts=0; init carries on"]
            );
            assert!(harness.lines_with("done gen=").is_empty());
            assert_eq!(
                harness.lines_with("[INIT] boot settled"),
                ["[INIT] boot settled running=5 down=1; waiting, no deadline"]
            );
        }

        #[test]
        fn a_row_that_never_reports_ready_is_stopped_at_the_ready_timeout_and_is_down() {
            let mut harness = booted();
            let deadline = SECOND + INIT_READY_TIMEOUT_NS;
            assert_eq!(harness.init.next_deadline(), Some(deadline));
            harness.init.on_wake(deadline, None);
            assert_eq!(
                harness.lines_with("[INIT] service=21256 not ready in 10000 ms; stopping it"),
                ["[INIT] service=21256 not ready in 10000 ms; stopping it"]
            );
            assert!(harness
                .requests()
                .contains(&(ONE_SHOT, ControlRequestKind::Terminate)));
            assert!(harness.lines_with("done gen=").is_empty());
            assert_eq!(
                harness.lines_with("[INIT] boot settled"),
                ["[INIT] boot settled running=5 down=1; waiting, no deadline"]
            );
            assert_eq!(harness.init.next_deadline(), None);
        }

        /// A one-shot row that reports ready but never exits is stopped by the same deadline,
        /// counted from its start, and init's terminate is no clean exit.
        #[test]
        fn a_row_that_never_exits_after_ready_is_stopped_and_is_down() {
            let mut harness = booted();
            harness.report(3 * SECOND, ONE_SHOT, LifecycleEventKind::Ready);
            let deadline = SECOND + INIT_READY_TIMEOUT_NS;
            assert_eq!(harness.init.next_deadline(), Some(deadline));
            harness.init.on_wake(deadline - 1, None);
            assert!(harness.lines_with("not done").is_empty());
            harness.init.on_wake(deadline, None);
            assert_eq!(
                harness.lines_with("[INIT] service=21256 not done in 10000 ms; stopping it"),
                ["[INIT] service=21256 not done in 10000 ms; stopping it"]
            );
            assert!(harness.lines_with("done gen=").is_empty());
            assert_eq!(
                harness.lines_with("[INIT] boot settled"),
                ["[INIT] boot settled running=5 down=1; waiting, no deadline"]
            );
        }

        /// The row reported ready and exited cleanly just before its deadline, and init woke
        /// for the deadline (or another row) before it read those messages: it reads them
        /// first, and the row is done, not stopped.
        #[test]
        fn a_clean_exit_queued_when_the_deadline_comes_is_done() {
            let deadline = SECOND + INIT_READY_TIMEOUT_NS;
            for woken_by in [None, Some(NETWORK_SERVICE_ID)] {
                for ready_seen in [false, true] {
                    let mut harness = booted();
                    if ready_seen {
                        harness.report(3 * SECOND, ONE_SHOT, LifecycleEventKind::Ready);
                    } else {
                        harness
                            .kernel
                            .0
                            .borrow_mut()
                            .report(ONE_SHOT, LifecycleEventKind::Ready);
                    }
                    harness
                        .kernel
                        .0
                        .borrow_mut()
                        .report(ONE_SHOT, LifecycleEventKind::Exited);
                    harness.init.on_wake(deadline, woken_by);
                    let case = format!("woken by {woken_by:?}, ready seen {ready_seen}");
                    assert!(harness.lines_with("not done").is_empty(), "{case}");
                    assert!(harness.lines_with("not ready").is_empty(), "{case}");
                    assert!(
                        !harness
                            .requests()
                            .contains(&(ONE_SHOT, ControlRequestKind::Terminate)),
                        "{case}"
                    );
                    assert_eq!(
                        harness.lines_with("[INIT] service=21256 done"),
                        ["[INIT] service=21256 done gen=1"],
                        "{case}"
                    );
                    assert_eq!(
                        harness.lines_with("[INIT] boot settled"),
                        ["[INIT] boot settled running=5 down=0 idle=0 done=1"],
                        "{case}"
                    );
                }
            }
        }

        /// A system stop began while the row was still running; it then exited cleanly before
        /// the stop reached it. It has stopped by itself: no `Stop` is sent to it, it is
        /// counted and logged `ok` with the rest, and the stop finishes.
        #[test]
        fn a_clean_exit_after_a_system_stop_began_counts_as_stopped_by_itself() {
            let mut harness = booted_with(EARLY);
            harness.report(3 * SECOND, ONE_SHOT, LifecycleEventKind::Ready);
            assert_eq!(
                harness
                    .init
                    .request_system_stop(4 * SECOND, StopAction::Stay),
                StopResult::Accepted
            );
            assert_eq!(
                harness.lines_with("[INIT] system stop requested"),
                ["[INIT] system stop requested action=stay services=6"]
            );
            assert!(
                !harness
                    .requests()
                    .contains(&(ONE_SHOT, ControlRequestKind::Stop)),
                "the stop has not reached it yet"
            );
            harness.report(4 * SECOND, ONE_SHOT, LifecycleEventKind::Exited);
            assert_eq!(
                harness.lines_with("[INIT] stop settings-apply"),
                ["[INIT] stop settings-apply ok service=21256"]
            );
            // Every other row answers its stop at once.
            for _ in 0..8 {
                let Some(stopping) = harness
                    .init
                    .system_stop
                    .and_then(|stop| stop.current)
                    .and_then(|stopping| harness.init.slots[stopping.index])
                    .map(|slot| slot.spec.id)
                else {
                    break;
                };
                harness.report(5 * SECOND, stopping, LifecycleEventKind::Exited);
            }
            assert!(harness.init.system_stopped());
            assert!(
                !harness
                    .requests()
                    .contains(&(ONE_SHOT, ControlRequestKind::Stop)),
                "never asked to stop"
            );
            assert_eq!(
                harness.lines_with("[INIT] system stopped"),
                ["[INIT] system stopped services=6; waiting, no deadline"]
            );
            assert!(harness.lines_with(" fault service=").is_empty());
            assert!(harness.lines_with(" timeout service=").is_empty());
        }

        /// Init's lines go to the console one 64-byte message each: every form of the settle
        /// line init formats fits with two-digit counts, more than its rows can reach.
        #[test]
        fn every_settle_line_fits_one_console_message() {
            const _: () = assert!(SLOTS < 100, "two-digit counts cover every row");
            for (running, down, idle, done) in [
                (99, 99, 0, 0),
                (99, 99, 99, 0),
                (99, 99, 99, 99),
                (99, 99, 0, 99),
            ] {
                let line = super::super::settled_line(running, down, idle, done).unwrap();
                assert!(line
                    .as_str()
                    .starts_with("[INIT] boot settled running=99 down=99"));
                assert!(
                    line.as_str().len() <= clean_slate_native_abi::desktop::CONSOLE_LINE_BYTES,
                    "{:?} is {} bytes",
                    line.as_str(),
                    line.as_str().len()
                );
            }
        }
    }

    /// #575: a restart whose start the kernel refuses (its process table full, say).
    mod restart_refused {
        use super::*;
        use clean_slate_service_fixtures::PLAYGROUND_SERVICE_ID;

        impl Harness {
            /// The kernel refuses the next `count` starts of `service`.
            fn refuse_starts(&self, service: ServiceId, count: usize) {
                self.refuse(service, ControlRequestKind::Start, count);
            }

            /// The kernel refuses the next `count` controls of `kind` for `service`.
            fn refuse(&self, service: ServiceId, kind: ControlRequestKind, count: usize) {
                self.kernel
                    .0
                    .borrow_mut()
                    .refuse
                    .push((service, kind, count));
            }

            /// The default manifest booted with every row ready and init settled, at 2 s.
            fn boot_settled() -> Self {
                let mut harness = Self::boot();
                harness.report(SECOND, STORAGE_SERVICE_ID, LifecycleEventKind::Ready);
                harness.report(2 * SECOND, NETWORK_SERVICE_ID, LifecycleEventKind::Ready);
                harness.report(
                    2 * SECOND,
                    SYSTEM_SHELL_SERVICE_ID,
                    LifecycleEventKind::Ready,
                );
                assert!(harness.init.is_settled());
                harness
            }
        }

        #[test]
        fn a_start_refused_once_is_retried_after_its_back_off_and_succeeds() {
            let mut harness = Harness::boot_settled();
            harness.refuse_starts(STORAGE_SERVICE_ID, 1);
            harness.report(10 * SECOND, STORAGE_SERVICE_ID, LifecycleEventKind::Faulted);
            assert_eq!(harness.init.next_deadline(), Some(12 * SECOND));
            harness.init.on_wake(12 * SECOND, None);
            assert_eq!(
                harness.state(STORAGE_SERVICE_ID),
                ServiceLifecycleState::RestartPending
            );
            assert_eq!(
                harness.lines_with("[SUP ] restart failed"),
                ["[SUP ] restart failed service=20736 attempt=1"]
            );
            assert!(harness.lines_with("[INIT] gave up").is_empty());
            assert!(!harness.init.is_settled(), "a retry is still due");
            // The refused start spent attempt 1; attempt 2 waits its back-off from the refusal.
            assert_eq!(harness.init.next_deadline(), Some(16 * SECOND));

            let from = harness.requests().len();
            harness.init.on_wake(16 * SECOND, None);
            // No second `Restart`: the first already ended the old instance.
            assert_eq!(
                harness.requests()[from..],
                [(STORAGE_SERVICE_ID, ControlRequestKind::Start)]
            );
            harness.report(17 * SECOND, STORAGE_SERVICE_ID, LifecycleEventKind::Ready);
            assert_eq!(
                harness.lines_with("[INIT] service=20736 ready gen=2").len(),
                1
            );
            assert!(harness.init.is_settled());
            assert_eq!(harness.init.next_deadline(), None);
            assert!(harness.lines_with("[INIT] gave up").is_empty());
        }

        #[test]
        fn a_start_refused_until_the_budget_is_spent_is_given_up_by_name_and_boot_settles() {
            let mut harness = Harness::boot_settled();
            harness.refuse_starts(STORAGE_SERVICE_ID, usize::MAX);
            harness.report(10 * SECOND, STORAGE_SERVICE_ID, LifecycleEventKind::Faulted);
            harness.run_until(100 * SECOND);
            assert_eq!(
                harness.starts_of(STORAGE_SERVICE_ID),
                1,
                "no start went through"
            );
            assert_eq!(
                harness.lines_with("[SUP ] restart failed service=20736"),
                [
                    "[SUP ] restart failed service=20736 attempt=1",
                    "[SUP ] restart failed service=20736 attempt=2",
                    "[SUP ] restart failed service=20736 attempt=3",
                ]
            );
            assert_eq!(
                harness.lines_with("[SUP ] restart suppressed service=20736"),
                ["[SUP ] restart suppressed service=20736 reason=exhausted"]
            );
            assert_eq!(
                harness.lines_with("[INIT] gave up"),
                ["[INIT] gave up service=20736 restarts=3: start refused"]
            );
            assert_eq!(
                harness.lines_with("[INIT] boot settled").last().unwrap(),
                "[INIT] boot settled running=4 down=1; waiting, no deadline"
            );
            assert_eq!(harness.init.next_deadline(), None);
        }

        /// The launcher answers `busy` while a refused start waits for its retry, and `refused`
        /// once the row is given up, not `busy` for ever.
        #[test]
        fn the_launcher_answers_busy_while_a_retry_is_due_and_refused_once_given_up() {
            let mut harness = Harness::boot_desktop_settled();
            harness.refuse_starts(PLAYGROUND_SERVICE_ID, usize::MAX);
            harness.report(
                10 * SECOND,
                PLAYGROUND_SERVICE_ID,
                LifecycleEventKind::Faulted,
            );
            let first = harness.init.next_deadline().expect("a retry is scheduled");
            harness.init.on_wake(first, None);
            assert_eq!(
                harness.state(PLAYGROUND_SERVICE_ID),
                ServiceLifecycleState::RestartPending
            );
            assert_eq!(
                harness.init.launch(first, b"playground", 0, false),
                (StartResult::Busy, PLAYGROUND_SERVICE_ID.0)
            );
            harness.run_until(first + 600 * SECOND);
            assert_eq!(
                harness.lines_with("[INIT] gave up"),
                [std::format!(
                    "[INIT] gave up service={} restarts=3: start refused",
                    PLAYGROUND_SERVICE_ID.0
                )]
            );
            assert_eq!(
                harness
                    .init
                    .launch(first + 600 * SECOND, b"playground", 0, false),
                (StartResult::Refused, PLAYGROUND_SERVICE_ID.0)
            );
            assert_eq!(
                harness.lines_with("[INIT] boot settled").last().unwrap(),
                "[INIT] boot settled running=7 down=1; waiting, no deadline"
            );
        }

        #[test]
        fn a_start_refused_during_boot_is_retried_and_boot_settles_after_it() {
            let mut harness = Harness::boot();
            harness.refuse_starts(STORAGE_SERVICE_ID, 1);
            harness.report(SECOND, STORAGE_SERVICE_ID, LifecycleEventKind::Faulted);
            harness.init.on_wake(3 * SECOND, None);
            assert_eq!(
                harness.state(STORAGE_SERVICE_ID),
                ServiceLifecycleState::RestartPending
            );
            assert!(!harness.init.is_settled());
            assert_eq!(harness.init.next_deadline(), Some(7 * SECOND));
            assert_eq!(harness.starts_of(NETWORK_SERVICE_ID), 0);

            harness.init.on_wake(7 * SECOND, None);
            assert_eq!(harness.starts_of(STORAGE_SERVICE_ID), 2);
            harness.report(8 * SECOND, STORAGE_SERVICE_ID, LifecycleEventKind::Ready);
            harness.report(9 * SECOND, NETWORK_SERVICE_ID, LifecycleEventKind::Ready);
            harness.report(
                9 * SECOND,
                SYSTEM_SHELL_SERVICE_ID,
                LifecycleEventKind::Ready,
            );
            assert_eq!(
                harness.lines_with("[INIT] boot settled"),
                ["[INIT] boot settled running=5 down=0; waiting, no deadline"]
            );
            assert!(harness.lines_with("[INIT] gave up").is_empty());
        }

        /// The issue's misattribution: storage's ready runs the network's due retry, whose start
        /// is refused. That is the network's failure; storage, whose message was being handled,
        /// is not given up.
        #[test]
        fn a_refused_start_is_charged_to_its_own_row_not_the_row_whose_message_ran_it() {
            let mut harness = Harness::boot_settled();
            harness.refuse_starts(STORAGE_SERVICE_ID, 1);
            harness.refuse_starts(NETWORK_SERVICE_ID, 1);
            harness.report(10 * SECOND, STORAGE_SERVICE_ID, LifecycleEventKind::Faulted);
            harness.report(10 * SECOND, NETWORK_SERVICE_ID, LifecycleEventKind::Faulted);
            harness.init.on_wake(12 * SECOND, None);
            harness.init.on_wake(16 * SECOND, None);
            assert_eq!(harness.starts_of(STORAGE_SERVICE_ID), 2);
            assert_eq!(harness.starts_of(NETWORK_SERVICE_ID), 1, "waits on storage");

            harness.report(17 * SECOND, STORAGE_SERVICE_ID, LifecycleEventKind::Ready);
            assert!(harness.lines_with("[INIT] gave up").is_empty());
            assert_eq!(
                harness.state(STORAGE_SERVICE_ID),
                ServiceLifecycleState::Running
            );
            assert_eq!(
                harness.state(NETWORK_SERVICE_ID),
                ServiceLifecycleState::RestartPending
            );
            assert_eq!(
                harness.lines_with("[SUP ] restart failed"),
                [
                    "[SUP ] restart failed service=20736 attempt=1",
                    "[SUP ] restart failed service=20992 attempt=1",
                ]
            );

            let retry = harness.init.next_deadline().expect("the network's retry");
            harness.init.on_wake(retry, None);
            assert_eq!(harness.starts_of(NETWORK_SERVICE_ID), 2);
            harness.report(
                retry + SECOND,
                NETWORK_SERVICE_ID,
                LifecycleEventKind::Ready,
            );
            assert_eq!(
                harness.lines_with("[INIT] boot settled").last().unwrap(),
                "[INIT] boot settled running=5 down=0; waiting, no deadline"
            );
            assert!(harness.lines_with("[INIT] gave up").is_empty());
        }

        /// A dependency given up this way takes down a row whose retry waits on it, and boot
        /// settles.
        #[test]
        fn a_dependency_given_up_after_refused_starts_gives_up_the_row_waiting_on_it() {
            let mut harness = Harness::boot_settled();
            harness.refuse_starts(STORAGE_SERVICE_ID, usize::MAX);
            harness.report(10 * SECOND, STORAGE_SERVICE_ID, LifecycleEventKind::Faulted);
            harness.report(10 * SECOND, NETWORK_SERVICE_ID, LifecycleEventKind::Faulted);
            harness.run_until(100 * SECOND);
            assert_eq!(
                harness.lines_with("[INIT] gave up"),
                [
                    "[INIT] gave up service=20736 restarts=3: start refused",
                    "[INIT] gave up service=20992: service=20736 is down",
                ]
            );
            assert_eq!(harness.starts_of(NETWORK_SERVICE_ID), 1);
            assert_eq!(
                harness.lines_with("[INIT] boot settled").last().unwrap(),
                "[INIT] boot settled running=3 down=2; waiting, no deadline"
            );
            assert_eq!(harness.init.next_deadline(), None);
        }

        /// A system stop arriving while a refused start waits for its retry: the retry never
        /// runs, the row has no instance to stop, and the stop finishes.
        #[test]
        fn a_system_stop_while_a_refused_start_waits_skips_the_row_and_finishes() {
            let mut harness = Harness::boot_settled();
            harness.refuse_starts(STORAGE_SERVICE_ID, usize::MAX);
            harness.report(10 * SECOND, STORAGE_SERVICE_ID, LifecycleEventKind::Faulted);
            harness.init.on_wake(12 * SECOND, None);
            assert_eq!(
                harness.state(STORAGE_SERVICE_ID),
                ServiceLifecycleState::RestartPending
            );

            let from = harness.requests().len();
            assert_eq!(
                harness
                    .init
                    .request_system_stop(13 * SECOND, StopAction::Stay),
                StopResult::Accepted
            );
            assert_eq!(
                harness.lines_with("[INIT] system stop requested"),
                ["[INIT] system stop requested action=stay services=4"]
            );
            for step in 0..4 {
                let stops: Vec<ServiceId> = harness.requests()[from..]
                    .iter()
                    .filter(|(_, kind)| *kind == ControlRequestKind::Stop)
                    .map(|(service, _)| *service)
                    .collect();
                assert_eq!(stops.len(), step + 1);
                assert_ne!(stops[step], STORAGE_SERVICE_ID);
                harness.report(
                    14 * SECOND + step as u64,
                    stops[step],
                    LifecycleEventKind::Exited,
                );
            }
            assert!(harness.init.system_stopped());
            assert_eq!(
                harness.lines_with("[INIT] system stopped"),
                ["[INIT] system stopped services=4; waiting, no deadline"]
            );
            harness.run_until(600 * SECOND);
            assert!(!harness.requests()[from..]
                .iter()
                .any(|(_, kind)| *kind == ControlRequestKind::Start));
            assert_eq!(harness.lines_with("[SUP ] restart failed").len(), 1);
        }

        /// A refused `Restart` (not only a refused `Start`) spends the attempt and is retried
        /// whole: the next attempt issues `Restart` again, since the old instance was not
        /// ended.
        #[test]
        fn a_refused_restart_is_retried_after_its_back_off_and_succeeds() {
            let mut harness = Harness::boot_settled();
            harness.refuse(STORAGE_SERVICE_ID, ControlRequestKind::Restart, 1);
            harness.report(10 * SECOND, STORAGE_SERVICE_ID, LifecycleEventKind::Faulted);
            let from = harness.requests().len();
            harness.init.on_wake(12 * SECOND, None);
            assert_eq!(
                harness.requests()[from..],
                [],
                "the refused restart is not recorded"
            );
            assert_eq!(
                harness.lines_with("[SUP ] restart failed"),
                ["[SUP ] restart failed service=20736 attempt=1"]
            );
            assert_eq!(
                harness.state(STORAGE_SERVICE_ID),
                ServiceLifecycleState::Faulted
            );
            assert_eq!(harness.init.next_deadline(), Some(16 * SECOND));

            harness.init.on_wake(16 * SECOND, None);
            assert_eq!(
                harness.requests()[from..],
                [
                    (STORAGE_SERVICE_ID, ControlRequestKind::Restart),
                    (STORAGE_SERVICE_ID, ControlRequestKind::Start),
                ]
            );
            harness.report(17 * SECOND, STORAGE_SERVICE_ID, LifecycleEventKind::Ready);
            assert!(harness.init.is_settled());
            assert!(harness.lines_with("[INIT] gave up").is_empty());
        }

        /// The kernel takes the `Restart` but init's registry cannot follow it (out of step with
        /// the kernel, here forced): that is no refusal. No retry runs on the registry's word,
        /// so no lone `Start` is issued, no restart attempt is spent, and the row (not the one
        /// whose message ran the pass) is given up once.
        #[test]
        fn a_restart_the_kernel_took_but_the_registry_cannot_follow_is_not_retried() {
            let mut harness = Harness::boot_settled();
            harness.report(10 * SECOND, STORAGE_SERVICE_ID, LifecycleEventKind::Faulted);
            harness
                .init
                .supervisor
                .supervisor_mut()
                .registry_mut()
                .apply_control(ControlRequest::new(
                    STORAGE_SERVICE_ID,
                    ControlRequestKind::Start,
                ))
                .expect("registry alone: Faulted to Starting");
            let from = harness.requests().len();
            harness.init.on_wake(12 * SECOND, None);
            assert_eq!(
                harness.requests()[from..],
                [(STORAGE_SERVICE_ID, ControlRequestKind::Restart)]
            );
            assert!(harness.lines_with("[SUP ] restart failed").is_empty());
            assert_eq!(
                harness.lines_with("[INIT] gave up"),
                ["[INIT] gave up service=20736: restart failed"]
            );
            harness.run_until(600 * SECOND);
            assert_eq!(
                harness.requests()[from..],
                [(STORAGE_SERVICE_ID, ControlRequestKind::Restart)],
                "no lone Start, then or later"
            );
            assert_eq!(harness.lines_with("[INIT] gave up").len(), 1);
        }

        /// A due restart that fails is its own row's failure: another row due in the same pass
        /// still restarts, and the row whose message ran the pass is not given up.
        #[test]
        fn a_failed_restart_does_not_stop_another_due_restart_in_the_same_pass() {
            let mut harness = Harness::boot_settled();
            harness.report(10 * SECOND, STORAGE_SERVICE_ID, LifecycleEventKind::Faulted);
            harness.report(10 * SECOND, CONSOLE_SERVICE_ID, LifecycleEventKind::Faulted);
            harness
                .init
                .supervisor
                .supervisor_mut()
                .registry_mut()
                .apply_control(ControlRequest::new(
                    STORAGE_SERVICE_ID,
                    ControlRequestKind::Start,
                ))
                .expect("registry alone: Faulted to Starting");
            harness.init.on_wake(12 * SECOND, None);
            assert_eq!(
                harness.lines_with("[INIT] gave up"),
                ["[INIT] gave up service=20736: restart failed"]
            );
            assert_eq!(harness.starts_of(CONSOLE_SERVICE_ID), 2);
            harness.report(13 * SECOND, CONSOLE_SERVICE_ID, LifecycleEventKind::Ready);
            assert_eq!(
                harness.state(CONSOLE_SERVICE_ID),
                ServiceLifecycleState::Running
            );
            assert_eq!(harness.lines_with("[INIT] gave up").len(), 1);
        }

        /// Every line the refusal paths log fits one console message.
        #[test]
        fn the_refused_start_lines_fit_one_console_message() {
            let mut harness = Harness::boot_settled();
            harness.refuse_starts(STORAGE_SERVICE_ID, usize::MAX);
            harness.report(10 * SECOND, STORAGE_SERVICE_ID, LifecycleEventKind::Faulted);
            harness.run_until(100 * SECOND);
            let lines = harness.lines_with("refused");
            assert!(!lines.is_empty());
            for line in harness
                .lines_with("restart failed")
                .into_iter()
                .chain(lines)
            {
                assert!(line.len() < 64, "{line:?} is {} bytes", line.len());
            }
        }
    }

    /// #597: a row given up while an instance of it may be running.
    mod given_up_instances {
        use super::*;

        impl Harness {
            /// The default manifest booted with every row ready and init settled, at 2 s.
            fn base_settled_for_give_up() -> Self {
                let mut harness = Self::boot();
                harness.report(SECOND, STORAGE_SERVICE_ID, LifecycleEventKind::Ready);
                harness.report(2 * SECOND, NETWORK_SERVICE_ID, LifecycleEventKind::Ready);
                harness.report(
                    2 * SECOND,
                    SYSTEM_SHELL_SERVICE_ID,
                    LifecycleEventKind::Ready,
                );
                assert!(harness.init.is_settled());
                harness
            }

            /// The services the model kernel is running an instance of.
            fn model_running(&self) -> Vec<ServiceId> {
                self.kernel.0.borrow().running.clone()
            }

            /// The next poll of `service`'s messages fails.
            fn fail_next_poll(&self, service: ServiceId) {
                self.kernel.0.borrow_mut().fail_polls.push(service);
            }

            /// The control requests for `service` since request `from`.
            fn requests_for(&self, from: usize, service: ServiceId) -> Vec<ControlRequestKind> {
                self.requests()[from..]
                    .iter()
                    .filter(|(id, _)| *id == service)
                    .map(|(_, kind)| *kind)
                    .collect()
            }

            fn attempts(&self, service: ServiceId) -> u32 {
                self.init
                    .supervisor()
                    .recovery_runtime(service)
                    .expect("registered")
                    .attempts()
            }

            /// Storage's restart at 12 s is taken by the kernel, but reading the new
            /// instance's messages fails, so the restart fails after the kernel started it.
            fn fail_storage_restart_after_the_kernel_took_it(&mut self) -> usize {
                self.report(10 * SECOND, STORAGE_SERVICE_ID, LifecycleEventKind::Faulted);
                assert!(!self.model_running().contains(&STORAGE_SERVICE_ID));
                self.fail_next_poll(STORAGE_SERVICE_ID);
                let from = self.requests().len();
                self.init.on_wake(12 * SECOND, None);
                // The kernel wakes init for the messages the give-up left queued.
                self.init.on_wake(12 * SECOND, Some(STORAGE_SERVICE_ID));
                from
            }
        }

        /// The #575 route: the kernel took the restart's `Start`, then init could not read the
        /// new instance's messages. The row is given up and that instance terminated; no
        /// restart of it runs again and its attempt count stays where it was.
        #[test]
        fn a_restart_that_fails_after_the_kernel_took_it_ends_the_new_instance() {
            let mut harness = Harness::base_settled_for_give_up();
            let from = harness.fail_storage_restart_after_the_kernel_took_it();
            assert_eq!(
                harness.requests_for(from, STORAGE_SERVICE_ID),
                [
                    ControlRequestKind::Restart,
                    ControlRequestKind::Start,
                    ControlRequestKind::Terminate,
                ]
            );
            assert_eq!(
                harness.lines_with("[INIT] gave up"),
                ["[INIT] gave up service=20736: restart failed"]
            );
            assert_eq!(
                harness.lines_with("[INIT] terminated given-up"),
                ["[INIT] terminated given-up service=20736"]
            );
            assert!(!harness.model_running().contains(&STORAGE_SERVICE_ID));
            assert_eq!(
                harness.state(STORAGE_SERVICE_ID),
                ServiceLifecycleState::Exited
            );
            let attempts = harness.attempts(STORAGE_SERVICE_ID);
            assert_eq!(attempts, 1);

            harness.run_until(600 * SECOND);
            assert_eq!(
                harness.requests_for(from, STORAGE_SERVICE_ID).len(),
                3,
                "nothing more for the given-up row"
            );
            assert_eq!(harness.attempts(STORAGE_SERVICE_ID), attempts);
            assert_eq!(harness.init.next_deadline(), None);
        }

        /// The `give_up_on_due_retries` route: a row whose retry is due waits on a dependency
        /// that is down when a supervisor call fails, so it is given up. Before #597 its retry
        /// stayed pending and ran when the dependency came back, starting an instance of a row
        /// the launcher reports down. Init had no evidence of a live instance, so nothing is
        /// terminated.
        #[test]
        fn a_row_given_up_with_a_due_retry_is_never_restarted() {
            let mut harness = Harness::base_settled_for_give_up();
            harness.kernel.0.borrow_mut().refuse.push((
                STORAGE_SERVICE_ID,
                ControlRequestKind::Start,
                1,
            ));
            harness.report(10 * SECOND, STORAGE_SERVICE_ID, LifecycleEventKind::Faulted);
            harness.report(10 * SECOND, NETWORK_SERVICE_ID, LifecycleEventKind::Faulted);
            harness.init.on_wake(12 * SECOND, None);
            assert_eq!(
                harness.state(STORAGE_SERVICE_ID),
                ServiceLifecycleState::RestartPending
            );
            let network = harness
                .init
                .supervisor()
                .recovery_runtime(NETWORK_SERVICE_ID)
                .expect("registered");
            assert!(network.pending(), "the network's retry waits on storage");
            let due = network.not_before().max(12 * SECOND);
            assert!(due < 16 * SECOND, "storage's retry is not due yet");
            let from = harness.requests().len();
            let network_starts = harness.starts_of(NETWORK_SERVICE_ID);
            let attempts = harness.attempts(NETWORK_SERVICE_ID);

            // Stands in for a supervisor call that failed in this wake.
            harness.init.give_up_on_due_retries(due);
            assert_eq!(
                harness.lines_with("[INIT] gave up"),
                ["[INIT] gave up service=20992: restart failed"]
            );
            assert!(harness.lines_with("[INIT] terminated given-up").is_empty());
            assert!(harness.requests()[from..].is_empty(), "nothing terminated");

            harness.init.on_wake(16 * SECOND, None);
            harness.report(17 * SECOND, STORAGE_SERVICE_ID, LifecycleEventKind::Ready);
            harness.run_until(600 * SECOND);
            assert_eq!(harness.starts_of(NETWORK_SERVICE_ID), network_starts);
            assert!(!harness.model_running().contains(&NETWORK_SERVICE_ID));
            assert_eq!(harness.attempts(NETWORK_SERVICE_ID), attempts);
            assert_eq!(
                harness.lines_with("[INIT] boot settled").last().unwrap(),
                "[INIT] boot settled running=4 down=1; waiting, no deadline"
            );
        }

        /// A row others depend on, given up during boot before it settles: the kernel took its
        /// `Start` but init's registry, out of step with it, could not follow. Its instance is
        /// terminated, the rows that need it are not started, and boot settles with only the
        /// rows that do not need it running.
        #[test]
        fn a_row_given_up_at_boot_after_the_kernel_took_its_start_ends_its_instance() {
            let kernel = SharedKernel::default();
            let log = SharedLog::default();
            let mut init = SystemInit::new(
                INIT_PID,
                kernel.clone(),
                log.clone(),
                without_liveness(SYSTEM_MANIFEST),
                INIT_READY_TIMEOUT_NS,
            )
            .expect("init registers the manifest");
            init.supervisor
                .supervisor_mut()
                .registry_mut()
                .apply_control(ControlRequest::new(
                    STORAGE_SERVICE_ID,
                    ControlRequestKind::Start,
                ))
                .expect("registry alone: Declared to Starting");
            init.boot(0);
            let mut harness = Harness {
                init,
                kernel,
                log,
                audit_ready_at_once: true,
            };
            harness.report(0, CONSOLE_SERVICE_ID, LifecycleEventKind::Ready);

            assert_eq!(
                harness.requests_for(0, STORAGE_SERVICE_ID),
                [ControlRequestKind::Start, ControlRequestKind::Terminate]
            );
            assert_eq!(
                harness.lines_with("[INIT] gave up"),
                ["[INIT] gave up service=20736: start request failed"]
            );
            assert_eq!(
                harness.lines_with("[INIT] terminated given-up"),
                ["[INIT] terminated given-up service=20736"]
            );
            for dependent in [
                NETWORK_SERVICE_ID,
                SYSTEM_SHELL_SERVICE_ID,
                AUDIT_SERVICE_ID,
            ] {
                assert_eq!(harness.starts_of(dependent), 0, "{dependent:?}");
            }
            assert_eq!(harness.model_running(), [CONSOLE_SERVICE_ID]);
            harness.run_until(600 * SECOND);
            assert!(harness.init.is_settled());
            assert_eq!(harness.init.next_deadline(), None);
            assert_eq!(harness.model_running(), [CONSOLE_SERVICE_ID]);
            assert!(harness
                .lines_with("[INIT] boot settled")
                .last()
                .unwrap()
                .starts_with("[INIT] boot settled running=1 "));
        }

        /// Storage booted into a given-up row whose instance init's registry never followed: the
        /// kernel has an instance one generation past the registry's (a start init does not
        /// see), and init's own boot `Start` is taken by the kernel but refused by the registry
        /// (it reads `Starting`). Init gives storage up and its `Terminate` is refused
        /// `refused_terminates` times. Unless `first_instance_exited`, the model kernel replaces
        /// the first instance without ending it, which the real kernel refuses
        /// (`ServiceAlreadyLive`): this covers the code path of a discarded end, not a sequence
        /// the real kernel is known to produce. With `first_instance_exited` (#631) the first
        /// instance's `Exited` is queued before boot, so the kernel has one live instance, the
        /// second, and storage's queue reads `InstanceSpawned(1)`, `Exited(1)`,
        /// `InstanceSpawned(2)`.
        fn boot_with_unfollowed_storage_start(
            refused_terminates: usize,
            first_instance_exited: bool,
        ) -> Harness {
            let kernel = SharedKernel::default();
            let log = SharedLog::default();
            let mut init = SystemInit::new(
                INIT_PID,
                kernel.clone(),
                log.clone(),
                without_liveness(SYSTEM_MANIFEST),
                INIT_READY_TIMEOUT_NS,
            )
            .expect("init registers the manifest");
            init.supervisor
                .supervisor_mut()
                .registry_mut()
                .apply_control(ControlRequest::new(
                    STORAGE_SERVICE_ID,
                    ControlRequestKind::Start,
                ))
                .expect("registry alone: Declared to Starting");
            kernel
                .clone()
                .issue_control(ControlRequest::new(
                    STORAGE_SERVICE_ID,
                    ControlRequestKind::Start,
                ))
                .expect("kernel takes a start init's registry does not follow");
            if first_instance_exited {
                kernel
                    .0
                    .borrow_mut()
                    .report(STORAGE_SERVICE_ID, LifecycleEventKind::Exited);
            }
            kernel.0.borrow_mut().refuse.push((
                STORAGE_SERVICE_ID,
                ControlRequestKind::Terminate,
                refused_terminates,
            ));
            init.boot(0);
            let mut harness = Harness {
                init,
                kernel,
                log,
                audit_ready_at_once: true,
            };
            harness.report(0, CONSOLE_SERVICE_ID, LifecycleEventKind::Ready);
            assert_eq!(
                harness.lines_with("[INIT] gave up"),
                ["[INIT] gave up service=20736: start request failed"]
            );
            assert!(harness
                .init
                .supervisor()
                .may_run_instance(STORAGE_SERVICE_ID));
            harness
        }

        /// #626: the unfollowed instance of a given-up row ends during a system stop. Its `Exited`
        /// is discarded by the registry, but it still ends the instance: the row is logged
        /// stopped `ok` as the stop ends it, not left behind, and the stop does not wait for the
        /// row's deadline.
        #[test]
        fn an_unfollowed_instance_ending_in_a_system_stop_is_stopped_not_left_behind() {
            let mut harness = boot_with_unfollowed_storage_start(1, false);
            assert_eq!(
                harness
                    .init
                    .request_system_stop(25 * SECOND, StopAction::Stay),
                StopResult::Accepted
            );
            for step in 0..SLOTS as u64 {
                if harness.init.system_stopped() {
                    break;
                }
                let stopping = harness
                    .requests()
                    .iter()
                    .rev()
                    .find(|(_, kind)| *kind == ControlRequestKind::Stop)
                    .map(|(service, _)| *service)
                    .expect("a row is being stopped");
                harness.report(26 * SECOND + step, stopping, LifecycleEventKind::Exited);
            }
            assert!(harness.init.system_stopped());
            assert_eq!(
                harness.lines_with("[INIT] stop storage"),
                ["[INIT] stop storage ok service=20736"]
            );
            assert!(harness
                .lines_with("still live after its stop deadline")
                .is_empty());
            assert!(harness.model_running().is_empty());
        }

        /// #626: the same give-up, with no end message for the unfollowed instance and init's
        /// `Terminate` refused each time: the row is still left behind at its deadline.
        #[test]
        fn an_unfollowed_instance_with_no_end_and_a_refused_terminate_is_left_behind() {
            let mut harness = boot_with_unfollowed_storage_start(usize::MAX, false);
            assert_eq!(
                harness
                    .init
                    .request_system_stop(25 * SECOND, StopAction::Stay),
                StopResult::Accepted
            );
            for step in 0..SLOTS as u64 {
                let stopping = harness
                    .requests()
                    .iter()
                    .rev()
                    .find(|(_, kind)| *kind == ControlRequestKind::Stop)
                    .map(|(service, _)| *service)
                    .expect("a row is being stopped");
                if stopping == STORAGE_SERVICE_ID || harness.init.system_stopped() {
                    break;
                }
                harness.report(26 * SECOND + step, stopping, LifecycleEventKind::Exited);
            }
            harness.run_until(600 * SECOND);
            assert!(harness.init.system_stopped());
            assert_eq!(
                harness.lines_with("[INIT] stop storage"),
                ["[INIT] stop storage timeout service=20736; left behind"]
            );
        }

        /// #631: the mirror of the #626 tests. The kernel has one live storage instance, the
        /// unfollowed start's (generation 2); the first instance's `Exited` is queued before
        /// it. The registry accepts `InstanceSpawned(1)` and `Exited(1)` during the stop, but
        /// the end of that older instance says nothing of generation 2: the row is not logged
        /// stopped while generation 2 is live, and with init's `Terminate` refused each time it
        /// is left behind at its deadline.
        #[test]
        fn an_older_instance_ending_leaves_the_unfollowed_instance_live() {
            let mut harness = boot_with_unfollowed_storage_start(usize::MAX, true);
            assert_eq!(
                harness
                    .kernel
                    .0
                    .borrow()
                    .instance(STORAGE_SERVICE_ID)
                    .generation,
                InstanceGeneration(2)
            );
            assert_eq!(
                harness
                    .init
                    .request_system_stop(25 * SECOND, StopAction::Stay),
                StopResult::Accepted
            );
            let mut reached_storage = false;
            for step in 0..SLOTS as u64 {
                let stopping = harness
                    .requests()
                    .iter()
                    .rev()
                    .find(|(_, kind)| *kind == ControlRequestKind::Stop)
                    .map(|(service, _)| *service)
                    .expect("a row is being stopped");
                if stopping == STORAGE_SERVICE_ID {
                    reached_storage = true;
                    break;
                }
                assert!(!harness.init.system_stopped());
                harness.report(26 * SECOND + step, stopping, LifecycleEventKind::Exited);
            }
            assert!(reached_storage, "the stop reaches storage");
            // Init reads storage's queue: `InstanceSpawned(1)` and `Exited(1)` are accepted.
            harness.init.on_wake(27 * SECOND, Some(STORAGE_SERVICE_ID));
            assert_eq!(
                harness.state(STORAGE_SERVICE_ID),
                ServiceLifecycleState::Exited
            );
            assert!(harness.model_running().contains(&STORAGE_SERVICE_ID));
            assert!(harness
                .init
                .supervisor()
                .may_run_instance(STORAGE_SERVICE_ID));
            assert!(harness.lines_with("[INIT] stop storage").is_empty());
            assert!(!harness.init.system_stopped());

            harness.run_until(600 * SECOND);
            assert!(harness.init.system_stopped());
            assert!(harness.model_running().contains(&STORAGE_SERVICE_ID));
            assert_eq!(
                harness.lines_with("[INIT] stop storage"),
                ["[INIT] stop storage timeout service=20736; left behind"]
            );
        }

        /// The rows that depend on a given-up row keep running; when one of them fails later
        /// it is given up too, not restarted against a row that is down.
        #[test]
        fn a_dependent_of_a_given_up_row_is_not_restarted_against_it() {
            let mut harness = Harness::base_settled_for_give_up();
            harness.fail_storage_restart_after_the_kernel_took_it();
            assert_eq!(
                harness.state(NETWORK_SERVICE_ID),
                ServiceLifecycleState::Running
            );
            let starts = harness.starts_of(NETWORK_SERVICE_ID);
            harness.report(20 * SECOND, NETWORK_SERVICE_ID, LifecycleEventKind::Faulted);
            harness.run_until(600 * SECOND);
            assert_eq!(harness.starts_of(NETWORK_SERVICE_ID), starts);
            assert!(harness
                .lines_with("[INIT] gave up service=20992")
                .iter()
                .any(|line| line.ends_with("service=20736 is down")));
            assert!(!harness.model_running().contains(&NETWORK_SERVICE_ID));
        }

        /// Ends each row a system stop asks to stop, in the order it asks, until it is done.
        fn finish_system_stop(harness: &mut Harness, from: usize) -> Vec<ServiceId> {
            for step in 0..SLOTS as u64 {
                if harness.init.system_stopped() {
                    break;
                }
                let stopping = harness.requests()[from..]
                    .iter()
                    .rev()
                    .find(|(_, kind)| *kind == ControlRequestKind::Stop)
                    .map(|(service, _)| *service)
                    .expect("a row is being stopped");
                assert!(harness.model_running().contains(&stopping), "{stopping:?}");
                harness.report(30 * SECOND + step, stopping, LifecycleEventKind::Exited);
            }
            assert!(harness.init.system_stopped());
            harness.requests()[from..]
                .iter()
                .filter(|(_, kind)| *kind == ControlRequestKind::Stop)
                .map(|(service, _)| *service)
                .collect()
        }

        /// A system stop after such a failure stops every running instance, in reverse
        /// manifest order, and leaves none running.
        #[test]
        fn a_system_stop_after_a_given_up_restart_leaves_no_instance_running() {
            let mut harness = Harness::base_settled_for_give_up();
            harness.fail_storage_restart_after_the_kernel_took_it();
            let from = harness.requests().len();
            assert_eq!(
                harness
                    .init
                    .request_system_stop(25 * SECOND, StopAction::Stay),
                StopResult::Accepted
            );
            let stops = finish_system_stop(&mut harness, from);
            assert!(!stops.contains(&STORAGE_SERVICE_ID), "it has no instance");
            assert_eq!(stops.len(), 4);
            assert!(harness.model_running().is_empty());
        }

        /// When the kernel refuses the give-up's `Terminate`, the instance init has evidence of
        /// is still stopped by a system stop, in its row's place: after every row that needs
        /// it.
        #[test]
        fn an_instance_whose_terminate_was_refused_is_stopped_by_a_system_stop() {
            let mut harness = Harness::base_settled_for_give_up();
            harness.kernel.0.borrow_mut().refuse.push((
                STORAGE_SERVICE_ID,
                ControlRequestKind::Terminate,
                1,
            ));
            harness.fail_storage_restart_after_the_kernel_took_it();
            assert_eq!(
                harness.lines_with("[INIT] terminate failed"),
                ["[INIT] terminate failed service=20736; carrying on"]
            );
            assert!(harness.model_running().contains(&STORAGE_SERVICE_ID));
            harness.run_until(600 * SECOND);
            assert_eq!(harness.starts_of(STORAGE_SERVICE_ID), 2, "never restarted");

            let from = harness.requests().len();
            assert_eq!(
                harness
                    .init
                    .request_system_stop(25 * SECOND, StopAction::Stay),
                StopResult::Accepted
            );
            let stops = finish_system_stop(&mut harness, from);
            assert_eq!(stops.len(), 5);
            assert_eq!(stops.last(), Some(&STORAGE_SERVICE_ID));
            assert!(harness.model_running().is_empty());
        }

        /// A row given up with no evidence of an instance (its starts refused until its
        /// policy ran out) gets no `Terminate`.
        #[test]
        fn a_row_given_up_with_no_instance_is_not_terminated() {
            let mut harness = Harness::base_settled_for_give_up();
            harness.kernel.0.borrow_mut().refuse.push((
                STORAGE_SERVICE_ID,
                ControlRequestKind::Start,
                usize::MAX,
            ));
            harness.report(10 * SECOND, STORAGE_SERVICE_ID, LifecycleEventKind::Faulted);
            let from = harness.requests().len();
            harness.run_until(600 * SECOND);
            assert_eq!(
                harness.lines_with("[INIT] gave up"),
                ["[INIT] gave up service=20736 restarts=3: start refused"]
            );
            assert!(!harness
                .requests_for(from, STORAGE_SERVICE_ID)
                .contains(&ControlRequestKind::Terminate));
        }

        /// The terminal desktop manifest booted with every row it started reporting ready.
        fn terminal_desktop_settled() -> Harness {
            use clean_slate_service_fixtures::manifest::SYSTEM_TERMINAL_DESKTOP_MANIFEST;
            let mut harness = Harness::boot_manifest(SYSTEM_TERMINAL_DESKTOP_MANIFEST);
            for pass in 0..SLOTS as u64 {
                let starting: Vec<ServiceId> =
                    SYSTEM_TERMINAL_DESKTOP_MANIFEST
                        .iter()
                        .map(|spec| spec.id)
                        .filter(|id| {
                            harness.init.supervisor().registry().query(*id).is_some_and(
                                |snapshot| snapshot.state == ServiceLifecycleState::Starting,
                            )
                        })
                        .collect();
                if starting.is_empty() {
                    break;
                }
                for id in starting {
                    harness.report(SECOND + pass, id, LifecycleEventKind::Ready);
                }
            }
            harness
        }

        /// M1: an on-request start the kernel took whose messages init then could not read is
        /// given up and its instance terminated, instead of the row staying idle beside an
        /// instance init no longer manages; a system stop then leaves nothing running.
        #[test]
        fn an_on_request_start_that_fails_after_the_kernel_took_it_ends_the_instance() {
            use clean_slate_service_fixtures::MONITOR_SERVICE_ID;
            let mut harness = terminal_desktop_settled();
            harness.fail_next_poll(MONITOR_SERVICE_ID);
            let from = harness.requests().len();
            assert_eq!(
                harness.init.launch(10 * SECOND, b"monitor", 0, false),
                (StartResult::Refused, MONITOR_SERVICE_ID.0)
            );
            assert_eq!(
                harness.requests_for(from, MONITOR_SERVICE_ID),
                [ControlRequestKind::Start, ControlRequestKind::Terminate]
            );
            assert_eq!(
                harness.lines_with("[INIT] gave up"),
                [std::format!(
                    "[INIT] gave up service={}: start request failed",
                    MONITOR_SERVICE_ID.0
                )]
            );
            assert!(!harness.model_running().contains(&MONITOR_SERVICE_ID));
            harness.init.on_wake(10 * SECOND, Some(MONITOR_SERVICE_ID));
            assert_eq!(
                harness.init.launch(11 * SECOND, b"monitor", 0, false),
                (StartResult::Refused, MONITOR_SERVICE_ID.0)
            );

            let from = harness.requests().len();
            assert_eq!(
                harness
                    .init
                    .request_system_stop(25 * SECOND, StopAction::Stay),
                StopResult::Accepted
            );
            let stops = finish_system_stop(&mut harness, from);
            assert!(!stops.contains(&MONITOR_SERVICE_ID));
            assert!(harness.model_running().is_empty());
        }

        /// M1: an on-request start the kernel refuses answers as before: `Refused`, nothing
        /// given up, and the row can be started later.
        #[test]
        fn an_on_request_start_the_kernel_refuses_is_only_refused() {
            use clean_slate_service_fixtures::MONITOR_SERVICE_ID;
            let mut harness = terminal_desktop_settled();
            harness.kernel.0.borrow_mut().refuse.push((
                MONITOR_SERVICE_ID,
                ControlRequestKind::Start,
                1,
            ));
            assert_eq!(
                harness.init.launch(10 * SECOND, b"monitor", 0, false),
                (StartResult::Refused, MONITOR_SERVICE_ID.0)
            );
            assert!(harness.lines_with("[INIT] gave up").is_empty());
            assert!(!harness.model_running().contains(&MONITOR_SERVICE_ID));
            assert_eq!(
                harness.init.launch(11 * SECOND, b"monitor", 0, false),
                (StartResult::Started, MONITOR_SERVICE_ID.0)
            );
            assert!(harness.model_running().contains(&MONITOR_SERVICE_ID));
        }

        /// L1: a given-up row whose only evidence is a `Start` the kernel took (its registry,
        /// out of step, reads it ended) and whose `Terminate` the kernel refused is not logged
        /// stopped `ok` by a system stop. If init's own `Terminate` there is refused too it is
        /// left behind; if the kernel takes it the row is stopped with `timeout`.
        #[test]
        fn a_given_up_row_known_only_by_its_start_is_not_logged_stopped_ok() {
            for refusals in [2usize, 1] {
                let mut harness = Harness::base_settled_for_give_up();
                harness.kernel.0.borrow_mut().refuse.push((
                    STORAGE_SERVICE_ID,
                    ControlRequestKind::Terminate,
                    refusals,
                ));
                harness.report(10 * SECOND, STORAGE_SERVICE_ID, LifecycleEventKind::Faulted);
                harness.fail_next_poll(STORAGE_SERVICE_ID);
                harness.init.on_wake(12 * SECOND, None);
                assert_eq!(
                    harness.lines_with("[INIT] terminate failed"),
                    ["[INIT] terminate failed service=20736; carrying on"]
                );
                // The registry, out of step, reads the new instance ended; its messages are
                // still queued.
                let instance = harness.kernel.0.borrow().instance(STORAGE_SERVICE_ID);
                harness
                    .init
                    .supervisor
                    .supervisor_mut()
                    .registry_mut()
                    .apply_event(LifecycleEvent::new(instance, LifecycleEventKind::Exited))
                    .expect("registry alone: Starting to Exited");
                assert!(harness
                    .init
                    .supervisor()
                    .may_run_instance(STORAGE_SERVICE_ID));

                let from = harness.requests().len();
                harness
                    .init
                    .request_system_stop(25 * SECOND, StopAction::Stay);
                for step in 0..4u64 {
                    let stopping = harness.requests()[from..]
                        .iter()
                        .rev()
                        .find(|(_, kind)| *kind == ControlRequestKind::Stop)
                        .map(|(service, _)| *service)
                        .expect("a row is being stopped");
                    harness.report(30 * SECOND + step, stopping, LifecycleEventKind::Exited);
                }
                assert!(harness.init.system_stopped(), "refusals={refusals}");
                let storage: Vec<String> = harness
                    .lines_with("[INIT] stop storage")
                    .into_iter()
                    .filter(|line| !line.contains(" refused "))
                    .collect();
                assert!(
                    !storage.iter().any(|line| line.contains(" ok ")),
                    "{storage:?}"
                );
                if refusals == 2 {
                    assert_eq!(
                        storage,
                        ["[INIT] stop storage timeout service=20736; left behind"]
                    );
                } else {
                    assert_eq!(storage, ["[INIT] stop storage timeout service=20736"]);
                    assert!(harness.model_running().is_empty());
                }
            }
        }

        /// L2: a "terminate failed" give-up whose `Terminate` the kernel took (only reading the
        /// instance's messages failed) does not ask again, does not log a refusal, and leaves
        /// the row out of a later system stop.
        #[test]
        fn a_give_up_after_a_terminate_the_kernel_took_does_not_terminate_again() {
            let mut harness = Harness::boot();
            harness.report(SECOND, STORAGE_SERVICE_ID, LifecycleEventKind::Ready);
            harness.report(2 * SECOND, NETWORK_SERVICE_ID, LifecycleEventKind::Ready);
            // The shell never reports ready: init terminates it at its deadline, and reading
            // the messages after that `Terminate` fails.
            let deadline = harness
                .init
                .next_deadline()
                .expect("the shell's ready deadline");
            harness.fail_next_poll(SYSTEM_SHELL_SERVICE_ID);
            let from = harness.requests().len();
            harness.init.on_wake(deadline, None);
            assert_eq!(
                harness.requests_for(from, SYSTEM_SHELL_SERVICE_ID),
                [ControlRequestKind::Terminate]
            );
            assert_eq!(
                harness.lines_with("[INIT] gave up"),
                ["[INIT] gave up service=21504: terminate failed"]
            );
            assert!(harness.lines_with("[INIT] terminate failed").is_empty());
            assert!(harness.lines_with("[INIT] terminated given-up").is_empty());
            assert!(!harness.model_running().contains(&SYSTEM_SHELL_SERVICE_ID));
            assert!(!harness
                .init
                .supervisor()
                .may_run_instance(SYSTEM_SHELL_SERVICE_ID));

            let from = harness.requests().len();
            harness
                .init
                .request_system_stop(deadline + SECOND, StopAction::Stay);
            let stops = finish_system_stop(&mut harness, from);
            assert!(!stops.contains(&SYSTEM_SHELL_SERVICE_ID));
            assert!(harness.lines_with("[INIT] stop shell").is_empty());
        }

        /// L3: the give-up leaves the instance's messages for init to read: its end reaches
        /// the registry only through `handle_messages`, as any end does.
        #[test]
        fn the_give_up_leaves_the_instances_end_for_init_to_read() {
            let mut harness = Harness::base_settled_for_give_up();
            harness.report(10 * SECOND, STORAGE_SERVICE_ID, LifecycleEventKind::Faulted);
            harness.fail_next_poll(STORAGE_SERVICE_ID);
            harness.init.on_wake(12 * SECOND, None);
            assert_eq!(
                harness.lines_with("[INIT] terminated given-up"),
                ["[INIT] terminated given-up service=20736"]
            );
            assert_eq!(
                harness.state(STORAGE_SERVICE_ID),
                ServiceLifecycleState::Stopping,
                "the end is still queued"
            );
            harness.init.on_wake(12 * SECOND, Some(STORAGE_SERVICE_ID));
            assert_eq!(
                harness.state(STORAGE_SERVICE_ID),
                ServiceLifecycleState::Exited
            );
        }

        #[test]
        fn the_give_up_lines_fit_one_console_message() {
            for line in [
                "[INIT] terminated given-up service=4294967295",
                "[INIT] terminate failed service=4294967295; carrying on",
            ] {
                assert!(line.len() < 64, "{line:?} is {} bytes", line.len());
            }
        }
    }

    /// #628: the refusal line is shown whole on the console, and the lanes that forbid it match
    /// its unchanged start.
    #[test]
    fn the_stop_refused_line_fits_one_console_message_with_its_newline() {
        use clean_slate_native_abi::desktop::CONSOLE_LINE_BYTES;
        assert!(
            STOP_REFUSED_LINE.len() < CONSOLE_LINE_BYTES,
            "{STOP_REFUSED_LINE:?} is {} bytes",
            STOP_REFUSED_LINE.len()
        );
        assert!(STOP_REFUSED_LINE.starts_with("[INIT] system stop refused"));
        assert!(STOP_REFUSED_LINE.ends_with("launch_power"));
    }

    /// #619: init tells the kernel once that its boot settled, for the `system-test-hooks`
    /// baseline, and only once it has: never while a row waits on its retry timer, which the
    /// kernel cannot tell from a row init gave up.
    mod boot_settled_report {
        use super::*;
        use clean_slate_service_fixtures::manifest::RestartSpec;

        fn reports(harness: &Harness) -> usize {
            harness.kernel.0.borrow().settle_reports
        }

        #[test]
        fn init_reports_once_right_after_its_settle_line_and_never_again() {
            let mut harness = Harness::boot();
            let log = harness.log();
            harness.kernel.0.borrow_mut().trace = Some(log.clone());
            harness.report(SECOND, STORAGE_SERVICE_ID, LifecycleEventKind::Ready);
            harness.report(2 * SECOND, NETWORK_SERVICE_ID, LifecycleEventKind::Ready);
            assert_eq!(reports(&harness), 0, "the shell is still starting");
            harness.report(
                2 * SECOND,
                SYSTEM_SHELL_SERVICE_ID,
                LifecycleEventKind::Ready,
            );
            assert_eq!(reports(&harness), 1);
            let lines = log.lines();
            let settled = lines
                .iter()
                .position(|line| line.starts_with("[INIT] boot settled"))
                .expect("settled");
            assert_eq!(lines[settled + 1], "kernel: boot settled report");
            assert_eq!(
                lines
                    .iter()
                    .filter(|line| *line == "kernel: boot settled report")
                    .count(),
                1
            );
            // A fault and restart after boot settles it again; the report is not sent again.
            harness.report(10 * SECOND, NETWORK_SERVICE_ID, LifecycleEventKind::Faulted);
            harness.init.on_wake(12 * SECOND, None);
            harness.report(13 * SECOND, NETWORK_SERVICE_ID, LifecycleEventKind::Ready);
            assert_eq!(harness.lines_with("[INIT] boot settled").len(), 2);
            assert_eq!(reports(&harness), 1);
            harness.init.on_wake(1_000 * SECOND, None);
            assert_eq!(reports(&harness), 1);
        }

        /// The #619 window: every other row is up and the network service faulted at boot, so
        /// the kernel reads it `Faulted` while init waits on its back-off.
        #[test]
        fn a_row_waiting_on_the_retry_timer_holds_the_report() {
            let mut harness = Harness::boot();
            harness.report(SECOND, STORAGE_SERVICE_ID, LifecycleEventKind::Ready);
            harness.report(2 * SECOND, NETWORK_SERVICE_ID, LifecycleEventKind::Faulted);
            harness.report(
                2 * SECOND,
                SYSTEM_SHELL_SERVICE_ID,
                LifecycleEventKind::Ready,
            );
            assert!(harness.lines_with("[INIT] boot settled").is_empty());
            assert_eq!(reports(&harness), 0);
            let retry = harness
                .init
                .next_deadline()
                .expect("the retry is due later");
            harness.init.on_wake(retry - 1, None);
            assert_eq!(reports(&harness), 0);
            harness.init.on_wake(retry, None);
            assert_eq!(harness.starts_of(NETWORK_SERVICE_ID), 2);
            assert_eq!(
                reports(&harness),
                0,
                "the retried instance is still starting"
            );
            harness.report(
                retry + SECOND,
                NETWORK_SERVICE_ID,
                LifecycleEventKind::Ready,
            );
            assert_eq!(
                harness.lines_with("[INIT] boot settled"),
                ["[INIT] boot settled running=5 down=0; waiting, no deadline"]
            );
            assert_eq!(reports(&harness), 1);
        }

        /// A row given up after its retries: boot settles with it down, and init reports.
        #[test]
        fn a_given_up_row_still_lets_init_report() {
            let mut harness = Harness::boot();
            let mut now = SECOND;
            for _ in 0..3 {
                now = harness.fail_storage_and_run_retry(now) + SECOND;
                assert_eq!(reports(&harness), 0);
            }
            harness.report(now, STORAGE_SERVICE_ID, LifecycleEventKind::Faulted);
            assert_eq!(
                harness.lines_with("[INIT] boot settled"),
                ["[INIT] boot settled running=1 down=4; waiting, no deadline"]
            );
            assert_eq!(reports(&harness), 1);
        }

        /// A row with no restart policy that ends at boot is given up at once, so init reports.
        #[test]
        fn a_row_with_no_restart_policy_that_ends_still_lets_init_report() {
            let manifest: &'static [ServiceSpec] = std::boxed::Box::leak(
                SYSTEM_MANIFEST
                    .iter()
                    .map(|spec| {
                        if spec.id == NETWORK_SERVICE_ID {
                            ServiceSpec {
                                restart: RestartSpec::Never,
                                ..*spec
                            }
                        } else {
                            *spec
                        }
                    })
                    .collect::<Vec<_>>()
                    .into_boxed_slice(),
            );
            for ended in [LifecycleEventKind::Exited, LifecycleEventKind::Faulted] {
                let mut harness = Harness::boot_manifest(manifest);
                harness.report(SECOND, STORAGE_SERVICE_ID, LifecycleEventKind::Ready);
                harness.report(2 * SECOND, NETWORK_SERVICE_ID, ended);
                harness.report(
                    2 * SECOND,
                    SYSTEM_SHELL_SERVICE_ID,
                    LifecycleEventKind::Ready,
                );
                assert_eq!(harness.starts_of(NETWORK_SERVICE_ID), 1, "{ended:?}");
                assert_eq!(
                    harness.lines_with("[INIT] boot settled"),
                    ["[INIT] boot settled running=4 down=1; waiting, no deadline"],
                    "{ended:?}"
                );
                assert_eq!(reports(&harness), 1, "{ended:?}");
            }
        }

        /// A system stop begun before boot settles: init never settles, so it never reports,
        /// and the kernel's baseline is never taken (its side of this case is in
        /// `kernel/src/service/system_test_hooks.rs`).
        #[test]
        fn a_stop_during_boot_sends_no_report() {
            let mut harness = Harness::boot();
            harness.report(SECOND, STORAGE_SERVICE_ID, LifecycleEventKind::Ready);
            assert_eq!(
                harness
                    .init
                    .request_system_stop(2 * SECOND, StopAction::Stay),
                StopResult::Accepted
            );
            let mut now = 2 * SECOND;
            for _ in 0..64 {
                now = harness
                    .init
                    .next_deadline()
                    .unwrap_or(now + SECOND)
                    .max(now);
                harness.init.on_wake(now, None);
            }
            assert!(harness.lines_with("[INIT] boot settled").is_empty());
            assert_eq!(reports(&harness), 0);
        }
    }
}
