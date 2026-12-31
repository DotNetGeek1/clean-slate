# SlateSched

**Design proposal · 31 December 2026 · [Epic #787](https://github.com/DotNetGeek1/clean-slate/issues/787) · baseline `345ecce2`**

A user types in Documents and saves a file while another application keeps every available worker busy. The edit should appear promptly, the save should complete and the busy application should still get its share. Opening more workers must never buy more CPU time. When the editor stalls, the monitor should distinguish a wait for CPU from a wait for storage.

[Resource ownership](RESOURCE-OWNERSHIP.md) defines owners, payers and lifetimes. [SlateMM](SLATEMM.md) defines the memory and revocation contracts. SlateSched applies both to processor time. The requirements below describe proposed behaviour unless explicitly marked as existing.

## 1. Scope and baseline

**Release 1** covers SCH0–SCH5 and the single-core part of SCH9. Keep the current process and thread capacities, periodic timer, public wire formats, default native image and optional Linux personality. Preserve round-robin as a reference build. No second CPU, new application threading ABI, hard real-time guarantee or hardware power controller is required.

**Later gates** cover multicore operation (SCH6), admission-controlled soft deadlines (SCH7) and power management (SCH8). Each reruns the applicable SCH9 tests. The scheduler can model several workers under one application account with separate processes today.

| Existing mechanism | What to preserve or change |
|---|---|
| [Scheduler](../kernel/src/sched/mod.rs) and [limits](../kernel/src/limits.rs) | The current cyclic scan skips idle and selects ready or running slots. There are 24 application slots plus idle. Give the scan a policy interface before introducing a more complex queue. |
| [Interrupt dispatch](../kernel/src/interrupt/mod.rs) and [dispatch](../kernel/src/sched/dispatch.rs) | Timer processing expires wait deadlines, selects work and prepares the address space and stack. Keep register restore, FPU ownership, fresh entry and blocked-syscall resume in the mechanism layer. |
| [CPU time](../kernel/src/sched/cpu_time.rs) | Switch accounting uses TSC ticks. Keep the live, retired, idle and unattributed conservation check. Snapshot reads can charge a partial slice. Charge each elapsed interval once even if no switch follows. |
| [Waits](../kernel/src/sched/wait.rs), [work sets](../kernel/src/sched/work_set.rs) and [timeouts](../kernel/src/sched/timeout.rs) | Preserve monotonic deadlines, sticky readiness bits and cancellation ordering. A device timeout is a wake source, never a CPU reservation. |
| [Idle](../kernel/src/sched/idle.rs) and [time](../kernel/src/time/mod.rs) | Idle halts when no application can run. Use the measured timer period and monotonic time. Never assume every interrupt represents exactly 1 ms of CPU service. |
| [Process usage](../kernel/src/process/usage.rs), [exit](../kernel/src/process/domain.rs) and [RESOURCES](../native-abi/src/resources.rs) | Keep execution totals and the existing syscall 28 layouts. Add attribution through a negotiated extension. Preserve exit ordering and the distinction between live and retired counters. |

### Non-negotiable invariants

1. A thread has at most one execution owner. A runnable thread has exactly one queue owner or one explicit handoff in progress. A blocked, exiting or reaped thread cannot be dispatched.
2. Every elapsed CPU interval has one execution category. Every billable interval has one payer. These are two views of the same time and must never be added together.
3. A spawned worker, delegated capability, yield, sleep, exec, crash or restart cannot reset a group's entitlement or manufacture urgency.
4. A wake racing timeout, cancellation or exit produces exactly one terminal result for the live wait generation. A late event cannot target a reused slot.
5. Keep scheduling, wakeup and accounting paths bounded. No heap allocation, blocking IPC, unbounded graph walk, synchronous logging or user-memory access while choosing a thread or handling an interrupt.
6. Make progress possible for every continuously eligible normal or background group. Never spend a recovery reserve on arbitrary client work. A delayed timer must cost the time actually used.

## 2. Identity, authority and state

### The scheduling account

Use the [shared application account](RESOURCE-OWNERSHIP.md#shared-application-account) from [#789](https://github.com/DotNetGeek1/clean-slate/issues/789). SCH1 consumes the kernel key and adds CPU policy. The supervisor requests scheduling characteristics within its ceiling. Place each approved installed package directly under the system root. Take its CPU entitlement from InstalledAppPolicy, defined in #789 and populated in #775. Use normal weight and no reservation by default. The launcher's account is outside the package charge path. Verify that two packages launched by the same shell spend independently and that restarting one retains its own debt.

| Record | Lifetime and contents |
|---|---|
| Scheduling state per shared account | Weight, virtual runtime, quota, CPU credit or debt, period, policy generation and totals. |
| Process instance | Kernel process identity, launch generation, account reference and resource limits. Inherit the account on fork. Retain it on exec unless a privileged launch transaction admits a different account. |
| Thread | Slot generation, owner, lifecycle, local fair runtime, dispatch time, ready timestamp, wake reason, remaining slice, wait token and optional service context. |
| Service operation | Service and caller incarnations, request generation, authorised payer, remaining limit, expiry, inherited urgency and cancellation state. |
| CPU | Current thread and charge context, local clock sample, reschedule flag, next event, run ownership and bounded diagnostic counters. One record initially. |

Retire CPU balances through the shared account lifetime rules. Retiring the last process moves execution totals to retired counters exactly once. Closing a handle cannot refund CPU already consumed.

**Authority.** Default applications receive normal weight with no reservation. The supervisor can lower a child's entitlement. Raising weight, granting an independent account, reserving capacity, changing affinity outside the allowed set or entering recovery requires explicit system policy. Deny and audit unauthorised requests. Charge pending operations under their original account when a user changes policy. Settle elapsed time before applying a versioned policy change. A tighter cap takes effect at the next safe dispatch boundary without erasing existing debt.

### Runnable and eligible are distinct

Keep the existing thread lifecycle. Track throttling and CPU eligibility separately from a blocked wait. A ready thread may be ineligible because its account has no credit. It keeps its wake result and is reconsidered at the earliest eligible time.

| Event | Required transition |
|---|---|
| Launch or successful wake | Publish ready once, store the first ready timestamp, enqueue under the live account and request rescheduling if justified. Repeated signals coalesce. |
| Tick, explicit yield or preemption | Settle the running interval. Requeue only if still runnable. Yield keeps past service and does not refill the slice or burst allowance. |
| Block | Atomically check readiness and install a generation-tagged waiter before leaving the CPU. If already signalled, consume the result without sleeping. |
| Signal, timeout, cancellation or peer death | One winner completes the waiter and detaches every losing registration. Preserve pending work-set bits. A throttled winner waits for credit. |
| Budget exhaustion | Remove from eligible selection, retain ready state and arm a replenishment event. Other threads sharing the exhausted account cannot run against that account. |
| Exit or failed launch | Stop admission, remove queue and timer links, cancel inheritance, settle outstanding use and follow the existing teardown hooks. Switch off a running stack before reclaiming it. |

## 3. SCH1 — fair dispatch

Keep policy as a deterministic, host-testable Rust component. Input is a monotonic timestamp, an event and bounded scheduler-owned records. Output is a selected thread and payer, reason, next reconsideration time and accounting deltas. Only the dispatch layer performs hardware changes. Timer, voluntary yield, blocked handoff, initial dispatch, exit and idle wake all use the same eligibility rules.

### Choosing ordinary work

Use weighted virtual runtime. At today's fixed capacity a bounded scan is simple to inspect and compare against a reference model. Build one candidate per account, then pick a thread inside the winner. Never weight a group by its number of runnable threads.

1. Settle elapsed execution and charges. Refill due budgets and expire waits before checking eligibility. Ignore idle when any eligible work exists.
2. Consider the bounded recovery path first, then admitted deadlines when SCH7 is enabled. Subject to section 5, choose ordinary work from eligible application and service accounts. Services have explicit accounts for their own operations.
3. Select the least virtual runtime among eligible accounts. Tie-break by oldest ready timestamp, then a rotating stable sequence. Within the selected account choose the least-served ready thread, breaking ties the same way. Keep one thread's local yield from transferring credit to another group.
4. For service duration `d`, add `d × reference_weight / weight` to the payer's virtual runtime. Carry the fractional remainder, use checked wide intermediates and preserve ordering when rebasing. Advance the selected thread's local runtime by actual service. Charge ordinary execution even during a latency boost.
5. Maintain a nondecreasing ordinary-service floor from active accounts. Place a new account at that floor. A returning account starts at the greater of its saved runtime and the floor. Preserve debt when the system briefly goes idle. Rebase dormant records consistently. Apply equivalent placement within a group.
6. Run until the earliest applicable quantum, budget boundary, competing urgent event or block. Reconsider at the next safe point. If the same thread wins, avoid a hardware switch while still closing the accounting interval.

Charge at the scheduling level that owns the entitlement. If a parent pool exists, select a pool by the same rule, then an account inside it. Charge the path once at each level for enforcement. Parent counters aggregate existing use. A parent's budget cannot be multiplied by creating children.

**Example.** For 900 ms of ordinary service, three continuously runnable equal-weight apps should receive about 300 ms each, even with 10, 1 and 1 workers. With weights 2, 1 and 1 they should receive about 450, 225 and 225 ms. If only the first remains and has no hard cap, it can use all available ordinary capacity.

### Initial policy parameters

Use a test profile with normal weight 100, background weight 25, permitted weights 1–1,000 and a target ordinary slice of four measured timer periods. Keep the periodic timer and reconsider at each tick. Continue the current slice when allowed. A smaller budget, block or urgent event can shorten it. Carry charged time across voluntary yields. Select production values from SCH0 traces and publish them with the test profile.

An eligible group that falls behind must eventually win. For the reference trace with equal weights, no boosts and constant runnable membership, the difference between most and least service must stay within one maximum observed slice. With unequal weights compare normalised service using the largest per-dispatch virtual increment plus rounding. A proportional-share result alone is insufficient if an eligible group waits unboundedly. Record the longest eligible wait too.

## 4. SCH2 — CPU budgets

Express time in monotonic nanoseconds at the policy boundary. Preserve raw hardware ticks internally where practical and carry conversion remainder across charges. Reject malformed periods, zero weights, overflowing products, unrepresentable durations and incompatible reservations before changing policy.

| Control | Semantics |
|---|---|
| Weight | Relative share of contested ordinary service. Spare service goes to eligible peers. |
| Quota Q per period P | Upper rate for the whole account, aggregated over CPUs. A quota of 50 ms per 100 ms means half of one CPU. Two CPUs running its workers simultaneously can consume that allowance in 25 ms. |
| Burst B | Bounded additional credit earned from earlier unused allowance. Default zero. No automatic bonus on launch, wake or restart. |
| Reservation | Admitted recurring service with a deadline and an overload policy. Available only after SCH7. A cap by itself guarantees no minimum share. |

### Refill and enforcement

Periods are anchored to the account epoch. Begin with Q credit. At each crossed boundary add Q up to Q + B, preserving negative debt. Use bounded arithmetic for missed periods. Split a long charge at period boundaries in the reference model and require the fast implementation to produce equivalent balances without iterating over every missed tick. Never refill from a client's wall clock.

Settle at dispatch, tick, block, exit, snapshot, service-context change and policy update using a single last-charged timestamp. Charge actual elapsed CPU time including a late interrupt. A snapshot cannot restart the quantum. When remaining credit becomes nonpositive, throttle at the next safe point and carry the overrun forward. If all ready accounts are throttled, enter idle with the earliest replenishment armed.

**Example.** With Q = 20 ms, P = 100 ms and B = 5 ms, a newly launched account starts with 20 ms. Spending 12 ms leaves 8 ms. The next refill yields 25 ms. If a delayed safe point lets the account spend 27 ms, record 2 ms of debt. The next refill gives 18 ms. A restart between those events changes none of these numbers.

A periodic timer cannot promise a precise stop at an arbitrary nanosecond. Report the configured allowance, overrun and maximum time to a safe point. Derive the tested overshoot bound from timer granularity plus measured interrupt-disabled and non-preemptible intervals. Treat repeated violations as a release blocker. Where a budget is shorter than enforceable granularity, refuse that profile or explicitly coarsen it before admission. No silent promise of hard real time.

### Time conservation

Keep the existing execution view. Time spent in a syscall on behalf of its running task remains part of its execution. Initially retain the current treatment of interrupt time inside the enclosing interval and disclose it in reports. Measure interrupt duration separately as an overlapping diagnostic. If later charged to a kernel account, subtract it first from the original payer.

For each CPU, elapsed time since accounting began equals live plus retired execution, idle and unattributed gaps. Account for migration without duplicating a partial slice. Billable execution equals direct charges plus delegated work plus explicitly system-paid work. Run these checks at quiescent checkpoints. A client charge for a server's 2 ms replaces the server's charge for those 2 ms. The server's execution total still rises by 2 ms.

## 5. SCH3 — interactive work

Treat interactivity as short-lived urgency attached to an event. Input delivery, a compositor frame and a blocked editor waiting for a reply are candidates. A window being open, a task yielding repeatedly or an app declaring itself foreground is insufficient.

| Class | Admission and limits |
|---|---|
| Recovery | Kernel or supervisor-approved cleanup and minimal restart work. Small dedicated allowance with no general client execution. |
| Deadline | Admitted periodic work only after SCH7. No self-declared real-time priority. |
| Interactive | Trusted input, presentation or reply dependency with a short expiry. Charged against normal entitlement and a bounded urgency allowance. |
| Normal | Default weighted application and service work. |
| Background | Lower positive weight and the same progress guarantee when eligible. |
| Idle | Optional maintenance only while no higher class is eligible. The kernel idle thread remains separate and halts when there is no work. |

A trusted producer attaches an event sequence, destination instance and expiry. The kernel validates origin, coalesces duplicates and promotes only the thread consuming the event. Preserve the earliest ready time. Do not wake an entire process or allow the application to mint tokens. Expire unused urgency after service, cancellation, focus loss where applicable, or timeout.

**Initial experiment.** Allow up to one measured tick of preferential service per accepted event, coalesced per group. Cap the combined preferential path at two ticks per ten-tick window and recovery at one per ten in the single-core test profile. Use the same debt rules as ordinary quotas. When urgency runs out, work returns to fair selection. If no other work is eligible, ordinary eligible work may still run. These settings limit priority, never increase a client's hard allowance. Revisit them against the baseline before release.

Process a new urgent wake at the next safe rescheduling point. Interrupt handlers record readiness and request rescheduling. Never switch with a borrowed scheduler table, kernel lock, unfinished user copy or partially updated wait registration. Measure the longest delay to that point. Keep long maintenance and service operations interruptible in bounded units.

Measure event receipt, enqueue, first dispatch, reply, presentation submission and display completion separately. Without a display completion signal report input-to-submit only. A fast wake followed by a long disk wait should be visible as such.

## 6. SCH4 — priority inheritance and service accounting

A synchronous save may wait for the storage service, which in turn needs a block completion. A busy compiler should not keep the service from finishing the editor's urgent request. Support **bounded priority inheritance** across explicit blocking dependencies. Treat borrowing urgency and transferring a CPU charge as separate decisions.

### First implementation path

1. Start with a synchronous [service port](../kernel/src/service/port.rs) request. Use kernel-attested caller identity, request generation, target service incarnation and a single blocked waiter. Preserve existing capability checks. Validate the storage and block path separately where it uses queues rather than ports.
2. Create a bounded wait edge. Carry urgency only for the operation the client awaits. Require the server to enter the matching operation before spending client credit. Never lend urgency to unrelated work queued on the same server.
3. Reserve a limited execution allowance from the originating payer and its ancestors. Track remaining credit on that one operation. The client and downstream delegates cannot spend the reserved portion concurrently. Bound each grant to the current budget period. Revalidate and renew across a refill if still live.
4. For a dependency chain, pass the remaining allowance and earliest expiry forward. Never multiply credit at each hop. Start with a maximum depth of four. Detect cycles by visited operation identities. Reject a new cyclic blocking edge through a defined error path. On depth or capacity exhaustion decline inheritance and surface the reason. A call that cannot safely proceed must fail before parking.
5. Switch accounting context at request entry and exit. Record actual time once against the origin. Advance the corresponding fair account and the executing thread's local service. A forwarded charge replaces direct service billing. A service-wide safety limit can still constrain execution as a separate admission check.
6. On reply, timeout, cancellation, revocation, client death or server restart, invalidate the edge and settle exactly once. Return unused reserved credit only within its valid period. Never revive expired spending rights. Recompute inherited urgency from remaining live waiters. Discard late replies.

**Server selection.** A ready operation with a valid delegated allowance competes as a candidate of its payer. Select the operation before dispatching the server. A service running a batch with several clients must split at accountable boundaries or run under its own bounded service account. Clients cannot pick arbitrary payers. Charge asynchronous shared maintenance to a documented service pool with per-client submission limits.

**Exhaustion while blocked.** No grant may bypass an exhausted client cap. Delay deferrable work until replenishment or return the protocol's existing retry or timeout outcome. A service may use bounded cleanup credit to release a lock, end a transaction safely or report a failure. It cannot finish unlimited client work on recovery credit. For owner-tracked sleeping locks, apply the same edge rules when those locks are introduced. Never block or donate through interrupt-disabled spin sections.

**Example trace.** An editor spends 1 ms preparing a save. Storage spends 2 ms on that editor's operation and a downstream service spends 1 ms. The editor's account pays 4 ms. Execution totals rise by 1, 2 and 1 ms respectively. A subsequent 30 ms wait for the device adds blocked time, with no CPU charge for sleeping. The kernel and service expose only the dependency details that the observer is authorised to see.

## 7. SCH5 — overload, starvation and failure

Maintain an explicit distinction between an eligible task waiting to run, a throttled account, a waiter blocked on a dependency, and a thread that runs without making application-level progress. Only the first is direct evidence of scheduler delay. A CPU-bound renderer can be healthy at full utilisation.

- Measure the longest eligible wait per class and account. Bound exceptional service. If ordinary work is waiting, suppress expired boosts and return to fair selection once the exceptional allowance is spent. Preserve virtual debt when a group blocks.
- Queue a bounded diagnostic when an eligible wait exceeds the model envelope for the active profile. Include current eligibility, delay reason, observed non-preemptible duration and oldest pending dependency. Keep tracing off the decision path.
- Reserve preallocated descriptors and execution capacity for wake processing, essential retirement, pressure notification and critical restart steps. Recovery is runnable only for approved work. It cannot be requested by a normal manifest. Count its consumption even when other queues are empty.
- [SlateMM #779](SLATEMM.md#52-pressure-controller) adds and owns the return and pre-halt maintenance hook. Keep immediate exit teardown synchronous. SCH5 tests dispatch coverage, idle re-arm, tick cost and lost wakes. Account kernel maintenance separately. No reclaimer thread or extra slot. The first-release test works without notifications. If #802 approves #780, also dispatch existing app work-set waiters and the storage SERVICE_NEXT waiter. Never call a service while selecting work.
- On repeated faults, the supervisor backs off restarts while accounting retains prior expenditure. If recovery capacity is exhausted, stop new optional admissions and surface a degraded state. Do not spin, give arbitrary clients unlimited priority or treat a deadline miss as permission to discard unsaved data.
- If every ordinary group is throttled and no recovery is ready, idle. Include budget refills, wait deadlines, device timeouts and essential service timers when determining the next wake. Recheck readiness immediately before sleeping to avoid a lost wakeup.

## 8. SCH6 — multicore ownership

[SlateMM MM5, #784](https://github.com/DotNetGeek1/clean-slate/issues/784) and SCH6 are a joint enablement gate. Develop CPU-local state, queue models and controlled secondary-CPU tests while ordinary applications remain single-core. Enable parallel user execution only after both teams' invalidation, user-copy, shared-state and migration tests pass. Follow the existing [M2 direction](ARCHITECTURE.md#m2-interrupt-and-scheduling-direction).

1. Give each CPU a current thread, idle context, clock sample, interrupt and scheduler stacks, local timer, run queue and reschedule flag. Validate monotonic accounting across CPUs before allowing migration. Use local elapsed deltas rather than subtracting unrelated raw TSC samples.
2. Claim a runnable thread with one atomic ownership transition. Transfer through a generation-tagged handoff. Complete outgoing accounting, FPU save and address-space departure before publication to the destination. A remote wake adds readiness once, then sends an inter-processor notification where needed. Never run a migrating thread on both cores.
3. Take multiple run-queue locks in ascending CPU order. Never wait for a remote acknowledgement, enter the VM fault path or invoke a service under a queue lock. Reserve group credit outside queue locks, recheck generation and eligibility at commit, and release unused reservations on abort. Document lock ordering against the MM5 account and mapping rules.
4. Keep group spending global. A CPU may use a bounded pre-reserved slice of group credit. Outstanding slices count against the common limit. Charge actual use and return unused credit once. Bound overshoot by the sum of active CPUs' safe-point delays. Local run queues may not create a full quota per CPU.
5. Prefer the last compatible CPU, then a lightly loaded permitted CPU. Idle CPUs can steal eligible work. Bound steals per interval and avoid migrating for a negligible load difference. Treat hard affinity as a constraint and cache locality as a preference. Reject empty affinity sets. A pinned task cannot strand its final CPU during an offline transition.
6. Test two and four CPUs under opposing migrations, concurrent wake and exit, stale notifications, CPU-local clock skew, migration during budget exhaustion and delayed translation invalidation. Require one execution owner, nonnegative elapsed charges, conserved aggregate CPU time and no reuse before MM5 acknowledgement.

Defer topology-specific SMT, performance-core selection, NUMA and CPU hotplug policy until hardware measurements justify them. Initially account in CPU time, without claiming identical work per nanosecond across heterogeneous cores.

## 9. SCH7 and SCH8 — later policies

### SCH7 · Soft deadlines

Start with a partitioned, periodic server on one approved CPU. Require a declared execution budget C, period T and relative deadline equal to T. Validate 0 < C ≤ T, clock granularity, affinity, parent capacity and authority. Reserve at admission and reject changes atomically if the full set would no longer fit. No automatic real-time promotion.

Choose the earliest absolute deadline among eligible admitted servers after bounded recovery. Keep a positive ordinary-work floor. Require the sum of C/T on the CPU plus recovery allowance, interrupt and dispatch margin and the ordinary floor to fit within capacity. Also check short periods against observed maximum blocking and timer delay. Utilisation alone cannot prove deadline feasibility. Leave admission disabled for profiles without measurements.

Throttle on budget exhaustion until the next release. Record late starts, missed completions and excess runtime separately. Do not accumulate unlimited catch-up work. Coalesce obsolete display frames or notify the audio service of an underrun according to its contract. Keep safe fallback behaviour when admission fails. Re-run fairness and recovery workloads with admitted synthetic periodic jobs before allowing an actual client.

### SCH8 · Power-aware scheduling

Start with tickless idle only. Program the earliest hard wake among wait deadlines, device timeouts, budget replenishment, admitted releases and pending maintenance that must run. Coalesce only explicitly slack-tolerant timers inside their allowed interval. Recheck ready state after programming. On early interrupt or cancelled timer, recompute from absolute monotonic time.

Eliminate reliance on periodic callback counts before suppressing ticks. Reconcile elapsed time once on wake and expire due events in the defined order. If timer programming, calibration or wake delivery cannot be trusted, revert to periodic mode. Compare interrupts per idle second and wake latency against the same build profile. Measure energy on physical hardware before claiming battery savings. Frequency, thermal and battery integration require separate platform support.

## 10. SCH0 — observation and baseline

Add test-only counters first. Coordinate snapshots and cost categories with [SlateMM #769](https://github.com/DotNetGeek1/clean-slate/issues/769) and the observer work in [#782](https://github.com/DotNetGeek1/clean-slate/issues/782). Neither issue blocks baseline scheduler measurements. Never silently widen an existing wire record.

| Measurement | Definition |
|---|---|
| Execution and billed CPU | Physical execution by thread and process, plus a separate payer view split into direct, delegated and system-funded time |
| Ready delay | Time eligible but waiting for dispatch. Accumulate separately from the time ready but quota-limited. |
| Wake latency | First accepted wake to first actual dispatch. Also report its throttled component. Coalesced events do not reset the start. |
| Blocked time | Time waiting on a port, input, device, timeout or other dependency, with an authorised reason code |
| Scheduler cost | Time in selection, accounting and handoff, with measurement overhead calibrated. Count decisions separately from actual switches. |
| Control activity | Preemptions, voluntary yields, migrations, boosts, donations, refusals, replenishments, overrun, deadline misses and maximum interrupt-disabled time |
| End-to-end latency | Accepted input to application response, submit and visible completion where observable. Correlate by a bounded event sequence. |

Maintain bounded histograms and an optional fixed ring with overflow counters. No per-switch allocation or serial output. A truncated trace cannot certify that an event never occurred. Reproduce a failing timeline with seed, clock source, measured period, guest memory, CPU count, emulator or machine profile, build revision and policy parameters.

For public monitoring, propose a versioned operation following RESOURCES. SELF sees its own account and redacted dependency classes. SYSTEM requires existing observation authority. No raw addresses, capability values, key content or unauthorised peer identities. Use sequence-stamped snapshots, detect truncation and retire records consistently. A monitor reading rapidly cannot alter selection order or trigger refills.

## 11. SCH9 — acceptance

### Reference model and regression suite

Run deterministic host traces with an injectable clock before running QEMU. Feed identical events to the reference and candidate policies. Compare eligibility, balances, selections, waiter outcomes, failed admission and retirement at every step. Model ties explicitly. Include clock rounding, long stalls, timestamp saturation, full tables, generation exhaustion, slot reuse, cancellation at each handoff and repeated snapshot reads.

Require test-only negative controls. Deliberately duplicate a charge, lose a wake, reset a budget on restart and assign a runnable thread twice in the model. Each relevant assertion must fail with its mutation and pass when restored. Keep these controls out of release images.

Existing regression commands use `cargo xtask` with the following names.

| Coverage | Existing lanes |
|---|---|
| Boot, preemption, time and resources | `test-m2`, `test-m3-resources`, `test-m10-clock` |
| Waits, service paths and shared data | `test-m9-block-wake`, `test-m9-linux-runtime`, `test-m10-port`, `test-m10-shared-buffer` |
| System behaviour | `test-system`, `test-system-monitor`, `test-system-isolation`, `test-system-desktop`, `test-system-documents` |

### Proposed lanes

These names are planned additions to [xtask](../xtask/src/main.rs). They are not current commands.

| Lane | Scenario and evidence |
|---|---|
| `test-sched-accounting` | Snapshot during a slice, block, wake, yield, exit, reap and reuse a slot. Conserve every measured tick. Verify a polling monitor has no effect on the synthetic trace. |
| `test-sched-fairness` | Compare 10/1/1 workers and 1/1/1 workers with equal and unequal weights. Include repeated sleep, fork and exit. In a steady synthetic run of at least 10,000 dispatches check the section 3 bound and positive background progress. |
| `test-sched-budget` | Reproduce the 20/100/5 example, cross multiple periods, exhaust parent and child separately and restart the child. All-throttled idle must wake at replenishment without spinning. |
| `test-sched-interactive` | Mix trusted input with CPU saturation, duplicate events and an untrusted urgency request. Check boost expiry, bounded preference and background progress. Record all stages of the latency distribution. |
| `test-sched-ipc` | Reproduce editor, competing worker, storage and downstream dependency. Compare inheritance on and off. Check the 4 ms charge example, depth and cycle handling, reply versus timeout, cancellation, client death and service restart. |
| `test-sched-recovery` | Combine a stalled service, denied allocation, full telemetry ring and restart loop. Confirm bounded recovery, no unrelated termination and no silent loss of pending wake events. |
| `test-system-scheduler` | Exercise the desktop workload below on the ordinary image. Use a separately identified test-hook build for deterministic failure injection. |
| `test-sched-smp` | Repeat adversarial ownership, accounting and MM5 invalidation cases on two and four CPUs. |
| `test-sched-deadline` | Admit feasible synthetic periodic jobs, reject excess admission and verify misses, fallback and the ordinary-work floor under overload. |
| `test-sched-idle` | Race sleep entry with remote wake, device timeout, cancellation and quota refill. Compare wake counts and delay with periodic mode and exercise fallback. |

### Integrated desktop workload

1. Boot the native desktop on a disposable disk with the SCH0 reference settings. Warm caches and record a quiet typing and save trace. Capture a second trace with round-robin under load.
2. Launch an authorised worker group within available slots. Increase worker count while a separate background group makes measurable progress. Use the host model for the full 10/1/1 case if desktop services occupy the remaining slots. Do not silently raise the task cap.
3. Type a known edit in Documents, trigger a save and track input, eligibility, IPC dependency, completion and presentation. Exhaust the competing group's budget and restart it within the period. Keep a control run without a restart.
4. In the fault-injection run, delay a reply, cancel a request and stop a worker with outstanding work. Verify the original terminal result, loss of inherited urgency and cleanup. Exercise a pressure event alongside [SlateMM #783](https://github.com/DotNetGeek1/clean-slate/issues/783) when available. Keep an independent synthetic pressure source for scheduler CI.
5. Run 100 edit and contention cycles in integration and 1,000 in an extended run. Require no duplicate execution, lost accepted wake, leaked charge context, unexplained accounting gap or budget reset. Confirm background progress, collect tails and reboot to compare the last acknowledged file contents.

### What counts as a pass

**Correctness gates** apply immediately. Use synthetic time for exact accounting and fairness bounds. In QEMU require completion within a declared watchdog, conservation, no duplicate dispatch, bounded quotas, forward progress and intact saved data. Publish watchdog settings, load, warm-up, sample count, median, p95, p99 and maximum. Hold the environment constant when comparing policies.

**Performance hypotheses** for a specified physical desktop are interactive wake p95 below 2 ms and p99 below 5 ms, input-to-visible p95 below 33 ms at 60 Hz and scheduler overhead below 1% of measured CPU time on the reference load. Frame intervals at 60 and 120 Hz are about 16.67 and 8.33 ms. Count missed frames separately. Do not claim these figures from emulation, substitute submit time for visibility or call them measured results.

SCH0 must record a repeatable comparison profile and noise range. Before replacing round-robin, freeze regression thresholds for throughput, tail latency, resource overhead and progress from those measurements. Record the decision in the epic. A throughput win cannot offset a correctness failure.

## 12. Implementation order and rollback

| Slice | Depends on | Deliverable and exit evidence |
|---|---|---|
| SCH0 | Existing scheduler | Clock-driven model, accounting trace and round-robin baseline. Start alongside MM0. |
| SCH1 | SCH0 and #789 | Weighted selection using the shared application key across all dispatch paths. Demonstrate group fairness and unused-capacity sharing. |
| SCH2 | SCH1 | Enforce quotas, bursts, debt and group lifetime. Prove restart resistance and replenishment from idle. |
| SCH3 | SCH2 | Trusted event urgency, safe preemption and measured interactive latency. Reject untrusted priority. |
| SCH4 | SCH2 and SCH3 | Bounded wait edges and IPC billing. Verify cancellation, teardown, chain limits and the storage path. |
| SCH5 | SCH3 and SCH4 | Progress checks, overload behaviour and bounded recovery. Exercise stalled peers and repeated faults. |
| SCH9a | SCH0–SCH5 | Single-core comparison, regression suite and desktop acceptance. This is the first release decision. |
| SCH6 | SCH9a for rollout, joint enablement with MM5 | Per-CPU execution and safe migration. Host modelling and secondary-CPU bring-up may start earlier. |
| SCH7 | SCH6 for the initial partitioned implementation | Admit periodic work with measured margins. Demonstrate refusal and ordinary progress under excess demand. |
| SCH8 | SCH6 and all enabled timer contracts | Tickless idle and fallback. Integrate SCH7 deadlines when enabled. |
| SCH9b | Each optional feature before enabling it | Rerun applicable single-core gates, the feature-specific lanes and combined workloads with the production configuration. |

Land counters first. Run the candidate selector without affecting dispatch to validate eligibility and trace discrepancies. Compare policies on replayed inputs and separate boots because changing the winner changes future events. Keep a build-time reference mode. On regression, rebuild and reboot with the previous supported policy. Do not switch live queue implementations or silently discard active budget guarantees. Leave new policy-dependent features disabled in the reference profile.

**First patch.** Instrument the existing charge and switch paths, attach ready timestamps at the wait-to-ready transition and add a deterministic host trace with two application accounts, one blocked waiter, an idle interval and a slot reused after exit. Show that interleaved resource snapshots do not change CPU totals or the next winner. Leave policy selection unchanged.
