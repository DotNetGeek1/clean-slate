# Resource ownership in Clean-Slate

**Proposed architecture · 31 December 2026 · baseline `345ecce2`**

Every resource has one accountable owner, a bounded cost and a release path that works even when its client never runs again. Every access requires current authority over the exact operation and extent. A dead client cannot leave an unbounded bill for a live service.

[SlateMM](SLATEMM.md) applies this contract to memory. [Architecture](ARCHITECTURE.md) defines the kernel boundary. [Security and privacy](SECURITY-PRIVACY.md) describes the current capability model. The requirements below are proposed. Existing behaviour is identified explicitly.

## 1. The design decision

Keep the authoritative record where the resource lives. The kernel controls pages, capabilities, process identity and cross-domain transfers. Services own protocol state, file transactions and application-level objects. The supervisor sets policy within kernel-enforced limits. The monitor reads snapshots. None of the three userspace roles must be alive for the kernel to release a private page.

Use common identity, accounting and teardown rules across those records. A second global object registry would create two sources of truth and a new allocation dependency during failure. A periodic garbage collector could neither determine whether a device was finished nor decide whether a file should survive its creator. Explicit lifetimes cover both cases.

### The questions every resource must answer

| Question | Required answer |
|---|---|
| What is it? | Class, authoritative table or service, slot or key and incarnation. Reusing a slot invalidates every old reference. |
| Who owns it? | One lifetime owner, chosen at creation. Examples include a process instance, kernel subsystem, service session or durable SlateFS dataset. |
| Who pays? | One account per cost, quantity, unit, hard limit and parent account. The owner is the default payer. Sponsorship requires explicit authority and a limit. |
| Who may use it? | Current holder and capability, operations, byte or object range, delegation ceiling and validity interval where relevant. An ID alone grants nothing. |
| What keeps it alive? | Mappings, queued operations, transfers, pins and other dependencies, each attributable to a holder and release event. |
| How does it end? | Revocation action, cancellation point, final release conditions, timeout policy, restart behaviour and counters that prove completion. |

These are logical fields. An inline handle can derive its owner from its containing table. A kernel page allocator need not store a full resource record for every byte or Rust object.

## 2. Identities and authority

[Process IDs](../kernel/src/process/id_allocator.rs) already increase without reuse within a boot. Keep that guarantee. Use the kernel's live process identity for a holder and bind service requests to the service instance generation. Use a separate address-space incarnation for deferred work that might cross an image replacement. Bind persistent diagnostic references to a boot identity. Never persist a live handle as durable authority.

- Group ordinary descendants under the [shared application account](#shared-application-account). A new instance gets fresh handles.
- A resource key includes the owning service incarnation when its table lives in userspace. Advance the generation before slot reuse. Retire a slot on generation exhaustion. Reject a late completion before looking up any destination memory.
- **Borrow** grants limited use for an operation. **Delegate** gives a revocable subset of the parent's rights and any range supported by that class. Neither changes the owner or payer. A child cannot extend a deadline or regain a removed right. Shared-buffer MAP grants only whole-buffer access.
- **Move** requires explicit transfer support from that resource class. Validate both endpoints, reserve destination capacity, then publish the new ownership and remove the old authority as one transition. Failure leaves the sender intact. Initially forbid moves of mapped, pinned or in-flight buffers. Passing a capability over a port is not an ownership move.
- On fork, charge the child for its private state and admit only explicitly inheritable handles. On exec, invalidate old address-space work before replacing mappings. Keep only the rights that the personality and launch policy permit. On restart, reissue grants through the existing launch path.

## 3. Accounting and admission

### Shared application account

[Issue #789](https://github.com/DotNetGeek1/clean-slate/issues/789) owns this new kernel primitive for [SlateMM #767](https://github.com/DotNetGeek1/clean-slate/issues/767) and [SlateSched #787](https://github.com/DotNetGeek1/clean-slate/issues/787). Existing caller and service identities do not yet constitute a shared spending account. The kernel maps a trusted launch identity to one bounded, boot-local slot and generation, parent account and policy ceiling. Ordinary children inherit the key, including across fork and exec. Only an authorised launch transaction may change it. A PID, executable name or payload cannot select the payer.

Use distinct tags for the boot root, each authorised [service row](../kernel/src/service/control.rs) keyed by `ServiceSpec.id`, and each approved installed package. Ordinary child launches inherit the sponsor. A successful [check_install](../kernel/src/service/package_launch.rs) followed by the [current caller grant and spawn checks](../kernel/src/service/native_spawn.rs) independently authorises a package account. Reserve it before child publication. Keep `child_app_for` for attribution only. Failure rolls back reservations and never falls back to billing the shell.

**Parent and ceilings (#789, #775).** Each approved package account is a direct child of the system root, a sibling of its launcher. Check the package and system ceilings on every admission. The shell pays for its own launch work only. A package cannot borrow shell headroom or consume essential-service reserves.

**InstalledAppPolicy** is a proposed kernel record. #789 defines the fields and account lookup using test values. #769 measures the supported workload profiles. #775 derives, publishes and enforces the production values from those measurements. Check in a table per supported boot profile with the workload, build, peak, explicit margin, final limit and rationale for each resource. For pages, handles and tasks use the largest simultaneous per-package demand across the traces plus the documented margin. Include reservations and retained charges without double counting. Require each profile to fit its system ceiling or reject that profile. Never silently clip the limit. Use [SlateSched](SCHEDULER.md) normal CPU weight with no reservation by default. Enforce one record across all instances and descendants. Refuse missing limits when enforcement is enabled.

**Required admission fixture.** Measure launch, draw, handoff, redraw and drain with two concurrent full-screen 1280 × 800 buffers at a 5,120-byte stride. Each needs 4,096,000 bytes (1,000 pages). Admit both together under InstalledAppPolicy with adequate system headroom. Count 2,000 pages of shared backing once, plus the simultaneous image, private heap and stack, page tables, mapping metadata, handles and task costs. Count compositor mapping overhead separately. Retain [shared-buffer limits](../native-abi/src/shared_buffer.rs). The 256-page heap cap applies only to the instance heap.

[Syscall 30](../kernel/src/service/package_launch.rs) currently rejects windowed packages. Use a bundled window for the #769 trace and replay its charges under a test package account in #775. Keep the real console-package launch and window refusal tests. Check exact limits and one-unit excess separately with other resources available. The fixture confers no launch or display authority.

Apply [package launch checks](../kernel/src/service/package_launch.rs) separately to each instance. Respect the checked plan's requested heap and stack pages within the kernel maxima of 256 and 16 pages respectively. Version 2 also requires the install record's approved bounds. Version 1 remains subject to the kernel maxima. Reject oversized requests before publication. Neither record replaces InstalledAppPolicy. Exhaust shell data-page credit while retaining launch overhead and grant authority. Verify independent package admission. Then exhaust package credit while the shell retains headroom. Finally exhaust the root with both below their own caps.

Use the approved plan's name folded by [same_app_name](../native-abi/src/apps.rs) (ASCII case-insensitive) in the system install namespace. Compare the full bounded name. Store the validated program number as a binding check. A caller string, program number alone, version, digest or launcher row cannot grant fresh credit. Reuse the account across repeated launches, updates and restarts, including case variants. Refuse conflicting name/number rebinding while an old instance, reservation or debt remains. Check for conflicts in both directions. After drain advance the slot generation before reuse.

Launch two installed apps through the same shell, repeat one through another authorised launcher and crash it with outstanding work. Require three distinct payers for shell and the two packages. Its children, CPU debt and retained memory stay with the affected package. Neither sibling nor shell loses its own allowance. Enforce the system ceiling on all three.

Start with 48 preallocated records, sized for 24 live process identities and 24 retained accounts. Reserve essential keys at boot within this bound. Store a slot and generation on each instance. Look up an existing key before allocating, including during restart. Test 48 occupied records, refusal of a 49th distinct key, inherited launch with the table full and stale handles after reuse. Report static bytes and high water. Never evict debt to admit a launch.

Keep live instances, outstanding reservations, retirement charges and CPU debt attached to that key. On restart bind the replacement instance to the same account. Reuse a slot only after all holders and pending work drain, retirement charges reach zero and CPU debt expires. Advance the generation or retire the slot on exhaustion. #775 enforces memory admission and SCH1 attaches scheduling policy to the same record. Neither creates a second identity table.

### Admission

Enforce limits at the instance, application and system levels. Charge services for their fixed working set. Charge work caused by a client to a bounded per-client allowance inside the service as well as its service-wide limit. A service can use a kernel-authenticated caller identity to enforce this locally. It cannot debit arbitrary client accounts by sending a message.

1. Validate identity, operation, bounds and cost with checked arithmetic. Include metadata, queue space and any completion record. Check both the requested and rounded sizes.
2. Reserve all affected limits before publishing work. For each limit, require `committed + reserved + request <= hard_limit`. Reject arithmetic overflow. Acquire accounts in stable order. Never block waiting for another service while holding a kernel lock.
3. Prepare backing and register cleanup. Recheck liveness at publication under the same synchronisation that closes admission. Convert reservations to committed charges once. If any step fails, undo in reverse order. An unpublished handle can never be used.
4. Bound pending transfers and reservations by count, cost and deadline. Cancellation and completion compete for one terminal transition. The winner refunds once. A duplicate completion cannot change a counter.
5. Keep outstanding retirement charges against the original account until actual release, even after process removal. Retain a bounded account record with the old incarnation. A restart cannot reset that debt. Exhausting retirement slots blocks new admission before it blocks cleanup.

### Essential service replacement

Account limits and physical reserves are separate. During boot admission, before the service becomes ready, reserve a bounded replacement allowance per approved essential service (initial candidates are storage and the compositor). Size it from the worst incremental startup cost through readiness in #769's cold and synthetic-overlap runs for one minimum service instance including metadata, handles and account slots. Reserve that capacity at the parent and system levels as well as the corresponding physical floor. Keep it unavailable to ordinary growth. Refuse the profile if it cannot be guaranteed. For #798 measure cache-disabled SlateFS and v4 separately. Admit the v4 increment after detection and before readiness. Keep that protection across v4 restarts. Never reserve the optional SlateFS cache as minimum startup memory.

When retained debt prevents a normal restart, the supervisor may sponsor **one** replacement incarnation against that allowance under the existing [bounded restart policy](../supervisor/src/restart_policy.rs). Charge the old debt to the old incarnation in the same account until proven release. Record only the replacement's excess above ordinary headroom against the reserved allowance. Never count either cost twice. Do not increase CPU credit, clear quarantine or reset the attempt counter. Transfer live replacement costs back to ordinary capacity as debt drains. Release the allowance only when fully repaid or safely torn down. A second outstanding replacement, exhausted attempts or insufficient reserves results in degraded operation, visible diagnostics and refusal of optional work. Never recycle uncertain frames to fund a restart.

### Worked example

An editor allocates a 6,000-byte preview. The editor pays for two 4 KiB backing frames. A viewer maps it read-only. Each process pays for its own mapping records and page tables. An outstanding object I/O pin consumes a pin allowance. The monitor reports 8 KiB of shared physical backing once, even though both processes can show 8 KiB mapped. The pin does not add another 8 KiB of RAM. If the editor dies, its account continues to pay until old access has stopped and the pin has drained.

Use separate units for live stocks (pages, handles), throughput (bytes per interval, CPU time) and historical counters (failures, peak usage). Closing a socket returns the slot, never the bandwidth already used. A parent's total includes its children. Never add that total to the children again.

[SlateSched](SCHEDULER.md) applies these rules to CPU time. The executing thread and the account paying for a synchronous service operation can differ. Record both views, bill each interval once and retain outstanding debt across restarts. See [service accounting](SCHEDULER.md#6-sch4--priority-inheritance-and-service-accounting) for the release rules on reply, timeout and peer death.

## 4. Revocation, failure and retirement

| State | Allowed actions | Exit condition |
|---|---|---|
| Reserved | Prepare or abort, invisible to clients | Publish once or unwind |
| Live | Authorised use within limits | Close, owner death, expiry or revocation of the owning authority |
| Closing | Deny new use, cancel queued work, detach mappings and invalidate grants | No new or continuing client access to original backing |
| Draining | Finish previously admitted operations, disconnect devices, collect acknowledgements | All dependencies gone and stale translations invalidated |
| Released | Return backing and charges exactly once | Slot may be reused with a fresh generation |
| Quarantined | Isolate uncertain backing, keep it charged, report why | Proved quiescence and normal retirement, or platform recovery |

Revoking one borrowed handle affects that branch. It need not close the object for other valid holders. Closing the owner-bound object affects every branch. Durable resources follow their own lifecycle. A completed revocation guarantees that revoked holders can no longer reach the original bytes. If the operation has only begun, report pending until that guarantee holds. Revocation cannot recall a copy already delivered.

**Process exit.** Mark the instance closing before it can publish more work. Deschedule its threads and establish that none can re-enter. Use the existing [ordered teardown hooks](../kernel/src/process/domain.rs) for normal exit, fault, supervisor stop and registered launch rollback. Preserve queue cleanup and holder notices, port and presenter release before shared-window removal, capability reconciliation before shared teardown, and private address-space destruction last. Release an active kernel stack from a safe continuation. Failed registration unwinds only acquired resources.

**Service exit.** Stop submissions to the old generation. Fail queued callers once, wake waiters and discard stale responses. Rebuild volatile tables under a new generation. Reconcile durable operations by their recorded transaction state. An interrupted response does not prove a transaction failed. Never replay a non-idempotent operation merely because the reply was lost.

**Timeout.** Bound cleanup work per dispatch and resume from a cursor. Preallocate queue capacity for terminal notifications or support reconciliation against authoritative live holders after overflow. A missing acknowledgement triggers escalation to the supervisor. A deadline alone never permits reuse of a pinned frame. Quarantine consumes a capped allowance. Once exhausted, refuse more work from that class and isolate the device or service. Do not wait on userspace in the allocator or exit path.

## 5. Resource inventory and migration

The following is the proposed coverage checklist. A row is complete when its normal, failure and restart paths have measurable release conditions.

| Class and authoritative location | Charge and lifetime | Required release evidence |
|---|---|---|
| Private pages, mappings, table frames — [kernel MM](../kernel/src/mm) | Address space, then application | Unmap or exit leaves no translation, frame or metadata debt |
| Threads, stacks, timers, wait sets — [scheduler](../kernel/src/sched) | Process slots, stack capacity and CPU time | No runnable or sleeping orphan, late timer cannot wake a replacement |
| Handles and derived grants — [capability tables](../kernel/src/capability) | Holder slots and issuer's delegation budget | Revoke descendants and queued transfers, preserve independent grants |
| IPC endpoints, messages and ports — [IPC](../kernel/src/ipc) and [services](../kernel/src/service) | Endpoint owner plus sender's queued bytes, requests and reply credits | Disconnect wakes peers, releases payloads and returns credits once |
| Buffers, surfaces and display pins — [shared buffers](../kernel/src/mm/shared_buffer) | Backing owner, mapper and pin holder | Release object pins once. Drop presenter mappings on exit and retain kernel-owned scanout backing across presenter restart. |
| Open files, saves and caches — [SlateFS](../store/src/slatefs) | Session handles, service cache, durable dataset bytes | Close session and reclaim abandoned temporaries in bounded batches. Committed files survive |
| Sockets, DNS, TLS and listeners — [network service](../service-fixtures/src/network_service.rs) | Client sessions and pending bytes within service caps | Cancel parked requests, reject late replies, account for timed protocol state until expiry |
| Device queues — [devices](../kernel/src/device) | Current kernel driver and descriptor budgets | Settle each completion once. Generic DMA pinning and IOMMU isolation are future driver work. |
| Child processes and background jobs — [supervisor](../supervisor/src) | Application group and explicit job owner | Stop owner-bound work. A detached job needs a new owner, policy and budget before detachment |
| Compatibility descriptors and mappings — [process layer](../kernel/src/process) | Personality handle plus underlying resource, charged once per actual cost | Close inherited references by their semantics. Last close releases underlying state |

No service may keep unbounded objects on the strength of a best-effort death notice. Bound both lookup and cleanup costs. Maintain per-holder indexes where a full scan would grow with unrelated clients.

## 6. Observation and proof

Extend [RESOURCES](../native-abi/src/resources.rs) through opt-in SELF_V2 and SYSTEM_V2 operations (#782). Preserve syscall 28's current layouts, SELF isolation and SYSTEM `OBSERVE` check. A client sees its own use, limits, denials and pending cleanup. An observer sees class totals, owners, peaks, reservations, draining age, quarantine reason and lost-event counts. Omit raw addresses, capability tokens, file contents and network payloads.

For multi-page reports use a snapshot sequence and continuation cursor. Signal truncation or an expired sequence, never silently mix generations. Compare authoritative tables and counters at quiescent checkpoints. Expose bounded diagnostic samples on mismatch. Monitoring failure cannot prevent cleanup.

### First implementation slices

These are coverage labels. Follow the [direct prerequisites](SLATEMM.md#7-delivery-sequence), with no phase-wide barriers.

- **RO1** starts with the #769 census. Record baseline, admission, close and final drain separately.
- **RO2** spans #770 (pin trace), #772 (runtime safety), #804 (drawing) and #775 (admission). Only #775 needs the common account from #789.
- **RO3** separates #777 ports, #793 storage, #794 networking and #781 object and scanout pins. Use the actual owner and terminal event in each test.
- **RO4** separates #782 snapshot ABI, #795 monitor, #796 task lifecycle and #797 grant trees. #791 covers Linux descriptors. #783 runs the [integrated workload](SLATEMM.md#8-acceptance-and-rollout).

A test passes when all transient costs return to baseline after defined drain events, durable changes match the transaction record, and intentionally retained costs have a named payer, reason and bound. Any unexplained difference fails the test. No reliance on application destructors, periodic reboot or a successful final IPC message.
