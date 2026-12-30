# Resource ownership in Clean-Slate

**Proposed architecture · 30 December 2026 · baseline `2c4383dc`**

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

- A stable application identity groups spending across children and restarts. A new instance gets fresh handles. A manifest row, PID supplied in a payload or executable name cannot authenticate a caller.
- A resource key includes the owning service incarnation when its table lives in userspace. Advance the generation before slot reuse. Retire a slot on generation exhaustion. Reject a late completion before looking up any destination memory.
- **Borrow** grants limited use for an operation. **Delegate** gives a revocable subset of the parent's rights and range. Neither changes the owner or payer. A child cannot extend a deadline or regain a removed right.
- **Move** requires explicit transfer support from that resource class. Validate both endpoints, reserve destination capacity, then publish the new ownership and remove the old authority as one transition. Failure leaves the sender intact. Initially forbid moves of mapped, pinned or in-flight buffers. Passing a capability over a port is not an ownership move.
- On fork, charge the child for its private state and admit only explicitly inheritable handles. On exec, invalidate old address-space work before replacing mappings. Keep only the rights that the personality and launch policy permit. On restart, reissue grants through the existing launch path.

## 3. Accounting and admission

Enforce limits at the instance, application and system levels. Charge services for their fixed working set. Charge work caused by a client to a bounded per-client allowance inside the service as well as its service-wide limit. A service can use a kernel-authenticated caller identity to enforce this locally. It cannot debit arbitrary client accounts by sending a message.

1. Validate identity, operation, bounds and cost with checked arithmetic. Include metadata, queue space and any completion record. Check both the requested and rounded sizes.
2. Reserve all affected limits before publishing work. For each limit, require `committed + reserved + request <= hard_limit`. Reject arithmetic overflow. Acquire accounts in stable order. Never block waiting for another service while holding a kernel lock.
3. Prepare backing and register cleanup. Recheck liveness at publication under the same synchronisation that closes admission. Convert reservations to committed charges once. If any step fails, undo in reverse order. An unpublished handle can never be used.
4. Bound pending transfers and reservations by count, cost and deadline. Cancellation and completion compete for one terminal transition. The winner refunds once. A duplicate completion cannot change a counter.
5. Keep outstanding retirement charges against the original account until actual release, even after process removal. Retain a bounded account record with the old incarnation. A restart cannot reset that debt. Exhausting retirement slots blocks new admission before it blocks cleanup.

**Worked example.** An editor allocates a 6,000-byte preview. The editor pays for two 4 KiB backing frames. A viewer maps it read-only. Each process pays for its own mapping records and page tables. A display pin consumes a pin allowance. The monitor reports 8 KiB of shared physical backing once, even though both processes can show 8 KiB mapped. The pin does not add another 8 KiB of RAM. If the editor dies, its account continues to pay until old access has stopped and the pin has drained.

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
| Buffers, surfaces and display pins — [shared buffers](../kernel/src/mm/shared_buffer) | Backing owner, mapper, pin holder | Invalidate old mappings, complete presentation or reset, drop last pin |
| Open files, saves and caches — [SlateFS](../store/src/slatefs) | Session handles, service cache, durable dataset bytes | Close session and reclaim abandoned temporaries in bounded batches. Committed files survive |
| Sockets, DNS, TLS and listeners — [network service](../service-fixtures/src/network_service.rs) | Client sessions and pending bytes within service caps | Cancel parked requests, reject late replies, account for timed protocol state until expiry |
| DMA buffers, queues, interrupts and MMIO — [devices](../kernel/src/device) | Driver or kernel device account plus bounded client pins | Stop submissions, drain or reset, invalidate device translations where supported before reuse |
| Child processes and background jobs — [supervisor](../supervisor/src) | Application group and explicit job owner | Stop owner-bound work. A detached job needs a new owner, policy and budget before detachment |
| Compatibility descriptors and mappings — [process layer](../kernel/src/process) | Personality handle plus underlying resource, charged once per actual cost | Close inherited references by their semantics. Last close releases underlying state |

No service may keep unbounded objects on the strength of a best-effort death notice. Bound both lookup and cleanup costs. Maintain per-holder indexes where a full scan would grow with unrelated clients.

## 6. Observation and proof

Extend [RESOURCES](../native-abi/src/resources.rs) through a negotiated revision or new operation. Preserve syscall 28's current layouts, SELF isolation and SYSTEM `OBSERVE` check. A client sees its own use, limits, denials and pending cleanup. An observer sees class totals, owners, peaks, reservations, draining age, quarantine reason and lost-event counts. Omit raw addresses, capability tokens, file contents and network payloads.

For multi-page reports use a snapshot sequence and continuation cursor. Signal truncation or an expired sequence, never silently mix generations. Compare authoritative tables and counters at quiescent checkpoints. Expose bounded diagnostic samples on mismatch. Monitoring failure cannot prevent cleanup.

### First implementation slices

1. **RO1 — Census.** Extend the existing internal `ResourceSnapshot` and release counts with backing, mapping metadata, pins, pending work and deferred charges. Map every teardown hook to the fields it changes. Start with test-only visibility. Record baseline, admission, close and final drain separately.
2. **RO2 — Ownership pilot.** Apply reservation, generation and retirement rules to shared buffers and one compositor transfer. Inject a failure after each acquisition. Exercise both exit paths and launch rollback. Check the worked example above.
3. **RO3 — Service boundaries.** Add the same lifecycle tests to port traffic, storage sessions and network requests. Kill the client first, then the service first, then both. Deliver the old reply after restart. Verify one terminal result, no wrong recipient and no lost durable commit.
4. **RO4 — System coverage.** Complete the inventory, add observer reporting and restart budgets, and run the integrated [SlateMM acceptance workload](SLATEMM.md#8-acceptance-and-rollout). Gate new resource classes on the questions in section 1 and a forced-exit test.

A test passes when all transient costs return to baseline after defined drain events, durable changes match the transaction record, and intentionally retained costs have a named payer, reason and bound. Any unexplained difference fails the test. No reliance on application destructors, periodic reboot or a successful final IPC message.
