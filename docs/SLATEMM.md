# SlateMM

**Proposed memory architecture · 30 December 2026 · baseline `2c4383dc`**

SlateMM is the kernel and runtime work needed to make memory bounded, attributable and recoverable in Clean-Slate. [Resource ownership](RESOURCE-OWNERSHIP.md) defines the system-wide rules for authority, budgets, retirement and service failure. This proposal adds no syscall, changes no build and sets no new prerequisite for the existing roadmap.

**First release objective.** Run the native desktop under constrained memory, reject invalid buffer operations without changing unrelated bytes, reclaim an application's resources after a fault and continue saving documents. Demonstrate that a sixth large address space can grow when its budget and physical memory permit. Preserve the current native ABI.

## 1. What the system can promise

A caller using the supported safe APIs cannot use a requested offset or length to access bytes beyond the authorised range. An invalid request must fail before any destination write, externally visible transfer or resource publication. A caller can always ask for something invalid. That request must be routine to handle.

There are three different boundaries.

| Boundary | What enforces it | Limit of the guarantee |
|---|---|---|
| Object inside a process | Safe Rust ownership, checked slices, checked layout arithmetic and fallible APIs | The allocator, unsafe implementations and foreign code must uphold their contracts. A panic is a failed robustness test even when Rust prevents the write. |
| Operation across domains | Kernel-authenticated holder, capability, logical extent, access mode and stable lifetime | A page mapping grants access at page granularity. A raw pointer cannot establish a smaller object boundary. |
| Process or device | Page tables, permissions, guarded regions, controlled DMA and fault containment | A CPU guard page cannot detect a write between two objects within one writable page. CPU mappings alone do not constrain a device. |

Assume malformed client messages, arbitrary native instructions, simultaneous exits and completions, unreliable services and exhausted pools. Trust the kernel's mapping and authority checks, the toolchain's language guarantees and platform isolation mechanisms that have actually been enabled. A kernel bug, faulty RAM or unconstrained device can violate those assumptions. Isolate foreign binaries in their own domains. Never promise that an arbitrary C program cannot corrupt its own heap.

**Scope.** MM0-MM4 cover the current single-core native system, its compatibility boundary, shared buffers, fault handling, pressure and reclamation. MM5-MM6 define separate entry gates for multicore and deferred allocation. Disk paging, memory compression, deduplication, huge pages, NUMA and a tracing collector are outside the first release. The first release must work with no writable disk, no network and no supervisor response.

## 2. Baseline and constraints

| Existing implementation | Constraint to address |
|---|---|
| [Frame allocator](../kernel/src/mm/frame_allocator.rs) and [boot memory](../kernel/src/mm/kernel_bootstrap.rs) | 4 KiB pages, usable regions, free-list reuse and debug poisoning. Free-frame bitmap coverage is capacity dependent. Verify supported RAM sizes explicitly. |
| [Limits](../kernel/src/limits.rs) and [address spaces](../kernel/src/mm/address_space.rs) | A small table tracks 512 user pages. Five shared large tables track up to 16,384 pages each. The 64 MiB ceiling includes private image and stack pages. Inline page-table frame tracking is bounded too. |
| [MEMORY](../native-abi/src/memory.rs) and [native mappings](../kernel/src/process/native_mem.rs) | Syscall 23 has a 1 GiB address window, up to 64 runs and a manifest budget capped at 16,384 pages. An address window is not a RAM entitlement. |
| [Runtime heap](../runtime/src/heap.rs) and [storage heap](../store/src/heap.rs) | Native small allocations reuse blocks in 16-page chunks retained until exit. Large allocations unmap on free. Storage uses a separate coalescing allocator. |
| [Shared ABI](../native-abi/src/shared_buffer.rs), [table](../kernel/src/mm/shared_buffer/table.rs) and [window](../kernel/src/mm/shared_buffer/window.rs) | Syscall 16 tracks logical lengths, pages, attachments, pins and generations. Revoked rows can point to a zero page. Dying backing must outlive outstanding uses. |
| [User access](../kernel/src/mm/user_access.rs) and [shared MM](../kernel/src/mm/shared_buffer/mod.rs) | The validated copy window and translation invalidation depend on one CPU and restricted execution. Both must change before concurrent page-table mutation. |
| [Linux fork](../kernel/src/mm/fork_clone.rs) and [Linux mappings](../kernel/src/process/linux_mem.rs) | Eager copy makes fork cost proportional to the parent's mapped private pages. Preserve its semantics until a replacement passes isolation tests. |
| [Process accounting](../kernel/src/process/usage.rs), [exit](../kernel/src/process/domain.rs) and [limits](../kernel/src/limits.rs) | 24 application task slots and 24 process records. User mappings, page tables and stack capacity need separate accounting. Static stacks consume reserved image space even when idle. |

Keep the current scheduler and process limits through the first memory milestone. Increasing them also changes stack storage, wait tables, snapshots and compatibility tables. Treat that as a coordinated scheduler change. Do not raise a constant to mask a failed admission test.

## 3. The buffer contract

### 3.1 One checked range per operation

Clients supply intent. The receiving authority derives the object, generation, logical byte length, permitted subrange and access mode from live records. A request may narrow these values. It can never enlarge them.

1. Decode into fixed-width integers. Reject unknown flags, invalid handles, stale generations and unsupported operations. Authenticate the sender at the IPC or syscall boundary.
2. Check every conversion, addition, multiplication and alignment step, including page rounding, header size, element count, row pitch and total output capacity. Never truncate or saturate an invalid size into a valid one.
3. For an extent of length `L`, accept a relative range only when `offset <= L` and `length <= L - offset`, in that order. Check the parent base plus offset and the resulting end independently. Apply to both source and destination. Validate non-overlap where the copy operation requires it.
4. Validate the complete user page range and direction with the existing user-access gateway. A valid mapping alone establishes no object length. Acquire a stable lifetime for the actual access. A prior query is only information.
5. Copy an untrusted descriptor once into bounded private storage, then validate and use that copy. For externally mutable payloads, copy the bytes before parsing them or enforce exclusive access throughout. Never validate a shared length and read it again to drive the copy.
6. Return a bounded result. Reject malformed operations before side effects. A stream may report short progress only under a contract that explicitly defines the prefix consumed. A completion writes at most the originally authorised capacity, even if a peer reports a larger result.

Zero-length rules belong to each operation. Retain the current refusal for zero-byte MAP and buffer allocation. An operation that allows an empty span may accept one at the end after validating authority, without forming a pointer or calling the non-empty user-copy gateway.

**Acceptance examples for a 6,000-byte buffer**

| Request | Expected result |
|---|---|
| Write 16 bytes at offset 5,984 | Accept with write authority. Byte 5,999 is the last byte changed. |
| Write 17 bytes at offset 5,984 | Reject the entire write, including the first 16 bytes. |
| Read one byte at offset 6,000 | Reject despite the second page being present. |
| Supply the largest unsigned offset and two bytes | Reject before address arithmetic. |
| Write inside the object but beyond a 128-byte grant | Reject against the grant. |
| Submit a surface with stride shorter than the visible row | Reject before rendering, even if the total allocation is large enough. |

For a non-empty rectangular surface, check `width * bytes_per_pixel <= stride` and `(height - 1) * stride + width * bytes_per_pixel <= available_bytes` with checked operations. Check the rectangle origin, format and row bounds separately. Use byte units at the boundary. Test one-row and padded surfaces.

### 3.2 Mapping and aliasing

The last page of the example contains 2,192 bytes outside the logical object. Give all shared pages dedicated, initialised backing. Never pack a second protection domain's object, secrets or allocator metadata into the spare bytes. Treat exposed padding as accessible to a raw mapper. Zero it before changing trust domains and never interpret it as payload.

A byte-range grant cannot be implemented by mapping a page containing forbidden bytes. Use a bounded copy for sub-page grants, or materialise a distinct backing object containing only authorised data and zero padding. Permit direct mapping only when the holder may see every exposed byte and the page permissions are no broader than the grant. Apply the same test to writable mappings. Preserve the existing zero-page orphan behaviour where the ABI requires it.

| Use | Initial interface | Condition for direct access |
|---|---|---|
| Control messages, file requests, network headers | Bounded copy into private storage | No shared Rust reference needed |
| Immutable payload | Read-only lease with explicit completion | All writers excluded for the lease, including DMA |
| Editor or compositor output | Exclusive write phase followed by publish and read phase | No simultaneous readers or writers during mutation. Enforce transitions before acknowledging publication |
| Concurrent or revocable bytes | Checked copy or a reviewed synchronised access protocol | No ordinary Rust slice spanning a change of ownership, mapping or external mutation |

[Runtime buffer access](../runtime/src/buffer.rs) currently exposes `bytes(&mut self)` using a raw mapping. **MM1 review gate.** Document how all safe callers, including alternate syscall providers, establish mapping validity, initialisation, single allocation, length, exclusivity and lifetime. A local mutable borrow alone cannot prove what a peer, another syscall or device will do. If those facts cannot be enforced, replace the safe operation with bounded copies or a non-forgeable exclusive guard. Keep unsafe construction private to the trusted implementation. Do not depend on a destructor running to restore safety.

A lease that permits a Rust reference must prevent conflicting remap, unmap and revocation for its entire borrow. If a client can retain the borrow indefinitely, use copies or terminate and quiesce that client before forcibly withdrawing the mapping. A backing pin alone prevents reuse, not aliasing or loss of the virtual mapping. Review [Rust's mutable slice safety requirements](https://doc.rust-lang.org/std/slice/fn.from_raw_parts_mut.html) at each constructor.

### 3.3 Faults and unsafe boundaries

- Keep page-table mutation, user copies, mapping-to-reference conversion, allocator internals, assembly and device memory access in named modules. Require each unsafe entry point to state bounds, alignment, lifetime, aliasing, synchronisation, failure and caller obligations. Prefer safe decoders and fallible slice access for wire formats.
- Enforce non-executable data, read-only code and no simultaneously writable and executable aliases of the same user backing. Review loader transitions and physical aliases. Retain stack guards and high-water checks. Large stack growth must probe intervening pages or be refused.
- A malformed request produces a recoverable status. An invalid user instruction or protection fault is attributed to the offending instance and follows its teardown policy. A kernel invariant failure must stop unsafe reuse and preserve bounded diagnostics. Never resume through an unverified kernel access.
- Reinitialise backing before exposure to another owner. Debug poisoning, red zones and sampled guard pages help diagnose defects. They do not establish the public bounds guarantee.

### 3.4 Keeping the boundary enforceable

Use Rust's `forbid(unsafe_code)` in new pure protocol and range-checking modules. Keep unavoidable raw operations in small reviewed adapters. In CI, flag new raw slice construction, unchecked indexing, pointer copies and direct user-memory access outside those adapters for review. Track the module, safety argument and test for each exception. Treat this inventory as a review aid. A text scan cannot prove soundness.

For each public decoder and transfer path, exercise generated lengths and operation sequences against a simple byte-array reference model. Require the release and debug builds to agree on every accepted range. Include empty inputs, integer limits, overlapping aliases, short final pages, cancellation and slot reuse. Record failing seeds as regression cases. A valid transfer must change exactly the intended bytes. Rejected transfers must leave bytes, mappings and charges unchanged apart from diagnostics.

Start with the runtime and compositor handoff. Then cover storage request and reply buffers, network frames and descriptors, image loading, compatibility reads and writes, and device completions. Require a review of every path that can invalidate a borrowed mapping, including direct low-level syscalls reachable from safe code. Keep the stable wire ABI while changing an unstable runtime wrapper if that is required for soundness.

## 4. Physical and virtual memory

### 4.1 Frame ownership and bootstrap

Keep 4 KiB frames and eager private allocation initially. Start from verified usable regions. Exclude firmware reservations, the running image, boot structures, page tables, device apertures and allocator metadata. Reject overlapping or overflowing intervals. Release boot memory only after its last consumer has relinquished it.

Bootstrap allocation must work before a runtime heap exists. Carve out bounded metadata and an emergency reserve from known usable frames. Hand the remaining regions to the normal allocator exactly once. The current bitmap threshold is 1,048,576 usable frames (4 GiB). Test synthetic maps immediately below, at and above the threshold, including holes. Account for RAM beyond existing bitmap coverage by region-indexed metadata or explicitly exclude and report it. Never silently drop an ownership check at larger RAM sizes.

Track allocatable frame states as free, reserved for an operation, live, retiring or quarantined. A live backing has one paying account, a class, mapping references and separate pin counts. Shared mappings do not each own the frame. Underflow, duplicate free or reference count overflow is an invariant failure. Keep untrusted requests unable to manufacture frame identities.

At a stable checkpoint, managed frames equal the sum of these disjoint states. A free emergency pool is a subset of free frames withheld from ordinary admission. Permanent boot exclusions are outside managed frames. Report physical residency separately from logical charges, mapped bytes, promised capacity and fixed kernel image cost.

### 4.2 Replace large-table promotion

Replace the five large tracking tables with sparse, page-backed mapping metadata. Preserve the small path until measurements justify changing it. Key records by virtual page number under the address space. Use a bounded-depth index with fixed-size leaf blocks allocated directly from frames. Keep the root small enough to move safely on the kernel stack. Track page-table frames in spill blocks too. No general heap dependency in the bootstrap, fault or release path.

- Charge index nodes, leaf blocks, hardware page tables and data frames separately. Reserve worst-case split and rollback costs before a mutation. Never allocate metadata recursively through the mapping being created.
- Keep virtual regions sorted, non-overlapping and coalesced only when protections, backing and ownership agree. Keep the existing 64-run native ABI limit initially. A partial unmap or protect can require a split. Reserve that entry first.
- Free empty leaves and page tables after invalidation. Iterate populated branches for teardown. Bound work per pass and retain a cursor for deferred release. Measure sparse and dense overhead, including old fixed tables removed from the image.
- First prove more than five large spaces at current limits. Raising the 64 MiB ceiling later requires a separate change covering the native budget, layout, loader, page-table tracking, compatibility ABI, snapshots and admission tests.

### 4.3 Transactional mapping operations

Validate the complete range and reserve data frames, table frames, metadata and budget. Prepare zeroed backing off the visible path. Publish only a fully initialised mapping under exclusive address-space mutation. On failure restore prior permissions, translations, records and accounting. Retire any briefly visible frame through the normal invalidation path.

UNMAP and permission reduction first exclude conflicting access, remove or restrict translations, invalidate cached translations, then release old references. Quiesce user execution during multi-step edits when atomic visibility is required. QUERY observes a committed version. A new image is prepared before replacing the old one. Charge both while they coexist. A failed replacement leaves the old image runnable.

Preserve syscall 23's `EINVAL`, `EEXIST`, `ENOSPC` and `ENOMEM` distinctions. For example, exhausted native region capacity and a lack of physical frames have different remedies. Keep syscall 16's existing status mapping and Linux personality error translations. Extend reporting via [resource snapshots](RESOURCE-OWNERSHIP.md#6-observation-and-proof). No silent change to old layouts.

## 5. Heaps, pressure and recovery

### 5.1 Reclaim what can actually be returned

For the native heap, track live blocks per chunk and size class. Keep free lists local to a chunk or unlink every free block before returning it. Existing chunks can contain more than one class. Never unmap a partially occupied chunk or leave an allocator link in returned memory. Keep allocator bookkeeping outside the retiring span. If UNMAP fails, restore the chunk to a consistent reusable state and retain the charge. Bound the warm spare pool and drain it on pressure.

A process can free an object to its heap without returning any physical pages. Report live allocation bytes, free bytes inside retained chunks, mapped pages and pages actually released separately. Measure fragmentation under alternating sizes and long-lived small objects. Prefer fallible allocation for optional work. Preserve the existing controlled process exit on unhandled runtime exhaustion.

[SlateFS's clean cache](../store/src/slatefs/cache.rs) is an early pressure client. Evict validated clean entries first. Never discard dirty staged data, transaction recovery state or the capacity needed to finish or abort a save. Its [service allocator](../store/src/heap.rs) can reuse freed blocks locally. Only count a global saving when the backing pages are returned to the frame allocator. Keep [orphan cleanup](../store/src/slatefs/orphans.rs) and on-disk free space under [SlateFS rules](SLATEFS-CORE.md). Disk space cannot satisfy a RAM reservation.

### 5.2 Pressure controller

Use available physical capacity after protected reserves and outstanding unbacked commitments. Never subtract a reservation twice if specific frames are already set aside. Track independent scarcity signals for contiguous runs, pins, mapping metadata, region slots and per-account quotas. A single process exceeding a budget cannot trigger eviction of unrelated applications.

At boot calculate a protected floor from measured worst-case concurrent exit, fault, wakeup and essential service recovery requirements. Include metadata and notification slots. Preallocate resources needed to release memory. Ordinary clients cannot consume the floor. If a boot profile cannot support it, refuse that profile with a diagnostic. Expose the chosen values for repeatable tests.

| State | Entry after accounting for the requested operation | Required action |
|---|---|---|
| Normal | Headroom above the low watermark | Allow bounded caching and ordinary admission |
| Low | Headroom at or below low | Coalesce a trim request for participating heaps and clean caches |
| Critical | Headroom at or below critical, or an eligible allocation fails globally | Stop speculative growth, drain ready retirements, request urgent trimming and refuse work that would use the floor |
| Recovery | Headroom above the exit watermark for a full observation interval | Restore optional work gradually and recheck before admitting more |

Require `0 < critical < low < exit` in pages above the floor. Use explicit test overrides. Size production watermarks and the observation interval from recorded workload peaks. Keep pressure transitions monotonic within one evaluation. Never spin waiting for a cache response.

A proposed notification carries an epoch, severity, suggested reclaim target and deadline. Use a preallocated, coalescing event per participant via the existing wait mechanism. Treat replies as hints and remeasure actual frames. Delivery or acknowledgement failure must not stall unrelated clients. Permit one bounded retry of a failed request after actual progress and only outside non-blocking kernel paths.

### 5.3 Out of memory

1. Refuse invalid, over-budget or over-capacity requests locally. Return the reason to the caller. Preserve pre-existing mappings and unrelated work.
2. On global shortage, reclaim safe caches and completed retirements. Avoid blocking IPC from allocation, interrupt, fault or teardown paths. A caller that cannot wait receives an error immediately.
3. Prioritise the minimum resources required for cleanup, diagnostics and recovery. Do not discard a user's unsaved state or an in-flight storage transaction to meet a target.
4. By default, fail new allocations. If a process cannot handle failure, isolate its exit and apply restart backoff. Allow the supervisor to stop an explicitly disposable workload under policy. Record victim, reason, expected pages and actual pages returned. No general automatic victim selection in the first release.
5. If the floor itself fails, stop optional admissions, report the failed invariant and enter controlled recovery. Never free live backing, promise successful writes or loop restarting a failing service.

## 6. Concurrency, devices and future paging

### MM5 — readiness for multiple CPUs

[SlateSched SCH6](SCHEDULER.md#8-sch6--multicore-ownership) and [MM5](https://github.com/DotNetGeek1/clean-slate/issues/784) share an enablement gate. Test migration and invalidation together on secondary CPUs before ordinary processes can run in parallel. A queue handoff cannot release a frame or replace an acknowledgement from a CPU that might still cache the mapping.

Before enabling parallel mutation, replace single-CPU assumptions in user copies, current-address-space lookup, shared windows, frame allocation and global tables. Document the protection mechanism for each shared object. Order account locks by identity, then address spaces by identity, then backing objects by key. Prepare frames outside these locks. Revalidate state at commit. Defer callbacks, blocking IPC, cross-core waits and physical freeing until after unlocking.

A user copy needs mapping stability from validation through completion. Use a bounded read-side guard that excludes remap and protection changes, or hold references to validated frames and copy through a stable kernel mapping with equivalent access checks. Resolve faults before entering that window. The guard does not make concurrently edited data coherent. Continue to snapshot and validate the descriptor.

Track CPUs that may cache each address space and a translation generation. Publish page-table changes before requesting invalidation. A CPU entering the space must either participate in that invalidation or observe the newer generation before returning to userspace. Wait for required acknowledgements without holding a lock the receiver needs. Retire the old frames and page tables only after those acknowledgements. An unresponsive CPU blocks reuse and successful revocation completion. See the [translation invalidation reference](https://docs.kernel.org/core-api/cachetlb.html).

### Devices and pinned memory

Keep a bounded pin per operation with owner, direction, range, device generation and completion token. Pin before submission. Enforce DMA addressability and alignment separately from user pointers. Where supported, restrict device access to the approved frames through the IOMMU. A bounce buffer can limit what a trusted driver copies. It cannot contain an unconstrained device. Keep such devices inside the trusted platform boundary.

On exit stop submissions, establish completion or reset, invalidate device translations where applicable and drop the final pin. Unknown completion requires quarantine under the [retirement contract](RESOURCE-OWNERSHIP.md#4-revocation-failure-and-retirement). Never infer device quiescence from process death. Test delayed completions with a fake device before enabling a physical driver.

### MM6 — demand allocation and copy-on-write

Keep eager allocation as the reference path. Introduce deferred backing only after the MM5 synchronisation model works for the supported CPU count. Reserve commitment at MAP or fork, including page-table growth and worst-case private copies. Do not introduce silent overcommit. Separate virtual extent, promised bytes and resident frames in reports.

- For first touch, validate the region and access, prepare zeroed backing, then recheck the address-space generation and install once. A competing fault must release redundant preparation. An unmapped, protected or stale address never creates a new mapping.
- For fork, share eligible private frames read-only, preserve the original permission separately and invalidate old writable translations before either side resumes. A write to originally read-only code remains a fault. Exclude device pages, externally pinned pages and explicitly shared mappings from private copy-on-write.
- On first permitted write, consume the reservation, copy or prove sole ownership, update references and translations, and retire the old reference. Charge physical backing once to a retained account and each potential private copy to its commitment budget. On exit release unused commitments. Test both exit orders, simultaneous writes, failed fork and exec rollback.
- Keep file-backed paging separate until SlateFS specifies stable file identity, truncation, writeback, dirty limits, I/O failure and a fault path that does not need the faulting service itself. Evaluate compression or swap only with measured workloads and a separate persistence and confidentiality design.

## 7. Delivery sequence

Each row is a proposed reviewable unit. RO numbers refer to the [ownership implementation slices](RESOURCE-OWNERSHIP.md#first-implementation-slices). The first release ends at MM4 with RO1-RO4 coverage for active resource classes. Future device classes must pass equivalent tests when introduced.

| Slice | Dependencies and work | Evidence required before moving on |
|---|---|---|
| MM0 · Census | RO1. Capture managed frames, fixed memory, pool occupancy, mapped and pinned backing, failed admission reasons and cleanup deltas. | Reconcile boot, launch, fault and exit totals. Reproduce the existing five-table boundary separately from physical exhaustion. |
| MM1 · Bounded access | MM0 and RO2. Review runtime constructors, native copies and compositor handoff. Inventory storage, network, graphics and compatibility entry points. | Every entry point names its checked range and lifetime mechanism. Boundary matrix passes with unchanged destinations on rejection. |
| MM2 · Ownership and growth | MM1. Add frame states, accounting reservations, sparse mapping records, table spill blocks and invalidation-aware retirement. | Six simultaneous spaces above 512 tracked pages, sparse and dense teardown, rollback at every allocation site, no increase in per-task stack requirement. |
| MM3 · Reclamation | MM2 and RO3. Reclaim empty runtime chunks, pilot clean-cache trimming, add protected reserves and precise shortage reasons. | Actual frame return measured, independent account denials, stalled service and full notification queue produce bounded outcomes. |
| MM4 · Integration | MM3 and RO4. Expose versioned counters, enforce restart limits and run the desktop pressure workload. | Existing lanes stay green, memory balances reconcile and a saved document survives reboot. |
| MM5 · Concurrent execution | MM4 plus scheduler and CPU bring-up. Replace all affected single-CPU invariants. | Two- and four-CPU tests cover copy versus unmap, cross-core revoke, delayed acknowledgement and address-space switch. |
| MM6 · Deferred backing | MM5 and measured fork or memory benefit. Implement first touch, then private copy-on-write. | Isolation and failure semantics match eager mode, with measured savings and bounded fault latency. |

## 8. Acceptance and rollout

**Existing regression gates.** Run each name below with `cargo xtask` in the project's configured environment. These lanes establish existing behaviour. They do not certify the new requirements.

| Area | Existing commands |
|---|---|
| Ownership and memory | `test-m3-resources`, `test-m10-native-memory`, `test-m10-shared-buffer`, `test-m10-nxe` |
| Default desktop and isolation | `test-system-monitor`, `test-system-isolation`, `test-system` |
| Compatibility and services | `test-m9-linux-proc`, `test-m5`, `test-m7` |

**New tests to build.** Use deterministic host tests for accounting and range calculations, QEMU for real translations and teardown, and a default-image workload for user-visible recovery. Keep fault injection behind test-only hooks. Proposed lane names below do not exist yet.

| Proposed lane | Workload and pass condition |
|---|---|
| `test-mm-bounds` | Exercise exact limits, conversion overflow, zero length, page crossings, inaccessible final pages, partial grants, overlapping copies, changed descriptors and revoked handles. Compare destination and neighbour bytes before and after every refusal. No panic or partial publication. |
| `test-mm-accounting` | Fail each reservation, allocation and publication in turn. Repeat close, force launch rollback, hold a pin across owner death and inject a late completion. Exactly one final release. No uncharged residue. |
| `test-mm-growth` | Hold six spaces with at least 513 tracked pages each concurrently. Compare sparse and dense mappings. Exhaust metadata, frames, region slots and per-app quota independently and verify the correct failure category. |
| `test-mm-pressure` | Cross each watermark in both directions, retain one live allocation per chunk, then free all. Ignore one trim event and delay another. No premature unmap, restart loop or use of the protected floor by ordinary clients. |
| `test-system-memory` | Run the integrated workload below with a disposable data disk. Retain a machine-readable summary of resource deltas and failures. |

### Integrated workload

1. Boot the desktop at the existing 512 MiB reference size and a constrained profile. Use a deterministic allocator cap above the measured boot floor when reducing guest RAM would prevent boot. Record actual RAM, cap, reserves, build and seed. Warm caches, then snapshot at idle.
2. In Documents, open a known file and make an unsaved edit. Run a second client that allocates mixed sizes, transfers a preview, queues I/O and approaches its budget. Save while pressure is active. Force that client to exit with a transfer outstanding. Repeat with the receiver exiting first.
3. Verify that the desktop accepts input, the viewer cannot reach revoked backing and a restarted client cannot use the old token. Hold a device pin for a known interval. Account for it during the delay, release it and wait for a bounded drain checkpoint.
4. Run 100 launch and teardown cycles in the integration gate and 1,000 in an extended run. Check each settled cycle against the warmed baseline, accounting separately for named, capped caches, legitimate persistent changes and timed state. Require zero unexplained frames, handles, table slots, pins or commitments. Reboot and compare saved file bytes.
5. Report peak and settled RAM by class, metadata bytes per mapped page, table occupancy, allocation failures by cause, page-return count, cleanup duration and desktop input latency. Record median, p95 and maximum over repeated runs on the same host profile. Set performance thresholds from the MM0 baseline before enabling MM4 by default. Missing counters or an unbounded wait fail the gate.

**Rollout.** Land observation first. Compare old and new counts before enforcing new budgets. Exercise the sparse implementation in test builds alongside the current implementation on identical traces. Switch the default only when release gates pass. Revert a regression by rebuilding with the previous path and rebooting. Never change backing representation under live mappings. This work requires no SlateFS disk-format migration.

**First change to implement.** Extend the existing [shared-buffer table tests](../kernel/src/mm/shared_buffer/table.rs) for last mapping and last pin into an MM0 scenario in the resources lane. Snapshot both holders, allocate and map the 6,000-byte buffer, acquire a test pin, force owner exit and observe the outstanding charge. Confirm the viewer can no longer read the original bytes. Drop the pin, drain pending frees and verify that exactly two backing frames return once, accounting for page-table changes separately. Use existing teardown hooks and a test-only pin provider. This supplies a measurable baseline before any allocator replacement.
