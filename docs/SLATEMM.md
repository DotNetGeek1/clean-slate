# SlateMM

**Proposed memory architecture · 30 December 2026 · reviewed against `62b0ce84` · [Epic #767](https://github.com/DotNetGeek1/clean-slate/issues/767)**

SlateMM is the kernel and runtime work needed to make memory bounded, attributable and recoverable in Clean-Slate. [Resource ownership](RESOURCE-OWNERSHIP.md) defines the system-wide rules for authority, budgets, retirement and service failure. Section 5 lists the proposed ABI extensions. Keep the existing operations and wire layouts compatible. The runtime provider change in section 3 is a Rust source migration.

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

**Scope.** MM0-MM4 cover the current single-core native system, its compatibility boundary, shared buffers, fault handling, pressure and reclamation. MM5-MM6 define separate entry gates for multicore and deferred allocation. Disk paging, memory compression, deduplication, huge pages, NUMA and a tracing collector are outside the first release. Memory recovery must not depend on disk paging, a writable disk, networking, a tracing collector or a responsive supervisor. The persistence test requires a writable disposable disk.

## 2. Baseline and constraints

| Existing implementation | Constraint to address |
|---|---|
| [Frame allocator](../kernel/src/mm/frame_allocator.rs) | Above 1,048,576 usable 4 KiB frames the bitmap is absent. Free still checks for overlap by walking the free list. This is a performance cliff, especially on large machines. |
| [Limits](../kernel/src/limits.rs) and [address spaces](../kernel/src/mm/address_space.rs) | 512 entries per small table, five large tables of 16,384 pages (64 MiB including private image and stack). Three separate limits matter here: 64 native runs, 64 tracked page-table frames ([61 + 3 private carve-out frames](../kernel/src/mm/carve_out_shared.rs)) and the private page count. |
| [MEMORY](../native-abi/src/memory.rs) and [native mappings](../kernel/src/process/native_mem.rs) | Syscall 23 has a 1 GiB address window, up to 64 runs and a manifest budget capped at 16,384 pages. An address window is not a RAM entitlement. |
| [Runtime heap](../runtime/src/heap.rs) and [storage heap](../store/src/heap.rs) | Native small allocations reuse blocks in 16-page chunks retained until exit. Large allocations unmap on free. Storage uses a separate coalescing allocator. |
| [Shared ABI](../native-abi/src/shared_buffer.rs), [table](../kernel/src/mm/shared_buffer/table.rs) and [window](../kernel/src/mm/shared_buffer/window.rs) | Syscall 16 tracks logical lengths, pages, attachments, pins and generations. Revoked rows can point to a zero page. Dying backing must outlive outstanding uses. |
| [User access](../kernel/src/mm/user_access.rs) and [shared MM](../kernel/src/mm/shared_buffer/mod.rs) | The validated copy window and translation invalidation depend on one CPU and restricted execution. Both must change before concurrent page-table mutation. |
| [Linux fork](../kernel/src/mm/fork_clone.rs) and [Linux mappings](../kernel/src/process/linux_mem.rs) | Eager copy makes fork cost proportional to the parent's mapped private pages. Preserve its semantics until a replacement passes isolation tests. |
| [Process accounting](../kernel/src/process/usage.rs), [exit](../kernel/src/process/domain.rs) and [limits](../kernel/src/limits.rs) | 24 application task slots and 24 process records. User mappings, page tables and stack capacity need separate accounting. Static stacks consume reserved image space even when idle. |
| [Supervisor restart policy](../supervisor/src/restart_policy.rs) | Keep bounded attempts, initial delay, backoff and suppression. Replacement capacity is a separate admission decision. |
| [Graphics layout](../graphics/src/pixel.rs) | BufferLayout validates dimensions, format, stride and a full final row including padding. |
| [Storage spawn](../kernel/src/service/spawn.rs), [bootstrap](../store/src/bin/userspace.rs) and [cache budget](../store/src/slatefs_service.rs) | The full service has a fixed 8 MiB heap at spawn. Its 4 MiB cache limit sits inside that heap. Fixtures can use different budgets. |

Keep the current scheduler and process limits through the first memory milestone. Increasing them also changes stack storage, wait tables, snapshots and compatibility tables. Treat that as a coordinated scheduler change. Do not raise a constant to mask a failed admission test.

## 3. The buffer contract

### 3.1 One checked range per operation

The receiving authority derives the object, generation, logical length and permitted operations from live records. An object I/O request supplies a checked transfer range. That range does not create a new capability.

1. Decode into fixed-width integers. Reject unknown flags, invalid handles, stale generations and unsupported operations. Authenticate the sender at the IPC or syscall boundary.
2. Check every conversion, addition, multiplication and alignment step, including page rounding, header size, element count, row pitch and total output capacity. Never truncate or saturate an invalid size into a valid one.
3. For an extent of length `L`, accept a relative range only when `offset <= L` and `length <= L - offset`, in that order. Check the parent base plus offset and the resulting end independently. Apply to both source and destination. Validate non-overlap where the copy operation requires it.
4. Validate the complete user page range and direction with the existing user-access gateway. A valid mapping alone establishes no object length. Acquire a stable lifetime for the actual access. A prior query is only information.
5. Copy an untrusted descriptor once into bounded private storage, then validate and use that copy. For externally mutable payloads, copy the bytes before parsing them or enforce exclusive access throughout. Never validate a shared length and read it again to drive the copy.
6. Return a bounded result. Reject malformed operations before side effects. A stream may report short progress only under a contract that explicitly defines the prefix consumed. A completion writes at most the originally authorised capacity, even if a peer reports a larger result.

Zero-length rules belong to each operation. Retain the current refusal for zero-byte MAP and buffer allocation. An operation that allows an empty span may accept one at the end after validating authority, without forming a pointer or calling the non-empty user-copy gateway.

**Acceptance matrix.** Use a 6,000-byte buffer in the object tests. Drive the 16/17-byte boundary directly through [object_io::pin_for_holder and for_each_chunk](../kernel/src/mm/shared_buffer/object_io.rs) so unrelated protocol minimum sizes cannot mask the check. Also test valid protocol-sized requests through SUBMIT_AT and [v2 bind_and_queue and complete_v2](../kernel/src/capability/object_v2.rs).

| Entry point | Request | Expected result |
|---|---|---|
| Object pin and chunk copy | Offset 5,984, length 16, valid write right | Accept. Only the final 16 logical bytes change. |
| Object pin and chunk copy | Same offset, length 17 | Reject before pin or visitor. Compare the entire destination. |
| Object pin | Offset 6,000, length 1, or maximum u64 offset plus 2 | Reject even when padding is mapped. No extra pin. |
| V2 object submission and completion | Header offset plus attested capacity exceeds the object, or output including protocol overhead exceeds accepted capacity | Refuse the offending operation before an out-of-range copy. Settle any prior pin once. |
| [Syscall 16 MAP](../kernel/src/mm/shared_buffer/syscall.rs) | Map a live read-only handle for writing, or reuse a stale handle | Deny without publishing a mapping. A permitted MAP covers the whole buffer with page rounding. |
| [BufferLayout::new and fits_in](../graphics/src/pixel.rs) | Short stride, arithmetic overflow or missing final padding | Reject before presentation. |

Keep the shipped full-surface rule. Validate format, dimensions, stride alignment and maxima, checked `width * 4 <= stride_bytes` and checked `stride_bytes * height <= buffer_len_bytes`. A valid 2 × 2 four-byte layout with stride 64 needs 128 bytes even though the last visible pixel ends at byte 72. Test 127 and 128, one row, padded rows and independent rectangle bounds. A visible-pixel check cannot replace the full allocation check.

### 3.2 Mapping and aliasing

The last page of the example contains 2,192 bytes outside the logical object. Give all shared pages dedicated, initialised backing. Never pack a second protection domain's object, secrets or allocator metadata into the spare bytes. Treat exposed padding as accessible to a raw mapper. Zero it before changing trust domains and never interpret it as payload.

Syscall 16 supports whole-buffer read or read-write mappings. It has no byte-range grant. MM1 never tests a smaller grant against MAP. For a smaller disclosure today, copy the authorised bytes into a distinct object with clean padding. A future range capability needs a separately reviewed ABI, delegation rules and mapping policy.

| Use | Initial interface | Condition for direct access |
|---|---|---|
| Control messages, file requests, network headers | Bounded copy into private storage | No shared Rust reference needed |
| Immutable payload | Read-only lease with explicit completion | All writers excluded for the lease, including DMA |
| Editor or compositor output | Exclusive write phase followed by publish and read phase | No simultaneous readers or writers during mutation. Enforce transitions before acknowledging publication |
| Concurrent or revocable bytes | Checked copy or a reviewed synchronised access protocol | No ordinary Rust slice spanning a change of ownership, mapping or external mutation |

**Decision for [SharedBuffer::bytes](../runtime/src/buffer.rs) (#772).** The [Syscalls trait](../runtime/src/sys.rs) is safe to implement today. A safe provider can return a value that is unsuitable for constructing a slice. Make `Syscalls` an unsafe trait with a documented provider contract for valid, aligned, initialised, single-allocation, non-wrapping mappings and truthful lengths and lifetimes. Migrate Kernel, FakeKernel and all test and SDK implementations with explicit safety arguments. Fakes without backing must refuse MAP. Include a compile-fail test for a plain safe implementation. This breaks source compatibility for implementers. Publish the migration with the SDK.

Provider trust alone cannot guarantee exclusive access. Remove the safe raw-mapping `bytes()` escape for shareable buffers. Offer fallible, bounded copy-in and copy-out with private caller slices, validating backing, rights and lifetime at the operation. Keep any raw borrow internal and unsafe with an explicit proof. Audit unrestricted direct `syscall` and `call` paths, unmap, delegation and in-flight object I/O. Make operations that can invalidate safe references unsafe or inaccessible to safe clients. A safe trait method is still safe to call on an unsafe trait. Migrate the compositor and test unmap, peer writes and revoke between operations. No new public mapping lease in MM1.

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

**MM2 metadata budget (#774).** Keep the free-list allocator. At bootstrap count usable 4 KiB frames N from normalised regions, using checked region prefix sums for a dense frame ordinal. Ignore physical holes. Carve out metadata from eligible RAM before handing any frame to ordinary clients. Compute N before carving so indexing never shifts. Mark excluded metadata frames permanently unavailable. Reject a profile that cannot back the tables and recovery floor. Do not fall back to a scan on large machines.

- Size the free-list membership bitmap to `ceil(N / 64) * 8` bytes. Maintain it on pop, single free and run operations. Preserve never-allocated, bounds, alignment and overlap checks. Initially untouched frames and returned free-list frames remain distinguishable.
- Use one packed four-bit tag per frame for untouched, free-list, reserved, private, page-table, shared, kernel, retiring, quarantined or excluded. Two tags per byte. Serialise updates with the allocator. Validate tag and bitmap consistency. No per-frame pointer or full account record.
- Round each array separately to 4 KiB. Before rounding, five bits per usable frame cost 640 KiB at 4 GiB, 5 MiB at 32 GiB and 10 MiB at 64 GiB (about 0.0153%). Budget an additional u64 prefix per existing usable-region slot. Report actual rounded bytes and boot carve-outs in MM0 comparisons.
- Keep payer and class on the address space, shared object, kernel allocation or outstanding reservation. A private owned leaf represents one reference. Keep shared references and pins on the bounded buffer object. Retiring records retain their payer until last release. Account for table spill, reservation and retirement storage separately and expose pool limits. MM6 must budget new reference metadata for shared private frames before enabling copy-on-write. Fail closed on duplicate free, underflow or overflow.

Test just below, at and above 4 GiB plus holey 32 and 64 GiB profiles. Count free-list nodes visited for duplicate checks. Require zero visits on the bitmap path independent of free-list length. Benchmark single frees and runs against the old fallback.

At a stable checkpoint, managed frames equal the sum of these disjoint states. A free emergency pool is a subset of free frames withheld from ordinary admission. Permanent boot exclusions are outside managed frames. Report physical residency separately from logical charges, mapped bytes, promised capacity and fixed kernel image cost.

### 4.2 Replace large-table promotion

**Decision (#776).** Use the existing private page tables as the sparse index for the first implementation. Do not allocate a permanent parallel array of virtual and physical pairs. [OwnedUserMapping](../kernel/src/mm/address_space.rs) duplicates the leaf address and frame. Today UNMAP reverse-searches and shifts that array while PROTECT scans it for membership. MM0 records comparisons, moved entries and latency for oldest, middle, newest and seeded random addresses, dense and sparse, at 512, 513 and near the 16,384-page ceiling. Separate lookup, translation invalidation and free costs.

- Reserve an audited software bit for OWNED on present 4 KiB private leaves. Confirm the selected bit is free across supported configurations before use. Only `map_process_page` may set it after ownership transfer. Require it on unmap and protection edits. Preserve it when rebuilding flags in `set_process_page_writable`. Never copy it blindly across roots. Recreate it on successful child allocation.
- Walk populated branches by virtual address with a fixed-depth cursor. Visit owned leaves only. User accessibility alone is insufficient. Exclude inherited supervisor roots, shared carve-out tables, shared-window and orphan zero mappings, huge leaves, MMIO and borrowed aliases. Slot zero mixes private and supervisor structures. Keep the existing guards and the requirement to remove the shared window first. Stop on an unexpected owned alias or inconsistent tag before freeing anything.
- Audit loader, spawn, native MAP, Linux brk/mmap and [fork](../kernel/src/mm/fork_clone.rs) against the current ownership list in a test-only comparison build. Include the separate [M3 entry mapping path](../kernel/src/selftest/m3_entry.rs). Never assume that every private-looking address owns its frame. Compare exact sets, loan exclusions and original flags. Production cutover requires agreement, including partial construction and rollback.
- Replace indexed fork, stack inspection and teardown consumers with one-pass cursors and maintained counts. Remove fork's large-pool preflight. Address order does not encode insertion order. Replace `unmap_last_user_mapping` in [loader](../kernel/src/mm/image_loader.rs) and fork rollback with a bounded transaction-local run journal or destruction of a wholly unpublished child. Pre-reserve journal capacity before editing. Replay only acquired entries in reverse. Never rescan from the root for each successive index.
- Retain independent tracking of owned page-table frames, spilling beyond the 64-entry inline cap into charged frame-backed blocks. Allocate directly, reserve rollback space, never recurse through the target mapping and retire tables after invalidation. If a software bit cannot be preserved or a mapping path cannot prove ownership, block cutover and record the failing trace and measured cost of a sparse side index before changing this decision.
- Keep virtual regions sorted, non-overlapping and coalesced only when protections, backing and ownership agree. Keep the existing 64-run native ABI limit initially. A partial unmap or protect can require a split. Reserve that entry first.
- Free empty leaves and page tables after invalidation. Iterate populated branches for teardown. Bound work per pass and retain a cursor for deferred release. Measure sparse and dense overhead, including old fixed tables removed from the image.
- First prove more than five large spaces at current limits. Raising the 64 MiB ceiling later requires a separate change covering the native budget, layout, loader, page-table tracking, compatibility ABI, snapshots and admission tests.

### 4.3 Transactional mapping operations

Validate the complete range and reserve data frames, table frames, metadata and budget. Prepare zeroed backing off the visible path. Publish only a fully initialised mapping under exclusive address-space mutation. On failure restore prior permissions, translations, records and accounting. Retire any briefly visible frame through the normal invalidation path.

UNMAP and permission reduction first exclude conflicting access, remove or restrict translations, invalidate cached translations, then release old references. Quiesce user execution during multi-step edits when atomic visibility is required. QUERY observes a committed version. A new image is prepared before replacing the old one. Charge both while they coexist. A failed replacement leaves the old image runnable.

Preserve syscall 23's `EINVAL`, `EEXIST`, `ENOSPC` and `ENOMEM` distinctions. For example, exhausted native region capacity and a lack of physical frames have different remedies. Keep syscall 16's existing status mapping and Linux personality error translations. Extend reporting via [resource snapshots](RESOURCE-OWNERSHIP.md#6-observation-and-proof). No silent change to old layouts.

## 5. Heaps, pressure and recovery

### 5.1 Reclaim what can actually be returned

For the native heap, track live blocks per chunk and size class. Keep free lists local to a chunk or unlink every free block before returning it. Existing chunks can contain more than one class. Never unmap a partially occupied chunk or leave an allocator link in returned memory. Keep allocator bookkeeping outside the retiring span. If UNMAP fails, restore the chunk to a consistent reusable state and retain the charge. Bound the warm spare pool and drain it on pressure. The current [MemoryPages::unmap_pages](../runtime/src/heap.rs) discards the syscall result. Make the internal page-source operation fallible. Require the expected count before crediting it. A short success is an invariant failure. Never relink a possibly unmapped block. ArenaPages returns arena capacity only.

A process can free an object to its heap without returning any physical pages. Report live allocation bytes, free bytes inside retained chunks, mapped pages and pages actually released separately. Measure fragmentation under alternating sizes and long-lived small objects. Prefer fallible allocation for optional work. Preserve the existing controlled process exit on unhandled runtime exhaustion.

**Measure before signalling (#769).** On the same warmed idle, allocation-burst and save traces, sample at peak, after local frees and after a bounded trim or test-only estimate. Record live cache entries, allocator slack, empty versus partially live 16-page (64 KiB) chunks, warm reserve, native region pressure and free-frame deltas. Separate already-unmapped large allocations. The 4 MiB clean-cache limit is a ceiling. Evicting from today's fixed 8 MiB [storage heap](../store/src/bin/userspace.rs) returns **zero** physical frames. Empty native chunks are potential savings until #778. Publish a measured go/no-go for cross-process notification before #779 implements the transport. If no participant can release a useful number of pages relative to the measured shortage and dispatch cost, keep local trim and kernel refusal, defer the wire path and record the evidence.

**Make cache backing returnable (#798).** Use the validated [clean cache](../store/src/slatefs/cache.rs) delivered by #557. Pilot a separately mapped, page-aligned payload arena in the storage process's native window. Reserve a matching syscall 23 budget and verify it is accessible from the storage image. Reduce spawn-mapped heap capacity by the arena budget. Keep index and allocator metadata outside returned extents. Require the measured non-cache peak, dirty plan, held payloads and abort capacity to fit, including the #719 workload. Measure page-table overhead separately. If the split cannot fit, record the shortfall and keep the original profile. No silent extra 4 MiB.

Evict only validated clean entries at service safe points. Unlink all references before UNMAP, measure the physical delta, exercise failure and refill, and compare bytes after reboot. #780 must show a positive return from a populated pilot arena against the zero-return control. Freeing a local block or [cleaning an orphan](../store/src/slatefs/orphans.rs) never counts as a frame return. No change to [disk semantics](SLATEFS-CORE.md).

### 5.2 Pressure controller

Use available physical capacity after protected reserves and outstanding unbacked commitments. Never subtract a reservation twice if specific frames are already set aside. Track independent scarcity signals for contiguous runs, pins, mapping metadata, region slots and per-account quotas. A single process exceeding a budget cannot trigger eviction of unrelated applications.

At boot calculate a protected floor from measured worst-case concurrent exit, fault, wakeup and essential service recovery requirements. Include metadata and notification slots. Preallocate resources needed to release memory. Ordinary clients cannot consume the floor. If a boot profile cannot support it, refuse that profile with a diagnostic. Expose the chosen values for repeatable tests.

**State machine (#779).** Sample H in available pages above the protected floor after accounting for committed demand. Use a signed or saturating result. A failed global admission uses projected headroom once, without retaining a refused reservation. A quota denial, local slot exhaustion or fragmented contiguous request alone does not count as global failure. Require 0 < C (critical) < L (low) < X (exit) and a positive monotonic observation interval T. Initialise in Normal and immediately evaluate. Apply the first matching row once per sample.

| From | Condition | To | Action |
|---|---|---|---|
| Any | Global shortage event or H ≤ C | Critical | Cancel recovery timer, drain ready retirements and request urgent trim. Protect the floor. |
| Normal | C < H ≤ L | Low | Suppress optional growth and request trim. |
| Normal | H > L | Normal | Ordinary admission. |
| Low or Critical | C < H < X | Low | Keep caches constrained. De-escalate urgent work. |
| Low or Critical | H ≥ X | Recovery | Start a fresh timer at this sample. Keep optional growth paused. |
| Recovery | C < H < X | Low | Cancel timer, including relapse inside the hysteresis band. |
| Recovery | H ≥ X and elapsed < T | Recovery | Keep original start time and wait. |
| Recovery | H ≥ X and elapsed ≥ T | Normal | Clear timer and restore optional work gradually. |

Evaluate on material changes, failure and timer expiry. Advance the notification epoch only on a transition or explicit new reclaim round. Coalesce repeated Critical samples. Never allow the last row to win over a simultaneous global failure. For C=10, L=20, X=30 and T=2 ticks, one sample per tick starting in Normal at H=31,20,10,11,30,29,30,30,30 yields Normal, Low, Critical, Low, Recovery, Low, Recovery, Recovery, Normal. Also test a direct jump from Critical to Recovery and a relapse to Critical at T.

**Execution owner.** Kernel MM owns the state, preallocated pending records and a rotating retirement cursor. There is no new kernel thread and no additional slot out of 24. Allocation and timer paths set a pending flag only. At a safe kernel return boundary after locks and user-copy windows close, including the idle return path, process at most one ready retirement step (at most 16 frames) and one subscriber per pass. Re-arm the next tick while work remains. Skip unready pins without spinning. No allocation, synchronous IPC or wait here. Charge bounded kernel maintenance separately from client work. The existing application or service thread trims its own heap or cache. SlateSched dispatches those threads under their existing accounts. Kernel refusal and retirement still work when all subscribers stall.

### Proposed interface changes

Names describe proposed operations. Assign and test wire numbers in the ABI change. Keep existing operations, reserved fields and error meanings intact. No new top-level syscall number is needed for this design.

| Surface | Contract and owner |
|---|---|
| MEMORY (23) extension, #779 | Opt-in PRESSURE_SUBSCRIBE binds one free bit of the caller's live work set to its process incarnation. PRESSURE_READ returns the latest epoch, level, target pages and monotonic deadline. PRESSURE_REPLY reports the same epoch, local bytes released and pages requested back. Unsubscribe, work-set destruction and exit detach the binding. Reject stale generations and ignore duplicate replies. |
| [WORK_SET (20)](../native-abi/src/work_set.rs), #779 | Reuse WAIT on the existing 32-bit sticky mask. Add the pressure source to the existing set, with collision checks and a preallocated coalescing slot. Publish before signalling. Recheck the epoch after consuming a bit. A participant without a compatible wait loop can poll at a bounded safe point or remain unsubscribed. Never block the storage dispatch loop on a second wait. |
| Runtime and storage, #778 / #798 / #780 | Add a fallible local trim(target_pages) entry point returning local bytes and confirmed unmapped pages separately. It uses existing MEMORY UNMAP. It grants no power to unmap a peer. Integrate a storage safe point between requests and support direct local calls even if notification is deferred. |
| [RESOURCES (28)](../native-abi/src/resources.rs), #782 | New opt-in SELF_V2 and SYSTEM_V2 operations with version, record length, sequence, cursor and truncation indicator. Preserve SELF isolation and SYSTEM OBSERVE. Include pressure, frame returns, local reuse, debt, replacement allowance and failed-admission reasons. #795 handles version fallback. |

Treat acknowledgements as hints. Remeasure real frames. A full queue, missing subscriber, lost reply or unsupported extension cannot stall allocation. Permit at most one retry after measured progress on a waitable path.

### 5.3 Out of memory

1. Refuse invalid, over-budget or over-capacity requests locally. Return the reason to the caller. Preserve pre-existing mappings and unrelated work.
2. On global shortage, reclaim safe caches and completed retirements. Avoid blocking IPC from allocation, interrupt, fault or teardown paths. A caller that cannot wait receives an error immediately.
3. Prioritise the minimum resources required for cleanup, diagnostics and recovery. Do not discard a user's unsaved state or an in-flight storage transaction to meet a target.
4. By default, fail new allocations. If a process cannot handle failure, isolate its exit and apply restart backoff. Allow the supervisor to stop an explicitly disposable workload under policy. Record victim, reason, expected pages and actual pages returned. No general automatic victim selection in the first release. The [essential replacement rule](RESOURCE-OWNERSHIP.md#essential-service-replacement) budgets account capacity in addition to the physical floor.
5. If the floor itself fails, stop optional admissions, report the failed invariant and enter controlled recovery. Never free live backing, promise successful writes or loop restarting a failing service.

## 6. Concurrency, devices and future paging

### MM5 — readiness for multiple CPUs

[SlateSched SCH6](SCHEDULER.md#8-sch6--multicore-ownership) and [MM5](https://github.com/DotNetGeek1/clean-slate/issues/784) share an enablement gate. Test migration and invalidation together on secondary CPUs before ordinary processes can run in parallel. A queue handoff cannot release a frame or replace an acknowledgement from a CPU that might still cache the mapping.

Before enabling parallel mutation, replace single-CPU assumptions in user copies, current-address-space lookup, shared windows, frame allocation and global tables. Document the protection mechanism for each shared object. Order account locks by identity, then address spaces by identity, then backing objects by key. Prepare frames outside these locks. Revalidate state at commit. Defer callbacks, blocking IPC, cross-core waits and physical freeing until after unlocking.

A user copy needs mapping stability from validation through completion. Use a bounded read-side guard that excludes remap and protection changes, or hold references to validated frames and copy through a stable kernel mapping with equivalent access checks. Resolve faults before entering that window. The guard does not make concurrently edited data coherent. Continue to snapshot and validate the descriptor.

Track CPUs that may cache each address space and a translation generation. Publish page-table changes before requesting invalidation. A CPU entering the space must either participate in that invalidation or observe the newer generation before returning to userspace. Wait for required acknowledgements without holding a lock the receiver needs. Retire the old frames and page tables only after those acknowledgements. An unresponsive CPU blocks reuse and successful revocation completion. See the [translation invalidation reference](https://docs.kernel.org/core-api/cachetlb.html).

### Existing pins and deferred device support

#781 covers two production paths. [Object I/O](../kernel/src/mm/shared_buffer/object_io.rs) holds a temporary pin during SUBMIT_AT or v2 access. Follow completion, cancellation, failed queue admission and both exit orders. Retire the exact pin once. A test may deliberately hold one past owner death. [Display scanout](../kernel/src/device/display/scanout.rs) uses [kernel-owned pins](../kernel/src/mm/shared_buffer/kernel_owned.rs). After first use, the normal boot retains the two buffers across presenter replacement. Drop presenter mappings and bindings, keep the named kernel backing and avoid allocating duplicate scanouts. Check explicit release and failed construction separately.

No general IOMMU implementation is assumed. Defer arbitrary driver DMA pins, device address-space isolation, reset fencing and quarantine machinery to the first driver that needs them. Its design must prove quiescence before reuse. A client timeout alone is insufficient.

### MM6 — demand allocation and copy-on-write

Keep eager allocation as the reference path. Introduce deferred backing only after the MM5 synchronisation model works for the supported CPU count. Reserve commitment at MAP or fork, including page-table growth and worst-case private copies. Do not introduce silent overcommit. Separate virtual extent, promised bytes and resident frames in reports.

- For first touch, validate the region and access, prepare zeroed backing, then recheck the address-space generation and install once. A competing fault must release redundant preparation. An unmapped, protected or stale address never creates a new mapping.
- For fork, share eligible private frames read-only, preserve the original permission separately and invalidate old writable translations before either side resumes. A write to originally read-only code remains a fault. Exclude device pages, externally pinned pages and explicitly shared mappings from private copy-on-write.
- On first permitted write, consume the reservation, copy or prove sole ownership, update references and translations, and retire the old reference. Charge physical backing once to a retained account and each potential private copy to its commitment budget. On exit release unused commitments. Test both exit orders, simultaneous writes, failed fork and exec rollback.
- Keep file-backed paging separate until SlateFS specifies stable file identity, truncation, writeback, dirty limits, I/O failure and a fault path that does not need the faulting service itself. Evaluate compression or swap only with measured workloads and a separate persistence and confidentiality design.

## 7. Delivery sequence

MM and RO identify work areas. Only the direct issue prerequisites below impose ordering. [Resource ownership](RESOURCE-OWNERSHIP.md#first-implementation-slices) uses the same graph. [Epic #767](https://github.com/DotNetGeek1/clean-slate/issues/767) tracks the implementation and [milestone #22](https://github.com/DotNetGeek1/clean-slate/milestone/22) rolls up all phases.

| Work | Direct prerequisites | Evidence |
|---|---|---|
| #769 MM0 / RO1 | Start here | Reconcile counts, measure UNMAP and PROTECT, free-list costs and recoverable pages. |
| #789 shared account, #771 object bounds, #778 native trim | Independent starts | Trusted shared key, real byte boundary tests and safe chunk return respectively. |
| #770 ownership trace, #774 allocator, #776 sixth space | Each after #769 only | Object pin lifetime, scalable free bitmap and ownership-index comparison can proceed in parallel. |
| #772 runtime and compositor | #771 | Provider migration and bounded copies, including full stride padding. |
| #773 network, #790 loader, #791 Linux, #792 VirtIO | Each after #771 | One checked boundary family per issue. |
| #775 reservations and replacement | #770 and #789 | One charge across retirement and bounded restart admission. |
| #777 ports, #793 storage, #794 network, #781 pins, #796 tasks, #797 grants | Each after #769 | Reconcile each authority independently on failure. |
| #798 cache backing | #769 | Separate the fixed-heap control from the measured returnable arena. |
| #779 pressure | #769 and #774 | Make the evidence decision before enabling transport. Test transitions and fallback regardless. |
| #780 trim integration | #778, #779 and #798 | Exercise direct calls, plus notifications if admitted. Require physical returns in the pilot. |
| #782 observation, #795 monitor | #782 follows #769 and #789. #795 follows #782. | Versioned counters, old reader compatibility and display tests. |
| #783 MM4 integration | #772, #773, #775, #776, #777, #780, #781 and #790–#797 | All other first-release tasks are included transitively. Run section 8. |
| #784 MM5, #785 and #786 MM6 | #784 follows #783 with joint SCH6 enablement. #785 follows #784. #786 follows #785. | Concurrent invalidation, first touch and private copy-on-write remain later gates. |

## 8. Acceptance and rollout

**Existing regression gates.** Run each name below with `cargo xtask` in the project's configured environment. These lanes establish existing behaviour. They do not certify the new requirements.

| Area | Existing commands |
|---|---|
| Ownership and memory | `test-m3-resources`, `test-m10-native-memory`, `test-m10-shared-buffer`, `test-m10-nxe` |
| Default desktop and isolation | `test-system-monitor`, `test-system-isolation`, `test-system` |
| Compatibility and services | `test-m9-syscall-fail-closed`, `test-m9-linux-proc`, `test-m5`, `test-m7` |

**New tests to build.** Use deterministic host tests for accounting and range calculations, QEMU for real translations and teardown, and a default-image workload for user-visible recovery. Keep fault injection behind test-only hooks. Proposed lane names below do not exist yet.

| Proposed lane | Workload and pass condition |
|---|---|
| `test-mm-bounds` | Exercise exact limits, conversion overflow, zero length, page crossings, inaccessible final pages, whole-buffer rights and object I/O capacities, overlapping copies, changed descriptors and revoked handles. Compare destination and neighbour bytes before and after every refusal. No panic or partial publication. |
| `test-mm-accounting` | Fail each reservation, allocation and publication in turn. Repeat close, force launch rollback, hold a pin across owner death and inject a late completion. Exactly one final release. No uncharged residue. |
| `test-mm-growth` | Hold six spaces with at least 513 tracked pages each concurrently. Compare sparse and dense mappings. Exhaust metadata, frames, region slots and per-app quota independently and verify the correct failure category. |
| `test-mm-pressure` | Replay the section 5.2 trace and equality cases in both directions, retain one live allocation per chunk, then free all. Ignore one trim event and delay another. No premature unmap, restart loop or use of the protected floor by ordinary clients. |
| `test-system-memory` | Run the integrated workload below with a disposable data disk. Retain a machine-readable summary of resource deltas and failures. |

### Integrated workload

1. Boot the desktop at the existing 512 MiB reference size and a constrained profile. Use a deterministic allocator cap above the measured boot floor when reducing guest RAM would prevent boot. Record actual RAM, cap, reserves, build and seed. Warm caches, then snapshot at idle.
2. In Documents, open a known file and make an unsaved edit. Run a second client that allocates mixed sizes, transfers a preview, queues I/O and approaches its budget. Save while pressure is active. Force that client to exit with a transfer outstanding. Repeat with the receiver exiting first.
3. Verify that the desktop accepts input, the viewer cannot reach revoked backing and a restarted client cannot use the old token. Hold an object I/O pin for a known interval. Account for it during the delay, release it and wait for a bounded drain checkpoint.
4. Run 100 launch and teardown cycles in the integration gate and 1,000 in an extended run. Check each settled cycle against the warmed baseline, accounting separately for named, capped caches, legitimate persistent changes and timed state. Require zero unexplained frames, handles, table slots, pins or commitments. Reboot and compare saved file bytes.
5. Report peak and settled RAM by class, metadata bytes per mapped page, table occupancy, allocation failures by cause, page-return count, cleanup duration and desktop input latency. Record median, p95 and maximum over repeated runs on the same host profile. Set performance thresholds from the MM0 baseline before enabling MM4 by default. Missing counters or an unbounded wait fail the gate.

**Rollout.** Land observation first. Compare old and new counts before enforcing new budgets. Exercise the sparse implementation in test builds alongside the current implementation on identical traces. Switch the default only when release gates pass. Revert a regression by rebuilding with the previous path and rebooting. Never change backing representation under live mappings. This work requires no SlateFS disk-format migration.

**First change to implement (#769).** Instrument current counters and both linear walks, including array shifts. Record reclaim potential and the five-table failure with free RAM. Keep allocation policy unchanged. #770 then extends the existing [shared-buffer tests](../kernel/src/mm/shared_buffer/table.rs) to two holders and a test-held object pin. On owner death the viewer loses the original bytes. Drop the pin, drain pending frees and verify exactly two backing frames return once, counting table changes separately.

**Fork regression for #776.** Run `cargo xtask test-m9-syscall-fail-closed` and check the exact [ordered M9.C marker](../xtask/src/main.rs#L448) `[M9.C] fork copied a 56 MiB address space and released it OK`. Keep the neighbouring failed mmap/brk and release checks.
