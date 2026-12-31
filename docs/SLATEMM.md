# SlateMM

**Proposed memory architecture · 31 December 2026 · reviewed against `345ecce2` · [Epic #767](https://github.com/DotNetGeek1/clean-slate/issues/767)**

SlateMM is the kernel and runtime work needed to make memory bounded, attributable and recoverable in Clean-Slate. [Resource ownership](RESOURCE-OWNERSHIP.md) defines the system-wide rules for authority, budgets, retirement and service failure. Section 5 lists the proposed ABI extensions. Keep the existing operations and wire layouts compatible. The runtime provider change in section 3 is a Rust source migration.

**First release objective.** Run the native desktop under constrained memory, reject invalid buffer operations without changing unrelated bytes, reclaim an application's resources after a fault and continue saving documents. Demonstrate that a sixth large address space can grow when its budget and physical memory permit. Keep the native ABI compatible with existing clients.

## 1. What the system can promise

A caller using the supported safe APIs cannot use a requested offset or length to access bytes beyond the authorised range. An invalid request must fail before any destination write, externally visible transfer or resource publication. A caller can always ask for something invalid. That request must be routine to handle.

There are three different boundaries.

| Boundary | What enforces it | Limit of the guarantee |
|---|---|---|
| Object inside a process | Safe Rust ownership, checked slices, checked layout arithmetic and fallible APIs | The allocator, unsafe implementations and foreign code must uphold their contracts. A panic is a failed robustness test even when Rust prevents the write. |
| Operation across domains | Kernel-authenticated holder, capability, logical extent, access mode and stable lifetime | A page mapping grants access at page granularity. A raw pointer cannot establish a smaller object boundary. |
| Process or device | Page tables, permissions, guarded regions, controlled DMA and fault containment | A CPU guard page cannot detect a write between two objects within one writable page. CPU mappings alone do not constrain a device. |

Assume malformed client messages, arbitrary native instructions, simultaneous exits and completions, unreliable services and exhausted pools. Trust the kernel's mapping and authority checks, the toolchain's language guarantees and platform isolation mechanisms that have actually been enabled. A kernel bug, faulty RAM or unconstrained device can violate those assumptions. Isolate foreign binaries in their own domains. Never promise that an arbitrary C program cannot corrupt its own heap.

**Limited compositor trust (#804).** Safe in-place drawing also trusts the system compositor to read a registered client buffer only after handoff and to finish all reads before signalling release. Read-only rights prevent writes but cannot enforce this ordering. Withhold mutable slices for an unverified peer. A trusted compositor can still stall or crash. Neither silence nor a timeout releases a slot. Require BufferReleased for redraw or a successful BufferUnregistered acknowledgement for orderly teardown. Without confirmation retire the slot (§3.2).

**Scope.** The core of MM0–MM4 covers the current single-core native system, its compatibility boundary, shared buffers, fault handling, pressure and reclamation. The SlateFS cache pilot and notification transport are separate from the first release. MM5–MM6 define separate entry gates for multicore and deferred allocation. Disk paging, memory compression, deduplication, huge pages, NUMA and a tracing collector are outside the first release. Memory recovery must not depend on disk paging, a writable disk, networking, a tracing collector or a responsive supervisor. The persistence test requires a writable disposable disk.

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
| [Storage spawn](../kernel/src/service/spawn.rs), [binary](../store/src/bin/userspace.rs) and [feature](../store/Cargo.toml) | The shipped v4 service has a fixed 8 MiB heap. The [SlateFS loop](../store/src/slatefs_loop.rs) exists behind `slatefs-service` but is absent from that binary. The 4 MiB [clean-cache budget](../store/src/slatefs_service.rs) applies only after [#550](https://github.com/DotNetGeek1/clean-slate/issues/550) wires the engine. |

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
| Object pin and chunk copy | Offset 6,000, length 0, valid rights | Accept one pin, call no visitor, change no bytes and release once. Reject offset 6,001 even at length 0. Protocol minimum sizes still apply. |
| V2 bind_and_queue | Valid header and attestation, offset plus capacity one byte past the live object | The shape check passes `u64::MAX` as length. Require the subsequent pin to refuse before queue submission. Assert unchanged queue depth, credits, wake count, pins and bytes. |
| V2 completion | Output including overhead exceeds accepted capacity | Refuse before an out-of-range copy. Settle the prior pin once. |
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

**Provider boundary (#772).** Keep [Syscalls](../runtime/src/sys.rs) safe. Scripted providers in nsh, the desktop shell and Playground and the window SDK must still compile under `forbid(unsafe_code)`. Seal a separate `unsafe trait TrustedMappings: Syscalls + private::Sealed` inside the runtime. Only Kernel and [FakeKernel](../runtime/src/fake.rs) may implement it, with reviewed backing and lifetime proofs. Require it wherever a provider address becomes a reference. Bind construction and use to the same live provider instance and mapping generation. A trusted call cannot bless an address obtained from another provider. Test compile success for ordinary providers and compile failure for untrusted conversion or an external marker implementation.

[SharedBuffer::bytes](../runtime/src/buffer.rs) must never expose an unrestricted mutable slice of shared memory. Use bounded fallible copies for ordinary transfers, including [storage](../runtime/src/storage.rs). Check alignment, initialisation, one allocation, length, address arithmetic, rights and stability through the last access. Audit safe `call` and `syscall` paths, duplicate handles, fake backing moves or drop, peer grants, in-flight I/O, remap, unmap and revoke. Close every route that could invalidate a live borrow, even from a second Kernel handle.

The [SlateFS client test](../store/tests/slatefs_service_client.rs) implements MAP with its own vector. Move backing and address conversion into the runtime's host FakeKernel. Make it available to the external integration test through a host-only dev feature. Expose a bounded test hook for scripted object requests and replies. Port the external fixture to that hook, preserve its failure cases and test refusal of a forged address. Keep the marker sealed. #772 supplies this boundary and a buildable transition for existing clients. #804 owns the drawing migration. Remove the last legacy path before enabling the safe API.

**Drawing handoff (#804).** [Client pixels](../runtime/src/compositor.rs) may expose a scoped mutable slice only for a drawable slot with one stable client mapping, one writer and no conflicting access. [Port transfer](../kernel/src/mm/shared_buffer/transfer.rs) gives the compositor read-only rights. Its [registration mapping](../compositor/src/compositor.rs) may stay installed and idle. A mapping alone performs no read. An independent read while the slice is live violates the [slice constructor's requirements](https://doc.rust-lang.org/std/slice/fn.from_raw_parts_mut.html). Do not assume an exception across processes or use [volatile access](https://doc.rust-lang.org/std/ptr/fn.read_volatile.html) for synchronisation.

Restrict the safe slot to the trusted compositor path. Exclude other delegates, client aliases and object I/O. End the write borrow before publishing an attach. Permit compositor copy reads only after publication and finish all reads before release. Test this ordering across redraw, damage, replacement and destruction. Where the protocol cannot guarantee it, withhold the slice and use synchronised, checked in-place operations.

[BufferReleased](../graphics/src/protocol/event.rs) contains only a buffer ID. Permit one outstanding use per ID on a connection. Freeze the slot on handoff until its release. FrameDone does not release it. Reject unexpected releases, drain queued events before ID reuse and retire ambiguous submissions. No wire sequence is assumed. A displayed single slot returns busy immediately on redraw. To reuse it, [detach with Attach(None)](../graphics/src/protocol/request.rs), commit and process release, or present a spare. Test progress without waiting on the blocked submitter.

**Registration teardown.** For a live connection, after release send UnregisterBuffer. Accept only the matching [BufferUnregistered](../graphics/src/protocol/event.rs) for that connection, request tag and ID as confirmation that the compositor has stopped using the registration. [The handler](../compositor/src/compositor.rs) rejects busy buffers and queues the acknowledgement after removing the entry and calling unmap. The [adapter](../compositor/src/bin/compositor.rs) currently ignores syscall results. #804 must check cleanup outcomes before acknowledging success or fail closed. An acknowledgement does not prove physical reclamation.

There is no crash acknowledgement. On [Error::Gone](../runtime/src/compositor.rs), missing acknowledgement or uncertain handoff, retire the old slot permanently. End client borrows, unmap locally and request [owner release](../kernel/src/mm/shared_buffer/syscall.rs). Retain any unsettled debt for kernel cleanup. Reconnect with fresh backing and a new connection generation. Never turn disconnect or a late event into permission to redraw the old buffer.

Keep the compositor's existing copy reads. Inventory the hand-built slices in [client.rs](../compositor/src/bin/client.rs) and [compositor.rs](../compositor/src/bin/compositor.rs). Run Documents, Terminal, Settings, Monitor, picker, shell, Playground and the [SDK template](../cs/templates/window/lib.rs). Allow no new surface-sized staging allocation or full-frame client copy (4,096,000 bytes at 1280 × 800 × 4). Apply §8's frame budget.

**Device handoff (#804).** The [scanout accessor](../compositor/src/bin/compositor.rs) currently relies on its callers. Make the safe accessor itself return [DisplayError::BufferBusy](../graphics/src/abi/display.rs) for an in-flight index before constructing any mutable slice, including from a cached mapping. A successful present freezes that index after the drawing borrow ends. Keep the guard and all submissions under one exclusive presenter. Reconcile [present state](../compositor/src/present.rs) with PRESENT_STATUS, including on presenter replacement. Require completion for the submitted sequence on the same output or a confirmed quiescent reset before reuse. A wake, stale completion, mode change or client BufferReleased is insufficient. On uncertain status, reset or device failure refuse affected access until ownership is known.

This reuse rule depends on [the display backend's copy contract](../kernel/src/device/display/mod.rs). Completion means the last source read has finished, including asynchronous copies. A page flip can leave the submitted buffer on screen after completion. Before admitting such a backend, require an explicit source-release signal or fence after scanout switches away. Keep the displayed index busy until then.

Test the accessor directly with delayed device reads. The busy index must yield no reference, the other idle index remains usable and the first becomes writable after confirmed completion. Cover rejected presents, stale status, reset, presenter restart and invalid indices. Keep #781's backing pins separate from write permission.

A lease that permits a Rust reference must prevent conflicting remap, unmap and revocation for its entire borrow. If a client can retain the borrow indefinitely, use copies or terminate and quiesce that client before forcibly withdrawing the mapping. A backing pin alone prevents reuse, not aliasing or loss of the virtual mapping. Review [Rust's mutable slice safety requirements](https://doc.rust-lang.org/std/slice/fn.from_raw_parts_mut.html) at each constructor.

### 3.3 Faults and unsafe boundaries

- Keep page-table mutation, user copies, mapping-to-reference conversion, allocator internals, assembly and device memory access in named modules. Require each unsafe entry point to state bounds, alignment, lifetime, aliasing, synchronisation, failure and caller obligations. Prefer safe decoders and fallible slice access for wire formats.
- Enforce non-executable data, read-only code and no simultaneously writable and executable aliases of the same user backing. Review loader transitions and physical aliases. Retain stack guards and high-water checks. Large stack growth must probe intervening pages or be refused.
- A malformed request produces a recoverable status. An invalid user instruction or protection fault is attributed to the offending instance and follows its teardown policy. A kernel invariant failure must stop unsafe reuse and preserve bounded diagnostics. Never resume through an unverified kernel access.
- Reinitialise backing before exposure to another owner. Debug poisoning, red zones and sampled guard pages help diagnose defects. They do not establish the public bounds guarantee.

### 3.4 Keeping the boundary enforceable

Use Rust's `forbid(unsafe_code)` in new pure protocol and range-checking modules. Keep unavoidable raw operations in small reviewed adapters. In CI, flag new raw slice construction, unchecked indexing, pointer copies and direct user-memory access outside those adapters for review. Track the module, safety argument and test for each exception. Treat this inventory as a review aid. A text scan cannot prove soundness.

For each public decoder and transfer path, exercise generated lengths and operation sequences against a simple byte-array reference model. Require the release and debug builds to agree on every accepted range. Include empty inputs, integer limits, overlapping aliases, short final pages, cancellation and slot reuse. Record failing seeds as regression cases. A valid transfer must change exactly the intended bytes. Rejected transfers must leave bytes, mappings and charges unchanged apart from diagnostics. Use a host-only Rust `cargo test` harness in debug and release. Generate 10,000 cases per boundary family with xorshift64 (left 13, right 7, left 17, seed 0x51A7E). Mix fixed edge values with stateful sequences of 1–64 operations. Print seed, case and operations, shrink by deleting operations while failure persists and retain the minimal replay. Prove the oracle catches an injected one-byte overrun.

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

**Decision (#776).** Use the existing private page tables as the sparse index for the first implementation. Do not allocate a permanent parallel array of virtual and physical pairs. [OwnedUserMapping](../kernel/src/mm/address_space.rs) duplicates the leaf address and frame. Today UNMAP reverse-searches and shifts that array while PROTECT scans it for membership. MM0 #801 records comparisons, moved entries and latency for oldest, middle, newest and seeded random addresses, dense and sparse, at 512, 513 and near the 16,384-page ceiling. Separate lookup, translation invalidation and free costs.

- Reserve an audited software bit for OWNED on present 4 KiB private leaves. Confirm the selected bit is free across supported configurations before use. Only `map_process_page` may set it after ownership transfer. Require it on unmap and protection edits. Preserve it when rebuilding flags in `set_process_page_writable`. Never copy it blindly across roots. Recreate it on successful child allocation.
- Walk populated branches by virtual address with a fixed-depth cursor. Visit owned leaves only. User accessibility alone is insufficient. Exclude inherited supervisor roots, shared carve-out tables, shared-window and orphan zero mappings, huge leaves, MMIO and borrowed aliases. Slot zero mixes private and supervisor structures. Keep the existing guards and the requirement to remove the shared window first. Stop on an unexpected owned alias or, after #774 integration in #783, an inconsistent frame tag before freeing anything.
- Audit loader, spawn, native MAP, Linux brk/mmap and [fork](../kernel/src/mm/fork_clone.rs) against the current ownership list in a test-only comparison build. Include the separate [M3 entry mapping path](../kernel/src/selftest/m3_entry.rs). Never assume that every private-looking address owns its frame. Compare exact sets, loan exclusions and original flags. Production cutover requires agreement, including partial construction and rollback.
- Replace indexed fork, stack inspection and teardown consumers with one-pass cursors and maintained counts. Remove fork's large-pool preflight. Address order does not encode insertion order. #776 alone replaces `unmap_last_user_mapping` in [loader](../kernel/src/mm/image_loader.rs) and fork rollback with a bounded transaction-local run journal or destruction of a wholly unpublished child. Pre-reserve journal capacity before editing. Replay only acquired entries in reverse. Never rescan from the root for each successive index. #790 validates inputs and fault-tests the observable rollback contract against either implementation. It leaves the rollback mechanism untouched.
- Retain independent tracking of owned page-table frames, spilling beyond the 64-entry inline cap into charged frame-backed blocks. Allocate directly, reserve rollback space, never recurse through the target mapping and retire tables after invalidation. If a software bit cannot be preserved or a mapping path cannot prove ownership, block cutover and record the failing trace and measured cost of a sparse side index before changing this decision.
- Keep virtual regions sorted, non-overlapping and coalesced only when protections, backing and ownership agree. Keep the existing 64-run native ABI limit initially. A partial unmap or protect can require a split. Reserve that entry first.
- Free empty leaves and page tables after invalidation. Iterate populated branches for teardown. Finish ordinary exit synchronously. Bound only genuinely deferred work per pass and retain its cursor. Measure sparse and dense overhead, including old fixed tables removed from the image.
- First prove more than five large spaces at current limits. Raising the 64 MiB ceiling later requires a separate change covering the native budget, layout, loader, page-table tracking, compatibility ABI, snapshots and admission tests.

### 4.3 Transactional mapping operations

Validate the complete range and reserve data frames, table frames, metadata and budget. Prepare zeroed backing off the visible path. Publish only a fully initialised mapping under exclusive address-space mutation. On failure restore prior permissions, translations, records and accounting. Retire any briefly visible frame through the normal invalidation path.

UNMAP and permission reduction first exclude conflicting access, remove or restrict translations, invalidate cached translations, then release old references. Quiesce user execution during multi-step edits when atomic visibility is required. QUERY observes a committed version. A new image is prepared before replacing the old one. Charge both while they coexist. A failed replacement leaves the old image runnable.

Preserve syscall 23's `EINVAL`, `EEXIST`, `ENOSPC` and `ENOMEM` distinctions. For example, exhausted native region capacity and a lack of physical frames have different remedies. Keep syscall 16's existing status mapping and Linux personality error translations. Extend reporting via [resource snapshots](RESOURCE-OWNERSHIP.md#6-observation-and-proof). No silent change to old layouts.

## 5. Heaps, pressure and recovery

### 5.1 Reclaim what can actually be returned

For the native heap, track live blocks per chunk and size class. Keep free lists local to a chunk or unlink every free block before returning it. Existing chunks can contain more than one class. Never unmap a partially occupied chunk or leave an allocator link in returned memory. Keep allocator bookkeeping outside the retiring span. If UNMAP fails, restore the chunk to a consistent reusable state and retain the charge. Bound the warm spare pool and drain it on pressure. The current [MemoryPages::unmap_pages](../runtime/src/heap.rs) discards the syscall result. Make the internal page-source operation fallible. Require the expected count before crediting it. A short success is an invariant failure. Never relink a possibly unmapped block. ArenaPages returns arena capacity only.

A process can free an object to its heap without returning any physical pages. Report live allocation bytes, free bytes inside retained chunks, mapped pages and pages actually released separately. Measure fragmentation under alternating sizes and long-lived small objects. Prefer fallible allocation for optional work. Preserve the existing controlled process exit on unhandled runtime exhaustion.

**Separate the measurements.** #769 records the shipped desktop's shortage and service startup costs. There is no SlateFS cache occupancy on that image. On identical idle, burst and save traces, #778 measures native 16-page chunks before and after direct local trim. Separate partially live chunks, warm spares, already returned large allocations, region splits and actual frame deltas.

**Separate storage evidence (#798).** After [#550](https://github.com/DotNetGeek1/clean-slate/issues/550), run its native v2 test program on an experimental SlateFS disk. Confirm engine selection, exercise acknowledged writes and reboot, and measure occupancy and dirty-plan headroom under #719. Evict clean entries in the fixed-heap control and confirm zero returned frames. Repeat #769's startup measurements here. The first-release Documents test in #783 uses v4 independently. [#551](https://github.com/DotNetGeek1/clean-slate/issues/551) enables a later Documents-on-SlateFS run. [#554](https://github.com/DotNetGeek1/clean-slate/issues/554) owns default cutover.

**One pilot configuration for both disks.** The [v4 limit](../service-fixtures/src/storage_service.rs) is one third of 8 MiB, or 2,796,202 live bytes. Keep that constant, the [SlateFS 8 MiB assertion](../store/src/slatefs_service.rs) and the 4 MiB cache cap. The fixed heap and [native window](../native-abi/src/memory.rs) are disjoint. Use one contiguous virtual window with a fixed base and a variable backed prefix.

1. Add a proposed `STORAGE_SERVICE_MODE_OBJECT_SERVICE_NATIVE` to the [manifest](../service-fixtures/src/manifest/storage.rs), [role validation](../service-fixtures/src/manifest/table.rs), [spawn path](../kernel/src/service/spawn.rs) and [service dispatch](../store/src/bin/userspace.rs). Select the mode once for the entire pilot, independent of disk. Keep the same binary and launch path. Preserve the original object-service mode with its fixed heap and zero grant as control. Leave fixture modes alone.
2. In that mode skip the fixed heap, zero its bootstrap fields and grant `memory_pages: 2048` through [service control](../kernel/src/service/control.rs). This is a ceiling. Before allocating, MAP only the lower 1,024 pages at [NATIVE_MEMORY_WINDOW_BASE](../native-abi/src/memory.rs) with MEMORY_MAP_FIXED. Check the address and initialise the [free list](../store/src/heap.rs) on those 4 MiB. Detection needs a sector vector. Keep the adjacent 1,024 pages vacant by excluding other allocations there. No initial upper mapping or UNMAP.
3. **v4** requires the full 8 MiB. After positive detection and before mount, writes or readiness, admit the remaining cost and MAP 1,024 pages at base + 4 MiB with the same writable protection and MEMORY_MAP_FIXED. Verify the address and [coalescing](../kernel/src/process/native_mem.rs). Extend the allocator once, preserving live blocks and updating capacity. On collision, shortage or extension failure, unwind only acquired resources, report startup failure and apply bounded restart policy. Never mount with a smaller heap. Test a near-full disk, a commit at the aggregate limit, refusal one byte over and reopen after restart.
4. **SlateFS** starts on the lower half. Add a pilot switch to [service mount](../store/src/slatefs_service.rs) that bypasses cache insertion until readiness. Then grow it on demand. Prove that indexes, the reverse slot map, scratch, held payloads, dirty plans and abort fit the lower heap under #719. Unknown or damaged media must follow #550's detection and refusal rules.

Size #775's protected replacement allowance from #798's measured minimum-ready path for the detected engine, including non-heap costs. Start with detection capacity. Admit and protect the v4 increment before declaring v4 ready. Retain it across same-engine restarts. Revalidate on engine change. SlateFS optional cache growth has no replacement guarantee. Test v4 increment failure on a cold start and replacement. Measure the fixed control, detection, readiness, idle, cache fill and trim separately. Never count unallocated pages as reclaimed.

**Exact LRU with a dense cache (#798).** The [cache](../store/src/slatefs/cache.rs) holds validated 4 KiB node pages. Raw and payload reads bypass it. Reads copy out, so no caller holds a slot across a move. In the pilot replace individually boxed bytes with slot indices into the upper window. Keep page-to-slot, slot-to-page and LRU order in the lower heap. Keep n residents packed at the front of m backed slots, `0 ≤ n ≤ m ≤ 1024`. Reuse spare slots before appending one writable page at the mapped end with MEMORY_MAP_FIXED. Check the returned address and initialise validated bytes before publishing a slot. Full-cache replacement reuses the exact oldest slot. On invalidation fill the hole from the last resident without touching its recency. No interior UNMAP.

1. At a service safe point, for target t pages set `k = min(t, m)` and `cut = m − k`. Mark and remove exactly `max(0, n − cut)` oldest entries as a batch, without per-victim swaps. This consumes unused backing first. If k is zero, return without a syscall.
2. Move surviving nodes above or at cut into holes below cut, once each. Update both indices and preserve page number, generation, checksum and LRU tick. Copy at most k pages, allocate nothing and expose no intermediate state.
3. Issue one UNMAP for the k-page suffix. Require exactly k returned pages before crediting the full trim. On refusal keep the compacted entries and mapped slack. On unexpected counts stop cache access and reconcile mappings before reuse. A failed append bypasses caching. Check that data copies, metadata changes and UNMAP fit the bounded service pass. Include these costs in the trial. Adjacent growth and tail removal keep a single native run under the 64-run cap.

Preserve #557 validation and [disk semantics](SLATEFS-CORE.md). Compare against the existing cache's victim order, survivors, subsequent hits and invalidations. Test one-page trims, all pages, spare slots, repeated refill and scattered oldest entries. With 1,024 residents and odd slots coldest, trimming 512 moves 256 survivors and releases one contiguous suffix. Record copies, bytes, region high water, data and table deltas and elapsed time. Report any infeasibility and retain the control.

**Decision only (#802).** Require #779 and completed #778 and #798 reports. A documented capacity failure is a no-go. Missing evidence is undecided. Before testing, fix X and an interval T of at least two ticks. Use five paired constrained runs with identical workloads and caps. Compare local-only recovery to test-only dispatch of the actual §5.2 target sequence through local trim hooks. Use identical starting occupancy and LRU order. Include compaction, refill misses, wake, polling and dispatch costs, storage-heavy workloads with both zero-yield and exhausted apps, and unrelated-release controls. Unlimited direct trim is only an upper bound.

Require at least four pairs to reach X by T with verified additional net returns covering the measured shortfall. Require the pooled §8 budgets and no v4 regression. Record a go or no-go with traces and costs. On go #780 alone implements and validates the wire path against the same workload. On no-go close #780 as not planned with the decision link. Neither outcome gates #783.

### 5.2 Pressure controller

Use available physical capacity after protected reserves and outstanding unbacked commitments. Never subtract a reservation twice if specific frames are already set aside. Track independent scarcity signals for contiguous runs, pins, mapping metadata, region slots and per-account quotas. A single process exceeding a budget cannot trigger eviction of unrelated applications.

At boot calculate a protected floor from measured worst-case concurrent exit, fault, wakeup and essential service recovery requirements. Include metadata and notification slots. Preallocate resources needed to release memory. Ordinary clients cannot consume the floor. If a boot profile cannot support it, refuse that profile with a diagnostic. Expose the chosen values for repeatable tests.

#769 measures storage and compositor cold starts and ordinary synchronous restart separately. For the overlap test, record each service's pre-exit private data and table frame counts. In a test-only run, after normal teardown reserve the same counts as detached allocator-owned frames before allowing restart. Keep that synthetic load through readiness or rollback, then release once and reconcile. Trace the hold separately from real outstanding pins. No live owner mapping survives. Use the measured high water for #779's floor and the incremental startup cost for #775's single replacement, including slots, metadata, wake and fault work. Repeat separately for v4 and cache-disabled SlateFS in #798 before enabling the pilot.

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

**Execution owner (#779).** Keep [exit teardown](../kernel/src/process/domain.rs) synchronous for immediately releasable resources. A 64 MiB exit must not queue 16,384 frames for tick-by-tick disposal. Measure its duration and immediate frame delta. Keep genuinely pinned debt until completion and retain existing release paths.

Kernel MM adds the missing maintenance hook. Cover return to user after syscall, interrupt and resumed dispatch, and [idle](../kernel/src/sched/idle.rs) before halt. Enter after scheduler borrows, locks and user-copy windows close. Allocation and timer paths only mark pending maintenance. Enforce admission immediately. Per pass sample once, advance one bounded ready deferred record (at most 16 frames) and, if #780 is enabled, signal at most one subscriber. Use preallocated rotating cursors. Skip unready records until completion. Recheck pending work atomically with idle sleep and arm the next tick for unfinished ready work. Test re-entry and lost-wake races. Never allocate, wait or call a service here.

No new thread or task slot. SlateSched accounts for kernel maintenance separately and dispatches existing threads. Applications and storage trim their own backing. Kernel refusal and retirement must still work with all participants stalled or the entire transport disabled.

### Proposed interface changes

Names describe proposed operations. Assign and test wire numbers in the ABI change. Keep existing operations, reserved fields and error meanings intact. No new top-level syscall number is needed for this design.

| Surface | Contract and owner |
|---|---|
| MEMORY (23), #780 after a go | PRESSURE_SUBSCRIBE binds application delivery. Storage opts in through its first accepted SERVICE_NEXT. Allow one binding per incarnation. PRESSURE_READ returns epoch, level, assigned target in 4 KiB pages and absolute monotonic deadline. PRESSURE_REPLY carries epoch, newly reusable local bytes retained and pages successfully unmapped this round plus `pages_still_returnable` after the trim. These quantities are disjoint. The last field is a scheduling hint, never a refund. Accept one reply per binding and epoch. Detach applications on unsubscribe, set destruction or exit. Storage mode lasts until instance teardown. Reject stale generations. |
| Application [WORK_SET (20)](../native-abi/src/work_set.rs), #780 | Bind an unused sticky WAIT bit on an existing caller-owned set. Publish the record before signalling and recheck the epoch after consuming the bit. [16 sets](../kernel/src/sched/work_set.rs) serve up to 24 processes. Do not reserve a set per process. Reject collisions or exhaustion cleanly and retain local trim. |
| Storage [SERVICE_NEXT](../kernel/src/capability/object.rs), #780 | Authenticate the live storage service. Publish a sticky pending epoch and call `wake_object_service` on `OBJECT_SERVICE_WORK_KEY` as for stop. Extend [SessionEnds::fix_mode](../kernel/src/capability/object_session.rs) to fix both session-end and pressure bits on the first accepted call. Reserve the binding before committing mode. Refuse later changes without side effects. Add a distinct opt-in result. No work set, synthetic request, stop code or artificial timeout. |
| Runtime and storage, #778 / #798 / #780 | Add a fallible local trim(target_pages) entry point returning local bytes, confirmed unmapped pages and a separate estimate of remaining returnable pages. It uses existing MEMORY UNMAP. It grants no power to unmap a peer. Integrate a storage safe point between requests and support direct local calls even if notification is deferred. |
| [RESOURCES (28)](../native-abi/src/resources.rs), #782 | New opt-in SELF_V2 and SYSTEM_V2 operations with version, record length, sequence, cursor and truncation indicator. Preserve SELF isolation and SYSTEM OBSERVE. Include pressure, frame returns, local reuse, debt, replacement allowance and failed-admission reasons. #795 handles version fallback. |

**Storage dispatch.** Preserve ordinary request, session-end and stop handling. On an otherwise empty queue check pending pressure after stop and before timeout or parking, including RestartSyscall and RetrySyscall. Atomically consume the notice on delivery and retain the record for READ until superseded or expired. [The service loop](../store/src/slatefs_loop.rs) polls PRESSURE_READ once after every completed request or session-end event and before asking for the next one when opted in. Serve at most one trim batch per poll. The idle path blocks without polling. Handle the same epoch once. Trim a bounded batch, reply and resume with the original absolute deadline. An expired deadline must get its turn before another pressure batch. Test a service already asleep indefinitely with no request, a timed wait, simultaneous stop, busy traffic, teardown and restart. Old clients never see the new result.

**Round allocation.** At Low or Critical snapshot the live bindings. Use two rounds within one T. Give each round its own epoch. The first deadline is halfway through T rounded down to a tick. The final deadline is the original start plus T. Compute `D = max(0, X − H)` at each round. Stop at zero or with no eligible bindings. Never wait for replies on the allocation path. Coalesce repeated samples and invalidate targets on state change. Retain verified yields across Low/Critical transitions within T. Do not extend the deadline on a level change.

- Round one divides D equally with rotating remainders. Skip zero targets. At the first deadline remeasure H. Accept one timely reply per original live binding and epoch. Exclude departed, replaced, stale and silent recipients. Derive progress only from net free frames.
- Report `pages_still_returnable` in 4 KiB pages that could be unmapped at the next safe point. Count only whole idle native chunks beyond the warm reserve or removable mapped slots in the dense node cache, including spare tail slots. Exclude unbacked capacity, dirty or pinned data, local-only reuse and pages already returned. Report zero when unknown. A hint grants no authority and may become stale.
- In round two let `cap = min(pages_still_returnable, currently mapped native pages)` and `weight = min(reported unmaps, kernel-observed successful unmaps for this binding this round, cap)`. Exclude zero weights. When none are positive, probe only still-live bindings skipped for a zero first target, equally and capped by current mappings. Stop if none qualify.
- With positive total weight W, compute `floor(D × weight / W)` in widened arithmetic. If a quotient reaches its cap, assign that cap, subtract it from D, remove that participant and recompute. This takes at most one removal per binding. Otherwise assign the quotients and distribute leftover pages by largest fractional remainder with rotating ties. Leave an uncovered deficit explicit if capacity runs out. Recheck before trim and count actual whole-chunk overshoot. After T wait for a new shortage or material change.

**Deterministic replay (#802).** Run [the host model](../xtask/tests/slatemm_pressure.rs) with `cargo test -p xtask --test slatemm_pressure -- --nocapture` and attach the output to either decision. With 160 pages and 16 bindings each first gets 10. Storage starts with 1,024 pages and one synthetic app has 10. Both return 10 while the others yield zero. Yield alone splits 140 into 70 and 70, recovering only 90 overall. Remaining capacities of 1,014 and zero direct all 140 to storage, recovering 160. If only storage returned 10, it gets 150. If the app instead frees a whole 16-page chunk, storage gets 134. The host sweep checks linear proportionality as well as conservation and caps. Yields 1, 2 and 3 must divide 60 into 10, 20 and 30. With a four-page first cap, 54 divides into 4, 20 and 30. The paired runs in §5.1 still establish real returns and timing.

Verify progress using actual free-frame deltas. Replies are hints. A missing subscriber, exhausted wait table, lost reply or unsupported extension cannot stall allocation. Permit at most one retry after measured progress on a waitable path.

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

MM and RO identify work areas. Only the direct issue prerequisites below impose ordering. [Resource ownership](RESOURCE-OWNERSHIP.md#first-implementation-slices) uses the same graph. [Epic #767](https://github.com/DotNetGeek1/clean-slate/issues/767) tracks the implementation and [milestone #22](https://github.com/DotNetGeek1/clean-slate/milestone/22) rolls up all phases. The 31 children comprise 25 first-release tasks through #783, three storage and notification tasks (#798, #802, #780) and three MM5–MM6 follow-ups. #550 is external to the core. #776 can deliver six spaces after #801 alone.

| Work | Direct prerequisites | Evidence |
|---|---|---|
| #769 MM0 / RO1 | Start here | InstalledAppPolicy measurements and census for #770, #774 and #782, startup and shortage profiles for #779, #775 via #770 and #798. |
| #801 MM0 costs | Independent | Five-table ceiling, UNMAP and PROTECT scans and high-memory free cost. |
| #789 shared account, #771 object bounds, #778 native trim | Independent | Account identity, boundary tests and measured chunk returns. |
| #777 ports, #793 storage, #794 network, #781 pins, #796 tasks, #797 grants | Independent | Local fixtures and actual terminal events. Reconcile with the census at #783. |
| #770 ownership trace | #769 | Pin lifetime through owner death. |
| #774 allocator | #769, #801 | Bitmap, frame tags and measured overhead. |
| #776 sixth space | #801 | Owned leaves and sole ownership of loader and fork rollback. |
| #772 mapping providers | #771 | Trusted conversions, ordinary transfers and the SlateFS test provider. |
| #804 window drawing | #772 | In-place rendering, trusted release ordering, guarded scanout and full stride padding. |
| #773 network, #790 loader, #791 Linux, #792 VirtIO | Each after #771 | One checked boundary family per issue. |
| #775 reservations and replacement | #770, #789 | Derive InstalledAppPolicy from #769, admit the double-buffer fixture and bound restart charges. |
| #779 kernel pressure | #769, #774 | Floor, refusal, transitions and new maintenance hook. |
| #798 independent storage pilot | #550, #769 | Lower-first startup, v4 capacity, exact LRU and dense tail returns or documented infeasibility. |
| #802 decision only | #778, #779, #798 | Replay capped targets and measure dispatch. Publish evidence for either outcome. |
| #780 optional notification ABI | #802 | Implement and retest only on go. Close as not planned on no-go. |
| #782 observation | #769, #789 | Versioned counters and old reader compatibility. |
| #795 monitor | #782 | Display and fallback. |
| #783 MM4 core integration | #773, #775, #776, #777, #778, #779, #781, #790–#797 and #804 | Combine growth, v4 recovery and persistence checks independently of the storage pilot. |
| #784 MM5, #785 and #786 MM6 | #784 follows #783 with joint SCH6 enablement. #785 follows #784. #786 follows #785. | Concurrent invalidation, demand allocation and copy-on-write. |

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
| `test-mm-accounting` | Fail each reservation, allocation and publication in turn. Repeat close, force launch rollback, hold a pin across owner death and inject a late completion. Admit the [InstalledAppPolicy two-buffer fixture](RESOURCE-OWNERSHIP.md#shared-application-account) and test each limit independently. Exactly one final release. No uncharged residue. |
| `test-mm-growth` | #776 holds six spaces at 513+ pages each, compares dense and sparse maps and exhausts metadata, frames and region slots independently. #783 joins #776 with #774 via #779 and with #775. Cross-check owned leaves against frame tags, reject an injected mismatch before free and test per-app quota separately. |
| `test-mm-pressure` | Core #779 replays §5.2 and tests refusal, idle and synchronous 64 MiB exit. #778 verifies partially live and empty chunks. #783 tests both without transport. Separate #802 trials use weighted targets. On go #780 repeats them with real delivery, including stalled participants and pressure-only storage wakes. |
| `test-system-memory` | Run #783 on the default v4 desktop with a writable disposable disk. Keep #798's native v2 evidence separate. Record machine-readable summaries for each. |

### Integrated workload

1. Boot the v4 desktop for #783 with notifications disabled at the existing 512 MiB reference size and a constrained profile. Use a deterministic allocator cap above the measured boot floor when reducing guest RAM would prevent boot. Record actual RAM, cap, reserves, build and seed. Warm caches, then snapshot at idle.
2. In Documents, open a known file and make an unsaved edit. Run a second client that allocates mixed sizes, transfers a preview, queues I/O and approaches its budget. Save while pressure is active. Force that client to exit with a transfer outstanding. Repeat with the receiver exiting first.
3. Verify that the desktop accepts input, the viewer cannot reach revoked backing and a restarted client cannot use the old token. Hold an object I/O pin for a known interval. Account for it during the delay, release it and wait for a bounded drain checkpoint.
4. Run 100 launch and teardown cycles in the integration gate and 1,000 in an extended run. Check each settled cycle against the warmed baseline, accounting separately for named, capped caches, legitimate persistent changes and timed state. Require zero unexplained frames, handles, table slots, pins or commitments. Reboot and compare saved file bytes.
5. Report peak and settled RAM by class, metadata bytes per mapped page, table occupancy, allocation failures by cause, page returns, synchronous cleanup time and desktop latency. Missing counters or an unbounded wait fail the gate.

**Proposed latency limits.** Use five alternating reference/candidate boot pairs per profile on one host with matched builds, clock, instrumentation and workload. Pool at least 1,000 warmed input-to-present samples and frame intervals plus 100 synchronous 64 MiB exits per build and profile. Report median, p95, p99 and maximum. Require p95 ≤ 1.05 × reference p95 + one clock quantum for all three metrics. Only input and frame intervals also require p99 ≤ 1.10 × reference p99 + one quantum. Exit p99 is diagnostic. Record the quantum and reject a clock too coarse to resolve the reference p95.

For #802 and #780 measure input and frame intervals on the companion v4 desktop. On the experimental disk substitute 1,000 native v2 request-to-completion samples at the same p95 and p99 limits. Use matched controls for each disk. Never count a v4 save as a SlateFS result.

**Rollout.** Land observation first. Compare old and new counts before enforcing new budgets. Exercise the sparse implementation in test builds alongside the current implementation on identical traces. Switch the default only when release gates pass. Revert a regression by rebuilding with the previous path and rebooting. Never change backing representation under live mappings. This work requires no SlateFS disk-format migration.

**First change to implement (#769).** Instrument unchanged boot, warm desktop, burst, save, fault and drain profiles at 512 MiB and the constrained size. Record peak deficit to the proposed exit watermark, simultaneous startup and restart costs (§5.2) and the §8 timing baseline. Run #801 independently for both linear walks, array shifts, five-table failure and high-memory frees. #770 extends the census to two holders and a test-held object pin. After owner death deny the viewer the original bytes. Drop the pin, drain pending frees and verify exactly two backing frames return once, counting table changes separately.

**Fork regression for #776.** Run `cargo xtask test-m9-syscall-fail-closed` and check the exact [ordered M9.C marker](../xtask/src/main.rs#L448) `[M9.C] fork copied a 56 MiB address space and released it OK`. Keep the neighbouring failed mmap/brk and release checks.
