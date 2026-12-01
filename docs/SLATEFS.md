# SlateFS — native, temporal, capability-scoped filesystem

**Status:** Proposed architectural specification; not an implemented filesystem  
**Date:** 2026-12-01  
**Working name:** SlateFS  
**Scope:** Clean-Slate native persistent storage

## 1. Vision and design contract

SlateFS is a first-class filesystem designed around a Git-inspired commit model, native capability security, indexed discovery, privacy and recoverability. It is not Git running underneath a filesystem, nor does it require applications or users to manually commit their files.

The central idea is that a file is an independently identifiable object; its name and folder are properties, not its identity. Every durable change publishes a consistent committed state. Unchanged data is shared using copy-on-write (CoW). Eligible historical revisions and named checkpoints can be retained, and independent writable branches can support safe experiments, updates and repair.

Separate five concerns: physical storage (where bytes reside), logical identity (which object), organisation (folders and collections), discovery (finding authorised information) and authority (who may see, change, version, restore or erase it).

**Core invariants:**

- Persistent system-owned files MUST have mandatory bounded history.
- User-owned data MUST have independently configurable history and privacy controls, including history purge and permanent deletion.
- Atomic transactions and crash recovery MUST work even when retained history is disabled.
- Current revocations, privacy restrictions and permanent deletions MUST survive data rollback.
- No ambient global namespace, global search, or raw-block authority for ordinary apps.
- Native storage is handle-relative, outside the kernel, local-first, event-driven and bounded.
- Identity, content hashes, search results and saved queries do not grant authority.
- Every supported guarantee MUST have measurable acceptance evidence; do not claim unimplemented erasure, integrity, performance or recovery properties.

**MUST**, **MUST NOT** and **SHOULD** specify target behaviour. Engine selection, on-disk encodings, numeric retention defaults and wire identifiers remain subject to FS0 review. This proposal synthesises prior art with Clean-Slate's architecture; it is not a claim that versioned, semantic or capability-oriented storage is individually novel.

## 2. Current foundation and migration pressure

Baseline: main commit [6ed5688](https://github.com/DotNetGeek1/clean-slate/commit/6ed568877379fcf4611f7b4f578a9ae2f18f6849), following [PR #520](https://github.com/DotNetGeek1/clean-slate/pull/520).

The M5 prototype already provides a transport-independent block contract, an isolated storage service, stable 64-bit IDs and creation epochs, CRC-32C, redundant superblocks and alternating committed arenas. Store format v4 (CSO1) has native handle-relative folder trees and v3 migration. The platform has private app state, a privacy ledger, explicit file/directory capabilities and service restart infrastructure. Preserve these strengths.

The current store is deliberately not a general-purpose filesystem:

| Current limitation | Consequence |
|---|---|
| Live payloads resident in service memory | Total data bounded by heap, not disk |
| Whole live payload plus object table rewritten on commit | Write amplification scales with total stored data |
| Child lookup scans object table | Lookup cost grows with unrelated objects |
| Two full alternating payload arenas | Approximately half disk capacity available for live data |
| 32-byte names, 16 folder levels, at most 65,536 objects | Prototype-scale API and format limits |
| ~2.67 MiB service live-payload budget (8 MiB heap) | Increasing app-side buffers cannot solve large-file scalability |

See [Architecture — M5 storage layering](ARCHITECTURE.md#m5-storage-layering), [Security & Privacy](SECURITY-PRIVACY.md), [Native SDK & Applications](SDK-APPLICATIONS.md) and [Roadmap](ROADMAP.md).

Existing implementation boundaries: block/ contains the block contract and fault backend; store/ contains the transport-independent store; runtime/src/storage.rs and native-abi/src/{object,directory}.rs expose native storage; kernel/src/capability/object.rs mediates grants.

Keep [#462](https://github.com/DotNetGeek1/clean-slate/issues/462) and [#463](https://github.com/DotNetGeek1/clean-slate/issues/463) folder work, [#464](https://github.com/DotNetGeek1/clean-slate/issues/464) private state and [#509](https://github.com/DotNetGeek1/clean-slate/issues/509) app-facing grants. Review [#465](https://github.com/DotNetGeek1/clean-slate/issues/465) large-file implementation before another whole-buffer/heap increase. Continue [#466](https://github.com/DotNetGeek1/clean-slate/issues/466) folder UX and [#467](https://github.com/DotNetGeek1/clean-slate/issues/467) crash testing against stable public paths. [#458](https://github.com/DotNetGeek1/clean-slate/issues/458) file picker and [#487](https://github.com/DotNetGeek1/clean-slate/issues/487) durable revocation are related dependencies.

## 3. Service boundaries

```text
Native apps           Linux personality       Windows personality
       |               scoped path view        scoped path view
       +------------------------+----------------------+
                                |
                     Capability-bearing IPC
                                |
                    SlateFS userspace service
                +---------------------------------+
                | Object / namespace API          |
                | Transactions / named roots      |
                | Retention and policy            |
                | Metadata indexes / change feed  |
                | Allocation, extent I/O, CoW     |
                +---------------------------------+
                        |                   |
                 Block contract       Authorised event feed
                        |                   |
                Driver domain         Search, repair, audit
                VirtIO / NVMe          (isolated services)
```

The kernel provides capabilities, IPC/shared buffers, scheduling, device isolation and bounded I/O primitives. It MUST NOT own filesystem naming, allocation, indexing, parsing, merging, versioning or retention policy. Only the designated storage/driver service receives raw block authority. The service consumes attested caller identity and scope, not claims supplied by the app. Trust boundaries and restart semantics must be explicit.

Transport-independent engine code must be host-testable through the existing block contract. Real hardware and QEMU traverse the same persistence path. Use interrupt-driven completion, cancellable blocking waits and bounded queues; no busy-spin or continuous polling to detect storage completion or changes. Budget CPU, buffers, cache, transactions and subscriptions, with back-pressure.

Complex extractors, full-text/AI search, merge helpers, replication and repair policies are isolated services with narrow grants. Their failure must not corrupt the filesystem or prevent ordinary storage. No mandatory network, cloud account or telemetry.

## 4. Object identity, namespace and metadata

Three kinds of identity are intentionally separate.

| Identifier | Meaning |
|---|---|
| Object identity | Logical file/folder: volume identity plus persistent ID/creation epoch; stable across ordinary edit and move |
| Revision identity | Immutable version of an object's record and content mapping |
| Content identity | Cryptographic digest of canonical bytes or chunks; not a grant or object owner |

Identical bytes can belong to separate objects with different histories, ownership and permissions. Copy normally creates a new object ID; rename/move preserves it. Replacement of a destination must never redirect a stale destination grant to the replacement object. IDs/epochs MUST NOT be reused across delete/recreate, restart, rollback, migration or branches within the identity domain. Use durable non-rollback allocation or an equivalent uniqueness scheme. References bind to an authorised view as well as object incarnation. Guessing IDs or hashes must not expose existence or content.

An object record conceptually includes identity, kind, name/parent edge, current revision, logical length, extent root, creation/modification information, trusted storage class, effective policy and typed attributes. A durable commit sequence orders events even without valid wall-clock time. Mark unknown wall time rather than inventing precise dates.

Native folders remain real, acyclic, handle-relative trees with unique names in one parent. No parent escape or global path lookup. Logical collections can reference one object from multiple views without creating duplicate payloads or additional grants. Specify Unicode validation, normalisation/collation, case handling, maximum name/depth and personality mapping before format freeze. Candidate native name limit: 255 UTF-8 bytes, case-preserving rather than silent lossy conversion. Legacy names and collisions need predictable handling.

## 5. Commit graph: Git principles, filesystem semantics

| Git | SlateFS |
|---|---|
| Blob | Immutable data extent/chunk |
| Tree | Immutable object, directory, extent and index roots |
| Commit | Coherent committed generation and lineage |
| HEAD | Durable named view or branch head |
| Tag | Named retained checkpoint |
| Branch | Independently writable authorised dataset view |
| Diff | Changes to identities, directory edges, properties/content |
| Revert | New transaction restoring selected permitted state |
| Merge | Explicit integration with conflict detection |
| Push/pull | Future authorised incremental replication |

Distinct concepts:

- **Transaction:** atomic unit of mutation and durability, automatically committed by the service or explicitly by an authorised client. Not every transaction becomes durable *history*.
- **Checkpoint:** named, retained state, subject to retention and privacy policy.
- **Branch:** writable named pointer to a committed root, with a scoped authority and resource budget.

```text
                   T1 --- T2 --- T3 (candidate branch)
                  /                 |
C1 --- C2 --- C3 -------------------+--- C4 (promotion)
             known-good checkpoint
```

A commit descriptor conceptually contains generation, parent(s), view ID, coherent authoritative roots, committed change cursor/summary and attested attribution. Initially support linear commits; plan parent relationships, named roots and retention pruning before format freeze. User-facing history need not retain each micro-write. Revert publishes a forward transaction instead of rewinding security state.

Consider a 1 GiB file whose 4 KiB region changes. The new revision references unchanged old extents and newly allocated changed data. It does not copy the entire file/volume. Old roots reference immutable data where eligible; obsolete data is collected safely. Commit descriptors and parent links must **not** pin every historical payload indefinitely.

### 5.1 Durability and isolation

Start with a serialized commit coordinator and concurrent consistent reads; expand concurrency after measuring contention. For each transaction:

1. Validate scope, handles, policy, revisions, quotas and reserved space.
2. Allocate changed extents/nodes without overwriting blocks reachable from current/recovery roots, retained snapshots or live branches.
3. Write immutable data, updated metadata/index/allocation roots and the commit descriptor with integrity checks.
4. Flush data and metadata according to the block contract.
5. Publish the next independently checksummed root selector/generation using the documented device atomicity model; flush publication.
6. Acknowledge durable success and publish committed change notifications only after durability is established.

Readers observe one consistent generation, not mixed index/metadata or half a rename. Distinguish accepted/staged writes from committed/durable writes. Specify visibility, close, flush/fsync and transaction abort semantics before encoding the ABI; compatibility personalities must not claim stronger durability than the underlying contract. A timeout or lost service reply may mean that a commit succeeded: reconcile ambiguous outcomes using idempotent operation IDs and durable outcome lookup, not blind repetition of non-idempotent creates, moves or purges.

Mount selects a coherent verified root under the supported crash model. An acknowledged transaction must survive the specified crash/reboot tests. Distinguish older-root recovery from silent data loss caused by subsequent corruption; report explicitly. Unsupported and corrupt formats fail closed, never auto-format. Document block sizes, torn-sector assumptions and flush/FUA behaviour. A dishonest device can violate durability; do not claim a guarantee outside the tested device contract.

## 6. Scalable storage engine

Preferred FS0 candidate: a paged, extent-based CoW engine using reusable balanced B+ trees. Compare with radix, log-structured and hash-index designs under representative workloads rather than freezing an unmeasured implementation. Avoid whole-file blob/delta packing as typical Git workloads differ from desktop databases, VMs and large media.

| Logical structure | Purpose |
|---|---|
| Object ID/epoch -> record | Metadata lookup |
| Parent ID + name -> child ID | Indexed directory lookup/list |
| Revision + logical offset -> extent | Range reads/writes, sparse files |
| Attribute + typed value + scope -> object IDs | Efficient authorised metadata discovery |
| Free/allocated extent -> state | Safe allocation and reclaim/accounting |
| Branch/checkpoint -> root | Named states |
| Commit sequence -> changes | Incremental indexing, history, repair |

Requirements:

- 64-bit logical offsets and file sizes with checked arithmetic. Stream files larger than available RAM, sparse holes and bounded range I/O, without requiring whole-file buffers.
- Demand-loaded metadata/data pages, bounded cache and dirty buffers; mount must not read all payloads.
- Incremental CoW updates to changed extents and affected tree paths, not rewriting unrelated objects or the full namespace. Measure fragmentation, locality and write amplification.
- Indexed known-name lookup and paginated directory/query enumeration; cost must not scale by scanning unrelated objects. Subtree authorisation/quota checks must likewise avoid whole-volume scans.
- Versioned, typed, endian-explicit metadata with well-defined bounds and feature compatibility. Candidate page size 4 KiB; evaluate logical sectors and physical alignment.
- Integrity checks for context/type/identity/location and data as appropriate. CRC detects accidental corruption; cryptographic hashes or authentication can protect stronger integrity models. Detection alone is not repair; recovering corrupted data requires a healthy trustworthy copy.
- Concurrent readers, explicit writer isolation, revision/head conflict detection, atomic rename and replacement, defined append, truncate, unlink and open-handle semantics. No silent lost writes.
- Reserve space for metadata, recovery and mandatory checkpoints. Refuse mutations before capacity exhaustion violates invariants. Never silently delete a protected recovery checkpoint.
- Provide a read-only volume inspector, verifier, scrub/recovery utility and deterministic diagnostics. Normal mount reads roots/required metadata; full scrub is a separate operation.

### 6.1 Reclamation, quotas and sharing

Free extents only when no eligible retained root, current/recovery root, active branch or transaction can reference them. Use checked crash-consistent reference accounting or bounded reachability collection; prove no premature reuse, double-free or permanent leaks when collection restarts.

Separate retained live roots from ancestry descriptors. Pruned or redacted revisions may leave an opaque gap or compacted non-sensitive lineage boundary; APIs must report unavailable history. An immutable commit graph must not prevent targeted forgetting, and a digest of sensitive predictable plaintext can itself be disclosive.

Track live bytes, history bytes, branch pins, pending allocations and reclaimable space separately. Quota each dataset/app and bound GC work. Honour pin/expiry policy and recovery reserve before admitting new writes. Compression and recloning can be evaluated later. No unrestricted cross-user, cross-privacy or cross-encryption-domain deduplication: shared extents must not create existence/timing/quota side channels or defeat selective erasure.

## 7. History policy: mandatory system history, user choice

**History is a policy, not an obligation for user-owned data. History on persistent system-owned files is mandatory.**

Trusted storage class, not the app that happened to write a file, determines ownership. A document written on a user's behalf by a system service remains user-owned; a service configuration can be system-owned even if created through a user-facing settings UI. Ordinary write authority does not include policy administration.

### 7.1 Retention modes and inheritance

| Mode | Behaviour |
|---|---|
| Continuous / bounded | Retain committed eligible revisions within age/count/space bounds |
| Time limited | Retain eligible history for a configurable interval |
| Revision limited | Retain last N eligible revisions |
| Checkpoint only | Retain explicitly selected checkpoints |
| Disabled | Retain no accessible historical revisions |
| Private preset | History off, content indexing/extraction off, automatic backup/replication off; independent disclosure controls |

These are composable policy axes, not fixed binary flags. A time-and-count policy can use the stricter bound. Exact user defaults and budgets are to be reviewed. Users can set policy per volume, folder or file and inspect the effective inherited policy; newly created descendants inherit unless an authorised compatible exception is selected. A restrictive privacy boundary cannot be relaxed by a child/app. On moves across policy scopes evaluate both source and destination, refuse or require explicit consent for disclosure/destruction, and never silently weaken the mandatory system floor. Re-enabling history only starts future history, not purged history.

### 7.2 System-owned files — protected mandatory history

All persistent system-owned recoverable state (system packages, drivers, OS/service configuration, platform-owned settings and update/repair state) MUST be history-tracked. Each committed mutation has lineage, including creation, replacement, rename and deletion.

- Ordinary user settings, native apps and legacy apps MUST NOT disable or purge this history.
- Mandatory does not mean infinite: a trusted, bounded system retention policy may expire ordinary revisions. Preserve current, last-known-good and explicitly protected recovery checkpoints, reserving capacity before updates/repair candidates are accepted.
- If a required checkpoint cannot be retained, fail the dependent operation with explicit diagnostics; don't quietly drop it.
- Package retirement, maintenance and administrative lifecycle operations may reclaim obsolete system-owned payload under a narrow, recorded policy. The system must retain relevant recovery history according to its floor.
- Separate system, user and app-owned data into independently scoped datasets. A system rollback MUST NOT revert unrelated personal data or user consent.
- Disposable scratch, caches and nonpersistent buffers are explicitly classified outside recoverable system state. Do not allow moving a required configuration into such a class to circumvent its history.
- Security secrets and forward-only security records (section 9) require mandatory attributable lifecycle transitions, but revoked/expired secret material must not survive as recoverable historical plaintext. They are not ordinary versioned system files.

Define trusted classification authority, immutable mandatory floors and bounded system retention during FS0. The distinction prevents either a loophole for turning off OS history or a loophole for secretly archiving private user documents as system files.

### 7.3 User controls

The UI and API MUST allow authorised users to:

1. Disable future recording without changing existing permitted history.
2. Purge existing historical revisions while keeping current contents, independently of future recording.
3. Disable future recording and purge prior history together.
4. Re-enable future retention without recreating past revisions.
5. Permanently delete a file or folder and its selected managed historical occurrences (see section 8).

A recursive folder purge includes historical membership and deleted descendants in the selected scope, not just live visible children. Preview whether branches/checkpoints/managed backup references would be affected. Never silently expand beyond the granted scope. Users may have many independent copies; distinguish those that remain.

Example:

```text
Home/                       user-selected bounded history
  Documents/                inherit
  Photos/                   checkpoint only
  Development/              history disabled
    clean-slate/            project history handled by Git
  Medical Records/          private
  Downloads/                short retention

System/                     mandatory history (protected)
  Drivers/
  Packages/
  Config/
  Recovery/
```

A Git worktree illustrates avoiding duplicate history and overhead. Detecting a repository may present an option, but MUST NOT silently switch it off: Git does not protect all ignored, untracked or uncommitted files. Apps can request policies for their own state; only authorised user policy can enable broader retention, indexing or backup. Repeat operations and build outputs should not accumulate needless retained data.

### 7.4 No-history storage is still transactional

Temporary CoW blocks and fallback roots remain necessary for crash consistency when history is disabled. They must not become retained, searchable or recoverable user-facing revisions and are reclaimed when safe. A branch, saved query or checkpoint MUST NOT covertly pin a restricted historical revision. Explicitly define checkpoint coverage: exclude restricted data and report it, or fail if complete coverage is required. History-off data must not reappear merely because another object's historical root was retained.

History, content search, metadata discovery, backup, replication and security audit are independent policy axes. The private preset combines restrictions, but never misrepresents the security guarantees or the existence of external copies.

## 8. Permanent deletion and cryptographic erasure

Three distinct operations:

| Action | Result |
|---|---|
| Delete | Remove the current object/name; recovery only where policy permits |
| Purge history | Make selected previous revisions unrecoverable within managed scope, keep current content |
| Permanent delete | Remove current object and all selected managed historical occurrences; revoke affected access |

Do not describe unlink, retention expiry or TRIM as secure erase. A user deleting medical records may require that they cannot be discovered or restored anywhere in Clean-Slate's managed storage, not simply removed from a folder.

### 8.1 Explicit guarantees

Report separate levels:

- **Namespace removal:** no longer in current namespace.
- **Logical purge complete:** current/retained access denied, managed references and derivatives invalidated, recovery cannot resurrect data.
- **Cryptographic erasure verified:** under a documented encryption and key-management model, required keys and recoverable copies have been sanitised so target plaintext recovery is infeasible.
- **Physical reclamation:** obsolete extents may be reused. Discard/TRIM is not proof of physical erasure.

SSD wear levelling, mapping and overprovisioning mean logical overwriting alone is unreliable for targeted physical erasure. Design encryption from FS0 for a stronger selective-erasure guarantee: encrypt target data **before persistence**, use reviewed authenticated encryption and randomness, and separate key/erasure domains (file/revision/dataset) under a reviewed hierarchy. A single surviving full-volume key is not enough to erase one revision. Key destruction must account for wrapped copies, backups, derivation/recovery keys, swap, crash dumps, buffer lifecycle and controller trust. Never promise erasure for data that escaped the encrypted boundary or was previously written in plaintext.

If eligible live/historical revisions share extents, erasing one must not make unrelated authorised data unreadable. Restrict sharing across erasure boundaries or securely migrate/re-encrypt remaining live data under a reviewed protocol. No global dedup by default.

History purge must consider managed snapshots, branches, indexes, extracted text, embeddings, thumbnails, cached copies, names, attributes, content hashes and provenance. Minimised security events may remain if required, but must not retain the filename or sensitive content/metadata. An independent copy legitimately made by an application, external disk or remote backup can be outside local authority; disclose limitations and propagate erasure only to authorised managed replicas with confirmation. Do not claim to delete external or unknown data.

### 8.2 Crash-safe purge

Illustrative state machine:

1. Authorise exact scope, preview affected history and references, confirm irreversible action, reserve resources and allocate durable operation ID.
2. Fence further reads, writes, restores, branch pins, export, and subscriptions for targets; invalidate in-flight derived access.
3. Record a durable monotonic purge intent in the security plane. Recovery must enforce it before any access to older data roots.
4. Remove/redact affected live and historical references, invalidate derived data and capabilities. For cryptographic erasure, complete reviewed key sanitisation and validation.
5. Record durable completion and report actual guarantee level, residual external limits and pending physical reclaim; collect obsolete extents safely.

Crash at any phase must not make a completed purge reversible. Before completion, resume idempotently and fail closed for affected objects. Revalidate stale handles, cursors and subscriptions. Every mount, branch, query, restore and recovery/inspection tool must respect purge fences. Offline raw-media resistance is a separate cryptographic threat model.

## 9. Non-rollback security plane

Data roots cannot be the sole source of authority. Maintain independently recoverable forward-only security state, or a mechanism with equivalent semantics:

- durable grants/revocations, policy and identity allocation;
- permanent deletion/redaction records and key revocations;
- security generation/trusted activation information;
- minimal attributable security transitions.

Current security dominates historical content. An older generation or cloned view cannot re-grant a revoked capability, re-enable erased history, reuse a deleted identity or expose a destroyed key. Restore permitted content as a new transaction, with fresh authorisation. For example, if a user purges medical records today and tomorrow rolls back a faulty system update, the records MUST NOT return.

Specify publication ordering and failure recovery between security and data planes. If security state cannot be recovered, affected reads/restore fail closed rather than using permissive historical policy. [#487](https://github.com/DotNetGeek1/clean-slate/issues/487) is a dependency for persistent grants and rollback-safe retention.

A separate ledger on the same disk alone does **not** defeat an attacker rolling back the entire raw disk image. Resistance to full-media replay requires an independently trusted anchor (e.g. appropriate hardware-backed monotonic/authenticated state); define and test the threat model. Early implementation can promise logical purge under supported service/crash recovery only, not cryptographic or offline physical erasure until proven.

## 10. Capability-native discovery

The filesystem must be designed for discovery, not just lookup of known paths. Separate metadata query, historical query, content search, folder listing and content read rights. A scope can bind an explicit object set, subtree or dataset/view; it does not include the caller's whole machine. Query results reference authorised objects; only an explicit broker/file picker capability decision can grant additional access.

### 10.1 Metadata and indexing

Support bounded typed metadata: name, kind, content type, size, timestamps, revision, attested creator/modifier, user tags and namespaced custom attributes. Validate types/lengths, scope and attribute ownership; distinguish app-supplied assertions from kernel-attested operations.

Maintain authoritative exact/prefix/range/tag indexes transactionally with object metadata. Scope searches, paginate results, enforce budget and revalidate at delivery/open. Indexes are rebuildable and never a source of authority. Avoid arbitrary SQL, untrusted executable predicates and unbounded scans in the filesystem service.

A query cannot reveal inaccessible names, metadata, counts, comparisons, autocomplete, ranking, content excerpts, hashes, thumbnails, history or changes. Use scoped index partition/traversal plus per-result validation. Avoid obvious cross-domain timing/resource leaks and document residual side channels. Recheck scope on move, revoke, policy and branch changes.

### 10.2 Smart collections and live queries

Logical collections are saved predicates, not duplicated files or authority grants. Folders remain available; a file can appear in many views according to policy. Example conceptual syntax (not an ABI):

```text
within(user_granted_scope)
  AND type = "document"
  AND tag = "clean-slate"
  AND modified >= last_7_days
```

Other examples: recent work, large files, project assets, recoverable deleted files, permitted changes by application, system changes since an update.

Live queries use event-driven bounded subscriptions with committed added/removed/changed results, consistent sequence/resume cursor, overflow/gap detection and scoped re-sync. Revocations invalidate result cursors and subscriptions; don't send names for objects no longer authorised. A saved query grants no expanded scope. No constant disk scans or polling.

### 10.3 Content extraction and semantic search

Full text, OCR, image classification, thumbnails and optional embedding/AI search run in separate sandboxed, budgeted userspace services using authorised handles. The filesystem emits a scoped durable change feed for incremental indexing and recovery; derived results bind source object/revision and freshness watermark. If history has expired or a cursor is unavailable, report stale index and rebuild affected permitted scope. Honour private storage and purge. No remote inference or export without explicit further authority. A broken parser cannot take down the filesystem.

## 11. Provenance and privacy ledger

Record facts the storage service can attest: app/domain identity, commit sequence, affected stable object/revision and operation. Carry attribution across rename; distinguish wall-clock uncertainty. Relationships (e.g. exported file derived from a source) may be explicitly declared or verifiably observed, but do not assume access logs establish causation.

Separate recoverable version history, scoped change/provenance data and independently governed security/audit events. Do not turn the privacy ledger into a hidden archive of private filenames, content or metadata. Bound retention and resources, represent audit gaps honestly, and restrict historical queries/relationships using current grants. A required purge audit record can retain minimal operation/outcome/sequence and opaque identifiers as needed, not recoverable sensitive information.

M18 can correlate recent permitted system changes with dependency and behavioural evidence. Version history makes diagnosis and restoration possible; a change preceding a failure does not alone prove causation.

## 12. Checkpoints, branches, updates and repair

Use independently versionable datasets (system, per-app, user data, explicitly disposable workspaces) instead of mandatory whole-volume rollback.

System update workflow:

1. Verify mandatory retention reserve and pin a known-good system checkpoint.
2. Create a scoped writable candidate branch without duplicating unchanged extents.
3. Stage package/configuration changes in the candidate.
4. Launch affected services in an isolated test domain with constrained IPC/device/network authority.
5. Validate behaviour and dependencies against policy.
6. Promote atomically only if base head still matches or reconciliation succeeds; otherwise reject/discard. Secure boot/activation and supervisor coordination require explicit protocols.

Filesystem branching alone is not process/VM sandboxing. Do not allow a branch writer to change an ancestor by following old references or to gain greater authority than the originating capability. Read checkpoint, create branch, promote and pin are distinct rights with quotas/lifetimes. Discard eligible branch data via safe GC. No branch can defeat no-history/purge policy.

Other uses: safe private app migrations, development experiments, non-destructive edits, individual file recovery and future opt-in sync. Initial promotion may support only fast-forward or expected-base activation. Later merge uses an authorised merge base, compares identities and directory/metadata/extent changes, detects concurrent edits/name conflicts and demands explicit resolution. Arbitrary binary files and databases need application-specific merge policy. No silent last-writer-wins. Repair engine must not roll back current user policy/revocations or access private user data without scope.

## 13. Native API, desktop and compatibility

Illustrative call shapes, not frozen wire signatures:

```text
open_folder(grant, child_name)
open_file(grant, child_name_or_authorised_id)
read_at(handle, offset, buffer)
begin_transaction(scope, expected_head)
write_at(tx, handle, offset, data)
commit(tx, operation_id) -> durable_sequence | error
query(scope, predicate, cursor) -> page
subscribe(scope, predicate, after_sequence)
get_effective_policy(handle)
set_policy(scope, policy, expected_revision)
list_revisions(history_grant, object, cursor)
pin_checkpoint(scope, name)
create_branch(scope, checkpoint)
compare(scope, first_revision, second_revision)
restore(scope, revision, expected_head)
preview_purge(scope, selection)
purge(scope, confirmed_preview, operation_id)
```

Version, bound and validate native messages at service/client boundaries, with no raw pointers; use quota-accounted shared buffers. Define distinct error results for stale identity, wrong view, permission denied, policy conflict, insufficient capacity, revision unavailable, purge pending, I/O failure and unsupported features.

Desktop/shell: traditional folder tree and optional smart collections, file Properties panel with effective/inherited history and independent indexing/backup controls, timeline with available/pruned/redacted revisions and scope, preview/diff/restore, destructive purge confirmation and actual achieved erasure status, mandatory-system-history indicator and protected checkpoint health/space. System picker/open-with grants only authorised selected resources.

Linux/Windows personalities expose ordinary scoped paths through the same native engine. Support necessary ordinary file/seek/read/write/list/rename/locking/sync semantics, eventually links and mmap where compatibility demands, without turning the native platform into a global POSIX tree. Reject unsupported flags explicitly; legacy access cannot bypass retention or security. Handle semantics on move/unlink/branch switch must be defined.

Use isolated adapters for external FAT/exFAT/NTFS/ext-family interoperability when needed, with advertised limitations; these volumes must not be presented as having SlateFS guarantees. The standard EFI boot partition remains separate.

## 14. Format and migration requirements

Before committing a byte layout, review magic/version/geometry and optional/required features, volume identity, independent redundant root selectors, immutable node/extent encodings and checksums, coherent allocation/commit metadata, scoped indexes, history/branch registry, security-plane integration and crash ordering. Explicit little-endian or documented canonical encoding, checked bounds and no Rust struct layout serialisation. Refuse unknown required features/invalid extents/namespace cycles; read-only inspector/recovery with no policy bypass.

Migration from v4 MUST preserve bytes, IDs/epochs where representable, directory topology/names, reserved system identities, app/private state and audit-policy separation. Version initial existing state as baseline; no fictitious pre-migration history. Classify trusted system/user ownership and apply policy. Do not discard or invent data.

Preflight space, geometry, source version and integrity. Prefer a copy/verify/publish or export/import path if in-place migration cannot safely retain the original. Fault-inject every conversion boundary: outcome is readable old store or fully verified new store, never destructive partial conversion. Never format unrecognised or corrupt media. Document older-reader refusal and prevent obsolete software as a rollback path that bypasses security state.

## 15. Phased implementation and milestones

Proposed sequence, not a newly assigned GitHub milestone or change to existing M11 numbering. Land shared contract before parallel implementation; keep unrelated native work functioning.

| Phase | Exit criteria |
|---|---|
| FS0 — Research and contract | Workload benchmarks, threat/fault models, history/purge/identity semantics, engine prototypes, reviewed format/ABI plan |
| FS1 — Transaction engine | Host-testable allocator, CoW trees, root publication, checksums and crash matrix; no full-volume rewrite |
| FS2 — Scalable objects | Indexed directories, stable IDs, large/sparse files, bounded cache, quotas and basic metadata indexes |
| FS3 — Native convergence | Storage/SDK, v4 migration, folder/picker support, compatible existing projections, production reboot/crash tests |
| FS4 — Retention/security | Mandatory system history, user policies and GC, scoped history, persistent revocation and logical purge proven across restart/rollback |
| FS5 — Discovery/UX | Capability-aware queries, live/saved collections, incremental feed plus policy/timeline UI; historical queries require FS4 |
| FS6 — Branches/repair | Scoped checkpoints/branches, test/promotion/restore for M18, non-rollback security verification |
| FS7 — Hardening | Verified encryption/erasure, hardware and anti-rollback validation, GC/performance at scale, opt-in backup/sync; optional merge/content enrichment |

Encryption/erasure and security-plane architecture are FS0 concerns, not retrofits at FS7. FS7 validates stronger guarantees. Until then clearly label logical purge and do not advertise secure cryptographic deletion. Mandatory system history is an architectural requirement from FS0 and must be implemented before representing the new engine as satisfying this spec; don't expose user history until policy/purge safety is proved.

Coordinate with #465 before choosing whole-buffer changes; keep #466 and #467 progressing through stable public APIs. Align M18 rollback and M19 security with #487. Advanced AI search, distributed replication or branching should not block all native application progress.

## 16. Verification and testable acceptance

Use deterministic generated workloads, independent logical model, captured v4 fixtures, fault-injection backend, real QEMU service paths, and hardware validation where supported. Finite deadlines, replayable seeds and negative controls. Proposed gate names, not claims of existing commands.

| Gate | Required evidence |
|---|---|
| Engine correctness | Random model comparison, namespace/identity/extent/allocator invariants, malformed blocks and overflow rejection, no premature reuse |
| Atomic durability | Crash/failure at every counted write/flush/publication boundary, supported torn/reordered writes, near-full and reclaim crashes; coherent old-or-new outcome; acknowledged commits survive; ambiguous replies reconcile |
| Production integration | Real default service, create/read/move/write/reboot/restart same volume; existing M5/M6/native/optional compatibility lanes remain green |
| Scale | At least 1 million generated host-test objects, file larger than service memory, bounded RAM, paginated lookup/list/query, mount without payload pass, incremental writes |
| System retention | System create/write/rename/delete lineage retained; attempted opt-out/purge rejected; protected checkpoint under pressure; scratch/user classification cannot evade system policy |
| User policy | Inheritance and restrictive override, Git worktree history off, private data never retained or content-indexed, re-enable only affects future revisions, move policy enforced |
| Purge | Retain current while purging history, recursively include historical deleted descendants, revoke handles, stale roots/branches/query cursors denied, crash at each purge phase, derived indexes invalidated |
| Security & erasure | Reboot before/after revoke/purge; rollback cannot resurrect grants/data; when cryptographic erasure is claimed, recover old ciphertext/root without key and prove target inaccessible, live shared data intact, key recovery copies sanitised; validate claimed anchor/hardware scope |
| Discovery isolation | Hostile app cannot enumerate unauthorised names, tags, counts, content, historical metadata; move/revoke/branch changes invalidate pages/events; overflow/re-sync, index validation |
| Branch & repair | Failed isolated update discarded, successful expected-head candidate promoted atomically, concurrent conflict refused, known-good and unrelated user data preserved |
| Compatibility & migration | Native/legacy share engine; path/flag boundaries fail closed; captured v4 crash migration leaves original or valid new state; damaged/unknown images never reformatted |
| Tooling | Read-only inspector, diagnostic corruption/recovery reporting, scrub and no policy bypass |

Suggested aggregate: cargo xtask test-slatefs, with independent default-image history/query/crash acceptance lanes. Implement through the real service path, not self-test-only shortcuts. Negative tests intentionally break commit ordering, scope checks, mandatory history or purge fences and prove detection. Follow existing exact integrated-main CI practice.

### 16.1 Benchmarks

Measure baseline v4 where supported and candidate engines under equivalent workloads/durability settings (compare mature filesystems as reference), recording disk occupancy/geometry, RAM/cache, backend and cold/warm state.

- 1k, 10k, 100k and 1m objects: create/delete/rename, random lookup, paginated large directory.
- Large sequential files and random 4 KiB updates: throughput, p50/p95/p99 durable commit latency, CPU, IPC, I/O count and bytes written per logical byte.
- Mount/recovery cost, cache high-water and dirty buffer bounds.
- History enabled versus disabled/checkpoint-only: Git checkout/build, document autosave, system package update.
- Incremental metadata search and subscription lag, index maintenance cost.
- GC, fragmentation, pinned-state pressure, near-full writes and reclamation.
- Branch creation, promotion, scoped diff/revert and repair latency.

Set numeric throughput/latency targets after measurements on representative hardware; million-object scale is a proposed acceptance target, not achieved performance. A benchmark omitting flushes is not a durable-write benchmark. Structural goals: no unrelated full-volume rewrite, indexed lookup without global scan, bounded memory and background work, no idle polling.

## 17. Non-goals and open design decisions

Not literal Git on disk, indefinite default history, mandatory user commit messages, whole-file delta packing, unrestricted global dedup, arbitrary SQL or privileged parsers, native global POSIX namespace, mandatory AI/cloud search, or immediate full RAID/distributed consensus/sync. No physical sanitisation promises from overwrite/TRIM, or all-media anti-rollback without independent anchor. Integrity detection is not self-healing without redundancy.

Before format freeze settle:

1. Engine tree/extent layout, allocation/reference/GC strategy, geometry, feature/version encoding and measured trade-offs.
2. Transaction visibility/durability, explicit concurrency conflicts, idempotent recovery, view and handle semantics.
3. Identity allocation and monotonic security plane, fence ordering, boot/recovery trust and offline replay model.
4. Trusted system classification, mandatory retention floor, quotas/expiry and protected checkpoint lifecycle.
5. User default retention/indexing/backup settings, inheritance/recursive historical membership and destructive consent UX.
6. Encryption/key hierarchy, shared extent erasure, derivative redaction, retention gaps and backup/key management.
7. Metadata schema, scoped-index authority, side-channel threat model and cursor freshness.
8. Unicode/case/filename semantics, compatibility and v4 migration space/recovery.
9. Supported hardware durability/fault models and quantitative benchmark thresholds.

Principal risks include CoW fragmentation/write amplification, retention space, index overhead, GC correctness, privacy side channels, immutable history versus erasure and multi-plane crash recovery. Bound and instrument each. Reuse proven storage techniques rather than inventing fragile alternatives for novelty's sake.

## 18. Research and prior art

Primary sources for FS0. This specification proposes their integration into Clean-Slate, not a reproduction of any implementation.

| Source | Relevance |
|---|---|
| [Git data model](https://git-scm.com/docs/gitdatamodel.html), [Git objects](https://git-scm.com/book/en/v2/Git-Internals-Git-Objects) | Immutable blobs, trees, commits, refs |
| Mashtizadeh et al., [Replication, History, and Grafting in the Ori File System](https://www.scs.stanford.edu/~dm/home/papers/mashtizadeh%3Aori.pdf), SOSP 2013 | Git-like content-addressing, snapshots, three-way merging and retention |
| Pfaff et al., [Ventana](https://static.usenix.org/events/nsdi06/tech/full_papers/pfaff/pfaff_html/index.html), NSDI 2006 | Branching and version access controls |
| [OpenZFS CoW](https://openzfs.github.io/openzfs-docs/Basic%20Concepts/Copy-on-write.html), [snapshots/clones](https://openzfs.github.io/openzfs-docs/Basic%20Concepts/Datasets/Snapshots%20and%20Clones.html), [scrub/resilver](https://openzfs.github.io/openzfs-docs/Basic%20Concepts/Operations/Scrub%20and%20Resilver.html) | Root publication, structural sharing, integrity/repair limits |
| [Btrfs design](https://btrfs.readthedocs.io/en/stable/dev/dev-btrfs-design.html) | Extents, CoW metadata and checksums |
| [ext4 directory indexing](https://docs.kernel.org/filesystems/ext4/directory.html), [ext4 design](https://docs.kernel.org/filesystems/ext4/overview.html), [F2FS](https://docs.kernel.org/filesystems/f2fs.html) | Efficient directory/extent allocation and flash storage |
| [NTFS change journals](https://learn.microsoft.com/en-us/windows/win32/fileio/change-journals), [Windows Search indexing](https://learn.microsoft.com/en-us/windows/win32/search/-search-indexing-process-overview), [exFAT specification](https://learn.microsoft.com/en-us/windows/win32/fileio/exfat-specification) | Incremental indexing/recovery and interchange |
| [APFS platform role](https://support.apple.com/en-gb/guide/security/seca6147599e/web), [Spotlight queries](https://developer.apple.com/library/archive/documentation/Carbon/Conceptual/SpotlightQuery/index.html) | Modern desktop storage, safe save and discovery |
| Giampaolo, [Practical File System Design: The Be File System](https://www.haiku-os.org/legacy-docs/practical-file-system-design.pdf), 1998 | Indexed attributes and live queries |
| Gifford et al., [Semantic File Systems](https://pages.cs.wisc.edu/~remzi/Classes/838/Fall2001/Papers/sfs-sosp91.pdf), SOSP 1991 | Associative search and virtual directories |
| Quinlan and Dorward, [Venti](https://www.usenix.org/conference/fast02/venti-new-approach-archival-data-storage), FAST 2002 | Content-addressed blocks; archival semantics differ from selective deletion |
| Muniswamy-Reddy et al., [Provenance-Aware Storage Systems](https://www.usenix.org/legacy/events/usenix06/tech/full_papers/muniswamy-reddy/muniswamy-reddy_html/index.html), USENIX 2006 | Storage lineage collection and querying |
| Watson et al., [Capsicum: Practical Capabilities for UNIX](https://www.cl.cam.ac.uk/research/security/capsicum/papers/2010usenix-security-capsicum-website.pdf), USENIX Security 2010 | Capability-scoped access and avoiding ambient authority |
| Wei et al., [Reliably Erasing Data from Flash-Based Solid State Drives](https://www.usenix.org/conference/fast11/reliably-erasing-data-flash-based-solid-state-drives), FAST 2011 | Limits of overwriting flash |
| [NIST SP 800-88 Rev. 2](https://csrc.nist.gov/pubs/sp/800/88/r2/final), 2025; [cryptographic erase](https://csrc.nist.gov/glossary/term/cryptographic_erase) | Sanitisation, key destruction and threat-model requirements |

## 19. Summary

SlateFS should remember when remembering is useful, and forget when forgetting is required. Reliability comes from transactions regardless of retention policy. Persistent system-owned data is mandatorily versioned within protected bounds. Users control their own history. Capability-scoped discovery, provenance and commit/branch mechanisms support the OS's privacy, resilience and repair goals. No restoration of yesterday's data may override today's security decisions.

Build the dependable, scalable substrate first, with the temporal, privacy and capability contracts designed in from the beginning.
