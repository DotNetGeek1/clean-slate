# SlateFS — vision, principles and later capabilities

**Status:** Long-term vision and rationale; not the FS1–FS3 implementation contract. See [SlateFS core](SLATEFS-CORE.md) for the selected design, concrete format, ordering and build gates.  
**Date:** 2026-12-01  
**Working name:** SlateFS  
**Scope:** Clean-Slate native persistent storage

## 1. Vision and design contract

SlateFS is a first-class filesystem designed around a Git-inspired commit model, native capability security, indexed discovery, privacy and recoverability. It is not Git running underneath a filesystem, nor does it require applications or users to manually commit their files.

The central idea is that a file is an independently identifiable object; its name and folder are properties, not its identity. Every durable change publishes a consistent committed state. Unchanged data is shared using copy-on-write (CoW). Eligible historical revisions and named checkpoints can be retained, and independent writable branches can support safe experiments, updates and repair.

Separate five concerns: physical storage (where bytes reside), logical identity (which object), organisation (folders and collections), discovery (finding authorised information) and authority (who may see, change, version, restore or erase it).

**Product invariants (core and later stages):**

- Persistent system-owned files have mandatory bounded history.
- User-owned data should have independently configurable history and privacy controls, including history purge and permanent deletion.
- Atomic transactions and crash recovery should work even when retained history is disabled.
- Current revocations, privacy restrictions and permanent deletions must survive **software** data rollback (restore, repair, branch switch); protection against replaying the whole disk requires an independent trusted anchor.
- No ambient global namespace, global search, or raw-block authority for ordinary apps.
- Native storage is handle-relative, outside the kernel, local-first, event-driven and bounded.
- Identity, content hashes, search results and saved queries do not grant authority.
- Every supported guarantee should have measurable acceptance evidence; do not claim unimplemented erasure, integrity, performance or recovery properties.

This vision describes target behaviour after the relevant stages; [the core spec](SLATEFS-CORE.md) makes the FS1–FS3 implementation decisions. Do not expand the first stage to meet future features. This proposal synthesises prior art with Clean-Slate's architecture; it is not a claim that versioned, semantic or capability-oriented storage is individually novel.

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
Native apps                      scoped personality paths (later)
       |                              |
       +--------------+---------------+
                      |
          Capability-bearing IPC
                      |
          SlateFS userspace service
          Object / namespace / transaction engine
                      |
          Block contract / isolated driver
                      |
             VirtIO / NVMe
```

The kernel provides capabilities, attested caller context, IPC/shared buffers, scheduling and device isolation. Storage policy remains a userspace responsibility. The core begins with the existing synchronous block interface for host tests, with queued completions and shared-buffer ownership a distinct block-layer workstream before FS3 convergence. No polling or busy-spin. Later discovery, full-text extraction, repair, merge and replication run in separate budgeted services receiving scoped events and handles. No mandatory cloud account, remote search or telemetry.

## 4. Object identity, namespace and metadata

Three kinds of identity are intentionally separate.

| Identifier | Meaning |
|---|---|
| Object identity | Logical file/folder: volume identity plus persistent ID/creation epoch; stable across ordinary edit and move |
| Revision identity | Immutable version of an object's record and content mapping |
| Content identity | Cryptographic digest of canonical bytes or chunks; not a grant or object owner |

Identical bytes can belong to separate objects with different histories, ownership and permissions. Copy normally creates a new object ID; rename/move preserves it. Replacement of a destination must never redirect a stale destination grant to the replacement object. IDs/epochs should not be reused across delete/recreate, restart, rollback, migration or branches within the identity domain. The volume-wide object/extent ID high-water resides in the current security tree and is published atomically with data; every dataset and future branch allocates from it. References bind to an authorised view as well as object incarnation. Guessing IDs or hashes must not expose existence or content.

An object record conceptually includes identity, kind, name/parent edge, current revision, logical length, extent root, creation/modification information, trusted storage class, effective policy and typed attributes. A durable commit sequence orders events even without valid wall-clock time. Mark unknown wall time rather than inventing precise dates.

Native folders remain real, acyclic, handle-relative trees with unique names in one parent. No parent escape or global path lookup. Logical collections can reference one object from multiple views without creating duplicate payloads or additional grants. Core chooses NFC UTF-8, case-preserving and case-sensitive native names up to 255 bytes after normalisation, with legacy name conversion conflicts reported rather than silently replacing names. Legacy names and collisions need predictable handling.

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
| Merge (future) | Explicit integration with conflict detection |
| Push/pull (future) | Authorised incremental replication |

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

The core uses a single transaction coordinator and two alternating selectors. Each selector carries the data, security, free-space and deferred-free roots at one generation. Write new data and metadata, flush, publish the inactive selector, flush, then acknowledge. Mount selects a coherent pair, never mixing roots across crash selectors. A logical restore is a new commit under today's security root and allocator, not a selector rewind. See [core sections 3–6](SLATEFS-CORE.md#3-disk-geometry-and-format-v1) for format, validation, recovery, failed-I/O reconciliation and deferred reuse.

## 6. Scalable storage and sharing

The core decision is a paged extent-based CoW B+ tree. Objects, child names, logical extent mappings and security records use typed ordered keys. A free-extent tree and one-generation deferred-free list handle allocation without reference counting in FS1–FS3. Nodes are 4 KiB, self-describing, context-bound and protected by both in-block CRC and parent pointer checksum/generation; selectors are one logical sector. The actual layouts and limits live in the [core spec](SLATEFS-CORE.md).

Demand-loaded pages, range I/O, indexed known-name lookup and bounded memory eliminate v4's whole-store rewrites. Future retained roots share unchanged immutable extents. Sharing is scoped: no unrestricted global dedup across owners, privacy boundaries or encryption domains. Retention pruning separates live roots from ancestry so historical metadata never forces all prior payloads to persist. Quotas and protected checkpoint budgets become functional with history support.

Compression, coalesced extents, recloning and concurrent multi-writer transactions are later measurement-driven optimisations. Checksums detect corruption; repair needs a trustworthy alternate copy.

## 7. History policy: mandatory system history, user choice (later implementation)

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

All persistent system-owned recoverable state (system packages, drivers, OS/service configuration, platform-owned settings and update/repair state) is subject to mandatory history. Each committed mutation has lineage, including creation, replacement, rename and deletion.

- Ordinary user settings, native apps and legacy apps should not disable or purge this history.
- Mandatory does not mean infinite: a trusted, bounded system retention policy may expire ordinary revisions. Preserve current, last-known-good and explicitly protected recovery checkpoints, reserving capacity before updates/repair candidates are accepted.
- If a required checkpoint cannot be retained, fail the dependent operation with explicit diagnostics; don't quietly drop it.
- Package retirement, maintenance and administrative lifecycle operations may reclaim obsolete system-owned payload under a narrow, recorded policy. The system must retain relevant recovery history according to its floor.
- Separate system, user and app-owned data into independently scoped datasets. A system rollback should not revert unrelated personal data or user consent.
- Disposable scratch, caches and nonpersistent buffers are explicitly classified outside recoverable system state. Do not allow moving a required configuration into such a class to circumvent its history.
- Security secrets and forward-only security records (section 9) require mandatory attributable lifecycle transitions, but revoked/expired secret material must not survive as recoverable historical plaintext. They are not ordinary versioned system files.

The core encodes dataset class now; enforce mandatory revision retention after package/install-from-disk ownership exists. The production system-storage cutover depends on that gate. The audit/security dataset is distinct: bounded audit retention with no recoverable file revision history. This avoids secretly archiving private user documents as system-owned files.

### 7.3 User controls

The UI and API should allow authorised users to:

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

A Git worktree illustrates avoiding duplicate history and overhead. Detecting a repository may present an option, but should not silently switch it off: Git does not protect all ignored, untracked or uncommitted files. Apps can request policies for their own state; only authorised user policy can enable broader retention, indexing or backup. Repeat operations and build outputs should not accumulate needless retained data.

### 7.4 No-history storage is still transactional

Temporary CoW blocks and fallback roots remain necessary for crash consistency when history is disabled. They must not become retained, searchable or recoverable user-facing revisions and are reclaimed when safe. A branch, saved query or checkpoint should not covertly pin a restricted historical revision. Explicitly define checkpoint coverage: exclude restricted data and report it, or fail if complete coverage is required. History-off data must not reappear merely because another object's historical root was retained.

History, content search, metadata discovery, backup, replication and security audit are independent policy axes. The private preset combines restrictions, but never misrepresents the security guarantees or the existence of external copies.

## 8. Permanent deletion and cryptographic erasure (later)

Distinguish ordinary namespace removal, logical purge (inaccessible and cannot be restored through the managed system), verified cryptographic erasure (keys sanitised under a validated encryption model) and physical reclamation. The latter is not proof that every flash cell was erased. TRIM or overwriting logical blocks cannot justify a secure-delete claim.

**Decision:** extent, not revision, is the unit of encryption. Each immutable extent has one random key, wrapped by the dataset key for a numbered key epoch, so rotating the epoch can later make stale wrapped copies undecryptable. The keys belong to the **current security tree**, not the historical data tree. A purged revision loses access; destroy keys only for extents no longer reachable by any permitted live or retained root. Unchanged extents still legitimately shared with a live file remain readable there. A purge cannot erase another authorised live file merely because bytes are identical.

The key table is logically current-only; it is physically CoW for atomic root publication. Old recovery copies of wrapped keys and other metadata can survive on media, so removing a key record alone is logical revocation, not verified cryptographic sanitisation. Strong erasure requires verified destruction of relevant recoverable key copies/wrapping material, encrypted-before-persistence storage, protected entropy and a reviewed key lifecycle. Core provides the extent-key layout and encrypted test path, not a production privacy guarantee.

Permanent removal later covers managed snapshots/branches, indexes, extracted content, thumbnails, caches and sensitive provenance. Show explicitly scoped references and seek destructive confirmation before purge. Persist the fence in the security tree alongside the relevant data mutation; after acknowledgement, current or historical queries and restore tools deny access. Resume interrupted cleanup idempotently, with eventual extent reclaim. Independent copies, external backup and plaintext from before migration remain outside the promise; disclose these limits. Minimum necessary audit events can survive without recoverable confidential content.

The [core key decision](SLATEFS-CORE.md#5-key-choice-and-threat-model) resolves CoW sharing now without prematurely claiming secure erasure.

## 9. Non-rollback security plane

Keep **one commit point**, not independently published security and data planes. Both roots, along with allocator state, are published in one alternating superblock. The security tree holds the current identities/high-water, dataset classes, revocations/purge fences, wrapped extent keys and forward-only events. It is never included in a retained checkpoint or branch.

Crash recovery selects one complete committed pair of roots. A later logical restore creates a new generation using eligible older data with current security; no security root rewind, no stale capability revived, no deleted identity reused, no revoked key restored. New branches allocate from the same volume-wide high-water. If the latest authoritative security state is unavailable, fail closed.

This defends against **software rollback** and supported crash recovery, not arbitrary raw-media replay. A separately stored root or log on the very same disk does not defend against replay of the entire device; that requires an independently trusted anchor. See [core publication](SLATEFS-CORE.md#6-allocation-and-single-publication) and [#487](https://github.com/DotNetGeek1/clean-slate/issues/487).

## 10. Capability-native discovery (later)

The filesystem must be designed for discovery, not just lookup of known paths. Separate metadata query, historical query, content search, folder listing and content read rights. A scope can bind an explicit object set, subtree or dataset/view; it does not include the caller's whole machine. Query results reference authorised objects; only an explicit broker/file picker capability decision can grant additional access.

### 10.1 Metadata and indexing

Support bounded typed metadata: name, kind, content type, size, timestamps, revision, attested creator/modifier, user tags and namespaced custom attributes. Validate types/lengths, scope and attribute ownership; distinguish app-supplied assertions from kernel-attested operations.

Maintain authoritative exact/prefix/range/tag indexes transactionally with object metadata. Scope searches, paginate results, enforce budget and revalidate at delivery/open. Indexes are rebuildable and never a source of authority. Avoid arbitrary SQL, untrusted executable predicates and unbounded scans in the filesystem service.

A query cannot reveal inaccessible names, metadata, counts, comparisons, autocomplete, ranking, content excerpts, hashes, thumbnails, history or changes. Use scoped index partition/traversal plus per-result validation. Avoid obvious cross-domain timing/resource leaks and document residual side channels. Recheck scope on move, revoke, policy and branch changes.

### 10.2 Smart collections and live queries (later)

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

FS3 derives committed mutation attribution from one ordered commit-summary feed with kernel-attested app identity; existing attested read accounting remains separate. Retire the table-diff paths during migration, use resumable cursors/gap indicators, and classify audit storage explicitly as bounded, non-versioned security/audit state.

M18 can correlate recent permitted system changes with dependency and behavioural evidence. Version history makes diagnosis and restoration possible; a change preceding a failure does not alone prove causation.

## 12. Checkpoints, branches, updates and repair (later)

Use independently versionable datasets (system, per-app, user data, explicitly disposable workspaces) instead of mandatory whole-volume rollback. Historical authority follows current placement plus the history right, not the old pathname. For deletions, use a deleted-children record on the deletion parent under current grant and history right; purged records expose no historical contents. Restore requires fresh current write/create authority at its destination, source history authority, and a new transaction.

System update workflow:

1. Verify mandatory retention reserve and pin a known-good system checkpoint.
2. Create a scoped writable candidate branch without duplicating unchanged extents.
3. Stage package/configuration changes in the candidate.
4. Launch affected services in an isolated test domain with constrained IPC/device/network authority.
5. Validate behaviour and dependencies against policy.
6. Promote atomically only if base head still matches or reconciliation succeeds; otherwise reject/discard. Secure boot/activation and supervisor coordination require explicit protocols.

Filesystem branching alone is not process/VM sandboxing. Do not allow a branch writer to change an ancestor by following old references or to gain greater authority than the originating capability. Read checkpoint, create branch, promote and pin are distinct rights with quotas/lifetimes. Discard eligible branch data via safe GC. No branch can defeat no-history/purge policy.

Other uses: safe private app migrations, development experiments, non-destructive edits, individual file recovery and future opt-in sync. Initial promotion may support only fast-forward or expected-base activation. Later merge uses an authorised merge base, compares identities and directory/metadata/extent changes, detects concurrent edits/name conflicts and demands explicit resolution. Arbitrary binary files and databases need application-specific merge policy. No silent last-writer-wins. Repair engine must not roll back current user policy/revocations or access private user data without scope.

## 13. Native UX and compatibility (later)

FS3 defines the core native service ABI in [SlateFS core](SLATEFS-CORE.md#7-native-service-and-abi-convergence). Longer-term desktop and SDK features include smart collections, timeline/preview/diff/restore, policy controls showing inherited settings, protected mandatory system-history indicator, recovery checkpoint health and explicit destructive confirmation/erasure status. No query grants broader authority than the selected resource.

Personalities project scoped path views; core FS3 converges only existing adapters and native APIs. New Linux breadth, Windows compatibility, broad external filesystem adapters and arbitrary legacy file mapping are outside the initial scope. A projected path never confers ambient native authority.

## 14. Format and migration

See [core format and migration](SLATEFS-CORE.md#8-fs3-migration-ownership-and-one-ledger). The v4 source stays intact until offline copy/verify/cutover succeeds. Preserve object bytes, identities, names, permissions, app-private state and audit separation; do not invent earlier history. Fixed-id name tables are retired at FS3; map legacy fixed launch grants explicitly to actual native folders/datasets and remove kernel id-range authorisation after conversion. Existing app state becomes app-owned folders, audit storage a separate non-versioned security/audit dataset. Unknown or corrupt media is never auto-formatted.

## 15. Implementation milestones

The near-term goal is deliberately small and buildable. [SlateFS core](SLATEFS-CORE.md) is the reviewable FS1–FS3 contract; it contains the frozen-candidate choices, format, ABI and concrete lanes. FS0 is a short design review of that contract, not an open-ended research milestone.

| Stage | Scope |
|---|---|
| FS1 | Stronger sector-level fault harness first, then codec/tree, allocator/commit protocol and block-queue prerequisite |
| FS2 | Native objects, sparse streaming extents, extent-key and current-security layout, ID allocation |
| FS3 | Native service convergence, explicit v4 migration/name-table retirement, ledger feed, production-path host/QEMU gates |
| Later history/security | Retained revisions and user retention controls, history authority, durable purge, package/install ownership and mandatory system history before production cutover |
| Later discovery | Scoped attribute indexes, saved/live collections, desktop timeline and optional content search |
| Later recovery | Retained checkpoints, branches, candidate updates, explicit restore/merge, M18 integration |
| Later hardening | Real key provider, verified sanitisation, metadata confidentiality, physical-device and anti-replay validation, opt-in replication |

The core test volume is not the sole production home of persistent system or private user data until the relevant mandatory-history/security gates are met. Existing Native Foundations/M11 numbering and unrelated milestones remain unchanged.

## 16. Verification

The [core gates](SLATEFS-CORE.md#9-work-packages-and-acceptance-lanes) are concrete host crash-matrix and QEMU reboot/crash paths, run first against the existing v4 store as well as the new format. Preserve acknowledged durability and actual capability scope; use seeded faults and negative controls, bounded RAM and a small user-visible 100 MiB file replacement scenario. Million-object host scale is a proposed structural target; measure latency, CPU, IPC, write amplification, cache high-water, fragmentation and reclaim cost under equivalent flush semantics.

Later acceptance adds retention policy/purge, scoped historical and live queries, branch isolation and promotion, repair without resurrecting grants or data, verified cryptographic/key sanitisation, and real-device evidence. Do not gate FS1–FS3 on these optional features or call them implemented.

## 17. Non-goals

Not literal Git on disk, limitless history, global dedup, all-purpose database queries in the kernel, mandatory cloud/AI search, global POSIX namespace, or speculative RAID/distributed consensus. Do not promise physical sanitisation from TRIM, integrity repair without a good copy or whole-media anti-rollback without an independent anchor. No Windows personality, branch/merge, live query or semantic search work in FS1–FS3.

The implementation choices needed to start are in [SlateFS core](SLATEFS-CORE.md). Later product retention defaults, full historical coverage/GC, cryptographic sanitisation, metadata privacy, branch merge, hardware-backed keys and external backup semantics remain explicitly later design work.

## 18. Research and prior art

Primary sources for FS0. This specification proposes their integration into Clean-Slate, not a reproduction of any implementation.

| Source | Relevance |
|---|---|
| [Git data model](https://git-scm.com/docs/gitdatamodel.html), [Git objects](https://git-scm.com/book/en/v2/Git-Internals-Git-Objects) | Immutable blobs, trees, commits, refs |
| Mashtizadeh et al., [Replication, History, and Grafting in the Ori File System](https://www.scs.stanford.edu/~dm/home/papers/mashtizadeh%3Aori.pdf), SOSP 2013 | Git-like content-addressing, snapshots, three-way merging and retention |
| Pfaff et al., [Ventana](https://static.usenix.org/events/nsdi06/tech/full_papers/pfaff/pfaff_html/index.html), NSDI 2006 | Branching and version access controls |
| [OpenZFS CoW](https://openzfs.github.io/openzfs-docs/Basic%20Concepts/Copy-on-write.html), [snapshots/clones](https://openzfs.github.io/openzfs-docs/Basic%20Concepts/Datasets/Snapshots%20and%20Clones.html), [scrub/resilver](https://openzfs.github.io/openzfs-docs/Basic%20Concepts/Operations/Scrub%20and%20Resilver.html) | Root publication, structural sharing, integrity/repair limits |
| [LMDB design](https://www.openldap.org/pub/hyc/20111010LDAPCon-MDB.html) | Small two-meta-page CoW B+tree and free-list design |
| [Apple File System Reference](https://developer.apple.com/support/downloads/Apple-File-System-Reference.pdf) | Object maps, snapshot structures and feature flags |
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
