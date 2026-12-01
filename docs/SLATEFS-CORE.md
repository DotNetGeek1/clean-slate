# SlateFS core — FS1–FS3

Status: candidate for design freeze after review (not an implemented format).  
Companion: [SlateFS vision and later work](SLATEFS.md). This document controls FS1–FS3; the vision describes subsequent capabilities, not extra initial acceptance gates.  
Baseline: main at 6ae744fb, including [#509](https://github.com/DotNetGeek1/clean-slate/issues/509) and [#528](https://github.com/DotNetGeek1/clean-slate/pull/528). Changes to the choices below require a reviewed amendment before changing the implementation.

## 1. Decisions and boundary

| Decision | Selected design |
|---|---|
| Tree | One reusable paged CoW B+ tree, separate typed trees for data, security and free extents |
| Publication | Two alternating checksummed selectors; each carries data AND security roots, allocator and retirement list; one transaction, two flushes |
| Identity | Volume-wide, monotonic ID/epoch high-water in the security tree, independent of data history |
| Encryption | One data key per immutable extent; wrapped by the dataset key; key table belongs to the current security root, never retained in a data checkpoint |
| Allocation | CoW free-extent tree; deferred frees by generation, no general reference counting in core |
| Geometry | 4096-byte pages, 512-byte logical sectors in the first QEMU lane; 4096-byte logical sectors also supported by host tests |
| Names | NFC UTF-8, case-sensitive and case-preserving; 255-byte after-normalisation bound; paths remain handle-relative |
| I/O | Host engine starts with existing synchronous BlockDevice; queued completion/shared buffers are a block-layer prerequisite to bounded, responsive production integration |
| History | Core maintains only current state and recovery selectors. No retained user snapshots/branches yet; format carries dataset and generation identities and a later commit-parent hook |
| Rollback | Software restore always republishes selected DATA under CURRENT security, never selects a historical security root. Whole-disk replay and malicious firmware are outside the core threat model |

FS1–FS3 deliver a working experimental native volume, not a claim of user-facing version control, secure deletion or production data safety without the later gates. The mandatory system-history requirement remains the long-term product contract; do not switch recoverable system state to SlateFS as its sole production store until installed-system/package ownership, retention and recovery are implemented. Audit/security state is a separate class.

## 2. FS1a first: fault harness and block prerequisites

Start with tests, before changing the engine. The existing block/src/fault.rs wrapper models counted write/flush failure but its normal power-off drops pending writes. Importantly, store/tests/support/fault_device.rs and store/tests/fault_matrix.rs **already** have a more demanding test device: live/durable images, pending write subsets/order, prefix tears, dropped flush, misdirection and mutation tests. Reuse and extract their generic portions into block's alloc-enabled test support without importing store format knowledge. Do not build a third unrelated fault simulator.

Extend the strong device from whole pending writes and prefix tears to independently selectable **logical sectors**. Represent a pending write as ordered sector patches. A reproducible crash plan can persist any subset of unflushed patches in arbitrary order (including overlapping writes to one LBA); support a prefix tear inside a sector as defence in depth. Live reads see latest completed writes; successful honest flush persists all preceding successful writes in issue order. An interrupted flush may leave some/all/none of pending patches durable and returns an error. A failed write may have landed. Reboot discards remaining cache and faults. Include bit flips, wrong-LBA writes and deliberately lying flushes in a separately labelled dishonest/corruption mode. Record seed, operation ordinal, sector choices and durable image on failure.

Run existing v4 crash tests with this backend first. Keep their independent intactness oracle and exact acknowledgement guarantees. Enumerate all subsets/orders for small cases (up to 6 patches); sample deterministic workloads otherwise. Test at every write/flush boundary, including the operation in flight; 512 and 4096 logical sector sizes, split 4 KiB node writes at 512-byte boundaries, and bounded variants that tear selectors. Each PR tests a bounded fixed seed set; a scale option expands it. Negative controls deliberately omit the first flush, swap root pointers, skip deferred free, or allocate an ID from data history and demonstrate the relevant tests fail.

Block-layer work is a distinct FS1 lane: add a bounded queued interface above the existing BlockDevice contract, with device-owned request IDs, completion/timeout/reset outcomes, shared-buffer ownership until terminal completion, cancellation semantics and a flush fence that covers preceding writes. Start queue depth 1 through the synchronous adapter; allow multiple outstanding requests only after ordering and DMA/lifetime tests. Do not introduce FUA or assume write-through. Production service waits on completion notifications (no polling/spinning). The host engine and layout tests can start on the synchronous contract while this work runs; production convergence (FS3) uses the proven queue/IPC adapter. Do not make an asynchronous Rust executor or broad new kernel I/O subsystem a prerequisite to writing FS1's first tree test.

## 3. Disk geometry and format v1

All integers little-endian except ordered numeric tree-key components (big-endian for bytewise ordering). Everything is encoded field-by-field, not by Rust struct layout. Sector size is 512 or 4096; page size is exactly 4096. Volume length is an integral number of pages, at least 256 pages. Page 0 and page 1 are selector slots, reserved in the allocator forever. Page number p maps to LBA p * (4096 / sector_size), with checked arithmetic. No volume sectors outside this geometry are touched. Segment page I/O into sector-aligned requests no larger than BlockGeometry::max_transfer_blocks (including devices allowing fewer than 8 sectors/request).

### Selector (one logical sector)

Write the selector in the first logical sector of each reserved page; remaining sectors of the page are reserved. Selector bytes beyond the 192-byte header are zero; CRC-32C at offset 184 covers the entire logical sector with that field zeroed. Independent slot numbers detect swaps/misdirection. Both slots may have generation 0 only at initial format and then must agree on logical state. Equal nonzero generations or conflicting equal-generation roots are corruption.

| Offset | Bytes | Field |
|---:|---:|---|
| 0 | 8 | ASCII SLATEFS1 |
| 8 | 2 | format version = 1 |
| 10 | 2 | header length = 192 |
| 12 | 4 | logical sector bytes |
| 16 | 8 | volume page count |
| 24 | 16 | volume UUID |
| 40 | 8 | generation (u64, checked increment) |
| 48 | 1 | slot number (0 or 1) |
| 49 | 7 | zero |
| 56 | 8 | compatible features |
| 64 | 8 | read-only-compatible features |
| 72 | 8 | incompatible features (bit 0 = encrypted extents) |
| 80 | 24 | data-tree root PageRef |
| 104 | 24 | security-tree root PageRef |
| 128 | 24 | free-extent-tree root PageRef |
| 152 | 24 | deferred-free list head PageRef |
| 176 | 8 | parent generation for the linear commit (0 in genesis) |
| 184 | 4 | selector CRC-32C |
| 188 | 4 | zero |

PageRef = page number u64, birth generation u64, expected CRC-32C u32, zero u32. Null is all zero and allowed only for an empty deferred-free list (trees have real empty root leaves). No reference to slot pages. A valid newer selector with an unknown incompatible flag refuses mount rather than falling back to something older; unknown read-only-compatible flags permit read-only mount, compatible flags can be ignored. No auto-format at mount; explicit format checks authorised target and volume geometry, rejects a nonblank target unless separately authorised. Genesis reserves pages 0–4: the initial empty data root at page 2, security root containing the volume record with zero high-waters/cursors at page 3, free root containing range [5, page_count) at page 4, empty retirement list. Write roots and flush before publishing slot 0, flush, then slot 1 and flush. A single valid genesis slot is sufficient after interruption; a torn first format with no valid slot is refused, not automatically reinitialised. Dataset/root creation is a normal subsequent transaction.

### Metadata pages

All metadata nodes are exactly 4096 bytes. Header is 64 bytes:

| Offset | Bytes | Field |
|---:|---:|---|
| 0 | 4 | ASCII SLN1 |
| 4 | 1 | node type (1 leaf, 2 internal, 3 deferred-free list) |
| 5 | 1 | level (0 for leaf/list) |
| 6 | 2 | item count |
| 8 | 4 | tree ID (1 data, 2 security, 3 free, 4 retirement) |
| 12 | 4 | zero |
| 16 | 8 | owning dataset ID (0 for global mixed-dataset trees) |
| 24 | 8 | birth generation |
| 32 | 8 | this physical page number |
| 40 | 4 | CRC-32C over all 4096 bytes, field zeroed |
| 44 | 2 | end of forward slot array |
| 46 | 2 | start of backward packed records |
| 48 | 16 | zero |

On every read check the expected PageRef generation/checksum, in-page CRC, page number, type, tree, owner and level before interpreting records. A valid stale block has its own valid CRC but cannot satisfy a different parent's expected generation/checksum. This detects accidental corruption/lost or misdirected writes, not adversarial forgery. An immutable page is never edited in place. Only selectors are overwritten.

### B+ tree

One implementation (no sibling pointers, prefix compression, overflow records or arbitrary SQL). Slotted leaves/internal nodes: a forward array of u16 record offsets; packed records at page end begin with u16 key length and u16 value length, then key and value without padding. Pack deterministically in key order, zero unused bytes. Keys 1–272 bytes, values 0–512 bytes. Leaf keys strictly increase by bytewise comparison. Internal entries are (minimum key of child, PageRef); descend by greatest minimum <= search key (first child if below all minima). Repeat context/range validation on descent; traverse with a bounded ancestor stack for pagination rather than mutable leaf links.

Insert/update copies the touched path; split into two nonempty nodes at the byte-balanced legal boundary, propagating minimum keys up (split root when necessary). Delete removes empty children and collapses a singleton root; merge adjacent siblings on the same level if combined records fit, otherwise leave them; no minimum-occupancy promise in v1. Recompute minima whenever they change. Limit height to 16; explicitly fail if exceeded. Test full nodes, empty roots, split, merge, boundary search, sorted range and corrupt offsets. FS1 produces golden byte fixtures and an independent BTreeMap model before FS2 records proliferate.

## 4. Roots and record schemas

Three global B+ trees use a one-byte tag, followed by exact typed key components. Numeric key parts are unsigned big-endian for sorting, numeric values little-endian. Leaf values in the data/security/free trees include a u8 schema version (1), followed by these fields (internal PageRefs and retirement-list records are not version-prefixed); reserved bytes zero. Fixed numeric widths below are u64 unless explicitly stated.

| Tree / tag | Key body | Value body |
|---|---|---|
| Data 0x01 dataset | dataset ID | root object ID; parent-data-generation hook (0 initially) |
| Data 0x02 object | dataset, object ID | epoch, parent ID, revision generation, logical length, kind u8 (file=1, folder=2), name length u16 + NFC UTF-8 name |
| Data 0x03 child | dataset, parent ID, NFC name bytes | child ID, epoch |
| Data 0x04 extent | dataset, object ID, logical page index | extent ID, physical page number, birth generation, ciphertext/payload CRC32C u32 |
| Security 0x01 volume | empty | object epoch high-water, extent ID high-water, grant ID high-water, boot epoch, change-feed oldest generation + ordinal u32 |
| Security 0x02 class | dataset | class u8 (user=1, app=2, system=3, scratch=4, audit=5), attested owner ID, reserved policy flags u64 |
| Security 0x03 key | dataset, extent ID | algorithm u8, wrap nonce 24 bytes, wrapped 32-byte extent key + 16-byte tag, data nonce 24 bytes, data tag 16 bytes |
| Security 0x04 object tombstone | dataset, ID, epoch | delete/purge generation, last parent ID, flags u8 (ordinary deletion or purge fence) |
| Security 0x05 outcome | attested 16-byte session ID (boot epoch + kernel session number) | latest request sequence, disposition/status, result bytes <= 128, generation |
| Security 0x06 fixed alias | legacy fixed resource ID | dataset, current root object ID, epoch |
| Security 0x07 change | generation, ordinal u32 | operation u8, app/dataset/object/epoch/parent IDs |
| Security 0x08 orphan | dataset, object ID | epoch, cleanup cursor (logical page index) |
| Security 0x09 grant (reserved for #487) | grant ID | dataset, object ID, epoch, grantee identity, rights bitmask, revoked flag |
| Free 0x01 free range | first page | nonzero page count |

Core binds runtime grants as today; persistent grant administration is later. Reserve the grant record tag and exercise synthetic revocation records in rollback tests, without adding a production persistent-grant API. Security flags and metadata tags not recognised by a reader are incompatible until defined in a reviewed feature amendment. No plaintext key is stored in a data node. Dataset class and revoked/erased identity state are current-only. A later commit/checkpoint registry can add a tagged record with a data PageRef, parent generation(s) and retention pin, never a security PageRef. Core does not expose checkpoint/branch APIs.

Use the existing dynamic ID convention: object ID = FOLDER_ID_BASE + epoch, where epoch < 2^63-1 (u64::MAX reserved). Allocate strictly above the durable high-water, skip reserved/conflicting imported IDs, fail on exhaustion. A single volume coordinator allocates all datasets and eventually all branches. Existing fixed IDs are aliases, not a basis for arithmetic authorisation. IDs must not escape a tentative transaction before successful publication; aborted unpublished IDs need not be reserved, but an acknowledged or possibly published incarnation is never reused. On an ambiguous commit stop writes and remount/reconcile first. Fixed legacy object slots are mapped to actual new incarnations via explicit aliases if needed, never mistaken for enduring data IDs.

Folders have no payload; each object has exactly one real parent (root uses reserved parent 0). Create updates object + child atomically. Move updates both directory entries + parent, checks current source/destination grant, cycles, depth <= 64, identity and dataset (cross-dataset moves are copy/delete only, explicit). Replacing a file removes the old destination from the namespace and fences its incarnation; folder replacement rejected. Parents/children/length/kind/extent references must agree. Authorisation walks current parent IDs through indexed lookups with bounded depth; no whole volume scan.

Extents in v1 are one immutable 4 KiB logical data page, chosen deliberately to make small random edits, sparsity and encryption straightforward. Larger contiguous allocation, coalesced extent maps, compression and reflinks are later optimisations. Missing logical page means zero; partial writes read/verify existing page then replace; partial truncate clears tail so extending cannot reveal stale bytes. Length is u64, reject arithmetic overflow. Range deletes/truncates traverse only affected pages. For a file too large to delete in one transaction, unlink/replace atomically removes its child entry, records a tombstone and adds an orphan-cleanup record. No open or read through the old identity after this commit; the hidden record/extents exist only for service cleanup. Reclaim keys and extents in bounded batches, advancing the durable cleanup cursor; on restart resume from the orphan records. Final batch deletes the hidden object and cleanup record. An oversized truncate returns TooLarge in v1 (caller can construct a replacement in chunks and rename); never claim atomic truncation while leaving stale tail data accessible. No sharing between distinct *live* objects in core; future retained data roots can refer to the same extent ID. Extent ID allocated from security high-water; never reuse.

## 5. Key choice and threat model

Extent (not revision) is the key unit. One physical immutable encrypted page has exactly one random 256-bit data key. Use XChaCha20-Poly1305 via a reviewed RustCrypto implementation; ciphertext remains 4096 bytes, tag/nonce in the current security key record. Use random 24-byte nonces, AAD containing volume UUID, dataset ID, extent ID and a distinct data/wrap purpose label; data AAD also includes logical object ID and page index. Wrap extent key with a per-dataset wrapping key derived via HKDF-SHA256 from externally supplied volume secret and dataset identity, with distinct domain label. Expose a KeyProvider/entropy interface, not a homemade key derivation or persisted raw volume master. Authentication, checksum and identity checks precede returning plaintext. Never substitute zeroes on authentication failure.

Feature bit 0 distinguishes encrypted from **unencrypted experimental fixtures**. FS1 layout tests can use plain fixture data; FS2 encrypted host fixtures use a test-only key provider; FS3 QEMU can inject fixture keys for test disks. A secure platform key provider, metadata confidentiality, entropy and durable key destruction are separate security gates before private production use. Neither the plain format nor a hard-coded test key may be marketed as private storage. Migration cannot erase plaintext that was already written elsewhere.

When replacing/deleting an unshared current extent in core, remove its key record in the same committed transaction (old crash selector still has its own coherent old key root). Orphan cleanup removes keys only after the namespace fence is committed. The security key table is updated **logically in place** (one current version): physically it uses transient CoW pages for the same atomic publication as data. Do not snapshot it, reference it from checkpoint records, export it via history API, or accept a historical key from a data root. Writing security pages truly in place before selector publication would violate crash atomicity. Two recovery selectors necessarily leave older wrapped-key copies on disk until reclaimed; reclamation alone is not physical sanitisation. Strong cryptographic purge requires verified key sanitisation including old wrapped-key copies/recovery material, not just deleting a row while the wrapping key still exists.

In later history implementation, revoke access to a purged revision through current security state. Remove keys only for extents with **no remaining authorised live/retained reference**. A shared unchanged extent remains decryptable as part of an independently permitted revision, not as proof all old bytes vanished. If a purge would affect unrelated live data, refuse or scope it accurately. NIST erasure guarantee is distinct from logical history removal. No cross-dataset deduplication.

## 6. Allocation and single publication

One volume-wide free-extent tree (nonoverlapping, nonadjacent merged ranges). Initially occupies all usable pages except format metadata. No reference counts or retained snapshots in core. Track replaced metadata pages, removed payloads and retired allocator/list pages when building a transaction. Deferred-free pages are an immutable linked list of ranges (type 3, tree 4, owner 0, level 0; record key BE start page u64, value LE page count u64; reserve final 24 bytes for next PageRef; checked no cycle/duplicates). List head in selector; each list belongs to that selector's generation.

At current N, list R(N) contains pages no longer reachable by N's current roots but possibly needed by N-1. When forming N+1, insert R(N)'s ranges into the *new* free tree; **do not allocate from these newly freed ranges in N+1**. Only after N+1's selector flush is durable may N+2 reuse them. Old R(N) list pages are themselves retired in R(N+1). No page still reachable from a current root may be retired. Later retained roots add a pin/reachability gate to the same rule; do not implement them by ignoring allocator ownership.

Choose lowest fitting free ranges from the current tree, with checked allocation/reservation. Keep 64 pages of emergency metadata headroom inaccessible to regular payload allocation; write transactions bounded initially to 64 modified payload pages and 256 new metadata/retirement pages. Metadata planning is done before the first persistent write. To avoid allocator self-allocation recursion:

1. Stage data/security mutations and collect replaced pages. Reserve their new pages from current free ranges.
2. Reserve a separate allocator/list scratch pool of 16 pages from remaining current free ranges; remove all reserved ranges in the proposed free tree, add R(N)'s released ranges, coalesce.
3. Build free-tree CoW paths using the reserved pool only. If short, discard plan and retry doubling pool up to 256 total metadata pages; no new allocation during publication. Record old allocator nodes it replaced.
4. Build R(N+1) from newly retired data, metadata and previous-list pages; use remaining reserved pool for list pages, retire unused pool pages too (coalesce ranges, compute page count until stable). If capacity exceeded, replan or return NoSpace/TransactionTooLarge without writing.
5. Validate free/retire/allocated sets and checked address arithmetic. Host scrub walks all roots and compares against independent reachability model.

Large operations can use bounded batches; a multi-transaction write makes each successful batch durable, not an entire arbitrarily large file atomically replaced. Use a temporary file then atomic rename for whole-file replacement. On near-full volume refuse before damaging acknowledged state; permit reserved metadata budget for freeing data. Instrument allocator reserve, used, retired and free counts.

### Commit and mount

Only one modifying transaction and one consistent read operation at a time in core; no long-lived pinned readers across commit. Cache handles identify current objects, not retained root pages. This avoids needing reader epochs in FS1; concurrency expansion is later. Each transaction constructs D(N+1), S(N+1), F(N+1), R(N+1) together. Write new payload and metadata pages; flush; write inactive selector with **both** D and S plus F/R and generation; flush; acknowledge. There is no separate security publication protocol.

Mount verifies both selector headers independently and chooses the highest valid generation. It validates all referenced root pages before accepting; a valid newest selector with malformed/unsupported root/security state refuses rather than mounting older permissive state. On an interrupted selector write the old intact selector can win; that is unacknowledged crash recovery, not user rollback. Never splice a security root from one crash selector onto a data root from another. A read error or post-ack corruption whose latest state cannot be established fails closed; no claim of anti-rollback against arbitrary media corruption/replay. No raw-root mount of an old security tree.

Software restore later is a new N+1 transaction that imports eligible data from a retained root while maintaining current security high-waters, fences, keys, policy and free-space state. Validate/resolve object identity, extent availability and current grants before publication, not just copy a selector. FS1 host tests exercise the two-root invariant; FS2 test-only older data-state import after ID allocation, revocation or deletion proves the security high-water/fence doesn't rewind. Production restore belongs to later history work.

If an I/O error occurs after writes start, poison that writer and reopen from durable selectors; no retry by guessing outcome. Outcome record for the mutating request publishes in the same commit. Sessions are attested; advance the durable boot epoch before accepting clients on a new boot, keep that epoch on a same-boot service restart and bind it to kernel session numbers. Use one outstanding mutating request/client, monotonically increasing mutation sequence separate from read correlation IDs; same seq returns cached disposition, older seq rejects stale, future gap rejects. Keep latest for each active session until kernel attests it cannot replay; bound sessions and fail admission before overflow. After reboot old client sessions are invalid; an explicit recovery inquiry does not silently repeat a request. No exposed ID/result before durable success, and no speculative success on timeout.

## 7. Native service and ABI convergence

Engine API (Rust, independent of syscall transport): format/open/inspect, begin(expected_generation), lookup(parent,name), list(parent,after_name,limit), create(parent,name,kind), read_at(id,epoch,offset,out), write_at(tx,id,epoch,offset,in), truncate, rename/move, remove, commit(operation_id). Reads use one logical generation; paged cursors bind expected generation and last normalised name, return StaleCursor if mutated. Limit data per op to 64 KiB and mutation batches to transaction budget. Explicit errors for NotFound, Denied (use current indistinguishable absent response at capability boundary), Stale, Conflict, InvalidName, NoSpace, TooLarge, Corrupt, Unsupported, UnknownOutcome.

FS1/2 engine does not depend on native-abi. FS3 keeps the existing object syscalls and attested service boundary, adapts runtime mostly through current Folder operations, then adds one versioned *service* request protocol for large buffer/range calls and longer names. No new ambient filesystem syscall or kernel tree logic. The new contract has a fixed 80-byte little-endian header:

| Offset | Bytes | Field |
|---:|---:|---|
| 0 | 2 | version = 2 |
| 2 | 2 | opcode (1 lookup, 2 list, 3 create-file, 4 create-folder, 5 read-at, 6 write-at, 7 truncate, 8 rename, 9 remove, 10 commit, 11 open-folder) |
| 4 | 4 | flags, zero initially |
| 8 | 8 | request sequence |
| 16 | 8 | object ID (folder ID for child ops) |
| 24 | 8 | epoch |
| 32 | 8 | expected generation (u64::MAX for current non-cursor read; mutations require current expected value) |
| 40 | 8 | logical offset / new length / destination folder ID / list result limit according to op |
| 48 | 8 | input byte length (read-at: requested bytes) |
| 56 | 8 | buffer offset |
| 64 | 8 | destination epoch for rename (otherwise 0) |
| 72 | 8 | reserved zero |

Payload is an independently validated shared-buffer slice bound to the request by the kernel, not a caller-chosen pointer/token inside this record. Kernel supplies authenticated holder/session, capability, rights, directory anchor and app ID from existing mechanism. Service looks up actual object/epoch and verifies current subtree for source **and destination**. Lookup/create/remove name is NFC UTF-8 bytes (1–255), rename payload is u16 source length, u16 destination length, then names; list carries exclusive last-name or empty start, max 64 results/page (offset field); length is cursor byte length. The attested buffer descriptor defines capacity independently of input length; copy input before writing completion into shared storage. Return only records fitting capacity, or TooLarge if none can fit. Returned record: dataset, ID, epoch, size and revision u64s, kind u8, name length u16, name bytes. Completion: version u16, status u16, reserved u32, request sequence u64, committed/read generation u64, returned byte count u64 then bounded output. v2 status codes: 0 OK, 1 NotFound (including unauthorised indistinguishable absence), 2 Stale, 3 Conflict, 4 InvalidName/InvalidRequest, 5 NoSpace, 6 TooLarge, 7 Corrupt, 8 Unsupported, 9 UnknownOutcome, 10 NotEmpty, 11 StaleCursor. Session caps, buffer bounds, flags and unsupported calls checked. Keep kernel IPC numbers/transport implementation in the native ABI integration issue; this payload layout is the target contract, not a new syscall allocation.

Old v1 32-byte names/512-byte payload clients may use an explicit adapter for operations with unchanged semantics; never silently truncate a longer name for old callers. Staged WRITE_AT/TRUNCATE/COMMIT clients stay on v4 until converted together, then retire that staging protocol; do not silently map the staged ABI to a durable v2 mutation. New v2 range writes/truncates durable on successful request; multi-operation atomicity in core is internal to service operations, with COMMIT as a flush/no-op if no pending work. No silent global commit of another app's staged data. Gate ABI conversion on tests of required native programs.

## 8. FS3 migration, ownership and one ledger

Use offline copy/verify/publish to a separately provisioned target volume; no in-place v4 rewrite. Read v4 using the existing validating reader (read-only); preserve normal tree IDs/epochs, bytes, names, topology and reserved aliases; start security high-water above every imported epoch/ID. Source stays untouched and readable until an explicit verified cutover. Reject unknown/corrupt input; no auto-format. Detect NFC name collisions or malformed legacy names and report an explicit migration conflict rather than silently replacing files. Record manifest of original-to-target IDs, sizes and digests; verify every object and tree relation; import is a baseline, not invented old history.

Retire all three naming models into native objects/folders at FS3 cutover:

| v4 source | SlateFS target |
|---|---|
| Home/Documents/#509 tree | Native user dataset, stable tree identities; fixed launch IDs resolve through security aliases |
| Per-app fixed table at APP_STATE_DIRECTORY_BASE | Per-app state folder/dataset owned by attested app identity; decode table and entry lengths; issue folder grants |
| Linux /tmp 0x4C0000 and probe 0x4E0000 | Scratch/test folders; existing optional Linux adapter uses scoped native paths, no arithmetic |
| Audit store 0x4F0000 | Separate audit/security dataset; bounded audit retention, no revision history (metadata minimisation) |
| Other registered fixed objects | Explicit owner/class and object alias; unknown ownership refuses activation pending user/admin decision |

App state, audit, shell, Documents, probe and existing Linux projection migrate together; after no production path uses name-table ranges, remove directory::covers/is_entry_of range authorisation and kernel mapping of table entries. Fixed grants only name a trusted alias, storage service attests current linked folder/epoch; no ambient range assumption. Existing lanes remain on v4 until the new convergence gate runs them on SlateFS. Retain old reader only for validated offline migration. Reboot/restart and migrate captures including pre-#509 home migration cases via the existing conversion path; failed migration never destroys the source or allows stale grants.

Commit summary is the sole new durable filesystem mutation event source: change generation, operation/session, kernel-attested app, object/epoch, coarse mode and appropriate authorised parent IDs. No confidential names/content in general audit records. Commit summary records live under security-tree tag 0x07 keyed by generation then ordinal so data rollback cannot rewind the ledger; retain a bounded ring of 256 committed mutation summaries with an explicit oldest cursor in the volume record, acknowledge gaps. The current privacy ledger (#409) consumes committed mutation summaries with idempotent generation/ordinal cursor instead of reconstructing 512-byte table diffs. Kernel-authorised read access has no mutation commit; keep existing attested read accounting separately. Migration removes the table-diff paths only after equivalent ledger evidence, including restarts, no duplicate replay and documented bounded loss. The audit dataset is not subject to general mandatory *revision* history; lifecycle/security events have bounded audit retention.

## 9. Work packages and acceptance lanes

| Order | Work and exit signal |
|---|---|
| FS1a fault support | Extract/extend harsh sector simulator; existing v4 fault matrix still green; reproduce missing-flush and torn-selector negative controls. First proposed command: cargo test -p clean-slate-store --test fault_matrix |
| FS1b codec/tree | Host fixture format, PageRef and selector checks, B+ tree codec, insert/delete/model tests, feature flags, wrong-child generation/CRC negatives. Proposed cargo test -p clean-slate-store --test slatefs_tree |
| FS1c allocator/commit | Host root pair, free/deferred reuse, both flushes, full-disk and uncertain-outcome tests. Proposed cargo test -p clean-slate-store --test slatefs_crash_matrix; extract testkit first |
| FS1d block queue | Bounded completions/timeout/reset, shared buffer ownership, flush fencing; existing VirtIO and M5 lane green; prerequisite for FS3, parallel with host engine once interface frozen |
| FS2 data/security | Files/folders/extent keys, sparse and streaming I/O, monotonic identities and current-security checks, independent model; proposed cargo test -p clean-slate-store --test slatefs_objects |
| FS3 service | Migrate v4, replace fixed tables, adapt runtime/picker/ledger, queued block I/O with bounded 8 MiB service budget: 4 MiB clean cache, <=1.25 MiB dirty page plan, remaining for indexes/scratch/IPC (measure and tune rather than scale with disk); keep unrelated-app progress |
| FS3 reboot | Proposed cargo xtask test-slatefs-reboot: real default-path service on lane-owned experimental disk, two+ boots, shell/Documents and hostile scope check, no fake transport |
| FS3 crash | Proposed cargo xtask test-slatefs-crash: halt guest at each flush boundary of a short committed document change/rename, reboot same image, assert exact acknowledged bytes and coherent roots; seeds/logs, finite timeouts |

Names above are new proposed tests except existing fault_matrix; do not claim they exist yet. Run host gates on every core PR, QEMU lanes as soon as production path is available, exact integrated-main CI authority. No new filesystem policy implementation before the first harsh backend negative control is green/red as expected.

Scale gates: million generated objects host-side; 4 KiB overwrite in a large file without unrelated writes; mount without reading all data; record allocation/IPC/I/O counts, p95 latency, peak service memory against fixed budgets. Small visible integration target: Documents or its SDK range writer saves a 100 MiB file using chunks, verifies checksummed bytes across reboot. Crash at every flush of the final durable save/rename transaction (and a seeded sample during streaming; exhaustive per-flush production run optionally extended lane), either old file or complete replacement visible, never a partial published replacement. Test with a disk large enough and a cap scoped to the test file; QEMU need not exhaustively boot thousands of times to exercise every streamed chunk (host crash matrix covers those). Distinguish benchmark thresholds from correctness; no increase to service heap proportional to volume.

## 10. Later (not FS1–FS3 work)

- Actual retained revisions/checkpoints, user-selectable history/retention, permanent history purge and tested cryptographic erasure; package/install-from-disk ownership enables protected mandatory system history and recovery gates. Audit/security gets bounded audit history only, not file revisions.
- Historical authority rule to preserve: history right AND current grant covering the object's current location. Moving out of a granted folder removes its history visibility, regardless of where old pathname was. Deleted objects have a deleted-children record keyed by deletion parent and ID/epoch, with current authority over that parent; purged objects have only an opaque fence, no recoverable listing. Restore requires current write/create authority to the destination and history authority to the source, produces a new transaction, never expands a grant; identity resurrection is not automatic.
- Retained data-root reachability, per-extent key GC, verified key sanitisation, metadata confidentiality, external backup/replication and trusted offline anti-replay anchors.
- Branches, merge, candidate updates/repair, live query subscriptions, tags/typed discovery, content/semantic/AI search, timelines, Windows personality and general sync. Personalities project scoped path views; Linux work remains parked except existing adapter convergence. Dataset IDs, commit generations/parent hook and bounded change summaries leave a format extension path; define incompatible features if layouts ever need changing.

## References

- [Original vision](SLATEFS.md) and [review baseline #528](https://github.com/DotNetGeek1/clean-slate/pull/528).
- [LMDB design](https://www.openldap.org/pub/hyc/20111010LDAPCon-MDB.html): alternating meta pages, data/free B+ trees and CoW.
- [Apple File System Reference](https://developer.apple.com/support/downloads/Apple-File-System-Reference.pdf), [APFS overview](https://developer.apple.com/documentation/foundation/about-apple-file-system): object maps, snapshots and feature flags.
- [OpenZFS CoW](https://openzfs.github.io/openzfs-docs/Basic%20Concepts/Copy-on-write.html) and [Btrfs design](https://btrfs.readthedocs.io/en/stable/dev/dev-btrfs-design.html): immutable paths, checked roots and extent allocation.
- [RustCrypto AEAD documentation](https://docs.rs/chacha20poly1305/): XChaCha20-Poly1305.
- [NIST SP 800-88 Rev. 2](https://csrc.nist.gov/pubs/sp/800/88/r2/final): cryptographic erasure prerequisites.
