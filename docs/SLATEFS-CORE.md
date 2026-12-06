# SlateFS core — FS1–FS3

Status: candidate for design freeze after review (not an implemented format).  
Companion: [SlateFS vision and later work](SLATEFS.md). This document controls FS1–FS3; the vision describes subsequent capabilities, not extra initial acceptance gates.  
Baseline: main at 6ae744fb, including [#509](https://github.com/DotNetGeek1/clean-slate/issues/509) and [#528](https://github.com/DotNetGeek1/clean-slate/pull/528). Changes to the choices below require a reviewed amendment before changing the implementation.

## 1. Decisions and boundary

| Decision | Selected design |
|---|---|
| Tree | One reusable paged CoW B+ tree, separate typed trees for security and free extents, and **one data tree per dataset** reached from a dataset directory tree |
| Publication | Two alternating checksummed selectors; each carries the dataset directory AND security roots, allocator and retirement list; one transaction, two flushes |
| Identity | Volume-wide, monotonic ID/epoch high-water in the security tree, independent of data history |
| Encryption | One data key per immutable extent; wrapped by a dataset key for a numbered **key epoch**; key table belongs to the current security root, never retained in a data checkpoint |
| Concurrency | Optimistic checks are per object (its revision), never volume-wide; one serial commit coordinator may group several clients' requests into one transaction |
| Allocation | CoW free-extent tree; deferred frees by generation, no general reference counting in core |
| Geometry | 4096-byte pages, 512-byte logical sectors in the first QEMU lane; 4096-byte logical sectors also supported by host tests |
| Names | NFC UTF-8, case-sensitive and case-preserving; 1–255 bytes after normalisation; a name may not be `.` or `..` and may not contain U+0000 NUL or U+002F `/`; Unicode version pinned in the volume record; paths remain handle-relative |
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

Write the selector in the first logical sector of each reserved page; remaining sectors of the page are reserved. Selector bytes beyond the 192-byte header are zero; CRC-32C at offset 184 covers the entire logical sector with that field zeroed. Independent slot numbers detect swaps/misdirection. Generation g is always written to slot g mod 2, so the writer never has to remember which slot is inactive and a selector whose slot field disagrees with its generation's parity is corrupt. Two valid selectors with equal generations are corruption.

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
| 80 | 24 | dataset-directory tree root PageRef |
| 104 | 24 | security-tree root PageRef |
| 128 | 24 | free-extent-tree root PageRef |
| 152 | 24 | deferred-free list head PageRef |
| 176 | 8 | parent generation for the linear commit (0 in genesis) |
| 184 | 4 | selector CRC-32C |
| 188 | 4 | zero |

PageRef = page number u64, birth generation u64, expected CRC-32C u32, zero u32. Null is all zero and allowed only as the head of an empty deferred-free list and as a list node's `next` terminator (trees have real empty root leaves). No reference to slot pages. In FS1–FS3 every commit is linear: the parent generation is generation − 1, and 0 in genesis. A valid newer selector with an unknown incompatible flag refuses mount rather than falling back to something older; unknown read-only-compatible flags permit read-only mount, compatible flags can be ignored. No auto-format at mount; explicit format checks authorised target and volume geometry, rejects a nonblank target unless separately authorised. Genesis reserves pages 0–4: the initial empty dataset-directory root at page 2, security root containing the volume record with zero high-waters/cursors at page 3, free root containing range [5, page_count) at page 4, empty retirement list. Zero both selector pages, write roots and flush, then publish generation 0 in slot 0 and flush. Slot 1 stays invalid (zeroed) until generation 1 is published there. A single valid genesis slot is the normal post-format state; a torn first format with no valid slot is refused, not automatically reinitialised. Dataset/root creation is a normal subsequent transaction.

### Metadata pages

All metadata nodes are exactly 4096 bytes. Header is 64 bytes:

| Offset | Bytes | Field |
|---:|---:|---|
| 0 | 4 | ASCII SLN1 |
| 4 | 1 | node type (1 leaf, 2 internal, 3 deferred-free list) |
| 5 | 1 | level (0 for leaf/list) |
| 6 | 2 | item count |
| 8 | 4 | tree ID (1 dataset data, 2 security, 3 free, 4 retirement, 5 dataset directory) |
| 12 | 4 | zero |
| 16 | 8 | owning dataset ID (the dataset for tree 1, never 0; 0 for the global trees 2–5) |
| 24 | 8 | birth generation |
| 32 | 8 | this physical page number |
| 40 | 4 | CRC-32C over all 4096 bytes, field zeroed |
| 44 | 2 | end of forward slot array |
| 46 | 2 | start of backward packed records |
| 48 | 16 | zero |

Field 44 is the offset just past the slot array (64 + 2 × item count). Field 46 is the offset of the first record; with no records it is the end of the record area. The record area ends at the page end (4096), except in a deferred-free list node, where it ends at 4072 and the last 24 bytes hold the next PageRef. Records are packed in ascending key order at ascending addresses, with no gaps, so the last record ends exactly at the end of the record area and slot i holds the offset of record i. Bytes between field 44's and field 46's offsets are zero.

On every read check the expected PageRef generation/checksum, in-page CRC, page number, type, tree, owner and level before interpreting records. A valid stale block has its own valid CRC but cannot satisfy a different parent's expected generation/checksum. This detects accidental corruption/lost or misdirected writes, not adversarial forgery. An immutable page is never edited in place. Only selectors are overwritten.

### B+ tree

One implementation (no sibling pointers, prefix compression, overflow records or arbitrary SQL). Slotted leaves/internal nodes: a forward array of u16 record offsets; packed records at page end begin with u16 key length and u16 value length, then key and value without padding. Pack deterministically in key order, zero unused bytes. Keys 1–272 bytes, values 0–512 bytes. Leaf keys strictly increase by bytewise comparison. Internal entries are (minimum key of child, PageRef); descend by greatest minimum <= search key (first child if below all minima). Repeat context/range validation on descent; traverse with a bounded ancestor stack for pagination rather than mutable leaf links.

Insert/update copies the touched path; split into two nonempty nodes at the byte-balanced legal boundary, propagating minimum keys up (split root when necessary). Delete removes empty children and collapses a singleton root; merge adjacent siblings on the same level if combined records fit, otherwise leave them; no minimum-occupancy promise in v1. Recompute minima whenever they change. Limit height to 16; explicitly fail if exceeded. Test full nodes, empty roots, split, merge, boundary search, sorted range and corrupt offsets. FS1 produces golden byte fixtures and an independent BTreeMap model before FS2 records proliferate.

## 4. Roots and record schemas

Every B+ tree uses a one-byte tag, followed by exact typed key components. Numeric key parts are unsigned big-endian for sorting, numeric values little-endian. Leaf values in the directory/data/security/free trees include a u8 schema version (1), followed by these fields (internal PageRefs and retirement-list records are not version-prefixed); reserved bytes zero. Fixed numeric widths below are u64 unless explicitly stated.

The selector's dataset directory maps each dataset to the root of **its own** data tree. A dataset is therefore the unit a later checkpoint, quota, restore or removal acts on: a retained system checkpoint pins only the system dataset's pages, never a user dataset's history-off data, and dropping a dataset drops one root. Each commit that touches dataset D copies D's path and the directory path; nothing else. Data-tree keys need no dataset prefix because the tree is already per dataset.

| Tree / tag | Key body | Value body |
|---|---|---|
| Directory 0x01 dataset | dataset ID | data-tree root PageRef, root object ID, parent-data-generation hook (0 initially) |
| Data 0x02 object | object ID | epoch, parent ID, revision generation, logical length, kind u8 (file=1, folder=2), name length u16 + NFC UTF-8 name |
| Data 0x03 child | parent ID, NFC name bytes | child ID, epoch |
| Data 0x04 extent | object ID, logical page index | extent ID, physical page number, page count u32 (1 in v1), birth generation, ciphertext/payload CRC32C u32 |
| Security 0x01 volume | empty | object epoch high-water, extent ID high-water, grant ID high-water, boot epoch, change-feed oldest generation + ordinal u32, current key epoch u32, Unicode version u32 (major << 16 \| minor << 8 \| update) |
| Security 0x02 class | dataset | class u8 (user=1, app=2, system=3, scratch=4, audit=5), attested owner ID, reserved policy flags u64 |
| Security 0x03 key | dataset, extent ID | algorithm u8, key epoch u32, wrap nonce 24 bytes, wrapped 32-byte extent key + 16-byte tag, data nonce 24 bytes, data tag 16 bytes |
| Security 0x04 object tombstone | dataset, ID, epoch | delete/purge generation, last parent ID, flags u8 (ordinary deletion or purge fence) |
| Security 0x05 outcome | attested 16-byte session ID (boot epoch + kernel session number) | latest request sequence, disposition/status, result bytes <= 128, generation |
| Security 0x06 fixed alias | legacy fixed resource ID | dataset, current root object ID, epoch |
| Security 0x07 change | generation, ordinal u32 | operation u8, app/dataset/object/epoch/parent IDs |
| Security 0x08 orphan | dataset, object ID | epoch, kind u8 (1 unlinked awaiting cleanup, 2 temporary awaiting link), owning 16-byte session ID (zero for kind 1), cleanup cursor (logical page index) |
| Security 0x09 grant (reserved for #487) | grant ID | dataset, object ID, epoch, grantee identity, rights bitmask, revoked flag |
| Free 0x01 free range | first page | nonzero page count |

An object's revision generation is the generation of the last commit that changed it: for a file, its bytes, length or name; for a folder, its name or its set of children (a create, remove, rename or move in or out). It is the unit of optimistic concurrency and of list-cursor freshness (section 7), so unrelated commits elsewhere on the volume never invalidate a caller's view.

Core binds runtime grants as today; persistent grant administration is later. Reserve the grant record tag and exercise synthetic revocation records in rollback tests, without adding a production persistent-grant API. Security flags and metadata tags not recognised by a reader are incompatible until defined in a reviewed feature amendment. No plaintext key is stored in a data node. Dataset class and revoked/erased identity state are current-only. A later commit/checkpoint registry can add a tagged record with one dataset's data-tree PageRef, parent generation(s) and retention pin, never a security PageRef. Core does not expose checkpoint/branch APIs.

Use the existing dynamic ID convention: object ID = FOLDER_ID_BASE + epoch, where epoch < 2^63-1 (u64::MAX reserved). Allocate strictly above the durable high-water, skip reserved/conflicting imported IDs, fail on exhaustion. A single volume coordinator allocates all datasets and eventually all branches. Existing fixed IDs are aliases, not a basis for arithmetic authorisation. IDs must not escape a tentative transaction before successful publication; aborted unpublished IDs need not be reserved, but an acknowledged or possibly published incarnation is never reused. On an ambiguous commit stop writes and remount/reconcile first. Fixed legacy object slots are mapped to actual new incarnations via explicit aliases if needed, never mistaken for enduring data IDs.

Folders have no payload; each object has exactly one real parent (root uses reserved parent 0). Create updates object + child atomically. Move updates both directory entries + parent, checks current source/destination grant, cycles, depth <= 64, identity and dataset (cross-dataset moves are copy/delete only, explicit). Replacing a file removes the old destination from the namespace and fences its incarnation; folder replacement rejected. Parents/children/length/kind/extent references must agree. Authorisation walks current parent IDs through indexed lookups with bounded depth; no whole volume scan.

Extents in v1 are one immutable 4 KiB logical data page, chosen deliberately to make small random edits, sparsity and encryption straightforward. The extent record already carries a page count (always 1 in v1, any other value refused) so a later multi-page extent with one key is a feature flag, not a new record layout. Larger contiguous allocation, coalesced extent maps, compression and reflinks are later optimisations. Budget the metadata honestly: each 4 KiB page costs one extent record and one key record (about 150 bytes together), roughly 4% of payload, which is acceptable for FS1–FS3 and is the main reason to add multi-page extents later. Missing logical page means zero; partial writes read/verify existing page then replace; partial truncate clears tail so extending cannot reveal stale bytes. Length is u64, reject arithmetic overflow. Range deletes/truncates traverse only affected pages. For a file too large to delete in one transaction, unlink/replace atomically removes its child entry, records a tombstone and adds an orphan-cleanup record. No open or read through the old identity after this commit; the hidden record/extents exist only for service cleanup. Reclaim keys and extents in bounded batches, advancing the durable cleanup cursor; on restart resume from the orphan records. Final batch deletes the hidden object and cleanup record.

The same orphan record makes streaming saves safe. `create-temporary` creates a file in a folder **without a child entry**, with an orphan record bound to the creating session; the client writes it in as many bounded transactions as it needs, and `link` publishes it under a name (optionally replacing the current file, fencing the old incarnation) by removing the orphan record and adding the child entry in one commit. A crash, a session end or a service restart before `link` leaves no visible partial file: mount-time orphan cleanup reclaims it. Use this, not a visible temporary name plus rename, for the 100 MiB integration target. An oversized truncate returns TooLarge in v1 (caller can construct a replacement in chunks and rename); never claim atomic truncation while leaving stale tail data accessible. No sharing between distinct *live* objects in core; future retained data roots can refer to the same extent ID. Extent ID allocated from security high-water; never reuse.

## 5. Key choice and threat model

Extent (not revision) is the key unit. One physical immutable encrypted page has exactly one random 256-bit data key. Use XChaCha20-Poly1305 via a reviewed RustCrypto implementation; ciphertext remains 4096 bytes, tag/nonce in the current security key record. Use random 24-byte nonces, AAD containing volume UUID, dataset ID, extent ID and a distinct data/wrap purpose label; data AAD also includes logical object ID and page index. Wrap extent key with a per-dataset wrapping key derived via HKDF-SHA256 from the externally supplied volume secret **for key epoch e**, the dataset identity and a distinct domain label. The KeyProvider hands out the secret for an epoch and can later be asked to destroy it; the volume record names the current epoch and each key record names the epoch that wrapped it.

The epoch is what makes later erasure possible at all. Wrapped extent keys live on CoW media, so old copies survive in retired and recovery pages; if the wrapping secret never changed, anyone holding it and the raw disk could unwrap a purged extent's key from a stale page forever. Rotation fixes that without a format change: re-wrap every live key record under epoch e+1 in bounded batches (each batch an ordinary transaction), publish the new current epoch, and only then ask the KeyProvider to destroy epoch e. Purged keys that were never re-wrapped become undecryptable however many stale copies remain. FS1–FS3 implement the field and a test rotation; verified destruction of an epoch secret is a later hardware/key-provider gate. Expose a KeyProvider/entropy interface, not a homemade key derivation or persisted raw volume master. Authentication, checksum and identity checks precede returning plaintext. Never substitute zeroes on authentication failure.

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

Only one modifying transaction and one consistent read operation at a time in core; no long-lived pinned readers across commit. Cache handles identify current objects, not retained root pages. This avoids needing reader epochs in FS1; concurrency expansion is later. Each transaction constructs D(N+1), S(N+1), F(N+1), R(N+1) together. Write new payload and metadata pages; flush; write the selector for generation N+1 (slot (N+1) mod 2) with **both** the dataset directory D and S plus F/R; flush; acknowledge. There is no separate security publication protocol.

The coordinator is serial, not one-request-per-commit. Two flushes per request would cap the whole system (every app plus the audit dataset) at roughly one durable mutation per two device flushes. While a commit is in flight, the coordinator queues newly validated requests and then builds the next transaction from as many of them as fit the transaction budget (group commit). Each request keeps its own outcome record and gets its own completion; a request that fails validation is answered alone and does not abort the group. Group membership never changes visibility: a request is acknowledged only after the selector that contains it is durable.

Mount verifies both selector headers independently and chooses the highest valid generation. It validates all referenced root pages before accepting; a valid newest selector with malformed/unsupported root/security state refuses rather than mounting older permissive state. On an interrupted selector write the old intact selector can win; that is unacknowledged crash recovery, not user rollback. Never splice a security root from one crash selector onto a data root from another. A read error or post-ack corruption whose latest state cannot be established fails closed; no claim of anti-rollback against arbitrary media corruption/replay. No raw-root mount of an old security tree.

Software restore later is a new N+1 transaction that imports eligible data from a retained root while maintaining current security high-waters, fences, keys, policy and free-space state. Validate/resolve object identity, extent availability and current grants before publication, not just copy a selector. FS1 host tests exercise the two-root invariant; FS2 test-only older data-state import after ID allocation, revocation or deletion proves the security high-water/fence doesn't rewind. Production restore belongs to later history work.

A read-only mount (unknown read-only-compatible feature, inspector, migration source) never writes: it does not advance the boot epoch, accepts no mutating sessions and refuses mutation opcodes with Unsupported.

If an I/O error occurs after writes start, poison that writer and reopen from durable selectors; no retry by guessing outcome. Outcome record for the mutating request publishes in the same commit. Sessions are attested; advance the durable boot epoch before accepting clients on a new boot, keep that epoch on a same-boot service restart and bind it to kernel session numbers. Use one outstanding mutating request/client, monotonically increasing mutation sequence separate from read correlation IDs; same seq returns cached disposition, older seq rejects stale, future gap rejects. Keep latest for each active session until kernel attests it cannot replay; bound sessions and fail admission before overflow. After reboot old client sessions are invalid; an explicit recovery inquiry does not silently repeat a request. No exposed ID/result before durable success, and no speculative success on timeout.

## 7. Native service and ABI convergence

Engine API (Rust, independent of syscall transport): format/open/inspect, begin(), lookup(parent,name), list(parent,after_name,limit), create(parent,name,kind), create_temporary(parent), link(temp,parent,name,expected_replaced), read_at(id,epoch,offset,out), write_at(tx,id,epoch,offset,in), truncate, rename/move, remove, commit(operation_id). Reads use one logical generation. A paged list resumes after the last normalised name and may bind the folder's revision generation: with it, StaleCursor means that folder's children changed; without it, pages are each consistent, never repeat a name, and may miss or include entries changed between pages. Never bind cursors or mutations to the volume generation: every commit anywhere (including the audit dataset's own writes) advances it, so a volume-wide check would make long listings and ordinary writes fail whenever anything else on the system writes. Limit data per op to 64 KiB and mutation batches to transaction budget. Explicit errors for NotFound, Denied (use current indistinguishable absent response at capability boundary), Stale, Conflict, InvalidName, NoSpace, TooLarge, Corrupt, Unsupported, UnknownOutcome.

FS1/2 engine does not depend on native-abi. FS3 keeps the existing object syscalls and attested service boundary, adapts runtime mostly through current Folder operations, then adds one versioned *service* request protocol for large buffer/range calls and longer names. No new ambient filesystem syscall or kernel tree logic. The new contract has a fixed 80-byte little-endian header:

| Offset | Bytes | Field |
|---:|---:|---|
| 0 | 2 | version = 2 |
| 2 | 2 | opcode (1 lookup, 2 list, 3 create-file, 4 create-folder, 5 read-at, 6 write-at, 7 truncate, 8 rename, 9 remove, 10 commit, 11 open-folder, 12 create-temporary, 13 link) |
| 4 | 4 | flags, zero initially |
| 8 | 8 | request sequence |
| 16 | 8 | object ID (folder ID for child ops) |
| 24 | 8 | epoch |
| 32 | 8 | expected revision of the target object (folder for child ops); u64::MAX = no check. A mutation with a value fails with Conflict if the object changed since; a list with a value fails with StaleCursor |
| 40 | 8 | logical offset / new length / destination folder ID / list result limit according to op |
| 48 | 8 | input byte length (read-at: requested bytes) |
| 56 | 8 | buffer offset |
| 64 | 8 | destination epoch for rename (otherwise 0) |
| 72 | 8 | reserved zero |

Payload is an independently validated shared-buffer slice bound to the request by the kernel, not a caller-chosen pointer/token inside this record. Kernel supplies authenticated holder/session, capability, rights, directory anchor and app ID from existing mechanism. Service looks up actual object/epoch and verifies current subtree for source **and destination**. Lookup/create/remove name is NFC UTF-8 bytes (1–255), never `.` or `..` and holding no U+0000 NUL or U+002F `/` (section 1), rename payload is u16 source length, u16 destination length, then names; list carries exclusive last-name or empty start, max 64 results/page (offset field); length is cursor byte length. The attested buffer descriptor defines capacity independently of input length; copy input before writing completion into shared storage. Return only records fitting capacity, or TooLarge if none can fit. Returned record: dataset, ID, epoch, size and revision u64s, kind u8, name length u16, name bytes. Completion: version u16, status u16, reserved u32, request sequence u64, committed/read generation u64, returned byte count u64 then bounded output. v2 status codes: 0 OK, 1 NotFound (including unauthorised indistinguishable absence), 2 Stale, 3 Conflict, 4 InvalidName/InvalidRequest, 5 NoSpace, 6 TooLarge, 7 Corrupt, 8 Unsupported, 9 UnknownOutcome, 10 NotEmpty, 11 StaleCursor. Session caps, buffer bounds, flags and unsupported calls checked. Keep kernel IPC numbers/transport implementation in the native ABI integration issue; this payload layout is the target contract, not a new syscall allocation.

Old v1 32-byte names/512-byte payload clients may use an explicit adapter for operations with unchanged semantics; never silently truncate a longer name for old callers. Staged WRITE_AT/TRUNCATE/COMMIT clients stay on v4 until converted together, then retire that staging protocol; do not silently map the staged ABI to a durable v2 mutation. New v2 range writes/truncates durable on successful request; multi-operation atomicity in core is internal to service operations, with COMMIT as a flush/no-op if no pending work. No silent global commit of another app's staged data. Gate ABI conversion on tests of required native programs.

## 8. FS3 migration, ownership and one ledger

Use offline copy/verify/publish to a separately provisioned target volume; no in-place v4 rewrite. v4 owns the whole device (two alternating arenas), so the target is a second device: the migration lane attaches a second virtio-blk disk, and a user install needs either a second disk or a later partition/resize step. Say so in the cutover UX rather than assuming spare space on the same device. Read v4 using the existing validating reader (read-only); preserve normal tree IDs/epochs, bytes, names, topology and reserved aliases; start security high-water above every imported epoch/ID. Source stays untouched and readable until an explicit verified cutover. Reject unknown/corrupt input; no auto-format. Detect NFC name collisions or malformed legacy names and report an explicit migration conflict rather than silently replacing files. Record manifest of original-to-target IDs, sizes and digests; verify every object and tree relation; import is a baseline, not invented old history.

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
| FS3 service | Migrate v4, replace fixed tables, adapt runtime/picker/ledger, queued block I/O with bounded 8 MiB service budget: 4 MiB clean cache, <=1.25 MiB dirty page plan, remaining for indexes/scratch/IPC (measure and tune rather than scale with disk); keep unrelated-app progress. Code budget too: the storage image is capped at `STORAGE_SERVICE_MAX_CODE_PAGES` (160 pages since #540, which measured 149 with the B+ tree, allocator, AEAD/HKDF and the NFC check linked in; the shipped image, which links none of them yet, uses 75); #550 re-measures with the whole engine linked and raises the cap in a reviewed change with the measured size, rather than discovering it at link time. Normalise names in the runtime; the service only verifies NFC, which needs smaller tables |
| FS3 reboot | Proposed cargo xtask test-slatefs-reboot: real default-path service on lane-owned experimental disk, two+ boots, shell/Documents and hostile scope check, no fake transport |
| FS3 crash | Proposed cargo xtask test-slatefs-crash: halt guest at each flush boundary of a short committed document change/rename, reboot same image, assert exact acknowledged bytes and coherent roots; seeds/logs, finite timeouts |

Names above are new proposed tests except existing fault_matrix; do not claim they exist yet. Run host gates on every core PR, QEMU lanes as soon as production path is available, exact integrated-main CI authority. No new filesystem policy implementation before the first harsh backend negative control is green/red as expected.

Scale gates: million generated objects host-side; 4 KiB overwrite in a large file without unrelated writes; mount without reading all data; record allocation/IPC/I/O counts, p95 latency, peak service memory against fixed budgets. Small visible integration target: Documents or its SDK range writer saves a 100 MiB file in chunks through `create-temporary` and `link`, verifies checksummed bytes across reboot. Crash at every flush of the final `link` transaction (and a seeded sample during streaming; exhaustive per-flush production run optionally extended lane), either old file or complete replacement visible, never a partial published replacement. Test with a disk large enough and a cap scoped to the test file; QEMU need not exhaustively boot thousands of times to exercise every streamed chunk (host crash matrix covers those). Distinguish benchmark thresholds from correctness; no increase to service heap proportional to volume.

## 10. Later (not FS1–FS3 work)

- Actual retained revisions/checkpoints, user-selectable history/retention, permanent history purge and tested cryptographic erasure; package/install-from-disk ownership enables protected mandatory system history and recovery gates. Audit/security gets bounded audit history only, not file revisions.
- Historical authority rule to preserve: history right AND current grant covering the object's current location. Moving out of a granted folder removes its history visibility, regardless of where old pathname was. Deleted objects have a deleted-children record keyed by deletion parent and ID/epoch, with current authority over that parent; purged objects have only an opaque fence, no recoverable listing. Restore requires current write/create authority to the destination and history authority to the source, produces a new transaction, never expands a grant; identity resurrection is not automatic.
- Retained data-root reachability, per-extent key GC, verified key sanitisation, metadata confidentiality, external backup/replication and trusted offline anti-replay anchors.
- Branches, merge, candidate updates/repair, live query subscriptions, tags/typed discovery, content/semantic/AI search, timelines, Windows personality and general sync. Personalities project scoped path views; Linux work remains parked except existing adapter convergence. Dataset IDs, commit generations/parent hook and bounded change summaries leave a format extension path; define incompatible features if layouts ever need changing.

## Amendment log

Review amendments, 2026-12-01 (second review of the candidate):

1. Per-dataset data trees under a dataset directory, so checkpoints, quotas and restores act on one dataset and a system checkpoint cannot pin user data.
2. Optimistic concurrency and list freshness bind to an object's revision generation, not the volume generation.
3. Group commit in the serial coordinator.
4. Key epochs in the HKDF derivation and key records, so later rotation can make stale wrapped keys undecryptable without a format change.
5. Selector generation g always lives in slot g mod 2; genesis publishes slot 0 only.
6. `create-temporary` and `link` (orphan kind 2) for crash-safe streaming saves without visible temporary names.
7. Extent records carry a page count (1 in v1) for later multi-page extents.
8. Unicode version pinned in the volume record; read-only mounts never write; storage image code budget and second-device migration called out.

FS1b clarifications, 2026-12-05 (format choices the text left open, fixed by the #533 codec):

1. Records are packed in ascending key order at ascending addresses and end at the end of the record area (4072 in a deferred-free list node); header fields 44 and 46 are defined exactly.
2. The selector's parent generation is generation − 1 (0 in genesis) for the linear commits of FS1–FS3.
3. Tree 1's owner is a nonzero dataset ID; trees 2–5 have owner 0.
4. A null PageRef is allowed only as the head of an empty deferred-free list and as a list node's `next` terminator.

Names amendment, 2026-12-05 (#535):

1. A name may not be `.` or `..` and may not contain U+0000 NUL or U+002F `/` (section 1 Names row, section 7), the same forms the v1 folder operations already refuse (`docs/ARCHITECTURE.md`, folders), so the store never holds a name a client refuses. NFC is canonical only and creates or removes none of these characters, so the rule gives the same answer before and after normalisation; compatibility look-alikes such as U+FF0F FULLWIDTH SOLIDUS and U+FF0E FULLWIDTH FULL STOP remain valid name characters.
2. The storage image code figure in section 9 is corrected to the 75 pages used at the time of this amendment.

FS2 extent encryption clarifications, 2026-12-05 (byte layouts section 5 left open, fixed by the #536 module `store/src/slatefs/crypto.rs`, pinned by golden vectors in `store/tests/slatefs_crypto.rs` from the independent generator `store/tests/fixtures/slatefs/make_crypto_golden.py`). Integers little-endian; each label is a u8 length then its ASCII bytes; every other field has a fixed width. "Version" and "algorithm" below are the key record's schema version (1) and algorithm (1).

1. Data AAD (71 bytes): `20, "SlateFS1 extent data"`, version u8, algorithm u8, volume UUID (16), dataset ID u64, extent ID u64, logical object ID u64, logical page index u64.
2. Wrap AAD (63 bytes): `24, "SlateFS1 extent key wrap"`, version u8, algorithm u8, key epoch u32, volume UUID (16), dataset ID u64, extent ID u64.
3. Wrapping key: HKDF-SHA256 with no salt, the 32-byte volume secret for the epoch as input keying material, 32 bytes of output, info (58 bytes) `29, "SlateFS1 dataset wrapping key"`, key epoch u32, volume UUID (16), dataset ID u64. The dataset identity is the volume UUID with the dataset ID.
4. Key record value (118 bytes): version u8, algorithm u8, key epoch u32, wrap nonce (24), wrapped key (32) then its tag (16), data nonce (24), data tag (16). Decoding refuses any other length, version or algorithm; because both AADs bind the version and algorithm and the wrap AAD and HKDF info bind the epoch, a record relabelled to another version, algorithm or epoch also fails authentication.
5. Algorithm 1 is XChaCha20-Poly1305 for data and wrap with an HKDF-SHA256 wrapping key, the only v1 algorithm. Any future algorithm must use new labels as well as a new algorithm byte.
6. The KeyProvider's secret for each epoch is a uniformly random 256-bit value, independent of every other epoch's; that is what lets the HKDF run without a salt. A password-based provider must stretch its input itself before handing a secret out.
7. A failed, short or all-zero entropy draw is an error, and so is a draw that repeats another draw of the same seal or re-wrap (nonce equal to the other nonce or to the first 24 bytes of the extent key); no nonce or key falls back to a fixed value. These checks catch only gross failures: the platform entropy source must run its own health tests.
8. What the AEAD promises: confidentiality and per-extent authenticity (an extent opens only for the volume, dataset, extent, object and page it was sealed for). It does not give file-level integrity or freshness: an attacker with raw disk write access can roll one page back to an older extent of the same object and page, with its older key record, until that record's epoch is destroyed. The engine must allocate every sealed extent ID freshly above the durable extent-ID high-water.
9. `hkdf` 0.12 leaves its HMAC state, which holds the HKDF pseudorandom key, unwiped after each derivation. That value is equivalent to the epoch secret for the dataset, so verified destruction of an epoch is gated on dealing with it as well.

FS3 v2 protocol clarifications, 2026-12-05 (transport choices section 7 left open, fixed by #537 in `native-abi::storage_v2`; the header, completion and status table above are unchanged):

1. Numbers: object sub-operation `OBJECT_SUBOP_SUBMIT_V2` = 16 on the existing object syscall; the service frame carries op `0x200` with flags 2. No new syscall, right or frame field.
2. The slice is named outside the header: the caller's own shared buffer in `r8` (owner root, `READ | WRITE`) and the capacity in `r9`; the header's buffer offset is where the slice starts. Capacity is at least the 32-byte completion and at most 32 B + 64 KiB. The completion and output are written at the slice's start, over the input, after the input is copied into the service's staging area.
3. Header fields per op: `arg` is the read/write offset, truncate length, rename or link destination folder, list limit (1 to 64), or open-folder rights bits (as v1); `input length` is a read's requested bytes and nothing is copied in for it. Link names the temporary file in `object id`, the folder in `arg` and the name in the input. Rename's payload is exactly `u16, u16, names`. Fields an op does not use are zero, and an expected revision is allowed only on list and the mutations that name an object or folder (create-file, create-folder, write-at, truncate, rename, remove, link); others carry `u64::MAX`.
4. Lookup, create-file, create-folder, open-folder, create-temporary and link return one returned record; list returns records packed back to back; read-at returns bytes; the rest return nothing. A record's kind is 0 file, 1 folder.
5. The kernel attests holder, session (the live instance generation), the capability's resource id and rights, and the capacity after the header in the frame's payload; epoch, app and directory stay in the frame's own fields.
6. The frame's epoch (the kernel's, from the capability) is the authority: when the capability is bound to the object's epoch, the header's epoch must equal it, and a different one is refused at submit as a stale handle is (`ESTALE`).
7. Until #550 widens it deliberately, v2 is accepted only through a folder directory's capability other than the apps folder's; plain object capabilities (a picker's file handle), table directories (app state), fixed ids and the apps folder are refused. #550 must extend the #561 install-reporting rules to v2 before allowing the apps folder.
8. Names refuse `.`, `..`, `/` and NUL, as the v1 folder ops do. The service, the runtime and record decoding must all use one name predicate: the names crate's (#535) once both are merged.

FS1c clarifications, 2026-12-05 (allocator choices the text left open, fixed by the #538 planner; for review):

1. Free-tree records: key tag 0x01 then big-endian first page (9 bytes); value schema version 1 then little-endian page count (9 bytes). Ranges are nonempty, inside `[2, page_count)`, and never touch.
2. Every node of R(N) is born in generation N; a reader refuses any other, a revisited node (cycle), overlapping ranges anywhere in the list, and a node page the list itself retires.
3. A page taken and released within one transaction never reached a root. The scratch pool draws on such pages first (they are valid pages of F(N); an unused pool page is retired), then on fresh pages of F(N), reading further into F(N) when needed; released pages the pool does not take are free again in F(N+1), not retired. Every page the transaction writes, payload included, is staged; a payload page allocated but not written fails the plan.
4. Budgets and space rule (H = 64). A transaction allocates at most 64 payload pages and frees at most 64 older payload pages (an overwrite counts once on each side); "256 new metadata pages" counts the new data/security/directory nodes still in use plus the whole pool (free-tree and list nodes included), so at most 240 such nodes before planning. Write S(N) = free(N) + |R(N)|; every commit has F(N+1) = S(N) − consumed (consumed counts every page that leaves the free set: payload, new nodes, the whole pool and list) and S(N+1) = S(N) − its net growth. A transaction *grows* unless it allocates no more payload pages than it frees older ones and holds no more new nodes than the older nodes it retires plus 2 (`HEADROOM_GROWTH_SLACK_NODES`: a delete's object tombstone, tag 0x04, and change record, tag 0x07, can each split one leaf). A plan is refused with `NoSpace`, before any write, unless (1) F(N+1) ≥ the cost of the smallest next commit, computed from the shape of F(N+1) and R(N+1) (the free-tree nodes its edit reaches, doubled for splits, rounded up to the pool size the planner would reach, plus 8 pages of caller paths; never below `MIN_NEXT_COMMIT_PAGES` = 32, a 16-page pool plus paths and a list node; pinned to the largest pool when R(N+1) has more than 128 ranges); (2) F(N+1) ≥ H if it grows; and (3) S(N+1) ≥ twice that cost if S(N+1) < S(N). The consumption bounds of (1) with 32 and of (2) are also checked before the pool and after every pool doubling, and a payload page is refused as soon as it, the metadata so far and the smallest pool would break them. So only a transaction that does not grow may use the headroom, and what it borrows (copy-on-write replacements of the nodes it retires, its pool and list) returns through R(N+1) only because (1) guarantees the next commit can run and merge R(N+1). Freeing one page does not unlock growth: the slack is two nodes.
   Why no reachable state is stuck (argument, not proof): after any accepted commit, F ≥ the next minimal commit's estimated cost, so an empty commit or a one-extent delete can take its pool; such a commit does not grow, so (2) does not apply; and it does not lower S unless planner splits add a node, while the last commit that did lower S left S ≥ twice the floor, so (1) holds for it as well. A one-extent delete frees a page, raising S, so repeated small deletes recover any amount of space. The argument assumes the floor estimate covers the next minimal commit; tests check that it does on unfragmented and fragmented free trees, but it is an estimate (splits doubled, paths capped at 8 pages), not a bound proved for every tree shape.
   Proved by test: payload and metadata growth stop at the headroom; a 64-extent delete with its 64 key records commits on the full volume and the space is allocatable two generations later; a volume full of metadata removes it again and creates afterwards; one freed page plus a copy of many nodes is refused when it would strand the next commit, and a smaller one commits and is followed by an empty commit and a delete; every committed state in the tests has F ≥ the floor, and F ≥ 64 after every growing transaction; an empty commit never consumed more than its base state's floor, including on a 70-leaf fragmented free tree.
5. Counters: free = pages in F, retired = pages in R, used = page count − 2 − free − retired (it includes the free tree's and the list's own nodes), reserve = min(free, 64). The allocator state also carries the free tree's own node pages; no caller may free or retire them, nor R(N)'s list nodes.
6. The host scrub reads directory values (tag 0x01) as version, data-tree root PageRef, root object ID, hook, and extent values (tag 0x04) as version, extent ID, physical page, page count u32, birth generation, CRC u32 (section 4 field order, version byte first). In a data tree it accepts tags 0x02, 0x03 and 0x04 and refuses every other. **Note for #542:** the scrub pins these directory and extent value layouts; #542 must encode them with the constants `slatefs::scrub` exports (`DIRECTORY_*`, `EXTENT_*`, `DATA_*_TAG`, `RECORD_VERSION`) or change the scrub in the same reviewed change.
7. Publication: `plan` consumes the staged store and only a successful plan holds the pages; `CommitPlan::publish(self)` writes them once and returns the plan summary with the next allocator state. The deliberate planner fault used by the tests exists only with the store's `test-hooks` feature. A failed planner self-check is `InternalInvariant`, not `Corrupt`: poison the writer, the durable state is untouched.

Storage image code budget, 2026-12-05 (#540):

1. Measured on the release storage image (`x86_64-unknown-none`, CI's `RUSTFLAGS` with the software ChaCha20 and Poly1305 backends), each component forced in by a temporary edit to `store/src/bin/userspace.rs` calling its entry points, pages counted as the kernel build counts them: main 75; with the B+ tree and codecs (#533) 96; with the allocator, planner and scrub (#538, which link the tree) 130; with the extent crypto (#536) 85; with the service-side name check (#535, `validate` only) 79; all four together 149 (144 without the tree probe's second copy of the tree's generic code). The table, with text and read-only data bytes, is next to the constant in `kernel/src/service/spawn.rs`.
2. `STORAGE_SERVICE_MAX_CODE_PAGES` rises from 80 to 160: the measured 149 plus 11 pages (about 7%) of headroom for codegen drift and call glue, not for new engine code. #550 re-measures with the commit protocol, mount and object layer linked and raises the cap again in a reviewed change. The cap stays below 256 pages, where the image would reach its bootstrap page, and a compile-time assert holds it there. Nothing else moves: the cap reserves no memory (a launch maps the image's actual pages), and the storage address space's mapping total stays far inside `MAX_ADDRESS_SPACE_USER_MAPPINGS`.
3. The section 9 code figure now reads 160 pages, with 75 used by the shipped image, which links none of the measured components yet.

FS1c format, commit and mount clarifications, 2026-12-06 (choices sections 3 and 6 left open, fixed by #541 in `store/src/slatefs/volume.rs`; for review):

1. Format target. The caller states the logical sector size and the page count; format refuses a device of another sector size (`TargetMismatch`), a volume that does not fit, and any feature bit this engine does not know or cannot mount read-write. "Blank" means every page genesis writes (pages 0 to 4) reads as zero; anything else is refused with `NotBlank` unless the caller passes `Overwrite::Authorised`. Format flushes once more than section 3 lists, after zeroing both selector pages and before writing the roots, so an interrupted reformat of an old volume leaves no valid selector rather than an old selector over overwritten genesis pages.
2. Volume record value (security tag 0x01, key the tag alone), 53 bytes: schema version 1, then object epoch, extent ID and grant ID high-waters and boot epoch (u64 each), change-feed oldest generation u64 and ordinal u32, current key epoch u32, Unicode version u32 (`clean_slate_names::UNICODE_VERSION` at genesis). A commit whose security tree has no readable volume record is refused before writing.
3. Mount. Each slot is decoded on its own; a read error fails the mount (it is never taken for an invalid slot). The newest of the valid and unknown-incompatible slots decides: unknown incompatible features, unmountable features, a geometry that does not fit or a failed root refuse the mount; an unknown incompatible feature on the older slot is ignored. A valid older selector of another UUID, sector size or page count is `VolumeMismatch`. No root may be born after its selector's generation. Validation reads the free tree and the list whole, the directory tree whole with each dataset's data-tree root (and leftmost path), and the security root's volume record. Two valid selectors of equal generation cannot occur (generation g decodes only in slot g mod 2); the check is kept as defence. A read-only device also mounts read-only.
4. A corrupted newest selector cannot be told from a torn, unacknowledged selector write: mount falls back to the older one, which may roll back one acknowledged generation. That is why the deferred-free rule exists: it keeps generation N − 1 intact while N + 1 is formed. On an honest device with the two-flush commit no crash needs N − 1 once N is durable, so the rule's negative control fails the matrix mode that flips a bit in the newest acknowledged selector, not the honest modes. A newest valid selector with a damaged root always refuses (fails closed).
5. COMMIT with no pending work (no root changed, no page taken or released) publishes nothing and touches the device not at all. `Volume::reclaim` publishes an empty generation on request, which moves R(N) into the free tree; a caller that freed space and needs it at once uses it.
6. Poisoning. Any error once the first page write has been issued poisons the writer, and so does `InternalInvariant` though nothing was written; a poisoned volume refuses reads and writes. `Volume::reopen` flushes (read-write mounts only) and then mounts from the selectors, so the generation it finds is durable and tells the caller whether the commit landed.
7. Commit floor (supersedes the estimate in FS1c clarification 4; the rules (1) to (3) are unchanged). The smallest next commit takes its paths (8 pages) and a pool lowest-first, removing a prefix of the free tree's ranges, and inserts every range of R(N + 1). The estimate bounds the free-tree pages that rebuild holds at once: every node on the paths to the prefix's leaves (and the leaf after it), to each retired range's leaf and its right neighbour's, each copied once; the splits the inserts can cause, per node, from its item count (a split leaves halves of at least 84 records or 52 children, and the rebuild removes before it inserts); a new root; one path of re-copies; and the list nodes of R(N + 2). The floor is the paths plus the smallest pool, doubling from 16, that holds that bound, never below 32. With more than 128 retired ranges it no longer pins the largest pool: it counts every node of the free tree as copied and bounds the splits by the insert count. This is still an argued bound, not a proof; `the_commit_floor_covers_the_smallest_next_commit_on_adversarial_free_trees` (`store/tests/slatefs_alloc.rs`) checks it on hand-built adversarial free trees and found no under-estimate.

## References

- [Original vision](SLATEFS.md) and [review baseline #528](https://github.com/DotNetGeek1/clean-slate/pull/528).
- [LMDB design](https://www.openldap.org/pub/hyc/20111010LDAPCon-MDB.html): alternating meta pages, data/free B+ trees and CoW.
- [Apple File System Reference](https://developer.apple.com/support/downloads/Apple-File-System-Reference.pdf), [APFS overview](https://developer.apple.com/documentation/foundation/about-apple-file-system): object maps, snapshots and feature flags.
- [OpenZFS CoW](https://openzfs.github.io/openzfs-docs/Basic%20Concepts/Copy-on-write.html) and [Btrfs design](https://btrfs.readthedocs.io/en/stable/dev/dev-btrfs-design.html): immutable paths, checked roots and extent allocation.
- [RustCrypto AEAD documentation](https://docs.rs/chacha20poly1305/): XChaCha20-Poly1305.
- [NIST SP 800-88 Rev. 2](https://csrc.nist.gov/pubs/sp/800/88/r2/final): cryptographic erasure prerequisites.
