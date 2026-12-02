# Security & Privacy

## Security posture

**Status: partial.** `revoke_for_holder` in `kernel/src/capability/mod.rs` revokes a holder's capability tree. `record` in `kernel/src/capability/audit.rs` records every grant, delegation, revocation, drop, fork inheritance and refusal the kernel makes, and every allowed authorization except per-message use of an established port connection (the `audit_coverage` host test holds that), with contiguous sequence numbers and an in-band record of any it lost. The kernel-hardening, integrated-image and persisted-audit gaps an earlier audit listed are closed (#217, #218, #219): the default image runs every service in its own address space with SMEP and SMAP, and the audit log is persisted in a hash chain. What is not yet shown is a hostile app refused on that image with every refusal on record: [#478](https://github.com/DotNetGeek1/clean-slate/issues/478) is the lane, [#504](https://github.com/DotNetGeek1/clean-slate/issues/504) the audit records a flood can make the kernel drop, and [#487](https://github.com/DotNetGeek1/clean-slate/issues/487) revocation that survives a reboot. [M19 evidence](#m19-evidence-479) maps each M19 example to what proves it.

Clean-Slate assumes that applications, drivers, compatibility runtimes, and even first-party services can eventually contain exploitable bugs.

The goal is not to pretend compromise can be eliminated. The goal is to make compromise local, visible, revocable, and recoverable.

## M19 evidence (#479)

**Status: partial.** The M19 acceptance examples ([ROADMAP.md](ROADMAP.md#m19--privacysecurity-demonstrator)), each with the lane step that proves it today and what is still open. A lane in its own kernel is a self-test build (a Cargo feature), not the default image. Epic [#476](https://github.com/DotNetGeek1/clean-slate/issues/476) adds `test-system-isolation` ([#478](https://github.com/DotNetGeek1/clean-slate/issues/478)), which runs the hostile fixture program (`hostile`, #477) on the default image; until it lands, the rows that need it say so.

| M19 example | Proven today by (lane: step or marker) | Still open |
|---|---|---|
| An app without network capability cannot connect | `test-m7-net-caps`, own kernel: `[NET ] denied pid=2 reason=no-authority`, `reason=missing-right`, then `[NET ] denied pid=1 reason=revoked`. On the default image, an app with the capability is refused a destination outside its policy: `test-system-ledger`, step "a connect outside the shell's policy". | `hostile network` (no network grant) on the default image: [#478](https://github.com/DotNetGeek1/clean-slate/issues/478). |
| An app granted one file cannot enumerate unrelated files | Directory case: `test-system-documents`, step "Documents lists only its own folder" (after the serial shell's `ls` lists `private.txt` in home, the Documents app lists one file). | One file: [#480](https://github.com/DotNetGeek1/clean-slate/issues/480), after the file picker [#458](https://github.com/DotNetGeek1/clean-slate/issues/458). |
| App-to-app IPC is denied without an explicit channel | `test-m3-ipc`, own kernel: `[CAP ] unauthorized send denied pid=2`; `test-m10-port`, own kernel: `[M10.port] connect denied`, `[M10.port] serve denied`. | `hostile port` on the default image: [#478](https://github.com/DotNetGeek1/clean-slate/issues/478). |
| A compromised test domain cannot access another domain's memory | `test-m3-address-space`, own kernel: `[SEC ] kernel-memory read denied`, `[SEC ] cross-process read denied`. | `hostile memory-kernel` and `memory-peer` on the default image: [#478](https://github.com/DotNetGeek1/clean-slate/issues/478), which must not count the fault every normal exit logs ([#506](https://github.com/DotNetGeek1/clean-slate/issues/506)). |
| The privacy ledger attributes file, device and network access | File and network: `test-system-ledger`, steps "ledger nsh" (after a reboot, the serial shell's row lists the fixture destination with one connection and the bytes read, the refused destination, and `note.txt` written and created) and "the monitor's Access view of the serial shell". | Device: nothing to attribute, the system has no camera, microphone or location device, and no issue tracks one. The hostile program's refusals under its own name: [#478](https://github.com/DotNetGeek1/clean-slate/issues/478), which needs [#504](https://github.com/DotNetGeek1/clean-slate/issues/504) (a flood drops refusal records) and a decision on the ledger row of a spawned program (today it is charged to its parent, see [#476](https://github.com/DotNetGeek1/clean-slate/issues/476)). Clipboard pastes: [#507](https://github.com/DotNetGeek1/clean-slate/issues/507). |
| Driver DMA is constrained by IOMMU on supported real hardware | Nothing: the tree has no IOMMU code. | [#488](https://github.com/DotNetGeek1/clean-slate/issues/488). |

## Default-deny application authority

**Status: partial.** `grant_root` in `kernel/src/capability/mod.rs` installs an explicit capability. `allocate` in `kernel/src/mm/shared_buffer/syscall.rs` creates a shared buffer for the caller with no capability check, deliberately (see [Ambient creation](#ambient-creation)). Every native process the kernel launches from a manifest row holds exactly that row's grants, which the kernel checks at launch (`matches-manifest=1` on its authority line), and a program the native shell starts holds only what its parent passed on (#389): the hostile fixture runs with the console alone (#477). Camera, microphone, location, and process enumeration are not resources in this tree. The clipboard is (#457): the compositor holds it, and an app reaches it only through a user gesture the compositor itself saw, as described under [Clipboard](#clipboard). Open: [#484](https://github.com/DotNetGeek1/clean-slate/issues/484) (hardware identifiers), [#458](https://github.com/DotNetGeek1/clean-slate/issues/458) (one user-selected file instead of a folder), [#478](https://github.com/DotNetGeek1/clean-slate/issues/478) (a hostile app refused on the default image).

A newly launched application should begin with almost nothing beyond CPU, memory, and an IPC relationship with its supervisor.

The console capability a manifest row grants is output only. It authorizes syscall 3, which writes a line to the kernel console sink and nothing else: a handle naming any other object is `EBADF`, and the kernel records the first 8 refusals of each boot. No process reaches another process through syscall 3 in any build. The mailbox endpoints of the M3/M4 resource self-tests are compiled only into those two builds, and only the kernel sends to them. See [ARCHITECTURE.md](ARCHITECTURE.md#m35-initial-capability-authorized-ipc-direction).

It should not automatically receive:

- filesystem access;
- network access;
- camera or microphone access;
- clipboard access;
- location;
- hardware identifiers;
- process enumeration;
- access to unrelated application state.

Resources are granted as capabilities.

## Clipboard

**Status: partial.** The clipboard is a compositor-held resource (#457, [GRAPHICS.md, Clipboard](GRAPHICS.md#clipboard-457)): one UTF-8 text item of at most 16 KiB, tagged with the app that set it. No app holds a capability for it and there is no request that reads it. An app that negotiated the clipboard feature receives the text only when the compositor saw the paste chord (Ctrl+V) while that app's window had keyboard focus, and only that app receives it; it sets the clipboard only by answering a copy or cut chord (Ctrl+C, Ctrl+X) the compositor saw while its window had focus, quoting the serial the compositor gave it, once. A background app can neither read nor overwrite it. The text is emptied when the app that set it closes and is never written to disk. Each paste is recorded in the privacy ledger with the source app, the destination app and the byte count, never the text (#507): the compositor reports it, and the kernel accepts the report only from the live compositor about two of its current clients and attests both apps itself (see [Privacy ledger](#privacy-ledger)). Documents copies, cuts and pastes in its editor, and the terminal copies a dragged selection with Ctrl+Shift+C and pastes into its edit line without running it (#460, [GRAPHICS.md, Clipboard](GRAPHICS.md#clipboard-457)); neither app gained a grant for it. Not yet: content other than text; a lane check that an app cannot read it without focus and a gesture ([#481](https://github.com/DotNetGeek1/clean-slate/issues/481)).

## Ambient creation

**Status: implemented.** Recorded for [#220](https://github.com/DotNetGeek1/clean-slate/issues/220). A few operations create a kernel object for the caller without any capability. Each is deliberate: the new object is private to its creator, which reaches it only through the handle or capability the operation returns, and anyone else needs a capability for it. Gating these behind a grant would add one grant per process and no isolation. What stops one process exhausting the table for everyone is a per-creator bound, and release when the creator exits. Every other create path in the tree needs a capability. Every limit below is a compile-time constant.

Native processes (syscalls 16 and 20; a Linux-personality process cannot reach either):

| Operation | Creates | Bound per creator | Bound for the system | Released |
|---|---|---|---|---|
| `SHARED_BUFFER_SUBOP_ALLOCATE` (`kernel/src/mm/shared_buffer/syscall.rs`) | a buffer and its owner capability | 8 buffers and 4096 pages (16 MiB); one buffer is at most 8 MiB; the owner capability counts against the holder's capability-slot quota (16 by default) | 32 buffers, 8192 pages (`native-abi/src/shared_buffer.rs`) | owner `RELEASE`, or owner exit, marks it `Dying`; it still counts against both bounds (`check_quota` counts every record that is not `Free`) until its last mapping is detached and its last pin dropped, which frees its frames and record |
| `WORK_SET_OP_CREATE` (`kernel/src/sched/work_set.rs`) | a work set (32 ready bits) | 1 (`EEXIST`) | 8 (`ENOSPC`) | `DESTROY`, or holder exit |

The system bounds are reached by a few creators together: four owners at their buffer limit fill the buffer table, two at their page limit fill the page pool, and eight processes with one work set each fill the work-set table. That is acceptable while every native process is launched by the kernel from a manifest row or a self-test; a third-party native application would need a smaller share.

Linux-personality processes (the POSIX surface the personality emulates):

| Operation | Bound per creator | Bound for the system | Source |
|---|---|---|---|
| `fork` | 12 live children; each child has its own capability-slot quota of 16 and a fork that cannot copy the parent's records fails with `EAGAIN` | 14 Linux processes, 16 processes in all | `kernel/src/process/linux_proc/table.rs`, `kernel/src/limits.rs` |
| `pipe` | none of its own | 8 pipes of 1024 bytes | `kernel/src/process/linux_proc/pipe.rs` |
| `open`, `dup`, `pipe` descriptors | 16 descriptors (`EMFILE`) | 48 open descriptions (`ENFILE`) | `kernel/src/process/linux_fd/` |
| anonymous `mmap` | the process's `LinuxMemoryBudget`: by default 64 regions and 12,288 pages (48 MiB) in all (`ENOMEM`) | No pool of its own: frames come from physical memory. A process past 384 tracked pages (1.5 MiB) needs one of 4 large mapping tables, so at most four processes hold more than 1.5 MiB at once, 64 MiB each | `kernel/src/process/linux_mem.rs` (`LinuxMemoryBudget`), `kernel/src/limits.rs` |
| `brk` | the process's `LinuxMemoryBudget`: by default 32 MiB above the initial break (`ENOMEM`) | shared with `mmap`, above | `kernel/src/process/linux_mem.rs` (`LinuxMemoryBudget`) |

Not ambient: `socket(2)` needs the network client capability and fails with `EACCES` without it. Files and directories can be created only under `/tmp` (elsewhere `EROFS`), and only by a process holding the `/tmp` object capabilities the kernel grants at launch.

## User-selected object access

**Status: partial.** `kernel/src/capability/object.rs` is the kernel side of `SYSCALL_NR_CAP_OBJECT` and handles `OBJECT_OP_READ`, `OBJECT_OP_WRITE` and `OBJECT_OP_DELETE` for one object id; a capability can be bound to one object epoch, so it cannot reach an object re-created under its id, but no grant is bound yet. A folder can be granted alone: `Grant::DocumentsDirectory` (#414) gives an app the Documents folder and not the rest of home, which `test-system-documents` checks. There is no user file picker yet, so an app cannot be handed one file without its folder: [#458](https://github.com/DotNetGeek1/clean-slate/issues/458), checked by [#480](https://github.com/DotNetGeek1/clean-slate/issues/480); handing an object to another app is [#459](https://github.com/DotNetGeek1/clean-slate/issues/459).

Opening a file should grant access to the selected object, not necessarily the entire containing directory.

For example, a photo editor can receive a read/write capability for one image without learning that the user's broader photo library exists.

This pattern should extend to directories, devices, clipboard content, camera sessions, sockets, and inter-application communication.

## Network broker

**Status: partial.** `authorize_network_op` in `kernel/src/capability/network.rs` checks a network capability. `NetworkOp::required_right` distinguishes `NET_RESOLVE`, `NET_CONNECT`, `NET_SEND`, `NET_RECEIVE`, and `NET_RAW_DEVICE`. The audit line records the actor, the operation, and the resource id. Beyond that check, the network service applies a per-app destination policy (#221 stage E, `service-fixtures/src/network_policy.rs`): the kernel attributes each client to the manifest row it was launched for (a fork child to its parent's), and the service lets each app resolve names and reach only the destinations its `NETWORK_POLICIES` entry names; an app without an entry gets nothing. Refusals are audited with their destination (address, port, transport), and since #408 the privacy ledger records each app's first connection to a destination, its name lookups and the bytes each connection moved; a declared purpose is not recorded. See [NETWORK.md](NETWORK.md#per-app-network-policy-221-stage-e). LAN discovery and listening sockets are not separate rights in `NetworkOp` (a listen is `NET_RECEIVE` on a `tcp-listen` destination the policy names). Open: [#478](https://github.com/DotNetGeek1/clean-slate/issues/478) (an app with no network grant refused on the default image), [#485](https://github.com/DotNetGeek1/clean-slate/issues/485) (relating a connection to the data that preceded it).

Network access should be mediated and attributable to the initiating application/domain.

The OS should know:

- which domain initiated a connection;
- destination name/address;
- protocol/port where relevant;
- bytes transferred;
- which capability authorized the operation;
- declared purpose where application metadata provides one.

Applications may declare expected network behavior in their manifests. Deviations can then become observable anomalies.

Raw packet access, LAN discovery, listening sockets, and ordinary outbound connections should be distinct capabilities rather than one giant 'Internet' permission.

## Privacy ledger

**Status: partial.** `AUDIT_RING_CAPACITY` and `record` in `kernel/src/capability/audit.rs` keep up to 256 capability decisions in RAM, stamped with monotonic time since boot (0 before the TSC is calibrated) and readable only with `Rights::AUDIT_READ`; a reader is told how many it missed, and whose they were when they were all one holder's. No process may hold more than 64 of the 256 (`AUDIT_HOLDER_BUDGET` in `capability/src/audit_log.rs`), so one that floods the log displaces only its own records; repeated identical allowed uses that no reader has seen yet are kept as one record with a count; and since #504 refusals are summarised rather than lost: repeats of a refusal a reader has not seen yet (same holder, operation, reason and resource) are counted into its record, and refusals of handles that named nothing collapse per operation and reason with the range of handles tried. Budgets are per app row, shared by every process the row spawned or forked for as long as that process lives (a Linux fork stays in its row until the kernel releases it, and a fork fails with `EAGAIN` rather than leave its row), and a full ring first pushes out a record a reader already has; otherwise a row holding at least its fair share of ordinary records (the ring's capacity over the principals holding records) pays with its own, and one below it takes from the principal most over its fair share, so a row within its fair share loses an unread record to another's activity only when no row is over its own. Inside a row, a spawned or forked process is held to its own share and never pushes out an unread record of its instance or a sibling; when it has nothing of its own to give up it loses its new record, and it never takes a ledger record. So an app trying every handle it can make (the #477 fixture's 1,280) cannot push out the unread records of an app within its fair share while any app is over its own, and what it tried stays on the record as a few records with exact counts and handle ranges, under its own pid and program; whatever of its own it loses is reported, in-band, as its loss. No record is ever merged into one naming another target. In the default image one process holds `AUDIT_READ`: the audit service (`supervisor/src/bin/audit.rs`), which holds nothing else but its console, its own storage directory, and (since #410) the ledger port it serves and names-only capabilities on the home and Documents folders (#509), reads the log once a second, persists every record it reads with its wall-clock time (when the boot has one) in an unkeyed SHA-256 hash chain on the data disk, and prints every denial, refusal and run of lost records on the serial console. The chain shows a record changed or dropped by accident or by a writer that did not recompute it; it does not prove who wrote the log, since it has no key, and records the ring dropped before the service read them are kept only as a count. Since #408 the network service also writes an access record for each app's first connection to a destination, its closes with the bytes moved, and its name lookups, attributed to the app the kernel attested and merged so a polling app costs a record per 10 s ([NETWORK.md, Privacy ledger records](NETWORK.md#privacy-ledger-records-408)); these are persisted and printed like the rest. Since #409 the storage service writes a file access record for each app's first read, write, create, delete or rename of each file in the home or Documents folder, and a repeat-count record at most once per 10 s per (app, file, mode) while the app keeps at it. Since #478 a native program a process spawned is an app of its own in these records and in the ledger, under the row that started it: its records carry its root row and its program number, which the kernel takes from its own spawn record (a program cannot choose it), the audit service keeps the program's name with its summary (`ledger.idx` version 3, which adds program names and the unfiled count to version 2's paste blocks; version 1 and 2 indexes still open and are rewritten as version 3), and `ledger` and the task monitor show it as `nsh > hostile`. Every audit record charged to it names the program too, and since the kernel's launch record of the program names its app, its capability refusals (a handle it was never given, a resource of the wrong kind) are in its ledger summary as well, one entry per kind of resource and reason with a count. The kernel's launch and end records of a program, which tie its pid to its app, count against the kernel's ring budget so the program cannot push them out; a refusal the ledger still cannot file is counted (`unfiled=` on the audit service's `[ADT ] ledger` line, kept with the index). That ring does not answer the camera, location or update questions below. Since #457 the compositor records each clipboard paste (source app, destination app, byte count; never the text) and prints it as `[COMP] paste source= destination= bytes=` on the serial console. Since #507 it also reports each one through `PORT_OP_REPORT_PASTE` with its `GFX_SERVE` handle: the kernel checks the reporter is the registered live server of the graphics port and that both pids hold open connections to it, attests both apps, and writes an access record of class `Graphics` charged to the destination, within its ledger budget and its row's ring budget like any of its records, which is persisted and indexed like the rest ([GRAPHICS.md, Clipboard](GRAPHICS.md#clipboard-457)). Another process cannot make or forge one: it holds no serve capability on that port, and the compositor itself can name only its own current clients.
**Ledger index and query port (#410).** Next to the chain the audit service keeps `ledger.idx` in its own storage directory: one 4096-byte block per app (keyed by the app the kernel attested: the manifest row id, with the program number for a spawned program, #478) summarising the files it touched (object id, directory, the modes used, count, first and last seen), the network destinations it reached (destination, phases, count, bytes, the looked-up name, first and last seen), and what the kernel refused it (file access denials and network policy refusals, and for a spawned program its capability refusals), followed (since index version 2, #507) by a 672-byte paste block: the apps it received clipboard text from, with the pastes, the bytes and first and last seen; and a 128-byte header naming the chain position (segment, record count and head hash) the index stands for. Index version 3 (#478) keeps that layout and adds the program's name to each block's head and the count of refusals it could not file to the header (bytes 48..56, which versions 1 and 2 leave zero). A version 1 index (no paste blocks) or a version 2 one (no program names) still opens as it is, version 1 with no pastes, and is rewritten whole as version 3 at once; the chain's format did not change. The file holds the header and a block for each app it has, no more: the store rewrites every object on each commit, so a short index keeps each chain append cheap. Each record the service persists is applied to the index as it is appended, and the index is written every 10 drains with records and at stop. On open the index is used as written when it names the chain's head; when it names an earlier position the chain still holds, the records after it are replayed (`caught-up`); otherwise (missing, damaged, another chain's, or older than the two kept segments) it is rebuilt from the kept chain (`rebuilt`), and the serial console says which (`[ADT ] ledger apps=N source=index|caught-up|rebuilt records=K`). Retention is capped per app: 16 files, 16 destinations, 8 refusals and 8 paste sources, with the entry seen longest ago rolling off; the ledger holds 16 apps, and the app seen longest ago rolls off. Every roll-off is counted (per app for its entries, in the header for apps) and the counts are answered with the rows, so a reader knows a summary is not complete. The index is derived: the chain stays the record, and the index covers what the two kept chain segments (2047 records each) and earlier indexes covered.

The audit service serves the ledger on a fixed port (`ResourceClass::Ledger`, id 1; `clean_slate_native_abi::ledger`, client `clean_slate_runtime::ledger`): list the apps, or one app's files, destinations, refusals or received pastes (`LedgerQuery::Pastes`, #507) last seen since a Unix time, in pages of 8 rows ending in a page-end row (status, next cursor, rows matching, rows rolled off). A reader needs `Rights::LEDGER_READ` (bit 30) on the port, granted by the manifest grant `Grant::LedgerReader`, which only native non-system images may hold; it gives no raw `AUDIT_READ`, so a reader sees the summaries, never the ring or the chain. The port is served with `AUDIT_READ` on the ledger resource, which only the audit row's `Grant::LedgerService` gets. In the default image the task monitor and both native shell rows hold it (#411, below). File names are not in the index: at query time the service walks the home folder and the folders in it (#509), through names-only capabilities that list and look up but read no file and whose use is not ledgered, and answers the file's current name, or `(gone)` when home no longer has it. The ledger is local: the audit service holds no network capability, and nothing in the index or the port leaves the machine. The camera, location and update questions below remain open.
**Reading it (#411).** Two readers show the ledger to the person at the machine. The native shell's `ledger` command (`nsh/src/ledger.rs`) lists the apps with activity, and `ledger APP` one app's files (with the modes used), destinations (connections, bytes in and out) and looked-up names, and refusals, newest first, then the clipboard pastes it received (from which app, how many, how many bytes) when there are any; `ledger APP files|net|refused|pastes` narrows it. An app is named as `ps` or `apps` shows it, or by its manifest row id; the two shell rows run the same image, so `nsh` means the row the shell runs as. Its output is plain lines, so `>` saves it to a file. The task monitor's Access view (`monitor/src/access.rs`) shows the same lists for the app of whichever process row is clicked, the pastes only when there are any, asking the ledger when the view opens and once a second while it is shown and not minimised, as the process table refreshes. Each reader connects for one answer and closes again, so neither holds an audit service connection between reads. `cargo xtask test-system-ledger` checks both across a reboot ([DEVELOPMENT.md](DEVELOPMENT.md)).

**App state is not user-file access (#464).** An app's own state directory (`Grant::AppState`, [SDK-APPLICATIONS.md](SDK-APPLICATIONS.md#private-mutable-state-464)) holds its settings, not the user's files, so neither the storage service nor the kernel records an app's access to it: `directory::is_ledgered` names only home and its folders, the kernel refuses a storage service record for a request through any other directory, and a request refused under a state directory's capability is not a ledger record either. The directory is keyed by the app's manifest row; the kernel grants it to that row's instances alone, and one app's capability does not cover another app's directory (`two_apps_state_directories_cannot_reach_each_other` in `kernel/src/capability/object.rs`). The storage service holds each app's directory to 64 KiB. Documents is the first holder: the name of its last open document is in its state directory: reading that name is not in the ledger, while opening the document it names on the next launch is, as a read in Documents like any other.

What the ledger answers today, against the list below: which native apps touched which files in the home and Documents folders, which network connections and name lookups each native app made, and what the kernel refused each app (file access denials and network policy refusals, and a spawned program's capability refusals, filed under `row > program`, #478), and which app received clipboard text from which (#507), kept across reboots. Out of scope for now: camera, microphone and location, which the system does not have yet; file access by Linux-personality processes (BusyBox's `/tmp` and `/home`), a later step; network use is attributed per app, which covers Linux processes through the network service, but their file access is not; and what changed after an update, which needs an update mechanism first. At a system stop init stops the audit service after every row but storage (#430), so what the network service and the shells report at their own stop (a destination's closes from the last 10 s) still reaches the chain; storage, which the audit service needs to write it, stops after it, so file repeat counts storage still holds at its stop are not recorded.

The user should have a system-level privacy ledger capable of answering:

- what accessed the camera/microphone;
- which applications accessed sensitive files;
- which domains used location data;
- what network connections occurred;
- what was blocked;
- what changed after an update.

The objective is technical auditability, not vague privacy language.

## Data provenance

**Status: planned.** `Provenance::root` in `capability/src/provenance.rs` records a capability's delegation parent, depth, and root holder. It does not attach document-read, buffer-size, or connection metadata to an object. Planned: [#485](https://github.com/DotNetGeek1/clean-slate/issues/485).

Sensitive objects may carry lightweight provenance metadata.

The system should be able to correlate events such as:

1. application reads private document;
2. application allocates/produces a similarly sized buffer;
3. application opens an unusual outbound connection;

Correlation does not automatically prove exfiltration, but it gives policy and anomaly detection enough structured context to flag or restrict suspicious behavior.

## Pseudonymous hardware identity

**Status: planned.** `GUEST_MAC` in `network/src/fixture.rs` is one fixed fixture address, not an identifier virtualized per application. No per-application machine identifier, serial number, or hardware inventory was found. Planned: [#484](https://github.com/DotNetGeek1/clean-slate/issues/484).

Applications should not receive a fingerprinting buffet by default.

Where feasible, identifiers should be virtualized or pseudonymized per application/domain:

- machine identifiers;
- MAC addresses where protocol allows;
- serial numbers;
- hardware inventory detail;
- advertising-style identifiers.

Two unrelated applications should not be able to correlate a user merely because both can read the same stable hardware identifiers.

## Multiple personas

**Status: planned.** No OS-level persona isolation was found. Planned: [#483](https://github.com/DotNetGeek1/clean-slate/issues/483).

A future Clean-Slate system may expose OS-level personas such as Personal, Development, Gaming, or Anonymous.

Personas should isolate credentials, cookies, application state, network identity, and other correlation surfaces more deeply than conventional browser profiles.

## Driver security

**Status: planned.** No `IOMMU` symbol exists in this repository, and drivers run in the kernel. The kernel-memory hardening #217 asked for (SMEP, SMAP, W^X) is done. Device capabilities, user-space drivers and IOMMU-constrained DMA: [#488](https://github.com/DotNetGeek1/clean-slate/issues/488).

Drivers should run with narrowly scoped device capabilities and IOMMU-enforced DMA limits.

Compromise of a Wi-Fi driver should ideally expose only the Wi-Fi driver domain and the capabilities specifically delegated to it—not arbitrary kernel memory, credentials, or other applications.

## Behavioural anomaly detection

**Status: planned.** No behavioural baseline was found. Planned: [#486](https://github.com/DotNetGeek1/clean-slate/issues/486) (M18).

Clean-Slate should maintain lightweight behavioural baselines for components where useful.

A calculator that has historically made zero network requests suddenly opening many outbound connections is a meaningful anomaly even if no malware signature exists.

Possible policy responses include:

- deny/revoke network capability;
- freeze the domain;
- snapshot diagnostics;
- restart;
- roll back the updated component;
- request explicit user approval.

## Local-first identity

**Status: planned.** No local-identity or cloud-account implementation was found, so the local identity described here is not present. The absence of a cloud login is not that implementation. Planned: [#482](https://github.com/DotNetGeek1/clean-slate/issues/482).

A cloud account must not be required to use the OS.

Local identity should be complete enough for ordinary operation, with optional cloud services attached later through explicit capabilities and credentials.

## Principle

**Status: planned.** This remains the design assumption. It is not a property established for the current kernel. The lane that will test it against a hostile app on the default image is [#478](https://github.com/DotNetGeek1/clean-slate/issues/478); [M19 evidence](#m19-evidence-479) has what each part rests on today.

The core security assumption is:

> Assume every application will eventually be compromised. Design the system so that compromising one application does not imply compromising the machine.
