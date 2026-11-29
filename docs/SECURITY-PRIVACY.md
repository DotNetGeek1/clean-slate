# Security & Privacy

## Security posture

**Status: partial.** `revoke_for_holder` in `kernel/src/capability/mod.rs` revokes a holder's capability tree. `record` in `kernel/src/capability/audit.rs` records every grant, delegation, revocation, drop, fork inheritance and refusal the kernel makes, and every allowed authorization except per-message use of an established port connection (the `audit_coverage` host test holds that), with contiguous sequence numbers and an in-band record of any it lost. Making compromise local, visible, and recoverable, as this section describes, is not what the running system does. Gaps: [#217](https://github.com/DotNetGeek1/clean-slate/issues/217), [#218](https://github.com/DotNetGeek1/clean-slate/issues/218), [#219](https://github.com/DotNetGeek1/clean-slate/issues/219).

Clean-Slate assumes that applications, drivers, compatibility runtimes, and even first-party services can eventually contain exploitable bugs.

The goal is not to pretend compromise can be eliminated. The goal is to make compromise local, visible, revocable, and recoverable.

## Default-deny application authority

**Status: partial.** `grant_root` in `kernel/src/capability/mod.rs` installs an explicit capability. `allocate` in `kernel/src/mm/shared_buffer/syscall.rs` creates a shared buffer for the caller with no capability check, deliberately (see [Ambient creation](#ambient-creation)). There is no launch policy that starts an application with only CPU, memory, and a supervisor IPC endpoint. Camera, microphone, clipboard, location, and process enumeration are not resources in this tree. Gaps: [#218](https://github.com/DotNetGeek1/clean-slate/issues/218), [#220](https://github.com/DotNetGeek1/clean-slate/issues/220).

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

**Status: partial.** `kernel/src/capability/object.rs` is the kernel side of `SYSCALL_NR_CAP_OBJECT` and handles `OBJECT_OP_READ`, `OBJECT_OP_WRITE` and `OBJECT_OP_DELETE` for one object id; a capability can be bound to one object epoch, so it cannot reach an object re-created under its id, but no grant is bound yet. There is no user file picker, and opening a file does not hide the containing directory. Gap: [#224](https://github.com/DotNetGeek1/clean-slate/issues/224).

Opening a file should grant access to the selected object, not necessarily the entire containing directory.

For example, a photo editor can receive a read/write capability for one image without learning that the user's broader photo library exists.

This pattern should extend to directories, devices, clipboard content, camera sessions, sockets, and inter-application communication.

## Network broker

**Status: partial.** `authorize_network_op` in `kernel/src/capability/network.rs` checks a network capability. `NetworkOp::required_right` distinguishes `NET_RESOLVE`, `NET_CONNECT`, `NET_SEND`, `NET_RECEIVE`, and `NET_RAW_DEVICE`. The audit line records the actor, the operation, and the resource id. Beyond that check, the network service applies a per-app destination policy (#221 stage E, `service-fixtures/src/network_policy.rs`): the kernel attributes each client to the manifest row it was launched for (a fork child to its parent's), and the service lets each app resolve names and reach only the destinations its `NETWORK_POLICIES` entry names; an app without an entry gets nothing. Refusals are audited with their destination (address, port, transport); allowed connections are not recorded per destination, and bytes transferred and a declared purpose are not recorded. See [NETWORK.md](NETWORK.md#per-app-network-policy-221-stage-e). LAN discovery and listening sockets are not separate rights in `NetworkOp`. Gaps: [#221](https://github.com/DotNetGeek1/clean-slate/issues/221), [#220](https://github.com/DotNetGeek1/clean-slate/issues/220).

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

**Status: planned.** `AUDIT_RING_CAPACITY` and `record` in `kernel/src/capability/audit.rs` keep up to 64 capability decisions in RAM, stamped with monotonic time since boot (0 before the TSC is calibrated) and readable only with `Rights::AUDIT_READ`; a reader is told how many it missed. No process may hold more than 16 of the 64 (`AUDIT_HOLDER_BUDGET` in `capability/src/audit_log.rs`), so one that floods the log displaces only its own records, and repeated identical allowed uses that no reader has seen yet are kept as one record with a count. In the default image one process holds `AUDIT_READ`: the audit service (`supervisor/src/bin/audit.rs`), which holds nothing else but its console and its own storage directory, reads the log once a second, persists every record it reads with its wall-clock time (when the boot has one) in an unkeyed SHA-256 hash chain on the data disk, and prints every denial, refusal and run of lost records on the serial console. The chain shows a record changed or dropped by accident or by a writer that did not recompute it; it does not prove who wrote the log, since it has no key, and records the 64-entry ring dropped before the service read them are kept only as a count. Since #408 the network service also writes an access record for each app's first connection to a destination, its closes with the bytes moved, and its name lookups, attributed to the app the kernel attested and merged so a polling app costs a record per 10 s ([NETWORK.md, Privacy ledger records](NETWORK.md#privacy-ledger-records-408)); these are persisted and printed like the rest, but nothing reads them back yet (#410). That ring does not answer the camera, file, location, blocked, or update questions below. Gap: [#219](https://github.com/DotNetGeek1/clean-slate/issues/219).

The user should have a system-level privacy ledger capable of answering:

- what accessed the camera/microphone;
- which applications accessed sensitive files;
- which domains used location data;
- what network connections occurred;
- what was blocked;
- what changed after an update.

The objective is technical auditability, not vague privacy language.

## Data provenance

**Status: planned.** `Provenance::root` in `capability/src/provenance.rs` records a capability's delegation parent, depth, and root holder. It does not attach document-read, buffer-size, or connection metadata to an object. No tracking issue is listed in [#230](https://github.com/DotNetGeek1/clean-slate/issues/230).

Sensitive objects may carry lightweight provenance metadata.

The system should be able to correlate events such as:

1. application reads private document;
2. application allocates/produces a similarly sized buffer;
3. application opens an unusual outbound connection;

Correlation does not automatically prove exfiltration, but it gives policy and anomaly detection enough structured context to flag or restrict suspicious behavior.

## Pseudonymous hardware identity

**Status: planned.** `GUEST_MAC` in `network/src/fixture.rs` is one fixed fixture address, not an identifier virtualized per application. No per-application machine identifier, serial number, or hardware inventory was found. No tracking issue is listed in [#230](https://github.com/DotNetGeek1/clean-slate/issues/230).

Applications should not receive a fingerprinting buffet by default.

Where feasible, identifiers should be virtualized or pseudonymized per application/domain:

- machine identifiers;
- MAC addresses where protocol allows;
- serial numbers;
- hardware inventory detail;
- advertising-style identifiers.

Two unrelated applications should not be able to correlate a user merely because both can read the same stable hardware identifiers.

## Multiple personas

**Status: planned.** No OS-level persona isolation was found. No tracking issue is listed in [#230](https://github.com/DotNetGeek1/clean-slate/issues/230).

A future Clean-Slate system may expose OS-level personas such as Personal, Development, Gaming, or Anonymous.

Personas should isolate credentials, cookies, application state, network identity, and other correlation surfaces more deeply than conventional browser profiles.

## Driver security

**Status: planned.** No `IOMMU` symbol exists in this repository. The kernel-memory half of this section is tracked by [#217](https://github.com/DotNetGeek1/clean-slate/issues/217). [#221](https://github.com/DotNetGeek1/clean-slate/issues/221) notes legacy virtio without an IOMMU as not re-checked; it does not track an IOMMU implementation.

Drivers should run with narrowly scoped device capabilities and IOMMU-enforced DMA limits.

Compromise of a Wi-Fi driver should ideally expose only the Wi-Fi driver domain and the capabilities specifically delegated to it—not arbitrary kernel memory, credentials, or other applications.

## Behavioural anomaly detection

**Status: planned.** No behavioural baseline was found. No tracking issue is listed in [#230](https://github.com/DotNetGeek1/clean-slate/issues/230).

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

**Status: planned.** No local-identity or cloud-account implementation was found, so the local identity described here is not present. The absence of a cloud login is not that implementation. No tracking issue is listed in [#230](https://github.com/DotNetGeek1/clean-slate/issues/230).

A cloud account must not be required to use the OS.

Local identity should be complete enough for ordinary operation, with optional cloud services attached later through explicit capabilities and credentials.

## Principle

**Status: planned.** This remains the design assumption. It is not a property established for the current kernel. Gaps: [#217](https://github.com/DotNetGeek1/clean-slate/issues/217), [#218](https://github.com/DotNetGeek1/clean-slate/issues/218).

The core security assumption is:

> Assume every application will eventually be compromised. Design the system so that compromising one application does not imply compromising the machine.
