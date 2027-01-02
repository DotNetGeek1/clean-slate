#!/usr/bin/env bash
# Run Clean-Slate QEMU xtask acceptance tests and report failures.
#
# By default runs test-m1, test-m2, test-m3, test-m4, test-m5, test-m6, test-m7, test-m8, test-m9,
# test-m10 (milestone gates and aggregates). Use --exhaustive for every registered xtask acceptance
# command except constituents an aggregate already runs as a step (every test-m3-* through
# test-m10-* boot except test-m3-address-space and test-m3-lifecycle, which test-m3 runs as one
# merged boot, plus verify-m8-fixture, verify-m9-fixture and test-qmp-smoke, run once inside their
# aggregate).
# --shard I/N runs only the I-th of N balanced parts of the selected tests, so CI can split the
# lanes across N runners; every selected test lands in exactly one shard.
# OVMF is discovered by xtask on Linux when
# OVMF_CODE/OVMF_VARS are unset; override with env vars or --ovmf-code/--ovmf-vars.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPORT_PATH="${REPORT_PATH:-$REPO_ROOT/target/xtask-test-report.txt}"

EXHAUSTIVE=0
LIST=0
OVMF_CODE_OVERRIDE=""
OVMF_VARS_OVERRIDE=""
REQUESTED=()
SHARD_SPEC=""

# Ordered registry (matches scripts/run-tests.ps1).
TEST_NAMES=(
  test-m1
  test-m2
  test-m3
  test-m3-entry
  test-m3-address-space
  test-m3-syscall
  test-m3-lifecycle
  test-m3-ipc
  test-m3-resources
  test-m4-crash-service
  test-m4-service-lifecycle
  test-m4-restart-policy
  test-m4-supervisor
  test-m4
  test-m4-recovery
  test-m5
  test-m5-block
  test-m5-storage
  test-m5-crash-matrix
  test-m5-persistence
  test-m5-crash-recovery
  test-m5-disk-harness
  test-m6
  test-m7
  test-m8
  test-m9
  test-m10
  test-m6-fixture-smoke
  test-m6-object
  test-m7-net-service
  test-m7-network
  test-m6-process-control
  test-m6-delegation
  test-m6-revocation
  test-m6-audit
  test-m6-capabilities
  test-m7-net-device
  test-m7-tls
  test-m7-net-caps
  test-m7-dns
  test-m8-linux-hello
  test-m8-linux-image
  test-m8-linux-dispatch
  test-m9-syscall-fail-closed
  test-m9-block-wake
  test-m9-stack-guard
  test-m9-fd-core
  test-m9-linux-trace
  test-m9-linux-socket
  test-m9-low-va
  test-m9-linux-exec
  test-m9-linux-proc
  test-m9-linux-runtime
  test-m9-rootfs
  test-m9-linux-fs
  test-m9-userspace
  verify-m8-fixture
  verify-m9-fixture
  test-m10-contract
  test-m10-compositor
  test-m10-app
  test-m10-nxe
  test-m10-port
  test-m10-native-memory
  test-m10-clock
  test-m10-power
  test-m10-storage
  test-m10-net
  test-m10-net-listen
  test-m10-spawn
  test-qmp-smoke
  test-m10-virtio-modern
  test-m10-virtio-gpu
  test-m10-framebuffer
  test-m10-shared-buffer
  test-m10-input-smoke
  test-m10-desktop
  test-serial-input
  test-system-boot
  test-system-shell
  test-system
  test-system-desktop
  test-system-terminal
  test-system-monitor
  test-system-ledger
  test-system-isolation
  test-system-documents
  test-system-shutdown
  test-system-native-shell
  test-system-tablet
  test-system-display
  test-system-text
  test-system-apps
  test-system-sharing
  test-system-uncounted
  test-slatefs-service
  test-net-acceptance
)

test_role() {
  case "$1" in
    test-m3-entry | test-m3-address-space | test-m3-syscall | test-m3-lifecycle | test-m3-ipc | test-m3-resources | test-m4-crash-service | test-m4-service-lifecycle | test-m4-restart-policy | test-m4-recovery | test-m4-supervisor | test-m5-block | test-m5-storage | test-m5-crash-matrix | test-m5-persistence | test-m5-crash-recovery | test-m5-disk-harness | test-m6-fixture-smoke | test-m6-object | test-m6-process-control | test-m6-delegation | test-m6-revocation | test-m6-audit | test-m6-capabilities | test-m7-net-service | test-m7-network | test-m7-net-device | test-m7-net-caps | test-m7-dns | test-m7-tls | test-m8-linux-hello | test-m8-linux-image | test-m8-linux-dispatch | test-m9-syscall-fail-closed | test-m9-block-wake | test-m9-stack-guard | test-m9-fd-core | test-m9-linux-trace | test-m9-linux-socket | test-m9-low-va | test-m9-linux-exec | test-m9-linux-proc | test-m9-linux-runtime | test-m9-rootfs | test-m9-linux-fs | test-m9-userspace | verify-m8-fixture | verify-m9-fixture | test-m10-contract | test-m10-compositor | test-m10-app | test-m10-nxe | test-m10-port | test-m10-native-memory | test-m10-clock | test-m10-power | test-m10-storage | test-m10-net | test-m10-net-listen | test-m10-spawn | test-qmp-smoke | test-m10-virtio-modern | test-m10-virtio-gpu | test-m10-framebuffer | test-m10-shared-buffer | test-m10-input-smoke | test-m10-desktop | test-serial-input | test-system-boot | test-system-shell | test-system | test-system-desktop | test-system-terminal | test-system-monitor | test-system-ledger | test-system-isolation | test-system-documents | test-system-shutdown | test-system-native-shell | test-system-tablet | test-system-display | test-system-text | test-system-sharing | test-system-uncounted | test-slatefs-service | test-net-acceptance | test-system-apps)
      echo Constituent
      ;;
    test-m3 | test-m4 | test-m5 | test-m6 | test-m7 | test-m8 | test-m9 | test-m10)
      echo Aggregate
      ;;
    *)
      echo Milestone
      ;;
  esac
}

# Aggregate that already runs this constituent as one of its steps (matches CoveredBy in
# scripts/run-tests.ps1); empty when the constituent is only run on its own.
test_covered_by() {
  case "$1" in
    test-m3-address-space | test-m3-lifecycle) echo "" ;;
    test-m3-*) echo test-m3 ;;
    test-m4-*) echo test-m4 ;;
    test-m5-*) echo test-m5 ;;
    test-m6-*) echo test-m6 ;;
    test-m7-*) echo test-m7 ;;
    test-m8-*) echo test-m8 ;;
    verify-m8-fixture) echo test-m8 ;;
    test-m9-*) echo test-m9 ;;
    verify-m9-fixture) echo test-m9 ;;
    test-m10-* | test-qmp-smoke | test-system-desktop) echo test-m10 ;;
    *) echo "" ;;
  esac
}

exhaustive_suite() {
  local name aggregate
  for name in "${TEST_NAMES[@]}"; do
    aggregate="$(test_covered_by "$name")"
    if [[ -n "$aggregate" ]] && [[ " ${TEST_NAMES[*]} " == *" $aggregate "* ]]; then
      continue
    fi
    echo "$name"
  done
}

test_description() {
  case "$1" in
    test-m1) echo "M1 memory acceptance" ;;
    test-m2) echo "M2 interrupt/timer/scheduler acceptance" ;;
    test-m3) echo "M3 milestone gate (aggregate of all M3 acceptance boots)" ;;
    test-m3-entry) echo "M3.1 userspace-entry acceptance" ;;
    test-m3-address-space) echo "M3.2 address-space isolation acceptance" ;;
    test-m3-syscall) echo "M3.3 native-syscall acceptance" ;;
    test-m3-lifecycle) echo "M3.4 process/thread lifecycle acceptance" ;;
    test-m3-ipc) echo "M3.5 capability-authorized IPC acceptance" ;;
    test-m3-resources) echo "M3.6 domain resource accounting/teardown acceptance" ;;
    test-m4-crash-service) echo "M4.7 supervised crash-service fixture acceptance" ;;
    test-m4-service-lifecycle) echo "M4.2 kernel service lifecycle control acceptance" ;;
    test-m4-restart-policy) echo "M4.6 supervisor restart-policy convergence (host + userspace image build)" ;;
    test-m4-supervisor) echo "M4.3 userspace supervisor runtime QEMU integration acceptance" ;;
    test-m4) echo "M4 milestone gate (every test-m4-* constituent: service lifecycle, supervisor, crash service, recovery, restart policy)" ;;
    test-m4-recovery) echo "M4.8 authoritative recovery QEMU acceptance" ;;
    test-m5) echo "M5 milestone gate (disk harness, block I/O, storage integration, crash matrix, reboot persistence, crash recovery)" ;;
    test-m5-block) echo "M5.2 VirtIO block transport QEMU acceptance" ;;
    test-m5-storage) echo "M5.7 integrated storage-path acceptance" ;;
    test-m5-crash-matrix) echo "M5.6 host crash-consistency matrix" ;;
    test-m5-persistence) echo "M5 reboot-persistence acceptance on the persistent QEMU disk" ;;
    test-m5-crash-recovery) echo "M5 abrupt-stop crash-recovery acceptance on the persistent QEMU disk" ;;
    test-m5-disk-harness) echo "M5 harness-only two-boot disk fixture validation (host sentinel)" ;;
    test-m6-fixture-smoke) echo "M6 scripted fixture harness smoke (constituent)" ;;
    test-m6-object) echo "M6.3 persistent object capability constituent acceptance" ;;
    test-m7-net-service) echo "M7.3 network service and driver-domain seam acceptance" ;;
    test-m7-network) echo "M7.8 converged production path acceptance (service + capability + DNS/TCP/TLS)" ;;
    test-m6-process-control) echo "M6.4 process-control capability constituent acceptance" ;;
    test-m6-delegation) echo "M6.5 capability delegation and attenuation constituent acceptance" ;;
    test-m6-revocation) echo "M6.6 capability revocation and teardown constituent acceptance" ;;
    test-m6-audit) echo "M6.7 capability audit events constituent acceptance" ;;
    test-m6-capabilities) echo "M6.8 capability convergence acceptance" ;;
    test-m7-net-device) echo "M7.2 VirtIO-net device-lane QEMU acceptance" ;;
    test-m7-tls) echo "M7.6 TLS client QEMU acceptance (pass + fail-closed)" ;;
    test-m7-net-caps) echo "M7.7 network capability broker and attribution acceptance" ;;
    test-m7-dns) echo "M7.5 DNS resolver QEMU acceptance" ;;
    test-m6) echo "M6 milestone gate (capability host tests, fixture smoke, constituents, convergence)" ;;
    test-m7) echo "M7 milestone gate (net device, net service, converged network-service path, capability broker, DNS, TLS)" ;;
    test-m8) echo "M8 milestone gate (fixture verify, elf/linux-abi/#92 host tests, Linux image and dispatch boots, Linux hello production path)" ;;
    test-m8-linux-hello) echo "M8.7 integrated Linux hello (self-test observer + production boot)" ;;
    test-m8-linux-image) echo "M8.2 Linux ELF loader QEMU constituent acceptance" ;;
    test-m8-linux-dispatch) echo "M8.3 Linux personality dispatch QEMU constituent acceptance" ;;
    test-m9) echo "M9 milestone gate (pinned fixture verify, ABI/ELF/rootfs/kernel host tests, every M9 constituent, BusyBox userspace convergence)" ;;
    test-m9-linux-socket) echo "M9 #105 Linux socket syscalls brokered onto M7" ;;
    test-m9-syscall-fail-closed) echo "M9 #143 unresolved syscall caller fail-closed QEMU acceptance" ;;
    test-m9-block-wake) echo "M9 #145 native block/wake scheduler substrate QEMU acceptance" ;;
    test-m9-stack-guard) echo "M9 #162 kernel stack guard overflow QEMU acceptance" ;;
    test-m9-fd-core) echo "M9 #147 Linux fd / open-description core QEMU acceptance" ;;
    test-m9-linux-trace) echo "M9 #106 bounded Linux compatibility trace QEMU acceptance" ;;
    test-m9-low-va) echo "M9 #142 low canonical user VA acceptance" ;;
    test-m9-linux-exec) echo "M9 #146 Linux exec substrate acceptance" ;;
    test-m9-linux-proc) echo "M9 #102 Linux fork/pipe/wait acceptance" ;;
    test-m9-linux-runtime) echo "M9 #103 Linux runtime/memory/time/poll syscalls" ;;
    test-m9-rootfs) echo "M9 #104 embedded rootfs fixture acceptance" ;;
    test-m9-linux-fs) echo "M9 #101 Linux filesystem/path projection acceptance" ;;
    test-m9-userspace) echo "M9 #107 BusyBox userspace convergence acceptance" ;;
    verify-m8-fixture) echo "M8.6 fixture SHA-256 and ELF metadata verify (host)" ;;
    verify-m9-fixture) echo "M9 #104 BusyBox + rootfs fixture verify (host)" ;;
    test-m10-contract) echo "M10 #110 graphics contract host tests and UEFI builds (constituent)" ;;
    test-m10-compositor) echo "M10 #112 compositor host tests and CPL3 builds of the compositor and client (constituent)" ;;
    test-m10-app) echo "M10 #117 System Playground host tests (against the compositor core) and CPL3 build (constituent)" ;;
    test-m10-nxe) echo "M10 #195 EFER.NXE enforced: CPL3 fetch from an RW+NX page faults 0x15 (constituent)" ;;
    test-m10-port) echo "M10 #200 service port, capability transfer and work sets (constituent)" ;;
    test-m10-native-memory) echo "#306 native memory: map within a budget, unmap, protect, teardown (constituent)" ;;
    test-m10-clock) echo "#308 native clock: monotonic and wall clock, and fail closed before the build floor (constituent)" ;;
    test-m10-power) echo "#372 power-off and reset: the guest powers QEMU off, and resets and boots again (constituent)" ;;
    test-m10-storage) echo "#312 native storage: a named 1 MiB entry written through a shared buffer, read back after a reboot, truncated and unlinked (constituent)" ;;
    test-m10-net) echo "#353 native network client: a native app resolves a name, fetches a page over TCP and TLS, makes a UDP round trip and is refused a denied destination, with the refusal audited (constituent)" ;;
    test-m10-net-listen) echo "#359 native TCP listen: a native app listens, is refused a port its policy does not name (audited), and echoes a connection the host makes through slirp hostfwd (constituent)" ;;
    test-m10-spawn) echo "#389 native spawn: a native app starts hello with two args and gets exit status 0, waits for an exit code, a fault and a stop, is refused a grant it does not hold (audited), and its last child is torn down with it (constituent)" ;;
    test-qmp-smoke) echo "M10 #197 QMP input/screenshot harness smoke (SeaBIOS fixture, no kernel)" ;;
    test-m10-virtio-modern) echo "M10 #196 modern VirtIO PCI transport: host tests plus MSI-X and INTx QEMU boots (constituent)" ;;
    test-m10-virtio-gpu) echo "M10 #114 VirtIO-GPU scanout: display/virtio host tests plus a modern-only virtio-gpu-pci QEMU boot (constituent)" ;;
    test-m10-framebuffer) echo "M10 #111 GOP framebuffer lane: present, damage-only copy and guest readback (constituent)" ;;
    test-m10-shared-buffer) echo "M10 #195 shared-buffer acceptance (constituent)" ;;
    test-m10-input-smoke) echo "M10 #113 i8042 input QEMU lane (controller stimulus, then QMP-injected keyboard/pointer, headless)" ;;
    test-m10-desktop) echo "M10 #118 desktop on the system image (init's desktop rows), VirtIO-GPU at Q1 and the GOP framebuffer at Q0, QMP-driven, with screendump checks (constituent)" ;;
    test-m10) echo "M10 milestone gate (every M10 constituent and the QMP harness smoke, then the desktop lane on both backends, then the system image's desktop)" ;;
    test-system-desktop) echo "#218 S6e system-test-hooks build with fw_cfg opt/clean-slate/desktop=q1 on a VirtIO-GPU, COM1 and QMP: the seven-row boot, the serial shell, the M10 click/key/drag/close script driven closed-loop on the compositor's pointer and button lines, app close and fault, desktop shell fault and compositor fault each restarted by init with input working after, then whole-transcript counts and screendump checks (constituent)" ;;
    test-system-terminal) echo "#311 system-test-hooks build with fw_cfg opt/clean-slate/desktop=q1 (the default desktop) on a VirtIO-GPU, COM1 and QMP: init settles with ten rows, the terminal shell holds a console session record and the terminal a front-end one, a closed-loop click focuses the terminal, typed echo hello must come back from the terminal's shell through the console session, the window must change, the serial shell still answers, and the rail switches focus; then the terminal, its shell and the console service are each faulted and the new session must answer typed input (#358), and the playground writes through the restarted console service from its own pid (#368) (standalone)" ;;
    test-system-monitor) echo "#380 system-test-hooks build with fw_cfg opt/clean-slate/desktop=q1 (the default desktop) on a VirtIO-GPU, COM1 and QMP: init settles with the task monitor idle, a click on the rail's Monitor slot starts it, it passes its launch audit and reports a first snapshot with every row, itself and the network counters; a native hello --spin the serial shell starts must be the process it names the busiest, its window must change between two captures while shown, and the probe must leave its list once it ends, then a click on the rail's Documents slot starts the Documents app (#415), which must pass its launch audit and report ready (standalone)" ;;
    test-system-ledger) echo "#411 system-test-hooks build with fw_cfg opt/clean-slate/desktop=q1 (the default desktop) on a VirtIO-GPU, COM1 and QMP, booted twice on one disk: in the first boot the serial shell fetches the fixture, has a connect outside its policy refused and writes note.txt, then a click on the rail's Shutdown stops every row and powers off; in the second boot the audit service loads its privacy ledger, the serial shell's ledger nsh must list the fixture destination with one connection, the refused destination and note.txt written and created, and the task monitor, opened from the rail, sorted by PID and clicked on the serial shell's row, must report the same lists and show its Access view with each section title and a known row exactly as the host renders them (standalone)" ;;
    test-system-isolation) echo "#478 the default image (no kernel features) with fw_cfg opt/clean-slate/desktop=q1 (the default desktop) and the fixture peer, booted twice on one disk: the serial shell starts the hostile fixture program once per attempt (network, port, home, memory-kernel, memory-peer, handles) with the console only; every step must be refused with a native status, the memory attempts must be ended by a page fault while the shell still answers, the audit service must print each refusal under prog=hostile with no other holder's record lost, the fixture must see the shell's control query and nothing for the network attempt, and ledger 0x5400:2 must list the refusals before and after a power cut; a hostile step that works fails the lane as a finding (standalone)" ;;
    test-system-documents) echo "#416 system-test-hooks build with fw_cfg opt/clean-slate/desktop=q1 (the default desktop) on a VirtIO-GPU, COM1 and QMP, booted three times on one disk: in the first boot a click on the rail's Documents slot starts the Documents app, which must pass its launch audit (console, graphics, the Documents folder, no network) and list no files; a click on New, two typed lines and Ctrl-S must save Untitled with their byte count and the window must match the host render; the serial shell writes private.txt in home and cat Documents/Untitled must print both lines; in the second boot ls lists private.txt but Documents lists one file, the reopened file must match the host render, and a line typed and not saved must be saved to Untitled.unsaved when a click on the rail's Shutdown stops the system; in the third boot Documents lists both files as the host renders them and the recovery file opens with the draft's byte count; transcripts and screendumps under target/xtask-artifacts/system-documents; prints [SDC ] test-system-documents PASS (alias: system-documents)" ;;
    test-system-shutdown) echo "#375 system-test-hooks build with fw_cfg opt/clean-slate/desktop=q1 (the default desktop) on a VirtIO-GPU, COM1 and QMP, booted twice on one disk: init settles with ten rows and the desktop shell holding the launcher's connect|launch_power right, a screendump shows the rail's Shutdown and Restart items as the host renders them, the storage service faults twice in the middle of a cp of the serial shell, which must say so with status 1 and work the second time (#826), a click on Shutdown makes init stop every row once, last first, each with [INIT] stop NAME ok, then power off through ACPI S5 so QEMU exits by itself with status 0; then, without -no-reboot, the copied file is there and a click on Restart stops every row the same way, the kernel resets the machine and the guest boots again in the same QEMU session to the settled desktop (standalone)" ;;
    test-system-native-shell) echo "#388 system-test-hooks build with fw_cfg opt/clean-slate/desktop=q1 (the default desktop, native shell rows since #392) on a VirtIO-GPU, COM1 and QMP: init settles with ten rows and the native shell in the terminal shell row holding a console session record, a closed-loop click focuses the terminal, typed echo hello-\$\$ must come back from the native shell with its pid, Ctrl-D on an empty line ends the shell, init starts a new one while the terminal keeps its pid, and the new shell answers echo hello-\$\$ with its own pid (standalone)" ;;
    test-system-tablet) echo "#313 system-test-hooks build with fw_cfg opt/clean-slate/desktop=q1-bare on a VirtIO-GPU plus a virtio keyboard and tablet: the kernel gives both input slots to virtio, single absolute tablet moves must settle exactly on the increment, toggle and background targets with each click hitting the expected window at that position, a key through the virtio keyboard reaches the app, and the tablet's corners map to the output's first and last pixels (standalone)" ;;
    test-system-display) echo "#314 system-test-hooks build with fw_cfg opt/clean-slate/display=1024x768 and a virtio tablet, booted twice: on the -vga std framebuffer (q0-bare) the compositor starts at 1024x768 with the window where the cascade puts it, and a screendump matches the host render at that size; on a VirtIO-GPU (q1-bare) the compositor switches to the configured 1024x768 and a screendump matches, then the kernel hook byte Ctrl-V sets the device's smallest mode (640x480) behind the compositor's back, the compositor reports the output changed, the window's whole frame must be inside the smaller output, and a screendump matches the host render at 640x480 (standalone)" ;;
    test-system-text) echo "#474 system-test-hooks build with fw_cfg opt/clean-slate/desktop=q1 (the default desktop) on a VirtIO-GPU, COM1 and QMP, one QEMU session on a lane-owned disk restarted once from the rail: Settings' boot instance finds no record; a click on the rail's Settings slot starts Settings, which must pass its launch audit (console, graphics with the settings right, its state directory, no network) and open on the keyboard page with US; a click on German must send and save the layout; in Documents the physical keys Y Z ; ' [ - = e and Enter must save the German line (z, y, umlauts, sharp s, and e acute through the acute dead key) and the serial shell's cat and wc must print it and count its UTF-8 bytes; after Restart Settings' boot instance must apply kb=de, the same keys typed into the reopened Untitled must type German again (cat prints the line twice), and a screendump of the Documents window must match the host render at probe points where the German and US text differ; transcripts and screendumps under target/xtask-artifacts/system-text; prints [STX ] test-system-text PASS (standalone)" ;;
    test-system-apps) echo "#449 system-test-hooks build with fw_cfg opt/clean-slate/desktop=q1 (the default desktop) on a VirtIO-GPU, COM1 and QMP, one QEMU session on a lane-owned disk restarted once from the rail, with two packages of the greeter sample app (in no program table, not in the kernel image) put in home on the host: the serial shell installs greeter with the console allowed and the audit service must print the kernel's install record; a click on its rail slot must start it under the desktop shell with the console alone, it greets, is refused the network and exits 0, and ledger must name it desktop-shell > greeter; after Restart app list still shows it and a click starts it again; netcheck, installed with the network client denied, must be refused by the kernel (grant-not-allowed, audited grant-not-held); app remove greeter must print the removal record and leave it out of app list and the rail; transcript under target/xtask-artifacts/system-apps; prints [SAP ] test-system-apps PASS (standalone)" ;;
    test-system-sharing) echo "#461 the default image (no kernel features) with fw_cfg opt/clean-slate/desktop=q1 (the default desktop), a virtio tablet and keyboard, one QEMU session on a lane-owned disk: the serial shell writes a-outside.txt and b-sibling.txt in home; Documents, started from the rail, must pass its launch audit (two directory records, no network) and list no file; Ctrl+N, the line \`echo pasted-\$\$\`, Ctrl+S, Ctrl+A and Ctrl+C copy 15 bytes; a rail click focuses the terminal, Ctrl+V must give [COMP] paste source=Documents destination=terminal bytes=15 and [TERM] paste bytes=15 dropped=0, and Enter must make the terminal's shell answer pasted-<its pid>; in Documents Ctrl+O must open the file picker row's instance in open mode, and after the 500 ms arming delay Down, Down, Enter pick a-outside.txt, which Documents must open with its 18 bytes and show as the host renders it at probe points in the editor; ledger 0x5303 pastes must list one paste of 15 bytes from 0x5305 and ledger 0x5305 and 0x5401 pastes none; ledger 0x5305 files must list a-outside.txt read only and Documents/Untitled, and no (home) row or other file of home's, while ledger 0x5306 files lists (home); any [ADT ] lost line fails; Documents' manifest row must hold the Documents folder and no home grant; transcript and screendump under target/xtask-artifacts/system-sharing; prints [SHR ] test-system-sharing PASS (standalone)" ;;
    test-slatefs-service) echo "#550 the shipped storage service on a SlateFS disk, under the slatefs-service-self-test kernel: a program with only a folder capability uses every operation and reaches nothing outside its folder, v1 reads say what v2 says and v1 changes are refused, a reboot reads it all back, the service is held and restarted after each block write of a create, disks it does not recognise or may not serve are refused unwritten, a damaged one is closed, clean-up gets past failed writes, two programs get on beside an 8 MiB write, 60 programs end during one, programs end on a full disk and while every block read fails, the default image settles on a disk the service refuses, and on one it serves the shell and the package loader read files and start an installed app, while touch, rm, mv, cp and > in the shell fail with a storage error; the host scrubs or hashes the disk after every boot" ;;
    test-system-uncounted) echo "#656 the default image (no kernel features, no desktop) on a lane-owned blank disk with the network fixture peer: the native serial shell creates 140 one-byte files in home, writing each twice in one line (echo>f;echo>f) and then reading each twice in one line (cat f f), so the storage service's 256-entry access ledger fills with entries that each hold an unreported repeat and must give one up; the audit service must print [ADT ] #S <storage pid> uncounted-files n=N app=? with N >= 1 (none before the fill) and ledger in the shell must print (+N file accesses uncounted, app unknown) with N >= 1; any shell error fails; prints the fill's time; transcript under target/xtask-artifacts/system-uncounted; prints [UNC ] test-system-uncounted PASS (alias: system-uncounted)" ;;
    test-serial-input) echo "#218 S4 COM1 receive and line discipline over a private loopback socket (echo and committed reads checked byte for byte)" ;;
    test-system-shell) echo "#218 S5 default image to its serial-console shell, the native shell since #392, over a private loopback socket: typed commands checked by output only execution produces, then exit and Ctrl-D each relaunch the shell one generation on" ;;
    test-system) echo "#218 S7b system-test-hooks build (the default image plus COM1 fault hooks: Ctrl-\\ network, Ctrl-] compositor, Ctrl-^ desktop shell, Ctrl-_ app), plus two short boots with fw_cfg opt/clean-slate/desktop=q1 (one with a VirtIO-GPU on the ten-row default desktop, where the compositor, desktop shell, app, terminal and terminal shell rows launch, hold exactly their grants and report ready with their bindings and a presented frame, then the compositor, desktop shell and app are each faulted over COM1 and must come back in dependency order, clients exiting compositor-gone and the terminal's shell hanging up, the old port generation refused as stale and resources matching the baseline after each, with no pointer or keyboard input; one with no display, which boots base), then the native shell boot (#405): nsh resolve and fetch reach the fixture, a fetch blocked in its read fails, saying the network service went away, when that service faults, init restarts network once, the shell's client capability is re-issued for generation 2 and resolve and fetch work again from the same shell, the audit and console services fault and restart under it, and a fetch to port 0 is refused and audited under the shell; then a short BusyBox boot (fw_cfg opt/clean-slate/shell=busybox, the Linux socket checks): a wget blocked in a TCP read wakes with ECONNRESET when its socket is lost, wget works again through generation 2, and the refused wget is audited under its forked child; each HTTP request received and answered by the fixture" ;;
    test-net-acceptance) echo "#355 #221 acceptance: the M7.8 converged lane on QEMU slirp (restrict=on, DHCP) with a lane-generated CA as the only trust anchor; DNS over TCP and two HTTPS fetches through loopback guestfwd, no M7 test CA in the image, no network::fixture in the net service (standalone)" ;;
    test-system-boot) echo "#218 S3b default image: init starts storage then network on a fresh data disk, twice (format, then mount); the kernel checks every launched grant set and ready report" ;;
    *) echo "" ;;
  esac
}

test_aliases() {
  case "$1" in
    test-m1) echo "m1" ;;
    test-m2) echo "m2" ;;
    test-m3) echo "m3 m3.7" ;;
    test-m3-entry) echo "m3-entry entry m3.1" ;;
    test-m3-address-space) echo "m3-address-space address-space m3.2" ;;
    test-m3-syscall) echo "m3-syscall syscall m3.3" ;;
    test-m3-lifecycle) echo "m3-lifecycle lifecycle m3.4" ;;
    test-m3-ipc) echo "m3-ipc ipc m3.5" ;;
    test-m3-resources) echo "m3-resources resources m3.6" ;;
    test-m4-crash-service) echo "m4-crash-service crash-service m4.7" ;;
    test-m4-service-lifecycle) echo "m4-service-lifecycle service-lifecycle m4.2" ;;
    test-m4-restart-policy) echo "m4-restart-policy restart-policy m4.6" ;;
    test-m4-supervisor) echo "m4-supervisor supervisor m4.3" ;;
    test-m4) echo "m4 m4.8" ;;
    test-m4-recovery) echo "m4-recovery recovery m4.8-qemu" ;;
    test-m5) echo "m5" ;;
    test-m5-block) echo "m5-block block-attach" ;;
    test-m5-storage) echo "m5-storage m5.7" ;;
    test-m5-crash-matrix) echo "m5-crash-matrix crash-matrix m5.6" ;;
    test-m5-persistence) echo "m5-persistence reboot-persistence" ;;
    test-m5-crash-recovery) echo "m5-crash-recovery crash-recovery" ;;
    test-m5-disk-harness) echo "m5-disk-harness m5-harness" ;;
    test-m6-fixture-smoke) echo "m6-fixture-smoke" ;;
    test-m6-object) echo "m6-object m6.3" ;;
    test-m7-net-service) echo "m7-net-service m7.3" ;;
    test-m7-network) echo "m7-network m7.8" ;;
    test-m6-process-control) echo "m6-process-control m6.4" ;;
    test-m6-delegation) echo "m6-delegation m6.5" ;;
    test-m6-revocation) echo "m6-revocation m6.6" ;;
    test-m6-audit) echo "m6-audit m6.7" ;;
    test-m6-capabilities) echo "m6-capabilities m6.8" ;;
    test-m7-net-device) echo "m7-net-device m7.2" ;;
    test-m7-tls) echo "m7-tls m7.6" ;;
    test-m7-net-caps) echo "m7-net-caps m7.7" ;;
    test-m7-dns) echo "m7-dns m7.5" ;;
    test-m6) echo "m6 m6.9" ;;
    test-m7) echo "m7 m7.9" ;;
    test-m8) echo "m8 m8.9" ;;
    test-m8-linux-hello) echo "m8-linux-hello m8.7" ;;
    test-m8-linux-image) echo "m8-linux-image m8.2" ;;
    test-m8-linux-dispatch) echo "m8-linux-dispatch m8.3" ;;
    test-m9) echo "m9 m9.9" ;;
    test-m9-linux-socket) echo "m9-linux-socket m9.105" ;;
    test-m9-syscall-fail-closed) echo "m9-syscall-fail-closed m9.143" ;;
    test-m9-block-wake) echo "m9-block-wake m9.145" ;;
    test-m9-stack-guard) echo "m9-stack-guard m9.162" ;;
    test-m9-fd-core) echo "m9-fd-core m9.147" ;;
    test-m9-linux-trace) echo "m9-linux-trace m9.106" ;;
    test-m9-low-va) echo "m9-low-va m9.142" ;;
    test-m9-linux-exec) echo "m9-linux-exec m9.146" ;;
    test-m9-linux-proc) echo "m9-linux-proc m9.102" ;;
    test-m9-linux-runtime) echo "m9-linux-runtime m9.103" ;;
    test-m9-rootfs) echo "m9-rootfs m9.104" ;;
    test-m9-linux-fs) echo "m9-linux-fs m9.101" ;;
    test-m9-userspace) echo "m9-userspace m9.107" ;;
    verify-m8-fixture) echo "verify-m8-fixture" ;;
    verify-m9-fixture) echo "verify-m9-fixture" ;;
    test-m10-contract) echo "m10-contract" ;;
    test-m10-compositor) echo "m10-compositor m10.112" ;;
    test-m10-app) echo "m10-app m10.117" ;;
    test-m10-nxe) echo "m10-nxe" ;;
    test-m10-port) echo "m10-port m10.200" ;;
    test-m10-native-memory) echo "m10-native-memory m10.306" ;;
    test-m10-clock) echo "m10-clock m10.308" ;;
    test-m10-power) echo "m10-power m10.372" ;;
    test-m10-storage) echo "m10-storage m10.312" ;;
    test-m10-net) echo "m10-net m10.353" ;;
    test-m10-net-listen) echo "m10-net-listen m10.359" ;;
    test-m10-spawn) echo "m10-spawn m10.389" ;;
    test-qmp-smoke) echo "qmp-smoke" ;;
    test-m10-virtio-modern) echo "m10-virtio-modern" ;;
    test-m10-virtio-gpu) echo "m10-virtio-gpu" ;;
    test-m10-framebuffer) echo "m10-framebuffer" ;;
    test-m10-shared-buffer) echo "m10-shared-buffer" ;;
    test-m10-input-smoke) echo "m10-input-smoke" ;;
    test-m10-desktop) echo "m10-desktop m10.118" ;;
    test-m10) echo "m10 m10.119" ;;
    test-serial-input) echo "serial-input" ;;
    test-system-boot) echo "system-boot" ;;
    test-system-shell) echo "system-shell" ;;
    test-system) echo "system" ;;
    test-system-desktop) echo "system-desktop" ;;
    test-system-terminal) echo "system-terminal" ;;
    test-system-monitor) echo "system-monitor" ;;
    test-system-ledger) echo "system-ledger" ;;
    test-system-isolation) echo "system-isolation" ;;
    test-system-documents) echo "system-documents" ;;
    test-system-shutdown) echo "system-shutdown" ;;
    test-system-native-shell) echo "system-native-shell" ;;
    test-system-tablet) echo "system-tablet" ;;
    test-system-display) echo "system-display" ;;
    test-system-text) echo "system-text" ;;
    test-system-apps) echo "system-apps" ;;
    test-system-sharing) echo "system-sharing" ;;
    test-system-uncounted) echo "system-uncounted" ;;
    test-slatefs-service) echo "slatefs-service" ;;
    test-net-acceptance) echo "net-acceptance" ;;
    *) echo "" ;;
  esac
}

# Expected CI lane durations in whole seconds (measured 2026-12-02). The weights only balance
# --shard: a lane not listed gets 30, so a new lane is still assigned to a shard.
test_weight() {
  case "$1" in
    test-m10) echo 397 ;;
    test-m9) echo 319 ;;
    test-m7) echo 223 ;;
    test-m5) echo 95 ;;
    test-system-native-shell) echo 83 ;;
    test-system) echo 73 ;;
    test-m6) echo 72 ;;
    test-m1) echo 62 ;;
    test-m8) echo 51 ;;
    test-net-acceptance) echo 38 ;;
    test-m2) echo 33 ;;
    test-m3) echo 32 ;;
    test-m4) echo 31 ;;
    test-system-boot) echo 29 ;;
    test-system-documents) echo 27 ;;
    test-system-monitor) echo 25 ;;
    test-system-terminal) echo 20 ;;
    test-serial-input) echo 18 ;;
    test-system-shutdown) echo 13 ;;
    test-system-ledger) echo 12 ;;
    test-system-display) echo 12 ;;
    # Not measured on CI yet: two boots in one QEMU session, like test-system-documents.
    test-system-text) echo 25 ;;
    # Not measured on CI yet: two boots in one QEMU session, about 30 s locally once built.
    test-system-apps) echo 25 ;;
    # Not measured on CI yet: 21-25 s locally (2026-12-04), one boot of the default image.
    test-system-sharing) echo 25 ;;
    # Not measured on CI yet: 55-60 s locally (2026-12-05), one boot and a 47-63 s 140-file fill (#656).
    test-system-uncounted) echo 60 ;;
    # 276.6 s on CI with the builds (2027-01-01, PR 814's first run), then 15 boots of the lane's kernel
    # and the default image (#550). ESTIMATE since: two more boots of the default image, about 32 s locally.
    test-slatefs-service) echo 320 ;;
    test-system-isolation) echo 12 ;;
    test-system-shell) echo 5 ;;
    test-system-tablet) echo 4 ;;
    test-m3-lifecycle) echo 3 ;;
    test-m3-address-space) echo 3 ;;
    *) echo 30 ;;
  esac
}

usage() {
  sed -n '2,13p' "$0" | sed 's/^# \?//'
  echo ""
  echo "Options:"
  echo "  --exhaustive       Run every known test not already run by a selected aggregate"
  echo "  --list             List tests and exit"
  echo "  --ovmf-code PATH   Set OVMF_CODE"
  echo "  --ovmf-vars PATH   Set OVMF_VARS"
  echo "  --report PATH      Report file (default: target/xtask-test-report.txt)"
  echo "  --shard I/N        Run only the I-th of N balanced parts of the selected tests"
  echo "  -h, --help         Show this help"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --exhaustive)
      EXHAUSTIVE=1
      shift
      ;;
    --list)
      LIST=1
      shift
      ;;
    --ovmf-code)
      OVMF_CODE_OVERRIDE="$2"
      shift 2
      ;;
    --ovmf-vars)
      OVMF_VARS_OVERRIDE="$2"
      shift 2
      ;;
    --report)
      REPORT_PATH="$2"
      shift 2
      ;;
    --shard)
      if [[ $# -lt 2 ]]; then
        echo "--shard requires I/N" >&2
        exit 1
      fi
      SHARD_SPEC="$2"
      shift 2
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    --)
      shift
      while [[ $# -gt 0 ]]; do
        REQUESTED+=("$1")
        shift
      done
      ;;
    -*)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
    *)
      REQUESTED+=("$1")
      shift
      ;;
  esac
done

show_test_list() {
  echo "Available tests:"
  for name in "${TEST_NAMES[@]}"; do
    role="$(test_role "$name")"
    case "$role" in
      Aggregate) tag="[aggregate]  " ;;
      Constituent) tag="[constituent]" ;;
      *) tag="[milestone]  " ;;
    esac
    desc="$(test_description "$name")"
    aliases="$(test_aliases "$name")"
    printf "  %-24s %s %s\n" "$name" "$tag" "$desc"
    printf "  %-24s %s aliases: %s\n" "" "" "$aliases"
    covered_by="$(test_covered_by "$name")"
    if [[ -n "$covered_by" ]]; then
      printf "  %-24s %s run by: %s\n" "" "" "$covered_by"
    fi
  done
  echo ""
  echo -n "Default suite:  "
  first=1
  for name in "${TEST_NAMES[@]}"; do
    if [[ "$(test_role "$name")" != Constituent ]]; then
      [[ $first -eq 0 ]] && echo -n ", "
      echo -n "$name"
      first=0
    fi
  done
  echo ""
  echo "--exhaustive:    $(exhaustive_suite | paste -sd ' ' -)"
  echo "Constituents are per-boundary debugging workflows behind aggregate milestone commands and standalone acceptance lanes."
}

resolve_test_name() {
  local requested="${1,,}"
  local name aliases alias
  for name in "${TEST_NAMES[@]}"; do
    if [[ "$requested" == "$name" ]]; then
      echo "$name"
      return 0
    fi
    read -r -a aliases <<< "$(test_aliases "$name")"
    for alias in "${aliases[@]}"; do
      if [[ "$requested" == "${alias,,}" ]]; then
        echo "$name"
        return 0
      fi
    done
  done
  echo "Unknown test '$1'." >&2
  echo -n "Known names: " >&2
  local known=()
  for name in "${TEST_NAMES[@]}"; do
    known+=("$name")
    read -r -a aliases <<< "$(test_aliases "$name")"
    known+=("${aliases[@]}")
  done
  echo "${known[*]}" >&2
  exit 1
}

format_duration() {
  local total_ms="$1"
  local mins=$((total_ms / 60000))
  local secs=$(((total_ms % 60000) / 1000))
  local frac=$(((total_ms % 1000) / 100))
  if [[ $mins -ge 1 ]]; then
    printf "%dm %d.%ds" "$mins" "$secs" "$frac"
  else
    printf "%d.%ds" "$secs" "$frac"
  fi
}

get_failure_details() {
  local file="$1"
  local patterns=(
    "error:"
    "ERROR"
    "failed with status"
    "timed out"
    "missing required marker"
    "OVMF firmware not found"
    "unknown command"
    "FAIL"
  )
  local hits=()
  local line pattern trimmed
  while IFS= read -r line || [[ -n "$line" ]]; do
    for pattern in "${patterns[@]}"; do
      if [[ "$line" == *"$pattern"* ]]; then
        trimmed="${line#"${line%%[![:space:]]*}"}"
        trimmed="${trimmed%"${trimmed##*[![:space:]]}"}"
        if [[ -n "$trimmed" ]]; then
          hits+=("$trimmed")
        fi
        break
      fi
    done
  done <"$file"
  if [[ ${#hits[@]} -gt 0 ]]; then
    local start=$(( ${#hits[@]} > 12 ? ${#hits[@]} - 12 : 0 ))
    for ((i = start; i < ${#hits[@]}; i++)); do
      echo "${hits[$i]}"
    done
    return
  fi
  tail -n 15 "$file" | sed '/^[[:space:]]*$/d' || true
  if [[ ! -s "$file" ]]; then
    echo "No captured output."
  fi
}

if [[ -n "$SHARD_SPEC" ]]; then
  valid=0
  if [[ "$SHARD_SPEC" =~ ^([0-9]+)/([0-9]+)$ ]]; then
    SHARD_INDEX=$((10#${BASH_REMATCH[1]}))
    SHARD_COUNT=$((10#${BASH_REMATCH[2]}))
    if ((SHARD_INDEX >= 1 && SHARD_INDEX <= SHARD_COUNT)); then
      valid=1
    fi
  fi
  if [[ $valid -eq 0 ]]; then
    echo "Invalid --shard '$SHARD_SPEC': expected I/N with 1 <= I <= N" >&2
    exit 1
  fi
fi

# Keeps only this shard's names in SELECTED. Greedy partition: names by weight descending (ties by
# name), each to the shard with the smallest total so far (ties to the lowest shard). The result
# keeps SELECTED's order.
select_shard() {
  declare -A assign=()
  local -a loads=()
  local -a picked=()
  local k best w name
  for ((k = 0; k < SHARD_COUNT; k++)); do
    loads[k]=0
  done
  while read -r w name; do
    best=0
    for ((k = 1; k < SHARD_COUNT; k++)); do
      if ((loads[k] < loads[best])); then
        best=$k
      fi
    done
    assign[$name]=$((best + 1))
    loads[best]=$((loads[best] + w))
  done < <(for name in "${SELECTED[@]}"; do printf '%d %s\n' "$(test_weight "$name")" "$name"; done | LC_ALL=C sort -k1,1nr -k2,2)
  for name in "${SELECTED[@]}"; do
    if ((assign[$name] == SHARD_INDEX)); then
      picked+=("$name")
    fi
  done
  SELECTED=("${picked[@]}")
}

if [[ $LIST -eq 1 && -z "$SHARD_SPEC" ]]; then
  show_test_list
  exit 0
fi

SELECTED=()
if [[ ${#REQUESTED[@]} -gt 0 ]]; then
  declare -A seen=()
  for item in "${REQUESTED[@]}"; do
    name="$(resolve_test_name "$item")"
    if [[ -z "${seen[$name]+x}" ]]; then
      SELECTED+=("$name")
      seen[$name]=1
    fi
  done
elif [[ $EXHAUSTIVE -eq 1 ]]; then
  mapfile -t SELECTED < <(exhaustive_suite)
else
  for name in "${TEST_NAMES[@]}"; do
    if [[ "$(test_role "$name")" != Constituent ]]; then
      SELECTED+=("$name")
    fi
  done
fi

if [[ -n "$SHARD_SPEC" ]]; then
  select_shard
  if [[ $LIST -eq 1 ]]; then
    for name in "${SELECTED[@]}"; do
      echo "$name"
    done
    exit 0
  fi
  if [[ ${#SELECTED[@]} -eq 0 ]]; then
    echo "No tests in shard $SHARD_INDEX/$SHARD_COUNT"
    exit 0
  fi
fi

if [[ -n "$OVMF_CODE_OVERRIDE" ]]; then
  export OVMF_CODE="$OVMF_CODE_OVERRIDE"
fi
if [[ -n "$OVMF_VARS_OVERRIDE" ]]; then
  export OVMF_VARS="$OVMF_VARS_OVERRIDE"
fi

cd "$REPO_ROOT"

echo ""
echo "Clean-Slate xtask suite"
echo "  repo     $REPO_ROOT"
if [[ -n "$SHARD_SPEC" ]]; then
  echo "  shard    $SHARD_INDEX/$SHARD_COUNT"
fi
if [[ -n "${OVMF_CODE:-}" ]]; then
  echo "  OVMF_CODE  $OVMF_CODE"
fi
if [[ -n "${OVMF_VARS:-}" ]]; then
  echo "  OVMF_VARS  $OVMF_VARS"
fi
echo "  tests    ${SELECTED[*]}"
echo ""

started_at="$(date '+%Y-%m-%d %H:%M:%S')"
started_epoch="$(date +%s)"

declare -a result_names=()
declare -a result_passed=()
declare -a result_exit=()
declare -a result_duration_ms=()
declare -a result_log_files=()

for name in "${SELECTED[@]}"; do
  echo "======== $name ========"
  log_file="$(mktemp)"
  result_log_files+=("$log_file")
  start_ms="$(date +%s%3N 2>/dev/null || python3 -c 'import time; print(int(time.time()*1000))')"
  set +e
  cargo xtask "$name" 2>&1 | tee "$log_file"
  exit_code="${PIPESTATUS[0]}"
  set -e
  end_ms="$(date +%s%3N 2>/dev/null || python3 -c 'import time; print(int(time.time()*1000))')"
  duration_ms=$((end_ms - start_ms))

  result_names+=("$name")
  result_exit+=("$exit_code")
  result_duration_ms+=("$duration_ms")

  if [[ $exit_code -eq 0 ]]; then
    result_passed+=(1)
    echo "PASS  $name  ($(format_duration "$duration_ms"))"
  else
    result_passed+=(0)
    echo "FAIL  $name  ($(format_duration "$duration_ms"), exit $exit_code)"
  fi
  echo ""
done

finished_epoch="$(date +%s)"
total_ms=$(((finished_epoch - started_epoch) * 1000))

passed_count=0
failed_count=0
for p in "${result_passed[@]}"; do
  if [[ $p -eq 1 ]]; then
    passed_count=$((passed_count + 1))
  else
    failed_count=$((failed_count + 1))
  fi
done

mkdir -p "$(dirname "$REPORT_PATH")"
{
  echo "Clean-Slate xtask test report"
  echo "Started:  $started_at"
  echo "Finished: $(date '+%Y-%m-%d %H:%M:%S')"
  echo "Duration: $(format_duration "$total_ms")"
  [[ -n "${OVMF_CODE:-}" ]] && echo "OVMF_CODE: $OVMF_CODE"
  [[ -n "${OVMF_VARS:-}" ]] && echo "OVMF_VARS: $OVMF_VARS"
  echo ""
  for i in "${!result_names[@]}"; do
    if [[ ${result_passed[$i]} -eq 1 ]]; then
      status="PASS"
    else
      status="FAIL"
    fi
    printf "%s  %-24s %s\n" "$status" "${result_names[$i]}" "$(format_duration "${result_duration_ms[$i]}")"
    if [[ ${result_passed[$i]} -eq 0 ]]; then
      echo "  exit code: ${result_exit[$i]}"
      while IFS= read -r err_line; do
        [[ -n "$err_line" ]] && echo "  $err_line"
      done < <(get_failure_details "${result_log_files[$i]}")
    fi
  done
  echo ""
  echo "$passed_count passed, $failed_count failed, ${#result_names[@]} run"
} >"$REPORT_PATH"

echo "======== summary ========"
for i in "${!result_names[@]}"; do
  if [[ ${result_passed[$i]} -eq 1 ]]; then
    printf "PASS  %-24s %s\n" "${result_names[$i]}" "$(format_duration "${result_duration_ms[$i]}")"
  else
    printf "FAIL  %-24s %s\n" "${result_names[$i]}" "$(format_duration "${result_duration_ms[$i]}")"
    echo "      exit code: ${result_exit[$i]}"
    while IFS= read -r err_line; do
      [[ -n "$err_line" ]] && echo "      $err_line"
    done < <(get_failure_details "${result_log_files[$i]}")
  fi
done

for log_file in "${result_log_files[@]}"; do
  rm -f "$log_file"
done

echo ""
echo "$passed_count passed, $failed_count failed  ($(format_duration "$total_ms"))"
echo "Report: $REPORT_PATH"

if [[ $failed_count -gt 0 ]]; then
  exit 1
fi
exit 0
