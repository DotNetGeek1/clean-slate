<#
.SYNOPSIS
    Run Clean-Slate QEMU xtask acceptance tests and report failures.

.DESCRIPTION
    Sets OVMF_CODE / OVMF_VARS when they are not already in the environment,
    then runs one or more `cargo xtask` acceptance tests. By default the
    milestone gates run (test-m1, test-m2, test-m3, test-m4, test-m5, test-m6, test-m7, test-m8, test-m9, test-m10); the individual
    test-m3-* through test-m10-* boots are constituents of those aggregates and are skipped unless
    named explicitly or -Exhaustive is given. Constituents marked CoveredBy (every test-m3-*
    through test-m10-* entry except test-m3-address-space and test-m3-lifecycle, which test-m3
    runs as one merged boot, plus verify-m8-fixture, verify-m9-fixture and test-qmp-smoke) are steps of their
    aggregate, so -Exhaustive runs them only through that aggregate. Pass test names (or short
    aliases) to target a subset.

.PARAMETER Test
    One or more tests to run. Accepts full xtask names or short aliases:
      m1, m2, m3 / m3.7 (aggregate),
      entry / m3.1, address-space / m3.2, syscall / m3.3,
      lifecycle / m3.4, ipc / m3.5, resources / m3.6,
      m5 / test-m5,
      m5-block / block-attach, m5-storage / m5.7,
      m5-crash-matrix / crash-matrix / m5.6,
      m5-persistence / reboot-persistence,
      m5-crash-recovery / crash-recovery,
      m5-disk-harness / m5-harness
      m6 / test-m6,
      m7 / test-m7,
      m8 / test-m8,
      m9 / m9.9 / test-m9,
      m10 / m10.119 / test-m10, m10-desktop / m10.118 / test-m10-desktop,
      m6-fixture-smoke, m6-object / m6.3, m6-process-control / m6.4,
      m6-delegation / m6.5, m6-revocation / m6.6, m6-audit / m6.7,
      m6-capabilities / m6.8
      m7-network / m7.8
      m8-linux-hello / m8.7, m8-linux-image / m8.2, m8-linux-dispatch / m8.3,
      m9-low-va / m9.142 / test-m9-low-va,
      verify-m8-fixture
      verify-m9-fixture
      serial-input / test-serial-input
      system-boot / test-system-boot
      system-shell / test-system-shell
      system / test-system
      system-desktop / test-system-desktop
      system-terminal / test-system-terminal
      system-monitor / test-system-monitor
      system-ledger / test-system-ledger
      system-isolation / test-system-isolation
      system-documents / test-system-documents
      system-shutdown / test-system-shutdown
      system-native-shell / test-system-native-shell
      system-tablet / test-system-tablet
      system-display / test-system-display
      system-text / test-system-text
      system-apps / test-system-apps
      system-sharing / test-system-sharing
      system-uncounted / test-system-uncounted
      slatefs-service / test-slatefs-service
      net-acceptance / test-net-acceptance

.PARAMETER Exhaustive
    Run every known test (milestone gates plus each individual constituent
    that no selected aggregate already runs) instead of the default suite. Ignored when explicit test
    names are given. A selected test the registry marks UnsupportedOn this host is reported as
    SKIP with its reason and not run, whether selected by -Exhaustive or by name; skipped tests
    are not counted as passed, and the exit code is 0 only when every test that ran passed.

.PARAMETER List
    Print the available tests, the default and -Exhaustive selections and the tests this host
    skips, and exit.

.PARAMETER OvmfCode
    Override the OVMF code firmware path.

.PARAMETER OvmfVars
    Override the OVMF vars firmware path.

.PARAMETER ReportPath
    Optional path for a text report. Defaults to target/xtask-test-report.txt.

.EXAMPLE
    .\scripts\run-tests.ps1

.EXAMPLE
    .\scripts\run-tests.ps1 m1

.EXAMPLE
    .\scripts\run-tests.ps1 -Test lifecycle, ipc

.EXAMPLE
    .\scripts\run-tests.ps1 m3

.EXAMPLE
    .\scripts\run-tests.ps1 -Exhaustive
#>
[CmdletBinding(PositionalBinding = $false)]
param(
    [Alias("Tests")]
    [string[]]$Test,

    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$RemainingTests,

    [switch]$List,

    [switch]$Exhaustive,

    [string]$OvmfCode,

    [string]$OvmfVars,

    [string]$ReportPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
if (-not $ReportPath) {
    $ReportPath = Join-Path $RepoRoot "target\xtask-test-report.txt"
}

$DefaultOvmfCode = "C:\Program Files\qemu\share\edk2-x86_64-code.fd"
$DefaultOvmfVars = "C:\Program Files\qemu\share\edk2-i386-vars.fd"

# Role controls suite membership:
#   Milestone   - runs in the default suite.
#   Aggregate   - runs in the default suite; orchestrates the Constituent entries.
#   Constituent - debugging workflow for one boundary; only runs when named
#                 explicitly or with -Exhaustive.
# UnsupportedOn maps a host (see Get-HostPlatform) to the reason the entry cannot run there.
# Selection ignores it; the run loop reports such an entry as SKIP with the reason and does
# not start it, so a skipped entry is never counted as passed.
$AllTests = [ordered]@{
    "test-m1"               = @{ Aliases = @("m1"); Description = "M1 memory acceptance"; Role = "Milestone" }
    "test-m2"               = @{ Aliases = @("m2"); Description = "M2 interrupt/timer/scheduler acceptance"; Role = "Milestone" }
    "test-m3"               = @{ Aliases = @("m3", "m3.7"); Description = "M3 milestone gate (aggregate of all M3 acceptance boots)"; Role = "Aggregate" }
    "test-m3-entry"         = @{ Aliases = @("m3-entry", "entry", "m3.1"); Description = "M3.1 userspace-entry acceptance"; Role = "Constituent"; CoveredBy = "test-m3" }
    "test-m3-address-space" = @{ Aliases = @("m3-address-space", "address-space", "m3.2"); Description = "M3.2 address-space isolation acceptance"; Role = "Constituent" }
    "test-m3-syscall"       = @{ Aliases = @("m3-syscall", "syscall", "m3.3"); Description = "M3.3 native-syscall acceptance"; Role = "Constituent"; CoveredBy = "test-m3" }
    "test-m3-lifecycle"     = @{ Aliases = @("m3-lifecycle", "lifecycle", "m3.4"); Description = "M3.4 process/thread lifecycle acceptance"; Role = "Constituent" }
    "test-m3-ipc"           = @{ Aliases = @("m3-ipc", "ipc", "m3.5"); Description = "M3.5 capability-authorized IPC acceptance"; Role = "Constituent"; CoveredBy = "test-m3" }
    "test-m3-resources"     = @{ Aliases = @("m3-resources", "resources", "m3.6"); Description = "M3.6 domain resource accounting/teardown acceptance"; Role = "Constituent"; CoveredBy = "test-m3" }
    "test-m4-crash-service" = @{ Aliases = @("m4-crash-service", "crash-service", "m4.7"); Description = "M4.7 supervised crash-service fixture acceptance"; Role = "Constituent"; CoveredBy = "test-m4" }
    "test-m4-service-lifecycle" = @{ Aliases = @("m4-service-lifecycle", "service-lifecycle", "m4.2"); Description = "M4.2 kernel service lifecycle control acceptance"; Role = "Constituent"; CoveredBy = "test-m4" }
    "test-m4-restart-policy"    = @{ Aliases = @("m4-restart-policy", "restart-policy", "m4.6"); Description = "M4.6 supervisor restart-policy convergence (host + userspace image build)"; Role = "Constituent"; CoveredBy = "test-m4" }
    "test-m4-supervisor"        = @{ Aliases = @("m4-supervisor", "supervisor", "m4.3"); Description = "M4.3 userspace supervisor runtime QEMU integration acceptance"; Role = "Constituent"; CoveredBy = "test-m4" }
    "test-m4"                   = @{ Aliases = @("m4", "m4.8"); Description = "M4 milestone gate (every test-m4-* constituent: service lifecycle, supervisor, crash service, recovery, restart policy)"; Role = "Aggregate" }
    "test-m4-recovery"          = @{ Aliases = @("m4-recovery", "recovery", "m4.8-qemu"); Description = "M4.8 authoritative recovery QEMU acceptance"; Role = "Constituent"; CoveredBy = "test-m4" }
    "test-m5"                   = @{ Aliases = @("m5"); Description = "M5 milestone gate (disk harness, block I/O, storage integration, crash matrix, reboot persistence, crash recovery)"; Role = "Aggregate" }
    "test-m5-block"             = @{ Aliases = @("m5-block", "block-attach"); Description = "M5.2 VirtIO block transport QEMU acceptance"; Role = "Constituent"; CoveredBy = "test-m5" }
    "test-m5-storage"           = @{ Aliases = @("m5-storage", "m5.7"); Description = "M5.7 integrated storage-path acceptance"; Role = "Constituent"; CoveredBy = "test-m5" }
    "test-m5-crash-matrix"      = @{ Aliases = @("m5-crash-matrix", "crash-matrix", "m5.6"); Description = "M5.6 host crash-consistency matrix"; Role = "Constituent"; CoveredBy = "test-m5" }
    "test-m5-persistence"       = @{ Aliases = @("m5-persistence", "reboot-persistence"); Description = "M5 reboot-persistence acceptance on the persistent QEMU disk"; Role = "Constituent"; CoveredBy = "test-m5" }
    "test-m5-crash-recovery"    = @{ Aliases = @("m5-crash-recovery", "crash-recovery"); Description = "M5 abrupt-stop crash-recovery acceptance on the persistent QEMU disk"; Role = "Constituent"; CoveredBy = "test-m5" }
    "test-m5-disk-harness"      = @{ Aliases = @("m5-disk-harness", "m5-harness"); Description = "M5 harness-only two-boot disk fixture validation (host sentinel)"; Role = "Constituent"; CoveredBy = "test-m5" }
    "test-m6"                   = @{ Aliases = @("m6", "m6.9"); Description = "M6 milestone gate (capability host tests, fixture smoke, constituents, convergence)"; Role = "Aggregate" }
    "test-m7"                   = @{ Aliases = @("m7", "m7.9"); Description = "M7 milestone gate (net device, net service, converged network-service path, capability broker, DNS, TLS)"; Role = "Aggregate" }
    "test-m8"                   = @{ Aliases = @("m8", "m8.9"); Description = "M8 milestone gate (fixture verify, elf/linux-abi/#92 host tests, Linux image and dispatch boots, Linux hello production path)"; Role = "Aggregate" }
    "test-m9"                   = @{ Aliases = @("m9", "m9.9"); Description = "M9 milestone gate (pinned fixture verify, ABI/ELF/rootfs/kernel host tests, every M9 constituent, BusyBox userspace convergence)"; Role = "Aggregate" }
    "test-m10"                  = @{ Aliases = @("m10", "m10.119"); Description = "M10 milestone gate (every M10 constituent and the QMP harness smoke, then the desktop lane on both backends, then the system image's desktop)"; Role = "Aggregate" }
    "test-m6-fixture-smoke"     = @{ Aliases = @("m6-fixture-smoke"); Description = "M6 scripted fixture harness smoke (constituent)"; Role = "Constituent"; CoveredBy = "test-m6" }
    "test-m6-object"            = @{ Aliases = @("m6-object", "m6.3"); Description = "M6.3 object-capability constituent acceptance"; Role = "Constituent"; CoveredBy = "test-m6" }
    "test-m7-net-service"       = @{ Aliases = @("m7-net-service", "m7.3"); Description = "M7.3 network service and driver-domain seam acceptance"; Role = "Constituent"; CoveredBy = "test-m7" }
    "test-m7-network"           = @{ Aliases = @("m7-network", "m7.8"); Description = "M7.8 converged production path acceptance (service + capability + DNS/TCP/TLS)"; Role = "Constituent"; CoveredBy = "test-m7" }
    "test-m6-process-control"   = @{ Aliases = @("m6-process-control", "m6.4"); Description = "M6.4 process-control capability constituent acceptance"; Role = "Constituent"; CoveredBy = "test-m6" }
    "test-m6-delegation"        = @{ Aliases = @("m6-delegation", "m6.5"); Description = "M6.5 capability delegation and attenuation constituent acceptance"; Role = "Constituent"; CoveredBy = "test-m6" }
    "test-m6-revocation"        = @{ Aliases = @("m6-revocation", "m6.6"); Description = "M6.6 capability revocation and teardown constituent acceptance"; Role = "Constituent"; CoveredBy = "test-m6" }
    "test-m6-audit"             = @{ Aliases = @("m6-audit", "m6.7"); Description = "M6.7 capability audit events constituent acceptance"; Role = "Constituent"; CoveredBy = "test-m6" }
    "test-m6-capabilities"      = @{ Aliases = @("m6-capabilities", "m6.8"); Description = "M6.8 capability convergence acceptance (object, delegation, revocation, process control, audit)"; Role = "Constituent"; CoveredBy = "test-m6" }
    "test-m7-net-device"        = @{ Aliases = @("m7-net-device", "m7.2"); Description = "M7.2 VirtIO-net device-lane QEMU acceptance"; Role = "Constituent"; CoveredBy = "test-m7" }
    "test-m7-tls"               = @{ Aliases = @("m7-tls", "m7.6"); Description = "M7.6 TLS client QEMU acceptance (pass + fail-closed)"; Role = "Constituent"; CoveredBy = "test-m7" }
    "test-m7-net-caps"          = @{ Aliases = @("m7-net-caps", "m7.7"); Description = "M7.7 network capability broker and attribution acceptance"; Role = "Constituent"; CoveredBy = "test-m7" }
    "test-m7-dns"               = @{ Aliases = @("m7-dns", "m7.5"); Description = "M7.5 DNS resolver QEMU acceptance"; Role = "Constituent"; CoveredBy = "test-m7" }
    "test-m8-linux-hello"       = @{ Aliases = @("m8-linux-hello", "m8.7"); Description = "M8.7 integrated Linux hello (self-test observer + production boot)"; Role = "Constituent"; CoveredBy = "test-m8" }
    "test-m8-linux-image"       = @{ Aliases = @("m8-linux-image", "m8.2"); Description = "M8.2 Linux ELF loader QEMU constituent acceptance"; Role = "Constituent"; CoveredBy = "test-m8" }
    "test-m8-linux-dispatch"    = @{ Aliases = @("m8-linux-dispatch", "m8.3"); Description = "M8.3 Linux personality dispatch QEMU constituent acceptance"; Role = "Constituent"; CoveredBy = "test-m8" }
    "test-m9-syscall-fail-closed" = @{ Aliases = @("m9-syscall-fail-closed", "m9.143"); Description = "M9 #143 unresolved syscall caller fail-closed QEMU acceptance"; Role = "Constituent"; CoveredBy = "test-m9" }
    "test-m9-block-wake" = @{ Aliases = @("m9-block-wake", "m9.145"); Description = "M9 #145 native block/wake scheduler substrate QEMU acceptance"; Role = "Constituent"; CoveredBy = "test-m9" }
    "test-m9-stack-guard" = @{ Aliases = @("m9-stack-guard", "m9.162"); Description = "M9 #162 kernel stack guard overflow QEMU acceptance"; Role = "Constituent"; CoveredBy = "test-m9" }
    "test-m9-fd-core"            = @{ Aliases = @("m9-fd-core", "m9.147"); Description = "M9 #147 Linux fd / open-description core QEMU acceptance"; Role = "Constituent"; CoveredBy = "test-m9" }
    "test-m9-linux-trace"        = @{ Aliases = @("m9-linux-trace", "m9.106"); Description = "M9 #106 bounded Linux compatibility trace QEMU acceptance"; Role = "Constituent"; CoveredBy = "test-m9" }
    "test-m9-linux-socket"       = @{ Aliases = @("m9-linux-socket", "m9.105"); Description = "M9 #105 Linux socket syscalls brokered onto M7"; Role = "Constituent"; CoveredBy = "test-m9" }
    "test-m9-low-va"            = @{ Aliases = @("m9-low-va", "m9.142"); Description = "M9 #142 low canonical user VA acceptance (production Linux launch at 0x400000)"; Role = "Constituent"; CoveredBy = "test-m9" }
    "test-m9-linux-exec"        = @{ Aliases = @("m9-linux-exec", "m9.146"); Description = "M9 #146 Linux exec substrate (argv/envp/auxv fixture + commit_exec)"; Role = "Constituent"; CoveredBy = "test-m9" }
    "test-m9-linux-runtime"     = @{ Aliases = @("m9-linux-runtime", "m9.103"); Description = "M9 #103 Linux runtime/memory/time/poll syscalls"; Role = "Constituent"; CoveredBy = "test-m9" }
    "test-m9-linux-proc"        = @{ Aliases = @("m9-linux-proc", "m9.102"); Description = "M9 #102 Linux fork/pipe/wait (proc probe fixture + blocking wait keys)"; Role = "Constituent"; CoveredBy = "test-m9" }
    "test-m9-rootfs"            = @{ Aliases = @("m9-rootfs", "m9.104"); Description = "M9 #104 embedded rootfs fixture acceptance"; Role = "Constituent"; CoveredBy = "test-m9" }
    "test-m9-linux-fs"          = @{ Aliases = @("m9-linux-fs", "m9.101"); Description = "M9 #101 Linux filesystem/path projection acceptance"; Role = "Constituent"; CoveredBy = "test-m9" }
    "test-m9-userspace"         = @{ Aliases = @("m9-userspace", "m9.107"); Description = "M9 #107 BusyBox userspace convergence acceptance"; Role = "Constituent"; CoveredBy = "test-m9" }
    "verify-m8-fixture"         = @{ Aliases = @("verify-m8-fixture"); Description = "M8.6 fixture SHA-256 and ELF metadata verify (host)"; Role = "Constituent"; CoveredBy = "test-m8" }
    "verify-m9-fixture"         = @{ Aliases = @("verify-m9-fixture"); Description = "M9 #104 BusyBox + rootfs fixture verify (host)"; Role = "Constituent"; CoveredBy = "test-m9" }
    "test-m10-contract"         = @{ Aliases = @("m10-contract"); Description = "M10 #110 graphics contract host tests and UEFI builds (constituent)"; Role = "Constituent"; CoveredBy = "test-m10" }
    "test-m10-compositor"       = @{ Aliases = @("m10-compositor", "m10.112"); Description = "M10 #112 compositor host tests and CPL3 builds of the compositor and client (constituent)"; Role = "Constituent"; CoveredBy = "test-m10" }
    "test-m10-app"              = @{ Aliases = @("m10-app", "m10.117"); Description = "M10 #117 System Playground host tests (against the compositor core) and CPL3 build (constituent)"; Role = "Constituent"; CoveredBy = "test-m10" }
    "test-m10-nxe"              = @{ Aliases = @("m10-nxe"); Description = "M10 #195 EFER.NXE enforced: CPL3 fetch from an RW+NX page faults 0x15 (constituent)"; Role = "Constituent"; CoveredBy = "test-m10" }
    "test-m10-port"             = @{ Aliases = @("m10-port", "m10.200"); Description = "M10 #200 service port, capability transfer and work sets (constituent)"; Role = "Constituent"; CoveredBy = "test-m10" }
    "test-m10-native-memory"    = @{ Aliases = @("m10-native-memory", "m10.306"); Description = "#306 native memory: map within a budget, unmap, protect, teardown (constituent)"; Role = "Constituent"; CoveredBy = "test-m10" }
    "test-m10-clock"            = @{ Aliases = @("m10-clock", "m10.308"); Description = "#308 native clock: monotonic and wall clock, and fail closed before the build floor (constituent)"; Role = "Constituent"; CoveredBy = "test-m10" }
    "test-m10-power"            = @{ Aliases = @("m10-power", "m10.372"); Description = "#372 power-off and reset: the guest powers QEMU off, and resets and boots again (constituent)"; Role = "Constituent"; CoveredBy = "test-m10" }
    "test-m10-storage"          = @{ Aliases = @("m10-storage", "m10.312"); Description = "#312 native storage: a named 1 MiB entry written through a shared buffer, read back after a reboot, truncated and unlinked (constituent)"; Role = "Constituent"; CoveredBy = "test-m10" }
    "test-m10-net"              = @{ Aliases = @("m10-net", "m10.353"); Description = "#353 native network client: a native app resolves a name, fetches a page over TCP and TLS, makes a UDP round trip and is refused a denied destination, with the refusal audited (constituent)"; Role = "Constituent"; CoveredBy = "test-m10" }
    "test-m10-net-listen"       = @{ Aliases = @("m10-net-listen", "m10.359"); Description = "#359 native TCP listen: a native app listens, is refused a port its policy does not name (audited), and echoes a connection the host makes through slirp hostfwd (constituent)"; Role = "Constituent"; CoveredBy = "test-m10" }
    "test-m10-spawn"            = @{ Aliases = @("m10-spawn", "m10.389"); Description = "#389 native spawn: a native app starts hello with two args and gets exit status 0, waits for an exit code, a fault and a stop, is refused a grant it does not hold (audited), and its last child is torn down with it (constituent)"; Role = "Constituent"; CoveredBy = "test-m10" }
    "test-qmp-smoke"            = @{ Aliases = @("qmp-smoke"); Description = "M10 #197 QMP input/screenshot harness smoke (SeaBIOS fixture, no kernel)"; Role = "Constituent"; CoveredBy = "test-m10" }
    "test-m10-virtio-modern"    = @{ Aliases = @("m10-virtio-modern"); Description = "M10 #196 modern VirtIO PCI transport: host tests plus MSI-X and INTx QEMU boots (constituent)"; Role = "Constituent"; CoveredBy = "test-m10" }
    "test-m10-virtio-gpu"       = @{ Aliases = @("m10-virtio-gpu"); Description = "M10 #114 VirtIO-GPU scanout: display/virtio host tests plus a modern-only virtio-gpu-pci QEMU boot (constituent)"; Role = "Constituent"; CoveredBy = "test-m10" }
    "test-m10-framebuffer"      = @{ Aliases = @("m10-framebuffer"); Description = "M10 #111 GOP framebuffer lane: present, damage-only copy and guest readback (constituent)"; Role = "Constituent"; CoveredBy = "test-m10" }
    "test-m10-shared-buffer"    = @{ Aliases = @("m10-shared-buffer"); Description = "M10 #195 shared-buffer acceptance (constituent)"; Role = "Constituent"; CoveredBy = "test-m10" }
    "test-m10-input-smoke"      = @{ Aliases = @("m10-input-smoke"); Description = "M10 #113 i8042 input QEMU lane (controller stimulus, then QMP-injected keyboard/pointer, headless)"; Role = "Constituent"; CoveredBy = "test-m10" }
    "test-m10-desktop"          = @{ Aliases = @("m10-desktop", "m10.118"); Description = "M10 #118 desktop on the system image (init's desktop rows), VirtIO-GPU at Q1 and the GOP framebuffer at Q0, QMP-driven, with screendump checks (constituent)"; Role = "Constituent"; CoveredBy = "test-m10" }
    "test-serial-input"         = @{ Aliases = @("serial-input"); Description = "#218 S4 COM1 receive and line discipline over a private loopback socket (echo and committed reads checked byte for byte)"; Role = "Constituent" }
    "test-system-boot"          = @{ Aliases = @("system-boot"); Description = "#218 S3b default image: init starts storage then network on a fresh data disk, twice (format, then mount); the kernel checks every launched grant set and ready report"; Role = "Constituent" }
    "test-system-terminal"      = @{ Aliases = @("system-terminal"); Description = "#311 system-test-hooks build with fw_cfg opt/clean-slate/desktop=q1 (the default desktop) on a VirtIO-GPU, COM1 and QMP: init settles with ten rows, the terminal shell holds a console session record and the terminal a front-end one, a closed-loop click focuses the terminal, typed echo hello must come back from the terminal's shell through the console session, the window must change, and the serial shell still answers"; Role = "Constituent" }
    "test-system-monitor"       = @{ Aliases = @("system-monitor"); Description = "#380 system-test-hooks build with fw_cfg opt/clean-slate/desktop=q1 (the default desktop) on a VirtIO-GPU, COM1 and QMP: init settles with the task monitor idle, a click on the rail's Monitor slot starts it, it passes its launch audit and reports a first snapshot with every row, itself and the network counters; a native hello --spin the serial shell starts must be the process it names the busiest, its window must change between two captures while shown, and the probe must leave its list once it ends, then a click on the rail's Documents slot starts the Documents app (#415), which must pass its launch audit and report ready"; Role = "Constituent" }
    "test-system-ledger"        = @{ Aliases = @("system-ledger"); Description = "#411 system-test-hooks build with fw_cfg opt/clean-slate/desktop=q1 (the default desktop) on a VirtIO-GPU, COM1 and QMP, booted twice on one disk: in the first boot the serial shell fetches the fixture, has a connect outside its policy refused and writes note.txt, then a click on the rail's Shutdown stops every row and powers off; in the second boot the audit service loads its privacy ledger, the serial shell's ledger nsh must list the fixture destination with one connection, the refused destination and note.txt written and created, and the task monitor, opened from the rail, sorted by PID and clicked on the serial shell's row, must report the same lists and show its Access view with each section title and a known row exactly as the host renders them"; Role = "Constituent" }
    "test-system-isolation"     = @{ Aliases = @("system-isolation"); Description = "#478 the default image (no kernel features) with fw_cfg opt/clean-slate/desktop=q1 (the default desktop) and the fixture peer, booted twice on one disk: the serial shell starts the hostile fixture program once per attempt (network, port, home, memory-kernel, memory-peer, handles) with the console only; every step must be refused with a native status, the memory attempts must be ended by a page fault while the shell still answers, the audit service must print each refusal under prog=hostile with no other holder's record lost, the fixture must see the shell's control query and nothing for the network attempt, and ledger 0x5400:2 must list the refusals before and after a power cut; a hostile step that works fails the lane as a finding"; Role = "Constituent" }
    "test-system-documents"     = @{ Aliases = @("system-documents"); Description = "#416 system-test-hooks build with fw_cfg opt/clean-slate/desktop=q1 (the default desktop) on a VirtIO-GPU, COM1 and QMP, booted three times on one disk: in the first boot a click on the rail's Documents slot starts the Documents app, which must pass its launch audit (console, graphics, the Documents folder, no network) and list no files; a click on New, two typed lines and Ctrl-S must save Untitled with their byte count and the window must match the host render; the serial shell writes private.txt in home and cat Documents/Untitled must print both lines; in the second boot ls lists private.txt but Documents lists one file, the reopened file must match the host render, and a line typed and not saved must be saved to Untitled.unsaved when a click on the rail's Shutdown stops the system; in the third boot Documents lists both files as the host renders them and the recovery file opens with the draft's byte count; transcripts and screendumps under target/xtask-artifacts/system-documents; prints [SDC ] test-system-documents PASS (alias: system-documents)"; Role = "Constituent" }
    "test-system-shutdown"      = @{ Aliases = @("system-shutdown"); Description = "#375 system-test-hooks build with fw_cfg opt/clean-slate/desktop=q1 (the default desktop) on a VirtIO-GPU, COM1 and QMP, booted twice on one disk: init settles with ten rows and the desktop shell holding the launcher's connect|launch_power right, a screendump shows the rail's Shutdown and Restart items as the host renders them, the storage service faults twice in the middle of a cp of the serial shell, which must say so with status 1 and work the second time (#826), a click on Shutdown makes init stop every row once, last first, each with [INIT] stop NAME ok, then power off through ACPI S5 so QEMU exits by itself with status 0; then, without -no-reboot, the copied file is there and a click on Restart stops every row the same way, the kernel resets the machine and the guest boots again in the same QEMU session to the settled desktop"; Role = "Constituent" }
    "test-system-native-shell"  = @{ Aliases = @("system-native-shell"); Description = "#388 system-test-hooks build with fw_cfg opt/clean-slate/desktop=q1 (the default desktop, native shell rows since #392) on a VirtIO-GPU, COM1 and QMP: init settles with ten rows and the native shell in the terminal shell row holding a console session record, a closed-loop click focuses the terminal, typed echo hello-`$`$ must come back from the native shell with its pid, Ctrl-D on an empty line ends the shell, init starts a new one while the terminal keeps its pid, and the new shell answers echo hello-`$`$ with its own pid"; Role = "Constituent" }
    "test-system-tablet"        = @{ Aliases = @("system-tablet"); Description = "#313 system-test-hooks build with fw_cfg opt/clean-slate/desktop=q1-bare on a VirtIO-GPU plus a virtio keyboard and tablet: the kernel gives both input slots to virtio, single absolute tablet moves must settle exactly on their targets with each click hitting the expected window at that position, a virtio key reaches the app, and the tablet corners map to the output edges"; Role = "Constituent" }
    "test-system-display"       = @{ Aliases = @("system-display"); Description = "#314 system-test-hooks build with fw_cfg opt/clean-slate/display=1024x768 and a virtio tablet, booted twice: on the -vga std framebuffer (q0-bare) the compositor starts at 1024x768 with the window where the cascade puts it, and a screendump matches the host render at that size; on a VirtIO-GPU (q1-bare) the compositor switches to the configured 1024x768 and a screendump matches, then the kernel hook byte Ctrl-V sets the device's smallest mode (640x480) behind the compositor's back, the compositor reports the output changed, the window's whole frame must be inside the smaller output, and a screendump matches the host render at 640x480"; Role = "Constituent" }
    "test-system-text"          = @{ Aliases = @("system-text"); Description = "#474 system-test-hooks build with fw_cfg opt/clean-slate/desktop=q1 (the default desktop) on a VirtIO-GPU, COM1 and QMP, one QEMU session on a lane-owned disk restarted once from the rail: Settings' boot instance finds no record; a click on the rail's Settings slot starts Settings, which must pass its launch audit (console, graphics with the settings right, its state directory, no network) and open on the keyboard page with US; a click on German must send and save the layout; in Documents the physical keys Y Z ; ' [ - = e and Enter must save the German line (z, y, umlauts, sharp s, and e acute through the acute dead key) and the serial shell's cat and wc must print it and count its UTF-8 bytes; after Restart Settings' boot instance must apply kb=de, the same keys typed into the reopened Untitled must type German again (cat prints the line twice), and a screendump of the Documents window must match the host render at probe points where the German and US text differ; transcripts and screendumps under target/xtask-artifacts/system-text; prints [STX ] test-system-text PASS"; Role = "Constituent" }
    "test-system-apps"          = @{ Aliases = @("system-apps"); Description = "#449 system-test-hooks build with fw_cfg opt/clean-slate/desktop=q1 (the default desktop) on a VirtIO-GPU, COM1 and QMP, one QEMU session on a lane-owned disk restarted once from the rail, with two packages of the greeter sample app (in no program table, not in the kernel image) put in home on the host: the serial shell installs greeter with the console allowed and the audit service must print the kernel's install record; a click on its rail slot must start it under the desktop shell with the console alone, it greets, is refused the network and exits 0, and ledger must name it desktop-shell > greeter; after Restart app list still shows it and a click starts it again; netcheck, installed with the network client denied, must be refused by the kernel (grant-not-allowed, audited grant-not-held); app remove greeter must print the removal record and leave it out of app list and the rail; transcript under target/xtask-artifacts/system-apps; prints [SAP ] test-system-apps PASS"; Role = "Constituent" }
    "test-system-sharing"       = @{ Aliases = @("system-sharing"); Description = "#461 the default image (no kernel features) with fw_cfg opt/clean-slate/desktop=q1 (the default desktop), a virtio tablet and keyboard, one QEMU session on a lane-owned disk: the serial shell writes a-outside.txt and b-sibling.txt in home; Documents, started from the rail, must pass its launch audit (two directory records, no network) and list no file; Ctrl+N, the line ``echo pasted-`$`$``, Ctrl+S, Ctrl+A and Ctrl+C copy 15 bytes; a rail click focuses the terminal, Ctrl+V must give [COMP] paste source=Documents destination=terminal bytes=15 and [TERM] paste bytes=15 dropped=0, and Enter must make the terminal's shell answer pasted-<its pid>; in Documents Ctrl+O must open the file picker row's instance in open mode, and after the 500 ms arming delay Down, Down, Enter pick a-outside.txt, which Documents must open with its 18 bytes and show as the host renders it at probe points in the editor; ledger 0x5303 pastes must list one paste of 15 bytes from 0x5305 and ledger 0x5305 and 0x5401 pastes none; ledger 0x5305 files must list a-outside.txt read only and Documents/Untitled, and no (home) row or other file of home's, while ledger 0x5306 files lists (home); any [ADT ] lost line fails; Documents' manifest row must hold the Documents folder and no home grant; transcript and screendump under target/xtask-artifacts/system-sharing; prints [SHR ] test-system-sharing PASS"; Role = "Constituent" }
    "test-slatefs-service"      = @{ Aliases = @("slatefs-service"); Description = "#550 the shipped storage service on a SlateFS disk, under the slatefs-service-self-test kernel: a program with only a folder capability uses every operation and reaches nothing outside its folder, v1 reads say what v2 says and v1 changes are refused, a reboot reads it all back, the service is held and restarted after each block write of a create, disks it does not recognise or may not serve are refused unwritten, a damaged one is closed, clean-up gets past failed writes, two programs get on beside an 8 MiB write, 60 programs end during one, programs end on a full disk and while every block read fails, the default image settles on a disk the service refuses, and on one it serves the shell and the package loader read files and start an installed app, while touch, rm, mv, cp and > in the shell fail with a storage error; the host scrubs or hashes the disk after every boot"; Role = "Constituent" }
    "test-system-uncounted"     = @{ Aliases = @("system-uncounted"); Description = "#656 the default image (no kernel features, no desktop) on a lane-owned blank disk with the network fixture peer: the native serial shell creates 140 one-byte files in home, writing each twice in one line (echo>f;echo>f) and then reading each twice in one line (cat f f), so the storage service's 256-entry access ledger fills with entries that each hold an unreported repeat and must give one up; the audit service must print [ADT ] #S <storage pid> uncounted-files n=N app=? with N >= 1 (none before the fill) and ledger in the shell must print (+N file accesses uncounted, app unknown) with N >= 1; any shell error fails; prints the fill's time; transcript under target/xtask-artifacts/system-uncounted; prints [UNC ] test-system-uncounted PASS (alias: system-uncounted)"; Role = "Constituent" }
    "test-system-shell"         = @{ Aliases = @("system-shell"); Description = "#218 S5 default image to its serial-console shell, the native shell since #392, over a private loopback socket: typed commands checked by output only execution produces, then exit and Ctrl-D each relaunch the shell one generation on"; Role = "Constituent" }
    "test-system"               = @{ Aliases = @("system"); Description = "#218 S7b system-test-hooks build (the default image plus COM1 fault hooks: Ctrl-\ network, Ctrl-] compositor, Ctrl-^ desktop shell, Ctrl-_ app), plus two short boots with fw_cfg opt/clean-slate/desktop=q1 (one with a VirtIO-GPU, where the compositor, desktop shell and app rows launch, hold exactly their grants and report ready with their bindings and a presented frame, then the compositor, desktop shell and app are each faulted over COM1 and must come back in dependency order, clients exiting compositor-gone, the old port generation refused as stale and resources matching the baseline after each, with no pointer or keyboard input; one with no display, which boots base), then the native shell boot (#405): nsh resolve and fetch reach the fixture, a fetch blocked in its read fails, saying the network service went away, when that service faults, init restarts network once, the shell's client capability is re-issued for generation 2 and resolve and fetch work again from the same shell, the audit and console services fault and restart under it, and a fetch to port 0 is refused and audited under the shell; then a short BusyBox boot (fw_cfg opt/clean-slate/shell=busybox, the Linux socket checks): a wget blocked in a TCP read wakes with ECONNRESET when its socket is lost, wget works again through generation 2, and the refused wget is audited under its forked child; each HTTP request received and answered by the fixture"; Role = "Constituent" }
    "test-system-desktop"       = @{ Aliases = @("system-desktop"); Description = "#218 S6e system-test-hooks build with fw_cfg opt/clean-slate/desktop=q1 on a VirtIO-GPU, COM1 and QMP: the seven-row boot, the serial shell, the M10 click/key/drag/close script driven closed-loop on the compositor's pointer and button lines, app close and fault, desktop shell fault and compositor fault each restarted by init with input working after, then whole-transcript counts and screendump checks (constituent)"; Role = "Constituent"; CoveredBy = "test-m10" }
    "test-net-acceptance"       = @{ Aliases = @("net-acceptance"); Description = "#355 #221 acceptance: the M7.8 converged lane on QEMU slirp (restrict=on, DHCP) with a lane-generated CA as the only trust anchor; DNS over TCP and two HTTPS fetches through loopback guestfwd, no M7 test CA in the image, no network::fixture in the net service"; Role = "Constituent"; UnsupportedOn = @{ Windows = "QEMU for Windows cannot start the relay the lane's slirp guestfwd cmd: rules run: it prints Slirp: fork_exec: Failed to execute helper program (No such file or directory), and the QEMU install has no GLib gspawn-win64-helper.exe; the guest then fails with [FAIL] m7 client echo failed. The lane runs on Linux and in CI" } }
}

function Get-HostPlatform {
    if ([System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT) {
        return "Windows"
    }
    if ([System.Runtime.InteropServices.RuntimeInformation]::IsOSPlatform([System.Runtime.InteropServices.OSPlatform]::OSX)) {
        return "macOS"
    }
    return "Linux"
}

# Why this host cannot run the entry, or $null when it can.
function Get-UnsupportedReason {
    param([string]$Name)
    $entry = $AllTests[$Name]
    if ($entry.ContainsKey("UnsupportedOn") -and $entry.UnsupportedOn.ContainsKey($HostPlatform)) {
        return $entry.UnsupportedOn[$HostPlatform]
    }
    return $null
}

$HostPlatform = Get-HostPlatform

function Get-DefaultSuite {
    return @($AllTests.Keys | Where-Object { $AllTests[$_].Role -ne "Constituent" })
}

function Get-CoveringAggregate {
    param([string]$Name)
    $entry = $AllTests[$Name]
    if ($entry.ContainsKey("CoveredBy")) {
        return $entry.CoveredBy
    }
    return $null
}

# Every registered test, minus constituents that a selected aggregate already runs
# as one of its steps (e.g. test-m9 runs each test-m9-* boot exactly once).
function Get-ExhaustiveSuite {
    $all = @($AllTests.Keys)
    return @($all | Where-Object {
            $aggregate = Get-CoveringAggregate $_
            -not ($aggregate -and ($all -contains $aggregate))
        })
}

function Show-TestList {
    Write-Host "Available tests:"
    foreach ($name in $AllTests.Keys) {
        $entry = $AllTests[$name]
        $aliases = ($entry.Aliases -join ", ")
        $tag = switch ($entry.Role) {
            "Aggregate"   { "[aggregate]  " }
            "Constituent" { "[constituent]" }
            default       { "[milestone]  " }
        }
        Write-Host ("  {0,-24} {1} {2}" -f $name, $tag, $entry.Description)
        Write-Host ("  {0,-24} {1} aliases: {2}" -f "", "", $aliases)
        $aggregate = Get-CoveringAggregate $name
        if ($aggregate) {
            Write-Host ("  {0,-24} {1} run by: {2}" -f "", "", $aggregate)
        }
        if ($entry.ContainsKey("UnsupportedOn")) {
            foreach ($platform in $entry.UnsupportedOn.Keys) {
                Write-Host ("  {0,-24} {1} skipped on {2}: {3}" -f "", "", $platform, $entry.UnsupportedOn[$platform])
            }
        }
    }
    Write-Host ""
    Write-Host "Default suite:  $((Get-DefaultSuite) -join ', ')"
    Write-Host "-Exhaustive:    $((Get-ExhaustiveSuite) -join ', ')"
    $skipped = @($AllTests.Keys | Where-Object { Get-UnsupportedReason $_ })
    $skippedText = if ($skipped.Count -gt 0) { $skipped -join ', ' } else { "none" }
    Write-Host "Skipped on this host ($HostPlatform), reported as SKIP and not run: $skippedText"
    Write-Host "Constituents are per-boundary debugging workflows behind aggregate milestone commands and standalone acceptance lanes."
}

function Resolve-TestName {
    param([string]$Requested)

    $normalized = $Requested.Trim().ToLowerInvariant()
    if ($AllTests.Contains($normalized)) {
        return $normalized
    }

    foreach ($name in $AllTests.Keys) {
        if ($AllTests[$name].Aliases -contains $normalized) {
            return $name
        }
    }

    $known = @($AllTests.Keys) + @($AllTests.Values | ForEach-Object { $_.Aliases }) | ForEach-Object { $_ }
    Write-Host "Unknown test '$Requested'." -ForegroundColor Red
    Write-Host "Known names: $($known -join ', ')"
    exit 1
}

function Set-OvmfEnvironment {
     $env:Path += ";C:\Program Files\qemu"
    if ($OvmfCode) {
        $env:OVMF_CODE = $OvmfCode
    }
    elseif (-not $env:OVMF_CODE) {
        $env:OVMF_CODE = $DefaultOvmfCode
    }

    if ($OvmfVars) {
        $env:OVMF_VARS = $OvmfVars
    }
    elseif (-not $env:OVMF_VARS) {
        $env:OVMF_VARS = $DefaultOvmfVars
    }

    if (-not (Test-Path -LiteralPath $env:OVMF_CODE)) {
        Write-Host "OVMF_CODE not found: $($env:OVMF_CODE)" -ForegroundColor Red
        Write-Host "Pass -OvmfCode or set `$env:OVMF_CODE."
        exit 1
    }
    if (-not (Test-Path -LiteralPath $env:OVMF_VARS)) {
        Write-Host "OVMF_VARS not found." -ForegroundColor Red
        Write-Host ("OVMF_VARS value seen: [{0}]" -f $env:OVMF_VARS)
        Write-Host "Pass -OvmfVars or set `$env:OVMF_VARS."
        exit 1
    }
}

function Get-FailureDetails {
    param([string[]]$Lines)

    $patterns = @(
        "error:",
        "ERROR",
        "failed with status",
        "timed out",
        "missing required marker",
        "OVMF firmware not found",
        "unknown command",
        "FAIL"
    )

    $hits = New-Object System.Collections.Generic.List[string]
    foreach ($line in $Lines) {
        foreach ($pattern in $patterns) {
            if ($line -like "*${pattern}*") {
                $trimmed = $line.Trim()
                if ($trimmed -and -not $hits.Contains($trimmed)) {
                    $hits.Add($trimmed)
                }
                break
            }
        }
    }

    if ($hits.Count -gt 0) {
        return @($hits | Select-Object -Last 12)
    }

    $tail = @($Lines | Where-Object { $_.Trim() } | Select-Object -Last 15)
    if ($tail.Count -gt 0) {
        return $tail
    }

    return @("No captured output.")
}

function Format-Duration {
    param([TimeSpan]$Elapsed)

    $seconds = $Elapsed.Seconds + ($Elapsed.Milliseconds / 1000.0)
    if ($Elapsed.TotalMinutes -ge 1) {
        return "{0}m {1:N1}s" -f [int][Math]::Floor($Elapsed.TotalMinutes), $seconds
    }
    return "{0:N1}s" -f $Elapsed.TotalSeconds
}

function ConvertTo-OutputLine {
    param($Value)

    if ($Value -is [System.Management.Automation.ErrorRecord]) {
        return $Value.ToString()
    }
    return [string]$Value
}

function Invoke-XtaskTest {
    param(
        [string]$Name,
        [System.Collections.Generic.List[string]]$OutputLines
    )

    # Cargo writes progress to stderr. Windows PowerShell wraps those lines as
    # ErrorRecords, which become terminating errors when EAP is Stop. Route
    # through cmd so both streams stay ordinary text.
    $previousEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & cmd.exe /c "cargo xtask $Name 2>&1" | ForEach-Object {
            $line = ConvertTo-OutputLine $_
            [void]$OutputLines.Add($line)
            Write-Host $line
        }
        if ($null -eq $LASTEXITCODE) {
            return 1
        }
        return $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previousEap
    }
}

if ($List) {
    Show-TestList
    exit 0
}

$requested = @()
if ($Test) {
    $requested += $Test
}
if ($RemainingTests) {
    $requested += $RemainingTests
}

$selected = @()
if ($requested.Count -gt 0) {
    foreach ($item in $requested) {
        $selected += Resolve-TestName $item
    }
    $selected = @($selected | Select-Object -Unique)
}
elseif ($Exhaustive) {
    $selected = Get-ExhaustiveSuite
}
else {
    $selected = Get-DefaultSuite
}

Set-OvmfEnvironment
Push-Location $RepoRoot
try {
    $results = New-Object System.Collections.Generic.List[object]
    $startedAt = Get-Date

    Write-Host ""
    Write-Host "Clean-Slate xtask suite" -ForegroundColor Cyan
    Write-Host "  repo     $RepoRoot"
    Write-Host "  OVMF_CODE  $($env:OVMF_CODE)"
    Write-Host "  OVMF_VARS  $($env:OVMF_VARS)"
    Write-Host "  tests    $($selected -join ', ')"
    Write-Host ""

    foreach ($name in $selected) {
        Write-Host ("======== {0} ========" -f $name) -ForegroundColor Cyan
        $unsupported = Get-UnsupportedReason $name
        if ($unsupported) {
            $results.Add([pscustomobject]@{
                    Name     = $name
                    Status   = "SKIP"
                    ExitCode = $null
                    Duration = [TimeSpan]::Zero
                    Errors   = @("not run on $HostPlatform`: $unsupported")
                })
            Write-Host ("SKIP  {0}  (not run on {1}: {2})" -f $name, $HostPlatform, $unsupported) -ForegroundColor Yellow
            Write-Host ""
            continue
        }
        $outputLines = New-Object System.Collections.Generic.List[string]
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $exitCode = Invoke-XtaskTest -Name $name -OutputLines $outputLines
        $sw.Stop()

        $passed = ($exitCode -eq 0)
        $result = [pscustomobject]@{
            Name     = $name
            Status   = if ($passed) { "PASS" } else { "FAIL" }
            ExitCode = $exitCode
            Duration = $sw.Elapsed
            Errors   = if ($passed) { @() } else { Get-FailureDetails -Lines $outputLines.ToArray() }
        }
        $results.Add($result)

        if ($passed) {
            Write-Host ("PASS  {0}  ({1})" -f $name, (Format-Duration $sw.Elapsed)) -ForegroundColor Green
        }
        else {
            Write-Host ("FAIL  {0}  ({1}, exit {2})" -f $name, (Format-Duration $sw.Elapsed), $exitCode) -ForegroundColor Red
        }
        Write-Host ""
    }

    $passedCount = @($results | Where-Object { $_.Status -eq "PASS" }).Count
    $failedCount = @($results | Where-Object { $_.Status -eq "FAIL" }).Count
    $skippedCount = @($results | Where-Object { $_.Status -eq "SKIP" }).Count
    $runCount = $passedCount + $failedCount
    $totalElapsed = (Get-Date) - $startedAt

    $report = New-Object System.Collections.Generic.List[string]
    $report.Add("Clean-Slate xtask test report")
    $report.Add("Started:  $($startedAt.ToString('yyyy-MM-dd HH:mm:ss'))")
    $report.Add("Finished: $((Get-Date).ToString('yyyy-MM-dd HH:mm:ss'))")
    $report.Add("Duration: $(Format-Duration $totalElapsed)")
    $report.Add("OVMF_CODE: $($env:OVMF_CODE)")
    $report.Add("OVMF_VARS: $($env:OVMF_VARS)")
    $report.Add("")

    foreach ($result in $results) {
        if ($result.Status -eq "SKIP") {
            $report.Add(("SKIP  {0,-24} {1}" -f $result.Name, $result.Errors[0]))
            continue
        }
        $report.Add(("{0}  {1,-24} {2}" -f $result.Status, $result.Name, (Format-Duration $result.Duration)))
        if ($result.Status -eq "FAIL") {
            $report.Add("  exit code: $($result.ExitCode)")
            foreach ($errorLine in $result.Errors) {
                $report.Add("  $errorLine")
            }
        }
    }

    $report.Add("")
    $report.Add(("{0} passed, {1} failed, {2} run, {3} skipped (not run on {4})" -f $passedCount, $failedCount, $runCount, $skippedCount, $HostPlatform))

    $reportDir = Split-Path -Parent $ReportPath
    if ($reportDir -and -not (Test-Path -LiteralPath $reportDir)) {
        New-Item -ItemType Directory -Path $reportDir | Out-Null
    }
    Set-Content -LiteralPath $ReportPath -Value $report -Encoding UTF8

    Write-Host "======== summary ========" -ForegroundColor Cyan
    foreach ($result in $results) {
        if ($result.Status -eq "SKIP") {
            Write-Host ("SKIP  {0,-24} {1}" -f $result.Name, $result.Errors[0]) -ForegroundColor Yellow
        }
        elseif ($result.Status -eq "PASS") {
            Write-Host ("PASS  {0,-24} {1}" -f $result.Name, (Format-Duration $result.Duration)) -ForegroundColor Green
        }
        else {
            Write-Host ("FAIL  {0,-24} {1}" -f $result.Name, (Format-Duration $result.Duration)) -ForegroundColor Red
            Write-Host ("      exit code: {0}" -f $result.ExitCode) -ForegroundColor Red
            foreach ($errorLine in $result.Errors) {
                Write-Host ("      {0}" -f $errorLine) -ForegroundColor Yellow
            }
        }
    }
    Write-Host ""
    $summaryColor = if ($failedCount -eq 0) { "Green" } else { "Red" }
    Write-Host ("{0} passed, {1} failed, {2} skipped (not run on {3})  ({4})" -f $passedCount, $failedCount, $skippedCount, $HostPlatform, (Format-Duration $totalElapsed)) -ForegroundColor $summaryColor
    Write-Host "Report: $ReportPath"

    if ($failedCount -gt 0) {
        exit 1
    }
    exit 0
}
finally {
    Pop-Location
}
