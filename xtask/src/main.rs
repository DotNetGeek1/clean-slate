use std::cell::RefCell;
use std::env;
use std::ffi::{OsStr, OsString};
use std::fmt::{Display, Formatter};
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, ExitStatus, Stdio};
use std::sync::{mpsc, Once};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

#[cfg(test)]
mod ci_coverage;
mod guest_reboot;
mod image_report;
mod kernel_host_tests;
mod m10_clock;
mod m10_desktop_lane;
mod m10_desktop_visual;
mod m10_framebuffer_validate;
mod m10_input_lane;
mod m10_net;
mod m10_power;
mod m10_spawn;
mod m10_storage;
mod m10_virtio_gpu;
mod m5_torn;
mod m7_certs;
mod m7_fixture;
mod m7_fixture_impair;
mod m7_fixture_tcp;
mod m7_guest_values;
mod m8_fixture;
mod m9_fixture;
mod m9_userspace_validate;
mod marker_spec;
mod net_acceptance;
mod no_linux;
mod ovmf_vars;
mod package;
mod personality_boundary;
mod qmp;
mod raster_font;
mod serial_input_lane;
mod serial_port;
mod slatefs_deps;
// #550, #719: the memory gate's command.
mod slatefs_memory_gate;
// #550: no test code of the two below in a shipped image.
mod slatefs_test_code;
// #550: the disks and the pass/fail rules of the SlateFS service's lane and memory gate.
mod slatefs_disks;
mod slatefs_gate_rules;
// #550: test-slatefs-service, the storage service on a SlateFS disk in real guests.
mod slatefs_service_lane;
mod storage_stack;
mod system_boot;
mod system_desktop;
mod system_desktop_faults;
mod system_desktop_lane;
mod system_display_lane;
mod system_documents_lane;
mod system_isolation_lane;
mod system_lane;
mod system_ledger_lane;
mod system_monitor_lane;
mod system_sharing_lane;
mod system_shell;
mod system_shutdown_lane;
mod system_storage_crash;
mod system_tablet_lane;
mod system_terminal_lane;
mod system_text_lane;
// #656: test-system-uncounted, the storage service's lost-repeats report in a boot.
mod system_uncounted_lane;
// #449: test-system-apps and the installed-app helpers it shares with the terminal lane.
mod system_apps_lane;
mod system_packages;

use marker_spec::{
    rescan_from, unexpected_guest_failure, GuestFailureScan, MarkerSet, MarkerStep, MarkerTracker,
};
use ovmf_vars::RuntimeVarsCopy;

use m10_framebuffer_validate::validate_m10_framebuffer_serial;
use m7_fixture::{FixtureCounts, FixtureOptions, M7FixturePeer, WhichCert};
use m7_fixture_impair::ImpairCounts;
use m7_guest_values::{GuestExchanges, GuestValues, LegacyValues};

const KERNEL_PACKAGE: &str = "clean-slate-kernel";
const KERNEL_TARGET: &str = "x86_64-unknown-uefi";
const QEMU_DEBUG_EXIT_SUCCESS: i32 = 33;
const M1_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(20);
const M2_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(20);
const M2_DOUBLE_FAULT_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(20);
const M2_TIMER_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(20);
const M3_ADDRESS_SPACE_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(20);
const M3_ENTRY_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(20);
const M3_SYSCALL_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(20);
const M8_LINUX_DISPATCH_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(20);
// M8.7 needs 40s: two full Linux hello launches (initial + controller relaunch)
// plus native-sibling progress and the malformed-load proof before `[M8.7] PASS`.
const M8_LINUX_HELLO_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(40);
const M8_LINUX_HELLO_PRODUCTION_TIMEOUT: Duration = Duration::from_secs(40);
const M3_LIFECYCLE_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(20);
const M3_IPC_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(20);
const M3_RESOURCES_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(20);
const M4_CRASH_SERVICE_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(30);
const M4_SUPERVISOR_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(20);
const M4_RECOVERY_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(60);
const M5_STORAGE_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(20);
const M6_FIXTURE_SMOKE_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(30);
const M8_LINUX_IMAGE_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(30);
const M6_OBJECT_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(90);
const M7_NET_SERVICE_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(60);
const M6_PROCESS_CONTROL_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(90);
const M6_DELEGATION_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(90);
const M6_REVOCATION_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(120);
const M6_AUDIT_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(90);
const M6_CAPABILITIES_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(180);
const M7_NET_CAPS_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(90);
const M10_PORT_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(60);
const M10_NATIVE_MEMORY_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(60);
const M5_BLOCK_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(30);
const M10_FRAMEBUFFER_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(30);
const M7_NET_DEVICE_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(60);
const M7_TLS_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(120);
const M7_DNS_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(90);
const M5_CRASH_MATRIX_TIMEOUT: Duration = Duration::from_secs(20);
const M5_PERSISTENCE_BOOT_TIMEOUT: Duration = Duration::from_secs(20);
const M5_CRASH_RECOVERY_TIMEOUT: Duration = Duration::from_secs(20);
const M5_BLOCK_DISK_BYTES: u64 = 16 * 1024 * 1024;
const M10_VMOD_DISK_ID: &str = "m10vmod";
const M10_VMOD_DISK_BYTES: u64 = 1024 * 1024;
const M10_VMOD_SENTINEL: &[u8] = b"CLEAN-SLATE-M10-VMOD\0";
const M10_VMOD_SENTINEL_OFFSET: u64 = 512; // sector 1
const M10_VMOD_BLOCK_MSIX_DEVICE: &str =
    "virtio-blk-pci,drive=m10vmod,disable-legacy=on,vectors=2,ioeventfd=off";
const M10_VMOD_BLOCK_INTX_DEVICE: &str =
    "virtio-blk-pci,drive=m10vmod,disable-legacy=on,vectors=0,ioeventfd=off";
const M10_VMOD_GPU_DEVICE: &str = "virtio-gpu-pci,disable-legacy=on,xres=1280,yres=800";
/// Requests no 64-bit PCI aperture from OVMF; discovery still fails closed on any
/// BAR region outside the kernel identity map.
const M10_VMOD_OVMF_MMIO64: &str = "name=opt/ovmf/X-PciMmio64Mb,string=0";
const M10_VMOD_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(60);
const M5_DISK_HARNESS_TIMEOUT: Duration = Duration::from_secs(20);
const M5_DATA_DISK_FILENAME: &str = "m5-data.img";
const M5_DATA_DISK_SIZE_BYTES: u64 = 64 * 1024 * 1024;
const M5_HOST_SENTINEL_OFFSET: u64 = 4096;
const M5_HOST_SENTINEL: &[u8] = b"CLEAN-SLATE-M5-PERSISTENCE-SENTINEL-v1";
const M5_QEMU_DISK_ID: &str = "m5disk";
const M5_QEMU_DEVICE: &str =
    "virtio-blk-pci,drive=m5disk,serial=clean-slate-m5-data,disable-modern=on,vectors=2";
// `vectors=3` pins the MSI-X table size: QEMU 8.2 defaults to 3, newer QEMU sizes it per queue.
const M7_QEMU_NET_DEVICE: &str =
    "virtio-net-pci,netdev=n0,mac=52:54:00:12:34:56,disable-modern=on,vectors=3";
const M4_RECOVERY_ACCEPTANCE_SPEC: &[MarkerStep] = &[
    MarkerStep::Ordered("[CAP ] supervisor console capability granted pid=1"),
    MarkerStep::Ordered("[SUP ] started pid=1"),
    MarkerStep::Ordered("[DEP ] service=16640 ready"),
    MarkerStep::Ordered("[SVC ] launch service=16640 pid="),
    // #223: the kernel's record that gen1's Ready reached the supervisor; the `[HLTH]` lines are
    // the supervisor's own account and stay as output only.
    MarkerStep::Line {
        prefix: "[TEST] supervisor received ready service=16640 pid=",
        fields: &[("gen=", "1")],
    },
    MarkerStep::Ordered("[HLTH] service=16640 healthy gen=1"),
    MarkerStep::Ordered("[TEST] crash-service injecting fault"),
    MarkerStep::Ordered("[PROC] fault pid="),
    MarkerStep::Line {
        prefix: "[PROC] teardown pid=",
        fields: &[("resources=", "0")],
    },
    MarkerStep::Ordered("[SUP ] failure service=16640 pid="),
    MarkerStep::Ordered("[SUP ] restart service=16640 attempt=1"),
    MarkerStep::Ordered("[SVC ] launch service=16640 pid="),
    MarkerStep::Ordered("[TEST] crash-service replacement healthy pid="),
    MarkerStep::Line {
        prefix: "[TEST] supervisor received ready service=16640 pid=",
        fields: &[("gen=", "2")],
    },
    MarkerStep::Ordered("[HLTH] service=16640 healthy gen=2"),
    MarkerStep::Ordered("[TEST] unrelated workload progress="),
    MarkerStep::Ordered("[SUP ] stale-instance ignored"),
    // The supervisor prints its own `[M4  ] PASS` before this line, as a console-sink message;
    // a milestone marker never matches a client's line (#223), so only the kernel's counts.
    MarkerStep::Line {
        prefix: "[M4  ] kernel recovery evidence",
        fields: &[
            ("gen1-fault=", "contained"),
            ("gen2-ready=", "delivered"),
            ("workload-at-containment=", "1"),
            ("workload-progress=", "2"),
        ],
    },
    MarkerStep::Ordered("[M4  ] PASS"),
];
const M1_ACCEPTANCE_MARKERS: [&str; 8] = [
    "[BOOT] UEFI memory map acquired",
    "[BOOT] ExitBootServices OK",
    "[MEM ] physical allocator initialized",
    "[MM  ] page-fault diagnostics installed",
    "[MM  ] scratch page map/unmap OK",
    "[PF  ] page fault",
    "[PF  ] rip=0x",
    "[M1  ] PASS",
];
const M9_LOW_VA_ACCEPTANCE_MARKERS: [&str; 2] = ["[M9.0] creating", "[M9.0] PASS"];
const M9_LOW_VA_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(20);
const M10_NXE_ACCEPTANCE_MARKERS: [&str; 8] = [
    "[CPU ] NXE enabled nx=1",
    "[M10.NX] creating",
    "[M10.NX] efer nxe=1",
    "[PROC] fault pid=",
    "[M10.NX] nx exec fault err=0x15 OK",
    M10_NXE_BASELINE_COUNTS,
    "[M10.NX] baseline OK",
    "[M10.NX] PASS",
];
const M10_NXE_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(20);
const M10_SHARED_BUFFER_ACCEPTANCE_MARKERS: [&str; 18] = [
    "[CPU ] NXE enabled nx=1",
    "[M10.SB] creating",
    "[M10.SB] nx exec fault err=0x15 OK",
    "[M10.SB] cross-process map/read OK",
    "[M10.SB] holder drop left owner intact OK",
    "[M10.SB] unauthorized denied OK",
    "[M10.SB] stale id denied OK",
    "[M10.SB] exhaustion deterministic OK",
    "[M10.SB] reuse zeroed OK",
    "[M10.SB] kernel-owned map OK",
    "[M10.SB] read-only write fault OK",
    "[M10.SB] shared exec fault err=0x15 OK",
    "[M10.SB] owner exit orphaned reader OK",
    "[M10.SB] reader exit left owner intact OK",
    "[M10.SB] root revoke while mapped OK",
    "[M10.SB] port transfer read-only OK",
    "[M10.SB] baseline OK",
    "[M10.SB] PASS",
];
const M10_SHARED_BUFFER_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(60);
const M9_LINUX_EXEC_ACCEPTANCE_MARKERS: [&str; 8] = [
    "[M9.F] creating",
    "[M9.F] phase-1 argv line",
    "[M9.F] argv/envp/auxv OK",
    "[M9.F] exec committed pid=",
    "[M9.F] phase-2 argv line",
    "[M9.F] exec closed FD_CLOEXEC fd, kept plain fd",
    "[M9.F] exec rejected ENOEXEC",
    "[M9.F] PASS",
];
const M9_LINUX_EXEC_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(20);
/// One probe cycle in serial order: the kernel logs the 20 ms nanosleep on wakeup,
/// the probe writes the wall bracket, the kernel logs `irq_ticks` while observing the
/// `wall end` write (before its bytes reach serial), then the probe writes its
/// success banners.
const M9_LINUX_RUNTIME_ACCEPTANCE_SPEC: &[MarkerStep] = &[
    MarkerStep::Ordered("[M9.J] creating"),
    MarkerStep::Ordered("[M9.J] baseline ok"),
    MarkerStep::Ordered("[TIME] apic counter_hz="),
    MarkerStep::Ordered("[M9.J] nanosleep 20ms tsc_ns="),
    MarkerStep::Ordered("[M9.J] nanosleep wall start"),
    MarkerStep::Ordered("[M9.J] nanosleep wall irq_ticks="),
    MarkerStep::Ordered("[M9.J] nanosleep wall end"),
    MarkerStep::Ordered("[M9.J] fs base survives switch"),
    MarkerStep::Ordered("[M9.J] brk ok"),
    MarkerStep::Ordered("[M9.J] mmap ok"),
    MarkerStep::Ordered("[M9.J] uname=Linux"),
    MarkerStep::Ordered("[M9.J] signals ok"),
    MarkerStep::Ordered("[M9.J] poll timeout ok"),
    MarkerStep::Ordered("[M9.J] probe done"),
    MarkerStep::Ordered("[M9.J] cycle=7"),
    MarkerStep::Ordered("[M9.J] PASS"),
];
const M9_RUNTIME_WALL_START: &str = "[M9.J] nanosleep wall start";

thread_local! {
    static M9_RUNTIME_WALL_CLOCK: RefCell<Option<NanosleepWallClock>> = const { RefCell::new(None) };
    static M9_RUNTIME_SERIAL: RefCell<String> = const { RefCell::new(String::new()) };
}
const M9_LINUX_RUNTIME_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(120);
// The orphan line is the probe's own: a grandchild that outlived its parent's `exit_group`
// exited without halting the kernel (#215).
const M9_LINUX_PROC_ACCEPTANCE_MARKERS: [&str; 4] = [
    "[M9.I] creating",
    "[M9.I] cycle=0 baseline",
    "[M9.I] orphan exit OK",
    "[M9.I] PASS",
];
const M9_LINUX_PROC_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(20);
const M9_ROOTFS_ACCEPTANCE_MARKERS: [&str; 2] = ["[RFS ] rootfs entries=", "[M9.K] PASS"];
const M9_ROOTFS_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(20);
/// First boot of `test-m9-linux-fs` (blank disk): the `/tmp` probe, then the #304 `/home`
/// probe writes a 180 KiB save and a config, and checks rename, unlink, fsync, ftruncate.
const M9_LINUX_FS_ACCEPTANCE_MARKERS: [&str; 23] = [
    "[M9.H] creating",
    "[M9.H] getcwd=/\n",
    "[M9.H] hostname=m9-fixture\n",
    "[M9.H] ls /bin ok",
    "[M9.H] stat ok",
    "[STOR] write object=",
    "[M9.H] tmp read=test\n",
    "[M9.H] tmp write/read ok",
    "[STOR] write object=",
    "[M9.H] big write/read ok",
    "[M9.H] negative cases ok",
    "[M9.H] open cloexec ok",
    "[HOME] loaded files=0 bytes=0 (new)",
    "[HOME] probe phase=write\n",
    "[HOME] commit files=1 bytes=0\n",
    "[HOME] commit files=1 bytes=184320\n",
    "[HOME] save 184320 bytes read back ok",
    "[HOME] config fsync/ftruncate ok",
    "[HOME] rename/unlink ok",
    "[HOME] probe phase=write PASS",
    "[M9.H] pool_before",
    "[M9.H] pool_after",
    "[M9.H] PASS",
];
/// Second boot on the same disk: `/home` came back from the store with both files and their
/// bytes, and the probe removes them.
const M9_LINUX_FS_HOME_VERIFY_MARKERS: [&str; 9] = [
    "[M9.H] open cloexec ok",
    "[HOME] loaded files=2 bytes=184324\n",
    "[HOME] probe phase=verify\n",
    "[HOME] save 184320 bytes read back ok",
    "[HOME] commit files=0 bytes=0\n",
    "[HOME] probe phase=verify PASS",
    "[M9.H] pool_before",
    "[M9.H] pool_after",
    "[M9.H] PASS",
];
const M9_LINUX_FS_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(90);
/// #253: a store to the local APIC identity address and one to the null page each take the
/// production page-fault report naming the address. The two `[FAIL]` lines are the only ones the
/// step allows.
const M2_IDENTITY_GUARD_ACCEPTANCE_MARKERS: [&str; 14] = [
    "[MM  ] identity holes armed null-page=[0x0,0x1000) local-apic-window=[0xfee00000,0xff000000) local-apic-direct-map=[0xffff8000fee00000,0xffff8000ff000000) local-apic-alias=0xffffc00000000000 ",
    "[IDG ] local APIC reached through its alias id=",
    "[IDG ] probe store hole=local-apic-window addr=0x00000000fee00000",
    "[PF  ] cr2=0x00000000fee00000 ",
    "[FAIL] kernel page fault in identity hole=local-apic-window cr2=0x00000000fee00000 ",
    "[IDG ] local-apic-window store faulted",
    "[IDG ] probe store hole=local-apic-direct-map addr=0xffff8000fee00000",
    "[PF  ] cr2=0xffff8000fee00000 ",
    "[FAIL] kernel page fault in identity hole=local-apic-direct-map cr2=0xffff8000fee00000 ",
    "[IDG ] local-apic-direct-map store faulted",
    "[IDG ] probe store hole=null-page addr=0x0000000000000000",
    "[PF  ] cr2=0x0000000000000000 ",
    "[FAIL] kernel page fault in identity hole=null-page cr2=0x0000000000000000 ",
    "[IDG ] PASS",
];
const M2_IDENTITY_GUARD_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(20);
/// #217: NMI and #MC each land on their own IST stack, and CR0.WP, CR4.SMEP, CR4.SMAP and
/// CR4.UMIP each turn the probe access into the exact fault the guard exists for; the
/// `mm::user_access` helper reads the page SMAP blocks for a raw read.
const M2_KERNEL_GUARDS_ACCEPTANCE_MARKERS: [&str; 15] = [
    "[CPU ] guards wp=on smep=on smap=on umip=on firmware_wp=",
    "[INT ] double-fault IST initialized",
    "[INT ] nmi and machine-check IST initialized",
    "[KGRD] nmi ran on its IST stack",
    "[KGRD] machine-check gate ran on its IST stack",
    "[KGRD] probe write read-only addr=0xffffa00000003000 ",
    "[KGRD] wp write fault err=0x3 OK",
    "[KGRD] probe exec user page addr=0x0000400000000000",
    "[KGRD] smep fetch fault err=0x11 OK",
    "[KGRD] helper read user page addr=0x0000400000001000 value=0x5341504d5f4f4b21 OK",
    "[KGRD] probe raw read user page addr=0x0000400000001000",
    "[KGRD] smap read fault err=0x1 OK",
    "[KGRD] probe cpl3 sgdt rip=0x0000400000000010",
    "[KGRD] umip sgdt fault vector=13 OK",
    "[KGRD] PASS",
];
const M2_KERNEL_GUARDS_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(20);
const M2_DOUBLE_FAULT_ACCEPTANCE_MARKERS: [&str; 4] = [
    "[INT ] double-fault IST initialized",
    "[DF  ] double fault",
    "[DF  ] emergency stack OK",
    "[DF  ] PASS",
];
/// Either task can reach its preemption threshold first, so progress order is free.
const M2_TASK_PROGRESS_GROUP: &[&str] = &["[TASK] task 1 progress=", "[TASK] task 2 progress="];
/// Task 2 only starts on the first preemption, and the kernel only logs progress
/// after `[SCHED] preemption observed` is on serial. `[TIME] ticks=` and
/// `[M2  ] PASS` follow the second task exit, and each task exits only after
/// logging its progress.
const M2_ACCEPTANCE_SPEC: &[MarkerStep] = &[
    MarkerStep::Ordered("[BOOT] UEFI memory map acquired"),
    MarkerStep::Ordered("[BOOT] ExitBootServices OK"),
    MarkerStep::Ordered("[MEM ] physical allocator initialized"),
    MarkerStep::Ordered("[INT ] IDT initialized"),
    MarkerStep::Ordered("[TIME] timer initialized"),
    MarkerStep::Ordered("[TASK] task 1 started"),
    MarkerStep::Ordered("[TASK] task 2 started"),
    MarkerStep::Ordered("[SCHED] preemption observed"),
    MarkerStep::UnorderedGroup(M2_TASK_PROGRESS_GROUP),
    MarkerStep::Ordered("[TIME] ticks="),
    MarkerStep::Ordered("[M2  ] PASS"),
];
const M2_TIMER_ACCEPTANCE_MARKERS: [&str; 6] = [
    "[INT ] IDT initialized",
    "[TIME] timer initialized",
    "[TIME] contract=lapic periodic divide=16 initial_count=62500 tick-rate=uncalibrated",
    "[TIME] tick=1",
    "[TIME] ticks=",
    "[TIME] PASS",
];
const M3_ENTRY_ACCEPTANCE_MARKERS: [&str; 4] = [
    "[USER] entered ring3 rip=0x",
    "[GP  ] privileged instruction denied",
    "cpl=3",
    "[M3.1] PASS",
];
const M3_ADDRESS_SPACE_ACCEPTANCE_MARKERS: [&str; 7] = [
    "[MM  ] process address space created pid=1",
    "[MM  ] process address space created pid=2",
    "[MM  ] address-space switch OK",
    "[SEC ] kernel-memory read denied",
    "[SEC ] cross-process read denied",
    "[MM  ] address-space teardown OK",
    "[M3.2] PASS",
];
const M3_SYSCALL_ACCEPTANCE_MARKERS: [&str; 2] = [
    "[TIME] timer initialized",
    "[SYSC] syscall entry/return PASS",
];
// The leading newline before "Hello from Linux." proves the Linux write reached
// serial verbatim at the start of a line (no `[IPC ] console pid=N: ` framing);
// no trailing newline is matched so LF and CRLF captures both pass.
const M8_LINUX_DISPATCH_ACCEPTANCE_MARKERS: [&str; 8] = [
    "[TIME] timer initialized",
    "[LNX ] personality=x86_64 pid=",
    "[LNX ] unsupported syscall=999 errno=ENOSYS",
    "\nHello from Linux.",
    "[M9.D] bytes=",
    "[M9.D] PASS",
    "[LNX ] exit pid=",
    "[M8.3] PASS",
];

/// `<<M9BYTES>>` + 140-byte inner + `<<END>>` (see `linux_stdio_m9_payload.rs`).
const M9_STDIO_BLOCK_LEN_EXPECTED: usize = 158;
/// FNV-1a 32-bit of `M9_STDIO_BLOCK` (host test `m9_block_fnv_matches_payload_module` locks this).
const M9_STDIO_BLOCK_FNV_EXPECTED: u32 = 0x736c_e50e;
const M9_SYSCALL_FAIL_CLOSED_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(20);
/// The fail-closed offender and the #215 hostile offenders are separate
/// processes, so their containment lines race; the kernel prints the summary
/// lines only once every offender is gone and the sibling still runs.
const M9_SYSCALL_FAIL_CLOSED_CONTAINMENT_GROUP: &[&str] = &[
    "[SYSC] unresolved caller reason=syscall caller process did not match active address space fail-closed",
    "[SYSC] non-canonical user return state rip=",
    " vector=13 err=0x0",
];
const M9_SYSCALL_FAIL_CLOSED_ACCEPTANCE_SPEC: &[MarkerStep] = &[
    MarkerStep::Ordered(M9_MAP_PROBE_COUNTS),
    MarkerStep::Ordered("[M9.C] failed mmap/brk left free frames and mappings unchanged OK"),
    MarkerStep::Ordered("[M9.C] fork copied a 56 MiB address space and released it OK"),
    MarkerStep::Ordered("[M9.C] 24 MiB brk and 32 MiB mmap mapped and released OK"),
    MarkerStep::Ordered("[TIME] timer initialized"),
    MarkerStep::UnorderedGroup(M9_SYSCALL_FAIL_CLOSED_CONTAINMENT_GROUP),
    MarkerStep::Ordered("[M9.C] non-canonical syscall rsp terminated native offender OK"),
    MarkerStep::Ordered("[M9.C] arch_prctl(ARCH_SET_FS, non-canonical) returned EPERM OK"),
    MarkerStep::Ordered("[M9.C] non-canonical syscall rsp terminated linux offender OK"),
    // #215: the sibling then faults as the last user thread; the kernel idles, not halts.
    MarkerStep::Ordered("[PROC] fault pid="),
    MarkerStep::Ordered("[KERN] no runnable thread remained after userspace fault; idling"),
    MarkerStep::Ordered("[M9.C] last user thread fault left the kernel idling wakes="),
    MarkerStep::Ordered("[M9.C] PASS"),
];
const M9_BLOCK_WAKE_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(45);
/// `no progress while blocked` (3 timer IRQs with the blocked consumer's progress
/// flat) is required during the 24 s idle soak: the 5 ms cycle blocks that follow
/// can end before one IRQ arrives when the host timer rate drops under load.
const M9_BLOCK_WAKE_ACCEPTANCE_MARKERS: [&str; 10] = [
    "[TIME] timer initialized",
    "[M9.E] blocked tid=",
    "[M9.E] no progress while blocked",
    "[M9.E] idle_ticks=",
    "[M9.E] timeout resumed after idle",
    "[M9.E] blocked tid=",
    "[M9.E] woken ",
    "[M9.E] timeout resumed",
    "[M9.E] cycles=8 waiters=0",
    "[M9.E] PASS",
];
/// #113 lane: the i8042 controller's write-output-buffer commands drive the boot phase, then
/// `m10_input_lane` injects real PS/2 keyboard and pointer events over QMP (#197).
const M10_INPUT_SMOKE_ACCEPTANCE_MARKERS: [&str; 21] = [
    "[TIME] timer initialized",
    "[M10.input] init begun devices=none timeouts_armed=2",
    "[M10.input] init settled kbd=ready mouse=ready ",
    "[M10.input] rec seq=1 kbd overflow dropped=1",
    "[M10.input] rec seq=2 mouse overflow dropped=1",
    "[M10.input] self-reset kbd=0x00000200 mouse=0x00000201 readiness_changes=+4",
    "[M10.input] ready kbd=0x00000200 mouse=0x00000201 proto=4 ",
    "[M10.input] rec seq=3 kbd key=0x04 down",
    "[M10.input] routed kbd_bytes=",
    "[M10.input] queue full len=128 pending_dropped=4 wake_edges=",
    "[M10.input] idle ms=300 ",
    "[M10.input] boot phase complete",
    "[M10.input] cpl3 query devices ok",
    "[M10.input] cpl3 drained records=128 overflow dropped=4",
    "[M10.input] cpl3 bind wake ok",
    "[M10.input] cpl3 unauthorized refused",
    "[M10.input] consumer released bindings=1 then=0 wake=cleared",
    "[M10.input] cpl3 exclusive consumer ok",
    "[M10.input] qmp ready",
    "[M10.input] qmp done records=",
    "[M10.input] PASS",
];
const M9_STACK_GUARD_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(30);
/// The overflow line is the production fail-closed diagnostic; the probe only
/// passes when it names the probe's slot and was reported from the #DF IST.
const M9_STACK_GUARD_ACCEPTANCE_MARKERS: [&str; 7] = [
    "[MM  ] kernel stack guards armed stacks=",
    "[TIME] timer initialized",
    "[KSTK] probe start slot=1 ",
    "[DF  ] double fault",
    "[FAIL] kernel stack overflow slot=1 kind=task ",
    "[KSTK] caught via=double-fault on_ist=true expected_slot=true",
    "[KSTK] PASS",
];
/// One boot: the setup probes and all nine cycles. The guest is done in about 95 s on a fast
/// host (13 s to the end of cycle 1, then about 10.4 s a cycle, 6 s of it the three busy probes'
/// 2,000-tick bounds). On the slowest CI runners seen (#720) cycle 1 ended at 14.5 s, which puts
/// the boot near 110 s; even if every cycle's non-sleep work ran 3.3 times slower (the ratio of
/// their busy-wait step counts to this host's) it ends near 180 s, so 300 s keeps at least
/// 120 s of margin while still ending a hung guest within five minutes.
const M9_USERSPACE_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(300);
/// `wget-fixture-http` runs once per cycle (`USERSPACE_CYCLES` in
/// `kernel/src/selftest/m9_userspace.rs`), each a `GET /` the fixture must receive.
const M9_USERSPACE_HTTP_REQUESTS: u32 = 9;
const M9_USERSPACE_ACCEPTANCE_MARKERS: [&str; 20] = [
    "[M9  ] creating",
    "[M9  ] busybox verified",
    "[M9  ] matrix commands=",
    "[STOR] object-service started",
    "[TIME] timer initialized",
    "[M9  ] resources label=baseline",
    "[M9  ] net-service resources label=baseline",
    "[M9  ] fs PASS",
    "[M9  ] process-pipe PASS",
    "[M9  ] dns PASS",
    "[M9  ] blocking PASS",
    "[M9  ] tcp PASS",
    "[M9  ] deny fs ok",
    "[M9  ] deny net ok",
    "[M9  ] timeout PASS",
    "[M9  ] fanout PASS",
    "[M9  ] cycle=9",
    "[M9  ] busybox intact",
    "[M9  ] denial PASS",
    "[M9.8] PASS",
];
const M9_LINUX_SOCKET_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(120);
/// The socket probe's one `GET /` (`fixtures/linux-socket-probe/probe.S`).
const M9_LINUX_SOCKET_HTTP_REQUESTS: u32 = 1;
const M9_LINUX_SOCKET_ACCEPTANCE_MARKERS: [&str; 9] = [
    "[M9.L] creating linux socket acceptance",
    "[NET ] service started",
    "[TIME] timer initialized",
    "[M9.P] dns-a ok",
    "[M9.P] http ok",
    "[M9.P] banner ok",
    "[M9.L] pool_baseline=",
    "[M9.L] stale ESTALE ok",
    "[M9.L] PASS",
];
const M9_LINUX_TRACE_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(120);
const M9_LINUX_TRACE_ACCEPTANCE_MARKERS: [&str; 13] = [
    "[M9.T] trace_slots_baseline=0 boot",
    "[TIME] timer initialized",
    "UNKNOWN(999)",
    "unsupported",
    "bad-pointer",
    "[LTRC] dropped=",
    "[M9.T] cycle=1 proc_fixture",
    "[M9.I] EPIPE OK",
    "read nr=0 blocked",
    "read nr=0 woke",
    "[M9.I] pipe OK",
    "[M9.T] trace_slots_baseline=0 after_proc_wait",
    "[M9.T] PASS",
];

const M9_FD_CORE_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(60);
const M9_FD_CORE_ACCEPTANCE_MARKERS: [&str; 10] = [
    "[TIME] timer initialized",
    "[M9.G] pool_before=",
    "[LNX ] personality=x86_64 pid=",
    "[M9.G] pool_before=",
    " pool_after=",
    " cycle=0",
    "[M9.G] pool_before=",
    " pool_after=",
    " cycle=7",
    "[M9.G] PASS",
];
// M8.7 / #98 self-test boot: production launch path observed twice (relaunch),
// plus native-userspace progress and fail-closed malformed proof. Entry hex is
// the frozen #96 fixture; `\nHello from Linux.` proves line-start, and
// `assert_linux_hello_exact_line` requires the exact user-visible line.
// Note: controller relaunch logs the second `[LNX ] ELF loaded` before the
// observer emits `[M8.7] first exit observed` / `relaunch observed`.
const M8_LINUX_HELLO_ACCEPTANCE_MARKERS: [&str; 22] = [
    "[M8.7] native sibling pid=",
    "[LNX ] ELF loaded pid=",
    "entry=0x0000400000400078",
    "[LNX ] personality=x86_64 pid=",
    "[LNX ] unsupported syscall=999 errno=ENOSYS",
    "\nHello from Linux.",
    "[LNX ] exit pid=",
    " status=0",
    "[LNX ] ELF loaded pid=",
    "entry=0x0000400000400078",
    "[LNX ] personality=x86_64 pid=",
    "[LNX ] unsupported syscall=999 errno=ENOSYS",
    "\nHello from Linux.",
    "[LNX ] exit pid=",
    " status=0",
    "[M8.7] first exit observed",
    "[M8.7] relaunch observed",
    "[M8.7] second exit observed",
    "[LNX ] load failed: linux image: bad ELF magic",
    "[M8.7] malformed ELF rejected fail-closed",
    "[M8.7] native progress=",
    "[M8.7] PASS",
];
/// Production `--features m8-linux-hello` (no self-test): #97 hello path plus demo
/// scheduler completion. Progress, Linux exit, and `[M2  ] PASS` may interleave
/// after hello (pass is causal on both tasks, not on exit order).
const M8_LINUX_HELLO_PRODUCTION_TAIL: &[&str] = &[
    "task 1 progress=",
    "task 2 progress=",
    "[LNX ] exit pid=",
    " status=0",
    "[M2  ] PASS",
];
const M8_LINUX_HELLO_PRODUCTION_SPEC: &[MarkerStep] = &[
    MarkerStep::Ordered("[LNX ] ELF loaded pid="),
    MarkerStep::Ordered("entry=0x0000400000400078"),
    MarkerStep::Ordered("[LNX ] personality=x86_64 pid="),
    MarkerStep::Ordered("[LNX ] unsupported syscall=999 errno=ENOSYS"),
    MarkerStep::Ordered("\nHello from Linux."),
    MarkerStep::UnorderedGroupAnywhere(M8_LINUX_HELLO_PRODUCTION_TAIL),
];
const M3_LIFECYCLE_ACCEPTANCE_MARKERS: [&str; 6] = [
    "[PROC] created pid=1 tid=1",
    "[PROC] created pid=2 tid=2",
    "[PROC] fault pid=1",
    "[PROC] pid=1 exited status=1",
    "[PROC] pid=2 exited status=0",
    "[M3.4] PASS",
];
const M3_IPC_ACCEPTANCE_MARKERS: [&str; 5] = [
    "[CAP ] endpoint capability granted pid=1",
    "[IPC ] console pid=1: hello from pid 1",
    "[IPC ] send OK bytes=",
    "[CAP ] unauthorized send denied pid=2",
    "[M3.5] PASS",
];
const M3_RESOURCES_ACCEPTANCE_MARKERS: [&str; 4] = [
    "[RES ] baseline pages=",
    "[RES ] pid=1 pages=",
    "[PROC] teardown pid=1 resources=0",
    "[M3.6] PASS",
];
const M4_CRASH_SERVICE_ACCEPTANCE_MARKERS: [&str; 11] = [
    "[SVC ] declared service=16640",
    "[TEST] unrelated workload progress=1",
    "[TEST] unrelated workload progress=2",
    "[TEST] crash-service started pid=",
    "[TEST] crash-service injecting fault",
    "[PROC] fault pid=",
    "[SVC ] lifecycle fault service=16640",
    "[TEST] unrelated workload progress=3",
    "[TEST] crash-service replacement healthy pid=",
    "[TEST] unrelated workload progress=4",
    "[M4.7] PASS",
];
const M4_SERVICE_LIFECYCLE_ACCEPTANCE_TIMEOUT: Duration = Duration::from_secs(20);
const M4_SERVICE_LIFECYCLE_ACCEPTANCE_MARKERS: [&str; 8] = [
    "[SVC ] declared service=2",
    "[SVC ] launch service=2 pid=",
    "[M4.2] unauthorized denied",
    "[M4.2] lifecycle wait refused foreign_holder=EACCES",
    "[M4.2] lifecycle wait timed out timeout_ns=20000000",
    "[M4.2] idle ran while waiter blocked idle_halts=",
    "[M4.2] lifecycle wait woken service=2 poll_bytes=64",
    "[M4.2] PASS",
];
// #223: the `[SUP ]` lines are the supervisor's own, matched as its console messages (pid 1).
// The kernel reports only the grant, the messages its capability carried, and the verdict.
const M4_SUPERVISOR_ACCEPTANCE_STEPS: [MarkerStep<'static>; 6] = [
    MarkerStep::Ordered("[CAP ] supervisor console capability granted pid=1"),
    MarkerStep::Ordered("[IPC ] console pid=1: [SUP ] started pid=1"),
    MarkerStep::Ordered("[IPC ] console pid=1: [SUP ] registered service=1"),
    MarkerStep::Ordered("[IPC ] console pid=1: [SUP ] service=1 state=2 pid=201 gen=1"),
    // The image's six lines: started, registered, then states 0, 1, 2 and 2 (pinned by the
    // supervisor's `m4_3_image_sequence_emits_its_lane_lines`).
    MarkerStep::Line {
        prefix: "[M4.3] kernel evidence supervisor",
        fields: &[("pid=", "1"), ("console-messages=", "6")],
    },
    MarkerStep::Ordered("[M4.3] PASS"),
];
const M5_STORAGE_ACCEPTANCE_MARKERS: [&str; 16] = [
    "[SVC ] declared service=20736",
    "[BLK ] authority granted pid=",
    "[STOR] service started pid=",
    "[BLK ] request op=geometry id=1",
    "[BLK ] virtio-block ready blocks=",
    "[BLK ] completion id=1 status=ok",
    "[STOR] format generation=0",
    "[STOR] write object=1 bytes=8",
    "[STOR] write object=2 bytes=11",
    "[STOR] commit generation=1",
    "[BLK ] unauthorized denied pid=",
    "[BLK ] stale handle denied pid=",
    "[STOR] mounted generation=1",
    "[STOR] commit generation=2",
    "[STOR] malformed media rejected",
    "[M5.7] PASS",
];
const M6_OBJECT_ACCEPTANCE_MARKERS: [&str; 12] = [
    "[CAP ] object grant holder=",
    "[CAP ] object allowed holder=",
    "[CAP ] object queue reclaimed holder=",
    "[CAP ] deny holder=",
    "reason=missing-right",
    "[CAP ] deny holder=",
    "reason=no-authority",
    "[M6.3] object poll returned data before its deadline remaining_ns=",
    "[M6.3] storage service stopped for the poll deadline check",
    "[M6.3] object poll with a passed deadline did not block elapsed_ns=",
    "[M6.3] object poll deadline honored request=",
    "[M6.3] PASS",
];
const M7_NET_SERVICE_ACCEPTANCE_MARKERS: [&str; 12] = [
    "[NET ] service started pid=",
    "[NET ] session open id=",
    "[NET ] echo ok len=",
    "[NET ] holder exit reclaimed sessions=",
    "[NET ] denied pid=",
    "reason=no-authority",
    "[NET ] service restarted pid=",
    "[NET ] inflight failed count=1",
    "[NET ] stale-session denied generation=",
    "[NET ] capacity baseline ok",
    "[NET ] capacity loop left no request wakes pending",
    "[M7.3] PASS",
];
const M7_NETWORK_ACCEPTANCE_MARKERS: [&str; 20] = [
    "[NET ] raw backend=virtio mac=",
    "[NET ] service started pid=",
    "[AUD ] net op=resolve actor=",
    "outcome=allow resource=20992 generation=",
    "[AUD ] net op=connect actor=",
    "outcome=allow resource=20992 generation=",
    "[NET ] session open id=",
    "[NET ] tls reuse ok pid=",
    "[NET ] converged dns+tls ok len=",
    "[NET ] holder exit reclaimed sessions=",
    "[NET ] denied pid=",
    "[AUD ] net op=connect actor=",
    "outcome=deny resource=20992 generation=",
    "reason=no-authority",
    "[NET ] service restarted pid=",
    "[NET ] inflight failed count=1",
    "[NET ] stale-session denied generation=",
    "[NET ] capacity baseline ok",
    "[NET ] capacity loop left no request wakes pending",
    "[M7.8] PASS",
];
/// #221: the network service on a vCPU without RDSEED/RDRAND. It exits before it takes the
/// NIC, so the fixture must see no frame at all.
const M7_NETWORK_NO_ENTROPY_MARKERS: [&str; 2] = [
    "[NET ] service started pid=",
    "[NET ] FAIL no hardware entropy: no RDSEED or RDRAND; network service failed closed and did not start",
];
const M6_DELEGATION_ACCEPTANCE_MARKERS: [&str; 11] = [
    "[CAP ] delegate denied from=",
    "reason=rights-widening",
    "[CAP ] delegate from=",
    "rights=read",
    "depth=1",
    "[CAP ] delegate denied from=1 to=1",
    "reason=quota",
    "[CAP ] delegate denied from=",
    "reason=missing-right",
    "[M6.5] quota holder=1 held=16 quota=16 table_slots=128 ",
    "[M6.5] PASS",
];
/// `kernel/src/selftest/m6_audit.rs`: the auditor (pid 1) is granted the reader (seq 1),
/// is denied once (seq 2) and polls 5 times (one record, seq 3, echoed again with each
/// merged use). Then the intruder (pid 2) makes 300 identical denials, more than the ring
/// holds, which the ring summarises (#504) into one record, seq 4, echoed again with each
/// one it counts, to `count=300`: nothing is lost and the intruder holds one record. The
/// auditor's late read merges into seq 3 (count=6) and must get its three records and the
/// flood's back intact; the `reader` lines are what the CPL3 reader received.
const M6_AUDIT_ACCEPTANCE_MARKERS: [&str; 14] = [
    "[AUD ] seq=1 kind=grant ",
    "outcome=allowed",
    "[AUD ] seq=2 kind=authorize actor=1 ",
    "[AUD ] seq=3 kind=authorize actor=1 ",
    " count=5 ",
    "[AUD ] seq=4 kind=authorize actor=2 ",
    " count=300 summary=repeats",
    "[AUD ] seq=3 kind=authorize actor=1 ",
    " count=6 ",
    "[M6.7] reader kept grant=1 denial=2 merged=3 count=6",
    "[M6.7] reader told flood seq=4 actor=2 count=300 repeats=1 records=4",
    "[M6.7] summary holder=2 held=1 budget=",
    " denials=300 next=5 dropped=0",
    "[M6.7] PASS",
];
/// Workload progress=1 is logged before any fixture is spawned. The owner revokes
/// only after its own probe and both reader probes, and its report logs the stale
/// denial. The unrelated fixture's denied revoke races that whole chain, so it is
/// only required before `[M6.6] PASS`, which waits for the unrelated report.
const M6_REVOCATION_ACCEPTANCE_SPEC: &[MarkerStep] = &[
    MarkerStep::Ordered("[TEST] unrelated workload progress="),
    MarkerStep::Ordered("[CAP ] probe allowed holder="),
    MarkerStep::Ordered("[CAP ] revoke branch="),
    MarkerStep::Ordered("[CAP ] stale denied holder="),
    MarkerStep::UnorderedGroupAnywhere(&["[CAP ] revoke denied actor="]),
    MarkerStep::Ordered("[M6.6] PASS"),
];
const M7_NET_CAPS_ACCEPTANCE_MARKERS: [&str; 11] = [
    "[CAP ] net grant holder=1 rights=delegate|net_resolve|net_connect|net_send|net_receive generation=0",
    "[CAP ] net allow op=connect holder=1",
    "[NET ] denied pid=2 reason=no-authority",
    "[NET ] denied pid=2 reason=missing-right",
    "[NET ] denied pid=1 reason=revoked",
    "[NET ] stale-session denied generation=0",
    "[CAP ] net grant holder=1 rights=delegate|net_resolve|net_connect|net_send|net_receive generation=1",
    "[AUD ] net op=resolve actor=1 outcome=allow resource=20992 generation=1",
    "[CAP ] net allow op=resolve holder=1",
    "[CAP ] net released holder=1 count=2",
    "[M7.7] PASS",
];
/// One marker per #200 acceptance item proven in QEMU through syscalls 17/20.
const M10_PORT_ACCEPTANCE_MARKERS: [&str; 23] = [
    "[TIME] timer initialized",
    "[M10.port] registration limits enforced",
    "[M10.port] port registered class=graphics",
    "[M10.port] two clients connected",
    "[M10.port] envelope stamped",
    "[M10.port] forged fields ignored",
    "[M10.port] events isolated",
    "[M10.port] connect denied",
    "[M10.port] serve denied",
    "[M10.port] engine refused outstanding=2 request-queue=1 transfers=0 event-queue=1",
    "[M10.port] capacity limits enforced",
    "[M10.port] transfer attested",
    "[M10.port] transfer denied",
    "[M10.port] transfer rollback exact",
    "[M10.port] work-set race woken",
    "[M10.port] deadlines expired",
    "[M10.port] kernel client ok",
    "[M10.port] client exit reclaimed",
    "[M10.port] server exit ServerGone waiters=0",
    "[M10.port] stale connection refused",
    "[M10.port] teardown order ok",
    "[M10.port] baseline restored",
    "[M10.port] PASS",
];
/// #306 native memory through syscall 23: budget, refusal past it, partial unmap, read-only
/// fault, and the teardown of a process that still holds its whole budget.
const M10_NATIVE_MEMORY_ACCEPTANCE_MARKERS: [&str; 5] = [
    "[M10.mem] fixture spawned pid=1 budget=48",
    "[M10.mem] at budget used=48 budget=48",
    "[M10.mem] read-only write faulted pid=1",
    "[M10.mem] baseline restored",
    "[M10.mem] PASS",
];
const M6_CAPABILITIES_ACCEPTANCE_MARKERS: [&str; 31] = [
    "[STOR] object-service started pid=",
    "[CAP ] object grant holder=3 object=7",
    "[TEST] unrelated workload progress=1",
    "[CAP ] process-control denied holder=6 target=? op=terminate reason=invalid-handle",
    "[CAP ] object allowed holder=3 object=7 op=write",
    "[CAP ] deny holder=5 object=7 op=read reason=no-authority",
    "[CAP ] object allowed holder=3 object=7 op=read",
    "[CAP ] delegate from=3 to=4",
    "rights=read",
    "depth=1",
    "[CAP ] object allowed holder=4 object=7 op=read",
    "[CAP ] deny holder=4 object=7 op=write reason=missing-right",
    "[CAP ] process-control allowed holder=7 target=2 op=observe",
    "[CAP ] process-control denied holder=7 target=2 op=terminate reason=missing-right",
    "[CAP ] process-control allowed holder=7 target=2 op=terminate",
    "[PROC] teardown pid=",
    "[CAP ] process-control denied holder=7 target=? op=observe reason=stale",
    "[TEST] unrelated workload progress=3",
    "[CAP ] revoke branch=",
    "[CAP ] stale denied holder=4 reason=revoked",
    "[CAP ] object allowed holder=3 object=7 op=read",
    "[AUD ] seq=",
    "actor=8 class=audit",
    "outcome=allowed",
    "[AUD ] seq=",
    "actor=9 class=audit",
    "outcome=invalid-handle",
    "[AUD ] seq=",
    "actor=9 class=audit",
    "outcome=wrong-holder",
    "[M6.8] PASS",
];
const M6_PROCESS_CONTROL_ACCEPTANCE_MARKERS: [&str; 11] = [
    "[CAP ] process-control grant holder=",
    "[CAP ] process-control allowed holder=",
    "op=observe",
    "[CAP ] process-control denied holder=",
    "reason=missing-right",
    "[CAP ] process-control allowed holder=",
    "op=terminate",
    "[PROC] teardown pid=",
    "[CAP ] process-control denied holder=",
    "reason=stale",
    "[M6.4] PASS",
];
const M6_FIXTURE_SMOKE_ACCEPTANCE_MARKERS: [&str; 7] = [
    "[M6.F] fixture spawned pid=",
    "[M6.F] fixture spawned pid=",
    "[M6.F] fixture spawned pid=",
    "[M6.F] report pid=",
    "[M6.F] report pid=",
    "[PROC] fault pid=",
    "[M6.F] PASS",
];
// M8.2 (#92): fixture image constructed, entered (first syscall observed from
// the Linux pid), torn down with frames/registry reclaimed, native progress.
const M8_LINUX_IMAGE_ACCEPTANCE_MARKERS: [&str; 6] = [
    "[M8.2] native sibling pid=",
    "[M8.2] linux launched pid=",
    "[TIME] timer initialized",
    "[M8.2] linux entry observed pid=",
    "[M8.2] linux torn down pid=",
    "[M8.2] PASS",
];
const M5_BLOCK_ACCEPTANCE_MARKERS: [&str; 11] = [
    "[BLK ] irq vector=",
    "[VIRT] block device found",
    "[BLK ] virtio-block ready blocks=",
    "[BLK ] write lba=",
    "[BLK ] flush complete",
    "[BLK ] read lba=",
    "[BLK ] completion interrupts=",
    "[BLK ] device reset complete resets=1",
    "[BLK ] fault dropped-completion timed out; resets=1",
    "[BLK ] after reset write+flush+read lba=",
    "[M5.2] PASS",
];
const M10_VMOD_MSIX_MARKERS: [&str; 14] = [
    "[VIRTIO] modern ",
    "[VIRTIO] modern id=2 slot=0 irq=msix vector=",
    "[VMOD] caps common=bar",
    "[VMOD] features accepted=0x100000000",
    "[VMOD] config capacity=2048 gen_attempts=",
    "[VMOD] queue0 size=16 irq=msix",
    "[VMOD] read ok irq_count=",
    "[VMOD] timeout -> reset-required",
    "[VMOD] reset ok generation=2 stale-token-rejected",
    "[VIRTIO] modern id=2 slot=0 irq=msix vector=",
    "[VMOD] release ok rediscover ok generation=3",
    "[VIRTIO] modern id=16 slot=1 irq=msix vector=",
    "[VMOD] gpu controlq ok size=16 cursorq size=8 scanouts=1",
    "[VMOD] PASS mode=msix",
];
const M10_VMOD_INTX_MARKERS: [&str; 12] = [
    "[VIRTIO] modern ",
    "[VIRTIO] modern id=2 slot=0 irq=intx vector=",
    "[VMOD] caps common=bar",
    "[VMOD] features accepted=0x100000000",
    "[VMOD] config capacity=2048 gen_attempts=",
    "[VMOD] queue0 size=16 irq=intx",
    "[VMOD] read ok irq_count=",
    "[VMOD] timeout -> reset-required",
    "[VMOD] reset ok generation=2 stale-token-rejected",
    "[VMOD] release ok rediscover ok generation=3",
    "[VMOD] gpu absent",
    "[VMOD] PASS mode=intx",
];
const M10_FRAMEBUFFER_ACCEPTANCE_MARKERS: [&str; 9] = [
    "[GOP ] set-mode 1280x800 fmt=bgrx stride=5120",
    "[FB  ] aperture mapped pages=1000 cache=uc",
    "[DISP] backend=gop output=0 epoch=1",
    "[FB  ] present seq=1 rects=1",
    "[FB  ] present seq=2 rects=3",
    "[FB  ] idle skipped submits=2",
    "[FB  ] readback crc32=",
    "[FB  ] status idle seq=2",
    "[M10.2] PASS",
];
const M7_TLS_ACCEPTANCE_MARKERS: [&str; 6] = [
    "[TCP ] connected peer=10.77.0.1:4001",
    "[TCP ] echo ok len=",
    "[TLS ] authenticated peer=m7.fixture.test",
    "[TLS ] app bytes ok len=",
    "[TLS ] closed",
    "[M7.6] PASS",
];
const M7_TLS_FAIL_CLOSED_MARKERS: [&str; 2] = [
    "[TLS ] peer identity rejected name=m7.fixture.test",
    "[M7.6] FAIL-CLOSED OK",
];
const M7_DNS_ACCEPTANCE_MARKERS: [&str; 5] = [
    "[DNS ] virtio ready mac=",
    "[DNS ] resolved name=m7.fixture.test addr=10.77.0.1 ttl=300",
    "[DNS ] cache hit name=m7.fixture.test",
    "[DNS ] nxdomain name=nope.fixture.test",
    "[M7.5] PASS",
];
const M7_NET_DEVICE_ACCEPTANCE_MARKERS: [&str; 11] = [
    "[NET ] virtio ready mac=",
    "[NET ] tx ok len=",
    "[NET ] rx ok len=",
    "from=52:54:00:ab:cd:ef",
    "[NET ] reject oversized",
    "[NET ] poisoned reason=",
    "[NET ] reset ok",
    "[NET ] tx ok len=",
    "[NET ] rx ok len=",
    "from=52:54:00:ab:cd:ef",
    "[M7.2] PASS",
];
const M5_PERSISTENCE_WRITE_MARKERS: [&str; 7] = [
    "[BLK ] virtio-block ready blocks=",
    "[BLK ] flush complete",
    "[STOR] mounted generation=fresh",
    "[STOR] write object=alpha id=1 bytes=",
    "[STOR] write object=beta id=2 bytes=",
    "[STOR] commit generation=1",
    "[TEST] persistence phase=write PASS",
];
/// First object-churn boot (#224 stage F): three commits on a blank disk leave 25 objects.
/// The kernel prints these only after checking the service's report against the script.
const M5_OBJECT_CHURN_WRITE_MARKERS: [&str; 4] = [
    "[BLK ] virtio-block ready blocks=",
    "[STOR] churn created=20 deleted=10 recreated=5 added=10 generation=3 live=25 limit=",
    "[STOR] churn absent=5 recreated-epochs=newer",
    "[TEST] object churn phase=write PASS",
];
/// Second object-churn boot: the 25 objects survived the reboot; deleting them all leaves none.
const M5_OBJECT_CHURN_READ_MARKERS: [&str; 5] = [
    "[BLK ] virtio-block ready blocks=",
    "[STOR] churn recovered generation=3 live=25 fingerprint=",
    "[STOR] churn absent=5 recreated-epochs=newer",
    "[STOR] churn deleted all generation=4 live=0",
    "[TEST] object churn phase=read PASS",
];
const M5_PERSISTENCE_READ_MARKERS: [&str; 9] = [
    "[BLK ] flush complete",
    "[STOR] recovered generation=1",
    "[STOR] read object=alpha id=1 bytes=",
    "[STOR] read object=beta id=2 bytes=",
    "[STOR] write object=alpha id=1 bytes=",
    "[STOR] commit generation=2",
    "[STOR] recovered generation=2",
    "[STOR] read object=beta id=2 bytes=",
    "[TEST] persistence phase=read PASS",
];
/// The service's own report, read by the kernel at the injected stop: it mounted
/// generation 2, read both objects back as generation 2 wrote them, and was committing
/// alpha's 700-byte third version.
const M5_PRE_CRASH_REPORT: [MarkerStep; 4] = [
    MarkerStep::Line {
        prefix: "[STOR] recovered generation=",
        fields: &[("generation=", "2")],
    },
    MarkerStep::Line {
        prefix: "[STOR] read object=alpha id=1 ",
        fields: &[
            ("bytes=", "900"),
            ("checksum=", "00007788"),
            ("match=", "yes"),
        ],
    },
    MarkerStep::Line {
        prefix: "[STOR] read object=beta id=2 ",
        fields: M5_BETA_V1_READ_FIELDS,
    },
    MarkerStep::Line {
        prefix: "[STOR] write object=alpha id=1 ",
        fields: &[("bytes=", "700"), ("checksum=", "00008b74")],
    },
];
/// The generation-3 commit flushes its payload and object table before the superblock
/// write (#224); a boot stopped at write 4 must have logged that flush after arming.
const M5_PAYLOAD_FLUSH: MarkerStep = MarkerStep::Ordered("[BLK ] flush complete");
const M5_CRASH_ARM_EARLY_SPEC: &[MarkerStep] = &[
    MarkerStep::Line {
        prefix: "[CRSH] armed trigger=",
        fields: &[("after-write=", "1")],
    },
    M5_PRE_CRASH_REPORT[0],
    M5_PRE_CRASH_REPORT[1],
    M5_PRE_CRASH_REPORT[2],
    M5_PRE_CRASH_REPORT[3],
    MarkerStep::Line {
        prefix: "[CRSH] inject after-write=",
        fields: &[("after-write=", "1")],
    },
];
/// Superblock slots are LBA 0 and 1; generation 3 goes to slot 1, so the fourth write
/// (after alpha's payload, beta's payload and the object table) landing there is what
/// makes `new-commit` the required late recovery outcome.
const M5_CRASH_ARM_LATE_SPEC: &[MarkerStep] = &[
    MarkerStep::Line {
        prefix: "[CRSH] armed trigger=",
        fields: &[("after-write=", "4")],
    },
    M5_PAYLOAD_FLUSH,
    M5_PRE_CRASH_REPORT[0],
    M5_PRE_CRASH_REPORT[1],
    M5_PRE_CRASH_REPORT[2],
    M5_PRE_CRASH_REPORT[3],
    MarkerStep::Line {
        prefix: "[CRSH] inject after-write=",
        fields: &[("after-write=", "4"), ("lba=", "1")],
    },
];
/// The late crash arm with the superblock write torn by the kernel: the device gets the
/// first `SUPERBLOCK_TEAR_OFFSET` bytes of generation 3's superblock and slot 1's old
/// bytes after them. The host then checks the disk itself (`m5_torn`).
const M5_CRASH_TORN_SUPERBLOCK_SPEC: &[MarkerStep] = &[
    MarkerStep::Line {
        prefix: "[CRSH] armed trigger=",
        fields: &[("after-write=", "4"), ("tear=", "superblock-suffix")],
    },
    M5_PAYLOAD_FLUSH,
    M5_PRE_CRASH_REPORT[0],
    M5_PRE_CRASH_REPORT[1],
    M5_PRE_CRASH_REPORT[2],
    M5_PRE_CRASH_REPORT[3],
    MarkerStep::Line {
        prefix: "[CRSH] torn superblock write=",
        fields: &[
            ("write=", "4"),
            ("lba=", "1"),
            ("new-bytes=", "56"),
            ("stale-bytes=", "456"),
        ],
    },
    MarkerStep::Line {
        prefix: "[CRSH] inject after-write=",
        fields: &[("after-write=", "4"), ("lba=", "1")],
    },
];
/// The late crash arm with alpha's two-block payload write torn to its first block;
/// beta's payload, the object table and the superblock then complete before the stop.
const M5_CRASH_TORN_PAYLOAD_SPEC: &[MarkerStep] = &[
    MarkerStep::Line {
        prefix: "[CRSH] armed trigger=",
        fields: &[("after-write=", "4"), ("tear=", "payload-prefix")],
    },
    MarkerStep::Line {
        prefix: "[CRSH] torn payload write=",
        fields: &[("write=", "1"), ("blocks-written=", "1"), ("of=", "2")],
    },
    M5_PAYLOAD_FLUSH,
    M5_PRE_CRASH_REPORT[0],
    M5_PRE_CRASH_REPORT[1],
    M5_PRE_CRASH_REPORT[2],
    M5_PRE_CRASH_REPORT[3],
    MarkerStep::Line {
        prefix: "[CRSH] inject after-write=",
        fields: &[("after-write=", "4"), ("lba=", "1")],
    },
];
/// Read-back evidence for `beta`, which no crash phase rewrites.
const M5_BETA_V1_READ_FIELDS: &[(&str, &str)] = &[
    ("bytes=", "11"),
    ("checksum=", "00000444"),
    ("match=", "yes"),
];
/// After a crash on the first write of the generation-3 commit (alpha's data) the
/// superblock still names generation 2, so recovery must find the previous commit.
const M5_CRASH_RECOVERY_EARLY_SPEC: &[MarkerStep] = &[
    MarkerStep::Ordered("[BLK ] virtio-block ready blocks="),
    MarkerStep::Line {
        prefix: "[STOR] recovered generation=",
        fields: &[("generation=", "2")],
    },
    MarkerStep::Line {
        prefix: "[STOR] read object=alpha id=1 ",
        fields: &[
            ("bytes=", "900"),
            ("checksum=", "00007788"),
            ("match=", "yes"),
        ],
    },
    MarkerStep::Line {
        prefix: "[STOR] read object=beta id=2 ",
        fields: M5_BETA_V1_READ_FIELDS,
    },
    MarkerStep::Line {
        prefix: "[CRSH] recovery outcome=",
        fields: &[("outcome=", "previous-commit")],
    },
    MarkerStep::Ordered("[TEST] crash recovery PASS"),
];
/// The fourth write of the generation-3 commit is its superblock (alpha data, beta data,
/// object table, flush, superblock, flush). The device completed it before the crash, so recovery must
/// mount the new commit even though the final flush never ran.
const M5_CRASH_RECOVERY_LATE_SPEC: &[MarkerStep] = &[
    MarkerStep::Ordered("[BLK ] virtio-block ready blocks="),
    MarkerStep::Line {
        prefix: "[STOR] recovered generation=",
        fields: &[("generation=", "3")],
    },
    MarkerStep::Line {
        prefix: "[STOR] read object=alpha id=1 ",
        fields: &[
            ("bytes=", "700"),
            ("checksum=", "00008b74"),
            ("match=", "yes"),
        ],
    },
    MarkerStep::Line {
        prefix: "[STOR] read object=beta id=2 ",
        fields: M5_BETA_V1_READ_FIELDS,
    },
    MarkerStep::Line {
        prefix: "[CRSH] recovery outcome=",
        fields: &[("outcome=", "new-commit")],
    },
    MarkerStep::Ordered("[TEST] crash recovery PASS"),
];
/// Merged M3.2 + M3.4 markers in the order the `m3-address-space-self-test`
/// boot actually emits them, so the aggregate gate proves isolation and
/// fault/lifecycle behaviour from a single boot.
const M3_ADDRESS_SPACE_LIFECYCLE_ACCEPTANCE_MARKERS: [&str; 13] = [
    "[PROC] created pid=1 tid=1",
    "[MM  ] process address space created pid=1",
    "[PROC] created pid=2 tid=2",
    "[MM  ] process address space created pid=2",
    "[MM  ] address-space switch OK",
    "[SEC ] kernel-memory read denied",
    "[PROC] fault pid=1",
    "[PROC] pid=1 exited status=1",
    "[SEC ] cross-process read denied",
    "[PROC] pid=2 exited status=0",
    "[MM  ] address-space teardown OK",
    "[M3.2] PASS",
    "[M3.4] PASS",
];
/// Ordered constituent boots of the M3 milestone gate (`cargo xtask test-m3`).
/// Order is data, not prose: the aggregate runs these top to bottom and aborts
/// on the first failure.
type M3MilestoneStep = (&'static str, fn() -> Result<(), XtaskError>);
const M3_MILESTONE_STEPS: [M3MilestoneStep; 5] = [
    ("test-m3-entry", run_m3_entry_acceptance),
    ("test-m3-syscall", run_m3_syscall_acceptance),
    (
        "test-m3-address-space+lifecycle",
        run_m3_address_space_lifecycle_acceptance,
    ),
    ("test-m3-ipc", run_m3_ipc_acceptance),
    ("test-m3-resources", run_m3_resources_acceptance),
];
type M5MilestoneStep = (&'static str, fn() -> Result<(), XtaskError>);
const M5_MILESTONE_STEPS: [M5MilestoneStep; 6] = [
    ("test-m5-disk-harness", run_m5_disk_harness_default),
    ("test-m5-block", run_m5_block_acceptance),
    ("test-m5-storage", run_m5_storage_acceptance),
    ("test-m5-crash-matrix", run_m5_crash_matrix),
    ("test-m5-persistence", run_m5_persistence_acceptance_default),
    (
        "test-m5-crash-recovery",
        run_m5_crash_recovery_acceptance_default,
    ),
];
type M4MilestoneStep = (&'static str, fn() -> Result<(), XtaskError>);
const M4_MILESTONE_STEPS: [M4MilestoneStep; 5] = [
    (
        "test-m4-service-lifecycle",
        run_m4_service_lifecycle_acceptance,
    ),
    ("test-m4-supervisor", run_m4_supervisor_acceptance),
    ("test-m4-crash-service", run_m4_crash_service_acceptance),
    ("test-m4-recovery", run_m4_recovery_acceptance),
    ("test-m4-restart-policy", run_m4_restart_policy_acceptance),
];
type M6MilestoneStep = (&'static str, fn() -> Result<(), XtaskError>);
const M6_MILESTONE_STEPS: [M6MilestoneStep; 9] = [
    (
        "clean-slate-capability (host)",
        run_m6_capability_crate_host_tests,
    ),
    (
        "clean-slate-kernel capability (host)",
        run_m6_kernel_capability_host_tests,
    ),
    ("test-m6-fixture-smoke", run_m6_fixture_smoke_acceptance),
    ("test-m6-object", run_m6_object_acceptance),
    ("test-m6-process-control", run_m6_process_control_acceptance),
    ("test-m6-delegation", run_m6_delegation_acceptance),
    ("test-m6-revocation", run_m6_revocation_acceptance),
    ("test-m6-audit", run_m6_audit_acceptance),
    ("test-m6-capabilities", run_m6_capabilities_acceptance),
];
type M7MilestoneStep = (&'static str, fn() -> Result<(), XtaskError>);
const M7_MILESTONE_STEPS: [M7MilestoneStep; 6] = [
    ("test-m7-net-device", run_m7_net_device_acceptance),
    ("test-m7-net-service", run_m7_net_service_acceptance),
    ("test-m7-network", run_m7_network_acceptance),
    ("test-m7-net-caps", run_m7_net_caps_acceptance),
    ("test-m7-dns", run_m7_dns_acceptance),
    ("test-m7-tls", run_m7_tls_acceptance),
];
type M8MilestoneStep = (&'static str, fn() -> Result<(), XtaskError>);
/// Authoritative M8 gate (#98): fixture verify + host crate/loader tests, the
/// loader and dispatch QEMU constituents, then `test-m8-linux-hello`
/// (self-test + production boots).
const M8_MILESTONE_STEPS: [M8MilestoneStep; 7] = [
    ("verify-m8-fixture", run_m8_verify_fixture_step),
    ("clean-slate-elf (host)", run_m8_elf_host_tests),
    ("clean-slate-linux-abi (host)", run_m8_linux_abi_host_tests),
    ("linux-image loader (host)", run_m8_linux_loader_host_tests),
    ("test-m8-linux-image", run_m8_linux_image_acceptance),
    ("test-m8-linux-dispatch", run_m8_linux_dispatch_acceptance),
    ("test-m8-linux-hello", run_m8_linux_hello_acceptance),
];
type M9MilestoneStep = (&'static str, fn() -> Result<(), XtaskError>);
/// Authoritative M9 gate (#108): pinned fixture verification, host ABI/ELF/rootfs/kernel
/// personality tests, every M9 production-path QEMU constituent, then the #107
/// convergence boot (`test-m9-userspace`) with its host serial validator. Each step has
/// a finite timeout; `[M9  ] PASS` is printed only after all of them succeed.
const M9_MILESTONE_STEPS: [M9MilestoneStep; 18] = [
    ("verify-m9-fixture", run_m9_verify_fixture_step),
    ("clean-slate-linux-abi (host)", run_m8_linux_abi_host_tests),
    ("clean-slate-elf (host)", run_m8_elf_host_tests),
    ("clean-slate-rootfs (host)", run_m9_rootfs_host_tests),
    ("kernel linux personality (host)", run_m9_kernel_host_tests),
    (
        "test-m9-syscall-fail-closed",
        run_m9_syscall_fail_closed_acceptance,
    ),
    ("test-m9-low-va", run_m9_low_va_acceptance),
    ("test-m9-linux-exec", run_m9_linux_exec_acceptance),
    ("test-m9-fd-core", run_m9_fd_core_acceptance),
    ("test-m9-block-wake", run_m9_block_wake_acceptance),
    ("test-m9-stack-guard", run_m9_stack_guard_acceptance),
    ("test-m9-linux-runtime", run_m9_linux_runtime_acceptance),
    ("test-m9-linux-proc", run_m9_linux_proc_acceptance),
    ("test-m9-rootfs", run_m9_rootfs_acceptance),
    ("test-m9-linux-fs", run_m9_linux_fs_acceptance),
    ("test-m9-linux-socket", run_m9_linux_socket_acceptance),
    ("test-m9-linux-trace", run_m9_linux_trace_acceptance),
    ("test-m9-userspace", run_m9_userspace_acceptance),
];

/// Authoritative M10 gate (#119): the graphics contract and every M10 constituent (substrate
/// boots, display backends, input, compositor and app host suites), then the #118 desktop lane
/// on both display backends and the system image's desktop (#218 S6e). `[M10 ] PASS` is printed
/// only after all of them succeed.
const M10_MILESTONE_STEPS: [M9MilestoneStep; 21] = [
    ("test-m10-contract", run_m10_contract_acceptance),
    ("clean-slate-ui (host)", run_m10_ui_host_tests),
    ("test-m10-nxe", run_m10_nxe_acceptance),
    ("test-m10-shared-buffer", run_m10_shared_buffer_acceptance),
    ("test-m10-port", run_m10_port_acceptance),
    ("test-m10-native-memory", run_m10_native_memory_acceptance),
    ("test-m10-clock", m10_clock::run),
    ("test-m10-power", m10_power::run),
    ("test-m10-storage", m10_storage::run),
    ("test-m10-net", m10_net::run),
    ("test-m10-net-listen", m10_net::listen::run),
    ("test-m10-spawn", m10_spawn::run),
    ("test-qmp-smoke", run_qmp_smoke_acceptance),
    ("test-m10-virtio-modern", run_m10_virtio_modern_acceptance),
    ("test-m10-framebuffer", run_m10_framebuffer_acceptance),
    ("test-m10-virtio-gpu", m10_virtio_gpu::run_acceptance),
    ("test-m10-input-smoke", run_m10_input_smoke_acceptance),
    ("test-m10-compositor", run_m10_compositor_acceptance),
    ("test-m10-app", run_m10_app_acceptance),
    ("test-m10-desktop", m10_desktop_lane::run),
    ("test-system-desktop", system_desktop_lane::run),
];

/// The network every image xtask builds is launched with, unless `CLEAN_SLATE_NET_STATIC` is
/// already set (set it empty for an unconfigured network) or `CLEAN_SLATE_NET_DHCP` asks for
/// a DHCP lease instead. The QEMU lanes and `cargo xtask run
/// --net` put the guest on the hermetic M7 lab network (`network::fixture`), so the default
/// image's network service gets that network at launch (#221 stage D). This is an address, not
/// trust: only the M7 test kernels trust the test CA.
const XTASK_LAB_NETWORK: &str =
    "10.77.0.2/24,gw=10.77.0.1,gw_mac=52:54:00:ab:cd:ef,dns=10.77.0.1:53,tls_name=m7.fixture.test";

fn main() -> ExitCode {
    if env::var_os("CLEAN_SLATE_NET_STATIC").is_none()
        && env::var_os("CLEAN_SLATE_NET_DHCP").is_none()
    {
        env::set_var("CLEAN_SLATE_NET_STATIC", XTASK_LAB_NETWORK);
    }
    if let Some(rustflags) = env::var_os("RUSTFLAGS") {
        env::set_var(
            "RUSTFLAGS",
            with_soft_crypto_cfgs(&rustflags.to_string_lossy()),
        );
    }
    match run(env::args_os()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::from(1)
        }
    }
}

/// The `--cfg` flags `.cargo/config.toml` gives the bare-metal targets so TLS uses the
/// software `aes` (#650) and `polyval` (#658) backends and the SlateFS crypto (#536) the
/// software chacha20/poly1305 backends. A `RUSTFLAGS` variable replaces the config's lists, so
/// every cargo run xtask starts gets them added to it.
const SOFT_CRYPTO_CFGS: [&str; 4] = [
    "aes_force_soft",
    "chacha20_force_soft",
    "poly1305_force_soft",
    "polyval_force_soft",
];

fn with_soft_crypto_cfgs(rustflags: &str) -> String {
    let words: Vec<&str> = rustflags.split_whitespace().collect();
    let mut out = rustflags.trim().to_owned();
    for cfg in SOFT_CRYPTO_CFGS {
        if !words.windows(2).any(|pair| pair == ["--cfg", cfg]) {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str("--cfg ");
            out.push_str(cfg);
        }
    }
    out
}

fn run(args: impl IntoIterator<Item = OsString>) -> Result<(), XtaskError> {
    let mut args = args.into_iter();
    let _exe = args.next();
    let command = parse_command(args.next().as_deref());
    let trailing_args: Vec<OsString> = args.collect();

    match command {
        ParsedCommand::Run => system_boot::run(&trailing_args, false, false),
        ParsedCommand::TestM1 => run_m1_acceptance(),
        ParsedCommand::TestM9LowVa => run_m9_low_va_acceptance(),
        ParsedCommand::TestM9LinuxExec => run_m9_linux_exec_acceptance(),
        ParsedCommand::TestM9LinuxRuntime => run_m9_linux_runtime_acceptance(),
        ParsedCommand::TestM9LinuxProc => run_m9_linux_proc_acceptance(),
        ParsedCommand::TestM9Rootfs => run_m9_rootfs_acceptance(),
        ParsedCommand::TestM9LinuxFs => run_m9_linux_fs_acceptance(),
        ParsedCommand::TestM9Userspace => run_m9_userspace_acceptance(),
        ParsedCommand::TestM9 => run_m9_acceptance(),
        ParsedCommand::TestM2 => run_m2_acceptance(),
        ParsedCommand::TestM3 => run_m3_acceptance(),
        ParsedCommand::TestM3AddressSpace => run_m3_address_space_acceptance(),
        ParsedCommand::TestM3Entry => run_m3_entry_acceptance(),
        ParsedCommand::TestM3Syscall => run_m3_syscall_acceptance(),
        ParsedCommand::TestM8LinuxDispatch => run_m8_linux_dispatch_acceptance(),
        ParsedCommand::TestM9SyscallFailClosed => run_m9_syscall_fail_closed_acceptance(),
        ParsedCommand::TestM9BlockWake => run_m9_block_wake_acceptance(),
        ParsedCommand::TestM9StackGuard => run_m9_stack_guard_acceptance(),
        ParsedCommand::TestM9FdCore => run_m9_fd_core_acceptance(),
        ParsedCommand::TestM9LinuxTrace => run_m9_linux_trace_acceptance(),
        ParsedCommand::TestM9LinuxSocket => run_m9_linux_socket_acceptance(),
        ParsedCommand::TestM8LinuxHello => run_m8_linux_hello_acceptance(),
        ParsedCommand::TestM8 => run_m8_acceptance(),
        ParsedCommand::TestM3Lifecycle => run_m3_lifecycle_acceptance(),
        ParsedCommand::TestM3Ipc => run_m3_ipc_acceptance(),
        ParsedCommand::TestM3Resources => run_m3_resources_acceptance(),
        ParsedCommand::TestM4CrashService => run_m4_crash_service_acceptance(),
        ParsedCommand::TestM4ServiceLifecycle => run_m4_service_lifecycle_acceptance(),
        ParsedCommand::TestM4Supervisor => run_m4_supervisor_acceptance(),
        ParsedCommand::TestM4RestartPolicy => run_m4_restart_policy_acceptance(),
        ParsedCommand::TestM4 => run_m4_acceptance(),
        ParsedCommand::TestM4Recovery => run_m4_recovery_acceptance(),
        ParsedCommand::TestM5 => run_m5_acceptance(),
        ParsedCommand::TestM5Block => run_m5_block_acceptance(),
        ParsedCommand::TestM7NetDevice => run_m7_net_device_acceptance(),
        ParsedCommand::TestM7Tls => run_m7_tls_acceptance(),
        ParsedCommand::GenM7FixtureCerts => {
            m7_certs::generate_m7_fixture_certs().map_err(XtaskError::InvalidCommand)?;
            Ok(())
        }
        ParsedCommand::GenRasterFont => run_gen_raster_font(&trailing_args),
        ParsedCommand::Package => package::run(&trailing_args),
        ParsedCommand::VerifyM8Fixture => run_m8_verify_fixture_verbose(),
        ParsedCommand::VerifyM9Fixture => run_m9_verify_fixture_verbose(),
        ParsedCommand::TestM7Dns => run_m7_dns_acceptance(),
        ParsedCommand::TestM5Storage => run_m5_storage_acceptance(),
        ParsedCommand::TestM5CrashMatrix => run_m5_crash_matrix(),
        ParsedCommand::TestM5Persistence => run_m5_persistence_acceptance(&trailing_args),
        ParsedCommand::TestM5CrashRecovery => run_m5_crash_recovery_acceptance(&trailing_args),
        ParsedCommand::TestM5DiskHarness => run_m5_disk_harness(&trailing_args),
        ParsedCommand::TestM6FixtureSmoke => run_m6_fixture_smoke_acceptance(),
        ParsedCommand::TestM8LinuxImage => run_m8_linux_image_acceptance(),
        ParsedCommand::TestM6Object => run_m6_object_acceptance(),
        ParsedCommand::TestM7NetService => run_m7_net_service_acceptance(),
        ParsedCommand::TestM7Network => run_m7_network_acceptance(),
        ParsedCommand::TestM6ProcessControl => run_m6_process_control_acceptance(),
        ParsedCommand::TestM6Delegation => run_m6_delegation_acceptance(),
        ParsedCommand::TestM6Revocation => run_m6_revocation_acceptance(),
        ParsedCommand::TestM6Audit => run_m6_audit_acceptance(),
        ParsedCommand::TestM6Capabilities => run_m6_capabilities_acceptance(),
        ParsedCommand::TestM7NetCaps => run_m7_net_caps_acceptance(),
        ParsedCommand::TestM7 => run_m7_acceptance(),
        ParsedCommand::TestM6 => run_m6_acceptance(),
        ParsedCommand::TestM10Contract => run_m10_contract_acceptance(),
        ParsedCommand::TestM10Compositor => run_m10_compositor_acceptance(),
        ParsedCommand::TestM10App => run_m10_app_acceptance(),
        ParsedCommand::TestM10Nxe => run_m10_nxe_acceptance(),
        ParsedCommand::TestM10Port => run_m10_port_acceptance(),
        ParsedCommand::TestM10NativeMemory => run_m10_native_memory_acceptance(),
        ParsedCommand::TestM10Clock => m10_clock::run(),
        ParsedCommand::TestM10Power => m10_power::run(),
        ParsedCommand::TestNetAcceptance => net_acceptance::run(),
        ParsedCommand::NetAcceptanceRelay => match trailing_args.as_slice() {
            [port] => net_acceptance::run_relay(&port.to_string_lossy()),
            _ => Err(XtaskError::InvalidOption(
                "net-acceptance-relay takes one port".to_owned(),
            )),
        },
        ParsedCommand::TestM10Storage => m10_storage::run(),
        ParsedCommand::TestM10Net => m10_net::run(),
        ParsedCommand::TestM10NetListen => m10_net::listen::run(),
        ParsedCommand::TestM10Spawn => m10_spawn::run(),
        ParsedCommand::TestQmpSmoke => run_qmp_smoke_acceptance(),
        ParsedCommand::TestM10Desktop => m10_desktop_lane::run(),
        ParsedCommand::RunM10Desktop => run_m10_desktop_interactive(&trailing_args),
        ParsedCommand::TestM10 => run_milestone_steps("M10 ", &M10_MILESTONE_STEPS),
        ParsedCommand::TestM10VirtioModern => run_m10_virtio_modern_acceptance(),
        ParsedCommand::TestM10VirtioGpu => m10_virtio_gpu::run_acceptance(),
        ParsedCommand::TestM10Framebuffer => run_m10_framebuffer_acceptance(),
        ParsedCommand::TestM10SharedBuffer => run_m10_shared_buffer_acceptance(),
        ParsedCommand::TestM10InputSmoke => run_m10_input_smoke_acceptance(),
        ParsedCommand::TestSerialInput => serial_input_lane::run(),
        ParsedCommand::KernelHostTests => kernel_host_tests::run(&trailing_args),
        ParsedCommand::CheckPersonalityBoundary => personality_boundary::run(),
        ParsedCommand::CheckNoLinux => no_linux::run(&trailing_args),
        ParsedCommand::CheckSlatefsDeps => slatefs_deps::run(),
        ParsedCommand::CheckSlatefsTestCode => slatefs_test_code::run(&trailing_args),
        ParsedCommand::SlatefsMemoryGate => slatefs_memory_gate::run(&trailing_args),
        ParsedCommand::ImageReport => image_report::run(&trailing_args),
        ParsedCommand::TestSystemBoot => system_boot::run_lane(),
        ParsedCommand::TestSystemShell => system_shell::run(),
        ParsedCommand::TestSystem => system_lane::run(),
        ParsedCommand::TestSystemDesktop => system_desktop_lane::run(),
        ParsedCommand::TestSystemTerminal => system_terminal_lane::run(),
        ParsedCommand::TestSystemMonitor => system_monitor_lane::run(),
        ParsedCommand::TestSystemLedger => system_ledger_lane::run(),
        ParsedCommand::TestSystemIsolation => system_isolation_lane::run(),
        ParsedCommand::TestSystemDocuments => system_documents_lane::run(),
        ParsedCommand::TestSystemShutdown => system_shutdown_lane::run(),
        ParsedCommand::TestSystemNativeShell => system_terminal_lane::run_native_shell(),
        ParsedCommand::TestSystemTablet => system_tablet_lane::run(),
        ParsedCommand::TestSystemDisplay => system_display_lane::run(),
        ParsedCommand::TestSystemText => system_text_lane::run(),
        ParsedCommand::TestSystemApps => system_apps_lane::run(),
        ParsedCommand::TestSystemSharing => system_sharing_lane::run(),
        ParsedCommand::TestSystemUncounted => system_uncounted_lane::run(),
        ParsedCommand::TestSlatefsService => slatefs_service_lane::run(),
        ParsedCommand::M5DiskCreate => create_m5_data_disk_image(),
        ParsedCommand::M5DiskReset => reset_m5_data_disk_image(),
        ParsedCommand::M5DiskInspect => inspect_m5_data_disk_image(),
        ParsedCommand::RunGdb => system_boot::run(&trailing_args, true, false),
        ParsedCommand::RunGdbEntry => system_boot::run(&trailing_args, true, true),
        ParsedCommand::Build => build_kernel(false, false, &[]),
        ParsedCommand::BuildRelease => build_kernel(true, false, &[]),
        ParsedCommand::Help => {
            print_help();
            Ok(())
        }
        ParsedCommand::Invalid(command) => {
            print_help();
            Err(XtaskError::InvalidCommand(command))
        }
    }
}

fn run_m5_block_acceptance() -> Result<(), XtaskError> {
    let disk = ensure_m5_block_disk_image()?;
    run_vm_inner_with_config(
        false,
        false,
        &["m5-block-self-test"],
        Some((
            MarkerSet::Ordered(&M5_BLOCK_ACCEPTANCE_MARKERS),
            M5_BLOCK_ACCEPTANCE_TIMEOUT,
        )),
        VmLaunchConfig {
            m5_data_disk: Some(disk),
            reset_ovmf_vars: false,
            m7_fixture_port: None,
            m10_virtio_modern: None,
            kernel_release: false,
            cpu_model: None,
            machine_extra: None,
            vga: None,
            display: None,
            extra_args: Vec::new(),
            serial_tcp_port: None,
        },
    )
}

fn run_m10_framebuffer_acceptance() -> Result<(), XtaskError> {
    let mut test = Command::new("cargo");
    test.current_dir(workspace_root())
        .arg("test")
        .arg("-p")
        .arg("clean-slate-raster");
    run_host_test_command(&mut test)?;
    // The final serial marker comes after the second present settles, so the frame captured on
    // `status idle seq=2` is the one the guest's readback describes.
    let steps = vec![
        qmp::ScriptStep::AwaitLine("[FB  ] status idle seq=2"),
        qmp::ScriptStep::Screendump {
            name: "framebuffer",
            check: m10_framebuffer_validate::check_m10_framebuffer_screenshot,
        },
    ];
    let mut driver = qmp::QmpScriptDriver::new("m10-framebuffer", steps, &xtask_artifact_root())?;
    run_driven_vm_acceptance(
        &["m10-framebuffer-self-test"],
        VmLaunchConfig {
            vga: Some("std"),
            ..VmLaunchConfig::default()
        },
        MarkerSet::Ordered(&M10_FRAMEBUFFER_ACCEPTANCE_MARKERS),
        M10_FRAMEBUFFER_ACCEPTANCE_TIMEOUT,
        &mut driver,
    )?;
    let capture = driver
        .captures()
        .first()
        .filter(|_| driver.is_complete())
        .ok_or_else(|| {
            XtaskError::Validation("m10 framebuffer: the screendump stage did not run".into())
        })?;
    println!(
        "[M10.2] host screenshot match {}x{} png={}",
        capture.screenshot.width(),
        capture.screenshot.height(),
        capture.png.display()
    );
    Ok(())
}

fn run_m7_tls_acceptance() -> Result<(), XtaskError> {
    let boots = [false, true]
        .into_iter()
        .map(run_m7_tls_pass_boot)
        .collect::<Result<Vec<_>, _>>()?;
    require_unpredictable_guest("test-m7-tls", &boots, M7_TLS_EXCHANGES, M7_TLS_LEGACY)?;
    run_m7_tls_fail_closed_boot()
}

fn run_m7_tls_pass_boot(impaired: bool) -> Result<GuestValues, XtaskError> {
    let peer = M7FixturePeer::start_with(FixtureOptions {
        tls_cert: WhichCert::Correct,
        dns_reply_delay: std::time::Duration::ZERO,
        m9_profile: false,
        impaired,
    })
    .map_err(XtaskError::Io)?;
    let port = peer.port();
    let pass = run_vm_inner_with_config(
        false,
        false,
        &["m7-tls-self-test"],
        Some((
            MarkerSet::Ordered(&M7_TLS_ACCEPTANCE_MARKERS),
            M7_TLS_ACCEPTANCE_TIMEOUT,
        )),
        VmLaunchConfig {
            m5_data_disk: None,
            reset_ovmf_vars: false,
            m7_fixture_port: Some(port),
            m10_virtio_modern: None,
            kernel_release: false,
            cpu_model: Some(RDRAND_CPU_MODEL),
            machine_extra: None,
            vga: None,
            display: None,
            extra_args: Vec::new(),
            serial_tcp_port: None,
        },
    );
    let (served, guest) = peer.shutdown_with_guest_values();
    pass?;
    require_fixture_served(
        m7_wire_lane("test-m7-tls", impaired),
        served,
        on_m7_wire(M7_TLS_SERVED, impaired, M7_TLS_IMPAIRED),
    )?;
    Ok(guest)
}

fn run_m7_tls_fail_closed_boot() -> Result<(), XtaskError> {
    let peer = M7FixturePeer::start_with(FixtureOptions {
        tls_cert: WhichCert::WrongName,
        dns_reply_delay: std::time::Duration::ZERO,
        m9_profile: false,
        impaired: false,
    })
    .map_err(XtaskError::Io)?;
    let port = peer.port();
    let fail_closed = run_vm_inner_with_config(
        false,
        false,
        &["m7-tls-fail-closed-self-test"],
        Some((
            MarkerSet::Ordered(&M7_TLS_FAIL_CLOSED_MARKERS),
            M7_TLS_ACCEPTANCE_TIMEOUT,
        )),
        VmLaunchConfig {
            m5_data_disk: None,
            reset_ovmf_vars: false,
            m7_fixture_port: Some(port),
            m10_virtio_modern: None,
            kernel_release: false,
            cpu_model: Some(RDRAND_CPU_MODEL),
            machine_extra: None,
            vga: None,
            display: None,
            extra_args: Vec::new(),
            serial_tcp_port: None,
        },
    );
    let served = peer.shutdown();
    fail_closed?;
    require_fixture_served("test-m7-tls fail-closed", served, M7_TLS_FAIL_CLOSED_SERVED)
}

/// What the fixture must have served for `[TCP ] echo ok`, `[TLS ] authenticated` and
/// `[TLS ] app bytes ok`: one echo, one connection whose handshake the fixture completed, one
/// app response.
const M7_TLS_SERVED: FixtureCounts = FixtureCounts {
    tcp_echoes: 1,
    tls_connections: 1,
    tls_handshakes: 1,
    tls_app_responses: 1,
    ..FixtureCounts::ZERO
};

/// `[TLS ] peer identity rejected`: the client connected and the fixture never saw a
/// finished handshake or an app request.
const M7_TLS_FAIL_CLOSED_SERVED: FixtureCounts = FixtureCounts {
    tls_connections: 1,
    ..FixtureCounts::ZERO
};

/// `[DNS ] resolved`, `cache hit` and `nxdomain`: two queries reached the fixture, one A
/// answer and one NXDOMAIN; the cache hit sent nothing.
const M7_DNS_SERVED: FixtureCounts = FixtureCounts {
    dns_replies: 2,
    fixture_a_answers: 1,
    nxdomain_answers: 1,
    ..FixtureCounts::ZERO
};

/// M7.8: the userspace client's one resolve and two TLS transactions, which the kernel
/// otherwise knows only from the client's report and the service's `tls_transactions`.
const M7_NETWORK_SERVED: FixtureCounts = FixtureCounts {
    dns_replies: 1,
    fixture_a_answers: 1,
    tls_connections: 2,
    tls_handshakes: 2,
    tls_app_responses: 2,
    ..FixtureCounts::ZERO
};

/// #221: the fixture's first data segment on each connection arrives behind a blind RST, split,
/// reordered and duplicated; each connection's first SYN and first guest data segment are lost.
const fn tcp_script_on(connections: u32) -> ImpairCounts {
    ImpairCounts {
        tcp_syns_dropped: connections,
        tcp_guest_data_dropped: connections,
        tcp_blind_rsts: connections,
        tcp_reordered: connections,
        tcp_stale_duplicates: connections,
        ..ImpairCounts::ZERO
    }
}

/// Each query's first copy is lost and five forgeries precede its answer.
const fn dns_script_on(queries: u32) -> ImpairCounts {
    ImpairCounts {
        dns_queries_dropped: queries,
        dns_forged_replies: 5 * queries,
        ..ImpairCounts::ZERO
    }
}

/// One gratuitous ARP poison for the peer. Real replies wait out the hold.
const fn arp_script() -> ImpairCounts {
    ImpairCounts {
        arp_poison_replies: 1,
        ..ImpairCounts::ZERO
    }
}

/// The DNS boot's two queries (A answer and NXDOMAIN), plus the ARP poison.
const M7_DNS_IMPAIRED: ImpairCounts = ImpairCounts {
    arp_poison_replies: arp_script().arp_poison_replies,
    ..dns_script_on(2)
};

/// The TLS pass boot's two connections (TCP echo, TLS), plus the ARP poison.
const M7_TLS_IMPAIRED: ImpairCounts = ImpairCounts {
    arp_poison_replies: arp_script().arp_poison_replies,
    ..tcp_script_on(2)
};

/// M7.8's one resolve and two TLS connections, plus the ARP poison.
const M7_NETWORK_IMPAIRED: ImpairCounts = ImpairCounts {
    dns_queries_dropped: dns_script_on(1).dns_queries_dropped,
    dns_forged_replies: dns_script_on(1).dns_forged_replies,
    arp_poison_replies: arp_script().arp_poison_replies,
    ..tcp_script_on(2)
};

/// The TLS pass boot's TCP echo and TLS connections.
const M7_TLS_EXCHANGES: GuestExchanges = GuestExchanges {
    tcp_syns: 2,
    dns_queries: 0,
};

/// The DNS boot's A and NXDOMAIN queries (the cache hit sends nothing).
const M7_DNS_EXCHANGES: GuestExchanges = GuestExchanges {
    tcp_syns: 0,
    dns_queries: 2,
};

/// M7.8's one resolve and two TLS connections.
const M7_NETWORK_EXCHANGES: GuestExchanges = GuestExchanges {
    tcp_syns: 2,
    dns_queries: 1,
};

/// The kernel TLS self-test's echo and TLS connections: slot 0 twice, ISS `1 ^ counter * k`.
const M7_TLS_LEGACY: LegacyValues = LegacyValues {
    tcp_syns: &[(50_000, 0x0000_0001), (50_000, 0x85eb_ca6a)],
    dns_queries: &[],
};

/// The kernel DNS self-test's two queries: UDP slot 0, IDs `n ^ generation`.
const M7_DNS_LEGACY: LegacyValues = LegacyValues {
    tcp_syns: &[],
    dns_queries: &[(49_152, 0x0000), (49_152, 0x0003)],
};

/// The network service's resolve and two TLS connections.
const M7_NETWORK_LEGACY: LegacyValues = LegacyValues {
    tcp_syns: &[(50_000, 0x0000_0001), (50_001, 0x1bdc_b3d3)],
    dns_queries: &[(49_152, 0x0000)],
};

/// #221: the fixture saw `expected` from every boot, and the guest's ISSs, source ports and DNS
/// IDs changed from boot to boot and were never the old deterministic values.
fn require_unpredictable_guest(
    lane: &str,
    boots: &[GuestValues],
    expected: GuestExchanges,
    legacy: LegacyValues,
) -> Result<(), XtaskError> {
    m7_guest_values::report(lane, boots);
    m7_guest_values::require_unpredictable(lane, boots, expected, legacy)
        .map_err(XtaskError::Validation)
}

/// What the fixture must have served on the clean or the impaired wire: the same exchanges,
/// plus exactly the impairments the impaired wire applies to them.
fn on_m7_wire(served: FixtureCounts, impaired: bool, script: ImpairCounts) -> FixtureCounts {
    FixtureCounts {
        impaired: if impaired { script } else { ImpairCounts::ZERO },
        ..served
    }
}

fn m7_wire_lane(lane: &'static str, impaired: bool) -> String {
    if impaired {
        format!("{lane} (impaired wire)")
    } else {
        lane.to_owned()
    }
}

fn require_fixture_served(
    lane: impl AsRef<str>,
    served: FixtureCounts,
    expected: FixtureCounts,
) -> Result<(), XtaskError> {
    served
        .require_exactly(lane.as_ref(), expected)
        .map_err(XtaskError::Validation)
}

fn run_m7_net_device_acceptance() -> Result<(), XtaskError> {
    let peer = M7FixturePeer::start().map_err(XtaskError::Io)?;
    let port = peer.port();
    let run_result = run_vm_inner_with_config(
        false,
        false,
        &["m7-net-device-self-test"],
        Some((
            MarkerSet::Ordered(&M7_NET_DEVICE_ACCEPTANCE_MARKERS),
            M7_NET_DEVICE_ACCEPTANCE_TIMEOUT,
        )),
        VmLaunchConfig {
            m5_data_disk: None,
            reset_ovmf_vars: false,
            m7_fixture_port: Some(port),
            m10_virtio_modern: None,
            kernel_release: false,
            cpu_model: None,
            machine_extra: None,
            vga: None,
            display: None,
            extra_args: Vec::new(),
            serial_tcp_port: None,
        },
    );
    peer.shutdown();
    run_result
}

fn run_m7_dns_acceptance() -> Result<(), XtaskError> {
    let boots = [false, true]
        .into_iter()
        .map(run_m7_dns_boot)
        .collect::<Result<Vec<_>, _>>()?;
    require_unpredictable_guest("test-m7-dns", &boots, M7_DNS_EXCHANGES, M7_DNS_LEGACY)
}

fn run_m7_dns_boot(impaired: bool) -> Result<GuestValues, XtaskError> {
    let peer = M7FixturePeer::start_with(FixtureOptions {
        tls_cert: WhichCert::Correct,
        dns_reply_delay: std::time::Duration::from_millis(5),
        m9_profile: false,
        impaired,
    })
    .map_err(XtaskError::Io)?;
    let port = peer.port();
    let run_result = run_vm_inner_with_config(
        false,
        false,
        &["m7-dns-self-test"],
        Some((
            MarkerSet::Ordered(&M7_DNS_ACCEPTANCE_MARKERS),
            M7_DNS_ACCEPTANCE_TIMEOUT,
        )),
        VmLaunchConfig {
            m5_data_disk: None,
            reset_ovmf_vars: false,
            m7_fixture_port: Some(port),
            m10_virtio_modern: None,
            kernel_release: false,
            cpu_model: Some(RDRAND_CPU_MODEL),
            machine_extra: None,
            vga: None,
            display: None,
            extra_args: Vec::new(),
            serial_tcp_port: None,
        },
    );
    let (served, guest) = peer.shutdown_with_guest_values();
    run_result?;
    require_fixture_served(
        m7_wire_lane("test-m7-dns", impaired),
        served,
        on_m7_wire(M7_DNS_SERVED, impaired, M7_DNS_IMPAIRED),
    )?;
    Ok(guest)
}

fn run_m5_persistence_acceptance_default() -> Result<(), XtaskError> {
    run_m5_persistence_acceptance(&[])
}

fn run_m5_crash_recovery_acceptance_default() -> Result<(), XtaskError> {
    run_m5_crash_recovery_acceptance(&[])
}

fn run_m5_persistence_acceptance(args: &[OsString]) -> Result<(), XtaskError> {
    let options = parse_m5_cli_options(args)?;
    let run_result = (|| -> Result<(), XtaskError> {
        prepare_m5_data_disk_image(options.reuse_disk)?;
        let config = m5_storage_vm_config();
        println!("[M5.P] phase 1/4 boot");
        run_vm_inner_with_config(
            false,
            false,
            &["m5-persistence-self-test"],
            Some((
                MarkerSet::Ordered(&M5_PERSISTENCE_WRITE_MARKERS),
                M5_PERSISTENCE_BOOT_TIMEOUT,
            )),
            config.clone(),
        )
        .map_err(|error| XtaskError::M5PhaseFailed {
            phase: "persistence boot 1".to_owned(),
            reason: error.to_string(),
        })?;
        println!("[TEST] rebooting with persistent disk");
        println!("[M5.P] phase 2/4 boot");
        run_vm_inner_with_config(
            false,
            false,
            &["m5-persistence-self-test"],
            Some((
                MarkerSet::Ordered(&M5_PERSISTENCE_READ_MARKERS),
                M5_PERSISTENCE_BOOT_TIMEOUT,
            )),
            config.clone(),
        )
        .map_err(|error| XtaskError::M5PhaseFailed {
            phase: "persistence boot 2".to_owned(),
            reason: error.to_string(),
        })?;
        // Object churn (#224 stage F) on a blank disk: create, delete and re-create objects
        // past the old seven-object limit, then reboot and check them.
        prepare_m5_data_disk_image(false)?;
        println!("[M5.P] phase 3/4 object churn boot");
        run_vm_inner_with_config(
            false,
            false,
            &["m5-object-churn-self-test"],
            Some((
                MarkerSet::Ordered(&M5_OBJECT_CHURN_WRITE_MARKERS),
                M5_PERSISTENCE_BOOT_TIMEOUT,
            )),
            config.clone(),
        )
        .map_err(|error| XtaskError::M5PhaseFailed {
            phase: "object churn boot 1".to_owned(),
            reason: error.to_string(),
        })?;
        println!("[TEST] rebooting with persistent disk");
        println!("[M5.P] phase 4/4 object churn boot");
        run_vm_inner_with_config(
            false,
            false,
            &["m5-object-churn-self-test"],
            Some((
                MarkerSet::Ordered(&M5_OBJECT_CHURN_READ_MARKERS),
                M5_PERSISTENCE_BOOT_TIMEOUT,
            )),
            config,
        )
        .map_err(|error| XtaskError::M5PhaseFailed {
            phase: "object churn boot 2".to_owned(),
            reason: error.to_string(),
        })?;
        println!("[M5.P] PASS");
        Ok(())
    })();
    finalize_m5_disk_lifecycle(run_result, options.keep_disk)
}

fn run_m5_crash_recovery_acceptance(args: &[OsString]) -> Result<(), XtaskError> {
    let options = parse_m5_cli_options(args)?;
    let run_result = (|| -> Result<(), XtaskError> {
        prepare_m5_data_disk_image(options.reuse_disk)?;
        let config = m5_storage_vm_config();
        println!("[M5.C] baseline boot 1/10");
        run_vm_inner_with_config(
            false,
            false,
            &["m5-persistence-self-test"],
            Some((
                MarkerSet::Ordered(&M5_PERSISTENCE_WRITE_MARKERS),
                M5_PERSISTENCE_BOOT_TIMEOUT,
            )),
            config.clone(),
        )
        .map_err(|error| XtaskError::M5PhaseFailed {
            phase: "crash baseline boot 1".to_owned(),
            reason: error.to_string(),
        })?;
        println!("[TEST] rebooting with persistent disk");
        println!("[M5.C] baseline boot 2/10");
        run_vm_inner_with_config(
            false,
            false,
            &["m5-persistence-self-test"],
            Some((
                MarkerSet::Ordered(&M5_PERSISTENCE_READ_MARKERS),
                M5_PERSISTENCE_BOOT_TIMEOUT,
            )),
            config.clone(),
        )
        .map_err(|error| XtaskError::M5PhaseFailed {
            phase: "crash baseline boot 2".to_owned(),
            reason: error.to_string(),
        })?;
        let baseline = fs::read(m5_data_disk_path())?;
        println!("[M5.C] abrupt-stop early boot 3/10");
        run_vm_inner_with_config(
            false,
            false,
            &["m5-crash-early-self-test"],
            Some((
                MarkerSet::Steps(M5_CRASH_ARM_EARLY_SPEC),
                M5_PERSISTENCE_BOOT_TIMEOUT,
            )),
            config.clone(),
        )
        .map_err(|error| XtaskError::M5PhaseFailed {
            phase: "early crash injection boot".to_owned(),
            reason: error.to_string(),
        })?;
        println!("[TEST] rebooting with persistent disk");
        println!("[M5.C] early recovery boot 4/10");
        run_vm_inner_with_config(
            false,
            false,
            &["m5-crash-recovery-self-test"],
            Some((
                MarkerSet::Steps(M5_CRASH_RECOVERY_EARLY_SPEC),
                M5_CRASH_RECOVERY_TIMEOUT,
            )),
            config.clone(),
        )
        .map_err(|error| XtaskError::M5PhaseFailed {
            phase: "early crash recovery boot".to_owned(),
            reason: error.to_string(),
        })?;
        println!("[M5.C] abrupt-stop late boot 5/10");
        run_vm_inner_with_config(
            false,
            false,
            &["m5-crash-late-self-test"],
            Some((
                MarkerSet::Steps(M5_CRASH_ARM_LATE_SPEC),
                M5_PERSISTENCE_BOOT_TIMEOUT,
            )),
            config.clone(),
        )
        .map_err(|error| XtaskError::M5PhaseFailed {
            phase: "late crash injection boot".to_owned(),
            reason: error.to_string(),
        })?;
        println!("[TEST] rebooting with persistent disk");
        println!("[M5.C] late recovery boot 6/10");
        run_vm_inner_with_config(
            false,
            false,
            &["m5-crash-recovery-self-test"],
            Some((
                MarkerSet::Steps(M5_CRASH_RECOVERY_LATE_SPEC),
                M5_CRASH_RECOVERY_TIMEOUT,
            )),
            config.clone(),
        )
        .map_err(|error| XtaskError::M5PhaseFailed {
            phase: "late crash recovery boot".to_owned(),
            reason: error.to_string(),
        })?;
        for (boot, torn, feature, spec, label) in [
            (
                7,
                m5_torn::TornWrite::SuperblockSuffix,
                "m5-crash-torn-superblock-self-test",
                M5_CRASH_TORN_SUPERBLOCK_SPEC,
                "torn superblock",
            ),
            (
                9,
                m5_torn::TornWrite::PayloadPrefix,
                "m5-crash-torn-payload-self-test",
                M5_CRASH_TORN_PAYLOAD_SPEC,
                "torn payload",
            ),
        ] {
            run_m5_torn_write_phases(&baseline, &config, boot, torn, feature, spec, label)?;
        }
        println!("[M5.C] PASS");
        Ok(())
    })();
    finalize_m5_disk_lifecycle(run_result, options.keep_disk)
}

/// Boots `boot` and `boot + 1` of `test-m5-crash-recovery`: the disk is put back to the
/// generation-2 `baseline`, the kernel tears one write of the generation-3 commit and
/// stops, the host checks the torn disk, and a recovery boot must mount generation 2
/// without changing the disk.
fn run_m5_torn_write_phases(
    baseline: &[u8],
    config: &VmLaunchConfig,
    boot: u32,
    torn: m5_torn::TornWrite,
    feature: &str,
    spec: &'static [MarkerStep],
    label: &str,
) -> Result<(), XtaskError> {
    let disk = m5_data_disk_path();
    let phase_failed = |phase: &str, reason: String| XtaskError::M5PhaseFailed {
        phase: format!("{label} {phase}"),
        reason,
    };
    fs::write(&disk, baseline)?;
    println!("[M5.C] {label} crash boot {boot}/10");
    run_vm_inner_with_config(
        false,
        false,
        &[feature],
        Some((MarkerSet::Steps(spec), M5_PERSISTENCE_BOOT_TIMEOUT)),
        config.clone(),
    )
    .map_err(|error| phase_failed("crash boot", error.to_string()))?;
    let torn_image = fs::read(&disk)?;
    m5_torn::check_torn_image(baseline, &torn_image, torn)
        .map_err(|reason| phase_failed("host disk check", reason))?;
    println!("[M5.C] host: {label} on disk; store mount over the image selects generation 2");
    println!("[TEST] rebooting with persistent disk");
    println!("[M5.C] {label} recovery boot {}/10", boot + 1);
    run_vm_inner_with_config(
        false,
        false,
        &["m5-crash-recovery-self-test"],
        Some((
            MarkerSet::Steps(M5_CRASH_RECOVERY_EARLY_SPEC),
            M5_CRASH_RECOVERY_TIMEOUT,
        )),
        config.clone(),
    )
    .map_err(|error| phase_failed("recovery boot", error.to_string()))?;
    let recovered_image = fs::read(&disk)?;
    if recovered_image != torn_image {
        return Err(phase_failed(
            "host disk check",
            "the read-only recovery boot changed the disk".to_owned(),
        ));
    }
    m5_torn::check_recovers_generation_two(&recovered_image)
        .map_err(|reason| phase_failed("host disk check", reason))?;
    Ok(())
}

fn run_m5_disk_harness_default() -> Result<(), XtaskError> {
    run_m5_disk_harness(&[])
}

fn run_m5_disk_harness(args: &[OsString]) -> Result<(), XtaskError> {
    let options = parse_m5_cli_options(args)?;
    let run_result = (|| -> Result<(), XtaskError> {
        reset_m5_data_disk_image()?;
        let disk = m5_data_disk_path();
        let config = VmLaunchConfig {
            m5_data_disk: Some(disk.clone()),
            reset_ovmf_vars: true,
            m7_fixture_port: None,
            m10_virtio_modern: None,
            kernel_release: false,
            cpu_model: None,
            machine_extra: None,
            vga: None,
            display: None,
            extra_args: Vec::new(),
            serial_tcp_port: None,
        };

        println!("[M5.H] phase 1/2 boot");
        run_vm_inner_with_config(
            false,
            false,
            &["m1-self-test"],
            Some((
                MarkerSet::Ordered(&M1_ACCEPTANCE_MARKERS),
                M5_DISK_HARNESS_TIMEOUT,
            )),
            config.clone(),
        )
        .map_err(|error| XtaskError::M5PhaseFailed {
            phase: "persistence boot 1".to_owned(),
            reason: error.to_string(),
        })?;

        write_m5_host_sentinel(&disk)?;

        println!("[M5.H] phase 2/2 boot");
        run_vm_inner_with_config(
            false,
            false,
            &["m1-self-test"],
            Some((
                MarkerSet::Ordered(&M1_ACCEPTANCE_MARKERS),
                M5_DISK_HARNESS_TIMEOUT,
            )),
            config,
        )
        .map_err(|error| XtaskError::M5PhaseFailed {
            phase: "persistence boot 2".to_owned(),
            reason: error.to_string(),
        })?;

        let sentinel_after = read_m5_host_sentinel(&disk)?;
        if sentinel_after.as_slice() != M5_HOST_SENTINEL {
            return Err(XtaskError::M5SentinelMismatch);
        }
        println!("[M5.H] PASS");
        Ok(())
    })();
    finalize_m5_disk_lifecycle(run_result, options.keep_disk)
}

fn run_m1_acceptance() -> Result<(), XtaskError> {
    run_vm_inner(
        false,
        false,
        &["m1-self-test"],
        Some((
            MarkerSet::Ordered(&M1_ACCEPTANCE_MARKERS),
            M1_ACCEPTANCE_TIMEOUT,
        )),
    )
}

fn run_m9_low_va_acceptance() -> Result<(), XtaskError> {
    run_vm_inner(
        false,
        false,
        &["m9-low-va-self-test"],
        Some((
            MarkerSet::Ordered(&M9_LOW_VA_ACCEPTANCE_MARKERS),
            M9_LOW_VA_ACCEPTANCE_TIMEOUT,
        )),
    )
}

fn run_m9_linux_exec_acceptance() -> Result<(), XtaskError> {
    run_vm_inner(
        false,
        false,
        &["m9-linux-exec-self-test"],
        Some((
            MarkerSet::Ordered(&M9_LINUX_EXEC_ACCEPTANCE_MARKERS),
            M9_LINUX_EXEC_ACCEPTANCE_TIMEOUT,
        )),
    )
}

fn run_m9_linux_runtime_acceptance() -> Result<(), XtaskError> {
    M9_RUNTIME_WALL_CLOCK.with(|slot| {
        *slot.borrow_mut() = Some(NanosleepWallClock::default());
    });
    M9_RUNTIME_SERIAL.with(|slot| slot.borrow_mut().clear());
    let result = run_vm_inner(
        false,
        false,
        &["m9-linux-runtime-self-test"],
        Some((
            MarkerSet::Steps(M9_LINUX_RUNTIME_ACCEPTANCE_SPEC),
            M9_LINUX_RUNTIME_ACCEPTANCE_TIMEOUT,
        )),
    );
    let wall = M9_RUNTIME_WALL_CLOCK.with(|slot| slot.borrow_mut().take());
    let serial = M9_RUNTIME_SERIAL.with(|slot| slot.borrow().clone());
    result?;
    validate_m9_runtime_probe_lines(&serial)?;
    wall.ok_or_else(|| XtaskError::InvalidCommand("m9 runtime wall clock missing".to_owned()))?
        .validate(&serial)
}

fn run_m9_linux_proc_acceptance() -> Result<(), XtaskError> {
    run_vm_inner(
        false,
        false,
        &["m9-linux-proc-self-test"],
        Some((
            MarkerSet::Ordered(&M9_LINUX_PROC_ACCEPTANCE_MARKERS),
            M9_LINUX_PROC_ACCEPTANCE_TIMEOUT,
        )),
    )
}

fn run_m9_rootfs_acceptance() -> Result<(), XtaskError> {
    run_vm_inner(
        false,
        false,
        &["m9-rootfs-self-test"],
        Some((
            MarkerSet::Ordered(&M9_ROOTFS_ACCEPTANCE_MARKERS),
            M9_ROOTFS_ACCEPTANCE_TIMEOUT,
        )),
    )
}

fn run_m9_linux_fs_acceptance() -> Result<(), XtaskError> {
    let probe_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("fixtures")
        .join("linux-fs-probe");
    m8_fixture::verify_pinned_sha256(
        &probe_dir.join("linux-fs-probe-x86_64"),
        &probe_dir.join("linux-fs-probe-x86_64.sha256"),
    )
    .map_err(XtaskError::InvalidCommand)?;
    let home_dir = probe_dir.join("..").join("linux-home-probe");
    m8_fixture::verify_pinned_sha256(
        &home_dir.join("linux-home-probe-x86_64"),
        &home_dir.join("linux-home-probe-x86_64.sha256"),
    )
    .map_err(XtaskError::InvalidCommand)?;
    reset_m5_data_disk_image()?;
    build_m6_fixture_userspace(true)?;
    println!("[M9.H] boot 1/2: blank disk, /home written");
    run_vm_inner_with_config(
        false,
        false,
        &["m9-linux-fs-self-test"],
        Some((
            MarkerSet::Ordered(&M9_LINUX_FS_ACCEPTANCE_MARKERS),
            M9_LINUX_FS_ACCEPTANCE_TIMEOUT,
        )),
        m5_storage_vm_config(),
    )?;
    // The same data disk again: `/home` must come back from the store (#304).
    println!("[M9.H] boot 2/2: same disk, /home read back");
    run_vm_inner_with_config(
        false,
        false,
        &["m9-linux-fs-self-test"],
        Some((
            MarkerSet::Ordered(&M9_LINUX_FS_HOME_VERIFY_MARKERS),
            M9_LINUX_FS_ACCEPTANCE_TIMEOUT,
        )),
        m5_storage_vm_config(),
    )
}

fn run_m9_userspace_acceptance() -> Result<(), XtaskError> {
    m9_fixture::verify_m9_fixture().map_err(XtaskError::Validation)?;
    reset_m5_data_disk_image()?;
    build_m6_fixture_userspace(true)?;
    let peer = M7FixturePeer::start_with(FixtureOptions {
        tls_cert: WhichCert::Correct,
        dns_reply_delay: std::time::Duration::from_millis(5),
        m9_profile: true,
        impaired: false,
    })
    .map_err(XtaskError::Io)?;
    let port = peer.port();
    let run_result = run_vm_inner_with_config(
        false,
        false,
        &["m9-userspace-self-test"],
        Some((
            MarkerSet::Ordered(&M9_USERSPACE_ACCEPTANCE_MARKERS),
            M9_USERSPACE_ACCEPTANCE_TIMEOUT,
        )),
        VmLaunchConfig {
            m5_data_disk: Some(m5_data_disk_path()),
            reset_ovmf_vars: false,
            m7_fixture_port: Some(port),
            m10_virtio_modern: None,
            kernel_release: true,
            cpu_model: Some(RDRAND_CPU_MODEL),
            machine_extra: None,
            vga: None,
            display: None,
            extra_args: Vec::new(),
            serial_tcp_port: None,
        },
    );
    let report = peer.shutdown();
    run_result?;
    report
        .require_http_requests("test-m9-userspace", M9_USERSPACE_HTTP_REQUESTS)
        .map_err(XtaskError::Validation)
}

fn run_m2_acceptance() -> Result<(), XtaskError> {
    run_vm_inner(
        false,
        false,
        &["m2-double-fault-self-test"],
        Some((
            MarkerSet::Ordered(&M2_DOUBLE_FAULT_ACCEPTANCE_MARKERS),
            M2_DOUBLE_FAULT_ACCEPTANCE_TIMEOUT,
        )),
    )?;
    run_vm_inner(
        false,
        false,
        &["m2-identity-guard-self-test"],
        Some((
            MarkerSet::Ordered(&M2_IDENTITY_GUARD_ACCEPTANCE_MARKERS),
            M2_IDENTITY_GUARD_ACCEPTANCE_TIMEOUT,
        )),
    )?;
    run_vm_inner(
        false,
        false,
        &["m2-kernel-guards-self-test"],
        Some((
            MarkerSet::Ordered(&M2_KERNEL_GUARDS_ACCEPTANCE_MARKERS),
            M2_KERNEL_GUARDS_ACCEPTANCE_TIMEOUT,
        )),
    )?;
    run_vm_inner(
        false,
        false,
        &["m2-timer-self-test"],
        Some((
            MarkerSet::Ordered(&M2_TIMER_ACCEPTANCE_MARKERS),
            M2_TIMER_ACCEPTANCE_TIMEOUT,
        )),
    )?;
    run_vm_inner(
        false,
        false,
        &["m2-self-test"],
        Some((MarkerSet::Steps(M2_ACCEPTANCE_SPEC), M2_ACCEPTANCE_TIMEOUT)),
    )
}

fn run_m3_entry_acceptance() -> Result<(), XtaskError> {
    run_vm_inner(
        false,
        false,
        &["m3-entry-self-test"],
        Some((
            MarkerSet::Ordered(&M3_ENTRY_ACCEPTANCE_MARKERS),
            M3_ENTRY_ACCEPTANCE_TIMEOUT,
        )),
    )
}

fn run_m3_address_space_acceptance() -> Result<(), XtaskError> {
    run_vm_inner(
        false,
        false,
        &["m3-address-space-self-test"],
        Some((
            MarkerSet::Ordered(&M3_ADDRESS_SPACE_ACCEPTANCE_MARKERS),
            M3_ADDRESS_SPACE_ACCEPTANCE_TIMEOUT,
        )),
    )
}

fn run_m3_syscall_acceptance() -> Result<(), XtaskError> {
    run_vm_inner(
        false,
        false,
        &["m3-entry-self-test", "m3-syscall-self-test"],
        Some((
            MarkerSet::Ordered(&M3_SYSCALL_ACCEPTANCE_MARKERS),
            M3_SYSCALL_ACCEPTANCE_TIMEOUT,
        )),
    )
}

fn run_m8_linux_dispatch_acceptance() -> Result<(), XtaskError> {
    run_vm_inner(
        false,
        false,
        &["m8-linux-dispatch-self-test"],
        Some((
            MarkerSet::Ordered(&M8_LINUX_DISPATCH_ACCEPTANCE_MARKERS),
            M8_LINUX_DISPATCH_ACCEPTANCE_TIMEOUT,
        )),
    )
}

fn run_m9_syscall_fail_closed_acceptance() -> Result<(), XtaskError> {
    run_vm_inner(
        false,
        false,
        &["m9-syscall-fail-closed-self-test"],
        Some((
            MarkerSet::Steps(M9_SYSCALL_FAIL_CLOSED_ACCEPTANCE_SPEC),
            M9_SYSCALL_FAIL_CLOSED_ACCEPTANCE_TIMEOUT,
        )),
    )
}

fn run_m9_block_wake_acceptance() -> Result<(), XtaskError> {
    run_vm_inner(
        false,
        false,
        &["m9-block-wake-self-test"],
        Some((
            MarkerSet::Ordered(&M9_BLOCK_WAKE_ACCEPTANCE_MARKERS),
            M9_BLOCK_WAKE_ACCEPTANCE_TIMEOUT,
        )),
    )
}

fn run_m9_stack_guard_acceptance() -> Result<(), XtaskError> {
    run_vm_inner(
        false,
        false,
        &["m9-stack-guard-self-test"],
        Some((
            MarkerSet::Ordered(&M9_STACK_GUARD_ACCEPTANCE_MARKERS),
            M9_STACK_GUARD_ACCEPTANCE_TIMEOUT,
        )),
    )
}

fn run_m9_linux_socket_acceptance() -> Result<(), XtaskError> {
    let peer = M7FixturePeer::start_with(FixtureOptions {
        tls_cert: WhichCert::Correct,
        dns_reply_delay: std::time::Duration::from_millis(5),
        m9_profile: true,
        impaired: false,
    })
    .map_err(XtaskError::Io)?;
    let port = peer.port();
    let run_result = run_vm_inner_with_config(
        false,
        false,
        &["m9-linux-socket-self-test"],
        Some((
            MarkerSet::Ordered(&M9_LINUX_SOCKET_ACCEPTANCE_MARKERS),
            M9_LINUX_SOCKET_ACCEPTANCE_TIMEOUT,
        )),
        VmLaunchConfig {
            m5_data_disk: None,
            reset_ovmf_vars: false,
            m7_fixture_port: Some(port),
            m10_virtio_modern: None,
            kernel_release: true,
            cpu_model: Some(RDRAND_CPU_MODEL),
            machine_extra: None,
            vga: None,
            display: None,
            extra_args: Vec::new(),
            serial_tcp_port: None,
        },
    );
    let report = peer.shutdown();
    run_result?;
    report
        .require_http_requests("test-m9-linux-socket", M9_LINUX_SOCKET_HTTP_REQUESTS)
        .map_err(XtaskError::Validation)
}

fn run_m9_fd_core_acceptance() -> Result<(), XtaskError> {
    run_vm_inner(
        false,
        false,
        &["m9-fd-core-self-test"],
        Some((
            MarkerSet::Ordered(&M9_FD_CORE_ACCEPTANCE_MARKERS),
            M9_FD_CORE_ACCEPTANCE_TIMEOUT,
        )),
    )
}

fn run_m9_linux_trace_acceptance() -> Result<(), XtaskError> {
    run_vm_inner(
        false,
        false,
        &["m9-linux-trace-self-test"],
        Some((
            MarkerSet::Ordered(&M9_LINUX_TRACE_ACCEPTANCE_MARKERS),
            M9_LINUX_TRACE_ACCEPTANCE_TIMEOUT,
        )),
    )
}

fn run_m8_linux_hello_acceptance() -> Result<(), XtaskError> {
    run_vm_inner(
        false,
        false,
        &["m8-linux-hello-self-test"],
        Some((
            MarkerSet::Ordered(&M8_LINUX_HELLO_ACCEPTANCE_MARKERS),
            M8_LINUX_HELLO_ACCEPTANCE_TIMEOUT,
        )),
    )?;
    // Production feature boot (no self-test): catch boot-tail failures the
    // observer build never reaches (e.g. empty-scheduler `[FAIL]` after Linux exits).
    run_vm_inner(
        false,
        false,
        &["m8-linux-hello"],
        Some((
            MarkerSet::Steps(M8_LINUX_HELLO_PRODUCTION_SPEC),
            M8_LINUX_HELLO_PRODUCTION_TIMEOUT,
        )),
    )
}

fn run_m8_verify_fixture_verbose() -> Result<(), XtaskError> {
    let meta = m8_fixture::verify_m8_fixture().map_err(XtaskError::InvalidCommand)?;
    println!("M8 fixture OK");
    println!("  sha256={}", meta.sha256_hex);
    println!("  e_entry={:#x}", meta.e_entry);
    println!("  e_phentsize={}", meta.e_phentsize);
    println!("  e_phnum={}", meta.e_phnum);
    println!("  pt_load_count={}", meta.pt_load_count);
    println!("  has_pt_interp={}", meta.has_pt_interp);
    println!("  has_pt_dynamic={}", meta.has_pt_dynamic);
    for (i, seg) in meta.pt_loads.iter().enumerate() {
        println!(
            "  pt_load[{i}]: offset={:#x} vaddr={:#x} filesz={:#x} memsz={:#x} flags={:#x} align={:#x}",
            seg.p_offset, seg.p_vaddr, seg.p_filesz, seg.p_memsz, seg.p_flags, seg.p_align
        );
    }
    Ok(())
}

fn run_m8_verify_fixture_step() -> Result<(), XtaskError> {
    m8_fixture::verify_m8_fixture().map_err(XtaskError::InvalidCommand)?;
    Ok(())
}

fn run_m9_verify_fixture_verbose() -> Result<(), XtaskError> {
    let report = m9_fixture::verify_m9_fixture().map_err(XtaskError::Validation)?;
    println!("M9 fixture OK");
    println!("  busybox_sha256={}", report.busybox_sha256);
    println!("  image_sha256={}", report.image_sha256);
    println!("  entry_count={}", report.entry_count);
    Ok(())
}

fn run_m9_verify_fixture_step() -> Result<(), XtaskError> {
    m9_fixture::verify_m9_fixture().map_err(XtaskError::Validation)?;
    Ok(())
}

fn run_m9_rootfs_host_tests() -> Result<(), XtaskError> {
    run_cargo_package_tests("clean-slate-rootfs", &["--features", "std"])
}

/// Linux-personality kernel unit tests that sit behind M9 feature gates (fd/proc tables,
/// `/tmp` namespace, socket and trace plumbing); plain `cargo test` never enables them.
fn run_m9_kernel_host_tests() -> Result<(), XtaskError> {
    run_cargo_package_tests(
        "clean-slate-kernel",
        &[
            "--lib",
            "--features",
            "m9-rootfs,m9-linux-socket,m9-linux-trace",
        ],
    )
}

/// M9 milestone gate (#108). Emits `[M9  ] PASS` only after every step succeeds; the
/// first failure propagates with the failing `[M9  ] step N/…` name already printed.
fn run_m9_acceptance() -> Result<(), XtaskError> {
    run_milestone_steps("M9  ", &M9_MILESTONE_STEPS)
}

/// Runs `steps` in order under the `[<tag>]` prefix and prints `[<tag>] PASS` only after all of
/// them succeed; the first failure propagates after its `step N/…` line.
fn run_milestone_steps(tag: &str, steps: &[M9MilestoneStep]) -> Result<(), XtaskError> {
    let total = steps.len();
    for (index, (name, step)) in steps.iter().enumerate() {
        println!("[{tag}] step {}/{} {}", index + 1, total, name);
        let started = std::time::Instant::now();
        step()?;
        println!(
            "[{tag}] step {}/{} {} ok secs={:.1}",
            index + 1,
            total,
            name,
            started.elapsed().as_secs_f64()
        );
    }
    println!("[{tag}] PASS");
    Ok(())
}

/// #116 design tokens, chrome, widgets, cursor and shell zones (the desktop shell's own tests
/// run in `test-m10-desktop`; #115 window management runs in `test-m10-compositor`).
fn run_m10_ui_host_tests() -> Result<(), XtaskError> {
    run_cargo_package_tests("clean-slate-ui", &[])
}

fn run_qmp_smoke_acceptance() -> Result<(), XtaskError> {
    qmp::smoke::run(&xtask_artifact_root())
}

fn run_m8_elf_host_tests() -> Result<(), XtaskError> {
    run_cargo_package_tests("clean-slate-elf", &[])
}

fn run_m8_linux_abi_host_tests() -> Result<(), XtaskError> {
    run_cargo_package_tests("clean-slate-linux-abi", &[])
}

/// #92 loader + malformed corpus host tests (fixture bytes gated by feature).
fn run_m8_linux_loader_host_tests() -> Result<(), XtaskError> {
    ensure_embedded_service_programs()?;
    let mut test = Command::new("cargo");
    test.current_dir(workspace_root())
        .arg("test")
        .arg("-p")
        .arg("clean-slate-kernel")
        .arg("--features")
        .arg("m8-linux-image")
        .arg("process::linux_image");
    run_host_test_command(&mut test)
}

fn run_m3_lifecycle_acceptance() -> Result<(), XtaskError> {
    run_vm_inner(
        false,
        false,
        &["m3-address-space-self-test"],
        Some((
            MarkerSet::Ordered(&M3_LIFECYCLE_ACCEPTANCE_MARKERS),
            M3_LIFECYCLE_ACCEPTANCE_TIMEOUT,
        )),
    )
}

fn run_m3_ipc_acceptance() -> Result<(), XtaskError> {
    run_vm_inner(
        false,
        false,
        &["m3-ipc-self-test"],
        Some((
            MarkerSet::Ordered(&M3_IPC_ACCEPTANCE_MARKERS),
            M3_IPC_ACCEPTANCE_TIMEOUT,
        )),
    )
}

fn run_m3_resources_acceptance() -> Result<(), XtaskError> {
    run_vm_inner(
        false,
        false,
        &["m3-resources-self-test"],
        Some((
            MarkerSet::Ordered(&M3_RESOURCES_ACCEPTANCE_MARKERS),
            M3_RESOURCES_ACCEPTANCE_TIMEOUT,
        )),
    )
}

fn run_m4_crash_service_acceptance() -> Result<(), XtaskError> {
    run_vm_inner(
        false,
        false,
        &["m4-crash-service-self-test"],
        Some((
            MarkerSet::Ordered(&M4_CRASH_SERVICE_ACCEPTANCE_MARKERS),
            M4_CRASH_SERVICE_ACCEPTANCE_TIMEOUT,
        )),
    )
}

fn run_m4_service_lifecycle_acceptance() -> Result<(), XtaskError> {
    run_vm_inner(
        false,
        false,
        &["m4-service-lifecycle-self-test"],
        Some((
            MarkerSet::Ordered(&M4_SERVICE_LIFECYCLE_ACCEPTANCE_MARKERS),
            M4_SERVICE_LIFECYCLE_ACCEPTANCE_TIMEOUT,
        )),
    )
}

fn build_supervisor_userspace(release: bool) -> Result<(), XtaskError> {
    build_native(
        clean_slate_sdk_build::NativeBuild::userspace(
            "clean-slate-supervisor",
            &["clean-slate-supervisor-userspace"],
            clean_slate_sdk_build::BuildStd::Core,
        )
        .release(release),
    )
}

fn run_m4_supervisor_acceptance() -> Result<(), XtaskError> {
    build_supervisor_userspace(true)?;
    run_vm_inner(
        false,
        false,
        &["m3-entry-self-test", "m4-supervisor-self-test"],
        Some((
            MarkerSet::Steps(&M4_SUPERVISOR_ACCEPTANCE_STEPS),
            M4_SUPERVISOR_ACCEPTANCE_TIMEOUT,
        )),
    )
}

fn build_recovery_userspace(release: bool) -> Result<(), XtaskError> {
    build_native(
        clean_slate_sdk_build::NativeBuild::userspace(
            "clean-slate-supervisor",
            &["clean-slate-supervisor-recovery-userspace"],
            clean_slate_sdk_build::BuildStd::Core,
        )
        .release(release),
    )
}

fn run_m4_recovery_acceptance() -> Result<(), XtaskError> {
    build_recovery_userspace(true)?;
    run_vm_inner(
        false,
        false,
        &["m4-recovery-self-test"],
        Some((
            MarkerSet::Steps(M4_RECOVERY_ACCEPTANCE_SPEC),
            M4_RECOVERY_ACCEPTANCE_TIMEOUT,
        )),
    )
}

/// M4 milestone gate: every M4 constituent in [`M4_MILESTONE_STEPS`] order. The
/// first failure propagates and no PASS is printed.
fn run_m4_acceptance() -> Result<(), XtaskError> {
    let total = M4_MILESTONE_STEPS.len();
    for (index, (name, step)) in M4_MILESTONE_STEPS.iter().enumerate() {
        println!("[M4  ] step {}/{total} {name}", index + 1);
        step()?;
    }
    println!("[M4  ] PASS");
    Ok(())
}

fn run_cargo_package_tests(package: &str, filter: &[&str]) -> Result<(), XtaskError> {
    if package == KERNEL_PACKAGE {
        ensure_embedded_service_programs()?;
    }
    let mut test = Command::new("cargo");
    test.current_dir(workspace_root())
        .arg("test")
        .arg("-p")
        .arg(package);
    for arg in filter {
        test.arg(arg);
    }
    run_host_test_command(&mut test)
}

fn run_cargo_package_build_uefi(package: &str, features: &[&str]) -> Result<(), XtaskError> {
    if package == KERNEL_PACKAGE {
        ensure_embedded_service_programs()?;
    }
    let mut build = Command::new("cargo");
    build
        .current_dir(workspace_root())
        .arg("build")
        .arg("-p")
        .arg(package)
        .arg("--target")
        .arg(KERNEL_TARGET);
    if !features.is_empty() {
        build.arg("--features").arg(features.join(","));
    }
    run_host_test_command(&mut build)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum M10VmodIrq {
    Msix,
    Intx,
}

fn m10_vmod_disk_bytes() -> Vec<u8> {
    let mut bytes = vec![0u8; M10_VMOD_DISK_BYTES as usize];
    let offset = M10_VMOD_SENTINEL_OFFSET as usize;
    bytes[offset..offset + M10_VMOD_SENTINEL.len()].copy_from_slice(M10_VMOD_SENTINEL);
    bytes
}

fn write_m10_vmod_disk_image() -> Result<PathBuf, XtaskError> {
    let path = workspace_root()
        .join("target")
        .join("m10-virtio-modern.img");
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&path, m10_vmod_disk_bytes())?;
    Ok(path)
}

fn m10_vmod_qemu_args(disk: &Path, irq: M10VmodIrq) -> Vec<String> {
    let mut args = vec![
        "-drive".to_string(),
        format!(
            "if=none,format=raw,id={},file={}",
            M10_VMOD_DISK_ID,
            disk.display()
        ),
    ];
    let block_device = match irq {
        M10VmodIrq::Msix => M10_VMOD_BLOCK_MSIX_DEVICE,
        M10VmodIrq::Intx => M10_VMOD_BLOCK_INTX_DEVICE,
    };
    args.push("-device".to_string());
    args.push(block_device.to_string());
    if irq == M10VmodIrq::Msix {
        args.push("-device".to_string());
        args.push(M10_VMOD_GPU_DEVICE.to_string());
    }
    args.push("-vga".to_string());
    args.push("none".to_string());
    args.push("-fw_cfg".to_string());
    args.push(M10_VMOD_OVMF_MMIO64.to_string());
    args
}

fn append_m10_vmod_args(qemu: &mut Command, disk: &Path, irq: M10VmodIrq) {
    for arg in m10_vmod_qemu_args(disk, irq) {
        qemu.arg(arg);
    }
}

/// M10 #196 modern VirtIO PCI transport constituent; does not print `[M10 ] PASS`.
fn run_m10_virtio_modern_acceptance() -> Result<(), XtaskError> {
    run_cargo_package_tests("clean-slate-kernel", &["device::virtio"])?;
    run_cargo_package_tests("clean-slate-kernel", &["sched::timeout"])?;
    let disk = write_m10_vmod_disk_image()?;
    run_vm_inner_with_config(
        false,
        false,
        &["m10-virtio-modern-self-test"],
        Some((
            MarkerSet::Ordered(&M10_VMOD_MSIX_MARKERS),
            M10_VMOD_ACCEPTANCE_TIMEOUT,
        )),
        VmLaunchConfig {
            m10_virtio_modern: Some((disk.clone(), M10VmodIrq::Msix)),
            ..VmLaunchConfig::default()
        },
    )?;
    run_vm_inner_with_config(
        false,
        false,
        &["m10-virtio-modern-self-test"],
        Some((
            MarkerSet::Ordered(&M10_VMOD_INTX_MARKERS),
            M10_VMOD_ACCEPTANCE_TIMEOUT,
        )),
        VmLaunchConfig {
            m10_virtio_modern: Some((disk, M10VmodIrq::Intx)),
            ..VmLaunchConfig::default()
        },
    )?;
    println!("[M10.virtio-modern] PASS");
    Ok(())
}

fn run_m10_input_smoke_acceptance() -> Result<(), XtaskError> {
    m10_input_lane::run()
}

/// M10 contract gate (#110 Stage F): host tests for graphics/capability ABI crates plus
/// `no_std` UEFI builds of the shared contract crates. Does not print `[M10 ] PASS` (that
/// belongs to the #119 milestone aggregate).
fn run_m10_contract_acceptance() -> Result<(), XtaskError> {
    let mut test = Command::new("cargo");
    test.current_dir(workspace_root())
        .arg("test")
        .arg("-p")
        .arg("clean-slate-graphics")
        .arg("-p")
        .arg("clean-slate-native-abi")
        .arg("-p")
        .arg("clean-slate-capability");
    run_host_test_command(&mut test)?;
    run_cargo_package_build_uefi("clean-slate-graphics", &["fake"])?;
    run_cargo_package_build_uefi("clean-slate-native-abi", &[])?;
    println!("[M10.contract] PASS");
    Ok(())
}

const M10_COMPOSITOR_USERSPACE_BINS: [&str; 2] = [
    "clean-slate-compositor-userspace",
    "clean-slate-compositor-client-userspace",
];

/// M10 #112 compositor gate: the host suite drives the compositor core through the shared
/// `FakePort` / `FakeDisplay` engines; the CPL3 builds prove the kernel adapter compiles.
/// The QEMU desktop lanes boot it from init's manifest rows.
fn run_m10_compositor_acceptance() -> Result<(), XtaskError> {
    let mut test = Command::new("cargo");
    test.current_dir(workspace_root())
        .arg("test")
        .arg("-p")
        .arg("clean-slate-compositor");
    run_host_test_command(&mut test)?;
    for bin in M10_COMPOSITOR_USERSPACE_BINS {
        build_native_userspace_bin("clean-slate-compositor", bin)?;
    }
    println!("[M10.compositor] PASS");
    Ok(())
}

/// The `-Z build-std` set for a native package: `alloc` for the apps on the runtime heap
/// (#356), as `kernel/build.rs` `userspace_embed_recipe` and the workflow build them.
fn native_build_std(package: &str) -> clean_slate_sdk_build::BuildStd {
    match package {
        "clean-slate-desktop-shell"
        | "clean-slate-playground"
        | "clean-slate-terminal"
        | "clean-slate-documents"
        | "clean-slate-settings"
        | "clean-slate-nsh"
        | "clean-slate-file-picker" => clean_slate_sdk_build::BuildStd::CoreAlloc,
        _ => clean_slate_sdk_build::BuildStd::Core,
    }
}

/// Release CPL3 build of one `userspace`-feature binary (what `kernel/build.rs` embeds).
fn build_native_userspace_bin(package: &str, bin: &str) -> Result<(), XtaskError> {
    let bins = [bin];
    let build =
        clean_slate_sdk_build::NativeBuild::userspace(package, &bins, native_build_std(package));
    run_build_command(build.command("cargo").current_dir(workspace_root()))
}

/// One native build through the shared recipe (#451), in the current directory.
fn build_native(build: clean_slate_sdk_build::NativeBuild<'_>) -> Result<(), XtaskError> {
    run_build_command(&mut build.command("cargo"))
}

/// The desktop images the system image embeds for its desktop rows.
const DESKTOP_USERSPACE_BINS: [(&str, &str); 10] = [
    ("clean-slate-compositor", "clean-slate-compositor-userspace"),
    (
        "clean-slate-desktop-shell",
        "clean-slate-desktop-shell-userspace",
    ),
    ("clean-slate-playground", "clean-slate-playground-userspace"),
    ("clean-slate-terminal", "clean-slate-terminal-userspace"),
    ("clean-slate-monitor", "clean-slate-monitor-userspace"),
    ("clean-slate-documents", "clean-slate-documents-userspace"),
    ("clean-slate-settings", "clean-slate-settings-userspace"),
    ("clean-slate-nsh", "clean-slate-nsh-userspace"),
    (
        "clean-slate-file-picker",
        "clean-slate-file-picker-userspace",
    ),
    // #480: the hostile fixture's window, on its own row of the default desktop.
    (
        "clean-slate-hostile",
        "clean-slate-hostile-window-userspace",
    ),
];

fn build_desktop_userspace() -> Result<(), XtaskError> {
    for (package, bin) in DESKTOP_USERSPACE_BINS {
        build_native_userspace_bin(package, bin)?;
    }
    Ok(())
}

/// `cargo xtask run-m10-desktop [--framebuffer]`: `run --desktop [--framebuffer]`.
fn run_m10_desktop_interactive(args: &[OsString]) -> Result<(), XtaskError> {
    let framebuffer = match args {
        [] => false,
        [flag] if flag == "--framebuffer" => true,
        _ => {
            return Err(XtaskError::InvalidCommand(
                "usage: cargo xtask run-m10-desktop [--framebuffer]".to_owned(),
            ))
        }
    };
    let mut run_args = vec![OsString::from("--desktop")];
    if framebuffer {
        run_args.push(OsString::from("--framebuffer"));
    }
    system_boot::run(&run_args, false, false)
}

/// M10 #117 native app gate: the playground's layout/state/damage/render tests and its session
/// against the real compositor core over the fake port, shared memory and display; the CPL3
/// build proves the syscall adapter compiles. The QEMU desktop lanes boot it from init's
/// manifest rows.
fn run_m10_app_acceptance() -> Result<(), XtaskError> {
    let mut test = Command::new("cargo");
    test.current_dir(workspace_root())
        .arg("test")
        .arg("-p")
        .arg("clean-slate-playground");
    run_host_test_command(&mut test)?;
    build_native_userspace_bin("clean-slate-playground", "clean-slate-playground-userspace")?;
    println!("[M10.app] PASS");
    Ok(())
}

/// M10 #195 S0 gate: CPUID/EFER NXE host tests, then a CPL3 instruction fetch
/// from an RW+NX page must fault with exactly `0x15` through the production
/// fault/teardown path.
fn run_m10_nxe_acceptance() -> Result<(), XtaskError> {
    run_cargo_package_tests("clean-slate-kernel", &["nx_"])?;
    run_vm_inner(
        false,
        false,
        &["m10-nxe-self-test"],
        Some((
            MarkerSet::Ordered(&M10_NXE_ACCEPTANCE_MARKERS),
            M10_NXE_ACCEPTANCE_TIMEOUT,
        )),
    )
}

/// M10 #200 service-port gate: port engine and kernel port/work-set host tests, a UEFI build of
/// the `fake` port surface, then the `m10-port-self-test` QEMU lane.
fn run_m10_port_acceptance() -> Result<(), XtaskError> {
    run_cargo_package_tests("clean-slate-native-abi", &[])?;
    run_cargo_package_tests("clean-slate-port", &["--features", "fake"])?;
    run_cargo_package_build_uefi("clean-slate-port", &["fake"])?;
    run_cargo_package_tests(
        "clean-slate-kernel",
        &["--", "service::port", "sched::work_set", "sched::wait"],
    )?;
    build_m6_fixture_userspace(true)?;
    run_vm_inner(
        false,
        false,
        &["m10-port-self-test"],
        Some((
            MarkerSet::Ordered(&M10_PORT_ACCEPTANCE_MARKERS),
            M10_PORT_ACCEPTANCE_TIMEOUT,
        )),
    )
}

/// #306 gate: the native-abi and native memory host tests, then the `m10-native-memory-self-test`
/// QEMU lane through syscall 23.
fn run_m10_native_memory_acceptance() -> Result<(), XtaskError> {
    run_cargo_package_tests("clean-slate-native-abi", &[])?;
    run_cargo_package_tests("clean-slate-kernel", &["native_mem"])?;
    build_m6_fixture_userspace(true)?;
    run_vm_inner(
        false,
        false,
        &["m10-native-memory-self-test"],
        Some((
            MarkerSet::Ordered(&M10_NATIVE_MEMORY_ACCEPTANCE_MARKERS),
            M10_NATIVE_MEMORY_ACCEPTANCE_TIMEOUT,
        )),
    )
}

/// M10 #195 gate: ABI, delegation policy, object-model, window-mapping, frame-run and
/// NXE host tests, then the QEMU lane through production syscall 16.
fn run_m10_shared_buffer_acceptance() -> Result<(), XtaskError> {
    run_cargo_package_tests("clean-slate-native-abi", &[])?;
    run_cargo_package_tests("clean-slate-service-fixtures", &[])?;
    run_cargo_package_tests("clean-slate-capability", &[])?;
    run_cargo_package_tests("clean-slate-kernel", &["mm::shared_buffer"])?;
    run_cargo_package_tests("clean-slate-kernel", &["frame_allocator"])?;
    run_cargo_package_tests("clean-slate-kernel", &["nx_"])?;
    build_m6_fixture_userspace(true)?;
    run_vm_inner(
        false,
        false,
        &["m10-shared-buffer-self-test"],
        Some((
            MarkerSet::Ordered(&M10_SHARED_BUFFER_ACCEPTANCE_MARKERS),
            M10_SHARED_BUFFER_ACCEPTANCE_TIMEOUT,
        )),
    )?;
    println!("[M10.shared-buffer] PASS");
    Ok(())
}

fn run_m5_crash_matrix() -> Result<(), XtaskError> {
    let mut test = Command::new("cargo");
    test.current_dir(workspace_root())
        .arg("test")
        .arg("-p")
        .arg("clean-slate-store")
        .arg("--test")
        .arg("crash_consistency");
    run_timed_command(&mut test, M5_CRASH_MATRIX_TIMEOUT)?;
    println!("[M5.6] PASS (host crash-consistency matrix)");
    Ok(())
}

fn run_m6_capability_crate_host_tests() -> Result<(), XtaskError> {
    run_cargo_package_tests("clean-slate-capability", &[])?;
    println!("[M6.1] PASS (host capability contract tests)");
    Ok(())
}

fn run_m6_kernel_capability_host_tests() -> Result<(), XtaskError> {
    run_cargo_package_tests("clean-slate-kernel", &["capability"])?;
    println!("[M6.2] PASS (host kernel capability module tests)");
    Ok(())
}

fn run_m5_storage_acceptance() -> Result<(), XtaskError> {
    reset_m5_data_disk_image()?;
    run_vm_inner_with_config(
        false,
        false,
        &["m5-storage-self-test"],
        Some((
            MarkerSet::Ordered(&M5_STORAGE_ACCEPTANCE_MARKERS),
            M5_STORAGE_ACCEPTANCE_TIMEOUT,
        )),
        m5_storage_vm_config(),
    )
}

fn run_m6_fixture_smoke_acceptance() -> Result<(), XtaskError> {
    run_m6_constituent(
        "m6-fixture-smoke-self-test",
        MarkerSet::Ordered(&M6_FIXTURE_SMOKE_ACCEPTANCE_MARKERS),
        M6_FIXTURE_SMOKE_ACCEPTANCE_TIMEOUT,
    )
}

/// M8.2 (#92): the fixture bytes are embedded by the kernel feature itself
/// (`include_bytes!`), so no userspace image build step is required.
fn run_m8_linux_image_acceptance() -> Result<(), XtaskError> {
    run_vm_inner(
        false,
        false,
        &["m8-linux-image-self-test"],
        Some((
            MarkerSet::Ordered(&M8_LINUX_IMAGE_ACCEPTANCE_MARKERS),
            M8_LINUX_IMAGE_ACCEPTANCE_TIMEOUT,
        )),
    )
}

fn run_m6_object_acceptance() -> Result<(), XtaskError> {
    reset_m5_data_disk_image()?;
    build_m6_fixture_userspace(true)?;
    let serial = run_driven_vm_acceptance(
        &["m6-object-self-test"],
        m5_storage_vm_config(),
        MarkerSet::Ordered(&M6_OBJECT_ACCEPTANCE_MARKERS),
        M6_OBJECT_ACCEPTANCE_TIMEOUT,
        &mut NoDriver,
    )?;
    // The lane kills the storage service for its poll deadline check.
    storage_stack::check_stack_use(&serial, storage_stack::ENDED).map_err(XtaskError::Validation)
}

fn run_m7_net_service_acceptance() -> Result<(), XtaskError> {
    run_vm_inner_with_config(
        false,
        false,
        &["m7-net-service-self-test"],
        Some((
            MarkerSet::Ordered(&M7_NET_SERVICE_ACCEPTANCE_MARKERS),
            M7_NET_SERVICE_ACCEPTANCE_TIMEOUT,
        )),
        VmLaunchConfig {
            cpu_model: Some(RDRAND_CPU_MODEL),
            ..VmLaunchConfig::default()
        },
    )
}

fn run_m7_network_acceptance() -> Result<(), XtaskError> {
    let boots = [false, true]
        .into_iter()
        .map(run_m7_network_boot)
        .collect::<Result<Vec<_>, _>>()?;
    require_unpredictable_guest(
        "test-m7-network",
        &boots,
        M7_NETWORK_EXCHANGES,
        M7_NETWORK_LEGACY,
    )?;
    run_m7_network_no_entropy_boot()
}

/// The service fails closed when the vCPU has neither RDSEED nor RDRAND: one clear line, and
/// nothing on the wire.
fn run_m7_network_no_entropy_boot() -> Result<(), XtaskError> {
    let lane = "test-m7-network (no RDRAND/RDSEED)";
    let peer = M7FixturePeer::start().map_err(XtaskError::Io)?;
    let port = peer.port();
    let run_result = run_vm_inner_with_config(
        false,
        false,
        &["m7-network-self-test"],
        Some((
            MarkerSet::Ordered(&M7_NETWORK_NO_ENTROPY_MARKERS),
            M7_NET_SERVICE_ACCEPTANCE_TIMEOUT,
        )),
        VmLaunchConfig {
            m7_fixture_port: Some(port),
            kernel_release: true,
            cpu_model: Some(GUARDED_CPU_MODEL),
            ..VmLaunchConfig::default()
        },
    );
    let (served, guest) = peer.shutdown_with_guest_values();
    run_result?;
    require_fixture_served(lane, served, FixtureCounts::ZERO)?;
    if guest.frames != 0 {
        return Err(XtaskError::Validation(format!(
            "{lane}: fixture saw {} guest frame(s); a service without entropy must send none",
            guest.frames
        )));
    }
    println!("[FIX ] {lane} failed closed: no guest frames, fixture served nothing");
    Ok(())
}

fn run_m7_network_boot(impaired: bool) -> Result<GuestValues, XtaskError> {
    let peer = M7FixturePeer::start_with(FixtureOptions {
        tls_cert: WhichCert::Correct,
        dns_reply_delay: std::time::Duration::from_millis(5),
        m9_profile: false,
        impaired,
    })
    .map_err(XtaskError::Io)?;
    let port = peer.port();
    let run_result = run_vm_inner_with_config(
        false,
        false,
        &["m7-network-self-test"],
        Some((
            MarkerSet::Ordered(&M7_NETWORK_ACCEPTANCE_MARKERS),
            M7_NET_SERVICE_ACCEPTANCE_TIMEOUT,
        )),
        VmLaunchConfig {
            m5_data_disk: None,
            reset_ovmf_vars: false,
            m7_fixture_port: Some(port),
            m10_virtio_modern: None,
            kernel_release: true,
            cpu_model: Some(RDRAND_CPU_MODEL),
            machine_extra: None,
            vga: None,
            display: None,
            extra_args: Vec::new(),
            serial_tcp_port: None,
        },
    );
    let (served, guest) = peer.shutdown_with_guest_values();
    run_result?;
    require_fixture_served(
        m7_wire_lane("test-m7-network", impaired),
        served,
        on_m7_wire(M7_NETWORK_SERVED, impaired, M7_NETWORK_IMPAIRED),
    )?;
    Ok(guest)
}

fn build_network_userspace(release: bool) -> Result<(), XtaskError> {
    build_native(
        clean_slate_sdk_build::NativeBuild::userspace(
            "clean-slate-net-service",
            &["clean-slate-network-userspace"],
            clean_slate_sdk_build::BuildStd::CoreAlloc,
        )
        .release(release),
    )
}

/// Init and the audit service: the supervisor-package images only the default image embeds.
/// Also init for a kernel with the Linux personality, which knows the BusyBox rows (#441); a
/// separate build, so the default init is built without them.
fn build_init_userspace(release: bool) -> Result<(), XtaskError> {
    build_native(
        clean_slate_sdk_build::NativeBuild::userspace(
            "clean-slate-supervisor",
            &["clean-slate-supervisor-init", "clean-slate-audit-userspace"],
            clean_slate_sdk_build::BuildStd::Core,
        )
        .release(release),
    )?;
    build_native(clean_slate_sdk_build::NativeBuild {
        features: &["userspace", "linux-personality"],
        ..clean_slate_sdk_build::NativeBuild::userspace(
            "clean-slate-supervisor",
            &["clean-slate-supervisor-init-linux"],
            clean_slate_sdk_build::BuildStd::Core,
        )
        .release(release)
    })
}

/// The console service (#310), which only the default image embeds, beside init.
fn build_console_userspace(release: bool) -> Result<(), XtaskError> {
    build_native(
        clean_slate_sdk_build::NativeBuild::userspace(
            "clean-slate-console",
            &["clean-slate-console-userspace"],
            clean_slate_sdk_build::BuildStd::Core,
        )
        .release(release),
    )
}

fn run_m6_process_control_acceptance() -> Result<(), XtaskError> {
    run_m6_constituent(
        "m6-process-control-self-test",
        MarkerSet::Ordered(&M6_PROCESS_CONTROL_ACCEPTANCE_MARKERS),
        M6_PROCESS_CONTROL_ACCEPTANCE_TIMEOUT,
    )
}

fn run_m6_delegation_acceptance() -> Result<(), XtaskError> {
    run_m6_constituent(
        "m6-delegation-self-test",
        MarkerSet::Ordered(&M6_DELEGATION_ACCEPTANCE_MARKERS),
        M6_DELEGATION_ACCEPTANCE_TIMEOUT,
    )
}

fn run_m6_revocation_acceptance() -> Result<(), XtaskError> {
    run_m6_constituent(
        "m6-revocation-self-test",
        MarkerSet::Steps(M6_REVOCATION_ACCEPTANCE_SPEC),
        M6_REVOCATION_ACCEPTANCE_TIMEOUT,
    )
}

fn run_m6_audit_acceptance() -> Result<(), XtaskError> {
    run_m6_constituent(
        "m6-audit-self-test",
        MarkerSet::Ordered(&M6_AUDIT_ACCEPTANCE_MARKERS),
        M6_AUDIT_ACCEPTANCE_TIMEOUT,
    )
}

fn run_m7_net_caps_acceptance() -> Result<(), XtaskError> {
    build_m6_fixture_userspace(true)?;
    run_m6_constituent(
        "m7-net-caps-self-test",
        MarkerSet::Ordered(&M7_NET_CAPS_ACCEPTANCE_MARKERS),
        M7_NET_CAPS_ACCEPTANCE_TIMEOUT,
    )
}

fn run_m6_capabilities_acceptance() -> Result<(), XtaskError> {
    reset_m5_data_disk_image()?;
    build_m6_fixture_userspace(true)?;
    run_vm_inner_with_config(
        false,
        false,
        &["m6-capabilities-self-test"],
        Some((
            MarkerSet::Ordered(&M6_CAPABILITIES_ACCEPTANCE_MARKERS),
            M6_CAPABILITIES_ACCEPTANCE_TIMEOUT,
        )),
        m5_storage_vm_config(),
    )
}

fn run_m6_constituent(
    feature: &str,
    markers: MarkerSet<'static>,
    timeout: Duration,
) -> Result<(), XtaskError> {
    build_m6_fixture_userspace(true)?;
    run_vm_inner(false, false, &[feature], Some((markers, timeout)))
}

fn build_m6_fixture_userspace(release: bool) -> Result<(), XtaskError> {
    build_native(
        clean_slate_sdk_build::NativeBuild::userspace(
            "clean-slate-supervisor",
            &["clean-slate-m6-fixture-userspace"],
            clean_slate_sdk_build::BuildStd::Core,
        )
        .release(release),
    )
}

fn run_m5_acceptance() -> Result<(), XtaskError> {
    let total = M5_MILESTONE_STEPS.len();
    for (index, (name, step)) in M5_MILESTONE_STEPS.iter().enumerate() {
        println!("[M5  ] step {}/{} {}", index + 1, total, name);
        step()?;
    }
    println!("[M5  ] PASS");
    Ok(())
}

/// M6 milestone gate: host capability prerequisites, then every M6 QEMU
/// constituent in [`M6_MILESTONE_STEPS`] order. The first failure propagates
/// and no PASS is printed; `[M6  ] PASS` is emitted host-side only after all
/// steps succeed.
fn run_m6_acceptance() -> Result<(), XtaskError> {
    let total = M6_MILESTONE_STEPS.len();
    for (index, (name, step)) in M6_MILESTONE_STEPS.iter().enumerate() {
        println!("[M6  ] step {}/{} {}", index + 1, total, name);
        step()?;
    }
    println!("[M6  ] PASS");
    Ok(())
}

fn run_m7_acceptance() -> Result<(), XtaskError> {
    let total = M7_MILESTONE_STEPS.len();
    for (index, (name, step)) in M7_MILESTONE_STEPS.iter().enumerate() {
        println!("[M7  ] step {}/{} {}", index + 1, total, name);
        step()?;
    }
    println!("[M7  ] PASS");
    Ok(())
}

/// M8 milestone gate (#98): fixture hash/metadata, elf + linux-abi + #92 loader
/// host tests, then the composed `test-m8-linux-hello` QEMU pair. Emits
/// `[M8  ] PASS` only after every step succeeds; the first failure propagates
/// with the failing `[M8  ] step N/…` name already printed.
fn run_m8_acceptance() -> Result<(), XtaskError> {
    let total = M8_MILESTONE_STEPS.len();
    for (index, (name, step)) in M8_MILESTONE_STEPS.iter().enumerate() {
        println!("[M8  ] step {}/{} {}", index + 1, total, name);
        step()?;
    }
    println!("[M8  ] PASS");
    Ok(())
}

fn m5_storage_vm_config() -> VmLaunchConfig {
    VmLaunchConfig {
        m5_data_disk: Some(m5_data_disk_path()),
        reset_ovmf_vars: true,
        m7_fixture_port: None,
        m10_virtio_modern: None,
        kernel_release: false,
        cpu_model: None,
        machine_extra: None,
        vga: None,
        display: None,
        extra_args: Vec::new(),
        serial_tcp_port: None,
    }
}

fn run_m4_restart_policy_acceptance() -> Result<(), XtaskError> {
    let mut test = Command::new("cargo");
    test.arg("test").arg("-p").arg("clean-slate-supervisor");
    run_command(&mut test)?;
    build_restart_policy_userspace(true)?;
    println!("[M4.6] PASS (host restart-policy convergence tests)");
    Ok(())
}

fn build_restart_policy_userspace(release: bool) -> Result<(), XtaskError> {
    build_native(
        clean_slate_sdk_build::NativeBuild::userspace(
            "clean-slate-supervisor",
            &["clean-slate-supervisor-restart-policy-userspace"],
            clean_slate_sdk_build::BuildStd::Core,
        )
        .release(release),
    )
}

fn build_storage_userspace(release: bool) -> Result<(), XtaskError> {
    build_native(native_storage_program().release(release))
}

const fn native_storage_program() -> clean_slate_sdk_build::NativeBuild<'static> {
    clean_slate_sdk_build::NativeBuild::userspace(
        "clean-slate-store",
        &["clean-slate-storage-userspace"],
        clean_slate_sdk_build::BuildStd::CoreAlloc,
    )
}

/// #719: the target folder of the memory gate's labelled storage program, as `kernel/build.rs`.
const LABELLED_STORAGE_TARGET: &str = "target/memory-gate";

fn run_m3_address_space_lifecycle_acceptance() -> Result<(), XtaskError> {
    run_vm_inner(
        false,
        false,
        &["m3-address-space-self-test"],
        Some((
            MarkerSet::Ordered(&M3_ADDRESS_SPACE_LIFECYCLE_ACCEPTANCE_MARKERS),
            M3_ADDRESS_SPACE_ACCEPTANCE_TIMEOUT,
        )),
    )
}

/// M3 milestone gate: runs every constituent M3 acceptance boot in
/// [`M3_MILESTONE_STEPS`] order. The first failure propagates and no PASS is
/// printed; `[M3  ] PASS` is emitted host-side only after all steps succeed.
fn run_m3_acceptance() -> Result<(), XtaskError> {
    let total = M3_MILESTONE_STEPS.len();
    for (index, (name, step)) in M3_MILESTONE_STEPS.iter().enumerate() {
        println!("[M3  ] step {}/{total} {name}", index + 1);
        step()?;
    }
    println!("[M3  ] PASS");
    Ok(())
}

/// #217: plain `qemu64` hides SMEP, SMAP and UMIP, so the kernel's CR4 guards would never be
/// exercised; TCG emulates all three.
const GUARDED_CPU_MODEL: &str = "qemu64,+smep,+smap,+umip";
const RDRAND_CPU_MODEL: &str = "qemu64,+rdrand,+smep,+smap,+umip";

#[derive(Clone, Debug, Default)]
struct VmLaunchConfig {
    m5_data_disk: Option<PathBuf>,
    reset_ovmf_vars: bool,
    m7_fixture_port: Option<u16>,
    m10_virtio_modern: Option<(PathBuf, M10VmodIrq)>,
    /// Build the kernel in release. The m7-tls lanes set it until #658 for an LLVM crash in debug
    /// builds of `polyval` (AES-GCM); none of the kernels that still set it links TLS.
    kernel_release: bool,
    /// QEMU `-cpu` model; `None` means [`GUARDED_CPU_MODEL`] (TLS lanes need RDRAND).
    cpu_model: Option<&'static str>,
    /// Appended to `-machine q35,`; input lanes pass `vmport=off` so the
    /// PS/2 mouse is the only pointer.
    machine_extra: Option<&'static str>,
    /// Optional QEMU `-vga` model (M10 GOP framebuffer lane uses `std`).
    vga: Option<&'static str>,
    /// Replaces `-display none` when set (`run --desktop` uses `QEMU_DISPLAY`, default `gtk`).
    display: Option<String>,
    /// Arguments after the standard device set (`-fw_cfg`, a VirtIO-GPU). Empty leaves the
    /// command unchanged.
    extra_args: Vec<String>,
    /// COM1 on a loopback socket QEMU connects out to ([`serial_port`]), instead of stdio; only the
    /// lanes that type on it set it.
    serial_tcp_port: Option<u16>,
}

#[derive(Clone, Copy, Debug, Default)]
struct M5CliOptions {
    keep_disk: bool,
    reuse_disk: bool,
}

fn run_vm_inner(
    wait_for_gdb: bool,
    debug_entry: bool,
    features: &[&str],
    acceptance: Option<(MarkerSet<'static>, Duration)>,
) -> Result<(), XtaskError> {
    run_vm_inner_with_config(
        wait_for_gdb,
        debug_entry,
        features,
        acceptance,
        VmLaunchConfig::default(),
    )
}

fn run_vm_inner_with_config(
    wait_for_gdb: bool,
    debug_entry: bool,
    features: &[&str],
    acceptance: Option<(MarkerSet<'static>, Duration)>,
    config: VmLaunchConfig,
) -> Result<(), XtaskError> {
    let mut vm = prepare_vm(wait_for_gdb, debug_entry, features, config)?;
    match acceptance {
        Some((marker_set, timeout)) => run_acceptance_command(&mut vm.qemu, marker_set, timeout),
        None => run_command(&mut vm.qemu),
    }
}

/// A kernel lane with a mid-run driver (docs/DEVELOPMENT.md "Kernel lanes"): QEMU is never
/// started with `-S`, and the driver's arguments follow the lane's own.
fn run_driven_vm_acceptance(
    features: &[&str],
    config: VmLaunchConfig,
    marker_set: MarkerSet<'static>,
    timeout: Duration,
    driver: &mut dyn AcceptanceDriver,
) -> Result<String, XtaskError> {
    let mut vm = prepare_vm(false, false, features, config)?;
    vm.qemu.args(driver.qemu_args());
    run_driven_acceptance_command(&mut vm.qemu, marker_set, timeout, driver)
}

/// Per-lane run directories for screenshots and other lane artifacts.
fn xtask_artifact_root() -> PathBuf {
    workspace_root().join("target").join("xtask-artifacts")
}

/// A ready-to-spawn QEMU command plus the runtime vars copy it opens.
///
/// The copy is deleted when this value drops. Callers that spawn QEMU must
/// keep it until the child has exited: [`ReapOnDrop`] first, then this.
/// A local does that when the child is declared later (locals drop in reverse
/// order). A value returned while QEMU is still running, such as
/// [`system_desktop_faults::Session`], must store this in a field declared
/// after the child (fields drop in declaration order).
struct PreparedVm {
    qemu: Command,
    _runtime_vars: Option<RuntimeVarsCopy>,
}

fn prepare_vm(
    wait_for_gdb: bool,
    debug_entry: bool,
    features: &[&str],
    config: VmLaunchConfig,
) -> Result<PreparedVm, XtaskError> {
    build_kernel(config.kernel_release, debug_entry, features)?;
    prepare_built_vm(wait_for_gdb, &config)
}

/// [`prepare_vm`] with the kernel that was built last, for a lane that boots one kernel many times.
fn prepare_built_vm(wait_for_gdb: bool, config: &VmLaunchConfig) -> Result<PreparedVm, XtaskError> {
    let release = config.kernel_release;
    let kernel = kernel_artifact(release);
    if !kernel.is_file() {
        return Err(XtaskError::MissingFile(kernel));
    }

    let esp_dir = workspace_root().join("target").join("esp");
    let esp_boot_dir = esp_dir.join("EFI").join("BOOT");
    fs::create_dir_all(&esp_boot_dir)?;
    fs::copy(&kernel, esp_boot_dir.join("BOOTX64.EFI"))?;

    let ovmf = find_ovmf()?;
    // Every boot starts from the pristine variable store (`vars_template`).
    // OVMF rewrites NV variables on each boot and acceptance tests SIGKILL
    // QEMU as soon as markers match, so writing back into the template path
    // (common when OVMF_VARS env points at a working copy) leaves the next
    // boot stuck before BDS or timing out after PASS. Always launch from a
    // fresh runtime copy.
    let (runtime_vars, runtime_vars_copy) = if config.reset_ovmf_vars {
        let m5_vars = m5_fixture_dir().join("OVMF_VARS.fd");
        if let Some(parent) = m5_vars.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(&ovmf.vars_template, &m5_vars)?;
        (m5_vars, None)
    } else {
        let target_dir = workspace_root().join("target");
        sweep_stale_runtime_vars_once(&target_dir);
        // Dropped with the `PreparedVm`, after the QEMU child has been reaped.
        let copy = RuntimeVarsCopy::create(&target_dir, &ovmf.vars_template)?;
        (copy.path().to_path_buf(), Some(copy))
    };

    Ok(PreparedVm {
        qemu: qemu_command(&ovmf, &runtime_vars, &esp_dir, config, wait_for_gdb),
        _runtime_vars: runtime_vars_copy,
    })
}

fn qemu_command(
    ovmf: &OvmfPaths,
    runtime_vars: &Path,
    esp_dir: &Path,
    config: &VmLaunchConfig,
    wait_for_gdb: bool,
) -> Command {
    let mut qemu = Command::new("qemu-system-x86_64");
    let machine = match config.machine_extra {
        Some(extra) => format!("q35,{extra}"),
        None => "q35".to_owned(),
    };
    let serial = match config.serial_tcp_port {
        Some(port) => {
            qemu.arg("-chardev").arg(serial_port::chardev(port));
            "chardev:com1"
        }
        None => "stdio",
    };
    qemu.arg("-machine")
        .arg(machine)
        .arg("-m")
        .arg("512M")
        .arg("-serial")
        .arg(serial)
        .arg("-display")
        .arg(config.display.as_deref().unwrap_or("none"))
        .arg("-no-reboot")
        .arg("-device")
        .arg("isa-debug-exit,iobase=0xf4,iosize=0x04")
        .arg("-drive")
        .arg(format!(
            "if=pflash,format=raw,readonly=on,file={}",
            ovmf.code.display()
        ))
        .arg("-drive")
        .arg(format!(
            "if=pflash,format=raw,file={}",
            runtime_vars.display()
        ))
        .arg("-drive")
        .arg(format!("format=raw,file=fat:rw:{}", esp_dir.display()));
    qemu.arg("-cpu")
        .arg(config.cpu_model.unwrap_or(GUARDED_CPU_MODEL));
    if let Some(vga) = config.vga {
        qemu.arg("-vga").arg(vga);
    }
    if let Some(m5_data_disk) = &config.m5_data_disk {
        append_m5_disk_args(&mut qemu, m5_data_disk);
    }
    if let Some(port) = config.m7_fixture_port {
        append_m7_net_args(&mut qemu, port);
    }
    if let Some((disk, irq)) = &config.m10_virtio_modern {
        append_m10_vmod_args(&mut qemu, disk, *irq);
    }
    qemu.args(&config.extra_args);

    if wait_for_gdb {
        qemu.arg("-S").arg("-s");
    }
    qemu
}

/// Clears runtime vars copies left by earlier xtask processes that died
/// before their guard ran (abort on panic, external kill). Runs once per
/// process; copies held by concurrent runs are kept.
fn sweep_stale_runtime_vars_once(target_dir: &Path) {
    static SWEEP: Once = Once::new();
    SWEEP.call_once(
        || match ovmf_vars::sweep_stale(target_dir, SystemTime::now()) {
            Ok(report) if report.removed > 0 || report.failed > 0 => println!(
                "[OVMF] swept stale runtime vars: removed={} kept={} failed={}",
                report.removed, report.kept, report.failed
            ),
            Ok(_) => {}
            Err(error) => eprintln!(
                "[OVMF] warning: runtime vars sweep of {} failed: {error}",
                target_dir.display()
            ),
        },
    );
}

fn ensure_m5_block_disk_image() -> Result<PathBuf, XtaskError> {
    let path = workspace_root().join("target").join("m5-block.img");
    if !path.is_file() {
        let file = fs::File::create(&path)?;
        file.set_len(M5_BLOCK_DISK_BYTES)?;
    }
    Ok(path)
}

fn parse_m5_cli_options(args: &[OsString]) -> Result<M5CliOptions, XtaskError> {
    let mut options = M5CliOptions::default();
    for arg in args {
        if arg == OsStr::new("--keep-disk") {
            options.keep_disk = true;
            continue;
        }
        if arg == OsStr::new("--reuse-disk") {
            options.reuse_disk = true;
            continue;
        }
        return Err(XtaskError::InvalidOption(
            arg.to_string_lossy().into_owned(),
        ));
    }
    Ok(options)
}

fn append_m5_disk_args(qemu: &mut Command, m5_data_disk: &Path) {
    qemu.arg("-drive")
        .arg(format!(
            "if=none,format=raw,id={},file={}",
            M5_QEMU_DISK_ID,
            m5_data_disk.display()
        ))
        .arg("-device")
        .arg(M5_QEMU_DEVICE);
}

fn append_m7_net_args(qemu: &mut Command, port: u16) {
    qemu.arg("-netdev")
        .arg(format!("socket,id=n0,connect=127.0.0.1:{port}"))
        .arg("-device")
        .arg(M7_QEMU_NET_DEVICE);
}

fn m5_fixture_dir() -> PathBuf {
    workspace_root().join("target").join("m5")
}

fn m5_data_disk_path() -> PathBuf {
    m5_fixture_dir().join(M5_DATA_DISK_FILENAME)
}

fn ensure_m5_disk_path_is_test_owned(path: &Path) -> Result<(), XtaskError> {
    if path.parent() != Some(m5_fixture_dir().as_path())
        || path.file_name() != Some(OsStr::new(M5_DATA_DISK_FILENAME))
    {
        return Err(XtaskError::UnsafePath(path.to_path_buf()));
    }
    Ok(())
}

fn create_m5_data_disk_image() -> Result<(), XtaskError> {
    let disk = m5_data_disk_path();
    if disk.is_file() {
        let actual = fs::metadata(&disk)?.len();
        if actual != M5_DATA_DISK_SIZE_BYTES {
            return Err(XtaskError::InvalidDiskSize {
                path: disk,
                expected: M5_DATA_DISK_SIZE_BYTES,
                actual,
            });
        }
        return Ok(());
    }
    if let Some(parent) = disk.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut image = fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&disk)?;
    image.set_len(M5_DATA_DISK_SIZE_BYTES)?;
    image.flush()?;
    println!(
        "[M5.H] created data disk {} ({} bytes)",
        disk.display(),
        M5_DATA_DISK_SIZE_BYTES
    );
    Ok(())
}

fn prepare_m5_data_disk_image(reuse_existing: bool) -> Result<(), XtaskError> {
    let disk = m5_data_disk_path();
    ensure_m5_disk_path_is_test_owned(&disk)?;
    if reuse_existing && disk.is_file() {
        let actual = fs::metadata(&disk)?.len();
        if actual != M5_DATA_DISK_SIZE_BYTES {
            return Err(XtaskError::InvalidDiskSize {
                path: disk.clone(),
                expected: M5_DATA_DISK_SIZE_BYTES,
                actual,
            });
        }
        system_boot::check_data_disk_store_format(&disk)?;
        println!(
            "[M5.H] reusing data disk {} ({} bytes)",
            disk.display(),
            actual
        );
        return Ok(());
    }
    reset_m5_data_disk_image()
}

fn remove_m5_data_disk_image() -> Result<(), XtaskError> {
    let disk = m5_data_disk_path();
    ensure_m5_disk_path_is_test_owned(&disk)?;
    if disk.exists() && !disk.is_file() {
        return Err(XtaskError::UnsafePath(disk));
    }
    if disk.is_file() {
        fs::remove_file(&disk)?;
    }
    Ok(())
}

fn reset_m5_data_disk_image() -> Result<(), XtaskError> {
    remove_m5_data_disk_image()?;
    create_m5_data_disk_image()
}

fn finalize_m5_disk_lifecycle(
    run_result: Result<(), XtaskError>,
    keep_disk: bool,
) -> Result<(), XtaskError> {
    if keep_disk {
        return run_result;
    }
    let cleanup_result = remove_m5_data_disk_image();
    match (run_result, cleanup_result) {
        (Err(error), _) => Err(error),
        (Ok(()), Err(error)) => Err(error),
        (Ok(()), Ok(())) => Ok(()),
    }
}

fn inspect_m5_data_disk_image() -> Result<(), XtaskError> {
    let disk = m5_data_disk_path();
    if !disk.exists() {
        println!("[M5.H] disk missing: {}", disk.display());
        return Ok(());
    }
    let metadata = fs::metadata(&disk)?;
    println!(
        "[M5.H] disk: {} bytes={} expected={} sentinel_offset={}",
        disk.display(),
        metadata.len(),
        M5_DATA_DISK_SIZE_BYTES,
        M5_HOST_SENTINEL_OFFSET
    );
    Ok(())
}

fn write_m5_host_sentinel(path: &Path) -> Result<(), XtaskError> {
    ensure_m5_disk_path_is_test_owned(path)?;
    let mut file = fs::OpenOptions::new().read(true).write(true).open(path)?;
    file.seek(SeekFrom::Start(M5_HOST_SENTINEL_OFFSET))?;
    file.write_all(M5_HOST_SENTINEL)?;
    file.flush()?;
    Ok(())
}

fn read_m5_host_sentinel(path: &Path) -> Result<Vec<u8>, XtaskError> {
    ensure_m5_disk_path_is_test_owned(path)?;
    let mut file = fs::OpenOptions::new().read(true).open(path)?;
    file.seek(SeekFrom::Start(M5_HOST_SENTINEL_OFFSET))?;
    let mut sentinel = vec![0u8; M5_HOST_SENTINEL.len()];
    file.read_exact(&mut sentinel)?;
    Ok(sentinel)
}

/// Every kernel cargo invocation embeds both service programs (`kernel/build.rs`), including
/// host tests that run before `build_kernel`; the build that launches init (no feature but
/// `gdb-entry`) embeds init as well.
fn ensure_embedded_service_programs() -> Result<(), XtaskError> {
    build_storage_userspace(true)?;
    build_network_userspace(true)?;
    build_init_userspace(true)?;
    build_console_userspace(true)?;
    build_desktop_userspace()?;
    // #389: the native program table's images, embedded with native spawn.
    build_native_userspace_bin("clean-slate-programs", "clean-slate-hello-userspace")?;
    build_native_userspace_bin("clean-slate-hostile", "clean-slate-hostile-userspace")?;
    Ok(())
}

fn build_kernel(release: bool, debug_entry: bool, features: &[&str]) -> Result<(), XtaskError> {
    ensure_embedded_service_programs()?;

    let mut cmd = Command::new("cargo");
    cmd.current_dir(workspace_root())
        .arg("build")
        .arg("-p")
        .arg(KERNEL_PACKAGE)
        .arg("--target")
        .arg(KERNEL_TARGET);

    if release {
        cmd.arg("--release");
    }
    let mut feature_list = Vec::new();
    if debug_entry {
        feature_list.push("gdb-entry");
    }
    feature_list.extend(features.iter().copied());
    if !feature_list.is_empty() {
        cmd.arg("--features").arg(feature_list.join(","));
    }

    run_build_command(&mut cmd)
}

fn cargo_target_dir() -> PathBuf {
    env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| workspace_root().join("target"))
}

fn kernel_artifact(release: bool) -> PathBuf {
    let profile = if release { "release" } else { "debug" };
    cargo_target_dir()
        .join(KERNEL_TARGET)
        .join(profile)
        .join(format!("{KERNEL_PACKAGE}.efi"))
}

fn find_ovmf() -> Result<OvmfPaths, XtaskError> {
    let env_ovmf = ovmf_from_env(env::var_os("OVMF_CODE"), env::var_os("OVMF_VARS"));
    if let Some(ovmf) = env_ovmf {
        if ovmf.code.is_file() && ovmf.vars_template.is_file() {
            let vars_template = resolve_ovmf_vars_template(&ovmf.code, &ovmf.vars_template);
            return Ok(OvmfPaths {
                code: ovmf.code,
                vars_template,
            });
        }
        return Err(XtaskError::MissingOvmf);
    }

    let candidates = [
        OvmfPaths {
            code: PathBuf::from("/usr/share/OVMF/OVMF_CODE.fd"),
            vars_template: PathBuf::from("/usr/share/OVMF/OVMF_VARS.fd"),
        },
        OvmfPaths {
            code: PathBuf::from("/usr/share/OVMF/OVMF_CODE_4M.fd"),
            vars_template: PathBuf::from("/usr/share/OVMF/OVMF_VARS_4M.fd"),
        },
        OvmfPaths {
            code: PathBuf::from("/usr/share/edk2/ovmf/OVMF_CODE.fd"),
            vars_template: PathBuf::from("/usr/share/edk2/ovmf/OVMF_VARS.fd"),
        },
        OvmfPaths {
            code: PathBuf::from("/usr/share/edk2-ovmf/x64/OVMF_CODE.fd"),
            vars_template: PathBuf::from("/usr/share/edk2-ovmf/x64/OVMF_VARS.fd"),
        },
    ];

    select_ovmf_from_candidates(candidates).ok_or(XtaskError::MissingOvmf)
}

fn workspace_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask in workspace")
}

fn run_gen_raster_font(trailing_args: &[OsString]) -> Result<(), XtaskError> {
    let root = workspace_root();
    let bdf_path = trailing_args
        .first()
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("raster/fonts/spleen-8x16.bdf"));
    let out_path = root.join("raster/src/font/spleen_8x16.rs");
    let bdf = fs::read_to_string(&bdf_path)
        .map_err(|e| XtaskError::InvalidCommand(format!("read {}: {e}", bdf_path.display())))?;
    let generated = raster_font::generate(&bdf).map_err(XtaskError::InvalidCommand)?;
    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| XtaskError::InvalidCommand(format!("create {}: {e}", parent.display())))?;
    }
    fs::write(&out_path, generated)
        .map_err(|e| XtaskError::InvalidCommand(format!("write {}: {e}", out_path.display())))?;
    let status = Command::new("rustfmt")
        .arg(&out_path)
        .status()
        .map_err(|e| XtaskError::InvalidCommand(format!("rustfmt {}: {e}", out_path.display())))?;
    if !status.success() {
        return Err(XtaskError::InvalidCommand(format!(
            "rustfmt {} failed with {}",
            out_path.display(),
            status
        )));
    }
    Ok(())
}

fn run_command(command: &mut Command) -> Result<(), XtaskError> {
    let command_display = format!(
        "{} {}",
        command.get_program().to_string_lossy(),
        command
            .get_args()
            .map(|arg| arg.to_string_lossy())
            .collect::<Vec<_>>()
            .join(" ")
    );
    let status = command.status()?;
    if status.success() || status.code() == Some(QEMU_DEBUG_EXIT_SUCCESS) {
        Ok(())
    } else {
        Err(XtaskError::CommandFailed {
            command: command_display,
            status: status.to_string(),
        })
    }
}

/// Cold CI builds of the kernel or a userspace image finish well inside this bound; it
/// exists so no acceptance phase can hang indefinitely.
const BUILD_COMMAND_TIMEOUT: Duration = Duration::from_secs(20 * 60);
const HOST_TEST_COMMAND_TIMEOUT: Duration = Duration::from_secs(15 * 60);

fn run_build_command(command: &mut Command) -> Result<(), XtaskError> {
    run_timed_command(command, BUILD_COMMAND_TIMEOUT)
}

fn run_host_test_command(command: &mut Command) -> Result<(), XtaskError> {
    run_timed_command(command, HOST_TEST_COMMAND_TIMEOUT)
}

fn run_timed_command(command: &mut Command, timeout: Duration) -> Result<(), XtaskError> {
    let start = std::time::Instant::now();
    let command_display = format!(
        "{} {}",
        command.get_program().to_string_lossy(),
        command
            .get_args()
            .map(|arg| arg.to_string_lossy())
            .collect::<Vec<_>>()
            .join(" ")
    );
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command.spawn()?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| std::io::Error::other("failed to capture child stdout"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| std::io::Error::other("failed to capture child stderr"))?;
    let (tx, rx) = mpsc::channel();
    let stdout_handle = spawn_output_reader(stdout, false, tx.clone());
    let stderr_handle = spawn_output_reader(stderr, true, tx);
    let mut output = String::new();
    let mut readers_finished = 0usize;
    let mut child_status = None;

    loop {
        if start.elapsed() >= timeout {
            terminate_child(&mut child)?;
            let _ = child.wait();
            join_output_reader(stdout_handle);
            join_output_reader(stderr_handle);
            drain_output_events(&rx, &mut output);
            return Err(XtaskError::CommandTimedOut {
                command: command_display,
                timeout: timeout.as_secs(),
                context: timeout_context(&output, None),
            });
        }

        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok(OutputEvent::Chunk(chunk)) => {
                if chunk.is_stderr {
                    eprint!("{}", chunk.text);
                } else {
                    print!("{}", chunk.text);
                }
                output.push_str(&chunk.text);
            }
            Ok(OutputEvent::Finished) => readers_finished += 1,
            Ok(OutputEvent::ReadError(error)) => {
                terminate_child(&mut child).ok();
                let _ = child.wait();
                join_output_reader(stdout_handle);
                join_output_reader(stderr_handle);
                return Err(XtaskError::Io(error));
            }
            Ok(OutputEvent::DriverWake) | Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => readers_finished = 2,
        }

        if child_status.is_none() {
            child_status = child.try_wait()?;
        }
        if readers_finished == 2 && child_status.is_some() {
            break;
        }
    }

    join_output_reader(stdout_handle);
    join_output_reader(stderr_handle);
    drain_output_events(&rx, &mut output);

    let status = child_status.unwrap_or(child.wait()?);
    if status.success() || status.code() == Some(QEMU_DEBUG_EXIT_SUCCESS) {
        Ok(())
    } else {
        Err(XtaskError::CommandFailed {
            command: command_display,
            status: status.to_string(),
        })
    }
}
/// Host arrival of every probe `wall start` marker, stamped by the output
/// reader thread when the chunk completing the marker was read.
#[derive(Default)]
struct NanosleepWallClock {
    starts: Vec<std::time::Instant>,
    next_search: usize,
}

impl NanosleepWallClock {
    fn observe(&mut self, output: &str, received_at: std::time::Instant) {
        while let Some(offset) = output
            .get(self.next_search..)
            .and_then(|rest| rest.find(M9_RUNTIME_WALL_START))
        {
            self.starts.push(received_at);
            self.next_search += offset + M9_RUNTIME_WALL_START.len();
        }
        // The rest holds no marker, so the next one can start at most this far back.
        self.next_search = self.next_search.max(rescan_from(
            output,
            output.len(),
            M9_RUNTIME_WALL_START.len(),
        ));
    }

    fn validate(self, serial: &str) -> Result<(), XtaskError> {
        let (Some(first), Some(last)) = (self.starts.first(), self.starts.last()) else {
            return Err(XtaskError::MissingMarker(M9_RUNTIME_WALL_START.to_owned()));
        };
        validate_nanosleep_wall_clock(
            self.starts.len(),
            last.duration_since(*first),
            &parse_wall_brackets(serial)?,
        )
    }
}

/// One `[M9.J] nanosleep wall` kernel line: the guest TSC span of the
/// probe's five 200 ms sleeps and the guest monotonic time of its start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct WallBracket {
    tsc_ns: u64,
    start_ns: u64,
}

fn wall_field(line: &str, name: &str) -> Result<u64, XtaskError> {
    line.split_whitespace()
        .find_map(|token| token.strip_prefix(name))
        .ok_or_else(|| XtaskError::MissingMarker(format!("wall {name}")))?
        .parse::<u64>()
        .map_err(|_| XtaskError::MissingMarker(format!("wall {name} parse")))
}

fn parse_wall_brackets(serial: &str) -> Result<Vec<WallBracket>, XtaskError> {
    const PREFIX: &str = "[M9.J] nanosleep wall irq_ticks=";
    serial
        .split(PREFIX)
        .skip(1)
        .map(|rest| {
            let line = rest.lines().next().unwrap_or(rest);
            Ok(WallBracket {
                tsc_ns: wall_field(line, "tsc_ns=")?,
                start_ns: wall_field(line, "start_ns=")?,
            })
        })
        .collect()
}

/// Every line the runtime probe writes, one `write(2)` each, per cycle.
const M9_RUNTIME_PROBE_LINES: [&str; 9] = [
    "[M9.J] nanosleep wall start",
    "[M9.J] nanosleep wall end",
    "[M9.J] fs base survives switch",
    "[M9.J] brk ok",
    "[M9.J] mmap ok",
    "[M9.J] uname=Linux",
    "[M9.J] signals ok",
    "[M9.J] poll timeout ok",
    "[M9.J] probe done",
];

/// A serial line opens with a four-character tag such as `[M9.J]` or `[LNX ]`.
fn starts_with_serial_tag(line: &str) -> bool {
    let bytes = line.as_bytes();
    bytes.len() >= 6
        && bytes[0] == b'['
        && bytes[5] == b']'
        && !bytes[1..5].contains(&b'[')
        && !bytes[1..5].contains(&b']')
}

/// Byte-exact check of the probe's own output (#175): a write whose length overruns
/// its string leaks the next string's first bytes onto serial. Each probe line must
/// appear whole, once per cycle, and the line after it must start with a clean tag,
/// so leaked bytes cannot hide in front of the next kernel or probe line.
fn validate_m9_runtime_probe_lines(serial: &str) -> Result<(), XtaskError> {
    let lines: Vec<&str> = serial
        .split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
        .collect();
    let cycles = lines
        .iter()
        .filter(|line| line.starts_with("[M9.J] cycle="))
        .count();
    if cycles == 0 {
        return Err(XtaskError::MissingMarker("[M9.J] cycle=".to_owned()));
    }
    for (index, line) in lines.iter().enumerate() {
        if let Some(offset) = line.find("[M9.J]") {
            if offset != 0 || line[offset + 1..].contains("[M9.J]") {
                return Err(XtaskError::InvalidCommand(format!(
                    "m9 runtime serial line has bytes around an [M9.J] marker: {line:?}"
                )));
            }
        }
        if !M9_RUNTIME_PROBE_LINES.contains(line) {
            continue;
        }
        match lines.get(index + 1) {
            Some(next) if starts_with_serial_tag(next) => {}
            next => {
                return Err(XtaskError::InvalidCommand(format!(
                    "m9 runtime probe line {line:?} is followed by stray bytes: {next:?}"
                )));
            }
        }
    }
    for expected in M9_RUNTIME_PROBE_LINES {
        let exact = lines.iter().filter(|line| **line == expected).count();
        if exact != cycles {
            return Err(XtaskError::InvalidCommand(format!(
                "m9 runtime probe line {expected:?} appears exactly {exact} times for {cycles} cycles"
            )));
        }
    }
    Ok(())
}

/// The low-VA fixture's only output, byte-exact: one whole line, and the next line
/// starts with a clean tag (an overrunning write length leaked a NUL there, #175).
fn validate_m9_low_va_hello_line(serial: &str) -> Result<(), XtaskError> {
    const HELLO: &str = "M9 low VA ok.";
    let lines: Vec<&str> = serial
        .split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
        .collect();
    let exact: Vec<usize> = (0..lines.len())
        .filter(|&index| lines[index] == HELLO)
        .collect();
    let [index] = exact[..] else {
        return Err(XtaskError::InvalidCommand(format!(
            "m9 low-va serial has {} exact {HELLO:?} lines, expected 1",
            exact.len()
        )));
    };
    match lines.get(index + 1) {
        Some(next) if starts_with_serial_tag(next) => Ok(()),
        next => Err(XtaskError::InvalidCommand(format!(
            "m9 low-va hello line is followed by stray bytes: {next:?}"
        ))),
    }
}

/// Guest-requested span of each probe wall bracket: five 200 ms nanosleeps.
const M9_RUNTIME_WALL_REQUESTED: Duration = Duration::from_secs(1);
/// Largest difference, either way, between the host and guest spans from the
/// first to the last probe `wall start` marker (seven probe cycles, about
/// 7.5 s solo and 9-10 s under load).
///
/// Guest sleep precision is asserted in the kernel against guest TSC (see
/// docs/M9.md, "Timed wait latency"). This host comparison only rejects fake
/// time: a guest clock running fast would let short real sleeps look long
/// enough to the guest, and a slow one would stretch them. Under QEMU TCG the
/// guest TSC is host time, so the spans differ only by the TSC calibration
/// error and by how late each marker crosses serial -> QEMU stdout -> the
/// reader thread, which stamps it. Measured host-minus-guest: -0.46 to
/// -0.14 ms over 30 solo runs, -0.94 to +5.0 ms over 30 runs with every host
/// CPU busy. 20 ms is 4x the worst of those and still rejects any guest clock
/// more than ~0.3% off, such as IRQ-tick time (the tick rate follows host
/// timer resolution) or the 0.06-0.35% low TSC calibration seen before the
/// calibration took its window from one warm sampling routine.
const M9_RUNTIME_WALL_SKEW_MAX: Duration = Duration::from_millis(20);

fn validate_nanosleep_wall_clock(
    host_marks: usize,
    host: Duration,
    brackets: &[WallBracket],
) -> Result<(), XtaskError> {
    let (Some(first), Some(last)) = (brackets.first(), brackets.last()) else {
        return Err(XtaskError::MissingMarker(
            "[M9.J] nanosleep wall irq_ticks=".to_owned(),
        ));
    };
    if brackets.len() < 2 || host_marks != brackets.len() {
        return Err(XtaskError::InvalidCommand(format!(
            "m9 runtime wall: {host_marks} host start markers for {} guest brackets (need at least 2, equal)",
            brackets.len()
        )));
    }
    if let Some(short) = brackets
        .iter()
        .find(|bracket| Duration::from_nanos(bracket.tsc_ns) < M9_RUNTIME_WALL_REQUESTED)
    {
        return Err(XtaskError::InvalidCommand(format!(
            "m9 runtime guest wall bracket {:?} shorter than requested {M9_RUNTIME_WALL_REQUESTED:?}",
            Duration::from_nanos(short.tsc_ns)
        )));
    }
    let guest = Duration::from_nanos(last.start_ns.saturating_sub(first.start_ns));
    if guest > host + M9_RUNTIME_WALL_SKEW_MAX {
        return Err(XtaskError::InvalidCommand(format!(
            "m9 runtime guest span {guest:?} exceeds host span {host:?} by more than {M9_RUNTIME_WALL_SKEW_MAX:?}: guest time ran faster than host time"
        )));
    }
    if host > guest + M9_RUNTIME_WALL_SKEW_MAX {
        return Err(XtaskError::InvalidCommand(format!(
            "m9 runtime host span {host:?} exceeds guest span {guest:?} by more than {M9_RUNTIME_WALL_SKEW_MAX:?}: guest time ran slower than host time"
        )));
    }
    let host_minus_guest_ms = (host.as_secs_f64() - guest.as_secs_f64()) * 1000.0;
    println!(
        "m9 runtime nanosleep wall: brackets={} host_span={host:?} guest_span={guest:?} host_minus_guest_ms={host_minus_guest_ms:.3}",
        brackets.len()
    );
    Ok(())
}

#[cfg(test)]
mod runtime_probe_line_tests {
    use super::validate_m9_runtime_probe_lines;

    const CLEAN_CYCLE: &str = "[M9.J] nanosleep wall start\n\
        [M9.J] nanosleep 200ms tsc_ns=200293252\n\
        [M9.J] nanosleep wall irq_ticks=642 tsc_ns=1007996318 start_ns=123498216\n\
        [M9.J] nanosleep wall end\n\
        [M9.J] fs base survives switch\n\
        [M9.J] brk ok\n\
        [M9.J] mmap ok\n\
        [M9.J] uname=Linux\n\
        [M9.J] signals ok\n\
        [M9.J] poll timeout ok\n\
        [M9.J] probe done\n\
        [LNX ] exit pid=1 status=0\n\
        [M9.J] cycle=0 mem=0 sig=0 poll=0 fd=0\n";

    #[test]
    fn accepts_exact_probe_lines() {
        validate_m9_runtime_probe_lines(CLEAN_CYCLE).unwrap();
        validate_m9_runtime_probe_lines(&CLEAN_CYCLE.replace('\n', "\r\n")).unwrap();
        validate_m9_runtime_probe_lines(&CLEAN_CYCLE.repeat(2)).unwrap();
    }

    /// Serial shape of the #175 overrun: each write carried the first bytes of
    /// the next string in `.rodata`.
    #[test]
    fn rejects_overrun_bytes_before_next_line() {
        let leaked = CLEAN_CYCLE.replace("[M9.J] brk ok\n", "[M[M9.J] brk ok\n[M9");
        assert!(validate_m9_runtime_probe_lines(&leaked).is_err());
        let done_leak = CLEAN_CYCLE.replace("[LNX ] exit", "[M[LNX ] exit");
        assert!(validate_m9_runtime_probe_lines(&done_leak).is_err());
        let suffix = CLEAN_CYCLE.replace("[M9.J] signals ok\n", "[M9.J] signals okX\n");
        assert!(validate_m9_runtime_probe_lines(&suffix).is_err());
    }

    #[test]
    fn low_va_hello_line_is_byte_exact() {
        use super::validate_m9_low_va_hello_line;
        let clean = "[M9.0] write observed\r\nM9 low VA ok.\r\n[LNX ] exit pid=2 status=0\r\n";
        validate_m9_low_va_hello_line(clean).unwrap();
        let nul_leak = clean.replace("\r\n[LNX ]", "\r\n\0[LNX ]");
        assert!(validate_m9_low_va_hello_line(&nul_leak).is_err());
        assert!(validate_m9_low_va_hello_line("[M9.0] PASS\n").is_err());
    }

    #[test]
    fn rejects_missing_or_extra_probe_lines() {
        let missing = CLEAN_CYCLE.replace("[M9.J] uname=Linux\n", "");
        assert!(validate_m9_runtime_probe_lines(&missing).is_err());
        let extra = CLEAN_CYCLE.replace("[M9.J] mmap ok\n", "[M9.J] mmap ok\n[M9.J] mmap ok\n");
        assert!(validate_m9_runtime_probe_lines(&extra).is_err());
        assert!(validate_m9_runtime_probe_lines("[M9.J] probe done\n[LNX ] exit\n").is_err());
    }
}

#[cfg(test)]
mod m10_input_count_tests {
    use super::validate_m10_input_counts;

    const CLEAN: &str = "[M10.input] init settled kbd=ready mouse=ready ms=3 readiness_changes=2 timeouts_armed=0\r\n\
        [M10.input] routed kbd_bytes=18 irq1=18 aux_bytes=24 irq12=24 spurious=0 port_reads=42\r\n\
        [M10.input] queue full len=128 pending_dropped=4 wake_edges=+1\r\n\
        [M10.input] idle ms=300 ticks=30 irqs=+0 port_accesses=+0\r\n";

    #[test]
    fn accepts_matching_counts() {
        validate_m10_input_counts(CLEAN).unwrap();
    }

    #[test]
    fn rejects_counts_that_do_not_match_the_injected_bytes() {
        for (from, to) in [
            ("irq1=18", "irq1=17"),
            ("irq12=24", "irq12=25"),
            ("spurious=0", "spurious=1"),
            ("port_reads=42", "port_reads=43"),
            ("kbd_bytes=18 irq1=18", "kbd_bytes=0 irq1=0"),
            ("wake_edges=+1", "wake_edges=+2"),
            ("irqs=+0", "irqs=+1"),
            ("port_accesses=+0", "port_accesses=+3"),
            ("irq12=24 ", ""),
            ("timeouts_armed=0", "timeouts_armed=1"),
            (" timeouts_armed=0", ""),
        ] {
            let bad = CLEAN.replace(from, to);
            assert!(validate_m10_input_counts(&bad).is_err(), "{from} -> {to}");
        }
        assert!(validate_m10_input_counts("[M10.input] PASS\n").is_err());
    }
}

#[cfg(test)]
mod nanosleep_wall_clock_tests {
    use super::{parse_wall_brackets, validate_nanosleep_wall_clock, WallBracket};
    use std::time::Duration;

    const SAMPLE: &str =
        "[M9.J] nanosleep wall irq_ticks=700 tsc_ns=1005000000 start_ns=2000000000\r\n\
        [LNX ] exit pid=1 status=0\n\
        [M9.J] nanosleep wall irq_ticks=650 tsc_ns=1170000000 start_ns=11000000000\n";

    fn brackets() -> Vec<WallBracket> {
        parse_wall_brackets(SAMPLE).unwrap()
    }

    #[test]
    fn parses_every_wall_bracket() {
        assert_eq!(
            brackets(),
            [
                WallBracket {
                    tsc_ns: 1_005_000_000,
                    start_ns: 2_000_000_000
                },
                WallBracket {
                    tsc_ns: 1_170_000_000,
                    start_ns: 11_000_000_000
                },
            ]
        );
        assert!(parse_wall_brackets("[M9.J] nanosleep wall irq_ticks=1 tsc_ns=5\n").is_err());
    }

    #[test]
    fn accepts_marker_delivery_jitter() {
        validate_nanosleep_wall_clock(2, Duration::from_millis(9_000), &brackets()).unwrap();
        validate_nanosleep_wall_clock(2, Duration::from_millis(8_980), &brackets()).unwrap();
        validate_nanosleep_wall_clock(2, Duration::from_millis(9_020), &brackets()).unwrap();
    }

    #[test]
    fn rejects_guest_bracket_shorter_than_request() {
        let short = SAMPLE.replace("tsc_ns=1170000000", "tsc_ns=999999999");
        let short = parse_wall_brackets(&short).unwrap();
        assert!(validate_nanosleep_wall_clock(2, Duration::from_millis(9_000), &short).is_err());
    }

    #[test]
    fn rejects_guest_time_faster_than_host() {
        assert!(
            validate_nanosleep_wall_clock(2, Duration::from_millis(8_979), &brackets()).is_err()
        );
        assert!(
            validate_nanosleep_wall_clock(2, Duration::from_millis(4_500), &brackets()).is_err()
        );
    }

    #[test]
    fn rejects_guest_time_slower_than_host() {
        assert!(
            validate_nanosleep_wall_clock(2, Duration::from_millis(9_021), &brackets()).is_err()
        );
    }

    #[test]
    fn rejects_missing_or_unmatched_markers() {
        assert!(
            validate_nanosleep_wall_clock(1, Duration::from_millis(9_000), &brackets()).is_err()
        );
        assert!(validate_nanosleep_wall_clock(1, Duration::ZERO, &brackets()[..1]).is_err());
        assert!(validate_nanosleep_wall_clock(0, Duration::ZERO, &[]).is_err());
    }
}

/// Lines of trailing output quoted in a timeout error.
const TIMEOUT_TAIL_LINES: usize = 3;
const TIMEOUT_TAIL_LINE_CHARS: usize = 160;

/// Suffix for [`XtaskError::CommandTimedOut`]: the marker still awaited and the last
/// non-empty output lines, on one line so failure excerpts keep it.
fn timeout_context(output: &str, pending_marker: Option<&str>) -> String {
    let mut context = String::new();
    if let Some(marker) = pending_marker {
        context.push_str(&format!("; waiting for `{marker}`"));
    }
    let mut tail: Vec<String> = output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .rev()
        .take(TIMEOUT_TAIL_LINES)
        .map(|line| {
            format!(
                "`{}`",
                line.chars()
                    .take(TIMEOUT_TAIL_LINE_CHARS)
                    .collect::<String>()
            )
        })
        .collect();
    tail.reverse();
    if tail.is_empty() {
        context.push_str("; no output");
    } else {
        context.push_str("; last output: ");
        context.push_str(&tail.join(" | "));
    }
    context
}

/// For a timeout error: whether QEMU, started at `start`, had exited, and how long it ran.
fn qemu_at_timeout(exited: Option<ExitStatus>, start: Instant) -> String {
    let state = match exited {
        Some(status) => format!("QEMU had exited: {status}"),
        None => "QEMU was still running".to_owned(),
    };
    format!("; {state}; elapsed {:.1}s", start.elapsed().as_secs_f64())
}

/// Makes `copy`, a copy of `output` as it was at an earlier read, a copy of it now. `output` only
/// grows, so what `copy` holds is its beginning and only the rest is copied.
fn append_new_output(copy: &mut String, output: &str) {
    copy.push_str(&output[copy.len()..]);
}

/// What an acceptance loop that has not passed yet handles next.
enum NextEvent {
    Event(OutputEvent),
    /// Nothing arrived within the poll interval.
    Idle,
    /// Every sender is gone.
    Disconnected,
    /// The deadline has passed and no output read before it is left. Holds the first output
    /// read at or after the deadline, if one was taken.
    Deadline(Option<OutputChunk>),
}

/// The next event for an acceptance loop that has not passed. The deadline bounds QEMU, not the
/// loop (#720): one rule decides, before and after the deadline, that output read before it is
/// matched and output read at or after it is not, so an awaited marker that arrived in time is
/// never reported as missing however far behind the loop runs, and a guest that keeps printing
/// still times out. Past the deadline the loop drains only what is already queued: a reader's
/// end is still admitted (it follows that reader's last output), and a driver wake is dropped
/// without running the driver, which does not act after the deadline.
fn next_acceptance_event(rx: &mpsc::Receiver<OutputEvent>, deadline: Instant) -> NextEvent {
    let now = Instant::now();
    let event = if now < deadline {
        match rx.recv_timeout((deadline - now).min(Duration::from_millis(50))) {
            Ok(event) => event,
            Err(mpsc::RecvTimeoutError::Timeout) => return NextEvent::Idle,
            Err(mpsc::RecvTimeoutError::Disconnected) => return NextEvent::Disconnected,
        }
    } else {
        loop {
            match rx.try_recv() {
                Ok(OutputEvent::DriverWake) => {}
                Ok(event) => break event,
                Err(_) => return NextEvent::Deadline(None),
            }
        }
    };
    match event {
        OutputEvent::Chunk(chunk) if chunk.received_at >= deadline => {
            NextEvent::Deadline(Some(chunk))
        }
        event => NextEvent::Event(event),
    }
}

/// Whether `pass_marker` is in the text `output` gained since the previous call, `scanned`
/// being how much of it that call saw. A marker split across reads is found once complete.
fn pass_marker_arrived(output: &str, scanned: &mut usize, pass_marker: &str) -> bool {
    let from = rescan_from(output, *scanned, pass_marker.len());
    *scanned = output.len();
    output[from..].contains(pass_marker)
}

/// When an acceptance loop matched one marker step, from QEMU's start.
struct MarkerSeen {
    step: usize,
    /// When the read holding the marker's last byte arrived.
    read: Duration,
    /// When the loop matched it; later than `read` by how far the loop ran behind.
    matched: Duration,
}

/// One line per matched marker step, so a slow run's timeline can be read from its log (#720).
fn print_markers_seen(tracker: &MarkerTracker<'_>, seen: &[MarkerSeen]) {
    if !seen.is_empty() {
        // The guest's last line may be unterminated.
        println!();
    }
    for marker in seen {
        // The marker is quoted so its tag (`[M9.8] PASS`, `[FAIL] …`) never starts a line or
        // stands as a bare token of xtask's own output.
        println!(
            "[XTASK] marker {}/{} read at {:.1}s, matched at {:.1}s: marker={:?}",
            marker.step + 1,
            tracker.step_count(),
            marker.read.as_secs_f64(),
            marker.matched.as_secs_f64(),
            tracker.step_label(marker.step)
        );
    }
}

/// Mid-run hooks for [`run_driven_acceptance_command`]. Every hook runs on
/// the acceptance loop's thread, so serial capture keeps buffering in the
/// reader threads while a hook blocks on a bounded QMP call.
trait AcceptanceDriver {
    /// Extra QEMU arguments, appended after the lane's own.
    fn qemu_args(&self) -> Vec<String> {
        Vec::new()
    }
    /// Called once, right after QEMU is spawned.
    fn start(&mut self, _wake: DriverWake) -> Result<(), XtaskError> {
        Ok(())
    }
    /// Called with each stdout chunk until the lane passes.
    fn on_serial(&mut self, _text: &str, _deadline: Instant) -> Result<(), XtaskError> {
        Ok(())
    }
    /// Called when the driver's own background work asked to be run.
    fn on_wake(&mut self, _deadline: Instant) -> Result<(), XtaskError> {
        Ok(())
    }
    /// Called after the markers pass and before xtask stops QEMU; captures
    /// that must see the final frame run here at the latest.
    fn before_teardown(&mut self, _deadline: Instant) -> Result<(), XtaskError> {
        Ok(())
    }
    /// Called when QEMU exited on its own with a success status.
    fn after_exit(&mut self, _status: ExitStatus) -> Result<(), XtaskError> {
        Ok(())
    }
    /// What the driver is waiting for, quoted in timeout errors.
    fn pending(&self) -> Option<String> {
        None
    }
    /// Whether the guest is this kernel, so a pass requires its boot banner
    /// ([`guest_reboot::GuestRebootDetector::require_kernel_banner`]). Only a non-kernel
    /// fixture guest returns `false`.
    fn boots_kernel(&self) -> bool {
        true
    }
    /// Releases the driver's connections; runs on every exit path.
    fn shutdown(&mut self) {}
}

struct NoDriver;

impl AcceptanceDriver for NoDriver {}

/// Re-enters the acceptance loop from a driver's helper thread.
struct DriverWake(mpsc::Sender<OutputEvent>);

impl DriverWake {
    fn wake(&self) {
        let _ = self.0.send(OutputEvent::DriverWake);
    }
}

/// Declared after the QEMU child so it drops, and shuts the driver down,
/// before the child is killed and reaped.
struct ShutdownOnDrop<'a>(&'a mut dyn AcceptanceDriver);

impl Drop for ShutdownOnDrop<'_> {
    fn drop(&mut self) {
        self.0.shutdown();
    }
}

/// Prints `[QEMU] version=…` before every QEMU boot, so each lane's transcript names the emulator it
/// ran on. `--version` runs once per xtask process; a failure to run it is reported, not fatal.
fn announce_qemu_version(command: &Command) {
    let program = Path::new(command.get_program());
    let is_qemu = program
        .file_stem()
        .and_then(OsStr::to_str)
        .is_some_and(|stem| stem.starts_with("qemu-system"));
    if !is_qemu {
        return;
    }
    static VERSION: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let version = VERSION.get_or_init(|| match Command::new(program).arg("--version").output() {
        Ok(output) => qemu_version(&String::from_utf8_lossy(&output.stdout))
            .unwrap_or("unknown (no version line)")
            .to_owned(),
        Err(error) => format!("unknown ({error})"),
    });
    println!("[QEMU] version={version}");
}

/// The text after `QEMU emulator version ` in `qemu-system-* --version` output.
fn qemu_version(stdout: &str) -> Option<&str> {
    stdout
        .lines()
        .find_map(|line| line.trim().strip_prefix("QEMU emulator version "))
}

fn run_acceptance_command(
    command: &mut Command,
    marker_set: MarkerSet<'static>,
    timeout: Duration,
) -> Result<(), XtaskError> {
    run_driven_acceptance_command(command, marker_set, timeout, &mut NoDriver).map(drop)
}

/// [`run_acceptance_command`] with mid-run hooks; returns the captured output.
fn run_driven_acceptance_command(
    command: &mut Command,
    marker_set: MarkerSet<'static>,
    timeout: Duration,
    driver: &mut dyn AcceptanceDriver,
) -> Result<String, XtaskError> {
    announce_qemu_version(command);
    let start = std::time::Instant::now();
    let deadline = start + timeout;
    let command_display = format!(
        "{} {}",
        command.get_program().to_string_lossy(),
        command
            .get_args()
            .map(|arg| arg.to_string_lossy())
            .collect::<Vec<_>>()
            .join(" ")
    );

    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = ReapOnDrop(command.spawn()?);
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| std::io::Error::other("failed to capture child stdout"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| std::io::Error::other("failed to capture child stderr"))?;
    let (tx, rx) = mpsc::channel();
    let stdout_handle = spawn_output_reader(stdout, false, tx.clone());
    let stderr_handle = spawn_output_reader(stderr, true, tx.clone());
    let driver = ShutdownOnDrop(driver);
    let mut output = String::new();
    let mut reboot_detector = guest_reboot::GuestRebootDetector::default();
    if let Err(error) = driver.0.start(DriverWake(tx)) {
        return Err(abort_driven_acceptance(
            &mut child,
            [stdout_handle, stderr_handle],
            &rx,
            &mut output,
            error,
        ));
    }

    let mut tracker = MarkerTracker::from_set(marker_set);
    let mut failure_scan = GuestFailureScan::default();
    let mut pass_marker_scanned = 0usize;
    let mut markers_seen = Vec::new();
    let mut readers_finished = 0usize;
    let mut authoritative_pass = false;
    let mut child_status = None;

    loop {
        let event = if authoritative_pass {
            rx.recv_timeout(Duration::from_millis(50))
        } else {
            match next_acceptance_event(&rx, deadline) {
                NextEvent::Event(event) => Ok(event),
                NextEvent::Idle => Err(mpsc::RecvTimeoutError::Timeout),
                NextEvent::Disconnected => Err(mpsc::RecvTimeoutError::Disconnected),
                NextEvent::Deadline(late) => {
                    let exited = match child_status {
                        Some(status) => Some(status),
                        None => child.try_wait()?,
                    };
                    terminate_child(&mut child)?;
                    let _ = child.wait();
                    join_output_reader(stdout_handle);
                    join_output_reader(stderr_handle);
                    // What reached the loop only now, split by when each read arrived: a reader
                    // can stamp a read just before the deadline and queue it just after.
                    let mut in_time = output.clone();
                    let rest =
                        std::iter::from_fn(|| rx.try_recv().ok()).filter_map(|event| match event {
                            OutputEvent::Chunk(chunk) => Some(chunk),
                            _ => None,
                        });
                    for chunk in late.into_iter().chain(rest) {
                        if chunk.is_stderr {
                            eprint!("{}", chunk.text);
                        } else {
                            print!("{}", chunk.text);
                        }
                        if chunk.received_at < deadline {
                            in_time.push_str(&chunk.text);
                        }
                        output.push_str(&chunk.text);
                    }
                    print_markers_seen(&tracker, &markers_seen);
                    let mut context = timeout_context(&output, Some(&tracker.pending_label()));
                    let awaited = tracker.next_step_index();
                    let reaches = |text: &str| {
                        let mut fresh = MarkerTracker::from_set(marker_set);
                        fresh.consume(text);
                        fresh.next_step_index() > awaited
                    };
                    context.push_str(if reaches(&in_time) {
                        "; the awaited marker was read before the deadline but reached the loop after it"
                    } else if reaches(&output) {
                        "; the awaited marker is in output read after the deadline"
                    } else {
                        "; the awaited marker is not in the output"
                    });
                    context.push_str(&qemu_at_timeout(exited, start));
                    if let Some(pending) = driver.0.pending() {
                        context.push_str(&format!("; {pending}"));
                    }
                    return Err(XtaskError::CommandTimedOut {
                        command: command_display,
                        timeout: timeout.as_secs(),
                        context,
                    });
                }
            }
        };

        match event {
            Ok(OutputEvent::DriverWake) => {
                if !authoritative_pass {
                    if let Err(error) = driver.0.on_wake(deadline) {
                        return Err(abort_driven_acceptance(
                            &mut child,
                            [stdout_handle, stderr_handle],
                            &rx,
                            &mut output,
                            error,
                        ));
                    }
                }
            }
            Ok(OutputEvent::Chunk(chunk)) => {
                if chunk.is_stderr {
                    eprint!("{}", chunk.text);
                } else {
                    print!("{}", chunk.text);
                }
                output.push_str(&chunk.text);
                if !authoritative_pass {
                    if let Some(reboot) = reboot_detector.observe(output.as_bytes()) {
                        terminate_child(&mut child)?;
                        let _ = child.wait();
                        join_output_reader(stdout_handle);
                        join_output_reader(stderr_handle);
                        drain_output_events(&rx, &mut output);
                        let transcript = save_guest_reboot_transcript(&output)?;
                        return Err(XtaskError::CommandFailed {
                            command: command_display,
                            status: format!("{reboot}; transcript: {}", transcript.display()),
                        });
                    }
                    if let Some(fail_line) = failure_scan.next_unexpected_in(&output, marker_set) {
                        terminate_child(&mut child)?;
                        let _ = child.wait();
                        join_output_reader(stdout_handle);
                        join_output_reader(stderr_handle);
                        return Err(XtaskError::CommandFailed {
                            command: command_display,
                            status: format!("guest reported a failure: {fail_line}"),
                        });
                    }
                }
                M9_RUNTIME_WALL_CLOCK.with(|slot| {
                    if slot.borrow().is_some() {
                        M9_RUNTIME_SERIAL.with(|serial| {
                            append_new_output(&mut serial.borrow_mut(), &output);
                        });
                        if let Some(wall) = slot.borrow_mut().as_mut() {
                            wall.observe(&output, chunk.received_at);
                        }
                    }
                });
                if !chunk.is_stderr && !authoritative_pass {
                    if let Err(error) = driver.0.on_serial(&chunk.text, deadline) {
                        return Err(abort_driven_acceptance(
                            &mut child,
                            [stdout_handle, stderr_handle],
                            &rx,
                            &mut output,
                            error,
                        ));
                    }
                }
                let reached = tracker.next_step_index();
                let complete = tracker.consume(&output);
                for step in reached..tracker.next_step_index() {
                    markers_seen.push(MarkerSeen {
                        step,
                        read: chunk.received_at.saturating_duration_since(start),
                        matched: start.elapsed(),
                    });
                }
                if complete && !authoritative_pass {
                    if let Some(fail_line) = unexpected_guest_failure(&output, marker_set, true) {
                        terminate_child(&mut child)?;
                        let _ = child.wait();
                        join_output_reader(stdout_handle);
                        join_output_reader(stderr_handle);
                        return Err(XtaskError::CommandFailed {
                            command: command_display,
                            status: format!("guest reported a failure: {fail_line}"),
                        });
                    }
                    if let Err(error) = driver.0.before_teardown(deadline) {
                        return Err(abort_driven_acceptance(
                            &mut child,
                            [stdout_handle, stderr_handle],
                            &rx,
                            &mut output,
                            error,
                        ));
                    }
                    if marker_set_is_ordered(marker_set, &M8_LINUX_DISPATCH_ACCEPTANCE_MARKERS) {
                        if let Err(error) = validate_m9_stdio_bytes_line(&output) {
                            terminate_child(&mut child)?;
                            let _ = child.wait();
                            join_output_reader(stdout_handle);
                            join_output_reader(stderr_handle);
                            return Err(error);
                        }
                    }
                    if marker_set_is_ordered(marker_set, &M9_LOW_VA_ACCEPTANCE_MARKERS) {
                        if let Err(error) = validate_m9_low_va_hello_line(&output) {
                            terminate_child(&mut child)?;
                            let _ = child.wait();
                            join_output_reader(stdout_handle);
                            join_output_reader(stderr_handle);
                            return Err(error);
                        }
                    }
                    if marker_set_is_ordered(marker_set, &M9_LINUX_FS_ACCEPTANCE_MARKERS) {
                        if let Err(error) = validate_m9_linux_fs_probe_stdout(&output) {
                            terminate_child(&mut child)?;
                            let _ = child.wait();
                            join_output_reader(stdout_handle);
                            join_output_reader(stderr_handle);
                            return Err(error);
                        }
                    }
                    if marker_set_is_ordered(marker_set, &M9_LINUX_TRACE_ACCEPTANCE_MARKERS) {
                        if let Err(error) = validate_m9_linux_trace_ltrc(&output) {
                            terminate_child(&mut child)?;
                            let _ = child.wait();
                            join_output_reader(stdout_handle);
                            join_output_reader(stderr_handle);
                            return Err(error);
                        }
                    }
                    if marker_set_is_ordered(marker_set, &M10_INPUT_SMOKE_ACCEPTANCE_MARKERS) {
                        if let Err(error) = validate_m10_input_counts(&output) {
                            terminate_child(&mut child)?;
                            let _ = child.wait();
                            join_output_reader(stdout_handle);
                            join_output_reader(stderr_handle);
                            return Err(error);
                        }
                    }
                    if let Err(error) = validate_before_after_counts(&output, marker_set) {
                        terminate_child(&mut child)?;
                        let _ = child.wait();
                        join_output_reader(stdout_handle);
                        join_output_reader(stderr_handle);
                        return Err(error);
                    }
                    if marker_set_is_ordered(marker_set, &M9_USERSPACE_ACCEPTANCE_MARKERS) {
                        if let Err(reason) =
                            m9_userspace_validate::validate_m9_userspace_serial(&output)
                        {
                            terminate_child(&mut child)?;
                            let _ = child.wait();
                            join_output_reader(stdout_handle);
                            join_output_reader(stderr_handle);
                            return Err(XtaskError::Validation(format!(
                                "m9 userspace serial: {reason}"
                            )));
                        }
                        println!(
                            "\n[M9  ] host validation ok qemu_secs={:.1}",
                            start.elapsed().as_secs_f64()
                        );
                    }
                    if marker_set_is_ordered(marker_set, &M10_FRAMEBUFFER_ACCEPTANCE_MARKERS) {
                        if let Err(error) = validate_m10_framebuffer_serial(&output) {
                            terminate_child(&mut child)?;
                            let _ = child.wait();
                            join_output_reader(stdout_handle);
                            join_output_reader(stderr_handle);
                            return Err(error);
                        }
                    }
                    authoritative_pass = true;
                    terminate_child(&mut child)?;
                    child_status = Some(child.wait()?);
                } else if !authoritative_pass {
                    if let Some(mismatch) = tracker.mismatch() {
                        terminate_child(&mut child)?;
                        let _ = child.wait();
                        join_output_reader(stdout_handle);
                        join_output_reader(stderr_handle);
                        return Err(XtaskError::Validation(format!(
                            "marker value mismatch: {mismatch}"
                        )));
                    }
                    if let Some(pass_marker) = final_guest_marker(marker_set) {
                        if pass_marker_arrived(&output, &mut pass_marker_scanned, pass_marker) {
                            terminate_child(&mut child)?;
                            let _ = child.wait();
                            join_output_reader(stdout_handle);
                            join_output_reader(stderr_handle);
                            return Err(XtaskError::MissingMarker(format!(
                                "{} (guest printed {pass_marker} first)",
                                tracker.pending_label()
                            )));
                        }
                    }
                }
            }
            Ok(OutputEvent::Finished) => {
                readers_finished += 1;
            }
            Ok(OutputEvent::ReadError(error)) => {
                terminate_child(&mut child).ok();
                let _ = child.wait();
                join_output_reader(stdout_handle);
                join_output_reader(stderr_handle);
                return Err(XtaskError::Io(error));
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                readers_finished = 2;
            }
        }

        // Only an exit seen before the deadline can end the session as QEMU's own: past it the
        // loop only matches what was read in time, and a pass by exit status would need QEMU to
        // have exited in time too.
        if child_status.is_none() && (authoritative_pass || Instant::now() < deadline) {
            child_status = child.try_wait()?;
        }

        if readers_finished == 2 && child_status.is_some() {
            break;
        }
    }

    join_output_reader(stdout_handle);
    join_output_reader(stderr_handle);
    drain_output_events(&rx, &mut output);

    if let Some(reboot) = reboot_detector.observe(output.as_bytes()) {
        let transcript = save_guest_reboot_transcript(&output)?;
        return Err(XtaskError::CommandFailed {
            command: command_display,
            status: format!("{reboot}; transcript: {}", transcript.display()),
        });
    }
    let boots_kernel = driver.0.boots_kernel();

    if authoritative_pass {
        print_markers_seen(&tracker, &markers_seen);
        if let Some(fail_line) = unexpected_guest_failure(&output, marker_set, true) {
            return Err(XtaskError::CommandFailed {
                command: command_display,
                status: format!("guest reported a failure after its markers: {fail_line}"),
            });
        }
        if markers_require_verbatim_linux_hello(marker_set) {
            assert_no_ipc_framed_linux_hello(&output)?;
        }
        require_kernel_banner(&reboot_detector, boots_kernel)?;
        return Ok(output);
    }

    let status = child_status.unwrap_or(child.wait()?);
    if !(status.success() || status.code() == Some(QEMU_DEBUG_EXIT_SUCCESS)) {
        let status = match first_guest_failure_line(&output) {
            Some(line) => format!("{status}; guest reported a failure: {line}"),
            None => status.to_string(),
        };
        return Err(XtaskError::CommandFailed {
            command: command_display,
            status,
        });
    }
    if let Err(error) = driver.0.after_exit(status) {
        return Err(XtaskError::DriverFailed {
            reason: error.to_string(),
            context: timeout_context(&output, None),
        });
    }

    print_markers_seen(&tracker, &markers_seen);
    validate_output_markers(&output, marker_set)?;
    require_kernel_banner(&reboot_detector, boots_kernel)?;
    Ok(output)
}

/// A passing session of a kernel guest must have shown the kernel boot banner.
fn require_kernel_banner(
    detector: &guest_reboot::GuestRebootDetector,
    boots_kernel: bool,
) -> Result<(), XtaskError> {
    if !boots_kernel {
        return Ok(());
    }
    detector
        .require_kernel_banner()
        .map_err(XtaskError::Validation)
}

/// Keeps the whole transcript of a session that rebooted, one file per run.
fn save_guest_reboot_transcript(output: &str) -> Result<PathBuf, XtaskError> {
    let dir = xtask_artifact_root().join("guest-reboot");
    fs::create_dir_all(&dir)?;
    let stamp = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis());
    let path = dir.join(format!("{}-{stamp}.log", std::process::id()));
    fs::write(&path, output)?;
    Ok(path)
}

/// Stops QEMU after a driver error and attaches the output tail, as the
/// timeout path does.
fn abort_driven_acceptance(
    child: &mut std::process::Child,
    readers: [thread::JoinHandle<()>; 2],
    rx: &mpsc::Receiver<OutputEvent>,
    output: &mut String,
    error: XtaskError,
) -> XtaskError {
    let _ = terminate_child(child);
    let _ = child.wait();
    for reader in readers {
        join_output_reader(reader);
    }
    drain_output_events(rx, output);
    XtaskError::DriverFailed {
        reason: error.to_string(),
        context: timeout_context(output, None),
    }
}

/// First guest failure (see [`marker_spec::guest_failure_start`]) or `[EXC ]` serial line,
/// for reporting a guest that exited through the debug-exit port with a failure code.
fn first_guest_failure_line(output: &str) -> Option<&str> {
    output.lines().find_map(|line| {
        let failure = marker_spec::guest_failure_start(line);
        let start = match (failure, line.find("[EXC ")) {
            (Some(failure), Some(exception)) => failure.min(exception),
            (failure, exception) => failure.or(exception)?,
        };
        Some(line[start..].trim_end())
    })
}

fn marker_set_is_ordered(set: MarkerSet<'_>, markers: &[&str]) -> bool {
    matches!(set, MarkerSet::Ordered(m) if m == markers)
}

/// M6 constituents whose guest stops after its PASS line: once it is printed while
/// earlier markers are still pending, the ordered set can never complete.
const M6_ORDERED_MARKER_SETS: [&[&str]; 6] = [
    &M6_FIXTURE_SMOKE_ACCEPTANCE_MARKERS,
    &M6_OBJECT_ACCEPTANCE_MARKERS,
    &M6_PROCESS_CONTROL_ACCEPTANCE_MARKERS,
    &M6_DELEGATION_ACCEPTANCE_MARKERS,
    &M6_AUDIT_ACCEPTANCE_MARKERS,
    &M6_CAPABILITIES_ACCEPTANCE_MARKERS,
];

fn is_m6_revocation_spec(set: MarkerSet<'_>) -> bool {
    matches!(set, MarkerSet::Steps(M6_REVOCATION_ACCEPTANCE_SPEC))
}

fn final_guest_marker(set: MarkerSet<'_>) -> Option<&str> {
    if is_m6_revocation_spec(set) {
        return Some("[M6.6] PASS");
    }
    match set {
        MarkerSet::Ordered(markers) if M6_ORDERED_MARKER_SETS.contains(&markers) => {
            markers.last().copied()
        }
        _ => None,
    }
}

fn validate_output_markers(output: &str, marker_set: MarkerSet<'static>) -> Result<(), XtaskError> {
    if let Some(fail_line) = unexpected_guest_failure(output, marker_set, true) {
        return Err(XtaskError::Validation(format!(
            "guest reported a failure: {fail_line}"
        )));
    }
    if marker_set_is_ordered(marker_set, &M6_CAPABILITIES_ACCEPTANCE_MARKERS) {
        return validate_m6_capabilities_markers(output);
    }
    let mut tracker = MarkerTracker::from_set(marker_set);
    if tracker.consume(output) {
        if marker_set_is_ordered(marker_set, &M8_LINUX_DISPATCH_ACCEPTANCE_MARKERS) {
            validate_m9_stdio_bytes_line(output)?;
        }
        if marker_set_is_ordered(marker_set, &M9_LINUX_FS_ACCEPTANCE_MARKERS) {
            validate_m9_linux_fs_probe_stdout(output)?;
        }
        if marker_set_is_ordered(marker_set, &M9_LINUX_TRACE_ACCEPTANCE_MARKERS) {
            validate_m9_linux_trace_ltrc(output)?;
        }
        if marker_set_is_ordered(marker_set, &M10_INPUT_SMOKE_ACCEPTANCE_MARKERS) {
            validate_m10_input_counts(output)?;
        }
        validate_before_after_counts(output, marker_set)?;
        if markers_require_verbatim_linux_hello(marker_set) {
            assert_no_ipc_framed_linux_hello(output)?;
        }
        Ok(())
    } else if let Some(mismatch) = tracker.mismatch() {
        Err(XtaskError::Validation(format!(
            "marker value mismatch: {mismatch}"
        )))
    } else {
        Err(XtaskError::MissingMarker(tracker.pending_label()))
    }
}

const M9_MAP_PROBE_COUNTS: &str = "[M9.C] map probe free_frames before=";
const M10_NXE_BASELINE_COUNTS: &str = "[M10.NX] teardown baseline free_frames before=";

/// A lane's line reporting resource counts before and after a probe, and how many
/// `before=`/`after=` pairs it carries.
fn before_after_counts_line(set: MarkerSet<'_>) -> Option<(&'static str, usize)> {
    match set {
        MarkerSet::Steps(M9_SYSCALL_FAIL_CLOSED_ACCEPTANCE_SPEC) => Some((M9_MAP_PROBE_COUNTS, 2)),
        MarkerSet::Ordered(markers) if markers == M10_NXE_ACCEPTANCE_MARKERS => {
            Some((M10_NXE_BASELINE_COUNTS, 1))
        }
        _ => None,
    }
}

/// Requires every `before=` value on the lane's counts line to equal its `after=` value,
/// so the pass rests on the reported figures and not only on the kernel's own summary.
fn validate_before_after_counts(output: &str, set: MarkerSet<'_>) -> Result<(), XtaskError> {
    let Some((prefix, pairs)) = before_after_counts_line(set) else {
        return Ok(());
    };
    let line = output
        .lines()
        .find_map(|line| line.find(prefix).map(|at| line[at..].trim_end()))
        .ok_or_else(|| XtaskError::MissingMarker(prefix.to_owned()))?;
    let values = |key: &str| -> Vec<&str> {
        line.split_whitespace()
            .filter_map(|token| token.strip_prefix(key))
            .collect()
    };
    let (before, after) = (values("before="), values("after="));
    if before.len() != pairs || after.len() != pairs || before != after {
        return Err(XtaskError::Validation(format!(
            "counts changed across the probe: {line}"
        )));
    }
    Ok(())
}

/// The smoke lane's counters, checked by value rather than by line prefix: each IRQ vector
/// fired once per byte injected on its port with no spurious IRQ, filling the queue woke the
/// consumer exactly once, and the idle hold touched no controller port.
fn validate_m10_input_counts(output: &str) -> Result<(), XtaskError> {
    let line = |prefix: &str| {
        output
            .lines()
            .find_map(|line| line.find(prefix).map(|at| line[at..].trim_end()))
            .ok_or_else(|| XtaskError::MissingMarker(prefix.to_owned()))
    };
    let field = |line: &str, name: &str| {
        line.split_whitespace()
            .find_map(|token| token.strip_prefix(name))
            .and_then(|value| value.trim_start_matches('+').parse::<u64>().ok())
            .ok_or_else(|| XtaskError::Validation(format!("m10 input: no {name} in {line:?}")))
    };
    let check = |ok: bool, what: &str, line: &str| {
        if ok {
            Ok(())
        } else {
            Err(XtaskError::Validation(format!(
                "m10 input: {what}: {line:?}"
            )))
        }
    };

    let settled = line("[M10.input] init settled ")?;
    check(
        field(settled, "timeouts_armed=")? == 0,
        "response timeouts armed after init",
        settled,
    )?;

    let routed = line("[M10.input] routed ")?;
    let kbd_bytes = field(routed, "kbd_bytes=")?;
    let aux_bytes = field(routed, "aux_bytes=")?;
    check(
        kbd_bytes > 0 && aux_bytes > 0,
        "no bytes injected on a port",
        routed,
    )?;
    check(
        field(routed, "irq1=")? == kbd_bytes,
        "IRQ 1 count differs from keyboard bytes",
        routed,
    )?;
    check(
        field(routed, "irq12=")? == aux_bytes,
        "IRQ 12 count differs from mouse bytes",
        routed,
    )?;
    check(field(routed, "spurious=")? == 0, "spurious IRQs", routed)?;
    check(
        field(routed, "port_reads=")? == kbd_bytes + aux_bytes,
        "data reads differ from injected bytes",
        routed,
    )?;

    let full = line("[M10.input] queue full ")?;
    check(
        field(full, "wake_edges=")? == 1,
        "fill did not wake exactly once",
        full,
    )?;

    let idle = line("[M10.input] idle ")?;
    check(field(idle, "irqs=")? == 0, "IRQs while idle", idle)?;
    check(
        field(idle, "port_accesses=")? == 0,
        "port accesses while idle",
        idle,
    )
}

fn markers_require_verbatim_linux_hello(marker_set: MarkerSet<'_>) -> bool {
    marker_set_is_ordered(marker_set, &M8_LINUX_HELLO_ACCEPTANCE_MARKERS)
        || marker_set_is_ordered(marker_set, &M8_LINUX_DISPATCH_ACCEPTANCE_MARKERS)
        || matches!(marker_set, MarkerSet::Steps(M8_LINUX_HELLO_PRODUCTION_SPEC))
}

/// Fail closed unless serial contains the exact user-visible line
/// `Hello from Linux.` (CRLF-safe) and never an `[IPC ] console`-framed or
/// prefix-extended variant (`Hello from Linux.XYZ`).
fn validate_m9_linux_fs_probe_stdout(output: &str) -> Result<(), XtaskError> {
    if !output.contains("m9-fixture\n") {
        return Err(XtaskError::InvalidCommand(
            "m9 linux fs acceptance missing probe stdout `m9-fixture\\n`".to_owned(),
        ));
    }
    if !output.contains("test") {
        return Err(XtaskError::InvalidCommand(
            "m9 linux fs acceptance missing probe stdout `test`".to_owned(),
        ));
    }
    validate_m9_linux_fs_block_write(output)?;
    Ok(())
}

/// Persistence audit: a block write must occur while the probe exercises `/tmp`
/// (after `ls /bin ok`, before negative path cases). Kernel block logs and probe
/// stdout can interleave, so this is not ordered against `stat ok` / `tmp ok`.
fn validate_m9_linux_fs_block_write(output: &str) -> Result<(), XtaskError> {
    let ls = output
        .find("[M9.H] ls /bin ok")
        .ok_or_else(|| XtaskError::MissingMarker("[M9.H] ls /bin ok".to_owned()))?;
    // Block logs and probe stdout interleave; the BLK line can land after the
    // probe `[M9.H] PASS` prefix or omit the `[BLK ]` prefix when split on serial.
    let wrote = output[ls..].contains("request op=write")
        || (output[ls..].contains("[M9.H] tmp write/read ok")
            && output[ls..].contains("[M9.H] big write/read ok"));
    if !wrote {
        return Err(XtaskError::MissingMarker(
            "block write evidence after ls /bin ok (BLK op=write or tmp+big write/read ok)"
                .to_owned(),
        ));
    }
    Ok(())
}

/// Reject restart-sentinel leaks and duplicate syscall completions on block/restart paths.
fn validate_m9_linux_trace_ltrc(output: &str) -> Result<(), XtaskError> {
    let mut pending_completion: Option<(u64, u64)> = None;
    for line in output.lines() {
        let line = line.trim_end_matches('\r');
        if !line.contains("[LTRC]") {
            pending_completion = None;
            continue;
        }
        if line.contains(" dropped=") {
            continue;
        }
        let Some(nr_pos) = line.find(" nr=") else {
            pending_completion = None;
            continue;
        };
        let after_nr = &line[nr_pos + 4..];
        let nr_end = after_nr
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(after_nr.len());
        let nr = after_nr[..nr_end]
            .parse::<u64>()
            .map_err(|_| XtaskError::MissingMarker("m9 trace nr parse".to_owned()))?;
        if line.ends_with(" blocked") || line.ends_with(" woke") || line.ends_with(" timeout") {
            pending_completion = Some((nr, nr));
            continue;
        }
        if let Some(arrow) = line.find(" -> ") {
            let after_arrow = &line[arrow + 4..];
            let space = after_arrow
                .find(' ')
                .ok_or_else(|| XtaskError::MissingMarker("m9 trace result token".to_owned()))?;
            let result_token = &after_arrow[..space];
            let reason = after_arrow[space + 1..].trim();
            if result_token.starts_with("errno") {
                pending_completion = None;
                continue;
            }
            let val = result_token
                .parse::<u64>()
                .map_err(|_| XtaskError::MissingMarker("m9 trace result parse".to_owned()))?;
            if reason == "ok" {
                if let Some((pending_nr, _)) = pending_completion {
                    // `read(2)` legitimately returns 0 at EOF after block/wake; reject only
                    // when the user result equals a non-zero syscall nr (e.g. wait4 -> 61).
                    if pending_nr == nr && val == nr && nr != 0 {
                        return Err(XtaskError::MissingMarker(format!(
                            "LTRC must not publish syscall nr as user result after block (nr={nr})"
                        )));
                    }
                    pending_completion = None;
                    continue;
                }
            }
            pending_completion = None;
        } else {
            pending_completion = None;
        }
    }
    Ok(())
}

fn validate_m9_stdio_bytes_line(output: &str) -> Result<(), XtaskError> {
    const PREFIX: &str = "[M9.D] bytes=";
    let rest = output
        .split(PREFIX)
        .nth(1)
        .ok_or_else(|| XtaskError::MissingMarker("[M9.D] bytes= line".to_owned()))?;
    let header = rest.lines().next().unwrap_or(rest).trim_end_matches('\r');
    let (count, fnv_part) = header
        .split_once(" fnv=")
        .ok_or_else(|| XtaskError::MissingMarker("m9 fnv field".to_owned()))?;
    let count = count
        .parse::<usize>()
        .map_err(|_| XtaskError::MissingMarker("m9 byte count".to_owned()))?;
    if count != M9_STDIO_BLOCK_LEN_EXPECTED {
        return Err(XtaskError::MissingMarker(
            "m9 byte count mismatch".to_owned(),
        ));
    }
    let fnv = u32::from_str_radix(
        fnv_part
            .trim()
            .trim_start_matches("0x")
            .trim_start_matches("0X"),
        16,
    )
    .map_err(|_| XtaskError::MissingMarker("m9 fnv parse".to_owned()))?;
    if fnv != M9_STDIO_BLOCK_FNV_EXPECTED {
        return Err(XtaskError::MissingMarker("m9 fnv mismatch".to_owned()));
    }
    Ok(())
}

fn assert_no_ipc_framed_linux_hello(output: &str) -> Result<(), XtaskError> {
    let mut saw_exact = false;
    for line in output.lines() {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.contains("[IPC ] console") && trimmed.contains("Hello from Linux.") {
            return Err(XtaskError::MissingMarker(
                "Hello from Linux. must not appear on an [IPC ] console line".to_owned(),
            ));
        }
        if trimmed == "Hello from Linux." {
            saw_exact = true;
        } else if trimmed.starts_with("Hello from Linux.") {
            return Err(XtaskError::MissingMarker(
                "Hello from Linux. line must be exact (no longer prefix match)".to_owned(),
            ));
        }
    }
    if !saw_exact {
        return Err(XtaskError::MissingMarker(
            "exact line Hello from Linux. required".to_owned(),
        ));
    }
    Ok(())
}

/// The fixtures hand turns to each other, so the log order is fixed except for the
/// reader's and owner's final reports: each is issued right after its last
/// `END_TURN`, and the fixture woken by that turn may run first. Report progress is
/// each fixture's completed step count.
fn validate_m6_capabilities_markers(output: &str) -> Result<(), XtaskError> {
    const ORDERED: [&str; 28] = [
        "[STOR] object-service started pid=",
        "[CAP ] object grant holder=3 object=7",
        "[TEST] unrelated workload progress=1",
        "[CAP ] process-control denied holder=6 target=? op=terminate reason=invalid-handle",
        "[CAP ] object allowed holder=3 object=7 op=write",
        "[CAP ] deny holder=5 object=7 op=read reason=no-authority",
        "[CAP ] object allowed holder=3 object=7 op=read",
        "[CAP ] delegate from=3 to=4",
        "rights=read",
        "depth=1",
        "[CAP ] object allowed holder=4 object=7 op=read",
        "[CAP ] deny holder=4 object=7 op=write reason=missing-right",
        "[CAP ] process-control allowed holder=7 target=2 op=observe",
        "[CAP ] process-control denied holder=7 target=2 op=terminate reason=missing-right",
        "[CAP ] process-control allowed holder=7 target=2 op=terminate",
        "[PROC] teardown pid=",
        "[CAP ] process-control denied holder=7 target=? op=observe reason=stale",
        "[TEST] unrelated workload progress=3",
        "[CAP ] revoke branch=",
        "[CAP ] stale denied holder=4 reason=revoked",
        "[CAP ] object allowed holder=3 object=7 op=read",
        "actor=8 class=audit resource=0 op=audit_read outcome=allowed",
        "[M6.F] report pid=8 status=2 progress=3 failed_step=",
        "actor=9 class=audit resource=0 op=audit_read outcome=invalid-handle",
        "actor=9 class=audit resource=0 op=audit_read outcome=wrong-holder",
        "[M6.F] report pid=9 status=2 progress=2 failed_step=",
        "[TEST] unrelated workload progress=4",
        "[M6.8] PASS",
    ];
    const FLOATING_REPORTS: [(&str, &str); 2] = [
        (
            "[CAP ] stale denied holder=4 reason=revoked",
            "[M6.F] report pid=4 status=2 progress=9 failed_step=",
        ),
        (
            "[CAP ] object allowed holder=3 object=7 op=read",
            "[M6.F] report pid=3 status=2 progress=18 failed_step=",
        ),
    ];
    let mut ordered = MarkerTracker::from_ordered(&ORDERED);
    if !ordered.consume(output) {
        return Err(XtaskError::MissingMarker(ordered.pending_label()));
    }
    for (after, report) in FLOATING_REPORTS {
        let after_start = output
            .rfind(after)
            .ok_or_else(|| XtaskError::MissingMarker(after.to_owned()))?;
        if !output[after_start..].contains(report) {
            return Err(XtaskError::MissingMarker(report.to_owned()));
        }
    }
    Ok(())
}

struct OutputChunk {
    is_stderr: bool,
    text: String,
    received_at: std::time::Instant,
}

enum OutputEvent {
    Chunk(OutputChunk),
    Finished,
    ReadError(std::io::Error),
    DriverWake,
}

fn spawn_output_reader<R: Read + Send + 'static>(
    mut reader: R,
    is_stderr: bool,
    tx: mpsc::Sender<OutputEvent>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let mut buffer = [0u8; 1024];
        loop {
            match reader.read(&mut buffer) {
                Ok(0) => {
                    let _ = tx.send(OutputEvent::Finished);
                    break;
                }
                Ok(bytes_read) => {
                    let received_at = std::time::Instant::now();
                    let text = String::from_utf8_lossy(&buffer[..bytes_read]).into_owned();
                    let _ = tx.send(OutputEvent::Chunk(OutputChunk {
                        is_stderr,
                        text,
                        received_at,
                    }));
                }
                Err(error) => {
                    let _ = tx.send(OutputEvent::ReadError(error));
                    break;
                }
            }
        }
    })
}

/// Kills and reaps the child on every exit path, including `?` returns, so
/// QEMU has closed its drive files before the caller's guards delete them.
struct ReapOnDrop(std::process::Child);

impl std::ops::Deref for ReapOnDrop {
    type Target = std::process::Child;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for ReapOnDrop {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for ReapOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn terminate_child(child: &mut std::process::Child) -> Result<(), XtaskError> {
    if child.try_wait()?.is_some() {
        return Ok(());
    }
    match child.kill() {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::InvalidInput => Ok(()),
        Err(error) => Err(XtaskError::Io(error)),
    }
}

fn join_output_reader(handle: thread::JoinHandle<()>) {
    let _ = handle.join();
}

fn drain_output_events(receiver: &mpsc::Receiver<OutputEvent>, output: &mut String) {
    while let Ok(event) = receiver.try_recv() {
        if let OutputEvent::Chunk(chunk) = event {
            push_echoed(&chunk, output);
        }
    }
}

/// Echoes `chunk` and adds it to `output`.
fn push_echoed(chunk: &OutputChunk, output: &mut String) {
    if chunk.is_stderr {
        eprint!("{}", chunk.text);
    } else {
        print!("{}", chunk.text);
    }
    output.push_str(&chunk.text);
}

fn print_help() {
    println!("Usage: cargo xtask <command>");
    println!("  run [--net] [--desktop] [--framebuffer] [--bare] [--busybox]  Build the default image (init starts storage, then network) and boot it in QEMU with the persistent data disk target/system-data.img (created if missing); --net also starts the network fixture peer; --desktop passes fw_cfg opt/clean-slate/desktop=q1 (the desktop with the terminal window and its shell), a VirtIO-GPU, a virtio keyboard and tablet (#313) and a window (QEMU_DISPLAY, default gtk), --desktop --framebuffer passes q0 with -vga std, --bare leaves the terminal out (q1-bare or q0-bare), and --busybox builds the kernel with the linux-personality feature (#441) and passes fw_cfg opt/clean-slate/shell=busybox so the serial and terminal shell rows run BusyBox instead of the native shell (#392)");
    println!("  test-m1      Build the M1 self-test kernel, run QEMU, and validate PASS markers");
    println!("  test-m2      Build the M2 self-test kernel, run QEMU, and validate PASS markers");
    println!("  test-m3      M3 milestone gate: run every M3 acceptance boot in order (test-m3-address-space and test-m3-lifecycle as one merged boot), print [M3  ] PASS only if all pass");
    println!("  test-m3-address-space Build the M3.2 address-space kernel, run QEMU, and validate PASS markers");
    println!("  test-m3-entry Build the M3.1 userspace-entry kernel, run QEMU, and validate PASS markers");
    println!("  test-m3-syscall Build the M3.3 syscall-entry kernel, run QEMU, and validate PASS markers");
    println!("  test-m8-linux-dispatch Build the M8.3 Linux personality dispatch kernel, run QEMU, and validate [M8.3] PASS");
    println!("  test-m9-syscall-fail-closed Build the M9 #143/#215 syscall containment kernel, run QEMU, and validate [M9.C] PASS");
    println!("  test-m9-block-wake Build the M9 #145 block/wake scheduler kernel, run QEMU, and validate [M9.E] PASS");
    println!("  test-m9-stack-guard Build the #162 kernel stack guard kernel, overflow a task stack, and validate the #PF -> #DF overflow diagnostic (aliases: m9-stack-guard, m9.162)");
    println!("  test-m9-fd-core Build the M9 #147 fd-core kernel, run QEMU, and validate pool equality + [M9.G] PASS (aliases: m9-fd-core, m9.147)");
    println!("  test-m9-linux-trace M9 #106 bounded Linux syscall trace QEMU acceptance (aliases: m9-linux-trace, m9.106)");
    println!("  test-m9-linux-socket M9 #105 socket syscalls + M7 data plane + probe ELF (aliases: m9-linux-socket, m9.105)");
    println!("  test-m8-linux-hello Boot M8.7 self-test then production feature (hello + clean [M2] PASS); 40s for two launches (aliases: m8-linux-hello, m8.7)");
    println!("  test-m8         M8 milestone gate: verify fixture, elf/linux-abi/#92 host tests, test-m8-linux-image, test-m8-linux-dispatch, then test-m8-linux-hello; prints [M8  ] PASS (aliases: m8, m8.9)");
    println!("  test-m9         M9 milestone gate: verify pinned BusyBox fixture, linux-abi/elf/rootfs/kernel host tests, every test-m9-* constituent, then test-m9-userspace; prints [M9  ] PASS (aliases: m9, m9.9)");
    println!(
        "  test-m10-contract M10 graphics contract host tests plus UEFI builds of graphics and native-abi; prints [M10.contract] PASS (aliases: m10-contract)"
    );
    println!("  test-m10-compositor M10 #112 compositor host tests (FakePort/FakeDisplay) plus CPL3 builds of the compositor and client binaries; prints [M10.compositor] PASS (aliases: m10-compositor, m10.112)");
    println!("  test-m10-app    M10 #117 System Playground host tests (layout, damage, render, session against the compositor core) plus its CPL3 build; prints [M10.app] PASS (aliases: m10-app, m10.117)");
    println!("  test-m10-nxe  M10 #195 S0: EFER.NXE host tests, then a CPL3 fetch from an RW+NX page must fault err=0x15 (aliases: m10-nxe)");
    println!(
        "  test-m10-port   M10 #200 service port: port/kernel host tests, then the m10-port-self-test QEMU lane with ordered markers; prints [M10.port] PASS (aliases: m10-port, m10.200)"
    );
    println!(
        "  test-m10-clock  #308 native clock: clock host tests, then two m10-clock-self-test QEMU boots: monotonic time across a wait and a wall clock within 3 s of the host's (-rtc base=now), and no wall clock from an RTC before the build floor; prints [M10.clock] lane PASS (aliases: m10-clock, m10.308)"
    );
    println!(
        "  test-m10-power  #372 power-off and reset: FADT/_S5 and POWER syscall host tests, then a power-off-self-test boot that must end with QEMU's own exit status 0 and a power-reset-self-test boot (without -no-reboot) that must reset through the FADT reset register and boot again; prints [M10.power] lane PASS (aliases: m10-power, m10.372)"
    );
    println!(
        "  test-m10-net-listen  #359 native TCP listen: listen/accept host tests, then one m10-net-listen-self-test QEMU boot on restricted slirp with a hostfwd to the native probe: it listens on port 7000, is refused port 7001 with the refusal audited, and the host connects in and gets its bytes echoed back; prints [M10.net] listen lane PASS (aliases: m10-net-listen, m10.359)"
    );
    println!(
        "  test-m10-net  #353 native network client: network client host tests, then one m10-net-client-self-test QEMU boot against the M7 fixture peer: a native app with only the NativeNetworkClient grant resolves a name, fetches a page over TCP and over TLS, makes a UDP round trip, and is refused a destination its policy does not name, with the refusal in the audit log, then checks its own per-app network counters (#378); prints [M10.net] lane PASS (aliases: m10-net, m10.353)"
    );
    println!(
        "  test-m10-spawn  #389 native spawn: spawn host tests (grant subsetting, teardown with the parent), then one m10-spawn-self-test QEMU boot: a native app with the spawn grant starts hello with two args, sees its output and exit status 0, waits for an exit code, a fault and a stop, is refused a grant it does not hold with the refusal audited, and exits with a child that is torn down with it; prints [M10.spawn] lane PASS (aliases: m10-spawn, m10.389)"
    );
    println!(
        "  test-net-acceptance  #355 network acceptance: the M7.8 converged lane on QEMU slirp (restrict=on, DHCP) with a lane-generated CA as the only trust anchor; DNS over TCP and two HTTPS fetches through loopback guestfwd, wall-clock certificate time, no M7 test CA in the image, no network::fixture in the net service; prints [NET ] test-net-acceptance PASS (alias: net-acceptance)"
    );
    println!(
        "  test-m10-storage  #312 native storage: storage host tests, then three m10-storage-self-test QEMU boots on one disk: a native app writes a named 1 MiB entry through a shared buffer and commits, reads it back by name and truncates it, then reads the 4 KiB back and unlinks it; prints [M10.storage] lane PASS (aliases: m10-storage, m10.312)"
    );
    println!(
        "  test-m10-native-memory  #306 native memory: native-abi and kernel host tests, then the m10-native-memory-self-test QEMU lane (map to budget, refusal, partial unmap, read-only fault, teardown baseline); prints [M10.mem] PASS (aliases: m10-native-memory, m10.306)"
    );
    println!(
        "  test-qmp-smoke  QMP harness smoke: SeaBIOS boot-sector fixture, marker-paced key/pointer injection, PNG screendump, failure cleanup; no kernel or OVMF; prints [QMP.smoke] PASS (aliases: qmp-smoke)"
    );
    println!(
        "  test-m10-virtio-modern M10 #196 modern VirtIO PCI transport host tests plus MSI-X and INTx QEMU boots; prints [M10.virtio-modern] PASS (aliases: m10-virtio-modern)"
    );
    println!(
        "  test-m10-virtio-gpu M10 #114 VirtIO-GPU scanout: display/virtio host tests, then a modern-only virtio-gpu-pci QEMU boot validating create/attach/scanout/transfer/flush, damage-only buffer switch, forced timeout, reset to epoch 2 and release by guest markers and readback CRC; prints [M10.virtio-gpu] PASS (aliases: m10-virtio-gpu)"
    );
    println!(
        "  test-m10-framebuffer M10 #111 GOP framebuffer lane: present, damage-only copy and guest readback (aliases: m10-framebuffer)"
    );
    println!(
        "  test-m10-shared-buffer  M10 #195 shared buffers: native-abi/service-fixtures/capability and kernel shared-buffer host tests, then the scripted fixture lane (NX, map/read, deny, stale, exhaustion, reuse, kernel-owned, ro-write, shared-exec, owner exit, reader exit, root revoke, port transfer); prints [M10.shared-buffer] PASS (aliases: m10-shared-buffer)"
    );
    println!("  test-m10-input-smoke M10 #113 i8042 input lane: init, IRQ 1/12 routing, raw queue and syscall 19 from CPL3 (controller stimulus), then BIND_WAKE-woken CPL3 consumer checked against keyboard + pointer events injected over a private QMP socket; prints [M10.input] PASS (aliases: m10-input-smoke)");
    println!("  test-m10-desktop M10 #118 desktop lane on the system image (#218 S6f): desktop-shell host tests, then the system-test-hooks build with fw_cfg opt/clean-slate/desktop=q1 on VirtIO-GPU and =q0 on the -vga std framebuffer; each boot must reach init's eight-row settle line, then test-system-desktop's closed-loop driver runs (click, toggle, background click, key, title-bar drag, close, app, desktop shell and compositor faults) with serial, resource-baseline, quiet-stretch and screendump checks; artifacts under target/xtask-artifacts; prints [M10.9] PASS (aliases: m10-desktop, m10.118)");
    println!("  test-m10        M10 milestone gate: every test-m10-* constituent, clean-slate-ui host tests and test-qmp-smoke, then test-m10-desktop; prints [M10 ] PASS (aliases: m10, m10.119)");
    println!("  test-system-terminal #311 system-test-hooks build with fw_cfg opt/clean-slate/desktop=q1 (the default desktop) on a VirtIO-GPU, COM1 and QMP: init settles with ten rows, the terminal shell holds a console session record and the terminal a front-end one, a closed-loop click focuses the terminal, typed echo hello must come back from the terminal's shell through the console session, the window must change, the serial shell still answers, and clicks on the rail's Playground and Terminal slots switch focus through the shell's window list (#237); then (#358) the hooks build faults the terminal (Ctrl-T), its shell (Ctrl-W) and the console service (Ctrl-X): each time the rows that go come back under their restart policies, the others keep their pids, resources return to the baseline, the terminal's shell hangs up rather than reading the serial line, and echo hello-$$ typed into the window must come back from the new session's shell; then a rail click wakes the playground, which must write through the restarted console service from its unchanged pid after the kernel reissued its record on the new port (#368); transcript and screendumps under target/xtask-artifacts/system-terminal; prints [STT ] test-system-terminal PASS (alias: system-terminal)");
    println!("  test-system-monitor #380 system-test-hooks build with fw_cfg opt/clean-slate/desktop=q1 (the default desktop) on a VirtIO-GPU, COM1 and QMP: init settles with the task monitor idle, a click on the rail's Monitor slot starts it, it passes its launch audit and reports a first snapshot with every row, itself and the network counters; a busy loop the serial shell starts must be the process it names the busiest, its window must change between two captures while shown, and the loop must leave its list once it ends, then a click on the rail's Documents slot starts the Documents app (#415), which must pass its launch audit and report ready; transcript and screendumps under target/xtask-artifacts/system-monitor; prints [SMN ] test-system-monitor PASS (alias: system-monitor)");
    println!("  test-system-ledger  #411 system-test-hooks build with fw_cfg opt/clean-slate/desktop=q1 (the default desktop) on a VirtIO-GPU, COM1 and QMP, booted twice on one disk: in the first boot the serial shell fetches the fixture, has a connect outside its policy refused and writes note.txt, then a click on the rail's Shutdown stops every row and powers off; in the second boot the audit service loads its privacy ledger, the serial shell's ledger nsh must list the fixture destination with one connection, the refused destination and note.txt written and created, and the task monitor, opened from the rail, sorted by PID and clicked on the serial shell's row, must report the same lists and show its Access view with each section title and a known row exactly as the host renders them; transcripts and screendump under target/xtask-artifacts/system-ledger; prints [SLG ] test-system-ledger PASS (alias: system-ledger)");
    println!("  test-system-isolation #478 the default image (no kernel features) with fw_cfg opt/clean-slate/desktop=q1 (the default desktop), a virtio tablet and keyboard, and the fixture peer, booted twice on one disk: in the first boot #480/#481 the serial shell starts the hostile fixture's window (row 0x5309, console and graphics only, not on the rail), which without focus must be refused the file picker and the clipboard while a paste in Documents does not reach it; focused by a click it gets the picker, the lane picks a-pick.txt after the arming delay, the window reads it and its list, sibling lookup, neighbouring store ids and write are each refused and recorded, and a paste with focus reaches it and the privacy ledger lists it; then the serial shell starts the hostile fixture program once per attempt (network, port, home, memory-kernel, memory-peer, handles) with the console only; every step must be refused with a native status, the memory attempts must end by a page fault (Faulted(14), $? 142) while the shell still answers, the audit service must print each refusal under prog=hostile, no audit record of another holder may be lost (#504), the fixture must see no packet for the network attempt's destination, and ledger 0x5400:2 must list the refusals; in the second boot, after QEMU was stopped without warning, ledger 0x5400:2 must list the same refusals; a hostile step that succeeds fails the lane as a finding; transcripts under target/xtask-artifacts/system-isolation; prints [ISO ] test-system-isolation PASS (alias: system-isolation)");
    println!("  test-system-documents #416 system-test-hooks build with fw_cfg opt/clean-slate/desktop=q1 (the default desktop) on a VirtIO-GPU, COM1 and QMP, booted three times on one disk: in the first boot a click on the rail's Documents slot starts the Documents app, which must pass its launch audit (console, graphics, the Documents folder, no network) and list no files; a click on New, two typed lines and Ctrl-S must save Untitled with their byte count and the window must match the host render; the serial shell writes private.txt in home and cat Documents/Untitled must print both lines; in the second boot ls lists private.txt but Documents lists one file, the reopened file must match the host render, and a line typed and not saved must be saved to Untitled.unsaved when a click on the rail's Shutdown stops the system; in the third boot Documents lists both files as the host renders them and the recovery file opens with the draft's byte count, then a line typed into it and not saved must be saved to Untitled.unsaved.unsaved when Ctrl-] on COM1 faults the compositor; transcripts and screendumps under target/xtask-artifacts/system-documents; prints [SDC ] test-system-documents PASS (alias: system-documents)");
    println!("  test-system-shutdown #375 system-test-hooks build with fw_cfg opt/clean-slate/desktop=q1 (the default desktop) on a VirtIO-GPU, COM1 and QMP, booted twice on one disk: init settles with ten rows and the desktop shell holding the launcher's connect|launch_power right, a screendump shows the rail's Shutdown and Restart items as the host renders them, the storage service faults twice in the middle of a cp of the serial shell, which must say so with status 1 and work the second time (#826), a click on Shutdown makes init stop every row once, last first, each with [INIT] stop <name> ok, then power off through ACPI S5 so QEMU exits by itself with status 0; then, without -no-reboot, the copied file is there and a click on Restart stops every row the same way, the kernel resets the machine and the guest boots again in the same QEMU session to the settled desktop; transcripts and screendumps under target/xtask-artifacts/system-shutdown; prints [SSD ] test-system-shutdown PASS (alias: system-shutdown)");
    println!("  test-system-tablet  #313 system-test-hooks build on a VirtIO-GPU at q1 plus virtio-keyboard-pci and virtio-tablet-pci: the kernel gives both input slots to virtio, single absolute QMP moves to the tablet must settle exactly on their targets, clicks must hit the expected window at that position, a virtio key reaches the app, and the tablet corners map to the output edges; prints [STB ] test-system-tablet PASS (alias: system-tablet)");
    println!("  test-system-display  #314 system-test-hooks build with fw_cfg opt/clean-slate/display=1024x768 and a virtio tablet, booted twice: on the -vga std framebuffer (q0-bare) the compositor starts at 1024x768 with the window where the cascade puts it, and a screendump matches the host render at that size; on a VirtIO-GPU (q1-bare) the compositor switches to the configured 1024x768 and a screendump matches, then the kernel hook byte Ctrl-V sets the device's smallest mode (640x480) behind the compositor's back, the compositor reports the output changed, the window's whole frame must be inside the smaller output, and a screendump matches the host render at 640x480; prints [SDP ] test-system-display PASS (alias: system-display)");
    println!("  test-system-text    #474 system-test-hooks build with fw_cfg opt/clean-slate/desktop=q1 (the default desktop) on a VirtIO-GPU, COM1 and QMP, one QEMU session on a lane-owned disk restarted once from the rail: Settings' boot instance finds no record; a click on the rail's Settings slot starts Settings, which must pass its launch audit (console, graphics with the settings right, its state directory, no network) and open on the keyboard page with US; a click on German must send and save the layout; in Documents the physical keys Y Z ; ' [ - = e and Enter must save the German line (z, y, umlauts, sharp s, and e acute through the acute dead key) and the serial shell's cat and wc must print it and count its UTF-8 bytes; after Restart Settings' boot instance must apply kb=de, the same keys typed into the reopened Untitled must type German again (cat prints the line twice), and a screendump of the Documents window must match the host render at probe points where the German and US text differ; transcripts and screendumps under target/xtask-artifacts/system-text; prints [STX ] test-system-text PASS (alias: system-text)");
    println!("  test-system-apps    #449 system-test-hooks build with fw_cfg opt/clean-slate/desktop=q1 (the default desktop) on a VirtIO-GPU, COM1 and QMP, one QEMU session on a lane-owned disk restarted once from the rail, with two packages of the greeter sample app (in no program table, not in the kernel image) put in home on the host: the serial shell installs greeter with the console allowed and the audit service must print the kernel's install record; a click on its rail slot must start it under the desktop shell with the console alone, it greets, is refused the network and exits 0, and ledger must name it desktop-shell > greeter; after Restart app list still shows it and a click starts it again; netcheck, installed with the network client denied, must be refused by the kernel (grant-not-allowed, audited grant-not-held); app remove greeter must print the removal record and leave it out of app list and the rail; transcript under target/xtask-artifacts/system-apps; prints [SAP ] test-system-apps PASS (alias: system-apps)");
    println!("  test-system-sharing #461 the default image (no kernel features) with fw_cfg opt/clean-slate/desktop=q1 (the default desktop), a virtio tablet and keyboard, one QEMU session on a lane-owned disk: the serial shell writes a-outside.txt and b-sibling.txt in home; Documents, started from the rail, must pass its launch audit (two directory records, no network) and list no file; Ctrl+N, the line `echo pasted-$$`, Ctrl+S, Ctrl+A and Ctrl+C copy 15 bytes; a rail click focuses the terminal, Ctrl+V must give [COMP] paste source=Documents destination=terminal bytes=15 and [TERM] paste bytes=15 dropped=0, and Enter must make the terminal's shell answer pasted-<its pid>; in Documents Ctrl+O must open the file picker row's instance in open mode, and after the 500 ms arming delay Down, Down, Enter pick a-outside.txt, which Documents must open with its 18 bytes and show as the host renders it at probe points in the editor; ledger 0x5303 pastes must list one paste of 15 bytes from 0x5305 and ledger 0x5305 and 0x5401 pastes none; ledger 0x5305 files must list a-outside.txt read only and Documents/Untitled, and no (home) row or other file of home's, while ledger 0x5306 files lists (home); then (#642) ledger 0x5305 files must list Documents/Untitled (gone), ledger --forget 0x5305 Untitled must say cleared N kept name(s) with the audit service's [ADT ] ledger cleared=K scope=file app=0x5305 lines adding up to N and an [ADT ] #S <shell> allowed ledger clear line for each kernel record, and ledger 0x5305 files must then show each cleared entry by its id with its modes and every other row unchanged; any [ADT ] lost or [ADT ] FAIL line fails; Documents' manifest row must hold the Documents folder and no home grant; transcript and screendump under target/xtask-artifacts/system-sharing; prints [SHR ] test-system-sharing PASS (alias: system-sharing)");
    println!("  test-slatefs-service #550 the shipped storage service on a SlateFS disk, under the slatefs-service-self-test kernel: a program with only a folder capability uses every operation and reaches nothing outside its folder, v1 reads say what v2 says and v1 changes are refused, a reboot reads it all back, the service is held and restarted after each block write of a create, disks it does not recognise or may not serve are refused unwritten, a damaged one is closed, clean-up gets past failed writes, two programs get on beside an 8 MiB write, 60 programs end during one, programs end on a full disk and while every block read fails, the default image settles on a disk the service refuses, and on one it serves the shell and the package loader read files and start an installed app, while touch, rm, mv, cp and > in the shell fail with a storage error; the host scrubs or hashes the disk after every boot; prints [SLT ] test-slatefs-service PASS (alias: slatefs-service)");
    println!("  test-system-uncounted #656 the default image (no kernel features, no desktop) on a lane-owned blank disk with the network fixture peer: the native serial shell creates 140 one-byte files in home, writing each twice in one line (echo>f;echo>f) and then reading each twice in one line (cat f f), so the storage service's 256-entry access ledger fills with entries that each hold an unreported repeat and must give one up; the audit service must print [ADT ] #S <storage pid> uncounted-files n=N app=? with N >= 1 (none before the fill) and ledger in the shell must print (+N file accesses uncounted, app unknown) with N >= 1; any shell error fails; prints the fill's time; transcript under target/xtask-artifacts/system-uncounted; prints [UNC ] test-system-uncounted PASS (alias: system-uncounted)");
    println!("  kernel-host-tests [--shard I/N] Build every embedded userspace ELF, then run the kernel host tests (`cargo test -p clean-slate-kernel --lib`) once per kernel feature set pr.yml lints, less the listed skips; --shard runs every Nth set (#213)");
    println!("  check-personality-boundary Fail when kernel/src/sched, the port engine, the console stream or kernel/src/time names the Linux personality in code (comments and string literals aside); they reach it through the personality hooks (#439)");
    println!("  check-no-linux [--image [PATH]] #442 Fail when a crate other than the kernel (behind linux-personality) and xtask depends on clean-slate-linux-abi, when the default kernel's dependency tree has it (or the linux-personality tree lacks it), or when check-personality-boundary fails; with --image, fail when the kernel image (default: the debug kernel cargo xtask build writes) holds slices of fixtures/busybox/frozen/busybox, the packed root filesystem's header or its CSROOTFS magic");
    println!("  check-slatefs-deps  #660 Fail when clean-slate-store-crypto (the SlateFS extent crypto) has any in-tree crate in its dependency tree (every feature and target; normal, build and dev edges), when its lib.rs is not unconditionally no_std, or when the store no longer depends on it");
    println!("  check-slatefs-test-code --image [PATH] #550 Fail when the kernel (default: the debug kernel cargo xtask build writes) or the shipped storage program holds the marker of the SlateFS lane's block hook or probe launcher, the memory gate's feeder or its labelled storage program");
    println!("  slatefs-memory-gate --run shipped|real-programs|labelled #719 the storage service's heap at full capacity in a release guest (long, so in no suite): 1,024 writers, 1,024 readers, the retirement backlog, a full page cache and the largest requests at once, then 4,096 churn sessions, with the shipped program or the labelled one that is read by owner of its bytes; or rounds of as many real programs as fit; the host scrubs the disk; prints [GATE] slatefs-memory-gate --run NAME PASS");
    println!("  image-report [--base GIT-REF] #660 Print every built service image's PT_LOAD pages as the kernel counts them; fail unless the storage image matches the newest entry of kernel/storage-image-record.toml within one page, that entry gives a change, a reason other than the previous entry's and a reference, STORAGE_SERVICE_MAX_CODE_PAGES is at least the image and at most STORAGE_SERVICE_CAP_MAX_MARGIN_PAGES less one above the record and within STORAGE_SERVICE_DESIGN_BUDGET_PAGES, and (with --base) the record keeps the base's entries and only adds to them");
    println!("  test-serial-input #218 S4 serial receive lane: COM1 on a private loopback socket; the host types a script (plain line, backspace/delete, Ctrl-U, an overlong line, a burst, a full committed buffer, Ctrl-D on a non-empty and an empty line) and checks the echo and every committed read byte for byte; prints [TTY ] PASS (aliases: serial-input)");
    println!("  test-system-boot #218 S3b default image: boots it twice on a fresh lane-owned data disk with the network fixture peer; init starts storage then network, the kernel checks every launched pid holds exactly its manifest grants and reports ready from that pid, boot 1 formats and boot 2 mounts, and the idle thread halts while init waits; prints [SYS ] PASS (aliases: system-boot)");
    println!("  test-system-shell #218 S5 default image to its serial-console shell: COM1 on a private loopback socket, a fresh lane-owned data disk and the network fixture peer; the host types echo, ls /bin, a pipeline, a /tmp write and read and a backspace edit and checks output only execution produces, then exit and Ctrl-D, each followed by a new shell one generation on with a new prompt; prints [SHL ] PASS (aliases: system-shell)");
    println!("  test-system       #218 S7b system-test-hooks build (the default image plus test hooks: COM1 fault bytes for the network service, compositor, desktop shell, app and console service) to its shell, as test-system-shell: first three headless boots: fw_cfg opt/clean-slate/desktop=q1, the ten-row default desktop with the terminal (VirtIO-GPU, where the compositor, desktop shell and app faults must bring back the terminal and its shell too (#358), whose init line must say boot profile=desktop tier=Q1; no display, which boots base; the -vga std framebuffer alone, which runs tier=Q0), then two shell boots with no desktop entry (boot profile=base). The native shell boot: resolve and fetch through network gen 1, a fetch left blocked reading from the fixture's hold port, then Ctrl-\\ faults the network service; the kernel resets the shell's outstanding receive and fetch must fail saying the network service went away, the shell prompt again, init restart network once, gen 2 pass its launch audit and get the shell's client capability re-issued, init settle, and resolve and fetch work again from the same shell; Ctrl-Y and Ctrl-X fault the audit and console services and Ctrl-N silences the console, each restarted under the same shell; a fetch to port 0 is refused and audited under the shell. The BusyBox boot (fw_cfg opt/clean-slate/shell=busybox): a wget blocked on the hold port fails with ECONNRESET when its Linux socket is lost, wget works again through gen 2, and a refused wget is audited under its forked child; prints [STM ] PASS (aliases: system)");
    println!("  run-m10-desktop [--framebuffer] Alias for run --desktop [--framebuffer]: the default image's desktop in a QEMU window, VirtIO-GPU at Q1, or the -vga std framebuffer at Q0");
    println!("  test-m3-lifecycle Build the M3.4 process/thread-lifecycle kernel, run QEMU, and validate PASS markers");
    println!("  test-m3-ipc Build the M3.5 capability-authorized IPC kernel, run QEMU, and validate PASS markers");
    println!("  test-m3-resources Build the M3.6 resource-accounting kernel, run QEMU, and validate PASS markers");
    println!("  test-m4-crash-service Build the M4.7 crash-service fixture kernel, run QEMU, and validate PASS markers");
    println!("  test-m4-service-lifecycle Build the M4.2 service lifecycle kernel, run QEMU, and validate PASS markers");
    println!("  test-m4-supervisor Build the M4.3 supervisor userspace image and QEMU integration self-test");
    println!("  test-m4-restart-policy Run M4.6 host restart-policy convergence tests and build the CPL3 image");
    println!("  test-m4-recovery Build the M4.8 recovery supervisor kernel boot and validate ordered markers");
    println!("  test-m4       M4 milestone gate: every test-m4-* constituent (service-lifecycle, supervisor, crash-service, recovery, restart-policy)");
    println!("  test-m5       M5 milestone gate: every test-m5-* constituent (disk-harness, block, storage, crash-matrix, persistence, crash-recovery)");
    println!("  test-m5-block Build the M5.2 virtio-block kernel, run QEMU, and validate ordered markers");
    println!("  test-m7-net-device Build the M7.2 virtio-net kernel, run QEMU with the hermetic fixture peer, and validate ordered markers");
    println!("  test-m7-tls       M7.6 TLS client acceptance (pass + fail-closed QEMU boots)");
    println!("  gen-m7-fixture-certs  Regenerate repository-owned M7 TLS fixture certificates");
    println!(
        "  gen-raster-font       Regenerate raster/src/font/spleen_8x16.rs from the vendored BDF"
    );
    println!("  package <app> [--out <path>] Build a native app package (#445; apps: hello), default target/packages/<app>.csapp, and parse it back");
    println!("  verify-m8-fixture Verify committed Linux hello ELF hash and pinned metadata");
    println!(
        "  verify-m9-fixture Verify BusyBox hash, ELF metadata, and deterministic rootfs image"
    );
    println!("  test-m7-dns         Build the M7.5 DNS resolver kernel, run QEMU with the hermetic fixture peer, and validate ordered markers");
    println!("  test-m5-storage Build the M5.7 integrated storage-path acceptance boot");
    println!("  test-m5-crash-matrix Run the host-side M5.6 crash-consistency matrix");
    println!("  test-m5-persistence Two-boot persistent-disk M5 acceptance using the production storage path");
    println!(
        "  test-m5-crash-recovery Ten-boot abrupt-stop and torn-write crash-recovery M5 acceptance"
    );
    println!("                 Pass --keep-disk to preserve target/m5/m5-data.img for debugging");
    println!("  test-m5-disk-harness Two-boot M5 disk harness with host-side sentinel validation");
    println!(
        "                 Uses M1 markers only; does not assert milestone-level storage behavior"
    );
    println!(
        "  test-m6       M6 milestone gate: capability host tests plus fixture smoke and QEMU constituents"
    );
    println!("  test-m6-fixture-smoke Build M6 fixture/storage images and validate harness smoke markers");
    println!("  test-m8-linux-image Boot the M8.2 Linux ELF loader self-test (fixture constructed, entered, torn down) and validate ordered markers (aliases: m8-linux-image, m8.2)");
    println!(
        "  test-m6-object Build M6 object-capability constituent boot and validate ordered markers"
    );
    println!(
        "  test-m7-net-service Build M7.3 network-service constituent boot and validate ordered markers (aliases: m7-net-service, m7.3)"
    );
    println!(
        "  test-m7-network Build M7.8 converged network path boot (VirtIO-net -> CPL3 service -> capability lane -> DNS/TCP/TLS) and validate ordered markers (aliases: m7-network, m7.8)"
    );
    println!("  test-m6-process-control Build M6 process-control constituent boot and validate ordered markers");
    println!("  test-m6-delegation Build M6 delegation/attenuation constituent boot and validate ordered markers");
    println!("  test-m6-revocation Build M6 revocation/teardown constituent boot and validate ordered markers");
    println!(
        "  test-m6-audit Build M6 capability audit constituent boot and validate ordered markers"
    );
    println!(
        "  test-m6-capabilities Build M6.8 capability convergence boot and validate ordered markers"
    );
    println!(
        "  test-m7-net-caps Build M7.7 network capability broker boot and validate ordered markers"
    );
    println!("  test-m7          M7 milestone gate: every test-m7-* constituent (net-device, net-service, network, net-caps, dns, tls)");
    println!("  m5-disk-create Create deterministic M5 data disk if missing (preserve existing)");
    println!("  m5-disk-reset Recreate deterministic blank M5 data disk");
    println!("  m5-disk-inspect Print M5 data disk path and size");
    println!("  run-gdb      Build the default image, launch paused with gdb endpoint (:1234), data disk as for run");
    println!("  run-gdb-entry Build debug-entry kernel, pause QEMU, trap in efi_main");
    println!("  build        Build debug UEFI kernel only");
    println!("  build-release  Build release UEFI kernel only");
}

#[derive(Clone, Debug)]
struct OvmfPaths {
    code: PathBuf,
    vars_template: PathBuf,
}

#[derive(Debug, PartialEq, Eq)]
enum ParsedCommand {
    Run,
    TestM1,
    TestM2,
    TestM3,
    TestM3AddressSpace,
    TestM3Entry,
    TestM3Syscall,
    TestM8LinuxDispatch,
    TestM9SyscallFailClosed,
    TestM9BlockWake,
    TestM9StackGuard,
    TestM9FdCore,
    TestM9LinuxTrace,
    TestM8LinuxHello,
    TestM8,
    TestM3Lifecycle,
    TestM3Ipc,
    TestM3Resources,
    TestM4CrashService,
    TestM4ServiceLifecycle,
    TestM4Supervisor,
    TestM4RestartPolicy,
    TestM4,
    TestM4Recovery,
    TestM5,
    TestM5Block,
    TestM7NetDevice,
    TestM7Tls,
    GenM7FixtureCerts,
    GenRasterFont,
    Package,
    VerifyM8Fixture,
    VerifyM9Fixture,
    TestM7Dns,
    TestM5Storage,
    TestM5CrashMatrix,
    TestM5Persistence,
    TestM5CrashRecovery,
    TestM5DiskHarness,
    TestM6FixtureSmoke,
    TestM8LinuxImage,
    TestM9LowVa,
    TestM9LinuxExec,
    TestM9LinuxRuntime,
    TestM9LinuxSocket,
    TestM9LinuxProc,
    TestM9Rootfs,
    TestM9LinuxFs,
    TestM9Userspace,
    TestM9,
    TestM6Object,
    TestM7NetService,
    TestM7Network,
    TestM6ProcessControl,
    TestM6Delegation,
    TestM6Revocation,
    TestM6Audit,
    TestM6Capabilities,
    TestM7NetCaps,
    TestM7,
    TestM6,
    TestM10Contract,
    TestM10Compositor,
    TestM10App,
    TestM10Nxe,
    TestM10Port,
    TestM10NativeMemory,
    TestM10Clock,
    TestM10Power,
    TestNetAcceptance,
    NetAcceptanceRelay,
    TestM10Storage,
    TestM10Net,
    TestM10NetListen,
    TestM10Spawn,
    TestQmpSmoke,
    TestM10VirtioModern,
    TestM10VirtioGpu,
    TestM10Framebuffer,
    TestM10SharedBuffer,
    TestM10InputSmoke,
    TestSerialInput,
    KernelHostTests,
    CheckPersonalityBoundary,
    CheckNoLinux,
    CheckSlatefsDeps,
    CheckSlatefsTestCode,
    SlatefsMemoryGate,
    ImageReport,
    TestSystemBoot,
    TestSystemShell,
    TestSystem,
    TestSystemDesktop,
    TestSystemTerminal,
    TestSystemMonitor,
    TestSystemLedger,
    TestSystemIsolation,
    TestSystemDocuments,
    TestSystemShutdown,
    TestSystemNativeShell,
    TestSystemTablet,
    TestSystemDisplay,
    TestSystemText,
    TestSystemApps,
    TestSystemSharing,
    TestSystemUncounted,
    TestSlatefsService,
    TestM10Desktop,
    TestM10,
    RunM10Desktop,
    M5DiskCreate,
    M5DiskReset,
    M5DiskInspect,
    RunGdb,
    RunGdbEntry,
    Build,
    BuildRelease,
    Help,
    Invalid(String),
}

fn parse_command(command: Option<&std::ffi::OsStr>) -> ParsedCommand {
    match command {
        Some(cmd) if cmd == "run" => ParsedCommand::Run,
        Some(cmd) if cmd == "test-m1" => ParsedCommand::TestM1,
        Some(cmd) if cmd == "test-m9-low-va" || cmd == "m9-low-va" => ParsedCommand::TestM9LowVa,
        Some(cmd) if cmd == "test-m9-linux-exec" || cmd == "m9-linux-exec" || cmd == "m9.146" => {
            ParsedCommand::TestM9LinuxExec
        }
        Some(cmd)
            if cmd == "test-m9-linux-runtime" || cmd == "m9-linux-runtime" || cmd == "m9.103" =>
        {
            ParsedCommand::TestM9LinuxRuntime
        }
        Some(cmd)
            if cmd == "test-m9-linux-socket" || cmd == "m9-linux-socket" || cmd == "m9.105" =>
        {
            ParsedCommand::TestM9LinuxSocket
        }
        Some(cmd) if cmd == "test-m9-linux-proc" || cmd == "m9-linux-proc" || cmd == "m9.102" => {
            ParsedCommand::TestM9LinuxProc
        }
        Some(cmd) if cmd == "test-m9-rootfs" || cmd == "m9-rootfs" || cmd == "m9.104" => {
            ParsedCommand::TestM9Rootfs
        }
        Some(cmd) if cmd == "test-m9-linux-fs" || cmd == "m9-linux-fs" || cmd == "m9.101" => {
            ParsedCommand::TestM9LinuxFs
        }
        Some(cmd) if cmd == "test-m9-userspace" || cmd == "m9-userspace" || cmd == "m9.107" => {
            ParsedCommand::TestM9Userspace
        }
        Some(cmd) if cmd == "test-m2" => ParsedCommand::TestM2,
        Some(cmd) if cmd == "test-m3" => ParsedCommand::TestM3,
        Some(cmd) if cmd == "test-m3-address-space" => ParsedCommand::TestM3AddressSpace,
        Some(cmd) if cmd == "test-m3-entry" => ParsedCommand::TestM3Entry,
        Some(cmd) if cmd == "test-m3-syscall" => ParsedCommand::TestM3Syscall,
        Some(cmd) if cmd == "test-m8-linux-dispatch" => ParsedCommand::TestM8LinuxDispatch,
        Some(cmd)
            if cmd == "test-m9-syscall-fail-closed"
                || cmd == "m9-syscall-fail-closed"
                || cmd == "m9.143" =>
        {
            ParsedCommand::TestM9SyscallFailClosed
        }
        Some(cmd) if cmd == "test-m9-block-wake" || cmd == "m9-block-wake" || cmd == "m9.145" => {
            ParsedCommand::TestM9BlockWake
        }
        Some(cmd) if cmd == "test-m9-stack-guard" || cmd == "m9-stack-guard" || cmd == "m9.162" => {
            ParsedCommand::TestM9StackGuard
        }
        Some(cmd) if cmd == "test-m9-fd-core" || cmd == "m9-fd-core" || cmd == "m9.147" => {
            ParsedCommand::TestM9FdCore
        }
        Some(cmd) if cmd == "test-m9-linux-trace" || cmd == "m9-linux-trace" || cmd == "m9.106" => {
            ParsedCommand::TestM9LinuxTrace
        }
        Some(cmd) if cmd == "test-m8-linux-hello" || cmd == "m8-linux-hello" || cmd == "m8.7" => {
            ParsedCommand::TestM8LinuxHello
        }
        Some(cmd) if cmd == "test-m8" || cmd == "m8" || cmd == "m8.9" => ParsedCommand::TestM8,
        Some(cmd) if cmd == "test-m9" || cmd == "m9" || cmd == "m9.9" => ParsedCommand::TestM9,
        Some(cmd) if cmd == "test-m3-lifecycle" => ParsedCommand::TestM3Lifecycle,
        Some(cmd) if cmd == "test-m3-ipc" => ParsedCommand::TestM3Ipc,
        Some(cmd) if cmd == "test-m3-resources" => ParsedCommand::TestM3Resources,
        Some(cmd) if cmd == "test-m4-crash-service" => ParsedCommand::TestM4CrashService,
        Some(cmd) if cmd == "test-m4-service-lifecycle" => ParsedCommand::TestM4ServiceLifecycle,
        Some(cmd) if cmd == "test-m4-supervisor" => ParsedCommand::TestM4Supervisor,
        Some(cmd) if cmd == "test-m4-restart-policy" => ParsedCommand::TestM4RestartPolicy,
        Some(cmd) if cmd == "test-m4" => ParsedCommand::TestM4,
        Some(cmd) if cmd == "test-m4-recovery" => ParsedCommand::TestM4Recovery,
        Some(cmd) if cmd == "test-m5" => ParsedCommand::TestM5,
        Some(cmd) if cmd == "test-m5-block" => ParsedCommand::TestM5Block,
        Some(cmd) if cmd == "test-m7-net-device" || cmd == "m7-net-device" || cmd == "m7.2" => {
            ParsedCommand::TestM7NetDevice
        }
        Some(cmd) if cmd == "test-m7-tls" || cmd == "m7-tls" || cmd == "m7.6" => {
            ParsedCommand::TestM7Tls
        }
        Some(cmd) if cmd == "gen-m7-fixture-certs" => ParsedCommand::GenM7FixtureCerts,
        Some(cmd) if cmd == "gen-raster-font" => ParsedCommand::GenRasterFont,
        Some(cmd) if cmd == "package" => ParsedCommand::Package,
        Some(cmd) if cmd == "verify-m8-fixture" => ParsedCommand::VerifyM8Fixture,
        Some(cmd) if cmd == "verify-m9-fixture" => ParsedCommand::VerifyM9Fixture,
        Some(cmd) if cmd == "test-m7-dns" || cmd == "m7-dns" || cmd == "m7.5" => {
            ParsedCommand::TestM7Dns
        }
        Some(cmd) if cmd == "test-m5-storage" => ParsedCommand::TestM5Storage,
        Some(cmd) if cmd == "test-m5-crash-matrix" => ParsedCommand::TestM5CrashMatrix,
        Some(cmd) if cmd == "test-m5-persistence" => ParsedCommand::TestM5Persistence,
        Some(cmd) if cmd == "test-m5-crash-recovery" => ParsedCommand::TestM5CrashRecovery,
        Some(cmd) if cmd == "test-m5-disk-harness" => ParsedCommand::TestM5DiskHarness,
        Some(cmd) if cmd == "test-m6-fixture-smoke" => ParsedCommand::TestM6FixtureSmoke,
        Some(cmd) if cmd == "test-m8-linux-image" || cmd == "m8-linux-image" || cmd == "m8.2" => {
            ParsedCommand::TestM8LinuxImage
        }
        Some(cmd) if cmd == "test-m6-object" => ParsedCommand::TestM6Object,
        Some(cmd) if cmd == "test-m7-net-service" || cmd == "m7-net-service" || cmd == "m7.3" => {
            ParsedCommand::TestM7NetService
        }
        Some(cmd) if cmd == "test-m7-network" || cmd == "m7-network" || cmd == "m7.8" => {
            ParsedCommand::TestM7Network
        }
        Some(cmd) if cmd == "test-m6-process-control" => ParsedCommand::TestM6ProcessControl,
        Some(cmd) if cmd == "test-m6-delegation" => ParsedCommand::TestM6Delegation,
        Some(cmd) if cmd == "test-m6-revocation" || cmd == "m6-revocation" || cmd == "m6.6" => {
            ParsedCommand::TestM6Revocation
        }
        Some(cmd) if cmd == "test-m6-audit" => ParsedCommand::TestM6Audit,
        Some(cmd) if cmd == "test-m6-capabilities" || cmd == "m6-capabilities" || cmd == "m6.8" => {
            ParsedCommand::TestM6Capabilities
        }
        Some(cmd) if cmd == "test-m7-net-caps" || cmd == "m7-net-caps" || cmd == "m7.7" => {
            ParsedCommand::TestM7NetCaps
        }
        Some(cmd) if cmd == "test-m7" || cmd == "m7" || cmd == "m7.9" => ParsedCommand::TestM7,
        Some(cmd) if cmd == "test-m6" || cmd == "m6" || cmd == "m6.9" => ParsedCommand::TestM6,
        Some(cmd) if cmd == "test-m10-contract" || cmd == "m10-contract" => {
            ParsedCommand::TestM10Contract
        }
        Some(cmd)
            if cmd == "test-m10-compositor" || cmd == "m10-compositor" || cmd == "m10.112" =>
        {
            ParsedCommand::TestM10Compositor
        }
        Some(cmd) if cmd == "test-m10-app" || cmd == "m10-app" || cmd == "m10.117" => {
            ParsedCommand::TestM10App
        }
        Some(cmd) if cmd == "test-m10-nxe" || cmd == "m10-nxe" => ParsedCommand::TestM10Nxe,
        Some(cmd) if cmd == "test-m10-port" || cmd == "m10-port" || cmd == "m10.200" => {
            ParsedCommand::TestM10Port
        }
        Some(cmd)
            if cmd == "test-m10-native-memory"
                || cmd == "m10-native-memory"
                || cmd == "m10.306" =>
        {
            ParsedCommand::TestM10NativeMemory
        }
        Some(cmd) if cmd == "test-m10-clock" || cmd == "m10-clock" || cmd == "m10.308" => {
            ParsedCommand::TestM10Clock
        }
        Some(cmd) if cmd == "test-m10-power" || cmd == "m10-power" || cmd == "m10.372" => {
            ParsedCommand::TestM10Power
        }
        Some(cmd) if cmd == "test-net-acceptance" || cmd == "net-acceptance" => {
            ParsedCommand::TestNetAcceptance
        }
        Some(cmd) if cmd == net_acceptance::RELAY_COMMAND => ParsedCommand::NetAcceptanceRelay,
        Some(cmd) if cmd == "test-m10-storage" || cmd == "m10-storage" || cmd == "m10.312" => {
            ParsedCommand::TestM10Storage
        }
        Some(cmd) if cmd == "test-m10-net" || cmd == "m10-net" || cmd == "m10.353" => {
            ParsedCommand::TestM10Net
        }
        Some(cmd)
            if cmd == "test-m10-net-listen" || cmd == "m10-net-listen" || cmd == "m10.359" =>
        {
            ParsedCommand::TestM10NetListen
        }
        Some(cmd) if cmd == "test-m10-spawn" || cmd == "m10-spawn" || cmd == "m10.389" => {
            ParsedCommand::TestM10Spawn
        }
        Some(cmd) if cmd == "test-qmp-smoke" || cmd == "qmp-smoke" => ParsedCommand::TestQmpSmoke,
        Some(cmd) if cmd == "test-m10-virtio-modern" || cmd == "m10-virtio-modern" => {
            ParsedCommand::TestM10VirtioModern
        }
        Some(cmd) if cmd == "test-m10-virtio-gpu" || cmd == "m10-virtio-gpu" => {
            ParsedCommand::TestM10VirtioGpu
        }
        Some(cmd) if cmd == "test-m10-framebuffer" || cmd == "m10-framebuffer" => {
            ParsedCommand::TestM10Framebuffer
        }
        Some(cmd) if cmd == "test-m10-shared-buffer" || cmd == "m10-shared-buffer" => {
            ParsedCommand::TestM10SharedBuffer
        }
        Some(cmd) if cmd == "test-m10-input-smoke" || cmd == "m10-input-smoke" => {
            ParsedCommand::TestM10InputSmoke
        }
        Some(cmd) if cmd == "test-m10-desktop" || cmd == "m10-desktop" || cmd == "m10.118" => {
            ParsedCommand::TestM10Desktop
        }
        Some(cmd) if cmd == "test-m10" || cmd == "m10" || cmd == "m10.119" => {
            ParsedCommand::TestM10
        }
        Some(cmd) if cmd == "run-m10-desktop" => ParsedCommand::RunM10Desktop,
        Some(cmd) if cmd == "test-serial-input" || cmd == "serial-input" => {
            ParsedCommand::TestSerialInput
        }
        Some(cmd) if cmd == "kernel-host-tests" => ParsedCommand::KernelHostTests,
        Some(cmd) if cmd == "check-personality-boundary" => ParsedCommand::CheckPersonalityBoundary,
        Some(cmd) if cmd == "check-no-linux" => ParsedCommand::CheckNoLinux,
        Some(cmd) if cmd == "check-slatefs-deps" => ParsedCommand::CheckSlatefsDeps,
        Some(cmd) if cmd == "check-slatefs-test-code" => ParsedCommand::CheckSlatefsTestCode,
        Some(cmd) if cmd == "slatefs-memory-gate" => ParsedCommand::SlatefsMemoryGate,
        Some(cmd) if cmd == "image-report" => ParsedCommand::ImageReport,
        Some(cmd) if cmd == "test-system-boot" || cmd == "system-boot" => {
            ParsedCommand::TestSystemBoot
        }
        Some(cmd) if cmd == "test-system-shell" || cmd == "system-shell" => {
            ParsedCommand::TestSystemShell
        }
        Some(cmd) if cmd == "test-system" || cmd == "system" => ParsedCommand::TestSystem,
        Some(cmd) if cmd == "test-system-desktop" || cmd == "system-desktop" => {
            ParsedCommand::TestSystemDesktop
        }
        Some(cmd) if cmd == "test-system-terminal" || cmd == "system-terminal" => {
            ParsedCommand::TestSystemTerminal
        }
        Some(cmd) if cmd == "test-system-monitor" || cmd == "system-monitor" => {
            ParsedCommand::TestSystemMonitor
        }
        Some(cmd) if cmd == "test-system-ledger" || cmd == "system-ledger" => {
            ParsedCommand::TestSystemLedger
        }
        Some(cmd) if cmd == "test-system-isolation" || cmd == "system-isolation" => {
            ParsedCommand::TestSystemIsolation
        }
        Some(cmd) if cmd == "test-system-documents" || cmd == "system-documents" => {
            ParsedCommand::TestSystemDocuments
        }
        Some(cmd) if cmd == "test-system-shutdown" || cmd == "system-shutdown" => {
            ParsedCommand::TestSystemShutdown
        }
        Some(cmd) if cmd == "test-system-native-shell" || cmd == "system-native-shell" => {
            ParsedCommand::TestSystemNativeShell
        }
        Some(cmd) if cmd == "test-system-tablet" || cmd == "system-tablet" => {
            ParsedCommand::TestSystemTablet
        }
        Some(cmd) if cmd == "test-system-display" || cmd == "system-display" => {
            ParsedCommand::TestSystemDisplay
        }
        Some(cmd) if cmd == "test-system-text" || cmd == "system-text" => {
            ParsedCommand::TestSystemText
        }
        Some(cmd) if cmd == "test-system-apps" || cmd == "system-apps" => {
            ParsedCommand::TestSystemApps
        }
        Some(cmd) if cmd == "test-system-sharing" || cmd == "system-sharing" => {
            ParsedCommand::TestSystemSharing
        }
        Some(cmd) if cmd == "test-system-uncounted" || cmd == "system-uncounted" => {
            ParsedCommand::TestSystemUncounted
        }
        Some(cmd) if cmd == "test-slatefs-service" || cmd == "slatefs-service" => {
            ParsedCommand::TestSlatefsService
        }
        Some(cmd) if cmd == "m5-disk-create" => ParsedCommand::M5DiskCreate,
        Some(cmd) if cmd == "m5-disk-reset" => ParsedCommand::M5DiskReset,
        Some(cmd) if cmd == "m5-disk-inspect" => ParsedCommand::M5DiskInspect,
        Some(cmd) if cmd == "run-gdb" => ParsedCommand::RunGdb,
        Some(cmd) if cmd == "run-gdb-entry" => ParsedCommand::RunGdbEntry,
        Some(cmd) if cmd == "build" => ParsedCommand::Build,
        Some(cmd) if cmd == "build-release" => ParsedCommand::BuildRelease,
        Some(cmd) if cmd == "help" || cmd == "--help" || cmd == "-h" => ParsedCommand::Help,
        Some(cmd) => ParsedCommand::Invalid(cmd.to_string_lossy().into_owned()),
        None => ParsedCommand::Help,
    }
}

fn ovmf_from_env(code: Option<OsString>, vars: Option<OsString>) -> Option<OvmfPaths> {
    match (code, vars) {
        (Some(code), Some(vars)) => Some(OvmfPaths {
            code: PathBuf::from(code),
            vars_template: PathBuf::from(vars),
        }),
        _ => None,
    }
}

/// OVMF_VARS in the environment often points at a workspace working copy that
/// QEMU mutates; never use that file as the copy source for the next boot.
fn resolve_ovmf_vars_template(code: &Path, env_vars: &Path) -> PathBuf {
    if !ovmf_vars_env_is_mutable_working_copy(env_vars) {
        return env_vars.to_path_buf();
    }
    stock_ovmf_vars_beside_code(code).unwrap_or_else(|| env_vars.to_path_buf())
}

fn ovmf_vars_env_is_mutable_working_copy(path: &Path) -> bool {
    if path
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.starts_with(ovmf_vars::RUNTIME_VARS_PREFIX))
    {
        return true;
    }
    let root = workspace_root();
    path == root.join("target").join("OVMF_VARS.fd")
        || path == root.join("target").join("m5").join("OVMF_VARS.fd")
}

fn stock_ovmf_vars_beside_code(code: &Path) -> Option<PathBuf> {
    let parent = code.parent()?;
    for name in [
        "edk2-x86_64-vars.fd",
        "edk2-i386-vars.fd",
        "OVMF_VARS.fd",
        "OVMF_VARS_4M.fd",
    ] {
        let candidate = parent.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn select_ovmf_from_candidates(
    candidates: impl IntoIterator<Item = OvmfPaths>,
) -> Option<OvmfPaths> {
    candidates
        .into_iter()
        .find(|ovmf| ovmf.code.is_file() && ovmf.vars_template.is_file())
}

#[derive(Debug)]
enum XtaskError {
    CommandFailed {
        command: String,
        status: String,
    },
    CommandTimedOut {
        command: String,
        timeout: u64,
        /// Last output lines (and the marker still awaited), so a hang is diagnosable
        /// from the one-line error.
        context: String,
    },
    InvalidCommand(String),
    InvalidOption(String),
    Io(std::io::Error),
    InvalidDiskSize {
        path: PathBuf,
        expected: u64,
        actual: u64,
    },
    /// A reused data disk holds another object-store format version.
    StaleDataDisk {
        path: PathBuf,
        found: u16,
        expected: u16,
    },
    /// A reused data disk is neither blank nor mountable; the storage service refuses it.
    UnusableDataDisk {
        path: PathBuf,
        reason: String,
    },
    /// A reused data disk's superblock slots hold only part of a fresh format: an interrupted
    /// first format, or damage that left the same bytes. The storage service refuses it.
    InterruptedFormatDataDisk {
        path: PathBuf,
    },
    M5PhaseFailed {
        phase: String,
        reason: String,
    },
    M5SentinelMismatch,
    MissingMarker(String),
    MissingFile(PathBuf),
    MissingOvmf,
    UnsafePath(PathBuf),
    Validation(String),
    Qmp {
        lane: &'static str,
        step: String,
        error: qmp::QmpError,
    },
    /// An [`AcceptanceDriver`] hook failed; QEMU has been stopped.
    DriverFailed {
        reason: String,
        context: String,
    },
}

impl Display for XtaskError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            XtaskError::Validation(reason) => write!(f, "validation failed: {reason}"),
            XtaskError::CommandFailed { command, status } => {
                write!(f, "command `{command}` failed with status {status}")
            }
            XtaskError::CommandTimedOut {
                command,
                timeout,
                context,
            } => {
                write!(f, "command `{command}` timed out after {timeout}s{context}")
            }
            XtaskError::InvalidCommand(command) => write!(f, "unknown command `{command}`"),
            XtaskError::InvalidOption(option) => {
                write!(f, "unknown option `{option}`")
            }
            XtaskError::Io(error) => write!(f, "{error}"),
            XtaskError::InvalidDiskSize {
                path,
                expected,
                actual,
            } => write!(
                f,
                "disk image {} has size {} bytes, expected {} bytes",
                path.display(),
                actual,
                expected
            ),
            XtaskError::StaleDataDisk {
                path,
                found,
                expected,
            } => write!(
                f,
                "data disk {} holds object-store format v{found}, but this build's storage service expects v{expected} and would refuse it; delete {} to start from a blank disk",
                path.display(),
                path.display()
            ),
            XtaskError::UnusableDataDisk { path, reason } => write!(
                f,
                "data disk {} is not blank and cannot be mounted: {reason}; the storage service refuses it rather than reformat it, so delete {} to start from a blank disk",
                path.display(),
                path.display()
            ),
            XtaskError::InterruptedFormatDataDisk { path } => write!(
                f,
                "data disk {} holds an interrupted first format, or is corrupt (its superblock slots hold only part of a fresh format); the storage service refuses it rather than reformat it, so delete {} to start from a blank disk",
                path.display(),
                path.display()
            ),
            XtaskError::M5PhaseFailed { phase, reason } => {
                write!(f, "M5 phase `{phase}` failed: {reason}")
            }
            XtaskError::M5SentinelMismatch => write!(
                f,
                "M5 host sentinel changed between phases; persistence image was not reused as expected"
            ),
            XtaskError::MissingMarker(marker) => {
                write!(f, "acceptance output missing required marker `{marker}`")
            }
            XtaskError::MissingFile(path) => write!(f, "missing file: {}", path.display()),
            XtaskError::MissingOvmf => write!(
                f,
                "OVMF firmware not found. Set OVMF_CODE and OVMF_VARS or install OVMF."
            ),
            XtaskError::UnsafePath(path) => write!(
                f,
                "refusing to modify non-test-owned disk path {}",
                path.display()
            ),
            XtaskError::Qmp { lane, step, error } => {
                write!(f, "{lane} QMP script at {step}: {error}")
            }
            XtaskError::DriverFailed { reason, context } => {
                write!(f, "acceptance driver failed: {reason}{context}")
            }
        }
    }
}

impl From<std::io::Error> for XtaskError {
    fn from(value: std::io::Error) -> Self {
        XtaskError::Io(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Mutex, OnceLock};
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn soft_crypto_cfgs_are_added_to_rustflags_once() {
        assert_eq!(
            with_soft_crypto_cfgs("-D warnings"),
            "-D warnings --cfg aes_force_soft --cfg chacha20_force_soft --cfg poly1305_force_soft \
             --cfg polyval_force_soft"
        );
        assert_eq!(
            with_soft_crypto_cfgs(""),
            "--cfg aes_force_soft --cfg chacha20_force_soft --cfg poly1305_force_soft \
             --cfg polyval_force_soft"
        );
        let full = "-D warnings --cfg aes_force_soft --cfg chacha20_force_soft \
                    --cfg poly1305_force_soft --cfg polyval_force_soft";
        assert_eq!(with_soft_crypto_cfgs(full), full);
        assert_eq!(
            with_soft_crypto_cfgs("--cfg poly1305_force_soft"),
            "--cfg poly1305_force_soft --cfg aes_force_soft --cfg chacha20_force_soft \
             --cfg polyval_force_soft"
        );
        // The value CI set before #650: only the missing cfgs are added.
        assert_eq!(
            with_soft_crypto_cfgs(
                "-D warnings --cfg chacha20_force_soft --cfg poly1305_force_soft"
            ),
            "-D warnings --cfg chacha20_force_soft --cfg poly1305_force_soft --cfg aes_force_soft \
             --cfg polyval_force_soft"
        );
        // The value CI set before #658: only the missing cfg is added.
        assert_eq!(
            with_soft_crypto_cfgs(
                "-D warnings --cfg aes_force_soft --cfg chacha20_force_soft \
                 --cfg poly1305_force_soft"
            ),
            "-D warnings --cfg aes_force_soft --cfg chacha20_force_soft --cfg poly1305_force_soft \
             --cfg polyval_force_soft"
        );
    }

    /// The same cfgs reach every bare-metal build: the cargo config for plain cargo, the
    /// workflow's RUSTFLAGS for CI (a RUSTFLAGS variable replaces the config's lists).
    #[test]
    fn soft_crypto_cfgs_are_in_the_cargo_config_and_the_workflow() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let config = fs::read_to_string(root.join(".cargo/config.toml")).expect("config");
        for target in ["x86_64-unknown-uefi", "x86_64-unknown-none"] {
            let section = config
                .split(&format!("[target.{target}]"))
                .nth(1)
                .unwrap_or_else(|| panic!("no [target.{target}] in .cargo/config.toml"));
            let rustflags = section.lines().find(|line| line.starts_with("rustflags"));
            for cfg in SOFT_CRYPTO_CFGS {
                assert!(
                    rustflags.is_some_and(|line| line.contains(&format!("\"--cfg\", \"{cfg}\""))),
                    "{target} rustflags lack --cfg {cfg}"
                );
            }
        }
        let workflow = fs::read_to_string(root.join(".github/workflows/pr.yml")).expect("pr.yml");
        let rustflags = workflow
            .lines()
            .find(|line| line.trim_start().starts_with("RUSTFLAGS:"))
            .expect("pr.yml sets RUSTFLAGS");
        let value = rustflags
            .split_once(':')
            .map(|(_, value)| value.trim().trim_matches('"'));
        assert_eq!(value.map(with_soft_crypto_cfgs).as_deref(), value);
    }

    #[test]
    fn qemu_version_reads_the_emulator_line() {
        let windows = "QEMU emulator version 11.1.0 (v11.1.0-12130-ge470268ff4)\r\n\
                       Copyright (c) 2003-2026 Fabrice Bellard and the QEMU Project developers\r\n";
        assert_eq!(
            qemu_version(windows),
            Some("11.1.0 (v11.1.0-12130-ge470268ff4)")
        );
        assert_eq!(
            qemu_version("QEMU emulator version 8.2.2 (Debian 1:8.2.2+ds-0ubuntu1.4)\n"),
            Some("8.2.2 (Debian 1:8.2.2+ds-0ubuntu1.4)")
        );
        assert_eq!(qemu_version("qemu-system-x86_64: unknown option\n"), None);
    }

    fn qemu_argv(config: &VmLaunchConfig, wait_for_gdb: bool) -> Vec<String> {
        let ovmf = OvmfPaths {
            code: PathBuf::from("CODE.fd"),
            vars_template: PathBuf::from("TEMPLATE.fd"),
        };
        qemu_command(
            &ovmf,
            Path::new("RUN_VARS.fd"),
            Path::new("ESP"),
            config,
            wait_for_gdb,
        )
        .get_args()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect()
    }

    #[test]
    fn qemu_argv_without_qmp_options_is_unchanged() {
        let config = VmLaunchConfig {
            cpu_model: Some(RDRAND_CPU_MODEL),
            ..VmLaunchConfig::default()
        };
        assert_eq!(
            qemu_argv(&config, true),
            [
                "-machine",
                "q35",
                "-m",
                "512M",
                "-serial",
                "stdio",
                "-display",
                "none",
                "-no-reboot",
                "-device",
                "isa-debug-exit,iobase=0xf4,iosize=0x04",
                "-drive",
                "if=pflash,format=raw,readonly=on,file=CODE.fd",
                "-drive",
                "if=pflash,format=raw,file=RUN_VARS.fd",
                "-drive",
                "format=raw,file=fat:rw:ESP",
                "-cpu",
                "qemu64,+rdrand,+smep,+smap,+umip",
                "-S",
                "-s",
            ]
        );
    }

    #[test]
    fn every_lane_cpu_exposes_the_kernel_guards() {
        let plain = qemu_argv(&VmLaunchConfig::default(), false);
        assert!(plain
            .windows(2)
            .any(|pair| pair == ["-cpu", "qemu64,+smep,+smap,+umip"]));
        for model in [GUARDED_CPU_MODEL, RDRAND_CPU_MODEL] {
            for feature in ["+smep", "+smap", "+umip"] {
                assert!(model.split(',').any(|part| part == feature), "{model}");
            }
        }
    }

    #[test]
    fn machine_extra_only_extends_the_machine_argument() {
        let plain = qemu_argv(&VmLaunchConfig::default(), false);
        let config = VmLaunchConfig {
            machine_extra: Some("vmport=off"),
            ..VmLaunchConfig::default()
        };
        let extended = qemu_argv(&config, false);
        assert_eq!(extended[1], "q35,vmport=off");
        assert_eq!(extended[..1], plain[..1]);
        assert_eq!(extended[2..], plain[2..]);
    }

    #[test]
    fn desktop_run_adds_the_fw_cfg_entry_the_gpu_and_a_window() {
        let plain = qemu_argv(&VmLaunchConfig::default(), false);
        assert!(plain.windows(2).any(|pair| pair == ["-display", "none"]));
        assert!(!plain
            .iter()
            .any(|arg| arg == "-fw_cfg" || arg.contains("virtio-gpu")));
        let config = VmLaunchConfig {
            machine_extra: Some("vmport=off"),
            display: Some("gtk".to_owned()),
            vga: Some("std"),
            extra_args: system_boot::desktop_qemu_args(true),
            ..VmLaunchConfig::default()
        };
        let framebuffer = qemu_argv(&config, false);
        assert_eq!(framebuffer[1], "q35,vmport=off");
        assert!(framebuffer
            .windows(2)
            .any(|pair| pair == ["-display", "gtk"]));
        assert!(framebuffer.windows(2).any(|pair| pair == ["-vga", "std"]));
        assert!(framebuffer.windows(2).any(|pair| {
            pair[0] == "-fw_cfg" && pair[1] == "name=opt/clean-slate/desktop,string=q0-bare"
        }));
        assert!(!framebuffer.iter().any(|arg| arg.contains("virtio-gpu")));

        let config = VmLaunchConfig {
            display: Some("gtk".to_owned()),
            extra_args: system_boot::desktop_qemu_args(false),
            ..VmLaunchConfig::default()
        };
        let virtio = qemu_argv(&config, false);
        assert!(virtio.windows(2).any(|pair| {
            pair[0] == "-fw_cfg" && pair[1] == "name=opt/clean-slate/desktop,string=q1-bare"
        }));
        assert!(virtio
            .windows(2)
            .any(|pair| { pair == ["-device", m10_virtio_gpu::GPU_DEVICE] }));
        assert!(virtio.windows(2).any(|pair| pair == ["-vga", "none"]));
    }

    #[test]
    fn identity_guard_step_allows_only_its_three_named_page_fault_reports() {
        let set = MarkerSet::Ordered(&M2_IDENTITY_GUARD_ACCEPTANCE_MARKERS);
        let passing = "\
[MM  ] identity holes armed null-page=[0x0,0x1000) local-apic-window=[0xfee00000,0xff000000) local-apic-direct-map=[0xffff8000fee00000,0xffff8000ff000000) local-apic-alias=0xffffc00000000000 maxphyaddr=40 split_tables=2\n\
[IDG ] local APIC reached through its alias id=0\n\
[IDG ] probe store hole=local-apic-window addr=0x00000000fee00000\n\
[PF  ] page fault\n\
[PF  ] cr2=0x00000000fee00000 cr3=0x0000000000001000 err=0x2 present=0 write=1 user=0 instruction_fetch=0\n\
[FAIL] kernel page fault in identity hole=local-apic-window cr2=0x00000000fee00000 rip=0x000000001d1a2b3c write=1\n\
[IDG ] local-apic-window store faulted\n\
[IDG ] probe store hole=local-apic-direct-map addr=0xffff8000fee00000\n\
[PF  ] cr2=0xffff8000fee00000 cr3=0x0000000000001000 err=0x2 present=0 write=1 user=0 instruction_fetch=0\n\
[FAIL] kernel page fault in identity hole=local-apic-direct-map cr2=0xffff8000fee00000 rip=0x000000001d1a2b3c write=1\n\
[IDG ] local-apic-direct-map store faulted\n\
[IDG ] probe store hole=null-page addr=0x0000000000000000\n\
[PF  ] cr2=0x0000000000000000 cr3=0x0000000000001000 err=0x2 present=0 write=1 user=0 instruction_fetch=0\n\
[FAIL] kernel page fault in identity hole=null-page cr2=0x0000000000000000 rip=0x000000001d1a2b3c write=1\n\
[IDG ] null-page store faulted\n\
[IDG ] PASS\n";
        let mut tracker = MarkerTracker::from_set(set);
        assert!(tracker.consume(passing));
        assert_eq!(unexpected_guest_failure(passing, set, true), None);

        let absent = "[FAIL] identity guard absent: store to hole=local-apic-window addr=0x00000000fee00000 did not fault\n";
        assert_eq!(
            unexpected_guest_failure(absent, set, true).as_deref(),
            Some(absent.trim_end())
        );
        let elsewhere = "[FAIL] kernel page fault in identity hole=local-apic-window cr2=0x00000000fee00030 rip=0x1 write=1\n";
        assert!(unexpected_guest_failure(elsewhere, set, true).is_some());
        let direct_map_absent = "[FAIL] identity guard absent: store to hole=local-apic-direct-map addr=0xffff8000fee00000 did not fault\n";
        assert!(unexpected_guest_failure(direct_map_absent, set, true).is_some());

        let allowed: Vec<&str> = M2_IDENTITY_GUARD_ACCEPTANCE_MARKERS
            .iter()
            .copied()
            .filter(|marker| marker.contains("[FAIL]"))
            .collect();
        assert_eq!(
            allowed,
            [
                "[FAIL] kernel page fault in identity hole=local-apic-window cr2=0x00000000fee00000 ",
                "[FAIL] kernel page fault in identity hole=local-apic-direct-map cr2=0xffff8000fee00000 ",
                "[FAIL] kernel page fault in identity hole=null-page cr2=0x0000000000000000 ",
            ]
        );

        let without_direct_map_probe: String = passing
            .lines()
            .filter(|line| !line.contains("local-apic-direct-map store faulted"))
            .map(|line| format!("{line}\n"))
            .collect();
        let mut tracker = MarkerTracker::from_set(set);
        assert!(!tracker.consume(&without_direct_map_probe));
    }

    #[test]
    fn timeout_context_quotes_pending_marker_and_last_lines() {
        let output = "[BOOT] a\n\n[M9.0] b\r\n[M9.0] c\n[M9.0] d\n";
        assert_eq!(
            timeout_context(output, Some("[M9.0] PASS")),
            "; waiting for `[M9.0] PASS`; last output: `[M9.0] b` | `[M9.0] c` | `[M9.0] d`"
        );
        assert_eq!(timeout_context("", None), "; no output");
        let long = "x".repeat(400);
        assert_eq!(
            timeout_context(&long, None).len(),
            "; last output: ``".len() + TIMEOUT_TAIL_LINE_CHARS
        );
    }

    /// #720: the loop fell behind QEMU, so at the deadline the awaited markers were already read
    /// but not yet matched. They must be matched, not reported as a timeout; output read after
    /// the deadline must not be.
    #[test]
    fn output_read_before_the_deadline_is_matched_after_it() {
        let deadline = Instant::now();
        let chunk = |text: &str, received_at: Instant| {
            OutputEvent::Chunk(OutputChunk {
                is_stderr: false,
                text: text.to_owned(),
                received_at,
            })
        };
        let early = deadline - Duration::from_secs(5);
        let (tx, rx) = mpsc::channel();
        for text in ["[M9  ] cyc", "le=9\n[M9.8] PA", "SS\n"] {
            tx.send(chunk(text, early)).unwrap();
        }
        tx.send(OutputEvent::Finished).unwrap();
        tx.send(chunk("[M9  ] after the deadline\n", deadline))
            .unwrap();

        let markers = ["[M9  ] cycle=9", "[M9.8] PASS", "[M9  ] after the deadline"];
        let mut tracker = MarkerTracker::from_ordered(&markers);
        let mut output = String::new();
        let mut finished = 0;
        let late = loop {
            match next_acceptance_event(&rx, deadline) {
                NextEvent::Event(OutputEvent::Chunk(chunk)) => {
                    output.push_str(&chunk.text);
                    tracker.consume(&output);
                }
                NextEvent::Event(OutputEvent::Finished) => finished += 1,
                NextEvent::Deadline(late) => break late,
                _ => panic!("only chunks and the readers' end are admitted"),
            }
        };
        assert_eq!(tracker.next_step_index(), 2, "{output:?}");
        assert_eq!(finished, 1);
        assert!(
            matches!(late, Some(ref chunk) if chunk.received_at == deadline),
            "output read at the deadline ends the loop"
        );
        assert!(matches!(
            next_acceptance_event(&rx, deadline),
            NextEvent::Deadline(None)
        ));
    }

    /// A driver wake queued between reads does not end the drain past the deadline: the final
    /// marker read in time behind it is still matched, and the driver is not run.
    #[test]
    fn a_driver_wake_in_the_backlog_does_not_end_it_after_the_deadline() {
        let deadline = Instant::now();
        let early = deadline - Duration::from_secs(5);
        let chunk = |text: &str| {
            OutputEvent::Chunk(OutputChunk {
                is_stderr: false,
                text: text.to_owned(),
                received_at: early,
            })
        };
        let (tx, rx) = mpsc::channel();
        tx.send(chunk("[QMPFIX] aux fa\n")).unwrap();
        tx.send(OutputEvent::DriverWake).unwrap();
        tx.send(chunk("[QMPFIX] kbd 1e\n")).unwrap();

        let markers = ["[QMPFIX] aux fa", "[QMPFIX] kbd 1e"];
        let mut tracker = MarkerTracker::from_ordered(&markers);
        let mut output = String::new();
        loop {
            match next_acceptance_event(&rx, deadline) {
                NextEvent::Event(OutputEvent::Chunk(chunk)) => {
                    output.push_str(&chunk.text);
                    tracker.consume(&output);
                }
                NextEvent::Deadline(None) => break,
                _ => panic!("a wake past the deadline is dropped, not handed to the driver"),
            }
        }
        assert_eq!(tracker.next_step_index(), 2, "{output:?}");
    }

    /// Before the deadline the same rule holds: a read stamped at or after the deadline, taken
    /// while the loop was still waiting, is not matched.
    #[test]
    fn output_read_at_the_deadline_is_not_matched_before_the_loop_notices_it() {
        let deadline = Instant::now() + Duration::from_secs(60);
        let (tx, rx) = mpsc::channel();
        for received_at in [deadline - Duration::from_secs(1), deadline] {
            tx.send(OutputEvent::Chunk(OutputChunk {
                is_stderr: false,
                text: "x".to_owned(),
                received_at,
            }))
            .unwrap();
        }
        assert!(matches!(
            next_acceptance_event(&rx, deadline),
            NextEvent::Event(OutputEvent::Chunk(_))
        ));
        assert!(matches!(
            next_acceptance_event(&rx, deadline),
            NextEvent::Deadline(Some(_))
        ));
        tx.send(OutputEvent::DriverWake).unwrap();
        assert!(matches!(
            next_acceptance_event(&rx, deadline),
            NextEvent::Event(OutputEvent::DriverWake)
        ));
        assert!(matches!(
            next_acceptance_event(&rx, deadline),
            NextEvent::Idle
        ));
    }

    /// The early pass-marker check sees a marker split across reads once its last byte arrives,
    /// and only once.
    #[test]
    fn the_pass_marker_check_finds_a_marker_split_across_reads() {
        let transcript = "[M6.5] step ok \u{2014}\n[M6.6] PASS\n";
        let at = transcript.find("[M6.6] PASS").unwrap();
        let complete = at + "[M6.6] PASS".len();
        for split in at + 1..complete {
            let mut scanned = 0;
            assert!(!pass_marker_arrived(
                &transcript[..split],
                &mut scanned,
                "[M6.6] PASS"
            ));
            assert!(
                pass_marker_arrived(&transcript[..complete], &mut scanned, "[M6.6] PASS"),
                "split at byte {split}"
            );
        }
        // Read one char at a time, it is seen exactly once.
        let mut scanned = 0;
        let seen = transcript
            .char_indices()
            .filter(|(at, ch)| {
                pass_marker_arrived(
                    &transcript[..at + ch.len_utf8()],
                    &mut scanned,
                    "[M6.6] PASS",
                )
            })
            .count();
        assert_eq!(seen, 1);
    }

    /// #733: what `test-m9-linux-runtime` keeps of the transcript, and the host arrival of its
    /// `wall start` markers, are the same after every read as when each read copied and
    /// searched the whole transcript.
    #[test]
    fn the_m9_runtime_copy_and_wall_clock_match_whole_transcript_ones() {
        let transcript = format!(
            "[BOOT] é\r\n{M9_RUNTIME_WALL_START}\r\n[M9.J] nanosleep wall sta\n\
             {M9_RUNTIME_WALL_START}{M9_RUNTIME_WALL_START}\n\u{2014}[M9.J] nanosleep wall star"
        );
        let start = Instant::now();
        let mut copy = String::new();
        let mut wall = NanosleepWallClock::default();
        let mut whole = Vec::new();
        for (at, ch) in transcript.char_indices() {
            let read = &transcript[..at + ch.len_utf8()];
            let received_at = start + Duration::from_millis(at as u64);
            append_new_output(&mut copy, read);
            assert_eq!(copy, read);
            wall.observe(read, received_at);
            whole.resize(read.matches(M9_RUNTIME_WALL_START).count(), received_at);
            assert_eq!(wall.starts, whole, "after {read:?}");
        }
        assert_eq!(whole.len(), 3);
    }

    /// The extra test-name filter [`run_fake_guest`] passes (it matches no test under
    /// `--exact`), ending in the nonce it also puts in `XTASK_FAKE_GUEST_NONCE`.
    const FAKE_GUEST_NONCE_ARG: &str = "fake-guest-nonce-";

    /// The text [`fake_guest`] prints as a stand-in guest, or `None` to stay a no-op test. It
    /// acts only when started by [`run_fake_guest`]: run as `--exact tests::fake_guest` with a
    /// nonce argument equal to `XTASK_FAKE_GUEST_NONCE`, so a stray `XTASK_FAKE_GUEST` in a
    /// shell cannot make an ordinary test run print and exit the whole process.
    fn fake_guest_text(
        args: &[String],
        text: Option<String>,
        nonce: Option<String>,
    ) -> Option<String> {
        let nonce = nonce.filter(|nonce| !nonce.is_empty())?;
        let has = |wanted: &str| args.iter().any(|arg| arg == wanted);
        let launched = has("--exact")
            && has("tests::fake_guest")
            && has(&format!("{FAKE_GUEST_NONCE_ARG}{nonce}"));
        launched.then_some(text).flatten()
    }

    #[test]
    fn a_stray_fake_guest_variable_does_not_start_the_stand_in() {
        let args = |list: &[&str]| list.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>();
        let text = || Some("[FAIL] x".to_owned());
        let nonce = || Some("42".to_owned());
        let launched = args(&[
            "xtask",
            "tests::fake_guest",
            "--exact",
            "fake-guest-nonce-42",
        ]);
        assert_eq!(fake_guest_text(&launched, text(), nonce()), text());
        // The variable alone, as an ordinary `cargo test` run would see it.
        assert_eq!(fake_guest_text(&args(&["xtask"]), text(), None), None);
        assert_eq!(fake_guest_text(&args(&["xtask"]), text(), nonce()), None);
        assert_eq!(fake_guest_text(&launched, text(), None), None);
        assert_eq!(
            fake_guest_text(&launched, text(), Some(String::new())),
            None
        );
        assert_eq!(
            fake_guest_text(&launched, text(), Some("43".to_owned())),
            None
        );
        let not_exact = args(&["xtask", "tests::fake_guest", "fake-guest-nonce-42"]);
        assert_eq!(fake_guest_text(&not_exact, text(), nonce()), None);
        assert_eq!(fake_guest_text(&launched, None, nonce()), None);
    }

    /// Separates the parts [`fake_guest`] writes with a pause between them.
    const FAKE_GUEST_PAUSE: char = '\u{1}';

    /// A stand-in guest when [`fake_guest_text`] says it was started as one: writes the text and
    /// exits, or keeps running if `XTASK_FAKE_GUEST_STAY` is set too. Otherwise a no-op.
    ///
    /// Each part of the text (split at [`FAKE_GUEST_PAUSE`]) is one `write_all` on
    /// [`unbuffered_stdout`], so it reaches the pipe as one write and the loop reads it whole: a
    /// part of a few dozen bytes is one pipe write, which is atomic on Linux and Windows pipes.
    /// `std::io::stdout` would not do: its line buffer splits a write at the last newline (#734's
    /// CI failure). Nor would stderr: this program's test harness prints its own lines on stdout,
    /// and the loop reads the two pipes on two threads, so those lines could come between two
    /// parts (#811). In one pipe they come first. Parts are `XTASK_FAKE_GUEST_PAUSE_MS` apart.
    #[test]
    fn fake_guest() {
        let Some(text) = fake_guest_text(
            &std::env::args().collect::<Vec<_>>(),
            std::env::var("XTASK_FAKE_GUEST").ok(),
            std::env::var("XTASK_FAKE_GUEST_NONCE").ok(),
        ) else {
            return;
        };
        let pause = std::env::var("XTASK_FAKE_GUEST_PAUSE_MS")
            .ok()
            .and_then(|ms| ms.parse().ok())
            .map_or(Duration::ZERO, Duration::from_millis);
        let mut stdout = unbuffered_stdout();
        for (index, part) in text.split(FAKE_GUEST_PAUSE).enumerate() {
            if index > 0 {
                thread::sleep(pause);
            }
            std::io::Write::write_all(&mut stdout, part.as_bytes()).unwrap();
        }
        if std::env::var_os("XTASK_FAKE_GUEST_STAY").is_some() {
            thread::sleep(Duration::from_secs(60));
        }
        std::process::exit(0);
    }

    /// This process's stdout without the line buffer of `std::io::stdout`, which is emptied first.
    fn unbuffered_stdout() -> fs::File {
        let mut stdout = std::io::stdout();
        std::io::Write::flush(&mut stdout).unwrap();
        #[cfg(unix)]
        let stdout = std::os::fd::AsFd::as_fd(&stdout).try_clone_to_owned();
        #[cfg(windows)]
        let stdout = std::os::windows::io::AsHandle::as_handle(&stdout).try_clone_to_owned();
        stdout.unwrap().into()
    }

    /// The acceptance loop run on [`fake_guest`] instead of QEMU, its parts `pause` apart.
    fn run_fake_guest(
        text: &str,
        pause: Duration,
        stay: bool,
        markers: &'static [&'static str],
    ) -> Result<(), XtaskError> {
        run_acceptance_command(
            &mut fake_guest_command(text, pause, stay),
            MarkerSet::Ordered(markers),
            Duration::from_secs(60),
        )
    }

    /// The command that starts [`fake_guest`] as a stand-in guest.
    pub(crate) fn fake_guest_command(text: &str, pause: Duration, stay: bool) -> Command {
        let nonce = format!(
            "{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "tests::fake_guest",
                &format!("{FAKE_GUEST_NONCE_ARG}{nonce}"),
                "--exact",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("XTASK_FAKE_GUEST", text)
            .env("XTASK_FAKE_GUEST_NONCE", &nonce)
            .env("XTASK_FAKE_GUEST_PAUSE_MS", pause.as_millis().to_string());
        if stay {
            command.env("XTASK_FAKE_GUEST_STAY", "1");
        }
        command
    }

    const FAKE_BANNER: &str = "\n[BOOT] UEFI memory map acquired\n";
    /// The stand-in guest stays alive and passes this one marker.
    const PASSING: &[&str] = &["[T] one"];
    /// The stand-in guest exits with `[T] two` unmet.
    const UNMET: &[&str] = &["[T] one", "[T] two"];

    /// A failure on the guest's unterminated last line is not judged per read (it could still
    /// become `FAIL-CLOSED`), but the completion check sees it when it arrives in the same read
    /// as the final marker.
    #[test]
    fn an_unterminated_failure_in_the_final_markers_read_fails_the_pass() {
        let text = format!("{FAKE_BANNER}[T] one\n[X] FAIL boom");
        let error = run_fake_guest(&text, Duration::ZERO, true, PASSING)
            .expect_err("the failure came in the final marker's read")
            .to_string();
        assert!(error.contains("[X] FAIL boom"), "{error}");
    }

    /// Pins what the loop guarantees, as `main` did before #720: once the final marker is
    /// matched the lane passes and stops QEMU at once. A failure the guest prints after that
    /// is never seen. One already in the pipe when QEMU is stopped would still be read and
    /// fail the lane at the post-pass check; that race cannot be made deterministic here.
    #[test]
    fn a_failure_printed_after_the_pass_and_the_kill_is_not_seen() {
        // The 20 s pause outlasts the pass and the kill by far; the child never writes it.
        let text = format!("{FAKE_BANNER}[T] one\n{FAKE_GUEST_PAUSE}[X] FAIL boom");
        run_fake_guest(&text, Duration::from_secs(20), true, PASSING)
            .expect("the lane passed on its marker before the failure was printed");
    }

    /// When QEMU exits on its own, the loop reads to the end of its output before the final
    /// check, so an unterminated failure tail fails the lane however the output was split.
    #[test]
    fn an_unterminated_failure_before_qemu_exits_fails_the_lane() {
        for (text, pause) in [
            (format!("{FAKE_BANNER}[T] one\n[X] FAIL boom"), 0),
            (
                format!("{FAKE_BANNER}[T] one\n{FAKE_GUEST_PAUSE}[X] FAIL boom"),
                300,
            ),
            (
                format!("{FAKE_BANNER}[T] one\n[X] FA{FAKE_GUEST_PAUSE}IL boom"),
                300,
            ),
        ] {
            let error = run_fake_guest(&text, Duration::from_millis(pause), false, UNMET)
                .expect_err("the guest reported a failure")
                .to_string();
            assert!(error.contains("[X] FAIL boom"), "{text:?}: {error}");
        }
    }

    fn m5_disk_test_guard() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
            .lock()
            .expect("m5 disk test lock poisoned")
    }

    #[test]
    fn m10_vmod_disk_bytes_layout() {
        let bytes = m10_vmod_disk_bytes();
        assert_eq!(bytes.len(), M10_VMOD_DISK_BYTES as usize);
        let offset = M10_VMOD_SENTINEL_OFFSET as usize;
        assert_eq!(
            &bytes[offset..offset + M10_VMOD_SENTINEL.len()],
            M10_VMOD_SENTINEL
        );
        assert!(bytes[..offset].iter().all(|byte| *byte == 0));
        let after = offset + M10_VMOD_SENTINEL.len();
        assert!(bytes[after..].iter().all(|byte| *byte == 0));
    }

    #[test]
    fn m10_vmod_qemu_args_msix_includes_gpu() {
        let disk = Path::new("/tmp/m10-virtio-modern.img");
        let args = m10_vmod_qemu_args(disk, M10VmodIrq::Msix);
        assert!(args.contains(&"-vga".to_string()));
        assert!(args.contains(&"none".to_string()));
        assert!(args.contains(&"-fw_cfg".to_string()));
        assert!(args.contains(&M10_VMOD_OVMF_MMIO64.to_string()));
        assert!(args.contains(&M10_VMOD_BLOCK_MSIX_DEVICE.to_string()));
        assert!(args.contains(&M10_VMOD_GPU_DEVICE.to_string()));
        assert!(!args.contains(&M10_VMOD_BLOCK_INTX_DEVICE.to_string()));
    }

    #[test]
    fn m10_vmod_qemu_args_intx_omits_gpu() {
        let disk = Path::new("/tmp/m10-virtio-modern.img");
        let args = m10_vmod_qemu_args(disk, M10VmodIrq::Intx);
        assert!(args.contains(&"-vga".to_string()));
        assert!(args.contains(&"none".to_string()));
        assert!(args.contains(&"-fw_cfg".to_string()));
        assert!(args.contains(&M10_VMOD_OVMF_MMIO64.to_string()));
        assert!(args.contains(&M10_VMOD_BLOCK_INTX_DEVICE.to_string()));
        assert!(!args.contains(&M10_VMOD_GPU_DEVICE.to_string()));
        assert!(!args.contains(&M10_VMOD_BLOCK_MSIX_DEVICE.to_string()));
    }

    #[test]
    fn kernel_debug_artifact_path_is_expected() {
        let artifact = kernel_artifact(false);
        assert!(artifact.ends_with("target/x86_64-unknown-uefi/debug/clean-slate-kernel.efi"));
    }

    #[test]
    fn guest_failure_line_reports_first_fail_or_exception() {
        let serial = "[BOOT] ok\r\n[EXC ] vector=14 name=page-fault err=0x2\r\n[FAIL] later\n";
        assert_eq!(
            first_guest_failure_line(serial),
            Some("[EXC ] vector=14 name=page-fault err=0x2")
        );
        assert_eq!(
            first_guest_failure_line("x[FAIL] virtio block transport failed\n"),
            Some("[FAIL] virtio block transport failed")
        );
        assert_eq!(
            first_guest_failure_line("[M10.port] FAIL fixture pid=4 failed_step=9\n"),
            Some("[M10.port] FAIL fixture pid=4 failed_step=9")
        );
        assert_eq!(first_guest_failure_line("[M5.2] PASS\n"), None);
    }

    #[test]
    fn kernel_release_artifact_path_is_expected() {
        let artifact = kernel_artifact(true);
        assert!(artifact.ends_with("target/x86_64-unknown-uefi/release/clean-slate-kernel.efi"));
    }

    #[test]
    fn parse_known_command() {
        assert_eq!(parse_command(Some("run".as_ref())), ParsedCommand::Run);
        assert_eq!(
            parse_command(Some("test-m1".as_ref())),
            ParsedCommand::TestM1
        );
        assert_eq!(
            parse_command(Some("test-m2".as_ref())),
            ParsedCommand::TestM2
        );
        assert_eq!(
            parse_command(Some("test-m3".as_ref())),
            ParsedCommand::TestM3
        );
        assert_eq!(
            parse_command(Some("test-m3-address-space".as_ref())),
            ParsedCommand::TestM3AddressSpace
        );
        assert_eq!(
            parse_command(Some("test-m3-entry".as_ref())),
            ParsedCommand::TestM3Entry
        );
        assert_eq!(
            parse_command(Some("test-m3-syscall".as_ref())),
            ParsedCommand::TestM3Syscall
        );
        assert_eq!(
            parse_command(Some("test-m8-linux-dispatch".as_ref())),
            ParsedCommand::TestM8LinuxDispatch
        );
        assert_eq!(
            parse_command(Some("test-m8-linux-hello".as_ref())),
            ParsedCommand::TestM8LinuxHello
        );
        assert_eq!(
            parse_command(Some("m8-linux-hello".as_ref())),
            ParsedCommand::TestM8LinuxHello
        );
        assert_eq!(
            parse_command(Some("m8.7".as_ref())),
            ParsedCommand::TestM8LinuxHello
        );
        assert_eq!(
            parse_command(Some("test-m8".as_ref())),
            ParsedCommand::TestM8
        );
        assert_eq!(parse_command(Some("m8".as_ref())), ParsedCommand::TestM8);
        assert_eq!(parse_command(Some("m8.9".as_ref())), ParsedCommand::TestM8);
        assert_eq!(
            parse_command(Some("test-m9".as_ref())),
            ParsedCommand::TestM9
        );
        assert_eq!(parse_command(Some("m9".as_ref())), ParsedCommand::TestM9);
        assert_eq!(parse_command(Some("m9.9".as_ref())), ParsedCommand::TestM9);
        assert_eq!(
            parse_command(Some("test-m3-lifecycle".as_ref())),
            ParsedCommand::TestM3Lifecycle
        );
        assert_eq!(
            parse_command(Some("test-m3-ipc".as_ref())),
            ParsedCommand::TestM3Ipc
        );
        assert_eq!(
            parse_command(Some("test-m3-resources".as_ref())),
            ParsedCommand::TestM3Resources
        );
        assert_eq!(
            parse_command(Some("test-m5".as_ref())),
            ParsedCommand::TestM5
        );
        assert_eq!(
            parse_command(Some("test-m6".as_ref())),
            ParsedCommand::TestM6
        );
        assert_eq!(parse_command(Some("m6.9".as_ref())), ParsedCommand::TestM6);
        assert_eq!(
            parse_command(Some("test-m10-contract".as_ref())),
            ParsedCommand::TestM10Contract
        );
        assert_eq!(
            parse_command(Some("m10-contract".as_ref())),
            ParsedCommand::TestM10Contract
        );
        for alias in ["test-m10-compositor", "m10-compositor", "m10.112"] {
            assert_eq!(
                parse_command(Some(alias.as_ref())),
                ParsedCommand::TestM10Compositor
            );
        }
        for alias in ["test-m10-app", "m10-app", "m10.117"] {
            assert_eq!(
                parse_command(Some(alias.as_ref())),
                ParsedCommand::TestM10App
            );
        }
        for alias in ["test-m10-port", "m10-port", "m10.200"] {
            assert_eq!(
                parse_command(Some(alias.as_ref())),
                ParsedCommand::TestM10Port
            );
        }
        for alias in ["test-m10-native-memory", "m10-native-memory", "m10.306"] {
            assert_eq!(
                parse_command(Some(alias.as_ref())),
                ParsedCommand::TestM10NativeMemory
            );
        }
        for alias in ["test-m10-clock", "m10-clock", "m10.308"] {
            assert_eq!(
                parse_command(Some(alias.as_ref())),
                ParsedCommand::TestM10Clock
            );
        }
        for alias in ["test-m10-power", "m10-power", "m10.372"] {
            assert_eq!(
                parse_command(Some(alias.as_ref())),
                ParsedCommand::TestM10Power
            );
        }
        for alias in ["test-m10-storage", "m10-storage", "m10.312"] {
            assert_eq!(
                parse_command(Some(alias.as_ref())),
                ParsedCommand::TestM10Storage
            );
        }
        for alias in ["test-m10-net", "m10-net", "m10.353"] {
            assert_eq!(
                parse_command(Some(alias.as_ref())),
                ParsedCommand::TestM10Net
            );
        }
        for alias in ["test-m10-net-listen", "m10-net-listen", "m10.359"] {
            assert_eq!(
                parse_command(Some(alias.as_ref())),
                ParsedCommand::TestM10NetListen
            );
        }
        for alias in ["test-m10-spawn", "m10-spawn", "m10.389"] {
            assert_eq!(
                parse_command(Some(alias.as_ref())),
                ParsedCommand::TestM10Spawn
            );
        }
        assert_eq!(
            parse_command(Some("test-m10-nxe".as_ref())),
            ParsedCommand::TestM10Nxe
        );
        assert_eq!(
            parse_command(Some("m10-nxe".as_ref())),
            ParsedCommand::TestM10Nxe
        );
        assert_eq!(
            parse_command(Some("test-qmp-smoke".as_ref())),
            ParsedCommand::TestQmpSmoke
        );
        assert_eq!(
            parse_command(Some("qmp-smoke".as_ref())),
            ParsedCommand::TestQmpSmoke
        );
        assert_eq!(
            parse_command(Some("test-m10-virtio-modern".as_ref())),
            ParsedCommand::TestM10VirtioModern
        );
        assert_eq!(
            parse_command(Some("m10-virtio-modern".as_ref())),
            ParsedCommand::TestM10VirtioModern
        );
        assert_eq!(
            parse_command(Some("test-m10-virtio-gpu".as_ref())),
            ParsedCommand::TestM10VirtioGpu
        );
        assert_eq!(
            parse_command(Some("m10-virtio-gpu".as_ref())),
            ParsedCommand::TestM10VirtioGpu
        );
        assert_eq!(
            parse_command(Some("test-m10-framebuffer".as_ref())),
            ParsedCommand::TestM10Framebuffer
        );
        assert_eq!(
            parse_command(Some("m10-framebuffer".as_ref())),
            ParsedCommand::TestM10Framebuffer
        );
        assert_eq!(
            M10_FRAMEBUFFER_ACCEPTANCE_MARKERS,
            [
                "[GOP ] set-mode 1280x800 fmt=bgrx stride=5120",
                "[FB  ] aperture mapped pages=1000 cache=uc",
                "[DISP] backend=gop output=0 epoch=1",
                "[FB  ] present seq=1 rects=1",
                "[FB  ] present seq=2 rects=3",
                "[FB  ] idle skipped submits=2",
                "[FB  ] readback crc32=",
                "[FB  ] status idle seq=2",
                "[M10.2] PASS",
            ]
        );
        assert_eq!(
            parse_command(Some("test-m10-shared-buffer".as_ref())),
            ParsedCommand::TestM10SharedBuffer
        );
        assert_eq!(
            parse_command(Some("m10-shared-buffer".as_ref())),
            ParsedCommand::TestM10SharedBuffer
        );
        assert_eq!(
            parse_command(Some("test-m10-input-smoke".as_ref())),
            ParsedCommand::TestM10InputSmoke
        );
        assert_eq!(
            parse_command(Some("m10-input-smoke".as_ref())),
            ParsedCommand::TestM10InputSmoke
        );
        for alias in ["test-m10-desktop", "m10-desktop", "m10.118"] {
            assert_eq!(
                parse_command(Some(alias.as_ref())),
                ParsedCommand::TestM10Desktop
            );
        }
        for alias in ["test-m10", "m10", "m10.119"] {
            assert_eq!(parse_command(Some(alias.as_ref())), ParsedCommand::TestM10);
        }
        for alias in ["test-serial-input", "serial-input"] {
            assert_eq!(
                parse_command(Some(alias.as_ref())),
                ParsedCommand::TestSerialInput
            );
        }
        for alias in ["test-system-boot", "system-boot"] {
            assert_eq!(
                parse_command(Some(alias.as_ref())),
                ParsedCommand::TestSystemBoot
            );
        }
        for alias in ["test-system-shell", "system-shell"] {
            assert_eq!(
                parse_command(Some(alias.as_ref())),
                ParsedCommand::TestSystemShell
            );
        }
        for alias in ["test-system", "system"] {
            assert_eq!(
                parse_command(Some(alias.as_ref())),
                ParsedCommand::TestSystem
            );
        }
        for alias in ["test-system-desktop", "system-desktop"] {
            assert_eq!(
                parse_command(Some(alias.as_ref())),
                ParsedCommand::TestSystemDesktop
            );
        }
        for alias in ["test-system-terminal", "system-terminal"] {
            assert_eq!(
                parse_command(Some(alias.as_ref())),
                ParsedCommand::TestSystemTerminal
            );
        }
        for alias in ["test-system-monitor", "system-monitor"] {
            assert_eq!(
                parse_command(Some(alias.as_ref())),
                ParsedCommand::TestSystemMonitor
            );
        }
        for alias in ["test-system-ledger", "system-ledger"] {
            assert_eq!(
                parse_command(Some(alias.as_ref())),
                ParsedCommand::TestSystemLedger
            );
        }
        for alias in ["test-system-isolation", "system-isolation"] {
            assert_eq!(
                parse_command(Some(alias.as_ref())),
                ParsedCommand::TestSystemIsolation
            );
        }
        for alias in ["test-system-documents", "system-documents"] {
            assert_eq!(
                parse_command(Some(alias.as_ref())),
                ParsedCommand::TestSystemDocuments
            );
        }
        for alias in ["test-system-shutdown", "system-shutdown"] {
            assert_eq!(
                parse_command(Some(alias.as_ref())),
                ParsedCommand::TestSystemShutdown
            );
        }
        for alias in ["test-system-native-shell", "system-native-shell"] {
            assert_eq!(
                parse_command(Some(alias.as_ref())),
                ParsedCommand::TestSystemNativeShell
            );
        }
        for alias in ["test-system-tablet", "system-tablet"] {
            assert_eq!(
                parse_command(Some(alias.as_ref())),
                ParsedCommand::TestSystemTablet
            );
        }
        for alias in ["test-system-display", "system-display"] {
            assert_eq!(
                parse_command(Some(alias.as_ref())),
                ParsedCommand::TestSystemDisplay
            );
        }
        for alias in ["test-system-text", "system-text"] {
            assert_eq!(
                parse_command(Some(alias.as_ref())),
                ParsedCommand::TestSystemText
            );
        }
        for alias in ["test-system-apps", "system-apps"] {
            assert_eq!(
                parse_command(Some(alias.as_ref())),
                ParsedCommand::TestSystemApps
            );
        }
        for alias in ["test-system-sharing", "system-sharing"] {
            assert_eq!(
                parse_command(Some(alias.as_ref())),
                ParsedCommand::TestSystemSharing
            );
        }
        for alias in ["test-slatefs-service", "slatefs-service"] {
            assert_eq!(
                parse_command(Some(alias.as_ref())),
                ParsedCommand::TestSlatefsService
            );
        }
        for alias in ["test-system-uncounted", "system-uncounted"] {
            assert_eq!(
                parse_command(Some(alias.as_ref())),
                ParsedCommand::TestSystemUncounted
            );
        }
        for alias in ["test-net-acceptance", "net-acceptance"] {
            assert_eq!(
                parse_command(Some(alias.as_ref())),
                ParsedCommand::TestNetAcceptance
            );
        }
        assert_eq!(
            parse_command(Some(net_acceptance::RELAY_COMMAND.as_ref())),
            ParsedCommand::NetAcceptanceRelay
        );
        assert_eq!(
            parse_command(Some("run-m10-desktop".as_ref())),
            ParsedCommand::RunM10Desktop
        );
        assert_eq!(
            parse_command(Some("test-m7-net-caps".as_ref())),
            ParsedCommand::TestM7NetCaps
        );
        assert_eq!(
            parse_command(Some("test-m7-network".as_ref())),
            ParsedCommand::TestM7Network
        );
        assert_eq!(
            parse_command(Some("m7.8".as_ref())),
            ParsedCommand::TestM7Network
        );
        assert_eq!(
            parse_command(Some("m7.7".as_ref())),
            ParsedCommand::TestM7NetCaps
        );
        assert_eq!(
            parse_command(Some("test-m7".as_ref())),
            ParsedCommand::TestM7
        );
        assert_eq!(parse_command(Some("m7.9".as_ref())), ParsedCommand::TestM7);
        assert_eq!(
            parse_command(Some("test-m5-storage".as_ref())),
            ParsedCommand::TestM5Storage
        );
        assert_eq!(
            parse_command(Some("test-m5-crash-matrix".as_ref())),
            ParsedCommand::TestM5CrashMatrix
        );
        assert_eq!(
            parse_command(Some("test-m5-persistence".as_ref())),
            ParsedCommand::TestM5Persistence
        );
        assert_eq!(
            parse_command(Some("test-m5-crash-recovery".as_ref())),
            ParsedCommand::TestM5CrashRecovery
        );
        assert_eq!(
            parse_command(Some("run-gdb-entry".as_ref())),
            ParsedCommand::RunGdbEntry
        );
        assert_eq!(
            parse_command(Some("test-m5-block".as_ref())),
            ParsedCommand::TestM5Block
        );
        assert_eq!(
            parse_command(Some("test-m7-net-device".as_ref())),
            ParsedCommand::TestM7NetDevice
        );
        assert_eq!(
            parse_command(Some("test-m7-tls".as_ref())),
            ParsedCommand::TestM7Tls
        );
        assert_eq!(
            parse_command(Some("m7.6".as_ref())),
            ParsedCommand::TestM7Tls
        );
        assert_eq!(
            parse_command(Some("test-m7-dns".as_ref())),
            ParsedCommand::TestM7Dns
        );
        assert_eq!(
            parse_command(Some("m7.5".as_ref())),
            ParsedCommand::TestM7Dns
        );
        assert_eq!(
            parse_command(Some("test-m8-linux-image".as_ref())),
            ParsedCommand::TestM8LinuxImage
        );
        assert_eq!(
            parse_command(Some("m8.2".as_ref())),
            ParsedCommand::TestM8LinuxImage
        );
        assert_eq!(
            parse_command(Some("test-m5-disk-harness".as_ref())),
            ParsedCommand::TestM5DiskHarness
        );
        assert_eq!(
            parse_command(Some("m5-disk-create".as_ref())),
            ParsedCommand::M5DiskCreate
        );
        assert_eq!(
            parse_command(Some("m5-disk-reset".as_ref())),
            ParsedCommand::M5DiskReset
        );
        assert_eq!(
            parse_command(Some("m5-disk-inspect".as_ref())),
            ParsedCommand::M5DiskInspect
        );
        assert_eq!(
            parse_command(Some("gen-raster-font".as_ref())),
            ParsedCommand::GenRasterFont
        );
        assert_eq!(
            parse_command(Some("package".as_ref())),
            ParsedCommand::Package
        );
        assert_eq!(
            parse_command(Some("check-no-linux".as_ref())),
            ParsedCommand::CheckNoLinux
        );
        assert_eq!(
            parse_command(Some("check-slatefs-deps".as_ref())),
            ParsedCommand::CheckSlatefsDeps
        );
        assert_eq!(
            parse_command(Some("check-slatefs-test-code".as_ref())),
            ParsedCommand::CheckSlatefsTestCode
        );
        assert_eq!(
            parse_command(Some("slatefs-memory-gate".as_ref())),
            ParsedCommand::SlatefsMemoryGate
        );
        assert_eq!(
            parse_command(Some("image-report".as_ref())),
            ParsedCommand::ImageReport
        );
    }

    #[test]
    fn parse_unknown_command() {
        assert_eq!(
            parse_command(Some("wat".as_ref())),
            ParsedCommand::Invalid("wat".to_owned())
        );
    }

    #[test]
    fn prefer_env_ovmf_when_both_set() {
        let ovmf = ovmf_from_env(Some("code.fd".into()), Some("vars.fd".into()));
        assert!(ovmf.is_some());
        let ovmf = ovmf.expect("must return env ovmf");
        assert_eq!(ovmf.code, PathBuf::from("code.fd"));
        assert_eq!(ovmf.vars_template, PathBuf::from("vars.fd"));
    }

    #[test]
    fn resolve_ovmf_vars_template_prefers_stock_vars_for_runtime_copy() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let base = std::env::temp_dir().join(format!("clean-slate-ovmf-resolve-{unique}"));
        fs::create_dir_all(&base).expect("mkdir");
        let code = base.join("edk2-x86_64-code.fd");
        let stock = base.join("edk2-i386-vars.fd");
        let working = base.join(format!("OVMF_VARS.runtime.{unique}.fd"));
        fs::write(&code, b"code").expect("write code");
        fs::write(&stock, b"stock").expect("write stock");
        fs::write(&working, b"mutated").expect("write working");
        let resolved = resolve_ovmf_vars_template(&code, &working);
        assert_eq!(resolved, stock);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn ovmf_vars_env_marks_workspace_target_copy_as_mutable() {
        let working = workspace_root().join("target").join("OVMF_VARS.fd");
        assert!(ovmf_vars_env_is_mutable_working_copy(&working));
    }

    #[test]
    fn select_existing_ovmf_candidate() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time works")
            .as_nanos();
        let base = std::env::temp_dir().join(format!("clean-slate-ovmf-test-{unique}"));
        fs::create_dir_all(&base).expect("create temp dir");

        let missing = OvmfPaths {
            code: base.join("missing_code.fd"),
            vars_template: base.join("missing_vars.fd"),
        };
        let valid = OvmfPaths {
            code: base.join("OVMF_CODE.fd"),
            vars_template: base.join("OVMF_VARS.fd"),
        };
        fs::write(&valid.code, b"code").expect("write code");
        fs::write(&valid.vars_template, b"vars").expect("write vars");

        let selected = select_ovmf_from_candidates([missing.clone(), valid.clone()]);
        assert!(selected.is_some());
        let selected = selected.expect("must select valid candidate");
        assert_eq!(selected.code, valid.code);
        assert_eq!(selected.vars_template, valid.vars_template);

        fs::remove_dir_all(base).expect("cleanup temp dir");
    }

    #[test]
    fn acceptance_marker_validation_requires_ordered_sequence() {
        let valid = "\
[BOOT] UEFI memory map acquired\n\
[BOOT] ExitBootServices OK\n\
[MEM ] physical allocator initialized\n\
[MM  ] page-fault diagnostics installed\n\
[MM  ] scratch page map/unmap OK\n\
[PF  ] page fault\n\
[PF  ] rip=0x0000000012345678 cs=0x0038 rflags=0x0000000000000002\n\
[M1  ] PASS\n";
        assert!(validate_output_markers(valid, MarkerSet::Ordered(&M1_ACCEPTANCE_MARKERS)).is_ok());

        let invalid = "\
[BOOT] UEFI memory map acquired\n\
[MEM ] physical allocator initialized\n\
[BOOT] ExitBootServices OK\n";
        assert!(
            validate_output_markers(invalid, MarkerSet::Ordered(&M1_ACCEPTANCE_MARKERS)).is_err()
        );
    }

    #[test]
    fn linux_hello_exact_line_rejects_longer_prefix() {
        let exact = "[LNX ] personality=x86_64 pid=1\nHello from Linux.\n[LNX ] exit pid=1\n";
        assert!(assert_no_ipc_framed_linux_hello(exact).is_ok());

        let crlf = "[LNX ] personality=x86_64 pid=1\r\nHello from Linux.\r\n[LNX ] exit pid=1\r\n";
        assert!(assert_no_ipc_framed_linux_hello(crlf).is_ok());

        let longer = "[LNX ] personality=x86_64 pid=1\nHello from Linux.XYZ\n[LNX ] exit pid=1\n";
        let err = assert_no_ipc_framed_linux_hello(longer).expect_err("prefix extension");
        assert!(err.to_string().contains("exact"), "unexpected error: {err}");

        let framed =
            "[IPC ] console pid=1: Hello from Linux.\nHello from Linux.\n[LNX ] exit pid=1\n";
        assert!(assert_no_ipc_framed_linux_hello(framed).is_err());

        let missing = "[LNX ] personality=x86_64 pid=1\n[LNX ] exit pid=1\n";
        assert!(assert_no_ipc_framed_linux_hello(missing).is_err());
    }

    #[test]
    fn marker_tracker_requires_later_occurrence_for_repeated_markers() {
        let markers = &["alpha", "beta", "alpha", "gamma"];
        let output = "alpha\nbeta\nmiddle\nalpha tail\ngamma\n";
        assert!(validate_output_markers(output, MarkerSet::Ordered(markers)).is_ok());
        let too_early = "alpha\nalpha\nbeta\ngamma\n";
        assert!(validate_output_markers(too_early, MarkerSet::Ordered(markers)).is_err());
    }

    #[test]
    fn marker_tracker_detects_ordered_markers_incrementally() {
        let mut tracker = MarkerTracker::from_steps(M2_ACCEPTANCE_SPEC);
        assert!(!tracker.consume("[BOOT] UEFI memory map acquired\n[TIME] timer initialized\n"));
        assert!(!tracker.consume(
            "[BOOT] UEFI memory map acquired\n\
[BOOT] ExitBootServices OK\n\
[MEM ] physical allocator initialized\n\
[INT ] IDT initialized\n\
[TIME] timer initialized\n\
[TASK] task 1 started\n\
[TASK] task 2 started\n\
[SCHED] preemption observed\n"
        ));
        assert!(tracker.consume(
            "[BOOT] UEFI memory map acquired\n\
[BOOT] ExitBootServices OK\n\
[MEM ] physical allocator initialized\n\
[INT ] IDT initialized\n\
[TIME] timer initialized\n\
[TASK] task 1 started\n\
[TASK] task 2 started\n\
[SCHED] preemption observed\n\
[TASK] task 1 progress=1\n\
[TASK] task 2 progress=1\n\
[TIME] ticks=4\n\
[M2  ] PASS\n"
        ));
    }

    const M2_BOOT_PREFIX: &str = "[BOOT] UEFI memory map acquired\n\
[BOOT] ExitBootServices OK\n\
[MEM ] physical allocator initialized\n\
[INT ] IDT initialized\n\
[TIME] timer initialized\n\
[TASK] task 1 started\n\
[TASK] task 2 started\n";

    #[test]
    fn m2_spec_accepts_either_progress_order_after_preemption() {
        for progress in [
            "[TASK] task 1 progress=1\n[TASK] task 2 progress=1\n",
            "[TASK] task 2 progress=1\n[TASK] task 1 progress=1\n",
        ] {
            let output = format!(
                "{M2_BOOT_PREFIX}[SCHED] preemption observed\n{progress}[TIME] ticks=9\n[M2  ] PASS\n"
            );
            assert!(validate_output_markers(&output, MarkerSet::Steps(M2_ACCEPTANCE_SPEC)).is_ok());
        }
    }

    #[test]
    fn m2_spec_rejects_progress_before_preemption() {
        let output = format!(
            "{M2_BOOT_PREFIX}[TASK] task 1 progress=1\n[SCHED] preemption observed\n\
[TASK] task 2 progress=1\n[TIME] ticks=9\n[M2  ] PASS\n"
        );
        assert!(validate_output_markers(&output, MarkerSet::Steps(M2_ACCEPTANCE_SPEC)).is_err());
    }

    #[test]
    fn m6_revocation_spec_accepts_unrelated_denial_anywhere_before_pass() {
        let chain_head = "[TEST] unrelated workload progress=1\n\
[CAP ] probe allowed holder=1\n\
[CAP ] probe allowed holder=2\n\
[CAP ] probe allowed holder=3\n";
        let chain_tail = "[CAP ] revoke branch=1:0 actor=1 count=2\n\
[TEST] unrelated workload progress=2\n\
[CAP ] stale denied holder=2 reason=revoked\n";
        let denied = "[CAP ] revoke denied actor=4 reason=unauthorized\n";
        let early = format!("{chain_head}{denied}{chain_tail}[M6.6] PASS\n");
        let late = format!("{chain_head}{chain_tail}{denied}[M6.6] PASS\n");
        for output in [&early, &late] {
            assert!(validate_output_markers(
                output,
                MarkerSet::Steps(M6_REVOCATION_ACCEPTANCE_SPEC)
            )
            .is_ok());
        }
        let missing = format!("{chain_head}{chain_tail}[M6.6] PASS\n");
        assert!(
            validate_output_markers(&missing, MarkerSet::Steps(M6_REVOCATION_ACCEPTANCE_SPEC))
                .is_err()
        );
    }

    #[test]
    fn m9_runtime_spec_matches_single_cycle_serial_order() {
        let output = "[M9.J] creating\n\
[M9.J] baseline ok mem=0 sig=0 poll=0 fd=0\n\
[TIME] apic counter_hz=62491100 initial_count=62491 tick_ns=999998\n\
[M9.J] nanosleep 20ms tsc_ns=21924929\n\
[M9.J] nanosleep wall start\n\
[M9.J] nanosleep wall irq_ticks=1011 tsc_ns=1011849971\n\
[M9.J] nanosleep wall end\n\
[M9.J] fs base survives switch\n\
[M9.J] brk ok\n\
[M9.J] mmap ok\n\
[M9.J] uname=Linux\n\
[M9.J] signals ok\n\
[M9.J] poll timeout ok\n\
[M9.J] probe done\n\
[M9.J] cycle=7 mem=0 sig=0 poll=0 fd=0\n\
[M9.J] PASS\n";
        assert!(validate_output_markers(
            output,
            MarkerSet::Steps(M9_LINUX_RUNTIME_ACCEPTANCE_SPEC)
        )
        .is_ok());
    }

    const M3_ADDRESS_SPACE_LIFECYCLE_TRANSCRIPT: &str = "\
[PROC] created pid=1 tid=1\n\
[MM  ] process address space created pid=1\n\
[PROC] created pid=2 tid=2\n\
[MM  ] process address space created pid=2\n\
[MM  ] address-space switch OK\n\
[SEC ] kernel-memory read denied\n\
[PROC] fault pid=1\n\
[PROC] pid=1 exited status=1\n\
[SEC ] cross-process read denied\n\
[PROC] pid=2 exited status=0\n\
[MM  ] address-space teardown OK\n\
[M3.2] PASS\n\
[M3.4] PASS\n";

    #[test]
    fn merged_address_space_lifecycle_markers_accept_real_transcript() {
        assert!(validate_output_markers(
            M3_ADDRESS_SPACE_LIFECYCLE_TRANSCRIPT,
            MarkerSet::Ordered(&M3_ADDRESS_SPACE_LIFECYCLE_ACCEPTANCE_MARKERS)
        )
        .is_ok());
        // The merged list must remain a superset of both individual lists.
        assert!(validate_output_markers(
            M3_ADDRESS_SPACE_LIFECYCLE_TRANSCRIPT,
            MarkerSet::Ordered(&M3_ADDRESS_SPACE_ACCEPTANCE_MARKERS)
        )
        .is_ok());
        assert!(validate_output_markers(
            M3_ADDRESS_SPACE_LIFECYCLE_TRANSCRIPT,
            MarkerSet::Ordered(&M3_LIFECYCLE_ACCEPTANCE_MARKERS)
        )
        .is_ok());
    }

    #[test]
    fn merged_address_space_lifecycle_markers_reject_missing_lifecycle_pass() {
        let missing_m3_4 = M3_ADDRESS_SPACE_LIFECYCLE_TRANSCRIPT.replace("[M3.4] PASS\n", "");
        match validate_output_markers(
            &missing_m3_4,
            MarkerSet::Ordered(&M3_ADDRESS_SPACE_LIFECYCLE_ACCEPTANCE_MARKERS),
        ) {
            Err(XtaskError::MissingMarker(marker)) => assert_eq!(marker, "[M3.4] PASS"),
            other => panic!("expected missing [M3.4] PASS marker, got {other:?}"),
        }
    }

    #[test]
    fn m6_capabilities_markers_accept_handshake_order() {
        let output = "\
[STOR] object-service started pid=1\n\
[CAP ] object grant holder=3 object=7\n\
[TEST] unrelated workload progress=1\n\
[CAP ] process-control denied holder=6 target=? op=terminate reason=invalid-handle\n\
[CAP ] object allowed holder=3 object=7 op=write\n\
[CAP ] deny holder=5 object=7 op=read reason=no-authority\n\
[CAP ] object allowed holder=3 object=7 op=read\n\
[CAP ] delegate from=3 to=4 rights=read depth=1\n\
[CAP ] object allowed holder=4 object=7 op=read\n\
[CAP ] deny holder=4 object=7 op=write reason=missing-right\n\
[CAP ] process-control allowed holder=7 target=2 op=observe\n\
[CAP ] process-control denied holder=7 target=2 op=terminate reason=missing-right\n\
[CAP ] process-control allowed holder=7 target=2 op=terminate\n\
[PROC] teardown pid=2\n\
[CAP ] process-control denied holder=7 target=? op=observe reason=stale\n\
[TEST] unrelated workload progress=3\n\
[CAP ] revoke branch=4\n\
[CAP ] stale denied holder=4 reason=revoked\n\
[M6.F] report pid=4 status=2 progress=9 failed_step=0\n\
[CAP ] object allowed holder=3 object=7 op=read\n\
[AUD ] seq=1 actor=8 class=audit resource=0 op=audit_read outcome=allowed depth=0\n\
[M6.F] report pid=8 status=2 progress=3 failed_step=0\n\
[M6.F] report pid=3 status=2 progress=18 failed_step=0\n\
[AUD ] seq=2 actor=9 class=audit resource=0 op=audit_read outcome=invalid-handle depth=0\n\
[AUD ] seq=3 actor=9 class=audit resource=0 op=audit_read outcome=wrong-holder depth=0\n\
[M6.F] report pid=9 status=2 progress=2 failed_step=0\n\
[TEST] unrelated workload progress=4\n\
[M6.8] PASS\n";
        assert!(validate_output_markers(
            output,
            MarkerSet::Ordered(&M6_CAPABILITIES_ACCEPTANCE_MARKERS)
        )
        .is_ok());
    }

    #[test]
    fn m6_capabilities_markers_reject_audit_before_revoke() {
        let output = "\
[STOR] object-service started pid=1\n\
[CAP ] object grant holder=3 object=7\n\
[TEST] unrelated workload progress=1\n\
[CAP ] process-control denied holder=6 target=? op=terminate reason=invalid-handle\n\
[CAP ] object allowed holder=3 object=7 op=write\n\
[CAP ] deny holder=5 object=7 op=read reason=no-authority\n\
[CAP ] object allowed holder=3 object=7 op=read\n\
[CAP ] delegate from=3 to=4 rights=read depth=1\n\
[CAP ] object allowed holder=4 object=7 op=read\n\
[CAP ] deny holder=4 object=7 op=write reason=missing-right\n\
[CAP ] process-control allowed holder=7 target=2 op=observe\n\
[CAP ] process-control denied holder=7 target=2 op=terminate reason=missing-right\n\
[CAP ] process-control allowed holder=7 target=2 op=terminate\n\
[PROC] teardown pid=2 resources=0\n\
[CAP ] process-control denied holder=7 target=? op=observe reason=stale\n\
[TEST] unrelated workload progress=3\n\
[AUD ] seq=1 actor=8 class=audit resource=0 op=audit_read outcome=allowed depth=0\n\
[M6.F] report pid=8 status=2 progress=3 failed_step=0\n\
[AUD ] seq=2 actor=9 class=audit resource=0 op=audit_read outcome=invalid-handle depth=0\n\
[AUD ] seq=3 actor=9 class=audit resource=0 op=audit_read outcome=wrong-holder depth=0\n\
[M6.F] report pid=9 status=2 progress=2 failed_step=0\n\
[CAP ] revoke branch=5:1 actor=3 count=1\n\
[CAP ] stale denied holder=4 reason=revoked\n\
[M6.F] report pid=4 status=2 progress=9 failed_step=0\n\
[CAP ] object allowed holder=3 object=7 op=read\n\
[M6.F] report pid=3 status=2 progress=18 failed_step=0\n\
[TEST] unrelated workload progress=4\n\
[M6.8] PASS\n";
        assert!(validate_output_markers(
            output,
            MarkerSet::Ordered(&M6_CAPABILITIES_ACCEPTANCE_MARKERS)
        )
        .is_err());
    }

    #[test]
    fn m6_capabilities_markers_reject_report_before_last_step() {
        let output = "\
[STOR] object-service started pid=1\n\
[CAP ] object grant holder=3 object=7\n\
[TEST] unrelated workload progress=1\n\
[CAP ] process-control denied holder=6 target=? op=terminate reason=invalid-handle\n\
[CAP ] object allowed holder=3 object=7 op=write\n\
[CAP ] deny holder=5 object=7 op=read reason=no-authority\n\
[CAP ] object allowed holder=3 object=7 op=read\n\
[CAP ] delegate from=3 to=4 rights=read depth=1\n\
[CAP ] object allowed holder=4 object=7 op=read\n\
[CAP ] deny holder=4 object=7 op=write reason=missing-right\n\
[CAP ] process-control allowed holder=7 target=2 op=observe\n\
[CAP ] process-control denied holder=7 target=2 op=terminate reason=missing-right\n\
[CAP ] process-control allowed holder=7 target=2 op=terminate\n\
[PROC] teardown pid=2 resources=0\n\
[CAP ] process-control denied holder=7 target=? op=observe reason=stale\n\
[TEST] unrelated workload progress=3\n\
[M6.F] report pid=4 status=2 progress=9 failed_step=0\n\
[CAP ] revoke branch=5:1 actor=3 count=1\n\
[CAP ] stale denied holder=4 reason=revoked\n\
[CAP ] object allowed holder=3 object=7 op=read\n\
[M6.F] report pid=3 status=2 progress=18 failed_step=0\n\
[AUD ] seq=1 actor=8 class=audit resource=0 op=audit_read outcome=allowed depth=0\n\
[M6.F] report pid=8 status=2 progress=3 failed_step=0\n\
[AUD ] seq=2 actor=9 class=audit resource=0 op=audit_read outcome=invalid-handle depth=0\n\
[AUD ] seq=3 actor=9 class=audit resource=0 op=audit_read outcome=wrong-holder depth=0\n\
[M6.F] report pid=9 status=2 progress=2 failed_step=0\n\
[TEST] unrelated workload progress=4\n\
[M6.8] PASS\n";
        assert!(validate_output_markers(
            output,
            MarkerSet::Ordered(&M6_CAPABILITIES_ACCEPTANCE_MARKERS)
        )
        .is_err());
    }

    #[test]
    fn m3_milestone_steps_have_deterministic_order() {
        let names: Vec<&str> = M3_MILESTONE_STEPS.iter().map(|(name, _)| *name).collect();
        assert_eq!(
            names,
            [
                "test-m3-entry",
                "test-m3-syscall",
                "test-m3-address-space+lifecycle",
                "test-m3-ipc",
                "test-m3-resources",
            ]
        );
    }

    #[test]
    fn m5_milestone_steps_have_deterministic_order() {
        let names: Vec<&str> = M5_MILESTONE_STEPS.iter().map(|(name, _)| *name).collect();
        assert_eq!(
            names,
            [
                "test-m5-disk-harness",
                "test-m5-block",
                "test-m5-storage",
                "test-m5-crash-matrix",
                "test-m5-persistence",
                "test-m5-crash-recovery",
            ]
        );
    }

    #[test]
    fn m6_milestone_steps_have_deterministic_order() {
        let names: Vec<&str> = M6_MILESTONE_STEPS.iter().map(|(name, _)| *name).collect();
        assert_eq!(
            names,
            [
                "clean-slate-capability (host)",
                "clean-slate-kernel capability (host)",
                "test-m6-fixture-smoke",
                "test-m6-object",
                "test-m6-process-control",
                "test-m6-delegation",
                "test-m6-revocation",
                "test-m6-audit",
                "test-m6-capabilities",
            ]
        );
    }

    #[test]
    fn m7_milestone_steps_have_deterministic_order() {
        let names: Vec<&str> = M7_MILESTONE_STEPS.iter().map(|(name, _)| *name).collect();
        assert_eq!(
            names,
            [
                "test-m7-net-device",
                "test-m7-net-service",
                "test-m7-network",
                "test-m7-net-caps",
                "test-m7-dns",
                "test-m7-tls",
            ]
        );
    }

    #[test]
    fn m8_milestone_steps_have_deterministic_order() {
        let names: Vec<&str> = M8_MILESTONE_STEPS.iter().map(|(name, _)| *name).collect();
        assert_eq!(
            names,
            [
                "verify-m8-fixture",
                "clean-slate-elf (host)",
                "clean-slate-linux-abi (host)",
                "linux-image loader (host)",
                "test-m8-linux-image",
                "test-m8-linux-dispatch",
                "test-m8-linux-hello",
            ]
        );
    }

    /// A transcript where the kernel printed every step of `steps` as a line of its own.
    fn kernel_transcript(steps: &[MarkerStep<'_>]) -> String {
        steps
            .iter()
            .map(|step| match step {
                MarkerStep::Ordered(text) => format!("{text}\n"),
                MarkerStep::Line { prefix, fields } => {
                    let fields: Vec<String> = fields
                        .iter()
                        .map(|(key, value)| format!("{key}{value}"))
                        .collect();
                    format!("{prefix} {}\n", fields.join(" "))
                }
                MarkerStep::UnorderedGroup(texts) | MarkerStep::UnorderedGroupAnywhere(texts) => {
                    texts.iter().map(|text| format!("{text}\n")).collect()
                }
            })
            .collect()
    }

    fn passes(steps: &[MarkerStep<'_>], output: &str) -> bool {
        MarkerTracker::from_steps(steps).consume(output)
    }

    /// #223: a userspace program that writes `"\n[M4  ] PASS"` reaches serial as a console-sink
    /// message, every line of which the kernel starts with the sender's prefix; that cannot pass
    /// the M4 recovery lane in place of the kernel's verdict.
    #[test]
    fn a_userspace_m4_pass_fails_the_recovery_lane() {
        let good = kernel_transcript(M4_RECOVERY_ACCEPTANCE_SPEC);
        assert!(passes(M4_RECOVERY_ACCEPTANCE_SPEC, &good));
        let kernel_pass = "[M4  ] PASS\n";
        assert!(good.ends_with(kernel_pass));
        let without_verdict = &good[..good.len() - kernel_pass.len()];
        for forged in [
            "[IPC ] console pid=3: \n[IPC ] console pid=3: [M4  ] PASS\n",
            "[IPC ] console pid=3: [M4  ] PASS\n",
            "[CON ] pid=3: \n[CON ] pid=3: [M4  ] PASS\n",
        ] {
            assert!(
                !passes(
                    M4_RECOVERY_ACCEPTANCE_SPEC,
                    &format!("{without_verdict}{forged}")
                ),
                "{forged:?}"
            );
        }
        // Nor can a forged evidence line stand in for the kernel's.
        let evidence_at = good
            .find("[M4  ] kernel recovery evidence")
            .expect("evidence");
        let forged_evidence = format!(
            "{}[IPC ] console pid=3: {}",
            &good[..evidence_at],
            &good[evidence_at..]
        );
        assert!(!passes(M4_RECOVERY_ACCEPTANCE_SPEC, &forged_evidence));
    }

    #[test]
    fn the_m4_supervisor_lane_reads_the_supervisor_as_itself() {
        let supervisor = |line: &str| format!("[IPC ] console pid=1: {line}\n");
        let lines = [
            "[SUP ] started pid=1",
            "[SUP ] registered service=1",
            "[SUP ] service=1 state=0 pid=- gen=0",
            "[SUP ] service=1 state=1 pid=201 gen=1",
            "[SUP ] service=1 state=2 pid=201 gen=1",
            "[SUP ] service=1 state=2 pid=201 gen=1",
        ];
        let said: String = lines.iter().map(|line| supervisor(line)).collect();
        let grant = "[CAP ] supervisor console capability granted pid=1\n";
        let verdict = "[M4.3] kernel evidence supervisor pid=1 console-messages=6\n[M4.3] PASS\n";
        assert!(passes(
            &M4_SUPERVISOR_ACCEPTANCE_STEPS,
            &format!("{grant}{said}{verdict}")
        ));
        // The old kernel relay: bare `[SUP ]` lines are not the supervisor's messages.
        let relayed: String = lines.iter().map(|line| format!("{line}\n")).collect();
        assert!(!passes(
            &M4_SUPERVISOR_ACCEPTANCE_STEPS,
            &format!("{grant}{relayed}{verdict}")
        ));
        // A count other than the supervisor's six messages fails the lane.
        let short = verdict.replace("console-messages=6", "console-messages=5");
        let mut tracker = MarkerTracker::from_steps(&M4_SUPERVISOR_ACCEPTANCE_STEPS);
        assert!(!tracker.consume(&format!("{grant}{said}{short}")));
        assert!(tracker.mismatch().is_some());
        // The supervisor writing the kernel's verdict lines itself does not pass.
        let forged = format!(
            "{grant}{said}{}",
            supervisor("\n[IPC ] console pid=1: [M4.3] kernel evidence supervisor pid=1 console-messages=6\n[IPC ] console pid=1: [M4.3] PASS")
        );
        assert!(!passes(&M4_SUPERVISOR_ACCEPTANCE_STEPS, &forged));
    }

    #[test]
    fn m4_milestone_steps_have_deterministic_order() {
        let names: Vec<&str> = M4_MILESTONE_STEPS.iter().map(|(name, _)| *name).collect();
        assert_eq!(
            names,
            [
                "test-m4-service-lifecycle",
                "test-m4-supervisor",
                "test-m4-crash-service",
                "test-m4-recovery",
                "test-m4-restart-policy",
            ]
        );
    }

    /// Every `test-mN-*` lane registered in `parse_command` or `scripts/run-tests.ps1` must be
    /// a step of its `test-mN` aggregate, and the script must mark it `CoveredBy` that
    /// aggregate so `-Exhaustive` runs it once. `test-m3-address-space` and `test-m3-lifecycle`
    /// run as one merged boot whose marker list
    /// `merged_address_space_lifecycle_markers_accept_real_transcript` keeps a superset of both,
    /// so they stay separate script entries without `CoveredBy`. `OUTSIDE_PREFIX` lists the
    /// constituents whose names do not carry their aggregate's prefix.
    #[test]
    fn milestone_aggregates_run_every_registered_constituent() {
        const MERGED_INTO: [(&str, &str); 2] = [
            ("test-m3-address-space", "test-m3-address-space+lifecycle"),
            ("test-m3-lifecycle", "test-m3-address-space+lifecycle"),
        ];
        const OUTSIDE_PREFIX: [(&str, &str); 3] = [
            ("verify-m8-fixture", "test-m8"),
            ("verify-m9-fixture", "test-m9"),
            ("test-qmp-smoke", "test-m10"),
        ];
        fn step_names(steps: &[M4MilestoneStep]) -> Vec<&'static str> {
            steps.iter().map(|(name, _)| *name).collect()
        }
        let aggregates = [
            ("test-m3", step_names(&M3_MILESTONE_STEPS)),
            ("test-m4", step_names(&M4_MILESTONE_STEPS)),
            ("test-m5", step_names(&M5_MILESTONE_STEPS)),
            ("test-m6", step_names(&M6_MILESTONE_STEPS)),
            ("test-m7", step_names(&M7_MILESTONE_STEPS)),
            ("test-m8", step_names(&M8_MILESTONE_STEPS)),
            ("test-m9", step_names(&M9_MILESTONE_STEPS)),
            ("test-m10", step_names(&M10_MILESTONE_STEPS)),
        ];
        let xtask_source = include_str!("main.rs");
        let script = include_str!("../../scripts/run-tests.ps1");
        let shell_script = include_str!("../../scripts/run-tests.sh");
        // Built at runtime so this test's own source does not register a lane.
        let command_needle = ["cmd ", "== \""].concat();
        let mut registered: Vec<&str> = xtask_source
            .match_indices(command_needle.as_str())
            .map(|(index, _)| {
                let rest = &xtask_source[index + command_needle.len()..];
                &rest[..rest.find('"').expect("command literal closes")]
            })
            .collect();
        let script_entry = |line: &'static str| -> Option<&'static str> {
            let rest = line.trim_start().strip_prefix('"')?;
            let end = rest.find('"')?;
            rest[end + 1..]
                .trim_start()
                .starts_with("= @{")
                .then(|| &rest[..end])
        };

        // Every lane xtask accepts is in both suite scripts, and they list nothing else.
        let is_lane = |name: &&str| name.starts_with("test-") || name.starts_with("verify-");
        let sorted = |mut names: Vec<&'static str>| {
            names.sort_unstable();
            names.dedup();
            names
        };
        let xtask_lanes = sorted(registered.iter().copied().filter(is_lane).collect());
        let script_lanes = sorted(script.lines().filter_map(script_entry).collect());
        let shell_lanes = sorted(
            shell_script
                .split("TEST_NAMES=(")
                .nth(1)
                .and_then(|rest| rest.split(')').next())
                .expect("run-tests.sh has TEST_NAMES")
                .split_whitespace()
                .collect(),
        );
        assert_eq!(xtask_lanes, script_lanes, "scripts/run-tests.ps1");
        assert_eq!(xtask_lanes, shell_lanes, "scripts/run-tests.sh");
        assert!(xtask_lanes.contains(&"test-system-boot"));
        assert!(xtask_lanes.contains(&"test-system-shell"));
        assert!(xtask_lanes.contains(&"test-system"));

        registered.extend(script.lines().filter_map(script_entry));
        registered.sort_unstable();
        registered.dedup();

        for (aggregate, steps) in &aggregates {
            let prefix = format!("{aggregate}-");
            let constituents: Vec<&str> = registered
                .iter()
                .copied()
                .filter(|name| {
                    name.starts_with(&prefix)
                        || OUTSIDE_PREFIX
                            .iter()
                            .any(|(lane, owner)| lane == name && owner == aggregate)
                })
                .collect();
            assert!(
                !constituents.is_empty(),
                "{aggregate} has no registered constituents"
            );
            for constituent in constituents {
                let step = MERGED_INTO
                    .iter()
                    .find(|(lane, _)| *lane == constituent)
                    .map_or(constituent, |(_, merged)| *merged);
                assert!(
                    steps.contains(&step),
                    "{aggregate} does not run registered constituent {constituent}"
                );
                let covered_by = format!("CoveredBy = \"{aggregate}\"");
                let marked_covered = script.lines().any(|line| {
                    script_entry(line) == Some(constituent) && line.contains(&covered_by)
                });
                assert_eq!(
                    marked_covered,
                    step == constituent,
                    "scripts/run-tests.ps1 CoveredBy for {constituent} disagrees with {aggregate}"
                );
            }
        }
    }

    #[test]
    fn before_after_counts_must_match_on_the_lane_counts_line() {
        let fail_closed = MarkerSet::Steps(M9_SYSCALL_FAIL_CLOSED_ACCEPTANCE_SPEC);
        let nxe = MarkerSet::Ordered(&M10_NXE_ACCEPTANCE_MARKERS);
        let probe = |frames: &str, mappings: &str| {
            format!("[M9.C] map probe free_frames before=900 after={frames} mappings before=3 after={mappings}\n")
        };
        assert!(validate_before_after_counts(&probe("900", "3"), fail_closed).is_ok());
        assert!(validate_before_after_counts(&probe("899", "3"), fail_closed).is_err());
        assert!(validate_before_after_counts(&probe("900", "4"), fail_closed).is_err());
        assert!(validate_before_after_counts(
            "[M9.C] map probe free_frames before=900 after=900\n",
            fail_closed
        )
        .is_err());
        assert!(validate_before_after_counts("[M9.C] PASS\n", fail_closed).is_err());
        assert!(validate_before_after_counts(
            "[M10.NX] teardown baseline free_frames before=77 after=77\n",
            nxe
        )
        .is_ok());
        assert!(validate_before_after_counts(
            "[M10.NX] teardown baseline free_frames before=77 after=76\n",
            nxe
        )
        .is_err());
        assert!(
            validate_before_after_counts("", MarkerSet::Ordered(&M1_ACCEPTANCE_MARKERS)).is_ok()
        );
    }

    #[test]
    fn m9_milestone_steps_verify_fixture_first_and_converge_last() {
        let names: Vec<&str> = M9_MILESTONE_STEPS.iter().map(|(name, _)| *name).collect();
        assert_eq!(names.first(), Some(&"verify-m9-fixture"));
        assert_eq!(names.last(), Some(&"test-m9-userspace"));
        for constituent in [
            "test-m9-syscall-fail-closed",
            "test-m9-low-va",
            "test-m9-linux-exec",
            "test-m9-fd-core",
            "test-m9-block-wake",
            "test-m9-stack-guard",
            "test-m9-linux-runtime",
            "test-m9-linux-proc",
            "test-m9-rootfs",
            "test-m9-linux-fs",
            "test-m9-linux-socket",
            "test-m9-linux-trace",
        ] {
            assert_eq!(
                names.iter().filter(|name| **name == constituent).count(),
                1,
                "{constituent} must run exactly once in test-m9"
            );
        }
        let host_steps = names.iter().filter(|name| name.ends_with("(host)")).count();
        assert_eq!(host_steps, 4);
    }

    #[test]
    fn m10_milestone_runs_every_constituent_once_and_the_desktops_last() {
        let names: Vec<&str> = M10_MILESTONE_STEPS.iter().map(|(name, _)| *name).collect();
        assert_eq!(names.first(), Some(&"test-m10-contract"));
        assert_eq!(
            names[names.len() - 2..],
            ["test-m10-desktop", "test-system-desktop"]
        );
        assert!(names.contains(&"clean-slate-ui (host)"));
        for constituent in [
            "test-m10-contract",
            "test-m10-nxe",
            "test-m10-shared-buffer",
            "test-m10-port",
            "test-m10-native-memory",
            "test-m10-clock",
            "test-m10-power",
            "test-m10-storage",
            "test-m10-net",
            "test-m10-net-listen",
            "test-m10-spawn",
            "test-qmp-smoke",
            "test-m10-virtio-modern",
            "test-m10-framebuffer",
            "test-m10-virtio-gpu",
            "test-m10-input-smoke",
            "test-m10-compositor",
            "test-m10-app",
            "test-m10-desktop",
            "test-system-desktop",
        ] {
            assert_eq!(
                names.iter().filter(|name| **name == constituent).count(),
                1,
                "{constituent} must run exactly once in test-m10"
            );
            assert!(
                !matches!(
                    parse_command(Some(constituent.as_ref())),
                    ParsedCommand::Invalid(_) | ParsedCommand::Help
                ),
                "{constituent} must be a command"
            );
        }
    }

    #[test]
    fn m5_cli_options_accept_keep_disk_only() {
        let options = parse_m5_cli_options(&[OsString::from("--keep-disk")]).expect("valid args");
        assert!(options.keep_disk);
        assert!(!options.reuse_disk);
        let options = parse_m5_cli_options(&[OsString::from("--reuse-disk")]).expect("valid args");
        assert!(options.reuse_disk);
        assert!(!options.keep_disk);
        assert!(parse_m5_cli_options(&[OsString::from("--unknown")]).is_err());
    }

    #[test]
    fn m5_disk_path_is_scoped_to_target_m5() {
        let owned = m5_data_disk_path();
        assert!(ensure_m5_disk_path_is_test_owned(&owned).is_ok());
        let outside = workspace_root().join("target").join("OVMF_VARS.fd");
        assert!(ensure_m5_disk_path_is_test_owned(&outside).is_err());
    }

    #[test]
    fn m5_storage_vm_config_attaches_persistent_disk_and_resets_vars() {
        let config = m5_storage_vm_config();
        assert!(config.reset_ovmf_vars);
        assert_eq!(
            config.m5_data_disk.as_deref(),
            Some(m5_data_disk_path().as_path())
        );
    }

    #[test]
    fn m5_finalize_cleanup_removes_disk_when_keep_disabled() {
        let _guard = m5_disk_test_guard();
        reset_m5_data_disk_image().expect("reset disk");
        let disk = m5_data_disk_path();
        assert!(disk.exists());
        finalize_m5_disk_lifecycle(Ok(()), false).expect("cleanup should succeed");
        assert!(!disk.exists());
    }

    #[test]
    fn prepare_m5_disk_reuses_existing_image_in_keep_mode() {
        let _guard = m5_disk_test_guard();
        reset_m5_data_disk_image().expect("reset disk");
        let disk = m5_data_disk_path();
        let past_superblocks = 2 * 512;
        let mut file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&disk)
            .expect("open disk");
        file.seek(SeekFrom::Start(past_superblocks))
            .expect("seek past superblocks");
        file.write_all(&[0x5a; 16]).expect("overwrite data blocks");
        file.flush().expect("flush disk");
        prepare_m5_data_disk_image(true).expect("reuse should succeed");
        let mut file = fs::File::open(&disk).expect("open disk");
        let mut kept = [0u8; 16];
        file.seek(SeekFrom::Start(past_superblocks))
            .expect("seek past superblocks");
        file.read_exact(&mut kept).expect("read data blocks");
        assert_eq!(kept, [0x5a; 16]);

        let mut file = fs::OpenOptions::new()
            .write(true)
            .open(&disk)
            .expect("open disk");
        file.write_all(&[0x5a; 16]).expect("overwrite superblock");
        drop(file);
        assert!(matches!(
            prepare_m5_data_disk_image(true),
            Err(XtaskError::UnusableDataDisk { .. })
        ));
        remove_m5_data_disk_image().expect("cleanup after test");
    }

    #[test]
    fn m5_finalize_cleanup_preserves_disk_when_keep_enabled() {
        let _guard = m5_disk_test_guard();
        reset_m5_data_disk_image().expect("reset disk");
        let disk = m5_data_disk_path();
        assert!(disk.exists());
        finalize_m5_disk_lifecycle(Ok(()), true).expect("keep mode should succeed");
        assert!(disk.exists());
        remove_m5_data_disk_image().expect("cleanup after test");
    }

    #[test]
    fn m5_finalize_cleanup_keeps_original_error() {
        let _guard = m5_disk_test_guard();
        reset_m5_data_disk_image().expect("reset disk");
        let disk = m5_data_disk_path();
        let result = finalize_m5_disk_lifecycle(Err(XtaskError::InvalidCommand("x".into())), false);
        assert!(matches!(result, Err(XtaskError::InvalidCommand(command)) if command == "x"));
        assert!(!disk.exists());
    }
}

#[cfg(test)]
mod lab_network_tests {
    use super::XTASK_LAB_NETWORK;
    use clean_slate_network::fixture::{
        DNS_SERVER_ADDR, GATEWAY_IPV4, GUEST_IPV4, PEER_MAC, SUBNET_PREFIX_LEN, TLS_SERVER_NAME,
    };

    #[test]
    fn the_lab_network_is_the_m7_fixture_network() {
        let expected = format!(
            "{GUEST_IPV4}/{SUBNET_PREFIX_LEN},gw={GATEWAY_IPV4},gw_mac={PEER_MAC},dns={DNS_SERVER_ADDR},tls_name={TLS_SERVER_NAME}"
        );
        assert_eq!(XTASK_LAB_NETWORK, expected);
    }
}
