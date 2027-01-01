//! Milestone self-tests. Each submodule is compiled only under its feature
//! (except `m2_timer`, which owns an unconditionally referenced symbol) and
//! is reached from the three production hook sites (`boot::run_inner`,
//! `interrupt::clean_slate_interrupt_dispatch`/`handle_exception` and the
//! `syscall` handlers). Items shared by more than one milestone live here.

#[cfg(feature = "m1-self-test")]
pub(crate) mod m1_memory;
#[cfg(feature = "m2-double-fault-self-test")]
pub(crate) mod m2_double_fault;
#[cfg(feature = "m2-identity-guard-self-test")]
pub(crate) mod m2_identity_guard;
#[cfg(feature = "m2-kernel-guards-self-test")]
pub(crate) mod m2_kernel_guards;
// Always compiled: it owns the `no_mangle` `clean_slate_timer_self_test_task`
// symbol that `arch::x86_64::asm` references unconditionally.
#[cfg(any(
    feature = "m7-dns-self-test",
    feature = "m7-net-device-self-test",
    feature = "m10-virtio-modern-self-test",
    feature = "m10-virtio-gpu-self-test",
    feature = "m7-tls-self-test",
    feature = "m10-input-self-test"
))]
pub(crate) mod boot_wait;
#[cfg(feature = "m10-clock-self-test")]
pub(crate) mod m10_clock;
#[cfg(feature = "m10-clock-self-test")]
mod m10_clock_service_next;
#[cfg(feature = "m10-framebuffer-self-test")]
pub(crate) mod m10_framebuffer;
#[cfg(feature = "m10-input-self-test")]
pub(crate) mod m10_input;
#[cfg(feature = "m10-native-memory-self-test")]
pub(crate) mod m10_native_memory;
#[cfg(clean_slate_userspace_selftest = "m10-net")]
pub(crate) mod m10_net;
#[cfg(feature = "m10-nxe-self-test")]
pub(crate) mod m10_nxe;
#[cfg(feature = "m10-port-self-test")]
pub(crate) mod m10_port;
#[cfg(feature = "m10-shared-buffer-self-test")]
pub(crate) mod m10_shared_buffer;
#[cfg(clean_slate_userspace_selftest = "m10-spawn")]
pub(crate) mod m10_spawn;
#[cfg(clean_slate_userspace_selftest = "m10-storage")]
pub(crate) mod m10_storage;
#[cfg(feature = "m10-virtio-gpu-self-test")]
pub(crate) mod m10_virtio_gpu;
#[cfg(feature = "m10-virtio-modern-self-test")]
pub(crate) mod m10_virtio_modern;
pub(crate) mod m2_timer;
#[cfg(feature = "m3-address-space-self-test")]
pub(crate) mod m3_address_space;
#[cfg(any(
    feature = "m3-address-space-self-test",
    feature = "m3-resources-self-test",
    feature = "m4-crash-service-self-test",
    feature = "m4-recovery-self-test",
    feature = "m3-entry-self-test",
    feature = "m7-net-caps-self-test",
    feature = "m10-port-self-test"
))]
pub(crate) mod m3_entry;
#[cfg(feature = "m3-ipc-self-test")]
pub(crate) mod m3_ipc;
#[cfg(feature = "m3-resources-self-test")]
pub(crate) mod m3_resources;
#[cfg(feature = "m3-syscall-self-test")]
pub(crate) mod m3_syscall;
#[cfg(feature = "m4-crash-service-self-test")]
pub(crate) mod m4_crash_service;
#[cfg(feature = "m4-service-lifecycle-self-test")]
pub(crate) mod m4_lifecycle_wait;
#[cfg(feature = "m4-recovery-self-test")]
pub(crate) mod m4_recovery;
#[cfg(feature = "m4-service-lifecycle-self-test")]
pub(crate) mod m4_service_lifecycle;
#[cfg(feature = "m4-supervisor-self-test")]
pub(crate) mod m4_supervisor;
#[cfg(feature = "m5-block-self-test")]
pub(crate) mod m5_block;
#[cfg(any(
    feature = "m5-storage-self-test",
    feature = "m5-persistence-self-test",
    feature = "m5-crash-early-self-test",
    feature = "m5-crash-late-self-test",
    feature = "m5-crash-recovery-self-test"
))]
pub(crate) mod m5_storage;
#[cfg(feature = "m6-audit-self-test")]
pub(crate) mod m6_audit;
#[cfg(feature = "m6-capabilities-self-test")]
pub(crate) mod m6_capabilities;
#[cfg(feature = "m6-delegation-self-test")]
pub(crate) mod m6_delegation;
#[cfg(any(
    feature = "m6-object-self-test",
    feature = "m6-process-control-self-test",
    feature = "m6-delegation-self-test",
    feature = "m6-revocation-self-test",
    feature = "m6-audit-self-test",
    feature = "m6-capabilities-self-test",
    feature = "m6-fixture-smoke-self-test",
    feature = "m10-native-memory-self-test",
    feature = "m10-clock-self-test",
    feature = "m7-net-caps-self-test",
    feature = "m10-port-self-test",
    feature = "m10-shared-buffer-self-test"
))]
pub(crate) mod m6_fixture;
#[cfg(any(
    test,
    feature = "m6-object-self-test",
    feature = "m6-process-control-self-test",
    feature = "m6-delegation-self-test",
    feature = "m6-revocation-self-test",
    feature = "m6-audit-self-test",
    feature = "m6-capabilities-self-test",
    feature = "m6-fixture-smoke-self-test",
    feature = "m10-native-memory-self-test",
    feature = "m10-clock-self-test",
    feature = "m7-net-caps-self-test",
    feature = "m10-port-self-test",
    feature = "m10-shared-buffer-self-test"
))]
pub(crate) mod m6_fixture_exits;
#[cfg(feature = "m6-fixture-smoke-self-test")]
pub(crate) mod m6_fixture_smoke;
#[cfg(any(
    clean_slate_userspace_selftest = "m6-object",
    all(
        feature = "m6-object-self-test",
        not(feature = "m9-userspace-self-test"),
        not(any(
            feature = "m6-fixture-smoke-self-test",
            feature = "m6-revocation-self-test"
        ))
    )
))]
pub(crate) mod m6_object;
#[cfg(feature = "m6-process-control-self-test")]
pub(crate) mod m6_process_control;
#[cfg(feature = "m6-revocation-self-test")]
pub(crate) mod m6_revocation;
#[cfg(feature = "m7-dns-self-test")]
pub(crate) mod m7_dns;
#[cfg(feature = "m7-net-caps-self-test")]
pub(crate) mod m7_net_caps;
#[cfg(feature = "m7-net-device-self-test")]
pub(crate) mod m7_net_device;
#[cfg(any(feature = "m7-net-service-self-test", feature = "m7-network-self-test"))]
pub(crate) mod m7_net_service;
#[cfg(any(feature = "m7-tls-self-test", feature = "m7-tls-fail-closed-self-test"))]
pub(crate) mod m7_tls;
#[cfg(feature = "m8-linux-dispatch-self-test")]
pub(crate) mod m8_linux_dispatch;
#[cfg(feature = "m8-linux-hello-self-test")]
pub(crate) mod m8_linux_hello;
#[cfg(feature = "m8-linux-image-self-test")]
pub(crate) mod m8_linux_image;
#[cfg(feature = "m9-block-wake-self-test")]
pub(crate) mod m9_block_wake;
#[cfg(feature = "m9-fd-core-self-test")]
pub(crate) mod m9_fd_core;
#[cfg(feature = "m9-linux-exec-self-test")]
pub(crate) mod m9_linux_exec;
#[cfg(feature = "m9-linux-fs-self-test")]
pub(crate) mod m9_linux_fs;
#[cfg(feature = "m9-linux-proc-self-test")]
pub(crate) mod m9_linux_proc;
#[cfg(feature = "m9-linux-runtime-self-test")]
pub(crate) mod m9_linux_runtime;
#[cfg(feature = "m9-linux-runtime-self-test")]
pub(crate) mod m9_linux_runtime_latency;
/// The runtime lane's wait-latency probes under the name the scheduler calls them by: the
/// scheduler does not name a personality (#439).
#[cfg(feature = "m9-linux-runtime-self-test")]
pub(crate) use m9_linux_runtime_latency as wait_latency;
#[cfg(feature = "m9-linux-socket-self-test")]
pub(crate) mod m9_linux_socket;
#[cfg(feature = "m9-linux-trace-self-test")]
pub(crate) mod m9_linux_trace;
#[cfg(feature = "m9-low-va-self-test")]
pub(crate) mod m9_low_va;
#[cfg(feature = "m9-rootfs-self-test")]
pub(crate) mod m9_rootfs;
#[cfg(feature = "m9-stack-guard-self-test")]
pub(crate) mod m9_stack_guard;
#[cfg(feature = "m9-syscall-fail-closed-self-test")]
pub(crate) mod m9_syscall_fail_closed;
#[cfg(feature = "m9-userspace-self-test")]
pub(crate) mod m9_userspace;
#[cfg(feature = "serial-input-self-test")]
pub(crate) mod serial_input;
#[cfg(feature = "slatefs-memory-self-test")]
pub(crate) mod slatefs_feeder;
#[cfg(clean_slate_userspace_selftest = "slatefs-service")]
pub(crate) mod slatefs_load;
#[cfg(feature = "slatefs-memory-self-test")]
pub(crate) mod slatefs_programs;
#[cfg(clean_slate_userspace_selftest = "slatefs-service")]
pub(crate) mod slatefs_service;
// Both are for images a person may run; this one can hold and fail the storage service's writes.
#[cfg(all(
    feature = "slatefs-service-self-test",
    any(feature = "system-test-hooks", feature = "linux-personality")
))]
compile_error!(
    "slatefs-service-self-test is a lane's own kernel: build it without system-test-hooks and \
     linux-personality"
);
#[cfg(any(
    feature = "m3-syscall-self-test",
    feature = "m9-syscall-fail-closed-self-test",
    feature = "m9-block-wake-self-test",
    feature = "m10-input-self-test",
    feature = "m4-service-lifecycle-self-test",
    feature = "m9-fd-core-self-test",
    feature = "m9-linux-socket-self-test",
    feature = "m9-linux-proc-self-test",
    feature = "m9-linux-fs-self-test",
    feature = "m9-userspace-self-test",
    feature = "m9-linux-trace-self-test"
))]
pub(crate) mod userspace_process;
#[cfg(any(
    clean_slate_userspace_selftest = "m3-entry",
    feature = "m3-address-space-self-test",
    feature = "m3-resources-self-test",
    feature = "m3-ipc-self-test",
    feature = "m3-syscall-self-test",
    feature = "m4-crash-service-self-test",
    feature = "m4-recovery-self-test",
    feature = "m4-service-lifecycle-self-test",
    feature = "m8-linux-dispatch-self-test",
    feature = "m8-linux-hello-self-test",
    feature = "m8-linux-image-self-test",
    feature = "m9-syscall-fail-closed-self-test",
    feature = "m9-block-wake-self-test",
    feature = "m9-low-va-self-test",
    feature = "m9-fd-core-self-test",
    feature = "m9-linux-fs-self-test",
    feature = "m9-linux-trace-self-test",
    feature = "m10-nxe-self-test",
    feature = "m10-input-self-test",
    // Host tests in `mm::paging` and below use the code and stack addresses whenever the
    // M3 entry feature is on, even when another lane is the selected userspace arm (#213).
    all(test, feature = "m3-entry-self-test")
))]
use crate::mm::PAGE_SIZE;

#[cfg(any(
    clean_slate_userspace_selftest = "m3-entry",
    feature = "m3-address-space-self-test",
    feature = "m3-resources-self-test",
    feature = "m3-ipc-self-test",
    feature = "m3-syscall-self-test",
    feature = "m4-crash-service-self-test",
    feature = "m4-recovery-self-test",
    feature = "m4-supervisor-self-test",
    feature = "m4-service-lifecycle-self-test",
    feature = "m8-linux-dispatch-self-test",
    feature = "m8-linux-hello-self-test",
    feature = "m8-linux-image-self-test",
    feature = "m9-syscall-fail-closed-self-test",
    feature = "m9-block-wake-self-test",
    feature = "m9-low-va-self-test",
    feature = "m9-fd-core-self-test",
    feature = "m9-linux-fs-self-test",
    feature = "m9-userspace-self-test",
    feature = "m9-linux-trace-self-test",
    feature = "m10-nxe-self-test",
    feature = "m10-input-self-test",
    all(test, feature = "m3-entry-self-test")
))]
pub(super) const USER_TEST_CODE_ADDRESS: u64 = 0x0000_4000_0000_0000;
#[cfg(any(
    feature = "m3-address-space-self-test",
    feature = "m3-resources-self-test",
    feature = "m4-crash-service-self-test",
    feature = "m4-recovery-self-test",
    feature = "m3-ipc-self-test"
))]
pub(super) const USER_TEST_DATA_ADDRESS: u64 = USER_TEST_CODE_ADDRESS + PAGE_SIZE;
#[cfg(any(
    clean_slate_userspace_selftest = "m3-entry",
    feature = "m3-syscall-self-test",
    feature = "m8-linux-hello-self-test",
    feature = "m8-linux-image-self-test",
    feature = "m9-low-va-self-test",
    feature = "m10-nxe-self-test",
    all(
        test,
        any(
            feature = "m3-address-space-self-test",
            feature = "m3-resources-self-test",
            feature = "m4-crash-service-self-test",
            feature = "m4-recovery-self-test",
            feature = "m3-entry-self-test"
        )
    )
))]
pub(super) const USER_TEST_STACK_ADDRESS: u64 = USER_TEST_CODE_ADDRESS + PAGE_SIZE;
#[cfg(any(
    feature = "m3-address-space-self-test",
    feature = "m3-resources-self-test",
    feature = "m4-crash-service-self-test",
    feature = "m3-ipc-self-test",
    feature = "m4-service-lifecycle-self-test",
    feature = "m4-recovery-self-test",
    feature = "m8-linux-dispatch-self-test",
    feature = "m9-syscall-fail-closed-self-test",
    feature = "m9-block-wake-self-test",
    feature = "m9-fd-core-self-test",
    feature = "m9-linux-fs-self-test",
    feature = "m9-linux-trace-self-test",
    feature = "m10-input-self-test"
))]
pub(super) const USER_TEST_PROCESS_STACK_ADDRESS: u64 = USER_TEST_CODE_ADDRESS + (PAGE_SIZE * 2);
#[cfg(feature = "m4-recovery-self-test")]
pub(super) const RECOVERY_SUPERVISOR_MAX_CODE_PAGES: u64 = 12;
#[cfg(feature = "m4-recovery-self-test")]
pub(super) const RECOVERY_SUPERVISOR_BOOTSTRAP_ADDRESS: u64 =
    USER_TEST_CODE_ADDRESS + RECOVERY_SUPERVISOR_MAX_CODE_PAGES * PAGE_SIZE;
#[cfg(feature = "m4-recovery-self-test")]
pub(super) const RECOVERY_SUPERVISOR_STACK_ADDRESS: u64 =
    RECOVERY_SUPERVISOR_BOOTSTRAP_ADDRESS + PAGE_SIZE;
#[cfg(feature = "m4-recovery-self-test")]
pub(super) const RECOVERY_SUPERVISOR_STACK_PAGES: u64 = 4;
