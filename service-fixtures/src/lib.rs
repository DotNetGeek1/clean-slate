//! M4.7 supervised crash-service and unrelated-workload fixtures.
//!
//! Host-testable launch metadata and deterministic diagnostics for QEMU
//! self-tests, future supervisor launch (#36), and recovery acceptance (#42).

#![cfg_attr(not(test), no_std)]

/// #219 stage B audit service bootstrap page.
pub mod audit_service;
mod block_transport;
mod config;
pub mod console_service;
mod crash_service;
mod diagnostics;
/// #218 S3b userspace init bootstrap page.
pub mod init_bootstrap;
/// M6 scripted CPL3 fixture protocol (shared test harness).
pub mod m6_fixture;
/// #218 shared service manifest (kernel grants, init start order and restart policy).
pub mod manifest;
/// #550 the private operation of the memory gate's labelled storage program.
pub mod memory_gate;
/// #389 the native programs a process with the spawn grant may start.
pub mod native_programs;
/// #353 native network probe row, policy and lane checks.
pub mod net_probe;
/// #378 per-app network counters the network service keeps.
/// #408 per-app connection and lookup ledger the network service reports to the audit ring.
pub mod network_ledger;
pub mod network_policy;
mod network_service;
pub mod network_stats;
mod network_transport;
/// M6.3 object-capability protocol (lane-owned).
pub mod object_capability;
pub mod object_churn;
/// #218 `SERVICE_READY` detail words of the system services.
pub mod ready_detail;
/// #550 the lines of the SlateFS memory gate's test kernel, and the feeder script's numbers.
pub mod slatefs_gate_lines;
/// #550 the SlateFS lanes: the storage probe's roles, its reports and what it asks.
pub mod slatefs_lane;
/// #389 native spawn probe row, bootstrap page and lane checks.
pub mod spawn_probe;
/// #312 native storage probe bootstrap page and lane checks.
pub mod storage_probe;
mod storage_service;
mod unrelated_workload;

pub use block_transport::{
    block_io_status, block_response, classify_block_request, invalid_protocol_response,
    BlockRequestAction, BlockTransportDecodeError, BlockTransportOp, BlockTransportRequest,
    BlockTransportResponse, BlockTransportStatus, BLOCK_TRANSPORT_MAGIC,
    BLOCK_TRANSPORT_MAX_PAYLOAD_BYTES, BLOCK_TRANSPORT_REQUEST_BYTES,
    BLOCK_TRANSPORT_RESPONSE_BYTES, BLOCK_TRANSPORT_VERSION, STORAGE_BLOCK_DEVICE_ID,
};
pub use config::{
    ConfigDecodeError, ConfigEncodeError, CrashServiceLaunchConfig, CrashServiceMode,
    UnrelatedWorkloadLaunchConfig, CRASH_SERVICE_LAUNCH_MAGIC, CRASH_SERVICE_LAUNCH_VERSION,
    UNRELATED_WORKLOAD_LAUNCH_MAGIC, UNRELATED_WORKLOAD_LAUNCH_VERSION,
};
pub use crash_service::{CrashServiceFixtureHarness, CrashServiceFixtureRole};
pub use diagnostics::{
    format_crash_service_injecting_line, format_crash_service_replacement_healthy_line,
    format_crash_service_started_line, format_unrelated_workload_progress_line,
};
pub use network_policy::{
    audit_destination, AppNetworkPolicy, AppPolicyAuthorizer, DestinationRule, Peer,
    RefusalReports, APP_SELF_TEST, APP_UNATTRIBUTED, NETWORK_POLICIES,
};
pub use network_service::{
    AllowAllAuthorizer, DenyAllAuthorizer, NetworkAuthorizer, NetworkOp, NetworkRefusal,
    NetworkService, NetworkTarget,
};
pub use network_transport::{
    encode_request, encode_response, NetworkProbe, NetworkServiceBootstrap, NetworkServiceLaunch,
    NetworkServiceOccupancy, NetworkServiceWorkItem, NetworkServiceWorkItem as NetWorkItem,
    NETWORK_CAPABILITY_VERSION, NETWORK_CLIENT_DEVICE_ID, NETWORK_DEVICE_ID,
    NETWORK_MAX_PAYLOAD_BYTES, NETWORK_PROBE_PAYLOAD_BYTES, NETWORK_REQUEST_SLOTS,
    NETWORK_SERVICE_AUX_BAD_LAUNCH, NETWORK_SERVICE_AUX_NO_ENTROPY,
    NETWORK_SERVICE_AUX_NO_ENTROPY_REASON_MASK, NETWORK_SERVICE_BOOTSTRAP_ADDRESS,
    NETWORK_SERVICE_LAUNCH_ADDRESS, NETWORK_SERVICE_LAUNCH_OFFSET, NETWORK_SERVICE_MODE_ACCEPTANCE,
    NETWORK_SERVICE_MODE_CAPACITY_LOOP, NETWORK_SERVICE_MODE_CLIENT,
    NETWORK_SERVICE_MODE_CONVERGED_CLIENT, NETWORK_SERVICE_MODE_INFLIGHT_ARM,
    NETWORK_SERVICE_MODE_STALE_CLOSE, NETWORK_SERVICE_MODE_UNAUTHORIZED_PROBE,
    NETWORK_SERVICE_NEXT_METADATA_BYTES, NETWORK_SERVICE_NEXT_WIRE_BYTES,
    NETWORK_SERVICE_RESULT_ERROR, NETWORK_SERVICE_RESULT_OK, NETWORK_SERVICE_RESULT_PENDING,
    NETWORK_SERVICE_TRUST_ADDRESS, NETWORK_SERVICE_TRUST_PAGES, NETWORK_STATUS_PENDING,
    NETWORK_UNAUTHORIZED_PROBE_SERVICE_ID_VALUE, NET_SERVICE_ROLE_ID, NET_SUBOP_ACK_HOLDER_EXIT,
    NET_SUBOP_AUDIT_ACCESS, NET_SUBOP_AUDIT_REFUSAL, NET_SUBOP_DISCARD, NET_SUBOP_MONOTONIC_TICKS,
    NET_SUBOP_POLL, NET_SUBOP_POP_HOLDER_EXIT, NET_SUBOP_PUBLISH_RESOLVER, NET_SUBOP_RAW_GEOMETRY,
    NET_SUBOP_RAW_RECEIVE, NET_SUBOP_RAW_TRANSMIT, NET_SUBOP_SERVICE_COMPLETE,
    NET_SUBOP_SERVICE_NEXT, NET_SUBOP_SUBMIT, NET_SUBOP_TICK_PERIOD_NS, NET_SUBOP_WAIT,
    NET_SUBOP_WAIT_WORK, NET_WAIT_WORK_MASK, NET_WAIT_WORK_REQUESTS, NET_WAIT_WORK_RX,
    NET_WAIT_WORK_STOP,
};
pub use network_transport::{
    NetAccessReport, NetLeaseEvent, NetLeaseReport, NET_ACCESS_REPORT_BYTES,
};
pub use object_capability::{
    decode_session_end, encode_session_end, object_status_to_native, ObjectServiceDecodeError,
    ObjectServiceRequest, ObjectSubmitAt, ObjectSubmitAtError, OBJECT_EPOCH_UNBOUND,
    OBJECT_MAX_BUFFER_PAYLOAD_BYTES, OBJECT_MAX_PAYLOAD_BYTES, OBJECT_NO_DIRECTORY,
    OBJECT_OP_COMMIT, OBJECT_OP_DELETE, OBJECT_OP_READ, OBJECT_OP_READ_AT, OBJECT_OP_TRUNCATE,
    OBJECT_OP_WRITE, OBJECT_OP_WRITE_AT, OBJECT_POLL_NO_DEADLINE, OBJECT_REQUEST_SLOTS,
    OBJECT_REQUEST_STAGED, OBJECT_SERVICE_REQUEST_BYTES, OBJECT_SERVICE_ROLE_ID,
    OBJECT_STATUS_NOT_FOUND, OBJECT_STATUS_NO_SPACE, OBJECT_STATUS_OK, OBJECT_STATUS_PENDING,
    OBJECT_STATUS_STALE, OBJECT_STATUS_STORE_ERROR, OBJECT_STATUS_TOO_LARGE,
    OBJECT_SUBMIT_AT_BYTES, OBJECT_SUBOP_CLAIM_BOOTSTRAP_GRANT, OBJECT_SUBOP_POLL,
    OBJECT_SUBOP_RECORD_ACCESS, OBJECT_SUBOP_SERVICE_COMPLETE, OBJECT_SUBOP_SERVICE_NEXT,
    OBJECT_SUBOP_SUBMIT, OBJECT_SUBOP_SUBMIT_AT,
};
pub use storage_service::{
    DiskRefusal, StorageServiceBootstrap, STORAGE_SERVICE_BOOTSTRAP_ADDRESS,
    STORAGE_SERVICE_BOOTSTRAP_LAYOUT, STORAGE_SERVICE_HEAP_ADDRESS, STORAGE_SERVICE_HEAP_BYTES,
    STORAGE_SERVICE_LIVE_BYTES_BUDGET, STORAGE_SERVICE_MODE_CRASH_ARM_EARLY,
    STORAGE_SERVICE_MODE_CRASH_ARM_LATE, STORAGE_SERVICE_MODE_CRASH_RECOVERY,
    STORAGE_SERVICE_MODE_INTEGRATION_INITIAL, STORAGE_SERVICE_MODE_INTEGRATION_RESTART,
    STORAGE_SERVICE_MODE_OBJECT_CHURN, STORAGE_SERVICE_MODE_OBJECT_SERVICE,
    STORAGE_SERVICE_MODE_PERSISTENCE, STORAGE_SERVICE_MODE_UNAUTHORIZED_PROBE,
    STORAGE_SERVICE_RESULT_ERROR, STORAGE_SERVICE_RESULT_OK, STORAGE_SERVICE_RESULT_PENDING,
    STORAGE_SERVICE_RESULT_UNAUTHORIZED_DENIED,
};
pub use unrelated_workload::{UnrelatedWorkloadFixture, UNRELATED_WORKLOAD_SERVICE_ID};

pub use audit_service::AUDIT_SERVICE_ID;
pub use clean_slate_service_lifecycle::ServiceId;
pub use console_service::CONSOLE_SERVICE_ID;

/// Stable logical identity for the supervised crash-service fixture.
pub const CRASH_SERVICE_ID: ServiceId = ServiceId(0x0000_4100);
/// Stable logical identity for the M5 userspace storage service.
pub const STORAGE_SERVICE_ID: ServiceId = ServiceId(0x0000_5100);
/// Stable logical identity for an unrelated userspace process used by M5 denial tests.
pub const STORAGE_UNAUTHORIZED_SERVICE_ID: ServiceId = ServiceId(0x0000_5101);
/// Stable logical identity for the M7 userspace network service.
pub const NETWORK_SERVICE_ID: ServiceId = ServiceId(0x0000_5200);
/// Unrelated process used by M7 denial tests.
pub const NETWORK_UNAUTHORIZED_SERVICE_ID: ServiceId = ServiceId(0x0000_5201);
/// Stable logical identity for the interactive serial-console shell (#218 S5).
pub const SYSTEM_SHELL_SERVICE_ID: ServiceId = ServiceId(0x0000_5400);
/// The #118 compositor; its graphics port is `graphics(0x5300, instance generation)`.
pub const COMPOSITOR_SERVICE_ID: ServiceId = ServiceId(0x0000_5300);
/// The #118 desktop shell (panel and background).
pub const DESKTOP_SHELL_SERVICE_ID: ServiceId = ServiceId(0x0000_5301);
/// The #117 playground app.
pub const PLAYGROUND_SERVICE_ID: ServiceId = ServiceId(0x0000_5302);
/// The #311 terminal window: the console session's front end.
pub const TERMINAL_SERVICE_ID: ServiceId = ServiceId(0x0000_5303);
/// The #311 terminal's shell: BusyBox `ash` in the console session.
pub const TERMINAL_SHELL_SERVICE_ID: ServiceId = ServiceId(0x0000_5401);
/// The #380 task monitor, launched from the rail.
pub const MONITOR_SERVICE_ID: ServiceId = ServiceId(0x0000_5304);
/// The #415 Documents app, launched from the rail.
pub const DOCUMENTS_SERVICE_ID: ServiceId = ServiceId(0x0000_5305);
/// The #458 file picker: the system's window that hands an app one file the user picked.
pub const FILE_PICKER_SERVICE_ID: ServiceId = ServiceId(0x0000_5306);
/// The #473 Settings app, launched from the rail.
pub const SETTINGS_SERVICE_ID: ServiceId = ServiceId(0x0000_5307);
/// #473: the Settings image at boot, putting the saved layout and display size in force.
pub const SETTINGS_APPLY_SERVICE_ID: ServiceId = ServiceId(0x0000_5308);
/// #480/#481: the hostile fixture's window (`clean_slate_hostile`). The launcher does not list
/// it, and init starts it only when the serial shell's live instance asks by name
/// (`manifest::UNLISTED_STARTER`), as `test-system-isolation` does; any other launcher client
/// is refused.
pub const HOSTILE_SERVICE_ID: ServiceId = ServiceId(0x0000_5309);
