//! M4.3 userspace supervisor runtime and bounded service registry.
//!
//! Policy (health timeouts, dependency graphs, restart backoff) stays out of the
//! registry core where noted; Wave 2 convergence (`ConvergedSupervisor`) composes
//! health (#38), dependencies (#39), and restart policy (#40) in userspace.

#![cfg_attr(not(test), no_std)]

/// #219 stage B audit service drain.
pub mod audit_reader;
/// #219 stage D audit service store: the persisted, hash-chained log.
pub mod audit_store;
mod control;
mod convergence;
mod diagnostics;
/// #237 init's launcher port.
pub mod launcher;
/// #410 privacy ledger: per-app summaries of the hash chain's ledger records.
pub mod ledger;
/// #410 ledger port: the answers to the ledger's queries.
pub mod ledger_query;
/// #410 privacy ledger on disk, kept in step with the hash chain.
pub mod ledger_store;
mod registry;
mod restart_policy;
mod runtime;
#[cfg(feature = "userspace")]
mod syscall_lifecycle;
mod system_init;
pub mod usage;

pub use control::{FakeLifecycleControl, LifecycleControl, LifecycleControlError};
pub use convergence::{ConvergedSupervisor, ConvergedSupervisorError, ServiceConvergenceConfig};
pub use diagnostics::{
    format_failure_line, format_registered_line, format_restart_line,
    format_restart_suppressed_line, format_restarted_line, format_service_state_line,
    format_started_line,
};
pub use registry::{ServiceQueryEntry, ServiceRegistry, ServiceRegistryError};
pub use restart_policy::{
    BoundedRestart, RecoveryRuntime, RestartDecision, RestartPolicy, RestartSuppressedReason,
};
pub use runtime::{DiagnosticSink, Supervisor, SupervisorError};
#[cfg(feature = "userspace")]
pub use syscall_lifecycle::SyscallLifecycleControl;
pub use system_init::{restart_policy, SystemInit, INIT_READY_TIMEOUT_NS};

pub const DEFAULT_REGISTRY_CAPACITY: usize = 8;
