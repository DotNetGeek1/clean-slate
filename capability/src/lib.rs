//! M6.1 capability model — shared handles, rights, provenance, and authorization.
//!
//! Host-testable, `no_std` contract for the kernel capability table (M6.2+) and adapters.
//! No table implementation lives in this crate.

#![cfg_attr(not(test), no_std)]

/// Privacy-ledger access records (#407).
pub mod access;
mod audit;
/// M6.7 bounded audit ring (lane-owned).
pub mod audit_log;
mod authorize;
/// M6.5 delegation/attenuation over `CapabilityTable` (lane-owned).
pub mod delegation;
mod error;
mod handle;
mod holder;
mod provenance;
mod record;
mod resource;
/// M6.6 subtree/holder/resource revocation over `CapabilityTable` (lane-owned).
pub mod revocation;
mod rights;
mod state;
mod table;

pub use access::{AccessRecord, NetAccessPhase, NetCloseBytes, NetLookup};
pub use access::{GraphicsAccessPhase, PasteDetail};
pub use audit::{
    authorize_audited, event_for, format_audit_line, AuditEvent, AuditKind, AuditOutcome,
    AuditSink, NetDestination, NetTransport, NullAuditSink, PolicyRefusal, AUDIT_EVENT_SIZE_BYTES,
    AUDIT_FLAG_FOLDED, AUDIT_FLAG_HANDLE_RANGE, AUDIT_FLAG_INSTALL, AUDIT_FLAG_INTERLEAVED,
    AUDIT_FLAG_LAUNCH, AUDIT_FLAG_REPEATS,
};
pub use audit_log::{
    BoundedAuditLog, Charge, Recorded, AUDIT_DESCENDANT_SHARE_PERCENT, AUDIT_HOLDER_BUDGET,
    AUDIT_INSTALL_BUDGET, AUDIT_INSTANCE_RESERVE_PERCENT, AUDIT_LAUNCH_BUDGET, AUDIT_LEDGER_BUDGET,
};
pub use authorize::{authorize, fork_inheritable, validate_delegation};
pub use delegation::{delegate, delegation_depth, list_holder};
pub use error::syscall_abi;
pub use error::CapabilityError;
pub use handle::{
    CapabilityHandle, Generation, HOLDER_SLOT_QUOTA, MAX_DELEGATION_DEPTH, MAX_SLOTS,
    MAX_SLOT_ALLOWANCE, MAX_SLOT_ALLOWANCES,
};
pub use holder::HolderId;
pub use provenance::Provenance;
pub use record::CapabilityRecord;
pub use resource::{
    ResourceClass, ResourceRef, LAUNCHER_PORT_ID, LEDGER_PORT_ID, SYSTEM_OBSERVE_ID,
    SYSTEM_POWER_ID,
};
pub use revocation::{
    authorize_revoke, drop_own, has_live_child, release_revoked, revoke_holder_tree,
    revoke_holder_tree_visiting, revoke_resource_tree, revoke_subtree, DropRefusal,
};
pub use rights::Rights;
pub use state::CapabilityState;
pub use table::CapabilityTable;

#[cfg(test)]
extern crate alloc;

#[cfg(test)]
mod tests;
