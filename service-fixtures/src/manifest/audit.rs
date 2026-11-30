//! The audit service row (#219).

use super::spec::{Grant, Liveness, ServiceImage, ServiceSpec, Start, SYSTEM_RESTART};
use crate::{AUDIT_SERVICE_ID, STORAGE_SERVICE_ID};

/// The capability audit log's reader (#219 stages B and D). It is a holder of its own, apart
/// from the storage service, so either can be revoked alone. It persists the log in its audit
/// store, which the storage service serves, so it depends on the storage row and starts at boot
/// once that runs. Ready is its first drain, after the store has been opened and verified.
pub const AUDIT_SERVICE_SPEC: ServiceSpec = ServiceSpec {
    id: AUDIT_SERVICE_ID,
    image: ServiceImage::Audit,
    mode: 0,
    grants: &[
        Grant::AuditReader,
        Grant::Console,
        Grant::AuditStore,
        Grant::LedgerService,
    ],
    restart: SYSTEM_RESTART,
    depends_on: &[STORAGE_SERVICE_ID],
    slot_allowance: None,
    memory_pages: 0,
    launch_name: None,
    start: Start::AtBoot,
    liveness: Liveness::Off,
};
