//! The network service row.

use super::spec::{Grant, Liveness, ServiceImage, ServiceSpec, Start, SYSTEM_RESTART};
use crate::{NETWORK_SERVICE_ID, NETWORK_SERVICE_MODE_ACCEPTANCE, STORAGE_SERVICE_ID};

/// `NETWORK_SERVICE_MODE_ACCEPTANCE` is the network image's request-serving loop. Init starts it
/// only once storage has reported ready.
pub const NETWORK_SERVICE_SPEC: ServiceSpec = ServiceSpec {
    id: NETWORK_SERVICE_ID,
    image: ServiceImage::Network,
    mode: NETWORK_SERVICE_MODE_ACCEPTANCE,
    grants: &[Grant::NetworkService],
    restart: SYSTEM_RESTART,
    depends_on: &[STORAGE_SERVICE_ID],
    slot_allowance: None,
    memory_pages: 0,
    launch_name: None,
    start: Start::AtBoot,
    liveness: Liveness::Off,
};
