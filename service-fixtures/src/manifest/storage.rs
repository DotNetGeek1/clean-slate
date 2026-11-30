//! The storage service row.

use super::spec::{Grant, Liveness, ServiceImage, ServiceSpec, Start, SYSTEM_RESTART};
use crate::{STORAGE_SERVICE_ID, STORAGE_SERVICE_MODE_OBJECT_SERVICE};

pub const STORAGE_SERVICE_SPEC: ServiceSpec = ServiceSpec {
    id: STORAGE_SERVICE_ID,
    image: ServiceImage::Storage,
    mode: STORAGE_SERVICE_MODE_OBJECT_SERVICE,
    grants: &[Grant::BlockDevice, Grant::ObjectServiceRole],
    restart: SYSTEM_RESTART,
    depends_on: &[],
    slot_allowance: None,
    memory_pages: 0,
    launch_name: None,
    start: Start::AtBoot,
    liveness: Liveness::Off,
};
