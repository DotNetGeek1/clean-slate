//! The console service row (#310).

use super::spec::{
    Grant, Liveness, ServiceImage, ServiceSpec, Start, NANOS_PER_SECOND, SYSTEM_RESTART,
};
use crate::CONSOLE_SERVICE_ID;

/// #376: the console service's liveness period. It reports every second from its loop; ten
/// seconds leaves room for a slow emulated machine under load, where a false alarm would
/// restart the service every lane writes through.
pub const CONSOLE_LIVENESS_PERIOD_NS: u64 = 10 * NANOS_PER_SECOND;

/// The console service (#310): it owns native console streams and writes them, framed per
/// writer, to the serial line. It depends on nothing and starts at boot. Ready is its port
/// bound to its work set, before it serves anything. It reports health from its loop (#376).
pub const CONSOLE_SERVICE_SPEC: ServiceSpec = ServiceSpec {
    id: CONSOLE_SERVICE_ID,
    image: ServiceImage::Console,
    mode: 0,
    grants: &[Grant::ConsoleService, Grant::Console],
    restart: SYSTEM_RESTART,
    depends_on: &[],
    slot_allowance: None,
    memory_pages: 0,
    launch_name: None,
    start: Start::AtBoot,
    liveness: Liveness::Period {
        period_ns: CONSOLE_LIVENESS_PERIOD_NS,
    },
};
