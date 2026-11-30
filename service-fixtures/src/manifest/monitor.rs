//! The task monitor row (#380).

use super::spec::{Grant, Liveness, RestartSpec, ServiceImage, ServiceSpec, Start};
use crate::{COMPOSITOR_SERVICE_ID, DESKTOP_SHELL_SERVICE_ID, MONITOR_SERVICE_ID};

/// The task monitor (#380): every process's CPU share and memory from the resource snapshot,
/// and each app's network use from the network service's counters; a row's Access view shows
/// what the privacy ledger says its app touched (#411), through `Grant::LedgerReader`. It is
/// on the rail but not started at boot: a rail click asks init for it, and closing it ends it
/// until the next click. It holds the observer right and the network counters' right, and the network client
/// those need, whose policy lets it reach nothing.
pub const MONITOR_SERVICE_SPEC: ServiceSpec = ServiceSpec {
    id: MONITOR_SERVICE_ID,
    image: ServiceImage::Monitor,
    mode: 0,
    grants: &[
        Grant::Console,
        Grant::GraphicsAppRole,
        Grant::NativeNetworkClient,
        Grant::NetworkStats,
        Grant::SystemObserver,
        Grant::LedgerReader,
    ],
    restart: RestartSpec::Never,
    depends_on: &[COMPOSITOR_SERVICE_ID, DESKTOP_SHELL_SERVICE_ID],
    slot_allowance: None,
    memory_pages: 0,
    launch_name: Some("monitor"),
    start: Start::OnRequest,
    liveness: Liveness::Off,
};
