//! The hostile fixture's window row (#480, #481).

use super::spec::{Grant, Liveness, RestartSpec, ServiceImage, ServiceSpec, Start};
use crate::{COMPOSITOR_SERVICE_ID, DESKTOP_SHELL_SERVICE_ID, HOSTILE_SERVICE_ID};

/// The hostile fixture's window (`clean_slate_hostile`, #480, #481): an app that behaves like
/// a compromised one with a window. It asks for a file through the picker and for the
/// clipboard, and tries what a picked file and a paste must not give it. It holds its console
/// line and its graphics connection and nothing else: no storage, no network, no launcher, no
/// spawn, no settings. It is not started at boot, and the launcher does not list it
/// ([`ServiceSpec::listed`]), so it is not on the rail. Init starts it only for the serial
/// shell's live instance ([`super::UNLISTED_STARTER`], identified by the pid the kernel stamps
/// on the request): `test-system-isolation` types `start hostile-window` there. The desktop
/// shell, the terminal's shell and any other launcher client are refused, and init logs it.
/// It has no heap.
pub const HOSTILE_SERVICE_SPEC: ServiceSpec = ServiceSpec {
    id: HOSTILE_SERVICE_ID,
    image: ServiceImage::Hostile,
    mode: 0,
    grants: &[Grant::Console, Grant::GraphicsAppRole],
    restart: RestartSpec::Never,
    depends_on: &[COMPOSITOR_SERVICE_ID, DESKTOP_SHELL_SERVICE_ID],
    slot_allowance: None,
    memory_pages: 0,
    launch_name: Some("hostile-window"),
    start: Start::OnRequest,
    liveness: Liveness::Off,
};
