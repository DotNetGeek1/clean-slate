//! The playground app row and its heap budget.

use super::spec::{Grant, Liveness, ServiceImage, ServiceSpec, Start, DESKTOP_RESTART};
use crate::{
    COMPOSITOR_SERVICE_ID, CONSOLE_SERVICE_ID, DESKTOP_SHELL_SERVICE_ID, PLAYGROUND_SERVICE_ID,
};

pub const PLAYGROUND_MEMORY_PAGES: u64 = 32;

/// The playground app. It depends on the shell so the panel is mapped before the app's first
/// window takes focus, and on the console service for its console stream. Ready is that window
/// mapped.
pub const PLAYGROUND_SERVICE_SPEC: ServiceSpec = ServiceSpec {
    id: PLAYGROUND_SERVICE_ID,
    image: ServiceImage::Playground,
    mode: 0,
    grants: &[Grant::Console, Grant::GraphicsAppRole, Grant::ConsoleClient],
    restart: DESKTOP_RESTART,
    depends_on: &[
        COMPOSITOR_SERVICE_ID,
        DESKTOP_SHELL_SERVICE_ID,
        CONSOLE_SERVICE_ID,
    ],
    slot_allowance: None,
    memory_pages: PLAYGROUND_MEMORY_PAGES,
    launch_name: Some("playground"),
    start: Start::AtBoot,
    liveness: Liveness::Off,
};
