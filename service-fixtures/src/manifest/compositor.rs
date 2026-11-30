//! The compositor row and its slot allowance.

use super::spec::{Grant, Liveness, ServiceImage, ServiceSpec, Start, DESKTOP_RESTART};
use crate::COMPOSITOR_SERVICE_ID;
use clean_slate_graphics::limits::MAX_REGISTERED_BUFFERS;

/// The compositor owns the graphics port, output 0 and seat 0. It depends on nothing, so the
/// screen comes up alongside storage. Ready is its first presented frame.
pub const COMPOSITOR_SERVICE_SPEC: ServiceSpec = ServiceSpec {
    id: COMPOSITOR_SERVICE_ID,
    image: ServiceImage::Compositor,
    mode: 0,
    grants: &[
        Grant::Console,
        Grant::GraphicsPort,
        Grant::DisplayPresenter,
        Grant::InputSeat,
    ],
    restart: DESKTOP_RESTART,
    depends_on: &[],
    slot_allowance: Some(COMPOSITOR_SLOT_ALLOWANCE),
    memory_pages: 0,
    launch_name: None,
    start: Start::AtBoot,
    liveness: Liveness::Off,
};

/// The compositor's launch grants, one capability record each.
const COMPOSITOR_LAUNCH_RECORDS: usize = 4;

/// Shared-buffer records the port may install for the compositor beyond the registered limit:
/// registrations a client sends while the compositor is at `MAX_REGISTERED_BUFFERS` arrive with
/// their record before the compositor refuses them and drops it.
const COMPOSITOR_SLOT_MARGIN: usize = 4;

/// The compositor's slot allowance: its launch records, one transferred record per registered
/// client buffer (`graphics::limits::MAX_REGISTERED_BUFFERS`), and [`COMPOSITOR_SLOT_MARGIN`].
pub const COMPOSITOR_SLOT_ALLOWANCE: usize =
    COMPOSITOR_LAUNCH_RECORDS + MAX_REGISTERED_BUFFERS + COMPOSITOR_SLOT_MARGIN;

const _: () = assert!(COMPOSITOR_SERVICE_SPEC.grants.len() == COMPOSITOR_LAUNCH_RECORDS);
