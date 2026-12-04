//! The Settings app's rows (#473): the window on the rail, and the same image at boot putting
//! the saved keyboard layout and display size in force.

use super::spec::{Grant, Liveness, RestartSpec, ServiceImage, ServiceSpec, Start};
use crate::{
    COMPOSITOR_SERVICE_ID, DESKTOP_SHELL_SERVICE_ID, SETTINGS_APPLY_SERVICE_ID,
    SETTINGS_SERVICE_ID, STORAGE_SERVICE_ID,
};

/// The window's heap: the session and the app's console lines, a few KiB.
pub const SETTINGS_MEMORY_PAGES: u64 = 32;
/// The boot instance allocates nothing it keeps: one heap chunk
/// (`clean_slate_runtime::heap::CHUNK_PAGES`).
pub const SETTINGS_APPLY_MEMORY_PAGES: u64 = 16;

/// The Settings row's own state directory (#464), where it keeps its record:
/// `Grant::SettingsReader` names this directory and no other.
pub const SETTINGS_STATE_DIRECTORY_ID: u64 =
    clean_slate_native_abi::directory::app_state_directory_id(SETTINGS_SERVICE_ID.0);

/// The Settings app (#473): the keyboard layout, the display mode and the text size. It is on
/// the rail but not started at boot. It holds the graphics app role with `GFX_SETTINGS`, which
/// lets it set the layout and the display mode and nothing else, its console, and its own state
/// directory, where it keeps its choices; no network, no home and no Documents.
pub const SETTINGS_SERVICE_SPEC: ServiceSpec = ServiceSpec {
    id: SETTINGS_SERVICE_ID,
    image: ServiceImage::Settings,
    mode: 0,
    grants: &[
        Grant::Console,
        Grant::GraphicsAppRole,
        Grant::GraphicsSettings,
        Grant::AppState,
    ],
    restart: RestartSpec::Never,
    depends_on: &[
        COMPOSITOR_SERVICE_ID,
        DESKTOP_SHELL_SERVICE_ID,
        STORAGE_SERVICE_ID,
    ],
    slot_allowance: None,
    memory_pages: SETTINGS_MEMORY_PAGES,
    launch_name: Some("settings"),
    start: Start::OnRequest,
    liveness: Liveness::Off,
};

/// #473: the Settings image at boot. It reads the Settings row's record through
/// `Grant::SettingsReader` (`READ | DIRECTORY` on that one directory, never `WRITE`) and sends
/// the layout and display size with the same graphics rights as the window, drawing nothing.
/// #568: a one-shot row (`Start::AtBootOnce`): it reports ready and exits, so after boot it
/// holds no process slot and no `GFX_SETTINGS`. It depends on storage, so a storage service
/// that never comes up leaves this row down and the desktop running with the compositor's
/// defaults. Not on the launcher.
pub const SETTINGS_APPLY_SERVICE_SPEC: ServiceSpec = ServiceSpec {
    id: SETTINGS_APPLY_SERVICE_ID,
    image: ServiceImage::Settings,
    mode: 0,
    grants: &[
        Grant::Console,
        Grant::GraphicsAppRole,
        Grant::GraphicsSettings,
        Grant::SettingsReader,
    ],
    restart: RestartSpec::Never,
    depends_on: &[COMPOSITOR_SERVICE_ID, STORAGE_SERVICE_ID],
    slot_allowance: None,
    memory_pages: SETTINGS_APPLY_MEMORY_PAGES,
    launch_name: None,
    start: Start::AtBootOnce,
    liveness: Liveness::Off,
};
