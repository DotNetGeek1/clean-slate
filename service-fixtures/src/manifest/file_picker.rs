//! The file picker row (#458) and its heap budget.

use super::spec::{Grant, Liveness, ServiceImage, ServiceSpec, Start, DESKTOP_RESTART};
use crate::{COMPOSITOR_SERVICE_ID, FILE_PICKER_SERVICE_ID, STORAGE_SERVICE_ID};

/// The picker's heap: the folder listing it shows and its window state fit in one chunk; two
/// leave room for a second.
pub const FILE_PICKER_MEMORY_PAGES: u64 = 32;

/// The file picker (#458): a system service with its own window that lists the user's home
/// through its own grant and, when the person picks a file or names a new one, has the kernel
/// hand the app that asked a capability on that one file (`clean_slate_native_abi::picker`).
/// It holds the home grant and nothing else besides its console line and its graphics
/// connection: no network, no spawn. #459: its window's file action ("Open in Documents")
/// hands the chosen file to an app it starts, with `Grant::OpenWith` and (#600)
/// `Grant::LauncherStartWith`, a launcher connection that may send `START_WITH` and nothing
/// that lists or plainly starts a row, so it starts nothing else. The kernel recognises it by its image
/// ([`ServiceImage::FilePicker`]), never by anything it says, and only an instance of this row
/// can be a pick session's picker. The desktop shell gains no file access.
///
/// It starts at boot so a pick never waits for a launch, and restarts like the other desktop
/// rows; a restart ends the capabilities it handed out (they are children of its home
/// capability), so apps ask again.
pub const FILE_PICKER_SERVICE_SPEC: ServiceSpec = ServiceSpec {
    id: FILE_PICKER_SERVICE_ID,
    image: ServiceImage::FilePicker,
    mode: 0,
    grants: &[
        Grant::Console,
        Grant::GraphicsAppRole,
        Grant::HomeDirectory,
        Grant::LauncherStartWith,
        Grant::OpenWith,
    ],
    restart: DESKTOP_RESTART,
    depends_on: &[COMPOSITOR_SERVICE_ID, STORAGE_SERVICE_ID],
    slot_allowance: None,
    memory_pages: FILE_PICKER_MEMORY_PAGES,
    launch_name: None,
    start: Start::AtBoot,
    liveness: Liveness::Off,
};
