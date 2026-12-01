//! The Documents app row (#415) and its heap budget.

use super::spec::{Grant, Liveness, RestartSpec, ServiceImage, ServiceSpec, Start};
use crate::{
    COMPOSITOR_SERVICE_ID, DESKTOP_SHELL_SERVICE_ID, DOCUMENTS_SERVICE_ID, STORAGE_SERVICE_ID,
};

/// The Documents app (#415): the editor's arena for a 1 MiB document (~1.52 MiB with the
/// #471 wrap cache), the file being opened (up to 1 MiB) and, for text that is not UTF-8, its
/// lossy copy (up to 1 MiB, plus the 0.5 MiB it held while its last growth copied) while the
/// read buffer is still held: about 4.02 MiB, plus a chunk, with room to spare.
pub const DOCUMENTS_MEMORY_PAGES: u64 = 1152;

/// The Documents app (#415): the files in the home directory's Documents folder (#414), in
/// the text editor (#413). It is on the rail but not started at boot, like the task monitor.
/// Its storage authority is the Documents folder, never the rest of home, and (#464) its own
/// state directory, where it keeps the name of the last open document; it holds no network
/// grant.
pub const DOCUMENTS_SERVICE_SPEC: ServiceSpec = ServiceSpec {
    id: DOCUMENTS_SERVICE_ID,
    image: ServiceImage::Documents,
    mode: 0,
    grants: &[
        Grant::Console,
        Grant::GraphicsAppRole,
        Grant::DocumentsDirectory,
        Grant::AppState,
    ],
    restart: RestartSpec::Never,
    depends_on: &[
        COMPOSITOR_SERVICE_ID,
        DESKTOP_SHELL_SERVICE_ID,
        STORAGE_SERVICE_ID,
    ],
    slot_allowance: None,
    memory_pages: DOCUMENTS_MEMORY_PAGES,
    launch_name: Some("documents"),
    start: Start::OnRequest,
    liveness: Liveness::Off,
};
