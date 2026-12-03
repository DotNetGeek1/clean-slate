//! The desktop shell row (#118) and its heap budget.

use super::spec::{Grant, Liveness, ServiceImage, ServiceSpec, Start, DESKTOP_RESTART};
use crate::{COMPOSITOR_SERVICE_ID, DESKTOP_SHELL_SERVICE_ID};

/// Native heap budgets (#356), in pages of `memory_pages`. Each is at least one heap chunk
/// (`clean_slate_runtime::heap::CHUNK_PAGES`, 16 pages); `docs/SDK-APPLICATIONS.md` says how
/// they were picked.
///
/// The shell's window list and the playground fit in one chunk; two leave room for a second.
pub const DESKTOP_SHELL_MEMORY_PAGES: u64 = 32;

/// The panel and background. Ready is both surfaces committed. It lists and starts the
/// launchable rows through init's launcher port (#237), and its Shut down and Restart ask init
/// for a system stop with a power action (#375). It lists the installed apps by name
/// (`AppNames`, #448) and starts one on a click with syscall 30 (`NativeSpawn`), naming only the
/// console in its START. The kernel gives an installed app only grants its starter both holds and
/// names, so an app the rail starts gets the console at most: one asking for the spawn grant, a
/// network client or a console stream is refused and audited. It holds no grant that installs or
/// removes an app.
pub const DESKTOP_SHELL_SERVICE_SPEC: ServiceSpec = ServiceSpec {
    id: DESKTOP_SHELL_SERVICE_ID,
    image: ServiceImage::DesktopShell,
    mode: 0,
    grants: &[
        Grant::Console,
        Grant::GraphicsShellRole,
        Grant::LauncherClient,
        Grant::LauncherPower,
        Grant::NativeSpawn,
        Grant::AppNames,
    ],
    restart: DESKTOP_RESTART,
    depends_on: &[COMPOSITOR_SERVICE_ID],
    slot_allowance: None,
    memory_pages: DESKTOP_SHELL_MEMORY_PAGES,
    launch_name: None,
    start: Start::AtBoot,
    liveness: Liveness::Off,
};
