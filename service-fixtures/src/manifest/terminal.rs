//! The terminal rows (#311): the terminal's native shell and the terminal window, and the
//! window's heap budget.

use super::spec::{
    Grant, Liveness, ServiceImage, ServiceSpec, Start, DESKTOP_RESTART, SHELL_RESTART,
};
use super::system_shell::NATIVE_SHELL_MEMORY_PAGES;
use crate::{
    COMPOSITOR_SERVICE_ID, CONSOLE_SERVICE_ID, DESKTOP_SHELL_SERVICE_ID, PLAYGROUND_SERVICE_ID,
    STORAGE_SERVICE_ID, TERMINAL_SERVICE_ID, TERMINAL_SHELL_SERVICE_ID,
};

/// The terminal's rows: 1025 rows of 960 bytes at full scrollback (~1 MiB), plus the old
/// allocation while the last growth copies (~0.75 MiB), plus a chunk, with room to spare.
pub const TERMINAL_MEMORY_PAGES: u64 = 768;

/// The terminal's shell (#311), the native shell (#388, the default since #392): the serial
/// shell's image and authority, but its console stream belongs to the console session, so its
/// output goes to the terminal window and its input comes only from there. The terminal going
/// away ends its input, so it exits and is started again for the next terminal. It holds no
/// Linux grants: no `/tmp`, no sockets, no serial input. Its file commands (#390) work in the
/// home folder (#509), which the Linux personality projects at `/home`. Its system and network commands (#391) use the
/// native network client under the terminal shell's network policy, the launcher (`apps`,
/// `start`, and with `LauncherPower` `shutdown` and `reboot`, #375) and the resource snapshot (`ps`, `mem`).
/// `ledger` reads the privacy ledger (#411) with `Grant::LedgerReader`. `app install`, `app
/// list` and `app remove` work in the apps folder (#447) with `Grant::AppInstaller`. `open`
/// starts an app with one home file handed to it (#459) with `Grant::OpenWith`.
pub const TERMINAL_SHELL_SPEC: ServiceSpec = ServiceSpec {
    id: TERMINAL_SHELL_SERVICE_ID,
    image: ServiceImage::NativeShell,
    mode: 0,
    grants: &[
        Grant::Console,
        Grant::ConsoleSession,
        Grant::NativeSpawn,
        Grant::NativeNetworkClient,
        Grant::LauncherClient,
        Grant::LauncherPower,
        Grant::SystemObserver,
        Grant::HomeDirectory,
        Grant::LedgerReader,
        Grant::LedgerClearer,
        Grant::AppInstaller,
        Grant::OpenWith,
    ],
    restart: SHELL_RESTART,
    depends_on: &[STORAGE_SERVICE_ID, CONSOLE_SERVICE_ID],
    slot_allowance: None,
    memory_pages: NATIVE_SHELL_MEMORY_PAGES,
    launch_name: None,
    start: Start::AtBoot,
    liveness: Liveness::Off,
};

/// The terminal window (#311), the console session's front end. It starts after the
/// playground's window is mapped, so the cascade puts it second and the playground keeps the
/// first window's focus. Closing it exits it, and the restart opens a new one on a new shell.
pub const TERMINAL_SERVICE_SPEC: ServiceSpec = ServiceSpec {
    id: TERMINAL_SERVICE_ID,
    image: ServiceImage::Terminal,
    mode: 0,
    grants: &[
        Grant::Console,
        Grant::GraphicsAppRole,
        Grant::ConsoleFrontEnd,
    ],
    restart: DESKTOP_RESTART,
    depends_on: &[
        COMPOSITOR_SERVICE_ID,
        DESKTOP_SHELL_SERVICE_ID,
        CONSOLE_SERVICE_ID,
        PLAYGROUND_SERVICE_ID,
    ],
    slot_allowance: None,
    memory_pages: TERMINAL_MEMORY_PAGES,
    launch_name: Some("terminal"),
    start: Start::AtBoot,
    liveness: Liveness::Off,
};
