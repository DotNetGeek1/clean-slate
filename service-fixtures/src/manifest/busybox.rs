//! The BusyBox rows (#392): the serial shell and the terminal's shell as BusyBox `ash`.

use super::spec::{Grant, Liveness, ServiceImage, ServiceSpec, Start, SHELL_RESTART};
use crate::{
    CONSOLE_SERVICE_ID, STORAGE_SERVICE_ID, SYSTEM_SHELL_SERVICE_ID, TERMINAL_SHELL_SERVICE_ID,
};

/// The serial shell as BusyBox `ash` (`opt/clean-slate/shell=busybox`, `run --busybox`, #392),
/// for Linux work. Its `/tmp` is backed by storage objects, so init starts it only once storage
/// is ready; it does not wait for the network, and its network client authority follows
/// whichever network instance is live.
pub const BUSYBOX_SHELL_SPEC: ServiceSpec = ServiceSpec {
    id: SYSTEM_SHELL_SERVICE_ID,
    image: ServiceImage::LinuxShell,
    mode: 0,
    grants: &[
        Grant::Console,
        Grant::ConsoleInput,
        Grant::TmpObjects,
        Grant::NetworkClient,
        Grant::ConsoleClient,
    ],
    restart: SHELL_RESTART,
    // The console service carries the shell's output (#310).
    depends_on: &[STORAGE_SERVICE_ID, CONSOLE_SERVICE_ID],
    slot_allowance: None,
    memory_pages: 0,
    launch_name: None,
    start: Start::AtBoot,
    liveness: Liveness::Off,
};

/// The terminal's shell as BusyBox (#311; `opt/clean-slate/shell=busybox` since #392): the
/// BusyBox serial shell's image and authority, but its console streams belong to the console
/// session, so its output goes to the terminal window and its input comes only from there. The
/// terminal going away ends its input, so it exits and is started again for the next terminal.
pub const BUSYBOX_TERMINAL_SHELL_SPEC: ServiceSpec = ServiceSpec {
    id: TERMINAL_SHELL_SERVICE_ID,
    image: ServiceImage::LinuxShell,
    mode: 0,
    grants: &[
        Grant::Console,
        Grant::ConsoleInput,
        Grant::TmpObjects,
        Grant::NetworkClient,
        Grant::ConsoleSession,
    ],
    restart: SHELL_RESTART,
    depends_on: &[STORAGE_SERVICE_ID, CONSOLE_SERVICE_ID],
    slot_allowance: None,
    memory_pages: 0,
    launch_name: None,
    start: Start::AtBoot,
    liveness: Liveness::Off,
};
