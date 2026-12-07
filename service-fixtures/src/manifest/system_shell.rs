//! The serial console's shell row, the native shell (#392), and the native shell's heap
//! budget, which the terminal's shell shares.

use super::spec::{Grant, Liveness, ServiceImage, ServiceSpec, Start, SHELL_RESTART};
use crate::{CONSOLE_SERVICE_ID, STORAGE_SERVICE_ID, SYSTEM_SHELL_SERVICE_ID};

/// The native shell (#388): its variables, history (100 lines) and one line's words fit in a
/// chunk. Its file commands (#390) hold a whole file in the heap: `cat` of a 1 MiB file
/// gathers 1 MiB of output, and `cat big > copy` gathers it for the redirection, each with
/// the old allocation while the last growth copies (~1.5 MiB at the peak), plus the shell's
/// own chunk, with room to spare.
pub const NATIVE_SHELL_MEMORY_PAGES: u64 = 768;

/// The interactive shell on the serial console (#392): the native shell, reading the serial
/// line's input through the console service as a plain console client. Its file commands work
/// in the home directory, which storage serves, so init starts it only once storage is ready;
/// it does not wait for the network. Its system and network commands use the native network
/// client under the serial shell's network policy, the launcher (`apps`, `start`) and the
/// resource snapshot (`ps`, `mem`), and it starts programs from the kernel's table (#389).
/// `ledger` reads the privacy ledger (#411) with `Grant::LedgerReader`. `app install`, `app
/// list` and `app remove` work in the apps folder (#447) with `Grant::AppInstaller`. `open`
/// starts an app with one home file handed to it (#459) with `Grant::OpenWith`.
pub const SYSTEM_SHELL_SPEC: ServiceSpec = ServiceSpec {
    id: SYSTEM_SHELL_SERVICE_ID,
    image: ServiceImage::NativeShell,
    mode: 0,
    grants: &[
        Grant::Console,
        Grant::ConsoleClient,
        Grant::NativeSpawn,
        Grant::NativeNetworkClient,
        Grant::LauncherClient,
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
