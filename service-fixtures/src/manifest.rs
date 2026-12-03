//! #218 shared service manifest: which services exist, what image and bootstrap mode each runs,
//! which kernel authority it receives at launch, and how init should start and restart it.
//!
//! Data only. The kernel reads `image`, `mode` and `grants` when it starts a row; userspace init
//! reads row order, `restart` and `depends_on`. A self-test that needs different rows installs its
//! own scenario manifest in place of [`SYSTEM_MANIFEST`]; it never adds launch code of its own.
//!
//! Each row's owner has its own module (#444): the system services (`storage`, `network`,
//! `console`, `audit`), the serial shell (`system_shell`), the BusyBox rows (`busybox`), and
//! the desktop rows (`compositor`, `desktop_shell`, `playground`, `terminal`, `monitor`,
//! `documents`), the file picker (`file_picker`, #458) and the hostile fixture's window
//! (`hostile`, #480). The row types are in `spec`; the
//! manifests, their queries and their validation are in `table`. Adding an app is its own module plus a line in each table that
//! runs it. Everything is re-exported here, so callers name `manifest::X` as before.

mod audit;
// #441: the BusyBox rows exist only with the `linux-personality` feature.
#[cfg(feature = "linux-personality")]
mod busybox;
mod compositor;
mod console;
mod desktop_shell;
mod documents;
mod file_picker;
mod hostile;
mod monitor;
mod network;
mod playground;
mod settings;
mod spec;
mod storage;
mod system_shell;
mod table;
mod terminal;

pub use audit::*;
#[cfg(feature = "linux-personality")]
pub use busybox::*;
pub use compositor::*;
pub use console::*;
pub use desktop_shell::*;
pub use documents::*;
pub use file_picker::*;
pub use hostile::*;
pub use monitor::*;
pub use network::*;
pub use playground::*;
pub use settings::*;
pub use spec::*;
pub use storage::*;
pub use system_shell::*;
pub use table::*;
pub use terminal::*;

#[cfg(test)]
mod tests;
