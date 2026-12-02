//! The file picker (#458): a system service with its own window that hands an app one file the
//! person picks, so an app needs no storage grant to open or save a file.
//!
//! The service holds the home grant (`Grant::HomeDirectory`) and nothing else besides its
//! console line and its graphics connection. It lists home through that grant; when the
//! person picks a file (open) or names a new one (save), it asks the kernel
//! (`OBJECT_SUBOP_PICK`), which mints the requesting app a capability on that one file. The
//! picker never reads or writes the file's bytes itself. See `clean_slate_native_abi::picker`
//! for the whole path and its checks.
//!
//! - [`state`]: the state machine: listing, navigation, the name field, the outcome.
//! - [`session`]: the sans-IO protocol client: the window, and the storage calls behind
//!   [`session::Files`].
//! - [`files`]: [`session::Files`] over the runtime's storage client and the kernel's pick.
//! - [`diag`]: the console lines the binary prints.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod diag;
pub mod files;
pub mod session;
pub mod state;

pub use session::{ExitReason, Files, Host, HostError, Note, Outcome, Session};
pub use state::{Command, Picker};
