//! Native Documents app (#415): a compositor toplevel that lists the files in the Documents
//! folder and opens one at a time in the `ui` text editor (#413), to edit, save, make, rename
//! and delete. Its storage authority is the Documents folder (#414), never the rest of home,
//! and its own state directory (#464), where it keeps the name of the last open document.
//!
//! Everything but the launch page is here and host-testable:
//!
//! - [`store`]: the folder as a [`Store`], over the directory capability, and its listing.
//! - [`mem`]: an in-memory [`Store`] for tests and the reference renders.
//! - [`document`]: reading a file into the editor, and when it opens read-only.
//! - [`app`]: the app's state and actions: prompts, save failures, stop-notice recovery.
//! - [`render`]: the window's layout and painting.
//! - [`session`]: the compositor protocol client, sans IO.
//! - [`reference`]: the reference states and their probes.
//! - [`host`]: the runtime compositor client as the session's host.
//! - [`run`]: the loop over the window's events and the stop notice, and the rescue save of text
//!   not saved when a stop or the loss of the window ends it.
//! - [`stop`]: how long a rescue save keeps trying while storage is busy (#823).
//! - [`state`]: the last open document, kept in the app's own state directory (#464).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod app;
pub mod document;
pub mod host;
pub mod mem;
pub mod reference;
pub mod render;
pub mod report;
pub mod run;
pub mod session;
pub mod state;
pub mod stop;
pub mod store;
pub mod text;

pub use app::App;
pub use session::{ExitReason, Host, Outcome, Session, WINDOW_TITLE};
pub use store::{DocStore, Store};

#[cfg(test)]
mod tests;
