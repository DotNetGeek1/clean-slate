//! Native Settings app (#473): a compositor toplevel with three pages, the keyboard layout,
//! the display mode and the text size. A choice applies at once and is kept in the app's own
//! state directory (#464); the `settings-apply` row puts the kept layout and display size in
//! force at boot, before the window is ever opened.
//!
//! Everything but the syscalls is here and host-testable:
//!
//! - [`record`]: the kept choices and their text file, decoded from untrusted bytes.
//! - [`store`]: the state directory (read-write for the window, read-only at boot), loading
//!   and saving the record.
//! - [`app`]: the pages, the choices, and what each sends to the compositor.
//! - [`render`]: the window's layout and painting, at the chosen text size.
//! - [`session`]: the window's compositor protocol client, sans IO.
//! - [`apply`]: the boot instance's exchange with the compositor, sans IO.
//! - [`reference`]: the reference states and their probes.
//! - [`host`]: the runtime compositor client as the session's host.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod app;
pub mod apply;
pub mod host;
pub mod record;
pub mod reference;
pub mod render;
pub mod report;
pub mod session;
pub mod store;
pub mod text;

pub use app::App;
pub use session::{ExitReason, Host, Outcome, Session, WINDOW_TITLE};

#[cfg(test)]
mod tests;
