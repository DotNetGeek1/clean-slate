//! Native task monitor (#380): a compositor toplevel listing every process with its CPU share,
//! memory and its app's network use, refreshed once a second while it can be seen.
//!
//! Everything but the syscalls is here and host-testable:
//!
//! - [`table`]: the rows, CPU shares between snapshots, sorting, and what changed.
//! - [`render`]: the window's layout and painting.
//! - [`session`]: the compositor protocol client, sans IO, with frame-paced refresh.
//! - [`sample`]: one refresh's reads through the runtime.
//! - [`host`]: the runtime compositor client as the session's host.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub mod host;
pub mod render;
pub mod report;
pub mod sample;
pub mod session;
pub mod table;
pub mod text;

pub use session::{ExitReason, Host, Outcome, Session, WINDOW_TITLE};
pub use table::{Column, Sort, Table};

#[cfg(test)]
mod tests;
