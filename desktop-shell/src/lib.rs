//! M10 desktop shell (#116/#118/#237): the persistent left rail of apps and the background
//! (wallpaper and workspace heading) as an ordinary CPL3 compositor client.
//!
//! The shell holds one `Graphics{GFX_CONNECT|GFX_SHELL}` capability. `GFX_SHELL` is what lets the
//! compositor grant its two surfaces the `Background` and `ShellPanel` roles; everything else
//! (placement, layering above or below windows, the cursor, window chrome) is window-manager
//! policy in the compositor. There is no dock surface, no framebuffer, display or input
//! authority, and no redraw that time alone causes.
//!
//! - [`apps`]: the rail's apps, from init's launcher and the compositor's window list (#237),
//!   then the installed apps (#448).
//! - [`installed`]: which installed apps the rail may show, from a names-only listing of the
//!   apps folder (#448).
//! - [`reference`]: reference renders of the rail with zero, one and several installed apps.
//! - [`session`]: the sans-IO protocol client (setup, rail input, double-buffered rail commits).
//! - [`host`]: the runtime's compositor client as the session's host.
//! - [`diag`]: the serial diagnostic lines the CPL3 binary prints through the console.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod apps;
pub mod diag;
pub mod host;
pub mod installed;
pub mod reference;
pub mod session;

pub use session::{BufferSlot, ExitReason, Host, HostError, Outcome, SessionStats, ShellSession};
