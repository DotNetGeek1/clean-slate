//! The app's console lines the lanes read, beyond the ones [`crate::app::App`] logs as it
//! acts (`open`, `read-only`, `saved`, `created`, `renamed`, `deleted`, `error`, `stop`).
//! Every line fits one 64-byte console message.

use core::fmt::Write;

use crate::text::Text;

pub type Line = Text<64>;

/// `[DOC ] ready files=3`: the window is shown, with the folder's file count.
pub fn ready_line(files: usize) -> Line {
    let mut out = Line::new();
    let _ = writeln!(out, "[DOC ] ready files={files}");
    out
}
