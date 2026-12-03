//! The console lines the lanes read, beyond the ones [`crate::app::App`] logs as it acts
//! (`kb=`, `mode=`, `text=`, `saved`, refusals). Every line fits one 64-byte console message.

use core::fmt::Write;

use crate::app::Summary;
use crate::record::Settings;
use crate::store::Source;
use crate::text::Text;

pub type Line = Text<64>;

/// `[SET ] state kb=de mode=- text=standard src=restored`: what the app started with.
pub fn state_line(settings: &Settings, source: Source) -> Line {
    let mut out = Line::new();
    let _ = writeln!(
        out,
        "[SET ] state {} src={}",
        Summary(settings),
        source.word()
    );
    out
}

/// `[SET ] ready page=keyboard`: the window is shown.
pub fn ready_line(page: &str) -> Line {
    let mut out = Line::new();
    let _ = writeln!(out, "[SET ] ready page={page}");
    out
}
