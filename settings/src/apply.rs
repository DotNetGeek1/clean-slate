//! Putting the saved choices in force at boot, before anyone opens Settings (#473).
//!
//! The `settings-apply` row runs this image at boot with `Grant::SettingsReader` (read only, on
//! the Settings row's state directory) and `Grant::GraphicsSettings`, and no window. It reads
//! the record, and when there is one sends the keyboard layout and the display size to the
//! compositor, then a `ListDisplayModes` whose answer arrives after the compositor handled
//! both: the end of the exchange. Sans IO, like the window's session:
//!
//! ```text
//! start               -> Hello{TEXT_INPUT, OUTPUT_EVENTS}
//! Welcome             -> SetKeyboardLayout, SetDisplayMode (when the size differs),
//!                        ListDisplayModes
//! Error               -> noted against the request it names
//! last offered entry  -> done: [SET ] boot ... result=applied|refused
//! ```
//!
//! The text size needs nothing at boot: only the Settings window draws with it.
//!
//! The exchange is bounded: a compositor that never answers ends it after
//! [`BOOT_APPLY_TIMEOUT_NS`] with `timed-out` ([`BootApply::expire`]), and the boot instance
//! reports ready either way, so the boot still settles.

use core::fmt::Write;

use clean_slate_graphics::protocol::{
    Event, ProtocolError, ProtocolVersion, Request, OP_SET_DISPLAY_MODE, OP_SET_KEYBOARD_LAYOUT,
    PROTOCOL_MAJOR, PROTOCOL_MINOR,
};

use crate::app::Summary;
use crate::record::Settings;
use crate::report::Line;
use crate::session::{HostError, FEATURES};
use crate::store::Source;

/// How long the boot instance waits for the compositor's answers before it gives up.
pub const BOOT_APPLY_TIMEOUT_NS: u64 = 5_000_000_000;

const _: () = assert!(BOOT_APPLY_TIMEOUT_NS >= 1_000_000_000);

/// The compositor connection, for sending only: the boot instance maps no buffers.
pub trait Sender {
    fn send(&mut self, request: &Request) -> Result<(), HostError>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Hello,
    Sent,
    Done,
}

/// How the exchange ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Applied {
    /// Every request was accepted.
    Applied,
    /// The compositor refused one (the line names which).
    Refused,
    /// The connection failed before the end.
    Failed,
    /// No answer came within [`BOOT_APPLY_TIMEOUT_NS`].
    TimedOut,
}

impl Applied {
    pub const fn word(self) -> &'static str {
        match self {
            Self::Applied => "applied",
            Self::Refused => "refused",
            Self::Failed => "failed",
            Self::TimedOut => "timed-out",
        }
    }
}

pub struct BootApply {
    settings: Settings,
    phase: Phase,
    layout_error: Option<ProtocolError>,
    mode_error: Option<ProtocolError>,
}

impl BootApply {
    pub const fn new(settings: Settings) -> Self {
        Self {
            settings,
            phase: Phase::Hello,
            layout_error: None,
            mode_error: None,
        }
    }

    /// Whether there is anything to apply: a record was read.
    pub const fn needed(source: Source) -> bool {
        matches!(source, Source::Restored | Source::Damaged)
    }

    pub fn start(&mut self, host: &mut dyn Sender) -> Option<Applied> {
        let hello = Request::Hello {
            version: ProtocolVersion {
                major: PROTOCOL_MAJOR,
                minor: PROTOCOL_MINOR,
            },
            features: FEATURES,
        };
        self.send(host, &hello)
    }

    /// Handles one event; `Some` once the exchange is over.
    pub fn handle(&mut self, event: &Event, host: &mut dyn Sender) -> Option<Applied> {
        match (self.phase, *event) {
            (Phase::Done, _) => None,
            (Phase::Hello, Event::Welcome { output, .. }) => {
                self.phase = Phase::Sent;
                let layout = Request::SetKeyboardLayout {
                    layout: self.settings.layout,
                };
                if let Some(done) = self.send(host, &layout) {
                    return Some(done);
                }
                if let Some(size) = self.settings.display {
                    if (size.width, size.height) != (output.mode.width_px, output.mode.height_px) {
                        let mode = Request::SetDisplayMode {
                            width: size.width,
                            height: size.height,
                        };
                        if let Some(done) = self.send(host, &mode) {
                            return Some(done);
                        }
                    }
                }
                self.send(host, &Request::ListDisplayModes)
            }
            (Phase::Hello, Event::Error { .. }) => self.finish(Applied::Failed),
            (
                Phase::Sent,
                Event::Error {
                    request_opcode,
                    code,
                    ..
                },
            ) => {
                match request_opcode {
                    OP_SET_KEYBOARD_LAYOUT => self.layout_error = Some(code),
                    OP_SET_DISPLAY_MODE => self.mode_error = Some(code),
                    // The fence itself was refused: nothing more will come.
                    _ => {
                        return self.finish(if self.refused() {
                            Applied::Refused
                        } else {
                            Applied::Applied
                        })
                    }
                }
                None
            }
            (Phase::Sent, Event::DisplayModeOffered { index, count, .. }) if index + 1 == count => {
                self.finish(if self.refused() {
                    Applied::Refused
                } else {
                    Applied::Applied
                })
            }
            _ => None,
        }
    }

    /// The wait ran out before the exchange ended: `Some(TimedOut)`, or `None` when it had
    /// already ended.
    pub fn expire(&mut self) -> Option<Applied> {
        if self.phase == Phase::Done {
            return None;
        }
        self.finish(Applied::TimedOut)
    }

    fn refused(&self) -> bool {
        self.layout_error.is_some() || self.mode_error.is_some()
    }

    fn finish(&mut self, applied: Applied) -> Option<Applied> {
        self.phase = Phase::Done;
        Some(applied)
    }

    fn send(&mut self, host: &mut dyn Sender, request: &Request) -> Option<Applied> {
        match host.send(request) {
            Ok(()) => None,
            Err(_) => self.finish(Applied::Failed),
        }
    }

    /// `[SET ] boot kb=de mode=1024x768 text=large refused=mode`: what was put in force.
    pub fn line(&self, applied: Applied) -> Line {
        let mut line = Line::new();
        let _ = write!(
            line,
            "[SET ] boot {} {}",
            Summary(&self.settings),
            applied.word()
        );
        if self.layout_error.is_some() {
            let _ = line.write_str(" kb");
        }
        if self.mode_error.is_some() {
            let _ = line.write_str(" mode");
        }
        let _ = line.write_str("\n");
        line
    }
}

/// `[SET ] boot src=none`: no record, so nothing was sent.
pub fn nothing_line(source: Source) -> Line {
    let mut line = Line::new();
    let _ = writeln!(line, "[SET ] boot src={}", source.word());
    line
}
