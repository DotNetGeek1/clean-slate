//! File picker routing (#458): who may ask for a picker, which client is the picker, and how
//! the answer gets back. The kernel decides the rest (`clean_slate_native_abi::picker`).
//!
//! - An app's `PickerOpen` is taken only from the client whose surface has keyboard focus, and
//!   only when no pick is in progress (one picker window at a time). Anything else is answered
//!   at once with `PickerResult { Unavailable }` or `{ Busy }`.
//! - The compositor never chooses the picker: it asks the kernel to open the session
//!   (`PORT_OP_PICK_BEGIN`), which finds the live instance of the picker's manifest row and
//!   answers with its pid. The client with that pid gets `PickerBegin`.
//! - Only that client's `PickerDone` ends the pick; it goes to the app as `PickerResult`. If
//!   the app leaves first the picker gets `PickerCancel`; if the picker leaves first the app
//!   gets `PickerResult { Failed }`. Every end ends the kernel's session too
//!   (`PORT_OP_PICK_END`), so a stale session never outlives its windows.
//! - The picker's window may take focus from the app that asked (it is that app's request),
//!   and its title bar is the only one drawn with [`SYSTEM_TITLE_PREFIX`].
//! - Serials (#572): an app's `PickerOpen` names a serial greater than every one it named
//!   before (`SerialMismatch` otherwise), and every `PickerResult` for it quotes it. Each pick
//!   session gets its own number, compositor-wide, in `PickerBegin` and `PickerCancel`; a
//!   `PickerDone` that does not quote the open session's number is refused (`SerialMismatch`)
//!   and ends nothing, so a late answer from an ended session is never taken for a new one.

use clean_slate_graphics::geometry::Rect;
use clean_slate_graphics::ids::Serial;
use clean_slate_graphics::limits::MAX_TITLE_BYTES;
use clean_slate_graphics::protocol::clipboard;
use clean_slate_graphics::protocol::picker::{PickMode, PickOutcome};
use clean_slate_graphics::protocol::{Event, Features, ProtocolError};
use clean_slate_graphics::window::WindowTitle;
use clean_slate_native_abi::ConnectionId;

use super::{Compositor, Io};
use crate::wm::WindowPolicy;

/// What the title bar of the picker's window starts with. Any other window's title that starts
/// with it (ignoring ASCII case) is drawn without it, so the prefix marks the system's picker.
pub const SYSTEM_TITLE_PREFIX: &str = "System: ";

/// The pick in progress: who asked and which client the kernel named as the picker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PickSession {
    pub requester: ConnectionId,
    pub requester_pid: u64,
    pub picker: ConnectionId,
    pub mode: PickMode,
    /// The serial the requester named; its `PickerResult` quotes it.
    pub request: Serial,
    /// The session's own number: `PickerBegin`, `PickerDone` and `PickerCancel` quote it.
    pub session: Serial,
}

/// A pick for the adapter's console line, drained like the clipboard's pastes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PickerLog {
    /// The kernel opened a session: `requester` asked, `picker` serves it.
    Began {
        requester: u64,
        picker: u64,
        mode: PickMode,
    },
    /// The request was answered at once without a picker.
    Refused {
        requester: u64,
        outcome: PickOutcome,
    },
    /// The pick ended.
    Ended {
        requester: u64,
        outcome: PickOutcome,
    },
    /// #572: a `PickerOpen` whose serial was not greater than the client's last, refused
    /// (`SerialMismatch`); it started nothing.
    SerialRefused { requester: u64 },
    /// #572: the session's picker answered for another session than the open one (one that
    /// ended, as when its app left during a hand-over), refused (`SerialMismatch`); it ended
    /// nothing and granted nothing.
    StaleDone { picker: u64 },
}

/// Lines kept until the adapter drains them; older ones are dropped first.
const LOG_DEPTH: usize = 4;

/// The compositor's picker state.
#[derive(Clone, Copy, Debug)]
pub struct Picker {
    session: Option<PickSession>,
    log: [Option<PickerLog>; LOG_DEPTH],
    /// The last session's number; 0 before the first.
    last_session: u32,
}

impl Default for Picker {
    fn default() -> Self {
        Self::new()
    }
}

impl Picker {
    pub const fn new() -> Self {
        Self {
            session: None,
            log: [None; LOG_DEPTH],
            last_session: 0,
        }
    }

    pub const fn session(&self) -> Option<PickSession> {
        self.session
    }

    /// A number for a new session, never 0 and never the open session's (it wraps past
    /// `u32::MAX` to 1; sessions are one at a time, so only an ended one can share it, and
    /// only after four billion more).
    fn next_session(&mut self) -> Serial {
        self.last_session = self.last_session.checked_add(1).unwrap_or(1);
        Serial(self.last_session)
    }

    /// Whether `connection` is the client serving the pick in progress.
    pub fn is_picker(&self, connection: ConnectionId) -> bool {
        self.session.is_some_and(|s| s.picker == connection)
    }

    fn note(&mut self, line: PickerLog) {
        if let Some(free) = self.log.iter_mut().find(|slot| slot.is_none()) {
            *free = Some(line);
            return;
        }
        self.log.rotate_left(1);
        self.log[LOG_DEPTH - 1] = Some(line);
    }

    /// Hands every line since the last call to `sink`, oldest first.
    pub fn drain(&mut self, sink: &mut dyn FnMut(&PickerLog)) {
        for line in self.log.iter_mut() {
            if let Some(line) = line.take() {
                sink(&line);
            }
        }
    }
}

/// The title the compositor draws for a window: the picker's gets [`SYSTEM_TITLE_PREFIX`];
/// any other window loses a leading copy of it.
pub fn drawn_title(title: WindowTitle, is_picker: bool) -> WindowTitle {
    let text = title.as_str();
    if is_picker {
        let mut bytes = [0u8; MAX_TITLE_BYTES];
        let prefix = SYSTEM_TITLE_PREFIX.as_bytes();
        bytes[..prefix.len()].copy_from_slice(prefix);
        let mut len = prefix.len();
        for c in text.chars() {
            let mut utf8 = [0u8; 4];
            let encoded = c.encode_utf8(&mut utf8).as_bytes();
            if len + encoded.len() > MAX_TITLE_BYTES {
                break;
            }
            bytes[len..len + encoded.len()].copy_from_slice(encoded);
            len += encoded.len();
        }
        return WindowTitle::from_str_truncating(core::str::from_utf8(&bytes[..len]).unwrap_or(""));
    }
    let mut rest = text;
    let mut stripped = false;
    while let Some(after) = without_system_prefix(rest) {
        rest = after;
        stripped = true;
    }
    if !stripped {
        title
    } else {
        WindowTitle::from_str_truncating(rest)
    }
}

/// `text` after a leading look-alike of [`SYSTEM_TITLE_PREFIX`], if it has one: `system` in
/// any ASCII case, then a colon (`:` or the fullwidth `：`), with any spaces and invisible
/// characters (bidi marks, zero-width spaces) before, inside and after it. Homoglyphs from
/// other scripts (a Cyrillic `Ѕ`) are not caught; the frame's system mark is what they lack.
fn without_system_prefix(text: &str) -> Option<&str> {
    let hidden = |c: char| c.is_whitespace() || clipboard::is_hidden_in_a_line(c);
    let rest = text.trim_start_matches(hidden);
    let word = rest.get(..6)?;
    if !word.eq_ignore_ascii_case("system") {
        return None;
    }
    let rest = rest[6..].trim_start_matches(hidden);
    let rest = rest
        .strip_prefix(':')
        .or_else(|| rest.strip_prefix('\u{FF1A}'))?;
    Some(rest.trim_start_matches(hidden))
}

/// Height of the system mark: the stripe across the top of the picker's title bar.
pub const SYSTEM_MARK_HEIGHT: u32 = 3;

/// The compositor-drawn mark of the system's picker (#458): a magenta stripe across the top of
/// its title bar. The title bar is outside every client's content, so no client can draw it,
/// and the compositor draws it only on the window of the client the kernel named as the
/// picker for the open pick.
pub fn paint_system_mark(canvas: &mut clean_slate_raster::Canvas<'_>, title_bar: Rect) {
    let stripe = Rect {
        height: SYSTEM_MARK_HEIGHT.min(title_bar.height),
        ..title_bar
    };
    clean_slate_ui::paint::fill(
        canvas,
        stripe,
        clean_slate_ui::CLEAN_SLATE_DARK.palette.accent_magenta,
    );
}

impl<P: WindowPolicy> Compositor<P> {
    /// The picker state: the pick in progress and the log.
    pub fn picker(&self) -> &Picker {
        &self.picker
    }

    /// Hands every picker line since the last call to `sink`.
    pub fn drain_picks(&mut self, sink: &mut dyn FnMut(&PickerLog)) {
        self.picker.drain(sink);
    }

    fn wants_picker(&self, slot: usize) -> bool {
        self.clients[slot]
            .features()
            .contains(Features(Features::FILE_PICKER))
    }

    /// `PickerOpen` `serial` from the client in `slot`: refused unless `serial` is greater than
    /// every one the client named before; every answer quotes it.
    pub(super) fn picker_open(
        &mut self,
        slot: usize,
        serial: Serial,
        mode: PickMode,
        io: &mut Io<'_>,
    ) -> Result<(), ProtocolError> {
        if !self.wants_picker(slot) {
            return Err(ProtocolError::UnsupportedFeature);
        }
        let identity = self.clients[slot]
            .identity
            .ok_or(ProtocolError::InvalidObject)?;
        if serial.0 <= self.clients[slot].pick_serial {
            self.picker.note(PickerLog::SerialRefused {
                requester: identity.pid,
            });
            return Err(ProtocolError::SerialMismatch);
        }
        self.clients[slot].pick_serial = serial.0;
        let refuse = |this: &mut Self, outcome: PickOutcome| {
            this.post_event(identity.connection, Event::PickerResult { serial, outcome });
            this.picker.note(PickerLog::Refused {
                requester: identity.pid,
                outcome,
            });
            Ok(())
        };
        // Only the app the person is working in may ask: its surface has keyboard focus. That is
        // checked first, so an app without focus learns nothing, not even that a pick is open.
        if self
            .wm
            .focus
            .is_none_or(|focus| focus.connection != identity.connection)
        {
            return refuse(self, PickOutcome::Unavailable);
        }
        if self.picker.session.is_some() {
            return refuse(self, PickOutcome::Busy);
        }
        // The session's serial is drawn before the kernel is asked: the kernel holds the session
        // under it, and the `PickerBegin` below tells the picker the same number.
        let session = self.picker.next_session();
        let Ok(picker_pid) = io.port.begin_pick(identity.pid, mode, session) else {
            return refuse(self, PickOutcome::Unavailable);
        };
        let picker = self
            .clients
            .iter()
            .enumerate()
            .find(|(index, client)| {
                client.identity.is_some_and(|id| id.pid == picker_pid) && self.wants_picker(*index)
            })
            .and_then(|(_, client)| client.identity);
        let Some(picker) = picker else {
            io.port.end_pick(identity.pid);
            return refuse(self, PickOutcome::Unavailable);
        };
        self.picker.session = Some(PickSession {
            requester: identity.connection,
            requester_pid: identity.pid,
            picker: picker.connection,
            mode,
            request: serial,
            session,
        });
        self.picker.note(PickerLog::Began {
            requester: identity.pid,
            picker: picker.pid,
            mode,
        });
        self.post_event(
            picker.connection,
            Event::PickerBegin {
                serial: session,
                mode,
            },
        );
        Ok(())
    }

    /// `PickerDone` for session `serial` from the client in `slot`: only the session's picker
    /// may send it, and only for the session open now. A picker's late answer for a session
    /// that ended (the app left, and another app's pick began) is `SerialMismatch` and ends
    /// nothing.
    pub(super) fn picker_done(
        &mut self,
        slot: usize,
        serial: Serial,
        outcome: PickOutcome,
        io: &mut Io<'_>,
    ) -> Result<(), ProtocolError> {
        if !self.wants_picker(slot) {
            return Err(ProtocolError::UnsupportedFeature);
        }
        let identity = self.clients[slot]
            .identity
            .ok_or(ProtocolError::InvalidObject)?;
        let Some(session) = self
            .picker
            .session
            .filter(|s| s.picker == identity.connection)
        else {
            return Err(ProtocolError::NotPermitted);
        };
        if session.session != serial {
            self.picker.note(PickerLog::StaleDone {
                picker: identity.pid,
            });
            return Err(ProtocolError::SerialMismatch);
        }
        self.end_pick(session, outcome, io);
        Ok(())
    }

    fn end_pick(&mut self, session: PickSession, outcome: PickOutcome, io: &mut Io<'_>) {
        self.picker.session = None;
        io.port.end_pick(session.requester_pid);
        self.post_event(
            session.requester,
            Event::PickerResult {
                serial: session.request,
                outcome,
            },
        );
        self.picker.note(PickerLog::Ended {
            requester: session.requester_pid,
            outcome,
        });
    }

    /// A client is leaving: a pick it is part of ends.
    pub(super) fn picker_connection_closed(&mut self, connection: ConnectionId, io: &mut Io<'_>) {
        let Some(session) = self.picker.session else {
            return;
        };
        if session.picker == connection {
            self.end_pick(session, PickOutcome::Failed, io);
        } else if session.requester == connection {
            self.picker.session = None;
            io.port.end_pick(session.requester_pid);
            self.post_event(
                session.picker,
                Event::PickerCancel {
                    serial: session.session,
                },
            );
            self.picker.note(PickerLog::Ended {
                requester: session.requester_pid,
                outcome: PickOutcome::Cancelled,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_picker_title_carries_the_system_prefix() {
        let title = WindowTitle::from_str_truncating("Open a file");
        assert_eq!(drawn_title(title, true).as_str(), "System: Open a file");
        let fake = WindowTitle::from_str_truncating("System: Open a file");
        assert_eq!(drawn_title(fake, false).as_str(), "Open a file");
        let shouting = WindowTitle::from_str_truncating("SYSTEM: system: Open");
        assert_eq!(drawn_title(shouting, false).as_str(), "Open");
        let hidden = WindowTitle::from_str_truncating("\u{200B} \u{202E}System: Open");
        assert_eq!(drawn_title(hidden, false).as_str(), "Open");
        for fake in [
            "System:Open",
            "system :Open",
            "SYSTEM\u{FF1A} Open",
            " System\u{200B}: Open",
        ] {
            let fake = WindowTitle::from_str_truncating(fake);
            assert_eq!(drawn_title(fake, false).as_str(), "Open", "{fake:?}");
        }
        let hidden = WindowTitle::from_str_truncating("\u{200B} \u{202E}System: Open");
        assert_eq!(drawn_title(hidden, false).as_str(), "Open");
        let plain = WindowTitle::from_str_truncating("Systems");
        assert_eq!(drawn_title(plain, false).as_str(), "Systems");
        let long = WindowTitle::from_str_truncating(&"x".repeat(MAX_TITLE_BYTES));
        let drawn = drawn_title(long, true);
        assert!(drawn.as_str().starts_with(SYSTEM_TITLE_PREFIX));
        assert!(drawn.as_str().len() <= MAX_TITLE_BYTES);
    }

    #[test]
    fn the_log_keeps_the_newest_lines() {
        let mut picker = Picker::new();
        for requester in 0..6 {
            picker.note(PickerLog::Refused {
                requester,
                outcome: PickOutcome::Busy,
            });
        }
        let mut seen = Vec::new();
        picker.drain(&mut |line| seen.push(*line));
        assert_eq!(seen.len(), LOG_DEPTH);
        assert_eq!(
            seen[0],
            PickerLog::Refused {
                requester: 2,
                outcome: PickOutcome::Busy
            }
        );
        let mut again = 0;
        picker.drain(&mut |_| again += 1);
        assert_eq!(again, 0);
    }
}
