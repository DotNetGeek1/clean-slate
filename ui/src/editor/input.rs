//! Compositor events to editor edits.
//!
//! Printable text comes from `Text` (0x8100) events when the app asked for `TEXT_INPUT`;
//! without it, printable keys map through [`keymap::US`]. Control keys always come from
//! `Key` presses and `KeyRepeat` (0x8101). A left-button press places the cursor (Shift
//! extends the selection) and a drag selects. Ctrl-S is reported, never handled.
//!
//! A `Preedit` (0x8102, #472) replaces the editor's preedit; the `Text` after its clear
//! commits. While a preedit is shown, Backspace and Escape only cancel the composition (the
//! compositor clears the preedit right after the key), so they delete nothing.

use clean_slate_graphics::input::{KeyState, KeyUsage, Modifiers, PointerButton};
use clean_slate_graphics::{keymap, Event, Fixed24_8, Point};

use super::{EditError, Editor, EditorView, Motion};
use crate::layout::RectExt;

const USAGE_ENTER: u16 = 0x28;
const USAGE_ESCAPE: u16 = 0x29;
const USAGE_BACKSPACE: u16 = 0x2A;
const USAGE_TAB: u16 = 0x2B;
const USAGE_HOME: u16 = 0x4A;
const USAGE_PAGE_UP: u16 = 0x4B;
const USAGE_DELETE: u16 = 0x4C;
const USAGE_END: u16 = 0x4D;
const USAGE_PAGE_DOWN: u16 = 0x4E;
const USAGE_RIGHT: u16 = 0x4F;
const USAGE_LEFT: u16 = 0x50;
const USAGE_DOWN: u16 = 0x51;
const USAGE_UP: u16 = 0x52;
const USAGE_KEYPAD_ENTER: u16 = 0x58;
const USAGE_A: u16 = 0x04;
const USAGE_S: u16 = 0x16;
const USAGE_Y: u16 = 0x1C;
const USAGE_Z: u16 = 0x1D;

/// Wheel lines per detent.
const WHEEL_LINES: i64 = 3;

/// What an event did, so the caller knows whether to repaint or save.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Response {
    /// Not for the editor (Escape, Shift-Tab, other buttons...); the app may use it.
    Ignored,
    /// The cursor, selection or scroll changed: repaint.
    Moved,
    /// The text changed: repaint (and the editor is dirty).
    Edited,
    /// Ctrl-S: the app should save.
    Save,
    /// An edit was refused by a cap; nothing changed.
    Refused(EditError),
}

/// Input state between events: modifiers and the pointer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EditorInput {
    text_events: bool,
    shift: bool,
    pointer: Option<Point>,
    dragging: bool,
}

impl EditorInput {
    /// New input state. `text_events` is true when the compositor accepted `TEXT_INPUT`.
    pub const fn new(text_events: bool) -> Self {
        Self {
            text_events,
            shift: false,
            pointer: None,
            dragging: false,
        }
    }

    /// True while a left-button drag is selecting.
    pub const fn dragging(&self) -> bool {
        self.dragging
    }

    /// Applies one compositor event addressed to the editor's surface. After any change the
    /// view follows the cursor.
    pub fn event<S: AsRef<[u8]> + AsMut<[u8]>>(
        &mut self,
        editor: &mut Editor<S>,
        view: &mut EditorView,
        event: &Event,
    ) -> Response {
        match *event {
            Event::Key {
                usage,
                state,
                modifiers,
                ..
            } => {
                self.shift = modifiers.contains(Modifiers::SHIFT);
                match state {
                    KeyState::Pressed => self.key(editor, view, usage, modifiers, false),
                    KeyState::Released => Response::Ignored,
                }
            }
            Event::KeyRepeat {
                usage, modifiers, ..
            } => {
                self.shift = modifiers.contains(Modifiers::SHIFT);
                self.key(editor, view, usage, modifiers, true)
            }
            Event::ModifiersChanged { modifiers } => {
                self.shift = modifiers.contains(Modifiers::SHIFT);
                Response::Ignored
            }
            Event::Text { text, .. } => self.text(editor, view, text.as_str()),
            Event::Preedit { text, .. } => {
                editor.set_preedit(text.as_ref().map_or("", |t| t.as_str()));
                view.follow_cursor(editor);
                Response::Moved
            }
            Event::PointerEnter { x, y, .. } | Event::PointerMotion { x, y, .. } => {
                self.motion(editor, view, point(x, y))
            }
            Event::PointerLeave { .. } => {
                self.pointer = None;
                Response::Ignored
            }
            Event::PointerButton {
                button: PointerButton::Left,
                state,
                ..
            } => self.button(editor, view, state == KeyState::Pressed),
            Event::PointerAxis { vertical, .. } => {
                let lines = i64::from(vertical.0) * WHEEL_LINES / 120;
                if view.scroll_by(editor, lines) {
                    Response::Moved
                } else {
                    Response::Ignored
                }
            }
            Event::InputReset | Event::KeyboardFocus { .. } => {
                self.shift = false;
                self.dragging = false;
                editor.clear_preedit();
                editor.break_undo_group();
                Response::Ignored
            }
            _ => Response::Ignored,
        }
    }

    /// Typed text (a `Text` event). It commits any composition: the preedit goes.
    pub fn text<S: AsRef<[u8]> + AsMut<[u8]>>(
        &mut self,
        editor: &mut Editor<S>,
        view: &mut EditorView,
        text: &str,
    ) -> Response {
        editor.clear_preedit();
        let response = match editor.type_text(text) {
            Ok(()) => Response::Edited,
            Err(e) => Response::Refused(e),
        };
        view.follow_cursor(editor);
        response
    }

    /// A key press, or a repeat of a held key.
    pub fn key<S: AsRef<[u8]> + AsMut<[u8]>>(
        &mut self,
        editor: &mut Editor<S>,
        view: &mut EditorView,
        usage: KeyUsage,
        modifiers: Modifiers,
        repeat: bool,
    ) -> Response {
        let shift = modifiers.contains(Modifiers::SHIFT);
        let ctrl = modifiers.contains(Modifiers::CTRL);
        let alt = modifiers.contains(Modifiers::ALT) || modifiers.contains(Modifiers::SUPER);
        if !editor.preedit().is_empty() && matches!(usage.0, USAGE_BACKSPACE | USAGE_ESCAPE) {
            return Response::Moved;
        }
        let page = view.rows(editor).saturating_sub(1).max(1);
        let motion = match usage.0 {
            USAGE_LEFT if ctrl => Some(Motion::WordLeft),
            USAGE_LEFT => Some(Motion::Left),
            USAGE_RIGHT if ctrl => Some(Motion::WordRight),
            USAGE_RIGHT => Some(Motion::Right),
            USAGE_UP => Some(Motion::Up),
            USAGE_DOWN => Some(Motion::Down),
            USAGE_PAGE_UP => Some(Motion::PageUp(page)),
            USAGE_PAGE_DOWN => Some(Motion::PageDown(page)),
            USAGE_HOME if ctrl => Some(Motion::DocStart),
            USAGE_HOME => Some(Motion::LineStart),
            USAGE_END if ctrl => Some(Motion::DocEnd),
            USAGE_END => Some(Motion::LineEnd),
            _ => None,
        };
        if alt {
            return Response::Ignored;
        }
        if let Some(motion) = motion {
            editor.move_cursor(motion, shift);
            view.follow_cursor(editor);
            return Response::Moved;
        }
        let edited = |changed: bool| {
            if changed {
                Response::Edited
            } else {
                Response::Moved
            }
        };
        let response = match usage.0 {
            USAGE_S if ctrl => {
                return if repeat {
                    Response::Ignored
                } else {
                    Response::Save
                };
            }
            USAGE_A if ctrl => {
                editor.select_all();
                Response::Moved
            }
            USAGE_Z if ctrl && shift => edited(editor.redo()),
            USAGE_Z if ctrl => edited(editor.undo()),
            USAGE_Y if ctrl => edited(editor.redo()),
            USAGE_BACKSPACE if ctrl => edited(editor.delete_word_back()),
            USAGE_BACKSPACE => edited(editor.backspace()),
            USAGE_DELETE if ctrl => edited(editor.delete_word_forward()),
            USAGE_DELETE => edited(editor.delete_forward()),
            _ if ctrl => return Response::Ignored,
            USAGE_ENTER | USAGE_KEYPAD_ENTER => return self.text(editor, view, "\n"),
            USAGE_TAB if shift => return Response::Ignored,
            USAGE_TAB => return self.text(editor, view, "\t"),
            _ if self.text_events => return Response::Ignored,
            _ => {
                let Some(c) = keymap::US.text(usage, modifiers) else {
                    return Response::Ignored;
                };
                let mut buf = [0u8; 4];
                return self.text(editor, view, c.encode_utf8(&mut buf));
            }
        };
        view.follow_cursor(editor);
        response
    }

    fn motion<S: AsRef<[u8]> + AsMut<[u8]>>(
        &mut self,
        editor: &mut Editor<S>,
        view: &mut EditorView,
        p: Point,
    ) -> Response {
        self.pointer = Some(p);
        if !self.dragging {
            return Response::Ignored;
        }
        let before = (editor.cursor(), view.top_line(), view.left_column());
        editor.set_cursor(view.position_at(editor, p), true);
        view.follow_cursor(editor);
        if (editor.cursor(), view.top_line(), view.left_column()) == before {
            Response::Ignored
        } else {
            Response::Moved
        }
    }

    fn button<S: AsRef<[u8]> + AsMut<[u8]>>(
        &mut self,
        editor: &mut Editor<S>,
        view: &mut EditorView,
        pressed: bool,
    ) -> Response {
        if !pressed {
            let was = self.dragging;
            self.dragging = false;
            return if was {
                Response::Moved
            } else {
                Response::Ignored
            };
        }
        let Some(p) = self.pointer else {
            return Response::Ignored;
        };
        if !view.bounds().contains(p) {
            return Response::Ignored;
        }
        editor.set_cursor(view.position_at(editor, p), self.shift);
        view.follow_cursor(editor);
        self.dragging = true;
        Response::Moved
    }
}

fn point(x: Fixed24_8, y: Fixed24_8) -> Point {
    Point {
        x: x.0 >> 8,
        y: y.0 >> 8,
    }
}
