//! The terminal's state: the screen, the parser that writes the stream's output onto it, the
//! line editor that turns keys into input, and the input waiting to go to the console stream.

use alloc::string::String;

use clean_slate_graphics::input::{KeyUsage, Modifiers};
use clean_slate_graphics::protocol::clipboard::{is_hidden_in_a_line, is_line_separator};

use crate::keys::{self, Action};
use crate::line::{Key, LineEditor, Sink};
use crate::screen::{Screen, ROWS};
use crate::select::{CellPos, Selection};
use crate::vt::Parser;

/// Input bytes held for the console stream before more are dropped.
pub const INPUT_CAPACITY: usize = 1024;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TerminalStats {
    pub output_bytes: u64,
    pub input_bytes: u64,
    pub input_dropped: u64,
}

pub struct Terminal {
    screen: Screen,
    parser: Parser,
    editor: LineEditor,
    focused: bool,
    /// The compositor sends text events (#309), so printable keys are not mapped here.
    text_events: bool,
    input: [u8; INPUT_CAPACITY],
    input_len: usize,
    end_of_input: bool,
    stats: TerminalStats,
    /// The text selection (#460), while there is one.
    selection: Option<Selection>,
    /// The left button is held on the grid, extending `selection`.
    dragging: bool,
}

/// What a paste did (#460): the bytes received, and the characters the edit line had no room
/// for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pasted {
    pub bytes: usize,
    pub dropped: usize,
}

impl Default for Terminal {
    fn default() -> Self {
        Self::new()
    }
}

/// The editor's effects: echo onto the screen, input into the queue.
struct Effects<'a> {
    screen: &'a mut Screen,
    parser: &'a mut Parser,
    input: &'a mut [u8; INPUT_CAPACITY],
    input_len: &'a mut usize,
    end_of_input: &'a mut bool,
    stats: &'a mut TerminalStats,
}

impl Sink for Effects<'_> {
    fn echo(&mut self, bytes: &[u8]) {
        self.parser.feed(self.screen, bytes);
    }

    fn send(&mut self, bytes: &[u8]) {
        let room = INPUT_CAPACITY - *self.input_len;
        let taken = bytes.len().min(room);
        self.input[*self.input_len..*self.input_len + taken].copy_from_slice(&bytes[..taken]);
        *self.input_len += taken;
        self.stats.input_bytes += taken as u64;
        self.stats.input_dropped += (bytes.len() - taken) as u64;
    }

    fn end(&mut self) {
        *self.end_of_input = true;
    }
}

impl Terminal {
    pub const fn new() -> Self {
        Self {
            screen: Screen::new(),
            parser: Parser::new(),
            editor: LineEditor::new(),
            focused: false,
            text_events: false,
            input: [0; INPUT_CAPACITY],
            input_len: 0,
            end_of_input: false,
            stats: TerminalStats {
                output_bytes: 0,
                input_bytes: 0,
                input_dropped: 0,
            },
            selection: None,
            dragging: false,
        }
    }

    pub const fn screen(&self) -> &Screen {
        &self.screen
    }

    pub fn screen_mut(&mut self) -> &mut Screen {
        &mut self.screen
    }

    pub const fn editor(&self) -> &LineEditor {
        &self.editor
    }

    pub const fn stats(&self) -> TerminalStats {
        self.stats
    }

    pub const fn focused(&self) -> bool {
        self.focused
    }

    pub fn set_focused(&mut self, focused: bool) {
        if focused != self.focused {
            self.focused = focused;
            // The cursor changes shape.
            self.screen.touch_all();
        }
    }

    pub const fn text_events(&self) -> bool {
        self.text_events
    }

    /// Whether printable keys arrive as the compositor's text events.
    pub fn set_text_events(&mut self, on: bool) {
        self.text_events = on;
    }

    /// Output from the console stream. A bare `\n` also returns the cursor (a tty's `onlcr`):
    /// the Linux personality has no termios, so programs write plain newlines.
    pub fn output(&mut self, bytes: &[u8]) {
        self.clear_selection();
        self.stats.output_bytes += bytes.len() as u64;
        for line in bytes.split_inclusive(|&byte| byte == b'\n') {
            match line.split_last() {
                Some((b'\n', text)) => {
                    self.parser.feed(&mut self.screen, text);
                    self.parser.feed(&mut self.screen, b"\r\n");
                }
                _ => self.parser.feed(&mut self.screen, line),
            }
        }
    }

    fn edit(&mut self, key: Key) {
        self.clear_selection();
        self.screen.reset_view();
        let mut effects = Effects {
            screen: &mut self.screen,
            parser: &mut self.parser,
            input: &mut self.input,
            input_len: &mut self.input_len,
            end_of_input: &mut self.end_of_input,
            stats: &mut self.stats,
        };
        self.editor.key(key, &mut effects);
    }

    /// A key press, or a repeat of a held key.
    pub fn key(&mut self, usage: KeyUsage, modifiers: Modifiers) {
        match keys::action(usage, modifiers, self.text_events) {
            Some(Action::Edit(key)) => self.edit(key),
            Some(Action::ScrollBack) => {
                self.clear_selection();
                self.screen.scroll_view_back(ROWS / 2);
            }
            Some(Action::ScrollForward) => {
                self.clear_selection();
                self.screen.scroll_view_forward(ROWS / 2);
            }
            None => {}
        }
    }

    /// Typed text from the compositor's text event.
    pub fn text(&mut self, text: &str) {
        for ch in text.chars() {
            self.edit(Key::Char(ch));
        }
    }

    // ---- selection and clipboard (#460) ----------------------------------------------------

    /// The selection, when the drag has made one.
    pub fn selection(&self) -> Option<&Selection> {
        self.selection
            .as_ref()
            .filter(|selection| !selection.is_empty())
    }

    /// The selected text; empty without a selection.
    pub fn selected_text(&self) -> String {
        self.selection()
            .map(|selection| selection.text(&self.screen))
            .unwrap_or_default()
    }

    /// The left button went down on cell `at`: a new selection starts there, replacing any
    /// other.
    pub fn press(&mut self, at: CellPos) {
        self.clear_selection();
        self.selection = Some(Selection::at(at));
        self.dragging = true;
    }

    /// The pointer is over cell `at`: a drag in progress extends the selection to it.
    pub fn drag(&mut self, at: CellPos) {
        if !self.dragging {
            return;
        }
        if let Some(selection) = self.selection.as_mut() {
            let before = selection.rows();
            selection.extend(at);
            let rows = before | selection.rows();
            self.screen.touch_rows(rows);
        }
    }

    /// The left button went up: the selection stays until something moves the text.
    pub fn release(&mut self) {
        self.dragging = false;
    }

    fn clear_selection(&mut self) {
        self.dragging = false;
        if let Some(selection) = self.selection.take() {
            self.screen.touch_rows(selection.rows());
        }
    }

    /// Pasted text, typed into the edit line at the edit point; never sent. The line is sent
    /// only when the user presses Enter, so a paste cannot run a command:
    ///
    /// - line breaks (`\r\n`, `\r`, `\n`, U+2028, U+2029) inside the text become one space
    ///   each, and those at its end are dropped, so a copied line pastes as that line;
    /// - a tab becomes a space;
    /// - other control characters and the invisible format characters
    ///   ([`is_hidden_in_a_line`]: bidi controls, zero-width characters, the soft hyphen, tags)
    ///   are dropped and counted;
    /// - what does not fit in the edit line ([`crate::line::LINE_CAPACITY`] characters) is
    ///   dropped and counted.
    pub fn paste(&mut self, text: &str) -> Pasted {
        let body = text.trim_end_matches(|c| matches!(c, '\r' | '\n') || is_line_separator(c));
        let mut dropped = 0;
        let mut chars = body.chars().peekable();
        while let Some(ch) = chars.next() {
            let ch = match ch {
                '\r' if chars.peek() == Some(&'\n') => continue,
                '\r' | '\n' | '\t' => ' ',
                ch if is_line_separator(ch) => ' ',
                ch if is_hidden_in_a_line(ch) => {
                    dropped += 1;
                    continue;
                }
                ch => ch,
            };
            let before = self.editor.line().len();
            self.edit(Key::Char(ch));
            if self.editor.line().len() == before {
                dropped += 1;
            }
        }
        // `edit` ends the selection; with nothing to type, the paste still does.
        self.clear_selection();
        Pasted {
            bytes: text.len(),
            dropped,
        }
    }

    /// Input waiting for the console stream.
    pub fn pending_input(&self) -> &[u8] {
        &self.input[..self.input_len]
    }

    /// Whether an end of input waits to be sent after the pending bytes.
    pub const fn end_pending(&self) -> bool {
        self.end_of_input
    }

    /// Drops the first `count` pending bytes: the stream took them.
    pub fn consume_input(&mut self, count: usize) {
        let count = count.min(self.input_len);
        self.input.copy_within(count..self.input_len, 0);
        self.input_len -= count;
    }

    /// The end of input was sent.
    pub fn consume_end(&mut self) {
        self.end_of_input = false;
    }
}
