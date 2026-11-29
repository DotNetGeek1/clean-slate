//! Cursor moves, selection and column mapping.

use super::{Coalesce, Editor, TAB_COLUMNS};

/// Where a cursor move goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Motion {
    /// One unit back; collapses a selection to its start.
    Left,
    /// One unit forward; collapses a selection to its end.
    Right,
    /// To the start of the word before the cursor.
    WordLeft,
    /// To the start of the next word.
    WordRight,
    /// One line up, keeping the column; from the first line, to the start.
    Up,
    /// One line down, keeping the column; from the last line, to the end.
    Down,
    /// This many lines up (a view's page).
    PageUp(u32),
    /// This many lines down.
    PageDown(u32),
    /// Start of the line (Home).
    LineStart,
    /// End of the line (End).
    LineEnd,
    /// Start of the text (Ctrl-Home).
    DocStart,
    /// End of the text (Ctrl-End).
    DocEnd,
}

impl<S: AsRef<[u8]> + AsMut<[u8]>> Editor<S> {
    /// Moves the cursor. With `extend` the anchor stays, so the selection grows or shrinks
    /// (Shift plus a move); without it the selection collapses.
    pub fn move_cursor(&mut self, motion: Motion, extend: bool) {
        let selection = if extend { None } else { self.selection() };
        let target = match motion {
            Motion::Left => selection.map_or_else(|| self.prev_boundary(self.cursor), |r| r.start),
            Motion::Right => selection.map_or_else(|| self.next_boundary(self.cursor), |r| r.end),
            Motion::WordLeft => self.word_left(self.cursor),
            Motion::WordRight => self.word_right(self.cursor),
            Motion::Up => self.vertical(-1),
            Motion::Down => self.vertical(1),
            Motion::PageUp(n) => self.vertical(-i64::from(n.max(1))),
            Motion::PageDown(n) => self.vertical(i64::from(n.max(1))),
            Motion::LineStart => self.line_range(self.line_of(self.cursor)).start,
            Motion::LineEnd => self.line_range(self.line_of(self.cursor)).end,
            Motion::DocStart => 0,
            Motion::DocEnd => self.len,
        };
        if !matches!(
            motion,
            Motion::Up | Motion::Down | Motion::PageUp(_) | Motion::PageDown(_)
        ) {
            self.goal = None;
        }
        self.cursor = target;
        if !extend {
            self.anchor = target;
        }
        self.coalesce = None;
    }

    /// Puts the cursor at `pos` (snapped to a unit boundary), extending the selection or not.
    /// A pointer click or drag lands here.
    pub fn set_cursor(&mut self, pos: usize, extend: bool) {
        self.cursor = self.snap(pos);
        if !extend {
            self.anchor = self.cursor;
        }
        self.goal = None;
        self.coalesce = None;
    }

    /// Selects the whole text (Ctrl-A); the cursor goes to the end.
    pub fn select_all(&mut self) {
        self.anchor = 0;
        self.cursor = self.len;
        self.goal = None;
        self.coalesce = None;
    }

    /// Visual column of `pos` on `line` (tabs expanded; `pos` is clamped to the line).
    pub fn column_of(&self, line: usize, pos: usize) -> u32 {
        let range = self.line_range(line);
        let end = pos.clamp(range.start, range.end);
        let mut col = 0;
        for c in self.str_of(range.start..end).chars() {
            col = advance(col, c);
        }
        col
    }

    /// The last position on `line` whose column is at most `col`.
    pub fn position_at_column(&self, line: usize, col: u32) -> usize {
        let range = self.line_range(line);
        let mut at = 0;
        for (i, c) in self.str_of(range.clone()).char_indices() {
            let next = advance(at, c);
            if next > col {
                return range.start + i;
            }
            at = next;
        }
        range.end
    }

    /// The position on `line` nearest to `half_col` half-cells from the line start (a
    /// pointer x): before a char when the point is in its left half.
    pub fn position_near(&self, line: usize, half_col: u32) -> usize {
        let range = self.line_range(line);
        let mut at = 0u32;
        for (i, c) in self.str_of(range.clone()).char_indices() {
            let next = advance(at, c);
            if half_col < at + next {
                return range.start + i;
            }
            at = next;
        }
        range.end
    }

    fn str_of(&self, range: core::ops::Range<usize>) -> &str {
        core::str::from_utf8(&self.bytes()[range]).unwrap_or("")
    }

    fn vertical(&mut self, delta: i64) -> usize {
        let (line, col) = self.cursor_line_col();
        let goal = *self.goal.get_or_insert(col);
        let last = self.lines - 1;
        let target = line as i64 + delta;
        if target < 0 {
            return 0;
        }
        if target as usize > last {
            return self.len;
        }
        self.position_at_column(target as usize, goal)
    }

    /// The unit boundary before `pos`.
    pub(super) fn prev_boundary(&self, pos: usize) -> usize {
        let b = self.bytes();
        if pos == 0 {
            return 0;
        }
        if pos >= 2 && b[pos - 1] == b'\n' && b[pos - 2] == b'\r' {
            return pos - 2;
        }
        let mut p = pos - 1;
        while p > 0 && b[p] & 0xC0 == 0x80 {
            p -= 1;
        }
        p
    }

    /// The unit boundary after `pos`.
    pub(super) fn next_boundary(&self, pos: usize) -> usize {
        let b = self.bytes();
        if pos >= self.len {
            return self.len;
        }
        if b[pos] == b'\r' && b.get(pos + 1) == Some(&b'\n') {
            return pos + 2;
        }
        let mut p = pos + 1;
        while p < self.len && b[p] & 0xC0 == 0x80 {
            p += 1;
        }
        p
    }

    fn snap(&self, pos: usize) -> usize {
        let b = self.bytes();
        let mut p = pos.min(self.len);
        while p > 0 && p < self.len && b[p] & 0xC0 == 0x80 {
            p -= 1;
        }
        if p > 0 && p < self.len && b[p - 1] == b'\r' && b[p] == b'\n' {
            p -= 1;
        }
        p
    }

    fn word_before(&self, pos: usize) -> bool {
        let start = self.prev_boundary(pos);
        self.str_of(start..pos).chars().next().is_some_and(is_word)
    }

    fn word_after(&self, pos: usize) -> bool {
        let end = self.next_boundary(pos);
        self.str_of(pos..end).chars().next().is_some_and(is_word)
    }

    /// Start of the word before `pos`: back over non-word units, then over word units.
    pub(super) fn word_left(&self, pos: usize) -> usize {
        let mut p = pos;
        while p > 0 && !self.word_before(p) {
            p = self.prev_boundary(p);
        }
        while p > 0 && self.word_before(p) {
            p = self.prev_boundary(p);
        }
        p
    }

    /// Start of the next word after `pos`: over word units, then over non-word units.
    pub(super) fn word_right(&self, pos: usize) -> usize {
        let mut p = pos;
        while p < self.len && self.word_after(p) {
            p = self.next_boundary(p);
        }
        while p < self.len && !self.word_after(p) {
            p = self.next_boundary(p);
        }
        p
    }

    /// Ends the current typing or deleting run, so the next edit is its own undo step.
    pub fn break_undo_group(&mut self) {
        self.coalesce = None::<Coalesce>;
    }
}

fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Column after drawing `c` at `col`.
pub(super) fn advance(col: u32, c: char) -> u32 {
    if c == '\t' {
        (col / TAB_COLUMNS + 1) * TAB_COLUMNS
    } else {
        col + 1
    }
}
