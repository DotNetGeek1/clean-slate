//! Multi-line text editing (#413): a model, an input mapping and a view.
//!
//! - [`Editor`] is the model: a UTF-8 buffer with a line index, a cursor and a selection
//!   anchor, edits, moves, and a bounded undo history. It draws nothing and is host-tested.
//! - [`EditorInput`] turns compositor `Key`, `KeyRepeat`, `Text` and pointer events into
//!   model edits, and reports Ctrl-S to the caller.
//! - [`EditorView`] lays the text out in the proportional body face with soft wrap at word
//!   boundaries (#471), paints the visible rows with the design tokens, keeps the cursor on
//!   screen, moves it by visual row, maps pointer positions to text positions and reports
//!   the cursor's rect.
//! - [`Editor::copy`], [`Editor::cut`] and [`Editor::paste`] are the clipboard operations
//!   (#457). The editor never talks to the compositor: the app answers the compositor's
//!   `ClipboardRequest` with `copy` (or `cut`) and feeds a completed paste to `paste`.
//! - [`Editor::set_preedit`] and [`Editor::clear_preedit`] hold the composition in progress
//!   (#472): text the view draws marked at the cursor that is not part of the document, its
//!   undo history or its revision. The compositor's `Text` commits it like typing, replacing
//!   the selection.
//!
//! The crate stays allocation-free: the caller hands the editor one byte arena of
//! [`Limits::arena_bytes`] bytes (a `Vec<u8>` or `Box<[u8]>` in an app with a heap, an array
//! on the host), and the text, the line index, the view's wrap cache and the undo history all
//! live in it with fixed caps. An insert that would pass a cap is refused with [`EditError`]
//! and changes nothing.
//!
//! The wrap cache keeps, per line, how many visual rows the view last wrapped it into (two
//! bytes a line, keyed by the view's wrap width). Every edit, undo and redo goes through one
//! insert and one delete path, which shift the cache with the line index and forget the rows
//! of the lines they touched, so the view re-measures only those lines; a new width (a
//! resize) forgets every line.
//!
//! Positions are byte offsets into the UTF-8 text. Moves and deletes step one `char` at a
//! time and treat `"\r\n"` as one unit, so a position is never inside a code point or between
//! `\r` and `\n`. The model knows lines and characters only; where a character lands on screen
//! is the view's (it measures advances).

mod history;
mod input;
mod moves;
mod view;

#[cfg(test)]
mod tests;

pub use input::{EditorInput, Response};
pub use moves::Motion;
pub use view::EditorView;

use core::ops::Range;

use clean_slate_graphics::input::TEXT_RUN_MAX_BYTES;

/// Columns a tab advances to (the next multiple of this).
pub const TAB_COLUMNS: u32 = 4;

/// Bytes one undo step record takes in the arena.
const STEP_BYTES: usize = 32;

/// Bytes one line's wrap-cache slot takes in the arena: its row count plus one, 0 unknown.
const WRAP_SLOT_BYTES: usize = 2;

/// The most rows a wrap-cache slot holds; a line with more is measured each time.
const WRAP_SLOT_MAX_ROWS: u32 = u16::MAX as u32 - 1;

/// Most bytes of preedit text: what one compositor `Preedit` event carries.
pub const PREEDIT_MAX_BYTES: usize = TEXT_RUN_MAX_BYTES;

/// Fixed caps for one editor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Most bytes of text.
    pub text_bytes: u32,
    /// Most lines (one more than the number of newlines).
    pub lines: u32,
    /// Bytes of inserted and deleted text the undo history keeps.
    pub history_bytes: u32,
    /// Undo steps the history keeps (a typed word is one step).
    pub history_steps: u32,
}

impl Limits {
    /// A document: 1 MiB of text (nsh's redirect limit), 64 Ki lines, 128 KiB and 512 steps
    /// of undo. The arena is 1.5 MiB (the wrap cache is 128 KiB of it).
    pub const DOCUMENT: Self = Self {
        text_bytes: 1 << 20,
        lines: 1 << 16,
        history_bytes: 128 << 10,
        history_steps: 512,
    };

    /// Bytes of arena an editor with these limits needs.
    pub const fn arena_bytes(self) -> usize {
        self.text_bytes as usize
            + self.lines as usize * (4 + WRAP_SLOT_BYTES)
            + self.history_bytes as usize
            + self.history_steps as usize * STEP_BYTES
    }

    const fn valid(self) -> bool {
        self.lines >= 1 && self.history_steps >= 1
    }
}

/// Why an edit was refused. A refused edit changes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EditError {
    /// The text would pass [`Limits::text_bytes`].
    TooLarge,
    /// The text would pass [`Limits::lines`].
    TooManyLines,
}

/// The arena handed to [`Editor::new`] is smaller than [`Limits::arena_bytes`], or the
/// limits are unusable (no lines or no undo steps).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArenaTooSmall;

/// Where the bytes of an insert come from.
#[derive(Clone, Copy)]
enum Source<'a> {
    Bytes(&'a [u8]),
    /// `len` bytes at `offset` in the history pool.
    Pool {
        offset: usize,
        len: usize,
    },
}

/// What a run of edits may merge into one undo step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Coalesce {
    Typing,
    Backspace,
    DeleteForward,
}

/// Undo history bookkeeping (the records and bytes live in the arena).
#[derive(Clone, Copy, Debug, Default)]
struct History {
    /// Step records stored.
    count: usize,
    /// Steps `..applied` are applied; `applied..count` can be redone.
    applied: usize,
    /// Pool bytes in use (end of the last stored step's bytes).
    pool_used: usize,
    /// Next step serial.
    next_serial: u32,
    /// Next group id.
    next_group: u32,
    /// Content state before the oldest stored step.
    base: u32,
}

/// The editor model over a caller-provided byte arena `S`.
pub struct Editor<S> {
    arena: S,
    limits: Limits,
    /// Text bytes in use.
    len: usize,
    /// Lines in the line index (>= 1).
    lines: usize,
    cursor: usize,
    anchor: usize,
    /// Column kept across vertical moves.
    goal: Option<u32>,
    revision: u64,
    /// Content state: the serial of the last applied step, or a fresh one.
    state: u32,
    saved: u32,
    coalesce: Option<Coalesce>,
    history: History,
    /// The composition in progress (#472), shown at the cursor; not part of the text.
    preedit: [u8; PREEDIT_MAX_BYTES],
    preedit_len: u8,
    /// The view key the wrap cache's rows were measured for; 0 when it holds none.
    wrap_key: u32,
}

impl<S: AsRef<[u8]> + AsMut<[u8]>> Editor<S> {
    /// An empty, clean editor. `arena` must hold at least [`Limits::arena_bytes`] bytes; its
    /// contents are ignored.
    pub fn new(mut arena: S, limits: Limits) -> Result<Self, ArenaTooSmall> {
        if !limits.valid() || arena.as_mut().len() < limits.arena_bytes() {
            return Err(ArenaTooSmall);
        }
        let mut editor = Self {
            arena,
            limits,
            len: 0,
            lines: 1,
            cursor: 0,
            anchor: 0,
            goal: None,
            revision: 0,
            state: 0,
            saved: 0,
            coalesce: None,
            history: History {
                next_serial: 1,
                ..History::default()
            },
            preedit: [0; PREEDIT_MAX_BYTES],
            preedit_len: 0,
            wrap_key: 0,
        };
        editor.set_start(0, 0);
        Ok(editor)
    }

    /// The limits the editor was built with.
    pub const fn limits(&self) -> Limits {
        self.limits
    }

    /// Replaces the whole text (opening a file): clears the history, puts the cursor at the
    /// start and marks the editor clean. Refused, with nothing changed, when `text` passes a
    /// cap.
    pub fn set_text(&mut self, text: &str) -> Result<(), EditError> {
        self.check_fits(text.as_bytes(), 0..self.len)?;
        self.raw_delete(0..self.len);
        self.raw_insert(0, Source::Bytes(text.as_bytes()));
        self.clear_history();
        self.clear_preedit();
        self.cursor = 0;
        self.anchor = 0;
        self.goal = None;
        self.saved = self.state;
        self.revision += 1;
        Ok(())
    }

    /// The whole text as bytes (always valid UTF-8), for saving.
    pub fn bytes(&self) -> &[u8] {
        &self.arena.as_ref()[..self.len]
    }

    /// The whole text. Checks the UTF-8 again, so prefer [`Editor::line`] per frame.
    pub fn text(&self) -> &str {
        core::str::from_utf8(self.bytes()).unwrap_or("")
    }

    /// Bytes of text.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// True when there is no text.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Lines (an empty text has one empty line).
    pub const fn line_count(&self) -> usize {
        self.lines
    }

    /// Byte range of line `index`'s content: no `\n`, and no `\r` before it.
    pub fn line_range(&self, index: usize) -> Range<usize> {
        let start = self.start(index.min(self.lines - 1));
        let mut end = if index + 1 < self.lines {
            self.start(index + 1) - 1
        } else {
            self.len
        };
        if end > start && self.bytes()[end - 1] == b'\r' && end < self.len {
            end -= 1;
        }
        start..end
    }

    /// Line `index`'s content (see [`Editor::line_range`]).
    pub fn line(&self, index: usize) -> &str {
        let range = self.line_range(index);
        core::str::from_utf8(&self.bytes()[range]).unwrap_or("")
    }

    /// The line holding byte position `pos`.
    pub fn line_of(&self, pos: usize) -> usize {
        // Largest index whose start is <= pos.
        let (mut lo, mut hi) = (0, self.lines);
        while hi - lo > 1 {
            let mid = (lo + hi) / 2;
            if self.start(mid) <= pos {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        lo
    }

    /// Cursor position.
    pub const fn cursor(&self) -> usize {
        self.cursor
    }

    /// Selection anchor; equal to the cursor when nothing is selected.
    pub const fn anchor(&self) -> usize {
        self.anchor
    }

    /// Selected byte range, `None` when empty. The cursor may be at either end.
    pub fn selection(&self) -> Option<Range<usize>> {
        (self.cursor != self.anchor)
            .then(|| self.cursor.min(self.anchor)..self.cursor.max(self.anchor))
    }

    /// Selected text, empty when nothing is selected.
    pub fn selected_text(&self) -> &str {
        let range = self.selection().unwrap_or(self.cursor..self.cursor);
        core::str::from_utf8(&self.bytes()[range]).unwrap_or("")
    }

    /// Cursor line and visual column (tabs expanded).
    pub fn cursor_line_col(&self) -> (usize, u32) {
        let line = self.line_of(self.cursor);
        (line, self.column_of(line, self.cursor))
    }

    /// Bumped by every change to the text (edit, undo, redo, [`Editor::set_text`]).
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    /// True when the text differs from the last [`Editor::mark_saved`] (or load). Undoing
    /// back to the saved text makes it clean again.
    pub const fn is_dirty(&self) -> bool {
        self.state != self.saved
    }

    /// The caller saved the text: the editor is clean.
    pub fn mark_saved(&mut self) {
        self.saved = self.state;
        self.coalesce = None;
    }

    // ---- edits ---------------------------------------------------------------------------

    /// Types `text` at the cursor, replacing the selection. Consecutive typing merges into
    /// one undo step per word.
    pub fn type_text(&mut self, text: &str) -> Result<(), EditError> {
        self.replace_selection(text, true)
    }

    /// Inserts `text` at the cursor as one undo step (a paste), replacing the selection.
    pub fn insert(&mut self, text: &str) -> Result<(), EditError> {
        self.replace_selection(text, false)
    }

    /// Backspace: deletes the selection, or the unit before the cursor.
    pub fn backspace(&mut self) -> bool {
        if self.selection().is_some() {
            return self.delete_selection();
        }
        let start = self.prev_boundary(self.cursor);
        self.delete_unit(start..self.cursor, Coalesce::Backspace)
    }

    /// Delete: deletes the selection, or the unit after the cursor.
    pub fn delete_forward(&mut self) -> bool {
        if self.selection().is_some() {
            return self.delete_selection();
        }
        let end = self.next_boundary(self.cursor);
        self.delete_unit(self.cursor..end, Coalesce::DeleteForward)
    }

    /// Ctrl-Backspace: deletes the selection, or back to the previous word start.
    pub fn delete_word_back(&mut self) -> bool {
        if self.selection().is_some() {
            return self.delete_selection();
        }
        let start = self.word_left(self.cursor);
        self.delete_range(start..self.cursor)
    }

    /// Ctrl-Delete: deletes the selection, or forward to the next word start.
    pub fn delete_word_forward(&mut self) -> bool {
        if self.selection().is_some() {
            return self.delete_selection();
        }
        let end = self.word_right(self.cursor);
        self.delete_range(self.cursor..end)
    }

    // ---- clipboard (#457) ------------------------------------------------------------------

    /// The selected text, for a copy; empty when nothing is selected. Changes nothing.
    pub fn copy(&self) -> &str {
        self.selected_text()
    }

    /// Cut: hands the selected text to `take` (to offer it to the clipboard), then deletes it
    /// as one undo step. With nothing selected, `take` is not called and nothing changes;
    /// returns whether anything was cut.
    pub fn cut(&mut self, take: impl FnOnce(&str)) -> bool {
        let Some(range) = self.selection() else {
            return false;
        };
        take(self.selected_text());
        self.delete_range(range)
    }

    /// Paste: inserts `text` at the cursor, replacing the selection, as one undo step (like
    /// [`Editor::insert`]). A paste that would pass [`Limits::text_bytes`] or
    /// [`Limits::lines`] is refused whole with [`EditError`] and changes nothing; it is never
    /// cut short. Pasting nothing changes nothing, so an empty paste keeps the selection.
    pub fn paste(&mut self, text: &str) -> Result<(), EditError> {
        if text.is_empty() {
            return Ok(());
        }
        self.insert(text)
    }

    // ---- composition (#472) ------------------------------------------------------------------

    /// Shows `text` as the composition in progress at the cursor, replacing any earlier
    /// preedit; empty clears it. The text, selection, undo history and revision do not change.
    /// Refused (returns false, nothing changes) for more than [`PREEDIT_MAX_BYTES`] bytes or a
    /// control character, which a compositor `Preedit` never carries.
    pub fn set_preedit(&mut self, text: &str) -> bool {
        if text.len() > PREEDIT_MAX_BYTES || text.chars().any(char::is_control) {
            return false;
        }
        self.preedit[..text.len()].copy_from_slice(text.as_bytes());
        self.preedit_len = text.len() as u8;
        true
    }

    /// Removes the preedit (the composition was committed or cancelled).
    pub fn clear_preedit(&mut self) {
        self.preedit_len = 0;
    }

    /// The composition in progress; empty when there is none.
    pub fn preedit(&self) -> &str {
        core::str::from_utf8(&self.preedit[..usize::from(self.preedit_len)]).unwrap_or("")
    }

    fn replace_selection(&mut self, text: &str, typing: bool) -> Result<(), EditError> {
        let removed = self.selection().unwrap_or(self.cursor..self.cursor);
        self.check_fits(text.as_bytes(), removed)?;
        if text.is_empty() {
            self.delete_selection();
            return Ok(());
        }
        self.goal = None;
        let mut group = None;
        if let Some(range) = self.selection() {
            let g = self.new_group();
            self.record_delete(range.clone(), g);
            self.raw_delete(range.clone());
            self.cursor = range.start;
            self.anchor = range.start;
            group = Some(g);
        }
        let at = self.cursor;
        let merged = group.is_none()
            && typing
            && self.coalesce == Some(Coalesce::Typing)
            && self.merge_insert(at, text.as_bytes());
        if !merged {
            let g = match group {
                Some(g) => g,
                None => self.new_group(),
            };
            self.record_insert(at, text.as_bytes(), g);
        }
        self.raw_insert(at, Source::Bytes(text.as_bytes()));
        self.cursor = at + text.len();
        self.anchor = self.cursor;
        self.coalesce = typing.then_some(Coalesce::Typing);
        self.revision += 1;
        Ok(())
    }

    fn delete_selection(&mut self) -> bool {
        match self.selection() {
            Some(range) => self.delete_range(range),
            None => false,
        }
    }

    /// Deletes `range` as its own undo step.
    fn delete_range(&mut self, range: Range<usize>) -> bool {
        if range.is_empty() {
            return false;
        }
        let g = self.new_group();
        self.record_delete(range.clone(), g);
        self.finish_delete(range, None);
        true
    }

    /// Deletes one unit, merging with the previous Backspace or Delete step.
    fn delete_unit(&mut self, range: Range<usize>, kind: Coalesce) -> bool {
        if range.is_empty() {
            return false;
        }
        let merged = self.coalesce == Some(kind) && self.merge_delete(range.clone(), kind);
        if !merged {
            let g = self.new_group();
            self.record_delete(range.clone(), g);
        }
        self.finish_delete(range, Some(kind));
        true
    }

    fn finish_delete(&mut self, range: Range<usize>, kind: Option<Coalesce>) {
        self.raw_delete(range.clone());
        self.cursor = range.start;
        self.anchor = range.start;
        self.goal = None;
        self.coalesce = kind;
        self.revision += 1;
    }

    /// Whether replacing `removed` with `bytes` stays within the caps.
    fn check_fits(&self, bytes: &[u8], removed: Range<usize>) -> Result<(), EditError> {
        let new_len = self.len - removed.len() + bytes.len();
        if new_len > self.limits.text_bytes as usize {
            return Err(EditError::TooLarge);
        }
        let removed_lines = count_newlines(&self.bytes()[removed]);
        if self.lines - removed_lines + count_newlines(bytes) > self.limits.lines as usize {
            return Err(EditError::TooManyLines);
        }
        Ok(())
    }

    // ---- storage -------------------------------------------------------------------------

    fn lines_offset(&self) -> usize {
        self.limits.text_bytes as usize
    }

    fn wrap_offset(&self) -> usize {
        self.lines_offset() + self.limits.lines as usize * 4
    }

    fn pool_offset(&self) -> usize {
        self.wrap_offset() + self.limits.lines as usize * WRAP_SLOT_BYTES
    }

    fn steps_offset(&self) -> usize {
        self.pool_offset() + self.limits.history_bytes as usize
    }

    fn start(&self, index: usize) -> usize {
        read_u32(self.arena.as_ref(), self.lines_offset() + index * 4) as usize
    }

    fn set_start(&mut self, index: usize, value: usize) {
        let at = self.lines_offset() + index * 4;
        write_u32(self.arena.as_mut(), at, value as u32);
    }

    // ---- wrap cache (#471) ------------------------------------------------------------------

    /// Rows line `index` wrapped into for view key `key`, if the cache holds them.
    pub(super) fn cached_rows(&self, index: usize, key: u32) -> Option<u32> {
        if key == 0 || key != self.wrap_key || index >= self.lines {
            return None;
        }
        let at = self.wrap_offset() + index * WRAP_SLOT_BYTES;
        let bytes = self.arena.as_ref();
        let slot = u16::from_le_bytes([bytes[at], bytes[at + 1]]);
        (slot != 0).then(|| u32::from(slot) - 1)
    }

    /// Remembers that line `index` wraps into `rows` rows for view key `key`. A new key
    /// forgets every line first (the view was resized).
    pub(super) fn cache_rows(&mut self, index: usize, key: u32, rows: u32) {
        if key == 0 || index >= self.lines {
            return;
        }
        if key != self.wrap_key {
            let start = self.wrap_offset();
            let end = start + self.lines * WRAP_SLOT_BYTES;
            self.arena.as_mut()[start..end].fill(0);
            self.wrap_key = key;
        }
        let slot = if rows <= WRAP_SLOT_MAX_ROWS {
            rows as u16 + 1
        } else {
            0
        };
        let at = self.wrap_offset() + index * WRAP_SLOT_BYTES;
        self.arena.as_mut()[at..at + 2].copy_from_slice(&slot.to_le_bytes());
    }

    /// Moves the slots of lines `from..lines` to start at `to` (the line index's shift).
    fn shift_wrap(&mut self, from: usize, to: usize, lines: usize) {
        let base = self.wrap_offset();
        self.arena.as_mut().copy_within(
            base + from * WRAP_SLOT_BYTES..base + lines * WRAP_SLOT_BYTES,
            base + to * WRAP_SLOT_BYTES,
        );
    }

    /// Forgets the rows of lines `range` (they were edited).
    fn forget_wrap(&mut self, range: Range<usize>) {
        let base = self.wrap_offset();
        let bytes = base + range.start * WRAP_SLOT_BYTES..base + range.end * WRAP_SLOT_BYTES;
        self.arena.as_mut()[bytes].fill(0);
    }

    /// Inserts bytes at `at`; the caller has checked the caps.
    fn raw_insert(&mut self, at: usize, source: Source<'_>) {
        let n = match source {
            Source::Bytes(b) => b.len(),
            Source::Pool { len, .. } => len,
        };
        if n == 0 {
            return;
        }
        let pool = self.pool_offset();
        let len = self.len;
        let arena = self.arena.as_mut();
        arena.copy_within(at..len, at + n);
        match source {
            Source::Bytes(b) => arena[at..at + n].copy_from_slice(b),
            Source::Pool { offset, len } => {
                let (text, rest) = arena.split_at_mut(pool);
                text[at..at + len].copy_from_slice(&rest[offset..offset + len]);
            }
        }
        self.len += n;

        let added = count_newlines(&self.arena.as_ref()[at..at + n]);
        let first = self.line_of(at) + 1;
        let lines = self.lines;
        if added > 0 {
            let base = self.lines_offset();
            self.arena.as_mut().copy_within(
                base + first * 4..base + lines * 4,
                base + (first + added) * 4,
            );
            self.shift_wrap(first, first + added, lines);
        }
        // The line the insert lands in and every line it adds wrap afresh.
        self.forget_wrap(first - 1..first + added);
        for i in first + added..lines + added {
            let s = self.start(i);
            self.set_start(i, s + n);
        }
        let mut next = first;
        for i in at..at + n {
            if self.arena.as_ref()[i] == b'\n' {
                self.set_start(next, i + 1);
                next += 1;
            }
        }
        self.lines += added;
    }

    /// Deletes `range` from the text and the line index.
    fn raw_delete(&mut self, range: Range<usize>) {
        let n = range.len();
        if n == 0 {
            return;
        }
        let first = self.line_of(range.start) + 1;
        let past = self.line_of(range.end) + 1;
        let removed = past - first;
        let lines = self.lines;
        if removed > 0 {
            let base = self.lines_offset();
            self.arena
                .as_mut()
                .copy_within(base + past * 4..base + lines * 4, base + first * 4);
            self.shift_wrap(past, first, lines);
        }
        // The lines the delete joins become one, which wraps afresh.
        self.forget_wrap(first - 1..first);
        self.lines -= removed;
        for i in first..self.lines {
            let s = self.start(i);
            self.set_start(i, s - n);
        }
        let len = self.len;
        self.arena.as_mut().copy_within(range.end..len, range.start);
        self.len -= n;
    }
}

fn count_newlines(bytes: &[u8]) -> usize {
    bytes.iter().filter(|&&b| b == b'\n').count()
}

fn read_u32(bytes: &[u8], at: usize) -> u32 {
    let mut word = [0u8; 4];
    word.copy_from_slice(&bytes[at..at + 4]);
    u32::from_le_bytes(word)
}

fn write_u32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}
