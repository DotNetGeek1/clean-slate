//! Layout, painting, scrolling and hit testing for an [`Editor`] (#413) in the proportional
//! body face (#471).
//!
//! **Wrap.** A line is laid out in visual rows no wider than the text area. A row breaks after
//! the last space or tab that fits (spaces at a row's end hang past the edge, as in any word
//! processor); a word wider than the whole row breaks at a character boundary instead. A row
//! never ends inside a code point, every row but an empty line's holds at least one
//! character, and tabs advance to the next multiple of [`TAB_COLUMNS`] space widths from the
//! row's start. Nothing scrolls sideways. Rows are measured by summing glyph advances;
//! there is no kerning.
//!
//! **Positions on rows.** Row `r` of a line covers the bytes from its start up to the next
//! row's start. A position equal to that next start (a soft break) shows at the start of the
//! next row; only the end of the line belongs to the last row. So the cursor never sits
//! after the hanging spaces of a wrapped row.
//!
//! **Cursor moves.** Up, Down, PageUp and PageDown move by visual row and keep a preferred x
//! (the x where the run of vertical moves started), landing on the character boundary
//! nearest to it. Home goes to the start of the visual row and End to its end: the line's
//! end on its last row, or before the last character of a wrapped row (the space the row
//! broke at, or the last character of a broken word), so the cursor stays on that row. A
//! second Home or End, with the cursor already there, goes to the start or end of the
//! logical line. Everything else is the model's ([`Editor::move_cursor`]).
//!
//! **Cost.** The view keeps the first shown row as a line and a row within it, so painting
//! wraps only the lines on screen, from their starts. How many rows each line takes is kept
//! in the editor's wrap cache (see [`Editor`]), which edits invalidate line by line, so
//! scrolling and paging count rows without measuring the lines again. Work per frame is
//! bounded by the length of the lines on screen and the cursor's line, never the document.
//!
//! **Preedit** (#472) is drawn inline at the cursor: the rest of the cursor's row moves right
//! to make room (it does not re-wrap: the preedit is not text), the preedit glyphs sit on a
//! 2 px `accent_magenta` underline (distinct from the cyan selection wash and cursor bar),
//! and the cursor bar sits after it.
//!
//! The gutter numbers the first row of each line only; a wrapped line's other rows have
//! none.

use core::ops::Range;

use clean_slate_graphics::{Point, Rect};
use clean_slate_raster::Canvas;

use super::{Editor, Motion, TAB_COLUMNS};
use crate::layout::{offset, RectExt};
use crate::paint::fill;
use crate::quality::Style;
use crate::text;
use crate::tokens::{Face, TextStyle, Theme};
use crate::widgets::WidgetState;

/// Width of the text cursor bar.
const CURSOR_WIDTH: u32 = 2;

/// Height of the preedit underline.
const PREEDIT_UNDERLINE: u32 = 2;

/// Digits the line-number gutter always has room for.
const GUTTER_MIN_DIGITS: u32 = 3;

/// A visual row: the line and the row within it.
type Row = (usize, u32);

/// The preferred x of a run of vertical moves, valid while the cursor and text stay where
/// the last move left them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Goal {
    cursor: usize,
    revision: u64,
    x: u32,
}

/// Where an editor sits on a surface and what part of the text it shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EditorView {
    bounds: Rect,
    gutter: bool,
    /// First line shown.
    top: usize,
    /// The row of `top` shown first.
    top_row: u32,
    line_height: u32,
    glyph_height: u32,
    /// The body style the text is laid out and drawn in.
    style: TextStyle,
    /// The advance of every character when `style` is fixed-width.
    mono_advance: u32,
    pad: u32,
    goal: Option<Goal>,
}

/// Rects of one laid-out view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EditorLayout {
    /// Line-number gutter, when shown.
    pub gutter: Option<Rect>,
    /// Text area: row 0 starts at its top, x 0 of every row at its left.
    pub text: Rect,
}

impl EditorView {
    /// A view filling `bounds`, scrolled to the start, with no gutter.
    pub fn new(theme: &Theme, bounds: Rect) -> Self {
        let body = theme.type_scale.body;
        Self {
            bounds,
            gutter: false,
            top: 0,
            top_row: 0,
            line_height: text::line_height(theme, body).max(1),
            glyph_height: text::glyph_height(theme, body),
            style: body,
            mono_advance: theme.font.cell().0.saturating_mul(body.scale).max(1),
            pad: theme.spacing.sm,
            goal: None,
        }
    }

    /// Shows or hides the line-number gutter.
    pub const fn with_gutter(mut self, gutter: bool) -> Self {
        self.gutter = gutter;
        self
    }

    /// Moves or resizes the view (after a window `Configure`). Call
    /// [`EditorView::follow_cursor`] afterwards to keep the cursor on screen.
    pub fn set_bounds(&mut self, bounds: Rect) {
        self.bounds = bounds;
    }

    /// The view's bounds; a repaint damages exactly these.
    pub const fn bounds(&self) -> Rect {
        self.bounds
    }

    /// First line shown.
    pub const fn top_line(&self) -> usize {
        self.top
    }

    /// The row of [`EditorView::top_line`] shown first (0 unless a wrapped line starts above
    /// the view).
    pub const fn top_row(&self) -> u32 {
        self.top_row
    }

    /// Height of one row.
    pub const fn line_height(&self) -> u32 {
        self.line_height
    }

    /// Gutter and text rects for `editor` (the gutter widens with the line count).
    pub fn layout<S: AsRef<[u8]> + AsMut<[u8]>>(&self, editor: &Editor<S>) -> EditorLayout {
        let mut rest = self.bounds;
        let mut gutter = None;
        if self.gutter {
            let digits = digits(editor.line_count()).max(GUTTER_MIN_DIGITS);
            let width = digits * self.advance('0') + 2 * self.pad;
            let (g, r) = rest.split_left(width.min(rest.width));
            gutter = Some(g);
            rest = r;
        }
        EditorLayout {
            gutter,
            text: rest.shrink(self.pad),
        }
    }

    /// Whole rows that fit (at least one).
    pub fn rows<S: AsRef<[u8]> + AsMut<[u8]>>(&self, editor: &Editor<S>) -> u32 {
        (self.layout(editor).text.height / self.line_height).max(1)
    }

    /// The width rows wrap at: the text area's (at least 1 px).
    pub fn wrap_width<S: AsRef<[u8]> + AsMut<[u8]>>(&self, editor: &Editor<S>) -> u32 {
        self.layout(editor).text.width.max(1)
    }

    /// Visual rows line `line` takes at the current width (at least one).
    pub fn line_rows<S: AsRef<[u8]> + AsMut<[u8]>>(&self, editor: &Editor<S>, line: usize) -> u32 {
        let width = self.wrap_width(editor);
        editor
            .cached_rows(line, self.key(width))
            .unwrap_or_else(|| self.count_rows(editor.line(line), width))
    }

    /// The byte range of row `row` of line `line` (up to the next row's start), if it has
    /// that many rows.
    pub fn row_range<S: AsRef<[u8]> + AsMut<[u8]>>(
        &self,
        editor: &Editor<S>,
        line: usize,
        row: u32,
    ) -> Option<Range<usize>> {
        let base = editor.line_range(line).start;
        let width = self.wrap_width(editor);
        let text = editor.line(line);
        let mut start = 0;
        for r in 0.. {
            let end = self.row_end(text, start, width);
            if r == row {
                return Some(base + start..base + end);
            }
            if end >= text.len() {
                return None;
            }
            start = end;
        }
        None
    }

    /// The line and row the cursor shows on.
    pub fn cursor_row<S: AsRef<[u8]> + AsMut<[u8]>>(&self, editor: &Editor<S>) -> (usize, u32) {
        self.caret(editor).0
    }

    /// The line shown on visual `row` of the view, if any.
    pub fn row_line<S: AsRef<[u8]> + AsMut<[u8]>>(
        &self,
        editor: &Editor<S>,
        row: u32,
    ) -> Option<usize> {
        let mut rows = |line| self.line_rows(editor, line);
        let (at, whole) = step(
            editor.line_count(),
            &mut rows,
            self.top_pos(),
            i64::from(row),
        );
        whole.then_some(at.0)
    }

    /// Scrolls the least distance that puts the cursor on screen. Returns true if it moved.
    pub fn follow_cursor<S: AsRef<[u8]> + AsMut<[u8]>>(&mut self, editor: &mut Editor<S>) -> bool {
        let before = self.top_pos();
        let shown = self.rows(editor);
        let (cursor, _) = self.caret(editor);
        let this = *self;
        let lines = editor.line_count();
        let mut rows = |line| this.cached_line_rows(editor, line);
        let mut top = clamp_top(lines, &mut rows, before, shown);
        if cursor < top {
            top = cursor;
        } else if distance(&mut rows, top, cursor, shown) >= shown {
            top = step(lines, &mut rows, cursor, -i64::from(shown - 1)).0;
        }
        (self.top, self.top_row) = top;
        top != before
    }

    /// Scrolls by `rows` visual rows (pointer wheel), clamped so the last page stays full.
    /// Returns true if it moved. The cursor does not move.
    pub fn scroll_by<S: AsRef<[u8]> + AsMut<[u8]>>(
        &mut self,
        editor: &mut Editor<S>,
        rows: i64,
    ) -> bool {
        let before = self.top_pos();
        let shown = self.rows(editor);
        let this = *self;
        let lines = editor.line_count();
        let mut count = |line| this.cached_line_rows(editor, line);
        let top = clamp_top(lines, &mut count, before, shown);
        let moved = step(lines, &mut count, top, rows).0;
        let top = clamp_top(lines, &mut count, moved, shown);
        (self.top, self.top_row) = top;
        top != before
    }

    /// Moves the cursor like [`Editor::move_cursor`], but Up, Down, PageUp and PageDown go
    /// by visual row keeping the preferred x, and Home and End work on the visual row (a
    /// second press on the logical line); see the module docs.
    pub fn move_cursor<S: AsRef<[u8]> + AsMut<[u8]>>(
        &mut self,
        editor: &mut Editor<S>,
        motion: Motion,
        extend: bool,
    ) {
        let delta = match motion {
            Motion::Up => -1,
            Motion::Down => 1,
            Motion::PageUp(n) => -i64::from(n.max(1)),
            Motion::PageDown(n) => i64::from(n.max(1)),
            Motion::LineStart | Motion::LineEnd => {
                self.goal = None;
                let target = self.row_edge(editor, motion == Motion::LineEnd);
                editor.set_cursor(target, extend);
                return;
            }
            _ => {
                self.goal = None;
                editor.move_cursor(motion, extend);
                return;
            }
        };
        let (from, caret_x) = self.caret(editor);
        let x = match self.goal {
            Some(goal) if goal.cursor == editor.cursor() && goal.revision == editor.revision() => {
                goal.x
            }
            _ => caret_x,
        };
        let this = *self;
        let lines = editor.line_count();
        let (to, whole) = step(
            lines,
            &mut |line| this.cached_line_rows(editor, line),
            from,
            delta,
        );
        let target = match (whole, delta < 0) {
            (true, _) => self.position_in_row(editor, to, i64::from(x)),
            (false, true) => 0,
            (false, false) => editor.len(),
        };
        editor.set_cursor(target, extend);
        self.goal = Some(Goal {
            cursor: editor.cursor(),
            revision: editor.revision(),
            x,
        });
    }

    /// The cursor bar's rect on the surface, or `None` while it is scrolled out of view. An
    /// app scrolls its window to keep this visible.
    pub fn cursor_rect<S: AsRef<[u8]> + AsMut<[u8]>>(&self, editor: &Editor<S>) -> Option<Rect> {
        let text = self.layout(editor).text;
        let shown = self.rows(editor);
        let (cursor, x) = self.caret(editor);
        let top = self.top_pos();
        if cursor < top {
            return None;
        }
        let row = distance(&mut |line| self.line_rows(editor, line), top, cursor, shown);
        if row >= shown {
            return None;
        }
        let x = x.saturating_add(self.measure(editor.preedit()));
        Some(Rect {
            x: offset(text.x, x.min(text.width.saturating_sub(CURSOR_WIDTH))),
            y: offset(text.y, row * self.line_height),
            width: CURSOR_WIDTH,
            height: self.line_height,
        })
    }

    /// The text position under surface point `p`: the character boundary nearest to it on
    /// the row under it. Above the text it is on the row before the top one and below it on
    /// the row after the last, so a drag past an edge scrolls one row per motion.
    pub fn position_at<S: AsRef<[u8]> + AsMut<[u8]>>(&self, editor: &Editor<S>, p: Point) -> usize {
        let text = self.layout(editor).text;
        let delta = if p.y < text.y {
            -1
        } else {
            let row = (p.y - text.y) as u32 / self.line_height;
            i64::from(row.min(self.rows(editor)))
        };
        let lines = editor.line_count();
        let mut rows = |line| self.line_rows(editor, line);
        let (row, _) = step(lines, &mut rows, self.top_pos(), delta);
        let dx = i64::from(p.x) - i64::from(text.x);
        self.position_in_row(editor, row, dx)
    }

    /// Paints the view into `canvas`: background, gutter, selection, text and, when
    /// `state.focused`, the cursor. Paints only inside [`EditorView::bounds`].
    pub fn paint<S: AsRef<[u8]> + AsMut<[u8]>>(
        &self,
        canvas: &mut Canvas<'_>,
        style: Style<'_>,
        editor: &Editor<S>,
        state: WidgetState,
    ) {
        let t = style.theme;
        let p = &t.palette;
        let mut canvas = canvas.with_clip(self.bounds);
        fill(&mut canvas, self.bounds, p.surface_sunken);
        let layout = self.layout(editor);
        let text_rect = layout.text;
        let width = text_rect.width.max(1);
        let (caret_row, caret_x) = self.caret(editor);
        let cursor_line = caret_row.0;
        let preedit = editor.preedit();
        let preedit_w = self.measure(preedit);
        let selection = editor.selection();
        let selection_color = if state.focused {
            p.selection
        } else {
            p.surface_raised
        };
        let text_color = if state.disabled {
            p.text_disabled
        } else {
            p.text_primary
        };
        let glyph_dy = self.line_height.saturating_sub(self.glyph_height) / 2;

        if let Some(gutter) = layout.gutter {
            fill(&mut canvas, gutter, p.surface);
            fill(
                &mut canvas,
                Rect {
                    x: gutter.right() - 1,
                    width: 1,
                    ..gutter
                },
                p.border_subtle,
            );
        }

        let shown = self.rows(editor);
        let mut slot = 0u32;
        let mut line = self.top;
        let mut buf = [0u8; 4];
        while slot < shown && line < editor.line_count() {
            let content = editor.line(line);
            let base = editor.line_range(line).start;
            let mut start = 0;
            let mut row = 0u32;
            loop {
                let end = self.row_end(content, start, width);
                let last = end >= content.len();
                if line > self.top || row >= self.top_row {
                    let y = offset(text_rect.y, slot * self.line_height);
                    let glyph_y = offset(y, glyph_dy);
                    if let (Some(gutter), 0) = (layout.gutter, row) {
                        let mut digits_buf = [0u8; 20];
                        let number = format_number(line + 1, &mut digits_buf);
                        let x = gutter.right() - 1 - self.pad as i32 - self.measure(number) as i32;
                        let color = if line == cursor_line {
                            p.text_secondary
                        } else {
                            p.text_muted
                        };
                        text::draw(
                            &mut canvas,
                            t,
                            Point { x, y: glyph_y },
                            number,
                            self.style,
                            color,
                        );
                    }

                    let mut area = canvas.with_clip(text_rect);
                    // On the cursor's row, text at or after the cursor moves right past the
                    // preedit.
                    let shift = if (line, row) == caret_row {
                        preedit_w
                    } else {
                        0
                    };
                    let shifted = |pos: usize| if pos >= editor.cursor() { shift } else { 0 };
                    if let Some(sel) = selection.clone() {
                        let (row_start, row_end) = (base + start, base + end);
                        let reaches = if last {
                            sel.start <= row_end
                        } else {
                            sel.start < row_end
                        };
                        if sel.end > row_start && reaches {
                            let a = sel.start.max(row_start);
                            let b = sel.end.min(row_end);
                            let x0 = self.x_in_row(content, start, a - base) + shifted(a);
                            let mut x1 = self.x_in_row(content, start, b - base) + shifted(a);
                            if last && sel.end > row_end {
                                // The line break is selected too.
                                x1 += self.advance(' ');
                            }
                            if x1 > x0 {
                                fill(
                                    &mut area,
                                    Rect {
                                        x: offset(text_rect.x, x0),
                                        y,
                                        width: x1 - x0,
                                        height: self.line_height,
                                    },
                                    selection_color,
                                );
                            }
                        }
                    }

                    let mut x = 0u32;
                    for (i, c) in content[start..end].char_indices() {
                        let next = self.x_after(x, c);
                        let shown_x = x + shifted(base + start + i);
                        if shown_x >= text_rect.width {
                            break;
                        }
                        if c != '\t' && c != ' ' {
                            text::draw(
                                &mut area,
                                t,
                                Point {
                                    x: offset(text_rect.x, shown_x),
                                    y: glyph_y,
                                },
                                c.encode_utf8(&mut buf),
                                self.style,
                                text_color,
                            );
                        }
                        x = next;
                    }

                    if shift > 0 {
                        fill(
                            &mut area,
                            Rect {
                                x: offset(text_rect.x, caret_x),
                                y: offset(y, self.line_height.saturating_sub(PREEDIT_UNDERLINE)),
                                width: shift,
                                height: PREEDIT_UNDERLINE,
                            },
                            p.accent_magenta,
                        );
                        text::draw(
                            &mut area,
                            t,
                            Point {
                                x: offset(text_rect.x, caret_x),
                                y: glyph_y,
                            },
                            preedit,
                            self.style,
                            text_color,
                        );
                    }
                    slot += 1;
                    if slot >= shown {
                        break;
                    }
                }
                if last {
                    break;
                }
                start = end;
                row += 1;
            }
            line += 1;
        }

        if state.shows_focus() {
            if let Some(cursor) = self.cursor_rect(editor) {
                let mut area = canvas.with_clip(text_rect);
                fill(&mut area, cursor, p.focus_ring);
            }
        }
    }

    // ---- layout ---------------------------------------------------------------------------

    const fn top_pos(&self) -> Row {
        (self.top, self.top_row)
    }

    /// The wrap cache key for `width`: the width and everything about the face that changes
    /// advances. Never 0 (the cache's "none").
    fn key(&self, width: u32) -> u32 {
        let face = match self.style.face {
            Face::Sans => 0,
            Face::Mono => 1,
        };
        (width & 0xFFFF)
            | (self.style.scale.min(0x3F) << 16)
            | (u32::from(self.style.strong) << 22)
            | (face << 23)
            | (self.mono_advance.min(0x7F) << 24)
            | (1 << 31)
    }

    fn advance(&self, c: char) -> u32 {
        match text::strike(self.style) {
            Some(strike) => strike.advance(c),
            None => self.mono_advance,
        }
    }

    /// The pen x after drawing `c` at `x`: tabs go to the next stop.
    fn x_after(&self, x: u32, c: char) -> u32 {
        if c == '\t' {
            let tab = self.advance(' ').saturating_mul(TAB_COLUMNS).max(1);
            (x / tab + 1) * tab
        } else {
            x.saturating_add(self.advance(c))
        }
    }

    /// Width of a run with no tabs (the preedit, gutter numbers).
    fn measure(&self, run: &str) -> u32 {
        run.chars().fold(0, |x, c| self.x_after(x, c))
    }

    /// The x of byte `pos` of `line` on the row starting at byte `start`.
    fn x_in_row(&self, line: &str, start: usize, pos: usize) -> u32 {
        line[start..pos.max(start)]
            .chars()
            .fold(0, |x, c| self.x_after(x, c))
    }

    /// Where the row that starts at byte `start` of `line` ends: the next row's start, or
    /// `line.len()` on the last row.
    fn row_end(&self, line: &str, start: usize, width: u32) -> usize {
        let mut x = 0u32;
        let mut after_space = None;
        for (i, c) in line[start..].char_indices() {
            let at = start + i;
            let next = self.x_after(x, c);
            if c == ' ' || c == '\t' {
                // Spaces hang past the edge; a row may break after them.
                x = next;
                after_space = Some(at + c.len_utf8());
                continue;
            }
            if next > width && at > start {
                return after_space.unwrap_or(at);
            }
            x = next;
        }
        line.len()
    }

    fn count_rows(&self, line: &str, width: u32) -> u32 {
        let mut rows = 1u32;
        let mut start = 0;
        loop {
            let end = self.row_end(line, start, width);
            if end >= line.len() {
                return rows;
            }
            start = end;
            rows = rows.saturating_add(1);
        }
    }

    /// [`EditorView::line_rows`], remembering the answer in the editor's wrap cache.
    fn cached_line_rows<S: AsRef<[u8]> + AsMut<[u8]>>(
        &self,
        editor: &mut Editor<S>,
        line: usize,
    ) -> u32 {
        let width = self.wrap_width(editor);
        let key = self.key(width);
        if let Some(rows) = editor.cached_rows(line, key) {
            return rows;
        }
        let rows = self.count_rows(editor.line(line), width);
        editor.cache_rows(line, key, rows);
        rows
    }

    /// The cursor's row and its x on that row (before any preedit).
    fn caret<S: AsRef<[u8]> + AsMut<[u8]>>(&self, editor: &Editor<S>) -> (Row, u32) {
        let line = editor.line_of(editor.cursor());
        let range = editor.line_range(line);
        let content = editor.line(line);
        let pos = editor.cursor().clamp(range.start, range.end) - range.start;
        let width = self.wrap_width(editor);
        let mut start = 0;
        let mut row = 0;
        loop {
            let end = self.row_end(content, start, width);
            if pos < end || end >= content.len() {
                return ((line, row), self.x_in_row(content, start, pos));
            }
            start = end;
            row += 1;
        }
    }

    /// The character boundary on `row` nearest to `x` (relative to the text area's left).
    /// Past the end of a wrapped row it is before the row's last character, which keeps the
    /// cursor on that row.
    fn position_in_row<S: AsRef<[u8]> + AsMut<[u8]>>(
        &self,
        editor: &Editor<S>,
        row: Row,
        x: i64,
    ) -> usize {
        let Some(range) = self.row_range(editor, row.0, row.1) else {
            return editor.line_range(row.0).end;
        };
        let content = editor.line(row.0);
        let base = editor.line_range(row.0).start;
        let mut at = 0u32;
        for (i, c) in content[range.start - base..range.end - base].char_indices() {
            let next = self.x_after(at, c);
            if x * 2 < i64::from(at) + i64::from(next) {
                return range.start + i;
            }
            at = next;
        }
        if range.end - base >= content.len() {
            range.end
        } else {
            editor.prev_boundary(range.end).max(range.start)
        }
    }

    /// Where Home (`end` false) or End (`end` true) takes the cursor: the visual row's edge,
    /// or the logical line's when the cursor is already at the row's.
    fn row_edge<S: AsRef<[u8]> + AsMut<[u8]>>(&self, editor: &Editor<S>, end: bool) -> usize {
        let (row, _) = self.caret(editor);
        let line = editor.line_range(row.0);
        let Some(range) = self.row_range(editor, row.0, row.1) else {
            return if end { line.end } else { line.start };
        };
        let edge = if !end {
            range.start
        } else if range.end >= line.end {
            line.end
        } else {
            editor.prev_boundary(range.end).max(range.start)
        };
        if edge == editor.cursor() {
            if end {
                line.end
            } else {
                line.start
            }
        } else {
            edge
        }
    }
}

/// `from` moved by `delta` visual rows, and whether all of the move fit (false: it stopped
/// at the first or last row of the text).
fn step(lines: usize, rows: &mut dyn FnMut(usize) -> u32, from: Row, delta: i64) -> (Row, bool) {
    let (mut line, mut row) = from;
    row = row.min(rows(line).max(1) - 1);
    if delta >= 0 {
        let mut left = delta.unsigned_abs();
        loop {
            let count = rows(line).max(1);
            let room = u64::from(count - 1 - row);
            if left <= room {
                return ((line, row + left as u32), true);
            }
            left -= room + 1;
            if line + 1 >= lines {
                return ((line, count - 1), false);
            }
            line += 1;
            row = 0;
        }
    } else {
        let mut left = delta.unsigned_abs();
        loop {
            if left <= u64::from(row) {
                return ((line, row - left as u32), true);
            }
            left -= u64::from(row) + 1;
            if line == 0 {
                return ((0, 0), false);
            }
            line -= 1;
            row = rows(line).max(1) - 1;
        }
    }
}

/// Rows from `a` down to `b` (`b` at or after `a`), counting no further than past `limit`.
fn distance(rows: &mut dyn FnMut(usize) -> u32, a: Row, b: Row, limit: u32) -> u32 {
    if b.0 == a.0 {
        return b.1.saturating_sub(a.1);
    }
    let mut d = rows(a.0).max(1).saturating_sub(a.1);
    let mut line = a.0 + 1;
    while line < b.0 {
        if d > limit {
            return d;
        }
        d = d.saturating_add(rows(line).max(1));
        line += 1;
    }
    d.saturating_add(b.1)
}

/// `top` kept inside the text with the last page full: no later than `shown - 1` rows above
/// the last row.
fn clamp_top(lines: usize, rows: &mut dyn FnMut(usize) -> u32, top: Row, shown: u32) -> Row {
    let last_line = lines - 1;
    let last = (last_line, rows(last_line).max(1) - 1);
    let (latest, _) = step(lines, rows, last, -i64::from(shown.saturating_sub(1)));
    let line = top.0.min(last_line);
    let top = (line, top.1.min(rows(line).max(1) - 1));
    top.min(latest)
}

fn digits(mut n: usize) -> u32 {
    let mut d = 1;
    while n >= 10 {
        n /= 10;
        d += 1;
    }
    d
}

fn format_number(mut n: usize, buf: &mut [u8; 20]) -> &str {
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    core::str::from_utf8(&buf[i..]).unwrap_or("")
}
