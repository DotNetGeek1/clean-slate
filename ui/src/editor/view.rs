//! Painting, scrolling and hit testing for an [`Editor`].
//!
//! The view maps visual rows to text. In this first cut every row is one line (no soft
//! wrap): [`EditorView::row_line`] is the one place that mapping lives, so wrapping can later
//! give a line several rows without changing callers. Long lines scroll sideways instead.
//!
//! A preedit (#472) is drawn inline at the cursor: the rest of the cursor's line moves right
//! to make room, the preedit glyphs sit on a 2 px `accent_magenta` underline (distinct from
//! the cyan selection wash and cursor bar), and the cursor bar sits after it.

use clean_slate_graphics::{Point, Rect};
use clean_slate_raster::Canvas;

use super::moves::advance;
use super::Editor;
use crate::layout::{offset, RectExt};
use crate::paint::fill;
use crate::quality::Style;
use crate::text;
use crate::tokens::Theme;
use crate::widgets::WidgetState;

/// Width of the text cursor bar.
const CURSOR_WIDTH: u32 = 2;

/// Height of the preedit underline.
const PREEDIT_UNDERLINE: u32 = 2;

/// Digits the line-number gutter always has room for.
const GUTTER_MIN_DIGITS: u32 = 3;

/// Where an editor sits on a surface and what part of the text it shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EditorView {
    bounds: Rect,
    gutter: bool,
    /// First line shown.
    top: usize,
    /// First column shown.
    left: u32,
    line_height: u32,
    cell_width: u32,
    glyph_height: u32,
    pad: u32,
}

/// Rects of one laid-out view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EditorLayout {
    /// Line-number gutter, when shown.
    pub gutter: Option<Rect>,
    /// Text area: row 0 starts at its top, column 0 at its left.
    pub text: Rect,
}

impl EditorView {
    /// A view filling `bounds`, scrolled to the start, with no gutter.
    pub fn new(theme: &Theme, bounds: Rect) -> Self {
        let body = theme.type_scale.body;
        let (cell_w, cell_h) = theme.font.cell();
        Self {
            bounds,
            gutter: false,
            top: 0,
            left: 0,
            line_height: text::line_height(theme, body).max(1),
            cell_width: cell_w.saturating_mul(body.scale).max(1),
            glyph_height: cell_h.saturating_mul(body.scale),
            pad: theme.spacing.sm,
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

    /// First column shown.
    pub const fn left_column(&self) -> u32 {
        self.left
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
            let width = digits * self.cell_width + 2 * self.pad;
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

    /// Whole columns that fit (at least one).
    pub fn columns<S: AsRef<[u8]> + AsMut<[u8]>>(&self, editor: &Editor<S>) -> u32 {
        (self.layout(editor).text.width / self.cell_width).max(1)
    }

    /// The line shown on visual `row`, if any.
    pub fn row_line<S: AsRef<[u8]> + AsMut<[u8]>>(
        &self,
        editor: &Editor<S>,
        row: u32,
    ) -> Option<usize> {
        let line = self.top + row as usize;
        (line < editor.line_count()).then_some(line)
    }

    /// Scrolls the least distance that puts the cursor on screen. Returns true if it moved.
    pub fn follow_cursor<S: AsRef<[u8]> + AsMut<[u8]>>(&mut self, editor: &Editor<S>) -> bool {
        let before = (self.top, self.left);
        let rows = self.rows(editor) as usize;
        let cols = self.columns(editor);
        let (line, col) = caret(editor);
        self.top = self.top.min(editor.line_count().saturating_sub(rows));
        if line < self.top {
            self.top = line;
        } else if line >= self.top + rows {
            self.top = line + 1 - rows;
        }
        if col < self.left {
            self.left = col;
        } else if col >= self.left + cols {
            self.left = col + 1 - cols;
        }
        (self.top, self.left) != before
    }

    /// Scrolls by `lines` (pointer wheel), clamped so the last page stays full. Returns true
    /// if it moved. The cursor does not move.
    pub fn scroll_by<S: AsRef<[u8]> + AsMut<[u8]>>(
        &mut self,
        editor: &Editor<S>,
        lines: i64,
    ) -> bool {
        let rows = self.rows(editor) as usize;
        let max = editor.line_count().saturating_sub(rows) as i64;
        let top = (self.top as i64 + lines).clamp(0, max) as usize;
        let moved = top != self.top;
        self.top = top;
        moved
    }

    /// The cursor bar's rect on the surface, or `None` while it is scrolled out of view. An
    /// app scrolls its window to keep this visible.
    pub fn cursor_rect<S: AsRef<[u8]> + AsMut<[u8]>>(&self, editor: &Editor<S>) -> Option<Rect> {
        let text = self.layout(editor).text;
        let (line, col) = caret(editor);
        if line < self.top || line >= self.top + self.rows(editor) as usize || col < self.left {
            return None;
        }
        let x = offset(text.x, (col - self.left) * self.cell_width);
        if x >= text.right() {
            return None;
        }
        Some(Rect {
            x,
            y: offset(text.y, (line - self.top) as u32 * self.line_height),
            width: CURSOR_WIDTH,
            height: self.line_height,
        })
    }

    /// The text position under surface point `p`. Above the text it is on the line before
    /// the top one and below it on the line after the last row, so a drag past an edge
    /// scrolls one line per motion.
    pub fn position_at<S: AsRef<[u8]> + AsMut<[u8]>>(&self, editor: &Editor<S>, p: Point) -> usize {
        let text = self.layout(editor).text;
        let last = editor.line_count() - 1;
        let line = if p.y < text.y {
            self.top.saturating_sub(1)
        } else {
            let row = ((p.y - text.y) as u32 / self.line_height) as usize;
            let rows = self.rows(editor) as usize;
            (self.top + row.min(rows)).min(last)
        };
        let dx = i64::from(p.x) - i64::from(text.x);
        let half = (dx.max(0) as u64 * 2 / u64::from(self.cell_width)) as u32;
        editor.position_near(line, half + self.left * 2)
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
        let (cursor_line, cursor_col) = editor.cursor_line_col();
        let preedit_cols = preedit_columns(editor);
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

        for row in 0..self.rows(editor) {
            let Some(line) = self.row_line(editor, row) else {
                break;
            };
            let y = offset(text_rect.y, row * self.line_height);
            if let Some(gutter) = layout.gutter {
                let mut digits_buf = [0u8; 20];
                let number = format_number(line + 1, &mut digits_buf);
                let width = number.len() as u32 * self.cell_width;
                let x = gutter.right() - 1 - self.pad as i32 - width as i32;
                let color = if line == cursor_line {
                    p.text_secondary
                } else {
                    p.text_muted
                };
                canvas.draw_text(
                    t.font,
                    (x, offset(y, glyph_dy)),
                    number,
                    color.premultiplied(),
                );
            }

            let mut area = canvas.with_clip(text_rect);
            let range = editor.line_range(line);
            // On the cursor's line, text at or after the cursor moves right past the preedit.
            let shift = if line == cursor_line { preedit_cols } else { 0 };
            if let Some(sel) = selection.clone() {
                if sel.end > range.start && sel.start <= range.end {
                    let a = sel.start.max(range.start);
                    let b = sel.end.min(range.end);
                    // The cursor is at one end, so the selection is all on one side of it.
                    let moved = if a >= editor.cursor() { shift } else { 0 };
                    let c0 = editor.column_of(line, a) + moved;
                    let mut c1 = editor.column_of(line, b) + moved;
                    if sel.end > range.end {
                        c1 += 1; // the line break is selected too
                    }
                    if c1 > c0 {
                        let x0 = self.column_x(text_rect, c0);
                        let x1 = self.column_x(text_rect, c1);
                        fill(
                            &mut area,
                            Rect {
                                x: x0,
                                y,
                                width: (x1 - x0).max(0) as u32,
                                height: self.line_height,
                            },
                            selection_color,
                        );
                    }
                }
            }

            let mut col = 0u32;
            let mut buf = [0u8; 4];
            for (i, c) in editor.line(line).char_indices() {
                let next = advance(col, c);
                let shown = if range.start + i >= editor.cursor() {
                    col + shift
                } else {
                    col
                };
                if shown >= self.left && c != '\t' {
                    let x = self.column_x(text_rect, shown);
                    if x >= text_rect.right() {
                        break;
                    }
                    area.draw_text(
                        t.font,
                        (x, offset(y, glyph_dy)),
                        c.encode_utf8(&mut buf),
                        text_color.premultiplied(),
                    );
                }
                col = next;
            }

            if shift > 0 {
                let x0 = self.column_x(text_rect, cursor_col.max(self.left));
                let x1 = self.column_x(text_rect, cursor_col + shift);
                fill(
                    &mut area,
                    Rect {
                        x: x0,
                        y: offset(y, self.line_height.saturating_sub(PREEDIT_UNDERLINE)),
                        width: (x1 - x0).max(0) as u32,
                        height: PREEDIT_UNDERLINE,
                    },
                    p.accent_magenta,
                );
                let mut col = cursor_col;
                for c in editor.preedit().chars() {
                    if col >= self.left {
                        let x = self.column_x(text_rect, col);
                        if x >= text_rect.right() {
                            break;
                        }
                        area.draw_text(
                            t.font,
                            (x, offset(y, glyph_dy)),
                            c.encode_utf8(&mut buf),
                            text_color.premultiplied(),
                        );
                    }
                    col = advance(col, c);
                }
            }
        }

        if state.shows_focus() {
            if let Some(cursor) = self.cursor_rect(editor) {
                let mut area = canvas.with_clip(text_rect);
                fill(&mut area, cursor, p.focus_ring);
            }
        }
    }

    fn column_x(&self, text: Rect, col: u32) -> i32 {
        let rel = i64::from(col) - i64::from(self.left);
        (i64::from(text.x) + rel * i64::from(self.cell_width))
            .clamp(i32::MIN.into(), i32::MAX.into()) as i32
    }
}

/// Columns the preedit takes (it holds no tabs, so one per character).
fn preedit_columns<S: AsRef<[u8]> + AsMut<[u8]>>(editor: &Editor<S>) -> u32 {
    editor.preedit().chars().count() as u32
}

/// Where the cursor bar is drawn: the cursor's line and column, after any preedit.
fn caret<S: AsRef<[u8]> + AsMut<[u8]>>(editor: &Editor<S>) -> (usize, u32) {
    let (line, col) = editor.cursor_line_col();
    (line, col + preedit_columns(editor))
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
