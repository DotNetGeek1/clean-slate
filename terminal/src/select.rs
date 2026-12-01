//! A text selection over the view's grid (#460), made by dragging with the left button, for
//! Ctrl+Shift+C to copy.
//!
//! It is the run of cells from the cell the drag started on to the cell it is over now,
//! inclusive, in reading order, in view coordinates. Anything that moves the view's text
//! under it (output, typing, scrolling the view) ends it, so it always covers what is shown.
//! A click without a drag selects nothing.

use alloc::string::String;

use crate::screen::{Screen, COLS, ROWS};

/// A cell of the view: (row, column).
pub type CellPos = (usize, usize);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Selection {
    anchor: CellPos,
    head: CellPos,
}

impl Selection {
    /// A selection of the one cell `at`, while the drag has not moved yet.
    pub const fn at(at: CellPos) -> Self {
        Self {
            anchor: at,
            head: at,
        }
    }

    /// Moves the end the drag holds to `at`.
    pub fn extend(&mut self, at: CellPos) {
        self.head = at;
    }

    /// Whether the drag has left the cell it started on.
    pub fn is_empty(&self) -> bool {
        self.anchor == self.head
    }

    /// The first and last cell, in reading order.
    pub fn bounds(&self) -> (CellPos, CellPos) {
        if self.anchor <= self.head {
            (self.anchor, self.head)
        } else {
            (self.head, self.anchor)
        }
    }

    pub fn contains(&self, row: usize, col: usize) -> bool {
        let (start, end) = self.bounds();
        (start..=end).contains(&(row, col))
    }

    /// View rows the selection covers, as a bit set.
    pub fn rows(&self) -> u32 {
        let (start, end) = self.bounds();
        (start.0..=end.0.min(ROWS - 1)).fold(0, |rows, row| rows | 1 << row)
    }

    /// The selected text of `screen`'s view: each row's cells with trailing blanks removed,
    /// rows joined by `\n`.
    pub fn text(&self, screen: &Screen) -> String {
        let (start, end) = self.bounds();
        let mut text = String::new();
        for row in start.0..=end.0.min(ROWS - 1) {
            let first = if row == start.0 { start.1 } else { 0 };
            let last = if row == end.0 { end.1 } else { COLS - 1 };
            let cells = &screen.view_row(row)[first..=last.min(COLS - 1)];
            let used = cells
                .iter()
                .rposition(|cell| cell.ch != ' ')
                .map_or(0, |i| i + 1);
            if row != start.0 {
                text.push('\n');
            }
            text.extend(cells[..used].iter().map(|cell| cell.ch));
        }
        text
    }
}
