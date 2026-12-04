//! The file picker window (#458): its layout, its look and what a point in it hits.
//!
//! The file picker service draws this window; no app does. It lists one folder at a time,
//! with folders first and an entry to go up, and a name field when saving. Everything here is a
//! pure function of a [`PickerView`] and a size, so the service's host tests and the reference
//! renders paint exactly what the service shows.

use clean_slate_graphics::{Point, Rect, Size};
use clean_slate_raster::Canvas;

use crate::layout::{Insets, RectExt};
use crate::paint::fill;
use crate::tokens::TextTone;
use crate::widgets::{Button, Card, CardKind, Text, WidgetState, BUTTON_HEIGHT};
use crate::Style;

/// The window's size.
pub const PICKER_SIZE: Size = Size {
    width: 520,
    height: 480,
};

/// Rows the list shows at once.
pub const PICKER_ROWS: usize = 7;

/// Height of one list row.
const ROW_HEIGHT: u32 = 30;
/// Height of a line of body text.
const LINE_HEIGHT: u32 = 22;
/// Height of the heading.
const HEADING_HEIGHT: u32 = 34;
/// Width of each button.
const BUTTON_WIDTH: u32 = 104;
/// Width of the open-with button (#459), which carries a longer label.
const OPEN_WITH_WIDTH: u32 = 168;

/// The open-with button's label (#459): the file action that starts Documents with the
/// selected file instead of handing it to the app that asked.
pub const OPEN_WITH_LABEL: &str = "Open in Documents";

/// What the picker was asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PickerKind {
    /// Pick an existing file.
    Open,
    /// Name a new file.
    Save,
}

impl PickerKind {
    /// The window's heading.
    pub const fn heading(self) -> &'static str {
        match self {
            Self::Open => "Open a file",
            Self::Save => "Save a new file",
        }
    }

    /// The confirm button's label.
    pub const fn confirm(self) -> &'static str {
        match self {
            Self::Open => "Open",
            Self::Save => "Save",
        }
    }
}

/// One shown row of the list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PickerRow<'a> {
    /// The entry's name, or `..` for the way up.
    pub name: &'a str,
    /// A folder (or the way up): choosing it opens it.
    pub folder: bool,
}

/// What the window shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PickerView<'a> {
    /// Open or save.
    pub kind: PickerKind,
    /// Where the list is, as the person reads it (`Home / Documents`).
    pub location: &'a str,
    /// The rows in view, at most [`PICKER_ROWS`].
    pub rows: &'a [PickerRow<'a>],
    /// The highlighted row, an index into `rows`.
    pub selected: Option<usize>,
    /// Save: the name typed so far.
    pub name: &'a str,
    /// Save: whether typing goes to the name field (else the list).
    pub name_focused: bool,
    /// A line under the list: why the last choice did not go through, or what to do.
    pub message: Option<&'a str>,
    /// Whether the confirm button does anything now.
    pub can_confirm: bool,
    /// Open: whether the open-with button (#459) does anything now (a file is selected).
    pub can_open_with: bool,
}

/// Where everything is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PickerLayout {
    /// The whole window.
    pub bounds: Rect,
    /// The heading.
    pub heading: Rect,
    /// The line saying what the app gets.
    pub notice: Rect,
    /// The current folder's path.
    pub location: Rect,
    /// The list's card.
    pub list: Rect,
    /// Each row's slot in the list.
    pub rows: [Rect; PICKER_ROWS],
    /// Save: the name field (zero-sized when opening).
    pub name_field: Rect,
    /// The message line.
    pub message: Rect,
    /// The cancel button.
    pub cancel: Rect,
    /// The open or save button.
    pub confirm: Rect,
    /// Open: the open-with button (#459), at the left of the button row (zero-sized when
    /// saving).
    pub open_with: Rect,
}

/// What a point hits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PickerTarget {
    /// The row at this index of the view's rows.
    Row(usize),
    /// The name field.
    NameField,
    /// Cancel.
    Cancel,
    /// Open or save.
    Confirm,
    /// Open: the open-with button (#459).
    OpenWith,
}

/// The line under the heading: the app gets the one file chosen, nothing else.
pub const NOTICE: &str = "The app gets only the file you choose here.";

/// Lays the window out at `size` for `kind`.
pub fn layout(style: Style<'_>, size: Size, kind: PickerKind) -> PickerLayout {
    let t = style.theme;
    let bounds = Rect {
        x: 0,
        y: 0,
        width: size.width,
        height: size.height,
    };
    let inner = bounds.inset(Insets::uniform(t.spacing.lg));
    let (heading, rest) = inner.split_top(HEADING_HEIGHT);
    let (notice, rest) = rest.split_top(LINE_HEIGHT);
    let (_, rest) = rest.split_top(t.spacing.sm);
    let (location, rest) = rest.split_top(LINE_HEIGHT);
    let (_, rest) = rest.split_top(t.spacing.sm);
    let (rest, button_row) = split_bottom(rest, BUTTON_HEIGHT);
    let (rest, _) = split_bottom(rest, t.spacing.sm);
    let (rest, message) = split_bottom(rest, LINE_HEIGHT);
    let (rest, name_field) = match kind {
        PickerKind::Save => {
            let (rest, field) = split_bottom(rest, BUTTON_HEIGHT);
            let (rest, _) = split_bottom(rest, t.spacing.sm);
            (rest, field)
        }
        PickerKind::Open => (
            rest,
            Rect {
                width: 0,
                height: 0,
                ..rest
            },
        ),
    };
    let list = rest;
    let rows_area = list.inset(Insets::uniform(t.spacing.xs));
    let mut rows = [Rect {
        x: rows_area.x,
        y: rows_area.y,
        width: 0,
        height: 0,
    }; PICKER_ROWS];
    let mut area = rows_area;
    for row in rows.iter_mut() {
        let (slot, after) = area.split_top(ROW_HEIGHT);
        *row = slot;
        area = after;
    }
    let (rest, confirm) = button_row.split_right(BUTTON_WIDTH);
    let (rest, _) = rest.split_right(t.spacing.sm);
    let (_, cancel) = rest.split_right(BUTTON_WIDTH);
    let open_with = match kind {
        PickerKind::Open => button_row.split_left(OPEN_WITH_WIDTH).0,
        PickerKind::Save => Rect {
            width: 0,
            height: 0,
            ..button_row
        },
    };
    PickerLayout {
        bounds,
        heading,
        notice,
        location,
        list,
        rows,
        name_field,
        message,
        cancel,
        confirm,
        open_with,
    }
}

/// The bottom `height` pixels of `r` and the remainder (remainder first).
fn split_bottom(r: Rect, height: u32) -> (Rect, Rect) {
    let h = height.min(r.height);
    r.split_top(r.height - h)
}

/// Paints the whole window (clipped to the canvas clip).
pub fn paint(canvas: &mut Canvas<'_>, style: Style<'_>, layout: &PickerLayout, view: &PickerView) {
    let t = style.theme;
    fill(canvas, layout.bounds, t.palette.surface);
    Text::title(view.kind.heading()).paint(canvas, style, layout.heading);
    Text::caption(NOTICE)
        .with_tone(TextTone::Secondary)
        .paint(canvas, style, layout.notice);
    Text::body(view.location)
        .with_tone(TextTone::Secondary)
        .paint(canvas, style, layout.location);
    let list_state = WidgetState {
        focused: !view.name_focused,
        ..WidgetState::REST
    };
    Card::new()
        .with_kind(CardKind::Inset)
        .paint(canvas, style, layout.list, list_state);
    if view.rows.is_empty() {
        Text::body("This folder is empty.")
            .with_tone(TextTone::Muted)
            .paint(canvas, style, layout.rows[0].inset(row_insets(style)));
    }
    for (index, row) in view.rows.iter().take(PICKER_ROWS).enumerate() {
        let slot = layout.rows[index];
        if view.selected == Some(index) {
            Card {
                kind: CardKind::Inset,
                title: None,
                selected: true,
            }
            .paint(canvas, style, slot, WidgetState::REST);
        }
        let (tone, kind) = if row.folder {
            (TextTone::Primary, "Folder")
        } else {
            (TextTone::Secondary, "File")
        };
        let inner = slot.inset(row_insets(style));
        let (name, kind_slot) = inner.split_right(64);
        Text::body(row.name)
            .with_tone(TextTone::Primary)
            .paint(canvas, style, name);
        Text::caption(if row.name == ".." { "Up" } else { kind })
            .with_tone(tone)
            .paint(canvas, style, kind_slot);
    }
    if view.kind == PickerKind::Save {
        let field_state = WidgetState {
            focused: view.name_focused,
            ..WidgetState::REST
        };
        Card::new()
            .with_kind(CardKind::Inset)
            .paint(canvas, style, layout.name_field, field_state);
        let inner = layout.name_field.inset(row_insets(style));
        let (label, value) = inner.split_left(56);
        Text::body("Name")
            .with_tone(TextTone::Secondary)
            .paint(canvas, style, label);
        if view.name.is_empty() && !view.name_focused {
            Text::body("Type a name")
                .with_tone(TextTone::Muted)
                .paint(canvas, style, value);
        } else {
            let mut shown = [0u8; 40];
            let text = with_caret(&mut shown, view.name, view.name_focused);
            Text::body(text).paint(canvas, style, value);
        }
    }
    if let Some(message) = view.message {
        Text::caption(message)
            .with_tone(TextTone::Secondary)
            .paint(canvas, style, layout.message);
    }
    Button::new("Cancel").paint(canvas, style, layout.cancel, WidgetState::REST);
    let confirm_state = WidgetState {
        disabled: !view.can_confirm,
        ..WidgetState::REST
    };
    Button::primary(view.kind.confirm()).paint(canvas, style, layout.confirm, confirm_state);
    if view.kind == PickerKind::Open {
        let open_with_state = WidgetState {
            disabled: !view.can_open_with,
            ..WidgetState::REST
        };
        Button::new(OPEN_WITH_LABEL).paint(canvas, style, layout.open_with, open_with_state);
    }
}

fn row_insets(style: Style<'_>) -> Insets {
    Insets::symmetric(style.theme.spacing.sm, style.theme.spacing.xs)
}

/// `name` and, when focused, a caret, in `buf`; cut at a character boundary to fit.
fn with_caret<'b>(buf: &'b mut [u8; 40], name: &str, caret: bool) -> &'b str {
    let room = buf.len() - usize::from(caret);
    let mut end = name.len().min(room);
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    buf[..end].copy_from_slice(&name.as_bytes()[..end]);
    if caret {
        buf[end] = b'_';
        end += 1;
    }
    core::str::from_utf8(&buf[..end]).unwrap_or("")
}

/// What `point` hits, for a view with `rows` rows.
pub fn hit(
    layout: &PickerLayout,
    kind: PickerKind,
    rows: usize,
    point: Point,
) -> Option<PickerTarget> {
    if layout.confirm.contains(point) {
        return Some(PickerTarget::Confirm);
    }
    if layout.cancel.contains(point) {
        return Some(PickerTarget::Cancel);
    }
    if kind == PickerKind::Open && layout.open_with.contains(point) {
        return Some(PickerTarget::OpenWith);
    }
    if kind == PickerKind::Save && layout.name_field.contains(point) {
        return Some(PickerTarget::NameField);
    }
    layout
        .rows
        .iter()
        .take(rows.min(PICKER_ROWS))
        .position(|slot| slot.contains(point))
        .map(PickerTarget::Row)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{QualityTier, CLEAN_SLATE_DARK};
    use clean_slate_graphics::{BufferLayout, PixelFormat};

    fn style() -> Style<'static> {
        Style::new(&CLEAN_SLATE_DARK, QualityTier::Q0)
    }

    fn center(r: Rect) -> Point {
        Point {
            x: r.x + (r.width / 2) as i32,
            y: r.y + (r.height / 2) as i32,
        }
    }

    #[test]
    fn the_layout_stays_inside_the_window_and_parts_do_not_overlap() {
        for kind in [PickerKind::Open, PickerKind::Save] {
            let l = layout(style(), PICKER_SIZE, kind);
            let inside = |r: Rect| {
                r.x >= 0
                    && r.y >= 0
                    && r.right() <= PICKER_SIZE.width as i32
                    && r.bottom() <= PICKER_SIZE.height as i32
            };
            for r in [
                l.heading, l.notice, l.location, l.list, l.message, l.cancel, l.confirm,
            ] {
                assert!(inside(r) && r.width > 0 && r.height > 0, "{r:?}");
            }
            for row in l.rows {
                assert!(row.height == ROW_HEIGHT && row.bottom() <= l.list.bottom());
            }
            assert!(l.list.bottom() <= l.message.y);
            assert!(l.cancel.right() <= l.confirm.x);
            match kind {
                PickerKind::Save => {
                    assert!(l.name_field.height > 0 && l.list.bottom() <= l.name_field.y);
                    assert_eq!(l.open_with.width, 0);
                }
                PickerKind::Open => {
                    assert_eq!(l.name_field.height, 0);
                    // #459: the open-with button sits left of Cancel, on the button row.
                    assert!(inside(l.open_with) && l.open_with.width > 0);
                    assert!(l.open_with.right() < l.cancel.x);
                    assert_eq!(l.open_with.y, l.cancel.y);
                }
            }
        }
    }

    #[test]
    fn points_hit_rows_buttons_and_the_name_field() {
        let l = layout(style(), PICKER_SIZE, PickerKind::Save);
        assert_eq!(
            hit(&l, PickerKind::Save, 3, center(l.rows[2])),
            Some(PickerTarget::Row(2))
        );
        assert_eq!(
            hit(&l, PickerKind::Save, 2, center(l.rows[2])),
            None,
            "no such row"
        );
        assert_eq!(
            hit(&l, PickerKind::Save, 0, center(l.confirm)),
            Some(PickerTarget::Confirm)
        );
        assert_eq!(
            hit(&l, PickerKind::Save, 0, center(l.cancel)),
            Some(PickerTarget::Cancel)
        );
        assert_eq!(
            hit(&l, PickerKind::Save, 0, center(l.name_field)),
            Some(PickerTarget::NameField)
        );
        let open = layout(style(), PICKER_SIZE, PickerKind::Open);
        assert_eq!(hit(&open, PickerKind::Open, 0, center(open.heading)), None);
        // #459: the open-with button, when opening only.
        assert_eq!(
            hit(&open, PickerKind::Open, 0, center(open.open_with)),
            Some(PickerTarget::OpenWith)
        );
        assert_ne!(
            hit(&l, PickerKind::Save, 0, center(open.open_with)),
            Some(PickerTarget::OpenWith)
        );
    }

    /// #459: the open-with label fits its button.
    #[test]
    fn the_open_with_label_fits_its_button() {
        let theme = style().theme;
        let width = crate::text::measure(theme, theme.type_scale.body, OPEN_WITH_LABEL).width;
        let open = layout(style(), PICKER_SIZE, PickerKind::Open);
        assert!(width + 16 <= open.open_with.width, "{width}");
    }

    #[test]
    fn painting_is_a_pure_function_of_the_view() {
        let rows = [
            PickerRow {
                name: "..",
                folder: true,
            },
            PickerRow {
                name: "Documents",
                folder: true,
            },
            PickerRow {
                name: "notes.txt",
                folder: false,
            },
        ];
        let view = PickerView {
            kind: PickerKind::Save,
            location: "Home",
            rows: &rows,
            selected: Some(2),
            name: "letter.txt",
            name_focused: true,
            message: Some("That name is taken."),
            can_confirm: true,
            can_open_with: false,
        };
        let buffer =
            BufferLayout::packed(PICKER_SIZE.width, PICKER_SIZE.height, PixelFormat::Xrgb8888)
                .unwrap();
        let render = || {
            let mut bytes = vec![0u8; buffer.byte_len()];
            let mut canvas = Canvas::new(&mut bytes, buffer).unwrap();
            let l = layout(style(), PICKER_SIZE, view.kind);
            paint(&mut canvas, style(), &l, &view);
            bytes
        };
        let first = render();
        assert_eq!(first, render());
        let other = PickerView {
            selected: Some(1),
            ..view
        };
        let mut bytes = vec![0u8; buffer.byte_len()];
        let mut canvas = Canvas::new(&mut bytes, buffer).unwrap();
        paint(
            &mut canvas,
            style(),
            &layout(style(), PICKER_SIZE, other.kind),
            &other,
        );
        assert_ne!(first, bytes, "the selection shows");
    }

    #[test]
    fn the_caret_fits_and_never_splits_a_character() {
        let mut buf = [0u8; 40];
        assert_eq!(with_caret(&mut buf, "abc", true), "abc_");
        let long = "é".repeat(30);
        let shown = with_caret(&mut buf, &long, true);
        assert!(shown.ends_with('_') && shown.len() <= 40);
    }
}
