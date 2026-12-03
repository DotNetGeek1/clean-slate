//! The window's layout and painting, with the `ui` crate's tokens on the dark theme at Q0
//! (the window is opaque).
//!
//! ```text
//! +-- sidebar (152) --+-- page -------------------------------------------+
//! | Settings          | Keyboard                                          |
//! | > Keyboard        | Layout for typed text, in every app.              |
//! |   Display         | (*) English (US)                               us |
//! |   Text size       | ( ) English (UK)                               uk |
//! |                   | ...                                               |
//! |                   |---------------------------------------------------|
//! |                   | status: what the last choice did                  |
//! +-------------------+---------------------------------------------------+
//! ```
//!
//! Every text role is drawn at the chosen text size's scale (#473): 13 px, or the 26 px strike
//! for Large, so the rows grow with it. The display page puts its sizes in
//! [`MODE_COLUMNS`](crate::app::MODE_COLUMNS) columns. Painting is a pure function of the
//! [`App`], so every change repaints the window whole.

use clean_slate_graphics::{Point, Rect, Size};
use clean_slate_raster::Canvas;
use clean_slate_ui::layout::RectExt;
use clean_slate_ui::paint::{fill, fill_rounded, stroke_rounded, Corners};
use clean_slate_ui::text;
use clean_slate_ui::tokens::{Rgba, TextStyle};
use clean_slate_ui::widgets::{Button as UiButton, Card, WidgetState, BUTTON_HEIGHT};

use crate::app::{App, Modes, Page, Target, Tone, MODE_COLUMNS, THEME};
use crate::record::TextSize;

pub const WINDOW_SIZE: Size = Size {
    width: 560,
    height: 440,
};
pub const SIDEBAR_WIDTH: u32 = 152;
const PAD: u32 = 8;
pub const STATUS_HEIGHT: u32 = 28;
const PAGE_X: i32 = SIDEBAR_WIDTH as i32 + 1;
const PAGE_WIDTH: u32 = WINDOW_SIZE.width - SIDEBAR_WIDTH - 1;

pub const fn whole() -> Rect {
    Rect {
        x: 0,
        y: 0,
        width: WINDOW_SIZE.width,
        height: WINDOW_SIZE.height,
    }
}

/// `base` at the text size's scale (the 39 px strike is the largest).
pub fn scaled(size: TextSize, base: TextStyle) -> TextStyle {
    TextStyle {
        scale: (base.scale * size.scale()).min(3),
        ..base
    }
}

fn heading(size: TextSize) -> TextStyle {
    scaled(size, THEME.type_scale.heading)
}

fn body(size: TextSize) -> TextStyle {
    scaled(size, THEME.type_scale.body)
}

fn caption(size: TextSize) -> TextStyle {
    scaled(size, THEME.type_scale.caption)
}

/// One row of a list: a body line with room around it, less at Large so the display page's
/// sixteen sizes (`MAX_OFFERED_MODES`) still fit above the status line.
pub fn row_height(size: TextSize) -> u32 {
    let room = match size {
        TextSize::Standard => 12,
        TextSize::Large => 6,
    };
    text::glyph_height(THEME, body(size)) + room
}

fn header_height(size: TextSize) -> u32 {
    text::glyph_height(THEME, heading(size)) + 3 * PAD
}

/// Page `page`'s entry in the sidebar.
pub fn page_rect(size: TextSize, page: Page) -> Rect {
    let index = Page::ALL.iter().position(|&p| p == page).unwrap_or(0) as u32;
    Rect {
        x: 0,
        y: (header_height(size) + index * row_height(size)) as i32,
        width: SIDEBAR_WIDTH,
        height: row_height(size),
    }
}

/// Where the page's options start: under its title and description.
fn list_top(size: TextSize) -> i32 {
    (2 * PAD
        + text::line_height(THEME, heading(size))
        + text::line_height(THEME, caption(size))
        + PAD) as i32
}

/// The status line at the page's foot.
pub const fn status_rect() -> Rect {
    Rect {
        x: PAGE_X,
        y: (WINDOW_SIZE.height - STATUS_HEIGHT) as i32,
        width: PAGE_WIDTH,
        height: STATUS_HEIGHT,
    }
}

/// Option `index` of `page`: one column, or [`MODE_COLUMNS`] on the display page.
pub fn choice_rect(size: TextSize, page: Page, index: usize) -> Rect {
    let columns = if page == Page::Display {
        MODE_COLUMNS
    } else {
        1
    };
    let width = (PAGE_WIDTH - 2 * PAD) / columns as u32;
    let (row, column) = ((index / columns) as u32, (index % columns) as u32);
    Rect {
        x: PAGE_X + (PAD + column * width) as i32,
        y: list_top(size) + (row * row_height(size)) as i32,
        width,
        height: row_height(size),
    }
}

/// What is under `p`.
pub fn target_at(app: &App, p: Point) -> Option<Target> {
    // While a new display mode waits to be kept, only the confirmation's buttons act.
    if app.confirm().is_some() {
        return [Target::Keep, Target::Revert]
            .into_iter()
            .find(|&target| confirm_button_rect(target).is_some_and(|r| r.contains(p)));
    }
    let size = app.text_size();
    if let Some(&page) = Page::ALL
        .iter()
        .find(|&&page| page_rect(size, page).contains(p))
    {
        return Some(Target::Page(page));
    }
    (0..app.choice_count(app.page()))
        .find(|&index| {
            let r = choice_rect(size, app.page(), index);
            r.contains(p) && r.bottom() <= status_rect().y
        })
        .map(Target::Choice)
}

/// Paints the whole window.
pub fn paint(canvas: &mut Canvas<'_>, app: &App) {
    let p = &THEME.palette;
    fill(canvas, whole(), p.surface_sunken);
    paint_sidebar(canvas, app);
    fill(
        canvas,
        Rect {
            x: SIDEBAR_WIDTH as i32,
            y: 0,
            width: 1,
            height: WINDOW_SIZE.height,
        },
        p.border_subtle,
    );
    paint_page(canvas, app);
    paint_status(canvas, app);
    paint_confirm(canvas, app);
}

const CONFIRM_SIZE: Size = Size {
    width: 344,
    height: 136,
};
const CONFIRM_BUTTON_WIDTH: u32 = 96;

/// The "Keep this display mode?" card, over the middle of the page. It keeps 13 px text at
/// either text size so it fits the smallest output.
pub const fn confirm_rect() -> Rect {
    Rect {
        x: PAGE_X + ((PAGE_WIDTH - CONFIRM_SIZE.width) / 2) as i32,
        y: ((WINDOW_SIZE.height - CONFIRM_SIZE.height) / 2) as i32,
        width: CONFIRM_SIZE.width,
        height: CONFIRM_SIZE.height,
    }
}

/// The confirmation's Keep (right) and Revert (left of it) buttons.
pub fn confirm_button_rect(target: Target) -> Option<Rect> {
    let card = confirm_rect();
    let from_right = match target {
        Target::Keep => 1,
        Target::Revert => 2,
        _ => return None,
    };
    Some(Rect {
        x: card.right()
            - (2 * PAD + from_right * CONFIRM_BUTTON_WIDTH + (from_right - 1) * PAD) as i32,
        y: card.bottom() - (2 * PAD + BUTTON_HEIGHT) as i32,
        width: CONFIRM_BUTTON_WIDTH,
        height: BUTTON_HEIGHT,
    })
}

fn paint_confirm(canvas: &mut Canvas<'_>, app: &App) {
    let Some(confirm) = app.confirm() else {
        return;
    };
    let t = THEME;
    let p = &t.palette;
    let style = clean_slate_ui::quality::Style::new(t, clean_slate_ui::quality::QualityTier::Q0);
    let content = Card::new().paint(canvas, style, confirm_rect(), WidgetState::REST);
    let heading = t.type_scale.heading;
    text::draw_fitted(
        canvas,
        t,
        Point {
            x: content.x,
            y: content.y,
        },
        "Keep this display mode?",
        heading,
        p.text_primary,
        content.width,
    );
    let mut detail = crate::text::Text::<64>::new();
    let _ = core::fmt::Write::write_fmt(
        &mut detail,
        format_args!(
            "Going back to {} x {} in {} s",
            confirm.previous.width,
            confirm.previous.height,
            app.seconds_left()
        ),
    );
    text::draw_fitted(
        canvas,
        t,
        Point {
            x: content.x,
            y: content.y + text::line_height(t, heading) as i32 + 4,
        },
        detail.as_str(),
        t.type_scale.caption,
        p.text_secondary,
        content.width,
    );
    for (target, label) in [(Target::Revert, "Revert"), (Target::Keep, "Keep")] {
        let Some(bounds) = confirm_button_rect(target) else {
            continue;
        };
        let state = if app.hover() == Some(target) {
            WidgetState::HOVERED
        } else {
            WidgetState::REST
        };
        let button = if target == Target::Keep {
            UiButton::primary(label)
        } else {
            UiButton::new(label)
        };
        button.paint(canvas, style, bounds, state);
    }
}

fn paint_sidebar(canvas: &mut Canvas<'_>, app: &App) {
    let t = THEME;
    let p = &t.palette;
    let size = app.text_size();
    fill(
        canvas,
        Rect {
            x: 0,
            y: 0,
            width: SIDEBAR_WIDTH,
            height: WINDOW_SIZE.height,
        },
        p.surface,
    );
    text::draw_fitted(
        canvas,
        t,
        Point {
            x: (2 * PAD) as i32,
            y: (2 * PAD) as i32,
        },
        "Settings",
        heading(size),
        p.text_primary,
        SIDEBAR_WIDTH - 3 * PAD,
    );
    let glyph = text::glyph_height(t, body(size));
    for page in Page::ALL {
        let row = page_rect(size, page);
        let shown = page == app.page();
        if shown {
            fill(canvas, row, p.surface_raised);
            fill(canvas, Rect { width: 2, ..row }, p.accent_cyan);
        } else if app.hover() == Some(Target::Page(page)) {
            fill(canvas, row, p.control_hover);
        }
        text::draw_fitted(
            canvas,
            t,
            Point {
                x: (2 * PAD) as i32,
                y: row.y + ((row.height - glyph) / 2) as i32,
            },
            page.label(),
            body(size),
            if shown {
                p.text_primary
            } else {
                p.text_secondary
            },
            SIDEBAR_WIDTH - 3 * PAD,
        );
    }
}

/// The page's one-line description.
fn description(app: &App) -> &'static str {
    match app.page() {
        Page::Keyboard => "Layout for typed text, in every app.",
        Page::Display => match app.modes_state() {
            Modes::Waiting => "Asking the display for its sizes.",
            Modes::Listed => "Output size. Applies to the whole desktop.",
            Modes::Unavailable => "The display gave no list of sizes.",
        },
        Page::Text => "Text in this window.",
    }
}

fn paint_page(canvas: &mut Canvas<'_>, app: &App) {
    let t = THEME;
    let p = &t.palette;
    let size = app.text_size();
    let x = PAGE_X + (2 * PAD) as i32;
    let room = PAGE_WIDTH - 4 * PAD;
    text::draw_fitted(
        canvas,
        t,
        Point {
            x,
            y: (2 * PAD) as i32,
        },
        app.page().label(),
        heading(size),
        p.text_primary,
        room,
    );
    text::draw_fitted(
        canvas,
        t,
        Point {
            x,
            y: (2 * PAD + text::line_height(t, heading(size))) as i32,
        },
        description(app),
        caption(size),
        p.text_muted,
        room,
    );
    let page = app.page();
    for index in 0..app.choice_count(page) {
        let row = choice_rect(size, page, index);
        // Rows past the status line are not drawn; the codec caps the list at 16 sizes, which
        // fit at both text sizes.
        if row.bottom() > status_rect().y {
            break;
        }
        paint_choice(canvas, app, page, index, row);
    }
    if page == Page::Text {
        paint_text_note(canvas, app);
    }
}

fn paint_choice(canvas: &mut Canvas<'_>, app: &App, page: Page, index: usize, row: Rect) {
    let t = THEME;
    let p = &t.palette;
    let size = app.text_size();
    let Some(choice) = app.choice(page, index) else {
        return;
    };
    if app.hover() == Some(Target::Choice(index)) && choice.enabled {
        fill_rounded(canvas, row, t.radius.sm, Corners::ALL, p.control_hover);
    }
    if app.focused() && app.focus() == index {
        stroke_rounded(
            canvas,
            row,
            t.radius.sm,
            Corners::ALL,
            t.stroke.focus,
            p.focus_ring,
        );
    }
    let glyph = text::glyph_height(t, body(size));
    let dot = radio_size(size);
    let radio = radio_rect(row, dot);
    let ring = if choice.enabled {
        p.border_strong
    } else {
        p.border_subtle
    };
    fill_rounded(canvas, radio, dot / 2, Corners::ALL, ring);
    fill_rounded(
        canvas,
        radio.shrink(2),
        dot / 2 - 2,
        Corners::ALL,
        p.surface_sunken,
    );
    if choice.selected {
        fill_rounded(
            canvas,
            radio.shrink(dot / 4),
            dot / 4,
            Corners::ALL,
            p.accent_cyan,
        );
    }
    let label_x = radio.right() + PAD as i32;
    let y = row.y + ((row.height - glyph) / 2) as i32;
    let detail_style = caption(size);
    let detail_width = text::measure(t, detail_style, choice.detail.as_str()).width;
    let label_room = (row.right() - label_x) as u32 - 2 * PAD - detail_width;
    let label_color: Rgba = if !choice.enabled {
        p.text_disabled
    } else if choice.selected {
        p.text_primary
    } else {
        p.text_secondary
    };
    text::draw_fitted(
        canvas,
        t,
        Point { x: label_x, y },
        choice.label.as_str(),
        body(size),
        label_color,
        label_room,
    );
    text::draw(
        canvas,
        t,
        Point {
            x: row.right() - (PAD + detail_width) as i32,
            y: y + (glyph.saturating_sub(text::glyph_height(t, detail_style))) as i32,
        },
        choice.detail.as_str(),
        detail_style,
        p.text_muted,
    );
}

/// The radio dot's side at `size`.
pub fn radio_size(size: TextSize) -> u32 {
    match size {
        TextSize::Standard => 12,
        TextSize::Large => 20,
    }
}

/// The radio dot of the option in `row`.
pub fn radio_rect(row: Rect, dot: u32) -> Rect {
    Rect {
        x: row.x + PAD as i32,
        y: row.y + ((row.height - dot) / 2) as i32,
        width: dot,
        height: dot,
    }
}

/// What the text size does and does not reach, under the options.
fn paint_text_note(canvas: &mut Canvas<'_>, app: &App) {
    let t = THEME;
    let p = &t.palette;
    let size = app.text_size();
    let last = choice_rect(size, Page::Text, TextSize::ALL.len() - 1);
    let style = caption(size);
    let line = text::line_height(t, style) as i32;
    let lines = ["Only this window changes;", "other apps stay at 13 px."];
    for (index, label) in lines.into_iter().enumerate() {
        text::draw_fitted(
            canvas,
            t,
            Point {
                x: PAGE_X + (2 * PAD) as i32,
                y: last.bottom() + PAD as i32 + index as i32 * line,
            },
            label,
            style,
            p.text_muted,
            PAGE_WIDTH - 4 * PAD,
        );
    }
}

fn paint_status(canvas: &mut Canvas<'_>, app: &App) {
    let t = THEME;
    let p = &t.palette;
    let bar = status_rect();
    fill(canvas, bar, p.surface);
    fill(canvas, Rect { height: 1, ..bar }, p.border_subtle);
    // The status line keeps 13 px text, so a 26 px notice never outgrows it.
    let style = t.type_scale.caption;
    let glyph = text::glyph_height(t, style);
    let point = Point {
        x: bar.x + (2 * PAD) as i32,
        y: bar.y + ((STATUS_HEIGHT - glyph) / 2) as i32,
    };
    let (message, color) = match app.notice() {
        Some(notice) => (
            notice.text.as_str(),
            match notice.tone {
                Tone::Info => p.text_secondary,
                Tone::Warning => p.warning,
            },
        ),
        None => ("Changes apply at once and are kept.", p.text_muted),
    };
    text::draw_fitted(canvas, t, point, message, style, color, bar.width - 4 * PAD);
}
