//! The window's layout and painting, with the `ui` crate's tokens and widgets on the dark
//! theme at Q0 (the window is opaque).
//!
//! ```text
//! +-- sidebar (240) ---------+-- main -------------------------------------------+
//! | Documents          3/15  | name  •         [Open other] [Save copy]   [Save] |
//! |--------------------------|---------------------------------------------------|
//! | > notes            1.2K  |  1 | the editor (#413), line numbers on the left   |
//! |   todo               88B |  2 |                                               |
//! |                          |                                                   |
//! | [New] [Rename] [Delete]  | status line: saved, read-only, errors             |
//! +--------------------------+---------------------------------------------------+
//! ```
//!
//! A file opened from elsewhere (#460) has a caption after its name (`from elsewhere`) and no
//! row in the list. A prompt is a card over the middle of the window. Painting is a pure function of the
//! [`App`], so every change repaints the window whole.

use core::fmt::Write;

use clean_slate_graphics::{Point, Rect, Size};
use clean_slate_raster::Canvas;
use clean_slate_ui::layout::RectExt;
use clean_slate_ui::paint::{fill, fill_rounded, Corners};
use clean_slate_ui::quality::{QualityTier, Style};
use clean_slate_ui::text;
use clean_slate_ui::tokens::Rgba;
use clean_slate_ui::widgets::{Button as UiButton, Card, WidgetState, BUTTON_HEIGHT};

use crate::app::{App, Button, OpenFile, Prompt, Target, Tone, THEME};
use crate::text::Text;

pub const WINDOW_SIZE: Size = Size {
    width: 720,
    height: 440,
};
pub const SIDEBAR_WIDTH: u32 = 240;
const PAD: u32 = 8;
const HEADER_HEIGHT: u32 = 40;
/// One row of the file list: a body line.
pub const ROW_HEIGHT: u32 = 22;
const LIST_TOP: u32 = HEADER_HEIGHT + 4;
const SIDE_BUTTON_WIDTH: u32 = 72;
const SIDE_BUTTON_GAP: u32 = 4;
/// The title bar over the editor.
pub const BAR_HEIGHT: u32 = 48;
pub const STATUS_HEIGHT: u32 = 24;
const SAVE_WIDTH: u32 = 72;
const SAVE_COPY_WIDTH: u32 = 88;
const OPEN_OTHER_WIDTH: u32 = 96;
/// Between the title bar's buttons.
const BAR_GAP: u32 = 4;
const DOT: u32 = 8;
const PROMPT_SIZE: Size = Size {
    width: 384,
    height: 136,
};
const PROMPT_BUTTON_WIDTH: u32 = 88;

const MAIN_X: i32 = SIDEBAR_WIDTH as i32 + 1;
const MAIN_WIDTH: u32 = WINDOW_SIZE.width - SIDEBAR_WIDTH - 1;

pub fn style() -> Style<'static> {
    Style::new(THEME, QualityTier::Q0)
}

pub const fn whole() -> Rect {
    Rect {
        x: 0,
        y: 0,
        width: WINDOW_SIZE.width,
        height: WINDOW_SIZE.height,
    }
}

pub const fn sidebar_rect() -> Rect {
    Rect {
        x: 0,
        y: 0,
        width: SIDEBAR_WIDTH,
        height: WINDOW_SIZE.height,
    }
}

/// Row `index` of the file list.
pub const fn row_rect(index: usize) -> Rect {
    Rect {
        x: 0,
        y: (LIST_TOP + index as u32 * ROW_HEIGHT) as i32,
        width: SIDEBAR_WIDTH,
        height: ROW_HEIGHT,
    }
}

/// Where `button` is; prompt buttons are where the open prompt puts them.
pub fn button_rect(button: Button, prompt: Option<&Prompt>) -> Option<Rect> {
    let side = |index: u32| Rect {
        x: (PAD + index * (SIDE_BUTTON_WIDTH + SIDE_BUTTON_GAP)) as i32,
        y: (WINDOW_SIZE.height - PAD - BUTTON_HEIGHT) as i32,
        width: SIDE_BUTTON_WIDTH,
        height: BUTTON_HEIGHT,
    };
    let bar = |right: u32, width: u32| Rect {
        x: (right - width) as i32,
        y: ((BAR_HEIGHT - BUTTON_HEIGHT) / 2) as i32,
        width,
        height: BUTTON_HEIGHT,
    };
    Some(match button {
        Button::New => side(0),
        Button::Rename => side(1),
        Button::Delete => side(2),
        Button::Save => bar(WINDOW_SIZE.width - PAD, SAVE_WIDTH),
        Button::SaveCopy => bar(SAVE_COPY_RIGHT, SAVE_COPY_WIDTH),
        Button::OpenOther => bar(OPEN_OTHER_RIGHT, OPEN_OTHER_WIDTH),
        Button::Prompt(index) => {
            let count = prompt?.buttons().len();
            if index >= count {
                return None;
            }
            let card = prompt_rect();
            let from_right = (count - index) as u32;
            Rect {
                x: card.right()
                    - (2 * PAD + from_right * PROMPT_BUTTON_WIDTH + (from_right - 1) * PAD) as i32,
                y: card.bottom() - (2 * PAD + BUTTON_HEIGHT) as i32,
                width: PROMPT_BUTTON_WIDTH,
                height: BUTTON_HEIGHT,
            }
        }
    })
}

/// The right edges of the title bar's buttons left of Save.
const SAVE_COPY_RIGHT: u32 = WINDOW_SIZE.width - PAD - SAVE_WIDTH - BAR_GAP;
const OPEN_OTHER_RIGHT: u32 = SAVE_COPY_RIGHT - SAVE_COPY_WIDTH - BAR_GAP;

/// The editor's area: under the title bar, over the status line.
pub const fn editor_rect() -> Rect {
    Rect {
        x: MAIN_X,
        y: BAR_HEIGHT as i32 + 1,
        width: MAIN_WIDTH,
        height: WINDOW_SIZE.height - BAR_HEIGHT - 1 - STATUS_HEIGHT,
    }
}

pub const fn status_rect() -> Rect {
    Rect {
        x: MAIN_X,
        y: (WINDOW_SIZE.height - STATUS_HEIGHT) as i32,
        width: MAIN_WIDTH,
        height: STATUS_HEIGHT,
    }
}

/// The name field while renaming: the title bar left of its buttons.
pub const fn name_field_rect() -> Rect {
    let x = MAIN_X + PAD as i32;
    Rect {
        x,
        y: ((BAR_HEIGHT - BUTTON_HEIGHT) / 2) as i32,
        width: (OPEN_OTHER_RIGHT - OPEN_OTHER_WIDTH - PAD) - x as u32,
        height: BUTTON_HEIGHT,
    }
}

pub const fn prompt_rect() -> Rect {
    Rect {
        x: ((WINDOW_SIZE.width - PROMPT_SIZE.width) / 2) as i32,
        y: ((WINDOW_SIZE.height - PROMPT_SIZE.height) / 2) as i32,
        width: PROMPT_SIZE.width,
        height: PROMPT_SIZE.height,
    }
}

/// Room the open file's name has in the title bar, the dirty dot after it.
fn title_room() -> u32 {
    name_field_rect().width - 3 * PAD - DOT
}

/// The caption the title bar draws after the open file's name, if any.
pub const fn title_caption(open: &OpenFile) -> Option<&'static str> {
    match (open.elsewhere, open.read_only.is_some()) {
        (true, true) => Some("elsewhere, read-only"),
        (true, false) => Some("from elsewhere"),
        (false, true) => Some("read-only"),
        (false, false) => None,
    }
}

/// Where the title bar puts the open file's name, its dirty dot and its caption: the one
/// computation painting and [`dirty_dot_rect`] share.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TitleLayout {
    /// The width the name is fitted to: the caption keeps its room, the name is cut first.
    pub name_room: u32,
    /// The dirty dot, right of the name as fitted.
    pub dot: Rect,
    /// Where the caption starts: after the dot when it is drawn.
    pub caption_x: i32,
}

/// The title bar's layout for `title` with `caption`, the dot drawn when `dirty`.
pub fn title_layout(title: &str, caption: Option<&str>, dirty: bool) -> TitleLayout {
    let t = THEME;
    let caption_room = caption.map_or(0, |caption| {
        text::measure(t, t.type_scale.caption, caption).width + DOT + 2 * PAD
    });
    let name_room = title_room().saturating_sub(caption_room);
    let drawn = text::fit(t, t.type_scale.heading, title, name_room).width;
    let dot = Rect {
        x: MAIN_X + (2 * PAD + drawn + PAD) as i32,
        y: ((BAR_HEIGHT - DOT) / 2) as i32,
        width: DOT,
        height: DOT,
    };
    TitleLayout {
        name_room,
        dot,
        caption_x: dot.x + if dirty { (DOT + PAD) as i32 } else { 0 },
    }
}

/// The dirty dot right of a Documents file's `title` (no caption), as the title bar draws it.
pub fn dirty_dot_rect(title: &str) -> Rect {
    title_layout(title, None, true).dot
}

/// The dirty dot of `open`, with its caption, as the title bar draws it.
pub fn open_dot_rect(open: &OpenFile) -> Rect {
    title_layout(open.name.display(), title_caption(open), true).dot
}

/// What is under `p`: with a prompt up, only its buttons are.
pub fn target_at(app: &App, p: Point) -> Option<Target> {
    if let Some(prompt) = app.prompt() {
        return (0..prompt.buttons().len())
            .find(|&index| {
                button_rect(Button::Prompt(index), Some(prompt)).is_some_and(|r| r.contains(p))
            })
            .map(|index| Target::Button(Button::Prompt(index)));
    }
    for button in [
        Button::New,
        Button::Rename,
        Button::Delete,
        Button::Save,
        Button::SaveCopy,
        Button::OpenOther,
    ] {
        if button_rect(button, None).is_some_and(|r| r.contains(p)) {
            return Some(Target::Button(button));
        }
    }
    (0..app.files().len())
        .find(|&index| row_rect(index).contains(p))
        .map(Target::File)
}

/// A byte count in at most six characters: `88B`, `1.2K`, `1.0M`.
pub fn size_text(bytes: u64) -> Text<8> {
    let mut out = Text::new();
    if bytes < 1024 {
        let _ = write!(out, "{bytes}B");
    } else if bytes < 1024 * 1024 {
        let tenths = bytes * 10 / 1024;
        let _ = write!(out, "{}.{}K", tenths / 10, tenths % 10);
    } else {
        let tenths = bytes * 10 / (1024 * 1024);
        let _ = write!(out, "{}.{}M", tenths / 10, tenths % 10);
    }
    out
}

fn state(app: &App, button: Button) -> WidgetState {
    if !app.enabled(button) {
        WidgetState::DISABLED
    } else if app.hover() == Some(Target::Button(button)) {
        WidgetState::HOVERED
    } else {
        WidgetState::REST
    }
}

/// Paints the whole window.
pub fn paint(canvas: &mut Canvas<'_>, app: &App) {
    let style = style();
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
    paint_bar(canvas, app);
    let area = editor_rect();
    match app.open_file() {
        Some(_) => {
            let focused = app.focused() && app.prompt().is_none() && app.rename_text().is_none();
            let state = if focused {
                WidgetState::FOCUSED
            } else {
                WidgetState::REST
            };
            app.view().paint(canvas, style, app.editor(), state);
        }
        None => paint_empty(canvas, area),
    }
    paint_status(canvas, app);
    if let Some(prompt) = app.prompt() {
        paint_prompt(canvas, app, prompt);
    }
}

fn paint_sidebar(canvas: &mut Canvas<'_>, app: &App) {
    let style = style();
    let t = THEME;
    let p = &t.palette;
    fill(canvas, sidebar_rect(), p.surface);
    let heading = t.type_scale.heading;
    let glyph = text::glyph_height(t, heading);
    let header_y = ((HEADER_HEIGHT - glyph) / 2) as i32;
    text::draw(
        canvas,
        t,
        Point {
            x: (2 * PAD) as i32,
            y: header_y,
        },
        "Documents",
        heading,
        p.text_primary,
    );
    let mut count = Text::<8>::new();
    let _ = write!(
        count,
        "{}/{}",
        app.files().len(),
        clean_slate_native_abi::directory::DIRECTORY_MAX_ENTRIES
    );
    draw_right(
        canvas,
        SIDEBAR_WIDTH - 2 * PAD,
        header_y,
        count.as_str(),
        p.text_muted,
    );

    // A file from elsewhere has no row, whatever its name (#460).
    let open = app
        .open_file()
        .filter(|open| !open.elsewhere)
        .map(|open| open.name);
    let body = t.type_scale.body;
    for (index, file) in app.files().iter().enumerate() {
        let row = row_rect(index);
        let selected = open == Some(file.name);
        if selected {
            fill(canvas, row, p.surface_raised);
            fill(canvas, Rect { width: 2, ..row }, p.accent_cyan);
        } else if app.hover() == Some(Target::File(index)) && app.prompt().is_none() {
            fill(canvas, row, p.control_hover);
        }
        let y = row.y + ((ROW_HEIGHT - glyph) / 2) as i32;
        let size = size_text(file.len);
        let size_width = text::measure(t, t.type_scale.caption, size.as_str()).width;
        // The name has the row up to a gap before its size, which is right-aligned.
        let name_width = (SIDEBAR_WIDTH - 4 * PAD).saturating_sub(size_width);
        text::draw_fitted(
            canvas,
            t,
            Point {
                x: (2 * PAD) as i32,
                y,
            },
            file.name.display(),
            body,
            if selected {
                p.text_primary
            } else {
                p.text_secondary
            },
            name_width,
        );
        draw_right(
            canvas,
            SIDEBAR_WIDTH - 2 * PAD,
            y,
            size.as_str(),
            p.text_muted,
        );
    }
    if app.files().is_empty() {
        let row = row_rect(0);
        text::draw(
            canvas,
            t,
            Point {
                x: (2 * PAD) as i32,
                y: row.y + ((ROW_HEIGHT - glyph) / 2) as i32,
            },
            "No files yet",
            t.type_scale.caption,
            p.text_muted,
        );
    }
    for (button, label) in [
        (Button::New, "New"),
        (Button::Rename, "Rename"),
        (Button::Delete, "Delete"),
    ] {
        if let Some(bounds) = button_rect(button, None) {
            UiButton::new(label).paint(canvas, style, bounds, state(app, button));
        }
    }
}

fn paint_bar(canvas: &mut Canvas<'_>, app: &App) {
    let style = style();
    let t = THEME;
    let p = &t.palette;
    let bar = Rect {
        x: MAIN_X,
        y: 0,
        width: MAIN_WIDTH,
        height: BAR_HEIGHT,
    };
    fill(canvas, bar, p.surface);
    fill(
        canvas,
        Rect {
            x: MAIN_X,
            y: BAR_HEIGHT as i32,
            width: MAIN_WIDTH,
            height: 1,
        },
        p.border_subtle,
    );
    let glyph = text::glyph_height(t, t.type_scale.heading);
    let y = ((BAR_HEIGHT - glyph) / 2) as i32;
    let x = MAIN_X + (2 * PAD) as i32;
    if let Some(field) = app.rename_text() {
        let bounds = name_field_rect();
        Card::new()
            .with_kind(clean_slate_ui::widgets::CardKind::Inset)
            .paint(canvas, style, bounds, WidgetState::FOCUSED);
        let size = text::draw(
            canvas,
            t,
            Point { x, y },
            field,
            t.type_scale.body,
            p.text_primary,
        );
        fill(
            canvas,
            Rect {
                x: x + size.width as i32,
                y,
                width: 2,
                height: glyph,
            },
            p.focus_ring,
        );
    } else if let Some(open) = app.open_file() {
        let name = open.name.display();
        let caption = title_caption(open);
        let dirty = app.is_dirty();
        let layout = title_layout(name, caption, dirty);
        text::draw_fitted(
            canvas,
            t,
            Point { x, y },
            name,
            t.type_scale.heading,
            p.text_primary,
            layout.name_room,
        );
        if dirty {
            fill_rounded(canvas, layout.dot, DOT / 2, Corners::ALL, p.accent_cyan);
        }
        if let Some(caption) = caption {
            let color = if open.read_only.is_some() {
                p.warning
            } else {
                p.text_muted
            };
            text::draw(
                canvas,
                t,
                Point {
                    x: layout.caption_x,
                    y,
                },
                caption,
                t.type_scale.caption,
                color,
            );
        }
    } else {
        text::draw(
            canvas,
            t,
            Point { x, y },
            "No file open",
            t.type_scale.heading,
            p.text_muted,
        );
    }
    if let Some(bounds) = button_rect(Button::Save, None) {
        let save = if app.is_dirty() && app.enabled(Button::Save) {
            UiButton::primary("Save")
        } else {
            UiButton::new("Save")
        };
        save.paint(canvas, style, bounds, state(app, Button::Save));
    }
    for (button, label) in [
        (Button::OpenOther, OPEN_OTHER_LABEL),
        (Button::SaveCopy, SAVE_COPY_LABEL),
    ] {
        if let Some(bounds) = button_rect(button, None) {
            UiButton::new(label).paint(canvas, style, bounds, state(app, button));
        }
    }
}

/// The title bar's picker buttons (#460).
pub const OPEN_OTHER_LABEL: &str = "Open other";
pub const SAVE_COPY_LABEL: &str = "Save copy";

fn paint_empty(canvas: &mut Canvas<'_>, area: Rect) {
    let t = THEME;
    let p = &t.palette;
    fill(canvas, area, p.surface_sunken);
    let lines = [
        ("No document open", t.type_scale.body, p.text_secondary),
        (
            "Pick a file on the left, New (Ctrl-N) or Open other (Ctrl-O)",
            t.type_scale.caption,
            p.text_muted,
        ),
    ];
    let line = text::line_height(t, t.type_scale.body) as i32;
    let top = area.y + area.height as i32 / 2 - line;
    for (index, (label, role, color)) in lines.into_iter().enumerate() {
        let size = text::measure(t, role, label);
        text::draw(
            canvas,
            t,
            Point {
                x: area.x + (area.width.saturating_sub(size.width) / 2) as i32,
                y: top + index as i32 * line,
            },
            label,
            role,
            color,
        );
    }
}

fn paint_status(canvas: &mut Canvas<'_>, app: &App) {
    let t = THEME;
    let p = &t.palette;
    let bar = status_rect();
    fill(canvas, bar, p.surface);
    fill(canvas, Rect { height: 1, ..bar }, p.border_subtle);
    let glyph = text::glyph_height(t, t.type_scale.caption);
    let y = bar.y + ((STATUS_HEIGHT - glyph) / 2) as i32;
    let x = bar.x + (2 * PAD) as i32;
    let mut position = Text::<32>::new();
    if app.open_file().is_some() {
        let (line, col) = app.editor().cursor_line_col();
        let _ = write!(position, "Ln {}, Col {}", line + 1, col + 1);
    }
    let position_width = text::measure(t, t.type_scale.caption, position.as_str()).width;
    let mut room = bar.width - 5 * PAD - position_width;
    if let Some(notice) = app.notice() {
        // A notice that is whole only without the position beside it takes its place (#723).
        let alone = bar.width - 4 * PAD;
        let width = text::measure(t, t.type_scale.caption, &notice.text).width;
        if width > room && width <= alone {
            position = Text::new();
            room = alone;
        }
        let color: Rgba = match notice.tone {
            Tone::Info => p.text_secondary,
            Tone::Warning => p.warning,
            Tone::Error => p.danger,
        };
        text::draw_fitted(
            canvas,
            t,
            Point { x, y },
            &notice.text,
            t.type_scale.caption,
            color,
            room,
        );
    }
    draw_right(
        canvas,
        bar.right() as u32 - 2 * PAD,
        y,
        position.as_str(),
        p.text_muted,
    );
}

fn paint_prompt(canvas: &mut Canvas<'_>, app: &App, prompt: &Prompt) {
    let style = style();
    let t = THEME;
    let p = &t.palette;
    let card = prompt_rect();
    let content = Card::new().paint(canvas, style, card, WidgetState::REST);
    let mut question = Text::<64>::new();
    let detail = match prompt {
        Prompt::Unsaved { name, .. } => {
            let _ = write!(question, "Save changes to {}?", name.display());
            "Discard drops the changes since the last save."
        }
        Prompt::UnsavedElsewhere { name, .. } => {
            let _ = write!(question, "Keep changes to {}?", name.display());
            "It came from elsewhere: Save copy writes a new file."
        }
        Prompt::Delete { name } => {
            let _ = write!(question, "Delete {}?", name.display());
            "The file is removed from Documents."
        }
    };
    text::draw_fitted(
        canvas,
        t,
        Point {
            x: content.x,
            y: content.y,
        },
        question.as_str(),
        t.type_scale.heading,
        p.text_primary,
        content.width,
    );
    text::draw_fitted(
        canvas,
        t,
        Point {
            x: content.x,
            y: content.y + text::line_height(t, t.type_scale.heading) as i32 + 4,
        },
        detail,
        t.type_scale.caption,
        p.text_secondary,
        content.width,
    );
    for (index, label) in prompt.buttons().iter().enumerate() {
        let button = Button::Prompt(index);
        let Some(bounds) = button_rect(button, Some(prompt)) else {
            continue;
        };
        let widget = if index == 0 {
            UiButton::primary(label)
        } else {
            UiButton::new(label)
        };
        widget.paint(canvas, style, bounds, state(app, button));
    }
}

/// Draws `label` in caption type ending at `right`.
fn draw_right(canvas: &mut Canvas<'_>, right: u32, y: i32, label: &str, color: Rgba) {
    let t = THEME;
    let width = text::measure(t, t.type_scale.caption, label).width;
    text::draw(
        canvas,
        t,
        Point {
            x: right.saturating_sub(width) as i32,
            y,
        },
        label,
        t.type_scale.caption,
        color,
    );
}
