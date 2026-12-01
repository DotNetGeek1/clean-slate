//! Reference desktop for review and structural checks.
//!
//! [`render`] paints, into one 1280×800 buffer, what the composed M10 desktop is meant to
//! look like: shell background, an inactive and a focused native window with sample #117-style
//! controls, the rail above them, and the cursor. It is a host-side preview, not a compositor:
//! the integrated desktop produces the same pixels from separate surfaces via #112/#115.
//!
//! [`render_editor`] paints the text editor (#413) in each [`EditorState`] into an
//! [`EDITOR_SIZE`] buffer, and [`editor_probes`] lists its point checks, so an app lane can
//! compare a screendump of its editor against the host render.
//!
//! [`probes`] lists point checks with token colours. Visual acceptance compares those points
//! rather than full-frame hashes, so unrelated rendering changes do not break screenshots.

use clean_slate_graphics::mode::REFERENCE_MODE;
use clean_slate_graphics::{Point, Rect, Size};
use clean_slate_raster::Canvas;

use crate::chrome::{ChromeControl, ChromeState, ChromeStyle, CleanSlateChrome};
use crate::cursor::{paint_cursor, ARROW};
use crate::editor::{Editor, EditorView, Limits};
use crate::layout::{Flow, RectExt};
use crate::paint::fill;
use crate::quality::{QualityTier, Style};
use crate::shell::{wallpaper_color, Shell, ShellConfig};
use crate::tokens::{Rgba, Theme};
use crate::widgets::{Button, Card, CardKind, Text, Toggle, WidgetState, BUTTON_HEIGHT};

/// Client area of the focused sample window.
pub const FOCUSED_CONTENT: Rect = Rect {
    x: 560,
    y: 300,
    width: 520,
    height: 360,
};

/// Client area of the inactive sample window.
pub const INACTIVE_CONTENT: Rect = Rect {
    x: 200,
    y: 360,
    width: 400,
    height: 260,
};

/// Cursor hotspot in the reference frame (over the focused window's primary button).
pub const CURSOR_HOTSPOT: Point = Point { x: 602, y: 428 };

/// Output size of the reference frame.
pub const SIZE: Size = Size {
    width: REFERENCE_MODE.width_px,
    height: REFERENCE_MODE.height_px,
};

/// A point whose colour must equal a token-derived value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Probe {
    /// What the probe proves.
    pub name: &'static str,
    /// Output coordinate.
    pub at: Point,
    /// Expected opaque colour.
    pub expected: Rgba,
}

/// Paints the reference desktop for `theme` at `tier` into a 1280×800 canvas.
pub fn render(canvas: &mut Canvas<'_>, theme: &Theme, tier: QualityTier) {
    let shell = Shell::new(theme, tier, SIZE, ShellConfig::M10);
    let style = shell.style();
    let chrome = CleanSlateChrome::new(style);
    shell.paint_background(canvas);

    window(canvas, &chrome, INACTIVE_CONTENT, "Notes", unfocused());
    paint_notes(canvas, style, INACTIVE_CONTENT);

    let focused = ChromeState {
        focused: true,
        hovered: Some(ChromeControl::Close),
        ..ChromeState::default()
    };
    window(canvas, &chrome, FOCUSED_CONTENT, "Playground", focused);
    paint_playground(canvas, style, FOCUSED_CONTENT);

    shell.paint_rail(canvas);
    paint_cursor(canvas, theme, &ARROW, CURSOR_HOTSPOT);
}

fn unfocused() -> ChromeState {
    ChromeState::default()
}

fn window(
    canvas: &mut Canvas<'_>,
    chrome: &CleanSlateChrome<'_>,
    content: Rect,
    title: &str,
    state: ChromeState,
) {
    let frame = chrome.frame_rect(content);
    chrome.paint_frame(canvas, frame, title, state);
}

/// Sample native-app content: what #117 builds from the shared primitives.
fn paint_playground(canvas: &mut Canvas<'_>, style: Style<'_>, content: Rect) {
    let t = style.theme;
    fill(canvas, content, t.palette.surface);
    let mut col = Flow::column(content.shrink(t.spacing.xl), t.spacing.md);
    let title = Text::title("Playground");
    title.paint(canvas, style, col.next(title.measure(style).height));
    let body = Text::body("Native app built from shared UI primitives.");
    body.paint(canvas, style, col.next(body.measure(style).height));
    col.skip(t.spacing.xs);

    let mut buttons = Flow::row(col.next(BUTTON_HEIGHT), t.spacing.sm);
    let run = Button::primary("Run");
    run.paint(
        canvas,
        style,
        buttons.next(run.measure(style).width),
        WidgetState::HOVERED,
    );
    let reset = Button::new("Reset");
    reset.paint(
        canvas,
        style,
        buttons.next(reset.measure(style).width),
        WidgetState::FOCUSED,
    );
    let help = Button::quiet("Help");
    help.paint(
        canvas,
        style,
        buttons.next(help.measure(style).width),
        WidgetState::REST,
    );
    let off = Button::new("Disabled");
    off.paint(
        canvas,
        style,
        buttons.next(off.measure(style).width),
        WidgetState::DISABLED,
    );
    col.skip(t.spacing.xs);

    for (on, label) in [(true, "Translucency"), (false, "Animations")] {
        let toggle = Toggle::labelled(on, label);
        let size = toggle.measure(style);
        let slot = col.next(size.height);
        toggle.paint(
            canvas,
            style,
            Rect {
                width: size.width,
                ..slot
            },
            WidgetState::REST,
        );
    }
    col.skip(t.spacing.xs);

    let inset = Card::titled("Status").with_kind(CardKind::Inset);
    let well = col.next(76);
    let inner = inset.paint(canvas, style, well, WidgetState::REST);
    Text::caption("Clicks: 3   Last key: Enter").paint(canvas, style, inner);
}

fn paint_notes(canvas: &mut Canvas<'_>, style: Style<'_>, content: Rect) {
    let t = style.theme;
    fill(canvas, content, t.palette.surface);
    let mut col = Flow::column(content.shrink(t.spacing.xl), t.spacing.sm);
    for line in [
        Text::heading("Build a calmer desktop"),
        Text::body("Left rail, no dock."),
        Text::body("Monochrome window controls."),
        Text::body("Opaque first, translucent when cheap."),
        Text::caption("Inactive window: muted title and border."),
    ] {
        line.paint(canvas, style, col.next(line.measure(style).height));
    }
}

/// Structural probes for [`render`] at `tier`.
pub fn probes(theme: &Theme, tier: QualityTier) -> [Probe; 9] {
    let style = Style::new(theme, tier);
    let p = &theme.palette;
    let h = SIZE.height;
    let rail_y = 600;
    let rail = style
        .surface(p.rail)
        .flatten_over(wallpaper_color(theme, h, rail_y as u32));
    let bar_mid = |c: Rect| Point {
        x: c.x + c.width as i32 / 2,
        y: c.y - 16,
    };
    let underline = |c: Rect| Point {
        x: c.x + c.width as i32 / 2,
        y: c.y - 1,
    };
    let left_border = |c: Rect| Point {
        x: c.x - 1,
        y: c.y + 100,
    };
    [
        Probe {
            name: "rail background",
            at: Point { x: 4, y: rail_y },
            expected: rail,
        },
        Probe {
            name: "rail edge",
            at: Point { x: 87, y: rail_y },
            expected: p.border_subtle,
        },
        Probe {
            name: "workspace reaches the bottom edge (no dock)",
            at: Point { x: 700, y: 796 },
            expected: wallpaper_color(theme, h, 796),
        },
        Probe {
            name: "focused title bar",
            at: bar_mid(FOCUSED_CONTENT),
            expected: p.chrome_active_bar,
        },
        Probe {
            name: "inactive title bar",
            at: bar_mid(INACTIVE_CONTENT),
            expected: p.chrome_inactive_bar,
        },
        Probe {
            name: "focused accent underline",
            at: underline(FOCUSED_CONTENT),
            expected: p.chrome_accent,
        },
        Probe {
            name: "focused border",
            at: left_border(FOCUSED_CONTENT),
            expected: p.chrome_active_border,
        },
        Probe {
            name: "inactive border",
            at: left_border(INACTIVE_CONTENT),
            expected: p.chrome_inactive_border,
        },
        Probe {
            name: "cursor fill",
            at: Point {
                x: CURSOR_HOTSPOT.x + 2,
                y: CURSOR_HOTSPOT.y + 5,
            },
            expected: p.cursor_fill,
        },
    ]
}

// ---- text editor (#413) ----------------------------------------------------------------

/// Size of an editor reference render.
pub const EDITOR_SIZE: Size = Size {
    width: 480,
    height: 200,
};

/// The editor states with a reference render.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EditorState {
    /// No text; the cursor at the start.
    Empty,
    /// A few lines with the cursor inside the second.
    Cursor,
    /// A selection from the first line into the second.
    Selection,
    /// Forty lines, scrolled so the cursor on line 30 is on screen.
    Scrolled,
    /// The cursor state with a dead key pending: a `^` preedit at the cursor (#472).
    Preedit,
    /// A paragraph longer than the view is wide, soft-wrapped at word boundaries (#471), with
    /// the cursor on one of its wrapped rows.
    Wrapped,
}

impl EditorState {
    /// Every state, in review order.
    pub const ALL: [Self; 6] = [
        Self::Empty,
        Self::Cursor,
        Self::Selection,
        Self::Scrolled,
        Self::Preedit,
        Self::Wrapped,
    ];

    /// Short name for file names and messages.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::Cursor => "cursor",
            Self::Selection => "selection",
            Self::Scrolled => "scrolled",
            Self::Preedit => "preedit",
            Self::Wrapped => "wrapped",
        }
    }
}

/// Small caps that fit the reference text on the stack.
const EDITOR_LIMITS: Limits = Limits {
    text_bytes: 2048,
    lines: 64,
    history_bytes: 512,
    history_steps: 8,
};

const EDITOR_ARENA: usize = EDITOR_LIMITS.arena_bytes();

const EDITOR_SAMPLE: &str = "Build a calmer desktop\nLeft rail, no dock.\n\tTabs line up on four columns.\nOpaque first, translucent when cheap.\n";

/// A paragraph that wraps over several rows of the reference view, with accents and the
/// typographic punctuation the strikes carry.
const EDITOR_PARAGRAPH: &str = "Notes\nA calmer desktop: one proportional face, measured text and soft wrap \u{2014} lines break at spaces, never inside a word unless the word is wider than the row. Café, naïve, “quoted”\u{2026}\nEnd.";

/// Builds the editor and view for `state` over `arena`.
fn editor_for<'a>(
    theme: &Theme,
    state: EditorState,
    arena: &'a mut [u8; EDITOR_ARENA],
) -> (Editor<&'a mut [u8]>, EditorView) {
    let mut editor = Editor::new(&mut arena[..], EDITOR_LIMITS).expect("reference arena");
    let bounds = Rect {
        x: 0,
        y: 0,
        width: EDITOR_SIZE.width,
        height: EDITOR_SIZE.height,
    };
    let mut view = EditorView::new(theme, bounds).with_gutter(true);
    match state {
        EditorState::Empty => {}
        EditorState::Cursor | EditorState::Preedit => {
            editor.set_text(EDITOR_SAMPLE).expect("sample fits");
            let at = editor.line_range(1).start + 5;
            editor.set_cursor(at, false);
            if state == EditorState::Preedit {
                editor.set_preedit("^");
            }
        }
        EditorState::Selection => {
            editor.set_text(EDITOR_SAMPLE).expect("sample fits");
            editor.set_cursor(6, false);
            let end = editor.line_range(1).start + 4;
            editor.set_cursor(end, true);
        }
        EditorState::Scrolled => {
            let mut line = *b"Line 00\n";
            for n in 1..=40u8 {
                line[5] = b'0' + n / 10;
                line[6] = b'0' + n % 10;
                let text = core::str::from_utf8(&line).expect("ascii");
                let text = if n == 40 { &text[..7] } else { text };
                editor.insert(text).expect("lines fit");
            }
            let at = editor.line_range(29).start + 4;
            editor.set_cursor(at, false);
        }
        EditorState::Wrapped => {
            editor.set_text(EDITOR_PARAGRAPH).expect("paragraph fits");
            let line = editor.line_range(1);
            let at = line.start + editor.line(1).find("never").unwrap_or(0);
            editor.set_cursor(at, false);
        }
    }
    view.follow_cursor(&mut editor);
    (editor, view)
}

/// Paints the focused editor in `state` into an [`EDITOR_SIZE`] canvas.
pub fn render_editor(
    canvas: &mut Canvas<'_>,
    theme: &Theme,
    tier: QualityTier,
    state: EditorState,
) {
    let mut arena = [0u8; EDITOR_ARENA];
    let (editor, view) = editor_for(theme, state, &mut arena);
    view.paint(
        canvas,
        Style::new(theme, tier),
        &editor,
        WidgetState::FOCUSED,
    );
}

/// The view for `state` after it followed the cursor (for scroll and layout checks).
pub fn editor_view(theme: &Theme, state: EditorState) -> EditorView {
    let mut arena = [0u8; EDITOR_ARENA];
    editor_for(theme, state, &mut arena).1
}

/// Structural probes for [`render_editor`] in `state`.
pub fn editor_probes(theme: &Theme, state: EditorState) -> [Probe; 4] {
    let mut arena = [0u8; EDITOR_ARENA];
    let (editor, view) = editor_for(theme, state, &mut arena);
    let p = &theme.palette;
    let layout = view.layout(&editor);
    let gutter = layout.gutter.expect("reference shows the gutter");
    let text = layout.text;
    let cursor = view.cursor_rect(&editor).expect("cursor on screen");
    let lh = view.line_height() as i32;
    let body = theme.type_scale.body;
    let width = |s: &str| crate::text::measure(theme, body, s).width as i32;
    // Row tops sit above the glyph cell (the line height has leading), so they are ink-free.
    let row_top = |row: i32| text.y + row * lh + 1;
    let gutter_probe = Probe {
        name: "gutter",
        at: Point {
            x: gutter.x + 2,
            y: gutter.y + 2,
        },
        expected: p.surface,
    };
    let cursor_probe = Probe {
        name: "cursor bar",
        at: Point {
            x: cursor.x,
            y: cursor.y + 1,
        },
        expected: p.focus_ring,
    };
    let background = Probe {
        name: "editor background past the text",
        at: Point {
            x: text.right() - 4,
            y: text.bottom() - 4,
        },
        expected: p.surface_sunken,
    };
    let fourth = match state {
        EditorState::Selection => Probe {
            name: "selection on the first line",
            at: Point {
                x: text.x + width("Build a c"),
                y: row_top(0),
            },
            expected: p.selection,
        },
        EditorState::Scrolled => Probe {
            name: "cursor line is the last row",
            at: Point {
                x: cursor.x,
                y: text.y + (view.rows(&editor) as i32 - 1) * lh + 1,
            },
            expected: p.focus_ring,
        },
        EditorState::Preedit => Probe {
            name: "preedit underline before the cursor bar",
            at: Point {
                x: cursor.x - width("^") + 1,
                y: cursor.y + cursor.height as i32 - 1,
            },
            expected: p.accent_magenta,
        },
        EditorState::Empty | EditorState::Cursor => Probe {
            name: "no selection on the cursor line",
            at: Point {
                x: cursor.x + width("abc"),
                y: cursor.y + 1,
            },
            expected: p.surface_sunken,
        },
        EditorState::Wrapped => Probe {
            name: "no line number on a wrapped row",
            at: Point {
                x: gutter.right() - 1 - theme.spacing.sm as i32 - width("0") / 2,
                y: cursor.y + lh / 2,
            },
            expected: p.surface,
        },
    };
    [gutter_probe, cursor_probe, background, fourth]
}
