//! Reference states of the window for review and structural checks, as the `ui` crate's
//! [`clean_slate_ui::reference`] does for the editor: [`app_for`] builds the app in each
//! [`State`] over an in-memory folder, [`render`] paints it, and [`probes`] lists point checks
//! with token colours. `examples/render_reference.rs` writes the PNGs in `docs/design/`.

use alloc::vec;
use alloc::vec::Vec;

use clean_slate_graphics::Point;
use clean_slate_raster::Canvas;
use clean_slate_ui::editor::Limits;
use clean_slate_ui::layout::RectExt;
use clean_slate_ui::reference::Probe;

use clean_slate_graphics::protocol::picker::PickOutcome;

use crate::app::{App, Button, THEME};
use crate::mem::MemStore;
use crate::render::{self, button_rect, dirty_dot_rect, editor_rect, row_rect};
use crate::store::Name;

/// The window in review.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// A first start: no files, nothing open.
    Empty,
    /// Two files, `notes` open and saved.
    Open,
    /// `notes` with a line typed and not saved.
    Dirty,
    /// The dirty `notes`, asking before `todo` opens.
    Prompt,
    /// `plan` open: a paragraph soft-wrapped over several rows (#471), with a selection from
    /// its first row into its second.
    Selection,
    /// `letter`, opened from elsewhere in home through the picker (#460), with a line typed:
    /// no row in the list, `from elsewhere` after its name, Save off and Save copy on.
    Other,
    /// The changed `letter` from elsewhere, asking before `todo` opens: Save copy in place
    /// of Save.
    OtherPrompt,
}

impl State {
    pub const ALL: [Self; 7] = [
        Self::Empty,
        Self::Open,
        Self::Dirty,
        Self::Prompt,
        Self::Selection,
        Self::Other,
        Self::OtherPrompt,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::Open => "open",
            Self::Dirty => "dirty",
            Self::Prompt => "prompt",
            Self::Selection => "selection",
            Self::Other => "other",
            Self::OtherPrompt => "other-prompt",
        }
    }
}

/// Small caps, so the reference app is cheap to build.
pub const LIMITS: Limits = Limits {
    text_bytes: 4096,
    lines: 256,
    history_bytes: 1024,
    history_steps: 32,
};

const NOTES: &[u8] =
    b"Documents\n\nOne file at a time, saved with Ctrl-S.\n\tTabs line up on four columns.\n";
const TODO: &[u8] = b"milk\nbread\n";
const LETTER: &[u8] = b"Dear Sam,\n\nThe draft is attached.\n";
const PLAN: &str = "Plan\nThe editor lays text out in the proportional face and wraps long lines at spaces, so a paragraph reads as one: Ln and Col in the status line still count logical lines and characters.\nNext: the Settings app.\n";

/// Where the [`State::Selection`] selection starts and ends in [`PLAN`].
fn plan_selection() -> (usize, usize) {
    let start = PLAN.find("proportional").unwrap_or(0);
    let end = PLAN.find("paragraph").unwrap_or(start);
    (start, end)
}

/// The app in `state`, with its console lines taken.
pub fn app_for(state: State) -> App {
    let mut store = match state {
        State::Empty => MemStore::new(),
        State::Selection => {
            MemStore::with(&[("todo", TODO), ("notes", NOTES), ("plan", PLAN.as_bytes())])
        }
        _ => MemStore::with(&[("todo", TODO), ("notes", NOTES)]),
    };
    let mut app = App::new(LIMITS);
    app.set_picker(true);
    app.refresh(&mut store);
    match state {
        State::Empty => {}
        State::Other | State::OtherPrompt => {
            app.open_other();
            let (_, serial) = app.take_pick_request().expect("a pick asked for");
            let letter = store.pick("letter", LETTER, false);
            app.picked(serial, &PickOutcome::Picked(letter), &mut store);
            let editor = app.editor_mut();
            let end = editor.len();
            editor.set_cursor(end, false);
            let _ = editor.type_text("Best, Alex\n");
        }
        State::Selection => {
            app.open(Name::new(b"plan"), &mut store);
            let (start, end) = plan_selection();
            let editor = app.editor_mut();
            editor.set_cursor(start, false);
            editor.set_cursor(end, true);
        }
        _ => app.open(Name::new(b"notes"), &mut store),
    }
    if matches!(state, State::Dirty | State::Prompt) {
        let editor = app.editor_mut();
        let end = editor.len();
        editor.set_cursor(end, false);
        let _ = editor.type_text("Saved files survive a reboot.\n");
    }
    if matches!(state, State::Prompt | State::OtherPrompt) {
        app.open(Name::new(b"todo"), &mut store);
    }
    app.take_lines();
    app.take_changed();
    app
}

/// Paints the window in `state` into a [`render::WINDOW_SIZE`] canvas.
pub fn render(canvas: &mut Canvas<'_>, state: State) {
    render::paint(canvas, &app_for(state));
}

/// A point just inside the left edge of `button`, clear of its label.
fn button_fill(button: Button) -> Point {
    let r = button_rect(button, None).expect("window button");
    Point {
        x: r.x + 6,
        y: r.y + r.height as i32 / 2,
    }
}

/// Structural probes for [`render`] in `state`.
pub fn probes(state: State) -> Vec<Probe> {
    let p = &THEME.palette;
    let editor = editor_rect();
    let mut probes = vec![
        Probe {
            name: "sidebar divider",
            at: Point {
                x: render::SIDEBAR_WIDTH as i32,
                y: 100,
            },
            expected: p.border_subtle,
        },
        Probe {
            name: "sidebar background below the list",
            at: Point { x: 120, y: 360 },
            expected: p.surface,
        },
    ];
    match state {
        State::Empty => probes.extend([
            Probe {
                name: "editor area left of the empty-state text",
                at: Point {
                    x: editor.x + 4,
                    y: editor.y + 4,
                },
                expected: p.surface_sunken,
            },
            Probe {
                name: "Save disabled",
                at: button_fill(Button::Save),
                expected: p.surface,
            },
            Probe {
                name: "Delete disabled",
                at: button_fill(Button::Delete),
                expected: p.surface,
            },
        ]),
        State::Other => {
            let row = row_rect(0);
            probes.extend([
                Probe {
                    name: "no row is the open file's",
                    at: Point {
                        x: row.x,
                        y: row.y + 4,
                    },
                    expected: p.surface,
                },
                Probe {
                    name: "Save is off for a file from elsewhere",
                    at: button_fill(Button::Save),
                    expected: p.surface,
                },
                Probe {
                    name: "Save copy at rest",
                    at: button_fill(Button::SaveCopy),
                    expected: p.control,
                },
                Probe {
                    name: "Open other at rest",
                    at: button_fill(Button::OpenOther),
                    expected: p.control,
                },
                Probe {
                    name: "dirty dot",
                    at: {
                        let app = app_for(state);
                        let dot = render::open_dot_rect(app.open_file().expect("open"));
                        Point {
                            x: dot.x + 4,
                            y: dot.y + 4,
                        }
                    },
                    expected: p.accent_cyan,
                },
            ]);
        }
        State::Prompt | State::OtherPrompt => {
            let card = render::prompt_rect();
            probes.extend([
                Probe {
                    name: "prompt card",
                    at: Point {
                        x: card.x + 8,
                        y: card.bottom() - 8,
                    },
                    expected: p.card.opaque,
                },
                Probe {
                    name: "Save (Save copy) is the prompt's primary button",
                    at: {
                        let r = button_rect(Button::Prompt(0), app_for(state).prompt())
                            .expect("prompt button");
                        Point {
                            x: r.x + 6,
                            y: r.y + r.height as i32 / 2,
                        }
                    },
                    expected: p.accent_cyan,
                },
            ]);
        }
        State::Selection => {
            let app = app_for(state);
            let view = app.view();
            let editor = app.editor();
            let layout = view.layout(editor);
            let (text, gutter) = (
                layout.text,
                layout.gutter.expect("Documents shows the gutter"),
            );
            let lh = view.line_height() as i32;
            // The paragraph is line 1, from row 1; the selection ends on its second row.
            let (_, end) = plan_selection();
            let wrapped_row = 1 + view.cursor_row(editor).1 as i32;
            assert!(end > editor.line_range(1).start);
            probes.extend([
                Probe {
                    name: "selection from the wrapped row's start",
                    at: Point {
                        x: text.x + 1,
                        y: text.y + wrapped_row * lh + 1,
                    },
                    expected: p.selection,
                },
                Probe {
                    name: "no line number on the wrapped row",
                    at: Point {
                        x: gutter.right() - 1 - THEME.spacing.sm as i32 - 3,
                        y: text.y + wrapped_row * lh + lh / 2,
                    },
                    expected: p.surface,
                },
                Probe {
                    name: "no selection on the paragraph's last row",
                    at: Point {
                        x: text.x + 1,
                        y: text.y + (wrapped_row + 1) * lh + 1,
                    },
                    expected: p.surface_sunken,
                },
            ]);
        }
        State::Open | State::Dirty => {
            let row = row_rect(0);
            probes.extend([
                Probe {
                    name: "open file's accent bar",
                    at: Point {
                        x: row.x,
                        y: row.y + 4,
                    },
                    expected: p.accent_cyan,
                },
                Probe {
                    name: "open file's row",
                    at: Point {
                        x: row.right() - 70,
                        y: row.y + 1,
                    },
                    expected: p.surface_raised,
                },
                Probe {
                    name: "editor gutter",
                    at: Point {
                        x: editor.x + 2,
                        y: editor.y + 2,
                    },
                    expected: p.surface,
                },
                Probe {
                    name: "editor background past the text",
                    at: Point {
                        x: editor.right() - 4,
                        y: editor.bottom() - 4,
                    },
                    expected: p.surface_sunken,
                },
            ]);
            if state == State::Dirty {
                let dot = dirty_dot_rect("notes");
                probes.extend([
                    Probe {
                        name: "dirty dot",
                        at: Point {
                            x: dot.x + 4,
                            y: dot.y + 4,
                        },
                        expected: p.accent_cyan,
                    },
                    Probe {
                        name: "Save is the primary action",
                        at: button_fill(Button::Save),
                        expected: p.accent_cyan,
                    },
                ]);
            } else {
                let dot = dirty_dot_rect("notes");
                probes.extend([
                    Probe {
                        name: "no dirty dot",
                        at: Point {
                            x: dot.x + 4,
                            y: dot.y + 4,
                        },
                        expected: p.surface,
                    },
                    Probe {
                        name: "Save at rest",
                        at: button_fill(Button::Save),
                        expected: p.control,
                    },
                ]);
            }
        }
    }
    probes
}
