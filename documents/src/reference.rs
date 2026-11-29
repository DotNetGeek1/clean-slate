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
}

impl State {
    pub const ALL: [Self; 4] = [Self::Empty, Self::Open, Self::Dirty, Self::Prompt];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::Open => "open",
            Self::Dirty => "dirty",
            Self::Prompt => "prompt",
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

/// The app in `state`, with its console lines taken.
pub fn app_for(state: State) -> App {
    let mut store = match state {
        State::Empty => MemStore::new(),
        _ => MemStore::with(&[("todo", TODO), ("notes", NOTES)]),
    };
    let mut app = App::new(LIMITS);
    app.refresh(&mut store);
    if state != State::Empty {
        app.open(Name::new(b"notes"), &mut store);
    }
    if matches!(state, State::Dirty | State::Prompt) {
        let editor = app.editor_mut();
        let end = editor.len();
        editor.set_cursor(end, false);
        let _ = editor.type_text("Saved files survive a reboot.\n");
    }
    if state == State::Prompt {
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
        State::Prompt => {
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
                    name: "Save is the prompt's primary button",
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
                let dot = dirty_dot_rect("notes".len());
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
                let dot = dirty_dot_rect("notes".len());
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
