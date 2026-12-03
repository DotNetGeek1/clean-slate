//! Reference states of the window for review and structural checks, as Documents has:
//! [`app_for`] builds the app on each page, [`render`] paints it, and [`probes`] lists point
//! checks with token colours. `examples/render_reference.rs` writes the PNGs in
//! `docs/design/` (`m10-settings-*.png`).

use alloc::vec;
use alloc::vec::Vec;

use clean_slate_graphics::keymap::LayoutId;
use clean_slate_graphics::mode::{ModeEntry, ModeFlags};
use clean_slate_graphics::Point;
use clean_slate_raster::Canvas;
use clean_slate_ui::layout::RectExt;
use clean_slate_ui::reference::Probe;

use crate::app::{App, Page, THEME};
use crate::record::{DisplaySize, Settings, TextSize};
use crate::render::{self, choice_rect, page_rect, radio_rect, radio_size, status_rect};

/// The window in review: one state per page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// German chosen; the keyboard on French.
    Keyboard,
    /// The sizes a VirtIO-GPU at 1280x800 offers, with one the display cannot set.
    Display,
    /// Large text chosen: the window drawn at 26 px.
    Text,
    /// 1024x768 just took effect: asking to keep it, 12 s left (#473).
    Confirm,
}

impl State {
    pub const ALL: [Self; 4] = [Self::Keyboard, Self::Display, Self::Text, Self::Confirm];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Keyboard => "keyboard",
            Self::Display => "display",
            Self::Text => "text",
            Self::Confirm => "confirm",
        }
    }

    const fn page(self) -> Page {
        match self {
            Self::Keyboard => Page::Keyboard,
            Self::Display | Self::Confirm => Page::Display,
            Self::Text => Page::Text,
        }
    }
}

/// What the display page lists: settable sizes up to 1280x800, and 1440x900 unsettable.
pub const MODES: [(u32, u32, bool); 6] = [
    (640, 480, true),
    (800, 600, true),
    (1024, 768, true),
    (1280, 720, true),
    (1280, 800, true),
    (1440, 900, false),
];

/// The app on `state`'s page, focused, with its console lines and requests taken.
pub fn app_for(state: State) -> App {
    let settings = Settings {
        layout: LayoutId::DE,
        display: Some(DisplaySize {
            width: 1280,
            height: 800,
        }),
        text: if state == State::Text {
            TextSize::Large
        } else {
            TextSize::Standard
        },
    };
    let mut app = App::new(settings, true);
    app.set_output(1280, 800);
    app.set_focused(true);
    app.list_modes();
    let count = MODES.len() as u8;
    for (index, &(width, height, settable)) in MODES.iter().enumerate() {
        let mut flags = if settable {
            ModeFlags::SETTABLE
        } else {
            ModeFlags(0)
        };
        if (width, height) == (1280, 800) {
            flags = flags.union(ModeFlags::CURRENT);
        }
        app.event(&clean_slate_graphics::Event::DisplayModeOffered {
            index: index as u8,
            count,
            entry: ModeEntry {
                width_px: width,
                height_px: height,
                flags,
            },
        });
    }
    app.show(state.page());
    if state == State::Keyboard {
        // The keyboard has moved to French, below the chosen German.
        app.event(&key(0x51));
    }
    if state == State::Confirm {
        app.tick(1_000_000_000);
        app.choose(2);
        app.event(&clean_slate_graphics::Event::OutputChanged {
            output: clean_slate_graphics::mode::OutputInfo {
                id: clean_slate_graphics::ids::OutputId::new(0, 2).expect("output id"),
                mode: clean_slate_graphics::mode::DisplayMode::packed(1024, 768).expect("mode"),
                logical_size: clean_slate_graphics::Size {
                    width: 1024,
                    height: 768,
                },
            },
        });
        app.tick(1_000_000_000 + crate::app::CONFIRM_NS - 12_000_000_000);
    }
    app.take_requests();
    app.take_lines();
    app.take_changed();
    app
}

fn key(usage: u16) -> clean_slate_graphics::Event {
    use clean_slate_graphics::ids::Serial;
    use clean_slate_graphics::input::{KeyState, KeyUsage, Modifiers};
    clean_slate_graphics::Event::Key {
        serial: Serial(1),
        time_ns: 0,
        usage: KeyUsage(usage),
        state: KeyState::Pressed,
        modifiers: Modifiers::from_bits(0).expect("no modifiers"),
    }
}

/// Paints the window in `state` into a [`render::WINDOW_SIZE`] canvas.
pub fn render(canvas: &mut Canvas<'_>, state: State) {
    render::paint(canvas, &app_for(state));
}

/// The centre of option `index`'s radio dot on `state`'s page.
pub fn radio_centre(state: State, index: usize) -> Point {
    let size = app_for(state).text_size();
    let dot = radio_size(size);
    let radio = radio_rect(choice_rect(size, state.page(), index), dot);
    Point {
        x: radio.x + dot as i32 / 2,
        y: radio.y + dot as i32 / 2,
    }
}

/// Structural probes for [`render`] in `state`.
pub fn probes(state: State) -> Vec<Probe> {
    let p = &THEME.palette;
    let app = app_for(state);
    let size = app.text_size();
    let shown = page_rect(size, state.page());
    let mut probes = vec![
        Probe {
            name: "sidebar divider",
            at: Point {
                x: render::SIDEBAR_WIDTH as i32,
                y: 200,
            },
            expected: p.border_subtle,
        },
        Probe {
            name: "shown page's accent bar",
            at: Point {
                x: shown.x,
                y: shown.y + 4,
            },
            expected: p.accent_cyan,
        },
        Probe {
            name: "status line",
            at: Point {
                x: status_rect().right() - 4,
                y: status_rect().y + 4,
            },
            expected: p.surface,
        },
    ];
    match state {
        State::Keyboard => {
            let focus = choice_rect(size, Page::Keyboard, 3);
            probes.extend([
                Probe {
                    name: "German is chosen",
                    at: radio_centre(state, 2),
                    expected: p.accent_cyan,
                },
                Probe {
                    name: "US is not",
                    at: radio_centre(state, 0),
                    expected: p.surface_sunken,
                },
                Probe {
                    name: "focus ring on French",
                    at: Point {
                        x: focus.x + focus.width as i32 / 2,
                        y: focus.y,
                    },
                    expected: p.focus_ring,
                },
            ]);
        }
        State::Display => {
            // 1280x800 is entry 4: the left column of the third row.
            let unsettable = radio_centre(state, 5);
            probes.extend([
                Probe {
                    name: "the current size is chosen",
                    at: radio_centre(state, 4),
                    expected: p.accent_cyan,
                },
                Probe {
                    name: "an unsettable size has a faint ring",
                    at: Point {
                        x: unsettable.x - radio_size(size) as i32 / 2,
                        y: unsettable.y,
                    },
                    expected: p.border_subtle,
                },
            ]);
        }
        State::Confirm => {
            let keep = render::confirm_button_rect(crate::app::Target::Keep).expect("keep");
            let card = render::confirm_rect();
            probes.extend([
                Probe {
                    name: "Keep is the confirmation's primary button",
                    at: Point {
                        x: keep.x + 6,
                        y: keep.y + keep.height as i32 / 2,
                    },
                    expected: p.accent_cyan,
                },
                Probe {
                    name: "the confirmation card",
                    at: Point {
                        x: card.x + 8,
                        y: card.bottom() - 8,
                    },
                    expected: p.card.opaque,
                },
            ]);
        }
        State::Text => {
            let large = choice_rect(size, Page::Text, 1);
            probes.extend([
                Probe {
                    name: "Large is chosen",
                    at: radio_centre(state, 1),
                    expected: p.accent_cyan,
                },
                Probe {
                    name: "Standard is not",
                    at: radio_centre(state, 0),
                    expected: p.surface_sunken,
                },
                Probe {
                    name: "focus ring round the 26 px row",
                    at: Point {
                        x: large.x + large.width as i32 / 2,
                        y: large.bottom() - 1,
                    },
                    expected: p.focus_ring,
                },
            ]);
        }
    }
    probes
}
