//! Reference renders of the rail with installed apps (#448), for review and structural checks.
//!
//! [`render`] paints the rail the default desktop shows (its five launcher rows, the terminal's
//! window focused) with no installed app, one, or several: [`RailState`]. The rail is the
//! session's own model ([`Apps`]) and painter (`clean_slate_ui::shell::Shell::paint_rail`), so
//! the pixels are the ones the shell commits. `examples/render_rail_reference.rs` writes them
//! as PNG files (`docs/design/m10-rail-installed-*.png`); CI never compares the files, the host
//! tests below check slots instead.

use alloc::vec::Vec;

use clean_slate_graphics::geometry::Size;
use clean_slate_graphics::pixel::BufferLayout;
use clean_slate_graphics::protocol::Event;
use clean_slate_graphics::window::WindowHandle;
use clean_slate_native_abi::launcher::{AppEntry, AppName, AppState, LauncherEvent};
use clean_slate_raster::Canvas;
use clean_slate_ui::shell::{Shell, ShellConfig, ShellSurfaceKind};
use clean_slate_ui::{QualityTier, CLEAN_SLATE_DARK};

use crate::apps::Apps;
use crate::session::surface_layout;

/// The output the reference rail is laid out for.
pub const OUTPUT: Size = Size {
    width: 1280,
    height: 800,
};

/// Which installed apps the reference rail shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RailState {
    /// None installed: the five launcher rows alone.
    None,
    /// One, running, with its only window minimised.
    One,
    /// Four installed: three fit after the rows (one running with a minimised window), the
    /// fourth is past the last slot and not shown.
    Several,
}

impl RailState {
    /// Every state, in file order.
    pub const ALL: [Self; 3] = [Self::None, Self::One, Self::Several];

    /// The state's file-name part.
    pub const fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::One => "one",
            Self::Several => "several",
        }
    }

    /// Installed apps the listing found.
    pub const fn installed(self) -> &'static [&'static str] {
        match self {
            Self::None => &[],
            Self::One => &["greeter"],
            Self::Several => &["alpha", "greeter", "zeta", "zz-past-the-rail"],
        }
    }
}

/// The default desktop's launcher rows, in manifest order (#237).
pub const ROWS: [&str; 5] = ["playground", "terminal", "monitor", "documents", "settings"];

fn name(name: &str) -> AppName {
    AppName::new(name.as_bytes()).expect("reference names are launcher names")
}

/// The rail model for `state`: the rows (the playground and the terminal running, the
/// terminal's window focused) and `state`'s installed apps, `greeter` running with its window
/// minimised.
pub fn apps(state: RailState) -> Apps {
    let mut apps = Apps::new();
    for (index, row) in ROWS.iter().enumerate() {
        let running = index < 2;
        apps.on_launcher(&LauncherEvent::Entry(AppEntry {
            service: 0x5302 + index as u32,
            state: if running {
                AppState::Running
            } else {
                AppState::Idle
            },
            generation: u32::from(running),
            pid: if running { 40 + index as u64 } else { 0 },
            name: name(row),
        }));
    }
    apps.on_launcher(&LauncherEvent::ListEnd {
        count: ROWS.len() as u8,
    });
    let terminal = WindowHandle(2);
    apps.on_window(&Event::WindowAdded {
        window: terminal,
        pid: 41,
    });
    apps.on_window(&Event::WindowFocused {
        window: Some(terminal),
    });
    apps.set_installed(
        state
            .installed()
            .iter()
            .map(|n| name(n))
            .collect::<Vec<_>>(),
    );
    if state != RailState::None {
        let greeter = WindowHandle(7);
        apps.installed_started(name("greeter"), 70);
        apps.on_window(&Event::WindowAdded {
            window: greeter,
            pid: 70,
        });
        apps.on_window(&Event::WindowMinimized {
            window: greeter,
            minimized: true,
        });
    }
    apps
}

/// The rail surface's buffer layout at [`OUTPUT`].
pub fn layout() -> BufferLayout {
    let shell = Shell::new(&CLEAN_SLATE_DARK, QualityTier::Q1, OUTPUT, ShellConfig::M10);
    let rail = shell
        .surfaces()
        .into_iter()
        .find(|surface| surface.kind == ShellSurfaceKind::Rail)
        .expect("the M10 shell has a rail");
    surface_layout(&rail).expect("the rail fits a buffer")
}

/// Paints the rail for `apps` into `canvas`, a buffer of [`layout`].
pub fn render_apps(canvas: &mut Canvas<'_>, apps: &Apps) {
    let mut shell = Shell::new(&CLEAN_SLATE_DARK, QualityTier::Q1, OUTPUT, ShellConfig::M10);
    shell.set_apps(apps.rail());
    shell.paint_rail(canvas);
}

/// Paints the reference rail for `state` into `canvas`, a buffer of [`layout`].
pub fn render(canvas: &mut Canvas<'_>, state: RailState) {
    render_apps(canvas, &apps(state));
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use clean_slate_graphics::geometry::Rect;
    use clean_slate_ui::shell::{RailApps, RAIL_APPS};

    fn pixels(apps: &Apps) -> Vec<u8> {
        let layout = layout();
        let mut bytes = vec![0u8; layout.byte_len()];
        render_apps(&mut Canvas::new(&mut bytes, layout).unwrap(), apps);
        bytes
    }

    fn slot_rect(slot: usize) -> Rect {
        let shell = Shell::new(&CLEAN_SLATE_DARK, QualityTier::Q1, OUTPUT, ShellConfig::M10);
        shell.rail_layout().item(slot).unwrap()
    }

    /// Pixels of `slot` that differ between two renders.
    fn differing(a: &[u8], b: &[u8], slot: usize) -> usize {
        let layout = layout();
        let rect = slot_rect(slot);
        let stride = layout.stride_bytes() as usize;
        let mut count = 0;
        for y in rect.y..rect.y + rect.height as i32 {
            let row = y as usize * stride;
            for x in rect.x..rect.x + rect.width as i32 {
                let at = row + x as usize * 4;
                if a[at..at + 4] != b[at..at + 4] {
                    count += 1;
                }
            }
        }
        count
    }

    fn empty() -> Vec<u8> {
        let layout = layout();
        let mut bytes = vec![0u8; layout.byte_len()];
        let mut shell = Shell::new(&CLEAN_SLATE_DARK, QualityTier::Q1, OUTPUT, ShellConfig::M10);
        shell.set_apps(RailApps::default());
        shell.paint_rail(&mut Canvas::new(&mut bytes, layout).unwrap());
        bytes
    }

    /// Zero, one and several installed apps: the rows' slots, then one slot per shown app,
    /// then nothing; every app slot of the 1280x800 rail is on screen.
    #[test]
    fn each_reference_rail_fills_the_rows_then_the_shown_apps() {
        let empty = empty();
        for (state, shown) in [
            (RailState::None, 0),
            (RailState::One, 1),
            (RailState::Several, 3),
        ] {
            let apps = apps(state);
            assert_eq!(apps.installed_listed(), state.installed().len());
            assert_eq!(apps.installed_shown(), shown, "{state:?}");
            let bytes = pixels(&apps);
            for slot in 0..RAIL_APPS {
                assert!(!slot_rect(slot).is_empty(), "slot {slot}");
                let ink = differing(&bytes, &empty, slot);
                if slot < ROWS.len() + shown {
                    assert!(ink > 50, "{state:?} slot {slot} is painted ({ink})");
                } else {
                    assert_eq!(ink, 0, "{state:?} slot {slot} is empty");
                }
            }
            // The terminal's window has focus: its slot is the selected one.
            assert_eq!(apps.rail().selected, Some(1));
        }
    }

    /// An installed app's rail item is drawn as a built-in row's: the same name in the same
    /// slot, idle, paints the same pixels whichever it is.
    #[test]
    fn an_installed_app_is_drawn_as_a_row_is() {
        let mut as_row = apps(RailState::None);
        as_row.on_launcher(&LauncherEvent::Entry(AppEntry {
            service: 0x5400,
            state: AppState::Idle,
            generation: 0,
            pid: 0,
            name: name("zeta"),
        }));
        let mut installed = apps(RailState::None);
        installed.set_installed(vec![name("zeta")]);
        let slot = ROWS.len();
        assert!(differing(&pixels(&as_row), &empty(), slot) > 50);
        assert_eq!(differing(&pixels(&as_row), &pixels(&installed), slot), 0);
    }

    /// Why the rail compares cut captions: `documentary` as a row paints the same slot as
    /// `documents`, so the rail does not show an installed `documentary` beside the row.
    #[test]
    fn a_name_cut_to_the_rails_width_can_read_as_a_rows_and_is_not_shown() {
        let row = |row_name: &str| {
            let mut apps = Apps::new();
            apps.on_launcher(&LauncherEvent::Entry(AppEntry {
                service: 0x5400,
                state: AppState::Idle,
                generation: 0,
                pid: 0,
                name: name(row_name),
            }));
            pixels(&apps)
        };
        assert_eq!(differing(&row("documents"), &row("documentary"), 0), 0);
        let mut apps = apps(RailState::None);
        apps.set_installed(vec![name("documentary")]);
        assert_eq!(apps.installed_shown(), 0);
    }

    /// The running and minimised marks show on an installed app as on a row: `greeter` runs
    /// with its window minimised, so its slot differs from the same app idle.
    #[test]
    fn a_running_installed_app_carries_the_running_and_minimised_marks() {
        let marked = apps(RailState::One);
        let slot = ROWS.len();
        let item = *marked.rail().get(slot).unwrap();
        assert!(item.running && item.minimized);
        let mut idle = apps(RailState::None);
        idle.set_installed(vec![name("greeter")]);
        assert!(!idle.rail().get(slot).unwrap().running);
        assert!(differing(&pixels(&marked), &pixels(&idle), slot) > 0);
    }
}
