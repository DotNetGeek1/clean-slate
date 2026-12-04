//! What the rail shows (#237): the rows init's launcher lists, then the installed apps (#448),
//! joined with the compositor's window list by pid.
//!
//! The launcher says which declared apps exist and whether each is running; the window list
//! says which windows are open, whose they are (the kernel-stamped pid) and which has focus.
//! A rail click on an app with a window focuses that window, restoring it first if it is
//! minimised (#357: the rail marks an app with a minimised window); on an app that is not
//! running it asks init to start it. Nothing here does I/O: the session sends `ActivateWindow` and the
//! binary sends the launcher's `START`.
//!
//! Installed apps (#448) follow the built-in rows, in the order [`crate::installed`] gives,
//! in the slots the rows leave: with the default desktop's five rows, three. An installed app
//! past the last slot is not shown (the shell's `[SHELL] installed` line counts it), and stays
//! startable from the native shell. The shell starts an installed app itself (syscall 30) and
//! tracks its child: it is running while that child runs, and its windows are the child's, so
//! a click focuses or restores them as for a built-in. An installed name that begins with a
//! built-in row's name, ignoring case, is not shown: a caption cut to the rail's width could
//! otherwise read as the built-in's.

use alloc::vec::Vec;

use clean_slate_graphics::protocol::Event;
use clean_slate_graphics::window::WindowHandle;
use clean_slate_native_abi::launcher::{AppEntry, AppName, AppState, LauncherEvent};
use clean_slate_ui::icon::Icon;
use clean_slate_ui::shell::{RailApp, RailApps, RailPower, RAIL_APPS, RAIL_LABEL_BYTES};
use clean_slate_ui::{text, CLEAN_SLATE_DARK};

/// What a rail click asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Raise and focus this window (`ActivateWindow`); `restore` when it is minimised, which
    /// the same request undoes.
    Activate {
        window: WindowHandle,
        name: AppName,
        restore: bool,
    },
    /// Ask init to start the row (`START`).
    Start(AppName),
    /// Start the installed app (#448) with syscall 30.
    Run(AppName),
    /// The power entry (#375): ask init to stop the system, then power off or restart
    /// (`SYSTEM_STOP`).
    Power(RailPower),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Window {
    handle: WindowHandle,
    pid: u64,
    minimized: bool,
}

/// Launcher rows in the order init first listed them, and the open windows.
///
/// The window list is on the heap (#356): it holds every window the compositor announces, in
/// the order it announced them, with no limit of its own.
#[derive(Clone, Debug, Default)]
pub struct Apps {
    rows: [Option<AppEntry>; RAIL_APPS],
    windows: Vec<Window>,
    focused: Option<WindowHandle>,
    /// Installed apps from the last listing (#448), in rail order.
    installed: Vec<AppName>,
    /// Init's first listing of the rows has ended (#448): until then no installed app is shown,
    /// so none can take a built-in row's slot or be compared with only some of the rows.
    rows_listed: bool,
    /// Installed apps the shell started that are still running: name and pid. One whose app
    /// was removed meanwhile stays here until it ends.
    children: Vec<(AppName, u64)>,
    /// #578: the installed app the kernel is starting for the shell, until it answers.
    starting: Option<AppName>,
}

impl Apps {
    pub const fn new() -> Self {
        Self {
            rows: [None; RAIL_APPS],
            windows: Vec::new(),
            focused: None,
            installed: Vec::new(),
            rows_listed: false,
            children: Vec::new(),
            starting: None,
        }
    }

    /// #448: the installed apps a listing found, in rail order; `true` when the rail may look
    /// different.
    pub fn set_installed(&mut self, names: Vec<AppName>) -> bool {
        if self.installed == names {
            return false;
        }
        self.installed = names;
        true
    }

    /// Installed apps the last listing found.
    pub fn installed_listed(&self) -> usize {
        self.installed.len()
    }

    /// Installed apps on the rail: those that fit after the rows and do not imitate one.
    pub fn installed_shown(&self) -> usize {
        self.shown_installed().count()
    }

    /// The shell started installed app `name` as process `pid`; `true` when the rail may look
    /// different.
    pub fn installed_started(&mut self, name: AppName, pid: u64) -> bool {
        let was_starting = self.starting == Some(name);
        if was_starting {
            self.starting = None;
        }
        if pid == 0 || self.children.iter().any(|child| child.1 == pid) {
            return was_starting;
        }
        self.children.push((name, pid));
        true
    }

    /// #578: the kernel is starting installed app `name` for the shell: it shows as running,
    /// and a click on it asks for nothing, until the kernel answers. `true` when the rail may
    /// look different.
    pub fn installed_starting(&mut self, name: AppName) -> bool {
        self.starting.replace(name) != Some(name)
    }

    /// #578: the start of installed app `name` was refused or failed; `true` when the rail
    /// may look different.
    pub fn installed_start_failed(&mut self, name: AppName) -> bool {
        if self.starting == Some(name) {
            self.starting = None;
            return true;
        }
        false
    }

    /// The installed app running as `pid` ended; `true` when the rail may look different.
    pub fn installed_ended(&mut self, pid: u64) -> bool {
        let before = self.children.len();
        self.children.retain(|child| child.1 != pid);
        self.children.len() != before
    }

    /// Open windows the compositor has announced.
    pub fn window_count(&self) -> usize {
        self.windows.len()
    }

    /// Folds a launcher event in; `true` when the rail may look different.
    pub fn on_launcher(&mut self, event: &LauncherEvent) -> bool {
        match *event {
            LauncherEvent::Entry(entry) | LauncherEvent::Changed(entry) => self.upsert(entry),
            // #448: the built-in rows are all known: installed apps may be shown after them.
            LauncherEvent::ListEnd { .. } => !core::mem::replace(&mut self.rows_listed, true),
            LauncherEvent::StartResult { .. } | LauncherEvent::StopResult(_) => false,
        }
    }

    /// Folds a window-list event in; `true` when the rail may look different. Other events
    /// are ignored.
    pub fn on_window(&mut self, event: &Event) -> bool {
        match *event {
            Event::WindowAdded { window, pid } => {
                if self.windows.iter().any(|w| w.handle == window) {
                    return false;
                }
                self.windows.push(Window {
                    handle: window,
                    pid,
                    minimized: false,
                });
                true
            }
            Event::WindowRemoved { window } => {
                let before = self.windows.len();
                self.windows.retain(|w| w.handle != window);
                self.windows.len() != before
            }
            Event::WindowFocused { window } => {
                let changed = self.focused != window;
                self.focused = window;
                changed
            }
            Event::WindowMinimized { window, minimized } => {
                let mut changed = false;
                for w in &mut self.windows {
                    if w.handle == window && w.minimized != minimized {
                        w.minimized = minimized;
                        changed = true;
                    }
                }
                changed
            }
            _ => false,
        }
    }

    /// Rows listed so far.
    pub fn len(&self) -> usize {
        self.rows.iter().flatten().count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The row in rail slot `slot`.
    pub fn row(&self, slot: usize) -> Option<&AppEntry> {
        self.rows.get(slot).and_then(Option::as_ref)
    }

    /// The rail's view: one item per row, running when init says so or a window is open,
    /// marked when one of its windows is minimised, selected when it owns the focused window.
    pub fn rail(&self) -> RailApps {
        let mut out = RailApps::default();
        for (slot, row) in self.rows.iter().enumerate() {
            let Some(row) = row else {
                continue;
            };
            let running = matches!(
                row.state,
                AppState::Starting | AppState::Running | AppState::Restarting
            ) || self.window_of(row.pid).is_some();
            out.apps[slot] = Some(self.item(&row.name, row.pid, running));
        }
        // #448: the installed apps, after the rows.
        let first = self.len();
        for (index, name) in self.shown_installed().enumerate() {
            let pid = self.child_of(name);
            let running = pid != 0 || self.starting == Some(*name);
            if let Some(slot) = out.apps.get_mut(first + index) {
                *slot = Some(self.item(name, pid, running));
            }
        }
        if self.focused.is_some() {
            out.selected = self.owner_of(self.focused);
        }
        out
    }

    /// The rail item of app `name` whose live instance is `pid` (0 for none).
    fn item(&self, name: &AppName, pid: u64, running: bool) -> RailApp {
        let minimized = self.windows_of(pid).any(|w| w.minimized);
        let (label, len) = display_name(name);
        let label = core::str::from_utf8(&label[..len]).unwrap_or("");
        RailApp::new(label, icon_for(name), running).with_minimized(minimized)
    }

    /// The installed apps on the rail, in slot order: those that fit in the slots the rows
    /// leave, leaving out any whose name begins with a row's name ignoring case.
    fn shown_installed(&self) -> impl Iterator<Item = &AppName> + '_ {
        let free = if self.rows_listed {
            RAIL_APPS.saturating_sub(self.len())
        } else {
            0
        };
        self.installed
            .iter()
            .filter(|name| !self.imitates_row(name) && !self.caption_shared(name))
            .take(free)
    }

    /// Whether another installed app's caption reads the same as `name`'s, ignoring case: then
    /// neither is shown, so one cannot pass for the other whichever the listing gives first.
    fn caption_shared(&self, name: &AppName) -> bool {
        let caption = caption(name);
        self.installed
            .iter()
            .filter(|other| *other != name)
            .any(|other| caption.same_as(&self::caption(other)))
    }

    /// Whether installed app `name` could be taken for a row on the rail: its name begins with
    /// the row's, ignoring ASCII case (equal names included), or the caption the rail draws
    /// for it, cut to the rail's width, reads the same as the row's ignoring case (`documentary`
    /// and `documents` both read `Docume…`).
    fn imitates_row(&self, name: &AppName) -> bool {
        let caption = caption(name);
        let name = name.as_bytes();
        self.rows.iter().flatten().any(|row| {
            let row_name = row.name.as_bytes();
            (name.len() >= row_name.len() && name[..row_name.len()].eq_ignore_ascii_case(row_name))
                || caption.same_as(&self::caption(&row.name))
        })
    }

    /// The pid of the running child of installed app `name`, or 0.
    fn child_of(&self, name: &AppName) -> u64 {
        self.children
            .iter()
            .find(|child| child.0 == *name)
            .map_or(0, |child| child.1)
    }

    /// What a click on rail slot `slot` asks for: restore and focus the app's minimised
    /// window if it has one, else focus its window if it has one, else start it when init would
    /// (`Idle` or `Down`). A row that is starting or restarting with no window yet asks for
    /// nothing. A click on a power item (#375) asks for its [`Action::Power`].
    ///
    /// An installed app (#448) is the same, by its child's pid: a click with no window starts
    /// it when it is not running ([`Action::Run`]) and asks for nothing while it runs.
    pub fn action(&self, slot: usize) -> Option<Action> {
        if let Some(power) = RailPower::at(slot) {
            return Some(Action::Power(power));
        }
        let (name, pid, start) = match self.row(slot) {
            Some(row) => (
                row.name,
                row.pid,
                match row.state {
                    AppState::Idle | AppState::Down => Some(Action::Start(row.name)),
                    AppState::Starting | AppState::Running | AppState::Restarting => None,
                },
            ),
            None => {
                let name = *self.shown_installed().nth(slot.checked_sub(self.len())?)?;
                let pid = self.child_of(&name);
                let idle = pid == 0 && self.starting != Some(name);
                (name, pid, idle.then_some(Action::Run(name)))
            }
        };
        if let Some(window) = self.windows_of(pid).find(|w| w.minimized) {
            return Some(Action::Activate {
                window: window.handle,
                name,
                restore: true,
            });
        }
        if let Some(window) = self.window_of(pid) {
            return Some(Action::Activate {
                window,
                name,
                restore: false,
            });
        }
        start
    }

    fn upsert(&mut self, entry: AppEntry) -> bool {
        if let Some(row) = self
            .rows
            .iter_mut()
            .flatten()
            .find(|row| row.name == entry.name)
        {
            let changed = *row != entry;
            *row = entry;
            return changed;
        }
        match self.rows.iter_mut().find(|row| row.is_none()) {
            Some(slot) => {
                *slot = Some(entry);
                true
            }
            // More rows than rail slots: the extra ones are not shown.
            None => false,
        }
    }

    /// The windows of instance `pid` in listing order. No live instance (pid 0) owns none.
    fn windows_of(&self, pid: u64) -> impl Iterator<Item = &Window> + '_ {
        self.windows
            .iter()
            .filter(move |w| pid != 0 && w.pid == pid)
    }

    /// The window of instance `pid`: the focused one if it is its, else the first listed.
    fn window_of(&self, pid: u64) -> Option<WindowHandle> {
        let mut first = None;
        for window in self.windows_of(pid) {
            if Some(window.handle) == self.focused {
                return Some(window.handle);
            }
            first = first.or(Some(window.handle));
        }
        first
    }

    /// The rail slot whose app owns `window`: a row's, or a shown installed app's.
    fn owner_of(&self, window: Option<WindowHandle>) -> Option<usize> {
        let window = window?;
        let pid = self.windows.iter().find(|w| w.handle == window)?.pid;
        if pid == 0 {
            return None;
        }
        self.rows
            .iter()
            .position(|row| row.is_some_and(|row| row.pid == pid))
            .or_else(|| {
                self.shown_installed()
                    .position(|name| self.child_of(name) == pid)
                    .map(|index| self.len() + index)
            })
    }
}

/// `terminal` → `Terminal`: the launch name with its first letter capitalised.
fn display_name(name: &AppName) -> ([u8; RAIL_LABEL_BYTES], usize) {
    let mut out = [0u8; RAIL_LABEL_BYTES];
    let bytes = name.as_bytes();
    let len = bytes.len().min(RAIL_LABEL_BYTES);
    out[..len].copy_from_slice(&bytes[..len]);
    if let Some(first) = out.first_mut() {
        first.make_ascii_uppercase();
    }
    (out, len)
}

/// What a rail caption shows: the label's visible part, and whether an ellipsis follows it.
#[derive(Clone, Copy)]
struct Caption {
    visible: [u8; RAIL_LABEL_BYTES],
    len: usize,
    ellipsis: bool,
}

impl Caption {
    /// Whether two captions read the same, ignoring ASCII case.
    fn same_as(&self, other: &Self) -> bool {
        self.ellipsis == other.ellipsis
            && self.visible[..self.len].eq_ignore_ascii_case(&other.visible[..other.len])
    }
}

/// The caption the rail draws for `name`: its label fitted, in the caption style, to the width
/// `clean_slate_ui::widgets::RailItem` gives it (the rail item less its insets and a gap), in
/// the theme the shell paints with.
fn caption(name: &AppName) -> Caption {
    let (label, len) = display_name(name);
    let label = core::str::from_utf8(&label[..len]).unwrap_or("");
    let theme = &CLEAN_SLATE_DARK;
    let width = theme
        .shell
        .rail_width
        .saturating_sub(2 * theme.shell.rail_item_inset)
        .saturating_sub(theme.spacing.xs);
    let fit = text::fit(theme, theme.type_scale.caption, label, width);
    let mut visible = [0u8; RAIL_LABEL_BYTES];
    let len = fit.visible.len().min(RAIL_LABEL_BYTES);
    visible[..len].copy_from_slice(&fit.visible.as_bytes()[..len]);
    Caption {
        visible,
        len,
        ellipsis: fit.ellipsis,
    }
}

/// The rail icon: the app's initial, until apps declare icons.
fn icon_for(name: &AppName) -> Icon {
    let first = name.as_bytes().first().copied().unwrap_or(b'?');
    Icon::Monogram(char::from(first.to_ascii_uppercase()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(s: &str) -> AppName {
        AppName::new(s.as_bytes()).unwrap()
    }

    fn entry(n: &str, state: AppState, pid: u64) -> AppEntry {
        AppEntry {
            service: 1,
            state,
            generation: 1,
            pid,
            name: name(n),
        }
    }

    fn listed() -> Apps {
        let mut apps = Apps::new();
        assert!(apps.on_launcher(&LauncherEvent::Entry(entry(
            "playground",
            AppState::Running,
            40
        ))));
        assert!(apps.on_launcher(&LauncherEvent::Entry(entry("terminal", AppState::Idle, 0))));
        // #448: the end of the first listing may let installed apps onto the rail.
        assert!(apps.on_launcher(&LauncherEvent::ListEnd { count: 2 }));
        apps
    }

    #[test]
    fn rows_become_capitalised_rail_items_in_listing_order() {
        let apps = listed();
        let rail = apps.rail();
        assert_eq!(rail.len(), 2);
        let first = rail.get(0).unwrap();
        assert_eq!(first.label(), "Playground");
        assert_eq!(first.icon, Icon::Monogram('P'));
        assert!(first.running);
        let second = rail.get(1).unwrap();
        assert_eq!(second.label(), "Terminal");
        assert!(!second.running);
        assert_eq!(rail.selected, None);
    }

    #[test]
    fn an_idle_app_starts_and_a_windowed_one_is_focused() {
        let mut apps = listed();
        assert_eq!(apps.action(1), Some(Action::Start(name("terminal"))));
        assert_eq!(apps.action(0), None, "running, but no window yet");
        assert_eq!(apps.action(5), None);

        let window = WindowHandle(3);
        assert!(apps.on_window(&Event::WindowAdded { window, pid: 40 }));
        assert!(!apps.on_window(&Event::WindowAdded { window, pid: 40 }));
        assert_eq!(
            apps.action(0),
            Some(Action::Activate {
                window,
                name: name("playground"),
                restore: false,
            })
        );
        assert!(apps.on_window(&Event::WindowFocused {
            window: Some(window)
        }));
        assert_eq!(apps.rail().selected, Some(0));
    }

    #[test]
    fn the_power_items_ask_for_a_system_stop_with_or_without_apps() {
        for apps in [Apps::new(), listed()] {
            assert_eq!(
                apps.action(RailPower::ShutDown.slot()),
                Some(Action::Power(RailPower::ShutDown))
            );
            assert_eq!(
                apps.action(RailPower::Restart.slot()),
                Some(Action::Power(RailPower::Restart))
            );
        }
        assert_eq!(Apps::new().action(RAIL_APPS - 1), None);
    }

    #[test]
    fn the_rail_follows_starts_exits_and_restarts() {
        let mut apps = listed();
        assert!(apps.on_launcher(&LauncherEvent::Changed(entry(
            "terminal",
            AppState::Starting,
            52
        ))));
        assert!(apps.rail().get(1).unwrap().running);
        assert_eq!(apps.action(1), None, "starting: wait for its window");
        apps.on_window(&Event::WindowAdded {
            window: WindowHandle(4),
            pid: 52,
        });
        apps.on_window(&Event::WindowFocused {
            window: Some(WindowHandle(4)),
        });
        assert_eq!(apps.rail().selected, Some(1));

        // The terminal exits: its window goes, init reports it idle again.
        assert!(apps.on_window(&Event::WindowRemoved {
            window: WindowHandle(4)
        }));
        apps.on_window(&Event::WindowFocused { window: None });
        assert!(apps.on_launcher(&LauncherEvent::Changed(entry(
            "terminal",
            AppState::Idle,
            0
        ))));
        let rail = apps.rail();
        assert!(!rail.get(1).unwrap().running);
        assert_eq!(rail.selected, None);
        assert_eq!(apps.action(1), Some(Action::Start(name("terminal"))));

        // A crash under a restart policy: restarting, then running under a new pid.
        apps.on_launcher(&LauncherEvent::Changed(entry(
            "playground",
            AppState::Restarting,
            0,
        )));
        assert!(apps.rail().get(0).unwrap().running);
        assert_eq!(apps.action(0), None);
        apps.on_launcher(&LauncherEvent::Changed(entry(
            "playground",
            AppState::Running,
            61,
        )));
        assert!(
            !apps.on_launcher(&LauncherEvent::Changed(entry(
                "playground",
                AppState::Running,
                61
            ))),
            "no change, no repaint"
        );
    }

    #[test]
    fn a_stale_window_of_an_old_pid_is_not_the_apps() {
        let mut apps = listed();
        apps.on_window(&Event::WindowAdded {
            window: WindowHandle(9),
            pid: 40,
        });
        apps.on_launcher(&LauncherEvent::Changed(entry(
            "playground",
            AppState::Idle,
            0,
        )));
        assert_eq!(apps.action(0), Some(Action::Start(name("playground"))));
    }

    #[test]
    fn a_minimised_window_marks_its_app_and_a_click_restores_it() {
        let mut apps = listed();
        let (window, other) = (WindowHandle(3), WindowHandle(4));
        apps.on_window(&Event::WindowAdded { window, pid: 40 });
        apps.on_window(&Event::WindowFocused {
            window: Some(window),
        });
        assert!(!apps.rail().get(0).unwrap().minimized);

        assert!(apps.on_window(&Event::WindowMinimized {
            window,
            minimized: true
        }));
        assert!(
            !apps.on_window(&Event::WindowMinimized {
                window,
                minimized: true
            }),
            "no change, no repaint"
        );
        apps.on_window(&Event::WindowFocused { window: None });
        let rail = apps.rail();
        let item = rail.get(0).unwrap();
        assert!(item.minimized && item.running);
        assert_eq!(rail.selected, None);
        assert!(!rail.get(1).unwrap().minimized);
        let restore = Some(Action::Activate {
            window,
            name: name("playground"),
            restore: true,
        });
        assert_eq!(apps.action(0), restore, "its only window is minimised");

        // With a second window of the app focused, the click still brings back the minimised
        // one: the marker is what the click acts on.
        apps.on_window(&Event::WindowAdded {
            window: other,
            pid: 40,
        });
        apps.on_window(&Event::WindowFocused {
            window: Some(other),
        });
        assert_eq!(apps.action(0), restore);
        assert_eq!(apps.rail().selected, Some(0));

        // Restored: the marker goes and a click focuses as before.
        assert!(apps.on_window(&Event::WindowMinimized {
            window,
            minimized: false
        }));
        assert!(!apps.rail().get(0).unwrap().minimized);
        assert_eq!(
            apps.action(0),
            Some(Action::Activate {
                window: other,
                name: name("playground"),
                restore: false,
            })
        );

        // A minimised window that goes away takes the marker with it.
        apps.on_window(&Event::WindowMinimized {
            window,
            minimized: true,
        });
        assert!(apps.on_window(&Event::WindowRemoved { window }));
        assert!(!apps.rail().get(0).unwrap().minimized);
    }

    #[test]
    fn more_rows_than_slots_are_dropped() {
        let mut apps = Apps::new();
        for i in 0..RAIL_APPS + 2 {
            let n = format!("app{i}");
            apps.on_launcher(&LauncherEvent::Entry(entry(&n, AppState::Idle, 0)));
        }
        assert_eq!(apps.len(), RAIL_APPS);
        assert_eq!(apps.rail().len(), RAIL_APPS);
    }

    fn installed(names: &[&str]) -> Vec<AppName> {
        names.iter().map(|n| name(n)).collect()
    }

    fn labels(apps: &Apps) -> Vec<String> {
        let rail = apps.rail();
        (0..RAIL_APPS)
            .filter_map(|slot| rail.get(slot).map(|item| String::from(item.label())))
            .collect()
    }

    /// #448: installed apps follow the rows, none, one or several, and a new listing replaces
    /// the last one.
    #[test]
    fn installed_apps_follow_the_rows() {
        let mut apps = listed();
        assert!(!apps.set_installed(Vec::new()), "none before, none now");
        assert_eq!(labels(&apps), ["Playground", "Terminal"]);
        assert_eq!(apps.action(2), None);

        assert!(apps.set_installed(installed(&["greeter"])));
        assert!(
            !apps.set_installed(installed(&["greeter"])),
            "no change, no repaint"
        );
        assert_eq!(labels(&apps), ["Playground", "Terminal", "Greeter"]);
        let item = *apps.rail().get(2).unwrap();
        assert_eq!(item.icon, Icon::Monogram('G'));
        assert!(!item.running && !item.minimized);
        assert_eq!(apps.action(2), Some(Action::Run(name("greeter"))));

        assert!(apps.set_installed(installed(&["alpha", "greeter", "zeta"])));
        assert_eq!(
            labels(&apps),
            ["Playground", "Terminal", "Alpha", "Greeter", "Zeta"]
        );
        assert_eq!(apps.action(4), Some(Action::Run(name("zeta"))));
        assert_eq!((apps.installed_listed(), apps.installed_shown()), (3, 3));

        // Removed: gone from the rail at the next listing.
        assert!(apps.set_installed(installed(&["zeta"])));
        assert_eq!(labels(&apps), ["Playground", "Terminal", "Zeta"]);
        assert_eq!(apps.action(3), None);
    }

    /// #448: no installed app is shown until init's listing of the rows has ended, so none can
    /// take a row's slot; then they fill the slots the rows leave, and those past the last slot
    /// are counted but not shown.
    #[test]
    fn installed_apps_fill_only_the_slots_the_rows_leave() {
        let mut apps = Apps::new();
        let many: Vec<String> = (0..RAIL_APPS + 3).map(|i| format!("app{i:02}")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        apps.set_installed(installed(&many));
        assert_eq!(apps.installed_shown(), 0);
        assert_eq!(apps.action(0), None);
        apps.on_launcher(&LauncherEvent::Entry(entry(
            "playground",
            AppState::Idle,
            0,
        )));
        apps.on_launcher(&LauncherEvent::Entry(entry("terminal", AppState::Idle, 0)));
        assert_eq!(apps.rail().len(), 2, "rows only, until the listing ends");
        assert!(apps.on_launcher(&LauncherEvent::ListEnd { count: 2 }));
        assert!(!apps.on_launcher(&LauncherEvent::ListEnd { count: 2 }));
        assert_eq!(apps.rail().len(), RAIL_APPS);
        assert_eq!(
            (apps.installed_listed(), apps.installed_shown()),
            (RAIL_APPS + 3, RAIL_APPS - 2)
        );
        assert_eq!(labels(&apps)[..3], ["Playground", "Terminal", "App00"]);
        assert_eq!(
            apps.action(RAIL_APPS - 1),
            Some(Action::Run(name(&format!("app{:02}", RAIL_APPS - 3))))
        );
        // The power items are still the power items.
        assert_eq!(
            apps.action(RailPower::ShutDown.slot()),
            Some(Action::Power(RailPower::ShutDown))
        );
    }

    /// #448: an installed app whose name begins with a row's, in any case, is not shown, so a
    /// caption cut to the rail's width cannot pass for a built-in's.
    #[test]
    fn an_installed_app_cannot_pass_for_a_row() {
        let mut apps = listed();
        apps.set_installed(installed(&["Terminal2", "PLAYGROUNDS", "term", "greeter"]));
        assert_eq!(labels(&apps), ["Playground", "Terminal", "Term", "Greeter"]);
        assert_eq!((apps.installed_listed(), apps.installed_shown()), (4, 2));
        assert_eq!(apps.action(2), Some(Action::Run(name("term"))));

        // A name that is not a row's but whose caption, cut to the rail's width, reads as one.
        apps.on_launcher(&LauncherEvent::Entry(entry("documents", AppState::Idle, 0)));
        assert!(caption(&name("documentary")).same_as(&caption(&name("documents"))));
        assert!(!caption(&name("docs")).same_as(&caption(&name("documents"))));
        apps.set_installed(installed(&["documentary", "DOCUMENTAL", "docs"]));
        assert_eq!(
            labels(&apps),
            ["Playground", "Terminal", "Documents", "Docs"]
        );
    }

    /// #448: two installed apps whose captions read the same, ignoring case, are both hidden,
    /// whatever order the listing gives them in; others are not affected.
    #[test]
    fn installed_apps_whose_captions_collide_are_both_hidden() {
        let mut apps = listed();
        assert!(caption(&name("greetings1")).same_as(&caption(&name("greetings2"))));
        for order in [
            ["greetings1", "greetings2", "zeta"],
            ["zeta", "greetings2", "greetings1"],
        ] {
            apps.set_installed(installed(&order));
            assert_eq!(labels(&apps), ["Playground", "Terminal", "Zeta"]);
        }
    }

    /// #448: an installed app is launched, closed and launched again as a built-in is: running
    /// while its child runs, its window focused or restored by a click, the rail selecting it
    /// while its window has focus, and startable again once it ends.
    #[test]
    fn an_installed_app_launches_closes_and_relaunches_like_a_row() {
        let mut apps = listed();
        apps.set_installed(installed(&["greeter"]));
        let greeter = name("greeter");
        assert_eq!(apps.action(2), Some(Action::Run(greeter)));

        // Started: running, and a click asks for nothing until it has a window.
        assert!(apps.installed_started(greeter, 70));
        assert!(!apps.installed_started(greeter, 70));
        assert!(apps.rail().get(2).unwrap().running);
        assert_eq!(apps.action(2), None);

        let window = WindowHandle(8);
        apps.on_window(&Event::WindowAdded { window, pid: 70 });
        apps.on_window(&Event::WindowFocused {
            window: Some(window),
        });
        assert_eq!(apps.rail().selected, Some(2));
        let switch = Some(Action::Activate {
            window,
            name: greeter,
            restore: false,
        });
        assert_eq!(apps.action(2), switch);

        // Minimised: marked, and a click restores it.
        apps.on_window(&Event::WindowMinimized {
            window,
            minimized: true,
        });
        apps.on_window(&Event::WindowFocused { window: None });
        let item = *apps.rail().get(2).unwrap();
        assert!(item.minimized && item.running);
        assert_eq!(
            apps.action(2),
            Some(Action::Activate {
                window,
                name: greeter,
                restore: true,
            })
        );

        // Closed: its window goes and its child ends; a click starts it again.
        apps.on_window(&Event::WindowRemoved { window });
        assert!(apps.installed_ended(70));
        assert!(!apps.installed_ended(70));
        let item = *apps.rail().get(2).unwrap();
        assert!(!item.running && !item.minimized);
        assert_eq!(apps.action(2), Some(Action::Run(greeter)));

        // Relaunched under a new pid; an old window of the old pid is not its.
        apps.on_window(&Event::WindowAdded {
            window: WindowHandle(9),
            pid: 70,
        });
        assert!(apps.installed_started(greeter, 71));
        assert_eq!(apps.action(2), None);
        apps.on_window(&Event::WindowAdded {
            window: WindowHandle(10),
            pid: 71,
        });
        assert_eq!(
            apps.action(2),
            Some(Action::Activate {
                window: WindowHandle(10),
                name: greeter,
                restore: false,
            })
        );
    }

    /// #578: while the kernel starts an installed app the rail shows it running and a click on
    /// it asks for nothing; a refusal makes it startable again, a start makes it its child's.
    #[test]
    fn an_installed_app_being_started_shows_as_running_until_the_kernel_answers() {
        let mut apps = listed();
        apps.set_installed(installed(&["greeter", "other"]));
        let greeter = name("greeter");
        assert!(apps.installed_starting(greeter));
        assert!(!apps.installed_starting(greeter));
        assert!(apps.rail().get(2).unwrap().running);
        assert_eq!(apps.action(2), None);
        assert_eq!(apps.action(3), Some(Action::Run(name("other"))));
        // Refused: startable again; a refusal for another name changes nothing.
        assert!(!apps.installed_start_failed(name("other")));
        assert!(apps.installed_start_failed(greeter));
        assert!(!apps.rail().get(2).unwrap().running);
        assert_eq!(apps.action(2), Some(Action::Run(greeter)));
        // Started: the child's from then on.
        apps.installed_starting(greeter);
        assert!(apps.installed_started(greeter, 70));
        assert!(!apps.installed_start_failed(greeter));
        assert!(apps.rail().get(2).unwrap().running);
        assert!(apps.installed_ended(70));
        assert_eq!(apps.action(2), Some(Action::Run(greeter)));
    }

    /// #448: removing an installed app while it runs takes it off the rail; its child is
    /// still tracked, and the rail shows it running again if it is listed again.
    #[test]
    fn a_removed_app_leaves_the_rail_while_its_child_runs_on() {
        let mut apps = listed();
        apps.set_installed(installed(&["greeter"]));
        apps.installed_started(name("greeter"), 70);
        apps.on_window(&Event::WindowAdded {
            window: WindowHandle(8),
            pid: 70,
        });
        apps.on_window(&Event::WindowFocused {
            window: Some(WindowHandle(8)),
        });
        assert!(apps.set_installed(Vec::new()));
        assert_eq!(labels(&apps), ["Playground", "Terminal"]);
        assert_eq!(apps.rail().selected, None);
        assert!(apps.set_installed(installed(&["greeter"])));
        assert!(apps.rail().get(2).unwrap().running);
        assert_eq!(apps.rail().selected, Some(2));
        assert!(apps.installed_ended(70));
    }

    #[test]
    fn the_window_list_has_no_fixed_limit() {
        use clean_slate_graphics::limits::MAX_WINDOWS;
        let mut apps = listed();
        let count = MAX_WINDOWS as u32 * 3;
        for handle in 1..=count {
            assert!(apps.on_window(&Event::WindowAdded {
                window: WindowHandle(handle),
                pid: 40,
            }));
        }
        assert_eq!(apps.window_count(), count as usize);
        // The newest window, past the compositor's old limit, still belongs to its app.
        apps.on_window(&Event::WindowFocused {
            window: Some(WindowHandle(count)),
        });
        assert_eq!(apps.rail().selected, Some(0));
        assert!(apps.on_window(&Event::WindowRemoved {
            window: WindowHandle(count),
        }));
        assert!(!apps.on_window(&Event::WindowRemoved {
            window: WindowHandle(count),
        }));
        assert_eq!(apps.window_count(), count as usize - 1);
    }
}
