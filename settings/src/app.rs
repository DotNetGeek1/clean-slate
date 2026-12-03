//! The app's state and actions, sans IO.
//!
//! Three pages: the keyboard layout, the display mode and the text size. Choosing an option
//! applies it at once and saves the record:
//!
//! - a layout goes to the compositor as `SetKeyboardLayout` and is saved at once; a refusal
//!   puts the previous layout back and saves that;
//! - a display size goes as `SetDisplayMode`. When the `OutputChanged` for it arrives the app
//!   asks "Keep this display mode?" with a countdown of [`CONFIRM_NS`]; Enter or Keep saves it,
//!   and Escape, Revert or the countdown running out sends the previous size back without
//!   saving anything. So the record (and the boot instance, which re-applies it) only ever
//!   holds a size a person kept while seeing it; a refusal says so;
//! - a text size changes this window's text at once and is saved.
//!
//! The app never does IO: the session sends [`App::take_requests`] and the binary saves
//! [`App::take_save`], then reports the result with [`App::saved`].

use alloc::vec::Vec;
use core::fmt::Write;

use clean_slate_graphics::input::{KeyState, KeyUsage, Modifiers, PointerButton};
use clean_slate_graphics::keymap::LayoutId;
use clean_slate_graphics::mode::{ModeEntry, ModeFlags, MAX_OFFERED_MODES};
use clean_slate_graphics::protocol::{
    ProtocolError, Request, OP_SET_DISPLAY_MODE, OP_SET_KEYBOARD_LAYOUT,
};
use clean_slate_graphics::{Event, Fixed24_8, Point};
use clean_slate_ui::tokens::{Theme, CLEAN_SLATE_DARK};

use crate::record::{layout_label, layout_name, layouts, DisplaySize, Settings, TextSize};
use crate::report::Line;
use crate::text::Text;

pub const THEME: &Theme = &CLEAN_SLATE_DARK;

const KEY_TAB: KeyUsage = KeyUsage(0x2B);
const KEY_SPACE: KeyUsage = KeyUsage(0x2C);
const KEY_ENTER: KeyUsage = KeyUsage(0x28);
const KEY_RIGHT: KeyUsage = KeyUsage(0x4F);
const KEY_LEFT: KeyUsage = KeyUsage(0x50);
const KEY_DOWN: KeyUsage = KeyUsage(0x51);
const KEY_UP: KeyUsage = KeyUsage(0x52);
const KEY_ESCAPE: KeyUsage = KeyUsage(0x29);

/// How long a new display mode waits to be kept before the previous one comes back.
pub const CONFIRM_NS: u64 = 15_000_000_000;
const SECOND_NS: u64 = 1_000_000_000;
/// How long the confirmation is on screen before Enter or Keep can keep the new mode: a key
/// or click meant for the page underneath does not keep a mode the user has not seen.
pub const CONFIRM_ARM_NS: u64 = SECOND_NS;
/// Times the previous mode is sent back in all when the compositor refuses it (it is busy
/// presenting), one [`REVERT_RETRY_NS`] apart, before the app gives up and says so.
pub const REVERT_ATTEMPTS: u32 = 5;
pub const REVERT_RETRY_NS: u64 = SECOND_NS;

/// Columns of the display page's grid of sizes.
pub const MODE_COLUMNS: usize = 2;

/// A page of the window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Page {
    Keyboard,
    Display,
    Text,
}

impl Page {
    pub const ALL: [Self; 3] = [Self::Keyboard, Self::Display, Self::Text];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Keyboard => "Keyboard",
            Self::Display => "Display",
            Self::Text => "Text size",
        }
    }

    pub const fn word(self) -> &'static str {
        match self {
            Self::Keyboard => "keyboard",
            Self::Display => "display",
            Self::Text => "text",
        }
    }

    const fn index(self) -> usize {
        self as usize
    }
}

/// What the pointer can be over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    Page(Page),
    /// Option `index` of the page shown.
    Choice(usize),
    /// The confirmation's Keep button.
    Keep,
    /// The confirmation's Revert button.
    Revert,
}

/// A new display mode waiting to be kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Confirm {
    /// What comes back if it is not kept.
    pub previous: DisplaySize,
    /// What is shown now.
    pub shown: DisplaySize,
    /// When it was put up, on the monotonic clock.
    pub opened_ns: u64,
    /// When it is reverted, on the monotonic clock.
    pub deadline_ns: u64,
}

impl Confirm {
    /// Whether a press at `time_ns` (the event's own time) may keep the new mode: it began
    /// [`CONFIRM_ARM_NS`] or more after the confirmation was put up.
    pub const fn armed(&self, time_ns: u64) -> bool {
        time_ns >= self.opened_ns.saturating_add(CONFIRM_ARM_NS)
    }
}

/// Why a new display mode was reverted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevertReason {
    Timeout,
    Escape,
    Button,
    /// The window was closed before the mode was kept.
    Close,
    /// Init stopped the app before the mode was kept.
    Stop,
    /// The monotonic clock could not be read, so the countdown cannot run.
    Clock,
}

impl RevertReason {
    pub const fn word(self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::Escape => "escape",
            Self::Button => "button",
            Self::Close => "close",
            Self::Stop => "stop",
            Self::Clock => "clock",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tone {
    Info,
    Warning,
}

/// The status line.
#[derive(Clone, Copy, Debug)]
pub struct Notice {
    pub text: Text<64>,
    pub tone: Tone,
}

/// The display page's list, as `ListDisplayModes` answered it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Modes {
    /// Not asked yet, or not all entries in.
    Waiting,
    /// Every entry arrived.
    Listed,
    /// The compositor refused the list.
    Unavailable,
}

/// One option of a page, as the page shows it.
#[derive(Clone, Copy, Debug)]
pub struct Choice {
    pub label: Text<24>,
    /// Right of the label: the layout's short name, the strike size, `current`.
    pub detail: Text<16>,
    /// The option in force.
    pub selected: bool,
    /// It can be chosen (a display size the output cannot set cannot).
    pub enabled: bool,
}

pub struct App {
    page: Page,
    settings: Settings,
    modes: [Option<ModeEntry>; MAX_OFFERED_MODES],
    mode_count: usize,
    modes_state: Modes,
    /// The output's size, from `Welcome` and each `OutputChanged`.
    current: Option<DisplaySize>,
    /// The option the keyboard moves between.
    focus: usize,
    hover: Option<Target>,
    focused: bool,
    notice: Option<Notice>,
    requests: Vec<Request>,
    /// A `SetDisplayMode` sent and not yet seen to take effect, and the size it replaces.
    pending_mode: Option<DisplaySize>,
    asked_from: Option<DisplaySize>,
    /// A new mode waiting to be kept.
    confirm: Option<Confirm>,
    /// The previous mode sent back, not yet seen to take effect.
    reverting: Option<DisplaySize>,
    /// Times `reverting` was sent, and when it is sent again after a refusal.
    revert_sent: u32,
    retry_at: Option<u64>,
    /// Where the pointer is over the window, to find what it is over when the page changes.
    pointer: Option<Point>,
    /// The monotonic clock as last told ([`Self::tick`]).
    now_ns: u64,
    /// The layout in force before the last `SetKeyboardLayout`, until it is known accepted.
    previous_layout: Option<LayoutId>,
    save: bool,
    /// The record can be saved (a state directory exists).
    saving: bool,
    lines: Vec<Line>,
    changed: bool,
    exit: bool,
}

impl App {
    /// The app at start with `settings` from the record; `saving` is whether there is a state
    /// directory to save to.
    pub fn new(settings: Settings, saving: bool) -> Self {
        let mut app = Self {
            page: Page::Keyboard,
            settings,
            modes: [None; MAX_OFFERED_MODES],
            mode_count: 0,
            modes_state: Modes::Waiting,
            current: None,
            focus: 0,
            hover: None,
            focused: false,
            notice: None,
            requests: Vec::new(),
            pending_mode: None,
            asked_from: None,
            confirm: None,
            reverting: None,
            revert_sent: 0,
            retry_at: None,
            pointer: None,
            now_ns: 0,
            previous_layout: None,
            save: false,
            saving,
            lines: Vec::new(),
            changed: true,
            exit: false,
        };
        app.focus = app.selected_index().unwrap_or(0);
        app
    }

    // ---- reading ------------------------------------------------------------------------------

    pub const fn page(&self) -> Page {
        self.page
    }

    pub const fn settings(&self) -> &Settings {
        &self.settings
    }

    pub const fn text_size(&self) -> TextSize {
        self.settings.text
    }

    pub const fn focus(&self) -> usize {
        self.focus
    }

    pub const fn hover(&self) -> Option<Target> {
        self.hover
    }

    pub const fn focused(&self) -> bool {
        self.focused
    }

    pub const fn notice(&self) -> Option<&Notice> {
        self.notice.as_ref()
    }

    pub const fn modes_state(&self) -> Modes {
        self.modes_state
    }

    pub const fn current(&self) -> Option<DisplaySize> {
        self.current
    }

    pub const fn pending_mode(&self) -> Option<DisplaySize> {
        self.pending_mode
    }

    pub const fn confirm(&self) -> Option<Confirm> {
        self.confirm
    }

    /// Whole seconds left before the new mode is reverted, rounded up.
    pub fn seconds_left(&self) -> u64 {
        self.confirm.map_or(0, |c| {
            c.deadline_ns
                .saturating_sub(self.now_ns)
                .div_ceil(SECOND_NS)
        })
    }

    /// When the app next needs [`Self::tick`]: the countdown's next whole second, or its end,
    /// or a refused revert's next try. Always after the clock as last told, so a caller that
    /// sleeps until it never spins.
    pub fn next_tick(&self) -> Option<u64> {
        let countdown = self.confirm.map(|c| {
            let left = c.deadline_ns.saturating_sub(self.now_ns);
            let step = match left % SECOND_NS {
                0 => SECOND_NS.min(left),
                part => part,
            };
            self.now_ns.saturating_add(step.max(1))
        });
        let retry = self
            .retry_at
            .map(|at| at.max(self.now_ns.saturating_add(1)));
        match (countdown, retry) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// The monotonic clock moved to `now_ns`: a new mode not kept by its deadline is reverted;
    /// a refused revert is sent again when due; the countdown repaints.
    pub fn tick(&mut self, now_ns: u64) {
        self.now_ns = self.now_ns.max(now_ns);
        if let Some(c) = self.confirm {
            if self.now_ns >= c.deadline_ns {
                self.revert(RevertReason::Timeout);
            }
            self.changed = true;
        }
        if self.retry_at.is_some_and(|at| self.now_ns >= at) {
            self.retry_at = None;
            self.send_revert();
        }
    }

    /// The monotonic clock could not be read: a countdown cannot run, so a new mode waiting to
    /// be kept is reverted now, and a refused revert is sent again now rather than on a clock
    /// that does not move.
    pub fn clock_lost(&mut self) {
        if self.confirm.is_some() {
            self.revert(RevertReason::Clock);
        }
        if self.retry_at.take().is_some() {
            self.send_revert();
        }
    }

    /// The app is leaving (its window closed, or init stopping it) with `reason`: a new mode
    /// not yet kept, or still on its way, is sent back so it does not outlive the app. Best
    /// effort: the request is queued, and nothing waits for its answer.
    pub fn leave(&mut self, reason: RevertReason) {
        if self.confirm.is_some() {
            self.revert(reason);
        } else if self.pending_mode.take().is_some() {
            if let Some(previous) = self.asked_from.take() {
                self.start_revert(previous, reason);
            }
        }
    }

    /// The display sizes listed so far, in the compositor's order.
    pub fn modes(&self) -> impl Iterator<Item = ModeEntry> + '_ {
        self.modes[..self.mode_count].iter().flatten().copied()
    }

    /// Options on `page`.
    pub fn choice_count(&self, page: Page) -> usize {
        match page {
            Page::Keyboard => layouts().count(),
            Page::Display => self.mode_count,
            Page::Text => TextSize::ALL.len(),
        }
    }

    /// Option `index` of `page`.
    pub fn choice(&self, page: Page, index: usize) -> Option<Choice> {
        let mut label = Text::new();
        let mut detail = Text::new();
        let (selected, enabled) = match page {
            Page::Keyboard => {
                let id = layouts().nth(index)?;
                let _ = label.write_str(layout_label(id));
                let _ = detail.write_str(layout_name(id));
                (id == self.settings.layout, true)
            }
            Page::Display => {
                let entry = self.modes.get(index).copied().flatten()?;
                let _ = write!(label, "{} x {}", entry.width_px, entry.height_px);
                let size = DisplaySize {
                    width: entry.width_px,
                    height: entry.height_px,
                };
                let settable = entry.is(ModeFlags::SETTABLE);
                if self.current == Some(size) {
                    let _ = detail.write_str("current");
                } else if self.pending_mode == Some(size) {
                    let _ = detail.write_str("changing");
                } else if !settable {
                    let _ = detail.write_str("not settable");
                }
                (self.current == Some(size), settable)
            }
            Page::Text => {
                let size = *TextSize::ALL.get(index)?;
                let _ = label.write_str(size.label());
                let _ = detail.write_str(size.pixels());
                (size == self.settings.text, true)
            }
        };
        Some(Choice {
            label,
            detail,
            selected,
            enabled,
        })
    }

    /// The selected option of the page shown.
    fn selected_index(&self) -> Option<usize> {
        (0..self.choice_count(self.page))
            .find(|&index| self.choice(self.page, index).is_some_and(|c| c.selected))
    }

    // ---- what the session and the binary take ---------------------------------------------

    /// Requests to send to the compositor, in order.
    pub fn take_requests(&mut self) -> Vec<Request> {
        core::mem::take(&mut self.requests)
    }

    /// The settings to save, once per change.
    pub fn take_save(&mut self) -> Option<Settings> {
        if !core::mem::take(&mut self.save) || !self.saving {
            return None;
        }
        Some(self.settings)
    }

    /// The result of saving what [`Self::take_save`] gave. A failure stops further saves: the
    /// choices still apply until the window closes.
    pub fn saved(&mut self, ok: bool) {
        let mut line = Line::new();
        if ok {
            let _ = writeln!(line, "[SET ] saved {}", Summary(&self.settings));
        } else {
            self.saving = false;
            let _ = writeln!(line, "[SET ] save failed");
            self.notify(
                Tone::Warning,
                "Not saved: the choice lasts until Settings closes",
            );
        }
        self.lines.push(line);
    }

    pub fn take_lines(&mut self) -> Vec<Line> {
        core::mem::take(&mut self.lines)
    }

    /// Whether the window needs repainting since the last call.
    pub fn take_changed(&mut self) -> bool {
        core::mem::take(&mut self.changed)
    }

    pub const fn wants_exit(&self) -> bool {
        self.exit
    }

    // ---- events -------------------------------------------------------------------------------

    /// The output at connect (`Welcome`).
    pub fn set_output(&mut self, width: u32, height: u32) {
        self.current = Some(DisplaySize { width, height });
        self.changed = true;
    }

    pub fn set_focused(&mut self, focused: bool) {
        if self.focused != focused {
            self.focused = focused;
            self.changed = true;
        }
    }

    /// Asks for the display's sizes (once the window is up).
    pub fn list_modes(&mut self) {
        self.modes = [None; MAX_OFFERED_MODES];
        self.mode_count = 0;
        self.modes_state = Modes::Waiting;
        self.requests.push(Request::ListDisplayModes);
    }

    /// Closing asks nothing: every choice is already applied and saved, and a new display mode
    /// not yet kept is sent back ([`Self::leave`]).
    pub fn close_requested(&mut self) -> bool {
        self.leave(RevertReason::Close);
        true
    }

    pub fn event(&mut self, event: &Event) {
        match *event {
            Event::PointerEnter { x, y, .. } | Event::PointerMotion { x, y, .. } => {
                self.pointer = Some(point(x, y));
                self.rehover();
            }
            Event::PointerLeave { .. } => {
                self.pointer = None;
                self.set_hover(None);
            }
            Event::PointerButton {
                button: PointerButton::Left,
                state: KeyState::Pressed,
                time_ns,
                ..
            } => {
                if let Some(target) = self.hover {
                    self.press(target, time_ns);
                }
            }
            // While a new mode waits to be kept, Enter keeps it once armed and Escape reverts it
            // at once; nothing else on the keyboard acts, and a repeat never does.
            Event::Key {
                usage,
                state: KeyState::Pressed,
                time_ns,
                ..
            } if self.confirm.is_some() => match usage {
                KEY_ENTER => self.keep_at(time_ns),
                KEY_ESCAPE => self.revert(RevertReason::Escape),
                _ => {}
            },
            Event::KeyRepeat { .. } if self.confirm.is_some() => {}
            Event::Key {
                usage,
                state: KeyState::Pressed,
                modifiers,
                ..
            }
            | Event::KeyRepeat {
                usage, modifiers, ..
            } => self.key(usage, modifiers),
            Event::DisplayModeOffered {
                index,
                count,
                entry,
            } => self.offered(index, count, entry),
            Event::OutputChanged { output } => self.output_changed(DisplaySize {
                width: output.mode.width_px,
                height: output.mode.height_px,
            }),
            Event::Error {
                request_opcode,
                code,
                ..
            } => self.refused(request_opcode, code),
            _ => {}
        }
    }

    fn set_hover(&mut self, hover: Option<Target>) {
        if self.hover != hover {
            self.hover = hover;
            self.changed = true;
        }
    }

    /// A left press at `time_ns` on `target`.
    fn press(&mut self, target: Target, time_ns: u64) {
        match target {
            Target::Page(page) => self.show(page),
            Target::Choice(index) => {
                self.focus = index;
                self.choose(index);
            }
            Target::Keep => self.keep_at(time_ns),
            Target::Revert => self.revert(RevertReason::Button),
        }
        self.changed = true;
    }

    /// Shows `page`, with the keyboard on its selected option.
    pub fn show(&mut self, page: Page) {
        if self.page != page {
            self.page = page;
            self.hover = None;
            self.focus = self.selected_index().unwrap_or(0);
            self.changed = true;
        }
    }

    fn key(&mut self, usage: KeyUsage, modifiers: Modifiers) {
        let count = self.choice_count(self.page);
        let step = if self.page == Page::Display {
            MODE_COLUMNS
        } else {
            1
        };
        match usage {
            KEY_TAB => {
                let pages = Page::ALL.len();
                let next = if modifiers.contains(Modifiers::SHIFT) {
                    self.page.index() + pages - 1
                } else {
                    self.page.index() + 1
                };
                self.show(Page::ALL[next % pages]);
            }
            KEY_DOWN if self.focus + step < count => self.move_focus(self.focus + step),
            KEY_UP if self.focus >= step => self.move_focus(self.focus - step),
            KEY_RIGHT if step > 1 && self.focus + 1 < count => self.move_focus(self.focus + 1),
            KEY_LEFT if step > 1 && self.focus > 0 => self.move_focus(self.focus - 1),
            KEY_ENTER | KEY_SPACE if self.focus < count => self.choose(self.focus),
            _ => {}
        }
    }

    fn move_focus(&mut self, focus: usize) {
        self.focus = focus;
        self.changed = true;
    }

    /// Applies option `index` of the page shown.
    pub fn choose(&mut self, index: usize) {
        match self.page {
            Page::Keyboard => {
                if let Some(layout) = layouts().nth(index) {
                    self.choose_layout(layout);
                }
            }
            Page::Display => {
                if let Some(entry) = self.modes.get(index).copied().flatten() {
                    self.choose_mode(entry);
                }
            }
            Page::Text => {
                if let Some(&size) = TextSize::ALL.get(index) {
                    self.choose_text(size);
                }
            }
        }
        self.changed = true;
    }

    fn choose_layout(&mut self, layout: LayoutId) {
        if layout == self.settings.layout {
            return;
        }
        self.previous_layout = Some(self.settings.layout);
        self.settings.layout = layout;
        self.requests.push(Request::SetKeyboardLayout { layout });
        self.save = true;
        let mut line = Line::new();
        let _ = writeln!(line, "[SET ] kb={}", layout_name(layout));
        self.lines.push(line);
        let mut text = Text::<64>::new();
        let _ = write!(text, "Keyboard: {}", layout_label(layout));
        self.notice = Some(Notice {
            text,
            tone: Tone::Info,
        });
    }

    fn choose_mode(&mut self, entry: ModeEntry) {
        let size = DisplaySize {
            width: entry.width_px,
            height: entry.height_px,
        };
        if !entry.is(ModeFlags::SETTABLE) {
            self.notify(Tone::Warning, "This display cannot change to that size");
            return;
        }
        if self.confirm.is_some() {
            self.notify(Tone::Warning, "Keep or revert the new display mode first");
            return;
        }
        if self.pending_mode.is_some() || self.reverting.is_some() {
            self.notify(Tone::Warning, "Wait for the display to finish changing");
            return;
        }
        if self.current == Some(size) {
            // Already in force: keep it as the choice.
            if self.settings.display != Some(size) {
                self.settings.display = Some(size);
                self.save = true;
            }
            return;
        }
        self.pending_mode = Some(size);
        self.asked_from = self.current;
        self.requests.push(Request::SetDisplayMode {
            width: size.width,
            height: size.height,
        });
        let mut line = Line::new();
        let _ = writeln!(line, "[SET ] mode={}x{} asked", size.width, size.height);
        self.lines.push(line);
        let mut text = Text::<64>::new();
        let _ = write!(text, "Changing to {} x {}", size.width, size.height);
        self.notice = Some(Notice {
            text,
            tone: Tone::Info,
        });
    }

    fn choose_text(&mut self, size: TextSize) {
        if size == self.settings.text {
            return;
        }
        self.settings.text = size;
        self.save = true;
        let mut line = Line::new();
        let _ = writeln!(line, "[SET ] text={}", size.word());
        self.lines.push(line);
        let mut text = Text::<64>::new();
        let _ = write!(text, "Text size: {}", size.label());
        self.notice = Some(Notice {
            text,
            tone: Tone::Info,
        });
    }

    fn offered(&mut self, index: u8, count: u8, entry: ModeEntry) {
        let (index, count) = (usize::from(index), usize::from(count));
        // Entry 0 starts a list. The codec bounds `count` by `MAX_OFFERED_MODES` and `index`
        // by `count`; an entry of another list's length is dropped.
        if index == 0 {
            self.modes = [None; MAX_OFFERED_MODES];
            self.mode_count = count.min(MAX_OFFERED_MODES);
        }
        if count != self.mode_count || index >= count {
            return;
        }
        self.modes[index] = Some(entry);
        if self.modes[..count].iter().all(Option::is_some) {
            self.modes_state = Modes::Listed;
            if self.page == Page::Display {
                self.focus = self.selected_index().unwrap_or(0);
            }
        }
        self.changed = true;
    }

    fn output_changed(&mut self, size: DisplaySize) {
        self.current = Some(size);
        for entry in self.modes[..self.mode_count].iter_mut().flatten() {
            let here = (entry.width_px, entry.height_px) == (size.width, size.height);
            entry.flags = if here {
                entry.flags.union(ModeFlags::CURRENT)
            } else {
                entry.flags.without(ModeFlags::CURRENT)
            };
        }
        if self.reverting == Some(size) {
            self.reverting = None;
            let mut line = Line::new();
            let _ = writeln!(line, "[SET ] mode={}x{} reverted", size.width, size.height);
            self.lines.push(line);
            let mut text = Text::<64>::new();
            let _ = write!(text, "Display: back to {} x {}", size.width, size.height);
            self.notice = Some(Notice {
                text,
                tone: Tone::Info,
            });
        } else if self.pending_mode.take() == Some(size) {
            let mut line = Line::new();
            let _ = writeln!(line, "[SET ] mode={}x{} applied", size.width, size.height);
            self.lines.push(line);
            // Saved only once kept: the boot instance re-applies whatever is saved.
            match self.asked_from.take() {
                Some(previous) if previous != size => {
                    self.confirm = Some(Confirm {
                        previous,
                        shown: size,
                        opened_ns: self.now_ns,
                        deadline_ns: self.now_ns.saturating_add(CONFIRM_NS),
                    });
                    self.notify(
                        Tone::Info,
                        "Enter keeps this display mode; Escape goes back",
                    );
                    // A hover over the page underneath does not carry onto the buttons.
                    self.rehover();
                    if self.now_ns == 0 {
                        // The clock was never read: no countdown could end.
                        self.clock_lost();
                    }
                }
                _ => self.keep_size(size),
            }
        }
        self.changed = true;
    }

    /// Enter or Keep pressed at `time_ns`: keeps the new mode only once the confirmation is
    /// armed ([`Confirm::armed`]); an earlier press does nothing.
    fn keep_at(&mut self, time_ns: u64) {
        if self.confirm.is_some_and(|c| c.armed(time_ns)) {
            self.keep();
        }
    }

    /// Keeps the new mode: it becomes the choice and is saved.
    fn keep(&mut self) {
        if let Some(c) = self.confirm.take() {
            self.keep_size(c.shown);
            let mut line = Line::new();
            let _ = writeln!(
                line,
                "[SET ] mode={}x{} kept",
                c.shown.width, c.shown.height
            );
            self.lines.push(line);
            self.changed = true;
            self.rehover();
        }
    }

    fn keep_size(&mut self, size: DisplaySize) {
        self.settings.display = Some(size);
        self.save = true;
        let mut text = Text::<64>::new();
        let _ = write!(text, "Display: {} x {}", size.width, size.height);
        self.notice = Some(Notice {
            text,
            tone: Tone::Info,
        });
    }

    /// Takes the confirmation down and sends the previous mode back; nothing is saved.
    fn revert(&mut self, reason: RevertReason) {
        let Some(c) = self.confirm.take() else {
            return;
        };
        self.start_revert(c.previous, reason);
        self.rehover();
    }

    fn start_revert(&mut self, previous: DisplaySize, reason: RevertReason) {
        self.reverting = Some(previous);
        self.revert_sent = 0;
        self.retry_at = None;
        self.send_revert();
        let mut line = Line::new();
        let _ = writeln!(
            line,
            "[SET ] mode={}x{} reverting reason={}",
            previous.width,
            previous.height,
            reason.word()
        );
        self.lines.push(line);
        let mut text = Text::<64>::new();
        let _ = write!(
            text,
            "Going back to {} x {}",
            previous.width, previous.height
        );
        self.notice = Some(Notice {
            text,
            tone: Tone::Info,
        });
        self.changed = true;
    }

    /// Sends `reverting` (again).
    fn send_revert(&mut self) {
        if let Some(size) = self.reverting {
            self.revert_sent += 1;
            self.requests.push(Request::SetDisplayMode {
                width: size.width,
                height: size.height,
            });
        }
    }

    /// What the pointer is over now that the page under it changed.
    fn rehover(&mut self) {
        let hover = self
            .pointer
            .and_then(|at| crate::render::target_at(self, at));
        self.set_hover(hover);
    }

    fn refused(&mut self, opcode: u16, code: ProtocolError) {
        let mut line = Line::new();
        match opcode {
            OP_SET_KEYBOARD_LAYOUT => {
                if let Some(previous) = self.previous_layout.take() {
                    self.settings.layout = previous;
                    self.save = true;
                }
                let _ = writeln!(line, "[SET ] kb refused code={}", code.code());
                self.notify(Tone::Warning, "The compositor refused the layout");
            }
            OP_SET_DISPLAY_MODE if self.pending_mode.is_none() && self.reverting.is_some() => {
                // The previous mode was refused (the compositor is busy presenting): it is
                // sent again, a bounded number of times, before the app gives up.
                let Some(size) = self.reverting else {
                    return;
                };
                if self.revert_sent < REVERT_ATTEMPTS {
                    self.retry_at = Some(self.now_ns.saturating_add(REVERT_RETRY_NS));
                    let _ = writeln!(
                        line,
                        "[SET ] mode={}x{} revert refused code={} retrying",
                        size.width,
                        size.height,
                        code.code()
                    );
                } else {
                    self.reverting = None;
                    let _ = writeln!(
                        line,
                        "[SET ] mode={}x{} revert refused code={} gave-up",
                        size.width,
                        size.height,
                        code.code()
                    );
                    let mut text = Text::<64>::new();
                    let _ = write!(
                        text,
                        "Could not go back to {} x {}; choose it again",
                        size.width, size.height
                    );
                    self.notice = Some(Notice {
                        text,
                        tone: Tone::Warning,
                    });
                }
            }
            OP_SET_DISPLAY_MODE => {
                self.asked_from = None;
                let size = self.pending_mode.take();
                let _ = writeln!(line, "[SET ] mode refused code={}", code.code());
                let mut text = Text::<64>::new();
                match size {
                    Some(size) => {
                        let _ =
                            write!(text, "The display refused {} x {}", size.width, size.height);
                    }
                    None => {
                        let _ = text.write_str("The display refused the size");
                    }
                }
                self.notice = Some(Notice {
                    text,
                    tone: Tone::Warning,
                });
            }
            clean_slate_graphics::protocol::OP_LIST_DISPLAY_MODES => {
                self.modes_state = Modes::Unavailable;
                let _ = writeln!(line, "[SET ] modes refused code={}", code.code());
            }
            _ => return,
        }
        self.lines.push(line);
        self.changed = true;
    }

    fn notify(&mut self, tone: Tone, message: &str) {
        let mut text = Text::new();
        let _ = text.write_str(message);
        self.notice = Some(Notice { text, tone });
        self.changed = true;
    }
}

/// `kb=de mode=1024x768 text=large` (`mode=-` for none), as the console lines give the
/// settings: short keys, so a line with a 1920x1080 mode still fits one console message.
pub struct Summary<'a>(pub &'a Settings);

impl core::fmt::Display for Summary<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "kb={} mode=", layout_name(self.0.layout))?;
        match self.0.display {
            Some(size) => write!(f, "{}x{}", size.width, size.height)?,
            None => f.write_str("-")?,
        }
        write!(f, " text={}", self.0.text.word())
    }
}

fn point(x: Fixed24_8, y: Fixed24_8) -> Point {
    Point {
        x: x.0 >> 8,
        y: y.0 >> 8,
    }
}
