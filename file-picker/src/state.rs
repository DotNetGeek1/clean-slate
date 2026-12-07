//! The picker's state machine (#458): what the person sees and what each key, click and answer
//! does. It performs no I/O: each step returns a [`Command`] the session carries out.
//!
//! ```text
//! Idle --begin(mode)--> Listing(home) --listed--> Browsing
//! Browsing --folder chosen--> Listing(child) ; --".." chosen--> Listing(parent)
//! Browsing --file chosen (open) or name confirmed (save)--> Picking --granted--> Idle (Finish Picked)
//!                                                               --refused--> Browsing (message)
//! Browsing --"Open in Documents" on a file (open)--> Handing --started--> Idle (Finish Cancelled)
//!                                                           --refused--> Browsing (message)
//! any --Escape / Cancel--> Idle (Finish Cancelled) ; any --app left--> Idle (Close)
//! ```
//!
//! #459: "Open in Documents" is the window's file action. It hands the selected file to
//! Documents, which the picker starts, instead of to the app that asked: that app gets
//! `Cancelled`, as if the person had closed the picker, and nothing of the file.
//!
//! The only inputs are the person's keys and clicks in this window (which the compositor routes
//! only to the focused window) and the storage answers. The app that asked sends nothing the
//! picker reads: no starting folder, no file, no name. The picker never lists above the
//! folder its capability names, and never offers a folder as a pick.

use alloc::vec::Vec;

use clean_slate_graphics::input::{KeyUsage, KEY_ENTER, KEY_ESCAPE};
use clean_slate_graphics::protocol::picker::{PickMode, PickOutcome, PickedFile, PICKED_NAME_MAX};
use clean_slate_native_abi::object::{validate_folder_name, FolderRecord};
use clean_slate_native_abi::status::{STATUS_EAGAIN, STATUS_EEXIST, STATUS_ENOENT};
use clean_slate_ui::picker::{PickerKind, PickerRow, PickerTarget, PickerView, PICKER_ROWS};

/// Backspace.
pub const KEY_BACKSPACE: KeyUsage = KeyUsage(0x2A);
/// Tab.
pub const KEY_TAB: KeyUsage = KeyUsage(0x2B);
/// Up arrow.
pub const KEY_UP: KeyUsage = KeyUsage(0x52);
/// Down arrow.
pub const KEY_DOWN: KeyUsage = KeyUsage(0x51);

/// Folders the picker goes into below its root, at most.
pub const MAX_DEPTH: usize = 16;
/// Entries one folder shows, at most; a folder with more shows the first ones.
pub const MAX_ENTRIES: usize = 128;

/// One entry of the folder being shown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Its store id.
    pub id: u64,
    name: [u8; PICKED_NAME_MAX],
    name_len: u8,
    /// A folder (opened, never picked).
    pub folder: bool,
}

impl Entry {
    /// The entry of `record`, when its name is one the picker can show and hand over.
    pub fn of(record: &FolderRecord) -> Option<Self> {
        let name = record.name();
        if name.is_empty() || name.len() > PICKED_NAME_MAX || core::str::from_utf8(name).is_err() {
            return None;
        }
        let mut entry = Self {
            id: record.id,
            name: [0; PICKED_NAME_MAX],
            name_len: name.len() as u8,
            folder: record.is_folder(),
        };
        entry.name[..name.len()].copy_from_slice(name);
        Some(entry)
    }

    /// The entry's name.
    pub fn name(&self) -> &str {
        core::str::from_utf8(&self.name[..usize::from(self.name_len)]).unwrap_or("")
    }
}

/// What the session does next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    /// Nothing; repaint if the view changed.
    None,
    /// Show the window and list folder `id`.
    List(u64),
    /// Ask the kernel to hand over the file `name` in folder `folder` (open: look it up; save:
    /// create it).
    Pick {
        /// The folder the file is in.
        folder: u64,
        /// Open or save; [`Picker::pick_name`] holds the file's name.
        mode: PickMode,
    },
    /// Close the window and answer the compositor with this outcome.
    Finish(PickOutcome),
    /// Close the window without answering: the app is gone and the pick with it.
    Close,
    /// #459: hand the file [`Picker::pick_name`] names, in folder `folder`, to Documents,
    /// started with it.
    OpenWith {
        /// The folder the file is in.
        folder: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Idle,
    Listing,
    Browsing,
    Picking,
    /// #459: handing the selected file to Documents.
    Handing,
}

/// The picker's state.
#[derive(Debug)]
pub struct Picker {
    phase: Phase,
    mode: PickMode,
    root: u64,
    /// The folders below the root the person went into: id and name.
    path: Vec<Entry>,
    entries: Vec<Entry>,
    /// Index into the shown rows (the way up counts as row 0 below the root); `None` until the
    /// person selects a row. Every listing starts with nothing selected (#458 M-1).
    selected: Option<usize>,
    /// The first row in view.
    scroll: usize,
    name: [u8; PICKED_NAME_MAX],
    name_len: usize,
    name_focused: bool,
    message: Option<&'static str>,
    /// Whether the person's input counts yet: the session arms the picker only once its window
    /// has had keyboard focus for [`crate::session::ARM_DELAY_NS`]. Until then every key, text
    /// and click but Escape and Cancel is ignored, so input aimed at the app that asked cannot
    /// pick a file.
    armed: bool,
}

impl Picker {
    /// A picker whose top folder is `root` (the folder its capability names).
    pub const fn new(root: u64) -> Self {
        Self {
            phase: Phase::Idle,
            mode: PickMode::Open,
            root,
            path: Vec::new(),
            entries: Vec::new(),
            selected: None,
            scroll: 0,
            name: [0; PICKED_NAME_MAX],
            name_len: 0,
            name_focused: false,
            message: None,
            armed: false,
        }
    }

    /// Whether a pick is in progress (the window is up).
    pub fn is_open(&self) -> bool {
        self.phase != Phase::Idle
    }

    /// The mode of the pick in progress.
    pub fn mode(&self) -> PickMode {
        self.mode
    }

    /// From now on the person's input counts.
    pub fn arm(&mut self) {
        self.armed = true;
    }

    /// The window lost focus: input stops counting until the session arms it again.
    pub fn disarm(&mut self) {
        self.armed = false;
    }

    /// Whether input counts.
    pub fn is_armed(&self) -> bool {
        self.armed
    }

    /// The folder being shown.
    pub fn folder(&self) -> u64 {
        self.path.last().map_or(self.root, |entry| entry.id)
    }

    /// The compositor opened a pick: start at the root, nothing selected or typed.
    pub fn begin(&mut self, mode: PickMode) -> Command {
        let root = self.root;
        *self = Self::new(root);
        self.mode = mode;
        self.name_focused = mode == PickMode::Save;
        self.phase = Phase::Listing;
        Command::List(self.root)
    }

    /// The app that asked is gone.
    pub fn cancelled(&mut self) -> Command {
        if self.phase == Phase::Idle {
            return Command::None;
        }
        self.phase = Phase::Idle;
        Command::Close
    }

    /// The folder being shown was listed: folders first, then files, each by name.
    pub fn listed(&mut self, records: &[FolderRecord]) {
        if self.phase != Phase::Listing {
            return;
        }
        self.entries = records
            .iter()
            .filter_map(Entry::of)
            .take(MAX_ENTRIES)
            .collect();
        self.entries
            .sort_by(|a, b| b.folder.cmp(&a.folder).then(a.name().cmp(b.name())));
        self.selected = None;
        self.scroll = 0;
        self.phase = Phase::Browsing;
    }

    /// The folder could not be listed: go back up (or stay at the root, empty).
    pub fn list_failed(&mut self) -> Command {
        if self.phase != Phase::Listing {
            return Command::None;
        }
        self.message = Some("That folder could not be read.");
        if self.path.pop().is_some() {
            return Command::List(self.folder());
        }
        self.entries.clear();
        self.phase = Phase::Browsing;
        Command::None
    }

    /// The kernel handed the file over: `handle` in the app's table, `record` the file's.
    pub fn granted(&mut self, handle: u64, record: &FolderRecord) -> Command {
        if self.phase != Phase::Picking {
            return Command::None;
        }
        self.phase = Phase::Idle;
        let file = PickedFile::new(
            handle,
            record.id,
            self.mode == PickMode::Save,
            record.name(),
        );
        Command::Finish(file.map_or(PickOutcome::Failed, PickOutcome::Picked))
    }

    /// The pick was refused with `status`: say why and let the person choose again.
    pub fn refused(&mut self, status: u64) {
        if self.phase != Phase::Picking {
            return;
        }
        self.phase = Phase::Browsing;
        self.message = Some(match status {
            STATUS_EEXIST => "That name is taken. Choose another.",
            STATUS_ENOENT => "That file is gone. Choose another.",
            // #665: the kernel's request queue had no slot for the pick; nothing was done.
            STATUS_EAGAIN => "Storage is busy. Try again.",
            _ => "That file could not be handed over.",
        });
    }

    /// #459: Documents was started with the file: the window closes, and the app that asked
    /// is told the pick was cancelled; it gets nothing of the file.
    pub fn handed(&mut self) -> Command {
        if self.phase != Phase::Handing {
            return Command::None;
        }
        self.phase = Phase::Idle;
        Command::Finish(PickOutcome::Cancelled)
    }

    /// #459: Documents was not started with the file: say why and let the person choose again.
    pub fn hand_refused(&mut self, why: &'static str) {
        if self.phase != Phase::Handing {
            return;
        }
        self.phase = Phase::Browsing;
        self.message = Some(why);
    }

    /// The name of the pick in progress.
    pub fn pick_name(&self) -> &[u8] {
        match self.mode {
            PickMode::Save => &self.name[..self.name_len],
            PickMode::Open => self
                .chosen()
                .map_or(&[][..], |entry| &entry.name[..usize::from(entry.name_len)]),
        }
    }

    /// Rows shown: the way up below the root, then the entries.
    fn row_count(&self) -> usize {
        self.entries.len() + usize::from(!self.path.is_empty())
    }

    /// The entry of row `row`; `None` for the way up.
    fn entry_at(&self, row: usize) -> Option<&Entry> {
        let up = usize::from(!self.path.is_empty());
        row.checked_sub(up)
            .and_then(|index| self.entries.get(index))
    }

    fn chosen(&self) -> Option<&Entry> {
        self.selected.and_then(|row| self.entry_at(row))
    }

    /// One key press.
    pub fn key(&mut self, usage: KeyUsage) -> Command {
        if self.phase != Phase::Browsing || (!self.armed && usage != KEY_ESCAPE) {
            return if self.phase != Phase::Idle && usage == KEY_ESCAPE {
                self.finish_cancelled()
            } else {
                Command::None
            };
        }
        match usage {
            KEY_ESCAPE => self.finish_cancelled(),
            KEY_TAB if self.mode == PickMode::Save => {
                self.name_focused = !self.name_focused;
                Command::None
            }
            KEY_UP if !self.name_focused => {
                self.select(self.selected.map_or(0, |row| row.saturating_sub(1)));
                Command::None
            }
            KEY_DOWN if !self.name_focused => {
                self.select(self.selected.map_or(0, |row| row + 1));
                Command::None
            }
            KEY_BACKSPACE if self.name_focused => {
                let name = core::str::from_utf8(&self.name[..self.name_len]).unwrap_or("");
                self.name_len = name.char_indices().last().map_or(0, |(at, _)| at);
                self.message = None;
                Command::None
            }
            KEY_ENTER if self.name_focused => self.confirm(),
            KEY_ENTER => match self.selected {
                Some(row) => self.choose(row),
                None => Command::None,
            },
            _ => Command::None,
        }
    }

    /// Typed text, for the name field.
    pub fn text(&mut self, text: &str) {
        if self.phase != Phase::Browsing || !self.name_focused || !self.armed {
            return;
        }
        for c in text.chars() {
            if c == '/' || c.is_control() {
                continue;
            }
            let mut utf8 = [0u8; 4];
            let bytes = c.encode_utf8(&mut utf8).as_bytes();
            if self.name_len + bytes.len() > PICKED_NAME_MAX {
                break;
            }
            self.name[self.name_len..self.name_len + bytes.len()].copy_from_slice(bytes);
            self.name_len += bytes.len();
        }
        self.message = None;
    }

    /// A click on `target`.
    pub fn click(&mut self, target: PickerTarget) -> Command {
        if self.phase != Phase::Browsing || (!self.armed && target != PickerTarget::Cancel) {
            return match target {
                PickerTarget::Cancel if self.phase != Phase::Idle => self.finish_cancelled(),
                _ => Command::None,
            };
        }
        match target {
            PickerTarget::Cancel => self.finish_cancelled(),
            PickerTarget::Confirm => self.confirm(),
            PickerTarget::OpenWith => self.open_with(),
            PickerTarget::NameField => {
                self.name_focused = self.mode == PickMode::Save;
                Command::None
            }
            PickerTarget::Row(row) => {
                let row = self.scroll + row;
                if self.selected == Some(row) {
                    self.choose(row)
                } else {
                    self.select(row);
                    if self.mode == PickMode::Save {
                        self.name_focused = false;
                    }
                    Command::None
                }
            }
        }
    }

    /// #459: the open-with button: only when opening, with a file (never a folder or the way
    /// up) selected.
    fn open_with(&mut self) -> Command {
        if self.mode != PickMode::Open || self.chosen().is_none_or(|entry| entry.folder) {
            return Command::None;
        }
        self.phase = Phase::Handing;
        Command::OpenWith {
            folder: self.folder(),
        }
    }

    fn finish_cancelled(&mut self) -> Command {
        self.phase = Phase::Idle;
        Command::Finish(PickOutcome::Cancelled)
    }

    fn select(&mut self, row: usize) {
        let count = self.row_count();
        if count == 0 {
            return;
        }
        let row = row.min(count - 1);
        self.selected = Some(row);
        if row < self.scroll {
            self.scroll = row;
        } else if row >= self.scroll + PICKER_ROWS {
            self.scroll = row + 1 - PICKER_ROWS;
        }
    }

    /// The confirm button or Enter in the name field.
    fn confirm(&mut self) -> Command {
        match self.mode {
            PickMode::Open => match self.selected {
                Some(row) => self.choose(row),
                None => Command::None,
            },
            PickMode::Save => {
                if validate_folder_name(&self.name[..self.name_len]).is_err() {
                    self.message = Some("Type a name for the new file.");
                    return Command::None;
                }
                self.phase = Phase::Picking;
                Command::Pick {
                    folder: self.folder(),
                    mode: PickMode::Save,
                }
            }
        }
    }

    /// Row `row` chosen: go up, go into a folder, or (open) pick a file. In save mode a file
    /// row puts its name in the field; the store refuses it unless it is free.
    fn choose(&mut self, row: usize) -> Command {
        if !self.path.is_empty() && row == 0 {
            self.path.pop();
            return self.list_current();
        }
        let Some(entry) = self.entry_at(row).copied() else {
            return Command::None;
        };
        if entry.folder {
            if self.path.len() >= MAX_DEPTH {
                self.message = Some("That folder is too deep.");
                return Command::None;
            }
            self.path.push(entry);
            return self.list_current();
        }
        match self.mode {
            PickMode::Open => {
                self.phase = Phase::Picking;
                Command::Pick {
                    folder: self.folder(),
                    mode: PickMode::Open,
                }
            }
            PickMode::Save => {
                let name = entry.name().as_bytes();
                self.name[..name.len()].copy_from_slice(name);
                self.name_len = name.len();
                self.name_focused = true;
                Command::None
            }
        }
    }

    fn list_current(&mut self) -> Command {
        self.phase = Phase::Listing;
        self.message = None;
        Command::List(self.folder())
    }

    /// What the window shows now, painted with [`clean_slate_ui::picker::paint`]. `rows` and
    /// `location` are the caller's scratch space.
    pub fn view<'a>(
        &'a self,
        rows: &'a mut [PickerRow<'a>; PICKER_ROWS],
        location: &'a mut [u8; 96],
    ) -> PickerView<'a> {
        let mut shown = 0;
        for row in self.scroll..self.row_count() {
            if shown == PICKER_ROWS {
                break;
            }
            rows[shown] = match self.entry_at(row) {
                Some(entry) => PickerRow {
                    name: entry.name(),
                    folder: entry.folder,
                },
                None => PickerRow {
                    name: "..",
                    folder: true,
                },
            };
            shown += 1;
        }
        let selected = self
            .selected
            .filter(|row| *row >= self.scroll)
            .map(|row| row - self.scroll)
            .filter(|row| *row < shown);
        let can_confirm = match self.mode {
            PickMode::Open => self.chosen().is_some_and(|entry| !entry.folder),
            PickMode::Save => self.name_len > 0,
        } && self.phase == Phase::Browsing;
        let can_open_with = self.mode == PickMode::Open
            && self.phase == Phase::Browsing
            && self.chosen().is_some_and(|entry| !entry.folder);
        PickerView {
            kind: match self.mode {
                PickMode::Open => PickerKind::Open,
                PickMode::Save => PickerKind::Save,
            },
            location: self.location(location),
            rows: &rows[..shown],
            selected,
            name: core::str::from_utf8(&self.name[..self.name_len]).unwrap_or(""),
            name_focused: self.name_focused,
            message: self.message.or(match self.phase {
                Phase::Listing => Some("Reading the folder..."),
                Phase::Picking => Some("Handing the file over..."),
                Phase::Handing => Some("Opening the file in Documents..."),
                _ => None,
            }),
            can_confirm,
            can_open_with,
        }
    }

    /// `Home / a / b`, cut from the left to fit `buf`.
    fn location<'b>(&self, buf: &'b mut [u8; 96]) -> &'b str {
        let mut len = 0;
        let mut push = |part: &str, buf: &mut [u8; 96]| {
            let bytes = part.as_bytes();
            if len + bytes.len() <= buf.len() {
                buf[len..len + bytes.len()].copy_from_slice(bytes);
                len += bytes.len();
            }
        };
        push("Home", buf);
        for entry in &self.path {
            push(" / ", buf);
            push(entry.name(), buf);
        }
        core::str::from_utf8(&buf[..len]).unwrap_or("Home")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clean_slate_native_abi::object::FolderEntryKind;

    const HOME: u64 = 0x004D_0000;
    const DOCS: u64 = (1 << 63) + 2;
    const NOTES: u64 = (1 << 63) + 3;
    const LETTER: u64 = (1 << 63) + 4;

    fn record(id: u64, name: &[u8], folder: bool) -> FolderRecord {
        let kind = if folder {
            FolderEntryKind::Folder
        } else {
            FolderEntryKind::File
        };
        FolderRecord::new(id, 1, 0, kind, name)
    }

    fn home() -> [FolderRecord; 2] {
        [
            record(NOTES, b"notes.txt", false),
            record(DOCS, b"Documents", true),
        ]
    }

    fn view_rows(picker: &Picker) -> Vec<(String, bool)> {
        let mut rows = [PickerRow {
            name: "",
            folder: false,
        }; PICKER_ROWS];
        let mut location = [0u8; 96];
        picker
            .view(&mut rows, &mut location)
            .rows
            .iter()
            .map(|row| (row.name.to_string(), row.folder))
            .collect()
    }

    #[test]
    fn open_lists_home_folders_first_and_picks_the_chosen_file() {
        let mut picker = Picker::new(HOME);
        assert_eq!(picker.begin(PickMode::Open), Command::List(HOME));
        picker.arm();
        picker.listed(&home());
        assert_eq!(
            view_rows(&picker),
            [("Documents".into(), true), ("notes.txt".into(), false)]
        );
        // Nothing is selected at first, so Enter does nothing.
        assert_eq!(picker.key(KEY_ENTER), Command::None);
        // Enter on a folder opens it; nothing is picked.
        picker.key(KEY_DOWN);
        assert_eq!(picker.key(KEY_ENTER), Command::List(DOCS));
        picker.listed(&[record(LETTER, b"letter.txt", false)]);
        assert_eq!(
            view_rows(&picker),
            [("..".into(), true), ("letter.txt".into(), false)]
        );
        picker.key(KEY_DOWN);
        picker.key(KEY_DOWN);
        assert_eq!(
            picker.key(KEY_ENTER),
            Command::Pick {
                folder: DOCS,
                mode: PickMode::Open
            }
        );
        assert_eq!(picker.pick_name(), b"letter.txt");
        // While the kernel works, keys do nothing but Escape.
        assert_eq!(picker.key(KEY_DOWN), Command::None);
        let granted = picker.granted(0x0004_0011, &record(LETTER, b"letter.txt", false));
        let Command::Finish(PickOutcome::Picked(file)) = granted else {
            panic!("{granted:?}");
        };
        assert_eq!(
            (file.handle, file.object, file.writable),
            (0x0004_0011, LETTER, false)
        );
        assert_eq!(file.name(), "letter.txt");
        assert!(!picker.is_open());
    }

    #[test]
    fn the_way_up_never_goes_above_the_root() {
        let mut picker = Picker::new(HOME);
        picker.begin(PickMode::Open);
        picker.arm();
        picker.listed(&home());
        assert!(view_rows(&picker).iter().all(|(name, _)| name != ".."));
        picker.key(KEY_DOWN);
        picker.key(KEY_ENTER);
        picker.listed(&[]);
        picker.key(KEY_DOWN);
        assert_eq!(
            picker.key(KEY_ENTER),
            Command::List(HOME),
            "row 0 is the way up"
        );
        picker.listed(&home());
        assert_eq!(picker.folder(), HOME);
        // Up at the top stays at the top.
        picker.key(KEY_UP);
        picker.key(KEY_UP);
        assert_eq!(picker.key(KEY_ENTER), Command::List(DOCS));
    }

    #[test]
    fn a_folder_is_never_picked_and_open_needs_a_file() {
        let mut picker = Picker::new(HOME);
        picker.begin(PickMode::Open);
        picker.arm();
        picker.listed(&[record(DOCS, b"Documents", true)]);
        let mut rows = [PickerRow {
            name: "",
            folder: false,
        }; PICKER_ROWS];
        let mut location = [0u8; 96];
        assert!(!picker.view(&mut rows, &mut location).can_confirm);
        // With nothing selected the confirm button does nothing; on a folder it opens it.
        assert_eq!(picker.click(PickerTarget::Confirm), Command::None);
        picker.click(PickerTarget::Row(0));
        assert_eq!(picker.click(PickerTarget::Confirm), Command::List(DOCS));
    }

    #[test]
    fn save_takes_a_typed_name_and_retries_a_taken_one() {
        let mut picker = Picker::new(HOME);
        assert_eq!(picker.begin(PickMode::Save), Command::List(HOME));
        picker.arm();
        picker.listed(&home());
        // An empty name is not a pick.
        assert_eq!(picker.key(KEY_ENTER), Command::None);
        // Slashes and control characters never reach the name.
        picker.text("re/port\u{7}.txt");
        assert_eq!(picker.pick_name(), b"report.txt");
        picker.key(KEY_BACKSPACE);
        picker.key(KEY_BACKSPACE);
        picker.key(KEY_BACKSPACE);
        picker.key(KEY_BACKSPACE);
        picker.text(".md");
        assert_eq!(
            picker.key(KEY_ENTER),
            Command::Pick {
                folder: HOME,
                mode: PickMode::Save
            }
        );
        assert_eq!(picker.pick_name(), b"report.md");
        picker.refused(STATUS_EEXIST);
        let mut rows = [PickerRow {
            name: "",
            folder: false,
        }; PICKER_ROWS];
        let mut location = [0u8; 96];
        let view = picker.view(&mut rows, &mut location);
        assert_eq!(view.message, Some("That name is taken. Choose another."));
        assert!(view.can_confirm, "the person may try again");
        picker.text("x");
        let Command::Pick { .. } = picker.key(KEY_ENTER) else {
            panic!("retry");
        };
        let Command::Finish(PickOutcome::Picked(file)) =
            picker.granted(0x0005_0001, &record(LETTER, b"report.mdx", false))
        else {
            panic!("granted");
        };
        assert!(file.writable, "a save hands over write");
    }

    #[test]
    fn a_name_is_bounded_and_never_cuts_a_character() {
        let mut picker = Picker::new(HOME);
        picker.begin(PickMode::Save);
        picker.arm();
        picker.listed(&[]);
        picker.text(&"é".repeat(40));
        assert_eq!(picker.pick_name().len(), PICKED_NAME_MAX);
        assert!(core::str::from_utf8(picker.pick_name()).is_ok());
        picker.key(KEY_BACKSPACE);
        assert_eq!(picker.pick_name().len(), PICKED_NAME_MAX - 2);
    }

    #[test]
    fn escape_and_cancel_give_the_app_nothing() {
        for cancel in [0, 1] {
            let mut picker = Picker::new(HOME);
            picker.begin(PickMode::Open);
            picker.arm();
            picker.listed(&home());
            let command = if cancel == 0 {
                picker.key(KEY_ESCAPE)
            } else {
                picker.click(PickerTarget::Cancel)
            };
            assert_eq!(command, Command::Finish(PickOutcome::Cancelled));
            assert!(!picker.is_open());
            // A late answer after a cancel grants nothing.
            assert_eq!(
                picker.granted(1, &record(NOTES, b"notes.txt", false)),
                Command::None
            );
        }
        let mut picker = Picker::new(HOME);
        picker.begin(PickMode::Open);
        picker.arm();
        assert_eq!(picker.cancelled(), Command::Close, "the app left");
        assert_eq!(picker.cancelled(), Command::None);
    }

    #[test]
    fn a_new_pick_forgets_the_last_one() {
        let mut picker = Picker::new(HOME);
        picker.begin(PickMode::Save);
        picker.arm();
        picker.listed(&home());
        picker.text("secret.txt");
        picker.key(KEY_ESCAPE);
        picker.begin(PickMode::Save);
        picker.arm();
        assert_eq!(picker.pick_name(), b"");
        assert_eq!(picker.folder(), HOME);
    }

    /// #665: a pick the kernel's busy queue refused says storage is busy, never that the file
    /// could not be handed over, and the person may pick again.
    #[test]
    fn a_pick_the_busy_queue_refused_says_busy() {
        use clean_slate_native_abi::status::STATUS_EAGAIN;
        let mut picker = Picker::new(HOME);
        picker.begin(PickMode::Open);
        picker.arm();
        picker.listed(&[record((1 << 63) + 10, b"notes.txt", false)]);
        assert_eq!(picker.click(PickerTarget::Row(0)), Command::None);
        let Command::Pick { .. } = picker.click(PickerTarget::Row(0)) else {
            panic!("second click picks");
        };
        picker.refused(STATUS_EAGAIN);
        let mut rows = [PickerRow {
            name: "",
            folder: false,
        }; PICKER_ROWS];
        let mut location = [0u8; 96];
        let view = picker.view(&mut rows, &mut location);
        assert_eq!(view.message, Some("Storage is busy. Try again."));
        assert!(view.can_confirm, "the person may try again");
    }

    #[test]
    fn clicks_select_then_choose_and_the_list_scrolls() {
        let mut picker = Picker::new(HOME);
        picker.begin(PickMode::Open);
        picker.arm();
        let records: Vec<FolderRecord> = (0..12u64)
            .map(|i| record((1 << 63) + 10 + i, format!("f{i:02}.txt").as_bytes(), false))
            .collect();
        picker.listed(&records);
        assert_eq!(picker.click(PickerTarget::Row(3)), Command::None);
        let Command::Pick { .. } = picker.click(PickerTarget::Row(3)) else {
            panic!("second click picks");
        };
        assert_eq!(picker.pick_name(), b"f03.txt");
        picker.refused(STATUS_ENOENT);
        for _ in 0..10 {
            picker.key(KEY_DOWN);
        }
        let rows = view_rows(&picker);
        assert_eq!(rows.len(), PICKER_ROWS);
        assert_eq!(
            rows.last().unwrap().0,
            "f11.txt",
            "the selection stays in view"
        );
    }

    #[test]
    fn a_listing_keeps_a_bounded_number_of_entries_with_showable_names() {
        let mut picker = Picker::new(HOME);
        picker.begin(PickMode::Open);
        picker.arm();
        let mut records: Vec<FolderRecord> = (0..(MAX_ENTRIES as u64 + 20))
            .map(|i| record((1 << 63) + i, format!("n{i}").as_bytes(), false))
            .collect();
        records.push(record((1 << 63) + 999, b"\xff\xfe", false));
        picker.listed(&records);
        assert_eq!(picker.entries.len(), MAX_ENTRIES);
        assert!(picker.entries.iter().all(|e| e.id != (1 << 63) + 999));
    }

    /// #458 M-1: until the session arms it, the picker takes no key, text or click but Escape
    /// and Cancel, and every listing starts with nothing selected.
    #[test]
    fn an_unarmed_picker_takes_only_a_cancel() {
        let mut picker = Picker::new(HOME);
        picker.begin(PickMode::Save);
        picker.listed(&home());
        assert!(!picker.is_armed());
        for usage in [KEY_DOWN, KEY_UP, KEY_ENTER, KEY_TAB, KEY_BACKSPACE] {
            assert_eq!(picker.key(usage), Command::None);
        }
        picker.text("x.txt");
        assert_eq!(picker.pick_name(), b"");
        for target in [
            PickerTarget::Row(0),
            PickerTarget::Row(0),
            PickerTarget::Confirm,
            PickerTarget::NameField,
        ] {
            assert_eq!(picker.click(target), Command::None);
        }
        assert_eq!(picker.selected, None);
        assert_eq!(
            picker.click(PickerTarget::Cancel),
            Command::Finish(PickOutcome::Cancelled)
        );
        let mut picker = Picker::new(HOME);
        picker.begin(PickMode::Open);
        picker.listed(&home());
        assert_eq!(
            picker.key(KEY_ESCAPE),
            Command::Finish(PickOutcome::Cancelled)
        );
        // A new pick is never armed, whatever the last one was.
        picker.arm();
        picker.begin(PickMode::Open);
        assert!(!picker.is_armed());
    }
}
