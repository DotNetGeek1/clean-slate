//! The app's state and what each action does: the file list, the open file in the editor,
//! the name field for Rename, the prompts, and the status line. It draws nothing (see
//! [`crate::render`]) and reaches storage only through a [`Store`].
//!
//! The buffer is never lost: a failed save leaves the editor dirty with the text in it,
//! switching away from a dirty file or closing the window asks to save, discard or cancel,
//! and a stop notice saves a dirty buffer to `<name>.unsaved` instead of blocking the stop.
//!
//! Files outside Documents come through the system's file picker (#458, #460): "Open other"
//! (Ctrl+O) opens one the person picks, and "Save copy" (Ctrl+Shift+S) writes the buffer to a
//! new file the person names. The app asks ([`App::take_pick_request`], which the session
//! sends as `PickerOpen`) and the answer comes back to [`App::picked`]. A pick to open hands
//! over a read-only handle, so a file opened from elsewhere is never saved in place: Save is
//! off for it and its changes are kept with Save copy, which the unsaved-changes prompt
//! offers in place of Save.
//!
//! Each pick asked for has its own serial (#572), and [`App::picked`] takes only the answer
//! quoting the one it waits on: after Esc stopped the wait and a new pick was asked for, the
//! old pick's late answer is not taken for the new one's, and a file it picked is released
//! from the app's table unused.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use clean_slate_graphics::ids::Serial;
use clean_slate_graphics::input::{KeyState, KeyUsage, Modifiers, PointerButton};
use clean_slate_graphics::protocol::clipboard::{
    is_hidden_in_a_line, ClipboardKind, MAX_CLIPBOARD_BYTES,
};
use clean_slate_graphics::protocol::picker::{PickMode, PickOutcome, PickedFile};
use clean_slate_graphics::{keymap, Event, Fixed24_8, Point};
use clean_slate_native_abi::directory::{DIRECTORY_MAX_ENTRIES, DIRECTORY_NAME_MAX};
use clean_slate_native_abi::status::{STATUS_EEXIST, STATUS_ENOSPC};
use clean_slate_runtime::picker::PickSerials;
use clean_slate_runtime::Error;
use clean_slate_ui::editor::{Editor, EditorInput, EditorView, Limits, Response};
use clean_slate_ui::layout::RectExt;
use clean_slate_ui::tokens::Theme;
use clean_slate_ui::CLEAN_SLATE_DARK;

use crate::document::{self, Loaded, ReadOnly};
use crate::render;
use crate::store::{
    describe, describe_picked, list, status_name, FileInfo, Name, Store, DELETE_NO_SPACE,
    SAVE_KEPT, SAVE_UNCONFIRMED,
};

/// What Save says for a file opened from elsewhere (#460).
const ELSEWHERE_SAVE: &str = "Opened from elsewhere: Save copy (Ctrl+Shift+S) keeps it";

/// The theme every part of the window paints with.
pub const THEME: &Theme = &CLEAN_SLATE_DARK;

/// #665: tries a rescue save of a dirty buffer makes while storage is busy
/// ([`App::rescue_waiting`]).
pub const STOP_BUSY_TRIES: u32 = 5;

/// `attempt`, made again after `wait` while it fails `Error::WouldBlock`, [`STOP_BUSY_TRIES`]
/// times at most; any other result is returned at once.
fn busy_retried<T>(
    wait: &mut dyn FnMut(),
    mut attempt: impl FnMut() -> Result<T, Error>,
) -> Result<T, Error> {
    let mut tries = 1;
    loop {
        match attempt() {
            Err(Error::WouldBlock) if tries < STOP_BUSY_TRIES => {
                tries += 1;
                wait();
            }
            result => return result,
        }
    }
}

/// The editor's arena, on the heap.
pub type Arena = Box<[u8]>;

const USAGE_A: u16 = 0x04;
const USAGE_N: u16 = 0x11;
const USAGE_O: u16 = 0x12;
const USAGE_S: u16 = 0x16;
const USAGE_ENTER: u16 = 0x28;
const USAGE_ESCAPE: u16 = 0x29;
const USAGE_BACKSPACE: u16 = 0x2A;
const USAGE_HOME: u16 = 0x4A;
const USAGE_PAGE_UP: u16 = 0x4B;
const USAGE_END: u16 = 0x4D;
const USAGE_PAGE_DOWN: u16 = 0x4E;
const USAGE_RIGHT: u16 = 0x4F;
const USAGE_UP: u16 = 0x52;
const USAGE_KEYPAD_ENTER: u16 = 0x58;

/// The buttons of the window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Button {
    New,
    Rename,
    Delete,
    Save,
    /// Open a file from elsewhere in home through the picker (#460).
    OpenOther,
    /// Save the buffer to a new file the person names through the picker (#460).
    SaveCopy,
    /// The prompt's buttons, left to right.
    Prompt(usize),
}

/// What a point of the window is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    /// A row of the file list.
    File(usize),
    Button(Button),
}

/// What happens once an unsaved buffer is saved or discarded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum After {
    Open(Name),
    New,
    Close,
    /// Show the file picked to open, which waits until the prompt is answered (#460).
    OpenPicked,
}

/// A question the app asks before a step that would lose text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Prompt {
    /// The open file has unsaved changes: Save, Discard or Cancel, then `then`.
    Unsaved { name: Name, then: After },
    /// The open file, from elsewhere, has unsaved changes: it cannot be saved in place, so
    /// Save copy, Discard or Cancel, then `then` (#460).
    UnsavedElsewhere { name: Name, then: After },
    /// Delete the open file: Delete or Cancel.
    Delete { name: Name },
}

impl Prompt {
    pub const fn buttons(&self) -> &'static [&'static str] {
        match self {
            Self::Unsaved { .. } => &["Save", "Discard", "Cancel"],
            Self::UnsavedElsewhere { .. } => &["Save copy", "Discard", "Cancel"],
            Self::Delete { .. } => &["Delete", "Cancel"],
        }
    }

    /// The button Escape stands for.
    pub const fn cancel(&self) -> usize {
        self.buttons().len() - 1
    }

    /// What follows an unsaved-changes prompt.
    const fn then(&self) -> Option<After> {
        match *self {
            Self::Unsaved { then, .. } | Self::UnsavedElsewhere { then, .. } => Some(then),
            Self::Delete { .. } => None,
        }
    }
}

/// The pick the app asked for and waits on (#460).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Awaiting {
    /// "Open other": a file to open.
    Open,
    /// "Save copy": a new file to write the buffer to, then `then` when the unsaved-changes
    /// prompt asked for it.
    Copy { then: Option<After> },
}

/// A file picked to open, read and waiting behind the unsaved-changes prompt.
struct Pending {
    name: Name,
    loaded: Loaded,
    /// The file's capability, released if it is never shown (#572 N4).
    file: PickedFile,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tone {
    Info,
    Warning,
    Error,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notice {
    pub tone: Tone,
    pub text: String,
    /// Set for a notice painted in place of the cursor's position (#723): the editor's
    /// revision and cursor when it was shown. The next edit or cursor move clears it.
    over_position: Option<(u64, usize)>,
}

impl Notice {
    /// Whether the status line shows this notice in place of the cursor's position.
    pub const fn takes_the_position(&self) -> bool {
        self.over_position.is_some()
    }
}

/// The file in the editor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenFile {
    pub name: Name,
    pub read_only: Option<ReadOnly>,
    /// Opened through the picker from outside Documents (#460): its handle is read-only, so
    /// it is never saved in place, renamed or deleted, and `name` is not a Documents name.
    pub elsewhere: bool,
}

pub struct App {
    files: Vec<FileInfo>,
    open: Option<OpenFile>,
    editor: Editor<Arena>,
    view: EditorView,
    input: EditorInput,
    prompt: Option<Prompt>,
    /// The name field while renaming.
    rename: Option<String>,
    notice: Option<Notice>,
    pointer: Option<Point>,
    hover: Option<Target>,
    focused: bool,
    text_events: bool,
    /// The Enter or Escape last pressed on a prompt or the name field, or while a pick was
    /// waited for (#744): its repeats do nothing until it is released, pressed again, or lost to
    /// a reset or a focus change.
    /// One is enough: the compositor repeats only the key pressed last.
    answer_key: Option<KeyUsage>,
    exit: bool,
    changed: bool,
    lines: Vec<String>,
    /// The compositor offers the file picker (`Features::FILE_PICKER` at `Welcome`).
    picker: bool,
    /// The pick asked for and not yet answered.
    awaiting: Option<Awaiting>,
    /// A pick to ask for, with its serial, which the session sends.
    request: Option<(PickMode, Serial)>,
    /// The serials of the picks asked for (#572); the one waited on goes with `awaiting`.
    serials: PickSerials,
    /// A picked file waiting behind the unsaved-changes prompt.
    pending: Option<Box<Pending>>,
    /// The file from elsewhere last shown in the editor (#572 L1): its capability is in use.
    shown_elsewhere: Option<PickedFile>,
    /// The handle of the file handed over at start (#459), in use.
    handed: Option<u64>,
}

impl App {
    /// An app with no file open, its editor's arena allocated for `limits`.
    pub fn new(limits: Limits) -> Self {
        let arena = vec![0u8; limits.arena_bytes()].into_boxed_slice();
        let editor = match Editor::new(arena, limits) {
            Ok(editor) => editor,
            // The arena is sized from the limits; only unusable limits get here.
            Err(_) => panic!("editor limits"),
        };
        Self {
            files: Vec::new(),
            open: None,
            editor,
            view: new_view(),
            input: EditorInput::new(false),
            prompt: None,
            rename: None,
            notice: None,
            pointer: None,
            hover: None,
            focused: true,
            text_events: false,
            answer_key: None,
            exit: false,
            changed: true,
            lines: Vec::new(),
            picker: false,
            awaiting: None,
            request: None,
            serials: PickSerials::new(),
            pending: None,
            shown_elsewhere: None,
            handed: None,
        }
    }

    // ---- state --------------------------------------------------------------------------

    pub fn files(&self) -> &[FileInfo] {
        &self.files
    }

    pub const fn open_file(&self) -> Option<&OpenFile> {
        self.open.as_ref()
    }

    pub fn editor(&self) -> &Editor<Arena> {
        &self.editor
    }

    pub fn editor_mut(&mut self) -> &mut Editor<Arena> {
        self.changed = true;
        &mut self.editor
    }

    pub const fn view(&self) -> &EditorView {
        &self.view
    }

    pub const fn prompt(&self) -> Option<&Prompt> {
        self.prompt.as_ref()
    }

    pub fn rename_text(&self) -> Option<&str> {
        self.rename.as_deref()
    }

    pub const fn notice(&self) -> Option<&Notice> {
        self.notice.as_ref()
    }

    pub const fn hover(&self) -> Option<Target> {
        self.hover
    }

    pub const fn focused(&self) -> bool {
        self.focused
    }

    /// The pick the app waits on, if any (#460).
    pub const fn awaiting(&self) -> Option<Awaiting> {
        self.awaiting
    }

    /// The serial of the pick the app waits on, if any (#572).
    pub const fn pick_waiting(&self) -> Option<Serial> {
        self.serials.waiting()
    }

    /// Whether a picked file waits behind the unsaved-changes prompt.
    pub const fn has_pending(&self) -> bool {
        self.pending.is_some()
    }

    /// The open file has changes that are not saved.
    pub fn is_dirty(&self) -> bool {
        self.open.is_some() && self.editor.is_dirty()
    }

    /// The user chose to close the window (nothing unsaved is left, or they discarded it).
    pub const fn wants_exit(&self) -> bool {
        self.exit
    }

    /// Whether anything shown changed since the last call.
    pub fn take_changed(&mut self) -> bool {
        core::mem::take(&mut self.changed)
    }

    /// The console lines since the last call, each ending in a newline.
    pub fn take_lines(&mut self) -> Vec<String> {
        core::mem::take(&mut self.lines)
    }

    /// Whether the compositor sends `Text` events (#309) or the US map types keys.
    pub fn set_text_events(&mut self, on: bool) {
        self.text_events = on;
        self.input = EditorInput::new(on);
    }

    /// The window gained or lost focus. Gaining it reads the folder again: the native shell
    /// may have changed it meanwhile.
    pub fn set_focused(&mut self, focused: bool, store: &mut dyn Store) {
        if focused && !self.focused {
            self.refresh(store);
        }
        if focused != self.focused {
            self.focused = focused;
            self.changed = true;
        }
    }

    fn log(&mut self, line: String) {
        self.lines.push(line);
    }

    fn set_notice(&mut self, tone: Tone, text: String) {
        self.notice = Some(Notice {
            tone,
            text,
            over_position: None,
        });
        self.changed = true;
    }

    /// After an edit or a cursor move, the status line shows the position again beside the
    /// notice that took its place (#723).
    fn restore_position(&mut self) {
        let now = (self.editor.revision(), self.editor.cursor());
        if let Some(notice) = self.notice.as_mut() {
            if notice.over_position.is_some_and(|shown| shown != now) {
                notice.over_position = None;
                self.changed = true;
            }
        }
    }

    fn fail(&mut self, op: &str, what: &str, error: Error) {
        self.log(format!(
            "[DOC ] error op={op} status={}\n",
            status_name(error)
        ));
        self.set_notice(Tone::Error, format!("{what}: {}", describe(error)));
    }

    // ---- the folder ---------------------------------------------------------------------

    /// Reads the file list again.
    pub fn refresh(&mut self, store: &mut dyn Store) {
        match store.table() {
            Ok(table) => {
                self.files = list(&table);
                self.changed = true;
            }
            Err(error) => self.fail("list", "Could not list Documents", error),
        }
    }

    /// Opens `name`, asking first when the open file has unsaved changes.
    pub fn open(&mut self, name: Name, store: &mut dyn Store) {
        if self
            .open
            .is_some_and(|open| open.name == name && !open.elsewhere)
        {
            return;
        }
        if self.is_dirty() {
            self.ask_unsaved(After::Open(name));
            return;
        }
        self.load(name, store);
    }

    fn open_name(&self) -> Name {
        self.open.map_or(Name::new(b""), |open| open.name)
    }

    /// Asks about the open file's unsaved changes before `then`: Save for a Documents file,
    /// Save copy for one from elsewhere.
    fn ask_unsaved(&mut self, then: After) {
        let name = self.open_name();
        self.ask(if self.open.is_some_and(|open| open.elsewhere) {
            Prompt::UnsavedElsewhere { name, then }
        } else {
            Prompt::Unsaved { name, then }
        });
    }

    /// Reads `name` into the editor, replacing what it holds.
    fn load(&mut self, name: Name, store: &mut dyn Store) {
        self.rename = None;
        let loaded = match document::load(store, name.as_bytes(), self.editor.limits()) {
            Ok(loaded) => loaded,
            Err(error) => {
                self.fail("open", "Could not open the file", error);
                self.refresh(store);
                return;
            }
        };
        if let Err(_refused) = self.editor.set_text(&loaded.text) {
            // `load` fits the text to the editor's limits.
            self.set_notice(
                Tone::Error,
                "Could not open the file: too large".to_string(),
            );
            return;
        }
        self.view = new_view();
        self.open = Some(OpenFile {
            name,
            read_only: loaded.read_only,
            elsewhere: false,
        });
        self.log(format!(
            "[DOC ] open name={} bytes={}\n",
            name.display(),
            loaded.len
        ));
        match loaded.read_only {
            Some(why) => {
                self.log(format!(
                    "[DOC ] read-only name={} why={}\n",
                    name.display(),
                    why.word()
                ));
                self.set_notice(Tone::Warning, why.notice().to_string());
            }
            None => {
                self.notice = None;
            }
        }
        self.changed = true;
    }

    /// Writes the whole buffer to the open file. On failure the buffer stays as it is and
    /// dirty, and the status line says why.
    pub fn save(&mut self, store: &mut dyn Store) -> bool {
        let Some(open) = self.open else {
            return false;
        };
        if open.read_only.is_some() {
            self.set_notice(Tone::Warning, "This file is read-only".to_string());
            return false;
        }
        if open.elsewhere {
            self.set_notice(Tone::Warning, ELSEWHERE_SAVE.to_string());
            return false;
        }
        match store.write(open.name.as_bytes(), self.editor.bytes()) {
            Ok(()) => {
                self.editor.mark_saved();
                let bytes = self.editor.len();
                self.log(format!(
                    "[DOC ] saved name={} bytes={bytes}\n",
                    open.name.display()
                ));
                self.set_notice(Tone::Info, format!("Saved {}", open.name.display()));
                self.refresh(store);
                true
            }
            // #573: the replacement's commit failed twice: it is staged, so the file has its old
            // text or, at the store's next commit, all of the new.
            Err(error) if error == SAVE_UNCONFIRMED => {
                self.fail("save", "Save not confirmed, your text is kept", error);
                false
            }
            // #573: out of space while writing the whole new text beside a file that holds
            // bytes: the save needed room for a second copy, so say so, as that is why. Not for
            // a first save (no old copy) or another refusal (home's object limit).
            Err(error @ Error::Failed(STATUS_ENOSPC)) if store.needed_room_for_a_copy() => {
                self.fail("save", "Not saved, your text is kept", error);
                self.set_notice(
                    Tone::Error,
                    format!(
                        "Not saved, your text is kept: {}; a save needs room for a second copy",
                        describe(error)
                    ),
                );
                false
            }
            // #573: any other failure left the file exactly as it was.
            Err(error) => {
                self.fail("save", "Not saved, your text is kept", error);
                false
            }
        }
    }

    /// Makes a new empty file and opens it, asking first when the open file has unsaved
    /// changes.
    pub fn new_file(&mut self, store: &mut dyn Store) {
        if self.is_dirty() {
            self.ask_unsaved(After::New);
            return;
        }
        self.create_untitled(store);
    }

    fn create_untitled(&mut self, store: &mut dyn Store) {
        let table = match store.table() {
            Ok(table) => table,
            Err(error) => return self.fail("create", "Could not make a file", error),
        };
        if table.live_count() >= DIRECTORY_MAX_ENTRIES {
            self.set_notice(
                Tone::Error,
                format!("Documents is full: {DIRECTORY_MAX_ENTRIES} files at most"),
            );
            return;
        }
        let Some(name) = untitled(|name| table.find(name).is_some()) else {
            return;
        };
        match store.create(name.as_bytes()) {
            Ok(()) => {
                self.log(format!("[DOC ] created name={}\n", name.display()));
                self.refresh(store);
                self.load(name, store);
            }
            Err(error) => self.fail("create", "Could not make a file", error),
        }
    }

    /// Shows the name field for the open file.
    pub fn begin_rename(&mut self) {
        let Some(open) = self.open.filter(|open| !open.elsewhere) else {
            return;
        };
        self.rename = Some(open.name.display().to_string());
        self.set_notice(
            Tone::Info,
            "Type a new name: Enter renames, Esc cancels".to_string(),
        );
    }

    pub fn cancel_rename(&mut self) {
        if self.rename.take().is_some() {
            self.notice = None;
            self.changed = true;
        }
    }

    /// Renames the open file to what the name field holds.
    pub fn commit_rename(&mut self, store: &mut dyn Store) {
        let (Some(open), Some(text)) = (self.open, self.rename.clone()) else {
            return;
        };
        if text.is_empty() || text.as_bytes() == open.name.as_bytes() {
            return self.cancel_rename();
        }
        match store.rename(open.name.as_bytes(), text.as_bytes()) {
            Ok(()) => {
                let name = Name::new(text.as_bytes());
                self.open = Some(OpenFile { name, ..open });
                self.rename = None;
                self.log(format!("[DOC ] renamed to={}\n", name.display()));
                self.set_notice(Tone::Info, format!("Renamed to {}", name.display()));
                self.refresh(store);
            }
            // The field stays open to correct the name.
            Err(error) => self.fail("rename", "Not renamed", error),
        }
    }

    /// Asks before deleting the open file.
    pub fn ask_delete(&mut self) {
        if let Some(open) = self.open.filter(|open| !open.elsewhere) {
            self.ask(Prompt::Delete { name: open.name });
        }
    }

    fn delete(&mut self, name: Name, store: &mut dyn Store) {
        match store.delete(name.as_bytes()) {
            Ok(()) => {
                self.log(format!("[DOC ] deleted name={}\n", name.display()));
                self.close_file();
                self.set_notice(Tone::Info, format!("Deleted {}", name.display()));
                self.refresh(store);
            }
            // #723: refused for space, and the store kept the file: say both. The sentence does
            // not fit beside the cursor's position, so it takes its place.
            Err(error @ Error::Failed(STATUS_ENOSPC))
                if store.delete_refused_for_space_keeps_the_file() =>
            {
                self.fail("delete", "Not deleted", error);
                self.notice = Some(Notice {
                    tone: Tone::Error,
                    text: DELETE_NO_SPACE.to_string(),
                    over_position: Some((self.editor.revision(), self.editor.cursor())),
                });
            }
            Err(error) => self.fail("delete", "Not deleted", error),
        }
    }

    fn close_file(&mut self) {
        self.open = None;
        self.rename = None;
        let _ = self.editor.set_text("");
        self.view = new_view();
        self.changed = true;
    }

    fn ask(&mut self, prompt: Prompt) {
        self.rename = None;
        self.prompt = Some(prompt);
        self.changed = true;
    }

    /// Picks the prompt's button `index`.
    /// A Save that fails keeps the prompt up with the same continuation, so a picked file
    /// waiting behind it is not dropped. While a pick is open (only the close control asks
    /// then), Save copy cannot ask for another one: the prompt stays and says so.
    pub fn answer(&mut self, index: usize, store: &mut dyn Store) {
        let Some(prompt) = self.prompt else {
            return;
        };
        if index == 0
            && self.awaiting.is_some()
            && matches!(prompt, Prompt::UnsavedElsewhere { .. })
        {
            self.set_notice(
                Tone::Warning,
                "The file picker is still open: finish there, or Discard".to_string(),
            );
            return;
        }
        self.prompt = None;
        self.changed = true;
        match (prompt, index) {
            (Prompt::Unsaved { then, .. }, 0) => {
                if self.save(store) {
                    self.then(then, store);
                } else {
                    self.prompt = Some(prompt);
                }
            }
            (Prompt::UnsavedElsewhere { then, .. }, 0) => {
                self.ask_pick(PickMode::Save, Awaiting::Copy { then: Some(then) });
            }
            (Prompt::Unsaved { then, .. } | Prompt::UnsavedElsewhere { then, .. }, 1) => {
                self.then(then, store);
            }
            (Prompt::Delete { name }, 0) => self.delete(name, store),
            _ => {}
        }
        // A picked file waits only behind its prompt, or the copy that prompt asked for.
        let behind_prompt = self.prompt.and_then(|prompt| prompt.then()) == Some(After::OpenPicked);
        let behind_copy = matches!(
            self.awaiting,
            Some(Awaiting::Copy {
                then: Some(After::OpenPicked)
            })
        );
        if !behind_prompt && !behind_copy {
            self.drop_pending(store);
        }
    }

    fn then(&mut self, after: After, store: &mut dyn Store) {
        match after {
            After::Open(name) => self.load(name, store),
            After::New => self.create_untitled(store),
            After::Close => {
                // A pick still open is abandoned: its answer arrives after the app is gone.
                self.drop_wait(store);
                self.exit = true;
            }
            After::OpenPicked => {
                if let Some(pending) = self.pending.take() {
                    self.show_picked(*pending);
                }
            }
        }
    }

    /// The window's close control. True when the window may close now; otherwise the app
    /// asked about unsaved changes and closes once they are saved or discarded.
    pub fn close_requested(&mut self) -> bool {
        if !self.is_dirty() {
            return true;
        }
        if self.prompt.and_then(|prompt| prompt.then()) != Some(After::Close) {
            self.ask_unsaved(After::Close);
        }
        false
    }

    /// The system is stopping (#373): a dirty buffer goes to `<name>.unsaved`, never over
    /// the file, so the stop does not wait on a question. Returns the files saved. A file
    /// from elsewhere goes to a new file in Documents ([`Self::recover_other`]), never over
    /// one that is there, and its line names no file.
    pub fn stop(&mut self, store: &mut dyn Store) -> usize {
        self.stop_waiting(store, &mut || {})
    }

    /// [`Self::stop`], with a busy storage queue (#665: `Error::WouldBlock`, the kernel's
    /// request queue had no slot and nothing was changed) given [`STOP_BUSY_TRIES`] tries in
    /// all, `wait` called between them. Any other error is not retried. At most
    /// `STOP_BUSY_TRIES - 1` waits, so a stop stays well inside its grace period. A store that
    /// waits out a busy queue by itself (`DocStore::stop_by`, #823) needs no `wait`.
    pub fn stop_waiting(&mut self, store: &mut dyn Store, wait: &mut dyn FnMut()) -> usize {
        let saved = self.rescue_waiting(store, wait);
        self.log(format!("[DOC ] stop saved={saved}\n"));
        saved
    }

    /// The save of [`Self::stop_waiting`] alone, without its `stop` line: also for a window that
    /// was lost (#823), which is no stop.
    pub fn rescue_waiting(&mut self, store: &mut dyn Store, wait: &mut dyn FnMut()) -> usize {
        let mut saved = 0;
        if let Some(open) = self.open.filter(|open| open.elsewhere) {
            if self.editor.is_dirty() && open.read_only.is_none() {
                match busy_retried(wait, || self.recover_other(open.name, store)) {
                    Ok(()) => {
                        saved += 1;
                        self.log(format!("[DOC ] saved-other bytes={}\n", self.editor.len()));
                    }
                    Err(error) => self.log_not_rescued("recover-other", error),
                }
            }
        } else if let Some(open) = self.open {
            if self.editor.is_dirty() && open.read_only.is_none() {
                let recovery = open.name.recovery();
                let bytes = self.editor.bytes();
                match busy_retried(wait, || store.write(recovery.as_bytes(), bytes)) {
                    Ok(()) => {
                        saved += 1;
                        self.log(format!(
                            "[DOC ] saved name={} bytes={}\n",
                            recovery.display(),
                            self.editor.len()
                        ));
                    }
                    Err(error) => self.log_not_rescued("recover", error),
                }
            }
        }
        saved
    }

    /// The line for a stop's save that failed. When the whole text was kept all the same
    /// ([`SAVE_KEPT`]), it says under which name the next start puts it (the first free one:
    /// `recovered-save`, `recovered-save-2`, ...). When all nine are taken the file stays as it is,
    /// not listed, until one is deleted; and the list shows only the folder's first 15 files.
    fn log_not_rescued(&mut self, op: &str, error: Error) {
        self.log(if error == SAVE_KEPT {
            let bytes = self.editor.len();
            format!("[DOC ] error op={op} kept=recovered-save bytes={bytes}\n")
        } else {
            format!("[DOC ] error op={op} status={}\n", status_name(error))
        });
    }

    /// Saves the buffer of a file from elsewhere into Documents at a stop, as the first of
    /// `<name>.other.unsaved`, `<name>.other2.unsaved`, ... that Documents does not have
    /// (`create` refuses a taken name, so nothing is overwritten). The store decides whether
    /// there is room, as for a Documents file's recovery: when `create` refuses for space, or
    /// every candidate is taken, nothing is written (`ENOSPC`) and the text is lost, since the
    /// app has no other place to put it. A file made whose write then fails is removed again
    /// (best effort), so the next stop does not skip its name; but not after
    /// [`SAVE_UNCONFIRMED`] (#822): the file may hold the whole text, and be its only copy. After
    /// any other error it is as `create` made it, empty ([`Store::write`]), after [`SAVE_KEPT`]
    /// as well: the store has made the text durable elsewhere by then.
    fn recover_other(&mut self, name: Name, store: &mut dyn Store) -> Result<(), Error> {
        for n in 1..=DIRECTORY_MAX_ENTRIES + 1 {
            let candidate = name.other_recovery(n);
            match store.create(candidate.as_bytes()) {
                Ok(()) => {
                    let written = store.write(candidate.as_bytes(), self.editor.bytes());
                    if written.is_err_and(|error| error != SAVE_UNCONFIRMED) {
                        let _ = store.delete(candidate.as_bytes());
                    }
                    return written;
                }
                Err(Error::Failed(STATUS_EEXIST)) => continue,
                Err(error) => return Err(error),
            }
        }
        Err(Error::Failed(STATUS_ENOSPC))
    }

    // ---- files from elsewhere, through the picker (#460) ---------------------------------

    /// Whether the compositor offers the file picker (`Features::FILE_PICKER` at `Welcome`).
    pub fn set_picker(&mut self, on: bool) {
        self.picker = on;
        self.changed = true;
    }

    /// The pick to ask the compositor for, with its serial, once: the session sends it as
    /// `PickerOpen`.
    pub fn take_pick_request(&mut self) -> Option<(PickMode, Serial)> {
        self.request.take()
    }

    /// "Open other" (Ctrl+O): asks for a file from elsewhere in home. Unsaved changes are
    /// asked about once the file is picked, so cancelling the picker changes nothing.
    pub fn open_other(&mut self) {
        self.ask_pick(PickMode::Open, Awaiting::Open);
    }

    /// "Save copy" (Ctrl+Shift+S): asks for a new file to write the buffer to. The open file
    /// stays open. A read-only file shows less than all of it, so it is not copied.
    pub fn save_copy(&mut self) {
        let Some(open) = self.open else {
            return;
        };
        if open.read_only.is_some() {
            self.set_notice(
                Tone::Warning,
                "Not copied: only part of this file is shown".to_string(),
            );
            return;
        }
        self.ask_pick(PickMode::Save, Awaiting::Copy { then: None });
    }

    fn ask_pick(&mut self, mode: PickMode, awaiting: Awaiting) {
        if !self.picker {
            self.set_notice(
                Tone::Warning,
                "The file picker is not available".to_string(),
            );
            return;
        }
        if self.waiting_on_picker() {
            return;
        }
        self.awaiting = Some(awaiting);
        self.request = Some((mode, self.serials.ask()));
        self.rename = None;
        self.changed = true;
    }

    /// True, with a notice, while a pick is open: the app takes no command until the picker
    /// answers, so a copy writes the text it was asked for and a picked file opens over the
    /// file that was open when it was asked for.
    fn waiting_on_picker(&mut self) -> bool {
        if self.awaiting.is_some() {
            self.set_notice(
                Tone::Info,
                "Waiting for the file picker (Esc stops waiting)".to_string(),
            );
        }
        self.awaiting.is_some()
    }

    /// Forgets the pick asked for and the picked file waiting behind a prompt. An answer that
    /// still comes is ignored ([`Self::picked`] takes only the one quoting the serial waited
    /// on, and none is waited on now).
    fn drop_wait(&mut self, store: &mut dyn Store) {
        self.awaiting = None;
        self.request = None;
        self.serials.abandon();
        self.drop_pending(store);
    }

    /// Forgets the picked file waiting behind a prompt, releasing its capability (#572 N4):
    /// the app will not show it.
    fn drop_pending(&mut self, store: &mut dyn Store) {
        if let Some(pending) = self.pending.take() {
            self.release(&pending.file, store);
        }
    }

    /// Esc while a pick is open: stop waiting for it, for a picker that does not answer.
    pub fn abandon_pick(&mut self, store: &mut dyn Store) {
        if self.awaiting.is_none() {
            return;
        }
        self.drop_wait(store);
        self.log("[DOC ] pick abandoned\n".to_string());
        self.set_notice(
            Tone::Info,
            "Stopped waiting: what the file picker hands over now is ignored".to_string(),
        );
    }

    /// The compositor refused `PickerOpen` itself (an `Error` event for it). An error quotes no
    /// serial, so it is taken as the refusal of the pick waited on, which will not be answered.
    /// That is sound even when the error is in fact for an earlier, abandoned request (Esc, then
    /// a new request sent before the compositor read the old one): the compositor answers a
    /// `PickerOpen` with an error only for what is wrong with the connection or the app's own
    /// encoding, never for the pick (`UnsupportedFeature` without `FILE_PICKER`, which the app
    /// never asks without; `InvalidObject` for a connection with no identity; a frame that does
    /// not decode), and each of those refuses every later request on the connection the same
    /// way, the one waited on included. The one error that depends on the request,
    /// `SerialMismatch`, the app's growing serials never draw.
    pub fn pick_refused(&mut self, store: &mut dyn Store) {
        if let Some(awaiting) = self.awaiting.take() {
            self.serials.abandon();
            self.answered(awaiting, &PickOutcome::Unavailable, store);
        }
    }

    /// The picker's answer (`PickerResult`) quoting `serial` (#572). Only the answer to the
    /// pick the app waits on is taken. Any other is a late answer to a pick the app stopped
    /// waiting for (Esc, or the close question): it changes nothing, and a file it picked is
    /// released from the app's table, so a capability the app will never use is not left live.
    pub fn picked(&mut self, serial: Serial, outcome: &PickOutcome, store: &mut dyn Store) {
        if !self.serials.take(serial) {
            self.log("[DOC ] pick outcome=stale\n".to_string());
            if let PickOutcome::Picked(file) = outcome {
                self.release(file, store);
            }
            return;
        }
        let Some(awaiting) = self.awaiting.take() else {
            return;
        };
        self.answered(awaiting, outcome, store);
    }

    /// The handles of picked and handed-over files the app uses (#572 L1): never released,
    /// whatever an answer names.
    fn in_use(&self) -> Vec<u64> {
        [
            self.shown_elsewhere.map(|file| file.handle),
            self.pending.as_ref().map(|pending| pending.file.handle),
            self.handed,
        ]
        .into_iter()
        .flatten()
        .collect()
    }

    /// Drops the capability of a picked file the app does not use.
    fn release(&mut self, file: &PickedFile, store: &mut dyn Store) {
        let in_use = self.in_use();
        if let Err(error) = store.release_picked(file, &in_use) {
            self.log(format!(
                "[DOC ] error op=release-pick status={}\n",
                status_name(error)
            ));
        }
    }

    /// The answer to the pick waited on, `awaiting`. A file picked to open is read at once (its
    /// handle is revoked if the picker restarts) and shown, after the unsaved-changes prompt
    /// when the open file has changes. A file picked to save gets the buffer.
    fn answered(&mut self, awaiting: Awaiting, outcome: &PickOutcome, store: &mut dyn Store) {
        self.changed = true;
        let file = match outcome {
            // The answer to this pick, of the other kind: the picker did not do what was asked.
            // Nothing is written or opened, and the file is released.
            PickOutcome::Picked(file)
                if file.writable != matches!(awaiting, Awaiting::Copy { .. }) =>
            {
                self.log("[DOC ] pick outcome=mismatched\n".to_string());
                self.release(file, store);
                self.set_notice(
                    Tone::Warning,
                    "The file picker could not hand the file over".to_string(),
                );
                self.drop_pending(store);
                return;
            }
            PickOutcome::Picked(file) => file,
            other => {
                let (word, text) = match other {
                    PickOutcome::Cancelled => ("cancelled", "Nothing picked"),
                    PickOutcome::Busy => (
                        "busy",
                        "Another file picker is open: try again once it closes",
                    ),
                    PickOutcome::Unavailable => ("unavailable", "The file picker is not available"),
                    _ => ("failed", "The file picker could not hand the file over"),
                };
                self.log(format!("[DOC ] pick outcome={word}\n"));
                let tone = if word == "cancelled" {
                    Tone::Info
                } else {
                    Tone::Warning
                };
                self.set_notice(tone, text.to_string());
                self.drop_pending(store);
                return;
            }
        };
        match awaiting {
            Awaiting::Open => self.open_picked(file, store, "open-other"),
            Awaiting::Copy { then } => self.copy_to(file, then, store),
        }
    }

    /// #459: the file a person handed this app when starting it (the native shell's `open`,
    /// the file picker's "Open in Documents"), from the launch page. It opens as a picked file
    /// does: read through its own handle, which the store checks first, and never saved in
    /// place. A file removed since, or a handle that is not what a hand-over mints, is not
    /// opened, and the notice says why. The console line names no file.
    pub fn open_handed(&mut self, file: &PickedFile, store: &mut dyn Store) {
        self.log(format!(
            "[DOC ] handed-over writable={}
",
            u8::from(file.writable)
        ));
        self.changed = true;
        self.handed = Some(file.handle);
        self.open_picked(file, store, "open-handed");
    }

    fn open_picked(&mut self, file: &PickedFile, store: &mut dyn Store, op: &str) {
        let loaded = match document::load_picked(store, file, self.editor.limits()) {
            Ok(loaded) => loaded,
            Err(error) => return self.fail_picked(op, "Not opened", error),
        };
        let pending = Pending {
            name: Name::new(file.name().as_bytes()),
            loaded,
            file: *file,
        };
        if self.prompt.is_some() {
            // Only the close control asks while a pick is open; its question comes first.
            self.set_notice(
                Tone::Warning,
                "Not opened: answer the question, then open it again".to_string(),
            );
            return;
        }
        if self.is_dirty() {
            self.pending = Some(Box::new(pending));
            self.ask_unsaved(After::OpenPicked);
            return;
        }
        self.show_picked(pending);
    }

    /// Puts a picked file in the editor.
    fn show_picked(&mut self, pending: Pending) {
        let Pending { name, loaded, file } = pending;
        self.rename = None;
        if let Err(_refused) = self.editor.set_text(&loaded.text) {
            // `load_picked` fits the text to the editor's limits.
            self.set_notice(Tone::Error, "Not opened: too large".to_string());
            return;
        }
        self.view = new_view();
        self.shown_elsewhere = Some(file);
        self.open = Some(OpenFile {
            name,
            read_only: loaded.read_only,
            elsewhere: true,
        });
        let cap = u64::from(self.editor.limits().text_bytes);
        self.log(format!("[DOC ] open-other bytes={}\n", loaded.len.min(cap)));
        match loaded.read_only {
            Some(why) => {
                self.log(format!("[DOC ] read-only other why={}\n", why.word()));
                self.set_notice(Tone::Warning, why.notice().to_string());
            }
            None => self.set_notice(Tone::Info, ELSEWHERE_SAVE.to_string()),
        }
        self.changed = true;
    }

    /// Writes the buffer to the file picked to save, then `then`. A copy of a file from
    /// elsewhere is where its changes are kept, so the buffer counts as saved; a Documents
    /// file stays dirty until Save writes it to Documents.
    fn copy_to(&mut self, file: &PickedFile, then: Option<After>, store: &mut dyn Store) {
        let Some(open) = self.open else {
            self.drop_pending(store);
            return;
        };
        if let Err(error) = store.write_picked(file, self.editor.bytes()) {
            self.drop_pending(store);
            // #573: the store leaves the file empty, as the pick made it, and says when it
            // could not: then part of the text may stay staged, and the store's next commit
            // (anyone's) makes it durable.
            let left = if error == SAVE_UNCONFIRMED {
                "may hold part of it"
            } else {
                "is left empty"
            };
            let what = format!("Not copied, your text is kept; {} {left}", file.name());
            return self.fail_picked("save-copy", &what, error);
        }
        let bytes = self.editor.len();
        self.log(format!("[DOC ] saved-copy bytes={bytes}\n"));
        if open.elsewhere {
            // The changes are kept in the copy; the file they came from is as it was.
            self.editor.mark_saved();
            self.set_notice(
                Tone::Info,
                format!(
                    "Changes kept in the copy {}; the original is unchanged",
                    file.name()
                ),
            );
        } else {
            self.set_notice(Tone::Info, format!("Saved a copy as {}", file.name()));
        }
        match then {
            Some(after) if self.prompt.is_none() => self.then(after, store),
            _ => self.drop_pending(store),
        }
    }

    fn fail_picked(&mut self, op: &str, what: &str, error: Error) {
        self.log(format!(
            "[DOC ] error op={op} status={}\n",
            status_name(error)
        ));
        self.set_notice(Tone::Error, format!("{what}: {}", describe_picked(error)));
    }

    // ---- input --------------------------------------------------------------------------

    /// Applies one compositor input event addressed to the window.
    pub fn event(&mut self, event: &Event, store: &mut dyn Store) {
        match *event {
            Event::PointerEnter { x, y, .. } | Event::PointerMotion { x, y, .. } => {
                self.pointer = Some(point(x, y));
                self.update_hover();
                self.pass_to_editor(event);
            }
            Event::PointerLeave { .. } => {
                self.pointer = None;
                self.update_hover();
                self.pass_to_editor(event);
            }
            Event::PointerButton {
                button: PointerButton::Left,
                state: KeyState::Pressed,
                ..
            } => self.press(event, store),
            Event::PointerButton { .. } | Event::PointerAxis { .. } => {
                if self.prompt.is_none() {
                    self.pass_to_editor(event);
                }
            }
            Event::Key {
                usage,
                state: KeyState::Pressed,
                modifiers,
                ..
            } => {
                let asking =
                    self.prompt.is_some() || self.rename.is_some() || self.awaiting.is_some();
                if asking && matches!(usage.0, USAGE_ENTER | USAGE_KEYPAD_ENTER | USAGE_ESCAPE) {
                    self.answer_key = Some(usage);
                } else {
                    self.forget_answer_key(usage);
                }
                self.key(event, usage, modifiers, false, store);
            }
            // No `Text` follows it: Enter and Escape type none in any layout.
            Event::KeyRepeat { usage, .. } if self.answer_key == Some(usage) => {}
            Event::KeyRepeat {
                usage, modifiers, ..
            } => self.key(event, usage, modifiers, true, store),
            Event::Text { text, .. } => self.text(event, text.as_str()),
            Event::Key { usage, .. } => {
                self.forget_answer_key(usage);
                self.pass_to_editor(event);
            }
            Event::InputReset | Event::KeyboardFocus { .. } => {
                self.answer_key = None;
                self.pass_to_editor(event);
            }
            Event::ModifiersChanged { .. } => self.pass_to_editor(event),
            _ => {}
        }
    }

    /// `usage` was released, or pressed on nothing that asks: its repeats act again.
    fn forget_answer_key(&mut self, usage: KeyUsage) {
        if self.answer_key == Some(usage) {
            self.answer_key = None;
        }
    }

    fn update_hover(&mut self) {
        let hover = self.pointer.and_then(|p| render::target_at(self, p));
        if hover != self.hover {
            self.hover = hover;
            self.changed = true;
        }
    }

    /// Hands `event` to the editor when a file is open; a read-only file takes only moves.
    fn pass_to_editor(&mut self, event: &Event) {
        let Some(open) = self.open else {
            return;
        };
        if open.read_only.is_some() && !read_only_allows(event) {
            return;
        }
        match self.input.event(&mut self.editor, &mut self.view, event) {
            Response::Ignored => {}
            Response::Moved | Response::Edited => self.changed = true,
            Response::Save => {}
            Response::Refused(_) => self.set_notice(
                Tone::Warning,
                "The editor is full: 1 MiB or 65536 lines".to_string(),
            ),
        }
        self.restore_position();
    }

    fn press(&mut self, event: &Event, store: &mut dyn Store) {
        let Some(p) = self.pointer else {
            return;
        };
        let target = render::target_at(self, p);
        if self.prompt.is_some() {
            if let Some(Target::Button(Button::Prompt(index))) = target {
                self.answer(index, store);
            }
            return;
        }
        if self.waiting_on_picker() {
            return;
        }
        if self.rename.is_some() && !render::name_field_rect().contains(p) {
            self.cancel_rename();
        }
        if self.open.is_some() && render::editor_rect().contains(p) {
            self.pass_to_editor(event);
            return;
        }
        match target {
            Some(Target::File(index)) => {
                if let Some(file) = self.files.get(index).copied() {
                    self.open(file.name, store);
                }
            }
            Some(Target::Button(button)) => self.click(button, store),
            None => {}
        }
    }

    /// A click on `button`.
    pub fn click(&mut self, button: Button, store: &mut dyn Store) {
        match button {
            Button::New => self.new_file(store),
            Button::Rename => self.begin_rename(),
            Button::Delete => self.ask_delete(),
            Button::Save => {
                self.save(store);
            }
            Button::OpenOther => self.open_other(),
            Button::SaveCopy => self.save_copy(),
            Button::Prompt(index) => self.answer(index, store),
        }
    }

    /// Whether `button` does anything now (a disabled one is drawn so).
    pub fn enabled(&self, button: Button) -> bool {
        match button {
            Button::New => true,
            Button::Rename | Button::Delete => self.open.is_some_and(|open| !open.elsewhere),
            Button::Save => self
                .open
                .is_some_and(|open| open.read_only.is_none() && !open.elsewhere),
            // Without the picker the buttons say so when pressed: the compositor offers it to
            // every client, and whether a picker runs is only known by asking.
            Button::OpenOther => self.awaiting.is_none(),
            Button::SaveCopy => {
                self.awaiting.is_none() && self.open.is_some_and(|open| open.read_only.is_none())
            }
            Button::Prompt(index) => self
                .prompt
                .is_some_and(|prompt| index < prompt.buttons().len()),
        }
    }

    fn key(
        &mut self,
        event: &Event,
        usage: KeyUsage,
        modifiers: Modifiers,
        repeat: bool,
        store: &mut dyn Store,
    ) {
        let ctrl = modifiers.contains(Modifiers::CTRL);
        // The close control's prompt is answerable while a pick is open.
        if let Some(prompt) = self.prompt {
            match usage.0 {
                USAGE_ENTER | USAGE_KEYPAD_ENTER if !repeat => self.answer(0, store),
                USAGE_ESCAPE if !repeat => self.answer(prompt.cancel(), store),
                _ => {}
            }
            return;
        }
        if self.awaiting.is_some() {
            match usage.0 {
                USAGE_ESCAPE if !repeat => self.abandon_pick(store),
                _ if !repeat => {
                    self.waiting_on_picker();
                }
                _ => {}
            }
            return;
        }
        if self.rename.is_some() {
            match usage.0 {
                USAGE_ENTER | USAGE_KEYPAD_ENTER if !repeat => self.commit_rename(store),
                USAGE_ESCAPE if !repeat => self.cancel_rename(),
                USAGE_BACKSPACE => {
                    if let Some(field) = self.rename.as_mut() {
                        field.pop();
                    }
                    self.changed = true;
                }
                _ if !self.text_events => {
                    if let Some(c) = keymap::US.text(usage, modifiers) {
                        self.type_name(c);
                    }
                }
                _ => {}
            }
            return;
        }
        if ctrl && usage.0 == USAGE_N {
            if !repeat {
                self.new_file(store);
            }
            return;
        }
        if ctrl && usage.0 == USAGE_O {
            if !repeat {
                self.open_other();
            }
            return;
        }
        if ctrl && modifiers.contains(Modifiers::SHIFT) && usage.0 == USAGE_S {
            if !repeat {
                self.save_copy();
            }
            return;
        }
        let Some(open) = self.open else {
            return;
        };
        if open.read_only.is_some() && ctrl && usage.0 == USAGE_S {
            self.set_notice(Tone::Warning, "This file is read-only".to_string());
            return;
        }
        if open.elsewhere && ctrl && usage.0 == USAGE_S {
            if !repeat {
                self.set_notice(Tone::Warning, ELSEWHERE_SAVE.to_string());
            }
            return;
        }
        if open.read_only.is_some() && !read_only_allows(event) {
            return;
        }
        match self.input.event(&mut self.editor, &mut self.view, event) {
            Response::Save => {
                self.save(store);
            }
            Response::Ignored => {}
            Response::Moved | Response::Edited => self.changed = true,
            Response::Refused(_) => self.set_notice(
                Tone::Warning,
                "The editor is full: 1 MiB or 65536 lines".to_string(),
            ),
        }
        self.restore_position();
    }

    // ---- clipboard (#460) -----------------------------------------------------------------

    /// What a copy or cut chord offers: the editor's selection, or `None` to decline, which
    /// leaves the clipboard as it was. Nothing is offered while a prompt or the name field is
    /// up, with nothing selected, for a cut of a read-only file, or for a selection over
    /// [`MAX_CLIPBOARD_BYTES`]; the last two say why on the status line.
    pub fn clipboard_text(&mut self, kind: ClipboardKind) -> Option<String> {
        if self.prompt.is_some() || self.rename.is_some() {
            return None;
        }
        if kind == ClipboardKind::Cut && self.waiting_on_picker() {
            return None;
        }
        let open = self.open?;
        let selected = self.editor.copy();
        if selected.is_empty() {
            return None;
        }
        if kind == ClipboardKind::Cut && open.read_only.is_some() {
            self.set_notice(Tone::Warning, "This file is read-only".to_string());
            return None;
        }
        if selected.len() > MAX_CLIPBOARD_BYTES {
            self.set_notice(
                Tone::Warning,
                format!("Not copied: {} KiB at most", MAX_CLIPBOARD_BYTES / 1024),
            );
            return None;
        }
        Some(selected.to_string())
    }

    /// The compositor was sent the `bytes` of selection [`Self::clipboard_text`] gave for
    /// `kind`: a cut now deletes it, as one undo step.
    pub fn offered(&mut self, kind: ClipboardKind, bytes: usize) {
        let word = match kind {
            ClipboardKind::Copy => "copy",
            ClipboardKind::Cut => {
                if self.editor.cut(|_| {}) {
                    self.view.follow_cursor(&mut self.editor);
                    self.changed = true;
                    self.restore_position();
                }
                "cut"
            }
        };
        self.log(format!("[DOC ] {word} bytes={bytes}\n"));
    }

    /// Pasted text: inserted at the cursor in place of the selection, as one undo step, or
    /// typed into the name field while it is up. A paste the editor cannot hold is refused
    /// whole and the status line says so; one that has nowhere to go says that.
    pub fn paste(&mut self, text: &str) {
        if self.prompt.is_some() || self.waiting_on_picker() {
            return;
        }
        if self.rename.is_some() {
            for c in text.chars() {
                self.type_name(c);
            }
            self.log(format!("[DOC ] paste bytes={} into=name\n", text.len()));
            return;
        }
        let Some(open) = self.open else {
            self.set_notice(Tone::Warning, "Open a file to paste into".to_string());
            return;
        };
        if open.read_only.is_some() {
            self.set_notice(Tone::Warning, "This file is read-only".to_string());
            return;
        }
        match self.editor.paste(text) {
            Ok(()) => {
                self.view.follow_cursor(&mut self.editor);
                self.changed = true;
                self.restore_position();
                self.log(format!("[DOC ] paste bytes={}\n", text.len()));
            }
            Err(_) => {
                self.log(format!("[DOC ] paste refused bytes={}\n", text.len()));
                self.set_notice(
                    Tone::Warning,
                    "Not pasted: the file would pass 1 MiB or 65536 lines".to_string(),
                );
            }
        }
    }

    fn text(&mut self, event: &Event, text: &str) {
        if self.prompt.is_some() || self.awaiting.is_some() {
            return;
        }
        if self.rename.is_some() {
            for c in text.chars() {
                self.type_name(c);
            }
            return;
        }
        self.pass_to_editor(event);
    }

    /// Adds `c` to the name field when the name stays valid and fits. Control characters and
    /// the invisible format characters ([`is_hidden_in_a_line`], #460) never go into a name.
    fn type_name(&mut self, c: char) {
        let Some(field) = self.rename.as_mut() else {
            return;
        };
        if is_hidden_in_a_line(c) || c == '/' || field.len() + c.len_utf8() > DIRECTORY_NAME_MAX {
            return;
        }
        field.push(c);
        self.changed = true;
    }
}

/// A view over the editor's area, scrolled to the start, with line numbers.
fn new_view() -> EditorView {
    EditorView::new(THEME, render::editor_rect()).with_gutter(true)
}

/// The first of `Untitled`, `Untitled 2`, … that `taken` says is free.
pub fn untitled(taken: impl Fn(&[u8]) -> bool) -> Option<Name> {
    (1..=DIRECTORY_MAX_ENTRIES + 1).find_map(|n| {
        let name = if n == 1 {
            Name::new(b"Untitled")
        } else {
            Name::new(format!("Untitled {n}").as_bytes())
        };
        (!taken(name.as_bytes())).then_some(name)
    })
}

/// What a read-only file still takes: moves, selection and the pointer.
fn read_only_allows(event: &Event) -> bool {
    match *event {
        Event::Key {
            usage, modifiers, ..
        }
        | Event::KeyRepeat {
            usage, modifiers, ..
        } => {
            matches!(
                usage.0,
                USAGE_HOME | USAGE_PAGE_UP | USAGE_END | USAGE_PAGE_DOWN | USAGE_RIGHT..=USAGE_UP
            ) || (usage.0 == USAGE_A && modifiers.contains(Modifiers::CTRL))
        }
        Event::Text { .. } => false,
        _ => true,
    }
}

fn point(x: Fixed24_8, y: Fixed24_8) -> Point {
    Point {
        x: x.0 >> 8,
        y: y.0 >> 8,
    }
}
