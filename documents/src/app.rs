//! The app's state and what each action does: the file list, the open file in the editor,
//! the name field for Rename, the prompts, and the status line. It draws nothing (see
//! [`crate::render`]) and reaches storage only through a [`Store`].
//!
//! The buffer is never lost: a failed save leaves the editor dirty with the text in it,
//! switching away from a dirty file or closing the window asks to save, discard or cancel,
//! and a stop notice saves a dirty buffer to `<name>.unsaved` instead of blocking the stop.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use clean_slate_graphics::input::{KeyState, KeyUsage, Modifiers, PointerButton};
use clean_slate_graphics::protocol::clipboard::{
    is_hidden_in_a_line, ClipboardKind, MAX_CLIPBOARD_BYTES,
};
use clean_slate_graphics::{keymap, Event, Fixed24_8, Point};
use clean_slate_native_abi::directory::{DIRECTORY_MAX_ENTRIES, DIRECTORY_NAME_MAX};
use clean_slate_runtime::Error;
use clean_slate_ui::editor::{Editor, EditorInput, EditorView, Limits, Response};
use clean_slate_ui::layout::RectExt;
use clean_slate_ui::tokens::Theme;
use clean_slate_ui::CLEAN_SLATE_DARK;

use crate::document::{self, ReadOnly};
use crate::render;
use crate::store::{describe, list, status_name, FileInfo, Name, Store};

/// The theme every part of the window paints with.
pub const THEME: &Theme = &CLEAN_SLATE_DARK;

/// The editor's arena, on the heap.
pub type Arena = Box<[u8]>;

const USAGE_A: u16 = 0x04;
const USAGE_N: u16 = 0x11;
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
}

/// A question the app asks before a step that would lose text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Prompt {
    /// The open file has unsaved changes: Save, Discard or Cancel, then `then`.
    Unsaved { name: Name, then: After },
    /// Delete the open file: Delete or Cancel.
    Delete { name: Name },
}

impl Prompt {
    pub const fn buttons(&self) -> &'static [&'static str] {
        match self {
            Self::Unsaved { .. } => &["Save", "Discard", "Cancel"],
            Self::Delete { .. } => &["Delete", "Cancel"],
        }
    }

    /// The button Escape stands for.
    pub const fn cancel(&self) -> usize {
        self.buttons().len() - 1
    }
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
}

/// The file in the editor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenFile {
    pub name: Name,
    pub read_only: Option<ReadOnly>,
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
    exit: bool,
    changed: bool,
    lines: Vec<String>,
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
            exit: false,
            changed: true,
            lines: Vec::new(),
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
        self.notice = Some(Notice { tone, text });
        self.changed = true;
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
        if self.open.is_some_and(|open| open.name == name) {
            return;
        }
        if self.is_dirty() {
            self.ask(Prompt::Unsaved {
                name: self.open_name(),
                then: After::Open(name),
            });
            return;
        }
        self.load(name, store);
    }

    fn open_name(&self) -> Name {
        self.open.map_or(Name::new(b""), |open| open.name)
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
            self.ask(Prompt::Unsaved {
                name: self.open_name(),
                then: After::New,
            });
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
        let Some(open) = self.open else {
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
        if let Some(open) = self.open {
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
    pub fn answer(&mut self, index: usize, store: &mut dyn Store) {
        let Some(prompt) = self.prompt.take() else {
            return;
        };
        self.changed = true;
        match (prompt, index) {
            (Prompt::Unsaved { then, .. }, 0) => {
                if self.save(store) {
                    self.then(then, store);
                }
            }
            (Prompt::Unsaved { then, .. }, 1) => self.then(then, store),
            (Prompt::Delete { name }, 0) => self.delete(name, store),
            _ => {}
        }
    }

    fn then(&mut self, after: After, store: &mut dyn Store) {
        match after {
            After::Open(name) => self.load(name, store),
            After::New => self.create_untitled(store),
            After::Close => self.exit = true,
        }
    }

    /// The window's close control. True when the window may close now; otherwise the app
    /// asked about unsaved changes and closes once they are saved or discarded.
    pub fn close_requested(&mut self) -> bool {
        if !self.is_dirty() {
            return true;
        }
        if !matches!(
            self.prompt,
            Some(Prompt::Unsaved {
                then: After::Close,
                ..
            })
        ) {
            self.ask(Prompt::Unsaved {
                name: self.open_name(),
                then: After::Close,
            });
        }
        false
    }

    /// The system is stopping (#373): a dirty buffer goes to `<name>.unsaved`, never over
    /// the file, so the stop does not wait on a question. Returns the files saved.
    pub fn stop(&mut self, store: &mut dyn Store) -> usize {
        let mut saved = 0;
        if let Some(open) = self.open {
            if self.editor.is_dirty() && open.read_only.is_none() {
                let recovery = open.name.recovery();
                match store.write(recovery.as_bytes(), self.editor.bytes()) {
                    Ok(()) => {
                        saved += 1;
                        self.log(format!(
                            "[DOC ] saved name={} bytes={}\n",
                            recovery.display(),
                            self.editor.len()
                        ));
                    }
                    Err(error) => {
                        self.log(format!(
                            "[DOC ] error op=recover status={}\n",
                            status_name(error)
                        ));
                    }
                }
            }
        }
        self.log(format!("[DOC ] stop saved={saved}\n"));
        saved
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
            } => self.key(event, usage, modifiers, false, store),
            Event::KeyRepeat {
                usage, modifiers, ..
            } => self.key(event, usage, modifiers, true, store),
            Event::Text { text, .. } => self.text(event, text.as_str()),
            Event::Key { .. }
            | Event::ModifiersChanged { .. }
            | Event::InputReset
            | Event::KeyboardFocus { .. } => self.pass_to_editor(event),
            _ => {}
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
            Button::Prompt(index) => self.answer(index, store),
        }
    }

    /// Whether `button` does anything now (a disabled one is drawn so).
    pub fn enabled(&self, button: Button) -> bool {
        match button {
            Button::New => true,
            Button::Rename | Button::Delete => self.open.is_some(),
            Button::Save => self.open.is_some_and(|open| open.read_only.is_none()),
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
        if let Some(prompt) = self.prompt {
            match usage.0 {
                USAGE_ENTER | USAGE_KEYPAD_ENTER if !repeat => self.answer(0, store),
                USAGE_ESCAPE => self.answer(prompt.cancel(), store),
                _ => {}
            }
            return;
        }
        if self.rename.is_some() {
            match usage.0 {
                USAGE_ENTER | USAGE_KEYPAD_ENTER if !repeat => self.commit_rename(store),
                USAGE_ESCAPE => self.cancel_rename(),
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
        let Some(open) = self.open else {
            return;
        };
        if open.read_only.is_some() && ctrl && usage.0 == USAGE_S {
            self.set_notice(Tone::Warning, "This file is read-only".to_string());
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
        if self.prompt.is_some() {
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
        if self.prompt.is_some() {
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
