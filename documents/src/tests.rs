//! Host tests: the listing order; open and save round trips against an in-memory store and
//! the runtime's fake object store; save failures keeping the buffer; the unsaved-changes,
//! delete and close prompts; stop-notice recovery saves; read-only opens; the reference
//! renders; and the compositor session.

use std::boxed::Box;
use std::string::String;
use std::vec;
use std::vec::Vec;

use clean_slate_graphics::geometry::{Fixed24_8, Point, Size};
use clean_slate_graphics::ids::{ClientBufferId, ObjectId, OutputId, Serial, SurfaceId, WindowId};
use clean_slate_graphics::input::{KeyState, KeyUsage, Modifiers, PointerButton};
use clean_slate_graphics::mode::{OutputInfo, REFERENCE_MODE};
use clean_slate_graphics::protocol::clipboard::ClipboardKind;
use clean_slate_graphics::protocol::picker::PickOutcome;
use clean_slate_graphics::protocol::{Event, Features, ProtocolVersion, Request};
use clean_slate_graphics::window::{DecorationMode, WindowStates};
use clean_slate_graphics::{BufferLayout, PixelFormat, Scale120, TextRun};
use clean_slate_native_abi::desktop::CONSOLE_LINE_BYTES;
use clean_slate_native_abi::directory::{
    DirectoryTable, DIRECTORY_MAX_ENTRIES, DOCUMENTS_DIRECTORY_ID, HOME_DIRECTORY_ID,
};
use clean_slate_native_abi::status::{Status, STATUS_EACCES, STATUS_EIO, STATUS_ENOSPC};
use clean_slate_raster::{pixel_at, visible_crc32, Canvas};
use clean_slate_runtime::fake::FakeKernel;
use clean_slate_runtime::storage::Directory;
use clean_slate_runtime::Error;
use clean_slate_ui::editor::Limits;
use clean_slate_ui::layout::RectExt;
use clean_slate_ui::tokens::Rgba;

use crate::app::{After, App, Button, Prompt, Target, Tone};
use crate::document::{self, line_cut, lossy, ReadOnly};
use crate::mem::{MemStore, Op};
use crate::reference::{self, State};
use crate::render::{self, button_rect, editor_rect, row_rect, target_at, WINDOW_SIZE};
use crate::report::ready_line;
use crate::session::{buffer_layout, BufferSlot, ExitReason, Host, HostError, Outcome, Session};
use crate::store::{describe, list, sort_files, status_name, DocStore, FileInfo, Name, Store};

/// Small editor caps for tests that build many apps.
pub const SMALL: Limits = Limits {
    text_bytes: 4096,
    lines: 256,
    history_bytes: 1024,
    history_steps: 32,
};

const DOCS_HANDLE: u64 = 0x48;

fn name(s: &str) -> Name {
    Name::new(s.as_bytes())
}

fn names(app: &App) -> Vec<String> {
    app.files()
        .iter()
        .map(|f| String::from(f.name.display()))
        .collect()
}

fn open_name(app: &App) -> Option<String> {
    app.open_file().map(|o| String::from(o.name.display()))
}

fn fake_store() -> DocStore<FakeKernel> {
    let mut sys = FakeKernel::new();
    sys.grant_directory(DOCS_HANDLE, DOCUMENTS_DIRECTORY_ID);
    let mut store = DocStore::new(sys, Directory::new(DOCS_HANDLE, DOCUMENTS_DIRECTORY_ID));
    // The folder is the storage service's (#509): the app never writes one.
    assert_eq!(store.ensure(), Ok(false));
    store
}

fn app_with(store: &mut dyn Store) -> App {
    let mut app = App::new(SMALL);
    app.refresh(store);
    app
}

fn type_into(app: &mut App, text: &str) {
    let editor = app.editor_mut();
    let end = editor.len();
    editor.set_cursor(end, false);
    editor.type_text(text).expect("fits");
}

fn lines(app: &mut App) -> Vec<String> {
    app.take_lines()
}

fn has_line(lines: &[String], line: &str) -> bool {
    lines.iter().any(|l| l == line)
}

// ---- listing ------------------------------------------------------------------------------

#[test]
fn files_list_by_name_ignoring_case() {
    let mut files: Vec<FileInfo> = ["b", "Zeta", "alpha", "B", "a1"]
        .iter()
        .map(|n| FileInfo {
            name: name(n),
            len: 0,
        })
        .collect();
    sort_files(&mut files);
    let sorted: Vec<&str> = files.iter().map(|f| f.name.display()).collect();
    assert_eq!(sorted, ["a1", "alpha", "B", "b", "Zeta"]);
}

#[test]
fn the_listing_comes_from_the_table_with_lengths() {
    let mut table = DirectoryTable::empty();
    table.create_at(3, b"todo").unwrap();
    table.create_at(0, b"notes").unwrap();
    table.entry_mut(0).unwrap().len = 12;
    let files = list(&table);
    assert_eq!(files.len(), 2);
    assert_eq!(files[0].name, name("notes"));
    assert_eq!(files[0].len, 12);
    assert_eq!(files[1].name, name("todo"));
}

#[test]
fn a_first_start_lists_an_empty_folder() {
    let mut store = fake_store();
    let app = app_with(&mut store);
    assert!(app.files().is_empty());
    assert!(app.open_file().is_none());
    assert_eq!(
        ready_line(app.files().len()).as_str(),
        "[DOC ] ready files=0\n"
    );
}

#[test]
fn the_store_reaches_documents_and_nothing_else_of_home() {
    let mut sys = FakeKernel::new();
    sys.grant_directory(DOCS_HANDLE, DOCUMENTS_DIRECTORY_ID);
    let mut home = DocStore::new(sys, Directory::new(DOCS_HANDLE, HOME_DIRECTORY_ID));
    assert_eq!(home.table().err(), Some(Error::Failed(STATUS_EACCES)));
    assert_eq!(
        home.write(b"secret", b"x").err(),
        Some(Error::Failed(STATUS_EACCES))
    );
}

// ---- open and save ------------------------------------------------------------------------

#[test]
fn new_type_save_and_reopen_round_trips_through_the_object_store() {
    let mut store = fake_store();
    let mut app = app_with(&mut store);
    app.new_file(&mut store);
    assert_eq!(open_name(&app).as_deref(), Some("Untitled"));
    let out = lines(&mut app);
    assert!(has_line(&out, "[DOC ] created name=Untitled\n"), "{out:?}");
    assert!(
        has_line(&out, "[DOC ] open name=Untitled bytes=0\n"),
        "{out:?}"
    );
    type_into(&mut app, "hello\nworld\n");
    assert!(app.is_dirty());
    assert!(app.save(&mut store));
    assert!(!app.is_dirty());
    let out = lines(&mut app);
    assert!(
        has_line(&out, "[DOC ] saved name=Untitled bytes=12\n"),
        "{out:?}"
    );
    assert_eq!(app.files()[0].len, 12);
    assert_eq!(app.notice().map(|n| n.tone), Some(Tone::Info));

    // Committed, so a storage restart (or a reboot) keeps it.
    store.sys_mut().restart_storage();
    let mut again = app_with(&mut store);
    assert_eq!(names(&again), ["Untitled"]);
    again.open(name("Untitled"), &mut store);
    assert_eq!(again.editor().text(), "hello\nworld\n");
    assert!(!again.is_dirty());

    // A shorter save truncates.
    again.editor_mut().select_all();
    again.editor_mut().type_text("hi").unwrap();
    assert!(again.save(&mut store));
    let loaded = document::load(&mut store, b"Untitled", SMALL).unwrap();
    assert_eq!(loaded.text, "hi");
    assert_eq!(loaded.len, 2);
}

#[test]
fn open_and_save_round_trip_in_memory() {
    let mut store = MemStore::with(&[("notes", b"one\n")]);
    let mut app = app_with(&mut store);
    app.open(name("notes"), &mut store);
    assert_eq!(app.editor().text(), "one\n");
    type_into(&mut app, "two\n");
    assert!(app.save(&mut store));
    assert_eq!(store.get("notes"), Some(&b"one\ntwo\n"[..]));
}

#[test]
fn a_failed_save_keeps_the_buffer_and_stays_dirty() {
    // The object store's budget is full: out of space.
    let mut store = fake_store();
    let mut app = app_with(&mut store);
    app.new_file(&mut store);
    type_into(&mut app, "draft that must survive\n");
    lines(&mut app);
    store.sys_mut().set_object_budget(4);
    assert!(!app.save(&mut store));
    assert!(app.is_dirty());
    assert_eq!(app.editor().text(), "draft that must survive\n");
    let out = lines(&mut app);
    assert!(
        has_line(&out, "[DOC ] error op=save status=out-of-space\n"),
        "{out:?}"
    );
    let notice = app.notice().expect("notice");
    assert_eq!(notice.tone, Tone::Error);
    assert!(notice.text.contains("no space left"), "{}", notice.text);
    // #573: a first save keeps no old copy, so the second-copy reason is not given.
    assert!(!notice.text.contains("second copy"), "{}", notice.text);
    // Saved once, then a save that needs room for the new text beside the old: it says why.
    store.sys_mut().set_object_budget(1 << 20);
    assert!(app.save(&mut store));
    type_into(&mut app, "more\n");
    // Room for the saved text and a little more, not for the whole new text beside it.
    store.sys_mut().set_object_budget(46);
    assert!(!app.save(&mut store));
    let notice = app.notice().expect("notice");
    assert!(
        notice.text.ends_with("a save needs room for a second copy"),
        "{}",
        notice.text
    );

    // An I/O error, in memory.
    let mut mem = MemStore::with(&[("notes", b"old")]);
    let mut app = app_with(&mut mem);
    app.open(name("notes"), &mut mem);
    type_into(&mut app, " new");
    mem.fail_next(Op::Write, Error::Failed(STATUS_EIO));
    assert!(!app.save(&mut mem));
    assert!(app.is_dirty());
    assert_eq!(app.editor().text(), "old new");
    assert_eq!(mem.get("notes"), Some(&b"old"[..]));
    assert!(has_line(
        &lines(&mut app),
        "[DOC ] error op=save status=io-failed\n"
    ));
    // The next save goes through.
    assert!(app.save(&mut mem));
    assert_eq!(mem.get("notes"), Some(&b"old new"[..]));
}

/// True when `text` holds an errno-style word: `E` and at least two more capitals.
fn has_errno_name(text: &str) -> bool {
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .any(|word| {
            word.len() >= 3 && word.starts_with('E') && word.bytes().all(|b| b.is_ascii_uppercase())
        })
}

#[test]
fn errors_are_reported_in_native_words() {
    assert!(has_errno_name("status=ENOSPC"));
    assert!(!has_errno_name("status=out-of-space"));
    let mut errors: Vec<Error> = Status::ALL
        .iter()
        .map(|status| Error::from_status(status.raw()))
        .collect();
    errors.extend([Error::Gone, Error::Failed(u64::MAX - 4000)]);
    for error in errors {
        let line = format!("[DOC ] error op=recover status={}\n", status_name(error));
        assert!(!has_errno_name(&line), "{line:?}");
        assert!(line.len() <= CONSOLE_LINE_BYTES, "{line:?}");
        assert!(!has_errno_name(describe(error)), "{error:?}");
    }

    // The app's own lines and notice, for a failed open.
    let mut mem = MemStore::with(&[("notes", b"old")]);
    let mut app = app_with(&mut mem);
    mem.fail_next(Op::Read, Error::Failed(STATUS_ENOSPC));
    app.open(name("notes"), &mut mem);
    let out = lines(&mut app);
    assert!(out.iter().all(|line| !has_errno_name(line)), "{out:?}");
    let notice = app.notice().expect("notice");
    assert!(!has_errno_name(&notice.text), "{}", notice.text);
}

// ---- prompts ------------------------------------------------------------------------------

fn dirty_notes() -> (App, MemStore) {
    let mut store = MemStore::with(&[("notes", b"n"), ("todo", b"t")]);
    let mut app = app_with(&mut store);
    app.open(name("notes"), &mut store);
    type_into(&mut app, "+");
    lines(&mut app);
    (app, store)
}

#[test]
fn switching_away_from_a_dirty_file_asks_save_discard_or_cancel() {
    // Cancel: nothing changes.
    let (mut app, mut store) = dirty_notes();
    app.open(name("todo"), &mut store);
    assert_eq!(
        app.prompt(),
        Some(&Prompt::Unsaved {
            name: name("notes"),
            then: After::Open(name("todo")),
        })
    );
    assert_eq!(
        app.prompt().unwrap().buttons(),
        ["Save", "Discard", "Cancel"]
    );
    app.answer(2, &mut store);
    assert!(app.prompt().is_none());
    assert_eq!(open_name(&app).as_deref(), Some("notes"));
    assert!(app.is_dirty());
    assert_eq!(app.editor().text(), "n+");

    // Discard: the other file opens, the first is as it was.
    app.open(name("todo"), &mut store);
    app.answer(1, &mut store);
    assert_eq!(open_name(&app).as_deref(), Some("todo"));
    assert_eq!(app.editor().text(), "t");
    assert_eq!(store.get("notes"), Some(&b"n"[..]));

    // Save: written first, then the switch.
    let (mut app, mut store) = dirty_notes();
    app.open(name("todo"), &mut store);
    app.answer(0, &mut store);
    assert_eq!(store.get("notes"), Some(&b"n+"[..]));
    assert_eq!(open_name(&app).as_deref(), Some("todo"));

    // Save that fails: no switch, the buffer stays.
    let (mut app, mut store) = dirty_notes();
    app.open(name("todo"), &mut store);
    store.fail_next(Op::Write, Error::Failed(STATUS_ENOSPC));
    app.answer(0, &mut store);
    assert_eq!(open_name(&app).as_deref(), Some("notes"));
    assert!(app.is_dirty());
    assert_eq!(app.editor().text(), "n+");
    assert_eq!(app.notice().map(|n| n.tone), Some(Tone::Error));
}

#[test]
fn new_from_a_dirty_file_asks_too() {
    let (mut app, mut store) = dirty_notes();
    app.new_file(&mut store);
    assert!(matches!(
        app.prompt(),
        Some(Prompt::Unsaved {
            then: After::New,
            ..
        })
    ));
    app.answer(1, &mut store);
    assert_eq!(open_name(&app).as_deref(), Some("Untitled"));
    assert_eq!(names(&app), ["notes", "todo", "Untitled"]);
}

#[test]
fn deleting_the_open_file_asks_first() {
    let mut store = MemStore::with(&[("notes", b"n"), ("todo", b"t")]);
    let mut app = app_with(&mut store);
    app.open(name("notes"), &mut store);
    app.click(Button::Delete, &mut store);
    assert_eq!(
        app.prompt(),
        Some(&Prompt::Delete {
            name: name("notes")
        })
    );
    app.answer(1, &mut store);
    assert_eq!(store.names().len(), 2, "cancel keeps it");
    app.click(Button::Delete, &mut store);
    app.answer(0, &mut store);
    assert_eq!(store.names(), [&b"todo"[..]]);
    assert!(app.open_file().is_none());
    assert_eq!(names(&app), ["todo"]);
    assert!(has_line(&lines(&mut app), "[DOC ] deleted name=notes\n"));
    // Nothing open: Delete and Rename do nothing.
    assert!(!app.enabled(Button::Delete));
    app.click(Button::Delete, &mut store);
    assert!(app.prompt().is_none());
}

/// #723: a delete the store refused for space says so and that the file was kept: it stays
/// listed and open with its text, and deleting it later works. Any other failure keeps its own
/// words and claims nothing about the file.
#[test]
fn a_delete_refused_for_space_says_the_file_has_been_kept_and_keeps_it_listed() {
    let mut store = MemStore::with(&[("notes", b"n"), ("todo", b"t")]);
    let mut app = app_with(&mut store);
    app.open(name("notes"), &mut store);
    type_into(&mut app, "+");
    for (error, status, notice) in [
        (
            Error::Failed(STATUS_ENOSPC),
            "out-of-space",
            "Not enough free space to complete deletion. The file has been kept.",
        ),
        (
            Error::Failed(STATUS_EIO),
            "io-failed",
            "Not deleted: storage could not read or write",
        ),
        (
            Error::WouldBlock,
            "would-block",
            "Not deleted: storage is busy; try again",
        ),
    ] {
        lines(&mut app);
        store.fail_next(Op::Delete, error);
        app.click(Button::Delete, &mut store);
        app.answer(0, &mut store);
        let shown = app.notice().expect("notice");
        assert_eq!((shown.tone, shown.text.as_str()), (Tone::Error, notice));
        let out = lines(&mut app);
        let line = format!("[DOC ] error op=delete status={status}\n");
        assert!(has_line(&out, &line), "{out:?}");
        assert_eq!(names(&app), ["notes", "todo"]);
        assert_eq!(open_name(&app).as_deref(), Some("notes"));
        assert_eq!(app.editor().text(), "n+");
        assert_eq!(store.get("notes"), Some(&b"n"[..]));
    }
    app.click(Button::Delete, &mut store);
    app.answer(0, &mut store);
    assert_eq!(names(&app), ["todo"]);
}

/// #723: when the store cannot say that a delete refused for space kept the file (a name
/// table's delete empties it first), the notice keeps its old words and claims nothing.
#[test]
fn a_delete_refused_for_space_claims_nothing_when_the_store_cannot_tell() {
    let mut store = MemStore::with(&[("notes", b"n")]);
    store.set_delete_keeps_the_file(false);
    let mut app = app_with(&mut store);
    app.open(name("notes"), &mut store);
    store.fail_next(Op::Delete, Error::Failed(STATUS_ENOSPC));
    app.ask_delete();
    app.answer(0, &mut store);
    let shown = app.notice().expect("notice");
    assert_eq!(
        (shown.tone, shown.text.as_str()),
        (Tone::Error, "Not deleted: no space left in storage")
    );
    assert!(!shown.takes_the_position());
}

/// The status line's pixels from column `from` on, as `app` is painted now.
fn status_from(app: &App, from: i32) -> Vec<Rgba> {
    let mut frame = Frame::new();
    let layout = frame.layout;
    render::paint(&mut Canvas::new(&mut frame.bytes, layout).unwrap(), app);
    let bar = render::status_rect();
    (from..bar.right())
        .flat_map(|x| (bar.y..bar.y + bar.height as i32).map(move |y| Point { x, y }))
        .map(|p| frame.rgb(p))
        .collect()
}

fn caption_width(text: &str) -> u32 {
    let theme = crate::app::THEME;
    clean_slate_ui::text::measure(theme, theme.type_scale.caption, text).width
}

/// `notes` open, and its delete refused for space.
fn refused_delete() -> (MemStore, App) {
    let mut store = MemStore::with(&[("notes", b"ab")]);
    let mut app = app_with(&mut store);
    app.open(name("notes"), &mut store);
    store.fail_next(Op::Delete, Error::Failed(STATUS_ENOSPC));
    app.ask_delete();
    app.answer(0, &mut store);
    (store, app)
}

/// #723: the whole sentence is painted: its last glyph is on the status line, which shows it in
/// place of the cursor's position. The next notice has the position beside it again.
#[test]
fn the_kept_file_notice_is_not_cut() {
    let (mut store, mut app) = refused_delete();
    let width = caption_width(crate::store::DELETE_NO_SPACE);
    let bar = render::status_rect();
    // Two pads of 8 on each side.
    assert!(width <= bar.width - 4 * 8, "{width} px in {}", bar.width);
    let end = bar.x + 16 + width as i32;
    let blank = |pixels: &[Rgba]| {
        // The bar's top row is a border; every other pixel is its surface.
        pixels
            .chunks(bar.height as usize)
            .all(|column| column[1..].iter().all(|&p| p == column[1]))
    };
    assert!(!blank(&status_from(&app, end - 8)), "the sentence is cut");
    assert!(
        blank(&status_from(&app, end)),
        "the position is painted too"
    );
    store.fail_next(Op::Delete, Error::WouldBlock);
    app.ask_delete();
    app.answer(0, &mut store);
    assert!(!blank(&status_from(&app, end)), "no position");
}

/// #723: the position comes back at the next edit or cursor move, whichever way it is made,
/// and stays when the cursor returns; the notice itself stays. Input that does neither (a
/// key release, the pointer, a move that goes nowhere) leaves the sentence whole.
#[test]
fn the_position_comes_back_at_the_next_edit_or_cursor_move() {
    const RIGHT: u16 = 0x4F;
    const LEFT: u16 = 0x50;
    const DELETE: u16 = 0x4C;
    let from = render::status_rect().right() - 16 - caption_width("Ln 1, Col 1") as i32;
    let (mut store, mut app) = refused_delete();
    let mut plain = App::new(SMALL);
    plain.refresh(&mut store);
    plain.open(name("notes"), &mut store);
    let position = status_from(&plain, from);
    for event in [
        key(LEFT, 0),
        Event::PointerMotion {
            time_ns: 0,
            x: fixed(editor_rect().x + 20),
            y: fixed(editor_rect().y + 8),
        },
        Event::PointerButton {
            serial: Serial(9),
            time_ns: 0,
            button: PointerButton::Left,
            state: KeyState::Released,
        },
    ] {
        app.event(&event, &mut store);
        assert!(app.notice().expect("notice").takes_the_position());
        assert_ne!(status_from(&app, from), position);
    }
    // There and back: the cursor is where it was, and the position is shown.
    app.take_changed();
    app.event(&key(RIGHT, 0), &mut store);
    assert!(app.take_changed());
    assert!(!app.notice().expect("notice").takes_the_position());
    app.event(&key(LEFT, 0), &mut store);
    assert_eq!(app.editor().cursor(), 0);
    assert_eq!(
        app.notice().expect("notice").text,
        crate::store::DELETE_NO_SPACE
    );
    assert_eq!(status_from(&app, from), position);

    // An edit that leaves the cursor where it is.
    let (mut store, mut app) = refused_delete();
    app.event(&key(DELETE, 0), &mut store);
    assert_eq!((app.editor().text(), app.editor().cursor()), ("b", 0));
    assert_eq!(status_from(&app, from), position);

    // Typed text, a paste and a cut.
    let (mut store, mut app) = refused_delete();
    app.set_text_events(true);
    app.event(&text("x"), &mut store);
    assert!(!app.notice().expect("notice").takes_the_position());
    let (_, mut app) = refused_delete();
    app.paste("x");
    assert!(!app.notice().expect("notice").takes_the_position());
    let mut store = MemStore::with(&[("notes", b"ab")]);
    let mut app = app_with(&mut store);
    app.open(name("notes"), &mut store);
    app.editor_mut().select_all();
    store.fail_next(Op::Delete, Error::Failed(STATUS_ENOSPC));
    app.ask_delete();
    app.answer(0, &mut store);
    assert!(app.notice().expect("notice").takes_the_position());
    app.offered(ClipboardKind::Cut, 2);
    assert_eq!(app.editor().text(), "");
    assert!(!app.notice().expect("notice").takes_the_position());
}

/// #723: only that notice takes the position's place. One that would be whole only without
/// the position, and one too long even alone, are cut beside it as before.
#[test]
fn every_other_long_notice_is_cut_beside_the_position() {
    let bar = render::status_rect();
    let from = bar.right() - 16 - caption_width("Ln 1, Col 1") as i32;
    let beside = bar.width - 5 * 8 - caption_width("Ln 1, Col 1");
    let alone = bar.width - 4 * 8;
    let mut store = MemStore::with(&[("notes", b"")]);
    let mut app = app_with(&mut store);
    app.set_picker(true);
    app.open(name("notes"), &mut store);
    let position = status_from(&app, from);
    let mut copy = |app: &mut App, name: &str, fails: bool| {
        let file = store.pick(name, b"", true);
        if fails {
            store.fail_picked_write(0, true);
        }
        app.save_copy();
        let (_, serial) = app.take_pick_request().expect("asked");
        app.picked(serial, &PickOutcome::Picked(file), &mut store);
        caption_width(&app.notice().expect("notice").text)
    };
    let fits_alone = copy(&mut app, &"W".repeat(25), false);
    assert!(
        fits_alone > beside && fits_alone <= alone,
        "{fits_alone} px, {beside} beside, {alone} alone"
    );
    assert_eq!(status_from(&app, from), position);
    let too_long = copy(&mut app, &"W".repeat(32), true);
    assert!(too_long > alone, "{too_long} px, {alone} alone");
    assert_eq!(status_from(&app, from), position);
}

#[test]
fn closing_a_dirty_window_asks_and_a_clean_one_closes() {
    let mut store = MemStore::with(&[("notes", b"n")]);
    let mut app = app_with(&mut store);
    assert!(app.close_requested(), "nothing open");
    app.open(name("notes"), &mut store);
    assert!(app.close_requested(), "nothing unsaved");
    type_into(&mut app, "!");
    assert!(!app.close_requested());
    assert!(matches!(
        app.prompt(),
        Some(Prompt::Unsaved {
            then: After::Close,
            ..
        })
    ));
    assert!(
        !app.close_requested(),
        "a second close keeps the one prompt"
    );
    app.answer(2, &mut store);
    assert!(!app.wants_exit());
    assert!(!app.close_requested());
    app.answer(0, &mut store);
    assert!(app.wants_exit());
    assert_eq!(store.get("notes"), Some(&b"n!"[..]));
}

// ---- rename and new -----------------------------------------------------------------------

#[test]
fn rename_through_the_name_field() {
    let mut store = MemStore::with(&[("notes", b"n"), ("todo", b"t")]);
    let mut app = app_with(&mut store);
    app.open(name("notes"), &mut store);
    app.begin_rename();
    assert_eq!(app.rename_text(), Some("notes"));
    // The name taken: refused, the field stays.
    let press = |app: &mut App, store: &mut MemStore, usage: u16| {
        app.event(&key(usage, 0), store);
    };
    for _ in 0..5 {
        press(&mut app, &mut store, 0x2A);
    }
    app.event(&text("todo"), &mut store);
    press(&mut app, &mut store, 0x28);
    assert_eq!(app.rename_text(), Some("todo"));
    assert_eq!(app.notice().map(|n| n.tone), Some(Tone::Error));
    // A slash is not typed.
    press(&mut app, &mut store, 0x2A);
    app.event(&text("/s"), &mut store);
    assert_eq!(app.rename_text(), Some("tods"));
    press(&mut app, &mut store, 0x28);
    assert_eq!(app.rename_text(), None);
    assert_eq!(open_name(&app).as_deref(), Some("tods"));
    assert_eq!(names(&app), ["todo", "tods"]);
    assert!(has_line(&lines(&mut app), "[DOC ] renamed to=tods\n"));
    // Escape cancels.
    app.begin_rename();
    app.event(&text("x"), &mut store);
    press(&mut app, &mut store, 0x29);
    assert_eq!(app.rename_text(), None);
    assert_eq!(open_name(&app).as_deref(), Some("tods"));
}

#[test]
fn new_files_are_untitled_until_the_folder_is_full() {
    let mut store = MemStore::new();
    let mut app = app_with(&mut store);
    for _ in 0..DIRECTORY_MAX_ENTRIES {
        app.new_file(&mut store);
    }
    assert_eq!(store.names().len(), DIRECTORY_MAX_ENTRIES);
    assert!(app.files().iter().any(|f| f.name == name("Untitled 15")));
    app.new_file(&mut store);
    assert_eq!(store.names().len(), DIRECTORY_MAX_ENTRIES);
    let notice = app.notice().expect("full");
    assert_eq!(notice.tone, Tone::Error);
    assert!(notice.text.contains("full"), "{}", notice.text);
}

// ---- stop notice --------------------------------------------------------------------------

#[test]
fn a_stop_notice_saves_a_dirty_buffer_to_a_recovery_name() {
    let (mut app, mut store) = dirty_notes();
    assert_eq!(app.stop(&mut store), 1);
    assert_eq!(store.get("notes.unsaved"), Some(&b"n+"[..]));
    assert_eq!(store.get("notes"), Some(&b"n"[..]), "the file is untouched");
    let out = lines(&mut app);
    assert_eq!(
        out,
        [
            "[DOC ] saved name=notes.unsaved bytes=2\n",
            "[DOC ] stop saved=1\n"
        ]
    );

    // Nothing dirty: nothing saved.
    let mut store = MemStore::with(&[("notes", b"n")]);
    let mut app = app_with(&mut store);
    app.open(name("notes"), &mut store);
    assert_eq!(app.stop(&mut store), 0);
    assert_eq!(lines(&mut app).last().unwrap(), "[DOC ] stop saved=0\n");
    assert_eq!(store.names().len(), 1);

    // A refused recovery write is logged, and the stop goes on.
    let (mut app, mut store) = dirty_notes();
    store.fail_next(Op::Write, Error::Failed(STATUS_ENOSPC));
    assert_eq!(app.stop(&mut store), 0);
    assert_eq!(
        lines(&mut app),
        [
            "[DOC ] error op=recover status=out-of-space\n",
            "[DOC ] stop saved=0\n"
        ]
    );
}

/// #665: a stop's save that finds storage busy (`WouldBlock`: the kernel's request queue had
/// no slot) waits and tries again, `STOP_BUSY_TRIES` times in all; a real refusal is not
/// retried. Before #665 the first busy refusal lost the text.
#[test]
fn a_stop_retries_a_busy_save_a_bounded_number_of_times() {
    use crate::app::STOP_BUSY_TRIES;
    // Busy for the first three tries: saved at the fourth, after three waits.
    let (mut app, mut store) = dirty_notes();
    for _ in 0..3 {
        store.fail_next(Op::Write, Error::WouldBlock);
    }
    let mut waits = 0;
    assert_eq!(app.stop_waiting(&mut store, &mut || waits += 1), 1);
    assert_eq!(waits, 3);
    assert_eq!(store.get("notes.unsaved"), Some(&b"n+"[..]));
    assert_eq!(lines(&mut app).last().unwrap(), "[DOC ] stop saved=1\n");

    // Busy every time: given up after the last try, with one wait fewer than tries.
    let (mut app, mut store) = dirty_notes();
    for _ in 0..STOP_BUSY_TRIES + 2 {
        store.fail_next(Op::Write, Error::WouldBlock);
    }
    let mut waits = 0;
    assert_eq!(app.stop_waiting(&mut store, &mut || waits += 1), 0);
    assert_eq!(waits, STOP_BUSY_TRIES - 1);
    assert_eq!(store.get("notes.unsaved"), None);
    let out = lines(&mut app);
    assert!(
        out[0].starts_with("[DOC ] error op=recover status="),
        "{out:?}"
    );

    // Out of space is not busy: no wait, no second try.
    let (mut app, mut store) = dirty_notes();
    store.fail_next(Op::Write, Error::Failed(STATUS_ENOSPC));
    let mut waits = 0;
    assert_eq!(app.stop_waiting(&mut store, &mut || waits += 1), 0);
    assert_eq!(waits, 0);
}

#[test]
fn recovery_names_fit_the_table() {
    assert_eq!(name("notes").recovery(), name("notes.unsaved"));
    let long = name("abcdefghijklmnopqrstuvwxyz0");
    assert_eq!(long.as_bytes().len(), 27);
    assert_eq!(long.recovery(), name("abcdefghijklmnopqrs.unsaved"));
    // A cut never splits a character.
    let wide = name("ééééééééééééé");
    let recovery = wide.recovery();
    assert!(core::str::from_utf8(recovery.as_bytes()).is_ok());
    assert!(recovery.as_bytes().ends_with(b".unsaved"));
}

// ---- read-only ----------------------------------------------------------------------------

#[test]
fn text_that_is_not_utf8_opens_read_only() {
    let mut store = MemStore::with(&[("blob", b"ok \xFF\xFE end")]);
    let mut app = app_with(&mut store);
    app.open(name("blob"), &mut store);
    let open = *app.open_file().unwrap();
    assert_eq!(open.read_only, Some(ReadOnly::NotUtf8));
    assert_eq!(app.editor().text(), "ok \u{FFFD}\u{FFFD} end");
    assert_eq!(app.notice().map(|n| n.tone), Some(Tone::Warning));
    let out = lines(&mut app);
    assert!(
        has_line(&out, "[DOC ] read-only name=blob why=not-utf8\n"),
        "{out:?}"
    );
    // Typing, Enter and Backspace change nothing; moves still work; Save writes nothing.
    app.event(&text("x"), &mut store);
    app.event(&key(0x28, 0), &mut store);
    app.event(&key(0x2A, 0), &mut store);
    app.event(&key(0x4D, 0), &mut store);
    assert_eq!(app.editor().text(), "ok \u{FFFD}\u{FFFD} end");
    assert_eq!(app.editor().cursor(), app.editor().len());
    assert!(!app.is_dirty());
    assert!(!app.enabled(Button::Save));
    app.event(&key(0x16, Modifiers::CTRL), &mut store);
    assert!(!app.save(&mut store));
    assert_eq!(store.writes, 0);
}

#[test]
fn a_file_past_the_limits_opens_read_only_with_its_start() {
    let limits = Limits {
        text_bytes: 8,
        ..SMALL
    };
    let mut store = MemStore::with(&[("big", "0123456é89".as_bytes())]);
    let loaded = document::load(&mut store, b"big", limits).unwrap();
    assert_eq!(loaded.read_only, Some(ReadOnly::TooLarge));
    assert_eq!(loaded.text, "0123456", "the cut never splits a character");
    assert_eq!(loaded.len, 11);

    let limits = Limits { lines: 2, ..SMALL };
    let mut store = MemStore::with(&[("many", b"a\nb\r\nc\nd")]);
    let loaded = document::load(&mut store, b"many", limits).unwrap();
    assert_eq!(loaded.read_only, Some(ReadOnly::TooManyLines));
    assert_eq!(loaded.text, "a\nb");

    assert_eq!(line_cut("a\nb", 2), None);
    assert_eq!(lossy(b"\xFFabc", 3), "\u{FFFD}");
    assert_eq!(lossy(b"ab\xC3", 16), "ab\u{FFFD}");
}

#[test]
fn a_file_gone_since_the_listing_is_an_error_not_an_open() {
    let mut store = MemStore::with(&[("notes", b"n")]);
    let mut app = app_with(&mut store);
    store.delete(b"notes").unwrap();
    app.open(name("notes"), &mut store);
    assert!(app.open_file().is_none());
    assert_eq!(app.notice().map(|n| n.tone), Some(Tone::Error));
    assert!(app.files().is_empty(), "the listing is read again");
    assert!(has_line(
        &lines(&mut app),
        "[DOC ] error op=open status=not-found\n"
    ));
}

#[test]
fn every_console_line_fits_one_message() {
    let long = "abcdefghijklmnopqrstuvwxyz0";
    let mut store = MemStore::with(&[(long, b"\xFF")]);
    let mut app = app_with(&mut store);
    app.open(name(long), &mut store);
    let mut all = lines(&mut app);
    let mut store = MemStore::with(&[(long, b"x")]);
    let mut app = app_with(&mut store);
    app.open(name(long), &mut store);
    type_into(&mut app, "y");
    app.save(&mut store);
    store.fail_next(
        Op::Rename,
        Error::Failed(clean_slate_native_abi::status::STATUS_ENAMETOOLONG),
    );
    app.begin_rename();
    app.event(&text("1"), &mut store);
    app.commit_rename(&mut store);
    type_into(&mut app, "z");
    app.stop(&mut store);
    all.extend(lines(&mut app));
    all.push(String::from(ready_line(15).as_str()));
    assert!(all.len() >= 6, "{all:?}");
    for line in &all {
        assert!(line.len() <= CONSOLE_LINE_BYTES, "{line:?}");
        assert!(
            line.starts_with("[DOC ] ") && line.ends_with('\n'),
            "{line:?}"
        );
    }
}

// ---- layout and the reference renders -----------------------------------------------------

#[test]
fn the_window_fits_the_reference_output_beside_the_rail() {
    const _: () = assert!(WINDOW_SIZE.width <= 760 && WINDOW_SIZE.height <= 480);
    let last = row_rect(DIRECTORY_MAX_ENTRIES - 1);
    let new = button_rect(Button::New, None).unwrap();
    assert!(
        last.bottom() <= new.y,
        "every file has a row above the buttons"
    );
    let editor = editor_rect();
    assert_eq!(editor.right(), WINDOW_SIZE.width as i32);
    assert!(editor.bottom() <= render::status_rect().y);
    assert!(button_rect(Button::Prompt(0), None).is_none());
}

#[test]
fn points_name_what_is_under_them() {
    let mut store = MemStore::with(&[("a", b""), ("b", b"")]);
    let mut app = app_with(&mut store);
    let row = row_rect(1);
    assert_eq!(
        target_at(
            &app,
            Point {
                x: 20,
                y: row.y + 2
            }
        ),
        Some(Target::File(1))
    );
    assert_eq!(
        target_at(
            &app,
            Point {
                x: 20,
                y: row_rect(2).y + 2
            }
        ),
        None
    );
    let save = button_rect(Button::Save, None).unwrap();
    assert_eq!(
        target_at(
            &app,
            Point {
                x: save.x + 2,
                y: save.y + 2
            }
        ),
        Some(Target::Button(Button::Save))
    );
    // A prompt takes every point but its buttons.
    app.open(name("a"), &mut store);
    app.ask_delete();
    let prompt = app.prompt().copied();
    assert_eq!(
        target_at(
            &app,
            Point {
                x: 20,
                y: row.y + 2
            }
        ),
        None
    );
    let cancel = button_rect(Button::Prompt(1), prompt.as_ref()).unwrap();
    assert!(render::prompt_rect().contains(Point {
        x: cancel.x,
        y: cancel.y
    }));
    assert_eq!(
        target_at(
            &app,
            Point {
                x: cancel.x + 2,
                y: cancel.y + 2
            }
        ),
        Some(Target::Button(Button::Prompt(1)))
    );
}

#[test]
fn sizes_are_short() {
    assert_eq!(render::size_text(0).as_str(), "0B");
    assert_eq!(render::size_text(1023).as_str(), "1023B");
    assert_eq!(render::size_text(1536).as_str(), "1.5K");
    assert_eq!(render::size_text(1 << 20).as_str(), "1.0M");
}

struct Frame {
    bytes: Vec<u8>,
    layout: BufferLayout,
}

impl Frame {
    fn new() -> Self {
        let layout =
            BufferLayout::packed(WINDOW_SIZE.width, WINDOW_SIZE.height, PixelFormat::Xrgb8888)
                .unwrap();
        Self {
            bytes: vec![0; layout.byte_len()],
            layout,
        }
    }

    fn rgb(&self, p: Point) -> Rgba {
        let [b, g, r, _] = pixel_at(&self.bytes, self.layout, p.x as u32, p.y as u32).unwrap();
        Rgba::rgb(r, g, b)
    }
}

fn render_state(state: State) -> Frame {
    let mut frame = Frame::new();
    let layout = frame.layout;
    let mut canvas = Canvas::new(&mut frame.bytes, layout).unwrap();
    reference::render(&mut canvas, state);
    frame
}

#[test]
fn reference_probes_hold_in_every_state() {
    let mut crcs = Vec::new();
    for state in State::ALL {
        let frame = render_state(state);
        for probe in reference::probes(state) {
            assert_eq!(
                frame.rgb(probe.at),
                probe.expected,
                "{}: {} at {:?}",
                state.name(),
                probe.name,
                probe.at
            );
        }
        crcs.push(visible_crc32(&frame.bytes, frame.layout).unwrap());
    }
    crcs.sort_unstable();
    crcs.dedup();
    assert_eq!(
        crcs.len(),
        State::ALL.len(),
        "every state renders differently"
    );
}

#[test]
fn the_reference_render_is_the_session_render() {
    // The session paints what the reference paints for the same app.
    let frame = render_state(State::Open);
    let mut other = Frame::new();
    let layout = other.layout;
    let app = reference::app_for(State::Open);
    render::paint(&mut Canvas::new(&mut other.bytes, layout).unwrap(), &app);
    assert_eq!(frame.bytes, other.bytes);
}

// ---- session ------------------------------------------------------------------------------

struct FakeHost {
    sent: Vec<Request>,
    buffers: [Vec<u8>; 2],
}

impl FakeHost {
    fn new() -> Self {
        let pixels = || vec![0; buffer_layout().expect("layout").byte_len()];
        Self {
            sent: Vec::new(),
            buffers: [pixels(), pixels()],
        }
    }

    fn take(&mut self) -> Vec<Request> {
        core::mem::take(&mut self.sent)
    }
}

impl Host for FakeHost {
    fn send(&mut self, request: &Request, _transfer: Option<BufferSlot>) -> Result<(), HostError> {
        self.sent.push(*request);
        Ok(())
    }

    fn pixels(&mut self, slot: BufferSlot) -> Option<&mut [u8]> {
        self.buffers
            .get_mut(usize::from(slot.0))
            .map(Vec::as_mut_slice)
    }
}

fn object(slot: u32) -> ObjectId {
    ObjectId::decode((1 << 8) | slot).expect("object id")
}

fn surface() -> SurfaceId {
    SurfaceId(object(5))
}

fn window() -> WindowId {
    WindowId(object(6))
}

fn welcome() -> Event {
    Event::Welcome {
        version: ProtocolVersion { major: 1, minor: 0 },
        features: Features(Features::TEXT_INPUT),
        output: OutputInfo {
            id: OutputId::decode(1 << 8).expect("output id"),
            mode: REFERENCE_MODE,
            logical_size: Size {
                width: 1280,
                height: 800,
            },
        },
    }
}

fn configure(serial: u32) -> Event {
    Event::Configure {
        window: window(),
        serial: Serial(serial),
        size: WINDOW_SIZE,
        scale: Scale120::ONE,
        decoration: DecorationMode::Server,
        states: WindowStates::from_bits(WindowStates::ACTIVATED).expect("states"),
        bounds: WINDOW_SIZE,
    }
}

fn key(usage: u16, modifiers: u16) -> Event {
    Event::Key {
        serial: Serial(9),
        time_ns: 0,
        usage: KeyUsage(usage),
        state: KeyState::Pressed,
        modifiers: Modifiers::from_bits(modifiers).unwrap(),
    }
}

fn text(s: &str) -> Event {
    Event::Text {
        serial: Serial(9),
        time_ns: 0,
        text: TextRun::from_utf8(s.as_bytes()).expect("text run"),
    }
}

fn fixed(v: i32) -> Fixed24_8 {
    Fixed24_8(v << 8)
}

fn click(session: &mut Session, host: &mut FakeHost, store: &mut dyn Store, at: Point) {
    for event in [
        Event::PointerEnter {
            serial: Serial(2),
            surface: surface(),
            x: fixed(at.x),
            y: fixed(at.y),
        },
        Event::PointerButton {
            serial: Serial(3),
            time_ns: 0,
            button: PointerButton::Left,
            state: KeyState::Pressed,
        },
        Event::PointerButton {
            serial: Serial(4),
            time_ns: 0,
            button: PointerButton::Left,
            state: KeyState::Released,
        },
    ] {
        assert_eq!(session.handle(&event, host, store), Outcome::Continue);
    }
}

fn running(store: &mut dyn Store) -> (Box<Session>, FakeHost) {
    let mut session = Box::new(Session::new(SMALL));
    session.app_mut().refresh(store);
    let mut host = FakeHost::new();
    assert_eq!(session.start(&mut host), Outcome::Continue);
    for event in [
        welcome(),
        Event::BufferRegistered {
            buffer: ClientBufferId(object(1)),
        },
        Event::BufferRegistered {
            buffer: ClientBufferId(object(2)),
        },
        Event::SurfaceCreated { surface: surface() },
        Event::WindowCreated { window: window() },
        configure(1),
    ] {
        assert_eq!(session.handle(&event, &mut host, store), Outcome::Continue);
    }
    assert!(session.is_running());
    (session, host)
}

fn commits(sent: &[Request]) -> usize {
    sent.iter()
        .filter(|r| matches!(r, Request::Commit { .. }))
        .count()
}

fn release_all(session: &mut Session, host: &mut FakeHost, store: &mut dyn Store) {
    for slot in [1, 2] {
        let released = Event::BufferReleased {
            buffer: ClientBufferId(object(slot)),
        };
        session.handle(&released, host, store);
    }
}

#[test]
fn the_session_maps_a_fixed_size_window_asking_for_text_input() {
    let mut store = MemStore::new();
    let (session, mut host) = running(&mut store);
    let sent = host.take();
    assert!(matches!(
        sent[0],
        Request::Hello { features, .. } if features.contains(Features(Features::TEXT_INPUT))
    ));
    assert_eq!(commits(&sent), 1);
    assert!(sent.iter().any(|r| matches!(
        r,
        Request::SetSizeLimits { min, max, .. } if *min == WINDOW_SIZE && *max == WINDOW_SIZE
    )));
    assert_eq!(session.busy(), [true, false]);
    let corner = pixel_at(&host.buffers[0], buffer_layout().unwrap(), 2, 2).unwrap();
    let surface = crate::app::THEME.palette.surface;
    assert_eq!(corner[..3], [surface.b, surface.g, surface.r]);
}

#[test]
fn clicks_and_keys_open_type_and_save_through_the_session() {
    let mut store = MemStore::with(&[("notes", b"")]);
    let (mut session, mut host) = running(&mut store);
    host.take();
    let row = row_rect(0);
    click(
        &mut session,
        &mut host,
        &mut store,
        Point {
            x: 30,
            y: row.y + 4,
        },
    );
    assert_eq!(
        session.app().open_file().map(|o| o.name),
        Some(name("notes"))
    );
    assert!(commits(&host.take()) >= 1, "the open repaints");
    // Typed text goes to the editor.
    session.handle(&text("hi"), &mut host, &mut store);
    assert_eq!(session.app().editor().text(), "hi");
    assert!(session.app().is_dirty());
    // Ctrl-S saves.
    release_all(&mut session, &mut host, &mut store);
    session.handle(&key(0x16, Modifiers::CTRL), &mut host, &mut store);
    assert_eq!(store.get("notes"), Some(&b"hi"[..]));
    assert!(!session.app().is_dirty());
    assert!(commits(&host.take()) >= 1);
    // A click in the editor places the cursor.
    let editor = editor_rect();
    click(
        &mut session,
        &mut host,
        &mut store,
        Point {
            x: editor.right() - 8,
            y: editor.y + 12,
        },
    );
    assert_eq!(session.app().editor().cursor(), 2);
}

#[test]
fn the_close_control_asks_about_unsaved_changes() {
    let mut store = MemStore::with(&[("notes", b"")]);
    let (mut session, mut host) = running(&mut store);
    session.app_mut().open(name("notes"), &mut store);
    session.handle(&text("x"), &mut host, &mut store);
    let close = Event::CloseRequested { window: window() };
    assert_eq!(
        session.handle(&close, &mut host, &mut store),
        Outcome::Continue
    );
    assert!(session.app().prompt().is_some());
    host.take();
    // Escape cancels; Enter on the prompt saves and closes.
    session.handle(&key(0x29, 0), &mut host, &mut store);
    assert!(session.app().prompt().is_none());
    session.handle(&close, &mut host, &mut store);
    assert_eq!(
        session.handle(&key(0x28, 0), &mut host, &mut store),
        Outcome::Exit(ExitReason::Closed)
    );
    assert_eq!(store.get("notes"), Some(&b"x"[..]));
    let sent = host.take();
    assert!(sent
        .iter()
        .any(|r| matches!(r, Request::DestroyWindow { .. })));
    // A clean window closes at once.
    let mut store = MemStore::new();
    let (mut session, mut host) = running(&mut store);
    assert_eq!(
        session.handle(&close, &mut host, &mut store),
        Outcome::Exit(ExitReason::Closed)
    );
}

#[test]
fn focus_gained_reads_the_folder_again() {
    let mut store = MemStore::with(&[("notes", b"")]);
    let (mut session, mut host) = running(&mut store);
    assert_eq!(session.app().files().len(), 1);
    let unfocused = Event::Configure {
        window: window(),
        serial: Serial(2),
        size: WINDOW_SIZE,
        scale: Scale120::ONE,
        decoration: DecorationMode::Server,
        states: WindowStates::from_bits(0).unwrap(),
        bounds: WINDOW_SIZE,
    };
    session.handle(&unfocused, &mut host, &mut store);
    assert!(!session.app().focused());
    store.create(b"from-the-shell").unwrap();
    session.handle(&configure(3), &mut host, &mut store);
    assert!(session.app().focused());
    assert_eq!(session.app().files().len(), 2);
}

#[test]
fn hovering_a_button_repaints_and_with_both_buffers_busy_the_commit_waits() {
    let mut store = MemStore::new();
    let (mut session, mut host) = running(&mut store);
    host.take();
    let new = button_rect(Button::New, None).unwrap();
    let motion = |x: i32, y: i32| Event::PointerMotion {
        time_ns: 0,
        x: fixed(x),
        y: fixed(y),
    };
    let enter = Event::PointerEnter {
        serial: Serial(2),
        surface: surface(),
        x: fixed(1),
        y: fixed(1),
    };
    session.handle(&enter, &mut host, &mut store);
    assert_eq!(
        commits(&host.take()),
        0,
        "nothing under the pointer changed"
    );
    session.handle(&motion(new.x + 4, new.y + 4), &mut host, &mut store);
    assert_eq!(session.app().hover(), Some(Target::Button(Button::New)));
    assert_eq!(commits(&host.take()), 1);
    assert_eq!(session.busy(), [true, true]);
    session.handle(&motion(1, 1), &mut host, &mut store);
    assert_eq!(commits(&host.take()), 0);
    assert_eq!(session.stats().deferred, 1);
    release_all(&mut session, &mut host, &mut store);
    assert_eq!(commits(&host.take()), 1, "the deferred change commits");
}

// ---- the last open document (#464) --------------------------------------------------------

mod last_open {
    use super::*;
    use crate::state::{LastOpen, LAST_OPEN};

    fn docs() -> MemStore {
        MemStore::with(&[("a.txt", b"alpha\n"), ("b.txt", b"beta\n")])
    }

    fn launch(state: MemStore, docs: &mut MemStore) -> (App, LastOpen<MemStore>, String) {
        let mut app = App::new(SMALL);
        app.refresh(docs);
        let mut last = LastOpen::new(Some(state));
        let line = String::from(last.restore(&mut app, docs).as_str());
        app.take_lines();
        (app, last, line)
    }

    fn state_of(last: LastOpen<MemStore>) -> Option<Vec<u8>> {
        last.into_store()
            .and_then(|store| store.get("last-open").map(<[u8]>::to_vec))
    }

    #[test]
    fn the_document_open_at_the_end_is_opened_at_the_next_launch() {
        let mut docs = docs();
        let (mut app, mut last, line) = launch(MemStore::new(), &mut docs);
        assert_eq!(line, "[DOC ] state last=- source=none\n");
        assert_eq!(open_name(&app), None);
        // Nothing open: nothing to record.
        last.note(&app);
        app.open(name("b.txt"), &mut docs);
        last.note(&app);
        last.note(&app);
        app.open(name("a.txt"), &mut docs);
        last.note(&app);
        let state = state_of(last).unwrap();
        assert_eq!(state, b"a.txt");

        let mut stored = MemStore::new();
        stored.write(LAST_OPEN, &state).unwrap();
        let (app, mut last, line) = launch(stored, &mut docs);
        assert_eq!(line, "[DOC ] state last=a.txt source=restored\n");
        assert_eq!(open_name(&app).as_deref(), Some("a.txt"));
        assert_eq!(app.editor().bytes(), b"alpha\n");
        // Restoring is not a change: no write.
        last.note(&app);
        assert_eq!(last.into_store().unwrap().writes, 1);
    }

    #[test]
    fn a_name_the_folder_no_longer_has_is_ignored() {
        let mut docs = docs();
        let mut stored = MemStore::new();
        stored.write(LAST_OPEN, b"gone.txt").unwrap();
        let (app, last, line) = launch(stored, &mut docs);
        assert_eq!(line, "[DOC ] state last=gone.txt source=none\n");
        assert_eq!(open_name(&app), None);
        assert!(app.notice().is_none());
        assert_eq!(state_of(last).unwrap(), b"gone.txt");
    }

    #[test]
    fn bytes_that_are_not_a_name_are_cleared() {
        let long = [b'x'; 28];
        for bad in [&b"a/b"[..], b"..", b"a\0b", &long[..], &[b'y'; 200][..]] {
            let mut docs = docs();
            let mut stored = MemStore::new();
            stored.write(LAST_OPEN, bad).unwrap();
            let (app, last, line) = launch(stored, &mut docs);
            assert_eq!(line, "[DOC ] state last=- source=none\n", "{bad:?}");
            assert_eq!(open_name(&app), None);
            assert_eq!(state_of(last).unwrap(), b"", "{bad:?}");
        }
        // An empty file is no last document, left as it is.
        let mut docs = docs();
        let mut stored = MemStore::new();
        stored.write(LAST_OPEN, b"").unwrap();
        let (_, last, line) = launch(stored, &mut docs);
        assert_eq!(line, "[DOC ] state last=- source=none\n");
        assert_eq!(last.into_store().unwrap().writes, 1);
    }

    #[test]
    fn a_storage_failure_turns_the_feature_off_quietly() {
        let mut docs = docs();
        let mut failing = MemStore::new();
        failing.fail_next(Op::Read, Error::Failed(STATUS_EIO));
        let (mut app, mut last, line) = launch(failing, &mut docs);
        assert_eq!(line, "[DOC ] state last=- source=off\n");
        assert!(!last.is_on());
        app.open(name("a.txt"), &mut docs);
        last.note(&app);
        assert!(app.take_lines().iter().all(|l| !l.contains("error")));
        assert!(app.notice().is_none());

        // A failed write turns it off too, and nothing is retried.
        let mut full = MemStore::new();
        full.fail_next(Op::Write, Error::Failed(STATUS_ENOSPC));
        let (mut app, mut last, _) = launch(full, &mut docs);
        app.open(name("b.txt"), &mut docs);
        last.note(&app);
        assert!(!last.is_on());
        app.open(name("a.txt"), &mut docs);
        last.note(&app);
        assert!(last.into_store().is_none());

        // Without the grant there is no store at all.
        let mut app = App::new(SMALL);
        app.refresh(&mut docs);
        let mut off: LastOpen<MemStore> = LastOpen::new(None);
        assert_eq!(
            off.restore(&mut app, &mut docs).as_str(),
            "[DOC ] state last=- source=off\n"
        );
    }

    #[test]
    fn the_state_line_fits_one_console_message() {
        let longest = "n".repeat(clean_slate_native_abi::directory::DIRECTORY_NAME_MAX);
        let mut docs = MemStore::with(&[(longest.as_str(), b"x")]);
        let mut stored = MemStore::new();
        stored.write(LAST_OPEN, longest.as_bytes()).unwrap();
        let (_, _, line) = launch(stored, &mut docs);
        assert!(line.ends_with(" source=restored\n"), "{line}");
        assert!(line.len() <= CONSOLE_LINE_BYTES, "{}", line.len());
    }

    /// Over the runtime's object store: the state directory from the launch page, created on
    /// the first launch, and read back by the next.
    #[test]
    fn the_state_directory_from_the_launch_page_keeps_it_across_launches() {
        use clean_slate_native_abi::desktop::{
            DesktopLaunchPage, NO_APP_STATE, NO_CONSOLE, NO_HOME,
        };
        use clean_slate_native_abi::directory::app_state_directory_id;
        let state_id = app_state_directory_id(0x5305);
        let page = DesktopLaunchPage {
            self_pid: 9,
            graphics_resource_id: 0x5300,
            console_handle: NO_CONSOLE,
            flags: 0,
            tier: 0,
            home_handle: NO_HOME,
            home_directory_id: NO_HOME,
            state_handle: 0x4A,
            state_directory_id: state_id,
            apps_handle: u64::MAX,
            apps_directory_id: u64::MAX,
            hand_over_handle: u64::MAX,
            hand_over_object: u64::MAX,
            hand_over_flags: 0,
            hand_over_name_len: 0,
            hand_over_name: [0; 32],
        };
        let dir = clean_slate_runtime::storage::app_state(&page).unwrap();
        let mut sys = FakeKernel::new();
        sys.grant_directory(0x4A, state_id);
        let mut store = DocStore::new(sys, dir);
        assert_eq!(store.ensure(), Ok(true));
        let mut docs = docs();
        let mut app = App::new(SMALL);
        app.refresh(&mut docs);
        let mut last = LastOpen::new(Some(store));
        last.restore(&mut app, &mut docs);
        app.open(name("b.txt"), &mut docs);
        last.note(&app);
        let mut store = last.into_store().unwrap();
        assert_eq!(store.ensure(), Ok(false));

        let mut app = App::new(SMALL);
        app.refresh(&mut docs);
        let mut last = LastOpen::new(Some(store));
        assert_eq!(
            last.restore(&mut app, &mut docs).as_str(),
            "[DOC ] state last=b.txt source=restored\n"
        );
        assert_eq!(open_name(&app).as_deref(), Some("b.txt"));
        // Without a grant the launch page gives no state directory.
        let none = DesktopLaunchPage {
            state_handle: NO_APP_STATE,
            state_directory_id: NO_APP_STATE,
            ..page
        };
        assert_eq!(clean_slate_runtime::storage::app_state(&none), None);
    }
}

mod clipboard;

mod held_key;

mod picker;
