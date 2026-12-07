//! #460: "Open other" and "Save copy" through the system's file picker (#458), as the session
//! asks for a pick and the compositor answers it.

use super::*;
use clean_slate_graphics::protocol::picker::{PickMode, PickOutcome, PickedFile};
use clean_slate_graphics::protocol::OP_PICKER_OPEN;
use clean_slate_ui::text as ui_text;
use clean_slate_ui::widgets::BUTTON_HEIGHT;

use clean_slate_native_abi::directory::DIRECTORY_NAME_MAX;

use crate::app::Awaiting;
use crate::render::{OPEN_OTHER_LABEL, SAVE_COPY_LABEL};

const CTRL: u16 = Modifiers::CTRL;
const SHIFT: u16 = Modifiers::SHIFT;
const USAGE_N: u16 = 0x11;
const USAGE_O: u16 = 0x12;
const USAGE_S: u16 = 0x16;
const USAGE_ENTER: u16 = 0x28;
const USAGE_ESCAPE: u16 = 0x29;

const LETTER: &[u8] = b"Dear Sam,\n";

/// A running session whose compositor offered the picker, over `store`, the requests so far
/// taken.
fn picking(store: &mut MemStore) -> (Box<Session>, FakeHost) {
    let mut session = Box::new(Session::new(SMALL));
    session.app_mut().refresh(store);
    let mut host = FakeHost::new();
    assert_eq!(session.start(&mut host), Outcome::Continue);
    let welcome = match welcome() {
        Event::Welcome {
            version, output, ..
        } => Event::Welcome {
            version,
            features: Features(Features::TEXT_INPUT | Features::FILE_PICKER),
            output,
        },
        _ => unreachable!(),
    };
    for event in [
        welcome,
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
    session.app_mut().take_lines();
    host.take();
    (session, host)
}

/// The `PickerOpen` requests in `sent`.
fn asked(sent: &[Request]) -> Vec<PickMode> {
    serials(sent).into_iter().map(|(mode, _)| mode).collect()
}

/// #572: the `PickerOpen` requests in `sent`, with their serials.
fn serials(sent: &[Request]) -> Vec<(PickMode, Serial)> {
    sent.iter()
        .filter_map(|r| match *r {
            Request::PickerOpen { serial, mode } => Some((mode, serial)),
            _ => None,
        })
        .collect()
}

/// The answer `outcome` to the pick `session` waits on; with none waited on, a serial it
/// never named.
fn result(session: &Session, outcome: PickOutcome) -> Event {
    let serial = session.app().pick_waiting().unwrap_or(Serial(u32::MAX));
    Event::PickerResult { serial, outcome }
}

fn picked(session: &Session, file: PickedFile) -> Event {
    result(session, PickOutcome::Picked(file))
}

/// The answer `outcome` quoting `serial`.
fn answer(serial: Serial, outcome: PickOutcome) -> Event {
    Event::PickerResult { serial, outcome }
}

fn notice(session: &Session) -> String {
    session
        .app()
        .notice()
        .map(|n| n.text.clone())
        .unwrap_or_default()
}

/// Ctrl+O, then the person picks `letter` holding `bytes`.
fn open_letter(session: &mut Session, host: &mut FakeHost, store: &mut MemStore, bytes: &[u8]) {
    host.take();
    session.handle(&key(USAGE_O, CTRL), host, store);
    assert_eq!(asked(&host.take()), [PickMode::Open]);
    let letter = store.pick("letter", bytes, false);
    session.handle(&picked(session, letter), host, store);
}

#[test]
fn the_session_asks_for_the_picker_and_sends_open_and_save() {
    let mut store = MemStore::with(&[("notes", b"n\n")]);
    let mut session = Box::new(Session::new(SMALL));
    let mut host = FakeHost::new();
    session.start(&mut host);
    assert!(matches!(
        host.take()[0],
        Request::Hello { features, .. } if features.contains(Features(Features::FILE_PICKER))
    ));
    let (mut session, mut host) = picking(&mut store);
    // The title bar's buttons ask too.
    let open_other = button_rect(Button::OpenOther, None).unwrap();
    click(
        &mut session,
        &mut host,
        &mut store,
        Point {
            x: open_other.x + 4,
            y: open_other.y + 4,
        },
    );
    assert_eq!(asked(&host.take()), [PickMode::Open]);
    assert_eq!(session.app().awaiting(), Some(Awaiting::Open));
    session.handle(
        &result(&session, PickOutcome::Cancelled),
        &mut host,
        &mut store,
    );
    // Save copy needs an open file.
    session.handle(&key(USAGE_S, CTRL | SHIFT), &mut host, &mut store);
    assert!(asked(&host.take()).is_empty());
    session.app_mut().open(name("notes"), &mut store);
    session.handle(&key(USAGE_S, CTRL | SHIFT), &mut host, &mut store);
    assert_eq!(asked(&host.take()), [PickMode::Save]);
    assert_eq!(
        session.app().awaiting(),
        Some(Awaiting::Copy { then: None })
    );
}

#[test]
fn open_other_shows_the_picked_file_which_is_never_saved_in_place() {
    let mut store = MemStore::with(&[("notes", b"n\n"), ("todo", b"t\n")]);
    let (mut session, mut host) = picking(&mut store);
    open_letter(&mut session, &mut host, &mut store, LETTER);
    let app = session.app();
    let open = app.open_file().copied().expect("open");
    assert!(open.elsewhere);
    assert_eq!(open.name, name("letter"));
    assert_eq!(open.read_only, None);
    assert_eq!(app.editor().text(), "Dear Sam,\n");
    assert!(!app.enabled(Button::Save));
    assert!(!app.enabled(Button::Rename) && !app.enabled(Button::Delete));
    assert!(app.enabled(Button::SaveCopy));
    assert_eq!(app.files().len(), 2, "Documents is listed as it was");
    // Edits are allowed; Ctrl+S says how to keep them and writes nothing.
    session.handle(&text("!"), &mut host, &mut store);
    assert!(session.app().is_dirty());
    let writes = store.writes;
    session.handle(&key(USAGE_S, CTRL), &mut host, &mut store);
    assert_eq!(store.writes, writes);
    assert!(
        notice(&session).contains("Save copy"),
        "{}",
        notice(&session)
    );
    assert_eq!(store.names(), [&b"notes"[..], b"todo"]);
    session.app_mut().begin_rename();
    assert!(session.app().rename_text().is_none());
    session.app_mut().ask_delete();
    assert!(session.app().prompt().is_none());
    // The console line names no file.
    let lines = session.app_mut().take_lines();
    assert!(lines.iter().all(|l| !l.contains("letter")), "{lines:?}");
}

#[test]
fn a_file_from_elsewhere_named_like_a_document_does_not_stand_for_it() {
    let mut store = MemStore::with(&[("notes", b"mine\n")]);
    let (mut session, mut host) = picking(&mut store);
    session.handle(&key(USAGE_O, CTRL), &mut host, &mut store);
    let other = store.pick("notes", b"other\n", false);
    session.handle(&picked(&session, other), &mut host, &mut store);
    assert_eq!(session.app().editor().text(), "other\n");
    // Opening Documents' notes is not "already open".
    session.app_mut().open(name("notes"), &mut store);
    let open = session.app().open_file().copied().unwrap();
    assert!(!open.elsewhere);
    assert_eq!(session.app().editor().text(), "mine\n");
}

#[test]
fn save_copy_writes_the_buffer_and_a_documents_file_stays_unsaved() {
    let mut store = MemStore::with(&[("notes", b"n\n")]);
    let (mut session, mut host) = picking(&mut store);
    session.app_mut().open(name("notes"), &mut store);
    session.handle(&text("x"), &mut host, &mut store);
    session.handle(&key(USAGE_S, CTRL | SHIFT), &mut host, &mut store);
    let copy = store.pick("copy.txt", b"", true);
    session.handle(&picked(&session, copy), &mut host, &mut store);
    assert_eq!(store.picked_bytes(&copy), Some(&b"xn\n"[..]));
    assert_eq!(
        store.get("notes"),
        Some(&b"n\n"[..]),
        "Documents is untouched"
    );
    assert!(
        session.app().is_dirty(),
        "notes still differs from Documents"
    );
    assert_eq!(
        session.app().open_file().map(|o| (o.name, o.elsewhere)),
        Some((name("notes"), false)),
        "the open file stays open"
    );
    assert!(notice(&session).contains("copy.txt"));
    assert!(has_line(
        &session.app_mut().take_lines(),
        "[DOC ] saved-copy bytes=3\n"
    ));
    // Ctrl+S still saves to Documents.
    session.handle(&key(USAGE_S, CTRL), &mut host, &mut store);
    assert_eq!(store.get("notes"), Some(&b"xn\n"[..]));
}

#[test]
fn a_copy_of_a_file_from_elsewhere_is_where_its_changes_are_kept() {
    let mut store = MemStore::new();
    let (mut session, mut host) = picking(&mut store);
    open_letter(&mut session, &mut host, &mut store, LETTER);
    session.handle(&text("Hi "), &mut host, &mut store);
    let save_copy = button_rect(Button::SaveCopy, None).unwrap();
    click(
        &mut session,
        &mut host,
        &mut store,
        Point {
            x: save_copy.x + 4,
            y: save_copy.y + 4,
        },
    );
    assert_eq!(asked(&host.take()), [PickMode::Save]);
    let copy = store.pick("letter 2", b"", true);
    session.handle(&picked(&session, copy), &mut host, &mut store);
    assert_eq!(store.picked_bytes(&copy), Some(&b"Hi Dear Sam,\n"[..]));
    assert!(!session.app().is_dirty());
    // The window closes without asking.
    assert_eq!(
        session.handle(
            &Event::CloseRequested { window: window() },
            &mut host,
            &mut store
        ),
        Outcome::Exit(ExitReason::Closed)
    );
}

#[test]
fn busy_unavailable_cancelled_and_failed_change_nothing_and_say_so() {
    let mut store = MemStore::with(&[("notes", b"n\n")]);
    let (mut session, mut host) = picking(&mut store);
    session.app_mut().open(name("notes"), &mut store);
    for (outcome, word, says) in [
        (PickOutcome::Cancelled, "cancelled", "Nothing picked"),
        (PickOutcome::Busy, "busy", "Another file picker is open"),
        (PickOutcome::Unavailable, "unavailable", "not available"),
        (
            PickOutcome::Failed,
            "failed",
            "could not hand the file over",
        ),
    ] {
        for chord in [key(USAGE_O, CTRL), key(USAGE_S, CTRL | SHIFT)] {
            session.handle(&chord, &mut host, &mut store);
            assert_eq!(asked(&host.take()).len(), 1);
            session.handle(&result(&session, outcome), &mut host, &mut store);
            assert_eq!(session.app().awaiting(), None);
            assert!(notice(&session).contains(says), "{}", notice(&session));
            let lines = session.app_mut().take_lines();
            assert!(
                has_line(&lines, &format!("[DOC ] pick outcome={word}\n")),
                "{lines:?}"
            );
            assert_eq!(session.app().editor().text(), "n\n");
            assert_eq!(
                session.app().open_file().map(|o| o.name),
                Some(name("notes"))
            );
        }
    }
    // An answer no pick asked for is ignored.
    let stray = store.pick("x", b"stray", false);
    session.handle(&picked(&session, stray), &mut host, &mut store);
    assert_eq!(session.app().editor().text(), "n\n");
    // The compositor refusing PickerOpen itself is the picker being unavailable.
    session.handle(&key(USAGE_O, CTRL), &mut host, &mut store);
    let refused = Event::Error {
        object: 0,
        request_opcode: OP_PICKER_OPEN,
        code: clean_slate_graphics::protocol::ProtocolError::UnsupportedFeature,
    };
    session.handle(&refused, &mut host, &mut store);
    assert_eq!(session.app().awaiting(), None);
    assert!(notice(&session).contains("not available"));
}

#[test]
fn without_the_picker_feature_nothing_is_asked() {
    let mut store = MemStore::with(&[("notes", b"n\n")]);
    // `running` answers Hello with TEXT_INPUT only.
    let (mut session, mut host) = running(&mut store);
    host.take();
    session.handle(&key(USAGE_O, CTRL), &mut host, &mut store);
    assert!(asked(&host.take()).is_empty());
    assert_eq!(session.app().awaiting(), None);
    assert!(notice(&session).contains("not available"));
}

#[test]
fn a_picked_file_past_the_limits_opens_read_only_and_is_not_copied() {
    let mut store = MemStore::new();
    let (mut session, mut host) = picking(&mut store);
    let big = vec![b'a'; SMALL.text_bytes as usize + 10];
    open_letter(&mut session, &mut host, &mut store, &big);
    let open = session.app().open_file().copied().unwrap();
    assert_eq!(open.read_only, Some(ReadOnly::TooLarge));
    assert!(open.elsewhere);
    assert_eq!(session.app().editor().len(), SMALL.text_bytes as usize);
    let lines = session.app_mut().take_lines();
    assert!(
        has_line(&lines, "[DOC ] open-other bytes=4096\n"),
        "{lines:?}"
    );
    assert!(has_line(&lines, "[DOC ] read-only other why=too-large\n"));
    // A copy of the start would not be the file.
    assert!(!session.app().enabled(Button::SaveCopy));
    session.handle(&key(USAGE_S, CTRL | SHIFT), &mut host, &mut store);
    assert!(asked(&host.take()).is_empty());
    assert!(notice(&session).contains("Not copied"));
    // Text that is not UTF-8 opens read-only too.
    open_letter(&mut session, &mut host, &mut store, b"ok\xFF");
    assert_eq!(
        session.app().open_file().and_then(|o| o.read_only),
        Some(ReadOnly::NotUtf8)
    );
}

#[test]
fn exactly_the_limit_opens_editable() {
    let mut store = MemStore::new();
    let (mut session, mut host) = picking(&mut store);
    let full = vec![b'a'; SMALL.text_bytes as usize];
    open_letter(&mut session, &mut host, &mut store, &full);
    assert_eq!(session.app().open_file().and_then(|o| o.read_only), None);
}

#[test]
fn a_revoked_pick_is_an_error_and_the_text_is_kept() {
    let mut store = MemStore::with(&[("notes", b"n\n")]);
    let (mut session, mut host) = picking(&mut store);
    session.app_mut().open(name("notes"), &mut store);
    // Open: the picker restarted before the app read the file.
    session.handle(&key(USAGE_O, CTRL), &mut host, &mut store);
    let letter = store.pick("letter", LETTER, false);
    store.revoke_picks();
    session.handle(&picked(&session, letter), &mut host, &mut store);
    assert_eq!(session.app().editor().text(), "n\n");
    assert!(
        notice(&session).contains("can no longer be reached"),
        "{}",
        notice(&session)
    );
    assert!(has_line(
        &session.app_mut().take_lines(),
        "[DOC ] error op=open-other status=access-denied\n"
    ));
    // Save copy: the same, and the buffer stays dirty.
    session.handle(&text("x"), &mut host, &mut store);
    session.handle(&key(USAGE_S, CTRL | SHIFT), &mut host, &mut store);
    let copy = store.pick("copy", b"", true);
    store.revoke_picks();
    session.handle(&picked(&session, copy), &mut host, &mut store);
    assert_eq!(store.picked_bytes(&copy), Some(&b""[..]));
    assert!(session.app().is_dirty());
    assert_eq!(session.app().editor().text(), "xn\n");
    assert!(notice(&session).starts_with("Not copied, your text is kept"));
    // A new pick works again.
    session.handle(&key(USAGE_S, CTRL | SHIFT), &mut host, &mut store);
    let again = store.pick("copy 2", b"", true);
    session.handle(&picked(&session, again), &mut host, &mut store);
    assert_eq!(store.picked_bytes(&again), Some(&b"xn\n"[..]));
}

#[test]
fn a_dirty_file_asks_once_the_file_is_picked() {
    let mut store = MemStore::with(&[("notes", b"n\n")]);
    let (mut session, mut host) = picking(&mut store);
    session.app_mut().open(name("notes"), &mut store);
    session.handle(&text("x"), &mut host, &mut store);
    // Cancelling the picker asks nothing.
    session.handle(&key(USAGE_O, CTRL), &mut host, &mut store);
    session.handle(
        &result(&session, PickOutcome::Cancelled),
        &mut host,
        &mut store,
    );
    assert!(session.app().prompt().is_none());
    // A picked file waits behind the prompt; Cancel drops it.
    open_letter(&mut session, &mut host, &mut store, LETTER);
    assert_eq!(
        session.app().prompt(),
        Some(&Prompt::Unsaved {
            name: name("notes"),
            then: After::OpenPicked
        })
    );
    assert!(session.app().has_pending());
    session.handle(&key(USAGE_ESCAPE, 0), &mut host, &mut store);
    assert!(!session.app().has_pending());
    assert_eq!(session.app().editor().text(), "xn\n");
    // Discard shows it.
    open_letter(&mut session, &mut host, &mut store, LETTER);
    session.app_mut().answer(1, &mut store);
    assert_eq!(session.app().editor().text(), "Dear Sam,\n");
    assert_eq!(store.get("notes"), Some(&b"n\n"[..]));
    // Save saves to Documents first.
    session.app_mut().open(name("notes"), &mut store);
    session.handle(&text("y"), &mut host, &mut store);
    open_letter(&mut session, &mut host, &mut store, LETTER);
    session.handle(&key(USAGE_ENTER, 0), &mut host, &mut store);
    assert_eq!(store.get("notes"), Some(&b"yn\n"[..]));
    assert!(session.app().open_file().unwrap().elsewhere);
    assert!(!session.app().has_pending());
}

#[test]
fn a_dirty_file_from_elsewhere_offers_save_copy() {
    let mut store = MemStore::with(&[("todo", b"t\n")]);
    let (mut session, mut host) = picking(&mut store);
    open_letter(&mut session, &mut host, &mut store, LETTER);
    session.handle(&text("x"), &mut host, &mut store);
    session.app_mut().open(name("todo"), &mut store);
    let prompt = session.app().prompt().copied().unwrap();
    assert_eq!(
        prompt,
        Prompt::UnsavedElsewhere {
            name: name("letter"),
            then: After::Open(name("todo"))
        }
    );
    assert_eq!(prompt.buttons(), ["Save copy", "Discard", "Cancel"]);
    // Save copy asks for a file; a cancelled pick leaves the file open and changed.
    session.handle(&key(USAGE_ENTER, 0), &mut host, &mut store);
    assert_eq!(asked(&host.take()), [PickMode::Save]);
    session.handle(
        &result(&session, PickOutcome::Cancelled),
        &mut host,
        &mut store,
    );
    assert!(session.app().open_file().unwrap().elsewhere);
    assert!(session.app().is_dirty());
    // Picked: the copy is written, then todo opens.
    session.app_mut().open(name("todo"), &mut store);
    session.handle(&key(USAGE_ENTER, 0), &mut host, &mut store);
    let copy = store.pick("letter copy", b"", true);
    session.handle(&picked(&session, copy), &mut host, &mut store);
    assert_eq!(store.picked_bytes(&copy), Some(&b"xDear Sam,\n"[..]));
    assert_eq!(
        session.app().open_file().map(|o| o.name),
        Some(name("todo"))
    );
    // A picked file opening over a changed file from elsewhere goes through the same copy.
    open_letter(&mut session, &mut host, &mut store, LETTER);
    session.handle(&text("z"), &mut host, &mut store);
    open_letter(&mut session, &mut host, &mut store, b"second\n");
    assert!(matches!(
        session.app().prompt(),
        Some(Prompt::UnsavedElsewhere {
            then: After::OpenPicked,
            ..
        })
    ));
    session.handle(&key(USAGE_ENTER, 0), &mut host, &mut store);
    assert!(session.app().has_pending(), "kept while the copy is picked");
    let copy = store.pick("z copy", b"", true);
    session.handle(&picked(&session, copy), &mut host, &mut store);
    assert_eq!(store.picked_bytes(&copy), Some(&b"zDear Sam,\n"[..]));
    assert_eq!(session.app().editor().text(), "second\n");
}

#[test]
fn closing_a_dirty_file_from_elsewhere_copies_then_closes() {
    let mut store = MemStore::new();
    let (mut session, mut host) = picking(&mut store);
    open_letter(&mut session, &mut host, &mut store, LETTER);
    session.handle(&text("x"), &mut host, &mut store);
    let close = Event::CloseRequested { window: window() };
    assert_eq!(
        session.handle(&close, &mut host, &mut store),
        Outcome::Continue
    );
    session.handle(&key(USAGE_ENTER, 0), &mut host, &mut store);
    assert_eq!(asked(&host.take()), [PickMode::Save]);
    let copy = store.pick("kept", b"", true);
    assert_eq!(
        session.handle(&picked(&session, copy), &mut host, &mut store),
        Outcome::Exit(ExitReason::Closed)
    );
    assert_eq!(store.picked_bytes(&copy), Some(&b"xDear Sam,\n"[..]));
}

#[test]
fn while_the_picker_is_open_the_app_takes_no_command() {
    let mut store = MemStore::with(&[("notes", b"n\n"), ("todo", b"t\n")]);
    let (mut session, mut host) = picking(&mut store);
    session.app_mut().open(name("notes"), &mut store);
    session.handle(&key(USAGE_S, CTRL | SHIFT), &mut host, &mut store);
    host.take();
    // Typing, a second ask, a click on another file and a paste are all refused.
    session.handle(&text("x"), &mut host, &mut store);
    session.handle(&key(USAGE_O, CTRL), &mut host, &mut store);
    click(
        &mut session,
        &mut host,
        &mut store,
        Point {
            x: 30,
            y: row_rect(1).y + 4,
        },
    );
    session.app_mut().paste("pasted");
    // New (Ctrl+N), Delete and Rename are refused too.
    session.handle(&key(USAGE_N, CTRL), &mut host, &mut store);
    for button in [Button::Delete, Button::Rename, Button::New] {
        let r = button_rect(button, None).unwrap();
        click(
            &mut session,
            &mut host,
            &mut store,
            Point {
                x: r.x + 4,
                y: r.y + 4,
            },
        );
    }
    assert!(session.app().prompt().is_none(), "no Delete question");
    assert!(session.app().rename_text().is_none(), "no name field");
    assert_eq!(store.names(), [&b"notes"[..], b"todo"], "nothing made");
    assert!(asked(&host.take()).is_empty(), "one pick at a time");
    assert_eq!(session.app().editor().text(), "n\n");
    assert_eq!(
        session.app().open_file().map(|o| o.name),
        Some(name("notes"))
    );
    assert!(notice(&session).contains("Waiting for the file picker"));
    assert!(!session.app().enabled(Button::OpenOther));
    // The answer writes the text as it was when asked.
    let copy = store.pick("c", b"", true);
    session.handle(&picked(&session, copy), &mut host, &mut store);
    assert_eq!(store.picked_bytes(&copy), Some(&b"n\n"[..]));
    session.handle(&text("x"), &mut host, &mut store);
    assert_eq!(session.app().editor().text(), "xn\n");
}

#[test]
fn a_pick_answered_after_the_close_question_does_not_replace_it() {
    let mut store = MemStore::with(&[("notes", b"n\n")]);
    let (mut session, mut host) = picking(&mut store);
    session.app_mut().open(name("notes"), &mut store);
    session.handle(&text("x"), &mut host, &mut store);
    session.handle(&key(USAGE_O, CTRL), &mut host, &mut store);
    session.handle(
        &Event::CloseRequested { window: window() },
        &mut host,
        &mut store,
    );
    let letter = store.pick("letter", LETTER, false);
    session.handle(&picked(&session, letter), &mut host, &mut store);
    assert!(matches!(
        session.app().prompt(),
        Some(Prompt::Unsaved {
            then: After::Close,
            ..
        })
    ));
    assert_eq!(session.app().editor().text(), "xn\n");
    assert!(notice(&session).contains("Not opened"));
}

#[test]
fn a_stop_keeps_a_changed_file_from_elsewhere_in_documents_without_overwriting() {
    // Documents' own letter has a draft recovered already, and an earlier stop kept one
    // from elsewhere: neither is overwritten, and the line names no file.
    let mut store = MemStore::with(&[
        ("letter", b"mine\n"),
        ("letter.unsaved", b"my draft\n"),
        ("letter.other.unsaved", b"earlier\n"),
    ]);
    let (mut session, mut host) = picking(&mut store);
    open_letter(&mut session, &mut host, &mut store, LETTER);
    session.handle(&text("x"), &mut host, &mut store);
    session.app_mut().take_lines();
    assert_eq!(session.app_mut().stop(&mut store), 1);
    assert_eq!(store.get("letter.unsaved"), Some(&b"my draft\n"[..]));
    assert_eq!(store.get("letter.other.unsaved"), Some(&b"earlier\n"[..]));
    assert_eq!(
        store.get("letter.other2.unsaved"),
        Some(&b"xDear Sam,\n"[..])
    );
    let lines = session.app_mut().take_lines();
    assert_eq!(
        lines,
        ["[DOC ] saved-other bytes=11\n", "[DOC ] stop saved=1\n"]
    );
    assert!(lines.iter().all(|l| !l.contains("letter")), "{lines:?}");
}

#[test]
fn a_stop_past_the_listed_files_saves_when_the_store_has_room() {
    // Documents lists 15 files; the folder takes more, so the text is kept.
    let names: Vec<String> = (0..DIRECTORY_MAX_ENTRIES)
        .map(|n| format!("f{n}"))
        .collect();
    let files: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), &b"keep"[..])).collect();
    let mut store = MemStore::with(&files);
    store.set_capacity(DIRECTORY_MAX_ENTRIES + 1);
    let (mut session, mut host) = picking(&mut store);
    open_letter(&mut session, &mut host, &mut store, LETTER);
    session.handle(&text("x"), &mut host, &mut store);
    session.app_mut().take_lines();
    assert_eq!(session.app_mut().stop(&mut store), 1);
    assert_eq!(
        store.get("letter.other.unsaved"),
        Some(&b"xDear Sam,\n"[..])
    );
    // A store that refuses the file for space: the text is lost, nothing is overwritten.
    let mut store = MemStore::with(&files);
    let (mut session, mut host) = picking(&mut store);
    open_letter(&mut session, &mut host, &mut store, LETTER);
    session.handle(&text("x"), &mut host, &mut store);
    session.app_mut().take_lines();
    assert_eq!(session.app_mut().stop(&mut store), 0);
    assert_eq!(store.names().len(), DIRECTORY_MAX_ENTRIES);
    for n in &names {
        assert_eq!(store.get(n), Some(&b"keep"[..]));
    }
    assert_eq!(
        session.app_mut().take_lines(),
        [
            "[DOC ] error op=recover-other status=out-of-space\n",
            "[DOC ] stop saved=0\n"
        ]
    );
}

#[test]
fn a_recovery_file_whose_write_fails_is_removed_so_the_next_stop_reuses_its_name() {
    let mut store = MemStore::new();
    let (mut session, mut host) = picking(&mut store);
    open_letter(&mut session, &mut host, &mut store, LETTER);
    session.handle(&text("x"), &mut host, &mut store);
    store.fail_next(Op::Write, Error::Failed(STATUS_EIO));
    assert_eq!(session.app_mut().stop(&mut store), 0);
    assert!(
        store.names().is_empty(),
        "the empty file made for it is gone"
    );
    assert_eq!(session.app_mut().stop(&mut store), 1);
    assert_eq!(
        store.get("letter.other.unsaved"),
        Some(&b"xDear Sam,\n"[..])
    );
    assert_eq!(store.get("letter.other2.unsaved"), None);
}

#[test]
fn recovery_names_for_files_from_elsewhere_fit_and_are_distinct() {
    // 26 ASCII bytes, a two-byte character across byte 27, then four more: 32 bytes.
    let long = "abcdefghijklmnopqrstuvwxyz\u{e9}1234";
    assert_eq!(long.len(), 32);
    let name = Name::new(long.as_bytes());
    assert_eq!(name.display(), long, "a picked name is kept whole");
    for n in 1..=DIRECTORY_MAX_ENTRIES + 1 {
        let other = name.other_recovery(n);
        assert!(other.as_bytes().len() <= DIRECTORY_NAME_MAX, "{other:?}");
        assert!(core::str::from_utf8(other.as_bytes()).is_ok(), "{other:?}");
        assert_ne!(other, name.recovery());
        assert!(other.display().ends_with(".unsaved"));
    }
    assert_ne!(name.other_recovery(1), name.other_recovery(2));
    // A longer name is cut at a character boundary.
    let cut = Name::new("abcdefghijklmnopqrstuvwxyz01234\u{e9}".as_bytes());
    assert_eq!(cut.display(), "abcdefghijklmnopqrstuvwxyz01234");
}

#[test]
fn a_long_picked_name_shows_whole_in_the_title_prompt_and_notice() {
    let long = "abcdefghijklmnopqrstuvwxyz\u{e9}1234";
    let mut store = MemStore::with(&[("todo", b"t\n")]);
    let (mut session, mut host) = picking(&mut store);
    session.handle(&key(USAGE_O, CTRL), &mut host, &mut store);
    let file = store.pick(long, LETTER, false);
    session.handle(&picked(&session, file), &mut host, &mut store);
    let open = session.app().open_file().copied().unwrap();
    assert_eq!(open.name.display(), long);
    session.handle(&text("x"), &mut host, &mut store);
    session.app_mut().open(name("todo"), &mut store);
    assert!(matches!(
        session.app().prompt(),
        Some(Prompt::UnsavedElsewhere { name, .. }) if name.display() == long
    ));
    session.handle(&key(USAGE_ESCAPE, 0), &mut host, &mut store);
    session.handle(&key(USAGE_S, CTRL | SHIFT), &mut host, &mut store);
    let copy = store.pick(long, b"", true);
    session.handle(&picked(&session, copy), &mut host, &mut store);
    let said = notice(&session);
    assert!(said.contains(long), "{said}");
    // Item 8: the notice says where the changes went and that the original is unchanged.
    assert!(said.contains("the original is unchanged"), "{said}");
}

#[test]
fn the_dirty_dot_is_where_the_title_bar_paints_it_with_a_long_name_and_caption() {
    let long = "abcdefghijklmnopqrstuvwxyz\u{e9}1234";
    let mut store = MemStore::new();
    let (mut session, mut host) = picking(&mut store);
    session.handle(&key(USAGE_O, CTRL), &mut host, &mut store);
    let file = store.pick(long, LETTER, false);
    session.handle(&picked(&session, file), &mut host, &mut store);
    session.handle(&text("x"), &mut host, &mut store);
    let app = session.app();
    let open = app.open_file().copied().unwrap();
    let dot = render::open_dot_rect(&open);
    let layout = render::title_layout(long, render::title_caption(&open), true);
    assert_eq!(dot, layout.dot);
    assert!(
        layout.name_room
            < ui_text::measure(
                crate::app::THEME,
                crate::app::THEME.type_scale.heading,
                long
            )
            .width,
        "the name is cut"
    );
    let mut frame = Frame::new();
    let frame_layout = frame.layout;
    render::paint(
        &mut Canvas::new(&mut frame.bytes, frame_layout).unwrap(),
        app,
    );
    let p = &crate::app::THEME.palette;
    assert_eq!(
        frame.rgb(Point {
            x: dot.x + 4,
            y: dot.y + 4
        }),
        p.accent_cyan
    );
    // The caption starts after the dot and ends left of the title bar's buttons.
    assert!(layout.caption_x >= dot.right());
    let caption = ui_text::measure(
        crate::app::THEME,
        crate::app::THEME.type_scale.caption,
        "from elsewhere",
    )
    .width;
    assert!(layout.caption_x + caption as i32 <= render::name_field_rect().right());
}

#[test]
fn esc_stops_waiting_and_a_late_answer_is_ignored() {
    let mut store = MemStore::with(&[("notes", b"n\n")]);
    let (mut session, mut host) = picking(&mut store);
    session.app_mut().open(name("notes"), &mut store);
    session.handle(&key(USAGE_S, CTRL | SHIFT), &mut host, &mut store);
    let [(PickMode::Save, first)] = serials(&host.take())[..] else {
        panic!("one save asked for");
    };
    session.app_mut().take_lines();
    session.handle(&key(USAGE_ESCAPE, 0), &mut host, &mut store);
    assert_eq!(session.app().awaiting(), None);
    assert_eq!(session.app().pick_waiting(), None);
    assert!(notice(&session).contains("Stopped waiting"));
    assert!(has_line(
        &session.app_mut().take_lines(),
        "[DOC ] pick abandoned\n"
    ));
    // The app takes commands again.
    session.handle(&text("x"), &mut host, &mut store);
    assert_eq!(session.app().editor().text(), "xn\n");
    // The picker's late answer, a new file to save to, is ignored: nothing is written, and the
    // capability minted for it is dropped.
    let late = store.pick("late", b"", true);
    session.handle(
        &answer(first, PickOutcome::Picked(late)),
        &mut host,
        &mut store,
    );
    assert_eq!(store.picked_bytes(&late), Some(&b""[..]));
    assert!(store.released(&late));
    assert_eq!(session.app().editor().text(), "xn\n");
    assert!(has_line(
        &session.app_mut().take_lines(),
        "[DOC ] pick outcome=stale\n"
    ));
}

/// #572 acceptance: after Esc, a new pick of the same kind is asked for. The abandoned pick's
/// late answer arrives while the new one is waited on: it is ignored and its file released,
/// and the new pick's answer is taken. Both orders, and for both kinds.
#[test]
fn a_late_answer_to_an_abandoned_pick_is_not_the_new_picks() {
    for late_first in [true, false] {
        // Save copy.
        let mut store = MemStore::with(&[("notes", b"n\n")]);
        let (mut session, mut host) = picking(&mut store);
        session.app_mut().open(name("notes"), &mut store);
        session.handle(&text("x"), &mut host, &mut store);
        session.handle(&key(USAGE_S, CTRL | SHIFT), &mut host, &mut store);
        session.handle(&key(USAGE_ESCAPE, 0), &mut host, &mut store);
        session.handle(&key(USAGE_S, CTRL | SHIFT), &mut host, &mut store);
        let [(PickMode::Save, first), (PickMode::Save, second)] = serials(&host.take())[..] else {
            panic!("two saves asked for");
        };
        assert!(second.0 > first.0, "a new serial");
        let old = store.pick("old-copy", b"", true);
        let new = store.pick("new-copy", b"", true);
        let late = answer(first, PickOutcome::Picked(old));
        let taken = answer(second, PickOutcome::Picked(new));
        let order = if late_first {
            [late, taken]
        } else {
            [taken, late]
        };
        for event in order {
            session.handle(&event, &mut host, &mut store);
        }
        assert_eq!(
            store.picked_bytes(&new),
            Some(&b"xn\n"[..]),
            "the new pick's file"
        );
        assert_eq!(
            store.picked_bytes(&old),
            Some(&b""[..]),
            "the old one untouched"
        );
        assert!(store.released(&old));
        assert!(!store.released(&new));
        assert_eq!(session.app().awaiting(), None);
        assert!(
            notice(&session).contains("new-copy"),
            "{}",
            notice(&session)
        );

        // Open other.
        let mut store = MemStore::with(&[("notes", b"n\n")]);
        let (mut session, mut host) = picking(&mut store);
        session.app_mut().open(name("notes"), &mut store);
        session.handle(&key(USAGE_O, CTRL), &mut host, &mut store);
        session.handle(&key(USAGE_ESCAPE, 0), &mut host, &mut store);
        session.handle(&key(USAGE_O, CTRL), &mut host, &mut store);
        let [(PickMode::Open, first), (PickMode::Open, second)] = serials(&host.take())[..] else {
            panic!("two opens asked for");
        };
        let old = store.pick("old", b"old\n", false);
        let new = store.pick("new", b"new\n", false);
        let late = answer(first, PickOutcome::Picked(old));
        let taken = answer(second, PickOutcome::Picked(new));
        let order = if late_first {
            [late, taken]
        } else {
            [taken, late]
        };
        for event in order {
            session.handle(&event, &mut host, &mut store);
        }
        assert_eq!(session.app().editor().text(), "new\n");
        assert!(store.released(&old));
        assert!(!store.released(&new));
        assert_eq!(session.app().awaiting(), None);
    }
}

/// #572: a stale `Cancelled`, `Busy`, `Unavailable` or `Failed` is not taken as the new pick's
/// answer either: the app keeps waiting, and the new pick's own answer is taken after it.
#[test]
fn a_late_refusal_or_cancel_is_not_the_new_picks() {
    for stale in [
        PickOutcome::Cancelled,
        PickOutcome::Busy,
        PickOutcome::Unavailable,
        PickOutcome::Failed,
    ] {
        let mut store = MemStore::with(&[("notes", b"n\n")]);
        let (mut session, mut host) = picking(&mut store);
        session.app_mut().open(name("notes"), &mut store);
        session.handle(&key(USAGE_O, CTRL), &mut host, &mut store);
        session.handle(&key(USAGE_ESCAPE, 0), &mut host, &mut store);
        session.handle(&key(USAGE_O, CTRL), &mut host, &mut store);
        let [(_, first), (_, second)] = serials(&host.take())[..] else {
            panic!("two asked for");
        };
        session.handle(&answer(first, stale), &mut host, &mut store);
        assert_eq!(session.app().awaiting(), Some(Awaiting::Open), "{stale:?}");
        let new = store.pick("new", b"new\n", false);
        session.handle(
            &answer(second, PickOutcome::Picked(new)),
            &mut host,
            &mut store,
        );
        assert_eq!(session.app().editor().text(), "new\n");
    }
}

/// #572: an answer to a pick never asked for (a serial the app did not name) changes nothing,
/// and a file in it is released; one answer is taken once.
#[test]
fn an_answer_is_taken_once_and_only_for_a_serial_the_app_named() {
    let mut store = MemStore::with(&[("notes", b"n\n")]);
    let (mut session, mut host) = picking(&mut store);
    session.app_mut().open(name("notes"), &mut store);
    session.handle(&key(USAGE_O, CTRL), &mut host, &mut store);
    let [(_, asked)] = serials(&host.take())[..] else {
        panic!("one asked for");
    };
    let stray = store.pick("stray", b"stray\n", false);
    session.handle(
        &answer(Serial(asked.0 + 1), PickOutcome::Picked(stray)),
        &mut host,
        &mut store,
    );
    assert!(store.released(&stray));
    assert_eq!(session.app().awaiting(), Some(Awaiting::Open));
    assert_eq!(
        session.app().open_file().map(|o| o.name),
        Some(name("notes")),
        "the stray answer opened nothing"
    );
    let file = store.pick("file", b"file\n", false);
    session.handle(
        &answer(asked, PickOutcome::Picked(file)),
        &mut host,
        &mut store,
    );
    assert_eq!(session.app().editor().text(), "file\n");
    // The same answer again is stale now.
    let again = store.pick("again", b"again\n", false);
    session.handle(
        &answer(asked, PickOutcome::Picked(again)),
        &mut host,
        &mut store,
    );
    assert_eq!(session.app().editor().text(), "file\n");
    assert!(store.released(&again));
}

#[test]
fn a_read_only_answer_to_a_copy_is_refused_and_nothing_is_written() {
    let mut store = MemStore::with(&[("notes", b"n\n")]);
    let (mut session, mut host) = picking(&mut store);
    session.app_mut().open(name("notes"), &mut store);
    session.handle(&text("x"), &mut host, &mut store);
    session.handle(&key(USAGE_S, CTRL | SHIFT), &mut host, &mut store);
    let writes = store.writes;
    let opened = store.pick("other", b"theirs\n", false);
    session.handle(&picked(&session, opened), &mut host, &mut store);
    // The answer to this pick, of the wrong kind: the pick failed, and the file is released.
    assert_eq!(session.app().awaiting(), None);
    assert!(store.released(&opened));
    assert_eq!(store.picked_bytes(&opened), Some(&b"theirs\n"[..]));
    assert_eq!(store.writes, writes);
    assert_eq!(session.app().editor().text(), "xn\n");
    assert!(notice(&session).contains("could not hand the file over"));
    assert!(has_line(
        &session.app_mut().take_lines(),
        "[DOC ] pick outcome=mismatched\n"
    ));
}

#[test]
fn the_close_question_is_answerable_while_waiting() {
    // Save: the file is saved, the wait dropped, the window closes.
    let mut store = MemStore::with(&[("notes", b"n\n")]);
    let (mut session, mut host) = picking(&mut store);
    session.app_mut().open(name("notes"), &mut store);
    session.handle(&text("x"), &mut host, &mut store);
    session.handle(&key(USAGE_O, CTRL), &mut host, &mut store);
    let close = Event::CloseRequested { window: window() };
    assert_eq!(
        session.handle(&close, &mut host, &mut store),
        Outcome::Continue
    );
    assert_eq!(
        session.handle(&key(USAGE_ENTER, 0), &mut host, &mut store),
        Outcome::Exit(ExitReason::Closed)
    );
    assert_eq!(store.get("notes"), Some(&b"xn\n"[..]));
    assert_eq!(session.app().awaiting(), None);

    // A file from elsewhere: Save copy cannot ask while a pick is open; the prompt stays,
    // Discard closes, and the prompt's buttons work by pointer too.
    let mut store = MemStore::new();
    let (mut session, mut host) = picking(&mut store);
    open_letter(&mut session, &mut host, &mut store, LETTER);
    session.handle(&text("x"), &mut host, &mut store);
    session.handle(&key(USAGE_O, CTRL), &mut host, &mut store);
    host.take();
    session.handle(&close, &mut host, &mut store);
    session.handle(&key(USAGE_ENTER, 0), &mut host, &mut store);
    assert!(asked(&host.take()).is_empty());
    assert!(matches!(
        session.app().prompt(),
        Some(Prompt::UnsavedElsewhere {
            then: After::Close,
            ..
        })
    ));
    assert!(notice(&session).contains("still open"));
    // Cancel closes the question and keeps waiting.
    session.handle(&key(USAGE_ESCAPE, 0), &mut host, &mut store);
    assert!(session.app().prompt().is_none());
    assert_eq!(session.app().awaiting(), Some(Awaiting::Open));
    session.handle(&close, &mut host, &mut store);
    let prompt = session.app().prompt().copied();
    let discard = button_rect(Button::Prompt(1), prompt.as_ref()).unwrap();
    let mut outcome = Outcome::Continue;
    for event in [
        Event::PointerEnter {
            serial: Serial(2),
            surface: surface(),
            x: fixed(discard.x + 4),
            y: fixed(discard.y + 4),
        },
        Event::PointerButton {
            serial: Serial(3),
            time_ns: 0,
            button: PointerButton::Left,
            state: KeyState::Pressed,
        },
    ] {
        outcome = session.handle(&event, &mut host, &mut store);
    }
    assert_eq!(outcome, Outcome::Exit(ExitReason::Closed));
}

#[test]
fn a_failed_copy_says_whether_the_file_is_left_empty() {
    let mut store = MemStore::with(&[("notes", b"n\n")]);
    let (mut session, mut host) = picking(&mut store);
    session.app_mut().open(name("notes"), &mut store);
    session.handle(&text("hello "), &mut host, &mut store);
    // #573: the store left it empty, and the notice says so.
    session.handle(&key(USAGE_S, CTRL | SHIFT), &mut host, &mut store);
    let copy = store.pick("c1", b"", true);
    store.fail_picked_write(3, true);
    session.handle(&picked(&session, copy), &mut host, &mut store);
    assert_eq!(store.picked_bytes(&copy), Some(&b""[..]));
    assert!(
        notice(&session).starts_with("Not copied, your text is kept; c1 is left empty"),
        "{}",
        notice(&session)
    );
    assert!(has_line(
        &session.app_mut().take_lines(),
        "[DOC ] error op=save-copy status=io-failed\n"
    ));
    assert!(session.app().is_dirty());
    // The cleanup failed too: the part written may stay, and the notice says it may.
    session.handle(&key(USAGE_S, CTRL | SHIFT), &mut host, &mut store);
    let copy = store.pick("c2", b"", true);
    store.fail_picked_write(3, false);
    session.handle(&picked(&session, copy), &mut host, &mut store);
    assert_eq!(store.picked_bytes(&copy), Some(&b"hel"[..]));
    assert!(
        notice(&session).starts_with(
            "Not copied, your text is kept; c2 may hold part of it: storage did not confirm it"
        ),
        "{}",
        notice(&session)
    );
    assert!(has_line(
        &session.app_mut().take_lines(),
        "[DOC ] error op=save-copy status=pending\n"
    ));
    assert_eq!(session.app().editor().text(), "hello n\n");
}

/// #573: a Save the store could not confirm says so, and keeps the text unsaved.
#[test]
fn an_unconfirmed_save_says_so() {
    let mut store = MemStore::with(&[("notes", b"n\n")]);
    let (mut session, mut host) = picking(&mut store);
    session.app_mut().open(name("notes"), &mut store);
    session.handle(&text("x"), &mut host, &mut store);
    store.fail_next(Op::Write, crate::store::SAVE_UNCONFIRMED);
    session.handle(&key(USAGE_S, CTRL), &mut host, &mut store);
    assert!(
        notice(&session).starts_with(
            "Save not confirmed, your text is kept: storage did not confirm it; the file has \
             its old text or all of the new"
        ),
        "{}",
        notice(&session)
    );
    assert!(session.app().is_dirty());
    assert!(has_line(
        &session.app_mut().take_lines(),
        "[DOC ] error op=save status=pending\n"
    ));
}

#[test]
fn a_failed_save_on_the_question_keeps_the_picked_file_waiting() {
    let mut store = MemStore::with(&[("notes", b"n\n")]);
    let (mut session, mut host) = picking(&mut store);
    session.app_mut().open(name("notes"), &mut store);
    session.handle(&text("x"), &mut host, &mut store);
    open_letter(&mut session, &mut host, &mut store, LETTER);
    store.fail_next(Op::Write, Error::Failed(STATUS_ENOSPC));
    session.handle(&key(USAGE_ENTER, 0), &mut host, &mut store);
    assert_eq!(
        session.app().prompt(),
        Some(&Prompt::Unsaved {
            name: name("notes"),
            then: After::OpenPicked
        })
    );
    assert!(session.app().has_pending());
    assert_eq!(session.app().notice().map(|n| n.tone), Some(Tone::Error));
    // The next Save goes through and the picked file opens.
    session.handle(&key(USAGE_ENTER, 0), &mut host, &mut store);
    assert_eq!(store.get("notes"), Some(&b"xn\n"[..]));
    assert_eq!(session.app().editor().text(), "Dear Sam,\n");
}

#[test]
fn a_file_from_elsewhere_is_not_the_last_open_document() {
    use crate::state::{LastOpen, LAST_OPEN};
    let mut store = MemStore::with(&[("notes", b"n\n")]);
    let (mut session, mut host) = picking(&mut store);
    let mut last = LastOpen::new(Some(MemStore::new()));
    session.app_mut().open(name("notes"), &mut store);
    last.note(session.app());
    open_letter(&mut session, &mut host, &mut store, LETTER);
    last.note(session.app());
    let mut state = last.into_store().unwrap();
    let mut bytes = [0u8; 32];
    let n = state.read(LAST_OPEN, &mut bytes).unwrap();
    assert_eq!(&bytes[..n], b"notes");
}

#[test]
fn picker_lines_fit_one_message_and_never_name_the_file() {
    let mut store = MemStore::with(&[("notes", b"n\n")]);
    let (mut session, mut host) = picking(&mut store);
    let long = "abcdefghijklmnopqrstuvwxyz012345";
    session.handle(&key(USAGE_O, CTRL), &mut host, &mut store);
    let file = store.pick(long, b"\xFF", false);
    session.handle(&picked(&session, file), &mut host, &mut store);
    session.handle(&key(USAGE_O, CTRL), &mut host, &mut store);
    store.revoke_picks();
    let file = store.pick(long, b"x", false);
    store.revoke_picks();
    session.handle(&picked(&session, file), &mut host, &mut store);
    session.handle(&key(USAGE_O, CTRL), &mut host, &mut store);
    session.handle(
        &result(&session, PickOutcome::Unavailable),
        &mut host,
        &mut store,
    );
    session.app_mut().open(name("notes"), &mut store);
    session.handle(&key(USAGE_S, CTRL | SHIFT), &mut host, &mut store);
    let copy = store.pick(long, b"", true);
    session.handle(&picked(&session, copy), &mut host, &mut store);
    // #572: a late answer whose file's handle was revoked since: the release fails, and says so.
    let stale = store.pick(long, b"", true);
    store.revoke_picks();
    session.handle(
        &answer(Serial(1), PickOutcome::Picked(stale)),
        &mut host,
        &mut store,
    );
    let lines = session.app_mut().take_lines();
    assert!(lines.len() >= 7, "{lines:?}");
    assert!(has_line(&lines, "[DOC ] pick outcome=stale\n"));
    assert!(has_line(
        &lines,
        "[DOC ] error op=release-pick status=access-denied\n"
    ));
    for line in &lines {
        assert!(line.len() <= CONSOLE_LINE_BYTES, "{line:?}");
        assert!(
            line.starts_with("[DOC ] ") && line.ends_with('\n'),
            "{line:?}"
        );
        assert!(!line.contains("abcdef"), "{line:?}");
    }
}

#[test]
fn the_title_bar_buttons_fit_their_labels_and_leave_the_name_room() {
    let theme = crate::app::THEME;
    for (button, label) in [
        (Button::OpenOther, OPEN_OTHER_LABEL),
        (Button::SaveCopy, SAVE_COPY_LABEL),
    ] {
        let r = button_rect(button, None).unwrap();
        let width = ui_text::measure(theme, theme.type_scale.body, label).width;
        assert!(width + 16 <= r.width, "{label}: {width} in {}", r.width);
        assert_eq!(r.height, BUTTON_HEIGHT);
        assert!(r.x > render::name_field_rect().right(), "{label}");
    }
    let open_other = button_rect(Button::OpenOther, None).unwrap();
    let save_copy = button_rect(Button::SaveCopy, None).unwrap();
    let save = button_rect(Button::Save, None).unwrap();
    assert!(open_other.right() < save_copy.x && save_copy.right() < save.x);
    assert!(render::name_field_rect().width >= 160);
    // The prompt's Save copy fits too.
    let width = ui_text::measure(theme, theme.type_scale.body, "Save copy").width;
    let prompt = Prompt::UnsavedElsewhere {
        name: name("a"),
        then: After::New,
    };
    assert!(width + 16 <= button_rect(Button::Prompt(0), Some(&prompt)).unwrap().width);
}

/// #459: a file handed over at the start opens as a picked one: its own text, from elsewhere,
/// never saved in place, and the console line names no file.
#[test]
fn a_handed_over_file_opens_at_the_start_over_the_restored_document() {
    let mut store = MemStore::with(&[("notes", b"n\n")]);
    let mut app = App::new(SMALL);
    app.refresh(&mut store);
    app.open(name("notes"), &mut store);
    let file = store.pick("note.txt", b"hello\n", false);
    app.open_handed(&file, &mut store);
    let open = app.open_file().copied().expect("open");
    assert!(open.elsewhere);
    assert_eq!(open.name, name("note.txt"));
    assert_eq!(app.editor().text(), "hello\n");
    assert_eq!(app.files().len(), 1, "Documents is listed as it was");
    let lines = app.take_lines();
    assert!(
        lines.iter().any(|l| l == "[DOC ] handed-over writable=0\n"),
        "{lines:?}"
    );
    assert!(lines.iter().all(|l| !l.contains("note.txt")), "{lines:?}");
    // A writable hand-over says so.
    let file = store.pick("draft.txt", b"d\n", true);
    app.open_handed(&file, &mut store);
    assert_eq!(app.editor().text(), "d\n");
    assert!(app
        .take_lines()
        .iter()
        .any(|l| l == "[DOC ] handed-over writable=1\n"));
}

/// #459: a handed-over file removed before the app reads it, or a handle the app's table does
/// not hold as a hand-over mints it (revoked: the shell that handed it exited), is not opened;
/// the notice says why and the document open before stays.
#[test]
fn a_handed_over_file_that_is_gone_or_revoked_is_not_opened() {
    use clean_slate_native_abi::status::STATUS_ENOENT;
    for (error, revoke) in [(Some(Error::Failed(STATUS_ENOENT)), false), (None, true)] {
        let mut store = MemStore::with(&[("notes", b"n\n")]);
        let mut app = App::new(SMALL);
        app.refresh(&mut store);
        app.open(name("notes"), &mut store);
        let file = store.pick("note.txt", b"hello\n", false);
        if let Some(error) = error {
            store.fail_next(Op::Picked, error);
        }
        if revoke {
            store.revoke_picks();
        }
        app.open_handed(&file, &mut store);
        assert_eq!(app.editor().text(), "n\n", "{error:?}");
        assert!(!app.open_file().unwrap().elsewhere);
        let notice = app.notice().map(|n| n.text.clone()).unwrap_or_default();
        assert!(notice.starts_with("Not opened"), "{notice}");
        let lines = app.take_lines();
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("[DOC ] error op=open-handed status=")),
            "{lines:?}"
        );
    }
}

/// Ctrl+O, then the person picks `name` holding `bytes`; returns the file picked.
fn open_other_file(
    session: &mut Session,
    host: &mut FakeHost,
    store: &mut MemStore,
    name: &str,
    bytes: &[u8],
) -> PickedFile {
    host.take();
    session.handle(&key(USAGE_O, CTRL), host, store);
    let [(PickMode::Open, serial)] = serials(&host.take())[..] else {
        panic!("one open asked for");
    };
    let file = store.pick(name, bytes, false);
    session.handle(&answer(serial, PickOutcome::Picked(file)), host, store);
    file
}

/// #572 L1: a late answer naming the handle of a file the app uses (the file from elsewhere it
/// is editing, the one handed over at start, the one waiting behind the prompt) releases
/// nothing.
#[test]
fn a_late_answer_never_releases_a_file_in_use() {
    let mut store = MemStore::new();
    let (mut session, mut host) = picking(&mut store);
    let handed = store.pick("handed", b"handed\n", false);
    session.app_mut().open_handed(&handed, &mut store);
    let letter = open_other_file(&mut session, &mut host, &mut store, "letter", LETTER);
    assert_eq!(session.app().editor().text(), "Dear Sam,\n");
    session.handle(&text("x"), &mut host, &mut store);
    // A second file waits behind the question about the changed letter.
    let waiting = open_other_file(&mut session, &mut host, &mut store, "waiting", b"w\n");
    assert!(session.app().has_pending());
    session.app_mut().take_lines();
    for used in [letter, handed, waiting] {
        session.handle(
            &answer(Serial(1), PickOutcome::Picked(used)),
            &mut host,
            &mut store,
        );
        assert!(!store.released(&used), "{used:?}");
    }
    assert!(has_line(
        &session.app_mut().take_lines(),
        "[DOC ] error op=release-pick status=access-denied\n"
    ));
    assert_eq!(session.app().editor().text(), "xDear Sam,\n");
    assert!(session.app().has_pending());
}

/// #572 L2: the answer to a Save copy says read only, but the kernel minted a writable
/// capability: it is released all the same.
#[test]
fn a_wrong_kind_answer_is_released_whatever_it_claims() {
    let mut store = MemStore::with(&[("notes", b"n\n")]);
    let (mut session, mut host) = picking(&mut store);
    session.app_mut().open(name("notes"), &mut store);
    session.handle(&key(USAGE_S, CTRL | SHIFT), &mut host, &mut store);
    let minted = store.pick("copy", b"", true);
    let claimed = PickedFile::new(minted.handle, minted.object, false, b"copy").unwrap();
    session.handle(&picked(&session, claimed), &mut host, &mut store);
    assert!(store.released(&minted));
    assert_eq!(
        store.picked_bytes(&minted),
        Some(&b""[..]),
        "nothing written"
    );
    assert_eq!(session.app().awaiting(), None);
}

/// #572 N4: a picked file dropped while it waits (Cancel on its question, or Esc on the copy
/// that question asked for) is released, not left in the app's table.
#[test]
fn a_dropped_waiting_file_is_released() {
    let mut store = MemStore::with(&[("notes", b"n\n")]);
    let (mut session, mut host) = picking(&mut store);
    session.app_mut().open(name("notes"), &mut store);
    session.handle(&text("x"), &mut host, &mut store);
    let first = open_other_file(&mut session, &mut host, &mut store, "first", LETTER);
    assert!(session.app().has_pending());
    session.handle(&key(USAGE_ESCAPE, 0), &mut host, &mut store);
    assert!(!session.app().has_pending());
    assert!(store.released(&first));
    // A file from elsewhere, changed; a second one waits behind Save copy, which Esc abandons.
    let mut store = MemStore::new();
    let (mut session, mut host) = picking(&mut store);
    let letter = open_other_file(&mut session, &mut host, &mut store, "letter", LETTER);
    session.handle(&text("y"), &mut host, &mut store);
    let second = open_other_file(&mut session, &mut host, &mut store, "second", b"s\n");
    assert!(matches!(
        session.app().prompt(),
        Some(Prompt::UnsavedElsewhere { .. })
    ));
    session.app_mut().answer(0, &mut store);
    assert!(matches!(
        session.app().awaiting(),
        Some(Awaiting::Copy { .. })
    ));
    assert!(session.app().has_pending());
    session.handle(&key(USAGE_ESCAPE, 0), &mut host, &mut store);
    assert!(!session.app().has_pending());
    assert!(store.released(&second));
    assert!(!store.released(&letter), "the file shown stays");
}
