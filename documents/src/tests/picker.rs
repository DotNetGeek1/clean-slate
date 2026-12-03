//! #460: "Open other" and "Save copy" through the system's file picker (#458), as the session
//! asks for a pick and the compositor answers it.

use super::*;
use clean_slate_graphics::protocol::picker::{PickMode, PickOutcome, PickedFile};
use clean_slate_graphics::protocol::OP_PICKER_OPEN;
use clean_slate_ui::text as ui_text;
use clean_slate_ui::widgets::BUTTON_HEIGHT;

use crate::app::Awaiting;
use crate::render::{OPEN_OTHER_LABEL, SAVE_COPY_LABEL};

const CTRL: u16 = Modifiers::CTRL;
const SHIFT: u16 = Modifiers::SHIFT;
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
    sent.iter()
        .filter_map(|r| match *r {
            Request::PickerOpen { mode } => Some(mode),
            _ => None,
        })
        .collect()
}

fn result(outcome: PickOutcome) -> Event {
    Event::PickerResult { outcome }
}

fn picked(file: PickedFile) -> Event {
    result(PickOutcome::Picked(file))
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
    session.handle(&picked(letter), host, store);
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
    session.handle(&result(PickOutcome::Cancelled), &mut host, &mut store);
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
    session.handle(&picked(other), &mut host, &mut store);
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
    session.handle(&picked(copy), &mut host, &mut store);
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
    session.handle(&picked(copy), &mut host, &mut store);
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
            session.handle(&result(outcome), &mut host, &mut store);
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
    session.handle(&picked(stray), &mut host, &mut store);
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
    session.handle(&picked(letter), &mut host, &mut store);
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
    session.handle(&picked(copy), &mut host, &mut store);
    assert_eq!(store.picked_bytes(&copy), Some(&b""[..]));
    assert!(session.app().is_dirty());
    assert_eq!(session.app().editor().text(), "xn\n");
    assert!(notice(&session).starts_with("Not copied, your text is kept"));
    // A new pick works again.
    session.handle(&key(USAGE_S, CTRL | SHIFT), &mut host, &mut store);
    let again = store.pick("copy 2", b"", true);
    session.handle(&picked(again), &mut host, &mut store);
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
    session.handle(&result(PickOutcome::Cancelled), &mut host, &mut store);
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
    session.handle(&result(PickOutcome::Cancelled), &mut host, &mut store);
    assert!(session.app().open_file().unwrap().elsewhere);
    assert!(session.app().is_dirty());
    // Picked: the copy is written, then todo opens.
    session.app_mut().open(name("todo"), &mut store);
    session.handle(&key(USAGE_ENTER, 0), &mut host, &mut store);
    let copy = store.pick("letter copy", b"", true);
    session.handle(&picked(copy), &mut host, &mut store);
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
    session.handle(&picked(copy), &mut host, &mut store);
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
        session.handle(&picked(copy), &mut host, &mut store),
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
    session.handle(&picked(copy), &mut host, &mut store);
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
    session.handle(&picked(letter), &mut host, &mut store);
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
fn a_stop_keeps_a_changed_file_from_elsewhere_in_documents() {
    let mut store = MemStore::new();
    let (mut session, mut host) = picking(&mut store);
    open_letter(&mut session, &mut host, &mut store, LETTER);
    session.handle(&text("x"), &mut host, &mut store);
    assert_eq!(session.app_mut().stop(&mut store), 1);
    assert_eq!(store.get("letter.unsaved"), Some(&b"xDear Sam,\n"[..]));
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
    session.handle(&picked(file), &mut host, &mut store);
    session.handle(&key(USAGE_O, CTRL), &mut host, &mut store);
    store.revoke_picks();
    let file = store.pick(long, b"x", false);
    store.revoke_picks();
    session.handle(&picked(file), &mut host, &mut store);
    session.handle(&key(USAGE_O, CTRL), &mut host, &mut store);
    session.handle(&result(PickOutcome::Unavailable), &mut host, &mut store);
    session.app_mut().open(name("notes"), &mut store);
    session.handle(&key(USAGE_S, CTRL | SHIFT), &mut host, &mut store);
    let copy = store.pick(long, b"", true);
    session.handle(&picked(copy), &mut host, &mut store);
    let lines = session.app_mut().take_lines();
    assert!(lines.len() >= 5, "{lines:?}");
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
