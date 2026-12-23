//! #744: a key that answered a prompt or ended a rename does nothing more until it is released.
//! Every step goes through [`App::event`] with the events the compositor sends: `Key` for a
//! press or a release, `KeyRepeat` for a held key, and a `Text` after either when it types.

use super::*;
use clean_slate_graphics::protocol::picker::PickedFile;

const ENTER: u16 = 0x28;
const KEYPAD_ENTER: u16 = 0x58;
const ESCAPE: u16 = 0x29;
const BACKSPACE: u16 = 0x2A;
const B: u16 = 0x05;
const LEFT_SHIFT: u16 = 0xE1;
const SHIFT: u16 = Modifiers::SHIFT;

fn repeat(usage: u16) -> Event {
    Event::KeyRepeat {
        serial: Serial(10),
        time_ns: 0,
        usage: KeyUsage(usage),
        modifiers: Modifiers::from_bits(0).unwrap(),
    }
}

fn release(usage: u16) -> Event {
    Event::Key {
        serial: Serial(11),
        time_ns: 0,
        usage: KeyUsage(usage),
        state: KeyState::Released,
        modifiers: Modifiers::from_bits(0).unwrap(),
    }
}

/// The left button pressed and released on the open prompt's button `index`.
fn click_answer(app: &mut App, store: &mut MemStore, index: usize) {
    let rect = button_rect(Button::Prompt(index), app.prompt()).expect("the prompt's button");
    app.event(
        &Event::PointerEnter {
            serial: Serial(2),
            surface: surface(),
            x: fixed(rect.x + 4),
            y: fixed(rect.y + 4),
        },
        store,
    );
    for state in [KeyState::Pressed, KeyState::Released] {
        app.event(
            &Event::PointerButton {
                serial: Serial(3),
                time_ns: 0,
                button: PointerButton::Left,
                state,
            },
            store,
        );
    }
}

/// What a stray key could change.
fn seen(app: &App) -> (String, u64, usize, Vec<String>, Option<String>, bool) {
    (
        String::from(app.editor().text()),
        app.editor().revision(),
        app.editor().cursor(),
        names(app),
        app.notice().map(|n| n.text.clone()),
        app.prompt().is_some() || app.rename_text().is_some(),
    )
}

/// `usage`, still held, changes nothing. Once released, a new Enter types a line and so does
/// its repeat.
fn held_then_released(app: &mut App, store: &mut MemStore, usage: u16, what: &str) {
    let before = seen(app);
    for _ in 0..3 {
        app.event(&repeat(usage), store);
        assert_eq!(seen(app), before, "{what}: a repeat of {usage:#x}");
    }
    app.event(&release(usage), store);
    assert_eq!(seen(app), before, "{what}: the release of {usage:#x}");
    let enter = if usage == KEYPAD_ENTER { usage } else { ENTER };
    types_a_line(app, store, &key(enter, 0), what);
    types_a_line(app, store, &repeat(enter), what);
}

fn types_a_line(app: &mut App, store: &mut MemStore, event: &Event, what: &str) {
    let (len, at) = (app.editor().text().len(), app.editor().cursor());
    app.event(event, store);
    assert_eq!(app.editor().text().len(), len + 1, "{what}: {event:?}");
    assert_eq!(app.editor().text().as_bytes()[at], b'\n', "{what}");
}

type Setup = fn(bool) -> (App, MemStore);

/// `notes` open and changed.
fn dirty(text_events: bool) -> (App, MemStore) {
    let (mut app, store) = dirty_notes();
    app.set_text_events(text_events);
    (app, store)
}

/// A file picked from elsewhere, open and changed, with no picker to save a copy through.
fn elsewhere(text_events: bool) -> (App, MemStore) {
    let mut store = MemStore::with(&[("notes", b"n"), ("todo", b"t")]);
    let mut app = app_with(&mut store);
    app.set_text_events(text_events);
    pick(&mut app, &mut store);
    type_into(&mut app, "+");
    app.set_picker(false);
    (app, store)
}

fn pick(app: &mut App, store: &mut MemStore) {
    app.set_picker(true);
    app.open_other();
    let (_, serial) = app.take_pick_request().expect("a pick asked for");
    let letter: PickedFile = store.pick("letter", b"l", false);
    app.picked(serial, &PickOutcome::Picked(letter), store);
}

fn refused_delete_prompt(text_events: bool) -> (App, MemStore) {
    let (mut app, mut store) = dirty(text_events);
    store.fail_next(Op::Delete, Error::Failed(STATUS_ENOSPC));
    app.ask_delete();
    (app, store)
}

fn unsaved_then_open(text_events: bool) -> (App, MemStore) {
    let (mut app, mut store) = dirty(text_events);
    app.open(name("todo"), &mut store);
    (app, store)
}

fn unsaved_then_new(text_events: bool) -> (App, MemStore) {
    let (mut app, mut store) = dirty(text_events);
    app.new_file(&mut store);
    (app, store)
}

fn unsaved_then_picked(text_events: bool) -> (App, MemStore) {
    let (mut app, mut store) = dirty(text_events);
    pick(&mut app, &mut store);
    (app, store)
}

fn elsewhere_then_open(text_events: bool) -> (App, MemStore) {
    let (mut app, mut store) = elsewhere(text_events);
    app.open(name("todo"), &mut store);
    (app, store)
}

#[test]
fn a_held_answer_to_any_prompt_types_nothing_until_it_is_pressed_again() {
    let prompts: [(&str, Setup); 5] = [
        ("delete", refused_delete_prompt),
        ("unsaved, open", unsaved_then_open),
        ("unsaved, new", unsaved_then_new),
        ("unsaved, picked", unsaved_then_picked),
        ("unsaved elsewhere", elsewhere_then_open),
    ];
    for (what, setup) in prompts {
        for text_events in [false, true] {
            for usage in [ENTER, KEYPAD_ENTER, ESCAPE] {
                let (mut app, mut store) = setup(text_events);
                assert!(app.prompt().is_some(), "{what}");
                app.event(&key(usage, 0), &mut store);
                assert!(app.prompt().is_none(), "{what}: {usage:#x} answers");
                assert!(app.open_file().is_some(), "{what}");
                held_then_released(&mut app, &mut store, usage, what);
            }
        }
    }
}

#[test]
fn escape_on_the_close_question_keeps_the_text_while_it_is_held() {
    let (mut app, mut store) = dirty(true);
    assert!(!app.close_requested());
    app.event(&key(ESCAPE, 0), &mut store);
    assert!(app.prompt().is_none());
    held_then_released(&mut app, &mut store, ESCAPE, "close");
}

#[test]
fn a_held_enter_or_escape_that_ends_a_rename_types_nothing_until_it_is_pressed_again() {
    for text_events in [false, true] {
        for usage in [ENTER, KEYPAD_ENTER, ESCAPE] {
            for renamed in [false, true] {
                let (mut app, mut store) = dirty(text_events);
                app.begin_rename();
                if renamed {
                    app.paste("2");
                }
                app.event(&key(usage, 0), &mut store);
                assert_eq!(app.rename_text(), None);
                let now = if renamed && usage != ESCAPE {
                    "notes2"
                } else {
                    "notes"
                };
                assert_eq!(open_name(&app).as_deref(), Some(now));
                held_then_released(&mut app, &mut store, usage, "rename");
            }
        }
    }
}

#[test]
fn another_key_pressed_while_the_answer_is_held_types_and_repeats() {
    let (mut app, mut store) = refused_delete_prompt(true);
    app.event(&key(ENTER, 0), &mut store);
    app.event(&repeat(ENTER), &mut store);
    let before = "n+";
    assert_eq!(app.editor().text(), before);
    app.event(&key(B, 0), &mut store);
    app.event(&text("b"), &mut store);
    app.event(&repeat(B), &mut store);
    app.event(&text("b"), &mut store);
    assert_eq!(app.editor().text(), format!("{before}bb"));
    app.event(&release(B), &mut store);
    // The other key's press and release did not make the held Enter act.
    app.event(&repeat(ENTER), &mut store);
    assert_eq!(app.editor().text(), format!("{before}bb"));
    app.event(&key(BACKSPACE, 0), &mut store);
    app.event(&repeat(BACKSPACE), &mut store);
    assert_eq!(app.editor().text(), before);
}

/// The release may never come: the compositor lost input, or the key was let go while another
/// window had focus. The key is not ignored after that.
#[test]
fn a_reset_or_a_focus_change_forgets_the_held_answer() {
    for forget in [
        Event::InputReset,
        Event::KeyboardFocus { surface: None },
        Event::KeyboardFocus {
            surface: Some(surface()),
        },
    ] {
        let (mut app, mut store) = refused_delete_prompt(true);
        app.event(&key(ENTER, 0), &mut store);
        app.event(&forget, &mut store);
        types_a_line(&mut app, &mut store, &repeat(ENTER), "forgotten");
    }
}

/// The release itself ends it, whatever comes next.
#[test]
fn the_release_forgets_the_held_answer() {
    let (mut app, mut store) = refused_delete_prompt(true);
    app.event(&key(ENTER, 0), &mut store);
    app.event(&release(B), &mut store);
    app.event(&repeat(ENTER), &mut store);
    assert_eq!(app.editor().text(), "n+", "another key's release");
    app.event(&release(ENTER), &mut store);
    types_a_line(&mut app, &mut store, &repeat(ENTER), "released");
}

/// A press is always a new one, even when the release before it was not seen.
#[test]
fn a_new_press_with_no_release_seen_types_and_repeats() {
    let (mut app, mut store) = refused_delete_prompt(true);
    app.event(&key(ENTER, 0), &mut store);
    types_a_line(&mut app, &mut store, &key(ENTER, 0), "press");
    types_a_line(&mut app, &mut store, &repeat(ENTER), "repeat");
}

/// A second question that comes up while the key that answered the first is still held is not
/// answered by it: for Escape a repeat used to count as Cancel.
#[test]
fn a_held_answer_does_not_answer_the_next_prompt() {
    for usage in [ENTER, KEYPAD_ENTER, ESCAPE] {
        let (mut app, mut store) = dirty(true);
        store.fail_next(Op::Delete, Error::Failed(STATUS_ENOSPC));
        app.ask_delete();
        app.event(&key(usage, 0), &mut store);
        assert!(!app.close_requested());
        app.event(&repeat(usage), &mut store);
        assert!(
            matches!(
                app.prompt(),
                Some(Prompt::Unsaved {
                    then: After::Close,
                    ..
                })
            ),
            "{usage:#x}"
        );
        app.event(&release(usage), &mut store);
        app.event(&key(ESCAPE, 0), &mut store);
        assert!(app.prompt().is_none(), "a new press answers");
        assert_eq!(app.editor().text(), "n+");
    }
}

/// The same for the name field: a held Escape does not close one opened meanwhile.
#[test]
fn a_held_answer_does_not_end_a_rename_begun_meanwhile() {
    let (mut app, mut store) = dirty(true);
    app.ask_delete();
    app.event(&key(ESCAPE, 0), &mut store);
    app.begin_rename();
    app.event(&repeat(ESCAPE), &mut store);
    assert_eq!(app.rename_text(), Some("notes"));
    app.event(&release(ESCAPE), &mut store);
    app.event(&key(ESCAPE, 0), &mut store);
    assert_eq!(app.rename_text(), None);
}

/// Only the keys that answer are held back: a held Backspace keeps deleting in the name field.
#[test]
fn a_held_backspace_repeats_in_the_name_field() {
    let (mut app, mut store) = dirty(true);
    app.begin_rename();
    for event in [key(BACKSPACE, 0), repeat(BACKSPACE), repeat(BACKSPACE)] {
        app.event(&event, &mut store);
    }
    assert_eq!(app.rename_text(), Some("no"));
}

/// Enter's Save failed, so the question stayed, and the mouse then answered it with Enter
/// still held: that press was an answer too.
#[test]
fn a_mouse_answer_after_a_failed_one_leaves_the_held_enter_ignored() {
    let (mut app, mut store) = unsaved_then_open(true);
    store.fail_next(Op::Write, Error::Failed(STATUS_ENOSPC));
    app.event(&key(ENTER, 0), &mut store);
    assert!(app.prompt().is_some(), "the save failed");
    click_answer(&mut app, &mut store, 1);
    assert!(app.prompt().is_none());
    assert_eq!(open_name(&app).as_deref(), Some("todo"));
    held_then_released(&mut app, &mut store, ENTER, "mouse");
}

/// A key pressed in the editor before the question came up did not answer it: once the mouse
/// has, the key goes on as before.
#[test]
fn a_mouse_answer_does_not_stop_a_key_held_since_before_the_prompt() {
    let (mut app, mut store) = dirty(true);
    types_a_line(&mut app, &mut store, &key(ENTER, 0), "press");
    assert!(!app.close_requested());
    let before = String::from(app.editor().text());
    app.event(&repeat(ENTER), &mut store);
    assert_eq!(app.editor().text(), before);
    assert!(app.prompt().is_some());
    click_answer(&mut app, &mut store, 2);
    assert!(app.prompt().is_none());
    types_a_line(&mut app, &mut store, &repeat(ENTER), "repeat");
}

/// As the compositor sends it, through the session: focus leaves the window and comes back.
#[test]
fn a_focus_loss_through_the_session_forgets_the_held_answer() {
    let mut store = MemStore::with(&[("notes", b"n")]);
    let (mut session, mut host) = running(&mut store);
    session.app_mut().open(name("notes"), &mut store);
    session.app_mut().ask_delete();
    store.fail_next(Op::Delete, Error::Failed(STATUS_ENOSPC));
    for event in [key(ENTER, 0), repeat(ENTER)] {
        session.handle(&event, &mut host, &mut store);
    }
    assert_eq!(session.app().editor().text(), "n");
    for focus in [None, Some(surface())] {
        session.handle(
            &Event::KeyboardFocus { surface: focus },
            &mut host,
            &mut store,
        );
    }
    session.handle(&repeat(ENTER), &mut host, &mut store);
    assert_eq!(session.app().editor().text(), "\nn");
}

/// Shift goes down and up while the answering Enter is held: the compositor goes on repeating
/// Enter, because a modifier does not stop a repeat, and it is still that answer.
#[test]
fn a_modifier_change_does_not_forget_the_held_answer() {
    let (mut app, mut store) = refused_delete_prompt(true);
    app.event(&key(ENTER, 0), &mut store);
    let before = seen(&app);
    let shift = Modifiers::from_bits(SHIFT).unwrap();
    let none = Modifiers::from_bits(0).unwrap();
    for event in [
        key(LEFT_SHIFT, SHIFT),
        Event::ModifiersChanged { modifiers: shift },
        Event::KeyRepeat {
            serial: Serial(10),
            time_ns: 0,
            usage: KeyUsage(ENTER),
            modifiers: shift,
        },
        release(LEFT_SHIFT),
        Event::ModifiersChanged { modifiers: none },
        repeat(ENTER),
    ] {
        app.event(&event, &mut store);
        assert_eq!(seen(&app), before, "{event:?}");
    }
    held_then_released(&mut app, &mut store, ENTER, "shift");
}

/// Enter pressed while the picker is waited for, and still held when the picked file opens,
/// types nothing into it.
#[test]
fn an_enter_held_while_a_pick_was_waited_for_does_not_type_into_the_picked_file() {
    for text_events in [false, true] {
        for enter in [ENTER, KEYPAD_ENTER] {
            let mut store = MemStore::with(&[("notes", b"n")]);
            let mut app = app_with(&mut store);
            app.set_text_events(text_events);
            app.set_picker(true);
            app.open_other();
            let (_, serial) = app.take_pick_request().expect("a pick asked for");
            app.event(&key(enter, 0), &mut store);
            app.event(&repeat(enter), &mut store);
            assert!(app.awaiting().is_some(), "still waiting");
            let letter = store.pick("letter", b"l", false);
            app.picked(serial, &PickOutcome::Picked(letter), &mut store);
            assert_eq!(app.editor().text(), "l");
            held_then_released(&mut app, &mut store, enter, "the picked file");
        }
    }
}

/// Escape stopped the wait for the picker and is still held when a question or the name field
/// comes up: only a new press cancels it.
#[test]
fn an_escape_that_stopped_a_pick_does_not_cancel_what_comes_up_next() {
    for text_events in [false, true] {
        for renaming in [false, true] {
            let (mut app, mut store) = dirty(text_events);
            app.set_picker(true);
            app.open_other();
            assert!(app.awaiting().is_some());
            app.event(&key(ESCAPE, 0), &mut store);
            assert!(app.awaiting().is_none(), "the wait is over");
            escape_held_since_before(&mut app, &mut store, renaming);
        }
    }
}

/// The same for an Escape pressed in the editor, before anything asked.
#[test]
fn an_escape_held_since_before_a_question_does_not_cancel_it() {
    for text_events in [false, true] {
        for renaming in [false, true] {
            let (mut app, mut store) = dirty(text_events);
            app.event(&key(ESCAPE, 0), &mut store);
            escape_held_since_before(&mut app, &mut store, renaming);
        }
    }
}

/// With Escape held, a rename or the unsaved-changes question begins; the repeats leave it
/// and a new press cancels it.
fn escape_held_since_before(app: &mut App, store: &mut MemStore, renaming: bool) {
    if renaming {
        app.begin_rename();
    } else {
        app.open(name("todo"), store);
    }
    let asks = |app: &App| {
        (
            app.prompt().is_some(),
            app.rename_text().map(String::from),
            String::from(app.editor().text()),
        )
    };
    let field = renaming.then(|| String::from("notes"));
    for _ in 0..2 {
        assert_eq!(asks(app), (!renaming, field.clone(), String::from("n+")));
        app.event(&repeat(ESCAPE), store);
    }
    assert_eq!(asks(app), (!renaming, field, String::from("n+")));
    app.event(&release(ESCAPE), store);
    app.event(&key(ESCAPE, 0), store);
    assert_eq!(asks(app), (false, None, String::from("n+")));
}
