//! Host tests for the editor model, input mapping and view (#413), and the view's proportional
//! layout with soft wrap (#471).

use clean_slate_graphics::input::{AxisValue120, KeyState, KeyUsage, Modifiers, PointerButton};
use clean_slate_graphics::{BufferLayout, Event, Fixed24_8, PixelFormat, Point, Rect, Serial};
use clean_slate_raster::{pixel_at, visible_crc32, Canvas};

use super::*;
use crate::layout::RectExt;
use crate::quality::{QualityTier, Style};
use crate::reference::{self, EditorState};
use crate::tokens::{Rgba, CLEAN_SLATE_DARK};
use crate::widgets::WidgetState;

const THEME: &crate::tokens::Theme = &CLEAN_SLATE_DARK;

/// Advance of `c` in the editor's body face.
fn adv(c: char) -> i32 {
    crate::text::advance(THEME, THEME.type_scale.body, c) as i32
}

/// Measured width of `s` (no tabs) in the editor's body face.
fn w(s: &str) -> i32 {
    crate::text::measure(THEME, THEME.type_scale.body, s).width as i32
}

const SMALL: Limits = Limits {
    text_bytes: 4096,
    lines: 256,
    history_bytes: 2048,
    history_steps: 64,
};

fn editor_with(limits: Limits, text: &str) -> Editor<Vec<u8>> {
    let mut e = Editor::new(vec![0u8; limits.arena_bytes()], limits).unwrap();
    e.set_text(text).unwrap();
    check_index(&e);
    e
}

fn editor(text: &str) -> Editor<Vec<u8>> {
    editor_with(SMALL, text)
}

/// The line index matches a fresh scan of the text.
fn check_index(e: &Editor<Vec<u8>>) {
    let text = e.text();
    let expected: Vec<&str> = text.split('\n').collect();
    assert_eq!(e.line_count(), expected.len(), "line count for {text:?}");
    for (i, line) in expected.iter().enumerate() {
        let line = line.strip_suffix('\r').filter(|_| i + 1 < expected.len());
        let want = line.unwrap_or(expected[i]);
        assert_eq!(e.line(i), want, "line {i} of {text:?}");
    }
}

fn sel(e: &Editor<Vec<u8>>) -> Option<(usize, usize)> {
    e.selection().map(|r| (r.start, r.end))
}

// ---- buffer and line index ------------------------------------------------------------

#[test]
fn new_editor_is_one_empty_clean_line() {
    let e = Editor::new(vec![0u8; SMALL.arena_bytes()], SMALL).unwrap();
    assert_eq!((e.len(), e.line_count(), e.line(0)), (0, 1, ""));
    assert!(!e.is_dirty() && !e.can_undo() && !e.can_redo());
    assert_eq!(e.selection(), None);
}

#[test]
fn arena_smaller_than_the_limits_is_refused() {
    let short = vec![0u8; SMALL.arena_bytes() - 1];
    assert!(Editor::new(short, SMALL).is_err());
    let no_lines = Limits { lines: 0, ..SMALL };
    assert!(Editor::new(vec![0u8; SMALL.arena_bytes()], no_lines).is_err());
    assert_eq!(Limits::DOCUMENT.text_bytes, 1 << 20);
}

#[test]
fn inserts_keep_the_line_index() {
    let mut e = editor("ab\ncd");
    e.set_cursor(1, false);
    e.insert("X\nY\n").unwrap();
    assert_eq!(e.text(), "aX\nY\nb\ncd");
    check_index(&e);
    assert_eq!(e.cursor(), 5);
    e.move_cursor(Motion::DocEnd, false);
    e.insert("\n").unwrap();
    check_index(&e);
    assert_eq!(e.line_count(), 5);
    assert_eq!(e.line_of(0), 0);
    assert_eq!(e.line_of(3), 1);
    assert_eq!(e.line_of(e.len()), 4);
}

#[test]
fn deletes_across_lines_keep_the_line_index() {
    let mut e = editor("one\ntwo\nthree\nfour");
    e.set_cursor(2, false);
    e.set_cursor(10, true); // "e\ntwo\nth"
    assert_eq!(e.selected_text(), "e\ntwo\nth");
    assert!(e.backspace());
    assert_eq!(e.text(), "onree\nfour");
    check_index(&e);
    e.select_all();
    assert!(e.delete_forward());
    assert_eq!((e.text(), e.line_count()), ("", 1));
}

#[test]
fn crlf_is_one_unit_and_hidden_from_lines() {
    let mut e = editor("ab\r\ncd");
    assert_eq!((e.line(0), e.line(1)), ("ab", "cd"));
    e.move_cursor(Motion::LineEnd, false);
    assert_eq!(e.cursor(), 2);
    e.move_cursor(Motion::Right, false);
    assert_eq!(e.cursor(), 4);
    e.move_cursor(Motion::Left, false);
    assert_eq!(e.cursor(), 2);
    e.set_cursor(3, false); // between \r and \n
    assert_eq!(e.cursor(), 2);
    e.set_cursor(4, false);
    assert!(e.backspace());
    assert_eq!(e.text(), "abcd");
}

#[test]
fn moves_and_deletes_never_split_a_code_point() {
    let mut e = editor("aé日b");
    e.move_cursor(Motion::Right, false);
    e.move_cursor(Motion::Right, false);
    assert_eq!(e.cursor(), 3);
    e.move_cursor(Motion::Right, false);
    assert_eq!(e.cursor(), 6);
    assert!(e.backspace());
    assert_eq!(e.text(), "aéb");
    e.set_cursor(2, false); // inside é
    assert_eq!(e.cursor(), 1);
    assert!(e.delete_forward());
    assert_eq!(e.text(), "ab");
    assert_eq!(e.column_of(0, 2), 2);
}

#[test]
fn backspace_and_delete_at_the_edges_do_nothing() {
    let mut e = editor("ab");
    assert!(!e.backspace());
    e.move_cursor(Motion::DocEnd, false);
    assert!(!e.delete_forward());
    assert_eq!(e.revision(), 1);
    assert!(!e.is_dirty());
}

// ---- moves ----------------------------------------------------------------------------

#[test]
fn char_moves_collapse_a_selection_to_its_ends() {
    let mut e = editor("hello");
    e.set_cursor(1, false);
    e.set_cursor(4, true);
    e.move_cursor(Motion::Left, false);
    assert_eq!((e.cursor(), sel(&e)), (1, None));
    e.set_cursor(4, true);
    e.move_cursor(Motion::Right, false);
    assert_eq!((e.cursor(), sel(&e)), (4, None));
    e.move_cursor(Motion::DocStart, false);
    e.move_cursor(Motion::Left, false);
    assert_eq!(e.cursor(), 0);
    e.move_cursor(Motion::DocEnd, false);
    e.move_cursor(Motion::Right, false);
    assert_eq!(e.cursor(), 5);
}

#[test]
fn word_moves_stop_at_word_starts() {
    let mut e = editor("foo, bar_baz  qux\nnext");
    e.move_cursor(Motion::WordRight, false);
    assert_eq!(e.cursor(), 5); // "bar_baz"
    e.move_cursor(Motion::WordRight, false);
    assert_eq!(e.cursor(), 14); // "qux"
    e.move_cursor(Motion::WordRight, false);
    assert_eq!(e.cursor(), 18); // "next"
    e.move_cursor(Motion::WordRight, false);
    assert_eq!(e.cursor(), e.len());
    e.move_cursor(Motion::WordLeft, false);
    assert_eq!(e.cursor(), 18);
    e.move_cursor(Motion::WordLeft, false);
    assert_eq!(e.cursor(), 14);
    e.set_cursor(7, false); // inside bar_baz
    e.move_cursor(Motion::WordLeft, false);
    assert_eq!(e.cursor(), 5);
    e.move_cursor(Motion::WordLeft, false);
    assert_eq!(e.cursor(), 0);
    e.move_cursor(Motion::WordLeft, false);
    assert_eq!(e.cursor(), 0);
}

#[test]
fn vertical_moves_keep_the_goal_column_through_short_lines_and_tabs() {
    let mut e = editor("abcdefgh\nab\n\tcdefgh\nabcdefgh");
    e.set_cursor(6, false);
    e.move_cursor(Motion::Down, false);
    assert_eq!(e.cursor_line_col(), (1, 2));
    e.move_cursor(Motion::Down, false);
    // Line 2 is a tab (cols 0..4) then "cdefgh": col 6 is after "cd".
    assert_eq!(e.cursor_line_col(), (2, 6));
    e.move_cursor(Motion::Down, false);
    assert_eq!(e.cursor_line_col(), (3, 6));
    e.move_cursor(Motion::Down, false);
    assert_eq!(e.cursor(), e.len());
    e.move_cursor(Motion::Up, false);
    assert_eq!(e.cursor_line_col().0, 2);
    e.set_cursor(14, false); // line 2, col 2 would be inside the tab
    e.move_cursor(Motion::DocStart, false);
    e.move_cursor(Motion::Up, false);
    assert_eq!(e.cursor(), 0);
    // A goal inside a tab lands before the tab.
    e.set_cursor(2, false);
    e.move_cursor(Motion::Down, false);
    e.move_cursor(Motion::Down, false);
    assert_eq!(e.cursor_line_col(), (2, 0));
}

#[test]
fn page_home_end_and_document_moves() {
    let text: String = (0..20).map(|i| format!("line {i}\n")).collect();
    let mut e = editor(&text);
    e.set_cursor(2, false);
    e.move_cursor(Motion::PageDown(5), false);
    assert_eq!(e.cursor_line_col(), (5, 2));
    e.move_cursor(Motion::PageDown(100), false);
    assert_eq!(e.cursor(), e.len());
    e.move_cursor(Motion::PageUp(3), false);
    assert_eq!(e.cursor_line_col().0, 17);
    e.move_cursor(Motion::LineEnd, false);
    assert_eq!(e.cursor_line_col(), (17, 7));
    e.move_cursor(Motion::LineStart, false);
    assert_eq!(e.cursor_line_col(), (17, 0));
    e.move_cursor(Motion::PageUp(100), false);
    assert_eq!(e.cursor(), 0);
}

// ---- selection ------------------------------------------------------------------------

#[test]
fn selection_is_empty_backwards_or_across_lines() {
    let mut e = editor("first\nsecond\nthird");
    e.set_cursor(3, false);
    e.set_cursor(3, true);
    assert_eq!(e.selection(), None);
    assert_eq!(e.selected_text(), "");
    // Backwards: anchor after the cursor.
    e.set_cursor(10, false);
    e.move_cursor(Motion::WordLeft, true);
    e.move_cursor(Motion::Left, true);
    assert_eq!((e.cursor(), e.anchor()), (5, 10));
    assert_eq!(e.selected_text(), "\nseco");
    // Shrinking back through the anchor flips it forwards.
    e.move_cursor(Motion::Down, true);
    e.move_cursor(Motion::Down, true);
    assert!(e.cursor() > e.anchor());
    assert_eq!(e.selected_text(), "nd\nthird");
    e.select_all();
    assert_eq!((e.anchor(), e.cursor()), (0, e.len()));
    e.move_cursor(Motion::Left, false);
    assert_eq!((e.cursor(), e.selection()), (0, None));
}

#[test]
fn typing_replaces_a_backwards_selection() {
    let mut e = editor("hello world");
    e.set_cursor(11, false);
    e.set_cursor(6, true);
    e.type_text("there").unwrap();
    assert_eq!(e.text(), "hello there");
    assert_eq!((e.cursor(), e.selection()), (11, None));
    assert!(e.undo());
    assert_eq!(e.text(), "hello world");
    assert_eq!((e.cursor(), e.anchor()), (6, 11));
}

// ---- undo and redo --------------------------------------------------------------------

#[test]
fn typing_groups_by_word_and_undo_redo_walk_mixed_edits() {
    let mut e = editor("");
    for c in "hello big world".chars() {
        e.type_text(c.encode_utf8(&mut [0u8; 4])).unwrap();
    }
    e.backspace();
    e.backspace(); // "hello big wor"
    e.move_cursor(Motion::DocStart, false);
    e.insert(">> ").unwrap(); // paste
    e.set_cursor(3, false);
    e.set_cursor(8, true);
    e.type_text("HI").unwrap(); // replace "hello"
    assert_eq!(e.text(), ">> HI big wor");

    let states = [
        ">> hello big wor",
        "hello big wor",
        "hello big world",
        "hello big ",
        "hello ",
        "",
    ];
    for want in states {
        assert!(e.undo());
        assert_eq!(e.text(), want);
    }
    assert!(!e.undo());
    for want in states.iter().rev().skip(1) {
        assert!(e.redo());
        assert_eq!(e.text(), *want);
    }
    assert!(e.redo());
    assert_eq!(e.text(), ">> HI big wor");
    assert!(!e.redo());
}

#[test]
fn a_new_edit_drops_the_redo_tail() {
    let mut e = editor("");
    e.insert("one").unwrap();
    e.insert(" two").unwrap();
    e.undo();
    assert!(e.can_redo());
    e.insert(" three").unwrap();
    assert!(!e.can_redo());
    e.undo();
    assert_eq!(e.text(), "one");
}

#[test]
fn backspace_and_delete_runs_merge_and_restore_the_cursor() {
    let mut e = editor("abcdef");
    e.set_cursor(4, false);
    e.backspace();
    e.backspace();
    e.delete_forward();
    e.delete_forward();
    assert_eq!(e.text(), "ab");
    assert!(e.undo());
    assert_eq!((e.text(), e.cursor()), ("abef", 2));
    assert!(e.undo());
    assert_eq!((e.text(), e.cursor()), ("abcdef", 4));
    assert!(!e.undo());
    // A move ends the run.
    e.set_cursor(6, false);
    e.backspace();
    e.move_cursor(Motion::Left, false);
    e.move_cursor(Motion::Right, false);
    e.backspace();
    assert!(e.undo());
    assert_eq!(e.text(), "abcde");
}

#[test]
fn word_deletes_are_one_step() {
    let mut e = editor("alpha beta gamma");
    e.move_cursor(Motion::DocEnd, false);
    assert!(e.delete_word_back());
    assert_eq!(e.text(), "alpha beta ");
    e.move_cursor(Motion::DocStart, false);
    assert!(e.delete_word_forward());
    assert_eq!(e.text(), "beta ");
    e.undo();
    e.undo();
    assert_eq!(e.text(), "alpha beta gamma");
}

#[test]
fn dirty_follows_the_saved_state_through_undo() {
    let mut e = editor("saved");
    assert!(!e.is_dirty());
    let r0 = e.revision();
    e.move_cursor(Motion::DocEnd, false);
    e.type_text("!").unwrap();
    assert!(e.is_dirty());
    assert_eq!(e.revision(), r0 + 1);
    e.undo();
    assert!(!e.is_dirty());
    e.redo();
    assert!(e.is_dirty());
    e.mark_saved();
    assert!(!e.is_dirty());
    // Typing after a save is a new step, so undo returns to the saved text, not past it.
    e.type_text("?").unwrap();
    e.undo();
    assert_eq!(e.text(), "saved!");
    assert!(!e.is_dirty());
    assert!(e.revision() > r0 + 3);
}

#[test]
fn history_drops_the_oldest_steps_when_full() {
    let limits = Limits {
        history_bytes: 16,
        history_steps: 3,
        ..SMALL
    };
    let mut e = editor_with(limits, "");
    for word in ["aaaa", "bbbb", "cccc", "dddd", "eeeeeeeeeeee"] {
        e.insert(word).unwrap();
    }
    // The 12-byte step leaves room for one 4-byte step in 16 bytes.
    assert!(e.undo());
    assert!(e.undo());
    assert_eq!(e.text(), "aaaabbbbcccc");
    assert!(!e.undo());
    assert!(e.is_dirty());
    e.redo();
    e.redo();
    assert_eq!(e.text(), "aaaabbbbccccddddeeeeeeeeeeee");
}

#[test]
fn an_edit_bigger_than_the_history_cannot_be_undone() {
    let limits = Limits {
        history_bytes: 8,
        ..SMALL
    };
    let mut e = editor_with(limits, "");
    e.insert("ab").unwrap();
    e.insert("0123456789").unwrap();
    assert_eq!(e.text(), "ab0123456789");
    assert!(!e.can_undo());
    assert!(e.is_dirty());
    e.insert("c").unwrap();
    assert!(e.undo());
    assert_eq!(e.text(), "ab0123456789");
    assert!(e.is_dirty());
}

// ---- caps -----------------------------------------------------------------------------

#[test]
fn the_size_cap_refuses_an_insert_and_changes_nothing() {
    let limits = Limits {
        text_bytes: 8,
        lines: 3,
        ..SMALL
    };
    let mut e = editor_with(limits, "abcdef");
    e.move_cursor(Motion::DocEnd, false);
    let rev = e.revision();
    assert_eq!(e.type_text("xyz"), Err(EditError::TooLarge));
    assert_eq!(
        (e.text(), e.revision(), e.is_dirty()),
        ("abcdef", rev, false)
    );
    e.type_text("xy").unwrap();
    assert_eq!(e.len(), 8);
    // Replacing a selection only counts the net growth.
    e.set_cursor(0, true);
    e.type_text("\n\n").unwrap();
    assert_eq!(e.line_count(), 3);
    assert_eq!(e.type_text("\n"), Err(EditError::TooManyLines));
    assert_eq!(
        editor_with(limits, "").set_text("123456789"),
        Err(EditError::TooLarge)
    );
    assert_eq!(
        editor_with(limits, "").set_text("\n\n\n"),
        Err(EditError::TooManyLines)
    );
}

#[test]
fn set_text_resets_cursor_history_and_dirty() {
    let mut e = editor("old");
    e.insert("x").unwrap();
    e.set_text("new\ntext").unwrap();
    check_index(&e);
    assert_eq!((e.cursor(), e.selection(), e.is_dirty()), (0, None, false));
    assert!(!e.can_undo());
}

// ---- input mapping --------------------------------------------------------------------

fn mods(bits: u16) -> Modifiers {
    Modifiers::from_bits(bits).unwrap()
}

fn press(usage: u16, bits: u16) -> Event {
    Event::Key {
        serial: Serial(1),
        time_ns: 0,
        usage: KeyUsage(usage),
        state: KeyState::Pressed,
        modifiers: mods(bits),
    }
}

fn repeat(usage: u16, bits: u16) -> Event {
    Event::KeyRepeat {
        serial: Serial(1),
        time_ns: 0,
        usage: KeyUsage(usage),
        modifiers: mods(bits),
    }
}

fn typed(text: &str) -> Event {
    Event::Text {
        serial: Serial(1),
        time_ns: 0,
        text: clean_slate_graphics::input::TextRun::new(text).unwrap(),
    }
}

fn motion(x: i32, y: i32) -> Event {
    Event::PointerMotion {
        time_ns: 0,
        x: Fixed24_8(x << 8),
        y: Fixed24_8(y << 8),
    }
}

fn button(pressed: bool) -> Event {
    Event::PointerButton {
        serial: Serial(1),
        time_ns: 0,
        button: PointerButton::Left,
        state: if pressed {
            KeyState::Pressed
        } else {
            KeyState::Released
        },
    }
}

const SHIFT: u16 = Modifiers::SHIFT;
const CTRL: u16 = Modifiers::CTRL;

fn view(height: u32) -> EditorView {
    EditorView::new(
        THEME,
        Rect {
            x: 10,
            y: 20,
            width: 400,
            height,
        },
    )
}

#[test]
fn keys_and_text_events_drive_the_model() {
    let mut e = editor("");
    let mut v = view(200);
    let mut input = EditorInput::new(true);
    let mut send = |e: &mut Editor<Vec<u8>>, ev: Event| input.event(e, &mut v, &ev);
    assert_eq!(send(&mut e, typed("hi")), Response::Edited);
    // With text events a printable key press types nothing itself.
    assert_eq!(send(&mut e, press(0x04, 0)), Response::Ignored);
    assert_eq!(send(&mut e, press(0x28, 0)), Response::Edited); // Enter
    assert_eq!(send(&mut e, press(0x2B, 0)), Response::Edited); // Tab
    assert_eq!(send(&mut e, typed("x")), Response::Edited);
    assert_eq!(e.text(), "hi\n\tx");
    assert_eq!(send(&mut e, press(0x50, SHIFT)), Response::Moved); // Shift-Left
    assert_eq!(e.selected_text(), "x");
    assert_eq!(send(&mut e, repeat(0x50, SHIFT)), Response::Moved);
    assert_eq!(e.selected_text(), "\tx");
    assert_eq!(send(&mut e, press(0x2A, 0)), Response::Edited); // Backspace
    assert_eq!(e.text(), "hi\n");
    assert_eq!(send(&mut e, press(0x04, CTRL)), Response::Moved); // Ctrl-A
    assert_eq!(e.selected_text(), "hi\n");
    assert_eq!(send(&mut e, press(0x4C, 0)), Response::Edited); // Delete
    assert_eq!(e.text(), "");
    assert_eq!(send(&mut e, press(0x1D, CTRL)), Response::Edited); // Ctrl-Z
    assert_eq!(e.text(), "hi\n");
    assert_eq!(send(&mut e, press(0x1C, CTRL)), Response::Edited); // Ctrl-Y
    assert_eq!(e.text(), "");
    assert_eq!(send(&mut e, press(0x1D, CTRL | SHIFT)), Response::Moved); // nothing to redo
    assert_eq!(send(&mut e, press(0x16, CTRL)), Response::Save);
    assert_eq!(send(&mut e, repeat(0x16, CTRL)), Response::Ignored);
    assert_eq!(send(&mut e, press(0x29, 0)), Response::Ignored); // Escape
    assert_eq!(send(&mut e, press(0x2B, SHIFT)), Response::Ignored); // Shift-Tab
}

#[test]
fn without_text_events_printable_keys_use_the_us_layout() {
    let mut e = editor("");
    let mut v = view(200);
    let mut input = EditorInput::new(false);
    input.event(&mut e, &mut v, &press(0x04, SHIFT));
    input.event(&mut e, &mut v, &press(0x05, 0));
    input.event(&mut e, &mut v, &repeat(0x05, 0));
    input.event(&mut e, &mut v, &press(0x2C, 0));
    assert_eq!(e.text(), "Abb ");
    assert_eq!(
        input.event(&mut e, &mut v, &press(0x06, CTRL)),
        Response::Ignored
    );
}

#[test]
fn ctrl_word_keys_and_ctrl_home_end() {
    let mut e = editor("one two\nthree");
    let mut v = view(200);
    let mut input = EditorInput::new(true);
    input.event(&mut e, &mut v, &press(0x4F, CTRL));
    assert_eq!(e.cursor(), 4);
    input.event(&mut e, &mut v, &press(0x4D, CTRL));
    assert_eq!(e.cursor(), e.len());
    input.event(&mut e, &mut v, &press(0x2A, CTRL));
    assert_eq!(e.text(), "one two\n");
    input.event(&mut e, &mut v, &press(0x4A, CTRL));
    input.event(&mut e, &mut v, &press(0x4C, CTRL));
    assert_eq!(e.text(), "two\n");
}

#[test]
fn the_size_cap_is_reported_by_input() {
    let limits = Limits {
        text_bytes: 2,
        ..SMALL
    };
    let mut e = editor_with(limits, "ab");
    let mut v = view(200);
    let mut input = EditorInput::new(true);
    assert_eq!(
        input.event(&mut e, &mut v, &typed("c")),
        Response::Refused(EditError::TooLarge)
    );
}

#[test]
fn click_places_the_cursor_and_drag_or_shift_click_selects() {
    let mut e = editor("hello\nworld\n");
    let mut v = view(200);
    let text = v.layout(&e).text;
    let lh = v.line_height() as i32;
    let mut input = EditorInput::new(true);
    // Click in the right half of 'l' (col 3) on line 1 lands after it: x is measured.
    input.event(
        &mut e,
        &mut v,
        &motion(text.x + w("wor") + adv('l') - 1, text.y + lh + 2),
    );
    assert_eq!(input.event(&mut e, &mut v, &button(true)), Response::Moved);
    assert_eq!(e.cursor_line_col(), (1, 4));
    assert!(input.dragging());
    // The left half of 'e' is before it.
    input.event(&mut e, &mut v, &motion(text.x + w("h") + 1, text.y + 2));
    assert_eq!(e.selected_text(), "ello\nworl");
    input.event(&mut e, &mut v, &button(false));
    assert!(!input.dragging());
    // Motion without a held button does nothing.
    assert_eq!(
        input.event(&mut e, &mut v, &motion(text.x, text.y)),
        Response::Ignored
    );
    // Past the end of a line, the cursor lands at the line end.
    input.event(&mut e, &mut v, &motion(text.x + 300, text.y + 2));
    input.event(&mut e, &mut v, &button(true));
    input.event(&mut e, &mut v, &button(false));
    assert_eq!(e.cursor(), 5);
    // Shift-click extends from the anchor.
    input.event(&mut e, &mut v, &press(0xE1, SHIFT));
    input.event(&mut e, &mut v, &motion(text.x, text.y + lh + 2));
    input.event(&mut e, &mut v, &button(true));
    assert_eq!(e.selected_text(), "\n");
    // A click outside the view is not the editor's.
    input.event(&mut e, &mut v, &button(false));
    input.event(&mut e, &mut v, &motion(0, 0));
    assert_eq!(
        input.event(&mut e, &mut v, &button(true)),
        Response::Ignored
    );
}

#[test]
fn wheel_scrolls_the_view_and_reset_ends_a_drag() {
    let text: String = (0..50).map(|i| format!("{i}\n")).collect();
    let mut e = editor(&text);
    let mut v = view(120);
    let mut input = EditorInput::new(true);
    let wheel = |n: i32| Event::PointerAxis {
        time_ns: 0,
        vertical: AxisValue120(n * 120),
        horizontal: AxisValue120(0),
    };
    assert_eq!(input.event(&mut e, &mut v, &wheel(2)), Response::Moved);
    assert_eq!(v.top_line(), 6);
    assert_eq!(input.event(&mut e, &mut v, &wheel(-5)), Response::Moved);
    assert_eq!(v.top_line(), 0);
    assert_eq!(input.event(&mut e, &mut v, &wheel(-1)), Response::Ignored);
    input.event(&mut e, &mut v, &motion(50, 40));
    input.event(&mut e, &mut v, &button(true));
    assert!(input.dragging());
    input.event(&mut e, &mut v, &Event::InputReset);
    assert!(!input.dragging());
}

// ---- view -----------------------------------------------------------------------------

#[test]
fn view_follows_the_cursor_down_up_and_into_wrapped_rows() {
    let text: String = (0..40).map(|i| format!("{i:02} words\n")).collect();
    let mut e = editor(&text);
    let mut v = view(120);
    let rows = v.rows(&e) as usize;
    assert_eq!(rows, (120 - 16) / v.line_height() as usize);
    e.set_cursor(e.line_range(30).start, false);
    assert!(v.follow_cursor(&mut e));
    assert_eq!(v.top_line(), 31 - rows);
    assert!(v.cursor_rect(&e).is_some());
    assert!(!v.follow_cursor(&mut e));
    e.move_cursor(Motion::DocStart, false);
    v.follow_cursor(&mut e);
    assert_eq!((v.top_line(), v.top_row()), (0, 0));
    // A line wider than the view wraps instead of scrolling sideways: the cursor at its end
    // is on its last row, inside the text area.
    let long = "word ".repeat(60);
    let mut e = editor(&format!("{text}{long}"));
    e.move_cursor(Motion::DocEnd, false);
    v.follow_cursor(&mut e);
    let last = e.line_count() - 1;
    let wrapped = v.line_rows(&e, last);
    assert!(
        wrapped > rows as u32,
        "the long line takes more rows than fit"
    );
    assert_eq!(v.cursor_row(&e), (last, wrapped - 1));
    assert_eq!((v.top_line(), v.top_row()), (last, wrapped - rows as u32));
    let text_rect = v.layout(&e).text;
    let rect = v.cursor_rect(&e).unwrap();
    assert!(rect.x >= text_rect.x && rect.right() <= text_rect.right());
    assert_eq!(
        rect.y,
        text_rect.y + (rows as i32 - 1) * v.line_height() as i32
    );
    // Scrolling away hides the cursor rect without moving the cursor; scrolling back stops
    // with the last page full.
    let end = e.cursor();
    v.scroll_by(&mut e, -1000);
    assert_eq!((v.top_line(), v.top_row()), (0, 0));
    assert_eq!(v.cursor_rect(&e), None);
    v.scroll_by(&mut e, 1000);
    assert_eq!((v.top_line(), v.top_row()), (last, wrapped - rows as u32));
    assert_eq!(e.cursor(), end);
    // Scrolling by one row steps inside the wrapped line.
    v.scroll_by(&mut e, -1);
    assert_eq!(
        (v.top_line(), v.top_row()),
        (last, wrapped - rows as u32 - 1)
    );
}

#[test]
fn follow_cursor_clamps_after_the_text_shrinks() {
    let text: String = (0..40).map(|i| format!("{i}\n")).collect();
    let mut e = editor(&text);
    let mut v = view(120);
    e.move_cursor(Motion::DocEnd, false);
    v.follow_cursor(&mut e);
    assert!(v.top_line() > 0);
    e.set_text("short").unwrap();
    v.follow_cursor(&mut e);
    assert_eq!((v.top_line(), v.top_row()), (0, 0));
}

#[test]
fn gutter_widens_with_the_line_count() {
    let e = editor("a");
    let v = view(200).with_gutter(true);
    let narrow = v.layout(&e).gutter.unwrap().width;
    let cell = adv('0') as u32;
    assert_eq!(narrow, 3 * cell + 2 * THEME.spacing.sm);
    let many: String = "\n".repeat(1200);
    let limits = Limits {
        lines: 2000,
        ..SMALL
    };
    let e = editor_with(limits, &many);
    assert_eq!(v.layout(&e).gutter.unwrap().width, narrow + cell);
    assert!(view(200).layout(&e).gutter.is_none());
}

// ---- painting and references ----------------------------------------------------------

struct Frame {
    bytes: Vec<u8>,
    layout: BufferLayout,
}

impl Frame {
    fn new(width: u32, height: u32) -> Self {
        let layout = BufferLayout::packed(width, height, PixelFormat::Xrgb8888).unwrap();
        Self {
            bytes: vec![0u8; layout.byte_len()],
            layout,
        }
    }

    fn canvas(&mut self) -> Canvas<'_> {
        Canvas::new(&mut self.bytes, self.layout).unwrap()
    }

    fn rgb(&self, p: Point) -> Rgba {
        let [b, g, r, _] = pixel_at(&self.bytes, self.layout, p.x as u32, p.y as u32).unwrap();
        Rgba::rgb(r, g, b)
    }

    fn crc(&self) -> u32 {
        visible_crc32(&self.bytes, self.layout).unwrap()
    }
}

fn render(state: EditorState) -> Frame {
    let size = reference::EDITOR_SIZE;
    let mut frame = Frame::new(size.width, size.height);
    reference::render_editor(&mut frame.canvas(), THEME, QualityTier::Q0, state);
    frame
}

#[test]
fn editor_reference_probes_hold_in_every_state() {
    let mut crcs = Vec::new();
    for state in EditorState::ALL {
        let frame = render(state);
        for probe in reference::editor_probes(THEME, state) {
            assert_eq!(
                frame.rgb(probe.at),
                probe.expected,
                "{}: {} at {:?}",
                state.name(),
                probe.name,
                probe.at
            );
        }
        crcs.push(frame.crc());
    }
    crcs.sort_unstable();
    crcs.dedup();
    assert_eq!(
        crcs.len(),
        EditorState::ALL.len(),
        "every state renders differently"
    );
    let scrolled = reference::editor_view(THEME, EditorState::Scrolled);
    assert!(scrolled.top_line() > 0);
    assert_eq!(
        reference::editor_view(THEME, EditorState::Cursor).top_line(),
        0
    );
}

#[test]
fn paint_stays_inside_the_bounds_and_hides_the_cursor_unfocused() {
    let mut e = editor("abc\ndef");
    e.set_cursor(1, false);
    let mut frame = Frame::new(200, 100);
    let bounds = Rect {
        x: 20,
        y: 10,
        width: 120,
        height: 60,
    };
    let v = EditorView::new(THEME, bounds);
    let style = Style::new(THEME, QualityTier::Q0);
    v.paint(&mut frame.canvas(), style, &e, WidgetState::REST);
    let black = Rgba::rgb(0, 0, 0);
    for p in [
        Point { x: 19, y: 30 },
        Point { x: 140, y: 30 },
        Point { x: 50, y: 70 },
    ] {
        assert_eq!(frame.rgb(p), black, "outside at {p:?}");
    }
    let cursor = v.cursor_rect(&e).unwrap();
    let at = Point {
        x: cursor.x,
        y: cursor.y + 1,
    };
    assert_eq!(frame.rgb(at), THEME.palette.surface_sunken);
    v.paint(&mut frame.canvas(), style, &e, WidgetState::FOCUSED);
    assert_eq!(frame.rgb(at), THEME.palette.focus_ring);
}

#[test]
fn unfocused_selection_uses_the_raised_surface() {
    let mut e = editor("abcdef");
    e.set_cursor(0, false);
    e.set_cursor(4, true);
    let mut frame = Frame::new(200, 60);
    let v = EditorView::new(
        THEME,
        Rect {
            x: 0,
            y: 0,
            width: 200,
            height: 60,
        },
    );
    let style = Style::new(THEME, QualityTier::Q0);
    let text = v.layout(&e).text;
    let at = Point {
        x: text.x + 12,
        y: text.y + 1,
    };
    v.paint(&mut frame.canvas(), style, &e, WidgetState::REST);
    assert_eq!(frame.rgb(at), THEME.palette.surface_raised);
    v.paint(&mut frame.canvas(), style, &e, WidgetState::FOCUSED);
    assert_eq!(frame.rgb(at), THEME.palette.selection);
}

// ---- clipboard (#457) -------------------------------------------------------------------

#[test]
fn copy_returns_the_selection_and_changes_nothing() {
    let mut e = editor("one\ntwo\nthree");
    assert_eq!(e.copy(), "", "nothing selected");
    let revision = e.revision();
    // A multi-line selection made backwards (cursor before anchor).
    e.set_cursor(9, false);
    e.set_cursor(2, true);
    assert_eq!(e.copy(), "e\ntwo\nt");
    assert_eq!(e.revision(), revision);
    assert_eq!(sel(&e), Some((2, 9)));
    assert!(!e.is_dirty());
}

#[test]
fn cut_takes_the_selection_and_deletes_it_as_one_step() {
    let mut e = editor("alpha\r\nbeta\ngamma");
    e.set_cursor(3, false);
    e.set_cursor(13, true);
    let mut taken = String::new();
    assert!(e.cut(|text| taken.push_str(text)));
    assert_eq!(taken, "ha\r\nbeta\ng");
    assert_eq!(e.text(), "alpamma");
    assert_eq!((e.cursor(), e.selection()), (3, None));
    check_index(&e);
    assert!(e.is_dirty());
    assert!(e.undo());
    assert_eq!(e.text(), "alpha\r\nbeta\ngamma");
    check_index(&e);
    assert!(!e.is_dirty());
}

#[test]
fn cut_with_nothing_selected_does_nothing() {
    let mut e = editor("abc");
    e.set_cursor(1, false);
    let mut called = false;
    assert!(!e.cut(|_| called = true));
    assert!(!called);
    assert_eq!(e.text(), "abc");
    assert!(!e.can_undo());
}

#[test]
fn paste_replaces_the_selection_as_one_undo_step() {
    let mut e = editor("hello world");
    e.set_cursor(6, false);
    e.set_cursor(11, true);
    e.paste("there\nand\r\nhere").unwrap();
    assert_eq!(e.text(), "hello there\nand\r\nhere");
    assert_eq!(e.cursor(), e.len());
    assert_eq!(e.line_count(), 3);
    check_index(&e);
    assert!(e.undo());
    assert_eq!(e.text(), "hello world");
    check_index(&e);
    assert!(e.redo());
    assert_eq!(e.text(), "hello there\nand\r\nhere");
    // Pasting nothing keeps the text and the selection.
    e.select_all();
    let revision = e.revision();
    e.paste("").unwrap();
    assert_eq!(e.revision(), revision);
    assert_eq!(sel(&e), Some((0, e.len())));
}

#[test]
fn copy_cut_and_paste_move_text_between_editors() {
    let mut from = editor("first line\nsecond line\nthird");
    let mut to = editor("[]");
    from.set_cursor(6, false);
    from.set_cursor(17, true);
    let mut clip = String::new();
    clip.push_str(from.copy());
    to.set_cursor(1, false);
    to.paste(&clip).unwrap();
    assert_eq!(to.text(), "[line\nsecond]");
    let mut cut = String::new();
    assert!(from.cut(|t| cut.push_str(t)));
    assert_eq!(cut, clip);
    assert_eq!(from.text(), "first  line\nthird");
    check_index(&to);
    check_index(&from);
}

#[test]
fn paste_at_the_byte_limit_is_exact_and_past_it_refused_whole() {
    let limits = Limits {
        text_bytes: 16,
        lines: 4,
        history_bytes: 64,
        history_steps: 8,
    };
    let mut e = editor_with(limits, "0123456789");
    e.set_cursor(10, false);
    // Seven bytes would make 17: refused, nothing inserted, not trimmed.
    assert_eq!(e.paste("abcdefg"), Err(EditError::TooLarge));
    assert_eq!(e.text(), "0123456789");
    assert!(!e.can_undo());
    // Six bytes make exactly 16.
    e.paste("abcdef").unwrap();
    assert_eq!(e.len(), 16);
    assert_eq!(e.paste("x"), Err(EditError::TooLarge));
    // Replacing a selection counts what it removes.
    e.set_cursor(0, false);
    e.set_cursor(4, true);
    e.paste("WXYZ").unwrap();
    assert_eq!(e.text(), "WXYZ456789abcdef");
    // A multi-byte character that would straddle the limit is refused too.
    e.set_cursor(16, false);
    assert_eq!(e.paste("\u{e9}"), Err(EditError::TooLarge));
}

#[test]
fn paste_past_the_line_limit_is_refused_whole() {
    let limits = Limits {
        text_bytes: 256,
        lines: 3,
        history_bytes: 256,
        history_steps: 8,
    };
    let mut e = editor_with(limits, "a\nb");
    assert_eq!(e.paste("\n\n"), Err(EditError::TooManyLines));
    assert_eq!(e.text(), "a\nb");
    e.set_cursor(3, false);
    e.paste("\nc").unwrap();
    assert_eq!(e.text(), "a\nb\nc");
    assert_eq!(e.line_count(), 3);
    // Replacing a selection that holds a newline frees its line.
    e.set_cursor(1, false);
    e.set_cursor(2, true);
    e.paste("\n").unwrap();
    assert_eq!(e.line_count(), 3);
    check_index(&e);
}

// ---- preedit (#472) -------------------------------------------------------------------------

fn preedit_event(text: Option<&str>) -> Event {
    Event::Preedit {
        serial: Serial(1),
        time_ns: 0,
        text: text.map(|t| clean_slate_graphics::input::TextRun::new(t).unwrap()),
    }
}

#[test]
fn preedit_is_not_text_history_or_revision() {
    let mut e = editor("abc");
    e.set_cursor(1, false);
    let revision = e.revision();
    assert!(e.set_preedit("^"));
    assert_eq!(e.preedit(), "^");
    assert_eq!(e.text(), "abc");
    assert_eq!(e.revision(), revision);
    assert!(!e.can_undo());
    assert!(!e.is_dirty());
    assert_eq!(e.cursor(), 1);
    // A new preedit replaces the old one.
    assert!(e.set_preedit("\u{a8}"));
    assert_eq!(e.preedit(), "\u{a8}");
    e.clear_preedit();
    assert_eq!(e.preedit(), "");
    assert!(e.set_preedit("x"));
    assert!(e.set_preedit(""), "empty clears");
    assert_eq!(e.preedit(), "");
    assert_eq!(e.revision(), revision);
}

#[test]
fn preedit_bounds_and_control_characters_are_refused() {
    let mut e = editor("");
    let full = "\u{fc}".repeat(PREEDIT_MAX_BYTES / 2);
    assert!(e.set_preedit(&full));
    assert_eq!(e.preedit(), full);
    assert!(!e.set_preedit(&"x".repeat(PREEDIT_MAX_BYTES + 1)));
    assert_eq!(e.preedit(), full, "a refused preedit changes nothing");
    for bad in ["\n", "a\tb", "\u{1b}"] {
        assert!(!e.set_preedit(bad), "{bad:?}");
    }
    // Opening a file drops the preedit.
    e.set_text("new").unwrap();
    assert_eq!(e.preedit(), "");
}

#[test]
fn preedit_then_commit_inserts_at_the_cursor_as_typing() {
    let mut e = editor("ab\ncd");
    let mut v = view(200);
    let mut input = EditorInput::new(true);
    e.set_cursor(4, false); // between c and d
    let mut send = |e: &mut Editor<Vec<u8>>, ev: Event| input.event(e, &mut v, &ev);
    assert_eq!(send(&mut e, preedit_event(Some("^"))), Response::Moved);
    assert_eq!(e.preedit(), "^");
    assert_eq!(e.text(), "ab\ncd");
    assert_eq!(send(&mut e, preedit_event(None)), Response::Moved);
    assert_eq!(send(&mut e, typed("\u{ea}")), Response::Edited);
    assert_eq!(e.text(), "ab\nc\u{ea}d");
    assert_eq!(e.preedit(), "");
    assert_eq!(e.cursor(), 4 + "\u{ea}".len());
    // The commit and the typing after it are one undo step, as plain typing is.
    assert_eq!(send(&mut e, typed("x")), Response::Edited);
    assert!(e.undo());
    assert_eq!(e.text(), "ab\ncd");
    assert!(!e.can_undo(), "the preedit left nothing in the history");
}

#[test]
fn a_commit_replaces_the_selection_present_when_the_preedit_started() {
    let mut e = editor("one two\nthree");
    let mut v = view(200);
    let mut input = EditorInput::new(true);
    e.set_cursor(4, false);
    e.set_cursor(11, true); // "two\nthr"
    let mut send = |e: &mut Editor<Vec<u8>>, ev: Event| input.event(e, &mut v, &ev);
    send(&mut e, preedit_event(Some("\u{b4}")));
    assert_eq!(
        e.selected_text(),
        "two\nthr",
        "the selection stays while composing"
    );
    send(&mut e, preedit_event(None));
    send(&mut e, typed("\u{e9}"));
    assert_eq!(e.text(), "one \u{e9}ee");
    assert_eq!(e.line_count(), 1);
    assert_eq!(e.selection(), None);
    assert!(e.undo());
    assert_eq!(e.text(), "one two\nthree");
    check_index(&e);
}

#[test]
fn a_text_without_a_clear_still_removes_the_preedit() {
    let mut e = editor("");
    let mut v = view(200);
    let mut input = EditorInput::new(true);
    input.event(&mut e, &mut v, &preedit_event(Some("~")));
    input.event(&mut e, &mut v, &typed("\u{f1}"));
    assert_eq!(e.text(), "\u{f1}");
    assert_eq!(e.preedit(), "");
}

#[test]
fn backspace_and_escape_with_a_preedit_only_cancel() {
    let mut e = editor("abc");
    let mut v = view(200);
    let mut input = EditorInput::new(true);
    e.set_cursor(3, false);
    let mut send = |e: &mut Editor<Vec<u8>>, ev: Event| input.event(e, &mut v, &ev);
    for usage in [0x2A, 0x29] {
        send(&mut e, preedit_event(Some("^")));
        assert_eq!(send(&mut e, press(usage, 0)), Response::Moved);
        assert_eq!(e.text(), "abc", "{usage:#x} deleted nothing");
        send(&mut e, preedit_event(None));
    }
    // Without a preedit Backspace deletes as before.
    assert_eq!(send(&mut e, press(0x2A, 0)), Response::Edited);
    assert_eq!(e.text(), "ab");
}

#[test]
fn focus_loss_and_input_reset_drop_the_preedit() {
    let mut e = editor("");
    let mut v = view(200);
    let mut input = EditorInput::new(true);
    for reset in [Event::InputReset, Event::KeyboardFocus { surface: None }] {
        input.event(&mut e, &mut v, &preedit_event(Some("^")));
        input.event(&mut e, &mut v, &reset);
        assert_eq!(e.preedit(), "");
    }
}

fn paint_focused(e: &Editor<Vec<u8>>, v: &EditorView) -> Frame {
    let mut frame = Frame::new(420, 140);
    v.paint(
        &mut frame.canvas(),
        Style::new(THEME, QualityTier::Q0),
        e,
        WidgetState::FOCUSED,
    );
    frame
}

#[test]
fn the_view_draws_the_preedit_marked_at_the_cursor_and_moves_the_rest() {
    let mut e = editor("ab\ncd");
    e.set_cursor(4, false); // between c and d
    let v = view(120);
    let before = v.cursor_rect(&e).unwrap();
    let plain = paint_focused(&e, &v);
    e.set_preedit("^");
    let marked = paint_focused(&e, &v);
    let shift = adv('^');
    let caret = v.cursor_rect(&e).unwrap();
    assert_eq!(
        caret.x,
        before.x + shift,
        "the cursor bar sits after the preedit"
    );
    assert_eq!(caret.y, before.y);
    let p = &THEME.palette;
    // The underline is under the preedit column, not under the text before it.
    let underline_y = caret.y + caret.height as i32 - 1;
    let at = |x: i32| Point { x, y: underline_y };
    assert_eq!(marked.rgb(at(before.x + 1)), p.accent_magenta);
    assert_eq!(marked.rgb(at(before.x - 2)), p.surface_sunken);
    assert_ne!(p.accent_magenta, p.selection, "distinct from the selection");
    assert_ne!(p.accent_magenta, p.focus_ring, "distinct from the cursor");
    // The 'd' after the cursor moved right by the preedit's advance: where it was now
    // holds '^'. The inner columns of its advance carry no neighbour's ink.
    let cell_pixels = |f: &Frame, x0: i32| -> Vec<Rgba> {
        let mut out = Vec::new();
        for dx in 1..adv('d') - 1 {
            for dy in 2..caret.height as i32 - 3 {
                out.push(f.rgb(Point {
                    x: x0 + dx,
                    y: caret.y + dy,
                }));
            }
        }
        out
    };
    let d_plain = cell_pixels(&plain, before.x);
    assert_eq!(
        cell_pixels(&marked, caret.x),
        d_plain,
        "d is drawn the preedit's width right"
    );
    assert_ne!(
        cell_pixels(&marked, before.x),
        d_plain,
        "the preedit sits where d was"
    );
    // Clearing restores the plain render.
    e.clear_preedit();
    assert_eq!(paint_focused(&e, &v).crc(), plain.crc());
}

#[test]
fn a_preedit_with_a_selection_keeps_the_selection_on_its_side() {
    let mut e = editor("abcdef");
    e.set_cursor(1, false);
    e.set_cursor(3, true); // "bc", the cursor at its end
    let v = view(120);
    e.set_preedit("~");
    let frame = paint_focused(&e, &v);
    let caret = v.cursor_rect(&e).unwrap();
    let p = &THEME.palette;
    // Row tops are ink-free: the selection wash over c, none over the preedit.
    let top = caret.y + 1;
    let preedit_x = caret.x - adv('~') + 1;
    assert_eq!(
        frame.rgb(Point {
            x: preedit_x - 3,
            y: top
        }),
        p.selection
    );
    assert_eq!(
        frame.rgb(Point {
            x: preedit_x,
            y: top
        }),
        p.surface_sunken
    );
}

// ---- proportional layout and soft wrap (#471) ---------------------------------------------

/// A view whose text area is exactly `text_width` pixels wide (no gutter).
fn wrap_view(text_width: i32) -> EditorView {
    EditorView::new(
        THEME,
        Rect {
            x: 0,
            y: 0,
            width: text_width as u32 + 2 * THEME.spacing.sm,
            height: 400,
        },
    )
}

/// The rows line `line` wraps into, as text.
fn rows_of<'e>(v: &EditorView, e: &'e Editor<Vec<u8>>, line: usize) -> Vec<&'e str> {
    (0..v.line_rows(e, line))
        .map(|r| &e.text()[v.row_range(e, line, r).unwrap()])
        .collect()
}

/// Wrap invariants: rows tile the line, each row's ink fits the width unless it is one
/// character, and a row ends inside a word only when that word alone is wider than the row.
fn check_wrap(v: &EditorView, e: &Editor<Vec<u8>>, line: usize, width: i32) {
    let rows = rows_of(v, e, line);
    assert_eq!(rows.concat(), e.line(line), "rows tile line {line}");
    for (i, row) in rows.iter().enumerate() {
        let ink = row.trim_end_matches([' ', '\t']);
        assert!(
            w(ink) <= width || ink.chars().count() == 1,
            "row {i} {row:?} is {} px, wider than {width}",
            w(ink)
        );
        let Some(next) = rows.get(i + 1) else {
            continue;
        };
        if !row.ends_with([' ', '\t']) {
            let word = row.rsplit([' ', '\t']).next().unwrap();
            let rest = next.split([' ', '\t']).next().unwrap();
            assert!(
                w(&format!("{word}{rest}")) > width,
                "row {i} {row:?} broke inside a word that fits"
            );
        }
    }
}

#[test]
fn rows_wrap_at_word_boundaries_with_spaces_hanging() {
    let mut e = editor("abc abc abc");
    let v = wrap_view(w("abc abc"));
    assert_eq!(rows_of(&v, &e, 0), ["abc abc ", "abc"]);
    let v = wrap_view(w("abc abc") - 1);
    assert_eq!(rows_of(&v, &e, 0), ["abc ", "abc ", "abc"]);
    // Trailing spaces hang past the edge instead of making a row of their own.
    e.set_text("abc      ").unwrap();
    let v = wrap_view(w("abc"));
    assert_eq!(rows_of(&v, &e, 0), ["abc      "]);
    e.set_text("abc      d").unwrap();
    assert_eq!(rows_of(&v, &e, 0), ["abc      ", "d"]);
    // A tab is a place to break too.
    e.set_text("abc\tabc").unwrap();
    assert_eq!(rows_of(&v, &e, 0), ["abc\t", "abc"]);
    // Empty lines are one empty row.
    e.set_text("a\n\nb").unwrap();
    assert_eq!(rows_of(&v, &e, 1), [""]);
    assert_eq!(v.line_rows(&e, 1), 1);
}

#[test]
fn a_word_wider_than_the_row_breaks_at_character_boundaries() {
    let mut e = editor("aaaaaaaaaa");
    let v = wrap_view(w("aaaa"));
    assert_eq!(rows_of(&v, &e, 0), ["aaaa", "aaaa", "aa"]);
    e.set_text("x aaaaaaaaaa").unwrap();
    assert_eq!(rows_of(&v, &e, 0), ["x ", "aaaa", "aaaa", "aa"]);
    // Narrower than one glyph: one character a row, never an empty row.
    let v = wrap_view(1);
    e.set_text("éü").unwrap();
    assert_eq!(rows_of(&v, &e, 0), ["é", "ü"]);
}

#[test]
fn accented_punctuation_and_replacement_glyphs_wrap_by_their_advances() {
    // U+4E2D has no glyph in the strikes: it draws, and measures, as the replacement.
    let samples = [
        "Crème brûlée — “quoted” text… with ŁŻŚĆ and the € sign",
        "naïve café, señor; Ægir’s • bullets – en dash",
        "x\u{4E2D}\u{4E2D}\u{4E2D}\u{4E2D}\u{4E2D}\u{4E2D}\u{4E2D}\u{4E2D} y",
    ];
    let mut e = editor(&samples.join("\n"));
    for width in [40, 64, 97, 150] {
        let v = wrap_view(width);
        for line in 0..samples.len() {
            check_wrap(&v, &e, line, width);
        }
    }
    let strike = crate::text::strike(THEME.type_scale.body).unwrap();
    assert!(!strike.has_glyph('\u{4E2D}'));
    assert_eq!(adv('\u{4E2D}'), adv('\u{FFFD}'));
    // Accented letters are measured, not counted.
    e.set_text("éé éé").unwrap();
    let v = wrap_view(w("éé éé") - 1);
    assert_eq!(rows_of(&v, &e, 0), ["éé ", "éé"]);
}

#[test]
fn the_cursor_sits_at_the_measured_prefix_width() {
    let mut e = editor("Wil lo\n\ttab");
    let v = wrap_view(300);
    let text = v.layout(&e).text;
    for (pos, prefix) in [(0, ""), (1, "W"), (3, "Wil"), (6, "Wil lo")] {
        e.set_cursor(pos, false);
        assert_eq!(v.cursor_rect(&e).unwrap().x, text.x + w(prefix), "at {pos}");
    }
    // A tab goes to the next stop of four space widths.
    e.set_cursor(8, false);
    assert_eq!(v.cursor_rect(&e).unwrap().x, text.x + 4 * adv(' '));
    // Status Ln/Col stays logical: the tab is four columns whatever it measures.
    assert_eq!(e.cursor_line_col(), (1, 4));
}

#[test]
fn a_click_lands_on_the_nearest_character_boundary() {
    let e = editor("Wil lo\nsecond line");
    let v = wrap_view(300);
    let text = v.layout(&e).text;
    let lh = v.line_height() as i32;
    let at = |x: i32, row: i32| {
        v.position_at(
            &e,
            Point {
                x: text.x + x,
                y: text.y + row * lh + 2,
            },
        )
    };
    let half = adv('W') / 2;
    assert_eq!(at(half - 1, 0), 0);
    assert_eq!(at(half + 1, 0), 1);
    assert_eq!(at(w("Wil") + 1, 0), 3);
    assert_eq!(at(-5, 0), 0);
    assert_eq!(at(1000, 0), 6);
    assert_eq!(at(w("se") + 1, 1), 9);
}

#[test]
fn clicks_and_cursor_rows_follow_soft_breaks() {
    let mut e = editor("abc abc abc");
    let v = wrap_view(w("abc abc"));
    let text = v.layout(&e).text;
    let lh = v.line_height() as i32;
    // A position at a soft break shows at the start of the next row.
    e.set_cursor(8, false);
    assert_eq!(v.cursor_row(&e), (0, 1));
    let rect = v.cursor_rect(&e).unwrap();
    assert_eq!((rect.x, rect.y), (text.x, text.y + lh));
    // Before the break it is on the first row, after the hanging space.
    e.set_cursor(7, false);
    assert_eq!(v.cursor_row(&e), (0, 0));
    // A click on the second row maps into it; past its end, the line's end.
    let click = |x: i32, row: i32| {
        v.position_at(
            &e,
            Point {
                x: text.x + x,
                y: text.y + row * lh + 2,
            },
        )
    };
    assert_eq!(click(1, 1), 8);
    assert_eq!(click(1000, 1), 11);
    // Past the end of a wrapped row, the cursor stays on it: before its last character.
    assert_eq!(click(1000, 0), 7);
}

#[test]
fn vertical_moves_go_by_visual_row_and_keep_the_preferred_x() {
    let mut e = editor("aaaa aaaa aaaa\nb\naaaa aaaa");
    let mut v = wrap_view(w("aaaa aaaa"));
    assert_eq!(rows_of(&v, &e, 0), ["aaaa aaaa ", "aaaa"]);
    e.set_cursor(7, false); // row 0, after "aaaa aa"
    v.move_cursor(&mut e, Motion::Down, false);
    // Row 1 is shorter than the preferred x: its end.
    assert_eq!(e.cursor(), 14);
    v.move_cursor(&mut e, Motion::Down, false);
    assert_eq!(e.cursor(), 16);
    v.move_cursor(&mut e, Motion::Down, false);
    // Back at the preferred x on a long enough row.
    assert_eq!(e.cursor(), 17 + 7);
    v.move_cursor(&mut e, Motion::Up, false);
    v.move_cursor(&mut e, Motion::Up, false);
    v.move_cursor(&mut e, Motion::Up, false);
    assert_eq!(e.cursor(), 7);
    // Any other move resets the preferred x.
    v.move_cursor(&mut e, Motion::Right, false);
    v.move_cursor(&mut e, Motion::Down, false);
    v.move_cursor(&mut e, Motion::Up, false);
    assert_eq!(e.cursor(), 8);
    // So does an edit: the next vertical move starts from where the cursor is now.
    e.set_cursor(7, false);
    v.move_cursor(&mut e, Motion::Down, false);
    e.type_text("!").unwrap();
    let typed_at = e.cursor();
    v.move_cursor(&mut e, Motion::Up, false);
    v.move_cursor(&mut e, Motion::Down, false);
    assert_eq!(e.cursor(), typed_at);
    // Up from the first row goes to the start, Down from the last to the end.
    e.set_cursor(2, false);
    v.move_cursor(&mut e, Motion::Up, false);
    assert_eq!(e.cursor(), 0);
    e.set_cursor(e.len() - 1, false);
    v.move_cursor(&mut e, Motion::Down, true);
    assert_eq!(e.cursor(), e.len());
    assert_eq!(e.selected_text(), "a");
}

#[test]
fn page_moves_count_visual_rows() {
    let mut e = editor("aaaa aaaa aaaa aaaa\nb\nc\nd");
    let mut v = wrap_view(w("aaaa"));
    assert_eq!(v.line_rows(&e, 0), 4);
    e.set_cursor(1, false);
    v.move_cursor(&mut e, Motion::PageDown(3), false);
    assert_eq!(v.cursor_row(&e), (0, 3));
    v.move_cursor(&mut e, Motion::PageDown(2), false);
    assert_eq!(v.cursor_row(&e), (2, 0));
    v.move_cursor(&mut e, Motion::PageUp(4), false);
    assert_eq!(v.cursor_row(&e), (0, 1));
    v.move_cursor(&mut e, Motion::PageUp(9), false);
    assert_eq!(e.cursor(), 0);
    v.move_cursor(&mut e, Motion::PageDown(99), false);
    assert_eq!(e.cursor(), e.len());
}

#[test]
fn home_and_end_work_on_the_visual_row_then_the_line() {
    let mut e = editor("aaaa aaaa aaaa\nnext");
    let mut v = wrap_view(w("aaaa aaaa"));
    e.set_cursor(12, false); // row 1
    v.move_cursor(&mut e, Motion::LineStart, false);
    assert_eq!(e.cursor(), 10);
    v.move_cursor(&mut e, Motion::LineStart, false);
    assert_eq!(e.cursor(), 0, "a second Home goes to the line start");
    e.set_cursor(2, false);
    v.move_cursor(&mut e, Motion::LineEnd, false);
    // End of a wrapped row: before the space it broke at, still on row 0.
    assert_eq!(e.cursor(), 9);
    assert_eq!(v.cursor_row(&e), (0, 0));
    v.move_cursor(&mut e, Motion::LineEnd, true);
    assert_eq!(e.cursor(), 14, "a second End goes to the line end");
    assert_eq!(e.selected_text(), " aaaa");
    // On the last row, End is the line end and Home its row start.
    e.set_cursor(16, false);
    v.move_cursor(&mut e, Motion::LineEnd, false);
    assert_eq!(e.cursor(), 19);
    v.move_cursor(&mut e, Motion::LineStart, false);
    assert_eq!(e.cursor(), 15);
    // Through the input mapping too.
    let mut input = EditorInput::new(true);
    e.set_cursor(12, false);
    input.event(&mut e, &mut v, &press(0x4A, 0));
    assert_eq!(e.cursor(), 10);
}

#[test]
fn selection_is_painted_per_wrapped_row() {
    let mut e = editor("aaaa aaaa aaaa\nb");
    let v = wrap_view(w("aaaa aaaa"));
    // From inside row 0 to inside row 1 of line 0.
    e.set_cursor(2, false);
    e.set_cursor(12, true);
    let mut frame = Frame::new(200, 120);
    v.paint(
        &mut frame.canvas(),
        Style::new(THEME, QualityTier::Q0),
        &e,
        WidgetState::FOCUSED,
    );
    let text = v.layout(&e).text;
    let lh = v.line_height() as i32;
    let p = &THEME.palette;
    let at = |x: i32, row: i32| {
        frame.rgb(Point {
            x: text.x + x,
            y: text.y + row * lh + 1,
        })
    };
    assert_eq!(at(w("a"), 0), p.surface_sunken, "before the selection");
    assert_eq!(at(w("aaa"), 0), p.selection);
    assert_eq!(at(w("aaaa aaaa") - 1, 0), p.selection, "to the row's edge");
    assert_eq!(at(1, 1), p.selection, "row 1 from its start");
    assert_eq!(at(w("aa") - 2, 1), p.selection);
    assert_eq!(at(w("aaa"), 1), p.surface_sunken, "after the selection");
    assert_eq!(at(1, 2), p.surface_sunken, "line 1 is not selected");
}

#[test]
fn the_gutter_numbers_the_first_row_of_each_line() {
    let e = editor("aaaa aaaa aaaa\nb");
    let probe = EditorView::new(
        THEME,
        Rect {
            x: 0,
            y: 0,
            width: 200,
            height: 120,
        },
    )
    .with_gutter(true);
    let gutter_w = probe.layout(&e).gutter.unwrap().width as i32;
    let pad = 2 * THEME.spacing.sm as i32;
    let v = EditorView::new(
        THEME,
        Rect {
            x: 0,
            y: 0,
            width: (gutter_w + pad + w("aaaa aaaa")) as u32,
            height: 120,
        },
    )
    .with_gutter(true);
    assert_eq!(v.line_rows(&e, 0), 2);
    let mut frame = Frame::new(200, 120);
    v.paint(
        &mut frame.canvas(),
        Style::new(THEME, QualityTier::Q0),
        &e,
        WidgetState::FOCUSED,
    );
    let gutter = v.layout(&e).gutter.unwrap();
    let text = v.layout(&e).text;
    let lh = v.line_height() as i32;
    let inked = |row: i32| {
        (gutter.x..gutter.right() - 1).any(|x| {
            (0..lh).any(|dy| {
                frame.rgb(Point {
                    x,
                    y: text.y + row * lh + dy,
                }) != THEME.palette.surface
            })
        })
    };
    assert!(inked(0), "line 1's number");
    assert!(!inked(1), "no number on line 1's wrapped row");
    assert!(inked(2), "line 2's number");
}

#[test]
fn edits_forget_only_the_wrap_rows_they_touch() {
    const KEY: u32 = 0x8000_0001;
    let mut e = editor("one\ntwo\nthree");
    for line in 0..3 {
        e.cache_rows(line, KEY, line as u32 + 1);
    }
    assert_eq!(e.cached_rows(2, KEY), Some(3));
    assert_eq!(e.cached_rows(2, KEY + 1), None, "another key holds nothing");
    // Typing in line 1 forgets line 1 only.
    e.set_cursor(5, false);
    e.type_text("x").unwrap();
    assert_eq!(
        (0..3).map(|l| e.cached_rows(l, KEY)).collect::<Vec<_>>(),
        [Some(1), None, Some(3)]
    );
    // A newline in line 0 shifts the later lines' rows down and forgets both halves.
    e.cache_rows(1, KEY, 2);
    e.set_cursor(1, false);
    e.type_text("\n").unwrap();
    assert_eq!(
        (0..4).map(|l| e.cached_rows(l, KEY)).collect::<Vec<_>>(),
        [None, None, Some(2), Some(3)]
    );
    // Undo joins them again and shifts back.
    e.cache_rows(0, KEY, 7);
    assert!(e.undo());
    assert_eq!(
        (0..3).map(|l| e.cached_rows(l, KEY)).collect::<Vec<_>>(),
        [None, Some(2), Some(3)]
    );
    // A new key (a resize) forgets everything.
    e.cache_rows(0, KEY + 1, 1);
    assert_eq!(e.cached_rows(1, KEY), None);
    assert_eq!(e.cached_rows(1, KEY + 1), None);
    assert_eq!(e.cached_rows(0, KEY + 1), Some(1));
    // Loading a file forgets everything.
    e.set_text("a\nb").unwrap();
    assert_eq!(e.cached_rows(0, KEY + 1), None);
}

#[test]
fn the_view_rows_match_a_fresh_count_after_edits_and_resizes() {
    let mut e = editor("aaaa aaaa aaaa aaaa\naaaa aaaa a\ncc");
    let mut v = wrap_view(w("aaaa aaaa"));
    e.move_cursor(Motion::DocEnd, false);
    v.follow_cursor(&mut e);
    v.scroll_by(&mut e, -10);
    let counts = |v: &EditorView, e: &Editor<Vec<u8>>| {
        (0..e.line_count())
            .map(|l| v.line_rows(e, l))
            .collect::<Vec<_>>()
    };
    assert_eq!(counts(&v, &e), [2, 2, 1]);
    e.set_cursor(0, false);
    e.type_text("aaaa aaaa ").unwrap();
    v.follow_cursor(&mut e);
    assert_eq!(counts(&v, &e), [3, 2, 1]);
    v.set_bounds(wrap_view(w("aaaa")).bounds());
    v.follow_cursor(&mut e);
    assert_eq!(counts(&v, &e), [6, 3, 1]);
    // Every count equals what a view with an empty cache measures.
    let fresh = editor(e.text());
    assert_eq!(counts(&v, &e), counts(&v, &fresh));
}

#[test]
fn the_clipboard_and_preedit_work_across_wrapped_rows() {
    let mut e = editor("aaaa aaaa aaaa");
    let mut v = wrap_view(w("aaaa aaaa"));
    e.set_cursor(7, false);
    v.move_cursor(&mut e, Motion::Down, true);
    assert_eq!(e.copy(), "aa aaaa");
    let mut cut = String::new();
    assert!(e.cut(|s| cut.push_str(s)));
    assert_eq!((cut.as_str(), e.text()), ("aa aaaa", "aaaa aa"));
    e.paste(" x").unwrap();
    assert_eq!(e.text(), "aaaa aa x");
    // A preedit on a wrapped row shows on the cursor's row and moves nothing else.
    e.set_text("aaaa aaaa aaaa").unwrap();
    e.set_cursor(12, false);
    v.follow_cursor(&mut e);
    let before = v.cursor_rect(&e).unwrap();
    e.set_preedit("é");
    let after = v.cursor_rect(&e).unwrap();
    assert_eq!((after.x, after.y), (before.x + adv('é'), before.y));
    assert_eq!(v.line_rows(&e, 0), 2, "the preedit does not re-wrap");
    assert_eq!(e.text(), "aaaa aaaa aaaa");
}

#[test]
fn a_one_mebibyte_document_lays_out_by_the_lines_on_screen() {
    let limits = Limits::DOCUMENT;
    let mut e = Editor::new(vec![0u8; limits.arena_bytes()], limits).unwrap();
    // About 1 MiB: 64 Ki - 1 lines of 15 characters and a newline, then one long line.
    let mut text = "fifteen chars.\n".repeat((1 << 16) - 1);
    text.push_str(&"long words wrap ".repeat(((1 << 20) - text.len()) / 16));
    e.set_text(&text).unwrap();
    assert!(e.len() <= 1 << 20 && e.len() > (1 << 20) - 16);
    let mut v = view(300).with_gutter(true);
    e.move_cursor(Motion::DocEnd, false);
    v.follow_cursor(&mut e);
    let last = e.line_count() - 1;
    assert_eq!(v.cursor_row(&e), (last, v.line_rows(&e, last) - 1));
    let page = v.rows(&e) - 1;
    v.move_cursor(&mut e, Motion::PageUp(page), false);
    v.follow_cursor(&mut e);
    let mut frame = Frame::new(420, 320);
    v.paint(
        &mut frame.canvas(),
        Style::new(THEME, QualityTier::Q0),
        &e,
        WidgetState::FOCUSED,
    );
    assert!(v.cursor_rect(&e).is_some());
    e.move_cursor(Motion::DocStart, false);
    v.follow_cursor(&mut e);
    assert_eq!((v.top_line(), v.top_row()), (0, 0));
}
