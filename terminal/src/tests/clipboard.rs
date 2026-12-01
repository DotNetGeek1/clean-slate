//! #460: a drag selects grid text, Ctrl+Shift+C copies it, plain Ctrl+C stays the interrupt
//! and declines, and a paste is typed into the edit line without running anything.

use super::*;
use clean_slate_graphics::geometry::Fixed24_8;
use clean_slate_graphics::input::PointerButton;
use clean_slate_graphics::protocol::clipboard::{chunks, ClipboardAssembler, ClipboardKind};
use clean_slate_runtime::compositor::CompositorClient;
use clean_slate_runtime::fake::FakeKernel;

use crate::app::Pasted;
use crate::line::LINE_CAPACITY;
use crate::session::ClipboardNote;

const USAGE_C: u16 = 0x06;
const USAGE_V: u16 = 0x19;
const USAGE_X: u16 = 0x1B;

fn clip_running() -> (Box<Session>, FakeHost) {
    running_with(Features(Features::TEXT_INPUT | Features::CLIPBOARD))
}

fn chord(serial: u32, usage: u16, modifiers: u16) -> Event {
    Event::Key {
        serial: Serial(serial),
        time_ns: 0,
        usage: KeyUsage(usage),
        state: KeyState::Pressed,
        modifiers: mods(modifiers),
    }
}

fn request(serial: u32, kind: ClipboardKind) -> Event {
    Event::ClipboardRequest {
        serial: Serial(serial),
        kind,
    }
}

fn paste_events(serial: u32, text: &[u8]) -> Vec<Event> {
    let mut events = vec![Event::ClipboardPaste {
        serial: Serial(serial),
        total: text.len() as u32,
    }];
    events.extend(chunks(text).map(|(offset, chunk)| Event::ClipboardData {
        serial: Serial(serial),
        offset,
        chunk,
    }));
    events
}

fn paste(session: &mut Session, host: &mut FakeHost, text: &[u8]) {
    for event in paste_events(70, text) {
        assert_eq!(session.handle(&event, host), Outcome::Continue);
    }
}

/// The offer in `sent`: its serial and its text.
fn offered(sent: &[Request]) -> (Serial, String) {
    let mut asm = Box::new(ClipboardAssembler::new());
    let mut header = None;
    let mut text = String::new();
    for request in sent {
        match *request {
            Request::ClipboardOffer { serial, total } => {
                assert!(header.is_none(), "one offer");
                header = Some(serial);
                if total > 0 {
                    asm.begin(serial, total).unwrap();
                }
            }
            Request::ClipboardOfferData {
                serial,
                offset,
                chunk,
            } => {
                assert_eq!(Some(serial), header);
                if let Some(done) = asm.push(serial, offset, &chunk).unwrap() {
                    text = String::from(done);
                }
            }
            _ => {}
        }
    }
    (header.expect("an offer"), text)
}

fn fixed(pixels: i32) -> Fixed24_8 {
    Fixed24_8(pixels << 8)
}

/// The centre of view cell (`row`, `col`).
fn centre(row: usize, col: usize) -> (i32, i32) {
    let rect = cell_rect(row, col);
    (rect.x + 3, rect.y + 7)
}

/// Drags with the left button from cell `from` to cell `to`.
fn drag(session: &mut Session, host: &mut FakeHost, from: (usize, usize), to: (usize, usize)) {
    let (x, y) = centre(from.0, from.1);
    let (tx, ty) = centre(to.0, to.1);
    for event in [
        Event::PointerEnter {
            serial: Serial(2),
            surface: surface(),
            x: fixed(x),
            y: fixed(y),
        },
        Event::PointerButton {
            serial: Serial(3),
            time_ns: 0,
            button: PointerButton::Left,
            state: KeyState::Pressed,
        },
        Event::PointerMotion {
            time_ns: 0,
            x: fixed(tx),
            y: fixed(ty),
        },
        Event::PointerButton {
            serial: Serial(4),
            time_ns: 0,
            button: PointerButton::Left,
            state: KeyState::Released,
        },
    ] {
        assert_eq!(session.handle(&event, host), Outcome::Continue);
    }
}

fn line_of(terminal: &Terminal) -> String {
    terminal.editor().line().iter().collect()
}

#[test]
fn the_session_asks_for_the_clipboard() {
    let (_, mut host) = clip_running();
    assert!(matches!(
        host.take()[0],
        Request::Hello { features, .. }
            if features.contains(Features(Features::TEXT_INPUT | Features::CLIPBOARD))
    ));
}

#[test]
fn a_drag_selects_text_across_rows_and_shows_it_reversed() {
    let (mut session, mut host) = clip_running();
    session.output(b"first line   \nsecond\n", &mut host);
    drag(&mut session, &mut host, (0, 6), (1, 2));
    let terminal = session.terminal();
    assert_eq!(terminal.selected_text(), "line\nsec");
    let selection = terminal.selection().expect("a selection");
    assert!(selection.contains(0, 79) && selection.contains(1, 0) && !selection.contains(1, 3));
    // A drag backwards selects the same cells.
    drag(&mut session, &mut host, (1, 2), (0, 6));
    assert_eq!(session.terminal().selected_text(), "line\nsec");

    // The selected cells paint in reverse video.
    let mut bytes = pixels();
    let mut canvas = Canvas::new(&mut bytes, buffer_layout().unwrap()).unwrap();
    render::paint_rows_selected(
        &mut canvas,
        session.terminal().screen(),
        (1 << ROWS) - 1,
        true,
        session.terminal().selection(),
    );
    let corner = |row, col| {
        let rect = cell_rect(row, col);
        rgb_at(&bytes, rect.x, rect.y)
    };

    assert_eq!(corner(0, 6), rgb(render::DEFAULT_FG));
    assert_eq!(corner(0, 5), rgb(DEFAULT_BG));
}

#[test]
fn a_click_selects_nothing_and_output_or_typing_ends_a_selection() {
    let (mut session, mut host) = clip_running();
    session.output(b"some text\n", &mut host);
    drag(&mut session, &mut host, (0, 2), (0, 2));
    assert!(session.terminal().selection().is_none());
    drag(&mut session, &mut host, (0, 0), (0, 3));
    assert!(session.terminal().selection().is_some());
    session.output(b"more\n", &mut host);
    assert!(session.terminal().selection().is_none());
    drag(&mut session, &mut host, (0, 0), (0, 3));
    session.handle(&text(1, "a"), &mut host);
    assert!(session.terminal().selection().is_none());
}

#[test]
fn ctrl_shift_c_copies_the_selection() {
    let (mut session, mut host) = clip_running();
    session.output(b"echo hello\n", &mut host);
    drag(&mut session, &mut host, (0, 5), (0, 9));
    host.take();
    session.handle(
        &chord(80, USAGE_C, Modifiers::CTRL | Modifiers::SHIFT),
        &mut host,
    );
    // Not an interrupt: nothing was sent to the shell and the screen is unchanged.
    assert!(session.terminal().pending_input().is_empty());
    session.handle(&request(80, ClipboardKind::Copy), &mut host);
    assert_eq!(offered(&host.take()), (Serial(80), String::from("hello")));
    assert_eq!(session.take_note(), Some(ClipboardNote::Copy { bytes: 5 }));
    assert_eq!(
        ClipboardNote::Copy { bytes: 5 }.line(),
        "[TERM] copy bytes=5\n"
    );
}

#[test]
fn plain_ctrl_c_interrupts_and_declines() {
    let (mut session, mut host) = clip_running();
    session.output(b"echo hello\n", &mut host);
    drag(&mut session, &mut host, (0, 5), (0, 9));
    session.handle(&text(1, "partial"), &mut host);
    host.take();
    session.handle(&chord(81, USAGE_C, Modifiers::CTRL), &mut host);
    // The line editor's interrupt: the line dropped, a bare newline sent.
    assert_eq!(session.terminal().pending_input(), b"\n");
    session.handle(&request(81, ClipboardKind::Copy), &mut host);
    assert_eq!(offered(&host.take()), (Serial(81), String::new()));
    assert_eq!(session.take_note(), None);
}

#[test]
fn cut_and_a_request_for_another_key_are_declined() {
    let (mut session, mut host) = clip_running();
    session.output(b"echo hello\n", &mut host);
    drag(&mut session, &mut host, (0, 0), (0, 3));
    host.take();
    session.handle(
        &chord(82, USAGE_X, Modifiers::CTRL | Modifiers::SHIFT),
        &mut host,
    );
    session.handle(&request(82, ClipboardKind::Cut), &mut host);
    assert_eq!(offered(&host.take()).1, "");
    // A request that does not quote the Shift press is declined too.
    session.handle(
        &chord(83, USAGE_C, Modifiers::CTRL | Modifiers::SHIFT),
        &mut host,
    );
    session.handle(&request(84, ClipboardKind::Copy), &mut host);
    assert_eq!(offered(&host.take()).1, "");
    assert_eq!(session.terminal().screen().view_offset(), 0);
}

#[test]
fn ctrl_shift_c_without_a_selection_declines() {
    let (mut session, mut host) = clip_running();
    host.take();
    session.handle(
        &chord(85, USAGE_C, Modifiers::CTRL | Modifiers::SHIFT),
        &mut host,
    );
    session.handle(&request(85, ClipboardKind::Copy), &mut host);
    assert_eq!(offered(&host.take()).1, "");
}

#[test]
fn ctrl_shift_c_and_v_are_not_line_editor_keys() {
    let ctrl_shift = mods(Modifiers::CTRL | Modifiers::SHIFT);
    assert_eq!(action(KeyUsage(USAGE_C), ctrl_shift, true), None);
    assert_eq!(action(KeyUsage(USAGE_V), ctrl_shift, true), None);
    assert_eq!(
        action(KeyUsage(USAGE_C), mods(Modifiers::CTRL), true),
        Some(Action::Edit(Key::Ctrl('c')))
    );
    // Other Ctrl+Shift letters keep their meaning.
    assert_eq!(
        action(KeyUsage(0x18), ctrl_shift, true),
        Some(Action::Edit(Key::Ctrl('u')))
    );
}

#[test]
fn a_paste_types_into_the_line_and_sends_nothing() {
    let (mut session, mut host) = clip_running();
    session.handle(&text(1, "ls "), &mut host);
    session.handle(&chord(86, USAGE_V, Modifiers::CTRL), &mut host);
    paste(&mut session, &mut host, b"-l /home");
    assert_eq!(line_of(session.terminal()), "ls -l /home");
    assert!(session.terminal().pending_input().is_empty());
    assert_eq!(
        session.take_note(),
        Some(ClipboardNote::Paste(Pasted {
            bytes: 8,
            dropped: 0
        }))
    );
    // Echoed onto the screen like typing.
    let mut row = [0u8; COLS * 4];
    let len = session.terminal().screen().live_text(0, &mut row);
    assert_eq!(&row[..len], b"ls -l /home");
}

#[test]
fn pasted_line_breaks_never_run_a_command() {
    let mut terminal = Box::new(Terminal::new());
    // A trailing break is dropped; inner ones become spaces; nothing is sent.
    let pasted = terminal.paste("echo one\r\necho two\rthree\n\tfour\x07\n\r\n");
    assert_eq!(line_of(&terminal), "echo one echo two three  four");
    assert!(terminal.pending_input().is_empty());
    // The bell was dropped and counted.
    assert_eq!(pasted.dropped, 1);
    // Enter sends it, as one line.
    terminal.key(KeyUsage(0x28), mods(0));
    assert_eq!(terminal.pending_input(), b"echo one echo two three  four\n");
}

#[test]
fn pasted_format_characters_are_dropped_and_separators_are_line_breaks() {
    let mut terminal = Box::new(Terminal::new());
    // U+202E would reverse what follows on screen, U+200B hides a break, the tag character
    // is invisible; U+2028 is a line break, dropped at the end.
    let pasted = terminal.paste("rm\u{202E} -rf\u{200B}\u{2028}x\u{E0041}y\u{2029}\u{2028}");
    assert_eq!(line_of(&terminal), "rm -rf xy");
    assert_eq!(pasted.dropped, 3);
    assert!(terminal.pending_input().is_empty());
    assert_eq!(
        ClipboardNote::Paste(pasted).line(),
        format!("[TERM] paste bytes={} dropped=3\n", pasted.bytes)
    );
}

#[test]
fn a_paste_longer_than_the_line_keeps_what_fits() {
    let mut terminal = Box::new(Terminal::new());
    let long = "x".repeat(LINE_CAPACITY + 45);
    let pasted = terminal.paste(&long);
    assert_eq!(terminal.editor().line().len(), LINE_CAPACITY);
    assert_eq!(
        pasted,
        Pasted {
            bytes: LINE_CAPACITY + 45,
            dropped: 45
        }
    );
    assert_eq!(
        ClipboardNote::Paste(pasted).line(),
        format!("[TERM] paste bytes={} dropped=45\n", LINE_CAPACITY + 45)
    );
    assert!(
        ClipboardNote::Paste(Pasted {
            bytes: 16384,
            dropped: 16384
        })
        .line()
        .len()
            <= 64
    );
}

/// Over the runtime's client and fake kernel: the offer goes out as frames and a posted paste
/// comes back through `next_event`.
#[test]
fn copy_and_paste_travel_over_the_runtime_client() {
    let sys = FakeKernel::new();
    let id = sys.resource_id();
    let mut client: crate::host::Client<FakeKernel> =
        CompositorClient::connect(sys, id).expect("connect");
    crate::host::allocate_buffers(&mut client).expect("buffers");
    let mut session = Box::new(Session::new());
    assert_eq!(session.start(&mut client), Outcome::Continue);
    let deliver =
        |session: &mut Session, client: &mut crate::host::Client<FakeKernel>, events: &[Event]| {
            let mut requests = Vec::new();
            for event in events {
                client.sys().server_post(&event.encode(0).unwrap());
                let event = client
                    .next_event(clean_slate_runtime::port::Wait::No)
                    .expect("event");
                assert_eq!(session.handle(&event, client), Outcome::Continue);
                while let Some(frame) = client.sys().server_recv_frame() {
                    requests.push(Request::decode(&frame).unwrap().message);
                }
            }
            requests
        };
    deliver(
        &mut session,
        &mut client,
        &[
            welcome(Features(Features::TEXT_INPUT | Features::CLIPBOARD)),
            Event::BufferRegistered { buffer: buffer(1) },
            Event::BufferRegistered { buffer: buffer(2) },
            Event::SurfaceCreated { surface: surface() },
            Event::WindowCreated { window: window() },
            configure(1, true),
        ],
    );
    assert!(session.is_running());
    session.output(b"$ uname\n", &mut client);
    while client.sys().server_recv_frame().is_some() {}
    let (x, y) = centre(0, 2);
    let (tx, ty) = centre(0, 6);
    let requests = deliver(
        &mut session,
        &mut client,
        &[
            Event::PointerEnter {
                serial: Serial(2),
                surface: surface(),
                x: fixed(x),
                y: fixed(y),
            },
            Event::PointerButton {
                serial: Serial(3),
                time_ns: 0,
                button: PointerButton::Left,
                state: KeyState::Pressed,
            },
            Event::PointerMotion {
                time_ns: 0,
                x: fixed(tx),
                y: fixed(ty),
            },
            chord(90, USAGE_C, Modifiers::CTRL | Modifiers::SHIFT),
            request(90, ClipboardKind::Copy),
        ],
    );
    let copied = offered(&requests);
    assert_eq!(copied, (Serial(90), String::from("uname")));
    deliver(&mut session, &mut client, &paste_events(91, b"uname -a\n"));
    assert_eq!(line_of(session.terminal()), "uname -a");
    client.shut_down();
}
