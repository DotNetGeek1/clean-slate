//! #460: copy, cut and paste through the session, as the compositor asks for them (#457).

use super::*;
use clean_slate_graphics::protocol::clipboard::{
    chunks, ClipboardAssembler, ClipboardKind, MAX_CLIPBOARD_BYTES,
};
use clean_slate_runtime::compositor::CompositorClient;

use crate::host::Client;

const CTRL: u16 = Modifiers::CTRL;
const SHIFT: u16 = Modifiers::SHIFT;
const USAGE_Z: u16 = 0x1D;
const USAGE_RIGHT: u16 = 0x4F;
const USAGE_HOME: u16 = 0x4A;

/// A running session with `text` open in `notes`, nothing selected, the lines and requests so
/// far taken.
fn open_with(text: &[u8]) -> (Box<Session>, FakeHost, MemStore) {
    let mut store = MemStore::with(&[("notes", text)]);
    let (mut session, mut host) = running(&mut store);
    session.app_mut().open(name("notes"), &mut store);
    session.app_mut().take_lines();
    host.take();
    (session, host, store)
}

/// Selects the first `n` characters with Shift+Right, as a user would.
fn select_first(session: &mut Session, host: &mut FakeHost, store: &mut MemStore, n: usize) {
    session.handle(&key(USAGE_HOME, CTRL), host, store);
    for _ in 0..n {
        session.handle(&key(USAGE_RIGHT, SHIFT), host, store);
    }
}

fn request(serial: u32, kind: ClipboardKind) -> Event {
    Event::ClipboardRequest {
        serial: Serial(serial),
        kind,
    }
}

/// The paste of `text` as the compositor delivers it: the header, then the chunks.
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

/// The offer in `sent`: its serial and the text its chunks carry.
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
                assert_eq!(Some(serial), header, "data follows its offer");
                if let Some(done) = asm.push(serial, offset, &chunk).unwrap() {
                    text = String::from(done);
                }
            }
            _ => {}
        }
    }
    (header.expect("an offer"), text)
}

fn data_frames(sent: &[Request]) -> usize {
    sent.iter()
        .filter(|r| matches!(r, Request::ClipboardOfferData { .. }))
        .count()
}

#[test]
fn the_session_asks_for_the_clipboard() {
    let mut store = MemStore::new();
    let (_, mut host) = running(&mut store);
    let sent = host.take();
    assert!(matches!(
        sent[0],
        Request::Hello { features, .. }
            if features.contains(Features(Features::TEXT_INPUT | Features::CLIPBOARD))
    ));
}

#[test]
fn copy_offers_the_selection_and_keeps_it() {
    let (mut session, mut host, mut store) = open_with(b"hello world");
    select_first(&mut session, &mut host, &mut store, 5);
    host.take();
    // The chord's own Key is not an edit.
    session.handle(&key(0x06, CTRL), &mut host, &mut store);
    session.handle(&request(40, ClipboardKind::Copy), &mut host, &mut store);
    let (serial, text) = offered(&host.take());
    assert_eq!((serial, text.as_str()), (Serial(40), "hello"));
    assert_eq!(session.app().editor().text(), "hello world");
    assert_eq!(session.app().editor().selection(), Some(0..5));
    assert!(!session.app().is_dirty());
    assert!(has_line(
        &session.app_mut().take_lines(),
        "[DOC ] copy bytes=5\n"
    ));
}

#[test]
fn cut_offers_the_selection_then_deletes_it_as_one_undo_step() {
    let (mut session, mut host, mut store) = open_with(b"hello world");
    select_first(&mut session, &mut host, &mut store, 6);
    release_all(&mut session, &mut host, &mut store);
    host.take();
    session.handle(&key(0x1B, CTRL), &mut host, &mut store);
    session.handle(&request(41, ClipboardKind::Cut), &mut host, &mut store);
    let sent = host.take();
    assert_eq!(offered(&sent).1, "hello ");
    assert_eq!(session.app().editor().text(), "world");
    assert!(session.app().is_dirty());
    assert!(commits(&sent) >= 1, "the cut repaints");
    assert!(has_line(
        &session.app_mut().take_lines(),
        "[DOC ] cut bytes=6\n"
    ));
    session.handle(&key(USAGE_Z, CTRL), &mut host, &mut store);
    assert_eq!(session.app().editor().text(), "hello world");
    assert!(!session.app().is_dirty());
}

#[test]
fn nothing_to_offer_declines_with_an_empty_offer() {
    // Nothing selected.
    let (mut session, mut host, mut store) = open_with(b"hello");
    for kind in [ClipboardKind::Copy, ClipboardKind::Cut] {
        session.handle(&request(42, kind), &mut host, &mut store);
        let sent = host.take();
        assert!(sent.contains(&Request::ClipboardOffer {
            serial: Serial(42),
            total: 0
        }));
        assert_eq!(data_frames(&sent), 0);
    }
    assert_eq!(session.app().editor().text(), "hello");
    assert!(session.app_mut().take_lines().is_empty());

    // No file open.
    let mut store = MemStore::new();
    let (mut session, mut host) = running(&mut store);
    host.take();
    session.handle(&request(43, ClipboardKind::Copy), &mut host, &mut store);
    assert_eq!(
        host.take(),
        [Request::ClipboardOffer {
            serial: Serial(43),
            total: 0
        }]
    );

    // A prompt is up: the selection stays out of it.
    let (mut session, mut host, mut store) = open_with(b"hello");
    select_first(&mut session, &mut host, &mut store, 2);
    session.app_mut().ask_delete();
    host.take();
    session.handle(&request(44, ClipboardKind::Copy), &mut host, &mut store);
    assert_eq!(offered(&host.take()).1, "");
}

#[test]
fn a_read_only_file_copies_but_does_not_cut() {
    let (mut session, mut host, mut store) = open_with(b"ab\xffcd");
    assert!(session.app().open_file().unwrap().read_only.is_some());
    select_first(&mut session, &mut host, &mut store, 2);
    host.take();
    session.handle(&request(45, ClipboardKind::Copy), &mut host, &mut store);
    assert_eq!(offered(&host.take()).1, "ab");
    session.handle(&request(46, ClipboardKind::Cut), &mut host, &mut store);
    assert_eq!(offered(&host.take()).1, "");
    assert_eq!(
        session.app().notice().map(|n| n.text.as_str()),
        Some("This file is read-only")
    );
    assert!(session.app().editor().text().starts_with("ab"));
    // Nor does it take a paste.
    for event in paste_events(47, b"zz") {
        session.handle(&event, &mut host, &mut store);
    }
    assert!(session.app().editor().text().starts_with("ab"));
}

#[test]
fn a_selection_larger_than_the_clipboard_is_not_offered() {
    let limits = Limits {
        text_bytes: 2 * MAX_CLIPBOARD_BYTES as u32,
        ..SMALL
    };
    let mut app = App::new(limits);
    let mut store = MemStore::with(&[("big", b"")]);
    app.refresh(&mut store);
    app.open(name("big"), &mut store);
    let big = "x".repeat(MAX_CLIPBOARD_BYTES + 1);
    app.editor_mut().type_text(&big).unwrap();
    app.editor_mut().select_all();
    assert_eq!(app.clipboard_text(ClipboardKind::Copy), None);
    assert_eq!(
        app.notice().map(|n| (n.tone, n.text.as_str())),
        Some((Tone::Warning, "Not copied: 16 KiB at most"))
    );
    // Exactly the limit is offered.
    app.editor_mut().set_cursor(1, false);
    app.editor_mut().set_cursor(big.len(), true);
    assert_eq!(
        app.clipboard_text(ClipboardKind::Copy).map(|t| t.len()),
        Some(MAX_CLIPBOARD_BYTES)
    );
}

#[test]
fn paste_replaces_the_selection_as_one_undo_step() {
    let (mut session, mut host, mut store) = open_with(b"hello world");
    select_first(&mut session, &mut host, &mut store, 5);
    release_all(&mut session, &mut host, &mut store);
    host.take();
    session.handle(&key(0x19, CTRL), &mut host, &mut store);
    let text = "goodbye, and a line long enough to need more than one chunk";
    for event in paste_events(48, text.as_bytes()) {
        assert_eq!(
            session.handle(&event, &mut host, &mut store),
            Outcome::Continue
        );
    }
    let expected = format!("{text} world");
    assert_eq!(session.app().editor().text(), expected);
    assert_eq!(session.app().editor().cursor(), text.len());
    assert!(commits(&host.take()) >= 1, "the paste repaints");
    assert!(has_line(
        &session.app_mut().take_lines(),
        &format!("[DOC ] paste bytes={}\n", text.len())
    ));
    session.handle(&key(USAGE_Z, CTRL), &mut host, &mut store);
    assert_eq!(session.app().editor().text(), "hello world");
}

#[test]
fn a_paste_the_editor_cannot_hold_is_refused_whole_with_a_notice() {
    // `SMALL` holds 4096 bytes.
    let (mut session, mut host, mut store) = open_with(b"keep");
    let big = vec![b'y'; 5000];
    for event in paste_events(49, &big) {
        session.handle(&event, &mut host, &mut store);
    }
    assert_eq!(session.app().editor().text(), "keep");
    assert_eq!(
        session.app().notice().map(|n| (n.tone, n.text.as_str())),
        Some((
            Tone::Warning,
            "Not pasted: the file would pass 1 MiB or 65536 lines"
        ))
    );
    assert!(has_line(
        &session.app_mut().take_lines(),
        "[DOC ] paste refused bytes=5000\n"
    ));
    assert!(!session.app().is_dirty());
}

#[test]
fn a_paste_with_nothing_open_says_so_and_the_name_field_takes_one() {
    let mut store = MemStore::with(&[("notes", b"")]);
    let (mut session, mut host) = running(&mut store);
    for event in paste_events(50, b"lost") {
        session.handle(&event, &mut host, &mut store);
    }
    assert_eq!(
        session.app().notice().map(|n| n.text.as_str()),
        Some("Open a file to paste into")
    );
    session.app_mut().open(name("notes"), &mut store);
    session.app_mut().begin_rename();
    for event in paste_events(51, b"2/x\ny") {
        session.handle(&event, &mut host, &mut store);
    }
    // Slashes and control characters cannot be in a name.
    assert_eq!(session.app().rename_text(), Some("notes2xy"));
    assert_eq!(session.app().editor().text(), "");
    // Nor can the invisible format characters: a bidi override, a line separator, a
    // zero-width space and a tag character.
    let hidden = "a\u{202E}b\u{2028}c\u{200B}d\u{E0041}e";
    for event in paste_events(52, hidden.as_bytes()) {
        session.handle(&event, &mut host, &mut store);
    }
    assert_eq!(session.app().rename_text(), Some("notes2xyabcde"));
}

#[test]
fn the_editor_keeps_format_characters_a_document_may_hold() {
    let (mut session, mut host, mut store) = open_with(b"");
    let text = "a\u{202E}b\u{2028}c\u{200B}d\u{E0041}e";
    for event in paste_events(53, text.as_bytes()) {
        session.handle(&event, &mut host, &mut store);
    }
    assert_eq!(session.app().editor().text(), text);
}

/// Posts `events` from the fake server and hands each, as the client reads it, to the session;
/// returns the requests the server read meanwhile.
fn deliver(
    session: &mut Session,
    client: &mut Client<FakeKernel>,
    store: &mut MemStore,
    events: &[Event],
) -> Vec<Request> {
    let mut requests = Vec::new();
    for event in events {
        client.sys().server_post(&event.encode(0).unwrap());
        let event = client
            .next_event(clean_slate_runtime::port::Wait::No)
            .expect("event");
        assert_eq!(session.handle(&event, client, store), Outcome::Continue);
        while let Some(frame) = client.sys().server_recv_frame() {
            requests.push(Request::decode(&frame).unwrap().message);
        }
    }
    requests
}

/// Over the runtime's compositor client and fake kernel: the session sets up, answers a copy
/// chord with frames the server reads, and pastes what the server posts.
#[test]
fn copy_and_paste_travel_over_the_runtime_client() {
    let sys = FakeKernel::new();
    let id = sys.resource_id();
    let mut client: Client<FakeKernel> = CompositorClient::connect(sys, id).expect("connect");
    crate::host::allocate_buffers(&mut client).expect("buffers");
    let mut store = MemStore::with(&[("notes", b"one two")]);
    let mut session = Box::new(Session::new(SMALL));
    session.app_mut().refresh(&mut store);
    assert_eq!(session.start(&mut client), Outcome::Continue);
    let setup = [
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
    ];
    let hello = client.sys().server_recv_frame().expect("hello");
    assert!(matches!(
        Request::decode(&hello).unwrap().message,
        Request::Hello { features, .. } if features.contains(Features(Features::CLIPBOARD))
    ));
    deliver(&mut session, &mut client, &mut store, &setup);
    assert!(session.is_running());

    session.app_mut().open(name("notes"), &mut store);
    session.app_mut().editor_mut().select_all();
    let copy = [request(60, ClipboardKind::Copy)];
    let frames = deliver(&mut session, &mut client, &mut store, &copy);
    assert_eq!(offered(&frames), (Serial(60), String::from("one two")));

    session.app_mut().editor_mut().set_cursor(0, false);
    let paste = paste_events(61, b"three ");
    deliver(&mut session, &mut client, &mut store, &paste);
    assert_eq!(session.app().editor().text(), "three one two");
    client.shut_down();
}
