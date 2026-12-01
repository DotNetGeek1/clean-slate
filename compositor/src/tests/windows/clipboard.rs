//! #457 clipboard: chords only the compositor sees, offers tied to the chord's serial, paste
//! delivered only to the focused client, the clearing rule and the paste records.

use super::*;
use clean_slate_graphics::input::{KEY_LEFT_ALT, KEY_LEFT_CTRL, KEY_LEFT_GUI, KEY_RIGHT_ALT};
use clean_slate_graphics::keymap::{self, Layout};
use clean_slate_graphics::protocol::clipboard::{
    chunks, ClipboardChunk, ClipboardKind, CLIPBOARD_CHUNK_BYTES, MAX_CLIPBOARD_BYTES,
};
use clean_slate_graphics::protocol::Features;

use crate::clipboard::{chord, paste_line, Chord, PasteRecord, MAX_DELIVERY_STALLS};

const KEY_C: KeyUsage = KeyUsage(0x06);
const KEY_V: KeyUsage = KeyUsage(0x19);
const KEY_X: KeyUsage = KeyUsage(0x1B);

const TEXT: Features = Features(Features::TEXT_INPUT);
const CLIP: Features = Features(Features::TEXT_INPUT | Features::CLIPBOARD);

fn pair_with(layout: &'static Layout, a_features: Features, b_features: Features) -> Pair {
    let config = Config {
        layout,
        ..Config::DEFAULT
    };
    let mut h = Harness::with_policy(LanePolicy::decorated(), port_params(), config);
    let mut a = h.connect(2);
    h.hello_with(&mut a, a_features);
    let mut b = h.connect(3);
    h.hello_with(&mut b, b_features);
    let ba = h.buffer(&mut a, SIDE, SIDE, RED);
    let bb = h.buffer(&mut b, SIDE, SIDE, BLUE);
    let (sa, wa, _) = map(&mut h, &mut a, ba, A_AT);
    let (sb, wb, _) = map(&mut h, &mut b, bb, B_AT);
    h.drain(&a);
    h.drain(&b);
    Pair {
        h,
        a,
        b,
        sa,
        wa,
        sb,
        wb,
    }
}

/// A (focused) and B, both with the clipboard, on US.
fn clip_pair() -> Pair {
    pair_with(&keymap::US, CLIP, CLIP)
}

/// Ctrl + `usage` press and release.
fn ctrl_chord(h: &mut Harness, usage: KeyUsage) {
    key(h, KEY_LEFT_CTRL, KeyState::Pressed);
    key(h, usage, KeyState::Pressed);
    key(h, usage, KeyState::Released);
    key(h, KEY_LEFT_CTRL, KeyState::Released);
}

fn clipboard_requests(inbox: &Inbox) -> Vec<(Serial, ClipboardKind)> {
    inbox
        .events
        .iter()
        .filter_map(|(_, e)| match e {
            Event::ClipboardRequest { serial, kind } => Some((*serial, *kind)),
            _ => None,
        })
        .collect()
}

fn is_clipboard(event: &Event) -> bool {
    matches!(
        event,
        Event::ClipboardRequest { .. } | Event::ClipboardPaste { .. } | Event::ClipboardData { .. }
    )
}

/// Copies with Ctrl+C on the focused client `c` and returns the serial it was asked for.
fn copy_request(h: &mut Harness, c: &Client) -> Serial {
    ctrl_chord(h, KEY_C);
    let inbox = h.drain(c);
    let requests = clipboard_requests(&inbox);
    assert_eq!(requests.len(), 1, "{inbox:?}");
    assert_eq!(requests[0].1, ClipboardKind::Copy);
    requests[0].0
}

/// Sends an offer of `text` for `serial`, pumping as the port's outstanding limit needs, and
/// returns the errors it got.
fn offer(h: &mut Harness, c: &mut Client, serial: Serial, text: &[u8]) -> Vec<ProtocolError> {
    h.send(
        c,
        Request::ClipboardOffer {
            serial,
            total: text.len() as u32,
        },
    );
    for (i, (offset, chunk)) in chunks(text).enumerate() {
        if i % 8 == 7 {
            h.pump();
        }
        h.send(
            c,
            Request::ClipboardOfferData {
                serial,
                offset,
                chunk,
            },
        );
    }
    h.pump();
    h.drain(c).errors()
}

fn data(serial: Serial, offset: u32, bytes: &[u8]) -> Request {
    Request::ClipboardOfferData {
        serial,
        offset,
        chunk: ClipboardChunk::new(bytes).unwrap(),
    }
}

/// Copies `text` from the focused client `c`.
fn copy(h: &mut Harness, c: &mut Client, text: &str) {
    let serial = copy_request(h, c);
    assert!(offer(h, c, serial, text.as_bytes()).is_empty());
    assert_eq!(h.comp.clipboard().text(), Some(text));
}

/// Steps the loop, reading `c`'s ring after every iteration, until no paste is in flight.
fn stream(h: &mut Harness, c: &Client) -> Inbox {
    let mut all = Inbox::default();
    for _ in 0..2_000 {
        h.pump_once();
        all.events.extend(h.drain(c).events);
        if h.comp.clipboard().delivery().target().is_none() {
            break;
        }
    }
    all.events.extend(h.drain(c).events);
    all
}

/// The text of the paste in `inbox`: checks the header, the serial, the offsets and the
/// total, then reassembles with the client-side assembler.
fn pasted(inbox: &Inbox) -> Option<(Serial, String)> {
    let mut asm = Box::new(clean_slate_graphics::protocol::clipboard::ClipboardAssembler::new());
    let mut header = None;
    let mut text = None;
    for (_, event) in &inbox.events {
        match *event {
            Event::ClipboardPaste { serial, total } => {
                assert!(header.is_none(), "one paste");
                asm.begin(serial, total).unwrap();
                header = Some(serial);
            }
            Event::ClipboardData {
                serial,
                offset,
                chunk,
            } => {
                assert_eq!(Some(serial), header, "data follows its header");
                if let Some(done) = asm.push(serial, offset, &chunk).unwrap() {
                    text = Some(done.to_owned());
                }
            }
            _ => {}
        }
    }
    Some((header?, text?))
}

/// Pushes a raw key without running the loop.
fn key_raw(h: &mut Harness, usage: KeyUsage, state: KeyState) {
    let record = RawInputRecord {
        seq: 0,
        time_ns: h.waiter.now_ns,
        device: InputDeviceId::new(KEYBOARD_INDEX, 1).unwrap(),
        kind: RawInputKind::Key { usage, state },
    };
    assert!(h.input.push(record));
    h.waiter.raise(WAKE_INPUT);
}

fn identity(h: &Harness, c: &Client) -> crate::client::ClientIdentity {
    h.comp
        .client_for(c.conn.id())
        .and_then(|slot| slot.identity())
        .unwrap()
}

fn drain_records(h: &mut Harness) -> Vec<PasteRecord> {
    let mut records = Vec::new();
    h.comp.drain_pastes(&mut |r: &PasteRecord| records.push(*r));
    records
}

// ---- chords ------------------------------------------------------------------------------

#[test]
fn chords_are_ctrl_with_the_letter_and_nothing_but_shift() {
    let none = Modifiers::from_bits(0).unwrap();
    let ctrl = Modifiers::from_bits(Modifiers::CTRL).unwrap();
    let ctrl_shift = Modifiers::from_bits(Modifiers::CTRL | Modifiers::SHIFT).unwrap();
    let ctrl_caps = Modifiers::from_bits(Modifiers::CTRL | Modifiers::CAPS_LOCK).unwrap();
    let us = &keymap::US;
    assert_eq!(chord(us, KEY_C, ctrl, false), Some(Chord::Copy));
    assert_eq!(chord(us, KEY_X, ctrl, false), Some(Chord::Cut));
    assert_eq!(chord(us, KEY_V, ctrl, false), Some(Chord::Paste));
    assert_eq!(chord(us, KEY_C, ctrl_shift, false), Some(Chord::Copy));
    assert_eq!(chord(us, KEY_V, ctrl_caps, false), Some(Chord::Paste));
    assert_eq!(chord(us, KEY_C, none, false), None, "no Ctrl");
    for extra in [Modifiers::ALT, Modifiers::SUPER] {
        let m = Modifiers::from_bits(Modifiers::CTRL | extra).unwrap();
        assert_eq!(chord(us, KEY_C, m, false), None, "{extra:#x}");
    }
    assert_eq!(chord(&keymap::DE, KEY_C, ctrl, true), None, "AltGr");
    assert_eq!(chord(us, KeyUsage(0x04), ctrl, false), None, "Ctrl+A");
    assert_eq!(chord(us, KeyUsage(0x28), ctrl, false), None, "Ctrl+Enter");
}

/// On every layout the chord follows the character, not the key position: exactly the keys
/// whose plain level types c, x or v are chords.
#[test]
fn chords_follow_the_layout_character() {
    let ctrl = Modifiers::from_bits(Modifiers::CTRL).unwrap();
    let plain = Modifiers::from_bits(0).unwrap();
    for layout in keymap::LAYOUTS {
        let mut found = [0usize; 3];
        for raw in 0x04..=0x65u16 {
            let usage = KeyUsage(raw);
            let typed = layout.text(usage, plain);
            let expected = match typed {
                Some('c') => Some(Chord::Copy),
                Some('x') => Some(Chord::Cut),
                Some('v') => Some(Chord::Paste),
                _ => None,
            };
            assert_eq!(
                chord(layout, usage, ctrl, false),
                expected,
                "{} {raw:#x}",
                layout.name
            );
            if let Some(chord) = expected {
                found[chord as usize] += 1;
            }
        }
        assert_eq!(found, [1, 1, 1], "{}", layout.name);
    }
    // Where AZERTY and QWERTZ move letters, the chord moves with them: Ctrl on the US `Q`
    // key is Ctrl+A on AZERTY, never a chord, and the keys that type c/x/v still are.
    assert_eq!(keymap::FR.text(KeyUsage(0x14), plain), Some('a'));
    assert_eq!(chord(&keymap::FR, KeyUsage(0x14), ctrl, false), None);
    assert_eq!(keymap::DE.text(KeyUsage(0x1C), plain), Some('z'));
}

#[test]
fn copy_and_paste_work_on_french_and_german_layouts() {
    for layout in [&keymap::FR, &keymap::DE, &keymap::UK] {
        let Pair { mut h, mut a, .. } = pair_with(layout, CLIP, CLIP);
        let plain = Modifiers::from_bits(0).unwrap();
        let usage_of = |c: char| {
            (0x04..=0x65u16)
                .map(KeyUsage)
                .find(|u| layout.text(*u, plain) == Some(c))
                .unwrap()
        };
        ctrl_chord(&mut h, usage_of('c'));
        let requests = clipboard_requests(&h.drain(&a));
        assert_eq!(requests.len(), 1, "{}", layout.name);
        assert!(offer(&mut h, &mut a, requests[0].0, "àé€".as_bytes()).is_empty());
        ctrl_chord(&mut h, usage_of('x'));
        assert_eq!(
            clipboard_requests(&h.drain(&a))[0].1,
            ClipboardKind::Cut,
            "{}",
            layout.name
        );
        ctrl_chord(&mut h, usage_of('v'));
        let (_, text) = pasted(&h.drain(&a)).unwrap();
        assert_eq!(text, "àé€", "{}", layout.name);
    }
}

#[test]
fn alt_altgr_and_super_chords_are_not_gestures() {
    let Pair { mut h, a, .. } = pair_with(&keymap::DE, CLIP, CLIP);
    for modifier in [KEY_LEFT_ALT, KEY_RIGHT_ALT, KEY_LEFT_GUI] {
        key(&mut h, KEY_LEFT_CTRL, KeyState::Pressed);
        key(&mut h, modifier, KeyState::Pressed);
        key(&mut h, KEY_C, KeyState::Pressed);
        key(&mut h, KEY_C, KeyState::Released);
        key(&mut h, modifier, KeyState::Released);
        key(&mut h, KEY_LEFT_CTRL, KeyState::Released);
    }
    let inbox = h.drain(&a);
    assert_eq!(count(&inbox, is_clipboard), 0, "{inbox:?}");
    assert!(h.comp.clipboard().pending().is_none());
}

// ---- negotiation and key delivery ---------------------------------------------------------

/// The keys a client gets for a run of chords, as encoded frames, minus clipboard events.
fn key_frames(features: Features) -> (Vec<[u8; 64]>, usize) {
    let Pair { mut h, a, .. } = pair_with(&keymap::US, features, features);
    for usage in [KEY_C, KEY_X, KEY_V, KeyUsage(0x04)] {
        ctrl_chord(&mut h, usage);
    }
    key(&mut h, KEY_C, KeyState::Pressed);
    key(&mut h, KEY_C, KeyState::Released);
    let inbox = h.drain(&a);
    let clipboard = count(&inbox, is_clipboard);
    let frames = inbox
        .events
        .iter()
        .filter(|(_, e)| !is_clipboard(e))
        .map(|(tag, e)| e.encode(*tag).unwrap())
        .collect();
    (frames, clipboard)
}

#[test]
fn without_the_feature_no_clipboard_events_and_keys_are_unchanged() {
    let (plain, plain_clipboard) = key_frames(TEXT);
    let (with, with_clipboard) = key_frames(CLIP);
    assert_eq!(
        plain_clipboard, 0,
        "no clipboard events without the feature"
    );
    // Copy, cut and paste chords (the clipboard is empty, so the paste sends nothing).
    assert_eq!(with_clipboard, 2);
    // A client that negotiated the clipboard still gets every raw Key, byte for byte: the
    // chords add events, never take or change one, and mint no serial of their own.
    assert_eq!(plain, with);
    // Ctrl presses and releases, 4 chords, plus the plain C press, release and its Text.
    let keys = plain
        .iter()
        .filter(|f| u16::from_le_bytes([f[0], f[1]]) == clean_slate_graphics::protocol::OP_KEY)
        .count();
    assert_eq!(keys, 4 * 4 + 2);
}

#[test]
fn a_client_without_the_feature_cannot_offer() {
    let Pair { mut h, mut a, .. } = pair_with(&keymap::US, TEXT, CLIP);
    ctrl_chord(&mut h, KEY_C);
    let inbox = h.drain(&a);
    assert_eq!(count(&inbox, is_clipboard), 0);
    assert!(h.comp.clipboard().pending().is_none());
    let errors = h
        .roundtrip(
            &mut a,
            Request::ClipboardOffer {
                serial: Serial(1),
                total: 1,
            },
        )
        .errors();
    assert_eq!(errors, [ProtocolError::UnsupportedFeature]);
}

// ---- setting the clipboard ----------------------------------------------------------------

#[test]
fn the_request_quotes_the_chord_key_serial() {
    let Pair { mut h, a, .. } = clip_pair();
    key(&mut h, KEY_LEFT_CTRL, KeyState::Pressed);
    key(&mut h, KEY_X, KeyState::Pressed);
    let inbox = h.drain(&a);
    let key_serial = inbox
        .events
        .iter()
        .find_map(|(_, e)| match e {
            Event::Key {
                serial,
                usage,
                state: KeyState::Pressed,
                ..
            } if *usage == KEY_X => Some(*serial),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        clipboard_requests(&inbox),
        [(key_serial, ClipboardKind::Cut)]
    );
    // The request comes right after its Key.
    let at = inbox
        .events
        .iter()
        .position(|(_, e)| matches!(e, Event::ClipboardRequest { .. }))
        .unwrap();
    assert!(matches!(inbox.events[at - 1].1, Event::Key { .. }));
    // A held chord does not repeat as a gesture.
    h.advance_to(h.waiter.now_ns + 2_000_000_000);
    h.pump();
    assert_eq!(count(&h.drain(&a), is_clipboard), 0);
}

#[test]
fn an_offer_without_the_compositor_serial_is_refused() {
    let Pair { mut h, mut a, .. } = clip_pair();
    // No chord at all.
    assert_eq!(
        offer(&mut h, &mut a, Serial(1), b"forged"),
        [ProtocolError::SerialMismatch, ProtocolError::SerialMismatch]
    );
    assert_eq!(h.comp.clipboard().text(), None);
    // A chord, but the offer quotes another serial (the Key serial of a plain press).
    let serial = copy_request(&mut h, &a);
    assert_eq!(
        offer(&mut h, &mut a, Serial(serial.0 + 1), b"x")[0],
        ProtocolError::SerialMismatch
    );
    // The real serial still works once.
    assert!(offer(&mut h, &mut a, serial, b"ok").is_empty());
    assert_eq!(h.comp.clipboard().text(), Some("ok"));
    // ... and only once.
    assert_eq!(
        offer(&mut h, &mut a, serial, b"again")[0],
        ProtocolError::SerialMismatch
    );
    assert_eq!(h.comp.clipboard().text(), Some("ok"));
}

#[test]
fn a_stale_serial_is_refused_after_the_next_chord() {
    let Pair { mut h, mut a, .. } = clip_pair();
    let first = copy_request(&mut h, &a);
    let second = copy_request(&mut h, &a);
    assert_ne!(first, second);
    assert_eq!(
        offer(&mut h, &mut a, first, b"old")[0],
        ProtocolError::SerialMismatch
    );
    assert!(offer(&mut h, &mut a, second, b"new").is_empty());
    assert_eq!(h.comp.clipboard().text(), Some("new"));
    // A paste chord also ends a pending copy.
    let third = copy_request(&mut h, &a);
    ctrl_chord(&mut h, KEY_V);
    h.drain(&a);
    assert_eq!(
        offer(&mut h, &mut a, third, b"late")[0],
        ProtocolError::SerialMismatch
    );
}

#[test]
fn an_empty_offer_declines_and_keeps_the_clipboard() {
    let Pair { mut h, mut a, .. } = clip_pair();
    copy(&mut h, &mut a, "kept");
    let serial = copy_request(&mut h, &a);
    assert!(offer(&mut h, &mut a, serial, b"").is_empty());
    assert_eq!(h.comp.clipboard().text(), Some("kept"));
    assert!(h.comp.clipboard().pending().is_none());
}

#[test]
fn a_background_client_can_neither_set_nor_get() {
    let Pair {
        mut h,
        mut a,
        mut b,
        ..
    } = clip_pair();
    copy(&mut h, &mut a, "secret");
    // A is focused. B quotes A's pending serial, and every serial near it: refused.
    let serial = copy_request(&mut h, &a);
    for guess in [serial.0, serial.0.wrapping_sub(1), serial.0 + 1, 1, 2, 3] {
        assert_eq!(
            offer(&mut h, &mut b, Serial(guess), b"overwrite")[0],
            ProtocolError::SerialMismatch,
            "{guess}"
        );
        let errors = h.roundtrip(&mut b, data(Serial(guess), 0, b"x")).errors();
        assert_eq!(errors, [ProtocolError::SerialMismatch]);
    }
    assert_eq!(h.comp.clipboard().text(), Some("secret"));
    // A's own offer for that serial is unaffected by B's attempts.
    assert!(offer(&mut h, &mut a, serial, b"mine").is_empty());
    assert_eq!(h.comp.clipboard().text(), Some("mine"));
    // A paste chord while A is focused goes to A only; B gets nothing.
    ctrl_chord(&mut h, KEY_V);
    assert!(pasted(&h.drain(&a)).is_some());
    let inbox_b = h.drain(&b);
    assert_eq!(count(&inbox_b, is_clipboard), 0, "{inbox_b:?}");
    assert_eq!(drain_records(&mut h).len(), 1);
}

#[test]
fn losing_focus_cancels_a_pending_or_partial_offer() {
    let Pair {
        mut h, mut a, b, ..
    } = clip_pair();
    let serial = copy_request(&mut h, &a);
    click(&mut h, B_ONLY);
    h.drain(&b);
    assert_eq!(
        offer(&mut h, &mut a, serial, b"too late")[0],
        ProtocolError::SerialMismatch
    );
    // Partly sent, then focus moves: the rest is refused and nothing is set.
    click(&mut h, A_ONLY);
    let serial = copy_request(&mut h, &a);
    h.send(&mut a, Request::ClipboardOffer { serial, total: 4 });
    h.send(&mut a, data(serial, 0, b"ab"));
    h.pump();
    assert!(h.drain(&a).errors().is_empty());
    click(&mut h, B_ONLY);
    let errors = h.roundtrip(&mut a, data(serial, 2, b"cd")).errors();
    assert_eq!(errors, [ProtocolError::SerialMismatch]);
    assert_eq!(h.comp.clipboard().text(), None);
}

// ---- reassembly bounds --------------------------------------------------------------------

#[test]
fn oversize_offers_are_refused_at_the_limit() {
    let Pair { mut h, mut a, .. } = clip_pair();
    let serial = copy_request(&mut h, &a);
    let mut over = Request::ClipboardOffer {
        serial,
        total: MAX_CLIPBOARD_BYTES as u32,
    }
    .encode(1)
    .unwrap();
    over[16..20].copy_from_slice(&(MAX_CLIPBOARD_BYTES as u32 + 1).to_le_bytes());
    h.send_raw(&a, &over, None);
    h.pump();
    let inbox = h.drain(&a);
    assert_eq!(inbox.errors(), [ProtocolError::LimitExceeded]);
    assert!(inbox.disconnected.is_none(), "recoverable");
    assert_eq!(h.comp.clipboard().text(), None);
    // The refused frame never reached the clipboard, so the serial still answers: exactly
    // the limit is accepted.
    let max = "z".repeat(MAX_CLIPBOARD_BYTES);
    assert!(offer(&mut h, &mut a, serial, max.as_bytes()).is_empty());
    assert_eq!(
        h.comp.clipboard().text().map(str::len),
        Some(MAX_CLIPBOARD_BYTES)
    );
}

#[test]
fn too_many_bytes_for_the_total_abandon_the_offer() {
    let Pair { mut h, mut a, .. } = clip_pair();
    copy(&mut h, &mut a, "before");
    let serial = copy_request(&mut h, &a);
    h.send(&mut a, Request::ClipboardOffer { serial, total: 5 });
    h.send(&mut a, data(serial, 0, b"abc"));
    h.send(&mut a, data(serial, 3, b"def"));
    h.send(&mut a, data(serial, 6, b"g"));
    h.pump();
    assert_eq!(
        h.drain(&a).errors(),
        [ProtocolError::LimitExceeded, ProtocolError::SerialMismatch]
    );
    assert_eq!(h.comp.clipboard().text(), Some("before"));
}

#[test]
fn a_short_offer_is_never_set() {
    let Pair { mut h, mut a, .. } = clip_pair();
    let serial = copy_request(&mut h, &a);
    h.send(&mut a, Request::ClipboardOffer { serial, total: 10 });
    h.send(&mut a, data(serial, 0, b"abc"));
    h.pump();
    assert!(h.drain(&a).errors().is_empty());
    assert_eq!(h.comp.clipboard().offering(), Some(a.conn.id()));
    // The next chord abandons it: the declared total was never met.
    let next = copy_request(&mut h, &a);
    assert_eq!(h.comp.clipboard().offering(), None);
    assert_eq!(h.comp.clipboard().text(), None);
    assert_eq!(
        h.roundtrip(&mut a, data(serial, 3, b"defghij")).errors(),
        [ProtocolError::SerialMismatch]
    );
    assert!(offer(&mut h, &mut a, next, b"whole").is_empty());
}

#[test]
fn out_of_order_and_bad_utf8_are_rejected() {
    let Pair { mut h, mut a, .. } = clip_pair();
    let serial = copy_request(&mut h, &a);
    h.send(&mut a, Request::ClipboardOffer { serial, total: 80 });
    h.send(&mut a, data(serial, 40, &[b'a'; 40]));
    h.pump();
    assert_eq!(h.drain(&a).errors(), [ProtocolError::ClipboardRejected]);
    assert_eq!(h.comp.clipboard().offering(), None);
    let serial = copy_request(&mut h, &a);
    assert_eq!(
        offer(&mut h, &mut a, serial, &[0xFF, 0xFE]),
        [ProtocolError::ClipboardRejected]
    );
    assert_eq!(h.comp.clipboard().text(), None);
}

#[test]
fn chunks_interleaved_from_another_connection_are_refused() {
    let Pair {
        mut h,
        mut a,
        mut b,
        ..
    } = clip_pair();
    let serial = copy_request(&mut h, &a);
    h.send(&mut a, Request::ClipboardOffer { serial, total: 4 });
    h.send(&mut a, data(serial, 0, b"ab"));
    h.pump();
    // B injects the next chunk with A's serial and offset.
    let errors = h.roundtrip(&mut b, data(serial, 2, b"XY")).errors();
    assert_eq!(errors, [ProtocolError::SerialMismatch]);
    assert_eq!(h.comp.clipboard().offering(), Some(a.conn.id()));
    assert!(h
        .roundtrip(&mut a, data(serial, 2, b"cd"))
        .errors()
        .is_empty());
    assert_eq!(h.comp.clipboard().text(), Some("abcd"));
    assert_eq!(h.comp.clipboard().owner().unwrap().connection, a.conn.id());
}

// ---- pasting ------------------------------------------------------------------------------

#[test]
fn paste_reaches_only_the_focused_client() {
    let Pair {
        mut h, mut a, b, ..
    } = clip_pair();
    copy(&mut h, &mut a, "from A");
    click(&mut h, B_ONLY);
    h.drain(&a);
    h.drain(&b);
    ctrl_chord(&mut h, KEY_V);
    let inbox_b = h.drain(&b);
    let inbox_a = h.drain(&a);
    let (serial, text) = pasted(&inbox_b).unwrap();
    assert_eq!(text, "from A");
    let key_serial = inbox_b
        .events
        .iter()
        .find_map(|(_, e)| match e {
            Event::Key {
                serial,
                usage,
                state: KeyState::Pressed,
                ..
            } if *usage == KEY_V => Some(*serial),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        serial, key_serial,
        "the paste quotes the chord's Key serial"
    );
    assert_eq!(count(&inbox_a, is_clipboard), 0, "{inbox_a:?}");
    // Pasting into A as well, after A gets focus back.
    click(&mut h, A_ONLY);
    ctrl_chord(&mut h, KEY_V);
    assert_eq!(pasted(&h.drain(&a)).unwrap().1, "from A");
    assert_eq!(count(&h.drain(&b), is_clipboard), 0);
}

/// #460: the terminal keeps Ctrl+C as its interrupt and declines the request it brings; the
/// text another app copied survives that and still pastes.
#[test]
fn a_decline_from_another_app_keeps_its_text() {
    let Pair {
        mut h,
        mut a,
        mut b,
        ..
    } = clip_pair();
    copy(&mut h, &mut a, "from A");
    click(&mut h, B_ONLY);
    h.drain(&a);
    let serial = copy_request(&mut h, &b);
    assert!(offer(&mut h, &mut b, serial, b"").is_empty());
    assert_eq!(h.comp.clipboard().text(), Some("from A"));
    ctrl_chord(&mut h, KEY_V);
    assert_eq!(stream_paste(&mut h, &b), "from A");
    let records = drain_records(&mut h);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].source.pid, identity(&h, &a).pid);
    assert_eq!(records[0].destination.pid, identity(&h, &b).pid);
}

fn stream_paste(h: &mut Harness, c: &Client) -> String {
    pasted(&stream(h, c)).unwrap().1
}

#[test]
fn an_empty_clipboard_pastes_nothing() {
    let Pair { mut h, a, .. } = clip_pair();
    ctrl_chord(&mut h, KEY_V);
    assert_eq!(count(&h.drain(&a), is_clipboard), 0);
    assert!(drain_records(&mut h).is_empty());
}

#[test]
fn a_paste_at_the_limit_streams_past_the_event_ring() {
    let Pair {
        mut h, mut a, b, ..
    } = clip_pair();
    let text: String = (0..MAX_CLIPBOARD_BYTES)
        .map(|i| char::from(b'a' + (i % 26) as u8))
        .collect();
    copy(&mut h, &mut a, &text);
    click(&mut h, B_ONLY);
    h.drain(&b);
    key_raw(&mut h, KEY_LEFT_CTRL, KeyState::Pressed);
    key_raw(&mut h, KEY_V, KeyState::Pressed);
    key_raw(&mut h, KEY_V, KeyState::Released);
    key_raw(&mut h, KEY_LEFT_CTRL, KeyState::Released);
    let inbox = stream(&mut h, &b);
    let data_frames = count(&inbox, |e| matches!(e, Event::ClipboardData { .. }));
    assert_eq!(
        data_frames,
        MAX_CLIPBOARD_BYTES.div_ceil(CLIPBOARD_CHUNK_BYTES)
    );
    assert_eq!(pasted(&inbox).unwrap().1, text);
    assert!(inbox.disconnected.is_none());
    // The key release queued while the paste streamed still arrived.
    assert!(inbox.events.iter().any(|(_, e)| matches!(
        e,
        Event::Key {
            usage,
            state: KeyState::Released,
            ..
        } if *usage == KEY_V
    )));
    assert_eq!(drain_records(&mut h)[0].bytes, MAX_CLIPBOARD_BYTES as u32);
}

#[test]
fn a_client_that_stops_reading_loses_the_paste_not_its_connection() {
    let Pair {
        mut h, mut a, b, ..
    } = clip_pair();
    let text = "s".repeat(MAX_CLIPBOARD_BYTES);
    copy(&mut h, &mut a, &text);
    click(&mut h, B_ONLY);
    h.drain(&b);
    key_raw(&mut h, KEY_LEFT_CTRL, KeyState::Pressed);
    key_raw(&mut h, KEY_V, KeyState::Pressed);
    // B never reads: the loop retries, then abandons the paste and goes idle.
    for _ in 0..(MAX_DELIVERY_STALLS as usize + 4) {
        h.pump_once();
    }
    assert!(h.comp.clipboard().delivery().target().is_none());
    h.pump();
    let inbox = h.drain(&b);
    assert!(inbox.disconnected.is_none());
    assert!(
        pasted(&inbox).is_none(),
        "an incomplete paste never completes"
    );
    assert!(h.comp.client_for(b.conn.id()).is_some());
    // The next paste starts afresh (keys pushed without `pump`, which would not read B).
    key_raw(&mut h, KEY_V, KeyState::Released);
    key_raw(&mut h, KEY_V, KeyState::Pressed);
    let inbox = stream(&mut h, &b);
    assert_eq!(pasted(&inbox).unwrap().1, text);
}

#[test]
fn a_paste_chord_while_one_is_streaming_is_ignored() {
    let Pair {
        mut h, mut a, b, ..
    } = clip_pair();
    let text = "q".repeat(MAX_CLIPBOARD_BYTES);
    copy(&mut h, &mut a, &text);
    click(&mut h, B_ONLY);
    h.drain(&b);
    key_raw(&mut h, KEY_LEFT_CTRL, KeyState::Pressed);
    key_raw(&mut h, KEY_V, KeyState::Pressed);
    key_raw(&mut h, KEY_V, KeyState::Released);
    key_raw(&mut h, KEY_V, KeyState::Pressed);
    let inbox = stream(&mut h, &b);
    assert_eq!(
        count(&inbox, |e| matches!(e, Event::ClipboardPaste { .. })),
        1
    );
    assert_eq!(pasted(&inbox).unwrap().1, text);
    assert_eq!(drain_records(&mut h).len(), 1, "one paste, one record");
}

// ---- clearing -----------------------------------------------------------------------------

#[test]
fn the_clipboard_is_cleared_when_its_owner_disconnects() {
    let Pair {
        mut h, mut a, b, ..
    } = clip_pair();
    copy(&mut h, &mut a, "owned by A");
    // B going away does not touch A's clipboard.
    b.conn.close(&mut h.port, 0).unwrap();
    h.waiter.raise(WAKE_NOTICES);
    h.pump();
    assert_eq!(h.comp.clipboard().text(), Some("owned by A"));
    let mut c = h.connect(4);
    h.hello_with(&mut c, CLIP);
    // A closes: the text goes with it.
    a.conn.close(&mut h.port, 0).unwrap();
    h.waiter.raise(WAKE_NOTICES);
    h.pump();
    assert_eq!(h.comp.clipboard().text(), None);
    assert_eq!(h.comp.clipboard().owner(), None);
    let bc = h.buffer(&mut c, SIDE, SIDE, RED);
    map(&mut h, &mut c, bc, A_AT);
    h.drain(&c);
    ctrl_chord(&mut h, KEY_V);
    assert_eq!(count(&h.drain(&c), is_clipboard), 0);
    assert!(drain_records(&mut h).is_empty());
}

#[test]
fn a_new_copy_replaces_the_owner() {
    let Pair {
        mut h,
        mut a,
        mut b,
        ..
    } = clip_pair();
    copy(&mut h, &mut a, "A");
    click(&mut h, B_ONLY);
    h.drain(&a);
    copy(&mut h, &mut b, "B");
    assert_eq!(h.comp.clipboard().owner().unwrap().connection, b.conn.id());
    // A leaving no longer clears it.
    a.conn.close(&mut h.port, 0).unwrap();
    h.waiter.raise(WAKE_NOTICES);
    h.pump();
    assert_eq!(h.comp.clipboard().text(), Some("B"));
}

// ---- records ------------------------------------------------------------------------------

#[test]
fn each_paste_is_recorded_without_its_content() {
    let Pair {
        mut h, mut a, b, ..
    } = clip_pair();
    copy(&mut h, &mut a, "héllo");
    ctrl_chord(&mut h, KEY_V);
    click(&mut h, B_ONLY);
    ctrl_chord(&mut h, KEY_V);
    h.drain(&a);
    h.drain(&b);
    let (ia, ib) = (identity(&h, &a), identity(&h, &b));
    let records = drain_records(&mut h);
    assert_eq!(records.len(), 2);
    for (record, destination) in records.iter().zip([ia, ib]) {
        assert_eq!(record.source.pid, ia.pid);
        assert_eq!(record.source.domain, ia.domain);
        assert_eq!(record.destination.pid, destination.pid);
        assert_eq!(record.destination.domain, destination.domain);
        assert_eq!(record.bytes, "héllo".len() as u32);
    }
    assert!(drain_records(&mut h).is_empty(), "drained once");
    let line = paste_line(&records[1]);
    let line = line.as_str();
    assert_eq!(
        line,
        format!(
            "[COMP] paste source={} destination={} bytes=6",
            ia.pid, ib.pid
        )
    );
    assert!(!line.contains("llo"), "never the text");
    assert_eq!(
        crate::clipboard::report_failed_line(0xFFFF_FFFF_FFFF_FFF3).as_str(),
        "[COMP] paste ledger status=0xfffffffffffffff3"
    );
}
