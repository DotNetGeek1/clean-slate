//! `Text` and `KeyRepeat` (text input feature, #309), `SetKeyboardLayout` (#470), and
//! `SetComposition` and `Preedit` (#472) wire tests.

use super::event::Event;
use super::request::Request;
use super::*;
use crate::ids::{ObjectId, Serial, SurfaceId};
use crate::input::{KeyUsage, Modifiers, TextRun, TEXT_RUN_MAX_BYTES};
use crate::keymap::{ComposeMode, LayoutId};

fn text(s: &str) -> [u8; FRAME_BYTES] {
    Event::Text {
        serial: Serial(3),
        time_ns: 0x0102_0304_0506_0708,
        text: TextRun::new(s).unwrap(),
    }
    .encode(9)
    .unwrap()
}

fn code(frame: &[u8; FRAME_BYTES]) -> ProtocolError {
    Event::decode(frame).unwrap_err().code
}

#[test]
fn text_layout_is_serial_time_len_then_utf8() {
    let f = text("ß!");
    assert_eq!(read_u16_le(&f, 0), OP_TEXT);
    assert_eq!(read_u32_le(&f, 8), 0, "object is 0");
    assert_eq!(read_u32_le(&f, 12), 3);
    assert_eq!(read_u64_le(&f, 16), 0x0102_0304_0506_0708);
    assert_eq!(f[24], 3);
    assert_eq!(&f[28..31], "ß!".as_bytes());
    assert!(f[31..].iter().all(|&b| b == 0));
}

#[test]
fn text_run_bounds() {
    assert!(TextRun::new("").is_none());
    assert!(TextRun::new(&"x".repeat(TEXT_RUN_MAX_BYTES)).is_some());
    assert!(TextRun::new(&"x".repeat(TEXT_RUN_MAX_BYTES + 1)).is_none());
    for control in ["\r", "\n", "\t", "\u{8}", "\u{1b}", "\u{7f}", "a\u{0}"] {
        assert!(TextRun::new(control).is_none(), "{control:?}");
    }
    assert_eq!(TextRun::from_char('q').unwrap().as_str(), "q");
    assert!(TextRun::from_char('\r').is_none());
    let full = text(&"y".repeat(TEXT_RUN_MAX_BYTES));
    match Event::decode(&full).unwrap().message {
        Event::Text { text, .. } => assert_eq!(text.len(), TEXT_RUN_MAX_BYTES),
        other => panic!("{other:?}"),
    }
}

#[test]
fn text_rejects_bad_lengths_padding_and_utf8() {
    let mut f = text("a");
    f[24] = 0;
    assert_eq!(code(&f), ProtocolError::MalformedFrame);
    f[24] = (TEXT_RUN_MAX_BYTES + 1) as u8;
    assert_eq!(code(&f), ProtocolError::MalformedFrame);

    let mut f = text("a");
    f[29] = b'b';
    assert_eq!(code(&f), ProtocolError::ReservedBitsSet, "byte past len");
    let mut f = text("a");
    f[26] = 1;
    assert_eq!(code(&f), ProtocolError::ReservedBitsSet, "static pad");

    let mut f = text("ab");
    f[28] = 0xC3;
    f[29] = 0x28;
    assert_eq!(code(&f), ProtocolError::MalformedFrame, "invalid UTF-8");
    let mut f = text("ab");
    f[29] = b'\n';
    assert_eq!(code(&f), ProtocolError::MalformedFrame, "control character");

    let mut f = text("a");
    write_u32_le(&mut f, 12, 0);
    assert_eq!(code(&f), ProtocolError::MalformedFrame, "serial 0");
    let mut f = text("a");
    write_u32_le(&mut f, 8, 1);
    assert_eq!(code(&f), ProtocolError::ReservedBitsSet, "object must be 0");
}

#[test]
fn key_repeat_shares_key_offsets() {
    let repeat = Event::KeyRepeat {
        serial: Serial(4),
        time_ns: 77,
        usage: KeyUsage(0x2A),
        modifiers: Modifiers::from_bits(Modifiers::SHIFT).unwrap(),
    };
    let f = repeat.encode(1).unwrap();
    assert_eq!(read_u16_le(&f, 0), OP_KEY_REPEAT);
    assert_eq!(read_u32_le(&f, 12), 4);
    assert_eq!(read_u64_le(&f, 16), 77);
    assert_eq!(read_u16_le(&f, 24), 0x2A);
    assert_eq!(f[26], 0, "no state byte");
    assert_eq!(read_u16_le(&f, 28), Modifiers::SHIFT);

    let mut bad = f;
    write_u16_le(&mut bad, 24, 0x03);
    assert_eq!(code(&bad), ProtocolError::MalformedFrame);
    let mut bad = f;
    write_u16_le(&mut bad, 28, 1 << 6);
    assert_eq!(code(&bad), ProtocolError::ReservedBitsSet);
    let mut bad = f;
    bad[26] = 1;
    assert_eq!(code(&bad), ProtocolError::ReservedBitsSet);
}

#[test]
fn set_keyboard_layout_carries_a_nonzero_id() {
    let f = Request::SetKeyboardLayout {
        layout: LayoutId::FR,
    }
    .encode(5)
    .unwrap();
    assert_eq!(read_u16_le(&f, 0), OP_SET_KEYBOARD_LAYOUT);
    assert_eq!(read_u32_le(&f, 4), 5);
    assert_eq!(read_u32_le(&f, 8), 0, "object is 0");
    assert_eq!(read_u16_le(&f, 12), 4);
    assert!(f[14..].iter().all(|&b| b == 0));
    assert_eq!(
        Request::decode(&f).unwrap().message,
        Request::SetKeyboardLayout {
            layout: LayoutId::FR
        }
    );

    let req_code = |frame: &[u8; FRAME_BYTES]| Request::decode(frame).unwrap_err().code;
    let mut zero = f;
    write_u16_le(&mut zero, 12, 0);
    assert_eq!(req_code(&zero), ProtocolError::MalformedFrame);
    assert_eq!(
        Request::SetKeyboardLayout {
            layout: LayoutId(0)
        }
        .encode(1)
        .unwrap_err(),
        ProtocolError::MalformedFrame
    );
    let mut pad = f;
    pad[14] = 1;
    assert_eq!(req_code(&pad), ProtocolError::ReservedBitsSet);
    let mut object = f;
    write_u32_le(&mut object, 8, 1);
    assert_eq!(req_code(&object), ProtocolError::ReservedBitsSet);
    // An id this side does not know still decodes: the compositor refuses it recoverably.
    let mut unknown = f;
    write_u16_le(&mut unknown, 12, 0x7777);
    assert_eq!(
        Request::decode(&unknown).unwrap().message,
        Request::SetKeyboardLayout {
            layout: LayoutId(0x7777)
        }
    );
}

fn preedit(s: Option<&str>) -> [u8; FRAME_BYTES] {
    Event::Preedit {
        serial: Serial(3),
        time_ns: 0x0102_0304_0506_0708,
        text: s.map(|s| TextRun::new(s).unwrap()),
    }
    .encode(9)
    .unwrap()
}

#[test]
fn preedit_is_laid_out_as_text() {
    let f = preedit(Some("´"));
    let t = text("´");
    assert_eq!(read_u16_le(&f, 0), OP_PREEDIT);
    assert_eq!(f[2..], t[2..], "only the opcode differs from Text");
    assert_eq!(
        Event::decode(&f).unwrap().message,
        Event::Preedit {
            serial: Serial(3),
            time_ns: 0x0102_0304_0506_0708,
            text: TextRun::new("´"),
        }
    );
}

#[test]
fn an_empty_preedit_clears_and_is_all_zero_past_the_time() {
    let f = preedit(None);
    assert_eq!(read_u16_le(&f, 0), OP_PREEDIT);
    assert_eq!(read_u32_le(&f, 8), 0, "object is 0");
    assert_eq!(read_u32_le(&f, 12), 3);
    assert_eq!(read_u64_le(&f, 16), 0x0102_0304_0506_0708);
    assert!(f[24..].iter().all(|&b| b == 0), "len 0, no text");
    match Event::decode(&f).unwrap().message {
        Event::Preedit { text, .. } => assert_eq!(text, None),
        other => panic!("{other:?}"),
    }
    // Text never has a zero length; Preedit does.
    let mut empty_text = f;
    write_u16_le(&mut empty_text, 0, OP_TEXT);
    assert_eq!(code(&empty_text), ProtocolError::MalformedFrame);
}

#[test]
fn preedit_length_bounds_padding_and_utf8() {
    let full = preedit(Some(&"ü".repeat(TEXT_RUN_MAX_BYTES / 2)));
    match Event::decode(&full).unwrap().message {
        Event::Preedit { text: Some(t), .. } => assert_eq!(t.len(), TEXT_RUN_MAX_BYTES),
        other => panic!("{other:?}"),
    }
    let mut long = preedit(Some("a"));
    long[24] = (TEXT_RUN_MAX_BYTES + 1) as u8;
    assert_eq!(code(&long), ProtocolError::MalformedFrame, "past 36 bytes");
    long[24] = 0xFF;
    assert_eq!(code(&long), ProtocolError::MalformedFrame);

    let mut past = preedit(Some("a"));
    past[29] = b'b';
    assert_eq!(code(&past), ProtocolError::ReservedBitsSet, "byte past len");
    let mut stray = preedit(None);
    stray[28] = b'x';
    assert_eq!(
        code(&stray),
        ProtocolError::ReservedBitsSet,
        "text under a clear"
    );
    let mut pad = preedit(Some("a"));
    pad[25] = 1;
    assert_eq!(code(&pad), ProtocolError::ReservedBitsSet, "static pad");

    let mut bad = preedit(Some("ab"));
    bad[28] = 0xC3;
    bad[29] = 0x28;
    assert_eq!(code(&bad), ProtocolError::MalformedFrame, "invalid UTF-8");
    let mut control = preedit(Some("ab"));
    control[29] = 0x1B;
    assert_eq!(code(&control), ProtocolError::MalformedFrame, "control");

    let mut serial = preedit(None);
    write_u32_le(&mut serial, 12, 0);
    assert_eq!(code(&serial), ProtocolError::MalformedFrame, "serial 0");
    assert_eq!(
        Event::Preedit {
            serial: Serial(0),
            time_ns: 0,
            text: None,
        }
        .encode(1)
        .unwrap_err(),
        ProtocolError::MalformedFrame
    );
    let mut object = preedit(None);
    write_u32_le(&mut object, 8, 1);
    assert_eq!(
        code(&object),
        ProtocolError::ReservedBitsSet,
        "object must be 0"
    );
}

fn surface() -> SurfaceId {
    SurfaceId(ObjectId::new(1, 1).unwrap())
}

#[test]
fn set_composition_names_a_surface_and_a_mode() {
    let req_code = |frame: &[u8; FRAME_BYTES]| Request::decode(frame).unwrap_err().code;
    for (mode, raw) in [
        (ComposeMode::Plain, 0u8),
        (ComposeMode::Preedit, 1),
        (ComposeMode::Off, 2),
    ] {
        let f = Request::SetComposition {
            surface: surface(),
            mode,
        }
        .encode(6)
        .unwrap();
        assert_eq!(read_u16_le(&f, 0), OP_SET_COMPOSITION);
        assert_eq!(read_u32_le(&f, 4), 6);
        assert_eq!(read_u32_le(&f, 8), surface().0.encode());
        assert_eq!(f[12], raw);
        assert!(f[13..].iter().all(|&b| b == 0));
        assert_eq!(
            Request::decode(&f).unwrap().message,
            Request::SetComposition {
                surface: surface(),
                mode
            }
        );
    }
    let f = Request::SetComposition {
        surface: surface(),
        mode: ComposeMode::Off,
    }
    .encode(6)
    .unwrap();
    let mut unknown = f;
    unknown[12] = 3;
    assert_eq!(req_code(&unknown), ProtocolError::MalformedFrame);
    let mut pad = f;
    pad[13] = 1;
    assert_eq!(req_code(&pad), ProtocolError::ReservedBitsSet);
    let mut none = f;
    write_u32_le(&mut none, 8, 0);
    assert_eq!(
        req_code(&none),
        ProtocolError::InvalidObject,
        "a surface is required"
    );
}
