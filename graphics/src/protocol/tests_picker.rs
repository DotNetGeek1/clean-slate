//! #458: the file picker messages round-trip, and malformed ones are refused.

use super::picker::{PickMode, PickOutcome, PickedFile, PICKED_NAME_MAX};
use super::*;

fn picked(name: &[u8], writable: bool) -> PickOutcome {
    PickOutcome::Picked(PickedFile::new(0x0003_0002, (1 << 63) + 42, writable, name).unwrap())
}

fn outcomes() -> [PickOutcome; 6] {
    [
        picked(b"notes.txt", false),
        picked(&[b'n'; PICKED_NAME_MAX], true),
        PickOutcome::Cancelled,
        PickOutcome::Busy,
        PickOutcome::Unavailable,
        PickOutcome::Failed,
    ]
}

#[test]
fn every_picker_message_round_trips() {
    for mode in [PickMode::Open, PickMode::Save] {
        let request = Request::PickerOpen { mode };
        let frame = request.encode(7).unwrap();
        assert_eq!(Request::decode(&frame).unwrap().message, request);
        let event = Event::PickerBegin { mode };
        let frame = event.encode(0).unwrap();
        assert_eq!(Event::decode(&frame).unwrap().message, event);
    }
    for outcome in outcomes() {
        let request = Request::PickerDone { outcome };
        assert_eq!(
            Request::decode(&request.encode(1).unwrap())
                .unwrap()
                .message,
            request
        );
        let event = Event::PickerResult { outcome };
        assert_eq!(
            Event::decode(&event.encode(0).unwrap()).unwrap().message,
            event
        );
    }
    let cancel = Event::PickerCancel;
    assert_eq!(
        Event::decode(&cancel.encode(0).unwrap()).unwrap().message,
        cancel
    );
}

#[test]
fn a_picked_file_frame_has_the_documented_layout() {
    let frame = Event::PickerResult {
        outcome: picked(b"a.txt", true),
    }
    .encode(0)
    .unwrap();
    assert_eq!(read_u16_le(&frame, 0), OP_PICKER_RESULT);
    assert_eq!(frame[12], 1, "status picked");
    assert_eq!(frame[13], 1, "writable");
    assert_eq!(frame[14], 5, "name length");
    assert_eq!(read_u64_le(&frame, 16), 0x0003_0002);
    assert_eq!(read_u64_le(&frame, 24), (1 << 63) + 42);
    assert_eq!(&frame[32..37], b"a.txt");
    assert!(frame[37..].iter().all(|b| *b == 0));
}

#[test]
fn an_app_cannot_name_a_file_or_folder_in_its_request() {
    // `PickerOpen` carries a mode and nothing else: any other byte is refused.
    let mut frame = Request::PickerOpen {
        mode: PickMode::Open,
    }
    .encode(1)
    .unwrap();
    for at in 13..64 {
        let mut bad = frame;
        bad[at] = b'x';
        assert_eq!(
            Request::decode(&bad).unwrap_err().code,
            ProtocolError::ReservedBitsSet,
            "byte {at}"
        );
    }
    for mode in [0u8, 3, 255] {
        frame[12] = mode;
        assert_eq!(
            Request::decode(&frame).unwrap_err().code,
            ProtocolError::MalformedFrame
        );
    }
    // The object field must be zero.
    let mut bad = Request::PickerOpen {
        mode: PickMode::Save,
    }
    .encode(1)
    .unwrap();
    write_u32_le(&mut bad, 8, 5);
    assert!(Request::decode(&bad).is_err());
}

#[test]
fn malformed_outcomes_are_refused() {
    let good = Request::PickerDone {
        outcome: picked(b"a.txt", false),
    }
    .encode(1)
    .unwrap();
    let mut cases = Vec::new();
    let mut bad = good;
    bad[12] = 9;
    cases.push(bad);
    let mut bad = good;
    bad[13] = 2;
    cases.push(bad);
    let mut bad = good;
    bad[14] = 0;
    cases.push(bad);
    let mut bad = good;
    bad[14] = PICKED_NAME_MAX as u8 + 1;
    cases.push(bad);
    let mut bad = good;
    bad[15] = 1;
    cases.push(bad);
    let mut bad = good;
    write_u64_le(&mut bad, 16, 0);
    cases.push(bad);
    let mut bad = good;
    write_u64_le(&mut bad, 24, 0);
    cases.push(bad);
    let mut bad = good;
    bad[40] = b'z';
    cases.push(bad);
    let mut bad = good;
    bad[33] = b'/';
    cases.push(bad);
    let mut bad = good;
    bad[33] = 0x07;
    cases.push(bad);
    let mut bad = good;
    bad[33] = 0xFF;
    cases.push(bad);
    // A cancel carries nothing else.
    let mut bad = Request::PickerDone {
        outcome: PickOutcome::Cancelled,
    }
    .encode(1)
    .unwrap();
    bad[20] = 1;
    cases.push(bad);
    for (index, bytes) in cases.iter().enumerate() {
        assert!(Request::decode(bytes).is_err(), "case {index}");
        let mut event = *bytes;
        write_u16_le(&mut event, 0, OP_PICKER_RESULT);
        write_u32_le(&mut event, 4, 0);
        assert!(Event::decode(&event).is_err(), "event case {index}");
    }
    for name in [&b""[..], b"a/b", &[b'x'; PICKED_NAME_MAX + 1], b"\xff"] {
        assert!(PickedFile::new(1, 1, false, name).is_none());
    }
    assert!(PickedFile::new(0, 1, false, b"a").is_none());
    assert!(PickedFile::new(1, 0, false, b"a").is_none());
}

#[test]
fn the_server_offers_the_picker_to_every_client() {
    assert!(M10_SERVER_FEATURES.contains(Features(Features::FILE_PICKER)));
    assert!(Features(Features::KNOWN).contains(Features(Features::FILE_PICKER)));
}
