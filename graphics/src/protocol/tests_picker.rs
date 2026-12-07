//! #458: the file picker messages round-trip, and malformed ones are refused. #572: every one
//! carries a serial, and frames of the shape before serials are refused, never misread.

use super::picker::{PickMode, PickOutcome, PickedFile, PICKED_HANDLE_BITS, PICKED_NAME_MAX};
use super::*;
use crate::ids::Serial;

fn picked(name: &[u8], writable: bool) -> PickOutcome {
    PickOutcome::Picked(PickedFile::new(0x0003_0002, (1 << 63) + 42, writable, name).unwrap())
}

fn outcomes() -> [PickOutcome; 7] {
    [
        picked(b"notes.txt", false),
        picked(&[b'n'; PICKED_NAME_MAX], true),
        // The widest handle a capability has.
        PickOutcome::Picked(
            PickedFile::new((1 << PICKED_HANDLE_BITS) - 1, u64::MAX, true, b"a").unwrap(),
        ),
        PickOutcome::Cancelled,
        PickOutcome::Busy,
        PickOutcome::Unavailable,
        PickOutcome::Failed,
    ]
}

#[test]
fn every_picker_message_round_trips() {
    for serial in [Serial(1), Serial(0x1234_5678), Serial(u32::MAX)] {
        for mode in [PickMode::Open, PickMode::Save] {
            let request = Request::PickerOpen { serial, mode };
            let frame = request.encode(7).unwrap();
            assert_eq!(Request::decode(&frame).unwrap().message, request);
            let event = Event::PickerBegin { serial, mode };
            let frame = event.encode(0).unwrap();
            assert_eq!(Event::decode(&frame).unwrap().message, event);
        }
        for outcome in outcomes() {
            let request = Request::PickerDone { serial, outcome };
            assert_eq!(
                Request::decode(&request.encode(1).unwrap())
                    .unwrap()
                    .message,
                request
            );
            let event = Event::PickerResult { serial, outcome };
            assert_eq!(
                Event::decode(&event.encode(0).unwrap()).unwrap().message,
                event
            );
        }
        let cancel = Event::PickerCancel { serial };
        assert_eq!(
            Event::decode(&cancel.encode(0).unwrap()).unwrap().message,
            cancel
        );
    }
}

#[test]
fn a_picked_file_frame_has_the_documented_layout() {
    let frame = Event::PickerResult {
        serial: Serial(0x0A0B_0C0D),
        outcome: picked(b"a.txt", true),
    }
    .encode(0)
    .unwrap();
    assert_eq!(read_u16_le(&frame, 0), OP_PICKER_RESULT);
    assert_eq!(read_u32_le(&frame, 12), 0x0A0B_0C0D, "serial");
    assert_eq!(frame[16], 1, "status picked");
    assert_eq!(frame[17], 1, "writable");
    assert_eq!(
        &frame[18..24],
        &[0x02, 0x00, 0x03, 0x00, 0x00, 0x00],
        "handle"
    );
    assert_eq!(read_u64_le(&frame, 24), (1 << 63) + 42);
    assert_eq!(&frame[32..37], b"a.txt");
    assert!(frame[37..].iter().all(|b| *b == 0));
    let open = Request::PickerOpen {
        serial: Serial(9),
        mode: PickMode::Save,
    }
    .encode(0)
    .unwrap();
    assert_eq!(read_u32_le(&open, 12), 9);
    assert_eq!(open[16], 2);
    assert!(open[17..].iter().all(|b| *b == 0));
    let cancel = Event::PickerCancel { serial: Serial(3) }.encode(0).unwrap();
    assert_eq!(read_u32_le(&cancel, 12), 3);
    assert!(cancel[16..].iter().all(|b| *b == 0));
}

#[test]
fn an_app_cannot_name_a_file_or_folder_in_its_request() {
    // `PickerOpen` carries a serial and a mode and nothing else: any other byte is refused.
    let mut frame = Request::PickerOpen {
        serial: Serial(1),
        mode: PickMode::Open,
    }
    .encode(1)
    .unwrap();
    for at in 17..64 {
        let mut bad = frame;
        bad[at] = b'x';
        assert_eq!(
            Request::decode(&bad).unwrap_err().code,
            ProtocolError::ReservedBitsSet,
            "byte {at}"
        );
    }
    for mode in [0u8, 3, 255] {
        frame[16] = mode;
        assert_eq!(
            Request::decode(&frame).unwrap_err().code,
            ProtocolError::MalformedFrame
        );
    }
    // The object field must be zero.
    let mut bad = Request::PickerOpen {
        serial: Serial(1),
        mode: PickMode::Save,
    }
    .encode(1)
    .unwrap();
    write_u32_le(&mut bad, 8, 5);
    assert!(Request::decode(&bad).is_err());
}

/// #572: a serial is never zero, whoever writes it.
#[test]
fn a_zero_serial_is_refused() {
    let open = Request::PickerOpen {
        serial: Serial(0),
        mode: PickMode::Open,
    };
    assert_eq!(open.encode(1).unwrap_err(), ProtocolError::SerialMismatch);
    let done = Request::PickerDone {
        serial: Serial(0),
        outcome: PickOutcome::Cancelled,
    };
    assert_eq!(done.encode(1).unwrap_err(), ProtocolError::SerialMismatch);
    for event in [
        Event::PickerBegin {
            serial: Serial(0),
            mode: PickMode::Open,
        },
        Event::PickerResult {
            serial: Serial(0),
            outcome: PickOutcome::Busy,
        },
        Event::PickerCancel { serial: Serial(0) },
    ] {
        assert_eq!(event.encode(0).unwrap_err(), ProtocolError::MalformedFrame);
    }
    let mut frame = Request::PickerOpen {
        serial: Serial(1),
        mode: PickMode::Open,
    }
    .encode(1)
    .unwrap();
    write_u32_le(&mut frame, 12, 0);
    assert_eq!(
        Request::decode(&frame).unwrap_err().code,
        ProtocolError::SerialMismatch
    );
}

/// #572: the frames as they were before serials (#458) are refused, never read as new ones.
#[test]
fn frames_of_the_shape_before_serials_are_refused() {
    let frame = |opcode: u16, body: &[u8]| {
        let mut out = [0u8; FRAME_BYTES];
        write_u16_le(&mut out, 0, opcode);
        out[12..12 + body.len()].copy_from_slice(body);
        out
    };
    // `PickerOpen` and `PickerBegin` were the mode at 12 and zeros: the mode now reads as the
    // serial and leaves no mode.
    for mode in [1u8, 2] {
        let open = frame(OP_PICKER_OPEN, &[mode]);
        assert_eq!(
            Request::decode(&open).unwrap_err().code,
            ProtocolError::MalformedFrame
        );
        let begin = frame(OP_PICKER_BEGIN, &[mode]);
        assert_eq!(
            Event::decode(&begin).unwrap_err().code,
            ProtocolError::MalformedFrame
        );
    }
    // `PickerCancel` was all zeros: no serial.
    assert_eq!(
        Event::decode(&frame(OP_PICKER_CANCEL, &[]))
            .unwrap_err()
            .code,
        ProtocolError::MalformedFrame
    );
    // `PickerDone` and `PickerResult` had opcodes that are now never assigned: every outcome of
    // the old layout, a picked file's included, is an unknown opcode.
    let mut old_picked = [0u8; 52];
    old_picked[0] = 1; // status picked
    old_picked[1] = 1; // writable
    old_picked[2] = 5; // name length
    old_picked[4..12].copy_from_slice(&0x0001_0001u64.to_le_bytes());
    old_picked[12..20].copy_from_slice(&((1u64 << 63) + 9).to_le_bytes());
    old_picked[20..25].copy_from_slice(b"a.txt");
    for body in [&old_picked[..], &[2], &[3], &[4], &[5]] {
        assert_eq!(
            Request::decode(&frame(0x0A01, body)).unwrap_err().code,
            ProtocolError::UnknownOpcode
        );
        assert_eq!(
            Event::decode(&frame(0x8A01, body)).unwrap_err().code,
            ProtocolError::UnknownOpcode
        );
    }
    assert_ne!(OP_PICKER_DONE, 0x0A01);
    assert_ne!(OP_PICKER_RESULT, 0x8A01);
}

#[test]
fn malformed_outcomes_are_refused() {
    let good = Request::PickerDone {
        serial: Serial(4),
        outcome: picked(b"a.txt", false),
    }
    .encode(1)
    .unwrap();
    let mut cases = Vec::new();
    let mut bad = good;
    write_u32_le(&mut bad, 12, 0);
    cases.push(bad);
    let mut bad = good;
    bad[16] = 9;
    cases.push(bad);
    let mut bad = good;
    bad[17] = 2;
    cases.push(bad);
    // An empty name.
    let mut bad = good;
    bad[32..37].fill(0);
    cases.push(bad);
    // A byte after the name's first zero.
    let mut bad = good;
    bad[40] = b'z';
    cases.push(bad);
    let mut bad = good;
    bad[18..24].fill(0);
    cases.push(bad);
    let mut bad = good;
    write_u64_le(&mut bad, 24, 0);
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
        serial: Serial(4),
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
    for name in [
        &b""[..],
        b"a/b",
        &[b'x'; PICKED_NAME_MAX + 1],
        b"\xff",
        b"a\0b",
    ] {
        assert!(PickedFile::new(1, 1, false, name).is_none());
    }
    assert!(PickedFile::new(0, 1, false, b"a").is_none());
    assert!(PickedFile::new(1, 0, false, b"a").is_none());
    assert!(PickedFile::new(1 << PICKED_HANDLE_BITS, 1, false, b"a").is_none());
}

/// #572 N1: a picked file whose public fields were changed after `PickedFile::new` to a
/// handle the frame cannot carry whole is refused at encode, never cut to 48 bits.
#[test]
fn a_wide_handle_is_refused_at_encode() {
    let mut file = PickedFile::new(0x0003_0002, (1 << 63) + 42, true, b"a.txt").unwrap();
    for (handle, object) in [
        (1u64 << PICKED_HANDLE_BITS | 2, file.object),
        (0, file.object),
        (2, 0),
    ] {
        file.handle = handle;
        file.object = object;
        let outcome = PickOutcome::Picked(file);
        let done = Request::PickerDone {
            serial: Serial(1),
            outcome,
        };
        assert_eq!(done.encode(1).unwrap_err(), ProtocolError::MalformedFrame);
        let result = Event::PickerResult {
            serial: Serial(1),
            outcome,
        };
        assert_eq!(result.encode(0).unwrap_err(), ProtocolError::MalformedFrame);
    }
}

#[test]
fn the_server_offers_the_picker_to_every_client() {
    assert!(M10_SERVER_FEATURES.contains(Features(Features::FILE_PICKER)));
    assert!(Features(Features::KNOWN).contains(Features(Features::FILE_PICKER)));
}
