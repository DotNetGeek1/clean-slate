//! Clipboard feature (#457) wire tests: every message's layout and bounds, and the chunk
//! reassembly both ends use.

use super::clipboard::{
    chunks, ClipboardAssembler, ClipboardChunk, ClipboardError, ClipboardKind,
    CLIPBOARD_CHUNK_BYTES, MAX_CLIPBOARD_BYTES, MAX_CLIPBOARD_CHUNKS,
};
use super::event::Event;
use super::request::Request;
use super::*;
use crate::ids::Serial;

const MAX: u32 = MAX_CLIPBOARD_BYTES as u32;

fn chunk(bytes: &[u8]) -> ClipboardChunk {
    ClipboardChunk::new(bytes).unwrap()
}

fn request_code(frame: &[u8; FRAME_BYTES]) -> ProtocolError {
    Request::decode(frame).unwrap_err().code
}

fn event_code(frame: &[u8; FRAME_BYTES]) -> ProtocolError {
    Event::decode(frame).unwrap_err().code
}

#[test]
fn the_feature_has_its_own_bit_and_opcode_range() {
    assert_eq!(Features::CLIPBOARD, 1 << 8);
    assert!(M10_SERVER_FEATURES.contains(Features(Features::CLIPBOARD)));
    assert!(SHELL_SERVER_FEATURES.contains(Features(Features::CLIPBOARD)));
    for op in [OP_CLIPBOARD_OFFER, OP_CLIPBOARD_OFFER_DATA] {
        assert_eq!(op & 0xFF00, 0x0900);
    }
    for op in [OP_CLIPBOARD_REQUEST, OP_CLIPBOARD_PASTE, OP_CLIPBOARD_DATA] {
        assert_eq!(op & 0xFF00, 0x8900);
    }
    // The rest of the range is still unassigned.
    let mut f = [0u8; FRAME_BYTES];
    write_u16_le(&mut f, 0, 0x0902);
    assert_eq!(request_code(&f), ProtocolError::UnknownOpcode);
    write_u16_le(&mut f, 0, 0x8903);
    assert_eq!(event_code(&f), ProtocolError::UnknownOpcode);
    // An unknown bit above the clipboard's is still masked at negotiation.
    let (_, features) = negotiate(
        SERVER_VERSION,
        Features(u64::MAX),
        SERVER_VERSION,
        M10_SERVER_FEATURES,
    )
    .unwrap();
    assert_eq!(features, M10_SERVER_FEATURES);
}

#[test]
fn offer_layout_is_serial_then_total() {
    let f = Request::ClipboardOffer {
        serial: Serial(0x0102_0304),
        total: 0x0506,
    }
    .encode(9)
    .unwrap();
    assert_eq!(read_u16_le(&f, 0), OP_CLIPBOARD_OFFER);
    assert_eq!(read_u32_le(&f, 4), 9);
    assert_eq!(read_u32_le(&f, 8), 0, "object is 0");
    assert_eq!(read_u32_le(&f, 12), 0x0102_0304);
    assert_eq!(read_u32_le(&f, 16), 0x0506);
    assert!(f[20..].iter().all(|&b| b == 0));
}

#[test]
fn offer_bounds() {
    // Declining (total 0) and the limit itself are valid; one past the limit is not.
    for total in [0, 1, MAX] {
        let r = Request::ClipboardOffer {
            serial: Serial(1),
            total,
        };
        assert_eq!(Request::decode(&r.encode(1).unwrap()).unwrap().message, r);
    }
    let over = Request::ClipboardOffer {
        serial: Serial(1),
        total: MAX + 1,
    };
    assert_eq!(over.encode(1), Err(ProtocolError::LimitExceeded));
    let mut f = Request::ClipboardOffer {
        serial: Serial(1),
        total: MAX,
    }
    .encode(1)
    .unwrap();
    write_u32_le(&mut f, 16, MAX + 1);
    assert_eq!(request_code(&f), ProtocolError::LimitExceeded);
    assert!(!ProtocolError::LimitExceeded.is_fatal());
    write_u32_le(&mut f, 16, 1);
    write_u32_le(&mut f, 12, 0);
    assert_eq!(request_code(&f), ProtocolError::SerialMismatch);
    let zero = Request::ClipboardOffer {
        serial: Serial(0),
        total: 1,
    };
    assert_eq!(zero.encode(1), Err(ProtocolError::SerialMismatch));
    write_u32_le(&mut f, 12, 1);
    write_u32_le(&mut f, 8, 1);
    assert_eq!(request_code(&f), ProtocolError::ReservedBitsSet);
}

#[test]
fn offer_data_layout_is_serial_offset_len_then_bytes() {
    let f = Request::ClipboardOfferData {
        serial: Serial(3),
        offset: 80,
        chunk: chunk("é!".as_bytes()),
    }
    .encode(2)
    .unwrap();
    assert_eq!(read_u16_le(&f, 0), OP_CLIPBOARD_OFFER_DATA);
    assert_eq!(read_u32_le(&f, 8), 0);
    assert_eq!(read_u32_le(&f, 12), 3);
    assert_eq!(read_u32_le(&f, 16), 80);
    assert_eq!(f[20], 3);
    assert!(f[21..24].iter().all(|&b| b == 0));
    assert_eq!(&f[24..27], "é!".as_bytes());
    assert!(f[27..].iter().all(|&b| b == 0));
}

#[test]
fn data_frames_check_len_padding_and_range() {
    let req = Request::ClipboardOfferData {
        serial: Serial(3),
        offset: 0,
        chunk: chunk(b"ab"),
    }
    .encode(1)
    .unwrap();
    let ev = Event::ClipboardData {
        serial: Serial(3),
        offset: 0,
        chunk: chunk(b"ab"),
    }
    .encode(0)
    .unwrap();
    for (frame, is_request) in [(req, true), (ev, false)] {
        let decode = |f: &[u8; FRAME_BYTES]| {
            if is_request {
                request_code(f)
            } else {
                event_code(f)
            }
        };
        let mut f = frame;
        f[20] = 0;
        assert_eq!(decode(&f), ProtocolError::MalformedFrame, "len 0");
        f[20] = (CLIPBOARD_CHUNK_BYTES + 1) as u8;
        assert_eq!(decode(&f), ProtocolError::MalformedFrame, "len 41");
        let mut f = frame;
        f[26] = b'c';
        assert_eq!(decode(&f), ProtocolError::ReservedBitsSet, "byte past len");
        let mut f = frame;
        f[22] = 1;
        assert_eq!(decode(&f), ProtocolError::ReservedBitsSet, "padding 21..24");
        // Any byte value is allowed inside the chunk: only a whole transfer is UTF-8.
        let mut f = frame;
        f[24] = 0xFF;
        assert!(if is_request {
            Request::decode(&f).is_ok()
        } else {
            Event::decode(&f).is_ok()
        });
    }
    // A chunk that would end past the limit: a client's is LimitExceeded (recoverable), the
    // compositor's would be malformed.
    let mut f = req;
    write_u32_le(&mut f, 16, MAX - 1);
    assert_eq!(request_code(&f), ProtocolError::LimitExceeded);
    write_u32_le(&mut f, 16, MAX - 2);
    assert!(Request::decode(&f).is_ok(), "ends exactly at the limit");
    write_u32_le(&mut f, 16, u32::MAX);
    assert_eq!(
        request_code(&f),
        ProtocolError::LimitExceeded,
        "no overflow"
    );
    let mut f = ev;
    write_u32_le(&mut f, 16, MAX - 1);
    assert_eq!(event_code(&f), ProtocolError::MalformedFrame);
    let over = Request::ClipboardOfferData {
        serial: Serial(1),
        offset: MAX,
        chunk: chunk(b"a"),
    };
    assert_eq!(over.encode(1), Err(ProtocolError::LimitExceeded));
    let mut f = req;
    write_u32_le(&mut f, 12, 0);
    assert_eq!(request_code(&f), ProtocolError::SerialMismatch);
    let mut f = ev;
    write_u32_le(&mut f, 12, 0);
    assert_eq!(event_code(&f), ProtocolError::MalformedFrame);
}

#[test]
fn request_event_layout_is_serial_then_kind() {
    for kind in [ClipboardKind::Copy, ClipboardKind::Cut] {
        let f = Event::ClipboardRequest {
            serial: Serial(0x11),
            kind,
        }
        .encode(0)
        .unwrap();
        assert_eq!(read_u16_le(&f, 0), OP_CLIPBOARD_REQUEST);
        assert_eq!(read_u32_le(&f, 12), 0x11);
        assert_eq!(f[16], kind.as_u8());
        assert!(f[17..].iter().all(|&b| b == 0));
    }
    let mut f = Event::ClipboardRequest {
        serial: Serial(1),
        kind: ClipboardKind::Copy,
    }
    .encode(0)
    .unwrap();
    for bad in [0u8, 3, 0xFF] {
        f[16] = bad;
        assert_eq!(event_code(&f), ProtocolError::MalformedFrame);
    }
    assert_eq!(ClipboardKind::from_u8(1), Some(ClipboardKind::Copy));
    assert_eq!(ClipboardKind::from_u8(2), Some(ClipboardKind::Cut));
    f[16] = 1;
    write_u32_le(&mut f, 12, 0);
    assert_eq!(event_code(&f), ProtocolError::MalformedFrame);
}

#[test]
fn paste_event_layout_and_total_bounds() {
    let f = Event::ClipboardPaste {
        serial: Serial(9),
        total: 300,
    }
    .encode(0)
    .unwrap();
    assert_eq!(read_u16_le(&f, 0), OP_CLIPBOARD_PASTE);
    assert_eq!(read_u32_le(&f, 12), 9);
    assert_eq!(read_u32_le(&f, 16), 300);
    assert!(f[20..].iter().all(|&b| b == 0));
    for bad in [0, MAX + 1, u32::MAX] {
        let e = Event::ClipboardPaste {
            serial: Serial(9),
            total: bad,
        };
        assert_eq!(e.encode(0), Err(ProtocolError::MalformedFrame), "{bad}");
        let mut g = f;
        write_u32_le(&mut g, 16, bad);
        assert_eq!(event_code(&g), ProtocolError::MalformedFrame, "{bad}");
    }
}

#[test]
fn chunk_bounds() {
    assert!(ClipboardChunk::new(&[]).is_none());
    assert!(ClipboardChunk::new(&[0; CLIPBOARD_CHUNK_BYTES + 1]).is_none());
    let full = chunk(&[7; CLIPBOARD_CHUNK_BYTES]);
    assert_eq!(full.len(), CLIPBOARD_CHUNK_BYTES);
    assert!(!full.is_empty());
    assert_eq!(MAX_CLIPBOARD_CHUNKS, 410);
}

#[test]
fn chunks_cover_the_text_in_order() {
    let text = "ü".repeat(100); // 200 bytes: five whole chunks
    let parts: Vec<(u32, ClipboardChunk)> = chunks(text.as_bytes()).collect();
    assert_eq!(parts.len(), 5);
    let mut joined = Vec::new();
    for (i, (offset, part)) in parts.iter().enumerate() {
        assert_eq!(*offset as usize, i * CLIPBOARD_CHUNK_BYTES);
        joined.extend_from_slice(part.as_bytes());
    }
    assert_eq!(joined, text.as_bytes());
    assert_eq!(chunks(b"").count(), 0);
    let max = vec![b'a'; MAX_CLIPBOARD_BYTES];
    assert_eq!(chunks(&max).count(), MAX_CLIPBOARD_CHUNKS);
    let last = chunks(&max).last().unwrap();
    assert_eq!(last.0 as usize + last.1.len(), MAX_CLIPBOARD_BYTES);
}

fn assemble(asm: &mut ClipboardAssembler, serial: Serial, text: &[u8]) -> Option<String> {
    asm.begin(serial, text.len() as u32).unwrap();
    let mut done = None;
    for (offset, part) in chunks(text) {
        assert!(done.is_none(), "complete before the last chunk");
        done = asm.push(serial, offset, &part).unwrap().map(str::to_owned);
    }
    done
}

#[test]
fn assembler_rebuilds_text_split_inside_characters() {
    let mut asm = Box::new(ClipboardAssembler::new());
    // 3-byte characters across 40-byte chunks: a chunk boundary falls inside one.
    let text = "€".repeat(50);
    assert_eq!(
        assemble(&mut asm, Serial(4), text.as_bytes()).as_deref(),
        Some(text.as_str())
    );
    assert_eq!(asm.in_progress(), None, "a complete transfer ends");
    let max = "m".repeat(MAX_CLIPBOARD_BYTES);
    assert_eq!(
        assemble(&mut asm, Serial(5), max.as_bytes()).as_deref(),
        Some(max.as_str())
    );
    // A finished serial cannot be fed again.
    assert_eq!(
        asm.push(Serial(5), 0, &chunk(b"m")),
        Err(ClipboardError::NoTransfer)
    );
}

#[test]
fn assembler_refuses_bad_totals() {
    let mut asm = Box::new(ClipboardAssembler::new());
    assert_eq!(asm.begin(Serial(1), 0), Err(ClipboardError::TooLarge));
    assert_eq!(asm.begin(Serial(1), MAX + 1), Err(ClipboardError::TooLarge));
    assert_eq!(asm.in_progress(), None);
    assert!(asm.begin(Serial(1), MAX).is_ok());
}

#[test]
fn assembler_refuses_too_many_bytes_for_the_total() {
    let mut asm = Box::new(ClipboardAssembler::new());
    asm.begin(Serial(1), 3).unwrap();
    assert_eq!(asm.push(Serial(1), 0, &chunk(b"ab")), Ok(None));
    // Two more bytes would pass the declared total of 3: the transfer is abandoned.
    assert_eq!(
        asm.push(Serial(1), 2, &chunk(b"cd")),
        Err(ClipboardError::Overrun)
    );
    assert_eq!(asm.in_progress(), None);
    assert_eq!(
        asm.push(Serial(1), 2, &chunk(b"c")),
        Err(ClipboardError::NoTransfer)
    );
    // A chunk past a total that is otherwise exactly met (one chunk too many).
    asm.begin(Serial(2), 40).unwrap();
    assert!(asm
        .push(Serial(2), 0, &chunk(&[b'x'; 40]))
        .unwrap()
        .is_some());
    assert_eq!(
        asm.push(Serial(2), 40, &chunk(b"y")),
        Err(ClipboardError::NoTransfer)
    );
}

#[test]
fn assembler_refuses_out_of_order_chunks() {
    let mut asm = Box::new(ClipboardAssembler::new());
    let text = [b'q'; 120];
    asm.begin(Serial(8), 120).unwrap();
    assert_eq!(asm.push(Serial(8), 0, &chunk(&text[..40])), Ok(None));
    // Skipping a chunk, repeating one and going back are all out of order.
    for offset in [80, 0, 39] {
        asm.begin(Serial(8), 120).unwrap();
        asm.push(Serial(8), 0, &chunk(&text[..40])).unwrap();
        assert_eq!(
            asm.push(Serial(8), offset, &chunk(&text[..40])),
            Err(ClipboardError::OutOfOrder),
            "{offset}"
        );
        assert_eq!(asm.in_progress(), None);
    }
}

#[test]
fn assembler_ignores_chunks_of_another_transfer() {
    let mut asm = Box::new(ClipboardAssembler::new());
    asm.begin(Serial(10), 4).unwrap();
    assert_eq!(asm.push(Serial(10), 0, &chunk(b"ab")), Ok(None));
    // Interleaved chunks naming another serial are refused and do not end this transfer.
    assert_eq!(
        asm.push(Serial(11), 2, &chunk(b"XY")),
        Err(ClipboardError::NoTransfer)
    );
    assert_eq!(asm.in_progress(), Some(Serial(10)));
    assert_eq!(asm.push(Serial(10), 2, &chunk(b"cd")), Ok(Some("abcd")));
}

#[test]
fn assembler_refuses_text_that_is_not_utf8() {
    let mut asm = Box::new(ClipboardAssembler::new());
    asm.begin(Serial(1), 2).unwrap();
    assert_eq!(
        asm.push(Serial(1), 0, &chunk(&[0xC3, 0x28])),
        Err(ClipboardError::NotUtf8)
    );
    assert_eq!(asm.in_progress(), None);
    // A transfer that ends halfway through a character.
    asm.begin(Serial(2), 1).unwrap();
    assert_eq!(
        asm.push(Serial(2), 0, &chunk(&[0xE2])),
        Err(ClipboardError::NotUtf8)
    );
}

#[test]
fn a_new_transfer_abandons_the_old_one() {
    let mut asm = Box::new(ClipboardAssembler::new());
    asm.begin(Serial(1), 4).unwrap();
    asm.push(Serial(1), 0, &chunk(b"ab")).unwrap();
    asm.begin(Serial(2), 2).unwrap();
    assert_eq!(asm.received(), 0);
    assert_eq!(
        asm.push(Serial(1), 2, &chunk(b"cd")),
        Err(ClipboardError::NoTransfer)
    );
    assert_eq!(asm.push(Serial(2), 0, &chunk(b"zz")), Ok(Some("zz")));
}

#[test]
fn errors_map_to_protocol_codes() {
    assert_eq!(
        ClipboardError::NoTransfer.code(),
        ProtocolError::SerialMismatch
    );
    assert_eq!(
        ClipboardError::TooLarge.code(),
        ProtocolError::LimitExceeded
    );
    assert_eq!(ClipboardError::Overrun.code(), ProtocolError::LimitExceeded);
    assert_eq!(
        ClipboardError::OutOfOrder.code(),
        ProtocolError::ClipboardRejected
    );
    assert_eq!(
        ClipboardError::NotUtf8.code(),
        ProtocolError::ClipboardRejected
    );
    assert_eq!(ProtocolError::ClipboardRejected.code(), 60);
    assert!(!ProtocolError::ClipboardRejected.is_fatal());
}
