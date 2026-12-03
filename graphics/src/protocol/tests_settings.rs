//! `ListDisplayModes`, `SetDisplayMode` and `DisplayModeOffered` (display settings, #473) wire
//! tests.

use super::event::Event;
use super::request::Request;
use super::*;
use crate::mode::{ModeEntry, ModeFlags, MAX_OFFERED_MODES};

fn entry(width: u32, height: u32, flags: ModeFlags) -> ModeEntry {
    ModeEntry {
        width_px: width,
        height_px: height,
        flags,
    }
}

fn offered(index: u8, count: u8, entry: ModeEntry) -> Event {
    Event::DisplayModeOffered {
        index,
        count,
        entry,
    }
}

#[test]
fn list_display_modes_is_an_empty_body() {
    let f = Request::ListDisplayModes.encode(4).unwrap();
    assert_eq!(read_u16_le(&f, 0), OP_LIST_DISPLAY_MODES);
    assert!(f[8..].iter().all(|&b| b == 0));
    assert_eq!(
        Request::decode(&f).unwrap().message,
        Request::ListDisplayModes
    );
}

#[test]
fn set_display_mode_carries_width_then_height() {
    let request = Request::SetDisplayMode {
        width: 1024,
        height: 768,
    };
    let f = request.encode(5).unwrap();
    assert_eq!(read_u16_le(&f, 0), OP_SET_DISPLAY_MODE);
    assert_eq!(read_u32_le(&f, 8), 0, "object is 0");
    assert_eq!(read_u32_le(&f, 12), 1024);
    assert_eq!(read_u32_le(&f, 16), 768);
    assert!(f[20..].iter().all(|&b| b == 0));
    let decoded = Request::decode(&f).unwrap();
    assert_eq!((decoded.tag, decoded.message), (5, request));
}

#[test]
fn a_size_that_is_no_size_is_malformed_both_ways() {
    let over = crate::limits::MAX_SURFACE_EXTENT + 1;
    for (width, height) in [
        (0, 0),
        (0, 480),
        (640, 0),
        (over, 480),
        (640, over),
        (u32::MAX, 1),
    ] {
        let request = Request::SetDisplayMode { width, height };
        assert_eq!(request.encode(1), Err(ProtocolError::MalformedFrame));
        let mut f = Request::SetDisplayMode {
            width: 640,
            height: 480,
        }
        .encode(1)
        .unwrap();
        write_u32_le(&mut f, 12, width);
        write_u32_le(&mut f, 16, height);
        assert_eq!(
            Request::decode(&f).unwrap_err().code,
            ProtocolError::MalformedFrame
        );
    }
}

#[test]
fn display_mode_offered_layout_and_round_trip() {
    let flags = ModeFlags::CURRENT.union(ModeFlags::SETTABLE);
    let event = offered(2, 5, entry(1280, 800, flags));
    let f = event.encode(7).unwrap();
    assert_eq!(read_u16_le(&f, 0), OP_DISPLAY_MODE_OFFERED);
    assert_eq!((f[12], f[13], f[14], f[15]), (2, 5, flags.0, 0));
    assert_eq!(read_u32_le(&f, 16), 1280);
    assert_eq!(read_u32_le(&f, 20), 800);
    assert!(f[24..].iter().all(|&b| b == 0));
    let decoded = Event::decode(&f).unwrap();
    assert_eq!((decoded.tag, decoded.message), (7, event));
}

#[test]
fn display_mode_offered_bounds_its_index_count_flags_and_size() {
    let good = entry(800, 600, ModeFlags::SETTABLE);
    let max = MAX_OFFERED_MODES as u8;
    assert!(offered(max - 1, max, good).encode(0).is_ok());
    for bad in [
        offered(0, 0, good),
        offered(1, 1, good),
        offered(0, max + 1, good),
        offered(0, 1, entry(800, 600, ModeFlags(1 << 3))),
        offered(0, 1, entry(0, 200, ModeFlags::SETTABLE)),
    ] {
        assert_eq!(bad.encode(0), Err(ProtocolError::MalformedFrame), "{bad:?}");
    }
    // The decoder applies the same checks to bytes it did not encode.
    let mut f = offered(0, 1, good).encode(0).unwrap();
    f[12] = 1;
    assert_eq!(
        Event::decode(&f).unwrap_err().code,
        ProtocolError::MalformedFrame
    );
    let mut f = offered(0, 1, good).encode(0).unwrap();
    f[15] = 1;
    assert_eq!(
        Event::decode(&f).unwrap_err().code,
        ProtocolError::ReservedBitsSet
    );
}

#[test]
fn display_settings_frames_have_object_zero() {
    let mut f = Request::ListDisplayModes.encode(0).unwrap();
    write_u32_le(&mut f, 8, 1);
    assert_eq!(
        Request::decode(&f).unwrap_err().code,
        ProtocolError::ReservedBitsSet
    );
}
