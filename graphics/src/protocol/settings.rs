//! Display settings requests (#473): the bodies of `ListDisplayModes`, `SetDisplayMode` and
//! `DisplayModeOffered`, in the output events range (`Features::OUTPUT_EVENTS`).
//!
//! A connection lists the output's modes and sets one only when its `Graphics` capability
//! carries `GFX_SETTINGS` (`role::RoleGrant::has_settings`); the compositor checks that on
//! every request from the envelope's rights, never from a request field. The same right lets
//! it send `SetKeyboardLayout` (#470).

use crate::limits::MAX_SURFACE_EXTENT;
use crate::mode::{ModeEntry, ModeFlags, MAX_OFFERED_MODES};

use super::{read_u32_le, write_u32_le, ProtocolError, FRAME_BYTES};

/// Each side of a size on the wire is `1..=MAX_SURFACE_EXTENT`; anything else is no size at all
/// (`MalformedFrame`). Whether the display offers it is the display's answer, not the codec's.
const fn size_on_wire(width: u32, height: u32) -> bool {
    width != 0 && height != 0 && width <= MAX_SURFACE_EXTENT && height <= MAX_SURFACE_EXTENT
}

/// `SetDisplayMode`'s body: `width` u32 @12, `height` u32 @16.
pub(super) fn encode_set_mode(
    out: &mut [u8; FRAME_BYTES],
    width: u32,
    height: u32,
) -> Result<(), ProtocolError> {
    if !size_on_wire(width, height) {
        return Err(ProtocolError::MalformedFrame);
    }
    write_u32_le(out, 12, width);
    write_u32_le(out, 16, height);
    Ok(())
}

pub(super) fn decode_set_mode(bytes: &[u8]) -> Result<(u32, u32), ProtocolError> {
    let width = read_u32_le(bytes, 12);
    let height = read_u32_le(bytes, 16);
    if !size_on_wire(width, height) {
        return Err(ProtocolError::MalformedFrame);
    }
    Ok((width, height))
}

/// `DisplayModeOffered`'s body: `index` u8 @12, `count` u8 @13 (1..=`MAX_OFFERED_MODES`,
/// `index < count`), `flags` u8 @14 (`ModeFlags::KNOWN` bits only), 15 zero, `width` u32 @16,
/// `height` u32 @20 (each side `1..=MAX_SURFACE_EXTENT`).
pub(super) fn encode_offered(
    out: &mut [u8; FRAME_BYTES],
    index: u8,
    count: u8,
    entry: ModeEntry,
) -> Result<(), ProtocolError> {
    check_offered(index, count, entry)?;
    out[12] = index;
    out[13] = count;
    out[14] = entry.flags.0;
    write_u32_le(out, 16, entry.width_px);
    write_u32_le(out, 20, entry.height_px);
    Ok(())
}

pub(super) fn decode_offered(bytes: &[u8]) -> Result<(u8, u8, ModeEntry), ProtocolError> {
    let entry = ModeEntry {
        width_px: read_u32_le(bytes, 16),
        height_px: read_u32_le(bytes, 20),
        flags: ModeFlags(bytes[14]),
    };
    check_offered(bytes[12], bytes[13], entry)?;
    Ok((bytes[12], bytes[13], entry))
}

fn check_offered(index: u8, count: u8, entry: ModeEntry) -> Result<(), ProtocolError> {
    if count == 0 || usize::from(count) > MAX_OFFERED_MODES || index >= count {
        return Err(ProtocolError::MalformedFrame);
    }
    if entry.flags.0 & !ModeFlags::KNOWN.0 != 0 {
        return Err(ProtocolError::MalformedFrame);
    }
    if !size_on_wire(entry.width_px, entry.height_px) {
        return Err(ProtocolError::MalformedFrame);
    }
    Ok(())
}
