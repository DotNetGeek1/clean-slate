//! File picker feature (#458): the messages between an app, the compositor and the file
//! picker service.
//!
//! An app sends `PickerOpen` with a [`PickMode`] and nothing else: no folder, no file name,
//! no suggestion, so it cannot steer the picker. The compositor accepts it only from the
//! client whose surface has keyboard focus, has the kernel open a pick session
//! (`PORT_OP_PICK_BEGIN`, which names the picker), and sends that picker `PickerBegin`. The
//! picker draws its own window; when the person picks a file, names a new one, or cancels, it
//! answers with `PickerDone`, which the compositor takes only from the session's picker and
//! passes to the app as `PickerResult`. If the app leaves first, the picker gets
//! `PickerCancel`.
//!
//! A [`PickOutcome::Picked`] carries the handle the kernel minted in the app's table, the
//! file's store id and its name. The handle is the only authority, and it is in the app's
//! capability table already; the frame only tells the app which slot holds it.
//!
//! **Serials (#572).** Every picker frame carries a serial, so an answer is tied to the request
//! it answers. The app names one in `PickerOpen`, greater than any it named before on its
//! connection (the compositor refuses a reused or smaller one with `SerialMismatch`), and the
//! `PickerResult` for that request quotes it, whether a picker answered or the compositor
//! refused at once (`Busy`, `Unavailable`). An app drops an answer whose serial is not the one
//! it waits on: an answer to a request it stopped waiting for. The compositor numbers each pick
//! session on its own, compositor-wide (`PickerBegin`), so the picker's `PickerDone` and the
//! compositor's `PickerCancel` quote the session they belong to, and a late answer from an
//! ended session is never taken for a new one; an app's serial is not used there, since two
//! apps may name the same one.
//!
//! A frame of the shape before serials is refused, never misread: `PickerOpen`, `PickerBegin`
//! and `PickerCancel` without a serial have zero where it now is (`SerialMismatch` in a
//! request, `MalformedFrame` in an event), and an old mode byte where the serial now starts
//! leaves the mode zero (`MalformedFrame`); `PickerDone` and `PickerResult` moved to new
//! opcodes, and their old ones (`0x0A01`, `0x8A01`) are never reassigned, so a frame of the old
//! shape decodes as `UnknownOpcode`.

use super::ProtocolError;
use crate::ids::Serial;

/// Most bytes of a file name in a picker frame: the store's longest name.
pub const PICKED_NAME_MAX: usize = 32;

/// Bits of a capability handle (its slot and generation). A picked file's handle wider than
/// this is no handle, and the frame carries only these bits.
pub const PICKED_HANDLE_BITS: u32 = 48;

/// What the app asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PickMode {
    /// An existing file, read only.
    Open = 1,
    /// A new file the person names, read and write.
    Save = 2,
}

impl PickMode {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Open),
            2 => Some(Self::Save),
            _ => None,
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// A file the person picked: the app's new handle on it, its store id and its name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PickedFile {
    /// The capability handle the kernel minted in the app's table.
    pub handle: u64,
    /// The file's store id, which the app's object requests name.
    pub object: u64,
    /// Whether the handle carries `WRITE` (a save).
    pub writable: bool,
    name: [u8; PICKED_NAME_MAX],
    name_len: u8,
}

impl PickedFile {
    /// `None` for a zero handle or object, a handle wider than [`PICKED_HANDLE_BITS`], or a
    /// name that is empty, too long, not UTF-8, or holds `/` or a control character.
    pub fn new(handle: u64, object: u64, writable: bool, name: &[u8]) -> Option<Self> {
        if handle == 0 || handle >> PICKED_HANDLE_BITS != 0 || object == 0 || !valid_name(name) {
            return None;
        }
        let mut file = Self {
            handle,
            object,
            writable,
            name: [0; PICKED_NAME_MAX],
            name_len: name.len() as u8,
        };
        file.name[..name.len()].copy_from_slice(name);
        Some(file)
    }

    pub fn name(&self) -> &str {
        // `new` and `decode` admit UTF-8 names only.
        core::str::from_utf8(&self.name[..usize::from(self.name_len)]).unwrap_or("")
    }
}

/// Whether `name` is a name a picker frame may carry. It holds no control character, so no
/// zero byte: the frame pads it with zeros and needs no length.
pub fn valid_name(name: &[u8]) -> bool {
    !name.is_empty()
        && name.len() <= PICKED_NAME_MAX
        && core::str::from_utf8(name)
            .is_ok_and(|text| !text.chars().any(|c| c == '/' || c.is_control()))
}

/// How a pick ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PickOutcome {
    /// The person picked (or named) a file; the app holds a handle on it.
    Picked(PickedFile),
    /// The person closed the picker without picking.
    Cancelled,
    /// Another pick is in progress; nothing was shown.
    Busy,
    /// No picker could be shown: no picker is running, or the request did not come from the
    /// focused window.
    Unavailable,
    /// The picker could not hand the file over.
    Failed,
}

const STATUS_PICKED: u8 = 1;
const STATUS_CANCELLED: u8 = 2;
const STATUS_BUSY: u8 = 3;
const STATUS_UNAVAILABLE: u8 = 4;
const STATUS_FAILED: u8 = 5;

/// Every picker frame's serial: a request's (`PickerOpen`, `PickerResult`) or a pick
/// session's (`PickerBegin`, `PickerDone`, `PickerCancel`).
const SERIAL_OFFSET: usize = 12;
/// The mode of `PickerOpen` and `PickerBegin`.
const MODE_OFFSET: usize = 16;
/// Offsets of an outcome body (`PickerDone`, `PickerResult`).
const STATUS_OFFSET: usize = 16;
const WRITABLE_OFFSET: usize = 17;
const HANDLE_OFFSET: usize = 18;
const OBJECT_OFFSET: usize = 24;
const NAME_OFFSET: usize = 32;
const HANDLE_BYTES: usize = PICKED_HANDLE_BITS as usize / 8;
const _: () = assert!(HANDLE_OFFSET + HANDLE_BYTES == OBJECT_OFFSET);
const _: () = assert!(NAME_OFFSET + PICKED_NAME_MAX == super::FRAME_BYTES);

/// Checks `serial` before it is written: nonzero. `request` picks the error a zero one is.
fn check_serial(serial: Serial, request: bool) -> Result<(), ProtocolError> {
    decode_raw_serial(serial.0, request).map(drop)
}

fn decode_raw_serial(raw: u32, request: bool) -> Result<Serial, ProtocolError> {
    if request {
        super::serial_required_request(raw)
    } else {
        super::serial_required_event(raw)
    }
}

/// Reads the serial at offset 12: nonzero (`SerialMismatch` in a request, `MalformedFrame` in
/// an event).
pub(crate) fn decode_serial(bytes: &[u8], request: bool) -> Result<Serial, ProtocolError> {
    decode_raw_serial(super::read_u32_le(bytes, SERIAL_OFFSET), request)
}

/// Writes a `PickerOpen` or `PickerBegin` body: the serial and the mode.
pub(crate) fn encode_open(
    out: &mut [u8; super::FRAME_BYTES],
    serial: Serial,
    mode: PickMode,
    request: bool,
) -> Result<(), ProtocolError> {
    check_serial(serial, request)?;
    super::write_u32_le(out, SERIAL_OFFSET, serial.0);
    out[MODE_OFFSET] = mode.as_u8();
    Ok(())
}

/// Reads a `PickerOpen` or `PickerBegin` body; its padding is checked before.
pub(crate) fn decode_open(
    bytes: &[u8],
    request: bool,
) -> Result<(Serial, PickMode), ProtocolError> {
    let serial = decode_serial(bytes, request)?;
    let mode = PickMode::from_u8(bytes[MODE_OFFSET]).ok_or(ProtocolError::MalformedFrame)?;
    Ok((serial, mode))
}

/// Writes a `PickerCancel` body: the serial alone.
pub(crate) fn encode_cancel(
    out: &mut [u8; super::FRAME_BYTES],
    serial: Serial,
) -> Result<(), ProtocolError> {
    check_serial(serial, false)?;
    super::write_u32_le(out, SERIAL_OFFSET, serial.0);
    Ok(())
}

/// Writes an outcome body: the serial, then the outcome. Every byte past the status of an
/// outcome that is not `Picked` stays zero.
pub(crate) fn encode_outcome(
    out: &mut [u8; super::FRAME_BYTES],
    serial: Serial,
    outcome: &PickOutcome,
    request: bool,
) -> Result<(), ProtocolError> {
    check_serial(serial, request)?;
    super::write_u32_le(out, SERIAL_OFFSET, serial.0);
    out[STATUS_OFFSET] = match outcome {
        PickOutcome::Picked(file) => {
            // `PickedFile::new` checks these, but the fields are public and may have changed
            // since: a handle the frame cannot carry whole is refused, never cut.
            if file.handle == 0 || file.handle >> PICKED_HANDLE_BITS != 0 || file.object == 0 {
                return Err(ProtocolError::MalformedFrame);
            }
            out[WRITABLE_OFFSET] = u8::from(file.writable);
            out[HANDLE_OFFSET..OBJECT_OFFSET]
                .copy_from_slice(&file.handle.to_le_bytes()[..HANDLE_BYTES]);
            super::write_u64_le(out, OBJECT_OFFSET, file.object);
            out[NAME_OFFSET..NAME_OFFSET + usize::from(file.name_len)]
                .copy_from_slice(&file.name[..usize::from(file.name_len)]);
            STATUS_PICKED
        }
        PickOutcome::Cancelled => STATUS_CANCELLED,
        PickOutcome::Busy => STATUS_BUSY,
        PickOutcome::Unavailable => STATUS_UNAVAILABLE,
        PickOutcome::Failed => STATUS_FAILED,
    };
    Ok(())
}

/// Reads an outcome body: a nonzero serial and a known status; for `Picked`, a valid file whose
/// name runs to the first zero byte, every byte after it zero; for the rest, every byte after
/// the status zero.
pub(crate) fn decode_outcome(
    bytes: &[u8],
    request: bool,
) -> Result<(Serial, PickOutcome), ProtocolError> {
    let serial = decode_serial(bytes, request)?;
    let outcome = match bytes[STATUS_OFFSET] {
        STATUS_PICKED => {
            let name = &bytes[NAME_OFFSET..super::FRAME_BYTES];
            let len = name.iter().position(|b| *b == 0).unwrap_or(PICKED_NAME_MAX);
            if len == 0 {
                return Err(ProtocolError::MalformedFrame);
            }
            super::check_range_zero(bytes, NAME_OFFSET + len, super::FRAME_BYTES)?;
            let writable = super::decode_bool(bytes[WRITABLE_OFFSET])?;
            let mut handle = [0u8; 8];
            handle[..HANDLE_BYTES].copy_from_slice(&bytes[HANDLE_OFFSET..OBJECT_OFFSET]);
            let file = PickedFile::new(
                u64::from_le_bytes(handle),
                super::read_u64_le(bytes, OBJECT_OFFSET),
                writable,
                &name[..len],
            )
            .ok_or(ProtocolError::MalformedFrame)?;
            return Ok((serial, PickOutcome::Picked(file)));
        }
        STATUS_CANCELLED => PickOutcome::Cancelled,
        STATUS_BUSY => PickOutcome::Busy,
        STATUS_UNAVAILABLE => PickOutcome::Unavailable,
        STATUS_FAILED => PickOutcome::Failed,
        _ => return Err(ProtocolError::MalformedFrame),
    };
    super::check_range_zero(bytes, WRITABLE_OFFSET, super::FRAME_BYTES)?;
    Ok((serial, outcome))
}
