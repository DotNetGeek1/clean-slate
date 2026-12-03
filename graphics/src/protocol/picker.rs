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

use super::ProtocolError;

/// Most bytes of a file name in a picker frame: the store's longest name.
pub const PICKED_NAME_MAX: usize = 32;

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
    /// `None` for a zero handle or object, or a name that is empty, too long, not UTF-8, or
    /// holds `/` or a control character.
    pub fn new(handle: u64, object: u64, writable: bool, name: &[u8]) -> Option<Self> {
        if handle == 0 || object == 0 || !valid_name(name) {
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

/// Whether `name` is a name a picker frame may carry.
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

/// Offsets of an outcome body (`PickerDone`, `PickerResult`).
const STATUS_OFFSET: usize = 12;
const WRITABLE_OFFSET: usize = 13;
const NAME_LEN_OFFSET: usize = 14;
const HANDLE_OFFSET: usize = 16;
const OBJECT_OFFSET: usize = 24;
const NAME_OFFSET: usize = 32;
const _: () = assert!(NAME_OFFSET + PICKED_NAME_MAX == super::FRAME_BYTES);

/// Writes an outcome body. Every byte past the status of an outcome that is not `Picked` stays
/// zero.
pub(crate) fn encode_outcome(out: &mut [u8; super::FRAME_BYTES], outcome: &PickOutcome) {
    out[STATUS_OFFSET] = match outcome {
        PickOutcome::Picked(file) => {
            out[WRITABLE_OFFSET] = u8::from(file.writable);
            out[NAME_LEN_OFFSET] = file.name_len;
            super::write_u64_le(out, HANDLE_OFFSET, file.handle);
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
}

/// Reads an outcome body: a known status; for `Picked`, a valid file with the name's padding
/// zero; for the rest, every byte after the status zero.
pub(crate) fn decode_outcome(bytes: &[u8]) -> Result<PickOutcome, ProtocolError> {
    let rest_zero = || super::check_range_zero(bytes, WRITABLE_OFFSET, super::FRAME_BYTES);
    let outcome = match bytes[STATUS_OFFSET] {
        STATUS_PICKED => {
            let len = usize::from(bytes[NAME_LEN_OFFSET]);
            if len == 0 || len > PICKED_NAME_MAX {
                return Err(ProtocolError::MalformedFrame);
            }
            super::check_range_zero(bytes, NAME_LEN_OFFSET + 1, HANDLE_OFFSET)?;
            super::check_range_zero(bytes, NAME_OFFSET + len, super::FRAME_BYTES)?;
            let writable = super::decode_bool(bytes[WRITABLE_OFFSET])?;
            let file = PickedFile::new(
                super::read_u64_le(bytes, HANDLE_OFFSET),
                super::read_u64_le(bytes, OBJECT_OFFSET),
                writable,
                &bytes[NAME_OFFSET..NAME_OFFSET + len],
            )
            .ok_or(ProtocolError::MalformedFrame)?;
            return Ok(PickOutcome::Picked(file));
        }
        STATUS_CANCELLED => PickOutcome::Cancelled,
        STATUS_BUSY => PickOutcome::Busy,
        STATUS_UNAVAILABLE => PickOutcome::Unavailable,
        STATUS_FAILED => PickOutcome::Failed,
        _ => return Err(ProtocolError::MalformedFrame),
    };
    rest_zero()?;
    Ok(outcome)
}

/// Reads the mode byte at offset 12.
pub(crate) fn decode_mode(bytes: &[u8]) -> Result<PickMode, ProtocolError> {
    PickMode::from_u8(bytes[12]).ok_or(ProtocolError::MalformedFrame)
}
