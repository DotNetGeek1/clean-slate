//! Compositor protocol 1.0: fixed 64-byte frames (§1).
//!
//! Per-opcode body offset tables live in [`reference`]; [`frame_spec`] drives decode steps 4–6.

pub mod clipboard;
pub mod error;
pub mod event;
pub mod frame_spec;
pub mod picker;
pub mod reference;
pub mod request;
mod settings;

pub use error::{DisconnectReason, ProtocolError};
pub use event::Event;
pub use request::Request;

use crate::ids::{ObjectId, Serial};

/// Frame size in bytes (§1.1).
pub const FRAME_BYTES: usize = 64;
/// Header size in bytes (§1.2).
pub const HEADER_BYTES: usize = 12;
/// First body byte offset (§1.1).
pub const BODY_OFFSET: usize = 12;
/// Body size in bytes (§1.1).
pub const BODY_BYTES: usize = 52;
/// Negotiated major version (§1.1).
pub const PROTOCOL_MAJOR: u16 = 1;
/// Negotiated minor version (§1.1).
pub const PROTOCOL_MINOR: u16 = 0;

/// Server feature set (§1.1): text input since #309, output events since #314, the clipboard
/// since #457, the file picker since #458.
pub const M10_SERVER_FEATURES: Features = Features(
    Features::TEXT_INPUT | Features::OUTPUT_EVENTS | Features::CLIPBOARD | Features::FILE_PICKER,
);
/// What the compositor offers a connection holding `GFX_SHELL`: the M10 set plus the window
/// list (#237).
pub const SHELL_SERVER_FEATURES: Features = Features(M10_SERVER_FEATURES.0 | Features::WINDOW_LIST);

/// Wire header fields (§1.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameHeader {
    pub opcode: u16,
    pub flags: u8,
    pub tag: u32,
    pub object: u32,
}

/// Decoded message plus client tag (§1.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tagged<T> {
    pub tag: u32,
    pub message: T,
}

/// Decode failure with raw header echo (§1.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeError {
    pub code: ProtocolError,
    pub tag: u32,
    pub opcode: u16,
    pub object: u32,
}

/// Protocol version pair (§4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProtocolVersion {
    pub major: u16,
    pub minor: u16,
}

/// Server version constant (§4).
pub const SERVER_VERSION: ProtocolVersion = ProtocolVersion {
    major: PROTOCOL_MAJOR,
    minor: PROTOCOL_MINOR,
};

/// Negotiated feature bitset (§5.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Features(pub u64);

impl Features {
    /// Text input: requests `0x0100..=0x01FF`, events `0x8100..=0x81FF`. `Text` and
    /// `KeyRepeat` (#309), `SetKeyboardLayout` (#470), and dead-key composition with
    /// `SetComposition` and `Preedit` (#472).
    pub const TEXT_INPUT: u64 = 1 << 0;
    /// Presentation detail feedback: requests `0x0200..=0x02FF`, events `0x8200..=0x82FF`.
    pub const PRESENTATION_DETAIL: u64 = 1 << 1;
    /// Relative pointer and pointer lock: requests `0x0300..=0x03FF`, events `0x8300..=0x83FF`.
    pub const RELATIVE_POINTER: u64 = 1 << 2;
    /// Fractional scale (`Scale120` ≠ 120): requests `0x0400..=0x04FF`, events `0x8400..=0x84FF`.
    pub const FRACTIONAL_SCALE: u64 = 1 << 3;
    /// Client-side decorations: requests `0x0500..=0x05FF`, events `0x8500..=0x85FF`.
    pub const CLIENT_DECORATIONS: u64 = 1 << 4;
    /// Subsurfaces and stacking: requests `0x0600..=0x06FF`, events `0x8600..=0x86FF`.
    pub const SUBSURFACES: u64 = 1 << 5;
    /// Window list for the desktop shell (#237): requests `0x0700..=0x07FF`, events
    /// `0x8700..=0x87FF`. Granted only to a connection whose `Graphics` capability carries
    /// `GFX_SHELL`; the compositor drops the bit for anyone else.
    pub const WINDOW_LIST: u64 = 1 << 6;
    /// Output changes (#314): events `0x8800..=0x88FF`. A connection that asks for it learns a
    /// new output mode from `OutputChanged`; any client may ask. Its requests `0x0800..=0x08FF`
    /// (#473: `ListDisplayModes`, `SetDisplayMode`) also need `GFX_SETTINGS` in the envelope.
    pub const OUTPUT_EVENTS: u64 = 1 << 7;
    /// Clipboard (#457): requests `0x0900..=0x09FF`, events `0x8900..=0x89FF`. A connection
    /// that asks for it gets `ClipboardRequest` after a copy or cut chord and `ClipboardPaste`
    /// after a paste chord pressed while its surface has keyboard focus; any client may ask.
    /// Without it, key delivery is unchanged and the clipboard is out of reach.
    pub const CLIPBOARD: u64 = 1 << 8;
    /// File picker (#458): requests `0x0A00..=0x0AFF`, events `0x8A00..=0x8AFF`. An app that
    /// asks for it may send `PickerOpen` and gets `PickerResult`; the file picker service
    /// asks for it to get `PickerBegin` and `PickerCancel` and to answer with `PickerDone`.
    /// Any client may ask; the kernel and the compositor decide who is the picker.
    pub const FILE_PICKER: u64 = 1 << 9;

    /// Bits assigned in protocol 1.x (§5.2).
    pub const KNOWN: u64 = Self::TEXT_INPUT
        | Self::PRESENTATION_DETAIL
        | Self::RELATIVE_POINTER
        | Self::FRACTIONAL_SCALE
        | Self::CLIENT_DECORATIONS
        | Self::SUBSURFACES
        | Self::WINDOW_LIST
        | Self::OUTPUT_EVENTS
        | Self::CLIPBOARD
        | Self::FILE_PICKER;

    pub const fn bits(self) -> u64 {
        self.0
    }

    /// True when every bit set in `other` is also set in `self`.
    pub const fn contains(self, other: Features) -> bool {
        (self.0 & other.0) == other.0
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub const fn intersection(self, other: Features) -> Features {
        Features(self.0 & other.0)
    }
}

// Request opcodes (§2.1). Body layouts: [`reference`](reference).
/// `Hello` (`0x0001`): see [`reference`] § Hello.
pub const OP_HELLO: u16 = 0x0001;
pub const OP_REGISTER_BUFFER: u16 = 0x0010;
pub const OP_UNREGISTER_BUFFER: u16 = 0x0011;
pub const OP_CREATE_SURFACE: u16 = 0x0020;
pub const OP_DESTROY_SURFACE: u16 = 0x0021;
pub const OP_ASSIGN_ROLE: u16 = 0x0022;
pub const OP_ATTACH: u16 = 0x0023;
pub const OP_DAMAGE: u16 = 0x0024;
pub const OP_SET_OPAQUE_REGION: u16 = 0x0025;
pub const OP_SET_INPUT_REGION: u16 = 0x0026;
pub const OP_COMMIT: u16 = 0x0027;
pub const OP_CREATE_WINDOW: u16 = 0x0030;
pub const OP_DESTROY_WINDOW: u16 = 0x0031;
pub const OP_SET_TITLE: u16 = 0x0032;
pub const OP_SET_SIZE_LIMITS: u16 = 0x0033;
pub const OP_SHOW: u16 = 0x0034;
pub const OP_HIDE: u16 = 0x0035;
pub const OP_BEGIN_MOVE: u16 = 0x0036;
pub const OP_BEGIN_RESIZE: u16 = 0x0037;
pub const OP_ACK_CONFIGURE: u16 = 0x0038;
// Text input feature requests (`Features::TEXT_INPUT`, #470).
/// `SetKeyboardLayout` (`0x0100`): change the active keyboard layout (`GFX_SHELL` or
/// `GFX_SETTINGS` only, #473).
pub const OP_SET_KEYBOARD_LAYOUT: u16 = 0x0100;
/// `SetComposition` (`0x0101`, #472): how dead keys compose for one of the client's surfaces.
pub const OP_SET_COMPOSITION: u16 = 0x0101;
// Window list feature requests (`Features::WINDOW_LIST`, #237).
/// `ActivateWindow` (`0x0700`): raise and focus a listed window.
pub const OP_ACTIVATE_WINDOW: u16 = 0x0700;
// ---- display settings (#473) ----------------------------------------------------------------
// Output feature requests (`Features::OUTPUT_EVENTS`); each also needs `GFX_SETTINGS`.
/// `ListDisplayModes` (`0x0800`): the output's modes, answered by `DisplayModeOffered` events.
pub const OP_LIST_DISPLAY_MODES: u16 = 0x0800;
/// `SetDisplayMode` (`0x0801`): change the output to a settable listed size.
pub const OP_SET_DISPLAY_MODE: u16 = 0x0801;
// ---- end display settings (#473) ------------------------------------------------------------
// Clipboard feature requests (`Features::CLIPBOARD`, #457).
/// `ClipboardOffer` (`0x0900`): answers a `ClipboardRequest`; names the text's total length.
pub const OP_CLIPBOARD_OFFER: u16 = 0x0900;
/// `ClipboardOfferData` (`0x0901`): one chunk of the offered text.
pub const OP_CLIPBOARD_OFFER_DATA: u16 = 0x0901;
// File picker feature requests (`Features::FILE_PICKER`, #458).
/// `PickerOpen` (`0x0A00`): an app asks for a picker in a [`picker::PickMode`], naming its
/// request's serial (#572).
pub const OP_PICKER_OPEN: u16 = 0x0A00;
/// `PickerDone` (`0x0A02`): the file picker's answer to `PickerBegin`, quoting its session's
/// serial. `0x0A01` was `PickerDone` without a serial (#458), retired by #572 and never
/// reassigned, so a frame of that shape is `UnknownOpcode`.
pub const OP_PICKER_DONE: u16 = 0x0A02;

// Event opcodes (§3.1)
pub const OP_WELCOME: u16 = 0x8001;
pub const OP_ERROR: u16 = 0x8002;
pub const OP_BUFFER_REGISTERED: u16 = 0x8010;
pub const OP_BUFFER_RELEASED: u16 = 0x8011;
pub const OP_BUFFER_UNREGISTERED: u16 = 0x8012;
pub const OP_SURFACE_CREATED: u16 = 0x8020;
pub const OP_FRAME_DONE: u16 = 0x8021;
pub const OP_WINDOW_CREATED: u16 = 0x8030;
pub const OP_CONFIGURE: u16 = 0x8031;
pub const OP_CLOSE_REQUESTED: u16 = 0x8032;
pub const OP_KEYBOARD_FOCUS: u16 = 0x8040;
pub const OP_KEY: u16 = 0x8041;
pub const OP_MODIFIERS_CHANGED: u16 = 0x8042;
pub const OP_POINTER_ENTER: u16 = 0x8050;
pub const OP_POINTER_LEAVE: u16 = 0x8051;
pub const OP_POINTER_MOTION: u16 = 0x8052;
pub const OP_POINTER_BUTTON: u16 = 0x8053;
pub const OP_POINTER_AXIS: u16 = 0x8054;
pub const OP_INPUT_RESET: u16 = 0x8060;
// Text input feature events (`Features::TEXT_INPUT`, #309). Sent only on connections that
// negotiated the feature.
/// `Text` (`0x8100`): typed text for the focused surface.
pub const OP_TEXT: u16 = 0x8100;
/// `KeyRepeat` (`0x8101`): compositor key repeat of a held key.
pub const OP_KEY_REPEAT: u16 = 0x8101;
/// `Preedit` (`0x8102`, #472): the composition in progress, or empty to clear it. Sent only
/// for a focused surface in `ComposeMode::Preedit`.
pub const OP_PREEDIT: u16 = 0x8102;
// Window list feature events (`Features::WINDOW_LIST`, #237). Sent only on connections that
// negotiated the feature.
/// `WindowAdded` (`0x8700`): a toplevel is shown and listed.
pub const OP_WINDOW_ADDED: u16 = 0x8700;
/// `WindowTitle` (`0x8701`): a listed window's title.
pub const OP_WINDOW_TITLE: u16 = 0x8701;
/// `WindowRemoved` (`0x8702`): a listed window was hidden, destroyed or its client left.
pub const OP_WINDOW_REMOVED: u16 = 0x8702;
/// `WindowFocused` (`0x8703`): which listed window has keyboard focus, if any.
pub const OP_WINDOW_FOCUSED: u16 = 0x8703;
/// `WindowMinimized` (`0x8704`): a listed window was minimised or restored (#357).
pub const OP_WINDOW_MINIMIZED: u16 = 0x8704;
// Output feature events (`Features::OUTPUT_EVENTS`, #314). Sent only on connections that
// negotiated the feature.
/// `OutputChanged` (`0x8800`): the output's mode changed.
pub const OP_OUTPUT_CHANGED: u16 = 0x8800;
// ---- display settings (#473) ----------------------------------------------------------------
/// `DisplayModeOffered` (`0x8801`): one entry of the list a `ListDisplayModes` asked for.
pub const OP_DISPLAY_MODE_OFFERED: u16 = 0x8801;
// ---- end display settings (#473) ------------------------------------------------------------
// Clipboard feature events (`Features::CLIPBOARD`, #457). Sent only on connections that
// negotiated the feature, and only to the connection whose surface has keyboard focus.
/// `ClipboardRequest` (`0x8900`): a copy or cut chord; offer the selection.
pub const OP_CLIPBOARD_REQUEST: u16 = 0x8900;
/// `ClipboardPaste` (`0x8901`): a paste chord; the text follows in `ClipboardData`.
pub const OP_CLIPBOARD_PASTE: u16 = 0x8901;
/// `ClipboardData` (`0x8902`): one chunk of pasted text.
pub const OP_CLIPBOARD_DATA: u16 = 0x8902;
// File picker feature events (`Features::FILE_PICKER`, #458).
/// `PickerBegin` (`0x8A00`): to the file picker: show a picker in this mode, for the pick
/// session this serial names (#572).
pub const OP_PICKER_BEGIN: u16 = 0x8A00;
/// `PickerResult` (`0x8A03`): to the app that asked: how its pick ended, quoting the serial of
/// its request. `0x8A01` was `PickerResult` without a serial (#458), retired by #572 and never
/// reassigned, so a frame of that shape is `UnknownOpcode`.
pub const OP_PICKER_RESULT: u16 = 0x8A03;
/// `PickerCancel` (`0x8A02`): to the file picker: the app left; close the picker of the pick
/// session this serial names.
pub const OP_PICKER_CANCEL: u16 = 0x8A02;

/// Version and feature negotiation (§4).
pub fn negotiate(
    client: ProtocolVersion,
    client_features: Features,
    server: ProtocolVersion,
    server_supported: Features,
) -> Result<(ProtocolVersion, Features), ProtocolError> {
    if client.major != server.major {
        return Err(ProtocolError::UnsupportedVersion);
    }
    let minor = client.minor.min(server.minor);
    let features = client_features
        .intersection(server_supported)
        .intersection(Features(Features::KNOWN));
    Ok((
        ProtocolVersion {
            major: server.major,
            minor,
        },
        features,
    ))
}

pub(crate) fn read_u16_le(bytes: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([bytes[off], bytes[off + 1]])
}

pub(crate) fn write_u16_le(out: &mut [u8], off: usize, v: u16) {
    out[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

pub(crate) fn read_u32_le(bytes: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
}

pub(crate) fn write_u32_le(out: &mut [u8], off: usize, v: u32) {
    out[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

pub(crate) fn read_u64_le(bytes: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        bytes[off],
        bytes[off + 1],
        bytes[off + 2],
        bytes[off + 3],
        bytes[off + 4],
        bytes[off + 5],
        bytes[off + 6],
        bytes[off + 7],
    ])
}

pub(crate) fn write_u64_le(out: &mut [u8], off: usize, v: u64) {
    out[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

pub(crate) fn read_i32_le(bytes: &[u8], off: usize) -> i32 {
    i32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
}

pub(crate) fn write_i32_le(out: &mut [u8], off: usize, v: i32) {
    out[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

pub(crate) fn raw_header(bytes: &[u8]) -> (u16, u32, u32) {
    if bytes.len() >= HEADER_BYTES {
        (
            read_u16_le(bytes, 0),
            read_u32_le(bytes, 4),
            read_u32_le(bytes, 8),
        )
    } else {
        (0, 0, 0)
    }
}

pub(crate) fn decode_error(code: ProtocolError, bytes: &[u8]) -> DecodeError {
    let (opcode, tag, object) = raw_header(bytes);
    DecodeError {
        code,
        tag,
        opcode,
        object,
    }
}

pub(crate) fn check_frame_len(bytes: &[u8]) -> Result<(), DecodeError> {
    if bytes.len() != FRAME_BYTES {
        Err(decode_error(ProtocolError::MalformedFrame, bytes))
    } else {
        Ok(())
    }
}

pub(crate) fn check_header_reserved(bytes: &[u8]) -> Result<(), DecodeError> {
    if bytes[2] != 0 {
        return Err(decode_error(ProtocolError::ReservedBitsSet, bytes));
    }
    if bytes[3] != 0 {
        return Err(decode_error(ProtocolError::ReservedBitsSet, bytes));
    }
    Ok(())
}

pub(crate) fn check_range_zero(
    bytes: &[u8],
    start: usize,
    end: usize,
) -> Result<(), ProtocolError> {
    for &b in &bytes[start..end] {
        if b != 0 {
            return Err(ProtocolError::ReservedBitsSet);
        }
    }
    Ok(())
}

pub(crate) fn decode_bool(raw: u8) -> Result<bool, ProtocolError> {
    match raw {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(ProtocolError::MalformedFrame),
    }
}

pub(crate) fn serial_required_request(raw: u32) -> Result<Serial, ProtocolError> {
    if raw == 0 {
        Err(ProtocolError::SerialMismatch)
    } else {
        Ok(Serial(raw))
    }
}

pub(crate) fn serial_required_event(raw: u32) -> Result<Serial, ProtocolError> {
    if raw == 0 {
        Err(ProtocolError::MalformedFrame)
    } else {
        Ok(Serial(raw))
    }
}

pub(crate) fn serial_optional(raw: u32) -> Option<Serial> {
    if raw == 0 {
        None
    } else {
        Some(Serial(raw))
    }
}

pub(crate) fn decode_object_required(raw: u32) -> Result<ObjectId, ProtocolError> {
    if raw == 0 {
        Err(ProtocolError::InvalidObject)
    } else {
        ObjectId::decode(raw).map_err(|_| ProtocolError::InvalidObject)
    }
}

pub(crate) fn decode_object_optional(raw: u32) -> Result<Option<ObjectId>, ProtocolError> {
    ObjectId::decode_optional(raw).map_err(|_| ProtocolError::InvalidObject)
}

pub(crate) fn object_must_be_zero(raw: u32) -> Result<(), ProtocolError> {
    if raw != 0 {
        Err(ProtocolError::ReservedBitsSet)
    } else {
        Ok(())
    }
}

pub(crate) use frame_spec::{run_decode_prelude, EVENT_SPECS, REQUEST_SPECS};

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_clipboard;
#[cfg(test)]
mod tests_layout;
#[cfg(test)]
mod tests_malformed;
#[cfg(test)]
mod tests_picker;
#[cfg(test)]
mod tests_settings;
#[cfg(test)]
mod tests_text;
#[cfg(test)]
mod tests_window_list;
