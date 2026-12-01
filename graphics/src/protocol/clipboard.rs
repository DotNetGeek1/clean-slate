//! Clipboard feature (#457): bounds, chunk payloads and the reassembly both ends share.
//!
//! Clipboard text never fits one 64-byte frame, so it travels as a header (`ClipboardOffer`
//! from a client, `ClipboardPaste` from the compositor) that names the gesture's serial and the
//! total length, then data frames (`ClipboardOfferData`, `ClipboardData`) of at most
//! [`CLIPBOARD_CHUNK_BYTES`] bytes each, carrying the same serial and their byte offset.
//! [`ClipboardAssembler`] is the receiving side's state machine: one transfer at a time, every
//! offset and length checked, the whole text checked as UTF-8 once it is complete.

use crate::ids::Serial;

use super::ProtocolError;

/// Most bytes of UTF-8 text the clipboard holds. The compositor has no heap (its manifest row
/// has `memory_pages: 0`), so it keeps the clipboard, one offer being reassembled and one
/// paste being delivered in static memory: three buffers of this size, 48 KiB in all.
pub const MAX_CLIPBOARD_BYTES: usize = 16 * 1024;

/// Text bytes in one `ClipboardOfferData` or `ClipboardData` frame (bytes 24..64).
pub const CLIPBOARD_CHUNK_BYTES: usize = 40;

/// Most data frames one transfer can take.
pub const MAX_CLIPBOARD_CHUNKS: usize = MAX_CLIPBOARD_BYTES.div_ceil(CLIPBOARD_CHUNK_BYTES);

const _: () = assert!(MAX_CLIPBOARD_BYTES <= u32::MAX as usize);

/// What a `ClipboardRequest` asks the focused client for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClipboardKind {
    /// Copy (`Ctrl+C`): offer the selection; keep it.
    Copy = 1,
    /// Cut (`Ctrl+X`): offer the selection; the client removes it.
    Cut = 2,
}

impl ClipboardKind {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Copy),
            2 => Some(Self::Cut),
            _ => None,
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// The bytes of one data frame: 1..=[`CLIPBOARD_CHUNK_BYTES`] bytes. A chunk may end inside
/// a UTF-8 character; only a whole transfer is checked as text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClipboardChunk {
    bytes: [u8; CLIPBOARD_CHUNK_BYTES],
    len: u8,
}

impl ClipboardChunk {
    /// `None` when `bytes` is empty or longer than [`CLIPBOARD_CHUNK_BYTES`].
    pub fn new(bytes: &[u8]) -> Option<Self> {
        if bytes.is_empty() || bytes.len() > CLIPBOARD_CHUNK_BYTES {
            return None;
        }
        let mut chunk = Self {
            bytes: [0; CLIPBOARD_CHUNK_BYTES],
            len: bytes.len() as u8,
        };
        chunk.bytes[..bytes.len()].copy_from_slice(bytes);
        Some(chunk)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// Always false: a chunk holds at least one byte.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// `text` cut into data-frame chunks with their offsets, in order.
pub fn chunks(text: &[u8]) -> impl Iterator<Item = (u32, ClipboardChunk)> + '_ {
    text.chunks(CLIPBOARD_CHUNK_BYTES)
        .enumerate()
        .filter_map(|(i, part)| {
            let offset = u32::try_from(i * CLIPBOARD_CHUNK_BYTES).ok()?;
            Some((offset, ClipboardChunk::new(part)?))
        })
}

/// Why a transfer was refused. The transfer is abandoned and nothing it carried is kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClipboardError {
    /// The serial names no transfer in progress (none begun, another one, or already done).
    NoTransfer,
    /// The total is 0 or above [`MAX_CLIPBOARD_BYTES`].
    TooLarge,
    /// A chunk would pass the declared total.
    Overrun,
    /// A chunk's offset is not where the previous one ended.
    OutOfOrder,
    /// The complete text is not UTF-8.
    NotUtf8,
}

impl ClipboardError {
    /// The protocol error a compositor answers a bad offer with.
    pub const fn code(self) -> ProtocolError {
        match self {
            Self::NoTransfer => ProtocolError::SerialMismatch,
            Self::TooLarge | Self::Overrun => ProtocolError::LimitExceeded,
            Self::OutOfOrder | Self::NotUtf8 => ProtocolError::ClipboardRejected,
        }
    }
}

/// Reassembles one chunked transfer. About [`MAX_CLIPBOARD_BYTES`] large: keep it in static or
/// heap memory.
#[derive(Clone, Debug)]
pub struct ClipboardAssembler {
    serial: Option<Serial>,
    total: usize,
    received: usize,
    buf: [u8; MAX_CLIPBOARD_BYTES],
}

impl Default for ClipboardAssembler {
    fn default() -> Self {
        Self::new()
    }
}

impl ClipboardAssembler {
    pub const fn new() -> Self {
        Self {
            serial: None,
            total: 0,
            received: 0,
            buf: [0; MAX_CLIPBOARD_BYTES],
        }
    }

    /// The serial of the transfer in progress.
    pub const fn in_progress(&self) -> Option<Serial> {
        self.serial
    }

    /// Bytes received so far of the transfer in progress.
    pub const fn received(&self) -> usize {
        self.received
    }

    /// Starts a transfer of `total` bytes for `serial`, abandoning any transfer in progress.
    /// A total of 0 or above [`MAX_CLIPBOARD_BYTES`] is refused and leaves nothing in
    /// progress.
    pub fn begin(&mut self, serial: Serial, total: u32) -> Result<(), ClipboardError> {
        self.abort();
        let total = total as usize;
        if total == 0 || total > MAX_CLIPBOARD_BYTES {
            return Err(ClipboardError::TooLarge);
        }
        self.serial = Some(serial);
        self.total = total;
        Ok(())
    }

    /// Abandons the transfer in progress, if any.
    pub fn abort(&mut self) {
        self.serial = None;
        self.total = 0;
        self.received = 0;
    }

    /// Adds the chunk at `offset` of transfer `serial`. Returns the whole text once the last
    /// byte arrives (and ends the transfer), `None` while more is due. Any error abandons the
    /// transfer in progress, except [`ClipboardError::NoTransfer`] for another serial, which
    /// leaves it alone: a chunk that is not part of it cannot end it.
    pub fn push(
        &mut self,
        serial: Serial,
        offset: u32,
        chunk: &ClipboardChunk,
    ) -> Result<Option<&str>, ClipboardError> {
        if self.serial != Some(serial) || serial.0 == 0 {
            return Err(ClipboardError::NoTransfer);
        }
        if offset as usize != self.received {
            self.abort();
            return Err(ClipboardError::OutOfOrder);
        }
        let bytes = chunk.as_bytes();
        let end = self.received + bytes.len();
        if bytes.is_empty() || end > self.total {
            self.abort();
            return Err(ClipboardError::Overrun);
        }
        self.buf[self.received..end].copy_from_slice(bytes);
        self.received = end;
        if end < self.total {
            return Ok(None);
        }
        self.serial = None;
        let total = self.total;
        self.total = 0;
        self.received = 0;
        match core::str::from_utf8(&self.buf[..total]) {
            Ok(text) => Ok(Some(text)),
            Err(_) => Err(ClipboardError::NotUtf8),
        }
    }
}

// ---- wire helpers shared by `Request` and `Event` ------------------------------------------

/// Offset of `len` in a data frame; the text starts at [`DATA_OFFSET`].
const LEN_OFFSET: usize = 20;
/// First text byte of a data frame.
pub(crate) const DATA_OFFSET: usize = 24;
const _: () = assert!(DATA_OFFSET + CLIPBOARD_CHUNK_BYTES == super::FRAME_BYTES);

/// How a data frame's range violation is reported: `LimitExceeded` in a request (a client
/// asked for too much), `MalformedFrame` in an event (the compositor never sends one).
pub(crate) fn range_error(request: bool) -> ProtocolError {
    if request {
        ProtocolError::LimitExceeded
    } else {
        ProtocolError::MalformedFrame
    }
}

/// Checks a data frame's offset and length against [`MAX_CLIPBOARD_BYTES`].
pub(crate) fn check_data_range(
    offset: u32,
    chunk: &ClipboardChunk,
    request: bool,
) -> Result<(), ProtocolError> {
    let end = u64::from(offset) + chunk.len() as u64;
    if end > MAX_CLIPBOARD_BYTES as u64 {
        return Err(range_error(request));
    }
    Ok(())
}

/// Writes `offset`, `len` and the text of a data frame (serial is the caller's).
pub(crate) fn encode_data(
    out: &mut [u8; super::FRAME_BYTES],
    offset: u32,
    chunk: &ClipboardChunk,
    request: bool,
) -> Result<(), ProtocolError> {
    if chunk.is_empty() || chunk.len() > CLIPBOARD_CHUNK_BYTES {
        return Err(ProtocolError::MalformedFrame);
    }
    check_data_range(offset, chunk, request)?;
    super::write_u32_le(out, 16, offset);
    out[LEN_OFFSET] = chunk.len() as u8;
    out[DATA_OFFSET..DATA_OFFSET + chunk.len()].copy_from_slice(chunk.as_bytes());
    Ok(())
}

/// Reads `offset` and the chunk of a data frame: `len` 1..=40, the bytes past it zero, and the
/// range within [`MAX_CLIPBOARD_BYTES`].
pub(crate) fn decode_data(
    bytes: &[u8],
    request: bool,
) -> Result<(u32, ClipboardChunk), ProtocolError> {
    let offset = super::read_u32_le(bytes, 16);
    let len = usize::from(bytes[LEN_OFFSET]);
    if len == 0 || len > CLIPBOARD_CHUNK_BYTES {
        return Err(ProtocolError::MalformedFrame);
    }
    super::check_range_zero(bytes, DATA_OFFSET + len, super::FRAME_BYTES)?;
    let chunk = ClipboardChunk::new(&bytes[DATA_OFFSET..DATA_OFFSET + len])
        .ok_or(ProtocolError::MalformedFrame)?;
    check_data_range(offset, &chunk, request)?;
    Ok((offset, chunk))
}

/// Checks a total length: at most [`MAX_CLIPBOARD_BYTES`]; zero only where `zero_ok` (an
/// offer may decline with 0, a paste always carries text).
pub(crate) fn check_total(total: u32, zero_ok: bool, request: bool) -> Result<(), ProtocolError> {
    if total as usize > MAX_CLIPBOARD_BYTES {
        return Err(range_error(request));
    }
    if total == 0 && !zero_ok {
        return Err(ProtocolError::MalformedFrame);
    }
    Ok(())
}

/// Unicode line and paragraph separators (U+2028, U+2029): line breaks a single-line field
/// treats like `\n` (#460).
pub const fn is_line_separator(c: char) -> bool {
    matches!(c, '\u{2028}' | '\u{2029}')
}

/// Characters pasted text must not carry into a single-line field (the terminal's edit line,
/// a file name), because they change how the text around them shows without showing
/// themselves (#460): control characters (Cc), the line and paragraph separators, the bidi
/// marks, embeddings, overrides and isolates (U+061C, U+200E, U+200F, U+202A..=U+202E,
/// U+2066..=U+2069), the zero-width characters (U+200B..=U+200D, U+2060, U+FEFF), the soft
/// hyphen (U+00AD) and the tag block (U+E0000..=U+E007F). A document may hold them, so an
/// editor paste keeps them.
pub fn is_hidden_in_a_line(c: char) -> bool {
    c.is_control()
        || is_line_separator(c)
        || matches!(
            c,
            '\u{00AD}'
                | '\u{061C}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

#[cfg(test)]
mod hidden_tests {
    use super::*;

    #[test]
    fn format_characters_are_hidden_in_a_line_and_text_is_not() {
        for c in [
            '\u{0}',
            '\u{7}',
            '\u{1b}',
            '\u{7f}',
            '\u{85}',
            '\u{00AD}',
            '\u{061C}',
            '\u{200B}',
            '\u{200C}',
            '\u{200D}',
            '\u{200E}',
            '\u{200F}',
            '\u{2028}',
            '\u{2029}',
            '\u{202A}',
            '\u{202E}',
            '\u{2060}',
            '\u{2066}',
            '\u{2069}',
            '\u{FEFF}',
            '\u{E0000}',
            '\u{E0041}',
            '\u{E007F}',
        ] {
            assert!(is_hidden_in_a_line(c), "{:?}", c);
        }
        for c in [
            'a',
            ' ',
            'é',
            'ש',
            '\u{2027}',
            '\u{202F}',
            '\u{2065}',
            '\u{206A}',
            '\u{E0080}',
            '\u{200A}',
            '\u{2010}',
        ] {
            assert!(!is_hidden_in_a_line(c), "{:?}", c);
        }
        assert!(is_line_separator('\u{2028}') && is_line_separator('\u{2029}'));
        assert!(!is_line_separator('\n'));
    }
}
