//! The clipboard (#457): one UTF-8 text item the compositor holds, set and read only on a
//! chord the compositor itself saw.
//!
//! - **Chords.** [`chord`] recognises Ctrl+C, Ctrl+X and Ctrl+V (Shift allowed; Alt, AltGr and
//!   Super not) by the character the active layout puts on the key, so the chords sit where
//!   the letters are on AZERTY and QWERTZ too.
//! - **Set.** A copy or cut chord makes the focused connection's `Key` serial the one
//!   [`PendingOffer`]. Only that connection, quoting that serial, may answer with an offer,
//!   once, and only while its surface keeps keyboard focus; the next chord anywhere, a focus
//!   change or the connection closing cancels it. The offer's chunks reassemble in a separate
//!   buffer, so a refused or abandoned offer leaves the clipboard as it was.
//! - **Get.** There is no request that reads the clipboard. A paste chord copies the text into
//!   the [`Delivery`] buffer for the focused connection, which the compositor streams to it as
//!   `ClipboardPaste` plus `ClipboardData` frames, and records a [`PasteRecord`].
//! - **Clear.** The clipboard is emptied when the connection that set it closes, for any
//!   reason; nothing outlives the compositor, which keeps it in memory only.

use clean_slate_graphics::ids::Serial;
use clean_slate_graphics::input::{KeyUsage, Modifiers};
use clean_slate_graphics::keymap::Layout;
use clean_slate_graphics::protocol::clipboard::{
    ClipboardAssembler, ClipboardChunk, ClipboardError, ClipboardKind, CLIPBOARD_CHUNK_BYTES,
    MAX_CLIPBOARD_BYTES,
};
use clean_slate_graphics::protocol::ProtocolError;
use clean_slate_native_abi::desktop::ConsoleLine;
use clean_slate_native_abi::ConnectionId;

use crate::client::ClientIdentity;

/// Flushes in a row that may post no chunk of a paste before it is abandoned (the client is
/// not reading). Abandoning ends only the paste, not the connection.
pub const MAX_DELIVERY_STALLS: u32 = 8;

/// Paste records kept until the adapter drains them; more are counted in
/// [`PasteLog::dropped`].
pub const PASTE_LOG_CAPACITY: usize = 8;

/// A clipboard chord.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Chord {
    Copy,
    Cut,
    Paste,
}

/// The chord a key press makes with `modifiers` held on `layout`, if any. Ctrl must be held
/// and Alt (so AltGr) and Super must not; Shift may be. The key is judged by the character
/// the layout types for it without modifiers, case-insensitively.
pub fn chord(layout: &Layout, usage: KeyUsage, modifiers: Modifiers, altgr: bool) -> Option<Chord> {
    if !modifiers.contains(Modifiers::CTRL)
        || modifiers.contains(Modifiers::ALT)
        || modifiers.contains(Modifiers::SUPER)
        || altgr
    {
        return None;
    }
    let plain = Modifiers::from_bits(0)?;
    match layout.text(usage, plain)?.to_ascii_lowercase() {
        'c' => Some(Chord::Copy),
        'x' => Some(Chord::Cut),
        'v' => Some(Chord::Paste),
        _ => None,
    }
}

/// The one copy or cut the compositor will take an offer for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingOffer {
    pub connection: ConnectionId,
    pub serial: Serial,
    pub kind: ClipboardKind,
}

/// One app as the ledger names it: the kernel-stamped pid and domain of its connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct App {
    pub pid: u64,
    pub domain: u64,
}

impl App {
    pub const fn of(identity: &ClientIdentity) -> Self {
        Self {
            pid: identity.pid,
            domain: identity.domain,
        }
    }
}

/// What the privacy ledger learns of one paste: who set the text, who received it, and how
/// many bytes. Never the text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PasteRecord {
    pub source: App,
    pub destination: App,
    pub bytes: u32,
}

/// Where paste records go. The adapter prints each as a `[COMP] paste` console line and
/// reports it to the kernel for the privacy ledger (`PORT_OP_REPORT_PASTE`, #507).
pub trait PasteSink {
    fn paste(&mut self, record: &PasteRecord);
}

impl<F: FnMut(&PasteRecord)> PasteSink for F {
    fn paste(&mut self, record: &PasteRecord) {
        self(record)
    }
}

/// `[COMP] paste source=<pid> destination=<pid> bytes=<n>`.
pub fn paste_line(record: &PasteRecord) -> ConsoleLine {
    ConsoleLine::format(format_args!(
        "[COMP] paste source={} destination={} bytes={}",
        record.source.pid, record.destination.pid, record.bytes
    ))
}

/// `[COMP] paste ledger status=<status>`: the kernel refused a paste report (#507). The paste
/// itself already happened; only its ledger record is missing.
pub fn report_failed_line(status: u64) -> ConsoleLine {
    ConsoleLine::format(format_args!("[COMP] paste ledger status={status:#x}"))
}

/// Paste records not yet handed to a [`PasteSink`], oldest first.
#[derive(Clone, Copy, Debug)]
pub struct PasteLog {
    records: [Option<PasteRecord>; PASTE_LOG_CAPACITY],
    len: usize,
    dropped: u64,
}

impl Default for PasteLog {
    fn default() -> Self {
        Self::new()
    }
}

impl PasteLog {
    pub const fn new() -> Self {
        Self {
            records: [None; PASTE_LOG_CAPACITY],
            len: 0,
            dropped: 0,
        }
    }

    /// Records not yet drained.
    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Records that found the log full, since start.
    pub const fn dropped(&self) -> u64 {
        self.dropped
    }

    fn push(&mut self, record: PasteRecord) {
        if self.len == PASTE_LOG_CAPACITY {
            self.dropped += 1;
            return;
        }
        self.records[self.len] = Some(record);
        self.len += 1;
    }

    /// Hands every record to `sink`, oldest first, and empties the log.
    pub fn drain(&mut self, sink: &mut dyn PasteSink) {
        for record in self.records.iter_mut().take(self.len) {
            if let Some(record) = record.take() {
                sink.paste(&record);
            }
        }
        self.len = 0;
    }
}

/// A paste being streamed to one connection. The text is copied out of the clipboard when the
/// paste starts, so a later copy or clear does not change what this paste carries.
#[derive(Clone, Debug)]
pub struct Delivery {
    target: Option<(ConnectionId, Serial)>,
    len: usize,
    sent: usize,
    stalls: u32,
    buf: [u8; MAX_CLIPBOARD_BYTES],
}

impl Delivery {
    const fn new() -> Self {
        Self {
            target: None,
            len: 0,
            sent: 0,
            stalls: 0,
            buf: [0; MAX_CLIPBOARD_BYTES],
        }
    }

    /// The connection and serial of the paste in progress.
    pub const fn target(&self) -> Option<(ConnectionId, Serial)> {
        self.target
    }

    /// The next chunk to post: its serial, offset and bytes.
    pub fn next_chunk(&self) -> Option<(Serial, u32, ClipboardChunk)> {
        let (_, serial) = self.target?;
        let end = (self.sent + CLIPBOARD_CHUNK_BYTES).min(self.len);
        let chunk = ClipboardChunk::new(&self.buf[self.sent..end])?;
        Some((serial, self.sent as u32, chunk))
    }

    /// The chunk from [`Self::next_chunk`] was posted. Ends the paste after the last one.
    pub fn posted(&mut self, len: usize) {
        self.sent = (self.sent + len).min(self.len);
        self.stalls = 0;
        if self.sent == self.len {
            self.target = None;
        }
    }

    /// A flush could post no chunk; after [`MAX_DELIVERY_STALLS`] in a row the paste ends.
    /// Returns true when it ended.
    pub fn stalled(&mut self) -> bool {
        self.stalls += 1;
        if self.stalls >= MAX_DELIVERY_STALLS {
            self.target = None;
            return true;
        }
        false
    }

    /// Ends the paste in progress, whatever is left of it.
    pub fn abandon(&mut self) {
        self.target = None;
    }
}

/// The compositor's clipboard state. About three times [`MAX_CLIPBOARD_BYTES`]: it lives
/// inside the compositor, which is kept in static or heap memory.
#[derive(Clone, Debug)]
pub struct Clipboard {
    text: [u8; MAX_CLIPBOARD_BYTES],
    len: usize,
    owner: Option<ClientIdentity>,
    pending: Option<PendingOffer>,
    /// The connection whose offer `offer` is reassembling.
    offering: Option<ConnectionId>,
    offer: ClipboardAssembler,
    delivery: Delivery,
    log: PasteLog,
}

impl Default for Clipboard {
    fn default() -> Self {
        Self::new()
    }
}

impl Clipboard {
    pub const fn new() -> Self {
        Self {
            text: [0; MAX_CLIPBOARD_BYTES],
            len: 0,
            owner: None,
            pending: None,
            offering: None,
            offer: ClipboardAssembler::new(),
            delivery: Delivery::new(),
            log: PasteLog::new(),
        }
    }

    /// The text held, if any.
    pub fn text(&self) -> Option<&str> {
        self.owner?;
        core::str::from_utf8(&self.text[..self.len]).ok()
    }

    /// The connection that set the text held.
    pub fn owner(&self) -> Option<ClientIdentity> {
        self.owner
    }

    /// The copy or cut an offer may answer.
    pub const fn pending(&self) -> Option<PendingOffer> {
        self.pending
    }

    /// The connection whose offer is being reassembled.
    pub const fn offering(&self) -> Option<ConnectionId> {
        self.offering
    }

    pub fn delivery(&self) -> &Delivery {
        &self.delivery
    }

    pub fn delivery_mut(&mut self) -> &mut Delivery {
        &mut self.delivery
    }

    pub fn log(&self) -> &PasteLog {
        &self.log
    }

    pub fn log_mut(&mut self) -> &mut PasteLog {
        &mut self.log
    }

    /// Cancels the pending copy or cut and any offer in progress. Every chord does this
    /// first: an offer answers only the newest chord.
    pub fn cancel_offer(&mut self) {
        self.pending = None;
        self.offering = None;
        self.offer.abort();
    }

    /// A copy or cut chord for `connection`, whose `Key` carried `serial`. Any older pending
    /// offer or offer in progress is cancelled.
    pub fn request(&mut self, connection: ConnectionId, serial: Serial, kind: ClipboardKind) {
        self.cancel_offer();
        self.pending = Some(PendingOffer {
            connection,
            serial,
            kind,
        });
    }

    /// Keyboard focus moved to `connection` (or nowhere). A pending offer or an offer in
    /// progress for any other connection is cancelled: the offer must finish while the
    /// offering surface keeps focus.
    pub fn focus_changed(&mut self, connection: Option<ConnectionId>) {
        let pending = self.pending.map(|p| p.connection);
        if pending.is_some_and(|c| Some(c) != connection)
            || self.offering.is_some_and(|c| Some(c) != connection)
        {
            self.cancel_offer();
        }
    }

    /// `ClipboardOffer { serial, total }` from `connection`. Refused with `SerialMismatch`
    /// unless it answers the pending copy or cut for this connection; that pending offer is
    /// used up either way it goes. Total 0 declines. Too large is `LimitExceeded`.
    pub fn offer(
        &mut self,
        connection: ConnectionId,
        serial: Serial,
        total: u32,
    ) -> Result<(), ProtocolError> {
        let answers = self
            .pending
            .is_some_and(|p| p.connection == connection && p.serial == serial);
        if !answers {
            return Err(ProtocolError::SerialMismatch);
        }
        self.cancel_offer();
        if total == 0 {
            return Ok(());
        }
        self.offer
            .begin(serial, total)
            .map_err(ClipboardError::code)?;
        self.offering = Some(connection);
        Ok(())
    }

    /// `ClipboardOfferData` from `identity`'s connection. When the last byte arrives the text
    /// replaces the clipboard, owned by `identity`; returns true then. A chunk of no offer
    /// this connection has in progress is `SerialMismatch` and changes nothing; any other
    /// error abandons the offer.
    pub fn offer_data(
        &mut self,
        identity: &ClientIdentity,
        serial: Serial,
        offset: u32,
        chunk: &ClipboardChunk,
    ) -> Result<bool, ProtocolError> {
        if self.offering != Some(identity.connection) {
            return Err(ProtocolError::SerialMismatch);
        }
        let result = self.offer.push(serial, offset, chunk);
        let text = match result {
            Ok(None) => return Ok(false),
            Ok(Some(text)) => text,
            Err(ClipboardError::NoTransfer) => return Err(ProtocolError::SerialMismatch),
            Err(error) => {
                self.offering = None;
                return Err(error.code());
            }
        };
        let len = text.len();
        self.text[..len].copy_from_slice(text.as_bytes());
        if self.len > len {
            self.text[len..self.len].fill(0);
        }
        self.len = len;
        self.owner = Some(*identity);
        self.offering = None;
        Ok(true)
    }

    /// A paste chord for `destination`, whose `Key` carried `serial`: copies the text into
    /// the delivery and records the paste. Returns the total to announce, or `None` when the
    /// clipboard is empty or a paste is still being delivered (the chord is then ignored).
    pub fn paste(&mut self, destination: &ClientIdentity, serial: Serial) -> Option<u32> {
        let source = self.owner?;
        if self.len == 0 || self.delivery.target.is_some() {
            return None;
        }
        let len = self.len;
        self.delivery.buf[..len].copy_from_slice(&self.text[..len]);
        self.delivery.len = len;
        self.delivery.sent = 0;
        self.delivery.stalls = 0;
        self.delivery.target = Some((destination.connection, serial));
        let bytes = len as u32;
        self.log.push(PasteRecord {
            source: App::of(&source),
            destination: App::of(destination),
            bytes,
        });
        Some(bytes)
    }

    /// `connection` closed: its pending offer, offer in progress and paste delivery end, and
    /// if it set the clipboard, the clipboard is emptied.
    pub fn connection_closed(&mut self, connection: ConnectionId) {
        if self.pending.is_some_and(|p| p.connection == connection)
            || self.offering == Some(connection)
        {
            self.cancel_offer();
        }
        if self.delivery.target.is_some_and(|(c, _)| c == connection) {
            self.delivery.abandon();
        }
        if self.owner.is_some_and(|o| o.connection == connection) {
            self.clear();
        }
    }

    /// Empties the clipboard.
    pub fn clear(&mut self) {
        self.text[..self.len].fill(0);
        self.len = 0;
        self.owner = None;
    }
}
