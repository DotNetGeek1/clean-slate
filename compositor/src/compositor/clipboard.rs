//! Clipboard routing (#457): chords from the focused client's keys, offers from that client,
//! and the paste stream. The state and its rules are in [`crate::clipboard`].

use clean_slate_graphics::ids::Serial;
use clean_slate_graphics::input::{KeyUsage, Modifiers};
use clean_slate_graphics::protocol::clipboard::{ClipboardChunk, ClipboardKind};
use clean_slate_graphics::protocol::{Event, Features, ProtocolError};
use clean_slate_native_abi::ConnectionId;

use super::{Compositor, Io};
use crate::backend::PortFailure;
use crate::clipboard::{self, Chord, Clipboard, PasteSink};
use crate::wm::WindowPolicy;

/// What posting a paste's chunks found.
pub(super) enum Streamed {
    /// Nothing to send this connection, or it was sent.
    Done,
    /// The port refused a chunk for an unknown reason: the client is gone.
    Gone,
}

impl<P: WindowPolicy> Compositor<P> {
    /// The clipboard: the text, its owner, the pending offer and the paste being delivered.
    pub fn clipboard(&self) -> &Clipboard {
        &self.clipboard
    }

    /// Hands every paste recorded since the last call to `sink` (the adapter's console line;
    /// later, the privacy ledger's report path).
    pub fn drain_pastes(&mut self, sink: &mut dyn PasteSink) {
        self.clipboard.log_mut().drain(sink);
    }

    /// True when `connection` negotiated `CLIPBOARD`: only then are its chords clipboard
    /// gestures, and only then may it offer.
    pub(super) fn wants_clipboard(&self, connection: ConnectionId) -> bool {
        self.slot_of(connection).is_some_and(|slot| {
            self.clients[slot]
                .features()
                .contains(Features(Features::CLIPBOARD))
        })
    }

    /// A key press the focused `connection` was just sent as `Key` with `serial`. When it is a
    /// clipboard chord and the client negotiated the feature, it follows with
    /// `ClipboardRequest` or `ClipboardPaste` quoting the same serial.
    pub(super) fn clipboard_key(
        &mut self,
        connection: ConnectionId,
        serial: Serial,
        usage: KeyUsage,
        modifiers: Modifiers,
    ) {
        if !self.wants_clipboard(connection) {
            return;
        }
        let altgr = self.seat.altgr();
        let Some(chord) = clipboard::chord(self.config.layout, usage, modifiers, altgr) else {
            return;
        };
        let kind = match chord {
            Chord::Copy => ClipboardKind::Copy,
            Chord::Cut => ClipboardKind::Cut,
            Chord::Paste => {
                self.clipboard.cancel_offer();
                let Some(slot) = self.slot_of(connection) else {
                    return;
                };
                let Some(identity) = self.clients[slot].identity else {
                    return;
                };
                if let Some(total) = self.clipboard.paste(&identity, serial) {
                    self.post_event(connection, Event::ClipboardPaste { serial, total });
                }
                return;
            }
        };
        self.clipboard.request(connection, serial, kind);
        self.post_event(connection, Event::ClipboardRequest { serial, kind });
    }

    /// `ClipboardOffer` from the client in `slot`.
    pub(super) fn clipboard_offer(
        &mut self,
        slot: usize,
        serial: Serial,
        total: u32,
    ) -> Result<(), ProtocolError> {
        let identity = self.clipboard_client(slot)?;
        self.clipboard.offer(identity.connection, serial, total)
    }

    /// `ClipboardOfferData` from the client in `slot`.
    pub(super) fn clipboard_offer_data(
        &mut self,
        slot: usize,
        serial: Serial,
        offset: u32,
        chunk: &ClipboardChunk,
    ) -> Result<(), ProtocolError> {
        let identity = self.clipboard_client(slot)?;
        self.clipboard
            .offer_data(&identity, serial, offset, chunk)
            .map(|_| ())
    }

    fn clipboard_client(
        &self,
        slot: usize,
    ) -> Result<crate::client::ClientIdentity, ProtocolError> {
        let client = &self.clients[slot];
        if !client.features().contains(Features(Features::CLIPBOARD)) {
            return Err(ProtocolError::UnsupportedFeature);
        }
        client.identity.ok_or(ProtocolError::InvalidObject)
    }

    /// Posts the next chunks of a paste to `connection` until its event ring is full or the
    /// paste is complete. Called once the connection's outbox is empty, so `ClipboardPaste`
    /// always precedes its data. A flush that posts nothing counts towards abandoning the
    /// paste (the client is not reading); abandoning never disconnects the client.
    pub(super) fn stream_paste(&mut self, connection: ConnectionId, io: &mut Io<'_>) -> Streamed {
        if self
            .clipboard
            .delivery()
            .target()
            .is_none_or(|(c, _)| c != connection)
        {
            return Streamed::Done;
        }
        let mut posted = false;
        while let Some((serial, offset, chunk)) = self.clipboard.delivery().next_chunk() {
            let event = Event::ClipboardData {
                serial,
                offset,
                chunk,
            };
            let Ok(frame) = event.encode(super::UNSOLICITED_TAG) else {
                self.clipboard.delivery_mut().abandon();
                return Streamed::Done;
            };
            match io.port.post(connection, &frame) {
                Ok(()) => {
                    posted = true;
                    self.clipboard.delivery_mut().posted(chunk.len());
                }
                Err(PortFailure::Full) => break,
                Err(PortFailure::Gone) | Err(PortFailure::Status(_)) => return Streamed::Gone,
            }
        }
        if !posted && self.clipboard.delivery().target().is_some() {
            self.clipboard.delivery_mut().stalled();
        }
        Streamed::Done
    }
}
