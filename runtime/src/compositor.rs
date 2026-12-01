//! A compositor client: one port connection to the compositor, `N` shared pixel buffers, and
//! the request and event frames of the #110 surface protocol.
//!
//! **Stable.** The frames themselves are `clean_slate_graphics::protocol`'s.
//!
//! Sessions (the playground's, the desktop shell's) decide what to say; this client says it.
//! It tags requests, sends a buffer's capability along with the request that registers it,
//! decodes events, and reports the compositor ending as [`Error::Gone`].
//!
//! **Clipboard (#457).** A client that sets `Features::CLIPBOARD` in `Hello` answers each
//! `ClipboardRequest` with [`CompositorClient::offer_clipboard`] (the selection, or `""` to
//! decline) and feeds every event to a [`PasteReceiver`], which hands back the text of each
//! complete `ClipboardPaste`. The compositor decides when either happens: only on a chord it
//! saw while the client's surface had keyboard focus. A client that leaves the feature off
//! keeps its raw `Key` events, including Ctrl+C, exactly as before.
//!
//! **Composed input (#472).** A `TEXT_INPUT` client types composed characters (`é` from `´`
//! then `e`) as ordinary `Text` with no extra work: every surface starts in
//! [`ComposeMode::Plain`]. [`CompositorClient::set_composition`] asks for `Preedit` events
//! on a surface ([`ComposeMode::Preedit`]) or turns composition off ([`ComposeMode::Off`],
//! raw dead keys, for a terminal). [`text_input`] sorts the events an editor feeds on: a
//! preedit to show (empty clears it) or committed text.

use clean_slate_capability::ResourceClass;
use clean_slate_graphics::ids::{Serial, SurfaceId};
use clean_slate_graphics::keymap::ComposeMode;
use clean_slate_graphics::protocol::clipboard::{self, ClipboardAssembler, MAX_CLIPBOARD_BYTES};
use clean_slate_graphics::protocol::{Event, Request};
use clean_slate_native_abi::status::STATUS_EINVAL;

use crate::buffer::SharedBuffer;
use crate::port::{Connection, Deadline, Wait};
use crate::{Error, Syscalls};

/// Close reason sent when the client ends the connection itself.
pub const CLOSE_REASON_DONE: u32 = 0;

/// A connection to the compositor and up to `N` shared pixel buffers, by slot.
pub struct CompositorClient<S: Syscalls, const N: usize> {
    sys: S,
    connection: Connection,
    next_tag: u32,
    buffers: [Option<SharedBuffer>; N],
}

impl<S: Syscalls, const N: usize> CompositorClient<S, N> {
    /// Connects to the compositor port `resource_id` with the caller's graphics capability.
    pub fn connect(mut sys: S, resource_id: u64) -> Result<Self, Error> {
        let connection = Connection::connect(&mut sys, ResourceClass::Graphics, resource_id)?;
        Ok(Self {
            sys,
            connection,
            next_tag: 1,
            buffers: [const { None }; N],
        })
    }

    /// The syscalls, for calls outside the compositor protocol.
    pub fn sys(&mut self) -> &mut S {
        &mut self.sys
    }

    /// The connection, to bind its events to a work set.
    pub const fn connection(&self) -> Connection {
        self.connection
    }

    /// Allocates and maps buffer `slot` with at least `byte_len` bytes, replacing (and
    /// releasing) any buffer already there.
    pub fn allocate(&mut self, slot: usize, byte_len: usize) -> Result<(), Error> {
        let entry = self
            .buffers
            .get_mut(slot)
            .ok_or(Error::Failed(STATUS_EINVAL))?;
        if let Some(old) = entry.take() {
            let _ = old.release(&mut self.sys);
        }
        *entry = Some(SharedBuffer::allocate(&mut self.sys, byte_len)?);
        Ok(())
    }

    /// Unmaps and releases buffer `slot`, if there is one.
    pub fn release(&mut self, slot: usize) {
        if let Some(old) = self.buffers.get_mut(slot).and_then(Option::take) {
            let _ = old.release(&mut self.sys);
        }
    }

    /// Sends `request`. `transfer` names the buffer whose capability travels with it
    /// (`RegisterBuffer`); waits as long as the queue is full.
    pub fn send(&mut self, request: &Request, transfer: Option<usize>) -> Result<(), Error> {
        let tag = self.next_tag;
        self.next_tag = self.next_tag.wrapping_add(1).max(1);
        let frame = request
            .encode(tag)
            .map_err(|_| Error::Failed(STATUS_EINVAL))?;
        let transfer = match transfer {
            Some(slot) => Some(
                self.buffers
                    .get(slot)
                    .and_then(Option::as_ref)
                    .ok_or(Error::Failed(STATUS_EINVAL))?
                    .handle(),
            ),
            None => None,
        };
        self.connection
            .send(&mut self.sys, &frame, transfer, Deadline::NEVER)
    }

    /// Answers the `ClipboardRequest` with `serial`: `text` (the selection) becomes the
    /// clipboard once the compositor has it all. Empty `text` declines and leaves the
    /// clipboard as it was. Text longer than [`MAX_CLIPBOARD_BYTES`] is refused here with
    /// `EINVAL` and nothing is sent; the caller may offer a shorter prefix instead.
    pub fn offer_clipboard(&mut self, serial: Serial, text: &str) -> Result<(), Error> {
        if text.len() > MAX_CLIPBOARD_BYTES {
            return Err(Error::Failed(STATUS_EINVAL));
        }
        self.send(
            &Request::ClipboardOffer {
                serial,
                total: text.len() as u32,
            },
            None,
        )?;
        for (offset, chunk) in clipboard::chunks(text.as_bytes()) {
            self.send(
                &Request::ClipboardOfferData {
                    serial,
                    offset,
                    chunk,
                },
                None,
            )?;
        }
        Ok(())
    }

    /// Sets how dead keys compose while `surface` has keyboard focus (`SetComposition`).
    /// The compositor refuses it with `UnsupportedFeature` unless `Hello` asked for
    /// `TEXT_INPUT`.
    pub fn set_composition(&mut self, surface: SurfaceId, mode: ComposeMode) -> Result<(), Error> {
        self.send(&Request::SetComposition { surface, mode }, None)
    }

    /// The mapped bytes of buffer `slot`.
    pub fn pixels(&mut self, slot: usize) -> Option<&mut [u8]> {
        self.buffers
            .get_mut(slot)
            .and_then(Option::as_mut)
            .map(SharedBuffer::bytes)
    }

    /// The next event. Frames that do not decode are skipped; a disconnect or compositor exit
    /// is [`Error::Gone`].
    pub fn next_event(&mut self, wait: Wait) -> Result<Event, Error> {
        loop {
            let frame = self.connection.recv_frame(&mut self.sys, wait)?;
            if let Ok(tagged) = Event::decode(&frame) {
                return Ok(tagged.message);
            }
        }
    }

    /// Closes the connection, then unmaps and releases every buffer.
    pub fn shut_down(&mut self) {
        let _ = self.connection.close(&mut self.sys, CLOSE_REASON_DONE);
        for slot in &mut self.buffers {
            if let Some(buffer) = slot.take() {
                let _ = buffer.release(&mut self.sys);
            }
        }
    }
}

/// A text-input event, as an editor uses it (#472).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextInput<'a> {
    /// Show this composition at the cursor in place of any earlier one; `""` clears it.
    Preedit(&'a str),
    /// Insert this text (typed, or a composition committed), replacing the selection.
    Commit(&'a str),
}

/// `Preedit` and `Text` events as [`TextInput`]; `None` for every other event.
pub fn text_input(event: &Event) -> Option<TextInput<'_>> {
    match event {
        Event::Preedit { text, .. } => Some(TextInput::Preedit(
            text.as_ref().map_or("", |text| text.as_str()),
        )),
        Event::Text { text, .. } => Some(TextInput::Commit(text.as_str())),
        _ => None,
    }
}

/// Reassembles pasted text from `ClipboardPaste` and `ClipboardData` events. About
/// [`MAX_CLIPBOARD_BYTES`] large: keep it in the heap or a static.
#[derive(Clone, Debug, Default)]
pub struct PasteReceiver {
    assembler: ClipboardAssembler,
}

impl PasteReceiver {
    /// A receiver with no paste in progress.
    pub const fn new() -> Self {
        Self {
            assembler: ClipboardAssembler::new(),
        }
    }

    /// Feeds one event. Returns the pasted text when `event` completes a paste; every other
    /// event (including the other events that may arrive between chunks) returns `None`. A
    /// new `ClipboardPaste` drops a paste that never completed, and a chunk that does not fit
    /// the paste in progress ends it.
    pub fn event(&mut self, event: &Event) -> Option<&str> {
        match *event {
            Event::ClipboardPaste { serial, total } => {
                let _ = self.assembler.begin(serial, total);
                None
            }
            Event::ClipboardData {
                serial,
                offset,
                chunk,
            } => self.assembler.push(serial, offset, &chunk).ok().flatten(),
            _ => None,
        }
    }

    /// The serial of the paste being received, if one is.
    pub const fn receiving(&self) -> Option<Serial> {
        self.assembler.in_progress()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::FakeKernel;
    use clean_slate_graphics::protocol::{
        Features, ProtocolVersion, PROTOCOL_MAJOR, PROTOCOL_MINOR,
    };

    type Client = CompositorClient<FakeKernel, 2>;

    fn connect() -> Client {
        let sys = FakeKernel::new();
        let id = sys.resource_id();
        Client::connect(sys, id).expect("connect")
    }

    fn hello() -> Request {
        Request::Hello {
            version: ProtocolVersion {
                major: PROTOCOL_MAJOR,
                minor: PROTOCOL_MINOR,
            },
            features: Features(0),
        }
    }

    #[test]
    fn requests_are_tagged_in_order() {
        let mut client = connect();
        client.send(&hello(), None).expect("send");
        client.send(&hello(), None).expect("send");
        for expected in [1, 2] {
            let frame = client.sys().server_recv_frame().expect("frame");
            let decoded = Request::decode(&frame).expect("decode");
            assert_eq!(decoded.tag, expected);
            assert_eq!(decoded.message, hello());
        }
    }

    #[test]
    fn a_buffer_travels_with_its_registration() {
        let mut client = connect();
        client.allocate(0, 4096).expect("allocate");
        client.pixels(0).expect("pixels")[0] = 1;
        let register = Request::CreateSurface;
        client.send(&register, Some(0)).expect("send with transfer");
        assert_eq!(
            client.send(&register, Some(1)),
            Err(Error::Failed(STATUS_EINVAL)),
            "slot 1 has no buffer"
        );
        assert!(client.pixels(1).is_none());
        assert!(client.pixels(2).is_none());
    }

    #[test]
    fn a_released_slot_has_no_buffer_and_can_be_allocated_again() {
        let mut client = connect();
        client.allocate(0, 4096).expect("allocate");
        client.allocate(1, 4096).expect("allocate");
        assert_eq!(client.sys().live_buffers(), 2);
        client.release(0);
        client.release(0);
        assert_eq!(client.sys().live_buffers(), 1);
        assert!(client.pixels(0).is_none());
        assert!(client.pixels(1).is_some());
        client.allocate(0, 8192).expect("allocate again");
        assert_eq!(client.sys().live_buffers(), 2);
    }

    #[test]
    fn events_decode_and_garbage_is_skipped() {
        let mut client = connect();
        client.sys().server_post(&[0xFF; 64]);
        let event = Event::Error {
            object: 3,
            request_opcode: 0x10,
            code: clean_slate_graphics::protocol::ProtocolError::InvalidObject,
        };
        let frame = event.encode(9).expect("encode");
        client.sys().server_post(&frame);
        assert_eq!(client.next_event(Wait::FOREVER), Ok(event));
    }

    #[test]
    fn a_compositor_that_exits_is_gone_on_receive_and_send() {
        let mut client = connect();
        client.sys().server_exit();
        assert_eq!(client.next_event(Wait::FOREVER), Err(Error::Gone));
        assert_eq!(client.send(&hello(), None), Err(Error::Gone));
    }

    #[test]
    fn a_disconnect_is_gone() {
        let mut client = connect();
        client.sys().server_disconnect(7);
        assert_eq!(client.next_event(Wait::FOREVER), Err(Error::Gone));
    }

    fn sent_requests(client: &mut Client) -> Vec<Request> {
        let mut requests = Vec::new();
        while let Some(frame) = client.sys().server_recv_frame() {
            requests.push(Request::decode(&frame).expect("decode").message);
        }
        requests
    }

    #[test]
    fn an_offer_is_a_header_then_ordered_chunks() {
        let mut client = connect();
        let text = "\u{e9}".repeat(50); // 100 bytes: three chunks, one split inside a character
        client.offer_clipboard(Serial(7), &text).expect("offer");
        let requests = sent_requests(&mut client);
        assert_eq!(
            requests[0],
            Request::ClipboardOffer {
                serial: Serial(7),
                total: 100
            }
        );
        let mut rebuilt = Vec::new();
        for (i, request) in requests[1..].iter().enumerate() {
            match *request {
                Request::ClipboardOfferData {
                    serial,
                    offset,
                    chunk,
                } => {
                    assert_eq!(serial, Serial(7));
                    assert_eq!(offset as usize, i * 40);
                    rebuilt.extend_from_slice(chunk.as_bytes());
                }
                ref other => panic!("{other:?}"),
            }
        }
        assert_eq!(requests.len(), 4);
        assert_eq!(rebuilt, text.as_bytes());
    }

    #[test]
    fn an_empty_offer_declines_and_an_oversize_one_sends_nothing() {
        let mut client = connect();
        client.offer_clipboard(Serial(2), "").expect("decline");
        assert_eq!(
            sent_requests(&mut client),
            [Request::ClipboardOffer {
                serial: Serial(2),
                total: 0
            }]
        );
        let big = "b".repeat(MAX_CLIPBOARD_BYTES + 1);
        assert_eq!(
            client.offer_clipboard(Serial(3), &big),
            Err(Error::Failed(STATUS_EINVAL))
        );
        assert!(sent_requests(&mut client).is_empty());
    }

    #[test]
    fn a_paste_receiver_rebuilds_the_text_across_other_events() {
        let mut receiver = Box::new(PasteReceiver::new());
        let text = "paste \u{2192} here";
        assert_eq!(
            receiver.event(&Event::ClipboardPaste {
                serial: Serial(4),
                total: text.len() as u32
            }),
            None
        );
        assert_eq!(receiver.receiving(), Some(Serial(4)));
        let parts: Vec<_> = clipboard::chunks(text.as_bytes()).collect();
        assert_eq!(parts.len(), 1);
        assert_eq!(receiver.event(&Event::InputReset), None);
        let (offset, chunk) = parts[0];
        let data = Event::ClipboardData {
            serial: Serial(4),
            offset,
            chunk,
        };
        assert_eq!(receiver.event(&data), Some(text));
        assert_eq!(receiver.receiving(), None);
        // A chunk from no paste in progress is ignored.
        assert_eq!(receiver.event(&data), None);
    }

    #[test]
    fn a_paste_receiver_drops_a_broken_paste() {
        let mut receiver = Box::new(PasteReceiver::new());
        receiver.event(&Event::ClipboardPaste {
            serial: Serial(1),
            total: 80,
        });
        let chunk = clipboard::ClipboardChunk::new(&[b'a'; 40]).expect("chunk");
        // Out of order: the paste ends with nothing delivered.
        let skipped = Event::ClipboardData {
            serial: Serial(1),
            offset: 40,
            chunk,
        };
        assert_eq!(receiver.event(&skipped), None);
        assert_eq!(receiver.receiving(), None);
        // A new paste replaces one that never completed.
        receiver.event(&Event::ClipboardPaste {
            serial: Serial(2),
            total: 80,
        });
        receiver.event(&Event::ClipboardData {
            serial: Serial(2),
            offset: 0,
            chunk,
        });
        receiver.event(&Event::ClipboardPaste {
            serial: Serial(3),
            total: 40,
        });
        let done = Event::ClipboardData {
            serial: Serial(3),
            offset: 0,
            chunk,
        };
        assert_eq!(receiver.event(&done), Some("a".repeat(40).as_str()));
    }

    #[test]
    fn set_composition_sends_the_surface_and_mode() {
        let mut client = connect();
        let surface = SurfaceId(clean_slate_graphics::ids::ObjectId::new(1, 1).expect("id"));
        for mode in [ComposeMode::Preedit, ComposeMode::Off, ComposeMode::Plain] {
            client.set_composition(surface, mode).expect("send");
        }
        assert_eq!(
            sent_requests(&mut client),
            [ComposeMode::Preedit, ComposeMode::Off, ComposeMode::Plain]
                .map(|mode| Request::SetComposition { surface, mode })
        );
    }

    #[test]
    fn text_input_sorts_preedit_clear_and_commit() {
        use clean_slate_graphics::input::TextRun;
        let preedit = |text: Option<&str>| Event::Preedit {
            serial: Serial(1),
            time_ns: 0,
            text: text.map(|t| TextRun::new(t).expect("run")),
        };
        assert_eq!(
            text_input(&preedit(Some("^"))),
            Some(TextInput::Preedit("^"))
        );
        assert_eq!(text_input(&preedit(None)), Some(TextInput::Preedit("")));
        let commit = Event::Text {
            serial: Serial(2),
            time_ns: 0,
            text: TextRun::new("\u{ea}").expect("run"),
        };
        assert_eq!(text_input(&commit), Some(TextInput::Commit("\u{ea}")));
        // Decoded from the wire, as a client receives them.
        let mut client = connect();
        client
            .sys()
            .server_post(&preedit(None).encode(0).expect("encode"));
        let event = client.next_event(Wait::FOREVER).expect("event");
        assert_eq!(text_input(&event), Some(TextInput::Preedit("")));
        assert_eq!(text_input(&Event::InputReset), None);
    }

    #[test]
    fn shut_down_releases_every_buffer() {
        let mut client = connect();
        client.allocate(0, 4096).expect("allocate");
        client.allocate(1, 4096).expect("allocate");
        client.allocate(1, 8192).expect("replace");
        assert_eq!(client.sys().live_buffers(), 2);
        client.shut_down();
        assert_eq!(client.sys().live_buffers(), 0);
    }
}
