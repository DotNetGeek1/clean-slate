//! The consoles a native program writes to and reads from.
//!
//! **Stable:** [`Console`], and [`ConsoleStream`]'s connect, write, read and wait for input
//! ([`Input`]). **Unstable:** [`LiveConsoleStream`] and [`Tended`] (the reconnect policy may
//! move into [`ConsoleStream`]), the capture calls and [`Captured`] (the native shell's
//! pipelines, #401), and, behind the `unstable` feature, `ConsoleFrontEnd` (the terminal's
//! end of the console session, which needs `CONSOLE_ATTACH`).
//!
//! - [`Console`]: diagnostic lines through the kernel console capability (syscall 3
//!   `IPC_SEND`), which the kernel prints as `[IPC ] console pid=N: …`. Services use it for
//!   their own reports.
//! - [`ConsoleStream`]: a console stream on the console service (#310), with write, read and a
//!   wait for input. The service frames the stream's output per writer on the serial line.
//! - `ConsoleFrontEnd` (feature `unstable`): the console session's front end (#311), reading
//!   the session's output and typing its input.
//! - [`LiveConsoleStream`]: a [`ConsoleStream`] that connects again after the console service
//!   restarts (#368).
//!
//! A console service restart ends every stream. The kernel then moves each client's
//! `CONSOLE_CONNECT` record to the new instance's port, so a client that connects again is on
//! the new service; [`LiveConsoleStream`] is how a native app does that. [`Console`] is not
//! affected: it goes to the kernel, not to the console service.

use clean_slate_capability::ResourceClass;
use clean_slate_native_abi::console::{
    ConsoleBytes, ConsoleEvent, ConsoleRequest, CONSOLE_FRAME_PAYLOAD, CONSOLE_PORT_RESOURCE_ID,
};
use clean_slate_native_abi::desktop::{CONSOLE_LINE_BYTES, SYSCALL_NR_IPC_SEND};
use clean_slate_native_abi::status::STATUS_EINVAL;

use crate::port::{Connection, Deadline, PortEvent, Wait};
use crate::{Error, Syscalls};

/// A console capability handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Console {
    handle: u64,
}

impl Console {
    /// The console behind `handle`, such as the one on the launch page.
    pub const fn new(handle: u64) -> Self {
        Self { handle }
    }

    /// The capability handle.
    pub const fn handle(self) -> u64 {
        self.handle
    }

    /// One message of at most [`CONSOLE_LINE_BYTES`]; returns the bytes the kernel took.
    /// A refusal keeps its status (`EBADF` on a handle that is not a console).
    pub fn send<S: Syscalls>(self, sys: &mut S, message: &[u8]) -> Result<usize, Error> {
        if message.len() > CONSOLE_LINE_BYTES {
            return Err(Error::Failed(STATUS_EINVAL));
        }
        let sent = sys.call(
            SYSCALL_NR_IPC_SEND,
            [
                self.handle,
                message.as_ptr() as u64,
                message.len() as u64,
                0,
                0,
                0,
            ],
        )?;
        if sent == 0 || sent > message.len() as u64 {
            return Err(Error::Failed(sent));
        }
        Ok(sent as usize)
    }

    /// Writes `text` in as many messages as it takes. A lost piece is skipped, never retried:
    /// a console line must not stall or fail the caller.
    pub fn write<S: Syscalls>(self, sys: &mut S, text: &[u8]) {
        for chunk in text.chunks(CONSOLE_LINE_BYTES) {
            let _ = self.send(sys, chunk);
        }
    }

    /// [`Self::write`] for text.
    pub fn write_str<S: Syscalls>(self, sys: &mut S, text: &str) {
        self.write(sys, text.as_bytes());
    }
}

/// What one read of a console stream returned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Input {
    /// This many bytes were copied.
    Bytes(usize),
    /// The front end ended the input (Ctrl-D on an empty line).
    End,
    /// A non-blocking read found nothing.
    Empty,
}

/// What a [`ConsoleStream::receive_captured`] brought (#401).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Captured {
    /// This many bytes were copied.
    Bytes(usize),
    /// The capture is over; `lost` when some output was dropped (or there was no capture).
    End {
        /// Whether some output was dropped, or there was no capture.
        lost: bool,
    },
}

/// One console stream: the client end of a connection to the console service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsoleStream {
    connection: Connection,
}

impl ConsoleStream {
    /// Connects with the caller's `CONSOLE_CONNECT` capability on the console port.
    pub fn connect<S: Syscalls>(sys: &mut S) -> Result<Self, Error> {
        Connection::connect(sys, ResourceClass::Console, CONSOLE_PORT_RESOURCE_ID)
            .map(Self::from_connection)
    }

    /// A stream over a connection to the console port the caller already holds.
    pub const fn from_connection(connection: Connection) -> Self {
        Self { connection }
    }

    /// The connection, to bind its events to a work set.
    pub const fn connection(self) -> Connection {
        self.connection
    }

    /// Writes `bytes`, waiting for queue space until `deadline`. The service shows each line
    /// once it ends in `\n`, once it is too long for one line, or once the stream reads.
    pub fn write<S: Syscalls>(
        self,
        sys: &mut S,
        bytes: &[u8],
        deadline: Deadline,
    ) -> Result<(), Error> {
        for chunk in bytes.chunks(CONSOLE_FRAME_PAYLOAD) {
            let bytes = ConsoleBytes::new(chunk).ok_or(Error::Failed(STATUS_EINVAL))?;
            self.connection
                .send(sys, &ConsoleRequest::Write(bytes).encode(), None, deadline)?;
        }
        Ok(())
    }

    /// [`Self::write`] for text.
    pub fn write_str<S: Syscalls>(
        self,
        sys: &mut S,
        text: &str,
        deadline: Deadline,
    ) -> Result<(), Error> {
        self.write(sys, text.as_bytes(), deadline)
    }

    /// Asks for up to `max` input bytes (at most [`CONSOLE_FRAME_PAYLOAD`]). With `nonblock`
    /// the service answers at once. The answer arrives on the connection: wait for it with
    /// [`Self::receive`], or on a work-set bit bound to the connection.
    pub fn request_read<S: Syscalls>(
        self,
        sys: &mut S,
        max: usize,
        nonblock: bool,
    ) -> Result<(), Error> {
        let max = max.min(CONSOLE_FRAME_PAYLOAD);
        if max == 0 {
            return Err(Error::Failed(STATUS_EINVAL));
        }
        let request = ConsoleRequest::Read {
            max: max as u8,
            nonblock,
        };
        self.connection
            .send(sys, &request.encode(), None, Deadline::NEVER)
    }

    /// The answer to the last [`Self::request_read`], copied into `out`. A stream the service
    /// closed is [`Error::Gone`].
    pub fn receive<S: Syscalls>(
        self,
        sys: &mut S,
        out: &mut [u8],
        wait: Wait,
    ) -> Result<Input, Error> {
        let frame = self.connection.recv_frame(sys, wait)?;
        match ConsoleEvent::decode(&frame).map_err(|_| Error::Failed(STATUS_EINVAL))? {
            ConsoleEvent::Input(bytes) => {
                let bytes = bytes.as_slice();
                let count = bytes.len().min(out.len());
                out[..count].copy_from_slice(&bytes[..count]);
                Ok(Input::Bytes(count))
            }
            ConsoleEvent::EndOfInput => Ok(Input::End),
            ConsoleEvent::NoInput => Ok(Input::Empty),
            // Session output goes only to a front end, capture events only to a capture.
            ConsoleEvent::Output(_)
            | ConsoleEvent::Capturing
            | ConsoleEvent::Captured(_)
            | ConsoleEvent::CaptureEnd { .. } => Err(Error::Failed(STATUS_EINVAL)),
        }
    }

    /// Starts taking what the session's other writers write (#401): `Ok(false)` when the
    /// service refuses (not a session stream, or another capture runs). Waits for the answer,
    /// so nothing else may be outstanding on the stream.
    pub fn capture<S: Syscalls>(self, sys: &mut S) -> Result<bool, Error> {
        self.connection.send(
            sys,
            &ConsoleRequest::Capture.encode(),
            None,
            Deadline::NEVER,
        )?;
        let frame = self.connection.recv_frame(sys, Wait::FOREVER)?;
        match ConsoleEvent::decode(&frame).map_err(|_| Error::Failed(STATUS_EINVAL))? {
            ConsoleEvent::Capturing => Ok(true),
            ConsoleEvent::CaptureEnd { .. } => Ok(false),
            _ => Err(Error::Failed(STATUS_EINVAL)),
        }
    }

    /// Asks for up to `max` captured bytes (at most [`CONSOLE_FRAME_PAYLOAD`]); take the answer
    /// with [`Self::receive_captured`].
    pub fn request_captured<S: Syscalls>(self, sys: &mut S, max: usize) -> Result<(), Error> {
        let max = max.min(CONSOLE_FRAME_PAYLOAD);
        if max == 0 {
            return Err(Error::Failed(STATUS_EINVAL));
        }
        self.connection.send(
            sys,
            &ConsoleRequest::ReadCaptured { max: max as u8 }.encode(),
            None,
            Deadline::NEVER,
        )
    }

    /// Stops the capture; the reads after it get what is left, then [`Captured::End`].
    pub fn end_capture<S: Syscalls>(self, sys: &mut S) -> Result<(), Error> {
        self.connection.send(
            sys,
            &ConsoleRequest::EndCapture.encode(),
            None,
            Deadline::NEVER,
        )
    }

    /// The answer to the last [`Self::request_captured`], copied into `out`.
    pub fn receive_captured<S: Syscalls>(
        self,
        sys: &mut S,
        out: &mut [u8],
        wait: Wait,
    ) -> Result<Captured, Error> {
        let frame = self.connection.recv_frame(sys, wait)?;
        match ConsoleEvent::decode(&frame).map_err(|_| Error::Failed(STATUS_EINVAL))? {
            ConsoleEvent::Captured(bytes) => {
                let bytes = bytes.as_slice();
                let count = bytes.len().min(out.len());
                out[..count].copy_from_slice(&bytes[..count]);
                Ok(Captured::Bytes(count))
            }
            ConsoleEvent::CaptureEnd { lost, refused } => Ok(Captured::End {
                lost: lost || refused,
            }),
            _ => Err(Error::Failed(STATUS_EINVAL)),
        }
    }

    /// Blocks until input arrives or the input ends.
    pub fn read<S: Syscalls>(self, sys: &mut S, out: &mut [u8]) -> Result<Input, Error> {
        self.request_read(sys, out.len(), false)?;
        self.receive(sys, out, Wait::FOREVER)
    }

    /// Returns what input is buffered now, or [`Input::Empty`].
    pub fn try_read<S: Syscalls>(self, sys: &mut S, out: &mut [u8]) -> Result<Input, Error> {
        self.request_read(sys, out.len(), true)?;
        self.receive(sys, out, Wait::FOREVER)
    }
}

/// What [`LiveConsoleStream::tend`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tended {
    /// The stream is open on a live service, as it was.
    Open,
    /// A stream was connected just now: the first one, or one on a restarted service.
    Connected,
    /// There is no stream: the service is gone and none could be connected yet.
    Down,
}

/// A console stream that outlives console service restarts (#368). Its owner calls
/// [`Self::tend`] whenever it is awake anyway; that notices, without waiting, that the
/// service went, and connects again once the kernel has reissued the client's record on the
/// new port. Nothing written while the stream is down is kept.
///
/// A connect the kernel refuses is audited, so while the stream is down a connect is tried
/// at most once per [`LiveConsoleStream::RETRY_NS`], however often the owner wakes. The dead
/// connection is closed before a new one is tried (#569, see [`Connection::connect`]): the
/// kernel counts it against the
/// client's per-holder limit and the port's quota until it is closed, across service
/// instances, so a connect made while it is still held would be refused. The kernel's reissue,
/// which revokes the record it was made with, may have ended it already; closing it again is
/// harmless.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LiveConsoleStream {
    stream: Option<ConsoleStream>,
    /// The connection the service ended, until the next [`Self::tend`] closes it.
    dead: Option<Connection>,
    /// The monotonic time before which no connect is tried.
    retry_at: u64,
}

impl LiveConsoleStream {
    /// The least time between two connects while the stream is down.
    pub const RETRY_NS: u64 = 250_000_000;

    /// No stream yet; the first [`Self::tend`] connects one.
    pub const fn new() -> Self {
        Self {
            stream: None,
            dead: None,
            retry_at: 0,
        }
    }

    /// The open stream, if there is one.
    pub const fn stream(&self) -> Option<ConsoleStream> {
        self.stream
    }

    /// Checks the stream without waiting and connects one when there is none.
    pub fn tend<S: Syscalls>(&mut self, sys: &mut S) -> Tended {
        if let Some(stream) = self.stream {
            if !is_gone(sys, stream.connection) {
                return Tended::Open;
            }
            self.dead = Some(stream.connection);
            self.stream = None;
        }
        if let Some(dead) = self.dead.take() {
            let _ = dead.close(sys, 0);
        }
        let Ok(now) = crate::port::now(sys) else {
            return Tended::Down;
        };
        if now < self.retry_at {
            return Tended::Down;
        }
        match ConsoleStream::connect(sys) {
            Ok(stream) => {
                self.stream = Some(stream);
                Tended::Connected
            }
            Err(_) => {
                self.retry_at = now.saturating_add(Self::RETRY_NS);
                Tended::Down
            }
        }
    }

    /// Writes `text` when a stream is open. A stream found gone is dropped, and the next
    /// [`Self::tend`] connects again.
    pub fn write_str<S: Syscalls>(&mut self, sys: &mut S, text: &str, deadline: Deadline) {
        if let Some(stream) = self.stream {
            if let Err(error) = stream.write_str(sys, text, deadline) {
                if error.is_gone() {
                    self.dead = Some(stream.connection);
                    self.stream = None;
                }
            }
        }
    }
}

/// Whether the service behind `connection` has ended it, read without waiting. A client that
/// never asks for input has nothing else queued; a stray frame is dropped.
fn is_gone<S: Syscalls>(sys: &mut S, connection: Connection) -> bool {
    loop {
        match connection.recv(sys, Wait::No) {
            Ok(PortEvent::Frame(_)) => continue,
            Ok(PortEvent::Disconnected { .. } | PortEvent::ServerGone) => return true,
            Err(Error::WouldBlock) => return false,
            // Gone, or a connection the kernel no longer knows.
            Err(_) => return true,
        }
    }
}

/// The console session's front end (#311): a connection that, once attached, reads the
/// session's output and types its input. Attaching needs `CONSOLE_ATTACH` on the console port.
/// Feature `unstable`.
#[cfg(any(test, feature = "unstable"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsoleFrontEnd {
    connection: Connection,
}

#[cfg(any(test, feature = "unstable"))]
impl ConsoleFrontEnd {
    /// Connects with the caller's console port capability and sends `ATTACH`. A refusal (no
    /// `CONSOLE_ATTACH`, or another front end attached) arrives as the service closing the
    /// connection, which the next receive reports as [`Error::Gone`].
    pub fn attach<S: Syscalls>(sys: &mut S) -> Result<Self, Error> {
        let connection =
            Connection::connect(sys, ResourceClass::Console, CONSOLE_PORT_RESOURCE_ID)?;
        let front = Self::from_connection(connection);
        front
            .connection
            .send(sys, &ConsoleRequest::Attach.encode(), None, Deadline::NEVER)?;
        Ok(front)
    }

    /// A front end over a connection the caller already attached.
    pub const fn from_connection(connection: Connection) -> Self {
        Self { connection }
    }

    /// The connection, to bind its events to a work set.
    pub const fn connection(self) -> Connection {
        self.connection
    }

    /// Asks for up to `max` bytes of session output (at most [`CONSOLE_FRAME_PAYLOAD`]). The
    /// answer arrives on the connection once there is output; take it with
    /// [`Self::receive_output`].
    pub fn request_output<S: Syscalls>(self, sys: &mut S, max: usize) -> Result<(), Error> {
        let max = max.min(CONSOLE_FRAME_PAYLOAD);
        if max == 0 {
            return Err(Error::Failed(STATUS_EINVAL));
        }
        self.connection.send(
            sys,
            &ConsoleRequest::ReadOutput { max: max as u8 }.encode(),
            None,
            Deadline::NEVER,
        )
    }

    /// The answer to the last [`Self::request_output`], copied into `out`; returns its length.
    pub fn receive_output<S: Syscalls>(
        self,
        sys: &mut S,
        out: &mut [u8],
        wait: Wait,
    ) -> Result<usize, Error> {
        let frame = self.connection.recv_frame(sys, wait)?;
        match ConsoleEvent::decode(&frame).map_err(|_| Error::Failed(STATUS_EINVAL))? {
            ConsoleEvent::Output(bytes) => {
                let bytes = bytes.as_slice();
                let count = bytes.len().min(out.len());
                out[..count].copy_from_slice(&bytes[..count]);
                Ok(count)
            }
            _ => Err(Error::Failed(STATUS_EINVAL)),
        }
    }

    /// Types `bytes` into the session, waiting for queue space until `deadline`.
    pub fn feed<S: Syscalls>(
        self,
        sys: &mut S,
        bytes: &[u8],
        deadline: Deadline,
    ) -> Result<(), Error> {
        for chunk in bytes.chunks(CONSOLE_FRAME_PAYLOAD) {
            let bytes = ConsoleBytes::new(chunk).ok_or(Error::Failed(STATUS_EINVAL))?;
            self.connection
                .send(sys, &ConsoleRequest::Feed(bytes).encode(), None, deadline)?;
        }
        Ok(())
    }

    /// Ends the session's input (Ctrl-D on an empty line).
    pub fn feed_end<S: Syscalls>(self, sys: &mut S, deadline: Deadline) -> Result<(), Error> {
        self.connection
            .send(sys, &ConsoleRequest::FeedEnd.encode(), None, deadline)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::FakeKernel;
    use clean_slate_native_abi::port::{PORT_OP_CLOSE, SYSCALL_NR_SERVICE_PORT};
    use clean_slate_native_abi::status::STATUS_EBADF;
    use clean_slate_native_abi::work_set::SYSCALL_NR_WORK_SET;

    fn stream(sys: &mut FakeKernel) -> ConsoleStream {
        let id = sys.resource_id();
        ConsoleStream::from_connection(
            Connection::connect(sys, ResourceClass::Graphics, id).expect("connect"),
        )
    }

    #[test]
    fn a_stream_writes_in_frame_sized_requests() {
        let mut sys = FakeKernel::new();
        let stream = stream(&mut sys);
        let text = [b'y'; CONSOLE_FRAME_PAYLOAD + 3];
        stream
            .write(&mut sys, &text, Deadline::NEVER)
            .expect("write");
        let first = sys.server_recv_frame().expect("first frame");
        let second = sys.server_recv_frame().expect("second frame");
        assert_eq!(
            ConsoleRequest::decode(&first),
            Ok(ConsoleRequest::Write(
                ConsoleBytes::new(&text[..CONSOLE_FRAME_PAYLOAD]).unwrap()
            ))
        );
        assert_eq!(
            ConsoleRequest::decode(&second),
            Ok(ConsoleRequest::Write(ConsoleBytes::new(b"yyy").unwrap()))
        );
        assert_eq!(sys.server_recv_frame(), None);
    }

    #[test]
    fn a_read_asks_then_takes_the_answer() {
        let mut sys = FakeKernel::new();
        let stream = stream(&mut sys);
        sys.server_post(&ConsoleEvent::Input(ConsoleBytes::new(b"hi\n").unwrap()).encode());
        let mut out = [0u8; 8];
        assert_eq!(stream.read(&mut sys, &mut out), Ok(Input::Bytes(3)));
        assert_eq!(&out[..3], b"hi\n");
        assert_eq!(
            ConsoleRequest::decode(&sys.server_recv_frame().unwrap()),
            Ok(ConsoleRequest::Read {
                max: 8,
                nonblock: false
            })
        );
        sys.server_post(&ConsoleEvent::NoInput.encode());
        assert_eq!(stream.try_read(&mut sys, &mut out), Ok(Input::Empty));
        assert_eq!(
            ConsoleRequest::decode(&sys.server_recv_frame().unwrap()),
            Ok(ConsoleRequest::Read {
                max: 8,
                nonblock: true
            })
        );
        sys.server_post(&ConsoleEvent::EndOfInput.encode());
        assert_eq!(stream.read(&mut sys, &mut out), Ok(Input::End));
        assert_eq!(
            stream.request_read(&mut sys, 0, false),
            Err(Error::Failed(STATUS_EINVAL))
        );
    }

    #[test]
    fn a_front_end_attaches_reads_output_and_feeds() {
        let mut sys = FakeKernel::new();
        let id = sys.resource_id();
        let front = ConsoleFrontEnd::from_connection(
            Connection::connect(&mut sys, ResourceClass::Graphics, id).expect("connect"),
        );
        front.request_output(&mut sys, 100).expect("request");
        assert_eq!(
            ConsoleRequest::decode(&sys.server_recv_frame().unwrap()),
            Ok(ConsoleRequest::ReadOutput {
                max: CONSOLE_FRAME_PAYLOAD as u8
            })
        );
        sys.server_post(&ConsoleEvent::Output(ConsoleBytes::new(b"~ # ").unwrap()).encode());
        let mut out = [0u8; 8];
        assert_eq!(
            front.receive_output(&mut sys, &mut out, Wait::FOREVER),
            Ok(4)
        );
        assert_eq!(&out[..4], b"~ # ");
        sys.server_post(&ConsoleEvent::NoInput.encode());
        assert_eq!(
            front.receive_output(&mut sys, &mut out, Wait::FOREVER),
            Err(Error::Failed(STATUS_EINVAL))
        );
        front
            .feed(&mut sys, b"ls\n", Deadline::NEVER)
            .expect("feed");
        front.feed_end(&mut sys, Deadline::NEVER).expect("end");
        assert_eq!(
            ConsoleRequest::decode(&sys.server_recv_frame().unwrap()),
            Ok(ConsoleRequest::Feed(ConsoleBytes::new(b"ls\n").unwrap()))
        );
        assert_eq!(
            ConsoleRequest::decode(&sys.server_recv_frame().unwrap()),
            Ok(ConsoleRequest::FeedEnd)
        );
        assert_eq!(
            front.request_output(&mut sys, 0),
            Err(Error::Failed(STATUS_EINVAL))
        );
    }

    #[test]
    fn a_service_that_ended_reads_as_gone() {
        let mut sys = FakeKernel::new();
        let stream = stream(&mut sys);
        sys.server_exit();
        let mut out = [0u8; 4];
        assert_eq!(stream.read(&mut sys, &mut out), Err(Error::Gone));
    }

    #[test]
    fn a_live_stream_connects_once_and_stays_open() {
        let mut sys = FakeKernel::new();
        let mut live = LiveConsoleStream::new();
        assert_eq!(live.stream(), None);
        assert_eq!(live.tend(&mut sys), Tended::Connected);
        assert_eq!(live.tend(&mut sys), Tended::Open);
        live.write_str(&mut sys, "hi\n", Deadline::NEVER);
        assert_eq!(
            ConsoleRequest::decode(&sys.server_recv_frame().unwrap()),
            Ok(ConsoleRequest::Write(ConsoleBytes::new(b"hi\n").unwrap()))
        );
        // A stray frame is not the service going.
        sys.server_post(&ConsoleEvent::NoInput.encode());
        assert_eq!(live.tend(&mut sys), Tended::Open);
    }

    #[test]
    fn a_live_stream_connects_again_after_the_service_restarts() {
        let mut sys = FakeKernel::new();
        let mut live = LiveConsoleStream::new();
        assert_eq!(live.tend(&mut sys), Tended::Connected);
        let old = live.stream().unwrap();
        sys.server_exit();
        // The new instance's port is not there yet; the dead connection is closed at once
        // (#569: it would count against the client's limit on the new instance's port).
        assert_eq!(live.tend(&mut sys), Tended::Down);
        assert_eq!(live.stream(), None);
        let closed = |sys: &FakeKernel| {
            sys.calls().iter().any(|(nr, args)| {
                *nr == SYSCALL_NR_SERVICE_PORT
                    && args[0] == PORT_OP_CLOSE
                    && args[2] == old.connection().raw()
            })
        };
        assert!(closed(&sys));
        // Too soon to try again: no connect is made.
        let calls = sys.calls().len();
        assert_eq!(live.tend(&mut sys), Tended::Down);
        assert!(sys.calls()[calls..]
            .iter()
            .all(|(nr, _)| *nr != SYSCALL_NR_SERVICE_PORT));
        // Later, the kernel has reissued the record on the new port: find it and connect.
        sys.answer_next(SYSCALL_NR_WORK_SET, 1 + LiveConsoleStream::RETRY_NS);
        sys.answer_next(SYSCALL_NR_SERVICE_PORT, 77);
        sys.answer_next(SYSCALL_NR_SERVICE_PORT, 0x99);
        assert_eq!(live.tend(&mut sys), Tended::Connected);
        assert_eq!(live.stream().unwrap().connection().raw(), 0x99);
    }

    /// #569: the service restarts while its port is at its whole quota and the other clients
    /// have not yet dropped their dead connections. The stream still reconnects, since it
    /// closes its own dead connection first and no other process has to exit.
    #[test]
    fn a_live_stream_reconnects_after_a_restart_at_full_quota() {
        let mut sys = FakeKernel::new();
        let mut live = LiveConsoleStream::new();
        assert_eq!(live.tend(&mut sys), Tended::Connected);
        let quota = sys.port_quota();
        for holder in 0..quota as u64 - 1 {
            sys.connect_other(crate::fake::OTHER_CLIENTS + holder);
        }
        sys.server_restart();
        // One tend sees the service gone, closes the dead connection and connects.
        assert_eq!(live.tend(&mut sys), Tended::Connected);
    }

    #[test]
    fn a_write_that_finds_the_service_gone_drops_the_stream() {
        let mut sys = FakeKernel::new();
        let mut live = LiveConsoleStream::new();
        assert_eq!(live.tend(&mut sys), Tended::Connected);
        sys.server_exit();
        live.write_str(&mut sys, "lost\n", Deadline::NEVER);
        assert_eq!(live.stream(), None);
        // Writing with no stream is a no-op.
        live.write_str(&mut sys, "lost\n", Deadline::NEVER);
    }

    #[test]
    fn long_text_is_split_into_messages() {
        let mut sys = FakeKernel::new();
        let text = [b'x'; CONSOLE_LINE_BYTES * 2 + 5];
        Console::new(9).write(&mut sys, &text);
        let lengths: Vec<usize> = sys.console().iter().map(Vec::len).collect();
        assert_eq!(lengths, [CONSOLE_LINE_BYTES, CONSOLE_LINE_BYTES, 5]);
        assert!(sys.calls().iter().all(|(_, args)| args[0] == 9));
    }

    #[test]
    fn a_refusal_keeps_its_status() {
        let mut sys = FakeKernel::new();
        sys.answer_next(SYSCALL_NR_IPC_SEND, STATUS_EBADF);
        assert_eq!(
            Console::new(1).send(&mut sys, b"hi"),
            Err(Error::Failed(STATUS_EBADF))
        );
        assert_eq!(
            Console::new(1).send(&mut sys, &[0; CONSOLE_LINE_BYTES + 1]),
            Err(Error::Failed(STATUS_EINVAL))
        );
        sys.answer_next(SYSCALL_NR_IPC_SEND, 0);
        assert_eq!(Console::new(1).send(&mut sys, b"hi"), Err(Error::Failed(0)));
        assert_eq!(Console::new(1).send(&mut sys, b"hi"), Ok(2));
    }
}
