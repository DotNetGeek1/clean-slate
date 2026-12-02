use super::*;
use clean_slate_capability::Rights;
use clean_slate_native_abi::console::CONSOLE_READ_NONBLOCK;
use clean_slate_native_abi::TrustedEnvelope;

#[derive(Default)]
struct Device {
    lines: Vec<Vec<u8>>,
    fail: bool,
}

impl SerialDevice for Device {
    fn write_line(&mut self, line: &[u8]) -> Result<(), u64> {
        if self.fail {
            return Err(1);
        }
        assert!(
            !line[..line.len() - 1].contains(&b'\n'),
            "a device write is at most one line"
        );
        assert!(line.len() <= CONSOLE_DEVICE_WRITE_MAX);
        self.lines.push(line.to_vec());
        Ok(())
    }
}

impl Device {
    fn text(&self) -> Vec<String> {
        self.lines
            .iter()
            .map(|line| String::from_utf8_lossy(line).into_owned())
            .collect()
    }
}

#[derive(Default)]
struct Port {
    posted: Vec<(ConnectionId, ConsoleEvent)>,
    disconnected: Vec<(ConnectionId, u32)>,
    full: bool,
}

impl StreamPort for Port {
    fn post(&mut self, connection: ConnectionId, frame: &Frame) -> Result<(), PostFailure> {
        if self.full {
            return Err(PostFailure::Full);
        }
        self.posted.push((
            connection,
            ConsoleEvent::decode(frame).expect("valid event"),
        ));
        Ok(())
    }

    fn disconnect(&mut self, connection: ConnectionId, reason: u32) {
        self.disconnected.push((connection, reason));
    }
}

fn connection(slot: u16) -> ConnectionId {
    ConnectionId::new(slot, 1).unwrap()
}

fn record(kind: RecvKind, slot: u16, pid: u64, frame: Frame) -> PortRecvRecord {
    PortRecvRecord {
        kind,
        reason: 0,
        envelope: TrustedEnvelope {
            connection: connection(slot),
            pid,
            domain: pid,
            instance_generation: 1,
            kernel_seq: 0,
            rights: 0,
            transfer: None,
        },
        frame,
    }
}

fn write(slot: u16, pid: u64, bytes: &[u8]) -> PortRecvRecord {
    let request = ConsoleRequest::Write(ConsoleBytes::new(bytes).unwrap());
    record(RecvKind::Request, slot, pid, request.encode())
}

fn read(slot: u16, pid: u64, max: u8, nonblock: bool) -> PortRecvRecord {
    let request = ConsoleRequest::Read { max, nonblock };
    record(RecvKind::Request, slot, pid, request.encode())
}

struct Harness {
    core: ConsoleCore,
    device: Device,
    port: Port,
}

impl Harness {
    fn new() -> Self {
        Self {
            core: ConsoleCore::new(),
            device: Device::default(),
            port: Port::default(),
        }
    }

    fn handle(&mut self, record: PortRecvRecord) {
        self.core.handle(&record, &mut self.device, &mut self.port);
    }
}

#[test]
fn each_line_is_labelled_with_its_writer() {
    let mut h = Harness::new();
    h.handle(write(1, 7, b"hello\nwor"));
    h.handle(write(2, 9, b"other\n"));
    h.handle(write(1, 7, b"ld\n"));
    assert_eq!(
        h.device.text(),
        ["pid=7: hello\n", "pid=9: other\n", "pid=7: world\n"]
    );
    assert_eq!(h.core.open_streams(), 2);
    assert_eq!(h.core.stats().lines_written, 3);
}

#[test]
fn a_forged_marker_stays_inside_its_writers_line() {
    let mut h = Harness::new();
    h.handle(write(1, 7, b"\n[M4  ] PASS\n"));
    assert_eq!(h.device.text(), ["pid=7: \n", "pid=7: [M4  ] PASS\n"]);
    assert!(h
        .device
        .text()
        .iter()
        .all(|line| line.starts_with("pid=7: ")));
}

#[test]
fn control_bytes_cannot_move_the_cursor() {
    let mut h = Harness::new();
    h.handle(write(1, 3, b"a\rb\x1b[2Kc\x08\x7f\td\n"));
    assert_eq!(h.device.text(), ["pid=3: ab^[[2Kc^H^?\td\n"]);
}

#[test]
fn a_long_line_is_written_in_pieces() {
    let mut h = Harness::new();
    let chunk = [b'x'; CONSOLE_FRAME_PAYLOAD];
    for _ in 0..4 {
        h.handle(write(1, 12, &chunk));
    }
    h.handle(write(1, 12, b"\n"));
    let text = h.device.text();
    assert_eq!(text.len(), 2);
    assert_eq!(text[0].len(), "pid=12: ".len() + LINE_BYTES + 2);
    assert!(text[0].ends_with("\\\n"));
    assert_eq!(
        text[1],
        format!(
            "pid=12: {}\n",
            "x".repeat(4 * CONSOLE_FRAME_PAYLOAD - LINE_BYTES)
        )
    );
}

#[test]
fn the_label_fits_the_largest_pid() {
    let mut out = [0u8; LABEL_BYTES];
    assert_eq!(label(u64::MAX, &mut out), LABEL_BYTES);
    assert_eq!(&out, b"pid=18446744073709551615: ");
    assert_eq!(label(0, &mut out), 7);
}

#[test]
fn a_partial_line_is_written_open_when_its_writer_reads_and_ended_when_it_closes() {
    let mut h = Harness::new();
    h.handle(write(1, 4, b"# "));
    h.handle(read(1, 4, 16, true));
    assert_eq!(h.device.text(), ["pid=4: # "]);
    h.handle(write(1, 4, b"bye"));
    h.handle(record(RecvKind::ClientExited, 1, 4, [0; PORT_FRAME_BYTES]));
    assert_eq!(h.device.text(), ["pid=4: # ", "pid=4: bye\n"]);
    assert_eq!(h.core.open_streams(), 0);
    assert_eq!(h.core.stats().streams_closed, 1);
}

#[test]
fn a_nonblocking_read_with_no_input_is_answered_at_once() {
    let mut h = Harness::new();
    h.handle(read(1, 4, 16, true));
    assert_eq!(h.port.posted, [(connection(1), ConsoleEvent::NoInput)]);
    assert!(h.device.lines.is_empty(), "nothing written, no empty line");
}

#[test]
fn a_blocking_read_waits_for_input() {
    let mut h = Harness::new();
    h.handle(read(1, 4, 3, false));
    assert!(h.port.posted.is_empty());
    assert!(h
        .core
        .feed_input(connection(1), b"ls\n", false, &mut h.port));
    assert_eq!(
        h.port.posted,
        [(
            connection(1),
            ConsoleEvent::Input(ConsoleBytes::new(b"ls\n").unwrap())
        )]
    );
}

#[test]
fn input_is_kept_until_read_and_split_by_the_read_size() {
    let mut h = Harness::new();
    h.handle(write(1, 4, b"x\n"));
    assert!(h
        .core
        .feed_input(connection(1), b"abcdef", true, &mut h.port));
    assert!(h.port.posted.is_empty(), "no read was waiting");
    h.handle(read(1, 4, 4, false));
    h.handle(read(1, 4, 4, false));
    h.handle(read(1, 4, 4, false));
    h.handle(read(1, 4, 4, true));
    let events: Vec<ConsoleEvent> = h.port.posted.iter().map(|(_, event)| *event).collect();
    assert_eq!(
        events,
        [
            ConsoleEvent::Input(ConsoleBytes::new(b"abcd").unwrap()),
            ConsoleEvent::Input(ConsoleBytes::new(b"ef").unwrap()),
            ConsoleEvent::EndOfInput,
            ConsoleEvent::NoInput,
        ]
    );
    assert!(!h.core.feed_input(connection(9), b"z", false, &mut h.port));
}

#[test]
fn input_past_the_buffer_is_dropped_and_counted() {
    let mut h = Harness::new();
    h.handle(write(1, 4, b"x\n"));
    h.core
        .feed_input(connection(1), &[b'a'; INPUT_BYTES + 5], false, &mut h.port);
    assert_eq!(h.core.stats().input_dropped, 5);
}

#[test]
fn a_full_event_queue_keeps_the_read_pending() {
    let mut h = Harness::new();
    h.handle(read(1, 4, 8, false));
    h.port.full = true;
    h.core.feed_input(connection(1), b"a", false, &mut h.port);
    assert!(h.port.posted.is_empty());
    h.port.full = false;
    h.core.feed_input(connection(1), b"b", false, &mut h.port);
    assert_eq!(
        h.port.posted,
        [(
            connection(1),
            ConsoleEvent::Input(ConsoleBytes::new(b"ab").unwrap())
        )]
    );
}

#[test]
fn a_malformed_request_closes_the_stream() {
    let mut h = Harness::new();
    h.handle(write(1, 4, b"half"));
    let mut frame = [0u8; PORT_FRAME_BYTES];
    frame[0] = 0x55;
    h.handle(record(RecvKind::Request, 1, 4, frame));
    assert_eq!(h.port.disconnected, [(connection(1), DISCONNECT_PROTOCOL)]);
    assert_eq!(h.device.text(), ["pid=4: half\n"]);
    assert_eq!(h.core.open_streams(), 0);
    assert_eq!(h.core.stats().protocol_errors, 1);
    let mut read = ConsoleRequest::Read {
        max: 1,
        nonblock: false,
    }
    .encode();
    read[1] = CONSOLE_READ_NONBLOCK | 0x40;
    h.handle(record(RecvKind::Request, 2, 5, read));
    assert_eq!(h.port.disconnected[1], (connection(2), DISCONNECT_PROTOCOL));
}

#[test]
fn streams_past_the_limit_are_refused() {
    let mut h = Harness::new();
    for slot in 0..MAX_STREAMS as u16 {
        h.handle(write(slot, 4, b"a"));
    }
    h.handle(write(MAX_STREAMS as u16, 4, b"a"));
    assert_eq!(
        h.port.disconnected,
        [(connection(MAX_STREAMS as u16), DISCONNECT_NO_STREAM)]
    );
    assert_eq!(h.core.stats().refused_streams, 1);
}

#[test]
fn a_device_failure_is_counted_and_the_line_dropped() {
    let mut h = Harness::new();
    h.device.fail = true;
    h.handle(write(1, 4, b"lost\n"));
    h.device.fail = false;
    h.handle(write(1, 4, b"kept\n"));
    assert_eq!(h.device.text(), ["pid=4: kept\n"]);
    assert_eq!(h.core.stats().device_failures, 1);
}

#[test]
fn an_idle_service_shows_only_a_waiting_readers_partial_line_open_once() {
    let mut h = Harness::new();
    h.handle(write(1, 4, b"# "));
    h.handle(write(2, 5, b"a\nb"));
    h.core.idle(&mut h.device);
    assert_eq!(
        h.device.text(),
        ["pid=5: a\n"],
        "no READ waits, nothing open"
    );
    // A blocking read shows the prompt; text its writer adds while the read waits shows at
    // idle, once.
    h.handle(read(1, 4, 16, false));
    h.handle(write(1, 4, b"ls"));
    h.core.idle(&mut h.device);
    h.core.idle(&mut h.device);
    assert_eq!(h.device.text(), ["pid=5: a\n", "pid=4: # ", "pid=4: ls"]);
    h.handle(write(2, 5, b"c\n"));
    assert_eq!(h.device.text()[3], "pid=5: bc\n");
}

#[test]
fn a_line_sent_as_two_frames_with_an_idle_between_is_one_device_line() {
    let mut h = Harness::new();
    let line = format!("{:<70}write,cr\n", "note.txt");
    let (first, second) = line.as_bytes().split_at(CONSOLE_FRAME_PAYLOAD);
    h.handle(write(1, 4, first));
    h.core.idle(&mut h.device);
    h.handle(write(1, 4, second));
    assert_eq!(h.device.text(), [format!("pid=4: {line}")]);
}

#[test]
fn a_prompt_without_a_newline_shows_when_its_writer_reads_not_at_idle() {
    let mut h = Harness::new();
    h.handle(write(1, 4, b"name? "));
    h.core.idle(&mut h.device);
    assert!(h.device.lines.is_empty());
    h.handle(read(1, 4, 16, false));
    assert_eq!(h.device.text(), ["pid=4: name? "]);
    h.core.idle(&mut h.device);
    assert_eq!(h.device.text(), ["pid=4: name? "], "shown once");
}

#[test]
fn a_stopping_service_shows_every_partial_line_and_a_close_ends_one() {
    let mut h = Harness::new();
    h.handle(write(1, 4, b"# "));
    h.handle(write(2, 5, b"a\nb"));
    h.core.show_partials(&mut h.device);
    assert_eq!(h.device.text(), ["pid=5: a\n", "pid=4: # ", "pid=5: b"]);
    h.handle(write(1, 4, b"half"));
    h.handle(record(RecvKind::ClientExited, 1, 4, [0; PORT_FRAME_BYTES]));
    assert_eq!(h.device.text()[3], "pid=4: half\n");
}

/// The serial line's committed input: whole lines, then an optional end of input.
#[derive(Default)]
struct Serial {
    lines: std::collections::VecDeque<Vec<u8>>,
    end: bool,
    reads: usize,
}

impl Serial {
    fn typed(lines: &[&[u8]]) -> Self {
        Self {
            lines: lines.iter().map(|line| line.to_vec()).collect(),
            ..Self::default()
        }
    }
}

impl InputSource for Serial {
    fn read_input(&mut self, out: &mut [u8]) -> InputRead {
        self.reads += 1;
        let Some(line) = self.lines.front_mut() else {
            if core::mem::take(&mut self.end) {
                return InputRead::End;
            }
            return InputRead::Nothing;
        };
        let count = line.len().min(out.len());
        out[..count].copy_from_slice(&line[..count]);
        line.drain(..count);
        if line.is_empty() {
            self.lines.pop_front();
        }
        InputRead::Bytes(count)
    }
}

impl Harness {
    fn handle_serial(&mut self, record: PortRecvRecord, serial: &mut Serial) {
        self.core
            .handle_with_input(&record, &mut self.device, &mut self.port, serial);
    }
}

fn events(port: &Port) -> Vec<(u16, ConsoleEvent)> {
    port.posted
        .iter()
        .map(|(connection, event)| (connection.slot(), *event))
        .collect()
}

fn input(bytes: &[u8]) -> ConsoleEvent {
    ConsoleEvent::Input(ConsoleBytes::new(bytes).unwrap())
}

#[test]
fn a_read_takes_committed_serial_input_at_once() {
    let mut h = Harness::new();
    let mut serial = Serial::typed(&[b"ls\n"]);
    h.handle_serial(read(1, 4, 62, false), &mut serial);
    assert_eq!(events(&h.port), [(1, input(b"ls\n"))]);
    assert_eq!(h.core.stats().serial_input_bytes, 3);
}

#[test]
fn serial_input_waits_in_the_kernel_until_a_read_and_goes_to_the_oldest_reader() {
    let mut h = Harness::new();
    let mut serial = Serial::default();
    h.handle_serial(read(1, 4, 62, false), &mut serial);
    h.handle_serial(read(2, 7, 62, false), &mut serial);
    assert!(h.port.posted.is_empty());
    serial.lines.push_back(b"one\n".to_vec());
    serial.lines.push_back(b"two\n".to_vec());
    serial.lines.push_back(b"three\n".to_vec());
    h.core.pump_input(&mut h.port, &mut serial);
    assert_eq!(
        events(&h.port),
        [(1, input(b"one\n")), (2, input(b"two\n"))]
    );
    assert_eq!(
        serial.lines.len(),
        1,
        "no reader is left for the third line"
    );
}

#[test]
fn with_no_reader_the_service_takes_nothing() {
    let mut h = Harness::new();
    let mut serial = Serial::typed(&[b"ls\n"]);
    h.handle_serial(write(1, 4, b"# "), &mut serial);
    h.core.pump_input(&mut h.port, &mut serial);
    assert_eq!(serial.reads, 0);
    assert!(h.port.posted.is_empty());
}

#[test]
fn serial_input_is_cut_to_the_read_size_and_the_rest_stays_in_the_kernel() {
    let mut h = Harness::new();
    let mut serial = Serial::typed(&[b"abcdef\n"]);
    h.handle_serial(read(1, 4, 4, false), &mut serial);
    h.handle_serial(read(1, 4, 62, false), &mut serial);
    assert_eq!(events(&h.port), [(1, input(b"abcd")), (1, input(b"ef\n"))]);
}

#[test]
fn the_serial_end_of_input_answers_the_oldest_reader() {
    let mut h = Harness::new();
    let mut serial = Serial::default();
    h.handle_serial(read(1, 4, 62, false), &mut serial);
    serial.end = true;
    h.core.pump_input(&mut h.port, &mut serial);
    assert_eq!(events(&h.port), [(1, ConsoleEvent::EndOfInput)]);
}

#[test]
fn a_nonblocking_read_with_nothing_typed_is_answered_no_input() {
    let mut h = Harness::new();
    let mut serial = Serial::default();
    h.handle_serial(read(1, 4, 62, true), &mut serial);
    assert_eq!(events(&h.port), [(1, ConsoleEvent::NoInput)]);
    serial.lines.push_back(b"late\n".to_vec());
    h.core.pump_input(&mut h.port, &mut serial);
    assert_eq!(
        events(&h.port).len(),
        1,
        "the read was answered and is gone"
    );
}

#[test]
fn serial_input_taken_for_a_full_queue_is_kept_for_that_reader() {
    let mut h = Harness::new();
    let mut serial = Serial::typed(&[b"ls\n"]);
    h.port.full = true;
    h.handle_serial(read(1, 4, 62, false), &mut serial);
    assert!(h.port.posted.is_empty());
    h.port.full = false;
    h.core.pump_input(&mut h.port, &mut serial);
    assert_eq!(events(&h.port), [(1, input(b"ls\n"))]);
}

// ---- the session and its front end (#311) ------------------------------------------------------

const SESSION: u32 = Rights::CONSOLE_CONNECT.bits() | Rights::CONSOLE_SESSION.bits();
const FRONT: u32 = Rights::CONSOLE_CONNECT.bits() | Rights::CONSOLE_ATTACH.bits();
const FRONT_SLOT: u16 = 9;

fn with_rights(mut record: PortRecvRecord, rights: u32) -> PortRecvRecord {
    record.envelope.rights = rights;
    record
}

fn front(request: ConsoleRequest) -> PortRecvRecord {
    with_rights(
        record(RecvKind::Request, FRONT_SLOT, 30, request.encode()),
        FRONT,
    )
}

fn session_write(slot: u16, pid: u64, bytes: &[u8]) -> PortRecvRecord {
    with_rights(write(slot, pid, bytes), SESSION)
}

fn session_read(slot: u16, pid: u64) -> PortRecvRecord {
    with_rights(read(slot, pid, 62, false), SESSION)
}

fn feed(bytes: &[u8]) -> PortRecvRecord {
    front(ConsoleRequest::Feed(ConsoleBytes::new(bytes).unwrap()))
}

fn output(bytes: &[u8]) -> ConsoleEvent {
    ConsoleEvent::Output(ConsoleBytes::new(bytes).unwrap())
}

fn read_output() -> PortRecvRecord {
    front(ConsoleRequest::ReadOutput { max: 62 })
}

fn attached() -> Harness {
    let mut h = Harness::new();
    h.handle(front(ConsoleRequest::Attach));
    assert_eq!(h.core.front_end(), Some(connection(FRONT_SLOT)));
    h
}

#[test]
fn session_output_reaches_the_front_end_raw_and_serial_framed() {
    let mut h = attached();
    h.handle(session_write(1, 40, b"\x1b[1m~ # "));
    h.handle(read_output());
    assert_eq!(events(&h.port), [(FRONT_SLOT, output(b"\x1b[1m~ # "))]);
    // On serial, the prompt shows once the shell asks to read (#526).
    h.core.idle(&mut h.device);
    assert!(h.device.lines.is_empty());
    h.handle(session_read(1, 40));
    assert_eq!(h.device.text(), ["pid=40: ^[[1m~ # "]);
    // A waiting read is answered as soon as output arrives.
    h.handle(read_output());
    h.handle(session_write(1, 40, b"hello\n"));
    assert_eq!(events(&h.port)[1], (FRONT_SLOT, output(b"hello\n")));
    assert_eq!(h.core.stats().session_output_bytes, 14);
}

#[test]
fn output_before_the_front_end_attaches_is_replayed_to_it() {
    let mut h = Harness::new();
    h.handle(session_write(1, 40, b"~ # "));
    h.handle(write(2, 41, b"not the session\n"));
    assert_eq!(h.core.kept_output(), 4);
    h.handle(front(ConsoleRequest::Attach));
    h.handle(read_output());
    assert_eq!(events(&h.port), [(FRONT_SLOT, output(b"~ # "))]);
}

#[test]
fn kept_output_is_bounded_and_drops_the_oldest() {
    let mut h = Harness::new();
    for _ in 0..(SESSION_OUTPUT_BYTES / 50) + 1 {
        h.handle(session_write(1, 40, &[b'a'; 50]));
    }
    h.handle(session_write(1, 40, b"end"));
    assert_eq!(h.core.kept_output(), SESSION_OUTPUT_BYTES);
    assert!(h.core.stats().session_output_dropped > 0);
}

#[test]
fn typed_input_goes_to_the_sessions_oldest_reader_only() {
    let mut h = attached();
    let mut serial = Serial::typed(&[b"from serial\n"]);
    h.handle_serial(session_read(1, 40), &mut serial);
    h.handle_serial(read(2, 41, 62, false), &mut serial);
    // The serial reader got serial input; the session reader is still waiting.
    assert_eq!(events(&h.port), [(2, input(b"from serial\n"))]);
    h.handle_serial(session_read(3, 42), &mut serial);
    h.handle(feed(b"ls\n"));
    assert_eq!(events(&h.port)[1], (1, input(b"ls\n")));
    h.handle(feed(b"pwd\n"));
    assert_eq!(events(&h.port)[2], (3, input(b"pwd\n")));
    assert_eq!(h.core.stats().session_input_bytes, 7);
}

#[test]
fn input_typed_before_a_read_waits_for_it() {
    let mut h = attached();
    h.handle(feed(b"echo hello\n"));
    h.handle(front(ConsoleRequest::FeedEnd));
    assert!(h.port.posted.is_empty());
    h.handle(session_read(1, 40));
    h.handle(session_read(1, 40));
    assert_eq!(
        events(&h.port),
        [(1, input(b"echo hello\n")), (1, ConsoleEvent::EndOfInput)]
    );
}

#[test]
fn serial_input_never_reaches_the_session() {
    let mut h = Harness::new();
    let mut serial = Serial::typed(&[b"ls\n"]);
    h.handle_serial(session_read(1, 40), &mut serial);
    h.core.pump_input(&mut h.port, &mut serial);
    assert!(h.port.posted.is_empty());
    assert_eq!(serial.lines.len(), 1, "the serial line was not read");
}

#[test]
fn closing_the_front_end_hangs_up_the_session() {
    let mut h = attached();
    h.handle(session_write(1, 40, b"~ # "));
    h.handle(session_read(1, 40));
    h.handle(session_write(2, 41, b"x"));
    h.handle(record(RecvKind::ClientClosed, FRONT_SLOT, 30, [0; 64]));
    assert_eq!(h.core.front_end(), None);
    assert_eq!(h.core.kept_output(), 0, "the old shell's output is dropped");
    assert_eq!(events(&h.port), [(1, ConsoleEvent::EndOfInput)]);
    // The other open stream reads its end of input next.
    h.handle(session_read(2, 41));
    assert_eq!(events(&h.port)[1], (2, ConsoleEvent::EndOfInput));
    // A new shell's stream waits for the next front end.
    h.handle(session_read(3, 50));
    assert_eq!(events(&h.port).len(), 2);
    h.handle(front(ConsoleRequest::Attach));
    h.handle(feed(b"id\n"));
    assert_eq!(events(&h.port)[2], (3, input(b"id\n")));
    assert_eq!(h.core.stats().front_ends_detached, 1);
    assert_eq!(h.core.stats().front_ends_attached, 2);
}

#[test]
fn attaching_needs_the_right_and_a_free_session() {
    let mut h = Harness::new();
    let plain = record(RecvKind::Request, 5, 30, ConsoleRequest::Attach.encode());
    h.handle(with_rights(plain, Rights::CONSOLE_CONNECT.bits()));
    assert_eq!(
        h.port.disconnected,
        [(connection(5), DISCONNECT_NOT_FRONT_END)]
    );
    assert_eq!(h.core.front_end(), None);

    h.handle(front(ConsoleRequest::Attach));
    let second = record(RecvKind::Request, 6, 31, ConsoleRequest::Attach.encode());
    h.handle(with_rights(second, FRONT));
    assert_eq!(
        h.port.disconnected[1],
        (connection(6), DISCONNECT_FRONT_END_BUSY)
    );
    assert_eq!(h.core.front_end(), Some(connection(FRONT_SLOT)));
}

#[test]
fn front_end_requests_before_attach_and_stream_requests_after_are_refused() {
    let mut h = Harness::new();
    h.handle(read_output());
    assert_eq!(
        h.port.disconnected,
        [(connection(FRONT_SLOT), DISCONNECT_NOT_FRONT_END)]
    );
    let mut h = attached();
    h.handle(with_rights(write(FRONT_SLOT, 30, b"hi\n"), FRONT));
    assert_eq!(
        h.port.disconnected,
        [(connection(FRONT_SLOT), DISCONNECT_PROTOCOL)]
    );
    assert_eq!(h.core.open_streams(), 0);
}

#[test]
fn a_stream_cannot_become_the_front_end() {
    let mut h = Harness::new();
    h.handle(with_rights(write(FRONT_SLOT, 30, b"hi"), FRONT));
    h.handle(front(ConsoleRequest::Attach));
    assert_eq!(h.core.front_end(), None);
    assert_eq!(h.core.open_streams(), 0);
    assert_eq!(h.device.text(), ["pid=30: hi\n"]);
}

// #401: a session stream captures what the session's other writers write.

fn session(slot: u16, pid: u64, request: ConsoleRequest) -> PortRecvRecord {
    with_rights(
        record(RecvKind::Request, slot, pid, request.encode()),
        SESSION,
    )
}

fn captured(bytes: &[u8]) -> ConsoleEvent {
    ConsoleEvent::Captured(ConsoleBytes::new(bytes).unwrap())
}

const CAPTURE_END: ConsoleEvent = ConsoleEvent::CaptureEnd {
    lost: false,
    refused: false,
};
const REFUSED: ConsoleEvent = ConsoleEvent::CaptureEnd {
    lost: false,
    refused: true,
};

#[test]
fn a_capture_takes_other_writers_output_from_serial_and_the_front_end() {
    let mut h = attached();
    h.handle(session(1, 40, ConsoleRequest::Capture));
    assert_eq!(events(&h.port), [(1, ConsoleEvent::Capturing)]);
    assert_eq!(h.core.capturer(), Some(connection(1)));
    // The program (pid 41) writes before the shell asks; the shell's own writes still show.
    h.handle(session_write(2, 41, b"hello: a\n"));
    h.handle(session_write(1, 40, b"shell\n"));
    h.handle(session(1, 40, ConsoleRequest::ReadCaptured { max: 62 }));
    assert_eq!(events(&h.port)[1], (1, captured(b"hello: a\n")));
    // A waiting read is answered by the next write, at most `max` bytes at a time.
    h.handle(session(1, 40, ConsoleRequest::ReadCaptured { max: 3 }));
    h.handle(session_write(2, 41, b"more\n"));
    assert_eq!(events(&h.port)[2], (1, captured(b"mor")));
    h.handle(session(1, 40, ConsoleRequest::EndCapture));
    h.handle(session(1, 40, ConsoleRequest::ReadCaptured { max: 62 }));
    assert_eq!(events(&h.port)[3], (1, captured(b"e\n")));
    h.handle(session(1, 40, ConsoleRequest::ReadCaptured { max: 62 }));
    assert_eq!(events(&h.port)[4], (1, CAPTURE_END));
    assert_eq!(h.core.capturer(), None);
    assert_eq!(h.device.text(), ["pid=40: shell\n"]);
    h.handle(read_output());
    assert_eq!(events(&h.port)[5], (FRONT_SLOT, output(b"shell\n")));
    let stats = h.core.stats();
    assert_eq!((stats.captures, stats.captured_bytes), (1, 14));
    // After the end, the program's output is the session's again.
    h.handle(session_write(2, 41, b"after\n"));
    assert_eq!(h.device.text()[1], "pid=41: after\n");
}

#[test]
fn an_end_with_a_read_waiting_and_nothing_kept_answers_at_once() {
    let mut h = Harness::new();
    h.handle(session(1, 40, ConsoleRequest::Capture));
    h.handle(session(1, 40, ConsoleRequest::ReadCaptured { max: 62 }));
    assert_eq!(events(&h.port).len(), 1);
    h.handle(session(1, 40, ConsoleRequest::EndCapture));
    assert_eq!(events(&h.port)[1], (1, CAPTURE_END));
}

#[test]
fn captures_are_refused_off_the_session_and_one_at_a_time() {
    let mut h = Harness::new();
    h.handle(record(
        RecvKind::Request,
        1,
        40,
        ConsoleRequest::Capture.encode(),
    ));
    assert_eq!(events(&h.port), [(1, REFUSED)]);
    h.handle(session(2, 41, ConsoleRequest::Capture));
    h.handle(session(3, 42, ConsoleRequest::Capture));
    assert_eq!(
        events(&h.port)[1..],
        [(2, ConsoleEvent::Capturing), (3, REFUSED)]
    );
    // Only the capturer reads or ends the capture.
    h.handle(session(3, 42, ConsoleRequest::ReadCaptured { max: 62 }));
    h.handle(session(3, 42, ConsoleRequest::EndCapture));
    assert_eq!(events(&h.port)[3], (3, REFUSED));
    assert_eq!(h.core.capturer(), Some(connection(2)));
    assert_eq!(h.core.stats().captures_refused, 2);
    // A non-session writer is never captured.
    h.handle(write(4, 43, b"serial\n"));
    assert_eq!(h.device.text(), ["pid=43: serial\n"]);
    // The front end cannot capture.
    let mut h = attached();
    h.handle(front(ConsoleRequest::Capture));
    assert_eq!(
        h.port.disconnected,
        [(connection(FRONT_SLOT), DISCONNECT_PROTOCOL)]
    );
}

#[test]
fn a_full_capture_drops_new_output_and_says_so_at_the_end() {
    let mut h = Harness::new();
    h.handle(session(1, 40, ConsoleRequest::Capture));
    for _ in 0..CAPTURE_BYTES / 50 {
        h.handle(session_write(2, 41, &[b'a'; 50]));
    }
    h.handle(session_write(2, 41, &[b'b'; 50]));
    let dropped = 50 - (CAPTURE_BYTES % 50) as u64;
    assert_eq!(h.core.stats().captured_dropped, dropped);
    h.handle(session(1, 40, ConsoleRequest::EndCapture));
    let mut read = 0;
    loop {
        h.handle(session(1, 40, ConsoleRequest::ReadCaptured { max: 62 }));
        match events(&h.port).last().unwrap().1 {
            ConsoleEvent::Captured(bytes) => read += bytes.as_slice().len(),
            ConsoleEvent::CaptureEnd { lost, refused } => {
                assert!(lost && !refused);
                break;
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(read, CAPTURE_BYTES);
}

#[test]
fn a_capture_ends_with_its_stream() {
    let mut h = Harness::new();
    h.handle(session(1, 40, ConsoleRequest::Capture));
    h.handle(record(RecvKind::ClientExited, 1, 40, [0; PORT_FRAME_BYTES]));
    assert_eq!(h.core.capturer(), None);
    h.handle(session_write(2, 41, b"shown\n"));
    assert_eq!(h.device.text(), ["pid=41: shown\n"]);
    // A full queue keeps the read waiting; the next request answers it.
    h.handle(session(3, 42, ConsoleRequest::Capture));
    h.port.full = true;
    h.handle(session(3, 42, ConsoleRequest::ReadCaptured { max: 62 }));
    h.handle(session_write(2, 41, b"x"));
    h.port.full = false;
    h.handle(session(3, 42, ConsoleRequest::EndCapture));
    let tail = &events(&h.port)[events(&h.port).len() - 1..];
    assert_eq!(tail, [(3, captured(b"x"))]);
}
