//! `test-serial-input` (#218 S4): COM1 receive, the canonical line discipline and its echo,
//! driven by bytes the host sends to the guest's serial port.
//!
//! COM1 is a TCP socket ([`crate::serial_port`], QEMU connecting out to a loopback listener
//! xtask binds on port 0, as the QMP endpoint does). Piped stdin is not
//! usable: QEMU's Windows stdio backend drops every `\r` it reads from a pipe, and discards a
//! byte whenever the guest's receive FIFO is full instead of applying backpressure. The socket
//! backend only reads the socket while the FIFO has room.
//!
//! The kernel prints `[TTY ] ready`, then one `[TTY ] read len=N hex=…` record per console read.
//! [`script`] is the oracle: each step's bytes are sent once every record of the steps before
//! it has arrived, and at the end the bytes outside the records (the echo) and the records
//! themselves must equal the script's exactly.

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::process::{ExitStatus, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use crate::guest_reboot::GuestRebootDetector;
use crate::marker_spec::{note_searched, GuestFailureScan};
use crate::serial_port::{lost_to, note_recovered, SerialPort};
use crate::system_shell::qemu_state;
use crate::{
    announce_qemu_version, prepare_vm, xtask_artifact_root, ReapOnDrop, VmLaunchConfig, XtaskError,
    QEMU_DEBUG_EXIT_SUCCESS,
};

pub(crate) const FEATURES: &[&str] = &["serial-input-self-test"];
const READY: &[u8] = b"[TTY ] ready\n";
const RECORD_PREFIX: &[u8] = b"[TTY ] ";
const ENABLED_PREFIX: &str = "[TTY ] receive enabled irq=4 vector=0x";
const ENABLED_SUFFIX: &str = " stale=0\n";
const DONE: &str = "[TTY ] done";
/// Sent once the whole `done` line has arrived; the guest exits only after receiving it, so a
/// socket reset at QEMU exit cannot discard transcript bytes. BEL is dropped without echo.
const DONE_ACK: u8 = 0x07;
/// Boot to `ready` plus the script; the kernel build before it is not counted.
const TIMEOUT: Duration = Duration::from_secs(120);
const EXIT_WAIT: Duration = Duration::from_secs(10);
/// The guest's read buffer: longer lines arrive as several reads.
const GUEST_READ_BYTES: usize = 128;
const LINE_MAX_CONTENT: usize = 256;
const COMMITTED_CAPACITY: usize = 1024;
/// Bytes the guest reads per receive interrupt at most (`uart::DRAIN_BUDGET`).
const DRAIN_BUDGET: u32 = 16;

/// One expected `[TTY ]` record, newline excluded.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Record {
    Exact(String),
    /// `[TTY ] irq irqs=… spurious=… rearms=… max_drained=M wakes=W notified=N`: interrupt
    /// counts depend on timing, so only `W == N`, `1 <= W <= wake_bound` and
    /// `2 <= M <= DRAIN_BUDGET` are required. The bursts cannot all arrive one byte per
    /// interrupt, so `M >= 2` shows one interrupt drained several bytes.
    Irq {
        wake_bound: u32,
    },
}

#[derive(Clone, Debug)]
struct Step {
    name: &'static str,
    send: Vec<u8>,
    echo: Vec<u8>,
    records: Vec<Record>,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

/// The records the guest prints for one committed line, split into reads of at most
/// [`GUEST_READ_BYTES`].
fn reads(line: &[u8]) -> Vec<Record> {
    line.chunks(GUEST_READ_BYTES)
        .map(|chunk| {
            Record::Exact(format!(
                "[TTY ] read len={} hex={}",
                chunk.len(),
                hex(chunk)
            ))
        })
        .collect()
}

fn exact(text: &str) -> Record {
    Record::Exact(text.to_owned())
}

const ERASE: &[u8] = b"\x08 \x08";

/// Eight lines of 127 bytes plus newline fill the committed buffer exactly.
fn filling_lines() -> Vec<Vec<u8>> {
    (b'A'..=b'H').map(|letter| vec![letter; 127]).collect()
}

fn script() -> Vec<Step> {
    let mut steps = vec![
        Step {
            name: "plain line",
            send: b"hello\r".to_vec(),
            echo: b"hello\r\n".to_vec(),
            records: reads(b"hello\n"),
        },
        Step {
            name: "backspace and delete",
            send: b"\x08cat\x7f\x08ow\r".to_vec(),
            echo: [&b"cat"[..], ERASE, ERASE, b"ow\r\n"].concat(),
            records: reads(b"cow\n"),
        },
        Step {
            name: "ctrl-u and dropped control bytes",
            send: b"junk\x15o\x01\x1bk\r".to_vec(),
            echo: [&b"junk"[..], ERASE, ERASE, ERASE, ERASE, b"ok\r\n"].concat(),
            records: reads(b"ok\n"),
        },
    ];

    let mut overlong = vec![b'x'; 300];
    overlong.push(b'\r');
    let mut kept = vec![b'x'; LINE_MAX_CONTENT];
    let mut overlong_echo = kept.clone();
    overlong_echo.extend_from_slice(b"\r\n");
    kept.push(b'\n');
    steps.push(Step {
        name: "overlong line",
        send: overlong,
        echo: overlong_echo,
        records: reads(&kept),
    });

    let burst = ["one", "two", "three", "four", "five", "six"];
    steps.push(Step {
        name: "burst of lines",
        send: burst
            .iter()
            .flat_map(|w| [w.as_bytes(), b"\r"].concat())
            .collect(),
        echo: burst
            .iter()
            .flat_map(|w| [w.as_bytes(), b"\r\n"].concat())
            .collect(),
        records: burst
            .iter()
            .flat_map(|w| reads(&[w.as_bytes(), b"\n"].concat()))
            .collect(),
    });

    let mut hold_records = reads(b"hold\n");
    hold_records.push(exact("[TTY ] hold"));
    steps.push(Step {
        name: "hold the reader",
        send: b"hold\r".to_vec(),
        echo: b"hold\r\n".to_vec(),
        records: hold_records,
    });

    let mut fill_send = Vec::new();
    let mut fill_echo = Vec::new();
    let mut fill_records = vec![exact(&format!(
        "[TTY ] resume committed={COMMITTED_CAPACITY} deferred_line=1 refused=4"
    ))];
    for line in filling_lines() {
        fill_send.extend_from_slice(&line);
        fill_send.push(b'\r');
        fill_echo.extend_from_slice(&line);
        fill_echo.extend_from_slice(b"\r\n");
        fill_records.extend(reads(&[&line[..], b"\n"].concat()));
    }
    fill_send.extend_from_slice(b"ninth\rlost");
    fill_echo.extend_from_slice(b"ninth\r\n");
    fill_records.extend(reads(b"ninth\n"));
    steps.push(Step {
        name: "committed buffer full",
        send: fill_send,
        echo: fill_echo,
        records: fill_records,
    });

    steps.push(Step {
        name: "ctrl-d on a non-empty line",
        send: b"part\x04".to_vec(),
        echo: b"part".to_vec(),
        records: reads(b"part"),
    });

    let lines = 21;
    let eofs = 1;
    let bytes: usize = steps.iter().map(|step| step.send.len()).sum::<usize>() + 1;
    steps.push(Step {
        name: "ctrl-d on an empty line",
        send: b"\x04".to_vec(),
        echo: Vec::new(),
        records: vec![
            exact("[TTY ] eof"),
            Record::Exact(format!(
                "[TTY ] stats lines={lines} eofs={eofs} deferred=1 edit_overflow=44 refused=4 \
                 eof_dropped=0 control_dropped=2 bytes={bytes} line_errors=0 overruns=0 \
                 stale=0 woken=0"
            )),
            Record::Irq {
                wake_bound: lines + eofs,
            },
            exact(DONE),
        ],
    });
    steps
}

/// Splits serial output after `ready` into the echo (everything outside records) and the
/// complete `[TTY ]` records, newline excluded. Records are written with interrupts masked, so
/// echo can sit between records but never inside one; an unfinished record at the end is left
/// out of both.
fn split_records(stream: &[u8]) -> (Vec<u8>, Vec<String>) {
    let mut echo = Vec::new();
    let mut records = Vec::new();
    let mut rest = stream;
    while !rest.is_empty() {
        match find(rest, RECORD_PREFIX) {
            Some(start) => {
                echo.extend_from_slice(&rest[..start]);
                let Some(len) = rest[start..].iter().position(|byte| *byte == b'\n') else {
                    break;
                };
                records.push(String::from_utf8_lossy(&rest[start..start + len]).into_owned());
                rest = &rest[start + len + 1..];
            }
            None => {
                let keep = partial_prefix_len(rest);
                echo.extend_from_slice(&rest[..rest.len() - keep]);
                break;
            }
        }
    }
    (echo, records)
}

pub(crate) fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    note_searched(haystack.len());
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Length of the longest tail of `bytes` that could still grow into a record prefix.
fn partial_prefix_len(bytes: &[u8]) -> usize {
    (1..RECORD_PREFIX.len())
        .rev()
        .find(|len| bytes.ends_with(&RECORD_PREFIX[..*len]))
        .unwrap_or(0)
}

fn irq_field(line: &str, name: &str) -> Option<u32> {
    line.split_whitespace()
        .find_map(|token| token.strip_prefix(name)?.strip_prefix('='))
        .and_then(|value| value.parse().ok())
}

fn check_record(expected: &Record, got: &str) -> Result<(), String> {
    match expected {
        Record::Exact(text) if text == got => Ok(()),
        Record::Exact(text) => Err(format!("expected {text:?}, got {got:?}")),
        Record::Irq { wake_bound } => {
            let fields = [
                "irqs",
                "spurious",
                "rearms",
                "max_drained",
                "wakes",
                "notified",
            ];
            let values: Option<Vec<u32>> =
                fields.iter().map(|field| irq_field(got, field)).collect();
            match values.as_deref() {
                Some([_, _, _, max_drained, wakes, notified])
                    if got.starts_with("[TTY ] irq ")
                        && (2..=DRAIN_BUDGET).contains(max_drained)
                        && wakes == notified
                        && (1..=*wake_bound).contains(wakes) =>
                {
                    Ok(())
                }
                _ => Err(format!(
                    "expected an irq record with 2 <= max_drained <= {DRAIN_BUDGET} and \
                     1 <= wakes == notified <= {wake_bound}, got {got:?}"
                )),
            }
        }
    }
}

/// The records [`split_records`] finds in a stream that only grows, reading only what is new.
#[derive(Debug, Default)]
struct RecordScan {
    /// Where the unfinished record starts, or where the next one can start at the earliest.
    next: usize,
    /// In an unfinished record, how far its end was searched for.
    searched: Option<usize>,
    count: usize,
    /// Whether one of them was [`DONE`].
    done: bool,
}

impl RecordScan {
    fn read(&mut self, stream: &[u8]) {
        loop {
            let from = match self.searched {
                Some(from) => from,
                None => match find(&stream[self.next..], RECORD_PREFIX) {
                    Some(at) => {
                        self.next += at;
                        self.next + RECORD_PREFIX.len()
                    }
                    None => {
                        let split = stream.len().saturating_sub(RECORD_PREFIX.len() - 1);
                        self.next = self.next.max(split);
                        return;
                    }
                },
            };
            let Some(len) = find(&stream[from..], b"\n") else {
                self.searched = Some(stream.len());
                return;
            };
            self.count += 1;
            self.done |= &stream[self.next..from + len] == DONE.as_bytes();
            self.next = from + len + 1;
            self.searched = None;
        }
    }
}

/// Checks everything after `ready` against the script, byte for byte.
fn validate(after_ready: &[u8], steps: &[Step]) -> Result<(), String> {
    let (echo, records) = split_records(after_ready);
    let expected: Vec<&Record> = steps.iter().flat_map(|step| &step.records).collect();
    for (index, (want, got)) in expected.iter().zip(&records).enumerate() {
        check_record(want, got).map_err(|reason| format!("record {index}: {reason}"))?;
    }
    if records.len() != expected.len() {
        return Err(format!(
            "expected {} records, got {}",
            expected.len(),
            records.len()
        ));
    }
    let expected_echo: Vec<u8> = steps.iter().flat_map(|step| step.echo.clone()).collect();
    if echo != expected_echo {
        let at = echo
            .iter()
            .zip(&expected_echo)
            .position(|(got, want)| got != want)
            .unwrap_or(echo.len().min(expected_echo.len()));
        return Err(format!(
            "echo differs at byte {at} of {} (expected {}): got {:?}, expected {:?}",
            echo.len(),
            expected_echo.len(),
            String::from_utf8_lossy(&echo[at..echo.len().min(at + 40)]),
            String::from_utf8_lossy(&expected_echo[at..expected_echo.len().min(at + 40)])
        ));
    }
    Ok(())
}

fn validate_boot(before_ready: &[u8]) -> Result<(), String> {
    let text = String::from_utf8_lossy(before_ready);
    let line = text
        .split_inclusive('\n')
        .find(|line| line.starts_with(ENABLED_PREFIX))
        .ok_or_else(|| format!("missing {ENABLED_PREFIX:?}"))?;
    match line
        .strip_prefix(ENABLED_PREFIX)
        .and_then(|rest| rest.strip_suffix(ENABLED_SUFFIX))
    {
        Some(vector) if u8::from_str_radix(vector, 16).is_ok() => Ok(()),
        _ => Err(format!("unexpected enable line {line:?}")),
    }
}

pub(crate) enum SerialEvent {
    Bytes(Vec<u8>),
    Closed,
    Failed(std::io::Error),
}

/// A [`SerialEvent`] and when the reader had it, whenever a loop gets to it.
pub(crate) struct SerialRead {
    event: SerialEvent,
    received_at: Instant,
}

impl From<SerialEvent> for SerialRead {
    /// Stamps an event that was read just now.
    fn from(event: SerialEvent) -> Self {
        Self {
            event,
            received_at: Instant::now(),
        }
    }
}

/// Most serial bytes one [`receive_until`] takes before the loop checks them, so a guest that
/// never stops printing still gets its output checked.
pub(crate) const MAX_RECEIVE_BYTES: usize = 64 * 1024;

/// How [`receive_until`] ended.
#[derive(Debug)]
pub(crate) enum Received {
    /// The serial port is still open; the transcript holds whatever arrived.
    Open,
    /// The deadline has passed and no output read before it is left. Holds the first output
    /// read at or after the deadline, if any was taken; it is not in the transcript.
    Deadline(Option<Late>),
    Closed,
    Failed(std::io::Error),
    /// A reset ended the port; the output it lost is in the transcript. It counts only for a wait
    /// for QEMU's own exit: every other wait fails, whatever that output completes.
    Reset(std::io::Error),
    ReaderStopped,
}

/// Output read at or after the deadline of the wait that took it.
#[derive(Debug)]
pub(crate) struct Late {
    pub(crate) bytes: Vec<u8>,
    pub(crate) received_at: Instant,
}

/// Waits up to `wait`, but not past `deadline`, for serial output, then takes every chunk
/// already queued behind it, until it has taken `limit` bytes or more, into `transcript`.
///
/// This is the shared acceptance loop's deadline rule (`next_acceptance_event`, #720) for the
/// loops that drive COM1 over a socket (#733): output read before `deadline` is taken however
/// late the loop gets to it, output read at or after it is not, and past the deadline only what
/// is already queued is drained. The port closing or failing is reported whenever it is reached:
/// it ends the session either way.
///
/// The reader hands over whatever one socket read returned, often a byte or two. Taking one
/// chunk per pass and checking the transcript after each made a lane's reading slower as the
/// transcript grew, while the audit service's steady store writes kept the guest printing kernel
/// lines: by the later steps the lane read the guest's lines a minute after they were printed,
/// and a step timed out although the guest had answered it (#433, #349).
pub(crate) fn receive_until<R: Into<SerialRead>>(
    rx: &mpsc::Receiver<R>,
    deadline: Instant,
    wait: Duration,
    limit: usize,
    transcript: &mut Vec<u8>,
) -> Received {
    let now = Instant::now();
    let read = if now < deadline {
        match rx.recv_timeout(wait.min(deadline - now)) {
            Ok(read) => read,
            Err(mpsc::RecvTimeoutError::Timeout) => return Received::Open,
            Err(mpsc::RecvTimeoutError::Disconnected) => return Received::ReaderStopped,
        }
    } else {
        match rx.try_recv() {
            Ok(read) => read,
            Err(mpsc::TryRecvError::Empty) => return Received::Deadline(None),
            Err(mpsc::TryRecvError::Disconnected) => return Received::ReaderStopped,
        }
    };
    take_queued(read, rx, Some(deadline), limit, transcript)
}

/// Waits up to `wait` for serial output, then takes it and what is queued behind it, up to
/// [`MAX_RECEIVE_BYTES`], into `transcript`, whenever it was read.
pub(crate) fn receive_any(
    rx: &mpsc::Receiver<SerialRead>,
    wait: Duration,
    transcript: &mut Vec<u8>,
) -> Received {
    match rx.recv_timeout(wait) {
        Ok(read) => take_queued(read, rx, None, MAX_RECEIVE_BYTES, transcript),
        Err(mpsc::RecvTimeoutError::Timeout) => Received::Open,
        Err(mpsc::RecvTimeoutError::Disconnected) => Received::ReaderStopped,
    }
}

/// Takes `read` and the reads queued behind it, for [`receive_until`] and, without a deadline,
/// [`receive_any`].
fn take_queued<R: Into<SerialRead>>(
    mut read: R,
    rx: &mpsc::Receiver<R>,
    deadline: Option<Instant>,
    limit: usize,
    transcript: &mut Vec<u8>,
) -> Received {
    let start = transcript.len();
    loop {
        let SerialRead { event, received_at } = read.into();
        match event {
            SerialEvent::Bytes(bytes) if deadline.is_some_and(|at| received_at >= at) => {
                return Received::Deadline(Some(Late { bytes, received_at }))
            }
            SerialEvent::Bytes(bytes) => transcript.extend_from_slice(&bytes),
            SerialEvent::Closed => return Received::Closed,
            SerialEvent::Failed(error) => {
                let Some(lost) = lost_to(&error) else {
                    return Received::Failed(error);
                };
                transcript.extend_from_slice(lost);
                return Received::Reset(error);
            }
        }
        if transcript.len() - start >= limit {
            return Received::Open;
        }
        read = match rx.try_recv() {
            Ok(next) => next,
            Err(mpsc::TryRecvError::Empty) => return Received::Open,
            Err(mpsc::TryRecvError::Disconnected) => return Received::ReaderStopped,
        };
    }
}

pub(crate) fn spawn_serial_reader(
    mut stream: impl Read + Send + 'static,
    tx: mpsc::Sender<SerialRead>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let mut buffer = [0u8; 4096];
        loop {
            match stream.read(&mut buffer) {
                Ok(0) => {
                    let _ = tx.send(SerialEvent::Closed.into());
                    return;
                }
                Ok(read) => {
                    if tx
                        .send(SerialEvent::Bytes(buffer[..read].to_vec()).into())
                        .is_err()
                    {
                        return;
                    }
                }
                Err(error) => {
                    let _ = tx.send(SerialEvent::Failed(error).into());
                    return;
                }
            }
        }
    })
}

/// QEMU connects to the listener while it starts; it exits if the connection fails.
pub(crate) fn accept_serial(
    listener: &TcpListener,
    child: &mut ReapOnDrop,
    deadline: Instant,
) -> Result<SerialPort, XtaskError> {
    let port = listener.local_addr()?.port();
    listener.set_nonblocking(true)?;
    loop {
        match listener.accept() {
            Ok((stream, peer)) => {
                if !peer.ip().is_loopback() {
                    return Err(XtaskError::Validation(format!(
                        "serial input: peer {peer} is not loopback"
                    )));
                }
                stream.set_nonblocking(false)?;
                return Ok(SerialPort::new(stream, port));
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(error) => return Err(XtaskError::Io(error)),
        }
        if let Some(status) = child.try_wait()? {
            return Err(XtaskError::Validation(format!(
                "serial input: QEMU exited with {status} before connecting its serial port"
            )));
        }
        if Instant::now() >= deadline {
            return Err(XtaskError::Validation(
                "serial input: QEMU did not connect its serial port".to_owned(),
            ));
        }
        thread::sleep(Duration::from_millis(20));
    }
}

fn wait_for_exit(child: &mut ReapOnDrop) -> Result<ExitStatus, XtaskError> {
    let deadline = Instant::now() + EXIT_WAIT;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            return Err(XtaskError::Validation(format!(
                "serial input: QEMU still running {}s after {DONE}",
                EXIT_WAIT.as_secs()
            )));
        }
        thread::sleep(Duration::from_millis(20));
    }
}

pub(crate) fn tail(transcript: &[u8]) -> String {
    let start = transcript.len().saturating_sub(400);
    String::from_utf8_lossy(&transcript[start..]).into_owned()
}

fn save_transcript(transcript: &[u8]) -> Result<(), XtaskError> {
    let dir = xtask_artifact_root().join("serial-input");
    std::fs::create_dir_all(&dir)?;
    let path = dir.join("serial.log");
    std::fs::write(&path, transcript)?;
    println!("[TTY ] serial transcript: {}", path.display());
    Ok(())
}

/// Takes the output still queued once QEMU is gone, for the checks of the whole transcript.
fn drain_queued(
    rx: &mpsc::Receiver<SerialRead>,
    transcript: &mut Vec<u8>,
) -> Result<(), std::io::Error> {
    while let Ok(SerialRead { event, .. }) = rx.try_recv() {
        match event {
            SerialEvent::Bytes(bytes) => transcript.extend_from_slice(&bytes),
            SerialEvent::Closed => break,
            SerialEvent::Failed(error) => {
                let Some(lost) = lost_to(&error) else {
                    return Err(error);
                };
                note_recovered(&error);
                transcript.extend_from_slice(lost);
                break;
            }
        }
    }
    Ok(())
}

/// Echoes `late`, the first output read after a wait's deadline, and what is queued behind it,
/// and adds them to `transcript`. None of it was read in time, so the caller must have decided
/// the wait already; a caller that goes on must still check it for a failure. Returns how the
/// port was left and, for a timeout error, whether the guest printed anything.
pub(crate) fn after_deadline(
    rx: &mpsc::Receiver<SerialRead>,
    late: Option<Late>,
    transcript: &mut Vec<u8>,
) -> (Received, &'static str) {
    let from = transcript.len();
    transcript.extend(late.into_iter().flat_map(|late| late.bytes));
    let received = receive_any(rx, Duration::ZERO, transcript);
    if transcript.len() == from {
        return (received, "no output was read after the deadline");
    }
    print!("{}", String::from_utf8_lossy(&transcript[from..]));
    let _ = std::io::stdout().flush();
    (received, "the guest was still printing after the deadline")
}

/// Sends the script to `writer` as the guest's records allow, reading its output into
/// `transcript`, until the `done` record. Returns where the output after `ready` starts.
///
/// No step is sent once `deadline` has passed. The acknowledgement of a `done` read in time is:
/// it ends the exchange, and the guest needs it to exit.
///
/// Every check here reads only what is new, so past the deadline the loop catches up with a guest
/// that kept printing in a time that grows with the backlog, not with its square.
fn exchange(
    rx: &mpsc::Receiver<SerialRead>,
    writer: &mut impl Write,
    steps: &[Step],
    deadline: Instant,
    transcript: &mut Vec<u8>,
) -> Result<usize, XtaskError> {
    let mut reboot_detector = GuestRebootDetector::default();
    let mut failures = GuestFailureScan::default();
    let mut ready_end: Option<usize> = None;
    let mut records = RecordScan::default();
    let mut sent = 0usize;
    loop {
        let read_from = transcript.len();
        // One read per pass, checked before the next is taken.
        let received = receive_until(rx, deadline, Duration::from_millis(50), 1, transcript);
        print!("{}", String::from_utf8_lossy(&transcript[read_from..]));
        let _ = std::io::stdout().flush();
        match received {
            Received::Open => {}
            Received::Deadline(late) => {
                let pending = steps
                    .get(sent.saturating_sub(1))
                    .map_or("ready", |step| step.name);
                let (_, note) = after_deadline(rx, late, transcript);
                break Err(XtaskError::Validation(format!(
                    "serial input: timed out after {}s in step {pending:?}; {note}; tail {:?}",
                    TIMEOUT.as_secs(),
                    tail(transcript)
                )));
            }
            Received::Closed => {
                break Err(XtaskError::Validation(format!(
                    "serial input: QEMU closed the serial port early; tail {:?}",
                    tail(transcript)
                )))
            }
            Received::Failed(error) | Received::Reset(error) => {
                let failure = failures.next_in(transcript);
                let failure = failure.map_or(String::new(), |line| format!("{line:?} printed; "));
                break Err(XtaskError::Validation(format!(
                    "serial input: {failure}reading the serial port failed ({error}); tail {:?}",
                    tail(transcript)
                )));
            }
            Received::ReaderStopped => {
                break Err(XtaskError::Validation(
                    "serial input: serial reader stopped".to_owned(),
                ))
            }
        }
        if let Some(reboot) = reboot_detector.observe(transcript) {
            break Err(XtaskError::Validation(format!(
                "serial input: {reboot}; tail {:?}",
                tail(transcript)
            )));
        }
        if let Some(failure) = failures.next_in(transcript) {
            break Err(XtaskError::Validation(format!(
                "serial input: guest failed: {failure}; tail {:?}",
                tail(transcript)
            )));
        }
        if ready_end.is_none() {
            // Only this read, and the end of the one before, can hold it.
            let from = read_from.saturating_sub(READY.len() - 1);
            ready_end = find(&transcript[from..], READY).map(|at| from + at + READY.len());
        }
        let Some(start) = ready_end else {
            continue;
        };
        records.read(&transcript[start..]);
        while sent < steps.len() && Instant::now() < deadline {
            let owed: usize = steps[..sent].iter().map(|step| step.records.len()).sum();
            if records.count < owed {
                break;
            }
            writer.write_all(&steps[sent].send)?;
            writer.flush()?;
            sent += 1;
        }
        if records.done {
            if let Err(missing) = reboot_detector.require_kernel_banner() {
                break Err(XtaskError::Validation(format!(
                    "serial input: {missing}; tail {:?}",
                    tail(transcript)
                )));
            }
            writer.write_all(&[DONE_ACK])?;
            writer.flush()?;
            break Ok(start);
        }
    }
}

pub(crate) fn run() -> Result<(), XtaskError> {
    let steps = script();
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    let config = VmLaunchConfig {
        serial_tcp_port: Some(listener.local_addr()?.port()),
        ..VmLaunchConfig::default()
    };
    let mut vm = prepare_vm(false, false, FEATURES, config)?;
    announce_qemu_version(&vm.qemu);
    vm.qemu.stdin(Stdio::null());
    let deadline = Instant::now() + TIMEOUT;
    let mut child = ReapOnDrop(vm.qemu.spawn()?);
    let stream = accept_serial(&listener, &mut child, deadline)?;
    drop(listener);
    let mut writer = stream.writer()?;
    let (tx, rx) = mpsc::channel();
    let reader = spawn_serial_reader(stream, tx);

    let mut transcript = Vec::new();
    let result = exchange(&rx, &mut writer, &steps, deadline, &mut transcript);
    let start = match result {
        Ok(start) => start,
        Err(error) => {
            let _ = save_transcript(&transcript);
            println!("\n[TTY ] QEMU {}", qemu_state(&mut child)?);
            return Err(error);
        }
    };
    let status = wait_for_exit(&mut child)?;
    drop(writer);
    let _ = reader.join();
    let drained = drain_queued(&rx, &mut transcript);
    save_transcript(&transcript)?;
    drained?;
    if status.code() != Some(QEMU_DEBUG_EXIT_SUCCESS) {
        return Err(XtaskError::Validation(format!(
            "serial input: QEMU exited with {status}, expected debug-exit success"
        )));
    }
    validate_boot(&transcript[..start])
        .and_then(|()| validate(&transcript[start..], &steps))
        .map_err(|reason| XtaskError::Validation(format!("serial input: {reason}")))?;
    let records: usize = steps.iter().map(|step| step.records.len()).sum();
    println!(
        "\n[TTY ] PASS host validated {} sent bytes, their echo and {records} records",
        steps.iter().map(|step| step.send.len()).sum::<usize>()
    );
    Ok(())
}

/// Stand-ins for the serial reader and QEMU, for the tests of the loops that use them.
#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    pub(crate) fn read_at(text: &str, received_at: Instant) -> SerialRead {
        SerialRead {
            event: SerialEvent::Bytes(text.as_bytes().to_vec()),
            received_at,
        }
    }

    /// What a guest can print after a step or a wait has been decided that must still fail the
    /// lane, as reads, and the error it gives. (The text split across reads is found in any but
    /// the first of them only if all that is queued is taken.)
    pub(crate) const LATE_FAILURES: [(&[&str], &str); 4] = [
        (&["\n[X] FAIL boom\n"], "[X] FAIL boom"),
        (&["\nquiet\n", "[X] FA", "IL boom\n"], "[X] FAIL boom"),
        (
            &["\nquiet\n", "[INIT] ga", "ve up service=1\n"],
            "[INIT] gave up service=1",
        ),
        (
            &["\n[BOOT] UEFI memory", " map acquired\n"],
            "guest rebooted",
        ),
    ];

    /// A process that outlives the test unless it is dropped, which kills it.
    pub(crate) fn running_child() -> ReapOnDrop {
        let mut command = if cfg!(windows) {
            let mut command = std::process::Command::new("ping");
            command.args(["-n", "120", "127.0.0.1"]);
            command
        } else {
            let mut command = std::process::Command::new("sleep");
            command.arg("120");
            command
        };
        ReapOnDrop(command.stdout(Stdio::null()).spawn().expect("child"))
    }

    /// Prints a line every millisecond, each read just now, until the receiver is gone.
    pub(crate) fn keep_printing(tx: mpsc::Sender<SerialRead>) {
        thread::spawn(move || {
            while tx
                .send(SerialEvent::Bytes(b"tick\n".to_vec()).into())
                .is_ok()
            {
                thread::sleep(Duration::from_millis(1));
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{keep_printing, read_at};
    use super::*;
    use crate::guest_reboot::KERNEL_BOOT_BANNER;
    use crate::marker_spec::SEARCHED;
    use crate::serial_port::test_support::reset_port;

    const POLL: Duration = Duration::from_millis(50);

    /// #733: past the deadline, what was read before it is still taken, in passes of `limit`
    /// bytes, and what was read at it is handed back instead.
    #[test]
    fn output_read_before_the_deadline_is_taken_after_it() {
        let deadline = Instant::now();
        let early = deadline - Duration::from_secs(5);
        for limit in [1, 3, MAX_RECEIVE_BYTES] {
            let (tx, rx) = mpsc::channel();
            for text in ["ab", "c", "de"] {
                tx.send(read_at(text, early)).unwrap();
            }
            tx.send(read_at("late", deadline)).unwrap();
            let mut transcript = Vec::new();
            let late = loop {
                match receive_until(&rx, deadline, POLL, limit, &mut transcript) {
                    Received::Open => {}
                    Received::Deadline(late) => break late.expect("the late read"),
                    other => panic!("{other:?}"),
                }
            };
            assert_eq!(transcript, b"abcde", "limit {limit}");
            assert_eq!(
                (&late.bytes[..], late.received_at),
                (&b"late"[..], deadline)
            );
            let done = receive_until(&rx, deadline, POLL, limit, &mut transcript);
            assert!(matches!(done, Received::Deadline(None)), "{done:?}");
        }
    }

    /// The stamp decides before the deadline too, and the port closing is reported after it.
    #[test]
    fn a_read_at_the_deadline_is_not_taken_and_a_closed_port_is_always_reported() {
        let deadline = Instant::now() + Duration::from_secs(600);
        let (tx, rx) = mpsc::channel();
        let mut transcript = Vec::new();
        let idle = receive_until(&rx, deadline, Duration::ZERO, 1, &mut transcript);
        assert!(matches!(idle, Received::Open), "{idle:?}");
        tx.send(read_at("in", deadline - Duration::from_nanos(1)))
            .unwrap();
        tx.send(read_at("late", deadline)).unwrap();
        let late = receive_until(&rx, deadline, POLL, MAX_RECEIVE_BYTES, &mut transcript);
        assert!(matches!(late, Received::Deadline(Some(_))), "{late:?}");
        assert_eq!(transcript, b"in");

        tx.send(SerialEvent::Closed.into()).unwrap();
        let past = Instant::now();
        let closed = receive_until(&rx, past, POLL, 1, &mut transcript);
        assert!(matches!(closed, Received::Closed), "{closed:?}");
        drop(tx);
        let stopped = receive_until(&rx, past, POLL, 1, &mut transcript);
        assert!(matches!(stopped, Received::ReaderStopped), "{stopped:?}");
    }

    /// [`exchange`] on `reads`, with what it sent.
    fn exchange_on(
        reads: Vec<SerialRead>,
        deadline: Instant,
    ) -> (Result<usize, XtaskError>, Vec<u8>) {
        let (tx, rx) = mpsc::channel();
        for read in reads {
            tx.send(read).unwrap();
        }
        let mut sent = Vec::new();
        let result = exchange(&rx, &mut sent, &script(), deadline, &mut Vec::new());
        (result, sent)
    }

    const BOOTED: &str = "[BOOT] UEFI memory map acquired\n[TTY ] ready\n";

    /// A `done` read in time ends the exchange however late the loop gets to it. No step is
    /// sent then, only the acknowledgement the guest needs to exit.
    #[test]
    fn a_done_record_read_before_the_deadline_ends_the_exchange_after_it() {
        let deadline = Instant::now();
        let early = deadline - Duration::from_secs(5);
        let records = || vec![read_at(BOOTED, early), read_at("[TTY ] do", early)];
        let mut reads = records();
        reads.push(read_at("ne\n", early));
        let (result, sent) = exchange_on(reads, deadline);
        assert_eq!(result.unwrap(), BOOTED.len());
        assert_eq!(sent, [DONE_ACK]);

        let mut reads = records();
        reads.push(read_at("ne\n", deadline));
        let (result, sent) = exchange_on(reads, deadline);
        let error = result.unwrap_err().to_string();
        assert!(error.contains("timed out"), "{error}");
        assert!(
            error.contains("still printing after the deadline"),
            "{error}"
        );
        assert_eq!(sent, [0u8; 0]);
    }

    /// A QEMU that ended before the host acknowledged `done` is not one that ran to its end, though
    /// the whole output is recovered. After the acknowledgement it is, and the output counts.
    #[test]
    fn recovered_output_counts_after_the_exchange_only() {
        for more in ["", &"[BOOT] more\n".repeat(700)] {
            let lost = format!("{BOOTED}{DONE}\n{more}");
            for _ in 0..20 {
                let (tx, rx) = mpsc::channel();
                let reader = spawn_serial_reader(reset_port("", Some(&lost)), tx);
                let mut transcript = Vec::new();
                let deadline = Instant::now() + Duration::from_secs(600);
                let mut sent = Vec::new();
                let result = exchange(&rx, &mut sent, &script(), deadline, &mut transcript);
                let error = result.expect_err("QEMU is gone").to_string();
                assert!(error.contains("connection was reset"), "{error}");
                assert_eq!((sent, transcript), (Vec::new(), lost.clone().into_bytes()));
                reader.join().expect("reader");
            }
            let (tx, rx) = mpsc::channel();
            let reader = spawn_serial_reader(reset_port("", Some(&lost)), tx);
            reader.join().expect("reader");
            let mut transcript = Vec::new();
            drain_queued(&rx, &mut transcript).expect("recovered");
            assert_eq!(transcript, lost.as_bytes());
        }
    }

    /// `ready` and `done` count wherever a read splits them.
    #[test]
    fn ready_and_done_are_found_wherever_a_read_splits_them() {
        let now = Instant::now();
        let output = format!("{BOOTED}{DONE}\n");
        for split in 1..output.len() {
            let (first, second) = output.split_at(split);
            let reads = vec![
                read_at(first, now),
                read_at(second, now),
                SerialEvent::Closed.into(),
            ];
            let (result, _) = exchange_on(reads, now + Duration::from_secs(600));
            assert_eq!(result.expect("done"), BOOTED.len(), "split at {split}");
        }
    }

    /// Whether or not its line ends, a guest failure fails the exchange.
    #[test]
    fn a_guest_failure_fails_the_exchange_even_unterminated() {
        let now = Instant::now();
        let deadline = now + Duration::from_secs(600);
        let (result, _) = exchange_on(
            vec![
                read_at(BOOTED, now),
                read_at("[X] FAIL boom\n", now),
                // Ends the exchange if the failure did not.
                SerialEvent::Closed.into(),
            ],
            deadline,
        );
        let error = result.unwrap_err().to_string();
        assert!(error.contains("guest failed: [X] FAIL boom"), "{error}");
        let (result, _) = exchange_on(
            vec![
                read_at(BOOTED, now),
                read_at("[X] FAIL boom", now),
                SerialEvent::Closed.into(),
            ],
            deadline,
        );
        let error = result.unwrap_err().to_string();
        assert!(error.contains("closed the serial port early"), "{error}");
        assert!(error.contains("[X] FAIL boom"), "{error}");
    }

    /// #733: a guest that prints until the deadline leaves a backlog, and the time to catch up
    /// must grow with it and not with its square. Counted in bytes searched, not in time.
    #[test]
    fn catching_up_after_the_deadline_searches_each_read_a_few_times_at_most() {
        const READS: usize = 5_000;
        let deadline = Instant::now();
        let early = deadline - Duration::from_secs(5);
        for (printed, what) in [
            ("[A]\n", "lines before `ready`"),
            ("abcd", "one line before `ready`"),
            ("[TTY ] ready\n[BOOT] ok\n", "lines after `ready`"),
            ("[TTY ] ready\nok", "one line after `ready`"),
            ("[TTY ] ready\n[TTY ] x", "one record"),
        ] {
            let (first, rest) = printed.split_at(printed.find("ready\n").map_or(0, |at| at + 6));
            let (tx, rx) = mpsc::channel();
            tx.send(read_at(first, early)).unwrap();
            for _ in 0..READS {
                tx.send(read_at(rest, early)).unwrap();
            }
            let mut transcript = Vec::new();
            let searched = SEARCHED.get();
            let result = exchange(&rx, &mut Vec::new(), &script(), deadline, &mut transcript);
            let searched = SEARCHED.get() - searched;
            let error = result.unwrap_err().to_string();
            assert!(error.contains("timed out"), "{what}: {error}");
            assert_eq!(transcript.len(), first.len() + READS * rest.len());
            // A read goes through at most six searches (its line ends, two passes over the lines
            // that ended, a reboot, `ready` or a record's start, a record's end), each with the
            // end of the read before.
            let bound = 6 * (transcript.len() + READS * KERNEL_BOOT_BANNER.len());
            assert!(searched <= bound, "{what}: {searched} bytes, not {bound}");
            // And at least three (its line ends, a reboot, `ready` or a record): fewer means that
            // something else looked for one of them.
            let least = 3 * transcript.len();
            assert!(searched >= least, "{what}: {searched} bytes, not {least}");
        }
    }

    /// #733: records read as they arrive are those of the whole stream, however it is read.
    #[test]
    fn records_read_piece_by_piece_are_those_of_the_whole_stream() {
        for stream in [
            &b"ab[TTY ] one\ncd[TTY ] two\n\n[TT[TTY ] [TTY ] x\ne[TTY ] done\n[TTY ] x\n[TTY ] thr"[..],
            b"[TTY ] done \n[TTY ]done\n[TTY ] \n[TTY ] done",
            &transcript(&script()),
        ] {
            for size in (1..=40).chain([stream.len()]) {
                let mut scan = RecordScan::default();
                for end in (size..stream.len() + size).step_by(size) {
                    let read = &stream[..end.min(stream.len())];
                    scan.read(read);
                    let (_, records) = split_records(read);
                    assert_eq!(scan.count, records.len(), "reads of {size}, {end}");
                    assert_eq!(scan.done, records.iter().any(|record| record == DONE));
                }
            }
        }
    }

    /// A stream whose reads each end a while after they started, and when.
    struct SlowStream(mpsc::Sender<Instant>, usize);

    impl Read for SlowStream {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            if self.1 == 0 {
                return Ok(0);
            }
            self.1 -= 1;
            let started = Instant::now();
            while Instant::now() <= started {
                thread::yield_now();
            }
            buffer[0] = b'x';
            self.0.send(Instant::now()).expect("receiver");
            Ok(1)
        }
    }

    /// The deadline rule rests on the stamp: it is taken once the read has returned, so output
    /// that arrives after a deadline is never stamped before it.
    #[test]
    fn the_reader_stamps_a_read_once_it_has_returned() {
        let (arrived_tx, arrived) = mpsc::channel();
        let (tx, rx) = mpsc::channel();
        let reader = spawn_serial_reader(SlowStream(arrived_tx, 20), tx);
        reader.join().expect("reader");
        let reads: Vec<SerialRead> = rx.iter().collect();
        assert_eq!(reads.len(), 21);
        for (read, arrived_at) in reads.iter().zip(arrived.iter()) {
            assert!(matches!(read.event, SerialEvent::Bytes(_)));
            assert!(read.received_at >= arrived_at);
        }
    }

    #[test]
    fn a_guest_that_keeps_printing_still_times_out() {
        let (tx, rx) = mpsc::channel();
        keep_printing(tx);
        let deadline = Instant::now() + Duration::from_millis(200);
        let error = exchange(&rx, &mut Vec::new(), &script(), deadline, &mut Vec::new())
            .unwrap_err()
            .to_string();
        assert!(error.contains("timed out"), "{error}");
    }

    /// What a correct guest prints for `steps`, with each step's echo split around its
    /// records the way an interrupt can split it.
    fn transcript(steps: &[Step]) -> Vec<u8> {
        let mut out = Vec::new();
        for step in steps {
            let half = step.echo.len() / 2;
            out.extend_from_slice(&step.echo[..half]);
            for (index, record) in step.records.iter().enumerate() {
                let line = match record {
                    Record::Exact(text) => text.clone(),
                    Record::Irq { .. } => {
                        "[TTY ] irq irqs=40 spurious=3 rearms=1 max_drained=16 wakes=9 notified=9"
                            .to_owned()
                    }
                };
                out.extend_from_slice(line.as_bytes());
                out.push(b'\n');
                if index == 0 {
                    out.extend_from_slice(&step.echo[half..]);
                }
            }
            if step.records.is_empty() {
                out.extend_from_slice(&step.echo[half..]);
            }
        }
        out
    }

    #[test]
    fn a_correct_transcript_validates() {
        let steps = script();
        assert_eq!(validate(&transcript(&steps), &steps), Ok(()));
    }

    #[test]
    fn one_changed_echo_byte_fails() {
        let steps = script();
        let mut out = transcript(&steps);
        let at = find(&out, b"cat").expect("echo present") + 1;
        out[at] = b'u';
        assert!(validate(&out, &steps).unwrap_err().contains("echo differs"));
    }

    #[test]
    fn a_missing_or_extra_echo_byte_fails() {
        let steps = script();
        let mut out = transcript(&steps);
        let at = find(&out, b"hel").expect("echo present");
        out.remove(at);
        assert!(validate(&out, &steps).is_err());
        let mut out = transcript(&steps);
        out.insert(0, b'z');
        assert!(validate(&out, &steps).is_err());
    }

    #[test]
    fn a_changed_or_missing_record_fails() {
        let steps = script();
        let out = transcript(&steps);
        let changed =
            String::from_utf8(out.clone())
                .expect("ascii")
                .replacen("hex=6f6b0a", "hex=6f6b", 1);
        assert!(validate(changed.as_bytes(), &steps)
            .unwrap_err()
            .contains("record"));
        let missing = String::from_utf8(out)
            .expect("ascii")
            .replacen("[TTY ] hold\n", "", 1);
        assert!(validate(missing.as_bytes(), &steps).is_err());
    }

    #[test]
    fn the_irq_record_needs_matching_wakes_and_notifications() {
        let bound = Record::Irq { wake_bound: 22 };
        let line = "[TTY ] irq irqs=40 spurious=3 rearms=1 max_drained=16 wakes=9 notified=9";
        assert_eq!(check_record(&bound, line), Ok(()));
        assert!(check_record(&bound, &line.replace("notified=9", "notified=8")).is_err());
        assert!(check_record(&bound, &line.replace("=9", "=0")).is_err());
        assert!(check_record(&bound, &line.replace("=9", "=23")).is_err());
        assert!(check_record(&bound, "[TTY ] irq wakes=1").is_err());
        assert!(
            check_record(&bound, &line.replace("max_drained=16", "max_drained=1")).is_err(),
            "one byte per interrupt is not a drain"
        );
        assert!(check_record(&bound, &line.replace("max_drained=16", "max_drained=17")).is_err());
    }

    #[test]
    fn split_records_keeps_echo_between_records_and_holds_back_an_unfinished_one() {
        let (echo, records) = split_records(b"ab[TTY ] one\ncd[TTY ] two\ne[TTY ] thr");
        assert_eq!(echo, b"abcde");
        assert_eq!(records, ["[TTY ] one", "[TTY ] two"]);
        let (echo, records) = split_records(b"xy[TT");
        assert_eq!(echo, b"xy", "a possible prefix is held back");
        assert!(records.is_empty());
    }

    #[test]
    fn the_script_covers_every_rule_with_exact_bytes() {
        let steps = script();
        let sent: Vec<u8> = steps.iter().flat_map(|step| step.send.clone()).collect();
        for byte in [b'\r', 0x08, 0x7f, 0x15, 0x04, 0x01, 0x1b] {
            assert!(sent.contains(&byte), "script sends {byte:#04x}");
        }
        assert!(sent
            .windows(301)
            .any(|w| w[..300].iter().all(|b| *b == b'x') && w[300] == b'\r'));
        let burst = steps
            .iter()
            .find(|step| step.name == "burst of lines")
            .expect("burst");
        assert_eq!(burst.send.iter().filter(|byte| **byte == b'\r').count(), 6);
        let full = steps
            .iter()
            .find(|step| step.name == "committed buffer full")
            .expect("fill");
        assert_eq!(full.send.len(), COMMITTED_CAPACITY + b"ninth\rlost".len());
        let last = steps.last().expect("steps");
        assert_eq!(last.send, b"\x04");
    }

    #[test]
    fn the_stats_record_counts_every_sent_byte() {
        let steps = script();
        let total: usize = steps.iter().map(|step| step.send.len()).sum();
        let stats = steps
            .last()
            .and_then(|step| step.records.get(1))
            .expect("stats record");
        assert!(matches!(stats, Record::Exact(text) if text.contains(&format!(" bytes={total} "))));
    }

    #[test]
    fn validate_boot_requires_the_enable_line_with_no_stale_bytes() {
        assert_eq!(
            validate_boot(b"[BOOT] x\n[TTY ] receive enabled irq=4 vector=0x30 stale=0\n"),
            Ok(())
        );
        assert!(validate_boot(b"[TTY ] receive enabled irq=4 vector=0x30 stale=2\n").is_err());
        assert!(validate_boot(b"[BOOT] x\n").is_err());
    }
}
