//! COM1 over a loopback socket, with QEMU's own log of it for the output a reset loses.
//!
//! QEMU ends without closing its serial socket. Windows then resets the connection, whether or
//! not QEMU had read all that was typed, and drops what it had delivered but the reader had not
//! read yet: the guest's last lines, if the reader is a moment late. QEMU also writes what it
//! sends to the chardev's `logfile`, so [`SerialPort`] reads the rest from there.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use crate::workspace_root;

/// How long a QEMU that has reset the connection may take to close its log.
const LOG_CLOSE_WAIT: Duration = Duration::from_secs(5);

/// The log of the QEMU that connects to `port`, a port this process listens on: no other run has
/// the same name at the same time, and QEMU empties a file left there before it connects.
fn log_path(port: u16) -> PathBuf {
    let name = format!("com1.{}.{port}.log", std::process::id());
    workspace_root().join("target").join(name)
}

/// The `-chardev` that [`SerialPort`] is the other end of, as `com1`.
pub(crate) fn chardev(port: u16) -> String {
    format!(
        "socket,id=com1,host=127.0.0.1,port={port},logfile={},logappend=off",
        log_path(port).display()
    )
}

/// Whether `name` is that of a [`SerialPort`]'s log.
pub(crate) fn is_log(name: &str) -> bool {
    name.starts_with("com1.") && name.ends_with(".log")
}

/// The error a [`SerialPort`] ends with after a reset: what the reset lost, from QEMU's log. That
/// output and the end are one event of every reader, so no loop can act on the one before it has
/// the other. Only a wait for QEMU's own exit may go on with it ([`lost_to`]).
#[derive(Debug)]
struct Reset {
    lost: Vec<u8>,
    error: io::Error,
}

impl fmt::Display for Reset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (lost, error) = (self.lost.len(), &self.error);
        write!(
            f,
            "the serial connection was reset; {lost} lost bytes recovered from QEMU's log ({error})"
        )
    }
}

impl std::error::Error for Reset {}

/// What a reset lost, if `error` is one whose output was recovered.
pub(crate) fn lost_to(error: &io::Error) -> Option<&[u8]> {
    let reset = error.get_ref()?.downcast_ref::<Reset>()?;
    Some(&reset.lost)
}

/// Says that a wait for QEMU's exit goes on with what the reset `error` lost, if it lost any.
pub(crate) fn note_recovered(error: &io::Error) {
    if lost_to(error).is_some_and(|lost| !lost.is_empty()) {
        println!("\n[COM1] {error}");
    }
}

/// Reads the guest's output. A reset ends it with a [`Reset`], or if what was lost cannot be
/// recovered, with an error that says so.
pub(crate) struct SerialPort {
    stream: TcpStream,
    log: PathBuf,
    received: Vec<u8>,
}

impl SerialPort {
    /// `stream` is QEMU's connection to `port`.
    pub(crate) fn new(stream: TcpStream, port: u16) -> Self {
        Self {
            stream,
            log: log_path(port),
            received: Vec::new(),
        }
    }

    /// For typing on COM1.
    pub(crate) fn writer(&self) -> io::Result<TcpStream> {
        self.stream.try_clone()
    }
}

impl Read for SerialPort {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let reset = match self.stream.read(buffer) {
            Ok(read) => {
                self.received.extend_from_slice(&buffer[..read]);
                return Ok(read);
            }
            Err(error) => error,
        };
        if !matches!(
            reset.kind(),
            io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
        ) {
            return Err(reset);
        }
        let lost = read_closed_log(&self.log)
            .map_err(|error| format!("QEMU's log {}: {error}", self.log.display()))
            .and_then(|log| lost_output(&self.received, log))
            .map_err(|reason| {
                let message =
                    format!("the serial connection was reset and output was lost: {reason}");
                io::Error::new(reset.kind(), format!("{message} ({reset})"))
            })?;
        Err(io::Error::new(reset.kind(), Reset { lost, error: reset }))
    }
}

impl Drop for SerialPort {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.log);
    }
}

/// Reads the log once QEMU has closed it, which it does as it ends. Windows refuses to share the
/// file with [`open_unwritten`] until then. Elsewhere nothing does, but there QEMU has logged all
/// it sent by the time the connection ends with it.
fn read_closed_log(path: &Path) -> io::Result<Vec<u8>> {
    const SHARING_VIOLATION: i32 = 32;
    let until = Instant::now() + LOG_CLOSE_WAIT;
    loop {
        match open_unwritten(path) {
            Ok(mut file) => {
                let mut log = Vec::new();
                file.read_to_end(&mut log)?;
                return Ok(log);
            }
            Err(error)
                if cfg!(windows)
                    && error.raw_os_error() == Some(SHARING_VIOLATION)
                    && Instant::now() < until =>
            {
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => return Err(error),
        }
    }
}

/// Opens `path`; on Windows only if no one has it open for writing.
fn open_unwritten(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        const FILE_SHARE_READ: u32 = 1;
        std::os::windows::fs::OpenOptionsExt::share_mode(&mut options, FILE_SHARE_READ);
    }
    options.open(path)
}

/// What `log` holds beyond `received`, which must be exactly how it starts.
///
/// If the reader once left so much unread that the socket was full, a byte QEMU had to retry is in
/// the log once more than the guest printed it. That is found among the bytes received, but not in
/// what was lost: there it can only spoil the line it is in.
fn lost_output(received: &[u8], log: Vec<u8>) -> Result<Vec<u8>, String> {
    let mut printed = if cfg!(windows) {
        without_text_mode(&log)?
    } else {
        log
    };
    if !printed.starts_with(received) {
        let same = received.iter().zip(&printed).take_while(|(a, b)| a == b);
        return Err(format!(
            "QEMU's log does not start with the {} bytes received: it differs at byte {} of {}",
            received.len(),
            same.count(),
            printed.len()
        ));
    }
    Ok(printed.split_off(received.len()))
}

/// Undoes what QEMU's log goes through on Windows, where QEMU opens it in text mode: a `\r` is
/// put before every `\n`.
fn without_text_mode(log: &[u8]) -> Result<Vec<u8>, String> {
    let mut printed = Vec::with_capacity(log.len());
    for &byte in log {
        if byte == b'\n' && printed.pop() != Some(b'\r') {
            return Err("QEMU's log is not in text mode".to_owned());
        }
        printed.push(byte);
    }
    Ok(printed)
}

/// A QEMU that prints on COM1 and ends by resetting the connection, for the tests here and of the
/// loops that wait for its end.
#[cfg(test)]
pub(crate) mod test_support {
    use std::io::Write;
    use std::net::{Ipv4Addr, TcpListener};

    use super::*;

    /// A port whose listener lives until its log is deleted (fields drop in declaration order), so
    /// that no test beside it gets the same port number, and with it the same log.
    pub(crate) struct ResetPort {
        port: SerialPort,
        _listener: TcpListener,
    }

    impl std::ops::Deref for ResetPort {
        type Target = SerialPort;

        fn deref(&self) -> &SerialPort {
            &self.port
        }
    }

    impl std::ops::DerefMut for ResetPort {
        fn deref_mut(&mut self) -> &mut SerialPort {
            &mut self.port
        }
    }

    impl Read for ResetPort {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            self.port.read(buffer)
        }
    }

    /// The port after QEMU sent `sent` and logged `logged` and was gone before the host read any
    /// of it. What the host typed was never read, so closing the socket resets the connection on
    /// every host; only Windows then drops `sent`.
    pub(crate) fn reset_port(sent: &str, logged: Option<&str>) -> ResetPort {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        let address = listener.local_addr().expect("address");
        let mut qemu = TcpStream::connect(address).expect("connect");
        let port = SerialPort::new(listener.accept().expect("accept").0, address.port());
        if let Some(logged) = logged {
            fs::create_dir_all(port.log.parent().expect("folder")).expect("folder");
            fs::write(&port.log, in_log(logged)).expect("log");
        }
        port.writer()
            .expect("writer")
            .write_all(b"x")
            .expect("type");
        qemu.peek(&mut [0]).expect("typed");
        qemu.write_all(sent.as_bytes()).expect("print");
        drop(qemu);
        // On Linux the reset has arrived by now, and a look at it would take it.
        while cfg!(windows) && port.stream.peek(&mut [0]).is_ok() {
            thread::sleep(Duration::from_millis(1));
        }
        ResetPort {
            port,
            _listener: listener,
        }
    }

    /// `text` as QEMU logs it.
    pub(crate) fn in_log(text: &str) -> String {
        if cfg!(windows) {
            text.replace('\n', "\r\n")
        } else {
            text.to_owned()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{in_log, reset_port};
    use super::*;

    const PRINTED: &str = "one\r\ntwo\n\n[PWR ] off slp_typ=0/0\n";

    #[test]
    fn output_lost_to_a_reset_is_read_from_the_log() {
        let mut port = reset_port(PRINTED, Some(PRINTED));
        let log = port.log.clone();
        let mut read = Vec::new();
        let error = port.read_to_end(&mut read).expect_err("a reset");
        read.extend_from_slice(lost_to(&error).expect("recovered"));
        assert_eq!(read, PRINTED.as_bytes());
        drop(port);
        assert!(!log.exists());
    }

    #[test]
    fn a_reset_that_cannot_be_made_good_says_so() {
        // No log, one of another run, and one that ends too early.
        for (received, log) in [
            ("one\n", None),
            ("one\n", Some("two\n")),
            ("one\n", Some("o")),
        ] {
            let mut port = reset_port("", log);
            port.received = received.into();
            let error = port.read(&mut [0; 64]).unwrap_err();
            assert!(lost_to(&error).is_none());
            let error = error.to_string();
            assert!(error.contains("was reset and output was lost"), "{error}");
        }
    }

    #[test]
    fn what_was_received_must_be_how_the_log_starts() {
        for at in 0..=PRINTED.len() {
            let (received, rest) = PRINTED.split_at(at);
            let lost = lost_output(received.as_bytes(), in_log(PRINTED).into());
            assert_eq!(lost.as_deref(), Ok(rest.as_bytes()));
        }
        for received in ["One", "one\ntwo", &format!("{PRINTED}x")] {
            let lost = lost_output(received.as_bytes(), in_log(PRINTED).into());
            assert!(lost.unwrap_err().contains("does not start with"));
        }
        assert!(without_text_mode(b"one\r\ntwo\n").is_err());
    }

    /// QEMU still has its log open: what is in it is not yet all there is.
    #[cfg(windows)]
    #[test]
    fn the_log_is_read_only_once_it_is_closed() {
        let port = reset_port("", Some("one\n"));
        let writer = OpenOptions::new().append(true).open(&port.log);
        assert!(open_unwritten(&port.log).is_err());
        let mut writer = writer.expect("log");
        let qemu = thread::spawn(move || {
            thread::sleep(Duration::from_millis(100));
            io::Write::write_all(&mut writer, b"two\r\n").expect("log");
        });
        let log = read_closed_log(&port.log).expect("closed");
        qemu.join().expect("qemu");
        assert_eq!(log, b"one\r\ntwo\r\n");
    }

    /// Every run has its own log, and QEMU empties one that is there.
    #[test]
    fn two_runs_do_not_share_a_log() {
        assert_ne!(log_path(4001), log_path(4002));
        let name = log_path(4001).display().to_string();
        assert!(
            name.contains(&format!(".{}.", std::process::id())),
            "{name}"
        );
        let chardev = chardev(4001);
        assert!(chardev.contains(",port=4001,"), "{chardev}");
        assert!(
            chardev.ends_with(&format!(",logfile={name},logappend=off")),
            "{chardev}"
        );
        // One left by an earlier run is not taken for this one's.
        let mut port = reset_port("one\n", Some("[BOOT] old\n[PWR ] off\n"));
        port.received = b"one\n".into();
        let error = port.read(&mut [0; 64]);
        // Linux still hands over what was sent first.
        let error = match error {
            Ok(_) => port.read(&mut [0; 64]),
            error => error,
        };
        assert!(error.unwrap_err().to_string().contains("does not start"));
    }
}
