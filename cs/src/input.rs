//! `cs run --stdin` (#627): `cs`'s standard input, typed into the guest's serial console once the
//! app has started, then ended with Ctrl-D, so an app with the `ConsoleClient` grant reads it
//! through `ConsoleStream::read` as it would read a person's typing.
//!
//! The serial line is the only input path the default image has, and it has limits that `cs`
//! cannot see from the host. The kernel's line discipline
//! (`kernel/src/device/serial_console/line_discipline.rs`) takes printable ASCII and newlines
//! only, at most [`LINE_MAX`] bytes a line, and holds at most [`UNREAD_MAX`] committed bytes the
//! app has not read; past that it drops input without a sign on the line. So `cs` reads all of
//! its input before it builds anything and refuses input that the line could change or lose,
//! rather than lose it in the guest: input that fits whole is never dropped, however slowly the
//! app reads.
//!
//! The kernel echoes what is typed on COM1, which is also where `cs` reads the guest's console
//! lines and kernel records ([`crate::transcript`]). Input with `pid=` or `[FAIL]` in it would
//! echo as something `cs` reads as a console line or a guest failure, so it is refused too.
//!
//! Input the app leaves unread is read by the serial shell after the app exits, but only after
//! the shell has printed the app's exit status, where the run ends and QEMU is stopped.

/// Printable bytes the line discipline's edit line holds (`EDIT_CAPACITY`).
pub const LINE_MAX: usize = 256;
/// Committed bytes waiting for a reader the line discipline holds (`COMMITTED_CAPACITY`), each
/// line's newline included.
pub const UNREAD_MAX: usize = 1024;
/// Ctrl-D: on a non-empty line, commits it as it is; on an empty one, ends the input.
const CTRL_D: u8 = 0x04;
/// What `cs` types to end a line, as it does for the shell's lines.
const ENTER: u8 = b'\r';
/// Text whose echo `cs` would misread.
const MISREAD: [&str; 2] = ["pid=", "[FAIL]"];

/// The keys that type `input` into the serial console and end it: each line and Enter, a last
/// line with no newline and Ctrl-D (committed as it is), then Ctrl-D for the end of input. A
/// `\r\n` line end is taken as `\n`; any other `\r`, the input's last byte included, is refused.
/// An error says what in `input` the guest's serial line cannot carry.
pub fn keys(input: &[u8]) -> Result<Vec<u8>, String> {
    let mut keys = Vec::with_capacity(input.len() + 2);
    let mut unread = 0;
    let mut lines = input.split(|&byte| byte == b'\n').enumerate().peekable();
    while let Some((index, line)) = lines.next() {
        let number = index + 1;
        let last = lines.peek().is_none();
        if last && line.is_empty() {
            break;
        }
        // Only a line ended by `\n` can end in `\r\n`; a `\r` at the end of the input is refused
        // below like any other lone `\r` (#705).
        let line = match line.strip_suffix(b"\r") {
            Some(text) if !last => text,
            _ => line,
        };
        if let Some(byte) = line.iter().find(|byte| !(b' '..=b'~').contains(*byte)) {
            return Err(format!(
                "line {number} has the byte 0x{byte:02x}; the guest's serial line takes printable ASCII (0x20-0x7e) and newlines only"
            ));
        }
        if line.len() > LINE_MAX {
            return Err(format!(
                "line {number} is {} bytes; the guest's serial line takes at most {LINE_MAX} a line",
                line.len()
            ));
        }
        let text = String::from_utf8_lossy(line);
        if let Some(word) = MISREAD.iter().find(|word| text.contains(*word)) {
            return Err(format!(
                "line {number} has `{word}` in it; the guest echoes input on the serial line, where cs run would read it as one of the guest's own lines"
            ));
        }
        keys.extend_from_slice(line);
        if last {
            keys.push(CTRL_D);
            unread += line.len();
        } else {
            keys.push(ENTER);
            unread += line.len() + 1;
        }
    }
    if unread > UNREAD_MAX {
        return Err(format!(
            "{unread} bytes of input; the guest's serial line holds at most {UNREAD_MAX} bytes the app has not read (newlines included) and drops the rest without a sign, so cs run takes at most {UNREAD_MAX}"
        ));
    }
    keys.push(CTRL_D);
    Ok(keys)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_are_typed_with_enter_and_the_input_is_ended() {
        assert_eq!(keys(b"").unwrap(), [CTRL_D]);
        assert_eq!(keys(b"ab\ncd\n").unwrap(), b"ab\rcd\r\x04");
        assert_eq!(keys(b"ab\r\n\ncd").unwrap(), b"ab\r\rcd\x04\x04");
    }

    #[test]
    fn input_the_line_would_change_or_lose_is_refused() {
        assert!(keys(b"tab\there\n")
            .unwrap_err()
            .starts_with("line 1 has the byte 0x09"));
        assert!(keys("ok\ncaf\u{e9}\n".as_bytes())
            .unwrap_err()
            .starts_with("line 2 has the byte 0xc3"));
        assert!(keys(b"a\rb\n")
            .unwrap_err()
            .starts_with("line 1 has the byte 0x0d"));
        let long = [b'x'; LINE_MAX + 1];
        assert!(keys(&long).unwrap_err().starts_with("line 1 is 257 bytes"));
        assert!(keys(&[b'x'; LINE_MAX]).is_ok());
        // Four full lines and their newlines are 1028 bytes.
        let mut big = Vec::new();
        for _ in 0..4 {
            big.extend_from_slice(&[b'y'; LINE_MAX]);
            big.push(b'\n');
        }
        assert!(keys(&big).unwrap_err().starts_with("1028 bytes of input"));
        big.truncate(UNREAD_MAX);
        assert!(
            keys(&big).is_ok(),
            "1024 bytes, the last line without a newline"
        );
    }

    /// #705: only a `\r` right before a `\n` is a line end; any other `\r` is refused, at the end
    /// of the input too, and never dropped.
    #[test]
    fn a_carriage_return_is_a_line_end_only_before_a_newline() {
        let refused = |input: &[u8], line: usize| {
            let why = keys(input).unwrap_err();
            assert!(
                why.starts_with(&format!("line {line} has the byte 0x0d")),
                "{input:?}: {why}"
            );
        };
        refused(b"abc\x0d", 1);
        refused(b"\x0d", 1);
        refused(b"ab\ncd\x0d", 2);
        refused(b"abc\x0d\x0d\n", 1);
        refused(b"abc\x0d\x0d", 1);
        refused(b"a\x0db", 1);
        refused(b"\x0dabc\n", 1);
        assert_eq!(keys(b"abc\x0d\n").unwrap(), b"abc\x0d\x04");
        assert_eq!(keys(b"\x0d\n").unwrap(), b"\x0d\x04");
        assert_eq!(keys(b"a\x0d\nb\nc").unwrap(), b"a\x0db\x0dc\x04\x04");
        assert_eq!(keys(b"abc").unwrap(), b"abc\x04\x04");
        assert_eq!(keys(b"\n").unwrap(), b"\x0d\x04");
    }

    #[test]
    fn other_control_bytes_are_refused_wherever_they_are() {
        for byte in [0x00, 0x04, 0x1b, 0x7f] {
            for input in [
                vec![byte],
                vec![b'a', byte],
                vec![byte, b'\n'],
                vec![b'a', b'\n', b'b', byte],
            ] {
                let why = keys(&input).unwrap_err();
                assert!(
                    why.contains(&format!("has the byte 0x{byte:02x}")),
                    "{input:?}: {why}"
                );
            }
        }
    }

    #[test]
    fn input_whose_echo_cs_would_misread_is_refused() {
        assert!(keys(b"x pid=7: y\n")
            .unwrap_err()
            .starts_with("line 1 has `pid=` in it"));
        assert!(keys(b"ok\n[FAIL] no\n")
            .unwrap_err()
            .starts_with("line 2 has `[FAIL]` in it"));
    }

    /// The limits are the kernel's; this fails when the line discipline's change.
    #[test]
    fn the_limits_are_the_line_disciplines() {
        let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../kernel/src/device/serial_console/line_discipline.rs");
        let source = std::fs::read_to_string(&source).unwrap();
        assert!(
            source.contains(&format!("const EDIT_CAPACITY: usize = {LINE_MAX};")),
            "EDIT_CAPACITY changed"
        );
        assert!(
            source.contains(&format!(
                "pub(crate) const COMMITTED_CAPACITY: usize = {UNREAD_MAX};"
            )),
            "COMMITTED_CAPACITY changed"
        );
        assert!(
            source.contains("b' '..=b'~' =>"),
            "the printable range changed"
        );
    }
}
