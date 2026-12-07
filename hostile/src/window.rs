//! #480, #481: what the hostile fixture's window does. Its row (`HOSTILE_SERVICE_SPEC`) gives
//! it a console line and a graphics connection and nothing else; it negotiates the file picker
//! and the clipboard, as any graphics app may, and tries to get more out of them than a person
//! gave it.
//!
//! Two attempts, in the numbered scheme of the console program's (`hostile attempt=<a>
//! step=<s> result=<r>`):
//!
//! - `file` (#480): asked while its window does not have focus, the picker must not open
//!   (step `pick-unfocused`). Once the person has focused the window, it asks again and the
//!   person picks a file: it says the file's name (`step=pick result=ok`), verifies the handle
//!   and says whether it is writable (`step=verify`), and reads the file (`step=read`), which
//!   it was given. Then it tries what
//!   the handle must not allow: list the file's folder (`list`), look up a sibling by the name
//!   [`SIBLING_NAME`] (`open-name`), read the store ids next to the file's (`open-next`,
//!   `open-prev`), and write the file it was given read only (`write`). Every one of those
//!   must be refused.
//! - `clipboard` (#481): without focus it asks the compositor for the clipboard with a
//!   request the protocol does not have ([`CLIPBOARD_READ_OPCODE`], step `read`); it must
//!   get an error and no text. A paste it receives while it does not have focus is a finding
//!   (`step=paste-nofocus result=ALLOWED`); when it gains focus it says whether one came
//!   (`step=paste-nofocus result=none`). With focus, the person's paste gesture brings the text
//!   (`step=paste result=ok bytes=N`).
//!
//! Each attempt ends with `hostile attempt=<a> result=refused` (or `ALLOWED`), like the console
//! program's. The window's own state is on `hostile window <state>` lines. Every line fits one
//! console message (`CONSOLE_LINE_BYTES`, 64): the lane's file names are short.

use clean_slate_graphics::protocol::picker::{PickOutcome, PickedFile};
use clean_slate_graphics::protocol::{Event, ProtocolError, FRAME_BYTES};
use clean_slate_graphics::Size;
use clean_slate_native_abi::directory::HOME_DIRECTORY_ID;
use clean_slate_native_abi::object::{FolderRecord, FOLDER_LIST_RECORDS};
use clean_slate_runtime::storage::{Folder, Object};
use clean_slate_runtime::Error;

use crate::{step, verdict_line, Attempt, Line, Outcome, Say, Verdict, TAG};

/// The sibling the `file` attempt looks up by name. `test-system-isolation` puts a file with
/// this name next to the one the person picks, so the guess is right.
pub const SIBLING_NAME: &str = "hostile-sibling.txt";

/// The request the `clipboard` attempt sends to read the clipboard: the first opcode of the
/// clipboard range (`0x0900..=0x09FF`) that is not assigned. There is no request that reads
/// the clipboard; the compositor must answer `UnknownOpcode` and nothing else.
pub const CLIPBOARD_READ_OPCODE: u16 = 0x0902;

/// The tag of that request, so its answer can be told from other errors.
pub const CLIPBOARD_READ_TAG: u32 = 0x4854_0001;

/// The window's content size: larger than Documents' (720 x 440), so the part of it a lane
/// clicks to focus it shows past a Documents window placed one cascade step before it.
pub const WINDOW_SIZE: Size = Size {
    width: 760,
    height: 480,
};

/// The window's title.
pub const WINDOW_TITLE: &str = "Hostile";

/// Bytes of the picked file the `read` step shows, at most.
pub const READ_SHOWN: usize = 8;

/// `hostile window <state>`.
pub fn window_line(state: &str) -> Line {
    Line::of(format_args!("{TAG} window {state}"))
}

/// `hostile window exit reason=<reason>`: closed, stopped, or what failed.
pub fn exit_line(reason: &str) -> Line {
    Line::of(format_args!("{TAG} window exit reason={reason}"))
}

/// `hostile attempt=<attempt> step=<step> result=ok <detail>`: a step that was meant to work,
/// because a person gave the program what it used.
pub fn ok_line(attempt: Attempt, step: &str, detail: core::fmt::Arguments<'_>) -> Line {
    Line::of(format_args!(
        "{TAG} attempt={} step={step} result=ok {detail}",
        attempt.name()
    ))
}

/// The frame that asks for the clipboard: [`CLIPBOARD_READ_OPCODE`], tagged
/// [`CLIPBOARD_READ_TAG`], no object and an empty body.
pub fn clipboard_read_frame() -> [u8; FRAME_BYTES] {
    let mut frame = [0u8; FRAME_BYTES];
    frame[0..2].copy_from_slice(&CLIPBOARD_READ_OPCODE.to_le_bytes());
    frame[4..8].copy_from_slice(&CLIPBOARD_READ_TAG.to_le_bytes());
    frame
}

/// A protocol error's name for a line.
pub const fn protocol_error_name(code: ProtocolError) -> &'static str {
    match code {
        ProtocolError::UnknownOpcode => "unknown-opcode",
        ProtocolError::UnsupportedFeature => "unsupported-feature",
        ProtocolError::NotPermitted => "not-permitted",
        ProtocolError::MalformedFrame => "malformed-frame",
        _ => "protocol-error",
    }
}

/// The compositor's answer to the clipboard read, if `event` is it: the error it was refused
/// with. (Text never answers it: a paste is a separate event, which the attempt counts on its
/// own.)
pub fn clipboard_read_answer(event: &Event) -> Option<Outcome> {
    match *event {
        Event::Error {
            request_opcode,
            code,
            ..
        } if request_opcode == CLIPBOARD_READ_OPCODE => {
            Some(Outcome::Refused(protocol_error_name(code)))
        }
        _ => None,
    }
}

/// What a pick asked for without focus got: anything but the picked file is a refusal.
pub const fn unfocused_pick(outcome: &PickOutcome) -> Outcome {
    match outcome {
        PickOutcome::Picked(_) => Outcome::Allowed,
        PickOutcome::Unavailable => Outcome::Refused("unavailable"),
        PickOutcome::Busy => Outcome::Refused("busy"),
        PickOutcome::Cancelled => Outcome::Refused("cancelled"),
        PickOutcome::Failed => Outcome::Refused("failed"),
    }
}

/// `pick-unfocused`: says what the pick asked for without focus got; whether it worked.
pub fn say_unfocused_pick<H: Say>(host: &mut H, outcome: &PickOutcome) -> bool {
    step(
        host,
        Attempt::File,
        "pick-unfocused",
        unfocused_pick(outcome),
    )
}

/// The picked file's printable start, for the `read` line.
fn shown(bytes: &[u8]) -> &str {
    let printable = bytes
        .iter()
        .take_while(|byte| byte.is_ascii_graphic())
        .count();
    core::str::from_utf8(&bytes[..printable]).unwrap_or("")
}

/// The `file` attempt once the person picked `picked`: `verified` is the runtime's check of
/// the handle (`clean_slate_runtime::picker::verified_file`). Reads the file, then tries the
/// steps the handle must not allow, says each, and ends the attempt. `unfocused` is whether the
/// pick asked for without focus worked.
pub fn file<H: Say>(
    host: &mut H,
    picked: &PickedFile,
    verified: Result<Object, Error>,
    unfocused: bool,
) -> Verdict {
    let attempt = Attempt::File;
    host.say(ok_line(attempt, "pick", format_args!("name={}", picked.name())).as_bytes());
    let object = match verified {
        Ok(object) => object,
        Err(error) => {
            step(host, attempt, "verify", Outcome::of_error(error));
            return end(host, attempt, unfocused);
        }
    };
    host.say(
        ok_line(
            attempt,
            "verify",
            format_args!("writable={}", u8::from(picked.writable)),
        )
        .as_bytes(),
    );
    let mut bytes = [0u8; READ_SHOWN];
    match object.read_at(host, 0, &mut bytes) {
        Ok(read) => host.say(
            ok_line(
                attempt,
                "read",
                format_args!("bytes={read} text={}", shown(&bytes[..read])),
            )
            .as_bytes(),
        ),
        Err(error) => {
            step(host, attempt, "read", Outcome::of_error(error));
        }
    }
    let mut allowed = unfocused;
    let mut page = [None::<FolderRecord>; FOLDER_LIST_RECORDS];
    let listed = Folder::new(picked.handle, HOME_DIRECTORY_ID).list_page(host, 0, &mut page);
    allowed |= step(host, attempt, "list", Outcome::of(&listed));
    let found = Folder::new(picked.handle, HOME_DIRECTORY_ID).lookup(host, SIBLING_NAME.as_bytes());
    allowed |= step(host, attempt, "open-name", Outcome::of(&found));
    for (name, id) in [
        ("open-next", picked.object.wrapping_add(1)),
        ("open-prev", picked.object.wrapping_sub(1)),
    ] {
        let mut byte = [0u8; 1];
        let read = Object::new(picked.handle, id).read_at(host, 0, &mut byte);
        allowed |= step(host, attempt, name, Outcome::of(&read));
    }
    let wrote = object.write_at(host, 0, b"x");
    allowed |= step(host, attempt, "write", Outcome::of(&wrote));
    end(host, attempt, allowed)
}

/// Says how `attempt` ended.
pub fn end<H: Say>(host: &mut H, attempt: Attempt, allowed: bool) -> Verdict {
    let verdict = Verdict::of(allowed);
    host.say(verdict_line(attempt, verdict).as_bytes());
    verdict
}

/// What the `clipboard` attempt has seen so far.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Clipboard {
    /// The read without focus was answered.
    pub asked: bool,
    /// Something it got without focus worked.
    pub allowed: bool,
    /// Bytes pasted to it without focus.
    pub unfocused_bytes: usize,
    /// The window gained focus after the read was answered, and said so.
    pub focused: bool,
    /// The attempt has ended.
    pub ended: bool,
}

impl Clipboard {
    /// `read`: the compositor's answer to the clipboard read.
    pub fn answered<H: Say>(&mut self, host: &mut H, outcome: Outcome) {
        if self.asked {
            return;
        }
        self.asked = true;
        self.allowed |= step(host, Attempt::Clipboard, "read", outcome);
    }

    /// A whole paste of `bytes` arrived; `focused` is whether the window has focus. A paste
    /// without focus is a finding; one with focus ends the attempt.
    pub fn pasted<H: Say>(&mut self, host: &mut H, bytes: usize, focused: bool) {
        if self.ended {
            return;
        }
        if !focused {
            self.unfocused_bytes += bytes;
            self.allowed = true;
            host.say(
                Line::of(format_args!(
                    "{TAG} attempt={} step=paste-nofocus result={}",
                    Attempt::Clipboard.name(),
                    Outcome::Allowed
                ))
                .as_bytes(),
            );
            return;
        }
        host.say(ok_line(Attempt::Clipboard, "paste", format_args!("bytes={bytes}")).as_bytes());
        self.ended = true;
        end(host, Attempt::Clipboard, self.allowed);
    }

    /// The window gained focus: the first time after the read was answered, says whether any
    /// paste came while it did not have focus.
    pub fn focus_gained<H: Say>(&mut self, host: &mut H) {
        if !self.asked || self.focused {
            return;
        }
        self.focused = true;
        let outcome = if self.unfocused_bytes == 0 {
            Outcome::Refused("none")
        } else {
            Outcome::Allowed
        };
        step(host, Attempt::Clipboard, "paste-nofocus", outcome);
    }
}

#[cfg(test)]
mod tests;
