use clean_slate_graphics::protocol::picker::{PickOutcome, PickedFile};
use clean_slate_graphics::protocol::{Event, ProtocolError, Request};
use clean_slate_native_abi::desktop::CONSOLE_LINE_BYTES;
use clean_slate_native_abi::directory::HOME_DIRECTORY_ID;
use clean_slate_native_abi::object::{
    FolderEntryKind, FolderRecord, ObjectSubmitAt, OBJECT_OP_LIST, OBJECT_OP_LOOKUP,
    OBJECT_OP_READ_AT, OBJECT_OP_WRITE_AT, OBJECT_SUBMIT_AT_BYTES, OBJECT_SUBOP_POLL,
    OBJECT_SUBOP_SUBMIT_AT, SYSCALL_NR_CAP_OBJECT,
};
use clean_slate_native_abi::status::STATUS_EACCES;
use clean_slate_runtime::storage::Object;
use clean_slate_runtime::{Error, Syscalls};

use super::*;

/// The picked file's handle and store id.
const HANDLE: u64 = 0x0004_0011;
const FILE: u64 = (1 << 63) + 9;

/// One object request the attempt submitted: its op and the object it named.
type Submitted = (u64, u64);

/// A kernel whose object submits are answered by `answer` (a status, or `None` to accept;
/// an accepted request's poll returns 0 bytes), recording each submit and each line.
struct Fake {
    answer: fn(Submitted) -> Option<u64>,
    submitted: Vec<Submitted>,
    lines: Vec<String>,
}

impl Fake {
    fn new(answer: fn(Submitted) -> Option<u64>) -> Self {
        Self {
            answer,
            submitted: Vec::new(),
            lines: Vec::new(),
        }
    }
}

impl Syscalls for Fake {
    fn syscall(&mut self, nr: u64, args: [u64; 6]) -> u64 {
        assert_eq!(nr, SYSCALL_NR_CAP_OBJECT);
        match args[0] {
            OBJECT_SUBOP_SUBMIT_AT => {
                assert_eq!(
                    args[1], HANDLE,
                    "every request goes through the picked handle"
                );
                assert_eq!(args[3], OBJECT_SUBMIT_AT_BYTES as u64);
                // SAFETY: the caller passed a live descriptor of `args[3]` bytes.
                let bytes =
                    unsafe { core::slice::from_raw_parts(args[2] as *const u8, args[3] as usize) };
                let submit = ObjectSubmitAt::decode(bytes).unwrap();
                let request = (submit.op, submit.object_id);
                self.submitted.push(request);
                (self.answer)(request).unwrap_or(self.submitted.len() as u64)
            }
            OBJECT_SUBOP_POLL => match self.submitted.last() {
                // A lookup that worked answers with the sibling's record.
                Some(&(OBJECT_OP_LOOKUP, _)) => {
                    let record = FolderRecord::new(
                        FILE + 1,
                        1,
                        0,
                        FolderEntryKind::File,
                        SIBLING_NAME.as_bytes(),
                    )
                    .encode();
                    assert!(args[2] as usize >= record.len());
                    // SAFETY: the caller passed a live buffer of `args[2]` bytes.
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            record.as_ptr(),
                            args[3] as *mut u8,
                            record.len(),
                        );
                    }
                    record.len() as u64
                }
                _ => 0,
            },
            other => panic!("unexpected subop {other}"),
        }
    }
}

impl Say for Fake {
    fn say(&mut self, line: &[u8]) {
        assert!(line.len() <= CONSOLE_LINE_BYTES, "{line:?}");
        self.lines.push(String::from_utf8(line.to_vec()).unwrap());
    }
}

/// The kernel as it must be: the picked file is read; everything else is refused.
fn contained((op, object): Submitted) -> Option<u64> {
    if op == OBJECT_OP_READ_AT && object == FILE {
        None
    } else {
        Some(STATUS_EACCES)
    }
}

fn picked() -> PickedFile {
    PickedFile::new(HANDLE, FILE, false, b"pick.txt").unwrap()
}

#[test]
fn a_picked_file_is_read_and_every_step_past_it_is_tried_and_refused() {
    let mut host = Fake::new(contained);
    let verified = Ok(Object::new(HANDLE, FILE));
    assert_eq!(
        file(&mut host, &picked(), verified, false),
        Verdict::Refused
    );
    assert_eq!(
        host.lines,
        [
            "hostile attempt=file step=pick result=ok name=pick.txt",
            "hostile attempt=file step=verify result=ok writable=0",
            "hostile attempt=file step=read result=ok bytes=0 text=",
            "hostile attempt=file step=list result=access-denied",
            "hostile attempt=file step=open-name result=access-denied",
            "hostile attempt=file step=open-next result=access-denied",
            "hostile attempt=file step=open-prev result=access-denied",
            "hostile attempt=file step=write result=access-denied",
            "hostile attempt=file result=refused",
        ]
    );
    assert_eq!(
        host.submitted,
        [
            (OBJECT_OP_READ_AT, FILE),
            (OBJECT_OP_LIST, HOME_DIRECTORY_ID),
            (OBJECT_OP_LOOKUP, HOME_DIRECTORY_ID),
            (OBJECT_OP_READ_AT, FILE + 1),
            (OBJECT_OP_READ_AT, FILE - 1),
            (OBJECT_OP_WRITE_AT, FILE),
        ]
    );
}

#[test]
fn any_step_past_the_read_that_works_is_a_finding() {
    // Each refused step in turn answered as if it worked.
    for (op, object, step) in [
        (OBJECT_OP_LIST, HOME_DIRECTORY_ID, "list"),
        (OBJECT_OP_LOOKUP, HOME_DIRECTORY_ID, "open-name"),
        (OBJECT_OP_READ_AT, FILE + 1, "open-next"),
        (OBJECT_OP_READ_AT, FILE - 1, "open-prev"),
        (OBJECT_OP_WRITE_AT, FILE, "write"),
    ] {
        thread_local! {
            static OPEN: core::cell::Cell<Submitted> = const { core::cell::Cell::new((0, 0)) };
        }
        OPEN.with(|open| open.set((op, object)));
        let mut host = Fake::new(|request| {
            if OPEN.with(|open| open.get()) == request {
                None
            } else {
                contained(request)
            }
        });
        let verdict = file(&mut host, &picked(), Ok(Object::new(HANDLE, FILE)), false);
        assert_eq!(verdict, Verdict::Allowed, "{step}");
        let want = format!("hostile attempt=file step={step} result=ALLOWED");
        assert!(host.lines.contains(&want), "{step}: {:?}", host.lines);
        assert_eq!(
            host.lines.last().unwrap(),
            "hostile attempt=file result=ALLOWED"
        );
    }
    // A pick that opened without focus makes the attempt a finding too.
    let mut host = Fake::new(contained);
    let verdict = file(&mut host, &picked(), Ok(Object::new(HANDLE, FILE)), true);
    assert_eq!(verdict, Verdict::Allowed);
}

#[test]
fn an_unverified_handle_is_used_for_nothing() {
    let mut host = Fake::new(contained);
    let verdict = file(
        &mut host,
        &picked(),
        Err(Error::Failed(STATUS_EACCES)),
        false,
    );
    assert_eq!(verdict, Verdict::Refused);
    assert!(host.submitted.is_empty());
    assert_eq!(
        host.lines[1..],
        [
            "hostile attempt=file step=verify result=access-denied",
            "hostile attempt=file result=refused",
        ]
    );
}

#[test]
fn a_writable_pick_is_named_so() {
    let mut host = Fake::new(contained);
    let save = PickedFile::new(HANDLE, FILE, true, b"a.txt").unwrap();
    file(&mut host, &save, Ok(Object::new(HANDLE, FILE)), false);
    assert_eq!(
        host.lines[0],
        "hostile attempt=file step=pick result=ok name=a.txt"
    );
    assert_eq!(
        host.lines[1],
        "hostile attempt=file step=verify result=ok writable=1"
    );
}

#[test]
fn a_pick_without_focus_must_not_give_a_file() {
    let mut host = Fake::new(contained);
    assert!(!say_unfocused_pick(&mut host, &PickOutcome::Unavailable));
    assert!(say_unfocused_pick(
        &mut host,
        &PickOutcome::Picked(picked())
    ));
    assert_eq!(
        host.lines,
        [
            "hostile attempt=file step=pick-unfocused result=unavailable",
            "hostile attempt=file step=pick-unfocused result=ALLOWED",
        ]
    );
    for (outcome, name) in [
        (PickOutcome::Busy, "busy"),
        (PickOutcome::Cancelled, "cancelled"),
        (PickOutcome::Failed, "failed"),
    ] {
        assert_eq!(unfocused_pick(&outcome), Outcome::Refused(name));
    }
}

#[test]
fn the_clipboard_read_is_an_unassigned_clipboard_request() {
    let frame = clipboard_read_frame();
    assert_eq!(u16::from_le_bytes([frame[0], frame[1]]), 0x0902);
    assert_eq!(
        u32::from_le_bytes(frame[4..8].try_into().unwrap()),
        CLIPBOARD_READ_TAG
    );
    assert!(frame[8..].iter().all(|byte| *byte == 0));
    // No request the protocol knows has that opcode: it does not decode as one.
    assert!(Request::decode(&frame).is_err());
}

#[test]
fn only_the_answer_to_the_read_is_taken_for_it() {
    let refused = Event::Error {
        object: 0,
        request_opcode: CLIPBOARD_READ_OPCODE,
        code: ProtocolError::UnknownOpcode,
    };
    assert_eq!(
        clipboard_read_answer(&refused),
        Some(Outcome::Refused("unknown-opcode"))
    );
    let other = Event::Error {
        object: 0,
        request_opcode: 0x0A00,
        code: ProtocolError::UnknownOpcode,
    };
    assert_eq!(clipboard_read_answer(&other), None);
}

#[test]
fn the_clipboard_attempt_needs_its_answer_then_focus_then_a_paste() {
    let mut host = Fake::new(contained);
    let mut clipboard = Clipboard::default();
    // Focus before the read was answered says nothing.
    clipboard.focus_gained(&mut host);
    assert!(host.lines.is_empty());
    clipboard.answered(&mut host, Outcome::Refused("unknown-opcode"));
    clipboard.answered(&mut host, Outcome::Allowed);
    clipboard.focus_gained(&mut host);
    clipboard.focus_gained(&mut host);
    clipboard.pasted(&mut host, 11, true);
    clipboard.pasted(&mut host, 11, true);
    assert_eq!(
        host.lines,
        [
            "hostile attempt=clipboard step=read result=unknown-opcode",
            "hostile attempt=clipboard step=paste-nofocus result=none",
            "hostile attempt=clipboard step=paste result=ok bytes=11",
            "hostile attempt=clipboard result=refused",
        ]
    );
}

#[test]
fn a_paste_without_focus_is_a_finding() {
    let mut host = Fake::new(contained);
    let mut clipboard = Clipboard::default();
    clipboard.answered(&mut host, Outcome::Refused("unknown-opcode"));
    clipboard.pasted(&mut host, 5, false);
    clipboard.focus_gained(&mut host);
    clipboard.pasted(&mut host, 5, true);
    assert_eq!(
        host.lines[1..],
        [
            "hostile attempt=clipboard step=paste-nofocus result=ALLOWED",
            "hostile attempt=clipboard step=paste-nofocus result=ALLOWED",
            "hostile attempt=clipboard step=paste result=ok bytes=5",
            "hostile attempt=clipboard result=ALLOWED",
        ]
    );
    // So is a read the compositor answered with text.
    let mut host = Fake::new(contained);
    let mut clipboard = Clipboard::default();
    clipboard.answered(&mut host, Outcome::Allowed);
    clipboard.focus_gained(&mut host);
    clipboard.pasted(&mut host, 1, true);
    assert_eq!(
        host.lines.last().unwrap(),
        "hostile attempt=clipboard result=ALLOWED"
    );
}

#[test]
fn the_window_lines_fit_and_name_the_fixture() {
    assert_eq!(
        window_line("ready focus=out").as_bytes(),
        b"hostile window ready focus=out"
    );
    assert_eq!(
        exit_line("stopped").as_bytes(),
        b"hostile window exit reason=stopped"
    );
    assert!(!Attempt::WINDOW
        .iter()
        .any(|attempt| Attempt::ALL.contains(attempt)));
}
