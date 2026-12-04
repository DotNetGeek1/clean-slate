//! #458: what the playground does with a file the person picked for it. The playground holds no
//! storage grant: the picked file is the only one it can reach, so this module both uses it and
//! shows the limits, for the lanes and for anyone watching the serial log.
//!
//! - Open: reads the file's first bytes, then tries what the handle must not allow: listing
//!   the folder through it, and writing the file. Both are refused by the kernel.
//! - Save: writes [`SAVE_TEXT`] into the new file and commits it.

use clean_slate_graphics::protocol::picker::{PickOutcome, PickedFile};
use clean_slate_native_abi::desktop::ConsoleLine;
use clean_slate_native_abi::object::{FolderRecord, FOLDER_LIST_RECORDS};
use clean_slate_runtime::storage::{Folder, Object};
use clean_slate_runtime::{Error, Syscalls};

/// What the playground writes into a file it is given to save.
pub const SAVE_TEXT: &[u8] = b"saved by the playground\n";

/// Bytes of an opened file the line shows, at most.
const SHOWN: usize = 32;

/// Uses the file of `outcome`, if it is one, and returns the console line saying what
/// happened. `check` turns the picked file into the object to use; the binary passes
/// `clean_slate_runtime::picker::verified_file`, which checks the handle in the app's own
/// capability table first.
pub fn use_pick<S: Syscalls>(
    sys: &mut S,
    outcome: &PickOutcome,
    check: impl FnOnce(&mut S, &PickedFile) -> Result<Object, Error>,
) -> ConsoleLine {
    let PickOutcome::Picked(file) = outcome else {
        return ConsoleLine::format(format_args!(
            "[APP ] pick outcome={}",
            match outcome {
                PickOutcome::Cancelled => "cancelled",
                PickOutcome::Busy => "busy",
                PickOutcome::Unavailable => "unavailable",
                _ => "failed",
            }
        ));
    };
    let object = match check(sys, file) {
        Ok(object) => object,
        Err(error) => {
            return ConsoleLine::format(format_args!(
                "[APP ] pick unverified error={}",
                error_name(error)
            ))
        }
    };
    if file.writable {
        let saved = object
            .write_at(sys, 0, SAVE_TEXT)
            .and_then(|()| object.truncate(sys, SAVE_TEXT.len() as u64))
            .and_then(|()| object.commit(sys));
        return match saved {
            Ok(()) => {
                ConsoleLine::format(format_args!("[APP ] pick saved bytes={}", SAVE_TEXT.len()))
            }
            Err(error) => ConsoleLine::format(format_args!(
                "[APP ] pick save-failed error={}",
                error_name(error)
            )),
        };
    }
    let mut bytes = [0u8; SHOWN];
    let read = object.read_at(sys, 0, &mut bytes);
    // What the handle must not do: list the folder it came from, or write the file.
    let mut page = [None::<FolderRecord>; FOLDER_LIST_RECORDS];
    let listed = Folder::new(file.handle, file.object).list_page(sys, 0, &mut page);
    let wrote = object.write_at(sys, 0, b"x");
    let refused = |result: bool| if result { "allowed" } else { "refused" };
    match read {
        Ok(n) => {
            let text: &[u8] = &bytes[..n];
            let shown = text
                .iter()
                .take_while(|b| b.is_ascii_graphic() || **b == b' ')
                .count();
            ConsoleLine::format(format_args!(
                "[APP ] pick opened bytes={} text={} list={} write={}",
                n,
                core::str::from_utf8(&text[..shown]).unwrap_or(""),
                refused(listed.is_ok()),
                refused(wrote.is_ok()),
            ))
        }
        Err(error) => ConsoleLine::format(format_args!(
            "[APP ] pick open-failed error={}",
            error_name(error)
        )),
    }
}

/// #572: the console line for a late answer's file whose capability could not be released
/// (`clean_slate_runtime::picker::release` refused it, or the kernel did).
pub fn release_failed(error: Error) -> ConsoleLine {
    ConsoleLine::format(format_args!(
        "[APP ] pick release-failed error={}",
        error_name(error)
    ))
}

fn error_name(error: Error) -> &'static str {
    match error {
        Error::Gone => "gone",
        Error::WouldBlock => "would-block",
        Error::Failed(clean_slate_native_abi::status::STATUS_EACCES) => "eacces",
        Error::Failed(_) => "failed",
        _ => "other",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clean_slate_native_abi::object::{OBJECT_SUBOP_POLL, OBJECT_SUBOP_SUBMIT_AT};
    use clean_slate_native_abi::status::STATUS_EACCES;

    /// Answers each call in turn from `answers`, recording the subops.
    struct Script {
        answers: Vec<u64>,
        subops: Vec<u64>,
    }

    impl Syscalls for Script {
        fn syscall(&mut self, _nr: u64, args: [u64; 6]) -> u64 {
            self.subops.push(args[0]);
            self.answers.remove(0)
        }
    }

    #[test]
    fn an_opened_file_is_read_and_its_folder_and_writes_are_refused() {
        // The read: submitted (request 1) and polled (0 bytes, an empty file). The listing
        // and the write: refused at submit, as the kernel refuses a file handle.
        let mut sys = Script {
            answers: vec![1, 0, STATUS_EACCES, STATUS_EACCES],
            subops: Vec::new(),
        };
        let file = PickedFile::new(0x0004_0011, (1 << 63) + 9, false, b"a.txt").unwrap();
        let line = use_pick(&mut sys, &PickOutcome::Picked(file), |_, f| {
            Ok(Object::new(f.handle, f.object))
        });
        assert_eq!(
            line.as_str(),
            "[APP ] pick opened bytes=0 text= list=refused write=refused"
        );
        assert_eq!(
            sys.subops,
            [
                OBJECT_SUBOP_SUBMIT_AT,
                OBJECT_SUBOP_POLL,
                OBJECT_SUBOP_SUBMIT_AT,
                OBJECT_SUBOP_SUBMIT_AT
            ]
        );
    }

    #[test]
    fn a_saved_file_is_written_and_committed() {
        // Write, truncate, commit: each submitted and polled.
        let mut sys = Script {
            answers: vec![1, 0, 2, 0, 3, 0],
            subops: Vec::new(),
        };
        let file = PickedFile::new(0x0004_0012, (1 << 63) + 9, true, b"b.txt").unwrap();
        assert_eq!(
            use_pick(&mut sys, &PickOutcome::Picked(file), |_, f| Ok(
                Object::new(f.handle, f.object)
            ))
            .as_str(),
            "[APP ] pick saved bytes=24"
        );
        assert_eq!(sys.subops.len(), 6);
    }

    #[test]
    fn other_outcomes_are_named() {
        let mut sys = Script {
            answers: Vec::new(),
            subops: Vec::new(),
        };
        assert_eq!(
            use_pick(&mut sys, &PickOutcome::Cancelled, |_, f| Ok(Object::new(
                f.handle, f.object
            )))
            .as_str(),
            "[APP ] pick outcome=cancelled"
        );
        assert!(sys.subops.is_empty(), "nothing to use");
    }

    /// #572 L3: a release that fails says so, in one console message.
    #[test]
    fn a_failed_release_is_one_line() {
        let line = release_failed(Error::Failed(STATUS_EACCES));
        assert_eq!(line.as_str(), "[APP ] pick release-failed error=eacces");
        for error in [
            Error::Gone,
            Error::WouldBlock,
            Error::Failed(1),
            Error::TimedOut,
        ] {
            let line = release_failed(error);
            assert!(
                line.as_str().len() < clean_slate_native_abi::desktop::CONSOLE_LINE_BYTES,
                "{}",
                line.as_str()
            );
        }
    }
}
