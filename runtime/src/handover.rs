//! Open-with (#459): stage the one file a person hands to an app they start.
//!
//! **Unstable**, behind the `unstable` feature: only the native shell (`open`) and the file
//! picker's window hold `Grant::OpenWith`, and the kernel refuses everyone else. See
//! `clean_slate_native_abi::handover` for the checks on the way.
//!
//! The caller looks the file up through its own folder capability with [`stage`]; the storage
//! service confirms it is there and the kernel keeps it as this process's staged hand-over for
//! the row named. Then [`crate::launcher::Launcher::request_start_with`] asks init to start
//! that row with it attached. Nothing is minted until that start, and only for that row.

pub use clean_slate_native_abi::handover::HandOverMode;

use clean_slate_native_abi::object::FolderRecord;

use crate::storage::Folder;
use crate::{Error, Syscalls};

/// Stages the file `name` in folder `in_folder` (the capability's own folder id, or a store id
/// inside it), reached through `folder`, as this process's hand-over to the row `target` (a
/// manifest row id) with the rights `mode` gives. Returns the file's record. `EACCES` when the
/// caller may not hand anything over or its capability lacks the rights; `EINVAL` for a row
/// that takes no hand-over, or a name that is a folder's; the storage service's status
/// (`ENOENT`, ...) otherwise.
pub fn stage<S: Syscalls>(
    sys: &mut S,
    folder: Folder,
    in_folder: u64,
    name: &[u8],
    target: u32,
    mode: HandOverMode,
) -> Result<FolderRecord, Error> {
    use clean_slate_native_abi::handover::OBJECT_SUBOP_HAND_OVER;
    use clean_slate_native_abi::object::{
        validate_folder_name, ObjectSubmitAt, FOLDER_RECORD_BYTES, OBJECT_OP_LOOKUP,
        OBJECT_POLL_NO_DEADLINE, OBJECT_SUBMIT_AT_BYTES, OBJECT_SUBOP_POLL, SYSCALL_NR_CAP_OBJECT,
    };
    use clean_slate_native_abi::status::{STATUS_EIO, STATUS_ENAMETOOLONG};

    validate_folder_name(name).map_err(|_| Error::Failed(STATUS_ENAMETOOLONG))?;
    let descriptor = ObjectSubmitAt {
        op: OBJECT_OP_LOOKUP,
        object_id: in_folder,
        len: name.len() as u64,
        data: name.as_ptr() as u64,
        ..ObjectSubmitAt::default()
    }
    .encode();
    let request = sys.call(
        SYSCALL_NR_CAP_OBJECT,
        [
            OBJECT_SUBOP_HAND_OVER,
            folder.handle(),
            descriptor.as_ptr() as u64,
            OBJECT_SUBMIT_AT_BYTES as u64,
            u64::from(target),
            mode as u64,
        ],
    )?;
    let mut record = [0u8; FOLDER_RECORD_BYTES];
    let read = sys.call(
        SYSCALL_NR_CAP_OBJECT,
        [
            OBJECT_SUBOP_POLL,
            request,
            record.len() as u64,
            record.as_mut_ptr() as u64,
            OBJECT_POLL_NO_DEADLINE,
            0,
        ],
    )?;
    if read != FOLDER_RECORD_BYTES as u64 {
        return Err(Error::Failed(STATUS_EIO));
    }
    FolderRecord::decode(&record).ok_or(Error::Failed(STATUS_EIO))
}

#[cfg(test)]
mod tests {
    use super::*;
    use clean_slate_native_abi::handover::OBJECT_SUBOP_HAND_OVER;
    use clean_slate_native_abi::object::{
        FolderEntryKind, ObjectSubmitAt, FOLDER_RECORD_BYTES, OBJECT_OP_LOOKUP, OBJECT_SUBOP_POLL,
    };
    use clean_slate_native_abi::status::{STATUS_EACCES, STATUS_EIO};

    /// Answers the stage with request 7 and its poll with `answer`, writing `record`.
    struct Script {
        answer: u64,
        record: FolderRecord,
        calls: Vec<[u64; 6]>,
        submitted: Option<ObjectSubmitAt>,
        name: Vec<u8>,
    }

    impl Syscalls for Script {
        fn syscall(&mut self, _nr: u64, args: [u64; 6]) -> u64 {
            self.calls.push(args);
            match args[0] {
                OBJECT_SUBOP_HAND_OVER => {
                    // SAFETY: the caller passed a live descriptor of `args[3]` bytes and the
                    // name it points at, both on its stack for the call.
                    let bytes = unsafe {
                        core::slice::from_raw_parts(args[2] as *const u8, args[3] as usize)
                    };
                    let submit = ObjectSubmitAt::decode(bytes).unwrap();
                    self.name = unsafe {
                        core::slice::from_raw_parts(submit.data as *const u8, submit.len as usize)
                    }
                    .to_vec();
                    self.submitted = Some(submit);
                    7
                }
                OBJECT_SUBOP_POLL => {
                    assert_eq!(args[1], 7);
                    let out = unsafe {
                        core::slice::from_raw_parts_mut(args[3] as *mut u8, args[2] as usize)
                    };
                    out.copy_from_slice(&self.record.encode());
                    self.answer
                }
                other => panic!("unexpected subop {other}"),
            }
        }
    }

    fn script(answer: u64) -> Script {
        Script {
            answer,
            record: FolderRecord::new((1 << 63) + 9, 3, 12, FolderEntryKind::File, b"note.txt"),
            calls: Vec::new(),
            submitted: None,
            name: Vec::new(),
        }
    }

    #[test]
    fn a_stage_looks_the_name_up_through_the_callers_folder_for_the_row_and_mode() {
        let mut sys = script(FOLDER_RECORD_BYTES as u64);
        let home = Folder::new(0x0001_0003, 0x004D_0000);
        let record = stage(
            &mut sys,
            home,
            0x004D_0000,
            b"note.txt",
            0x5305,
            HandOverMode::ReadWrite,
        )
        .unwrap();
        assert_eq!(record.id, (1 << 63) + 9);
        let submit = sys.submitted.unwrap();
        assert_eq!(submit.op, OBJECT_OP_LOOKUP);
        assert_eq!(submit.object_id, 0x004D_0000);
        assert_eq!(sys.name, b"note.txt");
        let call = sys.calls[0];
        assert_eq!(call[1], 0x0001_0003, "through the caller's own capability");
        assert_eq!(call[4], 0x5305, "the row to receive it");
        assert_eq!(call[5], HandOverMode::ReadWrite as u64);
    }

    #[test]
    fn a_refusal_or_a_short_answer_is_an_error_and_a_bad_name_never_reaches_the_kernel() {
        let home = Folder::new(0x0001_0003, 0x004D_0000);
        let mut sys = script(STATUS_EACCES);
        assert_eq!(
            stage(
                &mut sys,
                home,
                0x004D_0000,
                b"a",
                0x5305,
                HandOverMode::Read
            ),
            Err(Error::Failed(STATUS_EACCES))
        );
        let mut sys = script(3);
        assert_eq!(
            stage(
                &mut sys,
                home,
                0x004D_0000,
                b"a",
                0x5305,
                HandOverMode::Read
            ),
            Err(Error::Failed(STATUS_EIO))
        );
        let mut sys = script(FOLDER_RECORD_BYTES as u64);
        for bad in [&b""[..], b"a/b", &[b'x'; 40]] {
            assert!(stage(&mut sys, home, 0x004D_0000, bad, 0x5305, HandOverMode::Read).is_err());
        }
        assert!(sys.calls.is_empty());
    }
}
