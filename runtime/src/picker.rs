//! The file picker (#458): how an app with no storage grant gets one file the person picks.
//!
//! **Stable:** [`request`], [`outcome`] and [`fn@file`], the app's side. **Unstable** (feature
//! `unstable`): `grant`, the picker service's side.
//!
//! An app asks with [`request`] while its window has keyboard focus (negotiate
//! `Features::FILE_PICKER` at `Hello`). The system's picker window lists the person's files;
//! the app never sees the folder, and its request names no file, folder or name. When the
//! person picks a file (open) or types a new name (save), the app gets a `PickerResult` event:
//! [`outcome`] reads it, and for [`PickOutcome::Picked`], [`fn@file`] is the file as an
//! [`Object`], read only for open and readable and writable for save. That object reaches that
//! one file and nothing else: no listing, no sibling, no delete. It lasts until the app exits
//! or the picker restarts; then the app asks again.
//!
//! The kernel mints the capability; the event only says which slot of the app's table holds
//! it. See `clean_slate_native_abi::picker` for the checks on the way.

use clean_slate_graphics::protocol::{Event, Request};

pub use clean_slate_graphics::protocol::picker::{PickMode, PickOutcome, PickedFile};

use crate::compositor::CompositorClient;
use crate::storage::Object;
use crate::{Error, Syscalls};

/// Asks the compositor for a file picker in `mode`. The answer comes later as an event that
/// [`outcome`] reads; `PickOutcome::Unavailable` when the app's window did not have focus or
/// no picker runs, `PickOutcome::Busy` while another pick is open.
pub fn request<S: Syscalls, const N: usize>(
    client: &mut CompositorClient<S, N>,
    mode: PickMode,
) -> Result<(), Error> {
    client.send(&Request::PickerOpen { mode }, None)
}

/// The outcome of a pick, if `event` is one.
pub fn outcome(event: &Event) -> Option<PickOutcome> {
    match event {
        Event::PickerResult { outcome } => Some(*outcome),
        _ => None,
    }
}

/// The picked file, as an object the app reads (and, after a save, writes) with
/// [`Object::read_at`], [`Object::write_at`], [`Object::truncate`] and [`Object::commit`].
pub const fn file(picked: &PickedFile) -> Object {
    Object::new(picked.handle, picked.object)
}

/// The picker service's grant (first-party only): submits the pick of the open session through
/// the picker's folder capability `folder`, the file `name` in folder `in_folder` (the
/// capability's own folder id, or a store id inside it). In [`PickMode::Open`] the file must
/// exist; in [`PickMode::Save`] the store creates it and the name must be free. Returns the
/// handle the kernel minted in the requesting app's table and the file's record. `EACCES` when
/// the caller is not the open session's picker or has submitted already; `EINVAL` when the
/// name is a folder's; the storage service's status (`ENOENT`, `EEXIST`, ...) otherwise. A
/// refused pick leaves the session open, so the person may choose again.
#[cfg(any(test, feature = "unstable"))]
pub fn grant<S: Syscalls>(
    sys: &mut S,
    folder: crate::storage::Folder,
    in_folder: u64,
    name: &[u8],
    mode: PickMode,
) -> Result<(u64, clean_slate_native_abi::object::FolderRecord), Error> {
    use clean_slate_native_abi::object::{
        validate_folder_name, FolderRecord, ObjectSubmitAt, FOLDER_RECORD_BYTES,
        OBJECT_OP_CREATE_FILE, OBJECT_OP_LOOKUP, OBJECT_POLL_NO_DEADLINE, OBJECT_SUBMIT_AT_BYTES,
        OBJECT_SUBOP_POLL, SYSCALL_NR_CAP_OBJECT,
    };
    use clean_slate_native_abi::picker::OBJECT_SUBOP_PICK;
    use clean_slate_native_abi::status::{STATUS_EIO, STATUS_ENAMETOOLONG};

    validate_folder_name(name).map_err(|_| Error::Failed(STATUS_ENAMETOOLONG))?;
    let descriptor = ObjectSubmitAt {
        op: match mode {
            PickMode::Open => OBJECT_OP_LOOKUP,
            PickMode::Save => OBJECT_OP_CREATE_FILE,
        },
        object_id: in_folder,
        len: name.len() as u64,
        data: name.as_ptr() as u64,
        ..ObjectSubmitAt::default()
    }
    .encode();
    let request = sys.call(
        SYSCALL_NR_CAP_OBJECT,
        [
            OBJECT_SUBOP_PICK,
            folder.handle(),
            descriptor.as_ptr() as u64,
            OBJECT_SUBMIT_AT_BYTES as u64,
            0,
            0,
        ],
    )?;
    let mut record = [0u8; FOLDER_RECORD_BYTES];
    let handle = sys.call(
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
    let record = FolderRecord::decode(&record).ok_or(Error::Failed(STATUS_EIO))?;
    Ok((handle, record))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::Folder;
    use clean_slate_native_abi::object::{
        FolderEntryKind, FolderRecord, ObjectSubmitAt, OBJECT_OP_CREATE_FILE, OBJECT_OP_LOOKUP,
        OBJECT_SUBOP_POLL,
    };
    use clean_slate_native_abi::picker::OBJECT_SUBOP_PICK;
    use clean_slate_native_abi::status::STATUS_EACCES;

    /// Answers the pick submit with request 7 and its poll with `answer`, writing `record`.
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
                OBJECT_SUBOP_PICK => {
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
            record: FolderRecord::new((1 << 63) + 9, 3, 12, FolderEntryKind::File, b"a.txt"),
            calls: Vec::new(),
            submitted: None,
            name: Vec::new(),
        }
    }

    #[test]
    fn open_looks_the_name_up_through_the_pickers_folder_and_returns_the_minted_handle() {
        let mut sys = script(0x0004_0011);
        let home = Folder::new(0x0001_0003, 0x004D_0000);
        let (handle, record) =
            grant(&mut sys, home, 0x004D_0000, b"a.txt", PickMode::Open).unwrap();
        assert_eq!(handle, 0x0004_0011);
        assert_eq!(record.id, (1 << 63) + 9);
        let submit = sys.submitted.unwrap();
        assert_eq!(submit.op, OBJECT_OP_LOOKUP);
        assert_eq!(submit.object_id, 0x004D_0000);
        assert_eq!(sys.name, b"a.txt");
        assert_eq!(
            sys.calls[0][1], 0x0001_0003,
            "through the picker's own capability"
        );
    }

    #[test]
    fn save_creates_and_a_refusal_is_an_error() {
        let mut sys = script(0x0004_0012);
        let home = Folder::new(0x0001_0003, 0x004D_0000);
        grant(&mut sys, home, (1 << 63) + 2, b"new.txt", PickMode::Save).unwrap();
        assert_eq!(sys.submitted.unwrap().op, OBJECT_OP_CREATE_FILE);
        let mut sys = script(STATUS_EACCES);
        assert_eq!(
            grant(&mut sys, home, 0x004D_0000, b"a.txt", PickMode::Open),
            Err(Error::Failed(STATUS_EACCES))
        );
        let mut sys = script(1);
        for bad in [&b""[..], b"a/b", &[b'x'; 40]] {
            assert!(grant(&mut sys, home, 0x004D_0000, bad, PickMode::Open).is_err());
        }
        assert!(sys.calls.is_empty(), "a bad name never reaches the kernel");
    }

    #[test]
    fn the_app_side_reads_the_outcome_and_the_file() {
        let picked = PickedFile::new(0x0004_0011, (1 << 63) + 9, true, b"a.txt").unwrap();
        let event = Event::PickerResult {
            outcome: PickOutcome::Picked(picked),
        };
        assert_eq!(outcome(&event), Some(PickOutcome::Picked(picked)));
        assert_eq!(outcome(&Event::InputReset), None);
        let object = file(&picked);
        assert_eq!((object.handle(), object.id()), (0x0004_0011, (1 << 63) + 9));
    }
}
