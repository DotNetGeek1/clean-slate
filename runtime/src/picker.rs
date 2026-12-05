//! The file picker (#458): how an app with no storage grant gets one file the person picks.
//!
//! **Stable:** [`request`], [`outcome`], [`PickSerials`], [`verified_file`], [`release`] and
//! [`handed_over`], the app's side;
//! a picked or handed-over file becomes usable only through [`verified_file`]. **Unstable** (feature `unstable`): `grant`, the
//! picker service's side.
//!
//! An app asks with [`request`] while its window has keyboard focus (negotiate
//! `Features::FILE_PICKER` at `Hello`). The system's picker window lists the person's files;
//! the app never sees the folder, and its request names no file, folder or name. When the
//! person picks a file (open) or types a new name (save), the app gets a `PickerResult` event:
//! [`outcome`] reads it, and for [`PickOutcome::Picked`], [`verified_file`] checks the handle
//! in the app's own capability table and gives the file as an [`Object`], read only for open
//! and readable and writable for save. That object reaches that
//! one file and nothing else: no listing, no sibling, no delete. It lasts until the app exits
//! or the picker restarts; then the app asks again.
//!
//! The kernel mints the capability; the event only says which slot of the app's table holds
//! it. See `clean_slate_native_abi::picker` for the checks on the way.
//!
//! **Serials (#572).** Each request names a serial and its answer quotes it, so an app can
//! tell the answer to its request from a late answer to one it stopped waiting for (the
//! person pressed Esc on a picker that did not answer, then asked again). [`PickSerials`]
//! keeps an app's serials: [`PickSerials::ask`] for a request, [`PickSerials::take`] for an
//! answer. A late answer that picked a file still minted a capability in the app's table;
//! [`release`] drops it, so a file the app did not take is not left reachable.

use clean_slate_graphics::ids::Serial;
use clean_slate_graphics::protocol::{Event, Request};

pub use clean_slate_graphics::protocol::picker::{PickMode, PickOutcome, PickedFile};

use crate::compositor::CompositorClient;
use crate::storage::Object;
use crate::{Error, Syscalls};

/// Asks the compositor for a file picker in `mode`, as request `serial` (from
/// [`PickSerials::ask`]). The answer comes later as an event that [`outcome`] reads, quoting
/// `serial`; `PickOutcome::Unavailable` when the app's window did not have focus or no picker
/// runs, `PickOutcome::Busy` while another pick is open. The compositor refuses a serial not
/// greater than every one the connection named before (`SerialMismatch`).
pub fn request<S: Syscalls, const N: usize>(
    client: &mut CompositorClient<S, N>,
    serial: Serial,
    mode: PickMode,
) -> Result<(), Error> {
    client.send(&Request::PickerOpen { serial, mode }, None)
}

/// The serial and outcome of a pick, if `event` is one.
pub fn outcome(event: &Event) -> Option<(Serial, PickOutcome)> {
    match event {
        Event::PickerResult { serial, outcome } => Some((*serial, *outcome)),
        _ => None,
    }
}

/// An app's pick serials on one compositor connection (#572): each request's is greater than
/// the last, and at most one is waited on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PickSerials {
    last: u32,
    waiting: Option<Serial>,
}

impl PickSerials {
    /// No request made yet.
    pub const fn new() -> Self {
        Self {
            last: 0,
            waiting: None,
        }
    }

    /// The serial for a new request, which is now the one waited on: an answer to any earlier
    /// request is no longer taken. Past `u32::MAX` requests it stays at `u32::MAX`, which the
    /// compositor refuses as not greater than the last.
    pub fn ask(&mut self) -> Serial {
        self.last = self.last.saturating_add(1);
        let serial = Serial(self.last);
        self.waiting = Some(serial);
        serial
    }

    /// The request waited on, if any.
    pub const fn waiting(&self) -> Option<Serial> {
        self.waiting
    }

    /// Stops waiting: no answer is taken until the next request.
    pub fn abandon(&mut self) {
        self.waiting = None;
    }

    /// Whether the answer quoting `serial` is the one waited on. If it is, it is taken and
    /// nothing more is waited on; any other answer is not this app's to act on (a request it
    /// stopped waiting for, or none it made), and a file it picked goes to [`release`].
    pub fn take(&mut self, serial: Serial) -> bool {
        if self.waiting != Some(serial) {
            return false;
        }
        self.waiting = None;
        true
    }
}

/// Drops the capability a pick minted for an answer the app does not take (#572).
///
/// The handle number in an answer is only the picker's word, so before dropping it this
/// checks two things. It must not be one of `in_use`: the handles of picked or handed-over
/// files the app holds and uses (a file opened from elsewhere, one waiting behind a prompt, the
/// file handed over at start). And the app's own table must hold, at that handle, what a pick
/// mints: a delegated persistent-object capability with `READ` or `READ | WRITE` and nothing
/// else (no `DIRECTORY`, no `DELEGATE`), whichever `picked.writable` claims, so a capability
/// minted for a save is released even when the answer calls it read only. A handle that fails
/// either check is left alone: no answer can make the app drop its directory grants or a file
/// it named in use. What remains is a picked-file capability the app holds but did not name
/// in use; such a capability serves the app nothing. `EACCES` when a check fails; the kernel's
/// status when the drop is refused.
pub fn release<S: Syscalls>(sys: &mut S, picked: &PickedFile, in_use: &[u64]) -> Result<(), Error> {
    use clean_slate_capability::syscall_abi::{CAP_REVOKE_OP_DROP, SYSCALL_NR_CAP_REVOKE};
    use clean_slate_capability::{ResourceClass, Rights};
    use clean_slate_native_abi::status::STATUS_EACCES;
    if in_use.contains(&picked.handle) {
        return Err(Error::Failed(STATUS_EACCES));
    }
    let read = u64::from(Rights::READ.bits());
    let read_write = u64::from(Rights::READ.union(Rights::WRITE).bits());
    let releasable = matches!(
        listed(sys, picked.handle)?,
        Some([class, rights, depth])
            if class == u64::from(ResourceClass::PersistentObject.as_u8())
                && (rights == read || rights == read_write)
                && depth >= 1
    );
    if !releasable {
        return Err(Error::Failed(STATUS_EACCES));
    }
    sys.call(
        SYSCALL_NR_CAP_REVOKE,
        [CAP_REVOKE_OP_DROP, picked.handle, 0, 0, 0, 0],
    )
    .map(drop)
}

/// The file a person handed this app when starting it (#459: the native shell's `open`, or
/// the file picker's "Open in Documents"), from its launch page, as a [`PickedFile`]: readable,
/// and writable when the person chose so. Like a picked file it becomes usable only through
/// [`verified_file`], which checks the handle in the app's own capability table. `None` when
/// nothing was handed over.
pub fn handed_over(
    page: &clean_slate_native_abi::desktop::DesktopLaunchPage,
) -> Option<PickedFile> {
    let file = page.handed_over()?;
    PickedFile::new(file.handle, file.object, file.writable, file.name())
}

/// The picked file as an object, unchecked: only [`verified_file`] hands it out.
const fn file(picked: &PickedFile) -> Object {
    Object::new(picked.handle, picked.object)
}

/// The picked file, as an object the app reads (and, after a save, writes) with
/// [`Object::read_at`], [`Object::write_at`], [`Object::truncate`] and [`Object::commit`],
/// after checking in the app's own capability table that `picked.handle` is what
/// a pick mints: a delegated persistent-object capability with exactly `READ` (open) or `READ |
/// WRITE` (save), and no `DIRECTORY`. The handle number comes from the picker, through the
/// compositor; this check means a wrong number cannot make the app use another of its own
/// capabilities as the picked file. Without `DIRECTORY` a capability reaches only its own
/// object, so every request through the returned object reaches `picked.object` or is
/// refused. `EACCES` when the handle is not such a capability.
pub fn verified_file<S: Syscalls>(sys: &mut S, picked: &PickedFile) -> Result<Object, Error> {
    use clean_slate_capability::{ResourceClass, Rights};
    use clean_slate_native_abi::status::STATUS_EACCES;
    let wanted = if picked.writable {
        Rights::READ.union(Rights::WRITE)
    } else {
        Rights::READ
    };
    let ok = matches!(
        listed(sys, picked.handle)?,
        Some([class, rights, depth])
            if class == u64::from(ResourceClass::PersistentObject.as_u8())
                && rights == u64::from(wanted.bits())
                && depth >= 1
    );
    if ok {
        Ok(file(picked))
    } else {
        Err(Error::Failed(STATUS_EACCES))
    }
}

/// The app's own capability table's `(class, rights, depth)` for `handle`, from the kernel's
/// listing (syscall 10 `CAPABILITY_LIST_OP`); `None` when the table holds no such handle.
fn listed<S: Syscalls>(sys: &mut S, handle: u64) -> Result<Option<[u64; 3]>, Error> {
    use clean_slate_capability::syscall_abi::SYSCALL_NR_CAP_DELEGATE;
    use clean_slate_native_abi::picker::CAPABILITY_LIST_OP;
    let mut cursor = 0u64;
    loop {
        let mut listing = [0u64; 4];
        let next = sys.call(
            SYSCALL_NR_CAP_DELEGATE,
            [
                CAPABILITY_LIST_OP,
                cursor,
                listing.as_mut_ptr() as u64,
                0,
                0,
                0,
            ],
        )?;
        if next == 0 || next <= cursor {
            return Ok(None);
        }
        cursor = next;
        let [listed, class, rights, depth] = listing;
        if listed == handle {
            return Ok(Some([class, rights, depth]));
        }
    }
}

/// The picker service's grant (first-party only): submits the pick of the open session through
/// the picker's folder capability `folder`, the file `name` in folder `in_folder` (the
/// capability's own folder id, or a store id inside it). `serial` is the session's serial (#615:
/// the one its `PickerBegin` quoted, which the kernel checks against the open session). In
/// [`PickMode::Open`] the file must exist; in [`PickMode::Save`] the store creates it and the
/// name must be free. Returns the handle the kernel minted in the requesting app's table and
/// the file's record. `EACCES` when the caller is not the open session's picker, has submitted
/// already, or names another session's serial; `EINVAL` when the name is a folder's; the
/// storage service's status (`ENOENT`, `EEXIST`, ...) otherwise. A refused pick leaves the
/// session open, so the person may choose again.
#[cfg(any(test, feature = "unstable"))]
pub fn grant<S: Syscalls>(
    sys: &mut S,
    folder: crate::storage::Folder,
    in_folder: u64,
    name: &[u8],
    mode: PickMode,
    serial: Serial,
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
            u64::from(serial.0),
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

    /// The session serial the grants in these tests name.
    const SERIAL: Serial = Serial(41);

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
        let (handle, record) = grant(
            &mut sys,
            home,
            0x004D_0000,
            b"a.txt",
            PickMode::Open,
            SERIAL,
        )
        .unwrap();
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
        assert_eq!(
            sys.calls[0][4],
            u64::from(SERIAL.0),
            "the pick's serial in r8"
        );
        assert_eq!(sys.calls[0][5], 0, "r9 stays zero");
    }

    #[test]
    fn save_creates_and_a_refusal_is_an_error() {
        let mut sys = script(0x0004_0012);
        let home = Folder::new(0x0001_0003, 0x004D_0000);
        grant(
            &mut sys,
            home,
            (1 << 63) + 2,
            b"new.txt",
            PickMode::Save,
            SERIAL,
        )
        .unwrap();
        assert_eq!(sys.submitted.unwrap().op, OBJECT_OP_CREATE_FILE);
        let mut sys = script(STATUS_EACCES);
        assert_eq!(
            grant(
                &mut sys,
                home,
                0x004D_0000,
                b"a.txt",
                PickMode::Open,
                SERIAL
            ),
            Err(Error::Failed(STATUS_EACCES))
        );
        let mut sys = script(1);
        for bad in [&b""[..], b"a/b", &[b'x'; 40]] {
            assert!(grant(&mut sys, home, 0x004D_0000, bad, PickMode::Open, SERIAL).is_err());
        }
        assert!(sys.calls.is_empty(), "a bad name never reaches the kernel");
    }

    #[test]
    fn the_app_side_reads_the_outcome_and_the_file() {
        let picked = PickedFile::new(0x0004_0011, (1 << 63) + 9, true, b"a.txt").unwrap();
        let event = Event::PickerResult {
            serial: Serial(3),
            outcome: PickOutcome::Picked(picked),
        };
        assert_eq!(
            outcome(&event),
            Some((Serial(3), PickOutcome::Picked(picked)))
        );
        assert_eq!(outcome(&Event::InputReset), None);
        let object = file(&picked);
        assert_eq!((object.handle(), object.id()), (0x0004_0011, (1 << 63) + 9));
    }

    /// #459: the launch page's handed-over file reads as a picked one, which only
    /// `verified_file` makes usable; a page naming none gives none.
    #[test]
    fn a_handed_over_file_comes_from_the_launch_page() {
        use clean_slate_native_abi::desktop::{
            DesktopLaunchPage, HAND_OVER_FLAG_WRITABLE, NO_APPS, NO_APP_STATE, NO_CONSOLE,
            NO_HAND_OVER, NO_HOME,
        };
        let mut name = [0u8; 32];
        name[..5].copy_from_slice(b"a.txt");
        let page = DesktopLaunchPage {
            self_pid: 9,
            graphics_resource_id: 0x5300,
            console_handle: NO_CONSOLE,
            flags: 0,
            tier: 0,
            home_handle: NO_HOME,
            home_directory_id: NO_HOME,
            state_handle: NO_APP_STATE,
            state_directory_id: NO_APP_STATE,
            apps_handle: NO_APPS,
            apps_directory_id: NO_APPS,
            hand_over_handle: 0x0002_0001,
            hand_over_object: (1 << 63) + 9,
            hand_over_flags: 0,
            hand_over_name_len: 5,
            hand_over_name: name,
        };
        let file = handed_over(&page).unwrap();
        assert_eq!(
            file,
            PickedFile::new(0x0002_0001, (1 << 63) + 9, false, b"a.txt").unwrap()
        );
        let writable = DesktopLaunchPage {
            hand_over_flags: HAND_OVER_FLAG_WRITABLE,
            ..page
        };
        assert!(handed_over(&writable).unwrap().writable);
        let none = DesktopLaunchPage {
            hand_over_handle: NO_HAND_OVER,
            hand_over_object: NO_HAND_OVER,
            hand_over_name_len: 0,
            ..page
        };
        assert_eq!(handed_over(&none), None);
        // A name a picker frame could not carry is no file.
        let mut slash = name;
        slash[1] = b'/';
        let bad = DesktopLaunchPage {
            hand_over_name: slash,
            ..page
        };
        assert_eq!(handed_over(&bad), None);
    }

    /// #572: each request's serial is greater than the last; only the one waited on is taken,
    /// once, and nothing is taken after Esc until the next request.
    #[test]
    fn only_the_answer_to_the_request_waited_on_is_taken() {
        let mut serials = PickSerials::new();
        assert_eq!(serials.waiting(), None);
        assert!(!serials.take(Serial(1)), "nothing asked yet");
        let first = serials.ask();
        assert_eq!(first, Serial(1));
        serials.abandon();
        assert!(!serials.take(first), "abandoned");
        let second = serials.ask();
        assert!(second.0 > first.0);
        // The abandoned request's answer arrives first, then the new one's.
        assert!(!serials.take(first));
        assert!(serials.take(second));
        assert!(!serials.take(second), "taken once");
        // Asking again without abandoning: the earlier request is no longer waited on.
        let third = serials.ask();
        let fourth = serials.ask();
        assert!(!serials.take(third));
        assert!(serials.take(fourth));
        let mut spent = PickSerials {
            last: u32::MAX,
            waiting: None,
        };
        assert_eq!(
            spent.ask(),
            Serial(u32::MAX),
            "never wraps to a smaller one"
        );
    }

    /// #572: a late answer's capability is dropped only when the app's table holds a picked
    /// file's capability at that handle.
    #[test]
    fn release_drops_only_a_picked_files_capability() {
        use clean_slate_capability::{ResourceClass, Rights};
        let object = u64::from(ResourceClass::PersistentObject.as_u8());
        let read = u64::from(Rights::READ.bits());
        let read_write = u64::from(Rights::READ.union(Rights::WRITE).bits());
        let directory = u64::from(Rights::READ.union(Rights::DIRECTORY).bits());
        let delegate = u64::from(Rights::READ.union(Rights::DELEGATE).bits());
        let mut table = Table(vec![
            [0x0001_0001, object, directory, 0],
            [0x0002_0001, object, read, 1],
            // A file the app has open from elsewhere, and a save pick's capability.
            [0x0003_0001, object, read, 1],
            [0x0004_0001, object, read_write, 1],
            [0x0005_0001, object, delegate, 1],
        ]);
        let file = |handle| PickedFile::new(handle, (1 << 63) + 9, false, b"a.txt").unwrap();
        let in_use = [0x0003_0001];
        assert_eq!(release(&mut table, &file(0x0002_0001), &in_use), Ok(()));
        assert!(table.dropped(0x0002_0001));
        let refused = Err(Error::Failed(clean_slate_native_abi::status::STATUS_EACCES));
        // #572 L-1: an answer naming the file the app is using leaves it alone.
        assert_eq!(release(&mut table, &file(0x0003_0001), &in_use), refused);
        assert!(!table.dropped(0x0003_0001), "the file in use stays");
        // #572 L-2: a save pick's capability is released though the answer says read only.
        assert_eq!(release(&mut table, &file(0x0004_0001), &in_use), Ok(()));
        assert!(table.dropped(0x0004_0001));
        for kept in [0x0001_0001, 0x0005_0001, 0x0009_0001] {
            assert_eq!(
                release(&mut table, &file(kept), &in_use),
                refused,
                "{kept:#x}"
            );
        }
        assert!(!table.dropped(0x0001_0001), "the app's own directory stays");
        assert!(!table.dropped(0x0005_0001), "a delegable capability stays");
    }

    /// Lists `caps` (handle, class, rights, depth) as the kernel's capability listing does,
    /// and drops one on `CAP_REVOKE_OP_DROP`.
    struct Table(Vec<[u64; 4]>);

    impl Table {
        fn dropped(&self, handle: u64) -> bool {
            !self.0.iter().any(|entry| entry[0] == handle)
        }
    }

    impl Syscalls for Table {
        fn syscall(&mut self, nr: u64, args: [u64; 6]) -> u64 {
            use clean_slate_capability::syscall_abi::{CAP_REVOKE_OP_DROP, SYSCALL_NR_CAP_REVOKE};
            if nr == SYSCALL_NR_CAP_REVOKE {
                assert_eq!(args[0], CAP_REVOKE_OP_DROP);
                self.0.retain(|entry| entry[0] != args[1]);
                return 0;
            }
            assert_eq!(args[0], clean_slate_native_abi::picker::CAPABILITY_LIST_OP);
            let cursor = args[1] as usize;
            let Some(entry) = self.0.get(cursor) else {
                return 0;
            };
            // SAFETY: the caller passed a live 4-word buffer.
            let out = unsafe { core::slice::from_raw_parts_mut(args[2] as *mut u64, 4) };
            out.copy_from_slice(entry);
            cursor as u64 + 1
        }
    }

    /// #458 L-4: a handle number from the picker is used only if the app's own table holds a
    /// picked file's capability there.
    #[test]
    fn a_picked_handle_is_checked_against_the_apps_own_table() {
        use clean_slate_capability::{ResourceClass, Rights};
        let object = u64::from(ResourceClass::PersistentObject.as_u8());
        let read = u64::from(Rights::READ.bits());
        let read_write = u64::from(Rights::READ.union(Rights::WRITE).bits());
        let directory = u64::from(
            Rights::READ
                .union(Rights::WRITE)
                .union(Rights::DIRECTORY)
                .bits(),
        );
        let mut table = Table(vec![
            [0x0001_0001, object, directory, 0], // the app's own state directory
            [0x0002_0001, object, read, 1],      // the picked file
            [0x0003_0001, object, read_write, 1],
        ]);
        let open = |handle| PickedFile::new(handle, (1 << 63) + 9, false, b"a.txt").unwrap();
        let save = |handle| PickedFile::new(handle, (1 << 63) + 9, true, b"a.txt").unwrap();
        assert!(verified_file(&mut table, &open(0x0002_0001)).is_ok());
        assert!(verified_file(&mut table, &save(0x0003_0001)).is_ok());
        for wrong in [
            open(0x0001_0001), // a directory capability
            open(0x0003_0001), // more rights than an open hands out
            save(0x0002_0001), // fewer rights than a save hands out
            open(0x0009_0001), // no such handle
        ] {
            assert_eq!(
                verified_file(&mut table, &wrong),
                Err(Error::Failed(clean_slate_native_abi::status::STATUS_EACCES)),
                "{wrong:?}"
            );
        }
    }
}
