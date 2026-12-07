//! Open-with (#459): a person starts an app with one file attached.
//!
//! Two places may hand a file over, both driven by a person: the native shell's `open` command,
//! typed at the serial or terminal shell, and the file action of the system's file picker
//! window. Each runs in a row that holds `Grant::OpenWith`; no other process can hand anything
//! over. Four steps, each checked by the kernel:
//!
//! 1. **The stage.** The requester submits [`OBJECT_SUBOP_HAND_OVER`]: a `LOOKUP` of the file's
//!    name through its own folder capability, naming the row that is to receive it and the
//!    rights (a [`HandOverMode`]). The kernel accepts it only from the live instance of a row
//!    that holds `Grant::OpenWith`, only for a row that takes a hand-over (Documents), only
//!    for `READ` or `READ | WRITE` that the folder capability itself holds, and only through a
//!    folder directory's capability with `READ | DIRECTORY`. The storage service serves the
//!    lookup, so it confirms the file is inside that folder; when the requester polls the done
//!    request, the kernel keeps the file's id and name as the requester's staged hand-over
//!    (one per requester; a new one replaces it). Nothing is minted yet.
//! 2. **The start.** The requester asks init over the launcher port for
//!    `LauncherRequest::StartWith(name)`. Init starts the row only when it is idle, as for
//!    `Start`, and passes the requester's pid from the kernel's envelope to the kernel with the
//!    start (syscall 4, `r9`, [`LIFECYCLE_HAND_OVER_FROM_REGISTER`]). The kernel takes the
//!    requester's staged hand-over only when its target is the row being started and the
//!    requester is still the instance that staged it; otherwise nothing starts
//!    ([`LIFECYCLE_HAND_OVER_REFUSED`]). When init answers without starting anything (the row
//!    is running, busy, down or unknown, or it refused the start before asking the kernel),
//!    it discards the requester's staged hand-over instead
//!    ([`LIFECYCLE_HAND_OVER_DISCARD`]), so a stage serves one `START_WITH` at most.
//! 3. **The grant.** While the new instance's launch page is written, the kernel mints it a
//!    capability on the one file, a child of the requester's folder capability: the staged
//!    rights, attenuated to what that capability still holds (a capability that lost one mints
//!    nothing and the start fails), never `DIRECTORY`, `DELEGATE` or `INSPECT`. The page names
//!    the handle, the file's id, its name and whether it is writable
//!    ([`crate::desktop::DesktopLaunchPage::handed_over`]).
//! 4. **The record.** Once the instance is running, the kernel records a `Delegate` audit
//!    record charged to the requester, naming the file and the receiving instance, and one
//!    privacy-ledger read of the file charged to the receiving app. A start that fails after
//!    the mint revokes the capability with the instance and records the refusal instead.
//!
//! The capability reaches its file and nothing else, through the requester's folder: the
//! storage service checks the file is still inside it on every request. Revoking the parent
//! (the requester exiting) revokes it. A row that is already running gets nothing: the start
//! answers `AlreadyRunning` and init discards the staged hand-over, so a later `START_WITH`
//! without a fresh stage attaches nothing.

/// Syscall 8 (`SYSCALL_NR_CAP_OBJECT`) subop: stage a hand-over. `rsi` = the requester's folder
/// capability, `rdx` = pointer to an `ObjectSubmitAt` descriptor, `r10` = its length
/// (`OBJECT_SUBMIT_AT_BYTES`), `r8` = the receiving row's service id, `r9` = a
/// [`HandOverMode`]. The descriptor's op is `OBJECT_OP_LOOKUP`, its object the folder (the
/// capability's own folder or a store id inside it) and its payload the file's name; no
/// buffer. Returns a request id, polled with `OBJECT_SUBOP_POLL`. A poll that finds it served
/// with a file's record copies the record out, stages the hand-over and returns the record's
/// length; a folder's record, or a requester that is no longer the instance that asked, stages
/// nothing and returns `EINVAL` or `EACCES`. The submit is refused with `EACCES` from a caller
/// that is not the live instance of a row holding `Grant::OpenWith`, and `EINVAL` for another
/// op, a mode it does not know, or a row that takes no hand-over. It is refused with `EAGAIN`
/// when the request queue has no slot for the caller (#665), as `OBJECT_SUBOP_SUBMIT` is:
/// nothing is staged, and the same submit may be made again.
pub const OBJECT_SUBOP_HAND_OVER: u64 = 10;

/// Syscall 4 (`LIFECYCLE_CONTROL`) register that names the requester whose staged hand-over a
/// `Start` attaches (`r9`, the sixth argument; 0 for none). Only a `Start` may name one, and
/// only the holder of the row's lifecycle control (init). [`LIFECYCLE_HAND_OVER_REFUSED`] when
/// the requester staged none for that row or is not the instance that staged it; nothing is
/// started then. `EACCES` is a caller without that lifecycle control, as for any `Start`.
pub const LIFECYCLE_HAND_OVER_FROM_REGISTER: usize = 5;

/// Syscall 4 status: the kernel would not arm the requester's staged hand-over for this
/// `Start` (none staged, staged for another row, or the requester is not the instance that
/// staged it). The requester's staged hand-over is used up and nothing was started. Apart from
/// `EACCES`, so init tells a refused hand-over from any other refusal of the start.
pub const LIFECYCLE_HAND_OVER_REFUSED: u64 = u64::MAX - 0x459;

/// Set in syscall 4's `r9` beside the requester's pid: discard the requester's staged
/// hand-over and start nothing. Init sends it, with a `Start` of the row it was asked for (or
/// row 0 when no row has the name), after a `START_WITH` that it answered without starting
/// anything, so a stage serves at most one `START_WITH`. A stage still outlives a request when
/// the requester stages and never sends `START_WITH`, when this discard itself fails (init logs
/// `[INIT] hand-over from=N not discarded`), or when init's own grant check answers
/// `HandOverRefused` without asking the kernel; it then lasts until the requester stages again
/// or is no longer the instance that staged it. The kernel checks the caller as for the arm:
/// it must hold lifecycle control covering the row the hand-over was staged for.
/// Returns 0 (also when nothing was staged), `EACCES` for a caller without that control.
pub const LIFECYCLE_HAND_OVER_DISCARD: u64 = 1 << 63;

/// The rights a person chose for the file.
#[repr(u64)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandOverMode {
    /// `READ`: the app may read the file.
    Read = 1,
    /// `READ | WRITE`: the app may read and write the file.
    ReadWrite = 2,
}

impl HandOverMode {
    /// The mode `raw` names, if any.
    pub const fn from_u64(raw: u64) -> Option<Self> {
        match raw {
            1 => Some(Self::Read),
            2 => Some(Self::ReadWrite),
            _ => None,
        }
    }

    /// Whether the app gets `WRITE` too.
    pub const fn writable(self) -> bool {
        matches!(self, Self::ReadWrite)
    }
}

/// Most bytes of a handed-over file's name: the store's longest name.
pub const HANDED_OVER_NAME_MAX: usize = 32;

/// The file a launch page names (`DesktopLaunchPage::handed_over`): the handle the kernel
/// minted in this process's table, the file's store id, whether the handle carries `WRITE`, and
/// the file's name as the store's lookup found it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandedOver {
    pub handle: u64,
    pub object: u64,
    pub writable: bool,
    name: [u8; HANDED_OVER_NAME_MAX],
    name_len: u8,
}

impl HandedOver {
    /// `None` for a zero handle or object, or an empty or too long name.
    pub fn new(handle: u64, object: u64, writable: bool, name: &[u8]) -> Option<Self> {
        if handle == 0 || object == 0 || name.is_empty() || name.len() > HANDED_OVER_NAME_MAX {
            return None;
        }
        let mut bytes = [0u8; HANDED_OVER_NAME_MAX];
        bytes[..name.len()].copy_from_slice(name);
        Some(Self {
            handle,
            object,
            writable,
            name: bytes,
            name_len: name.len() as u8,
        })
    }

    /// The file's name.
    pub fn name(&self) -> &[u8] {
        &self.name[..usize::from(self.name_len)]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_subop_is_new_and_the_modes_are_two() {
        use crate::apps::OBJECT_SUBOP_RECORD_APP;
        use crate::object::{
            OBJECT_SUBOP_CLAIM_BOOTSTRAP_GRANT, OBJECT_SUBOP_POLL, OBJECT_SUBOP_RECORD_ACCESS,
            OBJECT_SUBOP_SERVICE_COMPLETE, OBJECT_SUBOP_SERVICE_NEXT, OBJECT_SUBOP_SUBMIT,
            OBJECT_SUBOP_SUBMIT_AT,
        };
        use crate::picker::OBJECT_SUBOP_PICK;
        for taken in [
            OBJECT_SUBOP_SUBMIT,
            OBJECT_SUBOP_POLL,
            OBJECT_SUBOP_SERVICE_NEXT,
            OBJECT_SUBOP_SERVICE_COMPLETE,
            OBJECT_SUBOP_CLAIM_BOOTSTRAP_GRANT,
            OBJECT_SUBOP_SUBMIT_AT,
            OBJECT_SUBOP_RECORD_ACCESS,
            OBJECT_SUBOP_PICK,
            OBJECT_SUBOP_RECORD_APP,
        ] {
            assert_ne!(taken, OBJECT_SUBOP_HAND_OVER);
        }
        assert_eq!(HandOverMode::from_u64(1), Some(HandOverMode::Read));
        assert_eq!(HandOverMode::from_u64(2), Some(HandOverMode::ReadWrite));
        for raw in [0, 3, u64::MAX] {
            assert_eq!(HandOverMode::from_u64(raw), None);
        }
        assert!(!HandOverMode::Read.writable() && HandOverMode::ReadWrite.writable());
        // The refusal is its own status, and the discard bit is above any pid.
        use crate::status::Status;
        assert_ne!(LIFECYCLE_HAND_OVER_REFUSED, crate::status::STATUS_EACCES);
        assert!(Status::from_raw(LIFECYCLE_HAND_OVER_REFUSED).is_none());
        assert!(LIFECYCLE_HAND_OVER_DISCARD > u64::from(u32::MAX));
    }

    #[test]
    fn a_handed_over_file_needs_a_handle_an_object_and_a_name() {
        let file = HandedOver::new(7, 9, false, b"note.txt").unwrap();
        assert_eq!(file.name(), b"note.txt");
        assert!(HandedOver::new(0, 9, false, b"a").is_none());
        assert!(HandedOver::new(7, 0, false, b"a").is_none());
        assert!(HandedOver::new(7, 9, false, b"").is_none());
        assert!(HandedOver::new(7, 9, false, &[b'a'; HANDED_OVER_NAME_MAX + 1]).is_none());
        assert!(HandedOver::new(7, 9, true, &[b'a'; HANDED_OVER_NAME_MAX]).is_some());
    }
}
