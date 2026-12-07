//! The file picker (#458): how an app with no storage grant is handed one file the user picked.
//!
//! Three parties take part, and the kernel checks each step:
//!
//! 1. **The request.** An app asks the compositor for a picker (`PickerOpen` in the graphics
//!    protocol). The compositor accepts it only from the client whose surface has keyboard
//!    focus, only when no other pick is in progress, and asks the kernel to open a pick session
//!    with [`crate::port::PORT_OP_PICK_BEGIN`]. The kernel checks the caller is the live
//!    graphics server, that the requester is one of its clients, and that the live instance of
//!    the manifest row whose image is the file picker is another; it records the session and
//!    answers with the picker's pid, which the compositor tells to open its window.
//! 2. **The pick.** The picker lists home through its own folder capability. When the person
//!    picks a file (open) or types a new name (save), it submits [`OBJECT_SUBOP_PICK`]: a
//!    `LOOKUP` (open) or `CREATE_FILE` (save) through that capability, naming the folder and
//!    the name, and the session's serial (#615: the one its `PickerBegin` quoted). The kernel
//!    accepts it only from the session's picker instance, in the session's mode, for that
//!    serial, once per session.
//! 3. **The grant.** The storage service serves the lookup or create as usual, so it confirms
//!    the file is inside the picker's folder. When the picker polls the done request, the
//!    kernel mints the requester a capability on that one file, as a child of the picker's
//!    folder capability: `READ` for open, `READ | WRITE` for save, attenuated to what the
//!    picker's capability holds, never `DIRECTORY` or `DELEGATE`. It records a `Delegate`
//!    audit record (actor the picker, subject the requester) and one privacy-ledger file access
//!    record charged to the requester, with the app the kernel attested for it: a read for
//!    open, a create for save. The poll returns the requester's handle to the picker, which
//!    passes it, with the file's id and name, back through the compositor (`PickerDone`).
//!
//! The session ends at the grant, or when the compositor ends it
//! ([`crate::port::PORT_OP_PICK_END`]): cancel, or either side leaving.

/// Open an existing file: the app gets `READ` on it.
pub const PICK_MODE_OPEN: u64 = 1;
/// Save to a new file the person names in the picker: the app gets `READ | WRITE` on it.
pub const PICK_MODE_SAVE: u64 = 2;

/// Syscall 8 (`SYSCALL_NR_CAP_OBJECT`) subop: the file picker submits the pick. `rsi` = the
/// picker's folder capability, `rdx` = pointer to an `ObjectSubmitAt` descriptor, `r10` = its
/// length (`OBJECT_SUBMIT_AT_BYTES`), `r8` = the pick's serial (#615: the session serial its
/// `PickerBegin` quoted, nonzero and 32 bits), `r9` = 0. The descriptor's op is
/// `OBJECT_OP_LOOKUP` for an open session and `OBJECT_OP_CREATE_FILE` for a save session, its
/// object the folder (the capability's own folder or a store id inside it) and its payload the
/// file's name; no buffer. Returns a request id, polled with `OBJECT_SUBOP_POLL`. A poll that
/// finds it served with a file's record copies the record out and returns the handle the
/// kernel minted in the requester's table; nothing is minted for a folder, a refused request
/// or a session that ended. `EACCES` from a caller that is not the open session's picker, a
/// second submit in one session, or a serial that is not the open session's (a pick of an
/// earlier session, which uses none of the open session's tries); `EINVAL` for an op that does
/// not match the session's mode, for a malformed serial, or for a nonzero `r9`. `EAGAIN` when
/// the request queue has no slot for the caller (#665), as `OBJECT_SUBOP_SUBMIT` is: no slot
/// taken, and the session is left open for another try, as for any refused pick submit.
pub const OBJECT_SUBOP_PICK: u64 = 8;

/// Syscall 10 (`SYSCALL_NR_CAP_DELEGATE`) subop that lists the caller's own capabilities (the
/// kernel's `DELEGATE_OP_LIST`): `rsi` = cursor (0 to start), `rdx` = pointer to 32 bytes the
/// kernel fills with the next live capability's handle, resource class, rights bits and
/// delegation depth (four `u64`). Returns the next cursor, or 0 when there are no more. An app
/// checks a picked handle with it (`clean_slate_runtime::picker::verified_file`).
pub const CAPABILITY_LIST_OP: u64 = 2;

/// The mode word of [`crate::port::PORT_OP_PICK_BEGIN`], if it is one.
pub const fn is_pick_mode(mode: u64) -> bool {
    mode == PICK_MODE_OPEN || mode == PICK_MODE_SAVE
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::object::{
        OBJECT_SUBOP_CLAIM_BOOTSTRAP_GRANT, OBJECT_SUBOP_POLL, OBJECT_SUBOP_RECORD_ACCESS,
        OBJECT_SUBOP_SERVICE_COMPLETE, OBJECT_SUBOP_SERVICE_NEXT, OBJECT_SUBOP_SUBMIT,
        OBJECT_SUBOP_SUBMIT_AT,
    };

    #[test]
    fn the_pick_subop_is_new_and_the_modes_are_two() {
        for taken in [
            OBJECT_SUBOP_SUBMIT,
            OBJECT_SUBOP_POLL,
            OBJECT_SUBOP_SERVICE_NEXT,
            OBJECT_SUBOP_SERVICE_COMPLETE,
            OBJECT_SUBOP_CLAIM_BOOTSTRAP_GRANT,
            OBJECT_SUBOP_SUBMIT_AT,
            OBJECT_SUBOP_RECORD_ACCESS,
        ] {
            assert_ne!(taken, OBJECT_SUBOP_PICK);
        }
        assert!(is_pick_mode(PICK_MODE_OPEN) && is_pick_mode(PICK_MODE_SAVE));
        assert!(!is_pick_mode(0) && !is_pick_mode(3));
    }
}
