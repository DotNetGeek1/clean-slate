//! What the kernel tells the storage service about the boot (#709) and about client sessions
//! (#710), for the SlateFS commit coordinator's kernel contract (`docs/SLATEFS-CORE.md`, the
//! #544 amendment entry, item 12). Both ride syscall 8 (`SYSCALL_NR_CAP_OBJECT`) and need the
//! object service role, as every storage-service call does; no client can make or take either.
//!
//! **Boot epoch (#709).** The kernel keeps, for the life of one kernel boot, one optional
//! word: the SlateFS boot epoch the storage service reported with
//! [`OBJECT_SUBOP_REPORT_BOOT_EPOCH`] after its `start_boot` succeeded. Every storage-service
//! instance the kernel starts finds it in its bootstrap page (`StorageServiceBootstrap::boot_epoch`
//! in `clean-slate-service-fixtures`): absent while none was reported (the instance calls
//! `start_boot`), else the epoch (the instance calls `resume` with it). It is reported once per
//! kernel boot, and only a reboot clears it.
//!
//! **Session ends (#710).** A client's session is its process instance: the session number is
//! the instance generation the kernel attests as `V2Attestation::session` on every v2 request
//! the instance makes, handed out once in a kernel boot and never again in it. When a client
//! instance, one of whose v2 requests a storage-service instance took through
//! [`OBJECT_SERVICE_NEXT_SESSION_ENDS`], exits or is killed, the kernel keeps a session end for
//! it until a storage-service instance takes it and says it is done
//! ([`OBJECT_SUBOP_SESSION_END_DONE`]); an instance that exits holding one gives it back, and
//! the next instance is handed it again. A session end is handed out only after every request
//! of that session the service took was completed by it (`OBJECT_SUBOP_SERVICE_COMPLETE`
//! naming it, whatever that call returns) or its service instance exited: after the client's
//! exit no request of the session is handed to the service again, and session numbers are
//! never reused, so the service sees nothing of the session after its end. The kernel never
//! makes one for a live instance. An instance is handed each session end at most once; a later
//! instance may be handed one an earlier instance took and never said was done, so the service
//! treats one for a session it does not know as done.
//!
//! **What the storage service MUST do, which the kernel cannot check:**
//!
//! - Report the boot epoch right after `start_boot` succeeds and before its first
//!   `OBJECT_SUBOP_SERVICE_NEXT`; `resume` the epoch its bootstrap hands it, never report then.
//! - An instance that serves SlateFS sessions MUST pass `r9` = [`OBJECT_SERVICE_NEXT_SESSION_ENDS`]
//!   from its first `OBJECT_SUBOP_SERVICE_NEXT`: passing 0 escapes the epoch gate.
//! - Acknowledge a session end ([`OBJECT_SUBOP_SESSION_END_DONE`]) only after its effects are
//!   durable (the session's abandonment and the retirement of its outcome record), and as soon
//!   as they are; never rely on receiving a request to make progress on ends.
//! - Never send `OBJECT_SUBOP_SERVICE_COMPLETE` for a request it is not serving: a completion
//!   naming a request releases an ended session's wait on it, even when the kernel refuses
//!   the completion, so a stray one could hand out an end early.

/// The storage service reports the boot epoch its coordinator's `start_boot` made durable.
/// `rsi` = service role handle, `rdx` = the epoch (nonzero). Returns 0 once per kernel boot;
/// the kernel then hands that epoch to every later storage-service instance of the boot. A
/// holder without the object service role is `EACCES`; a zero epoch is `EINVAL`; any report
/// after the first accepted one (the same epoch or another, from any instance, a restarted one
/// included) is `EEXIST`. A report from an instance that already called
/// `OBJECT_SUBOP_SERVICE_NEXT` and was not refused (in either mode: it may have taken work) is
/// `EINVAL`; a refused call (`ENODATA` before the epoch, a bad `r9`) fixes nothing. Every call is
/// audited: the role check as every role use is, and a
/// refusal past it as a refused use of the role (`PolicyRefusal::InvalidRequest`).
///
/// The service reports before it takes its first request: an instance that dies between a
/// durable `start_boot` and its report has then served nothing under that epoch, and the next
/// instance, finding no epoch, calls `start_boot` again.
pub const OBJECT_SUBOP_REPORT_BOOT_EPOCH: u64 = 17;

/// The storage service is done with a session end it took
/// ([`OBJECT_SERVICE_NEXT_GOT_SESSION_END`]): `rsi` = service role handle, `rdx` = the session
/// number. The kernel forgets it. Returns 0; `EACCES` (or another capability status) without
/// the role; `EINVAL` when the caller holds no session end of that number (never taken, taken
/// by another instance, or already done). The role check is audited as every role use is.
pub const OBJECT_SUBOP_SESSION_END_DONE: u64 = 18;

/// `r9` of `OBJECT_SUBOP_SERVICE_NEXT` (`crate::object::OBJECT_SUBOP_SERVICE_NEXT`): the caller
/// takes session ends as well as requests. 0, what every service before #710 passes, takes
/// requests only and is never handed a session end; any other value is `EINVAL`. Refused with
/// `ENODATA` while no boot epoch was reported in this kernel boot: an instance that takes
/// session ends serves sessions, and it may serve them only under an epoch the kernel holds,
/// so a same-boot restart resumes it instead of starting another. An instance keeps the mode
/// of its first call that is not refused: asking in the other mode later is `EINVAL`, so an
/// instance that serves sessions is handed no request, new or requeued, before the boot has
/// an epoch. In this mode session ends go before requests; requests are never held back for
/// them.
pub const OBJECT_SERVICE_NEXT_SESSION_ENDS: u64 = 1;

/// What `OBJECT_SUBOP_SERVICE_NEXT` with [`OBJECT_SERVICE_NEXT_SESSION_ENDS`] returns when it
/// wrote a session end into the frame instead of a request (a request is 1, a stop notice 0).
/// A session end ready to hand out goes before any request.
pub const OBJECT_SERVICE_NEXT_GOT_SESSION_END: u64 = 2;

/// The frame's `op` of a session end. Neither a v1 op nor `OBJECT_OP_V2_REQUEST`: no submit
/// path takes it, and the request frame decoder (`ObjectServiceRequest::decode` in
/// `clean-slate-service-fixtures`) refuses it.
pub const OBJECT_OP_SESSION_END: u64 = 0x201;

/// The frame's `flags` of a session end.
pub const OBJECT_REQUEST_SESSION_END: u64 = 3;

/// Bytes of a [`SessionEnd`] at the start of the frame's payload.
pub const SESSION_END_BYTES: usize = 16;

/// A session end: the client holder (its pid) and the session number, as `V2Attestation`
/// named them on that session's requests. The frame carries it with request id 0 (no
/// request's), op [`OBJECT_OP_SESSION_END`], flags [`OBJECT_REQUEST_SESSION_END`], length 0,
/// and the rest of the payload zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionEnd {
    pub holder: u64,
    pub session: u64,
}

impl SessionEnd {
    pub fn encode(&self) -> [u8; SESSION_END_BYTES] {
        let mut out = [0u8; SESSION_END_BYTES];
        out[..8].copy_from_slice(&self.holder.to_le_bytes());
        out[8..].copy_from_slice(&self.session.to_le_bytes());
        out
    }

    /// `None` for a wrong length or session 0, which the kernel never ends.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != SESSION_END_BYTES {
            return None;
        }
        let word = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
        let (holder, session) = (word(0), word(8));
        (session != 0).then_some(Self { holder, session })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_subops_take_no_number_in_use() {
        use crate::object::{
            OBJECT_SUBOP_CLAIM_BOOTSTRAP_GRANT, OBJECT_SUBOP_POLL, OBJECT_SUBOP_RECORD_ACCESS,
            OBJECT_SUBOP_REPORT_REPEATS_LOST, OBJECT_SUBOP_SERVICE_COMPLETE,
            OBJECT_SUBOP_SERVICE_NEXT, OBJECT_SUBOP_SUBMIT, OBJECT_SUBOP_SUBMIT_AT,
        };
        use crate::storage_v2::OBJECT_SUBOP_SUBMIT_V2;
        let taken = [
            OBJECT_SUBOP_SUBMIT,
            OBJECT_SUBOP_POLL,
            OBJECT_SUBOP_SERVICE_NEXT,
            OBJECT_SUBOP_SERVICE_COMPLETE,
            OBJECT_SUBOP_CLAIM_BOOTSTRAP_GRANT,
            OBJECT_SUBOP_SUBMIT_AT,
            OBJECT_SUBOP_RECORD_ACCESS,
            crate::picker::OBJECT_SUBOP_PICK,
            crate::apps::OBJECT_SUBOP_RECORD_APP,
            crate::handover::OBJECT_SUBOP_HAND_OVER,
            OBJECT_SUBOP_REPORT_REPEATS_LOST,
            OBJECT_SUBOP_SUBMIT_V2,
        ];
        for subop in [
            OBJECT_SUBOP_REPORT_BOOT_EPOCH,
            OBJECT_SUBOP_SESSION_END_DONE,
        ] {
            assert!(!taken.contains(&subop));
        }
        assert_eq!(OBJECT_SUBOP_REPORT_BOOT_EPOCH, 17);
        assert_eq!(OBJECT_SUBOP_SESSION_END_DONE, 18);
    }

    /// #710: a session end's frame is no request's: its op is no v1 op and not the v2 one, its
    /// flags are neither staged nor v2, and `SERVICE_NEXT` says so in its return value too.
    #[test]
    fn a_session_end_is_marked_apart_from_every_request() {
        use crate::object::{
            OBJECT_OP_COMMIT, OBJECT_OP_CREATE_FILE, OBJECT_OP_CREATE_FOLDER, OBJECT_OP_DELETE,
            OBJECT_OP_LIST, OBJECT_OP_LOOKUP, OBJECT_OP_OPEN_FOLDER, OBJECT_OP_READ,
            OBJECT_OP_READ_AT, OBJECT_OP_REMOVE, OBJECT_OP_RENAME, OBJECT_OP_TRUNCATE,
            OBJECT_OP_WRITE, OBJECT_OP_WRITE_AT,
        };
        use crate::storage_v2::{OBJECT_OP_V2_REQUEST, OBJECT_REQUEST_V2};
        for op in [
            OBJECT_OP_READ,
            OBJECT_OP_WRITE,
            OBJECT_OP_DELETE,
            OBJECT_OP_READ_AT,
            OBJECT_OP_WRITE_AT,
            OBJECT_OP_TRUNCATE,
            OBJECT_OP_COMMIT,
            OBJECT_OP_CREATE_FOLDER,
            OBJECT_OP_CREATE_FILE,
            OBJECT_OP_LOOKUP,
            OBJECT_OP_LIST,
            OBJECT_OP_RENAME,
            OBJECT_OP_REMOVE,
            OBJECT_OP_OPEN_FOLDER,
            OBJECT_OP_V2_REQUEST,
        ] {
            assert_ne!(op, OBJECT_OP_SESSION_END);
        }
        // 1 is `OBJECT_REQUEST_STAGED` (`clean-slate-service-fixtures`).
        for flags in [0, 1, OBJECT_REQUEST_V2] {
            assert_ne!(flags, OBJECT_REQUEST_SESSION_END);
        }
        assert!(![0, 1].contains(&OBJECT_SERVICE_NEXT_GOT_SESSION_END));
    }

    #[test]
    fn a_session_end_round_trips_and_session_zero_is_none() {
        let end = SessionEnd {
            holder: 61,
            session: 0x1_0000_0003,
        };
        assert_eq!(SessionEnd::decode(&end.encode()), Some(end));
        let zero = SessionEnd {
            holder: 61,
            session: 0,
        };
        assert_eq!(SessionEnd::decode(&zero.encode()), None);
        assert_eq!(SessionEnd::decode(&end.encode()[..15]), None);
    }
}
