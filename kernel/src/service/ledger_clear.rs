//! #624: a request to clear the privacy ledger's kept file names reaches the audit chain.
//!
//! The audit service serves the ledger port and keeps, for gone files in an app's own folder,
//! the names they last had (#573). A person may ask it to forget them
//! (`clean_slate_native_abi::ledger::ClearNamesRequest`): only a connection whose capability
//! holds `LEDGER_CLEAR` (the `WRITE` bit on the ledger port, given by `Grant::LedgerClearer` to
//! the native shells alone) may. The audit service holds only `AUDIT_READ` and cannot write
//! the audit ring, so the kernel records each clear request when the service receives it,
//! before the receive returns, as it judges launcher requests (`launch_refusal`, #600):
//!
//! - **Refused**: a clear on a connection without `LEDGER_CLEAR`, well formed or not, is a
//!   refused use of the ledger capability for want of that right (`MissingRight`, resource the
//!   ledger port, charged to the requester). Repeats are summarised by the ring like any
//!   refusal (#504), so a client asking again and again holds one record whose count grows.
//! - **Allowed**: a well-formed clear on a connection with the right is an allowed use of the
//!   right, charged to the requester. It names neither the file nor its name: the chain records
//!   that the person cleared kept names, not what they were.
//! - A malformed clear with the right is answered as a bad request and records nothing; a
//!   query records nothing here.
//!
//! The service answers every clear by the same judgement on the same kernel-stamped rights
//! (`ClearNamesRequest::judge`), so the record and the answer cannot disagree. The judgement
//! reads only the received record: no lifecycle controller, scheduler or registry accessor is
//! taken (#521, #576), so the receive path that calls it needs nothing free.

use clean_slate_capability::Rights;
use clean_slate_capability::{AuditEvent, AuditKind, CapabilityError, HolderId, ResourceRef};
use clean_slate_native_abi::ledger::{ClearJudgement, ClearNamesRequest};
use clean_slate_native_abi::{PortRecvRecord, RecvKind};

/// The record the kernel writes for `record`, a request the audit service received from the
/// ledger port: `None` for anything but a refused or an allowed clear.
pub(crate) fn on_request(record: &PortRecvRecord) -> Option<AuditEvent> {
    if record.kind != RecvKind::Request {
        return None;
    }
    let event = |requested| {
        AuditEvent::new(
            AuditKind::Authorize,
            HolderId(record.envelope.pid),
            ResourceRef::ledger_port(),
            requested,
        )
    };
    match ClearNamesRequest::judge(&record.frame, record.envelope.rights)? {
        ClearJudgement::Refused => {
            Some(event(Rights::LEDGER_CLEAR).with_result(Err(CapabilityError::MissingRight)))
        }
        ClearJudgement::Allowed(_) => Some(event(Rights::LEDGER_CLEAR)),
        ClearJudgement::Malformed => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clean_slate_capability::{AuditOutcome, BoundedAuditLog, ResourceClass};
    use clean_slate_native_abi::ledger::{ClearScope, LedgerQuery, LedgerRequest};
    use clean_slate_native_abi::port::{TrustedEnvelope, PORT_FRAME_BYTES};
    use clean_slate_native_abi::ConnectionId;

    const MONITOR: u64 = 9;
    const SHELL: u64 = 6;
    const READ: Rights = Rights::LEDGER_READ;
    const CLEAR: Rights = Rights::LEDGER_READ.union(Rights::LEDGER_CLEAR);

    fn request(pid: u64, rights: Rights, frame: [u8; PORT_FRAME_BYTES]) -> PortRecvRecord {
        PortRecvRecord {
            kind: RecvKind::Request,
            reason: 0,
            envelope: TrustedEnvelope {
                connection: ConnectionId::new(1, 1).unwrap(),
                pid,
                domain: pid,
                instance_generation: 1,
                kernel_seq: 1,
                rights: rights.bits(),
                transfer: None,
            },
            frame,
        }
    }

    fn clear(scope: ClearScope, app: u64, object: u64) -> [u8; PORT_FRAME_BYTES] {
        ClearNamesRequest { scope, app, object }.encode()
    }

    /// A clear without the right, from the monitor's read-only capability, is a refused use of
    /// the ledger capability for want of `LEDGER_CLEAR`, charged to the requester; a malformed
    /// one too, so a bad frame is no way around the record.
    #[test]
    fn a_clear_without_the_clear_right_is_recorded_refused() {
        let mut malformed = clear(ClearScope::All, 0, 0);
        malformed[40] = 1;
        for frame in [
            clear(ClearScope::All, 0, 0),
            clear(ClearScope::App, 0x5306, 0),
            clear(ClearScope::File, 0x5306, 0x8000_0000_0000_000b),
            malformed,
        ] {
            let event = on_request(&request(MONITOR, READ, frame)).expect("recorded");
            assert_eq!(event.kind, AuditKind::Authorize);
            assert_eq!(event.actor, HolderId(MONITOR));
            assert_eq!(event.charged_holder(), HolderId(MONITOR));
            assert_eq!(event.class, ResourceClass::Ledger);
            assert_eq!(event.resource_id, ResourceRef::ledger_port().id);
            assert_eq!(event.requested, Rights::LEDGER_CLEAR);
            assert_eq!(
                event.outcome,
                AuditOutcome::from_result(Err(CapabilityError::MissingRight))
            );
            assert!(!event.is_ledger_record());
        }
    }

    /// A well-formed clear with the right is an allowed use of it, and names no file: the
    /// record of a file clear is the record of an app clear.
    #[test]
    fn a_clear_with_the_clear_right_is_recorded_allowed_without_the_file() {
        let file = on_request(&request(
            SHELL,
            CLEAR,
            clear(ClearScope::File, 0x5306, 0x8000_0000_0000_000b),
        ))
        .expect("recorded");
        assert!(file.is_allowed());
        assert_eq!(file.actor, HolderId(SHELL));
        assert_eq!(file.requested, Rights::LEDGER_CLEAR);
        assert_eq!(file.resource_id, ResourceRef::ledger_port().id);
        assert_eq!(file.handle, 0);
        let app = on_request(&request(SHELL, CLEAR, clear(ClearScope::App, 0x5306, 0)));
        assert_eq!(app, Some(file));
        let all = on_request(&request(SHELL, CLEAR, clear(ClearScope::All, 0, 0)));
        assert_eq!(all, Some(file));
    }

    /// Queries, malformed clears with the right, and client notices record nothing here.
    #[test]
    fn queries_and_notices_record_nothing() {
        let query = LedgerRequest::new(LedgerQuery::Files, 0x5306).encode();
        assert_eq!(on_request(&request(MONITOR, READ, query)), None);
        assert_eq!(on_request(&request(SHELL, CLEAR, query)), None);
        let mut malformed = clear(ClearScope::App, 0x5306, 0);
        malformed[40] = 1;
        assert_eq!(on_request(&request(SHELL, CLEAR, malformed)), None);
        let mut notice = request(MONITOR, READ, clear(ClearScope::All, 0, 0));
        notice.kind = RecvKind::ClientClosed;
        assert_eq!(on_request(&notice), None);
    }

    /// A client looping on clears it may not make holds one summarised record.
    #[test]
    fn repeated_refused_clears_fold_into_one_record() {
        let mut log = BoundedAuditLog::<16>::new();
        let record = request(MONITOR, READ, clear(ClearScope::All, 0, 0));
        for _ in 0..100 {
            log.record_event(on_request(&record).unwrap());
        }
        assert_eq!(log.held_by(HolderId(MONITOR)), 1);
        let mut out = [AuditEvent::EMPTY; 4];
        let (read, _) = log.read_from(0, &mut out);
        assert_eq!(read, 1);
        assert_eq!(out[0].count, 100);
        assert!(out[0].is_summary());
    }
}
