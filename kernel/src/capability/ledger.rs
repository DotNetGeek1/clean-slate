//! Privacy-ledger grants (#410): the only root grants of `Ledger` authority.
//!
//! Each audit service instance (`Grant::LedgerService`) registers the one ledger port,
//! `ResourceRef::ledger_port()`, and gets `AUDIT_READ` on it, the port's serve right. A row
//! with `Grant::LedgerReader` gets `LEDGER_READ` on it and nothing else, and (#624) one that
//! also holds `Grant::LedgerClearer` (the native shells) `LEDGER_READ | LEDGER_CLEAR`. The port has no
//! instance generation, so a reader's capability works against every audit instance, and
//! teardown (`revoke_for_holder`) removes each grant with its holder.

use clean_slate_capability::{CapabilityError, HolderId, ResourceRef, Rights};
use clean_slate_native_abi::PortParams;

use super::grant_root;

/// The ledger port's limits. A request is answered at once with at most a page of rows and
/// its end, and each connection's event queue holds a whole answer.
#[cfg_attr(not(clean_slate_system_init), allow(dead_code))]
pub(crate) const LEDGER_PORT_PARAMS: PortParams = PortParams {
    event_depth: 16,
    request_depth: 8,
    max_connections: 4,
    max_outstanding: 2,
    max_connections_per_holder: 1,
};

const _: () = assert!(LEDGER_PORT_PARAMS.validate().is_ok());
const _: () = assert!(
    LEDGER_PORT_PARAMS.event_depth as usize > clean_slate_native_abi::ledger::LEDGER_PAGE_ROWS
);

/// Only the system-init boot grants these (host tests build the module for every feature set).
#[cfg_attr(not(clean_slate_system_init), allow(dead_code))]
pub(crate) const LEDGER_SERVE_RIGHTS: Rights = Rights::AUDIT_READ;
#[cfg_attr(not(clean_slate_system_init), allow(dead_code))]
pub(crate) const LEDGER_READER_RIGHTS: Rights = Rights::LEDGER_READ;
/// #624: a `Grant::LedgerClearer` row's: it may also ask the audit service to clear kept names.
#[cfg_attr(not(clean_slate_system_init), allow(dead_code))]
pub(crate) const LEDGER_CLEARER_RIGHTS: Rights = Rights::LEDGER_READ.union(Rights::LEDGER_CLEAR);

/// Root `rights` on the ledger port; returns the handle. Host tests build this module for every
/// feature set, but only the system-init boot calls it.
#[cfg_attr(not(clean_slate_system_init), allow(dead_code))]
pub(crate) fn grant_ledger_port(holder: HolderId, rights: Rights) -> Result<u64, CapabilityError> {
    grant_root(holder, ResourceRef::ledger_port(), rights).map(|handle| handle.encode())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clean_slate_capability::ResourceClass;
    use clean_slate_native_abi::port_rights_for;

    #[test]
    fn the_audit_service_serves_and_readers_only_read() {
        let rights = port_rights_for(ResourceClass::Ledger).unwrap();
        assert_eq!(LEDGER_SERVE_RIGHTS, rights.serve);
        assert_eq!(LEDGER_READER_RIGHTS, rights.connect);
        assert!(!LEDGER_READER_RIGHTS.intersects(Rights::root_only_for(ResourceClass::Ledger)));
        assert!(!LEDGER_READER_RIGHTS.contains(Rights::AUDIT_READ));
    }

    /// #624: the reader grant stays exactly `LEDGER_READ` (the monitor's); the clearer's is
    /// that and `LEDGER_CLEAR`, which connects with the same connect right and is root-only.
    #[test]
    fn a_reader_only_reads_and_a_clearer_also_clears() {
        let rights = port_rights_for(ResourceClass::Ledger).unwrap();
        assert_eq!(LEDGER_READER_RIGHTS, Rights::LEDGER_READ);
        assert!(!LEDGER_READER_RIGHTS.contains(Rights::LEDGER_CLEAR));
        assert_eq!(
            LEDGER_CLEARER_RIGHTS,
            Rights::LEDGER_READ.union(Rights::LEDGER_CLEAR)
        );
        assert!(LEDGER_CLEARER_RIGHTS.contains(rights.connect));
        assert!(LEDGER_CLEARER_RIGHTS.is_subset_of(Rights::valid_for(ResourceClass::Ledger)));
        assert!(Rights::root_only_for(ResourceClass::Ledger).contains(Rights::LEDGER_CLEAR));
        assert!(!LEDGER_CLEARER_RIGHTS.contains(Rights::AUDIT_READ));
    }
}
