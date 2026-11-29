//! A privacy-ledger client (#410): asks the audit service, over the ledger port, which apps
//! touched which files and network destinations, and what was refused. The wire format is
//! `clean_slate_native_abi::ledger`. Connecting needs `LEDGER_READ` (`Grant::LedgerReader`).

use clean_slate_capability::{ResourceClass, LEDGER_PORT_ID};
use clean_slate_native_abi::ledger::{
    LedgerQuery, LedgerRequest, LedgerRow, LedgerStatus, PageEnd,
};
use clean_slate_native_abi::status::{STATUS_EINVAL, STATUS_EIO, STATUS_ENOENT};

use crate::port::{Connection, Deadline, Wait};
use crate::{Error, Syscalls};

/// The client end of the caller's connection to the ledger port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ledger {
    connection: Connection,
}

impl Ledger {
    /// Connects with the caller's `LEDGER_READ` capability on the ledger port. A caller
    /// without one is refused (`EACCES`); with no audit service serving, `ECONNREFUSED`.
    pub fn connect<S: Syscalls>(sys: &mut S) -> Result<Self, Error> {
        Connection::connect(sys, ResourceClass::Ledger, LEDGER_PORT_ID).map(Self::from_connection)
    }

    pub const fn from_connection(connection: Connection) -> Self {
        Self { connection }
    }

    pub const fn connection(self) -> Connection {
        self.connection
    }

    /// Asks for one page and hands each row to `row`; returns the page's end. A page the
    /// service could not answer is an error: `ENOENT` for an app the ledger does not have,
    /// `EIO` when the ledger is not loaded, `EINVAL` for a request it refused.
    pub fn page<S: Syscalls>(
        self,
        sys: &mut S,
        request: &LedgerRequest,
        deadline: Deadline,
        mut row: impl FnMut(LedgerRow),
    ) -> Result<PageEnd, Error> {
        self.connection
            .send(sys, &request.encode(), None, deadline)?;
        loop {
            let frame = self.connection.recv_frame(sys, Wait::Until(deadline))?;
            match LedgerRow::decode(&frame).ok_or(Error::Failed(STATUS_EINVAL))? {
                LedgerRow::End(end) => {
                    return match end.status {
                        LedgerStatus::Ok => Ok(end),
                        LedgerStatus::NoSuchApp => Err(Error::Failed(STATUS_ENOENT)),
                        LedgerStatus::Unavailable => Err(Error::Failed(STATUS_EIO)),
                        LedgerStatus::BadRequest => Err(Error::Failed(STATUS_EINVAL)),
                    };
                }
                other => row(other),
            }
        }
    }

    /// Every row `query` lists for `app` (ignored for [`LedgerQuery::Apps`]) last seen at or
    /// after `since_unix_ns` (0 for all), page by page; returns the last page's end.
    pub fn each<S: Syscalls>(
        self,
        sys: &mut S,
        query: LedgerQuery,
        app: u64,
        since_unix_ns: u64,
        deadline: Deadline,
        mut row: impl FnMut(LedgerRow),
    ) -> Result<PageEnd, Error> {
        let mut request = LedgerRequest {
            query,
            cursor: 0,
            app,
            since_unix_ns,
        };
        loop {
            let end = self.page(sys, &request, deadline, &mut row)?;
            if end.next == 0 || end.next <= request.cursor {
                return Ok(end);
            }
            request.cursor = end.next;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::FakeKernel;
    use clean_slate_native_abi::ledger::FileRow;
    use std::vec::Vec;

    /// The fake kernel's one port stands in for the ledger port.
    fn ledger(sys: &mut FakeKernel) -> Ledger {
        let id = sys.resource_id();
        Ledger::from_connection(
            Connection::connect(sys, ResourceClass::Graphics, id).expect("connect"),
        )
    }

    fn file(object: u64) -> [u8; 64] {
        LedgerRow::File(FileRow {
            object,
            ..FileRow::default()
        })
        .encode()
    }

    fn end(status: LedgerStatus, next: u32, matching: u32) -> [u8; 64] {
        LedgerRow::End(PageEnd {
            status,
            next,
            matching,
            rolled: 0,
        })
        .encode()
    }

    #[test]
    fn each_follows_the_cursor_to_the_last_page() {
        let mut sys = FakeKernel::new();
        let ledger = ledger(&mut sys);
        // Two pages, queued ahead: the client reads each up to its end, then asks again.
        sys.server_post(&file(1));
        sys.server_post(&file(2));
        sys.server_post(&end(LedgerStatus::Ok, 2, 3));
        sys.server_post(&file(3));
        sys.server_post(&end(LedgerStatus::Ok, 0, 3));
        let mut objects = Vec::new();
        let last = ledger
            .each(
                &mut sys,
                LedgerQuery::Files,
                0x5400,
                7,
                Deadline::NEVER,
                |row| {
                    if let LedgerRow::File(file) = row {
                        objects.push(file.object);
                    }
                },
            )
            .expect("pages");
        assert_eq!(objects, [1, 2, 3]);
        assert_eq!((last.next, last.matching), (0, 3));
        let first = LedgerRequest::decode(&sys.server_recv_frame().unwrap()).unwrap();
        let second = LedgerRequest::decode(&sys.server_recv_frame().unwrap()).unwrap();
        assert_eq!(
            (first.query, first.app, first.since_unix_ns, first.cursor),
            (LedgerQuery::Files, 0x5400, 7, 0)
        );
        assert_eq!(second.cursor, 2);
        assert_eq!(sys.server_recv_frame(), None);
    }

    #[test]
    fn a_status_is_an_error() {
        let mut sys = FakeKernel::new();
        let ledger = ledger(&mut sys);
        sys.server_post(&end(LedgerStatus::NoSuchApp, 0, 0));
        let request = LedgerRequest::new(LedgerQuery::Refusals, 9);
        assert_eq!(
            ledger.page(&mut sys, &request, Deadline::NEVER, |_| {}),
            Err(Error::Failed(STATUS_ENOENT))
        );
        sys.server_post(&end(LedgerStatus::Ok, 0, 0));
        assert!(ledger
            .page(&mut sys, &request, Deadline::NEVER, |_| {})
            .is_ok());
    }
}
