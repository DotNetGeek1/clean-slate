//! A privacy-ledger client (#410): asks the audit service, over the ledger port, which apps
//! touched which files and network destinations, and what was refused. The wire format is
//! `clean_slate_native_abi::ledger`. Connecting needs `LEDGER_READ` (`Grant::LedgerReader`).
//!
//! **Unstable:** the ledger and its rows belong to the audit service and grow with it; the task
//! monitor and the native shell are its readers.

use core::fmt::{self, Write};

use clean_slate_capability::{AuditOutcome, NetDestination, ResourceClass, LEDGER_PORT_ID};
use clean_slate_native_abi::directory::HOME_DIRECTORY_ID;
use clean_slate_native_abi::ledger::{
    ClearNamesRequest, DestinationRow, FileRow, LedgerQuery, LedgerRequest, LedgerRow,
    LedgerStatus, PageEnd, ProgramRow, RefusalRow, Seen, LEDGER_FLAG_APPS, LEDGER_FLAG_DOCUMENTS,
    LEDGER_FLAG_GONE, LEDGER_FLAG_NAME_CUT, LEDGER_FLAG_NAME_UNREAD,
};
use clean_slate_native_abi::spawn::{app_program, app_row, app_with_program};
use clean_slate_native_abi::status::{
    STATUS_EACCES, STATUS_EINVAL, STATUS_EIO, STATUS_ENOENT, STATUS_ENOSPC,
};

use crate::port::{self, Connection, Deadline, Wait, WorkSet};
use crate::{Error, Syscalls};

/// #644: how long [`Ledger::connect_waiting`] sleeps before it asks a busy port again.
pub const BUSY_RETRY_NS: u64 = 20_000_000;
/// #644: the most connects [`Ledger::connect_waiting`] makes, so it ends even if every sleep
/// ended early: with [`BUSY_RETRY_NS`], about five seconds of waiting.
pub const BUSY_TRIES: u32 = 250;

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

    /// #644: [`Self::connect`], waiting a bounded time for a busy port. The ledger port holds
    /// one connection per caller, and a closed one stays held until the audit service takes its
    /// close notice, which it cannot while it is busy writing its store or its index: a query
    /// right after another can be refused `ENOSPC` for a while. Then this sleeps on `work_set`
    /// (asked for only then; `idle` names bits nothing sets) for [`BUSY_RETRY_NS`] and tries
    /// again, at most [`BUSY_TRIES`] times in all and never past `deadline`. Without a work set,
    /// or when the port stays busy (or is full of other callers' connections), the answer is
    /// `ENOSPC`; any other refusal is returned at once.
    pub fn connect_waiting<S: Syscalls>(
        sys: &mut S,
        deadline: Deadline,
        idle: u32,
        work_set: impl FnOnce() -> Option<WorkSet>,
    ) -> Result<Self, Error> {
        let mut work_set = Some(work_set);
        let mut set = None;
        let mut tries = 0;
        loop {
            tries += 1;
            match Self::connect(sys) {
                Err(Error::Failed(STATUS_ENOSPC)) if tries < BUSY_TRIES => {}
                other => return other,
            }
            if set.is_none() {
                set = work_set.take().and_then(|make| make());
            }
            let Some(set) = set else {
                return Err(Error::Failed(STATUS_ENOSPC));
            };
            let now = port::now(sys)?;
            let mut wake = Deadline::after(now, BUSY_RETRY_NS);
            if deadline != Deadline::NEVER {
                if now >= deadline.raw() {
                    return Err(Error::Failed(STATUS_ENOSPC));
                }
                wake = wake.min(deadline);
            }
            set.sleep_until(sys, idle, wake)?;
        }
    }

    /// A ledger client over a connection the caller already holds.
    pub const fn from_connection(connection: Connection) -> Self {
        Self { connection }
    }

    /// The connection, to bind its events to a work set.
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
        row: impl FnMut(LedgerRow),
    ) -> Result<PageEnd, Error> {
        self.exchange(sys, &request.encode(), deadline, row)
    }

    /// #624: asks the audit service to clear the names it keeps for gone files; returns how
    /// many it cleared (and wrote to its index). Needs `LEDGER_CLEAR` on the caller's ledger
    /// capability (`Grant::LedgerClearer`, the native shells): without it the answer is
    /// `EACCES`, and the kernel has recorded the refusal. `ENOENT` for an app the ledger does
    /// not have, `EIO` when the ledger is not loaded or the index could not be written.
    pub fn clear_names<S: Syscalls>(
        self,
        sys: &mut S,
        request: &ClearNamesRequest,
        deadline: Deadline,
    ) -> Result<u32, Error> {
        // The answer is a page end alone; any row before it is no answer to a clear.
        let mut stray = false;
        let end = self.exchange(sys, &request.encode(), deadline, |_| stray = true)?;
        if stray {
            return Err(Error::Failed(STATUS_EINVAL));
        }
        Ok(end.matching)
    }

    /// #623: the file repeat accesses the storage service reported lost before counting them
    /// (its access ledger was full), as the ledger keeps them: no app is named for them. An
    /// audit service that does not know the query answers `EINVAL`.
    pub fn repeats_lost<S: Syscalls>(self, sys: &mut S, deadline: Deadline) -> Result<u64, Error> {
        let request = LedgerRequest::new(LedgerQuery::RepeatsLost, 0);
        // The answer is a page end alone.
        let mut stray = false;
        let end = self.exchange(sys, &request.encode(), deadline, |_| stray = true)?;
        if stray {
            return Err(Error::Failed(STATUS_EINVAL));
        }
        Ok(end.rolled)
    }

    /// Sends `frame` and reads the answer: each row to `row`, then the page end.
    fn exchange<S: Syscalls>(
        self,
        sys: &mut S,
        frame: &[u8; 64],
        deadline: Deadline,
        mut row: impl FnMut(LedgerRow),
    ) -> Result<PageEnd, Error> {
        self.connection.send(sys, frame, None, deadline)?;
        loop {
            let frame = self.connection.recv_frame(sys, Wait::Until(deadline))?;
            match LedgerRow::decode(&frame).ok_or(Error::Failed(STATUS_EINVAL))? {
                LedgerRow::End(end) => {
                    return match end.status {
                        LedgerStatus::Ok => Ok(end),
                        LedgerStatus::NoSuchApp => Err(Error::Failed(STATUS_ENOENT)),
                        LedgerStatus::Unavailable => Err(Error::Failed(STATUS_EIO)),
                        LedgerStatus::BadRequest => Err(Error::Failed(STATUS_EINVAL)),
                        LedgerStatus::Refused => Err(Error::Failed(STATUS_EACCES)),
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

// --- text -------------------------------------------------------------------------------
//
// The shell's `ledger` command and the task monitor's Access view (#411) say the same things
// the same way.

/// `FileAccess` mode names, by bit: a [`clean_slate_native_abi::ledger::FileRow`]'s `modes`
/// has bit `m` set for mode `m`.
pub const MODE_NAMES: [&str; 5] = ["read", "write", "create", "delete", "rename"];
/// One letter per mode, in [`MODE_NAMES`] order: `rwcdn`.
pub const MODE_LETTERS: [u8; 5] = *b"rwcdn";

/// The modes in `modes` as words: `write,create`, or `-` for none.
pub fn write_modes(modes: u8, f: &mut impl Write) -> fmt::Result {
    let mut first = true;
    for (bit, name) in MODE_NAMES.iter().enumerate() {
        if modes & (1 << bit) != 0 {
            if !first {
                f.write_char(',')?;
            }
            f.write_str(name)?;
            first = false;
        }
    }
    if first {
        f.write_char('-')?;
    }
    Ok(())
}

/// The modes in `modes` as five letters, `-` for a mode not used: `-wc--` for write and
/// create.
pub fn mode_letters(modes: u8) -> [u8; 5] {
    let mut out = *b"-----";
    for (bit, letter) in MODE_LETTERS.iter().enumerate() {
        if modes & (1 << bit) != 0 {
            out[bit] = *letter;
        }
    }
    out
}

/// A file row's name: `note.txt`, `Documents/plan.txt`, `(home)` for the home folder itself
/// (read when an app lists it or looks a name up in it, #509), `apps/greeter.app` for a file in
/// the apps folder and `(apps)` for that folder itself (#561). A file no longer there is shown
/// by the name and folder the ledger last saw it under (#573: `Documents/Untitled (gone)`), or
/// by its id when it never learned one (`0x8000000000000007 (gone)`); the id alone when the
/// name could not be read. A name the ledger had to cut ends in `...` (#573). A control or
/// invisible character in a name (a bidi mark, a zero-width space) is written as `\u{...}`,
/// so a name cannot move or hide what is printed around it.
pub fn write_file_name(row: &FileRow, f: &mut impl Write) -> fmt::Result {
    if row.object == HOME_DIRECTORY_ID {
        return f.write_str("(home)");
    }
    if row.object == clean_slate_native_abi::apps::APPS_DIRECTORY_ID {
        return f.write_str("(apps)");
    }
    if row.name_flags & LEDGER_FLAG_APPS != 0 {
        f.write_str("apps/")?;
    }
    if row.name_flags & LEDGER_FLAG_DOCUMENTS != 0 {
        f.write_str("Documents/")?;
    }
    let name = core::str::from_utf8(row.name()).unwrap_or("");
    let cut = if row.name_flags & LEDGER_FLAG_NAME_CUT != 0 {
        "..."
    } else {
        ""
    };
    if row.name_flags & LEDGER_FLAG_GONE != 0 && !name.is_empty() {
        write_escaped(name, f)?;
        write!(f, "{cut} (gone)")
    } else if row.name_flags & LEDGER_FLAG_GONE != 0 {
        write!(f, "{:#x} (gone)", row.object)
    } else if row.name_flags & LEDGER_FLAG_NAME_UNREAD != 0 || name.is_empty() {
        write!(f, "{:#x}", row.object)
    } else {
        write_escaped(name, f)?;
        f.write_str(cut)
    }
}

/// `name`, with each control or invisible character written as `\u{...}` (#573).
fn write_escaped(name: &str, f: &mut impl Write) -> fmt::Result {
    for c in name.chars() {
        if c.is_control() || clean_slate_graphics::protocol::clipboard::is_hidden_in_a_line(c) {
            write!(f, "\\u{{{:x}}}", u32::from(c))?;
        } else {
            f.write_char(c)?;
        }
    }
    Ok(())
}

/// A `NetDestination` encoding as `a.b.c.d:port/tcp`, or its raw value when it is not one.
pub fn write_destination(destination: u64, f: &mut impl Write) -> fmt::Result {
    match NetDestination::decode(destination) {
        Some(dest) => dest.write_to(f),
        None => write!(f, "{destination:#x}"),
    }
}

/// What a destination row names: the destination, or for a lookup the name looked up (`...`
/// after a name the ledger had to cut).
pub fn write_destination_row(row: &DestinationRow, f: &mut impl Write) -> fmt::Result {
    if !row.is_lookup() {
        return write_destination(row.destination, f);
    }
    match core::str::from_utf8(row.name()) {
        Ok(name) if !name.is_empty() => f.write_str(name)?,
        _ => f.write_str("(name)")?,
    }
    if row.name_cut {
        f.write_str("...")?;
    }
    Ok(())
}

/// For a lookup row, the first answer's address (`a.b.c.d`), if it had one.
pub fn lookup_answer(row: &DestinationRow) -> Option<[u8; 4]> {
    let address = NetDestination::decode(row.destination)?.addr;
    (row.is_lookup() && address != [0; 4]).then_some(address)
}

/// Whether a refusal was of the network policy (else of a directory, for a file, or a
/// spawned program's capability refusal).
pub const fn is_net_refusal(row: &RefusalRow) -> bool {
    row.class == ResourceClass::Network as u8 && !row.capability
}

/// What was refused: the destination, `file 0x4d0003` for a file (the ledger keeps a refused
/// file's object id only), or for a spawned program's capability refusal (#478) the class it
/// asked for and why, `console invalid-handle`.
pub fn write_refusal_target(row: &RefusalRow, f: &mut impl Write) -> fmt::Result {
    if row.capability {
        let class = ResourceClass::from_u8(row.class).map_or("?", ResourceClass::name);
        let outcome = AuditOutcome {
            tag: row.outcome_tag,
            error_code: row.error_code,
        };
        write!(f, "{class} {}", outcome.error_name())
    } else if is_net_refusal(row) {
        write_destination(row.target, f)
    } else {
        write!(f, "file {:#x}", row.target)
    }
}

/// Between a row's name and the name of a program it spawned (#478): `nsh > hostile`.
pub const PROGRAM_UNDER: &str = " > ";

/// An app word as the views show it (#478): the row id `0x5400`, or for a spawned program the
/// row id and the program number, `0x5400:2`. [`parse_app_id`] reads it back.
pub fn write_app_id(app: u64, f: &mut impl Write) -> fmt::Result {
    match app_program(app) {
        0 => write!(f, "{app:#x}"),
        program => write!(f, "{:#x}:{program}", app_row(app)),
    }
}

/// `0x5400`, `21504` or `0x5400:2` as an app word; `None` for anything else or for 0.
pub fn parse_app_id(word: &str) -> Option<u64> {
    let number = |text: &str| match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) => text.parse().ok(),
        None => None,
    };
    let app = match word.split_once(':') {
        Some((row, program)) => {
            let row = number(row).filter(|&row| row != 0 && row == app_row(row))?;
            let program = u16::try_from(number(program)?).ok().filter(|&p| p != 0)?;
            let app = app_with_program(row, program);
            (app_program(app) == program).then_some(app)?
        }
        None => number(word)?,
    };
    (app != 0).then_some(app)
}

/// After a closed summary's label (#525): the activity of the program number under a name the
/// program table no longer gives it, `nsh > hostile (closed)`.
pub const PROGRAM_CLOSED: &str = " (closed)";

/// A program's label under its row's name (`nsh > hostile`), from the name a [`ProgramRow`]
/// gives; bytes that are not printable ASCII show as `?`, and an unnamed program by its number.
/// A closed summary's name ([`ProgramRow::closed`], #525) is followed by [`PROGRAM_CLOSED`].
pub fn write_program_label(
    row_name: &str,
    program: &ProgramRow,
    f: &mut impl Write,
) -> fmt::Result {
    f.write_str(row_name)?;
    f.write_str(PROGRAM_UNDER)?;
    if program.name().is_empty() {
        write!(f, "program {}", app_program(program.app))?;
    }
    for &byte in program.name() {
        f.write_char(if byte.is_ascii_graphic() {
            char::from(byte)
        } else {
            '?'
        })?;
    }
    if program.closed {
        f.write_str(PROGRAM_CLOSED)?;
    }
    Ok(())
}

/// The order of last-seen stamps: by boot, then wall-clock stamps after monotonic ones (a
/// boot's clock comes after its first records), then by time.
pub const fn seen_key(seen: Seen) -> (u16, bool, u64) {
    (seen.boot, seen.wall, seen.ns)
}

/// Sorts `rows` newest first by `last`: the ledger answers in slot order.
pub fn newest_first<T>(rows: &mut [T], last: impl Fn(&T) -> Seen) {
    rows.sort_unstable_by_key(|row| core::cmp::Reverse(seen_key(last(row))));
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
    fn texts_name_modes_destinations_and_refusals() {
        use clean_slate_capability::NetTransport;
        use std::string::String;
        let mut modes = String::new();
        write_modes(0b0110, &mut modes).unwrap();
        assert_eq!(modes, "write,create");
        let mut none = String::new();
        write_modes(0, &mut none).unwrap();
        assert_eq!(none, "-");
        assert_eq!(&mode_letters(0b0110), b"-wc--");
        assert_eq!(&mode_letters(0b11111), b"rwcdn");
        let mut home = String::new();
        write_file_name(
            &FileRow {
                object: HOME_DIRECTORY_ID,
                ..FileRow::default()
            },
            &mut home,
        )
        .unwrap();
        assert_eq!(home, "(home)");

        let fixture = NetDestination {
            transport: NetTransport::Tcp,
            addr: [10, 77, 0, 50],
            port: 4001,
        }
        .encode();
        let mut text = String::new();
        write_destination_row(
            &DestinationRow {
                destination: fixture,
                ..DestinationRow::default()
            },
            &mut text,
        )
        .unwrap();
        assert_eq!(text, "10.77.0.50:4001/tcp");
        let mut name = [0u8; 24];
        name[..15].copy_from_slice(b"m7.fixture.test");
        let lookup = DestinationRow {
            destination: NetDestination {
                transport: NetTransport::Resolve,
                addr: [10, 77, 0, 50],
                port: 0,
            }
            .encode(),
            name,
            name_len: 15,
            name_cut: true,
            ..DestinationRow::default()
        };
        let mut text = String::new();
        write_destination_row(&lookup, &mut text).unwrap();
        assert_eq!(text, "m7.fixture.test...");
        assert_eq!(lookup_answer(&lookup), Some([10, 77, 0, 50]));

        let refused = RefusalRow {
            class: ResourceClass::Network as u8,
            target: NetDestination {
                port: 0,
                ..NetDestination::decode(fixture).unwrap()
            }
            .encode(),
            ..RefusalRow::default()
        };
        let mut text = String::new();
        write_refusal_target(&refused, &mut text).unwrap();
        assert_eq!(text, "10.77.0.50:0/tcp");
        let file = RefusalRow {
            class: ResourceClass::PersistentObject as u8,
            target: 0x4d_0003,
            ..RefusalRow::default()
        };
        let mut text = String::new();
        write_refusal_target(&file, &mut text).unwrap();
        assert_eq!(text, "file 0x4d0003");
        let capability = RefusalRow {
            class: ResourceClass::Network as u8,
            outcome_tag: AuditOutcome::TAG_DENIED,
            error_code: clean_slate_capability::CapabilityError::UnauthorizedHolder.as_u8(),
            capability: true,
            ..RefusalRow::default()
        };
        assert!(!is_net_refusal(&capability));
        let mut text = String::new();
        write_refusal_target(&capability, &mut text).unwrap();
        assert_eq!(
            text,
            std::format!(
                "network {}",
                clean_slate_capability::CapabilityError::UnauthorizedHolder.error_name()
            )
        );
    }

    #[test]
    fn app_ids_name_the_row_and_any_program_and_read_back() {
        use std::string::String;
        let id = |app| {
            let mut text = String::new();
            write_app_id(app, &mut text).unwrap();
            text
        };
        assert_eq!(id(0x5400), "0x5400");
        let hostile = app_with_program(0x5400, 2);
        assert_eq!(id(hostile), "0x5400:2");
        assert_eq!(id(u64::MAX), "0xffffffffffffffff");
        for app in [0x5400, hostile, 21504] {
            assert_eq!(parse_app_id(&id(app)), Some(app));
        }
        assert_eq!(parse_app_id("21504"), Some(0x5400));
        for junk in [
            "",
            "0",
            "0x0",
            "nsh",
            "0x5400:",
            "0x5400:0",
            ":2",
            "0x5400:70000",
            "0x1:2:3",
        ] {
            assert_eq!(parse_app_id(junk), None, "{junk:?}");
        }
        let mut label = String::new();
        write_program_label("nsh", &ProgramRow::new(hostile, b"hostile"), &mut label).unwrap();
        assert_eq!(label, "nsh > hostile");
        let mut label = String::new();
        write_program_label("0x5400", &ProgramRow::new(hostile, b""), &mut label).unwrap();
        assert_eq!(label, "0x5400 > program 2");
        // #525: a closed summary's name says so.
        let mut label = String::new();
        let closed = ProgramRow {
            closed: true,
            ..ProgramRow::new(hostile, b"a")
        };
        write_program_label("nsh", &closed, &mut label).unwrap();
        assert_eq!(label, "nsh > a (closed)");
    }

    #[test]
    fn rows_sort_newest_first() {
        let seen = |boot, ns, wall| Seen { boot, ns, wall };
        let mut rows = [
            seen(1, 50, true),
            seen(2, 5, false),
            seen(2, 1_000, true),
            seen(1, 70, true),
        ];
        newest_first(&mut rows, |row| *row);
        assert_eq!(
            rows,
            [
                seen(2, 1_000, true),
                seen(2, 5, false),
                seen(1, 70, true),
                seen(1, 50, true),
            ]
        );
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

    /// A query on a fresh connection, closed after its answer, as the shell's `ledger` does.
    fn query_and_close(sys: &mut FakeKernel, ledger: Ledger) {
        sys.server_answer_frames(&[&[end(LedgerStatus::Ok, 0, 0)]]);
        let request = LedgerRequest::new(LedgerQuery::Apps, 0);
        assert!(ledger.page(sys, &request, Deadline::NEVER, |_| {}).is_ok());
        ledger.connection().close(sys, 0).expect("close");
    }

    /// #644, the cause: the port holds one connection per caller, and a connection the caller
    /// closed stays held until the server takes its close notice. While the audit service is
    /// busy (writing its store or index), the next connect is refused `ENOSPC`: the shell's
    /// `nsh: ledger: out of space`.
    #[test]
    fn a_closed_connection_is_held_until_the_server_takes_its_notice() {
        let mut sys = FakeKernel::new();
        let first = Ledger::connect(&mut sys).expect("connect");
        query_and_close(&mut sys, first);
        assert_eq!(Ledger::connect(&mut sys), Err(Error::Failed(STATUS_ENOSPC)));
        // The server takes the notice: the next connect is accepted.
        assert!(sys.server_recv_frame().is_some());
        assert!(Ledger::connect(&mut sys).is_ok());
    }

    /// #644: a busy port is waited for, a sleep of [`BUSY_RETRY_NS`] between tries, and the
    /// connect made as soon as the server has taken the notice. The work set is asked for
    /// only when the port is busy.
    #[test]
    fn a_busy_port_is_waited_for_and_connected_to() {
        let mut sys = FakeKernel::new();
        let first = Ledger::connect(&mut sys).expect("connect");
        query_and_close(&mut sys, first);
        sys.server_takes_notices_after_waits(3);
        let set = WorkSet::create(&mut sys).expect("work set");
        let mut asked = 0;
        let ledger = Ledger::connect_waiting(&mut sys, Deadline::NEVER, 1 << 31, || {
            asked += 1;
            Some(set)
        });
        assert!(ledger.is_ok());
        assert_eq!(asked, 1);
        // The fake's clock reads 1: each sleep is until 1 + BUSY_RETRY_NS.
        assert_eq!(sys.work_set_waits(), [1 + BUSY_RETRY_NS; 3]);

        // A free port is connected to at once, and no work set is asked for.
        let mut sys = FakeKernel::new();
        let ledger = Ledger::connect_waiting(&mut sys, Deadline::NEVER, 1 << 31, || {
            panic!("no work set is needed")
        });
        assert!(ledger.is_ok());
        assert!(sys.work_set_waits().is_empty());
    }

    /// #644: the wait is bounded. A port that stays busy is `ENOSPC` after [`BUSY_TRIES`]
    /// connects even when every sleep returns at once (the fake's do), never past the
    /// deadline, and at once without a work set; any other refusal is not retried.
    #[test]
    fn a_port_that_stays_busy_is_given_up_on() {
        let busy = || {
            let mut sys = FakeKernel::new();
            let first = Ledger::connect(&mut sys).expect("connect");
            query_and_close(&mut sys, first);
            sys
        };
        let mut sys = busy();
        let set = WorkSet::create(&mut sys).expect("work set");
        assert_eq!(
            Ledger::connect_waiting(&mut sys, Deadline::NEVER, 1 << 31, || Some(set)),
            Err(Error::Failed(STATUS_ENOSPC))
        );
        assert_eq!(sys.work_set_waits().len(), BUSY_TRIES as usize - 1);

        // The fake's clock reads 1: a deadline at 1 has passed, so no sleep at all; one later
        // caps the sleep.
        let mut sys = busy();
        assert_eq!(
            Ledger::connect_waiting(&mut sys, Deadline::at(1), 1 << 31, || Some(set)),
            Err(Error::Failed(STATUS_ENOSPC))
        );
        assert!(sys.work_set_waits().is_empty());
        let mut sys = busy();
        sys.server_takes_notices_after_waits(1);
        assert!(Ledger::connect_waiting(&mut sys, Deadline::at(5), 1 << 31, || Some(set)).is_ok());
        assert_eq!(sys.work_set_waits(), [5]);

        let mut sys = busy();
        assert_eq!(
            Ledger::connect_waiting(&mut sys, Deadline::NEVER, 1 << 31, || None),
            Err(Error::Failed(STATUS_ENOSPC))
        );
        assert!(sys.work_set_waits().is_empty());

        // No audit service: refused at once, not waited for.
        let mut sys = FakeKernel::new();
        sys.server_exit();
        assert_eq!(
            Ledger::connect_waiting(&mut sys, Deadline::NEVER, 1 << 31, || panic!("no wait")),
            Err(Error::Failed(
                clean_slate_native_abi::status::STATUS_ECONNREFUSED
            ))
        );
    }

    /// #624: a clear sends its own frame and reads one page end: the names cleared, or the
    /// refusal as `EACCES`; a row before the end is no answer to a clear.
    #[test]
    fn a_clear_reads_its_count_or_its_refusal() {
        use clean_slate_native_abi::ledger::ClearScope;
        let mut sys = FakeKernel::new();
        let ledger = ledger(&mut sys);
        let request = ClearNamesRequest {
            scope: ClearScope::File,
            app: 0x5306,
            object: 0x8000_0000_0000_000b,
        };
        sys.server_post(&end(LedgerStatus::Ok, 0, 2));
        assert_eq!(
            ledger.clear_names(&mut sys, &request, Deadline::NEVER),
            Ok(2)
        );
        assert_eq!(
            ClearNamesRequest::decode(&sys.server_recv_frame().unwrap()),
            Some(request)
        );
        sys.server_post(&end(LedgerStatus::Refused, 0, 0));
        assert_eq!(
            ledger.clear_names(&mut sys, &request, Deadline::NEVER),
            Err(Error::Failed(STATUS_EACCES))
        );
        sys.server_post(&file(1));
        sys.server_post(&end(LedgerStatus::Ok, 0, 1));
        assert_eq!(
            ledger.clear_names(&mut sys, &request, Deadline::NEVER),
            Err(Error::Failed(STATUS_EINVAL))
        );
    }

    /// #623: the repeats-lost query sends its own request and reads one page end's count; a
    /// row before the end is no answer to it.
    #[test]
    fn repeats_lost_reads_the_count_of_one_page_end() {
        let mut sys = FakeKernel::new();
        let ledger = ledger(&mut sys);
        sys.server_post(
            &LedgerRow::End(PageEnd {
                rolled: 12,
                ..PageEnd::default()
            })
            .encode(),
        );
        assert_eq!(ledger.repeats_lost(&mut sys, Deadline::NEVER), Ok(12));
        let request = LedgerRequest::decode(&sys.server_recv_frame().unwrap()).unwrap();
        assert_eq!(request.query, LedgerQuery::RepeatsLost);
        sys.server_post(&end(LedgerStatus::BadRequest, 0, 0));
        assert_eq!(
            ledger.repeats_lost(&mut sys, Deadline::NEVER),
            Err(Error::Failed(STATUS_EINVAL))
        );
        sys.server_post(&file(1));
        sys.server_post(&end(LedgerStatus::Ok, 0, 1));
        assert_eq!(
            ledger.repeats_lost(&mut sys, Deadline::NEVER),
            Err(Error::Failed(STATUS_EINVAL))
        );
    }
}
