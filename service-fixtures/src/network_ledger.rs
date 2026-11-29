//! #408 privacy ledger, network side: which destinations each app reached, and which names it
//! looked up, as the network service reports them to the audit ring (`NET_SUBOP_AUDIT_ACCESS`).
//!
//! An app is the caller's kernel-attested identity, `TrustedCaller::domain` (#221 stage E). The
//! table keeps, per boot of the service, one entry per (app, destination) and one per (app,
//! name), and reports:
//!
//! - a `Connected` (or `Accepted`) record the first time the app reaches a destination; later
//!   connections to it add to the entry and report nothing when they open;
//! - a `Closed` record for the connections that have closed since the entry's last report, with
//!   how many there were and the application bytes they moved, at most once per
//!   [`NetLedger::new`] interval per entry ([`NetLedger::pump`]), when the client that last
//!   used the entry exits, and when the service stops ([`NetLedger::flush_all`]);
//! - a `Lookup` record (with its name) the first time the app looks a name up, and a later one
//!   for the repeats, on the same schedule as `Closed`.
//!
//! Everything is bounded: [`LEDGER_DESTINATIONS`] and [`LEDGER_NAMES`] entries, at most
//! [`LEDGER_PER_APP`] and [`LEDGER_NAMES_PER_APP`] of them per app, so one app cannot take the
//! others' room. To make room the table reports and drops the app's own oldest idle entry (its
//! next connection there is reported as new), or, with none, any app's oldest idle entry. With
//! no idle entry at all the access goes ahead unmerged: its records are sent at once, and
//! [`NetLedger::untracked`] counts it. Recording never refuses an access.

use clean_slate_capability::access::NET_NAME_CHUNK_BYTES;
use clean_slate_capability::{
    NetAccessPhase, NetCloseBytes, NetDestination, NetLookup, NetTransport,
};
use clean_slate_network::limits::MAX_SESSIONS;
use clean_slate_network::protocol::TrustedCaller;

use crate::network_transport::NetAccessReport;

/// Destinations the table follows at once.
pub const LEDGER_DESTINATIONS: usize = 64;
/// Destinations one app may hold of [`LEDGER_DESTINATIONS`].
pub const LEDGER_PER_APP: usize = 16;
/// Names the table follows at once.
pub const LEDGER_NAMES: usize = 16;
/// Names one app may hold of [`LEDGER_NAMES`].
pub const LEDGER_NAMES_PER_APP: usize = 4;
/// The longest name the table records.
pub const LEDGER_NAME_MAX_BYTES: usize = 253;

const _: () = assert!(NET_NAME_CHUNK_BYTES * 16 >= LEDGER_NAME_MAX_BYTES);

/// One report for the audit ring: the wire report and, for a lookup, its name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LedgerReport<'a> {
    pub report: NetAccessReport,
    pub name: &'a [u8],
}

impl LedgerReport<'_> {
    pub fn phase(&self) -> Option<NetAccessPhase> {
        NetAccessPhase::from_u8(self.report.phase)
    }
}

#[derive(Clone, Copy)]
struct Destination {
    app: u64,
    dest: NetDestination,
    /// The client charged with the next report: the last to open or close a connection here.
    /// `None` once it exited with nothing left to report.
    reporter: Option<TrustedCaller>,
    open: u32,
    /// Closed since the last report, and what they moved.
    closed: u32,
    bytes: NetCloseBytes,
    last_report: u64,
}

#[derive(Clone, Copy)]
struct Session {
    caller: TrustedCaller,
    /// The entry it counts in, or, untracked, its own destination.
    entry: Option<usize>,
    dest: NetDestination,
    bytes: NetCloseBytes,
}

#[derive(Clone, Copy)]
struct Name {
    app: u64,
    name: [u8; LEDGER_NAME_MAX_BYTES],
    len: u8,
    reporter: Option<TrustedCaller>,
    /// Lookups since the last report, and the latest answer.
    pending: u32,
    answers: u8,
    first: [u8; 4],
    last_report: u64,
}

impl Name {
    fn bytes(&self) -> &[u8] {
        &self.name[..usize::from(self.len)]
    }
}

/// The per-boot ledger table (fixed size, no heap).
pub struct NetLedger {
    destinations: [Option<Destination>; LEDGER_DESTINATIONS],
    sessions: [Option<Session>; MAX_SESSIONS as usize],
    names: [Option<Name>; LEDGER_NAMES],
    interval: u64,
    untracked: u32,
}

impl NetLedger {
    /// `interval`: the shortest time, in the caller's ticks, between two reports of an entry.
    pub const fn new(interval: u64) -> Self {
        Self {
            destinations: [None; LEDGER_DESTINATIONS],
            sessions: [None; MAX_SESSIONS as usize],
            names: [None; LEDGER_NAMES],
            interval,
            untracked: 0,
        }
    }

    /// Accesses that found no room in the table and were reported unmerged.
    pub const fn untracked(&self) -> u32 {
        self.untracked
    }

    /// `caller`'s session `session` connected to `dest` (a TCP or UDP destination), or, as an
    /// accepted connection, a [`NetTransport::TcpListen`] destination (peer address, local
    /// port). A session that was already connected is closed first.
    pub fn opened(
        &mut self,
        caller: TrustedCaller,
        session: u32,
        dest: NetDestination,
        now: u64,
        report: &mut impl FnMut(LedgerReport<'_>),
    ) {
        let Some(slot) = self
            .sessions
            .get(session as usize)
            .map(|_| session as usize)
        else {
            return;
        };
        if self.sessions[slot].is_some() {
            self.closed(session, now, report);
        }
        let phase = if dest.transport == NetTransport::TcpListen {
            NetAccessPhase::Accepted
        } else {
            NetAccessPhase::Connected
        };
        let opening = |caller: TrustedCaller| LedgerReport {
            report: NetAccessReport {
                pid: caller.pid,
                generation: caller.instance_generation,
                resource: dest.encode(),
                detail: 0,
                count: 1,
                phase: phase as u8,
            },
            name: &[],
        };
        let app = caller.domain;
        let entry = match self.find_destination(app, dest) {
            Some(index) => Some(index),
            None => {
                let index = self.room_for_destination(app, now, report);
                if let Some(index) = index {
                    self.destinations[index] = Some(Destination {
                        app,
                        dest,
                        reporter: Some(caller),
                        open: 0,
                        closed: 0,
                        bytes: NetCloseBytes::default(),
                        last_report: now,
                    });
                } else {
                    self.untracked = self.untracked.saturating_add(1);
                }
                report(opening(caller));
                index
            }
        };
        if let Some(entry) = entry.and_then(|index| self.destinations[index].as_mut()) {
            entry.open = entry.open.saturating_add(1);
            entry.reporter = Some(caller);
        }
        self.sessions[slot] = Some(Session {
            caller,
            entry,
            dest,
            bytes: NetCloseBytes::default(),
        });
    }

    /// Application bytes `session` sent (accepted by a `Send`).
    pub fn sent(&mut self, session: u32, bytes: u32) {
        if let Some(Some(session)) = self.sessions.get_mut(session as usize) {
            session.bytes.bytes_out = session.bytes.bytes_out.saturating_add(bytes);
        }
    }

    /// Application bytes `session` received (returned by a `Receive`).
    pub fn received(&mut self, session: u32, bytes: u32) {
        if let Some(Some(session)) = self.sessions.get_mut(session as usize) {
            session.bytes.bytes_in = session.bytes.bytes_in.saturating_add(bytes);
        }
    }

    /// `session` closed (or its owner exited, or the service is stopping). Nothing is reported
    /// for it until its entry's next report, unless it has no entry.
    pub fn closed(&mut self, session: u32, now: u64, report: &mut impl FnMut(LedgerReport<'_>)) {
        let Some(Some(closed)) = self.sessions.get_mut(session as usize).map(Option::take) else {
            return;
        };
        let Some(index) = closed.entry else {
            report(close_report(closed.caller, closed.dest, 1, closed.bytes));
            return;
        };
        let Some(entry) = self.destinations[index].as_mut() else {
            return;
        };
        let fits = |sum: u32, add: u32| sum.checked_add(add).is_some();
        if entry.closed > 0
            && !(fits(entry.bytes.bytes_in, closed.bytes.bytes_in)
                && fits(entry.bytes.bytes_out, closed.bytes.bytes_out))
        {
            // Report what the entry holds rather than let its sums saturate.
            Self::report_destination(entry, now, report);
        }
        entry.open = entry.open.saturating_sub(1);
        entry.closed = entry.closed.saturating_add(1);
        entry.bytes.bytes_in = entry.bytes.bytes_in.saturating_add(closed.bytes.bytes_in);
        entry.bytes.bytes_out = entry.bytes.bytes_out.saturating_add(closed.bytes.bytes_out);
        entry.reporter = Some(closed.caller);
    }

    /// `caller` looked `name` up through the service's resolver: `answers` addresses came back,
    /// the first `first` (0.0.0.0 for none). A name longer than [`LEDGER_NAME_MAX_BYTES`], or
    /// empty, is not recorded.
    pub fn looked_up(
        &mut self,
        caller: TrustedCaller,
        name: &[u8],
        answers: u8,
        first: [u8; 4],
        now: u64,
        report: &mut impl FnMut(LedgerReport<'_>),
    ) {
        if name.is_empty() || name.len() > LEDGER_NAME_MAX_BYTES {
            return;
        }
        let app = caller.domain;
        if let Some(entry) = self
            .names
            .iter_mut()
            .flatten()
            .find(|entry| entry.app == app && entry.bytes() == name)
        {
            entry.pending = entry.pending.saturating_add(1);
            entry.answers = answers;
            entry.first = first;
            entry.reporter = Some(caller);
            return;
        }
        let mut entry = Name {
            app,
            name: [0; LEDGER_NAME_MAX_BYTES],
            len: name.len() as u8,
            reporter: Some(caller),
            pending: 1,
            answers,
            first,
            last_report: now,
        };
        entry.name[..name.len()].copy_from_slice(name);
        Self::report_name(&mut entry, now, report);
        match self.room_for_name(app, now, report) {
            Some(index) => self.names[index] = Some(entry),
            None => self.untracked = self.untracked.saturating_add(1),
        }
    }

    /// Reports every entry with something to report whose interval has passed.
    pub fn pump(&mut self, now: u64, report: &mut impl FnMut(LedgerReport<'_>)) {
        let interval = self.interval;
        for entry in self.destinations.iter_mut().flatten() {
            if entry.closed > 0 && now.saturating_sub(entry.last_report) >= interval {
                Self::report_destination(entry, now, report);
            }
        }
        for entry in self.names.iter_mut().flatten() {
            if entry.pending > 0 && now.saturating_sub(entry.last_report) >= interval {
                Self::report_name(entry, now, report);
            }
        }
    }

    /// When [`Self::pump`] next has something to report.
    pub fn next_deadline(&self) -> Option<u64> {
        let destinations = self
            .destinations
            .iter()
            .flatten()
            .filter(|entry| entry.closed > 0)
            .map(|entry| entry.last_report);
        let names = self
            .names
            .iter()
            .flatten()
            .filter(|entry| entry.pending > 0)
            .map(|entry| entry.last_report);
        destinations
            .chain(names)
            .min()
            .map(|last| last.saturating_add(self.interval))
    }

    /// `caller` exited: its sessions close, and what it was charged with is reported now,
    /// while the kernel still counts it as a client of the service.
    pub fn holder_exit(
        &mut self,
        caller: TrustedCaller,
        now: u64,
        report: &mut impl FnMut(LedgerReport<'_>),
    ) {
        for session in 0..MAX_SESSIONS {
            if self.sessions[session as usize].is_some_and(|s| s.caller == caller) {
                self.closed(session, now, report);
            }
        }
        for entry in self.destinations.iter_mut().flatten() {
            if entry.reporter == Some(caller) {
                if entry.closed > 0 {
                    Self::report_destination(entry, now, report);
                }
                entry.reporter = None;
            }
        }
        for entry in self.names.iter_mut().flatten() {
            if entry.reporter == Some(caller) {
                if entry.pending > 0 {
                    Self::report_name(entry, now, report);
                }
                entry.reporter = None;
            }
        }
    }

    /// The service is stopping (#374): every session closes and everything is reported.
    pub fn flush_all(&mut self, now: u64, report: &mut impl FnMut(LedgerReport<'_>)) {
        for session in 0..MAX_SESSIONS {
            self.closed(session, now, report);
        }
        for entry in self.destinations.iter_mut().flatten() {
            if entry.closed > 0 {
                Self::report_destination(entry, now, report);
            }
        }
        for entry in self.names.iter_mut().flatten() {
            if entry.pending > 0 {
                Self::report_name(entry, now, report);
            }
        }
    }

    fn find_destination(&self, app: u64, dest: NetDestination) -> Option<usize> {
        self.destinations
            .iter()
            .position(|entry| entry.is_some_and(|e| e.app == app && e.dest == dest))
    }

    /// A free slot for a new entry of `app`'s, reporting and dropping an idle one if need be.
    fn room_for_destination(
        &mut self,
        app: u64,
        now: u64,
        report: &mut impl FnMut(LedgerReport<'_>),
    ) -> Option<usize> {
        let held = self
            .destinations
            .iter()
            .flatten()
            .filter(|e| e.app == app)
            .count();
        let free = self.destinations.iter().position(Option::is_none);
        let victim = if held >= LEDGER_PER_APP {
            self.oldest_idle_destination(|e| e.app == app)
        } else if free.is_none() {
            self.oldest_idle_destination(|_| true)
        } else {
            return free;
        };
        let index = victim?;
        if let Some(entry) = self.destinations[index].as_mut() {
            if entry.closed > 0 {
                Self::report_destination(entry, now, report);
            }
        }
        self.destinations[index] = None;
        Some(index)
    }

    fn oldest_idle_destination(&self, pick: impl Fn(&Destination) -> bool) -> Option<usize> {
        self.destinations
            .iter()
            .enumerate()
            .filter_map(|(index, entry)| entry.map(|e| (index, e)))
            .filter(|(_, e)| e.open == 0 && pick(e))
            .min_by_key(|(_, e)| e.last_report)
            .map(|(index, _)| index)
    }

    fn room_for_name(
        &mut self,
        app: u64,
        now: u64,
        report: &mut impl FnMut(LedgerReport<'_>),
    ) -> Option<usize> {
        let held = self.names.iter().flatten().filter(|e| e.app == app).count();
        let free = self.names.iter().position(Option::is_none);
        let victim = match (held >= LEDGER_NAMES_PER_APP, free) {
            (false, Some(free)) => return Some(free),
            (true, _) => self.oldest_name(|e| e.app == app),
            (false, None) => self.oldest_name(|_| true),
        };
        let index = victim?;
        if let Some(entry) = self.names[index].as_mut() {
            if entry.pending > 0 {
                Self::report_name(entry, now, report);
            }
        }
        self.names[index] = None;
        Some(index)
    }

    fn oldest_name(&self, pick: impl Fn(&Name) -> bool) -> Option<usize> {
        self.names
            .iter()
            .enumerate()
            .filter_map(|(index, entry)| entry.as_ref().map(|e| (index, e)))
            .filter(|(_, e)| pick(e))
            .min_by_key(|(_, e)| e.last_report)
            .map(|(index, _)| index)
    }

    fn report_destination(
        entry: &mut Destination,
        now: u64,
        report: &mut impl FnMut(LedgerReport<'_>),
    ) {
        if let Some(caller) = entry.reporter {
            report(close_report(caller, entry.dest, entry.closed, entry.bytes));
        }
        entry.closed = 0;
        entry.bytes = NetCloseBytes::default();
        entry.last_report = now;
    }

    fn report_name(entry: &mut Name, now: u64, report: &mut impl FnMut(LedgerReport<'_>)) {
        if let Some(caller) = entry.reporter {
            let detail = NetLookup {
                name_len: entry.len,
                record_type: NetLookup::TYPE_A,
                answers: entry.answers,
            };
            report(LedgerReport {
                report: NetAccessReport {
                    pid: caller.pid,
                    generation: caller.instance_generation,
                    resource: NetDestination {
                        addr: entry.first,
                        ..NetDestination::RESOLVE
                    }
                    .encode(),
                    detail: detail.encode(),
                    count: entry.pending,
                    phase: NetAccessPhase::Lookup as u8,
                },
                name: entry.bytes(),
            });
        }
        entry.pending = 0;
        entry.last_report = now;
    }
}

fn close_report(
    caller: TrustedCaller,
    dest: NetDestination,
    count: u32,
    bytes: NetCloseBytes,
) -> LedgerReport<'static> {
    LedgerReport {
        report: NetAccessReport {
            pid: caller.pid,
            generation: caller.instance_generation,
            resource: dest.encode(),
            detail: bytes.encode(),
            count,
            phase: NetAccessPhase::Closed as u8,
        },
        name: &[],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    const INTERVAL: u64 = 100;

    #[derive(Debug, PartialEq, Eq)]
    struct Seen {
        pid: u64,
        phase: NetAccessPhase,
        dest: NetDestination,
        count: u32,
        detail: u64,
        name: Vec<u8>,
    }

    fn collect(out: &mut Vec<Seen>) -> impl FnMut(LedgerReport<'_>) + '_ {
        |report| {
            out.push(Seen {
                pid: report.report.pid,
                phase: report.phase().expect("phase"),
                dest: NetDestination::decode(report.report.resource).expect("destination"),
                count: report.report.count,
                detail: report.report.detail,
                name: report.name.to_vec(),
            })
        }
    }

    fn app(pid: u64, app: u64) -> TrustedCaller {
        TrustedCaller::new(pid, app, 1)
    }

    fn tcp(port: u16) -> NetDestination {
        NetDestination {
            transport: NetTransport::Tcp,
            addr: [10, 0, 2, 2],
            port,
        }
    }

    fn bytes(detail: u64) -> (u32, u32) {
        let bytes = NetCloseBytes::decode(detail);
        (bytes.bytes_in, bytes.bytes_out)
    }

    #[test]
    fn one_connection_gives_an_open_record_and_a_close_record_with_its_bytes() {
        let mut ledger = NetLedger::new(INTERVAL);
        let mut out = Vec::new();
        ledger.opened(app(7, 0x5304), 3, tcp(80), 0, &mut collect(&mut out));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].phase, NetAccessPhase::Connected);
        assert_eq!((out[0].pid, out[0].dest, out[0].count), (7, tcp(80), 1));

        ledger.sent(3, 40);
        ledger.received(3, 1000);
        ledger.received(3, 24);
        ledger.closed(3, 5, &mut collect(&mut out));
        assert_eq!(out.len(), 1, "the close waits for the entry's interval");
        assert_eq!(ledger.next_deadline(), Some(INTERVAL));
        ledger.pump(INTERVAL - 1, &mut collect(&mut out));
        assert_eq!(out.len(), 1);
        ledger.pump(INTERVAL, &mut collect(&mut out));
        assert_eq!(out.len(), 2);
        assert_eq!(out[1].phase, NetAccessPhase::Closed);
        assert_eq!((out[1].dest, out[1].count), (tcp(80), 1));
        assert_eq!(bytes(out[1].detail), (1024, 40));
        assert_eq!(ledger.next_deadline(), None);
    }

    #[test]
    fn ten_connections_to_one_destination_are_one_record_with_a_count_of_ten() {
        let mut ledger = NetLedger::new(INTERVAL);
        let mut out = Vec::new();
        for round in 0..10u64 {
            ledger.opened(app(7, 0x5304), 2, tcp(80), round, &mut collect(&mut out));
            ledger.sent(2, 10);
            ledger.received(2, 100);
            ledger.closed(2, round, &mut collect(&mut out));
        }
        ledger.pump(INTERVAL, &mut collect(&mut out));
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].phase, NetAccessPhase::Connected);
        assert_eq!(out[1].phase, NetAccessPhase::Closed);
        assert_eq!(out[1].count, 10);
        assert_eq!(bytes(out[1].detail), (1000, 100));
    }

    #[test]
    fn apps_and_destinations_are_kept_apart() {
        let mut ledger = NetLedger::new(INTERVAL);
        let mut out = Vec::new();
        ledger.opened(app(7, 1), 0, tcp(80), 0, &mut collect(&mut out));
        ledger.opened(app(8, 2), 1, tcp(80), 0, &mut collect(&mut out));
        ledger.opened(app(7, 1), 2, tcp(443), 0, &mut collect(&mut out));
        let udp = NetDestination {
            transport: NetTransport::Udp,
            ..tcp(80)
        };
        ledger.opened(app(7, 1), 3, udp, 0, &mut collect(&mut out));
        assert_eq!(out.len(), 4);
        // A second process of an app shares its entry.
        ledger.opened(app(9, 1), 4, tcp(80), 0, &mut collect(&mut out));
        assert_eq!(out.len(), 4);
    }

    #[test]
    fn an_exit_closes_the_clients_sessions_and_reports_at_once() {
        let mut ledger = NetLedger::new(INTERVAL);
        let mut out = Vec::new();
        let caller = app(7, 0x5304);
        ledger.opened(caller, 0, tcp(80), 0, &mut collect(&mut out));
        ledger.received(0, 5);
        ledger.holder_exit(caller, 1, &mut collect(&mut out));
        assert_eq!(out.len(), 2);
        assert_eq!(
            (out[1].phase, out[1].pid, out[1].count),
            (NetAccessPhase::Closed, 7, 1)
        );
        assert_eq!(bytes(out[1].detail), (5, 0));
        // The entry outlives the process: the app's next process is not reported as new.
        ledger.opened(app(8, 0x5304), 0, tcp(80), 2, &mut collect(&mut out));
        assert_eq!(out.len(), 2);
    }

    #[test]
    fn a_stop_closes_open_connections_in_the_ledger() {
        let mut ledger = NetLedger::new(INTERVAL);
        let mut out = Vec::new();
        ledger.opened(app(7, 1), 0, tcp(80), 0, &mut collect(&mut out));
        ledger.opened(app(7, 1), 1, tcp(80), 0, &mut collect(&mut out));
        ledger.sent(1, 3);
        ledger.flush_all(1, &mut collect(&mut out));
        assert_eq!(out.len(), 2);
        assert_eq!((out[1].phase, out[1].count), (NetAccessPhase::Closed, 2));
        assert_eq!(bytes(out[1].detail), (0, 3));
    }

    #[test]
    fn accepted_connections_are_their_own_phase() {
        let mut ledger = NetLedger::new(INTERVAL);
        let mut out = Vec::new();
        let peer = NetDestination {
            transport: NetTransport::TcpListen,
            addr: [10, 0, 2, 2],
            port: 7000,
        };
        ledger.opened(app(7, 1), 0, peer, 0, &mut collect(&mut out));
        ledger.closed(0, 0, &mut collect(&mut out));
        ledger.flush_all(0, &mut collect(&mut out));
        assert_eq!(out[0].phase, NetAccessPhase::Accepted);
        assert_eq!((out[1].phase, out[1].dest), (NetAccessPhase::Closed, peer));
    }

    #[test]
    fn one_app_with_many_destinations_displaces_only_its_own_entries() {
        let mut ledger = NetLedger::new(INTERVAL);
        let mut out = Vec::new();
        ledger.opened(app(2, 2), 31, tcp(1), 0, &mut collect(&mut out));
        ledger.closed(31, 0, &mut collect(&mut out));
        for port in 0..100u16 {
            ledger.opened(
                app(7, 1),
                0,
                tcp(1000 + port),
                u64::from(port) + 1,
                &mut collect(&mut out),
            );
            ledger.closed(0, u64::from(port) + 1, &mut collect(&mut out));
        }
        let held = |app| {
            ledger
                .destinations
                .iter()
                .flatten()
                .filter(|e| e.app == app)
                .count()
        };
        assert_eq!(held(1), LEDGER_PER_APP);
        assert_eq!(held(2), 1);
        // Displaced entries reported their closes first.
        let closes = out
            .iter()
            .filter(|seen| seen.pid == 7 && seen.phase == NetAccessPhase::Closed)
            .count();
        assert_eq!(closes, 100 - LEDGER_PER_APP);
        assert_eq!(ledger.untracked(), 0);
    }

    #[test]
    fn a_full_table_with_nothing_idle_reports_unmerged() {
        let mut ledger = NetLedger::new(INTERVAL);
        let mut out = Vec::new();
        for session in 0..LEDGER_PER_APP as u32 {
            ledger.opened(
                app(7, 1),
                session,
                tcp(session as u16),
                0,
                &mut collect(&mut out),
            );
        }
        ledger.opened(app(7, 1), 20, tcp(999), 0, &mut collect(&mut out));
        assert_eq!(ledger.untracked(), 1);
        ledger.received(20, 9);
        ledger.closed(20, 0, &mut collect(&mut out));
        let last = out.last().expect("close");
        assert_eq!(
            (last.phase, last.dest, last.count),
            (NetAccessPhase::Closed, tcp(999), 1)
        );
        assert_eq!(bytes(last.detail), (9, 0));
    }

    #[test]
    fn a_sum_about_to_saturate_is_reported_first() {
        let mut ledger = NetLedger::new(INTERVAL);
        let mut out = Vec::new();
        for _ in 0..2 {
            ledger.opened(app(7, 1), 0, tcp(80), 0, &mut collect(&mut out));
            ledger.received(0, u32::MAX - 1);
            ledger.closed(0, 0, &mut collect(&mut out));
        }
        ledger.flush_all(0, &mut collect(&mut out));
        let closes: Vec<_> = out
            .iter()
            .filter(|seen| seen.phase == NetAccessPhase::Closed)
            .map(|seen| (seen.count, bytes(seen.detail).0))
            .collect();
        assert_eq!(closes, [(1, u32::MAX - 1), (1, u32::MAX - 1)]);
    }

    #[test]
    fn lookups_are_recorded_by_name_and_repeats_are_counted() {
        let mut ledger = NetLedger::new(INTERVAL);
        let mut out = Vec::new();
        let caller = app(7, 1);
        for _ in 0..3 {
            ledger.looked_up(
                caller,
                b"example.org",
                1,
                [10, 0, 2, 9],
                0,
                &mut collect(&mut out),
            );
        }
        ledger.looked_up(
            caller,
            b"missing.example",
            0,
            [0; 4],
            0,
            &mut collect(&mut out),
        );
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].phase, NetAccessPhase::Lookup);
        assert_eq!(out[0].name, b"example.org");
        assert_eq!(out[0].dest.addr, [10, 0, 2, 9]);
        let lookup = NetLookup::decode(out[0].detail);
        assert_eq!(
            (lookup.name_len, lookup.answers, lookup.record_type),
            (11, 1, 1)
        );
        assert_eq!(NetLookup::decode(out[1].detail).answers, 0);
        ledger.pump(INTERVAL, &mut collect(&mut out));
        assert_eq!(out.len(), 3);
        assert_eq!(
            (out[2].name.as_slice(), out[2].count),
            (&b"example.org"[..], 2)
        );
    }

    #[test]
    fn names_out_of_range_are_not_recorded() {
        let mut ledger = NetLedger::new(INTERVAL);
        let mut out = Vec::new();
        ledger.looked_up(app(7, 1), b"", 1, [0; 4], 0, &mut collect(&mut out));
        ledger.looked_up(
            app(7, 1),
            &[b'a'; 254],
            1,
            [0; 4],
            0,
            &mut collect(&mut out),
        );
        assert!(out.is_empty());
        ledger.looked_up(
            app(7, 1),
            &[b'a'; 253],
            1,
            [0; 4],
            0,
            &mut collect(&mut out),
        );
        assert_eq!(out.len(), 1);
    }
}
