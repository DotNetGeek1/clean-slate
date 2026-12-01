//! One refresh's reads: the resource snapshot (#379) and, when the row may read them, the
//! network service's per-app counters (#378), folded into the [`Table`]; and while the Access
//! view is shown, the privacy ledger's lists for its app (#411).

use clean_slate_native_abi::ledger::LedgerQuery;
use clean_slate_native_abi::status::{STATUS_EACCES, STATUS_EINVAL, STATUS_ENOENT};
use clean_slate_runtime::ledger::Ledger;
use clean_slate_runtime::port::{self, Deadline};
use clean_slate_runtime::{clock, net, resources, Error, Syscalls};

use crate::access::{Access, AccessState, Section};
use crate::table::{Changes, Table};

/// How long a refresh waits for the network service's counters before it shows the table
/// without them.
pub const NET_STATS_WAIT_NS: u64 = 250_000_000;

/// What one refresh read.
#[derive(Clone, Copy, Debug)]
pub struct Sample {
    pub changes: Changes,
    /// Whether the network counters came.
    pub net: bool,
    /// Rows of the snapshot, and whether the monitor's own process was one of them: the
    /// snapshot check #379 asked a separate app to repeat.
    pub rows: usize,
    pub lists_self: bool,
}

/// Takes a snapshot and folds it into `table`. `self_pid` is the monitor's own pid.
/// Without the system observer grant the snapshot is refused and nothing changes.
pub fn refresh<S: Syscalls>(
    sys: &mut S,
    table: &mut Table,
    self_pid: u64,
) -> Result<Sample, Error> {
    let snapshot = resources::snapshot(sys)?;
    let now = port::now(sys).unwrap_or(snapshot.taken_ns());
    let stats = net::app_stats(sys, Deadline::after(now, NET_STATS_WAIT_NS)).ok();
    let header = snapshot.header();
    let totals = header
        .is_system()
        .then_some((header.busy_ns, header.elapsed_ns))
        .filter(|&(_, elapsed)| elapsed > 0);
    let hidden = header.total_rows.saturating_sub(header.rows);
    let changes = table.update(
        snapshot.taken_ns(),
        snapshot.rows(),
        stats.as_ref().map(|stats| stats.rows()),
        totals,
        hidden,
    );
    let rows = snapshot.rows().count();
    let lists_self = snapshot.rows().any(|row| row.pid == self_pid);
    Ok(Sample {
        changes,
        net: stats.is_some(),
        rows,
        lists_self,
    })
}

/// How long the audit service may take to answer the Access view's three lists.
pub const LEDGER_WAIT_NS: u64 = 500_000_000;

/// Asks the ledger (#410) for `access`'s app: its files, destinations and refusals, over one
/// connection closed again before this returns, so the monitor holds none of the audit
/// service's connections between refreshes. A process with no app is not asked about.
pub fn refresh_access<S: Syscalls>(sys: &mut S, access: &mut Access) {
    let app = access.subject().app;
    if app == 0 {
        return;
    }
    let now_unix_ns = clock::wall(sys).ok().flatten().map(|wall| wall.unix_ns());
    let ledger = match Ledger::connect(sys) {
        Ok(ledger) => ledger,
        Err(Error::Failed(STATUS_EACCES | STATUS_EINVAL | STATUS_ENOENT)) => {
            access.fail(AccessState::NotPermitted);
            return;
        }
        Err(_) => {
            access.fail(AccessState::Unavailable);
            return;
        }
    };
    let asked = port::now(sys).and_then(|now| {
        let deadline = Deadline::after(now, LEDGER_WAIT_NS);
        access.begin(now_unix_ns);
        for (section, query) in [
            (Section::Files, LedgerQuery::Files),
            (Section::Network, LedgerQuery::Destinations),
            (Section::Refused, LedgerQuery::Refusals),
            (Section::Pastes, LedgerQuery::Pastes),
        ] {
            let end = ledger.each(sys, query, app, 0, deadline, |row| access.push(row))?;
            access.end(section, end);
        }
        // #478: the programs the row's processes spawned, which are apps of their own.
        ledger.each(sys, LedgerQuery::Apps, 0, 0, deadline, |row| {
            access.push_listed(row)
        })?;
        Ok(())
    });
    let _ = ledger.connection().close(sys, 0);
    match asked {
        Ok(()) => access.finish(),
        Err(Error::Failed(STATUS_ENOENT)) => access.fail(AccessState::NothingRecorded),
        Err(_) => access.fail(AccessState::Unavailable),
    }
}
