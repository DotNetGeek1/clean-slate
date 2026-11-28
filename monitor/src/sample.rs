//! One refresh's reads: the resource snapshot (#379) and, when the row may read them, the
//! network service's per-app counters (#378), folded into the [`Table`].

use clean_slate_runtime::port::Deadline;
use clean_slate_runtime::{net, resources, Error, Syscalls};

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
    let now = clean_slate_runtime::port::now(sys).unwrap_or(snapshot.taken_ns());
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
