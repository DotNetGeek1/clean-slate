//! The monitor's table (#380): one row per process from the resource snapshot (#379), its CPU
//! share since the snapshot before, and its app's network counters (#378) when the network
//! service answered.
//!
//! Nothing here does I/O. [`Table::update`] takes a snapshot's rows and its time, and says
//! what changed that the binary reports: the busiest process when it changes, and the
//! processes that left.

use clean_slate_native_abi::net::NetAppStats;
use clean_slate_native_abi::resources::{
    cpu_share_permille, Personality, ProcessName, ProcessRow, ProcessRunState, SNAPSHOT_MAX_ROWS,
};

/// Rows the table holds: as many as one snapshot carries.
pub const MAX_ROWS: usize = SNAPSHOT_MAX_ROWS;

/// Bytes in a page of the counters.
const PAGE_KIB: u64 = 4;

/// The busiest process is reported only above this share, so idle processes trading places
/// at a few thousandths say nothing.
pub const TOP_REPORT_PERMILLE: u32 = 200;

/// A column, in display order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Column {
    Name,
    Pid,
    Kind,
    Cpu,
    Private,
    Shared,
    NetIn,
    NetOut,
}

impl Column {
    pub const ALL: [Self; 8] = [
        Self::Name,
        Self::Pid,
        Self::Kind,
        Self::Cpu,
        Self::Private,
        Self::Shared,
        Self::NetIn,
        Self::NetOut,
    ];

    /// The heading the window shows.
    pub const fn heading(self) -> &'static str {
        match self {
            Self::Name => "Name",
            Self::Pid => "PID",
            Self::Kind => "Kind",
            Self::Cpu => "CPU%",
            Self::Private => "Priv KiB",
            Self::Shared => "Shr KiB",
            Self::NetIn => "Net in",
            Self::NetOut => "Net out",
        }
    }

    /// The direction a first click sorts in: text up, numbers with the largest first.
    pub const fn default_descending(self) -> bool {
        !matches!(self, Self::Name | Self::Kind | Self::Pid)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sort {
    pub column: Column,
    pub descending: bool,
}

impl Sort {
    /// Busiest first.
    pub const DEFAULT: Self = Self {
        column: Column::Cpu,
        descending: true,
    };
}

/// One process as the window shows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Process {
    pub pid: u64,
    pub generation: u64,
    pub name: ProcessName,
    pub personality: Personality,
    pub service_id: u32,
    /// Thousandths of a CPU since the last snapshot; `None` on its first.
    pub cpu_permille: Option<u32>,
    cpu_ns: u64,
    pub private_kib: u64,
    pub shared_kib: u64,
    /// Bytes received and sent by the process's app; `None` when the network service did
    /// not answer or has no row for it.
    pub net: Option<NetBytes>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NetBytes {
    pub received: u64,
    pub sent: u64,
}

impl Process {
    fn from_row(row: &ProcessRow) -> Self {
        Self {
            pid: row.pid,
            generation: row.generation,
            name: row.name,
            personality: row.personality,
            service_id: row.service_id,
            cpu_permille: None,
            cpu_ns: row.cpu_ns,
            private_kib: row.private_pages.saturating_mul(PAGE_KIB),
            shared_kib: row.shared_pages.saturating_mul(PAGE_KIB),
            net: None,
        }
    }

    fn row(&self) -> ProcessRow {
        ProcessRow {
            pid: self.pid,
            generation: self.generation,
            cpu_ns: self.cpu_ns,
            private_pages: 0,
            shared_pages: 0,
            kernel_pages: 0,
            service_id: self.service_id,
            personality: self.personality,
            state: ProcessRunState::Running,
            name: self.name,
        }
    }

    fn same(&self, other: &Self) -> bool {
        self.pid == other.pid && self.generation == other.generation
    }

    fn compare(&self, other: &Self, column: Column) -> core::cmp::Ordering {
        match column {
            Column::Name => self.name.as_bytes().cmp(other.name.as_bytes()),
            Column::Pid => self.pid.cmp(&other.pid),
            Column::Kind => (self.personality as u8).cmp(&(other.personality as u8)),
            // `None` (no share yet, no counters) sorts below every value.
            Column::Cpu => self.cpu_permille.cmp(&other.cpu_permille),
            Column::Private => self.private_kib.cmp(&other.private_kib),
            Column::Shared => self.shared_kib.cmp(&other.shared_kib),
            Column::NetIn => self
                .net
                .map(|n| n.received)
                .cmp(&other.net.map(|n| n.received)),
            Column::NetOut => self.net.map(|n| n.sent).cmp(&other.net.map(|n| n.sent)),
        }
    }
}

/// What an update changed that is worth a line.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Changes {
    /// The busiest process, when it is above [`TOP_REPORT_PERMILLE`] and was not the one
    /// reported last.
    pub new_top: Option<Process>,
    /// Processes in the previous snapshot that are not in this one.
    pub gone: [Option<Process>; MAX_ROWS],
}

impl Changes {
    pub fn gone(&self) -> impl Iterator<Item = &Process> {
        self.gone.iter().flatten()
    }
}

/// The processes of the latest snapshot, sorted for display.
#[derive(Clone, Copy, Debug)]
pub struct Table {
    rows: [Option<Process>; MAX_ROWS],
    len: usize,
    taken_ns: Option<u64>,
    sort: Sort,
    /// The (pid, generation) last reported as the busiest.
    reported_top: Option<(u64, u64)>,
    /// Whether the last update had the network counters.
    net_available: bool,
    /// Thousandths of the machine busy between the last two snapshots, when both had totals.
    busy_permille: Option<u32>,
    busy_ns: Option<u64>,
    elapsed_ns: Option<u64>,
    /// Snapshot rows that did not fit (the kernel's count beyond the rows it sent).
    hidden: u32,
}

impl Default for Table {
    fn default() -> Self {
        Self::new()
    }
}

impl Table {
    pub const fn new() -> Self {
        Self {
            rows: [None; MAX_ROWS],
            len: 0,
            taken_ns: None,
            sort: Sort::DEFAULT,
            reported_top: None,
            net_available: false,
            busy_permille: None,
            busy_ns: None,
            elapsed_ns: None,
            hidden: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn rows(&self) -> impl Iterator<Item = &Process> {
        self.rows[..self.len].iter().flatten()
    }

    pub fn row(&self, index: usize) -> Option<&Process> {
        self.rows.get(index).and_then(Option::as_ref)
    }

    pub const fn sort(&self) -> Sort {
        self.sort
    }

    pub const fn net_available(&self) -> bool {
        self.net_available
    }

    pub const fn busy_permille(&self) -> Option<u32> {
        self.busy_permille
    }

    pub const fn hidden(&self) -> u32 {
        self.hidden
    }

    /// Monotonic nanoseconds of the latest snapshot.
    pub const fn taken_ns(&self) -> Option<u64> {
        self.taken_ns
    }

    /// The process with the largest CPU share, whatever the table is sorted by.
    pub fn busiest(&self) -> Option<&Process> {
        // The lowest pid wins a tie.
        self.rows()
            .filter(|row| row.cpu_permille.is_some())
            .max_by(|a, b| a.cpu_permille.cmp(&b.cpu_permille).then(b.pid.cmp(&a.pid)))
    }

    /// A header click: the same column flips its direction, another one sorts in its
    /// default direction.
    pub fn click_heading(&mut self, column: Column) {
        self.sort = if self.sort.column == column {
            Sort {
                column,
                descending: !self.sort.descending,
            }
        } else {
            Sort {
                column,
                descending: column.default_descending(),
            }
        };
        self.apply_sort();
    }

    pub fn set_sort(&mut self, sort: Sort) {
        self.sort = sort;
        self.apply_sort();
    }

    /// Folds a snapshot taken at `taken_ns` in: CPU shares against the previous one, network
    /// counters joined by app (the row's service id) when `net` has them. `totals` are the
    /// snapshot's busy and elapsed nanoseconds, `hidden` the processes it had no room for.
    pub fn update(
        &mut self,
        taken_ns: u64,
        rows: impl IntoIterator<Item = ProcessRow>,
        net: Option<&[NetAppStats]>,
        totals: Option<(u64, u64)>,
        hidden: u32,
    ) -> Changes {
        let previous = self.rows;
        let previous_ns = self.taken_ns;
        let mut next = [None; MAX_ROWS];
        let mut len = 0;
        for row in rows {
            if matches!(row.state, ProcessRunState::Exited) || len == MAX_ROWS {
                continue;
            }
            let mut process = Process::from_row(&row);
            if let Some(before_ns) = previous_ns {
                if let Some(before) = previous.iter().flatten().find(|p| p.same(&process)) {
                    process.cpu_permille =
                        cpu_share_permille(before_ns, &before.row(), taken_ns, &row);
                }
            }
            if process.service_id != 0 {
                process.net = net.and_then(|apps| {
                    apps.iter()
                        .find(|app| app.app == u64::from(process.service_id))
                        .map(|app| NetBytes {
                            received: app.bytes_received,
                            sent: app.bytes_sent,
                        })
                });
            }
            next[len] = Some(process);
            len += 1;
        }
        let mut changes = Changes::default();
        let mut gone = 0;
        for before in previous.iter().flatten() {
            if !next[..len].iter().flatten().any(|p| p.same(before)) {
                changes.gone[gone] = Some(*before);
                gone += 1;
            }
        }
        if let (Some((busy, elapsed)), Some(busy_before), Some(elapsed_before)) =
            (totals, self.busy_ns, self.elapsed_ns)
        {
            let window = elapsed.saturating_sub(elapsed_before);
            self.busy_permille = (window > 0).then(|| {
                let ran = u128::from(busy.saturating_sub(busy_before));
                (ran * 1000 / u128::from(window)).min(1000) as u32
            });
        }
        if let Some((busy, elapsed)) = totals {
            self.busy_ns = Some(busy);
            self.elapsed_ns = Some(elapsed);
        }
        self.rows = next;
        self.len = len;
        self.taken_ns = Some(taken_ns);
        self.net_available = net.is_some();
        self.hidden = hidden;
        self.apply_sort();
        if let Some(top) = self.busiest().copied() {
            let key = (top.pid, top.generation);
            if top.cpu_permille.unwrap_or(0) >= TOP_REPORT_PERMILLE
                && self.reported_top != Some(key)
            {
                self.reported_top = Some(key);
                changes.new_top = Some(top);
            }
        }
        if let Some((pid, generation)) = self.reported_top {
            if changes
                .gone()
                .any(|p| p.pid == pid && p.generation == generation)
            {
                self.reported_top = None;
            }
        }
        changes
    }

    /// Insertion sort: at most [`MAX_ROWS`] rows, ties by pid so the order is stable.
    fn apply_sort(&mut self) {
        let Sort { column, descending } = self.sort;
        let rows = &mut self.rows[..self.len];
        for i in 1..rows.len() {
            let mut j = i;
            while j > 0 {
                let (Some(a), Some(b)) = (rows[j - 1], rows[j]) else {
                    break;
                };
                let mut order = a.compare(&b, column);
                if descending {
                    order = order.reverse();
                }
                let order = order.then(a.pid.cmp(&b.pid));
                if order.is_gt() {
                    rows.swap(j - 1, j);
                    j -= 1;
                } else {
                    break;
                }
            }
        }
    }
}
