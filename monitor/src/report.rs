//! The monitor's console lines, which the `test-system-monitor` lane reads.

use core::fmt::Write;

use crate::access::{Access, AccessState};
use crate::render::{cpu_text, name_text};
use crate::sample::Sample;
use crate::table::{Column, Process, Table};
use crate::text::Text;

pub type Line = Text<128>;

/// `[MON ] ready rows=12 self=1 net=on`: the first snapshot, read from an app apart from init
/// (#379's check), once the window is shown.
pub fn ready_line(sample: &Sample) -> Line {
    let mut out = Line::new();
    let _ = writeln!(
        out,
        "[MON ] ready rows={} self={} net={}",
        sample.rows,
        u8::from(sample.lists_self),
        if sample.net { "on" } else { "off" }
    );
    out
}

/// `[MON ] top pid=23 name=- cpu=97.1`: a new busiest process.
pub fn top_line(process: &Process) -> Line {
    let mut out = Line::new();
    let _ = writeln!(
        out,
        "[MON ] top pid={} name={} cpu={}",
        process.pid,
        name_text(process),
        cpu_text(process.cpu_permille).as_str()
    );
    out
}

/// `[MON ] gone pid=23 name=-`: a process left the list.
pub fn gone_line(process: &Process) -> Line {
    let mut out = Line::new();
    let _ = writeln!(
        out,
        "[MON ] gone pid={} name={}",
        process.pid,
        name_text(process)
    );
    out
}

/// `[MON ] order by=pid pids=1,2,5,7`: the table's rows after a heading click, top to bottom,
/// so a lane can find a row to click.
pub fn order_line(table: &Table) -> Line {
    let mut out = Line::new();
    let sort = table.sort();
    let column = match sort.column {
        Column::Name => "name",
        Column::Pid => "pid",
        Column::Kind => "kind",
        Column::Cpu => "cpu",
        Column::Private => "private",
        Column::Shared => "shared",
        Column::NetIn => "net-in",
        Column::NetOut => "net-out",
    };
    let _ = write!(
        out,
        "[MON ] order by={column}{} pids=",
        if sort.descending { "-" } else { "" }
    );
    for (index, process) in table.rows().enumerate() {
        let _ = write!(out, "{}{}", if index > 0 { "," } else { "" }, process.pid);
    }
    let _ = out.write_str("\n");
    out
}

/// `[MON ] access pid=7 app=0x5400 files=1 net=2 refused=1`: the Access view's answer, when it
/// differs from the last one reported; `state=...` instead of counts when it has none.
pub fn access_line(access: &Access) -> Line {
    let mut out = Line::new();
    let subject = access.subject();
    let _ = write!(
        out,
        "[MON ] access pid={} app={:#x}",
        subject.pid, subject.app
    );
    let _ = match access.state() {
        AccessState::Shown => {
            let (files, net, refused) = access.counts();
            writeln!(out, " files={files} net={net} refused={refused}")
        }
        AccessState::Loading => writeln!(out, " state=loading"),
        AccessState::NothingRecorded => writeln!(out, " state=nothing-recorded"),
        AccessState::NoApp => writeln!(out, " state=no-app"),
        AccessState::NotPermitted => writeln!(out, " state=not-permitted"),
        AccessState::Unavailable => writeln!(out, " state=unavailable"),
    };
    out
}
