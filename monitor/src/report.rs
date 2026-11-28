//! The monitor's console lines, which the `test-system-monitor` lane reads.

use core::fmt::Write;

use crate::render::{cpu_text, name_text};
use crate::sample::Sample;
use crate::table::Process;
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
