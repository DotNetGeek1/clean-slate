//! `cargo xtask test-system-monitor` (#380): the task monitor on the system image's default
//! desktop, driven over QMP and COM1 on the hooks build (for its pointer lines), with
//! `opt/clean-slate/desktop=q1` on a modern-only VirtIO-GPU.
//!
//! 1. **Boot**: init settles with ten rows running and the monitor and Documents idle; the
//!    shell lists four launchable rows.
//! 2. **Open from the rail**: a click on the rail's Monitor slot asks init to start it. The
//!    monitor passes its launch audit (observer right, network client with the counters'
//!    right, graphics and console, nothing else) and reports ready with its first snapshot,
//!    read from an app apart from init (#379's check repeated): every row, itself among them,
//!    and the network counters. A second click raises and focuses its window.
//! 3. **Busy probe**: the serial shell, the native shell (#392), runs `hello --spin` from the
//!    kernel's program table, which keeps a CPU busy for a bounded time; the kernel's spawn
//!    line names its pid. The monitor reports that pid as the busiest process, and its window
//!    keeps changing on screen while it is shown (the refresh timer).
//! 4. **Probe exits**: once the spin ends, the monitor reports its pid gone from the list.
//! 5. **Documents from the rail** (#415): a click on the rail's Documents slot starts the
//!    Documents app, which passes its launch audit (graphics, console and the Documents folder
//!    alone, no network) and reports `[DOC ] ready files=N` once its window is mapped. The
//!    full Documents flow (type, save, reboot, reopen) is `test-system-documents` (#416).

use std::time::Duration;

use clean_slate_graphics::{Point, Rect, Size};
use clean_slate_ui::QualityTier;

use crate::m10_desktop_visual::{center, cursor, rail_item, region_changed};
use crate::system_boot::{ensure_data_disk, number, start_shell_fixture_peer};
use crate::system_desktop::{whole_line, GIVE_UP_LINES, SETTLED_TERMINAL_DESKTOP};
use crate::system_desktop_faults::Session;
use crate::system_shell::lines;
use crate::system_terminal_lane::{
    check_audit, config, launched_pid, launched_window, wait_boot_windows, Lane,
    DESKTOP_BOOT_WINDOWS, HOOKS_FEATURE, START,
};
use crate::{workspace_root, XtaskError};

const LANE_TIMEOUT: Duration = Duration::from_secs(600);
const STEP_TIMEOUT: Duration = Duration::from_secs(60);
/// The busy loop runs for tens of seconds under emulation.
const PROBE_TIMEOUT: Duration = Duration::from_secs(240);
const ARTIFACTS: &str = "system-monitor";
const SERIAL_LOG: &str = "system-monitor/serial.log";
const FORBIDDEN: [&str; 5] = [
    GIVE_UP_LINES[0],
    GIVE_UP_LINES[1],
    "[SHELL] launcher unavailable",
    "[MON ] snapshot refused",
    "[DOC ] exit reason=",
];

pub(crate) const MONITOR: u32 = 0x5304;
/// The shell's listing of init's launchable rows: the playground, the terminal, the monitor and
/// Documents.
const LISTED: &str = "[SHELL] launcher listed=5";
/// The monitor's rail slot: init lists its rows in manifest order.
pub(crate) const MONITOR_SLOT: usize = 2;
pub(crate) const MONITOR_NAME: &str = "monitor";
/// The Documents app (#415), the slot after the monitor's.
pub(crate) const DOCUMENTS: u32 = 0x5305;
pub(crate) const DOCUMENTS_SLOT: usize = 3;
pub(crate) const DOCUMENTS_NAME: &str = "documents";

/// How long the serial shell's busy probe spins: long enough for a few refreshes at the top
/// under emulation, short enough to end on its own. The serial shell waits for it; nothing
/// else needs that shell meanwhile.
const PROBE_SPIN_MS: u32 = 20_000;
const PROBE_PROGRAM: &str = "hello";

fn probe_command() -> String {
    format!("{PROBE_PROGRAM} --spin {PROBE_SPIN_MS} busy\r")
}

/// The default desktop settled with the monitor idle, and the shell listed it.
pub(crate) fn check_boot(segment: &str) -> Result<(), String> {
    if !segment.contains(SETTLED_TERMINAL_DESKTOP) {
        return Err(format!(
            "init has not settled: no {SETTLED_TERMINAL_DESKTOP:?}"
        ));
    }
    if !segment.contains(LISTED) {
        return Err(format!("no {LISTED:?}"));
    }
    for (service, name) in [(MONITOR, "the monitor"), (DOCUMENTS, "Documents")] {
        if whole_line(segment, &format!("[SVC ] launch service={service} ")).is_some() {
            return Err(format!("{name} launched at boot; it is an on-request row"));
        }
    }
    Ok(())
}

/// The monitor's `[MON ]` line starting with `prefix`, from its console stream, as the text
/// after the prefix.
pub(crate) fn monitor_line(segment: &str, pid: u64, prefix: &str) -> Option<String> {
    let want = format!("[IPC ] console pid={pid}: [MON ] {prefix}");
    lines(segment)
        .filter_map(|line| line.find(&want).map(|at| &line[at + want.len()..]))
        .map(|rest| format!(" {}", rest.trim_end()))
        .next()
}

/// The rail click started the monitor: its launch passed the audit, and it reported ready
/// with a snapshot of every row, itself among them, and the network counters. Returns its pid.
pub(crate) fn check_opened(segment: &str) -> Result<u64, String> {
    if !segment.contains(&format!("[SHELL] rail start={MONITOR_NAME}")) {
        return Err(format!("no \"[SHELL] rail start={MONITOR_NAME}\""));
    }
    let pid = launched_pid(segment, MONITOR)?;
    check_audit(segment, MONITOR, pid)?;
    let ready = monitor_line(segment, pid, "ready ")
        .ok_or_else(|| format!("the monitor pid={pid} has not reported ready"))?;
    let rows = number(&ready, "rows")?;
    // Init, the ten running rows and the monitor.
    if rows < 12 || number(&ready, "self")? != 1 || !ready.contains(" net=on") {
        return Err(format!(
            "the monitor's first snapshot: {ready:?}, expected rows>=12 self=1 net=on"
        ));
    }
    Ok(pid)
}

/// The rail click started Documents: its launch passed the audit and it reported ready with
/// the Documents folder's file count. Returns its pid.
pub(crate) fn check_documents(segment: &str) -> Result<u64, String> {
    if !segment.contains(&format!("[SHELL] rail start={DOCUMENTS_NAME}")) {
        return Err(format!("no \"[SHELL] rail start={DOCUMENTS_NAME}\""));
    }
    let pid = launched_pid(segment, DOCUMENTS)?;
    check_audit(segment, DOCUMENTS, pid)?;
    let want = format!("[IPC ] console pid={pid}: [DOC ] ready files=");
    let ready = lines(segment)
        .find_map(|line| {
            line.find(&want)
                .map(|at| line[at + want.len()..].trim_end())
        })
        .ok_or_else(|| format!("Documents pid={pid} has not reported ready"))?;
    ready
        .parse::<u64>()
        .map_err(|_| format!("Documents ready line: files={ready:?}"))?;
    Ok(pid)
}

/// The kernel's spawn line for the probe: its pid.
fn probe_pid(segment: &str) -> Result<u64, String> {
    let want = format!("[SPWN] start program={PROBE_PROGRAM} pid=");
    // Whole lines only: a read can end inside the spawn line, after the first digits of its
    // pid, and the rest arrives with the next read.
    let complete = segment.rfind('\n').map_or("", |end| &segment[..end]);
    lines(complete)
        .filter_map(|line| line.find(&want).map(|at| &line[at..]))
        .find_map(|line| number(line, "pid").ok())
        .ok_or_else(|| format!("no {want:?} line for the probe"))
}

/// The monitor named `probe` the busiest process.
fn check_top(segment: &str, monitor: u64, probe: u64) -> Result<(), String> {
    match monitor_line(segment, monitor, &format!("top pid={probe} ")) {
        Some(_) => Ok(()),
        None => Err(format!(
            "the monitor pid={monitor} has not named the probe pid={probe} the busiest"
        )),
    }
}

/// The monitor reported `probe` gone from its list.
fn check_gone(segment: &str, monitor: u64, probe: u64) -> Result<(), String> {
    match monitor_line(segment, monitor, &format!("gone pid={probe} ")) {
        Some(_) => Ok(()),
        None => Err(format!(
            "the probe pid={probe} has not left the monitor pid={monitor}'s list"
        )),
    }
}

/// The window of the monitor `pid`, the first app the lane starts (in `test-system-ledger`
/// too): the first created after its launch above the desktop's boot windows, which the lane
/// waited for before the rail click.
pub(crate) fn monitor_window(segment: &str, pid: u64) -> Result<Point, String> {
    launched_window(segment, MONITOR, pid, DESKTOP_BOOT_WINDOWS)
        .ok_or_else(|| format!("no [WIN ] created line of the monitor pid={pid}"))
}

/// The monitor window's content rectangle at `origin`.
pub(crate) fn monitor_content(origin: Point) -> Rect {
    let Size { width, height } = clean_slate_monitor::render::WINDOW_SIZE;
    Rect {
        x: origin.x,
        y: origin.y,
        width,
        height,
    }
}

impl Lane {
    /// Clicks rail slot `slot` and waits for `check` on the output since the click.
    pub(crate) fn rail_click<T>(
        &mut self,
        slot: usize,
        what: &str,
        check: &mut dyn FnMut(&str) -> Result<T, String>,
    ) -> Result<T, XtaskError> {
        let Some(item) = rail_item(QualityTier::Q1, slot) else {
            return self.session.fail(format!("the rail has no slot {slot}"));
        };
        self.move_to(center(item))?;
        self.session.mark();
        let mark = self.session.offset();
        self.button(true, "surface")?;
        self.button(false, "surface")?;
        self.session.mark_at(mark);
        self.session.wait(what, STEP_TIMEOUT, check)
    }
}

fn run_on(disk: &std::path::Path, fixture_port: u16) -> Result<(), XtaskError> {
    let session = Session::start(
        &[HOOKS_FEATURE],
        config(disk, fixture_port),
        true,
        &FORBIDDEN,
        LANE_TIMEOUT,
        SERIAL_LOG,
    )?;
    let mut lane = Lane {
        session,
        pointer: START,
        artifacts: ARTIFACTS,
    };
    println!("[SMN ] step: boot");
    lane.session
        .wait("boot", STEP_TIMEOUT * 3, &mut check_boot)?;

    println!("\n[SMN ] step: open the monitor from the rail");
    wait_boot_windows(&mut lane.session, "SMN ")?;
    let monitor = lane.rail_click(MONITOR_SLOT, "monitor start", &mut check_opened)?;
    // The compositor logs the window once it is mapped, which may be after the ready line.
    let origin = lane
        .session
        .wait("monitor window", STEP_TIMEOUT, &mut |segment| {
            monitor_window(segment, monitor)
        })?;
    let content = monitor_content(origin);
    println!(
        "\n[SMN ] monitor pid={monitor} ready, window at x={} y={}",
        origin.x, origin.y
    );
    // A window that maps while another has focus opens behind it; the second click raises it.
    lane.rail_switch(MONITOR_SLOT, MONITOR_NAME)?;

    println!("\n[SMN ] step: busy probe");
    lane.session.type_serial(probe_command().as_bytes())?;
    let probe = lane
        .session
        .wait("probe pid", STEP_TIMEOUT, &mut probe_pid)?;
    println!("\n[SMN ] probe pid={probe} started");
    lane.session
        .wait("probe at the top", PROBE_TIMEOUT, &mut |segment| {
            check_top(segment, monitor, probe)
        })?;
    println!("\n[SMN ] the monitor named the probe pid={probe} the busiest");
    // While shown, the window refreshes on its own: two captures a couple of seconds apart
    // differ inside it (the pointer is on the rail, outside it).
    let before = lane.screendump("busy-1")?;
    lane.pace(Duration::from_millis(2500))?;
    let after = lane.screendump("busy-2")?;
    if !region_changed(&before, &after, content, &[cursor(lane.pointer)]) {
        return lane
            .session
            .fail("the monitor's window did not change between two refreshes".to_owned());
    }

    println!("\n[SMN ] step: probe exits");
    lane.session
        .wait("probe gone", PROBE_TIMEOUT, &mut |segment| {
            check_gone(segment, monitor, probe)
        })?;
    println!("\n[SMN ] the probe pid={probe} left the monitor's list");
    let _ = lane.screendump("after")?;

    println!("\n[SMN ] step: open Documents from the rail");
    let documents = lane.rail_click(DOCUMENTS_SLOT, "documents start", &mut check_documents)?;
    println!("\n[SMN ] Documents pid={documents} ready");
    let _ = lane.screendump("documents")?;
    lane.session.finish()?;
    Ok(())
}

/// `cargo xtask test-system-monitor`, on a fresh lane-owned disk.
pub(crate) fn run() -> Result<(), XtaskError> {
    let disk = workspace_root()
        .join("target")
        .join(ARTIFACTS)
        .join("data.img");
    if disk.is_file() {
        std::fs::remove_file(&disk)?;
    }
    ensure_data_disk(&disk)?;
    let peer = start_shell_fixture_peer()?;
    let result = run_on(&disk, peer.port());
    peer.shutdown();
    result?;
    println!("[SMN ] test-system-monitor PASS");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const MON: u64 = 31;

    fn opened() -> String {
        format!(
            "[IPC ] console pid=7: [SHELL] rail start=monitor\n\
             [SVC ] launch service={MONITOR} pid={MON} gen=1\n\
             [SVC ] authority service={MONITOR} pid={MON} console=1 graphics-client=1 matches-manifest=1\n\
             [IPC ] console pid={MON}: [MON ] start\n\
             [IPC ] console pid={MON}: [MON ] ready rows=12 self=1 net=on\n"
        )
    }

    #[test]
    fn the_monitor_opens_with_a_full_snapshot() {
        assert_eq!(check_opened(&opened()), Ok(MON));
        let without_net = opened().replace("net=on", "net=off");
        assert!(check_opened(&without_net).unwrap_err().contains("net=on"));
        let without_self = opened().replace("self=1", "self=0");
        assert!(check_opened(&without_self).is_err());
        let short = opened().replace("rows=12", "rows=3");
        assert!(check_opened(&short).is_err());
        let audit = opened().replace("matches-manifest=1", "matches-manifest=0");
        assert!(check_opened(&audit).is_err());
        let no_click = opened().replace("rail start=monitor", "rail start=terminal");
        assert!(check_opened(&no_click).is_err());
    }

    /// #604: the playground's boot window mapping after the monitor's launch (`windows=2`) is
    /// not the monitor's; the monitor's is the first above the boot windows.
    #[test]
    fn a_boot_window_that_maps_late_is_not_taken_for_the_monitor() {
        let compositor = |line: &str| format!("[IPC ] console pid=4: [WIN ] {line}\n");
        let early = format!(
            "{}{}{}",
            compositor("created x=121 y=65 windows=1"),
            opened(),
            compositor("created x=153 y=97 windows=2"),
        );
        assert!(monitor_window(&early, MON).is_err());
        let segment = format!("{early}{}", compositor("created x=185 y=129 windows=3"));
        assert_eq!(monitor_window(&segment, MON), Ok(Point { x: 185, y: 129 }));
        assert!(monitor_window(&segment, MON + 1).is_err());
    }

    #[test]
    fn the_boot_leaves_the_monitor_idle() {
        let boot = format!(
            "[IPC ] console pid=7: {LISTED}\n[IPC ] console pid=1: {SETTLED_TERMINAL_DESKTOP}\n"
        );
        assert_eq!(check_boot(&boot), Ok(()));
        let launched = format!("{boot}[SVC ] launch service={MONITOR} pid=31 gen=1\n");
        assert!(check_boot(&launched).is_err());
        assert!(check_boot(&boot.replace("listed=5", "listed=3")).is_err());
        let documents = format!("{boot}[SVC ] launch service={DOCUMENTS} pid=32 gen=1\n");
        assert!(check_boot(&documents).is_err());
    }

    #[test]
    fn documents_opens_from_the_rail_and_reports_ready() {
        let opened = format!(
            "[IPC ] console pid=7: [SHELL] rail start=documents\n\
             [SVC ] launch service={DOCUMENTS} pid=33 gen=1\n\
             [SVC ] authority service={DOCUMENTS} pid=33 console=1 graphics-client=1 matches-manifest=1\n\
             [IPC ] console pid=33: [DOC ] start\n\
             [IPC ] console pid=33: [DOC ] ready files=0\n"
        );
        assert_eq!(check_documents(&opened), Ok(33));
        assert!(
            check_documents(&opened.replace("matches-manifest=1", "matches-manifest=0")).is_err()
        );
        assert!(check_documents(&opened.replace("[DOC ] ready files=0", "[DOC ] start")).is_err());
        assert!(check_documents(&opened.replace("start=documents", "start=monitor")).is_err());
        assert!(
            check_documents(&opened.replace("pid=33: [DOC ] ready", "pid=34: [DOC ] ready"))
                .is_err()
        );
    }

    #[test]
    fn the_probe_is_named_by_its_spawn_line() {
        let text = "[SPWN] start program=hello pid=42 parent=5 grants=0x4\n";
        assert_eq!(probe_pid(text), Ok(42));
        assert!(probe_pid("[SPWN] start program=other pid=42 parent=5\n").is_err());
        // A read that ends inside the line names no pid yet, not its first digit.
        assert!(probe_pid("[SPWN] start program=hello pid=4").is_err());
        assert_eq!(probe_pid(&format!("ready\n{text}")), Ok(42));
        assert_eq!(probe_command(), "hello --spin 20000 busy\r");
    }

    #[test]
    fn top_and_gone_lines_name_the_probe_from_the_monitor() {
        let top = format!("[IPC ] console pid={MON}: [MON ] top pid=42 name=- cpu=88.1\n");
        assert_eq!(check_top(&top, MON, 42), Ok(()));
        assert!(check_top(&top, MON, 4).is_err(), "pid 4 is not pid 42");
        assert!(check_top(&top, 30, 42).is_err(), "another process's line");
        let gone = format!("[IPC ] console pid={MON}: [MON ] gone pid=42 name=-\n");
        assert_eq!(check_gone(&gone, MON, 42), Ok(()));
        assert!(check_gone(&top, MON, 42).is_err());
    }
}
