//! `cargo xtask test-system-ledger` (#411): the privacy ledger (#410) read back by the people
//! it is for, on the system image's default desktop, driven over QMP and COM1 on the hooks
//! build (for its pointer lines), with `opt/clean-slate/desktop=q1` on a modern-only VirtIO-GPU.
//! Two boots on one lane-owned disk:
//!
//! 1. **Activity**: from the serial shell (the native shell), `fetch` the fixture's page,
//!    `fetch http://10.77.0.50:0/` (outside the shell's policy, so refused), and
//!    `echo hi > note.txt`. Then, at once, a click on the rail's Shutdown stops every row: the
//!    network service reports the fetch's closed connection at its stop, the audit service
//!    stops after it (#430) and writes its ledger index, and the guest powers QEMU off.
//! 2. **Read back**: on the same disk, the audit service loads its ledger, and `ledger nsh` in
//!    the serial shell must list the fixture's destination with one connection and the bytes
//!    it read, the refused
//!    destination and `note.txt` written and created. Then the task monitor, opened from the
//!    rail, sorted by PID, and clicked on the serial shell's row, shows its Access view: the
//!    monitor reports the same counts, and a screendump shows each section title and the rows
//!    above exactly as the host renders them (their ages and byte counts aside).

use std::time::Duration;

use clean_slate_capability::{NetDestination, NetTransport, ResourceClass};
use clean_slate_graphics::{Point, Rect};
use clean_slate_monitor::access::{Access, Line, Subject};
use clean_slate_monitor::render::{
    self, access_cell, access_cells, column_span, heading_rect, row_rect, AccessColumn,
};
use clean_slate_monitor::session::buffer_layout;
use clean_slate_monitor::table::{Column, Table};
use clean_slate_native_abi::ledger::{DestinationRow, FileRow, LedgerRow, RefusalRow};
use clean_slate_native_abi::resources::ProcessName;
use clean_slate_raster::{pixel_at, Canvas};
use clean_slate_ui::layout::RectExt;
use clean_slate_ui::shell::RailPower;

use crate::m10_desktop_visual::{center, cursor};
use crate::qmp::image::Screenshot;
use crate::system_boot::{ensure_data_disk, number, start_shell_fixture_peer};
use crate::system_desktop::GIVE_UP_LINES;
use crate::system_desktop_faults::Session;
use crate::system_monitor_lane::{
    check_boot, check_opened, monitor_line, monitor_window, MONITOR_NAME, MONITOR_SLOT,
};
use crate::system_shell::lines;
use crate::system_shutdown_lane::OFF_LINE;
use crate::system_terminal_lane::{
    config, launched_pid, wait_boot_windows, Lane, HOOKS_FEATURE, START,
};
use crate::{workspace_root, XtaskError};

const LANE_TIMEOUT: Duration = Duration::from_secs(600);
const STEP_TIMEOUT: Duration = Duration::from_secs(60);
/// Every row gets a stop notice and up to two seconds; they all answer at once in practice.
const STOP_TIMEOUT: Duration = Duration::from_secs(120);
const ARTIFACTS: &str = "system-ledger";
const FIRST_LOG: &str = "system-ledger/serial-1.log";
const SECOND_LOG: &str = "system-ledger/serial-2.log";
const FORBIDDEN: [&str; 5] = [
    GIVE_UP_LINES[0],
    GIVE_UP_LINES[1],
    "[SHELL] launcher unavailable",
    "[MON ] snapshot refused",
    "[INIT] system stop refused",
];

/// The serial shell's manifest row: the app its records carry.
const SHELL_ROW: u32 = 0x5400;
const FIXTURE_URL: &str = "http://m7.fixture.test:4001/";
const FIXTURE_BODY: &str = "M9-FIXTURE-HTTP";
const FIXTURE: [u8; 4] = [10, 77, 0, 50];
const FIXTURE_PORT: u16 = 4001;
const FIXTURE_DESTINATION: &str = "10.77.0.50:4001/tcp";
/// The shells' TCP rule covers ports 1 to 65535, so a connect to port 0 is refused (#221).
const REFUSED_URL: &str = "http://10.77.0.50:0/";
const REFUSED_DESTINATION: &str = "10.77.0.50:0/tcp";
const NOTE: &str = "note.txt";

/// `text` on one of `pid`'s console lines: `[CON ] pid=N: text`, after the prompt or not.
pub(crate) fn said(segment: &str, pid: u64, text: &str) -> bool {
    console_lines(segment, pid).any(|line| line == text || line.ends_with(&format!(" {text}")))
}

/// What `pid` wrote, one line each, trimmed on the right.
pub(crate) fn console_lines(segment: &str, pid: u64) -> impl Iterator<Item = &str> {
    let prefix = format!("[CON ] pid={pid}: ");
    lines(segment)
        .filter_map(move |line| {
            line.find(&prefix)
                .map(|at| line[at + prefix.len()..].trim_end())
        })
        .collect::<Vec<_>>()
        .into_iter()
}

/// The serial shell refused the connect outside its policy.
fn check_refused(segment: &str, shell: u64) -> Result<(), String> {
    if console_lines(segment, shell).any(|line| line.contains("nsh: fetch: not permitted")) {
        Ok(())
    } else {
        Err(format!(
            "the serial shell pid={shell} has not refused fetch {REFUSED_URL}"
        ))
    }
}

/// The audit service drained a record of the shell's that `what` describes: its line
/// `[ADT ] #<seq> <shell> <what…>` is in `segment`. The lane checks each record it later reads
/// back reached the audit service. (Ledger records have their own per-process ring budget
/// since #432, so the shell's object uses no longer push them out before a drain.)
fn drained(segment: &str, shell: u64, what: &[&str]) -> Result<(), String> {
    let actor = format!(" {shell} ");
    let found = segment.lines().any(|line| {
        line.split_once("[ADT ] #").is_some_and(|(_, rest)| {
            rest.contains(&actor) && what.iter().all(|part| rest.contains(part))
        })
    });
    if found {
        Ok(())
    } else {
        Err(format!(
            "the audit service has not drained the shell's {what:?} record"
        ))
    }
}

/// What `ledger nsh` printed, by section: the rows under `files`, `net` and `refused`.
#[derive(Debug, Default, PartialEq, Eq)]
struct Listing {
    files: Vec<String>,
    net: Vec<String>,
    refused: Vec<String>,
}

fn listing(segment: &str, shell: u64) -> Result<Listing, String> {
    let mut found = Listing::default();
    let mut section: Option<&str> = None;
    let mut header = false;
    for line in console_lines(segment, shell) {
        let text = line.trim_start();
        if line.ends_with("nsh (0x5400)") {
            header = true;
            continue;
        }
        if !header {
            continue;
        }
        if let Some((name, _)) = text.split_once(" (") {
            if matches!(name, "files" | "net" | "refused") && !line.starts_with(' ') {
                section = Some(name);
                continue;
            }
        }
        if !line.starts_with("  ") {
            // The prompt after the listing.
            continue;
        }
        let rows = match section {
            Some("files") => &mut found.files,
            Some("net") => &mut found.net,
            Some("refused") => &mut found.refused,
            _ => continue,
        };
        rows.push(text.to_owned());
    }
    if !header || section != Some("refused") {
        return Err("waiting for the shell's `ledger nsh` listing".to_owned());
    }
    Ok(found)
}

/// `ledger nsh` listed the fixture with one connection, the refused destination and the note.
fn check_listing(segment: &str, shell: u64) -> Result<(), String> {
    let found = listing(segment, shell)?;
    let fixture = found
        .net
        .iter()
        .find(|row| row.split_whitespace().next() == Some(FIXTURE_DESTINATION))
        .ok_or_else(|| format!("ledger nsh lists no {FIXTURE_DESTINATION}: {found:?}"))?;
    let words: Vec<&str> = fixture.split_whitespace().collect();
    if words.get(1..3) != Some(&["1", "conn"][..]) {
        return Err(format!(
            "ledger nsh: {FIXTURE_DESTINATION} should show one connection: {fixture:?}"
        ));
    }
    // #430: the close reaches the ledger even when it is only reported at stop.
    if words.get(3) != Some(&"in") || words.get(4).is_none_or(|bytes| *bytes == "0B") {
        return Err(format!(
            "ledger nsh: {FIXTURE_DESTINATION} should show the bytes it read: {fixture:?}"
        ));
    }
    if !found
        .refused
        .iter()
        .any(|row| row.split_whitespace().next() == Some(REFUSED_DESTINATION))
    {
        return Err(format!(
            "ledger nsh lists no refusal of {REFUSED_DESTINATION}: {found:?}"
        ));
    }
    let note = found
        .files
        .iter()
        .find(|row| row.split_whitespace().next() == Some(NOTE))
        .ok_or_else(|| format!("ledger nsh lists no {NOTE}: {found:?}"))?;
    let modes = note.split_whitespace().nth(1).unwrap_or("");
    if !modes.split(',').any(|m| m == "write") || !modes.split(',').any(|m| m == "create") {
        return Err(format!(
            "ledger nsh: {NOTE} should be written and created: {note:?}"
        ));
    }
    Ok(())
}

/// The audit service's line for the ledger it opened in the second boot.
fn check_ledger_loaded(segment: &str) -> Result<String, String> {
    let line = lines(segment)
        .find_map(|line| line.find("[ADT ] ledger apps=").map(|at| &line[at..]))
        .ok_or_else(|| "no \"[ADT ] ledger apps=\" line".to_owned())?;
    if number(line, "apps")? == 0 {
        return Err(format!("the ledger came back empty: {line:?}"));
    }
    Ok(line.trim_end().to_owned())
}

/// The monitor's row order after the PID heading click: the serial shell's row index.
fn check_order(segment: &str, monitor: u64, shell: u64) -> Result<usize, String> {
    let line = monitor_line(segment, monitor, "order by=pid ")
        .ok_or_else(|| format!("the monitor pid={monitor} has not sorted by pid"))?;
    let pids = line
        .split_whitespace()
        .find_map(|word| word.strip_prefix("pids="))
        .ok_or_else(|| format!("no pids= in {line:?}"))?;
    pids.split(',')
        .position(|pid| pid.parse() == Ok(shell))
        .ok_or_else(|| format!("the shell pid={shell} is not among the monitor's rows: {line:?}"))
}

/// The monitor's Access view answer for the shell's row: its files, net and refused counts.
fn check_access(segment: &str, monitor: u64, shell: u64) -> Result<(usize, usize, usize), String> {
    let prefix = format!("access pid={shell} app={SHELL_ROW:#x} ");
    let line = monitor_line(segment, monitor, &prefix)
        .ok_or_else(|| format!("the monitor pid={monitor} has not shown the shell's access"))?;
    if line.contains("state=") {
        return Err(format!("the monitor's Access view: {line:?}"));
    }
    let count = |key| number(&line, key).map(|n| n as usize);
    let counts = (count("files")?, count("net")?, count("refused")?);
    if counts.0 == 0 || counts.1 == 0 || counts.2 == 0 {
        return Err(format!(
            "the Access view should have files, network and refusals: {line:?}"
        ));
    }
    Ok(counts)
}

/// The rows the lane knows the shell's ledger has, as the monitor would show them: one per
/// section. Their counts, bytes and ages are not compared.
fn known_rows() -> (FileRow, DestinationRow, RefusalRow) {
    let mut name = [0u8; 28];
    name[..NOTE.len()].copy_from_slice(NOTE.as_bytes());
    let note = FileRow {
        // FileAccess write (1) and create (2).
        modes: 0b0110,
        name,
        name_len: NOTE.len() as u8,
        ..FileRow::default()
    };
    let fixture = DestinationRow {
        destination: NetDestination {
            transport: NetTransport::Tcp,
            addr: FIXTURE,
            port: FIXTURE_PORT,
        }
        .encode(),
        connections: 1,
        bytes_in: 120,
        bytes_out: 80,
        ..DestinationRow::default()
    };
    let refused = RefusalRow {
        class: ResourceClass::Network as u8,
        target: NetDestination {
            transport: NetTransport::Tcp,
            addr: FIXTURE,
            port: 0,
        }
        .encode(),
        ..RefusalRow::default()
    };
    (note, fixture, refused)
}

/// The host render of the Access view for the shell's row, and the line index of each section
/// title: files at 0, then each section after the rows the monitor reported. Each section holds
/// as many copies of the known row as the monitor reported rows, so every host line is where
/// the capture's is (rows are shaded by line parity).
fn host_access(shell: u64, counts: (usize, usize, usize)) -> (Vec<u8>, [usize; 3]) {
    let (note, fixture, refused) = known_rows();
    let mut access = Access::new(Subject {
        pid: shell,
        name: ProcessName::new(b"nsh"),
        app: u64::from(SHELL_ROW),
    });
    access.begin(None);
    for _ in 0..counts.0 {
        access.push(LedgerRow::File(note));
    }
    for _ in 0..counts.1 {
        access.push(LedgerRow::Destination(fixture));
    }
    for _ in 0..counts.2 {
        access.push(LedgerRow::Refusal(refused));
    }
    access.finish();
    let layout = buffer_layout().expect("the monitor's layout");
    let mut pixels = vec![0u8; layout.byte_len() as usize];
    let mut canvas = Canvas::new(&mut pixels, layout).expect("canvas");
    render::paint(&mut canvas, &Table::new(), Some(&access));
    let titles = [0, counts.0 + 1, counts.0 + counts.1 + 2];
    (pixels, titles)
}

/// Pixels of `cell` (window coordinates) that differ between the capture (the window at
/// `origin`) and the host render `pixels` of the window in the host's `cell_at`, outside
/// `exclude` (output coordinates); and how many were compared.
fn cell_diff(
    shot: &Screenshot,
    origin: Point,
    pixels: &[u8],
    cell_at: Rect,
    cell: Rect,
    exclude: &[Rect],
) -> (usize, usize) {
    let layout = buffer_layout().expect("the monitor's layout");
    let (mut compared, mut mismatched) = (0, 0);
    for dy in 0..cell.height as i32 {
        for dx in 0..cell.width as i32 {
            let at = Point {
                x: origin.x + cell.x + dx,
                y: origin.y + cell.y + dy,
            };
            if exclude.iter().any(|rect| rect.contains(at)) {
                continue;
            }
            let (Some(got), Some(want)) = (
                shot.pixel(at.x as u32, at.y as u32),
                pixel_at(
                    pixels,
                    layout,
                    (cell_at.x + dx) as u32,
                    (cell_at.y + dy) as u32,
                ),
            ) else {
                continue;
            };
            compared += 1;
            if got != [want[2], want[1], want[0]] {
                mismatched += 1;
            }
        }
    }
    (compared, mismatched)
}

/// The capture shows the Access view of the shell's row: each section's title where the
/// monitor's counts put it, and in each section a row exactly as the host renders the row the
/// lane knows (its name and kind; counts, bytes and ages vary).
fn check_access_capture(
    shot: &Screenshot,
    origin: Point,
    shell: u64,
    counts: (usize, usize, usize),
    pointer: Point,
) -> Result<(), String> {
    let (pixels, titles) = host_access(shell, counts);
    let exclude = [cursor(pointer)];
    let sizes = [counts.0, counts.1, counts.2];
    let names = ["Files", "Network", "Refused"];
    for (section, &title) in titles.iter().enumerate() {
        if title >= clean_slate_monitor::table::MAX_ROWS {
            continue;
        }
        let cell = access_cell(title, AccessColumn::What);
        let (compared, mismatched) = cell_diff(shot, origin, &pixels, cell, cell, &exclude);
        if compared == 0 || mismatched != 0 {
            return Err(format!(
                "the {} title on line {title}: {mismatched} of {compared} pixels differ from the host render",
                names[section]
            ));
        }
        // The known row may be any of the section's rows: they are newest first.
        let rows = (title + 1..=title + sizes[section])
            .filter(|&i| i < clean_slate_monitor::table::MAX_ROWS);
        let mut best = None;
        for index in rows {
            let mut total = (0, 0);
            for column in [AccessColumn::What, AccessColumn::Kind] {
                let cell = access_cell(index, column);
                let (c, m) = cell_diff(shot, origin, &pixels, cell, cell, &exclude);
                total = (total.0 + c, total.1 + m);
            }
            if total.0 > 0 && total.1 == 0 {
                best = Some(index);
                break;
            }
        }
        if best.is_none() {
            let (note, fixture, refused) = known_rows();
            let line = match section {
                0 => Line::File(&note),
                1 => Line::Destination(&fixture),
                _ => Line::Refusal(&refused),
            };
            let want = access_cells(line, None);
            return Err(format!(
                "no {} row shows {:?} {:?} as the host renders it",
                names[section],
                want[0].as_str().trim(),
                want[1].as_str()
            ));
        }
    }
    Ok(())
}

impl Lane {
    /// Clicks the monitor window (content at `origin`) at `at` in window coordinates, and
    /// leaves the transcript marked where the press began, so the wait for the monitor's answer
    /// sees it whether the monitor printed it before or after the release. `button` marks
    /// again before each edge, so without this an answer printed between the press and the
    /// release was skipped and the wait timed out (#581).
    fn click_window(&mut self, origin: Point, at: Point) -> Result<(), XtaskError> {
        self.move_to(Point {
            x: origin.x + at.x,
            y: origin.y + at.y,
        })?;
        let pressed_from = self.session.offset();
        self.button(true, "content")?;
        self.button(false, "content")?;
        self.session.mark_at(pressed_from);
        Ok(())
    }
}

fn boot(disk: &std::path::Path, fixture_port: u16, log: &'static str) -> Result<Lane, XtaskError> {
    let session = Session::start(
        &[HOOKS_FEATURE],
        config(disk, fixture_port),
        true,
        &FORBIDDEN,
        LANE_TIMEOUT,
        log,
    )?;
    let mut lane = Lane {
        session,
        pointer: START,
        artifacts: ARTIFACTS,
    };
    lane.session
        .wait("boot", STEP_TIMEOUT * 3, &mut check_boot)?;
    Ok(lane)
}

fn activity(disk: &std::path::Path, fixture_port: u16) -> Result<(), XtaskError> {
    println!("[SLG ] step: first boot");
    let mut lane = boot(disk, fixture_port, FIRST_LOG)?;
    let shell = lane
        .session
        .wait("serial shell", STEP_TIMEOUT, &mut |segment| {
            launched_pid(segment, SHELL_ROW)
        })?;

    println!("\n[SLG ] step: fetch the fixture from the serial shell pid={shell}");
    lane.session.mark();
    lane.session
        .type_serial(format!("fetch {FIXTURE_URL}\r").as_bytes())?;
    lane.session.wait("fetch", STEP_TIMEOUT, &mut |segment| {
        if said(segment, shell, FIXTURE_BODY) {
            Ok(())
        } else {
            Err(format!("no {FIXTURE_BODY:?} from the shell"))
        }
    })?;

    println!("\n[SLG ] step: a connect outside the shell's policy");
    lane.session.mark();
    lane.session
        .type_serial(format!("fetch {REFUSED_URL}\r").as_bytes())?;
    lane.session
        .wait("refused fetch", STEP_TIMEOUT, &mut |segment| {
            check_refused(segment, shell)?;
            drained(segment, shell, &[" dest net ", REFUSED_DESTINATION])
        })?;

    println!("\n[SLG ] step: write {NOTE}");
    lane.session.mark();
    lane.session
        .type_serial(format!("echo hi > {NOTE} && echo wrote-note\r").as_bytes())?;
    lane.session.wait("note", STEP_TIMEOUT, &mut |segment| {
        if !said(segment, shell, "wrote-note") {
            return Err(format!("the shell has not written {NOTE}"));
        }
        drained(segment, shell, &[" create file ", "app=0x5400"])
    })?;

    // No wait for the network service's periodic close report (at most once per 10 s, #408):
    // it reports the rest at stop, and init stops the audit service after it (#430).
    println!("\n[SLG ] step: shut down from the rail");
    lane.power_click(RailPower::ShutDown)?;
    let status = lane.session.wait_for_exit("power-off", STOP_TIMEOUT)?;
    if !lane.session.transcript().contains(OFF_LINE) {
        return lane
            .session
            .fail(format!("QEMU exited without the kernel's {OFF_LINE:?}"));
    }
    if !status.success() {
        return lane
            .session
            .fail(format!("QEMU exited with {status} after the power-off"));
    }
    lane.session.finish()?;
    Ok(())
}

fn read_back(disk: &std::path::Path, fixture_port: u16) -> Result<(), XtaskError> {
    println!("\n[SLG ] step: second boot on the same disk");
    let mut lane = boot(disk, fixture_port, SECOND_LOG)?;
    let loaded = lane
        .session
        .wait("ledger loaded", STEP_TIMEOUT, &mut check_ledger_loaded)?;
    println!("\n[SLG ] {loaded}");
    let shell = lane
        .session
        .wait("serial shell", STEP_TIMEOUT, &mut |segment| {
            launched_pid(segment, SHELL_ROW)
        })?;

    println!("\n[SLG ] step: ledger nsh");
    lane.session.mark();
    lane.session.type_serial(b"ledger nsh\r")?;
    lane.session
        .wait("ledger nsh", STEP_TIMEOUT, &mut |segment| {
            check_listing(segment, shell)
        })?;
    println!("\n[SLG ] ledger nsh lists {FIXTURE_DESTINATION} with one connection, {REFUSED_DESTINATION} refused and {NOTE}");

    println!("\n[SLG ] step: the monitor's Access view of the serial shell");
    // The monitor is the first app the lane starts in this boot (its own QEMU session).
    wait_boot_windows(&mut lane.session, "SLG ")?;
    let monitor = lane.rail_click(MONITOR_SLOT, "monitor start", &mut check_opened)?;
    let origin = lane
        .session
        .wait("monitor window", STEP_TIMEOUT, &mut |segment| {
            monitor_window(segment, monitor)
        })?;
    lane.rail_switch(MONITOR_SLOT, MONITOR_NAME)?;
    let (pid_x, _) = column_span(Column::Pid);
    // The wait below reads from the press: the monitor (started this boot)
    // prints `order by=` only for a heading click, so no earlier line can match.
    lane.click_window(
        origin,
        Point {
            x: pid_x + 4,
            y: heading_rect().y + 4,
        },
    )?;
    let index = lane
        .session
        .wait("sorted by pid", STEP_TIMEOUT, &mut |segment| {
            check_order(segment, monitor, shell)
        })?;
    // From the press again: `access pid=` is printed only for a row click, and the heading
    // click's `order by=` line, which is before it, does not match.
    lane.click_window(origin, center(row_rect(index)))?;
    let counts = lane
        .session
        .wait("access view", STEP_TIMEOUT, &mut |segment| {
            check_access(segment, monitor, shell)
        })?;
    println!(
        "\n[SLG ] the monitor shows the shell's access: files={} net={} refused={}",
        counts.0, counts.1, counts.2
    );
    lane.pace(Duration::from_millis(1500))?;
    let shot = lane.screendump("access")?;
    if let Err(error) = check_access_capture(&shot, origin, shell, counts, lane.pointer) {
        return lane.session.fail(error);
    }
    lane.session.finish()?;
    Ok(())
}

/// `cargo xtask test-system-ledger`, on a fresh lane-owned disk.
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
    let result = activity(&disk, peer.port()).and_then(|()| read_back(&disk, peer.port()));
    peer.shutdown();
    result?;
    println!("[SLG ] test-system-ledger PASS");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHELL: u64 = 6;
    const MON: u64 = 31;

    fn listed() -> String {
        [
            "ledger nsh",
            "nsh (0x5400)",
            "files (1)",
            "  note.txt                     write,create                  2x  2026-11-30 09:41:02 UTC",
            "net (2)",
            "  10.77.0.50:4001/tcp             1 conn  in   120B out    80B  2026-11-30 09:41:04 UTC",
            "  m7.fixture.test              lookup    1x -> 10.77.0.50       2026-11-30 09:41:03 UTC",
            "refused (1)",
            "  10.77.0.50:0/tcp             net               1x  2026-11-30 09:41:05 UTC",
        ]
        .iter()
        .map(|line| format!("[CON ] pid={SHELL}: {line}\n"))
        .collect()
    }

    /// #581: the monitor may answer the heading click between the press and the release; the
    /// transcript from the press (what `click_window` leaves marked) holds the answer, while
    /// the transcript from the release, which the lane used to wait on, does not.
    #[test]
    fn the_answer_to_a_click_is_found_from_the_press_whichever_side_of_the_release() {
        let press = "[IPC ] console pid=4: [INPT] button left down x=317 y=141 hit=content\n";
        let release = "[IPC ] console pid=4: [INPT] button left up x=317 y=141 hit=content\n";
        let order = format!("[IPC ] console pid={MON}: [MON ] order by=pid pids=1,{SHELL},9\n");
        let before_release = format!("{press}{order}{release}");
        let after_release = format!("{press}{release}{order}");
        for transcript in [&before_release, &after_release] {
            assert_eq!(check_order(transcript, MON, SHELL), Ok(1), "{transcript}");
        }
        let from_release = &before_release[press.len() + order.len()..];
        assert!(check_order(from_release, MON, SHELL).is_err());
    }

    #[test]
    fn the_listing_needs_the_fixture_once_the_refusal_and_the_note() {
        assert_eq!(check_listing(&listed(), SHELL), Ok(()));
        assert!(
            check_listing(&listed(), 7).is_err(),
            "another process's lines"
        );
        let twice = listed().replace(" 1 conn ", " 2 conns ");
        assert!(check_listing(&twice, SHELL)
            .unwrap_err()
            .contains("one connection"));
        // #430: a close only reported at stop still has its bytes.
        let unreported = listed().replace("in   120B", "in     0B");
        assert!(check_listing(&unreported, SHELL)
            .unwrap_err()
            .contains("bytes it read"));
        let read_only = listed().replace("write,create", "read");
        assert!(check_listing(&read_only, SHELL).is_err());
        let with_read = listed().replace("write,create", "read,write,create");
        assert_eq!(check_listing(&with_read, SHELL), Ok(()));
        let no_refusal = listed().replace("10.77.0.50:0/tcp", "10.77.0.51:0/tcp");
        assert!(check_listing(&no_refusal, SHELL).is_err());
        let unfinished: String = listed().lines().take(6).map(|l| format!("{l}\n")).collect();
        assert!(check_listing(&unfinished, SHELL).is_err());
    }

    /// The lane reads what the shell's own `ledger` formatting prints.
    #[test]
    fn the_listing_matches_the_shell_s_own_format() {
        use clean_slate_native_abi::ledger::{PageEnd, Seen};
        use clean_slate_nsh::ledger::{format_section, Section};
        let (mut note, mut fixture, mut refused) = known_rows();
        let seen = Seen {
            boot: 1,
            ns: 5_000_000_000,
            wall: false,
        };
        note.last = seen;
        fixture.last = seen;
        refused.last = seen;
        let end = |matching| PageEnd {
            matching,
            ..PageEnd::default()
        };
        let mut text = String::from("nsh (0x5400)\n");
        text += &format_section(Section::Files, &[LedgerRow::File(note)], &end(1));
        text += &format_section(Section::Net, &[LedgerRow::Destination(fixture)], &end(1));
        text += &format_section(Section::Refused, &[LedgerRow::Refusal(refused)], &end(1));
        let transcript: String = text
            .lines()
            .map(|line| format!("[CON ] pid={SHELL}: {line}\n"))
            .collect();
        assert_eq!(check_listing(&transcript, SHELL), Ok(()), "{text}");
    }

    #[test]
    fn the_lane_waits_for_the_audit_service_to_drain_each_record() {
        let refusal = "[IPC ] console pid=6: [ADT ] #232 7 dest net 10.77.0.50:0/tcp\n";
        let create = "[IPC ] console pid=6: [ADT ] #239 7 create file 0x4d0001 app=0x5400\n";
        let refused = [" dest net ", REFUSED_DESTINATION];
        let created = [" create file ", "app=0x5400"];
        assert_eq!(drained(refusal, 7, &refused), Ok(()));
        assert_eq!(drained(create, 7, &created), Ok(()));
        assert!(drained(create, 7, &refused).is_err());
        assert!(
            drained(refusal, 8, &refused).is_err(),
            "another process's record"
        );
        assert!(drained("[CON ] pid=7: dest net 10.77.0.50:0/tcp\n", 7, &refused).is_err());
    }

    #[test]
    fn order_and_access_lines_come_from_the_monitor() {
        let order = format!("[IPC ] console pid={MON}: [MON ] order by=pid pids=1,2,3,{SHELL},9\n");
        assert_eq!(check_order(&order, MON, SHELL), Ok(3));
        assert!(check_order(&order, MON, 44).is_err());
        assert!(check_order(&order, 30, SHELL).is_err());
        let access = format!(
            "[IPC ] console pid={MON}: [MON ] access pid={SHELL} app=0x5400 files=1 net=2 refused=1\n"
        );
        assert_eq!(check_access(&access, MON, SHELL), Ok((1, 2, 1)));
        let none = access.replace("refused=1", "refused=0");
        assert!(check_access(&none, MON, SHELL).is_err());
        let denied = format!(
            "[IPC ] console pid={MON}: [MON ] access pid={SHELL} app=0x5400 state=not-permitted\n"
        );
        assert!(check_access(&denied, MON, SHELL).is_err());
        let loaded = "[IPC ] console pid=9: [ADT ] ledger apps=3 source=index records=40\n";
        assert!(check_ledger_loaded(loaded).is_ok());
        assert!(check_ledger_loaded(&loaded.replace("apps=3", "apps=0")).is_err());
    }
}
