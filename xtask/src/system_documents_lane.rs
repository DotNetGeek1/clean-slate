//! `cargo xtask test-system-documents` (#416): the Documents app (#415) used the way a person
//! would, on the system image's default desktop, driven over QMP and COM1 on the hooks build
//! (for its pointer lines), with `opt/clean-slate/desktop=q1` on a modern-only VirtIO-GPU.
//! Three boots on one lane-owned disk:
//!
//! 1. **Write**: a click on the rail's Documents slot starts the app. It passes its launch
//!    audit (console, graphics, the Documents folder and its own state directory, no network),
//!    has no last open document (`[DOC ] state last=- source=none`) and lists no files. A
//!    click on New makes `Untitled`; two lines typed on the keyboard and Ctrl-S save it, and a
//!    screendump of the window matches the host render of the same state. The serial shell
//!    (the native shell) then writes `private.txt` in home, outside Documents, and
//!    `cat Documents/Untitled` prints both lines.
//! 2. **Reopen**: on the same disk, `ls` in the serial shell still lists `private.txt`, but
//!    Documents lists one file: its directory capability does not reach the rest of home. The
//!    app opens `Untitled` again by itself, the last document open before the reboot, read
//!    from its state directory (#464, `[DOC ] state last=Untitled source=restored`); a click
//!    on its row changes nothing, and the window matches the host render. A line typed and
//!    not saved leaves the buffer dirty, and a click on the rail's Shutdown makes the app save
//!    it aside (`[DOC ] stop saved=1`) before the guest powers off.
//! 3. **Recovery**: Documents lists `Untitled` and `Untitled.unsaved`, with `Untitled` open
//!    again, as the host renders them, and the recovery file opens with the unsaved text's
//!    byte count. A line is typed into it and not saved, and the compositor is faulted (Ctrl-]
//!    on COM1): the app saves the text aside (#823, `[DOC ] saved name=Untitled.unsaved.unsaved`)
//!    before it ends with `[DOC ] exit reason=compositor-gone`, and `cat` in the serial shell
//!    prints it.

use std::path::Path;
use std::time::{Duration, Instant};

use clean_slate_documents::app::Button;
use clean_slate_documents::mem::MemStore;
use clean_slate_documents::render::{self, button_rect, dirty_dot_rect, row_rect};
use clean_slate_documents::session::buffer_layout;
use clean_slate_documents::store::Name;
use clean_slate_documents::App;
use clean_slate_graphics::{Event, Fixed24_8, Point, Rect};
use clean_slate_raster::{pixel_at, Canvas};
use clean_slate_ui::editor::Limits;
use clean_slate_ui::layout::RectExt;
use clean_slate_ui::shell::RailPower;

use crate::m10_desktop_visual::{center, cursor};
use crate::qmp::image::Screenshot;
use crate::qmp::{InputAction, QCode};
use crate::system_boot::{ensure_data_disk, field, number, start_shell_fixture_peer};
use crate::system_desktop::{whole_line, GIVE_UP_LINES};
use crate::system_desktop_faults::Session;
use crate::system_ledger_lane::said;
use crate::system_monitor_lane::{
    check_boot, check_documents, DOCUMENTS, DOCUMENTS_NAME, DOCUMENTS_SLOT,
};
use crate::system_shell::lines;
use crate::system_shutdown_lane::OFF_LINE;
use crate::system_terminal_lane::{
    config, key_actions, launched_pid, launched_window, text_keys, wait_boot_windows, Lane,
    HOOKS_FEATURE, START,
};
use crate::{workspace_root, XtaskError};

const LANE_TIMEOUT: Duration = Duration::from_secs(600);
const STEP_TIMEOUT: Duration = Duration::from_secs(60);
/// Every row gets a stop notice and up to two seconds; they all answer at once in practice.
const STOP_TIMEOUT: Duration = Duration::from_secs(120);
/// Between key taps: the guest's input path, not the keyboard's queue, is the bottleneck.
const KEY_PACE: Duration = Duration::from_millis(150);
const ARTIFACTS: &str = "system-documents";
const LOGS: [&str; 3] = [
    "system-documents/serial-1.log",
    "system-documents/serial-2.log",
    "system-documents/serial-3.log",
];
/// The app's failures. A stop notice ends it with `exit reason=stopped`, which is expected.
const FORBIDDEN: [&str; 11] = [
    GIVE_UP_LINES[0],
    GIVE_UP_LINES[1],
    "[SHELL] launcher unavailable",
    "[INIT] system stop refused",
    "[DOC ] error op=",
    "[DOC ] exit reason=closed",
    "[DOC ] exit reason=failed",
    "[DOC ] exit reason=connect",
    "[DOC ] exit reason=no-folder",
    "[DOC ] exit reason=out-of-memory",
    COMPOSITOR_GONE,
];
const COMPOSITOR_GONE: &str = "[DOC ] exit reason=compositor-gone";
/// [`FORBIDDEN`] in the boot whose last step faults the compositor: all but
/// [`COMPOSITOR_GONE`], which that step itself refuses until the fault is sent.
const FORBIDDEN_BUT_GONE: &[&str] = FORBIDDEN.split_at(FORBIDDEN.len() - 1).0;
/// The byte on COM1 that faults the compositor in the hooks build.
const COMPOSITOR_FAULT: &[u8] = b"\x1d";

/// The serial shell's manifest row.
pub(crate) const SHELL_ROW: u32 = 0x5400;
/// The name New gives the first file.
pub(crate) const NAME: &str = "Untitled";
const RECOVERY: &str = "Untitled.unsaved";
/// The two lines typed into the new file, each ended by Enter.
const LINES: [&str; 2] = ["hello from clean-slate", "second line"];
/// The line typed in the second boot and never saved.
const DRAFT: &str = "draft";
/// The line typed in the third boot and not saved when the compositor ends, and where the app
/// saves it: aside from the recovery file, which is open.
const LAST: &str = "last words";
const LAST_RECOVERY: &str = "Untitled.unsaved.unsaved";
/// A file in home, outside Documents.
const PRIVATE: &str = "private.txt";

/// What the saved file holds: each typed line and its newline.
fn saved_text() -> String {
    LINES.iter().map(|line| format!("{line}\n")).collect()
}

/// What the recovery file holds: the draft line typed at the start of the reopened file.
fn recovery_text() -> String {
    format!("{DRAFT}\n{}", saved_text())
}

/// What the file saved when the window is lost holds: the last line typed at the start of the
/// recovery file.
fn last_text() -> String {
    format!("{LAST}\n{}", recovery_text())
}

/// One of Documents' `[DOC ]` lines from `pid`, as the text after `[DOC ] {prefix}`.
pub(crate) fn doc_line(segment: &str, pid: u64, prefix: &str) -> Option<String> {
    let want = format!("[IPC ] console pid={pid}: [DOC ] {prefix}");
    lines(segment)
        .filter_map(|line| line.find(&want).map(|at| &line[at + want.len()..]))
        .map(|rest| rest.trim_end().to_owned())
        .next()
}

/// `[DOC ] ready files=N` from `pid`: N.
fn ready_files(segment: &str, pid: u64) -> Result<u64, String> {
    let files = doc_line(segment, pid, "ready files=")
        .ok_or_else(|| format!("Documents pid={pid} has not reported ready"))?;
    files
        .parse()
        .map_err(|_| format!("Documents ready line: files={files:?}"))
}

/// The launch audit's line for Documents names exactly the authority #412 gives it: its
/// console, the graphics client role, the Documents folder and (#464) its own state
/// directory (two directory records, counted under `tmp-objects`), and nothing on the network.
fn check_authority(segment: &str, pid: u64) -> Result<(), String> {
    let prefix = format!("[SVC ] authority service={DOCUMENTS} pid={pid} ");
    let (_, rest) = whole_line(segment, &prefix).ok_or_else(|| format!("no {prefix:?}"))?;
    let rest = format!(" {rest}");
    let directories = number(&rest, "tmp-objects")?;
    if directories != 2 {
        return Err(format!(
            "Documents' launch audit: tmp-objects={directories}, expected 2 (its folder and its state): {rest:?}"
        ));
    }
    for (key, want) in [
        ("console", true),
        ("gfx-client", true),
        ("tmp-objects", true),
        ("network", false),
        ("net-client", false),
        ("net-client-entitlement", false),
        ("observe", false),
        ("ledger-read", false),
        ("matches-manifest", true),
    ] {
        let held = number(&rest, key)?;
        if (held > 0) != want {
            return Err(format!(
                "Documents' launch audit: {key}={held}, expected {}: {rest:?}",
                if want { "at least 1" } else { "0" }
            ));
        }
    }
    Ok(())
}

/// Documents started from the rail with `files` files listed: returns its pid.
fn check_started(segment: &str, files: u64) -> Result<u64, String> {
    let pid = check_documents(segment)?;
    check_authority(segment, pid)?;
    let listed = ready_files(segment, pid)?;
    if listed != files {
        return Err(format!(
            "Documents pid={pid} lists {listed} files, expected {files}"
        ));
    }
    Ok(pid)
}

/// `[DOC ] {what} name={name} bytes={bytes}` from `pid`.
pub(crate) fn check_named(
    segment: &str,
    pid: u64,
    what: &str,
    name: &str,
    bytes: usize,
) -> Result<(), String> {
    let prefix = format!("{what} name={name} ");
    let rest = doc_line(segment, pid, &prefix)
        .ok_or_else(|| format!("no \"[DOC ] {prefix}\" from Documents pid={pid}"))?;
    let rest = format!(" {rest}");
    let got = field(&rest, "bytes");
    if got != Some(bytes.to_string().as_str()) {
        return Err(format!(
            "Documents {what} {name} with bytes={got:?}, expected {bytes}"
        ));
    }
    Ok(())
}

/// The stop notice reached Documents: with `draft`, it saved the dirty buffer aside first.
fn check_stop(segment: &str, pid: u64, draft: bool) -> Result<(), String> {
    if draft {
        check_named(segment, pid, "saved", RECOVERY, recovery_text().len())?;
    }
    let want = if draft { "1" } else { "0" };
    match doc_line(segment, pid, "stop saved=").as_deref() {
        Some(got) if got == want => Ok(()),
        Some(other) => Err(format!("Documents stop saved={other}, expected {want}")),
        None => Err(format!(
            "no \"[DOC ] stop saved=\" from Documents pid={pid}"
        )),
    }
}

/// #823: Documents lost its window with text not saved: it saved the text aside, and only then
/// ended, as an app whose compositor is gone and not as one that was stopped.
fn check_loss(segment: &str, pid: u64) -> Result<(), String> {
    check_named(segment, pid, "saved", LAST_RECOVERY, last_text().len())?;
    let from = |text: &str| segment.find(&format!("[IPC ] console pid={pid}: {text}"));
    let gone =
        from(COMPOSITOR_GONE).ok_or_else(|| format!("no {COMPOSITOR_GONE:?} from pid={pid}"))?;
    if from("[DOC ] saved ") > Some(gone) {
        return Err("Documents ended before it saved the text".to_owned());
    }
    match doc_line(segment, pid, "stop saved=") {
        Some(_) => Err("Documents took the loss of its window for a stop".to_owned()),
        None => Ok(()),
    }
}

/// #464: what Documents `pid` restored from its state directory at launch:
/// `[DOC ] state {want}`.
pub(crate) fn check_state(segment: &str, pid: u64, want: &str) -> Result<(), String> {
    match doc_line(segment, pid, "state ").as_deref() {
        Some(got) if got == want => Ok(()),
        Some(other) => Err(format!(
            "Documents pid={pid} state {other:?}, expected {want:?}"
        )),
        None => Err(format!("no \"[DOC ] state\" from Documents pid={pid}")),
    }
}

/// A file named `name` in the serial shell's `ls`: a line ending in ` name`.
fn listed_by_shell(segment: &str, shell: u64, name: &str) -> Result<(), String> {
    let prefix = format!("[CON ] pid={shell}: ");
    let found = lines(segment)
        .filter_map(|line| {
            line.find(&prefix)
                .map(|at| line[at + prefix.len()..].trim_end())
        })
        .any(|text| text.ends_with(&format!(" {name}")));
    if found {
        Ok(())
    } else {
        Err(format!("the serial shell's ls has not listed {name}"))
    }
}

/// A window-coordinate point as the compositor sends it.
pub(crate) fn motion(at: Point) -> Event {
    Event::PointerMotion {
        time_ns: 0,
        x: Fixed24_8(at.x << 8),
        y: Fixed24_8(at.y << 8),
    }
}

/// The window state each capture is compared against.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shown {
    /// Boot 1: New, the two lines typed and saved, the pointer on New.
    Saved,
    /// Boot 2: the saved file open again (#464), the pointer on its row.
    Reopened,
    /// Boot 3: both files listed, the saved file open again, the pointer outside the window.
    Recovered,
}

/// The app the lane drove, rebuilt on the host over an in-memory folder.
fn host_app(shown: Shown) -> App {
    let saved = saved_text();
    let recovered = recovery_text();
    let mut store = match shown {
        Shown::Saved => MemStore::new(),
        Shown::Reopened => MemStore::with(&[(NAME, saved.as_bytes())]),
        Shown::Recovered => {
            MemStore::with(&[(NAME, saved.as_bytes()), (RECOVERY, recovered.as_bytes())])
        }
    };
    let mut app = App::new(Limits::DOCUMENT);
    app.refresh(&mut store);
    match shown {
        Shown::Saved => {
            app.event(&motion(new_button()), &mut store);
            app.click(Button::New, &mut store);
            app.editor_mut()
                .type_text(&saved)
                .expect("the typed lines fit");
            assert!(app.save(&mut store), "the host save");
        }
        Shown::Reopened => {
            app.open(Name::new(NAME.as_bytes()), &mut store);
            app.event(&motion(center(row_rect(0))), &mut store);
        }
        Shown::Recovered => app.open(Name::new(NAME.as_bytes()), &mut store),
    }
    app.take_lines();
    app
}

fn host_render(shown: Shown) -> Vec<u8> {
    let layout = buffer_layout().expect("the Documents layout");
    let mut pixels = vec![0u8; layout.byte_len() as usize];
    let mut canvas = Canvas::new(&mut pixels, layout).expect("canvas");
    render::paint(&mut canvas, &host_app(shown));
    pixels
}

pub(crate) fn new_button() -> Point {
    center(button_rect(Button::New, None).expect("the New button"))
}

/// Pixels of the window (content at `origin`) that differ from the host render, outside
/// `exclude` (output coordinates), and how many were compared.
fn window_diff(
    shot: &Screenshot,
    origin: Point,
    pixels: &[u8],
    exclude: &[Rect],
) -> (usize, usize) {
    let layout = buffer_layout().expect("the Documents layout");
    let whole = render::whole();
    let (mut compared, mut mismatched) = (0, 0);
    for y in 0..whole.height {
        for x in 0..whole.width {
            let at = Point {
                x: origin.x + x as i32,
                y: origin.y + y as i32,
            };
            if exclude.iter().any(|rect| rect.contains(at)) || at.x < 0 || at.y < 0 {
                continue;
            }
            let (Some(got), Some(want)) = (
                shot.pixel(at.x as u32, at.y as u32),
                pixel_at(pixels, layout, x, y),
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

/// The capture shows the window exactly as the host renders `shown`, the pointer aside.
fn check_capture(
    shot: &Screenshot,
    origin: Point,
    shown: Shown,
    pointer: Point,
) -> Result<(), String> {
    let pixels = host_render(shown);
    let (compared, mismatched) = window_diff(shot, origin, &pixels, &[cursor(pointer)]);
    let whole = render::whole();
    // Most of the window must be on screen for the comparison to mean anything.
    if compared < (whole.width * whole.height) as usize / 2 || mismatched != 0 {
        return Err(format!(
            "the Documents window ({shown:?}): {mismatched} of {compared} pixels differ from the host render"
        ));
    }
    Ok(())
}

/// The window's dirty dot for the open `name` shows in the capture: the accent colour.
fn check_dirty(shot: &Screenshot, origin: Point, name: &str) -> Result<(), String> {
    let dot = dirty_dot_rect(name);
    let at = center(dot);
    let want = clean_slate_documents::app::THEME.palette.accent_cyan;
    let got = shot.pixel((origin.x + at.x) as u32, (origin.y + at.y) as u32);
    if got == Some([want.r, want.g, want.b]) {
        Ok(())
    } else {
        Err(format!(
            "no dirty dot after the draft line: {got:?} at x={} y={}",
            at.x, at.y
        ))
    }
}

/// The window of Documents `pid`, started from the rail: the one the compositor names by that
/// pid after its launch, not a boot window or another app's that maps meanwhile.
fn documents_window(segment: &str, pid: u64) -> Result<Point, String> {
    launched_window(segment, DOCUMENTS, pid)
        .ok_or_else(|| format!("no [WIN ] created line of Documents pid={pid}"))
}

impl Lane {
    /// Clicks the Documents window (content at `origin`) at `at` in window coordinates.
    pub(crate) fn click_documents(&mut self, origin: Point, at: Point) -> Result<(), XtaskError> {
        self.move_to(Point {
            x: origin.x + at.x,
            y: origin.y + at.y,
        })?;
        self.button(true, "content")?;
        self.button(false, "content")
    }

    /// Types `text` and Enter on the keyboard into the focused window.
    fn type_keys(&mut self, text: &str) -> Result<(), XtaskError> {
        for (key, shifted) in text_keys(text) {
            self.session.input("type", &key_actions(key, shifted))?;
            self.pace(KEY_PACE)?;
        }
        Ok(())
    }

    /// Starts Documents from the rail with `files` listed and raises its window: its pid and
    /// where its content is. It waits for the desktop's boot windows first, so Documents'
    /// window does not open under one that maps later.
    pub(crate) fn open_documents(&mut self, files: u64) -> Result<(u64, Point), XtaskError> {
        wait_boot_windows(&mut self.session, "SDC ")?;
        let pid = self.rail_click(DOCUMENTS_SLOT, "documents start", &mut |segment| {
            check_started(segment, files)
        })?;
        let origin = self
            .session
            .wait("documents window", STEP_TIMEOUT, &mut |segment| {
                documents_window(segment, pid)
            })?;
        // A window that maps while another has focus opens behind it; the second click raises it.
        self.rail_switch(DOCUMENTS_SLOT, DOCUMENTS_NAME)?;
        println!(
            "\n[SDC ] Documents pid={pid} lists {files} files, window at x={} y={}",
            origin.x, origin.y
        );
        Ok((pid, origin))
    }

    /// A screendump named `name`, compared with the host render of `shown`.
    fn compare(&mut self, name: &str, origin: Point, shown: Shown) -> Result<(), XtaskError> {
        self.pace(Duration::from_millis(1500))?;
        let shot = self.screendump(name)?;
        if let Err(error) = check_capture(&shot, origin, shown, self.pointer) {
            return self.session.fail(error);
        }
        println!("\n[SDC ] the window matches the host render ({shown:?})");
        Ok(())
    }

    /// Runs `command` in the serial shell and waits for `check`.
    pub(crate) fn serial(
        &mut self,
        what: &str,
        command: &str,
        check: &mut dyn FnMut(&str) -> Result<(), String>,
    ) -> Result<(), XtaskError> {
        self.session.mark();
        self.session
            .type_serial(format!("{command}\r").as_bytes())?;
        self.session.wait(what, STEP_TIMEOUT, check)
    }
}

pub(crate) const CTRL_S: [InputAction; 4] = [
    InputAction::Key {
        qcode: QCode::CTRL,
        down: true,
    },
    InputAction::Key {
        qcode: QCode::S,
        down: true,
    },
    InputAction::Key {
        qcode: QCode::S,
        down: false,
    },
    InputAction::Key {
        qcode: QCode::CTRL,
        down: false,
    },
];

fn boot(
    disk: &Path,
    fixture_port: u16,
    forbidden: &'static [&'static str],
    log: &'static str,
) -> Result<(Lane, u64), XtaskError> {
    let session = Session::start(
        &[HOOKS_FEATURE],
        config(disk, fixture_port),
        true,
        forbidden,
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
    let shell = lane
        .session
        .wait("serial shell", STEP_TIMEOUT, &mut |segment| {
            launched_pid(segment, SHELL_ROW)
        })?;
    Ok((lane, shell))
}

/// Clicks the rail's Shutdown and waits for the kernel's power-off, Documents' stop line on
/// the way (see [`check_stop`]).
fn shut_down(mut lane: Lane, documents: u64, draft: bool) -> Result<(), XtaskError> {
    lane.power_click(RailPower::ShutDown)?;
    let status = lane.session.wait_for_exit("power-off", STOP_TIMEOUT)?;
    let transcript = lane.session.transcript();
    if let Err(error) = check_stop(&transcript, documents, draft) {
        return lane.session.fail(error);
    }
    if !transcript.contains(OFF_LINE) {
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

fn write(disk: &Path, fixture_port: u16) -> Result<(), XtaskError> {
    println!("[SDC ] step: first boot");
    let (mut lane, shell) = boot(disk, fixture_port, &FORBIDDEN, LOGS[0])?;

    println!("\n[SDC ] step: open Documents from the rail");
    // Each boot is its own QEMU session: the boot windows are the only ones up.
    let (documents, origin) = lane.open_documents(0)?;
    if let Err(error) = check_state(&lane.session.transcript(), documents, "last=- source=none") {
        return lane.session.fail(error);
    }

    println!("\n[SDC ] step: New");
    lane.session.mark();
    let mark = lane.session.offset();
    lane.click_documents(origin, new_button())?;
    lane.session.mark_at(mark);
    lane.session
        .wait("new file", STEP_TIMEOUT, &mut |segment| {
            doc_line(segment, documents, &format!("created name={NAME}"))
                .map(|_| ())
                .ok_or_else(|| format!("Documents has not made {NAME}"))?;
            check_named(segment, documents, "open", NAME, 0)
        })?;

    println!("\n[SDC ] step: type two lines and save");
    lane.pace(Duration::from_millis(500))?;
    for line in LINES {
        lane.type_keys(line)?;
    }
    lane.session.mark();
    lane.session.input("ctrl-s", &CTRL_S)?;
    let bytes = saved_text().len();
    lane.session.wait("save", STEP_TIMEOUT, &mut |segment| {
        check_named(segment, documents, "saved", NAME, bytes)
    })?;
    println!("\n[SDC ] Documents saved {NAME} with {bytes} bytes");
    lane.compare("saved", origin, Shown::Saved)?;

    println!("\n[SDC ] step: the serial shell writes {PRIVATE} and reads the document");
    lane.serial(
        "private file",
        &format!("echo secret > {PRIVATE} && echo wrote-private"),
        &mut |segment| {
            if said(segment, shell, "wrote-private") {
                Ok(())
            } else {
                Err(format!("the serial shell has not written {PRIVATE}"))
            }
        },
    )?;
    lane.serial(
        "cat",
        &format!("cat Documents/{NAME}"),
        &mut |segment| match LINES.iter().find(|line| !said(segment, shell, line)) {
            None => Ok(()),
            Some(line) => Err(format!("cat Documents/{NAME} has not printed {line:?}")),
        },
    )?;

    println!("\n[SDC ] step: shut down from the rail");
    shut_down(lane, documents, false)
}

fn reopen(disk: &Path, fixture_port: u16) -> Result<(), XtaskError> {
    println!("\n[SDC ] step: second boot on the same disk");
    let (mut lane, shell) = boot(disk, fixture_port, &FORBIDDEN, LOGS[1])?;
    lane.serial("ls", "ls", &mut |segment| {
        listed_by_shell(segment, shell, PRIVATE)
    })?;
    println!("\n[SDC ] {PRIVATE} is in home");

    println!("\n[SDC ] step: Documents lists only its own folder");
    let (documents, origin) = lane.open_documents(1)?;

    println!("\n[SDC ] step: {NAME}, the last document open before the reboot, is open again");
    let bytes = saved_text().len();
    let transcript = lane.session.transcript();
    if let Err(error) = check_state(
        &transcript,
        documents,
        &format!("last={NAME} source=restored"),
    )
    .and_then(|()| check_named(&transcript, documents, "open", NAME, bytes))
    {
        return lane.session.fail(error);
    }
    println!("\n[SDC ] Documents pid={documents} restored {NAME} from its state directory");
    // The open file's row: a click there changes nothing, and puts the pointer where the host
    // render has it.
    lane.click_documents(origin, center(row_rect(0)))?;
    lane.compare("reopened", origin, Shown::Reopened)?;

    println!("\n[SDC ] step: a line typed and not saved");
    lane.type_keys(DRAFT)?;
    lane.pace(Duration::from_millis(1000))?;
    let shot = lane.screendump("draft")?;
    if let Err(error) = check_dirty(&shot, origin, NAME) {
        return lane.session.fail(error);
    }

    println!("\n[SDC ] step: shut down from the rail with the draft unsaved");
    shut_down(lane, documents, true)?;
    println!("\n[SDC ] Documents saved the draft to {RECOVERY} at the stop");
    Ok(())
}

fn recover(disk: &Path, fixture_port: u16) -> Result<(), XtaskError> {
    println!("\n[SDC ] step: third boot on the same disk");
    let (mut lane, shell) = boot(disk, fixture_port, FORBIDDEN_BUT_GONE, LOGS[2])?;
    let (documents, origin) = lane.open_documents(2)?;
    lane.compare("recovered", origin, Shown::Recovered)?;

    println!("\n[SDC ] step: open {RECOVERY}");
    lane.session.mark();
    let mark = lane.session.offset();
    lane.click_documents(origin, center(row_rect(1)))?;
    lane.session.mark_at(mark);
    let bytes = recovery_text().len();
    lane.session.wait("open", STEP_TIMEOUT, &mut |segment| {
        check_named(segment, documents, "open", RECOVERY, bytes)
    })?;
    let _ = lane.screendump("recovery-open")?;

    println!("\n[SDC ] step: a line typed and not saved when the compositor ends");
    lane.type_keys(LAST)?;
    lane.pace(Duration::from_millis(1000))?;
    let shot = lane.screendump("last-words")?;
    if let Err(error) = check_dirty(&shot, origin, RECOVERY) {
        return lane.session.fail(error);
    }
    if lane.session.transcript().contains(COMPOSITOR_GONE) {
        return lane
            .session
            .fail(format!("{COMPOSITOR_GONE:?} before the fault"));
    }
    let faulted = Instant::now();
    lane.session.type_serial(COMPOSITOR_FAULT)?;
    lane.session.wait("rescue", STEP_TIMEOUT, &mut |segment| {
        check_loss(segment, documents)
    })?;
    println!(
        "\n[SDC ] Documents saved the text to {LAST_RECOVERY} and ended within {} ms of the fault",
        faulted.elapsed().as_millis()
    );
    let text = last_text();
    lane.serial(
        "cat the rescued text",
        &format!("cat Documents/{LAST_RECOVERY}"),
        &mut |segment| match text.lines().find(|line| !said(segment, shell, line)) {
            None => Ok(()),
            Some(line) => Err(format!(
                "cat Documents/{LAST_RECOVERY} has not printed {line:?}"
            )),
        },
    )?;
    lane.session.finish()?;
    Ok(())
}

/// `cargo xtask test-system-documents`, on a fresh lane-owned disk.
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
    let result = write(&disk, peer.port())
        .and_then(|()| reopen(&disk, peer.port()))
        .and_then(|()| recover(&disk, peer.port()));
    peer.shutdown();
    result?;
    println!("[SDC ] test-system-documents PASS");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOC: u64 = 33;
    const SHELL: u64 = 6;

    fn started(files: u64) -> String {
        format!(
            "[IPC ] console pid=7: [SHELL] rail start=documents\n\
             [SVC ] launch service={DOCUMENTS} pid={DOC} gen=1\n\
             [SVC ] authority service={DOCUMENTS} pid={DOC} lifecycle-control=0 console=1 block-device=0 object-service=0 network=0 net-client=0 net-client-entitlement=0 tmp-objects=2 gfx-serve=0 gfx-shell=0 gfx-client=1 gfx-settings=0 display=0 input=0 audit-read=0 audit-store=0 con-serve=0 con-device=0 con-client=1 launch-serve=0 launch-client=0 launch-start-with=0 power=0 observe=0 ledger-serve=0 ledger-read=0 ledger-names=0 app-names=0 other=0 revoked=0 allowance=0 outside=0 matches-manifest=1\n\
             [IPC ] console pid={DOC}: [DOC ] start\n\
             [IPC ] console pid={DOC}: [DOC ] ready files={files}\n"
        )
    }

    #[test]
    fn documents_starts_with_its_folder_alone_and_the_file_count() {
        assert_eq!(check_started(&started(0), 0), Ok(DOC));
        assert_eq!(check_started(&started(2), 2), Ok(DOC));
        assert!(check_started(&started(2), 1)
            .unwrap_err()
            .contains("lists 2 files"));
        let networked = started(0).replace("net-client=0", "net-client=1");
        assert!(check_started(&networked, 0)
            .unwrap_err()
            .contains("net-client=1"));
        let no_state = started(0).replace("tmp-objects=2", "tmp-objects=1");
        assert!(check_started(&no_state, 0)
            .unwrap_err()
            .contains("tmp-objects=1"));
        let no_folder = started(0).replace("tmp-objects=2", "tmp-objects=0");
        assert!(check_started(&no_folder, 0).is_err());
        let audit = started(0).replace("matches-manifest=1", "matches-manifest=0");
        assert!(check_started(&audit, 0).is_err());
    }

    /// #604, #613: Documents' window is the one the compositor names by Documents' pid. A boot
    /// window that maps after the rail click and after Documents' launch is not Documents', nor
    /// is another app's window that maps before Documents' own, nor a line before the launch.
    #[test]
    fn documents_window_is_the_one_named_by_its_pid() {
        let compositor = |line: &str| format!("[IPC ] console pid=4: [WIN ] {line}\n");
        let (head, tail) = started(0)
            .split_once("[IPC ] console pid=33: [DOC ] start\n")
            .map(|(head, tail)| (head.to_owned(), tail.to_owned()))
            .unwrap();
        let early = format!(
            "{}{head}[IPC ] console pid={DOC}: [DOC ] start\n{}{tail}",
            compositor(&format!("created x=89 y=33 windows=1 pid={DOC}")),
            compositor("created x=153 y=97 windows=2 pid=13"),
        );
        assert!(documents_window(&early, DOC).is_err());
        let segment = format!(
            "{early}{}{}",
            compositor("created x=185 y=129 windows=3 pid=17"),
            compositor(&format!("created x=217 y=161 windows=4 pid={DOC}")),
        );
        assert_eq!(
            documents_window(&segment, DOC),
            Ok(Point { x: 217, y: 161 })
        );
        assert!(documents_window(&segment, DOC + 1).is_err());
    }

    #[test]
    fn named_lines_need_the_name_and_byte_count_from_documents() {
        let saved = format!("[IPC ] console pid={DOC}: [DOC ] saved name={NAME} bytes=35\n");
        assert_eq!(saved_text().len(), 35);
        assert_eq!(check_named(&saved, DOC, "saved", NAME, 35), Ok(()));
        assert!(check_named(&saved, DOC, "saved", NAME, 34).is_err());
        assert!(check_named(&saved, DOC + 1, "saved", NAME, 35).is_err());
        assert!(check_named(&saved, DOC, "saved", RECOVERY, 35).is_err());
        assert!(check_named(&saved, DOC, "open", NAME, 35).is_err());
    }

    /// #464: the state line names what was restored, from this Documents only.
    #[test]
    fn the_state_line_must_say_what_was_restored() {
        let restored =
            format!("[IPC ] console pid={DOC}: [DOC ] state last={NAME} source=restored\n");
        let want = format!("last={NAME} source=restored");
        assert_eq!(check_state(&restored, DOC, &want), Ok(()));
        assert!(check_state(&restored, DOC + 1, &want).is_err());
        assert!(check_state(&restored, DOC, "last=- source=none").is_err());
        let none = format!("[IPC ] console pid={DOC}: [DOC ] state last={NAME} source=none\n");
        assert!(check_state(&none, DOC, &want).is_err());
    }

    #[test]
    fn the_stop_saves_the_draft_aside_only_when_there_is_one() {
        let bytes = recovery_text().len();
        let draft = format!(
            "[IPC ] console pid={DOC}: [DOC ] saved name={RECOVERY} bytes={bytes}\n\
             [IPC ] console pid={DOC}: [DOC ] stop saved=1\n"
        );
        assert_eq!(check_stop(&draft, DOC, true), Ok(()));
        assert!(check_stop(&draft, DOC, false).is_err());
        let clean = format!("[IPC ] console pid={DOC}: [DOC ] stop saved=0\n");
        assert_eq!(check_stop(&clean, DOC, false), Ok(()));
        assert!(check_stop(&clean, DOC, true).is_err());
    }

    #[test]
    fn a_lost_window_saves_the_text_and_then_ends_without_a_stop() {
        assert!(!text_keys(LAST).is_empty());
        let recovery = Name::new(RECOVERY.as_bytes()).recovery();
        assert_eq!(recovery.display(), LAST_RECOVERY);
        let bytes = last_text().len();
        let saved =
            format!("[IPC ] console pid={DOC}: [DOC ] saved name={LAST_RECOVERY} bytes={bytes}\n");
        let gone = format!("[IPC ] console pid={DOC}: {COMPOSITOR_GONE}\n");
        let stop = format!("[IPC ] console pid={DOC}: [DOC ] stop saved=1\n");
        assert_eq!(check_loss(&format!("{saved}{gone}"), DOC), Ok(()));
        for bad in [
            gone.clone(),
            saved.clone(),
            format!("{gone}{saved}"),
            format!("{saved}{stop}{gone}"),
        ] {
            assert!(check_loss(&bad, DOC).is_err(), "{bad}");
        }
    }

    /// Only the boot that faults the compositor lets Documents lose it, and nothing else.
    #[test]
    fn the_boot_with_the_fault_forbids_all_else() {
        assert!(FORBIDDEN.contains(&COMPOSITOR_GONE));
        let others: Vec<&str> = FORBIDDEN
            .into_iter()
            .filter(|line| *line != COMPOSITOR_GONE)
            .collect();
        assert_eq!(FORBIDDEN_BUT_GONE, others);
    }

    #[test]
    fn the_shell_lists_the_private_file_by_name() {
        let ls = format!(
            "[CON ] pid={SHELL}: nsh$ ls\n[CON ] pid={SHELL}:        7  {PRIVATE}\n[CON ] pid={SHELL}:        -  Documents/\n"
        );
        assert_eq!(listed_by_shell(&ls, SHELL, PRIVATE), Ok(()));
        assert!(listed_by_shell(&ls, SHELL + 1, PRIVATE).is_err());
        assert!(listed_by_shell(&ls, SHELL, "note.txt").is_err());
    }

    #[test]
    fn the_typed_text_has_keys_and_the_recovery_name_is_the_app_s() {
        for line in LINES.iter().chain([&DRAFT]) {
            assert!(!text_keys(line).is_empty());
        }
        assert_eq!(Name::new(NAME.as_bytes()).recovery().display(), RECOVERY);
        assert_eq!(
            clean_slate_documents::app::untitled(|_| false).map(|n| n.display().to_owned()),
            Some(NAME.to_owned())
        );
    }

    /// The host states the captures are compared with are the ones the lane drives to.
    #[test]
    fn the_host_states_match_the_lane_s_steps() {
        let saved = host_app(Shown::Saved);
        assert_eq!(saved.files().len(), 1);
        assert!(!saved.is_dirty());
        assert_eq!(saved.editor().bytes(), saved_text().as_bytes());
        assert_eq!(
            saved.hover(),
            Some(clean_slate_documents::app::Target::Button(Button::New))
        );
        let reopened = host_app(Shown::Reopened);
        assert_eq!(
            reopened.open_file().map(|f| f.name.display().to_owned()),
            Some(NAME.to_owned())
        );
        assert!(reopened.notice().is_none());
        let recovered = host_app(Shown::Recovered);
        assert_eq!(recovered.files().len(), 2);
        assert_eq!(
            recovered.open_file().map(|f| f.name.display().to_owned()),
            Some(NAME.to_owned())
        );
        for shown in [Shown::Saved, Shown::Reopened, Shown::Recovered] {
            assert!(host_render(shown).iter().any(|&byte| byte != 0));
        }
    }
}
