//! `cargo xtask test-system-text` (#474): the text epic (#468) end to end, on the system
//! image's default desktop, driven over QMP and COM1 on the hooks build (for its pointer lines),
//! with `opt/clean-slate/desktop=q1` on a modern-only VirtIO-GPU. One QEMU session on a
//! lane-owned disk, restarted once from the rail:
//!
//! 1. **Boot**: init settles; the Settings boot instance (`settings-apply`, #473) finds no
//!    record on the fresh disk (`[SET ] boot src=none`).
//! 2. **Settings**: a click on the rail's Settings slot starts the app. It passes its launch
//!    audit (console, graphics with the settings right, its own state directory, no network)
//!    and opens on the keyboard page with the US layout and no record. A click on the German
//!    row must make it send the layout (`[SET ] kb=de`) and save the record.
//! 3. **Documents**: a click on the rail's Documents slot starts the app, New makes `Untitled`,
//!    and the lane presses the physical keys [`TYPED`]: keys that type other characters under
//!    German than under US, the German acute dead key followed by `e`, then Enter. Ctrl-S must
//!    save `Untitled` with the byte count of the German line ([`GERMAN_LINE`], UTF-8).
//! 4. **The bytes**: the serial shell (the native shell) must print the German line for
//!    `cat Documents/Untitled`, and `wc` must count its UTF-8 bytes.
//! 5. **Restart**: a click on the rail's Restart resets the machine. In the second boot the
//!    Settings boot instance must apply the saved layout (`[SET ] boot kb=de ... applied`).
//!    Documents opens `Untitled` again; the same keys typed at its start and saved must give
//!    the German line again, so the file holds it twice (`cat`, `wc`).
//! 6. **Capture**: a screendump of the Documents window must match the host render of the same
//!    steps at probe points in the editor where the German text and the text the same keys type
//!    under US draw differently, and at two points of the window's frame. The capture is
//!    retried until it matches or [`CAPTURE_TIMEOUT`] ends, so the lane does not depend on how
//!    long the last frame takes to reach the screen.

use std::path::Path;
use std::time::{Duration, Instant};

use clean_slate_documents::mem::MemStore;
use clean_slate_documents::render::{self, editor_rect, row_rect};
use clean_slate_documents::session::buffer_layout;
use clean_slate_documents::store::Name;
use clean_slate_documents::App;
use clean_slate_graphics::input::{KeyUsage, Modifiers};
use clean_slate_graphics::keymap::{self, Composer, Layout, LayoutId};
use clean_slate_graphics::Point;
use clean_slate_raster::{pixel_at, Canvas};
use clean_slate_service_fixtures::{SETTINGS_APPLY_SERVICE_ID, SETTINGS_SERVICE_ID};
use clean_slate_settings::app::Page;
use clean_slate_settings::record::{layouts, TextSize};
use clean_slate_ui::editor::Limits;
use clean_slate_ui::layout::RectExt;
use clean_slate_ui::shell::RailPower;

use crate::guest_reboot::KERNEL_BOOT_BANNER;
use crate::m10_desktop_visual::{center, cursor};
use crate::qmp::image::Screenshot;
use crate::qmp::QCode;
use crate::system_boot::{ensure_data_disk, number, start_shell_fixture_peer};
use crate::system_desktop::{whole_line, GIVE_UP_LINES};
use crate::system_desktop_faults::Session;
use crate::system_documents_lane::{
    check_named, check_state, doc_line, motion, new_button, CTRL_S, NAME, SHELL_ROW,
};
use crate::system_ledger_lane::console_lines;
use crate::system_monitor_lane::{check_boot, DOCUMENTS_SLOT};
use crate::system_shell::lines;
use crate::system_shutdown_lane::RESET_LINE;
use crate::system_terminal_lane::{
    config, key_actions, launched_pid, launched_window, wait_boot_windows, Lane, HOOKS_FEATURE,
    START,
};
use crate::{workspace_root, XtaskError};

const LANE_TIMEOUT: Duration = Duration::from_secs(900);
const STEP_TIMEOUT: Duration = Duration::from_secs(60);
/// Every row gets a stop notice and up to two seconds; they all answer at once in practice.
const STOP_TIMEOUT: Duration = Duration::from_secs(120);
/// Between key taps: the guest's input path, not the keyboard's queue, is the bottleneck.
const KEY_PACE: Duration = Duration::from_millis(150);
/// How long the Documents window has to show the saved text, and how often it is captured.
const CAPTURE_TIMEOUT: Duration = Duration::from_secs(20);
const CAPTURE_RETRY: Duration = Duration::from_millis(500);
const ARTIFACTS: &str = "system-text";
const SERIAL_LOG: &str = "system-text/serial.log";
/// The apps' failures. A stop notice ends each with `exit reason=stopped`, which is expected.
const FORBIDDEN: [&str; 17] = [
    GIVE_UP_LINES[0],
    GIVE_UP_LINES[1],
    "[SHELL] launcher unavailable",
    "[INIT] system stop refused",
    "[SHELL] stop result=refused",
    "[DOC ] error op=",
    "[DOC ] exit reason=closed",
    "[DOC ] exit reason=compositor-gone",
    "[DOC ] exit reason=failed",
    "[DOC ] exit reason=connect",
    "[SET ] kb refused",
    "[SET ] save failed",
    "[SET ] exit reason=closed",
    "[SET ] exit reason=compositor-gone",
    "[SET ] exit reason=failed",
    "[SET ] exit reason=connect",
    "[SET ] exit reason=wait-failed",
];

const SETTINGS: u32 = SETTINGS_SERVICE_ID.0;
const SETTINGS_APPLY: u32 = SETTINGS_APPLY_SERVICE_ID.0;
/// Settings' rail slot: init lists its launchable rows in manifest order, and Settings
/// (#473) comes after Documents.
const SETTINGS_SLOT: usize = DOCUMENTS_SLOT + 1;
const SETTINGS_NAME: &str = "settings";
/// The layout the lane chooses.
const GERMAN: LayoutId = LayoutId::DE;

/// HID usage of Enter, which types no text: the editor takes it as a key.
const ENTER: u16 = 0x28;
/// The physical keys the lane presses in Documents, unshifted, with their HID usage (page 7):
/// Y and Z swap places on QWERTZ, the US `;`, `'`, `[` and `-` keys type ö, ä, ü and ß, and the
/// US `=` key is German's acute dead key, which makes the next `e` an é. Then Enter.
const TYPED: [(QCode, u16); 9] = [
    (QCode::Y, 0x1C),
    (QCode::Z, 0x1D),
    (QCode::SEMICOLON, 0x33),
    (QCode::APOSTROPHE, 0x34),
    (QCode::BRACKET_LEFT, 0x2F),
    (QCode::MINUS, 0x2D),
    (QCode::EQUAL, 0x2E),
    (QCode::E, 0x08),
    (QCode::RET, ENTER),
];
/// What [`TYPED`] types under German, Enter aside.
const GERMAN_LINE: &str = "zy\u{f6}\u{e4}\u{fc}\u{df}\u{e9}";
/// What the same keys type under US: what the file would hold if the layout never changed.
const US_LINE: &str = "yz;'[-=e";

/// What `layout` makes of [`TYPED`], as the compositor composes it (#472): a dead key types
/// nothing and changes the next character.
fn typed_text(layout: &Layout) -> String {
    let none = Modifiers::from_bits(0).expect("no modifiers");
    let mut composer = Composer::new();
    let mut text = String::new();
    for (_, usage) in TYPED {
        if usage == ENTER {
            text.push('\n');
            continue;
        }
        let usage = KeyUsage(usage);
        let composed = composer.press(usage, layout.lookup(usage, none, false));
        if let Some(run) = composed.text {
            text.push_str(run.as_str());
        }
    }
    text
}

/// The file after `boots` rounds of [`TYPED`] under German: each typed at the start of the file.
fn saved_text(boots: usize) -> String {
    typed_text(&keymap::DE).repeat(boots)
}

/// What `pid` wrote as Settings, one `[SET ]` line each, as the text after `[SET ] `.
fn set_lines(segment: &str, pid: u64) -> Vec<&str> {
    let want = format!("[IPC ] console pid={pid}: [SET ] ");
    lines(segment)
        .filter_map(|line| {
            line.find(&want)
                .map(|at| line[at + want.len()..].trim_end())
        })
        .collect()
}

/// `pid` wrote the `[SET ] {want}` line.
fn set_said(segment: &str, pid: u64, want: &str) -> Result<(), String> {
    if set_lines(segment, pid).contains(&want) {
        Ok(())
    } else {
        Err(format!("no \"[SET ] {want}\" from Settings pid={pid}"))
    }
}

/// The settings `[SET ]` lines summarise: `kb=de mode=- text=standard`.
fn summary(layout: LayoutId) -> String {
    let name = keymap::by_id(layout).map_or("?", |layout| layout.name);
    format!("kb={name} mode=- text={}", TextSize::Standard.word())
}

/// The Settings boot instance's result line, `[SET ] boot ...` (not its `start` or `exit`
/// lines), must be `[SET ] {want}`. Returns its pid.
fn check_apply(segment: &str, want: &str) -> Result<u64, String> {
    let pid = launched_pid(segment, SETTINGS_APPLY)?;
    let results: Vec<&str> = set_lines(segment, pid)
        .into_iter()
        .filter(|line| line.starts_with("boot ") && *line != "boot start")
        .filter(|line| !line.starts_with("boot exit "))
        .collect();
    match results.as_slice() {
        [] => Err(format!(
            "the Settings boot instance pid={pid} has not said what it applied"
        )),
        [one] if *one == want => Ok(pid),
        other => Err(format!(
            "the Settings boot instance pid={pid} said {other:?}, expected [{want:?}]"
        )),
    }
}

/// The launch audit's line for Settings names exactly the authority #473 gives it: its
/// console, graphics with the settings right, its own state directory (one
/// record under `tmp-objects`), and nothing on the network.
fn check_settings_authority(segment: &str, pid: u64) -> Result<(), String> {
    let prefix = format!("[SVC ] authority service={SETTINGS} pid={pid} ");
    let (_, rest) = whole_line(segment, &prefix).ok_or_else(|| format!("no {prefix:?}"))?;
    let rest = format!(" {rest}");
    for (key, want) in [
        ("console", 1),
        // The settings right is counted in place of the client role, which it includes.
        ("gfx-client", 0),
        ("gfx-settings", 1),
        ("tmp-objects", 1),
        ("network", 0),
        ("net-client", 0),
        ("net-client-entitlement", 0),
        ("observe", 0),
        ("ledger-read", 0),
        ("matches-manifest", 1),
    ] {
        let held = number(&rest, key)?;
        if held != want {
            return Err(format!(
                "Settings' launch audit: {key}={held}, expected {want}: {rest:?}"
            ));
        }
    }
    Ok(())
}

/// The rail click started Settings with its audit, on the keyboard page with the US layout
/// and no record. Returns its pid.
fn check_settings_started(segment: &str) -> Result<u64, String> {
    let clicked = format!("[SHELL] rail start={SETTINGS_NAME}");
    if !segment.contains(&clicked) {
        return Err(format!("no {clicked:?}"));
    }
    let pid = launched_pid(segment, SETTINGS)?;
    check_settings_authority(segment, pid)?;
    set_said(
        segment,
        pid,
        &format!("state {} src=none", summary(LayoutId::US)),
    )?;
    set_said(
        segment,
        pid,
        &format!("ready page={}", Page::Keyboard.word()),
    )?;
    Ok(pid)
}

/// Settings sent the German layout to the compositor and saved the record with it.
fn check_chosen(segment: &str, pid: u64) -> Result<(), String> {
    set_said(segment, pid, &format!("kb={}", layout_name(GERMAN)))?;
    set_said(segment, pid, &format!("saved {}", summary(GERMAN)))
}

fn layout_name(layout: LayoutId) -> &'static str {
    keymap::by_id(layout).map_or("?", |layout| layout.name)
}

/// The text `shell` printed, one line each: the console lines, with a prompt before the text
/// on the same line taken off as `said` does.
fn printed(segment: &str, shell: u64, text: &str) -> usize {
    console_lines(segment, shell)
        .filter(|line| *line == text || line.ends_with(&format!(" {text}")))
        .count()
}

/// `cat` printed the German line `times` times, and never the line the same keys type under
/// US.
fn check_cat(segment: &str, shell: u64, times: usize) -> Result<(), String> {
    if printed(segment, shell, US_LINE) != 0 {
        return Err(format!(
            "cat Documents/{NAME} printed the US line {US_LINE:?}: the layout did not change"
        ));
    }
    let got = printed(segment, shell, GERMAN_LINE);
    if got != times {
        return Err(format!(
            "cat Documents/{NAME} printed {GERMAN_LINE:?} {got} times, expected {times}"
        ));
    }
    Ok(())
}

/// `wc Documents/Untitled` counted the file's lines and bytes as `text` has them.
fn check_wc(segment: &str, shell: u64, text: &str) -> Result<(), String> {
    let path = format!("Documents/{NAME}");
    let Some(counts) = console_lines(segment, shell).find_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        match fields.as_slice() {
            [.., lines, _, bytes, name] if *name == path => Some((*lines, *bytes)),
            _ => None,
        }
    }) else {
        return Err(format!("wc has not counted {path}"));
    };
    let want = (
        text.matches('\n').count().to_string(),
        text.len().to_string(),
    );
    if (counts.0, counts.1) != (want.0.as_str(), want.1.as_str()) {
        return Err(format!(
            "wc {path}: lines={} bytes={}, expected lines={} bytes={}",
            counts.0, counts.1, want.0, want.1
        ));
    }
    Ok(())
}

/// After the reset: the kernel booted again and the desktop settled, both after the banner.
fn check_second_boot(segment: &str) -> Result<(), String> {
    let banner = String::from_utf8_lossy(KERNEL_BOOT_BANNER);
    let Some(at) = segment.find(banner.as_ref()) else {
        return Err(format!("no second kernel banner {banner:?}"));
    };
    check_boot(&segment[at..]).map_err(|error| format!("the second boot: {error}"))
}

/// The first boot: Settings is an on-request row, so init has not started it.
fn check_settings_idle(segment: &str) -> Result<(), String> {
    match whole_line(segment, &format!("[SVC ] launch service={SETTINGS} ")) {
        Some(_) => Err("Settings launched at boot; it is an on-request row".to_owned()),
        None => Ok(()),
    }
}

/// Documents in the second boot, rebuilt on the host over an in-memory folder holding `line`
/// once: reopened, the pointer on the open file's row, `line` typed at the start and saved.
fn host_app(line: &str) -> App {
    let saved = format!("{line}\n");
    let mut store = MemStore::with(&[(NAME, saved.as_bytes())]);
    let mut app = App::new(Limits::DOCUMENT);
    app.refresh(&mut store);
    app.open(Name::new(NAME.as_bytes()), &mut store);
    app.event(&motion(center(row_rect(0))), &mut store);
    app.editor_mut()
        .type_text(&saved)
        .expect("the typed line fits");
    assert!(app.save(&mut store), "the host save");
    app.take_lines();
    app
}

/// The host render of [`host_app`] as RGB, row by row over [`render::whole`].
fn host_render(line: &str) -> Vec<[u8; 3]> {
    let layout = buffer_layout().expect("the Documents layout");
    let mut pixels = vec![0u8; layout.byte_len() as usize];
    let mut canvas = Canvas::new(&mut pixels, layout).expect("canvas");
    render::paint(&mut canvas, &host_app(line));
    let whole = render::whole();
    (0..whole.height)
        .flat_map(|y| (0..whole.width).map(move |x| (x, y)))
        .map(|(x, y)| {
            let bgra = pixel_at(&pixels, layout, x, y).expect("inside the buffer");
            [bgra[2], bgra[1], bgra[0]]
        })
        .collect()
}

/// At most this many text probes, spread over the points that tell the layouts apart.
const TEXT_PROBES: usize = 48;

/// A point of the Documents window (window coordinates) and the colour the host render has
/// there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Probe {
    pub(crate) at: Point,
    pub(crate) rgb: [u8; 3],
}

/// The probes the capture must match: up to [`TEXT_PROBES`] points of the editor where the
/// render of the German text differs from the render of what the same keys type under US,
/// then two points of the frame (the open file's accent bar and the editor's background past
/// the text). The command bar is left out: other work changes its buttons.
fn probes() -> Vec<Probe> {
    let german = host_render(GERMAN_LINE);
    let us = host_render(US_LINE);
    let width = render::whole().width as i32;
    let at = |p: Point| (p.y * width + p.x) as usize;
    let editor = editor_rect();
    let differing: Vec<Point> = (editor.y..editor.bottom())
        .flat_map(|y| (editor.x..editor.right()).map(move |x| Point { x, y }))
        .filter(|&p| german[at(p)] != us[at(p)])
        .collect();
    let step = differing.len().div_ceil(TEXT_PROBES).max(1);
    let row = row_rect(0);
    differing
        .into_iter()
        .step_by(step)
        .chain([
            Point {
                x: row.x,
                y: row.y + 4,
            },
            Point {
                x: editor.right() - 4,
                y: editor.bottom() - 4,
            },
        ])
        .map(|p| Probe {
            at: p,
            rgb: german[at(p)],
        })
        .collect()
}

/// The capture shows the window (content at `origin`) as the host renders it at every probe
/// the pointer does not cover.
pub(crate) fn check_probes(
    shot: &Screenshot,
    origin: Point,
    probes: &[Probe],
    pointer: Point,
) -> Result<(), String> {
    let hidden = cursor(pointer);
    let mut compared = 0;
    for probe in probes {
        let at = Point {
            x: origin.x + probe.at.x,
            y: origin.y + probe.at.y,
        };
        if hidden.contains(at) {
            continue;
        }
        let got = (at.x >= 0 && at.y >= 0)
            .then(|| shot.pixel(at.x as u32, at.y as u32))
            .flatten();
        if got != Some(probe.rgb) {
            return Err(format!(
                "the Documents window at x={} y={}: {got:?}, the host render has {:?}",
                probe.at.x, probe.at.y, probe.rgb
            ));
        }
        compared += 1;
    }
    // Most probes must be on screen for the comparison to mean anything.
    if compared * 2 < probes.len() {
        return Err(format!(
            "only {compared} of {} probes of the Documents window were compared",
            probes.len()
        ));
    }
    Ok(())
}

impl Lane {
    /// Clicks the window whose content is at `origin`, at `at` in window coordinates.
    fn click_content(&mut self, origin: Point, at: Point) -> Result<(), XtaskError> {
        self.move_to(Point {
            x: origin.x + at.x,
            y: origin.y + at.y,
        })?;
        self.session.mark();
        let mark = self.session.offset();
        self.button(true, "content")?;
        self.button(false, "content")?;
        self.session.mark_at(mark);
        Ok(())
    }

    /// Presses [`TYPED`] on the keyboard into the focused window.
    fn type_typed(&mut self) -> Result<(), XtaskError> {
        for (key, _) in TYPED {
            self.session.input("type", &key_actions(key, false))?;
            self.pace(KEY_PACE)?;
        }
        Ok(())
    }

    /// Types [`TYPED`] into Documents `pid` and saves: the file must then hold `text`.
    fn type_and_save(&mut self, pid: u64, text: &str) -> Result<(), XtaskError> {
        self.type_typed()?;
        self.session.mark();
        self.session.input("ctrl-s", &CTRL_S)?;
        let bytes = text.len();
        self.session.wait("save", STEP_TIMEOUT, &mut |segment| {
            check_named(segment, pid, "saved", NAME, bytes)
        })?;
        println!("\n[STX ] Documents saved {NAME} with {bytes} bytes");
        Ok(())
    }

    /// `cat` and `wc` in the serial shell `shell`: the file holds `boots` German lines.
    fn read_back(&mut self, shell: u64, boots: usize) -> Result<(), XtaskError> {
        let text = saved_text(boots);
        self.serial("cat", &format!("cat Documents/{NAME}"), &mut |segment| {
            check_cat(segment, shell, boots)
        })?;
        self.serial("wc", &format!("wc Documents/{NAME}"), &mut |segment| {
            check_wc(segment, shell, &text)
        })?;
        println!("\n[STX ] the serial shell read {boots} German lines back");
        Ok(())
    }

    /// Captures the screen until the Documents window (content at `origin`) matches every
    /// probe, for at most [`CAPTURE_TIMEOUT`].
    fn capture(&mut self, origin: Point, probes: &[Probe]) -> Result<(), XtaskError> {
        let deadline = Instant::now() + CAPTURE_TIMEOUT;
        loop {
            let shot = self.screendump("documents")?;
            match check_probes(&shot, origin, probes, self.pointer) {
                Ok(()) => return Ok(()),
                Err(error) if Instant::now() >= deadline => return self.session.fail(error),
                Err(_) => self.pace(CAPTURE_RETRY)?,
            }
        }
    }
}

/// The window of Settings `pid`, the first app the lane starts: the one the compositor names by
/// that pid after its launch, not a boot window that maps late.
fn settings_window(segment: &str, pid: u64) -> Result<Point, String> {
    launched_window(segment, SETTINGS, pid)
        .ok_or_else(|| format!("no [WIN ] created line of Settings pid={pid}"))
}

/// Settings from the rail: choose German on the keyboard page.
fn choose_german(lane: &mut Lane) -> Result<(), XtaskError> {
    wait_boot_windows(&mut lane.session, "STX ")?;
    let settings = lane.rail_click(SETTINGS_SLOT, "settings start", &mut check_settings_started)?;
    let origin = lane
        .session
        .wait("settings window", STEP_TIMEOUT, &mut |segment| {
            settings_window(segment, settings)
        })?;
    // A window that maps while another has focus opens behind it; the second click raises it.
    lane.rail_switch(SETTINGS_SLOT, SETTINGS_NAME)?;
    println!(
        "\n[STX ] Settings pid={settings} window at x={} y={}",
        origin.x, origin.y
    );
    let Some(index) = layouts().position(|id| id == GERMAN) else {
        return lane
            .session
            .fail("Settings offers no German layout".to_owned());
    };
    let row = clean_slate_settings::render::choice_rect(TextSize::Standard, Page::Keyboard, index);
    lane.click_content(origin, center(row))?;
    lane.session
        .wait("german chosen", STEP_TIMEOUT, &mut |segment| {
            check_chosen(segment, settings)
        })?;
    println!("\n[STX ] Settings sent the German layout and saved it");
    Ok(())
}

fn first_boot(lane: &mut Lane) -> Result<(), XtaskError> {
    println!("[STX ] step: boot");
    let shell = lane
        .session
        .wait("boot", STEP_TIMEOUT * 3, &mut |segment| {
            check_boot(segment)?;
            check_settings_idle(segment)?;
            launched_pid(segment, SHELL_ROW)
        })?;
    lane.session
        .wait("settings-apply", STEP_TIMEOUT, &mut |segment| {
            check_apply(segment, "boot src=none")
        })?;

    println!("\n[STX ] step: choose German in Settings");
    choose_german(lane)?;

    println!("\n[STX ] step: type in Documents and save");
    // Settings' window is still up, over the boot windows.
    let (documents, origin) = lane.open_documents(0)?;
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
    lane.type_and_save(documents, &saved_text(1))?;

    println!("\n[STX ] step: read the file back in the serial shell");
    lane.read_back(shell, 1)
}

fn second_boot(lane: &mut Lane) -> Result<(), XtaskError> {
    println!("\n[STX ] step: restart from the rail");
    lane.session.expect_reboot();
    lane.power_click(RailPower::Restart)?;
    lane.session.wait("reset", STOP_TIMEOUT, &mut |segment| {
        if segment.contains(RESET_LINE) {
            Ok(())
        } else {
            Err(format!("no {RESET_LINE:?}"))
        }
    })?;
    lane.session.mark();
    lane.session
        .wait("second boot", STEP_TIMEOUT * 3, &mut check_second_boot)?;
    let shell = match launched_pid(&lane.session.segment(), SHELL_ROW) {
        Ok(pid) => pid,
        Err(error) => return lane.session.fail(error),
    };

    println!("\n[STX ] step: the Settings boot instance applies German");
    let applied = format!("boot {} applied", summary(GERMAN));
    lane.session
        .wait("settings-apply", STEP_TIMEOUT, &mut |segment| {
            check_apply(segment, &applied)
        })?;

    println!("\n[STX ] step: Documents reopens {NAME}; the same keys type German again");
    // The first app of the second boot, whose boot windows open_documents waits for counting
    // from its banner (`this_boot`): the first boot's windows went with the reset.
    let (documents, origin) = lane.open_documents(1)?;
    // Documents' launch lines came before the rail switch moved the mark: read them from the
    // second boot's output, after its banner.
    let transcript = lane.session.transcript();
    let banner = String::from_utf8_lossy(KERNEL_BOOT_BANNER);
    let transcript = transcript
        .rfind(banner.as_ref())
        .map_or("", |at| &transcript[at..]);
    if let Err(error) = check_state(
        transcript,
        documents,
        &format!("last={NAME} source=restored"),
    )
    .and_then(|()| check_named(transcript, documents, "open", NAME, saved_text(1).len()))
    {
        return lane.session.fail(error);
    }
    // The open file's row: a click there changes nothing, focuses the window and puts the
    // pointer where the host render has it.
    lane.click_documents(origin, center(row_rect(0)))?;
    lane.type_and_save(documents, &saved_text(2))?;
    lane.read_back(shell, 2)?;

    println!("\n[STX ] step: the Documents window matches the host render at the probes");
    let probes = probes();
    lane.capture(origin, &probes)?;
    println!(
        "\n[STX ] {} probes of the Documents window match the host render",
        probes.len()
    );
    Ok(())
}

/// `cargo xtask test-system-text`, on a fresh lane-owned disk.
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
    println!("[STX ] test-system-text PASS");
    Ok(())
}

fn run_on(disk: &Path, fixture_port: u16) -> Result<(), XtaskError> {
    let session = Session::start_with(
        &[HOOKS_FEATURE],
        config(disk, fixture_port),
        true,
        &FORBIDDEN,
        LANE_TIMEOUT,
        SERIAL_LOG,
        true,
    )?;
    let mut lane = Lane {
        session,
        pointer: START,
        artifacts: ARTIFACTS,
    };
    first_boot(&mut lane)?;
    second_boot(&mut lane)?;
    lane.session.finish()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SET: u64 = 40;
    const APPLY: u64 = 21;
    const SHELL: u64 = 6;

    /// `text` with `from` replaced by `to`; the replacement must change something, so a test
    /// built on it never passes for want of a mutation.
    fn mutate(text: &str, from: &str, to: &str) -> String {
        assert!(text.contains(from), "{from:?} is not in {text:?}");
        let mutated = text.replace(from, to);
        assert_ne!(mutated, text);
        mutated
    }

    fn settings_line(pid: u64, text: &str) -> String {
        format!("[IPC ] console pid={pid}: [SET ] {text}\n")
    }

    fn started() -> String {
        format!(
            "[IPC ] console pid=7: [SHELL] rail start=settings\n\
             [SVC ] launch service={SETTINGS} pid={SET} gen=1\n\
             [SVC ] authority service={SETTINGS} pid={SET} lifecycle-control=0 console=1 block-device=0 object-service=0 network=0 net-client=0 net-client-entitlement=0 tmp-objects=1 gfx-serve=0 gfx-shell=0 gfx-client=0 gfx-settings=1 display=0 input=0 audit-read=0 audit-store=0 con-serve=0 con-device=0 con-client=1 launch-serve=0 launch-client=0 launch-start-with=0 power=0 observe=0 ledger-serve=0 ledger-read=0 ledger-names=0 other=0 revoked=0 allowance=0 outside=0 matches-manifest=1\n\
             {}{}{}",
            settings_line(SET, "start"),
            settings_line(SET, "state kb=us mode=- text=standard src=none"),
            settings_line(SET, "ready page=keyboard"),
        )
    }

    #[test]
    fn the_keys_type_other_text_under_german_and_one_is_a_dead_key() {
        let german = keymap::by_id(GERMAN).expect("German");
        let us = keymap::by_id(LayoutId::US).expect("US");
        assert_eq!(typed_text(german), format!("{GERMAN_LINE}\n"));
        assert_eq!(typed_text(us), format!("{US_LINE}\n"));
        assert_ne!(GERMAN_LINE, US_LINE);
        // Every key but Enter types a different character, so a key typed under the wrong
        // layout changes the line.
        for (german, us) in GERMAN_LINE.chars().zip(US_LINE.chars()) {
            assert_ne!(german, us);
        }
        let none = Modifiers::from_bits(0).unwrap();
        let dead: Vec<u16> = TYPED
            .iter()
            .map(|&(_, usage)| usage)
            .filter(|&usage| {
                matches!(
                    german.lookup(KeyUsage(usage), none, false),
                    keymap::Symbol::Dead(_)
                )
            })
            .collect();
        assert_eq!(dead, [0x2E], "one dead key, German's acute");
        assert!(GERMAN_LINE.ends_with('\u{e9}'));
        assert_eq!(saved_text(2).len(), 2 * (GERMAN_LINE.len() + 1));
        assert!(GERMAN_LINE.len() > GERMAN_LINE.chars().count(), "UTF-8");
    }

    /// #604, #613: a boot window that maps after Settings' launch is not Settings'; Settings'
    /// is the one the compositor names by its pid.
    #[test]
    fn a_boot_window_that_maps_late_is_not_taken_for_settings() {
        let compositor = |line: &str| format!("[IPC ] console pid=4: [WIN ] {line}\n");
        let early = format!(
            "{}{}{}",
            compositor("created x=121 y=65 windows=1 pid=7"),
            started(),
            compositor("created x=153 y=97 windows=2 pid=13"),
        );
        assert!(settings_window(&early, SET).is_err());
        let segment = format!(
            "{early}{}",
            compositor(&format!("created x=185 y=129 windows=3 pid={SET}"))
        );
        assert_eq!(settings_window(&segment, SET), Ok(Point { x: 185, y: 129 }));
        assert!(settings_window(&segment, SET + 1).is_err());
    }

    #[test]
    fn settings_starts_with_its_audit_on_the_keyboard_page_and_no_record() {
        let text = started();
        assert_eq!(check_settings_started(&text), Ok(SET));
        for (from, to) in [
            ("rail start=settings", "rail start=documents"),
            ("gfx-settings=1", "gfx-settings=0"),
            ("gfx-client=0", "gfx-client=1"),
            ("tmp-objects=1", "tmp-objects=2"),
            ("net-client=0", "net-client=1"),
            ("network=0", "network=1"),
            ("matches-manifest=1", "matches-manifest=0"),
            ("state kb=us", "state kb=de"),
            ("src=none", "src=restored"),
            ("ready page=keyboard", "ready page=display"),
            (&format!("pid={SET}: [SET ] ready"), "pid=99: [SET ] ready"),
            (&format!("service={SETTINGS} pid"), "service=1 pid"),
        ] {
            assert!(
                check_settings_started(&mutate(&text, from, to)).is_err(),
                "{from} -> {to}"
            );
        }
    }

    #[test]
    fn choosing_german_needs_the_layout_sent_and_the_record_saved() {
        let text = format!(
            "{}{}",
            settings_line(SET, "kb=de"),
            settings_line(SET, "saved kb=de mode=- text=standard")
        );
        assert_eq!(check_chosen(&text, SET), Ok(()));
        assert!(check_chosen(&text, SET + 1).is_err());
        for (from, to) in [
            ("[SET ] kb=de", "[SET ] kb=fr"),
            ("saved kb=de", "saved kb=us"),
            ("saved kb=de", "save failed kb=de"),
            ("text=standard", "text=large"),
        ] {
            assert!(
                check_chosen(&mutate(&text, from, to), SET).is_err(),
                "{from} -> {to}"
            );
        }
        assert!(check_chosen(&settings_line(SET, "kb=de"), SET).is_err());
    }

    fn applied(result: &str) -> String {
        format!(
            "[SVC ] launch service={SETTINGS_APPLY} pid={APPLY} gen=1\n{}{}",
            settings_line(APPLY, "boot start"),
            settings_line(APPLY, result)
        )
    }

    #[test]
    fn the_boot_instance_must_apply_exactly_what_was_saved() {
        let fresh = applied("boot src=none");
        assert_eq!(check_apply(&fresh, "boot src=none"), Ok(APPLY));
        let want = format!("boot {} applied", summary(GERMAN));
        assert_eq!(want, "boot kb=de mode=- text=standard applied");
        let german = applied(&want);
        assert_eq!(check_apply(&german, &want), Ok(APPLY));
        assert!(check_apply(&fresh, &want).is_err());
        // Its exit after applying (#473 stream 5: a one-shot row) is not a result line.
        let exited = format!(
            "{german}{}",
            settings_line(APPLY, "boot exit reason=stopped")
        );
        assert_eq!(check_apply(&exited, &want), Ok(APPLY));
        for (from, to) in [
            ("kb=de", "kb=us"),
            ("standard applied", "standard refused kb"),
            ("applied", "timed-out"),
            ("applied", "failed"),
            (
                &format!("pid={APPLY}: [SET ] boot kb"),
                "pid=99: [SET ] boot kb",
            ),
            (&format!("service={SETTINGS_APPLY} "), "service=1 "),
        ] {
            assert!(
                check_apply(&mutate(&german, from, to), &want).is_err(),
                "{from} -> {to}"
            );
        }
        // Two result lines from one instance are not one answer.
        let twice = format!("{german}{}", settings_line(APPLY, "boot src=none"));
        assert!(check_apply(&twice, &want).is_err());
        let none = mutate(&german, &settings_line(APPLY, &want), "");
        assert!(check_apply(&none, &want).is_err());
    }

    fn shell_lines(lines: &[&str]) -> String {
        lines
            .iter()
            .map(|line| format!("[CON ] pid={SHELL}: {line}\n"))
            .collect()
    }

    #[test]
    fn cat_must_print_the_german_line_as_often_as_it_was_typed() {
        let once = shell_lines(&[&format!("nsh$ cat Documents/{NAME}"), GERMAN_LINE]);
        assert_eq!(check_cat(&once, SHELL, 1), Ok(()));
        assert!(check_cat(&once, SHELL, 2).is_err());
        assert!(check_cat(&once, SHELL + 1, 1).is_err());
        let twice = shell_lines(&[GERMAN_LINE, GERMAN_LINE]);
        assert_eq!(check_cat(&twice, SHELL, 2), Ok(()));
        assert!(check_cat(&twice, SHELL, 1).is_err());
        let us = mutate(&once, GERMAN_LINE, US_LINE);
        assert!(check_cat(&us, SHELL, 1).is_err());
        let mixed = shell_lines(&[GERMAN_LINE, US_LINE]);
        assert!(check_cat(&mixed, SHELL, 1).is_err());
        // One byte off (é without its accent) is another line.
        let plain = mutate(&once, "\u{e9}", "e");
        assert!(check_cat(&plain, SHELL, 1).is_err());
    }

    #[test]
    fn wc_must_count_the_utf8_bytes_and_lines() {
        let text = saved_text(1);
        let line = format!("{:>7} {:>7} {:>7} Documents/{NAME}", 1, 1, text.len());
        let counted = shell_lines(&["nsh$ wc Documents/Untitled", &line]);
        assert_eq!(check_wc(&counted, SHELL, &text), Ok(()));
        assert!(check_wc(&counted, SHELL, &saved_text(2)).is_err());
        assert!(check_wc(&counted, SHELL + 1, &text).is_err());
        // The byte count the US line would give.
        let us = format!("{US_LINE}\n");
        assert_ne!(us.len(), text.len());
        assert!(check_wc(&counted, SHELL, &us).is_err());
        let other = mutate(&counted, &format!(" Documents/{NAME}\n"), " Documents/x\n");
        assert!(check_wc(&other, SHELL, &text).is_err());
        let two = format!("{:>7} {:>7} {:>7} Documents/{NAME}", 2, 2, 2 * text.len());
        assert_eq!(
            check_wc(&shell_lines(&[&two]), SHELL, &saved_text(2)),
            Ok(())
        );
    }

    #[test]
    fn the_second_boot_is_after_a_new_banner() {
        let banner = String::from_utf8_lossy(KERNEL_BOOT_BANNER).into_owned();
        let settled = format!(
            "{}\n[IPC ] console pid=7: [SHELL] launcher listed=5\n",
            crate::system_desktop::SETTLED_TERMINAL_DESKTOP
        );
        assert_eq!(check_second_boot(&format!("{banner}\n{settled}")), Ok(()));
        assert!(check_second_boot(&settled).is_err());
        assert!(check_second_boot(&format!("{settled}{banner}\n")).is_err());
        let documents = format!(
            "{banner}\n{settled}[SVC ] launch service={} pid=9 gen=1\n",
            crate::system_monitor_lane::DOCUMENTS
        );
        assert!(check_second_boot(&documents).is_err());
        assert_eq!(check_settings_idle(&settled), Ok(()));
        let launched = format!("[SVC ] launch service={SETTINGS} pid=9 gen=1\n");
        assert!(check_settings_idle(&launched).is_err());
    }

    /// The host render placed at `origin` on a black frame of `width` x `height`.
    fn screen(render: &[[u8; 3]], origin: Point, width: u32, height: u32) -> Screenshot {
        let whole = render::whole();
        let mut rgb = vec![0u8; (width * height * 3) as usize];
        for y in 0..whole.height {
            for x in 0..whole.width {
                let (sx, sy) = (origin.x as u32 + x, origin.y as u32 + y);
                if sx < width && sy < height {
                    let at = ((sy * width + sx) * 3) as usize;
                    rgb[at..at + 3].copy_from_slice(&render[(y * whole.width + x) as usize]);
                }
            }
        }
        Screenshot::new(width, height, rgb).expect("screenshot")
    }

    #[test]
    fn the_probes_tell_german_text_from_us_text() {
        let probes = probes();
        assert!(probes.len() > 10, "{} probes", probes.len());
        assert!(probes.len() <= TEXT_PROBES + 2);
        let editor = editor_rect();
        let text_probes = &probes[..probes.len() - 2];
        assert!(text_probes.iter().all(|p| editor.contains(p.at)));
        let origin = Point { x: 200, y: 100 };
        let away = Point { x: 0, y: 0 };
        let german = host_render(GERMAN_LINE);
        let us = host_render(US_LINE);
        let whole = render::whole();
        let (w, h) = (whole.width + 400, whole.height + 200);
        assert_eq!(
            check_probes(&screen(&german, origin, w, h), origin, &probes, away),
            Ok(())
        );
        // Every text probe tells the layouts apart, so the US text fails at the first.
        let width = whole.width as i32;
        for probe in text_probes {
            assert_ne!(us[(probe.at.y * width + probe.at.x) as usize], probe.rgb);
        }
        assert!(check_probes(&screen(&us, origin, w, h), origin, &probes, away).is_err());
        // The window elsewhere, or not drawn at all.
        let moved = Point { x: 201, y: 100 };
        assert!(check_probes(&screen(&german, moved, w, h), origin, &probes, away).is_err());
        let black = Screenshot::new(w, h, vec![0; (w * h * 3) as usize]).expect("screenshot");
        assert!(check_probes(&black, origin, &probes, away).is_err());
        // One probe off is enough.
        for (index, probe) in probes.iter().enumerate() {
            let mut changed = probes.clone();
            changed[index].rgb = [probe.rgb[0] ^ 0xFF, probe.rgb[1], probe.rgb[2]];
            assert!(
                check_probes(&screen(&german, origin, w, h), origin, &changed, away).is_err(),
                "probe {index}"
            );
        }
        // A window mostly off screen compares too little.
        let off = Point { x: -500, y: 100 };
        let partial = check_probes(&screen(&german, origin, w, h), off, &probes, away);
        assert!(partial.is_err());
    }

    #[test]
    fn the_host_state_is_the_one_the_lane_drives_to() {
        let app = host_app(GERMAN_LINE);
        assert!(!app.is_dirty());
        assert_eq!(app.editor().bytes(), saved_text(2).as_bytes());
        assert_eq!(
            app.open_file().map(|f| f.name.display().to_owned()),
            Some(NAME.to_owned())
        );
        assert_eq!(
            layouts().position(|id| id == GERMAN),
            Some(2),
            "US, UK, German, French"
        );
    }
}
