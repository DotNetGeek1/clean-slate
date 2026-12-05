//! `cargo xtask test-system-sharing` (#461, epic #456): sharing between apps the way a person
//! does it, on the default image. The kernel is built with no features, so no test hook runs
//! (a `[HOOK]` line fails the lane), and boots the default desktop (`opt/clean-slate/desktop=q1`)
//! on a modern-only VirtIO-GPU with a virtio tablet and keyboard beside the PS/2 devices, so a
//! click lands where the lane aims it. One QEMU session on a lane-owned disk:
//!
//! 1. **Boot**: init settles; the serial shell (row `0x5400`) and the terminal's shell
//!    (`0x5401`) are ready, the terminal (`0x5303`) is attached, and the file picker
//!    (`0x5306`) runs. The serial shell writes [`OUTSIDE`] and [`SIBLING`] in home, outside
//!    Documents, and its `ls` lists them.
//! 2. **Copy** (#460): a rail click starts Documents, which must list no file (home's files
//!    are not its own), and a second raises it. Ctrl+N makes `Untitled`; the lane types
//!    [`TYPED_LINE`] and Enter, Ctrl+S saves it, and Ctrl+A, Ctrl+C copy the whole line.
//! 3. **Paste** (#457, #460): a rail click focuses the terminal, and Ctrl+V pastes there: the
//!    compositor's paste line must name Documents as the source and the terminal as the
//!    destination, and the terminal must log the bytes with nothing dropped. Enter sends the
//!    pasted line, and the terminal's shell must answer `pasted-<its pid>`: `$$` is expanded
//!    by the shell that read the line, so the answer names the terminal's shell and no other.
//! 4. **Pick** (#458, #460): a rail click raises Documents and Ctrl+O asks for a file. The
//!    compositor must open the file picker row's instance for Documents in open mode. After
//!    the picker's 500 ms arming delay ([`ARMED_AFTER`]), Down, Down, Enter pick [`OUTSIDE`]
//!    as a person would; the picker and the compositor must say the pick ended picked, and
//!    Documents must open the file with its byte count. A screendump of the Documents window
//!    must then match the host render of the same steps at probe points in the editor where
//!    the picked file's text and the typed line draw differently.
//! 5. **Home stays closed**: Documents' manifest row holds the Documents folder and no home
//!    grant, and its launch audit matched the manifest (step 2); it listed no file of home's.
//!    After the pick, `ledger 0x5305 files` must list the picked file read only and the
//!    Documents file, and no `(home)` row (the ledger's row for listing home or looking a name
//!    up in it) and no other file of home's (`Documents`, the folder itself, is its own
//!    grant's); `ledger 0x5306 files` must list `(home)`, so the
//!    ledger does record a listing of home.
//! 6. **Ledger** (#507): `ledger 0x5303 pastes` must list the one paste, from Documents, with
//!    its bytes; `ledger 0x5305 pastes` and `ledger 0x5401 pastes` must list none.
//! 7. **Forget** (#642): the Untitled object step 2's save replaced is gone, and the ledger
//!    learned its name before the save, so `ledger 0x5305 files` must come to list
//!    `Documents/Untitled (gone)`. (A second save, as #642 suggests, is not possible here:
//!    after the pick the open file is the picked one, which Documents does not save.) The
//!    serial shell then runs `ledger --forget 0x5305 Untitled`: it must say `cleared N kept
//!    name(s) of ...` with N at least 1; the audit service must print `[ADT ] ledger
//!    cleared=K scope=file app=0x5305` for each clear request, the Ks adding up to N; and,
//!    once its next drain has kept them, `[ADT ] #S <shell> allowed ledger clear` for the
//!    kernel's allowed record of each request, charged to the serial shell (the drain prints
//!    no line for an allowed record, so the audit service prints this one for it). The next
//!    `ledger 0x5305 files` must show no `Untitled (gone)`: each cleared entry is shown by its
//!    id, `0x... (gone)`, with the modes it had, and every other row is as it was, the live
//!    `Documents/Untitled` among them. The lane has no reboot: a system stop makes Documents,
//!    the terminal and the picker log the exit lines this lane forbids, so that the name stays
//!    cleared after a reboot is left to the audit service's host tests.
//!
//! Any `[ADT ] lost` line fails the lane: nothing here floods the audit log, so no record of
//! any holder may be lost.
//!
//! What the lane does not show: that the terminal would not have run the line without Enter
//! (the terminal's host tests cover that), that Documents could not list home by a request it
//! never makes (the app has no way for a person to ask it to; the launch audit and the manifest
//! row are the evidence), or the picker's save mode.

use std::path::Path;
use std::time::{Duration, Instant};

use clean_slate_documents::mem::MemStore;
use clean_slate_documents::render::{self, editor_rect};
use clean_slate_documents::session::buffer_layout;
use clean_slate_documents::store::Name;
use clean_slate_documents::App;
use clean_slate_graphics::protocol::picker::PickOutcome;
use clean_slate_graphics::Point;
use clean_slate_raster::{pixel_at, Canvas};
use clean_slate_service_fixtures::manifest::{Grant, SYSTEM_TERMINAL_DESKTOP_MANIFEST};
use clean_slate_service_fixtures::{
    FILE_PICKER_SERVICE_ID, TERMINAL_SERVICE_ID, TERMINAL_SHELL_SERVICE_ID,
};
use clean_slate_ui::editor::Limits;
use clean_slate_ui::layout::RectExt;
use clean_slate_ui::QualityTier;

use crate::m10_desktop_visual::{center, rail_item};
use crate::qmp::image::Screenshot;
use crate::qmp::{InputAction, QCode};
use crate::system_boot::{
    ensure_data_disk, number, start_shell_fixture_peer, virtio_input_qemu_args,
};
use crate::system_desktop::{whole_line, GIVE_UP_LINES, SETTLED_TERMINAL_DESKTOP};
use crate::system_desktop_faults::Session;
use crate::system_documents_lane::{check_named, doc_line, NAME, SHELL_ROW};
use crate::system_isolation_lane::{
    chord, click, guest_lines, ledger_section, line_ending, pace, paste_line, LEDGER_END,
};
use crate::system_monitor_lane::{check_documents, DOCUMENTS, DOCUMENTS_NAME, DOCUMENTS_SLOT};
use crate::system_terminal_lane::{
    check_audit, config, key_actions, launched_pid, switched, text_keys, wait_boot_windows,
    window_of_pid_after,
};
use crate::system_text_lane::{check_probes, Probe};
use crate::{workspace_root, xtask_artifact_root, XtaskError};

const LANE_TIMEOUT: Duration = Duration::from_secs(600);
const STEP_TIMEOUT: Duration = Duration::from_secs(60);
const ARTIFACTS: &str = "system-sharing";
const SERIAL_LOG: &str = "system-sharing/serial.log";
/// Lines that fail the lane wherever they appear: init giving up on a row, a test hook (this
/// must be the default image), the audit service failing or losing a record, the launcher
/// gone, and the apps the lane drives failing or leaving. Documents logs a `pick` line only
/// for a pick that did not hand it a file (cancelled, busy, abandoned, mismatched).
const FORBIDDEN: [&str; 13] = [
    GIVE_UP_LINES[0],
    GIVE_UP_LINES[1],
    "[HOOK]",
    "[ADT ] FAIL",
    "[ADT ] lost ",
    " uncounted-files n=",
    "[SHELL] launcher unavailable",
    "[DOC ] error op=",
    "[DOC ] exit reason=",
    "[DOC ] pick ",
    "[TERM] exit",
    "[PICK] exit",
    "[PICK] dropped",
];

const TERMINAL: u32 = TERMINAL_SERVICE_ID.0;
const TERMINAL_SHELL: u32 = TERMINAL_SHELL_SERVICE_ID.0;
const PICKER: u32 = FILE_PICKER_SERVICE_ID.0;
/// The terminal's rail slot: init lists its launchable rows in manifest order, the playground
/// first and the terminal second.
const TERMINAL_SLOT: usize = 1;
const TERMINAL_NAME: &str = "terminal";

/// The line typed into Documents, copied, and pasted into the terminal. The shell that reads
/// it expands `$$` to its own pid.
const TYPED_LINE: &str = "echo pasted-$$";
/// The file in home, outside Documents, that Documents opens through the picker. It sorts
/// first among home's files, so it is the row after the one folder (`Documents`).
const OUTSIDE: &str = "a-outside.txt";
/// What [`OUTSIDE`] holds, before the newline the shell's `echo` adds.
const OUTSIDE_TEXT: &str = "outside-documents";
/// Another file in home, which Documents must never reach.
const SIBLING: &str = "b-sibling.txt";
/// The picker's arming delay (`file_picker::session::ARM_DELAY_NS`, 500 ms), with room: keys
/// pressed before it has passed are ignored, and nothing says when it has passed.
const ARMED_AFTER: Duration = Duration::from_millis(1500);
/// Between input events.
const KEY_PACE: Duration = Duration::from_millis(200);
/// How long the Documents window has to show the picked file, and how often it is captured.
const CAPTURE_TIMEOUT: Duration = Duration::from_secs(20);
const CAPTURE_RETRY: Duration = Duration::from_millis(500);
/// At most this many probes, spread over the editor points that tell the two texts apart.
const PROBES: usize = 48;
/// The audit service files records in the ledger as it drains the kernel's ring, every few
/// seconds: a query just after an access may not show it yet. A ledger query is asked again
/// this many times, [`LEDGER_RETRY`] apart, until its rows show the access.
const LEDGER_TRIES: usize = 15;
const LEDGER_RETRY: Duration = Duration::from_secs(2);

/// What Documents holds after [`TYPED_LINE`] and Enter: the line and its newline.
fn typed_text() -> String {
    format!("{TYPED_LINE}\n")
}

/// What [`OUTSIDE`] holds.
fn outside_text() -> String {
    format!("{OUTSIDE_TEXT}\n")
}

/// The pids the lane drives, from the boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Rows {
    serial_shell: u64,
    terminal: u64,
    terminal_shell: u64,
    picker: u64,
}

/// `pid` said a line starting with `text`, on the kernel console line or the console service.
fn said(segment: &str, pid: u64, text: &str) -> Result<(), String> {
    if guest_lines(segment, pid)
        .iter()
        .any(|line| line.starts_with(text))
    {
        Ok(())
    } else {
        Err(format!("pid={pid} has not said {text:?}"))
    }
}

/// The boot: init settled, both shells are ready, the terminal is attached, the picker runs,
/// and each passed its launch audit.
fn check_boot(segment: &str) -> Result<Rows, String> {
    if !segment.contains(SETTLED_TERMINAL_DESKTOP) {
        return Err(format!(
            "init has not settled: no {SETTLED_TERMINAL_DESKTOP:?}"
        ));
    }
    let rows = Rows {
        serial_shell: launched_pid(segment, SHELL_ROW)?,
        terminal: launched_pid(segment, TERMINAL)?,
        terminal_shell: launched_pid(segment, TERMINAL_SHELL)?,
        picker: launched_pid(segment, PICKER)?,
    };
    for (service, pid) in [
        (SHELL_ROW, rows.serial_shell),
        (TERMINAL, rows.terminal),
        (TERMINAL_SHELL, rows.terminal_shell),
        (PICKER, rows.picker),
    ] {
        check_audit(segment, service, pid)?;
    }
    check_picker_launcher(segment, rows.picker)?;
    said(segment, rows.serial_shell, "[NSH ] ready")?;
    said(segment, rows.terminal_shell, "[NSH ] ready")?;
    said(segment, rows.terminal, "[TERM] attached")?;
    said(segment, rows.picker, "[PICK] ready")?;
    Ok(rows)
}

/// #600: the picker's launcher right is the `START_WITH`-only one: the kernel granted it so
/// (`rights=start_with`), and the picker's launch audit counts one such record and no full
/// client record.
fn check_picker_launcher(segment: &str, picker: u64) -> Result<(), String> {
    let granted = format!("[KERN] launcher authority granted pid={picker} rights=");
    let (_, rights) = whole_line(segment, &granted).ok_or_else(|| format!("no {granted:?}"))?;
    if rights != "start_with" {
        return Err(format!(
            "the picker pid={picker} was granted launcher rights={rights}, expected start_with"
        ));
    }
    let audit = format!("[SVC ] authority service={PICKER} pid={picker} ");
    let (_, held) = whole_line(segment, &audit).ok_or_else(|| format!("no {audit:?}"))?;
    if !held.contains(" launch-client=0 launch-start-with=1 ") {
        return Err(format!(
            "the picker pid={picker} must hold the START_WITH launcher right alone: {held:?}"
        ));
    }
    Ok(())
}

/// The serial shell `shell` listed `name` in home: a line of its own ending in ` name`.
fn listed(segment: &str, shell: u64, name: &str) -> Result<(), String> {
    let suffix = format!(" {name}");
    if guest_lines(segment, shell)
        .iter()
        .any(|line| line.ends_with(&suffix))
    {
        Ok(())
    } else {
        Err(format!("the serial shell's ls has not listed {name}"))
    }
}

/// The host's half of step 5: Documents' manifest row holds the Documents folder and its state
/// directory, and no home grant; the picker's row holds home.
fn check_documents_row() -> Result<(), String> {
    let row = |id: u32| {
        SYSTEM_TERMINAL_DESKTOP_MANIFEST
            .iter()
            .find(|row| row.id.0 == id)
            .ok_or_else(|| format!("the default desktop has no row {id:#x}"))
    };
    let documents = row(DOCUMENTS)?;
    if !documents.grants(Grant::DocumentsDirectory) || documents.grants(Grant::HomeDirectory) {
        return Err(format!(
            "Documents' row {DOCUMENTS:#x} must hold the Documents folder and not home: {:?}",
            documents.grants
        ));
    }
    if !row(PICKER)?.grants(Grant::HomeDirectory) {
        return Err(format!("the picker's row {PICKER:#x} does not hold home"));
    }
    Ok(())
}

/// Documents started from the rail: its launch audit matched its manifest row with two
/// directory records (its folder and its state) and no network, and it listed no file, though
/// home holds two. Returns its pid.
fn check_documents_started(segment: &str) -> Result<u64, String> {
    let pid = check_documents(segment)?;
    let prefix = format!("[SVC ] authority service={DOCUMENTS} pid={pid} ");
    let (_, rest) = whole_line(segment, &prefix).ok_or_else(|| format!("no {prefix:?}"))?;
    let rest = format!(" {rest}");
    for (key, want) in [
        ("tmp-objects", 2),
        ("network", 0),
        ("net-client", 0),
        ("matches-manifest", 1),
    ] {
        let held = number(&rest, key)?;
        if held != want {
            return Err(format!(
                "Documents' launch audit: {key}={held}, expected {want}: {rest:?}"
            ));
        }
    }
    match doc_line(segment, pid, "ready files=").as_deref() {
        Some("0") => Ok(pid),
        Some(files) => Err(format!(
            "Documents pid={pid} lists {files} files, expected none: home's files are not its own"
        )),
        None => Err(format!("Documents pid={pid} has not reported ready")),
    }
}

/// #573: the audit service's `[ADT ] ledger names learned=` line after the record of a file
/// Documents created (`[ADT ] #N <pid> create file <id> app=<Documents' row>`): the walk that
/// followed the drain holding the create has named the file.
fn name_learned_after_create(segment: &str) -> Result<String, String> {
    let app = format!(" app={DOCUMENTS:#x}");
    let at = segment
        .lines()
        .position(|line| {
            line.contains("[ADT ] #")
                && line.contains(" create file 0x")
                && line.trim_end().ends_with(&app)
        })
        .ok_or_else(|| format!("no [ADT ] record of a file Documents created ({app})"))?;
    segment
        .lines()
        .skip(at + 1)
        .find(|line| line.contains("[ADT ] ledger names learned="))
        .map(|line| line.trim_end().to_owned())
        .ok_or_else(|| "no [ADT ] ledger names line after Documents' create".to_owned())
}

/// `[DOC ] <text>` from Documents `pid`, as a whole line ending there.
fn doc_said(segment: &str, pid: u64, text: &str) -> Result<String, String> {
    let want = format!("[IPC ] console pid={pid}: [DOC ] {text}");
    line_ending(segment, &want)
        .map(str::to_owned)
        .ok_or_else(|| format!("no {want:?}"))
}

/// The paste chord with the terminal focused: the compositor pasted Documents' `bytes` to the
/// terminal and to nothing else, and the terminal typed them all into its edit line.
fn check_paste(
    segment: &str,
    documents: u64,
    terminal: u64,
    bytes: usize,
) -> Result<Vec<String>, String> {
    let want = paste_line(documents, terminal, bytes);
    if let Some(line) = segment
        .lines()
        .map(str::trim)
        .find(|line| line.contains("[COMP] paste source=") && !line.ends_with(&want))
    {
        return Err(format!(
            "a paste other than Documents' to the terminal: {line:?}"
        ));
    }
    let compositor = line_ending(segment, &want).ok_or_else(|| format!("no {want:?}"))?;
    let typed = format!("[IPC ] console pid={terminal}: [TERM] paste bytes={bytes} dropped=0");
    let terminal_line = line_ending(segment, &typed).ok_or_else(|| format!("no {typed:?}"))?;
    Ok(vec![compositor.to_owned(), terminal_line.to_owned()])
}

/// The terminal's shell `shell` ran the pasted line: it printed `pasted-<shell>`.
fn check_ran(segment: &str, shell: u64) -> Result<String, String> {
    let want = format!("pasted-{shell}");
    guest_lines(segment, shell)
        .into_iter()
        .find(|line| *line == want || line.ends_with(&format!(" {want}")))
        .map(str::to_owned)
        .ok_or_else(|| format!("the terminal's shell pid={shell} has not answered {want:?}"))
}

/// Ctrl+O in Documents `documents`: the compositor opened the picker row's instance `picker`
/// for it in open mode, and the picker shows the pick.
fn check_picker_began(segment: &str, documents: u64, picker: u64) -> Result<Vec<String>, String> {
    let began = format!("[COMP] picker began requester={documents} picker=");
    let (_, rest) = whole_line(segment, &began).ok_or_else(|| format!("no {began:?}"))?;
    if rest.split_whitespace().next() != Some(picker.to_string().as_str()) {
        return Err(format!(
            "the pick began with {rest:?}, not the picker row's pid={picker}"
        ));
    }
    if !rest.ends_with(" mode=open") {
        return Err(format!("the picker began {rest:?}, not in open mode"));
    }
    let begin = format!("[IPC ] console pid={picker}: [PICK] begin mode=open");
    let shown = line_ending(segment, &begin).ok_or_else(|| format!("no {begin:?}"))?;
    Ok(vec![format!("{began}{rest}"), shown.to_owned()])
}

/// The pick ended picked, and Documents opened the file with `bytes`, editable (a small UTF-8
/// file is not shown read only).
fn check_picked(
    segment: &str,
    documents: u64,
    picker: u64,
    bytes: usize,
) -> Result<Vec<String>, String> {
    let mut matched = Vec::new();
    for want in [
        format!("[IPC ] console pid={picker}: [PICK] done outcome=picked"),
        format!("[COMP] picker ended requester={documents} outcome=picked"),
    ] {
        let line = line_ending(segment, &want).ok_or_else(|| format!("no {want:?}"))?;
        matched.push(line.to_owned());
    }
    matched.push(doc_said(
        segment,
        documents,
        &format!("open-other bytes={bytes}"),
    )?);
    if let Some(why) = doc_line(segment, documents, "read-only other ") {
        return Err(format!("Documents opened {OUTSIDE} read only: {why}"));
    }
    Ok(matched)
}

// ---- the privacy ledger --------------------------------------------------------------------

/// A paste row (`from <label> (<id>)  N paste[s]  <bytes>  <seen>`): from `source`, `count`
/// pastes, `bytes` bytes.
fn paste_row_is(row: &str, source: u32, count: u64, bytes: usize) -> bool {
    let Some(rest) = row.strip_prefix("from ") else {
        return false;
    };
    let words: Vec<&str> = rest.split_whitespace().collect();
    let Some(at) = words
        .iter()
        .position(|word| word.bytes().all(|byte| byte.is_ascii_digit()))
    else {
        return false;
    };
    let id = format!("{source:#x}");
    let label_ok = match &words[..at] {
        [only] => *only == id,
        [_name, bracketed] => *bracketed == format!("({id})"),
        _ => false,
    };
    let noun = if count == 1 { "paste" } else { "pastes" };
    label_ok
        && words[at] == count.to_string()
        && words.get(at + 1) == Some(&noun)
        && words.get(at + 2) == Some(&format!("{bytes}B").as_str())
}

/// `ledger 0x5303 pastes`: the terminal received one paste, Documents' `bytes`.
fn check_terminal_pastes(rows: &[String], bytes: usize) -> Result<(), String> {
    match rows {
        [row] if paste_row_is(row, DOCUMENTS, 1, bytes) => Ok(()),
        _ => Err(format!(
            "ledger {TERMINAL:#x} pastes lists {rows:?}, expected one paste of {bytes} bytes from {DOCUMENTS:#x}"
        )),
    }
}

/// A file row's name, whether the file is gone, and its modes: the first two words, or for a
/// file no longer there (#573: `Documents/Untitled (gone)`, or `0x... (gone)` when the ledger
/// never learned its name) the name, the `(gone)` mark and the modes.
fn file_row(row: &str) -> Option<(&str, bool, &str)> {
    let mut words = row.split_whitespace();
    let name = words.next()?;
    match words.next()? {
        "(gone)" => Some((name, true, words.next()?)),
        modes => Some((name, false, modes)),
    }
}

/// `ledger 0x5305 files`, once it lists the picked file: it was read and only read, the
/// Documents file is there, and Documents reached nothing else of home: no other file of
/// home's and no `(home)` row (a listing of home or a name looked up in it).
fn check_documents_files(rows: &[String]) -> Result<(), String> {
    let mut picked = false;
    let mut own = false;
    for row in rows {
        let Some((name, gone, modes)) = file_row(row) else {
            return Err(format!("ledger {DOCUMENTS:#x} files: a row {row:?}"));
        };
        if gone {
            // #573: a file no longer there counts as Documents' own only when the ledger saw it
            // in Documents (a Save replaces the file it saves); a home file, or one whose name
            // the ledger never learned, is one Documents was never handed.
            if !name.starts_with("Documents/") {
                return Err(format!(
                    "Documents reached {name}, gone now, which it was never handed: {row:?}"
                ));
            }
            continue;
        }
        if name == OUTSIDE {
            if modes != "read" {
                return Err(format!(
                    "Documents' access to the picked {OUTSIDE} was {modes}, expected read only: {row:?}"
                ));
            }
            picked = true;
        } else if name == format!("Documents/{NAME}") {
            own = true;
        } else if name != "Documents" && !name.starts_with("Documents/") {
            // `Documents` is the folder itself, which Documents lists through its own grant.
            return Err(format!(
                "Documents reached {name} in home, which it was never handed: {row:?}"
            ));
        }
    }
    match (picked, own) {
        (true, true) => Ok(()),
        _ => Err(format!(
            "ledger {DOCUMENTS:#x} files lists {rows:?}, expected the read of {OUTSIDE} and Documents/{NAME}"
        )),
    }
}

/// `ledger 0x5306 files`: the picker listed home, through its own grant.
fn check_picker_files(rows: &[String]) -> Result<(), String> {
    if rows
        .iter()
        .any(|row| file_row(row).is_some_and(|(name, _, _)| name == "(home)"))
    {
        Ok(())
    } else {
        Err(format!(
            "ledger {PICKER:#x} files lists no (home) row: {rows:?}"
        ))
    }
}

/// A file row as the lane compares it before and after a clear (#642): name, gone, modes.
fn row_key(row: &str) -> Option<(String, bool, String)> {
    file_row(row).map(|(name, gone, modes)| (name.to_owned(), gone, modes.to_owned()))
}

/// #642: whether `row` shows the Untitled step 2's save replaced by its kept name.
fn is_kept_untitled(row: &str) -> bool {
    file_row(row).is_some_and(|(name, gone, _)| gone && name == format!("Documents/{NAME}"))
}

/// #642: `ledger 0x5305 files` shows `Documents/Untitled (gone)`: a kept name to clear.
fn check_kept_name(rows: &[String]) -> Result<(), String> {
    if rows.iter().any(|row| is_kept_untitled(row)) {
        Ok(())
    } else {
        Err(format!(
            "ledger {DOCUMENTS:#x} files lists no Documents/{NAME} (gone): {rows:?}"
        ))
    }
}

/// #642: `[ADT ] ledger cleared=K scope=file app=0x5305`, the audit service's line for one
/// clear request of the lane's: K. `None` for any other line.
fn cleared_line(line: &str) -> Option<u32> {
    let rest = line.strip_prefix("[ADT ] ledger cleared=")?;
    let (count, scope) = rest.split_once(' ')?;
    (scope == format!("scope=file app={DOCUMENTS:#x}"))
        .then(|| count.parse().ok())
        .flatten()
}

/// #642: `[ADT ] #S WHO allowed ledger clear[ n=K]`, the line for the kernel's allowed record
/// of a clear: who it is charged to and how many clears it stands for. `None` for any other
/// line.
fn allowed_clear_line(line: &str) -> Option<(u64, u32)> {
    let rest = line.strip_prefix("[ADT ] #")?;
    let words: Vec<&str> = rest.split(' ').collect();
    let (sequence, who, count) = match words.as_slice() {
        [sequence, who, "allowed", "ledger", "clear"] => (*sequence, *who, 1),
        [sequence, who, "allowed", "ledger", "clear", count] => {
            (*sequence, *who, count.strip_prefix("n=")?.parse().ok()?)
        }
        _ => return None,
    };
    sequence.parse::<u64>().ok()?;
    Some((who.parse().ok()?, count))
}

/// #642: after `ledger --forget 0x5305 Untitled` in the serial shell `shell`: the shell said
/// `cleared N kept name(s) of <Documents>` with N at least 1 and finished; the audit service
/// printed one `[ADT ] ledger cleared=K scope=file app=0x5305` per clear request, the Ks
/// adding up to N, and no other clear; and the kernel's allowed records of those requests,
/// all charged to `shell`, are kept and printed, one clear each. Returns N and the lines.
fn check_forgotten(segment: &str, shell: u64) -> Result<(u32, Vec<String>), String> {
    let said = guest_lines(segment, shell);
    if !said.contains(&LEDGER_END) {
        return Err(format!(
            "the serial shell pid={shell} has not finished the clear"
        ));
    }
    let answer = said
        .iter()
        .find(|line| line.starts_with("cleared "))
        .ok_or_else(|| {
            format!("the serial shell pid={shell} has not said `cleared N ...`: {said:?}")
        })?;
    let words: Vec<&str> = answer.split(' ').collect();
    let id = format!("{DOCUMENTS:#x}");
    let (cleared, noun, label) = match words.as_slice() {
        ["cleared", count, "kept", noun, "of", label @ ..] => (count, *noun, label.join(" ")),
        _ => return Err(format!("not a cleared line: {answer:?}")),
    };
    let cleared: u32 = cleared
        .parse()
        .map_err(|_| format!("not a count of names: {answer:?}"))?;
    let noun_ok = noun == if cleared == 1 { "name" } else { "names" };
    if cleared == 0 || !noun_ok || !(label == id || label.ends_with(&format!(" ({id})"))) {
        return Err(format!(
            "expected `cleared N kept name(s) of ... ({id})`, N at least 1: {answer:?}"
        ));
    }
    let adt: Vec<&str> = segment
        .lines()
        .filter_map(|line| line.find("[ADT ] ").map(|at| line[at..].trim_end()))
        .collect();
    let mut lines = vec![(*answer).to_owned()];
    let mut requests = 0u32;
    let mut sum = 0u32;
    for line in adt
        .iter()
        .filter(|line| line.starts_with("[ADT ] ledger cleared="))
    {
        let count = cleared_line(line)
            .ok_or_else(|| format!("a clear the lane did not ask for: {line:?}"))?;
        requests += 1;
        sum = sum.saturating_add(count);
        lines.push((*line).to_owned());
    }
    if requests == 0 || sum != cleared {
        return Err(format!(
            "the audit service's [ADT ] ledger cleared= lines add up to {sum} in {requests}, the shell said {cleared}"
        ));
    }
    let mut recorded = 0u32;
    for line in &adt {
        let Some((who, count)) = allowed_clear_line(line) else {
            continue;
        };
        if who != shell {
            return Err(format!(
                "an allowed clear charged to pid={who}, not the serial shell: {line:?}"
            ));
        }
        recorded = recorded.saturating_add(count);
        lines.push((*line).to_owned());
    }
    if recorded != requests {
        return Err(format!(
            "{recorded} of the {requests} allowed clear record(s) of pid={shell} printed"
        ));
    }
    Ok((cleared, lines))
}

/// #642: `ledger 0x5305 files` after the clear of `cleared` names, against `before`: no row
/// shows `Documents/Untitled (gone)`; each entry that did is shown by its id now, `0x...
/// (gone)`, with the modes it had; and every other row is as it was (the live
/// `Documents/Untitled` among them).
fn check_name_cleared(before: &[String], rows: &[String], cleared: u32) -> Result<(), String> {
    let mut keys = Vec::new();
    for row in rows {
        if is_kept_untitled(row) {
            return Err(format!("the cleared name is still listed: {row:?}"));
        }
        keys.push(
            row_key(row).ok_or_else(|| format!("ledger {DOCUMENTS:#x} files: a row {row:?}"))?,
        );
    }
    let mut want = Vec::new();
    let mut cleared_modes = Vec::new();
    for row in before {
        let key =
            row_key(row).ok_or_else(|| format!("ledger {DOCUMENTS:#x} files: a row {row:?}"))?;
        if is_kept_untitled(row) {
            cleared_modes.push(key.2);
        } else {
            want.push(key);
        }
    }
    // A gone row shown by its id that was not there before: an entry the clear left nameless.
    let (newly_by_id, mut rest): (Vec<_>, Vec<_>) = keys
        .into_iter()
        .partition(|key| key.1 && key.0.starts_with("0x") && !want.contains(key));
    let mut shown_by_id: Vec<String> = newly_by_id.into_iter().map(|key| key.2).collect();
    shown_by_id.sort();
    cleared_modes.sort();
    rest.sort();
    want.sort();
    if usize::try_from(cleared).ok() != Some(cleared_modes.len()) || shown_by_id != cleared_modes {
        return Err(format!(
            "expected the {cleared} cleared entr(ies) shown by id with modes {cleared_modes:?}: {rows:?}"
        ));
    }
    if rest != want {
        return Err(format!(
            "the other rows changed: before {before:?}, after {rows:?}"
        ));
    }
    Ok(())
}

// ---- the Documents window, rendered on the host ----------------------------------------------

/// Documents over an in-memory folder holding `Untitled` with the typed line, open.
fn host_typed() -> (App, MemStore) {
    let typed = typed_text();
    let mut store = MemStore::with(&[(NAME, typed.as_bytes())]);
    let mut app = App::new(Limits::DOCUMENT);
    app.refresh(&mut store);
    app.open(Name::new(NAME.as_bytes()), &mut store);
    (app, store)
}

/// [`host_typed`], then Open other and [`OUTSIDE`] picked: what the lane's steps leave.
fn host_picked() -> App {
    let (mut app, mut store) = host_typed();
    app.set_picker(true);
    app.open_other();
    let (_, serial) = app
        .take_pick_request()
        .expect("the host app asks for a pick");
    let file = store.pick(OUTSIDE, outside_text().as_bytes(), false);
    app.picked(serial, &PickOutcome::Picked(file), &mut store);
    let lines = app.take_lines();
    let opened = format!("[DOC ] open-other bytes={}\n", outside_text().len());
    assert!(
        lines.contains(&opened),
        "the host app opened the file: {lines:?}"
    );
    app
}

/// `app` rendered as RGB, row by row over [`render::whole`].
fn host_render(app: &App) -> Vec<[u8; 3]> {
    let layout = buffer_layout().expect("the Documents layout");
    let mut pixels = vec![0u8; layout.byte_len() as usize];
    let mut canvas = Canvas::new(&mut pixels, layout).expect("canvas");
    render::paint(&mut canvas, app);
    let whole = render::whole();
    (0..whole.height)
        .flat_map(|y| (0..whole.width).map(move |x| (x, y)))
        .map(|(x, y)| {
            let bgra = pixel_at(&pixels, layout, x, y).expect("inside the buffer");
            [bgra[2], bgra[1], bgra[0]]
        })
        .collect()
}

/// Up to [`PROBES`] points of the editor where the render with the picked file differs from
/// the render with the typed line, with the colour the picked file's render has there.
fn probes() -> Vec<Probe> {
    let picked = host_render(&host_picked());
    let typed = host_render(&host_typed().0);
    let width = render::whole().width as i32;
    let at = |p: Point| (p.y * width + p.x) as usize;
    let editor = editor_rect();
    let differing: Vec<Point> = (editor.y..editor.bottom())
        .flat_map(|y| (editor.x..editor.right()).map(move |x| Point { x, y }))
        .filter(|&p| picked[at(p)] != typed[at(p)])
        .collect();
    let step = differing.len().div_ceil(PROBES).max(1);
    differing
        .into_iter()
        .step_by(step)
        .map(|p| Probe {
            at: p,
            rgb: picked[at(p)],
        })
        .collect()
}

// ---- the lane ------------------------------------------------------------------------------

/// The session, and where the tablet last put the pointer.
struct Lane {
    session: Session,
    pointer: Point,
}

impl Lane {
    fn click(&mut self, what: &str, at: Point) -> Result<(), XtaskError> {
        click(&mut self.session, what, at)?;
        self.pointer = at;
        Ok(())
    }

    /// Clicks rail slot `slot`.
    fn rail(&mut self, what: &str, slot: usize) -> Result<(), XtaskError> {
        let Some(item) = rail_item(QualityTier::Q1, slot) else {
            return self.session.fail(format!("the rail has no slot {slot}"));
        };
        self.click(what, center(item))
    }

    /// Clicks rail slot `slot` and waits for the shell's switch to the `name` window.
    fn switch(&mut self, slot: usize, name: &str) -> Result<(), XtaskError> {
        self.session.mark();
        self.rail(name, slot)?;
        self.session
            .wait("rail switch", STEP_TIMEOUT, &mut |segment| {
                switched(segment, name)
            })
    }

    /// Types `text` and Enter into the focused window.
    fn type_line(&mut self, text: &str) -> Result<(), XtaskError> {
        for (key, shifted) in text_keys(text) {
            self.session.input("type", &key_actions(key, shifted))?;
            pace(&mut self.session, KEY_PACE)?;
        }
        Ok(())
    }

    /// Runs `command` in the serial shell `shell`, then `echo <done>`, and waits for the echo.
    fn serial(&mut self, shell: u64, command: &str, done: &str) -> Result<(), XtaskError> {
        self.session.mark();
        self.session
            .type_serial(format!("{command}; echo {done}\r").as_bytes())?;
        self.session.wait(command, STEP_TIMEOUT, &mut |segment| {
            if guest_lines(segment, shell).contains(&done) {
                Ok(())
            } else {
                Err(format!("the serial shell has not finished {command:?}"))
            }
        })
    }

    /// `ledger <app> <section>` in the serial shell: its rows.
    fn ledger_rows(
        &mut self,
        shell: u64,
        app: u32,
        section: &str,
    ) -> Result<Vec<String>, XtaskError> {
        println!("\n[SHR ] step: ledger {app:#x} {section}");
        self.session.mark();
        self.session
            .type_serial(format!("ledger {app:#x} {section}; echo {LEDGER_END}\r").as_bytes())?;
        let rows = self.session.wait("ledger", STEP_TIMEOUT, &mut |segment| {
            ledger_section(segment, shell, section)
        })?;
        for row in &rows {
            println!("\n[SHR ] matched ledger {app:#x} {section}: {row}");
        }
        Ok(rows)
    }

    /// [`Self::ledger_rows`] until `check` accepts them, and those rows; the lane fails with
    /// its last reason when it never does.
    fn ledger_until(
        &mut self,
        shell: u64,
        app: u32,
        section: &str,
        check: &dyn Fn(&[String]) -> Result<(), String>,
    ) -> Result<Vec<String>, XtaskError> {
        let mut reason = String::new();
        for _ in 0..LEDGER_TRIES {
            let rows = self.ledger_rows(shell, app, section)?;
            match check(&rows) {
                Ok(()) => return Ok(rows),
                Err(why) => reason = why,
            }
            pace(&mut self.session, LEDGER_RETRY)?;
        }
        self.session.fail(reason)
    }

    /// Captures the screen until the Documents window (content at `origin`) matches every
    /// probe, for at most [`CAPTURE_TIMEOUT`].
    fn capture(&mut self, origin: Point, probes: &[Probe]) -> Result<(), XtaskError> {
        let dir = xtask_artifact_root().join(ARTIFACTS);
        std::fs::create_dir_all(&dir)?;
        let deadline = Instant::now() + CAPTURE_TIMEOUT;
        loop {
            let shot: Screenshot = self
                .session
                .screendump("documents", &dir.join("documents-picked.ppm"))?;
            match check_probes(&shot, origin, probes, self.pointer) {
                Ok(()) => return Ok(()),
                Err(error) if Instant::now() >= deadline => return self.session.fail(error),
                Err(_) => pace(&mut self.session, CAPTURE_RETRY)?,
            }
        }
    }
}

/// Waits for `check` and prints each line it matched.
fn wait_matched(
    session: &mut Session,
    what: &str,
    check: &mut dyn FnMut(&str) -> Result<Vec<String>, String>,
) -> Result<(), XtaskError> {
    for line in session.wait(what, STEP_TIMEOUT, check)? {
        println!("\n[SHR ] matched {line}");
    }
    Ok(())
}

/// Step 2: Documents from the rail, a typed line saved and copied. Its pid and where its
/// content is.
fn copy(lane: &mut Lane) -> Result<(u64, Point), XtaskError> {
    println!("\n[SHR ] step: Documents from the rail");
    // Init settles before the desktop's own windows map: wait for them, so Documents' window
    // opens over none mapped later.
    wait_boot_windows(&mut lane.session, "SHR ")?;
    lane.session.mark();
    lane.rail("rail documents", DOCUMENTS_SLOT)?;
    let (documents, origin) = lane
        .session
        .wait("documents", STEP_TIMEOUT, &mut |segment| {
            let pid = check_documents_started(segment)?;
            let started = format!("[IPC ] console pid={pid}: [DOC ] start");
            let origin = window_of_pid_after(segment, &started, pid)
                .ok_or_else(|| format!("no [WIN ] created line of Documents after {started:?}"))?;
            Ok((pid, origin))
        })?;
    println!(
        "\n[SHR ] Documents pid={documents} lists no file; window at x={} y={}",
        origin.x, origin.y
    );
    // A window that maps while another has focus opens behind it; the second click raises it.
    lane.switch(DOCUMENTS_SLOT, DOCUMENTS_NAME)?;

    println!("\n[SHR ] step: New, type {TYPED_LINE:?}, save, copy");
    lane.session.mark();
    chord(&mut lane.session, "new", &[QCode::CTRL, QCode::N])?;
    lane.session
        .wait("new file", STEP_TIMEOUT, &mut |segment| {
            doc_said(segment, documents, &format!("created name={NAME}"))?;
            check_named(segment, documents, "open", NAME, 0)
        })?;
    // #573: Ctrl+S renames a new file over `Untitled`, and the old object is gone. The ledger
    // shows a gone file of Documents' by the name it learned while the file was there, in the
    // walk that follows the drain holding its create record; a gone file it never named reads
    // as one Documents was never handed. So the save waits for that evidence, not for time.
    let line = lane.session.wait(
        "the ledger learned the name",
        STEP_TIMEOUT,
        &mut |segment| name_learned_after_create(segment),
    )?;
    println!("\n[SHR ] matched {line}");
    lane.type_line(TYPED_LINE)?;
    let bytes = typed_text().len();
    lane.session.mark();
    chord(&mut lane.session, "save", &[QCode::CTRL, QCode::S])?;
    lane.session.wait("save", STEP_TIMEOUT, &mut |segment| {
        check_named(segment, documents, "saved", NAME, bytes)
    })?;
    lane.session.mark();
    chord(&mut lane.session, "select all", &[QCode::CTRL, QCode::A])?;
    chord(&mut lane.session, "copy", &[QCode::CTRL, QCode::C])?;
    let line = lane.session.wait("copy", STEP_TIMEOUT, &mut |segment| {
        doc_said(segment, documents, &format!("copy bytes={bytes}"))
    })?;
    println!("\n[SHR ] matched {line}");
    Ok((documents, origin))
}

/// Step 3: the copied line pasted into the terminal and run there by Enter.
fn paste(lane: &mut Lane, documents: u64, rows: Rows) -> Result<(), XtaskError> {
    println!("\n[SHR ] step: focus the terminal, paste");
    lane.switch(TERMINAL_SLOT, TERMINAL_NAME)?;
    let bytes = typed_text().len();
    lane.session.mark();
    chord(&mut lane.session, "paste", &[QCode::CTRL, QCode::V])?;
    wait_matched(&mut lane.session, "paste", &mut |segment| {
        check_paste(segment, documents, rows.terminal, bytes)
    })?;

    println!("\n[SHR ] step: Enter runs the pasted line in the terminal's shell");
    lane.session.mark();
    lane.session.input("enter", &InputAction::tap(QCode::RET))?;
    let line = lane.session.wait("run", STEP_TIMEOUT, &mut |segment| {
        check_ran(segment, rows.terminal_shell)
    })?;
    println!("\n[SHR ] matched the terminal's shell answered {line:?}");

    // #596: the terminal's shell is not the serial shell, so init answers its start of the
    // unlisted hostile window as for a name no row has, and the kernel records the refusal
    // as init receives the request; the audit service prints it.
    println!("\n[SHR ] step: the terminal's shell asks for the unlisted row");
    lane.session.mark();
    lane.type_line(&format!("start {UNLISTED_NAME}"))?;
    lane.session.input("enter", &InputAction::tap(QCode::RET))?;
    let lines = lane
        .session
        .wait("unlisted", STEP_TIMEOUT, &mut |segment| {
            check_unlisted_refused(segment, rows.terminal_shell)
        })?;
    println!("\n[SHR ] matched {lines:?}");
    Ok(())
}

/// The unlisted row (#480): only the serial shell's live instance may start it.
const UNLISTED_NAME: &str = "hostile-window";

/// #596: `shell` was answered as for a name no row has (`no app hostile-window`), and the
/// audit service printed the kernel's refusal record charged to it: `[ADT ] #S <shell>
/// unlisted launch`.
fn check_unlisted_refused(segment: &str, shell: u64) -> Result<Vec<String>, String> {
    let answer = format!("no app {UNLISTED_NAME}");
    let answered = guest_lines(segment, shell)
        .into_iter()
        .find(|line| line.ends_with(&answer))
        .ok_or_else(|| format!("the terminal's shell pid={shell} has not said {answer:?}"))?
        .to_owned();
    let who = shell.to_string();
    let record = segment
        .lines()
        .filter_map(|line| line.find("[ADT ] #").map(|at| line[at..].trim_end()))
        .find(|line| {
            let mut words = line["[ADT ] #".len()..].split_whitespace();
            let _sequence = words.next();
            words.next() == Some(who.as_str())
                && words.collect::<Vec<_>>() == ["unlisted", "launch"]
        })
        .ok_or_else(|| {
            format!(
                "no audit record of pid={shell}'s refused start: [ADT ] #S {shell} unlisted launch"
            )
        })?
        .to_owned();
    Ok(vec![answered, record])
}

/// Step 4: Documents opens [`OUTSIDE`] through the picker, and shows it.
fn pick(lane: &mut Lane, documents: u64, origin: Point, rows: Rows) -> Result<(), XtaskError> {
    println!("\n[SHR ] step: Documents asks for a file outside its folder");
    lane.switch(DOCUMENTS_SLOT, DOCUMENTS_NAME)?;
    lane.session.mark();
    chord(&mut lane.session, "open other", &[QCode::CTRL, QCode::O])?;
    wait_matched(&mut lane.session, "picker", &mut |segment| {
        check_picker_began(segment, documents, rows.picker)
    })?;

    println!("\n[SHR ] step: the person picks {OUTSIDE} once the picker is armed");
    pace(&mut lane.session, ARMED_AFTER)?;
    lane.session.mark();
    // Down selects the first row (the Documents folder), Down again the first file.
    for _ in 0..2 {
        lane.session.input("down", &InputAction::tap(QCode::DOWN))?;
        pace(&mut lane.session, KEY_PACE)?;
    }
    lane.session.input("enter", &InputAction::tap(QCode::RET))?;
    let bytes = outside_text().len();
    wait_matched(&mut lane.session, "pick", &mut |segment| {
        check_picked(segment, documents, rows.picker, bytes)
    })?;

    println!("\n[SHR ] step: the Documents window shows {OUTSIDE} as the host renders it");
    let probes = probes();
    lane.capture(origin, &probes)?;
    println!(
        "\n[SHR ] {} probes of the Documents window match the host render",
        probes.len()
    );
    Ok(())
}

/// Steps 5 and 6: what the ledger recorded.
fn ledger(lane: &mut Lane, shell: u64) -> Result<(), XtaskError> {
    let bytes = typed_text().len();
    lane.ledger_until(shell, TERMINAL, "pastes", &|rows| {
        check_terminal_pastes(rows, bytes)
    })?;
    // The ledger is current up to the paste: Documents and the terminal's shell received none.
    for app in [DOCUMENTS, TERMINAL_SHELL] {
        let rows = lane.ledger_rows(shell, app, "pastes")?;
        if !rows.is_empty() {
            return lane.session.fail(format!(
                "ledger {app:#x} pastes lists {rows:?}: the paste went to the terminal ({TERMINAL:#x})"
            ));
        }
    }
    lane.ledger_until(shell, DOCUMENTS, "files", &|rows| {
        check_documents_files(rows)
    })?;
    let rows = lane.ledger_rows(shell, PICKER, "files")?;
    if let Err(error) = check_picker_files(&rows) {
        return lane.session.fail(error);
    }
    Ok(())
}

/// Step 7 (#642): the kept name of the Untitled the save replaced, cleared from the serial shell.
fn forget(lane: &mut Lane, shell: u64) -> Result<(), XtaskError> {
    println!("\n[SHR ] step: the ledger keeps Documents/{NAME} (gone)");
    let before = lane.ledger_until(shell, DOCUMENTS, "files", &|rows| check_kept_name(rows))?;

    let command = format!("ledger --forget {DOCUMENTS:#x} {NAME}");
    println!("\n[SHR ] step: {command}");
    lane.session.mark();
    lane.session
        .type_serial(format!("{command}; echo {LEDGER_END}\r").as_bytes())?;
    let (cleared, lines) = lane.session.wait("forget", STEP_TIMEOUT, &mut |segment| {
        check_forgotten(segment, shell)
    })?;
    for line in &lines {
        println!("\n[SHR ] matched {line}");
    }

    println!("\n[SHR ] step: the entry is shown by its id");
    let rows = lane.ledger_rows(shell, DOCUMENTS, "files")?;
    if let Err(error) = check_name_cleared(&before, &rows, cleared) {
        return lane.session.fail(error);
    }
    Ok(())
}

fn run_on(disk: &Path, fixture_port: u16) -> Result<(), XtaskError> {
    if let Err(error) = check_documents_row() {
        return Err(XtaskError::Validation(error));
    }
    println!("[SHR ] Documents' row holds the Documents folder and no home grant");
    let mut config = config(disk, fixture_port);
    // A tablet, so a click lands where the lane aims it without the hooks build's pointer
    // lines.
    config.extra_args.extend(virtio_input_qemu_args());
    let session = Session::start(&[], config, true, &FORBIDDEN, LANE_TIMEOUT, SERIAL_LOG)?;
    let mut lane = Lane {
        session,
        pointer: Point { x: 0, y: 0 },
    };
    println!("[SHR ] step: boot");
    let rows = lane
        .session
        .wait("boot", STEP_TIMEOUT * 3, &mut check_boot)?;
    println!("\n[SHR ] {rows:?}");

    println!("\n[SHR ] step: files in home, outside Documents");
    lane.serial(
        rows.serial_shell,
        &format!("echo {OUTSIDE_TEXT} > {OUTSIDE}; echo sibling > {SIBLING}; ls"),
        "seeded",
    )?;
    for name in [OUTSIDE, SIBLING] {
        if let Err(error) = listed(&lane.session.segment(), rows.serial_shell, name) {
            return lane.session.fail(error);
        }
    }

    let (documents, origin) = copy(&mut lane)?;
    paste(&mut lane, documents, rows)?;
    pick(&mut lane, documents, origin, rows)?;
    ledger(&mut lane, rows.serial_shell)?;
    forget(&mut lane, rows.serial_shell)?;
    lane.session.finish()?;
    Ok(())
}

/// `cargo xtask test-system-sharing`, on a fresh lane-owned disk.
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
    println!("[SHR ] test-system-sharing PASS");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #623: a repeats-lost record's drain line (the audit service's `UNCOUNTED_FILES`) fails
    /// the lane, as a lost record does.
    #[test]
    fn uncounted_file_accesses_are_forbidden() {
        let line = "[IPC ] console pid=7: [ADT ] #40 2 uncounted-files n=5 app=?";
        assert!(FORBIDDEN.iter().any(|forbidden| line.contains(forbidden)));
    }

    const SHELL: u64 = 6;
    const TERM: u64 = 9;
    const TERM_SHELL: u64 = 10;
    const PICK: u64 = 11;
    const DOCS: u64 = 40;

    /// `text` with `from` replaced by `to`; the replacement must change something, so a test
    /// built on it never passes for want of a mutation.
    fn mutate(text: &str, from: &str, to: &str) -> String {
        assert!(text.contains(from), "{from:?} is not in {text:?}");
        let mutated = text.replace(from, to);
        assert_ne!(mutated, text);
        mutated
    }

    fn transcript(lines: &[String]) -> String {
        lines.iter().map(|line| format!("{line}\n")).collect()
    }

    fn launched(service: u32, pid: u64) -> [String; 2] {
        [
            format!("[SVC ] launch service={service} pid={pid} gen=1"),
            format!("[SVC ] authority service={service} pid={pid} console=1 matches-manifest=1"),
        ]
    }

    fn boot() -> String {
        let mut lines = vec![SETTLED_TERMINAL_DESKTOP.to_owned()];
        for (service, pid) in [
            (SHELL_ROW, SHELL),
            (TERMINAL, TERM),
            (TERMINAL_SHELL, TERM_SHELL),
        ] {
            lines.extend(launched(service, pid));
        }
        lines.extend([
            format!("[KERN] launcher authority granted pid={PICK} rights=start_with"),
            format!("[SVC ] launch service={PICKER} pid={PICK} gen=1"),
            format!(
                "[SVC ] authority service={PICKER} pid={PICK} console=1 launch-serve=0 launch-client=0 launch-start-with=1 power=0 matches-manifest=1"
            ),
        ]);
        lines.extend([
            format!("[CON ] pid={SHELL}: [NSH ] ready home=on"),
            format!("[CON ] pid={TERM_SHELL}: [NSH ] ready home=on"),
            format!("[IPC ] console pid={TERM}: [TERM] attached"),
            format!("[IPC ] console pid={PICK}: [PICK] ready"),
        ]);
        transcript(&lines)
    }

    #[test]
    fn the_boot_names_every_row_the_lane_drives() {
        let good = boot();
        assert_eq!(
            check_boot(&good),
            Ok(Rows {
                serial_shell: SHELL,
                terminal: TERM,
                terminal_shell: TERM_SHELL,
                picker: PICK,
            })
        );
        for (from, to) in [
            ("running=11", "running=10"),
            ("power=0 matches-manifest=1", "power=0 matches-manifest=0"),
            // #600: the picker with the full client right, or with none.
            (
                "launch-client=0 launch-start-with=1",
                "launch-client=1 launch-start-with=0",
            ),
            (
                "launch-client=0 launch-start-with=1",
                "launch-client=1 launch-start-with=1",
            ),
            (
                "launch-client=0 launch-start-with=1",
                "launch-client=0 launch-start-with=0",
            ),
            ("rights=start_with", "rights=connect"),
            (
                &format!("granted pid={PICK} "),
                &format!("granted pid={} ", PICK + 100),
            ),
            (
                &format!("pid={TERM_SHELL}: [NSH ] ready"),
                &format!("pid={TERM_SHELL}: [NSH ] start"),
            ),
            ("[TERM] attached", "[TERM] waiting"),
            ("[PICK] ready", "[PICK] waiting"),
        ] {
            assert!(
                check_boot(&mutate(&good, from, to)).is_err(),
                "{from} -> {to}"
            );
        }
    }

    /// #596: the refused start of the unlisted row needs both the shell's answer and the
    /// audit record charged to that shell, with the `unlisted` outcome.
    #[test]
    fn the_terminal_shell_s_start_of_the_unlisted_row_is_refused_and_recorded() {
        let good = transcript(&[
            format!("[IPC ] console pid={TERM_SHELL}: start: no app hostile-window"),
            "[IPC ] console pid=4: [ADT ] #77 10 unlisted launch".to_owned(),
        ]);
        assert_eq!(
            check_unlisted_refused(&good, TERM_SHELL).map(|lines| lines.len()),
            Ok(2)
        );
        for (from, to) in [
            ("no app hostile-window", "started hostile-window"),
            ("#77 10 unlisted", "#77 9 unlisted"),
            ("unlisted launch", "stopping launch"),
            ("unlisted launch", "unlisted launch n=2"),
        ] {
            assert!(
                check_unlisted_refused(&mutate(&good, from, to), TERM_SHELL).is_err(),
                "{from} -> {to}"
            );
        }
    }

    #[test]
    fn documents_holds_its_folder_and_never_home() {
        assert_eq!(check_documents_row(), Ok(()));
    }

    fn documents(audit: &str, files: &str) -> String {
        transcript(&[
            "[IPC ] console pid=7: [SHELL] rail start=documents".to_owned(),
            format!("[SVC ] launch service={DOCUMENTS} pid={DOCS} gen=1"),
            format!("[SVC ] authority service={DOCUMENTS} pid={DOCS} {audit}"),
            format!("[IPC ] console pid={DOCS}: [DOC ] start"),
            format!("[IPC ] console pid={DOCS}: [DOC ] ready files={files}"),
        ])
    }

    const AUDIT: &str =
        "console=1 network=0 net-client=0 tmp-objects=2 gfx-client=1 matches-manifest=1";

    #[test]
    fn documents_starts_with_its_audit_and_lists_none_of_home() {
        assert_eq!(check_documents_started(&documents(AUDIT, "0")), Ok(DOCS));
        assert!(check_documents_started(&documents(AUDIT, "2"))
            .unwrap_err()
            .contains("home's files"));
        for (from, to) in [
            ("tmp-objects=2", "tmp-objects=3"),
            ("network=0", "network=1"),
            ("net-client=0", "net-client=1"),
            ("matches-manifest=1", "matches-manifest=0"),
        ] {
            let audit = mutate(AUDIT, from, to);
            assert!(
                check_documents_started(&documents(&audit, "0")).is_err(),
                "{to}"
            );
        }
    }

    #[test]
    fn the_serial_shell_lists_home_s_files() {
        let segment = format!("[CON ] pid={SHELL}: 18  {OUTSIDE}\n");
        assert_eq!(listed(&segment, SHELL, OUTSIDE), Ok(()));
        assert!(listed(&segment, SHELL, SIBLING).is_err());
        assert!(listed(&segment, 7, OUTSIDE).is_err());
    }

    fn pasted() -> String {
        let bytes = typed_text().len();
        transcript(&[
            format!("[COMP] paste source={DOCS} destination={TERM} bytes={bytes}"),
            format!("[IPC ] console pid={TERM}: [TERM] paste bytes={bytes} dropped=0"),
        ])
    }

    #[test]
    fn the_paste_goes_from_documents_to_the_terminal_whole() {
        let bytes = typed_text().len();
        assert_eq!(bytes, 15);
        let good = pasted();
        assert_eq!(
            check_paste(&good, DOCS, TERM, bytes).map(|m| m.len()),
            Ok(2)
        );
        for (from, to) in [
            (format!("source={DOCS}"), format!("source={TERM}")),
            (format!("destination={TERM}"), format!("destination={DOCS}")),
            ("bytes=15\n".to_owned(), "bytes=14\n".to_owned()),
            ("dropped=0".to_owned(), "dropped=1".to_owned()),
            (
                format!("pid={TERM}: [TERM]"),
                format!("pid={TERM_SHELL}: [TERM]"),
            ),
        ] {
            assert!(
                check_paste(&mutate(&good, &from, &to), DOCS, TERM, bytes).is_err(),
                "{to}"
            );
        }
        // Not a byte count that only starts with the right digits.
        let longer = good.replace("bytes=15", "bytes=150");
        assert!(check_paste(&longer, DOCS, TERM, bytes).is_err());
        // A second paste anywhere else fails it.
        let other = format!("{good}[COMP] paste source={DOCS} destination=12 bytes=15\n");
        assert!(check_paste(&other, DOCS, TERM, bytes).is_err());
    }

    #[test]
    fn only_the_terminal_s_shell_answers_with_its_pid() {
        let answered = format!("[CON ] pid={TERM_SHELL}: nsh$ pasted-{TERM_SHELL}\n");
        assert!(check_ran(&answered, TERM_SHELL).is_ok());
        let alone = format!("[CON ] pid={TERM_SHELL}: pasted-{TERM_SHELL}\n");
        assert!(check_ran(&alone, TERM_SHELL).is_ok());
        // The line as typed, the serial shell's answer, or another pid do not count.
        for segment in [
            format!("[CON ] pid={TERM_SHELL}: nsh$ {TYPED_LINE}\n"),
            format!("[CON ] pid={SHELL}: pasted-{SHELL}\n"),
            format!("[CON ] pid={TERM_SHELL}: pasted-{SHELL}\n"),
            format!("[CON ] pid={TERM_SHELL}: pasted-{TERM_SHELL}"),
        ] {
            assert!(check_ran(&segment, TERM_SHELL).is_err(), "{segment:?}");
        }
    }

    fn began() -> String {
        transcript(&[
            format!("[COMP] picker began requester={DOCS} picker={PICK} mode=open"),
            format!("[IPC ] console pid={PICK}: [PICK] begin mode=open"),
        ])
    }

    #[test]
    fn the_pick_begins_in_the_picker_row_for_documents() {
        let good = began();
        assert!(check_picker_began(&good, DOCS, PICK).is_ok());
        for (from, to) in [
            (format!("requester={DOCS}"), format!("requester={TERM}")),
            (format!("picker={PICK}"), format!("picker={TERM}")),
            ("mode=open\n[IPC".to_owned(), "mode=save\n[IPC".to_owned()),
            (
                "[PICK] begin mode=open".to_owned(),
                "[PICK] begin mode=save".to_owned(),
            ),
        ] {
            assert!(
                check_picker_began(&mutate(&good, &from, &to), DOCS, PICK).is_err(),
                "{to}"
            );
        }
    }

    fn picked() -> String {
        let bytes = outside_text().len();
        transcript(&[
            format!("[IPC ] console pid={PICK}: [PICK] done outcome=picked"),
            format!("[COMP] picker ended requester={DOCS} outcome=picked"),
            format!("[IPC ] console pid={DOCS}: [DOC ] open-other bytes={bytes}"),
        ])
    }

    #[test]
    fn documents_opens_the_picked_file_with_its_bytes() {
        let bytes = outside_text().len();
        let good = picked();
        assert_eq!(
            check_picked(&good, DOCS, PICK, bytes).map(|m| m.len()),
            Ok(3)
        );
        for (from, to) in [
            (
                "[PICK] done outcome=picked",
                "[PICK] done outcome=cancelled",
            ),
            (
                "ended requester=40 outcome=picked",
                "ended requester=40 outcome=cancelled",
            ),
            ("open-other bytes=18", "open-other bytes=17"),
            ("open-other bytes=18", "open-other bytes=180"),
        ] {
            assert!(
                check_picked(&mutate(&good, from, to), DOCS, PICK, bytes).is_err(),
                "{to}"
            );
        }
        let read_only =
            format!("{good}[IPC ] console pid={DOCS}: [DOC ] read-only other why=lines\n");
        assert!(check_picked(&read_only, DOCS, PICK, bytes).is_err());
    }

    fn paste_row(label: &str, count: &str, noun: &str, bytes: &str) -> String {
        format!("from {label:<22} {count:>4} {noun:<6} {bytes:>7}  boot 1 +00:01:02")
    }

    #[test]
    fn the_terminal_s_paste_is_from_documents_with_its_bytes() {
        let good = vec![paste_row("documents (0x5305)", "1", "paste", "15B")];
        assert_eq!(check_terminal_pastes(&good, 15), Ok(()));
        let unnamed = vec![paste_row("0x5305", "1", "paste", "15B")];
        assert_eq!(check_terminal_pastes(&unnamed, 15), Ok(()));
        for rows in [
            vec![],
            vec![paste_row("terminal (0x5303)", "1", "paste", "15B")],
            vec![paste_row("documents (0x5305)", "2", "pastes", "30B")],
            vec![paste_row("documents (0x5305)", "1", "paste", "14B")],
            vec![good[0].clone(), good[0].clone()],
        ] {
            assert!(check_terminal_pastes(&rows, 15).is_err(), "{rows:?}");
        }
    }

    fn file(name: &str, modes: &str) -> String {
        format!("{name:<28} {modes:<24} {:>6}x  boot 1 +00:01:02", 1)
    }

    #[test]
    fn documents_reached_the_picked_file_and_nothing_else_of_home() {
        let good = vec![
            file(OUTSIDE, "read"),
            file("Documents/Untitled", "write,create"),
            // The Documents folder itself, listed through Documents' own grant.
            file("Documents", "read"),
        ];
        assert_eq!(check_documents_files(&good), Ok(()));
        // A home file whose name only starts like the folder is still home's.
        let lookalike = vec![
            good[0].clone(),
            good[1].clone(),
            file("Documents.txt", "read"),
        ];
        assert!(check_documents_files(&lookalike).is_err());
        for rows in [
            // The ledger has not filed the pick yet, or not the Documents file.
            vec![good[1].clone()],
            vec![good[0].clone()],
            // The picked file written to, or home listed, or the sibling reached.
            vec![file(OUTSIDE, "read,write"), good[1].clone()],
            vec![good[0].clone(), good[1].clone(), file("(home)", "read")],
            vec![good[0].clone(), good[1].clone(), file(SIBLING, "read")],
        ] {
            assert!(check_documents_files(&rows).is_err(), "{rows:?}");
        }
        // #573: the Untitled a Save replaced is gone and named as Documents' own: allowed.
        let saved = vec![
            good[0].clone(),
            good[1].clone(),
            file("Documents/Untitled (gone)", "create,delete"),
            file("Documents/.documents-saving (gone)", "create,write"),
        ];
        assert_eq!(check_documents_files(&saved), Ok(()));
        // Only gone: the Documents file must still be there.
        assert!(check_documents_files(&[good[0].clone(), saved[2].clone()]).is_err());
        // A home file Documents was never handed is caught though it is gone now: by the
        // name and home folder the ledger last saw it under, or by its id when it never
        // learned one; and the picked file gone is not the picked file read.
        for gone in [
            file(&format!("{SIBLING} (gone)"), "read,delete"),
            file("Documents.txt (gone)", "read"),
            file("0x800000000000000b (gone)", "create,delete"),
            file(&format!("{OUTSIDE} (gone)"), "read"),
            file("(home) (gone)", "read"),
        ] {
            let rows = vec![good[0].clone(), good[1].clone(), gone];
            assert!(check_documents_files(&rows).is_err(), "{rows:?}");
        }
    }

    /// #573: the save waits for the walk after the drain that holds Documents' create, not for
    /// an earlier walk or a create of another app's.
    #[test]
    fn the_save_waits_for_the_name_of_the_file_documents_made() {
        let create =
            "[IPC ] console pid=7: [ADT ] #235 14 create file 0x800000000000000b app=0x5305";
        let learned = "[IPC ] console pid=7: [ADT ] ledger names learned=1 listed=1 ms=0";
        let shell = "[IPC ] console pid=7: [ADT ] #200 6 create file 0x8000000000000008 app=0x5400";
        assert_eq!(
            name_learned_after_create(&format!("{create}\n{learned}\n")),
            Ok(learned.to_owned())
        );
        for segment in [
            format!("{learned}\n{create}\n"),
            format!("{shell}\n{learned}\n"),
            format!("{create}\n"),
        ] {
            assert!(name_learned_after_create(&segment).is_err(), "{segment:?}");
        }
    }

    #[test]
    fn the_picker_s_listing_of_home_is_in_the_ledger() {
        assert_eq!(check_picker_files(&[file("(home)", "read")]), Ok(()));
        assert!(check_picker_files(&[file(OUTSIDE, "read")]).is_err());
        assert!(check_picker_files(&[]).is_err());
    }

    fn forgotten() -> String {
        transcript(&[
            format!("[CON ] pid={SHELL}: cleared 1 kept name of documents (0x5305)"),
            "[IPC ] console pid=7: [ADT ] ledger cleared=1 scope=file app=0x5305".to_owned(),
            format!("[CON ] pid={SHELL}: {LEDGER_END}"),
            format!("[IPC ] console pid=7: [ADT ] #812 {SHELL} allowed ledger clear"),
        ])
    }

    /// #642: the clear needs the shell's cleared line and its end, the audit service's line
    /// with the same count, and the kernel's allowed record charged to the serial shell; each
    /// dropped or changed fails.
    #[test]
    fn the_clear_is_answered_said_and_recorded() {
        let good = forgotten();
        assert_eq!(
            check_forgotten(&good, SHELL).map(|(cleared, lines)| (cleared, lines.len())),
            Ok((1, 3))
        );
        let lines: Vec<&str> = good.lines().collect();
        for drop in 0..lines.len() {
            let mut kept = lines.clone();
            kept.remove(drop);
            let text: String = kept.iter().map(|line| format!("{line}\n")).collect();
            assert!(
                check_forgotten(&text, SHELL).is_err(),
                "without {:?}",
                lines[drop]
            );
        }
        for (from, to) in [
            ("cleared 1 kept name of", "cleared 0 kept names of"),
            ("cleared 1 kept name of", "cleared 2 kept names of"),
            ("(0x5305)", "(0x5306)"),
            ("cleared=1 scope=file", "cleared=2 scope=file"),
            ("scope=file app=0x5305", "scope=app app=0x5305"),
            ("scope=file app=0x5305", "scope=file app=0x5306"),
            (&format!(" {SHELL} allowed"), " 10 allowed"),
            ("allowed ledger clear", "noright ledger clear"),
            ("allowed ledger clear", "allowed ledger"),
            ("allowed ledger clear", "allowed ledger clear n=2"),
        ] {
            assert!(
                check_forgotten(&mutate(&good, from, to), SHELL).is_err(),
                "{from} -> {to}"
            );
        }
        // Two clear requests: two audit lines adding up to the shell's count, and two
        // allowed records, or one the ring counted both into.
        let two = |records: &[&str]| {
            let mut lines = vec![
                format!("[CON ] pid={SHELL}: cleared 3 kept names of 0x5305"),
                "[IPC ] console pid=7: [ADT ] ledger cleared=1 scope=file app=0x5305".to_owned(),
                "[IPC ] console pid=7: [ADT ] ledger cleared=2 scope=file app=0x5305".to_owned(),
                format!("[CON ] pid={SHELL}: {LEDGER_END}"),
            ];
            lines.extend(
                records
                    .iter()
                    .map(|record| format!("[IPC ] console pid=7: {record}")),
            );
            transcript(&lines)
        };
        let both = format!("[ADT ] #9 {SHELL} allowed ledger clear");
        assert!(check_forgotten(&two(&[&both, &both]), SHELL).is_ok());
        let folded = format!("[ADT ] #9 {SHELL} allowed ledger clear n=2");
        assert!(check_forgotten(&two(&[&folded]), SHELL).is_ok());
        assert!(check_forgotten(&two(&[&both]), SHELL).is_err());
    }

    /// #642: a failed index write fails the lane wherever it appears.
    #[test]
    fn a_failed_ledger_write_is_forbidden() {
        let line = "[IPC ] console pid=7: [ADT ] FAIL ledger write status=0xffffffffffffffe3";
        assert!(FORBIDDEN.iter().any(|forbidden| line.contains(forbidden)));
    }

    /// #642: the listing before the clear shows the kept name; after it, the entry by its id
    /// with the same modes, and every other row as it was.
    #[test]
    fn the_cleared_entry_is_shown_by_its_id_and_nothing_else_changes() {
        let before = vec![
            file(OUTSIDE, "read"),
            file("Documents/Untitled", "write,create"),
            file("Documents/Untitled (gone)", "create,delete"),
            file("Documents/.documents-saving (gone)", "create,write"),
        ];
        assert_eq!(check_kept_name(&before), Ok(()));
        assert!(check_kept_name(&[before[0].clone(), before[1].clone()]).is_err());
        let after = vec![
            before[0].clone(),
            before[1].clone(),
            file("0x800000000000000b (gone)", "create,delete"),
            before[3].clone(),
        ];
        assert_eq!(check_name_cleared(&before, &after, 1), Ok(()));
        for rows in [
            // The name is still there, or the entry went with it.
            before.clone(),
            vec![after[0].clone(), after[1].clone(), after[3].clone()],
            // The entry by its id with other modes; the live file or another gone name
            // changed or gone.
            vec![
                after[0].clone(),
                after[1].clone(),
                file("0x800000000000000b (gone)", "create"),
                after[3].clone(),
            ],
            vec![after[0].clone(), after[2].clone(), after[3].clone()],
            vec![
                after[0].clone(),
                file("Documents/Untitled", "write"),
                after[2].clone(),
                after[3].clone(),
            ],
            vec![after[0].clone(), after[1].clone(), after[2].clone()],
            vec![
                after[0].clone(),
                after[1].clone(),
                after[2].clone(),
                file("0x800000000000000d (gone)", "create,write"),
            ],
        ] {
            assert!(check_name_cleared(&before, &rows, 1).is_err(), "{rows:?}");
        }
        // The shell's count must match the entries cleared.
        assert!(check_name_cleared(&before, &after, 2).is_err());
    }

    #[test]
    fn the_typed_line_has_keys_and_the_probes_tell_the_texts_apart() {
        // Every character of the line has a key (`text_keys` panics on one it has not).
        assert_eq!(text_keys(TYPED_LINE).len(), TYPED_LINE.len() + 1);
        let probes = probes();
        assert!(probes.len() >= PROBES / 2, "{} probes", probes.len());
        assert!(probes.len() <= PROBES);
        let editor = editor_rect();
        assert!(probes.iter().all(|probe| editor.contains(probe.at)));
        // The probes hold the picked file's render, not the typed line's.
        let typed = host_render(&host_typed().0);
        let width = render::whole().width as i32;
        assert!(probes
            .iter()
            .all(|probe| typed[(probe.at.y * width + probe.at.x) as usize] != probe.rgb));
    }
}
