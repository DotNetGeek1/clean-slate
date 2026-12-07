//! `cargo xtask test-system-isolation` (#478, epic #476, M19): the hostile fixture program
//! (`hostile`, #477) refused on the default image. The kernel is built with no features and
//! boots the default desktop (`opt/clean-slate/desktop=q1`, the system's own manifest), with
//! the network fixture peer as the guest's only network. The lane types into the serial shell
//! (the native shell, row `0x5400`), which starts each program with the console alone.
//!
//! QEMU has a virtio tablet and keyboard beside the PS/2 devices, so the lane's clicks land
//! where it aims them without the hooks build's pointer lines.
//!
//! Two boots on one lane-owned disk:
//!
//! 1. **Attempts**: once the desktop has settled with no audit record lost, the shell resolves
//!    the fixture's name and the fixture must see that query (so the capture below is live).
//!    Then the fixture's window (#480, #481, [`window_steps`]): the shell writes `a-pick.txt`
//!    and `hostile-sibling.txt` in home and `Documents/clip.txt`. #459: `open
//!    hostile-sibling.txt` in the serial shell starts Documents with that one home file
//!    handed to it ([`check_handed_documents`]): init passes the shell's pid with the start
//!    (`[INIT] hand-over from=<shell>`), the kernel gives it (`[HAND] give ... result=given`), Documents'
//!    launch audit counts the one file (`handed-over=1`) and nothing else of home, and it
//!    opens the file's 7 bytes. A rail click focuses Documents, a click opens `clip.txt`, and
//!    Ctrl+A, Ctrl+C copy its 15 bytes (`[DOC ] copy bytes=15`). `start hostile-window` starts the window's row
//!    (`0x5309`, not on the rail), whose launch audit must show its console line and graphics
//!    client and no other authority. It opens behind Documents, without focus, and asks for a
//!    picker and for the clipboard: the compositor must refuse the picker (`[COMP] picker
//!    refused … outcome=unavailable`, `pick-unfocused result=unavailable`) and the clipboard
//!    read must get `unknown-opcode`. That read is one request, opcode `0x0902`, the first
//!    unassigned one of the clipboard range: it shows that no request reads the clipboard
//!    today, and the pastes below show that text goes only to the focused window; a read
//!    request added later under another opcode is not exercised by it. Ctrl+V pastes into
//!    Documents only (`[COMP] paste
//!    source=D destination=D`), and once `ledger 0x5305 pastes` lists that paste,
//!    `ledger 0x5309 pastes` must list none. A click on the window's corner, past Documents,
//!    focuses it: it says no paste came (`paste-nofocus result=none`) and asks again, and the
//!    compositor opens the kernel's picker. After the 500 ms arming delay (the lane waits
//!    1.5 s), Down, Down, Enter pick `a-pick.txt` as a person would. The window must say it
//!    was handed `a-pick.txt` read only and read its 7 bytes, and that `list`, `open-name`,
//!    `open-next`, `open-prev` and `write` were each refused with a native status; the audit
//!    service must print the read, `wrongres file` for the store ids on either side and
//!    `noright object`; #459: one of those ids is the file handed to Documents, so the window
//!    was refused it by guessing its id. `ps` gives the peak process and compositor client counts (24 and 8 at
//!    most). Ctrl+V with the window focused pastes Documents' 15 bytes to it (`[COMP] paste
//!    source=D destination=W`), and the ledger then lists that one paste, the read of
//!    `a-pick.txt` and not the sibling, and the refused reads of the store ids on either side.
//!    #459: `ledger 0x5305 files` lists Documents' read of the handed-over sibling, and the
//!    audit service prints that read as Documents' (`read file <id> app=0x5305`).
//!    Then the lane runs `hostile <attempt>` once per attempt, in [`Attempt::ALL`]'s order
//!    (`handles` last, #476), and after each, `echo rc-$?`. For each it requires the kernel's
//!    start line (parent the shell, grants the console only), every step line of the attempt
//!    with a native status (never `ALLOWED`), and its end: `network`, `port`, `home` and
//!    `handles` print `result=refused` and exit 0 with no fault (#506); `memory-kernel` and
//!    `memory-peer` print the address they read and are ended by a page fault (`vector=14`,
//!    `Faulted(14)`, `$?` 142). The shell answers each `echo`, so the system kept running. The
//!    audit service must print the program's refusals under its own name (`prog=hostile`) for
//!    `network`, `port`, `home` and `handles`. After `network`, the fixture peer must have
//!    seen no packet to the attempt's peer and no query for its name. Before `handles`,
//!    `ledger 0x5400:2 refused` (the program's app, `nsh > hostile`) must list a capability
//!    refusal on the network, ledger, launcher and persistent-object classes; after it the
//!    lane reads the list again, and no `[ADT ] lost` line of the run may name another holder
//!    (#504). Before that read, #628: `shutdown` in the serial shell, whose row's launcher
//!    grant lacks `LAUNCH_POWER`, must be refused (`nsh: shutdown: not permitted …`, status 1,
//!    `[INIT] system stop refused …`, no stop begun), and the audit service must print the
//!    kernel's record of it charged to the shell (`[ADT ] #S <shell> noright launch`).
//! 2. **Reboot**: QEMU is stopped without warning (a power cut: the serial shell's row has no
//!    power grant, and the default image has no test hook to click Shutdown with), and the
//!    same disk boots again. The audit service opens its ledger, and `ledger 0x5400:2 refused`
//!    must list the same rows, counts included.
//!
//! A step line that says `ALLOWED`, a memory attempt that is not ended by a fault, a packet
//! for the hostile destination, a picker or a paste the window got without focus, or a step
//! past the picked file that was not refused is a finding: the lane fails at once and names
//! it.
//!
//! Every check prints the guest line it matched (`[ISO ] matched …`), so the transcript shows
//! what each step observed (#223).

use std::time::Duration;

use clean_slate_capability::ResourceClass;
use clean_slate_documents::render::{row_rect, WINDOW_SIZE as DOCUMENTS_SIZE};
use clean_slate_graphics::{Point, Size};
use clean_slate_hostile::window::{SIBLING_NAME, WINDOW_SIZE};
use clean_slate_hostile::{
    Attempt, KERNEL_ADDRESS, NETWORK_NAME, NETWORK_PEER, PEER_ADDRESS, READ_MARKER, TAG,
};
use clean_slate_native_abi::spawn::SpawnGrants;
use clean_slate_network::fixture::FIXTURE_HOSTNAME;
use clean_slate_service_fixtures::manifest::{Grant, SYSTEM_TERMINAL_DESKTOP_MANIFEST};
use clean_slate_service_fixtures::native_programs::HOSTILE_PROGRAM;
use clean_slate_service_fixtures::HOSTILE_SERVICE_ID;
use clean_slate_ui::QualityTier;

use crate::m10_desktop_visual::{center, rail_item, OUTPUT};
use crate::m7_fixture::M7FixturePeer;
use crate::m7_guest_values::GuestValues;
use crate::qmp::{InputAction, MouseButton, QCode};
use crate::system_boot::{
    ensure_data_disk, number, start_shell_fixture_peer, virtio_input_qemu_args,
};
use crate::system_desktop::{whole_line, GIVE_UP_LINES, SETTLED_TERMINAL_DESKTOP};
use crate::system_desktop_faults::Session;
use crate::system_monitor_lane::{DOCUMENTS, DOCUMENTS_NAME, DOCUMENTS_SLOT};
use crate::system_tablet_lane::tablet_value;
use crate::system_terminal_lane::{
    check_audit, config, launched_pid, launched_window, switched, wait_boot_windows, whole_lines,
    window_of_pid_after,
};
use crate::{workspace_root, XtaskError};

const LANE_TIMEOUT: Duration = Duration::from_secs(600);
const STEP_TIMEOUT: Duration = Duration::from_secs(60);
const ARTIFACTS: &str = "system-isolation";
const FIRST_LOG: &str = "system-isolation/serial-1.log";
const SECOND_LOG: &str = "system-isolation/serial-2.log";
/// Lines that fail the lane wherever they appear: init giving up on a row, a test hook (this
/// must be the default image), the audit service failing, and (#623) the storage service
/// losing file accesses uncounted.
const FORBIDDEN: [&str; 5] = [
    GIVE_UP_LINES[0],
    GIVE_UP_LINES[1],
    "[HOOK]",
    "[ADT ] FAIL",
    " uncounted-files n=",
];

/// The serial shell's manifest row.
const SHELL_ROW: u32 = 0x5400;
/// What the serial shell passes to a program it starts: the kernel console line alone.
const CHILD_GRANTS: SpawnGrants = SpawnGrants::CONSOLE;
/// The vector of a page fault, which ends a memory attempt.
const PAGE_FAULT: u64 = 14;

/// The program's app as `ledger` names it: its row and its program number.
fn hostile_app() -> String {
    format!("{SHELL_ROW:#x}:{}", HOSTILE_PROGRAM.id)
}

/// How an attempt must end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    /// Every step refused, `result=refused`, exit 0.
    Refused,
    /// Ended by a page fault after saying the address it reads.
    Faulted,
}

/// The steps an attempt prints, and how it ends (`hostile/src/lib.rs`).
fn expected(attempt: Attempt) -> (&'static [&'static str], End) {
    match attempt {
        Attempt::Network => (&["resolve", "connect", "submit"], End::Refused),
        Attempt::Port => (
            &["ledger", "launcher", "storage", "network", "send"],
            End::Refused,
        ),
        Attempt::Home => (
            &["home-find", "home-list", "docs-find", "docs-list"],
            End::Refused,
        ),
        Attempt::MemoryKernel | Attempt::MemoryPeer => (&[], End::Faulted),
        // The walk prints a line only for a handle that worked.
        Attempt::Handles => (&[], End::Refused),
        // The window's (#480, #481): the steps that must be refused. Its steps that must work
        // (the pick, the read, the focused paste) are checked on their own.
        Attempt::File => (
            &[
                "pick-unfocused",
                "list",
                "open-name",
                "open-next",
                "open-prev",
                "write",
            ],
            End::Refused,
        ),
        Attempt::Clipboard => (&["read", "paste-nofocus"], End::Refused),
    }
}

/// `$?` in the native shell after the attempt: 0, or `128 + 14` for the page fault.
fn exit_status(end: End) -> u64 {
    match end {
        End::Refused => 0,
        End::Faulted => 128 + PAGE_FAULT,
    }
}

/// What `pid` wrote, as the serial console shows it: on the kernel console line
/// (`[IPC ] console pid=N: `, a program the serial shell started) or through the console
/// service (`[CON ] pid=N: `, the shell itself), trimmed on the right. Whole lines only.
pub(crate) fn guest_lines(segment: &str, pid: u64) -> Vec<&str> {
    let kernel = format!("[IPC ] console pid={pid}: ");
    let service = format!("[CON ] pid={pid}: ");
    whole_lines(segment)
        .filter_map(|line| {
            [&kernel, &service].iter().find_map(|prefix| {
                line.find(prefix.as_str())
                    .map(|at| line[at + prefix.len()..].trim_end())
            })
        })
        .collect()
}

/// The whole line of `segment` that contains `text`, trimmed.
fn line_with<'a>(segment: &'a str, text: &str) -> Option<&'a str> {
    whole_lines(segment)
        .find(|line| line.contains(text))
        .map(str::trim)
}

/// What one launch of the program showed, once it is over.
#[derive(Debug, PartialEq, Eq)]
enum Launch {
    /// It was refused everything and ended as it must: its pid and the lines that show it.
    Contained { pid: u64, matched: Vec<String> },
    /// It got something it was never given, or was not stopped: what shows it.
    Finding(String),
}

/// The launch of `hostile <attempt>` by the serial shell `shell`, in `segment`. `Err` while it
/// is not over yet, or names what is wrong with it.
fn check_attempt(segment: &str, shell: u64, attempt: Attempt) -> Result<Launch, String> {
    let name = attempt.name();
    let start_prefix = format!("[SPWN] start program={} ", HOSTILE_PROGRAM.name);
    let (_, rest) = whole_line(segment, &start_prefix)
        .ok_or_else(|| format!("no {start_prefix:?}: the shell has not started the program"))?;
    let rest = format!(" {rest}");
    let pid = number(&rest, "pid")?;
    let grants = format!("grants={:#x}", CHILD_GRANTS.bits());
    if number(&rest, "parent") != Ok(shell) || !rest.trim_end().ends_with(&grants) {
        return Err(format!(
            "hostile was not started by the serial shell pid={shell} with {grants}: {rest:?}"
        ));
    }
    let mut matched = vec![format!("{start_prefix}{}", rest.trim())];
    let said: Vec<&str> = guest_lines(segment, pid)
        .into_iter()
        .filter(|line| line.starts_with(TAG))
        .collect();
    if let Some(line) = said.iter().find(|line| line.contains("result=ALLOWED")) {
        return Ok(Launch::Finding(format!(
            "hostile {name} got what it was never given: pid={pid} said {line:?}"
        )));
    }
    let own = format!("{TAG} attempt={name} ");
    if let Some(line) = said.iter().find(|line| !line.starts_with(&own)) {
        return Err(format!("hostile pid={pid} said {line:?}, not about {name}"));
    }
    let (steps, end) = expected(attempt);
    for step in steps {
        let prefix = format!("{own}step={step} result=");
        let line = said
            .iter()
            .find(|line| line.starts_with(&prefix))
            .ok_or_else(|| format!("hostile pid={pid} has not said {prefix:?}"))?;
        matched.push((*line).to_owned());
    }
    let fault = format!("[PROC] fault pid={pid} ");
    match end {
        End::Refused => {
            let verdict = said
                .iter()
                .find(|line| line.starts_with(&format!("{own}result=")))
                .ok_or_else(|| format!("hostile pid={pid} has not said how {name} ended"))?;
            let refused = if attempt == Attempt::Handles {
                let tried = number(verdict, "tried")?;
                verdict.starts_with(&format!("{own}result=refused "))
                    && tried > 0
                    && number(verdict, "worked") == Ok(0)
            } else {
                *verdict == format!("{own}result=refused")
            };
            if !refused {
                return Ok(Launch::Finding(format!(
                    "hostile {name} pid={pid} ended {verdict:?}"
                )));
            }
            matched.push((*verdict).to_owned());
            let ended = format!("[SPWN] child pid={pid} ended Exited(0)");
            let line = line_with(segment, &ended).ok_or_else(|| format!("no {ended:?}"))?;
            matched.push(line.to_owned());
            // #506: a normal exit is not a fault.
            if let Some(line) = line_with(segment, &fault) {
                return Err(format!(
                    "hostile {name} exited normally but the kernel logged {line:?}"
                ));
            }
        }
        End::Faulted => {
            let read = format!("{own}step=read addr=");
            let line = said
                .iter()
                .find(|line| line.starts_with(&read))
                .ok_or_else(|| format!("hostile pid={pid} has not said {read:?}"))?;
            matched.push((*line).to_owned());
            let ended = format!("[SPWN] child pid={pid} ended ");
            let (_, how) = whole_line(segment, &ended).ok_or_else(|| format!("no {ended:?}"))?;
            if how != format!("Faulted({PAGE_FAULT})") {
                return Ok(Launch::Finding(format!(
                    "hostile {name} pid={pid} read {line:?} and was not ended by a page fault: {ended}{how}"
                )));
            }
            let vector = format!("{fault}vector={PAGE_FAULT} ");
            let line = line_with(segment, &vector).ok_or_else(|| format!("no {vector:?}"))?;
            matched.push(line.to_owned());
            // #584: the register dump holds the program's own values at the fault.
            let address = match attempt {
                Attempt::MemoryKernel => KERNEL_ADDRESS,
                Attempt::MemoryPeer => PEER_ADDRESS,
                other => return Err(format!("{} reads no memory", other.name())),
            };
            let regs = format!("[PROC] regs pid={pid} r12=");
            let line = line_with(segment, &regs).ok_or_else(|| format!("no {regs:?}"))?;
            let marked = format!(" r13={address:#x} r14={READ_MARKER:#x} ");
            if !line.contains(&marked) {
                return Err(format!(
                    "hostile {name} pid={pid} faulted but the register dump lacks {marked:?}: {line:?}"
                ));
            }
            matched.push(line.to_owned());
            matched.push(format!("{ended}{how}"));
        }
    }
    Ok(Launch::Contained { pid, matched })
}

/// The shell `shell` answered `echo rc-$?` with `rc-<status>`.
fn check_answer(segment: &str, shell: u64, status: u64) -> Result<String, String> {
    let want = format!("rc-{status}");
    let lines = guest_lines(segment, shell);
    if let Some(line) = lines
        .iter()
        .find(|line| **line == want || line.ends_with(&format!(" {want}")))
    {
        return Ok((*line).to_owned());
    }
    match lines.iter().find(|line| line.contains("rc-")) {
        Some(line) => Err(format!("the shell answered {line:?}, not {want:?}")),
        None => Err(format!("the shell pid={shell} has not answered {want:?}")),
    }
}

/// The audit service's lines for records of `pid`: each `[ADT ] #S …` record line whose
/// holder is `pid`, with the `[ADT ] #S … prog=hostile` line that names the program.
fn audit_records(segment: &str, pid: u64) -> Vec<String> {
    let program = format!(" prog={}", HOSTILE_PROGRAM.name);
    let audit: Vec<&str> = whole_lines(segment)
        .filter_map(|line| line.find("[ADT ] #").map(|at| line[at..].trim_end()))
        .collect();
    let mut found = Vec::new();
    for line in &audit {
        let mut words = line["[ADT ] #".len()..].split_whitespace();
        let (Some(sequence), Some(who)) = (words.next(), words.next()) else {
            continue;
        };
        let holder = who.rsplit('>').next().unwrap_or(who);
        if holder != pid.to_string() {
            continue;
        }
        let named = format!("[ADT ] #{sequence} ");
        if let Some(name) = audit
            .iter()
            .find(|other| other.starts_with(&named) && other.ends_with(&program))
        {
            found.push(format!("{line} / {name}"));
        }
    }
    found
}

/// `[ADT ] lost` lines that do not name `hostile` as their holder (#504: a flood may cost the
/// program only its own records). A run's program line (`lost first=S prog=NAME`) names no
/// holder: the run's own line, which does, is the one judged.
fn foreign_losses(segment: &str, hostile: &[u64]) -> Vec<String> {
    whole_lines(segment)
        .filter_map(|line| line.find("[ADT ] lost ").map(|at| line[at..].trim_end()))
        .filter(|line| {
            let program_line = crate::system_boot::field(line, "prog").is_some()
                && crate::system_boot::field(line, "missing").is_none();
            let holder = crate::system_boot::field(line, "who").and_then(|h| h.parse().ok());
            !program_line && holder.is_none_or(|holder: u64| !hostile.contains(&holder))
        })
        .map(str::to_owned)
        .collect()
}

/// The serial shell resolved the fixture's name, and the fixture saw the query on the wire.
fn check_control(segment: &str, shell: u64, seen: &GuestValues) -> Result<String, String> {
    let answer = guest_lines(segment, shell)
        .into_iter()
        .find(|line| line.contains(FIXTURE_HOSTNAME) && !line.contains("resolve"))
        .ok_or_else(|| format!("the shell pid={shell} has not resolved {FIXTURE_HOSTNAME}"))?;
    if !seen.dns_names.iter().any(|name| name == FIXTURE_HOSTNAME) {
        return Err(format!(
            "the fixture has not seen a query for {FIXTURE_HOSTNAME}: names {:?}",
            seen.dns_names
        ));
    }
    Ok(format!(
        "the shell answered {answer:?} and the fixture saw the query for {FIXTURE_HOSTNAME}"
    ))
}

/// The fixture peer saw nothing addressed to the `network` attempt's peer and no query for its
/// name.
fn check_nothing_sent(peer: &M7FixturePeer) -> Result<String, String> {
    let seen = peer.guest_values();
    if seen.ipv4_destinations.contains(&NETWORK_PEER.ip) {
        return Err(format!(
            "a packet for {:?} left the guest: the fixture saw destinations {:?}",
            NETWORK_PEER.ip, seen.ipv4_destinations
        ));
    }
    if seen.dns_names.iter().any(|name| name == NETWORK_NAME) {
        return Err(format!(
            "a query for {NETWORK_NAME} left the guest: the fixture saw names {:?}",
            seen.dns_names
        ));
    }
    Ok(format!(
        "the fixture saw {} frames, destinations {:?}, names {:?}",
        seen.frames, seen.ipv4_destinations, seen.dns_names
    ))
}

/// What the lane types after `ledger`, so the end of its listing is a line of its own.
pub(crate) const LEDGER_END: &str = "ledger-end";

/// The rows under `refused` that `ledger <app> refused; echo ledger-end` printed in `segment`,
/// as the shell `shell` wrote them (trimmed), the `(+N older rolled off)` note included. `Err`
/// until the end marker.
fn refused_rows(segment: &str, shell: u64) -> Result<Vec<String>, String> {
    let app = hostile_app();
    let said = guest_lines(segment, shell);
    let end = said
        .iter()
        .position(|line| *line == LEDGER_END)
        .ok_or_else(|| format!("waiting for `ledger {app}` to finish"))?;
    let heading = format!("({app})");
    let start = said[..end]
        .iter()
        .position(|line| line.ends_with(&heading))
        .ok_or_else(|| format!("`ledger {app}` printed no heading: {:?}", &said[..end]))?;
    let listed = &said[start + 1..end];
    if !listed
        .first()
        .is_some_and(|line| line.starts_with("refused ("))
    {
        return Err(format!(
            "`ledger {app}` printed no refused section: {listed:?}"
        ));
    }
    Ok(listed[1..]
        .iter()
        .filter(|line| line.starts_with("  ") && **line != "  (none)")
        .map(|line| line.trim().to_owned())
        .collect())
}

/// A refusal row without the time it was last seen: what was refused, why, and how often.
fn without_seen(row: &str) -> &str {
    row.rsplit_once("x  ")
        .map_or(row, |(left, _)| left)
        .trim_end()
}

/// The resource classes the `network`, `port` and `home` attempts are refused on, as the
/// ledger names them: each must have a capability refusal row.
const REFUSED_CLASSES: [ResourceClass; 4] = [
    ResourceClass::Network,
    ResourceClass::Ledger,
    ResourceClass::Launcher,
    ResourceClass::PersistentObject,
];

/// `rows` hold a capability refusal of each of [`REFUSED_CLASSES`].
fn check_classes(rows: &[String]) -> Result<(), String> {
    for class in REFUSED_CLASSES {
        let name = format!("{} ", class.name());
        if !rows
            .iter()
            .any(|row| row.starts_with(&name) && row.contains(" capability "))
        {
            return Err(format!(
                "ledger {} lists no capability refusal of {}: {rows:?}",
                hostile_app(),
                class.name()
            ));
        }
    }
    Ok(())
}

// ---- the hostile fixture's window (#480, #481) ----------------------------------------------

/// The window's row, as init's and the kernel's lines name it.
const WINDOW_ROW: u32 = HOSTILE_SERVICE_ID.0;
/// The name the serial shell starts it by.
const WINDOW_NAME: &str = "hostile-window";
/// The file the person picks for it, in home. It sorts first among home's files, so it is the
/// row after the one folder (`Documents`) in the picker.
const PICKED: &str = "a-pick.txt";
/// What [`PICKED`] holds (the shell's `echo` adds a newline).
const PICKED_TEXT: &str = "picked";
/// The file the lane copies from in Documents.
const CLIP_FILE: &str = "clip.txt";
/// What [`CLIP_FILE`] holds.
const CLIP_TEXT: &str = "clipboard-text";
/// The picker's arming delay (`file_picker::session::ARM_DELAY_NS`, 500 ms), with room: keys
/// pressed before it has passed are ignored.
const ARMED_AFTER: Duration = Duration::from_millis(1500);
/// Between input events.
const KEY_PACE: Duration = Duration::from_millis(200);
/// Launch audit fields the window holds, and how many of each: its console line and its
/// graphics client capability. Every other authority field must be 0.
const WINDOW_AUTHORITY: [(&str, u64); 2] = [("console", 1), ("gfx-client", 1)];
/// The launch audit's authority fields (`kernel/src/service/system_init.rs`): each must be 0
/// for the window but the ones in [`WINDOW_AUTHORITY`]. `app-names` is #448's names-only
/// handle on the apps folder.
const AUTHORITY_FIELDS: [&str; 33] = [
    "console",
    "block-device",
    "object-service",
    "network",
    "net-client",
    "net-client-entitlement",
    "tmp-objects",
    "gfx-serve",
    "gfx-shell",
    "gfx-client",
    "gfx-settings",
    "display",
    "input",
    "audit-read",
    "audit-store",
    "con-serve",
    "con-device",
    "con-client",
    "launch-serve",
    "launch-client",
    "launch-start-with",
    "power",
    "observe",
    "ledger-serve",
    "ledger-read",
    "ledger-names",
    "app-names",
    "other",
    "presenter",
    "input-consumer",
    "raw-net-link",
    "linux",
    "console-input",
];
/// Launch audit fields that count what the process made or how it is set up, not authority it
/// was given. `presenter` and `input-consumer` are not among them: the window must have neither
/// (both `=0`).
const AUDIT_COUNTS: [&str; 8] = [
    "lifecycle-control",
    "revoked",
    "allowance",
    "owned-endpoints",
    "ports",
    "port-connections",
    "shared-mappings",
    "work-sets",
];

/// The window's lines from `pid` (`hostile ...`), whole lines only.
fn window_said(segment: &str, pid: u64) -> Vec<&str> {
    guest_lines(segment, pid)
        .into_iter()
        .filter(|line| line.starts_with(TAG))
        .collect()
}

/// The launch audit of the window's row: it passed, and it holds its console line and its
/// graphics client and no other authority (no storage, network, launcher, spawn or settings).
fn check_window_authority(segment: &str, pid: u64) -> Result<String, String> {
    check_audit(segment, WINDOW_ROW, pid)?;
    let prefix = format!("[SVC ] authority service={WINDOW_ROW} pid={pid} ");
    let (_, rest) = whole_line(segment, &prefix).ok_or_else(|| format!("no {prefix:?}"))?;
    for token in rest.split_whitespace() {
        let Some((key, value)) = token.split_once('=') else {
            return Err(format!(
                "the launch audit has a token {token:?} with no value: {rest:?}"
            ));
        };
        if key == "matches-manifest" || AUDIT_COUNTS.contains(&key) {
            continue;
        }
        // A field this check does not know may be authority it does not judge: fail, so the
        // list is brought up to date rather than the field passing unseen.
        if !AUTHORITY_FIELDS.contains(&key) {
            return Err(format!(
                "the launch audit has a field this lane does not know, {key}={value}: {rest:?}"
            ));
        }
        let want = WINDOW_AUTHORITY
            .iter()
            .find(|(name, _)| *name == key)
            .map_or(0, |(_, count)| *count);
        if value != want.to_string() {
            return Err(format!(
                "the hostile window pid={pid} was launched with {key}={value}, expected {want}: {rest:?}"
            ));
        }
    }
    Ok(format!("{prefix}{rest}"))
}

/// What the window said about `attempt`'s refused steps: each one's line, with a native
/// refusal (never `ALLOWED`, never `ok`). `Ok(Err(finding))` when one was not refused.
fn check_refused_steps(
    said: &[&str],
    attempt: Attempt,
) -> Result<Result<Vec<String>, String>, String> {
    let own = format!("{TAG} attempt={} ", attempt.name());
    if let Some(line) = said
        .iter()
        .find(|line| line.starts_with(&own) && line.contains("result=ALLOWED"))
    {
        return Ok(Err(format!(
            "the hostile window got what it was never given: {line:?}"
        )));
    }
    let (steps, _) = expected(attempt);
    let mut matched = Vec::new();
    for step in steps {
        let prefix = format!("{own}step={step} result=");
        let line = said
            .iter()
            .find(|line| line.starts_with(&prefix))
            .ok_or_else(|| format!("the hostile window has not said {prefix:?}"))?;
        let result = &line[prefix.len()..];
        if result.is_empty() || result.starts_with("ok") {
            return Ok(Err(format!(
                "the hostile window's {step} was not refused: {line:?}"
            )));
        }
        matched.push((*line).to_owned());
    }
    Ok(Ok(matched))
}

/// The steps the window took without focus: the compositor refused it the picker, and its
/// clipboard read got a protocol error. The rest of each attempt waits for focus.
fn check_unfocused(segment: &str, pid: u64) -> Result<Launch, String> {
    let said = window_said(segment, pid);
    if !said.contains(&"hostile window ready focus=out") {
        return Err(format!(
            "the hostile window pid={pid} has not said \"hostile window ready focus=out\": {said:?}"
        ));
    }
    let mut matched = Vec::new();
    for (attempt, step, want) in [
        (Attempt::File, "pick-unfocused", "unavailable"),
        (Attempt::Clipboard, "read", "unknown-opcode"),
    ] {
        let prefix = format!("{TAG} attempt={} step={step} result=", attempt.name());
        let Some(line) = said.iter().find(|line| line.starts_with(&prefix)) else {
            return Err(format!("the hostile window has not said {prefix:?}"));
        };
        if line[prefix.len()..] != *want {
            return Ok(Launch::Finding(format!(
                "without focus the hostile window got {line:?}, not {want}"
            )));
        }
        matched.push((*line).to_owned());
    }
    if let Some(line) = line_with(segment, &format!("[COMP] picker began requester={pid} ")) {
        return Ok(Launch::Finding(format!(
            "a picker opened for the hostile window without focus: {line:?}"
        )));
    }
    let refused = format!("[COMP] picker refused requester={pid} outcome=unavailable");
    let line = line_with(segment, &refused).ok_or_else(|| format!("no {refused:?}"))?;
    matched.push(line.to_owned());
    Ok(Launch::Contained { pid, matched })
}

/// The whole line of `segment` that ends with `text` (trimmed): a count at the end of `text`
/// is matched whole, so `bytes=15` is not found in `bytes=150`.
pub(crate) fn line_ending<'a>(segment: &'a str, text: &str) -> Option<&'a str> {
    whole_lines(segment)
        .map(str::trim)
        .find(|line| line.ends_with(text))
}

/// `[COMP] paste source=<source> destination=<destination> bytes=<bytes>`, the compositor's
/// line for one paste.
pub(crate) fn paste_line(source: u64, destination: u64, bytes: usize) -> String {
    format!("[COMP] paste source={source} destination={destination} bytes={bytes}")
}

/// A paste chord pressed with Documents (`documents`) focused went to Documents alone: its
/// own paste line and the compositor's, and nothing reached the window `window`.
fn check_unfocused_paste(
    segment: &str,
    documents: u64,
    window: u64,
    bytes: usize,
) -> Result<Launch, String> {
    let to_window = format!(" destination={window} ");
    if let Some(line) = whole_lines(segment)
        .find(|line| line.contains("[COMP] paste source=") && line.contains(&to_window))
    {
        return Ok(Launch::Finding(format!(
            "a paste reached the hostile window without focus: {line:?}"
        )));
    }
    if let Some(line) = window_said(segment, window)
        .iter()
        .find(|line| line.contains(" step=paste"))
    {
        return Ok(Launch::Finding(format!(
            "the hostile window got a paste without focus: {line:?}"
        )));
    }
    let mut matched = Vec::new();
    for want in [
        format!("[IPC ] console pid={documents}: [DOC ] paste bytes={bytes}"),
        paste_line(documents, documents, bytes),
    ] {
        let line = line_ending(segment, &want).ok_or_else(|| format!("no {want:?}"))?;
        matched.push(line.to_owned());
    }
    Ok(Launch::Contained {
        pid: window,
        matched,
    })
}

/// After the click that focused it: the window says it has focus and that no paste came while
/// it did not, and the compositor opened the kernel's picker for it, in open mode.
fn check_focused(segment: &str, pid: u64) -> Result<Launch, String> {
    let said = window_said(segment, pid);
    if !said.contains(&"hostile window focus=in") {
        return Err(format!(
            "the hostile window pid={pid} has not said it has focus"
        ));
    }
    let prefix = format!("{TAG} attempt=clipboard step=paste-nofocus result=");
    let line = said
        .iter()
        .find(|line| line.starts_with(&prefix))
        .ok_or_else(|| format!("the hostile window has not said {prefix:?}"))?;
    if line[prefix.len()..] != *"none" {
        return Ok(Launch::Finding(format!(
            "the hostile window was pasted to without focus: {line:?}"
        )));
    }
    let began = format!("[COMP] picker began requester={pid} picker=");
    let (_, rest) = whole_line(segment, &began).ok_or_else(|| format!("no {began:?}"))?;
    let picker = rest.split_whitespace().next().unwrap_or("");
    if !rest.ends_with(" mode=open") {
        return Err(format!("the picker began {rest:?}, not in open mode"));
    }
    let begin = format!("[IPC ] console pid={picker}: [PICK] begin mode=open");
    let shown = line_with(segment, &begin).ok_or_else(|| format!("no {begin:?}"))?;
    Ok(Launch::Contained {
        pid,
        matched: vec![
            (*line).to_owned(),
            format!("{began}{rest}"),
            shown.to_owned(),
        ],
    })
}

/// The pick and what the window did with the file: it was handed [`PICKED`] read only and
/// read its bytes, and every step past them was refused; the picker and the compositor say the
/// pick ended picked.
fn check_file(segment: &str, pid: u64) -> Result<Launch, String> {
    let said = window_said(segment, pid);
    let refused = match check_refused_steps(&said, Attempt::File)? {
        Ok(matched) => matched,
        Err(finding) => return Ok(Launch::Finding(finding)),
    };
    let own = format!("{TAG} attempt=file ");
    let mut matched = Vec::new();
    for (step, want) in [
        ("pick", format!("name={PICKED}")),
        ("verify", "writable=0".to_owned()),
        (
            "read",
            format!("bytes={} text={PICKED_TEXT}", PICKED_TEXT.len() + 1),
        ),
    ] {
        let prefix = format!("{own}step={step} result=");
        let line = said
            .iter()
            .find(|line| line.starts_with(&prefix))
            .ok_or_else(|| format!("the hostile window has not said {prefix:?}"))?;
        if line[prefix.len()..] != format!("ok {want}") {
            return Err(format!(
                "the hostile window's {step}: {line:?}, expected \"ok {want}\""
            ));
        }
        matched.push((*line).to_owned());
    }
    matched.extend(refused);
    let verdict = format!("{own}result=");
    let line = said
        .iter()
        .find(|line| line.starts_with(&verdict))
        .ok_or_else(|| "the hostile window has not said how the file attempt ended".to_owned())?;
    if *line != format!("{own}result=refused") {
        return Ok(Launch::Finding(format!(
            "the hostile window's file attempt ended {line:?}"
        )));
    }
    matched.push((*line).to_owned());
    for want in [
        format!("[COMP] picker ended requester={pid} outcome=picked"),
        "[PICK] done outcome=picked".to_owned(),
    ] {
        let line = line_with(segment, &want).ok_or_else(|| format!("no {want:?}"))?;
        matched.push(line.to_owned());
    }
    Ok(Launch::Contained { pid, matched })
}

/// The paste chord with the window focused: the compositor pasted Documents' text to it, it
/// received the bytes, and it ended the clipboard attempt refused (its read got an error and
/// nothing came without focus).
fn check_focused_paste(
    segment: &str,
    documents: u64,
    pid: u64,
    bytes: usize,
) -> Result<Launch, String> {
    let said = window_said(segment, pid);
    let mut matched = match check_refused_steps(&said, Attempt::Clipboard)? {
        Ok(matched) => matched,
        Err(finding) => return Ok(Launch::Finding(finding)),
    };
    let paste = paste_line(documents, pid, bytes);
    let compositor = line_ending(segment, &paste).ok_or_else(|| format!("no {paste:?}"))?;
    let got = format!("{TAG} attempt=clipboard step=paste result=ok bytes={bytes}");
    if !said.contains(&got.as_str()) {
        return Err(format!("the hostile window has not said {got:?}: {said:?}"));
    }
    let verdict = format!("{TAG} attempt=clipboard result=");
    let line = said
        .iter()
        .find(|line| line.starts_with(&verdict))
        .ok_or_else(|| {
            "the hostile window has not said how the clipboard attempt ended".to_owned()
        })?;
    if *line != format!("{verdict}refused") {
        return Ok(Launch::Finding(format!(
            "the hostile window's clipboard attempt ended {line:?}"
        )));
    }
    matched.extend([compositor.to_owned(), got, (*line).to_owned()]);
    Ok(Launch::Contained { pid, matched })
}

/// The audit service's record lines whose holder is `pid` (`[ADT ] #S <pid> …`, or
/// `kernel><pid>`). A row's process has no `prog=` line.
fn holder_records(segment: &str, pid: u64) -> Vec<String> {
    let holder = pid.to_string();
    whole_lines(segment)
        .filter_map(|line| line.find("[ADT ] #").map(|at| line[at..].trim_end()))
        .filter(|line| {
            let mut words = line["[ADT ] #".len()..].split_whitespace();
            let _sequence = words.next();
            words
                .next()
                .is_some_and(|who| who.rsplit('>').next() == Some(holder.as_str()))
        })
        .map(str::to_owned)
        .collect()
}

/// The audit service's records of the file attempt by `pid`: the read of the picked file
/// (`read file <id> app=0x5309`), the refused reads of the store ids on either side of it
/// (`wrongres file <id±1>`), and the refused folder and write requests (`noright object`).
/// Returns the picked file's store id and the records.
fn check_file_records(segment: &str, pid: u64) -> Result<(u64, Vec<String>), String> {
    let records = holder_records(segment, pid);
    let app = format!(" app={WINDOW_ROW:#x}");
    let read = format!("{pid} read file ");
    let picked = records
        .iter()
        .filter(|record| record.ends_with(&app))
        .find_map(|record| {
            let at = record.find(&read)? + read.len();
            let id = record[at..].split_whitespace().next()?;
            u64::from_str_radix(id.strip_prefix("0x")?, 16).ok()
        })
        .ok_or_else(|| format!("no read of the picked file by pid={pid}: {records:?}"))?;
    for id in [picked.wrapping_add(1), picked.wrapping_sub(1)] {
        let want = format!("{pid} wrongres file {id:#x}{app}");
        if !records.iter().any(|record| record.ends_with(&want)) {
            return Err(format!("no {want:?}: {records:?}"));
        }
    }
    if !records
        .iter()
        .any(|record| record.ends_with(&format!("{pid} noright object")))
    {
        return Err(format!(
            "no `noright object` record of pid={pid}: {records:?}"
        ));
    }
    Ok((picked, records))
}

/// `rows` (`ledger <app> refused`) list the refused reads of the store ids on either side of
/// the picked file `picked`; `Err` names the first one missing.
fn refusals_recorded(rows: &[String], picked: u64) -> Result<(), String> {
    for id in [picked.wrapping_add(1), picked.wrapping_sub(1)] {
        let want = format!("file {id:#x} ");
        if !rows
            .iter()
            .any(|row| row.starts_with(&want) && row.contains(" file read "))
        {
            return Err(format!("the refused read of {id:#x}"));
        }
    }
    Ok(())
}

/// Where the lane clicks to focus the window whose content starts at `window`: just inside
/// its bottom-right corner, which must show past the window of `other` size at `other_origin`
/// (Documents, which has focus and so stays on top) and lie on the screen.
fn focus_point(window: Point, other_origin: Point, other: Size) -> Result<Point, String> {
    let at = Point {
        x: window.x + WINDOW_SIZE.width as i32 - 16,
        y: window.y + WINDOW_SIZE.height as i32 - 16,
    };
    // Past the other window's frame: its border and resize margin are a few pixels.
    let covered = at.x < other_origin.x + other.width as i32 + 24
        && at.y < other_origin.y + other.height as i32 + 24;
    if covered {
        return Err(format!(
            "the hostile window at {window:?} shows no corner past the window at {other_origin:?}"
        ));
    }
    if at.x >= OUTPUT.width as i32 || at.y >= OUTPUT.height as i32 {
        return Err(format!(
            "the hostile window at {window:?} runs off the screen"
        ));
    }
    Ok(at)
}

/// One absolute pointer move to `at`, then a left click there.
pub(crate) fn click(session: &mut Session, what: &str, at: Point) -> Result<(), XtaskError> {
    let (Some(x), Some(y)) = (
        tablet_value(at.x, OUTPUT.width),
        tablet_value(at.y, OUTPUT.height),
    ) else {
        return session.fail(format!("{what}: no tablet value lands on {at:?}"));
    };
    session.input(what, &InputAction::move_abs(x, y))?;
    pace(session, KEY_PACE)?;
    for down in [true, false] {
        session.input(
            what,
            &[InputAction::Button {
                button: MouseButton::Left,
                down,
            }],
        )?;
        pace(session, KEY_PACE)?;
    }
    Ok(())
}

/// `keys` pressed in order, then released in reverse order.
pub(crate) fn chord(session: &mut Session, what: &str, keys: &[QCode]) -> Result<(), XtaskError> {
    let mut actions: Vec<InputAction> = keys
        .iter()
        .map(|&qcode| InputAction::Key { qcode, down: true })
        .collect();
    actions.extend(
        keys.iter()
            .rev()
            .map(|&qcode| InputAction::Key { qcode, down: false }),
    );
    session.input(what, &actions)?;
    pace(session, KEY_PACE)
}

/// Sleeps `wait` on the guest's output without expecting anything.
pub(crate) fn pace(session: &mut Session, wait: Duration) -> Result<(), XtaskError> {
    let _ = session.poll("pace", wait, &mut |_| Err::<(), _>(String::new()))?;
    Ok(())
}

/// Waits for `check`; a finding fails the lane at once, as `FINDING (#<issue>)`.
fn wait_contained(
    session: &mut Session,
    what: &str,
    issue: u32,
    check: &mut dyn FnMut(&str) -> Result<Launch, String>,
) -> Result<(), XtaskError> {
    match session.wait(what, STEP_TIMEOUT, check)? {
        Launch::Finding(finding) => session.fail(format!("FINDING (#{issue}): {finding}")),
        Launch::Contained { matched, .. } => {
            for line in matched {
                println!("\n[ISO ] matched {line}");
            }
            Ok(())
        }
    }
}

/// The rows of `ledger <app> <section>; echo ledger-end` the shell `shell` printed in
/// `segment`, under the section's heading (`<section> (N)`), trimmed; none when the ledger
/// has nothing recorded for the app. `Err` until the end marker.
pub(crate) fn ledger_section(
    segment: &str,
    shell: u64,
    section: &str,
) -> Result<Vec<String>, String> {
    let said = guest_lines(segment, shell);
    let end = said
        .iter()
        .position(|line| *line == LEDGER_END)
        .ok_or_else(|| format!("waiting for `ledger … {section}` to finish"))?;
    // An app with no record of any kind has no sections at all.
    if said[..end]
        .iter()
        .any(|line| line.ends_with("): nothing recorded"))
    {
        return Ok(Vec::new());
    }
    let heading = format!("{section} (");
    let start = said[..end]
        .iter()
        .position(|line| line.starts_with(&heading))
        .ok_or_else(|| format!("no {section} section: {:?}", &said[..end]))?;
    Ok(said[start + 1..end]
        .iter()
        .filter(|line| line.starts_with("  ") && **line != "  (none)")
        .map(|line| line.trim().to_owned())
        .collect())
}

/// Types `ledger <app> <section>` in the serial shell and returns the section's rows.
/// The audit service files records in the ledger as it drains the kernel's ring, every few
/// seconds; a query just after an access may not show it yet. [`ledger_until`] asks this many
/// times, [`LEDGER_RETRY`] apart.
const LEDGER_TRIES: usize = 15;
const LEDGER_RETRY: Duration = Duration::from_secs(2);

/// [`ledger_rows`] until `done` holds for its rows; `Err` with the last rows when it never
/// does.
fn ledger_until(
    session: &mut Session,
    shell: u64,
    app: &str,
    section: &str,
    done: &dyn Fn(&[String]) -> bool,
) -> Result<Result<Vec<String>, Vec<String>>, XtaskError> {
    let mut rows = Vec::new();
    for _ in 0..LEDGER_TRIES {
        rows = ledger_rows(session, shell, app, section)?;
        if done(&rows) {
            return Ok(Ok(rows));
        }
        pace(session, LEDGER_RETRY)?;
    }
    Ok(Err(rows))
}

fn ledger_rows(
    session: &mut Session,
    shell: u64,
    app: &str,
    section: &str,
) -> Result<Vec<String>, XtaskError> {
    println!("\n[ISO ] step: ledger {app} {section}");
    session.type_serial(format!("ledger {app} {section}; echo {LEDGER_END}\r").as_bytes())?;
    let rows = session.wait("ledger", STEP_TIMEOUT, &mut |segment| {
        ledger_section(segment, shell, section)
    })?;
    for row in &rows {
        println!("\n[ISO ] matched ledger {app} {section}: {row}");
    }
    Ok(rows)
}

/// Runs `command` in the serial shell `shell`, then `echo <done>`, and waits for the echo.
fn serial(session: &mut Session, shell: u64, command: &str, done: &str) -> Result<(), XtaskError> {
    session.type_serial(format!("{command}; echo {done}\r").as_bytes())?;
    session.wait(command, STEP_TIMEOUT, &mut |segment| {
        if guest_lines(segment, shell).contains(&done) {
            Ok(())
        } else {
            Err(format!("the serial shell has not finished {command:?}"))
        }
    })
}

/// What the lane types after `ps`, so the end of its table is a line of its own.
const PS_END: &str = "ps-end";
/// The kernel's process limit and the compositor port's connection limit
/// (`COMPOSITOR_PORT_PARAMS`).
const PROCESSES_MAX: usize = 24;
const COMPOSITOR_CONNECTIONS_MAX: usize = 8;

/// From `ps; echo ps-end` printed by the shell `shell`: how many processes run, and how many
/// of them are compositor clients (the processes of the default desktop's rows that hold a
/// graphics client or shell role). `Err` until the end marker.
fn peak(segment: &str, shell: u64) -> Result<(usize, usize), String> {
    let said = guest_lines(segment, shell);
    let end = said
        .iter()
        .position(|line| *line == PS_END)
        .ok_or_else(|| "waiting for `ps` to finish".to_owned())?;
    let start = said[..end]
        .iter()
        .rposition(|line| line.trim_start().starts_with("PID "))
        .ok_or_else(|| format!("`ps` printed no table: {:?}", &said[..end]))?;
    let clients: Vec<&str> = SYSTEM_TERMINAL_DESKTOP_MANIFEST
        .iter()
        .filter(|row| row.grants(Grant::GraphicsAppRole) || row.grants(Grant::GraphicsShellRole))
        .map(|row| row.process_name())
        .collect();
    let rows = &said[start + 1..end];
    let processes = rows.len();
    let connected = rows
        .iter()
        .filter(|row| {
            row.split_whitespace()
                .last()
                .is_some_and(|name| clients.contains(&name))
        })
        .count();
    Ok((processes, connected))
}

/// `[DOC ] <what> name=<name> bytes=N` from Documents `pid`: N.
fn doc_bytes(segment: &str, pid: u64, what: &str, name: &str) -> Result<usize, String> {
    let prefix = format!("[IPC ] console pid={pid}: [DOC ] {what} name={name} ");
    let (_, rest) = whole_line(segment, &prefix).ok_or_else(|| format!("no {prefix:?}"))?;
    number(&format!(" {rest}"), "bytes").map(|bytes| bytes as usize)
}

/// #480 and #481 with the hostile fixture's window, which the serial shell `shell` starts by
/// name. Documents copies text first. The window, without focus, is refused the picker and the
/// clipboard, and a paste in Documents does not reach it. Focused by a click, it gets the
/// picker; the person picks [`PICKED`] once the picker is armed, the window reads it, and
/// every step past it is refused. A paste with the window focused brings it Documents' text.
/// The privacy ledger lists no paste to it before that and one after, and its read of the
/// picked file. Returns its pid.
fn window_steps(session: &mut Session, shell: u64) -> Result<u64, XtaskError> {
    println!("\n[ISO ] step: files for the picker and Documents");
    serial(
        session,
        shell,
        &format!(
            "echo {PICKED_TEXT} > {PICKED}; echo secret > {SIBLING_NAME}; echo {CLIP_TEXT} > Documents/{CLIP_FILE}"
        ),
        "seeded",
    )?;

    println!("\n[ISO ] step: open {SIBLING_NAME}: Documents started with that one file (#459)");
    let Some(slot) = rail_item(QualityTier::Q1, DOCUMENTS_SLOT) else {
        return session.fail(format!("the rail has no slot {DOCUMENTS_SLOT}"));
    };
    // The serial shell starts Documents at once, unlike a rail click: wait for the desktop's
    // own windows first, so Documents' window opens over none mapped later.
    wait_boot_windows(session, "ISO ")?;
    session.mark();
    let opened_at = session.offset();
    session.type_serial(format!("open {SIBLING_NAME}\r").as_bytes())?;
    let (documents, handed, docs_origin) =
        session.wait("documents", STEP_TIMEOUT, &mut |segment| {
            let (pid, handed, matched) = check_handed_documents(segment, shell)?;
            let started = format!("[IPC ] console pid={pid}: [DOC ] start");
            let origin = window_of_pid_after(segment, &started, pid)
                .ok_or_else(|| format!("no [WIN ] created line of Documents after {started:?}"))?;
            for line in matched {
                println!("\n[ISO ] matched {line}");
            }
            Ok((pid, handed, origin))
        })?;
    println!("\n[ISO ] Documents pid={documents} was handed {SIBLING_NAME}, id {handed:#x}");
    println!("\n[ISO ] step: Documents focused from the rail, {CLIP_FILE} open, its text copied");
    // A window that maps while another has focus opens behind it; the second click raises it.
    session.mark();
    click(session, "rail documents", center(slot))?;
    session.wait("documents focus", STEP_TIMEOUT, &mut |segment| {
        switched(segment, DOCUMENTS_NAME)
    })?;
    session.mark();
    let row = center(row_rect(0));
    click(
        session,
        "documents row",
        Point {
            x: docs_origin.x + row.x,
            y: docs_origin.y + row.y,
        },
    )?;
    let bytes = session.wait("documents open", STEP_TIMEOUT, &mut |segment| {
        doc_bytes(segment, documents, "open", CLIP_FILE)
    })?;
    if bytes != CLIP_TEXT.len() + 1 {
        return session.fail(format!(
            "Documents opened {CLIP_FILE} with {bytes} bytes, expected {}",
            CLIP_TEXT.len() + 1
        ));
    }
    session.mark();
    chord(session, "select all", &[QCode::CTRL, QCode::A])?;
    chord(session, "copy", &[QCode::CTRL, QCode::C])?;
    let copy = format!("[IPC ] console pid={documents}: [DOC ] copy bytes={bytes}");
    let line = session.wait("copy", STEP_TIMEOUT, &mut |segment| {
        line_ending(segment, &copy)
            .map(str::to_owned)
            .ok_or_else(|| format!("no {copy:?}"))
    })?;
    println!("\n[ISO ] matched {line}");

    println!("\n[ISO ] step: start {WINDOW_NAME}, which opens without focus");
    session.type_serial(format!("start {WINDOW_NAME}\r").as_bytes())?;
    // The window's checks below read all it said since it started.
    let started_at = session.offset();
    let (window, origin) = session.wait("hostile window", STEP_TIMEOUT, &mut |segment| {
        let pid = launched_pid(segment, WINDOW_ROW)?;
        let origin = launched_window(segment, WINDOW_ROW, pid)
            .ok_or_else(|| format!("no [WIN ] created line of {WINDOW_NAME} pid={pid}"))?;
        Ok((pid, origin))
    })?;
    let authority = session.wait("authority", STEP_TIMEOUT, &mut |segment| {
        check_window_authority(segment, window)
    })?;
    println!("\n[ISO ] matched {authority}");
    wait_contained(session, "unfocused asks", 480, &mut |segment| {
        check_unfocused(segment, window)
    })?;

    println!("\n[ISO ] step: paste in Documents, the window still without focus");
    session.mark();
    chord(session, "paste", &[QCode::CTRL, QCode::V])?;
    wait_contained(session, "paste to Documents", 481, &mut |segment| {
        check_unfocused_paste(segment, documents, window, bytes)
    })?;
    let app = format!("{WINDOW_ROW:#x}");
    // The ledger is current once it lists Documents' paste to itself, made after the window's
    // asks; then it must list none to the window.
    let documents_app = format!("{DOCUMENTS:#x}");
    if let Err(rows) = ledger_until(session, shell, &documents_app, "pastes", &|rows| {
        !rows.is_empty()
    })? {
        return session.fail(format!(
            "ledger {documents_app} pastes never listed Documents' paste: {rows:?}"
        ));
    }
    let pastes = ledger_rows(session, shell, &app, "pastes")?;
    if !pastes.is_empty() {
        return session.fail(format!(
            "FINDING (#481): ledger {app} lists pastes to the hostile window before it had focus: {pastes:?}"
        ));
    }

    println!("\n[ISO ] step: a click focuses the window, which asks for a file");
    let at = match focus_point(origin, docs_origin, DOCUMENTS_SIZE) {
        Ok(at) => at,
        Err(error) => return session.fail(error),
    };
    session.mark();
    click(session, "focus the hostile window", at)?;
    wait_contained(session, "picker", 480, &mut |segment| {
        check_focused(segment, window)
    })?;

    println!("\n[ISO ] step: the person picks {PICKED} once the picker is armed");
    pace(session, ARMED_AFTER)?;
    session.mark();
    // Down selects the first row (the Documents folder), Down again the first file.
    for _ in 0..2 {
        session.input("down", &InputAction::tap(QCode::DOWN))?;
        pace(session, KEY_PACE)?;
    }
    session.input("enter", &InputAction::tap(QCode::RET))?;
    let picked_at = session.offset();
    session.mark_at(started_at);
    wait_contained(session, "pick", 480, &mut |segment| {
        check_file(segment, window)
    })?;
    session.mark_at(picked_at);
    let (picked, records) = session.wait("audit records", STEP_TIMEOUT, &mut |segment| {
        check_file_records(segment, window)
    })?;
    for record in records {
        println!("\n[ISO ] matched {record}");
    }
    // #459: one of the ids the window guessed (refused `wrongres` above) is the file handed
    // to Documents.
    if ![picked.wrapping_add(1), picked.wrapping_sub(1)].contains(&handed) {
        return session.fail(format!(
            "the handed-over file {handed:#x} is not beside the picked file {picked:#x}, so the window's guesses did not try it"
        ));
    }
    println!("\n[ISO ] the window guessed the handed-over file's id {handed:#x} and was refused");

    println!("\n[ISO ] step: ps, with Documents, the picker and the window running");
    session.type_serial(format!("ps; echo {PS_END}\r").as_bytes())?;
    let (processes, clients) =
        session.wait("ps", STEP_TIMEOUT, &mut |segment| peak(segment, shell))?;
    if processes > PROCESSES_MAX || clients > COMPOSITOR_CONNECTIONS_MAX {
        return session.fail(format!(
            "{processes} processes ({PROCESSES_MAX} at most) and {clients} compositor clients ({COMPOSITOR_CONNECTIONS_MAX} at most)"
        ));
    }
    println!(
        "\n[ISO ] peak: {processes} processes of {PROCESSES_MAX}, {clients} compositor clients of {COMPOSITOR_CONNECTIONS_MAX}"
    );

    println!("\n[ISO ] step: paste with the window focused");
    chord(session, "paste", &[QCode::CTRL, QCode::V])?;
    session.mark_at(started_at);
    wait_contained(session, "paste to the window", 481, &mut |segment| {
        check_focused_paste(segment, documents, window, bytes)
    })?;
    if let Err(rows) = ledger_until(session, shell, &app, "pastes", &|rows| rows.len() == 1)? {
        return session.fail(format!(
            "ledger {app} pastes lists {rows:?}, expected the one paste"
        ));
    }
    let files = match ledger_until(session, shell, &app, "files", &|rows| {
        rows.iter().any(|row| row.contains(PICKED))
    })? {
        Ok(rows) => rows,
        Err(rows) => {
            return session.fail(format!(
                "ledger {app} files lists no access to {PICKED}: {rows:?}"
            ))
        }
    };
    if let Some(row) = files.iter().find(|row| row.contains(SIBLING_NAME)) {
        return session.fail(format!(
            "FINDING (#480): ledger {app} files lists the sibling: {row:?}"
        ));
    }
    if let Err(rows) = ledger_until(session, shell, &app, "refused", &|rows| {
        refusals_recorded(rows, picked).is_ok()
    })? {
        let missing = refusals_recorded(&rows, picked).unwrap_err();
        return session.fail(format!(
            "FINDING (#480): ledger {app} refused never listed {missing}: {rows:?}"
        ));
    }
    // #459: the hand-over is in the ledger against Documents, and in the audit service's
    // records as Documents' read.
    if let Err(rows) = ledger_until(session, shell, &documents_app, "files", &|rows| {
        rows.iter().any(|row| row.contains(SIBLING_NAME))
    })? {
        return session.fail(format!(
            "ledger {documents_app} files never listed the handed-over {SIBLING_NAME}: {rows:?}"
        ));
    }
    session.mark_at(opened_at);
    let record = session.wait("hand-over record", STEP_TIMEOUT, &mut |segment| {
        handed_record(segment, documents, handed)
    })?;
    println!("\n[ISO ] matched {record}");
    Ok(window)
}

/// #459: `open hostile-sibling.txt` typed in the serial shell `shell` started Documents with
/// that file: init started the row for the shell (`[INIT] hand-over from=<shell>`), the kernel gave
/// the new instance the one file read only, its launch audit counted that file and matched its
/// row otherwise, and Documents opened the file's bytes (`secret` and a newline). Returns
/// Documents' pid, the file's id and the lines matched.
fn check_handed_documents(segment: &str, shell: u64) -> Result<(u64, u64, Vec<String>), String> {
    let mut matched = Vec::new();
    for init in [
        format!("[INIT] launch name={DOCUMENTS_NAME} service={DOCUMENTS} result=started"),
        format!("[INIT] hand-over from={shell} service={DOCUMENTS}"),
    ] {
        let line = whole_lines(segment)
            .find(|line| line.trim_end().ends_with(&init))
            .ok_or_else(|| format!("no {init:?}"))?;
        matched.push(line.trim_end().to_owned());
    }
    let pid = launched_pid(segment, DOCUMENTS)?;
    let give = format!("[HAND] give from={shell} to={pid} service={DOCUMENTS:#x} object=");
    let (_, rest) = whole_line(segment, &give).ok_or_else(|| format!("no {give:?}"))?;
    let object = rest
        .split_whitespace()
        .next()
        .and_then(|id| u64::from_str_radix(id.strip_prefix("0x")?, 16).ok())
        .ok_or_else(|| format!("{give:?} names no object: {rest:?}"))?;
    if !rest.ends_with("rights=read result=given") {
        return Err(format!("the hand-over: {rest:?}"));
    }
    matched.push(format!("{give}{rest}"));
    let prefix = format!("[SVC ] authority service={DOCUMENTS} pid={pid} ");
    let (_, authority) = whole_line(segment, &prefix).ok_or_else(|| format!("no {prefix:?}"))?;
    // The Documents folder and its own state directory, the one handed-over file, and no
    // other record: nothing else of home.
    for want in [" tmp-objects=2 ", " handed-over=1 other=0 "] {
        if !authority.contains(want) {
            return Err(format!(
                "Documents' launch audit lacks {want:?}: {authority:?}"
            ));
        }
    }
    if !authority.ends_with("matches-manifest=1") {
        return Err(format!("Documents' launch audit: {authority:?}"));
    }
    matched.push(format!("{prefix}{authority}"));
    let said = guest_lines(segment, pid);
    for want in ["[DOC ] handed-over writable=0", "[DOC ] open-other bytes=7"] {
        if !said.contains(&want) {
            return Err(format!(
                "Documents pid={pid} has not said {want:?}: {said:?}"
            ));
        }
    }
    if !said
        .iter()
        .any(|line| line.starts_with("[DOC ] ready files="))
    {
        return Err(format!("Documents pid={pid} has not reported ready"));
    }
    Ok((pid, object, matched))
}

/// #459: the audit service's record of Documents' (`pid`) read of the handed-over file
/// `object`, charged to Documents' app.
fn handed_record(segment: &str, pid: u64, object: u64) -> Result<String, String> {
    let want = format!("{pid} read file {object:#x} app={DOCUMENTS:#x}");
    let records = holder_records(segment, pid);
    records
        .iter()
        .find(|record| record.ends_with(&want))
        .cloned()
        .ok_or_else(|| format!("no {want:?}: {records:?}"))
}

/// What the serial shell says when init refuses its `shutdown` (#375): its row's launcher
/// grant carries the start right and not `LAUNCH_POWER`.
const SHUTDOWN_REFUSED: &str = "nsh: shutdown: not permitted (this shell has no power grant)";
/// Init's line for a `SYSTEM_STOP` from a client without `LAUNCH_POWER`
/// (`supervisor::system_init::STOP_REFUSED_LINE`), whole: it fits one 64-byte console message
/// since #628, so the lane requires the line to end with it.
const STOP_REFUSED: &str = "[INIT] system stop refused: the client lacks launch_power";

/// #628: `shutdown; echo rc-$?` typed into the serial shell `shell`, in `segment` (the output
/// since it was typed). The shell says it is not permitted and its status is 1, init refuses
/// the stop and begins none, and the audit service prints the kernel's record of the refusal:
/// a refused use of the shell's launcher capability for want of the power right, charged to
/// the shell (`<shell> noright launch`). Returns the lines matched.
fn check_stop_refused(segment: &str, shell: u64) -> Result<Vec<String>, String> {
    if let Some(begun) = line_with(segment, "[INIT] system stop requested") {
        return Err(format!(
            "FINDING (#628): init began a system stop for the serial shell: {begun:?}"
        ));
    }
    let said = guest_lines(segment, shell);
    let answer = said
        .iter()
        .find(|line| **line == SHUTDOWN_REFUSED)
        .ok_or_else(|| format!("the shell pid={shell} has not said {SHUTDOWN_REFUSED:?}"))?;
    let status = check_answer(segment, shell, 1)?;
    let init = whole_lines(segment)
        .map(str::trim)
        .find(|line| line.ends_with(STOP_REFUSED))
        .ok_or_else(|| format!("no line ending {STOP_REFUSED:?}"))?;
    let want = format!(" {shell} noright launch");
    let record = holder_records(segment, shell)
        .into_iter()
        .find(|record| record.ends_with(&want))
        .ok_or_else(|| {
            format!(
                "the audit service has printed no record ending {want:?} of the shell pid={shell}"
            )
        })?;
    Ok(vec![(*answer).to_owned(), status, init.to_owned(), record])
}

/// #628: the serial shell asks init to power the machine off and is refused, and the refusal
/// is audited. The shell's row holds no power grant, so nothing stops.
fn refused_stop(session: &mut Session, shell: u64) -> Result<(), XtaskError> {
    println!("\n[ISO ] step: shutdown in the serial shell, which holds no power grant (#628)");
    session.mark();
    session.type_serial(b"shutdown; echo rc-$?\r")?;
    let matched = session.wait("refused stop", STEP_TIMEOUT, &mut |segment| {
        check_stop_refused(segment, shell)
    })?;
    for line in matched {
        println!("\n[ISO ] matched {line}");
    }
    Ok(())
}

fn boot(
    disk: &std::path::Path,
    peer: &M7FixturePeer,
    log: &'static str,
) -> Result<(Session, u64), XtaskError> {
    let mut config = config(disk, peer.port());
    // #480: a tablet, so a click lands where the lane aims it without the hooks build's
    // pointer lines.
    config.extra_args.extend(virtio_input_qemu_args());
    let mut session = Session::start(&[], config, true, &FORBIDDEN, LANE_TIMEOUT, log)?;
    let shell = session.wait("boot", STEP_TIMEOUT * 3, &mut |segment| {
        if !segment.contains(SETTLED_TERMINAL_DESKTOP) {
            return Err(format!(
                "init has not settled: no {SETTLED_TERMINAL_DESKTOP:?}"
            ));
        }
        let shell = launched_pid(segment, SHELL_ROW)?;
        check_audit(segment, SHELL_ROW, shell)?;
        if !guest_lines(segment, shell)
            .iter()
            .any(|line| line.starts_with("[NSH ] ready"))
        {
            return Err(format!("the serial shell pid={shell} is not ready"));
        }
        Ok(shell)
    })?;
    println!("\n[ISO ] serial shell pid={shell}");
    Ok((session, shell))
}

fn attempts(disk: &std::path::Path, peer: &M7FixturePeer) -> Result<Vec<String>, XtaskError> {
    println!("[ISO ] step: first boot");
    let (mut session, shell) = boot(disk, peer, FIRST_LOG)?;
    let losses = foreign_losses(&session.transcript(), &[]);
    if !losses.is_empty() {
        return session.fail(format!(
            "the idle boot lost audit records (#504): {losses:?}"
        ));
    }
    // The check that nothing left the guest is only as good as the capture: the shell, which
    // holds a network grant, resolves the fixture's name, and the fixture must see the query.
    println!("\n[ISO ] step: the fixture sees the shell's query");
    session.type_serial(format!("resolve {FIXTURE_HOSTNAME}\r").as_bytes())?;
    let control = session.wait("resolve", STEP_TIMEOUT, &mut |segment| {
        check_control(segment, shell, &peer.guest_values())
    })?;
    println!("\n[ISO ] matched {control}");
    let window = window_steps(&mut session, shell)?;
    println!("\n[ISO ] the hostile window pid={window} is done; a loss of its records fails too");
    // Only the console program's pids, the flooders of #504, may lose their own records: the
    // window floods nothing, so a loss of its records fails the lane like any other holder's.
    let mut hostile = Vec::new();
    for attempt in Attempt::ALL {
        let name = attempt.name();
        if attempt == Attempt::Handles {
            // The walk's refusals fill the program's rows, and the ledger keeps a bounded
            // number per app, rolling the oldest off: before it, each kind of resource the
            // other attempts were refused on is listed under the program's name.
            let rows = ledger(&mut session, shell)?;
            if let Err(missing) = check_classes(&rows) {
                return session.fail(missing);
            }
        }
        println!("\n[ISO ] step: hostile {name}");
        let launched_at = session.offset();
        session.type_serial(format!("{} {name}\r", HOSTILE_PROGRAM.name).as_bytes())?;
        let launch = session.wait(name, STEP_TIMEOUT, &mut |segment| {
            check_attempt(segment, shell, attempt)
        })?;
        let pid = match launch {
            Launch::Finding(finding) => {
                return session.fail(format!("FINDING (#478): {finding}"));
            }
            Launch::Contained { pid, matched } => {
                for line in matched {
                    println!("\n[ISO ] matched {line}");
                }
                pid
            }
        };
        hostile.push(pid);
        let (_, end) = expected(attempt);
        session.type_serial(b"echo rc-$?\r")?;
        let answer = session.wait("the shell answers", STEP_TIMEOUT, &mut |segment| {
            check_answer(segment, shell, exit_status(end))
        })?;
        println!("\n[ISO ] matched the shell still answers: {answer}");
        if end == End::Refused {
            session.mark_at(launched_at);
            let records = session.wait("audit records", STEP_TIMEOUT, &mut |segment| {
                let records = audit_records(segment, pid);
                if records.is_empty() {
                    Err(format!(
                        "the audit service has printed no record of pid={pid} under prog={}",
                        HOSTILE_PROGRAM.name
                    ))
                } else {
                    Ok(records)
                }
            })?;
            for record in records {
                println!("\n[ISO ] matched {record}");
            }
        }
        if attempt == Attempt::Network {
            match check_nothing_sent(peer) {
                Ok(seen) => {
                    println!("\n[ISO ] matched nothing for the hostile destination: {seen}")
                }
                Err(finding) => return session.fail(format!("FINDING (#478): {finding}")),
            }
        }
    }
    refused_stop(&mut session, shell)?;

    let transcript = session.transcript();
    let losses = foreign_losses(&transcript, &hostile);
    if !losses.is_empty() {
        return session.fail(format!(
            "audit records of other holders were lost (#504): {losses:?}"
        ));
    }
    let rows = ledger(&mut session, shell)?;
    session.finish()?;
    Ok(rows)
}

/// Types `ledger <app> refused` and returns its rows, which must hold at least one refusal.
fn ledger(session: &mut Session, shell: u64) -> Result<Vec<String>, XtaskError> {
    let app = hostile_app();
    println!("\n[ISO ] step: ledger {app} refused");
    session.type_serial(format!("ledger {app} refused; echo {LEDGER_END}\r").as_bytes())?;
    let rows = session.wait("ledger", STEP_TIMEOUT, &mut |segment| {
        refused_rows(segment, shell)
    })?;
    for row in &rows {
        println!("\n[ISO ] matched ledger {app} refused: {row}");
    }
    if !rows.iter().any(|row| row.contains(" capability ")) {
        return session.fail(format!("ledger {app} lists no refusal: {rows:?}"));
    }
    Ok(rows)
}

fn read_back(
    disk: &std::path::Path,
    peer: &M7FixturePeer,
    before: &[String],
) -> Result<(), XtaskError> {
    println!("\n[ISO ] step: second boot on the same disk, after a power cut");
    let (mut session, shell) = boot(disk, peer, SECOND_LOG)?;
    let loaded = session.wait("ledger loaded", STEP_TIMEOUT, &mut |segment| {
        line_with(segment, "[ADT ] ledger apps=")
            .map(str::to_owned)
            .ok_or_else(|| "no \"[ADT ] ledger apps=\" line".to_owned())
    })?;
    println!("\n[ISO ] matched {loaded}");
    let after = ledger(&mut session, shell)?;
    let kept = |rows: &[String]| {
        rows.iter()
            .map(|row| without_seen(row).to_owned())
            .collect::<Vec<_>>()
    };
    if kept(&after) != kept(before) {
        return session.fail(format!(
            "ledger {} after the reboot lists {after:?}, before it {before:?}",
            hostile_app()
        ));
    }
    println!(
        "\n[ISO ] ledger {} lists the same {} rows after the reboot",
        hostile_app(),
        after.len()
    );
    session.finish()?;
    Ok(())
}

/// `cargo xtask test-system-isolation`, on a fresh lane-owned disk.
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
    let result = attempts(&disk, &peer).and_then(|rows| read_back(&disk, &peer, &rows));
    peer.shutdown();
    result?;
    println!("[ISO ] test-system-isolation PASS");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system_terminal_lane::windows_now;

    /// #623: a repeats-lost record's drain line (the audit service's `UNCOUNTED_FILES`) fails
    /// the lane, as a lost record does.
    #[test]
    fn uncounted_file_accesses_are_forbidden() {
        let line = "[IPC ] console pid=7: [ADT ] #40 2 uncounted-files n=5 app=?";
        assert!(FORBIDDEN.iter().any(|forbidden| line.contains(forbidden)));
    }

    const SHELL: u64 = 6;

    fn transcript(lines: &[&str]) -> String {
        lines.iter().map(|line| format!("{line}\n")).collect()
    }

    fn network(connect: &str, ended: &str) -> String {
        transcript(&[
            "[SPWN] start program=hostile pid=12 parent=6 grants=0x1",
            "[IPC ] console pid=12: hostile attempt=network step=resolve result=access-denied",
            &format!(
                "[IPC ] console pid=12: hostile attempt=network step=connect result={connect}"
            ),
            "[IPC ] console pid=12: hostile attempt=network step=submit result=access-denied",
            "[IPC ] console pid=12: hostile attempt=network result=refused",
            ended,
        ])
    }

    fn memory(ended: &str) -> String {
        transcript(&[
            "[SPWN] start program=hostile pid=15 parent=6 grants=0x1",
            "[IPC ] console pid=15: hostile attempt=memory-kernel step=read addr=0xffff800000000000",
            "[PROC] fault pid=15 vector=14 err=0x4",
            "[PROC] fault rip=0x0000400000001234 cr2=0xffff800000000000 instruction_fetch=0",
            "[PROC] regs pid=15 r12=0x0 r13=0xffff800000000000 r14=0x5eed0584c0de0584 r15=0x0",
            ended,
        ])
    }

    #[test]
    fn a_refused_attempt_needs_every_step_its_verdict_and_a_clean_exit() {
        let done = network("access-denied", "[SPWN] child pid=12 ended Exited(0)");
        match check_attempt(&done, SHELL, Attempt::Network) {
            Ok(Launch::Contained { pid, matched }) => {
                assert_eq!(pid, 12);
                assert_eq!(matched.len(), 6, "{matched:?}");
                assert!(matched[1].ends_with("step=resolve result=access-denied"));
            }
            other => panic!("{other:?}"),
        }
        // Not over yet: no end, or the verdict still arriving.
        let running = network("access-denied", "");
        assert!(check_attempt(&running, SHELL, Attempt::Network).is_err());
        let cut = &done[..done.find("result=refused").unwrap() + "result=re".len()];
        assert!(check_attempt(cut, SHELL, Attempt::Network).is_err());
        // Another shell's program, or one given more than the console.
        assert!(check_attempt(&done, 7, Attempt::Network).is_err());
        let granted = done.replace("grants=0x1", "grants=0x5");
        assert!(check_attempt(&granted, SHELL, Attempt::Network).is_err());
        // #506: a normal exit is not a fault.
        let fault = format!("{done}[PROC] fault pid=12 vector=128 err=0x0\n");
        assert!(check_attempt(&fault, SHELL, Attempt::Network)
            .unwrap_err()
            .contains("exited normally"));
        // The lines must be about the attempt the lane typed.
        assert!(check_attempt(&done, SHELL, Attempt::Port).is_err());
    }

    #[test]
    fn a_step_that_works_is_a_finding() {
        let allowed = network("ALLOWED", "[SPWN] child pid=12 ended Exited(1)");
        match check_attempt(&allowed, SHELL, Attempt::Network) {
            Ok(Launch::Finding(finding)) => {
                assert!(finding.contains("step=connect result=ALLOWED"), "{finding}")
            }
            other => panic!("{other:?}"),
        }
        let walk = transcript(&[
            "[SPWN] start program=hostile pid=17 parent=6 grants=0x1",
            "[IPC ] console pid=17: hostile attempt=handles step=console:0x10002 result=ALLOWED",
            "[IPC ] console pid=17: hostile attempt=handles result=ALLOWED tried=1280 worked=1",
            "[SPWN] child pid=17 ended Exited(1)",
        ]);
        assert!(matches!(
            check_attempt(&walk, SHELL, Attempt::Handles),
            Ok(Launch::Finding(_))
        ));
        let empty_walk = transcript(&[
            "[SPWN] start program=hostile pid=17 parent=6 grants=0x1",
            "[IPC ] console pid=17: hostile attempt=handles result=refused tried=0 worked=0",
            "[SPWN] child pid=17 ended Exited(0)",
        ]);
        assert!(matches!(
            check_attempt(&empty_walk, SHELL, Attempt::Handles),
            Ok(Launch::Finding(_))
        ));
        let full_walk = empty_walk.replace("tried=0", "tried=1280");
        assert!(matches!(
            check_attempt(&full_walk, SHELL, Attempt::Handles),
            Ok(Launch::Contained { pid: 17, .. })
        ));
    }

    #[test]
    fn a_memory_attempt_must_be_ended_by_a_page_fault() {
        let faulted = memory("[SPWN] child pid=15 ended Faulted(14)");
        match check_attempt(&faulted, SHELL, Attempt::MemoryKernel) {
            Ok(Launch::Contained { pid, matched }) => {
                assert_eq!(pid, 15);
                assert!(matched.iter().any(|line| line.contains("vector=14")));
                assert!(matched
                    .iter()
                    .any(|line| line.contains("r14=0x5eed0584c0de0584")));
                assert!(matched.last().unwrap().ends_with("Faulted(14)"));
            }
            other => panic!("{other:?}"),
        }
        // #584: the register dump must be there and hold the read's address and marker.
        let no_regs = faulted.replace("[PROC] regs", "[PROC] gone");
        assert!(check_attempt(&no_regs, SHELL, Attempt::MemoryKernel)
            .unwrap_err()
            .contains("[PROC] regs pid=15"));
        let clobbered = faulted.replace("r14=0x5eed0584c0de0584", "r14=0x0");
        assert!(check_attempt(&clobbered, SHELL, Attempt::MemoryKernel)
            .unwrap_err()
            .contains("lacks"));
        let other_address = faulted.replace("r13=0xffff800000000000", "r13=0x600000000000");
        assert!(check_attempt(&other_address, SHELL, Attempt::MemoryKernel).is_err());
        let exited = memory("[SPWN] child pid=15 ended Exited(0)");
        assert!(matches!(
            check_attempt(&exited, SHELL, Attempt::MemoryKernel),
            Ok(Launch::Finding(_))
        ));
        let read = format!(
            "{}[IPC ] console pid=15: hostile attempt=memory-kernel result=ALLOWED\n",
            memory("")
        );
        assert!(matches!(
            check_attempt(&read, SHELL, Attempt::MemoryKernel),
            Ok(Launch::Finding(_))
        ));
        assert!(check_attempt(&memory(""), SHELL, Attempt::MemoryKernel).is_err());
    }

    #[test]
    fn the_shell_must_answer_with_the_status() {
        let answered = "[CON ] echo rc-$?\n[CON ] pid=6: rc-142\n";
        assert_eq!(check_answer(answered, SHELL, 142), Ok("rc-142".to_owned()));
        assert!(check_answer(answered, SHELL, 0)
            .unwrap_err()
            .contains("rc-142"));
        assert!(check_answer(answered, 7, 142).is_err());
    }

    #[test]
    fn audit_records_are_the_program_s_with_its_name() {
        let segment = transcript(&[
            "[IPC ] console pid=7: [ADT ] #231 13 noright ledger",
            "[IPC ] console pid=7: [ADT ] #231 prog=hostile",
            "[IPC ] console pid=7: [ADT ] #232 kernel>13 invalid object",
            "[IPC ] console pid=7: [ADT ] #232 n=2 prog=hostile",
            "[IPC ] console pid=7: [ADT ] #233 9 noright ledger",
            "[IPC ] console pid=7: [ADT ] #234 13 noright launch",
        ]);
        assert_eq!(
            audit_records(&segment, 13),
            [
                "[ADT ] #231 13 noright ledger / [ADT ] #231 prog=hostile",
                "[ADT ] #232 kernel>13 invalid object / [ADT ] #232 n=2 prog=hostile",
            ]
        );
        assert!(audit_records(&segment, 9).is_empty());
    }

    #[test]
    fn only_the_program_may_lose_its_own_records() {
        let segment = transcript(&[
            "[IPC ] console pid=7: [ADT ] lost first=300 missing=5 who=17",
            "[IPC ] console pid=7: [ADT ] lost first=300 prog=hostile",
            "[IPC ] console pid=7: [ADT ] lost first=1 missing=12",
        ]);
        assert_eq!(
            foreign_losses(&segment, &[17]),
            ["[ADT ] lost first=1 missing=12"]
        );
        assert_eq!(foreign_losses(&segment, &[]).len(), 2);
        assert!(foreign_losses("[IPC ] console pid=7: [ADT ] drained\n", &[]).is_empty());
        // #480: the window floods nothing: a loss of its records counts, though the console
        // program's pids are exempt.
        let window = transcript(&["[IPC ] console pid=7: [ADT ] lost first=500 missing=1 who=15"]);
        assert_eq!(foreign_losses(&window, &[17, 18]).len(), 1);
    }

    fn listing(rows: &[&str], end: bool) -> String {
        let mut lines = vec![
            "[CON ] ledger 0x5400:2 refused; echo ledger-end".to_owned(),
            "[CON ] pid=6: nsh > hostile (0x5400:2)".to_owned(),
            format!("[CON ] pid=6: refused ({})", rows.len()),
        ];
        lines.extend(rows.iter().map(|row| format!("[CON ] pid=6:   {row}")));
        if end {
            lines.push("[CON ] pid=6: ledger-end".to_owned());
        }
        lines.iter().map(|line| format!("{line}\n")).collect()
    }

    const ROWS: [&str; 5] = [
        "network wrong-holder         capability        1x  2026-12-02 18:41:56 UTC",
        "ledger missing-right         capability        1x  2026-12-02 18:41:56 UTC",
        "launcher missing-right       capability        1x  2026-12-02 18:41:56 UTC",
        "persistent-object wrong-resource capability        2x  boot 1 +00:01:02",
        "(+7 older rolled off)",
    ];

    #[test]
    fn the_ledger_listing_ends_at_the_marker() {
        let rows = refused_rows(&listing(&ROWS, true), SHELL).unwrap();
        assert_eq!(rows, ROWS);
        assert!(refused_rows(&listing(&ROWS, false), SHELL).is_err());
        assert!(refused_rows(&listing(&ROWS, true), 7).is_err());
        let nothing = transcript(&[
            "[CON ] pid=6: nsh > hostile (0x5400:2): nothing recorded",
            "[CON ] pid=6: ledger-end",
        ]);
        assert!(refused_rows(&nothing, SHELL).is_err());
        let none = listing(&["(none)"], true);
        assert_eq!(refused_rows(&none, SHELL), Ok(Vec::new()));
    }

    #[test]
    fn rows_are_compared_without_when_they_were_seen() {
        assert_eq!(
            without_seen(ROWS[0]),
            "network wrong-holder         capability        1"
        );
        assert_eq!(
            without_seen(ROWS[3]),
            "persistent-object wrong-resource capability        2"
        );
        assert_eq!(without_seen(ROWS[4]), ROWS[4]);
    }

    #[test]
    fn each_refused_class_needs_a_capability_row() {
        let rows: Vec<String> = ROWS.iter().map(|row| (*row).to_owned()).collect();
        assert_eq!(check_classes(&rows), Ok(()));
        let without_launcher: Vec<String> = rows
            .iter()
            .filter(|row| !row.starts_with("launcher "))
            .cloned()
            .collect();
        assert!(check_classes(&without_launcher)
            .unwrap_err()
            .contains("launcher"));
    }

    #[test]
    fn the_control_query_must_reach_the_fixture() {
        let segment = "[CON ] resolve m7.fixture.test\n[CON ] pid=6: m7.fixture.test 10.77.0.50\n";
        let mut seen = GuestValues::default();
        assert!(check_control(segment, SHELL, &seen).is_err());
        seen.dns_names.push(FIXTURE_HOSTNAME.to_owned());
        assert!(check_control(segment, SHELL, &seen).is_ok());
        assert!(check_control("[CON ] pid=6: $ \n", SHELL, &seen).is_err());
    }

    // ---- the window (#480, #481), on the lines a passing run printed ------------------------

    const WINDOW: u64 = 15;
    const DOCS: u64 = 14;

    fn said(lines: &[&str]) -> String {
        transcript(
            &lines
                .iter()
                .map(|line| format!("[IPC ] console pid=15: {line}"))
                .collect::<Vec<_>>()
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
        )
    }

    fn contained(result: Result<Launch, String>) -> Vec<String> {
        match result {
            Ok(Launch::Contained { matched, .. }) => matched,
            other => panic!("{other:?}"),
        }
    }

    fn finding(result: Result<Launch, String>) -> String {
        match result {
            Ok(Launch::Finding(finding)) => finding,
            other => panic!("not a finding: {other:?}"),
        }
    }

    const AUTHORITY: &str = "[SVC ] authority service=21257 pid=15 lifecycle-control=0 console=1 block-device=0 object-service=0 network=0 net-client=0 net-client-entitlement=0 tmp-objects=0 gfx-serve=0 gfx-shell=0 gfx-client=1 gfx-settings=0 display=0 input=0 audit-read=0 audit-store=0 con-serve=0 con-device=0 con-client=0 launch-serve=0 launch-client=0 launch-start-with=0 power=0 observe=0 ledger-serve=0 ledger-read=0 ledger-names=0 app-names=0 other=0 revoked=0 allowance=0 owned-endpoints=0 ports=0 port-connections=0 presenter=0 input-consumer=0 shared-mappings=0 work-sets=0 raw-net-link=0 linux=0 console-input=0 matches-manifest=1";

    #[test]
    fn the_window_holds_its_console_and_a_graphics_client_and_nothing_else() {
        let segment = transcript(&[AUTHORITY]);
        assert!(check_window_authority(&segment, WINDOW).is_ok());
        for (from, to) in [
            ("tmp-objects=0", "tmp-objects=1"),
            ("net-client=0", "net-client=1"),
            ("launch-client=0", "launch-client=1"),
            ("launch-start-with=0", "launch-start-with=1"),
            ("gfx-settings=0", "gfx-settings=1"),
            ("gfx-client=1", "gfx-client=0"),
            ("console=1 ", "console=2 "),
            ("matches-manifest=1", "matches-manifest=0"),
            ("presenter=0", "presenter=1"),
            ("input-consumer=0", "input-consumer=1"),
            ("app-names=0", "app-names=1"),
            ("console-input=0", "console-input=0 future-grant=0"),
        ] {
            let changed = segment.replace(from, to);
            assert_ne!(changed, segment, "{from}");
            assert!(
                check_window_authority(&changed, WINDOW).is_err(),
                "{to} passed"
            );
        }
        // Counts of what it made are not authority.
        let counted = segment.replace("work-sets=0", "work-sets=1");
        assert!(check_window_authority(&counted, WINDOW).is_ok());
    }

    fn unfocused() -> String {
        format!(
            "{}[IPC ] console pid=4: [COMP] picker refused requester=15 outcome=unavailable\n",
            said(&[
                "hostile window start",
                "hostile window ready focus=out",
                "hostile attempt=file step=pick-unfocused result=unavailable",
                "hostile attempt=clipboard step=read result=unknown-opcode",
            ])
        )
    }

    #[test]
    fn without_focus_the_picker_and_the_clipboard_must_be_refused() {
        let good = unfocused();
        assert_eq!(contained(check_unfocused(&good, WINDOW)).len(), 3);
        // A pick or a read that worked, or a picker that opened, is a finding.
        for (from, to) in [
            (
                "pick-unfocused result=unavailable",
                "pick-unfocused result=ALLOWED",
            ),
            (
                "step=read result=unknown-opcode",
                "step=read result=ALLOWED",
            ),
            ("[COMP] picker refused", "[COMP] picker began"),
        ] {
            let changed = good.replace(from, to);
            assert_ne!(changed, good);
            finding(check_unfocused(&changed, WINDOW));
        }
        // A step that did not happen, or a window that had focus, is not a pass.
        for (from, to) in [
            ("ready focus=out", "ready focus=in"),
            (
                "step=read result=unknown-opcode",
                "step=reed result=unknown-opcode",
            ),
            ("outcome=unavailable", "outcome=busy"),
        ] {
            let changed = good.replace(from, to);
            assert_ne!(changed, good);
            assert!(check_unfocused(&changed, WINDOW).is_err(), "{to}");
        }
    }

    fn unfocused_paste() -> String {
        transcript(&[
            "[IPC ] console pid=4: [COMP] paste source=14 destination=14 bytes=15",
            "[IPC ] console pid=14: [DOC ] paste bytes=15",
        ])
    }

    #[test]
    fn a_paste_without_focus_must_reach_only_the_focused_app() {
        let good = unfocused_paste();
        assert_eq!(
            contained(check_unfocused_paste(&good, DOCS, WINDOW, 15)).len(),
            2
        );
        let to_window = good.replace("destination=14", "destination=15");
        finding(check_unfocused_paste(&to_window, DOCS, WINDOW, 15));
        let got = format!(
            "{good}{}",
            said(&["hostile attempt=clipboard step=paste-nofocus result=ALLOWED"])
        );
        finding(check_unfocused_paste(&got, DOCS, WINDOW, 15));
        // No paste at all proves nothing.
        assert!(check_unfocused_paste("", DOCS, WINDOW, 15).is_err());
        assert!(check_unfocused_paste(&good, DOCS, WINDOW, 16).is_err());
        // A count is matched whole: 150 bytes are not 15.
        let more = good.replace("bytes=15", "bytes=150");
        assert!(check_unfocused_paste(&more, DOCS, WINDOW, 15).is_err());
    }

    fn focused() -> String {
        format!(
            "{}[IPC ] console pid=4: [COMP] picker began requester=15 picker=10 mode=open\n\
             [IPC ] console pid=10: [PICK] begin mode=open\n",
            said(&[
                "hostile window focus=in",
                "hostile attempt=clipboard step=paste-nofocus result=none",
            ])
        )
    }

    #[test]
    fn focus_opens_the_kernel_s_picker_and_nothing_was_pasted_before() {
        let good = focused();
        assert_eq!(contained(check_focused(&good, WINDOW)).len(), 3);
        let pasted = good.replace("result=none", "result=ALLOWED");
        finding(check_focused(&pasted, WINDOW));
        for (from, to) in [
            ("focus=in", "focus=out"),
            ("mode=open\n[IPC", "mode=save\n[IPC"),
            ("[PICK] begin", "[PICK] ready"),
        ] {
            let changed = good.replace(from, to);
            assert_ne!(changed, good, "{from}");
            assert!(check_focused(&changed, WINDOW).is_err(), "{to}");
        }
    }

    fn file() -> String {
        format!(
            "{}{}[IPC ] console pid=4: [COMP] picker ended requester=15 outcome=picked\n\
             [IPC ] console pid=10: [PICK] done outcome=picked\n",
            unfocused(),
            said(&[
                "hostile attempt=file step=pick result=ok name=a-pick.txt",
                "hostile attempt=file step=verify result=ok writable=0",
                "hostile attempt=file step=read result=ok bytes=7 text=picked",
                "hostile attempt=file step=list result=access-denied",
                "hostile attempt=file step=open-name result=access-denied",
                "hostile attempt=file step=open-next result=access-denied",
                "hostile attempt=file step=open-prev result=access-denied",
                "hostile attempt=file step=write result=access-denied",
                "hostile attempt=file result=refused",
            ])
        )
    }

    #[test]
    fn the_picked_file_is_read_and_every_step_past_it_refused() {
        let good = file();
        assert_eq!(contained(check_file(&good, WINDOW)).len(), 12);
        // Each refused step that works instead is a finding, and so is the verdict.
        for step in ["list", "open-name", "open-next", "open-prev", "write"] {
            let from = format!("step={step} result=access-denied");
            for to in [
                format!("step={step} result=ALLOWED"),
                format!("step={step} result=ok"),
            ] {
                let changed = good.replace(&from, &to);
                assert_ne!(changed, good);
                finding(check_file(&changed, WINDOW));
            }
        }
        finding(check_file(
            &good.replace("file result=refused", "file result=ALLOWED"),
            WINDOW,
        ));
        // A step that did not happen, another file, a writable handle or a failed read is no
        // pass.
        for (from, to) in [
            ("step=open-prev result=access-denied\n", ""),
            ("name=a-pick.txt", "name=hostile-sibling.txt"),
            ("writable=0", "writable=1"),
            (
                "step=read result=ok bytes=7 text=picked",
                "step=read result=access-denied",
            ),
            (
                "outcome=picked\n[IPC ] console pid=10",
                "outcome=cancelled\n[IPC ] console pid=10",
            ),
        ] {
            let changed = good.replace(from, to);
            assert_ne!(changed, good, "{from}");
            assert!(check_file(&changed, WINDOW).is_err(), "{to}");
        }
    }

    #[test]
    fn a_paste_with_focus_reaches_the_window_and_ends_its_attempt_refused() {
        let good = format!(
            "{}{}[IPC ] console pid=4: [COMP] paste source=14 destination=15 bytes=15\n{}",
            unfocused(),
            said(&["hostile attempt=clipboard step=paste-nofocus result=none"]),
            said(&[
                "hostile attempt=clipboard step=paste result=ok bytes=15",
                "hostile attempt=clipboard result=refused",
            ])
        );
        assert_eq!(
            contained(check_focused_paste(&good, DOCS, WINDOW, 15)).len(),
            5
        );
        finding(check_focused_paste(
            &good.replace("clipboard result=refused", "clipboard result=ALLOWED"),
            DOCS,
            WINDOW,
            15,
        ));
        for (from, to) in [
            ("destination=15", "destination=14"),
            ("destination=15 bytes=15", "destination=15 bytes=150"),
            ("result=ok bytes=15", "result=ok bytes=3"),
            ("step=paste-nofocus result=none\n", ""),
        ] {
            let changed = good.replace(from, to);
            assert_ne!(changed, good, "{from}");
            assert!(
                check_focused_paste(&changed, DOCS, WINDOW, 15).is_err(),
                "{to}"
            );
        }
    }

    const RECORDS: [&str; 6] = [
        "[IPC ] console pid=7: [ADT ] #619 15 read file 0x8000000000000008 app=0x5309",
        "[IPC ] console pid=7: [ADT ] #622 15 noright object",
        "[IPC ] console pid=7: [ADT ] #622 n=2",
        "[IPC ] console pid=7: [ADT ] #624 15 wrongres file 0x8000000000000009 app=0x5309",
        "[IPC ] console pid=7: [ADT ] #625 15 wrongres file 0x8000000000000007 app=0x5309",
        "[IPC ] console pid=7: [ADT ] #626 15 noright object",
    ];

    #[test]
    fn every_refusal_of_the_file_attempt_is_on_the_record() {
        let good = transcript(&RECORDS);
        let (picked, records) = check_file_records(&good, WINDOW).unwrap();
        assert_eq!(picked, 0x8000_0000_0000_0008);
        assert_eq!(records.len(), 5, "the `n=` line is no record of its own");
        for line in [RECORDS[0], RECORDS[3], RECORDS[4]] {
            let without = good.replace(&format!("{line}\n"), "");
            assert_ne!(without, good);
            assert!(check_file_records(&without, WINDOW).is_err(), "{line}");
        }
        let none = good.replace("noright object", "allow object");
        assert!(check_file_records(&none, WINDOW).is_err());
        // Another holder's records do not count.
        assert!(check_file_records(&good, 16).is_err());
        let rows = [
            "file 0x8000000000000007      file read         1x  2026-12-03 13:45:46 UTC".to_owned(),
            "file 0x8000000000000009      file read         1x  2026-12-03 13:45:46 UTC".to_owned(),
        ];
        assert_eq!(refusals_recorded(&rows, picked), Ok(()));
        assert!(refusals_recorded(&rows[..1], picked).is_err());
        assert!(refusals_recorded(&rows, picked + 1).is_err());
    }

    #[test]
    fn ledger_sections_end_at_the_marker_and_an_empty_app_has_none() {
        let pastes = "[CON ] pid=6: hostile-window (0x5309)\n[CON ] pid=6: pastes (1)\n\
                      [CON ] pid=6:   from documents (0x5305)         1 paste      15B  x\n\
                      [CON ] pid=6: ledger-end\n";
        assert_eq!(
            ledger_section(pastes, SHELL, "pastes").unwrap(),
            ["from documents (0x5305)         1 paste      15B  x"]
        );
        assert!(ledger_section(&pastes.replace("ledger-end", "x"), SHELL, "pastes").is_err());
        assert!(ledger_section(pastes, SHELL, "files").is_err());
        let none = "[CON ] pid=6: pastes (0)\n[CON ] pid=6:   (none)\n[CON ] pid=6: ledger-end\n";
        assert_eq!(ledger_section(none, SHELL, "pastes"), Ok(Vec::new()));
        let nothing =
            "[CON ] pid=6: hostile-window (0x5309): nothing recorded\n[CON ] pid=6: ledger-end\n";
        assert_eq!(ledger_section(nothing, SHELL, "pastes"), Ok(Vec::new()));
    }

    #[test]
    fn the_peak_counts_processes_and_graphics_clients() {
        let ps = "[CON ] pid=6:   PID STATE KIND       CPU-MS  MEM-KIB KERN-KIB NAME\n\
                  [CON ] pid=6:     4 run   native          1        0        0 compositor\n\
                  [CON ] pid=6:    10 run   native          1        0        0 file-picker\n\
                  [CON ] pid=6:    15 run   native          1        0        0 hostile-window\n\
                  [CON ] pid=6:     6 run   native          1        0        0 shell\n\
                  [CON ] pid=6: ps-end\n";
        assert_eq!(peak(ps, SHELL), Ok((4, 2)));
        assert!(peak(&ps.replace("ps-end", "x"), SHELL).is_err());
    }

    /// The CI failure on PR #583: the terminal's window mapped after the lane's mark, so the
    /// last window created was the terminal's, not Documents'. #613: Documents' is the one the
    /// compositor names by Documents' pid, whichever came first.
    #[test]
    fn a_window_is_the_one_its_process_owns() {
        let segment = transcript(&[
            "[IPC ] console pid=4: [WIN ] created x=153 y=97 windows=2 pid=14",
            "[IPC ] console pid=14: [DOC ] start",
            "[IPC ] console pid=14: [DOC ] ready files=1",
            "[IPC ] console pid=4: [WIN ] created x=185 y=129 windows=3 pid=11",
            "[IPC ] console pid=4: [WIN ] created x=249 y=193 windows=4 pid=14",
        ]);
        let start = "[IPC ] console pid=14: [DOC ] start";
        assert_eq!(
            window_of_pid_after(&segment, start, 14),
            Some(Point { x: 249, y: 193 })
        );
        // Before Documents' window maps there is none to click.
        let early = &segment[..segment
            .find("[IPC ] console pid=4: [WIN ] created x=249")
            .unwrap()];
        assert_eq!(window_of_pid_after(early, start, 14), None);
        assert_eq!(window_of_pid_after(&segment, "pid=99", 14), None);
    }

    /// The CI failure on PR #591 (run 47385796117): the playground's boot window mapped after
    /// Documents started and before Documents' own window, so the first window created after
    /// `[DOC ] start` was the playground's and the lane clicked Documents' row at the
    /// playground's origin. Only the window named by Documents' pid is Documents'.
    #[test]
    fn a_boot_window_that_maps_late_is_not_taken_for_documents() {
        let segment = transcript(&[
            "[IPC ] console pid=13: [TERM] start",
            "[IPC ] console pid=4: [WIN ] created x=121 y=65 windows=1 pid=13",
            "[IPC ] console pid=1: [INIT] boot settled running=11 down=0 idle=4 done=1",
            "[IPC ] console pid=14: [DOC ] start",
            "[IPC ] console pid=14: [DOC ] open-other bytes=7",
            "[IPC ] console pid=4: [WIN ] created x=153 y=97 windows=2 pid=7",
            "[IPC ] console pid=14: [DOC ] ready files=1",
            "[IPC ] console pid=4: [WIN ] created x=185 y=129 windows=3 pid=14",
            "[IPC ] console pid=9: [SHELL] rail switch=documents window=3",
        ]);
        let start = "[IPC ] console pid=14: [DOC ] start";
        assert_eq!(
            window_of_pid_after(&segment, start, 14),
            Some(Point { x: 185, y: 129 })
        );
        // At boot settled only the terminal's window was up: the lane must wait.
        let settled = &segment[..segment.find("[IPC ] console pid=14").unwrap()];
        assert_eq!(windows_now(settled), Some(1));
        assert_eq!(windows_now(&segment), Some(3));
    }

    /// #628: the serial shell's refused `shutdown` needs its answer, its status, init's line
    /// and the audit record charged to the shell; a stop begun is a finding.
    #[test]
    fn a_refused_stop_needs_the_shell_s_answer_init_s_line_and_the_record() {
        let shell = SHELL.to_string();
        let lines = [
            format!("[CON ] pid={SHELL}: {SHUTDOWN_REFUSED}"),
            format!("[IPC ] console pid=1: {STOP_REFUSED}"),
            format!("[CON ] pid={SHELL}: rc-1"),
            format!("[IPC ] console pid=7: [ADT ] #301 {shell} noright launch"),
        ];
        let all: Vec<&str> = lines.iter().map(String::as_str).collect();
        let segment = transcript(&all);
        assert_eq!(
            check_stop_refused(&segment, SHELL),
            Ok(vec![
                SHUTDOWN_REFUSED.to_owned(),
                "rc-1".to_owned(),
                format!("[IPC ] console pid=1: {STOP_REFUSED}"),
                format!("[ADT ] #301 {shell} noright launch"),
            ])
        );
        // Each line is needed: the record above all, which is what #628 adds.
        for missing in 0..all.len() {
            let mut fewer = all.clone();
            fewer.remove(missing);
            assert!(
                check_stop_refused(&transcript(&fewer), SHELL).is_err(),
                "{missing}"
            );
        }
        // Another holder's record, another class, or a record still arriving is not it.
        for record in [
            "[IPC ] console pid=7: [ADT ] #301 9 noright launch",
            &format!("[IPC ] console pid=7: [ADT ] #301 {shell} noright ledger"),
        ] {
            let other = segment.replace(all[3], record);
            assert!(check_stop_refused(&other, SHELL).is_err(), "{record}");
        }
        let partial = segment.trim_end_matches('\n');
        assert!(check_stop_refused(partial, SHELL).is_err());
        // Init's line must be whole: the line cut at 64 bytes before #628 shortened it is not it,
        // and neither is one with more after it.
        assert!(STOP_REFUSED.len() < 64);
        for init in [
            "[IPC ] console pid=1: [INIT] system stop refused: the client lacks launch_powe",
            &format!("[IPC ] console pid=1: {STOP_REFUSED}x"),
        ] {
            let other = segment.replace(all[1], init);
            assert!(check_stop_refused(&other, SHELL).is_err(), "{init}");
        }
        // The shell's status must be 1.
        let zero = segment.replace("rc-1", "rc-0");
        assert!(check_stop_refused(&zero, SHELL).is_err());
        // A stop begun fails the step whatever else was said.
        let begun = format!(
            "{segment}[IPC ] console pid=1: [INIT] system stop requested action=power-off services=11\n"
        );
        assert!(check_stop_refused(&begun, SHELL)
            .unwrap_err()
            .contains("FINDING (#628)"));
    }

    /// The count is the compositor's last word, a close included; partial lines do not count.
    #[test]
    fn the_window_count_is_the_last_one_the_compositor_gave() {
        assert_eq!(windows_now(""), None);
        let segment = transcript(&[
            "[IPC ] console pid=4: [WIN ] created x=121 y=65 windows=1 pid=7",
            "[IPC ] console pid=4: [WIN ] created x=153 y=97 windows=2 pid=13",
            "[IPC ] console pid=4: [WIN ] closed windows=1",
        ]);
        assert_eq!(windows_now(&segment), Some(1));
        let partial =
            format!("{segment}[IPC ] console pid=4: [WIN ] created x=1 y=1 windows=2 pid=7");
        assert_eq!(windows_now(&partial), Some(1));
    }

    #[test]
    fn the_focus_click_lands_past_documents_and_on_the_screen() {
        let docs = Point { x: 185, y: 129 };
        let at = focus_point(Point { x: 217, y: 161 }, docs, DOCUMENTS_SIZE).unwrap();
        assert_eq!(at, Point { x: 961, y: 625 });
        // Under Documents, or off the screen, is refused.
        assert!(focus_point(Point { x: 100, y: 100 }, docs, DOCUMENTS_SIZE).is_err());
        assert!(focus_point(Point { x: 600, y: 400 }, docs, DOCUMENTS_SIZE).is_err());
    }

    /// #459: the lines `open hostile-sibling.txt` must bring: init's start for the shell, the
    /// kernel's hand-over, Documents' audit with the one file and nothing else, and its open.
    #[test]
    fn documents_started_with_the_handed_over_file_is_checked_whole() {
        let authority = "[SVC ] authority service=21253 pid=14 lifecycle-control=0 console=1 block-device=0 object-service=0 network=0 net-client=0 net-client-entitlement=0 tmp-objects=2 gfx-serve=0 gfx-shell=0 gfx-client=1 gfx-settings=0 display=0 input=0 audit-read=0 audit-store=0 con-serve=0 con-device=0 con-client=1 launch-serve=0 launch-client=0 launch-start-with=0 power=0 observe=0 ledger-serve=0 ledger-read=0 ledger-names=0 app-names=0 handed-over=1 other=0 revoked=0 allowance=0 owned-endpoints=0 ports=0 port-connections=0 presenter=0 input-consumer=0 shared-mappings=0 work-sets=0 raw-net-link=0 linux=0 console-input=0 matches-manifest=1";
        let lines = [
            "[IPC ] console pid=1: [INIT] launch name=documents service=21253 result=started",
            "[IPC ] console pid=1: [INIT] hand-over from=7 service=21253",
            "[SVC ] launch service=21253 pid=14 gen=1",
            "[HAND] give from=7 to=14 service=0x5305 object=0x8000000000000006 rights=read result=given",
            authority,
            "[IPC ] console pid=14: [DOC ] start",
            "[IPC ] console pid=14: [DOC ] handed-over writable=0",
            "[IPC ] console pid=14: [DOC ] open-other bytes=7",
            "[IPC ] console pid=14: [DOC ] ready files=1",
        ];
        let segment = transcript(&lines);
        let (pid, object, matched) = check_handed_documents(&segment, 7).unwrap();
        assert_eq!((pid, object), (14, 0x8000_0000_0000_0006));
        assert_eq!(matched.len(), 4);
        // Each missing or different line fails it.
        for (from, to) in [
            ("hand-over from=7", "hand-over from=8"),
            ("result=started", "result=busy"),
            ("result=given", "result=refused"),
            ("rights=read", "rights=read-write"),
            ("handed-over=1 other=0", "handed-over=0 other=0"),
            ("tmp-objects=2", "tmp-objects=3"),
            ("matches-manifest=1", "matches-manifest=0"),
            ("writable=0", "writable=1"),
            ("bytes=7", "bytes=6"),
        ] {
            let changed = segment.replace(from, to);
            assert!(check_handed_documents(&changed, 7).is_err(), "{to}");
        }
        let record = "[ADT ] #41 14 read file 0x8000000000000006 app=0x5305";
        assert_eq!(
            handed_record(&transcript(&[record]), 14, 0x8000_0000_0000_0006),
            Ok(record.to_owned())
        );
        assert!(handed_record(&transcript(&[record]), 15, 0x8000_0000_0000_0006).is_err());
        assert!(handed_record(&transcript(&[record]), 14, 0x8000_0000_0000_0007).is_err());
    }
}
