//! `cargo xtask test-system-terminal` (#311): the terminal window on the system image's desktop,
//! driven over QMP and COM1 on the hooks build, with `opt/clean-slate/desktop=q1` (the default desktop) on a
//! modern-only VirtIO-GPU.
//!
//! 1. **Boot**: init settles with its ten rows, the terminal's shell holds a console session
//!    record and the terminal a front-end one, and the terminal attaches and reports ready.
//! 2. **Focus**: the terminal opens behind the playground, which keeps focus, so a click on
//!    the part of its content the playground does not cover raises and focuses it, closed loop on the compositor's
//!    `[INPT] pointer settled` and `[INPT] button` lines as in `test-system-desktop`.
//! 3. **Type**: `echo hello` and Enter, one key per command. The shell's answer must come
//!    back through the console session, which still logs it on serial under the shell's pid,
//!    and the terminal's rows must have changed on screen.
//! 4. **Serial shell**: COM1 still reaches the serial shell, whose input the session never sees.
//! 5. **Rail** (#237): the shell listed both launchable rows from init's launcher port. A click
//!    on the rail's Playground slot focuses the playground's window, and one on the Terminal
//!    slot brings the terminal back, each closed loop on the shell's `[SHELL] rail switch=` line.
//! 6. **Terminal fault** (#358, the hooks build's Ctrl-T): the terminal faults and its shell
//!    reads the session's hang-up and exits; init starts both again under their restart
//!    policies, the other rows keep their pids, the resources return to the baseline, and
//!    `echo hello` typed into the new window comes back from the new shell (a fresh session).
//! 7. **Terminal shell fault** (Ctrl-W): only the shell restarts; the terminal keeps its pid
//!    and window, and the new shell answers through it.
//! 8. **Console service fault** (Ctrl-X) with the terminal attached: the console service
//!    restarts, the terminal exits `console-gone` and its shell hangs up rather than reading the
//!    serial line; both come back on the new service's port, the new session's output reaches
//!    the new window, and COM1 still reaches the serial shell, from its own pid.
//! 9. **Playground console stream** (#368): the playground kept its pid through the console
//!    restart; the kernel reissued its console record on the new port, and once a rail click
//!    wakes it the playground connects again and writes through the new service.

use std::time::Duration;

use clean_slate_graphics::{Point, Rect, Size};
use clean_slate_ui::QualityTier;

use crate::guest_reboot::KERNEL_BOOT_BANNER;
use crate::m10_desktop_lane::motion_chunks;
use crate::m10_desktop_visual::{
    center, cursor, rail_item, region_changed, sized_window_origin, OUTPUT,
};
use crate::qmp::image::Screenshot;
use crate::qmp::{InputAction, MouseButton, QCode};
use crate::system_boot::{
    desktop_qemu_args_for, desktop_qemu_args_with, ensure_data_disk, field, number,
    start_shell_fixture_peer, system_vm_config, DesktopProfile,
};
use crate::system_desktop::{whole_line, GIVE_UP_LINES, SETTLED_TERMINAL_DESKTOP};
use crate::system_desktop_faults::Session;
use crate::system_packages::{
    check_app_record as installed_record, package_sha256, seed_home_files,
};
use crate::system_shell::lines;
use crate::{workspace_root, xtask_artifact_root, VmLaunchConfig, XtaskError};

pub(crate) const HOOKS_FEATURE: &str = "system-test-hooks";
const LANE_TIMEOUT: Duration = Duration::from_secs(600);
const STEP_TIMEOUT: Duration = Duration::from_secs(60);
const ARTIFACTS: &str = "system-terminal";
const SERIAL_LOG: &str = "system-terminal/serial.log";
/// A terminal exit is expected only at the console fault, so it is checked per step.
const FORBIDDEN: [&str; 3] = [
    GIVE_UP_LINES[0],
    GIVE_UP_LINES[1],
    "[SHELL] launcher unavailable",
];
const TERMINAL_EXIT: &str = "[TERM] exit";

const COMPOSITOR: u32 = 0x5300;
const DESKTOP_SHELL: u32 = 0x5301;
const APP: u32 = 0x5302;
const TERMINAL: u32 = 0x5303;
const SERIAL_SHELL: u32 = 0x5400;
const TERMINAL_SHELL: u32 = 0x5401;
const CONSOLE: u32 = 0x5600;
/// The hooks build's fault bytes (`kernel/src/service/system_test_hooks.rs`).
const TERMINAL_FAULT: &[u8] = b"\x14";
const TERMINAL_SHELL_FAULT: &[u8] = b"\x17";
const CONSOLE_FAULT: &[u8] = b"\x18";
/// `[SVC ] launch` lines per row over the run: the terminal at boot and after the terminal and
/// console faults, its shell after each of the three faults, the console service after its
/// fault, and every other row once.
const LAUNCHES: [(u32, usize); 7] = [
    (COMPOSITOR, 1),
    (DESKTOP_SHELL, 1),
    (APP, 1),
    (SERIAL_SHELL, 1),
    (CONSOLE, 2),
    (TERMINAL, 3),
    (TERMINAL_SHELL, 4),
];
const TERMINAL_PROFILE: &str = "[INIT] boot profile=desktop tier=Q1 terminal=on";

/// Where a starting compositor puts the pointer: the middle of the output.
pub(crate) const START: Point = Point {
    x: OUTPUT.width as i32 / 2,
    y: OUTPUT.height as i32 / 2,
};
/// See `test-system-desktop`: four PS/2 packets always fit the device's queue.
const PACKETS_PER_BATCH: usize = 4;
const SETTLE_WAIT: Duration = Duration::from_secs(10);
const EDGE_WAIT: Duration = Duration::from_secs(30);
const SETTLED: &str = "[INPT] pointer settled ";
/// Between key taps: the keyboard's queue is not the bottleneck, the guest's input path is.
const KEY_PACE: Duration = Duration::from_millis(150);

/// `echo hello-$$`, then Enter: one key per entry, shifted when its flag is set. The shell
/// that reads the line expands `$$` to its own pid, so the answer names the shell whatever
/// process prints it (this BusyBox runs `echo` as a child).
const TYPED: [(QCode, bool); 14] = [
    (QCode::E, false),
    (QCode::C, false),
    (QCode::H, false),
    (QCode::O, false),
    (QCode::SPC, false),
    (QCode::H, false),
    (QCode::E, false),
    (QCode::L, false),
    (QCode::L, false),
    (QCode::O, false),
    (QCode::MINUS, false),
    (QCode::N4, true),
    (QCode::N4, true),
    (QCode::RET, false),
];
const ANSWER: &str = "hello-";

/// The keys that type `text` on a US layout, then Enter: lowercase letters, digits, space,
/// `-`, `.`, `/`, `:`, `$` and `>` (#391's and #390's command lines).
pub(crate) fn text_keys(text: &str) -> Vec<(QCode, bool)> {
    const LETTERS: [QCode; 26] = [
        QCode::A,
        QCode::B,
        QCode::C,
        QCode::D,
        QCode::E,
        QCode::F,
        QCode::G,
        QCode::H,
        QCode::I,
        QCode::J,
        QCode::K,
        QCode::L,
        QCode::M,
        QCode::N,
        QCode::O,
        QCode::P,
        QCode::Q,
        QCode::R,
        QCode::S,
        QCode::T,
        QCode::U,
        QCode::V,
        QCode::W,
        QCode::X,
        QCode::Y,
        QCode::Z,
    ];
    const DIGITS: [QCode; 10] = [
        QCode::N0,
        QCode::N1,
        QCode::N2,
        QCode::N3,
        QCode::N4,
        QCode::N5,
        QCode::N6,
        QCode::N7,
        QCode::N8,
        QCode::N9,
    ];
    let mut keys: Vec<(QCode, bool)> = text
        .bytes()
        .map(|byte| match byte {
            b'a'..=b'z' => (LETTERS[usize::from(byte - b'a')], false),
            b'A'..=b'Z' => (LETTERS[usize::from(byte - b'A')], true),
            b'0'..=b'9' => (DIGITS[usize::from(byte - b'0')], false),
            b' ' => (QCode::SPC, false),
            b'-' => (QCode::MINUS, false),
            b'.' => (QCode::DOT, false),
            b'/' => (QCode::SLASH, false),
            b':' => (QCode::SEMICOLON, true),
            b'$' => (QCode::N4, true),
            b'>' => (QCode::DOT, true),
            other => panic!("no key for {:?}", char::from(other)),
        })
        .collect();
    keys.push((QCode::RET, false));
    keys
}

/// #391: what the native shell lane types after `echo`, and the line each must print: a
/// name the fixture's resolver answers, and its HTTP endpoint's known body.
const NATIVE_COMMANDS: [(&str, &str, &str); 2] = [
    (
        "resolve",
        "resolve m7.fixture.test",
        "m7.fixture.test 10.77.0.50",
    ),
    (
        "fetch",
        "fetch http://m7.fixture.test:4001/",
        "M9-FIXTURE-HTTP",
    ),
];

/// One typed key, with shift held around it when `shifted`.
pub(crate) fn key_actions(qcode: QCode, shifted: bool) -> Vec<InputAction> {
    let mut actions = Vec::with_capacity(4);
    if shifted {
        actions.push(InputAction::Key {
            qcode: QCode::SHIFT,
            down: true,
        });
    }
    actions.extend(InputAction::tap(qcode));
    if shifted {
        actions.push(InputAction::Key {
            qcode: QCode::SHIFT,
            down: false,
        });
    }
    actions
}

/// The shell's listing of init's launchable rows: the playground, the terminal, the task
/// monitor (#380) and Documents (#415).
const LISTED: &str = "[SHELL] launcher listed=5";
/// Rail slots in the order init lists its rows (manifest order).
const RAIL: [(usize, &str); 2] = [(0, "playground"), (1, "terminal")];

/// The live terminal rows, and the console service they go through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Terminal {
    terminal_pid: u64,
    shell_pid: u64,
    console_pid: u64,
}

pub(crate) fn launched_pid(segment: &str, service: u32) -> Result<u64, String> {
    let (_, rest) = whole_line(segment, &format!("[SVC ] launch service={service} "))
        .ok_or_else(|| format!("service {service} has not launched"))?;
    number(&format!(" {rest}"), "pid")
}

/// The terminal boot: the profile, ten rows settled, the two console grants with their rights,
/// and the terminal attached and ready.
fn check_boot(segment: &str) -> Result<Terminal, String> {
    if !segment.contains(TERMINAL_PROFILE) {
        return Err(format!("no {TERMINAL_PROFILE:?}"));
    }
    if !segment.contains(SETTLED_TERMINAL_DESKTOP) {
        return Err(format!(
            "init has not settled: no {SETTLED_TERMINAL_DESKTOP:?}"
        ));
    }
    let terminal_pid = launched_pid(segment, TERMINAL)?;
    let shell_pid = launched_pid(segment, TERMINAL_SHELL)?;
    let console_pid = launched_pid(segment, CONSOLE)?;
    check_session_grants(segment, shell_pid, terminal_pid, None)?;
    check_attached(segment, terminal_pid)?;
    if !segment.contains(LISTED) {
        return Err(format!("no {LISTED:?}"));
    }
    for (service, pid) in [(TERMINAL, terminal_pid), (TERMINAL_SHELL, shell_pid)] {
        check_audit(segment, service, pid)?;
    }
    baseline_counts(segment)?;
    Ok(Terminal {
        terminal_pid,
        shell_pid,
        console_pid,
    })
}

/// The shell's session record and the terminal's front-end one, on the console port; on
/// `generation` when it is given.
fn check_session_grants(
    segment: &str,
    shell_pid: u64,
    terminal_pid: u64,
    generation: Option<&str>,
) -> Result<(), String> {
    for (pid, rights) in [
        (shell_pid, "connect|session"),
        (terminal_pid, "connect|attach"),
    ] {
        let prefix = format!("[CONS] authority granted pid={pid} port={CONSOLE}:");
        let (_, rest) = whole_line(segment, &prefix).ok_or_else(|| format!("no {prefix:?}"))?;
        if field(&format!(" {rest}"), "rights") != Some(rights) {
            return Err(format!(
                "pid={pid} console grant {rest:?}, expected rights={rights}"
            ));
        }
        if let Some(generation) = generation {
            if rest.split_whitespace().next() != Some(generation) {
                return Err(format!(
                    "pid={pid} console grant {rest:?} does not name the live port {CONSOLE}:{generation}"
                ));
            }
        }
    }
    Ok(())
}

fn check_attached(segment: &str, terminal_pid: u64) -> Result<(), String> {
    for line in ["[TERM] attached", "[TERM] ready text=on"] {
        let want = format!("[IPC ] console pid={terminal_pid}: {line}");
        if !lines(segment).any(|l| l.starts_with(&want)) {
            return Err(format!("no {want:?}"));
        }
    }
    Ok(())
}

pub(crate) fn check_audit(segment: &str, service: u32, pid: u64) -> Result<(), String> {
    let prefix = format!("[SVC ] authority service={service} pid={pid} ");
    let (_, rest) = whole_line(segment, &prefix).ok_or_else(|| format!("no {prefix:?}"))?;
    if !rest.ends_with("matches-manifest=1") {
        return Err(format!("service {service} launch audit {rest:?}"));
    }
    Ok(())
}

/// The hooks build faulted `name`'s live instance `pid`: armed, a user page fault, and the
/// kernel reaped it with no residue.
fn check_faulted(segment: &str, name: &str, service: u32, pid: u64) -> Result<(), String> {
    for want in [
        format!("[HOOK] {name} fault armed pid={pid} "),
        format!("[PROC] fault pid={pid} vector=14 "),
        format!("[SVC ] reaped service={service} pid={pid} residue=0"),
    ] {
        if !segment.contains(&want) {
            return Err(format!("{name} fault: no {want:?}"));
        }
    }
    Ok(())
}

/// `service` launched again under a new pid that passed its launch audit; returns the pid.
fn check_relaunched(segment: &str, service: u32, before: u64) -> Result<u64, String> {
    let pid = launched_pid(segment, service)?;
    if pid == before {
        return Err(format!("service {service} relaunched as its old pid={pid}"));
    }
    check_audit(segment, service, pid)?;
    Ok(pid)
}

/// None of `services` launched in `segment`.
fn check_kept(segment: &str, services: &[u32]) -> Result<(), String> {
    for service in services {
        if let Some((_, rest)) = whole_line(segment, &format!("[SVC ] launch service={service} ")) {
            return Err(format!(
                "service {service} should have kept running but launched {rest:?}"
            ));
        }
    }
    Ok(())
}

/// The hooks build's resource snapshot after `label`'s restart matched the baseline, and init
/// settled with its ten rows after it.
fn check_back_to_baseline(segment: &str, label: &str) -> Result<(), String> {
    let compare = format!("[RSRC] compare after={label} baseline=");
    let (at, outcome) =
        whole_line(segment, &compare).ok_or_else(|| format!("residue: no {compare:?}"))?;
    if outcome != "match" {
        return Err(format!(
            "residue after the {label}: the snapshot does not match the baseline ({outcome})"
        ));
    }
    if !segment[..at].contains(SETTLED_TERMINAL_DESKTOP) {
        return Err(format!(
            "init has not settled again: no {SETTLED_TERMINAL_DESKTOP:?}"
        ));
    }
    Ok(())
}

/// Ctrl-T: the terminal faults, its shell reads the session's hang-up and exits, and both come
/// back under their restart policies with a fresh session; nothing else restarts.
fn check_terminal_fault(segment: &str, before: Terminal) -> Result<Terminal, String> {
    check_faulted(segment, "terminal", TERMINAL, before.terminal_pid)?;
    let hung_up = format!(
        "[IPC ] console pid={}: [NSH ] exit reason=",
        before.shell_pid
    );
    if !segment.contains(&hung_up) {
        return Err(format!(
            "the terminal's shell pid={} did not exit when its front end went: no {hung_up:?}",
            before.shell_pid
        ));
    }
    let terminal_pid = check_relaunched(segment, TERMINAL, before.terminal_pid)?;
    let shell_pid = check_relaunched(segment, TERMINAL_SHELL, before.shell_pid)?;
    check_session_grants(segment, shell_pid, terminal_pid, None)?;
    check_attached(segment, terminal_pid)?;
    check_kept(
        segment,
        &[COMPOSITOR, DESKTOP_SHELL, APP, CONSOLE, SERIAL_SHELL],
    )?;
    check_back_to_baseline(segment, "terminal-restart")?;
    Ok(Terminal {
        terminal_pid,
        shell_pid,
        ..before
    })
}

/// Ctrl-W: only the terminal's shell restarts; the terminal keeps its pid and its window.
fn check_terminal_shell_fault(segment: &str, before: Terminal) -> Result<Terminal, String> {
    check_faulted(segment, "terminal-shell", TERMINAL_SHELL, before.shell_pid)?;
    let shell_pid = check_relaunched(segment, TERMINAL_SHELL, before.shell_pid)?;
    check_session_grants(segment, shell_pid, before.terminal_pid, None).or_else(|reason| {
        // The terminal's grant is from its launch, before this segment.
        if reason.contains(&format!("pid={}", before.terminal_pid)) {
            Ok(())
        } else {
            Err(reason)
        }
    })?;
    if let Some(line) = lines(segment).find(|line| line.contains(TERMINAL_EXIT)) {
        return Err(format!(
            "the terminal exited at its shell's fault: {line:?}"
        ));
    }
    check_kept(
        segment,
        &[
            COMPOSITOR,
            DESKTOP_SHELL,
            APP,
            CONSOLE,
            SERIAL_SHELL,
            TERMINAL,
        ],
    )?;
    check_back_to_baseline(segment, "terminal-shell-restart")?;
    Ok(Terminal {
        shell_pid,
        ..before
    })
}

/// The hooks build's `[RSRC] baseline` counts, after the five desktop pids.
fn baseline_counts(segment: &str) -> Result<String, String> {
    let (_, rest) =
        whole_line(segment, "[RSRC] baseline ").ok_or("no complete \"[RSRC] baseline\" line")?;
    counts_after_pids(rest)
}

fn counts_after_pids(rest: &str) -> Result<String, String> {
    let (_, counts) = rest
        .split_once(" terminal-shell=")
        .and_then(|(_, rest)| rest.split_once(' '))
        .ok_or_else(|| format!("no terminal pids in the snapshot {rest:?}"))?;
    Ok(counts.to_owned())
}

/// The snapshot after the console service's restart is the baseline less the streams that
/// ended with the old service and are not connected again yet: the serial shell's unless its
/// `console reconnected` line came before the snapshot (#392: the native serial shell connects
/// again on its own, retrying until the new service takes it), and the playground's (`app_pid`) unless its `reopened` line came before the snapshot
/// (#368: the kernel's reissue revoked the record its dead connection was made with, which
/// ends that connection, and the playground connects again only when an event wakes it).
/// A serial shell not back yet also holds one more work set: `nsh` creates one to sleep between
/// its connect attempts and destroys it once connected (`reconnect` in `nsh/src/bin/nsh.rs`,
/// #505). The snapshot is taken at the first quiescence after the terminal's rows are ready,
/// which can fall inside one of those sleeps.
/// Every other count must match.
/// The native serial shell's line once its stream is on the restarted console service.
const SERIAL_SHELL_RECONNECTED: &str = "[NSH ] console reconnected";

fn check_console_residue(
    segment: &str,
    rows: Terminal,
    app_pid: u64,
    baseline: &str,
) -> Result<(), String> {
    const SNAPSHOT: &str = "[RSRC] snapshot ";
    let wanted_pids = format!(
        " terminal={} terminal-shell={} ",
        rows.terminal_pid, rows.shell_pid
    );
    let complete = segment.rfind('\n').map_or("", |end| &segment[..=end]);
    let (snapshot_at, rest) = complete
        .match_indices(SNAPSHOT)
        .map(|(at, _)| {
            let rest = &complete[at + SNAPSHOT.len()..];
            (at, &rest[..rest.find('\n').unwrap_or(rest.len())])
        })
        .find(|(_, rest)| rest.contains(&wanted_pids))
        .ok_or_else(|| format!("residue: no snapshot with{wanted_pids}"))?;
    let reopened = format!("[CON ] pid={app_pid}: {APP_CONSOLE_REOPENED}");
    let app_back = complete[..snapshot_at].contains(&reopened);
    let shell_back = complete[..snapshot_at].contains(SERIAL_SHELL_RECONNECTED);
    let ended = u64::from(!app_back) + u64::from(!shell_back);
    let counts = counts_after_pids(rest)?;
    let fields = |text: &str| -> Vec<(String, String)> {
        text.split_whitespace()
            .filter_map(|token| token.split_once('='))
            .map(|(key, value)| (key.to_owned(), value.to_owned()))
            .collect()
    };
    let (now, then) = (fields(&counts), fields(baseline));
    if now.len() != then.len() {
        return Err(format!(
            "residue: snapshot {counts:?}, baseline {baseline:?}"
        ));
    }
    for ((key, value), (base_key, base_value)) in now.iter().zip(&then) {
        let base = || base_value.parse::<u64>().ok();
        let want = match key.as_str() {
            "conns" => base()
                .and_then(|conns| conns.checked_sub(ended))
                .map(|conns| conns.to_string()),
            "ws" => base().map(|sets| (sets + u64::from(!shell_back)).to_string()),
            _ => Some(base_value.clone()),
        };
        if key != base_key || Some(value) != want.as_ref() {
            return Err(format!(
                "residue after the console restart: {key}={value}, expected {base_key}={} (baseline {baseline:?}, less {ended} stream(s) not yet connected again{}{}{})",
                want.unwrap_or_default(),
                if shell_back { "" } else { ": the serial shell's" },
                if app_back { "" } else { ", the playground's" },
                if shell_back {
                    ""
                } else {
                    "; plus the serial shell's reconnect work set"
                }
            ));
        }
    }
    Ok(())
}

/// Ctrl-X with the terminal attached: the console service restarts; the terminal exits
/// `console-gone` and its shell hangs up instead of reading the serial line; both come back
/// once the new service is ready, holding records on its port.
fn check_console_fault(
    segment: &str,
    before: Terminal,
    app_pid: u64,
    baseline: &str,
) -> Result<Terminal, String> {
    check_faulted(segment, "console", CONSOLE, before.console_pid)?;
    let exit = format!(
        "[IPC ] console pid={}: [TERM] exit reason=console-gone",
        before.terminal_pid
    );
    if !segment.contains(&exit) {
        return Err(format!(
            "the terminal did not exit console-gone: no {exit:?}"
        ));
    }
    let reaped = format!(
        "[SVC ] reaped service={TERMINAL} pid={} residue=0",
        before.terminal_pid
    );
    if !segment.contains(&reaped) {
        return Err(format!("no {reaped:?}"));
    }
    let hung_up = format!(
        "[IPC ] console pid={}: [NSH ] exit reason=",
        before.shell_pid
    );
    if !segment.contains(&hung_up) {
        return Err(format!(
            "the terminal's shell pid={} did not hang up when the console service went: no {hung_up:?}",
            before.shell_pid
        ));
    }
    let console_pid = check_relaunched(segment, CONSOLE, before.console_pid)?;
    let serve = format!("[CONS] authority granted pid={console_pid} port={CONSOLE}:");
    let (_, rest) = whole_line(segment, &serve).ok_or_else(|| format!("no {serve:?}"))?;
    let generation = rest
        .split_whitespace()
        .next()
        .ok_or_else(|| format!("console port grant {rest:?}"))?
        .to_owned();
    let ready = segment
        .find(&format!(
            "[SVC ] ready service={CONSOLE} pid={console_pid} "
        ))
        .ok_or_else(|| format!("the new console service pid={console_pid} is not ready"))?;
    let terminal_pid = check_relaunched(segment, TERMINAL, before.terminal_pid)?;
    let shell_pid = check_relaunched(segment, TERMINAL_SHELL, before.shell_pid)?;
    for (service, pid) in [(TERMINAL, terminal_pid), (TERMINAL_SHELL, shell_pid)] {
        let launch = format!("[SVC ] launch service={service} pid={pid} ");
        if segment.find(&launch).is_none_or(|at| at < ready) {
            return Err(format!(
                "order: service {service} launched before the new console service was ready"
            ));
        }
    }
    check_session_grants(segment, shell_pid, terminal_pid, Some(&generation))?;
    check_attached(segment, terminal_pid)?;
    check_kept(segment, &[COMPOSITOR, DESKTOP_SHELL, APP, SERIAL_SHELL])?;
    let rows = Terminal {
        terminal_pid,
        shell_pid,
        console_pid,
    };
    check_console_residue(segment, rows, app_pid, baseline)?;
    let settled = segment
        .rfind(SETTLED_TERMINAL_DESKTOP)
        .ok_or_else(|| format!("init has not settled again: no {SETTLED_TERMINAL_DESKTOP:?}"))?;
    if segment
        .find(&format!(
            "[SVC ] ready service={TERMINAL} pid={terminal_pid} "
        ))
        .is_none_or(|at| at > settled)
    {
        return Err(format!(
            "init has not settled again after the terminal pid={terminal_pid} was ready"
        ));
    }
    Ok(rows)
}

/// What the playground writes once it has connected its console stream again (#368).
const APP_CONSOLE_REOPENED: &str = "playground: console stream reopened";

/// Since the console fault: the kernel reissued the playground's console record on the new
/// service's port (named by its grant line), and then the playground, from its unchanged
/// pid, wrote a line through a stream on that service, on a line of its own.
fn check_app_console_reopened(segment: &str, app_pid: u64, console_pid: u64) -> Result<(), String> {
    let serve = format!("[CONS] authority granted pid={console_pid} port={CONSOLE}:");
    let (granted_at, rest) = whole_line(segment, &serve).ok_or_else(|| format!("no {serve:?}"))?;
    let generation = rest
        .split_whitespace()
        .next()
        .ok_or_else(|| format!("console port grant {rest:?}"))?;
    let reissued = format!("[CONS] client reissued holder={app_pid} port={CONSOLE}:{generation}\n");
    let reissued_at = segment.find(&reissued).ok_or_else(|| {
        format!("the playground's console record was not reissued: no {reissued:?}")
    })?;
    if reissued_at < granted_at {
        return Err("the playground's console record was reissued before the new port".to_owned());
    }
    let line = format!("[CON ] pid={app_pid}: {APP_CONSOLE_REOPENED}");
    let written_at = segment
        .match_indices(&line)
        .map(|(at, _)| at)
        .find(|&at| {
            (at == 0 || segment[..at].ends_with('\n'))
                && segment[at + line.len()..].starts_with(['\n', '\r'])
        })
        .ok_or_else(|| format!("no line {line:?} from the playground's console stream"))?;
    if written_at < reissued_at {
        return Err("the playground wrote before its record was reissued".to_owned());
    }
    Ok(())
}

/// The newline-terminated lines of `segment`: a line still arriving does not count.
pub(crate) fn whole_lines(segment: &str) -> impl Iterator<Item = &str> {
    let end = segment.rfind('\n').map_or(0, |at| at + 1);
    lines(&segment[..end])
}

/// The default desktop's windows at boot: the terminal's and the playground's. Init's settled
/// line does not wait for them: each app reports ready before its window maps, and on a slow
/// guest the playground's window has mapped after a Documents started later (CI run
/// 47385796117, #459). Every lane that reads a window position boots this desktop (none boots
/// `q1-bare`, whose one boot window is the playground's).
pub(crate) const DESKTOP_BOOT_WINDOWS: u64 = 2;

/// Where the compositor put the window of the process that the line containing `after` names:
/// the first `[WIN ] created x= y= windows=N` after that line (whole lines only) with `N` above
/// `existing`, the windows already there before the process could create one. Neither the
/// first window created after the line nor the last one is enough: a window another app
/// creates late (the terminal's or the playground's, on a slow guest) can map in between, and
/// its origin is not the process's. Its count is `existing` or less, since the lane waited for
/// it ([`wait_boot_windows`]) before starting the process. A window that closes in between
/// lowers the count, so `existing` leaves it out: a terminal restarted after its fault counts
/// the windows other than its old one.
pub(crate) fn window_created_after(segment: &str, after: &str, existing: u64) -> Option<Point> {
    let at = segment.find(after)?;
    whole_lines(&segment[at..])
        .filter_map(|line| line.find("[WIN ] created ").map(|at| &line[at..]))
        .find_map(|line| {
            if number(line, "windows").ok()? <= existing {
                return None;
            }
            Some(Point {
                x: number(line, "x").ok()? as i32,
                y: number(line, "y").ok()? as i32,
            })
        })
}

/// [`window_created_after`] the launch line of `service`'s instance `pid`.
pub(crate) fn launched_window(
    segment: &str,
    service: u32,
    pid: u64,
    existing: u64,
) -> Option<Point> {
    window_created_after(
        segment,
        &format!("[SVC ] launch service={service} pid={pid} "),
        existing,
    )
}

/// How many windows the compositor said it had in its last `[WIN ] created` or `[WIN ] closed`
/// line (whole lines only), if it said any.
pub(crate) fn windows_now(segment: &str) -> Option<u64> {
    whole_lines(segment)
        .filter_map(|line| {
            line.find("[WIN ] created ")
                .or_else(|| line.find("[WIN ] closed "))
                .map(|at| &line[at..])
        })
        .filter_map(|line| number(line, "windows").ok())
        .last()
}

/// `transcript` from the last kernel boot banner on: the boot the guest is in. A lane that
/// restarts the machine in one session (`test-system-text`) counts the second boot's windows
/// from none, not from the first boot's.
pub(crate) fn this_boot(transcript: &str) -> &str {
    let banner = String::from_utf8_lossy(KERNEL_BOOT_BANNER);
    transcript
        .rfind(banner.as_ref())
        .map_or(transcript, |at| &transcript[at..])
}

/// Waits, on the whole transcript of the boot the guest is in ([`this_boot`]), until the
/// compositor has created the desktop's boot windows ([`DESKTOP_BOOT_WINDOWS`]), so an app the
/// lane starts next is not taken for one of them and does not open under one that maps later.
/// The mark is left where it was.
pub(crate) fn wait_boot_windows(session: &mut Session, tag: &str) -> Result<(), XtaskError> {
    let mark = session.offset();
    session.mark_at(0);
    let windows = session.wait("desktop windows", STEP_TIMEOUT, &mut boot_windows_up)?;
    session.mark_at(mark);
    println!("\n[{tag}] the desktop's boot windows are up: windows={windows}");
    Ok(())
}

/// [`wait_boot_windows`]'s check on the whole transcript: the window count now, once the
/// boot the guest is in has at least [`DESKTOP_BOOT_WINDOWS`].
fn boot_windows_up(transcript: &str) -> Result<u64, String> {
    match windows_now(this_boot(transcript)) {
        Some(windows) if windows >= DESKTOP_BOOT_WINDOWS => Ok(windows),
        other => Err(format!(
            "the compositor has {} of the desktop's {DESKTOP_BOOT_WINDOWS} boot windows",
            other.unwrap_or(0)
        )),
    }
}

/// The first `[WIN ] created x= y= windows=N pid=P` line with `P` equal to `pid`, after the line
/// `after` (whole lines only): the window the compositor made for that process, whatever the
/// order the other apps' windows came in. The compositor names each window's client by its
/// kernel-stamped pid, which is the pid of the process's launch line.
pub(crate) fn window_of_pid_after(segment: &str, after: &str, pid: u64) -> Option<Point> {
    let at = segment.find(after)?;
    whole_lines(&segment[at..])
        .filter_map(|line| line.find("[WIN ] created ").map(|at| &line[at..]))
        .find_map(|line| {
            if number(line, "pid").ok()? != pid {
                return None;
            }
            Some(Point {
                x: number(line, "x").ok()? as i32,
                y: number(line, "y").ok()? as i32,
            })
        })
}

/// The window of the terminal instance `terminal_pid`, from its launch line on: the boot
/// terminal's, or the one relaunched after a fault.
fn terminal_window(segment: &str, terminal_pid: u64) -> Option<Point> {
    window_of_pid_after(
        segment,
        &format!("[SVC ] launch service={TERMINAL} pid={terminal_pid} "),
        terminal_pid,
    )
}

/// `[SVC ] launch` lines per row, as [`LAUNCHES`] wants them, and the one terminal exit.
fn check_whole(transcript: &str) -> Result<(), String> {
    for (service, want) in LAUNCHES {
        let prefix = format!("[SVC ] launch service={service} ");
        let count = lines(transcript)
            .filter(|line| line.contains(&prefix))
            .count();
        if count != want {
            return Err(format!(
                "service {service} launched {count} times, expected {want}"
            ));
        }
    }
    let exits: Vec<&str> = lines(transcript)
        .filter(|line| line.contains(TERMINAL_EXIT))
        .collect();
    if exits.len() != 1 || !exits[0].ends_with("[TERM] exit reason=console-gone") {
        return Err(format!(
            "expected one terminal exit, console-gone at the console fault: {exits:?}"
        ));
    }
    Ok(())
}

/// The answer to `echo hello-$$` typed into the terminal: `hello-<pid>` on a `[CON ]` line,
/// through the session and logged on serial, with the pid of the terminal's shell, which
/// expanded `$$` (the `echo` child that prints it is not named: the kernel logs only the first
/// few Linux pids).
fn answered(segment: &str, shell_pid: u64) -> Result<(), String> {
    answered_with(segment, &format!("{ANSWER}{shell_pid}")).map_err(|reason| {
        format!("{reason}: the terminal's shell pid={shell_pid} has not answered")
    })
}

/// `answer` on a `[CON ]` line, alone or after the prompt.
pub(crate) fn answered_with(segment: &str, answer: &str) -> Result<(), String> {
    let found = lines(segment)
        .filter_map(|line| line.find("[CON ] pid=").map(|at| &line[at..]))
        .filter_map(|rest| rest.split_once(": ").map(|(_, text)| text.trim_end()))
        .any(|text| text == answer || text.ends_with(&format!(" {answer}")));
    if found {
        Ok(())
    } else {
        Err(format!("no [CON ] {answer:?} line"))
    }
}

/// The shell's `[SHELL] rail switch=<name> window=<n>` line, with a nonzero handle.
pub(crate) fn switched(segment: &str, name: &str) -> Result<(), String> {
    let prefix = format!("[SHELL] rail switch={name} ");
    let (_, rest) = whole_line(segment, &prefix).ok_or_else(|| format!("no {prefix:?}"))?;
    match number(&format!(" {rest}"), "window") {
        Ok(handle) if handle != 0 => Ok(()),
        _ => Err(format!("rail switch to {name} names no window: {rest:?}")),
    }
}

fn last_settled(segment: &str) -> Option<Point> {
    let complete = segment.rfind('\n').map_or("", |end| &segment[..=end]);
    lines(complete)
        .filter_map(|line| line.find(SETTLED).map(|at| &line[at..]))
        .filter_map(|line| {
            Some(Point {
                x: number(line, "x").ok()? as i32,
                y: number(line, "y").ok()? as i32,
            })
        })
        .last()
}

/// A QMP and COM1 driven lane: the session, and where the pointer is.
pub(crate) struct Lane {
    pub(crate) session: Session,
    pub(crate) pointer: Point,
    /// The directory under the xtask artifacts its screendumps go to.
    pub(crate) artifacts: &'static str,
}

impl Lane {
    /// Moves the pointer to `target` in batches, each waited on until the compositor reports
    /// it settled where the batch should have left it. A batch that settles elsewhere is
    /// corrected from where the guest says it is.
    pub(crate) fn move_to(&mut self, target: Point) -> Result<(), XtaskError> {
        for _ in 0..4 {
            let delta = Point {
                x: target.x - self.pointer.x,
                y: target.y - self.pointer.y,
            };
            if delta == (Point { x: 0, y: 0 }) {
                return Ok(());
            }
            let mut expected = self.pointer;
            let mut off_course = false;
            for batch in motion_chunks(delta).chunks(PACKETS_PER_BATCH) {
                self.session.mark();
                for chunk in batch {
                    self.session
                        .input("move", &InputAction::move_rel(chunk.x, chunk.y))?;
                    expected = Point {
                        x: expected.x + chunk.x,
                        y: expected.y + chunk.y,
                    };
                }
                let polled =
                    self.session.poll(
                        "pointer",
                        SETTLE_WAIT,
                        &mut |segment| match last_settled(segment) {
                            Some(at) if at == expected => Ok(()),
                            _ => Err("not settled".to_owned()),
                        },
                    )?;
                match polled {
                    Ok(()) => self.pointer = expected,
                    Err(_) => {
                        let Some(at) = last_settled(&self.session.segment()) else {
                            return self.session.fail(format!(
                                "focus: the guest never reported the pointer settled on its way to x={} y={}",
                                target.x, target.y
                            ));
                        };
                        self.pointer = at;
                        off_course = true;
                        break;
                    }
                }
            }
            if !off_course && self.pointer == target {
                return Ok(());
            }
        }
        self.session.fail(format!(
            "focus: the pointer did not settle at x={} y={}; it is at x={} y={}",
            target.x, target.y, self.pointer.x, self.pointer.y
        ))
    }

    pub(crate) fn button(&mut self, down: bool, hit: &str) -> Result<(), XtaskError> {
        let edge = if down { "down" } else { "up" };
        self.session.mark();
        self.session.input(
            "click",
            &[InputAction::Button {
                button: MouseButton::Left,
                down,
            }],
        )?;
        let prefix = format!("[INPT] button left {edge} ");
        let rest = self.session.wait("click", EDGE_WAIT, &mut |segment| {
            whole_line(segment, &prefix)
                .map(|(_, rest)| format!(" {rest}"))
                .ok_or_else(|| format!("no {prefix:?}"))
        })?;
        if field(&rest, "hit") != Some(hit) {
            return self.session.fail(format!(
                "the click landed on {:?}, expected hit={hit}: {rest:?}",
                field(&rest, "hit")
            ));
        }
        Ok(())
    }

    /// Clicks rail slot `slot` and requires the shell's switch to the `name` window.
    pub(crate) fn rail_switch(&mut self, slot: usize, name: &str) -> Result<(), XtaskError> {
        let Some(item) = rail_item(QualityTier::Q1, slot) else {
            return self.session.fail(format!("the rail has no slot {slot}"));
        };
        self.move_to(center(item))?;
        self.session.mark();
        let mark = self.session.offset();
        self.button(true, "surface")?;
        self.button(false, "surface")?;
        self.session.mark_at(mark);
        self.session
            .wait("rail switch", STEP_TIMEOUT, &mut |segment| {
                switched(segment, name)
            })?;
        Ok(())
    }

    /// Sleeps `wait` on the guest's output without expecting anything.
    pub(crate) fn pace(&mut self, wait: Duration) -> Result<(), XtaskError> {
        let _ = self
            .session
            .poll("pace", wait, &mut |_| Err::<(), _>(String::new()))?;
        Ok(())
    }

    /// Where the compositor put the boot terminal's window. Its launch line is before the
    /// output the boot step has already read, so this reads the whole transcript of this boot.
    fn boot_terminal_window(&mut self, step: &str, terminal_pid: u64) -> Result<Point, XtaskError> {
        let mark = self.session.offset();
        self.session.mark_at(0);
        let found = self.session.wait(step, STEP_TIMEOUT, &mut |transcript| {
            terminal_window(this_boot(transcript), terminal_pid).ok_or_else(|| {
                format!("the compositor logged no window of the terminal pid={terminal_pid}")
            })
        });
        self.session.mark_at(mark);
        found
    }

    /// Where the compositor put the window of the terminal relaunched as `terminal_pid` after
    /// `step`'s fault, read from the output since the fault.
    fn terminal_window(&mut self, step: &str, terminal_pid: u64) -> Result<Point, XtaskError> {
        self.session.wait(step, STEP_TIMEOUT, &mut |segment| {
            terminal_window(segment, terminal_pid).ok_or_else(|| {
                format!("the compositor logged no window of the terminal pid={terminal_pid}")
            })
        })
    }

    /// Focuses the terminal whose content starts at `origin` with a click on the part the
    /// playground does not cover, types `echo hello`, and requires the answer from `shell_pid`
    /// (or a process it forked) through the console session, and the window to change on
    /// screen. Screendumps are named after `name`.
    fn type_in_terminal(
        &mut self,
        origin: Point,
        shell_pid: u64,
        name: &str,
    ) -> Result<(), XtaskError> {
        self.type_in_terminal_into(origin, shell_pid, name, ARTIFACTS)
    }

    /// [`Self::type_in_terminal`] with its screendumps under `artifacts`.
    fn type_in_terminal_into(
        &mut self,
        origin: Point,
        shell_pid: u64,
        name: &str,
        artifacts: &str,
    ) -> Result<(), XtaskError> {
        let content = terminal_content(origin);
        // A window that maps while another has focus opens behind it (no focus stealing), so
        // the click goes to the terminal's right-hand part, clear of the playground's window.
        self.move_to(focus_target(content))?;
        self.button(true, "content")?;
        self.button(false, "content")?;
        self.pace(Duration::from_millis(500))?;
        let before = self.screendump_into(artifacts, &format!("before-{name}"))?;
        self.session.mark();
        let mark = self.session.offset();
        for (key, shifted) in TYPED {
            self.session.input("type", &key_actions(key, shifted))?;
            self.pace(KEY_PACE)?;
        }
        self.session.mark_at(mark);
        self.session
            .wait("the shell's answer", STEP_TIMEOUT, &mut |segment| {
                answered(segment, shell_pid)
            })?;
        self.pace(Duration::from_millis(500))?;
        let after = self.screendump_into(artifacts, &format!("after-{name}"))?;
        if !region_changed(&before, &after, content, &[cursor(self.pointer)]) {
            return self.session.fail(format!(
                "{name}: the terminal's window did not change after the shell answered"
            ));
        }
        Ok(())
    }

    /// Clicks the terminal's content, so it has the keyboard focus.
    fn focus_terminal(&mut self, origin: Point) -> Result<(), XtaskError> {
        self.move_to(focus_target(terminal_content(origin)))?;
        self.button(true, "content")?;
        self.button(false, "content")?;
        self.pace(Duration::from_millis(500))
    }

    /// Types `text` and Enter into the focused terminal and waits for `answer` on one of its
    /// shell's console lines.
    fn type_line(&mut self, name: &str, text: &str, answer: &str) -> Result<(), XtaskError> {
        self.session.mark();
        let mark = self.session.offset();
        for (key, shifted) in text_keys(text) {
            self.session.input("type", &key_actions(key, shifted))?;
            self.pace(KEY_PACE)?;
        }
        self.session.mark_at(mark);
        self.session.wait(name, STEP_TIMEOUT, &mut |segment| {
            answered_with(segment, answer)
        })?;
        Ok(())
    }

    /// Types `text` into the focused terminal for a command that prints nothing, then gives
    /// it the time a key takes.
    fn type_silent_line(&mut self, text: &str) -> Result<(), XtaskError> {
        for (key, shifted) in text_keys(text) {
            self.session.input("type", &key_actions(key, shifted))?;
            self.pace(KEY_PACE)?;
        }
        self.pace(Duration::from_millis(500))
    }

    /// COM1 reaches the serial shell: `$$` is expanded by the shell that read the line, so the
    /// answer names the serial shell's pid and not a session member's.
    fn serial_shell(&mut self, serial_shell: u64) -> Result<(), XtaskError> {
        self.session.type_serial(b"echo serial-$$\r")?;
        let answer = format!("serial-{serial_shell}");
        self.session
            .wait("serial shell", STEP_TIMEOUT, &mut |segment| {
                answered_with(segment, &answer)
            })?;
        Ok(())
    }

    pub(crate) fn screendump(&mut self, name: &str) -> Result<Screenshot, XtaskError> {
        self.screendump_into(self.artifacts, name)
    }

    fn screendump_into(&mut self, artifacts: &str, name: &str) -> Result<Screenshot, XtaskError> {
        let dir = xtask_artifact_root().join(artifacts);
        std::fs::create_dir_all(&dir)?;
        self.session
            .screendump(name, &dir.join(format!("{name}.ppm")))
    }
}

/// The terminal window's content rectangle at `origin`.
fn terminal_content(origin: Point) -> Rect {
    let Size { width, height } = clean_slate_terminal::render::WINDOW_SIZE;
    Rect {
        x: origin.x,
        y: origin.y,
        width,
        height,
    }
}

/// A point in the terminal's content that the playground's window does not cover.
fn focus_target(content: Rect) -> Point {
    Point {
        x: content.x + content.width as i32 - 80,
        y: center(content).y,
    }
}

pub(crate) fn config(disk: &std::path::Path, fixture_port: u16) -> VmLaunchConfig {
    VmLaunchConfig {
        machine_extra: Some("vmport=off"),
        extra_args: desktop_qemu_args_with(false, true),
        ..system_vm_config(disk.to_path_buf(), Some(fixture_port))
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
    println!("[STT ] step: boot");
    let mut rows = lane
        .session
        .wait("boot", STEP_TIMEOUT * 3, &mut check_boot)?;
    let (serial_shell, app_pid, baseline) = {
        let segment = lane.session.segment();
        match launched_pid(&segment, SERIAL_SHELL).and_then(|pid| {
            Ok((
                pid,
                launched_pid(&segment, APP)?,
                baseline_counts(&segment)?,
            ))
        }) {
            Ok(found) => found,
            Err(reason) => return lane.session.fail(reason),
        }
    };
    println!(
        "\n[STT ] terminal pid={} attached; its shell pid={}",
        rows.terminal_pid, rows.shell_pid
    );

    println!("\n[STT ] step: focus and type `echo hello`");
    // The click goes where the compositor put the terminal's window (found by its pid); the
    // playground's window, which init's settled line does not wait for, must be up first so it
    // cannot map over the click later.
    wait_boot_windows(&mut lane.session, "STT ")?;
    let mut origin = lane.boot_terminal_window("boot terminal window", rows.terminal_pid)?;
    lane.type_in_terminal(origin, rows.shell_pid, "typing")?;

    println!("\n[STT ] step: serial shell");
    lane.serial_shell(serial_shell)?;

    println!("\n[STT ] step: rail");
    for (slot, name) in RAIL {
        lane.rail_switch(slot, name)?;
        println!("\n[STT ] rail slot {slot} focused the {name} window");
    }

    let transcript = lane.session.transcript();
    if let Some(line) = lines(&transcript)
        .find(|line| line.contains("[SUP ] restart service=") || line.contains(TERMINAL_EXIT))
    {
        return lane
            .session
            .fail(format!("a row went before the fault steps: {line:?}"));
    }

    println!("\n[STT ] step: terminal fault");
    let before = rows;
    lane.session.type_serial(TERMINAL_FAULT)?;
    rows = lane
        .session
        .wait("terminal fault", STEP_TIMEOUT, &mut |segment| {
            check_terminal_fault(segment, before)
        })?;
    origin = lane.terminal_window("terminal fault window", rows.terminal_pid)?;
    println!(
        "\n[STT ] terminal fault: terminal pid={} and shell pid={} relaunched as pid={} and pid={}",
        before.terminal_pid, before.shell_pid, rows.terminal_pid, rows.shell_pid
    );
    lane.type_in_terminal(origin, rows.shell_pid, "terminal-fault")?;

    println!("\n[STT ] step: terminal shell fault");
    let before = rows;
    lane.session.type_serial(TERMINAL_SHELL_FAULT)?;
    rows = lane
        .session
        .wait("terminal shell fault", STEP_TIMEOUT, &mut |segment| {
            check_terminal_shell_fault(segment, before)
        })?;
    println!(
        "\n[STT ] terminal shell fault: shell pid={} relaunched as pid={}; terminal pid={} kept",
        before.shell_pid, rows.shell_pid, rows.terminal_pid
    );
    lane.type_in_terminal(origin, rows.shell_pid, "shell-fault")?;

    println!("\n[STT ] step: console fault with the terminal attached");
    let before = rows;
    lane.session.mark();
    let console_fault_at = lane.session.offset();
    lane.session.type_serial(CONSOLE_FAULT)?;
    rows = lane
        .session
        .wait("console fault", STEP_TIMEOUT, &mut |segment| {
            check_console_fault(segment, before, app_pid, &baseline)
        })?;
    origin = lane.terminal_window("console fault window", rows.terminal_pid)?;
    println!(
        "\n[STT ] console fault: console pid={} relaunched as pid={}, terminal pid={} and its shell pid={} on its port",
        before.console_pid, rows.console_pid, rows.terminal_pid, rows.shell_pid
    );
    lane.type_in_terminal(origin, rows.shell_pid, "console-fault")?;
    lane.serial_shell(serial_shell)?;

    println!("\n[STT ] step: playground console stream after the console restart");
    // The click wakes the playground; it may have connected again already, on an earlier
    // event, so the check reads everything since the fault.
    lane.rail_switch(RAIL[0].0, RAIL[0].1)?;
    lane.session.mark_at(console_fault_at);
    lane.session
        .wait("playground console stream", STEP_TIMEOUT, &mut |segment| {
            check_app_console_reopened(segment, app_pid, rows.console_pid)
        })?;
    println!(
        "\n[STT ] playground pid={app_pid} wrote through console pid={}",
        rows.console_pid
    );

    let transcript = lane.session.transcript();
    if let Err(reason) = check_whole(&transcript) {
        return lane.session.fail(format!("whole transcript: {reason}"));
    }
    lane.session.finish()?;
    Ok(())
}

/// `cargo xtask test-system-terminal`, on a fresh lane-owned disk.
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
    println!("[STT ] test-system-terminal PASS");
    Ok(())
}

// `cargo xtask test-system-native-shell` (#388): the same terminal on the same default desktop
// (`opt/clean-slate/desktop=q1`), whose shell rows run the native shell since #392.
//
// 1. **Boot**: init says the profile, settles with its ten rows, the native shell holds a console
//    session record and passed its launch audit, reports ready, and the terminal attaches.
// 2. **Type**: `echo hello-$$` comes back from the native shell, which expanded `$$` to its pid.
//    Then `hello a b` (#389): the shell starts the `hello` program with syscall 30 in its console
//    session, the program's `hello: a b` is in the terminal, and it exits 0.
// 3. **Ctrl-D** on an empty line ends the shell's input: it logs `end-of-input`, the kernel
//    reaps it, and init starts a new one under its restart policy while the terminal keeps its
//    pid and window.
// 4. **Type again**: the new shell answers `echo hello-$$` with its own pid.
// 5. **Files** (#390): `echo file-$$ > note`, then `cat note` shows `file-<pid>`; `mv note n2`,
//    then `ls` lists `n2` with its size.
//    The audit service prints the privacy ledger's file records for them (#409): the shell's
//    row reads the home table, creates, writes, reads and renames `note`'s object.
// 6. **Redirect a program** (#401): `hello rd > h1` sends hello's output to the file, not the
//    terminal (no `[CON ]` line of hello's), `cat h1` shows it, and after `hello rd >> h1`,
//    `wc h1` counts two lines.
// 7. **Install** (#447): the lane put two packages in home before the first boot (formatting
//    the disk on the host as the storage service would). `app install hello.csapp --allow
//    Console` is refused: `hello` is the program table's. `app install greeter.csapp --allow
//    Console --sha256 <its hash>` installs `greeter` as program 0x8000, and `app list` shows
//    it with the start of its hash.
// 8. **Reboot** on the same disk: a new shell (it says `home=on`) answers `cat n2` with the
//    old shell's `file-<pid>`, read back from the store; `app list` still shows the installed
//    package; `app remove greeter` removes it, the audit service prints the delete records of
//    its record and package (the apps folder is ledgered), and `app list` is empty.

const NATIVE_ARTIFACTS: &str = "system-native-shell";

/// #447: a package named `name` 1.2.3 asking for the console, with a small image that is
/// never started (starting a package is #446).
fn lane_package(name: &str) -> Result<Vec<u8>, XtaskError> {
    use clean_slate_package::{encode, GrantId, LoadSpec, ManifestSpec, Segment, Version};
    let image: Vec<u8> = (0..0x200u32).map(|index| index as u8).collect();
    encode(
        &ManifestSpec {
            name,
            version: Version {
                major: 1,
                minor: 2,
                patch: 3,
            },
            has_window: false,
            heap_pages: 16,
            grants: &[GrantId::Console],
        },
        &LoadSpec {
            load_base: 0x0000_4000_0000_0000,
            entry_offset: 0,
            stack_pages: 4,
            segments: &[Segment {
                offset_from_base: 0,
                file_offset: 0,
                filesz: 0x200,
                memsz: 0x1000,
                flags: clean_slate_package::SEGMENT_R | clean_slate_package::SEGMENT_X,
            }],
        },
        &image,
    )
    .map_err(|error| XtaskError::Validation(format!("lane package: {error:?}")))
}

/// The packages the lane puts in home: the one it installs, and one named like the program
/// table's `hello`, which the shell must refuse.
const LANE_PACKAGES: [&str; 2] = ["greeter", "hello"];

/// #447: the SHA-256 of the lane's `greeter` package, in hex.
fn greeter_sha256() -> Result<String, XtaskError> {
    package_sha256(&lane_package("greeter")?)
}

/// #447: the lane's blank disk, formatted on the host with each of [`LANE_PACKAGES`] in home
/// as `NAME.csapp`.
fn seed_package_disk(disk: &std::path::Path) -> Result<(), XtaskError> {
    let files = LANE_PACKAGES
        .iter()
        .map(|name| Ok((format!("{name}.csapp"), lane_package(name)?)))
        .collect::<Result<Vec<_>, XtaskError>>()?;
    seed_home_files(disk, &files)
}

/// #447: the first line `app list` prints for the installed package: its name, version,
/// program number and the first 16 hex digits of its hash.
fn app_listed(sha256: &str) -> String {
    format!("greeter 1.2.3 program 0x8000 sha256 {}", &sha256[..16])
}

/// #447: on the first boot, the package named like a built-in is refused; the other is
/// installed, pinned to its hash, and listed.
fn app_install_step(sha256: &str) -> [(String, String); 3] {
    [
        (
            "app install hello.csapp --allow Console".to_owned(),
            "hello: name taken by a built-in".to_owned(),
        ),
        (
            format!("app install greeter.csapp --allow Console --sha256 {sha256}"),
            "installed greeter as program 0x8000".to_owned(),
        ),
        ("app list".to_owned(), app_listed(sha256)),
    ]
}

/// #447: after the reboot: still installed, then removed.
fn app_remove_step(sha256: &str) -> [(String, String); 3] {
    [
        ("app list".to_owned(), app_listed(sha256)),
        (
            "app remove greeter".to_owned(),
            "removed greeter".to_owned(),
        ),
        ("app list".to_owned(), "no apps installed".to_owned()),
    ]
}

/// #561: the audit service printed the kernel's install (or removal) record of `greeter` by
/// the shell `actor`: `VERB 32768 allow=0x2 sha=<first 16 hex digits>`, then its name.
fn check_app_record(segment: &str, actor: u64, verb: &str, sha256: &str) -> Result<(), String> {
    installed_record(segment, actor, verb, 0x8000, 0x2, sha256, "greeter")
}

/// #447: the audit service printed `delete file` records of two store ids (the install record
/// and the package) by the shell `remover`, attributed to the terminal shell's row.
fn check_remove_records(segment: &str, remover: u64) -> Result<(), String> {
    let app = format!("app={:#x}", TERMINAL_SHELL);
    let remover = remover.to_string();
    let mut deleted: Vec<u64> = lines(segment)
        .filter_map(|line| line.split_once("[ADT ] #").map(|(_, record)| record))
        .filter_map(file_record)
        .filter(|&(actor, mode, object, record_app)| {
            actor == remover && mode == "delete" && object >= 1 << 63 && record_app == app
        })
        .map(|record| record.2)
        .collect();
    deleted.sort_unstable();
    deleted.dedup();
    if deleted.len() >= 2 {
        Ok(())
    } else {
        Err(format!(
            "{} `delete file` record(s) by pid={remover} {app}, expected the record's and the package's",
            deleted.len()
        ))
    }
}
const NATIVE_SERIAL_LOG: &str = "system-native-shell/serial.log";
const NATIVE_REBOOT_SERIAL_LOG: &str = "system-native-shell/serial-reboot.log";
/// #509: the two boots on a disk written before home and Documents were folders.
const NATIVE_MIGRATION_SERIAL_LOGS: [&str; 2] = [
    "system-native-shell/serial-migration-1.log",
    "system-native-shell/serial-migration-2.log",
];

/// #509: the data disk the code before #509 wrote, home and Documents as name tables
/// (`store/tests/fixtures/home_tables_v4.img`'s files, written by the same generator on
/// origin/main at the lane disk's size). Its non-zero blocks only: each a little-endian `u64`
/// block number and the block's 512 bytes; every other block is zero.
const HOME_TABLES_DISK_BLOCKS: &[u8] =
    include_bytes!("../../store/tests/fixtures/home_tables_v4_64mib.blocks");

/// What the shell must print of the moved files, on both boots: home's files with their
/// recorded lengths and bytes, and Documents'.
const MIGRATED_FILES: [(&str, &str); 5] = [
    ("ls", "18  notes.txt"),
    ("cat notes.txt", "remember the milk"),
    ("ls Documents", "31  letter.txt"),
    ("cat Documents/letter.txt", "I write to complain."),
    ("wc doomsav0.dsg", "2000 doomsav0.dsg"),
];

/// Lines `ls` must have listed besides: the file whose name clashed with the Documents
/// folder, the one whose name was not UTF-8, the one cut to its recorded length, and the
/// folder.
const MIGRATED_LISTING: [&str; 4] = [
    "23  Documents~1",
    "13  caf_",
    "4  short.txt",
    "-  Documents/",
];

/// Writes the pre-#509 disk to `disk`: zero, then its non-zero blocks.
fn seed_home_tables_disk(disk: &std::path::Path) -> Result<(), XtaskError> {
    use std::io::{Seek, SeekFrom, Write};
    if disk.is_file() {
        std::fs::remove_file(disk)?;
    }
    ensure_data_disk(disk)?;
    let mut file = std::fs::OpenOptions::new().write(true).open(disk)?;
    for block in HOME_TABLES_DISK_BLOCKS.chunks_exact(8 + 512) {
        let lba = u64::from_le_bytes(block[..8].try_into().expect("eight bytes"));
        file.seek(SeekFrom::Start(lba * 512))?;
        file.write_all(&block[8..])?;
    }
    file.flush()?;
    Ok(())
}

/// #509: boots twice on a disk written before home and Documents were folders. The storage
/// service moves the name tables into the folders on the first boot; on both, the native
/// shell lists and reads every moved file with its name and bytes.
fn run_native_migration(fixture_port: u16) -> Result<(), XtaskError> {
    let disk = workspace_root()
        .join("target")
        .join(NATIVE_ARTIFACTS)
        .join("migrated.img");
    seed_home_tables_disk(&disk)?;
    let origin = sized_window_origin(
        QualityTier::Q1,
        clean_slate_terminal::render::WINDOW_SIZE,
        1,
    );
    for (boot, log) in NATIVE_MIGRATION_SERIAL_LOGS.iter().enumerate() {
        println!(
            "\n[STT ] step: boot {} on a disk from before #509 (home and Documents as name tables)",
            boot + 1
        );
        let session = Session::start(
            &[HOOKS_FEATURE],
            native_config(&disk, fixture_port),
            true,
            &FORBIDDEN,
            LANE_TIMEOUT,
            log,
        )?;
        let mut lane = Lane {
            session,
            pointer: START,
            artifacts: NATIVE_ARTIFACTS,
        };
        lane.session
            .wait("boot", STEP_TIMEOUT * 3, &mut check_native_boot)?;
        lane.focus_terminal(origin)?;
        for (line, answer) in MIGRATED_FILES {
            lane.type_line(line, line, answer)?;
        }
        let transcript = lane.session.transcript();
        if let Some(missing) = MIGRATED_LISTING
            .iter()
            .find(|line| !transcript.contains(*line))
        {
            return lane
                .session
                .fail(format!("`ls` did not list {missing:?} after the move"));
        }
        println!(
            "\n[STT ] boot {}: home and Documents hold every moved file",
            boot + 1
        );
        lane.session.finish()?;
    }
    Ok(())
}
const NATIVE_PROFILE: &str = TERMINAL_PROFILE;
/// The shell's row holds the home directory (#390).
const NATIVE_READY: &str = "[NSH ] ready home=on";

/// The file step's lines, in order, and what the shell must answer after each (`None`: no
/// output to wait for). `{pid}` is the shell that wrote the file.
fn file_step(pid: u64) -> [(&'static str, Option<String>); 7] {
    let content = format!("file-{pid}");
    let size = content.len() + 1;
    let document = format!("doc-{pid}");
    let document_size = document.len() + 1;
    [
        ("echo file-$$ > note", None),
        ("cat note", Some(content)),
        ("mv note n2", None),
        ("ls", Some(format!("{size}  n2"))),
        // #414: home's Documents folder, a directory of its own.
        ("echo doc-$$ > Documents/d1", None),
        ("ls Documents", Some(format!("{document_size}  d1"))),
        ("cat Documents/d1", Some(document)),
    ]
}

/// The home folder's fixed id (#509): listing home through the shell's capability is a read of
/// it.
const HOME_FOLDER: u64 = 0x004D_0000;

/// One file record of the audit service's serial output (`[ADT ] #seq actor mode file object
/// app=...`): actor, mode, object and app.
fn file_record(record: &str) -> Option<(&str, &str, u64, &str)> {
    let mut words = record.split_whitespace();
    let _sequence = words.next()?;
    let actor = words.next()?;
    let mode = words.next()?;
    if words.next()? != "file" {
        return None;
    }
    let object = u64::from_str_radix(words.next()?.strip_prefix("0x")?, 16).ok()?;
    let app = words.next()?;
    Some((actor, mode, object, app))
}

/// The file records (#409, #509) the file step must leave on the audit service's serial
/// output: a read of home by the shell's row (an earlier instance of it may have made that
/// one), and the first create, write, read and rename of `note`'s file by the shell `writer`,
/// all of one store id (a rename keeps it), every one attributed to the shell's row.
fn check_file_records(segment: &str, writer: u64) -> Result<(), String> {
    let app = format!("app={:#x}", TERMINAL_SHELL);
    let records: Vec<(&str, &str, u64, &str)> = lines(segment)
        .filter_map(|line| line.split_once("[ADT ] #").map(|(_, record)| record))
        .filter_map(file_record)
        .filter(|record| record.3 == app)
        .collect();
    let writer = writer.to_string();
    let has = |who: Option<&str>, mode: &str, object: u64| {
        records.iter().any(|&(actor, kind, id, _)| {
            kind == mode && id == object && who.is_none_or(|pid| actor == pid)
        })
    };
    if !has(None, "read", HOME_FOLDER) {
        return Err(format!("no read of the home folder with {app}"));
    }
    let note = records
        .iter()
        .find(|&&(actor, kind, id, _)| actor == writer && kind == "create" && id >= 1 << 63)
        .map(|record| record.2)
        .ok_or_else(|| format!("no `create file` record of a store id by pid={writer} {app}"))?;
    for mode in ["write", "read", "rename"] {
        if !has(Some(&writer), mode, note) {
            return Err(format!(
                "no `{mode} file {note:#x} {app}` record by pid={writer}"
            ));
        }
    }
    Ok(())
}

/// The redirect step's lines (#401), in order, and what the shell must answer after each
/// (`None`: a redirected `hello`, checked with [`check_redirected_hello`]).
const REDIRECT_STEP: [(&str, Option<&str>); 4] = [
    ("hello rd > h1", None),
    ("cat h1", Some("hello: rd")),
    ("hello rd >> h1", None),
    // Two `hello: rd` lines: 2 lines, 4 words, 20 bytes.
    ("wc h1", Some("2       4      20 h1")),
];

/// A redirected `hello rd` (#401): the shell `shell_pid` started it with only its console
/// session, it exited 0, and none of what it wrote reached the session's serial frames (it went
/// to the file). Returns its pid.
fn check_redirected_hello(segment: &str, shell_pid: u64) -> Result<u64, String> {
    let prefix = "[SPWN] start program=hello ";
    let (_, rest) = whole_line(segment, prefix).ok_or_else(|| format!("no {prefix:?}"))?;
    let rest = format!(" {rest}");
    let pid = number(&rest, "pid").map_err(|_| format!("no child pid in {rest:?}"))?;
    if number(&rest, "parent") != Ok(shell_pid) || !rest.trim_end().ends_with(HELLO_GRANTS) {
        return Err(format!(
            "hello was not started by the shell pid={shell_pid} with {HELLO_GRANTS}: {rest:?}"
        ));
    }
    let ended = format!("[SPWN] child pid={pid} ended Exited(0)");
    if !segment.contains(&ended) {
        return Err(format!("no {ended:?}"));
    }
    let shown = format!("[CON ] pid={pid}: ");
    if let Some(line) = lines(segment).find(|line| line.contains(&shown)) {
        return Err(format!(
            "the redirected hello wrote to the terminal: {line:?}"
        ));
    }
    Ok(pid)
}

/// `hello a b`, typed into the native shell (#389).
const HELLO_TYPED: [QCode; 10] = [
    QCode::H,
    QCode::E,
    QCode::L,
    QCode::L,
    QCode::O,
    QCode::SPC,
    QCode::A,
    QCode::SPC,
    QCode::B,
    QCode::RET,
];
/// The `[SPWN]` start line's tail for a program the native shell starts: only its console
/// session grant (`SpawnGrants::CONSOLE_SESSION`).
const HELLO_GRANTS: &str = "grants=0x4";

/// `hello a b` (#389): the native shell `shell_pid` started `hello` with only its console
/// session, the program wrote `hello: a b` into the session, and it exited 0. Returns its pid.
fn check_hello(segment: &str, shell_pid: u64) -> Result<u64, String> {
    let prefix = "[SPWN] start program=hello ";
    let (_, rest) = whole_line(segment, prefix).ok_or_else(|| format!("no {prefix:?}"))?;
    let rest = format!(" {rest}");
    let pid = number(&rest, "pid").map_err(|_| format!("no child pid in {rest:?}"))?;
    if number(&rest, "parent") != Ok(shell_pid) || !rest.trim_end().ends_with(HELLO_GRANTS) {
        return Err(format!(
            "hello was not started by the shell pid={shell_pid} with {HELLO_GRANTS}: {rest:?}"
        ));
    }
    let said = format!("[CON ] pid={pid}: hello: a b");
    if !lines(segment).any(|line| line.contains(&said)) {
        return Err(format!("no {said:?}"));
    }
    let ended = format!("[SPWN] child pid={pid} ended Exited(0)");
    if !segment.contains(&ended) {
        return Err(format!("no {ended:?}"));
    }
    Ok(pid)
}
/// Ctrl-D: on an empty line the terminal ends the session's input.
const CTRL_D: [InputAction; 4] = [
    InputAction::Key {
        qcode: QCode::CTRL,
        down: true,
    },
    InputAction::Key {
        qcode: QCode::D,
        down: true,
    },
    InputAction::Key {
        qcode: QCode::D,
        down: false,
    },
    InputAction::Key {
        qcode: QCode::CTRL,
        down: false,
    },
];
/// `[SVC ] launch` lines per row over the run: the shell twice, every other row once.
const NATIVE_LAUNCHES: [(u32, usize); 7] = [
    (COMPOSITOR, 1),
    (DESKTOP_SHELL, 1),
    (APP, 1),
    (SERIAL_SHELL, 1),
    (CONSOLE, 1),
    (TERMINAL, 1),
    (TERMINAL_SHELL, 2),
];

/// `pid` wrote `line` on its console line.
fn logged(segment: &str, pid: u64, line: &str) -> Result<(), String> {
    let want = format!("[IPC ] console pid={pid}: {line}");
    if lines(segment).any(|l| l.starts_with(&want)) {
        Ok(())
    } else {
        Err(format!("no {want:?}"))
    }
}

/// The native shell's boot: the profile, ten rows settled, the shell's session record and
/// clean launch audit, its ready line, and the terminal attached.
fn check_native_boot(segment: &str) -> Result<Terminal, String> {
    if !segment.contains(NATIVE_PROFILE) {
        return Err(format!("no {NATIVE_PROFILE:?}"));
    }
    if segment.contains("[KERN] boot option shell=busybox") {
        return Err("the boot asked for BusyBox in the shell rows".to_owned());
    }
    if !segment.contains(SETTLED_TERMINAL_DESKTOP) {
        return Err(format!(
            "init has not settled: no {SETTLED_TERMINAL_DESKTOP:?}"
        ));
    }
    let terminal_pid = launched_pid(segment, TERMINAL)?;
    let shell_pid = launched_pid(segment, TERMINAL_SHELL)?;
    let console_pid = launched_pid(segment, CONSOLE)?;
    check_session_grants(segment, shell_pid, terminal_pid, None)?;
    check_attached(segment, terminal_pid)?;
    for (service, pid) in [(TERMINAL, terminal_pid), (TERMINAL_SHELL, shell_pid)] {
        check_audit(segment, service, pid)?;
    }
    logged(segment, shell_pid, &format!("[NSH ] start pid={shell_pid}"))?;
    logged(segment, shell_pid, NATIVE_READY)?;
    Ok(Terminal {
        terminal_pid,
        shell_pid,
        console_pid,
    })
}

/// Ctrl-D: the shell logged the end of its input and was reaped clean; a new shell with a
/// session record of its own is ready; the terminal and every other row kept running.
fn check_end_of_input(segment: &str, before: Terminal) -> Result<Terminal, String> {
    logged(
        segment,
        before.shell_pid,
        "[NSH ] exit reason=end-of-input status=0",
    )?;
    let reaped = format!(
        "[SVC ] reaped service={TERMINAL_SHELL} pid={} residue=0",
        before.shell_pid
    );
    if !segment.contains(&reaped) {
        return Err(format!("no {reaped:?}"));
    }
    let shell_pid = check_relaunched(segment, TERMINAL_SHELL, before.shell_pid)?;
    let prefix = format!("[CONS] authority granted pid={shell_pid} port={CONSOLE}:");
    let (_, rest) = whole_line(segment, &prefix).ok_or_else(|| format!("no {prefix:?}"))?;
    if field(&format!(" {rest}"), "rights") != Some("connect|session") {
        return Err(format!("the new shell's console grant {rest:?}"));
    }
    logged(segment, shell_pid, NATIVE_READY)?;
    if let Some(line) = lines(segment).find(|line| line.contains(TERMINAL_EXIT)) {
        return Err(format!("the terminal exited with its shell: {line:?}"));
    }
    check_kept(
        segment,
        &[
            COMPOSITOR,
            DESKTOP_SHELL,
            APP,
            CONSOLE,
            SERIAL_SHELL,
            TERMINAL,
        ],
    )?;
    Ok(Terminal {
        shell_pid,
        ..before
    })
}

fn check_native_whole(transcript: &str) -> Result<(), String> {
    for (service, want) in NATIVE_LAUNCHES {
        let prefix = format!("[SVC ] launch service={service} ");
        let count = lines(transcript)
            .filter(|line| line.contains(&prefix))
            .count();
        if count != want {
            return Err(format!(
                "service {service} launched {count} times, expected {want}"
            ));
        }
    }
    if let Some(line) = lines(transcript).find(|line| line.contains(TERMINAL_EXIT)) {
        return Err(format!("the terminal exited: {line:?}"));
    }
    Ok(())
}

fn native_config(disk: &std::path::Path, fixture_port: u16) -> VmLaunchConfig {
    VmLaunchConfig {
        machine_extra: Some("vmport=off"),
        extra_args: desktop_qemu_args_for(false, DesktopProfile::Terminal),
        ..system_vm_config(disk.to_path_buf(), Some(fixture_port))
    }
}

fn run_native_on(disk: &std::path::Path, fixture_port: u16) -> Result<(), XtaskError> {
    let session = Session::start(
        &[HOOKS_FEATURE],
        native_config(disk, fixture_port),
        true,
        &FORBIDDEN,
        LANE_TIMEOUT,
        NATIVE_SERIAL_LOG,
    )?;
    let mut lane = Lane {
        session,
        pointer: START,
        artifacts: NATIVE_ARTIFACTS,
    };
    println!("[STT ] step: boot with the native shell");
    let rows = lane
        .session
        .wait("boot", STEP_TIMEOUT * 3, &mut check_native_boot)?;
    println!(
        "\n[STT ] terminal pid={} attached; its native shell pid={}",
        rows.terminal_pid, rows.shell_pid
    );

    println!("\n[STT ] step: focus and type `echo hello-$$`");
    let origin = sized_window_origin(
        QualityTier::Q1,
        clean_slate_terminal::render::WINDOW_SIZE,
        1,
    );
    lane.type_in_terminal_into(origin, rows.shell_pid, "typing", NATIVE_ARTIFACTS)?;

    println!("\n[STT ] step: type `hello a b`");
    lane.session.mark();
    for key in HELLO_TYPED {
        lane.session.input("type", &key_actions(key, false))?;
        lane.pace(KEY_PACE)?;
    }
    let hello = lane
        .session
        .wait("hello a b", STEP_TIMEOUT, &mut |segment| {
            check_hello(segment, rows.shell_pid)
        })?;
    println!("\n[STT ] the native shell ran hello pid={hello}: `hello: a b`, exit 0");

    for (name, text, answer) in NATIVE_COMMANDS {
        println!("\n[STT ] step: type `{text}`, expect `{answer}`");
        lane.type_line(name, text, answer)?;
    }

    println!("\n[STT ] step: Ctrl-D on an empty line");
    let before = rows;
    lane.session.mark();
    lane.session.input("ctrl-d", &CTRL_D)?;
    let rows = lane
        .session
        .wait("end of input", STEP_TIMEOUT, &mut |segment| {
            check_end_of_input(segment, before)
        })?;
    println!(
        "\n[STT ] native shell pid={} ended at Ctrl-D; init started pid={}; terminal pid={} kept",
        before.shell_pid, rows.shell_pid, rows.terminal_pid
    );
    lane.type_in_terminal_into(origin, rows.shell_pid, "after-ctrl-d", NATIVE_ARTIFACTS)?;

    println!("\n[STT ] step: file commands in the home directory");
    let writer = rows.shell_pid;
    let files_from = lane.session.offset();
    for (line, answer) in file_step(writer) {
        match answer {
            Some(answer) => lane.type_line(line, line, &answer)?,
            None => lane.type_silent_line(line)?,
        }
    }
    // The audit service drains once a second; the records follow the commands.
    lane.session.mark_at(files_from);
    lane.session
        .wait("file records", STEP_TIMEOUT, &mut |segment| {
            check_file_records(segment, writer)
        })?;
    println!("\n[STT ] the audit service printed the file records for pid={writer}");

    println!("\n[STT ] step: redirect hello's output into a file");
    for (line, answer) in REDIRECT_STEP {
        match answer {
            Some(answer) => lane.type_line(line, line, answer)?,
            None => {
                lane.session.mark();
                for (key, shifted) in text_keys(line) {
                    lane.session.input("type", &key_actions(key, shifted))?;
                    lane.pace(KEY_PACE)?;
                }
                let hello = lane.session.wait(line, STEP_TIMEOUT, &mut |segment| {
                    check_redirected_hello(segment, writer)
                })?;
                println!("\n[STT ] `{line}`: hello pid={hello} exited 0, nothing on the terminal");
            }
        }
    }

    println!("\n[STT ] step: refuse a built-in's name, install a package and list it (#447)");
    let sha256 = greeter_sha256()?;
    let install_from = lane.session.offset();
    for (line, answer) in app_install_step(&sha256) {
        lane.type_line(&line, &line, &answer)?;
    }
    lane.session.mark_at(install_from);
    let installer = writer;
    lane.session
        .wait("install record", STEP_TIMEOUT, &mut |segment| {
            check_app_record(segment, installer, "install", &sha256)
        })?;
    println!(
        "\n[STT ] the kernel's install record of greeter by pid={installer} was printed (#561)"
    );

    let transcript = lane.session.transcript();
    if let Err(reason) = check_native_whole(&transcript) {
        return lane.session.fail(format!("whole transcript: {reason}"));
    }
    lane.session.finish()?;

    println!(
        "\n[STT ] step: reboot on the same disk; `cat n2` and `cat Documents/d1` read the files back"
    );
    let session = Session::start(
        &[HOOKS_FEATURE],
        native_config(disk, fixture_port),
        true,
        &FORBIDDEN,
        LANE_TIMEOUT,
        NATIVE_REBOOT_SERIAL_LOG,
    )?;
    let mut lane = Lane {
        session,
        pointer: START,
        artifacts: NATIVE_ARTIFACTS,
    };
    let rows = lane
        .session
        .wait("boot", STEP_TIMEOUT * 3, &mut check_native_boot)?;
    lane.focus_terminal(origin)?;
    lane.type_line("cat n2", "cat n2", &format!("file-{writer}"))?;
    lane.type_line(
        "cat Documents/d1",
        "cat Documents/d1",
        &format!("doc-{writer}"),
    )?;
    println!(
        "\n[STT ] native shell pid={} read back pid={writer}'s files after the reboot",
        rows.shell_pid
    );
    println!("\n[STT ] step: the package is still installed; remove it (#447)");
    let remove_from = lane.session.offset();
    for (line, answer) in app_remove_step(&greeter_sha256()?) {
        lane.type_line(&line, &line, &answer)?;
    }
    lane.session.mark_at(remove_from);
    let remover = rows.shell_pid;
    lane.session
        .wait("remove records", STEP_TIMEOUT, &mut |segment| {
            check_remove_records(segment, remover)
        })?;
    let sha256 = greeter_sha256()?;
    lane.session
        .wait("removal record", STEP_TIMEOUT, &mut |segment| {
            check_app_record(segment, remover, "remove", &sha256)
        })?;
    println!("\n[STT ] the audit service printed the removal's delete records for pid={remover}");
    lane.session.finish()?;
    Ok(())
}

/// `cargo xtask test-system-native-shell`, on a fresh lane-owned disk.
pub(crate) fn run_native_shell() -> Result<(), XtaskError> {
    let disk = workspace_root()
        .join("target")
        .join(NATIVE_ARTIFACTS)
        .join("data.img");
    if disk.is_file() {
        std::fs::remove_file(&disk)?;
    }
    ensure_data_disk(&disk)?;
    seed_package_disk(&disk)?;
    let peer = start_shell_fixture_peer()?;
    let result = run_native_on(&disk, peer.port()).and_then(|()| run_native_migration(peer.port()));
    peer.shutdown();
    result?;
    println!("[STT ] test-system-native-shell PASS");
    Ok(())
}

#[cfg(test)]
mod file_record_tests {
    use super::*;

    #[test]
    fn the_file_step_needs_each_record_by_the_writer_with_the_shells_app() {
        let audit = |line: &str| format!("[IPC ] console pid=6: [ADT ] {line}\n");
        let note = "0x8000000000000009";
        let mut text = audit("#40 17 read file 0x4d0000 app=0x5401");
        for (seq, mode) in [(41, "create"), (42, "write"), (43, "read"), (44, "rename")] {
            text += &audit(&format!("#{seq} 23 {mode} file {note} app=0x5401"));
        }
        assert_eq!(check_file_records(&text, 23), Ok(()));
        assert!(check_file_records(&text, 24)
            .unwrap_err()
            .contains("create file"));
        let other_app = text.replace(
            &format!("#44 23 rename file {note} app=0x5401"),
            &format!("#44 23 rename file {note} app=0x5402"),
        );
        assert!(check_file_records(&other_app, 23)
            .unwrap_err()
            .contains("rename"));
        let other_file = text.replace(
            &format!("#43 23 read file {note}"),
            "#43 23 read file 0x800000000000000a",
        );
        assert!(check_file_records(&other_file, 23)
            .unwrap_err()
            .contains("read file"));
        let no_home = text.replace("#40 17 read file 0x4d0000", "#40 17 read file 0x4d0002");
        assert!(check_file_records(&no_home, 23)
            .unwrap_err()
            .contains("home folder"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #561: the install record must be the shell's, of greeter's number and hash, with the
    /// name after it.
    #[test]
    fn the_install_record_names_the_package_after_its_head() {
        let sha = "abababababababab".repeat(4);
        let printed =
            "[IPC ] console pid=6: [ADT ] #70 12 install 32768 allow=0x2 sha=abababababababab\n\
                       [IPC ] console pid=6: [ADT ] #71 12 appname @0 greeter\n";
        assert_eq!(check_app_record(printed, 12, "install", &sha), Ok(()));
        assert!(check_app_record(printed, 13, "install", &sha).is_err());
        assert!(check_app_record(printed, 12, "remove", &sha).is_err());
        let nameless = printed.lines().next().unwrap();
        assert!(check_app_record(nameless, 12, "install", &sha).is_err());
        let other_hash = "cd".repeat(32);
        assert!(check_app_record(printed, 12, "install", &other_hash).is_err());
    }

    fn boot() -> String {
        "[IPC ] console pid=1: [INIT] boot profile=desktop tier=Q1 terminal=on\n\
         [SVC ] launch service=22016 pid=3 gen=1\n\
         [CONS] authority granted pid=9 port=22016:3 rights=connect|session\n\
         [SVC ] authority service=21505 pid=9 counts matches-manifest=1\n\
         [SVC ] launch service=21505 pid=9 gen=1\n\
         [CONS] authority granted pid=10 port=22016:3 rights=connect|attach\n\
         [SVC ] authority service=21251 pid=10 counts matches-manifest=1\n\
         [SVC ] launch service=21251 pid=10 gen=1\n\
         [IPC ] console pid=10: [TERM] attached as the console session front end\n\
         [IPC ] console pid=10: [TERM] ready text=on\n\
         [IPC ] console pid=7: [SHELL] launcher listed=5\n\
         [IPC ] console pid=1: [INIT] boot settled running=11 down=0 idle=4 done=1\n\
         [RSRC] baseline compositor=4 desktop-shell=7 app=8 terminal=10 terminal-shell=9 procs=11 conns=8\n"
            .to_owned()
    }

    #[test]
    fn the_redirect_step_types_only_keys_the_lane_has_and_checks_the_terminal() {
        for (line, _) in REDIRECT_STEP {
            assert_eq!(text_keys(line).len(), line.len() + 1);
        }
        let wc = "[CON ] pid=9: $       2       4      20 h1\n";
        assert!(answered_with(wc, REDIRECT_STEP[3].1.unwrap()).is_ok());
        let quiet = "[SPWN] start program=hello pid=12 parent=9 grants=0x4\n\
                     [SPWN] child pid=12 ended Exited(0)\n\
                     [CON ] pid=9: $ \n";
        assert_eq!(check_redirected_hello(quiet, 9), Ok(12));
        let shown = "[SPWN] start program=hello pid=12 parent=9 grants=0x4\n\
                     [CON ] pid=12: hello: rd\n\
                     [SPWN] child pid=12 ended Exited(0)\n";
        assert!(check_redirected_hello(shown, 9)
            .unwrap_err()
            .contains("wrote to the terminal"));
        let running = "[SPWN] start program=hello pid=12 parent=9 grants=0x4\n";
        assert!(check_redirected_hello(running, 9).is_err());
    }

    #[test]
    fn the_file_step_types_only_keys_the_lane_has() {
        for (line, _) in file_step(123) {
            let keys = text_keys(line);
            assert_eq!(keys.len(), line.len() + 1);
            assert_eq!(keys.last(), Some(&(QCode::RET, false)));
        }
        assert_eq!(text_keys(">")[0], (QCode::DOT, true));
        let [_, cat, _, ls, _, documents, document] = file_step(123);
        assert_eq!(cat.1.as_deref(), Some("file-123"));
        assert_eq!(ls.1.as_deref(), Some("9  n2"));
        assert_eq!(documents.1.as_deref(), Some("8  d1"));
        assert_eq!(document.1.as_deref(), Some("doc-123"));
        assert_eq!(text_keys("D")[0], (QCode::D, true), "capitals are shifted");
        // `ls` pads the size; the [CON ] line carries it after the padding.
        let segment = "[CON ] pid=9: $        9  n2\n";
        assert!(answered_with(segment, "9  n2").is_ok());
        assert!(answered_with(segment, "19  n2").is_err());
    }

    #[test]
    fn a_good_terminal_boot_names_both_pids() {
        assert_eq!(
            check_boot(&boot()),
            Ok(Terminal {
                terminal_pid: 10,
                shell_pid: 9,
                console_pid: 3,
            })
        );
    }

    #[test]
    fn a_shell_without_its_session_right_fails_by_pid() {
        let text = boot().replace("rights=connect|session", "rights=connect");
        let error = check_boot(&text).unwrap_err();
        assert!(error.contains("pid=9"), "{error}");
        let text = boot().replace("[TERM] ready", "[TERM] waiting");
        assert!(check_boot(&text).unwrap_err().contains("[TERM] ready"));
        let text = boot().replace("ready text=on", "ready text=off");
        assert!(check_boot(&text).unwrap_err().contains("text=on"));
        let text = boot().replace("listed=5", "listed=1");
        assert!(check_boot(&text).unwrap_err().contains(LISTED));
    }

    #[test]
    fn a_rail_switch_must_name_the_app_and_a_window() {
        let line = "[IPC ] console pid=7: [SHELL] rail switch=playground window=1\n";
        assert!(switched(line, "playground").is_ok());
        assert!(switched(line, "terminal").is_err());
        let zero = "[IPC ] console pid=7: [SHELL] rail switch=terminal window=0\n";
        assert!(switched(zero, "terminal").is_err());
        assert!(
            switched("[SHELL] rail switch=terminal window=2", "terminal").is_err(),
            "no newline yet"
        );
    }

    #[test]
    fn the_rail_slots_are_inside_the_rail() {
        use clean_slate_ui::layout::RectExt;
        let rail = crate::m10_desktop_visual::rail(QualityTier::Q1);
        for (slot, _) in RAIL {
            let item = rail_item(QualityTier::Q1, slot).unwrap();
            assert!(rail.contains(center(item)), "slot {slot}");
        }
    }

    #[test]
    fn the_answer_must_name_the_terminal_shell() {
        assert!(answered("[CON ] pid=9: hello-9\n", 9).is_ok());
        assert!(answered("[CON ] pid=12: ~ # hello-9\n", 9).is_ok());
        assert!(answered("[CON ] pid=9: hello-8\n", 9).is_err());
        assert!(answered("[CON ] pid=9: hello-99\n", 9).is_err());
        assert!(
            answered("[CON ] pid=9: ~ # echo hello-$$\n", 9).is_err(),
            "the echoed command line is not the answer"
        );
    }

    #[test]
    fn text_keys_type_the_native_command_lines() {
        let keys = text_keys("fetch http://a.b:4001/");
        assert_eq!(keys.len(), 23);
        assert_eq!(keys[0], (QCode::F, false));
        assert_eq!(keys[10], (QCode::SEMICOLON, true), "the colon is shifted");
        assert_eq!(keys[11], (QCode::SLASH, false));
        assert_eq!(keys[14], (QCode::DOT, false));
        assert_eq!(keys[17], (QCode::N4, false));
        assert_eq!(keys[18], (QCode::N0, false));
        assert_eq!(keys[22], (QCode::RET, false));
        for (_, text, _) in NATIVE_COMMANDS {
            assert_eq!(text_keys(text).len(), text.len() + 1);
        }
        assert!(answered_with(
            "[CON ] pid=9: m7.fixture.test 10.77.0.50\n",
            NATIVE_COMMANDS[0].2
        )
        .is_ok());
        assert!(
            answered_with(
                "[CON ] pid=9: $ resolve m7.fixture.test\n",
                NATIVE_COMMANDS[0].2
            )
            .is_err(),
            "the echoed command line is not the answer"
        );
        assert!(answered_with("[CON ] pid=9: M9-FIXTURE-HTTP\n", NATIVE_COMMANDS[1].2).is_ok());
    }

    #[test]
    fn the_typed_keys_spell_echo_hello_pid() {
        let names: String = TYPED[..13]
            .iter()
            .map(|(key, shifted)| match (key.name(), shifted) {
                ("spc", _) => ' ',
                ("minus", _) => '-',
                ("4", true) => '$',
                (name, _) => name.chars().next().unwrap(),
            })
            .collect();
        assert_eq!(names, "echo hello-$$");
        assert_eq!(TYPED[13], (QCode::RET, false));
        assert_eq!(key_actions(QCode::N4, true).len(), 4);
    }

    #[test]
    fn the_console_residue_is_the_baseline_less_the_streams_not_back_yet() {
        let rows = Terminal {
            terminal_pid: 21,
            shell_pid: 20,
            console_pid: 19,
        };
        const APP_PID: u64 = 10;
        let baseline = "procs=11 caps=55 ws=7 conns=8 qreq=0";
        let snapshot = |counts: &str| {
            format!("[RSRC] snapshot compositor=4 desktop-shell=9 app=10 terminal=21 terminal-shell=20 {counts}
")
        };
        let reopened = "[CON ] pid=10: playground: console stream reopened
";
        let check = |segment: &str| check_console_residue(segment, rows, APP_PID, baseline);
        // The playground not yet woken: its stream and the serial shell's are both gone, and the
        // serial shell holds the work set it sleeps on between attempts (#505).
        assert_eq!(
            check(&snapshot("procs=11 caps=55 ws=8 conns=6 qreq=0")),
            Ok(())
        );
        assert!(check(&snapshot("procs=11 caps=55 ws=8 conns=7 qreq=0")).is_err());
        assert!(check(&snapshot("procs=11 caps=55 ws=7 conns=6 qreq=0"))
            .unwrap_err()
            .contains("reconnect work set"));
        // The playground connected again before the snapshot: only the serial shell's.
        let back = |counts: &str| format!("{reopened}{}", snapshot(counts));
        assert_eq!(check(&back("procs=11 caps=55 ws=8 conns=7 qreq=0")), Ok(()));
        assert!(check(&back("procs=11 caps=55 ws=8 conns=6 qreq=0")).is_err());
        // A reopened line after the snapshot does not count.
        let late = format!(
            "{}{reopened}",
            snapshot("procs=11 caps=55 ws=8 conns=7 qreq=0")
        );
        assert!(check(&late).is_err());
        // The serial shell reconnected on its own (#392), before or after the playground, and
        // destroyed its reconnect work set first.
        let shell = "[IPC ] console pid=6: [NSH ] console reconnected
";
        assert_eq!(
            check(&format!(
                "{shell}{}",
                snapshot("procs=11 caps=55 ws=7 conns=7 qreq=0")
            )),
            Ok(())
        );
        assert!(check(&format!(
            "{shell}{}",
            snapshot("procs=11 caps=55 ws=8 conns=7 qreq=0")
        ))
        .is_err());
        assert_eq!(
            check(&format!(
                "{shell}{}",
                back("procs=11 caps=55 ws=7 conns=8 qreq=0")
            )),
            Ok(())
        );
        assert!(check(&format!(
            "{shell}{}",
            back("procs=11 caps=55 ws=7 conns=7 qreq=0")
        ))
        .is_err());
        let late_shell = format!(
            "{}{shell}",
            snapshot("procs=11 caps=55 ws=7 conns=7 qreq=0")
        );
        assert!(check(&late_shell).is_err());
        let other_app = back("procs=11 caps=55 ws=8 conns=7 qreq=0").replace("pid=10:", "pid=11:");
        assert!(check(&other_app).is_err());
        assert!(check(&snapshot("procs=11 caps=56 ws=8 conns=6 qreq=0"))
            .unwrap_err()
            .contains("caps=56"));
        let other =
            snapshot("procs=11 caps=55 ws=8 conns=6 qreq=0").replace("terminal=21", "terminal=15");
        assert!(check(&other).is_err());
        assert_eq!(
            baseline_counts("[RSRC] baseline compositor=4 desktop-shell=9 app=10 terminal=11 terminal-shell=8 procs=11 conns=8\n"),
            Ok("procs=11 conns=8".to_owned())
        );
    }

    #[test]
    fn the_playground_writes_through_the_new_console_after_its_reissue() {
        let good = "[CONS] authority granted pid=30 port=22016:31 rights=serve registered=1 device=read|write\n\
                    [CONS] client reissued holder=10 port=22016:31\n\
                    [CON ] pid=10: playground: console stream reopened\n";
        assert_eq!(check_app_console_reopened(good, 10, 30), Ok(()));
        for (from, to) in [
            ("holder=10 port=22016:31", "holder=10 port=22016:5"),
            ("holder=10", "holder=11"),
            ("pid=10: playground", "pid=11: playground"),
            ("reopened", "open"),
            ("granted pid=30", "granted pid=29"),
        ] {
            let bad = good.replace(from, to);
            assert!(
                check_app_console_reopened(&bad, 10, 30).is_err(),
                "{from:?}"
            );
        }
        // The line must be one of its own, and come after the reissue.
        let glued = good.replace("[CON ] pid=10", "x[CON ] pid=10");
        assert!(check_app_console_reopened(&glued, 10, 30).is_err());
        let early = "[CON ] pid=10: playground: console stream reopened\n\
                     [CONS] authority granted pid=30 port=22016:31 rights=serve\n\
                     [CONS] client reissued holder=10 port=22016:31\n";
        assert!(check_app_console_reopened(early, 10, 30).is_err());
    }

    /// The terminal fault's output: the old window closes, the terminal is launched again, and
    /// its new window is created; `close_after` logs the old window's close after the new one.
    fn terminal_restart(close_after: bool) -> String {
        let closed = "[IPC ] console pid=4: [WIN ] closed windows=1\n";
        let created = format!(
            "[IPC ] console pid=4: [WIN ] created x=217 y=161 windows={} pid=21\n",
            if close_after { 3 } else { 2 }
        );
        format!(
            "[PROC] fault pid=13 vector=14 rip=0x1\n\
             {}[SVC ] launch service={TERMINAL} pid=21 gen=2\n\
             [IPC ] console pid=21: [TERM] start\n\
             {created}{}",
            if close_after { "" } else { closed },
            if close_after {
                "[IPC ] console pid=4: [WIN ] closed windows=2\n"
            } else {
                ""
            }
        )
    }

    /// The terminal's new window after a fault is found by its pid, whichever order the close
    /// and the create come in, and whatever other window maps in between.
    #[test]
    fn a_restarted_terminal_is_found_by_its_pid() {
        for close_after in [false, true] {
            let segment = terminal_restart(close_after);
            assert_eq!(
                terminal_window(&segment, 21),
                Some(Point { x: 217, y: 161 }),
                "close after: {close_after}"
            );
            assert_eq!(terminal_window(&segment, 13), None);
            // Before the new window's created line is whole there is nothing to click.
            let cut = segment.find("[WIN ] created x=217").unwrap() + 20;
            assert_eq!(terminal_window(&segment[..cut], 21), None);
        }
        // Another app's window created after the terminal's, at a cascade slot the terminal
        // does not have, is not taken for it.
        let segment = format!(
            "{}[IPC ] console pid=4: [WIN ] created x=121 y=65 windows=4 pid=9\n",
            terminal_restart(false)
        );
        assert_eq!(
            terminal_window(&segment, 21),
            Some(Point { x: 217, y: 161 })
        );
        assert_eq!(terminal_window(&segment, 9), None);
    }

    /// The boot's terminal window is the one its boot pid created, so a playground window that
    /// maps first, or a second one after it, does not move the lane's first click.
    #[test]
    fn the_boot_terminal_window_is_found_by_its_pid() {
        let banner = String::from_utf8_lossy(KERNEL_BOOT_BANNER).into_owned();
        let segment = format!(
            "{banner}\n\
             [SVC ] launch service={APP} pid=7 gen=1\n\
             [SVC ] launch service={TERMINAL} pid=13 gen=1\n\
             [IPC ] console pid=4: [WIN ] created x=121 y=65 windows=1 pid=7\n\
             [IPC ] console pid=4: [WIN ] created x=153 y=97 windows=2 pid=13\n\
             [IPC ] console pid=4: [WIN ] created x=185 y=129 windows=3 pid=9\n"
        );
        assert_eq!(terminal_window(&segment, 13), Some(Point { x: 153, y: 97 }));
        assert_eq!(terminal_window(&segment, 7), None);
    }

    /// The boot as CI saw it on PR #591: init settled with only one window mapped, and the
    /// second boot window came later. The lane's first click waits until both are up.
    #[test]
    fn the_first_click_waits_for_a_boot_window_that_maps_late() {
        let banner = String::from_utf8_lossy(KERNEL_BOOT_BANNER).into_owned();
        let settled = format!(
            "{banner}\n\
             [IPC ] console pid=13: [TERM] start\n\
             [IPC ] console pid=4: [WIN ] created x=121 y=65 windows=1 pid=7\n\
             [IPC ] console pid=1: [INIT] boot settled running=11 down=0 idle=4 done=1\n"
        );
        assert!(boot_windows_up(&settled)
            .unwrap_err()
            .contains("1 of the desktop's 2"));
        assert!(boot_windows_up("").is_err());
        let late =
            format!("{settled}[IPC ] console pid=4: [WIN ] created x=153 y=97 windows=2 pid=13\n");
        assert_eq!(boot_windows_up(&late), Ok(2));
        // A partial line does not count.
        assert!(boot_windows_up(&late[..late.len() - 1]).is_err());
    }

    /// A machine restarted in one session counts its windows from the second boot's banner.
    #[test]
    fn the_boot_windows_are_counted_in_the_boot_the_guest_is_in() {
        let banner = String::from_utf8_lossy(KERNEL_BOOT_BANNER).into_owned();
        let first = format!(
            "{banner}\n\
             [IPC ] console pid=4: [WIN ] created x=121 y=65 windows=1 pid=7\n\
             [IPC ] console pid=4: [WIN ] created x=153 y=97 windows=2 pid=13\n\
             [IPC ] console pid=4: [WIN ] created x=185 y=129 windows=3 pid=9\n"
        );
        assert_eq!(windows_now(this_boot(&first)), Some(3));
        let second = format!(
            "{first}[PWR ] reset\n{banner}\n\
             [IPC ] console pid=4: [WIN ] created x=121 y=65 windows=1 pid=7\n"
        );
        // The first boot's three windows are gone; one of the two boot windows is up.
        assert_eq!(windows_now(this_boot(&second)), Some(1));
        assert!(boot_windows_up(&second).is_err());
        // Before the second boot maps any window, the whole transcript still says three.
        let before_windows = format!("{first}[PWR ] reset\n{banner}\n");
        assert_eq!(windows_now(&before_windows), Some(3));
        assert_eq!(windows_now(this_boot(&before_windows)), None);
        assert!(boot_windows_up(&before_windows).is_err());
        let both =
            format!("{second}[IPC ] console pid=4: [WIN ] created x=153 y=97 windows=2 pid=13\n");
        assert_eq!(boot_windows_up(&both), Ok(2));
        assert_eq!(this_boot("no banner yet\n"), "no banner yet\n");
    }

    fn native_boot() -> String {
        boot().replace(
            "[SVC ] launch service=21505 pid=9 gen=1\n",
            "[SVC ] launch service=21505 pid=9 gen=1\n\
                 [IPC ] console pid=9: [NSH ] start pid=9\n\
                 [IPC ] console pid=9: [NSH ] ready home=on\n",
        )
    }

    #[test]
    fn hello_needs_the_shell_as_parent_its_session_output_and_exit_0() {
        let good = "[SPWN] start program=hello pid=21 parent=9 grants=0x4\n\
                    [CON ] pid=21: hello: a b\n\
                    [SPWN] child pid=21 ended Exited(0)\n";
        assert_eq!(check_hello(good, 9), Ok(21));
        assert!(check_hello(good, 8).unwrap_err().contains("pid=8"));
        let wider = good.replace("grants=0x4", "grants=0x5");
        assert!(check_hello(&wider, 9).is_err());
        let silent = good.replace("hello: a b", "hello: a");
        assert!(check_hello(&silent, 9).unwrap_err().contains("hello: a b"));
        let failed = good.replace("Exited(0)", "Exited(1)");
        assert!(check_hello(&failed, 9).unwrap_err().contains("Exited(0)"));
    }

    #[test]
    fn a_native_shell_boot_needs_its_profile_and_ready_line() {
        assert_eq!(
            check_native_boot(&native_boot()),
            Ok(Terminal {
                terminal_pid: 10,
                shell_pid: 9,
                console_pid: 3,
            })
        );
        let busybox = native_boot().replace(
            "terminal=on\n",
            "terminal=on\n[KERN] boot option shell=busybox: the shell rows run BusyBox\n",
        );
        assert!(check_native_boot(&busybox).unwrap_err().contains("BusyBox"));
        let text = native_boot().replace("[NSH ] ready", "[NSH ] waiting");
        assert!(check_native_boot(&text)
            .unwrap_err()
            .contains("[NSH ] ready"));
        // A shell without its home directory is not the shell the lane wants.
        let text = native_boot().replace("ready home=on", "ready home=off");
        assert!(check_native_boot(&text).unwrap_err().contains("home=on"));
        let text = native_boot().replace("rights=connect|session", "rights=connect");
        assert!(check_native_boot(&text).unwrap_err().contains("pid=9"));
    }

    #[test]
    fn ctrl_d_must_end_the_shell_and_start_a_new_one_beside_the_same_terminal() {
        let before = Terminal {
            terminal_pid: 10,
            shell_pid: 9,
            console_pid: 3,
        };
        let good = "[IPC ] console pid=9: [NSH ] exit reason=end-of-input status=0\n\
                    [SVC ] reaped service=21505 pid=9 residue=0\n\
                    [CONS] authority granted pid=14 port=22016:3 rights=connect|session\n\
                    [SVC ] authority service=21505 pid=14 counts matches-manifest=1\n\
                    [SVC ] launch service=21505 pid=14 gen=2\n\
                    [IPC ] console pid=14: [NSH ] ready home=on\n";
        assert_eq!(
            check_end_of_input(good, before),
            Ok(Terminal {
                shell_pid: 14,
                ..before
            })
        );
        let exit = good.replace("end-of-input", "console-gone");
        assert!(check_end_of_input(&exit, before).is_err());
        let terminal_went = format!("{good}[IPC ] console pid=10: [TERM] exit reason=closed\n");
        assert!(check_end_of_input(&terminal_went, before)
            .unwrap_err()
            .contains("terminal exited"));
        let relaunched = format!("{good}[SVC ] launch service=21251 pid=15 gen=2\n");
        assert!(check_end_of_input(&relaunched, before).is_err());
        assert!(
            check_end_of_input(&good.replace("pid=14: [NSH ] ready", "pid=14: x"), before).is_err()
        );
    }

    #[test]
    fn ctrl_d_is_one_ctrl_chord() {
        assert_eq!(CTRL_D.len(), 4);
        assert_eq!(
            CTRL_D[0],
            InputAction::Key {
                qcode: QCode::CTRL,
                down: true
            }
        );
        assert!(NATIVE_LAUNCHES.contains(&(TERMINAL_SHELL, 2)));
    }
}
