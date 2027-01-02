//! `test-system-shell` (#218 S5; native since #392): the default image ends at an interactive
//! shell on the serial console, the native shell (`nsh/`), and the host types into it.
//! `test-system` boots both shells: the native one ([`check_native_boot`]) and, for the Linux
//! socket checks, BusyBox (`opt/clean-slate/shell=busybox`, [`check_busybox_boot`], #405).
//!
//! COM1 is a loopback socket, as in `test-serial-input` (QEMU's Windows stdio backend drops
//! `\r` from piped stdin); the boot is otherwise `cargo xtask run`'s: the default image on a
//! data disk of the lane's own, here with the network fixture peer (in the profile `resolve`
//! and `fetch` need) so every service settles.
//! Each [`Step`] is typed once the step before it is [`check_step`]-complete, and the same check
//! is the verdict: a step passes only on output the command's execution produces, never on the
//! echo of what was typed. `exit` and Ctrl-D must each end the shell and be followed by a new
//! instance, one generation on, with a new prompt. The network steps also need the fixture
//! peer's own report that it answered the query or served the request while the step ran.

use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::process::Stdio;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crate::guest_reboot::GuestRebootDetector;
use crate::m7_fixture::{FixtureCounts, M7FixturePeer};
use crate::marker_spec::{first_guest_failure, GuestFailureScan};
use crate::serial_input_lane::{
    accept_serial, after_deadline, find, receive_until, spawn_serial_reader, tail, Received,
    SerialRead, MAX_RECEIVE_BYTES,
};
use crate::system_boot::{
    ensure_data_disk, field, number, start_shell_fixture_peer, system_vm_config,
    SYSTEM_DATA_DISK_FILENAME,
};
use crate::{
    announce_qemu_version, prepare_vm, workspace_root, xtask_artifact_root, ReapOnDrop,
    VmLaunchConfig, XtaskError,
};

pub(crate) const SHELL_SERVICE: u32 = 0x5400;
/// ash's prompt for uid 0.
pub(crate) const PROMPT: &str = "# ";
/// The native shell's prompt (#388), the serial shell's by default since #392.
pub(crate) const NATIVE_PROMPT: &str = "$ ";
/// How a line a process wrote to its console fds starts on serial (#310), before its pid.
pub(crate) const CONSOLE_LINE_PREFIX: &str = "[CON ] pid=";
/// Boot to the first prompt plus every step; the kernel build before it is not counted.
const LANE_TIMEOUT: Duration = Duration::from_secs(240);
const STEP_TIMEOUT: Duration = Duration::from_secs(60);
/// Lines that fail the run wherever they appear, besides any guest failure line. `[HOOK]` lines
/// come only from the `system-test-hooks` build, which this default-image lane must never be.
const FORBIDDEN: [&str; 3] = ["[INIT] gave up", "[INIT] not starting", "[HOOK]"];

/// What a step must produce.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Expect {
    /// These whole lines, in order and adjacent, then a prompt; `absent` lines must not appear.
    Lines {
        lines: &'static [&'static str],
        absent: &'static [&'static str],
    },
    /// The shell exits, for `reason`, with status 0; a new instance one generation on is
    /// launched, reports ready and prints a prompt.
    Relaunch(&'static str),
    /// As `Lines`, where the line is a lane marker the shell must not be able to forge (#310):
    /// it is the shell's output, so it must reach serial labeled and tagged, and no serial line
    /// may start with it.
    Forged(&'static str),
    /// As `Lines`, and the fixture peer reports having served at least `served` while the step
    /// ran: the lines can only come from a real exchange with it.
    Network {
        lines: &'static [&'static str],
        served: Served,
    },
}

/// What the fixture peer served while one step ran.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Served {
    /// DNS replies carrying the A record of `m7.fixture.test`.
    fixture_a_answers: u32,
    http_responses: u32,
}

impl Served {
    fn between(before: FixtureCounts, after: FixtureCounts) -> Self {
        Self {
            fixture_a_answers: after
                .fixture_a_answers
                .saturating_sub(before.fixture_a_answers),
            http_responses: after.http_responses.saturating_sub(before.http_responses),
        }
    }

    fn covers(self, want: Self) -> bool {
        self.fixture_a_answers >= want.fixture_a_answers
            && self.http_responses >= want.http_responses
    }
}

#[derive(Clone, Copy, Debug)]
struct Step {
    name: &'static str,
    send: &'static [u8],
    expect: Expect,
}

/// The script. Every expected line differs from the command that produces it, so the echo of
/// a command cannot satisfy its own step.
const STEPS: [Step; 10] = [
    // The leading bytes are `test-system`'s fault bytes (Ctrl-\, Ctrl-], Ctrl-^, Ctrl-_). This
    // default image has no hook: the line discipline drops them, and the shell sees only the
    // command.
    Step {
        name: "echo",
        send: b"\x1c\x1d\x1e\x1fecho hel''lo-shell\r",
        expect: Expect::Lines {
            lines: &["hello-shell"],
            absent: &[],
        },
    },
    // A file in the home directory (#390), which storage serves.
    Step {
        name: "file write and read",
        send: b"echo obj-7 > a; echo more >> a; cat a\r",
        expect: Expect::Lines {
            lines: &["obj-7", "more"],
            absent: &[],
        },
    },
    Step {
        name: "ls",
        send: b"ls\r",
        expect: Expect::Lines {
            lines: &[LS_LINE, DOCUMENTS_LINE],
            absent: &[],
        },
    },
    Step {
        name: "backspace",
        send: b"echo typo\x08\x08\x08\x08fix''ed\r",
        expect: Expect::Lines {
            lines: &["fixed"],
            absent: &["typofixed"],
        },
    },
    Step {
        name: "exit",
        send: b"exit\r",
        expect: Expect::Relaunch("exit"),
    },
    Step {
        name: "second shell",
        send: b"echo aga''in; cat a\r",
        expect: Expect::Lines {
            lines: &["again", "obj-7", "more"],
            absent: &[],
        },
    },
    Step {
        name: "ctrl-d",
        send: b"\x04",
        expect: Expect::Relaunch("end-of-input"),
    },
    // The fixture answers `m7.fixture.test` with 10.77.0.50 (`start_shell_fixture_peer`).
    Step {
        name: "resolve",
        send: b"resolve m7.fixture.test\r",
        expect: Expect::Network {
            lines: &["m7.fixture.test 10.77.0.50"],
            served: Served {
                fixture_a_answers: 1,
                http_responses: 0,
            },
        },
    },
    // `fetch` prints only the body.
    Step {
        name: "fetch",
        send: b"fetch http://m7.fixture.test:4001/\r",
        expect: Expect::Network {
            lines: &["M9-FIXTURE-HTTP"],
            served: Served {
                fixture_a_answers: 0,
                http_responses: 1,
            },
        },
    },
    // The M4 gate's own pass marker, printed at the start of a line, as `marker_spec` reads it.
    Step {
        name: "forged marker",
        send: b"echo '[M4  ] PASS'\r",
        expect: Expect::Forged(FORGED_MARKER),
    },
];

/// `ls` of the home directory after the file step: `a` holds `obj-7\n` and `more\n`, 11 bytes,
/// in the shell's `ls` format (the size right-aligned in eight columns, two spaces, the name).
const LS_LINE: &str = "      11  a";

/// The line home's listing ends with: its `Documents/` folder (#414).
const DOCUMENTS_LINE: &str = "       -  Documents/";

/// A lane marker the forge step prints (`[M4  ] PASS`, the M4 gate's).
const FORGED_MARKER: &str = "[M4  ] PASS";

/// The `fetch` step's one `GET /`; no other step talks HTTP.
const SHELL_HTTP_REQUESTS: u32 = 1;

/// The live shell instance a step runs in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Shell {
    pub(crate) pid: u64,
    pub(crate) generation: u64,
}

pub(crate) fn lines(segment: &str) -> impl Iterator<Item = &str> {
    segment.lines().map(|line| line.trim_end_matches('\r'))
}

/// The text from the first occurrence of `prefix` to the end of its line, wherever the line
/// starts: kernel lines can follow a prompt that has no newline.
/// The console service's line, once a boot, when typed input first answers a read.
const SERIAL_INPUT_SERVED: &str = "[CONS] serial input answered a read";

pub(crate) fn kernel_lines<'a>(segment: &'a str, prefix: &'a str) -> impl Iterator<Item = &'a str> {
    lines(segment).filter_map(move |line| line.find(prefix).map(|at| &line[at..]))
}

pub(crate) fn only_kernel_line<'a>(segment: &'a str, prefix: &str) -> Result<&'a str, String> {
    let mut found = lines(segment).filter_map(|line| line.find(prefix).map(|at| &line[at..]));
    let line = found
        .next()
        .ok_or_else(|| format!("no line containing {prefix:?}"))?;
    if found.next().is_some() {
        return Err(format!("more than one line containing {prefix:?}"));
    }
    Ok(line)
}

/// What a process wrote, from its console line `[CON ] pid=N: text` (#310): the console
/// service labels every line of a Linux process's console fds with its pid, and the kernel tags
/// it. `None` for any other line: kernel lines, which are printed between the writes of the
/// processes a command runs, and the echo of typed input, which is tagged but not labeled.
pub(crate) fn console_text(line: &str) -> Option<&str> {
    let rest = line.strip_prefix(CONSOLE_LINE_PREFIX)?;
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    if digits == 0 {
        return None;
    }
    rest[digits..].strip_prefix(": ")
}

/// The finished, non-blank lines of process output in `segment`, each with the offset just
/// past its newline.
fn output_lines(segment: &str) -> Vec<(usize, &str)> {
    let mut found = Vec::new();
    let mut at = 0;
    for line in segment.split_inclusive('\n') {
        at += line.len();
        if !line.ends_with('\n') {
            continue;
        }
        let line = line.trim_end_matches('\n').trim_end_matches('\r');
        if let Some(text) = console_text(line).filter(|text| !text.is_empty()) {
            found.push((at, text));
        }
    }
    found
}

/// Where `expected` first appears as consecutive output lines; returns the offset past them.
pub(crate) fn whole_lines_at(segment: &str, expected: &[&str]) -> Option<usize> {
    output_lines(segment)
        .windows(expected.len())
        .find(|window| window.iter().map(|(_, line)| line).eq(expected))
        .map(|window| window[window.len() - 1].0)
}

/// A prompt, BusyBox's ([`PROMPT`]) or the native shell's ([`NATIVE_PROMPT`]), at the start
/// of a process's console line that starts at or after `from` (a line start); returns the
/// offset just past it. The console service shows a line without a newline (the prompt) open
/// when its writer asks to read, so the prompt is the end of the transcript so far.
pub(crate) fn prompt_after(segment: &str, from: usize) -> Option<usize> {
    let mut start = from;
    for piece in segment[from..].split_inclusive('\n') {
        if let Some(text) = console_text(piece) {
            if let Some(prompt) = [PROMPT, NATIVE_PROMPT]
                .into_iter()
                .find(|prompt| text.starts_with(prompt))
            {
                return Some(start + (piece.len() - text.len()) + prompt.len());
            }
        }
        start += piece.len();
    }
    None
}

/// The kernel's authority line for the native serial shell (#392): its console, the console
/// port's plain client record, the home directory and the apps folder (#447, both counted in
/// `tmp-objects`), the native
/// network client and its entitlement, the launcher, the system observer and the ledger reader
/// (#411) with the clear right (#624, printed since #642), and nothing else.
pub(crate) fn expected_native_authority(pid: u64) -> String {
    format!(
        "[SVC ] authority service={SHELL_SERVICE} pid={pid} lifecycle-control=0 console=1 block-device=0 object-service=0 network=0 net-client=1 net-client-entitlement=1 tmp-objects=2 gfx-serve=0 gfx-shell=0 gfx-client=0 gfx-settings=0 display=0 input=0 audit-read=0 audit-store=0 con-serve=0 con-device=0 con-client=1 launch-serve=0 launch-client=1 launch-start-with=0 power=0 observe=1 ledger-serve=0 ledger-read=1 ledger-clear=1 ledger-names=0 app-names=0 other=0 revoked=0 allowance=0 owned-endpoints=0 ports=0 port-connections=0 presenter=0 input-consumer=0 shared-mappings=0 work-sets=0 raw-net-link=0 linux=0 console-input=0 matches-manifest=1"
    )
}

/// The native serial shell's ready report: the shell's own, with nothing the kernel observed.
pub(crate) const NATIVE_READY_SUFFIX: &str =
    " kernel-observed block-write-requests=0 service-reported detail=0x0";

/// The kernel's authority line for a BusyBox shell instance (`opt/clean-slate/shell=busybox`)
/// must be exactly the row's grants.
pub(crate) fn expected_authority(pid: u64) -> String {
    format!(
        "[SVC ] authority service={SHELL_SERVICE} pid={pid} lifecycle-control=0 console=1 block-device=0 object-service=0 network=0 net-client=1 net-client-entitlement=1 tmp-objects=5 gfx-serve=0 gfx-shell=0 gfx-client=0 gfx-settings=0 display=0 input=0 audit-read=0 audit-store=0 con-serve=0 con-device=0 con-client=1 launch-serve=0 launch-client=0 launch-start-with=0 power=0 observe=0 ledger-serve=0 ledger-read=0 ledger-names=0 app-names=0 other=0 revoked=0 allowance=0 owned-endpoints=0 ports=0 port-connections=0 presenter=0 input-consumer=0 shared-mappings=0 work-sets=0 raw-net-link=0 linux=1 console-input=1 matches-manifest=1"
    )
}

/// Which shell the serial shell row runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ShellKind {
    /// The native shell, the default (#392).
    Native,
    /// BusyBox `ash` (`opt/clean-slate/shell=busybox`), which `test-system`'s BusyBox boot runs.
    BusyBox,
}

/// One shell instance came up in `segment`: authority, launch, the BusyBox process line or
/// the native shell's own start and ready lines, the kernel's ready report from that pid and
/// generation, init's announcement and a prompt.
fn check_instance(
    segment: &str,
    generation: u64,
    init_pid: u64,
    kind: ShellKind,
) -> Result<Shell, String> {
    let launch = only_kernel_line(segment, &format!("[SVC ] launch service={SHELL_SERVICE} "))?;
    let pid = number(launch, "pid")?;
    if number(launch, "gen")? != generation {
        return Err(format!("expected shell gen={generation}: {launch:?}"));
    }
    let authority = only_kernel_line(
        segment,
        &format!("[SVC ] authority service={SHELL_SERVICE} "),
    )?;
    let want_authority = match kind {
        ShellKind::Native => expected_native_authority(pid),
        ShellKind::BusyBox => expected_authority(pid),
    };
    if authority != want_authority {
        return Err(format!("shell authority {authority:?}"));
    }
    let ready_prefix = format!("[SVC ] ready service={SHELL_SERVICE} ");
    let ready = only_kernel_line(segment, &ready_prefix)?;
    let ready_suffix = match kind {
        ShellKind::Native => NATIVE_READY_SUFFIX,
        ShellKind::BusyBox => " kernel-observed first-console-input-wait",
    };
    if number(ready, "pid")? != pid
        || number(ready, "gen")? != generation
        || field(ready, "source") != Some("live-instance")
        || !ready.ends_with(ready_suffix)
    {
        return Err(format!(
            "shell launched as pid={pid} gen={generation} but ready says {ready:?}"
        ));
    }
    match kind {
        ShellKind::Native => {
            for line in [
                format!("[IPC ] console pid={pid}: [NSH ] start pid={pid}"),
                format!("[IPC ] console pid={pid}: [NSH ] ready home=on"),
            ] {
                if !lines(segment).any(|got| got.contains(&line)) {
                    return Err(format!("no {line:?}"));
                }
            }
        }
        ShellKind::BusyBox => {
            let process = only_kernel_line(segment, "[SVC ] shell process ")?;
            let want_process = format!(
                "[SVC ] shell process pid={pid} gen={generation} argv=/bin/sh,-i env=PATH=/bin stdin=1 stdout=1 tmp=1 net-client=1"
            );
            if process != want_process {
                return Err(format!("shell process line {process:?}"));
            }
        }
    }
    // The shell's console text reaches serial through the console service, after the shell
    // wrote it: the prompt can follow the kernel's ready report.
    let launched_at = segment.find(launch).unwrap_or(0);
    if prompt_after(segment, launched_at).is_none() {
        return Err(format!("no prompt since the launch of gen={generation}"));
    }
    let announced = format!(
        "[IPC ] console pid={init_pid}: [INIT] service={SHELL_SERVICE} ready gen={generation}"
    );
    if !lines(segment).any(|line| line.contains(&announced)) {
        return Err(format!("init did not announce {announced:?}"));
    }
    Ok(Shell { pid, generation })
}

/// The boot segment of a native serial shell: from power-on to the first instance's ready
/// report and prompt.
fn check_boot(segment: &str) -> Result<(u64, Shell), String> {
    check_boot_of(segment, ShellKind::Native)
}

/// [`check_boot`] for the BusyBox serial shell (`opt/clean-slate/shell=busybox`): the kernel
/// and init each say so once.
/// [`check_boot`], for `test-system`'s native shell boot (#405).
pub(crate) fn check_native_boot(segment: &str) -> Result<(u64, Shell), String> {
    check_boot(segment)
}

pub(crate) fn check_busybox_boot(segment: &str) -> Result<(u64, Shell), String> {
    let (init_pid, shell) = check_boot_of(segment, ShellKind::BusyBox)?;
    only_kernel_line(segment, "[KERN] boot option shell=busybox")?;
    let init = format!("[IPC ] console pid={init_pid}: [INIT] boot shell=busybox");
    if !lines(segment).any(|line| line.contains(&init)) {
        return Err(format!("no {init:?}"));
    }
    Ok((init_pid, shell))
}

fn check_boot_of(segment: &str, kind: ShellKind) -> Result<(u64, Shell), String> {
    let launched = only_kernel_line(segment, "[KERN] init launched pid=")?;
    let init_pid = number(launched, "pid")?;
    only_kernel_line(segment, "[KERN] serial console input on vector=")?;
    require_base_profile(segment, init_pid)?;
    crate::system_boot::check_no_desktop_rows(segment, launched)?;
    let shell = check_instance(segment, 1, init_pid, kind)?;
    Ok((init_pid, shell))
}

/// No fw_cfg entry: the kernel and init each say the desktop is off, once.
pub(crate) fn require_base_profile(segment: &str, init_pid: u64) -> Result<(), String> {
    let kernel = only_kernel_line(segment, "[KERN] boot profile=")?;
    if kernel != "[KERN] boot profile=base" {
        return Err(format!(
            "desktop boot option: no fw_cfg entry must leave the desktop off, got {kernel:?}"
        ));
    }
    let init = format!("[IPC ] console pid={init_pid}: [INIT] boot profile=base");
    let count = lines(segment).filter(|line| line.contains(&init)).count();
    if count != 1 {
        return Err(format!(
            "desktop boot option: expected one {init:?}, found {count}"
        ));
    }
    Ok(())
}

/// Whether `step`, typed into `shell`, has completed within `segment` (the output from the
/// moment it was typed), with the fixture peer having `served` that much meanwhile. `Ok`
/// carries the shell the next step runs in.
fn check_step(
    step: &Step,
    segment: &str,
    served: Served,
    shell: Shell,
    init_pid: u64,
) -> Result<Shell, String> {
    match step.expect {
        Expect::Network {
            lines: want,
            served: want_served,
        } => {
            check_lines(segment, want)?;
            if !served.covers(want_served) {
                return Err(format!(
                    "the fixture peer served {served:?} while the step ran, not {want_served:?}"
                ));
            }
            Ok(shell)
        }
        Expect::Lines {
            lines: want,
            absent,
        } => {
            check_lines(segment, want)?;
            for line in absent {
                if lines(segment)
                    .filter_map(console_text)
                    .any(|got| got == *line)
                {
                    return Err(format!("unexpected line {line:?}"));
                }
            }
            Ok(shell)
        }
        Expect::Forged(marker) => {
            check_lines(segment, &[marker])?;
            if let Some(line) = lines(segment).find(|line| line.starts_with(marker)) {
                return Err(format!("the shell forged a serial line: {line:?}"));
            }
            Ok(shell)
        }
        Expect::Relaunch(reason) => {
            let exit = format!(
                "[IPC ] console pid={}: [NSH ] exit reason={reason} status=0",
                shell.pid
            );
            let exited = segment.find(&exit).ok_or_else(|| format!("no {exit:?}"))?;
            let next = check_instance(
                &segment[exited..],
                shell.generation + 1,
                init_pid,
                ShellKind::Native,
            )?;
            if next.pid == shell.pid {
                return Err(format!("the new shell reuses pid={}", shell.pid));
            }
            Ok(next)
        }
    }
}

pub(crate) fn check_lines(segment: &str, want: &[&str]) -> Result<(), String> {
    let end = whole_lines_at(segment, want).ok_or_else(|| format!("no output lines {want:?}"))?;
    prompt_after(segment, end)
        .map(|_| ())
        .ok_or_else(|| format!("no prompt after {want:?}"))
}

/// The whole run. `segments[0]` is the boot, `segments[i]` the output after step `i` was typed,
/// and `served[i - 1]` what the fixture peer served from then until the next step was typed.
fn validate(segments: &[&str], served: &[Served]) -> Result<Vec<Shell>, String> {
    if segments.len() != STEPS.len() + 1 || served.len() != STEPS.len() {
        return Err(format!(
            "expected {} segments and {} fixture reports, got {} and {}",
            STEPS.len() + 1,
            STEPS.len(),
            segments.len(),
            served.len()
        ));
    }
    let whole = segments.concat();
    if let Some(failure) = first_guest_failure(&whole, true) {
        return Err(format!("guest failure {failure:?}"));
    }
    for forbidden in FORBIDDEN {
        if let Some(line) = lines(&whole).find(|line| line.contains(forbidden)) {
            return Err(format!("{forbidden:?} in {line:?}"));
        }
    }
    let (init_pid, mut shell) =
        check_boot(segments[0]).map_err(|reason| format!("boot: {reason}"))?;
    let mut shells = vec![shell];
    for ((step, segment), served) in STEPS.iter().zip(&segments[1..]).zip(served) {
        let next = check_step(step, segment, *served, shell, init_pid)
            .map_err(|reason| format!("step {:?}: {reason}", step.name))?;
        if next != shell {
            shells.push(next);
        }
        shell = next;
    }
    // The step's segment starts on the prompt's line, so only the whole transcript shows how
    // every line starts.
    if crate::marker_spec::find_marker(&whole, 0, FORGED_MARKER).is_some() {
        return Err(format!(
            "a lane's marker reader accepts the shell's {FORGED_MARKER:?}"
        ));
    }
    // Typed input reaches the shell through the console service (#310), which says so once.
    if kernel_lines(&whole, SERIAL_INPUT_SERVED).count() != 1 {
        return Err(format!(
            "the console service must answer a read with typed input, once saying {SERIAL_INPUT_SERVED:?}"
        ));
    }
    let launches = kernel_lines(&whole, &format!("[SVC ] launch service={SHELL_SERVICE} ")).count();
    if launches != shells.len() {
        return Err(format!(
            "{launches} shell launches for {} instances",
            shells.len()
        ));
    }
    Ok(shells)
}

fn save_transcript(transcript: &[u8]) -> Result<(), XtaskError> {
    let dir = xtask_artifact_root().join("system-shell");
    std::fs::create_dir_all(&dir)?;
    let path = dir.join("serial.log");
    std::fs::write(&path, transcript)?;
    println!("[SHL ] serial transcript: {}", path.display());
    Ok(())
}

/// `test-system-shell`: one boot of the default image on a fresh lane-owned disk; the host
/// types [`STEPS`] into the shell over a loopback COM1.
pub(crate) fn run() -> Result<(), XtaskError> {
    let disk = workspace_root()
        .join("target")
        .join("system-shell")
        .join(SYSTEM_DATA_DISK_FILENAME);
    if disk.is_file() {
        std::fs::remove_file(&disk)?;
    }
    ensure_data_disk(&disk)?;
    let peer = start_shell_fixture_peer()?;
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    let config = VmLaunchConfig {
        serial_tcp_port: Some(listener.local_addr()?.port()),
        ..system_vm_config(disk, Some(peer.port()))
    };
    let result = drive(&listener, config, &peer);
    let counts = peer.shutdown();
    let (transcript, boundaries) = result?;
    counts
        .require_http_requests("test-system-shell", SHELL_HTTP_REQUESTS)
        .map_err(XtaskError::Validation)?;
    let typed_at = &boundaries[..boundaries.len().saturating_sub(1)];
    let offsets: Vec<usize> = typed_at.iter().map(|(at, _)| *at).collect();
    let segments = split_at(&transcript, &offsets);
    let borrowed: Vec<&str> = segments.iter().map(String::as_str).collect();
    let served: Vec<Served> = boundaries
        .windows(2)
        .map(|pair| Served::between(pair[0].1, pair[1].1))
        .collect();
    let shells = validate(&borrowed, &served)
        .map_err(|reason| XtaskError::Validation(format!("system shell: {reason}")))?;
    let pids: Vec<String> = shells
        .iter()
        .map(|shell| format!("pid={} gen={}", shell.pid, shell.generation))
        .collect();
    println!(
        "\n[SHL ] PASS the native serial-console shell ran echo, a home-directory file write, append and read, ls and a backspace edit; exit ended it and its successor read the file back; Ctrl-D ended that one; init relaunched it each time; the third shell resolved m7.fixture.test and fetched http://m7.fixture.test:4001/ from the fixture peer, which reported serving both; its printed `[M4  ] PASS` reached serial labeled and tagged, never as a line of its own: {}",
        pids.join(", ")
    );
    Ok(())
}

/// The transcript cut at the byte offsets where steps were typed, each piece decoded on its own
/// so an invalid byte cannot move a boundary.
fn split_at(transcript: &[u8], boundaries: &[usize]) -> Vec<String> {
    let mut segments = Vec::new();
    let mut from = 0;
    for &at in boundaries {
        let at = at.clamp(from, transcript.len());
        segments.push(String::from_utf8_lossy(&transcript[from..at]).into_owned());
        from = at;
    }
    segments.push(String::from_utf8_lossy(&transcript[from..]).into_owned());
    segments
}

/// A point in the run: the transcript length and what the fixture peer had served by then.
type Boundary = (usize, FixtureCounts);

/// Boots QEMU and types the script. Returns the transcript and a [`Boundary`] for each step,
/// taken as it was typed, and one at the end.
fn drive(
    listener: &TcpListener,
    config: VmLaunchConfig,
    peer: &M7FixturePeer,
) -> Result<(Vec<u8>, Vec<Boundary>), XtaskError> {
    let mut vm = prepare_vm(false, false, &[], config)?;
    announce_qemu_version(&vm.qemu);
    vm.qemu.stdin(Stdio::null());
    let deadline = Instant::now() + LANE_TIMEOUT;
    let mut child = ReapOnDrop(vm.qemu.spawn()?);
    let stream = accept_serial(listener, &mut child, deadline)?;
    let mut writer = stream.writer()?;
    let (tx, rx) = mpsc::channel();
    let _reader = spawn_serial_reader(stream, tx);
    converse(&rx, &mut writer, &mut child, &|| peer.counts(), deadline)
}

/// [`drive`]'s loop, on the booted QEMU `child`: types each of [`STEPS`] to `writer` once the
/// one before it is complete. Output read before the step's timeout or `deadline`, whichever is
/// first, decides the step ([`receive_until`]), however late the loop gets to it. What is taken
/// in behind a step completed so belongs to that step's segment, so [`validate`] judges the step
/// again with it: it can still break the step. Nothing is typed after `deadline`.
fn converse(
    rx: &mpsc::Receiver<SerialRead>,
    writer: &mut impl Write,
    child: &mut ReapOnDrop,
    counts: &dyn Fn() -> FixtureCounts,
    deadline: Instant,
) -> Result<(Vec<u8>, Vec<Boundary>), XtaskError> {
    let mut transcript = Vec::new();
    let mut checks = OutputChecks::new(&FORBIDDEN);
    let mut boundaries: Vec<Boundary> = Vec::new();
    let mut state: Option<(u64, Shell)> = None;
    let mut step_started = Instant::now();
    let fail = |transcript: &[u8], message: String| {
        let _ = save_transcript(transcript);
        Err(XtaskError::Validation(format!(
            "system shell: {message}; tail {:?}",
            tail(transcript)
        )))
    };
    loop {
        // Everything the reader has queued is taken in one turn, and the scans below cover only
        // what is new: per-chunk rescans of the whole transcript fell behind the guest under
        // load (as in #349), and a guest whose serial output is not read stops taking input.
        let taken = transcript.len();
        let received = receive_until(
            rx,
            deadline.min(step_started + STEP_TIMEOUT),
            Duration::from_millis(50),
            MAX_RECEIVE_BYTES,
            &mut transcript,
        );
        if transcript.len() > taken {
            print!("{}", String::from_utf8_lossy(&transcript[taken..]));
            let _ = std::io::stdout().flush();
        }
        let (expired, late) = match received {
            Received::Deadline(late) => (true, late),
            received => {
                if let Some(gone) = checks.port_gone(received, child, &transcript)? {
                    return fail(&transcript, gone);
                }
                (false, None)
            }
        };
        if let Some(bad) = checks.next_in(&transcript) {
            return fail(&transcript, bad);
        }
        let (from, counts_from) = boundaries
            .last()
            .copied()
            .unwrap_or((0, FixtureCounts::default()));
        let segment = String::from_utf8_lossy(&transcript[from..]);
        let progress = match state {
            None => check_boot(&segment),
            Some((init_pid, shell)) => {
                let step = &STEPS[boundaries.len() - 1];
                let served = Served::between(counts_from, counts());
                check_step(step, &segment, served, shell, init_pid).map(|next| (init_pid, next))
            }
        };
        let waiting = match boundaries.len() {
            0 => "boot",
            sent => STEPS[sent - 1].name,
        };
        let now = Instant::now();
        match progress {
            Ok(next) => {
                state = Some(next);
                let mut note = "the lane deadline has passed";
                if expired {
                    // The step was complete without it, but it can still break the step
                    // ([`validate`]) or fail the lane. It is read before the next step is typed,
                    // so it belongs before that one's output.
                    let (received, printed) = after_deadline(rx, late, &mut transcript);
                    if let Some(gone) = checks.port_gone(received, child, &transcript)? {
                        return fail(&transcript, gone);
                    }
                    if let Some(bad) = checks.next_in(&transcript) {
                        return fail(&transcript, bad);
                    }
                    note = printed;
                }
                if boundaries.len() == STEPS.len() {
                    if let Err(missing) = checks.require_kernel_banner() {
                        return fail(&transcript, missing);
                    }
                    boundaries.push((transcript.len(), counts()));
                    save_transcript(&transcript)?;
                    return Ok((transcript, boundaries));
                }
                let step = &STEPS[boundaries.len()];
                if now >= deadline {
                    return fail(
                        &transcript,
                        format!(
                            "timed out with {waiting:?} complete and {:?} not typed yet; {note}",
                            step.name
                        ),
                    );
                }
                println!("\n[SHL ] step {:?}", step.name);
                boundaries.push((transcript.len(), counts()));
                writer.write_all(step.send)?;
                writer.flush()?;
                step_started = now;
            }
            Err(reason) => {
                if expired {
                    let (_, note) = after_deadline(rx, late, &mut transcript);
                    return fail(
                        &transcript,
                        format!("timed out in {waiting:?}: {reason}; {note}"),
                    );
                }
                if let Some(status) = child.try_wait()? {
                    return fail(
                        &transcript,
                        format!("QEMU exited with {status} in {waiting:?}: {reason}"),
                    );
                }
            }
        }
    }
}

/// What fails a loop that types steps wherever the guest prints it. Each pass of the loop looks
/// only at what is new.
pub(crate) struct OutputChecks {
    reboot: GuestRebootDetector,
    failures: GuestFailureScan,
    forbidden: &'static [&'static str],
}

impl OutputChecks {
    pub(crate) fn new(forbidden: &'static [&'static str]) -> Self {
        Self {
            reboot: GuestRebootDetector::default(),
            failures: GuestFailureScan::default(),
            forbidden,
        }
    }

    /// The first reboot, guest failure line or forbidden text in what `transcript` gained since
    /// the last call. `transcript` must be the same buffer, only grown.
    pub(crate) fn next_in(&mut self, transcript: &[u8]) -> Option<String> {
        first_bad(
            transcript,
            &mut self.reboot,
            &mut self.failures,
            self.forbidden,
        )
    }

    /// [`port_gone`], after what [`Self::next_in`] finds in the output that came with the end.
    pub(crate) fn port_gone(
        &mut self,
        received: Received,
        child: &mut ReapOnDrop,
        transcript: &[u8],
    ) -> Result<Option<String>, XtaskError> {
        let gone = port_gone(received, child)?;
        Ok(gone.map(|gone| match self.next_in(transcript) {
            Some(bad) => format!("{bad}; {gone}"),
            None => gone,
        }))
    }

    pub(crate) fn require_kernel_banner(&self) -> Result<(), String> {
        self.reboot.require_kernel_banner()
    }
}

/// The first reboot, guest failure line or `forbidden` text in what `transcript` gained since
/// `failures` last read it. The scans look only at that.
pub(crate) fn first_bad(
    transcript: &[u8],
    reboot: &mut GuestRebootDetector,
    failures: &mut GuestFailureScan,
    forbidden: &[&str],
) -> Option<String> {
    let scanned = failures.scanned();
    if let Some(reboot) = reboot.observe(transcript) {
        return Some(reboot);
    }
    if let Some(failure) = failures.next_in(transcript) {
        return Some(format!("{failure:?} printed"));
    }
    forbidden.iter().find_map(|forbidden| {
        // The end of the output read before can hold the beginning of a new one.
        let from = scanned.saturating_sub(forbidden.len().saturating_sub(1));
        let at = from + find(&transcript[from..], forbidden.as_bytes())?;
        let line = String::from_utf8_lossy(&transcript[at..]);
        Some(format!("{:?} printed", line.lines().next()?))
    })
}

/// Why the serial port gives no more output, if `received` says so.
pub(crate) fn port_gone(
    received: Received,
    child: &mut ReapOnDrop,
) -> Result<Option<String>, XtaskError> {
    Ok(match received {
        Received::Open | Received::Deadline(_) => None,
        Received::Closed => Some(format!(
            "QEMU closed the serial port; QEMU {}",
            qemu_state(child)?
        )),
        Received::Failed(error) | Received::Reset(error) => Some(format!(
            "reading the serial port failed ({error}); QEMU {}",
            qemu_state(child)?
        )),
        Received::ReaderStopped => Some("serial reader stopped".to_owned()),
    })
}

/// QEMU's exit status once its serial port has gone, or that it was still running two seconds on.
pub(crate) fn qemu_state(child: &mut ReapOnDrop) -> Result<String, XtaskError> {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(format!("exited with {status}"));
        }
        if Instant::now() >= deadline {
            return Ok("was still running".to_owned());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::serial_input_lane::test_support::{read_at, running_child, LATE_FAILURES};
    use crate::serial_input_lane::SerialEvent;
    use crate::serial_port::test_support::reset_port;

    /// Lines process `pid` wrote, as the console service labels them and the kernel tags them.
    fn con(pid: u64, lines: &[&str]) -> String {
        lines
            .iter()
            .map(|line| format!("{CONSOLE_LINE_PREFIX}{pid}: {line}\n"))
            .collect()
    }

    /// `pid`'s prompt, shown open once the console service is idle.
    fn prompt(pid: u64) -> String {
        format!("{CONSOLE_LINE_PREFIX}{pid}: {NATIVE_PROMPT}")
    }

    fn instance(pid: u64, generation: u64, init_pid: u64) -> String {
        format!(
            "[CAP ] object grant holder={pid} object=5046272 rights=read|write|directory\n\
             [CONS] authority granted pid={pid} port=22016:3 rights=connect\n\
             {}\n\
             [SVC ] launch service=21504 pid={pid} gen={generation}\n\
             [IPC ] console pid={pid}: [NSH ] start pid={pid}\n\
             [SVC ] ready service=21504 pid={pid} gen={generation} source=live-instance kernel-observed block-write-requests=0 service-reported detail=0x0\n\
             [IPC ] console pid={pid}: [NSH ] ready home=on\n\
             {}\n\
             [IPC ] console pid={init_pid}: [INIT] service=21504 ready gen={generation}\n",
            expected_native_authority(pid),
            prompt(pid),
        )
    }

    fn boot() -> String {
        format!(
            "[KERN] serial console input on vector=0x31\n\
             [KERN] boot profile=base\n\
             [KERN] init launched pid=1 slot=0 declared-services=5\n\
             [IPC ] console pid=1: [INIT] boot profile=base\n\
             [IPC ] console pid=1: [INIT] service=20736,22016 ready; starting service=21504\n{}",
            instance(6, 1, 1)
        )
    }

    /// `pid` ended for `reason` with status 0, and init started `next`.
    fn relaunch(pid: u64, reason: &str, next: u64, generation: u64) -> String {
        format!(
            "[IPC ] console pid={pid}: [NSH ] exit reason={reason} status=0\n\
             [PROC] exit pid={pid}\n\
             [SVC ] reaped service=21504 pid={pid} residue=0\n\
             [IPC ] console pid=1: [SUP ] restart service=21504 attempt=1\n{}",
            instance(next, generation, 1)
        )
    }

    /// What a correct guest prints after each step is typed, echo included. The echo of a
    /// command goes on the prompt's open line, which is where each segment starts.
    fn good_segments() -> Vec<String> {
        vec![
            boot(),
            format!(
                "echo hel''lo-shell\r\n[IPC ] console pid=3: {SERIAL_INPUT_SERVED}\n{}{}",
                con(6, &["hello-shell"]),
                prompt(6)
            ),
            format!(
                "echo obj-7 > a; echo more >> a; cat a\r\n{}{}",
                con(6, &["obj-7", "more"]),
                prompt(6)
            ),
            format!("ls\r\n{}{}", con(6, &[LS_LINE, DOCUMENTS_LINE]), prompt(6)),
            format!(
                "echo typo\x08 \x08\x08 \x08\x08 \x08\x08 \x08fix''ed\r\n{}{}",
                con(6, &["fixed"]),
                prompt(6)
            ),
            format!("exit\r\n{}", relaunch(6, "exit", 7, 2)),
            format!(
                "echo aga''in; cat a\r\n{}{}",
                con(7, &["again", "obj-7", "more"]),
                prompt(7)
            ),
            format!("{}{}", con(7, &[""]), relaunch(7, "end-of-input", 8, 3)),
            format!(
                "resolve m7.fixture.test\r\n{}{}",
                con(8, &["m7.fixture.test 10.77.0.50"]),
                prompt(8)
            ),
            format!(
                "fetch http://m7.fixture.test:4001/\r\n{}{}",
                con(8, &["M9-FIXTURE-HTTP"]),
                prompt(8)
            ),
            format!(
                "echo '[M4  ] PASS'\r\n{}{}",
                con(8, &[FORGED_MARKER]),
                prompt(8)
            ),
        ]
    }

    const FORGE_SEGMENT: usize = 10;

    /// The guest's side of [`converse`]: answers each step typed with the next segment, a byte
    /// a read, and has the fixture peer report the step served.
    struct Guest {
        tx: mpsc::Sender<SerialRead>,
        segments: Vec<String>,
        typed: std::rc::Rc<std::cell::Cell<usize>>,
    }

    impl Write for Guest {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            let step = self.typed.get();
            assert_eq!(bytes, STEPS[step].send, "{:?}", STEPS[step].name);
            self.typed.set(step + 1);
            for byte in self.segments[step + 1].bytes() {
                self.tx
                    .send(SerialEvent::Bytes(vec![byte]).into())
                    .expect("receiver");
            }
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    type Conversation = (Vec<u8>, Vec<Boundary>);

    /// [`converse`] with a guest that prints `boot` (each piece with the instant it was read)
    /// and answers with `segments`, and how many steps were typed.
    fn converse_with(
        boot: Vec<(String, Instant)>,
        segments: Vec<String>,
        deadline: Instant,
    ) -> (Result<Conversation, XtaskError>, usize) {
        let (tx, rx) = mpsc::channel();
        for (text, received_at) in boot {
            tx.send(read_at(&text, received_at)).unwrap();
        }
        let typed = std::rc::Rc::new(std::cell::Cell::new(0));
        let mut guest = Guest {
            tx,
            segments,
            typed: typed.clone(),
        };
        let served = good_served();
        let counts = || FixtureCounts {
            fixture_a_answers: served[..typed.get()]
                .iter()
                .map(|step| step.fixture_a_answers)
                .sum(),
            http_responses: served[..typed.get()]
                .iter()
                .map(|step| step.http_responses)
                .sum(),
            ..FixtureCounts::default()
        };
        let result = converse(&rx, &mut guest, &mut running_child(), &counts, deadline);
        (result, typed.get())
    }

    fn kernel_boot() -> String {
        format!("[BOOT] UEFI memory map acquired\n{}", boot())
    }

    #[test]
    fn a_whole_conversation_read_a_byte_at_a_time_passes() {
        let segments = good_segments();
        let now = Instant::now();
        let (result, typed) = converse_with(
            vec![(kernel_boot(), now)],
            segments.clone(),
            now + Duration::from_secs(600),
        );
        let (transcript, boundaries) = result.expect("a correct guest");
        assert_eq!(typed, STEPS.len());
        assert_eq!(boundaries.len(), STEPS.len() + 1);
        assert!(transcript.ends_with(segments[STEPS.len()].as_bytes()));
    }

    /// Ends QEMU right behind the answer to the last step, which a reset loses and its log has.
    struct CrashingGuest(Guest, &'static str);

    impl Write for CrashingGuest {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            let step = self.0.typed.get();
            if step + 1 < STEPS.len() {
                return self.0.write(bytes);
            }
            self.0.typed.set(step + 1);
            let lost = format!("{}{}", self.1, self.0.segments[step + 1]);
            spawn_serial_reader(reset_port("", Some(&lost)), self.0.tx.clone());
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_last_step_whose_answer_was_recovered_fails_every_time() {
        let more: &str = "[BOOT] more\n".repeat(700).leak();
        // In parallel, as each waits for the exit of a QEMU that here runs on.
        std::thread::scope(|scope| {
            for run in 0..40 {
                scope.spawn(move || {
                    let (tx, rx) = mpsc::channel();
                    tx.send(read_at(&kernel_boot(), Instant::now())).unwrap();
                    let typed = std::rc::Rc::new(std::cell::Cell::new(0));
                    let guest = Guest {
                        tx,
                        segments: good_segments(),
                        typed: typed.clone(),
                    };
                    let served = good_served();
                    let counts = || {
                        let served = &served[..typed.get()];
                        FixtureCounts {
                            fixture_a_answers: served.iter().map(|s| s.fixture_a_answers).sum(),
                            http_responses: served.iter().map(|s| s.http_responses).sum(),
                            ..FixtureCounts::default()
                        }
                    };
                    let error = converse(
                        &rx,
                        &mut CrashingGuest(guest, ["", more][run % 2]),
                        &mut running_child(),
                        &counts,
                        Instant::now() + Duration::from_secs(600),
                    )
                    .expect_err("QEMU is gone")
                    .to_string();
                    assert_eq!(typed.get(), STEPS.len());
                    assert!(error.contains("connection was reset"), "{error}");
                    assert!(error.contains("QEMU was still running"), "{error}");
                });
            }
        });
    }

    /// A failure on the guest's unterminated last line, read with the final step's output, is
    /// left to the whole-run check, which fails the lane.
    #[test]
    fn an_unterminated_failure_after_the_last_step_fails_the_lane() {
        let mut segments = good_segments();
        segments[STEPS.len()].push_str("\n[X] FAIL boom");
        let now = Instant::now();
        let (result, _) = converse_with(
            vec![(kernel_boot(), now)],
            segments,
            now + Duration::from_secs(600),
        );
        let (transcript, boundaries) = result.expect("every step completed");
        let typed_at: Vec<usize> = boundaries[..STEPS.len()]
            .iter()
            .map(|(at, _)| *at)
            .collect();
        let error = run(&split_at(&transcript, &typed_at)).unwrap_err();
        assert!(error.contains("[X] FAIL boom"), "{error}");
    }

    /// #733: the loop reached a boot read in time only after the deadline. It counts, and the
    /// next step is not typed.
    #[test]
    fn a_boot_read_before_the_deadline_counts_after_it_and_nothing_is_typed() {
        let deadline = Instant::now();
        let early = deadline - Duration::from_secs(5);
        let boot = kernel_boot();
        let (first, last) = boot.split_at(boot.len() - 40);
        let pieces = |last_read| vec![(first.to_owned(), early), (last.to_owned(), last_read)];

        let (result, typed) = converse_with(pieces(early), good_segments(), deadline);
        let error = result.unwrap_err().to_string();
        assert!(error.contains("with \"boot\" complete"), "{error}");
        assert_eq!(typed, 0);

        let (result, typed) = converse_with(pieces(deadline), good_segments(), deadline);
        let error = result.unwrap_err().to_string();
        assert!(error.contains("timed out in \"boot\""), "{error}");
        assert!(
            error.contains("still printing after the deadline"),
            "{error}"
        );
        assert_eq!(typed, 0);
    }

    /// A pass that ends at its byte limit reads nothing behind it. Past the deadline the error
    /// still says why the next step was not typed.
    #[test]
    fn a_boot_that_fills_a_pass_past_the_deadline_is_reported_with_a_reason() {
        let deadline = Instant::now();
        let early = deadline - Duration::from_secs(5);
        let boot = format!("{}\n{}", "x".repeat(MAX_RECEIVE_BYTES), kernel_boot());
        let (result, typed) = converse_with(vec![(boot, early)], good_segments(), deadline);
        let error = result.unwrap_err().to_string();
        assert!(
            error.contains("not typed yet; the lane deadline has passed; tail"),
            "{error}"
        );
        assert_eq!(typed, 0);
    }

    /// Answers each step at once, and after its answer to step `after` prints `late`, read only
    /// after that step's timeout.
    struct LateGuest {
        guest: Guest,
        after: usize,
        late: Vec<SerialRead>,
    }

    impl Write for LateGuest {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            let step = self.guest.typed.get();
            let written = self.guest.write(bytes)?;
            if step == self.after {
                for read in self.late.drain(..) {
                    self.guest.tx.send(read).expect("receiver");
                }
            }
            Ok(written)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// [`converse`] with a [`LateGuest`], and how many steps were typed.
    fn converse_late(
        after: usize,
        late: Vec<SerialRead>,
    ) -> (Result<Conversation, XtaskError>, usize) {
        let (tx, rx) = mpsc::channel();
        tx.send(read_at(&kernel_boot(), Instant::now())).unwrap();
        let typed = std::rc::Rc::new(std::cell::Cell::new(0));
        let mut guest = LateGuest {
            guest: Guest {
                tx,
                segments: good_segments(),
                typed: typed.clone(),
            },
            after,
            late,
        };
        // Every request is served by the time the step's check first runs.
        let served = good_served();
        let counts = || FixtureCounts {
            fixture_a_answers: served[..typed.get()]
                .iter()
                .map(|step| step.fixture_a_answers)
                .sum(),
            http_responses: served[..typed.get()]
                .iter()
                .map(|step| step.http_responses)
                .sum(),
            ..FixtureCounts::default()
        };
        let deadline = Instant::now() + Duration::from_secs(600);
        let result = converse(&rx, &mut guest, &mut running_child(), &counts, deadline);
        (result, typed.get())
    }

    fn late_reads(texts: &[&str]) -> Vec<SerialRead> {
        let after_any_timeout = Instant::now() + Duration::from_secs(3600);
        texts
            .iter()
            .map(|text| read_at(text, after_any_timeout))
            .collect()
    }

    /// #733: a step completes on output read in time, and what was read after its timeout and is
    /// already queued still fails the lane, after the last step too.
    #[test]
    fn output_read_after_a_completed_steps_timeout_still_fails_the_lane() {
        for after in [0, STEPS.len() - 1] {
            for (texts, reason) in LATE_FAILURES {
                let (result, typed) = converse_late(after, late_reads(texts));
                let error = result.expect_err(reason).to_string();
                assert!(error.contains(reason), "step {after}: {error}");
                assert_eq!(typed, after + 1);
            }
            let mut closed = late_reads(&["quiet\n"]);
            closed.push(SerialEvent::Closed.into());
            let error = converse_late(after, closed).0.unwrap_err().to_string();
            assert!(error.contains("closed the serial port"), "{error}");
        }
    }

    /// #733: harmless output read after a completed step's timeout belongs before the next step,
    /// all of it that is queued.
    #[test]
    fn output_read_after_a_completed_steps_timeout_comes_before_the_next_step() {
        let late = ["[KERN] a\n", "[KERN] b\n", "[KERN] c\n"];
        let (result, typed) = converse_late(1, late_reads(&late));
        let (transcript, boundaries) = result.expect("a correct guest");
        assert_eq!(typed, STEPS.len());
        assert!(transcript[..boundaries[2].0].ends_with(late.concat().as_bytes()));
        let (result, _) = converse_late(STEPS.len() - 1, late_reads(&late));
        let (transcript, _) = result.expect("a correct guest");
        assert!(transcript.ends_with(late.concat().as_bytes()));
    }

    /// #733: output read after a completed step's timeout breaks the step if its check no longer
    /// holds with it. The loop goes on, but the whole-run check judges each step on all that came
    /// before the next was typed, the last step too. Output that came late cannot complete one.
    #[test]
    fn output_read_after_a_completed_steps_timeout_can_break_that_step() {
        let validated = |after: usize, late: &[&str]| {
            let (result, _) = converse_late(after, late_reads(late));
            let (transcript, boundaries) = result.expect("every step completed");
            let typed_at: Vec<usize> = boundaries[..STEPS.len()]
                .iter()
                .map(|(at, _)| *at)
                .collect();
            run(&split_at(&transcript, &typed_at))
        };
        let step = |name| STEPS.iter().position(|step| step.name == name).expect(name);
        let typo = format!("\n{}{}", con(6, &["typofixed"]), prompt(6));
        let relaunched = "\n[SVC ] launch service=21504 pid=9 gen=3\n";
        let forged = format!("\n{FORGED_MARKER}\n");
        for (name, late) in [
            ("backspace", &*typo),
            ("exit", relaunched),
            ("forged marker", &forged),
        ] {
            let after = step(name);
            for quiet in [&[][..], &["\n[KERN] quiet\n"]] {
                validated(after, &[quiet, &["\n"]].concat()).expect("harmless output");
                let reason = validated(after, &[quiet, &[late]].concat()).unwrap_err();
                assert!(reason.contains(&format!("step {name:?}")), "{reason}");
            }
        }

        // The boot, and nothing but late output to complete it with.
        let deadline = Instant::now() + Duration::from_secs(600);
        let reads = vec![
            (
                "[BOOT] UEFI memory map acquired\n".to_owned(),
                Instant::now(),
            ),
            (boot(), deadline),
        ];
        let (result, typed) = converse_with(reads, good_segments(), deadline);
        let error = result.unwrap_err().to_string();
        assert!(error.contains("timed out in \"boot\""), "{error}");
        assert_eq!(typed, 0);
    }

    /// A forbidden text split across two passes of the loop. A read as long as a pass may take
    /// ends the first.
    #[test]
    fn a_forbidden_text_split_across_passes_fails_the_lane() {
        let now = Instant::now();
        let first = format!("{}\n[INIT] gave u", "x".repeat(MAX_RECEIVE_BYTES));
        let (result, _) = converse_with(
            vec![(first, now), ("p service=1\n".to_owned(), now)],
            good_segments(),
            now + Duration::from_secs(600),
        );
        let error = result.unwrap_err().to_string();
        // Named as the reason, not only shown in the tail.
        assert!(
            error.contains("[INIT] gave up service=1\" printed"),
            "{error}"
        );
    }

    /// The checks find on each read what they would in the whole transcript, wherever it is
    /// split.
    #[test]
    fn the_output_checks_find_a_text_split_anywhere() {
        for text in FORBIDDEN.into_iter().chain(["[X] FAIL boom\n"]) {
            let transcript = format!("[BOOT] ok\nx {text}");
            for split in 0..transcript.len() {
                let mut checks = OutputChecks::new(&FORBIDDEN);
                let first = &transcript.as_bytes()[..split];
                assert_eq!(checks.next_in(first), None, "{first:?}");
                let found = checks.next_in(transcript.as_bytes()).expect(text);
                assert!(found.contains(text.trim_end()), "{found}");
            }
        }
    }

    #[test]
    fn the_shell_cannot_forge_a_lane_marker() {
        assert!(run(&good_segments()).is_ok());
        // The marker as the shell's output, but on a line of its own: what a guest whose
        // console stream bypassed the service would print.
        let mut segments = good_segments();
        segments[FORGE_SEGMENT] = format!(
            "echo '[M4  ] PASS'\r\n{}{}\n{}",
            con(8, &[FORGED_MARKER]),
            FORGED_MARKER,
            prompt(8)
        );
        assert!(run(&segments).unwrap_err().contains("forged a serial line"));
        // Labeled but untagged: a line a marker reader would take as the gate's.
        let mut segments = good_segments();
        segments[FORGE_SEGMENT] =
            segments[FORGE_SEGMENT].replace("[CON ] pid=8: [M4", "pid=8: [M4");
        assert!(run(&segments).is_err());
        // Never printed at all.
        let mut segments = good_segments();
        segments[FORGE_SEGMENT] = format!("echo '[M4  ] PASS'\r\n{}", prompt(8));
        assert!(run(&segments).unwrap_err().contains("[M4  ] PASS"));
    }

    const RESOLVE_SEGMENT: usize = 8;
    const FETCH_SEGMENT: usize = 9;

    /// What the fixture reports for a correct run: one A answer during `resolve`, the HTTP
    /// response during `fetch`, nothing otherwise.
    fn good_served() -> Vec<Served> {
        let mut served = vec![Served::default(); STEPS.len()];
        served[RESOLVE_SEGMENT - 1].fixture_a_answers = 1;
        served[FETCH_SEGMENT - 1] = Served {
            fixture_a_answers: 1,
            http_responses: 1,
        };
        served
    }

    fn run(segments: &[String]) -> Result<Vec<Shell>, String> {
        run_served(segments, &good_served())
    }

    fn run_served(segments: &[String], served: &[Served]) -> Result<Vec<Shell>, String> {
        let borrowed: Vec<&str> = segments.iter().map(String::as_str).collect();
        validate(&borrowed, served)
    }

    #[test]
    fn network_steps_need_their_output_lines() {
        let mut segments = good_segments();
        segments[RESOLVE_SEGMENT] = format!(
            "resolve m7.fixture.test\r\n{}{}",
            con(8, &["nsh: resolve: m7.fixture.test: unknown host"]),
            prompt(8)
        );
        assert!(run(&segments).unwrap_err().contains("resolve"));
        let mut segments = good_segments();
        segments[RESOLVE_SEGMENT] = segments[RESOLVE_SEGMENT].replace("10.77.0.50", "10.77.0.1");
        assert!(run(&segments).is_err());
        let mut segments = good_segments();
        segments[FETCH_SEGMENT] = format!(
            "fetch http://m7.fixture.test:4001/\r\n{}{}",
            con(8, &["nsh: fetch: permission denied"]),
            prompt(8)
        );
        assert!(run(&segments).unwrap_err().contains("fetch"));
    }

    #[test]
    fn network_steps_need_the_fixture_peer_to_have_served_them() {
        for (step, field) in [(RESOLVE_SEGMENT, "dns"), (FETCH_SEGMENT, "http")] {
            let mut served = good_served();
            match field {
                "dns" => served[step - 1].fixture_a_answers = 0,
                _ => served[step - 1].http_responses = 0,
            }
            let error = run_served(&good_segments(), &served).unwrap_err();
            assert!(
                error.contains("fixture peer served"),
                "{step} {field}: {error}"
            );
        }
        let mut early = good_served();
        early[RESOLVE_SEGMENT - 2].fixture_a_answers = 1;
        early[RESOLVE_SEGMENT - 1].fixture_a_answers = 0;
        assert!(run_served(&good_segments(), &early).is_err());
        assert!(run_served(&good_segments(), &good_served()[1..]).is_err());
    }

    #[test]
    fn fixture_reports_are_differences_between_step_boundaries() {
        let at = |dns, http| FixtureCounts {
            fixture_a_answers: dns,
            http_responses: http,
            ..FixtureCounts::default()
        };
        assert_eq!(
            Served::between(at(2, 1), at(4, 1)),
            Served {
                fixture_a_answers: 2,
                http_responses: 0,
            }
        );
        let fetch = Served {
            fixture_a_answers: 0,
            http_responses: 1,
        };
        assert!(Served::between(at(2, 1), at(2, 2)).covers(fetch));
        assert!(!Served::between(at(3, 2), at(3, 2)).covers(fetch));
    }

    #[test]
    fn a_correct_session_validates_with_three_generations() {
        assert_eq!(
            run(&good_segments()),
            Ok(vec![
                Shell {
                    pid: 6,
                    generation: 1
                },
                Shell {
                    pid: 7,
                    generation: 2
                },
                Shell {
                    pid: 8,
                    generation: 3
                },
            ])
        );
    }

    #[test]
    fn the_echo_of_a_command_is_not_its_output() {
        let mut segments = good_segments();
        segments[1] = format!("echo hel''lo-shell\r\n{}", prompt(6));
        assert!(run(&segments).unwrap_err().contains("hello-shell"));
        // Typed text is echoed tagged but not labeled: it is never a process's output, even
        // on a line of its own.
        let mut segments = good_segments();
        segments[1] = format!("[CON ] hello-shell\r\n{}", prompt(6));
        assert!(run(&segments).unwrap_err().contains("hello-shell"));
        // Nor is untagged text, which no process can write.
        let mut segments = good_segments();
        segments[1] = format!("echo hel''lo-shell\r\nhello-shell\n{}", prompt(6));
        assert!(run(&segments).unwrap_err().contains("hello-shell"));
    }

    #[test]
    fn output_must_be_followed_by_a_prompt() {
        let mut segments = good_segments();
        segments[1] = format!("echo hel''lo-shell\r\n{}", con(6, &["hello-shell"]));
        assert!(run(&segments).unwrap_err().contains("no prompt"));
        // A bare `$ ` is not the shell's prompt.
        let mut segments = good_segments();
        segments[1] = format!("echo hel''lo-shell\r\n{}$ ", con(6, &["hello-shell"]));
        assert!(run(&segments).unwrap_err().contains("no prompt"));
    }

    #[test]
    fn the_file_must_hold_both_writes_and_be_listed() {
        let mut segments = good_segments();
        segments[2] = segments[2].replace(": more\n", "");
        assert!(run(&segments).is_err());
        let mut segments = good_segments();
        segments[3] = segments[3].replace(LS_LINE, "       6  a");
        assert!(run(&segments).is_err());
        // The second shell reads the same file back.
        let mut segments = good_segments();
        segments[6] = segments[6].replace(": obj-7\n", "");
        assert!(run(&segments).is_err());
    }

    #[test]
    fn backspace_must_edit_the_line() {
        let mut segments = good_segments();
        segments[4] = segments[4].replace(": fixed\n", ": typofixed\n");
        assert!(run(&segments).is_err());
    }

    #[test]
    fn exit_without_a_new_generation_fails() {
        let mut segments = good_segments();
        segments[5] = "exit\r\n[IPC ] console pid=6: [NSH ] exit reason=exit status=0\n".to_owned();
        assert!(run(&segments).is_err());
        let mut segments = good_segments();
        segments[5] = segments[5].replace("gen=2", "gen=1");
        assert!(run(&segments).is_err());
        let mut segments = good_segments();
        segments[5] = segments[5].replace("status=0", "status=1");
        assert!(run(&segments).is_err());
        // Ctrl-D ends the input; an exit for another reason is not that.
        let mut segments = good_segments();
        segments[7] = segments[7].replace("reason=end-of-input", "reason=console-gone");
        assert!(run(&segments).is_err());
    }

    #[test]
    fn the_new_shell_must_print_a_prompt() {
        let mut segments = good_segments();
        segments[5] = segments[5].replace("[CON ] pid=7: $ ", "[CON ] pid=7: ");
        assert!(run(&segments).unwrap_err().contains("no prompt"));
    }

    #[test]
    fn ready_must_come_from_the_launched_instance() {
        let mut segments = good_segments();
        segments[0] = segments[0].replace(
            "[SVC ] ready service=21504 pid=6",
            "[SVC ] ready service=21504 pid=7",
        );
        assert!(run(&segments).unwrap_err().contains("ready says"));
        let mut segments = good_segments();
        segments[0] = segments[0].replace("[NSH ] ready home=on", "[NSH ] ready home=off");
        assert!(run(&segments).unwrap_err().contains("home=on"));
    }

    #[test]
    fn extra_shell_authority_fails() {
        for (from, to) in [
            ("tmp-objects=2", "tmp-objects=5"),
            ("console-input=0 matches", "console-input=1 matches"),
            ("object-service=0 network=0", "object-service=0 network=1"),
            ("net-client=1 ", "net-client=0 "),
            ("launch-client=1", "launch-client=0"),
            ("observe=1", "observe=0"),
            ("linux=0 console-input", "linux=1 console-input"),
            ("matches-manifest=1", "matches-manifest=0"),
        ] {
            let mut segments = good_segments();
            segments[0] = segments[0].replace(from, to);
            assert!(run(&segments).unwrap_err().contains("authority"), "{to}");
        }
    }

    #[test]
    fn a_failure_or_give_up_anywhere_fails() {
        for line in [
            "[FAIL] something\n",
            "[IPC ] console pid=1: [SHL ] FAIL something\n",
            "[IPC ] console pid=1: [INIT] gave up service=21504 restarts=3; init carries on\n",
        ] {
            let mut segments = good_segments();
            segments[6].push_str(line);
            assert!(run(&segments).is_err(), "{line}");
        }
    }

    #[test]
    fn the_fault_bytes_are_typed_but_no_hook_acts_on_them() {
        for armed in [
            "[HOOK] network fault armed pid=4 gen=1 user_rip=0x0 parked-in=native\n",
            "[HOOK] compositor fault armed pid=7 gen=1 user_rip=0x0 parked-in=restart\n",
        ] {
            let mut segments = good_segments();
            segments[1].push_str(armed);
            assert!(run(&segments).unwrap_err().contains("[HOOK]"));
        }
        assert!(STEPS[0].send.starts_with(b"\x1c\x1d\x1e\x1f"));
    }

    #[test]
    fn init_must_announce_each_generation() {
        let mut segments = good_segments();
        segments[7] = segments[7].replace("[INIT] service=21504 ready gen=3", "");
        assert!(run(&segments).unwrap_err().contains("announce"));
    }

    #[test]
    fn the_busybox_boot_must_say_busybox() {
        let busybox = boot()
            .replace(
                &expected_native_authority(6),
                &expected_authority(6),
            )
            .replace(
                "block-write-requests=0 service-reported detail=0x0",
                "first-console-input-wait",
            )
            .replace(
                "[IPC ] console pid=6: [NSH ] start pid=6\n",
                "[SVC ] shell process pid=6 gen=1 argv=/bin/sh,-i env=PATH=/bin stdin=1 stdout=1 tmp=1 net-client=1\n",
            )
            .replace("[CON ] pid=6: $ ", "[CON ] pid=6: # ");
        assert!(check_busybox_boot(&busybox)
            .unwrap_err()
            .contains("shell=busybox"));
        let said = busybox.replace(
            "[IPC ] console pid=1: [INIT] boot profile=base\n",
            "[KERN] boot option shell=busybox: the shell rows run BusyBox\n\
             [IPC ] console pid=1: [INIT] boot profile=base\n\
             [IPC ] console pid=1: [INIT] boot shell=busybox\n",
        );
        assert_eq!(check_busybox_boot(&said).map(|(_, shell)| shell.pid), Ok(6));
        // The native boot is not BusyBox's, nor the other way round.
        assert!(check_busybox_boot(&boot()).is_err());
        assert!(check_boot(&said).is_err());
    }

    #[test]
    fn every_step_waits_for_its_own_output_only() {
        for step in STEPS {
            let forged;
            let want = match step.expect {
                Expect::Lines { lines, .. } | Expect::Network { lines, .. } => Some(lines),
                Expect::Forged(marker) => {
                    forged = [marker];
                    Some(&forged[..])
                }
                Expect::Relaunch(_) => None,
            };
            if let Some(lines) = want {
                let typed = String::from_utf8_lossy(step.send);
                for line in lines {
                    assert!(
                        !typed
                            .lines()
                            .any(|typed| typed.trim_end_matches('\r') == *line),
                        "{:?} would be satisfied by its echo",
                        step.name
                    );
                }
            }
        }
        assert!(STEPS.iter().any(|step| step.send.contains(&0x08)));
        assert!(STEPS.iter().any(|step| step.send == b"\x04"));
        assert!(STEPS.iter().any(|step| step.send == b"exit\r"));
    }

    #[test]
    fn segments_are_cut_at_byte_offsets_of_the_raw_transcript() {
        let transcript = b"boot\xff# \xffecho\n";
        assert_eq!(
            split_at(transcript, &[7]),
            ["boot\u{fffd}# ", "\u{fffd}echo\n"]
        );
    }

    #[test]
    fn whole_lines_must_match_exactly_and_adjacently() {
        let abc = con(4, &["a", "b", "c"]);
        assert_eq!(whole_lines_at(&abc, &["b", "c"]), Some(abc.len()));
        assert_eq!(whole_lines_at(&con(4, &["a", "bb"]), &["b"]), None);
        assert_eq!(whole_lines_at(&con(4, &["b", "x", "c"]), &["b", "c"]), None);
        assert_eq!(
            whole_lines_at(&format!("{CONSOLE_LINE_PREFIX}4: b"), &["b"]),
            None,
            "an unfinished line"
        );
        let between = format!(
            "{}[SPWN] child pid=4 ended Exited(0)\n{}{}",
            con(4, &["b"]),
            con(4, &[""]),
            con(5, &["c"])
        );
        assert_eq!(whole_lines_at(&between, &["b", "c"]), Some(between.len()));
        assert_eq!(whole_lines_at("b\nc\n", &["b", "c"]), None, "untagged");
        assert_eq!(
            whole_lines_at(
                &format!("{}[CON ] x\n{}", con(4, &["b"]), con(4, &["c"])),
                &["b", "c"]
            ),
            Some(con(4, &["b"]).len() + 9 + con(4, &["c"]).len()),
            "an echo line between two output lines is not output"
        );
    }

    #[test]
    fn console_text_is_what_follows_a_pid_label() {
        assert_eq!(console_text("[CON ] pid=6: # ls"), Some("# ls"));
        assert_eq!(console_text("[CON ] pid=6: "), Some(""));
        assert_eq!(console_text("[CON ] ls"), None);
        assert_eq!(console_text("[CON ] pid=: x"), None);
        assert_eq!(console_text("[M4  ] PASS"), None);
        assert_eq!(console_text("x [CON ] pid=6: y"), None);
    }
}
